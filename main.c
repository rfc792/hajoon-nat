#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/netfilter.h>
#include <linux/skbuff.h>
#include <linux/netfilter_ipv4.h>
#include <net/net_namespace.h>
#include <linux/ip.h>
#include <linux/byteorder/generic.h>

#include "protocol/udp.h"
#include "protocol/icmp.h"

static struct nf_hook_ops nfhos[2] = {
    {
        .pf       = PF_INET,
        .hooknum  = NF_INET_PRE_ROUTING,
        .priority = NF_IP_PRI_FIRST,
    },
    {
        .pf       = PF_INET,
        .hooknum  = NF_INET_POST_ROUTING,
        .priority = NF_IP_PRI_FIRST,
    },
};

static int is_local_addr(u32 addr) {
    // 10.0.0.0/8
    if ((addr & 0xff000000U) == 0x0a000000U) {
        return 1;
    }

    // 172.16.0.0/12
    if ((addr & 0xfff00000U) == 0xac100000U) {
        return 1;
    }

    // 192.168.0.0/16
    if ((addr & 0xffff0000U) == 0xc0a80000U) {
        return 1;
    }

    return 0;
}

static unsigned int inbound_handler(struct sk_buff *skb, const struct nf_hook_state *state) {
    if (skb_ensure_writable(skb, skb->len)) {
        return NF_DROP;
    }

    struct iphdr *iph = (struct iphdr *)skb->data;
    if (is_local_addr(ntohl(iph->daddr))) {
        return NF_ACCEPT; // -> LAN
    }

    // WAN ->
    switch (iph->protocol) {
        case 1: { // icmp
            return icmp_handler(0, skb, state);
        }

        case 17: { // udp
            return udp_handler(0, skb, state);
        }
    }

    return NF_ACCEPT;
}

static unsigned int outbound_handler(struct sk_buff *skb, const struct nf_hook_state *state) {
    if (skb_ensure_writable(skb, skb->len)) {
        return NF_DROP;
    }

    struct iphdr *iph = (struct iphdr *)skb->data;
    if (is_local_addr(ntohl(iph->daddr))) {
        return NF_ACCEPT; // WAN -> LAN or LAN -> LAN
    } else if (!is_local_addr(ntohl(iph->saddr))) {
        return NF_ACCEPT; // -> WAN
    }

    // LAN -> WAN
    switch (iph->protocol) {
        case 1: { // icmp
            return icmp_handler(1, skb, state);
        }

        case 17: { // udp
            return udp_handler(1, skb, state);
        }
    }

    return NF_ACCEPT;
}

static unsigned int hook(void *pb, struct sk_buff *skb, const struct nf_hook_state *state) {
    if (state->out) {
        return outbound_handler(skb, state);
    } else if (state->in) {
        return inbound_handler(skb, state);
    }

    return NF_ACCEPT;
}

static int nat_init(void) {
    // init hook function
    const size_t nfhos_cnt = sizeof(nfhos)/sizeof(nfhos[0]);
    for (int i = 0; i < nfhos_cnt; i++) {
        nfhos[i].hook = hook;
    }

    init_icmp();
    int ret = nf_register_net_hooks(&init_net, nfhos, (unsigned int)nfhos_cnt);
    if (ret) {
        deinit_icmp();

        printk(KERN_ERR "nf register error: %d\n", ret);
        return ret;
    }

    printk(KERN_INFO "hajoon nat loaded\n");

    return 0;
}

static void nat_exit(void) {
    const size_t nfhos_cnt = sizeof(nfhos)/sizeof(nfhos[0]);

    nf_unregister_net_hooks(&init_net, nfhos, (unsigned int)nfhos_cnt);
    deinit_icmp();

    printk(KERN_INFO "hajoon nat unloaded\n");
}

module_init(nat_init);
module_exit(nat_exit);

MODULE_LICENSE("GPL");

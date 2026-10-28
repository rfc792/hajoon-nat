#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/netfilter.h>
#include <linux/skbuff.h>
#include <linux/netfilter_ipv4.h>
#include <net/net_namespace.h>
#include <linux/ip.h>
#include <linux/byteorder/generic.h>

#include "utils.h"
#include "protocol/udp.h"
#include "protocol/icmp.h"
#include "protocol/state.h"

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

static unsigned int inbound_handler(struct sk_buff *skb, const struct nf_hook_state *state) {
    if (skb_ensure_writable(skb, skb->len)) {
        return NF_DROP;
    }

    struct iphdr *iph = (struct iphdr *)skb->data;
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
    switch (iph->protocol) {
        case 1: { // icmp
            return icmp_handler(1, skb, state);
        }

        case 17: { // udp
            return udp_handler(1, skb, state);
        }
    }

    return NF_DROP;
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

    init_multi_timeout_worker();
    
    int ret = nf_register_net_hooks(&init_net, nfhos, (unsigned int)nfhos_cnt);
    if (ret) {
        deinit_multi_timeout_worker();

        printk(KERN_ERR "nf register error: %d\n", ret);
        return ret;
    }

    printk(KERN_INFO "hajoon's nat loaded\n");

    return 0;
}

static void nat_exit(void) {
    const size_t nfhos_cnt = sizeof(nfhos)/sizeof(nfhos[0]);

    nf_unregister_net_hooks(&init_net, nfhos, (unsigned int)nfhos_cnt);
    
    deinit_multi_timeout_worker();

    printk(KERN_INFO "hajoon's nat unloaded\n");
}

module_init(nat_init);
module_exit(nat_exit);

MODULE_LICENSE("GPL");

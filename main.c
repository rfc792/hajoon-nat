#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/netfilter.h>
#include <linux/skbuff.h>
#include <linux/netfilter_ipv4.h>
#include <net/net_namespace.h>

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

static unsigned int hook(void *pb, struct sk_buff *skb, const struct nf_hook_state *state) {
    switch (state->hook) {
        case NF_INET_PRE_ROUTING: {
            break;
        }

        case NF_INET_POST_ROUTING: {
            break;
        }
    }

    return NF_ACCEPT;
}

static int nat_init(void) {
    // init hook function
    const size_t nfhos_cnt = sizeof(nfhos)/sizeof(nfhos[0]);
    for (int i = 0; i < nfhos_cnt; i++) {
        nfhos[i].hook = hook;
    }
    
    int ret = nf_register_net_hooks(&init_net, nfhos, (unsigned int)nfhos_cnt);
    if (ret) {
        printk(KERN_ERR "nf register error: %d\n", ret);
        return ret;
    }

    return 0;
}

static void nat_exit(void) {
    const size_t nfhos_cnt = sizeof(nfhos)/sizeof(nfhos[0]);
    nf_unregister_net_hooks(&init_net, nfhos, (unsigned int)nfhos_cnt);
}

module_init(nat_init);
module_exit(nat_exit);

MODULE_LICENSE("GPL");

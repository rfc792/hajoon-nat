// TODO: make timeout
#include <linux/ip.h>
#include <linux/icmp.h>
#include <linux/skbuff.h>
#include <linux/netfilter.h>
#include <linux/inetdevice.h>
#include <linux/hashtable.h>
#include <linux/slab.h>

#include "icmp.h"
#include "checksum.h"

struct icmp_state_entry {
    __be32 src;
    __be32 dst;
    __be16 id;
    
    struct hlist_node node;
};

// size is 1024 (2^10)
static DEFINE_HASHTABLE(icmp_states, 10);

static int icmp_echo_outbound_handler(struct sk_buff *skb, struct iphdr *iph, struct icmphdr *icmph, const struct nf_hook_state *state) {
    struct icmp_state_entry *entry = NULL;

    int key = (int)(ntohl(iph->daddr)+ntohs(icmph->un.echo.id));
    hash_for_each_possible(icmp_states, entry, node, key) {
        if (entry->id == icmph->un.echo.id && entry->src != iph->saddr) {
            return -1; // TMP (ID rewrite 해야함)
        }
    }

    entry = kmalloc(sizeof(*entry), GFP_KERNEL);
    if (!entry) return -1;

    entry->src = iph->saddr;
    entry->dst = iph->daddr;

    entry->id = icmph->un.echo.id;

    hash_add(icmp_states, &entry->node, key);

    iph->saddr = inet_select_addr(state->out, 0, RT_SCOPE_UNIVERSE);
    iph->check = 0;
    iph->check = checksum(skb->data, iph->ihl * 4);

    return 0;
}

static int icmp_echo_inbound_handler(struct sk_buff *skb, struct iphdr *iph, struct icmphdr *icmph) {
    struct icmp_state_entry *entry = NULL;
    int key = (int)(ntohl(iph->saddr)+ntohs(icmph->un.echo.id));
    hash_for_each_possible(icmp_states, entry, node, key) {
        if (entry->dst == iph->saddr && entry->id == icmph->un.echo.id) {
            iph->daddr = entry->src;
            iph->check = 0;
            iph->check = checksum(skb->data, iph->ihl*4);
            
            return 0;
        }
    }

    return -1;
}

// way definition: 0 = inbound, 1 = outbound
int icmp_handler(int way, struct sk_buff *skb, const struct nf_hook_state *state) {
    struct iphdr *iph = (struct iphdr *)skb->data;
    if (iph->ihl < 5 || ntohs(iph->tot_len) < sizeof(struct iphdr) || ntohs(iph->tot_len) > skb->len) {
        return NF_DROP;
    }

    struct icmphdr *icmph = (struct icmphdr *)(skb->data+iph->ihl*4);
    
    int ret = 0;
    switch (icmph->type) {
        // icmp echo request
        case 8: {
            if (way == 1) {
                ret = icmp_echo_outbound_handler(skb, iph, icmph, state);
            }
        
            break;
        }

        // icmp echo reply
        case 0: {
            if (way == 0) {
                ret = icmp_echo_inbound_handler(skb, iph, icmph);
            }
            
            break;
        }
    }

    if (ret < 0) {
        return NF_DROP;
    }

    return NF_ACCEPT;
}

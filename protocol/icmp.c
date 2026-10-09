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

static int icmp_echo_handler(struct iphdr *iph, struct icmphdr *icmph) {
    struct icmp_state_entry *entry = kmalloc(sizeof(*entry), GFP_KERNEL);
    if (!entry) return -1;

    entry->src = iph->saddr;
    entry->dst = iph->daddr;

    entry->id = icmph->un.echo.id;

    int key = (int)(ntohl(entry->dst)+ntohs(entry->id));
    hash_add(icmp_states, &entry->node, key);

    return 0;
}

int icmp_handler(struct sk_buff *skb, const struct nf_hook_state *state) {
    struct iphdr *iph = (struct iphdr *)skb->data;
    if (iph->ihl < 5 || ntohs(iph->tot_len) < sizeof(struct iphdr) || ntohs(iph->tot_len) > skb->len) {
        return NF_DROP;
    }

    struct icmphdr *icmph = (struct icmphdr *)(skb->data+iph->ihl*4);
    switch (icmph->type) {
        // icmp echo request
        case 8: {
            if (icmp_echo_handler(iph, icmph) < 0) {
                return NF_DROP;
            }

            break;
        }
    }

    iph->check = 0;
    iph->saddr = inet_select_addr(state->out, 0, RT_SCOPE_UNIVERSE);
    iph->check = checksum(skb->data, iph->ihl*4);

    return NF_ACCEPT;
}

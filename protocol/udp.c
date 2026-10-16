#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/skbuff.h>
#include <linux/netfilter.h>

#include "udp.h"

int udp_handler(int way, struct sk_buff *skb, const struct nf_hook_state *state) {
    struct iphdr *iph = (struct iphdr *)skb->data;
    if (iph->ihl < 5 || ntohs(iph->tot_len) < iph->ihl*4+sizeof(struct udphdr) || ntohs(iph->tot_len) > skb->len) {
        return NF_DROP;
    }

    return NF_ACCEPT;
}

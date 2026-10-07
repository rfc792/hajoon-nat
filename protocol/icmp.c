#include <linux/ip.h>
#include <linux/skbuff.h>
#include <linux/netfilter.h>
#include <linux/inetdevice.h>

#include "icmp.h"
#include "checksum.h"

int icmp_handler(struct sk_buff *skb, const struct nf_hook_state *state) {
    struct iphdr *iph = (struct iphdr *)skb->data;
    if (iph->ihl*4 < sizeof(struct iphdr) || iph->ihl*4 > skb->len) {
        return NF_DROP;
    }

    iph->check = 0;
    iph->saddr = inet_select_addr(state->out, 0, RT_SCOPE_UNIVERSE);
    iph->check = checksum(skb->data, iph->ihl*4);

    return NF_ACCEPT;
}

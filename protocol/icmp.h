#ifndef ICMP_H
#define ICMP_H

#include <linux/skbuff.h>
#include <linux/netfilter.h>

int icmp_handler(int, struct sk_buff *, const struct nf_hook_state *);

#endif

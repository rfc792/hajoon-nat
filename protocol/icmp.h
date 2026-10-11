#ifndef ICMP_H
#define ICMP_H

#include <linux/skbuff.h>
#include <linux/netfilter.h>

void init_icmp(void);
void deinit_icmp(void);

int icmp_handler(int, struct sk_buff *, const struct nf_hook_state *);

#endif

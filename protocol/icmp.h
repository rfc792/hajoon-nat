#ifndef ICMP_H
#define ICMP_H

#include <linux/skbuff.h>
#include <linux/netfilter.h>
#include <linux/ktime.h>

void init_icmp(void);
void deinit_icmp(void);

void icmp_timeout_handler(ktime_t now);
int icmp_handler(int, struct sk_buff *, const struct nf_hook_state *);

#endif

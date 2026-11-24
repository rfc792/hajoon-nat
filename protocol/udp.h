#ifndef UDP_H
#define UDP_H

#include <linux/skbuff.h>
#include <linux/netfilter.h>
#include <linux/ktime.h>

void deinit_udp(void);
void udp_timeout_handler(ktime_t);
int udp_handler(int, struct sk_buff *, const struct nf_hook_state *);

#endif

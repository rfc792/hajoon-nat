#ifndef UDP_H
#define UDP_H

#include <linux/skbuff.h>
#include <linux/netfilter.h>

int udp_handler(int, struct sk_buff *, const struct nf_hook_state *);

#endif

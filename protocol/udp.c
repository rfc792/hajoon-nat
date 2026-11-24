#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/skbuff.h>
#include <linux/netfilter.h>
#include <linux/hashtable.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/ktime.h>
#include <net/ip.h>
#include <linux/inetdevice.h>

#include "udp.h"
#include "../utils.h"

#define UDP_MAX_TRY 15
#define UDP_TIMEOUT_MS 15000 // 15 second

struct udp_state_entry {
    __be32 src;
    __be32 dst;

    __be16 dport;

    __be16 old_sport;
    __be16 new_sport;

    ktime_t last_seen;
    
    struct hlist_node node;
};

static DEFINE_SPINLOCK(udp_states_lock);
static DEFINE_HASHTABLE(udp_states, 10); // size is 1024 (2^10)

static int udp_inbound_handler(const struct nf_hook_state *state, struct iphdr *iph, struct udphdr *udph) {
    ktime_t now = ktime_get();
    
    struct udp_state_entry *e = NULL;
    int table_key = ntohs(udph->source)+ntohl(iph->saddr);
   
    __be32 src = 0;
    __be16 sport = 0;

    int found = 0;
    spin_lock_bh(&udp_states_lock);
    hash_for_each_possible(udp_states, e, node, table_key) {
        if (e->dst == iph->saddr && e->dport == udph->source && e->new_sport == udph->dest) {
            found = 1;

            src = e->src;
            sport = e->old_sport;

            e->last_seen = now;
            break;
        }
    }
    spin_unlock_bh(&udp_states_lock);

    if (!found) {
        return NF_DROP;
    }

    csum_replace2(&udph->check, udph->dest, sport);
    udph->dest = sport;
    
    csum_replace4(&udph->check, iph->daddr, src);
    iph->daddr = src;
    ip_send_check(iph);

    return NF_ACCEPT;
}

static int udp_outbound_handler(const struct nf_hook_state *state, struct iphdr *iph, struct udphdr *udph) {
    ktime_t now = ktime_get();
    
    struct udp_state_entry *e = NULL;
    struct udp_state_entry *e_new = kzalloc(sizeof(struct udp_state_entry), GFP_ATOMIC);
    if (!e_new) return NF_DROP;
    
    __be16 new_port = 0;
    int table_key = ntohs(udph->dest)+ntohl(iph->daddr); // the table key is dport + daddr

    spin_lock_bh(&udp_states_lock);

    int already = 0;
    hash_for_each_possible(udp_states, e, node, table_key) {
        if (e->src == iph->saddr && e->dst == iph->daddr && e->dport == udph->dest && e->old_sport == udph->source) {
            already = 1;
            
            e->last_seen = now;
            new_port = e->new_sport;
            
            kfree(e_new);
            break;
        }
    }

    if (!already) {
        int made = 0;
        for (int i = 0; i < UDP_MAX_TRY; i++) {
            int dup = 0;
            new_port = htons(get_random_u16());
            hash_for_each_possible(udp_states, e, node, table_key) {
                if (e->new_sport == new_port) {
                    dup = 1;
                    break;
                }
            }

            if (dup) {
                continue;
            }

            made = 1;
            break;
        }
        
        // failed to make new source port
        if (!made) {
            spin_unlock_bh(&udp_states_lock);
            kfree(e_new);

            return NF_DROP;
        }

        e_new->src = iph->saddr;
        e_new->dst = iph->daddr;

        e_new->new_sport = new_port;
        e_new->old_sport = udph->source;
        e_new->dport = udph->dest;

        e_new->last_seen = now;
        
        hash_add(udp_states, &e_new->node, table_key);
    }
    spin_unlock_bh(&udp_states_lock);

    // do you need SNAT? (LAN -> WAN)
    if (is_local_addr(ntohl(iph->saddr)) && !is_local_addr(ntohl(iph->daddr))) {
        __be32 pub = inet_select_addr(state->out, 0, RT_SCOPE_UNIVERSE);
        csum_replace4(&udph->check, iph->saddr, pub);
        
        iph->saddr = pub;
        ip_send_check(iph);
    }

    csum_replace2(&udph->check, udph->source, new_port);
    udph->source = new_port;

    return NF_ACCEPT;
}

int udp_handler(int way, struct sk_buff *skb, const struct nf_hook_state *state) {
    struct iphdr *iph = (struct iphdr *)skb->data;
    if (iph->ihl < 5 || ntohs(iph->tot_len) < iph->ihl*4+sizeof(struct udphdr) || ntohs(iph->tot_len) > skb->len) {
        return NF_DROP;
    }

    struct udphdr *udph = (struct udphdr *)(skb->data+iph->ihl*4);
    if (iph->ihl*4+ntohs(udph->len) != ntohs(iph->tot_len)) {
        return NF_DROP;
    }

    if (way == WAY_INBOUND) {
        return udp_inbound_handler(state, iph, udph);
    } else if (way == WAY_OUTBOUND) {
        return udp_outbound_handler(state, iph, udph);
    }

    return NF_DROP;
}

void deinit_udp(void) {
    spin_lock_bh(&udp_states_lock);

    struct hlist_node *tmp; // next node's address
    struct udp_state_entry *e; // current node address
    
    unsigned int i;
    hash_for_each_safe(udp_states, i, tmp, e, node) {
        hash_del(&e->node);
        kfree(e);
    }

    spin_unlock_bh(&udp_states_lock);
}

void udp_timeout_handler(ktime_t now) {
    spin_lock_bh(&udp_states_lock);

    struct hlist_node *tmp; // next node's address
    struct udp_state_entry *e; // current node address
    
    unsigned int i;
    hash_for_each_safe(udp_states, i, tmp, e, node) {
        if (ktime_ms_delta(now, e->last_seen) >= UDP_TIMEOUT_MS) {
            hash_del(&e->node);
            kfree(e);
        }
    }

    spin_unlock_bh(&udp_states_lock);
}

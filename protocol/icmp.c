#include <linux/ip.h>
#include <linux/icmp.h>
#include <linux/skbuff.h>
#include <linux/netfilter.h>
#include <linux/inetdevice.h>
#include <linux/hashtable.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/random.h>
#include <net/ip.h>
#include <net/checksum.h>
#include <linux/ktime.h>
#include <linux/workqueue.h>
#include <linux/xxhash.h>

#include "icmp.h"
#include "../utils.h"

#define ICMP_MAX_TRY 15
#define ICMP_TIMEOUT_MS 15000 // 15 second
#define ICMP_ECHO_RECORD_MAX 32
#define ICMP_TIMEOUT_INTERVAL 5*HZ // 5 second

struct icmp_echo_record {
    int use;

    u64 hash;
    __be16 seq;
};

struct icmp_state_entry {
    __be32 src;
    __be32 dst;

    __be16 old_id;
    __be16 new_id;

    ktime_t last_seen;

    unsigned int record_next; // records next index number
    struct icmp_echo_record records[ICMP_ECHO_RECORD_MAX];
    
    struct hlist_node node;
};

static DEFINE_SPINLOCK(icmp_states_lock);
static DEFINE_HASHTABLE(icmp_states, 10); // size is 1024 (2^10)

static void icmp_timeout_worker(struct work_struct *);
static DECLARE_DELAYED_WORK(icmp_timeout_work, icmp_timeout_worker);

static void icmp_timeout_worker(struct work_struct *w) {
    ktime_t now = ktime_get();

    spin_lock_bh(&icmp_states_lock);

    struct hlist_node *tmp; // next node's address
    struct icmp_state_entry *e; // current node address
    
    unsigned int i;
    hash_for_each_safe(icmp_states, i, tmp, e, node) {
        if (ktime_ms_delta(now, e->last_seen) >= ICMP_TIMEOUT_MS) {
            hash_del(&e->node);
            kfree(e);
        }
    }

    spin_unlock_bh(&icmp_states_lock);

    schedule_delayed_work(&icmp_timeout_work, ICMP_TIMEOUT_INTERVAL);
}

static int icmp_echo_outbound_handler(struct sk_buff *skb, struct iphdr *iph, struct icmphdr *icmph, const struct nf_hook_state *state) {
    struct icmp_state_entry *e = NULL;
    struct icmp_state_entry *e_new = kzalloc(sizeof(*e_new), GFP_ATOMIC);
    if (!e_new) return -1;

    // parse data and get data's hash using xxh64
    u8 *data = skb->data+sizeof(*icmph)+(iph->ihl*4);
    unsigned int data_len = skb->len-(sizeof(*icmph)+(iph->ihl*4));
    
    u64 data_hash = xxh64(data, data_len, 0); 

    __be16 new_id = 0;
    int key = (int)ntohl(iph->daddr);

    spin_lock_bh(&icmp_states_lock);

    int already = 0;
    hash_for_each_possible(icmp_states, e, node, key) {
        if (e->src == iph->saddr && e->dst == iph->daddr && e->old_id == icmph->un.echo.id) {
            already = 1;
            new_id = e->new_id;

            e->last_seen = ktime_get();
            
            if (e->record_next >= ICMP_ECHO_RECORD_MAX) {
                e->record_next = 0;
            }
            
            e->records[e->record_next].use = 1;
            e->records[e->record_next].seq = icmph->un.echo.sequence;
            e->records[e->record_next].hash = data_hash;
            e->record_next++;

            kfree(e_new);
            break;
        }
    }

    if (!already) {
        int made = 0;
        for (int i = 0; i < ICMP_MAX_TRY; i++) {
            int dup = 0;

            new_id = htons(get_random_u16());
            hash_for_each_possible(icmp_states, e, node, key) {
                if (e->new_id == new_id) {
                    dup = 1;
                    break;
                }
            }

            if (!dup) {
                made = 1;
                break;
            }
        }

        // failed to make new id
        if (!made) {
            spin_unlock_bh(&icmp_states_lock);
            kfree(e_new);

            return -1;
        }

        e_new->src = iph->saddr;
        e_new->dst = iph->daddr;

        e_new->new_id = new_id;
        e_new->old_id = icmph->un.echo.id;

        e_new->last_seen = ktime_get();
        
        e_new->record_next = 0;
        e_new->records[e_new->record_next].use = 1;
        e_new->records[e_new->record_next].seq = icmph->un.echo.sequence;
        e_new->records[e_new->record_next].hash = data_hash;
        e_new->record_next++;

        hash_add(icmp_states, &e_new->node, key);
    }
    spin_unlock_bh(&icmp_states_lock);


    // do you need SNAT? (LAN -> WAN)
    if (is_local_addr(ntohl(iph->saddr)) && !is_local_addr(ntohl(iph->daddr))) {
        iph->saddr = inet_select_addr(state->out, 0, RT_SCOPE_UNIVERSE);
        ip_send_check(iph);
    }

    csum_replace2(&icmph->checksum, icmph->un.echo.id, new_id);
    icmph->un.echo.id = new_id;

    return 0;
}

static int icmp_echo_inbound_handler(struct sk_buff *skb, struct iphdr *iph, struct icmphdr *icmph) {
    struct icmp_state_entry *entry = NULL;
    int key = (int)(ntohl(iph->saddr));

    u8 *data = skb->data+sizeof(*icmph)+(iph->ihl*4);
    unsigned int data_len = skb->len-(sizeof(*icmph)+(iph->ihl*4));

    u64 data_hash = xxh64(data, data_len, 0); 
    ktime_t now = ktime_get();

    spin_lock_bh(&icmp_states_lock);

    int ret = -1;
    hash_for_each_possible(icmp_states, entry, node, key) {
        if (entry->dst == iph->saddr && entry->new_id == icmph->un.echo.id) {            
            int correct = 0;
            for (int i = 0; i < ICMP_ECHO_RECORD_MAX; i++) {
                if (!entry->records[i].use) {
                    continue;
                }
                
                if (entry->records[i].seq == icmph->un.echo.sequence && entry->records[i].hash == data_hash) {
                    correct = 1;
                    break;
                }
            }

            if (!correct) {
                ret = -1;
                break;
            }
            
            entry->last_seen = now;
            
            csum_replace2(&icmph->checksum, icmph->un.echo.id, entry->old_id);
            icmph->un.echo.id = entry->old_id;
            
            iph->daddr = entry->src;
            ip_send_check(iph);
            
            ret = 0;

            break;
        }
    }

    spin_unlock_bh(&icmp_states_lock);
    return ret;
}

// way definition: 0 = inbound, 1 = outbound
int icmp_handler(int way, struct sk_buff *skb, const struct nf_hook_state *state) {
    struct iphdr *iph = (struct iphdr *)skb->data;
    if (iph->ihl < 5 || ntohs(iph->tot_len) < iph->ihl*4+sizeof(struct icmphdr) || ntohs(iph->tot_len) > skb->len) {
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

void init_icmp(void) {
    schedule_delayed_work(&icmp_timeout_work, ICMP_TIMEOUT_INTERVAL);
}

void deinit_icmp(void) {
    cancel_delayed_work_sync(&icmp_timeout_work);
    spin_lock_bh(&icmp_states_lock);

    struct hlist_node *tmp; // next node's address
    struct icmp_state_entry *e; // current node address
    
    unsigned int i;
    hash_for_each_safe(icmp_states, i, tmp, e, node) {
        hash_del(&e->node);
        kfree(e);
    }

    spin_unlock_bh(&icmp_states_lock);
}

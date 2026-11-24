#include <linux/workqueue.h>
#include <linux/ktime.h>
#include <linux/jiffies.h>

#include "udp.h"
#include "icmp.h"
#include "state.h"

#define MULTI_TIMEOUT_INTERVAL 5*HZ // 5 second

static void multi_timeout_worker(struct work_struct *);
static DECLARE_DELAYED_WORK(multi_timeout_work, multi_timeout_worker);

static void multi_timeout_worker(struct work_struct *w) {
    ktime_t now = ktime_get();

    udp_timeout_handler(now);
    icmp_timeout_handler(now);

    schedule_delayed_work(&multi_timeout_work, MULTI_TIMEOUT_INTERVAL);
}

void init_multi_timeout_worker(void) {
    schedule_delayed_work(&multi_timeout_work, MULTI_TIMEOUT_INTERVAL);
}

void deinit_multi_timeout_worker(void) {
    cancel_delayed_work_sync(&multi_timeout_work);
    
    deinit_udp();
    deinit_icmp();
}

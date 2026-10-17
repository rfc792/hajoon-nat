#include <linux/types.h>

#include "utils.h"

int is_local_addr(u32 addr) {
    // 10.0.0.0/8
    if ((addr & 0xff000000U) == 0x0a000000U) {
        return 1;
    }

    // 172.16.0.0/12
    if ((addr & 0xfff00000U) == 0xac100000U) {
        return 1;
    }

    // 192.168.0.0/16
    if ((addr & 0xffff0000U) == 0xc0a80000U) {
        return 1;
    }

    return 0;
}

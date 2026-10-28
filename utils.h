#ifndef UTILS_H
#define UTILS_H

#include <linux/types.h>

#define WAY_INBOUND 0
#define WAY_OUTBOUND 1

int is_local_addr(u32 addr);

#endif

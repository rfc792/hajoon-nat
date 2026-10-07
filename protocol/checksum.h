#ifndef CHECKSUM_H
#define CHECKSUM_H

#include <linux/types.h>

__be16 checksum(const u8 *, unsigned int);

#endif

#include <linux/types.h>
#include <linux/in.h>

#include "checksum.h"

__be16 checksum(const u8 *buf, unsigned int len) {
    unsigned int sum = 0;
    if (len%2 != 0) {
        sum += (buf[len-1]<<8);
    }
    
    for (int i = 0; i+1 < len; i += 2) {
        sum += (buf[i] << 8) | buf[i + 1];
    }

    while (sum >> 16) {
        sum = (sum&0xFFFF)+(sum >> 16);
    }

    return htons((u16)~sum);
}

obj-m += hajoon_nat.o

hajoon_nat-objs := main.o protocol/icmp.o protocol/checksum.o

KDIR := /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

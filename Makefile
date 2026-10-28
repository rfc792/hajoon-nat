obj-m += hajoon_nat.o

hajoon_nat-objs := main.o utils.o protocol/icmp.o protocol/udp.o protocol/state.o

KDIR := /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

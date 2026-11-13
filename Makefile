# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Netflix, Inc.

BINS = lacp-neighbord lacp-takeoverd lacp-watchdogd
NETWORKD ?= dbus

INCLUDES = -Iinclude
CFLAGS += -Wall -std=gnu23 -g $(INCLUDES)

all: $(BINS)

bmc: lacp-neighbord lacp-takeoverd

host: lacp-watchdogd

lacp-neighbord: bmc/lacp-neighbord.c
	$(CC) $(CFLAGS) -o $@ bmc/lacp-neighbord.c $(LDFLAGS)

lacp-takeoverd: bmc/lacp-takeoverd.c common/netlink.c bmc/networkd-$(NETWORKD).c include/lacp-pdu.h include/lacp-watchdog.h include/netlink.h include/networkd.h
	$(CC) $(CFLAGS) -o $@ bmc/lacp-takeoverd.c common/netlink.c bmc/networkd-$(NETWORKD).c $(LDFLAGS) -lsystemd

lacp-watchdogd: host/lacp-watchdogd.c common/netlink.c include/lacp-watchdog.h include/netlink.h
	$(CC) $(CFLAGS) -o $@ host/lacp-watchdogd.c common/netlink.c $(LDFLAGS)

clean:
	rm -f $(BINS)

.PHONY: all bmc host clean

/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Netflix, Inc.
 */

#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>

#ifdef __linux__
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#else
#include <netlink/netlink.h>
#include <netlink/netlink_route.h>
#endif

#include <net/if.h>
#ifndef __linux__
#include <net/ethernet.h>
#include <net/if_lagg.h>
#endif

#include <netinet/in.h>
#include <netinet/in_systm.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>

#include <arpa/inet.h>
#include <err.h>
#include <errno.h>
#include <getopt.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "lacp-watchdog.h"
#include "netlink.h"

/* Default watchdog reset period. */
#define	RESET_PERIOD_SEC	(DEF_WATCHDOG_TIMO_SEC / 4)

/* Maximum amount of time to wait for a gateway or BMC response. */
#define	RECV_TIMO_USEC		(RESET_PERIOD_SEC * 1000000 / 2)

#define	dbgprintf(...)	do { if (DEBUG) printf(__VA_ARGS__); } while (0)

static bool DEBUG;

[[noreturn]] static void
usage()
{
	fprintf(stderr, "Usage: lacp-watchdogd -a ADDR -i IFACE [OPTIONS]\n"
	    "Send watchdog resets to lacp-takeoverd on the BMC\n\n"
	    "OPTIONS:\n"
	    "  -a ADDR \t\t BMC watchdog address\n"
	    "  -h \t\t\t Display this help message\n"
	    "  -i IFACE \t\t LACP interface\n"
	    "  -p PORT \t\t BMC watchdog port (%hu)\n"
	    "  -r PERIOD \t\t Watchdog reset period (%us)\n"
	    "  -t TIMEOUT \t\t BMC watchdog expiration timeout\n"
	    "  -v \t\t\t Enable verbose logging\n",
	    DEF_WATCHDOG_PORT, RESET_PERIOD_SEC);
	exit(EXIT_FAILURE);
}

static uint16_t
cksum(const void *buf, size_t len)
{
	const uint16_t *p = buf;
	uint32_t sum = 0;

	for (; len > 1; len -= 2)
		sum += *p++;
	sum = (sum >> 16) + (sum & 0xffff);
	sum += sum >> 16;
	return ~sum;
}

#ifdef __linux__
#define	LACP_STATE_ACTIVE	0x01
#define	LACP_STATE_COLLECTING	0x10
#define	LACP_STATE_DISTRIBUTING	0x20

static bool
lacp_active(int fd [[maybe_unused]], const char *ifname)
{
	const unsigned int flags = LACP_STATE_ACTIVE | LACP_STATE_COLLECTING |
	    LACP_STATE_DISTRIBUTING;
	char path[256], slaves[256], *s;
	unsigned int state;
	bool active = false;
	FILE *f;

	snprintf(path, sizeof(path), "/sys/class/net/%s/bonding/slaves", ifname);
	if ((f = fopen(path, "r")) == NULL)
		return false;
	if (fgets(slaves, sizeof(slaves), f) == NULL)
		slaves[0] = '\0';
	fclose(f);

	for (s = strtok(slaves, " \n"); s != NULL && !active;
	    s = strtok(NULL, " \n")) {
		snprintf(path, sizeof(path),
		    "/sys/class/net/%s/bonding_slave/ad_actor_oper_port_state", s);
		if ((f = fopen(path, "r")) == NULL)
			continue;
		active = fscanf(f, "%u", &state) == 1 && (state & flags) == flags;
		fclose(f);
	}
	return active;
}
#else
static bool
lacp_active(int fd, const char *ifname)
{
	const int flags = LAGG_PORT_ACTIVE | LAGG_PORT_COLLECTING |
	    LAGG_PORT_DISTRIBUTING;
	struct lagg_reqport rp[LAGG_MAX_PORTS];
	struct lagg_reqall ra = { .ra_size = sizeof(rp), .ra_port = rp };

	strlcpy(ra.ra_ifname, ifname, sizeof(ra.ra_ifname));
	if (ioctl(fd, SIOCGLAGG, &ra) < 0 || ra.ra_proto != LAGG_PROTO_LACP)
		return false;
	for (int i = 0; i < ra.ra_ports; i++)
		if ((rp[i].rp_flags & flags) == flags)
			return true;
	return false;
}
#endif

static bool
gateway_reachable(int fd, int nlfd, const char *ifname, uint16_t seq)
{
	struct sockaddr_in dst = { .sin_family = AF_INET };
	struct icmp req = { .icmp_type = ICMP_ECHO }, *icmp;
	alignas(struct ip) unsigned char buf[512];
	struct addr *gw;
	struct ip *ip;
	ssize_t n;

	if (gateways(nlfd, AF_INET, ifname, &gw) < 1) {
		dbgprintf("no default gateway found\n");
		free(gw);
		return false;
	}

	memcpy(&dst.sin_addr, gw[0].data, sizeof(dst.sin_addr));
	free(gw);

	req.icmp_id = htons(getpid());
	req.icmp_seq = htons(seq);
	req.icmp_cksum = cksum(&req, ICMP_MINLEN);
	if (connect(fd, (struct sockaddr *)&dst, sizeof(dst)) < 0 ||
	    send(fd, &req, ICMP_MINLEN, 0) != ICMP_MINLEN)
		return false;

	for (;;) {
		n = recv(fd, buf, sizeof(buf), 0);
		if (n <= 0)
			return false;
		ip = (struct ip *)buf;
		icmp = (struct icmp *)(buf + ip->ip_hl * 4);
		if (n >= (unsigned char *)icmp + ICMP_MINLEN - buf &&
		    icmp->icmp_type == ICMP_ECHOREPLY &&
		    icmp->icmp_id == req.icmp_id &&
		    icmp->icmp_seq == req.icmp_seq)
			return true;
	}
}

/*
 * Send a request and store the timeout from the BMC's ACK in @timeout if
 * non-NULL. The timeout is stored at request-time, meaning that the previous
 * timeout will be reported in a SET_TIMEOUT request.
 */
static int
request(int wfd, const struct watchdog_msg *req, size_t len, uint32_t *timeout)
{
	union {
		struct watchdog_msg wm;
		uint8_t buf[sizeof(struct watchdog_msg) + sizeof(uint32_t)];
	} ack;
	ssize_t n;

	if (send(wfd, req, len, 0) != len) {
		dbgprintf("send(%s): %s\n", wm_op_str(req->wm_op),
		    strerror(errno));
		return -1;
	}

	do {
		n = recv(wfd, &ack, sizeof(ack), 0);
		if (n < 0) {
			dbgprintf("no ACK for %s: %s\n", wm_op_str(req->wm_op),
			    strerror(errno));
			return -1;
		}
	} while (n != sizeof(ack) || ack.wm.wm_op != ACK ||
	    ntohl(ack.wm.wm_len) != sizeof(uint32_t));

	if (timeout != NULL) {
		memcpy(timeout, ack.wm.wm_data, sizeof(*timeout));
		*timeout = ntohl(*timeout);
	}
	return 0;
}

static int
send_reset(int wfd, uint32_t *bmc_timeout)
{
	struct watchdog_msg msg = { .wm_op = RESET };

	return request(wfd, &msg, sizeof(msg), bmc_timeout);
}

static int
send_timeout(int wfd, uint32_t timeout, uint32_t *prev_timeout)
{
	union {
		struct watchdog_msg wm;
		uint8_t buf[sizeof(struct watchdog_msg) + sizeof(uint32_t)];
	} msg = {
		.wm.wm_op = SET_TIMEOUT,
		.wm.wm_len = htonl(sizeof(timeout)),
	};

	timeout = htonl(timeout);
	memcpy(msg.wm.wm_data, &timeout, sizeof(timeout));
	return request(wfd, &msg.wm, sizeof(msg), prev_timeout);
}

int
main(int argc, char *argv[])
{
	struct sockaddr_in waddr = {
		.sin_family = AF_INET,
		.sin_port = htons(DEF_WATCHDOG_PORT),
	};
	struct timeval tv = { .tv_usec = RECV_TIMO_USEC };
	unsigned int period = RESET_PERIOD_SEC;
	int opt, r, wfd, pfd, nlfd;
	uint32_t bmc_timeout = 0;
	uint32_t timeout = 0;
	uint16_t seq = 0;
	const char *watchdog_addr = NULL;
	const char *lacp_ifname = NULL;

	setlinebuf(stdout);

	while ((opt = getopt(argc, argv, ":a:hi:p:r:t:v")) != -1) {
		switch (opt) {
		case 'a':
			watchdog_addr = optarg;
			break;
		case 'v':
			DEBUG = true;
			break;
		case 'h':
			usage();
		case 'i':
			lacp_ifname = optarg;
			break;
		case 'p':
			errno = 0;
			waddr.sin_port = htons(strtoul(optarg, NULL, 0));
			if (errno != 0)
				err(EXIT_FAILURE, "invalid port: %s", optarg);
			break;
		case 'r':
			errno = 0;
			period = strtoul(optarg, NULL, 0);
			if (errno != 0 || period == 0)
				err(EXIT_FAILURE, "invalid period: %s", optarg);
			break;
		case 't':
			errno = 0;
			timeout = strtoul(optarg, NULL, 0);
			if (errno != 0)
				err(EXIT_FAILURE, "invalid timeout: %s", optarg);
			break;
		case ':':
			warnx("missing argument for option -%c", optopt);
			usage();
		case '?':
			warnx("unknown option: -%c", optopt);
			/* FALLTHROUGH */
		default:
			usage();
		}
	}

	if (watchdog_addr == NULL) {
		warnx("no BMC watchdog address specified");
		usage();
	}

	if (lacp_ifname == NULL) {
		warnx("no LACP interface specified");
		usage();
	}

	nlfd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	if (nlfd < 0)
		err(EXIT_FAILURE, "socket(NETLINK_ROUTE)");

	pfd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	if (pfd < 0)
		err(EXIT_FAILURE, "socket(ICMP)");
	if (setsockopt(pfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0)
		err(EXIT_FAILURE, "setsockopt(SO_RCVTIMEO)");

	r = inet_pton(AF_INET, watchdog_addr, &waddr.sin_addr);
	if (r == 0)
		errx(EXIT_FAILURE, "invalid address string: %s", watchdog_addr);
	else if (r < 0)
		err(EXIT_FAILURE, "inet_pton");

	wfd = socket(AF_INET, SOCK_DGRAM, 0);
	if (wfd < 0)
		err(EXIT_FAILURE, "socket");
	if (setsockopt(wfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0)
		err(EXIT_FAILURE, "setsockopt(SO_RCVTIMEO)");
	if (connect(wfd, (struct sockaddr *)&waddr, sizeof(waddr)) < 0)
		err(EXIT_FAILURE, "connect");

	for (;;) {
		if (timeout != 0 &&
		    bmc_timeout != timeout &&
		    send_timeout(wfd, timeout, NULL) == 0)
			bmc_timeout = timeout;
		if (lacp_active(pfd, lacp_ifname) ||
		    gateway_reachable(pfd, nlfd, lacp_ifname, seq++)) {
			send_reset(wfd, &bmc_timeout);
			dbgprintf("sent watchdog reset\n");
		} else {
			dbgprintf("no active LACP ports and gateway unreachable, "
			    "skipping reset\n");
		}
		sleep(period);
	}
}

/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Netflix, Inc.
 */

#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/timerfd.h>

#include <arpa/inet.h>
#include <err.h>
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <signal.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "lacp-pdu.h"
#include "lacp-watchdog.h"
#include "netlink.h"
#include "networkd.h"

/* Runtime systemd-networkd configuration directory. */
#define	RUN_DIR			"/run/systemd/network"

/* Name of the runtime drop-ins written during takeover. */
#define	DROPIN			"99-lacp-takeover.conf"

/* Time to wait for systemd-networkd to configure a link. */
#define	SETTLE_TIMEOUT_MS	5000

static const char *NCSI_IFNAME = "eth1";
static const char *BOND_IFNAME = "bond0";
static int VERBOSITY;

#define	dbgprintf(...)	do { if (VERBOSITY > 0) printf(__VA_ARGS__); } while (0)

enum lacp_partner {
	PARTNER_HOST,
	PARTNER_BMC,
	PARTNER_NONE,
};

static const char *
lacp_partner_str(enum lacp_partner partner) {
	switch (partner) {
	case PARTNER_HOST:
		return "host";
	case PARTNER_BMC:
		return "bmc";
	case PARTNER_NONE:
		return "none";
	default:
		return "unknown";
	}
}

[[noreturn]] static void
usage()
{
	fprintf(stderr, "Usage: lacp-takeoverd [OPTIONS]\n"
	    "Take over LACP channel upon host inactivity\n\n"
	    "OPTIONS:\n"
	    "  -b BOND_IFNAME \t LACP bond interface name (%s)\n"
	    "  -h \t\t\t Display this help message\n"
	    "  -i NCSI_IFNAME \t NCSI interface name (%s)\n"
	    "  -l ADDR \t\t Host watchdog listen address (%s)\n"
	    "  -p PORT \t\t Host watchdog listen port (%hu)\n"
	    "  -t TIMEOUT \t\t Host watchdog expiration timeout (%us)\n"
	    "  -v \t\t\t Enable verbose logging\n",
	    BOND_IFNAME, NCSI_IFNAME, DEF_WATCHDOG_ADDR, DEF_WATCHDOG_PORT,
	    DEF_WATCHDOG_TIMO_SEC);
	exit(EXIT_FAILURE);
}

static long long
now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

static bool
enslaved(void)
{
	char path[PATH_MAX], target[PATH_MAX];
	const char *name;
	ssize_t len;

	snprintf(path, sizeof(path), "/sys/class/net/%s/master", NCSI_IFNAME);
	len = readlink(path, target, sizeof(target) - 1);
	if (len < 0) {
		if (errno != ENOENT)
			warn("readlink(%s)", path);
		return false;
	}
	target[len] = '\0';
	name = strrchr(target, '/');
	return strcmp(name ? name + 1 : target, BOND_IFNAME) == 0;
}

/* Returns 1 once systemd-networkd configured the links, 0 if not yet, -1 on failure. */
static int
networkd_configured(void)
{
	const char *ifnames[] = { NCSI_IFNAME, BOND_IFNAME };
	size_t n_ifs = sizeof(ifnames) / sizeof(ifnames[0]);
	char *state;
	int r = 1;

	for (int i = 0; i < n_ifs && r == 1; i++) {
		state = networkd_link_state(ifnames[i]);
		if (strcmp(state, "pending") == 0 ||
		    strcmp(state, "initialized") == 0 ||
		    strcmp(state, "configuring") == 0) {
			r = 0;
		} else if (strcmp(state, "configured") != 0 &&
		    strcmp(state, "unmanaged") != 0) {
			warnx("%s is %s after configuration", ifnames[i], state);
			r = -1;
		}
		free(state);
	}

	return r;
}

/*
 * Wait for systemd-networkd to apply a reload, returning 0 once both links are
 * configured and eth1's enslavement matches want, or -1 on failure.
 */
static int
wait_configured(bool want)
{
	long long deadline = now_ms() + SETTLE_TIMEOUT_MS;
	int r;

	while ((r = networkd_configured()) == 0 || enslaved() != want) {
		if (r < 0)
			return -1;
		if (now_ms() >= deadline) {
			warnx("timed out waiting for systemd-networkd");
			return -1;
		}
		usleep(100 * 1000);
	}
	return 0;
}

static int
if_dropin_dir(const char *ifname, char *dir, size_t dirlen)
{
	const char *name;
	char *filename;
	int r = 0;

	filename = networkd_link_network_file(ifname);
	if (filename == NULL) {
		warnx("%s has no systemd-networkd network file", ifname);
		return -1;
	}

	name = strrchr(filename, '/');
	name = name ? name + 1 : filename;
	if (snprintf(dir, dirlen, "%s/%s.d", RUN_DIR, name) >= dirlen) {
		warnx("drop-in directory path too long: %s/%s.d", RUN_DIR, name);
		r = -1;
	}

	free(filename);
	return r;
}

static FILE *
open_dropin(const char *dir, const char *name)
{
	char path[PATH_MAX];
	FILE *f;

	if (mkdir(dir, 0755) && errno != EEXIST) {
		warn("mkdir(%s)", dir);
		return NULL;
	}

	if (snprintf(path, sizeof(path), "%s/%s", dir, name) >= sizeof(path)) {
		warnx("drop-in path too long: %s/%s", dir, name);
		return NULL;
	}

	f = fopen(path, "w");
	if (f == NULL)
		warn("fopen(%s)", path);
	return f;
}

static void
remove_dropin(const char *dir)
{
	char path[PATH_MAX];

	if (snprintf(path, sizeof(path), "%s/%s", dir, DROPIN) >= sizeof(path))
		return;
	(void)unlink(path);
	(void)rmdir(dir);
}

static const unsigned char *
get_mac(int nlfd, const char *ifname)
{
	static struct ifreq ifr;

	strncpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name) - 1);
	if (ioctl(nlfd, SIOCGIFHWADDR, &ifr) < 0)
		err(EXIT_FAILURE, "ioctl(SIOCGIFHWADDR, %s)", ifname);
	return (unsigned char *)ifr.ifr_hwaddr.sa_data;
}

static const char *
fmt_mac(const unsigned char *mac)
{
	static char mac_str[18];

	snprintf(mac_str, sizeof(mac_str), "%02X:%02X:%02X:%02X:%02X:%02X",
	    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
	return mac_str;
}

static int
write_bond_dropin(const char *dir, const unsigned char *mac,
    struct addr *addr, int naddr, struct addr *gw, int ngw)
{
	FILE *f;
	int i;
	char ip[INET6_ADDRSTRLEN];

	f = open_dropin(dir, DROPIN);
	if (f == NULL)
		return -1;
	fprintf(f, "[Link]\nMACAddress=%s\n", fmt_mac(mac));
	for (i = 0; i < naddr; i++) {
		fprintf(f, "\n[Address]\nAddress=%s/%d\n", inet_ntop(addr[i].family,
		    addr[i].data, ip, sizeof(ip)), addr[i].prefix);
	}
	for (i = 0; i < ngw; i++) {
		fprintf(f, "\n[Route]\nGateway=%s\nMetric=%d\n", inet_ntop(gw[i].family,
		    gw[i].data, ip, sizeof(ip)), gw[i].metric);
	}
	fclose(f);
	return 0;
}

static int
takeover(int nlfd)
{
	FILE *f;
	struct addr *addr = NULL, *gw = NULL;
	int naddr, ngw, ret = -1;
	char bdir[PATH_MAX], ndir[PATH_MAX];
	const unsigned char *mac;

	naddr = addrs(NCSI_IFNAME, &addr);
	ngw = gateways(nlfd, AF_UNSPEC, NCSI_IFNAME, &gw);
	if (naddr < 0 || ngw < 0)
		goto out;
	dbgprintf("taking over: enslaving %s to %s with %d addresses and %d gateways\n",
	    NCSI_IFNAME, BOND_IFNAME, naddr, ngw);

	mac = get_mac(nlfd, NCSI_IFNAME);

	if (if_dropin_dir(BOND_IFNAME, bdir, sizeof(bdir)) ||
	    write_bond_dropin(bdir, mac, addr, naddr, gw, ngw))
		goto out;

	if (if_dropin_dir(NCSI_IFNAME, ndir, sizeof(ndir)))
		goto out;
	f = open_dropin(ndir, DROPIN);
	if (f == NULL)
		goto out;
	fprintf(f, "[Network]\nBond=%s\nAddress=\nGateway=\nDHCP=no\n"
	    "IPv6AcceptRA=no\n", BOND_IFNAME);
	fclose(f);

	/*
	 * Set the bond MAC before systemd-networkd enslaves, otherwise the
	 * kernel keeps the old MAC as the LACP system ID.
	 */
	if (set_mac(nlfd, BOND_IFNAME, mac) < 0)
		goto out;

	if (networkd_reload() == 0 && wait_configured(true) == 0) {
		printf("took over LACP on %s\n", NCSI_IFNAME);
		ret = 0;
	}
out:
	if (ret < 0)
		warnx("failed to take over LACP");
	free(addr);
	free(gw);
	return ret;
}

/* Remove the drop-ins and wait for eth1 to leave the bond. */
static int
release(bool reconfigure)
{
	char dir[PATH_MAX];

	if (if_dropin_dir(NCSI_IFNAME, dir, sizeof(dir)))
		return -1;
	remove_dropin(dir);
	if (if_dropin_dir(BOND_IFNAME, dir, sizeof(dir)))
		return -1;
	remove_dropin(dir);

	if (networkd_reload() < 0)
		return -1;
	if (reconfigure && (networkd_reconfigure_link(NCSI_IFNAME) < 0 ||
	    networkd_reconfigure_link(BOND_IFNAME) < 0))
		return -1;
	return wait_configured(false);
}

static int
handback(void)
{
	dbgprintf("handing back: releasing %s from %s\n", NCSI_IFNAME,
	    BOND_IFNAME);
	if (release(false) < 0) {
		warnx("failed to hand back LACP");
		return -1;
	}
	printf("LACP bundle restored to the host\n");
	return 0;
}

static int
reset(void)
{
	warnx("restoring %s to its systemd-networkd configuration",
	    NCSI_IFNAME);
	if (release(true) < 0)
		return -1;
	printf("LACP bundle restored to the host\n");
	return 0;
}

static enum lacp_partner
get_switch_partner(int nlfd, const struct lacp_frame *frame)
{
	const unsigned char *bmc_mac;

	/*
	 * eth1's backing MAC can change at any time depending on the polarity
	 * of the NCSI_MUX_SEL SGPIO. Do not cache eth1's address.
	 */
	bmc_mac = get_mac(nlfd, NCSI_IFNAME);

	if ((frame->actor.state & LACP_STATE_DEFAULTED) != 0)
		return PARTNER_NONE;
	if (memcmp(frame->partner.sys_mac, bmc_mac, ETH_ALEN) == 0)
		return PARTNER_BMC;
	return PARTNER_HOST;
}

static int
read_lacp_pdu(int nlfd, int lfd, enum lacp_partner *partner)
{
	struct lacp_frame frame;
	ssize_t n;

	/* Enslaving bounces eth1, which reports ENETDOWN once. */
	n = recv(lfd, &frame, sizeof(frame), 0);
	if (n < 0) {
		if (errno != ENETDOWN)
			warn("recv(%s)", NCSI_IFNAME);
		return -1;
	}
	if (n < sizeof(frame)) {
		dbgprintf("ignoring short frame (%zd bytes)\n", n);
		return -1;
	}

	if (frame.actor.tlv_type != LACP_TLV_ACTOR ||
	    frame.actor.tlv_len != sizeof(frame.actor) ||
	    frame.partner.tlv_type != LACP_TLV_PARTNER ||
	    frame.partner.tlv_len != sizeof(frame.partner)) {
		dbgprintf("ignoring malformed LACPDU\n");
		return -1;
	}

	*partner = get_switch_partner(nlfd, &frame);
	dbgprintf("LACPDU: partner %s (%s)\n",
		fmt_mac(frame.partner.sys_mac), lacp_partner_str(*partner));
	return 0;
}

/* Open a socket on eth1 that receives only incoming LACPDUs. */
static int
setup_lacp_socket(void)
{
	/* Filter for IEEE 802.3 Slow - LACP keepalive. */
	struct sock_filter code[] = {
		BPF_STMT(BPF_LD | BPF_H | BPF_ABS, offsetof(struct ethhdr, h_proto)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_SLOW, 0, 3),
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, sizeof(struct ethhdr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1 /* LACP */, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, sizeof(struct lacp_frame)),
		BPF_STMT(BPF_RET | BPF_K, 0),
	};
	struct sock_fprog prog = {
		.len = sizeof(code) / sizeof(code[0]),
		.filter = code,
	};
	struct sockaddr_ll sll = {
		.sll_family = AF_PACKET,
		/*
		 * ETH_P_ALL lets us see frames before the bond consumes them,
		 * so we get LACPDUs after takeover.
		 */
		.sll_protocol = htons(ETH_P_ALL),
	};
	struct packet_mreq mr = {
		.mr_type = PACKET_MR_MULTICAST,
		.mr_alen = ETH_ALEN,
		.mr_address = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x02 },
	};
	int fd, y = 1;

	sll.sll_ifindex = mr.mr_ifindex = if_nametoindex(NCSI_IFNAME);
	if (sll.sll_ifindex == 0)
		err(EXIT_FAILURE, "if_nametoindex(%s)", NCSI_IFNAME);

	/*
	 * Protocol 0 keeps the socket off the receive path until bind(), so no
	 * frame is queued before the filter is attached.
	 */
	fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK, 0);
	if (fd < 0)
		err(EXIT_FAILURE, "socket(AF_PACKET)");

	if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog,
	    sizeof(prog)) < 0)
		err(EXIT_FAILURE, "setsockopt(SO_ATTACH_FILTER)");

	if (setsockopt(fd, SOL_PACKET, PACKET_IGNORE_OUTGOING, &y,
	    sizeof(y)) < 0)
		err(EXIT_FAILURE, "setsockopt(PACKET_IGNORE_OUTGOING)");

	/* Receive LACPDUs even when the NIC filters multicast. */
	if (setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr,
	    sizeof(mr)) < 0) {
		err(EXIT_FAILURE, "setsockopt(PACKET_ADD_MEMBERSHIP, %s)",
		    NCSI_IFNAME);
	}

	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0)
		err(EXIT_FAILURE, "bind(%s)", NCSI_IFNAME);

	return fd;
}

static int
setup_watchdog_socket(struct sockaddr_in *addr)
{
	int wfd, y = 1;

	wfd = socket(AF_INET, SOCK_DGRAM, 0);
	if (wfd < 0)
		err(EXIT_FAILURE, "socket");

	/* The watchdog address may not be configured yet at boot. */
	if (setsockopt(wfd, IPPROTO_IP, IP_FREEBIND, &y, sizeof(y)) < 0)
		err(EXIT_FAILURE, "setsockopt(IP_FREEBIND)");

	if (bind(wfd, (struct sockaddr *)addr, sizeof(*addr)) < 0)
		err(EXIT_FAILURE, "bind");

	return wfd;
}

/* Handle a watchdog request and ACK it with the current timeout. */
static void
handle_watchdog_msg(int wfd, int tfd, struct itimerspec *its, bool *host_active)
{
	union {
		struct watchdog_msg wm;
		uint8_t buf[sizeof(struct watchdog_msg) + sizeof(uint32_t)];
	} msg;
	struct sockaddr_in from;
	socklen_t fromlen = sizeof(from);
	ssize_t n;
	uint32_t timeout, prev_timeout;

	n = recvfrom(wfd, &msg, sizeof(msg), MSG_TRUNC,
	    (struct sockaddr *)&from, &fromlen);
	if (n < 0) {
		warn("recvfrom");
		return;
	}
	if (n < sizeof(msg.wm)) {
		warnx("short watchdog message (%zd bytes)", n);
		return;
	}

	n -= sizeof(msg.wm);
	if (!wm_op_len_verify(msg.wm.wm_op, ntohl(msg.wm.wm_len)) ||
	    n != ntohl(msg.wm.wm_len)) {
		warnx("unexpected payload size for op %s: %zd",
		      wm_op_str(msg.wm.wm_op), n);
		return;
	}

	/* The ACK carries the timeout from before this request. */
	prev_timeout = htonl(its->it_value.tv_sec);
	switch (msg.wm.wm_op) {
	case RESET:
		*host_active = true;
		if (its->it_value.tv_sec == 0)
			its->it_value.tv_sec = DEF_WATCHDOG_TIMO_SEC;
		if (timerfd_settime(tfd, 0, its, NULL) < 0)
			err(EXIT_FAILURE, "timerfd_settime");
		dbgprintf("watchdog reset (timeout %lds)\n",
		    (long)its->it_value.tv_sec);
		break;
	case SET_TIMEOUT:
		memcpy(&timeout, msg.wm.wm_data, sizeof(timeout));
		its->it_value.tv_sec = ntohl(timeout);
		dbgprintf("watchdog timeout set to %lds\n",
		    (long)its->it_value.tv_sec);
		if (its->it_value.tv_sec != 0) {
			if (*host_active && timerfd_settime(tfd, 0, its, NULL) < 0)
				err(EXIT_FAILURE, "timerfd_settime");
			break;
		}
		/* FALLTHROUGH */
	case DISABLE:
		/* Fall back to LACP partner detection alone. */
		*host_active = false;
		if (timerfd_settime(tfd, 0, &(struct itimerspec){ }, NULL) < 0)
			err(EXIT_FAILURE, "timerfd_settime");
		dbgprintf("watchdog disabled\n");
		break;
	case ACK:
		return;
	default:
		warnx("invalid watchdog op code: %hhu", msg.wm.wm_op);
		return;
	}

	msg.wm.wm_op = ACK;
	msg.wm.wm_len = htonl(sizeof(prev_timeout));
	memcpy(msg.wm.wm_data, &prev_timeout, sizeof(prev_timeout));
	if (sendto(wfd, &msg, sizeof(msg), 0, (struct sockaddr *)&from,
	    fromlen) < 0)
		warn("sendto(%s)", inet_ntoa(from.sin_addr));
}

int
main(int argc, char *argv[])
{
	struct epoll_event ev = { .events = EPOLLIN };
	struct itimerspec its = { .it_value.tv_sec = DEF_WATCHDOG_TIMO_SEC };
	struct sockaddr_in waddr = {
		.sin_family = AF_INET,
		.sin_port = htons(DEF_WATCHDOG_PORT),
	};
	sigset_t mask;
	enum lacp_partner partner = PARTNER_HOST;
	int efd, lfd, nlfd, opt, r, sfd, tfd, wfd;
	const char *watchdog_addr = DEF_WATCHDOG_ADDR;
	bool host_active;

	setlinebuf(stdout);

	while ((opt = getopt(argc, argv, ":b:hi:l:p:t:v")) != -1) {
		switch (opt) {
		case 'b':
			if (strlen(optarg) >= IFNAMSIZ) {
				errx(EXIT_FAILURE,
				     "invalid bond interface name: %s", optarg);
			}
			BOND_IFNAME = optarg;
			break;
		case 'v':
			++VERBOSITY;
			break;
		case 'h':
			usage();
		case 'i':
			if (strlen(optarg) >= IFNAMSIZ) {
				errx(EXIT_FAILURE,
				     "invalid NCSI interface name: %s", optarg);
			}
			NCSI_IFNAME = optarg;
			break;
		case 'l':
			watchdog_addr = optarg;
			break;
		case 'p':
			errno = 0;
			waddr.sin_port = htons(strtoul(optarg, NULL, 0));
			if (errno != 0)
				err(EXIT_FAILURE, "invalid port: %s", optarg);
			break;
		case 't':
			errno = 0;
			its.it_value.tv_sec = strtol(optarg, NULL, 0);
			if (errno != 0 || its.it_value.tv_sec < 0)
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

	nlfd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	if (nlfd < 0)
		err(EXIT_FAILURE, "socket(AF_NETLINK)");

	if (networkd_init() < 0)
		errx(EXIT_FAILURE, "failed to connect to systemd-networkd");

	/*
	 * Disable watchdog on startup if a timeout of zero is passed.
	 * It can be enabled by sending a RESET.
	 */
	host_active = its.it_value.tv_sec != 0;

	if (enslaved()) {
		warnx("started with %s enslaved to %s", NCSI_IFNAME,
		    BOND_IFNAME);
		if (reset() < 0)
			errx(EXIT_FAILURE, "failed to restore %s", NCSI_IFNAME);
	}

	efd = epoll_create1(0);
	if (efd < 0)
		err(EXIT_FAILURE, "epoll_create1");

	/* Wake up on LACPDU delivery. */
	lfd = setup_lacp_socket();
	ev.data.fd = lfd;
	if (epoll_ctl(efd, EPOLL_CTL_ADD, lfd, &ev))
		err(EXIT_FAILURE, "epoll_ctl(lacp)");

	/* Wake up on watchdog events. */
	r = inet_pton(AF_INET, watchdog_addr, &waddr.sin_addr);
	if (r == 0)
		errx(EXIT_FAILURE, "invalid address string: %s", watchdog_addr);
	else if (r < 0)
		err(EXIT_FAILURE, "inet_pton");
	wfd = setup_watchdog_socket(&waddr);
	ev.data.fd = wfd;
	if (epoll_ctl(efd, EPOLL_CTL_ADD, wfd, &ev))
		err(EXIT_FAILURE, "epoll_ctl(watchdog)");

	/* Wake up on watchdog expiration. */
	tfd = timerfd_create(CLOCK_MONOTONIC, 0);
	if (tfd < 0)
		err(EXIT_FAILURE, "timerfd_create");
	if (timerfd_settime(tfd, 0, &its, NULL) < 0)
		err(EXIT_FAILURE, "timerfd_settime");
	ev.data.fd = tfd;
	if (epoll_ctl(efd, EPOLL_CTL_ADD, tfd, &ev))
		err(EXIT_FAILURE, "epoll_ctl(timerfd)");

	/* Wake up on signal. */
	sigemptyset(&mask);
	sigaddset(&mask, SIGTERM);
	sigaddset(&mask, SIGINT);
	if (sigprocmask(SIG_BLOCK, &mask, NULL))
		err(EXIT_FAILURE, "sigprocmask");
	sfd = signalfd(-1, &mask, 0);
	if (sfd < 0)
		err(EXIT_FAILURE, "signalfd");
	ev.data.fd = sfd;
	if (epoll_ctl(efd, EPOLL_CTL_ADD, sfd, &ev))
		err(EXIT_FAILURE, "epoll_ctl(signalfd)");

	dbgprintf("listening for watchdog messages on %s:%hu\n", watchdog_addr,
	    ntohs(waddr.sin_port));

	for (;;) {
		bool owned;
		int n;

		n = epoll_wait(efd, &ev, 1, -1);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			err(EXIT_FAILURE, "epoll_wait");
		}

		if (ev.data.fd == sfd) {
			dbgprintf("received signal, exiting\n");
			break;
		} else if (ev.data.fd == lfd) {
			(void)read_lacp_pdu(nlfd, lfd, &partner);
		} else if (ev.data.fd == wfd) {
			handle_watchdog_msg(wfd, tfd, &its, &host_active);
		} else if (ev.data.fd == tfd) {
			uint64_t expr;

			/* Watchdog timed out. */
			dbgprintf("watchdog expired\n");
			host_active = false;
			if (read(tfd, &expr, sizeof(expr)) < 0)
				err(EXIT_FAILURE, "read");
		}

		owned = enslaved();
		if ((partner == PARTNER_HOST || host_active) && owned) {
			if (handback() < 0 && reset() < 0)
				errx(EXIT_FAILURE, "failed to restore %s", NCSI_IFNAME);
		} else if (partner == PARTNER_NONE && !host_active && !owned) {
			if (takeover(nlfd) < 0 && reset() < 0)
				errx(EXIT_FAILURE, "failed to restore %s", NCSI_IFNAME);
		}
	}

	if (enslaved())
		warnx("exiting with LACP ownership");

	return EXIT_SUCCESS;
}

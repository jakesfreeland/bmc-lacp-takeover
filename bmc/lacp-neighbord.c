/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Netflix, Inc.
 */

#define	_GNU_SOURCE

#include <sys/epoll.h>
#include <sys/random.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/timerfd.h>

#include <arpa/inet.h>
#include <err.h>
#include <errno.h>
#include <getopt.h>
#include <ifaddrs.h>
#include <inttypes.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip6.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* First two bytes of the interface identifier of helper link-locals. */
#define	HELPER_IID0		0x4e
#define	HELPER_IID1		0x44

/* Time between synthetic NAs and NSes. */
#define	DEF_NA_INTERVAL_MS	5000

/* Time to wait for NS response from gateway. */
#define	DEF_NS_RESP_TIMEO_MS	1000

/* Failed resolutions before going idle until the network state changes. */
#define	MAX_TRIES		64

static const char *NCSI_IFNAME = "eth1";
static int VERBOSITY;

#define	dbgprintf(...)	do { if (VERBOSITY > 0) printf(__VA_ARGS__); } while (0)

enum lacp_owner {
	OWNER_BMC,
	OWNER_HOST,
};

/*
 * Neighbor discovery helper data.
 * Zeroed addresses indicate that the helper has not been configured yet.
 */
struct nd_data {
	/* Active when the host owns the LACP channel. */
	enum lacp_owner lacp_owner;

	/* Performs rtnetlink operations. */
	int nlfd;
	/* Sends neighbor discovery messages. */
	int icmp6fd;
	/* Expires on NS timeout or NA/NS interval. */
	int timerfd;
	struct timespec ns_timeout;
	struct timespec na_interval;

	/* Waiting for a gateway NA response. */
	bool waiting_for_na;
	/* Consecutive resolutions that timed out. */
	int tries;

	unsigned int ncsi_ifindex;
	unsigned char ncsi_mac[ETH_ALEN];

	/*
	 * Global address - used to access the BMC outside of the local network.
	 * Must be in the gateway's ND cache so external packets are forwarded.
	 */
	struct in6_addr ncsi_global_addr;

	/*
	 * Helper address - used when the LACP flow distribution algorithm
	 * hashes packets destined for the global address to a link that the
	 * BMC can't read from. Packets sent to this helper address will end
	 * up on a link the BMC *can* read from.
	 */
	struct in6_addr ncsi_helper_addr;

	unsigned char gw_mac[ETH_ALEN];
	struct in6_addr gw_addr;
};

[[noreturn]] static void
usage(void)
{
	fprintf(stderr, "Usage: lacp-neighbord [OPTIONS]\n"
	    "Keep the IPv6 default gateway resolved over an LACP bundle the BMC "
	    "only partially sees\n\n"
	    "OPTIONS:\n"
	    "  -h \t\t Display this help message\n"
	    "  -i NCSI_IFNAME \t NCSI interface name (%s)\n"
	    "  -n MILLISECONDS \t NA/NS interval (%d)\n"
	    "  -t MILLISECONDS \t NS timeout (%d)\n"
	    "  -v \t\t Enable verbose logging\n",
	    NCSI_IFNAME, DEF_NA_INTERVAL_MS, DEF_NS_RESP_TIMEO_MS);
	exit(EXIT_FAILURE);
}

static const char *
fmt_ipv6(const struct in6_addr *a)
{
	static char ipv6_str[INET6_ADDRSTRLEN];

	return inet_ntop(AF_INET6, a, ipv6_str, sizeof(ipv6_str));
}

static const char *
fmt_mac(const unsigned char *mac)
{
	static char mac_str[18];

	snprintf(mac_str, sizeof(mac_str), "%02X:%02X:%02X:%02X:%02X:%02X",
	    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
	return mac_str;
}

static struct timespec
ms_to_ts(long long ms)
{
	return (struct timespec){
		.tv_sec = ms / 1000,
		.tv_nsec = (ms % 1000) * 1000 * 1000,
	};
}

/*
 * lacp-neighbord's purpose is to facilitate communication between the BMC and
 * the gateway. It should only kick in when all listed conditions are met:
 * 1. The LACP channel is owned by the host.
 * 2. The NC-SI interface has a global address attached to it.
 * 3. We have a known gateway address.
 */
static bool
helper_ready(const struct nd_data *data)
{
	return data->lacp_owner == OWNER_HOST &&
	    !IN6_IS_ADDR_UNSPECIFIED(&data->ncsi_global_addr) &&
	    !IN6_IS_ADDR_UNSPECIFIED(&data->gw_addr);
}

/* A helper address has been assigned. */
static bool
helper_configured(const struct nd_data *data)
{
	return !IN6_IS_ADDR_UNSPECIFIED(&data->ncsi_helper_addr);
}

/* The gateway is resolved and NAs are being sent. */
static bool
helper_advertising(const struct nd_data *data)
{
	return helper_configured(data) && !data->waiting_for_na;
}

static bool
is_helper_lladdr(const struct in6_addr *a)
{
	return IN6_IS_ADDR_LINKLOCAL(a) && a->s6_addr[8] == HELPER_IID0 &&
	    a->s6_addr[9] == HELPER_IID1;
}

static struct rtattr *
add_rta(struct nlmsghdr *nh, int type, const void *data, int len)
{
	struct rtattr *rta = (void *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));

	rta->rta_type = type;
	rta->rta_len = RTA_LENGTH(len);
	memcpy(RTA_DATA(rta), data, len);
	nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_ALIGN(rta->rta_len);
	return rta;
}

/* Send a request and wait for its ACK, returning 0 or a negative errno. */
static int
nl_request(int nlfd, struct nlmsghdr *nh)
{
	alignas(struct nlmsghdr) char buf[4096];
	ssize_t len;

	nh->nlmsg_flags |= NLM_F_REQUEST | NLM_F_ACK;
	if (send(nlfd, nh, nh->nlmsg_len, 0) < 0)
		return -errno;

	while ((len = recv(nlfd, buf, sizeof(buf), 0)) > 0) {
		for (struct nlmsghdr *r = (void *)buf;
		     NLMSG_OK(r, len);
		     r = NLMSG_NEXT(r, len)) {
			if (r->nlmsg_type == NLMSG_ERROR)
				return ((struct nlmsgerr *)NLMSG_DATA(r))->error;
		}
	}

	return len < 0 ? -errno : 0;
}

static int
change_addr(int nlfd, int type, int ifindex, const struct in6_addr *addr,
    uint32_t flags)
{
	struct {
		struct nlmsghdr nh;
		struct ifaddrmsg ifa;
		char attrs[64];
	} req = {
		.nh = {
			.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg)),
			.nlmsg_type = type,
		},
		.ifa = {
			.ifa_family = AF_INET6,
			.ifa_prefixlen = 64,
			.ifa_index = ifindex,
		},
	};

	add_rta(&req.nh, IFA_LOCAL, addr, sizeof(*addr));
	if (flags != 0)
		add_rta(&req.nh, IFA_FLAGS, &flags, sizeof(flags));

	return nl_request(nlfd, &req.nh);
}

static struct rtattr *
find_rta(struct nlmsghdr *nh, size_t hdrlen, int type)
{
	struct rtattr *rta = (void *)((char *)NLMSG_DATA(nh) + NLMSG_ALIGN(hdrlen));
	int len = NLMSG_PAYLOAD(nh, hdrlen);

	for (; RTA_OK(rta, len); rta = RTA_NEXT(rta, len)) {
		if (rta->rta_type == type)
			return rta;
	}
	return NULL;
}

static bool
has_master(struct nlmsghdr *nh)
{
	struct rtattr *rta = find_rta(nh, sizeof(struct ifinfomsg), IFLA_MASTER);

	return rta != NULL && *(uint32_t *)RTA_DATA(rta) != 0;
}

static int
del_neigh(int nlfd, unsigned int ifindex, struct in6_addr *addr)
{
	struct {
		struct nlmsghdr nh;
		struct ndmsg ndm;
		char attrs[32];
	} req = {
		.nh = {
			.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg)),
			.nlmsg_type = RTM_DELNEIGH,
		},
		.ndm = {
			.ndm_family = AF_INET6,
			.ndm_ifindex = ifindex,
		},
	};
	int r;

	add_rta(&req.nh, NDA_DST, addr, sizeof(*addr));
	r = nl_request(nlfd, &req.nh);
	if (r < 0 && r != -ENOENT) {
		warnx("failed to delete neighbor %s: %s", fmt_ipv6(addr),
		    strerror(-r));
	}

	return r;
}

static int
new_addr(int nlfd, unsigned int ifindex, struct in6_addr *addr)
{
	struct in6_addr a = { .s6_addr = { 0xfe, 0x80 } };
	uint32_t flags = IFA_F_NODAD | IFA_F_NOPREFIXROUTE;
	int r;

	a.s6_addr[8] = HELPER_IID0;
	a.s6_addr[9] = HELPER_IID1;

	if (getrandom(&a.s6_addr[10], 6, 0) != 6) {
		warn("getrandom");
		return -1;
	}

	r = change_addr(nlfd, RTM_NEWADDR, ifindex, &a, flags);
	if (r < 0) {
		warnx("failed to add address (%s) to interface %i: %s",
		    fmt_ipv6(&a), ifindex, strerror(-r));
		return r;
	}

	*addr = a;
	return 0;
}

static int
del_addr(int nlfd, unsigned int ifindex, struct in6_addr *addr)
{
	int r;

	r = change_addr(nlfd, RTM_DELADDR, ifindex, addr, 0);
	if (r < 0 && r != -EADDRNOTAVAIL) {
		warnx("failed to remove address (%s) from interface %i: %s",
		    fmt_ipv6(addr), ifindex, strerror(-r));
	}

	return r;
}

static int
remove_stale_lladdrs(int nlfd, unsigned int ifindex)
{
	struct ifaddrs *ifa, *i;

	if (getifaddrs(&ifa)) {
		warn("getifaddrs");
		return -1;
	}
	for (i = ifa; i != NULL; i = i->ifa_next) {
		struct sockaddr_in6 *sin6 = (void *)i->ifa_addr;

		if (sin6 == NULL || sin6->sin6_family != AF_INET6 ||
		    strcmp(i->ifa_name, NCSI_IFNAME) != 0 ||
		    !is_helper_lladdr(&sin6->sin6_addr))
			continue;
		dbgprintf("removing stale helper link-local %s\n",
		    fmt_ipv6(&sin6->sin6_addr));
		del_addr(nlfd, ifindex, &sin6->sin6_addr);
	}
	freeifaddrs(ifa);
	return 0;
}

/* Send an ICMPv6 message from src to the gateway. */
static int
send_icmp6(struct nd_data *data, const struct in6_addr *src, void *msg,
    size_t len)
{
	struct sockaddr_in6 dst = {
		.sin6_family = AF_INET6,
		.sin6_addr = data->gw_addr,
		.sin6_scope_id = data->ncsi_ifindex,
	};
	alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(struct in6_pktinfo))] = { };
	struct iovec iov = { .iov_base = msg, .iov_len = len };
	struct msghdr mh = {
		.msg_name = &dst,
		.msg_namelen = sizeof(dst),
		.msg_iov = &iov,
		.msg_iovlen = 1,
		.msg_control = cbuf,
		.msg_controllen = sizeof(cbuf),
	};
	struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);

	cm->cmsg_level = IPPROTO_IPV6;
	cm->cmsg_type = IPV6_PKTINFO;
	cm->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo));
	*(struct in6_pktinfo *)CMSG_DATA(cm) = (struct in6_pktinfo){
		.ipi6_addr = *src,
		.ipi6_ifindex = data->ncsi_ifindex,
	};

	if (sendmsg(data->icmp6fd, &mh, 0) < 0) {
		warn("send ICMPv6 from %s", fmt_ipv6(src));
		return -1;
	}
	return 0;
}

static void
set_timer(int timerfd, struct timespec ts, bool periodic)
{
	struct itimerspec its = { .it_value = ts };

	if (periodic)
		its.it_interval = ts;
	if (timerfd_settime(timerfd, 0, &its, NULL) < 0)
		err(EXIT_FAILURE, "timerfd_settime");
}

/*
 * Resolve the gateway from the helper address: flush its neighbor entry, then
 * send it an ICMP echo request from the helper address.
 *
 * The echo request itself is not important; it is only required to make the
 * kernel emit an NS with the helper address as the source address. The flush is
 * necessary because the kernel will not use the queued ICMP packet's address as
 * the source unless the gateway's ND entry is INCOMPLETE. Additionally, it
 * guarantees that we'll receive an RTM_NEWNEIGH rtnetlink event when the
 * gateway responds.
 */
static void
probe_gateway(struct nd_data *data)
{
	struct icmp6_hdr echo = { .icmp6_type = ICMP6_ECHO_REQUEST };

	dbgprintf("probing gateway %s", fmt_ipv6(&data->gw_addr));
	dbgprintf(" via %s\n", fmt_ipv6(&data->ncsi_helper_addr));

	/* If we fail to send the echo, we'll retry after the timer expires. */
	(void)del_neigh(data->nlfd, data->ncsi_ifindex, &data->gw_addr);
	(void)send_icmp6(data, &data->ncsi_helper_addr, &echo, sizeof(echo));

	data->waiting_for_na = true;
	set_timer(data->timerfd, data->ns_timeout, false);
}

/* Send a unicast NS for the gateway from src. */
static int
send_ns(struct nd_data *data, const struct in6_addr *src)
{
	struct {
		struct nd_neighbor_solicit ns;
		struct nd_opt_hdr opt;
		unsigned char mac[ETH_ALEN];
	} msg = {
		.ns = {
			.nd_ns_type = ND_NEIGHBOR_SOLICIT,
			.nd_ns_target = data->gw_addr,
		},
		.opt = {
			.nd_opt_type = ND_OPT_SOURCE_LINKADDR,
			.nd_opt_len = 1,
		},
	};

	memcpy(msg.mac, data->ncsi_mac, ETH_ALEN);
	return send_icmp6(data, src, &msg, sizeof(msg));
}

/* Send a solicited NA for src, from src, to the gateway MAC. */
static int
send_na(struct nd_data *data, const struct in6_addr *src)
{
	struct {
		struct nd_neighbor_advert na;
		struct nd_opt_hdr opt;
		unsigned char mac[ETH_ALEN];
	} msg = {
		.na = {
			.nd_na_type = ND_NEIGHBOR_ADVERT,
			.nd_na_flags_reserved = ND_NA_FLAG_SOLICITED |
			    ND_NA_FLAG_OVERRIDE,
			.nd_na_target = *src,
		},
		.opt = {
			.nd_opt_type = ND_OPT_TARGET_LINKADDR,
			.nd_opt_len = 1,
		},
	};

	memcpy(msg.mac, data->ncsi_mac, ETH_ALEN);
	return send_icmp6(data, src, &msg, sizeof(msg));
}

static void
configure_helper(struct nd_data *data)
{
	int r;

	/*
	 * The new address is not usable until the kernel installs its route.
	 * See route_event() for route event handling and next steps.
	 */
	r = new_addr(data->nlfd, data->ncsi_ifindex, &data->ncsi_helper_addr);
	if (r < 0)
		errx(EXIT_FAILURE, "could not configure helper for %s", NCSI_IFNAME);
}

/*
 * Disable the helper and clear its state. On return, re-configuration is
 * necessary before it is usable again.
 *
 * Note: this reads and writes to data->nlfd, so it should not be called if
 * another netlink operation on data->nlfd is ongoing.
 */
static void
stop_helper(struct nd_data *data)
{
	if (!helper_configured(data))
		return;

	del_addr(data->nlfd, data->ncsi_ifindex, &data->ncsi_helper_addr);
	memset(&data->ncsi_helper_addr, 0, sizeof(data->ncsi_helper_addr));
	memset(data->gw_mac, 0, sizeof(data->gw_mac));
	set_timer(data->timerfd, (struct timespec){ }, false);
}

static void
neigh_event(struct nlmsghdr *nh, struct nd_data *data)
{
	struct ndmsg *ndm = NLMSG_DATA(nh);
	struct rtattr *dst, *ll;
	unsigned char zero_mac[ETH_ALEN] = { };

	if (!helper_configured(data) ||
	    ndm->ndm_family != AF_INET6 ||
	    ndm->ndm_ifindex != data->ncsi_ifindex)
		return;

	/* We only care about updates to the gateway cache entry. */
	dst = find_rta(nh, sizeof(*ndm), NDA_DST);
	if (dst == NULL ||
	    memcmp(RTA_DATA(dst), &data->gw_addr, sizeof(data->gw_addr)) != 0)
		return;

	if (nh->nlmsg_type == RTM_DELNEIGH ||
	    (ndm->ndm_state & NUD_FAILED) != 0) {
		if (helper_advertising(data)) {
			printf("gateway address (%s) unreachable: stopping helper\n",
			    fmt_ipv6(&data->gw_addr));
			stop_helper(data);
		}
		return;
	}

	ll = find_rta(nh, sizeof(*ndm), NDA_LLADDR);
	if (ll == NULL || RTA_PAYLOAD(ll) != ETH_ALEN)
		return;

	/*
	 * The gateway MAC can factor into the LACP hash, so the helper address
	 * may no longer be reachable. Start over.
	 */
	if (memcmp(data->gw_mac, zero_mac, ETH_ALEN) != 0 &&
	    memcmp(data->gw_mac, RTA_DATA(ll), ETH_ALEN) != 0) {
		printf("gateway MAC changed to %s: restarting helper\n",
		    fmt_mac(RTA_DATA(ll)));
		stop_helper(data);
		return;
	}

	if (data->waiting_for_na) {
		if ((ndm->ndm_state & NUD_REACHABLE) == 0)
			return;
		memcpy(data->gw_mac, RTA_DATA(ll), ETH_ALEN);
		data->waiting_for_na = false;
		data->tries = 0;
		dbgprintf("resolved gateway address: %s\n",
		    fmt_ipv6(&data->gw_addr));
		send_ns(data, &data->ncsi_global_addr);
		send_na(data, &data->ncsi_global_addr);
		/* Start sending periodic NAs and NSes to the gateway. */
		set_timer(data->timerfd, data->na_interval, true);
	}
}

static void
route_event(struct nlmsghdr *nh, struct nd_data *data)
{
	struct rtmsg *rtm = NLMSG_DATA(nh);
	struct rtattr *dst, *gw, *oif;

	if (rtm->rtm_family != AF_INET6)
		return;

	/*
	 * A new link-local address can't be used until the kernel installs
	 * its route. We receive the NEWROUTE update here.
	 */
	if (rtm->rtm_table == RT_TABLE_LOCAL &&
	    rtm->rtm_dst_len == 128 &&
	    nh->nlmsg_type == RTM_NEWROUTE &&
	    helper_configured(data)) {
		struct in6_addr *a = &data->ncsi_helper_addr;

		dst = find_rta(nh, sizeof(*rtm), RTA_DST);
		if (dst != NULL && memcmp(RTA_DATA(dst), a, sizeof(*a)) == 0)
			probe_gateway(data);
		return;
	}

	/* Process gateway events... */
	if (rtm->rtm_dst_len != 0 || rtm->rtm_table != RT_TABLE_MAIN)
		return;
	gw = find_rta(nh, sizeof(*rtm), RTA_GATEWAY);
	oif = find_rta(nh, sizeof(*rtm), RTA_OIF);
	if (gw == NULL || oif == NULL ||
	    *(uint32_t *)RTA_DATA(oif) != data->ncsi_ifindex)
		return;

	if (nh->nlmsg_type == RTM_DELROUTE) {
		if (memcmp(RTA_DATA(gw), &data->gw_addr,
		    sizeof(data->gw_addr)) != 0)
			return;
		printf("lost default route via %s\n", fmt_ipv6(&data->gw_addr));
		memset(&data->gw_addr, 0, sizeof(data->gw_addr));
	} else {
		if (memcmp(RTA_DATA(gw), &data->gw_addr,
		    sizeof(data->gw_addr)) == 0)
			return;
		memcpy(&data->gw_addr, RTA_DATA(gw), sizeof(data->gw_addr));
		printf("default route via %s\n", fmt_ipv6(&data->gw_addr));
	}

	data->tries = 0;
	stop_helper(data);
}

static void
addr_event(struct nlmsghdr *nh, struct nd_data *data)
{
	struct ifaddrmsg *ifa = NLMSG_DATA(nh);
	struct in6_addr *addr;
	struct rtattr *a;

	if (ifa->ifa_family != AF_INET6 ||
	    ifa->ifa_index != data->ncsi_ifindex)
		return;
	a = find_rta(nh, sizeof(*ifa), IFA_ADDRESS);
	if (a == NULL)
		return;
	addr = RTA_DATA(a);

	if (memcmp(addr, &data->ncsi_helper_addr, sizeof(*addr)) == 0) {
		if (nh->nlmsg_type == RTM_DELADDR) {
			printf("helper link-local removed: %s\n", fmt_ipv6(addr));
			stop_helper(data);
		}
	} else if (ifa->ifa_scope == RT_SCOPE_UNIVERSE) {
		bool same = memcmp(addr, &data->ncsi_global_addr,
		    sizeof(*addr)) == 0;

		/* Assume a single global address. */
		if (nh->nlmsg_type == RTM_NEWADDR &&
		    (ifa->ifa_flags & IFA_F_TENTATIVE) == 0) {
			if (!same) {
				data->ncsi_global_addr = *addr;
				data->tries = 0;
				printf("found global address: %s\n", fmt_ipv6(addr));
			}
		} else if (same) {
			memset(&data->ncsi_global_addr, 0, sizeof(*addr));
			printf("global address removed: %s\n", fmt_ipv6(addr));
			stop_helper(data);
		}
	}
}

static void
link_event(struct nlmsghdr *nh, struct nd_data *data)
{
	struct ifinfomsg *ifi = NLMSG_DATA(nh);
	struct rtattr *a;
	enum lacp_owner owner;

	if (ifi->ifi_index != data->ncsi_ifindex)
		return;
	a = find_rta(nh, sizeof(*ifi), IFLA_ADDRESS);
	if (a != NULL && RTA_PAYLOAD(a) == ETH_ALEN)
		memcpy(data->ncsi_mac, RTA_DATA(a), ETH_ALEN);
	owner = has_master(nh) ? OWNER_BMC : OWNER_HOST;
	if (owner != data->lacp_owner)
		data->tries = 0;
	data->lacp_owner = owner;
	if (data->lacp_owner == OWNER_BMC && helper_configured(data)) {
		printf("BMC owns LACP, going idle\n");
		stop_helper(data);
	}
}

static void
handle_event(struct nlmsghdr *nh, struct nd_data *data)
{
	switch (nh->nlmsg_type) {
	case RTM_NEWLINK: /* LACP bond or MAC change. */
		link_event(nh, data);
		break;
	case RTM_NEWNEIGH: /* New ND cache entry. */
	case RTM_DELNEIGH: /* Expired ND cache entry. */
		neigh_event(nh, data);
		break;
	case RTM_NEWROUTE: /* Default route change. */
	case RTM_DELROUTE:
		route_event(nh, data);
		break;
	case RTM_NEWADDR: /* Global or link-local change. */
	case RTM_DELADDR:
		addr_event(nh, data);
		break;
	}
}

/* Returns -1 if notifications were lost and state must be resynced. */
static int
read_events(int evfd, struct nd_data *data)
{
	alignas(struct nlmsghdr) char buf[32768];
	ssize_t len;

	while ((len = recv(evfd, buf, sizeof(buf), MSG_DONTWAIT)) > 0) {
		struct nlmsghdr *nh;

		for (nh = (void *)buf; NLMSG_OK(nh, len); nh = NLMSG_NEXT(nh, len))
			handle_event(nh, data);
	}

	if (len < 0 && errno == ENOBUFS) {
		warnx("netlink notifications overran, resyncing");
		return -1;
	}

	return 0;
}

/*
 * Populate nd_data with up to date networking information.
 * This is useful during program initialization and as a way to recover if the
 * kernel drops one of the rtnetlink events that we're subscribed to.
 */
static void
get_net_state(struct nd_data *data)
{
	int types[] = { RTM_GETLINK, RTM_GETADDR, RTM_GETROUTE };
	size_t num_types = sizeof(types) / sizeof(types[0]);

	memset(&data->ncsi_global_addr, 0, sizeof(data->ncsi_global_addr));
	memset(&data->gw_addr, 0, sizeof(data->gw_addr));
	memset(data->gw_mac, 0, sizeof(data->gw_mac));

	for (size_t i = 0; i < num_types; i++) {
		struct {
			struct nlmsghdr nh;
			union {
				struct ifinfomsg ifi;
				struct ifaddrmsg ifa;
				struct rtmsg rtm;
			};
		} req = {
			.nh = {
				.nlmsg_type = types[i],
				.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
			},
		};
		bool done = false;

		switch (types[i]) {
		case RTM_GETLINK:
			req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifi));
			req.nh.nlmsg_flags = NLM_F_REQUEST;
			req.ifi.ifi_index = data->ncsi_ifindex;
			break;
		case RTM_GETADDR:
			req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifa));
			req.ifa.ifa_family = AF_INET6;
			break;
		case RTM_GETROUTE:
			req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.rtm));
			req.rtm.rtm_family = AF_INET6;
			break;
		}

		if (send(data->nlfd, &req, req.nh.nlmsg_len, 0) < 0)
			err(EXIT_FAILURE, "netlink request %d", types[i]);

		while (!done) {
			alignas(struct nlmsghdr) char buf[32768];
			ssize_t len;

			len = recv(data->nlfd, buf, sizeof(buf), 0);
			if (len < 0)
				err(EXIT_FAILURE, "netlink request %d", types[i]);

			for (struct nlmsghdr *nh = (void *)buf;
			     NLMSG_OK(nh, len);
			     nh = NLMSG_NEXT(nh, len)) {
				struct nlmsgerr *e = NLMSG_DATA(nh);

				if (nh->nlmsg_type == NLMSG_ERROR) {
					errx(EXIT_FAILURE, "netlink request %d: %s",
					    types[i], strerror(-e->error));
				}
				done = nh->nlmsg_type == NLMSG_DONE ||
				    (nh->nlmsg_flags & NLM_F_MULTI) == 0;
				handle_event(nh, data);
			}
		}
	}
}

static int
get_icmp6fd(void)
{
	struct icmp6_filter filt;
	int fd, hops = 255;

	fd = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
	if (fd < 0)
		err(EXIT_FAILURE, "socket(AF_INET6)");

	/* Used for TX only. Drop all RX. */
	ICMP6_FILTER_SETBLOCKALL(&filt);
	if (setsockopt(fd, IPPROTO_ICMPV6, ICMP6_FILTER, &filt,
	    sizeof(filt)) < 0)
		err(EXIT_FAILURE, "setsockopt(ICMP6_FILTER)");

	/* Receivers drop ND packets whose hop limit isn't 255. */
	if (setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &hops,
	    sizeof(hops)) < 0)
		err(EXIT_FAILURE, "setsockopt(IPV6_UNICAST_HOPS)");

	return fd;
}

static int
get_eventfd(void)
{
	struct sockaddr_nl sa = {
		.nl_family = AF_NETLINK,
		.nl_groups = RTMGRP_LINK | RTMGRP_NEIGH | RTMGRP_IPV6_IFADDR |
		    RTMGRP_IPV6_ROUTE,
	};
	int fd;

	fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	if (fd < 0)
		err(EXIT_FAILURE, "socket(AF_NETLINK)");
	if (bind(fd, (void *)&sa, sizeof(sa)) < 0)
		err(EXIT_FAILURE, "bind(AF_NETLINK)");
	return fd;
}

static int
get_signalfd(void)
{
	sigset_t mask;
	int fd;

	sigemptyset(&mask);
	sigaddset(&mask, SIGTERM);
	sigaddset(&mask, SIGINT);
	if (sigprocmask(SIG_BLOCK, &mask, NULL))
		err(EXIT_FAILURE, "sigprocmask");
	fd = signalfd(-1, &mask, 0);
	if (fd < 0)
		err(EXIT_FAILURE, "signalfd");
	return fd;
}

int
main(int argc, char *argv[])
{
	struct nd_data data = {
		.ns_timeout = ms_to_ts(DEF_NS_RESP_TIMEO_MS),
		.na_interval = ms_to_ts(DEF_NA_INTERVAL_MS),
	};
	struct epoll_event ev = { .events = EPOLLIN };
	long long ms;
	int epollfd, evfd, opt, n, sfd;

	setlinebuf(stdout);

	while ((opt = getopt(argc, argv, ":hi:n:t:v")) != -1) {
		switch (opt) {
		case 'h':
			usage();
		case 'i':
			if (strlen(optarg) >= IFNAMSIZ)
				errx(EXIT_FAILURE, "invalid NCSI interface name: %s", optarg);
			NCSI_IFNAME = optarg;
			break;
		case 'n':
			errno = 0;
			ms = strtoll(optarg, NULL, 0);
			if (errno != 0 || ms < 1)
				errx(EXIT_FAILURE, "invalid NA/NS interval: %s", optarg);
			data.na_interval = ms_to_ts(ms);
			break;
		case 't':
			errno = 0;
			ms = strtoll(optarg, NULL, 0);
			if (errno != 0 || ms < 1)
				errx(EXIT_FAILURE, "invalid NS timeout: %s", optarg);
			data.ns_timeout = ms_to_ts(ms);
			break;
		case 'v':
			++VERBOSITY;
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

	/* Used for rtnetlink operations. */
	data.nlfd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	if (data.nlfd < 0)
		err(EXIT_FAILURE, "socket(AF_NETLINK)");

	/* Used for neighbor discovery. */
	data.icmp6fd = get_icmp6fd();

	data.ncsi_ifindex = if_nametoindex(NCSI_IFNAME);
	if (data.ncsi_ifindex == 0)
		err(EXIT_FAILURE, "if_nametoindex(%s)", NCSI_IFNAME);

	remove_stale_lladdrs(data.nlfd, data.ncsi_ifindex);

	epollfd = epoll_create1(0);
	if (epollfd < 0)
		err(EXIT_FAILURE, "epoll_create1");

	/* Wake up on rtnetlink updates. */
	evfd = get_eventfd();
	ev.data.fd = evfd;
	if (epoll_ctl(epollfd, EPOLL_CTL_ADD, evfd, &ev))
		err(EXIT_FAILURE, "epoll_ctl(netlink event fd)");

	/* Wake up on signal. */
	sfd = get_signalfd();
	ev.data.fd = sfd;
	if (epoll_ctl(epollfd, EPOLL_CTL_ADD, sfd, &ev))
		err(EXIT_FAILURE, "epoll_ctl(signalfd)");

	/*
	 * Wake up on:
	 * - NS response timeout while waiting.
	 * - NA send interval while configured.
	 * Disarmed while inactive (startup default).
	 */
	data.timerfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
	if (data.timerfd < 0)
		err(EXIT_FAILURE, "timerfd_create");
	ev.data.fd = data.timerfd;
	if (epoll_ctl(epollfd, EPOLL_CTL_ADD, data.timerfd, &ev))
		err(EXIT_FAILURE, "epoll_ctl(timerfd)");

	get_net_state(&data);

	for (;;) {
		if (helper_ready(&data) && !helper_configured(&data) &&
		    data.tries < MAX_TRIES)
			configure_helper(&data);

		n = epoll_wait(epollfd, &ev, 1, -1);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			err(EXIT_FAILURE, "epoll_wait");
		}

		if (ev.data.fd == evfd) {
			if (read_events(evfd, &data) < 0) {
				stop_helper(&data);
				get_net_state(&data);
			}
		} else if (ev.data.fd == sfd) {
			dbgprintf("received signal, exiting\n");
			break;
		} else if (ev.data.fd == data.timerfd) {
			uint64_t expr;

			if (read(data.timerfd, &expr, sizeof(expr)) < 0)
				err(EXIT_FAILURE, "read");
			dbgprintf("Read %" PRIu64 " timerfd events\n", expr);

			if (data.waiting_for_na) {
				dbgprintf("no NA response on %s\n",
				    fmt_ipv6(&data.ncsi_helper_addr));
				del_neigh(data.nlfd, data.ncsi_ifindex,
				    &data.gw_addr);
				stop_helper(&data);
				if (++data.tries == MAX_TRIES) {
					printf("no response from gateway %s after "
					    "%d tries: going idle\n",
					    fmt_ipv6(&data.gw_addr), MAX_TRIES);
				}
			} else {
				/*
				 * Send an NS to the gateway. A response
				 * confirms reachability in our own ND cache.
				 * The source must be the helper address to
				 * ensure the response lands on an LACP link
				 * that we can read from.
				 */
				send_ns(&data, &data.ncsi_helper_addr);

				/*
				 * Send an NS and an NA to the gateway using
				 * the global address as the source. The
				 * gateway ignores an NA without a cache entry
				 * for the global address, but the NS's source
				 * link-layer option creates one (RFC 4861
				 * 7.2.3). The NA then marks it reachable.
				 */
				send_ns(&data, &data.ncsi_global_addr);
				send_na(&data, &data.ncsi_global_addr);
			}
		}
	}

	if (helper_configured(&data))
		del_addr(data.nlfd, data.ncsi_ifindex, &data.ncsi_helper_addr);

	return EXIT_SUCCESS;
}

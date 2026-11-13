# BMC LACP Tools

A set of tools for managing BMCs that live behind NC-SI on an LACP channel.

## The NC-SI and LACP Problem

When a BMC is connected over NC-SI, it shares a networking link with its
host. If that shared link is also a member of an IEEE 802.3ad LACP channel, the
BMC depends on the host maintaining the LACP channel to keep data flowing
through the link.

In the event that the host stops maintaining the LACP channel (because it
powered off, kernel panicked, etc.), the host's LACP partner will begin dropping
non-LACP traffic that passes through LACP member links.[^1] Since the BMC is
connected over a link that is part of the LACP channel, this results in the BMC
becoming inaccessible over NC-SI.

[^1]: Some vendors support an LACP fallback mode which keeps non-LACP traffic
flowing through one of the member links when the LACP channel is inactive. We're
assuming this fallback mode is unavailable.

### lacp-takeoverd

The BMC's primary purpose is out-of-band management, so it is imperative that it
stays accessible when the host is not. One solution is to take over the LACP
channel when the host goes down.

The lacp-takeover daemon is responsible for executing the LACP takeover. It
regularly monitors LACP packets from the switch and watchdog resets from the
host. When all of the following conditions are met, lacp-takeoverd will initiate
its takeover:

1. An LACP packet from the upstream switch contains the *defaulted bit* (bit 6
   in LACPDU actor state field). This indicates that the switch has fallen back
   to its default operational partner configuration.
2. The lacp-takeoverd watchdog timer fired due to host inactivity.

Combined, these conditions validate that the host is no longer alive from the
perspective of the switch and the BMC. In this case, we can be certain that
taking over the LACP channel will not disrupt regular host operations.

If, at any time, the BMC receives an LACP PDU or watchdog reset that suggests
the host is alive, then lacp-takeoverd will relinquish its ownership of the
LACP channel.

### lacp-watchdogd

The lacp-watchdog daemon runs on the host and periodically resets the watchdog
managed by lacp-takeoverd.

Watchdog resets are sent if any of the following conditions are met:

* The LACP interface (specified with `-i`) is an LACP bond/lagg with an active,
  collecting, and distributing member.
* The default gateway on the LACP interface is reachable (this prevents takeover
  on configurations that support LACP fallback).

If the watchdog is not reset before its timeout, then the BMC will mark the host
as inactive and prepare for LACP takeover. See the
[lacp-takeoverd](#lacp-takeoverd) section for all LACP takeover conditions.

## Unreliable Communication Over NC-SI

When the host's LACP channel is composed of multiple physical links, it is
common to see inconsistent packet delivery to the BMC over the NC-SI interface.

The BMC can only read from NICs that support NC-SI data passthrough. The most
common type of data passthrough is over RBT (RMII), which is often only wired to
one NIC at a time. Narrowing things further, most kernel NC-SI configurations
only accept traffic from one of the NIC's links.

Most LACP implementations pick which link a packet will be sent over by hashing
its header fields. Traffic sent over links that aren't configured for NC-SI data
passthrough will never be seen by the BMC.

For protocols that send and receive on ports (like TCP), LACP hashing will
factor in the port. Most operating systems will select a new port for each new
connection (when an outgoing port is not specified), so senders can repeatedly
connect and eventually get hashed to the link that the BMC is listening on.

Protocols without ports, like IPv6 neighbor discovery protocol (NDP), remain on
the same link across every new connection. When the BMC sends out a neighbor
solicitation, asking for the gateway's MAC address, it is possible for the
gateway's response to be hashed onto a link the BMC can't read from. In this
case, the BMC never learns the gateway's MAC and the gateway's NUD probes for
the BMC fail, so the BMC never gains IPv6 connectivity.

One solution to this problem is to configure every link in the LACP channel for
NC-SI data passthrough. This would allow the BMC to monitor all packets being
sent through the channel, but requires hardware support in the chassis and
NICs. In cases where hardware support is not present, lacp-neighbord can help
establish IPv6 connectivity with NC-SI on a single link.

### lacp-neighbord

lacp-neighbord takes advantage of the source address component of LACP hashing
to reliably communicate with the gateway on a single link.

When the host owns the LACP link, the IPv6 default route is on the NC-SI
interface, and the interface has a global IPv6 address, lacp-neighbord starts up
and:

1. Randomly generates a link-local IPv6 address.
2. Sends a packet to the gateway, prompting the kernel to send a neighbor
   solicitation from the link-local address.
3. If a response is received, the link-local address is used to communicate with
   the gateway. If lacp-neighbord times out waiting for a response, then restart
   at step 1. After 64 consecutive timeouts, lacp-neighbord goes idle until the
   default route, the global address, or the LACP owner changes.

Once the gateway's MAC address is resolved, lacp-neighbord routinely unicasts a
neighbor advertisement from the NC-SI global address to the gateway to keep the
gateway's ND cache entry as REACHABLE. Alongside it, lacp-neighbord unicasts a
neighbor solicitation from its link-local, whose answer keeps the BMC's own ND
cache entry for the gateway REACHABLE.

If the BMC takes over the LACP channel, then all LACP links are accessible to
the BMC and lacp-neighbord is no longer needed. It will go idle until the host
comes back.

## Build

Build all tools:

```sh
make
```

Build BMC tools:

```sh
make bmc
```

Build host tools:

```sh
make host
```

lacp-takeoverd talks to systemd-networkd over D-Bus by default. Build with
`NETWORKD=varlink` to use the varlink API instead.

### Build Dependencies

* A compiler that supports `-std=gnu23`
* libsystemd (for lacp-takeoverd)

## Runtime Requirements

### On the BMC

* Linux (with `CONFIG_BONDING` configuration option)
* Interfaces managed by systemd-networkd

### On the host

* POSIX compliant environment
* netlink socket support

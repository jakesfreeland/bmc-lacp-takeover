#!/usr/bin/env python3
"""lacp-neighbord tests, run in the OpenBMC (AST2600 EVB) QEMU guest of test_takeoverd.py.

The runner plays the LACP switch and an IPv6 default gateway (fd01::1) behind
it on eth1. The gateway answers every NS for fd01::1, but its NAs only reach
the BMC when the BMC address they are sent to hashes onto a LAG member the BMC
can see: never for the global (fd01::2), and for one link-local in four. Once
lacp-takeoverd owns the bundle every member is the BMC's and every NA arrives.
The gateway keeps an RFC 4861 neighbor cache: an NS with a source link-layer
option creates or updates an entry, and an NA only updates an existing one.
"""

import hashlib
import ipaddress
import re
import struct
import time
import unittest

from test_takeoverd import BACK, HOST_MAC, SWITCH_MAC, Switch, TakeoverdTests, partner_pdu
from vmtest import VM, csum, mac, mac_str, q, wait_until

ETH_P_IPV6 = 0x86DD
NS, NA = 135, 136
GW_IP = ipaddress.IPv6Address("fd01::1").packed
BMC_IP = ipaddress.IPv6Address("fd01::2").packed
ALL_NODES = ipaddress.IPv6Address("ff02::1").packed
GW_MAC2 = mac("02:00:00:00:00:77")
DROPIN = "/etc/systemd/network/10-eth1.network.d"
# eth1 keeps a link-local of its own, older than lacp-neighbord's.
V6_CONF = "[Network]\nLinkLocalAddressing=ipv6\nGateway=fd01::1\n\n[Address]\nAddress=fd01::2/64\nDuplicateAddressDetection=none"
NEIGH = "/proc/sys/net/ipv6/neigh/eth1"

STARTED = r"Started .*neighbor discovery helper"
RESOLVING = r"lacp-neighbord\[\d+\]: probing gateway (\S+) via (fe80::\S+)"
RESOLVED = r"lacp-neighbord\[\d+\]: resolved gateway address: fd01::1"
VIA = r"lacp-neighbord\[\d+\]: probing gateway fd01::1 via (fe80::\S+)"
TIMER = r"lacp-neighbord\[\d+\]: Read \d+ timerfd events"
WARNING = r"lacp-neighbord\[\d+\]: lacp-neighbord: "
HELPER_LL = r"inet6 (fe80::4e44:\S+)/64"


def icmp6(src: bytes, dst: bytes, body: bytes) -> bytes:
    pseudo = src + dst + struct.pack("!IxxxB", len(body), 58)
    body = body[:2] + struct.pack("!H", csum(pseudo + body)) + body[4:]
    return struct.pack("!IHBB", 6 << 28, len(body), 58, 255) + src + dst + body


def is_helper(addr: bytes) -> bool:
    return addr[:2] == b"\xfe\x80" and addr[8:10] == b"\x4e\x44"


class Gateway(Switch):
    """The LACP switch with an IPv6 router behind it."""

    def __init__(self, vm: VM) -> None:
        self.mac = SWITCH_MAC
        self.all_visible = False
        self.mute = False
        self.ns: list[tuple[float, bytes]] = []
        self.na: list[tuple[float, bytes]] = []
        self.cache: dict[bytes, tuple[bytes, str]] = {}
        super().__init__(vm)

    def visible(self, addr: bytes) -> bool:
        if self.mute:
            return False
        if self.all_visible:
            return True
        return addr[:2] == b"\xfe\x80" and hashlib.sha256(addr).digest()[0] % 4 == 0

    def rx(self, frame: bytes) -> None:
        super().rx(frame)
        if len(frame) < 62 or frame[12:14] != struct.pack("!H", ETH_P_IPV6):
            return
        nxt, hlim, src, body = frame[20], frame[21], frame[22:38], frame[54:]
        if nxt != 58 or hlim != 255:
            return
        now = time.monotonic()
        if body[0] == NA:
            with self.lock:
                self.na.append((now, frame))
                self.learn_na(body)
        elif body[0] == NS and body[8:24] == GW_IP and any(src):
            with self.lock:
                if body[24:26] == b"\x01\x01":
                    self.learn(src, body[26:32], "STALE")
                if src[:2] == b"\xfe\x80":
                    self.ns.append((now, src))
            if self.visible(src):
                self.send_na(frame[6:12], src)

    def learn(self, ip: bytes, ll: bytes, state: str) -> None:
        if self.cache.get(ip, (None,))[0] != ll:
            self.cache[ip] = (ll, state)

    def learn_na(self, body: bytes) -> None:
        target = body[8:24]
        if target not in self.cache:
            return
        ll = body[26:32] if body[24:26] == b"\x02\x01" else self.cache[target][0]
        if body[4] & 0x40:
            self.cache[target] = (ll if body[4] & 0x20 else self.cache[target][0], "REACHABLE")
        elif body[4] & 0x20 and ll != self.cache[target][0]:
            self.cache[target] = (ll, "STALE")

    def send_na(self, eth_dst: bytes, dst: bytes, solicited: bool = True) -> None:
        flags = (0xE0 if solicited else 0xA0) << 24
        body = struct.pack("!BBHI", NA, 0, 0, flags) + GW_IP + struct.pack("!BB", 2, 1) + self.mac
        self.link.send(eth_dst + self.mac + struct.pack("!H", ETH_P_IPV6) + icmp6(GW_IP, dst, body))

    def bmc_nas(self, since: float, bmc_mac: bytes, gw_mac: bytes = SWITCH_MAC) -> int:
        """Count S=1 O=1 NAs for the BMC global sent to the gateway MAC."""
        with self.lock:
            frames = [f for t, f in self.na if t >= since]
        return sum(1 for f in frames
                   if f[0:6] == gw_mac and f[6:12] == bmc_mac and f[22:38] == BMC_IP and f[38:54] == GW_IP
                   and f[58] & 0x60 == 0x60 and f[62:78] == BMC_IP and f[78:80] == b"\x02\x01"
                   and f[80:86] == bmc_mac)


class NeighbordTests(TakeoverdTests):
    switch_cls = Gateway
    stop_units = ""
    switch: Gateway

    def setUp(self) -> None:
        super().setUp()
        self.switch.all_visible = False
        self.switch.mute = False
        self.switch.mac = SWITCH_MAC
        with self.switch.lock:
            self.switch.cache.clear()

    def start_helper(self, args: str = "-v", pre: str = "true", route: bool = True) -> None:
        self.addCleanup(self.vm.run, "systemctl stop lacp-neighbord lacp-takeoverd; "
                                     f"rm -rf {DROPIN}; networkctl reload; "
                                     "networkctl reconfigure eth1")
        self.vm.run("systemctl stop lacp-neighbord")
        conf = V6_CONF if route else V6_CONF.replace("Gateway=fd01::1\n", "")
        ready = "ip -6 addr show dev eth1 | grep -q fd01::2/64 && ip -6 addr show dev eth1 | grep -q 'inet6 fe80'"
        if route:
            ready += " && ip -6 route | grep -q 'default via fd01::1'"
        # Busybox has no `ip neigh`: a link bounce flushes the neighbor cache.
        self.start("-v -t 0", prep="ip link set eth1 down; ip link set eth1 up; "
                                   f"mkdir -p {DROPIN} && printf '%s\\n' {q(conf)} > {DROPIN}/v6.conf && "
                                   "networkctl reload && networkctl reconfigure eth1 && "
                                   f"for i in $(seq 50); do {ready} && break; sleep 0.2; done")
        self.vm.run(f"echo LACP_NEIGHBORD_ARGS={q(args)} > /etc/lacp-neighbord.conf; {pre}")
        self.mark = self.journal.mark()
        self.t0 = time.monotonic()
        self.vm.run("systemctl reset-failed lacp-neighbord; systemctl start lacp-neighbord")
        self.wait(STARTED, 30)

    def short_reachable(self, ms: int = 1000) -> str:
        self.addCleanup(self.vm.run, f"echo 30000 > {NEIGH}/base_reachable_time_ms; "
                                     f"echo 5 > {NEIGH}/delay_first_probe_time")
        return f"echo {ms} > {NEIGH}/base_reachable_time_ms; echo 1 > {NEIGH}/delay_first_probe_time"

    def resolved(self, timeout: float = 60, since: int | None = None) -> str:
        """Wait for a resolution and return the helper link-local it used."""
        i, _ = self.wait(RESOLVED, timeout, since)
        lls = [m.group(1) for line in self.journal.lines[:i] if (m := re.search(VIA, line))]
        assert lls
        return lls[-1]

    def helper_lls(self, dev: str = "eth1") -> list[str]:
        return re.findall(HELPER_LL, self.vm.run(f"ip -6 addr show dev {dev}"))

    def assert_idle(self, seconds: float = 3) -> None:
        """No search, no timer wakeups and no helper link-locals."""
        mark = self.sync()
        time.sleep(seconds)
        mark2 = self.sync()
        lines = self.journal.lines[mark:mark2]
        self.assertEqual([line for line in lines if re.search(f"{RESOLVING}|{TIMER}", line)], [])
        self.assertEqual(self.helper_lls("eth1") + self.helper_lls("bond0"), [])

    def assert_helper_clean(self) -> None:
        self.assertEqual(self.vm.run("systemctl is-active lacp-neighbord", check=False).strip(), "active")
        self.assertEqual([line for line in self.journal.since(self.mark) if re.search(WARNING, line)], [])

    def test_00_running_clean(self) -> None:
        self.assertEqual(self.vm.run("systemctl is-active lacp-neighbord", check=False).strip(), "active")
        self.assertEqual(self.vm.run("systemctl show -P NRestarts lacp-neighbord").strip(), "0")
        self.assertNotRegex(self.vm.run("journalctl -b -u lacp-neighbord -o cat"),
                            r"(?m)^lacp-neighbord: ")

    def test_search_converges(self) -> None:
        self.start_helper()
        ll = self.resolved()
        t = time.monotonic()
        self.assertTrue(self.switch.visible(ipaddress.IPv6Address(ll).packed))
        self.assertEqual(self.helper_lls(), [ll])
        self.assertRegex(self.vm.run("ip -6 addr show dev eth1"), r"inet6 fe80::(?!4e44:)")
        tries = self.count(RESOLVING)
        with self.switch.lock:
            srcs = [s for tt, s in self.switch.ns if self.t0 <= tt <= t]
        self.assertGreaterEqual(len(srcs), tries)
        # The search solicits from the helper link-locals, not eth1's own.
        self.assertTrue(all(is_helper(s) for s in srcs), [ipaddress.IPv6Address(s) for s in srcs])
        self.assert_helper_clean()

    def test_periodic_na(self) -> None:
        self.start_helper("-v -n 1000")
        self.resolved()
        t = time.monotonic()
        time.sleep(5)
        self.assertGreaterEqual(self.switch.bmc_nas(t, mac(self.eth1_mac())), 4)
        self.assert_helper_clean()

    def test_gateway_learns_global(self) -> None:
        self.start_helper("-v -n 1000")
        self.resolved()
        # The gateway has no entry for the global until lacp-neighbord creates one.
        bmc = mac(self.eth1_mac())
        self.assertTrue(wait_until(lambda: self.switch.cache.get(BMC_IP) == (bmc, "REACHABLE"), 5),
                        self.switch.cache.get(BMC_IP))
        self.assert_helper_clean()

    def test_gateway_mac_change(self) -> None:
        self.start_helper("-v -n 1000")
        self.resolved()
        mark = self.journal.mark()
        self.switch.mac = GW_MAC2
        self.switch.send_na(mac("33:33:00:00:00:01"), ALL_NODES, solicited=False)
        # The gateway MAC can change the LACP hash, so the helper starts over.
        i, _ = self.wait(r"gateway MAC changed to \S+: restarting helper", since=mark)
        self.wait(RESOLVING, since=i)
        self.resolved(since=i)
        t = time.monotonic()
        time.sleep(3)
        self.assertGreaterEqual(self.switch.bmc_nas(t, mac(self.eth1_mac()), GW_MAC2), 2)
        self.assert_helper_clean()

    def test_keepalive_ns(self) -> None:
        self.start_helper("-v -n 500", pre=self.short_reachable(2000))
        ll = self.resolved()
        mark = self.journal.mark()
        t = time.monotonic()
        time.sleep(10)
        # The helper's NSes keep the entry REACHABLE: no re-resolution and no kernel probes.
        self.assertEqual(self.count(RESOLVING, mark), 0)
        with self.switch.lock:
            srcs = [s for tt, s in self.switch.ns if tt >= t]
        self.assertGreaterEqual(len(srcs), 15)
        self.assertEqual({str(ipaddress.IPv6Address(s)) for s in srcs}, {ll})
        self.assertGreaterEqual(self.switch.bmc_nas(t, mac(self.eth1_mac())), 15)
        self.assert_helper_clean()

    def test_unreachable_restarts(self) -> None:
        self.start_helper("-v -n 1000", pre=self.short_reachable())
        self.resolved()
        mark = self.journal.mark()
        self.switch.mute = True
        i, _ = self.wait(r"gateway address \(fd01::1\) unreachable: stopping helper", 30, mark)
        self.wait(RESOLVING, since=i)
        self.switch.mute = False
        self.resolved(since=i)
        self.assert_helper_clean()

    def test_helper_ll_removed(self) -> None:
        self.start_helper()
        ll = self.resolved()
        mark = self.journal.mark()
        self.vm.run(f"ip -6 addr del {ll}/64 dev eth1")
        i, _ = self.wait(rf"helper link-local removed: {re.escape(ll)}", since=mark)
        again = self.resolved(since=i)
        self.assertEqual(self.helper_lls(), [again])
        self.assert_helper_clean()

    def test_stale_ll_removed_on_start(self) -> None:
        self.start_helper(pre="ip -6 addr add fe80::4e44:1:2:3/64 dev eth1")
        self.wait(r"removing stale helper link-local fe80::4e44:1:2:3")
        self.resolved()
        self.assertNotIn("fe80::4e44:1:2:3", self.helper_lls())
        self.assert_helper_clean()

    def test_stop_removes_ll(self) -> None:
        self.start_helper()
        self.resolved()
        self.vm.run("systemctl stop lacp-neighbord")
        self.assertEqual(self.helper_lls(), [])

    def test_retry(self) -> None:
        self.switch.mute = True
        self.start_helper("-v -t 500")
        lines = [self.wait(RESOLVING)]
        for _ in range(4):
            lines.append(self.wait(RESOLVING, since=lines[-1][0] + 1))
        self.assertAlmostEqual(lines[-1][1] - lines[0][1], 2, delta=0.5)
        addrs = {re.search(RESOLVING, self.journal.lines[i]).group(2) for i, _ in lines}
        self.assertEqual(len(addrs), len(lines))
        self.assertLessEqual(len(self.helper_lls()), 1)
        self.assert_helper_clean()

    def test_give_up_idle(self) -> None:
        self.switch.mute = True
        self.start_helper("-v -t 100")
        self.wait(r"no response from gateway fd01::1 after 64 tries: going idle", 30)
        self.assertEqual(self.count(RESOLVING), 64)
        self.assert_idle()
        # A network state change starts a new search.
        self.switch.mute = False
        mark = self.journal.mark()
        self.vm.run("ip -6 route del default via fd01::1 dev eth1; ip -6 route add default via fd01::1 dev eth1")
        self.resolved(since=mark)
        self.assert_helper_clean()

    def test_no_route_idle(self) -> None:
        self.start_helper(route=False)
        self.assert_idle()
        mark = self.journal.mark()
        self.vm.run("ip -6 route add default via fd01::1 dev eth1")
        self.wait(r"default route via fd01::1", since=mark)
        self.resolved(since=mark)
        self.assert_helper_clean()

    def test_route_lost_idle(self) -> None:
        self.start_helper()
        self.resolved()
        mark = self.journal.mark()
        self.vm.run("ip -6 route del default via fd01::1 dev eth1")
        self.wait(r"lost default route via fd01::1", since=mark)
        self.assert_idle()
        mark = self.journal.mark()
        self.vm.run("ip -6 route add default via fd01::1 dev eth1")
        self.resolved(since=mark)
        self.assert_helper_clean()

    def test_route_change(self) -> None:
        self.start_helper()
        self.resolved()
        mark = self.journal.mark()
        self.vm.run("ip -6 route replace default via fd01::99 dev eth1")
        self.wait(r"default route via fd01::99", since=mark)
        i, _ = self.wait(r"probing gateway fd01::99 via", since=mark)
        self.wait(r"probing gateway fd01::99 via", since=i + 1)
        mark = self.journal.mark()
        self.vm.run("ip -6 route replace default via fd01::1 dev eth1")
        self.wait(r"default route via fd01::1", since=mark)
        self.resolved(since=mark)
        self.assertLessEqual(len(self.helper_lls()), 1)
        self.assert_helper_clean()

    def test_global_lost_idle(self) -> None:
        self.start_helper()
        self.resolved()
        mark = self.journal.mark()
        self.vm.run("ip -6 addr del fd01::2/64 dev eth1")
        self.wait(r"global address removed: fd01::2", since=mark)
        self.assert_idle()
        # With DAD, the address is tentative at first and must not be used yet.
        mark = self.journal.mark()
        self.vm.run("ip -6 addr add fd01::2/64 dev eth1")
        self.wait(r"found global address: fd01::2", since=mark)
        self.resolved(since=mark)
        self.assert_helper_clean()

    def test_takeover_handback(self) -> None:
        self.start_helper("-v -n 1000")
        self.resolved()

        mark = self.journal.mark()
        self.switch.all_visible = True
        self.take_over()
        self.wait(r"lost default route via fd01::1|BMC owns LACP, going idle", since=mark)
        self.assert_idle(5)
        t = time.monotonic()
        time.sleep(3)
        self.assertEqual(self.switch.bmc_nas(t, mac(self.eth1_mac())), 0)

        mark = self.journal.mark()
        self.switch.all_visible = False
        self.switch.pdu = partner_pdu(HOST_MAC)
        self.wait(BACK, since=mark)
        self.wait(r"default route via fd01::1", since=mark)
        self.resolved(since=mark)
        self.assertEqual(self.helper_lls("bond0"), [])
        self.assertTrue(wait_until(lambda: self.switch.bmc_nas(time.monotonic() - 3, mac(self.eth1_mac())) >= 2, 10))
        self.assert_helper_clean()


def load_tests(loader: unittest.TestLoader, tests: unittest.TestSuite, pattern: str | None) -> unittest.TestSuite:
    # Skip the lacp-takeoverd tests inherited from TakeoverdTests.
    return unittest.TestSuite(NeighbordTests(n) for n in sorted(vars(NeighbordTests)) if n.startswith("test_"))


if __name__ == "__main__":
    unittest.main(verbosity=2)

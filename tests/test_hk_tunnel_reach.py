"""What a frp tunnel reaches, as frp 0.72.0 really reached it: the measured table (tests/fixtures/tunnel-reach.json,
measured 2026-11-12: real tunnels in a throwaway namespace, one config spelling of `localIP` against one listener a
port, under five hosts files) run through the reader and the match the tools use (hkinv.tunnel_targets, own_ips,
parse_ss, sock_flags).

A rule about what another program reaches is measured against that program and pinned as a table. The rule before this
one was reasoned from frp's source and Go's, and the measurement found it wrong where nobody had looked: `localhost` as
127.0.0.0/8, `::` as ::1 only, a name as "one of this host's addresses" (127.0.1.1 isn't one), `[::]` taking IPv4 and
`[::ffff:0.0.0.0]` not read as any address. Each of those is a pair here.
- No miss: a listener frp reaches is flagged `exposed:tunnel`, but for KNOWN_MISSES. A miss is the costly direction: a push
  not sent, or the card silent.
- Each over-count (flagged, though frp doesn't reach it) is exactly one named kind, with its pinned count per hosts file:
  NOT_AN_ISSUE (a config that dials nothing, or a listener nobody binds), or KNOWN_LIMITATION, which the user approved
  (docs/limitations.md: "A tunnel target written as a host name is never resolved", approved 2026-11-12, and "An open
  tunnel finding closes when the tunnel's targets stop being readable", approved 2026-11-11). An over-count fails toward a
  push when its listener is on loopback or the tailnet, and changes the words only when it is beyond them. A fix that
  removes a known limitation makes this test fail, and the entry goes."""
import json

import pytest

import hkinv
from hkinv import Proc
from hk_testlib import HK

TABLE = json.loads((HK / "tests" / "fixtures" / "tunnel-reach.json").read_text())
LISTENERS = TABLE["listeners"]
PORT = 41500
SS = 'tcp LISTEN 0 4096 %s:%d 0.0.0.0:* users:(("svc",pid=7,fd=3))\n'

# Names: the targets that are no address. frp resolves them through /etc/hosts or DNS, or fails (the measurement's nameserver
# refused every query); the reader never does, so a name reaches every listener on its port here.
NAMES = {"ip6-localhost", "myself", "nas", "box", "localhost.", "nohost.invalid", "127.1", "my_box", "0"}
# Spellings the reader doesn't take as a host (hkinv.is_target_host): targets not known.
UNREADABLE = {"-", "_", ":", "*", "a b", "x%y"}
LOCALHOSTS = ("localhost", "LOCALHOST")

# Over-counts that are not an issue. Each is (why, which pairs, how many pairs under each hosts file; none is 0).
NOT_AN_ISSUE = {
    "brackets": ("`[::1]` and `[::]` in brackets: frp can't dial either (\"missing port in address\"), so that config "
                 "publishes a dead port and the tunnel itself is broken; the reader takes them as ::1 and ::, which are "
                 "loopback, so a program listening there counts as exposed through the tunnel: the one false push this "
                 "gives (one for a dead tunnel, toward a push)",
                 lambda f, target, listener: target in ("[::1]", "[::]"), {"A": 3, "B": 3, "C": 3, "D": 3, "E": 8}),
    "device lo": ("an any-address listener bound to device lo is counted for a LAN or tailnet target: nobody binds so",
                  lambda f, target, listener: listener == "0.0.0.0 on device lo" and target in ("192.0.2.50", "100.64.0.2"),
                  {"A": 2, "B": 2, "C": 2, "D": 2}),
}

# Over-counts that are a known limitation the user approved: "An open tunnel finding closes when the tunnel's targets stop
# being readable" (2026-11-11) for `unreadable`, and "A tunnel target written as a host name is never resolved" (2026-11-12,
# "Accept (Recommended)": names are not resolved, instead of reading /etc/hosts) for the others; docs/limitations.md.
KNOWN_LIMITATION = {
    "unreadable": ("a spelling the reader doesn't take as a host is targets not known, so every listener counts, as for "
                   "any config the reader doesn't fully read (the user's pick \"Only what it fully reads\", 2026-11-11). "
                   "frp may resolve `-` and `_` through /etc/hosts, and the reader can't place them",
                   lambda f, target, listener: target in UNREADABLE, {"A": 34, "B": 34, "C": 34, "D": 34, "E": 90}),
    "names": ("a name we can't place reaches every listener on its port: frp resolves it through /etc/hosts or DNS "
              "(3 it couldn't resolve, 4 that /etc/hosts gives in A to D; the nameserver refused), the reader never does",
              lambda f, target, listener: target in NAMES, {"A": 106, "B": 106, "C": 106, "D": 106, "E": 56}),
    "localhost, hosts A": ("/etc/hosts gives `localhost` 127.0.0.1 only and the rule counts both loopbacks: a listener on "
                           "[::1] or [::] alone is counted",
                           lambda f, target, listener: f == "A" and target in LOCALHOSTS, {"A": 4}),
    "localhost, hosts C": ("/etc/hosts maps `localhost` to the host's LAN address: frp reaches that address's listeners, "
                           "the rule counts both loopbacks",
                           lambda f, target, listener: f == "C" and target in LOCALHOSTS, {"C": 10}),
    "no localhost line": ("a hosts file with no `localhost` line leaves `localhost` to DNS, which frp asks and the "
                          "reader doesn't (the measurement's nameserver refused, so frp reached nothing): the rule counts "
                          "both loopbacks",
                          lambda f, target, listener: f == "D" and target in LOCALHOSTS, {"D": 16}),
}

# The misses that are the same known limitation: under hosts file C, frp's `localhost` reaches the listener on the LAN
# address and on its IPv4-in-IPv6 form, and the rule doesn't name it for the tunnel. Words only: a LAN address is beyond
# loopback, so the listener is exposed whatever the tunnel does. A hosts file that maps `localhost` to a tailnet address
# was not measured; by the rule it would be a silent miss that decides a push.
KNOWN_MISSES = {("C", "localhost", "LAN 192.0.2.50"), ("C", "localhost", "::ffff:192.0.2.50"),
               ("C", "LOCALHOST", "LAN 192.0.2.50"), ("C", "LOCALHOST", "::ffff:192.0.2.50")}


def config(target):
    return ('[[proxies]]\nname = "p"\ntype = "tcp"\nremotePort = 6000\nlocalPort = %d\n' % PORT
            + ("" if target is None else 'localIP = "%s"\n' % target))


def reached(addresses, target):
    """{listener label: flagged exposed:tunnel}, the tools' own steps: the config read as the reader reads a tunnel's,
    EVERY_LISTENER when its targets aren't known, this host's addresses from `ip -o addr`, each listener from its `ss`
    line. The EVERY_LISTENER step is read_exposure's, written out again here (read_exposure runs `ss` and reads real
    files): it is pinned where read_exposure runs, by test_hk_tool_inventory.py's
    test_read_exposure_stands_every_listener_in_for_a_tunnel_whose_targets_are_not_known."""
    unknown = []
    targets = hkinv.tunnel_targets([Proc(300, "/opt/tun/tunnelc", "tunnelc", ["tunnelc", "-c", "/etc/t.toml"], "", False, (1, 2))],
                                   {"tunnelc"}, read={"/etc/t.toml": config(target).encode()}.get, names=lambda folder: None,
                                   unknown=unknown)
    if unknown:
        targets = targets | {hkinv.EVERY_LISTENER}
    ip_addr = "".join("1: x    inet%s %s/64 scope global x\n" % ("6" if ":" in a else "", a) for a in addresses)
    ips, ok = hkinv.own_ips(lambda argv, timeout: (0, ip_addr, ""))
    assert ok
    got = {}
    for listener in LISTENERS:
        [sock] = hkinv.parse_ss(SS % (listener["ss"], PORT))
        got[listener["label"]] = "exposed:tunnel/%d" % PORT in hkinv.sock_flags(sock, targets, {hkinv._ip(a) for a in ips})
    return got


def pairs():
    """(hosts file, target, listener label, frp reached it, the match flags it), every measured pair."""
    out = []
    for f, measured in sorted(TABLE["files"].items()):
        for target, marks in measured["reached"]:
            got = reached(measured["addresses"], target)
            out += [(f, target, l["label"], mark == "1", got[l["label"]]) for l, mark in zip(LISTENERS, marks)]
    return out


PAIRS = pairs()


def test_the_table_has_every_pair_of_the_five_hosts_files():
    assert len(LISTENERS) == 17 and sorted(TABLE["files"]) == list("ABCDE")
    assert all(len(marks) == len(LISTENERS) for m in TABLE["files"].values() for _, marks in m["reached"])
    assert len(PAIRS) == 4 * 24 * 17 + 13 * 17    # A to D: 24 spellings; E: 13 odd ones


def test_no_listener_frp_reaches_is_missed_but_the_known_ones():
    misses = {(f, t, l) for f, t, l, truth, got in PAIRS if truth and not got}
    assert misses == KNOWN_MISSES


def test_each_over_count_is_one_named_kind_and_no_more():
    over = [(f, t, l) for f, t, l, truth, got in PAIRS if got and not truth]
    kinds = {**NOT_AN_ISSUE, **KNOWN_LIMITATION}
    why = {p: [name for name, (_, rule, _c) in kinds.items() if rule(*p)] for p in over}
    assert [p for p, names in why.items() if len(names) != 1] == []    # unexplained, or explained twice
    counts = {(f, name): 0 for name in kinds for f in "ABCDE"}
    for p, [name] in why.items():
        counts[p[0], name] += 1
    assert counts == {(f, name): kinds[name][2].get(f, 0) for name in kinds for f in "ABCDE"}


@pytest.mark.parametrize("target, listener", [
    ("localhost", "::ffff:127.0.0.1"), ("127.0.0.1", "::ffff:0.0.0.0"), ("::", "127.0.0.1"), ("::", "::1"),
    ("::", "::ffff:127.0.0.1"), ("box", "127.0.1.1"), ("::1", ":: dual-stack"), ("::1", ":: v6only")])
def test_the_pairs_the_reviews_named_are_reached_under_hosts_files_a_and_b(target, listener):
    for f in "AB":
        assert [(t, l, truth, got) for g, t, l, truth, got in PAIRS if (g, t, l) == (f, target, listener)] == \
            [(target, listener, True, True)]


@pytest.mark.parametrize("target, listener", [
    ("localhost", "127.0.0.2"), ("localhost", "127.0.0.53"), ("localhost", "LAN 192.0.2.50"), ("::1", "0.0.0.0"),
    ("::1", "::ffff:0.0.0.0"), ("2001:db8::50", "0.0.0.0"), ("127.0.0.1", ":: v6only"), ("192.0.2.50", ":: v6only"),
    ("127.0.0.2", "127.0.0.1")])
def test_the_pairs_the_reviews_named_are_not_reached_under_hosts_files_a_and_b(target, listener):
    for f in "AB":
        assert [(truth, got) for g, t, l, truth, got in PAIRS if (g, t, l) == (f, target, listener)] == [(False, False)]

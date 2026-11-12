"""What a frp tunnel reaches, as frp 0.72.0 really reached it: the measured table (tests/fixtures/tunnel-reach.json, design
check 5, 2026-11-12: real tunnels in a throwaway namespace, one config spelling of `localIP` against one listener a port)
run through the reader and the match the tools use (hkinv.tunnel_targets, own_ips, parse_ss, sock_flags).

A rule about what another program reaches is measured against that program and pinned as a table. The rule before this
one was reasoned from frp's source and Go's, and the measurement found it wrong where nobody had looked: `localhost` as
127.0.0.0/8, `::` as ::1 only, a name as "one of this host's addresses" (127.0.1.1 isn't one), `[::]` taking IPv4 and
`[::ffff:0.0.0.0]` not read as any address. Each of those is a pair here.
- No miss: a listener frp reaches is always flagged `exposed:tunnel`. A miss is the costly direction: a push not sent.
- Each over-count (flagged, though frp doesn't reach it) is one of ACCEPTED, with its reason, and each reason still has
  a pair: an over-count fails toward a push."""
import json

import pytest

import hkinv
from hkinv import Proc
from hk_testlib import HK

TABLE = json.loads((HK / "tests" / "fixtures" / "tunnel-reach.json").read_text())
LISTENERS = TABLE["listeners"]
PORT = 41500
SS = 'tcp LISTEN 0 4096 %s:%d 0.0.0.0:* users:(("svc",pid=7,fd=3))\n'

# Names: the targets that are no address. frp resolves them through /etc/hosts (or fails); the reader never does, so a
# name reaches every listener on its port here.
NAMES = {"ip6-localhost", "myself", "nas", "box", "localhost.", "nohost.invalid", "127.1"}
# Each over-count we accept: (why, which pairs, how many pairs in hosts file A, in B). Design check 5 weighed each one.
ACCEPTED = {
    "name": ("a name we can't place reaches every listener on its port: 3 frp can't resolve and 4 /etc/hosts gives",
             lambda f, target, listener: target in NAMES, 106, 106),
    "no target": ("`-` and `_` are no target the reader takes (no letter, no digit, no address): targets not known, so "
                  "every listener, as for any config the reader doesn't fully read",
                  lambda f, target, listener: target in ("-", "_"), 34, 34),
    "brackets": ("`[::1]` in brackets: frp can't dial it (\"missing port in address\"), so that config publishes a dead "
                 "port; the reader takes it as ::1",
                 lambda f, target, listener: target == "[::1]", 3, 3),
    "hosts A": ("`localhost` is both loopbacks, and a hosts file like A gives it 127.0.0.1 only: a listener on [::1] or [::] "
                "alone is counted",
                lambda f, target, listener: f == "A" and target in ("localhost", "LOCALHOST") and listener in ("::1", ":: v6only"),
                4, 0),
    "device lo": ("an any-address listener bound to device lo is counted for a LAN or tailnet target: nobody binds so",
                  lambda f, target, listener: listener == "0.0.0.0 on device lo" and target in ("192.0.2.50", "100.64.0.2"),
                  2, 2),
}


def config(target):
    return ('[[proxies]]\nname = "p"\ntype = "tcp"\nremotePort = 6000\nlocalPort = %d\n' % PORT
            + ("" if target is None else 'localIP = "%s"\n' % target))


def reached(addresses, target):
    """{listener label: flagged exposed:tunnel}, the tools' own steps: the config read as the reader reads a tunnel's,
    EVERY_LISTENER when its targets aren't known (read_exposure), this host's addresses from `ip -o addr`, each
    listener from its `ss` line."""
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


def test_the_table_is_the_measured_one():
    assert len(LISTENERS) == 17 and sorted(TABLE["files"]) == ["A", "B"]
    assert all(len(marks) == len(LISTENERS) for m in TABLE["files"].values() for _, marks in m["reached"])
    assert len(PAIRS) == 2 * 24 * 17


def test_no_listener_frp_reaches_is_missed():
    misses = [(f, t, l) for f, t, l, truth, got in PAIRS if truth and not got]
    assert misses == []


def test_each_over_count_is_one_we_accept_and_no_more():
    over = [(f, t, l) for f, t, l, truth, got in PAIRS if got and not truth]
    why = {p: [name for name, (_, rule, _a, _b) in ACCEPTED.items() if rule(*p)] for p in over}
    assert [p for p, names in why.items() if len(names) != 1] == []    # unexplained, or explained twice
    counts = {(f, name): 0 for name in ACCEPTED for f in "AB"}
    for p, [name] in why.items():
        counts[p[0], name] += 1
    assert counts == {(f, name): ACCEPTED[name][2 if f == "A" else 3] for name in ACCEPTED for f in "AB"}


@pytest.mark.parametrize("target, listener", [
    ("localhost", "::ffff:127.0.0.1"), ("localhost", "::ffff:0.0.0.0"), ("127.0.0.1", "::ffff:0.0.0.0"),
    ("::", "127.0.0.1"), ("::", "::1"), ("::", "::ffff:127.0.0.1"), ("box", "127.0.1.1"), ("::1", ":: dual-stack"),
    ("::1", ":: v6only")])
def test_the_pairs_the_reviews_named_are_reached_in_both_files(target, listener):
    for f in "AB":
        assert [(t, l, truth, got) for g, t, l, truth, got in PAIRS if (g, t, l) == (f, target, listener)] == \
            [(target, listener, True, True)]


@pytest.mark.parametrize("target, listener", [
    ("localhost", "127.0.0.2"), ("localhost", "127.0.0.53"), ("localhost", "LAN 192.0.2.50"), ("::1", "0.0.0.0"),
    ("2001:db8::50", "0.0.0.0"), ("127.0.0.1", ":: v6only"), ("192.0.2.50", ":: v6only"), ("127.0.0.2", "127.0.0.1")])
def test_the_pairs_the_reviews_named_are_not_reached_in_both_files(target, listener):
    for f in "AB":
        assert [(truth, got) for g, t, l, truth, got in PAIRS if (g, t, l) == (f, target, listener)] == [(False, False)]

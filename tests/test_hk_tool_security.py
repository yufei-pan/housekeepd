"""The Security card tool (housekeepd/tools/security/run): the parser, the judge against each test host's expected
list (tests/fixtures/expected) on made-up `ss -HltnupS` captures in the shape of real ones (tests/fixtures/sockets),
and whole runs."""
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import time

import pytest

from hk_testlib import HK, load_run, py39
from hkcore import blocks
from hkcore.blocks import strip_spans

mod = load_run("security")
EXP = HK / "tests" / "fixtures" / "expected"    # the test fleet's lists
HOSTS = ["hub", "router", "vm1", "gpu1", "web1", "vps", "kvm"]

# `systemctl list-sockets --all --no-legend --plain`: cockpit holds *:10676 (dual stack, listed as [::]:10676), a backup relay holds 10091
SOCKET_UNITS = """\
0.0.0.0:111                                rpcbind.socket                          rpcbind.service
[::]:111                                   rpcbind.socket                          rpcbind.service
[::]:10676                                  cockpit.socket                          cockpit.service
0.0.0.0:22                                 ssh.socket                              ssh.service
[::]:22                                    ssh.socket                              ssh.service
192.0.2.1:10091                             backup-relay.socket                     backup-relay.service
@ISCSIADM_ABSTRACT_NAMESPACE               iscsid.socket                           iscsid.service
audit 1                                    systemd-journald-audit.socket           systemd-journald.service
kobject-uevent 1                           systemd-udevd-kernel.socket             systemd-udevd.service
/run/cockpit/session                       cockpit-session.socket                  -
/run/dbus/system_bus_socket                dbus.socket                             dbus.service
"""


def fixture(host):
    return (HK / "tests" / "fixtures" / "sockets" / (host + ".txt")).read_text()


def ss(*lines):
    return "\n".join(lines) + "\n"


def tcp(local, users=""):
    return "tcp   LISTEN 0      4096   %-30s 0.0.0.0:*  %s" % (local, users)


def udp(local, users=""):
    return "udp   UNCONN 0      0      %-30s 0.0.0.0:*  %s" % (local, users)


def u(*names):    # systemd is pid 1, as on a host
    return "users:(%s)" % ",".join('("%s",pid=%d,fd=3)' % (n, 1 if n == "systemd" else 100 + i) for i, n in enumerate(names))


def warn_keys(findings):
    return {f.key for f in findings if f.level == "warn"}


def expect(*lines):
    return mod.parse_expected("\n".join(lines) + "\n")


def judge(text, expected, host="h"):
    return mod.judge(mod.parse_ss(text), expected, host, SOCKET_UNITS)


# -- the test fleet's lists against its captures ---------------------------------------------------------

@pytest.mark.parametrize("host,expected", [
    ("hub", {"tcp/10676:cockpit.socket", "tcp/11079:python3", "tcp/10403:docker-proxy", "tcp/10689:docker-proxy"}),
    ("web1", {"tcp/10676:cockpit.socket", "tcp/11248:monitor"}),
    ("router", {"tcp/10676:cockpit.socket"}), ("vps", {"tcp/10676:cockpit.socket"}),
    ("vm1", set()), ("gpu1", set()), ("kvm", set())])
def test_each_capture_judged_against_its_list(host, expected):
    f = mod.judge(mod.parse_ss(fixture(host)), mod.load_expected(EXP / ("%s.txt" % host)), host, sockets=SOCKET_UNITS)
    assert {k.split(":", 1)[1] for k in warn_keys(f)} == expected
    assert not [x for x in f if x.level != "warn"]    # nothing else: every host has a list


def test_cockpit_is_named_by_its_socket_unit():
    f = mod.judge(mod.parse_ss(fixture("hub")), mod.load_expected(EXP / "hub.txt"), "hub", sockets=SOCKET_UNITS)
    text = next(x.text for x in f if x.key == "listen:tcp/10676:cockpit.socket")
    assert text == "cockpit.socket listens on * port 10676/tcp, not on the expected list"
    # without the socket list the process is all there is
    f = mod.judge(mod.parse_ss(fixture("router")), mod.load_expected(EXP / "router.txt"), "router")
    assert f[0].text == "systemd listens on * port 10676/tcp, not on the expected list"
    assert f[0].key == "listen:tcp/10676:systemd"


def test_socket_relay_is_expected_by_its_process_or_its_socket_unit():
    line = tcp("192.0.2.1:10091", u("systemd"))
    assert judge(line, expect("tcp 10091 systemd")) == []
    assert judge(line, expect("tcp 10091 backup-relay.socket")) == []
    assert warn_keys(judge(line, expect("tcp 2223 systemd"))) == {"listen:tcp/10091:backup-relay.socket"}


@pytest.mark.parametrize("held", [("systemd",), ("cockpit-tls", "systemd"), ("(sd-gens", "systemd"),
                                  ("systemd", "cockpit-tls")])
def test_a_socket_units_listener_is_the_units_whoever_holds_it_beside_systemd(held):
    """The unit's service holds the socket too while it runs, and so for a moment does a child systemd has just forked:
    the listener is the unit's all the same, in its key, on the list and in the words."""
    line = tcp("*:10676", u(*held))
    assert judge(line, expect("tcp 10676 cockpit.socket")) == []
    assert judge(line, expect("tcp 10676 " + held[0])) == []    # a line that names a holder still covers it
    [f] = judge(line, expect("tcp 22 sshd"))
    assert (f.key, f.text) == ("listen:tcp/10676:cockpit.socket",
                               "cockpit.socket listens on * port 10676/tcp, not on the expected list")


def test_a_program_on_a_socket_units_port_without_systemd_is_its_own():
    """The port is the unit's only while systemd holds it: another program there is a new listener."""
    f = judge(tcp("*:10676", u("nc")), expect("tcp 10676 cockpit.socket"))
    assert warn_keys(f) == {"listen:tcp/10676:nc"}


def test_another_programs_own_socket_on_a_socket_units_port_is_its_own():
    """A program can bind a UDP port that a socket unit holds (SO_REUSEADDR), and take its datagrams: two sockets, and
    only the one pid 1 holds is the unit's."""
    text = ss(udp("0.0.0.0:111", u("systemd")), udp("0.0.0.0:111", u("nc")))
    assert warn_keys(judge(text, expect("udp 111 rpcbind.socket"))) == {"listen:udp/111:nc"}


# -- what counts as beyond ------------------------------------------------------------------------------------

def test_loopback_and_tailnet_are_ignored():
    text = ss(tcp("127.0.0.1:10728", u("x")), tcp("127.9.9.9:1", u("x")), tcp("[::1]:2", u("x")), tcp("127.0.0.53%lo:53", u("x")),
              tcp("100.64.0.1:3", u("x")), tcp("100.127.255.254:4", u("x")), tcp("100.64.0.12%tailscale0:5", u("x")),
              tcp("[fd7a:115c:a1e0:ab12::1]:6", u("x")), tcp("[fd7a:115c:a1e0::14]%tailscale0:7", u("x")),
              tcp("[::ffff:127.0.0.1]:8", u("x")))
    assert judge(text, expect("tcp 22 sshd")) == []
    assert mod.classify(mod.parse_ss(text), []) == []


def test_link_local_and_lan_count_as_beyond():
    text = ss(udp("[fe80::21]%eth0:546", u("systemd-network")), tcp("192.0.2.2:53", u("dnsmasq")),
              tcp("100.128.0.1:9", u("a")), tcp("[fd7b::1]:10", u("b")), tcp("10.0.0.5:11", u("c")), tcp("172.20.0.1:12", u("d")),
              udp("0.0.0.0%eth1:67", u("dnsmasq")), tcp("*:13", u("e")), tcp("[::]:14", u("f")), tcp("0.0.0.0:15", u("g")))
    assert {m.sock.port for m in mod.classify(mod.parse_ss(text), [])} == {546, 53, 9, 10, 11, 12, 67, 13, 14, 15}
    assert judge(text, expect("udp 546 systemd-network", "tcp 53 dnsmasq", "udp 67 dnsmasq")) != []    # the rest warn
    assert warn_keys(judge(text, expect("udp 546 systemd-network", "tcp 53 dnsmasq", "udp 67 dnsmasq"))) == {
        "listen:tcp/%d:%s" % pn for pn in zip((9, 10, 11, 12, 13, 14, 15), "abcdefg")}


# -- matching ------------------------------------------------------------------------------------------------

def test_random_port_entry_and_process_prefix_match():
    exp = expect("udp * rpc.statd", "tcp 10429 pveproxy", "tcp 10130 spiceproxy")
    text = ss(udp("0.0.0.0:10936", u("rpc.statd")), udp("[::]:10962", u("rpc.statd")),
              tcp("*:10429", u("pveproxy worker", "pveproxy")), tcp("*:10130", u("spiceproxy work", "spiceproxy")))
    assert judge(text, exp) == []
    # a prefix must end at a space: "pveproxy" is not "pveproxyX", and the proto must agree
    assert warn_keys(judge(ss(tcp("*:10429", u("pveproxyX"))), exp)) == {"listen:tcp/10429:pveproxyX"}
    assert warn_keys(judge(ss(tcp("0.0.0.0:10936", u("rpc.statd"))), exp)) == {"listen:tcp/10936:rpc.statd"}
    assert warn_keys(judge(ss(udp("0.0.0.0:53", u("rpc.statdx"))), exp)) == {"listen:udp/53:rpc.statdx"}


def test_process_dash_matches_any_and_the_port_must_equal():
    assert judge(ss(tcp("0.0.0.0:80", u("anything"))), expect("tcp 80 -")) == []
    assert judge(ss(tcp("0.0.0.0:80", u("anything"))), expect("tcp 80")) == []    # no process = any
    assert warn_keys(judge(ss(tcp("0.0.0.0:81", u("anything"))), expect("tcp 80 -"))) == {"listen:tcp/81:anything"}


def test_any_of_the_socket_users_can_match():
    text = ss(tcp("0.0.0.0:111", u("rpcbind", "systemd")), tcp("0.0.0.0:22", u("sshd", "systemd")))
    assert judge(text, expect("tcp 111 rpcbind", "tcp 22 sshd")) == []
    assert judge(text, expect("tcp 111 systemd", "tcp 22 systemd")) == []


def test_kernel_socket_without_process():
    text = ss(tcp("0.0.0.0:10078"), tcp("[::]:10078"), tcp("0.0.0.0:11027"), udp("0.0.0.0:11092"))
    assert [s.names for s in mod.parse_ss(text)] == [["kernel"]] * 4
    assert judge(text, expect("tcp 10078 kernel", "tcp * kernel", "udp * kernel")) == []
    f = judge(text, expect("tcp 10078 kernel"))
    assert warn_keys(f) == {"listen:tcp/11027:kernel", "listen:udp/11092:kernel"}
    assert next(x.text for x in f if x.key == "listen:tcp/11027:kernel") == "kernel listens on 0.0.0.0 port 11027/tcp, not on the expected list"


def test_one_warn_per_proto_and_port_with_every_address():
    text = ss(tcp("0.0.0.0:10403", u("docker-proxy")), tcp("[::]:10403", u("docker-proxy")), udp("0.0.0.0:10403", u("docker-proxy")))
    f = judge(text, expect("tcp 22 sshd"))
    assert [(x.key, x.text) for x in f] == [
        ("listen:tcp/10403:docker-proxy", "docker-proxy listens on 0.0.0.0, [::] port 10403/tcp, not on the expected list"),
        ("listen:udp/10403:docker-proxy", "docker-proxy listens on 0.0.0.0 port 10403/udp, not on the expected list")]


def test_no_list_file_warns_everything_and_notes():
    assert mod.load_expected(EXP / "nosuchhost.txt") is None
    text = ss(tcp("0.0.0.0:22", u("sshd")), tcp("127.0.0.1:1", u("x")), udp("[::]:10195", u("avahi-daemon")))
    f = judge(text, None, "newbox")
    assert [(x.level, x.key) for x in f] == [("warn", "listen:tcp/22:sshd"), ("warn", "listen:udp/10195:avahi-daemon"), ("note", "no-list")]
    assert next(x.text for x in f if x.key == "no-list") == "no expected list for newbox"
    assert plain_line(mod.classify(mod.parse_ss(text), None)) == \
        "2 listening ports beyond loopback and the tailnet, 2 not expected"


def test_parser_is_tolerant_of_odd_lines_and_names_with_spaces():
    text = "garbage\n\nnetid state\n" + tcp("0.0.0.0:abc", u("x")) + "\n" + tcp("*:10429", u("pveproxy worker", "pveproxy worker", "pveproxy")) + "\n"
    s = mod.parse_ss(text)
    assert len(s) == 1 and s[0].names == ["pveproxy worker", "pveproxy"] and s[0].port == 10429
    e = mod.parse_expected("TCP   22   sshd  # c\nbad line\nudp x y\n# tcp 1 z\n\nudp * -\ntcp 7 \n")
    assert [(x.proto, x.port, x.process, x.comment) for x in e] == [("tcp", 22, "sshd", "c"), ("udp", "*", "-", ""), ("tcp", 7, "-", "")]


@pytest.mark.parametrize("host", ["hub", "gpu1", "web1", "vps", "kvm"])
def test_tailscaled_random_port_probes_are_expected(host):
    probe = udp("0.0.0.0:47258", u("tailscaled")) + "\n" + udp("[::]:51111", u("tailscaled"))
    exp = mod.load_expected(EXP / (host + ".txt"))
    assert warn_keys(mod.judge(mod.parse_ss(fixture(host) + probe + "\n"), exp, host, SOCKET_UNITS)) == \
        warn_keys(mod.judge(mod.parse_ss(fixture(host)), exp, host, SOCKET_UNITS))
    assert ("udp", 41641) in {(e.proto, e.port) for e in exp}    # the fixed port stays listed
    # only tailscaled gets a random port: another process on a random UDP port still warns
    other = udp("0.0.0.0:47259", u("python3"))
    assert "listen:udp/47259:python3" in warn_keys(mod.judge(mod.parse_ss(other), exp, host))


@pytest.mark.parametrize("host", ["web1", "vps"])
def test_pihole_ftl_random_port_sockets_are_expected(host):
    """Found in the live check: pihole-FTL (dnsmasq) opens unconnected UDP sockets on random ports for its upstream
    queries; one showed up on web1 as a warn for a few minutes."""
    probe = udp("0.0.0.0:33223", u("pihole-FTL"))
    exp = mod.load_expected(EXP / (host + ".txt"))
    assert warn_keys(mod.judge(mod.parse_ss(fixture(host) + probe + "\n"), exp, host, SOCKET_UNITS)) == \
        warn_keys(mod.judge(mod.parse_ss(fixture(host)), exp, host, SOCKET_UNITS))
    assert ("udp", 53) in {(e.proto, e.port) for e in exp}    # the fixed port stays listed
    # only pihole-FTL gets a random port, and only on UDP
    assert "listen:udp/33224:python3" in warn_keys(mod.judge(mod.parse_ss(udp("0.0.0.0:33224", u("python3"))), exp, host))
    assert "listen:tcp/33225:pihole-FTL" in warn_keys(mod.judge(mod.parse_ss(tcp("0.0.0.0:33225", u("pihole-FTL"))), exp, host))


def test_card_counts_are_per_proto_and_port_like_the_warns():
    text = ss(tcp("0.0.0.0:10403", u("a")), tcp("[::]:10403", u("a")), tcp("0.0.0.0:22", u("sshd")), tcp("[::]:22", u("sshd")))
    exp = expect("tcp 22 sshd")
    assert plain_line(mod.classify(mod.parse_ss(text), exp)) == "2 listening ports beyond loopback and the tailnet, 1 not expected"
    assert len(judge(text, exp)) == 1


def test_the_same_socket_on_two_lines_is_one_listener():
    text = ss(tcp("203.0.113.4:10390", u("turnserver")), tcp("203.0.113.4:10390", u("turnserver", "other")))
    m = mod.classify(mod.parse_ss(text), expect("tcp 10390 turnserver"))
    assert len(m) == 1 and m[0].sock.names == ["turnserver", "other"]


# -- card line and detail ---------------------------------------------------------------------------------------

def test_card_line_all_expected_carries_the_unreviewed_mark():
    exp = mod.load_expected(EXP / "gpu1.txt")
    line = plain_line(mod.classify(mod.parse_ss(fixture("gpu1")), exp))
    assert line == "3 listening ports beyond loopback and the tailnet, all expected (seeded 2026-11-01, not reviewed)"
    reviewed = mod.parse_expected("tcp 22 sshd # checked\ntcp 10624 .llm-wrapped\nudp 41641 tailscaled\n")
    assert plain_line(mod.classify(mod.parse_ss(fixture("gpu1")), reviewed)).endswith("3 listening ports beyond loopback and the tailnet, all expected")


def test_card_line_with_unexpected_ones_and_none():
    exp = mod.load_expected(EXP / "web1.txt")
    line = plain_line(mod.classify(mod.parse_ss(fixture("web1")), exp, SOCKET_UNITS))
    assert line == "21 listening ports beyond loopback and the tailnet, 2 not expected"
    assert plain_line([]) == "no listening ports beyond loopback and the tailnet"
    assert plain_line(mod.classify(mod.parse_ss(ss(tcp("*:1", u("a")))), [])) == "1 listening port beyond loopback and the tailnet, 1 not expected"


def test_detail_lists_every_beyond_socket_with_its_entry():
    exp = mod.load_expected(EXP / "router.txt")
    lines = mod.detail_lines(mod.classify(mod.parse_ss(fixture("router")), exp, SOCKET_UNITS))
    assert len(lines) == 14
    assert "tcp 192.0.2.2:53  dnsmasq  = tcp 53 dnsmasq  # seeded 2026-11-01, not reviewed" in lines
    assert "tcp *:10676  systemd (cockpit.socket)  NOT EXPECTED" in lines
    assert any(l.startswith("udp 0.0.0.0%eth1:67  dnsmasq  = udp 67 dnsmasq  # seeded") for l in lines)


# -- whole runs -------------------------------------------------------------------------------------------------

def fake_run(ss_text, sockets_text=SOCKET_UNITS, rc=0, sockets_rc=0, ip=None):
    """`ip`: what `ip -d -j addr` answers, (exit, text), or None where there is no `ip`."""
    def run(argv, timeout=10):
        if argv[0] == "ss":
            return rc, ss_text, "" if rc == 0 else "ss: boom"
        if argv == ["ip", "-d", "-j", "addr"] and ip is not None:
            return ip[0], ip[1], ""
        if argv[:2] == ["systemctl", "list-sockets"]:
            return sockets_rc, sockets_text, "" if sockets_rc == 0 else "Failed to connect to bus"
        return 127, "", "not found"
    return run


BOOTED = tempfile.TemporaryDirectory(prefix="hk-booted-")    # a host's root where systemd is the init (sd_booted(3)'s test)
os.makedirs(os.path.join(BOOTED.name, "run", "systemd", "system"))


def go(host, ss_text, argv=(), expected_dir=None, root=BOOTED.name, **kw):
    out = io.StringIO()
    rc = mod.main(list(argv), run=fake_run(ss_text, **kw), expected_dir=expected_dir or EXP, out=out,
                  read_cmdline=lambda pid: None, root=root)
    return rc, nothing_missed(rc, out.getvalue())


def nothing_missed(rc, text):
    """`text`: in every run that goes through here, "nothing to read" stands beside no finding and no gap."""
    from hkcore import blocks
    said = blocks.parse(text)
    assert not (said.quiet and (rc or said.findings or said.unknown or re.search("not (known|read|reviewed|on the list)", text))), text
    return text


def test_whole_run_hub_fixture(monkeypatch):
    monkeypatch.setenv("HK_HOST", "hub")
    rc, text = go("hub", fixture("hub"))
    assert rc == 0
    assert text.splitlines()[0] == "44 listening ports beyond loopback and the tailnet, {{warn:4 not expected}}"
    from hkcore import blocks
    parsed = blocks.parse(text)
    assert sorted(f.key for f in parsed.findings) == ["listen:tcp/10403:docker-proxy", "listen:tcp/10676:cockpit.socket", "listen:tcp/10689:docker-proxy",
                                                         "listen:tcp/11079:python3"]
    assert all(f.level == "warn" for f in parsed.findings) and not parsed.actions and not parsed.bad_lines
    assert "```log" not in text


def test_whole_run_detail_and_no_list_host(monkeypatch, tmp_path):
    monkeypatch.setenv("HK_HOST", "gpu1")
    rc, text = go("gpu1", fixture("gpu1"), ["--detail"])
    assert "```log listeners beyond loopback and the tailnet" in text and "tcp 0.0.0.0:10624  .llm-wrapped  = tcp 10624 .llm-wrapped" in text
    monkeypatch.setenv("HK_HOST", "Newbox.example")
    rc, text = go("newbox", fixture("gpu1"), expected_dir=tmp_path)
    assert text.splitlines()[0].startswith("3 listening ports") and "note [no-list] no expected list for newbox" in text


def test_a_host_whose_every_port_and_target_is_expected_has_nothing_to_read(monkeypatch, tunnel_host, tmp_path):
    """Its lines then say "all expected" and nothing else. A port or a target that isn't, one nobody looked at (an
    Expected tap on the state ends the finding, and its line stays), or a list nobody has read yet is something to read."""
    from hkcore import blocks
    app = ss(tcp("0.0.0.0:6543", u("appd")))
    monkeypatch.setenv("HK_HOST", "web1")
    listed = lists(tmp_path, "tcp 6543 appd\ntunnel 6543\n")
    assert tunnel_go(tunnel_host, app, expected_dir=listed)[2].quiet is True
    assert tunnel_go(tunnel_host, app, expected_dir=lists(tmp_path, "tcp 6543 appd\n"))[2].quiet is False    # the target
    assert tunnel_go(tunnel_host, app, expected_dir=lists(tmp_path, "tunnel 6543\n"))[2].quiet is False    # the port
    seeded = lists(tmp_path, "tcp 6543 appd  # seeded 2026-11-01, not reviewed\ntunnel 6543\n")
    assert tunnel_go(tunnel_host, app, expected_dir=seeded)[2].quiet is False    # the socket's line
    seeded = lists(tmp_path, "tcp 6543 appd\ntunnel 6543  # seeded 2026-11-01, not reviewed\n")
    assert tunnel_go(tunnel_host, app, expected_dir=seeded)[2].quiet is False    # the target's line
    nothing = lists(tmp_path, "tunnel 6543\n")
    assert tunnel_go(tunnel_host, ss(LOOPBACK_APP), expected_dir=nothing)[2].quiet is True    # no port at all is fine too
    tunnel_host.put("etc/t.toml", '[[proxies]]\nlocalIP = "-"\nlocalPort = 6543\n')    # a target nobody can tell, Expected
    _, text, parsed = tunnel_go(tunnel_host, app, ["expected=tunnel:unknown:tunneld"], lists(tmp_path, "tcp 6543 appd\n"))
    assert not parsed.findings and not parsed.quiet and "Tunnel targets not known" in text
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: None)    # no list of tunnel programs, and that is Expected
    text = tunnel_go(tunnel_host, app, ["expected=tunnel:no-list"], lists(tmp_path, "tcp 6543 appd\n"))[1]
    assert not blocks.parse(text).findings and not blocks.parse(text).quiet and hkinv.TUNNEL_NO_LIST in text


def test_ss_failing_fails_the_tool(monkeypatch, capsys):
    monkeypatch.setenv("HK_HOST", "hub")
    rc, text = go("hub", "", rc=127)
    assert rc == 1 and text == "" and "ss -HltnupS failed" in capsys.readouterr().err


# -- a listener on container networks only ------------------------------------------------------------------------

def link(name, kind=None, *ips, master=None, **fields):
    """One interface as `ip -d -j addr` prints it (iproute2 6.1 to 7.4 on real hosts), the fields the tool reads."""
    out = {"ifname": name, "addr_info": [{"family": "inet6" if ":" in ip else "inet", "local": ip} for ip in ips], **fields}
    if kind:
        out["linkinfo"] = {"info_kind": kind}
    if master:
        out["master"] = master
    return out


def bridge(name, *ips):
    return link(name, "bridge", *ips)


def veth(name, master, peer="container"):
    """A container's port, its other end in another network namespace; `peer`: the other end's name when it is in this one."""
    return link(name, "veth", master=master, link_index=2, link_netnsid=0) if peer == "container" else \
        link(name, "veth", master=master, link=peer)


def addrs(*links):
    return json.dumps([link("lo", None, "127.0.0.1", "::1"), link("eth0", None, "192.0.2.10", "192.0.2.11")] + list(links))


def listeners_of(ss_text, ip, argv=(), expected_dir=None):
    """(the card's text, its parsed findings) of a whole run where `ip -d -j addr` answers `ip`."""
    rc, text = go("vps", ss_text, argv, expected_dir=expected_dir, ip=ip if isinstance(ip, tuple) else (0, ip))
    assert rc == 0
    return strip_spans(text), blocks.parse(text).findings


@pytest.fixture
def vps_env(monkeypatch):
    monkeypatch.setenv("HK_HOST", "vps")


DOCKER = addrs(bridge("docker0", "198.51.100.1", "fe80::1"), veth("veth1", "docker0"), veth("veth2", "docker0"),
               bridge("br-empty", "203.0.113.1"))    # a network with no container up has no port
SSHD = tcp("0.0.0.0:22", u("sshd"))


def test_a_listener_on_container_networks_only_is_named_on_the_card_and_is_no_finding(vps_env):
    text, found = listeners_of(ss(SSHD, tcp("198.51.100.1:41931", u("testd")), udp("203.0.113.1:41932", u("other")),
                                  tcp("[::ffff:198.51.100.1]:41933", u("mapped")), tcp("[fe80::1]%docker0:41934", u("local"))), DOCKER)
    assert found == [] and "```status" not in text
    assert text.startswith("1 listening port beyond loopback and the tailnet, all expected")
    assert ("On container networks only, not on the list: local on [fe80::1]%docker0 port 41934/tcp, mapped on "
            "[::ffff:198.51.100.1] port 41933/tcp, other on 203.0.113.1 port 41932/udp, testd on 198.51.100.1 port 41931/tcp\n") in text
    # the interface `ss` names decides for an address two bridges hold, one of which leads out
    both = addrs(bridge("docker0", "fe80::1"), bridge("br0", "fe80::1"), link("eth1", None, master="br0"))
    assert listeners_of(ss(SSHD, tcp("[fe80::1]%docker0:41934", u("local"))), both)[1] == []
    text, _ = listeners_of(ss(*[tcp("198.51.100.1:%d" % (41000 + n), u("testd")) for n in range(17)]), DOCKER)
    assert text.count("port 410") == mod.ALONE_SHOWN == 14 and "port 41013/tcp and 3 more\n" in text


@pytest.mark.parametrize("exe", ["/usr/local/bin/node", "/usr/local/bin/node (deleted)"], ids=["as installed", "replaced"])
def test_a_listener_on_container_networks_only_goes_by_its_exes_name_too(vps_env, tmp_path, exe):
    """Node names its main thread: its exe says it is node, one that an upgrade has replaced since too, so a list line
    covers it and the card names no `MainThread`."""
    (tmp_path / "root" / "run" / "systemd" / "system").mkdir(parents=True)
    (tmp_path / "root" / "proc" / "42").mkdir(parents=True)
    os.symlink(exe, tmp_path / "root" / "proc" / "42" / "exe")
    (tmp_path / "vps.txt").write_text("tcp 22 sshd\ntcp 41931 node\n")
    here = ss(SSHD, tcp("198.51.100.1:41931", 'users:(("MainThread",pid=42,fd=3))'),
              tcp("198.51.100.1:41932", 'users:(("MainThread",pid=42,fd=4))'))
    out = io.StringIO()
    rc = mod.main(["--detail"], run=fake_run(here, ip=(0, DOCKER)), expected_dir=tmp_path, out=out,
                  read_cmdline={42: ["node", "/srv/site/serve.mjs"]}.get, root=str(tmp_path / "root"))
    text = strip_spans(out.getvalue())
    assert rc == 0 and "MainThread" not in text and "= tcp 41931 node" in text
    assert "not on the list: node on 198.51.100.1 port 41932/tcp\n" in text


def test_the_detail_lists_them_apart_and_a_list_line_or_a_tap_covers_one(vps_env, tmp_path):
    (tmp_path / "vps.txt").write_text("tcp 22 sshd\ntcp 41931 testd  # mine\n")
    here = ss(SSHD, tcp("198.51.100.1:41931", u("testd")), tcp("198.51.100.1:41932", u("other")), tcp("198.51.100.1:41933", u("tapped")))
    text, found = listeners_of(here, DOCKER, ["--detail", "expected=listen:tcp/41933:tapped"], expected_dir=tmp_path)
    assert found == [] and "not on the list: other on 198.51.100.1 port 41932/tcp\n" in text
    log = text.split("```log listeners on container networks only\n")[1].split("```")[0].splitlines()
    assert log == ["tcp 198.51.100.1:41931  testd  = tcp 41931 testd  # mine", "tcp 198.51.100.1:41932  other  not on the list",
                   "tcp 198.51.100.1:41933  tapped  = expected in housekeepd"]


PUBLIC = "100.128.0.1"    # not private (the first address past the tailnet's range): what outside may route to the host
OUTSIDE = {    # each: what the host's interfaces are, and what the listener on br0 is bound to
    "a network card is a port": (addrs(bridge("br0", "198.51.100.1"), veth("veth1", "br0"), link("eth1", None, master="br0")), "198.51.100.1"),
    "a bond is a port": (addrs(bridge("br0", "198.51.100.1"), link("bond0", "bond", master="br0")), "198.51.100.1"),
    "a VLAN is a port": (addrs(bridge("br0", "198.51.100.1"), link("eth0.5", "vlan", master="br0")), "198.51.100.1"),
    "a tunnel is a port": (addrs(bridge("br0", "198.51.100.1"), link("vx0", "vxlan", master="br0")), "198.51.100.1"),
    "a VM is a port": (addrs(bridge("br0", "198.51.100.1"), veth("veth1", "br0"), link("tap9", "tun", master="br0")), "198.51.100.1"),
    "a veth into another bridge here": (addrs(bridge("br0", "198.51.100.1"), veth("veth1", "br0", peer="veth2"),
                                              veth("veth2", "br1", peer="veth1"), bridge("br1")), "198.51.100.1"),
    "a port of a kind not said": (addrs(bridge("br0", "198.51.100.1"), {**veth("veth1", "br0"), "linkinfo": {}}), "198.51.100.1"),
    "a public address": (addrs(bridge("br0", PUBLIC), veth("veth1", "br0")), PUBLIC),
    "the address is a card's too": (addrs(bridge("br0", "192.0.2.11"), veth("veth1", "br0")), "192.0.2.11"),
    "the address is no bridge's": (DOCKER, "192.0.2.11"),
    "an address no interface holds": (DOCKER, "198.51.100.200"),
    "the same link-local address on a bridge that leads out": (
        addrs(bridge("docker0", "fe80::1"), bridge("br0", "fe80::1"), link("eth1", None, master="br0")), "[fe80::1]%br0"),
    "any address": (DOCKER, "0.0.0.0"), "any address of both versions": (DOCKER, "*"),
    "any address, by the bridge's device": (DOCKER, "0.0.0.0%docker0"),
    "ip fails": ((1, DOCKER), "198.51.100.1"), "ip times out": ((124, ""), "198.51.100.1"), "ip prints nothing": ("", "198.51.100.1"),
    "ip prints no JSON": ("2: docker0    inet 198.51.100.1/16", "198.51.100.1"), "ip prints another shape": ('{"a": 1}', "198.51.100.1"),
    "ip prints rows of another shape": ("[1, 2]", "198.51.100.1"), "ip prints no addresses": ('[{"ifname": "docker0"}]', "198.51.100.1"),
    "ip prints an address that is none": ('[{"ifname": "docker0", "addr_info": [{"local": "x"}]}]', "198.51.100.1"),
}


@pytest.mark.parametrize("ip, bound", OUTSIDE.values(), ids=OUTSIDE)
def test_every_other_listener_is_judged_as_ever(vps_env, ip, bound):
    text, [f] = listeners_of(ss(SSHD, tcp(bound + ":41931", u("testd"))), ip)
    assert (f.level, f.key, f.kind, f.text) == (
        "warn", "listen:tcp/41931:testd", "security", "testd listens on %s port 41931/tcp, not on the expected list" % bound)
    assert text.startswith("2 listening ports beyond loopback and the tailnet, 1 not expected") and "container networks only" not in text


def test_a_program_that_listens_on_a_card_too_is_a_finding_for_what_leads_out(vps_env):
    _, [f] = listeners_of(ss(tcp("198.51.100.1:41931", u("testd")), tcp("192.0.2.11:41931", u("testd"))), DOCKER)
    assert f.text == "testd listens on 192.0.2.11 port 41931/tcp, not on the expected list"


def test_ip_is_asked_only_for_a_listener_on_a_private_address(vps_env):
    asked = []
    answer = fake_run(ss(SSHD, tcp(PUBLIC + ":80", u("web")), tcp("127.0.0.1:1", u("a")), tcp("100.64.0.12:2", u("b"))))
    mod.main([], run=lambda argv, timeout=10: asked.append(argv[0]) or answer(argv, timeout), expected_dir=EXP, out=io.StringIO(),
             read_cmdline=lambda pid: None, root=BOOTED.name)
    assert asked == ["ss", "systemctl"]


def test_a_listener_that_leads_out_pushes_and_one_on_a_container_bridge_never_does(vps_env, tmp_path):
    """The tool's own output through the engine: a new listener on a bridge with a network card, or at a public address of a
    bridge with none, pushes at its second run; the same program on a container bridge opens nothing."""
    from test_hk_engine import calls, feed, findings, make_engine, wait
    lan = addrs(bridge("docker0", "198.51.100.1"), veth("veth1", "docker0"), bridge("br0", "192.0.2.20"),
                link("eth1", None, master="br0"), bridge("br1", PUBLIC), veth("veth2", "br1"))
    engine = make_engine(tmp_path)
    try:
        def run_of(*lines):
            rc, text = go("vps", ss(SSHD, *lines), ip=(0, lan))
            feed(engine, "security", "vps", [], extra=text, step=300)
        run_of()    # the baseline
        for _ in range(3):
            run_of(tcp("198.51.100.1:41931", u("testd")))
        wait(engine)
        assert calls(engine) == [] and findings(engine) == [] and engine.store.cases(limit=10) == []
        assert engine.store.item("security", "vps", "listen:tcp/41931:testd") is None    # not seen: it is new once it leads out
        for _ in range(2):
            run_of(tcp("192.0.2.20:41931", u("testd")), tcp(PUBLIC + ":41932", u("testd")))
        wait(engine)
        assert [c[:2] for c in calls(engine)] == [
            ("security", "vps: testd listens on 192.0.2.20 port 41931/tcp, not on the expected list"),
            ("security", "vps: testd listens on %s port 41932/tcp, not on the expected list" % PUBLIC)]
    finally:
        engine.close()
        engine.store.close()


# What `ss` printed before it failed, its last line cut before its process: read as a listing, that line would push as a
# listener the kernel holds (`listen:tcp/10676:kernel`)
CUT_SS = ss(tcp("0.0.0.0:22", u("sshd")), tcp("0.0.0.0:10676"))


@pytest.mark.parametrize("rc", [1, 124])    # a failure, and the 10 s timeout (run_cmd's 124)
@pytest.mark.parametrize("ss_text", ["", CUT_SS])
def test_ss_failing_with_or_without_output_fails_the_run(monkeypatch, capsys, rc, ss_text):
    monkeypatch.setenv("HK_HOST", "hub")
    assert go("hub", ss_text, rc=rc) == (1, "")    # nothing printed, so no finding opens or closes
    assert "ss -HltnupS failed (%d)" % rc in capsys.readouterr().err


def go_reads(answers, calls=None):
    """A whole run whose `ss` answers come one per call from `answers` ((rc, text) each)."""
    answers = list(answers)

    def run(argv, timeout=10):
        if calls is not None:
            calls.append(list(argv))
        if argv[0] == "ss":
            rc, text = answers.pop(0)
            return rc, text, "" if rc == 0 else "ss: boom"
        return fake_run("")(argv, timeout)
    out = io.StringIO()
    rc = mod.main([], run=run, expected_dir=EXP, out=out, read_cmdline=lambda pid: None, root=BOOTED.name)
    return rc, out.getvalue()


# 0.0.0.0:22 sshd is on hub's list; 0.0.0.0:48213 (either protocol) on nobody's
KNOWN = tcp("0.0.0.0:22", u("sshd"))
PROTOS = pytest.mark.parametrize("proto", [tcp, udp], ids=["tcp", "udp"])    # the socket with no process, either protocol


@PROTOS
def test_a_socket_with_no_process_gone_by_the_second_read_is_not_reported(monkeypatch, proto):
    """`ss -p` reads the processes before the sockets, so one opened in between reads as `kernel` (38 such findings on
    UDP and 2 on TCP, each gone by the next run)."""
    monkeypatch.setenv("HK_HOST", "hub")
    calls = []
    rc, text = go_reads([(0, ss(KNOWN, proto("0.0.0.0:48213"))), (0, ss(KNOWN))], calls)
    assert rc == 0 and [c[0] for c in calls].count("ss") == 2
    assert "listen:" not in text and text.splitlines()[0].startswith("1 listening port")


@PROTOS
def test_a_socket_still_there_without_a_process_is_the_kernels(monkeypatch, proto):
    monkeypatch.setenv("HK_HOST", "hub")
    rc, text = go_reads([(0, ss(KNOWN, proto("0.0.0.0:48213"))), (0, ss(KNOWN, proto("0.0.0.0:48213")))])
    kind = "tcp" if proto is tcp else "udp"
    assert rc == 0 and "warn [listen:%s/48213:kernel] kernel listens on 0.0.0.0 port 48213/%s" % (kind, kind) in strip_spans(text)


@PROTOS
def test_a_socket_named_by_the_second_read_is_its_process(monkeypatch, proto):
    monkeypatch.setenv("HK_HOST", "hub")
    kind = "tcp" if proto is tcp else "udp"
    rc, text = go_reads([(0, ss(KNOWN, proto("0.0.0.0:48213"))), (0, ss(KNOWN, proto("0.0.0.0:48213", u("resolver"))))])
    assert rc == 0 and "[listen:%s/48213:resolver]" % kind in text and ":kernel]" not in text


def test_the_second_read_settles_only_the_sockets_with_no_process(monkeypatch):
    """The rest is the first read's. The second read holds a socket the first didn't (left to the next run), names the
    first read's processless TCP one (taken), and names the first read's named one differently (ignored): a run that
    took the whole second read would report all three differently."""
    monkeypatch.setenv("HK_HOST", "hub")
    first = ss(KNOWN, tcp("0.0.0.0:10078"), udp("0.0.0.0:48213"), udp("0.0.0.0:11092", u("chronyd")))
    again = ss(udp("0.0.0.0:51001"), tcp("0.0.0.0:10078", u("nginx")), udp("0.0.0.0:11092", u("other")))
    rc, text = go_reads([(0, first), (0, again)])
    keys = sorted(re.findall(r"\[(listen:[^\]]+)\]", text))
    assert rc == 0 and keys == ["listen:tcp/10078:nginx", "listen:udp/11092:chronyd"]


def test_no_socket_without_a_process_reads_ss_once(monkeypatch):
    monkeypatch.setenv("HK_HOST", "hub")
    calls = []
    rc, _ = go_reads([(0, ss(KNOWN, tcp("0.0.0.0:10078", u("nginx")), udp("0.0.0.0:11092", u("chronyd"))))], calls)
    assert rc == 0 and [c[0] for c in calls].count("ss") == 1


@PROTOS
@pytest.mark.parametrize("rc", [1, 124])
def test_the_second_read_failing_fails_the_run(monkeypatch, capsys, proto, rc):
    monkeypatch.setenv("HK_HOST", "hub")
    assert go_reads([(0, ss(KNOWN, proto("0.0.0.0:48213"))), (rc, ss(KNOWN))]) == (1, "")
    assert "ss -HltnupS failed (%d): ss: boom" % rc in capsys.readouterr().err


@pytest.mark.parametrize("rc", [1, 124])
@pytest.mark.parametrize("sockets_text", ["", SOCKET_UNITS.splitlines(True)[0]])    # nothing, or the list cut short
def test_list_sockets_failing_with_or_without_output_fails_the_run(monkeypatch, capsys, rc, sockets_text):
    """Read as an answer, a failed list left cockpit's socket without its unit: `listen:tcp/10676:systemd`, a new push."""
    monkeypatch.setenv("HK_HOST", "hub")
    assert go("hub", fixture("hub"), sockets_text=sockets_text, sockets_rc=rc) == (1, "")
    assert "systemctl list-sockets failed (%d): Failed to connect to bus" % rc in capsys.readouterr().err


@pytest.mark.parametrize("sockets_rc", [1, 127], ids=["not booted: systemctl says it can't operate", "no systemctl"])
def test_where_systemd_is_not_the_init_there_are_no_socket_units_and_the_run_is_whole(monkeypatch, capsys, tmp_path,
                                                                                    sockets_rc):
    """No `/run/systemd/system` under the root (sd_booted(3)'s test): list-sockets isn't run, so what it would answer
    fails nothing; the card works, and a socket systemd would hold is keyed by its process."""
    monkeypatch.setenv("HK_HOST", "hub")
    asked = []

    def run(argv, timeout=10):
        asked.append(argv[:2])
        return fake_run(ss(tcp("0.0.0.0:10676", u("systemd"))), sockets_text="", sockets_rc=sockets_rc)(argv, timeout)

    out = io.StringIO()
    rc = mod.main([], run=run, expected_dir=EXP, out=out, read_cmdline=lambda pid: None, root=str(tmp_path))
    from hkcore import blocks
    assert rc == 0 and [f.key for f in blocks.parse(out.getvalue()).findings] == ["listen:tcp/10676:systemd"]
    assert ["systemctl", "list-sockets"] not in asked and capsys.readouterr().err == ""


def test_process_name_with_backticks_stays_text(monkeypatch):
    monkeypatch.setenv("HK_HOST", "hub")
    names = {31337: "a```b", 31338: "fail [evil] pwned", 31339: "<script>alert(1)</script>",
             31340: '{"label":"x","tool":"unit-restart","args":{}}', 31341: 'javascript:alert(1)'}
    text = ss(*[tcp("0.0.0.0:%d" % port, u(name)) for port, name in names.items()])
    from hkcore import blocks
    for argv in ([], ["--detail"]):
        rc, out = go("hub", text, argv)
        parsed = blocks.parse(out)
        assert [(f.level, f.key) for f in parsed.findings] == [("warn", "listen:tcp/%d:%s" % (p, mod.KEY_ODD.sub("_", mod.clean_name(n)))) for p, n in names.items()]
        assert parsed.findings[1].key == "listen:tcp/31338:fail__evil__pwned"
        assert not parsed.actions and not parsed.bad_lines
        assert next(f.text for f in parsed.findings if f.key == "listen:tcp/31337:a___b") == \
            "a```b listens on 0.0.0.0 port 31337/tcp, not on the expected list"


def test_whole_tool_on_python_39(tmp_path):
    py = py39()
    if py is None:
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    shim = textwrap.dedent('''
        import sys
        sys.path.insert(0, %(lib)r)
        sys.path.insert(0, %(tests)r)
        from hk_testlib import load_run
        import hkinv
        hkinv.tunnel_programs = lambda path=None: set()    # none runs here: the tunnel paths have a test of their own
        mod = load_run("security")
        SS = open(%(ss)r).read()
        def run(argv, timeout=10):
            if argv[0] == "ss":
                return 0, SS + %(line)r, ""
            if argv[0] == "ip":
                return 0, %(ip)r, ""
            return 0, "[::]:10676  cockpit.socket  cockpit.service\\n", ""
        sys.exit(mod.main(["--detail"], run=run, expected_dir=%(exp)r, root=%(root)r))
    ''') % {"lib": str(HK / "tools" / "_lib"), "tests": str(HK / "tests"), "ss": str(HK / "tests" / "fixtures" / "sockets" / "hub.txt"),
           "exp": str(EXP), "root": BOOTED.name, "line": tcp("198.51.100.1:41931", u("testd")) + "\n",
           "ip": addrs(bridge("docker0", "198.51.100.1"), veth("veth1", "docker0"))}
    r = subprocess.run([py, "-c", shim], capture_output=True, text=True, env=dict(os.environ, HK_HOST="hub"), timeout=60)
    assert r.returncode == 0, r.stderr
    assert "warn [listen:tcp/10676:cockpit.socket] cockpit.socket listens on * port 10676/tcp, not on the expected list" in r.stdout
    assert r.stdout.startswith("44 listening ports")
    assert "On container networks only, not on the list: testd on 198.51.100.1 port 41931/tcp\n" in r.stdout


def test_the_tunnel_cards_paths_run_on_python_39(tmp_path):
    """On Python 3.9, with the shipped list (it names frpc): a host tree with one, its config read through a link, and a
    target at a container's address: the container words and the engine's timeout."""
    py = py39()
    if py is None:
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    from test_hk_tool_inventory import World, ctr
    world = World(tmp_path / "root")
    world.put("etc/f.toml", '[[proxies]]\nlocalIP = "198.51.100.5"\nlocalPort = 80\n')
    (world.root / "etc/g.toml").symlink_to("f.toml")
    world.proc(60, "/usr/bin/frpc", argv=["/usr/bin/frpc", "-c", "/etc/g.toml"])
    item = ctr("shop", pid=70)
    item["NetworkSettings"]["Networks"] = {"bridge": {"IPAddress": "198.51.100.5", "GlobalIPv6Address": ""}}
    shim = textwrap.dedent('''
        import json, sys
        sys.path.insert(0, %(lib)r)
        sys.path.insert(0, %(tests)r)
        from hk_testlib import load_run
        import hkinv
        hkinv.hktool.off_limits = lambda path=None: []    # off-limits.txt is in a run's tar, not here
        mod = load_run("security")
        asked = []
        def run(argv, timeout=10, **kw):
            if argv[0] == "docker":
                asked.append(timeout)
                return (0, "id1\\n", "") if argv[1] == "ps" else (0, %(item)r, "")
            return {"ss": (0, "", ""), "ip": (0, "1: lo    inet 127.0.0.1/8 scope host lo\\n", "")}.get(argv[0], (127, "", ""))
        rc = mod.main([], run=run, expected_dir=%(exp)r, read_cmdline=lambda pid: None, root=%(root)r)
        assert asked == [mod.ENGINE_WORDS_S] * 2, asked
        sys.exit(rc)
    ''') % {"lib": str(HK / "tools" / "_lib"), "tests": str(HK / "tests"), "exp": str(EXP), "root": str(world.root),
             "item": json.dumps([item])}
    r = subprocess.run([py, "-c", shim], capture_output=True, text=True, env=dict(os.environ, HK_HOST="web1"), timeout=60)
    assert r.returncode == 0, r.stderr
    assert "a tunnel publishes 198.51.100.5:80 (the address of container shop), not on the expected list" in r.stdout


def plain_line(matches):
    return strip_spans(mod.card_line(matches))


def test_card_line_colours_the_verdict():
    web1 = mod.card_line(mod.classify(mod.parse_ss(fixture("web1")), mod.load_expected(EXP / "web1.txt"),
                                       SOCKET_UNITS))
    assert web1.endswith(", {{warn:2 not expected}}")
    gpu1 = mod.card_line(mod.classify(mod.parse_ss(fixture("gpu1")), mod.load_expected(EXP / "gpu1.txt")))
    assert gpu1.endswith(", {{ok:all expected}} {{dim:(seeded 2026-11-01, not reviewed)}}")


# -- the security marker, command lines and housekeepd's expected items -------------------------------------

def cmdlines(table):
    return lambda pid: table.get(pid)


def go_with(host, ss_text, argv=(), table=None):
    out = io.StringIO()
    rc = mod.main(list(argv), run=fake_run(ss_text), expected_dir=EXP, out=out,
                  read_cmdline=cmdlines(table or {}), root=BOOTED.name)
    return rc, out.getvalue()


def test_unexpected_listener_is_a_security_finding_with_its_command_line(monkeypatch):
    monkeypatch.setenv("HK_HOST", "hub")
    text = ss(tcp("0.0.0.0:11079", 'users:(("python3",pid=4242,fd=3))'), tcp("0.0.0.0:22", u("sshd")))
    rc, out = go_with("hub", text, table={4242: ["python3", "-m", "http.server", "47123"]})
    from hkcore import blocks
    assert "```status security known=warn\n" in out    # no again word: a listener that is back shows as `known` says
    [f] = blocks.parse(out).findings
    assert (f.level, f.key, f.kind, f.known) == ("warn", "listen:tcp/11079:python3+http.server", "security", "warn")
    assert f.again == "warn"    # follows known: a listener that closed and came back is amber again, as a known one is
    assert f.text == "python3 listens on 0.0.0.0 port 11079/tcp, not on the expected list (python3 -m http.server 47123)"
    assert out.splitlines()[0].endswith("{{warn:1 not expected}}")


def test_secret_in_a_listener_command_line_is_masked(monkeypatch):
    monkeypatch.setenv("HK_HOST", "hub")
    text = ss(tcp("0.0.0.0:7777", 'users:(("srv",pid=7,fd=3))'))
    rc, out = go_with("hub", text, table={7: ["srv", "--token", "hunter2hunter2", "--port=7777"]})
    from hkcore import blocks
    [f] = blocks.parse(out).findings
    assert "hunter2" not in out and f.text.endswith("port 7777/tcp, not on the expected list (srv --token *** --port=7777)")


def test_no_command_line_leaves_the_text_as_it_was(monkeypatch):
    monkeypatch.setenv("HK_HOST", "hub")
    text = ss(tcp("0.0.0.0:7777", 'users:(("srv",pid=7,fd=3))'))
    rc, out = go_with("hub", text)
    from hkcore import blocks
    assert blocks.parse(out).findings[0].text == "srv listens on 0.0.0.0 port 7777/tcp, not on the expected list"


def test_housekeepd_expected_items_print_nothing_and_count_as_expected(monkeypatch):
    monkeypatch.setenv("HK_HOST", "hub")
    text = ss(tcp("0.0.0.0:7777", u("srv")), tcp("0.0.0.0:22", u("sshd")))
    rc, out = go_with("hub", text, ["expected=listen:tcp/7777:srv"])
    from hkcore import blocks
    assert blocks.parse(out).findings == []
    assert strip_spans(out.splitlines()[0]).startswith("2 listening ports beyond loopback and the tailnet, all expected")
    rc, out = go_with("hub", text, ["expected= listen:tcp/7777:srv , listen:tcp/1 "])
    assert blocks.parse(out).findings == []


def test_the_pid_is_read_from_ss_users():
    [s] = mod.parse_ss(ss(tcp("0.0.0.0:80", 'users:(("nginx",pid=11,fd=6),("nginx",pid=12,fd=6))')))
    assert s.names == ["nginx"] and s.pids == [11, 12]


# -- 2026-11-03: the key names the program -------------------------------------------------------------------

def test_a_different_program_on_a_known_port_is_another_key():
    """A backdoor replacing the http.server on 47123 is a new listener, not the known one."""
    known = judge(ss(tcp("0.0.0.0:11079", u("python3"))), expect("tcp 22 sshd"))
    other = judge(ss(tcp("0.0.0.0:11079", u("nc"))), expect("tcp 22 sshd"))
    assert warn_keys(known) == {"listen:tcp/11079:python3"} and warn_keys(other) == {"listen:tcp/11079:nc"}


def test_two_programs_on_one_port_warn_apart_and_count_apart():
    text = ss(tcp("0.0.0.0:10260", u("a")), tcp("[::]:10260", u("b")))
    f = judge(text, expect("tcp 22 sshd"))
    assert [x.key for x in f] == ["listen:tcp/10260:a", "listen:tcp/10260:b"]
    assert plain_line(mod.classify(mod.parse_ss(text), expect("tcp 22 sshd"))).endswith(", 2 not expected")


def test_the_program_part_has_no_spaces_or_odd_bytes():
    [x] = judge(ss(tcp("0.0.0.0:10273", u("pveproxy worker"))), expect("tcp 22 sshd"))
    assert x.key == "listen:tcp/10273:pveproxy_worker"
    [x] = judge(ss(tcp("0.0.0.0:7002", u("a\\tb"))), expect("tcp 22 sshd"))
    assert x.key == "listen:tcp/7002:a_tb"    # the backslash goes
    [x] = judge(ss(tcp("0.0.0.0:7003", u("x]:y"))), expect("tcp 22 sshd"))
    assert x.key == "listen:tcp/7003:x__y"


def test_an_expected_key_covers_only_its_program(monkeypatch):    # with the new keys
    monkeypatch.setenv("HK_HOST", "hub")
    from hkcore import blocks
    rc, out = go_with("hub", ss(tcp("0.0.0.0:7777", u("nc"))), ["expected=listen:tcp/7777:srv"])
    assert [f.key for f in blocks.parse(out).findings] == ["listen:tcp/7777:nc"]
    rc, out = go_with("hub", ss(tcp("0.0.0.0:7777", u("srv"))), ["expected=listen:tcp/7777"])    # an old key covers nothing
    assert [f.key for f in blocks.parse(out).findings] == ["listen:tcp/7777:srv"]


# -- 2026-11-03 round 2: an interpreter's key takes its script or module ----------------------------------------

SCRIPT_FORMS = [
    ("python3", ["/usr/bin/python3", "-m", "http.server", "47123", "--bind", "0.0.0.0"], "http.server"),
    ("python3", ["python3", "-u", "-mhttp.server"], "http.server"),
    ("python3", ["python3", "/tmp/evil.py", "47123"], "evil.py"),
    ("python3.11", ["python3.11", "-W", "ignore", "-X", "dev", "./srv/app.py"], "app.py"),
    ("python3", ["python3", "-c", "import socket; ..."], "inline"),
    ("python3", ["python3"], ""),
    ("node", ["node", "--require", "dotenv/config", "/srv/app/server.js"], "server.js"),
    ("node", ["node", "-e", "require('net').createServer().listen(1)"], "inline"),
    ("node", ["node", "--eval", "x"], "inline"),
    ("perl", ["perl", "-e", "use IO::Socket"], "inline"),
    ("perl", ["perl", "-w", "/usr/local/bin/listen.pl"], "listen.pl"),
    ("ruby", ["ruby", "-e", "x"], "inline"),
    ("ruby", ["ruby", "app.rb"], "app.rb"),
    ("php", ["php", "-S", "0.0.0.0:10468"], "0.0.0.0:10468"),
    ("php8.2", ["php8.2", "artisan", "serve"], "artisan"),
    ("bash", ["bash", "-c", "nc -lk 1 -e /bin/sh"], "inline"),
    ("bash", ["/bin/bash", "-lc", "x"], "inline"),
    ("sh", ["sh", "-e", "/opt/run.sh"], "run.sh"),    # -e is errexit in a shell, not code
    ("dash", ["dash", "/opt/x.sh"], "x.sh"),
    ("zsh", ["zsh", "--", "/opt/y"], "y"),
    ("bash", ["bash"], ""),
    ("java", ["java", "-cp", "/opt/lib", "-jar", "/opt/app/server.jar"], "server.jar"),
    ("docker-proxy", ["/usr/bin/docker-proxy", "-proto", "tcp"], ""),
    ("python3", None, ""),
]


@pytest.mark.parametrize("comm,argv,script", SCRIPT_FORMS)
def test_script_of_each_interpreter_form(comm, argv, script):
    assert mod.script_of(comm, argv) == script


def test_the_interpreter_key_and_its_fallback():
    text = ss(tcp("0.0.0.0:11079", 'users:(("python3",pid=42,fd=3))'))
    argv = {42: ["/usr/bin/python3", "-m", "http.server", "47123"]}
    [f] = mod.judge(mod.parse_ss(text), [], "h", "", cmdline=argv.get)
    assert f.key == "listen:tcp/11079:python3+http.server"
    [f] = mod.judge(mod.parse_ss(text), [], "h", "", cmdline={42: ["python3", "/tmp/evil.py"]}.get)
    assert f.key == "listen:tcp/11079:python3+evil.py"
    [f] = mod.judge(mod.parse_ss(text), [], "h", "")    # command line unreadable: the plain program
    assert f.key == "listen:tcp/11079:python3"
    [f] = mod.judge(mod.parse_ss(text), [], "h", "", cmdline={42: ["python3", "/tmp/a b:c].py"]}.get)
    assert f.key == "listen:tcp/11079:python3+a_b_c_.py"


def held(comm, addr="0.0.0.0:11300"):
    return ss(tcp(addr, 'users:(("%s",pid=42,fd=3))' % comm))


@pytest.mark.parametrize("comm", ["node-MainThread", "MainThread"])    # Node 26 and Node 24
def test_a_listener_is_named_for_its_program_whatever_it_calls_its_main_thread(comm):
    """Node names its main thread, which is the process's name to `ss`: with that in the key and no script, one Node
    program on a known port was taken for another. The exe says what runs; a list line may give either name."""
    text, node = held(comm), {42: "/usr/local/bin/node"}.get
    site, other = {42: ["node", "/srv/site/serve.mjs", "--port", "11300"]}.get, {42: ["node", "/tmp/other.mjs"]}.get
    [f] = mod.judge(mod.parse_ss(text), [], "h", "", cmdline=site, exe=node)
    assert (f.key, f.text) == ("listen:tcp/11300:node+serve.mjs", "node listens on 0.0.0.0 port 11300/tcp, not on the "
                               "expected list (node /srv/site/serve.mjs --port 11300)")
    for line in ("tcp 11300 node", "tcp 11300 node+serve.mjs", "tcp 11300 " + comm):
        assert mod.judge(mod.parse_ss(text), expect(line), "h", "", cmdline=site, exe=node) == [], line
    [f] = mod.judge(mod.parse_ss(text), expect("tcp 11300 node+serve.mjs"), "h", "", cmdline=other, exe=node)
    assert f.key == "listen:tcp/11300:node+other.mjs"


@pytest.mark.parametrize("comm, exe, argv, name", [
    ("python3", "/usr/bin/python3.13", ["python3", "/srv/site/serve.py"], "python3+serve.py"),    # an interpreter's name
    ("serve.py", "/usr/bin/python3.13", ["/usr/bin/python3", "/srv/site/serve.py"], "serve.py"),    # run by its `#!` line
    ("long-named-serv", "/usr/bin/python3.13", ["/usr/bin/python3", "/srv/long-named-server"], "long-named-serv"),
    ("web ui worker", "/usr/bin/perl", ["web ui worker"], "web_ui_worker"),    # its argv rewritten into a title
    ("web-ui", "/usr/local/bin/web-ui", ["web-ui", "serve.py"], "web-ui"),    # no interpreter
    ("MainThread", None, ["node", "/srv/site/serve.mjs"], "MainThread"),    # the exe can't be read
    ("MainThread", "/usr/bin/python3.13", ["python3", "/srv/site/serve.py"], "python+serve.py"),    # a version left out
])
def test_a_program_that_names_itself_keeps_its_name(comm, exe, argv, name):
    """The exe decides only where it is an interpreter whose argv still names a script and `ss` gives some other name: a
    script's own name, a title a program wrote over its argv and a binary's name stay."""
    [f] = mod.judge(mod.parse_ss(held(comm)), [], "h", "", cmdline={42: argv}.get, exe={42: exe}.get)
    assert f.key == "listen:tcp/11300:" + name


def test_a_list_entry_by_process_covers_every_script_and_by_key_part_only_its_own():
    text = ss(tcp("0.0.0.0:11079", 'users:(("python3",pid=42,fd=3))'))
    http, evil = {42: ["python3", "-m", "http.server"]}.get, {42: ["python3", "evil.py"]}.get
    assert mod.judge(mod.parse_ss(text), expect("tcp 11079 python3"), "h", "", cmdline=evil) == []
    assert mod.judge(mod.parse_ss(text), expect("tcp 11079 python3+http.server"), "h", "", cmdline=http) == []
    [f] = mod.judge(mod.parse_ss(text), expect("tcp 11079 python3+http.server"), "h", "", cmdline=evil)
    assert f.key == "listen:tcp/11079:python3+evil.py"


def test_one_command_line_read_per_process_a_run(monkeypatch):
    monkeypatch.setenv("HK_HOST", "hub")
    reads = []

    def read(pid):
        reads.append(pid)
        return ["python3", "-m", "http.server"]
    text = ss(tcp("0.0.0.0:11079", 'users:(("python3",pid=42,fd=3))'), tcp("[::]:11079", 'users:(("python3",pid=42,fd=3))'))
    out = io.StringIO()
    mod.main(["--detail"], run=fake_run(text), expected_dir=EXP, out=out, read_cmdline=read, root=BOOTED.name)
    assert reads == [42] and "warn [listen:tcp/11079:python3+http.server]" in out.getvalue()


# -- what a tunnel publishes -----------------------------------------------------------------------------------------

from test_hk_engine import feed, kinds, make_engine, open_idents, row_of, sec_cases, wait    # noqa: E402
from test_hk_tool_inventory import World, ctr, docker    # noqa: E402
import hkinv    # noqa: E402


@pytest.fixture(autouse=True)
def no_tunnel_programs(monkeypatch):
    """The core ships a list (`frpc`), and a test's host isn't looked at for a program of that name: the test fleet's list
    is an empty one (no tunnel runs here), so a test that isn't about tunnels never reads the machine's own /proc for one.
    A test about tunnels sets its own."""
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: set())


@pytest.fixture
def tunnel_host(tmp_path, monkeypatch):
    """A host running `tunneld` (a made-up stand-in for a site's tunnel program) with a config that publishes loopback
    port 6543."""
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunneld"})
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: [])    # off-limits.txt is in a run's tar, not here
    monkeypatch.setenv("HK_HOST", "web1")
    world = World(tmp_path)
    world.put("etc/t.toml", '[[proxies]]\nname = "app"\nlocalIP = "127.0.0.1"\nlocalPort = 6543\n')
    world.proc(60, "/usr/bin/tunneld", argv=["/usr/bin/tunneld", "-c", "/etc/t.toml"])
    return world


def tunnel_run(world, ss_text):
    def run(argv, timeout=10):
        if argv[0] == "ss":
            return 0, ss_text, ""
        if argv[:2] == ["systemctl", "list-sockets"]:
            return 0, SOCKET_UNITS, ""
        return world(argv, timeout)
    return run


def tunnel_go(world, ss_text, argv=(), expected_dir=None):
    out = io.StringIO()
    rc = mod.main(list(argv), run=tunnel_run(world, ss_text), expected_dir=expected_dir or EXP, out=out,
                  read_cmdline=lambda pid: None, root=str(world.root))
    from hkcore import blocks
    return rc, nothing_missed(rc, out.getvalue()), blocks.parse(out.getvalue())


def lists(tmp_path, text):
    folder = tmp_path / "lists"
    folder.mkdir(exist_ok=True)
    (folder / "web1.txt").write_text(text)
    return folder


LOOPBACK_APP = tcp("127.0.0.1:6543", u("appd"))
OTHER_LOOPBACK = tcp("127.0.0.1:9999", u("other"))    # a loopback service no config names
WIDE = tcp("*:41902", u("wide"))    # a wildcard bind
TARGET = "tunnel:127.0.0.1/6543"


def notes(parsed):
    return [(f.level, f.key, f.text) for f in parsed.findings if not f.key.startswith(("listen:", "tunnel:"))]


def unknown_keys(parsed):
    return sorted(f.key for f in parsed.findings if f.key.startswith("tunnel:unknown:"))


def target_keys(parsed):
    return sorted(f.key for f in parsed.findings if f.key.startswith("tunnel:") and not f.key.startswith("tunnel:unknown:"))


def test_a_target_with_a_listener_is_reviewed_and_the_finding_says_what_listens(tunnel_host):
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP, OTHER_LOOPBACK), ["--detail"])
    assert rc == 0
    assert [(f.level, f.kind, f.known, f.key, f.text) for f in parsed.findings] == [
        ("warn", "security", "warn", TARGET, "a tunnel publishes 127.0.0.1:6543 (appd listens there), not on the expected list")]
    assert [l for l in text.splitlines() if l][:2] == ["no listening ports beyond loopback and the tailnet",
                                                       "1 target published by a tunnel, {{warn:1 not expected}}"]
    assert "```log targets published by a tunnel" in text and "9999" not in text
    assert "tunnel 127.0.0.1:6543  appd listens there  NOT EXPECTED" in text
    assert hkinv.TUNNEL_NO_LIST not in text.splitlines() and mod.NO_LIST_KEY not in [f.key for f in parsed.findings]
    assert parsed.unknown == {}    # the targets are known: one that isn't here is gone


def test_a_target_nothing_listens_at_is_reviewed_all_the_same(tunnel_host):
    """It is published: frps accepts the visitor, and the service is reachable the moment something listens."""
    rc, text, parsed = tunnel_go(tunnel_host, ss(OTHER_LOOPBACK))
    assert [(f.key, f.text) for f in parsed.findings] == [
        (TARGET, "a tunnel publishes 127.0.0.1:6543 (nothing listens there now), not on the expected list")]


@pytest.mark.parametrize("target, key, shown", [
    ('[[proxies]]\nlocalIP = "192.0.2.50"\nlocalPort = 6543\n', "tunnel:192.0.2.50/6543", "192.0.2.50:6543"),
    ('[[proxies]]\nplugin.type = "https2http"\nplugin.localAddr = "192.0.2.50:6543"\n', "tunnel:192.0.2.50/6543",
     "192.0.2.50:6543"),
    ('[[proxies]]\nlocalIP = "other-box"\nlocalPort = 6543\n', "tunnel:other-box/6543", "other-box:6543"),
    ('[[proxies]]\nlocalIP = "::1"\nlocalPort = 6543\n', "tunnel:::1/6543", "[::1]:6543"),
    ('[[proxies]]\nlocalIP = "::"\nlocalPort = 6543\n', "tunnel:::/6543", "[::]:6543"),
    ('[[proxies]]\nlocalIP = "localhost"\nlocalPort = 6543\n', "tunnel:localhost/6543", "localhost:6543"),
    ('[[proxies]]\nlocalIP = "my_box"\nlocalPort = 6543\n', "tunnel:my_box/6543", "my_box:6543"),
], ids=["address", "plugin address", "host name", "ipv6", "ipv6 any address", "localhost", "name with an underscore"])
def test_a_target_on_another_machine_or_a_name_is_reviewed_by_where_it_is(tunnel_host, target, key, shown):
    tunnel_host.put("etc/t.toml", target)
    rc, text, parsed = tunnel_go(tunnel_host, ss(OTHER_LOOPBACK))
    assert rc == 0 and target_keys(parsed) == [key] and shown in next(f.text for f in parsed.findings if f.key == key)


def test_a_target_at_an_address_this_host_does_not_hold_says_only_that_and_ignores_the_listener_here(tunnel_host):
    """Not "another machine's": this host's own public address behind NAT is on none of its interfaces either."""
    tunnel_host.put("etc/t.toml", '[[proxies]]\nlocalIP = "192.0.2.50"\nlocalPort = 6543\n')
    rc, text, parsed = tunnel_go(tunnel_host, ss(tcp("0.0.0.0:6543", u("appd"))))
    assert sorted(f.key for f in parsed.findings) == ["listen:tcp/6543:appd", "tunnel:192.0.2.50/6543"]
    assert "(at an address this host doesn't hold)" in next(f.text for f in parsed.findings if f.key.startswith("tunnel:"))


def test_one_finding_per_target_keyed_by_address_and_port_whoever_listens(tunnel_host):
    tunnel_host.put("etc/t.toml", '[[proxies]]\nlocalPort = 6543\n[[proxies]]\nlocalPort = 6544\n[[proxies]]\nlocalPort = 6543\n')
    keys = []
    for listeners in (ss(LOOPBACK_APP), ss(tcp("127.0.0.1:6543", u("replacement"))), ss()):
        rc, text, parsed = tunnel_go(tunnel_host, listeners)
        keys.append(target_keys(parsed))
    assert keys == [["tunnel:127.0.0.1/6543", "tunnel:127.0.0.1/6544"]] * 3    # the program is in the words, never the key


def test_a_target_on_a_container_bridge_is_reviewed_and_names_what_listens(tunnel_host):
    tunnel_host.put("etc/t.toml", '[[proxies]]\nname = "app"\nlocalIP = "198.51.100.1"\nlocalPort = 41931\n')
    answer = tunnel_run(tunnel_host, ss(tcp("198.51.100.1:41931", u("testd"))))
    out = io.StringIO()
    mod.main([], run=lambda argv, timeout=10, **kw: (0, DOCKER, "") if argv == ["ip", "-d", "-j", "addr"] else
             (0, "3: docker0    inet 198.51.100.1/16 scope global docker0\\n", "") if argv[0] == "ip" else answer(argv, timeout),
             expected_dir=EXP, out=out, read_cmdline=lambda pid: None, root=str(tunnel_host.root))
    assert [(f.key, f.kind, f.text) for f in blocks.parse(out.getvalue()).findings] == [
        ("tunnel:198.51.100.1/41931", "security", "a tunnel publishes 198.51.100.1:41931 (testd listens there), not on the expected list")]


def test_a_listener_both_beyond_and_published_has_a_finding_of_each_kind(tunnel_host, tmp_path):
    wildcard = tcp("0.0.0.0:6543", u("appd"))
    rc, text, parsed = tunnel_go(tunnel_host, ss(wildcard))
    assert {f.key for f in parsed.findings} == {"listen:tcp/6543:appd", TARGET}
    folder = lists(tmp_path, "tcp 6543 appd  # its LAN bind, reviewed\n")
    rc, text, parsed = tunnel_go(tunnel_host, ss(wildcard), expected_dir=folder)
    assert {f.key for f in parsed.findings} == {TARGET}    # a bind's line doesn't cover the internet
    folder = lists(tmp_path, "tcp 6543 appd\nTunnel 127.0.0.1:6543  # published on purpose\n")
    rc, text, parsed = tunnel_go(tunnel_host, ss(wildcard), expected_dir=folder)
    assert not parsed.findings and "all expected" in text


@pytest.mark.parametrize("line, covers", [
    ("tunnel 127.0.0.1:6543", True), ("Tunnel   6543  # any address", True), ("tunnel localhost:6543", False),
    ("tunnel 0.0.0.0:6543", True), ("tunnel 6544", False), ("tunnel 192.0.2.1:6543", False), ("tcp 6543 appd", False),
    ("tunnel x:6543", False)])
def test_a_tunnel_line_covers_the_target_it_names(tunnel_host, tmp_path, line, covers):
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP), expected_dir=lists(tmp_path, line + "\n"))
    assert rc == 0 and (not target_keys(parsed)) is covers
    assert ("all expected" in text) is covers


@pytest.mark.parametrize("line", ["tunnel 6543 appd", "Tunnel 127.0.0.1:6543 appd  # old form", "tunnel", "tunnel x", "tunnel 6543 a b",
                                  "tunnel 127.0.0.1:"])
def test_a_tunnel_line_in_no_form_we_read_is_an_error_that_says_the_two_forms_and_covers_nothing(tunnel_host, tmp_path, line):
    """The first design's `tunnel <port> <process>` would silently cover every address now: the target is reviewed, and a
    note says what to write."""
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP), expected_dir=lists(tmp_path, line + "\n"))
    assert rc == 0 and target_keys(parsed) == [TARGET] and "1 not expected" in text
    [(level, key, note)] = notes(parsed)
    assert (level, key) == ("note", "list-lines")
    assert note == 'expected list: "%s" not read: a tunnel line is `tunnel <address>:<port>` or `tunnel <port>`' % \
        line.partition("#")[0].strip()


def test_a_tunnel_line_for_localhost_covers_a_localhost_target_and_a_bare_port_line_covers_any(tunnel_host, tmp_path):
    tunnel_host.put("etc/t.toml", '[[proxies]]\nlocalIP = "localhost"\nlocalPort = 6543\n')
    for line, covers in (("tunnel localhost:6543", True), ("tunnel 127.0.0.1:6543", False), ("tunnel 6543", True)):
        rc, text, parsed = tunnel_go(tunnel_host, ss(), expected_dir=lists(tmp_path, line + "\n"))
        assert (not target_keys(parsed)) is covers, line


def test_the_lines_of_a_list_that_are_fine_make_no_note_and_each_bad_one_is_named(tunnel_host, tmp_path):
    good = "tunnel 6543  # reviewed\ntcp 22 sshd\nbad line\n"
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP), expected_dir=lists(tmp_path, good))
    assert not parsed.findings and notes(parsed) == []    # a line that is no entry at all stays skipped, as ever
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP), expected_dir=lists(tmp_path, good + "tunnel 1 a\ntunnel 2 b\n"))
    assert [n[2] for n in notes(parsed)] == ['expected list: "tunnel 1 a", "tunnel 2 b" not read: a tunnel line is '
                                             '`tunnel <address>:<port>` or `tunnel <port>`']


def test_two_long_host_names_on_one_port_have_two_keys_and_a_tap_covers_one(tunnel_host):
    """The key holds the whole name: cutting it at the display length gave both the same key."""
    prefix = "frp-service-prefix-shared-by-both-names-"
    a, b = prefix + "alpha.example", prefix + "bravo.example"
    tunnel_host.put("etc/t.toml", '[[proxies]]\nlocalIP = "%s"\nlocalPort = 6543\n[[proxies]]\nlocalIP = "%s"\nlocalPort = 6543\n' % (a, b))
    keys = ["tunnel:%s/6543" % a, "tunnel:%s/6543" % b]
    rc, text, parsed = tunnel_go(tunnel_host, ss())
    assert target_keys(parsed) == sorted(keys) and mod.target_key(a, 6543) != mod.target_key(b, 6543)
    rc, text, parsed = tunnel_go(tunnel_host, ss(), ["expected=" + keys[0]])
    assert target_keys(parsed) == [keys[1]]    # the second is still reviewed once the first is tapped


def test_a_target_key_names_one_address_and_one_port_for_every_address_the_reader_gives():
    """The key had made `_`, `:`, `[` and `]` alike a `_`, so two targets on one port whose addresses differed only by those
    shared a key, and a tap on one covered the other. Over every address the reader can produce (hkinv.is_target_host's
    characters, one of each kind, up to 5 long, in the one spelling target_address gives them): no two targets share a key;
    a key goes out through Report.status and in through hkcore's status-line parse as it was, so the tap an operator types
    from the card is the key; it is one Expected word; and it reads back to its one address and port."""
    import itertools
    import hktool
    from hkcore import blocks
    alphabet = "a0.-_:[]"
    strings = ("".join(chars) for n in range(1, 6) for chars in itertools.product(alphabet, repeat=n))
    addresses = sorted({hkinv.target_address(t) for t in strings if hkinv.is_target_host(t)})
    assert len(addresses) > 16000    # 16,886 measured: the 28,167 of the 37,448 strings that is_target_host takes (an
    #   address, or a name with a letter or a digit), once target_address has stripped the brackets at their ends
    keys = {}
    for address in addresses:
        key = mod.target_key(address, 6543)
        assert key not in keys, (address, keys[key])
        keys[key] = address
    report = hktool.Report()
    for key in keys:
        report.status("warn", "a tunnel publishes it", key, kind="security", known="warn")
    out = io.StringIO()
    report.emit(out)
    parsed = [f.key for f in blocks.parse(out.getvalue()).findings]
    assert parsed == list(keys)    # one finding each, and its key as it went in
    for key, address in keys.items():
        assert hktool.expected_keys(key) == {key} and key.startswith("tunnel:") and not key.startswith("tunnel:unknown:")
        host, _, port = key[len("tunnel:"):].rpartition("/")
        assert (host.replace(")", "]"), port) == (address, "6543"), (address, key)


@pytest.mark.parametrize("program", ["tunneld", "unknown:tunneld", "a/6543", "tunneld/6543", "x y", "[a]"])
def test_no_target_key_is_a_tunnel_programs_unknown_key(program):
    """`tunnel:unknown:<program>` is for a program whose targets aren't known, and a target's key must never be one: a tap on
    one would cover the other. A program's part has no `/` (KEY_ODD cleans it), a target's key always has one (before its
    port), and no address holds one."""
    [unknown] = mod.unknown_findings([(program, "why")])
    part = unknown.key[len("tunnel:unknown:"):]
    assert "/" not in part
    assert not hkinv.is_target_host("unknown:a/6543")


@pytest.mark.parametrize("a, b", [("my_box", "my:box"), ("my_box", "my[box"), ("a]b", "a_b"), ("x[y", "x]y")])
def test_two_targets_on_one_port_that_differ_only_by_an_underscore_or_a_bracket_have_two_keys(tunnel_host, a, b):
    """Not for hkinv.target_address alone: it only strips brackets at an end, and a name may hold the rest."""
    tunnel_host.put("etc/t.toml", '[[proxies]]\nlocalIP = "%s"\nlocalPort = 6543\n[[proxies]]\nlocalIP = "%s"\nlocalPort = 6543\n' % (a, b))
    keys = sorted(mod.target_key(hkinv.target_address(x), 6543) for x in (a, b))
    assert keys[0] != keys[1]
    rc, text, parsed = tunnel_go(tunnel_host, ss())
    assert target_keys(parsed) == keys
    rc, text, parsed = tunnel_go(tunnel_host, ss(), ["expected=" + keys[0]])
    assert target_keys(parsed) == [keys[1]]    # a tap on one covers one


@pytest.mark.parametrize("line", ["tunnel :6543", "tunnel [] :6543", "tunnel []:6543", "tunnel :6543  # any? no",
                                  "tunnel *:6543", "tunnel x%y:6543", "tunnel 127.0.0.1%lo:6543", "tunnel a/b:6543",
                                  "tunnel {{.Envs.X}}:6543", "tunnel -:6543", "Tunnel [-]:6543", "tunnel -:6543  # any address",
                                  "tunnel ::6543", "tunnel _:6543", "tunnel [[]]:6543"])
def test_a_tunnel_line_whose_address_the_reader_would_not_take_is_no_entry_and_says_so(tunnel_host, tmp_path, line):
    """`tunnel :6543` was stored as "any address" and hid every target on the port, and so was `tunnel -:6543`. The address
    of a line counts only when the reader takes it as a target's (hkinv.is_target_host): `*`, a `%zone`, and `-`, `:` or
    `_` (no letter, no digit, no address) are none, and a target at one is never read, so a line for it would cover
    nothing, with no word why."""
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP), expected_dir=lists(tmp_path, line + "\n"))
    assert rc == 0 and target_keys(parsed) == [TARGET] and "1 not expected" in text
    [(level, key, note)] = notes(parsed)
    assert (level, key) == ("note", "list-lines") and "a tunnel line is `tunnel <address>:<port>` or `tunnel <port>`" in note
    assert mod.parse_expected(line) == []


@pytest.mark.parametrize("host", ["-", ":", "_", "[]", "]"])
def test_a_target_with_no_letter_no_digit_and_no_address_is_targets_not_known(tunnel_host, host):
    """frp takes `localIP = "-"` as a name (with a hosts line that names it, it reaches the service: measured), and the
    reader names no name it can't read: such a config is "targets not known", never a target no list line can name."""
    tunnel_host.put("etc/t.toml", '[[proxies]]\nlocalIP = "%s"\nlocalPort = 6543\n' % host)
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP))
    assert rc == 0 and unknown_keys(parsed) == ["tunnel:unknown:tunneld"] and target_keys(parsed) == []
    assert hkinv.SHAPE_TARGET in next(f.text for f in parsed.findings if f.key == "tunnel:unknown:tunneld")


def test_a_bare_port_line_is_the_one_line_for_any_address(tunnel_host, tmp_path):
    assert [(e.port, e.process) for e in mod.parse_expected("tunnel 6543\ntunnel 127.0.0.1:6544\n")] == \
        [(6543, None), (6544, "127.0.0.1")]
    tunnel_host.put("etc/t.toml", '[[proxies]]\nlocalIP = "192.0.2.9"\nlocalPort = 6543\n')
    rc, text, parsed = tunnel_go(tunnel_host, ss(), ["--detail"], expected_dir=lists(tmp_path, "tunnel 6543  # any\n"))
    assert target_keys(parsed) == [] and "= tunnel 6543  # any" in text


@pytest.mark.parametrize("config", [
    'serverAddr = "203.0.113.5"\n[[visitors]]\nname = "v"\ntype = "stcp"\n',
    'serverAddr = "203.0.113.5"\nincludes = ["/etc/conf.d/*.toml"]\n',
], ids=["visitors only", "includes an empty folder"])
def test_a_frp_config_that_publishes_nothing_is_no_finding_and_no_state(tunnel_host, config):
    """Read whole, naming no service: known to publish nothing, so no push (the state would be one)."""
    (tunnel_host.root / "etc/conf.d").mkdir()
    tunnel_host.put("etc/t.toml", config)
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP))
    assert rc == 0 and not parsed.findings and notes(parsed) == []
    assert "published by a tunnel" not in text and "Tunnel targets not known" not in text


def test_a_target_named_by_a_host_name_says_so_not_that_nothing_listens(tunnel_host):
    tunnel_host.put("etc/t.toml", '[[proxies]]\nlocalIP = "other-box"\nlocalPort = 6543\n')
    rc, text, parsed = tunnel_go(tunnel_host, ss(OTHER_LOOPBACK))
    assert next(f.text for f in parsed.findings) == "a tunnel publishes other-box:6543 (a name, not resolved), not on the expected list"
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP))
    assert "(appd listens on that port here)" in next(f.text for f in parsed.findings)


def test_a_localhost_target_is_on_loopback_so_nothing_there_says_so(tunnel_host):
    """`localhost` counts as loopback's two addresses, not as a name we can't place."""
    tunnel_host.put("etc/t.toml", '[[proxies]]\nlocalIP = "localhost"\nlocalPort = 6543\n')
    rc, text, parsed = tunnel_go(tunnel_host, ss(OTHER_LOOPBACK))
    assert next(f.text for f in parsed.findings) == \
        "a tunnel publishes localhost:6543 (nothing listens there now), not on the expected list"
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP))
    assert "(appd listens there)" in next(f.text for f in parsed.findings)


def test_a_localhost_target_reaches_a_listener_on_ipv6_loopback_too(tunnel_host):
    """`localhost` counts as both loopbacks (the approved names entry): one on [::1] alone is where the tunnel goes."""
    tunnel_host.put("etc/t.toml", '[[proxies]]\nlocalIP = "localhost"\nlocalPort = 6543\n')
    rc, text, parsed = tunnel_go(tunnel_host, ss(tcp("[::1]:6543", u("appd6"))))
    assert "(appd6 listens there)" in next(f.text for f in parsed.findings if f.key == "tunnel:localhost/6543")


def test_an_ipv6_any_address_target_reaches_the_ipv4_loopback_listener(tunnel_host):
    """frp reaches both loopbacks through `::` (measured): that listener is on this host, not "another machine's"."""
    tunnel_host.put("etc/t.toml", '[[proxies]]\nlocalIP = "::"\nlocalPort = 6543\n')
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP))
    assert "(appd listens there)" in next(f.text for f in parsed.findings if f.key == "tunnel:::/6543")


def test_an_expected_tap_covers_its_target_alone(tunnel_host):
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP), ["expected=" + TARGET])
    assert rc == 0 and not parsed.findings and "all expected" in text
    for other in ("tunnel:127.0.0.1/6544", "listen:tcp/6543:appd", "tunnel:unknown:tunneld"):
        rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP), ["expected=" + other])
        assert target_keys(parsed) == [TARGET]


def test_a_tunnel_program_in_a_container_is_the_state_but_for_one_with_no_network(tunnel_host):
    """A real tunnel that somebody starts in a container is seen; a test's, started with `--network none`, is none."""
    shutil.rmtree(tunnel_host.root / "proc/60")
    root = tunnel_host.container_root("run")
    tunnel_host.proc(61, "/usr/bin/tunneld", argv=["tunneld", "-c", "/etc/t.toml"], root=root)
    tunnel_host.interfaces(61, root, {"lo": "ether", "eth0": "ether"})
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP))
    assert rc == 0 and unknown_keys(parsed) == ["tunnel:unknown:tunneld"] and "in a root of its own" in text
    tunnel_host.interfaces(61, root, {}, listed=["lo"])
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP))
    assert rc == 0 and not parsed.findings and "Tunnel" not in text


def test_a_run_reads_the_exe_and_names_the_listener_and_what_a_tunnel_publishes(tunnel_host, tmp_path):
    tunnel_host.proc(62, "/usr/local/bin/node", comm="MainThread", argv=["node", "/srv/site/serve.mjs"])
    text = ss(tcp("127.0.0.1:6543", 'users:(("MainThread",pid=62,fd=3))'),
              tcp("0.0.0.0:11300", 'users:(("MainThread",pid=62,fd=4))'))
    out = io.StringIO()
    rc = mod.main(["--detail"], run=tunnel_run(tunnel_host, text), expected_dir=lists(tmp_path, ""), out=out,
                  read_cmdline=lambda pid: hkinv.hktool.read_cmdline(pid, str(tunnel_host.root)), root=str(tunnel_host.root))
    parsed = blocks.parse(out.getvalue())
    said = {f.key: f.text for f in parsed.findings}
    assert rc == 0 and "(node listens there)" in said[TARGET] and said["listen:tcp/11300:node+serve.mjs"].startswith("node ")
    assert "MainThread" not in out.getvalue()


def test_no_target_is_no_tunnel_line(tunnel_host):
    shutil.rmtree(tunnel_host.root / "proc/60")    # the tunnel program no longer runs
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP))
    assert "published by a tunnel" not in text and not target_keys(parsed)


def test_a_tunnel_config_that_cannot_be_read_is_one_security_finding_and_a_whole_run(tunnel_host):
    """Its targets can't be told, so what it publishes isn't reviewed: one finding of its own for the state, one push,
    and exit 0 (the user's pick, 2026-11-11, "One finding, whole runs")."""
    from hkcore import blocks
    (tunnel_host.root / "etc/t.toml").unlink()
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP, OTHER_LOOPBACK, WIDE, tcp("100.64.0.7:41901", u("tailapp"))))
    assert rc == 0 and unknown_keys(parsed) == ["tunnel:unknown:tunneld"] and target_keys(parsed) == []
    f = next(f for f in parsed.findings if f.key == "tunnel:unknown:tunneld")
    assert (f.level, f.kind, f.known) == ("warn", "security", "warn")
    assert f.text == "tunneld's tunnel targets aren't known (config not read), so what it publishes here isn't reviewed"
    line = "Tunnel targets not known, so what it publishes isn't reviewed: tunneld (config not read)"
    assert [seg.kind for seg in blocks.segments(text) if line in seg.body] == ["markdown"]    # on the card, not a log
    assert parsed.unknown == {"tunnel:*/*": "tunnel targets not known: tunneld (config not read)"}


def test_the_states_finding_is_one_and_the_same_whatever_listens(tunnel_host):
    tunnel_host.put("etc/t.toml", '[[proxies]]\nlocalPort = "{{.Envs.P}}"\n')
    texts = []
    for count in (52, 3):
        many = [tcp("127.0.0.1:%d" % (41000 + n), u("svc%d" % n)) for n in range(count)]
        rc, text, parsed = tunnel_go(tunnel_host, ss(*many))
        found = [f for f in parsed.findings if f.key.startswith("tunnel:")]
        assert rc == 0 and [f.key for f in found] == ["tunnel:unknown:tunneld"]    # one finding, not 52
        texts.append(found[0].text)
    assert texts[0] == texts[1]    # no listener list, so its words don't change from run to run


@pytest.mark.parametrize("config, why", [
    ('proxies = [{ name = "app", localIP = "127.0.0.1", localPort = 6543 }]\n[store]\npath = "/x"\n', hkinv.SHAPE_NAME),
    ("[app]\ntype = tcp\nlocal_ip = 127.0.0.1\nlocal_port = 6543\n", hkinv.SHAPE_TOML),
    ('[[proxies]]\nname = "app"\nlocalIP = "127.0.0.1"\nlocalPort = "{{.Envs.APP_PORT}}"\n', hkinv.SHAPE_TEMPLATE),
    ("[[proxies]]\nlocalIP = 127.0.0.1\nlocalPort = {{.Envs.APP_PORT}}\n", hkinv.SHAPE_TEMPLATE),
    ('[[proxies]]\nlocalIP = "192.0.2.1 x"\nlocalPort = 7777\n', hkinv.SHAPE_TARGET),
    ('[[proxies]]\nplugin.type = "https2http"\nplugin.localAddr = "127.0.0.1:x"\n', hkinv.SHAPE_TARGET),
    ('[[proxies]]\nplugin.type = "https2http"\nplugin.localAddr = "${HOST}:7777"\n', hkinv.SHAPE_TARGET),
    ('includes = ["/etc/gone/*.toml"]\n', "an include not read"),
    ("tunnel: 0f3a\ningress:\n  - hostname: app.example\n    service: http://app:80\n", hkinv.SHAPE_TOML),
    ('[[proxies]]\nname = "files"\n[proxies.plugin]\ntype = "static_file"\nlocalPath = "/srv"\n', hkinv.SHAPE_NO_TARGET),
    ('[store]\npath = "/var/lib/frp/store.json"\n' + '[[proxies]]\nlocalPort = 6543\n', hkinv.SHAPE_NAME),
    ("", hkinv.SHAPE_EMPTY),
    ('[[proxies]]\nname = "sock"\nlocalPort = 6543\n[proxies.plugin]\ntype = "socks5"\n', hkinv.SHAPE_NO_TARGET),
    ('[[proxies]]\nname = "app"\nlocalPort = 6543\nLocalPort = 6544\n', hkinv.SHAPE_TWICE),
    ('[[proxies]]\nlocalPort = 6543\n[proxies.plugin]\ntype = "socks5"\n[proxies.Plugin]\ntype = "https2http"\n'
     'localAddr = "127.0.0.1:443"\n', hkinv.SHAPE_TWICE),
    ("[common]\nserver_addr = 203.0.113.5\n[app]\ntype = tcp\nlocal_port = 6543\n", hkinv.SHAPE_INI),
    ("metadatas.note = '''\n[common]\n'''\n[[proxies]]\nlocalPort = 6543\n", hkinv.SHAPE_INI),
    ("localPort = 6543\n", hkinv.SHAPE_NAME),
    ('[proxies]\nlocalPort = 6543\n', hkinv.SHAPE_PROXIES),
    ('includes = "/etc/conf.d/a.toml"\n', hkinv.SHAPE_INCLUDES),
    ('includes = ["/etc/conf.d/[^a]*.toml"]\n', "an include not read"),
], ids=["a store beside an inline table", "old ini", "quoted port", "bare port", "address beside a port", "addr port",
        "addr host", "include", "not frp's", "a proxy with no target", "a store", "an empty file", "a plugin beside a localPort",
        "a key twice", "a table twice", "ini", "ini in a string", "a target outside a service", "proxies as a table",
        "includes as a string", "a class pattern in includes"])
def test_a_config_the_reader_cannot_read_whole_is_the_state_never_no_target(tunnel_host, config, why):
    tunnel_host.put("etc/t.toml", config)
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP))
    assert rc == 0 and unknown_keys(parsed) == ["tunnel:unknown:tunneld"]
    assert why in next(f.text for f in parsed.findings if f.key == "tunnel:unknown:tunneld")    # the shape, no line
    assert notes(parsed) == []    # no separate note for a config the reader can't read: it is the state


@pytest.mark.parametrize("config", ['version = "v1"\nvisitors = []\n[[proxies]]\nlocalPort = 6543\n',
                                    'serverAddr = "203.0.113.5"\nincludes = ["/etc/conf.d/*.toml"]\n[[proxies]]\nlocalPort = 6543\n'],
                         ids=["version and an empty visitors list", "includes with a star"])
def test_frps_own_names_and_an_empty_list_read_whole_and_the_target_is_reviewed(tunnel_host, config):
    tunnel_host.put("etc/t.toml", config)
    tunnel_host.put("etc/conf.d/none.txt", "")
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP))
    assert rc == 0 and unknown_keys(parsed) == [] and target_keys(parsed) == [TARGET]


def test_the_states_words_never_carry_a_word_of_the_file(tunnel_host):
    """The why names the shape; a key's name or a value is outside text, and those files hold tokens."""
    tunnel_host.put("etc/t.toml", 'hk-test-key-name = "hk-test-not-a-secret"\n"hk-quoted-name" = 1\n[[proxies]]\nlocalPort = 6543\n')
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP))
    assert unknown_keys(parsed) == ["tunnel:unknown:tunneld"]
    assert "hk-test" not in text and "hk-quoted" not in text and not any("hk-test" in f.text for f in parsed.findings)


def test_an_include_that_is_not_whole_is_the_state_like_a_config(tunnel_host):
    """One rule for a config and its includes: the include's own template or proxy with no target counts."""
    tunnel_host.put("etc/t.toml", 'includes = ["/etc/conf.d/*.toml"]\n')
    tunnel_host.put("etc/conf.d/a.toml", '[[proxies]]\nlocalPort = 6543\n')
    tunnel_host.put("etc/conf.d/b.toml", '[[proxies]]\nlocalPort = "{{.Envs.B}}"\n')
    tunnel_host.put("etc/conf.d/c.toml", '[[proxies]]\nlocalPort = "6544"\n')
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP))
    assert rc == 0 and unknown_keys(parsed) == ["tunnel:unknown:tunneld"] and target_keys(parsed) == [TARGET]
    assert "(%s, %s)" % (hkinv.SHAPE_TARGET, hkinv.SHAPE_TEMPLATE) in next(
        f.text for f in parsed.findings if f.key == "tunnel:unknown:tunneld")


@pytest.mark.parametrize("make, why", [
    (lambda h: h.proc(61, "/usr/bin/tunneld", argv=["/usr/bin/tunneld"]), "no config named"),
    (lambda h: h.proc(62, "/usr/bin/tunneld", argv=["/usr/bin/tunneld", "-c", "/etc/t.toml"],
                      root=h.container_root("c62", database=False)), "in a root of its own"),
    (lambda h: h.proc(63, "/usr/bin/tunneld", argv=["/usr/bin/tunneld", "--config-dir", "/etc/t.d", "-c", "/etc/t.toml"]),
     hkinv.TUNNEL_ARGS),
    (lambda h: h.proc(64, "/home/kim/tunneld", argv=["tunneld", "-c", "/etc/t.toml"], uid=1000), "not run by root"),
], ids=["no -c", "a container", "options", "another user"])
def test_a_tunnel_program_started_so_its_targets_cannot_be_told_is_the_state(tunnel_host, make, why):
    make(tunnel_host)
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP, OTHER_LOOPBACK))
    assert rc == 0 and unknown_keys(parsed) == ["tunnel:unknown:tunneld"]
    assert target_keys(parsed) == [TARGET]    # the read config's real target still reviewed
    assert "(%s)" % why in next(f.text for f in parsed.findings if f.key == "tunnel:unknown:tunneld")


def test_an_sctp_listener_shows_wherever_it_is_bound(monkeypatch):
    """`ss` prints one of an SCTP socket's addresses, so one on loopback may be on others too, and no text names it."""
    monkeypatch.setenv("HK_HOST", "web1")
    text = ('sctp LISTEN 0 5 127.0.0.1:41100 0.0.0.0:* users:(("relay",pid=9,fd=3))\n'
            'sctp LISTEN 0 5 *:41101 *:* users:(("relay",pid=9,fd=4))\n')
    found = mod.judge(mod.parse_ss(text), [], "web1")
    keys = [f.key for f in found]
    assert keys == ["listen:sctp/41100:relay", "listen:sctp/41101:relay"]
    assert [f.text for f in found] == ["relay listens on * port %d/sctp, not on the expected list" % p for p in (41100, 41101)]
    assert mod.detail_lines(mod.classify(mod.parse_ss(text), []))[0] == "sctp *:41100  relay  NOT EXPECTED"
    listed = mod.parse_expected("SCTP 41100 relay  # the relay\nsctp *\n")
    assert [(e.proto, e.port, e.process) for e in listed] == [("sctp", 41100, "relay"), ("sctp", "*", "-")]
    assert mod.judge(mod.parse_ss(text), listed, "web1") == []
    assert [f.key for f in mod.judge(mod.parse_ss(text), mod.parse_expected("tcp *\nudp *\n"), "web1")] == keys


def test_two_programs_on_one_sctp_port_stay_two(monkeypatch):
    """Their addresses aren't read, so a line of the list for one of them says nothing about the other."""
    monkeypatch.setenv("HK_HOST", "web1")
    socks = mod.parse_ss('sctp LISTEN 0 5 127.0.0.1:41100 0.0.0.0:* users:(("relay",pid=9,fd=3))\n'
                         'sctp LISTEN 0 5 198.51.100.7:41100 0.0.0.0:* users:(("other",pid=10,fd=3))\n')
    assert [f.key for f in mod.judge(socks, [], "web1")] == ["listen:sctp/41100:other", "listen:sctp/41100:relay"]
    listed = mod.parse_expected("sctp 41100 relay\n")
    assert [f.key for f in mod.judge(socks, listed, "web1")] == ["listen:sctp/41100:other"]


def test_a_process_is_read_once_however_many_ports_it_holds(monkeypatch):
    text = "".join('tcp LISTEN 0 5 0.0.0.0:%d 0.0.0.0:* users:(("sh",pid=9,fd=%d))\n' % (41000 + n, n) for n in range(300))
    calls = []
    for owner, name in ((mod, "script_of"), (mod.hktool, "mask_cmdline")):
        monkeypatch.setattr(owner, name, lambda *a, name=name, real=getattr(owner, name): calls.append(name) or real(*a))
    found = mod.judge(mod.parse_ss(text), [], "web1", cmdline=lambda pid: ["sh", "/opt/run.sh"])
    assert len(found) == 300 and calls == ["script_of", "mask_cmdline"]
    assert found[7].key == "listen:tcp/41007:sh+run.sh" and found[7].text.endswith("not on the expected list (sh /opt/run.sh)")


def test_a_tap_on_the_state_covers_that_programs_state_alone(tunnel_host):
    """For any reason: the key names the program, not why."""
    tunnel_host.proc(61, "/usr/bin/tunneld", argv=["/usr/bin/tunneld"])
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP), ["expected=tunnel:unknown:tunneld"])
    assert rc == 0 and unknown_keys(parsed) == []
    assert target_keys(parsed) == [TARGET]    # a real publication still shows
    assert list(parsed.unknown) == ["tunnel:*/*"]    # expected or not, what it publishes was not looked at


@pytest.fixture
def engine(tmp_path):
    """The real Engine, in a folder of its own beside the host's."""
    e = make_engine(tmp_path / "engine")
    yield e
    e.close()
    e.store.close()


NO_SERVICE = "proxies = []\n"
APP_SERVICE = '[[proxies]]\nlocalPort = 6543\n'
A_TEMPLATE = '[[proxies]]\nlocalPort = {{.Envs.P}}\n'


def runs(engine, world, count=1, expected_dir=None):
    """`count` scheduled runs of the real card on `world`, applied by the real Engine. Returns the last run's text."""
    for _ in range(count):
        rc, text, _ = tunnel_go(world, ss(LOOPBACK_APP), expected_dir=expected_dir)
        feed(engine, "security", "web1", [], extra=text, exit=rc, step=300)
    return text


@pytest.mark.parametrize("lost", ["a config not read whole", "no list"])
def test_an_open_targets_finding_holds_while_the_targets_are_not_known_and_closes_once_they_are(tunnel_host, engine,
                                                                                                monkeypatch, lost):
    """frp may still publish it, so it is not cleared: it holds through any number of runs, and closes in the usual way
    once the targets are read again without it."""
    tunnel_host.put("etc/t.toml", NO_SERVICE)
    runs(engine, tunnel_host)    # the baseline
    tunnel_host.put("etc/t.toml", APP_SERVICE)
    runs(engine, tunnel_host, 2)
    wait(engine)
    [case] = sec_cases(engine)
    assert kinds(engine) == ["security"] and open_idents(engine) == {TARGET}
    if lost == "no list":
        monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: None)
        state, why = mod.NO_LIST_KEY, hkinv.TUNNEL_NO_LIST
    else:
        tunnel_host.put("etc/t.toml", A_TEMPLATE)
        state, why = "tunnel:unknown:tunneld", "tunnel targets not known: tunneld (%s)" % hkinv.SHAPE_TEMPLATE
    text = runs(engine, tunnel_host, 5)
    assert open_idents(engine) == {TARGET, state} and row_of(engine, "security", "web1", TARGET)["missing_streak"] == 0
    assert blocks.parse(text).unknown == {"tunnel:*/*": why}
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunneld"})
    tunnel_host.put("etc/t.toml", NO_SERVICE)
    runs(engine, tunnel_host)
    assert open_idents(engine) == {TARGET, state}    # one run without it: the debounce, as ever
    runs(engine, tunnel_host)
    assert open_idents(engine) == set() and engine.store.case(case["id"])["closed"] is not None


def test_resolve_ends_a_held_targets_finding_that_the_list_cannot(tunnel_host, engine, monkeypatch, tmp_path):
    """While one program's targets stay unreadable every target holds, one the expected list has taken since included:
    the person's Resolve ends it. Published and read again, it is a plain warn: no case, no push."""
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunneld", "tunnelc"})
    tunnel_host.put("etc/t.toml", NO_SERVICE)
    runs(engine, tunnel_host)    # the baseline
    tunnel_host.put("etc/t.toml", APP_SERVICE)
    runs(engine, tunnel_host, 2)
    wait(engine)
    [case] = sec_cases(engine)
    tunnel_host.proc(61, "/usr/bin/tunnelc", argv=["/usr/bin/tunnelc"])    # no config named: its state lasts
    accepted = lists(tmp_path, "tunnel 6543\n")
    text = runs(engine, tunnel_host, 3, expected_dir=accepted)
    wait(engine)    # tunnelc's own state pushes
    assert open_idents(engine) == {TARGET, "tunnel:unknown:tunnelc"}
    engine.runner.script[("security", "web1")] = text
    answer = engine.resolve_case(case["id"], engine.clock.t)
    assert (answer["check"], answer["closed"]) == ("unknown", "resolved by the user")
    assert answer["words"].endswith("; closed on your word") and engine.store.case(case["id"])["closed"] is not None
    assert open_idents(engine) == {"tunnel:unknown:tunnelc"} and "resolved" not in kinds(engine)
    pushed = kinds(engine)
    runs(engine, tunnel_host, 2)    # the list as it was
    wait(engine)
    assert row_of(engine, "security", "web1", TARGET)["kind"] == "" and kinds(engine) == pushed


def test_resolve_leaves_a_held_security_case_that_has_not_pushed(tunnel_host, engine):
    tunnel_host.put("etc/t.toml", NO_SERVICE)
    runs(engine, tunnel_host)
    tunnel_host.put("etc/t.toml", APP_SERVICE)
    runs(engine, tunnel_host, 2)
    [case] = sec_cases(engine)
    assert case["decided"] is None
    tunnel_host.put("etc/t.toml", A_TEMPLATE)
    engine.runner.script[("security", "web1")] = runs(engine, tunnel_host)
    answer = engine.resolve_case(case["id"], engine.clock.t)
    assert (answer["check"], answer["closed"]) == ("unknown", None) and "on your word" not in answer["words"]
    assert engine.store.case(case["id"])["closed"] is None and TARGET in open_idents(engine)


def test_an_expected_tap_closes_a_targets_finding_that_holds(tunnel_host, engine):
    tunnel_host.put("etc/t.toml", NO_SERVICE)
    runs(engine, tunnel_host)
    tunnel_host.put("etc/t.toml", APP_SERVICE)
    runs(engine, tunnel_host, 2)
    tunnel_host.put("etc/t.toml", A_TEMPLATE)
    runs(engine, tunnel_host, 3)
    [case] = [c for c in sec_cases(engine) if c["ident"] == "security/" + TARGET]
    engine.mark_expected(case["id"], engine.clock.t)
    runs(engine, tunnel_host, 3)
    assert open_idents(engine) == {"tunnel:unknown:tunneld"}


def test_a_program_whose_config_reads_again_loses_its_finding_though_anothers_state_lasts(tunnel_host, engine, monkeypatch):
    """The held keys are the targets' alone: whether a program's targets are known is looked at on every run."""
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunneld", "tunnelc"})
    runs(engine, tunnel_host)
    tunnel_host.put("etc/t.toml", A_TEMPLATE)
    tunnel_host.proc(61, "/usr/bin/tunnelc", argv=["/usr/bin/tunnelc"])    # no config named: its state lasts
    runs(engine, tunnel_host, 3)
    assert open_idents(engine) == {TARGET, "tunnel:unknown:tunneld", "tunnel:unknown:tunnelc"}
    tunnel_host.put("etc/t.toml", NO_SERVICE)
    runs(engine, tunnel_host, 2)
    assert open_idents(engine) == {TARGET, "tunnel:unknown:tunnelc"}    # tunnelc may be what publishes the target


def test_processes_not_read_are_still_incomplete(tunnel_host, monkeypatch):
    """Nothing at all can be told of the tunnels: exit 3, so nothing closes for being unseen."""
    monkeypatch.setattr(hkinv, "read_procs", lambda proc, silent: (silent.append("processes"), ([], [], None))[1])
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP))
    assert rc == 3 and notes(parsed) == [("note", "tunnels", "Tunnels not read: processes")]


def test_the_hosts_addresses_not_read_is_incomplete(tunnel_host):
    tunnel_host.answers[("ip",)] = (1, "", "ip: failed")
    rc, text, parsed = tunnel_go(tunnel_host, ss(LOOPBACK_APP))
    assert rc == 3 and notes(parsed) == [("note", "tunnels", "Tunnels not read: addresses")]


def test_no_tunnel_program_reads_no_process(tmp_path, monkeypatch):
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: set())
    monkeypatch.setattr(hkinv, "read_procs", lambda *a: pytest.fail("read the processes"))
    monkeypatch.setenv("HK_HOST", "web1")
    out = io.StringIO()
    rc = mod.main([], run=fake_run(ss(LOOPBACK_APP)), expected_dir=EXP, out=out, read_cmdline=lambda pid: None,
                  root=str(tmp_path))
    assert rc == 0 and out.getvalue().startswith("no listening ports")


def test_the_list_takes_a_tunnel_line():
    assert expect("Tunnel 6543  # why", "tunnel 127.0.0.1:6543", "tunnel [::1]:80", "tunnel localhost:81", "tunnel x", "tunnel 1:x") == [
        mod.Entry("tunnel", 6543, None, "why"), mod.Entry("tunnel", 6543, "127.0.0.1", ""), mod.Entry("tunnel", 80, "::1", ""),
        mod.Entry("tunnel", 81, "localhost", "")]    # no address is any (None, which no line spells); `localhost` a name, not 127.0.0.1


# -- what the tunnel cards can't see --------------------------------------------------------------------------------

BRIDGE = {"bridge": {"IPAddress": "198.51.100.5", "GlobalIPv6Address": ""}}


def bridged(world, name="shop", networks=BRIDGE, pid=70, running=True):
    """A container on a bridge of its own at 198.51.100.5, publishing no port."""
    item = ctr(name, pid=pid, running=running)
    item["NetworkSettings"]["Networks"] = networks
    docker(world, [item])


def asked_engines(world, ss_text):
    asked = []
    run = tunnel_run(world, ss_text)
    out = io.StringIO()
    mod.main(["--detail"], run=lambda argv, timeout=10: asked.append(argv[0]) or run(argv, timeout), expected_dir=EXP, out=out,
             read_cmdline=lambda pid: None, root=str(world.root))
    from hkcore import blocks
    return sorted({a for a in asked if a in ("docker", "podman")}), out.getvalue(), blocks.parse(out.getvalue())


def test_a_target_at_a_running_containers_address_names_the_container(tunnel_host):
    """The engines are asked only for a target at an address this host doesn't hold: a loopback one asks neither."""
    bridged(tunnel_host)
    assert asked_engines(tunnel_host, ss(OTHER_LOOPBACK))[0] == []
    tunnel_host.put("etc/t.toml", '[[proxies]]\nlocalIP = "198.51.100.5"\nlocalPort = 80\n')
    asked, text, parsed = asked_engines(tunnel_host, ss(OTHER_LOOPBACK))
    assert asked == ["docker", "podman"] and [(f.key, f.text) for f in parsed.findings] == [
        ("tunnel:198.51.100.5/80", "a tunnel publishes 198.51.100.5:80 (the address of container shop), not on the expected list")]
    assert "tunnel 198.51.100.5:80  the address of container shop  NOT EXPECTED" in text


def test_a_stopped_container_holds_no_address_and_an_engine_that_does_not_answer_leaves_the_words_whole(tunnel_host):
    tunnel_host.put("etc/t.toml", '[[proxies]]\nlocalIP = "198.51.100.5"\nlocalPort = 80\n')
    bridged(tunnel_host, pid=0, running=False)
    shown = []
    for engine in ("stopped", "silent"):
        if engine == "silent":
            tunnel_host.answers[("docker", "ps")] = (1, "", "Cannot connect to the Docker daemon")
            tunnel_host.answers[("dockerd",)] = (0, "Docker version 29.0.0\n", "")
        rc, text, parsed = tunnel_go(tunnel_host, ss(OTHER_LOOPBACK))
        shown.append((rc, [f.text for f in parsed.findings]))
    assert shown == [(0, ["a tunnel publishes 198.51.100.5:80 (at an address this host doesn't hold), not on the expected list"])] * 2


def test_the_list_is_read_once_a_run_so_one_answer_decides_everything(tunnel_host, monkeypatch):
    reads = []
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: reads.append(path) or {"tunneld"})
    assert tunnel_go(tunnel_host, ss(LOOPBACK_APP))[0] == 0 and len(reads) == 1


@pytest.mark.parametrize("hung", ["ps", "inspect"])
def test_an_engine_that_hangs_costs_the_words_and_never_the_run(tunnel_host, monkeypatch, hung):
    """docker and podman are asked for the words alone, so a dockerd that doesn't answer (a wedged daemon, a storage lock)
    must not take the Security run's own 30 s: each question gets ENGINE_WORDS_S, whichever of the two hangs (`ps` for the
    ids, or `inspect` for the containers), the `dockerd --version` probe after a docker `ps` that fails included, and
    the run is whole with the words that say only that this host doesn't hold the address."""
    assert 2 * (mod.ENGINE_WORDS_S + 4) + 10.7 < 30    # two engines, run_cmd's return after a timeout, the longest run measured
    monkeypatch.setattr(mod, "ENGINE_WORDS_S", 0.3)
    tunnel_host.put("etc/t.toml", '[[proxies]]\nlocalIP = "198.51.100.5"\nlocalPort = 80\n')
    bridged(tunnel_host)
    run, asked = tunnel_run(tunnel_host, ss(OTHER_LOOPBACK)), []

    def hang(argv, timeout=10, **kw):
        if argv[0] in ("docker", "podman"):
            asked.append((argv[0], argv[1], timeout))
            if argv[1] == hung:
                return hkinv.hktool.run_cmd(["sleep", "60"], timeout)    # blocks for the whole timeout, as a wedged engine does
        if argv[0] == "dockerd":    # asked after a docker `ps` that failed: is a daemon installed at all? (no: 127)
            asked.append(("dockerd", argv[1], timeout))
            return 127, "", ""
        return run(argv, timeout)
    out, started_at = io.StringIO(), time.monotonic()
    rc = mod.main([], run=hang, expected_dir=EXP, out=out, read_cmdline=lambda pid: None, root=str(tunnel_host.root))
    from hkcore import blocks
    assert time.monotonic() - started_at < 10 and rc == 0
    #   a hung `ps` ends that engine's part, after the `dockerd --version` probe; a hung `inspect` follows an answered
    #   `ps` (the fake answers 127 to anything it doesn't know, on any host, so podman's `ps` answers 127 and it is
    #   asked no more): every question carries the short timeout
    questions = {"ps": [("docker", "ps"), ("dockerd", "--version"), ("podman", "ps")],
                 "inspect": [("docker", "ps"), ("docker", "inspect"), ("podman", "ps")]}[hung]
    assert asked == [(engine, question, 0.3) for engine, question in questions]
    assert [f.text for f in blocks.parse(out.getvalue()).findings] == [
        "a tunnel publishes 198.51.100.5:80 (at an address this host doesn't hold), not on the expected list"]


def test_no_tunnel_programs_list_is_one_security_finding_and_a_line_and_the_run_stays_whole(tmp_path, monkeypatch):
    """Not "this host runs no tunnel": the list is the site's, and with none no one has said. A state that lasts until the
    list is put back: a finding of its own and a whole run, as `tunnel:unknown:<program>` is."""
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: None)
    monkeypatch.setattr(hkinv, "read_procs", lambda *a: pytest.fail("read the processes"))
    monkeypatch.setenv("HK_HOST", "web1")
    out = io.StringIO()
    rc = mod.main([], run=fake_run(ss(LOOPBACK_APP)), expected_dir=EXP, out=out, read_cmdline=lambda pid: None,
                  root=str(tmp_path))
    from hkcore import blocks
    parsed = blocks.parse(out.getvalue())
    assert rc == 0 and [(f.level, f.kind, f.known, f.key, f.text) for f in parsed.findings] == [
        ("warn", "security", "warn", "tunnel:no-list", "the tunnel-programs list (_lib/tunnel-programs.txt) is missing or "
         "unreadable, so what a tunnel publishes here isn't reviewed")]
    assert hkinv.TUNNEL_NO_LIST in out.getvalue().splitlines()
    assert parsed.unknown == {"tunnel:*/*": hkinv.TUNNEL_NO_LIST}
    key = mod.NO_LIST_KEY    # no target's key (they hold a `/`), no program's (`unknown:`), and a tap names it as it is
    assert "/" not in key and not key.startswith("tunnel:unknown:") and hkinv.hktool.expected_keys(key) == {key}
    out = io.StringIO()
    mod.main(["expected=tunnel:no-list"], run=fake_run(ss(LOOPBACK_APP)), expected_dir=EXP, out=out,
             read_cmdline=lambda pid: None, root=str(tmp_path))
    assert not blocks.parse(out.getvalue()).findings and hkinv.TUNNEL_NO_LIST in out.getvalue()    # a tap: the line stays



# -- 2026-11-26: a program's UDP ports in the ephemeral range are one key -------------------------------------------

SPAN = (32768, 60999)    # the kernel's default ip_local_port_range
GAME = ss(udp("0.0.0.0:40123", u("gamed")), udp("0.0.0.0:52011", u("gamed")), udp("[::]:52011", u("gamed")),
          udp("192.0.2.7:33001", u("gamed")))


def eph(text, expected=(), tapped=(), span=SPAN):
    return mod.judge(mod.parse_ss(text), list(expected), "h", SOCKET_UNITS, tapped, span=span)


def range_root(tmp_path, text):
    """A host's root where systemd is the init, whose ip_local_port_range reads `text`."""
    root = tmp_path / "root"
    shutil.copytree(BOOTED.name, str(root))
    f = root / "proc" / "sys" / "net" / "ipv4" / "ip_local_port_range"
    f.parent.mkdir(parents=True)
    f.write_text(text, encoding="utf-8")
    return str(root)


@pytest.mark.parametrize("text,span", [
    ("32768\t60999\n", (32768, 60999)), (" 1024 65535 ", (1024, 65535)), ("40000 40000\n", (40000, 40000)),
    ("60999 32768\n", None), ("32768\n", None), ("0 60999\n", None), ("32768 65536\n", None), ("32768 60999 1\n", None),
    ("3276８ 60999\n", None), ("", None), ("a b\n", None), ("-1 60999\n", None)])
def test_the_port_range_is_two_ports_low_first_and_anything_else_is_none(tmp_path, text, span):
    assert mod.read_port_range(range_root(tmp_path, text)) == span


def test_no_port_range_file_is_none(tmp_path):
    assert mod.read_port_range(str(tmp_path)) is None


def test_a_programs_udp_ports_in_the_range_are_one_finding_naming_the_lowest_and_the_count():
    assert [(f.level, f.key, f.text) for f in eph(GAME)] == [
        ("warn", "listen:udp/ephemeral:gamed", "gamed listens on 0.0.0.0, 192.0.2.7, [::] port 33001/udp and 2 more ports in "
         "the ephemeral range 32768-60999, not on the expected list")]
    assert [f.text for f in eph(ss(udp("0.0.0.0:40123", u("gamed"))))] == [
        "gamed listens on 0.0.0.0 port 40123/udp in the ephemeral range 32768-60999, not on the expected list"]
    assert [f.text for f in eph(ss(udp("0.0.0.0:40123", u("gamed")), udp("0.0.0.0:40124", u("gamed"))))] == [
        "gamed listens on 0.0.0.0 port 40123/udp and 1 more port in the ephemeral range 32768-60999, not on the "
        "expected list"]
    # the range named is the host's, not the kernel's default
    assert [f.text for f in eph(ss(udp("0.0.0.0:40150", u("gamed"))), span=(40100, 40200))] == [
        "gamed listens on 0.0.0.0 port 40150/udp in the ephemeral range 40100-40200, not on the expected list"]


def test_a_port_outside_the_range_tcp_or_no_range_keeps_its_number():
    text = ss(udp("0.0.0.0:32767", u("gamed")), udp("0.0.0.0:61000", u("gamed")), udp("0.0.0.0:32768", u("gamed")),
              udp("0.0.0.0:60999", u("gamed")), tcp("0.0.0.0:40123", u("gamed")))
    by_number = {"listen:udp/%d:gamed" % p for p in (32767, 61000, 32768, 60999)} | {"listen:tcp/40123:gamed"}
    assert warn_keys(eph(text)) == {"listen:udp/32767:gamed", "listen:udp/61000:gamed", "listen:udp/ephemeral:gamed",
                                    "listen:tcp/40123:gamed"}    # both ends of the range are in it
    assert warn_keys(eph(text, span=None)) == by_number
    # the host's own range decides, not the kernel's default
    assert warn_keys(eph(text + udp("0.0.0.0:40150", u("gamed")) + "\n", span=(40100, 40200))) == \
        by_number | {"listen:udp/ephemeral:gamed"}


def test_two_programs_in_the_range_are_two_findings_and_a_tap_covers_one_in_the_range_only():
    text = ss(udp("0.0.0.0:40123", u("gamed")), udp("0.0.0.0:40124", u("chatd")), udp("0.0.0.0:40125", u("gamed")))
    assert warn_keys(eph(text)) == {"listen:udp/ephemeral:gamed", "listen:udp/ephemeral:chatd"}
    tap = {"listen:udp/ephemeral:gamed"}
    assert warn_keys(eph(text, tapped=tap)) == {"listen:udp/ephemeral:chatd"}
    assert warn_keys(eph(ss(udp("0.0.0.0:20123", u("gamed"))), tapped=tap)) == {"listen:udp/20123:gamed"}
    assert warn_keys(eph(ss(tcp("0.0.0.0:40123", u("gamed"))), tapped=tap)) == {"listen:tcp/40123:gamed"}
    # a tap on one port of the range, made before, covers nothing now: the program's key is the range's
    assert warn_keys(eph(text, tapped={"listen:udp/40123:gamed"})) == {"listen:udp/ephemeral:gamed",
                                                                       "listen:udp/ephemeral:chatd"}
    assert warn_keys(eph(ss(udp("0.0.0.0:40123", u("gamed"))), tapped={"listen:udp/40123:gamed"})) == \
        {"listen:udp/ephemeral:gamed"}    # its only port too


@pytest.mark.parametrize("users,who", [("", "kernel"), (u("systemd"), "systemd"), (u("docker-proxy"), "docker-proxy"),
                                       (u("frps"), "frps"), (u("rootlessport"), "rootlessport"), (u("pasta"), "pasta"),
                                       (u("pasta.avx2"), "pasta.avx2"), (u("slirp4netns"), "slirp4netns"),
                                       (u("gamed", "docker-proxy"), "gamed")])    # any holder of the socket counts
def test_a_name_that_holds_ports_for_many_services_keeps_each_port_in_the_range(users, who):
    """A tap on one container's, frp client's or WireGuard's port must not cover the next one's."""
    text = ss(udp("0.0.0.0:40123", users), udp("0.0.0.0:40124", users))
    assert warn_keys(eph(text)) == {"listen:udp/40123:%s" % who, "listen:udp/40124:%s" % who}


def test_a_list_line_still_matches_by_port_in_the_range():
    text = ss(udp("0.0.0.0:40140", u("streamd")), udp("0.0.0.0:40141", u("streamd")))
    assert [f.text for f in eph(text, expect("udp 40140 streamd"))] == [
        "streamd listens on 0.0.0.0 port 40141/udp in the ephemeral range 32768-60999, not on the expected list"]
    assert eph(text, expect("udp 40140 streamd", "udp 40141 streamd")) == []
    assert eph(text, expect("udp * streamd")) == []


def test_the_card_counts_the_ports_one_warn_stands_for():
    exp = expect("tcp 22 sshd")
    text = GAME + tcp("0.0.0.0:22", u("sshd")) + "\n"
    m = mod.classify(mod.parse_ss(text), exp, span=SPAN)
    assert plain_line(m) == "4 listening ports beyond loopback and the tailnet, 3 not expected"
    assert strip_spans(mod.card_line(m, {"listen:udp/ephemeral:gamed"})) == \
        "4 listening ports beyond loopback and the tailnet, all expected"
    assert mod.detail_lines(m, {"listen:udp/ephemeral:gamed"})[0] == "tcp 0.0.0.0:22  sshd  = tcp 22 sshd"
    assert "udp 0.0.0.0:40123  gamed  = expected in housekeepd" in mod.detail_lines(m, {"listen:udp/ephemeral:gamed"})


def test_a_whole_run_reads_the_hosts_range_and_a_tap_on_the_key_ends_it(monkeypatch, tmp_path):
    monkeypatch.setenv("HK_HOST", "vm1")
    root = range_root(tmp_path, "32768\t60999\n")
    from hkcore import blocks
    for argv, keys in (([], ["listen:udp/ephemeral:gamed"]), (["expected=listen:udp/ephemeral:gamed"], [])):
        rc, text = go("vm1", fixture("vm1") + GAME, argv, root=root)
        parsed = blocks.parse(text)
        assert rc == 0 and [f.key for f in parsed.findings] == keys and not parsed.bad_lines
        assert all((f.kind, f.known) == ("security", "warn") for f in parsed.findings)
    # the card agrees with the warns: the program's ports count until its key is tapped
    lines = [strip_spans(go("vm1", fixture("vm1") + GAME, argv, root=root)[1].split("\n")[0])
             for argv in ([], ["expected=listen:udp/ephemeral:gamed"])]
    assert lines[0].endswith(", 3 not expected") and ", all expected" in lines[1]
    # the host's own range: only 40123 is in 40100-40200
    rc, text = go("vm1", fixture("vm1") + GAME, root=range_root(tmp_path / "narrow", "40100 40200\n"))
    assert sorted(f.key for f in blocks.parse(text).findings) == [
        "listen:udp/33001:gamed", "listen:udp/52011:gamed", "listen:udp/ephemeral:gamed"]
    # without the file the run keys every port by its number, as before
    rc, text = go("vm1", fixture("vm1") + GAME)
    assert sorted(f.key for f in blocks.parse(text).findings) == [
        "listen:udp/33001:gamed", "listen:udp/40123:gamed", "listen:udp/52011:gamed"]

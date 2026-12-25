"""The CVE tool (tools/cve/run): what it asks, how it judges, what it prints. A made-up host under a temp root, its
programs' answers faked, the feeds on loopback (FakeFeeds). No test reaches a real feed, /proc or program."""
import io
import ipaddress
import itertools
import json
import os
import re
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import textwrap
import time

import pytest

from hk_testlib import (HK, KERNEL_CANARY, FakeFeeds, kernel_entries, kernel_records, load_run, make_tool, py39,
                        redhat_entries, redhat_records, rpm_vercmp)
import hkinv
from hkinv import OsInfo
from hkcore import blocks
from hkcore.toolspec import load_tools
from test_hk_engine import HOSTS as ENGINE_HOSTS, RUN as ENGINE_RUN, SIX_H, calls, feed, make_engine, open_idents, wait
from test_hk_hkinv import go_binary
from test_hk_tool_inventory import World, ctr, ctr_id, docker, listener, uv_tool

sys.path.insert(0, str(HK / "tools" / "cve"))
import cvefeeds    # noqa: E402

DEBIAN = "Debian:13"
UBUNTU = "Ubuntu:24.04:LTS"
HIGH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
LOW = "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
A, B, C, D, E = "CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003", "CVE-2026-1004", "CVE-2026-1005"
RELEASE = "6.12.1-amd64"
NEVER_RAN = "6.12.1-1"


def record(osv_id, eco=DEBIAN, name="openssl", aliases=(), upstream=(), vector=None, fixed=None, urgency=None):
    """An OSV record as the real ones are shaped: most fields absent, other releases' entries beside its own."""
    events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
    own = {"package": {"name": name, "ecosystem": eco}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}
    if urgency:
        own["ecosystem_specific"] = {"urgency": urgency}
    other = {"package": {"name": name, "ecosystem": "Debian:99"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0.1"}]}]}
    out = {"id": osv_id, "modified": "2026-10-23T04:00:38Z", "affected": [other, own]}
    if aliases:
        out["aliases"] = list(aliases)
    if upstream:
        out["upstream"] = list(upstream)
    if vector:
        out["severity"] = [{"type": "CVSS_V3", "score": vector}]
    return out


def write_maps(world, pid, paths):
    """/proc/<pid>/maps with each of `paths` mapped, in the kernel's shape: as code, or `(path, permissions)`."""
    lines = [(path, "r-xp") if isinstance(path, str) else path for path in paths]
    text = "".join("7f0000-7f1000 %s 00000000 08:01 %d %s\n" % (perms, n + 1, path) for n, (path, perms) in enumerate(lines))
    (world.root / "proc" / str(pid) / "maps").write_text(text)


def write_fds(world, pid, targets):
    """/proc/<pid>/fd, each of `targets` a descriptor's link: a path, or `socket:[inode]` and the like."""
    base = world.root / "proc" / str(pid) / "fd"
    base.mkdir(exist_ok=True)
    held = len(os.listdir(str(base)))
    for n, target in enumerate(targets):
        os.symlink(target, str(base / str(held + n + 3)))


def write_tty(world, pid, tty):
    """Field 7 of /proc/<pid>/stat, its controlling terminal."""
    (world.root / "proc" / str(pid) / "stat").write_text("%d (x) S 1 1 1 %d %s\n" % (pid, tty, " ".join(["1"] * 15)))


def kernel_address(text):
    """An address as /proc/net prints it on this host: 32 bits at a time, each in the host's byte order."""
    raw = ipaddress.ip_address(text).packed
    return "".join("%08X" % int.from_bytes(raw[i:i + 4], sys.byteorder) for i in range(0, len(raw), 4))


def write_socket(world, pid, inode, table="tcp", state="0A", port=5432, addr=None, local=None):
    """A socket in /proc/<pid>/net/<table>, the table of the process's own network namespace: `0A` TCP's LISTEN, `01`
    ESTABLISHED (UDP's for a connected socket), `07` an unconnected UDP socket. Bound to `addr`, any address of the
    table's IP version unless named; `local` is the whole local address field as written (one that doesn't read)."""
    net = world.root / "proc" / str(pid) / "net"
    net.mkdir(exist_ok=True)
    local = local or "%s:%04X" % (kernel_address(addr or ("::" if table.endswith("6") else "0.0.0.0")), port)
    with (net / table).open("a") as f:
        if not f.tell():
            f.write("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
        f.write("   0: %s 00000000:0000 %s 00000000:00000000 00:00000000 00000000   999        0 %d 1\n"
                % (local, state, inode))


class Host(World):
    """A Debian host: `sources` gives a package's source, `files` what it lists, `kernel` the package with the running
    kernel. `feeds` are read through the FakeFeeds of the test."""

    def __init__(self, root):
        super().__init__(root)
        self.sources = {}
        self.files = {}
        self.machines = {}    # a package's machine, amd64 when not named; None: no answer
        self.setup_kernel("linux-image-" + RELEASE, "linux-signed-amd64", NEVER_RAN)

    def setup_kernel(self, package, source, version, release=RELEASE, origin="Debian"):
        self.packages = [p for p in self.packages if not p[0].startswith("linux-image-")] + [(package, version, origin)]
        self.sources[package] = (source, version + "+1")
        self.owned["/boot/vmlinuz-" + release] = package
        self.answers[("uname",)] = (0, release + "\n", "")

    def package(self, name, version, origin="Debian", source=None, source_version=None):
        self.packages.append((name, version, origin))
        self.sources[name] = (source or name, source_version or version)

    def running(self, pid, exe, package=None, argv=None, maps=(), tty=0, fds=()):
        self.proc(pid, exe, argv=argv)
        if tty:
            write_tty(self, pid, tty)
        if package:
            self.owned[exe] = package
        if maps:
            write_maps(self, pid, maps)
        if fds:
            write_fds(self, pid, fds)

    def __call__(self, argv, timeout=10, errors="replace"):
        if argv[:3] == ["dpkg-query", "-W", "-f=${binary:Package}\\t${Architecture}\\n"]:
            self.calls.append(list(argv))
            if self.machines is None:    # dpkg's database can't be read
                return 2, "", "dpkg-query: error"
            return 0, "".join("%s\t%s\n" % (n, self.machines.get(n, "amd64")) for n in argv[3:]), ""
        if argv[:2] == ["dpkg-query", "-W"]:
            self.calls.append(list(argv))
            return 0, "".join("%s\t%s\t%s\t%s\tii \n" % ((n, v) + self.sources.get(n, ("", ""))) for n, v, _ in self.packages), ""
        if argv[:2] == ["dpkg-query", "-L"]:
            self.calls.append(list(argv))
            return 0, "".join("%s\n" % f for n in argv[2:] for f in self.files.get(n, ())), ""
        if argv[:2] == ["rpm", "--eval"] and ("rpm", "--eval") not in self.answers:
            self.calls.append(list(argv))
            return 0, "%d\n" % rpm_said(argv[2]), ""
        return super().__call__(argv, timeout, errors)


RPM_ASKED = re.compile(r'%\{lua: local c = rpm\.vercmp\("(.*)", "(.*)"\) if c == 0 then c = rpm\.vercmp\("(.*)", "(.*)"\) end '
                       r'print\(c\)\}')


def rpm_said(text):
    """What a real rpm printed for the CVE tool's question (rpm_vercmp: rpm 4.14, 4.16 and 4.19 alike); a pair none was
    asked is the test's own mistake, so it fails it."""
    va, vb, ra, rb = RPM_ASKED.fullmatch(text).groups()
    pair = ("%s-%s" % (va, ra), "%s-%s" % (vb, rb))
    said = rpm_vercmp()
    assert pair in said, "no real rpm answer for %s against %s: read it (tests/fixtures/cve/rpm-vercmp.json)" % pair
    return said[pair]


def kev_key(carrier, cve=A):
    """A known-exploited member's key: `cve:kev/<carrier>:<ID>`, a host package, `program/<name>` (one no package owns) or
    `container/<name>`."""
    return "cve:kev/%s:%s" % (carrier, cve)


def net_key(carrier, cve=A):
    return "cve:net/%s:%s" % (carrier, cve)


KEPT = ("Not answered: ", "Known exploited, Debian rates it unimportant: ")    # the lines the card keeps beside its
#   summary (the user's pick, 2026-12-08, "One line per finding"): a run that couldn't finish, and the pushes Debian rates
#   unimportant
SUMMARY = re.compile(r"(So far: )?Asked \d+ of \d+(; |$)")


class Out:
    def __init__(self, rc, text):
        self.rc, self.text = rc, text
        self.parsed = blocks.parse(text)
        self.findings = {f.key: f for f in self.parsed.findings}
        self.metrics = dict(self.parsed.metrics)
        for f in self.parsed.findings:    # in every run of every test: a member's key is its group's, a `:` and its ID
            if f.group:
                assert f.key == f.group + ":" + f.text.split(" ", 1)[0] and blocks.GROUP_KEY.fullmatch(f.group), f
        parts = blocks.segments(text)
        self.card = [line for seg in parts if seg.kind == "markdown" for line in seg.body.splitlines() if line.strip()]
        self.detail = "\n".join(seg.body for seg in parts if seg.kind == "detail")    # "" without --detail
        # in every run of every test: outside the detail, one summary line and the kept lines, nothing else
        assert len([line for line in self.card if SUMMARY.match(line)]) == 1, self.card
        assert all(SUMMARY.match(line) or line.startswith(KEPT) for line in self.card), self.card

    def __contains__(self, words):
        return words in self.text

    def of(self, tier, cve=A):
        """The keys of this run's members of `tier` and `cve`, whatever carries it."""
        head = "cve:%s/" % tier
        return {k for k in self.findings if k.startswith(head) and k[len(head):].partition(":")[2] == cve}

    def not_asked(self):
        """--detail's Not asked rows, in order (the card's `Not asked:` line until 2026-12-08); a run needs --detail."""
        assert self.detail, "a run without --detail prints no Not asked"
        section = self.detail.partition("**Not asked**\n\n")[2].partition("\n\n")[0]
        return [row[2:] for row in section.splitlines()]


ABOUT = "**About this run**"


def about(detail):
    """The rows of --detail's first section, which must be first."""
    text = "\n".join(detail).strip()
    assert text.startswith(ABOUT + "\n\n- "), text[:200]
    return [row[2:] for row in text.split("\n\n")[1].splitlines()]


@pytest.fixture(autouse=True)
def no_off_limits(monkeypatch):
    """off-limits.txt is in a run's tar and not here: the tests' list stands in."""
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: [])


@pytest.fixture
def tool():
    return load_run("cve")


@pytest.fixture
def fake():
    with FakeFeeds() as server:
        yield server


@pytest.fixture
def host(tmp_path):
    return Host(tmp_path)


def go(tool, host, fake, argv=(), **feeds):
    out = io.StringIO()
    made = cvefeeds.Feeds(osv=fake.osv, kev=fake.kev, tracker=fake.tracker, ubuntu=fake.ubuntu, redhat=fake.redhat,
                          pause=lambda s: None, **feeds)
    rc = tool.main(list(argv), run=host, feeds=made, out=out, root=str(host.root))
    return Out(rc, out.getvalue())


def hit(fake, *records, name="openssl", version="3.0-1", eco=DEBIAN):
    fake.hits[(eco, name, version)] = [r["id"] for r in records]
    fake.records[(eco, name, version)] = list(records)
    fake.vulns.update((r["id"], r) for r in records)


def openssl_on_kev(host, fake, cve=A, **options):
    """libssl3 of source openssl, on the known-exploited list."""
    host.package("libssl3", "3.0-1", source="openssl")
    host.files["libssl3"] = ["/usr/lib/libssl.so.3", "/usr/share/doc/libssl3"]
    hit(fake, record("DEBIAN-" + cve, **options))
    fake.add_kev(cve, "OpenSSL", "OpenSSL")


def osv_bodies(fake):
    return [json.loads(r[3]) for r in fake.requests if r[1].startswith("/v1/query")]


def asked(fake):
    return {(q["package"]["ecosystem"], q["package"]["name"], q["version"]) for b in fake.batches() for q in b}


LIBC = "/usr/lib/x86_64-linux-gnu/libc.so.6"    # as a process maps it; Debian 12's libc6 lists /lib/x86_64-linux-gnu/
LOCALE = "/usr/lib/locale/C.utf8/LC_CTYPE"    # mapped by most processes, and in no package


APP_FILES = ("/usr/bin/app-helper", "/usr/share/app/main", "/usr/share/app/app.jar")    # what package `app` lists; its
#   script has no suffix and isn't executable, so only running it makes it count


def kept(host, name, pid, exe="/usr/bin/server", argv=None, maps=(LIBC,), fds=(), tty=0, lists=True, libc="2.36-9"):
    """A kept container's root (Debian 12: libc6 at `libc`, and app 1.0-1) and its main process `pid` running `exe`,
    which no package lists, with `maps` mapped and `fds` open. `lists=False` leaves out libc6's .list, so its file lists
    don't read whole."""
    root = host.container_root(name)
    (root / "var/lib/dpkg/status").write_text("Package: libc6\nStatus: install ok installed\nVersion: %s\n\n"
                                              "Package: app\nStatus: install ok installed\nVersion: 1.0-1\n\n" % libc)
    (root / "var/lib/dpkg/info").mkdir()
    (root / "var/lib/dpkg/info/app.list").write_text("".join(f + "\n" for f in ("/.", "/usr/share/app") + APP_FILES))
    if lists:
        (root / "var/lib/dpkg/info/libc6.list").write_text("/.\n/lib\n/lib/x86_64-linux-gnu/libc.so.6\n/usr/share/doc/libc6\n")
    member(host, root, pid, exe, argv, maps, fds, tty)
    return root


def member(host, root, pid, exe="/usr/bin/worker", argv=None, maps=(LOCALE,), fds=(), tty=0):
    """A process of the container at `root`."""
    host.proc(pid, exe, argv=argv, root=root)
    if maps:
        write_maps(host, pid, maps)
    if fds:
        write_fds(host, pid, fds)
    if tty:
        write_tty(host, pid, tty)


def libc_on_kev(fake, cve=A):
    """libc6 2.36-9 of Debian 12, the containers' release, on the known-exploited list."""
    hit(fake, record("DEBIAN-" + cve, eco="Debian:12", name="libc6"), name="libc6", version="2.36-9", eco="Debian:12")
    fake.add_kev(cve, "GNU", "glibc")


def app_on_kev(fake, cve=A):
    hit(fake, record("DEBIAN-" + cve, eco="Debian:12", name="app"), name="app", version="1.0-1", eco="Debian:12")
    fake.add_kev(cve, "Vendor", "App")


# -- the known-exploited tier ----------------------------------------------------------------------------------------

def test_kev_hit_something_runs_is_a_warn_with_hide(tool, host, fake):
    openssl_on_kev(host, fake, fixed="3.0-2")
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    r = go(tool, host, fake)
    f = r.findings[kev_key("openssl")]
    assert (f.level, f.kind, f.known) == ("warn", "security", "hide")
    assert f.text == "%s known exploited (OpenSSL OpenSSL): openssl 3.0-1; fixed in 3.0-2" % A    # the host's own update
    assert (f.key, f.group) == (kev_key("openssl"), "cve:kev/openssl")
    assert r.rc == 0 and r.metrics["kev"] == 1 and r.metrics["known"] == 1
    assert [q[1] for q in fake.requests if q[1].startswith("/v1/vulns/")] == ["/v1/vulns/DEBIAN-" + A]
    assert not [q for q in fake.requests if q[1] == "/v1/query"]    # the fix came from the hit's own record


def test_a_security_finding_comes_back_amber_after_it_closes(tool, host, fake):
    openssl_on_kev(host, fake)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    assert "known=hide again=warn" in go(tool, host, fake).text    # the fence says what a returning item shows as
    f = go(tool, host, fake).findings[kev_key("openssl")]
    assert (f.known, f.again) == ("hide", "warn")


def test_kev_hit_nothing_runs_is_a_card_line(tool, host, fake):
    openssl_on_kev(host, fake)
    r = go(tool, host, fake)
    assert not r.findings and "1 known exploited, no service runs any" in r
    assert r.metrics["kev"] == 1


def test_a_program_a_terminal_started_is_not_something_that_runs(tool, host, fake):
    openssl_on_kev(host, fake)
    host.running(50, "/usr/bin/clangd", "clangd", maps=["/usr/lib/libssl.so.3"], tty=34825)
    r = go(tool, host, fake)
    assert not r.findings and "1 known exploited, no service runs any" in r


def test_an_exe_a_terminal_started_is_not_something_that_runs(tool, host, fake):
    openssl_on_kev(host, fake)
    host.files["libssl3"].append("/usr/bin/ssl-tool")
    host.running(50, "/usr/bin/ssl-tool", "libssl3", tty=34825)
    assert not go(tool, host, fake).of("kev", A)


def test_a_script_a_terminal_started_is_not_something_that_runs(tool, host, fake):
    host.package("python3.13", "3.13-1")
    host.package("tool-svc", "1-1")
    host.files["tool-svc"] = ["/usr/bin/tool-svc"]
    host.running(50, "/usr/bin/python3.13", "python3.13", argv=["/usr/bin/python3.13", "/usr/bin/tool-svc"], tty=34825)
    hit(fake, record("DEBIAN-" + A, name="tool-svc"), name="tool-svc", version="1-1")
    fake.add_kev(A)
    assert not go(tool, host, fake).of("kev", A)


def test_a_terminal_program_that_listens_runs(tool, host, fake):
    openssl_on_kev(host, fake)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"], tty=34825)
    host.ss = listener("127.0.0.1", 8080, "webd", 50)
    assert kev_key("openssl") in go(tool, host, fake).findings


def test_a_service_beside_a_terminal_program_still_runs(tool, host, fake):
    openssl_on_kev(host, fake)
    host.running(50, "/usr/bin/clangd", "clangd", maps=["/usr/lib/libssl.so.3"], tty=34825)
    host.running(51, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    assert kev_key("openssl") in go(tool, host, fake).findings


def test_an_open_file_counts_as_running(tool, host, fake):
    openssl_on_kev(host, fake)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/locale/C.utf8/LC_CTYPE"],
                 fds=["/usr/lib/libssl.so.3", "socket:[9]", "/dev/null"])
    assert kev_key("openssl") in go(tool, host, fake).findings


def test_open_files_are_files_not_sockets_or_devices(tool, host):
    """A held-open folder is a path like any other here: a plain open of one carries no flag that says so. The package
    lists leave their folders out instead (`files_only`)."""
    host.proc(80, "/usr/bin/server")
    write_fds(host, 80, ["/srv/a (deleted)", "/srv/b", "socket:[11]", "pipe:[12]", "anon_inode:[eventfd]", "/dev/pts/1",
                         "/memfd:x (deleted)", "/usr/lib/x86_64-linux-gnu", "/srv/c"])
    assert hkinv.open_files(80, str(host.root / "proc")) == {"/srv/a", "/srv/b", "/srv/c", "/usr/lib/x86_64-linux-gnu"}


@pytest.mark.parametrize("table, state, listens", [("tcp", "0A", True), ("tcp6", "0A", True), ("tcp", "01", False),
                                                   ("udp", "07", True), ("udp6", "07", True), ("udp", "01", False)],
                         ids=["tcp listen", "tcp6 listen", "tcp established", "udp unconnected", "udp6 unconnected",
                              "udp connected"])
def test_a_listener_is_a_listening_tcp_or_unconnected_udp_socket_of_its_own(tool, host, table, state, listens):
    proc = str(host.root / "proc")
    host.proc(80, "/usr/bin/server")
    write_fds(host, 80, ["socket:[11]", "pipe:[12]"])
    assert not hkinv.listens(80, proc)    # no table read
    write_socket(host, 80, 12)    # a pipe's inode number is no socket's
    write_socket(host, 80, 11, table, state)
    assert bool(hkinv.listens(80, proc)) == listens


def test_a_listener_is_read_from_the_processs_own_namespace(tool, host):
    """/proc/<pid>/net is that process's namespace: the host's table (pid 1's) listing the same inode says nothing."""
    proc = str(host.root / "proc")
    host.proc(80, "/usr/bin/server")
    write_fds(host, 80, ["socket:[11]"])
    write_socket(host, 1, 11)
    write_socket(host, 80, 11, state="01")
    assert not hkinv.listens(80, proc)
    write_socket(host, 80, 11)
    assert hkinv.listens(80, proc)


@pytest.mark.parametrize("table, addr, want", [
    ("tcp", "0.0.0.0", ("tcp", 443, False)), ("tcp", "198.51.100.5", ("tcp", 443, False)),
    ("tcp", "127.0.0.1", ("tcp", 443, True)), ("tcp", "127.0.0.11", ("tcp", 443, True)),
    ("tcp6", "::", ("tcp", 443, False)), ("tcp6", "::1", ("tcp", 443, True)), ("tcp6", "::ffff:127.0.0.1", ("tcp", 443, True)),
    ("udp", "0.0.0.0", ("udp", 443, False)), ("udp6", "2001:db8::5", ("udp", 443, False)), ("udp6", "::1", ("udp", 443, True))])
def test_a_listener_is_read_with_its_port_and_whether_only_loopback_reaches_it(tool, host, table, addr, want):
    host.proc(80, "/usr/bin/server")
    listen_inside(host, 80, table=table, addr=addr)
    assert hkinv.listens(80, str(host.root / "proc")) == [want]


@pytest.mark.skipif(sys.byteorder != "little", reason="the lines of a little-endian kernel (x86, arm64)")
@pytest.mark.parametrize("table, local, want", [
    ("tcp", "0100007F:1538", ("tcp", 5432, True)), ("tcp", "0B00007F:A217", ("tcp", 41495, True)),
    ("tcp", "00000000:0035", ("tcp", 53, False)), ("udp", "0200A8C0:0035", ("udp", 53, False)),
    ("tcp6", "00000000000000000000000001000000:1538", ("tcp", 5432, True)),
    ("tcp6", "00000000000000000000000000000000:0050", ("tcp", 80, False)),
    ("tcp6", "0000000000000000FFFF00000100007F:0050", ("tcp", 80, True))])
def test_a_listeners_address_is_read_as_a_little_endian_kernel_prints_it(tool, host, table, local, want):
    """Five local addresses as an x86 kernel wrote them in containers' namespaces (127.0.0.11 is docker's resolver
    there), and two in the kernel's format that no capture held (a private address, an IPv4-mapped loopback), so the
    test's own writer (`kernel_address`) is not the only judge of the reader."""
    host.proc(80, "/usr/bin/server")
    listen_inside(host, 80, table=table, local=local)
    assert hkinv.listens(80, str(host.root / "proc")) == [want]


def test_each_of_a_processs_listeners_is_read_with_its_own_port_and_loopback(tool, host):
    host.proc(80, "/usr/bin/server")
    listen_inside(host, 80, 80, addr="127.0.0.1")
    listen_inside(host, 80, 443)
    listen_inside(host, 80, 9000)
    assert hkinv.listens(80, str(host.root / "proc")) == [("tcp", 80, True), ("tcp", 443, False), ("tcp", 9000, False)]


@pytest.mark.parametrize("local", ["ZZZZZZZZ:01BB", "0100007F", "0100007F:1BB", "0100007f:01BB", "00000000000000000000000001000000"])
def test_a_listener_whose_address_does_not_read_has_no_port(tool, host, local):
    host.proc(80, "/usr/bin/server")
    listen_inside(host, 80, local=local)
    assert hkinv.listens(80, str(host.root / "proc")) == [("tcp", None, False)]


def test_a_folder_held_open_is_not_a_file_of_its_package(tool, host, fake):
    """A plain open() of a folder (Go's os.Open) leaves no O_DIRECTORY in its fdinfo, so the folder is dropped where the
    package's list is read: it is the parent of another line."""
    openssl_on_kev(host, fake)
    host.files["libssl3"] += ["/usr/lib/ssl", "/usr/lib/ssl/openssl.cnf"]    # a dpkg list names its folders too
    host.running(50, "/usr/sbin/webd", "webd", maps=[LOCALE], fds=["/usr/lib/ssl"])
    assert not go(tool, host, fake).of("kev", A)
    host.running(51, "/usr/sbin/other", "other", maps=[LOCALE], fds=["/usr/lib/ssl/openssl.cnf"])    # a file of it still counts
    assert kev_key("openssl") in go(tool, host, fake).findings


def test_setuid_file_counts_as_running(tool, host, fake):
    openssl_on_kev(host, fake)
    helper = host.put("usr/lib/ssl-helper", "elf")
    helper.chmod(0o4755)
    host.files["libssl3"].append("/usr/lib/ssl-helper")
    assert kev_key("openssl") in go(tool, host, fake).findings
    assert tool.runs({"/usr/bin/x"}, set(), {"/usr/bin/x"}) and not tool.runs({"/usr/bin/x"}, set(), set())


def test_a_usr_merged_file_matches_what_runs(tool):
    assert tool.runs({"/lib/x/libz.so"}, {"/usr/lib/x/libz.so"}, set())


def test_running_kernel_always_counts(tool, host, fake):
    hit(fake, record("DEBIAN-" + A, name="linux"), name="linux", version=NEVER_RAN)
    fake.add_kev(A, "Linux", "Kernel")
    assert kev_key("linux") in go(tool, host, fake).findings


def test_kev_in_a_kept_container_is_a_warn_naming_it(tool, host, fake):
    docker(host, [ctr("webapp", pid=70), ctr("other", pid=71, digest="sha256:" + "cd" * 32)])
    for pid in (70, 71):
        kept(host, "c%d" % pid, pid)    # the map's /usr/lib is the list's /lib
    libc_on_kev(fake)
    r = go(tool, host, fake)
    assert set(r.findings) == {kev_key("container/other"), kev_key("container/webapp")}    # one case a container
    assert r.findings[kev_key("container/webapp")].text == \
        "%s known exploited (GNU glibc): libc6 2.36-9 in container webapp" % A    # no fix: no fix words
    assert "%s known exploited (GNU glibc): libc6 2.36-9 in containers other, webapp" % A in go(tool, host, fake, ["--detail"])


def test_a_kev_a_kept_container_holds_and_nothing_in_it_loads_is_no_warn(tool, host, fake):
    docker(host, [ctr("db", pid=70)])
    member(host, kept(host, "c", 70, maps=(LOCALE,)), 71)    # a second process of it, mapping the same
    libc_on_kev(fake)
    r = go(tool, host, fake, ["--detail"])
    assert not r.of("kev", A) and r.rc == 0
    assert "1 known exploited, no service runs any" in r.text.splitlines()[0]
    unloaded = r.text.split("**Known exploited, no service runs it**")[1].split("**")[0]
    assert "- %s (GNU glibc): libc6 (container db)" % A in unloaded


def test_a_kev_a_kept_container_loads_through_another_of_its_processes_is_a_warn(tool, host, fake):
    docker(host, [ctr("db", pid=70)])
    member(host, kept(host, "c", 70, maps=(LOCALE,)), 71, maps=(LOCALE, LIBC))
    libc_on_kev(fake)
    assert go(tool, host, fake).findings[kev_key("container/db")].text.endswith(" in container db")


@pytest.mark.parametrize("digest", ["sha256:" + "ab" * 32, "sha256:" + "cd" * 32])    # one image, or one release
def test_of_two_containers_holding_a_kev_only_the_one_that_loads_it_is_named(tool, host, fake, digest):
    docker(host, [ctr("db", pid=70), ctr("db2", pid=71, digest=digest)])
    kept(host, "c70", 70, maps=(LOCALE,))
    kept(host, "c71", 71, maps=(LOCALE, LIBC))
    libc_on_kev(fake)
    r = go(tool, host, fake)
    assert set(r.findings) == {kev_key("container/db2")}    # the one that holds it without loading it is no carrier
    f = r.findings[kev_key("container/db2")]
    assert f.text == "%s known exploited (GNU glibc): libc6 2.36-9 in container db2" % A
    assert (f.group, f.head) == ("cve:kev/container/db2", "CVEs known exploited: container db2")


@pytest.mark.parametrize("lists, maps", [(False, (LOCALE,)), (True, ())], ids=["file lists not whole", "no maps read"])
def test_a_container_whose_loads_cannot_be_told_counts_as_loading_what_it_holds(tool, host, fake, lists, maps):
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70, maps=maps, lists=lists)
    libc_on_kev(fake)
    assert go(tool, host, fake).findings[kev_key("container/db")].text.endswith(" in container db")


def test_a_container_with_no_hit_on_the_list_has_its_loads_left_unread(tool, host, fake, monkeypatch):
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70, fds=["/usr/share/app/app.jar"])
    hit(fake, record("DEBIAN-" + A, eco="Debian:12", name="libc6"), name="libc6", version="2.36-9", eco="Debian:12")
    fake.add_kev(B)
    read = []
    for name in ("container_package_files", "container_file_owners", "open_files", "listens"):
        monkeypatch.setattr(hkinv, name, lambda *a, name=name: read.append(name))
    assert not go(tool, host, fake).findings and read == []


@pytest.mark.parametrize("how", ["not known", "on the host's root"])
def test_a_container_whose_main_process_cannot_be_told_counts_as_running_what_it_holds(tool, host, fake, how):
    docker(host, [ctr("db", pid=70)])
    if how == "not known":    # gone from the process list: its exe can't be read
        kept(host, "c", 70, maps=(LOCALE,))
        os.unlink(str(host.root / "proc/70/exe"))
        libc_on_kev(fake)
    else:
        host.put("var/lib/dpkg/status", "Package: libc6\nStatus: install ok installed\nVersion: 2.36-9\n\n")
        host.proc(70, "/usr/bin/server")
        hit(fake, record("DEBIAN-" + A, name="libc6"), name="libc6", version="2.36-9")
        fake.add_kev(A, "GNU", "glibc")
    assert go(tool, host, fake).findings[kev_key("container/db")].text.endswith(" in container db")


@pytest.mark.parametrize("how", ["its exe", "its script", "an open file", "a setuid file"])
def test_a_container_runs_a_package_by_what_the_host_counts(tool, host, fake, how):
    """Each way alone, with nothing of the package mapped: the host's packages run by the same test."""
    docker(host, [ctr("db", pid=70)])
    exe, argv, fds = {"its exe": ("/usr/bin/app-helper", None, ()),
                      "its script": ("/usr/bin/python3.11", ["python3", "/usr/share/app/main"], ()),
                      "an open file": ("/usr/bin/java", None, ["/usr/share/app/app.jar", "socket:[7]", "pipe:[8]"]),
                      "a setuid file": ("/usr/bin/server", None, ())}[how]
    root = kept(host, "c", 70, exe=exe, argv=argv, maps=(LOCALE,), fds=fds)
    if how == "a setuid file":
        helper = root / "usr/bin/app-helper"
        helper.parent.mkdir(parents=True)
        helper.write_text("elf")
        helper.chmod(0o4755)
    app_on_kev(fake)
    assert go(tool, host, fake).findings[kev_key("container/db")].text.endswith(" in container db")


def test_a_container_package_none_of_those_ways_reach_does_not_run(tool, host, fake):
    docker(host, [ctr("db", pid=70)])
    root = kept(host, "c", 70, argv=["/usr/bin/server", "/usr/share/app/main"], maps=(LOCALE,), fds=["/etc/app.conf"])
    (root / "usr/bin").mkdir(parents=True)
    (root / "usr/bin/app-helper").write_text("elf")    # no setuid bit
    app_on_kev(fake)
    assert not go(tool, host, fake).of("kev", A)


@pytest.mark.parametrize("console, shell, state, warns", [
    (0, 34816, None, False),    # a `docker exec -it db sh` in a container with no terminal
    (34816, 34817, None, False),    # the same, beside a container started with `-t`, on its own pts
    (34816, 34817, "0A", True),    # a server started from that shell
    (34816, 34816, "01", True)])    # a `-t` container's own process, which only calls out
def test_a_terminal_counts_in_a_container_only_as_its_console_or_with_a_listener(tool, host, fake, console, shell,
                                                                                    state, warns):
    docker(host, [ctr("db", pid=70)])
    root = kept(host, "c", 70, maps=(LOCALE,), tty=console)
    member(host, root, 71, exe="/bin/sh", maps=(LOCALE, LIBC), tty=shell,
           fds=["/dev/pts/%d" % (shell - 34816)] + (["socket:[4242]"] if state else []))
    if state:
        write_socket(host, 71, 4242, state=state)
    libc_on_kev(fake)
    assert (kev_key("container/db") in go(tool, host, fake).findings) == warns


def podman(world, items):
    """`podman ps` and `podman inspect` answering with `items`, in podman's shape: its image is an ID, the digest beside."""
    for item in items:
        item["Image"], item["ImageDigest"] = "abc123", "sha256:" + "ef" * 32
    world.answers[("podman", "ps")] = (0, "".join("pid%d\n" % n for n in range(len(items))), "")
    world.answers[("podman", "inspect")] = (0, json.dumps(items), "")
    world.answers[("podman", "image", "inspect")] = (0, json.dumps([{"Id": "abc123", "Created": "2025-01-02T00:00:00Z"}]), "")


def test_a_container_name_two_engines_share_counts_as_running_what_it_holds(tool, host, fake):
    docker(host, [ctr("db", pid=70)])
    podman(host, [ctr("db", pid=71)])
    for pid in (70, 71):
        kept(host, "c%d" % pid, pid, maps=(LOCALE,))
    libc_on_kev(fake)
    assert go(tool, host, fake).findings[kev_key("container/db")].text.endswith(" in container db")


@pytest.mark.parametrize("gone, perms, warns", [
    ("/usr/lib/x86_64-linux-gnu/libz.so.1.2.13", "r-xp", True),    # upgraded in place
    ("/usr/share/app/app.jar", "r-xp", False),    # a package still lists it
    ("/var/lib/db/metrics/data", "r--s", False),    # data, no code
    ("/[aio]", "rw-s", False)])    # native AIO's ring
def test_a_deleted_code_mapping_no_package_lists_counts_as_running_what_it_holds(tool, host, fake, gone, perms, warns):
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70, maps=(LOCALE, (gone + " (deleted)", "r--p"), (gone + " (deleted)", perms)))
    libc_on_kev(fake)
    assert (kev_key("container/db") in go(tool, host, fake).findings) == warns


def test_a_container_patched_in_place_is_judged_by_its_own_list(tool, host, fake):
    docker(host, [ctr("db", pid=70), ctr("db2", pid=71)])    # one image
    kept(host, "c70", 70)
    kept(host, "c71", 71, libc="2.36-10")
    libc_on_kev(fake)
    r = go(tool, host, fake)
    assert set(r.findings) == {kev_key("container/db")}    # db2 holds the patched libc6: its own list clears it
    assert r.findings[kev_key("container/db")].text.endswith(" in container db")
    assert {("Debian:12", "libc6", "2.36-9"), ("Debian:12", "libc6", "2.36-10")} <= asked(fake)


def test_a_throwaway_container_is_not_asked_and_counted(tool, host, fake):
    docker(host, [ctr("scratch", pid=70, restart="no")])
    host.proc(70, "/usr/sbin/app", root=host.container_root("c"))
    r = go(tool, host, fake, ["--detail"])
    assert ("Debian:12", "libc6", "2.36-9") not in asked(fake)
    assert "1 throwaway container" in r


def test_a_unit_labelled_container_is_asked(tool, host, fake):
    docker(host, [ctr("svc", pid=70, restart="no", labels={hkinv.UNIT_LABEL: "svc.service"})])
    host.proc(70, "/usr/sbin/app", root=host.container_root("c"))
    r = go(tool, host, fake, ["--detail"])
    assert ("Debian:12", "libc6", "2.36-9") in asked(fake) and "throwaway" not in r


def test_same_digest_is_one_question(tool, host, fake):
    docker(host, [ctr("one", pid=70), ctr("two", pid=71)])
    for pid in (70, 71):
        kept(host, "c%d" % pid, pid)
    libc_on_kev(fake)
    r = go(tool, host, fake)
    sent = [q for b in fake.batches() for q in b if q["package"]["name"] == "libc6"]
    assert len(sent) == 1 and set(r.findings) == {kev_key("container/one"), kev_key("container/two")}


def test_a_stopped_or_unread_container_is_counted_never_clear(tool, host, fake):
    docker(host, [ctr("asleep"), ctr("nodb", pid=70, digest="sha256:" + "ef" * 32)])
    host.proc(70, "/usr/sbin/app", root=host.container_root("c", database=False))
    r = go(tool, host, fake, ["--detail"])
    assert r.not_asked() == ["1 stopped container", "no package list: nodb", "the running kernel"]
    assert set(r.parsed.unknown) == {"cve:kev/container/nodb", "cve:net/container/nodb"}    # a stopped one runs nothing
    assert "; 3 more not asked; " in r.card[0]


def test_a_container_engine_that_does_not_answer_is_exit_3(tool, host, fake):
    host.answers[("docker", "ps")] = (1, "", "cannot connect")
    host.answers[("dockerd", "--version")] = (0, "Docker version 29.0.0\n", "")
    r = go(tool, host, fake)
    assert r.rc == 3 and "docker did not answer" in r.findings["cve:not-asked"].text


def test_a_docker_client_with_no_engine_is_a_whole_run(tool, host, fake):
    host.answers[("docker", "ps")] = (1, "", "cannot connect")
    r = go(tool, host, fake)
    assert r.rc == 0 and "cve:not-asked" not in r.findings


def test_a_kernel_package_in_a_container_is_not_asked(tool, host, fake):
    docker(host, [ctr("build", pid=70)])
    root = host.container_root("c")
    (root / "var/lib/dpkg/status").write_text(
        "Package: linux-libc-dev\nStatus: install ok installed\nVersion: 6.1-1\nSource: linux\n\n"
        "Package: libc6\nStatus: install ok installed\nVersion: 2.36-9\n\n")
    host.proc(70, "/usr/sbin/app", root=root)
    go(tool, host, fake)
    assert ("Debian:12", "linux", "6.1-1") not in asked(fake)    # it runs on the host's kernel, whatever its image holds


# -- what a known-exploited line says ---------------------------------------------------------------------------------

ALPINE = "Alpine:v3.24"


def alpine(host, name, pid, packages):
    """A kept running Alpine container `name` holding `packages`, each (name, version)."""
    root = host.root / "containers" / name
    (root / "lib/apk/db").mkdir(parents=True)
    (root / "lib/apk/db/installed").write_text("".join("P:%s\nV:%s\no:%s\n\n" % (n, v, n) for n, v in packages))
    (root / "etc").mkdir()
    (root / "etc/os-release").write_text("ID=alpine\nVERSION_ID=3.24.1\n")
    host.proc(pid, "/usr/bin/app", root=root)
    return ctr(name, pid=pid)


def test_kev_only_in_a_container_names_the_package_its_fix_and_a_rebuilt_image(tool, host, fake):
    docker(host, [alpine(host, "db", 70, [("libfoo", "1.2-r3"), ("musl", "1.2.5-r21")])])
    hit(fake, record("ALPINE-" + A, eco=ALPINE, name="libfoo", fixed="1.2-r4"), name="libfoo", version="1.2-r3", eco=ALPINE)
    fake.add_kev(A, "VendorB", "Browser")    # the list files it under a product that bundles the library
    f = go(tool, host, fake).findings[kev_key("container/db")]
    assert f.text == "%s known exploited (VendorB Browser): libfoo 1.2-r3 in container db; fixed in 1.2-r4, needs a rebuilt image" % A
    assert (f.key, f.group, f.head) == (kev_key("container/db"), "cve:kev/container/db", "CVEs known exploited: container db")


def test_kev_in_a_program_no_package_owns_names_the_module_then_the_program(tool, host, fake, tmp_path):
    go_program(host, fake, tmp_path, record("GO-2026-1", eco="Go", name="example.com/tool", aliases=[A], fixed="1.2.4"))
    fake.add_kev(A)
    f = go(tool, host, fake).findings[kev_key("program/server")]
    assert f.text.endswith("): example.com/tool 1.2.3 in server; fixed in 1.2.4") and f.group == "cve:kev/program/server"


def test_a_fix_with_no_version_it_is_sure_of_says_a_fix_exists(tool, host, fake):
    two_branches = record("DEBIAN-" + A, fixed="2.9-4")
    two_branches["affected"][1]["ranges"][0]["events"] += [{"introduced": "3.0-0"}, {"fixed": "3.0-2"}]
    host.package("libssl3", "3.0-1", source="openssl")
    host.files["libssl3"] = ["/usr/lib/libssl.so.3"]
    hit(fake, two_branches)
    fake.add_kev(A)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    assert go(tool, host, fake).findings[kev_key("openssl")].text.endswith("): openssl 3.0-1; a fix exists")


def test_no_fix_is_no_fix_words(tool, host, fake):
    openssl_on_kev(host, fake)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    assert go(tool, host, fake).findings[kev_key("openssl")].text.endswith("): openssl 3.0-1")


KEV_ENTRY = {A: {"vendorProject": "VendorB", "product": "Browser", "dateAdded": "2020-01-02", "cveID": A}}


def kev_findings(tool, *subjects):
    facts = tool.Facts(subjects=list(subjects), packages=4, asked=4, now=1793520000.0)
    return {f.key: f for f in tool.judge(facts, KEV_ENTRY, set()).findings}


def subject(tool, name, version, eco=ALPINE, fixed=(), fix=None, **where):
    s = tool.Subject(name, eco, version, **where)
    s.loaded = set(s.containers)    # as judge_loaded leaves a container that runs it
    v = s.vuln(A)
    v.fixed, v.fix = set(fixed), bool(fixed) if fix is None else fix
    return s


def test_kev_words_by_package_place_and_fix(tool):
    """One CVE in the host's two running packages and in five containers (one package loaded by two of them): --detail's line names
    every place, and each carrier is a member of its own whose words name its place alone."""
    subjects = [
        subject(tool, "libfoo", "1.2-r3", fixed={"1.2-r4"}, containers={"db"}),
        subject(tool, "libfoo", "1.2-r3", "Alpine:v3.23", fixed={"1.2-r4"}, containers={"web"}),    # alike: once
        subject(tool, "libfoo", "1.1-2", "Debian:12", fix=True, containers={"api"}),
        subject(tool, "libbar", "3.0-1", fixed={"3.0-2", "3.1-1"}, containers={"db"}),    # two named: neither is sure
        subject(tool, "libfoo", "1.3-1", "Debian:13", packages={"libfoo1"}, runs=True),    # no fix
        subject(tool, "libbaz", "4.0-1", "Debian:13", fixed={"4.0-2"}, packages={"libbaz4"}, runs=True, containers={"web"}),
        subject(tool, "libqux", "5.0-1", "Debian:13", fixed={"5.0-2"}, packages={"libqux5"}),    # nothing runs it
        subject(tool, "libquux", "6.0-1", "Debian:13", fixed={"6.0-2"}, containers={"cache", "queue"}),    # one subject, two
    ]
    assert tool.kev_text(A, KEV_ENTRY[A], subjects).split(": ", 1)[1].split(" · ") == [
        "libbaz 4.0-1; fixed in 4.0-2",    # the host's update fixes the host: no rebuild
        "libfoo 1.3-1",
        "libbar 3.0-1 in container db; a fix exists, needs a rebuilt image",
        "libbaz 4.0-1 in container web; fixed in 4.0-2, needs a rebuilt image",
        "libfoo 1.1-2 in container api; a fix exists, needs a rebuilt image",
        "libfoo 1.2-r3 in containers db, web; fixed in 1.2-r4, needs a rebuilt image",
        "libquux 6.0-1 in containers cache, queue; fixed in 6.0-2, needs a rebuilt image",
    ]
    found = kev_findings(tool, *subjects)
    assert {k: f.text.split(": ", 1)[1] for k, f in found.items()} == {
        kev_key("libbaz"): "libbaz 4.0-1; fixed in 4.0-2",
        kev_key("libfoo"): "libfoo 1.3-1",
        kev_key("container/api"): "libfoo 1.1-2 in container api; a fix exists, needs a rebuilt image",
        kev_key("container/cache"): "libquux 6.0-1 in container cache; fixed in 6.0-2, needs a rebuilt image",    # not queue
        kev_key("container/db"): "libbar 3.0-1 in container db; a fix exists, needs a rebuilt image · "
                                 "libfoo 1.2-r3 in container db; fixed in 1.2-r4, needs a rebuilt image",
        kev_key("container/queue"): "libquux 6.0-1 in container queue; fixed in 6.0-2, needs a rebuilt image",
        kev_key("container/web"): "libbaz 4.0-1 in container web; fixed in 4.0-2, needs a rebuilt image · "
                                  "libfoo 1.2-r3 in container web; fixed in 1.2-r4, needs a rebuilt image",
    }
    assert {f.group for f in found.values()} == {
        ("cve:kev/libbaz", "CVEs known exploited: libbaz"), ("cve:kev/libfoo", "CVEs known exploited: libfoo"),
        ("cve:kev/container/api", "CVEs known exploited: container api"),
        ("cve:kev/container/cache", "CVEs known exploited: container cache"),
        ("cve:kev/container/db", "CVEs known exploited: container db"),
        ("cve:kev/container/queue", "CVEs known exploited: container queue"),
        ("cve:kev/container/web", "CVEs known exploited: container web")}


def test_a_kev_line_names_eight_packages_and_counts_the_rest(tool):
    [f] = kev_findings(tool, *[subject(tool, "lib%02d" % n, "1.0-r0", fixed={"1.0-r%d" % (n + 1)}, containers={"db"})
                                for n in range(10)]).values()
    parts = f.text.split(": ", 1)[1].split(" · ")
    assert len(parts) == tool.LINE_MAX + 1 and parts[-1] == "and 2 more"
    assert parts[0] == "lib00 1.0-r0 in container db; fixed in 1.0-r1, needs a rebuilt image"


# -- the exposed tier ------------------------------------------------------------------------------------------------

def exposed_daemon(host, fake, *records, addr="0.0.0.0"):
    host.package("webd", "1.0-1")
    host.running(50, "/usr/sbin/webd", "webd")
    host.ss = listener(addr, 8443, "webd", 50)
    hit(fake, *records, name="webd", version="1.0-1")


def test_exposed_remote_no_login_high_is_a_net_warn(tool, host, fake):
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", vector=HIGH, fixed="1.0-2"))
    r = go(tool, host, fake)
    f = r.findings[net_key("webd")]
    assert (f.level, f.kind, f.known) == ("warn", "security", "hide")
    assert f.text == "%s remote, no login, high impact: webd (exposed tcp/8443); a fix exists" % A
    assert r.metrics["exposed"] == 1


def test_exposed_through_a_tunnel_counts(tool, host, fake, monkeypatch):
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunneld"})
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", vector=HIGH), addr="127.0.0.1")
    host.put("etc/t.toml", "[[proxies]]\nlocalPort = 8443\n")
    host.running(60, "/usr/bin/tunneld", argv=["/usr/bin/tunneld", "-c", "/etc/t.toml"])
    host.owned["/usr/bin/tunneld"] = "systemd"
    assert "webd (exposed tunnel/8443)" in go(tool, host, fake).findings[net_key("webd")].text


def test_exposed_low_is_no_finding(tool, host, fake):
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", vector=LOW))
    r = go(tool, host, fake, ["--detail"])
    assert not r.findings and "unrated" not in r and r.metrics["known"] == 1


def test_loopback_is_not_exposed(tool, host, fake):
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", vector=HIGH), addr="127.0.0.1")
    assert not go(tool, host, fake).findings


def test_debian_unimportant_is_skipped(tool, host, fake):
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", vector=HIGH, urgency="unimportant"))
    r = go(tool, host, fake, ["--detail"])
    assert not r.findings and "unrated" not in r


def test_unrated_is_counted_and_reads_its_alias_once(tool, host, fake):
    exposed_daemon(host, fake, record("GO-2026-1", name="webd", aliases=[A]), record("GHSA-aaaa-bbbb-cccc", name="webd", aliases=[B]))
    fake.vulns[A] = {"id": A, "severity": [{"type": "CVSS_V3", "score": HIGH}]}
    r = go(tool, host, fake, ["--detail"])
    assert net_key("webd") in r.findings
    assert not r.of("net", B) and "webd: 1 unrated" in r
    assert sum(q[1].startswith("/v1/vulns/") for q in fake.requests) == 2
    r = go(tool, host, fake, ["--detail"])
    assert sum(q[1] == "/v1/vulns/" + A for q in fake.requests) == 2    # once a run


def test_a_record_two_programs_expose_is_one_unrated_in_the_summary(tool, host, fake):
    """The summary counts each record with no rating once; the detail's line counts it for each program it exposes."""
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd"))
    host.running(51, "/usr/sbin/webd-admin", "webd")
    host.ss += listener("0.0.0.0", 8444, "webd-admin", 51)
    r = go(tool, host, fake, ["--detail"])
    assert "- webd: 1 unrated, webd-admin: 1 unrated" in r.detail.splitlines()
    assert r.card[0].endswith("; 1 unrated")


# -- a daemon chrooted into a folder of the host's tree ----------------------------------------------------------------

def chrooted_daemon(host, fake):
    """`mdnsd` of package `mdnsd`, chrooted into /etc/mdnsd (as avahi chroots), listening beyond loopback and mapping
    the host's libssl; its own CVE is rated high, libssl's is on the list."""
    openssl_on_kev(host, fake)
    host.package("mdnsd", "0.8-1")
    host.owned["/usr/sbin/mdnsd"] = "mdnsd"
    host.chrooted(90, "/usr/sbin/mdnsd", "etc/mdnsd")
    write_maps(host, 90, ["/usr/lib/libssl.so.3"])
    host.ss = listener("0.0.0.0", 41353, "mdnsd", 90)
    hit(fake, record("DEBIAN-" + B, name="mdnsd", vector=HIGH), name="mdnsd", version="0.8-1")


def test_a_chrooted_daemon_runs_and_is_exposed_as_the_hosts(tool, host, fake):
    """Judged by nothing before: not the host's (its root isn't pid 1's) and in no container, so libssl's known-exploited
    CVE read "no service runs it" and the daemon's listener "Exposure not known"."""
    chrooted_daemon(host, fake)
    r = go(tool, host, fake, ["--detail"])
    assert kev_key("openssl") in r.findings and net_key("mdnsd", B) in r.findings
    assert "mdnsd (exposed tcp/41353)" in r.findings[net_key("mdnsd", B)].text
    assert "Exposure not known" not in r.text


def test_a_chrooted_tunnel_program_is_still_in_a_root_of_its_own(tool, host, fake, monkeypatch):
    """It names its config by the chroot's paths, so the tunnel reading keeps it out: its targets aren't known."""
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunneld"})
    host.chrooted(60, "/usr/bin/tunneld", "srv/tunnel", argv=["/usr/bin/tunneld", "-c", "/t.toml"])
    host.owned["/usr/bin/tunneld"] = "systemd"
    r = go(tool, host, fake, ["--detail"])
    assert "Tunnel targets not known, so every listener here counts as exposed through it: tunneld (%s)" \
        % hkinv.TUNNEL_OWN_ROOT in r.text


# -- a process in a root of its own, in pid 1's mount namespace ------------------------------------------------------

def browser_child(host, fake, **where):
    """Firefox's remote data decoder (comm `RDD Process`) in a root of its own (`where`: `World.own_root`'s, by default
    a packaged browser's sandboxed child's), the only process that maps libvpx, whose CVE is on the known-exploited
    list; here it also listens beyond loopback, and the browser's package has a high-rated CVE of its own."""
    host.package("libvpx9", "1.13.0-1", source="libvpx")
    host.files["libvpx9"] = ["/usr/lib/x86_64-linux-gnu/libvpx.so.9"]
    hit(fake, record("DEBIAN-" + A, name="libvpx"), name="libvpx", version="1.13.0-1")
    fake.add_kev(A, "Google", "Chromium libvpx")
    host.package("firefox", "140.0-1")
    host.owned["/usr/lib/firefox/firefox"] = "firefox"
    hit(fake, record("DEBIAN-" + B, name="firefox", vector=HIGH), name="firefox", version="140.0-1")
    host.own_root(80, "/usr/lib/firefox/firefox", comm="RDD Process", **where)
    write_maps(host, 80, ["/usr/lib/x86_64-linux-gnu/libvpx.so.9"])
    host.ss = listener("0.0.0.0", 41353, "RDD Process", 80)


def test_a_process_in_pid_1s_mount_namespace_runs_and_is_exposed_as_the_hosts(tool, host, fake):
    """Judged by nothing before: its root link names a folder the host's tree holds nothing at (here an empty folder
    under the temp root; a real browser's is an exited helper's `/proc/<pid>/fdinfo`, the shape of the inventory's
    second real-kernel test), so libvpx read "no service runs it" and the listener "Exposure not known"."""
    browser_child(host, fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.findings[kev_key("libvpx")].group == "cve:kev/libvpx"
    assert "firefox (exposed tcp/41353)" in r.findings[net_key("firefox", B)].text
    assert "1 known exploited, 1 of them running" in r and "Exposure not known" not in r


def test_a_process_in_a_root_and_mount_namespace_of_its_own_is_judged_by_nothing(tool, host, fake):
    """A bwrap sandbox's shape, a known limitation: root link `/`, another device and inode, another mount namespace."""
    browser_child(host, fake, root=Path("/"), mount_ns="mnt:[4026532999]")
    r = go(tool, host, fake, ["--detail"])
    assert not r.findings and "1 known exploited, no service runs any" in r
    assert "Exposure not known: RDD Process:41353" in r


def test_a_tunnel_program_in_pid_1s_mount_namespace_off_its_root_is_still_in_a_root_of_its_own(tool, host, fake,
                                                                                               monkeypatch):
    """The tunnels are read before it becomes the host's: it names its config by its root's paths."""
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunneld"})
    host.own_root(60, "/usr/bin/tunneld", argv=["/usr/bin/tunneld", "-c", "/t.toml"])
    host.owned["/usr/bin/tunneld"] = "systemd"
    r = go(tool, host, fake, ["--detail"])
    assert "Tunnel targets not known, so every listener here counts as exposed through it: tunneld (%s)" \
        % hkinv.TUNNEL_OWN_ROOT in r.text


def container_with_programs(host, fake, name="svc", network="bridge", ports=None, pid=70, listens=True):
    """A kept running container `name` whose main process `pid` runs webd (CVE A, high), which listens in the
    container's own network namespace unless `listens` is False; libidle (CVE B, high) is in its image, run by none."""
    root = host.container_root(name)
    (root / "var/lib/dpkg/status").write_text(
        "Package: webd\nStatus: install ok installed\nVersion: 2.0-1\n\n"
        "Package: libidle\nStatus: install ok installed\nVersion: 3.0-1\n\n")
    (root / "var/lib/dpkg/info").mkdir()
    (root / "var/lib/dpkg/info/webd.list").write_text("/usr/sbin/webd\n")
    (root / "var/lib/dpkg/info/libidle.list").write_text("/usr/lib/libidle.so\n")
    docker(host, [ctr(name, pid=pid, network=network, ports=ports)])
    host.proc(pid, "/usr/sbin/webd", root=root)
    if listens:
        listen_inside(host, pid)
    for package, version in (("webd", "2.0-1"), ("libidle", "3.0-1")):
        hit(fake, record("DEBIAN-" + (A if package == "webd" else B), eco="Debian:12", name=package, vector=HIGH),
            name=package, version=version, eco="Debian:12")


INODES = itertools.count(4430)


def listen_inside(host, pid, port=443, table="tcp", addr=None, local=None):
    """`pid` holding a listening socket in its own network namespace, as `hkinv.listens` reads it: TCP's, or an
    unconnected UDP one for a `udp` table; on any address unless `addr` names one (`write_socket`). One socket a call."""
    inode = next(INODES)
    write_fds(host, pid, ["socket:[%d]" % inode])
    write_socket(host, pid, inode, table, "07" if table.startswith("udp") else "0A", port, addr, local)


def package_in(fake, root, package, path, cve=C):
    """`package` 1.0-1 in the container at `root`, listing `path`, with a high-rated remote CVE `cve`."""
    with (root / "var/lib/dpkg/status").open("a") as f:
        f.write("Package: %s\nStatus: install ok installed\nVersion: 1.0-1\n\n" % package)
    (root / "var/lib/dpkg/info").mkdir(exist_ok=True)
    (root / ("var/lib/dpkg/info/%s.list" % package)).write_text(path + "\n")
    hit(fake, record("DEBIAN-" + cve, eco="Debian:12", name=package, vector=HIGH), name=package, version="1.0-1",
        eco="Debian:12")


def program_in(host, fake, root, pid, exe, package, argv=None, cve=C):
    """Process `pid` of the container at `root` running `exe`, which `package` lists (`package_in`). It listens on
    nothing unless the test says so (`listen_inside`)."""
    package_in(fake, root, package, exe, cve)
    host.proc(pid, exe, argv=argv, root=root)


def cron_beside(host, fake, pid=71):
    """A cron daemon in the container `svc` (container_with_programs) beside its server: busybox, whose package has a
    high-rated remote CVE (C); it listens on nothing."""
    program_in(host, fake, host.root / "containers/svc", pid, "/bin/busybox", "busybox", argv=["/usr/sbin/crond", "-f"])


PUBLISHED = {"443/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8443"}]}
DNS = {"53/tcp": [{"HostIp": "0.0.0.0", "HostPort": "53"}], "53/udp": [{"HostIp": "0.0.0.0", "HostPort": "53"}]}


def test_a_container_programs_enter_net_and_its_image_does_not(tool, host, fake):
    container_with_programs(host, fake, ports=PUBLISHED)
    r = go(tool, host, fake)
    assert "webd (exposed tcp/8443)" in r.findings[net_key("container/svc")].text
    assert not r.of("net", B)


def test_a_host_network_container_programs_enter_net(tool, host, fake):
    container_with_programs(host, fake, network="host")
    host.ss = listener("0.0.0.0", 9443, "webd", 70)
    assert "webd (exposed tcp/9443)" in go(tool, host, fake).findings[net_key("container/svc")].text


@pytest.mark.parametrize("owned", [True, False], ids=["its package", "no package"])
def test_a_bridge_container_counts_as_exposed_only_its_programs_that_listen(tool, host, fake, owned):
    """A DNS container's shape (the user's pick, 2026-12-02, "Count only listeners"): its server listens on the
    published port, TCP and UDP, in the container's network namespace and its cron daemon (busybox) beside it on
    nothing, so busybox's package stays out of `net`. The server's package enters it; a server no package lists is
    named, as before."""
    container_with_programs(host, fake, ports=DNS, listens=False)
    listen_inside(host, 70, 53)
    listen_inside(host, 70, 53, "udp")
    cron_beside(host, fake)
    if not owned:
        (host.root / "containers/svc/var/lib/dpkg/info/webd.list").write_text("/usr/sbin/other\n")
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and not r.of("net", C) and not r.of("net", B) and "Exposure not known" not in r
    if owned:
        assert r.findings[net_key("container/svc")].text.endswith(": webd (exposed tcp/53, udp/53) in container svc")
    else:
        assert not r.of("net", A) and "programs of svc" in r


def test_a_host_network_container_counts_as_exposed_only_its_programs_that_listen(tool, host, fake):
    container_with_programs(host, fake, network="host")
    cron_beside(host, fake)
    host.ss = listener("0.0.0.0", 9443, "webd", 70)
    r = go(tool, host, fake, ["--detail"])
    assert r.findings[net_key("container/svc")].text.endswith(": webd (exposed tcp/9443) in container svc")
    assert not r.of("net", C) and "Exposure not known" not in r


@pytest.mark.parametrize("way", ["a published port", "a tunnel target"])
def test_a_bridge_container_reached_with_no_process_found_listening_is_exposure_not_known(tool, host, fake,
                                                                                          monkeypatch, way):
    """No process found listening is no answer: nothing may listen there (a service not up yet), or the kernel holds
    the socket, or the listener is a sandboxed child (none of its processes), or the reads failed. So the card says so
    rather than counting nothing exposed."""
    container_with_programs(host, fake, ports=PUBLISHED if way == "a published port" else None, listens=False)
    if way == "a tunnel target":
        tunnel_to_bridge(host, monkeypatch)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and "Exposure not known: svc" in r and not r.of("net", A)


@pytest.mark.parametrize("listening", ["the app", "the owner"])
def test_a_listener_on_a_containers_network_is_counted_where_it_runs(tool, host, fake, listening):
    """A VPN container publishes the port of the app on its network (`network_mode: service:<vpn>`). The one whose
    process listens is exposed, the other isn't, and neither is unknown: the listener was found on the network they
    share."""
    container_with_programs(host, fake, network="container:" + ctr_id("vpn-gw"), listens=listening == "the app")
    program_in(host, fake, host.container_root("vpn-gw"), 80, "/usr/sbin/vpnd", "vpnd")
    if listening == "the owner":
        listen_inside(host, 80)
    item = json.loads(host.answers[("docker", "inspect")][1]) + [ctr("vpn-gw", pid=80, ports=PUBLISHED)]
    host.answers[("docker", "inspect")] = (0, json.dumps(item), "")
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and "Exposure not known" not in r
    if listening == "the app":
        assert r.of("net", A) == {net_key("container/svc")} and not r.of("net", C)
    else:
        assert r.of("net", C) == {net_key("container/vpn-gw", C)} and not r.of("net", A)


@pytest.mark.parametrize("listed", [True, False], ids=["its package", "no package"])
def test_a_bridge_containers_listening_script_exposes_the_scripts_package_too(tool, host, fake, listed):
    """A daemon that is a script (`python3 -u /usr/bin/appd`) listening in the container's network namespace: the
    interpreter's package and the script's are both exposed, as on the host (`owned_exposure`), the script by the path
    its command line gives inside the container, looked up in the container's own file lists. A script beside it that
    listens on nothing (jobd) exposes nothing. A script no package lists (the image's own code) is named no more than on
    the host, and credits no package for a file beside it (appd's package lists appd-ctl alone)."""
    container_with_programs(host, fake, ports=PUBLISHED, listens=False)
    root = host.root / "containers/svc"
    program_in(host, fake, root, 72, "/usr/bin/python3.11", "python3.11", argv=["python3", "-u", "/usr/bin/appd"])
    listen_inside(host, 72)
    host.proc(73, "/usr/bin/python3.11", argv=["python3", "/usr/bin/jobd"], root=root)
    package_in(fake, root, "jobd", "/usr/bin/jobd", cve=E)
    package_in(fake, root, "appd", "/usr/bin/appd" if listed else "/usr/bin/appd-ctl", cve=D)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and "programs of svc" not in r and "Exposure not known" not in r and not r.of("net", E)
    assert "python3.11 (exposed tcp/8443)" in r.findings[net_key("container/svc", C)].text
    if listed:
        assert r.of("net", D) == {net_key("container/svc", D)}
        assert "appd (exposed tcp/8443)" in r.findings[net_key("container/svc", D)].text
    else:
        assert not r.of("net", D)


def test_a_container_whose_file_lists_do_not_read_is_not_asked_for_its_programs(tool, host, fake):
    container_with_programs(host, fake, ports=PUBLISHED)
    (host.root / "containers/svc/var/lib/dpkg/info/webd.list").unlink()
    r = go(tool, host, fake, ["--detail"])
    assert "programs of svc" in r and r.rc == 0


def test_a_container_on_anothers_network_counts_its_programs_on_the_owners_ports(tool, host, fake):
    """An app behind a VPN container (`network_mode: service:<vpn>`): what reaches the owner's published port reaches it."""
    container_with_programs(host, fake, network="container:" + ctr_id("vpn-gw"))
    assert not go(tool, host, fake).of("net", A)    # its owner not listed: nothing reaches it
    host.proc(80, "/usr/sbin/vpnd", root=host.container_root("vpn-gw", database=False))
    item = json.loads(host.answers[("docker", "inspect")][1]) + [ctr("vpn-gw", pid=80, ports=PUBLISHED)]
    host.answers[("docker", "inspect")] = (0, json.dumps(item), "")
    r = go(tool, host, fake)
    assert "webd (exposed tcp/8443)" in r.findings[net_key("container/svc")].text and not r.of("net", B)
    assert r.of("net", A) == {net_key("container/svc")}    # of() answers (every other use of it is a negative one)


def bridged_address(host):
    """The container `svc` (container_with_programs) on a bridge of its own at 198.51.100.5, publishing no port."""
    item = json.loads(host.answers[("docker", "inspect")][1])
    item[0]["NetworkSettings"]["Networks"] = {"bridge": {"IPAddress": "198.51.100.5", "GlobalIPv6Address": ""}}
    host.answers[("docker", "inspect")] = (0, json.dumps(item), "")


def tunnel_to_bridge(host, monkeypatch, port=443):
    """A tunnel whose target is the bridge address of the container `svc` (198.51.100.5), which publishes no port, on
    `port`: by default the one its server listens on (`container_with_programs`)."""
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunneld"})
    host.put("etc/t.toml", '[[proxies]]\nlocalIP = "198.51.100.5"\nlocalPort = %d\n' % port)
    host.running(60, "/usr/bin/tunneld", argv=["/usr/bin/tunneld", "-c", "/etc/t.toml"])
    host.owned["/usr/bin/tunneld"] = "systemd"
    bridged_address(host)


def test_a_tunnel_target_at_a_containers_bridge_address_puts_its_programs_in_net(tool, host, fake, monkeypatch):
    container_with_programs(host, fake)
    assert not go(tool, host, fake).of("net", A)    # no port published, no tunnel: not exposed
    tunnel_to_bridge(host, monkeypatch)
    r = go(tool, host, fake)
    assert r.rc == 0 and "webd (exposed tunnel/443)" in r.findings[net_key("container/svc")].text
    assert not r.of("net", B)    # the image's other packages stay out, as for a published port


def test_a_container_a_tunnel_reaches_whose_processes_are_not_seen_is_exposure_not_known(tool, host, fake, monkeypatch):
    container_with_programs(host, fake)
    tunnel_to_bridge(host, monkeypatch)
    (host.root / "proc/70/exe").unlink()    # its root reads, its process isn't listed
    assert "Exposure not known: svc" in go(tool, host, fake, ["--detail"])


@pytest.mark.parametrize("published, unknown", [("0.0.0.0", True), ("127.0.0.1", False)])
def test_a_container_whose_processes_are_not_seen_is_exposure_not_known_when_published_beyond_loopback(
        tool, host, fake, published, unknown):
    """Its process unseen, a container is "Exposure not known" only when something outside reaches it: a port published
    on loopback reaches nothing outside unless a tunnel names its port or its address, as on the host
    (`container_flags`)."""
    container_with_programs(host, fake, ports={"443/tcp": [{"HostIp": published, "HostPort": "9443"}]})
    (host.root / "proc/70/exe").unlink()    # its root reads, its process isn't listed
    assert ("Exposure not known: svc" in go(tool, host, fake, ["--detail"])) == unknown


def test_with_no_tunnel_programs_list_every_listener_counts_as_exposed_the_summary_names_it_and_the_run_stays_whole(
        tool, host, fake, monkeypatch):
    """The user's pick (2026-11-12), "Core ships frpc; missing = unknown": a missing list counts every listener as
    exposed, as a tunnel whose targets aren't known does, so a loopback-only program's exposed CVE is a finding as for a
    config the reader can't read; a list that says none runs is not."""
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", vector=HIGH), addr="127.0.0.1")
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: None)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and "- " + hkinv.TUNNEL_NO_LIST in r.detail.splitlines() and "Not answered" not in r
    assert r.card[0].endswith("; no tunnel list")
    assert "webd (exposed tunnel/8443)" in r.findings[net_key("webd")].text
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: set())
    r = go(tool, host, fake, ["--detail"])
    assert hkinv.TUNNEL_NO_LIST not in r.text and "no tunnel list" not in r.card[0] and not r.of("net", A)


def test_the_cve_detail_says_a_tunnels_config_changed_since_it_started_in_the_security_cards_words_and_the_summary_counts_it(
        tool, host, fake, monkeypatch):
    """The user's pick (2026-11-11), "Say so on the card", asked of the watch and not of one card: the CVE watch counts a
    listener exposed through the config it reads, so it says when that config may not be what runs. A line, as the
    Security card's (`hkinv.changed_line`, one answer): no finding, no key, no push. Since the pick of 2026-12-08 the line
    is in the detail and the summary counts the tunnels it names."""
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunneld"})
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", vector=HIGH), addr="127.0.0.1")
    host.put("etc/t.toml", "[[proxies]]\nlocalPort = 8443\n")
    host.owned["/usr/bin/tunneld"] = "systemd"
    argv = ["/usr/bin/tunneld", "-c", "/etc/t.toml"]
    since_boot = time.clock_gettime(time.CLOCK_BOOTTIME)
    tick = os.sysconf("SC_CLK_TCK")
    host.proc(60, "/usr/bin/tunneld", argv=argv, start=int((since_boot - 60) * tick))    # the config was written just now
    r = go(tool, host, fake, ["--detail"])
    line = ("Tunnel config changed since the tunnel started, so what runs may differ (a restart clears this line, a reload "
            "doesn't): tunneld (/usr/bin/tunneld -c /etc/t.toml)")
    assert r.rc == 0 and "- " + line in r.detail.splitlines() and "webd (exposed tunnel/8443)" in r.findings[net_key("webd")].text
    assert r.card[0].endswith("; 1 tunnel whose config changed since start")
    shutil.rmtree(str(host.root / "proc/60"))
    host.proc(60, "/usr/bin/tunneld", argv=argv, start=int((since_boot + 60) * tick))    # started after the file was written
    again = go(tool, host, fake, ["--detail"])
    assert "Tunnel config changed" not in again.text and "changed since start" not in again.card[0]
    assert list(again.findings) == list(r.findings)    # words only: the same findings either way


@pytest.mark.parametrize("state", ["a config that is not read", "no list"])
def test_while_a_tunnels_targets_are_not_known_a_bridge_containers_programs_are_exposed_through_it(
        tool, host, fake, monkeypatch, state):
    """Every listener counts as exposed through such a tunnel (the user's picks, 2026-11-11 and 2026-11-12), and a
    container's own listeners are in its own namespace, so the container counts as `tunnel/*` whatever it publishes, as
    the host's own do."""
    container_with_programs(host, fake)
    bridged_address(host)
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunneld"} if state != "no list" else None)
    if state != "no list":
        host.running(60, "/usr/bin/tunneld", argv=["/usr/bin/tunneld", "-c", "/etc/gone.toml"])
        host.owned["/usr/bin/tunneld"] = "systemd"
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and "webd (exposed tunnel/*)" in r.findings[net_key("container/svc")].text
    assert not r.of("net", B)    # the image's other packages stay out, as for a published port
    (host.root / "proc/70/exe").unlink()    # its root reads, its process isn't listed
    assert "Exposure not known: svc" in go(tool, host, fake, ["--detail"])


# -- which way into a container leads to which listener ----------------------------------------------------------------

WAYS_IN = {"443/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8443"}], "80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}],
           "53/udp": [{"HostIp": "0.0.0.0", "HostPort": "53"}]}


def admind_beside(host, fake, **where):
    """admind (its package's CVE C high) in the container `svc` (container_with_programs) beside its server, listening
    as `where` says (`listen_inside`)."""
    program_in(host, fake, host.root / "containers/svc", 71, "/usr/sbin/admind", "admind")
    listen_inside(host, 71, **where)


@pytest.mark.parametrize("where, how", [
    (dict(port=80), "tcp/8080"), (dict(port=53, table="udp"), "udp/53"), (dict(port=80, table="tcp6", addr="::"), "tcp/8080"),
    (dict(port=9000), None), (dict(port=80, addr="127.0.0.1"), None), (dict(port=80, table="tcp6", addr="::1"), None),
    (dict(port=53), None), (dict(port=80, table="udp"), None),
    (dict(local="ZZZZZZZZ:0050"), "tcp/8080, tcp/8443, udp/53")],
    ids=["a published port", "udp", "IPv6 on ::", "an unpublished port", "loopback", "IPv6 loopback",
         "tcp on a udp port", "udp on a tcp port", "an address that doesn't read"])
def test_a_containers_process_is_exposed_through_the_published_ports_that_lead_to_its_listener(tool, host, fake, where,
                                                                                                how):
    """Docker's NAT and its proxy, and podman's bridge, deliver a published port to the container's own address on its
    container port: webd on 443 is reached through 8443 alone, and admind through the port it listens on, never on
    loopback alone. A listener whose port doesn't read counts through every way in, as before."""
    container_with_programs(host, fake, ports=WAYS_IN)
    admind_beside(host, fake, **where)
    r = go(tool, host, fake, ["--detail"])
    if how:
        assert r.findings[net_key("container/svc", C)].text.endswith(": admind (exposed %s) in container svc" % how)
    else:
        assert not r.of("net", C)
    assert r.findings[net_key("container/svc")].text.endswith(": webd (exposed tcp/8443) in container svc")
    assert r.rc == 0 and "Exposure not known" not in r


def test_a_process_listening_on_several_ports_is_exposed_through_the_ways_in_that_lead_to_each(tool, host, fake):
    """Each listener is matched on its own: webd on loopback 80 is not reached through 8080, on 443 it is through 8443,
    and on 9000 no published port leads to it."""
    container_with_programs(host, fake, ports=dict(PUBLISHED, **{"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}),
                            listens=False)
    listen_inside(host, 70, 80, addr="127.0.0.1")
    listen_inside(host, 70, 443)
    listen_inside(host, 70, 9000)
    r = go(tool, host, fake, ["--detail"])
    assert r.findings[net_key("container/svc")].text.endswith(": webd (exposed tcp/8443) in container svc")
    assert r.rc == 0 and "Exposure not known" not in r


@pytest.mark.parametrize("bindings, how", [
    ({"web/tcp": [{"HostIp": "0.0.0.0", "HostPort": "9000"}]}, "tcp/9000"),
    ({"9/sctp": [{"HostIp": "0.0.0.0", "HostPort": "9"}]}, "sctp/9")], ids=["no container port", "sctp"])
def test_a_published_port_whose_listener_cant_be_told_leads_to_every_listener(tool, host, fake, bindings, how):
    """A binding whose container port doesn't read, or whose protocol's listeners aren't read, counts for every listener
    in the container, loopback ones too, as before: which it leads to can't be told."""
    container_with_programs(host, fake, ports=dict(PUBLISHED, **bindings))
    admind_beside(host, fake, port=80, addr="127.0.0.1")
    r = go(tool, host, fake)
    both = ", ".join(sorted([how, "tcp/8443"]))
    assert r.findings[net_key("container/svc")].text.endswith(": webd (exposed %s) in container svc" % both)
    assert r.findings[net_key("container/svc", C)].text.endswith(": admind (exposed %s) in container svc" % how)


@pytest.mark.parametrize("where, exposed", [(dict(port=443), True), (dict(port=443, table="udp"), True),
                                            (dict(port=9000), False), (dict(port=443, addr="127.0.0.1"), False)],
                         ids=["its port", "its port, udp", "another port", "loopback"])
def test_a_tunnel_target_at_a_containers_address_leads_to_the_listeners_on_its_port(tool, host, fake, monkeypatch,
                                                                                    where, exposed):
    """frp dials the container's address on the target's port, either protocol (the tunnel match doesn't read which):
    webd on 443 is reached, and admind as it listens."""
    container_with_programs(host, fake)
    tunnel_to_bridge(host, monkeypatch, port=443)
    admind_beside(host, fake, **where)
    r = go(tool, host, fake)
    assert "webd (exposed tunnel/443)" in r.findings[net_key("container/svc")].text
    assert (net_key("container/svc", C) in r.findings) == exposed
    if exposed:
        assert "admind (exposed tunnel/443)" in r.findings[net_key("container/svc", C)].text


def test_while_a_tunnels_targets_are_not_known_a_containers_loopback_listener_is_exposed_through_it(tool, host, fake,
                                                                                                    monkeypatch):
    """Such a tunnel may run in the container's own network namespace (a listed tunnel program in a container makes
    the targets not known, hkinv.read_tunnels), where it reaches loopback: every listener counts through `tunnel/*`."""
    container_with_programs(host, fake, ports=PUBLISHED)
    bridged_address(host)
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: None)
    admind_beside(host, fake, port=80, addr="127.0.0.1")
    r = go(tool, host, fake)
    assert r.findings[net_key("container/svc")].text.endswith(": webd (exposed tcp/8443, tunnel/*) in container svc")
    assert r.findings[net_key("container/svc", C)].text.endswith(": admind (exposed tunnel/*) in container svc")


def test_a_listener_on_an_owners_network_is_exposed_only_through_the_ports_that_lead_to_it(tool, host, fake):
    """A VPN container publishes the port of the app on its network; its own client listens on its tunnel's UDP port,
    which no published port leads to, so the client is not exposed and the app is."""
    container_with_programs(host, fake, network="container:" + ctr_id("vpn-gw"))
    program_in(host, fake, host.container_root("vpn-gw"), 80, "/usr/sbin/vpnd", "vpnd")
    listen_inside(host, 80, 51820, "udp")
    item = json.loads(host.answers[("docker", "inspect")][1]) + [ctr("vpn-gw", pid=80, ports=PUBLISHED)]
    host.answers[("docker", "inspect")] = (0, json.dumps(item), "")
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and "Exposure not known" not in r and not r.of("net", C)
    assert r.findings[net_key("container/svc")].text.endswith(": webd (exposed tcp/8443) in container svc")


def test_a_container_reached_where_nothing_listens_is_exposure_not_known_whatever_listens_elsewhere(tool, host, fake):
    """Its server listens on loopback alone, which the published port doesn't reach, and admind beside it on a port
    no way in leads to: no process is exposed, and what the port leads to can't be told (a sandboxed child, a service
    not up yet), so the card says so."""
    container_with_programs(host, fake, ports=PUBLISHED, listens=False)
    listen_inside(host, 70, 443, addr="127.0.0.1")
    admind_beside(host, fake, port=9000)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and "Exposure not known: svc" in r and not r.of("net", A) and not r.of("net", C)


VPN = {"lo": "ether", "eth0": "ether", "tun0": "tun"}    # an OpenVPN client's container (World.interfaces)


@pytest.mark.parametrize("kind, exposed", [("tun", True), ("wireguard", True), ("ovpn", True), ("tap", False),
                                           ("tailnet", False)])
def test_a_containers_listener_behind_a_vpn_interface_is_exposed_through_it(tool, host, fake, kind, exposed):
    """The user's pick, 2026-12-05 ("count it as exposed"): a VPN client's forwarded port leads into the container's
    network from the internet, and which port it forwards isn't read, so every listener there beyond loopback counts,
    as `vpn/*`, with no port published. A tap or the tailnet's interface is no such way in."""
    container_with_programs(host, fake)
    name = "tailscale0" if kind == "tailnet" else "vpn0"
    host.interfaces(70, host.root / "containers/svc", {"lo": "ether", "eth0": "ether", name: kind})
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and "Exposure not known" not in r and not r.of("net", B)
    if exposed:
        assert r.findings[net_key("container/svc")].text.endswith(": webd (exposed vpn/*) in container svc")
    else:
        assert not r.of("net", A)


def test_behind_a_vpn_a_loopback_listener_is_not_exposed_and_one_beyond_it_is(tool, host, fake):
    """webd listens on loopback alone, which the VPN's interface doesn't reach; admind on all addresses, TCP and UDP,
    which it does. The published port still leads to 443 alone."""
    container_with_programs(host, fake, ports=PUBLISHED, listens=False)
    listen_inside(host, 70, 443, addr="127.0.0.1")
    admind_beside(host, fake, port=41234)
    listen_inside(host, 71, 41234, "udp")
    host.interfaces(70, host.root / "containers/svc", VPN)
    r = go(tool, host, fake, ["--detail"])
    assert r.findings[net_key("container/svc", C)].text.endswith(": admind (exposed vpn/*) in container svc")
    assert r.rc == 0 and not r.of("net", A) and "Exposure not known" not in r


@pytest.mark.parametrize("table, addr, exposed", [("tcp6", "::", True), ("udp6", "::", True), ("tcp6", "::1", False),
                                                  ("udp6", "::1", False)])
def test_behind_a_vpn_an_ipv6_listener_on_every_address_counts_and_one_on_loopback_doesnt(tool, host, fake, table,
                                                                                          addr, exposed):
    """On `::`, every address, the VPN's interface reaches it; on `::1` alone, loopback, it doesn't, and with nothing
    else listening the container reads `Exposure not known`."""
    container_with_programs(host, fake, listens=False)
    listen_inside(host, 70, 41234, table, addr)
    host.interfaces(70, host.root / "containers/svc", VPN)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and bool(r.of("net", A)) is exposed and ("Exposure not known: svc" in r) is not exposed
    if exposed:
        assert r.findings[net_key("container/svc")].text.endswith(": webd (exposed vpn/*) in container svc")


@pytest.mark.parametrize("how", ["not seen", "on the host's root"])
def test_a_vpn_containers_unseen_process_is_exposure_not_known(tool, host, fake, how):
    """A container whose main process isn't seen, or runs on the host's root, has no processes of its own to judge:
    one a VPN interface reaches, publishing nothing, reads `Exposure not known`, as one a published port reaches. The
    host's own processes are not its: a host daemon's listener counts nothing for it."""
    container_with_programs(host, fake)
    root = host.root / "containers/svc"
    if how == "not seen":
        (host.root / "proc/70/exe").unlink()    # its root reads, its process isn't listed
    else:
        shutil.rmtree(str(host.root / "proc/70"))
        host.proc(70, "/usr/sbin/webd")
        host.put("var/lib/dpkg/status", "Package: webd\nStatus: install ok installed\nVersion: 2.0-1\n\n")
        listen_inside(host, 1, 22)    # a host daemon on that root, beyond loopback
        root = host.root
    host.interfaces(70, root, VPN)
    assert "Exposure not known: svc" in go(tool, host, fake, ["--detail"])


def test_an_app_on_a_vpn_containers_network_is_exposed_through_the_vpn(tool, host, fake):
    """An app behind a VPN container (`network_mode: service:<vpn>`), publishing nothing: its listener counts through
    the VPN, and so does the VPN client's own socket beyond loopback (every listener there, as the user's pick says)."""
    container_with_programs(host, fake, network="container:" + ctr_id("vpn-gw"))
    gateway = host.container_root("vpn-gw")
    program_in(host, fake, gateway, 80, "/usr/sbin/vpnd", "vpnd")
    listen_inside(host, 80, 41194, "udp")
    item = json.loads(host.answers[("docker", "inspect")][1]) + [ctr("vpn-gw", pid=80)]
    host.answers[("docker", "inspect")] = (0, json.dumps(item), "")
    host.interfaces(80, gateway, VPN)
    host.interfaces(70, host.root / "containers/svc", VPN)    # the same network: the kernel shows it to both
    r = go(tool, host, fake, ["--detail"])
    assert r.findings[net_key("container/svc")].text.endswith(": webd (exposed vpn/*) in container svc")
    assert r.findings[net_key("container/vpn-gw", C)].text.endswith(": vpnd (exposed vpn/*) in container vpn-gw")
    assert r.rc == 0 and "Exposure not known" not in r


def test_a_host_network_containers_vpn_interface_is_the_hosts_and_changes_nothing(tool, host, fake):
    container_with_programs(host, fake, network="host")
    host.interfaces(70, host.root / "containers/svc", VPN)
    host.ss = listener("0.0.0.0", 9443, "webd", 70)
    assert go(tool, host, fake).findings[net_key("container/svc")].text.endswith(
        ": webd (exposed tcp/9443) in container svc")


@pytest.fixture
def watch(tmp_path):
    """The real Engine with the shipped CVE watch's tool.toml (a stand-in run: each run's output is fed to it), in a
    folder of its own beside the host's."""
    folder = tmp_path / "engine"
    make_tool(folder / "tools", "cve", (HK / "tools/cve/tool.toml").read_text(), ENGINE_RUN)
    e = make_engine(folder, tools=load_tools(folder / "tools", [h.name for h in ENGINE_HOSTS]))
    yield e
    e.close()
    e.store.close()


def test_a_high_rated_remote_cve_behind_a_vpn_pushes_as_exposed(tool, host, fake, watch):
    """Through the real Engine, as for any `net` item: the first whole run is the silent baseline, and the VPN's
    interface turning up makes webd's CVE a new exposed item, which pushes."""
    container_with_programs(host, fake)
    first = go(tool, host, fake)
    assert first.rc == 0 and not first.of("net", A)
    feed(watch, "cve", "hub", [], extra=first.text, step=SIX_H)
    host.interfaces(70, host.root / "containers/svc", VPN)
    feed(watch, "cve", "hub", [], extra=go(tool, host, fake).text, step=SIX_H)
    wait(watch)
    [(kind, text)] = [c[:2] for c in calls(watch)]
    assert kind == "security" and text.startswith("hub: %s remote, no login, high impact: webd (exposed vpn/*)" % A)


def test_exposure_that_cannot_be_told_is_counted_not_clear(tool, host, fake):
    """The summary counts what the detail's line lists, which is no program here: a socket the kernel holds."""
    host.ss = "tcp LISTEN 0 64 0.0.0.0:41049 0.0.0.0:*\n"    # the kernel's: no process
    r = go(tool, host, fake, ["--detail"])
    assert "- Exposure not known: kernel:41049" in r.detail.splitlines()
    assert r.card[0].endswith("; 1 with exposure not known")


# -- one finding per CVE ---------------------------------------------------------------------------------------------

GO_PID = 80


def go_program(host, fake, tmp_path, *records, module="example.com/tool", version="1.2.3"):
    exe = "/opt/tool/server"
    data = Path(go_binary(tmp_path)).read_bytes()
    host.put("opt/tool/server").write_bytes(data)
    host.running(GO_PID, exe)
    host.ss = listener("0.0.0.0", 41700, "server", GO_PID)
    hit(fake, *records, name=module, version=version, eco="Go")
    return exe


def test_ghsa_and_go_ids_are_one_cve(tool, host, fake):
    exposed_daemon(host, fake, record("GO-2026-1", name="webd", aliases=[A]),
                   record("GHSA-aaaa-bbbb-cccc", name="webd", aliases=[A], vector=HIGH))
    r = go(tool, host, fake)
    assert [k for k in r.findings] == [net_key("webd")] and r.metrics["known"] == 1    # rated by the better record


def test_id_with_no_cve_alias_keys_by_itself(tool, host, fake):
    exposed_daemon(host, fake, record("GHSA-aaaa-bbbb-cccc", name="webd", vector=HIGH))
    r = go(tool, host, fake, ["--detail"])
    assert net_key("webd", "GHSA-aaaa-bbbb-cccc") in r.findings and "; 1 advisory names no CVE" in r.card[0]


def test_usn_cves_count_for_kev_and_an_advisory_with_none_is_counted(tool, host, fake):
    host.package("libssl3", "3.0-1", source="openssl")
    host.files["libssl3"] = ["/usr/lib/libssl.so.3"]
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    hit(fake, record("DSA-5460-1", upstream=[A, "UBUNTU-" + B]), record("DSA-5460-2"))
    fake.add_kev(B)
    r = go(tool, host, fake, ["--detail"])
    assert kev_key("openssl", B) in r.findings and "; 1 advisory names no CVE" in r.card[0]


def test_a_new_place_is_a_member_of_its_own_and_leaves_the_others_words(tool, host, fake):
    """A carrier's words are its own: the host starting to run the CVE is a new member, and the container's stays as it
    was, its words too, so its open case isn't told anything new."""
    docker(host, [ctr("one", pid=70)])
    kept(host, "c", 70)
    libc_on_kev(fake)
    first = go(tool, host, fake).findings
    host.package("libc6", "2.40-1")
    host.files["libc6"] = ["/usr/lib/libc.so.6"]
    hit(fake, record("DEBIAN-" + A, name="libc6"), name="libc6", version="2.40-1")
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libc.so.6"])
    second = go(tool, host, fake).findings
    assert set(second) - set(first) == {kev_key("libc6")}
    assert second[kev_key("container/one")] == first[kev_key("container/one")]
    assert second[kev_key("libc6")].text.endswith("): libc6 2.40-1")


def test_expected_item_prints_no_finding_and_counts(tool, host, fake):
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", vector=HIGH))
    r = go(tool, host, fake, ["expected=%s,other" % net_key("webd")])
    assert not r.findings and "1 expected" in r


def test_expected_on_one_tier_leaves_the_other(tool, host, fake):
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", vector=HIGH))
    host.files["webd"] = ["/usr/sbin/webd"]
    fake.add_kev(A)
    assert list(go(tool, host, fake, ["expected=" + net_key("webd")]).findings) == [kev_key("webd")]


# -- one group per carrier and tier ----------------------------------------------------------------------------------

NET_HEAD = "CVEs remote, no login, high impact: webd (exposed tcp/8443)"


def test_exposed_cves_of_one_program_are_one_group(tool, host, fake):
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", vector=HIGH), record("DEBIAN-" + B, name="webd", vector=HIGH))
    r = go(tool, host, fake)
    assert set(r.findings) == {net_key("webd"), net_key("webd", B)}
    assert {(f.group, f.head) for f in r.findings.values()} == {("cve:net/webd", NET_HEAD)}
    assert "```status security known=hide again=warn group\nwarn [cve:net/webd] " + NET_HEAD in r and not r.parsed.bad_lines


def test_known_exploited_is_a_group_of_its_own(tool, host, fake):
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", vector=HIGH))
    host.files["webd"] = ["/usr/sbin/webd"]
    fake.add_kev(A)
    r = go(tool, host, fake)
    assert r.findings[kev_key("webd")].group == "cve:kev/webd" and r.findings[net_key("webd")].group == "cve:net/webd"
    assert r.text.count("again=warn group") == 2


def test_a_kev_in_a_container_groups_by_the_container(tool, host, fake):
    docker(host, [ctr("one", pid=70)])
    kept(host, "c", 70)
    libc_on_kev(fake)
    f = go(tool, host, fake).findings[kev_key("container/one")]
    assert (f.group, f.head) == ("cve:kev/container/one", "CVEs known exploited: container one")


def three_carriers(host, fake, tmp_path):
    """One CVE, rated high, exposed in three things to fix: the host's package `webd` (tcp/8443), the Go program
    `server` (tcp/41700) and the container `svc`'s `webd` (9443 published to everyone)."""
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", vector=HIGH))
    daemon_ss = host.ss
    go_program(host, fake, tmp_path, record("GO-2026-1", eco="Go", name="example.com/tool", aliases=[A], vector=HIGH))
    host.ss += daemon_ss
    container_with_programs(host, fake, ports={"443/tcp": [{"HostIp": "0.0.0.0", "HostPort": "9443"}]})


def test_a_cve_on_a_host_package_a_go_program_and_a_container_is_three_members_in_three_groups(tool, host, fake,
                                                                                               tmp_path):
    three_carriers(host, fake, tmp_path)
    r = go(tool, host, fake)
    assert {k: (f.group, f.head) for k, f in r.findings.items()} == {
        net_key("webd"): ("cve:net/webd", "CVEs remote, no login, high impact: webd (exposed tcp/8443)"),
        net_key("program/server"): ("cve:net/program/server",
                                    "CVEs remote, no login, high impact: server (exposed tcp/41700)"),
        net_key("container/svc"): ("cve:net/container/svc",
                                   "CVEs remote, no login, high impact: webd (exposed tcp/9443) in container svc")}
    assert r.findings[net_key("container/svc")].text == \
        "%s remote, no login, high impact: webd (exposed tcp/9443) in container svc" % A
    assert r.text.count("again=warn group") == 3 and r.metrics["exposed"] == 1    # the card's counts stay per CVE


def test_a_carrier_that_stops_leaves_the_others_keys_and_groups_as_they_were(tool, host, fake, tmp_path):
    """The group a CVE sits in is read off its own key: one carrier going moves nothing. The others keep their keys and
    groups, and only its own member is gone."""
    three_carriers(host, fake, tmp_path)
    before = {k: f.group for k, f in go(tool, host, fake).findings.items()}
    assert set(before) == {net_key("webd"), net_key("program/server"), net_key("container/svc")}
    shutil.rmtree(str(host.root / ("proc/%d" % GO_PID)))    # the Go program stops
    after = {k: f.group for k, f in go(tool, host, fake).findings.items()}
    assert after == {k: g for k, g in before.items() if k != net_key("program/server")}


def test_a_package_and_a_program_of_one_name_are_two_carriers(tool, host, fake, tmp_path):
    """A distro package `server` and a newer download of the same tool that no package owns: two members in two groups, so
    a tap on one leaves the other, and a program never inherits a package's state."""
    go_program(host, fake, tmp_path, record("GO-2026-1", eco="Go", name="example.com/tool", aliases=[A]))
    host.package("server", "1.0-1")
    host.files["server"] = ["/usr/lib/libserver.so"]
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libserver.so"])
    hit(fake, record("DEBIAN-" + A, name="server"), name="server", version="1.0-1")
    fake.add_kev(A)
    r = go(tool, host, fake)
    assert r.of("kev", A) == {kev_key("server"), kev_key("program/server")}
    assert {r.findings[k].group for k in r.of("kev", A)} == {"cve:kev/server", "cve:kev/program/server"}
    assert go(tool, host, fake, ["expected=" + kev_key("program/server")]).of("kev", A) == {kev_key("server")}
    assert go(tool, host, fake, ["expected=" + kev_key("server")]).of("kev", A) == {kev_key("program/server")}


def test_a_container_that_newly_loads_a_told_cve_is_a_new_key(tool, host, fake):
    openssl_on_kev(host, fake)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    told = set(go(tool, host, fake).findings)
    docker(host, [ctr("one", pid=70)])
    kept(host, "c", 70)
    libc_on_kev(fake)    # the same CVE, in the container's libc
    assert set(go(tool, host, fake).findings) - told == {kev_key("container/one")}


def source_daemons(host, fake, *daemons):
    """Each of `daemons`, (program, binary package, port), a host package built from the source `samba`, running and
    exposed beyond loopback; one CVE on the source, rated high."""
    for pid, (program, package, port) in enumerate(daemons, 51):
        host.package(package, "4.1-1", source="samba")
        host.running(pid, "/usr/sbin/" + program, package)
        host.ss += listener("0.0.0.0", port, program, pid)
    hit(fake, record("DEBIAN-" + A, name="samba", vector=HIGH), name="samba", version="4.1-1")


def test_two_exposed_programs_of_one_source_are_one_member_named_by_the_source(tool, host, fake):
    """smbd and nmbd are built from one source: one update fixes both, so one case, not two."""
    source_daemons(host, fake, ("smbd", "samba-smb", 445), ("nmbd", "samba-nmb", 139))
    r = go(tool, host, fake)
    f = r.findings[net_key("samba")]
    assert set(r.findings) == {net_key("samba")} and f.group == "cve:net/samba"
    assert f.head == "CVEs remote, no login, high impact: nmbd (exposed tcp/139), smbd (exposed tcp/445)"


def test_an_exposed_program_is_named_by_its_packages_source_not_by_the_program_or_the_package(tool, host, fake):
    source_daemons(host, fake, ("smbd", "samba-smb", 445))
    r = go(tool, host, fake)
    assert set(r.findings) == {net_key("samba")}    # neither `smbd` nor `samba-smb`
    assert r.findings[net_key("samba")].group == "cve:net/samba"


def test_expected_on_one_carrier_leaves_the_other(tool, host, fake, tmp_path):
    three_carriers(host, fake, tmp_path)
    r = go(tool, host, fake, ["expected=" + net_key("program/server")])
    assert set(r.findings) == {net_key("webd"), net_key("container/svc")} and "1 expected" in r


# What a key's parts can be: names, each tried as a host package's, a program's and a container's, one called `container`
# or `program`, outside text with every character our rule changes, and IDs with `:` and `/` (a dnf notice's has `:`)
NAMES = ["webd", "container", "program", "we]b d:x/y\u00e9", "a:b", "a/b", "x" * 200]
IDS = [A, "RHSA-2026:1234", "GHSA-a/b", "X:Y:Z"]


def test_every_member_key_is_its_group_key_a_colon_and_its_id_and_reads_back_alone(tool):
    keys = {}
    heads = ("", tool.PROGRAM, tool.CONTAINER)    # a host package, a program no package owns, a kept container
    assert len(set(heads)) == 3    # three different heads: an empty PROGRAM would pass the clash check below
    for tier in ("kev", "net"):
        for name in NAMES:
            for head in heads:
                part = tool.carrier(name, head)
                group = "cve:%s/%s" % (tier, part)
                assert blocks.GROUP_KEY.fullmatch(group) and ":" not in part and part.count("/") == head.count("/"), group
                for ident in IDS:
                    key = tool.member_key(tier, part, ident)
                    assert key == group + ":" + ident and tool.group_of(key) == group
                    keys.setdefault(key, []).append((tier, name, head, ident))
    clashes = {k: v for k, v in keys.items() if len({(t, h, i) for t, _, h, i in v}) > 1}
    assert clashes == {}    # no package is a program or a container, no tier is another, no ID is another
    assert len(tool.carrier("x" * 500, tool.CONTAINER)) == len("container/") + tool.GROUP_NAME_MAX
    assert len("cve:kev/" + tool.carrier("x" * 500, tool.CONTAINER)) == 121    # GROUP_KEY's own limit
    assert max(len(h) for h in heads) == len(tool.CONTAINER)    # the longest head is what GROUP_NAME_MAX is sized for


def test_a_carrier_names_that_differ_only_outside_our_set_are_one(tool):
    """Not an issue: a package's or a container's name can't hold such characters, and two hand-built programs so named
    are one case for two."""
    assert tool.carrier("we]b") == tool.carrier("we:b") == "we_b"


def test_a_program_name_stays_inside_the_group_key(tool):
    group = "cve:net/" + tool.carrier("we]b d:x/y\u00e9")
    assert blocks.GROUP_KEY.fullmatch(group) and group.count("/") == 1 and group == "cve:net/we_b_d_x_y_"
    report = tool.Report()
    report.status("warn", "text", key=tool.member_key("net", "we_b_d_x_y_", A), kind="security", group=(group, "CVEs: we]b d"))
    out = io.StringIO()
    report.emit(out)
    parsed = blocks.parse(out.getvalue())
    assert parsed.bad_lines == [] and parsed.findings[0].group == group


def test_a_tapped_cve_leaves_the_group_as_it_was(tool, host, fake):
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", vector=HIGH), record("DEBIAN-" + B, name="webd", vector=HIGH))
    untapped = go(tool, host, fake).findings[net_key("webd", B)]
    r = go(tool, host, fake, ["expected=" + net_key("webd")])
    assert list(r.findings) == [net_key("webd", B)] and "1 expected" in r
    assert (r.findings[net_key("webd", B)].group, r.findings[net_key("webd", B)].head) == (untapped.group, untapped.head)


# -- what's asked ----------------------------------------------------------------------------------------------------

def ubuntu(host, running="linux-image-6.8.0-147-generic", version="6.8.0-147.147", release="6.8.0-147-generic", codename=""):
    host.put("etc/os-release", 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04.3 LTS"\n'
             + ("VERSION_CODENAME=%s\n" % codename if codename else ""))
    host.packages = [p for p in host.packages if not p[0].startswith("linux-image-")]
    host.setup_kernel(running, "linux-signed", version, release, "Ubuntu")
    host.packages = [(n, v, "Ubuntu" if o == "Debian" else o) for n, v, o in host.packages]


def test_kernel_rule_ubuntu_only_the_running_source(tool, host, fake):
    ubuntu(host)
    host.package("linux-image-6.8.0-146-generic", "6.8.0-146.146", "Ubuntu", "linux-signed", "6.8.0-146.146")
    host.package("linux-modules-6.8.0-146-generic", "6.8.0-146.146", "Ubuntu", "linux", "6.8.0-146.146")
    hit(fake, record("UBUNTU-" + A, eco=UBUNTU, name="linux"), name="linux", version="6.8.0-146.146", eco=UBUNTU)
    fake.add_kev(A)
    r = go(tool, host, fake, ["--detail"])
    assert (UBUNTU, "linux", "6.8.0-147.147") in asked(fake)
    assert (UBUNTU, "linux", "6.8.0-146.146") not in asked(fake)
    assert not r.findings and "2 other kernel packages" in r


def test_kernel_rule_foreign_kernel_is_not_asked(tool, host, fake):
    host.packages = [p for p in host.packages if not p[0].startswith("linux-image-")]
    host.setup_kernel("vendor-kernel-6.8", "vendor-kernel", "6.8.12-4", "6.8.12-4-vendor", "VendorA")
    host.package("linux-libc-dev", "6.12.1-1", source="linux")
    r = go(tool, host, fake, ["--detail"])
    assert not {q for q in asked(fake) if q[1].startswith(("linux", "vendor"))}
    assert "1 VendorA" in r and "1 other kernel package" in r


def test_a_kernel_no_package_owns_is_named_not_asked(tool, host, fake):
    host.packages = [p for p in host.packages if not p[0].startswith("linux-image-")]
    del host.owned["/boot/vmlinuz-" + RELEASE]
    r = go(tool, host, fake, ["--detail"])
    assert r.not_asked() == ["the running kernel"] and "; 1 more not asked; " in r.card[0]


ROCKY_KERNEL = "5.14.0-687.55.1.el9_8"    # below the fixture's dnf notice (687.59.1) and past both canaries' fixes
ROCKY_RELEASE = ROCKY_KERNEL + ".x86_64"    # `uname -r` of kernel-core at that version (checked in rockylinux:9)
RPM_OWNERS = "kernel-core\t/lib/modules/%s/vmlinuz\nsystemd\t/usr/lib/systemd/systemd\n" % ROCKY_RELEASE


RPM_QA = ("kernel-core\t0:%s\tkernel-%s.src.rpm\nopenssl\t1:3.0.7-1\topenssl-3.0.7-1.src.rpm\n" % (ROCKY_KERNEL, ROCKY_KERNEL) +
          "docker-ce\t0:27.0-1\tdocker-ce-27.0-1.src.rpm\nvpn-client\t0:1.8-1\tvpn-client-1.8-1.src.rpm\n"
          "epel-extra\t0:2.0-1\tepel-extra-2.0-1.src.rpm\nmedia-tool\t0:1.0-1\tmedia-tool-1.0-1.src.rpm\n"
          "local-app\t0:0.1-1\t(none)\nwebd\t0:1.0-1\twebd-1.0-1.src.rpm\n")
UPDATEINFO = ("baseos", "appstream", "epel", "docker-ce-stable")    # their cache holds an updateinfo file
NO_UPDATEINFO = ("vpn-stable",)    # `minimal` (install media) has no cache folder at all


def rocky(host, fake, age_days=0, updateinfo=UPDATEINFO, no_updateinfo=NO_UPDATEINFO, kernel=ROCKY_KERNEL, release="9.8"):
    """A Rocky host of `release` running kernel-core at `kernel`, and the list holding Red Hat's canary for RHEL 8 and 9,
    as the real list does (the fake holds its real record). `release` is its os-release's VERSION_ID, of which the code
    reads only that it is `<major>.<minor>` and its major (`redhat_family`, `redhat_major`): a test running 9.9's kernel
    may keep the default `9.8`, and one whose release matters says so."""
    host.put("etc/os-release", 'ID=rocky\nVERSION_ID=%s\nID_LIKE="rhel centos fedora"\nPRETTY_NAME="Rocky Linux %s"\n'
             % (release, release))
    when = time.time() - age_days * 86400
    for repo, files in [(r, ("repomd.xml", "ab12-updateinfo.xml.zck")) for r in updateinfo] + \
            [(r, ("repomd.xml", "cd34-primary.xml.zck")) for r in no_updateinfo]:
        cache_repo(host.root, repo + "-0123456789abcdef", files, when)
    host.answers[("uname",)] = (0, kernel + ".x86_64\n", "")
    host.answers[("rpm", "-qa")] = (0, RPM_QA.replace(ROCKY_KERNEL, kernel), "")
    host.answers[("rpm", "-qf", "--qf", hkinv.RPM_FORMAT)] = (0, "kernel-core\t0:%s\tkernel-%s.src.rpm\n" % (kernel, kernel), "")
    host.answers[("rpm", "-qf")] = (0, RPM_OWNERS.replace(ROCKY_KERNEL, kernel), "")    # after rpm's own record of the
    #   kernel's package, which asks with the same two words
    host.answers[("rpm", "-ql")] = (0, "/usr/lib/modules/x\n", "")
    host.answers[("rpm", "-q", "--qf")] = (0, "".join("%s\tx86_64\n" % line.split("\t")[0] for line in RPM_QA.splitlines())
                                           + "kernel\tx86_64\n", "")    # dnf's notices name `kernel`, rpm's list
    redhat_list(fake, "CVE-2024-1086")
    host.answers[("dnf", "-C", "-q", "updateinfo", "list")] = (0, (HK / "tests/fixtures/cve/dnf-list.txt").read_text(), "")
    host.answers[("dnf", "-C", "-q", "updateinfo", "info")] = (0, (HK / "tests/fixtures/cve/dnf-info.txt").read_text(), "")
    host.answers[("dnf", "-C", "-q", "repoquery")] = (0, (HK / "tests/fixtures/cve/dnf-repoquery.txt").read_text(), "")


def test_rocky_uses_dnf_not_osv(tool, host, fake):
    rocky(host, fake)
    fake.add_kev("CVE-2026-52935", "Linux", "Kernel")
    r = go(tool, host, fake)
    assert not fake.batches() and not osv_bodies(fake)
    # dnf's update names the fix; the installed version is rpm's, its epoch 0 left out as dnf leaves it
    assert r.findings[kev_key("kernel", "CVE-2026-52935")].text.endswith(
        "kernel-core %s; fixed in 5.14.0-687.59.1.el9_8" % ROCKY_KERNEL)
    assert r.rc == 0, r.text
    assert "Asked 7 of 8" in r


def test_a_dnf_update_with_no_machine_names_no_fix_version_and_kernels_side_by_side_the_running_one(tool, host, fake):
    rocky(host, fake)
    host.answers[("rpm", "-qa")] = (0, RPM_QA + "kernel-core\t0:5.14.0-687.50.1.el9_8\tkernel-5.14.0-687.50.1.el9_8.src.rpm\n", "")
    host.answers[("dnf", "-C", "-q", "updateinfo", "list")] = (0, "RLSA-2026:86033 Important/Sec. kernel-core-5.14.0-687.59.1.el9_8\n", "")
    fake.add_kev("CVE-2026-52935", "Linux", "Kernel")
    text = go(tool, host, fake).findings[kev_key("kernel", "CVE-2026-52935")].text
    assert text.endswith("): kernel-core %s; a fix exists" % ROCKY_KERNEL)    # dnf names no version of its own: the running one


def test_a_dnf_update_with_an_epoch_names_it_on_both_versions(tool, host, fake):
    rocky(host, fake)
    host.answers[("rpm", "-qa")] = (0, RPM_QA.replace("kernel-core\t0:", "kernel-core\t1:"), "")
    host.answers[("dnf", "-C", "-q", "updateinfo", "list")] = (
        0, "RLSA-2026:86033 Important/Sec. kernel-core-1:5.14.0-687.59.1.el9_8.x86_64\n", "")
    fake.add_kev("CVE-2026-52935", "Linux", "Kernel")
    text = go(tool, host, fake).findings[kev_key("kernel", "CVE-2026-52935")].text
    assert text.endswith("): kernel-core 1:%s; fixed in 1:5.14.0-687.59.1.el9_8" % ROCKY_KERNEL)


def test_two_binaries_of_one_source_rpm_are_one_carrier(tool, host, fake):
    """dnf lists each notice once per binary (kernel and kernel-core, both built from the kernel's source RPM): one update
    fixes both, so they are one member named by the source, its words naming both."""
    rocky(host, fake)
    host.answers[("rpm", "-qa")] = (0, RPM_QA + "kernel\t0:%s\tkernel-%s.src.rpm\n" % (ROCKY_KERNEL, ROCKY_KERNEL), "")
    host.running(60, "/usr/sbin/webd", maps=["/usr/lib/modules/x"])    # the one file every package lists: both run
    host.answers[("rpm", "-qf")] = (0, RPM_OWNERS + "webd\t/usr/sbin/webd\n", "")
    fake.add_kev("CVE-2026-52935", "Linux", "Kernel")
    r = go(tool, host, fake)
    key = kev_key("kernel", "CVE-2026-52935")
    assert set(r.findings) == {key} and r.findings[key].group == "cve:kev/kernel"
    assert "kernel %s" % ROCKY_KERNEL in r.findings[key].text and "kernel-core %s" % ROCKY_KERNEL in r.findings[key].text
    assert r.findings[key].head == "CVEs known exploited: kernel, kernel-core"


def test_an_exposed_binary_of_a_source_rpm_is_the_source_carrier_on_the_network_tier(tool, host, fake):
    """The same rule as the known-exploited tier's: sshd runs from openssh-server, built from the source RPM openssh, so its
    member is `cve:net/openssh:<ID>` (not the binary package's name), and one update of that source is one case."""
    rocky(host, fake)
    host.answers[("rpm", "-qa")] = (0, RPM_QA + "openssh-server\t0:9.0-1\topenssh-9.0-1.src.rpm\n", "")
    host.answers[("rpm", "-q", "--qf")] = (0, host.answers[("rpm", "-q", "--qf")][1] + "openssh-server\tx86_64\n", "")
    host.answers[("dnf", "-C", "-q", "updateinfo", "list")] = (0, "RLSA-2026:86033 Important/Sec. openssh-server-9.0-2.el9.x86_64\n", "")
    host.proc(50, "/usr/sbin/sshd")
    host.answers[("rpm", "-qf")] = (0, RPM_OWNERS + "openssh-server\t/usr/sbin/sshd\n", "")
    host.ss = listener("0.0.0.0", 22, "sshd", 50)
    r = go(tool, host, fake)
    key = net_key("openssh", "CVE-2026-52935")
    assert key in r.findings and all(k.startswith("cve:net/openssh:") for k in r.findings)    # the notice names several CVEs
    assert {f.group for f in r.findings.values()} == {"cve:net/openssh"}


def test_rocky_severity_rates_an_exposed_program(tool, host, fake):
    rocky(host, fake)
    host.answers[("dnf", "-C", "-q", "updateinfo", "list")] = (0, "RLSA-2026:86033 Important/Sec. webd-1.0-2.el9.x86_64\n"
                                                                  "RLSA-2026:93930 Moderate/Sec.  webd-1.0-3.el9.x86_64\n", "")
    host.proc(50, "/usr/sbin/webd")
    host.answers[("rpm", "-qf")] = (0, RPM_OWNERS + "webd\t/usr/sbin/webd\n", "")
    host.ss = listener("0.0.0.0", 443, "webd", 50)
    r = go(tool, host, fake)
    assert net_key("webd", "CVE-2026-52935") in r.findings
    assert not [k for k in r.findings if "CVE-2026-63899" in k]


def test_stale_dnf_cache_is_not_answered_exit_3(tool, host, fake):
    rocky(host, fake, age_days=4)
    r = go(tool, host, fake)
    assert r.rc == 3 and not [c for c in host.calls if c[0] == "dnf"]
    f = r.findings["cve:not-asked"]
    assert f.level == "note" and f.kind == "" and "dnf's cache is 4 days old" in f.text
    assert [k for k in r.findings] == ["cve:not-asked"]


def test_no_dnf_cache_is_not_answered(tool, host, fake):
    rocky(host, fake, updateinfo=(), no_updateinfo=())
    r = go(tool, host, fake)
    assert r.rc == 3 and "dnf's cache holds no repository" in r.findings["cve:not-asked"].text


def test_a_cache_with_no_updateinfo_anywhere_is_not_answered(tool, host, fake):
    rocky(host, fake, updateinfo=(), no_updateinfo=("baseos", "appstream"))
    r = go(tool, host, fake)
    assert r.rc == 3 and "dnf's cache holds no updateinfo" in r.findings["cve:not-asked"].text
    assert not [c for c in host.calls if c[:4] == ["dnf", "-C", "-q", "updateinfo"]]


def test_rpm_says_only_what_was_asked(tool, host, fake):
    rocky(host, fake)
    r = go(tool, host, fake, ["--detail"])
    assert "Asked 7 of 8" in r and r.not_asked()[0] == "1 vpn-stable"    # a repository whose cache has no updateinfo
    assert "1 package no repository has" in r    # @commandline; the install media's `minimal` counts as the distribution's
    assert "minimal" not in r and "@commandline" not in r


def test_rpm_repositories_with_no_updateinfo_are_each_labelled(tool, host, fake):
    rocky(host, fake, updateinfo=("baseos", "appstream"), no_updateinfo=("epel", "docker-ce-stable", "vpn-stable"))
    r = go(tool, host, fake, ["--detail"])
    assert "Asked 5 of 8" in r
    assert all(("1 " + repo) in r.text for repo in ("epel", "docker-ce-stable", "vpn-stable"))


def test_a_repoquery_that_fails_is_not_answered_but_keeps_the_notices(tool, host, fake):
    rocky(host, fake)
    fake.add_kev("CVE-2026-52935", "Linux", "Kernel")
    host.answers[("dnf", "-C", "-q", "repoquery")] = (1, "", "Cache-only enabled but no cache\n")
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 3 and "dnf did not answer" in r.findings["cve:not-asked"].text
    assert kev_key("kernel", "CVE-2026-52935") in r.findings    # dnf's notices were in hand: they are not thrown away
    assert "Asked 8 of 8" in r and "Not answered:" in r    # the split is what failed: every package went to dnf
    assert "package origins not read" in r.not_asked()    # and the detail says the count is of a split that failed


def test_a_package_dnf_does_not_list_is_counted_not_assumed(tool, host, fake):
    rocky(host, fake)
    host.answers[("rpm", "-qa")] = (0, RPM_QA + "stray-pkg\t0:abcd-1\t(none)\n", "")
    r = go(tool, host, fake, ["--detail"])
    assert "Asked 7 of 9" in r and "1 origin not known" in r


def test_gpg_pubkey_is_a_key_not_a_package(tool, host, fake):
    rocky(host, fake)
    host.answers[("rpm", "-qa")] = (0, RPM_QA + "gpg-pubkey\t0:abcd-1\t(none)\ngpg-pubkey\t0:ef01-2\t(none)\n", "")
    r = go(tool, host, fake, ["--detail"])
    assert "Asked 7 of 8" in r and "origin not known" not in r and r.rc == 0


def test_a_package_installed_outside_dnf_has_no_repository_not_a_failed_read(tool, host, fake):
    rocky(host, fake)
    host.answers[("rpm", "-qa")] = (0, RPM_QA + "vendor-rpm\t0:1.0-1\t(none)\n", "")
    host.answers[("dnf", "-C", "-q", "repoquery")] = (0, (HK / "tests/fixtures/cve/dnf-repoquery.txt").read_text() + "\nvendor-rpm\t\n\n", "")
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and "dnf did not answer" not in r
    assert "Asked 8 of 9" in r and "2 packages no repository has" in r


def test_dnf_that_fails_is_not_answered(tool, host, fake):
    rocky(host, fake)
    host.answers[("dnf", "-C", "-q", "updateinfo", "list")] = (1, "", "Cache-only enabled but no cache\n")
    r = go(tool, host, fake)
    assert r.rc == 3 and "dnf did not answer" in r.findings["cve:not-asked"].text


PACMAN_OWNERS = "/usr/lib/systemd/systemd is owned by systemd 257-1\n"
PACMAN_RELEASE = "7.2.14-arch1-1"    # a real host's, read 2026-11-20: no known-exploited kernel entry is open at 7.2.14


def pacman_host(host, packages="openssl 3.6.5-1\nwebd 1.0-1\nmine 0.1-1\nvkvm 1.0-1\n", release=PACMAN_RELEASE):
    """A pacman host running `release`; the fake feeds hold the kernel's canary entry and its real record."""
    host.put("etc/os-release", "ID=rolling\nPRETTY_NAME=Rolling\n")
    host.answers[("uname",)] = (0, release + "\n", "")
    host.answers[("pacman", "-Q")] = (0, packages, "")
    host.answers[("pacman", "-Sl")] = (0, (HK / "tests/fixtures/cve/pacman-sl.txt").read_text(), "")
    host.answers[("pacman", "-Qm")] = (0, "mine 0.1-1\n", "")
    host.answers[("pacman", "-Qo")] = (0, PACMAN_OWNERS, "")
    host.answers[("vercmp",)] = (0, "-1\n", "")
    for name, version in (line.split() for line in packages.splitlines()):    # pacman's own records: what each is built for
        host.put("var/lib/pacman/local/%s-%s/desc" % (name, version), "%%NAME%%\n%s\n\n%%ARCH%%\nx86_64\n" % name)


def group(name, packages, cves, status="Vulnerable", severity="High", fixed=None):
    return {"name": name, "packages": packages, "status": status, "severity": severity, "affected": "1.0-1",
            "fixed": fixed, "issues": cves}


def test_pacman_uses_the_tracker(tool, host, fake):
    pacman_host(host)
    fake.tracker_doc = [group("AVG-1", ["openssl"], [A], fixed="3.6.6-1"), group("AVG-2", ["webd"], [B], status="Unknown")] + \
        fake.tracker_doc
    fake.add_kev(A)
    host.answers[("pacman", "-Qlq")] = (0, "/usr/lib/libssl.so.3\n", "")
    host.running(50, "/usr/bin/x", maps=["/usr/lib/libssl.so.3"])
    host.answers[("pacman", "-Qo")] = (0, PACMAN_OWNERS + "/usr/bin/x is owned by other 1-1\n", "")
    r = go(tool, host, fake, ["--detail"])
    assert not fake.batches()
    assert r.rc == 0 and r.findings[kev_key("openssl")].text.endswith(": openssl 3.6.5-1; fixed in 3.6.6-1")
    assert "; 1 undecided" in r.card[0] and "Asked 3 of 4" in r and "1 packages no repository has" not in r
    assert "1 package no repository has" in r and "0 known CVEs" not in r
    assert r.not_asked()[0] == "1 vendor-kvm"    # only core, extra and multilib are the tracker's


def test_pacman_tracker_severity_rates_an_exposed_program(tool, host, fake):
    pacman_host(host)
    fake.tracker_doc = [group("AVG-1", ["webd"], [A]), group("AVG-2", ["webd"], [B], severity="Low"),
                        group("AVG-3", ["webd"], [C], severity="Unknown")] + fake.tracker_doc
    host.proc(50, "/usr/sbin/webd")
    host.answers[("pacman", "-Qo")] = (0, PACMAN_OWNERS + "/usr/sbin/webd is owned by webd 1.0-1\n", "")
    host.ss = listener("0.0.0.0", 443, "webd", 50)
    r = go(tool, host, fake, ["--detail"])
    assert list(r.findings) == [net_key("webd")] and "webd: 1 unrated" in r


def test_a_pacman_that_cannot_list_its_repositories_is_not_answered_but_asks_the_tracker(tool, host, fake):
    pacman_host(host)
    host.answers[("pacman", "-Sl")] = (1, "", "error: failed\n")
    fake.tracker_doc = [group("AVG-1", ["openssl"], [A], fixed="3.6.6-1")] + fake.tracker_doc
    fake.add_kev(A)
    host.answers[("pacman", "-Qlq")] = (0, "/usr/lib/libssl.so.3\n", "")
    host.running(50, "/usr/bin/x", maps=["/usr/lib/libssl.so.3"])
    host.answers[("pacman", "-Qo")] = (0, PACMAN_OWNERS + "/usr/bin/x is owned by other 1-1\n", "")
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 3 and "pacman did not answer" in r.findings["cve:not-asked"].text
    assert kev_key("openssl") in r.findings and "Asked 4 of 4" in r    # the tracker was asked of every package
    assert r.not_asked() == ["package origins not read"] and "more not asked" not in "\n".join(r.card)


def test_a_package_the_distribution_holds_is_asked_whatever_testing_repository_lists_it_first(tool, host, fake):
    pacman_host(host)
    host.answers[("pacman", "-Sl")] = (0, "core-testing openssl 3.6.5-1 [installed]\n" + (HK / "tests/fixtures/cve/pacman-sl.txt").read_text(), "")
    r = go(tool, host, fake, ["--detail"])
    assert "Asked 3 of 4" in r and "core-testing" not in r    # nor in --detail's Not asked


# -- the running kernel of a pacman host, by the known-exploited list's kernel entries (R60) -----------------------------

def kernel_list(fake, *cves):
    """KEV holds the real kernel entries `cves` (all 37 when none is named) beside the canary, and OSV their real records
    (an entry OSV has none of, CVE-2010-3904, is its 404)."""
    entries, records = kernel_entries(), kernel_records()
    for cve in cves or sorted(records):
        if cve != KERNEL_CANARY:
            fake.kev_doc["vulnerabilities"].append(entries[cve])
        if records[cve]:
            fake.vulns[cve] = records[cve]
    fake.kev_doc["count"] = len(fake.kev_doc["vulnerabilities"])


def kernel_reads(fake):
    return [q[1][len("/v1/vulns/"):] for q in fake.requests if q[1].startswith("/v1/vulns/")]


CANARY_KEY = "cve:kev/linux:" + KERNEL_CANARY


def test_a_pacman_kernel_open_to_a_known_exploited_bug_is_a_finding_on_linux(tool, host, fake):
    pacman_host(host, release="6.19.10-arch1-1")
    r = go(tool, host, fake, ["--detail"])
    f = r.findings[CANARY_KEY]
    assert r.rc == 0 and list(r.findings) == [CANARY_KEY]
    assert (f.level, f.kind, f.group) == ("warn", "security", "cve:kev/linux")
    assert f.text == "%s known exploited (Linux Kernel): linux 6.19.10; fixed in 6.19.12" % KERNEL_CANARY
    assert "warn [cve:kev/linux] CVEs known exploited: linux" in r
    assert "1 known exploited, 1 of them running" in r and r.metrics["kev"] == 1
    assert "Running kernel 6.19.10: 1 of the 1 known-exploited kernel CVE with version data is open" in r
    assert kernel_reads(fake) == [KERNEL_CANARY] and not redhat_reads(fake)    # a pacman host asks Red Hat nothing


def test_a_pacman_kernel_past_every_fix_has_no_finding_and_its_line_counts_the_entries(tool, host, fake):
    pacman_host(host)
    kernel_list(fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and not r.findings and "none known exploited" in r
    assert ("Running kernel 7.2.14: none of the 12 known-exploited kernel CVEs with version data is open; 25 more have "
            "none and are not judged") in r
    assert sorted(kernel_reads(fake)) == sorted(kernel_records()) and kernel_reads(fake)[0] == KERNEL_CANARY
    detail = r.text.split("**The running kernel, by the known-exploited list**")[1].split("**")[0]
    assert "Upstream version 7.2.14, read off the release 7.2.14-arch1-1" in detail
    assert "Not open: CVE-2024-36971, CVE-2024-50302," in detail and "Open:" not in detail
    assert "Not judged, OSV has no record: CVE-2010-3904" in detail
    assert "Not judged, no version data the rule reads: CVE-2013-2094, " in detail and "CVE-2024-1086" in detail


def test_the_real_entries_at_6_19_10_are_exactly_the_four_nvd_names(tool, host, fake):
    """The forced outcome of the design check, on the real records: NVD's own match named the same four."""
    pacman_host(host, release="6.19.10-arch1-1")
    kernel_list(fake)
    r = go(tool, host, fake, ["--detail"])
    expected = {"CVE-2026-31431": "6.19.12", "CVE-2026-46300": "7.0.10", "CVE-2026-53266": "7.0.13", "CVE-2026-53362": "7.1.3"}
    assert set(r.findings) == {"cve:kev/linux:" + c for c in expected} and r.rc == 0
    for cve, fixed in expected.items():
        assert r.findings["cve:kev/linux:" + cve].text.endswith(": linux 6.19.10; fixed in " + fixed)
    assert "4 known exploited, 4 of them running" in r and "4 of the 12 known-exploited kernel CVEs" in r
    assert "Open: CVE-2026-31431 (fixed in 6.19.12), CVE-2026-46300 (fixed in 7.0.10)," in r


def test_a_running_kernel_no_package_owns_is_judged_by_its_release_alone(tool, host, fake):
    """An upgrade replaced the kernel before the reboot (7.2.14 installed, 6.19.10 running): the release is enough, and
    pacman is never asked about a kernel file."""
    pacman_host(host, release="6.19.10-arch1-1")
    host.answers[("pacman", "-Q")] = (0, "openssl 3.6.5-1\nlinux 7.2.14.arch1-1\n", "")
    r = go(tool, host, fake, ["--detail"])
    assert r.findings[CANARY_KEY].text.endswith(": linux 6.19.10; fixed in 6.19.12") and r.rc == 0
    assert "the running kernel" not in r
    asked = [a for c in host.calls if c[:2] == ["pacman", "-Qo"] for a in c[2:]]
    assert not [a for a in asked if "vmlinuz" in a or a.startswith("/usr/lib/modules")]


@pytest.mark.parametrize("release, before, after", [
    ("6.19.10-arch1-1", "linux 6.19.10.arch1-1", "linux 7.2.14.arch1-1"),
    ("6.12.50-1-lts", "linux-lts 6.12.50-1", "linux-lts 6.12.95-1"),    # another kind: still `linux`
    ("6.12.50-1-rpi", "linux-rpi 6.12.50-1", "linux-rpi 6.12.95-1"),    # a board's
])
def test_the_kernels_key_holds_through_an_upgrade_that_replaces_its_package(tool, host, fake, release, before, after):
    keys = []
    for installed in (before, after):
        pacman_host(host, "openssl 3.6.5-1\n%s\n" % installed, release=release)
        keys.append(set(go(tool, host, fake).findings))
    assert keys[0] == keys[1] == {CANARY_KEY}


def tracker_kernel_group(host, fake, installed="linux 6.19.10.arch1-1"):
    """The tracker's real kernel group for the canary (AVG-2908, fixed in 6.19.12-1), and the installed `linux` below
    it: its file list read, and nothing runs it."""
    host.answers[("pacman", "-Q")] = (0, "openssl 3.6.5-1\n%s\n" % installed, "")
    host.answers[("pacman", "-Sl")] = (0, (HK / "tests/fixtures/cve/pacman-sl.txt").read_text()
                                       + "core %s [installed]\n" % installed, "")
    name, version = installed.split()
    host.put("var/lib/pacman/local/%s-%s/desc" % (name, version), "%%NAME%%\n%s\n\n%%ARCH%%\nx86_64\n" % name)
    host.answers[("pacman", "-Qlq")] = (0, "/usr/lib/modules/6.19.10-arch1-1/vmlinuz\n", "")
    fake.tracker_doc = [group("AVG-2908", ["linux", "linux-lts", "linux-zen", "linux-hardened"], [KERNEL_CANARY],
                              status="Fixed", fixed="6.19.12-1")] + fake.tracker_doc


def test_the_trackers_kernel_group_counts_and_makes_no_finding_by_itself(tool, host, fake):
    pacman_host(host)
    tracker_kernel_group(host, fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and not r.findings
    assert "1 known exploited, no service runs any" in r and r.metrics["kev"] == 1
    assert "%s (Linux Kernel): linux" % KERNEL_CANARY in r.text.split("**Known exploited, no service runs it**")[1]
    assert ["vercmp", "6.19.10.arch1-1", "6.19.12-1"] in host.calls


def test_the_tracker_and_the_list_open_on_one_kernel_cve_are_one_finding(tool, host, fake):
    pacman_host(host, release="6.19.10-arch1-1")
    tracker_kernel_group(host, fake)
    r = go(tool, host, fake)
    assert list(r.findings) == [CANARY_KEY] and "1 known exploited, 1 of them running" in r
    assert r.findings[CANARY_KEY].text.endswith(": linux 6.19.10; fixed in 6.19.12")


def test_entries_with_no_record_or_no_version_data_are_counted_and_named_not_judged(tool, host, fake):
    pacman_host(host, release="6.1.0-1-lts")    # CVE-2024-1086 reaches 6.1.0 by NVD, but its record holds commits only
    kernel_list(fake, "CVE-2010-3904", "CVE-2024-1086", KERNEL_CANARY)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and set(r.findings) == {CANARY_KEY}
    assert "Running kernel 6.1.0: 1 of the 1 known-exploited kernel CVE with version data is open; 2 more have none" in r
    assert "Not judged, OSV has no record: CVE-2010-3904" in r
    assert "Not judged, no version data the rule reads: CVE-2024-1086" in r


def test_a_record_with_a_version_of_four_numbers_is_judged_and_not_counted_as_having_no_version_data(tool, host, fake):
    """OSV's record of CVE-2026-46303 (not in the fixtures) has a first range from a four-number `2.6.32` release
    to `2.6.33` (read 2026-11-28); the fourth numbers here are made up, over 255, so the leak gate reads them as versions and not as addresses."""
    pacman_host(host, release="6.19.10-arch1-1")
    kernel_list(fake, "CVE-2026-46300", KERNEL_CANARY)
    record = json.loads(json.dumps(kernel_records()[KERNEL_CANARY]))
    record["id"] = "CVE-2026-46300"
    next(a for a in record["affected"] if "package" in a)["ranges"] = [
        {"type": "ECOSYSTEM", "events": [{"introduced": "2.6.32.300"}, {"fixed": "2.6.33"}]},
        {"type": "ECOSYSTEM", "events": [{"introduced": "6.19.0"}, {"fixed": "6.19.12.300"}]}]
    fake.vulns["CVE-2026-46300"] = record
    r = go(tool, host, fake, ["--detail"])
    key = "cve:kev/linux:CVE-2026-46300"
    assert r.rc == 0 and set(r.findings) == {CANARY_KEY, key}
    assert r.findings[key].text.endswith(": linux 6.19.10; fixed in 6.19.12.300")
    assert "Running kernel 6.19.10: 2 of the 2 known-exploited kernel CVEs with version data are open" in r
    assert "no version data" not in r and "more have none" not in r


def test_one_more_not_judged_entry_reads_as_one(tool, host, fake):
    pacman_host(host)
    kernel_list(fake, "CVE-2010-3904", KERNEL_CANARY)
    r = go(tool, host, fake, ["--detail"])
    assert "none of the 1 known-exploited kernel CVE with version data is open; 1 more has none and is not judged" in r
    assert r.card[0].endswith("; 1 kernel CVE not judged")


def test_a_kernel_record_read_that_fails_stops_the_reading_and_keeps_the_hits_judged_before(tool, host, fake):
    pacman_host(host, release="6.19.10-arch1-1")
    kernel_list(fake)
    fake.replies["/v1/vulns"] = [("pass",)] + [("status", 500)] * 3    # the canary, then the next read's three tries
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 3 and r.findings["cve:not-asked"].text == "OSV did not answer (HTTP 500)"
    assert r.findings["cve:not-asked"].level == "note" and not r.metrics
    assert CANARY_KEY in r.findings and "So far: " in r and "Running kernel" not in r
    assert len(kernel_reads(fake)) == 4 and len(set(kernel_reads(fake))) == 2


@pytest.mark.parametrize("change", ["off the list", "renamed", "no ranges", "no open range", "no record"])
def test_the_kernels_canary_failing_is_not_answered_and_prints_no_verdict(tool, host, fake, change):
    pacman_host(host, release="6.19.10-arch1-1")
    kernel_list(fake)
    entries = fake.kev_doc["vulnerabilities"]
    canary = next(e for e in entries if e["cveID"] == KERNEL_CANARY)
    if change == "off the list":
        entries.remove(canary)
        fake.kev_doc["count"] = len(entries)
    elif change == "renamed":
        canary["product"] = "Linux Kernel"
    elif change == "no ranges":
        record = json.loads(json.dumps(fake.vulns[KERNEL_CANARY]))
        record["affected"] = [a for a in record["affected"] if "package" not in a]
        fake.vulns[KERNEL_CANARY] = record
    elif change == "no open range":    # still ranges the rule reads, none holding 6.19.11: every entry would read not open
        record = json.loads(json.dumps(fake.vulns[KERNEL_CANARY]))
        ranges = next(a for a in record["affected"] if "package" in a)["ranges"]
        held = [r for r in ranges if {"introduced": "6.19.0"} in r["events"] and {"fixed": "6.19.12"} in r["events"]]
        assert len(held) == 1 and len(ranges) > 1    # the real record's one range for 6.19.11, among the other branches'
        ranges.remove(held[0])
        assert cvefeeds.kernel_verdict(record, "6.19.11") == (False, ())    # the record is one the rule reads and judges
        fake.vulns[KERNEL_CANARY] = record
    else:
        del fake.vulns[KERNEL_CANARY]
    r = go(tool, host, fake, ["--detail"])
    why = "is not a kernel entry on the list" if change in ("off the list", "renamed") else \
        "record does not read as open at 6.19.11"
    assert r.rc == 3 and why in r.findings["cve:not-asked"].text
    assert "Not answered: the kernel's known-exploited records did not answer (%s" % KERNEL_CANARY in r
    assert list(r.findings) == ["cve:not-asked"] and "Running kernel" not in r
    assert kernel_reads(fake) == ([] if change in ("off the list", "renamed") else [KERNEL_CANARY])


def test_kev_not_answering_reads_no_kernel_record(tool, host, fake):
    pacman_host(host, release="6.19.10-arch1-1")
    fake.replies["/kev"] = [("status", 500)] * 3
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 3 and "KEV did not answer" in r.findings["cve:not-asked"].text
    assert kernel_reads(fake) == [] and "Running kernel" not in r and "the known-exploited list not read" in r


@pytest.mark.parametrize("release", ["7.3.0-rc4-1-mainline", "custom"])
def test_a_release_with_no_upstream_version_is_not_asked(tool, host, fake, release):
    pacman_host(host, release=release)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and r.not_asked() == ["1 vendor-kvm", "the running kernel"] and kernel_reads(fake) == []
    assert "Running kernel" not in r and "; 1 more not asked; " in r.card[0]    # vendor-kvm: in Asked's total


def test_a_pacman_uname_that_fails_is_the_running_kernel_not_answering(tool, host, fake):
    pacman_host(host)
    host.answers[("uname",)] = (1, "", "")
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 3 and "the running kernel did not answer" in r.findings["cve:not-asked"].text
    assert kernel_reads(fake) == []


def test_a_debian_host_reads_no_kernel_record_and_a_rocky_host_reads_red_hats_not_osvs(tool, host, fake):
    kernel_list(fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and kernel_reads(fake) == [] and "Running kernel" not in r and not redhat_reads(fake)
    rocky(host, fake)
    fake.requests.clear()
    r = go(tool, host, fake, ["--detail"])
    assert kernel_reads(fake) == [] and "Running kernel %s: " % ROCKY_KERNEL in r and redhat_reads(fake)


def test_an_expected_kernel_member_prints_no_finding_and_counts(tool, host, fake):
    pacman_host(host, release="6.19.10-arch1-1")
    r = go(tool, host, fake, ["expected=" + CANARY_KEY])
    assert r.rc == 0 and not r.findings and "1 expected" in r


def test_the_kernels_records_are_read_before_a_batch_that_spends_the_budget(tool, host, fake):
    pacman_host(host, release="6.19.10-arch1-1")
    docker(host, [ctr("one", pid=70)])
    host.proc(70, "/usr/sbin/app", root=host.container_root("c"))
    small = sum(len(json.dumps(doc)) for doc in (fake.kev_doc, fake.tracker_doc, fake.vulns[KERNEL_CANARY]))
    fake.replies["/v1/querybatch"] = [("raw", b" " * (1 << 20) + b"{}")] * 3
    r = go(tool, host, fake, ["--detail"], budget=small + (1 << 16))
    assert r.rc == 3 and "budget" in r.findings["cve:not-asked"].text
    assert CANARY_KEY in r.findings and "Running kernel 6.19.10: 1 of the 1" in r
    assert [q[1] for q in fake.requests][:4] == ["/kev", "/tracker", "/v1/vulns/" + KERNEL_CANARY, "/v1/querybatch"]


# -- the running kernel of a RHEL-family host, by Red Hat's record of each of the list's kernel entries ----------------

def redhat_list(fake, *cves):
    """KEV holds the real kernel entries `cves` as read 2026-12-12 (all 38 when none is named), and Red Hat their real
    records."""
    entries, records = redhat_entries(), redhat_records()
    listed = {e["cveID"] for e in fake.kev_doc["vulnerabilities"]}
    for cve in cves or sorted(records):
        if cve not in listed:
            fake.kev_doc["vulnerabilities"].append(entries[cve])
        fake.redhat_records[cve] = records[cve]
    fake.kev_doc["count"] = len(fake.kev_doc["vulnerabilities"])


def redhat_reads(fake):
    return [q[1][len("/redhat/"):].rsplit(".json", 1)[0] for q in fake.requests if q[1].startswith("/redhat/")]


def quiet_dnf(host):
    """dnf lists no notice: on 2026-12-12 the Rocky 9 host's distribution had not shipped Red Hat's fix."""
    host.answers[("dnf", "-C", "-q", "updateinfo", "list")] = (0, "", "")
    host.answers[("dnf", "-C", "-q", "updateinfo", "info")] = (0, "", "")


BUG = "CVE-2026-52910"    # the kernel bug the list added on 2026-12-09, which started this
BUG_KEY = kev_key("kernel", BUG)
BUG_TEXT = BUG + " known exploited (Linux Kernel): "
TODAY = "5.14.0-741.33.1.el9_9"    # what the Rocky 9 host ran on 2026-12-12
RHEL9 = "Red Hat Enterprise Linux 9"


def rhel9_only(record, released=(), states=()):
    """`record` (a real one) with its RHEL 9 entries, and those of its minor releases' products, replaced by `released`
    package NEVRs and `states` (package, word) pairs, each in the record's own shape."""
    fix = dict(next(e for e in record["affected_release"] if e["product_name"] == RHEL9))
    return dict(record, affected_release=[e for e in record["affected_release"] if not e["product_name"].startswith(RHEL9)]
                + [dict(fix, package=p) for p in released],
                package_state=[e for e in record.get("package_state", []) if e["product_name"] != RHEL9]
                + [{"product_name": RHEL9, "fix_state": w, "package_name": n, "cpe": "cpe:/o:redhat:enterprise_linux:9"}
                   for n, w in states])


def deferred():
    """A record built to match Red Hat's record of BUG as read on 2026-12-10 (that reading was not saved), made from the
    real one of 12-12: no RHEL 9 fix yet, its word `Fix deferred`."""
    return rhel9_only(redhat_records()[BUG], states=[("kernel", "Fix deferred")])


def kernel_detail(r):
    return r.text.split("**The running kernel, by the known-exploited list**")[1].split("**")[0]


def test_the_rocky_9_host_on_12_12_has_one_finding_naming_red_hats_fix(tool, host, fake):
    """The real list and Red Hat's real records: of the 38 kernel entries, the bug that started this is open, fixed in
    Red Hat's 741.35.1 that Rocky had not shipped; 12 are not judged, all from before RHEL 9 or with no record."""
    rocky(host, fake, kernel=TODAY)
    quiet_dnf(host)
    redhat_list(fake)
    r = go(tool, host, fake, ["--detail"])
    f = r.findings[BUG_KEY]
    assert r.rc == 0 and list(r.findings) == [BUG_KEY] and len(r.parsed.findings) == 1    # one, not a key repeated
    assert (f.level, f.kind, f.group) == ("warn", "security", "cve:kev/kernel")
    assert f.text == BUG_TEXT + "kernel-core %s; fixed in 5.14.0-741.35.1.el9_9" % TODAY
    assert "warn [cve:kev/kernel] CVEs known exploited: kernel-core" in r
    assert "; 1 known exploited, 1 of them running; " in r.card[0] and "; 12 kernel CVEs not judged" in r.card[0]
    assert ("Running kernel %s: 1 of the 26 known-exploited kernel CVEs Red Hat judges for this release is open; 12 more "
            "are not judged" % TODAY) in r
    detail = kernel_detail(r)
    assert ("kernel-core %s holds the release %s.x86_64, judged by Red Hat's records for %s" % (TODAY, TODAY, RHEL9)) in detail
    assert "- Open: %s (fixed in 5.14.0-741.35.1.el9_9)\n" % BUG in detail
    assert len(detail.split("- Not open: ")[1].split("\n")[0].split(", ")) == 15 and "CVE-2026-31431" in detail
    assert len(detail.split("- Red Hat says not affected: ")[1].split("\n")[0].split(", ")) == 10
    assert "- Not judged, Red Hat has no record: CVE-2020-0041\n" in detail
    assert len(detail.split("- Not judged, no kernel entry for this release: ")[1].split("\n")[0].split(", ")) == 11
    reads = redhat_reads(fake)
    assert reads[0] == "CVE-2024-1086" and sorted(reads) == sorted(redhat_records()) and not kernel_reads(fake)
    assert all(q[0] == "GET" and q[3] == "" for q in fake.requests if q[1].startswith("/redhat/"))    # the ID alone leaves


def test_with_red_hats_record_of_12_10_the_same_key_says_no_fix_yet_in_red_hats_word(tool, host, fake):
    rocky(host, fake, kernel=TODAY)
    quiet_dnf(host)
    redhat_list(fake)
    fake.redhat_records[BUG] = deferred()
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and list(r.findings) == [BUG_KEY] and len(r.parsed.findings) == 1
    assert r.findings[BUG_KEY].text == BUG_TEXT + "kernel-core %s; no fix yet (Red Hat: fix deferred)" % TODAY
    assert "- Open: %s (no fix yet, Red Hat: fix deferred)\n" % BUG in kernel_detail(r)
    assert "1 of the 26 known-exploited kernel CVEs Red Hat judges for this release is open" in r


@pytest.mark.parametrize("kernel", ["5.14.0-741.35.1.el9_9", "5.14.0-741.36.1.el9_9"])
def test_a_rocky_9_kernel_at_or_past_red_hats_fix_has_no_finding(tool, host, fake, kernel):
    rocky(host, fake, kernel=kernel)
    quiet_dnf(host)
    redhat_list(fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and not r.findings and "none known exploited" in r
    assert "Running kernel %s: none of the 26 known-exploited kernel CVEs Red Hat judges for this release is open" % kernel in r


DNF_CVE = "CVE-2026-52935"    # a CVE of the real dnf fixture's kernel notice RLSA-2026:86033 (kernel-core 687.59.1)


def dnf_cve_record():
    """Red Hat's record of DNF_CVE, made from BUG's real one: its RHEL 9 fix is the notice's."""
    return dict(rhel9_only(redhat_records()[BUG], ["kernel-0:5.14.0-687.59.1.el9_8"]), name=DNF_CVE)


def real_dnf(host, on=True):
    """dnf's real notices (tests/fixtures/cve), or none: the fix is installed, so dnf lists nothing."""
    for verb in ("list", "info"):
        host.answers[("dnf", "-C", "-q", "updateinfo", verb)] = (
            0, (HK / ("tests/fixtures/cve/dnf-%s.txt" % verb)).read_text() if on else "", "")


def test_dnfs_own_notice_and_red_hats_verdict_are_one_member_through_the_fix_and_the_reboot(tool, host, fake):
    """One key, `cve:kev/kernel:<ID>`, from Red Hat's fix to the reboot: before the distribution ships it (Red Hat alone),
    once it does (dnf's real notice beside Red Hat), with the fix installed and not booted (dnf lists nothing again), and
    none once the host runs it. The words name the fix once."""
    def run(kernel, installed, dnf, first=False):
        rocky(host, fake, kernel=kernel)
        others = "".join("kernel-core\t0:%s\tkernel-%s.src.rpm\n" % (v, v) for v in installed)
        qa = RPM_QA.replace(ROCKY_KERNEL, kernel)
        host.answers[("rpm", "-qa")] = (0, others + qa if first else qa + others, "")
        real_dnf(host, dnf)
        return go(tool, host, fake)
    fake.add_kev(DNF_CVE, "Linux", "Kernel")
    fake.redhat_records[DNF_CVE] = dnf_cve_record()
    key, fix = kev_key("kernel", DNF_CVE), "fixed in 5.14.0-687.59.1.el9_8"
    before, shipped = run(ROCKY_KERNEL, (), False), run(ROCKY_KERNEL, (), True)
    side_by_side = run(ROCKY_KERNEL, ("5.14.0-687.50.1.el9_8",), True)
    running_second = run(ROCKY_KERNEL, ("5.14.0-687.50.1.el9_8",), True, first=True)    # rpm lists the other kernel first
    installed, rebooted = run(ROCKY_KERNEL, ("5.14.0-687.59.1.el9_8",), False), run("5.14.0-687.59.1.el9_8", (ROCKY_KERNEL,), False)
    for r in (before, shipped, side_by_side, running_second, installed):
        assert r.rc == 0 and set(r.findings) == {key} and len(r.parsed.findings) == 1
    assert before.findings[key].text.endswith("): kernel-core %s; %s" % (ROCKY_KERNEL, fix))
    assert shipped.findings[key].text.endswith("): kernel-core %s; %s" % (ROCKY_KERNEL, fix))    # dnf's and Red Hat's one
    assert side_by_side.findings[key].text.endswith("): kernel-core %s; %s" % (ROCKY_KERNEL, fix))    # dnf's line, which has
    #   no version of its own with two kernels installed, names the running one, once
    assert running_second.findings[key].text == side_by_side.findings[key].text    # whichever kernel rpm lists first
    assert installed.findings[key].text == before.findings[key].text
    assert rebooted.rc == 0 and not rebooted.findings


def test_dnfs_notice_alone_gives_the_same_key_as_with_red_hats_verdict(tool, host, fake):
    rocky(host, fake)
    real_dnf(host)
    fake.add_kev(DNF_CVE, "Linux", "Kernel")    # Red Hat has no record of it: not judged, and dnf's notice stands alone
    alone = go(tool, host, fake, ["--detail"])
    fake.redhat_records[DNF_CVE] = dnf_cve_record()
    both = go(tool, host, fake, ["--detail"])
    assert set(alone.findings) == set(both.findings) == {kev_key("kernel", DNF_CVE)}
    assert len(alone.parsed.findings) == len(both.parsed.findings) == 1
    assert "Not judged, Red Hat has no record: %s" % DNF_CVE in alone and "Open: %s" % DNF_CVE in both


def test_a_rocky_8_kernel_is_judged_by_rhel_8s_records(tool, host, fake):
    rocky(host, fake, kernel="4.18.0-553.190.1.el8_10", release="8.10")
    quiet_dnf(host)
    redhat_list(fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and list(r.findings) == [BUG_KEY] and len(r.parsed.findings) == 1
    assert r.findings[BUG_KEY].text == BUG_TEXT + "kernel-core 4.18.0-553.190.1.el8_10; fixed in 4.18.0-553.197.1.el8_10"
    assert "judged by Red Hat's records for Red Hat Enterprise Linux 8" in r and redhat_reads(fake)[0] == "CVE-2024-1086"


def test_an_alma_10_kernel_with_red_hats_affected_and_no_fix_is_a_finding_in_its_word(tool, host, fake):
    """RHEL 10's record of the bug has no fix and says `Affected`: the user's "affected, no fix yet"."""
    rocky(host, fake, kernel="6.12.0-211.40.1.el10_2")
    host.put("etc/os-release", 'ID="almalinux"\nVERSION_ID="10.2"\nID_LIKE="rhel centos fedora"\nPRETTY_NAME="AlmaLinux 10.2"\n')
    quiet_dnf(host)
    redhat_list(fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and set(r.findings) == {BUG_KEY, kev_key("kernel", "CVE-2025-39964"), kev_key("kernel", "CVE-2026-53266")}
    assert r.findings[BUG_KEY].text == BUG_TEXT + "kernel-core 6.12.0-211.40.1.el10_2; no fix yet (Red Hat: affected)"
    assert r.findings[kev_key("kernel", "CVE-2026-53266")].text.endswith("; fixed in 6.12.0-211.59.1.el10_2")
    assert redhat_reads(fake)[0] == "CVE-2026-31431"    # RHEL 10's canary


def test_red_hat_not_answering_is_exit_3_and_keeps_the_hits_judged_before(tool, host, fake):
    rocky(host, fake, kernel=TODAY)
    quiet_dnf(host)
    redhat_list(fake, BUG, "CVE-2026-53362")    # read after the canary and CVE-2026-31431, in that order
    fake.replies["/redhat"] = [("pass",)] * 3 + [("status", 500)] * 3
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 3 and r.findings["cve:not-asked"].text == "Red Hat did not answer (HTTP 500)"
    assert r.findings["cve:not-asked"].level == "note" and "Not answered: Red Hat did not answer (HTTP 500)" in r.card
    assert BUG_KEY in r.findings and "Running kernel" not in r and not r.metrics
    assert redhat_reads(fake) == ["CVE-2024-1086", "CVE-2026-31431", BUG] + ["CVE-2026-53362"] * 3


@pytest.mark.parametrize("change", ["off the list", "renamed", "no record", "no fix listed", "another fix", "a state"])
def test_red_hats_kernel_canary_failing_is_not_answered_and_prints_no_verdict(tool, host, fake, change):
    rocky(host, fake, kernel=TODAY)
    quiet_dnf(host)
    redhat_list(fake)
    entries, canary = fake.kev_doc["vulnerabilities"], "CVE-2024-1086"
    real = redhat_records()[canary]
    if change == "off the list":
        entries[:] = [e for e in entries if e["cveID"] != canary]
        fake.kev_doc["count"] = len(entries)
    elif change == "renamed":
        next(e for e in entries if e["cveID"] == canary)["product"] = "Linux Kernel"
    elif change == "no record":
        del fake.redhat_records[canary]
    elif change == "no fix listed":
        fake.redhat_records[canary] = rhel9_only(real)
    elif change == "another fix":
        fake.redhat_records[canary] = rhel9_only(real, ["kernel-0:5.14.0-427.13.2.el9_4"])
    else:
        fake.redhat_records[canary] = rhel9_only(real, states=[("kernel", "Affected")])
    r = go(tool, host, fake, ["--detail"])
    why = " is not a kernel entry on the list" if change in ("off the list", "renamed") else \
        "'s record does not list the kernel fix 5.14.0-427.13.1.el9_4 for Red Hat Enterprise Linux 9"
    assert r.rc == 3 and "Not answered: Red Hat's kernel records did not answer (%s%s)" % (canary, why) in r.card
    assert list(r.findings) == ["cve:not-asked"] and "Running kernel" not in r
    assert redhat_reads(fake) == ([] if change in ("off the list", "renamed") else [canary])


def test_each_reason_red_hat_can_not_tell_is_named_and_counted(tool, host, fake):
    rocky(host, fake, kernel=TODAY)
    quiet_dnf(host)
    real = redhat_records()[BUG]
    odd = {"CVE-2026-1002": rhel9_only(real, states=[("kernel", "Fixed")]),    # a word we don't know, and no fix above
           "CVE-2026-1003": rhel9_only(real, ["kernel-1:5.14.0-741.35.1.el9_9"]),
           "CVE-2026-1004": dict(real, affected_release=real["affected_release"] + [{"product_name": RHEL9, "package": 9}]),
           "CVE-2026-1005": rhel9_only(real, ["kernel-5.14.0-741.35.1.el9_9"]),    # no epoch: dnf's spelling isn't known
           #   (it was skipped, so a `Not affected` beside it read clear)
           "CVE-2026-1006": rhel9_only(real, ["kernel-5.14.0-741.35.1.el9_9"], [("kernel", "Not affected")]),
           "CVE-2026-1007": rhel9_only(real, ["kernel-0:5.14.0-687.5.3.el9_8"], [("kernel", "Fixed")])}    # unknown word and
    #   the other stream's fix below the host: nothing says open
    for cve, record in odd.items():
        fake.add_kev(cve, "Linux", "Kernel")
        fake.redhat_records[cve] = dict(record, name=cve)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and not r.findings and "; 6 kernel CVEs not judged" in r.card[0]
    detail = kernel_detail(r)
    assert "- Not judged, a state not known: CVE-2026-1002, CVE-2026-1007\n" in detail
    assert "- Not judged, a fix whose version isn't read: CVE-2026-1003, CVE-2026-1005, CVE-2026-1006\n" in detail
    assert "- Not judged, an entry of an unknown shape: CVE-2026-1004\n" in detail
    assert "entries that disagree" not in detail


def test_a_kernel_red_hat_does_not_build_is_not_asked(tool, host, fake):
    """A kernel built from another source (ELRepo's kernel-ml) is no version of Red Hat's `kernel`: Not asked."""
    rocky(host, fake)
    redhat_list(fake)
    host.answers[("rpm", "-qf", "--qf", hkinv.RPM_FORMAT)] = (
        0, "kernel-ml-core\t0:6.12.1-1.el9.elrepo\tkernel-ml-6.12.1-1.el9.elrepo.src.rpm\n", "")
    host.answers[("rpm", "-qf")] = (0, RPM_OWNERS.replace("kernel-core", "kernel-ml-core"), "")
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and "the running kernel" in r.not_asked() and not redhat_reads(fake) and "Running kernel" not in r


def test_a_rhel_release_with_no_canary_is_not_asked(tool, host, fake):
    rocky(host, fake, kernel="3.10.0-1160.119.1.el7")    # a RHEL 7.9 kernel (Red Hat's RHBA-2024:3589)
    host.put("etc/os-release", 'ID="rhel"\nVERSION_ID="7.9"\nID_LIKE="fedora"\n')    # no canary for 7
    redhat_list(fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and "the running kernel" in r.not_asked() and not redhat_reads(fake) and "Running kernel" not in r
    assert not [c for c in host.calls if c[:2] == ["rpm", "--eval"]]


# Each row's kernel is of its distribution's shape: Stream's and a Kitten's are `<n>.el<major>` (no z-stream triple; the
# build numbers are stand-ins), CentOS Linux 8.5's own is `4.18.0-348.el8`. The last three VERSION_IDs are synthetic: Rocky
# never writes them, they are the rule's edge, on a Rocky 9 kernel.
@pytest.mark.parametrize("os_release, kernel", [
    ('NAME="CentOS Stream"\nID="centos"\nID_LIKE="rhel fedora"\nVERSION_ID="9"\nPLATFORM_ID="platform:el9"\n'
     'PRETTY_NAME="CentOS Stream 9"\n', "5.14.0-760.el9"),
    ('NAME="CentOS Stream"\nID="centos"\nID_LIKE="rhel fedora"\nVERSION_ID="10"\nPLATFORM_ID="platform:el10"\n'
     'PRETTY_NAME="CentOS Stream 10"\n', "6.12.0-211.el10"),
    ('NAME="AlmaLinux"\nID="almalinux"\nID_LIKE="rhel centos fedora"\nVERSION_ID="10"\n', "6.12.0-124.el10"),    # Kitten-like
    ('NAME="CentOS Linux"\nID="centos"\nID_LIKE="rhel fedora"\nVERSION_ID="8"\n', "4.18.0-348.el8"),
    ('ID=rocky\nVERSION_ID=\nID_LIKE="rhel centos fedora"\n', ROCKY_KERNEL),
    ('ID=rocky\nVERSION_ID="9.x"\nID_LIKE="rhel centos fedora"\n', ROCKY_KERNEL),
    ('ID=rocky\nVERSION_ID="9.3.1"\nID_LIKE="rhel centos fedora"\n', ROCKY_KERNEL)])
def test_a_host_with_no_minor_release_is_judged_by_nothing_of_red_hats_and_names_its_kernel_not_asked(tool, host, fake, os_release, kernel):
    """A major release with no minor (CentOS Stream's, a Kitten's) has kernels numbered apart from RHEL's z-stream builds:
    RHEL's fixes say nothing true of them. The rule is the VERSION_ID, whatever the ID."""
    rocky(host, fake, kernel=kernel)
    host.put("etc/os-release", os_release)
    quiet_dnf(host)
    redhat_list(fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and not r.findings and "the running kernel" in r.not_asked() and "; 1 more not asked; " in r.card[0]
    assert not redhat_reads(fake) and "Running kernel" not in r
    assert not [c for c in host.calls if c[:2] == ["rpm", "--eval"] or c[:4] == ["rpm", "-qf", "--qf", hkinv.RPM_FORMAT]]


# Oracle Linux 9's os-release as Oracle-like: `ID="ol"`, `ID_LIKE="fedora"` and the keys after a third-party capture of an
# Oracle Linux 9.1 image's (docker.ecosyste.ms, read 2026-12-13), with 9.6's number, not read from Oracle's own
# documentation; the kernels are Oracle's own 9.6 image page's (docs.oracle.com/iaas/images/oracle-linux-9x)
ORACLE_LIKE = ('NAME="Oracle Linux Server"\nVERSION="9.6"\nID="ol"\nID_LIKE="fedora"\nVARIANT="Server"\nVARIANT_ID="server"\n'
               'VERSION_ID="9.6"\nPLATFORM_ID="platform:el9"\nPRETTY_NAME="Oracle Linux Server 9.6"\n')


# UEK 8 is Oracle's default kernel; RHCK is its build of Red Hat's, whose `el9_6` tag is one Red Hat's 9.6 stream uses
@pytest.mark.parametrize("kernel, package, source", [
    ("6.12.0-103.40.4.2.el9uek", "kernel-uek-core", "kernel-uek"), ("5.14.0-570.39.1.0.1.el9_6", "kernel-core", "kernel")])
def test_an_oracle_like_host_has_a_minor_release_but_is_no_rhel_family_host(tool, host, fake, kernel, package, source):
    """`VERSION_ID` `9.6` is `<major>.<minor>`, but `ID="ol"` with `ID_LIKE="fedora"` names no `rhel`: Red Hat's records
    say nothing of Oracle's kernels, so no record is read and the running kernel is named in Not asked."""
    rocky(host, fake, kernel=kernel)
    host.put("etc/os-release", ORACLE_LIKE)
    row = "%s\t0:%s\t%s-%s.src.rpm\n" % (package, kernel, source, kernel)
    host.answers[("rpm", "-qa")] = (0, RPM_QA.replace("kernel-core\t0:%s\tkernel-%s.src.rpm\n" % (ROCKY_KERNEL, ROCKY_KERNEL), row), "")
    host.answers[("rpm", "-qf", "--qf", hkinv.RPM_FORMAT)] = (0, row, "")
    host.answers[("rpm", "-qf")] = (0, RPM_OWNERS.replace(ROCKY_KERNEL, kernel).replace("kernel-core", package), "")
    quiet_dnf(host)
    redhat_list(fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and not r.findings and "the running kernel" in r.not_asked() and "; 1 more not asked; " in r.card[0]
    assert not redhat_reads(fake) and "Running kernel" not in r
    assert not [c for c in host.calls if c[:2] == ["rpm", "--eval"] or c[:4] == ["rpm", "-qf", "--qf", hkinv.RPM_FORMAT]]


def rhel_9(minor):
    """RHEL 9.<minor>'s os-release in the shape Red Hat's documentation gives (https://access.redhat.com/solutions/6973382,
    9.0): `ID=rhel` with `ID_LIKE=fedora`, no `rhel` in ID_LIKE."""
    return ('NAME="Red Hat Enterprise Linux"\nVERSION="9.%s (Plow)"\nID="rhel"\nID_LIKE="fedora"\nVERSION_ID="9.%s"\n'
            'PLATFORM_ID="platform:el9"\nPRETTY_NAME="Red Hat Enterprise Linux 9.%s (Plow)"\n' % (minor, minor, minor))


def test_a_rhel_host_with_its_own_os_release_is_judged_as_the_rocky_9_host_is(tool, host, fake):
    """Real RHEL's os-release has `ID=rhel` and `ID_LIKE=fedora` (Red Hat's own KB, 2026-12-12): no `rhel` in ID_LIKE."""
    rocky(host, fake, kernel=TODAY)
    host.put("etc/os-release", rhel_9(9))
    quiet_dnf(host)
    redhat_list(fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and list(r.findings) == [BUG_KEY] and len(r.parsed.findings) == 1
    assert r.findings[BUG_KEY].text == BUG_TEXT + "kernel-core %s; fixed in 5.14.0-741.35.1.el9_9" % TODAY
    assert redhat_reads(fake)[0] == "CVE-2024-1086"


@pytest.mark.parametrize("os_release", ['ID="almalinux"\nVERSION_ID="9.9"\nID_LIKE="rhel centos fedora"\n',
                                        'ID="rocky"\nVERSION_ID="9.9"\nID_LIKE="rhel centos fedora"\n'])
def test_alma_and_rocky_are_the_same_host_to_red_hat(tool, host, fake, os_release):
    rocky(host, fake, kernel=TODAY)
    host.put("etc/os-release", os_release)
    quiet_dnf(host)
    redhat_list(fake)
    r = go(tool, host, fake)
    assert r.rc == 0 and list(r.findings) == [BUG_KEY] and len(r.parsed.findings) == 1


def test_red_hats_reads_come_before_a_batch_that_spends_the_budget(tool, host, fake):
    """The twin of the pacman host's: the kernel's records are asked before the OSV batch, so a budget it spends can't
    take them."""
    rocky(host, fake, kernel=TODAY)
    quiet_dnf(host)
    redhat_list(fake)
    docker(host, [ctr("webapp", pid=70)])
    kept(host, "c70", 70)
    libc_on_kev(fake)
    small = sum(len(json.dumps(doc)) for doc in [fake.kev_doc] + list(fake.redhat_records.values()))
    fake.replies["/v1/querybatch"] = [("raw", b" " * (1 << 20) + b"{}")] * 3
    r = go(tool, host, fake, ["--detail"], budget=small + (1 << 16))
    assert r.rc == 3 and "budget" in r.findings["cve:not-asked"].text
    assert BUG_KEY in r.findings and "Running kernel %s: 1 of the 26" % TODAY in r
    paths = [q[1] for q in fake.requests]
    assert paths[0] == "/kev" and len(redhat_reads(fake)) == 38
    assert max(i for i, p in enumerate(paths) if p.startswith("/redhat/")) < paths.index("/v1/querybatch")


@pytest.mark.parametrize("version", ['5.14.0-741.33.1"x', "5.14.0-741.33.1.el9_9'; os.exit()", "5.14.0-741.%{x}.el9_9",
                                     "5.14.0-741.33.1}.el9_9"])
def test_a_version_rpm_names_with_a_character_it_has_none_of_never_reaches_rpms_command(tool, host, fake, version):
    """rpm's record is outside text, and the version goes into a Lua command: one with a quote, a `%` or a `}` is the
    running kernel Not asked, with no compare and no read of Red Hat's."""
    rocky(host, fake, kernel=TODAY)
    redhat_list(fake)
    host.answers[("rpm", "-qf", "--qf", hkinv.RPM_FORMAT)] = (0, "kernel-core\t0:%s\tkernel-%s.src.rpm\n" % (version, version), "")
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and "the running kernel" in r.not_asked() and "Running kernel" not in r
    assert not [c for c in host.calls if c[:2] == ["rpm", "--eval"]] and not redhat_reads(fake)


def test_a_host_past_its_own_streams_fix_is_not_open_though_another_streams_is_above_it(tool, host, fake):
    """CVE-2026-31431's RHEL 9 record lists `5.14.0-611.54.1.el9_7` and `5.14.0-687.5.3.el9_8`: an el9_7 host at its own
    stream's fix has it, and between the two an el9_8 host has not."""
    for kernel, fixed in [("5.14.0-611.55.1.el9_7", None), ("5.14.0-611.54.1.el9_7", None),
                          ("5.14.0-611.54.0.el9_7", "5.14.0-611.54.1.el9_7"), ("5.14.0-687.4.1.el9_8", "5.14.0-687.5.3.el9_8"),
                          ("5.14.0-687.5.3.el9_8", None), ("5.14.0-741.33.1.el9_9", None)]:
        rocky(host, fake, kernel=kernel)
        quiet_dnf(host)
        redhat_list(fake, "CVE-2026-31431")
        r = go(tool, host, fake, ["--detail"])
        key = kev_key("kernel", "CVE-2026-31431")
        assert r.rc == 0 and len(r.parsed.findings) == (1 if fixed else 0), kernel
        if fixed:
            assert r.findings[key].text == "CVE-2026-31431 known exploited (Linux Kernel): kernel-core %s; fixed in %s" % (
                kernel, fixed)
        assert ("Running kernel %s: none of the 2 known-exploited kernel CVEs Red Hat judges for this release is open" % kernel
                in r) == (not fixed)


@pytest.mark.parametrize("word, said", [
    ("Affected", "no fix yet (Red Hat: affected)"), ("Fix deferred", "no fix yet (Red Hat: fix deferred)"),
    ("Under investigation", "no fix yet (Red Hat: under investigation)"),
    ("Will not fix", "no fix (Red Hat: will not fix)"), ("Out of support scope", "no fix (Red Hat: out of support scope)")])
def test_a_host_on_a_stream_with_no_fix_listed_and_a_word_that_says_it_stands_is_open_in_that_word(tool, host, fake, word, said):
    """The el9_9 host, with only an el9_8 fix listed (below it) and the base product's word: open, not fixed by
    another stream's build. `Will not fix` and `Out of support scope` rule a fix out, so they don't say `yet`."""
    rocky(host, fake, kernel=TODAY)
    quiet_dnf(host)
    redhat_list(fake)
    fake.redhat_records[BUG] = rhel9_only(redhat_records()[BUG], ["kernel-0:5.14.0-687.5.3.el9_8"], [("kernel", word)])
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and list(r.findings) == [BUG_KEY] and len(r.parsed.findings) == 1
    assert r.findings[BUG_KEY].text == BUG_TEXT + "kernel-core %s; %s" % (TODAY, said)
    assert "- Open: %s (%s)\n" % (BUG, said.split(" (")[0] + ", " + said.split("(")[1][:-1]) in kernel_detail(r)


def test_two_words_that_say_it_stands_are_both_named(tool, host, fake):
    rocky(host, fake, kernel=TODAY)
    quiet_dnf(host)
    redhat_list(fake)
    fake.redhat_records[BUG] = rhel9_only(redhat_records()[BUG], states=[("kernel", "Will not fix"), ("kernel", "Affected")])
    text = go(tool, host, fake).findings[BUG_KEY].text
    assert text == BUG_TEXT + "kernel-core %s; no fix (Red Hat: affected, will not fix)" % TODAY


def test_not_affected_beside_a_fix_is_judged_by_the_fix(tool, host, fake):
    """Red Hat's `Not affected` on the base product beside a fix: not a clear on its own. Past the fix: not open; below
    it: open."""
    for kernel, opened in [("5.14.0-687.5.3.el9_8", False), ("5.14.0-687.4.1.el9_8", True)]:
        rocky(host, fake, kernel=kernel)
        quiet_dnf(host)
        redhat_list(fake, BUG)
        fake.redhat_records[BUG] = rhel9_only(redhat_records()[BUG], ["kernel-0:5.14.0-687.5.3.el9_8"], [("kernel", "Not affected")])
        r = go(tool, host, fake, ["--detail"])
        assert (BUG_KEY in r.findings) is opened and "Red Hat says not affected: %s" % BUG not in r
        assert r.rc == 0 and len(r.parsed.findings) == len(r.findings) == (2 if opened else 0)    # not a key repeated; the
        #   list's other fake entry, the pacman canary (CVE-2026-31431), is open for the el9_8 host below its fix too
        assert set(r.findings) == ({BUG_KEY, kev_key("kernel", "CVE-2026-31431")} if opened else set())
        if not opened:
            assert BUG in kernel_detail(r).split("- Not open: ")[1].split("\n")[0]


@pytest.mark.parametrize("kernel", ["5.14.0-570.142.1.el9_6", "5.14.0-570.143.1.el9_6", "5.14.0-570.150.1.el9_6"])
def test_an_extended_support_host_reads_open_against_the_main_releases_build(tool, host, fake, kernel):
    """The known limitation, pinned (the user's pick, 2026-12-13, "Main product only (Recommended)"). CVE-2025-39964 lists
    `5.14.0-570.143.1.el9_6` under `Red Hat Enterprise Linux 9.6 Extended Update Support` and `5.14.0-687.50.1.el9_8` under
    the base product: only the base product is read, so a host on the el9_6 stream at or past its own stream's fix reads
    open, naming the main release's build."""
    rocky(host, fake, kernel=kernel, release="9.6")
    quiet_dnf(host)
    redhat_list(fake, "CVE-2025-39964")
    r = go(tool, host, fake, ["--detail"])
    key = kev_key("kernel", "CVE-2025-39964")
    assert r.rc == 0 and sorted(r.findings) == sorted([key, kev_key("kernel", "CVE-2026-31431")]) and len(r.parsed.findings) == 2
    assert r.findings[key].text.endswith("kernel-core %s; fixed in 5.14.0-687.50.1.el9_8" % kernel)    # (the list's other fake
    #   entry, CVE-2026-31431, lists no fix of this stream either: open for the same host, naming el9_8's)


def test_a_rocky_9_host_on_the_el9_8_stream_is_named_the_build_rocky_ships(tool, host, fake):
    """CVE-2026-52910's record lists `5.14.0-741.35.1.el9_9` under the base product and `5.14.0-687.75.1.el9_8` (el9_8's
    extended-support build, which Rocky never ships) under `Red Hat Enterprise Linux 9.8 Extended Update Support`. A Rocky
    9 host on 9.9's kernel installed and not booted, still running 5.14.0-687.60.1.el9_8, reads the build the reboot
    brings."""
    rocky(host, fake, kernel="5.14.0-687.60.1.el9_8")
    host.answers[("rpm", "-qa")] = (0, host.answers[("rpm", "-qa")][1] + "kernel-core\t0:%s\tkernel-%s.src.rpm\n" % (TODAY, TODAY), "")
    #   9.9's kernel, installed beside the running one
    quiet_dnf(host)
    redhat_list(fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and len(r.parsed.findings) == len(r.findings) and BUG_KEY in r.findings
    assert r.findings[BUG_KEY].text == BUG_TEXT + "kernel-core 5.14.0-687.60.1.el9_8; fixed in 5.14.0-741.35.1.el9_9"
    assert "687.75.1.el9_8" not in r


def test_a_rhel_9_8_host_reads_the_main_product_alone_though_its_id_is_rhel(tool, host, fake):
    """The same record on `ID=rhel`, RHEL 9.8 itself on 5.14.0-687.60.1.el9_8: the main product's build, not the 9.8
    extended-support build `5.14.0-687.75.1.el9_8`. The known limitation, pinned (the user's pick, 2026-12-13, "Main
    product only (Recommended)"): no branch on `ID=rhel` reads the extended-support products."""
    rocky(host, fake, kernel="5.14.0-687.60.1.el9_8")
    host.put("etc/os-release", rhel_9(8))
    quiet_dnf(host)
    redhat_list(fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and list(r.findings) == [BUG_KEY] and len(r.parsed.findings) == 1
    assert r.findings[BUG_KEY].text == BUG_TEXT + "kernel-core 5.14.0-687.60.1.el9_8; fixed in 5.14.0-741.35.1.el9_9"
    assert "687.75.1" not in r


def test_a_base_product_with_no_fix_yet_is_no_fix_yet_whatever_extended_support_lists(tool, host, fake):
    """Red Hat's `Fix deferred` for the base product beside a fix under `Red Hat Enterprise Linux 9.8 Extended Update
    Support`: "no fix yet", the user's "affected, no fix yet", not "fixed in" a build Rocky doesn't ship."""
    rocky(host, fake, kernel="5.14.0-687.60.1.el9_8")
    quiet_dnf(host)
    redhat_list(fake)
    record = deferred()
    eus = dict(next(e for e in redhat_records()[BUG]["affected_release"] if e["product_name"] == RHEL9 + ".8 Extended Update Support"))
    fake.redhat_records[BUG] = dict(record, affected_release=record["affected_release"] + [eus])
    assert eus["package"] == "kernel-0:5.14.0-687.75.1.el9_8"
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and r.findings[BUG_KEY].text == BUG_TEXT + "kernel-core 5.14.0-687.60.1.el9_8; no fix yet (Red Hat: fix deferred)"
    assert len(r.parsed.findings) == len(r.findings) and "687.75.1.el9_8" not in r


def test_an_old_rhel_9_kernel_shows_the_canary_as_open(tool, host, fake):
    """CVE-2024-1086's fix for RHEL 9 is `5.14.0-427.13.1.el9_4`: a kernel below it, on a stream of none of its fixes'
    tags, is open for the newest. The list holds the pacman canary too (CVE-2026-31431), open for the same host."""
    rocky(host, fake, kernel="5.14.0-362.8.1.el9_3", release="9.3")
    quiet_dnf(host)
    r = go(tool, host, fake, ["--detail"])
    keys = [kev_key("kernel", "CVE-2024-1086"), kev_key("kernel", "CVE-2026-31431")]
    assert r.rc == 0 and sorted(r.findings) == sorted(keys) and len(r.parsed.findings) == 2
    assert r.findings[keys[0]].text == ("CVE-2024-1086 known exploited (Linux Kernel): kernel-core 5.14.0-362.8.1.el9_3; "
                                        "fixed in 5.14.0-427.13.1.el9_4")
    assert r.findings[keys[1]].text.endswith("kernel-core 5.14.0-362.8.1.el9_3; fixed in 5.14.0-687.5.3.el9_8")
    assert "Running kernel 5.14.0-362.8.1.el9_3: 2 of the 2 known-exploited kernel CVEs Red Hat judges for this release are open" in r


def test_a_fedora_host_asks_red_hat_nothing_and_names_its_kernel_not_asked(tool, host, fake):
    """Not RHEL-family: Red Hat's records say nothing of Fedora's kernels, so the running kernel is named in Not asked and
    the card never reads as if it had been checked against the known-exploited list."""
    rocky(host, fake, kernel="6.17.1-300.fc43")    # a Fedora 43 kernel; the rows beside it are the Rocky fixture's
    host.put("etc/os-release", 'ID=fedora\nVERSION_ID=43\nPRETTY_NAME="Fedora Linux 43"\n')
    redhat_list(fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and not redhat_reads(fake) and "Running kernel" not in r and "the running kernel" in r.not_asked()
    assert not [c for c in host.calls if c[:4] == ["rpm", "-qf", "--qf", hkinv.RPM_FORMAT] or c[:2] == ["rpm", "--eval"]]


def test_rpm_that_cannot_compare_is_not_answered(tool, host, fake):
    rocky(host, fake, kernel=TODAY)
    host.answers[("rpm", "--eval")] = (1, "", "error: lua script failed")
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 3 and "Not answered: rpm did not answer (its version compare failed)" in r
    assert "Running kernel" not in r and list(r.findings) == ["cve:not-asked"]


def test_each_pair_is_compared_once_with_version_and_release_apart(tool, host, fake):
    rocky(host, fake, kernel=TODAY)
    quiet_dnf(host)
    redhat_list(fake)
    go(tool, host, fake)
    asked = [c[2] for c in host.calls if c[:2] == ["rpm", "--eval"]]
    assert len(asked) == len(set(asked)) == 16    # the host against each fix Red Hat lists for RHEL 9's base product that
    #   its own stream's doesn't settle (none among the fixes), once: CVE-2024-50302 and CVE-2024-53197 share some
    assert ('%{lua: local c = rpm.vercmp("5.14.0", "5.14.0") if c == 0 then c = rpm.vercmp("741.33.1.el9_9", '
            '"741.35.1.el9_9") end print(c)}') in asked


def test_rpm_that_cannot_name_the_kernels_package_is_the_running_kernel_not_answering(tool, host, fake):
    rocky(host, fake)
    host.answers[("rpm", "-qf", "--qf", hkinv.RPM_FORMAT)] = (1, "", "error: rpmdb open failed")
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 3 and "the running kernel did not answer (rpm's record of its package not read)" in r
    assert not redhat_reads(fake)


def test_an_expected_rhel_kernel_member_prints_no_finding_and_counts(tool, host, fake):
    rocky(host, fake, kernel=TODAY)
    quiet_dnf(host)
    redhat_list(fake, BUG)
    r = go(tool, host, fake, ["expected=" + BUG_KEY])
    assert r.rc == 0 and not r.findings and "1 expected" in r


def test_vercmp_that_fails_is_the_tracker_not_answering(tool, host, fake):
    pacman_host(host)
    host.answers[("vercmp",)] = (127, "", "not found")
    fake.tracker_doc = [group("AVG-1", ["openssl"], [A], fixed="3.6.6-1")] + fake.tracker_doc
    r = go(tool, host, fake)
    assert r.rc == 3 and "the tracker did not answer" in r.findings["cve:not-asked"].text


def test_a_tracker_group_with_no_fixed_key_is_exit_3_with_a_note_not_a_crash(tool, host, fake):
    pacman_host(host)
    bare = group("AVG-1", ["openssl"], [A], fixed="3.6.6-1")
    del bare["fixed"]
    fake.tracker_doc = [bare] + fake.tracker_doc
    r = go(tool, host, fake)
    assert r.rc == 3 and "the tracker did not answer" in r.findings["cve:not-asked"].text


def test_not_covered_origins_are_not_asked_and_labelled(tool, host, fake):
    for n in range(3):
        host.package("vendor-%d" % n, "1.0", "VendorA")
    host.package("other", "2.0", "VendorB")
    r = go(tool, host, fake, ["--detail"])
    assert r.not_asked()[:2] == ["3 VendorA", "1 VendorB"]
    assert not {q for q in asked(fake) if q[1].startswith("vendor")}
    assert "Asked 3 of 7" in r


def test_many_origins_are_each_named_in_the_detail(tool, host, fake):
    """The card's Not asked line summed what passed eight as "N others"; it moved to --detail, which names each."""
    for n in range(12):
        host.package("v%d" % n, "1.0", "Vendor%d" % n)
    r = go(tool, host, fake, ["--detail"])
    assert {"1 Vendor%d" % n for n in range(12)} <= set(r.not_asked()) and "others" not in r.detail


def test_a_package_whose_origin_was_not_said_is_not_asked(tool, host, fake):
    host.package("odd", "1.0", "Debian")
    real = host.policy_names
    host.policy_names = lambda: real().replace("odd:\n", "odd-renamed:\n")
    r = go(tool, host, fake, ["--detail"])
    assert "1 origin not known" in r and not {q for q in asked(fake) if q[1] == "odd"}


def test_package_origins_that_do_not_answer_are_exit_3(tool, host, fake):
    host.answers[("apt-cache", "policy")] = (100, "", "E: broken\n")
    r = go(tool, host, fake)
    assert r.rc == 3 and "package origins did not answer" in r.findings["cve:not-asked"].text


def test_package_in_no_repository_is_a_detail_line(tool, host, fake):
    host.package("oldlib", "1.0-1", "")
    hit(fake, record("DEBIAN-" + A, name="oldlib"), record("DEBIAN-" + B, name="oldlib"), name="oldlib", version="1.0-1")
    r = go(tool, host, fake, ["--detail"])
    assert (DEBIAN, "oldlib", "1.0-1") in asked(fake)
    assert "1 package no repository has, with 2 known CVEs" in r


def test_a_go_program_asks_its_module_and_stdlib(tool, host, fake, tmp_path):
    go_program(host, fake, tmp_path, record("GO-2026-1", eco="Go", name="example.com/tool", aliases=[A], vector=HIGH))
    r = go(tool, host, fake, ["--detail"])
    assert ("Go", "example.com/tool", "1.2.3") in asked(fake) and ("Go", "stdlib", "1.26.10") in asked(fake)
    assert "server (exposed tcp/41700)" in r.findings[net_key("program/server")].text
    assert "Go dependencies" in r


def test_a_go_program_a_terminal_started_is_asked_and_does_not_run(tool, host, fake, tmp_path):
    go_program(host, fake, tmp_path, record("GO-2026-1", eco="Go", name="example.com/tool", aliases=[A], vector=HIGH))
    fake.add_kev(A)
    host.ss = ""
    stat = host.root / "proc/80/stat"
    stat.write_text("80 (server) S 1 1 1 34825 %s\n" % " ".join(["1"] * 15))
    r = go(tool, host, fake)
    assert ("Go", "example.com/tool", "1.2.3") in asked(fake) and not r.of("kev", A)
    stat.write_text("80 (server) S 1 1 1 0 %s\n" % " ".join(["1"] * 15))
    assert kev_key("program/server") in go(tool, host, fake).findings


def test_a_go_program_counts_by_any_process_and_names_only_what_serves(tool, host, fake, tmp_path):
    go_program(host, fake, tmp_path, record("GO-2026-1", eco="Go", name="example.com/tool", aliases=[A], vector=HIGH))
    fake.add_kev(A)
    host.ss = ""
    stat = host.root / "proc/80/stat"
    stat.write_text("80 (server) S 1 1 1 34825 %s\n" % " ".join(["1"] * 15))
    host.running(81, "/opt/tool/server")
    assert kev_key("program/server") in go(tool, host, fake).findings    # a second process of the exe serves
    other = host.put("opt/tool/aaa-lsp")
    other.write_bytes((host.root / "opt/tool/server").read_bytes())
    host.running(82, "/opt/tool/aaa-lsp", tty=34825)
    r = go(tool, host, fake)
    assert r.of("kev", A) == {kev_key("program/server")}    # `aaa-lsp`, a terminal's process, is no carrier of it
    assert "aaa-lsp" not in r.findings[kev_key("program/server")].text


@pytest.mark.parametrize("version, sent", [("v0.72.0", "0.72.0"), ("v2.1.0+incompatible", "2.1.0+incompatible"),
                                           ("(devel)", None), ("v0.0.0-20240101000000-abcdefabcdef", None),
                                           ("v1.2.4-0.20240101000000-abcdefabcdef", None), ("", None)])
def test_go_module_versions(tool, version, sent):
    assert tool.go_version(version) == sent


@pytest.mark.parametrize("go, sent", [("go1.26.10", "1.26.10"), ("go1.20", "1.20.0"), ("go1.23rc1", None)])
def test_go_stdlib_versions(tool, go, sent):
    assert tool.stdlib_version(go) == sent


def test_a_language_tool_a_terminal_started_does_not_run(tool, host, fake):
    uv_tool(host, "root", "sample-tool", "2.3.4")
    hit(fake, record("PYSEC-2026-1", eco="PyPI", name="sample-tool", aliases=[A], vector=HIGH), name="sample-tool",
        version="2.3.4", eco="PyPI")
    host.running(50, "/usr/bin/python3.13", "python3", argv=["python3", "/usr/local/bin/sample-tool"], tty=34825)
    fake.add_kev(A)
    assert not go(tool, host, fake).of("kev", A)


def test_a_tool_of_a_language_is_asked_and_its_program_found(tool, host, fake):
    uv_tool(host, "root", "sample-tool", "2.3.4")
    hit(fake, record("PYSEC-2026-1", eco="PyPI", name="sample-tool", aliases=[A], vector=HIGH), name="sample-tool",
        version="2.3.4", eco="PyPI")
    host.running(50, "/usr/bin/python3.13", "python3", argv=["python3", "/usr/local/bin/sample-tool"])
    host.ss = listener("0.0.0.0", 8000, "python3", 50)
    fake.add_kev(A)
    r = go(tool, host, fake)
    assert ("PyPI", "sample-tool", "2.3.4") in asked(fake)
    assert kev_key("program/sample-tool") in r.findings
    assert "sample-tool (exposed tcp/8000)" in r.findings[net_key("program/sample-tool")].text


def test_snaps_and_unowned_programs_are_labelled(tool, host, fake):
    host.answers[("snap", "list")] = (0, "Name Version\nsome 1.0\nother 2.0\n", "")
    host.put("usr/local/bin/noded", "not go")
    host.running(50, "/usr/local/bin/noded")
    r = go(tool, host, fake, ["--detail"])
    assert "2 snaps" in r.not_asked() and "/usr/local/bin/noded" in r.not_asked()


def test_deleted_code_is_a_replaced_file_and_deleted_data_is_not(tool, host, fake):
    host.running(50, "/usr/sbin/webd", "webd", maps=[("/usr/lib/libz.so.1 (deleted)", "r--p"), "/usr/lib/libz.so.1 (deleted)"])
    host.running(51, "/usr/sbin/quiet", "quiet", maps=[("/etc/ld.so.cache (deleted)", "r--p"), ("/[aio] (deleted)", "rw-s")])
    host.package("webd", "1.0-1")
    host.package("quiet", "1.0-1")
    r = go(tool, host, fake, ["--detail"])
    section = r.detail.split("**1 program runs replaced files**")[1]    # its count is its section's title
    assert "webd" in section and "quiet" not in section


# -- one ecosystem silent ---------------------------------------------------------------------------------------------

def old_container(host, fake):
    """A kept container on Debian 12, whose canary the test may silence."""
    docker(host, [ctr("old", pid=70)])
    host.proc(70, "/usr/sbin/app", root=host.container_root("c"))


def test_a_silent_container_release_leaves_the_host_asked(tool, host, fake):
    openssl_on_kev(host, fake)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    old_container(host, fake)
    fake.hits[("Debian:12", "openssl", "0.9.8")] = []    # OSV has nothing for that release
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and kev_key("openssl") in r.findings
    assert "no feed for the OS of: old" in r.not_asked() and "Not answered" not in r
    assert "; 2 more not asked; " in r.card[0]    # the container, and the running kernel
    assert len(fake.batches()) == 1


@pytest.mark.parametrize("lost, why", [("the feed", "no feed for its OS"), ("the list", "no package list")])
def test_a_container_that_cannot_be_asked_about_keeps_its_open_findings(tool, host, fake, watch, lost, why):
    """Through the real Engine, a finding on each tier: the container's release lost its feed, or its package list went,
    so its CVEs are not known, not gone. Both hold beside whole runs, and close once it is asked about and has none."""
    tiers = {"cve:kev/container/svc", "cve:net/container/svc"}

    def runs(count):
        for _ in range(count):
            r = go(tool, host, fake)
            assert r.rc == 0
            feed(watch, "cve", "hub", [], extra=r.text, step=SIX_H)
        return r.parsed.unknown

    docker(host, [])
    assert runs(1) == {} and open_idents(watch) == set()    # the baseline
    container_with_programs(host, fake, ports=PUBLISHED)
    cron_beside(host, fake)
    fake.add_kev(C, "BusyBox", "BusyBox")
    assert runs(1) == {} and open_idents(watch) == tiers
    status = host.root / "containers/svc/var/lib/dpkg/status"
    if lost == "the feed":
        fake.hits[("Debian:12", "openssl", "0.9.8")] = []
    else:
        status.rename(status.with_name("aside"))
    assert runs(4) == dict.fromkeys(tiers, "container svc was not asked about: " + why)
    assert open_idents(watch) == tiers
    if lost == "the feed":
        del fake.hits[("Debian:12", "openssl", "0.9.8")]
    else:
        status.with_name("aside").rename(status)
    fake.hits.update({("Debian:12", "webd", "2.0-1"): [], ("Debian:12", "busybox", "1.0-1"): []})    # both fixed
    assert runs(1) == {} and open_idents(watch) == tiers    # one run without them: the debounce, as ever
    assert runs(1) == {} and open_idents(watch) == set()


def test_a_silent_control_with_the_hosts_release_answering_is_exit_0(tool, host, fake):
    openssl_on_kev(host, fake)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    fake.hits[("Go", "stdlib", "1.20.0")] = []    # OSV is up; only Go's data changed
    r = go(tool, host, fake)
    assert r.rc == 0 and kev_key("openssl") in r.findings and "Not answered" not in r


def test_a_silent_control_with_an_unpackaged_go_binary_is_exit_3(tool, host, fake, tmp_path):
    openssl_on_kev(host, fake)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    go_program(host, fake, tmp_path)    # shape 2: Go's questions are the host's own, and were not answered
    fake.hits[("Go", "stdlib", "1.20.0")] = []
    r = go(tool, host, fake)
    assert r.rc == 3 and "the Go canary had too few hits" in r.findings["cve:not-asked"].text
    assert kev_key("openssl") in r.findings    # the Debian answers are kept


def test_a_silent_control_beside_a_silent_container_release_is_exit_3(tool, host, fake):
    openssl_on_kev(host, fake)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    old_container(host, fake)    # shape 3: no Go question, the host's release answers
    fake.hits[("Go", "stdlib", "1.20.0")] = []
    fake.hits[("Debian:12", "openssl", "0.9.8")] = []
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 3 and "Not answered" in r and "no feed for the OS of" not in r
    assert "the Debian:12 canary had too few hits" in r and "no canary had enough hits" not in r    # OSV is up: not said down
    assert kev_key("openssl") in r.findings    # the host's own answer is kept, not thrown away
    fake.hits[("Go", "stdlib", "1.20.0")] = [FakeFeeds.ANCIENT_ID]    # Go answering again: the release is only its own
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and "no feed for the OS of: old" in r and "Not answered" not in r


def test_a_new_exposed_hit_with_no_vector_is_rated_beside_a_silent_container_release(tool, host, fake):
    """Shape 3: the image's release says nothing, and Go's data changed. OSV is up, so the host's exposed hit still reads its
    CVE's own record for the rating: the miss is written after the ratings, not before."""
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", aliases=[A]))    # no vector of its own
    fake.vulns[A] = {"id": A, "severity": [{"type": "CVSS_V3", "score": HIGH}]}
    old_container(host, fake)
    fake.hits[("Go", "stdlib", "1.20.0")] = []
    fake.hits[("Debian:12", "openssl", "0.9.8")] = []
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 3 and "the Debian:12 canary had too few hits" in r
    assert net_key("webd") in r.findings and "unrated" not in r
    assert sum(q[1] == "/v1/vulns/" + A for q in fake.requests) == 1


def test_a_new_exposed_hit_with_no_vector_is_rated_beside_a_silent_control_and_an_unpackaged_go_binary(tool, host, fake, tmp_path):
    """Shape 2: Go's own questions went unanswered. The Debian hit is still rated."""
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", aliases=[A]))
    fake.vulns[A] = {"id": A, "severity": [{"type": "CVSS_V3", "score": HIGH}]}
    listening = host.ss
    go_program(host, fake, tmp_path)
    host.ss = listening + host.ss    # both listen
    fake.hits[("Go", "stdlib", "1.20.0")] = []
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 3 and "the Go canary had too few hits" in r.findings["cve:not-asked"].text
    assert net_key("webd") in r.findings and "unrated" not in r


def test_every_canary_silent_is_exit_3(tool, host, fake):
    openssl_on_kev(host, fake)
    fake.hits[("Go", "stdlib", "1.20.0")] = []
    fake.hits[(DEBIAN, "openssl", "0.9.8")] = []
    r = go(tool, host, fake)
    assert r.rc == 3 and "Not answered" in r


def test_the_hosts_own_release_silent_is_exit_3(tool, host, fake):
    openssl_on_kev(host, fake)
    old_container(host, fake)
    fake.hits[(DEBIAN, "openssl", "0.9.8")] = []
    r = go(tool, host, fake)
    assert r.rc == 3 and "the Debian:13 canary had too few hits" in r.findings["cve:not-asked"].text
    assert "Asked 0 of" in r


def test_every_release_silent_is_exit_3(tool, host, fake):
    old_container(host, fake)
    fake.hits[(DEBIAN, "openssl", "0.9.8")] = []
    fake.hits[("Debian:12", "openssl", "0.9.8")] = []
    assert go(tool, host, fake).rc == 3


# -- what --detail lists of what was not asked ----------------------------------------------------------------------------

def test_labels_print_before_paths(tool, host, fake):
    """The card's Not asked line put labels first so its cap cut only paths; the line moved to --detail, which has no
    cap, in the same order."""
    for n in range(10):
        host.put("opt/app%d/server" % n, "not go")
        host.running(100 + n, "/opt/app%d/server" % n)
    del host.owned["/boot/vmlinuz-" + RELEASE]
    host.packages = [p for p in host.packages if not p[0].startswith("linux-image-")]
    docker(host, [ctr("nodb", pid=70)])
    host.proc(70, "/usr/sbin/app", root=host.container_root("c", database=False))
    rows = go(tool, host, fake, ["--detail"]).not_asked()
    assert max(rows.index("the running kernel"), rows.index("no package list: nodb")) < rows.index("/opt/app0/server")
    assert rows[-10:] == sorted("/opt/app%d/server" % n for n in range(10))


def test_the_summary_counts_what_not_asked_names_beyond_host_packages(tool, host, fake):
    """`Asked N of M` counts the host packages not asked; `N more not asked` beside it counts every other thing the
    section names, each once (a label with a number, that number), and never the kinds of thing never asked."""
    host.package("vlib", "1.0", "VendorA")    # a host package: Asked counts it
    host.answers[("snap", "list")] = (0, "Name Version\nsome 1.0\nother 2.0\n", "")    # 2
    host.put("root/.local/share/uv/tools/half/uv-receipt.toml", "[tool]\nrequirements = []\n")    # 1 with no version
    host.put("usr/local/bin/noded", "not go")
    host.running(50, "/usr/local/bin/noded")    # 1, by path
    docker(host, [ctr("db", pid=70), ctr("scratch", pid=71, restart="no"),    # db is asked; 1 throwaway
                  ctr("nodb", pid=72, digest="sha256:" + "ef" * 32)])    # 1 with no package list
    kept(host, "c", 70)
    host.proc(71, "/usr/sbin/app", root=host.container_root("c2"))
    host.proc(72, "/usr/sbin/app", root=host.container_root("c3", database=False))
    r = go(tool, host, fake, ["--detail"])    # and the running kernel: the fake has no hits for its name
    assert r.not_asked() == ["2 snaps", "1 VendorA", "1 tool with no version", "1 throwaway container",
                             "no package list: nodb", "the running kernel", "/usr/local/bin/noded",
                             "language packages inside containers"]
    asked_, packages = map(int, re.match(r"Asked (\d+) of (\d+); ", r.card[0]).groups())
    assert packages - asked_ == 1 and r.card[0].startswith("Asked %d of %d; 7 more not asked; " % (asked_, packages))


def test_one_more_thing_not_asked_reads_as_one(tool, host, fake):
    hit(fake, record("DEBIAN-" + A, name="linux"), name="linux", version=NEVER_RAN)    # the kernel is asked, with an ID
    host.put("usr/local/bin/noded", "not go")
    host.running(50, "/usr/local/bin/noded")
    r = go(tool, host, fake, ["--detail"])
    assert r.not_asked() == ["/usr/local/bin/noded"] and "; 1 more not asked; " in r.card[0]


def test_detail_lists_everything_not_asked_uncapped(tool, host, fake):
    for n in range(12):
        host.put("opt/app%d/server" % n, "not go")
        host.running(100 + n, "/opt/app%d/server" % n)
    host.package("vendor-1", "1.0", "VendorA")
    section = go(tool, host, fake, ["--detail"]).text.split("**Not asked**")[1]
    assert "/opt/app11/server" in section and "/opt/app0/server" in section and "1 VendorA" in section


def test_detail_names_every_container_on_a_silent_release(tool, host, fake):
    names = ["service-with-a-long-name-%02d" % n for n in range(14)]
    docker(host, [ctr(name, pid=70 + n) for n, name in enumerate(names)])
    for n in range(14):
        host.proc(70 + n, "/usr/sbin/app", root=host.container_root("c%d" % n))
    fake.hits[("Debian:12", "openssl", "0.9.8")] = []
    r = go(tool, host, fake, ["--detail"])
    assert all(name in r.text.split("**Not asked**")[1] for name in names)
    assert "; 15 more not asked; " in r.card[0]    # each container once, and the running kernel


# -- sources that cannot hide anything do not stop the run ---------------------------------------------------------------

def test_snap_failing_is_a_label_not_exit_3(tool, host, fake):
    host.answers[("snap", "list")] = (1, "", "snapd is not running")
    host.answers[("flatpak", "list")] = (1, "", "broken")
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and r.not_asked() == ["flatpaks not counted", "snaps not counted", "the running kernel"]
    assert "; 3 more not asked; " in r.card[0]


@pytest.mark.parametrize("argv, why", [(["/usr/bin/tunneld", "-c", "/etc/gone.toml"], "config not read"),
                                       (["/usr/bin/tunneld"], "no config named"),
                                       (["/usr/bin/tunneld", "--config-dir", "/etc/t.d", "-c", "/etc/t.toml"],
                                        hkinv.TUNNEL_ARGS)], ids=["missing", "no config", "options"])
def test_a_tunnel_whose_targets_cannot_be_read_counts_every_listener_exposed_in_a_whole_run(tool, host, fake,
                                                                                         monkeypatch, argv, why):
    """It may publish any listener here (the user's pick, 2026-11-11, "One finding, whole runs"): a loopback-only
    program's exposed CVE is a finding of its program's group, the summary counts the tunnel and the detail says why in
    one line, and the run is whole."""
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunneld"})
    host.running(60, "/usr/bin/tunneld", argv=argv)
    host.package("webd", "1.0-1")
    host.running(50, "/usr/sbin/webd", "webd")
    host.ss = listener("127.0.0.1", 6543, "webd", 50)
    hit(fake, record("DEBIAN-" + A, name="webd", vector=HIGH), name="webd", version="1.0-1")
    r = go(tool, host, fake, ["--detail"])
    f = r.findings[net_key("webd")]
    assert r.rc == 0 and "webd (exposed tunnel/6543)" in f.text and f.group == "cve:net/webd"
    assert "Not answered" not in r
    assert ("- Tunnel targets not known, so every listener here counts as exposed through it: tunneld (%s)" % why
            in r.detail.splitlines()) and r.card[0].endswith("; 1 tunnel with targets not known")


def test_unknown_targets_give_the_same_exposed_findings_as_a_config_naming_every_listener(tool, host, fake, monkeypatch):
    """The measured case in small: what a readable config publishes, the unknown state counts too, and more."""
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunneld"})
    host.running(60, "/usr/bin/tunneld", argv=["/usr/bin/tunneld", "-c", "/etc/t.toml"])
    host.package("webd", "1.0-1")
    host.running(50, "/usr/sbin/webd", "webd")
    host.ss = listener("127.0.0.1", 6543, "webd", 50)
    hit(fake, record("DEBIAN-" + A, name="webd", vector=HIGH), name="webd", version="1.0-1")
    host.put("etc/t.toml", "[[proxies]]\nlocalPort = 6543\n")
    readable = go(tool, host, fake, ["--detail"])
    host.put("etc/t.toml", '[[proxies]]\nlocalPort = "{{.Envs.P}}"\n')
    unknown = go(tool, host, fake, ["--detail"])
    assert readable.rc == unknown.rc == 0
    assert {k: f.text for k, f in readable.findings.items()} == {k: f.text for k, f in unknown.findings.items()}
    assert "Tunnel targets not known" in unknown and "Tunnel targets not known" not in readable


def test_a_store_beside_a_service_counts_every_listener_as_exposed_until_the_config_reads_cleanly(tool, host, fake, monkeypatch):
    """frp publishes the services of a store too, and the reader doesn't read it: the one normal service beside it is the
    fleet's shape, and it must not read as "the targets are these"."""
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunneld"})
    host.running(60, "/usr/bin/tunneld", argv=["/usr/bin/tunneld", "-c", "/etc/t.toml"])
    host.package("webd", "1.0-1")
    host.running(50, "/usr/sbin/webd", "webd")
    host.ss = listener("127.0.0.1", 9999, "webd", 50)    # nothing in the config names 9999
    hit(fake, record("DEBIAN-" + A, name="webd", vector=HIGH), name="webd", version="1.0-1")
    host.put("etc/t.toml", '[[proxies]]\nname = "app"\nlocalPort = 6543\n')
    assert not go(tool, host, fake, ["--detail"]).of("net", A)    # read whole: 9999 is not published
    host.put("etc/t.toml", '[store]\npath = "/var/lib/frp/store.json"\n[[proxies]]\nname = "app"\nlocalPort = 6543\n')
    r = go(tool, host, fake, ["--detail"])
    assert net_key("webd") in r.findings    # not read whole: whatever listens here may be published
    assert ("- Tunnel targets not known, so every listener here counts as exposed through it: tunneld (%s)" % hkinv.SHAPE_NAME
            in r.detail.splitlines())


def test_a_tunnel_config_that_names_no_target_and_is_not_frps_is_the_state_too(tool, host, fake, monkeypatch):
    """A file the reader doesn't fully read (another tool's YAML): the program may publish what the file says in a form
    we don't take, so every listener counts as exposed through it."""
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunneld"})
    host.put("etc/t.yaml", "tunnel: 0f3a\ningress:\n  - hostname: app.example\n    service: http://app:80\n")
    host.running(60, "/usr/bin/tunneld", argv=["/usr/bin/tunneld", "-c", "/etc/t.yaml"])
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and "Exposure not known" not in r
    assert ("- Tunnel targets not known, so every listener here counts as exposed through it: tunneld (%s)" % hkinv.SHAPE_TOML
            in r.detail.splitlines())


@pytest.mark.parametrize("config", ['serverAddr = "203.0.113.5"\n[[visitors]]\nname = "v"\ntype = "stcp"\n',
                                    'version = "v1"\nproxies = []\n[[visitors]]\nname = "v"\ntype = "stcp"\n'],
                         ids=["visitors", "version and an empty proxies list"])
def test_a_frp_config_with_visitors_only_publishes_nothing_so_no_listener_counts_as_exposed(tool, host, fake, monkeypatch,
                                                                                          config):
    """It reads whole and names no `[[proxies]]`: known, not unknown (which would flag every listener)."""
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunneld"})
    host.put("etc/t.toml", config)
    host.running(60, "/usr/bin/tunneld", argv=["/usr/bin/tunneld", "-c", "/etc/t.toml"])
    host.package("webd", "1.0-1")
    host.running(50, "/usr/sbin/webd", "webd")
    host.ss = listener("127.0.0.1", 6543, "webd", 50)
    hit(fake, record("DEBIAN-" + A, name="webd", vector=HIGH), name="webd", version="1.0-1")
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and "Tunnel targets not known" not in r and not r.of("net", A)


def test_a_plugin_beside_a_leftover_local_port_counts_every_listener_exposed(tool, host, fake, monkeypatch):
    """frp hands every connection to a socks5 plugin and never dials the block's localPort, so the config names no target
    and the plugin reaches the whole host: a program on another port counts as exposed, not only the leftover port."""
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunneld"})
    host.put("etc/t.toml", '[[proxies]]\nname = "sock"\nlocalPort = 6543\n[proxies.plugin]\ntype = "socks5"\n')
    host.running(60, "/usr/bin/tunneld", argv=["/usr/bin/tunneld", "-c", "/etc/t.toml"])
    host.package("webd", "1.0-1")
    host.running(50, "/usr/sbin/webd", "webd")
    host.ss = listener("127.0.0.1", 6544, "webd", 50)
    hit(fake, record("DEBIAN-" + A, name="webd", vector=HIGH), name="webd", version="1.0-1")
    r = go(tool, host, fake, ["--detail"])
    assert net_key("webd") in r.findings
    assert ("- Tunnel targets not known, so every listener here counts as exposed through it: tunneld (%s)" % hkinv.SHAPE_NO_TARGET
            in r.detail.splitlines())


def test_a_target_named_by_a_host_name_we_cannot_place_counts_as_this_hosts(tool, host, fake, monkeypatch):
    """Failing toward a push: a listener on that port is flagged, as for the host's own address. Another machine's
    address is still not this host's."""
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunneld"})
    host.running(60, "/usr/bin/tunneld", argv=["/usr/bin/tunneld", "-c", "/etc/t.toml"])
    host.package("webd", "1.0-1")
    host.running(50, "/usr/sbin/webd", "webd")
    host.ss = listener("127.0.0.1", 6543, "webd", 50)
    hit(fake, record("DEBIAN-" + A, name="webd", vector=HIGH), name="webd", version="1.0-1")
    for target, flagged in (("some-other-box", True), ("192.0.2.50", False)):
        host.put("etc/t.toml", '[[proxies]]\nlocalIP = "%s"\nlocalPort = 6543\n' % target)
        assert (net_key("webd") in go(tool, host, fake).findings) is flagged


def test_an_image_whose_date_is_gone_does_not_stop_the_run(tool, host, fake):
    old_container(host, fake)
    host.answers[("docker", "image", "inspect")] = (1, "", "No such image")
    r = go(tool, host, fake)
    assert r.rc == 0 and "docker did not answer" not in r
    assert not [c for c in host.calls if c[:3] == ["docker", "image", "inspect"]]


# -- a daemon that is a script ---------------------------------------------------------------------------------------

def test_a_script_daemon_runs_and_its_package_is_exposed(tool, host, fake):
    host.package("python3.13", "3.13-1")
    host.package("salt-master", "3007-1")
    host.running(50, "/usr/bin/python3.13", "python3.13", argv=["/usr/bin/python3.13", "-u", "/usr/bin/salt-master"])
    host.owned["/usr/bin/salt-master"] = "salt-master"
    host.files["salt-master"] = ["/usr/bin/salt-master"]
    host.ss = listener("0.0.0.0", 4505, "python3.13", 50)
    hit(fake, record("DEBIAN-" + A, name="salt-master", vector=HIGH), name="salt-master", version="3007-1")
    fake.add_kev(A, "SaltStack", "Salt")
    r = go(tool, host, fake)
    assert "salt-master (exposed tcp/4505)" in r.findings[net_key("salt-master")].text
    assert kev_key("salt-master") in r.findings and "no service runs any" not in r


def test_a_script_daemon_that_is_not_exposed_still_runs_for_kev(tool, host, fake):
    host.package("python3.13", "3.13-1")
    host.package("tool-svc", "1-1")
    host.files["tool-svc"] = ["/usr/bin/tool-svc"]
    host.running(50, "/usr/bin/python3.13", "python3.13", argv=["/usr/bin/python3.13", "/usr/bin/tool-svc"])
    hit(fake, record("DEBIAN-" + A, name="tool-svc"), name="tool-svc", version="1-1")
    fake.add_kev(A)
    assert kev_key("tool-svc") in go(tool, host, fake).findings


def test_python_dash_m_names_no_script(tool, host, fake):
    host.package("python3.13", "3.13-1")
    host.running(50, "/usr/bin/python3.13", "python3.13", argv=["/usr/bin/python3.13", "-m", "http.server"])
    go(tool, host, fake)
    assert not [c for c in host.calls if c[:2] == ["dpkg-query", "-S"] and any("http" in a for a in c)]


def test_a_file_a_program_was_handed_is_no_script(tool, host, fake):
    openssl_on_kev(host, fake)
    host.files["libssl3"] += ["/usr", "/usr/share/doc/libssl3/README"]
    host.package("less", "1-1")
    host.running(50, "/usr/bin/less", "less", argv=["less", "/usr/share/doc/libssl3/README"])
    host.running(51, "/usr/bin/find", "findutils", argv=["find", "/usr", "-name", "x"])
    r = go(tool, host, fake)
    assert not r.of("kev", A) and "1 known exploited, no service runs any" in r


def test_a_daemons_config_credits_no_package(tool, host, fake):
    host.package("nginx", "1.26-1")
    host.package("nginx-common", "1.26-1")
    host.running(50, "/usr/sbin/nginx", "nginx", argv=["nginx", "-c", "/etc/nginx/nginx.conf"])
    host.owned["/etc/nginx/nginx.conf"] = "nginx-common"
    host.ss = listener("0.0.0.0", 80, "nginx", 50)
    hit(fake, record("DEBIAN-" + A, name="nginx-common", vector=HIGH), name="nginx-common", version="1.26-1")
    r = go(tool, host, fake)
    assert not r.of("net", A) and r.rc == 0
    assert not [c for c in host.calls if c[:2] == ["dpkg-query", "-S"] and "/etc/nginx/nginx.conf" in c]


def test_an_interpreter_handed_a_listed_folder_with_its_slash_does_not_cost_the_run(tool, host, fake):
    host.package("python3.13", "3.13-1")
    host.running(50, "/usr/bin/python3.13", "python3.13", argv=["python3", "/usr/share/doc/coreutils/"])
    host.owned["/usr/share/doc/coreutils"] = "coreutils"    # dpkg answers a listed folder without its slash
    host.ss = listener("0.0.0.0", 8000, "python3.13", 50)
    r = go(tool, host, fake)
    assert r.rc == 0 and "package owners" not in r


# -- a container's own program --------------------------------------------------------------------------------------------

def test_a_container_program_in_no_package_is_named(tool, host, fake):
    container_with_programs(host, fake, ports=PUBLISHED)
    root = host.root / "containers/svc"
    (root / "var/lib/dpkg/info/webd.list").write_text("/usr/sbin/other\n")    # the lists read fine; none holds the program
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and r.not_asked() == ["programs of svc", "the running kernel", "language packages inside containers"]
    assert "; 2 more not asked; " in r.card[0]


# -- an answer too big for one package ---------------------------------------------------------------------------------

def test_a_detail_answer_over_its_size_is_that_packages_alone(tool, host, fake, monkeypatch):
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", vector=HIGH))
    openssl_on_kev(host, fake, cve=B)
    host.running(51, "/usr/sbin/sslrun", "sslrun", maps=["/usr/lib/libssl.so.3"])
    real = cvefeeds.Feeds.osv_detail

    def too_big(self, query, ids):
        if query["name"] == "webd":
            raise cvefeeds.TooBig("an answer over 1 bytes")
        return real(self, query, ids)
    monkeypatch.setattr(cvefeeds.Feeds, "osv_detail", too_big)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and "ratings of webd" in r.not_asked() and kev_key("openssl", B) in r.findings
    assert "; 2 more not asked; " in r.card[0]    # its ratings, and the running kernel


# -- the card's words -------------------------------------------------------------------------------------------------

def test_the_card_counts_known_read_and_fixed(tool, host, fake):
    openssl_on_kev(host, fake, fixed="3.0-2")
    hit(fake, record("DEBIAN-" + A, fixed="3.0-2"), record("DEBIAN-" + B), record("DEBIAN-" + C), name="openssl", version="3.0-1")
    fake.add_kev(A)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    assert "3 known CVEs, 1 read, 1 with a fix" in go(tool, host, fake)


def test_one_known_cve_is_singular(tool, host, fake):
    openssl_on_kev(host, fake)
    assert "1 known CVE, 1 read, 0 with a fix" in go(tool, host, fake)


def test_no_package_asked_is_not_none_known_exploited(tool, host, fake):
    host.put("etc/os-release", 'ID=debian\nPRETTY_NAME="Debian GNU/Linux forky/sid"\n')
    r = go(tool, host, fake)
    assert "no package asked" in r and "none known exploited" not in r and r.rc == 0


def test_no_package_asked_because_osv_failed_is_not_none_known_exploited(tool, host, fake):
    old_container(host, fake)    # a subject, so "no subjects" would not do
    fake.replies["/v1/querybatch"] = [("status", 500)] * 3
    r = go(tool, host, fake)
    assert r.rc == 3 and "Asked 0 of" in r and "no package asked" in r and "none known exploited" not in r


def test_no_package_asked_with_other_subjects_left_is_not_none_known_exploited(tool, host, fake):
    host.put("etc/os-release", 'ID=debian\nPRETTY_NAME="Debian GNU/Linux forky/sid"\n')
    old_container(host, fake)    # a derivative with no ecosystem: its own packages go unasked, its container is a subject
    r = go(tool, host, fake)
    assert "Asked 0 of" in r and "no package asked" in r and "none known exploited" not in r


def test_a_known_exploited_hit_in_a_container_outranks_no_package_asked(tool, host, fake):
    host.put("etc/os-release", 'ID=debian\nPRETTY_NAME="Debian GNU/Linux forky/sid"\n')
    docker(host, [ctr("webapp", pid=70)])
    kept(host, "c", 70)
    libc_on_kev(fake)
    r = go(tool, host, fake)    # the host's own packages go unasked, the container was asked and answered
    head = r.text.splitlines()[0]
    assert head.startswith("Asked 0 of") and "; 1 known exploited, " in head and "no package asked" not in head
    assert kev_key("container/webapp") in r.findings


def test_a_running_kernel_with_no_ids_is_named_not_clear(tool, host, fake):
    r = go(tool, host, fake, ["--detail"])    # the fake has no hits for the kernel's name
    assert "the running kernel" in r.not_asked()


def test_a_go_build_whose_toolchain_is_no_release_is_counted(tool, host, fake, tmp_path, monkeypatch):
    go_program(host, fake, tmp_path, record("GO-2026-1", eco="Go", name="example.com/tool", aliases=[A]))
    real = hkinv.go_info
    monkeypatch.setattr(hkinv, "go_info", lambda path, **kw: real(path, **kw)._replace(go="go1.23rc1"))
    r = go(tool, host, fake, ["--detail"])
    assert r.not_asked() == ["1 Go build with no release", "the running kernel", "Go dependencies"]
    assert "; 2 more not asked; " in r.card[0]


def test_counted_labels_agree_with_their_number(tool, host, fake):
    host.answers[("snap", "list")] = (0, "Name Version\nsome 1.0\n", "")
    host.answers[("flatpak", "list")] = (0, "a.b\t1.0\nc.d\t2.0\n", "")
    host.package("linux-libc-dev", "6.12.1-1", source="linux")
    r = go(tool, host, fake, ["--detail"])
    assert "1 snap" in r and "1 snaps" not in r and "2 flatpaks" in r and "1 other kernel package" in r and "1 other kernel packages" not in r


# -- a feed down -----------------------------------------------------------------------------------------------------

def test_a_feed_down_is_a_note_and_exit_3(tool, host, fake):
    fake.replies["/v1/querybatch"] = [("status", 500)] * 3
    r = go(tool, host, fake)
    f = r.findings["cve:not-asked"]
    assert r.rc == 3 and (f.level, f.kind) == ("note", "") and f.text == "OSV did not answer (HTTP 500)"
    assert "Not answered:" in r and "Asked 0 of" in r and "kev" not in r.metrics


def test_an_empty_kev_is_not_answered_and_never_reads_as_none(tool, host, fake):
    fake.kev_doc = {"count": 0, "vulnerabilities": []}
    r = go(tool, host, fake)
    assert r.rc == 3 and "KEV did not answer" in r.findings["cve:not-asked"].text
    assert "none known exploited" not in r


def test_a_detail_read_that_fails_is_exit_3_and_keeps_the_rest(tool, host, fake):
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", vector=HIGH))
    fake.replies["/v1/query"] = [("status", 500)] * 3
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 3 and "OSV did not answer" in r.findings["cve:not-asked"].text
    assert "unrated" not in r


def test_a_feed_that_failed_is_not_asked_again_that_run(tool, host, fake):
    for n in range(4):
        host.package("pkg%d" % n, "1.0")
        hit(fake, record("DEBIAN-CVE-2026-200%d" % n, name="pkg%d" % n), name="pkg%d" % n, version="1.0")
        fake.add_kev("CVE-2026-200%d" % n)
    fake.replies["/v1/vulns"] = [("status", 500)] * 100
    r = go(tool, host, fake)
    assert r.rc == 3 and sum(q[1].startswith("/v1/vulns/") for q in fake.requests) == 3    # one question's tries


def test_a_record_the_batch_named_and_osv_lacks_is_not_answered(tool, host, fake):
    openssl_on_kev(host, fake)
    fake.vulns.clear()
    r = go(tool, host, fake)
    assert r.rc == 3 and "a record the batch named is missing" in r.findings["cve:not-asked"].text


def test_the_lists_are_asked_first(tool, host, fake):
    pacman_host(host)
    docker(host, [ctr("one", pid=70)])
    host.proc(70, "/usr/sbin/app", root=host.container_root("c"))
    go(tool, host, fake)
    assert [q[1] for q in fake.requests][:4] == ["/kev", "/tracker", "/v1/vulns/" + KERNEL_CANARY, "/v1/querybatch"]


def test_the_kernel_is_never_a_query(tool, host, fake):
    ubuntu(host)
    fake.endless.add("linux")
    usn = record("USN-8001-1", eco=UBUNTU, name="linux", upstream=[B], fixed="6.8.0-148.148")
    hit(fake, record("UBUNTU-" + A, eco=UBUNTU, name="linux", fixed="6.8.0-148.148"), usn, name="linux",
        version="6.8.0-147.147", eco=UBUNTU)
    fake.add_kev(A)
    fake.add_kev(B)
    r = go(tool, host, fake)
    assert r.rc == 0 and {kev_key("linux"), kev_key("linux", B)} == set(r.findings)
    assert r.findings[kev_key("linux", B)].text.endswith(": linux 6.8.0-147.147; fixed in 6.8.0-148.148")
    assert not [q for q in fake.requests if q[1] == "/v1/query"]


def test_a_usn_is_read_once_when_two_packages_name_it(tool, host, fake):
    usn = {"id": "USN-8001-1", "upstream": [A], "affected": []}
    for name in ("one", "two"):
        host.package(name, "1.0")
        hit(fake, usn, name=name, version="1.0")
    go(tool, host, fake)
    assert sum(q[1] == "/v1/vulns/USN-8001-1" for q in fake.requests) == 1


def test_a_multiarch_package_keeps_its_name_for_its_file_list(tool, host, fake):
    host.package("libssl3:amd64", "3.0-1", source="openssl")
    hit(fake, record("DEBIAN-" + A))
    fake.add_kev(A)
    go(tool, host, fake)
    assert ["dpkg-query", "-L", "libssl3:amd64"] in host.calls


def test_a_spent_budget_is_one_note(tool, host, fake):
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", vector=HIGH))
    r = go(tool, host, fake, budget=1 << 12)
    assert r.rc == 3 and r.findings["cve:not-asked"].text.count("did not answer") >= 1
    assert r.findings["cve:not-asked"].text.count("OSV") == 1


def test_a_host_package_whose_file_list_does_not_read_counts_as_live_and_says_so(tool, host, fake):
    """As a kept container's: the fallback pushes, so nothing closes on it, and the run is whole."""
    openssl_on_kev(host, fake)
    r = go(tool, FailingFiles(host), fake, ["--detail"])
    assert r.rc == 0 and kev_key("openssl") in r.findings and "cve:not-asked" not in r.findings
    assert "File lists not read whole, so all they hold counts as live: host packages libssl3" in r
    assert "1 known exploited, 1 of them counted live, not read" in r and "running" not in r.text.splitlines()[0]
    assert "**Known exploited, counted live: what runs it couldn't be read**" in r


def test_an_independent_package_never_needs_its_file_list(tool, host, fake):
    """Architecture-independence is decided before a failed file list could matter: no exit 3, and it is held."""
    host_foo(host, machine="all")
    hit(fake, record("DEBIAN-" + A, name="foo"), name="foo", version="1.0-1")
    fake.add_kev(A, "VendorF", "Foo")
    r = go(tool, FailingFiles(host), fake, ["--detail"])
    assert r.rc == 0 and kev_key("foo") in r.findings and "held as interpreted code" in r
    assert "File lists not read whole" not in r and "not read whole" not in r.card[0]


def test_interpreted_code_that_a_service_holds_open_is_running(tool, host, fake):
    """The file test comes before the independence rule, so what is seen running is called running."""
    host_foo(host, machine="all")    # a jar: architecture-independent, and a served JVM holds it open
    hit(fake, record("DEBIAN-" + A, name="foo"), name="foo", version="1.0-1")
    fake.add_kev(A, "VendorF", "Foo")
    host_live_by_open_file(host)
    r = go(tool, host, fake, ["--detail"])
    assert kev_key("foo") in r.findings
    assert "1 known exploited, 1 of them running" in r and "interpreted" not in r.text.splitlines()[0]


class FailingFiles:
    """A host whose `dpkg-query -L` fails, and otherwise answers as it does."""

    def __init__(self, host):
        self.host, self.root = host, host.root

    def __call__(self, argv, timeout=10, errors="replace"):
        return (2, "", "broken\n") if argv[:2] == ["dpkg-query", "-L"] else self.host(argv, timeout, errors)



class PartialFiles(FailingFiles):
    """A host whose `dpkg-query -L` prints what it read, then fails on another package (exit 1)."""

    def __call__(self, argv, timeout=10, errors="replace"):
        if argv[:2] == ["dpkg-query", "-L"]:
            return 1, "".join(f + "\n" for f in self.host.files.get("libssl3", ())), "package gone is not installed\n"
        return self.host(argv, timeout, errors)


def test_a_file_list_read_in_part_still_shows_what_runs(tool, host, fake):
    """What came back is evidence: a mapped file of the package in it is running, not "counted live, not read"."""
    openssl_on_kev(host, fake)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    r = go(tool, PartialFiles(host), fake, ["--detail"])
    assert r.rc == 0 and kev_key("openssl") in r.findings
    assert "1 known exploited, 1 of them running" in r and "File lists not read whole" not in r
    assert "not read whole" not in r.card[0]


def test_a_container_counted_live_unread_is_not_called_running(tool, host, fake):
    """No maps read: the container counts as having libc6 live, and the card says it couldn't be read."""
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70, maps=())
    libc_on_kev(fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.findings[kev_key("container/db")].text.endswith(" in container db")
    assert "1 known exploited, 1 of them counted live, not read" in r and "running" not in r.text.splitlines()[0]
    assert "**Known exploited, counted live: what runs it couldn't be read**" in r


def test_one_cve_a_host_program_runs_and_a_container_holds_unread_is_counted_once_as_running(tool, host, fake):
    openssl_on_kev(host, fake)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70, maps=())
    both = fake.vulns["DEBIAN-" + A]
    both["affected"].append(record("DEBIAN-" + A, eco="Debian:12", name="libc6")["affected"][1])
    hit(fake, both, name="libc6", version="2.36-9", eco="Debian:12")
    head = go(tool, host, fake).text.splitlines()[0]
    assert "1 known exploited, 1 of them running" in head and "counted live" not in head

# -- --detail --------------------------------------------------------------------------------------------------------

def busy_host(host, fake):
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", vector=HIGH), record("DEBIAN-" + B, name="webd"))
    openssl_on_kev(host, fake, cve=C)
    today = time.strftime("%Y-%m-%d")
    fake.add_kev("CVE-2026-2222", "VendorZ", "Gadget", today)


def test_detail_is_tiers_then_fortnight_then_counts_never_every_id(tool, host, fake):
    busy_host(host, fake)
    r = go(tool, host, fake, ["--detail"])
    text = r.text
    order = [text.index(w) for w in ("Exposed, remote", "Known exploited, no service runs it", "Added to the list in the last 14 days",
                                     "By package")]
    assert order == sorted(order)
    assert "VendorZ Gadget CVE-2026-2222" in text
    assert "webd 1.0-1 (Debian:13): 2" in text and "openssl 3.0-1 (Debian:13): 1" in text
    by_package = text.split("By package")[1].split("```")[0]
    assert A not in by_package and B not in by_package


def test_rows_all_prints_the_ids(tool, host, fake):
    busy_host(host, fake)
    r = go(tool, host, fake, ["--detail", "rows=ALL"])
    by_package = r.text.split("By package")[1].split("```")[0]
    assert A in by_package and B in by_package and C in by_package


def test_rows_without_detail_changes_nothing(tool, host, fake):
    busy_host(host, fake)
    assert "By package" not in go(tool, host, fake, ["rows=all"])


def test_judge_is_pure(tool):
    s = tool.Subject("openssl", packages={"libssl3"}, runs=True)
    s.vuln(A).fix = True
    facts = tool.Facts(subjects=[s], packages=4, asked=4, now=1793520000.0)
    kev = {A: {"vendorProject": "OpenSSL", "product": "OpenSSL", "dateAdded": "2020-01-02", "cveID": A}}
    judged = tool.judge(facts, kev, set())
    assert [(f.key, f.text) for f in judged.findings] == [(kev_key("openssl"), "%s known exploited (OpenSSL OpenSSL): openssl; a fix exists" % A)]
    assert judged.card[0].startswith("Asked 4 of 4; 1 known exploited, 1 of them running")
    assert judged.metrics == {"kev": 1, "exposed": 0, "known": 1}
    assert tool.judge(facts, kev, {kev_key("openssl")}).findings == []


def test_unloaded_kev_detail_names_where_each_package_sits(tool):
    kev = {k: {"vendorProject": "VendorB", "product": "Browser", "dateAdded": "2020-01-02", "cveID": k} for k in (A, B)}
    held = tool.Subject("libfoo", ALPINE, "1.2-r3", containers={"db", "db2"})
    both = tool.Subject("libxml2", DEBIAN, "2.12-1", packages={"libxml2"}, containers={"img-a"})
    host_only = tool.Subject("openssl", packages={"libssl3"})
    for s, key in ((held, A), (both, B), (host_only, B)):
        s.vuln(key)
    judged = tool.judge(tool.Facts(subjects=[held, both, host_only], packages=4, asked=4, now=1793520000.0), kev, set())
    assert judged.findings == [] and "2 known exploited, no service runs any" in judged.card[0]
    assert "- %s (VendorB Browser): libfoo (containers db, db2)" % A in judged.detail
    assert "- %s (VendorB Browser): libxml2 (the host, container img-a), openssl" % B in judged.detail    # one: container


# -- what counts as live: one rule for the host and its containers --------------------------------------------------

JAR = "/usr/share/java/foo.jar"


def foo_on_kev(fake, eco="Debian:12"):
    """Source `foo` 1.0-1 on the known-exploited list."""
    hit(fake, record("DEBIAN-" + A, eco=eco, name="foo"), name="foo", version="1.0-1", eco=eco)
    fake.add_kev(A, "VendorF", "Foo")


def held_open(world, pid, *targets):
    """/proc/<pid>/fd: one link a target, as the kernel names it."""
    fd = world.root / "proc" / str(pid) / "fd"
    fd.mkdir()
    for n, target in enumerate(targets):
        os.symlink(target, str(fd / str(n)))


def image(host, name, pid, packages, exe="/usr/sbin/app", argv=None, maps=(LOCALE,)):
    """A kept running Debian 12 container `name`, its main process `pid` running `exe` with `maps`, holding `packages`
    {binary: (source, machine, [files])} at 1.0-1, each file on its disk."""
    root = host.root / "containers" / name
    (root / "var/lib/dpkg/info").mkdir(parents=True)
    host.put("containers/%s/etc/os-release" % name, "ID=debian\nVERSION_ID=12\n")
    status = ""
    for binary, (source, machine, files) in packages.items():
        status += "Package: %s\nStatus: install ok installed\nVersion: 1.0-1\nSource: %s\nArchitecture: %s\n\n" % (
            binary, source, machine)
        (root / "var/lib/dpkg/info" / (binary + ".list")).write_text("/.\n" + "".join(f + "\n" for f in files))
        for f in files:
            host.put("containers/%s%s" % (name, f), "x")
    (root / "var/lib/dpkg/status").write_text(status)
    host.proc(pid, exe, argv=argv, root=root)
    if maps:
        write_maps(host, pid, maps)
    docker(host, [ctr(name, pid=pid)])
    return root


def live_by_maps(host, root):
    write_maps(host, 70, [LOCALE, "/usr/lib/x86_64-linux-gnu/libfoo.so.1"])


def live_by_open_file(host, root):
    held_open(host, 70, "socket:[4021]", "pipe:[4022]", "/dev/null", JAR)


def live_by_script(host, root):
    (host.root / "proc/70/cmdline").write_bytes(b"/usr/bin/python3\0/usr/bin/food\0-n\0")
    os.unlink(str(host.root / "proc/70/exe"))
    os.symlink("/usr/bin/python3.11", str(host.root / "proc/70/exe"))


def live_by_setuid(host, root):
    (root / "usr/bin/foo-helper").chmod(0o4755)


LIVE = {"maps": live_by_maps, "open file": live_by_open_file, "script": live_by_script, "setuid": live_by_setuid}
FOO_FILES = ["/usr/lib/x86_64-linux-gnu/libfoo.so.1", JAR, "/usr/bin/food", "/usr/bin/foo-helper"]


def test_a_container_package_that_is_all_architecture_independent_is_live_held_at_all(tool, host, fake):
    image(host, "blog", 70, {"foo-php": ("foo", "all", ["/usr/share/foo/index.php"]), "foo-l10n": ("foo", "all", [])})
    foo_on_kev(fake)
    assert go(tool, host, fake).findings[kev_key("container/blog")].text.endswith("foo 1.0-1 in container blog")


def test_a_source_with_a_machine_package_held_is_not_live_for_its_independent_ones(tool, host, fake):
    image(host, "app", 70, {"libfoo1": ("foo", "amd64", ["/usr/lib/libfoo.so.1"]), "foo-data": ("foo", "all", ["/usr/share/foo/x"])})
    foo_on_kev(fake)
    r = go(tool, host, fake)
    assert not r.of("kev", A) and "1 known exploited, no service runs any" in r


def test_a_mixed_sources_script_package_installed_and_unused_is_held(tool, host, fake):
    """The user's pick (2026-11-11, "Push for script files too"): bindings beside a library push, used or not."""
    image(host, "app", 70, {"libfoo1": ("foo", "amd64", ["/usr/lib/libfoo.so.1"]),
                            "python3-foo": ("foo", "amd64", ["/usr/lib/python3/dist-packages/foo/__init__.py"])})
    foo_on_kev(fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.findings[kev_key("container/app")].text.endswith("foo 1.0-1 in container app")
    assert "held as interpreted code" in r


def test_a_source_whose_only_independent_package_is_data_or_docs_is_not_held(tool, host, fake):
    image(host, "app", 70, {"libfoo1": ("foo", "amd64", ["/usr/lib/libfoo.so.1"]),
                            "foo-doc": ("foo", "all", ["/usr/share/doc/foo/examples/demo.py", "/usr/share/foo/x"])})
    foo_on_kev(fake)
    assert not go(tool, host, fake).of("kev", A)


def test_an_alpine_noarch_package_is_live_held_at_all(tool, host, fake):
    root = host.root / "containers/app"
    host.put("containers/app/lib/apk/db/installed", "P:musl\nV:1.2.5-r21\no:musl\nA:x86_64\n\n"
             "P:foo-doc\nV:1.0-r1\no:foo\nA:noarch\nF:usr/share/doc/foo\nR:README\n\n")
    host.put("containers/app/etc/os-release", "ID=alpine\nVERSION_ID=3.24.1\n")
    host.proc(70, "/usr/bin/app", root=root)
    write_maps(host, 70, [LOCALE])
    docker(host, [ctr("app", pid=70)])
    hit(fake, record("ALPINE-" + A, eco=ALPINE, name="foo"), name="foo", version="1.0-r1", eco=ALPINE)
    fake.add_kev(A, "VendorF", "Foo")
    assert go(tool, host, fake).findings[kev_key("container/app")].text.endswith("foo 1.0-r1 in container app")


def test_file_lists_over_the_budget_count_as_loading_all_and_say_which_container(tool, host, fake, monkeypatch):
    """A deleted code mapping a package lists, whose owner the budget stops: what it was can't be told, so all the
    container holds counts as live, the detail names the container, and the summary counts its file lists."""
    monkeypatch.setattr(hkinv, "LIST_BUDGET", 1)
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70, maps=(LOCALE, ("/usr/share/app/app.jar (deleted)", "r-xp")))
    libc_on_kev(fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.findings[kev_key("container/db")].text.endswith("libc6 2.36-9 in container db")
    assert r.rc == 0 and "File lists not read whole, so all they hold counts as live: container db" in r
    assert "1 file list not read whole" in r.card[0]


def test_interpreted_code_held_is_not_called_running(tool, host, fake):
    image(host, "blog", 70, {"foo-php": ("foo", "all", ["/usr/share/foo/index.php"])})
    foo_on_kev(fake)
    r = go(tool, host, fake, ["--detail"])
    assert kev_key("container/blog") in r.findings
    assert "1 known exploited, 1 of them held as interpreted code" in r and "running" not in r.text.splitlines()[0]
    assert "**Known exploited, held as interpreted code" in r and "**Known exploited, something runs**" not in r


def test_interpreted_code_with_a_setuid_file_is_runnable_not_only_held(tool, host, fake):
    root = image(host, "blog", 70, {"foo-php": ("foo", "all", ["/usr/share/foo/index.php", "/usr/bin/foo-helper"])})
    (root / "usr/bin/foo-helper").chmod(0o4755)
    foo_on_kev(fake)
    r = go(tool, host, fake)
    assert "1 known exploited, 1 of them running" in r and "interpreted" not in r


def test_one_running_and_one_held_are_each_called_what_they_are(tool, host, fake):
    host_foo(host, machine="all")    # the host holds foo as interpreted code; nothing runs it
    hit(fake, record("DEBIAN-" + A, name="foo"), name="foo", version="1.0-1")
    fake.add_kev(A, "VendorF", "Foo")
    openssl_on_kev(host, fake, cve=B)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    r = go(tool, host, fake, ["--detail"])
    assert {kev_key("foo"), kev_key("openssl", B)} <= set(r.findings)
    assert "2 known exploited, 1 of them running, 1 held as interpreted code" in r
    runs = r.text.split("**Known exploited, something runs**")[1].split("**")[0]
    held = r.text.split("**Known exploited, held as interpreted code")[1].split("**")[1]
    assert B in runs and A not in runs and A in held


def test_a_pacman_package_built_for_any_machine_is_held_interpreted_code(tool, host, fake):
    pacman_host(host)
    host.put("var/lib/pacman/local/openssl-3.6.5-1/desc", "%%NAME%%\n%s\n\n%%ARCH%%\nany\n" % "openssl")
    fake.tracker_doc = [group("AVG-1", ["openssl"], [A], fixed="3.6.6-1")] + fake.tracker_doc
    fake.add_kev(A)
    host.answers[("pacman", "-Qlq")] = (0, "/usr/share/openssl/x\n", "")
    r = go(tool, host, fake)
    assert kev_key("openssl") in r.findings and "held as interpreted code" in r


def test_a_file_a_terminal_program_holds_open_is_not_running(tool, host, fake):
    host_foo(host)
    hit(fake, record("DEBIAN-" + A, name="foo"), name="foo", version="1.0-1")
    fake.add_kev(A, "VendorF", "Foo")
    host.running(50, "/usr/bin/java", "openjdk", tty=34825)    # a person's, serving no one
    held_open(host, 50, JAR)
    r = go(tool, host, fake)
    assert not r.of("kev", A) and "1 known exploited, no service runs any" in r


def test_maps_of_any_length_are_read_to_the_libraries_at_their_end(tool, host, fake):
    """A search engine maps its index files first, tens of MB of lines, and its libraries at the top of the address
    space: the end of the file."""
    image(host, "search", 70, {"libfoo1": ("foo", "amd64", ["/usr/lib/x86_64-linux-gnu/libfoo.so.1"])}, maps=())
    line = "7e0000-7e1000 r--s 00000000 08:01 99 /var/lib/search/indices/%s/_seg.cfs\n" % ("x" * 64)
    body = line * ((17 << 20) // len(line)) + "7f0000-7f1000 r-xp 00000000 08:01 1 /usr/lib/x86_64-linux-gnu/libfoo.so.1\n"
    (host.root / "proc/70/maps").write_text(body)
    foo_on_kev(fake)
    assert kev_key("container/search") in go(tool, host, fake).findings


def test_a_container_process_whose_maps_did_not_read_counts_through_its_exe(tool, host, fake):
    docker(host, [ctr("db", pid=70)])
    root = kept(host, "c", 70, maps=(LOCALE,))
    (root / "var/lib/dpkg/info/libc6.list").write_text("/.\n/lib/x86_64-linux-gnu/libc.so.6\n/sbin/ldconfig\n")
    host.proc(71, "/sbin/ldconfig", root=root)    # no maps
    libc_on_kev(fake)
    assert go(tool, host, fake).findings[kev_key("container/db")].text.endswith("libc6 2.36-9 in container db")


def host_foo(host, machine="amd64"):
    host.package("libfoo1", "1.0-1", source="foo")
    host.files["libfoo1"] = list(FOO_FILES)
    host.machines["libfoo1"] = machine
    for f in FOO_FILES:
        host.put(f.lstrip("/"), "x")


def host_live_by_maps(host):
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/x86_64-linux-gnu/libfoo.so.1"])


def host_live_by_open_file(host):
    host.running(50, "/usr/bin/java", "openjdk")
    held_open(host, 50, "socket:[4021]", "/dev/null", JAR + " (deleted)")


def host_live_by_script(host):
    host.package("python3.11", "3.11-1")
    host.running(50, "/usr/bin/python3.11", "python3.11", argv=["/usr/bin/python3.11", "/usr/bin/food"])


def host_live_by_setuid(host):
    (host.root / "usr/bin/foo-helper").chmod(0o4755)


def host_live_by_independence(host):
    host.machines["libfoo1"] = "all"


HOST_LIVE = {"maps": host_live_by_maps, "open file": host_live_by_open_file, "script": host_live_by_script,
             "setuid": host_live_by_setuid, "architecture-independent": host_live_by_independence}


@pytest.mark.parametrize("how", sorted(HOST_LIVE))
def test_a_host_package_runs_where_a_service_runs_maps_or_holds_open_a_file_of_it_one_is_setuid_or_it_is_independent(tool, host, fake, how):
    host_foo(host)
    hit(fake, record("DEBIAN-" + A, name="foo"), name="foo", version="1.0-1")
    fake.add_kev(A, "VendorF", "Foo")
    r = go(tool, host, fake)
    assert not r.of("kev", A) and "1 known exploited, no service runs any" in r
    HOST_LIVE[how](host)
    r = go(tool, host, fake)
    assert r.of("kev", A) == {kev_key("foo")}
    assert r.findings[kev_key("foo")].text.startswith("%s known exploited (VendorF Foo): foo 1.0-1" % A)


def test_a_host_source_with_a_machine_package_is_not_live_for_its_independent_ones(tool, host, fake):
    host_foo(host)
    host.package("foo-data", "1.0-1", source="foo")
    host.machines["foo-data"] = "all"
    hit(fake, record("DEBIAN-" + A, name="foo"), name="foo", version="1.0-1")
    fake.add_kev(A, "VendorF", "Foo")
    assert not go(tool, host, fake).of("kev", A)


def test_a_host_sources_script_package_installed_and_unused_is_held(tool, host, fake):
    host_foo(host)
    host.package("libfoo-perl", "1.0-1", source="foo")
    host.machines["libfoo-perl"] = "amd64"    # an XS binding: machine code beside its .pm
    host.files["libfoo-perl"] = ["/usr/lib/x86_64-linux-gnu/perl5/5.40/Foo.pm"]
    hit(fake, record("DEBIAN-" + A, name="foo"), name="foo", version="1.0-1")
    fake.add_kev(A, "VendorF", "Foo")
    r = go(tool, host, fake)
    assert kev_key("foo") in r.findings and "held as interpreted code" in r


def test_package_machines_that_do_not_answer_are_exit_3(tool, host, fake):
    openssl_on_kev(host, fake)
    host.machines = None
    r = go(tool, host, fake)
    assert r.rc == 3 and "package machines did not answer" in r


# -- what leaves home ------------------------------------------------------------------------------------------------

def wire_keys(value, found):
    if isinstance(value, dict):
        for key, item in value.items():
            found.add(key)
            wire_keys(item, found)
    elif isinstance(value, list):
        for item in value:
            wire_keys(item, found)
    return found


def wire_values(value):
    if isinstance(value, dict):
        return [v for item in value.values() for v in wire_values(item)]
    if isinstance(value, list):
        return [v for item in value for v in wire_values(item)]
    return [value]


def test_it_sends_only_names_and_versions(tool, host, fake, tmp_path):
    busy_host(host, fake)
    go_program(host, fake, tmp_path, record("GO-2026-1", eco="Go", name="example.com/tool", aliases=[A]))
    container_with_programs(host, fake, ports=PUBLISHED)
    host.answers[("uname",)] = (0, RELEASE + "\n", "")
    go(tool, host, fake)
    bodies = osv_bodies(fake)
    assert bodies
    assert wire_keys(bodies, set()) <= {"queries", "package", "ecosystem", "name", "version", "page_token"}
    for value in wire_values(bodies):
        assert not str(value).startswith("/") and str(host.root) not in str(value) and "hub" not in str(value)


# -- the old Python --------------------------------------------------------------------------------------------------

def test_runs_on_python_39(tmp_path, fake):
    py = py39()
    if py is None:
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    root = tmp_path / "root"
    w = Host(root)
    hit(fake, record("DEBIAN-" + A, name="systemd", fixed="257-2"), name="systemd", version="257-1")
    fake.add_kev(A)
    lib = tmp_path / "lib"
    lib.mkdir()
    (lib / "off-limits.txt").write_text("")
    for folder in ("_lib", "cve"):
        for path in (HK / "tools" / folder).glob("*.py"):
            (lib / path.name).write_bytes(path.read_bytes())
    shutil.copytree(HK / "tools" / "_lib" / "tomli", lib / "tomli")    # the parser hkinv ships with, as the runner sends it
    (lib / "run").write_bytes((HK / "tools" / "cve" / "run").read_bytes())
    answers = {
        "dpkg-query -W": "systemd\t257-1\tsystemd\t257-1\tii \n" + "linux-image-%s\t%s\tlinux\t%s\tii \n" % (RELEASE, NEVER_RAN, NEVER_RAN),
        "dpkg-query -S": "systemd: /usr/lib/systemd/systemd\nlinux-image-%s: /boot/vmlinuz-%s\n" % (RELEASE, RELEASE),
        "dpkg-query -L": "/usr/lib/systemd/systemd\n",
        "apt-cache policy": "",
        "uname -r": RELEASE + "\n",
        "ss -HltnupS": "",
    }
    shim = textwrap.dedent('''
        import importlib.machinery, importlib.util, sys
        sys.path.insert(0, %(lib)r)
        import cvefeeds
        loader = importlib.machinery.SourceFileLoader("cve_run", %(run)r)
        spec = importlib.util.spec_from_loader(loader.name, loader)
        tool = importlib.util.module_from_spec(spec)
        loader.exec_module(tool)
        ANSWERS = %(answers)r
        POLICY = " 500 http://repo.example stable/main amd64 Packages\\n     release o=Debian,a=stable\\n"
        NAMES = "".join("%%s:\\n *** 1 500\\n        500 http://repo.example stable/main amd64 Packages\\n" %% n
                        for n in ("systemd", "linux-image-%(release)s"))
        def run(argv, timeout=10, errors="replace"):
            if argv[:2] == ["apt-cache", "policy"]:
                return 0, (POLICY if len(argv) == 2 else NAMES), ""
            key = " ".join(argv[:2])
            return (0, ANSWERS[key], "") if key in ANSWERS else (127, "", "not found")
        feeds = cvefeeds.Feeds(osv=%(osv)r, kev=%(kev)r, tracker=%(tracker)r, ubuntu=%(osv)r + "/ubuntu", pause=lambda s: None)
        sys.exit(tool.main(["--detail"], run=run, feeds=feeds, root=%(root)r))
    ''') % {"lib": str(lib), "run": str(lib / "run"), "answers": answers, "osv": fake.osv, "kev": fake.kev,
            "tracker": fake.tracker, "root": str(root), "release": RELEASE}
    r = subprocess.run([py, "-I", "-c", shim], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr + r.stdout
    assert "warn [%s]" % kev_key("systemd") in r.stdout and ": systemd 257-1; fixed in 257-2" in r.stdout


# -- hkinv's readers -------------------------------------------------------------------------------------------------

DEB = OsInfo("debian", "13", "", "Debian")
RPM = OsInfo("rocky", "9.8", "rhel", "Rocky")
PAC = OsInfo("rolling", "", "", "Rolling")


@pytest.mark.parametrize("info, argv", [(DEB, ["dpkg-query", "-L", "a", "b"]), (PAC, ["pacman", "-Qlq", "a", "b"]),
                                        (RPM, ["rpm", "-ql", "a", "b"])])
def test_package_files_is_one_call(info, argv):
    calls = []

    def run(a, timeout=10, errors="replace"):
        calls.append(a)
        return 0, "/usr/bin/a\n/usr/share/\n\npackage diverts others to: /x\n", ""
    assert hkinv.package_files(["b", "a"], info, run) == ({"/usr/bin/a"}, True)    # pacman marks a folder with a `/`
    assert calls == [argv]


def test_package_files_drop_a_folder_that_is_the_parent_of_another_line():
    """dpkg and rpm list a package's folders as lines of their own, ancestors included; a folder with no line under it
    (an empty one) is not told from a file."""
    out = "/.\n/usr\n/usr/bin\n/usr/bin/a\n/usr/lib/x\n/usr/lib/x/y\n/var/empty-dir\n/usr/lib\n"
    assert hkinv.package_files(["a"], DEB, lambda a, t=10, errors="replace": (0, out, "")) == (
        {"/usr/bin/a", "/usr/lib/x/y", "/var/empty-dir"}, True)
    assert hkinv.files_only(["/a", "/a/b", "relative", "/c/"]) == {"/a/b"}


def test_package_files_that_fail_say_so():
    assert hkinv.package_files(["a"], DEB, lambda a, t=10, errors="replace": (1, "", "no"))[1] is False


def test_setuid_files_keeps_off_limits_and_folders_out(tmp_path, monkeypatch):
    for name, mode in (("a", 0o4755), ("b", 0o755), ("c", 0o2755), ("off/d", 0o4755)):
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        path.write_text("x")
        path.chmod(mode)
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: ["/off*"])
    assert hkinv.setuid_files(["/a", "/b", "/c", "/off/d", "/off", "/missing"], str(tmp_path)) == {"/a", "/c"}


def cache_repo(root, repo, files=("repomd.xml",), when=None):
    folder = Path(root) / "var/cache/dnf" / repo / "repodata"
    folder.mkdir(parents=True, exist_ok=True)
    for name in files:
        (folder / name).write_text("x")
        if when is not None:
            os.utime(str(folder / name), (when, when))


def test_dnf_cache_is_the_newest_file_and_who_holds_updateinfo(tmp_path):
    assert hkinv.dnf_cache(str(tmp_path)) == (None, {})
    cache_repo(tmp_path, "appstream-0123456789abcdef", ("repomd.xml", "ab12-updateinfo.xml.zck"), 1000)
    cache_repo(tmp_path, "extras-fedcba9876543210", ("repomd.xml", "cd34-primary.xml.zck"), 2000)
    cache_repo(tmp_path, "a-1", ("repomd.xml",), 500)    # a folder without the hash keeps its whole name
    (tmp_path / "var/cache/dnf/packages").mkdir()    # no repodata: not a repository's metadata
    assert hkinv.dnf_cache(str(tmp_path)) == (2000, {"appstream": True, "extras": False, "a-1": False})


def test_dnf_repos_are_read_through_a_blank_after_each_line():
    said = "kernel-core\tbaseos\n\nopenssl\tbaseos\n\nlocal-app\t@commandline\n\n"
    asked = []

    def run(argv, timeout=10, errors="replace"):
        asked.append(argv)
        return 0, said, ""
    assert hkinv.dnf_repos(run) == ({"kernel-core": {"baseos"}, "openssl": {"baseos"}, "local-app": {"@commandline"}}, True)
    assert asked == [["dnf", "-C", "-q", "repoquery", "--installed", "--qf", "%{name}\\t%{from_repo}"]]


def test_an_empty_repository_is_no_repository():
    said = "local-app\t\n\nopenssl\tbaseos\n\n"    # dnf's history has no record of where it came from
    assert hkinv.dnf_repos(lambda a, t=10, errors="replace": (0, said, "")) == (
        {"local-app": {"@commandline"}, "openssl": {"baseos"}}, True)


@pytest.mark.parametrize("reply", [(1, "", "no cache"), (0, "", ""), (0, "name-only\n", ""), (0, "a\tb\tc\n", ""),
                                   (124, "", "")])
def test_dnf_repos_that_do_not_read_say_so(reply):
    assert hkinv.dnf_repos(lambda a, t=10, errors="replace": reply)[1] is False


def test_pacman_repos_are_the_installed_ones_by_a_marker_in_any_language():
    said = ("core acl 2.4.0-1 [installed]\ncore glibc 2.43-1\nextra webd 1.0-1 [installed: 0.9-1]\n"
            "vendor-kvm vkvm 1.0-1 [installiert]\nextra other 1-1\n")
    assert hkinv.pacman_repos(lambda a, t=10, errors="replace": (0, said, "")) == (
        {"acl": "core", "webd": "extra", "vkvm": "vendor-kvm"}, True)


def pacman_said(said, **options):
    return hkinv.pacman_repos(lambda a, t=10, errors="replace": (0, said, ""), **options)[0]


def test_pacmans_first_repository_that_holds_the_installed_version_wins():
    assert pacman_said("extra a 1-1 [installed]\nmultilib a 1-1 [installed]\n") == {"a": "extra"}
    # `both` is installed from core at 2.0-1; custom holds 1.9-1, and pacman marks it installed under that repository too
    assert pacman_said("custom both 1.9-1 [installed: 2.0-1]\ncore both 2.0-1 [installed]\n") == {"both": "core"}
    assert pacman_said("core both 2.0-1 [installed]\ncustom both 1.9-1 [installed: 2.0-1]\n") == {"both": "core"}
    assert pacman_said("custom both 1.9-1 [installed: 2.0-1]\nother both 1.8-1 [installed: 2.0-1]\n") == {"both": "custom"}


def test_a_testing_repository_listed_first_is_not_the_distributions_own_label():
    said = "core-testing glibc 2.1-1 [installed]\ncore glibc 2.1-1 [installed]\n"
    assert pacman_said(said) == {"glibc": "core-testing"}    # on its own: the first one holds that very version
    assert pacman_said(said, prefer=("core", "extra", "multilib")) == {"glibc": "core"}


@pytest.mark.parametrize("reply", [(1, "", "failed"), (0, "", ""), (0, "core acl [installed]\n", ""), (127, "", "")])
def test_pacman_repos_that_do_not_read_say_so(reply):
    assert hkinv.pacman_repos(lambda a, t=10, errors="replace": reply)[1] is False


@pytest.mark.parametrize("exe, argv, script", [
    ("/usr/bin/python3", ["python3", "-u", "/usr/bin/x"], "/usr/bin/x"),
    ("/usr/bin/python3.13", ["/usr/bin/python3", "/usr/bin/x", "-v"], "/usr/bin/x"),
    ("/usr/bin/python3", ["python3", "-W", "ignore", "/usr/bin/x"], "/usr/bin/x"),    # a flag's value is no script
    ("/usr/bin/python3", ["python3", "-X", "utf8", "/usr/bin/x"], "/usr/bin/x"),
    ("/usr/bin/perl5.38.2", ["perl", "/usr/sbin/x"], "/usr/sbin/x"),
    ("/usr/bin/ruby3.1", ["ruby", "/usr/sbin/x"], "/usr/sbin/x"),
    ("/usr/bin/node", ["node", "/usr/lib/x/server.js"], "/usr/lib/x/server.js"),
    ("/usr/bin/php8.2", ["php", "/srv/x.php"], "/srv/x.php"),
    ("/usr/bin/lua5.4", ["lua", "/srv/x.lua"], "/srv/x.lua"),
    ("/usr/bin/tclsh8.6", ["tclsh", "/srv/x.tcl"], "/srv/x.tcl"),
    ("/usr/bin/dash", ["sh", "/usr/local/bin/x.sh"], "/usr/local/bin/x.sh"),
    ("/usr/bin/bash", ["bash", "/usr/local/bin/x.sh"], "/usr/local/bin/x.sh"),
    ("/usr/bin/python3", ["python3", "/usr/share/doc/coreutils/"], "/usr/share/doc/coreutils"),    # dpkg spells it without
    ("/usr/bin/python3", ["python3", "//"], ""),
    ("/usr/bin/java", ["java", "-jar", "/usr/share/x/x.jar"], "/usr/share/x/x.jar"),    # a JVM holds its jar open, not mapped
    ("/usr/bin/java", ["java", "-cp", "/usr/share/x/lib", "Main"], ""), ("/usr/bin/java", ["java", "Main"], ""),
    ("/usr/bin/zsh", ["zsh", "/usr/local/bin/x.sh"], "/usr/local/bin/x.sh"),
    ("/usr/bin/python3", ["python3", "-m", "foo"], ""), ("/usr/bin/python3", ["python3", "x"], ""),
    ("/usr/bin/python3", ["python3"], ""), ("/usr/bin/python3", [], ""),
    ("/usr/bin/dash", ["sh", "-c", "/usr/bin/echo hi"], ""), ("/usr/bin/bash", ["bash", "-lc", "/usr/bin/echo hi"], ""),
    # only an interpreter has a script: a file another program was handed is not code
    ("/usr/bin/tail", ["tail", "-f", "/var/log/syslog"], ""), ("/usr/bin/cat", ["cat", "/etc/hostname"], ""),
    ("/usr/bin/less", ["less", "/usr/share/doc/x/README"], ""), ("/usr/bin/find", ["find", "/usr", "-name", "x"], ""),
    ("/usr/sbin/nginx", ["nginx", "-c", "/etc/nginx/nginx.conf"], ""), ("/usr/bin/vim", ["vim", "/etc/fstab"], ""),
    ("/usr/bin/pythonista", ["pythonista", "/usr/bin/x"], "")])
def test_only_an_interpreters_first_argument_that_is_no_option_is_its_script_when_absolute(exe, argv, script):
    assert hkinv.script_path(exe, argv) == script


@pytest.mark.parametrize("info, path, line", [
    (DEB, "/boot/vmlinuz-r1", "linux-image-r1:amd64: /boot/vmlinuz-r1\n"),
    (RPM, "/lib/modules/r1/vmlinuz", "linux-image-r1\t/lib/modules/r1/vmlinuz\n")])
def test_kernel_package_per_family(info, path, line):
    assert hkinv.kernel_package("r1", info, lambda a, t=10, errors="replace": (0, line, "")) == ("linux-image-r1", True)


def test_a_kernel_nobody_owns_is_an_answer():
    said = "dpkg-query: no path found matching pattern /boot/vmlinuz-r1\n"
    assert hkinv.kernel_package("r1", DEB, lambda a, t=10, errors="replace": (1, "", said)) == ("", True)
    assert hkinv.kernel_package("r1", DEB, lambda a, t=10, errors="replace": (127, "", ""))[1] is False


def test_one_detail_run_gives_the_card_and_the_detail(tool, host, fake):
    """keep_detail: a scheduled run passes --detail, and the card is that run less its `detail` block. So the card and
    everything housekeepd reads from it are the plain run's, and the detail is only in the detail block."""
    busy_host(host, fake)
    plain, detail = go(tool, host, fake), go(tool, host, fake, ["--detail"])
    assert plain.rc == detail.rc and [s.kind for s in blocks.segments(detail.text)].count("detail") == 1
    card = blocks.drop_detail(detail.text)
    assert blocks.segments(card) == blocks.segments(plain.text) and blocks.parse(card) == blocks.parse(plain.text)
    assert blocks.parse(detail.text) == blocks.parse(plain.text)
    assert "By package" in detail.text and "By package" not in card


# -- Ubuntu's own status ---------------------------------------------------------------------------------------------

def ubuntu_says(fake, cve, status, package="webd", codename="noble", fixed="", more=()):
    """Ubuntu's record of `cve` in its real shape (every top-level key, a package's statuses by release, `upstream`
    beside the releases): `status` for `package` in `codename`, `fixed` in `description` as Ubuntu keeps a fix. `more` are
    further (package, codename, status, description)."""
    statuses = {}
    for name, release, word, text in [(package, codename, status, fixed), (package, "upstream", "needs-triage", "")] + list(more):
        statuses.setdefault(name, []).append({"component": None, "description": text, "pocket": "security",
                                              "release_codename": release, "status": word})
    fake.ubuntu_records[cve] = {
        "id": cve, "bugs": [], "codename": None, "cvss3": None, "description": "A made-up flaw.", "impact": {},
        "mitigation": None, "notes": [], "notices": [], "notices_ids": [], "patches": {}, "priority": "medium",
        "published": "2026-11-01T00:00:00", "references": [], "status": "active", "tags": {}, "ubuntu_description": "",
        "updated_at": "2026-11-02T00:00:00",
        "packages": [{"name": name, "source": "https://ubuntu.example/" + name, "debian": "", "ubuntu": "", "statuses": rows}
                     for name, rows in statuses.items()]}


class UbuntuHost(Host):
    """An Ubuntu 24.04 host whose dpkg compares versions by their numbers (enough for the made-up ones here)."""

    def __call__(self, argv, timeout=10, errors="replace"):
        if argv[:2] == ["dpkg", "--compare-versions"]:
            self.calls.append(list(argv))
            if getattr(self, "dpkg_fails", False):
                return 2, "", "dpkg: error"
            a, op, b = argv[2:]
            def num(v):
                return [int(x) for x in re.findall(r"\d+", v)]
            assert op == "ge"
            return (0 if num(a) >= num(b) else 1), "", ""
        return super().__call__(argv, timeout, errors)


@pytest.fixture
def uhost(tmp_path):
    h = UbuntuHost(tmp_path)
    ubuntu(h, codename="noble")
    return h


def ubuntu_daemon(host, fake, *keys, vector=HIGH, addr="0.0.0.0"):
    """webd 1.0-1 from Ubuntu, running and listening on `addr`, with a record of each CVE in `keys`."""
    host.package("webd", "1.0-1", "Ubuntu")
    host.files["webd"] = ["/usr/sbin/webd"]
    host.running(50, "/usr/sbin/webd", "webd")
    host.ss = listener(addr, 8443, "webd", 50)
    hit(fake, *[record("UBUNTU-" + k, eco=UBUNTU, name="webd", vector=vector) for k in keys], name="webd", version="1.0-1",
        eco=UBUNTU)


def ubuntu_asked(fake):
    return [r[1] for r in fake.requests if r[1].startswith("/ubuntu/")]


def test_ubuntu_not_affected_clears_the_exposed_tier(tool, uhost, fake):
    ubuntu_daemon(uhost, fake, A)
    ubuntu_says(fake, A, "not-affected")
    r = go(tool, uhost, fake, ["--detail"])
    assert not r.findings and r.rc == 0 and r.metrics["exposed"] == 0
    assert "Ubuntu says not affected or fixed in this release: %s (webd)" % A in r
    assert "%s (webd): not-affected" % A in r
    assert ubuntu_asked(fake) == ["/ubuntu/%s.json" % A]


def test_ubuntu_not_affected_clears_the_known_exploited_tier(tool, uhost, fake):
    ubuntu_daemon(uhost, fake, A, vector=LOW, addr="127.0.0.1")
    fake.add_kev(A)
    ubuntu_says(fake, A, "not-affected")
    r = go(tool, uhost, fake, ["--detail"])
    assert not r.findings and r.metrics["kev"] == 0
    assert "%s (webd): not-affected" % A in r


@pytest.mark.parametrize("vector, kev", [(HIGH, False), (LOW, True)])
def test_ubuntu_no_such_package_in_this_release_pushes_and_says_so(tool, uhost, fake, vector, kev):
    ubuntu_daemon(uhost, fake, A, vector=vector)
    if kev:
        fake.add_kev(A)
    ubuntu_says(fake, A, "DNE")
    r = go(tool, uhost, fake, ["--detail"])
    assert (kev_key if kev else net_key)("webd") in r.findings
    assert "Ubuntu's status didn't clear it (Ubuntu has no such package in this release): %s (webd)" % A in r
    assert "%s (webd): DNE (Ubuntu has no such package in this release)" % A in r


def test_ubuntu_needs_triage_keeps_an_exposed_hit_on_the_card_with_no_push(tool, uhost, fake):
    ubuntu_daemon(uhost, fake, A)
    ubuntu_says(fake, A, "needs-triage")
    r = go(tool, uhost, fake, ["--detail"])
    assert not r.findings and r.rc == 0 and r.card[0].endswith("; 1 waiting on Ubuntu's triage")
    assert "Waiting on Ubuntu's triage for this host's release, so these packages don't push for being exposed: %s (webd)" % A in r


def test_the_wait_is_this_hosts_releases_and_a_container_of_another_release_still_pushes_the_same_cve(tool):
    """The host's package waits on Ubuntu's triage of this host's release; a kept container on another release isn't asked
    and pushes the same CVE. The summary counts what waits and the detail names it, so the wait doesn't read as the CVE
    not pushing."""
    host = tool.Subject("webd", UBUNTU, "1.0-1", packages={"webd"}, exposed={("", "webd"): {"tcp/8443"}}, runs=True)
    old = tool.Subject("webd", DEBIAN, "1.0-1", containers={"old"}, exposed={("old", "webd"): {"tcp/8443"}})
    for s in (host, old):
        v = s.vuln(A)
        v.rating, v.read = "high", True
    host.vulns[A].ubuntu = "needs-triage"
    judged = tool.judge(tool.Facts(subjects=[host, old], now=1793520000.0), {}, set())
    assert [f.key for f in judged.findings] == [net_key("container/old")]    # the container's push
    assert "Waiting on Ubuntu's triage for this host's release, so these packages don't push for being exposed: %s (webd)" % A \
        in about(judged.detail) and judged.card[0].endswith("; 1 waiting on Ubuntu's triage")


def test_ubuntu_needs_triage_on_a_known_exploited_hit_still_pushes(tool, uhost, fake):
    ubuntu_daemon(uhost, fake, A)
    fake.add_kev(A)
    ubuntu_says(fake, A, "needs-triage")
    r = go(tool, uhost, fake)
    assert kev_key("webd") in r.findings and not r.of("net", A)


def test_ubuntu_needs_triage_on_the_list_alone_says_no_wait(tool, uhost, fake):
    ubuntu_daemon(uhost, fake, A, vector=LOW)    # exposed (it listens on 0.0.0.0) but low: no push waits, so no line
    fake.add_kev(A)
    ubuntu_says(fake, A, "needs-triage")
    r = go(tool, uhost, fake, ["--detail"])
    assert kev_key("webd") in r.findings and "Waiting" not in r and "%s (webd): needs-triage" % A in r


def test_ubuntu_needs_triage_on_a_high_hit_no_listener_reaches_says_no_wait(tool, uhost, fake):
    """High, but only loopback listens here: not exposed, so no push is held back for being exposed, and the card says
    no wait (the other half of the test above: its hit is exposed and low)."""
    ubuntu_daemon(uhost, fake, A, addr="127.0.0.1")
    fake.add_kev(A)
    ubuntu_says(fake, A, "needs-triage")
    r = go(tool, uhost, fake, ["--detail"])
    assert kev_key("webd") in r.findings and not r.of("net", A)
    assert "Waiting" not in r and "%s (webd): needs-triage" % A in r


@pytest.mark.parametrize("word", ["needed", "pending", "deferred", "ignored"])
def test_ubuntu_saying_affected_pushes_as_before(tool, uhost, fake, word):
    ubuntu_daemon(uhost, fake, A)
    ubuntu_says(fake, A, word)
    r = go(tool, uhost, fake, ["--detail"])
    assert net_key("webd") in r.findings
    assert "Waiting" not in r and "Ubuntu says not affected or fixed" not in r    # no wait, and not on the cleared line
    assert "%s (webd): %s\n" % (A, word) in r.text


@pytest.mark.parametrize("word", ["needed", "pending", "deferred", "ignored"])
def test_the_detail_says_first_what_ubuntu_said_when_it_leaves_the_hit_pushing(tool, uhost, fake, word):
    """The reason when an Ubuntu answer doesn't settle a hit is in the detail's first section (since the user's pick of
    2026-12-08), and Ubuntu's own status, further down, has the hit's row; Ubuntu answered, so the summary counts nothing
    for it."""
    ubuntu_daemon(uhost, fake, A)
    ubuntu_says(fake, A, word)
    r = go(tool, uhost, fake, ["--detail"])
    assert net_key("webd") in r.findings and "Ubuntu" not in r.card[0]
    assert about(r.detail.splitlines()) == ["Ubuntu's status didn't clear it (Ubuntu says %s): %s (webd)" % (word, A)]
    assert "- %s (webd): %s" % (A, word) in r.detail.splitlines()    # and Ubuntu's own status, its row


def test_ubuntu_released_at_or_below_the_installed_version_clears(tool, uhost, fake):
    ubuntu_daemon(uhost, fake, A, B)
    fake.add_kev(B)
    ubuntu_says(fake, A, "released", fixed="1.0-1")
    ubuntu_says(fake, B, "released", fixed="0.9-4")
    r = go(tool, uhost, fake, ["--detail"])
    assert not r.findings
    assert "%s (webd): released in 1.0-1, at or below the installed 1.0-1" % A in r
    assert ["dpkg", "--compare-versions", "1.0-1", "ge", "1.0-1"] in uhost.calls


def test_ubuntu_released_above_the_installed_version_pushes(tool, uhost, fake):
    ubuntu_daemon(uhost, fake, A)
    ubuntu_says(fake, A, "released", fixed="1.0-2")
    r = go(tool, uhost, fake, ["--detail"])
    assert net_key("webd") in r.findings
    assert "%s (webd): released in 1.0-2, above the installed 1.0-1" % A in r


def test_dpkg_that_cannot_compare_pushes_and_says_why(tool, uhost, fake):
    ubuntu_daemon(uhost, fake, A)
    ubuntu_says(fake, A, "released", fixed="1.0-1")
    uhost.dpkg_fails = True
    r = go(tool, uhost, fake, ["--detail"])
    assert net_key("webd") in r.findings
    assert "Ubuntu's status didn't clear it (dpkg could not compare the versions): %s (webd)" % A in r


def test_ubuntu_not_answering_holds_the_asked_hits_back_and_the_run_is_incomplete(tool, uhost, fake):
    """Like OSV or KEV not answering (the user's pick, 2026-11-11, "Wait for the answer"): nothing prints for the hits
    Ubuntu was to be asked about, so nothing pushes and nothing closes, and the run is exit 3."""
    ubuntu_daemon(uhost, fake, A, B)
    fake.replies["/ubuntu"] = [("status", 503)] * 3
    r = go(tool, uhost, fake, ["--detail"])
    assert r.rc == 3 and set(r.findings) == {"cve:not-asked"}
    assert "Not answered: ubuntu.com did not answer (HTTP 503)" in r.text.splitlines()
    assert "%s (webd): no status (waiting: ubuntu.com did not answer)" % A in r    # the detail names what waits
    assert "; 2 Ubuntu statuses not read" in r.card[1]    # and the summary counts them, B never asked too
    assert r.findings["cve:not-asked"].text == "ubuntu.com did not answer (HTTP 503)" and "didn't clear it" not in r
    assert len(ubuntu_asked(fake)) == 3    # its tries for the first; the second isn't asked into the same silence


def test_ubuntu_not_answering_holds_back_a_known_exploited_hit_too(tool, uhost, fake):
    ubuntu_daemon(uhost, fake, A, vector=LOW)
    fake.add_kev(A)
    fake.replies["/ubuntu"] = [("status", 503)] * 3
    r = go(tool, uhost, fake)
    assert r.rc == 3 and set(r.findings) == {"cve:not-asked"}


def test_what_ubuntu_answered_before_it_fell_silent_stands(tool, uhost, fake):
    ubuntu_daemon(uhost, fake, A, B, C)
    ubuntu_says(fake, A, "not-affected")
    fake.replies["/ubuntu"] = [("pass",)] + [("status", 503)] * 3    # A's answer, then B's three tries
    r = go(tool, uhost, fake, ["--detail"])
    assert r.rc == 3 and set(r.findings) == {"cve:not-asked"}
    assert "Ubuntu says not affected or fixed in this release: %s (webd)" % A in r
    assert ubuntu_asked(fake) == ["/ubuntu/%s.json" % k for k in (A, B, B, B)]    # C isn't asked into the silence


def test_a_tapped_hit_is_never_asked_into_the_silence(tool, uhost, fake):
    """A tapped hit is not asked about and prints nothing either way: only A's tries are spent."""
    ubuntu_daemon(uhost, fake, A, B)
    fake.replies["/ubuntu"] = [("status", 503)] * 3
    r = go(tool, uhost, fake, ["expected=" + net_key("webd", B)])
    assert r.rc == 3 and set(r.findings) == {"cve:not-asked"} and ubuntu_asked(fake) == ["/ubuntu/%s.json" % A] * 3


def test_a_record_of_an_unknown_shape_costs_that_cve_alone(tool, uhost, fake):
    ubuntu_daemon(uhost, fake, A, B)
    fake.replies["/ubuntu"] = [("json", [])]    # A's answer: a list
    ubuntu_says(fake, B, "not-affected")
    r = go(tool, uhost, fake, ["--detail"])
    assert net_key("webd") in r.findings and not r.of("net", B) and r.rc == 0
    assert "Ubuntu's status didn't clear it (Ubuntu's record has an unknown shape): %s (webd)" % A in r
    assert ubuntu_asked(fake) == ["/ubuntu/%s.json" % A, "/ubuntu/%s.json" % B]    # once each, no tries again


@pytest.mark.parametrize("setup, why", [
    (lambda fake: None, "Ubuntu has no record of it"),
    (lambda fake: ubuntu_says(fake, A, "not-affected", package="other"), "Ubuntu's record has no entry for the package"),
    (lambda fake: ubuntu_says(fake, A, "not-affected", codename="jammy"), "Ubuntu's record has no entry for the release"),
    (lambda fake: ubuntu_says(fake, A, "maybe-later"), "Ubuntu's record has a status we don't know"),
    (lambda fake: ubuntu_says(fake, A, "released", fixed="see notes"), "Ubuntu's record has a fix with no version"),
    (lambda fake: ubuntu_says(fake, A, "released", fixed=["1.0-1"]), "Ubuntu's record has an unknown shape"),
    (lambda fake: ubuntu_says(fake, A, "not-affected", more=[("webd", "noble", "needed", "")]),
     "Ubuntu's record has entries that disagree"),
])
def test_ubuntu_record_that_cannot_tell_pushes_and_says_why(tool, uhost, fake, setup, why):
    ubuntu_daemon(uhost, fake, A)
    setup(fake)
    r = go(tool, uhost, fake, ["--detail"])
    assert net_key("webd") in r.findings
    assert "Ubuntu's status didn't clear it (%s): %s (webd)" % (why, A) in r


@pytest.mark.parametrize("body", [[], None, "x"])
def test_a_body_that_is_no_record_never_crashes_the_run(tool, uhost, fake, body):
    ubuntu_daemon(uhost, fake, A)
    fake.replies["/ubuntu"] = [("json", body)]
    r = go(tool, uhost, fake, ["--detail"])
    assert r.rc == 0 and net_key("webd") in r.findings and "Ubuntu's record has an unknown shape" in r
    assert r.card[0].endswith("; 1 Ubuntu status not read")


def test_an_id_that_starts_cve_but_is_none_is_not_asked_and_says_so(tool, uhost, fake):
    ubuntu_daemon(uhost, fake)
    hit(fake, record("CVE-2026-1", eco=UBUNTU, name="webd", vector=HIGH), name="webd", version="1.0-1", eco=UBUNTU)
    r = go(tool, uhost, fake, ["--detail"])
    assert r.rc == 0 and net_key("webd", "CVE-2026-1") in r.findings and not ubuntu_asked(fake)
    assert "Ubuntu's status didn't clear it (its ID names no CVE): CVE-2026-1 (webd)" in r


def test_ubuntu_is_asked_only_for_what_would_push(tool, uhost, fake):
    ubuntu_daemon(uhost, fake, A, B, C)
    fake.records[(UBUNTU, "webd", "1.0-1")][2]["severity"] = [{"type": "CVSS_V3", "score": LOW}]    # C: exposed, rated low
    r = go(tool, uhost, fake, ["--detail", "expected=" + net_key("webd", B)])
    assert ubuntu_asked(fake) == ["/ubuntu/%s.json" % A]    # B is tapped, C would not push
    assert "Ubuntu's status didn't clear it (Ubuntu has no record of it): %s (webd)" % A in r


def test_a_known_exploited_tap_skips_the_question(tool, uhost, fake):
    ubuntu_daemon(uhost, fake, A, vector=LOW)
    fake.add_kev(A)
    r = go(tool, uhost, fake, ["expected=" + kev_key("webd")])
    assert not r.findings and not ubuntu_asked(fake)


@pytest.mark.parametrize("tier", ["net", "kev"])
def test_a_tap_in_the_old_form_is_not_asked_of_ubuntu(tool, uhost, fake, tier):
    """`cve:<tier>:<ID>`, as stored before the carriers, is a tap of every carrier's member of that CVE: Ubuntu isn't asked
    about it, and its member prints, so the engine can copy the tap (it would be lost if Ubuntu's `needs-triage` held the
    member back and nothing printed)."""
    ubuntu_daemon(uhost, fake, A, vector=LOW if tier == "kev" else HIGH)    # kev: rated low, so its net member isn't asked
    if tier == "kev":
        fake.add_kev(A)
    ubuntu_says(fake, A, "needs-triage")
    r = go(tool, uhost, fake, ["expected=cve:%s:%s" % (tier, A)])
    assert r.of(tier, A) == {"cve:%s/webd:%s" % (tier, A)} and not ubuntu_asked(fake)


def test_a_kept_container_on_another_release_is_not_cleared_by_the_hosts(tool, uhost, fake):
    """The host's libc6 and a kept Debian 12 container's: Ubuntu's answer for this release is the host's alone."""
    uhost.package("libc6", "2.39-0ubuntu8", "Ubuntu")
    uhost.files["libc6"] = ["/usr/lib/libc.so.6"]
    uhost.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libc.so.6"])    # the host runs it: it would push too
    docker(uhost, [ctr("webapp", pid=70)])
    uhost.proc(70, "/usr/sbin/app", root=uhost.container_root("c70"))
    hit(fake, record("UBUNTU-" + A, eco=UBUNTU, name="libc6"), name="libc6", version="2.39-0ubuntu8", eco=UBUNTU)
    hit(fake, record("DEBIAN-" + A, eco="Debian:12", name="libc6"), name="libc6", version="2.36-9", eco="Debian:12")
    fake.add_kev(A, "GNU", "glibc")
    ubuntu_says(fake, A, "not-affected", package="libc6")
    r = go(tool, uhost, fake, ["--detail"])
    assert set(r.findings) == {kev_key("container/webapp")}    # the host's cleared, the container's not
    assert r.findings[kev_key("container/webapp")].text == "%s known exploited (GNU glibc): libc6 2.36-9 in container webapp" % A
    assert "Ubuntu says not affected or fixed in this release: %s (libc6)" % A in r
    assert ubuntu_asked(fake) == ["/ubuntu/%s.json" % A]


def test_ubuntu_with_no_release_name_is_not_asked_and_says_so(tool, host, fake):
    ubuntu(host)
    host.__class__ = UbuntuHost
    ubuntu_daemon(host, fake, A)
    r = go(tool, host, fake, ["--detail"])
    assert net_key("webd") in r.findings and not ubuntu_asked(fake)
    assert "Ubuntu's status didn't clear it (this release's name not known): %s (webd)" % A in r


def test_a_debian_host_never_asks_ubuntu(tool, host, fake):
    host.put("etc/os-release", 'ID=debian\nVERSION_ID=13\nVERSION_CODENAME=trixie\nPRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n')
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", vector=HIGH))
    fake.ubuntu_records[A] = {"id": A, "packages": [{"name": "webd", "statuses": [
        {"release_codename": "trixie", "status": "not-affected", "description": ""}]}]}
    r = go(tool, host, fake, ["--detail"])
    assert net_key("webd") in r.findings and not ubuntu_asked(fake) and "Ubuntu" not in r


def test_debian_unimportant_on_the_list_pushes_with_a_note(tool, host, fake):
    """The user's pick (2026-11-11, "Push, with a note"): known exploited outweighs Debian's rating; one Expected tap ends it."""
    openssl_on_kev(host, fake, urgency="unimportant")
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    r = go(tool, host, fake, ["--detail"])
    assert r.findings[kev_key("openssl")].text.endswith(": openssl 3.0-1") and r.metrics["kev"] == 1
    assert "1 known exploited, 1 of them running" in r
    assert "Known exploited, Debian rates it unimportant: %s (openssl)" % A in r.text.splitlines()
    assert "**Known exploited, Debian rates it unimportant**\n\n- %s (openssl)" % A in r and "(no push)" not in r
    tapped = go(tool, host, fake, ["--detail", "expected=" + kev_key("openssl")])
    assert not tapped.findings and "Debian rates it unimportant" not in tapped    # the tap ends the push and its note


def test_the_unimportant_note_names_only_what_a_push_names(tool, host, fake):
    """Debian's rating of a host package nothing runs must not sit beside a container's push for the same CVE."""
    openssl_on_kev(host, fake, urgency="unimportant")    # on the host, unimportant, and nothing runs it
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70)
    both = fake.vulns["DEBIAN-" + A]
    both["affected"].append(record("DEBIAN-" + A, eco="Debian:12", name="libc6")["affected"][1])
    hit(fake, both, name="libc6", version="2.36-9", eco="Debian:12")
    r = go(tool, host, fake, ["--detail"])
    assert r.findings[kev_key("container/db")].text.endswith(": libc6 2.36-9 in container db")
    assert "Debian rates it unimportant" not in r


def test_the_unimportant_note_names_a_containers_push_alone(tool, host, fake):
    """Only a container loads it: its push still carries Debian's rating."""
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70)
    hit(fake, record("DEBIAN-" + A, eco="Debian:12", name="libc6", urgency="unimportant"), name="libc6",
        version="2.36-9", eco="Debian:12")
    fake.add_kev(A, "GNU", "glibc")
    r = go(tool, host, fake)
    assert r.findings[kev_key("container/db")].text.endswith(": libc6 2.36-9 in container db")
    assert "Known exploited, Debian rates it unimportant: %s (libc6)" % A in r.text.splitlines()


def test_debian_unimportant_still_keeps_an_exposed_hit_off_net_while_its_kev_pushes(tool, host, fake):
    exposed_daemon(host, fake, record("DEBIAN-" + A, name="webd", vector=HIGH, urgency="unimportant"))
    host.files["webd"] = ["/usr/sbin/webd"]
    fake.add_kev(A, "VendorW", "Webd")
    r = go(tool, host, fake)
    assert sorted(r.findings) == [kev_key("webd")]


# -- Ubuntu's status beside the known-exploited words and a container's loads -----------------------------------------

def ubuntu_kept(host, name, pid, maps=(LIBC,)):
    """A kept container on the host's own release (Ubuntu 24.04), holding libc6 2.36-9."""
    root = kept(host, name, pid, maps=maps)
    (root / "etc/os-release").write_text('ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04.3 LTS"\n'
                                         "VERSION_CODENAME=noble\n")
    return root


def libc_on_kev_ubuntu(fake, fixed=None):
    hit(fake, record("UBUNTU-" + A, eco=UBUNTU, name="libc6", fixed=fixed), name="libc6", version="2.36-9", eco=UBUNTU)
    fake.add_kev(A, "GNU", "glibc")


def test_ubuntu_clears_a_kev_a_container_on_the_hosts_release_loads(tool, uhost, fake):
    docker(uhost, [ctr("db", pid=70)])
    ubuntu_kept(uhost, "c", 70)
    libc_on_kev_ubuntu(fake)
    ubuntu_says(fake, A, "not-affected", package="libc6")
    r = go(tool, uhost, fake, ["--detail"])
    assert not r.findings and "Ubuntu says not affected or fixed in this release: %s (libc6)" % A in r


@pytest.mark.parametrize("osv_fix", [None, "2.36-11"])
def test_a_kev_line_names_ubuntus_own_fix_for_this_release(tool, uhost, fake, osv_fix):
    docker(uhost, [ctr("db", pid=70)])
    ubuntu_kept(uhost, "c", 70)
    libc_on_kev_ubuntu(fake, fixed=osv_fix)
    ubuntu_says(fake, A, "released", package="libc6", fixed="2.36-10")
    f = go(tool, uhost, fake).findings[kev_key("container/db")]
    assert f.text == "%s known exploited (GNU glibc): libc6 2.36-9 in container db; fixed in 2.36-10, needs a rebuilt image" % A


def test_a_kev_no_container_loads_is_not_asked_of_ubuntu(tool, uhost, fake):
    docker(uhost, [ctr("db", pid=70)])
    ubuntu_kept(uhost, "c", 70, maps=(LOCALE,))
    libc_on_kev_ubuntu(fake)
    r = go(tool, uhost, fake, ["--detail"])
    assert not r.findings and not ubuntu_asked(fake)
    assert "- %s (GNU glibc): libc6 (container db)" % A in r


def test_a_debian_unimportant_kev_on_the_host_and_in_a_loading_container_pushes_both(tool, host, fake):
    """Debian's urgency is per subject, and pushes either way now: the note names only the host's copy."""
    openssl_on_kev(host, fake, urgency="unimportant")
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70)
    both = fake.vulns["DEBIAN-" + A]    # one DEBIAN-CVE record holds every release's entries, as OSV's do
    both["affected"].append(record("DEBIAN-" + A, eco="Debian:12", name="libc6")["affected"][1])
    hit(fake, both, name="libc6", version="2.36-9", eco="Debian:12")
    r = go(tool, host, fake, ["--detail"])
    assert r.findings[kev_key("openssl")].text.endswith(": openssl 3.0-1")    # both push: the host's package and the container
    assert r.findings[kev_key("container/db")].text.endswith(": libc6 2.36-9 in container db")    # are two carriers
    assert "Known exploited, Debian rates it unimportant: %s (openssl)" % A in r.text.splitlines()    # the host's copy alone
    assert "- %s (openssl)" % A in r.text.split("**Known exploited, Debian rates it unimportant**")[1]


# -- the card: its summary and two lines; all else first in --detail ---------------------------------------------------
# The user's pick, 2026-12-08, "One line per finding (Recommended)": one summary line and one line per finding; the
# info lines move to the detail; the summary keeps a count wherever the watch could not tell.

def changed(*programs):
    return hkinv.CHANGED_WORDS + ": " + "; ".join("%s (/usr/bin/%s -c /etc/%s.toml)" % (p, p, p) for p in programs)


def with_ubuntu(s, cve, ubuntu=None, unread=""):
    v = s.vuln(cve)
    v.rating, v.read, v.ubuntu, v.ubuntu_unread = "high", True, ubuntu, unread


def told_facts(tool, n=2):
    """Facts holding every line the card printed beside its summary until the pick: each thing the watch could not
    tell `n` times (1 or 2), an exposed Ubuntu package with four kinds of answer from Ubuntu (one that clears the hit,
    one in its triage, one not read, one that says the flaw stands), and a known-exploited package Debian rates
    unimportant, which a service runs. With n=2 the unrated records are three, one of them exposed by both programs, one
    tunnel has two reasons, and the exposure not known is three entries, one program's on two ports."""
    k = tool.Kernel("7.3.6-arch1-1", "7.3.6", not_open=["CVE-2024-36971"],
                    not_judged={tool.OSV_NO_RANGES: ["CVE-2016-5195"], tool.OSV_NO_RECORD: ["CVE-2010-3904"][:n - 1]})
    webd = tool.Subject("webd", UBUNTU, "1.0-1", packages={"webd"}, orphans={"webd"}, runs=True,
                        exposed={("", "webd"): {"tcp/8443"}})
    with_ubuntu(webd, A, "not-affected")
    with_ubuntu(webd, B, "needs-triage")
    with_ubuntu(webd, C, unread="Ubuntu has no record of it")
    with_ubuntu(webd, D, "needed")
    if n > 1:
        with_ubuntu(webd, E, unread="Ubuntu's record has an unknown shape")
    ssl = tool.Subject("openssl", DEBIAN, "3.0-1", packages={"libssl3"}, runs=True)
    ssl.vuln(A).unimportant = True
    web, lib = (UBUNTU, "webd", "1.0-1"), (UBUNTU, "libweb", "2.0-1")    # (ecosystem, package, version) of a record
    return tool.Facts(
        subjects=[webd, ssl], packages=9, asked=8, no_repository=1, now=1793520000.0, kernel=k,
        not_asked=["1 VendorA", "no package list: db2", "/opt/app/server"][:n + 1], not_asked_more=n,
        replaced=["nginx", "sshd"][:n],
        unrated={"webd": {web + (A,), lib + (B,)}, "nginx": {lib + (B,), (UBUNTU, "nginx", "1.26-1", C)}} if n > 1
        else {"webd": {web + (A,)}},
        undecided=n, advisories=set(["GHSA-1", "GHSA-2"][:n]),
        lists_unread=["db"], packages_unread=["libssl3"][:n - 1],
        tunnels_unknown=[("tunneld", "a template"), ("tunnelc", "no config named"), ("tunneld", "config not read")][:2 * n - 1],
        tunnels_changed=changed(*["tunnelx", "tunnely"][:n]), tunnels_changed_count=n,
        exposure_unknown=["kernel:41049", "svc:8080", "svc:8443"][:2 * n - 1])


def kev_of(*cves):
    return {c: {"vendorProject": "OpenSSL", "product": "OpenSSL", "dateAdded": "2020-01-02", "cveID": c} for c in cves}


ON_NOTHING = kev_of("CVE-2020-0001")    # a list read whole that names nothing here


def test_the_card_is_the_summary_and_the_unimportant_line_and_every_other_line_is_first_in_the_detail(tool):
    judged = tool.judge(told_facts(tool), kev_of(A), set())
    assert judged.card == [
        "Asked 8 of 9; 2 more not asked; 1 known exploited, 1 of them running; 3 exposed and rated high; 5 known CVEs, "
        "5 read, 0 with a fix; 2 kernel CVEs not judged; 3 unrated; 2 undecided; 2 advisories name no CVE; "
        "1 waiting on Ubuntu's triage; 2 Ubuntu statuses not read; "
        "2 file lists not read whole; 2 tunnels with targets not known; 2 tunnels whose config changed since start; "
        "3 with exposure not known",
        "Known exploited, Debian rates it unimportant: %s (openssl)" % A]
    assert about(judged.detail) == [    # the lines the card printed until the pick, in its words and order, but replaced
        #   files and Not asked (each whole in a section of its own) and Debian's unimportant line (still on the card)
        "Running kernel 7.3.6: none of the 1 known-exploited kernel CVE with version data is open; 2 more have none and "
        "are not judged",
        "1 package no repository has, with 5 known CVEs",
        "nginx: 2 unrated, webd: 2 unrated, 2 undecided, 2 advisories name no CVE",
        "Ubuntu says not affected or fixed in this release: %s (webd)" % A,
        "Waiting on Ubuntu's triage for this host's release, so these packages don't push for being exposed: %s (webd)" % B,
        "Ubuntu's status didn't clear it (Ubuntu has no record of it): %s (webd)" % C,
        "Ubuntu's status didn't clear it (Ubuntu says needed): %s (webd)" % D,
        "Ubuntu's status didn't clear it (Ubuntu's record has an unknown shape): %s (webd)" % E,
        "File lists not read whole, so all they hold counts as live: container db; host packages libssl3",
        "Tunnel targets not known, so every listener here counts as exposed through it: tunnelc (no config named), "
        "tunneld (a template, config not read)",
        changed("tunnelx", "tunnely"),
        "Exposure not known: kernel:41049, svc:8080, svc:8443"]
    detail = "\n".join(judged.detail)
    assert "**2 programs run replaced files**\n\n- nginx\n- sshd\n" in detail    # whole in its section, its count its title
    assert "**Not asked**\n\n- 1 VendorA\n- no package list: db2\n- /opt/app/server\n" in detail    # whole, as before
    assert "Not asked:" not in detail    # no cut copy


def test_each_count_says_one_in_the_singular(tool):
    judged = tool.judge(told_facts(tool, n=1), kev_of(A), set())
    assert judged.card[0].startswith("Asked 8 of 9; 1 more not asked; ") and judged.card[0].endswith(
        "; 1 kernel CVE not judged; 1 unrated; 1 undecided; 1 advisory names no CVE; 1 waiting on Ubuntu's triage; "
        "1 Ubuntu status not read; "
        "1 file list not read whole; 1 tunnel with targets not known; 1 tunnel whose config changed since start; "
        "1 with exposure not known")
    assert "**1 program runs replaced files**\n\n- nginx\n" in "\n".join(judged.detail)


def test_no_tunnel_list_is_a_clause_and_its_line_is_in_the_detail(tool):
    facts = tool.Facts(packages=4, asked=4, now=1793520000.0, tunnels_listed=False)
    judged = tool.judge(facts, ON_NOTHING, set())
    assert judged.card == ["Asked 4 of 4; none known exploited; 0 known CVEs, 0 read, 0 with a fix; no tunnel list"]
    assert about(judged.detail) == [hkinv.TUNNEL_NO_LIST]


def test_what_the_watch_did_tell_moves_with_no_count(tool):
    """Packages no repository has, replaced files, Ubuntu clearing a hit, and Ubuntu's word that a flaw stands are facts:
    the detail says them, and the summary has no clause for them."""
    webd = tool.Subject("webd", UBUNTU, "1.0-1", packages={"webd"}, orphans={"webd"}, runs=True,
                        exposed={("", "webd"): {"tcp/8443"}})
    with_ubuntu(webd, A, "not-affected")
    with_ubuntu(webd, C, "needed")
    facts = tool.Facts(subjects=[webd], packages=4, asked=4, no_repository=1, replaced=["nginx"], now=1793520000.0)
    judged = tool.judge(facts, ON_NOTHING, set())
    assert judged.card == ["Asked 4 of 4; none known exploited; 1 exposed and rated high; 2 known CVEs, 2 read, 0 with a fix"]
    assert about(judged.detail) == ["1 package no repository has, with 2 known CVEs",
                                    "Ubuntu says not affected or fixed in this release: %s (webd)" % A,
                                    "Ubuntu's status didn't clear it (Ubuntu says needed): %s (webd)" % C]
    assert "**1 program runs replaced files**" in judged.detail


def test_a_hit_in_ubuntus_triage_is_counted_as_one_ubuntu_could_not_tell_yet(tool):
    """The user's pick of 2026-11-11 had a `needs-triage` hit stay on the card with no push: its line is in the detail,
    and the summary counts it, as a thing not told yet."""
    webd = tool.Subject("webd", UBUNTU, "1.0-1", packages={"webd"}, runs=True, exposed={("", "webd"): {"tcp/8443"}})
    with_ubuntu(webd, B, "needs-triage")
    with_ubuntu(webd, C, "needs-triage")
    judged = tool.judge(tool.Facts(subjects=[webd], packages=4, asked=4, now=1793520000.0), ON_NOTHING, set())
    assert not judged.findings and judged.card == [
        "Asked 4 of 4; none known exploited; 2 known CVEs, 2 read, 0 with a fix; 2 waiting on Ubuntu's triage"]
    assert about(judged.detail) == ["Waiting on Ubuntu's triage for this host's release, so these packages don't push for "
                                    "being exposed: %s (webd), %s (webd)" % (B, C)]


def test_a_whole_run_with_nothing_untold_is_the_summary_alone(tool):
    judged = tool.judge(tool.Facts(packages=4, asked=4, now=1793520000.0), ON_NOTHING, set())
    assert judged.card == ["Asked 4 of 4; none known exploited; 0 known CVEs, 0 read, 0 with a fix"]
    assert judged.detail == []


def test_not_answered_stays_on_the_card_before_the_summary_and_its_counts(tool):
    facts = tool.Facts(packages=4, asked=4, undecided=1, now=1793520000.0, not_answered=["OSV did not answer"])
    judged = tool.judge(facts, ON_NOTHING, set())
    assert judged.card == ["Not answered: OSV did not answer",
                           "So far: Asked 4 of 4; none known exploited; 0 known CVEs, 0 read, 0 with a fix; 1 undecided"]
    assert about(judged.detail) == ["1 undecided"]

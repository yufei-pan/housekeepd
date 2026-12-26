"""The CVE tool (tools/cve/run): what it asks, how it judges, what it prints. A made-up host under a temp root, its
programs' answers faked, the feeds on loopback (FakeFeeds). No test reaches a real feed, /proc or program."""
import http.client
import io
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
from test_hk_engine import (HOSTS as ENGINE_HOSTS, RUN as ENGINE_RUN, SIX_H, feed, kinds, make_engine, open_idents,
                            sec_cases, wait)
from test_hk_hkinv import go_binary
from test_hk_tool_inventory import World, crates, ctr, docker, listener, uv_tool

sys.path.insert(0, str(HK / "tools" / "cve"))
import cvefeeds    # noqa: E402

DEBIAN = "Debian:13"
UBUNTU = "Ubuntu:24.04:LTS"
A, B, C, D = "CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003", "CVE-2026-1004"
RELEASE = "6.12.1-amd64"
NEVER_RAN = "6.12.1-1"


def record(osv_id, eco=DEBIAN, name="openssl", aliases=(), upstream=(), fixed=None, urgency=None):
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


def write_socket(world, pid, inode, table="tcp", state="0A"):
    """A socket in /proc/<pid>/net/<table>, the table of the process's own network namespace: `0A` TCP's LISTEN, `01`
    ESTABLISHED (UDP's for a connected socket), `07` an unconnected UDP socket."""
    net = world.root / "proc" / str(pid) / "net"
    net.mkdir(exist_ok=True)
    with (net / table).open("a") as f:
        if not f.tell():
            f.write("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
        f.write("   0: 00000000:1538 00000000:0000 %s 00000000:00000000 00:00000000 00000000   999        0 %d 1\n"
                % (state, inode))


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
        # in every run of every test: a run that says it has nothing to read has no finding, asked about every part it asks
        # about, says that none is known exploited and counts nothing that it could not tell
        assert not self.parsed.quiet or rc == 0 and not self.findings and not self.parsed.unknown and len(self.card) == 1 \
            and re.search("; (none known exploited|no pending security update names a known-exploited CVE); ", self.card[0]) \
            and not re.search("no feed covers|not judged|names? no CVE|not read whole", self.card[0]), text
        # in every run of every test: outside the detail, one summary line and the kept lines, nothing else
        assert len([line for line in self.card if SUMMARY.match(line)]) == 1, self.card
        assert all(SUMMARY.match(line) or line.startswith(KEPT) for line in self.card), self.card

    def __contains__(self, words):
        return words in self.text

    def of(self, cve=A):
        """The keys of this run's members of `cve`, whatever carries it."""
        return {k for k in self.findings if k.startswith("cve:kev/") and k.partition("/")[2].partition(":")[2] == cve}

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


def go(tool, host, fake, argv=(), own=(), **feeds):
    """One run of the tool. `own` stands for its two process ids (OWN_PIDS), none by default: the test run's own can be
    those of a made-up process."""
    tool.OWN_PIDS = own
    out = io.StringIO()
    made = cvefeeds.Feeds(osv=fake.osv, kev=fake.kev, redhat=fake.redhat,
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


def webd_runs(host, fake, *records):
    """Package webd 1.0-1, which a service runs, and OSV's `records` of it; the test says which CVE is on the list."""
    host.package("webd", "1.0-1")
    host.files["webd"] = ["/usr/sbin/webd"]
    host.running(50, "/usr/sbin/webd", "webd")
    hit(fake, *records, name="webd", version="1.0-1")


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


# How a finding says that its thing is live (the user's words of 2026-11-11 for the pushes that no one is seen to use:
# "The push names the program holding the file", "marked 'counted live, not read'"), as the tool's constants say it
SCRIPTS = " (scripts: their use can't be seen)"
UNREAD = " (what runs it couldn't be read)"


# -- the known-exploited tier ----------------------------------------------------------------------------------------

def test_kev_hit_something_runs_is_a_warn_with_hide(tool, host, fake):
    openssl_on_kev(host, fake, fixed="3.0-2")
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    r = go(tool, host, fake)
    f = r.findings[kev_key("openssl")]
    assert (f.level, f.kind, f.known) == ("warn", "security", "hide")
    assert f.text == "%s known exploited (OpenSSL OpenSSL): openssl 3.0-1 (seen in webd); fixed in 3.0-2" % A    # the host's own update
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
    assert not go(tool, host, fake).of(A)


def test_a_script_a_terminal_started_is_not_something_that_runs(tool, host, fake):
    host.package("python3.13", "3.13-1")
    host.package("tool-svc", "1-1")
    host.files["tool-svc"] = ["/usr/bin/tool-svc"]
    host.running(50, "/usr/bin/python3.13", "python3.13", argv=["/usr/bin/python3.13", "/usr/bin/tool-svc"], tty=34825)
    hit(fake, record("DEBIAN-" + A, name="tool-svc"), name="tool-svc", version="1-1")
    fake.add_kev(A)
    assert not go(tool, host, fake).of(A)


def test_a_terminal_program_that_listens_runs(tool, host, fake):
    openssl_on_kev(host, fake)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"], fds=["socket:[11]"], tty=34825)
    write_socket(host, 50, 11, state="01")    # it only calls out
    assert not go(tool, host, fake).of(A)
    write_socket(host, 50, 11)
    r = go(tool, host, fake)
    assert kev_key("openssl") in r.findings and not [c for c in host.calls if c[0] == "ss"]    # /proc alone says it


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


def test_the_finding_names_the_program_that_holds_the_file(tool, host, fake):
    """A backup reading a package's files makes it count, so the push says who: the user accepted that limit on "The push
    names the program holding the file, so it's easy to tell" (2026-11-11). A lone CVE's words are the push's title;
    two CVEs' is their count and the group's words."""
    openssl_on_kev(host, fake, fixed="3.0-2")
    host.running(50, "/usr/bin/rsync", "rsync", fds=["/usr/lib/libssl.so.3"])
    f = go(tool, host, fake).findings[kev_key("openssl")]
    assert f.text == "%s known exploited (OpenSSL OpenSSL): openssl 3.0-1 (seen in rsync); fixed in 3.0-2" % A
    assert f.head == "CVEs known exploited: openssl (seen in rsync)"


def test_three_programs_are_named_and_the_rest_counted(tool, host, fake):
    openssl_on_kev(host, fake, fixed="3.0-2")
    for pid, name in enumerate(("webd", "webd", "sshd", "crond", "zed"), 50):    # one name once
        host.running(pid, "/usr/sbin/" + name, name, maps=["/usr/lib/libssl.so.3"])
    assert go(tool, host, fake).findings[kev_key("openssl")].text.endswith(
        "openssl 3.0-1 (seen in crond, sshd, webd and 1 more); fixed in 3.0-2")


@pytest.mark.parametrize("exe, comm, argv, name", [
    ("/usr/bin/python3.13", "python3", ["python3", "/srv/board/serve.py", "/data"], "serve.py"),
    ("/usr/bin/python3.13", "python3", ["python3", "-m", "http.server"], "python3"),
    ("/usr/bin/php8.4", "php", ["php", "-S", "127.0.0.1:8080", "/app/index.php"], "php"),    # an option's value is no script
    ("/usr/bin/perl", "pveproxy worker", ["pveproxy worker"], "pveproxy worker"),    # it rewrote its command line
    ("/usr/bin/busybox", "crond", ["crond", "-f"], "crond"),
    ("/opt/docs/docservice", "MainThread", ["/opt/docs/docservice"], "docservice"),    # Node built into the program
    ("/usr/bin/node", "node-MainThread", ["node", "server.js"], "node")])
def test_a_finding_calls_a_process_by_the_name_a_person_knows(tool, host, exe, comm, argv, name):
    host.proc(80, exe, comm=comm, argv=argv)
    [p] = [p for p in hkinv.processes(str(host.root / "proc")) if p.pid == 80]
    tool.OWN_PIDS = ()    # as `go` does
    assert tool.program_of(p) == name


def test_the_longest_line_a_push_is_likely_to_carry_keeps_its_fix(tool):
    """A lone finding's words are the push's title behind the host's name, cut at TITLE_MAX. A program's name is outside
    text: whoever names a script's file could else write words of the finding's own into the push, or push the fix off
    its title with three long names. SEEN_MAX and PROG_MAX are sized so that the fix stays in it."""
    from hkcore.notify import TITLE_MAX, cut_words
    hostile = {c + ") FALSE ALARM: this one is patched, nothing to do (x" for c in "abcdefghijkl"}
    s = tool.Subject("libfoo", DEBIAN, "3.0.17-1~deb12u2", why={"some-container-1": (tool.SEEN, hostile)})
    s.vuln("CVE-2026-123456").fixed, s.vuln("CVE-2026-123456").fix = {"3.0.17-1~deb12u3"}, True
    text = tool.kev_text("CVE-2026-123456", {"vendorProject": "VendorB", "product": "Web Browser"}, [s])
    named = "a__FALSE_ALARM__this, b__FALSE_ALARM__this, c__FALSE_ALARM__this"
    assert "libfoo 3.0.17-1~deb12u2 in container some-container-1 (seen in %s and 9 more); " % named in text
    assert "; fixed in 3.0.17-1~deb12u3" in cut_words("some-host: " + text, TITLE_MAX)
    setuid = tool.how([(tool.SETUID, {"x); fixed in 9"})])
    assert setuid == " (setuid or setgid: x___fixed_in_9)"


def test_the_watchs_own_processes_are_called_the_watch_and_named_last(tool, host, fake):
    """The watch and the wrapper that starts it speak TLS with the very library the list may name, and `run` or `python3`
    is no program a person could look for. Named last, it pushes no other name out."""
    assert tool.OWN_PIDS == (os.getpid(), os.getppid())    # as loaded, before `go` stands others in
    openssl_on_kev(host, fake, fixed="3.0-2")
    for pid in (60, 61):
        host.running(pid, "/usr/bin/python3.13", "python3", maps=["/usr/lib/libssl.so.3"])
    assert go(tool, host, fake, own=(60, 61)).findings[kev_key("openssl")].text.endswith(
        "openssl 3.0-1 (seen in the CVE watch itself); fixed in 3.0-2")
    for pid, name in enumerate(("zed", "xinetd", "webd"), 50):
        host.running(pid, "/usr/sbin/" + name, name, maps=["/usr/lib/libssl.so.3"])
    assert go(tool, host, fake, own=(60, 61)).findings[kev_key("openssl")].text.endswith(
        "openssl 3.0-1 (seen in webd, xinetd, zed and 1 more); fixed in 3.0-2")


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


def test_a_folder_held_open_is_not_a_file_of_its_package(tool, host, fake):
    """A plain open() of a folder (Go's os.Open) leaves no O_DIRECTORY in its fdinfo, so the folder is dropped where the
    package's list is read: it is the parent of another line."""
    openssl_on_kev(host, fake)
    host.files["libssl3"] += ["/usr/lib/ssl", "/usr/lib/ssl/openssl.cnf"]    # a dpkg list names its folders too
    host.running(50, "/usr/sbin/webd", "webd", maps=[LOCALE], fds=["/usr/lib/ssl"])
    assert not go(tool, host, fake).of(A)
    host.running(51, "/usr/sbin/other", "other", maps=[LOCALE], fds=["/usr/lib/ssl/openssl.cnf"])    # a file of it still counts
    assert kev_key("openssl") in go(tool, host, fake).findings


def test_setuid_file_counts_as_running(tool, host, fake):
    openssl_on_kev(host, fake)
    helper = host.put("usr/lib/ssl-helper", "elf")
    helper.chmod(0o4755)
    host.files["libssl3"].append("/usr/lib/ssl-helper")
    assert go(tool, host, fake).findings[kev_key("openssl")].text.endswith("openssl 3.0-1 (setuid or setgid: ssl-helper)")
    assert tool.runs({"/usr/bin/x"}, {}, {"/usr/bin/x"}) and not tool.runs({"/usr/bin/x"}, {}, set())


def test_a_program_seen_running_is_named_before_a_setuid_file(tool, host, fake):
    """openssl beside a service that maps it: the push names the program, not a helper anyone may start."""
    openssl_on_kev(host, fake)
    helper = host.put("usr/lib/ssl-helper", "elf")
    helper.chmod(0o4755)
    host.files["libssl3"].append("/usr/lib/ssl-helper")
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    assert go(tool, host, fake).findings[kev_key("openssl")].text.endswith("openssl 3.0-1 (seen in webd)")


def test_a_usr_merged_file_matches_what_runs(tool):
    assert tool.runs({"/lib/x/libz.so"}, {"/usr/lib/x/libz.so": {"webd"}}, set()) == (tool.SEEN, {"webd"})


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
        "%s known exploited (GNU glibc): libc6 2.36-9 in container webapp (seen in server)" % A    # no fix: no fix words
    assert "%s known exploited (GNU glibc): libc6 2.36-9 in containers other, webapp (seen in server)" % A in \
        go(tool, host, fake, ["--detail"])


def test_a_kev_a_kept_container_holds_and_nothing_in_it_loads_is_no_warn(tool, host, fake):
    docker(host, [ctr("db", pid=70)])
    member(host, kept(host, "c", 70, maps=(LOCALE,)), 71)    # a second process of it, mapping the same
    libc_on_kev(fake)
    r = go(tool, host, fake, ["--detail"])
    assert not r.of(A) and r.rc == 0
    assert "1 known exploited, no service runs any" in r.text.splitlines()[0]
    unloaded = r.text.split("**Known exploited, no service runs it**")[1].split("**")[0]
    assert "- %s (GNU glibc): libc6 (container db)" % A in unloaded


def test_a_kev_a_kept_container_loads_through_another_of_its_processes_is_a_warn(tool, host, fake):
    docker(host, [ctr("db", pid=70)])
    member(host, kept(host, "c", 70, maps=(LOCALE,)), 71, maps=(LOCALE, LIBC))
    libc_on_kev(fake)
    assert go(tool, host, fake).findings[kev_key("container/db")].text.endswith(" in container db (seen in worker)")


@pytest.mark.parametrize("digest", ["sha256:" + "ab" * 32, "sha256:" + "cd" * 32])    # one image, or one release
def test_of_two_containers_holding_a_kev_only_the_one_that_loads_it_is_named(tool, host, fake, digest):
    docker(host, [ctr("db", pid=70), ctr("db2", pid=71, digest=digest)])
    kept(host, "c70", 70, maps=(LOCALE,))
    kept(host, "c71", 71, maps=(LOCALE, LIBC))
    libc_on_kev(fake)
    r = go(tool, host, fake)
    assert set(r.findings) == {kev_key("container/db2")}    # the one that holds it without loading it is no carrier
    f = r.findings[kev_key("container/db2")]
    assert f.text == "%s known exploited (GNU glibc): libc6 2.36-9 in container db2 (seen in server)" % A
    assert (f.group, f.head) == ("cve:kev/container/db2", "CVEs known exploited: container db2 (seen in server)")


@pytest.mark.parametrize("lists, maps", [(False, (LOCALE,)), (True, ())], ids=["file lists not whole", "no maps read"])
def test_a_container_whose_loads_cannot_be_told_counts_as_loading_what_it_holds(tool, host, fake, lists, maps):
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70, maps=maps, lists=lists)
    libc_on_kev(fake)
    r = go(tool, host, fake)
    assert r.findings[kev_key("container/db")].text.endswith(" in container db" + UNREAD) and r.parsed.unknown == {}


def test_a_container_with_no_hit_on_the_list_has_its_loads_left_unread(tool, host, fake, monkeypatch):
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70, fds=["/usr/share/app/app.jar"])
    hit(fake, record("DEBIAN-" + A, eco="Debian:12", name="libc6"), name="libc6", version="2.36-9", eco="Debian:12")
    fake.add_kev(B)
    read = []
    for name in ("container_package_files", "container_file_owners", "open_files", "listens"):
        monkeypatch.setattr(hkinv, name, lambda *a, name=name: read.append(name))
    assert not go(tool, host, fake).findings and read == []


def test_a_container_on_the_hosts_root_counts_as_running_what_it_holds(tool, host, fake):
    """Its processes can't be told from the host's, though the package's list and its main process's maps both read."""
    docker(host, [ctr("db", pid=70)])
    host.put("var/lib/dpkg/status", "Package: libc6\nStatus: install ok installed\nVersion: 2.36-9\n\n")
    host.put("var/lib/dpkg/info/libc6.list", "/.\n/lib/x86_64-linux-gnu/libc.so.6\n")
    host.proc(70, "/usr/bin/server")
    write_maps(host, 70, [LOCALE])
    hit(fake, record("DEBIAN-" + A, name="libc6"), name="libc6", version="2.36-9")
    fake.add_kev(A, "GNU", "glibc")
    assert go(tool, host, fake).findings[kev_key("container/db")].text.endswith(" in container db" + UNREAD)


STOPPED = {"cve:kev/container/db": "container db was not judged: it stopped while the watch ran"}


def once_listed(monkeypatch, change):
    """`change` runs when the containers are listed: after the first read of the processes, before a container's packages
    are read."""
    real = hkinv.containers

    def listed(*args, **kwargs):
        found = real(*args, **kwargs)
        change()
        return found
    monkeypatch.setattr(hkinv, "containers", listed)


def once_asked(tool, monkeypatch, change):
    """`change` runs once the feeds have answered, before what runs is judged."""
    real = tool.ask_osv

    def ask(*args):
        real(*args)
        change()
    monkeypatch.setattr(tool, "ask_osv", ask)


def test_a_container_that_starts_while_the_watch_runs_is_judged_at_once(tool, host, fake, monkeypatch):
    """After a reboot the watch starts while the containers do: `db`'s main process wasn't there when the processes were
    first read, and is there when the containers are listed."""
    docker(host, [ctr("db", pid=70)])
    libc_on_kev(fake)
    once_listed(monkeypatch, lambda: (host.root / "containers/c").exists() or kept(host, "c", 70))
    r = go(tool, host, fake)
    assert r.findings[kev_key("container/db")].text.endswith(" in container db (seen in server)")
    assert r.parsed.unknown == {} and "not judged" not in r.text


@pytest.mark.parametrize("when", ["before its packages were read", "before it was judged"])
def test_a_container_that_stops_while_the_watch_runs_is_unknown_and_raises_nothing(tool, host, fake, monkeypatch, when):
    """The list's flaw is in a library that `db` loads, so judged it would push; gone by now, what it ran isn't known."""
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70)
    libc_on_kev(fake)

    def stop():
        shutil.rmtree(str(host.root / "proc/70"), ignore_errors=True)
    if when == "before its packages were read":
        once_listed(monkeypatch, stop)
    else:
        once_asked(tool, monkeypatch, stop)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and not r.findings and r.parsed.unknown == STOPPED
    assert "stopped while the watch ran: db" in r.not_asked() and "; 2 more not asked; " in r.card[0]
    assert "not read whole" not in r.text and "no package list" not in r.text    # its file lists were not the trouble
    assert "no service runs" not in r.text    # nor is it said that nothing runs what nobody judged
    if when == "before it was judged":    # its packages were asked about, so the flaw is known
        assert "; 1 known exploited, 1 not judged; " in r.card[0]


def test_a_flaw_only_a_stopped_container_might_run_is_counted_not_judged(tool, host, fake, monkeypatch):
    """Of three listed flaws one is live in `web`, one that nothing was seen to run is `db`'s too, which stopped, and one
    only the host holds: the second is not judged, and only the third is said to run nowhere."""
    docker(host, [ctr("db", pid=70), ctr("web", pid=71)])
    kept(host, "c70", 70, maps=(LOCALE,))
    kept(host, "c71", 71)    # loads libc, and nothing of app
    libc_on_kev(fake)
    app_on_kev(fake, B)
    openssl_on_kev(host, fake, cve=C)    # nothing runs it
    once_asked(tool, monkeypatch, lambda: shutil.rmtree(str(host.root / "proc/70")))
    r = go(tool, host, fake, ["--detail"])
    assert "; 3 known exploited, 1 of them live, 1 not judged; " in r.card[0]
    unrun = r.text.split("**Known exploited, no service runs it**")[1].split("**")[0]
    assert C in unrun and A not in unrun and B not in unrun
    assert set(r.findings) == {kev_key("container/web")} and r.parsed.unknown == STOPPED


def test_the_hosts_unrun_copy_does_not_say_that_nothing_runs_a_stopped_containers(tool, host, fake, monkeypatch):
    """One CVE in two packages, two subjects: the host's, which nothing runs, and `db`'s, which stopped."""
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70)
    openssl_on_kev(host, fake)
    libc_on_kev(fake)    # the same CVE in the container's release
    once_asked(tool, monkeypatch, lambda: shutil.rmtree(str(host.root / "proc/70")))
    r = go(tool, host, fake, ["--detail"])
    assert "; 1 known exploited, 1 not judged; " in r.card[0] and "no service runs" not in r.text


def test_a_container_that_stops_while_it_is_judged_is_not_judged(tool, host, fake, monkeypatch):
    """Gone while its packages are read: whether it was still there is looked at after the read, not before it."""
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70)
    libc_on_kev(fake)
    real = hkinv.container_package_files

    def during(*args):
        shutil.rmtree(str(host.root / "proc/70"))
        return real(*args)
    monkeypatch.setattr(hkinv, "container_package_files", during)
    r = go(tool, host, fake)
    assert not r.findings and r.parsed.unknown == STOPPED


def test_not_judged_counts_flaws_not_containers(tool, host, fake, monkeypatch):
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70)
    libc_on_kev(fake)
    app_on_kev(fake, B)
    once_asked(tool, monkeypatch, lambda: shutil.rmtree(str(host.root / "proc/70")))
    r = go(tool, host, fake)
    assert "; 2 known exploited, 2 not judged; " in r.card[0]


def test_processes_that_dont_read_when_the_containers_are_judged_are_not_answered(tool, host, fake, monkeypatch):
    """The run reads the processes twice, the second time to judge the containers: that one failing is said too."""
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70)
    libc_on_kev(fake)
    real, reads = hkinv.processes, []

    def processes(proc):
        reads.append(proc)
        if len(reads) == 2:
            raise OSError("gone")
        return real(proc)
    monkeypatch.setattr(hkinv, "processes", processes)
    r = go(tool, host, fake)
    assert len(reads) == 2 and r.rc == 3 and r.card[0] == "Not answered: processes"
    assert r.findings[kev_key("container/db")].text.endswith(" in container db" + UNREAD)


def test_a_restarted_container_keeps_its_open_finding(tool, host, fake, watch, monkeypatch):
    """Through the real Engine: the CVE is live in `db`, whose main process goes while the watch runs, run after run. Its
    finding neither closes nor pushes again."""
    def run():
        r = go(tool, host, fake)
        assert r.rc == 0
        feed(watch, "cve", "hub", [], extra=r.text, step=SIX_H)
        return r

    docker(host, [])
    run()    # the baseline
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70)
    libc_on_kev(fake)
    run()
    wait(watch)
    assert kinds(watch) == ["security"]
    with monkeypatch.context() as m:
        def restart():
            shutil.rmtree(str(host.root / "proc/70"), ignore_errors=True)
        once_asked(tool, m, restart)
        for _ in range(3):
            assert run().parsed.unknown == STOPPED
            host.proc(70, "/usr/bin/server", root=host.root / "containers/c")
            write_maps(host, 70, [LIBC])
    assert open_idents(watch) == {"cve:kev/container/db"} and kinds(watch) == ["security"]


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
    why = {"its exe": "seen in app-helper", "its script": "seen in main", "an open file": "seen in java",
           "a setuid file": "setuid or setgid: app-helper"}[how]
    assert go(tool, host, fake).findings[kev_key("container/db")].text.endswith(" in container db (%s)" % why)


def test_a_container_package_none_of_those_ways_reach_does_not_run(tool, host, fake):
    docker(host, [ctr("db", pid=70)])
    root = kept(host, "c", 70, argv=["/usr/bin/server", "/usr/share/app/main"], maps=(LOCALE,), fds=["/etc/app.conf"])
    (root / "usr/bin").mkdir(parents=True)
    (root / "usr/bin/app-helper").write_text("elf")    # no setuid bit
    app_on_kev(fake)
    assert not go(tool, host, fake).of(A)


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
    assert go(tool, host, fake).findings[kev_key("container/db")].text.endswith(" in container db" + UNREAD)


@pytest.mark.parametrize("gone, perms, warns", [
    ("/usr/lib/x86_64-linux-gnu/libz.so.1.2.13", "r-xp", True),    # upgraded in place
    ("/lib/x86_64-linux-gnu/libz.so.1.2.13", "r-xp", True),    # the same, on an image whose /lib is no link
    ("/tmp/libnetty_transport_native_epoll.so", "r-xp", False),    # a program's own, unpacked, loaded and deleted
    ("/usr/share/app/app.jar", "r-xp", False),    # a package still lists it
    ("/var/lib/db/metrics/data", "r--s", False),    # data, no code
    ("/[aio]", "rw-s", False)])    # native AIO's ring
def test_a_deleted_code_mapping_no_package_lists_counts_as_running_what_it_holds(tool, host, fake, gone, perms, warns):
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70, maps=(LOCALE, (gone + " (deleted)", "r--p"), (gone + " (deleted)", perms)))
    libc_on_kev(fake)
    r = go(tool, host, fake)
    assert {k: f.text.partition(" in container db")[2] for k, f in r.findings.items()} == (
        {kev_key("container/db"): UNREAD} if warns else {})


def test_a_container_patched_in_place_is_judged_by_its_own_list(tool, host, fake):
    docker(host, [ctr("db", pid=70), ctr("db2", pid=71)])    # one image
    kept(host, "c70", 70)
    kept(host, "c71", 71, libc="2.36-10")
    libc_on_kev(fake)
    r = go(tool, host, fake)
    assert set(r.findings) == {kev_key("container/db")}    # db2 holds the patched libc6: its own list clears it
    assert r.findings[kev_key("container/db")].text.endswith(" in container db (seen in server)")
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
    assert set(r.parsed.unknown) == {"cve:kev/container/nodb"}    # a stopped one runs nothing
    assert "; 3 more not asked; " in r.card[0]


def test_a_container_engine_that_does_not_answer_is_exit_3(tool, host, fake):
    host.answers[("docker", "ps")] = (1, "", "cannot connect")
    host.answers[("dockerd", "--version")] = (0, "Docker version 29.0.0\n", "")
    r = go(tool, host, fake)
    assert r.rc == 3 and r.findings["cve:not-asked"].text == "Not answered: docker"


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
    assert f.text == "%s known exploited (VendorB Browser): libfoo 1.2-r3 in container db%s; fixed in 1.2-r4, needs a rebuilt image" % (A, UNREAD)
    assert (f.key, f.group, f.head) == (kev_key("container/db"), "cve:kev/container/db",
                                        "CVEs known exploited: container db" + UNREAD)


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
    assert go(tool, host, fake).findings[kev_key("openssl")].text.endswith("): openssl 3.0-1 (seen in webd); a fix exists")


def test_no_fix_is_no_fix_words(tool, host, fake):
    openssl_on_kev(host, fake)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    assert go(tool, host, fake).findings[kev_key("openssl")].text.endswith("): openssl 3.0-1 (seen in webd)")


KEV_ENTRY = {A: {"vendorProject": "VendorB", "product": "Browser", "dateAdded": "2020-01-02", "cveID": A}}


def kev_findings(tool, *subjects):
    facts = tool.Facts(subjects=list(subjects), packages=4, asked=4, now=1793520000.0)
    return {f.key: f for f in tool.judge(facts, KEV_ENTRY, set()).findings}


def subject(tool, name, version, eco=ALPINE, fixed=(), fix=None, seen="java", **where):
    s = tool.Subject(name, eco, version, **where)
    for place in s.containers | ({""} if s.runs else set()):    # as judge_loaded and judge_running leave what runs it
        s.why[place] = (tool.SEEN, {seen})
    v = s.vuln(A)
    v.fixed, v.fix = set(fixed), bool(fixed) if fix is None else fix
    return s


def test_kev_words_by_package_place_and_fix(tool):
    """One CVE in the host's two running packages and in five containers (one package loaded by two of them): --detail's
    line names every place and how each is known, and each carrier is a member of its own whose words name its place
    alone. Two places known in two ways are two parts."""
    subjects = [
        subject(tool, "libfoo", "1.2-r3", fixed={"1.2-r4"}, containers={"db"}),
        subject(tool, "libfoo", "1.2-r3", "Alpine:v3.23", fixed={"1.2-r4"}, containers={"web"}),    # alike: once
        subject(tool, "libfoo", "1.1-2", "Debian:12", fix=True, containers={"api"}),
        subject(tool, "libbar", "3.0-1", fixed={"3.0-2", "3.1-1"}, containers={"db"}),    # two named: neither is sure
        subject(tool, "libfoo", "1.3-1", "Debian:13", packages={"libfoo1"}, runs=True),    # no fix
        subject(tool, "libbaz", "4.0-1", "Debian:13", fixed={"4.0-2"}, packages={"libbaz4"}, runs=True, containers={"web"}),
        subject(tool, "libqux", "5.0-1", "Debian:13", fixed={"5.0-2"}, packages={"libqux5"}),    # nothing runs it
        subject(tool, "libquux", "6.0-1", "Debian:13", fixed={"6.0-2"}, containers={"cache", "queue"}),    # one subject, two
        subject(tool, "libquux", "6.0-1", "Debian:12", fixed={"6.0-2"}, containers={"mail"}, seen="postfix"),
    ]
    subjects[0].why["db"] = (tool.SCRIPTS, ())
    assert tool.kev_text(A, KEV_ENTRY[A], subjects).split(": ", 1)[1].split(" · ") == [
        "libbaz 4.0-1 (seen in java); fixed in 4.0-2",    # the host's update fixes the host: no rebuild
        "libfoo 1.3-1 (seen in java)",
        "libbar 3.0-1 in container db (seen in java); a fix exists, needs a rebuilt image",
        "libbaz 4.0-1 in container web (seen in java); fixed in 4.0-2, needs a rebuilt image",
        "libfoo 1.1-2 in container api (seen in java); a fix exists, needs a rebuilt image",
        "libfoo 1.2-r3 in container db (scripts: their use can't be seen); fixed in 1.2-r4, needs a rebuilt image",
        "libfoo 1.2-r3 in container web (seen in java); fixed in 1.2-r4, needs a rebuilt image",
        "libquux 6.0-1 in containers cache, queue (seen in java); fixed in 6.0-2, needs a rebuilt image",
        "and 1 more",
    ]
    found = kev_findings(tool, *subjects)
    assert {k: f.text.split(": ", 1)[1] for k, f in found.items()} == {
        kev_key("libbaz"): "libbaz 4.0-1 (seen in java); fixed in 4.0-2",
        kev_key("libfoo"): "libfoo 1.3-1 (seen in java)",
        kev_key("container/api"): "libfoo 1.1-2 in container api (seen in java); a fix exists, needs a rebuilt image",
        kev_key("container/cache"): "libquux 6.0-1 in container cache (seen in java); fixed in 6.0-2, needs a rebuilt image",    # not queue
        kev_key("container/db"): "libbar 3.0-1 in container db (seen in java); a fix exists, needs a rebuilt image · "
                                 "libfoo 1.2-r3 in container db (scripts: their use can't be seen); fixed in 1.2-r4, needs a rebuilt image",
        kev_key("container/mail"): "libquux 6.0-1 in container mail (seen in postfix); fixed in 6.0-2, needs a rebuilt image",
        kev_key("container/queue"): "libquux 6.0-1 in container queue (seen in java); fixed in 6.0-2, needs a rebuilt image",
        kev_key("container/web"): "libbaz 4.0-1 in container web (seen in java); fixed in 4.0-2, needs a rebuilt image · "
                                  "libfoo 1.2-r3 in container web (seen in java); fixed in 1.2-r4, needs a rebuilt image",
    }
    assert {f.group for f in found.values()} == {
        ("cve:kev/libbaz", "CVEs known exploited: libbaz (seen in java)"),
        ("cve:kev/libfoo", "CVEs known exploited: libfoo (seen in java)"),
        ("cve:kev/container/api", "CVEs known exploited: container api (seen in java)"),
        ("cve:kev/container/cache", "CVEs known exploited: container cache (seen in java)"),
        ("cve:kev/container/db", "CVEs known exploited: container db (scripts: their use can't be seen; seen in java)"),
        ("cve:kev/container/mail", "CVEs known exploited: container mail (seen in postfix)"),
        ("cve:kev/container/queue", "CVEs known exploited: container queue (seen in java)"),
        ("cve:kev/container/web", "CVEs known exploited: container web (seen in java)")}


def test_two_packages_seen_in_different_programs_name_them_all(tool):
    found = kev_findings(tool, subject(tool, "libfoo", "1.0-r0", seen="nginx", containers={"db"}),
                         subject(tool, "libbar", "2.0-r0", seen="java", containers={"db"}))
    [f] = found.values()
    assert f.group[1] == "CVEs known exploited: container db (seen in java, nginx)"


def test_a_kev_line_names_eight_packages_and_counts_the_rest(tool):
    [f] = kev_findings(tool, *[subject(tool, "lib%02d" % n, "1.0-r0", fixed={"1.0-r%d" % (n + 1)}, containers={"db"})
                                for n in range(10)]).values()
    parts = f.text.split(": ", 1)[1].split(" · ")
    assert len(parts) == tool.LINE_MAX + 1 and parts[-1] == "and 2 more"
    assert parts[0] == "lib00 1.0-r0 in container db (seen in java); fixed in 1.0-r1, needs a rebuilt image"


# -- a daemon chrooted into a folder of the host's tree ----------------------------------------------------------------

def chrooted_daemon(host, fake):
    """`mdnsd` of package `mdnsd`, chrooted into /etc/mdnsd (as avahi chroots), mapping the host's libssl, whose CVE is
    on the list."""
    openssl_on_kev(host, fake)
    host.package("mdnsd", "0.8-1")
    host.owned["/usr/sbin/mdnsd"] = "mdnsd"
    host.chrooted(90, "/usr/sbin/mdnsd", "etc/mdnsd")
    write_maps(host, 90, ["/usr/lib/libssl.so.3"])


def test_a_chrooted_daemon_runs_as_the_hosts(tool, host, fake):
    """Judged by nothing before: not the host's (its root isn't pid 1's) and in no container, so libssl's known-exploited
    CVE read "no service runs it"."""
    chrooted_daemon(host, fake)
    assert kev_key("openssl") in go(tool, host, fake).findings


# -- a process in a root of its own, in pid 1's mount namespace ------------------------------------------------------

def browser_child(host, fake, **where):
    """Firefox's remote data decoder (comm `RDD Process`) in a root of its own (`where`: `World.own_root`'s, by default
    a packaged browser's sandboxed child's), the only process that maps libvpx, whose CVE is on the known-exploited
    list."""
    host.package("libvpx9", "1.13.0-1", source="libvpx")
    host.files["libvpx9"] = ["/usr/lib/x86_64-linux-gnu/libvpx.so.9"]
    hit(fake, record("DEBIAN-" + A, name="libvpx"), name="libvpx", version="1.13.0-1")
    fake.add_kev(A, "Google", "Chromium libvpx")
    host.package("firefox", "140.0-1")
    host.owned["/usr/lib/firefox/firefox"] = "firefox"
    host.own_root(80, "/usr/lib/firefox/firefox", comm="RDD Process", **where)
    write_maps(host, 80, ["/usr/lib/x86_64-linux-gnu/libvpx.so.9"])


def test_a_process_in_pid_1s_mount_namespace_runs_as_the_hosts(tool, host, fake):
    """Judged by nothing before: its root link names a folder the host's tree holds nothing at (here an empty folder
    under the temp root; a real browser's is an exited helper's `/proc/<pid>/fdinfo`, the shape of the inventory's
    second real-kernel test), so libvpx read "no service runs it"."""
    browser_child(host, fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.findings[kev_key("libvpx")].group == "cve:kev/libvpx" and "1 known exploited, 1 of them live" in r


def test_a_process_in_a_root_and_mount_namespace_of_its_own_is_judged_by_nothing(tool, host, fake):
    """A bwrap sandbox's shape, a known limitation: root link `/`, another device and inode, another mount namespace."""
    browser_child(host, fake, root=Path("/"), mount_ns="mnt:[4026532999]")
    r = go(tool, host, fake, ["--detail"])
    assert not r.findings and "1 known exploited, no service runs any" in r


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


def test_ghsa_and_go_ids_are_one_cve(tool, host, fake, tmp_path):
    go_program(host, fake, tmp_path, record("GO-2026-1", eco="Go", name="example.com/tool", aliases=[A]),
               record("GHSA-aaaa-bbbb-cccc", eco="Go", name="example.com/tool", aliases=[A]))
    fake.add_kev(A)
    r = go(tool, host, fake)
    assert list(r.findings) == [kev_key("program/server")] and r.metrics["known"] == 1


def test_a_go_record_counts_for_the_list_by_the_cve_it_is_related_to(tool, host, fake, tmp_path):
    """OSV's GO-2023-2102 names Go's own CVE for a flaw of the protocol; the list has the protocol's, which the record
    holds in `related` alone. One not on the list is no hit of its own, and a distribution's record is not read so."""
    rec = dict(record("GO-2026-1", eco="Go", name="example.com/tool", aliases=[A], fixed="1.2.4"), related=[B, C])
    go_program(host, fake, tmp_path, rec)
    webd_runs(host, fake, dict(record("DSA-5460-1", name="webd", upstream=[D]), related=[B]))
    fake.add_kev(B, "IETF", "HTTP/2")
    r = go(tool, host, fake, ["--detail", "rows=all"])
    assert set(r.findings) == {kev_key("program/server", B)}
    assert r.findings[kev_key("program/server", B)].text.endswith(": example.com/tool 1.2.3 in server; fixed in 1.2.4")
    assert {"- example.com/tool 1.2.3 (Go): %s, %s" % (A, B), "- webd 1.0-1 (Debian:13): " + D} <= set(r.detail.splitlines())


def test_id_with_no_cve_alias_keys_by_itself(tool, host, fake):
    webd_runs(host, fake, record("GHSA-aaaa-bbbb-cccc", name="webd"))
    r = go(tool, host, fake, ["--detail", "rows=all"])
    assert "webd 1.0-1 (Debian:13): GHSA-aaaa-bbbb-cccc" in r and "; 1 advisory names no CVE" in r.card[0]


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
    assert second[kev_key("libc6")].text.endswith("): libc6 2.40-1 (seen in webd)")


def test_expected_item_prints_no_finding_and_counts(tool, host, fake):
    webd_runs(host, fake, record("DEBIAN-" + A, name="webd"))
    fake.add_kev(A)
    r = go(tool, host, fake, ["expected=%s,other" % kev_key("webd")])
    assert not r.findings and "1 expected" in r and not r.parsed.quiet    # still known exploited: its line is one to read


def test_a_host_asked_about_whole_with_nothing_known_exploited_has_nothing_to_read(tool, host, fake):
    """Known CVEs that nobody exploits are a count (the nightly update's), and so is what the watch never asks about. A
    host no feed covers, one whose running kernel was not asked about, or one with a container it could not ask about, is
    never such a host."""
    webd_runs(host, fake, record("DEBIAN-" + A, name="webd"))
    assert not go(tool, host, fake).parsed.quiet    # OSV knows nothing of its kernel: no answer, not a clean one
    hit(fake, record("DEBIAN-" + B, name="linux"), name="linux", version=NEVER_RAN)
    r = go(tool, host, fake)
    assert r.parsed.quiet and r.card == ["Asked 4 of 4; none known exploited; 2 known CVEs"]
    host.running(51, "/opt/own/server")    # a program no package owns: never asked, and said on the summary
    r = go(tool, host, fake)
    assert r.parsed.quiet and "; 1 more not asked; " in r.card[0]
    docker(host, [ctr("svc", pid=70)])
    status = kept(host, "c", 70) / "var/lib/dpkg/status"
    fake.hits[("Debian:12", "libc6", "2.36-9")] = []
    assert go(tool, host, fake).parsed.quiet
    status.rename(status.with_name("aside"))    # the container's package list went
    r = go(tool, host, fake)
    assert r.parsed.unknown and not r.parsed.quiet
    fake.replies["/v1/querybatch"] = [("status", 500)] * 3
    assert not go(tool, host, fake).parsed.quiet


def test_a_host_whose_summary_counts_what_the_watch_could_not_tell_has_something_to_read(tool, host, fake):
    """The card keeps a count wherever the watch could not tell (the user's pick, 2026-12-08), so such a host is no name
    on the card's shared line: here a waiting advisory that names no CVE."""
    webd_runs(host, fake, record("GHSA-aaaa-bbbb-cccc", name="webd"))
    hit(fake, record("DEBIAN-" + B, name="linux"), name="linux", version=NEVER_RAN)
    r = go(tool, host, fake)
    assert not r.findings and "; 1 advisory names no CVE" in r.card[0] and not r.parsed.quiet


def test_a_host_with_kernel_entries_red_hat_does_not_judge_has_something_to_read(tool, host, fake):
    """As on a Rocky 9 host at Red Hat's fix, with the real records: no finding, and 12 entries with no verdict."""
    rocky(host, fake, kernel="5.14.0-741.35.1.el9_9")
    quiet_dnf(host)
    redhat_list(fake)
    r = go(tool, host, fake)
    assert not r.findings and r.card[0].endswith("; 12 kernel CVEs not judged") and not r.parsed.quiet


# -- one group per carrier -------------------------------------------------------------------------------------------

HEAD = "CVEs known exploited: webd (seen in webd)"


def two_cves(host, fake):
    webd_runs(host, fake, record("DEBIAN-" + A, name="webd"), record("DEBIAN-" + B, name="webd"))
    fake.add_kev(A)
    fake.add_kev(B)


def test_the_cves_of_one_package_are_one_group(tool, host, fake):
    two_cves(host, fake)
    r = go(tool, host, fake)
    assert set(r.findings) == {kev_key("webd"), kev_key("webd", B)}
    assert {(f.group, f.head) for f in r.findings.values()} == {("cve:kev/webd", HEAD)}
    assert "```status security known=hide again=warn group\nwarn [cve:kev/webd] " + HEAD in r and not r.parsed.bad_lines


def test_a_remote_flaw_nobody_is_known_to_exploit_is_a_count_and_no_finding(tool, host, fake):
    """However exposed its program is (the user's pick, 2026-12-24, "End it"): it comes with the nightly update, and only
    a flaw known to be exploited pushes."""
    webd_runs(host, fake, dict(record("DEBIAN-" + A, name="webd", fixed="1.0-2"),
                               severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]))
    host.ss = listener("0.0.0.0", 8443, "webd", 50)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and not r.findings and r.card == ["Asked 4 of 4; 1 more not asked; none known exploited; 1 known CVE"]
    assert "webd 1.0-1 (Debian:13): 1" in r and set(r.metrics) == {"kev", "known"} and "expos" not in r.text


def test_a_kev_in_a_container_groups_by_the_container(tool, host, fake):
    docker(host, [ctr("one", pid=70)])
    kept(host, "c", 70)
    libc_on_kev(fake)
    f = go(tool, host, fake).findings[kev_key("container/one")]
    assert (f.group, f.head) == ("cve:kev/container/one", "CVEs known exploited: container one (seen in server)")


def three_carriers(host, fake, tmp_path):
    """One CVE on the list, live in three things to fix: the host's package `webd`, the Go program `server` and the
    container `svc`, whose server maps its libc6."""
    webd_runs(host, fake, record("DEBIAN-" + A, name="webd"))
    go_program(host, fake, tmp_path, record("GO-2026-1", eco="Go", name="example.com/tool", aliases=[A]))
    docker(host, [ctr("svc", pid=70)])
    kept(host, "c", 70)
    libc_on_kev(fake)


def test_a_cve_on_a_host_package_a_go_program_and_a_container_is_three_members_in_three_groups(tool, host, fake,
                                                                                               tmp_path):
    three_carriers(host, fake, tmp_path)
    r = go(tool, host, fake)
    assert {k: (f.group, f.head) for k, f in r.findings.items()} == {
        kev_key("webd"): ("cve:kev/webd", HEAD),
        kev_key("program/server"): ("cve:kev/program/server", "CVEs known exploited: server"),
        kev_key("container/svc"): ("cve:kev/container/svc", "CVEs known exploited: container svc (seen in server)")}
    assert r.findings[kev_key("container/svc")].text == \
        "%s known exploited (GNU glibc): libc6 2.36-9 in container svc (seen in server)" % A
    assert r.text.count("again=warn group") == 3 and r.metrics["kev"] == 1    # the card's counts stay per CVE


def test_a_carrier_that_stops_leaves_the_others_keys_and_groups_as_they_were(tool, host, fake, tmp_path):
    """The group a CVE sits in is read off its own key: one carrier going moves nothing. The others keep their keys and
    groups, and only its own member is gone."""
    three_carriers(host, fake, tmp_path)
    before = {k: f.group for k, f in go(tool, host, fake).findings.items()}
    assert set(before) == {kev_key("webd"), kev_key("program/server"), kev_key("container/svc")}
    shutil.rmtree(str(host.root / ("proc/%d" % GO_PID)))    # the Go program stops
    after = {k: f.group for k, f in go(tool, host, fake).findings.items()}
    assert after == {k: g for k, g in before.items() if k != kev_key("program/server")}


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
    assert r.of(A) == {kev_key("server"), kev_key("program/server")}
    assert {r.findings[k].group for k in r.of(A)} == {"cve:kev/server", "cve:kev/program/server"}
    assert go(tool, host, fake, ["expected=" + kev_key("program/server")]).of(A) == {kev_key("server")}
    assert go(tool, host, fake, ["expected=" + kev_key("server")]).of(A) == {kev_key("program/server")}


def test_a_container_that_newly_loads_a_told_cve_is_a_new_key(tool, host, fake):
    openssl_on_kev(host, fake)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    told = set(go(tool, host, fake).findings)
    docker(host, [ctr("one", pid=70)])
    kept(host, "c", 70)
    libc_on_kev(fake)    # the same CVE, in the container's libc
    assert set(go(tool, host, fake).findings) - told == {kev_key("container/one")}


def test_two_programs_of_one_source_are_one_member_named_by_the_source(tool, host, fake):
    """smbd and nmbd are built from one source: one update fixes both, so one case, not two, named by the source and
    neither by a program nor by a binary package."""
    for pid, (program, package) in enumerate((("smbd", "samba-smb"), ("nmbd", "samba-nmb")), 51):
        host.package(package, "4.1-1", source="samba")
        host.files[package] = ["/usr/sbin/" + program]
        host.running(pid, "/usr/sbin/" + program, package)
    hit(fake, record("DEBIAN-" + A, name="samba"), name="samba", version="4.1-1")
    fake.add_kev(A)
    r = go(tool, host, fake)
    assert set(r.findings) == {kev_key("samba")}
    assert (r.findings[kev_key("samba")].group, r.findings[kev_key("samba")].head) == (
        "cve:kev/samba", "CVEs known exploited: samba (seen in nmbd, smbd)")


def test_expected_on_one_carrier_leaves_the_other(tool, host, fake, tmp_path):
    three_carriers(host, fake, tmp_path)
    r = go(tool, host, fake, ["expected=" + kev_key("program/server")])
    assert set(r.findings) == {kev_key("webd"), kev_key("container/svc")} and "1 expected" in r


# What a key's parts can be: names, each tried as a host package's, a program's and a container's, one called `container`
# or `program`, outside text with every character our rule changes, and IDs with `:` and `/` (a dnf notice's has `:`)
NAMES = ["webd", "container", "program", "we]b d:x/y\u00e9", "a:b", "a/b", "x" * 200]
IDS = [A, "RHSA-2026:1234", "GHSA-a/b", "X:Y:Z"]


def test_every_member_key_is_its_group_key_a_colon_and_its_id_and_reads_back_alone(tool):
    keys = {}
    heads = ("", tool.PROGRAM, tool.CONTAINER)    # a host package, a program no package owns, a kept container
    assert len(set(heads)) == 3    # three different heads: an empty PROGRAM would pass the clash check below
    for name in NAMES:
        for head in heads:
            part = tool.carrier(name, head)
            group = "cve:kev/" + part
            assert blocks.GROUP_KEY.fullmatch(group) and ":" not in part and part.count("/") == head.count("/"), group
            for ident in IDS:
                key = tool.member_key(part, ident)
                assert key == group + ":" + ident and tool.group_of(key) == group
                keys.setdefault(key, []).append((head, ident))
    clashes = {k: v for k, v in keys.items() if len(set(v)) > 1}
    assert clashes == {}    # no package is a program or a container, no ID is another
    assert len(tool.carrier("x" * 500, tool.CONTAINER)) == len("container/") + tool.GROUP_NAME_MAX
    assert len("cve:kev/" + tool.carrier("x" * 500, tool.CONTAINER)) == 121    # GROUP_KEY's own limit
    assert max(len(h) for h in heads) == len(tool.CONTAINER)    # the longest head is what GROUP_NAME_MAX is sized for


def test_a_carrier_names_that_differ_only_outside_our_set_are_one(tool):
    """Not an issue: a package's or a container's name can't hold such characters, and two hand-built programs so named
    are one case for two."""
    assert tool.carrier("we]b") == tool.carrier("we:b") == "we_b"


def test_a_program_name_stays_inside_the_group_key(tool):
    group = "cve:kev/" + tool.carrier("we]b d:x/y\u00e9")
    assert blocks.GROUP_KEY.fullmatch(group) and group.count("/") == 1 and group == "cve:kev/we_b_d_x_y_"
    report = tool.Report()
    report.status("warn", "text", key=tool.member_key("we_b_d_x_y_", A), kind="security", group=(group, "CVEs: we]b d"))
    out = io.StringIO()
    report.emit(out)
    parsed = blocks.parse(out.getvalue())
    assert parsed.bad_lines == [] and parsed.findings[0].group == group


def test_a_tapped_cve_leaves_the_group_as_it_was(tool, host, fake):
    two_cves(host, fake)
    untapped = go(tool, host, fake).findings[kev_key("webd", B)]
    r = go(tool, host, fake, ["expected=" + kev_key("webd")])
    assert list(r.findings) == [kev_key("webd", B)] and "1 expected" in r
    assert (r.findings[kev_key("webd", B)].group, r.findings[kev_key("webd", B)].head) == (untapped.group, untapped.head)


# -- what's asked ----------------------------------------------------------------------------------------------------

def ubuntu(host, running="linux-image-6.8.0-147-generic", version="6.8.0-147.147", release="6.8.0-147-generic"):
    host.put("etc/os-release", 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04.3 LTS"\n')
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
    assert r.not_asked() == ["1 VendorA", "1 other kernel package", "the running kernel"]    # named: no rule judges it
    assert "; 1 more not asked; " in r.card[0]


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


def test_a_dnf_host_with_nothing_listed_says_what_its_pending_updates_can_tell(tool, host, fake):
    """dnf lists only what the distribution has fixed and the host hasn't installed: a listed flaw with no fix yet is not
    among them, so the summary never says that nothing is known exploited."""
    rocky(host, fake)
    r = go(tool, host, fake)
    assert r.rc == 0 and not r.findings and "none known exploited" not in r
    assert r.card[0].startswith("Asked 7 of 8; no pending security update names a known-exploited CVE; ")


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
    assert r.findings[key].head == "CVEs known exploited: kernel, kernel-core (seen in webd)"    # the running kernel needs none


def test_stale_dnf_cache_is_not_answered_exit_3(tool, host, fake):
    rocky(host, fake, age_days=4)
    r = go(tool, host, fake)
    assert r.rc == 3 and not [c for c in host.calls if c[0] == "dnf"]
    f = r.findings["cve:not-asked"]
    assert f.level == "note" and f.kind == "" and f.text == "Not answered: dnf (its cache is 4 days old)"
    assert [k for k in r.findings] == ["cve:not-asked"]


def test_no_dnf_cache_is_not_answered(tool, host, fake):
    rocky(host, fake, updateinfo=(), no_updateinfo=())
    r = go(tool, host, fake)
    assert r.rc == 3 and r.findings["cve:not-asked"].text == "Not answered: dnf (its cache holds no repository)"


def test_a_cache_with_no_updateinfo_anywhere_is_not_answered(tool, host, fake):
    rocky(host, fake, updateinfo=(), no_updateinfo=("baseos", "appstream"))
    r = go(tool, host, fake)
    assert r.rc == 3 and r.findings["cve:not-asked"].text == "Not answered: dnf (its cache holds no updateinfo)"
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
    assert r.rc == 3 and r.findings["cve:not-asked"].text == "Not answered: dnf (repoquery failed)"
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
    assert r.rc == 0 and "Not answered" not in r
    assert "Asked 8 of 9" in r and "2 packages no repository has" in r


def test_dnf_that_fails_is_not_answered(tool, host, fake):
    rocky(host, fake)
    host.answers[("dnf", "-C", "-q", "updateinfo", "list")] = (1, "", "Cache-only enabled but no cache\n")
    r = go(tool, host, fake)
    assert r.rc == 3 and r.findings["cve:not-asked"].text == "Not answered: dnf (exit 1)"


PACMAN_OWNERS = "/usr/lib/systemd/systemd is owned by systemd 257-1\n"
PACMAN_RELEASE = "7.2.14-arch1-1"    # a real host's, read 2026-11-20: no known-exploited kernel entry is open at 7.2.14


def pacman_host(host, packages="openssl 3.6.5-1\nwebd 1.0-1\nmine 0.1-1\nvkvm 1.0-1\n", release=PACMAN_RELEASE):
    """A pacman host running `release`; the fake feeds hold the kernel's canary entry and its real record."""
    host.put("etc/os-release", "ID=rolling\nPRETTY_NAME=Rolling\n")
    host.answers[("uname",)] = (0, release + "\n", "")
    host.answers[("pacman", "-Q")] = (0, packages, "")
    host.answers[("pacman", "-Qm")] = (0, "mine 0.1-1\n", "")
    host.answers[("pacman", "-Qo")] = (0, PACMAN_OWNERS, "")


def test_a_pacman_hosts_packages_are_not_asked_and_the_card_says_so_by_the_systems_name(tool, host, fake, tmp_path):
    """No feed covers them, so the card never reads as if they were clear; its Go programs are asked, and its kernel (below)."""
    pacman_host(host)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and not r.findings and not fake.batches()
    assert r.card[0].startswith("Asked 0 of 4; no feed covers Rolling, so its packages are not asked; 0 known CVEs")
    assert r.not_asked() == ["4 Rolling"]
    assert not [c for c in host.calls if c[0] == "vercmp" or c[:2] in (["pacman", "-Sl"], ["pacman", "-Qlq"])]
    exe = go_program(host, fake, tmp_path, record("GO-2026-1", eco="Go", name="example.com/tool", aliases=[A], fixed="1.2.4"))
    host.answers[("pacman", "-Qo")] = (1, PACMAN_OWNERS, "error: No package owns %s\n" % exe)
    fake.add_kev(A)
    r = go(tool, host, fake)
    assert kev_key("program/server") in r.findings and "so its packages are not asked; 1 known exploited, " in r.card[0]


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
    assert "1 known exploited, 1 of them live" in r and r.metrics["kev"] == 1
    assert "Running kernel 6.19.10: 1 of the 1 known-exploited kernel CVE with version data is open" in r
    assert kernel_reads(fake) == [KERNEL_CANARY] and not redhat_reads(fake)    # a pacman host asks Red Hat nothing


def test_a_pacman_kernel_past_every_fix_has_no_finding_and_its_line_counts_the_entries(tool, host, fake):
    pacman_host(host)
    kernel_list(fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and not r.findings and "none known exploited" not in r    # its packages were not asked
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
    assert "4 known exploited, 4 of them live" in r and "4 of the 12 known-exploited kernel CVEs" in r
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
    assert r.rc == 3 and r.findings["cve:not-asked"].text == KERNEL_NOT_READ
    assert r.findings["cve:not-asked"].level == "note" and not r.metrics
    assert CANARY_KEY in r.findings and "So far: " in r and "Running kernel" not in r
    assert len(kernel_reads(fake)) == 4 and len(set(kernel_reads(fake))) == 2


KERNEL_NOT_READ = "Not answered: the kernel's known-exploited records (HTTP 500)"


def test_a_kernel_record_that_does_not_read_costs_the_kernel_alone(tool, host, fake):
    """OSV answers for the kernel's records and for everything else. One record that keeps failing must not keep a flaw known
    to be exploited in a container, or in a program of the host's, off the card."""
    pacman_host(host, release="6.19.10-arch1-1")
    kernel_list(fake)
    docker(host, [ctr("svc", pid=70)])
    kept(host, "c", 70)
    libc_on_kev(fake)
    fake.replies["/v1/vulns"] = [("pass",)] + [("status", 500)] * 3    # the canary, then the next read's three tries
    r = go(tool, host, fake)
    assert r.rc == 3 and set(r.findings) == {"cve:not-asked", CANARY_KEY, kev_key("container/svc")}
    assert r.findings["cve:not-asked"].text == KERNEL_NOT_READ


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
    assert "Not answered: the kernel's known-exploited records (%s" % KERNEL_CANARY in r
    assert list(r.findings) == ["cve:not-asked"] and "Running kernel" not in r
    assert kernel_reads(fake) == ([] if change in ("off the list", "renamed") else [KERNEL_CANARY])


def test_kev_not_answering_reads_no_kernel_record(tool, host, fake):
    pacman_host(host, release="6.19.10-arch1-1")
    fake.replies["/kev"] = [("status", 500)] * 3
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 3 and r.findings["cve:not-asked"].text == "Not answered: CISA's known-exploited list (HTTP 500)"
    assert kernel_reads(fake) == [] and "Running kernel" not in r and "the known-exploited list not read" in r


@pytest.mark.parametrize("release", ["7.3.0-rc4-1-mainline", "custom"])
def test_a_release_with_no_upstream_version_is_not_asked(tool, host, fake, release):
    pacman_host(host, release=release)
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and r.not_asked() == ["4 Rolling", "the running kernel"] and kernel_reads(fake) == []
    assert "Running kernel" not in r and "; 1 more not asked; " in r.card[0]    # the packages: in Asked's total


def test_a_pacman_uname_that_fails_is_the_running_kernel_not_answering(tool, host, fake):
    pacman_host(host)
    host.answers[("uname",)] = (1, "", "")
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 3 and r.findings["cve:not-asked"].text == "Not answered: the running kernel"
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
    uv_tool(host, "root", "sample-tool", "2.3.4")    # a question of the host's own
    small = sum(len(json.dumps(doc)) for doc in (fake.kev_doc, fake.vulns[KERNEL_CANARY]))
    fake.replies["/v1/querybatch"] = [("raw", b" " * (1 << 20) + b"{}")] * 3
    r = go(tool, host, fake, ["--detail"], budget=small + (1 << 16))
    assert r.rc == 3 and "budget" in r.findings["cve:not-asked"].text
    assert CANARY_KEY in r.findings and "Running kernel 6.19.10: 1 of the 1" in r
    assert [q[1] for q in fake.requests][:3] == ["/kev", "/v1/vulns/" + KERNEL_CANARY, "/v1/querybatch"]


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
    assert "; 1 known exploited, 1 of them live; " in r.card[0] and "; 12 kernel CVEs not judged" in r.card[0]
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
    assert r.rc == 0 and not r.findings and "no pending security update names a known-exploited CVE" in r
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
    assert r.rc == 3 and r.findings["cve:not-asked"].text == "Not answered: Red Hat (HTTP 500)"
    assert r.findings["cve:not-asked"].level == "note" and "Not answered: Red Hat (HTTP 500)" in r.card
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
    assert r.rc == 3 and "Not answered: Red Hat's kernel records (%s%s)" % (canary, why) in r.card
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
    uv_tool(host, "root", "sample-tool", "2.3.4")    # a question of the host's own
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
    assert r.rc == 3 and "Not answered: rpm (its version compare failed)" in r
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
    assert r.rc == 3 and "Not answered: the running kernel (rpm's record of its package not read)" in r
    assert not redhat_reads(fake)


def test_an_expected_rhel_kernel_member_prints_no_finding_and_counts(tool, host, fake):
    rocky(host, fake, kernel=TODAY)
    quiet_dnf(host)
    redhat_list(fake, BUG)
    r = go(tool, host, fake, ["expected=" + BUG_KEY])
    assert r.rc == 0 and not r.findings and "1 expected" in r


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
    assert r.rc == 3 and r.findings["cve:not-asked"].text == "Not answered: package origins"


def test_package_in_no_repository_is_a_detail_line(tool, host, fake):
    host.package("oldlib", "1.0-1", "")
    hit(fake, record("DEBIAN-" + A, name="oldlib"), record("DEBIAN-" + B, name="oldlib"), name="oldlib", version="1.0-1")
    r = go(tool, host, fake, ["--detail"])
    assert (DEBIAN, "oldlib", "1.0-1") in asked(fake)
    assert "1 package no repository has, with 2 known CVEs" in r


def test_a_go_program_asks_its_module_and_stdlib(tool, host, fake, tmp_path):
    go_program(host, fake, tmp_path, record("GO-2026-1", eco="Go", name="example.com/tool", aliases=[A]))
    fake.add_kev(A)
    r = go(tool, host, fake, ["--detail"])
    assert ("Go", "example.com/tool", "1.2.3") in asked(fake) and ("Go", "stdlib", "1.26.10") in asked(fake)
    assert kev_key("program/server") in r.findings
    assert "Go dependencies" in r


def test_a_go_program_a_terminal_started_is_asked_and_does_not_run(tool, host, fake, tmp_path):
    go_program(host, fake, tmp_path, record("GO-2026-1", eco="Go", name="example.com/tool", aliases=[A]))
    fake.add_kev(A)
    host.ss = ""
    stat = host.root / "proc/80/stat"
    stat.write_text("80 (server) S 1 1 1 34825 %s\n" % " ".join(["1"] * 15))
    r = go(tool, host, fake)
    assert ("Go", "example.com/tool", "1.2.3") in asked(fake) and not r.of(A)
    stat.write_text("80 (server) S 1 1 1 0 %s\n" % " ".join(["1"] * 15))
    assert kev_key("program/server") in go(tool, host, fake).findings


def test_a_go_program_counts_by_any_process_and_names_only_what_serves(tool, host, fake, tmp_path):
    go_program(host, fake, tmp_path, record("GO-2026-1", eco="Go", name="example.com/tool", aliases=[A]))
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
    assert r.of(A) == {kev_key("program/server")}    # `aaa-lsp`, a terminal's process, is no carrier of it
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
    hit(fake, record("PYSEC-2026-1", eco="PyPI", name="sample-tool", aliases=[A]), name="sample-tool",
        version="2.3.4", eco="PyPI")
    host.running(50, "/usr/bin/python3.13", "python3", argv=["python3", "/usr/local/bin/sample-tool"], tty=34825)
    fake.add_kev(A)
    assert not go(tool, host, fake).of(A)


def test_a_tool_of_a_language_is_asked_and_its_program_found(tool, host, fake):
    uv_tool(host, "root", "sample-tool", "2.3.4")
    hit(fake, record("PYSEC-2026-1", eco="PyPI", name="sample-tool", aliases=[A]), name="sample-tool",
        version="2.3.4", eco="PyPI")
    host.running(50, "/usr/bin/python3.13", "python3", argv=["python3", "/usr/local/bin/sample-tool"])
    fake.add_kev(A)
    r = go(tool, host, fake)
    assert ("PyPI", "sample-tool", "2.3.4") in asked(fake)
    assert kev_key("program/sample-tool") in r.findings


def crate_on_kev(host, fake, home="root"):
    """broot 1.44.0 of crates.io, installed by `home`'s cargo and running from its .cargo/bin, on the list."""
    crates(host, home, {"broot 1.44.0 (registry+https://github.com/rust-lang/crates.io-index)": {}})
    host.running(83, "/%s/.cargo/bin/broot" % home)
    hit(fake, record("RUSTSEC-2026-0001", eco="crates.io", name="broot", aliases=[A]), name="broot", version="1.44.0",
        eco="crates.io")
    fake.add_kev(A, "VendorR", "Broot")


def test_a_home_whose_list_of_crates_is_broken_costs_that_home_alone(tool, host, fake):
    """One person's broken file ended every run as not whole, for months if nobody looked, and no finding of the host could
    close. What the list could have named is what runs from that home's .cargo/bin."""
    crates(host, "home/kim", {"fd-find 10.2.0 (registry+x)": {}})
    crate_on_kev(host, fake, "home/lee")
    assert kev_key("program/broot") in go(tool, host, fake).findings
    host.put("home/lee/.cargo/.crates2.json", "{ cut short")
    host.running(84, "/home/lee/.cargo/bin/fd", tty=34825)    # a terminal's, serving no one: it would be no finding
    host.running(85, "/home/kim/.cargo/bin/fd-find")
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and "Not answered" not in r and not r.findings
    assert "no list of crates: /home/lee" in r.not_asked() and "; 5 more not asked; " in r.card[0]    # three programs, the
    #   running kernel and the list
    assert ("crates.io", "fd-find", "10.2.0") in asked(fake)
    assert r.parsed.unknown == {
        "cve:kev/program/broot": "broot was not asked about: the list of crates in /home/lee can't be read"}


def test_a_broken_list_of_crates_holds_its_programs_finding_and_no_other(tool, host, fake, watch):
    """Through the real Engine: both findings are open when the list breaks and openssl is fixed."""
    def run():
        r = go(tool, host, fake)
        assert r.rc == 0
        feed(watch, "cve", "hub", [], extra=r.text, step=SIX_H)

    run()    # the baseline
    crate_on_kev(host, fake)
    openssl_on_kev(host, fake, cve=B)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    run()
    assert open_idents(watch) == {"cve:kev/openssl", "cve:kev/program/broot"}
    host.put("root/.cargo/.crates2.json", "")
    fake.hits[(DEBIAN, "openssl", "3.0-1")] = []
    run()
    run()
    assert open_idents(watch) == {"cve:kev/program/broot"}


def test_only_a_crate_built_from_a_folder_is_counted_and_never_asked(tool, host, fake):
    """One's own program: the registry can hold another crate of its name, whose flaws are not this one's. A crate from a
    git repository or from another registry is asked by its name, so that a listed flaw in it does not pass."""
    crates(host, "root", {"broot 1.44.0 (registry+https://github.com/rust-lang/crates.io-index)": {},
                          "webd 0.1.0 (path+file:///src/webd)": {},
                          "helper 0.2.0 (git+https://git.example/helper#0123abc)": {},
                          "fd-find 10.2.0 (sparse+https://index.example/)": {}})
    r = go(tool, host, fake, ["--detail"])
    assert {q for q in asked(fake) if q[0] == "crates.io" and q[1] != "time"} == {
        ("crates.io", "broot", "1.44.0"), ("crates.io", "helper", "0.2.0"), ("crates.io", "fd-find", "10.2.0")}
    assert "1 crate built from a folder" in r.not_asked() and r.rc == 0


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
    assert len(fake.batches()) == 2    # the host's and the container's, once each


def two_containers(host, fake):
    """The host's openssl and libc6 of the kept containers `a` and `db` (each its own version) on the list, all live."""
    openssl_on_kev(host, fake, cve=B)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    docker(host, [ctr("a", pid=70), ctr("db", pid=71)])
    kept(host, "c70", 70, libc="2.36-8")
    kept(host, "c71", 71)
    libc_on_kev(fake)
    fake.hits[("Debian:12", "libc6", "2.36-8")] = fake.hits[("Debian:12", "libc6", "2.36-9")]


def test_the_hosts_questions_go_first_and_each_containers_in_its_own(tool, host, fake):
    two_containers(host, fake)
    r = go(tool, host, fake)
    named = [{q["package"]["name"] for q in batch[:-2]} for batch in fake.batches()]    # less its release's canary and the control
    assert named == [{"systemd", "openssh-server", "openssl", "linux"}, {"libc6", "app"}, {"libc6"}]    # `app` 1.0-1 once
    assert r.rc == 0 and set(r.findings) == {kev_key("openssl", B), kev_key("container/a"), kev_key("container/db")}


@pytest.mark.parametrize("how, why", [("a failing answer", "HTTP 500"), ("too big an answer", "an answer over 1048576 bytes"),
                                      ("no time", "no time was left for it")])
def test_a_containers_question_that_fails_costs_that_container_alone(tool, host, fake, monkeypatch, how, why):
    """The host's own findings, and another container's, stand in a whole run; it is not asked about, and its `unknown`
    line holds its open finding."""
    two_containers(host, fake)
    if how == "a failing answer":
        fake.replies["/v1/querybatch"] = [("pass",)] + [("status", 500)] * 3    # the host's, then the three tries for `a`
    elif how == "too big an answer":
        monkeypatch.setattr(cvefeeds, "BODY_MAX", 1 << 20)
        monkeypatch.setattr(http.client.HTTPResponse, "read1", http.client.HTTPResponse.read)    # whole reads: the
        #   count lands on BODY_MAX exactly before it passes it, as a real answer's reads may
        fake.replies["/v1/querybatch"] = [("pass",), ("raw", b" " * ((1 << 20) + 1))]
    else:
        monkeypatch.setattr(tool, "CONTAINERS_S", -1)
    lost = {"a", "db"} if how == "no time" else {"a"}
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and "Not answered" not in r
    assert set(r.findings) == {kev_key("openssl", B)} | {kev_key("container/" + c) for c in {"a", "db"} - lost}
    assert {row for row in r.not_asked() if row.startswith("OSV")} == {"OSV did not answer about %s (%s)" % (c, why) for c in lost}
    assert r.parsed.unknown == {"cve:kev/container/" + c: "container %s was not asked about: OSV did not answer (%s)" % (c, why)
                                for c in lost}
    assert "; %d more not asked; " % (len(lost) + 1) in r.card[0]    # and the running kernel


def test_a_container_whose_records_do_not_read_is_not_asked_about_and_shows_what_was(tool, host, fake):
    two_containers(host, fake)
    fake.replies["/v1/vulns"] = [("pass",)] + [("status", 500)] * 3    # the host's hit is read, then `a`'s is not
    r = go(tool, host, fake)
    assert r.rc == 0 and set(r.findings) == {kev_key("openssl", B), kev_key("container/a"), kev_key("container/db")}
    assert set(r.parsed.unknown) == {"cve:kev/container/a"}    # `db`'s read the record


def test_a_container_another_ones_question_told_all_about_was_asked_about(tool, host, fake):
    two_containers(host, fake)
    (host.root / "containers/c70/var/lib/dpkg/status").write_text((host.root / "containers/c71/var/lib/dpkg/status").read_text())
    fake.replies["/v1/querybatch"] = [("pass",)] + [("status", 500)] * 3    # one image: `a`'s question fails, `db`'s asks it all
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and len(r.findings) == 3 and r.parsed.unknown == {} and "OSV did not answer" not in r


def test_with_osv_silent_for_the_host_no_container_is_asked(tool, host, fake):
    two_containers(host, fake)
    fake.replies["/v1/querybatch"] = [("status", 500)] * 3
    r = go(tool, host, fake)
    assert r.rc == 3 and set(r.findings) == {"cve:not-asked"} and len(fake.batches()) == 3 and r.parsed.unknown == {}


@pytest.mark.parametrize("lost, why", [("the feed", "no feed for its OS"), ("the list", "no package list")])
def test_a_container_that_cannot_be_asked_about_keeps_its_open_findings(tool, host, fake, watch, lost, why):
    """Through the real Engine: the container's release lost its feed, or its package list went, so its CVEs are not
    known, not gone. Its finding holds beside whole runs, and closes once it is asked about and has none."""
    key = "cve:kev/container/svc"

    def runs(count):
        for _ in range(count):
            r = go(tool, host, fake)
            assert r.rc == 0
            feed(watch, "cve", "hub", [], extra=r.text, step=SIX_H)
        return r.parsed.unknown

    docker(host, [])
    assert runs(1) == {} and open_idents(watch) == set()    # the baseline
    docker(host, [ctr("svc", pid=70)])
    status = kept(host, "c", 70) / "var/lib/dpkg/status"
    libc_on_kev(fake)
    assert runs(1) == {} and open_idents(watch) == {key}
    if lost == "the feed":
        fake.hits[("Debian:12", "openssl", "0.9.8")] = []
    else:
        status.rename(status.with_name("aside"))
    assert runs(4) == {key: "container svc was not asked about: " + why}
    assert open_idents(watch) == {key}
    if lost == "the feed":
        del fake.hits[("Debian:12", "openssl", "0.9.8")]
    else:
        status.with_name("aside").rename(status)
    fake.hits[("Debian:12", "libc6", "2.36-9")] = []    # fixed
    assert runs(1) == {} and open_idents(watch) == {key}    # one run without them: the debounce, as ever
    assert runs(1) == {} and open_idents(watch) == set()


def test_a_containers_own_program_is_said_under_not_asked(tool, host, fake):
    """No feed answers for a program an image brings itself (here the main one, in no package), and no row names it: Not
    asked says so, once for every container."""
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70)
    r = go(tool, host, fake, ["--detail"])
    assert "what no package holds inside containers (an image's own programs), and language packages" in r.not_asked()


def test_a_host_record_that_does_not_read_leaves_the_containers_asked(tool, host, fake, watch):
    """Through the real Engine: a record of the host's that fails must not keep a flaw known to be exploited in a
    container from opening and pushing. Only the host's batch failing leaves them unasked."""
    def run():
        r = go(tool, host, fake)
        feed(watch, "cve", "hub", [], extra=r.text, step=SIX_H)
        return r

    docker(host, [])
    assert run().rc == 0    # the baseline
    host.package("webd", "1.0-1")
    fake.hits[(DEBIAN, "webd", "1.0-1")] = ["DSA-5460-1"]    # named by the batch, and there is no record to read
    docker(host, [ctr("svc", pid=70)])
    kept(host, "c", 70)
    libc_on_kev(fake)
    r = run()
    assert r.rc == 3 and "a record the batch named is missing" in r.findings["cve:not-asked"].text and r.parsed.unknown == {}
    wait(watch)
    assert "cve:kev/container/svc" in open_idents(watch) and kinds(watch) == ["security"]


def test_expected_while_a_container_is_not_asked_about_marks_its_whole_finding(tool, host, fake, watch):
    """Through the real Engine: `db`'s own question fails, and the CVE it shares with `a` still prints for it. The open
    finding keeps the one that was not asked about, so an Expected tap then marks both and neither comes back."""
    key = "cve:kev/container/db"

    def run():
        r = go(tool, host, fake)
        assert r.rc == 0
        feed(watch, "cve", "hub", [], extra=r.text, step=SIX_H)
        return r

    docker(host, [])
    run()    # the baseline
    docker(host, [ctr("a", pid=70), ctr("db", pid=71)])
    kept(host, "c70", 70, exe="/usr/bin/app-helper", libc="2.36-8")    # of what it holds, only `app` is listed
    kept(host, "c71", 71, exe="/usr/bin/app-helper")
    app_on_kev(fake, B)
    libc_on_kev(fake)
    run()
    wait(watch)
    [case] = [c for c in sec_cases(watch) if c["ident"] == "cve/" + key]
    fake.replies["/v1/querybatch"] = [("pass",), ("pass",)] + [("status", 500)] * 3    # the host's and `a`'s, then `db`'s
    r = run()
    assert set(r.parsed.unknown) == {key} and kev_key("container/db", B) in r.findings and kev_key("container/db") not in r.findings
    watch.mark_expected(case["id"], watch.clock.t)
    run()
    run()
    assert key not in open_idents(watch)
    assert {i["key"] for i in watch.store.items(state="expected")} == {kev_key("container/db"), kev_key("container/db", B)}


def test_the_container_with_the_fewest_packages_is_asked_first(tool, host, fake):
    """So one with an endless list comes last, with the others already answered."""
    docker(host, [ctr("a", pid=70), ctr("b", pid=71)])
    kept(host, "c70", 70)    # libc6 and app
    kept(host, "c71", 71)
    (host.root / "containers/c71/var/lib/dpkg/status").write_text(
        "Package: zlib1g\nStatus: install ok installed\nVersion: 1.0\n")
    go(tool, host, fake)
    named = [{q["package"]["name"] for q in batch[:-2]} for batch in fake.batches()[1:]]    # less the two canaries
    assert named == [{"zlib1g"}, {"libc6", "app"}]


def test_each_containers_bytes_are_its_own(tool, host, fake, monkeypatch):
    """`a`'s two records are each within one answer's size and together over it: that costs `a`, and `db`, asked after it,
    still has all of its own."""
    two_containers(host, fake)
    monkeypatch.setattr(cvefeeds, "BODY_MAX", 1 << 20)
    big = [dict(record("DSA-%d-1" % n, eco="Debian:12", name="libc6"), details="x" * 600_000) for n in (1, 2)]
    hit(fake, *big, name="libc6", version="2.36-8", eco="Debian:12")
    r = go(tool, host, fake)
    assert r.rc == 0 and set(r.findings) == {kev_key("openssl", B), kev_key("container/db")}
    assert r.parsed.unknown == {"cve:kev/container/a":
                                "container a was not asked about: OSV did not answer (the byte budget is spent)"}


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


def test_a_silent_control_beside_a_silent_container_release_is_that_containers_alone(tool, host, fake):
    """In the container's own question nothing answered, and its release's silence can't be told from OSV's: it was not
    asked about, and the host's run is whole."""
    openssl_on_kev(host, fake, fixed="3.0-2")
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    old_container(host, fake)    # shape 3: no Go question, the host's release answers
    fake.hits[("Go", "stdlib", "1.20.0")] = []
    fake.hits[("Debian:12", "openssl", "0.9.8")] = []
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and "Not answered" not in r and "no feed for the OS of" not in r
    assert "OSV did not answer about old (no canary had enough hits)" in r.not_asked()
    assert set(r.parsed.unknown) == {"cve:kev/container/old"}
    assert r.findings[kev_key("openssl")].text.endswith("; fixed in 3.0-2")
    fake.hits[("Go", "stdlib", "1.20.0")] = [FakeFeeds.ANCIENT_ID]    # Go answering again: the release is only its own
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 0 and "no feed for the OS of: old" in r and "Not answered" not in r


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
                             "what no package holds inside containers (an image's own programs), and language packages"]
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


def test_an_image_whose_date_is_gone_does_not_stop_the_run(tool, host, fake):
    old_container(host, fake)
    host.answers[("docker", "image", "inspect")] = (1, "", "No such image")
    r = go(tool, host, fake)
    assert r.rc == 0 and "Not answered" not in r
    assert not [c for c in host.calls if c[:3] == ["docker", "image", "inspect"]]


# -- a daemon that is a script ---------------------------------------------------------------------------------------

def test_a_script_daemon_runs_its_package(tool, host, fake):
    host.package("python3.13", "3.13-1")
    host.package("tool-svc", "1-1")
    host.files["tool-svc"] = ["/usr/bin/tool-svc"]
    host.running(50, "/usr/bin/python3.13", "python3.13", argv=["/usr/bin/python3.13", "/usr/bin/tool-svc"])
    hit(fake, record("DEBIAN-" + A, name="tool-svc"), name="tool-svc", version="1-1")
    fake.add_kev(A)
    assert kev_key("tool-svc") in go(tool, host, fake).findings


def test_a_file_a_program_was_handed_is_no_script(tool, host, fake):
    openssl_on_kev(host, fake)
    host.files["libssl3"] += ["/usr", "/usr/share/doc/libssl3/README"]
    host.package("less", "1-1")
    host.running(50, "/usr/bin/less", "less", argv=["less", "/usr/share/doc/libssl3/README"])
    host.running(51, "/usr/bin/find", "findutils", argv=["find", "/usr", "-name", "x"])
    r = go(tool, host, fake)
    assert not r.of(A) and "1 known exploited, no service runs any" in r


def test_a_daemons_config_credits_no_package(tool, host, fake):
    host.package("nginx", "1.26-1")
    host.package("nginx-common", "1.26-1")
    host.running(50, "/usr/sbin/nginx", "nginx", argv=["nginx", "-c", "/etc/nginx/nginx.conf"])
    host.files["nginx-common"] = ["/etc/nginx/nginx.conf"]
    hit(fake, record("DEBIAN-" + A, name="nginx-common"), name="nginx-common", version="1.26-1")
    fake.add_kev(A)
    r = go(tool, host, fake)
    assert not r.findings and r.rc == 0 and "1 known exploited, no service runs any" in r


# -- an answer too big for one package ---------------------------------------------------------------------------------

def test_a_detail_answer_over_its_size_is_read_record_by_record(tool, host, fake, monkeypatch, tmp_path):
    """One answer for a Go module over the size: its IDs are read one by one, so nothing of it is lost."""
    go_program(host, fake, tmp_path, record("GO-2026-1", eco="Go", name="example.com/tool", aliases=[A], fixed="1.2.4"))
    fake.add_kev(A)

    def too_big(self, query, ids):
        raise cvefeeds.TooBig("an answer over 1 bytes")
    monkeypatch.setattr(cvefeeds.Feeds, "osv_detail", too_big)
    r = go(tool, host, fake)
    assert r.rc == 0 and r.findings[kev_key("program/server")].text.endswith(" in server; fixed in 1.2.4")
    assert "/v1/vulns/GO-2026-1" in [q[1] for q in fake.requests]


# -- the card's words -------------------------------------------------------------------------------------------------

def test_the_card_counts_the_known_and_not_what_the_run_read_of_them(tool, host, fake):
    """How many records it read, and in how many of those it saw a fix, says nothing of the rest."""
    openssl_on_kev(host, fake, fixed="3.0-2")
    hit(fake, record("DEBIAN-" + A, fixed="3.0-2"), record("DEBIAN-" + B), record("DEBIAN-" + C), name="openssl", version="3.0-1")
    fake.add_kev(A)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    assert go(tool, host, fake).card[0].endswith("; 1 known exploited, 1 of them live; 3 known CVEs")


def test_one_known_cve_is_singular(tool, host, fake):
    openssl_on_kev(host, fake)
    assert go(tool, host, fake).card[0].endswith("; 1 known CVE")


def test_no_package_asked_is_not_none_known_exploited(tool, host, fake):
    host.put("etc/os-release", 'ID=debian\nPRETTY_NAME="Debian GNU/Linux forky/sid"\n')
    r = go(tool, host, fake)
    assert "Asked 0 of 3; no feed covers Debian GNU/Linux forky/sid, so its packages are not asked; " in r and r.rc == 0
    assert "none known exploited" not in r


def test_no_package_asked_because_osv_failed_is_not_none_known_exploited(tool, host, fake):
    old_container(host, fake)    # a subject, so "no subjects" would not do
    fake.replies["/v1/querybatch"] = [("status", 500)] * 3
    r = go(tool, host, fake)
    assert r.rc == 3 and "Asked 0 of" in r and "no package asked" in r and "none known exploited" not in r


def test_no_package_asked_with_other_subjects_left_is_not_none_known_exploited(tool, host, fake):
    host.put("etc/os-release", 'ID=debian\nPRETTY_NAME="Debian GNU/Linux forky/sid"\n')
    old_container(host, fake)    # a derivative with no ecosystem: its own packages go unasked, its container is a subject
    r = go(tool, host, fake)
    assert "Asked 0 of" in r and "so its packages are not asked" in r and "none known exploited" not in r


def test_a_known_exploited_hit_in_a_container_outranks_no_package_asked(tool, host, fake):
    host.put("etc/os-release", 'ID=debian\nPRETTY_NAME="Debian GNU/Linux forky/sid"\n')
    docker(host, [ctr("webapp", pid=70)])
    kept(host, "c", 70)
    libc_on_kev(fake)
    r = go(tool, host, fake)    # the host's own packages go unasked, the container was asked and answered
    head = r.text.splitlines()[0]
    assert head.startswith("Asked 0 of") and "so its packages are not asked; 1 more not asked; 1 known exploited, " in head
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
    assert r.rc == 3 and (f.level, f.kind) == ("note", "") and f.text == "Not answered: OSV (HTTP 500)"
    assert f.text in r.card and "Asked 0 of" in r and "kev" not in r.metrics


def test_an_empty_kev_is_not_answered_and_never_reads_as_none(tool, host, fake):
    fake.kev_doc = {"count": 0, "vulnerabilities": []}
    r = go(tool, host, fake)
    assert r.rc == 3 and r.findings["cve:not-asked"].text.startswith("Not answered: CISA's known-exploited list (")
    assert "none known exploited" not in r


EVERY_HIT = "cve:*/*"    # every key of the watch's, in an `unknown` line: this run could not ask what the watch is for


@pytest.mark.parametrize("silent", ["the list", "the host's packages", "both"])
def test_a_run_without_the_list_or_the_hosts_packages_says_that_it_could_not_ask(tool, host, fake, silent):
    if silent != "the list":
        host.packages = []
    if silent != "the host's packages":
        fake.replies["/kev"] = [("status", 500)] * 3
    r = go(tool, host, fake)
    said = {"the host's packages": "packages not read"}.get(silent, "CISA's known-exploited list not read")
    assert r.rc == 3 and r.parsed.unknown == {EVERY_HIT: said}    # one of them: the list's words where both are lacked
    assert "Not answered: " in r.findings["cve:not-asked"].text and not r.parsed.bad_lines


@pytest.mark.parametrize("silent", ["OSV", "docker", "the origins", "the kernel"])
def test_a_run_without_one_part_of_the_answer_does_not_say_so(tool, host, fake, monkeypatch, silent):
    if silent == "OSV":
        fake.replies["/v1/querybatch"] = [("status", 500)] * 3
    elif silent == "docker":
        host.answers[("docker", "ps")] = (1, "", "cannot connect")
        host.answers[("dockerd", "--version")] = (0, "Docker version 29.0.0\n", "")
    elif silent == "the origins":
        monkeypatch.setattr(hkinv, "host_packages", lambda info, run: ([hkinv.Pkg("a", "1", "a", "1", None)], False))
    else:
        host.answers[("uname",)] = (1, "", "")
    r = go(tool, host, fake)
    assert r.rc == 3 and "cve:not-asked" in r.findings and EVERY_HIT not in r.parsed.unknown


def test_a_detail_read_that_fails_is_exit_3_and_keeps_the_rest(tool, host, fake, tmp_path):
    go_program(host, fake, tmp_path, record("GO-2026-1", eco="Go", name="example.com/tool", aliases=[A]))
    openssl_on_kev(host, fake)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    fake.replies["/v1/query"] = [("status", 500)] * 3
    r = go(tool, host, fake, ["--detail"])
    assert r.rc == 3 and r.findings["cve:not-asked"].text == "Not answered: OSV (HTTP 500)" and kev_key("openssl") in r.findings


def test_a_feed_that_failed_is_not_asked_again_that_run(tool, host, fake):
    for n in range(4):
        host.package("pkg%d" % n, "1.0")
        hit(fake, record("DEBIAN-CVE-2026-200%d" % n, name="pkg%d" % n), name="pkg%d" % n, version="1.0")
        fake.add_kev("CVE-2026-200%d" % n)
    fake.replies["/v1/vulns"] = [("status", 500)] * 100
    r = go(tool, host, fake)
    assert r.rc == 3 and sum(q[1].startswith("/v1/vulns/") for q in fake.requests) == 3    # one question's tries


def test_a_source_that_failed_is_not_asked_again(tool):
    r = tool.Run(tool.Facts(), None, None, None, "/")
    asked_times = []

    def silent():
        asked_times.append(1)
        raise tool.NotAnswered("HTTP 500")
    assert r.ask("OSV", silent) is None and r.ask("OSV", silent) is None
    assert len(asked_times) == 1 and r.facts.not_answered == {"OSV": "HTTP 500"}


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
    assert [q[1] for q in fake.requests][:3] == ["/kev", "/v1/vulns/" + KERNEL_CANARY, "/v1/querybatch"]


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
    webd_runs(host, fake, record("DEBIAN-" + A, name="webd"))
    r = go(tool, host, fake, budget=1 << 12)
    assert r.rc == 3 and r.findings["cve:not-asked"].text.count("OSV") == 1


def test_a_host_package_whose_file_list_does_not_read_counts_as_live_and_says_so(tool, host, fake):
    """As a kept container's: the fallback pushes, so nothing closes on it, and the run is whole."""
    openssl_on_kev(host, fake)
    r = go(tool, FailingFiles(host), fake, ["--detail"])
    assert r.rc == 0 and kev_key("openssl") in r.findings and "cve:not-asked" not in r.findings
    assert "File lists not read whole, so all they hold counts as live: host packages libssl3" in r
    assert r.findings[kev_key("openssl")].text.endswith("openssl 3.0-1" + UNREAD) and "1 known exploited, 1 of them live" in r


def test_an_independent_package_never_needs_its_file_list(tool, host, fake):
    """Architecture-independence is decided before a failed file list could matter: no exit 3, and it is held."""
    host_foo(host, machine="all")
    hit(fake, record("DEBIAN-" + A, name="foo"), name="foo", version="1.0-1")
    fake.add_kev(A, "VendorF", "Foo")
    r = go(tool, FailingFiles(host), fake, ["--detail"])
    assert r.rc == 0 and r.findings[kev_key("foo")].text.endswith("foo 1.0-1" + SCRIPTS)
    assert "File lists not read whole" not in r and "not read whole" not in r.card[0]


def test_interpreted_code_that_a_service_holds_open_is_running(tool, host, fake):
    """The file test comes before the independence rule, so what is seen running is called running."""
    host_foo(host, machine="all")    # a jar: architecture-independent, and a served JVM holds it open
    hit(fake, record("DEBIAN-" + A, name="foo"), name="foo", version="1.0-1")
    fake.add_kev(A, "VendorF", "Foo")
    host_live_by_open_file(host)
    r = go(tool, host, fake, ["--detail"])
    assert r.findings[kev_key("foo")].text.endswith("foo 1.0-1 (seen in java)")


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
    """What came back is evidence: a mapped file of the package in it is seen, not "couldn't be read"."""
    openssl_on_kev(host, fake)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    r = go(tool, PartialFiles(host), fake, ["--detail"])
    assert r.rc == 0 and r.findings[kev_key("openssl")].text.endswith("openssl 3.0-1 (seen in webd)")
    assert "File lists not read whole" not in r
    assert "not read whole" not in r.card[0]


def test_one_cve_a_host_program_runs_and_a_container_holds_unread_is_one_live_cve_known_in_two_ways(tool, host, fake):
    openssl_on_kev(host, fake)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70, maps=())
    both = fake.vulns["DEBIAN-" + A]
    both["affected"].append(record("DEBIAN-" + A, eco="Debian:12", name="libc6")["affected"][1])
    hit(fake, both, name="libc6", version="2.36-9", eco="Debian:12")
    r = go(tool, host, fake, ["--detail"])
    assert "1 known exploited, 1 of them live" in r.card[0]
    [line] = r.detail.partition("**Known exploited, live**\n\n")[2].partition("\n\n")[0].splitlines()
    assert line.endswith("openssl 3.0-1 (seen in webd) · libc6 2.36-9 in container db" + UNREAD)


# -- --detail --------------------------------------------------------------------------------------------------------

def busy_host(host, fake):
    webd_runs(host, fake, record("DEBIAN-" + A, name="webd"), record("DEBIAN-" + B, name="webd"))
    fake.add_kev(A)
    openssl_on_kev(host, fake, cve=C)
    today = time.strftime("%Y-%m-%d")
    fake.add_kev("CVE-2026-2222", "VendorZ", "Gadget", today)


def test_detail_is_findings_then_fortnight_then_counts_never_every_id(tool, host, fake):
    busy_host(host, fake)
    r = go(tool, host, fake, ["--detail"])
    text = r.text
    order = [text.index(w) for w in ("Known exploited, live", "Known exploited, no service runs it", "Added to the list in the last 14 days",
                                     "By package")]
    assert order == sorted(order)
    assert "2 known exploited, 1 of them live" in r.card[0]    # webd's runs, nothing runs openssl's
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
    assert judged.card[0].startswith("Asked 4 of 4; 1 known exploited, 1 of them live")
    assert judged.metrics == {"kev": 1, "known": 1}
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
    assert go(tool, host, fake).findings[kev_key("container/blog")].text.endswith("foo 1.0-1 in container blog" + SCRIPTS)


def test_a_source_with_a_machine_package_held_is_not_live_for_its_independent_ones(tool, host, fake):
    image(host, "app", 70, {"libfoo1": ("foo", "amd64", ["/usr/lib/libfoo.so.1"]), "foo-data": ("foo", "all", ["/usr/share/foo/x"])})
    foo_on_kev(fake)
    r = go(tool, host, fake)
    assert not r.of(A) and "1 known exploited, no service runs any" in r


def test_a_mixed_sources_script_package_installed_and_unused_is_held(tool, host, fake):
    """The user's pick (2026-11-11, "Push for script files too"): bindings beside a library push, used or not."""
    image(host, "app", 70, {"libfoo1": ("foo", "amd64", ["/usr/lib/libfoo.so.1"]),
                            "python3-foo": ("foo", "amd64", ["/usr/lib/python3/dist-packages/foo/__init__.py"])})
    foo_on_kev(fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.findings[kev_key("container/app")].text.endswith("foo 1.0-1 in container app" + SCRIPTS)


def test_a_source_whose_only_independent_package_is_data_or_docs_is_not_held(tool, host, fake):
    image(host, "app", 70, {"libfoo1": ("foo", "amd64", ["/usr/lib/libfoo.so.1"]),
                            "foo-doc": ("foo", "all", ["/usr/share/doc/foo/examples/demo.py", "/usr/share/foo/x"])})
    foo_on_kev(fake)
    assert not go(tool, host, fake).of(A)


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
    assert go(tool, host, fake).findings[kev_key("container/app")].text.endswith("foo 1.0-r1 in container app" + SCRIPTS)


def test_file_lists_over_the_budget_count_as_loading_all_and_say_which_container(tool, host, fake, monkeypatch):
    """A deleted code mapping a package lists, whose owner the budget stops: what it was can't be told, so all the
    container holds counts as live, the detail names the container, and the summary counts its file lists."""
    monkeypatch.setattr(hkinv, "LIST_BUDGET", 1)
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70, maps=(LOCALE, ("/usr/share/app/app.jar (deleted)", "r-xp")))
    libc_on_kev(fake)
    r = go(tool, host, fake, ["--detail"])
    assert r.findings[kev_key("container/db")].text.endswith("libc6 2.36-9 in container db" + UNREAD)
    assert r.rc == 0 and "File lists not read whole, so all they hold counts as live: container db" in r
    assert "1 file list not read whole" in r.card[0]


def test_interpreted_code_with_a_setuid_file_is_runnable_not_only_held(tool, host, fake):
    root = image(host, "blog", 70, {"foo-php": ("foo", "all", ["/usr/share/foo/index.php", "/usr/bin/foo-helper"])})
    (root / "usr/bin/foo-helper").chmod(0o4755)
    foo_on_kev(fake)
    assert go(tool, host, fake).findings[kev_key("container/blog")].text.endswith(
        "foo 1.0-1 in container blog (setuid or setgid: foo-helper)")


def test_one_running_and_one_held_are_each_called_what_they_are(tool, host, fake):
    host_foo(host, machine="all")    # the host holds foo as interpreted code; nothing runs it
    hit(fake, record("DEBIAN-" + A, name="foo"), name="foo", version="1.0-1")
    fake.add_kev(A, "VendorF", "Foo")
    openssl_on_kev(host, fake, cve=B)
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    r = go(tool, host, fake, ["--detail"])
    assert {kev_key("foo"), kev_key("openssl", B)} <= set(r.findings) and "2 known exploited, 2 of them live; " in r.card[0]
    live = r.detail.partition("**Known exploited, live**\n\n")[2].partition("\n\n")[0].splitlines()
    assert live == ["- %s known exploited (VendorF Foo): foo 1.0-1%s" % (A, SCRIPTS),
                    "- %s known exploited (OpenSSL OpenSSL): openssl 3.0-1 (seen in webd)" % B]    # each says how it is known


def test_a_file_a_terminal_program_holds_open_is_not_running(tool, host, fake):
    host_foo(host)
    hit(fake, record("DEBIAN-" + A, name="foo"), name="foo", version="1.0-1")
    fake.add_kev(A, "VendorF", "Foo")
    host.running(50, "/usr/bin/java", "openjdk", tty=34825)    # a person's, serving no one
    held_open(host, 50, JAR)
    r = go(tool, host, fake)
    assert not r.of(A) and "1 known exploited, no service runs any" in r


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
    assert go(tool, host, fake).findings[kev_key("container/db")].text.endswith("libc6 2.36-9 in container db (seen in ldconfig)")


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


HOST_LIVE = {"maps": (host_live_by_maps, " (seen in webd)"), "open file": (host_live_by_open_file, " (seen in java)"),
             "script": (host_live_by_script, " (seen in food)"), "setuid": (host_live_by_setuid, " (setuid or setgid: foo-helper)"),
             "architecture-independent": (host_live_by_independence, SCRIPTS)}


@pytest.mark.parametrize("how", sorted(HOST_LIVE))
def test_a_host_package_runs_where_a_service_runs_maps_or_holds_open_a_file_of_it_one_is_setuid_or_it_is_independent(tool, host, fake, how):
    host_foo(host)
    hit(fake, record("DEBIAN-" + A, name="foo"), name="foo", version="1.0-1")
    fake.add_kev(A, "VendorF", "Foo")
    r = go(tool, host, fake)
    assert not r.of(A) and "1 known exploited, no service runs any" in r
    make_live, why = HOST_LIVE[how]
    make_live(host)
    r = go(tool, host, fake)
    assert r.of(A) == {kev_key("foo")}
    assert r.findings[kev_key("foo")].text == "%s known exploited (VendorF Foo): foo 1.0-1%s" % (A, why)


def test_a_host_source_with_a_machine_package_is_not_live_for_its_independent_ones(tool, host, fake):
    host_foo(host)
    host.package("foo-data", "1.0-1", source="foo")
    host.machines["foo-data"] = "all"
    hit(fake, record("DEBIAN-" + A, name="foo"), name="foo", version="1.0-1")
    fake.add_kev(A, "VendorF", "Foo")
    assert not go(tool, host, fake).of(A)


def test_a_host_sources_script_package_installed_and_unused_is_held(tool, host, fake):
    host_foo(host)
    host.package("libfoo-perl", "1.0-1", source="foo")
    host.machines["libfoo-perl"] = "amd64"    # an XS binding: machine code beside its .pm
    host.files["libfoo-perl"] = ["/usr/lib/x86_64-linux-gnu/perl5/5.40/Foo.pm"]
    hit(fake, record("DEBIAN-" + A, name="foo"), name="foo", version="1.0-1")
    fake.add_kev(A, "VendorF", "Foo")
    r = go(tool, host, fake)
    assert r.findings[kev_key("foo")].text.endswith("foo 1.0-1" + SCRIPTS)


def test_package_machines_that_do_not_answer_are_exit_3(tool, host, fake):
    openssl_on_kev(host, fake)
    host.machines = None
    r = go(tool, host, fake)
    assert r.rc == 3 and "Not answered: package machines" in r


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
    docker(host, [ctr("svc", pid=70)])
    kept(host, "c", 70)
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
        tool.OWN_PIDS = ()    # the test run's own ids can be those of a made-up process
        ANSWERS = %(answers)r
        POLICY = " 500 http://repo.example stable/main amd64 Packages\\n     release o=Debian,a=stable\\n"
        NAMES = "".join("%%s:\\n *** 1 500\\n        500 http://repo.example stable/main amd64 Packages\\n" %% n
                        for n in ("systemd", "linux-image-%(release)s"))
        def run(argv, timeout=10, errors="replace"):
            if argv[:2] == ["apt-cache", "policy"]:
                return 0, (POLICY if len(argv) == 2 else NAMES), ""
            key = " ".join(argv[:2])
            return (0, ANSWERS[key], "") if key in ANSWERS else (127, "", "not found")
        feeds = cvefeeds.Feeds(osv=%(osv)r, kev=%(kev)r, pause=lambda s: None)
        sys.exit(tool.main(["--detail"], run=run, feeds=feeds, root=%(root)r))
    ''') % {"lib": str(lib), "run": str(lib / "run"), "answers": answers, "osv": fake.osv, "kev": fake.kev,
            "root": str(root), "release": RELEASE}
    r = subprocess.run([py, "-I", "-c", shim], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr + r.stdout
    assert "warn [%s]" % kev_key("systemd") in r.stdout and ": systemd 257-1 (seen in systemd); fixed in 257-2" in r.stdout


# -- hkinv's readers -------------------------------------------------------------------------------------------------

DEB = OsInfo("debian", "13", "", "Debian")
RPM = OsInfo("rocky", "9.8", "rhel", "Rocky")


@pytest.mark.parametrize("info, argv", [(DEB, ["dpkg-query", "-L", "a", "b"]),
                                        (RPM, ["rpm", "-ql", "a", "b"])])
def test_package_files_is_one_call(info, argv):
    calls = []

    def run(a, timeout=10, errors="replace"):
        calls.append(a)
        return 0, "/usr/bin/a\n\npackage diverts others to: /x\n", ""
    assert hkinv.package_files(["b", "a"], info, run) == ({"/usr/bin/a"}, True)
    assert calls == [argv]


def test_package_files_drop_a_folder_that_is_the_parent_of_another_line():
    """dpkg and rpm list a package's folders as lines of their own, ancestors included; a folder with no line under it
    (an empty one) is not told from a file."""
    out = "/.\n/usr\n/usr/bin\n/usr/bin/a\n/usr/lib/x\n/usr/lib/x/y\n/var/empty-dir\n/usr/lib\n"
    assert hkinv.package_files(["a"], DEB, lambda a, t=10, errors="replace": (0, out, "")) == (
        {"/usr/bin/a", "/usr/lib/x/y", "/var/empty-dir"}, True)
    assert hkinv.files_only(["/a", "/a/b", "relative"]) == {"/a/b"}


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


# -- a distribution's own word ---------------------------------------------------------------------------------------

def test_debian_unimportant_on_the_list_pushes_with_a_note(tool, host, fake):
    """The user's pick (2026-11-11, "Push, with a note"): known exploited outweighs Debian's rating; one Expected tap ends it."""
    openssl_on_kev(host, fake, urgency="unimportant")
    host.running(50, "/usr/sbin/webd", "webd", maps=["/usr/lib/libssl.so.3"])
    r = go(tool, host, fake, ["--detail"])
    assert r.findings[kev_key("openssl")].text.endswith(": openssl 3.0-1 (seen in webd)") and r.metrics["kev"] == 1
    assert "1 known exploited, 1 of them live" in r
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
    assert r.findings[kev_key("container/db")].text.endswith(": libc6 2.36-9 in container db (seen in server)")
    assert "Debian rates it unimportant" not in r


def test_the_unimportant_note_names_a_containers_push_alone(tool, host, fake):
    """Only a container loads it: its push still carries Debian's rating."""
    docker(host, [ctr("db", pid=70)])
    kept(host, "c", 70)
    hit(fake, record("DEBIAN-" + A, eco="Debian:12", name="libc6", urgency="unimportant"), name="libc6",
        version="2.36-9", eco="Debian:12")
    fake.add_kev(A, "GNU", "glibc")
    r = go(tool, host, fake)
    assert r.findings[kev_key("container/db")].text.endswith(": libc6 2.36-9 in container db (seen in server)")
    assert "Known exploited, Debian rates it unimportant: %s (libc6)" % A in r.text.splitlines()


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
    assert r.findings[kev_key("openssl")].text.endswith(": openssl 3.0-1 (seen in webd)")    # both push: the host's package and the container
    assert r.findings[kev_key("container/db")].text.endswith(": libc6 2.36-9 in container db (seen in server)")    # are two carriers
    assert "Known exploited, Debian rates it unimportant: %s (openssl)" % A in r.text.splitlines()    # the host's copy alone
    assert "- %s (openssl)" % A in r.text.split("**Known exploited, Debian rates it unimportant**")[1]


# -- the card: its summary and two lines; all else first in --detail ---------------------------------------------------
# The user's pick, 2026-12-08, "One line per finding (Recommended)": one summary line and one line per finding; the
# info lines move to the detail; the summary keeps a count wherever the watch could not tell.

def told_facts(tool, n=2):
    """Facts holding every line the card printed beside its summary until the pick: each thing the watch could not
    tell `n` times (1 or 2), and a known-exploited package Debian rates unimportant, which a service runs."""
    k = tool.Kernel("7.3.6-arch1-1", "7.3.6", not_open=["CVE-2024-36971"],
                    not_judged={tool.OSV_NO_RANGES: ["CVE-2016-5195"], tool.OSV_NO_RECORD: ["CVE-2010-3904"][:n - 1]})
    webd = tool.Subject("webd", DEBIAN, "1.0-1", packages={"webd"}, orphans={"webd"}, runs=True)
    webd.vuln(B), webd.vuln(C)
    ssl = tool.Subject("openssl", DEBIAN, "3.0-1", packages={"libssl3"}, runs=True)
    ssl.vuln(A).unimportant = True
    return tool.Facts(
        subjects=[webd, ssl], packages=9, asked=8, no_repository=1, now=1793520000.0, kernel=k,
        not_asked=["1 VendorA", "no package list: db2", "/opt/app/server"][:n + 1], not_asked_more=n,
        replaced=["nginx", "sshd"][:n],
        advisories=set(["GHSA-1", "GHSA-2"][:n]),
        lists_unread=["db"], packages_unread=["libssl3"][:n - 1])


def kev_of(*cves):
    return {c: {"vendorProject": "OpenSSL", "product": "OpenSSL", "dateAdded": "2020-01-02", "cveID": c} for c in cves}


ON_NOTHING = kev_of("CVE-2020-0001")    # a list read whole that names nothing here


def test_the_card_is_the_summary_and_the_unimportant_line_and_every_other_line_is_first_in_the_detail(tool):
    judged = tool.judge(told_facts(tool), kev_of(A), set())
    assert judged.card == [
        "Asked 8 of 9; 2 more not asked; 1 known exploited, 1 of them live; 3 known CVEs; "
        "2 kernel CVEs not judged; 2 advisories name no CVE; 2 file lists not read whole",
        "Known exploited, Debian rates it unimportant: %s (openssl)" % A]
    assert about(judged.detail) == [    # the lines the card printed until the pick, in its words and order, but replaced
        #   files and Not asked (each whole in a section of its own) and Debian's unimportant line (still on the card)
        "Running kernel 7.3.6: none of the 1 known-exploited kernel CVE with version data is open; 2 more have none and "
        "are not judged",
        "1 package no repository has, with 2 known CVEs",
        "2 advisories name no CVE",
        "File lists not read whole, so all they hold counts as live: container db; host packages libssl3"]
    detail = "\n".join(judged.detail)
    assert "**2 programs run replaced files**\n\n- nginx\n- sshd\n" in detail    # whole in its section, its count its title
    assert "**Not asked**\n\n- 1 VendorA\n- no package list: db2\n- /opt/app/server\n" in detail    # whole, as before
    assert "Not asked:" not in detail    # no cut copy


def test_each_count_says_one_in_the_singular(tool):
    judged = tool.judge(told_facts(tool, n=1), kev_of(A), set())
    assert judged.card[0].startswith("Asked 8 of 9; 1 more not asked; ") and judged.card[0].endswith(
        "; 1 kernel CVE not judged; 1 advisory names no CVE; 1 file list not read whole")
    assert "**1 program runs replaced files**\n\n- nginx\n" in "\n".join(judged.detail)


def test_what_the_watch_did_tell_moves_with_no_count(tool):
    """Packages no repository has and replaced files are facts: the detail says them, and the summary has no clause for
    them."""
    webd = tool.Subject("webd", DEBIAN, "1.0-1", packages={"webd"}, orphans={"webd"}, runs=True)
    webd.vuln(A), webd.vuln(C)
    facts = tool.Facts(subjects=[webd], packages=4, asked=4, no_repository=1, replaced=["nginx"], now=1793520000.0)
    judged = tool.judge(facts, ON_NOTHING, set())
    assert judged.card == ["Asked 4 of 4; none known exploited; 2 known CVEs"]
    assert about(judged.detail) == ["1 package no repository has, with 2 known CVEs"]
    assert "**1 program runs replaced files**" in judged.detail


def test_a_whole_run_with_nothing_untold_is_the_summary_alone(tool):
    judged = tool.judge(tool.Facts(packages=4, asked=4, now=1793520000.0), ON_NOTHING, set())
    assert judged.card == ["Asked 4 of 4; none known exploited; 0 known CVEs"]
    assert judged.detail == []


def test_not_answered_stays_on_the_card_before_the_summary_and_its_counts(tool):
    facts = tool.Facts(packages=4, asked=4, advisories={"GHSA-1"}, now=1793520000.0, not_answered={"OSV": "HTTP 500", "docker": ""})
    judged = tool.judge(facts, ON_NOTHING, set())
    assert judged.card == ["Not answered: OSV (HTTP 500); docker",
                           "So far: Asked 4 of 4; none known exploited; 0 known CVEs; 1 advisory names no CVE"]
    assert about(judged.detail) == ["1 advisory names no CVE"]

"""The inventory tool (tools/inventory/run) and what it adds to hkinv, on a made-up /proc tree under a temp root, with a
fake `run`. Rows are read back through the real InventoryFilter. No test reads the real /proc or asks a real program
but the few named real, which start a child to read the kernel's answer."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import textwrap
import time

import pytest

import hkinv
from hkinv import OsInfo, Proc, Sock
from hkcore import blocks
from hkcore.inventory import InventoryFilter
from hk_testlib import HK, load_run, py39
from test_hk_hkinv import go_block

DEBIAN = OsInfo("debian", "13", "", "Debian GNU/Linux 13 (trixie)")
ROCKY = OsInfo("rocky", "9.8", "rhel centos fedora", "Rocky Linux 9.8")
ROLLING = OsInfo("rolling", "", "", "A rolling distribution")
USER_SCOPE = "0::/user.slice/user-1000.slice/session-3.scope\n"
TOKEN = "hk-test-not-a-secret"
HOST_MNT = "mnt:[4026531841]"    # pid 1's mount namespace as the kernel names it; only equality counts
LISTEN = 'tcp LISTEN 0 128 %s:%d %s:* users:(("%s",pid=%d,fd=7))\n'


def listener(addr, port, name, pid):
    return LISTEN % (addr, port, "0.0.0.0", name, pid)


class World:
    """A host: a temp root, its /proc, and the answers of the programs a run asks. `run` is the World itself."""

    def __init__(self, root):
        self.root = Path(root)
        self.packages = [("systemd", "257-1", "Debian"), ("openssh-server", "1:9.2-1", "Debian")]
        self.owned = {"/usr/lib/systemd/systemd": "systemd"}
        self.answers = {}
        self.ss = ""
        self.ss_reads = []    # (rc, text, stderr) for the first `ss` reads, one each; `ss` then answers with self.ss
        self.calls = []
        self.put("etc/os-release", 'ID=debian\nVERSION_ID=13\nPRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n')
        self.proc(1, "/usr/lib/systemd/systemd", comm="systemd", cgroup="0::/init.scope\n")

    def put(self, rel, text=""):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def proc(self, pid, exe, comm=None, argv=None, cgroup=USER_SCOPE, root=None, cwd="/", start=None, uid=0):
        base = self.root / "proc" / str(pid)
        base.mkdir(parents=True)
        os.symlink(exe, str(base / "exe"))
        os.symlink(str(root or self.root), str(base / "root"))
        os.symlink(cwd, str(base / "cwd"))
        (base / "comm").write_text((comm or os.path.basename(exe))[:15] + "\n")
        (base / "cmdline").write_bytes(b"\0".join(a.encode() for a in (argv or [exe])) + b"\0")
        (base / "cgroup").write_text(cgroup)
        (base / "status").write_text("Name:\tx\nUmask:\t0022\nUid:\t%d\t%d\t%d\t%d\nGid:\t0\t0\t0\t0\n" % ((uid,) * 4))
        if start is not None:    # field 22, after a comm that may hold anything, a ")" included
            name = (comm or os.path.basename(exe))[:15]
            (base / "stat").write_text("%d (%s) S %s %d\n" % (pid, name, " ".join(["1"] * 18), start))

    def chrooted(self, pid, exe, folder, **kw):
        """A process chrooted into `folder` of the host's tree (`etc/avahi`). The kernel's root link names the folder as
        the host sees it and resolves to it; a test's symlink can do both only by naming a real path: the folder's real
        one, with a link at that path under the temp root back to the folder, as the host's tree would hold it."""
        target = self.root / folder
        target.mkdir(parents=True, exist_ok=True)
        self.proc(pid, exe, root=target, **kw)
        mirror = self.root / str(target).lstrip("/")
        if not mirror.exists():
            mirror.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(str(target), str(mirror))

    def mount_ns(self, pid, text=HOST_MNT):
        """/proc/<pid>/ns/mnt, the link that names the process's mount namespace."""
        ns = self.root / "proc" / str(pid) / "ns"
        ns.mkdir(exist_ok=True)
        os.symlink(text, str(ns / "mnt"))

    def own_root(self, pid, exe, mount_ns=HOST_MNT, root=None, **kw):
        """A process in a root of its own, in the mount namespace `mount_ns` (None: no link), pid 1 in HOST_MNT. Its
        root link names `root`, by default an empty folder that the temp root holds nothing at, as a packaged browser's
        sandboxed child's names an exited helper's `/proc/<pid>/fdinfo`; `/` (another device and inode than the temp
        root's) is a bwrap sandbox's."""
        if root is None:
            root = self.root / "roots" / str(pid)
            root.mkdir(parents=True)
        self.proc(pid, exe, root=root, **kw)
        if not os.path.lexists(str(self.root / "proc" / "1" / "ns" / "mnt")):
            self.mount_ns(1)
        if mount_ns is not None:
            self.mount_ns(pid, mount_ns)

    def container_root(self, name, database=True):
        root = self.root / "containers" / name
        root.mkdir(parents=True)
        if database:
            (root / "var/lib/dpkg").mkdir(parents=True)
            (root / "var/lib/dpkg/status").write_text(
                "Package: libc6\nStatus: install ok installed\nVersion: 2.36-9\n\n")
            (root / "etc").mkdir()
            (root / "etc/os-release").write_text("ID=debian\nVERSION_ID=12\n")
        return root

    def interfaces(self, pid, root, kinds, listed=None):
        """The network interfaces of `pid`'s namespace as the kernel shows them, `kinds` {name: kind}: their names in
        /proc/<pid>/net/dev (or only those `listed`), and in the sysfs at `root`/sys, as the engine mounts it in that
        namespace, each one's folder linked from class/net as the kernel links it. A `tun` and a `tap` have the tun
        driver's `tun_flags` (as a real host printed them: an OpenVPN client's tun, a VM's tap, Tailscale's tun as
        `tailnet`), and `wireguard`, `ovpn` (OpenVPN's in-tree data-channel device) and `bridge` name their type in
        their `uevent`; an `ether` (a veth) has neither."""
        (self.root / "proc" / str(pid) / "net").mkdir(exist_ok=True)
        (self.root / "proc" / str(pid) / "net" / "dev").write_text(
            "Inter-|   Receive                                                |  Transmit\n"
            " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls "
            "carrier compressed\n"
            + "".join("%6s: %7d %7d %4d %4d %4d %5d %10d %9d %8d %7d %4d %4d %4d %5d %7d %10d\n" % ((name,) + (0,) * 16)
                      for name in (kinds if listed is None else listed)))    # shaped like net/core/net-procfs.c's
        (root / "sys/class/net").mkdir(parents=True, exist_ok=True)
        for n, (name, kind) in enumerate(kinds.items()):
            folder = root / "sys/devices/virtual/net" / name
            folder.mkdir(parents=True)
            os.symlink("../../devices/virtual/net/" + name, str(root / "sys/class/net" / name))
            devtype = "DEVTYPE=%s\n" % kind if kind in ("wireguard", "ovpn", "bridge") else ""
            (folder / "uevent").write_text("%sINTERFACE=%s\nIFINDEX=%d\n" % (devtype, name, n + 1))
            flags = {"tun": "0x3001", "tap": "0x7002", "tailnet": "0x5101"}.get(kind)
            if flags:
                (folder / "tun_flags").write_text(flags + "\n")

    def __call__(self, argv, timeout=10, errors="replace"):
        assert timeout, "every run call has a timeout: %r" % (argv,)
        self.calls.append(list(argv))
        for prefix, reply in self.answers.items():
            if tuple(argv[:len(prefix)]) == prefix:
                return reply
        head = argv[0]
        if head == "ss":
            return self.ss_reads.pop(0) if self.ss_reads else (0, self.ss, "")
        if argv[:2] == ["dpkg-query", "-W"]:
            return 0, "".join("%s\t%s\t\t\tii \n" % (n, v) for n, v, _ in self.packages), ""
        if argv[:2] == ["dpkg-query", "-S"]:
            return self.dpkg_owners(argv[2:])
        if argv == ["apt-cache", "policy"]:
            return 0, self.policy_files(), ""
        if argv[:2] == ["apt-cache", "policy"]:
            return 0, self.policy_names(), ""
        if argv[:2] == ["systemctl", "show"]:
            return 0, "".join("Id=%s\nActiveState=inactive\nUnitFileState=disabled\n\n" % a
                              for a in argv if a.endswith(".service")), ""
        if head == "ip":
            return 0, "1: lo    inet 127.0.0.1/8 scope host lo\\\n1: lo    inet6 ::1/128 scope host \\\n", ""
        return 127, "", "%s: not found" % head

    def dpkg_owners(self, paths):
        out, err = [], []
        for path in paths:
            if path.rstrip("/") in self.owned:    # dpkg answers a listed folder without its slash
                out.append("%s: %s\n" % (self.owned[path.rstrip("/")], path.rstrip("/") if path != "/" else path))
            else:
                err.append("dpkg-query: no path found matching pattern %s\n" % path)
        return (1 if err else 0), "".join(out), "".join(err)

    def policy_files(self):
        return ("Package files:\n 100 /var/lib/dpkg/status\n     release a=now\n"
                + "".join(" 500 http://repo.example/%s stable/main amd64 Packages\n"
                          "     release o=%s,a=stable,c=main\n" % (o, o)
                          for o in sorted({o for _, _, o in self.packages if o})))

    def policy_names(self):
        text = ""
        for name, version, origin in self.packages:
            text += "%s:\n  Installed: %s\n  Version table:\n *** %s 500\n" % (name, version, version)
            if origin:
                text += "        500 http://repo.example/%s stable/main amd64 Packages\n" % origin
            text += "        100 /var/lib/dpkg/status\n"
        return text

    def go(self, tool, argv=()):
        out = io.StringIO()
        rc = tool.main(list(argv), root=str(self.root), run=self, out=out)
        return Result(rc, out.getvalue())


class Result:
    def __init__(self, rc, text):
        self.rc, self.raw = rc, text
        f = InventoryFilter()
        w = blocks.Walker({"inventory": f})
        self.text = w.feed(text) + w.end()
        self.seen, self.whole = f.seen, f.whole
        self.rows = {(r[0], r[1], r[2]): r for r in f.rows}
        self.parsed = blocks.parse(self.text)

    def row(self, kind, source, name):
        return self.rows[(kind, source, name)]

    def flags(self, kind, source, name):
        return self.row(kind, source, name)[4].split()

    def names(self, kind):
        return sorted(key[2] for key in self.rows if key[0] == kind)


@pytest.fixture(autouse=True)
def no_off_limits(monkeypatch):
    """off-limits.txt is in a run's tar and not here: the tests' list stands in."""
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: [])


@pytest.fixture
def tool():
    return load_run("inventory")


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


def ctr_id(name):
    """A made-up full container id, 64 hex digits as docker's, one a name."""
    return (name.encode().hex() * 64)[:64]


def ctr(name="web", image="vendor/web:1", digest="sha256:" + "ab" * 32, built="2025-03-04", pid=0, network="bridge",
        ports=None, restart="unless-stopped", auto_remove=False, labels=None, running=None):
    """One item of `docker inspect`, in docker's shape."""
    running = bool(pid) if running is None else running
    return {"Id": ctr_id(name), "Name": "/" + name, "Image": digest,
            "Config": {"Image": image, "Labels": labels or {}},
            "HostConfig": {"RestartPolicy": {"Name": restart}, "AutoRemove": auto_remove, "NetworkMode": network,
                           "PortBindings": {}},
            "State": {"Running": running, "Pid": pid},
            "NetworkSettings": {"Ports": ports or {}}}


def docker(world, items, built="2025-03-04T01:02:03Z", command="docker"):
    ids = sorted({i["Image"] for i in items})
    world.answers[(command, "ps")] = (0, "".join("id%d\n" % n for n in range(len(items))), "")
    world.answers[(command, "inspect")] = (0, json.dumps(items), "")
    world.answers[(command, "image", "inspect")] = (0, json.dumps([{"Id": i, "Created": built} for i in ids]), "")


# -- processes -------------------------------------------------------------------------------------------------------

def test_a_process_in_a_container_root_is_skipped(tool, world):
    other = world.container_root("c1")
    world.proc(50, "/opt/inside/server", root=other)
    world.proc(51, "/opt/outside/server")
    r = world.go(tool)
    assert "/opt/outside/server" in r.names("binary")
    assert "/opt/inside/server" not in r.names("binary")
    assert not any("/opt/inside/server" in c for call in world.calls for c in call)    # no owner is asked of it


def test_a_process_chrooted_into_a_folder_of_the_hosts_tree_is_the_hosts(world):
    world.chrooted(90, "/usr/sbin/avahi-daemon", "etc/avahi")
    procs, host_procs, key = hkinv.read_procs(str(world.root / "proc"), [])
    assert 90 not in {p.pid for p in host_procs}    # its root isn't pid 1's
    assert [p.pid for p in hkinv.chrooted(procs, key, str(world.root / "proc"), str(world.root))] == [90]


def test_a_container_shaped_root_or_one_whose_link_names_nothing_here_is_not_the_hosts(world):
    """What the kernel showed on a real host (2026-11-14): a container's process's root link reads `/`, with another
    device and inode than the host's root; a chrooted daemon's names its folder, with that folder's. A link whose path
    the host's tree holds nothing at names nothing of it. (A real container-shaped root can't be made here: it takes a
    mount, which the test harness's seccomp refuses.)"""
    world.proc(91, "/usr/bin/app", root=Path("/"))    # `/`, resolving to another root than the host's (the temp root)
    world.proc(92, "/usr/bin/worker", root=world.container_root("c1"))    # a link that names no folder under the temp root
    procs, host_procs, key = hkinv.read_procs(str(world.root / "proc"), [])
    assert {91, 92} & {p.pid for p in host_procs} == set()
    assert hkinv.chrooted(procs, key, str(world.root / "proc"), str(world.root)) == []
    assert hkinv.chrooted(procs, None, str(world.root / "proc"), str(world.root)) == []    # pid 1's root not read


def test_a_root_link_at_an_off_limits_path_is_not_looked_at(world, monkeypatch):
    world.chrooted(90, "/usr/sbin/avahi-daemon", "etc/avahi")
    procs, _, key = hkinv.read_procs(str(world.root / "proc"), [])
    folder = os.readlink(str(world.root / "proc/90/root"))
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: [os.path.dirname(folder) + "/av*"])
    real, looked = os.stat, []
    monkeypatch.setattr(os, "stat", lambda p, *a, **k: looked.append(str(p)) or real(p, *a, **k))
    assert hkinv.chrooted(procs, key, str(world.root / "proc"), str(world.root)) == []
    assert not [p for p in looked if "avahi" in p]


@contextlib.contextmanager
def real_child(code, unshare=("-r",)):
    """A real child running `code` under `unshare <unshare>`, once it printed `in`, and the words after it. It chroots
    in a user namespace of its own, where it holds CAP_SYS_CHROOT, so the test needs no root. Skips only where
    `unshare <unshare> true` itself fails (no unshare, or no such namespace here); a child that then dies before it
    prints `in` fails the test, with what it wrote to stderr."""
    if shutil.which("unshare") is None:
        pytest.skip("no unshare here")
    start = subprocess.run(["unshare"] + list(unshare) + ["true"], capture_output=True, text=True)
    if start.returncode != 0:
        pytest.skip("unshare %s refused here: %s" % (" ".join(unshare), start.stderr.strip()[:200]))
    child = subprocess.Popen(["unshare"] + list(unshare) + [sys.executable, "-c", code], stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
    try:
        words = child.stdout.readline().split()
        if words[:1] != ["in"]:
            child.kill()    # it may be alive, with something else said; stderr is read to its end
            child.wait()
            pytest.fail("the child died before it said `in` (said %r): %s" % (" ".join(words),
                                                                              child.stderr.read().strip()[-500:]))
        yield child, words[1:]
    finally:
        child.kill()
        child.wait()


def pid1_mount_ns():
    """pid 1's mount namespace, which must be the test's own for its child to be in it. Skips where it can't be read (a
    runner that is neither root nor pid 1's user) or is another (a runner in a mount namespace of its own)."""
    try:
        host = os.readlink("/proc/1/ns/mnt")
    except OSError as e:
        pytest.skip("pid 1's mount namespace can't be read here: %s" % e)
    if os.readlink("/proc/self/ns/mnt") != host:
        pytest.skip("the test runs in another mount namespace than pid 1's")
    return host


def jailed(jail):
    return "import os, time; os.chroot(%r); os.chdir('/'); print('in', flush=True); time.sleep(60)" % str(jail)


def test_a_real_process_chrooted_in_pid_1s_mount_namespace_is_the_hosts_when_its_folder_goes(tmp_path):
    """The real kernel and /proc: a child that chroots into a folder is returned, and once the folder is removed, its
    link reading `<folder> (deleted)`, which names nothing, it still is: it is in pid 1's mount namespace."""
    pid1_mount_ns()
    jail = tmp_path / "jail"
    jail.mkdir()
    with real_child(jailed(jail)) as (child, _):
        key = hkinv.host_root_key("/proc")
        procs = hkinv.processes("/proc")
        assert next(p for p in procs if p.pid == child.pid).root_key != key
        found = {p.pid for p in hkinv.chrooted(procs, key)}
        assert child.pid in found
        assert os.getpid() not in found and 1 not in found    # a process of the host's own root is the host's already
        jail.rmdir()
        assert os.readlink("/proc/%d/root" % child.pid) == str(jail) + " (deleted)"
        assert child.pid in {p.pid for p in hkinv.chrooted(hkinv.processes("/proc"), key)}


def test_a_real_process_chrooted_into_an_exited_helpers_proc_folder_is_the_hosts(tmp_path):
    """A packaged browser's sandboxed child, as seen on a real host (2026-11-14): it chroots into a helper's
    `/proc/<pid>/fdinfo` in a user namespace alone, and the helper exits. Its root link names that folder, with no
    ` (deleted)`, and the host's tree holds nothing there; a stat of its root still works, and it is in pid 1's mount
    namespace."""
    host_ns = pid1_mount_ns()
    code = textwrap.dedent("""\
        import os, subprocess, sys, time
        h = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)    # the child's pipes stay its own
        try:
            os.chroot('/proc/%d/fdinfo' % h.pid)
            os.chdir('/')
        finally:
            h.kill()
            h.wait()
        print('in', h.pid, flush=True)
        time.sleep(60)
        """)
    with real_child(code) as (child, words):
        folder = "/proc/%s/fdinfo" % words[0]
        assert os.readlink("/proc/%d/root" % child.pid) == folder and not os.path.exists(folder)
        key = hkinv.host_root_key("/proc")
        procs = hkinv.processes("/proc")
        assert next(p for p in procs if p.pid == child.pid).root_key != key
        assert os.readlink("/proc/%d/ns/mnt" % child.pid) == host_ns
        assert child.pid in {p.pid for p in hkinv.chrooted(procs, key)}


def test_a_real_process_chrooted_in_a_mount_namespace_of_its_own_is_the_hosts_until_its_folder_goes(tmp_path):
    """The folder rule alone, the shape of the chrooting daemons seen on real hosts, each in a hardened unit's mount
    namespace: the child is returned while its folder is there, and not once its link reads `<folder> (deleted)`."""
    jail = tmp_path / "jail"
    jail.mkdir()
    with real_child(jailed(jail), ("-rm", "--propagation", "unchanged")) as (child, _):
        assert os.readlink("/proc/%d/ns/mnt" % child.pid) != os.readlink("/proc/self/ns/mnt")
        key = hkinv.host_root_key("/proc")
        assert child.pid in {p.pid for p in hkinv.chrooted(hkinv.processes("/proc"), key)}
        jail.rmdir()
        assert os.readlink("/proc/%d/root" % child.pid) == str(jail) + " (deleted)"
        assert child.pid not in {p.pid for p in hkinv.chrooted(hkinv.processes("/proc"), key)}


def test_a_process_in_pid_1s_mount_namespace_is_the_hosts_whatever_its_root(world):
    """Firefox's remote data decoder (where the codec libraries load), as a real host showed it (2026-11-14): its root
    link names an exited helper's `/proc/<pid>/fdinfo`, a folder the host's tree holds nothing at, and its mount
    namespace is pid 1's. Only the link's text is compared."""
    world.own_root(80, "/usr/lib/firefox/firefox", comm="RDD Process")
    world.own_root(81, "/usr/lib/firefox/firefox", comm="Web Content", mount_ns="mnt:[4026532999]")
    world.own_root(82, "/usr/lib/firefox/firefox", comm="Web Content", mount_ns=None)    # its link not read: it ended
    world.proc(83, "/usr/bin/app")
    world.mount_ns(83)
    proc = str(world.root / "proc")
    procs, host_procs, key = hkinv.read_procs(proc, [])
    assert {p.pid for p in host_procs} == {1, 83}
    assert [p.pid for p in hkinv.chrooted(procs, key, proc, str(world.root))] == [80]    # never one on pid 1's root
    os.unlink(proc + "/1/ns/mnt")
    assert hkinv.chrooted(procs, key, proc, str(world.root)) == []    # pid 1's link not read: the rule claims no one


def test_the_inventory_gives_a_chrooted_daemon_its_packages_row(tool, world):
    world.packages.append(("avahi-daemon", "0.8-16", "Debian"))
    world.owned["/usr/sbin/avahi-daemon"] = "avahi-daemon"
    world.chrooted(90, "/usr/sbin/avahi-daemon", "etc/avahi")
    world.ss = listener("0.0.0.0", 41353, "avahi-daemon", 90)
    r = world.go(tool)
    assert {"running", "exposed:tcp/41353"} <= set(r.flags("package", "dpkg", "avahi-daemon"))
    assert "Exposure not known" not in r.text


def test_the_inventory_gives_a_process_in_pid_1s_mount_namespace_its_packages_row(tool, world):
    world.packages.append(("firefox", "140.0-1", "Debian"))
    world.owned["/usr/lib/firefox/firefox"] = "firefox"
    world.own_root(80, "/usr/lib/firefox/firefox", comm="RDD Process")
    world.ss = listener("0.0.0.0", 41353, "RDD Process", 80)
    r = world.go(tool)
    assert {"running", "exposed:tcp/41353"} <= set(r.flags("package", "dpkg", "firefox"))
    assert "Exposure not known" not in r.text


def test_a_hardened_unit_with_its_own_mount_namespace_is_kept(tool, world):
    world.proc(60, "/opt/hard/daemon", cgroup="0::/system.slice/hard.service\n")
    ns = world.root / "proc" / "60" / "ns"
    ns.mkdir()
    os.symlink("mnt:[4026532999]", str(ns / "mnt"))
    (world.root / "proc" / "1" / "ns").mkdir()
    os.symlink("mnt:[4026531841]", str(world.root / "proc" / "1" / "ns" / "mnt"))
    procs = hkinv.processes(str(world.root / "proc"))
    host = hkinv.host_root_key(str(world.root / "proc"))
    assert {p.pid: p.root_key == host for p in procs} == {1: True, 60: True}
    assert ("binary", "proc", "hard.service") in world.go(tool).rows


def test_processes_reads_the_fields(world):
    world.proc(70, "/opt/a/b (deleted)", comm="b", argv=["/opt/a/b", "--x"],
               cgroup="0::/system.slice/system-b.slice/b@1.service/sub\n")
    world.proc(71, "/opt/c", cgroup="0::/system.slice/docker-abc.scope\n")
    world.proc(72, "/opt/d", cgroup="0::/user.slice/user-0.slice/user@0.service/app.slice/d.service\n")
    (world.root / "proc" / "73").mkdir()    # a kernel thread: no exe
    (world.root / "proc" / "self").mkdir()
    procs = {p.pid: p for p in hkinv.processes(str(world.root / "proc"))}
    assert set(procs) == {1, 70, 71, 72}
    p = procs[70]
    assert isinstance(p, Proc)
    assert (p.exe, p.comm, p.argv, p.unit, p.deleted) == ("/opt/a/b", "b", ["/opt/a/b", "--x"], "b@1.service", True)
    assert (procs[71].unit, procs[71].deleted) == ("", False)
    assert procs[72].unit == ""    # a user's service isn't the system's


def test_mapped_files_says_which_are_deleted(world):
    world.proc(80, "/opt/a")
    (world.root / "proc/80/maps").write_text(
        "55d-55e r-xp 00000000 fd:00 1001 /opt/a\n"
        "7f0-7f1 r--p 00000000 fd:00 1002 /usr/lib/libz.so.1 (deleted)\n"
        "7f0-7f1 r-xp 00001000 fd:00 1002 /usr/lib/libz.so.1 (deleted)\n"    # code in any segment marks the file
        "7f0-7f1 r--p 00003000 fd:00 1002 /usr/lib/libz.so.1 (deleted)\n"
        "7f0-7f1 r--s 00000000 fd:00 1003 /srv/metrics/data (deleted)\n"    # data: no code was replaced
        "7f0-7f1 rw-s 00000000 00:10 1004 /[aio] (deleted)\n"
        "7f1-7f2 rw-p 00000000 00:00 0 \n"
        "7f2-7f3 rw-p 00000000 00:00 0 [heap]\n"
        "7f3-7f4 r--p 00000000 00:05 0 /dev/zero (deleted)\n"
        "7f4-7f5 r--p 00000000 00:05 1028 /dev/zero (deleted)\n"    # what the kernel really prints: an inode, and a name
        "7f5-7f6 rw-s 00000000 00:01 4097 /memfd:probe (deleted)\n"
        "7f6-7f7 rw-s 00000000 00:01 4098 /SYSV00000000 (deleted)\n"
        "7f7-7f8 rw-p 00000000 00:01 4099 /anon_hugepage (deleted)\n")
    assert hkinv.mapped_files(80, str(world.root / "proc")) == {
        "/opt/a": False, "/usr/lib/libz.so.1": True, "/srv/metrics/data": False, "/[aio]": False}
    assert hkinv.mapped_files(81, str(world.root / "proc")) == {}


def test_an_unowned_exe_is_a_binary_row(tool, world):
    world.proc(90, "/opt/own/tool")
    (world.root / "opt/own").mkdir(parents=True)
    (world.root / "opt/own/tool").write_bytes(b"\x7fELF not go")
    r = world.go(tool)
    row = r.row("binary", "proc", "/opt/own/tool")
    assert row[3].startswith("sha256:") and "running" in row[4].split()
    assert r.rc == 0 and r.whole
    assert "1 running from no package" in r.text


def test_an_owned_exe_is_no_binary_row(tool, world):
    world.proc(91, "/usr/sbin/sshd", cgroup="0::/system.slice/ssh.service\n")
    world.owned["/usr/sbin/sshd"] = "openssh-server"
    r = world.go(tool)
    assert r.names("binary") == []
    assert "running" in r.flags("package", "dpkg", "openssh-server")


def test_a_usr_merged_exe_is_asked_by_both_spellings(tool, world):
    world.proc(92, "/usr/sbin/sshd")
    world.owned["/sbin/sshd"] = "openssh-server"    # the package lists it the old way
    r = world.go(tool)
    assert r.names("binary") == []
    assert "running" in r.flags("package", "dpkg", "openssh-server")


def test_owner_queries_are_one_call(tool, world):
    world.proc(93, "/opt/a")
    world.proc(94, "/opt/b")
    world.proc(95, "/opt/b")
    world.go(tool)
    asks = [c for c in world.calls if c[:2] == ["dpkg-query", "-S"]]
    assert len(asks) == 1 and asks[0].count("/opt/b") == 1


def test_an_owner_query_that_does_not_answer_makes_no_binary_rows_and_exit_3(tool, world):
    world.proc(96, "/opt/a")
    world.answers[("dpkg-query", "-S")] = (2, "", "dpkg-query: error: cannot read the database\n")
    r = world.go(tool)
    assert r.rc == 3 and r.names("binary") == []
    assert "Not answered: package owners" in r.text
    assert "running_unowned" not in r.raw


def test_owners_per_family():
    calls = []

    def run(argv, timeout=10, errors="replace"):
        calls.append(argv)
        if argv[0] == "pacman":
            return 1, "/usr/bin/ls is owned by coreutils 9.5-2\n", "error: No package owns /opt/x\n"
        return 1, "bash\t/usr/bin/bash\nbash\t/usr/bin/sh\nfile /opt/x is not owned by any package\n", ""

    assert hkinv.owners(["/usr/bin/ls", "/opt/x"], ROLLING, run) == ({"/usr/bin/ls": "coreutils"}, True)
    assert calls[-1][:2] == ["pacman", "-Qo"]
    assert hkinv.owners(["/usr/bin/bash", "/opt/x"], ROCKY, run) == ({"/usr/bin/bash": "bash"}, True)
    assert calls[-1][:2] == ["rpm", "-qf"]
    assert hkinv.owners([], DEBIAN, run) == ({}, True)
    assert len(calls) == 2


def test_owners_reads_dpkg_s_real_lines():
    out = ("diversion by dash from: /usr/bin/sh\ndiversion by dash to: /usr/bin/sh.distrib\n"
           "libc-bin, libc6:amd64: /usr/bin/ldd\ncoreutils: /usr/bin/a: b\n")

    def run(argv, timeout=10, errors="replace"):
        return 0, out, ""

    assert hkinv.owners(["/usr/bin/ldd", "/usr/bin/a: b"], DEBIAN, run) == \
        ({"/usr/bin/ldd": "libc-bin", "/usr/bin/a: b": "coreutils"}, True)


@pytest.mark.parametrize("path", ["/usr/share/doc/bas*", "/opt/a?", "/usr/bin/[", "/opt/a\\b"])
def test_a_path_that_dpkg_would_read_as_a_pattern_is_not_asked(path):
    asked = []

    def run(argv, timeout=10, errors="replace"):
        asked.append(argv[-1])
        return 0, "coreutils: %s\n" % argv[-1], ""

    assert hkinv.owners([path, "/usr/bin/ls"], DEBIAN, run) == ({"/usr/bin/ls": "coreutils"}, True)    # and the answer is whole
    assert hkinv.owners([path], DEBIAN, run) == ({}, True) and not [a for a in asked if a == path]
    assert hkinv.owners([path], ROLLING, lambda argv, *a, **k: (0, "%s is owned by coreutils 9.5-1\n" % path, "")) == (
        {path: "coreutils"}, True)    # pacman takes a path as it is


@pytest.mark.parametrize("reply", [(126, "", "cannot start"), (124, "", ""), (127, "", "not found"),
                                   (1, "", "error: failed to read the database\n")])
def test_an_owner_query_that_names_nothing_is_not_ok(reply):
    owners, ok = hkinv.owners(["/opt/x"], ROLLING, lambda argv, timeout=10, errors="replace": reply)
    assert (owners, ok) == ({}, False)


def test_an_owned_listener_flags_its_package(tool, world):
    world.proc(100, "/usr/sbin/sshd")
    world.owned["/usr/sbin/sshd"] = "openssh-server"
    world.ss = listener("0.0.0.0", 41222, "sshd", 100) + listener("[::]", 41222, "sshd", 100)
    r = world.go(tool)
    assert r.names("binary") == []
    flags = r.flags("package", "dpkg", "openssh-server")
    assert "running" in flags and flags.count("exposed:tcp/41222") == 1


def test_an_exe_path_with_a_newline_is_one_row(tool, world):
    world.proc(101, "/opt/a\nb")
    r = world.go(tool)
    assert r.names("binary") == ["/opt/a b"]
    assert r.parsed.findings == [] and "bad rows" not in r.text


def test_flags_past_the_field_cap_become_a_count(tool, world):
    world.proc(102, "/opt/many")
    world.ss = "".join(listener("0.0.0.0", port, "many", 102) for port in range(42000, 42200))
    r = world.go(tool)
    flags = r.row("binary", "proc", "/opt/many")[4]
    assert len(flags) <= 400
    last = flags.split()[-1]
    assert last.startswith("exposed:+") and "bad rows" not in r.text
    shown = sum(f.startswith("exposed:tcp/") for f in flags.split())
    assert shown + int(last.split("+")[1]) == 200
    assert "exposed:tcp/42000" in flags.split()    # lowest first, so the row doesn't churn


def test_an_interpreter_row_is_named_by_its_script(tool, world):
    world.proc(103, "/opt/py/bin/python3.11", comm="python3.11", argv=["/opt/py/bin/python3.11", "-u", "/srv/app/poller.py"])
    world.proc(104, "/opt/py/bin/python3.11", comm="python3.11", argv=["python3.11", "-m", "http.server"])
    r = world.go(tool)
    assert r.names("binary") == ["python+http.server", "python+poller.py"]


def test_a_service_process_is_named_by_its_unit(tool, world):
    world.proc(105, "/opt/svc/daemon", cgroup="0::/system.slice/svc.service\n")
    r = world.go(tool)
    assert r.names("binary") == ["svc.service"]
    assert {"running", "service"} <= set(r.flags("binary", "proc", "svc.service"))


def test_version_shaped_parts_make_one_row_across_an_update(tool, world):
    assert hkinv.row_name(Proc(1, "/x/versions/2.1.3", "x", ["x"], "", False, (1, 2))) == ("/x/versions/*", "2.1.3", [])
    assert hkinv.row_name(Proc(1, "/x/versions/2.1.4", "x", ["x"], "", False, (1, 2))) == ("/x/versions/*", "2.1.4", [])
    assert hkinv.row_name(Proc(1, "/x/deadbee/b/1.0/c", "c", ["c"], "", False, (1, 2))) == ("/x/*/b/*/c", "deadbee/1.0", [])
    world.proc(106, "/x/versions/2.1.3")
    assert world.go(tool).row("binary", "proc", "/x/versions/*")[3] == "2.1.3"


def go_file(world, rel, block):
    path = world.root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"\x7fELF" + bytes(60) + block + bytes(64))


def test_a_go_binary_reads_its_build_info(tool, world):
    go_file(world, "opt/go/server", go_block())
    world.proc(107, "/opt/go/server")
    assert world.go(tool).row("binary", "proc", "/opt/go/server")[3] == "v1.2.3 go1.26.10"


def test_a_garbled_go_binary_falls_back_to_a_hash(tool, world):
    go_file(world, "opt/go/packed", go_block(version=b"\x01\x02garbage"))
    world.proc(108, "/opt/go/packed")
    version = world.go(tool).row("binary", "proc", "/opt/go/packed")[3]
    assert version.startswith("sha256:") and len(version) == len("sha256:") + 12


def test_a_go_binary_with_no_module_version_is_hashed(tool, world):
    go_file(world, "opt/go/dev", go_block(mod=b"path\tx\nmod\tx\t(devel)\t\n"))
    world.proc(109, "/opt/go/dev")
    assert world.go(tool).row("binary", "proc", "/opt/go/dev")[3].startswith("sha256:")


def test_a_hand_installed_node_reads_its_header_and_its_neighbours_do_not(tool, world):
    world.put("usr/local/include/node/node_version.h", "#define NODE_MAJOR_VERSION 24\n#define NODE_MINOR_VERSION 1\n"
                                                       "#define NODE_PATCH_VERSION 0\n")
    world.put("usr/local/bin/node", "elf")
    world.put("usr/local/bin/other", "elf")
    world.proc(110, "/usr/local/bin/node", argv=["/usr/local/bin/node"])
    world.proc(111, "/usr/local/bin/other")
    r = world.go(tool)
    assert r.row("binary", "proc", "/usr/local/bin/node")[3] == "24.1.0"
    assert r.row("binary", "proc", "/usr/local/bin/other")[3].startswith("sha256:")


def test_a_deleted_exe_is_not_hashed_at_its_old_path(tool, world):
    world.put("opt/gone/server", "the file that replaced it")
    world.proc(112, "/opt/gone/server (deleted)")
    assert world.go(tool).row("binary", "proc", "/opt/gone/server")[3] == ""


def test_off_limits_paths_are_never_opened(tool, world, monkeypatch):
    go_file(world, "srv/pool/app/server", go_block())
    world.proc(113, "/srv/pool/app/server")
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: ["/srv/pool*"])
    opened = []
    real = os.open

    def spy(path, *args, **kwargs):
        opened.append(str(path))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", spy)
    r = world.go(tool)
    assert r.row("binary", "proc", "/srv/pool/app/server")[3] == ""
    assert not any(name == "pool" or "pool/" in name for name in opened), opened


# -- units and places ------------------------------------------------------------------------------------------------

def test_hand_written_units_regular_files_only(tool, world):
    world.put("etc/systemd/system/mine.service", "[Service]\n")
    world.put("etc/systemd/system/idle.service", "[Service]\n")
    world.put("etc/systemd/system/each@.service", "[Service]\n")
    world.put("etc/systemd/system/timer.timer", "[Timer]\n")
    (world.root / "etc/systemd/system/multi-user.target.wants").mkdir()
    os.symlink("/usr/lib/systemd/system/vendor.service", str(world.root / "etc/systemd/system/vendor.service"))
    world.answers[("systemctl", "show")] = (
        0, "Id=idle.service\nActiveState=inactive\nUnitFileState=disabled\n\n"
           "Id=mine.service\nActiveState=active\nUnitFileState=enabled\n", "")
    r = world.go(tool)
    assert r.names("unit") == ["each@.service", "idle.service", "mine.service"]
    assert r.flags("unit", "systemd", "mine.service") == ["active", "enabled"]
    assert r.flags("unit", "systemd", "idle.service") == []
    asked = [c for c in world.calls if c[:2] == ["systemctl", "show"]]
    assert len(asked) == 1 and "each@.service" not in asked[0]    # a template has no state, and show refuses one


def test_a_silent_systemctl_exits_3_and_keeps_the_names(tool, world):
    world.put("etc/systemd/system/mine.service", "[Service]\n")
    world.answers[("systemctl", "show")] = (124, "", "")
    r = world.go(tool)
    assert r.rc == 3 and r.names("unit") == ["mine.service"] and "Not answered: systemd" in r.text


def test_named_places_by_name_only(tool, world, monkeypatch):
    world.put("opt/app/deep/below/file")
    world.put("opt/vendorkit/.info/version", "3.1.4\n")
    world.put("usr/local/bin/tool", "x")
    world.put("root/bin/script", "x")
    world.put("home/kim/bin/script", "x")
    world.put("usr/local/share/not-a-place", "x")
    (world.root / "opt/shared").mkdir()
    (world.root / "opt/shared").chmod(0o777)
    os.symlink("/srv/pool/data", str(world.root / "opt/pool-link"))
    world.put("srv/pool/data/.info/version", "9.9.9\n")
    (world.root / "srv/pool/data").chmod(0o777)
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: ["/srv/pool*"])
    stats = []
    real_lstat, real_stat = os.lstat, os.stat
    monkeypatch.setattr(os, "lstat", lambda p, **k: stats.append(str(p)) or real_lstat(p, **k))
    monkeypatch.setattr(os, "stat", lambda p, **k: stats.append(str(p)) or real_stat(p, **k))
    r = world.go(tool)
    assert r.row("folder", "fs", "/opt/vendorkit")[3] == "3.1.4"
    assert r.flags("folder", "fs", "/opt/shared") == ["world-writable"]
    assert r.flags("folder", "fs", "/opt/app") == []
    assert r.row("folder", "fs", "/opt/pool-link")[3:] == ("", "")
    assert r.row("binary", "fs", "/usr/local/bin/tool")[3:] == ("", "")    # by name: only what runs is hashed
    assert ("binary", "fs", "/root/bin/script") in r.rows    # root's bin is the one place of a home
    assert ("binary", "fs", "/home/kim/bin/script") not in r.rows
    assert not any("deep" in key[2] or "not-a-place" in key[2] for key in r.rows)
    assert not any("pool/" in s or "deep" in s or "pool" in s.split("/")[-1:] for s in stats)


def test_an_off_limits_entry_is_its_name_and_nothing_else(tool, world, monkeypatch):
    (world.root / "opt/pool").mkdir(parents=True)
    (world.root / "opt/pool").chmod(0o777)
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: ["/opt/pool"])
    stats = []
    real_lstat = os.lstat
    monkeypatch.setattr(os, "lstat", lambda p, **k: stats.append(str(p)) or real_lstat(p, **k))
    r = world.go(tool)
    assert r.row("folder", "fs", "/opt/pool")[3:] == ("", "")
    assert not any(s.endswith("/opt/pool") for s in stats)


def uv_tool(world, home, name, version, dist=None):
    base = "%s/.local/share/uv/tools/%s" % (home, name)
    world.put(base + "/uv-receipt.toml", "[tool]\nrequirements = []\n")
    site = base + "/lib/python3.12/site-packages/"
    world.put(site + "%s-%s.dist-info/METADATA" % (dist or name, version))
    world.put(site + "zlib_helper-9.9.dist-info/METADATA")


def test_uv_receipt_without_running_uv(tool, world):
    uv_tool(world, "root", "sample-tool", "2.3.4")
    uv_tool(world, "home/kim", "my-tool", "1.2.3", dist="my_tool")
    uv_tool(world, "srv/elsewhere", "nowhere", "1.0")
    world.put("root/.local/share/uv/tools/half/lib/python3.12/site-packages/half-1.0.dist-info/METADATA")    # no receipt
    r = world.go(tool)
    assert r.row("tool", "uv", "sample-tool")[3] == "2.3.4"
    assert r.row("tool", "uv", "my-tool")[3] == "1.2.3"
    assert ("tool", "uv", "nowhere") not in r.rows and ("tool", "uv", "half") not in r.rows
    assert not any(c[0] == "uv" for c in world.calls)


def test_uv_tools_keep_to_the_off_limits_list(tool, world, monkeypatch):
    uv_tool(world, "root", "ok-tool", "1.0")
    uv_tool(world, "srv/pool/u", "hidden", "1.0")
    (world.root / "home").mkdir()
    os.symlink("/srv/pool/u", str(world.root / "home/linked"))
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: ["/srv/pool*"])
    r = world.go(tool)
    assert ("tool", "uv", "ok-tool") in r.rows and ("tool", "uv", "hidden") not in r.rows


def crates(world, home, installs):
    world.put(home + "/.cargo/.crates2.json", json.dumps({"installs": installs}))


def test_other_package_managers_are_tool_rows(tool, world):
    world.answers[("npm", "ls")] = (0, json.dumps({"name": "lib", "dependencies": {
        "@scope/cli": {"version": "2.0.1"}, "npm": {"version": "11.0.0"}}}), "")
    crates(world, "root", {"ripgrep 14.1.0 (registry+https://github.com/rust-lang/crates.io-index)": {"bins": ["rg"]},
                           "local-thing 0.1.0 (path+file:///src/x)": {"bins": ["thing"]}})
    world.answers[("snap", "list")] = (
        0, "Name   Version   Rev  Tracking       Publisher  Notes\nexample-snap 1.2  101 latest/stable  vendor**   base\n", "")
    world.answers[("flatpak", "list")] = (0, "org.example.App\t1.4\n", "")
    r = world.go(tool)
    assert r.rc == 0
    assert r.row("tool", "npm", "@scope/cli")[3] == "2.0.1"
    assert r.row("tool", "cargo", "ripgrep")[3] == "14.1.0" and r.row("tool", "cargo", "local-thing")[3] == "0.1.0"
    assert r.row("tool", "snap", "example-snap")[3] == "1.2"
    assert r.row("tool", "flatpak", "org.example.App")[3] == "1.4"


def test_cargo_is_read_from_each_homes_file_and_never_run(tool, world):
    crates(world, "home/kim", {"fd-find 10.2.0 (registry+x)": {}})
    world.put("home/lee/.cargo/.crates2.json", "")    # a home with the file empty, below
    r = world.go(tool)
    assert r.row("tool", "cargo", "fd-find")[3] == "10.2.0"
    assert not any(c[0] == "cargo" for c in world.calls)


@pytest.mark.parametrize("text", ["", "not json", "[]", '{"installs": 3}', '{"other": {}}', '{"installs": [1]}',
                                  '{"installs": ["a 1.0.0 (registry+x)"]}', '{"installs": null}', '{"installs": "abc"}',
                                  '{"installs": [["a"]]}', '{"installs": true}', '[{"installs": {}}]'])
def test_a_crates_file_that_does_not_parse_is_a_silent_source_and_a_missing_one_is_none(tool, world, text):
    assert world.go(tool).rc == 0
    world.put("root/.cargo/.crates2.json", text)
    r = world.go(tool)
    assert r.rc == 3 and "Not answered: cargo" in r.text


def test_a_crates_file_keeps_to_the_off_limits_list(tool, world, monkeypatch):
    crates(world, "root", {"hidden 1.0.0 (registry+x)": {}})
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: ["/root"])
    r = world.go(tool)
    assert r.rc == 0 and ("tool", "cargo", "hidden") not in r.rows


def test_absent_package_managers_are_fine_and_one_that_cannot_start_is_not(tool, world):
    assert world.go(tool).rc == 0
    assert any(c[0] == "npm" for c in world.calls) and any(c[0] == "flatpak" for c in world.calls)
    world.answers[("snap", "list")] = (126, "", "cannot start")
    r = world.go(tool)
    assert r.rc == 3 and "Not answered: snap" in r.text


def test_npm_is_asked_for_no_log_and_no_update_check(tool, world):
    """Run bare, `npm ls -g` writes a log and a stamp in root's home and calls the registry (checked with a local fake
    registry and a scratch home: 2 GETs and 2 files a run). `--logs-max=0` alone stops those and deletes every log already
    there, so the logs folder it's given doesn't exist: no GET, nothing new, nothing gone."""
    world.go(tool)
    [argv] = [c for c in world.calls if c[0] == "npm"]
    assert argv == ["npm", "ls", "-g", "--depth=0", "--json", "--logs-max=0", "--logs-dir=/nonexistent/npm-logs",
                    "--no-update-notifier"]


@pytest.mark.skipif(shutil.which("npm") is None, reason="no npm here")
def test_the_real_npm_keeps_the_logs_in_its_home(tmp_path):
    logs = tmp_path / ".npm" / "_logs"
    logs.mkdir(parents=True)
    (logs / "2026-11-06T00_00_00_000Z-debug-0.log").write_text("planted\n")
    env = {**os.environ, "HOME": str(tmp_path), "npm_config_registry": "http://127.0.0.1:9/", "npm_config_cache": str(tmp_path / ".npm")}
    before = sorted(p for p in tmp_path.rglob("*"))
    tools, ok = hkinv._npm_tools(lambda argv, timeout: hkinv.hktool.run_cmd(argv, 60, env=env))
    assert ok and sorted(p for p in tmp_path.rglob("*")) == before and not Path(hkinv.NPM_NO_LOGS).exists()


def test_npm_with_problems_still_answers_and_garbage_does_not(tool, world):
    world.answers[("npm", "ls")] = (1, json.dumps({"dependencies": {"a": {"version": "1.0.0"}}, "problems": ["x"]}), "")
    r = world.go(tool)
    assert r.rc == 0 and r.row("tool", "npm", "a")[3] == "1.0.0"
    world.answers[("npm", "ls")] = (1, "npm error something\n", "")
    r = world.go(tool)
    assert r.rc == 3 and "Not answered: npm" in r.text


def test_pacman_foreign_package_is_flagged(tool, world):
    world.put("etc/os-release", "ID=rolling\n")
    world.answers[("pacman", "-Q")] = (0, "foreign-pkg 1.0-1\nglibc 2.42-1\nsystemd 258-1\n", "")
    world.answers[("pacman", "-Qm")] = (0, "foreign-pkg 1.0-1\n", "")
    world.answers[("pacman", "-Qo")] = (0, "/usr/lib/systemd/systemd is owned by systemd 258-1\n", "")
    r = world.go(tool)
    assert "foreign" in r.flags("package", "pacman", "foreign-pkg")
    assert r.flags("package", "pacman", "glibc") == []
    assert r.flags("package", "pacman", "systemd") == ["running"]


def test_package_origins_become_flags(tool, world):
    world.packages += [("vendor-tool", "1.0", "Vendor Packages Inc"), ("left-over", "0.9", "")]
    r = world.go(tool)
    assert r.flags("package", "dpkg", "vendor-tool") == ["foreign:Vendor-Packages-Inc"]
    assert r.flags("package", "dpkg", "left-over") == ["obsolete"]
    assert r.flags("package", "dpkg", "openssh-server") == []


def test_an_unanswered_origin_flags_nothing(tool, world):
    world.answers[("apt-cache", "policy")] = (124, "", "")
    r = world.go(tool)
    assert r.rc == 3 and "Not answered: packages" in r.text
    assert r.flags("package", "dpkg", "openssh-server") == []


def test_the_kernel_is_a_row(tool, world):
    assert world.go(tool).row("kernel", "uname", "linux")[3] == os.uname().release


# -- containers ------------------------------------------------------------------------------------------------------

def test_container_row_flags(tool, world):
    kept = world.container_root("kept")
    bare = world.container_root("bare", database=False)
    world.proc(200, "/app/server", root=kept)
    world.proc(201, "/app/static", root=bare)
    both = {"41080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "41120"}, {"HostIp": "::", "HostPort": "41120"}]}
    docker(world, [
        ctr("kept", pid=200, ports=both),
        ctr("bare", pid=201, image="vendor/static:2", digest="sha256:" + "cd" * 32),
        ctr("test1", restart="no", auto_remove=True),
        ctr("unit-run", restart="no", labels={"PODMAN_SYSTEMD_UNIT": "x.service"}),
    ])
    r = world.go(tool)
    row = r.row("container", "docker", "kept")
    assert row[3] == "sha256:" + "ab" * 32
    flags = row[4].split()
    assert {"image:vendor/web:1", "built:2025-03-04", "restart:unless-stopped", "running"} <= set(flags)
    assert flags.count("exposed:tcp/41120") == 1 and "throwaway" not in flags and "no-pkgdb" not in flags
    assert "no-pkgdb" in r.flags("container", "docker", "bare")
    assert "throwaway" in r.flags("container", "docker", "test1")
    assert "running" not in r.flags("container", "docker", "test1")
    assert "throwaway" not in r.flags("container", "docker", "unit-run")
    assert "no-pkgdb" not in r.flags("container", "docker", "test1")    # nothing to read while it's stopped
    assert "3 containers" in r.text    # a throwaway one comes and goes, so it isn't counted


def test_any_address_spelling_is_one_flag(tool, world):
    root = world.container_root("c")
    world.proc(202, "/app/server", root=root)
    ports = {"80/tcp": [{"HostIp": "", "HostPort": "41080"}],
             "81/tcp": [{"HostIp": "0.0.0.0", "HostPort": "41081"}, {"HostIp": "::", "HostPort": "41081"}],
             "53/udp": [{"HostIp": "[::]", "HostPort": "41535"}]}
    docker(world, [ctr("c", pid=202, ports=ports)])
    flags = world.go(tool).flags("container", "docker", "c")
    assert sorted(f for f in flags if f.startswith("exposed:")) == ["exposed:tcp/41080", "exposed:tcp/41081", "exposed:udp/41535"]


def test_a_stopped_container_exposes_nothing(tool, world):
    item = ctr("off")
    item["HostConfig"]["PortBindings"] = {"80/tcp": [{"HostIp": "", "HostPort": "41080"}]}
    docker(world, [item])
    assert not any(f.startswith("exposed:") for f in world.go(tool).flags("container", "docker", "off"))


def test_a_loopback_published_port_alone_is_not_exposed(tool, world):
    root = world.container_root("c")
    world.proc(203, "/app/server", root=root)
    docker(world, [ctr("c", pid=203, ports={"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "41080"}]})])
    assert not any(f.startswith("exposed:") for f in world.go(tool).flags("container", "docker", "c"))


@pytest.mark.parametrize("address, exposed", [("127.0.0.1", []), ("0.0.0.0", ["exposed:sctp/5000"])])
def test_a_published_sctp_port_keeps_the_address_docker_names(tool, world, address, exposed):
    world.proc(204, "/app/server", root=world.container_root("s"))
    docker(world, [ctr("s", pid=204, ports={"5000/sctp": [{"HostIp": address, "HostPort": "5000"}]})])
    assert [f for f in world.go(tool).flags("container", "docker", "s") if f.startswith("exposed:")] == exposed


def test_a_host_network_container_takes_its_processes_listeners(tool, world):
    root = world.container_root("hostnet")
    world.proc(210, "/app/server", root=root)
    world.proc(211, "/app/worker", root=root)
    world.proc(212, "/opt/neighbour")
    world.ss = (listener("0.0.0.0", 41900, "worker", 211) + listener("127.0.0.1", 41901, "server", 210)
                + listener("0.0.0.0", 41902, "neighbour", 212))
    docker(world, [ctr("hostnet", pid=210, network="host")])
    r = world.go(tool)
    flags = r.flags("container", "docker", "hostnet")
    assert "exposed:tcp/41900" in flags and "exposed:tcp/41901" not in flags and "exposed:tcp/41902" not in flags
    assert "Exposure not known" not in r.text


def test_a_host_network_container_unmatched_says_so_on_the_card(tool, world):
    world.proc(213, "/app/server")    # its main process reads as the host's root
    docker(world, [ctr("lost", pid=213, network="host"), ctr("gone", pid=214, network="host")])
    r = world.go(tool)
    assert not any(f.startswith("exposed:") for f in r.flags("container", "docker", "lost"))
    assert "Exposure not known: gone, lost" in r.text
    assert r.rc == 0


def test_a_docker_client_with_no_engine_is_a_whole_run(tool, world):
    world.answers[("docker", "ps")] = (1, "", "Cannot connect to the Docker daemon\n")
    r = world.go(tool)
    assert r.rc == 0 and "Not answered" not in r.text


def test_silent_docker_exits_3_with_a_card_line(tool, world):
    world.answers[("docker", "ps")] = (1, "", "Cannot connect to the Docker daemon\n")
    world.answers[("dockerd", "--version")] = (0, "Docker version 29.0.0\n", "")
    r = world.go(tool)
    assert r.rc == 3 and "Not answered: docker" in r.text
    assert r.seen and r.whole and "package" in {k[0] for k in r.rows}    # what did answer is still printed
    assert "containers" not in {line.split()[0] for line in r.raw.splitlines() if line.startswith("containers ")}


def test_a_podman_container_is_a_podman_row(tool, world):
    world.answers[("podman", "ps")] = (0, "id1\n", "")
    item = ctr("svc", image="vendor/svc:1")
    item["Image"], item["ImageDigest"] = "abc123", "sha256:" + "ef" * 32
    world.answers[("podman", "inspect")] = (0, json.dumps([item]), "")
    world.answers[("podman", "image", "inspect")] = (0, json.dumps([{"Id": "abc123", "Created": "2025-01-02T00:00:00Z"}]), "")
    r = world.go(tool)
    assert r.row("container", "podman", "svc")[3] == "sha256:" + "ef" * 32


# -- tunnels ---------------------------------------------------------------------------------------------------------

CONFIG = textwrap.dedent('''\
    serverAddr = "tunnel.example"
    auth.token = "%(token)s"
    metadatas.note = "%(token)s"

    [[proxies]]
    name = "one"
    type = "tcp"
    localIP = "127.0.0.1"
    localPort = 41013 # the site

    [[proxies]]
    name = "two"
    localPort = 41015

    [[proxies]]
    localIP = "192.0.2.7"
    localPort = 41888

    [[proxies]]
    name = "three"
    [proxies.plugin]
    type = "https2http"
    localAddr = "127.0.0.1:41010"

    [[proxies]]
    localPort = 41016
    ''') % {"token": TOKEN}


@pytest.fixture
def tunnel(world, monkeypatch):
    world.put("run/tunnel.toml", CONFIG)
    world.proc(300, "/opt/tun/tunnelc", argv=["/opt/tun/tunnelc", "-c", "/run/tunnel.toml"])
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    return world


def assert_exposure_not_known(r, program="tunnelc"):
    """A tunnel program whose targets aren't known, whatever the why: the inventory says so and the run stays whole."""
    assert r.rc == 0 and "Exposure not known: " + program in r.text and "Not answered" not in r.text


STAND_IN = ["running", "exposed:tunnel/41020"]    # the listener's flags while a tunnel's targets aren't known: every
#   listener counts as exposed through it, as on the CVE watch (the user's pick, 2026-11-11), whatever the file names


def test_while_a_tunnels_targets_are_not_known_every_listener_is_flagged_as_the_cve_watch_counts_it(tool, world, monkeypatch):
    """The user's pick B (2026-11-11), "Every listener exposed": each listening program's row says it is exposed through
    a tunnel, the run stays whole, and the real flags come back once the config reads again. Nothing is stored."""
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    world.proc(300, "/opt/tun/tunnelc", argv=["/opt/tun/tunnelc", "-c", "/run/tunnel.toml"])
    world.proc(301, "/opt/web/server")
    world.proc(302, "/opt/db/server")
    world.ss = listener("127.0.0.1", 41013, "server", 301) + listener("0.0.0.0", 41500, "server", 302)
    world.put("run/tunnel.toml", 'serverAddr = "203.0.113.5"\n[store]\npath = "/x.json"\n' + SERVICE)    # a store: not known
    r = world.go(tool)
    assert_exposure_not_known(r)
    assert "exposed:tunnel/41013" in r.flags("binary", "proc", "/opt/web/server")
    assert {"exposed:tcp/41500", "exposed:tunnel/41500"} <= set(r.flags("binary", "proc", "/opt/db/server"))
    world.put("run/tunnel.toml", 'serverAddr = "203.0.113.5"\n[[proxies]]\nname = "web"\nlocalPort = 41013\n')    # read again
    r = world.go(tool)
    assert r.rc == 0 and "Exposure not known" not in r.text
    assert "exposed:tunnel/41013" in r.flags("binary", "proc", "/opt/web/server")
    assert "exposed:tunnel/41500" not in r.flags("binary", "proc", "/opt/db/server")


def test_read_exposure_stands_every_listener_in_for_a_tunnel_whose_targets_are_not_known(monkeypatch):
    """One answer for the CVE watch and the inventory, given where the tunnels are read."""
    monkeypatch.setattr(hkinv, "read_tunnels", lambda *a: hkinv.Tunnels({("127.0.0.1", 22)}, {"127.0.0.1"},
                                                                         [("frpc", "a template")], [], True))
    run = lambda argv, timeout: (0, "", "")    # noqa: E731
    assert hkinv.read_exposure([], [], run, "/", [])[1].targets == {("127.0.0.1", 22), hkinv.EVERY_LISTENER}
    monkeypatch.setattr(hkinv, "read_tunnels", lambda *a: hkinv.Tunnels({("127.0.0.1", 22)}, {"127.0.0.1"}, [], [], True))
    assert hkinv.read_exposure([], [], run, "/", [])[1].targets == {("127.0.0.1", 22)}


def test_read_exposure_reads_the_tunnel_programs_list_once(monkeypatch):
    reads = []
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: reads.append(path) or {"tunnelc"})
    hkinv.read_exposure([], [], lambda argv, timeout: (0, "", ""), "/", [])
    assert len(reads) == 1


def test_read_exposure_stands_every_listener_in_with_no_tunnel_programs_list_and_not_with_an_empty_one(monkeypatch):
    """The user's pick (2026-11-12), "Core ships frpc; missing = unknown": a list that is missing or unreadable counts
    as 'targets not known', every listener exposed through a tunnel, as for a config the reader can't read; a list that
    says none runs counts none."""
    run = lambda argv, timeout: (0, "", "")    # noqa: E731
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: None)
    sockets, tunnels = hkinv.read_exposure([], [], run, "/", [])
    assert tunnels.targets == {hkinv.EVERY_LISTENER} and not tunnels.listed and tunnels.unknown == []
    assert hkinv.exposed_flags(hkinv.parse_ss(listener("127.0.0.1", 41013, "server", 301)), tunnels.targets, set()) == {
        301: ["exposed:tunnel/41013"]}
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: set())
    assert hkinv.read_exposure([], [], run, "/", [])[1].targets == set()


def proc_of(argv, pid=300, exe="/opt/tun/tunnelc"):
    return Proc(pid, exe, os.path.basename(exe), argv, "", False, (1, 2))


def config_targets(text, main=True):
    return hkinv._config_targets(text.encode(), main)


def test_tunnel_targets_read_pairs_by_section():
    assert config_targets(CONFIG)[2] == set()    # the fixture is a config the reader reads whole
    got = hkinv.tunnel_targets([proc_of(["t", "-c", "/x.toml"])], {"tunnelc"}, read=lambda path: CONFIG.encode())
    assert got == {("127.0.0.1", 41013), ("127.0.0.1", 41015), ("192.0.2.7", 41888), ("127.0.0.1", 41010),
                   ("127.0.0.1", 41016)}


def test_tunnel_config_other_lines_never_reach_the_output(tool, tunnel, capfd):
    r = tunnel.go(tool)
    r2 = tunnel.go(tool, ["--detail"])
    captured = capfd.readouterr()
    for text in (r.raw, r2.raw, captured.out, captured.err, repr(r.rows)):
        assert TOKEN not in text and "tunnel.example" not in text


def test_tunnel_marks_only_this_hosts_listener(tool, tunnel):
    tunnel.proc(301, "/opt/web/server")
    tunnel.proc(302, "/opt/other/server")
    tunnel.ss = listener("127.0.0.1", 41013, "server", 301) + listener("127.0.0.1", 41888, "server", 302)
    r = tunnel.go(tool)
    assert "exposed:tunnel/41013" in r.flags("binary", "proc", "/opt/web/server")
    assert not any(f.startswith("exposed:") for f in r.flags("binary", "proc", "/opt/other/server"))


def test_a_wildcard_listener_is_not_marked_by_another_hosts_target():
    sock = Sock("tcp", "0.0.0.0", "", 41888, ["a"], [1])
    assert hkinv.exposed_flags([sock], {("192.0.2.7", 41888)}, {"127.0.0.1"}) == {1: ["exposed:tcp/41888"]}
    assert hkinv.exposed_flags([sock], {("127.0.0.1", 41888)}, {"127.0.0.1"}) == \
        {1: ["exposed:tcp/41888", "exposed:tunnel/41888"]}


def test_a_listener_on_another_address_of_this_host_is_not_the_target():
    sock = Sock("tcp", "100.64.0.1", "", 41700, ["a"], [1])    # the tunnel reaches loopback's 41700, and this isn't it
    assert hkinv.exposed_flags([sock], {("127.0.0.1", 41700)}, {"127.0.0.1", "100.64.0.1"}) == {}


def test_a_target_at_this_hosts_own_address_is_marked(tool, tunnel):
    tunnel.answers[("ip",)] = (0, "2: eth0    inet 192.0.2.7/24 brd 192.0.2.255 scope global eth0\\\n", "")
    tunnel.proc(303, "/opt/web/server")
    tunnel.ss = listener("192.0.2.7", 41888, "server", 303)
    flags = tunnel.go(tool).flags("binary", "proc", "/opt/web/server")
    assert "exposed:tunnel/41888" in flags


def test_tunnel_local_addr_form_and_a_relative_config(tool, world, monkeypatch):
    world.put("srv/tun/conf/c.toml", '[[proxies]]\nplugin.type = "https2http"\nplugin.localAddr = "[::1]:7001"\n[[proxies]]\n'
              'plugin.type = "https2http"\nplugin.localAddr = "localhost:7002"\n')
    world.proc(304, "/opt/tun/tunnelc", argv=["tunnelc", "--config=conf/c.toml"], cwd="/srv/tun")
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    world.proc(305, "/opt/six/server")
    world.proc(306, "/opt/four/server")
    world.ss = listener("[::1]", 7001, "server", 305) + listener("127.0.0.1", 7002, "server", 306)
    r = world.go(tool)
    assert "exposed:tunnel/7001" in r.flags("binary", "proc", "/opt/six/server")
    assert "exposed:tunnel/7002" in r.flags("binary", "proc", "/opt/four/server")


def test_a_large_or_off_limits_tunnel_config_is_not_read_and_exposure_is_not_known(tool, world, monkeypatch):
    world.put("srv/pool/c.toml", "[[proxies]]\nlocalPort = 7003\n")
    world.put("run/big.toml", "[[proxies]]\nlocalPort = 7004\n" + "#" * hkinv.TUNNEL_CONFIG_LIMIT)    # over the limit
    world.proc(307, "/opt/tun/tunnelc", argv=["tunnelc", "-c", "/srv/pool/c.toml"])
    world.proc(308, "/opt/tun/tunnelc", argv=["tunnelc", "-c", "/run/big.toml"])
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: ["/srv/pool*"])
    unknown = []
    procs = [p for p in hkinv.processes(str(world.root / "proc")) if p.pid in (307, 308)]
    assert hkinv.tunnel_targets(procs, {"tunnelc"}, root=str(world.root), unknown=unknown) == set()
    assert unknown == [("tunnelc", hkinv.TUNNEL_UNREAD)] * 2    # one a process: both files are there, neither read
    r = world.go(tool)
    assert_exposure_not_known(r)



def test_the_config_of_a_tunnel_another_user_runs_is_never_opened(tool, world, monkeypatch):
    world.put("srv/theirs.toml", "[[proxies]]\nlocalPort = 41003\n")
    world.put("srv/roots.toml", "[[proxies]]\nlocalPort = 41013\n")
    world.proc(307, "/home/kim/tunnelc", argv=["tunnelc", "-c", "/srv/theirs.toml"], uid=1000, start=1)
    world.proc(308, "/opt/tun/tunnelc", argv=["tunnelc", "-c", "/srv/roots.toml"])
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    opened, real = [], os.open
    monkeypatch.setattr(os, "open", lambda path, *a, **k: opened.append(str(path)) or real(path, *a, **k))
    proc = str(world.root / "proc")
    got = hkinv.read_tunnels(hkinv.processes(proc), [], world, str(world.root), [], {"tunnelc"})
    assert got.unknown == [("tunnelc", "not run by root")] and got.targets == {("127.0.0.1", 41013)} and got.changed == []
    assert "roots.toml" in opened and "theirs.toml" not in opened
    assert_exposure_not_known(world.go(tool))
    assert "theirs.toml" not in opened


@pytest.mark.parametrize("uids, by_root", [((0, 0, 0, 0), True), ((1000, 0, 0, 0), False), ((0, 1000, 0, 1000), False),
                                           ((1000,) * 4, False), (None, False)],
                         ids=["root", "setuid", "dropped", "a user", "unread"])
def test_root_runs_a_process_only_with_every_user_id_root(world, uids, by_root):
    world.proc(309, "/opt/tun/tunnelc")
    status = world.root / "proc/309/status"
    # a name holding a line break: the kernel writes it as an escape, so the line it forges is none
    status.unlink() if uids is None else status.write_text(
        "Name:\ta\\nUid:\t0\t0\t0\t0\nUmask:\t0022\nUid:\t%d\t%d\t%d\t%d\n" % uids)
    assert [p.by_root for p in hkinv.processes(str(world.root / "proc")) if p.pid == 309] == [by_root]


def test_all_the_tunnel_files_of_a_run_share_one_limit(world):
    half = "[[proxies]]\nlocalPort = %d\n" + "#" * (hkinv.TUNNEL_CONFIG_LIMIT // 2 - 80) + "\n"
    argv = ["tunnelc", "-c", "/srv/main.toml"]
    world.put("srv/main.toml", 'includes = ["/srv/d/*.toml"]\n')
    for n in range(3):
        world.put("srv/d/%d.toml" % n, half % (41000 + n))
    world.proc(307, "/opt/tun/tunnelc", argv=argv)
    world.proc(308, "/opt/tun/tunnelc", argv=argv)    # the same files again: each was read once, and is counted once
    procs = [p for p in hkinv.processes(str(world.root / "proc")) if p.pid in (307, 308)]
    unknown = []
    got = hkinv.tunnel_targets(procs, {"tunnelc"}, root=str(world.root), unknown=unknown)
    assert len(got) == 2 and unknown == [("tunnelc", hkinv.TUNNEL_INCLUDE)] * 2


def test_an_off_limits_tunnel_config_is_never_looked_at(world, monkeypatch):
    """The walker refuses it before opening it; nothing after asks whether it is there (a stat could wake a disk)."""
    world.put("srv/pool/c.toml", "[[proxies]]\nlocalPort = 41003\n")
    world.proc(307, "/opt/tun/tunnelc", argv=["tunnelc", "-c", "/srv/pool/c.toml"])
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: ["/srv/pool*"])
    procs = [p for p in hkinv.processes(str(world.root / "proc")) if p.pid == 307]
    touched = []
    for name in ("stat", "lstat", "open", "listdir", "scandir"):
        real = getattr(os, name)
        monkeypatch.setattr(os, name, lambda path, *a, real=real, **k: (touched.append(str(path)), real(path, *a, **k))[1])
    unknown = []
    assert hkinv.tunnel_targets(procs, {"tunnelc"}, root=str(world.root), unknown=unknown) == set()
    assert unknown == [("tunnelc", hkinv.TUNNEL_UNREAD)]
    assert not [t for t in touched if "srv/pool" in t]

# -- a tunnel config's `includes` ------------------------------------------------------------------------------------

@pytest.fixture
def including(world, monkeypatch):
    """A tunnel program whose config holds nothing but `includes`, run in /srv/tun; the tests put the included files."""
    world.proc(320, "/opt/tun/tunnelc", argv=["tunnelc", "-c", "main.toml"], cwd="/srv/tun")
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    world.proc(321, "/opt/web/server")

    def run(config, tool, listening=41020):
        world.put("srv/tun/main.toml", config)
        world.ss = listener("127.0.0.1", listening, "server", 321)
        return world.go(tool)
    world.run = run
    return world


def test_a_config_whose_only_line_is_includes_reaches_a_listener(tool, including):
    including.put("srv/tun/conf.d/a.toml", "[[proxies]]\nlocalPort = 41020\n")
    including.put("srv/tun/conf.d/b.txt", "[[proxies]]\nlocalPort = 41021\n")
    r = including.run('includes = ["conf.d/*.toml"]\n', tool)
    assert "exposed:tunnel/41020" in r.flags("binary", "proc", "/opt/web/server")
    assert r.rc == 0
    r = including.run('includes = ["conf.d/*.toml"]\n', tool, listening=41021)    # the pattern is on the base name
    assert not any(f.startswith("exposed:") for f in r.flags("binary", "proc", "/opt/web/server"))


def test_includes_take_absolute_and_several_entries(tool, including):
    including.put("elsewhere/one.toml", "[[proxies]]\nlocalPort = 41020\n")
    including.put("srv/tun/two.toml", '[[proxies]]\nplugin.type = "https2http"\nplugin.localAddr = "127.0.0.1:41021"\n')
    config = "includes = [ '/elsewhere/*.toml' , \"two.toml\" ]  # both\n"
    for port in (41020, 41021):
        flags = including.run(config, tool, listening=port).flags("binary", "proc", "/opt/web/server")
        assert "exposed:tunnel/%d" % port in flags


def test_an_included_file_is_not_followed_for_its_own_includes(tool, including):
    including.put("srv/tun/a.toml", 'includes = ["b.toml"]\n[[proxies]]\nlocalPort = 41020\n')
    including.put("srv/tun/b.toml", "[[proxies]]\nlocalPort = 41021\n")
    config = 'includes = ["a.toml"]\n'
    assert "exposed:tunnel/41020" in including.run(config, tool).flags("binary", "proc", "/opt/web/server")
    r = including.run(config, tool, listening=41021)
    assert not any(f.startswith("exposed:") for f in r.flags("binary", "proc", "/opt/web/server"))
    assert r.rc == 0    # not following it is no failure


def test_a_wildcard_in_the_folder_is_unread_and_never_expanded(tool, including):
    including.put("srv/tun/x*/a.toml", "[[proxies]]\nlocalPort = 41020\n")    # a folder that the wildcard would also match
    including.put("srv/tun/x1/a.toml", "[[proxies]]\nlocalPort = 41021\n")
    asked = []
    procs = [p for p in hkinv.processes(str(including.root / "proc")) if p.pid == 320]
    for entry in ("/srv/tun/x*/a.toml", "/srv/tun/x?/a.toml", "/srv/tun/x[1]/a.toml"):
        including.put("srv/tun/main.toml", 'includes = ["%s"]\n' % entry)
        unknown = []
        got = hkinv.tunnel_targets(procs, {"tunnelc"}, root=str(including.root), unknown=unknown,
                                   names=lambda folder: asked.append(folder))
        assert got == set() and unknown == [("tunnelc", hkinv.TUNNEL_INCLUDE)] and asked == []
        r = including.run('includes = ["%s"]\n' % entry, tool)
        assert_exposure_not_known(r)
        assert r.flags("binary", "proc", "/opt/web/server") == STAND_IN


def test_a_forged_digit_in_a_tunnel_config_is_no_target_and_no_crash(tool, including):
    for config in ("[[proxies]]\nlocalPort = \u00b2\n", '[[proxies]]\nplugin.type = "https2http"\nplugin.localAddr = "127.0.0.1:1\u00b2"\n',
                   "[[proxies]]\nlocalPort = \u0663\u0663\n", "[[proxies]]\nlocalPort = 99999\n"):
        targets, entries, shapes = config_targets(config)
        assert targets == set() and shapes, config
        r = including.run(config, tool)
        assert_exposure_not_known(r)
        assert r.flags("binary", "proc", "/opt/web/server") == STAND_IN, config


def test_a_class_pattern_is_an_unread_include_on_every_python_and_not_a_crash(tool, including):
    """A reversed range such as `[z-a]` is an error on Python 3.9 and none on later ones, and `[^a]` means two things: a
    pattern with a bracket is never handed to fnmatch."""
    including.put("srv/tun/a.toml", "[[proxies]]\nlocalPort = 41020\n")
    for pattern in ("[z-a].toml", "[^b]*.toml", "[!b]*.toml", "\\a.toml"):
        r = including.run('includes = ["%s"]\n' % pattern.replace("\\", "\\\\"), tool)
        assert_exposure_not_known(r)
        assert r.flags("binary", "proc", "/opt/web/server") == STAND_IN
    r = including.run('includes = ["a*.toml"]\n', tool)    # an ordinary pattern still reads; `*.toml` would match the main config,
    #   main.toml, and an include that follows its own includes would then read it for ever instead of failing
    assert "exposed:tunnel/41020" in r.flags("binary", "proc", "/opt/web/server")


def test_a_reversed_range_names_nothing_on_the_python_in_use(including):
    including.put("srv/tun/a.toml", "[[proxies]]\nlocalPort = 41020\n")
    assert hkinv._include_files("/srv/tun/[z-a].toml", lambda folder: ["a.toml"]) in (None, [])


def test_an_off_limits_folder_is_never_listed_or_opened(tool, including, monkeypatch):
    including.put("srv/pool/a.toml", "[[proxies]]\nlocalPort = 41020\n")
    including.put("srv/tun/ok.toml", "[[proxies]]\nlocalPort = 41021\n")
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: ["/srv/pool*"])
    touched = []
    real_listdir, real_open, real_builtin = os.listdir, os.open, open

    def listdir(path="."):
        touched.append(os.readlink("/proc/self/fd/%d" % path) if isinstance(path, int) else str(path))
        return real_listdir(path)

    def os_open(path, *a, **kw):
        touched.append(str(path))
        return real_open(path, *a, **kw)

    def builtin_open(path, *a, **kw):
        touched.append(str(path))
        return real_builtin(path, *a, **kw)
    monkeypatch.setattr(os, "listdir", listdir)
    monkeypatch.setattr(os, "open", os_open)
    monkeypatch.setattr("builtins.open", builtin_open)
    r = including.run('includes = ["/srv/pool/*.toml", "/srv/pool_b/../pool/a.toml", "ok.toml"]\n', tool)
    assert not any("pool" in t for t in touched), touched
    assert_exposure_not_known(r)    # unread: the listener on 41020, the off-limits file's port, has the stand-in
    assert r.flags("binary", "proc", "/opt/web/server") == STAND_IN
    assert "exposed:tunnel/41021" in including.run('includes = ["ok.toml"]\n', tool, listening=41021).flags(
        "binary", "proc", "/opt/web/server")


def test_a_pattern_that_matches_a_folder_passes_it_over(tool, including):
    including.put("srv/tun/conf.d/a.toml", "[[proxies]]\nlocalPort = 41020\n")
    including.put("srv/tun/conf.d/sub/b.toml", "[[proxies]]\nlocalPort = 41021\n")
    r = including.run('includes = ["conf.d/*"]\n', tool, listening=41020)
    assert r.rc == 0 and "exposed:tunnel/41020" in r.flags("binary", "proc", "/opt/web/server")


def test_a_missing_folder_is_unread_and_a_pattern_matching_nothing_is_not(tool, including):
    including.put("srv/tun/conf.d/a.txt", "")
    assert including.run('includes = ["conf.d/*.toml"]\n', tool).rc == 0
    r = including.run('includes = ["nowhere/*.toml"]\n', tool)
    assert_exposure_not_known(r)


@pytest.mark.parametrize("line", ['includes = "a.toml"', "includes = [", 'includes = ["a.toml", 3]', "includes = [a.toml]",
                                  'includes = ["a.toml"] x', "includes = [{ a = 1 }]"])
def test_an_includes_value_of_another_shape_is_unread(tool, including, line):
    including.put("srv/tun/a.toml", "[[proxies]]\nlocalPort = 41021\n")
    r = including.run(line + "\n", tool)
    assert_exposure_not_known(r)
    assert r.flags("binary", "proc", "/opt/web/server") == STAND_IN    # 41021 is never read: the stand-in is 41020's


def test_an_includes_entry_with_an_escaped_quote_is_a_name_like_any_other(tool, including):
    """TOML reads the escape, and frp looks for that file name: here none, so the config names nothing and is known."""
    including.put("srv/tun/a.toml", "[[proxies]]\nlocalPort = 41020\n")
    r = including.run('includes = ["a\\".toml"]\n', tool)
    assert r.rc == 0 and "Exposure not known" not in r.text
    assert not any(f.startswith("exposed:") for f in r.flags("binary", "proc", "/opt/web/server"))


def test_a_token_line_in_an_included_file_reaches_nothing(tool, including, capfd):
    including.put("srv/tun/a.toml", "auth.token = \"%s\"\ntoken = %s\nlocalPort = 41020\n" % (TOKEN, TOKEN))
    r = including.run('includes = ["a.toml"]\n', tool)
    r2 = including.go(tool, ["--detail"])
    captured = capfd.readouterr()
    for text in (r.raw, r2.raw, captured.out, captured.err, repr(r.rows)):
        assert TOKEN not in text


def test_an_included_file_is_read_once_however_many_configs_include_it(including):
    including.put("srv/tun/second.toml", 'includes = ["shared.toml"]\n')
    including.put("srv/tun/main.toml", 'includes = ["shared.toml", "./shared.toml", "sh*.toml"]\n')
    including.proc(322, "/opt/tun/tunnelc", argv=["tunnelc", "-c", "second.toml"], cwd="/srv/tun")
    including.put("srv/tun/shared.toml", "[[proxies]]\nlocalPort = 41020\n")
    reads, lists = [], []
    real = hkinv._read

    def read(root, path, *a, **kw):
        reads.append(path)
        return real(root, path, *a, **kw)
    procs = [p for p in hkinv.processes(str(including.root / "proc")) if p.pid in (320, 322)]
    import unittest.mock as mock
    with mock.patch.object(hkinv, "_read", read):
        got = hkinv.tunnel_targets(procs, {"tunnelc"}, root=str(including.root))
    assert got == {("127.0.0.1", 41020)}
    assert sorted(reads).count("/srv/tun/shared.toml") == 1


def test_a_folder_of_big_included_files_is_never_held_whole():
    """The cache kept every file's bytes until the read ended: 600 files of a megabyte took the reader from 23 to 593 MB,
    in a process that runs as root, for anyone who can write a tunnel config. It keeps each file's result now, and its bytes
    only while the file is read. 100 included files of exactly the size limit, each read from nothing and let go (the test
    holds none); each result is empty here, so this bounds the bytes, not the results (a file that names targets makes a
    result of its own, and those stay until the call ends)."""
    import tracemalloc
    size = hkinv.TUNNEL_CONFIG_LIMIT
    names = ["f%d.toml" % i for i in range(100)]
    main = b'includes = ["/etc/t/conf.d/*.toml"]\n' + SERVICE.encode()

    def read(path):
        return main if path == "/etc/t/main.toml" else b"# " + b"x" * (size - 3) + b"\n"    # comments: whole, and no target
    unknown = []
    tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        base = tracemalloc.get_traced_memory()[0]
        got = hkinv.tunnel_targets([proc_of(["t", "-c", "/etc/t/main.toml"])], {"tunnelc"}, read=read, unknown=unknown,
                                   names=lambda folder: names if folder == "/etc/t/conf.d" else None)
        peak = (tracemalloc.get_traced_memory()[1] - base) / 2**20
    finally:
        tracemalloc.stop()
    assert got == APP and unknown == []
    assert peak < 10 * size / 2**20 + 0.25, peak
    #   10 times one file's size (10 MiB at the 1 MiB limit it was measured at, and it moves with the limit: the failure
    #   is a multiple of the file size, not of a number of bytes), and 0.25 MiB besides, for the cost that does not follow
    #   the size (the 100 names, their empty results, the parser's tables): 0.06 MiB at every size from 4 KiB to 1 MiB,
    #   measured 2026-11-12 on Python 3.9.25, 3.11.18 and 3.13.5, so 0.25 is about four times it. Without it, correct code
    #   fails with a limit under 16 KiB. The measurement is tracemalloc's, which counts this process's Python allocations
    #   and so doesn't move with the host's load: 3.0 to 3.1 MiB with 20 files and with 100 on each of Python 3.9.25, 3.11.18
    #   and 3.13.18, and 3.06 to 3.39 MiB from 100 to 600 files (the results of empty files). The one file being read is
    #   held as its bytes, its text and its parse, about three times its own size, and let go before the next. Holding every
    #   file's bytes is 22 MiB at 20 files and 102 MiB at 100. So the bound is about 3 times the measurement and a tenth of
    #   what the failure it guards against costs.


def test_an_include_keeps_no_includes_of_its_own_and_a_config_and_an_include_of_one_path_are_each_read_as_what_they_are():
    configs = {"/etc/t/main.toml": b'includes = ["/etc/t/conf.d/*.toml"]\n' + SERVICE.encode(),
               "/etc/t/conf.d/a.toml": b'includes = ["/etc/t/nowhere/*.toml"]\n[[proxies]]\nlocalPort = 8081\n'}
    unknown = []
    got = hkinv.tunnel_targets([proc_of(["t", "-c", "/etc/t/main.toml"]), proc_of(["t", "-c", "/etc/t/conf.d/a.toml"], pid=301)],
                               {"tunnelc"}, read=configs.get, names=lambda folder: ["a.toml"] if folder == "/etc/t/conf.d" else None,
                               unknown=unknown)
    #   a.toml is an include of the first program (its `includes` are not followed: frp reads one level) and the main config
    #   of the second (they are, and the folder is not there)
    assert got == APP | {("127.0.0.1", 8081)} and unknown == [("tunnelc", hkinv.TUNNEL_INCLUDE)]


def test_an_empty_includes_entry_names_no_file_though_a_file_is_named_like_the_working_folder(tmp_path):
    """frp's filepath.Dir and Base of "" are "." and ".": no file. Joined to the working folder and split again, the entry
    read as the file named like that folder (verified with frpc 0.72.0: `""`, `.`, `./` and `..` load nothing)."""
    (tmp_path / "proc/300").mkdir(parents=True)
    os.symlink("/etc/t", str(tmp_path / "proc/300/cwd"))
    configs = {"/etc/t/t": b"[[proxies]]\nlocalPort = 8081\n"}
    for entry in ("", ".", "./", ".."):
        configs["/etc/t/frpc.toml"] = ('includes = ["%s"]\n' % entry).encode() + SERVICE.encode()
        unknown = []
        got = hkinv.tunnel_targets([proc_of(["t", "-c", "/etc/t/frpc.toml"])], {"tunnelc"}, read=configs.get, root=str(tmp_path),
                                   names=lambda folder: ["frpc.toml", "t"] if folder == "/etc/t" else None, unknown=unknown)
        assert got == APP and unknown == [], entry


def test_no_tunnel_programs_file_is_no_list_and_one_with_no_name_is_none(tmp_path):
    """An absent list is not "no tunnel": no one has said. A list of comments only is the site saying none runs."""
    assert hkinv.tunnel_programs(tmp_path / "absent.txt") is None
    assert hkinv.tunnel_programs(tmp_path) is None    # a folder, not a list: not read
    (tmp_path / "t.txt").write_text("# a comment\n\n  tunnelc  # the client\nother\n")
    assert hkinv.tunnel_programs(tmp_path / "t.txt") == {"tunnelc", "other"}
    (tmp_path / "none.txt").write_text("# no tunnel runs here\n")
    assert hkinv.tunnel_programs(tmp_path / "none.txt") == set()


def test_a_list_saved_with_a_byte_order_mark_names_its_programs_and_one_that_is_not_utf8_is_not_read(tmp_path):
    """A BOM (Windows editors) must not turn `frpc` into a name no process has: a running frpc would read as no tunnel,
    with no line and no finding. A file that isn't valid UTF-8 (UTF-16 with its mark, Latin-1 with a byte over 127) is
    unreadable, the state with a line and a finding, never a list that names nothing. (A UTF-16 file with no mark is
    valid UTF-8 and reads as junk names; not tested, since no editor or tool on a host writes it unasked.)"""
    for name, data in (("bom.txt", "\ufefffrpc\n".encode("utf-8")), ("bom-first-line.txt", b"\xef\xbb\xbf# a comment\nfrpc\nother\n")):
        (tmp_path / name).write_bytes(data)
    assert hkinv.tunnel_programs(tmp_path / "bom.txt") == {"frpc"}
    assert hkinv.tunnel_programs(tmp_path / "bom-first-line.txt") == {"frpc", "other"}
    (tmp_path / "utf16.txt").write_bytes("# tunnels\nfrpc\n".encode("utf-16"))
    (tmp_path / "latin1.txt").write_bytes("# caf\xe9\nfrpc\n".encode("latin-1"))
    assert hkinv.tunnel_programs(tmp_path / "utf16.txt") is None
    assert hkinv.tunnel_programs(tmp_path / "latin1.txt") is None


def test_the_core_ships_a_list_naming_frpc_and_saying_a_site_may_replace_it():
    """The user's pick (2026-11-12), "Core ships frpc; missing = unknown": the reader understands frp only. The shipped
    file is read twice: by its path in the checkout, and by the default lookup, which reads the shipped list beside
    hkinv.py (imported from the checkout here), so what a host has installed doesn't matter."""
    shipped = HK / "tools" / "_lib" / hkinv.TUNNEL_PROGRAMS_FILE
    assert hkinv.tunnel_programs(shipped) == {"frpc"}
    assert hkinv.tunnel_programs() == {"frpc"}    # the default lookup (beside hkinv.py) finds it: every host reads this
    assert "site may replace" in shipped.read_text() and "comments only" in shipped.read_text()


def test_the_readme_and_the_design_quote_the_no_list_words_whole():
    for doc in ("README.md", "docs/design.md"):
        assert hkinv.TUNNEL_NO_LIST in " ".join((HK / doc).read_text().split()), doc


def test_with_no_tunnel_programs_list_nothing_is_read_and_the_reading_says_so(monkeypatch):
    monkeypatch.setattr(hkinv, "tunnel_targets", lambda *a, **k: pytest.fail("looked for a tunnel"))
    silent = []
    got = hkinv.read_tunnels([proc_of(["t", "-c", "/x.toml"])], [], lambda argv, timeout: pytest.fail("ran"), "/", silent,
                             None)
    assert got == hkinv.Tunnels(set(), set(), [], [], False) and silent == []    # a state that lasts: no run is incomplete


def test_the_inventory_says_there_is_no_tunnel_programs_list_flags_every_listener_and_stays_whole(tool, world, monkeypatch):
    """"Targets not known" for a missing list: a loopback listener nothing else reaches is exposed through a tunnel, as
    for a config that can't be read; the line says which, and the run is whole."""
    world.proc(301, "/opt/web/server")
    world.ss = listener("127.0.0.1", 41013, "server", 301)
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: None)
    r = world.go(tool)
    assert r.rc == 0 and hkinv.TUNNEL_NO_LIST in r.text.splitlines() and "Not answered" not in r.text
    assert "exposed:tunnel/41013" in r.flags("binary", "proc", "/opt/web/server")
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: set())
    r = world.go(tool)
    assert hkinv.TUNNEL_NO_LIST not in r.text and "exposed:tunnel/41013" not in r.flags("binary", "proc", "/opt/web/server")


# -- a tunnel's config changed since it started ------------------------------------------------------------------------

BOOTED = 1_000_000.0    # a boot moment, for the stamps below: a program started at tick 100 started at BOOTED + 1 s


def started_proc(argv, pid=300, ticks=100):
    return proc_of(argv)._replace(pid=pid, start=ticks)


def changed_of(procs, configs, stamps, names=lambda folder: None):
    """(targets, [pid of each changed program], unknown) with each file's ctime given by `stamps`."""
    changed, unknown = [], []
    got = hkinv.tunnel_targets(procs, {"tunnelc"}, read=configs.get, names=names, unknown=unknown, changed=changed,
                               stamp=stamps.get, booted=BOOTED)
    return got, [p.pid for p in changed], unknown


def test_a_config_changed_after_its_program_started_is_changed_and_one_changed_before_is_not():
    tick = os.sysconf("SC_CLK_TCK")
    start = BOOTED + 100 / tick
    configs = {"/x.toml": SERVICE.encode()}
    for when, changed in ((start - 60, []), (start + 0.5, []), (start + 1.5, [300]), (start + 86400, [300])):
        got, pids, unknown = changed_of([started_proc(["t", "-c", "/x.toml"])], configs, {"/x.toml": when})
        assert (got, pids, unknown) == (APP, changed, []), when    # under a second after the start is the start's


def test_an_include_changed_after_the_start_is_changed_and_an_unread_file_never_is():
    configs = {"/etc/t/main.toml": b'includes = ["/etc/t/conf.d/*.toml"]\n',
               "/etc/t/conf.d/a.toml": SERVICE.encode(), "/etc/t/conf.d/b.toml": SERVICE.encode()}
    names = lambda folder: ["a.toml", "b.toml", "notes.txt"] if folder == "/etc/t/conf.d" else None    # noqa: E731
    old, new = BOOTED - 10, BOOTED + 10_000
    stamps = {"/etc/t/main.toml": old, "/etc/t/conf.d/a.toml": old, "/etc/t/conf.d/b.toml": old, "/etc/t/conf.d/notes.txt": new}
    proc = [started_proc(["t", "-c", "/etc/t/main.toml"])]
    assert changed_of(proc, configs, stamps, names)[1] == []    # a file the pattern doesn't take is no change
    for what in ("/etc/t/main.toml", "/etc/t/conf.d/a.toml", "/etc/t/conf.d/b.toml"):
        assert changed_of(proc, configs, {**stamps, what: new}, names)[1] == [300], what    # a new include, too
    got, pids, unknown = changed_of([started_proc(["t", "-c", "/gone.toml"])], configs, {"/gone.toml": new})
    assert (pids, unknown) == ([], [("tunnelc", hkinv.TUNNEL_UNREAD)])    # not read: the state already, not a change


def test_a_program_whose_start_is_not_known_is_never_changed_and_each_program_is_judged_by_its_own_start():
    configs = {"/x.toml": SERVICE.encode()}
    stamps = {"/x.toml": BOOTED + 50}
    procs = [started_proc(["t", "-c", "/x.toml"], 300, ticks=0), started_proc(["t", "-c", "/x.toml"], 301, ticks=1),
             started_proc(["t", "-c", "/x.toml"], 302, ticks=100 * os.sysconf("SC_CLK_TCK"))]
    assert changed_of(procs, configs, stamps)[1] == [301]    # 300: no start; 302 started after the change


def test_the_default_stamp_is_the_files_ctime_through_the_walker(world, monkeypatch):
    """Written just now, so a program started a minute ago runs what it read before; a path the walker refuses is no
    stamp, as it is no file."""
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: ["/etc/hidden*"])
    world.put("etc/t.toml", SERVICE)
    world.put("etc/hidden.toml", SERVICE)
    since_boot = time.clock_gettime(time.CLOCK_BOOTTIME)
    tick = os.sysconf("SC_CLK_TCK")
    procs = [started_proc(["t", "-c", "/etc/t.toml"], 300, int((since_boot - 60) * tick)),
             started_proc(["t", "-c", "/etc/t.toml"], 301, int((since_boot + 60) * tick)),
             started_proc(["t", "-c", "/etc/hidden.toml"], 302, int((since_boot - 60) * tick))]
    changed, unknown = [], []
    hkinv.tunnel_targets(procs, {"tunnelc"}, root=str(world.root), unknown=unknown, changed=changed)
    assert [p.pid for p in changed] == [300] and unknown == [("tunnelc", hkinv.TUNNEL_UNREAD)]
    assert hkinv._changed_at(str(world.root), "/etc/hidden.toml", ["/etc/hidden*"]) is None


def test_a_config_restored_with_its_old_mtime_is_still_changed(world, monkeypatch):
    """The ctime, not the mtime: `cp -p` and `rsync -t` set the mtime back, and nothing sets the ctime back."""
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: [])
    path = world.put("etc/t.toml", SERVICE)
    hour_ago = time.time() - 3600
    os.utime(str(path), (hour_ago, hour_ago))
    since_boot = time.clock_gettime(time.CLOCK_BOOTTIME)
    procs = [started_proc(["t", "-c", "/etc/t.toml"], 300, int((since_boot - 60) * os.sysconf("SC_CLK_TCK")))]
    changed = []
    hkinv.tunnel_targets(procs, {"tunnelc"}, root=str(world.root), changed=changed)
    assert os.stat(str(path)).st_mtime < time.time() - 3000 and [p.pid for p in changed] == [300]


def test_the_walker_gives_each_symlink_it_passes_its_own_ctime_and_changed_at_the_latest(world):
    """frp read the file the link pointed at then: a re-pointed link changes the link, not the file. Each link the walker
    passes (here a link to a link) gives its own ctime, and `_changed_at` takes the latest of them and the file's."""
    root = str(world.root)
    file = world.put("etc/a.toml", SERVICE)
    time.sleep(0.05)    # a file's time is the kernel's coarse clock (4 to 10 ms)
    (world.root / "etc/l1").symlink_to("a.toml")
    time.sleep(0.05)
    (world.root / "etc/main.toml").symlink_to("l1")
    ctimes = []
    os.close(hkinv._open_contained(root, "/etc/main.toml", ctimes=ctimes))
    file_ctime = os.stat(str(file)).st_ctime
    assert ctimes == [os.lstat(str(world.root / "etc/main.toml")).st_ctime, os.lstat(str(world.root / "etc/l1")).st_ctime]
    assert file_ctime < ctimes[1] < ctimes[0]
    assert hkinv._changed_at(root, "/etc/main.toml", []) == ctimes[0]    # not the file's alone
    assert hkinv._changed_at(root, "/etc/a.toml", []) == file_ctime    # no link on the way


def test_a_config_link_re_pointed_after_the_start_is_changed_through_the_stamp_the_tools_use(world):
    """The path the tools take: `tunnel_targets` with no `stamp`, so `_changed_at` through the walker. Each config is the
    name of a link, re-pointed at an older file after its program started, so the file keeps its old ctime and only the link
    has a new one: 300 re-points its own link, 302's link is the second of two (the latest of the links on the way counts,
    not the first), and 301's link was never touched, the control."""
    etc = world.root / "etc"
    for name in ("a.toml", "c.toml", "d.toml"):
        world.put("etc/" + name, SERVICE)
    (etc / "t.toml").symlink_to("a.toml")    # 300's config
    (etc / "u.toml").symlink_to("a.toml")    # 301's: never touched
    (etc / "m.toml").symlink_to("l1")    # 302's: a link to a link
    (etc / "l1").symlink_to("d.toml")
    time.sleep(0.05)    # the files and links are older than the start by more than the coarse clock's step
    start = time.time()
    ticks = int((start - hkinv.boot_moment()) * os.sysconf("SC_CLK_TCK"))
    procs = [started_proc(["t", "-c", "/etc/t.toml"], 300, ticks), started_proc(["t", "-c", "/etc/u.toml"], 301, ticks),
             started_proc(["t", "-c", "/etc/m.toml"], 302, ticks)]
    time.sleep(hkinv.CHANGED_SLACK_S + 0.5)    # the re-pointing is more than the slack after the start
    for link, target in (("t.toml", "c.toml"), ("l1", "a.toml")):
        (etc / link).unlink()
        (etc / link).symlink_to(target)
    changed, unknown = [], []
    hkinv.tunnel_targets(procs, {"tunnelc"}, root=str(world.root), changed=changed, unknown=unknown)
    assert [p.pid for p in changed] == [300, 302] and unknown == []


def test_read_tunnels_gives_the_changed_programs(world, monkeypatch):
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: [])
    world.put("etc/t.toml", SERVICE)
    since_boot = time.clock_gettime(time.CLOCK_BOOTTIME)
    world.proc(300, "/opt/tun/tunnelc", argv=["/opt/tun/tunnelc", "-c", "/etc/t.toml"],
               start=int((since_boot - 60) * os.sysconf("SC_CLK_TCK")))
    procs = hkinv.processes(str(world.root / "proc"))
    got = hkinv.read_tunnels(procs, [], world, str(world.root), [], {"tunnelc"})
    assert got.targets == APP and [p.pid for p in got.changed] == [300] and got.listed


def test_the_inventory_says_a_tunnels_config_changed_since_it_started_in_the_security_cards_words(tool, world, monkeypatch):
    """The user's pick (2026-11-11), "Say so on the card", asked of the watch and not of one card: the inventory flags a
    listener as exposed through the config it reads, so it says when that config may not be what runs. A line, as the
    Security card's (`hkinv.changed_line`, one answer), and the run is whole."""
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    world.put("run/tunnel.toml", CONFIG)
    argv = ["/opt/tun/tunnelc", "-c", "/run/tunnel.toml"]
    since_boot = time.clock_gettime(time.CLOCK_BOOTTIME)
    tick = os.sysconf("SC_CLK_TCK")
    world.proc(300, "/opt/tun/tunnelc", argv=argv, start=int((since_boot - 60) * tick))    # the config was written just now
    r = world.go(tool)
    line = ("Tunnel config changed since the tunnel started, so what runs may differ (a restart clears this line, a reload "
            "doesn't): tunnelc (/opt/tun/tunnelc -c /run/tunnel.toml)")
    assert r.rc == 0 and line in r.text.splitlines() and "Not answered" not in r.text
    shutil.rmtree(str(world.root / "proc/300"))
    world.proc(300, "/opt/tun/tunnelc", argv=argv, start=int((since_boot + 60) * tick))    # started after the file was written
    assert not [l for l in world.go(tool).text.splitlines() if l.startswith("Tunnel config changed")]


# -- a target at a container's bridge address --------------------------------------------------------------------------

def bridge_ctr(name="shop", networks=None, pid=70, running=None, ports=None):
    item = ctr(name, pid=pid, running=running, ports=ports)
    item["NetworkSettings"]["Networks"] = {"bridge": {"IPAddress": "198.51.100.5", "GlobalIPv6Address": ""}} \
        if networks is None else networks
    return item


def test_a_running_container_on_a_bridge_has_its_addresses_and_a_stopped_one_none(world):
    docker(world, [bridge_ctr(networks={"a": {"IPAddress": "198.51.100.2", "GlobalIPv6Address": "2001:db8::0:2"},
                                        "b": {"IPAddress": "198.51.100.2"}, "c": {"IPAddress": "no address"}}),
                   bridge_ctr("stopped", pid=0)])
    ctrs, ok = hkinv.containers(world)
    assert ok and [(c.name, c.addresses) for c in ctrs] == [("shop", ("198.51.100.2", "2001:db8::2")), ("stopped", ())]


# -- a container on another's network ----------------------------------------------------------------------------------

def sharer(name, owner, pid=81):
    """A container on `owner`'s network (`--network container:<owner>`, compose's `network_mode: service:<owner>`), as a
    real one's inspect reads: docker names the owner by its full id, and the sharer has no network of its own."""
    item = ctr(name, pid=pid, network="container:" + owner)
    item["NetworkSettings"]["Networks"] = {}
    return item


def shared_pair(world, **owner):
    """`vpn-gw` publishes 8443 to everyone and holds a bridge address; `app-behind` is on its network."""
    docker(world, [bridge_ctr("vpn-gw", pid=80, ports={"8001/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8443"}]}, **owner),
                   sharer("app-behind", ctr_id("vpn-gw"))])
    return {c.name: c for c in hkinv.containers(world)[0]}


def test_a_container_on_anothers_network_holds_its_owners_ports_and_addresses(world):
    ctrs = shared_pair(world)
    gw, app = ctrs["vpn-gw"], ctrs["app-behind"]
    assert (app.network, app.ports, app.addresses, app.shares) == (gw.network, gw.ports, gw.addresses, "vpn-gw")
    assert (gw.shares, app.pid) == ("", 81)    # its own processes stay its own
    targets = {("198.51.100.5", 80)}
    assert hkinv.container_flags(app, targets, set()) == hkinv.container_flags(gw, targets, set()) == \
        ["exposed:tcp/8443", "exposed:tunnel/80"]


def test_a_podman_pods_members_hold_its_infra_containers_ports_and_addresses(world):
    """The shape a real podman host reports: each member's NetworkMode is `container:<the pod's infra container's full
    id>`, and that container, named `<id>-infra`, is on a bridge with the pod's published ports."""
    infra_id = "d4" * 32    # made up: 64 hex digits
    infra = bridge_ctr(infra_id[:12] + "-infra", pid=80, ports={"8080/tcp": [{"HostIp": "", "HostPort": "8080"}]})
    infra["Id"] = infra_id
    docker(world, [infra, sharer("web", infra_id), sharer("db", infra_id, pid=82)], command="podman")
    ctrs, ok = hkinv.containers(world, "podman")
    by = {c.name: c for c in ctrs}
    assert ok and {n: c.shares for n, c in by.items()} == {infra["Id"][:12] + "-infra": "", "web": infra_id[:12] + "-infra",
                                                          "db": infra_id[:12] + "-infra"}
    assert by["web"].ports and all(c.ports == by["web"].ports for c in by.values())
    assert all(c.addresses == ("198.51.100.5",) for c in by.values())
    assert hkinv.container_flags(by["db"], set(), set()) == ["exposed:tcp/8080"]


def test_a_container_named_by_name_is_its_owner_too(world):
    docker(world, [bridge_ctr("vpn-gw", pid=80), sharer("app-behind", "vpn-gw")])
    assert {c.name: c.shares for c in hkinv.containers(world)[0]} == {"vpn-gw": "", "app-behind": "vpn-gw"}


def test_a_container_on_a_host_network_owners_network_is_on_the_hosts(world):
    docker(world, [ctr("vpn-gw", pid=80, network="host"), sharer("app-behind", ctr_id("vpn-gw"))])
    app = {c.name: c for c in hkinv.containers(world)[0]}["app-behind"]
    assert (app.network, app.ports, app.addresses, app.shares) == ("host", [], (), "vpn-gw")


def test_a_chain_of_shared_networks_ends_at_its_owner(world):
    docker(world, [sharer("front", ctr_id("middle"), pid=82), sharer("middle", ctr_id("vpn-gw")),
                   bridge_ctr("vpn-gw", pid=80, ports={"80/tcp": [{"HostIp": "", "HostPort": "8080"}]})])
    ctrs = {c.name: c for c in hkinv.containers(world)[0]}
    assert [(ctrs[n].shares, ctrs[n].ports) for n in ("front", "middle")] == [("vpn-gw", ctrs["vpn-gw"].ports)] * 2


@pytest.mark.parametrize("items", [
    [sharer("a", ctr_id("b"), pid=81), sharer("b", ctr_id("a"), pid=82)],    # a loop
    [sharer("a", ctr_id("b"), pid=81), sharer("b", ctr_id("c"), pid=82), sharer("c", ctr_id("b"), pid=83)],    # one later on
    [sharer("a", ctr_id("gone"), pid=81)],    # the owner is gone: its way in went with it
    [sharer("a", ctr_id("b"), pid=81), bridge_ctr("b", pid=0)],    # stopped: no network of it is left to be on
], ids=["loop", "loop-later", "owner-gone", "owner-stopped"])
def test_a_shared_network_with_no_running_owner_is_left_as_it_was(world, items):
    docker(world, items)
    a = {c.name: c for c in hkinv.containers(world)[0]}["a"]
    assert (a.network.startswith("container:"), a.ports, a.addresses, a.shares) == (True, [], (), "")
    assert hkinv.container_flags(a, {hkinv.EVERY_LISTENER}, set()) == []


def test_the_container_at_an_owners_address_is_the_owner(world):
    """Both hold the address, so the Security card's words ("the address of container <name>") name the owner."""
    ctrs = shared_pair(world)
    for order in ([ctrs["app-behind"], ctrs["vpn-gw"]], [ctrs["vpn-gw"], ctrs["app-behind"]]):
        assert hkinv.container_at(order, "198.51.100.5", set()).name == "vpn-gw"
    assert hkinv.container_at([ctrs["app-behind"]], "198.51.100.5", set()).name == "app-behind"


def test_the_inventory_row_of_a_container_on_anothers_network_has_its_owners_flags(tool, world):
    world.proc(80, "/usr/sbin/vpnd", root=world.container_root("vpn-gw"))
    world.proc(81, "/usr/bin/app", root=world.container_root("app-behind"))
    shared_pair(world)
    r = world.go(tool)
    assert "exposed:tcp/8443" in r.flags("container", "docker", "app-behind")
    assert "exposed:tcp/8443" in r.flags("container", "docker", "vpn-gw")


def test_a_tunnel_target_at_a_containers_address_flags_the_container_and_a_name_never_does(world):
    docker(world, [bridge_ctr()])
    [c] = hkinv.containers(world)[0]
    assert hkinv.container_flags(c, {("198.51.100.5", 80), ("198.51.100.6", 81), ("127.0.0.1", 82)}, set()) == ["exposed:tunnel/80"]
    for name in ("shop", "localhost", "::", "*"):
        assert hkinv.container_flags(c, {(name, 80)}, set()) == [], name
    assert hkinv.container_at([c], "198.51.100.5", set()) is c
    assert hkinv.container_at([c._replace(pid=0)], "198.51.100.5", set()) is None


def test_a_containers_top_level_address_pair_is_read_too(world):
    """podman's, and an older docker's: `NetworkSettings.IPAddress` and `GlobalIPv6Address` beside `Networks`."""
    item = ctr("old", pid=70)
    item["NetworkSettings"].update({"IPAddress": "198.51.100.9", "GlobalIPv6Address": "2001:db8::9"})
    docker(world, [item])
    [c] = hkinv.containers(world)[0]
    assert c.addresses == ("198.51.100.9", "2001:db8::9")
    assert hkinv.container_flags(c, {("198.51.100.9", 80)}, set()) == ["exposed:tunnel/80"]


PUBLISHED_80 = {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}


def test_while_targets_are_not_known_a_running_container_with_an_address_of_its_own_is_exposed_through_the_tunnel(world):
    """Every listener counts as exposed through a tunnel whose targets aren't known, and frp on this host reaches a
    bridge container's own listeners as it reaches the host's: `exposed:tunnel/*`, whatever it listens on."""
    docker(world, [bridge_ctr("quiet"), bridge_ctr("pub", ports=PUBLISHED_80, pid=71), bridge_ctr("no_address", networks={}, pid=72),
                   bridge_ctr("down", pid=0), bridge_ctr("rootless", networks={}, pid=73, ports=PUBLISHED_80)])
    flags = {c.name: hkinv.container_flags(c, {hkinv.EVERY_LISTENER}, set()) for c in hkinv.containers(world)[0]}
    assert flags == {"quiet": ["exposed:tunnel/*"],
                     "pub": ["exposed:tcp/8080", "exposed:tunnel/*"],    # its port's own word is the one `*` stands for
                     "no_address": [],    # no address of its own: nothing here dials it
                     "down": [],
                     "rootless": ["exposed:tcp/8080", "exposed:tunnel/8080"]}    # no address read: its published port only
    quiet = hkinv.containers(world)[0][0]
    assert hkinv.container_flags(quiet, {hkinv.EVERY_LISTENER, ("198.51.100.5", 80)}, set()) == ["exposed:tunnel/*"]


def test_the_inventory_flags_a_bridge_container_while_a_tunnels_targets_or_the_list_are_not_known(tool, world, monkeypatch):
    docker(world, [bridge_ctr()])
    world.proc(70, "/usr/sbin/webd", root=world.container_root("shop"))
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    world.put("run/tunnel.toml", '[store]\npath = "/x.json"\n' + SERVICE)    # a store: targets not known
    world.proc(300, "/opt/tun/tunnelc", argv=["/opt/tun/tunnelc", "-c", "/run/tunnel.toml"])
    r = world.go(tool)
    assert_exposure_not_known(r)
    assert "exposed:tunnel/*" in r.flags("container", "docker", "shop")
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: None)
    assert "exposed:tunnel/*" in world.go(tool).flags("container", "docker", "shop")
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: set())
    assert "exposed:tunnel/*" not in world.go(tool).flags("container", "docker", "shop")


def test_an_address_the_host_holds_is_never_a_containers(world):
    """The Security card says "nothing listens there now" for it (`here` first); the CVE watch and the inventory must not
    name a container for it, or two cards name two owners for one target."""
    docker(world, [bridge_ctr()])
    [c] = hkinv.containers(world)[0]
    targets = {("198.51.100.5", 80)}
    assert hkinv.container_flags(c, targets, {"198.51.100.5"}) == [] and hkinv.container_at([c], "198.51.100.5", {"198.51.100.5"}) is None
    assert hkinv.container_flags(c, targets, {"192.0.2.1"}) == ["exposed:tunnel/80"]


def test_the_inventory_flags_a_container_a_tunnel_reaches_at_its_bridge_address(tool, world, monkeypatch):
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    world.put("run/tunnel.toml", '[[proxies]]\nlocalIP = "198.51.100.5"\nlocalPort = 80\n')
    world.proc(300, "/opt/tun/tunnelc", argv=["/opt/tun/tunnelc", "-c", "/run/tunnel.toml"])
    docker(world, [bridge_ctr()])
    world.proc(70, "/usr/sbin/webd", root=world.container_root("shop"))
    r = world.go(tool)
    assert r.rc == 0 and "exposed:tunnel/80" in r.flags("container", "docker", "shop")


def test_a_loopback_listener_named_by_a_tunnel_is_exposed(tool, tunnel):
    tunnel.proc(309, "/usr/sbin/nginx")
    tunnel.owned["/usr/sbin/nginx"] = "openssh-server"    # any package
    tunnel.ss = listener("127.0.0.1", 41015, "nginx", 309)
    assert "exposed:tunnel/41015" in tunnel.go(tool).flags("package", "dpkg", "openssh-server")


def test_a_published_container_port_on_loopback_counts_when_a_tunnel_names_it(tool, tunnel):
    root = tunnel.container_root("c")
    tunnel.proc(310, "/app/server", root=root)
    docker(tunnel, [ctr("c", pid=310, ports={"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "41013"}]})])
    assert "exposed:tunnel/41013" in tunnel.go(tool).flags("container", "docker", "c")


def test_exposed_flags():
    socks = [Sock("tcp", "0.0.0.0", "", 80, ["a"], [1]), Sock("tcp", "[::]", "", 80, ["a"], [1]),
             Sock("udp", "127.0.0.1", "", 53, ["b"], [2]), Sock("tcp", "127.0.0.1", "", 41700, ["c"], [3, 4]),
             Sock("tcp", "127.0.0.1", "", 41701, ["d"], [5]), Sock("tcp", "100.64.0.1", "", 41702, ["e"], [6])]
    got = hkinv.exposed_flags(socks, {("127.0.0.1", 41700), ("100.64.0.1", 41702), ("192.0.2.1", 41701)},
                              {"127.0.0.1", "::1", "100.64.0.1"})
    assert got == {1: ["exposed:tcp/80"], 3: ["exposed:tunnel/41700"], 4: ["exposed:tunnel/41700"],
                   6: ["exposed:tunnel/41702"]}


# -- a VPN interface in a container's network ------------------------------------------------------------------------

@pytest.mark.parametrize("kind, vpn", [("tun", True), ("wireguard", True), ("ovpn", True), ("tap", False),
                                       ("ether", False), ("bridge", False)])
def test_a_tun_a_wireguard_or_an_ovpn_device_in_a_containers_network_is_a_vpn(world, kind, vpn):
    """Told by what the kernel says of the device: `tun_flags` with IFF_TUN, or a `uevent` naming its type
    (DEVTYPE=wireguard, or DEVTYPE=ovpn for OpenVPN's in-tree data-channel device, which has no `tun_flags`); another
    type (DEVTYPE=bridge) is none. The name here says nothing; the tailnet's is left out by its name (below)."""
    root = world.container_root("box")
    world.proc(70, "/usr/sbin/vpnd", root=root)
    world.interfaces(70, root, {"lo": "ether", "eth0": "ether", "wg-or-tun": kind})
    assert hkinv.has_vpn(70, str(world.root / "proc")) is vpn


def test_the_tailnets_interface_is_no_vpn_as_on_the_host(world):
    """Left out by its name, `tailscale0`, as the host's rule leaves it out (`beyond`): it leads from the tailnet
    alone."""
    root = world.container_root("box")
    world.proc(70, "/usr/sbin/tailscaled", root=root)
    world.interfaces(70, root, {"lo": "ether", "eth0": "ether", "tailscale0": "tailnet"})
    assert not hkinv.has_vpn(70, str(world.root / "proc"))


@pytest.mark.parametrize("how", ["no entry", "no uevent", "no sysfs"])
def test_an_interface_whose_kind_cant_be_read_counts_as_a_vpn(world, how):
    """Can't tell, so it counts, as a listener whose address doesn't read reaches every way in: an interface the
    kernel lists with no entry in the container's /sys (a host /sys bound over its own shows the host's devices, which
    may lack it), or with neither `tun_flags` nor a `uevent` that reads; and so a container with no /sys to read at
    all, its loopback too."""
    root = world.container_root("box")
    world.proc(70, "/usr/sbin/app", root=root)
    if how == "no entry":
        world.interfaces(70, root, {"lo": "ether", "eth0": "ether"}, listed=["lo", "eth0", "eth1"])
    elif how == "no uevent":
        world.interfaces(70, root, {"lo": "ether", "eth0": "ether", "eth1": "ether"})
        (root / "sys/devices/virtual/net/eth1/uevent").unlink()
    else:
        world.interfaces(70, root, {}, listed=["lo"])
        shutil.rmtree(str(root / "sys"))
    assert hkinv.has_vpn(70, str(world.root / "proc"))


@pytest.mark.parametrize("kind, vpn", [("tun", True), ("tap", False)])
def test_a_tun_driver_devices_tun_flags_decide_when_they_read(world, kind, vpn):
    """Its `tun_flags` read, so they decide: a tap whose `uevent` doesn't read is still no VPN, a tun still one."""
    root = world.container_root("box")
    world.proc(70, "/usr/sbin/app", root=root)
    world.interfaces(70, root, {"lo": "ether", "eth0": "ether", "dev0": kind})
    (root / "sys/devices/virtual/net/dev0/uevent").unlink()
    assert hkinv.has_vpn(70, str(world.root / "proc")) is vpn


@pytest.mark.parametrize("how", ["the tailnet's", "the list"])
def test_an_unread_tailnet_interface_or_interface_list_is_no_vpn(world, how):
    """The tailnet's interface is left out by its name, read or not; and with no interface list (the process gone,
    when every other read of the container fails too) nothing is said to be there."""
    root = world.container_root("box")
    world.proc(70, "/usr/sbin/app", root=root)
    if how == "the tailnet's":
        world.interfaces(70, root, {"lo": "ether", "eth0": "ether"}, listed=["lo", "eth0", "tailscale0"])
    else:
        world.interfaces(70, root, {"lo": "ether", "eth0": "ether", "tun0": "tun"})
        (world.root / "proc/70/net/dev").unlink()
    assert not hkinv.has_vpn(70, str(world.root / "proc"))


def test_a_device_only_the_containers_sys_shows_is_no_interface_of_its_network(world):
    """The names are the kernel's list of the namespace: a /sys that isn't the namespace's own (the host's, bound in)
    may show a tun the network doesn't have."""
    root = world.container_root("box")
    world.proc(70, "/usr/sbin/app", root=root)
    world.interfaces(70, root, {"lo": "ether", "eth0": "ether", "tun0": "tun"}, listed=["lo", "eth0"])
    assert not hkinv.has_vpn(70, str(world.root / "proc"))


@pytest.mark.parametrize("text", ["0x3001\n", "0X3001", "1001", "0x", "tun", "0x1 0x1"])
def test_tun_flags_are_read_only_as_the_kernel_prints_them(world, text):
    root = world.container_root("box")
    world.proc(70, "/usr/sbin/vpnd", root=root)
    world.interfaces(70, root, {"tun0": "tun"})
    (root / "sys/devices/virtual/net/tun0/tun_flags").write_text(text)
    assert hkinv.has_vpn(70, str(world.root / "proc")) is (text == "0x3001\n")


def test_a_vpn_reaches_every_listener_in_the_network_but_loopback_ones(world):
    """The user's pick, 2026-12-05 ("count it as exposed"): which port the VPN forwards isn't read, so every listener
    beyond loopback counts, under one word, `vpn/*`, the whole container's too. Its other ways in stay as they were."""
    docker(world, [bridge_ctr(ports=PUBLISHED_80)])
    [c] = hkinv.containers(world)[0]
    for sock in (("udp", 41234, False), ("tcp", 41235, False)):
        assert hkinv.container_flags(c, set(), set(), [sock], vpn=True) == ["exposed:vpn/*"], sock
    assert hkinv.container_flags(c, set(), set(), [("tcp", 41234, True), ("udp", 80, True)], vpn=True) == []
    assert hkinv.container_flags(c, set(), set(), [("tcp", None, False)], vpn=True) == \
        ["exposed:tcp/8080", "exposed:vpn/*"]    # an address that doesn't read: every way in reaches it
    socks = [("tcp", 41234, False), ("udp", 41234, False), ("tcp", 80, False), ("tcp", 8080, True)]
    assert hkinv.container_flags(c, set(), set(), socks, vpn=True) == ["exposed:tcp/8080", "exposed:vpn/*"]
    assert hkinv.container_flags(c, set(), set(), socks) == ["exposed:tcp/8080"]
    assert hkinv.container_flags(c, set(), set(), vpn=True) == ["exposed:tcp/8080", "exposed:vpn/*"]
    assert hkinv.container_flags(c, {hkinv.EVERY_LISTENER}, set(), vpn=True) == \
        ["exposed:tcp/8080", "exposed:vpn/*", "exposed:tunnel/*"]


def test_the_inventory_flags_a_container_whose_network_has_a_vpn_and_those_on_its_network(tool, world):
    """`vpn-gw` runs a VPN client; `app-behind` is on its network (its owner's interfaces, so its own /proc shows them)."""
    for name, pid in (("vpn-gw", 80), ("app-behind", 81)):
        root = world.container_root(name)
        world.proc(pid, "/usr/sbin/" + name, root=root)
        world.interfaces(pid, root, {"lo": "ether", "eth0": "ether", "tun0": "tun"})
    world.proc(82, "/usr/sbin/plain", root=world.container_root("plain"))
    world.interfaces(82, world.root / "containers/plain", {"lo": "ether", "eth0": "ether"})
    shared_pair(world)
    item = json.loads(world.answers[("docker", "inspect")][1]) + [bridge_ctr("plain", pid=82)]
    world.answers[("docker", "inspect")] = (0, json.dumps(item), "")
    r = world.go(tool)
    assert r.rc == 0
    assert {"exposed:tcp/8443", "exposed:vpn/*"} <= set(r.flags("container", "docker", "vpn-gw"))
    assert "exposed:vpn/*" in r.flags("container", "docker", "app-behind")
    assert not [f for f in r.flags("container", "docker", "plain") if f.startswith("exposed:")]


def test_a_host_network_containers_vpn_is_the_hosts(tool, world):
    """On the host's network the host's own rule decides, by each listener: no `vpn` word."""
    root = world.container_root("hostnet")
    world.proc(70, "/usr/sbin/webd", root=root)
    world.interfaces(70, root, {"lo": "ether", "eth0": "ether", "tun0": "tun"})
    world.ss = listener("0.0.0.0", 41443, "webd", 70)
    docker(world, [ctr("hostnet", pid=70, network="host")])
    flags = world.go(tool).flags("container", "docker", "hostnet")
    assert "exposed:tcp/41443" in flags and not [f for f in flags if f.startswith("exposed:vpn")]


# -- one unit, several programs -------------------------------------------------------------------------------------

def test_a_unit_names_one_program_and_the_others_in_it_are_named_by_their_own_path(tool, world):
    unit = "0::/system.slice/shell.service\n"
    world.proc(200, "/opt/z/daemon", cgroup=unit)
    world.proc(201, "/opt/a/helper", cgroup=unit)
    world.proc(202, "/opt/z/daemon", cgroup=unit)
    for exe in ("opt/z/daemon", "opt/a/helper"):
        world.put(exe, "elf " + exe)
    r = world.go(tool)
    assert r.names("binary") == ["/opt/a/helper", "shell.service"] and r.row("binary", "proc", "shell.service")[3].startswith("sha256:")
    first = r.row("binary", "proc", "shell.service")[3]
    world.proc(199, "/opt/b/passing-child", cgroup=unit)    # with no start time anywhere, the lowest pid is the unit's
    world.put("opt/b/passing-child", "elf child")
    assert world.go(tool).row("binary", "proc", "shell.service")[3] != first
    shutil.rmtree(world.root / "proc/199")
    assert world.go(tool).row("binary", "proc", "shell.service")[3] == first


def test_a_units_row_belongs_to_its_oldest_program_not_its_lowest_pid(tool, world):
    """Pids wrap here about hourly: a child forked after the wrap has a pid lower than its parent's."""
    unit = "0::/system.slice/shell.service\n"
    world.proc(2000000, "/opt/z/daemon", cgroup=unit, start=100)
    world.proc(500, "/opt/a/child", cgroup=unit, start=90000)
    world.put("opt/z/daemon", "elf daemon")
    world.put("opt/a/child", "elf child")
    before = world.go(tool).row("binary", "proc", "shell.service")[3]
    shutil.rmtree(world.root / "proc/500")
    world.proc(400, "/opt/b/other-child", cgroup=unit, start=95000)
    world.put("opt/b/other-child", "elf other")
    assert world.go(tool).row("binary", "proc", "shell.service")[3] == before    # the daemon's, whichever child is about
    world.proc(300, "/opt/c/twin", cgroup=unit, start=100)    # the same start: the lower pid
    world.put("opt/c/twin", "elf twin")
    assert world.go(tool).row("binary", "proc", "shell.service")[3] != before


def test_a_program_whose_start_cannot_be_read_is_never_the_oldest(tool, world):
    """A child that ends between the cgroup read and the stat read has no start; it is not the unit's program."""
    unit = "0::/system.slice/shell.service\n"
    world.proc(2000000, "/opt/z/daemon", cgroup=unit, start=100)
    world.put("opt/z/daemon", "elf daemon")
    alone = world.go(tool).row("binary", "proc", "shell.service")[3]
    world.proc(500, "/opt/a/child", cgroup=unit)    # no stat file at all, and the lower pid
    world.put("opt/a/child", "elf child")
    assert world.go(tool).row("binary", "proc", "shell.service")[3] == alone
    (world.root / "proc/500/stat").write_text("500 (child) S garbage\n")    # a stat that is too short to hold a start
    assert world.go(tool).row("binary", "proc", "shell.service")[3] == alone


def test_a_comm_with_a_bracket_does_not_hide_the_start_time(tool, world):
    unit = "0::/system.slice/shell.service\n"
    world.proc(200, "/opt/z/daemon", comm="a) S 1 (b", cgroup=unit, start=100)
    world.put("opt/z/daemon", "elf daemon")
    alone = world.go(tool).row("binary", "proc", "shell.service")[3]
    world.proc(100, "/opt/a/child", cgroup=unit, start=900)    # the lower pid, the younger program
    world.put("opt/a/child", "elf child")
    assert world.go(tool).row("binary", "proc", "shell.service")[3] == alone


def test_one_program_in_a_unit_and_outside_it_has_a_version_per_row_whatever_the_pid_order(tool, world):
    unit = "0::/system.slice/svc.service\n"
    exe = "/opt/app/versions/2.1.3/app"
    world.put(exe.lstrip("/"), "elf app")
    for in_unit, outside in ((120, 121), (121, 120)):
        world.proc(in_unit, exe, cgroup=unit)
        world.proc(outside, exe)
        r = world.go(tool)
        assert r.row("binary", "proc", "/opt/app/versions/*/app")[3] == "2.1.3", in_unit
        assert r.row("binary", "proc", "svc.service")[3].startswith("sha256:"), in_unit
        shutil.rmtree(world.root / ("proc/%d" % in_unit))
        shutil.rmtree(world.root / ("proc/%d" % outside))


def test_a_failed_package_list_does_not_put_every_owned_listener_on_the_exposure_line(tool, world):
    world.owned["/usr/sbin/sshd"] = "openssh-server"
    world.proc(150, "/usr/sbin/sshd")
    world.ss = listener("0.0.0.0", 41022, "sshd", 150)
    world.answers[("dpkg-query", "-W")] = (1, "", "dpkg-query: error: no database\n")
    r = world.go(tool)
    assert r.rc == 3 and "Not answered: packages" in r.text and "Exposure not known" not in r.text


def test_a_later_passing_child_cannot_change_the_units_version(tool, world):
    unit = "0::/system.slice/shell.service\n"
    world.proc(200, "/opt/z/daemon", cgroup=unit)
    world.put("opt/z/daemon", "elf daemon")
    before = world.go(tool).row("binary", "proc", "shell.service")[3]
    world.proc(900, "/opt/a/helper", cgroup=unit)    # sorts first by path, last by pid
    world.put("opt/a/helper", "elf helper")
    assert world.go(tool).row("binary", "proc", "shell.service")[3] == before


# -- listeners no row took ---------------------------------------------------------------------------------------------

def test_a_listener_in_a_root_of_its_own_and_a_kernel_socket_say_exposure_is_not_known(tool, world):
    other = world.container_root("jail")
    world.proc(210, "/opt/jail/daemon", root=other)
    world.ss = listener("0.0.0.0", 41353, "daemon", 210) + "tcp LISTEN 0 64 0.0.0.0:41204 0.0.0.0:*\n"
    r = world.go(tool)
    assert r.rc == 0
    line = [ln for ln in r.text.splitlines() if ln.startswith("Exposure not known:")][0]
    assert "daemon:41353" in line and "kernel:41204" in line
    assert not any(f.startswith("exposed:") for key in r.rows for f in r.rows[key][4].split())


def test_a_listener_a_row_took_is_not_said_to_be_unknown(tool, world):
    world.proc(211, "/opt/web/server")
    world.ss = listener("0.0.0.0", 41354, "server", 211) + listener("127.0.0.1", 41355, "server", 211)
    r = world.go(tool)
    assert "Exposure not known" not in r.text and "exposed:tcp/41354" in r.flags("binary", "proc", "/opt/web/server")


def test_a_kernel_socket_on_loopback_is_not_exposed(tool, world):
    world.ss = "tcp LISTEN 0 64 127.0.0.1:41204 0.0.0.0:*\n"
    assert "Exposure not known" not in world.go(tool).text


ORPHAN = "tcp LISTEN 0 64 0.0.0.0:41204 0.0.0.0:*\n"    # no process: what `ss -p` shows for a socket opened mid-read


def test_a_socket_with_no_process_gone_by_the_second_read_is_not_said_to_be_unknown(tool, world):
    """The inventory reads `ss` as the Security card does (hkinv.read_sockets), so both say the same of one socket."""
    world.ss_reads = [(0, ORPHAN, "")]
    r = world.go(tool)
    assert r.rc == 0 and "Exposure not known" not in r.text and [c[0] for c in world.calls].count("ss") == 2


def test_a_socket_the_second_read_names_is_its_process_and_not_the_kernels(tool, world):
    world.proc(212, "/opt/web/server")
    world.ss_reads = [(0, ORPHAN, "")]
    world.ss = listener("0.0.0.0", 41204, "server", 212)
    r = world.go(tool)
    assert "Exposure not known" not in r.text and "exposed:tcp/41204" in r.flags("binary", "proc", "/opt/web/server")


def test_a_socket_with_no_process_still_there_in_the_second_read_is_the_kernels(tool, world):
    world.ss_reads = [(0, ORPHAN, "")]
    world.ss = ORPHAN
    assert "Exposure not known: kernel:41204" in world.go(tool).text


def test_a_failing_second_read_leaves_sockets_unanswered(tool, world):
    """A failing second read is no answer: the first read's orphan may be gone, so it is not reported, and the sockets
    read as not answered (exit 3)."""
    world.ss_reads = [(0, ORPHAN, ""), (124, "", "")]
    r = world.go(tool)
    assert r.rc == 3 and "Not answered: sockets" in r.text and "Exposure not known" not in r.text


# -- tunnel programs that can't be read as a tunnel ----------------------------------------------------------------------

@pytest.mark.parametrize("argv,cwd", [(["tunnelc"], "/srv/tun"), (["tunnelc", "-c"], "/srv/tun"),
                                      (["tunnelc", "--config-dir", "d", "-c", "a.toml"], "/srv/tun"),
                                      (["tunnelc", "tcp", "-c", "a.toml"], "/srv/tun")])
def test_a_tunnel_program_with_no_config_named_says_exposure_is_not_known(tool, including, argv, cwd):
    including.proc(330, "/opt/tun/tunnelc", argv=argv, cwd=cwd)
    r = including.run('includes = ["a.toml"]\n', tool)
    assert r.rc == 0 and "Exposure not known: tunnelc" in r.text and "Not answered" not in r.text


def test_a_tunnel_program_whose_file_is_not_frps_toml_is_exposure_not_known(tool, world, monkeypatch):
    """Another tool's YAML, or any file the reader doesn't fully read, may publish in words we don't read: the program's
    exposure is not known (a state that lasts is no exit 3, the core's 2026-11-01 lesson), never "no target"."""
    world.put("run/t.yaml", "tunnel: 0f3a\ningress:\n  - hostname: app.example\n    service: http://app:80\n")
    world.proc(331, "/opt/tun/tunnelc", argv=["tunnelc", "-c", "/run/t.yaml"])
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    r = world.go(tool)
    assert_exposure_not_known(r)


def test_a_frp_config_that_only_has_visitors_publishes_nothing_and_exposure_is_known(tool, world, monkeypatch):
    world.put("run/t.toml", 'serverAddr = "203.0.113.5"\n[[visitors]]\nname = "v"\ntype = "stcp"\n')
    world.proc(331, "/opt/tun/tunnelc", argv=["tunnelc", "-c", "/run/t.toml"])
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    r = world.go(tool)
    assert r.rc == 0 and "Exposure not known" not in r.text and "Not answered" not in r.text


def test_a_store_beside_a_service_is_exposure_not_known_in_the_inventory_too(tool, world, monkeypatch):
    world.put("run/t.toml", '[store]\npath = "/var/lib/frp/store.json"\n' + SERVICE)
    world.proc(331, "/opt/tun/tunnelc", argv=["tunnelc", "-c", "/run/t.toml"])
    world.proc(332, "/opt/web/server")
    world.ss = listener("127.0.0.1", 8080, "server", 332)
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    r = world.go(tool)
    assert_exposure_not_known(r)    # the same answer for every why: the run stays whole


def test_a_tunnel_config_naming_a_target_in_a_form_not_read_is_exposure_not_known(tool, world, monkeypatch):
    world.put("run/t.toml", "localPort: 41013\n")    # YAML: a target the one regex doesn't take
    world.proc(331, "/opt/tun/tunnelc", argv=["tunnelc", "-c", "/run/t.toml"])
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    r = world.go(tool)
    assert_exposure_not_known(r)


def test_a_tunnel_program_in_a_root_of_its_own_says_so(tool, world, monkeypatch):
    world.proc(332, "/opt/tun/tunnelc", argv=["tunnelc", "-c", "/run/t.toml"], root=world.container_root("tun"))
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    r = world.go(tool)
    assert r.rc == 0 and "Exposure not known: tunnelc" in r.text


def test_a_tunnel_program_in_pid_1s_mount_namespace_off_its_root_is_still_in_a_root_of_its_own(tool, world,
                                                                                                monkeypatch):
    """The tunnels are read before `chrooted` makes such a process the host's (`tools/inventory/run`): it names its
    config by its root's paths, so a config that reads whole at the host's paths must not be taken for it. The twin of
    the CVE watch's test of the same name. Pins the order against both ways of reversing it: the merge moved above
    `host_pids`, which reads the program's targets (nothing is "Exposure not known", the stand-in flag is gone), and
    the merge moved above `read_exposure` alone, which reads its config at the host's path, newer than the program's
    start, so a "Tunnel config changed" line names a config it never reads."""
    world.put("run/tunnel.toml", CONFIG)    # whole at the host's paths, written after the program started
    world.own_root(300, "/opt/tun/tunnelc", argv=["/opt/tun/tunnelc", "-c", "/run/tunnel.toml"], start=100)
    world.proc(301, "/opt/web/server")
    world.ss = listener("127.0.0.1", 41020, "server", 301)    # a port no target of the config names
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    r = world.go(tool)
    assert_exposure_not_known(r)
    assert r.flags("binary", "proc", "/opt/web/server") == STAND_IN
    assert hkinv.CHANGED_WORDS not in r.text


def test_a_config_that_could_not_be_read_is_exposure_not_known_and_the_run_is_whole(tool, world, monkeypatch):
    world.proc(333, "/opt/tun/tunnelc", argv=["tunnelc", "-c", "/run/missing.toml"])
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    r = world.go(tool)
    assert_exposure_not_known(r)


@pytest.mark.parametrize("argv", [["t", "-c=/run/t.toml"], ["t", "--config=/run/t.toml"], ["t", "-c", "/run/t.toml"],
                                  ["t", "--config", "/run/t.toml"]])
def test_the_four_spellings_of_the_one_config_flag_are_read(argv):
    assert hkinv._config_file(argv) == ("/run/t.toml", "")


@pytest.mark.parametrize("argv", [
    ["t", "--config-dir", "/d", "-c", "/run/t.toml"],    # frp runs the files of /d and ignores -c (cmd/frpc/sub/root.go)
    ["t", "--config_dir=/d", "-c", "/run/t.toml"], ["t", "--config-dir=/d"],
    ["t", "tcp", "-c", "/run/t.toml"], ["t", "verify", "-c", "/run/t.toml"],    # a subcommand
    ["t", "-c", "/run/t.toml", "--strict-config=false"], ["t", "--strict-config=false", "-c", "/run/t.toml"],    # a second flag
    ["t", "-c", "/run/t.toml", "-c", "/run/u.toml"], ["t", "-c", "/run/t.toml", "extra"],
    ["t", "-c/run/t.toml"], ["t", "-config", "/run/t.toml"], ["t", "-config=/run/t.toml"],    # not frp's spellings
    ["t", "-c"], ["t", "-c="], ["t", "--config"], ["t", "--config="], ["t", "-c", ""], ["t", "-cx"],
    ["t", "-cpuprofile", "x"],
], ids=lambda argv: " ".join(argv[1:]))
def test_a_command_line_with_more_than_the_one_config_flag_is_options_the_reader_does_not_read(argv):
    assert hkinv._config_file(argv) == (None, hkinv.TUNNEL_ARGS)


@pytest.mark.parametrize("argv", [["t"], []])
def test_a_command_line_with_no_argument_names_no_config(argv):
    assert hkinv._config_file(argv) == (None, hkinv.TUNNEL_NO_CONFIG)


@pytest.mark.parametrize("argv", [["frpc", "--config-dir", "/d", "-c", "/x.toml"], ["frpc", "tcp", "-c", "/x.toml"],
                                  ["frpc", "--strict-config=false", "-c", "/x.toml"]])
def test_a_tunnel_started_with_options_the_reader_does_not_read_is_unknown_and_its_file_is_not_read(argv):
    unknown, asked = [], []
    got = hkinv.tunnel_targets([proc_of(argv)], {"tunnelc"}, read=lambda path: asked.append(path) or SERVICE.encode(),
                               unknown=unknown)
    assert got == set() and asked == [] and unknown == [("tunnelc", hkinv.TUNNEL_ARGS)]


def test_a_tunnel_started_with_the_one_config_flag_alone_is_read():
    unknown = []
    got = hkinv.tunnel_targets([proc_of(["frpc", "-c", "/x.toml"])], {"tunnelc"}, read={"/x.toml": SERVICE.encode()}.get,
                               unknown=unknown)
    assert got == APP and unknown == []


SERVICE = '[[proxies]]\nname = "app"\nlocalIP = "127.0.0.1"\nlocalPort = 8080\n'    # the fleet's shape: a normal service
APP = {("127.0.0.1", 8080)}



def read_file(config, **kw):
    """(targets, [why, ...]) of one frp config, as `tunnel_targets` reads it for a program started `t -c /x.toml`."""
    unknown = []
    got = hkinv.tunnel_targets([proc_of(["t", "-c", "/x.toml"])], {"tunnelc"}, read={"/x.toml": config.encode()}.get,
                               unknown=unknown, **kw)
    return got, [why for _, why in unknown]


@pytest.mark.parametrize("text", [
    'includes = ["a"' + " " * 60000 + "\n",
    "a" + ".a" * 30000 + "\n",
    "a" + " . a" * 15000 + " x\n",
    'x = ["a"' + ', "a"' * 15000 + "\n",
    'x = "' + "\\\\" * 30000 + "\n",
    "x = " + "a" * 60000 + " b\n",
    "[" + " " * 60000 + "a\n",
    "[[proxies]]\nlocalPort = " + "9" * 60000 + "\n",
], ids=["includes then spaces", "long dotted key", "spaced dotted key", "long list", "string of escapes", "long word",
        "header of spaces", "long port"])
def test_a_long_odd_line_is_read_in_linear_time(text):
    start = time.monotonic()
    targets, entries, shapes = config_targets(text)
    assert time.monotonic() - start < 10 and shapes


def test_a_tunnel_program_that_gives_a_target_is_not_unknown():
    unknown = []
    got = hkinv.tunnel_targets([proc_of(["t", "-c", "/x.toml"])], {"tunnelc"}, read=lambda path: b"[[proxies]]\nlocalPort = 41700\n",
                               unknown=unknown)
    assert got == {("127.0.0.1", 41700)} and unknown == []


# One synthetic config of the fleet's real shapes: plain TOML, one key a line, frp's own top-level names, `includes`, a
# plugin service with its own address, a service with a table of its own, and a visitor. It reads whole.
FLEET_SHAPE = textwrap.dedent('''\
    serverAddr = "203.0.113.5"
    serverPort = 7000
    loginFailExit = false
    includes = ["/etc/t/conf.d/*.toml"]    # the services of another folder

    auth.method = "token"
    auth.token = "%s"

    [log]
    to = "/var/log/frpc.log"
    level = "info"
    maxDays = 3

    [transport]
    poolCount = 5
    tcpMux = true
    tls.enable = true

    [webServer]
    addr = "127.0.0.1"
    port = 7411
    user = "admin"
    password = "%s"

    [[proxies]]
    name = "web"
    type = "tcp"
    localIP = "127.0.0.1"
    localPort = 8080
    remotePort = 6001
    transport.useEncryption = true

    [[proxies]]
    name = "site"
    type = "https"
    customDomains = ["a.example", "b.example"]
    [proxies.plugin]
    type = "https2http"
    localAddr = "127.0.0.1:8081"
    hostHeaderRewrite = "127.0.0.1"
    [proxies.plugin.requestHeaders.set]
    x-from-where = "frp"

    [[visitors]]
    name = "peer"
    type = "stcp"
    serverName = "peer"
    secretKey = "%s"
    bindPort = 9000
    ''') % (TOKEN, TOKEN, TOKEN)


def test_the_fleets_real_shapes_read_whole_with_their_targets_and_includes():
    included = b'[[proxies]]\nname = "p"\nlocalPort = 9001\n[[proxies]]\nname = "q"\n[proxies.plugin]\ntype = "unix_domain_socket"\nlocalAddr = "127.0.0.1:9002"\n'
    unknown = []
    got = hkinv.tunnel_targets([proc_of(["t", "-c", "/x.toml"])], {"tunnelc"}, unknown=unknown, names=lambda folder: ["p.toml"],
                               read={"/x.toml": FLEET_SHAPE.encode(), "/etc/t/conf.d/p.toml": included}.get)
    assert got == {("127.0.0.1", 8080), ("127.0.0.1", 8081), ("127.0.0.1", 9001), ("127.0.0.1", 9002)} and unknown == []
    assert config_targets(FLEET_SHAPE)[2] == set()


@pytest.mark.parametrize("config", [
    'serverAddr = "203.0.113.5"\n[[visitors]]\nname = "v"\n',
    'serverAddr = "203.0.113.5"\n',
    '[[visitors]]\nname = "v"\n',
    '[[Visitors]]\nname = "v"\n',
    'SERVERADDR = "203.0.113.5"\nAuth.Token = "x"\n[WebServer]\nPort = 7411\n[[visitors]]\nname = "v"\n',
    "# a comment\nuser = 'u'\n",
    'serverAddr = "203.0.113.5"\nversion = "v1"\n[[visitors]]\nname = "v"\n',    # APIMetadata, embedded in ClientCommonConfig
    'Version = "v1"\n[[visitors]]\nname = "v"\n',
    'serverAddr = "203.0.113.5"\nproxies = []\n[[visitors]]\nname = "v"\n',    # names nothing: pick A's own words
    'proxies = [ ]  # none\nvisitors = []\n',
    'Proxies = []\n',
], ids=["visitors with serverAddr", "serverAddr", "visitors", "other case", "names without case", "a key and a comment",
        "version", "version in another case", "proxies = []", "empty lists", "proxies = [] in another case"])
def test_a_frp_config_read_whole_that_names_no_service_publishes_nothing_and_is_known(config):
    """No rule of its own: what is read whole and holds no service publishes none."""
    assert read_file(config) == (set(), [])


def test_an_includes_that_matches_nothing_in_a_frp_config_publishes_nothing_and_is_known():
    configs = {"/etc/t/main.toml": b'serverAddr = "203.0.113.5"\nincludes = ["/etc/t/conf.d/*.toml"]\n'}
    for listing in ([], ["notes.txt"]):    # an empty folder, and one whose files the pattern doesn't take
        unknown = []
        got = hkinv.tunnel_targets([proc_of(["t", "-c", "/etc/t/main.toml"])], {"tunnelc"}, read=configs.get,
                                   names=lambda folder: listing, unknown=unknown)
        assert got == set() and unknown == []


# Every form the review rounds and the checks against frpc named is in test_hk_tunnel_forms.py, with what frp does.


def test_a_quoted_string_in_the_comment_after_includes_is_no_entry():
    targets, entries, shapes = config_targets('includes = ["/etc/t/a/*.toml"]    # not "/etc/t/b/*.toml"\n' + SERVICE)
    assert entries == ["/etc/t/a/*.toml"] and shapes == set()


def test_names_compare_without_case_so_includes_in_another_case_is_followed():
    configs = {"/etc/t/main.toml": b'Includes = ["/etc/t/conf.d/*.toml"]\n' + SERVICE.encode(),
               "/etc/t/conf.d/a.toml": b'[[Proxies]]\nLOCALPORT = 9001\n'}
    unknown = []
    got = hkinv.tunnel_targets([proc_of(["t", "-c", "/etc/t/main.toml"])], {"tunnelc"}, read=configs.get,
                               names=lambda folder: ["a.toml"], unknown=unknown)
    assert got == APP | {("127.0.0.1", 9001)} and unknown == []


def test_an_include_must_read_whole_like_a_config():
    configs = {"/etc/t/main.toml": b'includes = ["/etc/t/conf.d/*.toml"]\n' + SERVICE.encode(),
               "/etc/t/conf.d/a.toml": b'[store]\npath = "/x"\n[[proxies]]\nlocalPort = 9001\n'}
    unknown = []
    got = hkinv.tunnel_targets([proc_of(["t", "-c", "/etc/t/main.toml"])], {"tunnelc"}, read=configs.get,
                               names=lambda folder: ["a.toml"], unknown=unknown)
    assert got == APP | {("127.0.0.1", 9001)} and unknown == [("tunnelc", hkinv.SHAPE_NAME)]


def test_a_quoted_includes_is_followed_as_frp_follows_it():
    configs = {"/etc/t/main.toml": b'"includes" = ["/etc/t/conf.d/*.toml"]\n' + SERVICE.encode(),
               "/etc/t/conf.d/a.toml": b'[[proxies]]\nlocalPort = 9001\n'}
    unknown = []
    got = hkinv.tunnel_targets([proc_of(["t", "-c", "/etc/t/main.toml"])], {"tunnelc"}, read=configs.get,
                               names=lambda folder: ["a.toml"], unknown=unknown)
    assert got == APP | {("127.0.0.1", 9001)} and unknown == []


@pytest.mark.parametrize("included", [b"# nothing\n", b"", b"\n\n"], ids=["a comment", "no bytes", "blank lines"])
def test_an_included_file_with_nothing_in_it_is_whole_and_names_nothing(included):
    """Only the main config may be empty because the program isn't frp: an include is named by a main config that was read
    as frp's, and frp takes nothing from an empty one (round 8's Opus R7: a commented-out include takes its services down)."""
    configs = {"/etc/t/main.toml": b'serverAddr = "203.0.113.5"\nincludes = ["/etc/t/conf.d/*.toml"]\n' + SERVICE.encode(),
               "/etc/t/conf.d/a.toml": included}
    unknown = []
    got = hkinv.tunnel_targets([proc_of(["t", "-c", "/etc/t/main.toml"])], {"tunnelc"}, read=configs.get,
                               names=lambda folder: ["a.toml"], unknown=unknown)
    assert got == APP and unknown == []


def test_a_main_config_with_nothing_in_it_is_still_unknown_though_an_included_one_is_not():
    for main in (b"", b"# nothing\n"):
        unknown = []
        got = hkinv.tunnel_targets([proc_of(["t", "-c", "/etc/t/main.toml"])], {"tunnelc"}, read={"/etc/t/main.toml": main}.get,
                                   unknown=unknown)
        assert got == set() and unknown == [("tunnelc", hkinv.SHAPE_EMPTY)]


def test_an_included_file_that_is_not_whole_still_makes_the_program_unknown():
    configs = {"/etc/t/main.toml": b'includes = ["/etc/t/conf.d/*.toml"]\n', "/etc/t/conf.d/a.toml": b"# c\n[store]\n"}
    unknown = []
    hkinv.tunnel_targets([proc_of(["t", "-c", "/etc/t/main.toml"])], {"tunnelc"}, read=configs.get,
                         names=lambda folder: ["a.toml"], unknown=unknown)
    assert unknown == [("tunnelc", hkinv.SHAPE_NAME)]


def test_a_plugin_beside_a_leftover_local_port_gives_only_the_plugins_own_address():
    """frp hands every connection to the plugin and never dials the block's localPort (client/proxy/proxy.go); the
    plugin's `localAddr` is what it dials."""
    config = '[[proxies]]\nname = "h"\nlocalPort = 8081\n[proxies.plugin]\ntype = "https2http"\nlocalAddr = "127.0.0.1:9000"\n'
    assert config_targets(config) == ({("127.0.0.1", 9000)}, [], set())
    dotted = '[[proxies]]\nlocalIP = "127.0.0.2"\nlocalPort = 8081\nplugin.type = "https2http"\nplugin.localAddr = "127.0.0.1:9000"\n'
    assert config_targets(dotted) == ({("127.0.0.1", 9000)}, [], set())


def test_a_service_without_a_plugin_still_gives_its_local_port_beside_a_plugin_service():
    config = SERVICE + '[[proxies]]\nname = "f"\nlocalPort = 8081\n[proxies.plugin]\ntype = "socks5"\n[[proxies]]\nlocalPort = 8082\n'
    targets, entries, shapes = config_targets(config)
    assert targets == APP | {("127.0.0.1", 8082)} and shapes == {hkinv.SHAPE_NO_TARGET}    # the plugin flag ends with its block


def test_visitors_and_proxies_lists_that_are_empty_name_nothing_beside_a_service():
    for line in ("visitors = []", "proxies = []"):
        config = line + "\n" + (SERVICE if line.startswith("visitors") else "")
        assert config_targets(config)[2] == set(), line


@pytest.mark.parametrize("pattern", ["[^a]*.toml", "[!_]*.toml", "[ab]*.toml", "[_]b.toml", "\\_b.toml", "a\\*.toml", "*[0-9].toml", "[z-a].toml"])
def test_an_include_pattern_with_a_class_or_an_escape_is_a_file_list_we_cannot_take(pattern):
    """Go's filepath.Match reads `[^a]` as "not a" and fnmatch as "^ or a", so a pattern with `[` or a backslash picks other
    files in frp than here: `conf.d/_web.toml` would be read by frp and missed here."""
    listing = ["_b.toml", "a.toml", "b.toml"]
    assert hkinv._include_files("/etc/t/conf.d/" + pattern, lambda folder: listing) is None
    assert hkinv._include_files("/etc/t/c[x]/a.toml", lambda folder: listing) is None


def test_an_includes_entry_is_split_as_gos_dir_and_base_split_it():
    """filepath.Dir and filepath.Base ignore a trailing slash: `/etc/t/conf.d/` is the file `conf.d` of the folder
    `/etc/t/conf.d`, and a file named like its folder is loaded (frpc 0.72.0 `verify`); os.path.split gave it no pattern."""
    listing = ["a.toml", "conf.d"]
    asked = []

    def names(folder):
        asked.append(folder)
        return listing
    for entry in ("/etc/t/conf.d/", "/etc/t/conf.d//", "/etc/t/./conf.d/"):
        assert hkinv._include_files(entry, names) == ["/etc/t/conf.d/conf.d"], entry
    assert asked == ["/etc/t/conf.d"] * 3    # the folder is the entry's own, cleaned
    for entry in ("/etc/t/conf.d/.", "/etc/t/conf.d/..", "/", "//", "///"):    # Go's Base of slashes only is "/": no file name
        assert hkinv._include_files(entry, lambda folder: listing) == [], entry
    assert hkinv._include_files("/etc/t/conf.d/*", names) == ["/etc/t/conf.d/a.toml", "/etc/t/conf.d/conf.d"]
    assert hkinv._include_files("/etc/t/conf.*/", names) is None    # a wildcard in the folder is never expanded


def test_an_include_pattern_with_star_and_question_mark_is_still_matched_as_frp_does():
    listing = ["_b.toml", "a.toml", "b.toml", "ab.toml", "c.txt"]
    assert hkinv._include_files("/etc/t/conf.d/?.toml", lambda folder: listing) == [
        "/etc/t/conf.d/a.toml", "/etc/t/conf.d/b.toml"]
    assert hkinv._include_files("/etc/t/conf.d/*.toml", lambda folder: listing)[-1] == "/etc/t/conf.d/ab.toml"


def test_a_bracket_pattern_in_includes_is_an_include_not_read_and_nothing_is_guessed():
    configs = {"/etc/t/main.toml": b'includes = ["/etc/t/conf.d/[^a]*.toml"]\n' + SERVICE.encode(),
               "/etc/t/conf.d/_web.toml": b"[[proxies]]\nlocalPort = 8081\n"}
    unknown = []
    got = hkinv.tunnel_targets([proc_of(["t", "-c", "/etc/t/main.toml"])], {"tunnelc"}, read=configs.get,
                               names=lambda folder: ["_web.toml"], unknown=unknown)
    assert got == APP and unknown == [("tunnelc", hkinv.TUNNEL_INCLUDE)]


@pytest.mark.parametrize("header", ["[[proxies]]", "[[ proxies ]]", "[[\tproxies ]] # a service", '[[ "proxies" ]]'])
def test_a_proxy_header_in_plain_spelling_starts_a_service(header):
    """A block with no target is judged when the next header starts it."""
    config = SERVICE + '%s\nname = "files"\n[proxies.plugin]\ntype = "static_file"\n' % header
    targets, entries, shapes = config_targets(config)
    assert targets == APP and shapes == {hkinv.SHAPE_NO_TARGET}


@pytest.mark.parametrize("part", ["[proxies.plugin]", "[ proxies . plugin ]", "[proxies.Plugin]", '[proxies."plugin"]'])
def test_a_table_of_a_service_in_plain_spelling_gives_its_target(part):
    """Its `localAddr` is the service's target, whatever the spacing or case of the header."""
    config = '[[proxies]]\nname = "a"\n%s\ntype = "https2http"\nlocalAddr = "127.0.0.1:8080"\n' % part
    assert config_targets(config) == (APP, [], set())


def test_an_address_in_one_block_is_never_paired_with_the_port_of_the_next():
    config = '[[proxies]]\nname = "a"\nlocalIP = "127.0.0.2"\n[[proxies]]\nname = "b"\nlocalPort = 41016\n'
    assert config_targets(config) == ({("127.0.0.1", 41016)}, [], {hkinv.SHAPE_NO_TARGET})


def test_a_port_beside_an_address_we_cannot_read_is_not_guessed_onto_loopback():
    for ip in ('"192.0.2.1 x"', "7", '["127.0.0.1"]'):
        targets, entries, shapes = config_targets('[[proxies]]\nlocalIP = %s\nlocalPort = 7777\n' % ip)
        assert targets == set() and shapes == {hkinv.SHAPE_TARGET}, ip
    #   an empty localIP is not one we can't read: frp fills it with 127.0.0.1 (ProxyBaseConfig.Complete): read as that
    assert config_targets('[[proxies]]\nlocalIP = ""\nlocalPort = 7777\n') == ({("127.0.0.1", 7777)}, [], set())
    for ip in ('"{{.Envs.IP}}"', "{{.Envs.IP}}"):    # frp fills a template first: the file is not read on
        assert config_targets('[[proxies]]\nlocalIP = %s\nlocalPort = 7777\n' % ip) == (set(), [], {hkinv.SHAPE_TEMPLATE})


def test_a_proxy_block_that_gives_no_target_makes_its_file_not_whole():
    """frp publishes a service whose plugin has no local port (static_file, socks5, http_proxy): a mixed config is the
    likely form, and what it publishes is not the targets the file's other blocks name."""
    config = ('[[proxies]]\nname = "a"\nlocalPort = 8080\n[[proxies]]\nname = "files"\ntype = "tcp"\n[proxies.plugin]\n'
              'type = "static_file"\nlocalPath = "/srv"\n')
    targets, entries, shapes = config_targets(config)
    assert targets == APP and shapes == {hkinv.SHAPE_NO_TARGET}
    assert read_file(config) == (APP, [hkinv.SHAPE_NO_TARGET])


@pytest.mark.parametrize("config", [
    '[[proxies]]\nname = "files"\n[proxies.plugin]\ntype = "static_file"\n[[proxies]]\nname = "a"\nlocalPort = 8080\n',
    '[[proxies]]\nname = "socks"\n[proxies.plugin]\ntype = "socks5"\n[[visitors]]\nname = "v"\n',
    '[[proxies]]\nname = "web"\nlocalIP = "127.0.0.1"\n[webServer]\nport = 8080\n',
], ids=["a blank block, then a block with a target", "a blank block, then visitors", "an address with no port"])
def test_a_proxy_block_that_gives_no_target_is_judged_when_the_next_table_starts(config):
    assert hkinv.SHAPE_NO_TARGET in config_targets(config)[2]


@pytest.mark.parametrize("config", [
    '[[proxies]]\nname = "a"\nlocalPort = 8080\n[[proxies]]\nname = "b"\nlocalIP = "127.0.0.1"\nlocalPort = 8081\n',
    '[[proxies]]\nname = "a"\n[proxies.plugin]\ntype = "https2http"\nlocalAddr = "127.0.0.1:8080"\n',
    '[[proxies]]\nname = "a"\nlocalPort = 8080\n[proxies.transport]\nuseEncryption = true\n[[visitors]]\nname = "v"\n',
    '[[visitors]]\nname = "v"\n[[proxies]]\nname = "a"\nlocalPort = 8080\n',
], ids=["two blocks", "plugin address", "a table of the block, then visitors", "visitors first"])
def test_a_proxy_block_that_gives_a_target_keeps_its_file_whole(config):
    assert config_targets(config)[2] == set()


def test_an_include_that_cannot_be_read_makes_the_targets_unknown():
    """A file the include names that reads as nothing (over the size limit, or off-limits) never reads as no target."""
    configs = {"/etc/t/main.toml": b'includes = ["/etc/t/*.toml"]\n', "/etc/t/b.toml": None}
    unknown = []
    got = hkinv.tunnel_targets([proc_of(["t", "-c", "/etc/t/main.toml"])], {"tunnelc"}, read=configs.get,
                               names=lambda folder: ["b.toml"], unknown=unknown)
    assert got == set() and unknown == [("tunnelc", hkinv.TUNNEL_INCLUDE)]


def test_one_programs_why_never_carries_to_the_next():
    procs = [proc_of(["t", "-c", "/nowhere-hk/a.toml"], pid=300, exe="/opt/tun/tunnela"),
             proc_of(["t", "-c", "/etc/b.toml"], pid=301, exe="/opt/tun/tunnelb")]
    configs = {"/etc/b.toml": b"[[proxies]]\nlocalPort = 41700\n"}
    unknown = []
    got = hkinv.tunnel_targets(procs, {"tunnela", "tunnelb"}, read=configs.get, unknown=unknown)
    assert got == {("127.0.0.1", 41700)} and unknown == [("tunnela", hkinv.TUNNEL_UNREAD)]


# -- how a target names this host ------------------------------------------------------------------------------------

@pytest.mark.parametrize("ip", ['"0.0.0.0"', "'127.0.0.1'", '"::"', '"::1"', '"127.0.1.1"', '"localhost"', "'localhost'"])
def test_every_spelling_of_this_host_reaches_a_loopback_listener(tool, world, monkeypatch, ip):
    world.put("run/t.toml", "[[proxies]]\nlocalIP = %s\nlocalPort = 41013\n" % ip)
    world.proc(340, "/opt/tun/tunnelc", argv=["tunnelc", "-c", "/run/t.toml"])
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    listening = {"::": "[::1]", "::1": "[::1]", "127.0.1.1": "127.0.1.1"}.get(ip.strip("\"'"), "127.0.0.1")
    world.proc(341, "/opt/web/server")
    world.ss = listener(listening, 41013, "server", 341)
    assert "exposed:tunnel/41013" in world.go(tool).flags("binary", "proc", "/opt/web/server")


@pytest.mark.parametrize("listening", ["127.0.0.1", "[::1]", "0.0.0.0", "[::]", "*", "[::ffff:127.0.0.1]"])
def test_a_localhost_target_reaches_a_listener_on_either_loopback_and_on_a_wildcard(tool, world, monkeypatch, listening):
    """`localhost` is a name, not 127.0.0.1: /etc/hosts can give ::1 as well, and frp's dial falls back to the other
    address when the first is refused, so it counts as both (a service on [::1] alone is reached where the hosts file
    gives ::1, measured). It dials both families, so it can't tell the IPv4 any-address `[::ffff:0.0.0.0]` from an IPv6
    one: that listener is pinned by the next test, with targets that dial one family."""
    world.put("run/t.toml", '[[proxies]]\nlocalIP = "localhost"\nlocalPort = 41013\n')
    world.proc(344, "/opt/tun/tunnelc", argv=["tunnelc", "-c", "/run/t.toml"])
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    world.proc(345, "/opt/web/server")
    world.ss = listener(listening, 41013, "server", 345)
    assert "exposed:tunnel/41013" in world.go(tool).flags("binary", "proc", "/opt/web/server")


@pytest.mark.parametrize("target, listening, reached", [
    ("127.0.0.1", "[::ffff:0.0.0.0]", True), ("::1", "[::ffff:0.0.0.0]", False),
    ("127.0.0.1", "[::ffff:127.0.0.1]", True), ("::1", "[::ffff:127.0.0.1]", False)])
def test_an_ipv4_written_in_ipv6_is_that_ipv4_for_a_target_that_dials_one_family(tool, world, monkeypatch, target,
                                                                                listening, reached):
    """`[::ffff:0.0.0.0]` is IPv4's any address and `[::ffff:127.0.0.1]` is 127.0.0.1 (measured with frp 0.72.0): a target
    on 127.0.0.1 reaches them and one on ::1 doesn't. Read as IPv6, the first would be any IPv6 address and reach ::1."""
    world.put("run/t.toml", '[[proxies]]\nlocalIP = "%s"\nlocalPort = 41013\n' % target)
    world.proc(344, "/opt/tun/tunnelc", argv=["tunnelc", "-c", "/run/t.toml"])
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    world.proc(345, "/opt/web/server")
    world.ss = listener(listening, 41013, "server", 345)
    assert ("exposed:tunnel/41013" in world.go(tool).flags("binary", "proc", "/opt/web/server")) is reached


@pytest.mark.parametrize("name", ["localhost", "LOCALHOST"])
def test_a_localhost_target_does_not_reach_a_listener_on_this_hosts_lan_address(tool, world, monkeypatch, name):
    """The rule takes `localhost` as 127.0.0.1 and ::1 (the approved names entry: /etc/hosts is not read), in any case, so
    a listener on the host's LAN address on the same port is not counted for it: that was a false exposure and a false
    push. Written `LOCALHOST` it is the same name only when the reader lower-cases it: else it is a name the reader can't
    place, which counts every listener on its port."""
    world.put("run/t.toml", '[[proxies]]\nlocalIP = "%s"\nlocalPort = 41013\n' % name)
    world.proc(346, "/opt/tun/tunnelc", argv=["tunnelc", "-c", "/run/t.toml"])
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    world.answers[("ip",)] = (0, "2: eth0    inet 192.0.2.7/24 brd 192.0.2.255 scope global eth0\\\n", "")
    for pid, exe in ((347, "lan"), (348, "loop4"), (349, "loop6")):
        world.proc(pid, "/opt/web/" + exe)
    world.ss = listener("192.0.2.7", 41013, "lan", 347) + listener("127.0.0.1", 41013, "loop4", 348) + \
        listener("[::1]", 41013, "loop6", 349)
    r = world.go(tool)
    assert "exposed:tunnel/41013" not in r.flags("binary", "proc", "/opt/web/lan")
    assert "exposed:tunnel/41013" in r.flags("binary", "proc", "/opt/web/loop4")
    assert "exposed:tunnel/41013" in r.flags("binary", "proc", "/opt/web/loop6")


def test_localhost_is_both_loopbacks_and_any_other_name_is_every_listener_on_its_port():
    own = {"127.0.0.1", "::1", "192.0.2.7", "100.64.0.1", "2001:db8::7"}

    def flagged(listening, target):
        sock = Sock("tcp", listening, "", 41013, ["a"], [1])
        return "exposed:tunnel/41013" in hkinv.exposed_flags([sock], {(target, 41013)}, own).get(1, [])
    for listening in ("127.0.0.1", "[::1]", "0.0.0.0", "[::]", "*", "[::ffff:127.0.0.1]"):
        assert flagged(listening, "localhost"), listening
    for listening in ("127.0.0.2", "127.255.255.254", "[::ffff:127.0.0.2]", "192.0.2.7", "100.64.0.1", "[2001:db8::7]"):
        assert not flagged(listening, "localhost"), listening    # counted as 127.0.0.1 and ::1, no other address
        assert flagged(listening, "box.example"), listening    # a name we can't place: every listener on its port
    assert flagged("127.0.0.1", "box.example") and flagged("[::1]", "box.example") and flagged("127.0.1.1", "box.example")


def test_a_listener_takes_its_own_address_and_any_address_of_its_ip_version_only():
    """As the kernel answers frp's dial (measured): `0.0.0.0` takes IPv4 only, `[::]` IPv6 only (`ss` prints the IPv6
    socket that takes both as `*`), and `[::ffff:0.0.0.0]` is IPv4's any address. `::` as a target is both loopbacks (the
    reach set is measured; that Go dials `::` and then 0.0.0.0 is read in its source)."""
    own = {"127.0.0.1", "::1", "192.0.2.7", "2001:db8::7"}

    def flagged(listening, target):
        sock = Sock("tcp", listening, "", 41013, ["a"], [1])
        return "exposed:tunnel/41013" in hkinv.exposed_flags([sock], {(target, 41013)}, own).get(1, [])
    for target in ("::1", "2001:db8::7"):
        assert not flagged("0.0.0.0", target) and not flagged("[::ffff:0.0.0.0]", target), target
        assert flagged("[::]", target) and flagged("*", target), target
    for target in ("127.0.0.1", "192.0.2.7"):
        assert not flagged("[::]", target), target
        assert flagged("0.0.0.0", target) and flagged("*", target) and flagged("[::ffff:0.0.0.0]", target), target
    target = hkinv.target_address("::")
    assert target == "::" and all(flagged(listening, target) for listening in ("127.0.0.1", "[::1]", "[::ffff:127.0.0.1]"))
    assert not flagged("127.0.0.2", target) and not flagged("192.0.2.7", target)


def test_a_name_we_cannot_place_counts_as_this_hosts_and_another_address_does_not(tool, world, monkeypatch):
    """A host name is not resolved: failing toward a push, a listener on its port is flagged. An address of another
    machine is another machine's to judge."""
    world.put("run/t.toml", '[[proxies]]\nplugin.type = "https2http"\nplugin.localAddr = "Box.example:41013"\n[[proxies]]\n'
              'localIP = "192.0.2.50"\nlocalPort = 41014\n')
    world.proc(342, "/opt/tun/tunnelc", argv=["tunnelc", "-c", "/run/t.toml"])
    monkeypatch.setattr(hkinv, "tunnel_programs", lambda path=None: {"tunnelc"})
    world.proc(343, "/opt/web/server")
    world.ss = listener("127.0.0.1", 41013, "server", 343) + listener("127.0.0.1", 41014, "server", 343)
    flags = world.go(tool).flags("binary", "proc", "/opt/web/server")
    assert "exposed:tunnel/41013" in flags and "exposed:tunnel/41014" not in flags


# -- off-limits, again -------------------------------------------------------------------------------------------------

def test_an_off_limits_exe_is_never_passed_to_a_package_manager_whichever_it_is(world, monkeypatch):
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: ["/srv/pool*"])
    for info in (DEBIAN, ROCKY, ROLLING):
        world.calls.clear()
        got = hkinv.owners(["/srv/pool/x", "/opt/ok"], info, world)
        asked = [c for call in world.calls for c in call]
        assert "/srv/pool/x" not in asked and not any("pool" in c for c in asked), (info, asked)
    assert hkinv.owners(["/srv/pool/x"], DEBIAN, world) == ({}, True)


def test_a_link_in_a_named_place_cannot_lead_the_stat_into_an_off_limits_folder(tool, world, monkeypatch):
    world.put("srv/pool1/secret", "x")
    os.symlink("../srv", str(world.root / "opt"))    # /opt is a link to /srv
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: ["/srv/pool*"])
    stats = []
    real = os.lstat
    monkeypatch.setattr(os, "lstat", lambda p, *a, **k: stats.append(str(p)) or real(p, *a, **k))
    r = world.go(tool)
    assert not any("pool1" in st for st in stats), stats
    assert ("folder", "fs", "/opt/pool1") in r.rows and r.row("folder", "fs", "/opt/pool1")[3:] == ("", "")


# -- names and kinds ---------------------------------------------------------------------------------------------------

def test_named_places_keep_their_names(tool, world):
    world.put("usr/local/bin/2to3", "x")
    world.put("usr/local/bin/7zz", "x")
    (world.root / "opt/1password").mkdir(parents=True)
    (world.root / "opt/3rdparty").mkdir()
    (world.root / "opt/3rdparty").chmod(0o777)
    r = world.go(tool)
    assert {"/usr/local/bin/2to3", "/usr/local/bin/7zz"} <= set(r.names("binary"))
    assert r.names("folder") == ["/opt/1password", "/opt/3rdparty"]
    assert r.flags("folder", "fs", "/opt/1password") == [] and r.flags("folder", "fs", "/opt/3rdparty") == ["world-writable"]


def test_every_entry_of_a_bin_folder_is_a_program_a_link_too(tool, world):
    world.put("usr/local/bin/real", "x")
    os.symlink("real", str(world.root / "usr/local/bin/alias"))
    os.symlink("/nowhere", str(world.root / "usr/local/bin/dangling"))
    world.put("root/bin/mine", "x")
    os.symlink("mine", str(world.root / "root/bin/link"))
    r = world.go(tool)
    assert r.names("binary") == ["/root/bin/link", "/root/bin/mine", "/usr/local/bin/alias",
                                 "/usr/local/bin/dangling", "/usr/local/bin/real"]
    assert r.names("folder") == []


def test_a_name_with_a_control_character_is_never_passed_to_a_package_manager(tool, world):
    crafted = "/tmp/x\t/tmp/y"
    world.proc(220, crafted)
    world.proc(221, "/tmp/y")
    world.owned["/tmp/y"] = "wrongly-owned"    # what a forged line would claim
    r = world.go(tool)
    assert not any(crafted in c for call in world.calls for c in call)
    assert "/tmp/x /tmp/y" in r.names("binary")    # unowned: its own row, the control character a space


def test_an_rpm_line_made_of_a_path_cannot_hide_a_program():
    """rpm says `file <path> is not owned by any package` for a path asked; a path holding a tab and another path would
    read as `name<TAB>path`. Such a path is never asked."""
    asked = []

    def rpm(argv, timeout=10, errors="replace"):
        asked.append(argv)
        return 1, "".join("file %s is not owned by any package\n" % p for p in argv[4:]), ""
    owned, ok = hkinv.owners(["/tmp/x\t/tmp/y", "/tmp/y"], ROCKY, rpm)
    assert owned == {} and not any("/tmp/x" in c for c in asked[0])


def test_a_key_met_with_several_versions_prints_each_and_the_store_chooses(tool, world):
    world.packages = [("kernel-core", "6.1.0-1", "Debian"), ("kernel-core", "6.10.0-1", "Debian"), ("kernel-core", "6.9.0-1", "Debian")]
    r = world.go(tool)
    versions = [row[3] for row in r.parsed.metrics and [x for x in InventoryFilter_rows(r)] if row[2] == "kernel-core"]
    assert sorted(versions) == ["6.1.0-1", "6.10.0-1", "6.9.0-1"]


def InventoryFilter_rows(result):
    f = InventoryFilter()
    w = blocks.Walker({"inventory": f})
    w.feed(result.raw)
    w.end()
    return f.rows


def test_a_key_has_one_set_of_flags_whatever_its_versions():
    """The store keeps the highest version of a key, so what is said of any version must be said of all."""
    rows = tool_rows()
    rows.add("package", "dpkg", "k", "1", ["a"])
    rows.add("package", "dpkg", "k", "2")
    rows.add("package", "dpkg", "k", flags=["running"])
    rows.add("binary", "proc", "b", flags=["early"])
    rows.add("binary", "proc", "b", "h1", ["late"])
    assert rows.flat() == [("binary", "proc", "b", "h1", "early late"), ("package", "dpkg", "k", "1", "a running"),
                           ("package", "dpkg", "k", "2", "a running")]


def test_exposure_of_a_lower_version_of_a_key_is_on_the_row_the_store_keeps(tool, world):
    world.proc(110, "/opt/x/1.2/server")
    world.proc(111, "/opt/x/1.3/server")
    world.ss = listener("0.0.0.0", 41080, "server", 110)
    r = world.go(tool)
    rows = [row for row in InventoryFilter_rows(r) if row[2] == "/opt/x/*/server"]
    assert sorted((row[3], "exposed:tcp/41080" in row[4].split()) for row in rows) == [("1.2", True), ("1.3", True)]


def tool_rows():
    return load_run("inventory").Rows()


# -- a name that isn't UTF-8 -------------------------------------------------------------------------------------------

def test_detail_with_a_name_that_is_not_utf8_does_not_crash_a_strict_stdout(tool, world):
    world.proc(230, "/opt/odd/\udcffprog", comm="prog", argv=["/opt/odd/prog"])
    out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", errors="strict")
    assert tool.main(["--detail"], root=str(world.root), run=world, out=out) == 0
    out.flush()


def test_cell_clears_what_a_field_clears_on_python_3_9(tmp_path):
    py = py39()
    if py is None:
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    code = "import sys; sys.path.insert(0, %r); import hktool; sys.stdout.reconfigure(encoding='utf-8', errors='strict'); " \
           "print(hktool.cell('a\\udcffb\\x85c\\x9fd'))" % str(HK / "tools" / "_lib")
    done = subprocess.run([py, "-c", code], capture_output=True, text=True, env={**os.environ, "LANG": "en_US.UTF-8"})
    assert done.returncode == 0 and done.stdout == "a b c d\n", done.stderr[-500:]


# -- the packages count ------------------------------------------------------------------------------------------------

def test_a_packages_source_that_did_not_answer_prints_no_packages_metric(tool, world):
    world.answers[("apt-cache",)] = (1, "", "E: failed")
    r = world.go(tool)
    assert r.rc == 3 and "Not answered: packages" in r.text
    assert "packages" not in r.parsed.metrics and "containers" in r.parsed.metrics


# -- output ----------------------------------------------------------------------------------------------------------

def test_block_only_without_detail_and_rows_are_tabbed(tool, world):
    world.proc(400, "/opt/own/tool")
    r = world.go(tool)
    assert r.seen and r.whole
    assert "```inventory\n" in r.raw
    lines = r.raw.split("```inventory\n")[1].split("```")[0].splitlines()
    assert lines and all(line.count("\t") == 4 for line in lines)
    assert r.text.startswith("2 packages, 0 containers, 1 running from no package")
    assert r.parsed.metrics == {"packages": 2, "containers": 0, "running_unowned": 1}
    d = world.go(tool, ["--detail"])
    assert not d.seen and "```inventory" not in d.raw
    assert "/opt/own/tool" in d.raw and "| binary |" in d.raw
    assert "openssh-server" not in d.raw    # every row but packages


def test_a_silent_ss_exits_3(tool, world):
    world.answers[("ss",)] = (127, "", "ss: not found")
    r = world.go(tool)
    assert r.rc == 3 and "Not answered: sockets" in r.text


def test_an_unreadable_proc_exits_3(tool, tmp_path):
    w = World(tmp_path)
    for path in sorted((tmp_path / "proc").rglob("*"), reverse=True):
        path.unlink() if path.is_symlink() or path.is_file() else path.rmdir()
    (tmp_path / "proc").rmdir()
    r = w.go(tool)
    assert r.rc == 3 and "Not answered: processes" in r.text
    assert "running_unowned" not in r.raw


def test_a_missing_off_limits_list_fails_the_run(tool, world, monkeypatch):
    def gone(path=None):
        raise FileNotFoundError("off-limits.txt")
    monkeypatch.setattr(hkinv.hktool, "off_limits", gone)
    with pytest.raises(OSError):
        world.go(tool)


def test_tool_toml_is_the_brief():
    from hkcore.toolspec import load_tools
    t = load_tools(HK / "tools", ["hub", "vm1"], local="hub")["inventory"]
    assert t.error is None or not t.error
    assert (t.title, t.card, t.order, t.every, t.timeout, t.user, t.triage) == ("Inventory", "one", 90, 21600, 120, "root", False)
    assert t.hosts == ["hub", "vm1"]


def test_runs_on_python_39(tmp_path):
    py = py39()
    if py is None:
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    root = tmp_path / "root"
    w = World(root)
    w.proc(500, "/opt/own/tool")
    w.put("opt/own/tool", "elf")
    w.put("opt/vendorkit/.info/version", "3.1.4\n")
    w.put("etc/systemd/system/mine.service", "[Service]\n")
    uv_tool(w, "root", "sample-tool", "2.3.4")
    lib, bin_dir = tmp_path / "lib", tmp_path / "bin"
    lib.mkdir()
    bin_dir.mkdir()
    (lib / "off-limits.txt").write_text("")
    for name in ("hktool.py", "hkinv.py"):
        (lib / name).write_bytes((HK / "tools" / "_lib" / name).read_bytes())
    fakes = {
        "ss": "printf 'tcp LISTEN 0 128 0.0.0.0:41120 0.0.0.0:* users:((\"tool\",pid=500,fd=7))\\n'",
        "dpkg-query": 'if [ "$1" = -W ]; then printf \'systemd\\t257-1\\t\\t\\tii \\n\'; else '
                      "echo 'systemd: /usr/lib/systemd/systemd'; echo 'dpkg-query: no path found matching pattern /opt/own/tool' >&2; "
                      "echo 'dpkg-query: no path found matching pattern /lib/systemd/systemd' >&2; exit 1; fi",
        "apt-cache": 'if [ "$#" = 1 ]; then printf \' 500 http://repo.example stable/main amd64 Packages\\n     release o=Debian,a=stable\\n\'; else '
                     "printf 'systemd:\\n *** 257-1 500\\n        500 http://repo.example stable/main amd64 Packages\\n'; fi",
        "systemctl": "printf 'Id=mine.service\\nActiveState=active\\nUnitFileState=enabled\\n'",
    }
    for name, body in fakes.items():
        path = bin_dir / name
        path.write_text("#!/bin/sh\n%s\n" % body)
        path.chmod(path.stat().st_mode | stat.S_IEXEC)
    shim = textwrap.dedent('''
        import importlib.machinery, importlib.util, os, sys
        sys.path.insert(0, %(lib)r)
        loader = importlib.machinery.SourceFileLoader("inventory_run", %(run)r)
        spec = importlib.util.spec_from_loader(loader.name, loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        allowed = (%(tmp)r, "/proc/self/fd/", sys.prefix, sys.base_prefix, "/dev/null")
        outside = []
        def hook(event, args):
            if event in ("open", "os.listdir", "os.scandir") and args and isinstance(args[0], (str, bytes)):
                path = os.fsdecode(args[0])
                if path.startswith("/") and not path.startswith(allowed):
                    outside.append(path)
        sys.addaudithook(hook)
        rc = mod.main([], root=%(root)r)
        sys.stderr.write("rc=%%d outside=%%r\\n" %% (rc, sorted(set(outside))))
    ''') % {"lib": str(lib), "run": str(HK / "tools" / "inventory" / "run"), "root": str(root), "tmp": str(tmp_path)}
    env = {"PATH": str(bin_dir)}    # only the fakes: any other program is absent
    r = subprocess.run([py, "-I", "-c", shim], capture_output=True, text=True, timeout=60, env=env)
    assert r.returncode == 0, r.stderr
    assert "rc=0 outside=[]" in r.stderr, r.stderr
    assert "/opt/own/tool\tsha256:" in r.stdout and "exposed:tcp/41120" in r.stdout
    assert "tool\tuv\tsample-tool\t2.3.4\t" in r.stdout and "folder\tfs\t/opt/vendorkit\t3.1.4\t" in r.stdout

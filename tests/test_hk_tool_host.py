"""The host card tool (housekeepd/tools/host/run): readers on fixtures, judges directly, one whole run."""
import errno
import fnmatch
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import textwrap
import threading
import time

import pytest

from hk_testlib import HK, HOSTS_TOML, load_run, py39
from hkcore.blocks import parse, strip_spans
from hkcore.cases import taught_words
from test_hk_engine import feed, kinds, make_engine, open_idents, wait

host = load_run("host")
HOSTS = ["hub", "router", "vm1", "gpu1", "web1", "vps", "kvm"]
GLOBS = ["/srv/pool*", "/srv/parity"]    # the test off-limits list
HOSTS_TXT = HK / "tests" / "fixtures" / "hosts.txt"    # the test fleet's purposes and core units


@pytest.fixture(autouse=True)
def test_off_limits(monkeypatch):
    """main() reads off-limits.txt next to hktool, which only a run's tar has: the tests' list stands in."""
    monkeypatch.setattr(host.hktool, "off_limits", lambda path=None: list(GLOBS))


@pytest.fixture(autouse=True)
def test_hosts_txt(monkeypatch):
    """main() reads the hosts.txt a site layer ships beside the tool: the test fleet's stands in."""
    load = host.load_hosts
    monkeypatch.setattr(host, "load_hosts", lambda path=None: load(path or HOSTS_TXT))


def drawn(text):
    """The card's rows and lines: what stands between its graph and the blocks of its findings and its metrics."""
    return text.split("```")[2].strip()


def keys(judged):
    return [(f.level, f.key) for f in judged.findings]


def is_ask(argv):
    """A mount's fill read: the tool's own child (host.ASK)."""
    return list(argv[:5]) == [sys.executable, "-I", "-S", "-c", host.ASK]


def fake_run(table=None, calls=None):
    """A run_cmd stand-in: `table` maps a command prefix tuple to (rc, out, err); a mount's fill read (`is_ask`) that it
    doesn't name runs for real, on the fixture's folders; anything else is 127."""
    table = table or {}

    def run(argv, timeout=10):
        if calls is not None:
            calls.append(list(argv))
        for n in range(len(argv), 0, -1):
            hit = table.get(tuple(argv[:n]))
            if hit is not None:
                return hit
        if is_ask(argv):
            return host.run_cmd(argv, timeout)
        return 127, "", "%s: not found" % argv[0]
    return run


# -- a restart that nobody ordered -----------------------------------------------------------------

BOOTED, CAME_BACK = 1798563490, 1798563540    # the log before ends, and 50 s later the host is back
LAST = json.dumps({"__REALTIME_TIMESTAMP": "%d123456" % BOOTED, "MESSAGE": "[UFW BLOCK] IN=eth0"})
# what a real journal has of the target: that the boot reached it (SD_MESSAGE_UNIT_STARTED), and that a shutdown stopped it
REACHED = {"__REALTIME_TIMESTAMP": "%d000000" % (BOOTED - 86400), "_PID": "1", "UNIT": "multi-user.target",
           "MESSAGE_ID": "39f53479d3a045ac8e11786248231fbf", "MESSAGE": "Reached target Multi-User System."}
WAS_STOPPED = {**REACHED, "__REALTIME_TIMESTAMP": "%d000000" % (BOOTED - 3), "MESSAGE_ID": "9d1aaa27d60140bd96365438aad20286",
               "MESSAGE": "Stopped target Multi-User System."}
FORGED = {**WAS_STOPPED, "_PID": "4242"}    # any program can log a line with these fields, but not as the first process
OTHER_UNIT = {**WAS_STOPPED, "UNIT": "sysinit.target"}    # an initramfs stops it at a start


def journal(*entries):
    """What journalctl answers to the tool's question about the boot's end when its journal holds these."""
    fields = [word.split("=", 1) for word in host.STOPPED]
    hits = [e for e in entries if all(e.get(k) == v for k, v in fields)]
    return 0, "".join(json.dumps(e) + "\n" for e in hits[-1:]), ""


def restarted(tmp_path, monkeypatch, up=600, last=(0, LAST, ""), stopped=None, calls=None):
    """What the card says of a boot `up` seconds ago, given what the journal of the one before answers."""
    root = build_root(tmp_path)
    if up is not None:
        write(root / "proc/stat", stat_line(100, 900) + "btime %d\n" % CAME_BACK)
    monkeypatch.setenv("HK_HOST", "hub")
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    monkeypatch.setattr(host.time, "time", lambda: CAME_BACK + (up or 0))
    out = io.StringIO()
    asked = tuple(host.BOOT_BEFORE)
    table = {**RUN_TABLE, asked: last, asked + tuple(host.STOPPED): stopped or journal(REACHED, FORGED, OTHER_UNIT)}
    assert host.main([], root=root, run=fake_run(table, calls), interval=0, out=out) == 0
    return [l for l in parse_output(out.getvalue()).get("status", [""])[0].splitlines() if "[restarted]" in l]


@pytest.fixture
def zone():
    before = os.environ.get("TZ")
    yield
    os.environ.pop("TZ", None) if before is None else os.environ.update(TZ=before)
    time.tzset()


def test_a_restart_with_no_shutdown_before_it_is_a_note_for_a_day(tmp_path, monkeypatch, zone):
    says = time.strftime("restarted %Y-%m-%d %H:%M UTC", time.gmtime(CAME_BACK))
    for k, up in enumerate((30, 600, host.RESTART_S - 1)):
        said = restarted(tmp_path / str(k), monkeypatch, up=up)
        assert len(said) == 1 and said[0].startswith("note [restarted] %s with no shutdown before it: a crash, a power cut or a reset from outside" % says)
        assert said[0].endswith("(its log before that ends %s)" % time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(BOOTED)))
    calls = []
    assert restarted(tmp_path / "later", monkeypatch, up=host.RESTART_S + 1, calls=calls) == []
    assert not [c for c in calls if c[0] == "journalctl"]    # and nothing is asked any more


def test_an_ordered_shutdown_is_no_news_and_an_absent_journal_says_nothing(tmp_path, monkeypatch, zone):
    assert restarted(tmp_path / "a", monkeypatch, stopped=journal(REACHED, WAS_STOPPED)) == []
    none = (1, "", "Data from the specified boot (-1) is not available: No such boot ID in journal")
    own = LAST.replace(str(BOOTED), str(CAME_BACK + 9))    # a journal in memory answers with this boot's last entry
    for k, last in enumerate((none, (127, "", "journalctl: not found"), (0, "", ""), (0, "[]", ""), (0, '{"MESSAGE": "x"}', ""), (0, own, ""))):
        assert restarted(tmp_path / str(k), monkeypatch, last=last) == [], last
    assert restarted(tmp_path / "no-btime", monkeypatch, up=None) == []    # a kernel that doesn't say when it booted


def test_a_journal_that_does_not_answer_leaves_an_open_note_open(tmp_path, monkeypatch, zone):
    late, unread = (124, "", "timed out"), (1, "", "Failed to iterate through journal: Input/output error")
    for k, how in enumerate(({"last": late}, {"last": (126, "", "no memory")}, {"last": (-9, "", "")}, {"stopped": late}, {"stopped": unread})):
        said = restarted(tmp_path / str(k), monkeypatch, **how)
        assert said == ["unknown [restarted] the journal did not say how the boot before ended"], how


def test_only_the_systems_first_process_can_say_that_it_was_shut_down():
    # word for word, as the other tests take both from the tool: the id is systemd's SD_MESSAGE_UNIT_STOPPED (sd-messages.h)
    assert host.STOPPED == ["_PID=1", "MESSAGE_ID=9d1aaa27d60140bd96365438aad20286", "UNIT=multi-user.target"]
    assert host.BOOT_BEFORE == ["journalctl", "-b", "-1", "-q", "--no-pager", "-o", "json", "-n", "1"] and host.RESTART_S == 24 * 3600


# -- hosts.txt -----------------------------------------------------------------------------------

def test_hosts_txt_parses_for_all_seven():
    hosts = host.load_hosts(HOSTS_TXT)
    assert sorted(hosts) == sorted(HOSTS)
    for name in HOSTS:
        assert hosts[name]["purpose"] and hosts[name]["core"]
    assert hosts["hub"]["core"][0] == "pveproxy.service" and "smbd.service" in hosts["hub"]["core"]
    assert hosts["web1"]["container"] == ["web-app"]
    assert hosts["gpu1"]["core"] == ["llm.service", "sshd.service"]
    assert {name for name in HOSTS if hosts[name]["gpus"]} == {"gpu1"} and hosts["gpu1"]["gpus"] == 1
    assert hosts["vps"]["core"][-1] == "hk-watchdog.timer"    # vps watches hub
    assert hosts["router"]["purpose"].startswith("Router and firewall")


def test_hosts_txt_is_tolerant():
    text = "# comment\n\nHUB  Purpose   a b  c\nhub CORE x.service  y.service\nhub core z.service\nbad\nhub colour red\nhub GPUs 2\nvps gpus many\n"
    h = host.parse_hosts(text)
    assert (h["hub"]["gpus"], h["vps"]["gpus"]) == (2, None)
    assert h["hub"]["purpose"] == "a b c" and h["hub"]["core"] == ["x.service", "y.service", "z.service"]


def test_host_without_hosts_txt_has_no_purpose_or_core_units(tmp_path):
    assert host.load_hosts(tmp_path / "none.txt") == {}    # a site layer without hosts.txt: the tool still runs
    (tmp_path / "dir.txt").mkdir()
    with pytest.raises(OSError):    # one that is there but cannot be read is never taken for "none"
        host.load_hosts(tmp_path / "dir.txt")


def test_hosts_in_hosts_toml_all_have_a_line():
    import tomllib
    names = list(tomllib.loads(HOSTS_TOML.read_text()))
    assert sorted(names) == sorted(host.load_hosts(HOSTS_TXT))


# -- disks -----------------------------------------------------------------------------------------

def mountinfo(rows):
    """mountinfo text from (source, target, fstype, options, major:minor, root) rows."""
    lines = []
    for i, (source, target, fstype, opts, dev, root) in enumerate(rows):
        lines.append("%d 1 %s %s %s %s - %s %s %s" % (i + 10, dev, root.replace(" ", "\\040"), target.replace(" ", "\\040"),
                                                  opts, fstype, source.replace(" ", "\\040"), opts))
    return "\n".join(lines) + "\n"


MOUNTS = mountinfo([
    ("/dev/sda1", "/", "ext4", "rw,relatime", "8:1", "/"),
    ("/dev/sda2", "/boot", "ext4", "rw", "8:2", "/"),
    ("proc", "/proc", "proc", "rw", "0:5", "/"),
    ("tmpfs", "/run", "tmpfs", "rw", "0:6", "/"),
    ("/dev/loop0", "/snap/core", "squashfs", "ro", "7:0", "/"),
    ("srv:/x", "/media/nfs", "nfs4", "rw", "0:30", "/"),
    ("//nas/x", "/media/smb", "cifs", "rw", "0:31", "/"),
    ("mergerfs", "/srv/pool", "fuse.mergerfs", "rw", "0:40", "/"),
    ("/dev/sdb1", "/srv/pool_data/a1", "f2fs", "rw", "8:17", "/"),
    ("/dev/sdc1", "/srv/pool_parity/p1", "ext4", "rw", "8:33", "/"),
    ("/dev/sdd1", "/srv/parity/p1", "xfs", "rw", "8:49", "/"),
    ("/dev/sdd2", "/srv/parity", "xfs", "rw", "8:50", "/"),
    ("mergerfs", "/srv/paritybit", "fuse.mergerfs", "rw", "0:41", "/"),    # near misses: not off-limits
    ("/dev/sdg1", "/srv/po", "ext4", "rw", "8:97", "/"),
    ("/dev/sde1", "/media/rodata", "ext4", "ro,relatime", "8:65", "/"),
    ("/dev/sda1", "/var/lib/bindmount", "ext4", "rw", "8:1", "/var/lib/x"),
    ("/dev/sdf1", "/media/with space", "ext4", "rw", "8:81", "/"),
    ("cgroup2", "/sys/fs/cgroup", "cgroup2", "rw", "0:27", "/"),
    ("/dev/nvme0n1p1", "/tmp", "ext4", "rw", "259:1", "/tmp"),
    ("/dev/nvme0n1p1", "/media/fast", "ext4", "rw", "259:1", "/"),
    ("/dev/nvme0n1p1", "/root", "ext4", "rw", "259:1", "/root"),
    ("/dev/fuse", "/etc/pve", "fuse", "rw", "0:50", "/"),
    ("/dev/fuse", "/media/other-fuse", "fuse", "rw", "0:51", "/"),
])


DISKS = ["/", "/boot", "/etc/pve", "/media/fast", "/media/other-fuse", "/media/with space", "/srv/paritybit", "/srv/po"]


def test_disk_targets_skip_virtual_readonly_and_off_limits():
    targets = host.disk_targets(host.read_mounts(MOUNTS), GLOBS)
    # fast is named by the mount of its whole tree, not /tmp; a bind of /var/lib/x is not a second disk;
    # two fuse filesystems are never merged
    assert targets == DISKS
    with_none = host.disk_targets(host.read_mounts(MOUNTS), [])
    assert {"/srv/pool", "/srv/parity", "/srv/parity/p1"} <= set(with_none)    # the list is all that keeps them out


def test_off_limits_paths_are_never_statted():
    stat_calls = []

    def statvfs(path):
        stat_calls.append(path)
        return (50, 50)    # used, available

    usage = host.collect_disks(host.read_mounts(MOUNTS), statvfs, GLOBS)
    assert stat_calls and not [p for p in stat_calls if host.hktool.is_off_limits(p, GLOBS)]
    assert not [p for p in stat_calls if p.startswith(("/srv/pool", "/srv/parity/")) or p == "/srv/parity"]
    assert set(usage) == set(DISKS)
    assert usage["/"] == (50, 100)    # used, total
    assert host.never_stat("/srv/parity/", GLOBS) and not host.never_stat("/srv", GLOBS)


def test_main_fails_without_the_off_limits_file(tmp_path, monkeypatch, capsys):
    """A run whose tar has no off-limits.txt (or one that cannot be read) stops before it looks at a disk."""
    root = build_root(tmp_path)
    monkeypatch.setattr(host.hktool, "off_limits", lambda path=None: open(tmp_path / "off-limits.txt"))
    statted = []
    out = io.StringIO()
    rc = host.main([], root=root, run=fake_run(RUN_TABLE), interval=0, out=out, statvfs=statted.append)
    assert rc == 1 and statted == [] and out.getvalue() == ""
    assert "host: cannot read the off-limits list: " in capsys.readouterr().err


def test_disk_levels():
    f = host.judge_disks({"/": (96, 100), "/boot": (91, 100), "/ok": (50, 100), "/media/x": (95, 100), "/media/y": (90, 100)})
    assert ("fail", "disk:/") in keys(f) and ("warn", "disk:/boot") in keys(f)
    assert ("fail", "disk:/media/x") in keys(f) and ("warn", "disk:/media/y") in keys(f)
    assert ("warn", "disk:/ok") not in keys(f) and ("fail", "disk:/ok") not in keys(f)
    text = {fi.key: fi.text for fi in f.findings}
    assert text["disk:/"] == "/ at 96% (4 B free)"


GIB = 1 << 30


def test_the_card_has_a_row_for_each_of_the_three_fullest_disks(tmp_path, monkeypatch):
    """The disks of a mergerfs pool that is measured itself are its fill, so they have no row; nor has a boot partition or
    another mount under 2 GiB. A finding is judged of each all the same."""
    fills = {"/": (15, 211), "/boot/efi": (0, 0.5), "/etc/pve": (0, 0.125), "/srv/fast": (553, 570), "/srv/vmdisk": (859, 1863),
             "/srv/pool": (9.6 * 1024, 39 * 1024), "/srv/other": (2, 9), "/srv/pool_data/a1": (1900, 2000), "/srv/pool_data/b2": (300, 2000),
             "/media/x": (1.8, 1.9)}
    root = build_root(tmp_path)
    write(root / "proc/self/mountinfo", mountinfo([
        ("mergerfs" if t == "/srv/pool" else "/dev/sd%c1" % (97 + i), t, "fuse.mergerfs" if t == "/srv/pool" else "f2fs", "rw", "8:%d" % i, "/")
        for i, t in enumerate(fills)]))
    monkeypatch.setenv("HK_HOST", "hub")
    link(root / "proc/self/ns/mnt", MNT_NS)    # pid 31 is the pool's daemon, as the host's own runs
    link(root / "proc/31/ns/mnt", MNT_NS)
    link(root / "proc/31/exe", "/usr/bin/mergerfs")

    def card(argv=("mergerfs", "/srv/pool_data/*=RW,50G:/mnt/none", "/srv/pool", "-o", "rw,fsname=pool")):
        proc(root, 31, "mergerfs", 1, 1)
        cmdline(root, 31, argv)
        out = io.StringIO()
        host.main([], root=root, run=fake_run(RUN_TABLE), interval=0, out=out, globs=[],
                  statvfs=lambda t: tuple(int(n * GIB) for n in (fills[t][0], fills[t][1] - fills[t][0], fills[t][1])))
        text = out.getvalue()
        return [line for line in text.split("\n") if line.startswith("|")], [(f.level, f.key) for f in parse(text).findings if f.key.startswith("disk")]
    rows, found = card()
    assert rows[0].startswith("| CPU | {{bar:") and rows[1].startswith("| Memory | {{bar:")    # in one table with them
    assert rows[2:] == ["| /srv/fast | {{bar:97 disk}} | {{fail:97%}} | {{dim:17 GiB free}} |", "| /srv/vmdisk | {{bar:46.1 disk}} | 46% | {{dim:1004 GiB free}} |",
                        "| /srv/pool | {{bar:24.6 disk}} | 24% | {{dim:29 TiB free}} |"]
    assert found == [("warn", "disk:/media/x"), ("fail", "disk:/srv/fast"), ("fail", "disk:/srv/pool_data/a1")]
    # one whose daemon's branches can't be read: its disks have their rows, as any disk's
    assert [r.split()[1] for r in card(("mergerfs", "/srv/pool"))[0][2:]] == ["/srv/fast", "/srv/pool_data/a1", "/srv/vmdisk"]
    fills["/srv/pool"] = (0, 0)    # the pool can't be read: nothing else says how full its disks are
    assert [r.split()[1] for r in card()[0][2:]] == ["/srv/fast", "/srv/pool_data/a1", "/srv/vmdisk"]


def test_a_pools_disks_are_the_branches_its_daemon_was_started_with():
    disks = ["/srv/d/1", "/srv/d/2", "/srv/e", "/srv/pool", "/srv/x"]
    members = lambda *argv, pools=("/srv/pool",): sorted(host.pool_members(set(pools), [list(argv)], disks))
    assert members("mergerfs", "/srv/d/*", "/srv/pool", "-o", "rw") == ["/srv/d/1", "/srv/d/2"]
    assert members("mergerfs", "-o", "rw", "/srv/d/1=NC,2T:/srv/e", "/srv/pool") == ["/srv/d/1", "/srv/e"]
    assert members("mergerfs", "/srv/*", "/srv/pool") == ["/srv/e", "/srv/x"]    # as glob(3): no `/` in a `*`; never the pool
    assert members("mergerfs", "/srv/d/1/:/srv/e/", "/srv/pool") == ["/srv/d/1", "/srv/e"]    # a slash behind a path
    assert members("mergerfs", "/srv/d*/*/=NC", "/srv/pool") == ["/srv/d/1", "/srv/d/2"]
    assert members("mergerfs", ":/srv/e:", "/srv/pool", pools=("/srv/pool", "/")) == ["/srv/e"]    # nothing between two colons
    assert members("mergerfs", "/srv/d/*", "/srv/other") == members("mergerfs") == members() == []


def test_a_host_with_no_disk_of_its_own_has_no_row_and_one_with_one_has_one():
    size = 40 * GIB
    assert host.fullest({}, {}, set()) == host.fullest({"/boot": (1, 2)}, {"/boot": GIB}, set()) == []
    assert host.fullest({"/": (1, 4)}, {"/": size}, set()) == [("/", 1, 4)]
    alike = {"/d%d" % n: (5, 10) for n in (4, 2, 3, 1)}
    assert [m for m, _, _ in host.fullest(alike, dict.fromkeys(alike, size), {"/d1"})] == ["/d2", "/d3", "/d4"]


def test_btrfs_subvolumes_are_one_disk():
    mounts = host.read_mounts(mountinfo([
        ("/dev/sdb1", "/", "btrfs", "rw", "0:30", "/@"),
        ("/dev/sdb1", "/home", "btrfs", "rw", "0:30", "/@home"),
        ("/dev/sdb1", "/var/log", "btrfs", "rw", "0:30", "/@log"),
        ("/dev/sdc1", "/data", "btrfs", "rw", "0:31", "/@data"),
        ("/dev/fuse", "/media/a", "fuse.x", "rw", "0:32", "/"),
        ("/dev/fuse", "/media/b", "fuse.x", "rw", "0:33", "/")]))
    assert host.disk_targets(mounts, GLOBS) == ["/", "/data", "/media/a", "/media/b"]


def test_detail_size_is_the_filesystem_size_not_the_df_total(tmp_path, monkeypatch):
    # 1000 blocks, 100 free, 50 available to non-root: df says Size 1000, Used 900, Avail 50, Use% 94
    root = build_root(tmp_path)
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    host.main(["--detail"], root=root, run=fake_run(RUN_TABLE), interval=0, out=out,
              statvfs=lambda p: (900, 50, 1000))
    assert "| / | ext4 | 1000 B | 900 B | 50 B | 94% |" in out.getvalue()
    sizes = {}
    usage = host.collect_disks(host.read_mounts(mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/")])),
                               lambda p: (900, 50, 1000), GLOBS, sizes)
    assert usage == {"/": (900, 950)} and sizes == {"/": 1000}


def answering(st):
    """A statvfs stand-in that answers `st`'s numbers through the tool's own arithmetic (`host.fill`)."""
    return lambda path: host.fill(st.f_frsize, st.f_blocks, st.f_bfree, st.f_bavail, st.f_files, st.f_ffree)


def test_disk_percent_counts_like_df():
    class St:    # an ext4 root: 1000 blocks, 100 free, only 50 of them for non-root users
        f_blocks, f_bfree, f_bavail, f_frsize = 1000, 100, 50, 1
        f_files, f_ffree = 0, 0

    class Over(St):
        f_blocks, f_bfree, f_bavail, f_frsize = 1000, 60, 40, 1

    usage = host.collect_disks(host.read_mounts(mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/")])),
                               answering(St), GLOBS)
    assert usage == {"/": (900, 950)}    # df: 900 / (900 + 50) = 94.7 %
    f = host.judge_disks(usage)
    assert [(x.level, x.text) for x in f.findings] == [("warn", "/ at 94% (50 B free)")]
    usage = host.collect_disks(host.read_mounts(mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/")])),
                               answering(Over), GLOBS)
    assert usage == {"/": (940, 980)} and keys(host.judge_disks(usage)) == [("fail", "disk:/")]    # 95.9 %


def test_disk_free_text():
    f = host.judge_disks({"/": (96 * 2 ** 30, 100 * 2 ** 30)})
    assert f.findings[0].text == "/ at 96% (4.0 GiB free)"


def test_inode_levels_follow_the_disks():
    f = host.judge_inodes({"/": (96, 100), "/big": (37401472, 37404672), "/boot": (90, 100), "/ok": (89, 100)})
    assert keys(f) == [("fail", "inodes:/"), ("fail", "inodes:/big"), ("warn", "inodes:/boot")]
    text = {fi.key: fi.text for fi in f.findings}
    assert text["inodes:/"] == "/ inodes at 96% (4 free)"
    assert text["inodes:/big"] == "/big inodes at 99% (3,200 free)"


def card_and_disk(tmp_path, monkeypatch, statvfs, card_opts="rw"):
    """The findings {key: level}, and the text, of a run with --detail on a host with a built-in disk (/srv/data) and a photo
    card the desktop mounted (/run/media/ann/CARD), its filesystem's own options `card_opts`."""
    root = build_root(tmp_path)
    write(root / "proc/self/mountinfo", mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/"),
                                                   ("/dev/sdb1", "/srv/data", "ext4", "rw", "8:17", "/")])
          + "40 1 179:1 / /run/media/ann/CARD rw,nosuid,nodev - vfat /dev/mmcblk0p1 %s\n" % card_opts)
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    host.main(["--detail"], root=root, run=fake_run(RUN_TABLE), interval=0, out=out, statvfs=statvfs)
    return {f.key: f.level for f in parse(out.getvalue()).findings}, out.getvalue()


def test_a_full_card_is_no_finding_and_a_full_disk_is_one(tmp_path, monkeypatch):
    """A photo card is often plugged in because it is full. It keeps its row, its line in the table and its metrics, in no
    colour, as red means that a finding exists."""
    full = (99 * GIB, GIB, 100 * GIB, 97, 100)    # 99% of its space, 97% of its inodes
    found, text = card_and_disk(tmp_path, monkeypatch, lambda t: (GIB, 99 * GIB, 100 * GIB, 1, 100) if t == "/" else full)
    assert {k: v for k, v in found.items() if k.startswith(("disk:", "inodes:"))} == {"disk:/srv/data": "fail", "inodes:/srv/data": "fail"}
    assert "| /run/media/ann/CARD | {{bar:99 disk}} | 99% | {{dim:1.0 GiB free}} |" in text
    assert "| /srv/data | {{bar:99 disk}} | {{fail:99%}} | {{dim:1.0 GiB free}} |" in text
    assert "| /run/media/ann/CARD | vfat | 100 GiB | 99 GiB | 1.0 GiB | 99% | 97% |" in text
    assert "disks {{fail:/srv/data 99%}}, {{fail:/srv/data inodes 97%}} ·" in text
    metrics = parse(text).metrics
    card = host.metric_name("/run/media/ann/CARD")
    assert (metrics["disk_pct." + card], metrics["inode_pct." + card]) == (99, 97)


def test_a_full_card_alone_leaves_the_disks_line_ok():
    card, disk = {"/run/media/ann/CARD": (99, 100)}, {"/run/media-store": (91, 100)}    # the second: not below /run/media
    assert host.disk_summary(card, card) == "{{ok:ok}} (1)" and keys(host.judge_disks(card)) == keys(host.judge_inodes(card)) == []
    assert host.disk_summary(disk, {}) == "{{warn:/run/media-store 91%}}"
    assert keys(host.judge_disks(disk)) == [("warn", "disk:/run/media-store")]


@pytest.mark.parametrize("opts, card, key", [
    ("ro,errors=remount-ro", (99 * GIB, GIB, 100 * GIB), "readonly:/run/media/ann/CARD"),    # full, and stopped by the kernel
    ("rw,errors=remount-ro", OSError(errno.EIO, "x"), "unread:/run/media/ann/CARD")])
def test_a_card_that_fails_is_a_finding_as_any_disks(tmp_path, monkeypatch, opts, card, key):
    def statvfs(target):
        if target == "/run/media/ann/CARD" and isinstance(card, OSError):
            raise card
        return card if target == "/run/media/ann/CARD" else (GIB, 99 * GIB, 100 * GIB)
    found, _ = card_and_disk(tmp_path, monkeypatch, statvfs, opts)
    assert key in found and not [k for k in found if k.startswith("disk:")]


def test_inodes_count_like_df():
    class St:    # room for data and no inodes: df -i says 37404672 inodes, 37401472 used, 3200 free
        f_blocks, f_bfree, f_bavail, f_frsize = 1000, 250, 250, 1
        f_files, f_ffree = 37404672, 3200

    class NoTable(St):    # btrfs and vfat keep no inode table, and answer 0 and 0
        f_files, f_ffree = 0, 0

    mounts = host.read_mounts(mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/")]))
    inodes = {}
    usage = host.collect_disks(mounts, answering(St), GLOBS, inodes=inodes)
    assert usage == {"/": (750, 1000)} and inodes == {"/": (37401472, 37404672)}
    inodes = {}
    assert host.collect_disks(mounts, answering(NoTable), GLOBS, inodes=inodes) == {"/": (750, 1000)}
    assert inodes == {}


def test_a_disk_out_of_inodes_shows_wherever_the_disk_does(tmp_path, monkeypatch):
    """Found live: a disk at 75 % of its space had no inodes left, every write failed, and the card said "disks ok"."""
    root = build_root(tmp_path)
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    host.main(["--detail"], root=root, run=fake_run(RUN_TABLE), interval=0, out=out,
              statvfs=lambda p: (750, 250, 1000, 9999, 10000))
    text = out.getvalue()
    assert "| / | ext4 | 1000 B | 750 B | 250 B | 75% | 99% |" in text
    assert "{{fail:/ inodes 99%}}" in text
    blocks = parse_output(text)
    assert "fail [inodes:/] / inodes at 99% (1 free)" in blocks["status"][0].splitlines()
    metrics = dict(l.split() for l in blocks["metrics"][0].splitlines())
    assert float(metrics["inode_pct.root"]) == 99.99 and float(metrics["disk_pct.root"]) == 75.0


def test_a_filesystem_with_no_inode_count_says_so(tmp_path, monkeypatch):
    """Its cell is "-", never 0%, and it gives no metric: nothing was measured, so nothing reads as fine."""
    root = build_root(tmp_path)
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    host.main(["--detail"], root=root, run=fake_run(RUN_TABLE), interval=0, out=out,
              statvfs=lambda p: (750, 250, 1000, 0, 0))
    text = out.getvalue()
    assert "| / | ext4 | 1000 B | 750 B | 250 B | 75% | - |" in text
    assert "inode_pct" not in text and "inodes:" not in text


def test_a_mounts_metric_name_is_its_slug_only_where_that_reads_back_as_its_path():
    """`root` is / alone. A path keeps its slug (each run of characters other than ASCII letters and digits one `_`, the
    ends trimmed) where the slug is not `root`, `/` and the slug with each `_` read as `/` give the path back, and it
    fits NAME_MAX: a data mount of ASCII letters, digits and single `/`s (a mount point as mountinfo gives it) keeps its
    name, unless it is /root or its slug is over NAME_MAX. Any other path gets its slug cut to at most 45 characters, a `-` and 8 hex digits of the SHA-256 of the
    path's UTF-8 (no newline). The names are
    pinned: a stored name is an API, the same on every run, process and host, with nothing stored."""
    import hashlib
    assert host.metric_name("/") == "root" and host.metric_name("/media/store") == "media_store"
    assert host.metric_name("/boot/efi") == "boot_efi" and host.metric_name("/srv/a/b") == "srv_a_b"
    assert host.metric_name("/root") == "root-94a6b447"    # not the root's
    assert host.metric_name("/srv/a_b") == "srv_a_b-7daf2705"    # not /srv/a/b's
    assert host.metric_name("/media/with space/x-y") == "media_with_space_x_y-29a08463"
    assert host.metric_name("/--") == "-887bbb67"    # no letter or digit: a `-` and the hash
    # a run of `_` and `-` is one `_` in the readable part and a capital stays: pinned whole
    assert host.metric_name("/srv/A_-b") == "srv_A_b-0e063237"
    plain = "/srv/" + "a" * 49    # a slug of 53, then 54, then 55 characters: the last one is cut and hashed
    assert host.metric_name(plain) == "srv_" + "a" * 49 and host.metric_name(plain + "b") == "srv_" + "a" * 49 + "b"
    digest = hashlib.sha256((plain + "bc").encode()).hexdigest()[:8]
    assert host.metric_name(plain + "bc") == "srv_" + "a" * 41 + "-" + digest
    for path in ("/root", "/srv/a_b", "/media/with space/x-y", "/--", "/srv/é"):
        assert host.metric_name(path).endswith("-" + hashlib.sha256(path.encode("utf-8")).hexdigest()[:8]), path
    assert (host.NAME_MAX, host.HASH_HEX) == (54, 8)


def test_no_two_paths_share_a_metric_name_and_no_family_cuts_one():
    """2026-11-11 "A key is one-to-one": over every path of up to 5 characters after its `/` from a small alphabet (a
    letter, a digit, `_`, `/`, `-`, a space, a letter that is not ASCII), and paths of 47 to 66 characters around the
    cut, no two paths share a name, and each family's metric of every name comes through Report.metric and the parser
    (hkcore.blocks) as it was written: none is cut or changed."""
    import itertools
    from hkcore import blocks
    alphabet = "a1_/- é"
    paths = ["/" + "".join(t) for n in range(6) for t in itertools.product(alphabet, repeat=n)]
    paths += ["/srv/" + "a" * k + "".join(t) for k in range(40, 60) for t in itertools.product(alphabet, repeat=2)]
    names = {}
    for path in paths:
        name = host.metric_name(path)
        assert names.setdefault(name, path) == path, (path, names[name])
    assert len(names) == len(paths) == 19608 + 20 * 49
    for family in ("disk_pct.", "inode_pct.", "disk_gap."):
        report, out = host.Report(), io.StringIO()
        for name in names:
            report.metric(family + name, 1)
        report.emit(out)
        assert set(blocks.parse(out.getvalue()).metrics) == {family + name for name in names}


NO_SYS = host.Path(os.devnull)    # a root under which nothing can exist (every path below a file fails): no sysfs


def answers(path):
    """A stat() that answers, as a healthy filesystem's does."""
    return None


def stops(mounts, root=NO_SYS, stat=answers, globs=GLOBS):
    """stopped_filesystems with no sysfs and a stat() that answers, unless a test gives its own."""
    return host.stopped_filesystems(mounts, globs, root, stat)


# Real mountinfo lines (kernel 7.0, 2026-11-23): filesystems on loop and device-mapper devices in a throwaway
# container, each line as the kernel printed it after the step beside it.
KERNEL_STOPPED = (
    # btrfs under write errors (a device-mapper error table), "forced readonly": its own options say ro, each mount's rw
    "2458 3178 0:136 / /srv/btrfs rw,relatime - btrfs /dev/mapper/r80-btrfs ro,ssd,discard=async,space_cache=v2,subvolid=5,subvol=/\n"
    "2459 3178 0:136 /sub /srv/btrfs-sub rw,relatime - btrfs /dev/mapper/r80-btrfs "
    "ro,ssd,discard=async,space_cache=v2,subvolid=256,subvol=/sub\n"
    # ext4 with errors=remount-ro after an error, and a bind of it: still rw, and emergency_ro
    "2364 3178 7:9 / /srv/ext4 rw,relatime - ext4 /dev/loop9 rw,errors=remount-ro,emergency_ro\n"
    "2365 3178 7:9 / /srv/ext4-bind rw,relatime - ext4 /dev/loop9 rw,errors=remount-ro,emergency_ro\n"
    # ext4 shut down (the shutdown ioctl)
    "2460 3178 7:12 / /srv/ext4-sd rw,relatime - ext4 /dev/loop12 rw,shutdown\n")
ON_PURPOSE = (
    "2461 3178 7:13 / /srv/ro ro,relatime - ext4 /dev/loop13 ro\n"    # mount -o ro
    # mount -o remount,ro /srv/rw: its plain bind keeps its own rw, as a forced btrfs's mounts do
    "2462 3178 7:14 / /srv/rw ro,relatime - ext4 /dev/loop14 ro\n"
    "2463 3178 7:14 / /srv/rw-bind rw,relatime - ext4 /dev/loop14 ro\n"
    "2464 3178 7:14 / /srv/rw-robind ro,relatime - ext4 /dev/loop14 ro\n"
    # mount -o remount,ro of one btrfs subvolume's mount: the filesystem goes ro, the other mount keeps its own rw
    "2465 3178 0:223 / /srv/bt rw,relatime - btrfs /dev/loop15 ro,ssd,discard=async,space_cache=v2,subvolid=5,subvol=/\n"
    "2466 3178 0:223 /sub /srv/bt-sub ro,relatime - btrfs /dev/loop15 ro,ssd,discard=async,space_cache=v2,subvolid=256,subvol=/sub\n")
READ_ONLY_BIND = (    # the same ext4 before that remount: a read-only bind of a writable filesystem
    "2462 3178 7:14 / /srv/rw rw,relatime - ext4 /dev/loop14 rw\n"
    "2463 3178 7:14 / /srv/rw-bind rw,relatime - ext4 /dev/loop14 rw\n"
    "2464 3178 7:14 / /srv/rw-robind ro,relatime - ext4 /dev/loop14 rw\n")
# An XFS that shut itself down after a log write error: its line is a healthy one's; only a stat() of it says so
XFS_SHUT_DOWN = "2468 3178 252:4 / /srv/xfs-io rw,relatime - xfs /dev/mapper/r80-xfs rw,inode64,logbufs=8,logbsize=32k,noquota\n"
# A filesystem the kernel forces read-only with no error behind it, so its own options say `ro` and its mount says
# `rw`, the stopped shape. Built from the kernel's v7.0 source (2026-11-23), from no run: fs/proc_namespace.c
# show_mountinfo prints the mount's own `rw` and the filesystem's `ro` apart; erofs sets `ro` on its filesystem at mount
# (erofs_fc_fill_super) and adds its options (erofs_show_options).
FORCED_READ_ONLY = (
    "2470 3178 7:30 / /srv/erofs rw,relatime - erofs /dev/loop30 ro,user_xattr,acl,cache_strategy=readaround\n")
# A vfat and an msdos mounted with `nfs=nostale_ro` are forced read-only at mount, the stopped shape with no error
# behind it: fat_fill_super sets SB_RDONLY (fs/fat/inode.c:1587-1588, v7.0) and fat_show_options prints the option
# (:1028-1029, the one function serves both types). Built from that source, from no run.
FAT_NFS_NOSTALE_RO = (
    "2474 3178 8:2 / /srv/vfat-nfs rw,relatime - vfat /dev/sda2 ro,fmask=0022,dmask=0022,codepage=437,iocharset=ascii,"
    "shortname=mixed,errors=remount-ro,nfs=nostale_ro\n"
    "2475 3178 8:3 / /srv/msdos-nfs rw,relatime - msdos /dev/sda3 ro,fmask=0022,dmask=0022,codepage=437,"
    "errors=remount-ro,nfs=nostale_ro\n")
# An ext4 with errors=remount-ro after an error on a kernel before d3476f3dad4a (in 6.12-rc1, and the stable updates
# that took it): v6.11's ext4_handle_error sets `ro` on the filesystem, its mounts keep `rw`. Built from the v6.11
# source, from no run, to model v6.11's printer, which has neither `emergency_ro` (from 6.14.2 and 6.15) nor `shutdown`
# (from 6.15): the probe's ext4 line from before its error (`rw,errors=remount-ro`, the one in HEALTHY_WITH_RO_LETTERS)
# with the filesystem's `rw` turned to `ro`. An ext4 with the read-only feature, mounted without `ro`, has the same
# shape (the filesystem's `ro`, the mount's `rw`), and need not carry errors=remount-ro.
EXT4_STOPPED_OLD_KERNEL = "2471 3178 7:31 / /srv/ext4-old rw,relatime - ext4 /dev/loop31 ro,errors=remount-ro\n"


def test_a_mount_line_ends_at_a_line_feed_and_a_field_at_one_space(tmp_path):
    """The kernel escapes a space, a tab, a line feed, a backslash and a `#` in a name, and no other line end or space of
    Python's, so a mount keeps its whole name, and nothing in one reads as a mount of its own."""
    odd = "\r\x0b\x0c\x1c\x85\u00a0\u2028\u3000"
    text = ("20 1 8:1 / /media/a%sb rw - ext4 /dev/sda1 rw\n"
            "21 1 0:9 / /home/kim/x\r22\u00a01\u00a08:1\u00a0/\u00a0/\u00a0ro\u00a0-\u00a0ext4 rw - fuse kim rw\n"
            "23 1 8:2 / /media/a\\040b\\011c\\012d\\134040e\\043 rw - xfs  rw\n" % odd)
    root = tmp_path / "root"
    write(root / "proc/self/mountinfo", text)
    mounts = host.read_mounts(host.read_text(root / "proc/self/mountinfo"))
    assert [m.dev for m in mounts] == ["8:1", "0:9", "8:2"]
    assert mounts[0].target == "/media/a%sb" % odd
    assert mounts[2].target == "/media/a b\tc\nd\\040e#" and mounts[2].source == "" and mounts[2].fstype == "xfs"


def test_read_mounts_keeps_a_mounts_own_options_apart_from_its_filesystems():
    """A stopped filesystem says so only in the filesystem's own options; joined with the mount's, a stopped btrfs
    read as one mounted read-only on purpose, and left the card."""
    assert host.read_mounts(KERNEL_STOPPED)[:2] == [
        host.Mount("/dev/mapper/r80-btrfs", "/srv/btrfs", "btrfs", "rw,relatime", "0:136", "/",
                   "ro,ssd,discard=async,space_cache=v2,subvolid=5,subvol=/"),
        host.Mount("/dev/mapper/r80-btrfs", "/srv/btrfs-sub", "btrfs", "rw,relatime", "0:136", "/sub",    # its subvolume
                   "ro,ssd,discard=async,space_cache=v2,subvolid=256,subvol=/sub")]


def test_a_filesystem_the_kernel_stopped_is_one_fail_finding_and_stays_measured():
    mounts = host.read_mounts(KERNEL_STOPPED)
    stopped = stops(mounts)
    j = host.judge_stopped(stopped)
    # one finding per filesystem, named as the disks are: a bind or a second subvolume is not a second one
    assert keys(j) == [("fail", "readonly:/srv/btrfs"), ("fail", "readonly:/srv/ext4"), ("fail", "readonly:/srv/ext4-sd")]
    text = {f.key: f.text for f in j.findings}
    # true of every shape the rule takes (a mount-time one too): the filesystem's state, the mount's, and where to look
    assert text["readonly:/srv/btrfs"] == ("/srv/btrfs (btrfs on /dev/mapper/r80-btrfs) is read-only though mounted "
                                           "read-write, so its writes fail. See the kernel log (journalctl -k)")
    assert text["readonly:/srv/ext4"].startswith("/srv/ext4 (ext4 on /dev/loop9) is read-only though mounted read-write")
    assert text["readonly:/srv/ext4-sd"].startswith("/srv/ext4-sd (ext4 on /dev/loop12) is shut down though mounted read-write")
    # still measured: its fill finding and its samples go on while it is stopped
    assert host.disk_targets(mounts, GLOBS) == ["/srv/btrfs", "/srv/ext4", "/srv/ext4-sd"]


def test_a_filesystem_read_only_on_purpose_stays_out_as_before():
    """mount -o ro and mount -o remount,ro set ro on the mount too; a read-only bind leaves its filesystem writable."""
    mounts = host.read_mounts(ON_PURPOSE)
    assert stops(mounts) == {} and host.disk_targets(mounts, GLOBS) == []
    mounts = host.read_mounts(READ_ONLY_BIND)
    assert stops(mounts) == {} and host.disk_targets(mounts, GLOBS) == ["/srv/rw"]


def test_a_filesystem_forced_read_only_without_an_error_is_skipped_as_before():
    """erofs has the stopped shape and no stop behind it, so it is skipped (not measured, no finding): a plain `ro`
    counts only for the types `RO_ON_ERROR` lists."""
    mounts = host.read_mounts(FORCED_READ_ONLY)
    assert stops(mounts) == {} and host.disk_targets(mounts, GLOBS) == []


def test_an_ext4_on_a_kernel_that_still_sets_ro_after_an_error_is_a_stop():
    """On a kernel before d3476f3dad4a (in 6.12-rc1, and the stable updates that took it) ext4 says its stop with the
    filesystem's `ro`, which a rule that skipped every plain `ro` read as read-only on purpose."""
    mounts = host.read_mounts(EXT4_STOPPED_OLD_KERNEL)
    j = host.judge_stopped(stops(mounts))
    assert keys(j) == [("fail", "readonly:/srv/ext4-old")]
    assert j.findings[0].text.startswith("/srv/ext4-old (ext4 on /dev/loop31) is read-only though mounted read-write")
    assert host.disk_targets(mounts, GLOBS) == ["/srv/ext4-old"]


def test_a_fat_forced_read_only_by_nfs_nostale_ro_is_skipped_as_before():
    """vfat and msdos are listed, but with `nfs=nostale_ro` their `ro` is the mount's own doing, not a stop."""
    mounts = host.read_mounts(FAT_NFS_NOSTALE_RO)
    assert stops(mounts) == {} and host.disk_targets(mounts, GLOBS) == []


# A vfat mounted `nfs=stale_rw` is not forced read-only: fat_show_options prints that option for any nfs= setting but
# nostale_ro (fs/fat/inode.c:1028-1031, v7.0), and only nostale_ro sets SB_RDONLY at mount (:1587-1588). One that then
# stopped has the stopped shape with the option beside it. Built from that source, from no run.
FAT_NFS_STALE_RW_STOPPED = (
    "2476 3178 8:4 / /srv/vfat-srw rw,relatime - vfat /dev/sda4 ro,fmask=0022,dmask=0022,codepage=437,iocharset=ascii,"
    "shortname=mixed,errors=remount-ro,nfs=stale_rw\n")


def test_a_stopped_vfat_with_nfs_stale_rw_is_a_stop():
    """Only the one option word `nfs=nostale_ro` is skipped; another nfs= setting is no reason to skip a stopped vfat."""
    mounts = host.read_mounts(FAT_NFS_STALE_RW_STOPPED)
    assert keys(host.judge_stopped(stops(mounts))) == [("fail", "readonly:/srv/vfat-srw")]
    assert host.disk_targets(mounts, GLOBS) == ["/srv/vfat-srw"]


# An ext4 stopped on a kernel before d3476f3dad4a whose options hold a plain `ro` and no errors= word:
# _ext4_show_options prints errors=remount-ro only when it differs from the superblock's own default (v6.11
# fs/ext4/super.c:2971-2973; v7.0 :3004-3006, the same rule), so a stopped ext4 can show `ro` alone. Built from that
# source, from no run.
EXT4_STOPPED_PLAIN_RO = "2602 3178 7:62 / /srv/ext4-ro rw,relatime - ext4 /dev/loop62 ro\n"


def test_an_ext4_line_with_a_plain_ro_and_no_errors_word_is_a_stop():
    """The ext4 `ro` counts without an `errors=remount-ro` beside it: the printer leaves that word out when it is the
    superblock's default."""
    mounts = host.read_mounts(EXT4_STOPPED_PLAIN_RO)
    assert keys(host.judge_stopped(stops(mounts))) == [("fail", "readonly:/srv/ext4-ro")]
    assert host.disk_targets(mounts, GLOBS) == ["/srv/ext4-ro"]


# One stopped line per type `RO_ON_ERROR` lists, written out here and not read from it, so that dropping a type from the
# list fails its own line. Each is the stopped shape: the filesystem's own options say `ro`, its mount's say `rw`
# (fs/proc_namespace.c show_mountinfo prints the two apart). The btrfs line is the probe's (a 7.0 kernel, 2026-11-23).
# The f2fs line is a real f2fs mountinfo line read on a 7.0 host, shortened, with `discard` written `nodiscard`, its
# `rw` turned `ro` and its errors option set to what a kernel that sets `ro` on an error prints (v6.11:
# errors=remount-ro). The vfat, msdos and exfat lines are built from their show_options in the v7.0 source, from no run.
# The ext3 and ext4 lines model v6.11's printer for a stopped ext4 (one driver serves both; it has neither
# `emergency_ro` nor `shutdown`): the probe's ext4 line from before its error, as in HEALTHY_WITH_RO_LETTERS, with `rw`
# turned `ro`. ext2, nilfs2 and jfs print no errors option at their default (fs/ext2/super.c:290-301,
# fs/nilfs2/super.c:691-694, fs/jfs/super.c:672-675).
STOPPED_PER_TYPE = [
    ("btrfs", "ro,ssd,discard=async,space_cache=v2,subvolid=5,subvol=/"),
    ("ext2", "ro"),
    ("ext3", "ro,errors=remount-ro"),
    ("ext4", "ro,errors=remount-ro"),
    ("vfat", "ro,fmask=0022,dmask=0022,codepage=437,iocharset=ascii,shortname=mixed,errors=remount-ro"),
    ("msdos", "ro,fmask=0022,dmask=0022,codepage=437,errors=remount-ro"),
    ("exfat", "ro,fmask=0022,dmask=0022,iocharset=utf8,errors=remount-ro"),
    ("f2fs", "ro,lazytime,background_gc=on,gc_merge,nodiscard,user_xattr,inline_xattr,acl,inline_data,inline_dentry,"
             "flush_merge,barrier,extent_cache,mode=adaptive,active_logs=6,alloc_mode=default,checkpoint_merge,"
             "fsync_mode=posix,memory=normal,errors=remount-ro"),
    ("nilfs2", "ro"),
    ("jfs", "ro"),
]


@pytest.mark.parametrize("fstype, options", STOPPED_PER_TYPE, ids=[t for t, _ in STOPPED_PER_TYPE])
def test_each_listed_type_with_a_plain_ro_in_its_own_options_is_a_stop_and_stays_measured(fstype, options):
    mounts = host.read_mounts("2500 3178 7:40 / /srv/stopped rw,relatime - %s /dev/loop40 %s\n" % (fstype, options))
    j = host.judge_stopped(stops(mounts))
    assert keys(j) == [("fail", "readonly:/srv/stopped")]
    assert j.findings[0].text.startswith("/srv/stopped (%s on /dev/loop40) is read-only though mounted read-write" % fstype)
    assert host.disk_targets(mounts, GLOBS) == ["/srv/stopped"]    # and it stays measured


def test_every_listed_type_has_its_stopped_line():
    """The types with a stopped line above are the types `RO_ON_ERROR` lists: dropping a type from the list, or adding
    one without a line above, fails here."""
    assert {t for t, _ in STOPPED_PER_TYPE} == host.RO_ON_ERROR


@pytest.mark.parametrize("word, how", [("shutdown", "shut down"), ("emergency_ro", "read-only")])
def test_the_shutdown_and_emergency_ro_words_count_for_any_type(word, how):
    """Only a filesystem's own options can say these, and they count for any type that prints them. ext4 does and is
    listed; an invented type's line pins the rule apart from the type list."""
    mounts = host.read_mounts("2501 3178 7:41 / /srv/odd rw,relatime - madeupfs /dev/loop41 rw,%s\n" % word)
    j = host.judge_stopped(stops(mounts))
    assert keys(j) == [("fail", "readonly:/srv/odd")]
    assert j.findings[0].text.startswith("/srv/odd (madeupfs on /dev/loop41) is %s" % how)
    assert host.disk_targets(mounts, GLOBS) == ["/srv/odd"]


# Healthy filesystems whose options hold the letters `ro` without being the word: `errors=remount-ro` (the probe's line
# from before its trigger_fs_error, verbatim), and, in the same shape, a vfat's `errors=remount-ro` (the options
# fat_show_options prints, fs/fat/inode.c, from the source: no run) and a btrfs subvolume named root (the probe's
# healthy btrfs line with its subvolume changed). Every `errors=` option holds the letters `ro` (in "errors"), so
# matching the words as substrings made a false fail of every filesystem that prints one.
HEALTHY_WITH_RO_LETTERS = (
    "2364 3178 7:9 / /srv/ext4 rw,relatime - ext4 /dev/loop9 rw,errors=remount-ro\n"
    "2472 3178 8:1 / /srv/vfat rw,relatime - vfat /dev/sda1 rw,fmask=0022,dmask=0022,codepage=437,iocharset=ascii,"
    "shortname=mixed,errors=remount-ro\n"
    "2473 3178 0:137 /root /srv/btrfs-root rw,relatime - btrfs /dev/mapper/r80-btrfs "
    "rw,ssd,discard=async,space_cache=v2,subvolid=256,subvol=/root\n")


def test_the_words_are_whole_words_a_healthy_errors_option_is_no_stop():
    mounts = host.read_mounts(HEALTHY_WITH_RO_LETTERS)
    assert stops(mounts) == {}
    assert host.disk_targets(mounts, GLOBS) == ["/srv/btrfs-root", "/srv/ext4", "/srv/vfat"]    # and all three measured


def test_a_filesystem_at_an_off_limits_and_an_ordinary_path_is_named_by_the_ordinary_one():
    """One filesystem at a pooled (off-limits) path and an ordinary one, the probe's lines with their mount points changed.
    The pooled path is the shorter, so a pick that ignored off-limits would name it and drop the filesystem from the card."""
    healthy = host.read_mounts("2364 3178 7:9 / /srv/pool rw,relatime - ext4 /dev/loop9 rw,errors=remount-ro\n"
                               "2365 3178 7:9 / /srv/ext4-bind rw,relatime - ext4 /dev/loop9 rw,errors=remount-ro\n")
    assert host.disk_targets(healthy, GLOBS) == ["/srv/ext4-bind"] and stops(healthy) == {}
    stopped = host.read_mounts("2364 3178 7:9 / /srv/pool rw,relatime - ext4 /dev/loop9 rw,errors=remount-ro,emergency_ro\n"
                               "2365 3178 7:9 / /srv/ext4-bind rw,relatime - ext4 /dev/loop9 rw,errors=remount-ro,emergency_ro\n")
    assert host.disk_targets(stopped, GLOBS) == ["/srv/ext4-bind"]
    assert keys(host.judge_stopped(stops(stopped))) == [("fail", "readonly:/srv/ext4-bind")]


def test_an_off_limits_filesystem_the_kernel_stopped_gets_its_finding_and_is_never_statted():
    """The finding reads only the mount table, so it needs no stat of a pooled mount (which wakes every disk behind it)."""
    mounts = host.read_mounts("2460 3178 7:12 / /srv/pool rw,relatime - ext4 /dev/loop12 rw,shutdown\n")
    stopped = stops(mounts)
    assert keys(host.judge_stopped(stopped)) == [("fail", "readonly:/srv/pool")]
    statted = []
    assert host.collect_disks(mounts, lambda p: statted.append(p) or (50, 50), GLOBS) == {} and statted == []
    assert host.disk_targets(mounts, GLOBS) == []    # off-limits: no fill finding, no samples


def test_a_stopped_filesystem_shows_on_the_card_and_in_the_run(tmp_path, monkeypatch):
    """A stopped filesystem stays measured, and its fill finding stays open: a btrfs forced read-only is read-only on the
    card; a stopped f2fs or a shut-down XFS is stopped or shut down there (before this change the card said nothing of
    that, their mount table lines being a healthy one's). A FUSE filesystem whose daemon died is not connected (before
    R81 it left the card without a word), and its fill keys are unknown, so their open findings hold (R83)."""
    root = build_root(tmp_path)
    write(root / "proc/self/mountinfo", mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/")])
          + KERNEL_STOPPED + ON_PURPOSE + XFS_SHUT_DOWN + FORCED_READ_ONLY + FAT_NFS_NOSTALE_RO + F2FS_HEALTHY + FUSE)
    f2fs_sys(root, "7:11", "loop11", "4c")    # its flag set: after write errors its line stays a healthy one's (probed)
    for dev, name, count in (("7:9", "loop9", "1"), ("7:12", "loop12", "0"), ("7:13", "loop13", "0"), ("7:14", "loop14", "0")):
        ext4_sys(root, dev, name, count)    # each ext4's count, assumed (made up for these lines, not the probe's counts):
        # 1 for the one an error stopped, 0 for the others, as a shutdown or no error leaves it
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    rc = host.main([], root=root, run=fake_run(RUN_TABLE), interval=0, out=out,
                   statvfs=fails_for({"/srv/fuse": errno.ENOTCONN}, (960, 40, 1000)),
                   stat=fails_for({"/srv/xfs-io": errno.EIO}))
    text = out.getvalue()
    assert rc == 0
    assert ("disks {{fail:/srv/btrfs read-only}}, {{fail:/srv/ext4 read-only}}, {{fail:/srv/ext4-sd shut down}}"
            in drawn(text))    # stopped ones first, three at most; the fill ones are in their findings
    status = parse_output(text)["status"][0].splitlines()
    assert [l.split("]")[0] for l in status if "[readonly:" in l or "[unread:" in l] == [
        "fail [readonly:/srv/btrfs", "fail [readonly:/srv/ext4", "fail [readonly:/srv/ext4-sd", "fail [readonly:/srv/f2fs",
        "fail [readonly:/srv/xfs-io", "fail [unread:/srv/fuse"]
    assert [l for l in status if l.startswith("unknown ")] == [
        "unknown [disk:/srv/fuse] /srv/fuse is not connected", "unknown [inodes:/srv/fuse] /srv/fuse is not connected"]
    assert "fail [disk:/srv/btrfs] /srv/btrfs at 96% (40 B free)" in status    # its fill finding stays open
    assert "fail [disk:/srv/f2fs] /srv/f2fs at 96% (40 B free)" in status and "fail [disk:/srv/xfs-io] /srv/xfs-io at 96% (40 B free)" in status
    metrics = dict(l.split() for l in parse_output(text)["metrics"][0].splitlines())
    assert sorted(m for m in metrics if m.startswith("disk_pct.")) == sorted("disk_pct." + host.metric_name(m) for m in (
        "/", "/srv/btrfs", "/srv/ext4", "/srv/ext4-sd", "/srv/f2fs", "/srv/xfs-io"))    # one not connected has none
    assert sorted(m for m in metrics if m.startswith("disk_gap.")) == ["disk_gap.srv_fuse"]    # only that one: a stopped
    # mount that is still read has its fill, so no gap
    for gone in ("readonly:/srv/ro", "readonly:/srv/rw", "readonly:/srv/bt]", "readonly:/srv/bt-sub",
                 "/srv/erofs", "/srv/vfat-nfs", "/srv/msdos-nfs", "fail [disk:/srv/fuse]", "warn [disk:/srv/fuse]"):
        assert gone not in text, gone    # read-only on purpose or by nature: out, as before; the unread mount's fill is
        # unknown, so it prints no fill finding


# Real lines from the R81 probe (a 7.0 kernel, 2026-11-23, loop and device-mapper devices in a throwaway container),
# each as the kernel printed it after the step beside it, and each the same before and after its stop but where said.
F2FS_OPTS = ("lazytime,background_gc=on,nogc_merge,%s,user_xattr,inline_xattr,acl,inline_data,inline_dentry,flush_merge,"
             "barrier,extent_cache,mode=adaptive,active_logs=6,alloc_mode=reuse,checkpoint_merge,fsync_mode=posix,"
             "memory=normal,errors=%s,lookup_mode=perf")
F2FS_HEALTHY = ("3844 4314 7:11 / /srv/f2fs rw,relatime - f2fs /dev/loop11 rw,%s\n"    # healthy, cp_status 145
                % F2FS_OPTS % ("discard,discard_unit=block", "continue"))
# shut down with flag 1 (METASYNC), cp_status 4c (the kernel's own, when a disk goes away, is flag 2 and leaves 14d); on
# a writable filesystem a shutdown that stops it turns discard off, a side effect and not a sign
F2FS_SHUT_DOWN = ("3844 4314 7:12 / /srv/f2fs-b rw,relatime - f2fs /dev/loop12 rw,%s\n"
                  % F2FS_OPTS % ("nodiscard", "continue"))
F2FS_DM = ("3798 4314 252:2 / /srv/f2fs-io rw,relatime - f2fs /dev/mapper/r81-f2fs rw,%s\n"    # write errors: 44, then 4c
           % F2FS_OPTS % ("discard,discard_unit=block", "continue"))
XFS_HEALTHY = "3798 4314 7:9 / /srv/xfs rw,relatime - xfs /dev/loop9 rw,inode64,logbufs=8,logbsize=32k,noquota\n"
XFS_DM = (    # a log write error shut it down: stat() of both mounts then answered EIO
    "3799 4314 252:2 / /srv/xfs-io rw,relatime - xfs /dev/mapper/r81-xfs rw,inode64,logbufs=8,logbsize=32k,noquota\n"
    "3800 4314 252:2 /sub /srv/xfs-io-bind rw,relatime - xfs /dev/mapper/r81-xfs rw,inode64,logbufs=8,logbsize=32k,noquota\n")
FUSE = ("3849 4314 0:253 / /srv/fuse rw,nosuid,nodev,relatime - fuse /srv/fuse-src "    # bindfs: alive, then killed
        "rw,user_id=0,group_id=0,default_permissions,allow_other\n")


def f2fs_sys(root, dev, name, cp_status, link=None):
    """What sysfs holds for an f2fs: the link sys/dev/block/<dev> (the probe's shape for a loop or dm device unless
    given) and sys/fs/f2fs/<name>/stat/cp_status (none when cp_status is None)."""
    path = root / "sys/dev/block" / dev
    path.parent.mkdir(parents=True, exist_ok=True)
    path.symlink_to(link or "../../devices/virtual/block/" + name)
    if cp_status is not None:
        write(root / "sys/fs/f2fs" / name / "stat/cp_status", cp_status + "\n")


def ext4_sys(root, dev, name, errors_count, link=None):
    """What sysfs holds for an ext4: the link sys/dev/block/<dev> (the probe's shape for a loop or dm device unless
    given) and sys/fs/ext4/<name>/errors_count (none when errors_count is None)."""
    path = root / "sys/dev/block" / dev
    path.parent.mkdir(parents=True, exist_ok=True)
    path.symlink_to(link or "../../devices/virtual/block/" + name)
    if errors_count is not None:
        write(root / "sys/fs/ext4" / name / "errors_count", errors_count + "\n")


def fails_for(errnos, answer=None, calls=None):
    """A stat() or statvfs() stand-in: raises OSError(errno) for a path `errnos` names, else returns `answer`; each path
    asked goes into `calls`."""
    def call(path):
        if calls is not None:
            calls.append(path)
        if path in errnos:
            raise OSError(errnos[path], os.strerror(errnos[path]))
        return answer
    return call


def test_an_f2fs_whose_checkpoint_error_flag_is_set_is_stopped_and_stays_measured(tmp_path, monkeypatch):
    """An f2fs that a shutdown stopped (on a writable filesystem any mode but F2FS_GOING_DOWN_NEED_FSCK, which stops
    nothing) refuses every write while its mount table line shows no stop (that shutdown also turns discard off, which
    is no sign), and its stat(), statvfs and readdir stay a healthy one's (probed); its checkpoint error flag says it.
    Named by the same mount as its fill finding, and still measured."""
    root = build_root(tmp_path)
    bind = F2FS_SHUT_DOWN.replace("3844 4314 7:12 / /srv/f2fs-b", "3845 4314 7:12 /d /srv/f2fs-b-bind")
    write(root / "proc/self/mountinfo", mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/")]) + bind + F2FS_SHUT_DOWN)
    f2fs_sys(root, "7:12", "loop12", "4c")
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    rc = host.main([], root=root, run=fake_run(RUN_TABLE), interval=0, out=out,
                   statvfs=lambda p: (960, 40, 1000, 9999, 10000) if p == "/srv/f2fs-b" else (10, 990, 1000))
    text = out.getvalue()
    assert rc == 0
    status = parse_output(text)["status"][0].splitlines()
    assert [l for l in status if "f2fs-b" in l] == [    # one finding for the filesystem, and its fill ones, all one mount
        "fail [readonly:/srv/f2fs-b] /srv/f2fs-b (f2fs on /dev/loop12) is stopped though mounted read-write, so its writes "
        "fail. See the kernel log (journalctl -k)",
        "fail [disk:/srv/f2fs-b] /srv/f2fs-b at 96% (40 B free)", "fail [inodes:/srv/f2fs-b] /srv/f2fs-b inodes at 99% (1 free)"]
    assert "disks {{fail:/srv/f2fs-b stopped}}, {{fail:/srv/f2fs-b inodes 99%}}, {{fail:/srv/f2fs-b 96%}}" in text
    metrics = dict(l.split() for l in parse_output(text)["metrics"][0].splitlines())
    name = host.metric_name("/srv/f2fs-b")
    assert float(metrics["disk_pct." + name]) == 96.0 and float(metrics["inode_pct." + name]) == 99.99


CP_STATUS = [
    ("145", False), ("40", False), ("42", False), ("44", False), ("46", False),    # the probe's and the fleet's healthy
    ("14d", True), ("4c", True),    # after a shutdown with flag 2 (14d), and with flag 1 or after write errors (4c), probed
]
# A healthy 0x145 with each of the 32 bits set in turn: a stop for bit 3 (0x8) only, so a mask wider than the flag, or on
# another bit, is caught
CP_STATUS += [(t, s) for t, s in dict(("%x" % (0x145 | 1 << bit), bit == 3) for bit in range(32)).items()
              if t not in dict(CP_STATUS)]


@pytest.mark.parametrize("text, stopped", CP_STATUS)
def test_only_the_checkpoint_error_bit_is_a_stop(tmp_path, text, stopped):
    f2fs_sys(tmp_path, "7:11", "loop11", text)
    mounts = host.read_mounts(F2FS_HEALTHY)
    assert host.f2fs_stopped(tmp_path, "7:11", "/dev/loop11") is stopped
    assert keys(host.judge_stopped(stops(mounts, root=tmp_path))) == ([("fail", "readonly:/srv/f2fs")] if stopped else [])


@pytest.mark.parametrize("line, dev, name, link", [
    (F2FS_DM, "252:2", "dm-2", None),    # a dm device: its kernel name is not the one the mount table gives
    (F2FS_HEALTHY.replace("7:11", "259:0").replace("/dev/loop11", "/dev/nvme0n1"), "259:0", "nvme0n1",
     "../../devices/pci0000:00/0000:00:02.5/0000:c3:00.0/nvme/nvme0/nvme0n1"),    # a whole disk (a fleet link)
    (F2FS_HEALTHY.replace("7:11", "8:2").replace("/dev/loop11", "/dev/sda2"), "8:2", "sda2",
     "../../devices/pci0000:00/0000:00:12.0/ata1/host0/target0:0:0/0:0:0:0/block/sda/sda2"),    # a partition
])
def test_the_f2fs_flag_is_found_through_the_device_link(tmp_path, line, dev, name, link):
    f2fs_sys(tmp_path, dev, name, "4c", link)
    mounts = host.read_mounts(line)
    assert [(t, how) for t, (_, how) in stops(mounts, root=tmp_path).items()] == [(mounts[0].target, "stopped")]


F2FS_REMOVED = F2FS_SHUT_DOWN.replace("7:12", "65:1").replace("/dev/loop12", "/dev/sdq1")    # a disk the kernel dropped


def test_an_f2fs_whose_disk_the_kernel_removed_is_read_by_its_sources_name(tmp_path, monkeypatch):
    """The kernel shuts a filesystem down first and then removes its disk, and with it the link sys/dev/block/<dev>
    (__del_gendisk, then device_del; kernel source v7.0.14 and v7.2.14, not probed: a removal needs a module load); the
    flag file /sys/fs/f2fs/<name>/stat/cp_status stays until the unmount, named by the last part of the mount's source."""
    root = build_root(tmp_path)
    write(root / "proc/self/mountinfo", mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/")]) + F2FS_REMOVED)
    write(root / "sys/fs/f2fs/sdq1/stat/cp_status", "4c\n")    # no link
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    assert host.main([], root=root, run=fake_run(RUN_TABLE), interval=0, out=out, statvfs=lambda p: (10, 990, 1000)) == 0
    assert ("fail [readonly:/srv/f2fs-b] /srv/f2fs-b (f2fs on /dev/sdq1) is stopped though mounted read-write, so its "
            "writes fail. See the kernel log (journalctl -k)" in out.getvalue())
    assert host.f2fs_stopped(root, "65:1", "/dev/sdq1") is True


def test_an_f2fs_with_neither_link_nor_flag_file_is_no_sign_and_no_error(tmp_path):
    """A name that finds no file reads nothing: a source whose last part names no f2fs folder gives no sign, as with no
    link before."""
    assert host.f2fs_stopped(tmp_path, "65:1", "/dev/sdq1") is False
    write(tmp_path / "sys/fs/f2fs/sdq2/stat/cp_status", "4c\n")    # another filesystem's: not this source's name
    assert host.f2fs_stopped(tmp_path, "65:1", "/dev/sdq1") is False
    assert host.f2fs_stopped(tmp_path, "65:1", "") is False    # no name at all


def test_the_link_names_the_f2fs_while_it_is_there_whatever_the_source_says(tmp_path):
    """While the disk exists the link wins, never the source's name: a dm device's kernel name is dm-2, not its mapper
    name, and a file under the mapper name is not read."""
    f2fs_sys(tmp_path, "252:2", "dm-2", "145")    # the link's filesystem is healthy ...
    write(tmp_path / "sys/fs/f2fs/r81-f2fs/stat/cp_status", "4c\n")    # ... and one named by the source is not
    assert host.f2fs_stopped(tmp_path, "252:2", "/dev/mapper/r81-f2fs") is False
    write(tmp_path / "sys/fs/f2fs/dm-2/stat/cp_status", "4c\n")    # now the link's is stopped, the source's healthy
    write(tmp_path / "sys/fs/f2fs/r81-f2fs/stat/cp_status", "145\n")
    assert host.f2fs_stopped(tmp_path, "252:2", "/dev/mapper/r81-f2fs") is True


@pytest.mark.parametrize("case", ["no link", "no file", "empty", "not hex", "a folder"])
def test_an_f2fs_with_no_readable_flag_is_no_sign_and_the_run_goes_on(tmp_path, monkeypatch, case):
    root = build_root(tmp_path)
    write(root / "proc/self/mountinfo", mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/")]) + F2FS_HEALTHY)
    if case != "no link":
        f2fs_sys(root, "7:11", "loop11", {"no file": None, "empty": "", "not hex": "4cz", "a folder": None}[case])
    if case == "a folder":
        (root / "sys/fs/f2fs/loop11/stat/cp_status").mkdir(parents=True)
    assert host.f2fs_stopped(root, "7:11", "/dev/loop11") is False
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    assert host.main([], root=root, run=fake_run(RUN_TABLE), interval=0, out=out, statvfs=lambda p: (10, 990, 1000)) == 0
    assert "readonly:" not in out.getvalue() and "disk_pct.srv_f2fs" in out.getvalue()


def test_an_off_limits_f2fs_with_the_flag_gets_its_finding_and_is_never_statted(tmp_path, monkeypatch):
    """The flag is a sysfs file, not the mount, so an off-limits f2fs (a pooled disk) is read too; its mount point never
    is, by stat() or by statvfs."""
    root = build_root(tmp_path)
    write(root / "proc/self/mountinfo", mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/")])
          + F2FS_SHUT_DOWN.replace("/srv/f2fs-b", "/srv/pool"))
    f2fs_sys(root, "7:12", "loop12", "4c")
    monkeypatch.setenv("HK_HOST", "hub")
    out, statted = io.StringIO(), []
    assert host.main([], root=root, run=fake_run(RUN_TABLE), interval=0, out=out,
                     statvfs=fails_for({}, (10, 990, 1000), statted), stat=fails_for({}, None, statted)) == 0
    assert statted == ["/"]    # the ext4's statvfs; neither call on the pooled mount
    assert ("fail [readonly:/srv/pool] /srv/pool (f2fs on /dev/loop12) is stopped though mounted read-write"
            in out.getvalue())
    assert "disk_pct.srv_pool" not in out.getvalue()    # off-limits: not measured


def test_an_xfs_whose_stat_answers_eio_is_shut_down_and_stays_measured():
    """A shut-down XFS's mount table line and statvfs stay a healthy one's; stat() of its mount point answers EIO
    (probed, for its bind too). stat() is asked once per filesystem, of the mount that names it, and only of an XFS."""
    ext4 = mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/")]) + KERNEL_STOPPED.splitlines(True)[-1]    # and ext4-sd
    mounts = host.read_mounts(XFS_DM + XFS_HEALTHY + F2FS_HEALTHY + ext4)
    calls = []
    j = host.judge_stopped(stops(mounts, stat=fails_for({"/srv/xfs-io": errno.EIO, "/srv/xfs-io-bind": errno.EIO},
                                                         calls=calls)))
    assert sorted(calls) == ["/srv/xfs", "/srv/xfs-io"]    # not the bind, the f2fs or the ext4s
    assert keys(j) == [("fail", "readonly:/srv/ext4-sd"), ("fail", "readonly:/srv/xfs-io")]
    assert j.findings[1].text == ("/srv/xfs-io (xfs on /dev/mapper/r81-xfs) is shut down though mounted read-write, so its "
                                  "writes fail. See the kernel log (journalctl -k)")
    assert "/srv/xfs-io" in host.disk_targets(mounts, GLOBS)    # still measured: statvfs answers


def test_an_off_limits_xfs_is_never_statted():
    """The off-limits rule is the user's: never stat()ed, so a shut-down XFS there is not seen."""
    calls = []
    mounts = host.read_mounts(XFS_HEALTHY.replace("/srv/xfs", "/srv/parity"))
    assert stops(mounts, stat=fails_for({"/srv/parity": errno.EIO}, calls=calls)) == {} and calls == []


def test_main_asks_the_real_stat_of_an_xfs_mount_point_under_the_root(tmp_path, monkeypatch):
    """With no stat= stand-in, main() asks os.stat for the mount point's path under the fixture root (real_stat): a folder
    that answers is no finding, and one whose os.stat answers EIO is shut down. The other tests hand in a stand-in."""
    root = build_root(tmp_path)
    write(root / "proc/self/mountinfo", mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/")]) + XFS_HEALTHY)
    (root / "srv/xfs").mkdir(parents=True)
    monkeypatch.setenv("HK_HOST", "hub")

    def card():
        out = io.StringIO()
        assert host.main([], root=root, run=fake_run(RUN_TABLE), interval=0, out=out, statvfs=lambda p: (10, 990, 1000)) == 0
        return out.getvalue()

    assert "readonly:" not in card() and "disk_pct.srv_xfs" in card()
    stat = os.stat

    def eio_for_the_mount_point(path, *args, **kwargs):
        if str(path) == str(root / "srv/xfs"):
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        return stat(path, *args, **kwargs)
    monkeypatch.setattr(host.os, "stat", eio_for_the_mount_point)
    assert "fail [readonly:/srv/xfs] /srv/xfs (xfs on /dev/loop9) is shut down though mounted read-write" in card()


@pytest.mark.parametrize("code", [errno.ENOENT, errno.EACCES, errno.ENOTCONN, errno.ENOTDIR])
def test_only_eio_from_stat_is_a_shut_down_xfs(code):
    mounts = host.read_mounts(XFS_HEALTHY)
    assert stops(mounts, stat=fails_for({"/srv/xfs": code})) == {}
    assert list(stops(mounts, stat=fails_for({"/srv/xfs": errno.EIO}))) == ["/srv/xfs"]


def test_a_sign_in_the_mount_table_wins_and_nothing_else_is_read(tmp_path, monkeypatch):
    """A filesystem `stop_of` reads keeps its word, and neither the sysfs link nor the flag file is read for it (an f2fs
    whose line says read-only, its flag set too: no os.readlink, no `read_text`); an XFS, whose line shows nothing, is
    read by its stat() alone."""
    f2fs_sys(tmp_path, "7:40", "loop40", "4c")
    f2fs = [o for t, o in STOPPED_PER_TYPE if t == "f2fs"][0]
    mounts = host.read_mounts("2500 3178 7:40 / /srv/f2fs-ro rw,relatime - f2fs /dev/loop40 %s\n" % f2fs + XFS_HEALTHY)
    read, calls = [], []
    readlink, read_text = os.readlink, host.read_text
    monkeypatch.setattr(host.os, "readlink", lambda p: read.append(p) or readlink(p))
    monkeypatch.setattr(host, "read_text", lambda p: read.append(p) or read_text(p))
    got = stops(mounts, root=tmp_path, stat=fails_for({"/srv/xfs": errno.EIO}, calls=calls))
    assert {t: how for t, (_, how) in got.items()} == {"/srv/f2fs-ro": "read-only", "/srv/xfs": "shut down"}
    assert read == [] and calls == ["/srv/xfs"]


# An ext4's recorded error count (R91). Real lines and counts from the R81 probe (a 7.0 kernel, 2026-11-23, loop and
# device-mapper devices in a throwaway container), each as the kernel printed it after the step beside it; the count is
# what /sys/fs/ext4/<name>/errors_count read then.
EXT4_CONTINUE = "3845 4314 7:13 / /srv/ext4 rw,relatime - ext4 /dev/loop13 rw\n"    # errors=continue: after
# trigger_fs_error 1 (and still writable), unmounted and mounted again 1, after e2fsck -fy 0 (probed); the line never
# changed. A 0 before the first error is not a probe row: it is what every ext4 read on the fleet showed on
# 2026-11-28 (one host's not read)
EXT4_REMOUNT_RO = "3846 4314 7:14 / /srv/ext4-ro rw,relatime - ext4 /dev/loop14 rw,errors=remount-ro,emergency_ro\n"    # 1
EXT4_SHUT_DOWN = "3847 4314 7:15 / /srv/ext4-sd rw,relatime - ext4 /dev/loop15 rw,shutdown\n"    # 0: a shutdown records none
EXT4_DM_ABORTED = "3848 4314 252:3 / /srv/ext4-io rw,relatime - ext4 /dev/mapper/r81-ext4 rw,emergency_ro\n"    # dm-3: 2
# the same dm ext4 before its journal abort, with errors recorded (as after a metadata error under errors=continue):
# built from the probe's line with `emergency_ro` taken out, from no run
EXT4_DM = EXT4_DM_ABORTED.replace(",emergency_ro", "")
SDA1 = mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/")])    # build_root's root ext4, its count 0


def card_run(root, monkeypatch, mounts_text, stat=None, statvfs=None):
    """One run of the card on `root` with `mounts_text` beside its root ext4: (exit, output, status lines)."""
    write(root / "proc/self/mountinfo", SDA1 + mounts_text)
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    rc = host.main([], root=root, run=fake_run(RUN_TABLE), interval=0, out=out, stat=stat or answers,
                   statvfs=statvfs or (lambda p: (10, 990, 1000)))
    return rc, out.getvalue(), parse_output(out.getvalue())["status"][0].splitlines()


@pytest.mark.parametrize("count, words", [("1", "1 error"), ("3", "3 errors")])
def test_an_ext4_that_has_recorded_errors_is_a_warn_naming_its_count(tmp_path, monkeypatch, count, words):
    """The probe's ext4 under errors=continue after an error: its mount table line and every read of it stay a healthy
    one's, and it stays writable; only its count says it has errors and wants a fsck. A warn, on the card too."""
    root = build_root(tmp_path)
    ext4_sys(root, "7:13", "loop13", count)
    rc, text, status = card_run(root, monkeypatch, EXT4_CONTINUE)
    assert rc == 0
    assert [l for l in status if "fserrors:" in l] == [
        "warn [fserrors:/srv/ext4] /srv/ext4 (ext4 on /dev/loop13) has recorded %s since its last check (fsck), so it "
        "needs a fsck. See the kernel log (journalctl -k)" % words]
    assert "disks {{warn:/srv/ext4 %s}}" % words in drawn(text)
    assert "disk_pct.srv_ext4" in text    # still measured


@pytest.mark.parametrize("line, dev, name, link", [
    (EXT4_DM, "252:3", "dm-3", None),    # a dm device: its kernel name is not the one the mount table gives
    (EXT4_CONTINUE.replace("7:13", "8:2").replace("/dev/loop13", "/dev/sda2"), "8:2", "sda2",
     "../../devices/pci0000:00/0000:00:12.0/ata1/host0/target0:0:0/0:0:0:0/block/sda/sda2"),    # a partition
])
def test_the_count_is_read_under_the_name_the_device_link_gives(tmp_path, line, dev, name, link):
    """The folder is named by the kernel's name for the device (the superblock's s_id: dm-3 for the probe's
    /dev/mapper/r81-ext4), found as R81's f2fs flag is (`block_name`); a file under the mapper name, or under the
    major:minor, is not this filesystem's."""
    ext4_sys(tmp_path, dev, name, "2", link)
    write(tmp_path / "sys/fs/ext4/r81-ext4/errors_count", "0\n")
    write(tmp_path / "sys/fs/ext4" / dev / "errors_count", "0\n")
    mounts = host.read_mounts(line)
    recorded, unknown = host.fs_errors(mounts, GLOBS, tmp_path)
    assert {t: n for t, (_, n) in recorded.items()} == {mounts[0].target: 2} and unknown == []
    assert host.ext4_errors(tmp_path, mounts[0]) == 2


def test_an_ext4_whose_count_is_0_gets_no_finding(tmp_path, monkeypatch):
    """0 is a filesystem with no error since its last check: the probe's ext4 after its e2fsck -fy (probed), and an ext4
    with none recorded since its last check (the fleet's read, 2026-11-28; the probe's table has no row of its own for that). No finding and no
    `unknown` line."""
    root = build_root(tmp_path)
    ext4_sys(root, "7:13", "loop13", "0")
    rc, text, status = card_run(root, monkeypatch, EXT4_CONTINUE)
    assert rc == 0 and "fserrors:" not in text
    assert "disks {{ok:ok}} (2)" in text
    assert host.fs_errors(host.read_mounts(EXT4_CONTINUE), GLOBS, root) == ({}, [])    # read, and 0: not unknown


def test_a_stopped_filesystem_with_recorded_errors_gets_both_findings(tmp_path, monkeypatch):
    """The two findings say two things, so a filesystem gets both: `readonly:` that it stopped, `fserrors:` that it has
    recorded errors and wants a fsck. The probe's ext4 stopped under errors=remount-ro (count 1) and the dm one stopped
    by a journal abort (count 2) get both; the one shut down by hand recorded no error (0) and gets its `readonly:`
    alone."""
    root = build_root(tmp_path)
    ext4_sys(root, "7:14", "loop14", "1")
    ext4_sys(root, "7:15", "loop15", "0")
    ext4_sys(root, "252:3", "dm-3", "2")
    rc, text, status = card_run(root, monkeypatch, EXT4_REMOUNT_RO + EXT4_SHUT_DOWN + EXT4_DM_ABORTED)
    assert rc == 0
    assert [l.split("]")[0] for l in status if "[readonly:" in l or "fserrors:" in l] == [
        "fail [readonly:/srv/ext4-io", "fail [readonly:/srv/ext4-ro", "fail [readonly:/srv/ext4-sd",
        "warn [fserrors:/srv/ext4-io", "warn [fserrors:/srv/ext4-ro"]
    assert ("disks {{fail:/srv/ext4-io read-only}}, {{fail:/srv/ext4-ro read-only}}, {{fail:/srv/ext4-sd shut down}}"
            in drawn(text))    # red first: the amber errors come after the three stops


def test_through_the_engine_neither_finding_closes_the_other(tmp_path, monkeypatch):
    """An ext4 under errors=continue records errors (an `fserrors:` warn opens), then stops (the probe's dm ext4 line: a
    journal abort adds `emergency_ro`; the probe read 2 after it, and that the count was already 2 before is built
    here, not probed): its `readonly:` fail opens and pushes, and the warn stays open, the same finding, no miss
    counted. The stop ends with no fsck (mounted again: the line is a healthy one's, the count stays, as the probe read
    1 after a remount): the fail closes and the warn stays. A full fsck sets the count to 0: the warn closes. A rule that left the
    warn out while `readonly:` was raised closed it after DEBOUNCE_RUNS runs (the digest listed it as cleared, errors
    still recorded) and opened it again as a new finding after the stop."""
    from test_hk_engine import DEBOUNCE_RUNS, feed, kinds, make_engine, wait
    (tmp_path / "engine").mkdir()
    engine = make_engine(tmp_path / "engine")
    (tmp_path / "root").mkdir()
    root = build_root(tmp_path / "root")
    ext4_sys(root, "252:3", "dm-3", "2")
    quiet = {**RUN_TABLE, ("systemctl", "list-units"): (0, "", "")}
    monkeypatch.setenv("HK_HOST", "vps")
    finding = lambda key: engine.store.open_finding("host", "vps", key + ":/srv/ext4-io")

    def run(line, count):
        """One run of the card with the dm ext4's `line` and its count, applied: its exit."""
        write(root / "proc/self/mountinfo", SDA1 + line)
        write(root / "sys/fs/ext4/dm-3/errors_count", count)
        out = io.StringIO()
        rc = host.main([], root=root, run=fake_run(quiet), interval=0, out=out, stat=answers,
                       statvfs=lambda p: (10, 990, 1000))
        feed(engine, "host", "vps", [], extra=out.getvalue(), exit=rc)
        return rc

    try:
        assert run(EXT4_DM, "2\n") == 0
        warn = finding("fserrors")
        assert warn["level"] == "warn"
        for _ in range(DEBOUNCE_RUNS + 1):
            assert run(EXT4_DM_ABORTED, "2\n") == 0
            assert finding("fserrors")["id"] == warn["id"] and finding("fserrors")["missing_streak"] == 0
        wait(engine)
        assert finding("readonly")["level"] == "fail" and kinds(engine) == ["fail"]
        for _ in range(DEBOUNCE_RUNS):
            assert run(EXT4_DM, "2\n") == 0
        assert finding("readonly") is None and finding("fserrors")["id"] == warn["id"]
        for _ in range(DEBOUNCE_RUNS):
            assert run(EXT4_DM, "0\n") == 0
        assert finding("fserrors") is None
    finally:
        engine.close()
        engine.store.close()


# The shape of a real read-only ext4 line (a 6.12 kernel, read 2026-11-28; its mount point and its count are made up): mounted `ro`, so
# the card doesn't list it, but its count is the filesystem's own record and is read all the same
EXT4_READ_ONLY = ("57 23 179:2 / /srv/rodata ro,nosuid,nodev,noexec,relatime shared:93 - ext4 /dev/mmcblk0p2 "
                  "ro,errors=remount-ro\n")
MMCBLK0P2_LINK = "../../devices/platform/emmc2bus/fe340000.mmc/mmc_host/mmc0/mmc0:aaaa/block/mmcblk0/mmcblk0p2"


def test_a_read_only_ext4_has_its_count_read_and_named_on_the_disks_line(tmp_path, monkeypatch):
    """A read-only ext4 is not measured, but a count over 0 is its finding all the same (the user's words: one sysfs
    read per ext4) and is on the disks line, so the card never says `disks ok` beside an open disk warn; nothing under
    the mount is touched, and its other mount, a read-only bind at a shorter path, makes no second finding: named by
    the same rule as a bind of a listed one."""
    root = build_root(tmp_path)
    ext4_sys(root, "179:2", "mmcblk0p2", "2", MMCBLK0P2_LINK)
    bind = EXT4_READ_ONLY.replace("57 23 179:2 / /srv/rodata", "58 23 179:2 /sub /srv/ro")
    statted = []
    rc, text, status = card_run(root, monkeypatch, bind + EXT4_READ_ONLY, stat=fails_for({}, None, statted),
                                statvfs=fails_for({}, (10, 990, 1000), statted))
    assert rc == 0 and statted == ["/"]    # the root's statvfs; nothing on the read-only one
    assert [l for l in status if "fserrors:" in l] == [
        "warn [fserrors:/srv/rodata] /srv/rodata (ext4 on /dev/mmcblk0p2) has recorded 2 errors since its last check "
        "(fsck), so it needs a fsck. See the kernel log (journalctl -k)"]
    assert "disks {{warn:/srv/rodata 2 errors}}" in drawn(text) and "disks {{ok" not in text
    assert "disk_pct.srv_rodata" not in text    # named, not measured


def test_a_host_whose_only_ext4_is_read_only_still_has_its_errors_on_the_disks_line(tmp_path, monkeypatch):
    """With an NVMe and an SSD on the card and no filesystem measured, the disks entry would be left out for the NVMe's
    and the SSD's; an ext4 with recorded errors, here a read-only one, still has to be on it."""
    root = build_root(tmp_path)    # an NVMe and an SSD
    write(root / "proc/self/mountinfo", EXT4_READ_ONLY)
    ext4_sys(root, "179:2", "mmcblk0p2", "2", MMCBLK0P2_LINK)
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    assert host.main([], root=root, run=fake_run(RUN_TABLE), interval=0, out=out) == 0
    assert "disks {{warn:/srv/rodata 2 errors}} · NVMe {{ok:ok}} (1) · SSD" in out.getvalue()


def test_the_disks_line_names_recorded_errors_before_the_fullest_in_their_colour():
    """Red comes first; within amber an unread one comes before the ones with recorded errors, and they before the
    fullest; the errors are among the three the line shows however many fill rows there are."""
    m = host.read_mounts(EXT4_CONTINUE)[0]
    usage = {"/a": (91, 100), "/b": (92, 100), "/c": (93, 100)}
    errors = {"/srv/y": (m, 1), "/srv/x": (m, 3)}
    assert host.disk_summary(usage, {}, {}, {}, errors) == (
        "{{warn:/srv/x 3 errors}}, {{warn:/srv/y 1 error}}, {{warn:/c 93%}}")    # a mount point order, then the fullest
    assert host.disk_summary({"/full": (99, 100), **usage}, {}, {}, {}, errors) == (
        "{{fail:/full 99%}}, {{warn:/srv/x 3 errors}}, {{warn:/srv/y 1 error}}")    # red first, a fill one too
    unread = {"/a": host.Unread(m, "warn", host.Words("not read", "x", "y"), ())}
    assert host.disk_summary({"/c": (93, 100)}, {}, {}, unread, errors) == (
        "{{warn:/a not read}}, {{warn:/srv/x 3 errors}}, {{warn:/srv/y 1 error}}")    # an unread one before the errors


def test_a_writable_filesystem_keeps_its_disks_name_beside_a_read_only_bind(tmp_path, monkeypatch):
    """A read-only bind at a shorter path doesn't rename a filesystem the card lists: its finding is named by the mount
    its fill finding takes, and the disks line names it."""
    root = build_root(tmp_path)
    ext4_sys(root, "7:13", "loop13", "1")
    lines = EXT4_CONTINUE.replace("3845 4314 7:13 / /srv/ext4 rw,", "3846 4314 7:13 / /srv/e ro,") + EXT4_CONTINUE
    rc, text, status = card_run(root, monkeypatch, lines)
    assert rc == 0
    assert [l.split("]")[0] for l in status if "fserrors:" in l] == ["warn [fserrors:/srv/ext4"]
    assert "disks {{warn:/srv/ext4 1 error}}" in drawn(text)


def test_an_off_limits_filesystem_keeps_its_name_beside_a_read_only_mount_at_an_ordinary_path(tmp_path, monkeypatch):
    """The card lists a filesystem by its writable mount even at an off-limits path (never asked, but the name its
    `readonly:` finding takes); a read-only mount of it at an ordinary path, which the card leaves out, doesn't rename
    its errors finding. A rank that put off-limits before "left out" would name it by the read-only mount."""
    root = build_root(tmp_path)
    ext4_sys(root, "7:13", "loop13", "1")
    lines = EXT4_CONTINUE.replace("/srv/ext4", "/srv/pool") + EXT4_CONTINUE.replace(
        "3845 4314 7:13 / /srv/ext4 rw,", "3846 4314 7:13 / /srv/e ro,")
    mounts = host.read_mounts(lines)
    assert [m.target for m in host.filesystems(mounts, GLOBS).values()] == ["/srv/pool"]    # the card's own name for it
    rc, text, status = card_run(root, monkeypatch, lines)
    assert rc == 0
    assert [l.split("]")[0] for l in status if "fserrors:" in l] == ["warn [fserrors:/srv/pool"]
    assert "disks {{warn:/srv/pool 1 error}}" in drawn(text)


UNREADABLE = ["no folder", "no file", "a folder", "empty", "not a number", "negative", "hex", "underscore", "unicode digit",
              "two lines"]


def unreadable(root, case):
    """A count `ext4_errors` can't read, for the probe's ext4 (7:13, loop13)."""
    if case == "no folder":    # its disk gone with its link, and mounted from a name that is not the kernel's
        return
    ext4_sys(root, "7:13", "loop13", None)
    count = root / "sys/fs/ext4/loop13/errors_count"
    if case == "no file":
        count.parent.mkdir(parents=True)
    elif case == "a folder":
        count.mkdir(parents=True)
    else:
        write(count, {"empty": "", "not a number": "3x\n", "negative": "-1\n", "hex": "0x3\n", "underscore": "1_0\n",
                      "unicode digit": "٣\n", "two lines": "3\n4\n"}[case])


@pytest.mark.parametrize("case", UNREADABLE)
def test_a_count_that_cannot_be_read_is_an_unknown_line_and_no_finding(tmp_path, monkeypatch, case):
    """A check that could not look says so for its key (`unknown [fserrors:<mount>]`), which holds an open finding of
    that key and opens none (R83's rule), never "no sign", which would close one. The rest of the run is whole."""
    root = build_root(tmp_path)
    unreadable(root, case)
    line = EXT4_CONTINUE.replace("/dev/loop13", "/dev/root") if case == "no folder" else EXT4_CONTINUE
    rc, text, status = card_run(root, monkeypatch, line)
    assert rc == 0
    assert [l for l in status if "fserrors:" in l] == [
        "unknown [fserrors:/srv/ext4] /srv/ext4: its error count (errors_count) could not be read"]
    assert "disks {{ok:ok}} (2)" in text and "disk_pct.srv_ext4" in text


def test_through_the_engine_an_open_errors_finding_holds_while_its_count_cannot_be_read(tmp_path, monkeypatch):
    """The card's real output applied by the engine as housekeepd applies a run: an open `fserrors:` warn stays open,
    no miss counted, over more than DEBOUNCE_RUNS runs that could not read the count, and closes as any finding does
    once the count reads 0 (a full fsck). A warn opens no case and pushes nothing."""
    from test_hk_engine import DEBOUNCE_RUNS, feed, kinds, make_engine, wait
    (tmp_path / "engine").mkdir()
    engine = make_engine(tmp_path / "engine")
    root = data_root(tmp_path)
    count = root / "sys/fs/ext4/sdc1/errors_count"
    quiet = {**RUN_TABLE, ("systemctl", "list-units"): (0, "", "")}
    monkeypatch.setenv("HK_HOST", "vps")
    row = lambda: engine.store.open_finding("host", "vps", "fserrors:/srv/data")

    def run(text):
        """One run of the card with the count reading `text` (None: no file), applied: its exit."""
        if text is None:
            count.unlink()
        else:
            write(count, text)
        out = io.StringIO()
        rc = host.main([], root=root, run=fake_run(quiet), interval=0, out=out, statvfs=lambda p: (10, 990, 1000))
        feed(engine, "host", "vps", [], extra=out.getvalue(), exit=rc)
        return rc

    try:
        for _ in range(2):
            assert run("2\n") == 0
        wait(engine)
        assert row()["level"] == "warn" and row()["case_id"] is None and kinds(engine) == []
        for text in [None, "", "2x\n"] * DEBOUNCE_RUNS:
            assert run(text) == 0
            assert row() is not None and row()["missing_streak"] == 0
        assert row()["text"].startswith("/srv/data (ext4 on /dev/sdc1) has recorded 2 errors")
        for _ in range(DEBOUNCE_RUNS):
            assert row() is not None
            assert run("0\n") == 0
        assert row() is None and kinds(engine) == []
    finally:
        engine.close()
        engine.store.close()


@pytest.mark.parametrize("fstype", ["xfs", "f2fs", "btrfs", "vfat", "ext2"])
def test_no_other_type_is_read_under_sys_fs_ext4(tmp_path, monkeypatch, fstype):
    """Only an ext4 and an ext3 (see the next test) have their count read: no other type, ext2 included (which the ext2
    driver serves where it is built, and it has no folder under /sys/fs/ext4: an unknown line on every run), looks
    under /sys/fs/ext4, even with a folder and a count under its device's name."""
    root = build_root(tmp_path)
    ext4_sys(root, "7:13", "loop13", "3")
    read, readlink = [], os.readlink
    read_text = host.read_text
    monkeypatch.setattr(host.os, "readlink", lambda p: read.append(str(p)) or readlink(p))
    monkeypatch.setattr(host, "read_text", lambda p: read.append(str(p)) or read_text(p))
    rc, text, status = card_run(root, monkeypatch, EXT4_CONTINUE.replace("- ext4 ", "- %s " % fstype))
    assert rc == 0 and "fserrors:" not in text and "/srv/ext4" in host.disk_targets(
        host.read_mounts(EXT4_CONTINUE.replace("- ext4 ", "- %s " % fstype)), GLOBS)
    assert [p for p in read if "sys/fs/ext4" in p] == [str(root / "sys/fs/ext4/sda1/errors_count")]    # the root's
    assert str(root / "sys/dev/block/7:13") not in read or fstype == "f2fs"    # an f2fs reads its own flag through it


def test_an_ext3_has_its_count_read_as_an_ext4_has(tmp_path, monkeypatch):
    """The ext4 driver serves ext3 on every kernel tree of the fleet (fs/ext4/super.c, ext3_fs_type, built whatever the
    config), and keeps its count in the same file, /sys/fs/ext4/<name>/errors_count: an ext3 with a count over 0 gets the
    same warn, naming its type. Where a kernel served it by a separate ext3 driver the folder is not there, and the
    line is the unknown one."""
    root = build_root(tmp_path)
    ext4_sys(root, "7:13", "loop13", "2")
    ext3 = EXT4_CONTINUE.replace("- ext4 ", "- ext3 ")
    rc, text, status = card_run(root, monkeypatch, ext3)
    assert rc == 0
    assert [l for l in status if "fserrors:" in l] == [
        "warn [fserrors:/srv/ext4] /srv/ext4 (ext3 on /dev/loop13) has recorded 2 errors since its last check (fsck), so "
        "it needs a fsck. See the kernel log (journalctl -k)"]
    assert "disks {{warn:/srv/ext4 2 errors}}" in drawn(text)
    assert host.fs_errors(host.read_mounts(ext3), GLOBS, tmp_path / "no-sysfs") == ({}, ["/srv/ext4"])


def test_an_off_limits_ext4_has_its_count_read_and_is_never_touched(tmp_path, monkeypatch):
    """The count is a sysfs file, not the mount, so an off-limits ext4 (a pooled disk) has it read and gets its
    finding; its mount point is never asked, by stat() or by statvfs, and it is not measured."""
    root = build_root(tmp_path)
    ext4_sys(root, "7:13", "loop13", "2")
    statted = []
    rc, text, status = card_run(root, monkeypatch, EXT4_CONTINUE.replace("/srv/ext4", "/srv/pool"),
                                stat=fails_for({}, None, statted), statvfs=fails_for({}, (10, 990, 1000), statted))
    assert rc == 0 and statted == ["/"]    # the root's statvfs; nothing on the pooled mount
    assert [l.split("]")[0] for l in status if "fserrors:" in l] == ["warn [fserrors:/srv/pool"]
    assert "disk_pct.srv_pool" not in text


def test_an_ext4_mounted_at_several_places_is_one_finding_named_as_its_disk(tmp_path, monkeypatch):
    """A bind of a subdirectory at a shorter path, a mount at an off-limits path and the mount of the whole tree are the
    same filesystem: one finding, named by the mount of its whole tree (as its fill finding is, `filesystems`), and its
    count read once. The ranking's off-limits rung is decided by
    `test_a_filesystem_at_an_off_limits_and_an_ordinary_path_is_named_by_the_ordinary_one`."""
    root = build_root(tmp_path)
    ext4_sys(root, "7:13", "loop13", "1")
    lines = (EXT4_CONTINUE.replace("3845 4314 7:13 / /srv/ext4", "3846 4314 7:13 /d /srv/e")
             + EXT4_CONTINUE.replace("/srv/ext4", "/srv/pool") + EXT4_CONTINUE)
    read, read_text = [], host.read_text
    monkeypatch.setattr(host, "read_text", lambda p: read.append(str(p)) or read_text(p))
    rc, text, status = card_run(root, monkeypatch, lines)
    assert rc == 0
    assert [l.split("]")[0] for l in status if "fserrors:" in l] == ["warn [fserrors:/srv/ext4"]
    assert host.disk_targets(host.read_mounts(lines), GLOBS) == ["/srv/ext4"]
    assert read.count(str(root / "sys/fs/ext4/loop13/errors_count")) == 1


NOT_CONNECTED = ("/srv/fuse (fuse on /srv/fuse-src) is not connected: what serves it has stopped or was cut off, so "
                 "nothing on it can be read or written (Transport endpoint is not connected)")
NO_ANSWER = ("/srv/fuse (fuse on /srv/fuse-src) does not answer: a read of its fill (statvfs) got no answer in 20 s, so "
             "its fill is not known and what uses it may hang")


def unread_of(statvfs, mounts_text=FUSE):
    unread, sizes, inodes = {}, {}, {}
    mounts = host.read_mounts(mounts_text)
    usage = host.collect_disks(mounts, statvfs, GLOBS, sizes, inodes, unread)
    return usage, unread, sizes, inodes, mounts


def test_a_mount_whose_statvfs_answers_enotconn_is_not_connected(tmp_path, monkeypatch):
    """A FUSE filesystem whose daemon was killed answers ENOTCONN to statvfs and stat(), its mount table line unchanged
    (probed): it left the card without a word (before R81), and its fill finding closed (before R83). It is a fail
    `unread:` finding that says the connection is gone, and its fill keys are unknown."""
    usage, unread, sizes, inodes, mounts = unread_of(fails_for({"/srv/fuse": errno.ENOTCONN}))
    assert usage == {} and sizes == {} and inodes == {}
    assert unread == {"/srv/fuse": host.Unread(mounts[0], "fail", host.Words(
        "not connected", NOT_CONNECTED, "/srv/fuse is not connected"), ("disk:/srv/fuse", "inodes:/srv/fuse"))}
    assert [(f.level, f.key, f.text) for f in host.judge_unread(unread).findings] == [
        ("fail", "unread:/srv/fuse", NOT_CONNECTED)]
    root = build_root(tmp_path)
    write(root / "proc/self/mountinfo", mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/")]) + FUSE)
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    assert host.main(["--detail"], root=root, run=fake_run(RUN_TABLE), interval=0, out=out,
                     statvfs=fails_for({"/srv/fuse": errno.ENOTCONN}, (10, 990, 1000, 5, 100))) == 0
    text = out.getvalue()
    status = parse_output(text)["status"][0].splitlines()
    assert "fail [unread:/srv/fuse] " + NOT_CONNECTED in status
    assert "unknown [disk:/srv/fuse] /srv/fuse is not connected" in status
    assert "unknown [inodes:/srv/fuse] /srv/fuse is not connected" in status
    assert "disks {{fail:/srv/fuse not connected}}" in text
    metrics = dict(l.split() for l in parse_output(text)["metrics"][0].splitlines())
    assert [m for m in metrics if "srv_fuse" in m] == ["disk_gap.srv_fuse"]    # no fill metric, only its gap's
    assert "| /srv/fuse |" not in text    # no row in the detail table


def test_a_read_in_flight_when_the_connection_goes_is_not_connected_too():
    """A read in flight when a FUSE connection is cut answers ECONNABORTED (v7.0.14 fs/fuse/dev.c, fuse_abort_conn and
    fuse_dev_end_requests), every read after it ENOTCONN: the same fail, in the errno's own words, so the case doesn't
    turn amber for one run and open again."""
    _, unread, _, _, _ = unread_of(fails_for({"/srv/fuse": errno.ECONNABORTED}))
    u = unread["/srv/fuse"]
    assert (u.level, u.words.card, u.words.unknown) == ("fail", "not connected", "/srv/fuse is not connected")
    assert u.words.finding.endswith("so nothing on it can be read or written (%s)" % os.strerror(errno.ECONNABORTED))


@pytest.mark.parametrize("code", [errno.EIO, errno.ENOSYS, errno.ENOENT, errno.EACCES])
def test_any_other_statvfs_error_is_a_mount_that_could_not_be_read(code):
    """Any other errno from statvfs is a warn that says only what was seen (before R83 the mount was left out without a
    word and its fill finding closed). Only ENOTCONN and ECONNABORTED are the kernel's own words for "the connection to
    what serves this mount is gone"; a FUSE daemon passes its own errors through (probed: EIO, ENOSYS, EACCES)."""
    usage, unread, _, _, mounts = unread_of(fails_for({"/srv/fuse": code}))
    said = os.strerror(code)
    assert usage == {} and unread == {"/srv/fuse": host.Unread(mounts[0], "warn", host.Words(
        "not read", "/srv/fuse (fuse on /srv/fuse-src) could not be read: its fill (statvfs) answers %s, so its fill is "
        "not known" % said, "/srv/fuse answers %s" % said), ("disk:/srv/fuse", "inodes:/srv/fuse"))}
    assert keys(host.judge_unread(unread)) == [("warn", "unread:/srv/fuse")]


NO_SIZE = ("/srv/fuse (fuse on /srv/fuse-src) could not be measured: its fill (statvfs) answers 0 bytes used and 0 "
           "available, so its fill is not known")
ZEROS = "/srv/fuse answers 0 bytes used and 0 available"
ZERO_FILLS = [    # fill asks' answers of 0 bytes used and 0 available
    "ok 0 0 0 0 0 0\n",    # a mergerfs pool none of whose branches answers (probed, 2.42.0: f_frsize 0 too)
    "ok 4096 0 0 0 0 0\n",    # the same zeros with a block size
    # a size, all of it free and none available (probed: a pool with statfs-ignore=nc and every branch tagged NC)
    "ok 4096 15360 15360 0 23704074 23704071\n",
]


@pytest.mark.parametrize("ok", ZERO_FILLS)
def test_a_mount_whose_fill_answers_0_used_and_0_available_is_a_warn_that_leaves_its_keys_unknown(ok):
    """R89: a fill read that answers 0 bytes used and 0 available has no fill to measure. Before R89 it was dropped
    without a word, so the mount's open `disk:` and `inodes:` findings closed as resolved though nothing was read. It is
    an `unread:` warn in words that say what was read, with its fill keys unknown, and no fill, size or inode count
    (even where the answer has an inode table). It answered, so it is not a hang (an XFS's stat() is asked as usual)."""
    usage, unread, sizes, inodes, mounts = unread_of(lambda p: host.fill(*(int(w) for w in ok.split()[1:])))
    assert usage == {} and sizes == {} and inodes == {}
    assert unread == {"/srv/fuse": host.Unread(mounts[0], "warn", host.Words("0 used 0 free", NO_SIZE, ZEROS),
                                               ("disk:/srv/fuse", "inodes:/srv/fuse"))}
    assert [(f.level, f.key, f.text) for f in host.judge_unread(unread).findings] == [
        ("warn", "unread:/srv/fuse", NO_SIZE)]


@pytest.mark.parametrize("ok", ZERO_FILLS)
def test_a_mount_whose_fill_answers_0_used_and_0_available_is_named_on_the_card_and_in_its_gap_metric(
        tmp_path, monkeypatch, ok):
    """The same through the card's real wiring (`real_statvfs`, `ask_fill`): a whole run (exit 0), the warn and its two
    `unknown` lines, the disks line naming the mount in amber, its `disk_gap` metric and no fill metric, no detail row;
    the other mounts measured as before."""
    root = build_root(tmp_path)
    (root / "srv/fuse").mkdir(parents=True)
    write(root / "proc/self/mountinfo", mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/")]) + FUSE)
    monkeypatch.setenv("HK_HOST", "hub")
    paths, inner = {str(root / "srv/fuse"): (0, ok, ""), str(root): fill_of(50)}, fake_run(RUN_TABLE)    # "/" at 50%
    out = io.StringIO()
    assert host.main(["--detail"], root=root, run=lambda argv, timeout=10: (
        paths[argv[5]] if is_ask(argv) and argv[5] in paths else inner(argv, timeout)), interval=0, out=out) == 0
    text = out.getvalue()
    status = parse_output(text)["status"][0].splitlines()
    assert "warn [unread:/srv/fuse] " + NO_SIZE in status
    assert [l for l in status if l.startswith("unknown")] == ["unknown [disk:/srv/fuse] " + ZEROS,
                                                              "unknown [inodes:/srv/fuse] " + ZEROS]
    assert "disks {{warn:/srv/fuse 0 used 0 free}}" in text
    metrics = dict(l.split() for l in parse_output(text)["metrics"][0].splitlines())
    assert [m for m in metrics if "srv_fuse" in m] == ["disk_gap.srv_fuse"] and "disk_pct.root" in metrics
    assert "| /srv/fuse |" not in text and "| / |" in text


def test_only_an_answer_with_no_bytes_used_and_none_available_is_not_measured():
    """An answer with some bytes used or some available is a fill, measured and judged as always: an empty filesystem
    (nothing used, all of it available) at 0%, a full one (all used, none available) at 100%, each with the filesystem's
    own size (2000, not used + available) as df's Size."""
    for answer, usage in (((0, 1000, 2000, 1, 100), (0, 1000)), ((1000, 0, 2000, 1, 100), (1000, 1000))):
        got, unread, sizes, inodes, _ = unread_of(lambda p: answer)
        assert got == {"/srv/fuse": usage} and unread == {} and sizes == {"/srv/fuse": 2000}
        assert inodes == {"/srv/fuse": (1, 100)}
    got, unread, sizes, inodes, _ = unread_of(lambda p: (0, 0, 1000, 1, 100))
    assert got == sizes == inodes == {} and list(unread) == ["/srv/fuse"]


def fuse_line(opts, fstype="fuse.rclone", target="/srv/user-fuse", dev="0:260"):
    """A FUSE mount's mountinfo line whose filesystem's options are `opts`, as the kernel prints them."""
    return "3900 4314 %s / %s rw,nosuid,nodev,relatime - %s remote: %s\n" % (dev, target, fstype, opts)


@pytest.mark.parametrize("fstype", ["fuse", "fuseblk", "fuse.rclone"])
@pytest.mark.parametrize("opts", ["rw,user_id=1000,group_id=1000", "rw,user_id=0,group_id=1000",
                                  "rw,user_id=1000,group_id=0,default_permissions"])
def test_another_users_fuse_mount_without_allow_other_is_not_measured_and_never_asked(tmp_path, monkeypatch, fstype,
                                                                                    opts):
    """R89: the kernel lets into a FUSE mount made without allow_other only a caller whose uids are all its user_id and
    whose gids are all its group_id (root is no exception, unless the fuse module's allow_sys_admin_access is set), and
    answers anyone else's statvfs with every count 0, as a success (v7.0.14 fs/fuse/inode.c fuse_statfs, fs/fuse/dir.c
    fuse_allow_current_process). Such a mount is another user's (or group's) own, so it is not measured, as SKIP_FS's
    types are not: no child asks it, so it gets no finding, no line and no metric, as before R89 (then its zeros were
    dropped)."""
    monkeypatch.setattr(host, "own_ids", lambda: ({0}, {0}), raising=False)    # on master it fails at the behaviour, not at the name
    rows = mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/")]) + fuse_line(opts, fstype)
    assert host.disk_targets(host.read_mounts(rows), GLOBS) == ["/"]
    root = build_root(tmp_path)
    (root / "srv/user-fuse").mkdir(parents=True)
    write(root / "proc/self/mountinfo", rows)
    monkeypatch.setenv("HK_HOST", "hub")
    asked, inner = [], fake_run(RUN_TABLE)

    def run(argv, timeout=10):
        if is_ask(argv):
            asked.append(argv[5])
            return 0, "ok 1 1000 500 500 100 50\n", ""
        return inner(argv, timeout)
    out = io.StringIO()
    assert host.main(["--detail"], root=root, run=run, interval=0, out=out) == 0
    assert asked == [str(root)] and "user-fuse" not in out.getvalue() and "user_fuse" not in out.getvalue()


@pytest.mark.parametrize("opts, ids", [
    ("rw,user_id=1000,group_id=1000,allow_other", ({0}, {0})),    # let in by allow_other
    ("rw,user_id=1000,group_id=1000,default_permissions,allow_other", ({1000}, {1000})),
    ("rw,user_id=1000,group_id=1000", ({1000}, {1000})),    # the card's own, real and effective
    ("rw,user_id=0,group_id=0", ({0}, {0})),    # root's own, read by root
    ("rw", ({0}, {0})),    # no ids named (the kernel always prints both): read as the card's own
])
def test_a_fuse_mount_the_card_is_let_into_that_answers_0_used_and_0_available_is_the_warn(tmp_path, monkeypatch,
                                                                                        opts, ids):
    """A FUSE mount with allow_other, or the card's own, is measured as before R89, and its 0/0 answer is the warn."""
    monkeypatch.setattr(host, "own_ids", lambda: ids, raising=False)    # on master it fails at the behaviour, not at the name
    rows = mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/")]) + fuse_line(opts)
    assert host.disk_targets(host.read_mounts(rows), GLOBS) == ["/", "/srv/user-fuse"]
    _, unread, _, _, _ = unread_of(lambda p: (0, 0, 0, 0, 0) if p == "/srv/user-fuse" else (10, 990, 1000), rows)
    assert [(m, u.level, u.words.card) for m, u in unread.items()] == [("/srv/user-fuse", "warn", "0 used 0 free")]


def test_the_card_is_let_into_a_fuse_mount_only_with_every_id_its_own_as_the_kernel_checks():
    """The kernel checks the caller's real, effective and saved uids and gids; the child that asks a fill is an exec of
    the tool's interpreter, whose saved ids are its effective ones. So a tool whose real and effective uid differ is let
    into no FUSE mount without allow_other, and a virtiofs mount (a type of its own, which the kernel checks as
    allow_other) is measured whatever the ids."""
    own = host.read_mounts(fuse_line("rw,user_id=0,group_id=0", "fuse"))[0]
    assert not host.anothers_fuse(own, ({0}, {0}))
    assert host.anothers_fuse(own, ({0, 1000}, {0})) and host.anothers_fuse(own, ({0}, {0, 1000}))
    virtiofs = host.read_mounts("3901 4314 0:261 / /srv/share rw,relatime - virtiofs share rw\n")[0]
    assert not host.anothers_fuse(virtiofs, ({1000}, {1000}))


def test_own_ids_are_the_real_and_effective_ids(monkeypatch):
    for name, value in (("getuid", 1000), ("geteuid", 0), ("getgid", 1001), ("getegid", 1001)):
        monkeypatch.setattr(host.os, name, lambda value=value: value)
    assert host.own_ids() == ({1000, 0}, {1001})


def test_a_mount_that_does_not_answer_keeps_the_card_running_and_names_it(tmp_path, monkeypatch):
    """The ask gets no answer (run_cmd's 124, returned at once here). The run exits 0, the mount is a fail with the
    no-answer sentence and its fill keys are unknown, every other mount is measured and judged, and the disks line names
    it in red. (Before R83 a daemon that never answered hung the run until the runner's timeout, and nothing on the card
    updated: probed in the design check, 2026-11-23; this test pins the no-answer path, not the hang.)"""
    root = build_root(tmp_path)
    (root / "srv/fuse").mkdir(parents=True)
    (root / "data").mkdir()
    write(root / "proc/self/mountinfo", mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/"),
                                                   ("/dev/sdc1", "/data", "ext4", "rw", "8:33", "/")]) + FUSE)
    ext4_sys(root, "8:33", "sdc1", "0", "../../devices/pci0000:00/0000:00:12.0/ata3/host2/target2:0:0/2:0:0:0/block/sdc/sdc1")
    hung = str(root / "srv/fuse")
    inner, asked = fake_run(RUN_TABLE), []

    def run(argv, timeout=10):
        if is_ask(argv):
            asked.append(argv[5])
            if argv[5] == hung:
                assert timeout == host.DISK_READ_S
                return 124, "", ""
            return 0, "ok 1 1000 20 20 100 50\n", ""    # 98% full: judged
        return inner(argv, timeout)
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    assert host.main([], root=root, run=run, interval=0, out=out) == 0
    text = out.getvalue()
    status = parse_output(text)["status"][0].splitlines()
    assert "fail [unread:/srv/fuse] " + NO_ANSWER in status
    assert ["unknown [disk:/srv/fuse] /srv/fuse did not answer",
            "unknown [inodes:/srv/fuse] /srv/fuse did not answer"] == [l for l in status if l.startswith("unknown")]
    assert "fail [disk:/] / at 98% (20 B free)" in status and "fail [disk:/data] /data at 98% (20 B free)" in status
    assert strip_spans(drawn(text)).split("\n\n")[1].split("\n")[-1].startswith("disks /srv/fuse no answer, /data 98%, / 98%")
    assert "{{fail:/srv/fuse no answer}}" in text
    assert sorted(asked) == sorted([str(root), str(root / "data"), hung])    # each asked once
    metrics = dict(l.split() for l in parse_output(text)["metrics"][0].splitlines())
    assert "disk_pct.data" in metrics and "disk_pct.srv_fuse" not in metrics and "inode_pct.srv_fuse" not in metrics


def card_text(root, answers):
    """One run of the card with the real wiring (real_statvfs, ask_fill), the fill ask of each mount in `answers`
    ({mount: run_cmd's (rc, out, err)}) answered so and every other mount's asked for real: (exit, its output)."""
    paths, inner = {str(root / mount.lstrip("/")): answer for mount, answer in answers.items()}, fake_run(RUN_TABLE)

    def run(argv, timeout=10):
        if is_ask(argv) and argv[5] in paths:
            return paths[argv[5]]
        return inner(argv, timeout)
    out = io.StringIO()
    rc = host.main([], root=root, run=run, interval=0, out=out)
    return rc, out.getvalue()


def card_with(root, answers):
    """card_text's run: (exit, {metric: value})."""
    rc, text = card_text(root, answers)
    return rc, dict(l.split() for l in parse_output(text)["metrics"][0].splitlines())


@pytest.mark.parametrize("answer, rc", [
    ((124, "", ""), 0),                                  # no answer: unread, a fail
    ((0, "errno %d\n" % errno.ENOTCONN, ""), 0),        # not connected: unread, a fail
    ((0, "errno %d\n" % errno.EIO, ""), 0),             # another errno: unread, a warn
    ((127, "", "python3: not found"), 3),                # not asked (CannotAsk): exit 3, whose metrics are stored too
])
def test_a_measured_mount_the_card_could_not_read_or_ask_writes_a_gap_metric_for_disk_trend(tmp_path, monkeypatch,
                                                                                           answer, rc):
    """`disk_gap.<name>` 1 for each mount the card measures but could not read or could not ask this run, unread at
    any level or not asked, so disk-trend can say that its trend is unknown; none for a mount it read, nor for one it
    never measures (an off-limits path)."""
    root = build_root(tmp_path)
    (root / "srv/fuse").mkdir(parents=True)
    write(root / "proc/self/mountinfo", mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/"),
                                                   ("mergerfs", "/srv/pool", "fuse.mergerfs", "rw", "0:40", "/")]) + FUSE)
    monkeypatch.setenv("HK_HOST", "hub")
    got, metrics = card_with(root, {"/srv/fuse": answer})
    assert got == rc
    assert metrics["disk_gap.srv_fuse"] == "1" and "disk_pct.srv_fuse" not in metrics
    assert "disk_pct.root" in metrics and sorted(m for m in metrics if m.startswith("disk_gap.")) == ["disk_gap.srv_fuse"]
    got, metrics = card_with(root, {"/srv/fuse": (0, "ok 1 1000 500 500 100 50\n", "")})    # read: no gap
    assert got == 0 and "disk_pct.srv_fuse" in metrics and not any(m.startswith("disk_gap.") for m in metrics)


def test_an_unread_and_an_unasked_mount_in_one_run_each_get_their_gap_metric(tmp_path, monkeypatch):
    """One unread and one not asked in the same run: both name their gap in that run (the gap list is every such
    mount, not the first or the last)."""
    root = build_root(tmp_path)
    for d in ("srv/fuse", "srv/data"):
        (root / d).mkdir(parents=True)
    write(root / "proc/self/mountinfo", mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/"),
                                                   ("/dev/sdc1", "/srv/data", "ext4", "rw", "8:33", "/")]) + FUSE)
    monkeypatch.setenv("HK_HOST", "hub")
    got, metrics = card_with(root, {"/srv/fuse": (124, "", ""), "/srv/data": (127, "", "python3: not found")})
    assert got == 3    # the one it could not ask
    assert sorted(m for m in metrics if "srv_" in m) == ["disk_gap.srv_data", "disk_gap.srv_fuse"]    # no fill for either
    assert "disk_pct.root" in metrics and not any(m.startswith("disk_gap.") for m in metrics if "root" in m)


def test_a_long_mounts_three_families_carry_one_name_so_disk_trend_holds_the_open_finding(tmp_path, monkeypatch):
    """A mount's `disk_pct.`, `inode_pct.` and `disk_gap.` carry one name, whole (metric_name: at most NAME_MAX, so
    Report.metric cuts none), and disk-trend's `unknown` line for an unread long mount names the `disk-fast:` key its
    finding was opened under. Before R88 Report.metric cut a long slug at 55 characters under `disk_pct.` and 54 under
    `inode_pct.`."""
    from hkcore import blocks
    from test_hk_tool_disk_trend import NOW, Api, gap, series
    trend = load_run("disk-trend")
    mount = "/srv/" + "a" * 30 + "/" + "b" * 40    # a slug of 75 characters
    root = build_root(tmp_path)
    (root / mount.lstrip("/")).mkdir(parents=True)
    write(root / "proc/self/mountinfo", mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/"),
                                                   ("/dev/sdc1", mount, "ext4", "rw", "8:33", "/")]))
    monkeypatch.setenv("HK_HOST", "hub")
    _, read = card_with(root, {mount: (0, "ok 1 1000 20 20 100 50\n", "")})
    _, unread = card_with(root, {mount: (124, "", "")})
    [fill], [inode] = ([m for m in read if m.startswith(f + "srv_")] for f in ("disk_pct.", "inode_pct."))
    [hole] = [m for m in unread if m not in read]    # the gap metric
    assert {fill.split(".", 1)[1], inode.split(".", 1)[1], hole.split(".", 1)[1]} == {host.metric_name(mount)}
    assert hole.startswith("disk_gap.") and max(len(fill), len(inode), len(hole)) <= 64

    def disk_trend(metrics):
        out = io.StringIO()
        assert trend.main([], get=Api(metrics), out=out, now=NOW, host="hub") == 0
        return blocks.parse(out.getvalue())
    [finding] = disk_trend({"host." + fill: series(80, 2.0)}).findings    # stored as housekeepd stores it: host.<name>
    # unread for over 6 h: no fill sample left in disk-trend's window, only the gap
    p = disk_trend({"host." + fill: [[NOW - 7 * 3600, 92, 92, 92]], "host." + hole: gap()})
    assert p.findings == [] and list(p.unknown) == [finding.key] == ["disk-fast:" + host.metric_name(mount)]


ZERO = (0, "ok 0 0 0 0 0 0\n", "")    # a fill ask's answer of 0 bytes used and 0 available, as the probed pool gave it


def data_root(tmp_path):
    """build_root with an ext4 at /srv/data beside /: (the root, the path its fill ask reads)."""
    root = tmp_path / "root"
    root.mkdir()
    build_root(root)
    (root / "srv/data").mkdir(parents=True)
    write(root / "proc/self/mountinfo", mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/"),
                                                   ("/dev/sdc1", "/srv/data", "ext4", "rw", "8:33", "/")]))
    ext4_sys(root, "8:33", "sdc1", "0", "../../devices/pci0000:00/0000:00:12.0/ata3/host2/target2:0:0/2:0:0:0/block/sdc/sdc1")    # its error count, as a real host has
    return root


def test_through_the_engine_an_open_disk_finding_holds_while_its_mount_answers_0_used_and_0_available(tmp_path,
                                                                                                    monkeypatch):
    """R89: the card's real output (real_statvfs, ask_fill; the mount's fill ask answered), applied by the engine as
    housekeepd applies a run: an open, pushed `disk:` fail stays open, no miss counted and no "Resolved", over more than
    DEBOUNCE_RUNS runs whose fill read answers 0 bytes used and 0 available, and closes as before once the mount answers
    a fill below the line again. Before R89 those runs printed nothing for the mount, so it closed after DEBOUNCE_RUNS."""
    from test_hk_engine import DEBOUNCE_RUNS, feed, kinds, make_engine, wait
    (tmp_path / "engine").mkdir()
    engine = make_engine(tmp_path / "engine")
    root = data_root(tmp_path)
    path, quiet = str(root / "srv/data"), {**RUN_TABLE, ("systemctl", "list-units"): (0, "", "")}
    monkeypatch.setenv("HK_HOST", "vps")
    row = lambda: engine.store.open_finding("host", "vps", "disk:/srv/data")

    def run(answer):
        """One run of the card, applied: its exit."""
        inner, out, answers = fake_run(quiet), io.StringIO(), {str(root): fill_of(50), path: answer}
        rc = host.main([], root=root, run=lambda argv, timeout=10: (
            answers[argv[5]] if is_ask(argv) else inner(argv, timeout)), interval=0, out=out)
        feed(engine, "host", "vps", [], extra=out.getvalue(), exit=rc)
        return rc

    try:
        for _ in range(2):
            assert run(fill_of(97)) == 0
        wait(engine)
        assert row()["level"] == "fail" and kinds(engine) == ["fail"]
        for _ in range(DEBOUNCE_RUNS + 1):
            assert run(ZERO) == 0
            assert row() is not None and row()["missing_streak"] == 0
        assert row()["text"] == "/srv/data at 97% (30 B free)" and kinds(engine) == ["fail"]
        assert engine.store.open_finding("host", "vps", "unread:/srv/data")["level"] == "warn"
        for _ in range(DEBOUNCE_RUNS):
            assert row() is not None
            assert run(fill_of(50)) == 0
        assert row() is None and kinds(engine) == ["fail", "resolved"]
        assert engine.store.open_finding("host", "vps", "unread:/srv/data") is None
    finally:
        engine.close()
        engine.store.close()


def test_a_mount_that_answers_0_used_and_0_available_holds_its_open_disk_fast_finding_past_6_h(tmp_path, monkeypatch):
    """R89 with R84's gap path, end to end: what the card writes for a mount whose fill read answers 0 bytes used and 0
    available (its `disk_gap`, under its fill's name, and no fill) is what disk-trend reads (`Api`, as housekeepd stores
    it: host.<name>), applied by the engine: its open `disk-fast:` fail holds over more than DEBOUNCE_RUNS runs after its
    last fill sample left the 6 h window, and closes as before once the card reads a fill below the line again. Before
    R89 the card wrote no gap for it, so disk-trend read it as gone and its finding closed."""
    from hk_testlib import make_tool
    from test_hk_engine import DEBOUNCE_RUNS, RUN, feed, kinds, make_engine, make_tools, wait
    from test_hk_tool_disk_trend import NOW, Api, gap, series
    trend = load_run("disk-trend")
    root = data_root(tmp_path)
    monkeypatch.setenv("HK_HOST", "hub")
    _, read = card_with(root, {"/": fill_of(50), "/srv/data": fill_of(88)})
    _, zero = card_with(root, {"/": fill_of(50), "/srv/data": ZERO})
    [fill] = [m for m in read if m.startswith("disk_pct.srv_")]
    holes = [m for m in zero if m.startswith("disk_gap.")]
    assert holes == ["disk_gap." + fill.split(".", 1)[1]] and fill not in zero
    make_tool(tmp_path / "engine" / "tools", "disk-trend", (HK / "tools" / "disk-trend" / "tool.toml").read_text(), RUN)
    engine = make_engine(tmp_path / "engine", tools=make_tools(tmp_path / "engine" / "tools"))
    row = lambda: engine.store.open_finding("disk-trend", "hub", "disk-fast:" + fill.split(".", 1)[1])

    def run(metrics):
        """One run of disk-trend over these stored series, applied: its exit."""
        out = io.StringIO()
        rc = trend.main([], get=Api({"host.disk_pct.root": series(50, 0.1), **metrics}), out=out, now=NOW, host="hub")
        feed(engine, "disk-trend", "hub", [], extra=out.getvalue(), exit=rc, step=600)    # every = "10m"
        return rc

    try:
        for _ in range(2):
            assert run({"host." + fill: series(85, 2.0)}) == 0
        wait(engine)
        assert row()["level"] == "fail" and kinds(engine) == ["fail"]
        stored = {"host." + fill: [[NOW - 7 * 3600, 97, 97, 97]], **{"host." + h: gap() for h in holes}}
        for _ in range(DEBOUNCE_RUNS + 1):
            assert run(stored) == 0
            assert row() is not None and row()["missing_streak"] == 0
        assert kinds(engine) == ["fail"]
        for _ in range(DEBOUNCE_RUNS):    # read again, below the line: no gap, a quiet series
            assert row() is not None
            assert run({"host." + fill: series(40, 0.1)}) == 0
        assert row() is None and kinds(engine) == ["fail", "resolved"]
    finally:
        engine.close()
        engine.store.close()


def fill_of(pct, inodes=(100, 50)):
    """A fill ask's answer for a mount `pct` percent full (of 1000 bytes), with `inodes` (total, free)."""
    free = 1000 - int(pct * 10)
    return 0, "ok 1 1000 %d %d %d %d\n" % (free, free, inodes[0], inodes[1]), ""


def card_mounts(tmp_path, monkeypatch, fills):
    """One run of the card over /, /boot and the ext4 mounts `fills` names ({mount: its fill ask's answer}), / and
    /boot at 50%: (exit, {metric: value})."""
    root = build_root(tmp_path)
    rows = [("/dev/sda1", "/", "ext4", "rw", "8:1", "/"), ("/dev/sda2", "/boot", "ext4", "rw", "8:2", "/")]
    for i, mount in enumerate(m for m in fills if m != "/"):
        (root / mount.lstrip("/")).mkdir(parents=True, exist_ok=True)
        rows.append(("/dev/sdc%d" % (i + 1), mount, "ext4", "rw", "8:%d" % (33 + i), "/"))
    write(root / "proc/self/mountinfo", mountinfo(rows))
    monkeypatch.setenv("HK_HOST", "hub")
    return card_with(root, {"/": fill_of(50), "/boot": fill_of(50), **fills})


def disk_names(metrics, family="disk_pct."):
    """{name: value} of one family's metrics."""
    return {m[len(family):]: float(v) for m, v in metrics.items() if m.startswith(family)}


def test_the_root_is_root_and_slash_root_is_not(tmp_path, monkeypatch):
    """/ and /root both slugged to `root`: a run kept the last value written under it (/root's), so the root's fill
    never reached disk-trend."""
    rc, metrics = card_mounts(tmp_path, monkeypatch, {"/": fill_of(50), "/root": fill_of(92)})
    assert rc == 0 and disk_names(metrics) == {"root": 50.0, "boot": 50.0, "root-94a6b447": 92.0}


def test_an_underscore_path_is_hashed_and_its_slash_twin_keeps_its_slug(tmp_path, monkeypatch):
    """/srv/a_b and /srv/a/b both slugged to `srv_a_b`; now /srv/a/b keeps it (its slug reads back as its path) and
    /srv/a_b is hashed: two names, each with its own fill and inodes."""
    rc, metrics = card_mounts(tmp_path, monkeypatch, {"/srv/a_b": fill_of(92, (100, 10)), "/srv/a/b": fill_of(60)})
    assert rc == 0
    assert disk_names(metrics) == {"root": 50.0, "boot": 50.0, "srv_a_b": 60.0, "srv_a_b-7daf2705": 92.0}
    assert disk_names(metrics, "inode_pct.") == {"root": 50.0, "boot": 50.0, "srv_a_b": 50.0, "srv_a_b-7daf2705": 90.0}


def test_a_path_with_a_space_or_with_no_letter_or_digit_gets_a_hashed_name(tmp_path, monkeypatch):
    """A mount point with a space (mountinfo's \\040) slugged as its twin with a `/` there; one of only other characters
    (/--) slugged to `root`, the root's name. Each now gets a hashed name, beside the names the others keep."""
    rc, metrics = card_mounts(tmp_path, monkeypatch, {"/srv/with space": fill_of(91), "/srv/with/space": fill_of(61),
                                                      "/--": fill_of(93)})
    assert rc == 0 and disk_names(metrics) == {"root": 50.0, "boot": 50.0, "srv_with_space-72b22a5a": 91.0,
                                               "srv_with_space": 61.0, "-887bbb67": 93.0}


def test_two_long_paths_that_agree_past_the_cut_get_two_whole_names(tmp_path, monkeypatch):
    """Two mount points that agree in their first 70 characters (throwaway mounts in one scratch folder) shared one cut
    name. Now each has its own, and every family's metric of each is at most 64 characters: none is cut."""
    base = "/srv/" + "scratch/" * 8 + "x" * 2
    one, two = base + "/one", base + "/two"
    assert one[:70] == two[:70]
    root = build_root(tmp_path)
    rows = [("/dev/sda1", "/", "ext4", "rw", "8:1", "/"), ("/dev/sdc1", one, "ext4", "rw", "8:33", "/"),
            ("/dev/sdd1", two, "ext4", "rw", "8:49", "/")]
    for mount in (one, two):
        (root / mount.lstrip("/")).mkdir(parents=True)
    write(root / "proc/self/mountinfo", mountinfo(rows))
    monkeypatch.setenv("HK_HOST", "hub")
    _, read = card_with(root, {one: fill_of(91), two: fill_of(62, (100, 20))})
    _, unread = card_with(root, {one: (124, "", ""), two: (124, "", "")})
    a, b = host.metric_name(one), host.metric_name(two)
    assert a != b and a[:45] == b[:45]
    assert {m: float(v) for m, v in read.items() if "scratch" in m} == {
        "disk_pct." + a: 91.0, "disk_pct." + b: 62.0, "inode_pct." + a: 50.0, "inode_pct." + b: 80.0}
    assert sorted(m for m in unread if "scratch" in m) == sorted(["disk_gap." + a, "disk_gap." + b])
    assert max(len(m) for m in list(read) + list(unread)) <= 64


def test_two_mounts_whose_slugs_matched_each_give_their_own_series_and_judgement(tmp_path, monkeypatch):
    """/srv/store-data and /srv/store/data both slugged to `srv_store_data`: each run kept one value under it (the last
    written), so the other's fill never reached disk-trend. End to end: a run of the real card an hour over 6 h, its
    output read by the parser (hkcore.blocks) and stored as housekeepd stores it (`host.<name>`, a point per run), and
    disk-trend on those series: two series, and each mount judged on its own."""
    from hkcore import blocks
    from test_hk_tool_disk_trend import NOW, Api
    trend = load_run("disk-trend")
    a, b = "/srv/store-data", "/srv/store/data"
    root = build_root(tmp_path)
    for mount in (a, b):
        (root / mount.lstrip("/")).mkdir(parents=True)
    write(root / "proc/self/mountinfo", mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/"),
                                                   ("/dev/sdc1", a, "ext4", "rw", "8:33", "/"),
                                                   ("/dev/sdd1", b, "ext4", "rw", "8:49", "/")]))
    monkeypatch.setenv("HK_HOST", "hub")
    stored = {}
    for hour in range(7):    # a: 80% to 92%, +2 points/h, 4 h to full; b: 85% to 97%, 1.5 h to full
        rc, text = card_text(root, {"/": fill_of(50), a: fill_of(80 + 2 * hour), b: fill_of(85 + 2 * hour)})
        assert rc == 0
        ts = NOW - 60 - (6 - hour) * 3600
        for name, value in blocks.parse(text).metrics.items():
            if name.startswith("disk_pct."):
                stored.setdefault("host." + name, []).append([ts, value, value, value])
    na, nb = host.metric_name(a), host.metric_name(b)
    assert sorted(stored) == sorted("host.disk_pct." + n for n in ("root", na, nb))
    out = io.StringIO()
    assert trend.main([], get=Api(stored), out=out, now=NOW, host="hub") == 0
    p = blocks.parse(out.getvalue())
    assert sorted((f.level, f.key, f.text.split(" (")[0]) for f in p.findings) == [
        ("fail", "disk-fast:" + nb, nb + " fills in about 1.5 h"),
        ("warn", "disk-fast:" + na, na + " fills in about 4.0 h")]
    assert p.unknown == {}


def test_the_card_names_stopped_and_unread_mounts_first_within_each_colour():
    m = host.read_mounts(XFS_HEALTHY)[0]
    fail = lambda card: host.Unread(m, "fail", host.Words(card, "x", "y"), ())
    stopped = {"/x": (m, "stopped"), "/y": (m, "shut down")}
    usage = {"/full": (99, 100), "/ok": (10, 100)}
    assert host.disk_summary(usage, {}, stopped, {"/z": fail("not connected")}) == (
        "{{fail:/x stopped}}, {{fail:/y shut down}}, {{fail:/z not connected}}")    # three at most, the fill one cut
    assert host.disk_summary(usage, {}, {"/y": (m, "shut down")}, {"/z": fail("no answer")}) == (
        "{{fail:/y shut down}}, {{fail:/z no answer}}, {{fail:/full 99%}}")    # red: the stopped and unread ones first
    warn = host.Unread(m, "warn", host.Words("not read", "x", "y"), ())
    assert host.disk_summary(usage, {}, {}, {"/a": warn, "/b": fail("no answer")}) == (
        "{{fail:/b no answer}}, {{fail:/full 99%}}, {{warn:/a not read}}")    # red before amber, a fill one too
    assert host.disk_summary(usage, {}, {}, {}) == host.disk_summary(usage, {}) == "{{fail:/full 99%}}"
    assert strip_spans(host.disk_summary({"/ok": (10, 100)}, {}, {}, {})) == "ok (1)"


def test_three_amber_unread_mounts_do_not_hide_a_red_one_from_the_card(tmp_path):
    """The disks line shows three entries: a mount at 99% (a fail finding) is on it however many amber ones come first,
    and an amber fill (91%) stays behind the amber unread ones, as before."""
    m = host.read_mounts(XFS_HEALTHY)[0]
    warn = lambda card: host.Unread(m, "warn", host.Words(card, "x", "y"), ())
    amber = {"/a": warn("not read"), "/b": warn("not read"), "/c": warn("not read")}
    assert host.disk_summary({"/full": (99, 100)}, {}, {}, amber) == (
        "{{fail:/full 99%}}, {{warn:/a not read}}, {{warn:/b not read}}")
    assert host.disk_summary({"/warm": (91, 100)}, {}, {}, amber) == (
        "{{warn:/a not read}}, {{warn:/b not read}}, {{warn:/c not read}}")
    assert host.disk_summary({"/warm": (91, 100)}, {"/inodes": (99, 100)}, {}, {"/a": warn("not read")}) == (
        "{{fail:/inodes inodes 99%}}, {{warn:/a not read}}, {{warn:/warm 91%}}")


def test_a_mount_that_is_both_stopped_and_unread_is_stopped_on_the_card(tmp_path, monkeypatch):
    """An ext4 the kernel forced read-only (its options say `emergency_ro`) whose statvfs also fails: its `readonly:`
    finding is a fail, so the disks line says "read-only" in red, as for any stopped mount, not an amber "not read"."""
    m = host.read_mounts(XFS_HEALTHY)[0]
    warn = host.Unread(m, "warn", host.Words("not read", "x", "y"), ())
    assert host.disk_summary({}, {}, {"/srv/x": (m, "read-only")}, {"/srv/x": warn}) == "{{fail:/srv/x read-only}}"
    root = build_root(tmp_path)
    write(root / "proc/self/mountinfo", mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/")])
          + "2364 3178 7:9 / /srv/ext4 rw,relatime - ext4 /dev/loop9 rw,errors=remount-ro,emergency_ro\n")
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    assert host.main([], root=root, run=fake_run(RUN_TABLE), interval=0, out=out,
                     statvfs=fails_for({"/srv/ext4": errno.EIO}, (10, 990, 1000))) == 0
    text = out.getvalue()
    assert "disks {{fail:/srv/ext4 read-only}}" in text and "/srv/ext4 not read" not in text
    status = parse_output(text)["status"][0].splitlines()
    assert any(l.startswith("fail [readonly:/srv/ext4] ") for l in status)
    assert any(l.startswith("warn [unread:/srv/ext4] ") for l in status)


def test_an_unread_mount_alone_keeps_the_disks_entry_on_a_host_with_an_nvme_and_an_ssd(tmp_path, monkeypatch):
    """With nothing measured, the card shows its disks entry only where there is no NVMe or SSD entry in its place; a
    mount that could not be read still has to be on it."""
    root = build_root(tmp_path)    # an NVMe and an SSD
    write(root / "proc/self/mountinfo", FUSE)
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    assert host.main([], root=root, run=fake_run(RUN_TABLE), interval=0, out=out,
                     statvfs=fails_for({"/srv/fuse": errno.ENOTCONN})) == 0
    assert "disks {{fail:/srv/fuse not connected}} · NVMe {{ok:ok}} (1) · SSD" in out.getvalue()


def ok_line(frsize=1, blocks=1000, bfree=500, bavail=500, files=100, ffree=50):
    return "ok %d %d %d %d %d %d\n" % (frsize, blocks, bfree, bavail, files, ffree)


def test_the_real_ask_reads_what_statvfs_reads_and_raises_its_errors(tmp_path):
    """The real child (no stand-in): on a real folder the numbers os.statvfs gives, on a missing path
    ENOENT. A filesystem other tests write to can move and move back between two reads, so a try counts only where the
    ask and the two reads around it all agree: up to 20 tries on the test's own folder, else /dev, else /, which the
    suite doesn't write (a race needs another test's write inside the microseconds between two reads, so a second try
    nearly always agrees; 20 leaves room for a loaded host). It passes on the first path that agrees, so a child that
    reads every filesystem wrong fails it; one wrong only for some path need not."""
    folder = tmp_path / "real"
    folder.mkdir()
    numbers = lambda path: (lambda st: host.fill(st.f_frsize, st.f_blocks, st.f_bfree, st.f_bavail, st.f_files,
                                                 st.f_ffree))(os.statvfs(path))
    agreed = []
    for path in (str(folder), "/dev", "/"):
        for _ in range(20):
            before, got, after = numbers(path), host.ask_fill(host.run_cmd, path, "0:99"), numbers(path)
            if before == got == after:
                agreed.append(path)
                break
        if agreed:
            break
    assert agreed
    with pytest.raises(OSError) as e:
        host.ask_fill(host.run_cmd, str(tmp_path / "missing"), "0:99")
    assert e.value.errno == errno.ENOENT and e.value.strerror == os.strerror(errno.ENOENT)


def test_the_child_prints_the_fill_fields_in_their_order(monkeypatch, capsys):
    """ASK's one line, from its own text, with six distinct fields: the real-folder test can't tell f_bfree from
    f_bavail on a tmpfs, where they are equal (the harness's /tmp is one), and a full ext4 with a 5% reserve would read
    about 95% with the two swapped."""
    class Fields:
        f_frsize, f_blocks, f_bfree, f_bavail, f_files, f_ffree = 1, 2, 3, 4, 5, 6
    monkeypatch.setattr(host.os, "statvfs", lambda path: Fields)
    monkeypatch.setattr(sys, "argv", ["-c", "/x", "0:7"])
    exec(host.ASK, {})
    assert capsys.readouterr().out == "ok 1 2 3 4 5 6\n"


def test_the_ask_runs_through_run_cmd_with_the_disk_read_limit_and_its_answer_is_read_strictly():
    calls = []

    def run(argv, timeout=10):
        calls.append((list(argv), timeout))
        return 0, ok_line(4096, 1000, 400, 300, 50, 20), ""
    assert host.ask_fill(run, "/srv/a b", "0:7") == ((1000 - 400) * 4096, 300 * 4096, 1000 * 4096, 30, 50)
    assert calls == [([sys.executable, "-I", "-S", "-c", host.ASK, "/srv/a b", "0:7"], host.DISK_READ_S)]
    with pytest.raises(OSError) as e:
        host.ask_fill(lambda argv, timeout: (0, "errno 5\n", ""), "/x", "0:7")
    assert e.value.errno == errno.EIO
    with pytest.raises(host.NoReply):
        host.ask_fill(lambda argv, timeout: (124, "", ""), "/x", "0:7")


CANNOT_ASK = [(126, "", "[Errno 12] Cannot allocate memory"), (127, "", "python3: not found"), (1, "", "Traceback ..."),
              (0, "ok 1 2 3\n", ""), (0, "garbage\n", ""), (0, "", ""), (0, "errno 0\n", ""), (0, "errno 5", ""),
              (0, ok_line() + "more\n", ""), (0, "ok 1 2 3 4 5 -6\n", ""), (0, "ok 1 2 3 4 5 \u0666\n", ""),
              (2, ok_line(), "")]


@pytest.mark.parametrize("answer", CANNOT_ASK)
def test_a_mount_the_tool_could_not_ask_makes_the_run_incomplete_and_names_nothing(tmp_path, monkeypatch, answer):
    """126, 127, another exit or other text is no answer of the filesystem's: the run is exit 3 (a source
    that failed for a run), with no `unread:` finding and no `unknown` line for that mount; the rest is printed."""
    with pytest.raises(host.CannotAsk):
        host.ask_fill(lambda argv, timeout: answer, "/x", "0:7")
    root = build_root(tmp_path)
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    assert host.main([], root=root, run=fake_run({**RUN_TABLE, (sys.executable,): answer}), interval=0, out=out) == 3
    text = out.getvalue()
    assert "unread:" not in text and "unknown [" not in text and "fail [unit:frps.service]" in text


def test_no_statvfs_is_made_in_the_tools_own_process(tmp_path, monkeypatch):
    """With os.statvfs raising in this process, a run with the real wiring still measures its mounts."""
    def refused(path):
        raise AssertionError("statvfs in the tool's own process: %s" % path)
    monkeypatch.setattr(host.os, "statvfs", refused)
    root = build_root(tmp_path)
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    assert host.main([], root=root, run=fake_run(RUN_TABLE), interval=0, out=out) == 0
    text = out.getvalue()
    assert "disks {{ok:ok}} (2)" in text and "disk_pct.root" in text and "disk_pct.boot" in text


def proc_stat(pid, comm, start):
    """A /proc/<pid>/stat line with `start` (clock ticks since boot) in its 22nd field."""
    return "%s (%s) S %s %d 0 0\n" % (pid, comm, " ".join(["0"] * 18), start)


SELF_START = 5_000_000    # this run's start, in clock ticks since boot
MNT_NS = "mnt:[4026531841]"    # what readlink() of /proc/<pid>/ns/mnt gives: the namespace's name and inode number


def link(path, target):
    """A symlink, as /proc has its `exe` and `ns/*` entries: readlink() gives `target`, which need not exist."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.symlink_to(target)


def waiting_root(tmp_path, dev="0:253", age=host.DISK_READ_S + 1, argv=None, comm=None, exe=None, mnt=MNT_NS):
    """build_root with a FUSE mount and, in its process table, an ask of that mount left behind by an earlier run:
    pid 4242, begun `age` seconds before this run, as the tool's own ask has its arguments and name (`comm`), running
    the interpreter's own file unless `exe` says another, in this run's mount namespace unless `mnt` says another."""
    root = build_root(tmp_path)
    (root / "srv/fuse").mkdir(parents=True)
    write(root / "proc/self/mountinfo", mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/")]) + FUSE)
    write(root / "proc/self/stat", proc_stat(1000, "run", SELF_START))
    link(root / "proc/self/ns/mnt", MNT_NS)
    path = host.under(root, "/srv/fuse")
    argv = argv if argv is not None else [sys.executable, "-I", "-S", "-c", host.ASK, path, dev]
    write(root / "proc/4242/stat", proc_stat(4242, comm or os.path.basename(sys.executable)[:15],
                                             SELF_START - int(age * host.CLK_TCK)))
    link(root / "proc/4242/exe", exe or os.path.realpath(sys.executable))
    link(root / "proc/4242/ns/mnt", mnt)
    (root / "proc/4242/cmdline").write_bytes(b"\0".join(os.fsencode(a) for a in argv) + b"\0")
    return root, path


def run_on(root, monkeypatch):
    calls = []
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    rc = host.main([], root=root, run=fake_run(RUN_TABLE, calls), interval=0, out=out)
    return rc, out.getvalue(), [c[5] for c in calls if is_ask(c)]


def test_a_mount_an_earlier_ask_still_waits_on_is_not_asked_again(tmp_path, monkeypatch):
    """An ask of the tool's own uid, begun at least DISK_READ_S before the run, in its mount namespace, running its
    interpreter's file, with the mount's path and its major:minor now, still waits (a daemon that took the request and
    never answered keeps it, past SIGKILL): that mount gets no new child and reads "no answer", the run is whole, and
    the other mount is asked."""
    root, path = waiting_root(tmp_path)
    assert host.waiting_asks(root, os.geteuid()) == {(path, "0:253")}
    rc, text, asked = run_on(root, monkeypatch)
    assert rc == 0 and asked == [str(root)]
    assert "fail [unread:/srv/fuse] " + NO_ANSWER in text and "unknown [disk:/srv/fuse] /srv/fuse did not answer" in text
    write(root / "proc/4242/stat", proc_stat(4242, "renamed", SELF_START - 30 * host.CLK_TCK))
    assert host.waiting_asks(root, os.geteuid()) == {(path, "0:253")}    # its name decides nothing: a renamed ask counts


@pytest.mark.parametrize("age, mark, waits", [(host.gpus.CHILD_S + 1, host.gpus.MARK, True), (host.gpus.CHILD_S - 1, host.gpus.MARK, False),
                                              (host.gpus.CHILD_S + 1, "another", False)])
def test_no_second_gpu_child_starts_while_one_of_an_earlier_run_waits(tmp_path, monkeypatch, age, mark, waits):
    """A driver that hangs can keep the GPUs' child past SIGKILL: while it is there, begun CHILD_S or more before the run,
    none is started beside it, and the warn says since when. An old process without the mark is none."""
    monkeypatch.setattr(host.time, "clock_gettime", lambda clock: SELF_START / host.CLK_TCK)    # the run has just begun
    monkeypatch.setenv("HK_HOST", "hub")
    write(tmp_path / "hosts.txt", "hub gpus 1\n")
    root, _ = waiting_root(tmp_path / "root", age=age, argv=[sys.executable, "/tmp/hk-x/gpus.py", mark, "/", "1"])
    calls, out, began = [], io.StringIO(), time.time()
    rc = host.main([], root=root, run=fake_run(RUN_TABLE, calls), interval=0, out=out, hosts_path=tmp_path / "hosts.txt")
    started = [c for c in calls if c[1:2] == [host.gpus.__file__]]
    said = [f.text for f in parse(out.getvalue()).findings if f.key == "gpu-read"]
    assert rc == 0 and len(started) == (not waits) and len(said) == 1, out.getvalue()
    since = {time.strftime("%Y-%m-%d %H:%M %Z", time.localtime(t - age)) for t in (began, time.time())}
    assert (said[0] in {"the GPUs could not be read: no answer since " + s for s in since}) is waits, said


@pytest.mark.parametrize("change", ["another dev", "another uid", "begun less than DISK_READ_S before",
                                    "a flag short", "an argument more", "another program text",
                                    "another interpreter file", "another mount namespace"])
def test_an_ask_that_is_not_one_still_waiting_on_this_filesystem_is_no_reason_not_to_ask(tmp_path, monkeypatch, change):
    """Each of these alone makes the process no waiting ask of this mount, so it is asked. "Another interpreter file" is a
    setuid-root program a non-root user started through a symlink named like the interpreter, with the ask's exact
    arguments (its uid, name, age and arguments all those of an ask): only the kernel's `exe` link tells it apart. "Another
    mount namespace" is a container's root, whose interpreter's path can read as this one's."""
    path = host.under(tmp_path, "/srv/fuse")
    ask = [sys.executable, "-I", "-S", "-c", host.ASK, path, "0:253"]
    kw = {"another dev": dict(dev="0:254"), "begun less than DISK_READ_S before": dict(age=host.DISK_READ_S - 1),
          "a flag short": dict(argv=ask[:2] + ask[3:]), "an argument more": dict(argv=ask + ["x"]),
          "another program text": dict(argv=ask[:4] + [host.ASK + " "] + ask[5:]),
          "another interpreter file": dict(exe="/usr/bin/su"),
          "another mount namespace": dict(mnt="mnt:[4026532000]")}.get(change, {})
    root, path = waiting_root(tmp_path, **kw)
    if change == "another uid":
        uid = os.geteuid() + 1
        monkeypatch.setattr(host.os, "geteuid", lambda: uid)
    rc, text, asked = run_on(root, monkeypatch)
    assert rc == 0 and sorted(asked) == sorted([str(root), path])
    assert "unread:" not in text and "disk_pct.srv_fuse" in text


def test_the_scan_reads_the_exe_and_namespace_links_and_never_follows_them(tmp_path, monkeypatch):
    """A call that follows /proc/<pid>/exe is the target's own getattr (v7.0.14 fs/proc/base.c, `proc_pid_get_link`, then
    `vfs_getattr`): for a program on the hung mount it would hang the scan, while readlink() calls no filesystem. Pinned:
    no os.stat (also behind os.path.exists, and behind Path.stat on Python 3.10 and later), os.path.realpath (also
    behind Path.resolve on 3.10 and later; it lstat()s the target's path), os.access or open() is made on an `exe` or
    `ns/mnt` path of the fixture. Not pinned: any other way to follow a link (os.listdir, os.scandir, subprocess)."""
    root, path = waiting_root(tmp_path)
    real = {"os.stat": os.stat, "os.path.realpath": os.path.realpath, "os.access": os.access, "open": open}

    def guarded(name):
        def call(p, *args, **kwargs):
            assert not str(p).endswith(("/exe", "/mnt")), "%s followed %s" % (name, p)
            return real[name](p, *args, **kwargs)
        return call
    monkeypatch.setattr(host.os, "stat", guarded("os.stat"))
    monkeypatch.setattr(host.os.path, "realpath", guarded("os.path.realpath"))
    monkeypatch.setattr(host.os, "access", guarded("os.access"))
    monkeypatch.setattr(host, "open", guarded("open"), raising=False)
    assert host.waiting_asks(root, os.geteuid()) == {(path, "0:253")}


def test_the_scan_of_the_process_table_survives_odd_and_missing_entries(tmp_path):
    root, path = waiting_root(tmp_path)
    comm = os.path.basename(sys.executable)[:15]
    write(root / "proc/77/stat", "garbage\n")
    write(root / "proc/78/stat", proc_stat(78, comm, 1))    # its links, and no cmdline file
    link(root / "proc/78/exe", os.path.realpath(sys.executable))
    link(root / "proc/78/ns/mnt", MNT_NS)
    write(root / "proc/79/stat", proc_stat(79, "x) (y", 1))    # no links
    write(root / "proc/81/stat", proc_stat(81, comm, 1))    # a namespace link, no exe link
    link(root / "proc/81/ns/mnt", MNT_NS)
    (root / "proc/80").mkdir()
    assert host.waiting_asks(root, os.geteuid()) == {(path, "0:253")}
    (root / "proc/self/ns/mnt").unlink()    # this run's namespace unknown: nothing counts, every mount is asked
    assert host.waiting_asks(root, os.geteuid()) == set()
    link(root / "proc/self/ns/mnt", MNT_NS)
    (root / "proc/self/stat").unlink()    # this run's start unknown: the same
    assert host.waiting_asks(root, os.geteuid()) == set()
    assert host.waiting_asks(tmp_path / "nowhere", os.geteuid()) == set()


@pytest.mark.parametrize("mnt, exe, another_user, pools_own", [
    (MNT_NS, "/usr/bin/mergerfs", False, True),
    (MNT_NS, "/usr/bin/mergerfs (deleted)", False, True),    # upgraded since the daemon started
    ("mnt:[4026532000]", "/usr/bin/mergerfs", False, False),    # a container's, in its own mount namespace
    (MNT_NS, "/usr/bin/sleep", False, False),    # another program under that name
    (MNT_NS, "/usr/bin/mergerfs", True, False),
])
def test_a_pools_branches_are_taken_from_the_hosts_own_mergerfs_daemons_alone(tmp_path, monkeypatch, mnt, exe, another_user,
                                                                              pools_own):
    """A process called `mergerfs` says which disks are a pool's when it is of the tool's own uid, in its mount
    namespace and running a program file of that name; else the disks keep their rows, as any disk's."""
    root = build_root(tmp_path)
    write(root / "proc/self/mountinfo", mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/"),
                                                   ("mergerfs", "/srv/pool", "fuse.mergerfs", "rw", "0:40", "/"),
                                                   ("/dev/sdb1", "/srv/pool_data/a1", "f2fs", "rw", "8:17", "/")]))
    proc(root, 31, "mergerfs", 1, 1)
    cmdline(root, 31, ("mergerfs", "/srv/pool_data/*", "/srv/pool"))
    link(root / "proc/self/ns/mnt", MNT_NS)
    link(root / "proc/31/ns/mnt", mnt)
    link(root / "proc/31/exe", exe)
    if another_user:    # the fixture's processes are of the test's uid: the tool runs as another
        uid = os.geteuid() + 1
        monkeypatch.setattr(host.os, "geteuid", lambda: uid)
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    host.main([], root=root, run=fake_run(RUN_TABLE), interval=0, out=out, globs=[], statvfs=lambda t: (GIB, 9 * GIB))
    rows = [line.split()[1] for line in out.getvalue().split("\n") if line.startswith("| /")]
    assert sorted(rows) == (["/", "/srv/pool"] if pools_own else ["/", "/srv/pool", "/srv/pool_data/a1"])


def test_an_xfs_whose_fill_read_got_no_answer_is_never_statted_and_its_stop_is_unknown(tmp_path, monkeypatch):
    """A stat() of a mount that hangs would hang the tool's own process, so an XFS whose fill read got no answer is not
    stat()ed, and `readonly:` joins the keys the mount leaves unknown. One whose fill read answered an error at once
    can't hang: it is stat()ed, and a shut-down one (stat() answers EIO) keeps R81's finding; a healthy one is stat()ed
    too. An ext4 the kernel forced read-only (its options say so) that got no answer keeps its finding."""
    xfs = (XFS_HEALTHY + XFS_HEALTHY.replace("7:9", "7:10").replace("/srv/xfs ", "/srv/xfs-eio ")
           + XFS_HEALTHY.replace("7:9", "7:11").replace("/srv/xfs ", "/srv/xfs-ok ")
           + XFS_HEALTHY.replace("7:9", "7:12").replace("/srv/xfs ", "/srv/xfs-eio-down "))
    ext4 = "2364 3178 7:13 / /srv/ext4-ro rw,relatime - ext4 /dev/loop13 rw,errors=remount-ro,emergency_ro\n"

    def statvfs(path):
        if path in ("/srv/xfs", "/srv/ext4-ro"):
            raise host.NoReply(path)
        if path in ("/srv/xfs-eio", "/srv/xfs-eio-down"):
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        return (10, 90, 100)
    root = build_root(tmp_path)
    write(root / "proc/self/mountinfo", xfs + ext4)
    ext4_sys(root, "7:13", "loop13", "1")    # the probe's count after its error
    statted = []
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    assert host.main([], root=root, run=fake_run(RUN_TABLE), interval=0, out=out, statvfs=statvfs,
                     stat=fails_for({"/srv/xfs-eio-down": errno.EIO}, calls=statted)) == 0
    assert sorted(statted) == ["/srv/xfs-eio", "/srv/xfs-eio-down", "/srv/xfs-ok"]
    status = parse_output(out.getvalue())["status"][0].splitlines()
    unknown = [l for l in status if l.startswith("unknown")]
    assert unknown == ["unknown [disk:/srv/ext4-ro] /srv/ext4-ro did not answer",
                       "unknown [inodes:/srv/ext4-ro] /srv/ext4-ro did not answer",
                       "unknown [disk:/srv/xfs] /srv/xfs did not answer", "unknown [inodes:/srv/xfs] /srv/xfs did not answer",
                       "unknown [readonly:/srv/xfs] /srv/xfs did not answer",
                       "unknown [disk:/srv/xfs-eio] /srv/xfs-eio answers Input/output error",
                       "unknown [inodes:/srv/xfs-eio] /srv/xfs-eio answers Input/output error",
                       "unknown [disk:/srv/xfs-eio-down] /srv/xfs-eio-down answers Input/output error",
                       "unknown [inodes:/srv/xfs-eio-down] /srv/xfs-eio-down answers Input/output error"]
    assert any(l.startswith("fail [readonly:/srv/ext4-ro] ") for l in status)
    assert any(l.startswith("fail [readonly:/srv/xfs-eio-down] ") and "is shut down" in l for l in status)
    assert not any("[readonly:/srv/xfs]" in l or "[readonly:/srv/xfs-eio]" in l or "[readonly:/srv/xfs-ok]" in l
                   for l in status if not l.startswith("unknown"))
    assert any(l.startswith("warn [unread:/srv/xfs-eio] ") for l in status)


def test_an_xfs_the_tool_could_not_ask_is_never_statted(tmp_path, monkeypatch):
    """An XFS whose fill read could not start (126: no child) has not answered anything, and a FUSE daemon above it may
    have taken a request: a stat() of its mount point would then hang the tool's own process, the leak R83 stops. So an
    XFS mount point is stat()ed only after its own fill read answered, this one is not, and no finding or card line
    names it: the run is exit 3, with no `unread:` finding and no `unknown` line for it, only a gap metric. An XFS whose
    read answered is stat()ed."""
    root = build_root(tmp_path)
    for d in ("srv/xfs", "srv/xfs-ok"):
        (root / d).mkdir(parents=True)
    write(root / "proc/self/mountinfo", mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/")]) + XFS_HEALTHY
          + XFS_HEALTHY.replace("7:9", "7:11").replace("/srv/xfs ", "/srv/xfs-ok "))
    no_child = (sys.executable, "-I", "-S", "-c", host.ASK, host.under(root, "/srv/xfs"), "7:9")
    statted = []
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    run = fake_run({**RUN_TABLE, no_child: (126, "", "[Errno 12] Cannot allocate memory")})
    assert host.main([], root=root, run=run, interval=0, out=out, stat=fails_for({}, calls=statted)) == 3
    assert statted == ["/srv/xfs-ok"]
    text = out.getvalue()
    assert not re.search(r"/srv/xfs(?![-\w])", text) and "unknown [" not in text    # no finding or line names its path
    assert re.findall(r"\S*srv_xfs(?!\w)\S*", text) == ["disk_gap.srv_xfs"]    # no fill figure for it, only its gap
    assert "disk_pct.%s " % host.metric_name("/srv/xfs-ok") in text


def test_no_ask_is_started_for_an_off_limits_path(tmp_path):
    """No ask is started for an off-limits path (the test's list here): the asks are the children, so the test pins what
    they are started for."""
    asked = []

    def run(argv, timeout=10):
        if is_ask(argv):
            asked.append(argv[5])
        return 0, ok_line(), ""
    usage = host.collect_disks(host.read_mounts(MOUNTS), host.real_statvfs(tmp_path, run, host.read_mounts(MOUNTS)),
                               GLOBS)
    targets = ["/" + p[len(str(tmp_path)):].lstrip("/") for p in asked]
    assert sorted(targets) == sorted(DISKS) and set(usage) == set(DISKS)
    assert not [t for t in targets if host.hktool.is_off_limits(t, GLOBS)]


def test_all_mounts_are_asked_side_by_side():
    """Three mounts whose reads each wait cost one wait, not three: each waits for the other two to have
    started (a barrier that breaks after its time if they ran one after another)."""
    mounts = host.read_mounts(mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/"),
                                         ("/dev/sdb1", "/a", "ext4", "rw", "8:17", "/"),
                                         ("/dev/sdc1", "/b", "ext4", "rw", "8:33", "/")]))
    barrier = threading.Barrier(3, timeout=10)

    def statvfs(path):
        barrier.wait()
        return (10, 90, 100)
    t = time.monotonic()
    assert set(host.collect_disks(mounts, statvfs, GLOBS)) == {"/", "/a", "/b"}
    assert time.monotonic() - t < 10 and not barrier.broken


def test_the_real_asks_are_side_by_side_too(tmp_path):
    """The same through the real wiring (`real_statvfs`, `ask_fill`): the asks wait for each other at a barrier, where
    the test above stands in for them. A lock or one worker around them breaks it. `run` is the test's stand-in for
    run_cmd, so run_cmd's own concurrency is not pinned (a wall-clock test of it would be a flaky one)."""
    barrier = threading.Barrier(3, timeout=10)

    def run(argv, timeout=10):
        barrier.wait()
        return 0, ok_line(), ""
    mounts = host.read_mounts(mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/"),
                                         ("/dev/sdb1", "/a", "ext4", "rw", "8:17", "/"),
                                         ("/dev/sdc1", "/b", "ext4", "rw", "8:33", "/")]))
    usage = host.collect_disks(mounts, host.real_statvfs(tmp_path, run, mounts), GLOBS)
    assert set(usage) == {"/", "/a", "/b"} and not barrier.broken


def test_nfsd_is_never_measured():
    """The NFS server's control filesystem answers zeros (read on a real host, 2026-11-23: f_blocks, f_bfree, f_bavail,
    f_files and f_ffree all 0); asked through a child each run it costs one child for nothing."""
    assert "nfsd" in host.SKIP_FS
    mounts = host.read_mounts(mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/"),
                                         ("nfsd", "/proc/fs/nfsd", "nfsd", "rw,relatime", "0:52", "/")]))
    assert host.disk_targets(mounts, GLOBS) == ["/"]


@pytest.mark.parametrize("fstype, target", [
    ("resctrl", "/sys/fs/resctrl"), ("binder", "/dev/binderfs"), ("xenfs", "/proc/xen"),
    ("smackfs", "/sys/fs/smackfs"), ("functionfs", "/dev/ffs"), ("gadgetfs", "/dev/gadget"),
    ("ocfs2_dlmfs", "/dlm"), ("apparmorfs", "/sys/kernel/security/apparmor"),
    ("fuse.vmware-vmblock", "/run/vmblock-fuse"),
])
def test_a_type_whose_statfs_answers_every_count_0_for_good_is_never_measured(fstype, target):
    """R89: with a 0 used and 0 available answer now an `unread:` warn, these types would show a warn that never ends.
    The kernel's eight were read at the v7.0.14 source (their statfs is simple_statfs, or kernfs's, which calls it);
    fuse.vmware-vmblock at open-vm-tools stable-12.5.0 (a FUSE daemon with no statfs of its own, which libfuse 3.17.4
    answers with every count 0). Each is named as mountinfo's type column shows it: the kernel's name for the kernel's
    eight, `fuse.` and the subtype its program mounts with for vmblock."""
    mounts = host.read_mounts(mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/"),
                                         (fstype, target, fstype, "rw,relatime", "0:52", "/")]))
    assert host.disk_targets(mounts, GLOBS) == ["/"]


# -- nvme and ssd ----------------------------------------------------------------------------------

def nvme(ctrl, **smart):
    return {"ctrl": ctrl, "smart": smart, "temp": 40.0, "model": "M"}


def test_nvme_critical_warning_is_fail():
    f = host.judge_nvme([nvme("nvme0", critical_warning=4, percent_used=1, media_errors=0)])
    assert keys(f) == [("fail", "nvme:nvme0")]


def test_nvme_wear_and_media_errors_warn():
    f = host.judge_nvme([nvme("nvme1", critical_warning=0, percent_used=90, media_errors=3),
                         nvme("nvme2", critical_warning=0, percent_used=89, media_errors=0), nvme("nvme3")])
    assert keys(f) == [("warn", "nvme-wear:nvme1"), ("warn", "nvme-media:nvme1")]


def test_nvme_garbage_values_are_unknown_not_a_crash():
    bad = [nvme("nvme0", critical_warning=None, percent_used=1), nvme("nvme1", percent_used="x"),
           nvme("nvme2", media_errors=[1]), nvme("nvme3", critical_warning=True), {"ctrl": "nvme4", "smart": []},
           {"ctrl": "nvme5", "smart": None}, nvme("nvme6")]
    assert host.judge_nvme(bad).findings == []
    assert host.nvme_summary(bad + [nvme("nvme7", critical_warning=0)]) == "{{ok:ok}} (1) · {{dim:7 unknown}}"


def test_read_nvme_json_via_run_cmd(tmp_path):
    (tmp_path / "sys/class/nvme/nvme0").mkdir(parents=True)
    (tmp_path / "sys/class/nvme/nvme0/model").write_text("NV1000 \n")
    (tmp_path / "sys/class/nvme/nvme0/hwmon8").mkdir()
    (tmp_path / "sys/class/nvme/nvme0/hwmon8/temp1_input").write_text("41850\n")
    (tmp_path / "sys/class/nvme/nvme0/nvme0n1").mkdir()
    calls = []
    run = fake_run({("nvme", "smart-log", "/dev/nvme0"): (0, json.dumps({"critical_warning": 0, "percent_used": 3}), "")}, calls)
    devs = host.collect_nvme(tmp_path, run)
    assert devs[0]["ctrl"] == "nvme0" and devs[0]["temp"] == pytest.approx(41.85) and devs[0]["model"] == "NV1000"
    assert devs[0]["smart"]["percent_used"] == 3
    assert devs[0]["serial"] == ""    # no serial file: empty, and so no written-bytes metric
    assert calls == [["nvme", "smart-log", "/dev/nvme0", "-o", "json"]]
    (tmp_path / "sys/class/nvme/nvme0/serial").write_text("  2337E8A1B2C3        \n")    # padded, as sysfs gives it
    assert host.collect_nvme(tmp_path, run)[0]["serial"] == "2337E8A1B2C3"


def test_written_name_follows_the_drive_not_the_controller():
    name = host.written_name("CT2000T700SSD3", "2337E8A1B2C3")
    assert re.fullmatch(r"CT2000T700SSD3-[0-9a-f]{8}", name), name
    assert host.written_name("CT2000T700SSD3", "2337E8A1B2C3") == name    # the same on every run and host
    assert host.written_name("CT2000T700SSD3", "2337E8A1B2C4") != name    # another drive of the model: its own name
    assert host.written_name("Sabrent Rocket 4.0 1TB", "S1").startswith("Sabrent_Rocket_4_0_1TB-")
    assert host.written_name("??", "S1").startswith("nvme-")    # nothing of the model left: a slug all the same
    assert host.written_name("NV1", "") is None and host.written_name("NV1", None) is None
    long_model = "WD PC SN5000S SDEQTSJ-1T00-1002 WITH A VERY LONG NAME"
    long_name = "nvme_written_bytes." + host.written_name(long_model, "S1")
    assert len(long_name) == 64    # the whole name fits where Report.metric cuts one, its hash kept


def test_nvme_written_reads_whole_counts_only():
    assert host.nvme_written({"data_units_written": 81228534}) == 81228534 * 512000
    assert host.nvme_written({"data_units_written": "81228534"}) == 81228534 * 512000    # a 128-bit count as text
    assert host.nvme_written({"data_units_written": 81228534.0}) == 81228534 * 512000
    assert host.nvme_written({"data_units_written": 0}) == 0
    for bad in (True, -1, 1.5, "", "1e9", "x", "１２", None, [1]):
        assert host.nvme_written({"data_units_written": bad}) is None, bad
    assert host.nvme_written({}) is None and host.nvme_written(None) is None and host.nvme_written([]) is None


def test_main_writes_each_drives_lifetime_writes(tmp_path, monkeypatch):
    root = build_root(tmp_path)
    write(root / "sys/class/nvme/nvme0/serial", "S1\n")
    smart = {"critical_warning": 0, "percent_used": 2, "media_errors": 0, "data_units_written": 1000}
    table = {**RUN_TABLE, ("nvme", "smart-log", "/dev/nvme0"): (0, json.dumps(smart), "")}
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    host.main([], root=root, run=fake_run(table), interval=0, out=out)
    metrics = dict(l.split() for l in parse_output(out.getvalue())["metrics"][0].splitlines())
    assert metrics["nvme_written_bytes." + host.written_name("NV1", "S1")] == "512000000"
    bare = io.StringIO()    # the fixture's own drive has no serial file and no count: no such metric
    host.main([], root=build_root(tmp_path / "bare"), run=fake_run(RUN_TABLE), interval=0, out=bare)
    assert not any(l.startswith("nvme_written_bytes.") for l in parse_output(bare.getvalue())["metrics"][0].splitlines())


def test_nvme_mounts_name_the_filesystem_each_controller_holds():
    mounts = host.read_mounts(mountinfo([
        ("/dev/nvme1n1", "/media/b", "f2fs", "rw", "259:1", "/"), ("/dev/nvme1n1", "/media/a", "f2fs", "rw", "259:1", "/"),
        ("/dev/nvme2n1p3", "/var", "ext4", "rw", "259:3", "/"), ("/dev/nvme3n1", "/media/unmeasured", "xfs", "rw", "259:4", "/"),
        ("/dev/nvme10n1", "/media/ten", "f2fs", "rw", "259:5", "/"), ("/dev/sda1", "/", "ext4", "rw", "8:1", "/"),
        ("/dev/nvme4n1-fake", "/media/fake", "f2fs", "rw", "259:6", "/")]))
    usage = {"/media/a": (10, 100), "/media/b": (20, 100), "/var": (5, 50), "/media/ten": (1, 2), "/media/fake": (1, 1), "/": (1, 1)}
    assert host.nvme_mounts(mounts, usage) == {"nvme1": ("/media/a", 10, 100), "nvme2": ("/var", 5, 50), "nvme10": ("/media/ten", 1, 2)}


def test_nvme_detail_has_power_on_hours_and_the_mount(tmp_path, monkeypatch):
    """Found in the live check: hwstat's NVMe table had Hours, Mount and Used."""
    root = build_root(tmp_path)
    write(root / "proc/self/mountinfo", mountinfo([("/dev/nvme0n1p2", "/boot", "ext4", "rw", "259:2", "/"),
                                                   ("/dev/sda1", "/", "ext4", "rw", "8:1", "/")]))
    smart = {"critical_warning": 0, "percent_used": 2, "media_errors": 0, "power_on_hours": 14400}
    table = {**RUN_TABLE, ("nvme", "smart-log", "/dev/nvme0"): (0, json.dumps(smart), "")}
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    host.main(["--detail"], root=root, run=fake_run(table), interval=0, out=out)
    section = out.getvalue().split("### NVMe")[1].split("###")[0]
    assert "| Device | Model | Health | Temp | Wear | Media errors | Power-on hours | Mount | Used |" in section
    assert re.search(r"\| nvme0 \| NV1 \| ok \| - \| 2% \| 0 \| 14400 \| /boot \| \S+ \w+ of \S+ \w+ \|", section), section
    bare = io.StringIO()    # no power_on_hours and no NVMe mount: dashes, not a crash
    host.main(["--detail"], root=build_root(tmp_path / "other"), run=fake_run(RUN_TABLE), interval=0, out=bare)
    assert re.search(r"\| nvme0 \| NV1 \| ok \| - \| 2% \| 0 \| - \| - \| - \|", bare.getvalue())


def sys_block(tmp_path, name, rotational):
    d = tmp_path / "sys/block" / name / "queue"
    d.mkdir(parents=True)
    (d / "rotational").write_text("%d\n" % rotational)


def test_rotational_disks_are_never_queried(tmp_path):
    sys_block(tmp_path, "sda", 0)
    sys_block(tmp_path, "sdb", 1)
    sys_block(tmp_path, "sdc", 1)
    sys_block(tmp_path, "nvme0n1", 0)
    sys_block(tmp_path, "sr0", 0)
    ssds, hdds = host.list_sd_disks(tmp_path)
    assert ssds == ["sda"] and hdds == ["sdb", "sdc"]
    calls = []
    run = fake_run({("smartctl",): (0, json.dumps({"smart_status": {"passed": True}}), "")}, calls)
    health = host.collect_ssd_health(ssds, run)
    assert health == {"sda": "ok"}
    assert calls == [["smartctl", "-n", "standby,3", "-H", "-j", "/dev/sda"]]


ASLEEP = (3, json.dumps({"json_format_version": [1, 0], "smartctl": {"version": [7, 5], "messages": [
    {"string": "Device is in STANDBY mode, exit(3)", "severity": "information"}], "exit_status": 3},
    "device": {"name": "/dev/sda", "type": "sat", "protocol": "ATA"}, "power_mode": {"ata_value": 0, "name": "STANDBY"}}), "")
#   smartctl 7.5's real answer to `-n standby,3 -H -j`, with the disk's own answer to CHECK POWER MODE read as standby's
#   (2026-12-24); before 7.5 it has no `power_mode`


def test_ssd_health_states():
    passed = (0, json.dumps({"smart_status": {"passed": True}}), "")
    failed = (4, json.dumps({"smart_status": {"passed": False}}), "")
    assert host.ssd_health(fake_run({("smartctl",): passed}), "sda") == "ok"
    assert host.ssd_health(fake_run({("smartctl",): failed}), "sda") == "fail"
    assert host.ssd_health(fake_run({("smartctl",): ASLEEP}), "sda") == "standby"
    unopened = (2, json.dumps({"smartctl": {"exit_status": 2}}), "")    # the status a sleeping disk has by default
    assert host.ssd_health(fake_run({("smartctl",): unopened}), "sda") is None
    assert host.ssd_health(fake_run({}), "sda") is None
    assert host.ssd_health(fake_run({("smartctl",): (1, "not json", "")}), "sda") is None
    f = host.judge_ssds({"sda": "fail", "sdb": "standby", "sdc": "ok", "sdd": None})
    assert keys(f) == [("fail", "smart:sda")]


# -- units -----------------------------------------------------------------------------------------

def test_failed_core_unit_is_fail_other_is_warn_with_restart_action():
    r = host.judge_units(failed={"logrotate.service": "loaded", "frps.service": "loaded"}, states={}, core=host.load_hosts(HOSTS_TXT)["vps"]["core"])
    assert ("warn", "unit:logrotate.service") in keys(r) and ("fail", "unit:frps.service") in keys(r)
    acts = {a.args["unit"]: a for a in r.actions if a.tool == "unit-restart"}
    assert acts["logrotate.service"].args == {"unit": "logrotate.service"}
    assert acts["logrotate.service"].tool == "unit-restart" and acts["logrotate.service"].label == "Restart logrotate.service"
    assert acts["logrotate.service"].for_key == "unit:logrotate.service"
    text = {f.key: f.text for f in r.findings}
    assert text["unit:frps.service"] == "frps.service failed"


def test_a_failed_scope_slice_device_or_target_gets_no_restart_button():
    # vm1's renderer leaves failed transient scopes behind; systemctl cannot restart them (2026-11-01 live page), and
    # unit-restart takes no target
    failed = ["h3cap-t2v226-1793587750.scope", "user-1000.slice", "dev-sdz.device", "app.target", "logrotate.service"]
    r = host.judge_units(failed=dict.fromkeys(failed, "loaded"), states={}, core=[])
    assert {k for _, k in keys(r)} == {"unit:" + u for u in failed}    # every failure is still reported
    assert [a.args["unit"] for a in r.actions if a.tool == "unit-restart"] == ["logrotate.service"]


def test_a_failed_units_row_has_its_log_one_tap_away():
    # why it failed, without the Tools list and typing the unit: Restart alone didn't settle a unit that failed twice in a week
    r = host.judge_units(failed={"app.service": "loaded", "user-1000.slice": "loaded"},
                         states={"tailscaled.service": host.State("loaded", "failed", "failed", "enabled")}, core=[])
    logs = [(a.label, a.args, a.for_key) for a in r.actions if a.tool == "journal"]
    assert logs == [("Log", {"unit": "app.service", "since": "7d"}, "unit:app.service"),
                    ("Log", {"unit": "user-1000.slice", "since": "7d"}, "unit:user-1000.slice"),
                    ("Log", {"unit": "tailscaled.service", "since": "7d"}, "tailscaled")]
    assert [a.tool for a in r.actions if a.for_key == "unit:app.service"] == ["unit-restart", "journal"]    # the fix first
    unit, since, texts, lines = load_run("journal").parse(["unit=app.service", "since=7d"], 1_800_000_000)    # what it takes
    assert (unit, since, lines) == ("app.service", 1_800_000_000 - 7 * 86400, 400)


def test_a_container_that_is_down_has_its_log_one_tap_away():
    r = host.judge_units({}, {}, [], {"web-db": False, "web": True, "asked": None})
    assert keys(r) == [("fail", "container:web-db")]
    assert r.actions == [("Log", "journal", {"unit": "docker:web-db", "since": "7d"}, "container:web-db")]
    unit, since, texts, lines = load_run("journal").parse(["unit=docker:web-db", "since=7d"], 1_800_000_000)    # what it takes
    assert (unit, since, lines) == ("docker:web-db", 1_800_000_000 - 7 * 86400, 400)


def test_a_core_units_red_row_has_its_log_one_tap_away_too():
    # these push to the phone and have no Restart: why it is down is what the row can offer
    st = {"a.service": ("loaded", "inactive"), "d.service": ("not-found", "inactive"),
          "b.service": host.State("loaded", "activating", "auto-restart", "enabled", "b.service"),
          "c.service": host.State("masked", "inactive", "dead", "", "c.service")}
    r = host.judge_units([], st, list(st))
    assert [(a.tool, a.args, a.for_key) for a in r.actions] == [
        ("journal", {"unit": u, "since": "7d"}, "core:" + u) for u in ("a.service", "b.service", "c.service")]


def test_a_masked_failed_unit_gets_no_restart_button():
    # masked on purpose (`systemctl mask --now`), it can stay marked failed; systemctl refuses to start a masked unit,
    # and a Restart would argue against the mask
    failed = {"firmware-refresh.timer": "masked", "llm.service": "masked", "logrotate.service": "loaded"}
    r = host.judge_units(failed=failed, states={}, core=["llm.service"])
    assert keys(r) == [("warn", "unit:firmware-refresh.timer"), ("fail", "unit:llm.service"),
                       ("warn", "unit:logrotate.service")]    # still reported, at its usual level
    text = {f.key: f.text for f in r.findings}
    assert text["unit:firmware-refresh.timer"] == ("firmware-refresh.timer failed and is masked; systemctl "
                                                   "reset-failed clears the mark")
    assert text["unit:logrotate.service"] == "logrotate.service failed"
    assert [a.args["unit"] for a in r.actions if a.tool == "unit-restart"] == ["logrotate.service"]


def test_update_units_are_left_to_the_updates_card():
    r = host.judge_units(failed=dict.fromkeys(["update.service", "apt-daily-upgrade.service",
                                                       "dnf-automatic.service"], "loaded"),
                         states={}, core=["llm.service"])
    assert r.findings == [] and r.actions == []


def test_activating_core_service_is_not_failed():
    st = {"llm.service": ("loaded", "activating"), "sshd.service": ("loaded", "reloading"),
          "a.service": ("loaded", "deactivating")}
    r = host.judge_units([], st, ["llm.service", "sshd.service", "a.service"])
    assert r.findings == []


def test_stopped_core_service_is_fail():
    st = {"llm.service": ("loaded", "inactive"), "sshd.service": ("loaded", "active")}
    r = host.judge_units([], st, ["llm.service", "sshd.service"])
    assert keys(r) == [("fail", "core:llm.service")]
    assert r.findings[0].text == "llm.service is not running"


def test_core_unit_not_found_is_a_warn_about_hosts_txt():
    r = host.judge_units([], {"gone.service": ("not-found", "inactive")}, ["gone.service"])
    assert keys(r) == [("warn", "core:gone.service")]
    assert r.findings[0].text == "gone.service not found on this host (check hosts.txt)"


@pytest.mark.parametrize("load", ["masked", "bad-setting", "error"])
def test_a_core_unit_that_cannot_load_and_is_not_running_is_fail(load):    # I8
    st = {"frps.service": host.State(load, "inactive", "dead", "", "frps.service"),
          "llm.service": host.State(load, "active", "running", "", "llm.service")}    # masked while running: up
    r = host.judge_units([], st, ["frps.service", "llm.service"])
    assert keys(r) == [("fail", "core:frps.service")] and r.findings[0].text == "frps.service cannot start (%s)" % load
    failed = {"frps.service": host.State(load, "failed", "failed", "", "frps.service")}
    assert keys(host.judge_units({"frps.service": "loaded"}, failed, ["frps.service"])) == [("fail", "unit:frps.service")]


def test_core_unit_in_auto_restart_is_fail():
    st = {"llm.service": host.State("loaded", "activating", "auto-restart", "enabled", "llm.service"),
          "frps.service": host.State("loaded", "activating", "start", "enabled", "frps.service")}
    r = host.judge_units([], st, ["llm.service", "frps.service"])
    assert keys(r) == [("fail", "core:llm.service")] and r.findings[0].text == "llm.service keeps restarting"


def test_auto_restart_queued_counts_too():
    st = {"llm.service": host.State("loaded", "activating", "auto-restart-queued", "enabled", "llm.service")}
    assert keys(host.judge_units([], st, ["llm.service"])) == [("fail", "core:llm.service")]


def test_failed_core_unit_matches_through_its_alias():
    st = {"sshd.service": host.State("loaded", "failed", "failed", "enabled", "ssh.service")}
    r = host.judge_units({"ssh.service": "loaded"}, st, ["sshd.service"])
    assert keys(r) == [("fail", "unit:ssh.service")]


def test_a_failed_core_unit_is_reported_once():
    st = {"llm.service": ("loaded", "failed")}
    r = host.judge_units({"llm.service": "loaded"}, st, ["llm.service"])
    assert keys(r) == [("fail", "unit:llm.service")]


TS_INACTIVE = host.State("loaded", "inactive", "dead", "enabled")


def test_tailscaled_installed_but_disabled_is_left_alone():
    for enabled in ("disabled", "static", "masked", ""):
        off = host.State("loaded", "inactive", "dead", enabled)
        assert host.judge_units([], {"tailscaled.service": off}, []).findings == []
    on = host.State("loaded", "inactive", "dead", "enabled-runtime")
    assert keys(host.judge_units([], {"tailscaled.service": on}, [])) == [("fail", "tailscaled")]


def test_tailscaled_down_is_fail_and_absent_is_fine():
    down = host.judge_units([], {"tailscaled.service": TS_INACTIVE}, [])
    assert keys(down) == [("fail", "tailscaled")] and down.findings[0].text == "tailscaled is inactive"
    r = host.judge_units({"tailscaled.service": "loaded"}, {"tailscaled.service": host.State("loaded", "failed", "failed", "enabled")}, [])
    assert keys(r) == [("fail", "tailscaled")]    # once, with the button
    assert r.actions[0].args == {"unit": "tailscaled.service"} and r.actions[0].for_key == "tailscaled"
    for ok in ("active", "activating", "reloading"):
        assert host.judge_units([], {"tailscaled.service": host.State("loaded", ok, "", "enabled")}, []).findings == []
    assert host.judge_units([], {"tailscaled.service": ("not-found", "inactive")}, []).findings == []
    assert host.judge_units([], {}, []).findings == []


def test_nextcloud_container_ignored_while_update_runs():
    cont = {"nextcloud-aio-nextcloud": False}
    r = host.judge_units([], {"update.service": ("loaded", "activating")}, [], cont)
    assert r.findings == []
    r = host.judge_units([], {"update.service": ("loaded", "active")}, [], cont)
    assert r.findings == []
    r = host.judge_units([], {"update.service": ("loaded", "inactive")}, [], cont)
    assert keys(r) == [("fail", "container:nextcloud-aio-nextcloud")]
    assert r.findings[0].text == "nextcloud-aio-nextcloud is not running"
    assert host.judge_units([], {}, [], {"nextcloud-aio-nextcloud": True}).findings == []
    assert host.judge_units([], {}, [], {"nextcloud-aio-nextcloud": None}).findings == []


def test_parse_show_pairs_by_order_so_aliases_match():
    text = "Id=ssh.service\nLoadState=loaded\nActiveState=active\n\nId=nope.service\nLoadState=not-found\nActiveState=inactive\n"
    st = host.parse_show(text, ["sshd.service", "nope.service"])
    assert st["sshd.service"] == host.State("loaded", "active", "", "", "ssh.service")
    assert st["nope.service"].load == "not-found" and st["nope.service"].active == "inactive"
    # a count mismatch falls back to the Id
    st = host.parse_show("Id=a.service\nLoadState=loaded\nActiveState=active\n", ["a.service", "b.service"])
    assert list(st) == ["a.service"] and st["a.service"].active == "active"


def test_parse_failed():
    text = "● a.service loaded failed failed A thing\nb.timer  loaded failed failed B\n\nnot a unit line here\n"
    assert host.parse_failed(text) == {"a.service": "loaded", "b.timer": "loaded"}
    # a unit masked on purpose and still marked failed, as `systemctl --failed` lists it (seen on a systemd host)
    assert host.parse_failed("x.timer masked failed failed x.timer\n") == {"x.timer": "masked"}


def test_collect_units_makes_one_show_call(tmp_path):
    calls = []
    show = "Id=a.service\nLoadState=loaded\nActiveState=active\n\nId=tailscaled.service\nLoadState=loaded\nActiveState=active\n\nId=update.service\nLoadState=loaded\nActiveState=inactive\n"
    run = fake_run({("systemctl", "list-units"): (0, "x.service loaded failed failed X\n", ""),
                    ("systemctl", "show"): (0, show, "")}, calls)
    failed, st = host.collect_units(["a.service"], run)
    assert failed == {"x.service": "loaded"} and st["tailscaled.service"].active == "active"
    shows = [c for c in calls if c[:2] == ["systemctl", "show"]]
    assert len(shows) == 1 and shows[0][:4] == ["systemctl", "show", "-p", "Id,LoadState,ActiveState,SubState,UnitFileState"]
    assert shows[0][4:] == ["a.service", "tailscaled.service", "update.service"]


def test_containers_are_asked_in_one_inspect_and_only_a_running_one_is_up():
    """docker's real shape for a list with a name it has no container of: a line a container on stdout, an error line a
    missing name on stderr, exit 1. A container in a restart loop is `restarting` (its State.Running is true)."""
    calls = []
    answer = (1, "/a running\n/b restarting\n/c exited\n/d paused\n", "Error response from daemon: No such container: e\n")
    got = host.collect_containers(["a", "b", "c", "d", "e"], fake_run({("docker",): answer}, calls))
    assert got == {"a": True, "b": False, "c": False, "d": False, "e": False}
    assert calls == [["docker", "inspect", "--type", "container", "-f", "{{.Name}} {{.State.Status}}",
                      "a", "b", "c", "d", "e"]]
    assert host.collect_containers([], fake_run({}, calls)) == {} and len(calls) == 1    # none watched: nothing asked


def test_a_container_down_before_the_update_keeps_its_finding_through_it(tmp_path, monkeypatch):
    """Through the real Engine. While update.service runs, a container that isn't up is not judged: one that was down
    before holds (no "Resolved", no second push), and one the update has down to recreate it opens nothing."""
    monkeypatch.setenv("HK_HOST", "web1")
    engine = make_engine(tmp_path / "engine")

    def run(status, update, times):
        for _ in range(times):
            out = io.StringIO()
            table = {("systemctl", "list-units"): (0, "", ""),
                     ("systemctl", "show"): (0, "Id=update.service\nLoadState=loaded\nActiveState=%s\n" % update, ""),
                     ("docker",): (0, "/web-app %s\n" % status, "")}
            assert host.main([], root=tmp_path, run=fake_run(table), interval=0, out=out) == 0
            feed(engine, "host", "web1", [], extra=out.getvalue())
        return parse(out.getvalue())

    try:
        run("running", "inactive", 1)
        assert run("exited", "activating", 3).unknown != {} and open_idents(engine) == set()    # being recreated
        run("restarting", "inactive", 2)    # a crash loop is not up
        wait(engine)
        assert open_idents(engine) == {"container:web-app"} and kinds(engine) == ["fail"]
        assert run("exited", "activating", 4).unknown == {
            "container:web-app": "web-app is not up, and is not judged while the update runs"}
        assert run("running", "activating", 1).unknown == {}    # up again while the update still runs: it may close
        run("exited", "activating", 3)
        run("exited", "inactive", 2)
        assert open_idents(engine) == {"container:web-app"} and kinds(engine) == ["fail"]
        run("running", "inactive", 2)
        assert open_idents(engine) == set() and kinds(engine) == ["fail", "resolved"]
    finally:
        engine.close()
        engine.store.close()


def test_container_only_a_real_answer_counts():
    def one(rc, out="", err=""):
        return host.collect_containers(["c"], fake_run({("docker",): (rc, out, err)}))["c"]
    assert one(0, "/c running\n") is True and one(0, "/c exited\n") is False
    assert one(1, "", "Error response from daemon: No such container: c") is False
    assert one(1, "", "error: no such object: c") is False
    assert one(1, "", "Error response from daemon: No such container: c-old") is None    # another name's line
    assert one(1, "", "Cannot connect to the Docker daemon at unix:///var/run/docker.sock") is None
    assert one(126) is None and one(124) is None and one(127) is None


# -- cpu, net, processes -----------------------------------------------------------------------------

def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def stat_line(user, idle):
    return "cpu  %d 0 0 %d 0 0 0 0 0 0\ncpu0 1 2 3\n" % (user, idle)


def test_cpu_and_net_rates_from_two_snapshots(tmp_path):
    write(tmp_path / "proc/stat", stat_line(100, 900))
    a = host.cpu_times(tmp_path)
    write(tmp_path / "proc/stat", stat_line(150, 950))
    b = host.cpu_times(tmp_path)
    assert host.cpu_pct(a, b) == pytest.approx(50.0)
    assert host.cpu_pct(a, a) == 0.0
    for name, rx, tx in (("eth0", 1000, 500), ("lo", 5, 5), ("veth12", 1, 1), ("docker0", 1, 1), ("br-0123456789ab", 1, 1)):
        write(tmp_path / "sys/class/net" / name / "statistics/rx_bytes", "%d\n" % rx)
        write(tmp_path / "sys/class/net" / name / "statistics/tx_bytes", "%d\n" % tx)
    s1 = host.net_snapshot(tmp_path)
    write(tmp_path / "sys/class/net/eth0/statistics/rx_bytes", "3000\n")
    write(tmp_path / "sys/class/net/eth0/statistics/tx_bytes", "1500\n")
    write(tmp_path / "sys/class/net/lo/statistics/rx_bytes", "999999\n")
    s2 = host.net_snapshot(tmp_path)
    rates = host.net_rates(s1, s2, 2.0, tmp_path)
    assert rates["eth0"] == (1000.0, 500.0)
    assert host.net_totals(rates, tmp_path) == (1000.0, 500.0)    # lo, veth, docker and br- are skipped


def test_tunnels_are_not_summed(tmp_path):
    for name in ("eth0", "tailscale0", "wg0", "tun1"):
        write(tmp_path / "sys/class/net" / name / "statistics/rx_bytes", "10\n")
        write(tmp_path / "sys/class/net" / name / "statistics/tx_bytes", "10\n")
    s1 = host.net_snapshot(tmp_path)
    for name in ("eth0", "tailscale0", "wg0", "tun1"):
        write(tmp_path / "sys/class/net" / name / "statistics/rx_bytes", "110\n")
    rates = host.net_rates(s1, host.net_snapshot(tmp_path), 1.0, tmp_path)
    assert host.net_totals(rates, tmp_path) == (100.0, 0.0)


def test_bridge_with_ports_is_not_summed_twice(tmp_path):
    for name in ("eth0", "vmbr0"):
        write(tmp_path / "sys/class/net" / name / "statistics/rx_bytes", "10\n")
        write(tmp_path / "sys/class/net" / name / "statistics/tx_bytes", "10\n")
    write(tmp_path / "sys/class/net/vmbr0/brif/eth0/x", "")
    s1 = host.net_snapshot(tmp_path)
    write(tmp_path / "sys/class/net/eth0/statistics/rx_bytes", "110\n")
    write(tmp_path / "sys/class/net/vmbr0/statistics/rx_bytes", "110\n")
    rates = host.net_rates(s1, host.net_snapshot(tmp_path), 1.0, tmp_path)
    assert host.net_totals(rates, tmp_path) == (100.0, 0.0)


def proc(tmp_path, pid, comm, ticks, rss_pages, start=0):
    fields = ["S"] + ["0"] * 10 + [str(ticks), "0"] + ["0"] * 6 + [str(start)] + ["0"] * 3    # start: field 22
    write(tmp_path / "proc" / str(pid) / "stat", "%d (%s) %s\n" % (pid, comm, " ".join(fields)))
    write(tmp_path / "proc" / str(pid) / "statm", "100 %d 0 0 0 0 0\n" % rss_pages)


def test_top_processes(tmp_path):
    names = {1: "a", 2: "b (x)", 3: "c", 4: "d", 5: "e"}
    for pid, name in names.items():
        proc(tmp_path, pid, name, 100 * pid, 1000 * (6 - pid))
    s1 = host.proc_snapshot(tmp_path, self_pid=99)
    for pid, name in names.items():
        proc(tmp_path, pid, name, 100 * pid + 10 * pid * pid, 1000 * (6 - pid))
    s2 = host.proc_snapshot(tmp_path, self_pid=99)
    assert s1[2][1] == "b (x)"
    cpu, mem = host.top_procs(s1, s2, 1.0, clk_tck=100, page_size=4096, n=3)
    assert [p[2] for p in cpu] == ["e", "d", "c"]
    assert cpu[0][0] == pytest.approx(250.0)    # 250 ticks at 100 Hz over 1 s
    assert [p[2] for p in mem] == ["a", "b (x)", "c"] and mem[0][0] == 1000 * 5 * 4096


def test_the_tool_leaves_out_the_pid_its_own_proc_names_self(tmp_path):
    """The tool leaves itself out by the pid the table's own `self` link names. A fixture's table has none, so a fixture
    process numbered like the test's own process is kept: leaving out os.getpid() dropped the busy VM of
    test_vm_is_no_memory_hog_but_still_a_cpu_hog (pid 100) whenever the pytest worker running it was pid 100. A real
    /proc still leaves out this process."""
    from pathlib import Path
    proc(tmp_path, os.getpid(), "busy", 100, 5)
    assert os.getpid() in host.proc_snapshot(tmp_path)
    real = host.proc_snapshot(Path("/"))
    assert os.getpid() not in real and os.getppid() in real


def test_process_names_stay_text():
    assert host.cell("a`b\nfail [x] y") == "a`b fail [x] y"    # one line: it cannot start a block or a finding
    for bad in ("```", "\n```status", "| x |", "<script>", "javascript:", "{\"label\"}"):
        c = host.cell(bad)
        assert "\n" not in c and c == c.strip() and "|" not in c.replace("\\|", "")


# -- the whole run -----------------------------------------------------------------------------------

SENSORS = {"k10temp-pci-00c3": {"Adapter": "PCI", "Tctl": {"temp1_input": 54.5}, "Tccd1": {"temp1_input": 50.0}},
           "spd5118-i2c-1-51": {"Adapter": "x", "temp1": {"temp1_input": 47.0}},
           "spd5118-i2c-1-53": {"Adapter": "x", "temp1": {"temp1_input": 48.25}}}


def sensors_says(chips):
    """What `sensors -j NAME...` prints on a host with these chips (3.6.2): one object a name, an empty one for a name with none."""
    return "".join(json.dumps({n: c for n, c in chips.items() if fnmatch.fnmatchcase(n, name)}) + "\n"
                   for name in host.SENSOR_CHIPS)


def build_root(tmp_path):
    write(tmp_path / "proc/stat", stat_line(100, 900))
    write(tmp_path / "proc/meminfo", "MemTotal: 262144000 kB\nMemAvailable: 150000000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\nCached: 1000 kB\n")
    write(tmp_path / "proc/loadavg", "1.50 1.00 0.50 1/100 1234\n")
    write(tmp_path / "proc/cpuinfo", "model name\t: Test CPU\ncpu MHz\t\t: 3100.0\n")
    (tmp_path / "boot").mkdir()
    write(tmp_path / "proc/self/mountinfo", mountinfo([("/dev/sda1", "/", "ext4", "rw", "8:1", "/"),
                                                       ("/dev/sda2", "/boot", "ext4", "rw", "8:2", "/"),
                                                       ("mergerfs", "/srv/pool", "fuse.mergerfs", "rw", "0:40", "/")]))
    for dev, name in (("8:1", "sda1"), ("8:2", "sda2")):    # each ext4's error count, as a real host has: 0
        ext4_sys(tmp_path, dev, name, "0", "../../devices/pci0000:00/0000:00:12.0/ata1/host0/target0:0:0/0:0:0:0/block/sda/"
                 + name)
    proc(tmp_path, 7, "worker", 100, 5000)
    write(tmp_path / "sys/class/net/eth0/statistics/rx_bytes", "1000\n")
    write(tmp_path / "sys/class/net/eth0/statistics/tx_bytes", "1000\n")
    write(tmp_path / "sys/class/net/eth0/operstate", "up\n")
    write(tmp_path / "sys/class/nvme/nvme0/model", "NV1\n")
    sys_block(tmp_path, "sda", 0)
    sys_block(tmp_path, "sdb", 1)
    return tmp_path


RUN_TABLE = {
    ("sensors", "-j"): (0, sensors_says(SENSORS), ""),
    ("nvme", "smart-log", "/dev/nvme0"): (0, json.dumps({"critical_warning": 0, "percent_used": 2, "media_errors": 0}), ""),
    ("smartctl",): (0, json.dumps({"smart_status": {"passed": True}}), ""),
    ("systemctl", "list-units"): (0, "frps.service loaded failed failed FRP\n", ""),
    ("systemctl", "show"): (0, "Id=x\nLoadState=loaded\nActiveState=active\n", ""),
}


def parse_output(text):
    blocks = {}
    for m in re.finditer(r"```(\w+)\n(.*?)\n```", text, re.S):
        blocks.setdefault(m.group(1), []).append(m.group(2))
    return blocks


def test_main_local_fixture(tmp_path, monkeypatch):
    root = build_root(tmp_path)
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    rc = host.main([], root=root, run=fake_run(RUN_TABLE), interval=0, out=out)
    assert rc == 0
    text = out.getvalue()
    graph = parse(text).charts    # first, then what fills up, each kind its own word for its colour: the lines and the bars have the same
    assert text.startswith("```chart\n") and graph == [{"metrics": ["host.cpu_pct", "host.mem_used_pct"], "names": ["CPU", "Memory"],
                                                        "kinds": ["cpu", "memory"], "since": "24h"}]
    bars, card = (part.split("\n") for part in drawn(text).split("\n\n")[:2])
    assert bars[0] == "| CPU | {{bar:0 cpu}} | 0% | 54 °C |"
    assert bars[1] == "| Memory | {{bar:42.8 memory}} | 43% | {{dim:143 GiB free}} |" and len(bars) == 4 and "disk}}" in bars[2]
    card = [strip_spans(line) for line in card]
    assert len(card) == 3 and card[:2] == ["CPU 3.1 GHz · load 1.50 1.00 0.50", "Memory 250 GiB · swap 0 B · DIMM 48 °C"]
    assert card[2].startswith("disks ok (2) · NVMe ok (1) · SSD ok (1) · net ↓")
    assert "Hypervisor:" not in text and "Top CPU" not in text and "Top mem" not in text    # in --detail
    assert "DIMM 48" in text and "54 °C" in text
    blocks = parse_output(text)
    metrics = dict(l.split() for l in blocks["metrics"][0].splitlines())
    for name in ("cpu_pct", "load1", "cpu_mhz", "cpu_temp_c", "mem_used_pct", "mem_avail_bytes", "swap_used_bytes",
                 "dimm_temp_c", "net_rx_bps", "net_tx_bps", "disk_pct.root", "disk_pct.boot", "nvme_temp_c.nvme0"):
        if name == "nvme_temp_c.nvme0":
            continue    # the fixture has no hwmon temperature
        assert name in metrics, name
    assert float(metrics["load1"]) == 1.5 and float(metrics["dimm_temp_c"]) == 48.25
    assert "cpu_pressure" not in metrics and "mem_pressure" not in metrics    # no PSI in the fixture: no metric
    assert "srv_pool" not in text
    assert any(l.startswith("fail [unit:frps.service]") for l in blocks["status"][0].splitlines())
    action = json.loads(blocks["action"][0])
    assert action == {"label": "Restart frps.service", "tool": "unit-restart",
                      "args": {"unit": "frps.service"}, "for": "unit:frps.service"}


def test_main_detail_has_the_tables(tmp_path, monkeypatch):
    root = build_root(tmp_path)
    monkeypatch.setenv("HK_HOST", "hub")
    for plumbing in ("veth9", "lo"):
        write(root / "sys/class/net" / plumbing / "statistics/rx_bytes", "1\n")
        write(root / "sys/class/net" / plumbing / "statistics/tx_bytes", "1\n")
    out = io.StringIO()
    host.main(["--detail"], root=root, run=fake_run(RUN_TABLE), interval=0, out=out)
    text = out.getvalue()
    graph = {"metrics": ["host.cpu_pct", "host.mem_used_pct"], "names": ["CPU", "Memory"], "kinds": ["cpu", "memory"], "since": "24h"}
    assert parse(text).charts == [graph, {
        "metrics": ["host.cpu_temp_c", "host.dimm_temp_c", "host.net_rx_bps", "host.net_tx_bps"], "names": ["CPU", "DIMMs", "Received", "Sent"],
        "colors": ["blue", "lime", "lime", "blue"], "since": "24h"}]
    out = io.StringIO()    # a guest: no CPU temperature to read
    host.main(["--detail"], root=root, run=fake_run({**RUN_TABLE, ("sensors", "-j"): (1, sensors_says({}), "Specified sensor(s) not found!")}), interval=0, out=out)
    assert [c["names"] for c in parse(out.getvalue()).charts] == [graph["names"], ["Received", "Sent"]]
    for word in ("Filesystems", "NVMe", "SATA/SAS SSD", "HDDs: watched by smartd", "Interfaces", "Top processes", "Failed units"):
        assert word in text, word
    assert "| eth0 |" in text and "veth9" not in text and "| lo |" not in text


def test_sensors_is_asked_for_the_cpus_and_the_dimms_chips_alone(tmp_path):
    """With no name `sensors` reads every chip, the GPU's too: a hung GPU driver would hang it, and the CPU's and the DIMMs'
    temperatures would go from the card with the GPU's rows."""
    calls = []
    host.main([], root=build_root(tmp_path), run=fake_run(RUN_TABLE, calls), interval=0, out=io.StringIO())
    (asked,) = [c for c in calls if c[0] == "sensors"]
    names = asked[2:]
    assert asked[:2] == ["sensors", "-j"] and all(any(fnmatch.fnmatchcase(chip, n) for n in names) for chip in SENSORS)
    for chip in ("amdgpu-pci-6600", "nvme-pci-0200", "acpitz-acpi-0", "r8169_0_2a00:00-mdio-0"):    # as real hosts have them
        assert not any(fnmatch.fnmatchcase(chip, n) for n in names), chip


def test_sensors_answer_is_read_object_by_object(tmp_path):
    """One JSON object a name: 3.6.2 prints each on a line of its own, 3.6.0 over several, an empty one for a name with no chip."""
    apart = ('{"k10temp-pci-00c3":{"Adapter":"PCI adapter","Tctl":{"temp1_input":60.375000},"Tccd1":{"temp3_input":54.750000},'
             '"Tccd2":{"temp4_input":53.500000}}}\n{}\n{}\n{}\n'
             '{"spd5118-i2c-1-51":{"Adapter":"SMBus","temp1":{"temp1_input":44.500000}},'
             '"spd5118-i2c-1-53":{"Adapter":"SMBus","temp1":{"temp1_input":43.250000}}}\n\n')    # a real host's, shortened
    assert host.parse_sensors(apart, tmp_path) == {"cpu_temp": 60.375, "dimm_temp": 44.5, "dimm_temps": [44.5, 43.25],
                                                   "ccd_temps": [54.75, 53.5]}
    nothing = {"cpu_temp": None, "dimm_temp": None, "dimm_temps": [], "ccd_temps": []}
    for text in ("{\n\n}\n{\n\n}\n{\n\n}\n\n", "", None, "no such thing", "[]\n{}"):
        assert host.parse_sensors(text, tmp_path) == nothing, text
    for chip, reading in (("coretemp-isa-0000", {"Package id 0": {"temp1_input": 51.0}}),
                          ("cpu_thermal-virtual-0", {"temp1": {"temp1_input": 51.0}}),
                          ("soc_thermal-virtual-0", {"temp1": {"temp1_input": 51.0}})):
        assert host.parse_sensors(sensors_says({chip: reading}), tmp_path)["cpu_temp"] == 51.0, chip
    write(tmp_path / "sys/class/thermal/thermal_zone0/temp", "39000\n")
    assert host.parse_sensors(sensors_says({}), tmp_path)["cpu_temp"] == 39.0
    assert host.parse_sensors(apart[:-60], tmp_path)["cpu_temp"] == 60.375    # cut short: what came whole counts


def test_cpu_line_and_detail_carry_what_hwstat_showed(tmp_path, monkeypatch):
    """Found in the live check: hwstat's CPU and MEM lines had the load averages, the CPU model with its cores and
    threads, the governor, the CCD temperatures, the page cache, the swap size and every DIMM's temperature."""
    root = build_root(tmp_path)
    write(root / "proc/cpuinfo", "processor\t: 0\nmodel name\t: AMD Ryzen 5 7600 6-Core Processor\nphysical id\t: 0\ncore id\t\t: 0\n"
                                 "cpu MHz\t\t: 3100.0\n\nprocessor\t: 1\nmodel name\t: AMD Ryzen 5 7600 6-Core Processor\n"
                                 "physical id\t: 0\ncore id\t\t: 0\ncpu MHz\t\t: 3100.0\n\nprocessor\t: 2\nphysical id\t: 0\ncore id\t\t: 1\n")
    write(root / "sys/devices/system/cpu/cpu0/cpufreq/scaling_governor", "powersave\n")
    write(root / "proc/loadavg", "2.87 3.17 3.95 1/100 1234\n")
    write(root / "proc/pressure/cpu", "some avg10=71.20 avg60=64.08 avg300=40.11 total=982731\n"    # a real file's shape
                                      "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
    write(root / "proc/meminfo", "MemTotal: 4194304 kB\nMemAvailable: 1048576 kB\nCached: 524288 kB\nBuffers: 65536 kB\n"
                                 "SReclaimable: 131072 kB\nSwapTotal: 2097152 kB\nSwapFree: 1048576 kB\n")
    sensors = dict(SENSORS)
    sensors["k10temp-pci-00c3"] = dict(SENSORS["k10temp-pci-00c3"], Tccd2={"temp4_input": 61.0})
    table = {**RUN_TABLE, ("sensors", "-j"): (0, sensors_says(sensors), "")}
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    host.main(["--detail"], root=root, run=fake_run(table), interval=0, out=out)
    text = out.getvalue()
    assert re.search(r"^CPU .* · load 2\.87 3\.17 3\.95$", strip_spans(text), re.M)
    assert "load {{warn:2.87 3.17 3.95}}" in text    # CPU pressure 64, over the line
    section = text.split("### CPU and memory")[1].split("###")[0]
    for row in ("| CPU | Ryzen 5 7600 (2 cores, 3 threads) |", "| Frequency governor | powersave |",
                "| Load average 1/5/15 min | 2.87 3.17 3.95 |", "| CCD temperatures | 50 °C / 61 °C |",
                "| Memory used | 3.0 GiB of 4.0 GiB |", "| Cache (buff/cache) | 704 MiB |", "| Swap used | 1.0 GiB of 2.0 GiB |",
                "| DIMM temperatures | 47 °C / 48 °C |"):
        assert row in section, row
    plain = io.StringIO()
    host.main([], root=root, run=fake_run(table), interval=0, out=plain)
    assert "### CPU and memory" not in plain.getvalue()


def test_cache_is_free_s_buff_cache():
    assert host.buff_cache({"Cached": 100, "Buffers": 20, "SReclaimable": 3, "Shmem": 999}) == 123
    assert host.buff_cache({"Cached": 100}) == 100
    assert host.buff_cache({}) is None


def test_cpu_facts_and_load_survive_missing_files(tmp_path):
    assert host.read_loadavg(tmp_path) == []
    write(tmp_path / "proc/loadavg", "garbage\n")
    assert host.read_loadavg(tmp_path) == []
    assert host.read_cpu_facts(tmp_path) == {"model": None, "threads": None, "cores": None, "governor": None}
    assert host.cpu_memory_rows({}) == []


# -- core power from the MSR -----------------------------------------------------------------------

UNIT_MSR, CORE_MSR = host.MSR_RAPL_PWR_UNIT, host.MSR_CORE_ENERGY_STAT
ESU = 16    # 1 / 2**16 J per tick


def msr_root(tmp_path, monkeypatch, counters=None):
    """build_root plus a 4-thread, 2-core CPU (cpu0/cpu1 and cpu2/cpu3 are SMT siblings), an msr device node for cpu0
    and a fake reader for it. Returns (root, registers): registers maps (cpu, msr) to the value read there, and a
    register that is missing reads as refused (None)."""
    root = build_root(tmp_path)
    for cpu, core in ((0, 0), (1, 0), (2, 1), (3, 1)):
        write(root / ("sys/devices/system/cpu/cpu%d/topology/core_id" % cpu), "%d\n" % core)
        write(root / ("sys/devices/system/cpu/cpu%d/topology/physical_package_id" % cpu), "0\n")
    write(root / "dev/cpu/0/msr", "")
    registers = {(cpu, UNIT_MSR): ESU << 8 for cpu in range(4)}
    registers.update({(cpu, CORE_MSR): value for cpu, value in (counters or {0: 0, 2: 0}).items()})
    monkeypatch.setattr(host, "msr_read", lambda root, cpu, msr: registers.get((cpu, msr)))
    return root, registers


def test_msr_read_reads_the_register_at_its_file_offset(tmp_path):
    path = tmp_path / "dev/cpu/3/msr"
    path.parent.mkdir(parents=True)
    with open(str(path), "wb") as f:    # a sparse file: the msr driver takes the register number as the offset
        f.seek(CORE_MSR)
        f.write(struct.pack("<Q", 0xDEADBEEF12))
    assert host.msr_read(tmp_path, 3, CORE_MSR) == 0xDEADBEEF12
    assert host.msr_read(tmp_path, 3, CORE_MSR + 4096) is None    # a short read
    assert host.msr_read(tmp_path, 4, CORE_MSR) is None    # no such device


def test_core_cpus_are_one_per_physical_core(tmp_path, monkeypatch):
    root, _ = msr_root(tmp_path, monkeypatch)
    assert host.core_cpus(root) == [0, 2]
    write(root / "sys/devices/system/cpu/cpu1/topology/physical_package_id", "1\n")    # a second socket's core 0
    assert host.core_cpus(root) == [0, 1, 2]


def test_core_cpus_need_the_msr_device_to_exist_already(tmp_path):
    root = build_root(tmp_path)    # topology but no /dev/cpu/0/msr: nothing is probed, nothing is loaded
    write(root / "sys/devices/system/cpu/cpu0/topology/core_id", "0\n")
    write(root / "sys/devices/system/cpu/cpu0/topology/physical_package_id", "0\n")
    assert host.core_cpus(root) == []
    assert host.msr_read(root, 0, UNIT_MSR) is None
    assert host.core_energy_unit(root, []) is None


def test_core_energy_unit_and_snapshot_read_the_msrs(tmp_path, monkeypatch):
    root, _ = msr_root(tmp_path, monkeypatch, {0: 1234, 2: 0x1_0000_0005})    # the counter is 32 bits: high bits are masked
    assert host.core_energy_unit(root, [0, 2]) == pytest.approx(1 / 65536)
    assert host.core_energy_snapshot(root, [0, 2], 1 / 65536) == {0: 1234, 2: 5}
    assert host.core_energy_snapshot(root, [0, 2], None) == {}


def test_core_watts_survive_a_wrapped_32_bit_counter():
    unit = 1 / 65536
    before = {0: 0xFFFFFF00, 2: 1000}
    after = {0: 0x00000100, 2: 1000 + 65536 * 10}    # core 0 wrapped: 0x200 ticks; core 2 used 10 J
    assert host.core_watts(before, after, 2.0, unit) == pytest.approx((512 * unit + 10) / 2.0)
    assert host.core_watts(before, before, 2.0, unit) == 0.0


def test_core_watts_without_data_is_none():
    assert host.core_watts({}, {}, 2.0, 1.0) is None
    assert host.core_watts({0: 1}, {0: 2}, 0, 1.0) is None
    assert host.core_watts({0: 1}, {0: 2}, 2.0, None) is None
    assert host.core_watts({0: 1}, {1: 2}, 2.0, 1.0) is None    # no core in both snapshots


def test_a_refused_msr_read_drops_the_snapshot(tmp_path, monkeypatch):
    root, registers = msr_root(tmp_path, monkeypatch)
    del registers[(2, CORE_MSR)]    # one core refuses
    assert host.core_energy_snapshot(root, [0, 2], 1.0) == {}    # a partial sum would understate the cores
    del registers[(0, UNIT_MSR)]
    assert host.core_energy_unit(root, [0, 2]) is None


class FakeTime:
    """host.time stand-in: sleeping runs `on_sleep` (the counters advance) and the clock moves by the interval; the
    boot clock reads `boot` seconds (2 h by default), so a fake process started at boot is 2 h old."""
    CLOCK_BOOTTIME = 7    # Linux's clock id

    def __init__(self, on_sleep, boot=7200.0):
        self.now, self.on_sleep, self.boot = 100.0, on_sleep, boot

    def monotonic(self):
        return self.now

    def clock_gettime(self, clock):
        assert clock == self.CLOCK_BOOTTIME
        return self.boot

    def sleep(self, seconds):
        self.on_sleep()
        self.now += seconds


def test_main_shows_cores_over_package_and_the_metric(tmp_path, monkeypatch):
    root, registers = msr_root(tmp_path, monkeypatch)
    write(root / "sys/class/powercap/intel-rapl:0/energy_uj", "0\n")

    def advance():    # over the 2 s window: cores use 40 J (2 * 20 J), the package 100 J
        registers[(0, CORE_MSR)] = registers[(2, CORE_MSR)] = 20 * 65536
        write(root / "sys/class/powercap/intel-rapl:0/energy_uj", "100000000\n")
    monkeypatch.setattr(host, "time", FakeTime(advance))
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    host.main(["--detail"], root=root, run=fake_run(RUN_TABLE), interval=2, out=out)
    text = out.getvalue()
    assert re.search(r"^CPU .* · 20/50 W", text, re.M), text
    assert "| Power, cores / package | 20 W / 50 W |" in text
    metrics = dict(l.split() for l in parse_output(text)["metrics"][0].splitlines())
    assert float(metrics["cpu_core_w"]) == pytest.approx(20.0) and float(metrics["cpu_w"]) == pytest.approx(50.0)


def test_host_without_msr_shows_the_package_alone_and_no_finding(tmp_path, monkeypatch):
    root = build_root(tmp_path)    # a VM, a Pi, a VPS: no /dev/cpu/*/msr
    write(root / "sys/class/powercap/intel-rapl:0/energy_uj", "0\n")
    monkeypatch.setattr(host, "time", FakeTime(lambda: write(root / "sys/class/powercap/intel-rapl:0/energy_uj", "100000000\n")))
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    host.main(["--detail"], root=root, run=fake_run(RUN_TABLE), interval=2, out=out)
    text = out.getvalue()
    assert re.search(r"^CPU .* · 50 W", text, re.M) and "/50 W" not in text and "Power, cores" not in text
    metrics = dict(l.split() for l in parse_output(text)["metrics"][0].splitlines())
    assert "cpu_core_w" not in metrics and metrics["cpu_w"] == "50.0"
    assert all("frps.service" in l for l in parse_output(text)["status"][0].splitlines())    # only the fixture's own unit


def test_a_refused_msr_in_main_leaves_the_field_out(tmp_path, monkeypatch):
    root, registers = msr_root(tmp_path, monkeypatch)
    del registers[(2, CORE_MSR)]    # the device node exists but the read is refused (a VM exposing a fake msr)
    write(root / "sys/class/powercap/intel-rapl:0/energy_uj", "0\n")
    monkeypatch.setattr(host, "time", FakeTime(lambda: write(root / "sys/class/powercap/intel-rapl:0/energy_uj", "100000000\n")))
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    host.main([], root=root, run=fake_run(RUN_TABLE), interval=2, out=out)
    text = out.getvalue()
    assert re.search(r"^CPU .* · 50 W", text, re.M) and "cpu_core_w" not in text and "/50 W" not in text
    assert all("frps.service" in l for l in parse_output(text)["status"][0].splitlines())


def test_core_watts_need_the_package_watts(tmp_path, monkeypatch):    # M7
    root, registers = msr_root(tmp_path, monkeypatch)    # MSRs answer (a guest with ignore_msrs) but no RAPL here

    def advance():
        registers[(0, CORE_MSR)] = registers[(2, CORE_MSR)] = 20 * 65536
    monkeypatch.setattr(host, "time", FakeTime(advance))
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    host.main(["--detail"], root=root, run=fake_run(RUN_TABLE), interval=2, out=out)
    text = out.getvalue()
    assert "cpu_core_w" not in text and "cpu_w" not in text and " W" not in text.split("\n")[1]
    assert "Power, cores" not in text


def test_main_samples_before_it_runs_any_command(tmp_path, monkeypatch):
    root = build_root(tmp_path)
    monkeypatch.setenv("HK_HOST", "hub")
    events = []
    real_cpu = host.cpu_times
    monkeypatch.setattr(host, "cpu_times", lambda r: (events.append("cpu"), real_cpu(r))[1])
    inner = fake_run(RUN_TABLE)

    def run(argv, timeout=10):
        events.append("cmd")
        return inner(argv, timeout)
    host.main([], root=root, run=run, interval=0, out=io.StringIO())
    assert events[:2] == ["cpu", "cpu"] and "cmd" in events[2:]


def test_unchecked_devices_are_not_counted_as_ok():
    assert host.ssd_summary({"a": "ok", "b": "ok", "c": None, "d": "standby"}) == "{{ok:ok}} (2) · {{dim:2 unknown}}"
    assert host.ssd_summary({"a": "fail", "b": "ok"}) == "{{fail:a failing}}"
    assert host.ssd_summary({"a": "ok"}) == "{{ok:ok}} (1)"


def test_no_interfaces_table_when_only_plumbing_is_up(tmp_path, monkeypatch):
    monkeypatch.setenv("HK_HOST", "hub")
    write(tmp_path / "sys/class/net/lo/statistics/rx_bytes", "1\n")
    write(tmp_path / "sys/class/net/lo/statistics/tx_bytes", "1\n")
    out = io.StringIO()
    host.main(["--detail"], root=tmp_path, run=fake_run(), interval=0, out=out)
    assert "Interfaces" not in out.getvalue()


def test_docker_silence_is_said_in_the_detail_view(tmp_path, monkeypatch):
    monkeypatch.setenv("HK_HOST", "web1")
    out = io.StringIO()
    host.main(["--detail"], root=tmp_path, run=fake_run({("docker",): (1, "", "Cannot connect to the Docker daemon")}),
              interval=0, out=out)
    assert "Docker did not answer for: web-app" in out.getvalue()
    assert "container:" not in out.getvalue()


def test_main_survives_an_empty_root(tmp_path, monkeypatch):
    monkeypatch.setenv("HK_HOST", "kvm")
    out = io.StringIO()
    assert host.main([], root=tmp_path, run=fake_run(), interval=0, out=out) == 3    # no systemctl: incomplete
    assert drawn(out.getvalue()).startswith("| CPU | {{bar:0 cpu}} | 0% |  |\n\ndisks ")    # no memory known, nothing else of the CPU
    out = io.StringIO()
    host.main(["--detail"], root=tmp_path, run=fake_run(), interval=0, out=out)
    assert out.getvalue().startswith("KVM")    # the purpose line is in --detail


@pytest.mark.parametrize("silent", [("systemctl", "list-units"), ("systemctl", "show")])
def test_systemctl_not_answering_is_an_incomplete_run(tmp_path, monkeypatch, silent):
    root = build_root(tmp_path)
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    assert host.main(["--detail"], root=root, run=fake_run({**RUN_TABLE, silent: (124, "", "timed out")}), interval=0,
                     out=out) == host.hktool.INCOMPLETE == 3
    text = out.getvalue()
    assert "disks {{ok:ok}} (2)" in text    # everything else is still there
    # either way the failed units are unknown: without show, a core unit's alias cannot be matched either
    assert "unknown: systemctl did not answer" in text and "[unit:frps.service]" not in text


@pytest.mark.parametrize("cmd, answer, want", [
    (("nvme", "smart-log", "/dev/nvme0"), (124, "", ""), 3),    # timed out: a dying disk may be the cause
    (("nvme", "smart-log", "/dev/nvme0"), (127, "", "nvme: not found"), 0),    # no nvme-cli: a complete answer
    (("nvme", "smart-log", "/dev/nvme0"), (1, "", "ioctl failed"), 0),
    (("smartctl",), (124, "", ""), 3),
    (("smartctl",), (127, "", "smartctl: not found"), 0),
    (("smartctl",), (4, '{"smartctl": {"exit_status": 4}}', ""), 0),    # an SSD without SMART
])
def test_a_smart_read_that_times_out_is_an_incomplete_run(tmp_path, monkeypatch, cmd, answer, want):
    root = build_root(tmp_path)
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    assert host.main(["--detail"], root=root, run=fake_run({**RUN_TABLE, cmd: answer}), interval=0, out=out) == want
    if cmd[0] == "smartctl" and want == 3:
        assert "| sda | timed out |" in out.getvalue()
    if cmd[0] == "nvme":    # the NVMe table says so too: "timed out" for a timeout, "unknown" for no answer
        assert ("| nvme0 | NV1 | timed out |" in out.getvalue()) == (want == 3)
        assert ("| nvme0 | NV1 | unknown |" in out.getvalue()) == (want == 0)


UNREAD_SMART = [    # (what smartctl answers, the run's exit): none is a read of the disk's health
    ((2, json.dumps({"smartctl": {"exit_status": 2}}), ""), 0),    # the disk can't be opened or identified
    ((4, json.dumps({"smartctl": {"exit_status": 4}}), ""), 0),    # a SMART command to it failed
    ((127, "", "smartctl: not found"), 0),
    ((124, "", ""), 3),    # it timed out: the run is incomplete besides
]


@pytest.mark.parametrize("answer, want", UNREAD_SMART + [(ASLEEP, 0)], ids=["open", "command", "gone", "timeout", "asleep"])
def test_a_failing_ssd_that_then_cannot_be_read_keeps_its_finding(tmp_path, monkeypatch, answer, want):
    """Through the real Engine: a disk that failed is not gone because it stops answering."""
    root = build_root(tmp_path / "root")
    monkeypatch.setenv("HK_HOST", "hub")
    engine = make_engine(tmp_path / "engine")

    def run(smart, rc, times):
        for _ in range(times):
            out = io.StringIO()
            table = {**RUN_TABLE, ("smartctl",): smart}
            assert host.main([], root=root, run=fake_run(table), interval=0, out=out) == rc
            feed(engine, "host", "hub", [], extra=out.getvalue(), exit=rc)

    try:
        run((8, json.dumps({"smart_status": {"passed": False}}), ""), 0, 2)
        wait(engine)
        assert "smart:sda" in open_idents(engine) and "fail" in kinds(engine)
        run(answer, want, 5)
        assert "smart:sda" in open_idents(engine) and "resolved" not in kinds(engine)
        run((0, json.dumps({"smart_status": {"passed": True}}), ""), 0, 2)    # it answers again, and passes
        assert "smart:sda" not in open_idents(engine)
    finally:
        engine.close()
        engine.store.close()


def test_a_failing_ssd_that_goes_to_sleep_keeps_its_finding_and_a_pulled_one_loses_it(tmp_path, monkeypatch):
    """Through the real Engine. The sleeping disk is asked the one way that never wakes it, and the run stays whole; a
    healthy disk that sleeps opens nothing and draws nothing."""
    root = build_root(tmp_path / "root")
    monkeypatch.setenv("HK_HOST", "hub")
    engine = make_engine(tmp_path / "engine")
    calls = []

    def run(answer, times):
        for _ in range(times):
            out = io.StringIO()
            table = {**RUN_TABLE, ("smartctl",): answer}
            assert host.main([], root=root, run=fake_run(table, calls), interval=0, out=out) == 0
            feed(engine, "host", "hub", [], extra=out.getvalue())
        return parse(out.getvalue())

    passed = (0, json.dumps({"smart_status": {"passed": True}}), "")
    failed = (8, json.dumps({"smart_status": {"passed": False}}), "")
    try:
        assert run(passed, 1).unknown == {}
        assert run(ASLEEP, 2).unknown == {"smart:sda": "sda is asleep, so its SMART health was not read"}
        assert "smart:sda" not in open_idents(engine)
        run(failed, 2)
        wait(engine)
        assert "smart:sda" in open_idents(engine) and "fail" in kinds(engine)
        run(ASLEEP, 5)
        assert "smart:sda" in open_idents(engine) and "resolved" not in kinds(engine)
        assert {tuple(c) for c in calls if c[0] == "smartctl"} == {
            ("smartctl", "-n", "standby,3", "-H", "-j", "/dev/sda")}
        shutil.rmtree(root / "sys/block/sda")    # pulled: no disk, so nothing is unknown
        assert run(ASLEEP, 2).unknown == {} and "smart:sda" not in open_idents(engine)
    finally:
        engine.close()
        engine.store.close()


def test_a_failing_ssd_whose_smartctl_exits_124_is_still_failing():    # smartctl's exit is a bit mask: 124 can be real
    failing = json.dumps({"smart_status": {"passed": False}})
    assert host.ssd_health(fake_run({("smartctl",): (124, failing, "")}), "sda") == "fail"
    assert host.ssd_health(fake_run({("smartctl",): (124, "", "")}), "sda") == "timeout"


def test_show_not_answering_leaves_failed_units_unjudged(tmp_path, monkeypatch):    # the re-review's probe
    monkeypatch.setenv("HK_HOST", "vps")    # core sshd.service is ssh.service there
    failed = (0, "ssh.service loaded failed failed OpenSSH\n", "")
    units = host.load_hosts(HOSTS_TXT)["vps"]["core"] + ["tailscaled.service", "update.service"]
    show = (0, "\n\n".join("Id=%s\nLoadState=loaded\nActiveState=%s\nSubState=%s" % (
        ("ssh.service", "failed", "failed") if u == "sshd.service" else (u, "active", "running")) for u in units), "")
    out = io.StringIO()
    host.main([], root=tmp_path, run=fake_run({("systemctl", "list-units"): failed, ("systemctl", "show"): show}),
              interval=0, out=out)
    assert "fail [unit:ssh.service]" in out.getvalue()    # judged through its alias: fail
    out = io.StringIO()
    rc = host.main(["--detail"], root=tmp_path, run=fake_run({("systemctl", "list-units"): failed,
                                                              ("systemctl", "show"): (124, "", "")}), interval=0, out=out)
    text = out.getvalue()
    assert rc == 3 and "[unit:ssh.service]" not in text    # not a warn: unknown, and the fail stays open
    assert "unknown: systemctl did not answer" in text


def test_docker_not_answering_is_an_incomplete_run(tmp_path, monkeypatch):
    monkeypatch.setenv("HK_HOST", "web1")
    table = {("systemctl", "list-units"): (0, "", ""), ("systemctl", "show"): (0, "", "")}
    for rc, err, want in ((1, "Cannot connect to the Docker daemon", 3), (124, "", 3),
                          (1, "Error response from daemon: No such container: web-app", 0)):
        out = io.StringIO()
        got = host.main([], root=tmp_path, run=fake_run({**table, ("docker",): (rc, "", err)}), interval=0, out=out)
        assert got == want, err


def test_whole_run_on_python_39(tmp_path):
    py = py39()
    if py is None:
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    root = build_root(tmp_path / "root")
    shim = textwrap.dedent('''
        import json, sys
        sys.path.insert(0, %(lib)r)
        sys.path.insert(0, %(tests)r)
        from pathlib import Path
        from hk_testlib import load_run
        TABLE = %(table)r
        mod = load_run("host")
        def run(argv, timeout=10):
            for n in range(len(argv), 0, -1):
                hit = TABLE.get(tuple(argv[:n]))
                if hit is not None:
                    return hit
            if argv[:5] == [sys.executable, "-I", "-S", "-c", mod.ASK]:    # a fill read: its child runs on 3.9 too
                return mod.run_cmd(argv, timeout)
            return 127, "", "not found"
        sys.exit(mod.main([], root=Path(%(root)r), run=run, interval=0, globs=["/srv/pool*"], hosts_path=%(hosts)r))
    ''') % {"lib": str(HK / "tools" / "_lib"), "tests": str(HK / "tests"), "table": RUN_TABLE, "root": str(root),
           "hosts": str(HOSTS_TXT)}
    import os
    env = dict(os.environ, HK_HOST="hub")
    r = subprocess.run([py, "-c", shim], capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stderr
    blocks = parse_output(r.stdout)
    assert "cpu_pct" in blocks["metrics"][0] and "disk_pct.root" in blocks["metrics"][0]
    assert "disks {{ok:ok}} (2)" in r.stdout


def test_the_card_colours_values_past_hwstat_limits():
    base = {"purpose": "", "cpu_pct": 10.0, "mhz": None, "cpu_temp": 50.0, "cpu_w": None, "core_w": None,
            "load": [1.0, 1.0, 1.0], "cpu_facts": {"threads": 4}, "mem_pct": 50.0, "mem_total": 2 ** 30,
            "swap_used": 0, "swap_total": 2 ** 30, "dimm_temp": 40.0, "usage": {"/": (1, 10)}, "inodes": {}, "nvme": [], "ssd": {},
            "net_rx": 0, "net_tx": 0, "top_cpu": [], "top_mem": [], "gpus": ([], [], 0)}

    def card(**kw):
        r = host.Report()
        host.render(r, dict(base, **kw), False)
        out = io.StringIO()
        r.emit(out)
        return out.getvalue()
    calm = card()
    spans = re.findall(r"\{\{(\w+):", calm)    # normal numbers stay plain; ok is green
    assert sorted(set(spans)) == ["bar", "ok"] and "disks {{ok:ok}} (1)" in calm
    hot = card(cpu_pct=99.0, cpu_temp=95.0, load=[8.0, 1, 1], cpu_pressure=62.5, mem_pct=99.0, mem_pressure=12.5,
               swap_used=2 ** 30, dimm_temp=70.0, usage={"/": (91, 100), "/x": (96, 100)})
    for span in ("{{warn:99%}}", "{{warn:95 °C}}", "load {{warn:8.00 1.00 1.00}}", "memory}} | {{warn:99%}} |", "swap {{warn:1.0 GiB}}",
                 "DIMM {{warn:70 °C}}", "{{fail:/x 96%}}", "{{warn:/ 91%}}"):
        assert span in hot, span
    assert hot.count("{{fail:") == 1    # vitals have no finding: amber at most; red is the disk's fail finding
    edge = card(cpu_pct=85.0, cpu_temp=75.0, load=[3.6, 1, 1], cpu_pressure=50.0, mem_pct=85.0, mem_pressure=5.0,
                swap_used=2 ** 29, dimm_temp=50.0)
    assert edge.count("{{warn:") == 5 and "memory}} | 85% |" in edge    # at the lines; pressure must pass 5, not reach it
    full = card(mem_pct=98.0, mem_pressure=0.0)    # a host that holds memory resident, with no stall: plain
    assert "memory}} | 98% |" in full and "{{warn" not in full
    assert "memory}} | {{warn:40%}} |" in card(mem_pct=40.0, mem_pressure=30.0)    # stalls on memory however full it is
    # the load's colour is CPU pressure's, whatever the load: work waiting, not a share of the threads
    assert "load {{warn:0.50 1.00 1.00}}" in card(load=[0.5, 1, 1], cpu_pressure=80.0)
    assert "load 40.00 1.00 1.00" in card(load=[40.0, 1, 1], cpu_pressure=49.99)    # 10x the 4 threads, under the line
    assert "load 40.00 1.00 1.00" in card(load=[40.0, 1, 1])    # no pressure file: plain, as the memory


# -- processes with command lines, and hogs -----------------------------------------------------------

def cmdline(tmp_path, pid, argv):
    (tmp_path / "proc" / str(pid)).mkdir(parents=True, exist_ok=True)
    (tmp_path / "proc" / str(pid) / "cmdline").write_bytes(b"".join(a.encode() + b"\0" for a in argv))


def busy_run(tmp_path, monkeypatch, procs, mem_kb=262144000, argv=("--detail",)):
    """Run main over `procs` {pid: (comm, ticks over the 1 s sample at 100 Hz, rss pages, argv or None)}, each started
    at boot, 2 h before (FakeTime), with 1,000 ticks of CPU before the sample."""
    root = build_root(tmp_path)
    write(root / "proc/meminfo", "MemTotal: %d kB\nMemAvailable: %d kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n" % (mem_kb, mem_kb // 2))
    for pid, (comm, _, rss, args) in procs.items():
        proc(root, pid, comm, 1000, rss)
        if args is not None:
            cmdline(root, pid, args)

    def advance():
        for pid, (comm, ticks, rss, _) in procs.items():
            proc(root, pid, comm, 1000 + ticks, rss)
    monkeypatch.setattr(host, "time", FakeTime(advance))
    monkeypatch.setattr(host, "CLK_TCK", 100)
    monkeypatch.setattr(host, "PAGE_SIZE", 4096)
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    host.main(list(argv), root=root, run=fake_run(RUN_TABLE), interval=1, out=out)
    return out.getvalue()


def table_rows(text, first_header):
    lines = text.split("| %s |" % first_header, 1)[1].split("\n\n", 1)[0].splitlines()[2:]
    return [l for l in lines if l.startswith("|")]


def hog_block(text, hold):
    m = re.search(r"```status hog hold=%ds\n(.*?)\n```" % hold, text, re.S)
    return m.group(1).splitlines() if m else []


def test_host_detail_top_30_with_masked_commands(tmp_path, monkeypatch):
    procs = {100 + i: ("w%d" % i, i + 1, 10000 + i, ["/usr/bin/w%d" % i, "--n", str(i)]) for i in range(40)}
    procs[200] = ("curl", 60, 5, ["curl", "-H", "Authorization: Bearer abcdef0123", "--password", "hunter2", "https://x"])
    procs[201] = ("kworker/0:1", 70, 0, None)    # a kernel thread: no command line, no memory
    procs[202] = ("long", 50, 4, ["python3", "-c", "x" * 300])
    text = busy_run(tmp_path, monkeypatch, procs)
    assert "| By CPU | PID | CPU | Command |" in text and "| By memory | PID | RSS | Command |" in text
    cpu, mem = table_rows(text, "By CPU"), table_rows(text, "By memory")
    assert len(cpu) == 30 and len(mem) == 30
    assert cpu[0] == "| kworker/0:1 | 201 | 70% | [kworker/0:1] |"
    assert cpu[1] == "| curl | 200 | 60% | curl -H Authorization: Bearer *** --password *** https://x |"
    assert "hunter2" not in text and "abcdef0123" not in text
    long_cmd = [r for r in cpu if "| 202 |" in r][0].split(" | ")[3].rstrip(" |")
    assert len(long_cmd) == 120 and long_cmd.endswith("…")
    assert mem[0].startswith("| w39 | 139 | ") and mem[0].endswith("| /usr/bin/w39 --n 39 |")
    assert "kworker" not in "\n".join(mem)
    assert "Command" not in busy_run(tmp_path / "card", monkeypatch, procs, argv=())    # the card: its 3 lines


def test_cpu_and_memory_hogs_grouped_by_command(tmp_path, monkeypatch):
    gib = 1024 ** 3 // 4096    # pages
    procs = {4242: ("stress", 97, 10, ["stress", "--cpu", "1", "--token=s3cret"]),
             4243: ("stress", 95, 10, ["stress", "--cpu", "2"]),          # the same command: one finding, the highest
             4244: ("spin|{{fail:x}}", 250, 10, ["spin"]),
             5000: ("java", 10, int(12.1 * gib), ["java", "-Xmx16g", "-jar", "big.jar"]),
             5001: ("java", 10, 11 * gib, ["java", "-jar", "other.jar"]),
             5002: ("kthr", 99, 0, None)}
    text = busy_run(tmp_path, monkeypatch, procs, mem_kb=36 * 1024 * 1024, argv=())
    cpu = hog_block(text, 1800)
    assert cpu == ["note [cpu:spin\\|{ {fail:x} }] spin\\|{ {fail:x} } at 250% of a core (pid 4244: spin), "
                   "started 2.0 h ago, 12 s of CPU since",
                   "note [cpu:kthr] kthr at 99% of a core (pid 5002: [kthr]), started 2.0 h ago, 10 s of CPU since",
                   "note [cpu:stress] stress at 97% of a core (pid 4242: stress --cpu 1 --token=***), "
                   "started 2.0 h ago, 10 s of CPU since"]
    mem = hog_block(text, 600)
    assert mem == ["note [mem:java] java uses 34% of memory (12.1 GiB, pid 5000: java -Xmx16g -jar big.jar)"]
    assert "s3cret" not in text
    plain = re.search(r"```status\n(.*?)\n```", text, re.S).group(1)
    assert "stress" not in plain and "java" not in plain    # hogs only in their own blocks


def test_hog_command_line_is_cut_at_160():
    args = (0, lambda pid: ["python3", "-c", "y" * 200], lambda pid: False, lambda pid: (60.0, 57.0))
    (_, _, text, hold), = host.judge_hogs([(95.0, 7, "py")], [], *args)
    command_line = text.split("pid 7: ", 1)[1].split("), started ", 1)[0]
    assert hold == "30m" and len(command_line) == 160 and command_line.endswith("\u2026")
    (_, _, text, _), = host.judge_hogs([], [(50, 7, "py")], 100, *args[1:])
    assert len(text.split("pid 7: ", 1)[1][:-1]) == 160    # a memory hog's too


def test_run_times_from_the_snapshot_and_the_boot_clock(tmp_path, monkeypatch):
    monkeypatch.setattr(host, "CLK_TCK", 100)
    # a spin: started 1,000 s after boot (100,000 ticks), 1.5 d user and 0.5 d system CPU; a name holding ") ("
    proc(tmp_path, 4242, "a) (b", 12960000, 10, start=100000)
    stat = tmp_path / "proc/4242/stat"
    stat.write_text(stat.read_text().replace(" 12960000 0 ", " 12960000 4320000 "))
    entry = host.proc_snapshot(tmp_path, self_pid=0)[4242]
    assert entry == (17280000, "a) (b", 10, 100000)
    assert host.run_times(entry, 185000.25) == (184000.25, 172800.0)


def test_run_times_on_this_host_give_a_real_processs_age():
    """The real kernel: a process started between two readings of the boot clock is as old as the time since them, to
    the clock tick its start is counted in."""
    before = time.clock_gettime(time.CLOCK_BOOTTIME)
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        after = time.clock_gettime(time.CLOCK_BOOTTIME)
        time.sleep(0.2)    # so that an age counted from anything but its start would fall outside
        entry = host.proc_snapshot(host.Path("/"), self_pid=0)[child.pid]
        now = time.clock_gettime(time.CLOCK_BOOTTIME)
        age, cpu = host.run_times(entry, now)
    finally:
        child.kill()
        child.wait()
    tick = 1 / os.sysconf("SC_CLK_TCK")
    assert now - after <= age <= now - before + tick
    assert 0 <= cpu <= age + 2 * tick    # one thread: utime and stime are each counted in ticks


def test_cpu_hog_says_how_long_ago_it_started_and_its_cpu_since():
    times = {7: (184000.0, 172800.0), 8: (184000.0, 600.0), 9: (4.0, 3.5)}
    found = host.judge_hogs([(106.0, 7, "spin"), (95.0, 8, "burst"), (93.0, 9, "cc1")], [], 0, lambda pid: ["x"],
                            lambda pid: False, times.__getitem__)
    assert [text for _, _, text, _ in found] == [
        "spin at 106% of a core (pid 7: x), started 2.1 d ago, 2.0 d of CPU since",          # a spin of days
        "burst at 95% of a core (pid 8: x), started 2.1 d ago, 10 min of CPU since",        # a daemon's short burst
        "cc1 at 93% of a core (pid 9: x), started 4 s ago, 3 s of CPU since"]              # a build's compiler


def noted(argv, comm="python3", pct=103.0, pid=1512570, times=(184000.0, 172800.0)):
    """What a Noise tap writes of a CPU hog's note, as the host tool makes it: the words in the quotes."""
    (_, _, text, _), = host.judge_hogs([(pct, pid, comm)], [], 0, lambda pid: argv, lambda pid: False, lambda pid: times)
    return taught_words({"kind": "hog", "title": text})


def test_a_noise_line_on_a_cpu_hog_names_the_job_and_not_the_run():
    """A later run of the job has another pid, share and age, and its line reads the same; another command of the program
    reads apart, by its arguments, though its program stands under a path of 120 characters."""
    verify = ["python3", "/srv/backup/verify.py", "--all"]
    assert noted(verify) == "python3 busy on the CPU: python3 /srv/backup/verify.py --all"
    assert noted(verify, pct=91.0, pid=7, times=(90000.0, 88000.0)) == noted(verify)
    deep = "/srv/" + "work/" * 21 + "bin/python"
    assert len(deep) == 120
    one, two = (noted([deep, "-m", "pytest", name], comm="python") for name in ("tests/test_io.py", "tests/test_net.py"))
    assert one == "python busy on the CPU: %s -m pytest tests/test_io.py" % deep and two != one
    longest = noted(["x" * 300], comm="n" * 40)    # what the tool leaves of it is never cut a second time
    assert longest == "%s busy on the CPU: %s" % ("n" * 29 + "\u2026", "x" * 159 + "\u2026")


def test_a_noise_line_on_a_memory_hog_names_the_job_too():
    (_, _, text, _), = host.judge_hogs([], [(50 << 20, 5000, "java")], 100 << 20, lambda pid: ["java", "-jar", "big.jar"],
                                       lambda pid: False, None)
    assert taught_words({"kind": "hog", "title": text}) == "java using much memory: java -jar big.jar"


def test_of_one_names_hogs_the_one_with_the_most_cpu_since_its_start_is_described():
    """A process spinning for days isn't hidden by a fresh one of its name that reads higher for half a second; one
    under the limit is no hog, whatever CPU it has used."""
    times = {6: (2600000.0, 2500000.0), 7: (1123200.0, 1100000.0), 8: (60.0, 57.0), 9: (30.0, 27.0)}
    found = host.judge_hogs([(120.0, 8, "python3"), (99.0, 7, "python3"), (95.0, 9, "cc1"), (40.0, 6, "python3")], [],
                            0, lambda pid: ["x"], lambda pid: False, times.__getitem__)
    assert [(key, text) for _, key, text, _ in found] == [
        ("cpu:python3", "python3 at 99% of a core (pid 7: x), started 13 d ago, 12 d of CPU since"),
        ("cpu:cc1", "cc1 at 95% of a core (pid 9: x), started 30 s ago, 27 s of CPU since")]


def test_no_hog_below_thresholds(tmp_path, monkeypatch):
    gib = 1024 ** 3 // 4096
    procs = {1: ("busy", 89, int(10.7 * gib), ["busy"]), 2: ("idle", 1, 10, ["idle"])}
    text = busy_run(tmp_path, monkeypatch, procs, mem_kb=36 * 1024 * 1024, argv=())    # 89 %, 29.7 %
    assert "status hog" not in text
    assert host.judge_hogs([(89.99, 1, "a")], [(10, 1, "a")], 0, lambda pid: None, lambda pid: False,
                           lambda pid: (60.0, 54.0)) == []    # no MemTotal: no mem hog


def test_vm_is_no_memory_hog_but_still_a_cpu_hog(tmp_path, monkeypatch):
    gib = 1024 ** 3 // 4096
    procs = {100: ("kvm", 300, 20 * gib, ["/usr/bin/kvm", "-id", "100"]),           # Proxmox: kvm runs qemu-system-x86_64
             101: ("qemu-kvm", 1, 20 * gib, ["/usr/libexec/qemu-kvm"]),              # RHEL
             102: ("kvm", 1, 20 * gib, ["/usr/bin/kvm", "-id", "102"]),              # upgraded under the running VM
             200: ("kvm", 1, 13 * gib, ["./kvm"]),                                  # only named like one: its binary isn't QEMU
             201: ("qemu-system-x86", 1, int(12.5 * gib), ["./qemu-system-x86_64"])}    # QEMU, not where only root writes
    exe = {100: "/usr/bin/qemu-system-x86_64", 101: "/usr/libexec/qemu-kvm",
           102: "/usr/bin/qemu-system-x86_64 (deleted)", 200: "/home/u/kvm", 201: "/home/u/qemu-system-x86_64"}
    for pid, target in exe.items():
        (tmp_path / "proc" / str(pid)).mkdir(parents=True)
        os.symlink(target, str(tmp_path / "proc" / str(pid) / "exe"))
    text = busy_run(tmp_path, monkeypatch, procs, mem_kb=40 * 1024 * 1024, argv=())    # the VMs at 50 %
    assert hog_block(text, 600) == ["note [mem:kvm] kvm uses 32% of memory (13.0 GiB, pid 200: ./kvm)",
                                    "note [mem:qemu-system-x86] qemu-system-x86 uses 31% of memory "
                                    "(12.5 GiB, pid 201: ./qemu-system-x86_64)"]
    assert hog_block(text, 1800) == ["note [cpu:kvm] kvm at 300% of a core (pid 100: /usr/bin/kvm -id 100), "
                                     "started 2.0 h ago, 13 s of CPU since"]
    assert not host.is_vm(999, tmp_path)    # gone: no exe link


def test_pressure_reads_the_lines_avg60_or_none(tmp_path):
    assert host.read_pressure(tmp_path, "memory", "full") is None    # no PSI: no line, so no colour
    (tmp_path / "proc" / "pressure").mkdir(parents=True)
    (tmp_path / "proc" / "pressure" / "memory").write_text(
        "some avg10=1.00 avg60=9.50 avg300=0.10 total=1\nfull avg10=0.36 avg60=6.25 avg300=0.09 total=2\n")
    assert host.read_pressure(tmp_path, "memory", "full") == 6.25
    assert host.read_pressure(tmp_path, "cpu", "some") is None
    (tmp_path / "proc" / "pressure" / "cpu").write_text(    # a real kernel's shape: system-wide full is always 0
        "some avg10=41.27 avg60=38.02 avg300=30.15 total=99\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
    assert host.read_pressure(tmp_path, "cpu", "some") == 38.02


def test_main_keeps_both_pressures_as_metrics(tmp_path, monkeypatch):
    root = build_root(tmp_path)
    (root / "proc" / "pressure").mkdir(parents=True, exist_ok=True)
    (root / "proc" / "pressure" / "cpu").write_text("some avg10=1.00 avg60=38.02 avg300=0.10 total=1\n"
                                                    "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
    (root / "proc" / "pressure" / "memory").write_text("some avg10=1.00 avg60=9.50 avg300=0.10 total=1\n"
                                                       "full avg10=0.36 avg60=6.25 avg300=0.09 total=2\n")
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    assert host.main([], root=root, run=fake_run(RUN_TABLE), interval=0, out=out) == 0
    metrics = dict(l.split() for l in parse_output(out.getvalue())["metrics"][0].splitlines())
    assert float(metrics["cpu_pressure"]) == 38.02 and float(metrics["mem_pressure"]) == 6.25
    assert "memory}} | {{warn:" in out.getvalue()    # memory's colour reads the same full avg60 as before
    (root / "proc" / "pressure" / "memory").write_text("some avg10=1.00 avg60=9.50 avg300=0.10 total=1\n"
                                                       "full avg10=0.36 avg60=1.25 avg300=0.09 total=2\n")
    out = io.StringIO()
    assert host.main([], root=root, run=fake_run(RUN_TABLE), interval=0, out=out) == 0
    assert "memory}} | {{warn:" not in out.getvalue()    # CPU pressure at 38.02 never colours memory


def test_disk_health_reads_get_the_measured_timeout():
    """20 s each (2026-11-07): 8 s and 10 s made runs incomplete under load. Inside the tool's 30 s."""
    seen = {}

    def run(argv, timeout=10):
        seen[argv[0]] = timeout
        return 0, '{"smart_status": {"passed": true}}', ""
    assert host.ssd_health(run, "sda") == "ok"
    assert seen["smartctl"] == host.DISK_READ_S == 20
    assert host.DISK_READ_S + 4 + 6 <= 30    # run_cmd ends a late read within 4 s; the rest of the run needs a few


def test_every_disk_read_runs_at_once_so_many_disks_fit_in_the_tool_timeout(tmp_path):
    """23 SSDs whose reads each wait for all the others to have started (a barrier that breaks after its time if they
    came in waves) cost one read's time: with a thread per disk they all start at once. At 20 s a read, waves of 8 would
    put a host with many disks past the tool's 30 s. The 12 NVMe reads the same. A wait on the others, not reads that
    overlap inside a fixed sleep: on a loaded host the threads can start further apart than any such sleep."""
    def reads(n):
        # 10 s, as test_all_mounts_are_asked_side_by_side waits: with four suites side by side (a load of up to 150 on
        # 32 cores) the 23 reads' starts spread at most 0.81 s in 2400 runs, 0.28 s at the 99th percentile (2026-11-23)
        barrier = threading.Barrier(n, timeout=10)

        def run(argv, timeout=10):
            barrier.wait()
            return 0, '{"smart_status": {"passed": true}}', ""
        return run, barrier
    run, barrier = reads(23)
    health = host.collect_ssd_health(["sd%s" % c for c in "abcdefghijklmnopqrstuvw"], run)
    assert set(health.values()) == {"ok"} and len(health) == 23 and not barrier.broken
    for i in range(12):
        (tmp_path / ("sys/class/nvme/nvme%d" % i)).mkdir(parents=True)
    run, barrier = reads(12)
    assert len(host.collect_nvme(tmp_path, run)) == 12 and not barrier.broken

"""The setuid detector (housekeepd/tools/setuid/run), with a fake find and a fake root listing. No real scan runs."""
import io
import os
import stat
from types import SimpleNamespace

from hk_testlib import load_run
from hkcore import blocks

mod = load_run("setuid")
T = 1793589120.5    # 2026-11-02 03:12 UTC; the tests' zone is set by conftest


def rec(path, mode="4755", user="root", group="root", size=18432, mtime=T):
    return "%s\t%s\t%s\t%d\t%.10f\t%s\0" % (mode, user, group, size, mtime, path)


class Find:
    def __init__(self, out="", rc=0, err=""):
        self.out, self.rc, self.err, self.calls = out, rc, err, []

    def __call__(self, argv, timeout=10, errors="replace"):
        self.calls.append((list(argv), timeout, errors))
        return self.rc, self.out, self.err


def go(fake, argv=()):
    out = io.StringIO()
    rc = mod.main(list(argv), run=fake, out=out, starts=["/usr"])
    return rc, out.getvalue(), blocks.parse(out.getvalue())


def test_setuid_items_are_security_with_known_hide():
    fake = Find(rec("/usr/bin/su") + rec("/usr/bin/wall", mode="2755", group="tty", size=35000))
    rc, text, p = go(fake, ["--detail"])
    assert rc == 0
    by_key = {f.key: f for f in p.findings}
    assert set(by_key) == {"setuid:/usr/bin/su", "setuid:/usr/bin/wall"}
    su = by_key["setuid:/usr/bin/su"]
    assert (su.level, su.kind, su.known) == ("warn", "security", "hide")
    when = __import__("datetime").datetime.fromtimestamp(T).strftime("%Y-%m-%d %H:%M")
    assert su.text == "new setuid file /usr/bin/su (owner root:root, mode 4755, 18.0 KiB, changed %s)" % when
    assert "| 2755 | root:tty |" in text and text.startswith("2 setuid or setgid files on /\n")
    assert "```status security known=hide" in text
    argv, timeout, errors = fake.calls[0]
    assert argv == ["find", "/usr", "-xdev", "(", "-path", "/var/lib/docker", "-o", "-path", "/var/lib/containers", ")",
                    "-prune", "-o", "-type", "f", "-perm", "/6000", "-printf", "%m\\t%u\\t%g\\t%s\\t%T@\\t%p\\0"]
    assert timeout == 280 and errors == "surrogateescape"
    _, plain, _ = go(fake)
    assert "| Mode |" not in plain


def test_setuid_path_with_newline_is_one_key():
    fake = Find(rec("/tmp/a\nb") + rec("/tmp/a b") + rec("/tmp/a  b") + rec("/tmp/x]") + rec("/tmp/x)")
                + rec("/tmp/\udcffbad") + rec("/tmp/tab\there"))
    rc, text, p = go(fake)
    assert rc == 0
    keys = [f.key for f in p.findings]
    assert len(keys) == len(set(keys)) == 7    # no two paths share a key
    assert "setuid:/tmp/a\\x0ab" in keys and "setuid:/tmp/a b" in keys and "setuid:/tmp/a\\x20\\x20b" in keys
    assert "setuid:/tmp/x\\x5d" in keys and "setuid:/tmp/\\xffbad" in keys and "setuid:/tmp/tab\\x09here" in keys
    texts = [f.text for f in p.findings]
    assert any(t.startswith("new setuid file /tmp/a b (") for t in texts)    # shown through cell()
    assert any("/tmp/�bad" in t for t in texts)


def test_setuid_find_timeout_is_incomplete():
    fake = Find(rec("/usr/bin/su") + "4755\troot\troot\t10\t1.0\t/usr/bin/cu", rc=124)    # the last record was cut
    rc, text, p = go(fake)
    assert rc == 3
    assert [f.key for f in p.findings] == ["setuid:/usr/bin/su"] and "timed out after 280 s" in text


def test_setuid_find_killed_by_a_signal_is_incomplete():
    rc, text, p = go(Find(rec("/usr/bin/su"), rc=-9))    # the OOM killer
    assert rc == 3 and [f.key for f in p.findings] == ["setuid:/usr/bin/su"] and "killed (signal 9)" in text
    assert go(Find("", rc=-9))[0] == 3


def test_setuid_vanished_paths_still_count_as_complete():
    """Task 8 review: a busy host's scan always meets vanishing files; it must still take its baseline."""
    err = "find: '/var/lib/docker/overlay2/abc/merged': No such file or directory\n" \
          "find: '/home/ops/.cache/x.db-journal': No such file or directory\n"
    rc, _, p = go(Find(rec("/usr/bin/su") + rec("/usr/bin/sudo"), rc=1, err=err))
    assert rc == 0 and len(p.findings) == 2


def test_setuid_find_failing_with_nothing_listed_fails_the_run(capsys):
    assert go(Find("", rc=1, err="find: unknown predicate\n"))[0] == 1
    assert go(Find("", rc=127))[0] == 1
    assert go(Find(""))[0] == 0    # a clean scan that found nothing


def fs(tree):
    """listdir and lstat over {path: (dev, is_dir)}; lstat records what it was asked."""
    asked = []

    def listdir(path):
        prefix = path.rstrip("/") + "/"
        return [p[len(prefix):] for p in tree if p.startswith(prefix) and "/" not in p[len(prefix):] and p != path]

    def lstat(path):
        asked.append(path)
        if any(path.startswith(x) for x in ("/srv/pool", "/srv/parity")):
            raise AssertionError("stat of an off-limits path: " + path)
        dev, is_dir = tree[path]
        return SimpleNamespace(st_dev=dev, st_mode=stat.S_IFDIR if is_dir else stat.S_IFREG)
    return listdir, lstat, asked


def test_setuid_never_stats_pool_or_parity():
    tree = {"/": (1, True), "/usr": (1, True), "/proc": (2, True), "/vmlinuz": (1, False), "/mnt": (1, True),
            "/srv/pool": (3, True), "/srv/pool_b": (4, True), "/srv/parity": (5, True), "/srv/fast": (6, True),
            "/srv/empty": (1, True), "/srv/storage": (7, True)}
    listdir, lstat, asked = fs(tree)
    starts, added = mod.start_points(listdir, lstat, mounts="")
    assert starts == ["/srv/empty", "/usr", "/vmlinuz"] and added == []
    assert not any("pool" in a or "parity" in a for a in asked)
    argv = mod.find_argv(starts)
    assert argv[:argv.index("-xdev") + 1] == ["find", "/srv/empty", "/usr", "/vmlinuz", "-xdev"]
    assert "/" not in argv and "/mnt" not in argv    # never one start point above the off-limits mounts
    assert not any("pool" in a or "parity" in a for a in argv)


MOUNTS = r"""
/dev/nvme0n1p2 / ext4 rw,relatime 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0
udev /dev devtmpfs rw,nosuid,relatime 0 0
tmpfs /run tmpfs rw,nosuid,nodev 0 0
/dev/nvme0n1p3 /var ext4 rw,relatime 0 0
/dev/nvme0n1p4 /root xfs rw,relatime 0 0
/dev/nvme0n1p5 /tmp ext4 rw,nosuid,nodev,relatime 0 0
/dev/nvme0n1p1 /boot/efi vfat rw,relatime 0 0
/dev/sdb1 /home btrfs rw,relatime 0 0
tmpfs /home tmpfs rw,nosuid 0 0
rpool/data /srv zfs rw,xattr 0 0
/dev/sdc1 /media ext4 rw,relatime 0 0
/dev/sdd1 /mnt ext4 rw,relatime 0 0
pool /srv/pool fuse.mergerfs rw 0 0
/dev/sde1 /srv/parity ext4 rw 0 0
/dev/sdf1 /srv/fast xfs rw 0 0
/dev/sdg1 /proc2 nfs4 rw 0 0
/dev/sdh1 /my\040dir ext4 rw 0 0
"""


def test_separate_mounts_takes_local_disk_filesystems_at_the_top_of_root():
    assert mod.separate_mounts(MOUNTS) == ["/my dir", "/root", "/srv", "/var"]
    # nosuid /tmp, vfat /boot/efi, an overmounted /home, /media, /mnt and below, virtual and network mounts: left out


def test_start_points_add_a_separate_var_without_stat_and_never_mnt_or_media():
    tree = {"/": (1, True), "/usr": (1, True), "/var": (9, True), "/root": (8, True), "/tmp": (10, True),
            "/mnt": (11, True), "/srv/pool": (3, True), "/srv/parity": (5, True), "/srv/fast": (6, True),
            "/media": (12, True), "/srv": (13, True), "/my dir": (14, True)}
    listdir, lstat, asked = fs(tree)
    starts, added = mod.start_points(listdir, lstat, mounts=MOUNTS)
    assert starts == ["/usr", "/my dir", "/root", "/srv", "/var"] and added == ["/my dir", "/root", "/srv", "/var"]
    assert "/tmp" not in starts
    assert not any(s == p or s.startswith(p + "/") for s in starts for p in ("/mnt", "/media", "/proc", "/sys"))
    argv = mod.find_argv(starts)
    assert not any("pool" in a or "parity" in a for a in argv) and not any("pool" in a for a in asked)
    assert argv[:argv.index("-xdev")] == ["find", "/usr", "/my dir", "/root", "/srv", "/var"]


def test_docker_storage_is_pruned_below_any_start_point():
    argv = mod.find_argv(["/var"])
    i = argv.index("-prune")
    assert argv[argv.index("-xdev") + 1:i] == ["(", "-path", "/var/lib/docker", "-o", "-path", "/var/lib/containers",
                                                ")"]
    assert argv[i + 1:i + 3] == ["-o", "-type"]


def test_added_filesystems_are_named_and_their_items_carry_their_group():
    fake = Find(rec("/usr/bin/su") + rec("/var/opt/x") + rec("/usr/local/bin/y") + rec("/variable/z"))
    out = io.StringIO()
    assert mod.main([], run=fake, out=out, starts=["/usr", "/root", "/var"], added=["/root", "/var"]) == 0
    text = out.getvalue()
    assert text.startswith("4 setuid or setgid files on /, /root, /var\n")
    groups = {f.key: f.baseline for f in blocks.parse(text).findings}
    assert groups == {"setuid:/usr/bin/su": "", "setuid:/var/opt/x": "/var", "setuid:/usr/local/bin/y": "/root",
                      "setuid:/variable/z": "", "fs:/root": "/root", "fs:/var": "/var"}
    oks = [f for f in blocks.parse(text).findings if f.level == "ok"]
    assert {f.key for f in oks} == {"fs:/root", "fs:/var"} and all(f.kind == "security" for f in oks)

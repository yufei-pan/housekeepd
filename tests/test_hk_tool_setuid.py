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
    assert su.again == "hide"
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


def test_setuid_a_date_no_calendar_holds_is_said_and_costs_nothing():
    """The owner of a file sets its time, and a filesystem with no limit of its own keeps any 64-bit number."""
    fake = Find("".join(rec("/usr/bin/f%d" % n, mtime=t) for n, t in enumerate((2**63 - 1, -2**63, 253402300800 + 86400, T))))
    rc, text, p = go(fake, ["--detail"])
    assert rc == 0 and len(p.findings) == 4
    assert [f.text.endswith("changed on an impossible date)") for f in p.findings] == [True, True, True, False]
    assert text.count("| on an impossible date |") == 3


def test_setuid_find_timeout_is_incomplete():
    fake = Find(rec("/usr/bin/su") + "4755\troot\troot\t10\t1.0\t/usr/bin/cu", rc=124)    # the last record was cut
    rc, text, p = go(fake)
    assert rc == 3
    assert [f.key for f in p.findings] == ["partial", "setuid:/usr/bin/su"] and "timed out after 280 s" in text
    # the tool has no card: a line of its own is what says so on the page and in the digest
    assert (p.findings[0].level, p.findings[0].kind, p.findings[0].text) == (
        "warn", "", "the scan timed out after 280 s, so a new setuid file may be missed")


def test_setuid_find_killed_by_a_signal_is_incomplete():
    rc, text, p = go(Find(rec("/usr/bin/su"), rc=-9))    # the OOM killer
    assert rc == 3 and [f.key for f in p.findings] == ["partial", "setuid:/usr/bin/su"] and "killed (signal 9)" in text
    assert p.findings[0].text == "find was killed (signal 9), so a new setuid file may be missed"
    assert go(Find("", rc=-9))[0] == 3


def test_setuid_vanished_paths_still_count_as_complete():
    """A busy host's scan always meets vanishing files; it must still take its baseline."""
    err = "find: '/var/lib/docker/overlay2/abc/merged': No such file or directory\n" \
          "find: '/var/cache/x.db-journal': No such file or directory\n"
    rc, _, p = go(Find(rec("/usr/bin/su") + rec("/usr/bin/sudo"), rc=1, err=err))
    assert rc == 0 and len(p.findings) == 2


def test_setuid_find_failing_with_nothing_listed_fails_the_run(capsys):
    assert go(Find("", rc=1, err="find: unknown predicate\n"))[0] == 1
    assert go(Find("", rc=127))[0] == 1
    assert go(Find(""))[0] == 0    # a clean scan that found nothing


GLOBS = ["/srv/pool*", "/srv/parity", "/srv/a/b*"]    # the test off-limits list


def fs(tree, globs=GLOBS):
    """listdir and lstat over {path: (dev, is_dir)}; both record what they were asked, and fail the test when asked
    about a path at or below one of `globs`."""
    asked = []

    def guard(path):
        asked.append(path)
        if mod.hktool.is_off_limits(path, globs):
            raise AssertionError("an off-limits path was touched: " + path)

    def listdir(path):
        guard(path)
        prefix = path.rstrip("/") + "/"
        return [p[len(prefix):] for p in tree if p.startswith(prefix) and "/" not in p[len(prefix):] and p != path]

    def lstat(path):
        guard(path)
        dev, is_dir = tree[path]
        return SimpleNamespace(st_dev=dev, st_mode=stat.S_IFDIR if is_dir else stat.S_IFREG)
    return listdir, lstat, asked


TREE = {"/": (1, True), "/usr": (1, True), "/proc": (2, True), "/vmlinuz": (1, False), "/srv": (1, True),
        "/srv/pool": (3, True), "/srv/pool_b": (4, True), "/srv/parity": (5, True), "/srv/fast": (6, True),
        "/srv/empty": (1, True), "/srv/paritybit": (1, True), "/srv/a": (1, True), "/srv/a/b1": (1, True),
        "/srv/a/c": (1, True), "/srv/a/c/b2": (1, True), "/srv/x": (1, False), "/opt": (1, True), "/opt/d": (7, True)}


def test_setuid_never_stats_off_limits():
    listdir, lstat, asked = fs(TREE)
    starts, added = mod.start_points(listdir, lstat, mounts="", globs=GLOBS)
    # /srv and /srv/a are listed by name (each is above a glob); /srv/a/c is below none, so it is a start point
    assert starts == ["/opt", "/srv/a/c", "/srv/empty", "/srv/paritybit", "/srv/x", "/usr", "/vmlinuz"] and added == []
    assert not [a for a in asked if mod.hktool.is_off_limits(a, GLOBS)]
    assert "/srv/a" in asked and "/srv/a/c/b2" not in asked    # find takes /srv/a/c whole; b2 is not off-limits
    argv = mod.find_argv(starts)
    assert argv[:argv.index("-xdev") + 1] == ["find"] + starts + ["-xdev"]
    assert "/" not in argv and "/srv" not in argv and "/srv/a" not in argv    # never a start point above the globs
    assert not [a for a in argv if mod.hktool.is_off_limits(a, GLOBS)]


def test_setuid_with_no_off_limits_starts_at_the_root_entries():
    listdir, lstat, asked = fs(TREE, globs=[])
    starts, added = mod.start_points(listdir, lstat, mounts="", globs=[])
    assert starts == ["/opt", "/srv", "/usr", "/vmlinuz"] and added == []
    assert [a for a in asked if a.count("/") > 1] == []    # nothing below the root entries is looked at


def test_setuid_main_fails_without_the_off_limits_file(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(mod.hktool, "off_limits", lambda path=None: open(tmp_path / "off-limits.txt"))
    fake = Find(rec("/usr/bin/su"))
    assert mod.main([], run=fake, out=io.StringIO()) == 1 and fake.calls == []
    assert "setuid: cannot read the off-limits list: " in capsys.readouterr().err


def test_setuid_main_reads_the_off_limits_file_once(monkeypatch):
    calls = []
    monkeypatch.setattr(mod.hktool, "off_limits", lambda path=None: calls.append(path) or ["/srv/pool*"])
    seen = []
    monkeypatch.setattr(mod, "start_points", lambda **kw: seen.append(kw) or (["/usr"], []))
    assert mod.main([], run=Find(rec("/usr/bin/su")), out=io.StringIO()) == 0
    assert calls == [None] and seen == [{"globs": ["/srv/pool*"]}]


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
pool /media/pool fuse.mergerfs rw 0 0
/dev/sde1 /media/parity ext4 rw 0 0
/dev/sdf1 /media/fast xfs rw 0 0
/dev/sdg1 /proc2 nfs4 rw 0 0
/dev/sdh1 /my\040dir ext4 rw 0 0
"""


def test_a_mount_line_ends_at_a_line_feed_and_a_field_at_one_space(tmp_path, monkeypatch):
    """The kernel escapes a space, a tab, a line feed and a backslash in a name, and no other line end or space of Python's."""
    odd = "\r\x0b\x0c\x1c\x85\u00a0\u2028\u3000"
    text = ("/dev/sda1 /a%sb ext4 rw 0 0\n/dev/sda3 /var ext4 rw 0 0\n"
            "x /srv/c\r/dev/sda2 /var tmpfs rw 0 0\n /empty-source xfs rw 0 0\n" % odd)
    assert mod.separate_mounts(text) == ["/a%sb" % odd, "/empty-source", "/var"]    # what the third holds is a name's own text
    seen = tmp_path / "mounts"
    seen.write_bytes(text.encode())
    real = open
    monkeypatch.setattr("builtins.open", lambda path, *a, **k: real(seen if path == "/proc/self/mounts" else path, *a, **k))
    assert mod.read_mounts() == text


def test_separate_mounts_takes_local_disk_filesystems_at_the_top_of_root():
    assert mod.separate_mounts(MOUNTS) == ["/my dir", "/root", "/srv", "/var"]
    # nosuid /tmp, vfat /boot/efi, an overmounted /home, /media, /mnt and below, virtual and network mounts: left out


def test_start_points_add_a_separate_var_without_stat_and_never_mnt_or_media():
    globs = ["/media/pool*", "/media/parity"]
    tree = {"/": (1, True), "/usr": (1, True), "/var": (9, True), "/root": (8, True), "/tmp": (10, True),
            "/mnt": (11, True), "/media/pool": (3, True), "/media/parity": (5, True), "/media/fast": (6, True),
            "/media": (12, True), "/srv": (13, True), "/my dir": (14, True)}
    listdir, lstat, asked = fs(tree, globs)
    starts, added = mod.start_points(listdir, lstat, mounts=MOUNTS, globs=globs)
    assert starts == ["/usr", "/my dir", "/root", "/srv", "/var"] and added == ["/my dir", "/root", "/srv", "/var"]
    assert "/tmp" not in starts
    assert not any(s == p or s.startswith(p + "/") for s in starts for p in ("/mnt", "/media", "/proc", "/sys"))
    argv = mod.find_argv(starts)
    assert not [a for a in argv + asked if mod.hktool.is_off_limits(a, globs)]
    assert argv[:argv.index("-xdev")] == ["find", "/usr", "/my dir", "/root", "/srv", "/var"]
    # an added filesystem that is itself off-limits is never a start point
    starts, added = mod.start_points(listdir, lstat, mounts=MOUNTS, globs=globs + ["/srv"])
    assert "/srv" not in starts and "/srv" not in added


def test_an_added_filesystem_above_a_glob_is_walked_by_name():
    """/srv a separate zfs holding the pool mount /srv/pool. /srv must not be a start point (find would
    lstat /srv/pool); its own entries are, on its own device."""
    globs = ["/srv/pool*"]
    tree = {"/": (1, True), "/usr": (1, True), "/srv": (13, True), "/srv/pool": (3, True), "/srv/pool_b": (13, True),
            "/srv/data": (13, True), "/srv/f": (13, False), "/srv/other": (14, True)}
    listdir, lstat, asked = fs(tree, globs)
    mounts = "/dev/sda1 / ext4 rw 0 0\nrpool/srv /srv zfs rw 0 0\npool /srv/pool fuse.mergerfs rw 0 0\n"
    starts, added = mod.start_points(listdir, lstat, mounts=mounts, globs=globs)
    assert starts == ["/usr", "/srv/data", "/srv/f"] and added == ["/srv"]
    assert not [a for a in asked if mod.hktool.is_off_limits(a, globs)]
    argv = mod.find_argv(starts)
    assert "/srv" not in argv and not [a for a in argv if mod.hktool.is_off_limits(a, globs)]
    assert mod.scanned(starts, added) == ["/", "/srv"]
    assert mod.scanned(["/srv/data"], ["/srv"]) == ["/srv"]


def test_docker_storage_is_pruned_below_any_start_point():
    argv = mod.find_argv(["/var"])
    i = argv.index("-prune")
    assert argv[argv.index("-xdev") + 1:i] == ["(", "-path", "/var/lib/docker", "-o", "-path", "/var/lib/containers",
                                                ")"]
    assert argv[i + 1:i + 3] == ["-o", "-type"]


# Where real container stores in a folder of their own keep an image's setuid files, by layout (2026-12-25: Podman's
# overlay and vfs; Docker 29's overlay2, a pulled and a BuildKit layer; its vfs, those two and a container's -init copy;
# its containerd store, with the overlayfs and the native snapshotter; BuildKit's own, with the same two)
PULLED = "d094a419c4a73d631929b2d1ada00f9eff26a5d2ff8ec458ab8dacfe45f8e179"
STORES = {"/odd/some place/overlay-store": ["overlay/%s/diff" % PULLED],
          "/odd/some place/vfs-store": ["vfs/dir/%s" % PULLED],
          "/odd/dk-overlay2": ["overlay2/%s/diff" % PULLED, "overlay2/ia20qdq84d7713r5waqkgmvpo/diff"],
          "/odd/dk-vfs": ["vfs/dir/%s" % PULLED, "vfs/dir/%s-init" % PULLED, "vfs/dir/wovt60jcvqq150a9uzhxwa1ff"],
          "/odd/dk-new/containerd/daemon": ["io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs"],
          "/odd/dk-native/containerd/daemon": ["io.containerd.snapshotter.v1.native/snapshots/1"],
          "/odd/k": ["io.containerd.snapshotter.v1.fuse-overlayfs/snapshots/12/fs"],
          "/odd/dk/volumes/buildx_buildkit_b0_state/_data": ["runc-overlayfs/snapshots/snapshots/3/fs"],
          "/odd/bk": ["runc-native/snapshots/snapshots/3"]}


def test_a_container_store_anywhere_is_one_finding_with_its_count():
    out = rec("/usr/bin/su")
    for store, layers in STORES.items():
        for layer in layers:
            out += rec("%s/%s/usr/bin/su" % (store, layer)) + rec("%s/%s/usr/bin/wall" % (store, layer), mode="2755")
    rc, text, p = go(Find(out), ["--detail"])
    assert rc == 0
    by_key = {f.key: f for f in p.findings}
    assert set(by_key) == {"setuid:/usr/bin/su"} | {"setuid-store:" + s for s in STORES}
    f = by_key["setuid-store:/odd/some place/overlay-store"]
    assert (f.level, f.kind, f.known, f.again) == ("warn", "security", "hide", "hide")
    assert f.text == "new container store /odd/some place/overlay-store (setuid or setgid files in its image layers: 2)"
    assert by_key["setuid-store:/odd/dk-overlay2"].text.endswith("image layers: 4)")
    # the count and the detail table still hold every file, a store's too
    assert text.startswith("25 setuid or setgid files on /\n") and p.metrics == {"files": 25.0}
    assert text.count("| 4755 |") == 13 and text.count("| 2755 |") == 12


def test_a_store_inside_a_stores_layer_counts_with_the_outer_one():
    inner = "/data/pods/overlay/%s/diff/var/lib/containers/storage/overlay/%s/diff/usr/bin/su" % (PULLED, PULLED)
    _, _, p = go(Find(rec(inner)))
    assert [f.key for f in p.findings] == ["setuid-store:/data/pods"]
    _, _, p = go(Find(rec("/overlay/%s/diff/usr/bin/su" % PULLED)))    # a store right at the root
    assert [f.key for f in p.findings] == ["setuid-store:/"]


def test_a_file_outside_a_stores_layers_keeps_its_own_finding():
    """Beside the layers in a store (a volume, a loose file), or in a folder that only shares a store's names."""
    paths = ["/data/pods/volumes/db/_data/x", "/data/pods/overlay/x", "/data/pods/overlay/%s/x" % PULLED,
             "/data/pods/overlay/%s/diff" % PULLED, "/data/pods/vfs/dir/x", "/srv/overlay/theme/diff/x",
             "/srv/vfs/dir/files/x", "/srv/myoverlay/%s/diff/x" % PULLED, "/srv/snapshots/1/fs/x"]
    _, _, p = go(Find("".join(rec(x) for x in paths)))
    assert {f.key for f in p.findings} == {"setuid:" + x for x in paths}


def test_added_filesystems_are_named_in_the_text():
    fake = Find(rec("/usr/bin/su") + rec("/var/opt/x") + rec("/opt/bin/y"))
    out = io.StringIO()
    assert mod.main([], run=fake, out=out, starts=["/usr", "/root", "/var"], added=["/root", "/var"]) == 0
    text = out.getvalue()
    assert text.startswith("3 setuid or setgid files on /, /root, /var\n")
    p = blocks.parse(text)
    assert {f.key for f in p.findings} == {"setuid:/usr/bin/su", "setuid:/var/opt/x", "setuid:/opt/bin/y"}
    assert {f.level for f in p.findings} == {"warn"} and "baseline=" not in text

"""hkinv, the readers the inventory and CVE tools share: the safe walker, on temp roots made as hostile as a container
can make them; packages and containers from fixtures cut from real captures (tests/fixtures/inv, public names only);
Go build info from small blobs built here."""
import json
import os
from pathlib import Path
import random
import stat
import subprocess
import sys
import textwrap
import threading

import pytest

import hkinv
from hkinv import Ctr, GoInfo, OsInfo, Pkg
from hk_testlib import HK, load_run, py39, wait_until

INV = HK / "tests" / "fixtures" / "inv"
DEBIAN = OsInfo("debian", "13", "", "Debian GNU/Linux 13 (trixie)")
ROCKY = OsInfo("rocky", "9.8", "rhel centos fedora", "Rocky Linux 9.8")
ROLLING = OsInfo("rolling", "", "", "A rolling distribution")


def fixture(name):
    return (INV / name).read_text()


def fake_run(*answers):
    """A `run`: the first answer whose argv prefix matches, else 127, as run_cmd says for a missing program."""
    def run(argv, timeout=None):
        assert timeout, "every run call has a timeout: %r" % (argv,)
        run.calls.append(list(argv))
        for prefix, reply in answers:
            if list(argv[:len(prefix)]) == prefix:
                return reply
        return 127, "", "%s: not found" % argv[0]
    run.calls = []
    return run


def put(root, rel, text=""):
    path = Path(root) / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def link(root, rel, target):
    path = Path(root) / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(target, str(path))


def fifo(root, rel):
    path = Path(root) / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    os.mkfifo(str(path))


def finishes(fn):
    """fn's result, from a thread, so a hang is a failure and not a stuck test run."""
    out = []
    t = threading.Thread(target=lambda: out.append(fn()), daemon=True)
    t.start()
    wait_until(lambda: not t.is_alive())
    return out[0]


# -- the walker ------------------------------------------------------------------------------------------------------

def test_a_plain_file_reads(tmp_path):
    put(tmp_path, "var/lib/dpkg/status", "hello")
    assert hkinv.read_contained(str(tmp_path), "var/lib/dpkg/status") == b"hello"
    assert hkinv.read_contained(str(tmp_path), "/var/lib/dpkg/status") == b"hello"


def test_fifo_database_does_not_hang(tmp_path):
    fifo(tmp_path, "var/lib/dpkg/status")
    assert finishes(lambda: hkinv.read_contained(str(tmp_path), "var/lib/dpkg/status")) is None


def test_nothing_but_a_regular_file_is_ever_opened_to_read(tmp_path, monkeypatch):
    """A device node in an image would be opened by root on the host: opening one can have effects of its own."""
    fifo(tmp_path, "a/fifo")
    try:
        os.mknod(str(tmp_path / "a" / "device"), stat.S_IFCHR | 0o600, os.makedev(1, 3))
    except OSError:
        pass
    put(tmp_path, "a/file", "x")
    real, opened = os.open, []

    def spy(path, flags, *a, **k):
        if not flags & os.O_PATH:
            opened.append(str(path))
        return real(path, flags, *a, **k)

    monkeypatch.setattr(os, "open", spy)
    assert hkinv.read_contained(str(tmp_path), "a/fifo") is None
    assert hkinv.read_contained(str(tmp_path), "a/device") is None
    assert len(opened) == 2 and all(p == str(tmp_path) for p in opened)    # the root, twice
    assert hkinv.read_contained(str(tmp_path), "a/file") == b"x"
    assert opened[3].startswith("/proc/self/fd/")


def test_absolute_symlink_stays_in_the_container(tmp_path):
    root = tmp_path / "root"
    put(root, "usr/lib/os-release", "ID=inner\n")
    link(root, "etc/os-release", "/usr/lib/os-release")
    assert hkinv.read_contained(str(root), "etc/os-release") == b"ID=inner\n"
    link(root, "var/lib/dpkg/status", "/etc/passwd")
    assert hkinv.read_contained(str(root), "var/lib/dpkg/status") is None    # no root/etc/passwd, and never the host's
    put(root, "etc/passwd", "the container's\n")
    assert hkinv.read_contained(str(root), "var/lib/dpkg/status") == b"the container's\n"


def test_a_symlink_in_the_middle_of_a_path_is_resolved_too(tmp_path):
    root = tmp_path / "root"
    put(root, "real/lib/file", "x")
    link(root, "var", "/real")
    link(root, "real/rel", "lib/file")
    assert hkinv.read_contained(str(root), "var/lib/file") == b"x"
    assert hkinv.read_contained(str(root), "var/rel") == b"x"


def test_dotdot_stops_at_the_root(tmp_path):
    root = tmp_path / "root"
    put(tmp_path, "outside", "the host's")
    put(root, "a/b/file", "x")
    link(root, "a/b/up", "../../../outside")
    assert hkinv.read_contained(str(root), "../outside") is None
    assert hkinv.read_contained(str(root), "a/../../../outside") is None
    assert hkinv.read_contained(str(root), "a/b/up") is None
    assert hkinv.read_contained(str(root), "a/b/../b/./file") == b"x"
    put(root, "outside", "the container's")
    assert hkinv.read_contained(str(root), "a/b/up") == b"the container's"


def test_link_loop_and_ninth_link_are_none(tmp_path):
    link(tmp_path, "loop1", "loop2")
    link(tmp_path, "loop2", "loop1")
    assert finishes(lambda: hkinv.read_contained(str(tmp_path), "loop1")) is None
    put(tmp_path, "target", "x")
    link(tmp_path, "l1", "target")
    for n in range(2, 10):
        link(tmp_path, "l%d" % n, "l%d" % (n - 1))
    assert hkinv.read_contained(str(tmp_path), "l8") == b"x"
    assert hkinv.read_contained(str(tmp_path), "l9") is None


def test_huge_file_is_none(tmp_path):
    with open(str(tmp_path / "big"), "wb") as f:
        f.truncate((32 << 20) + 1)
    assert hkinv.read_contained(str(tmp_path), "big") is None
    put(tmp_path, "ten", "0123456789")
    assert hkinv.read_contained(str(tmp_path), "ten", limit=10) == b"0123456789"
    assert hkinv.read_contained(str(tmp_path), "ten", limit=9) is None


def test_what_is_not_there_or_not_a_file_is_none_and_leaks_nothing(tmp_path):
    put(tmp_path, "file", "x")
    before = len(os.listdir("/proc/self/fd"))
    for rel in ("gone", "file/below", "", ".", "bad\0name"):
        assert hkinv.read_contained(str(tmp_path), rel) is None
    assert hkinv.read_contained(str(tmp_path / "gone"), "file") is None
    assert hkinv.read_contained(str(tmp_path / "file"), "x") is None
    assert len(os.listdir("/proc/self/fd")) == before


def other_device_dir():
    """A folder on another device than /dev (its /dev/shm is a tmpfs on a real host), or a skip."""
    if not os.path.isdir("/dev/shm") or os.stat("/dev").st_dev == os.stat("/dev/shm").st_dev:
        pytest.skip("/dev/shm is not a mount here")
    return "/dev/shm"


def test_a_container_walk_does_not_step_onto_another_device(tmp_path):
    """A bind mount, or the /proc of the container's namespace: a folder whose device differs from the root's."""
    shm = other_device_dir()
    name = "hk-mount-%d" % os.getpid()
    path = Path(shm) / name
    path.write_text("inside")
    try:
        assert hkinv.read_contained("/dev", "shm/" + name) is None    # a root that is not the host's own
        assert hkinv._read("/dev", "shm/" + name, 100) == b"inside"    # no check asked for
        assert hkinv.read_contained("/", "dev/shm/" + name) == b"inside"    # the host's own root crosses mounts
        link(tmp_path, "var/lib/dpkg/status", "/dev/shm/" + name)    # an absolute link restarts at the root: stays inside
        assert hkinv.read_contained(str(tmp_path), "var/lib/dpkg/status") is None
        assert hkinv.read_contained("/proc/self/root", "proc/version") is None    # the container's own /proc
    finally:
        path.unlink()


def test_a_file_is_not_judged_by_its_device(tmp_path, monkeypatch):
    """overlayfs can give a file its own st_dev (xino=off); only folders are compared. Every regular file here is made to
    report another device than the root's, as such a file does, and it still reads. A folder on another device does not
    (the test before this one)."""
    put(tmp_path, "a/b/c", "x")
    real = os.fstat

    def other_device(fd):
        st = real(fd)
        if not stat.S_ISREG(st.st_mode):
            return st
        return os.stat_result((st.st_mode, st.st_ino, st.st_dev + 1, st.st_nlink, st.st_uid, st.st_gid, st.st_size,
                               int(st.st_atime), int(st.st_mtime), int(st.st_ctime)))
    monkeypatch.setattr(os, "fstat", other_device)
    assert os.fstat(os.open(str(tmp_path / "a/b/c"), os.O_RDONLY)).st_dev != real(os.open(str(tmp_path), os.O_RDONLY)).st_dev
    assert hkinv.read_contained(str(tmp_path), "a/b/c") == b"x"


def test_a_container_setuid_look_does_not_step_onto_another_device(tmp_path, monkeypatch):
    """A volume bind-mounted in a container can be a host disk: a setuid look under a container's root stops at a folder
    on another device, as `read_contained` does; the host's own root crosses. A file on its own device (overlayfs) is
    still judged."""
    shm = other_device_dir()
    name = "hk-setuid-%d" % os.getpid()
    path = Path(shm) / name
    path.write_text("elf")
    try:
        path.chmod(0o4755)
        assert hkinv.setuid_files({"/shm/" + name}, "/dev") == set()    # a root that is not the host's own
        assert hkinv.setuid_files({"/dev/shm/" + name}, "/") == {"/dev/shm/" + name}
    finally:
        path.unlink()
    put(tmp_path, "usr/bin/helper", "elf")
    (tmp_path / "usr/bin/helper").chmod(0o4755)
    real = os.fstat

    def other_device(fd):
        st = real(fd)
        if not stat.S_ISREG(st.st_mode):
            return st
        return os.stat_result((st.st_mode, st.st_ino, st.st_dev + 1, st.st_nlink, st.st_uid, st.st_gid, st.st_size,
                               int(st.st_atime), int(st.st_mtime), int(st.st_ctime)))
    monkeypatch.setattr(os, "fstat", other_device)
    assert hkinv.setuid_files({"/usr/bin/helper"}, str(tmp_path)) == {"/usr/bin/helper"}


def test_a_proc_root_is_followed():
    """F8: /proc/<pid>/root is a magic link: O_NOFOLLOW on it would give ENOTDIR."""
    data = hkinv.read_contained("/proc/self/root", "etc/os-release")
    assert data and b"ID=" in data


def test_os_release_through_the_walker(tmp_path):
    put(tmp_path, "usr/lib/os-release", 'PRETTY_NAME="Ubuntu 24.04.3 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\n'
                                        "ID=ubuntu\nID_LIKE='debian'\n# ID=comment\nnot a line\n")
    link(tmp_path, "etc/os-release", "../usr/lib/os-release")
    assert hkinv.os_release(str(tmp_path)) == OsInfo("ubuntu", "24.04", "debian", "Ubuntu 24.04.3 LTS")


def test_os_release_falls_back_to_usr_lib(tmp_path):
    put(tmp_path, "usr/lib/os-release", "ID=debian\n")
    assert hkinv.os_release(str(tmp_path)).id == "debian"


def test_a_hostile_os_release_gives_nothing(tmp_path):
    fifo(tmp_path, "etc/os-release")
    assert finishes(lambda: hkinv.os_release(str(tmp_path))) == OsInfo("", "", "", "")
    out = tmp_path / "out"
    link(out, "etc/os-release", "../../../../../../outside")
    put(tmp_path, "outside", "ID=host\n")
    assert hkinv.os_release(str(out)) == OsInfo("", "", "", "")


# -- host packages ---------------------------------------------------------------------------------------------------

def debian_run():
    return fake_run((["dpkg-query"], (0, fixture("dpkg-query.txt"), "")),
                    (["apt-cache", "policy", "7zip"], (0, fixture("apt-policy.txt"), "")),
                    (["apt-cache", "policy"], (0, fixture("apt-policy-files.txt"), "")))


def by_name(pkgs):
    return {p.name: p for p in pkgs}


def test_host_packages_debian_capture():
    pkgs, ok = hkinv.host_packages(DEBIAN, debian_run())
    assert ok
    got = by_name(pkgs)
    assert len(got) == 19 and "atop" not in got and "ansible" not in got    # rc: only the configuration is left
    assert got["bat"] == Pkg("bat", "0.25.0-2+b2", "rust-bat", "0.25.0-2", "Debian")
    assert got["bind9-libs:amd64"] == Pkg("bind9-libs:amd64", "1:9.20.30-1~deb13u1", "bind9", "1:9.20.30-1~deb13u1", "Debian")
    assert got["clangd:amd64"].source_version == "0.63"
    assert got["libc6:i386"].origin == "Debian" and got["libc6:amd64"].source == "glibc"
    assert got["nginx"].version == "1.26.3-3+deb13u1"    # hi: held, still installed
    assert got["docker-ce"].origin == "Docker"
    assert got["ffmpeg"].origin == "Unofficial Multimedia Packages"
    assert got["google-chrome-stable"].origin == "Google LLC"
    assert got["speedtest"].origin == "vendor.example.com/speedtest"


def test_a_package_with_no_source_field_is_its_own_source():
    got = by_name(hkinv.host_packages(DEBIAN, debian_run())[0])
    assert got["mawk"].source == "mawk" and got["mawk"].source_version == "1.3.4.20250131-1"
    assert got["google-chrome-stable"].source_version == "140.0.7339.80-1"    # (unknown) is no version


def test_a_package_in_no_repository_has_no_origin():
    got = by_name(hkinv.host_packages(DEBIAN, debian_run())[0])
    assert got["libssl1.1:amd64"].origin == ""
    assert got["imagemagick"].origin == ""    # a repository has another version, not this one


def test_a_repository_with_no_origin_field_is_named_by_its_address():
    """It is a repository, so it must not read as "in no repository", which is asked under the host's ecosystem."""
    assert by_name(hkinv.host_packages(DEBIAN, debian_run())[0])["nginx"].origin.startswith("http://repo.example.net/")


def test_silent_apt_cache_keeps_the_packages_and_says_origin_is_not_known():
    run = fake_run((["dpkg-query"], (0, fixture("dpkg-query.txt"), "")), (["apt-cache"], (124, "", "")))
    pkgs, ok = hkinv.host_packages(DEBIAN, run)
    assert not ok and len(pkgs) == 19 and all(p.origin is None for p in pkgs)


def test_apt_cache_knowing_no_repository_is_no_answer_about_origins():
    """/var/lib/apt/lists emptied: only dpkg's own status is listed, so every package would read as in no repository."""
    bare = "Package files:\n 100 /var/lib/dpkg/status\n     release a=now\nPinned packages:\n"
    run = fake_run((["dpkg-query"], (0, fixture("dpkg-query.txt"), "")),
                   (["apt-cache", "policy", "7zip"], (0, fixture("apt-policy.txt"), "")), (["apt-cache", "policy"], (0, bare, "")))
    pkgs, ok = hkinv.host_packages(DEBIAN, run)
    assert not ok and len(pkgs) == 19 and all(p.origin is None for p in pkgs)


def test_a_silent_or_empty_package_manager_is_not_ok():
    for reply in ((124, "", ""), (1, "", "database locked"), (0, "", ""), (127, "", "not found")):
        for info, command in ((DEBIAN, "dpkg-query"), (ROCKY, "rpm"), (ROLLING, "pacman")):
            assert hkinv.host_packages(info, fake_run(([command], reply))) == ([], False)


def test_host_packages_pacman_and_rpm_captures():
    run = fake_run((["pacman", "-Qm"], (0, fixture("pacman-qm.txt"), "")), (["pacman", "-Q"], (0, fixture("pacman-q.txt"), "")))
    pkgs, ok = hkinv.host_packages(ROLLING, run)
    got = by_name(pkgs)
    assert ok and len(got) == 15
    assert got["ethtool"] == Pkg("ethtool", "1:7.2-1", "ethtool", "1:7.2-1", "pacman")
    assert got["yay-bin"].origin == "" and got["yay-bin-debug"].origin == ""

    pkgs, ok = hkinv.host_packages(ROCKY, fake_run((["rpm"], (0, fixture("rpm-qa.txt"), ""))))
    assert ok and len(pkgs) == 13    # a package installed twice is listed twice: two kernels are two kernels
    got = by_name(pkgs)
    assert got["python3-dnf"] == Pkg("python3-dnf", "0:4.14.0-31.el9", "dnf", "4.14.0-31.el9", None)
    assert got["openssl-libs"].version == "1:3.5.1-7.el9" and got["openssl-libs"].source == "openssl"
    assert got["gpg-pubkey"].source == "gpg-pubkey"    # (none)
    assert [p.version for p in pkgs if p.name == "kernel"] == ["0:5.14.0-687.58.1.el9", "0:5.14.0-687.65.1.el9"]


def test_pacman_with_no_foreign_package_is_ok():
    """`pacman -Qm` with nothing to list prints nothing and exits 1."""
    run = fake_run((["pacman", "-Qm"], (1, "", "")), (["pacman", "-Q"], (0, fixture("pacman-q.txt"), "")))
    pkgs, ok = hkinv.host_packages(ROLLING, run)
    assert ok and all(p.origin == "pacman" for p in pkgs)


def test_pacman_silent_on_foreign_is_not_ok():
    run = fake_run((["pacman", "-Qm"], (1, "", "error: could not read the database")),
                   (["pacman", "-Q"], (0, fixture("pacman-q.txt"), "")))
    pkgs, ok = hkinv.host_packages(ROLLING, run)
    assert not ok and len(pkgs) == 15 and all(p.origin is None for p in pkgs)


def test_a_family_is_read_from_the_id_or_the_like():
    run = debian_run()
    assert hkinv.host_packages(OsInfo("ubuntu", "24.04", "debian", ""), run)[1]
    assert hkinv.host_packages(OsInfo("mint", "22", "ubuntu debian", ""), run)[1]
    assert hkinv.host_packages(OsInfo("alma", "9", "rhel centos fedora", ""),
                               fake_run((["rpm"], (0, fixture("rpm-qa.txt"), ""))))[1]


# -- what is in a container ------------------------------------------------------------------------------------------

DPKG_STATUS = """\
Package: libc6
Status: install ok installed
Architecture: amd64
Version: 2.36-9+deb12u13
Source: glibc
Description: GNU C Library
 a long description, with a line that reads
 Package: not-a-package

Package: bash
Status: install ok installed
Architecture: amd64
Version: 5.2.15-2+b9
Source: bash (5.2.15-2)
Conffiles:
 /etc/bash.bashrc 89269e1298235f1b12b4c16e4065ad0d

Package: mawk
Status: install ok installed
Architecture: amd64
Version: 1.3.4.20200120-3.1

Package: libc-bin
Status: install ok installed
Architecture: amd64
Version: 2.36-9+deb12u13
Source: glibc

Package: gone
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0-1
"""

APK_INSTALLED = """\
C:Q1abc=
P:musl
V:1.2.5-r21
A:x86_64
o:musl
F:lib
R:ld-musl-x86_64.so.1
Z:Q1zzz=

P:busybox-binsh
V:1.37.0-r30
o:busybox
F:bin
R:sh
a:0:0:777

P:busybox
V:1.37.0-r30
F:bin
R:busybox
F:etc/udhcpc
R:udhcpc.conf
"""


def debian_root(tmp, version="12"):
    put(tmp, "etc/os-release", 'PRETTY_NAME="Debian GNU/Linux %s"\nID=debian\nVERSION_ID="%s"\n' % (version, version))
    put(tmp, "var/lib/dpkg/status", DPKG_STATUS)
    return str(tmp)


def alpine_root(tmp, version="3.23.2"):
    put(tmp, "etc/os-release", 'ID=alpine\nVERSION_ID=%s\nPRETTY_NAME="Alpine Linux v3.23"\n' % version)
    put(tmp, "lib/apk/db/installed", APK_INSTALLED)
    return str(tmp)


def test_container_packages_debian_and_alpine(tmp_path):
    got = hkinv.container_packages(debian_root(tmp_path / "d"))
    assert got == ("Debian:12", [("bash", "5.2.15-2"), ("glibc", "2.36-9+deb12u13"), ("mawk", "1.3.4.20200120-3.1")])
    got = hkinv.container_packages(alpine_root(tmp_path / "a"))
    assert got == ("Alpine:v3.23", [("busybox", "1.37.0-r30"), ("musl", "1.2.5-r21")])


def test_ubuntu_ecosystems(tmp_path):
    root = tmp_path / "u"
    put(root, "var/lib/dpkg/status", DPKG_STATUS)
    put(root, "etc/os-release", 'PRETTY_NAME="Ubuntu 24.04.3 LTS"\nID=ubuntu\nVERSION_ID="24.04"\n')
    assert hkinv.container_packages(str(root))[0] == "Ubuntu:24.04:LTS"
    put(root, "etc/os-release", 'PRETTY_NAME="Ubuntu 25.10"\nID=ubuntu\nVERSION_ID="25.10"\n')
    assert hkinv.container_packages(str(root))[0] == "Ubuntu:25.10"


def test_alpine_database_at_its_newer_place(tmp_path):
    put(tmp_path, "etc/os-release", "ID=alpine\nVERSION_ID=3.24.0\n")
    put(tmp_path, "usr/lib/apk/db/installed", APK_INSTALLED)
    assert hkinv.container_packages(str(tmp_path))[0] == "Alpine:v3.24"


def test_an_id_that_is_no_known_ecosystem_has_none(tmp_path):
    """The ecosystem is built only from a strict match: a container's own words never become one."""
    root = tmp_path / "x"
    put(root, "var/lib/dpkg/status", DPKG_STATUS)
    for os_release in ("ID=derivative\nID_LIKE=debian\nVERSION_ID=12\n", "ID=debian\n",
                       'ID=debian\nVERSION_ID="12 or anything"\n', 'ID=ubuntu\nVERSION_ID="x"\n',
                       'ID=alpine\nVERSION_ID="edge"\n'):
        put(root, "etc/os-release", os_release)
        ecosystem, sources = hkinv.container_packages(str(root))
        assert ecosystem == "" and len(sources) == 3


def test_no_database_is_none(tmp_path):
    put(tmp_path, "etc/os-release", "ID=debian\nVERSION_ID=12\n")
    assert hkinv.container_packages(str(tmp_path)) is None


@pytest.mark.parametrize("text", ["", "\n" * 5000, "garbage with no colon\n" * 20, "Package: x\nStatus: deinstall ok config-files\n",
                                  "Package: ../../x\nStatus: install ok installed\nVersion: 1\n"])
def test_a_database_that_parses_to_nothing_is_no_database(tmp_path, text):
    put(tmp_path, "etc/os-release", "ID=debian\nVERSION_ID=12\n")
    put(tmp_path, "var/lib/dpkg/status", text)
    assert hkinv.container_packages(str(tmp_path)) is None
    put(tmp_path, "lib/apk/db/installed", text)    # alpine's place too
    assert hkinv.container_packages(str(tmp_path)) is None


def test_an_empty_database_falls_through_to_the_next_place(tmp_path):
    put(tmp_path, "etc/os-release", "ID=debian\nVERSION_ID=12\n")
    put(tmp_path, "var/lib/dpkg/status", "")
    put(tmp_path, "lib/apk/db/installed", APK_INSTALLED)
    assert hkinv.container_packages(str(tmp_path))[1] == [("busybox", "1.37.0-r30"), ("musl", "1.2.5-r21")]


def test_a_hostile_database_is_no_database(tmp_path):
    put(tmp_path, "etc/os-release", "ID=debian\nVERSION_ID=12\n")
    fifo(tmp_path, "var/lib/dpkg/status")
    assert finishes(lambda: hkinv.container_packages(str(tmp_path))) is None


def test_names_that_are_no_package_name_are_left_out(tmp_path):
    root = debian_root(tmp_path)
    hostile = ("\nPackage: ok-name\nStatus: install ok installed\nVersion: 1.0\n\n"
               "Package: ../../etc/shadow\nStatus: install ok installed\nVersion: 1.0\n\n"
               "Package: longname\nStatus: install ok installed\nVersion: %s\n\n"
               "Package: spaced\nStatus: install ok installed\nVersion: 1 2\n" % ("9" * 500))
    put(root, "var/lib/dpkg/status", DPKG_STATUS + hostile)
    sources = hkinv.container_packages(root)[1]
    assert ("ok-name", "1.0") in sources and len(sources) == 4


def test_container_file_owners_maps_paths_to_sources(tmp_path):
    root = debian_root(tmp_path / "d")
    put(root, "var/lib/dpkg/info/bash.list", "/.\n/bin\n/bin/bash\n/etc/skel\n")
    put(root, "var/lib/dpkg/info/libc6:amd64.list", "/lib/x86_64-linux-gnu/libc.so.6\n")
    put(root, "var/lib/dpkg/info/mawk.list", "/usr/bin/mawk\n")
    owners, ok = hkinv.container_file_owners(root, ["/usr/bin/bash", "/usr/bin/mawk", "/usr/lib/x86_64-linux-gnu/libc.so.6", "/nope"])
    assert not ok    # libc-bin and the rest of the status file have no .list here: that is part of the answer
    assert owners == {"/usr/bin/bash": ("bash", "5.2.15-2"), "/usr/bin/mawk": ("mawk", "1.3.4.20200120-3.1"),
                      "/usr/lib/x86_64-linux-gnu/libc.so.6": ("glibc", "2.36-9+deb12u13")}
    root = alpine_root(tmp_path / "a")
    assert hkinv.container_file_owners(root, ["/bin/busybox", "/bin/sh", "/etc/udhcpc/udhcpc.conf", "/lib/ld-musl-x86_64.so.1"]) == ({
        "/bin/busybox": ("busybox", "1.37.0-r30"), "/bin/sh": ("busybox", "1.37.0-r30"),
        "/etc/udhcpc/udhcpc.conf": ("busybox", "1.37.0-r30"), "/lib/ld-musl-x86_64.so.1": ("musl", "1.2.5-r21")}, True)


def dpkg_root(tmp, lists):
    """A Debian root whose status has the three packages and whose .list files are `lists` ({package: text})."""
    root = debian_root(tmp)
    for name, text in lists.items():
        put(root, "var/lib/dpkg/info/%s.list" % name, text)
    return root


def test_owners_of_a_whole_database_are_ok(tmp_path):
    root = dpkg_root(tmp_path, {"bash": "/bin/bash\n", "mawk": "/usr/bin/mawk\n", "libc6:amd64": "/lib/x\n", "libc-bin": "/y\n"})
    assert hkinv.container_file_owners(root, ["/bin/bash", "/nope"]) == ({"/bin/bash": ("bash", "5.2.15-2")}, True)
    assert hkinv.container_file_owners(root, []) == ({}, True)


def test_owners_say_so_when_a_list_cannot_be_read(tmp_path):
    """A slimmed image: `status` stays and the .list files go. "Nobody owns it" would be a lie."""
    root = dpkg_root(tmp_path, {"bash": "/bin/bash\n"})    # mawk and libc6 have no .list
    owners, ok = hkinv.container_file_owners(root, ["/bin/bash", "/usr/bin/mawk"])
    assert owners == {"/bin/bash": ("bash", "5.2.15-2")} and not ok
    fifo(root, "var/lib/dpkg/info/mawk.list")
    assert finishes(lambda: hkinv.container_file_owners(root, ["/usr/bin/mawk"])) == ({}, False)


def test_owners_with_no_readable_database_are_not_ok(tmp_path):
    assert hkinv.container_file_owners(str(tmp_path / "empty"), ["/bin/sh"]) == ({}, False)
    put(tmp_path, "etc/os-release", "ID=debian\nVERSION_ID=12\n")
    put(tmp_path, "var/lib/dpkg/status", "\n" * 1000)
    assert hkinv.container_file_owners(str(tmp_path), ["/bin/sh"]) == ({}, False)


def test_the_lists_share_one_byte_budget_and_over_it_is_not_ok(tmp_path, monkeypatch):
    """Hard links to one big .list must not cost the run its time: past the budget the answer stops."""
    lists = {"libc6:amd64": "/a\n" * 100, "bash": "/b\n" * 100, "mawk": "/c\n" * 100, "libc-bin": "/bin/late\n"}
    root = dpkg_root(tmp_path, lists)
    assert hkinv.container_file_owners(root, ["/bin/late"]) == ({"/bin/late": ("glibc", "2.36-9+deb12u13")}, True)
    monkeypatch.setattr(hkinv, "LIST_BUDGET", 500)
    assert hkinv.container_file_owners(root, ["/bin/late"]) == ({}, False)


def test_a_packages_files_share_the_same_budget(tmp_path, monkeypatch):
    lists = {"libc6:amd64": "/lib/c\n" * 100, "libc-bin": "/bin/late\n", "bash": "/bin/bash\n", "mawk": ""}
    root, glibc, bash = dpkg_root(tmp_path, lists), ("glibc", "2.36-9+deb12u13"), ("bash", "5.2.15-2")
    assert hkinv.container_package_files(root, {glibc}) == ({glibc: {"/lib/c", "/bin/late"}}, set(), True)
    monkeypatch.setattr(hkinv, "LIST_BUDGET", 500)    # glibc's first list is 700 bytes
    files, _, ok = hkinv.container_package_files(root, {glibc})
    assert not ok and files == {}    # past the budget no list is read, the small one after it neither
    assert hkinv.container_package_files(root, {bash}) == ({bash: {"/bin/bash"}}, set(), True)    # only what is asked


def test_owners_match_the_path_as_a_whole_line(tmp_path):
    root = dpkg_root(tmp_path, {"bash": "/usr/bin/bash-completion\n/opt/usr/bin/bash\n", "mawk": "/usr/bin/mawk\n",
                                "libc6:amd64": "", "libc-bin": ""})
    assert hkinv.container_file_owners(root, ["/usr/bin/bash"]) == ({}, True)


def test_a_hostile_database_gives_no_owner_and_no_hang(tmp_path):
    root = tmp_path / "fifo"
    fifo(root, "var/lib/dpkg/status")
    assert finishes(lambda: hkinv.container_file_owners(str(root), ["/bin/sh"])) == ({}, False)
    root = debian_root(tmp_path / "list")
    fifo(root, "var/lib/dpkg/info/bash.list")
    link(root, "var/lib/dpkg/info/mawk.list", "/etc/passwd")
    assert finishes(lambda: hkinv.container_file_owners(root, ["/bin/bash", "/usr/bin/mawk"])) == ({}, False)


HOSTILE_CHILD = """
import json, resource, sys
resource.setrlimit(resource.RLIMIT_AS, (int(sys.argv[2]) << 20,) * 2)
import hkinv
root = sys.argv[1]
print(hkinv.container_packages(root))
print(hkinv.container_file_owners(root, json.loads(sys.argv[3])))
for line in open("/proc/self/status"):
    if line.startswith("VmHWM:"):
        print(int(line.split()[1]) // 1024)
"""


def hostile_child(root, limit_mib=900, ask=("/zz/never", "/bin/sh")):
    """container_packages and container_file_owners (asked about `ask`) over `root`, in a child with a cap on its address
    space. Returns its output lines and the child's peak resident MiB, from its own VmHWM: ru_maxrss would carry the
    peak of pytest, the parent, across exec."""
    env = {**os.environ, "PYTHONPATH": str(HK / "tools" / "_lib")}
    done = subprocess.run([sys.executable, "-c", HOSTILE_CHILD, str(root), str(limit_mib), json.dumps(list(ask))],
                          capture_output=True, text=True, env=env, timeout=120)
    assert done.returncode == 0, done.stderr[-2000:]
    *lines, peak = done.stdout.splitlines()
    return lines, int(peak)


def test_one_long_folder_line_is_not_multiplied_by_every_file_line(tmp_path):
    """16 MiB in one F: line, then 4 million R: lines, in a file under the cap: it used to join them all (64 TiB)."""
    put(tmp_path, "etc/os-release", "ID=alpine\nVERSION_ID=3.23.2\n")
    path = tmp_path / "lib/apk/db/installed"
    path.parent.mkdir(parents=True)
    with open(str(path), "w") as f:
        f.write("P:x\nV:1\nF:" + "a" * (16 << 20) + "\n" + "R:b\n" * 4_000_000 + "\n")
    assert path.stat().st_size < hkinv.READ_LIMIT
    lines, peak = hostile_child(tmp_path)
    assert lines[0] == "('Alpine:v3.23', [('x', '1')])" and lines[1] == "({}, True)"
    assert peak < 200, peak    # the file is 32 MiB: it is held a few times over, never multiplied


def test_a_record_of_millions_of_lines_stays_small_too(tmp_path):
    put(tmp_path, "etc/os-release", "ID=debian\nVERSION_ID=12\n")
    put(tmp_path, "var/lib/dpkg/status", "Package: x\nStatus: install ok installed\nVersion: 1\n" + "A: b\n" * 5_000_000)
    lines, peak = hostile_child(tmp_path)
    assert lines[0] == "('Debian:12', [('x', '1')])" and peak < 200, (lines, peak)


def test_a_wanted_path_repeated_by_millions_of_lines_stays_small(tmp_path):
    """One 3000-character folder, then a million `R:b` lines, and that very path asked: each line used to keep its own joined
    copy of the path (3 GiB from a 4 MiB file)."""
    put(tmp_path, "etc/os-release", "ID=alpine\nVERSION_ID=3.23.2\n")
    folder = "a" * 3000
    put(tmp_path, "lib/apk/db/installed", "P:x\nV:1\nF:" + folder + "\n" + "R:b\n" * 1_000_000 + "\n")
    lines, peak = hostile_child(tmp_path, ask=["/%s/b" % folder])
    assert lines[1] == "({'/%s/b': ('x', '1')}, True)" % folder and peak < 200, (lines[1][:80], peak)


def test_a_database_of_field_lines_stays_small(tmp_path):
    """32 MiB of lines the field expressions match: each match used to be listed with two fresh strings."""
    put(tmp_path, "etc/os-release", "ID=debian\nVERSION_ID=12\n")
    put(tmp_path, "var/lib/dpkg/status", "Package: a\n" * 2_700_000)
    lines, peak = hostile_child(tmp_path)
    assert lines[0] == "None" and peak < 200, (lines, peak)
    apk = tmp_path / "apk"
    put(apk, "etc/os-release", "ID=alpine\nVERSION_ID=3.23.2\n")
    put(apk, "lib/apk/db/installed", "P:a\n" * 7_000_000)
    lines, peak = hostile_child(apk)
    assert lines[0] == "None" and peak < 200, (lines, peak)


def test_a_database_over_the_record_limit_reads_as_unread_and_stays_small(tmp_path):
    """A file far under READ_LIMIT with one more record than the limit, every record with a name of its own (so the
    caller's dedupe saves nothing). Measured on 3.9 through the cve tool: 100,000 records peaked at 304 MiB, and the
    same file with one more, or 2.3 million (29.6 MiB), at 53 and 109 MiB, answered as unread."""
    n = hkinv.MAX_RECORDS + 1
    apk = tmp_path / "apk"
    put(apk, "etc/os-release", "ID=alpine\nVERSION_ID=3.23.2\n")
    put(apk, "lib/apk/db/installed", "".join("P:p%x\nV:1\n\n" % i for i in range(n)))
    lines, peak = hostile_child(apk, limit_mib=400)
    assert lines == ["None", "({}, False)"] and peak < 150, (lines, peak)
    deb = tmp_path / "deb"
    put(deb, "etc/os-release", "ID=debian\nVERSION_ID=12\n")
    put(deb, "var/lib/dpkg/status", "".join("Package: p%x\nStatus: install ok installed\nVersion: 1\n\n" % i for i in range(n)))
    lines, peak = hostile_child(deb, limit_mib=400)
    assert lines == ["None", "({}, False)"] and peak < 150, (lines, peak)


def test_a_database_far_over_the_record_limit_stops_inside_the_parser(tmp_path):
    """About 2 million records in under READ_LIMIT: the parser must stop at the limit, not after splitting them all
    (`_blocks`). A list of every record is what this peak refuses."""
    n = 2_000_000
    apk = tmp_path / "apk"
    put(apk, "etc/os-release", "ID=alpine\nVERSION_ID=3.23.2\n")
    put(apk, "lib/apk/db/installed", "".join("P:p%x\nV:1\n\n" % i for i in range(n)))
    assert (apk / "lib/apk/db/installed").stat().st_size < hkinv.READ_LIMIT
    lines, peak = hostile_child(apk, limit_mib=800)
    assert lines == ["None", "({}, False)"] and peak < 150, (lines, peak)


def test_a_dpkg_database_over_the_record_limit_stops_inside_the_parser(tmp_path):
    """dpkg's records are longer, so fewer fit under READ_LIMIT: the same stop, at the other `_blocks` call."""
    n = 660_000
    deb = tmp_path / "deb"
    put(deb, "etc/os-release", "ID=debian\nVERSION_ID=12\n")
    put(deb, "var/lib/dpkg/status", "".join("Package: p%x\nStatus: i i installed\nVersion: 1\n\n" % i for i in range(n)))
    assert (deb / "var/lib/dpkg/status").stat().st_size < hkinv.READ_LIMIT
    lines, peak = hostile_child(deb, limit_mib=800)
    assert lines == ["None", "({}, False)"] and peak < 180, (lines, peak)
    #   180 MiB: measured 128 to 130 with the stop (10 runs alone and 96 with 32 at once, 2026-11-11), and 227 to 230 with
    #   no record limit at all; halfway leaves room for load and Python versions and still fails a parser that reads on


def test_a_database_of_exactly_the_record_limit_is_read(tmp_path, monkeypatch):
    monkeypatch.setattr(hkinv, "MAX_RECORDS", 3)
    put(tmp_path, "etc/os-release", "ID=alpine\nVERSION_ID=3.23.2\n")
    put(tmp_path, "lib/apk/db/installed", "".join("P:p%d\nV:1\n\n" % i for i in range(3)))
    assert hkinv.container_packages(str(tmp_path))[1] == [("p0", "1"), ("p1", "1"), ("p2", "1")]
    put(tmp_path, "lib/apk/db/installed", "".join("P:p%d\nV:1\n\n" % i for i in range(4)))
    assert hkinv.container_packages(str(tmp_path)) is None
    put(tmp_path, "usr/lib/apk/db/installed", APK_INSTALLED)    # the other place is not tried after an over-long one
    assert hkinv.container_packages(str(tmp_path)) is None


@pytest.mark.parametrize("text, want", [("80", 80), ("0", 0), ("65535", 65535), ("00080", 80), ("65536", None),
                                        ("123456", None), ("", None), ("\u00b2", None), ("1\u00b2", None), ("\u0663", None),
                                        ("\uff18\uff10", None), ("8 0", None), ("80\n", None), ("-1", None), ("+80", None)])
def test_a_port_is_ascii_digits_in_range(text, want):
    assert hkinv._port(text) == want


def test_a_forged_digit_in_a_socket_or_a_binding_is_no_crash_and_no_port():
    line = 'tcp LISTEN 0 128 0.0.0.0:%s 0.0.0.0:* users:(("x",pid=%s,fd=3))\n'
    assert hkinv.parse_ss(line % ("\u00b2", "5")) == [] and hkinv.parse_ss(line % ("80", "5"))[0].port == 80
    got = hkinv.parse_ss('tcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("x",pid=\u0665,fd=3))\n')
    assert got[0].names == ["kernel"] and got[0].pids == []    # not the pid 5 that int would read
    assert hkinv._ports({"80/tcp": [{"HostPort": "\u00b2", "HostIp": ""}, {"HostPort": "81", "HostIp": ""}]}) == \
        [("tcp", "", 0), ("tcp", "", 81)]


class NoSearch(str):
    """A .list text that can be read line by line but not searched."""

    def _no(self, *a):
        raise AssertionError("the text was searched for a path")
    __contains__ = find = index = count = partition = rpartition = _no

    def __add__(self, other):
        return NoSearch(str.__add__(self, other))

    def __radd__(self, other):
        return NoSearch(other + str(self))


def test_a_list_is_read_in_one_pass_whatever_the_number_of_wanted_paths(tmp_path, monkeypatch):
    lists = {"bash": "/bin/bash\n/usr/share/doc/bash\n", "mawk": "/usr/bin/mawk\n", "libc6:amd64": "/lib/x\n",
             "libc-bin": "/y\n"}
    root = dpkg_root(tmp_path, lists)
    real = hkinv._list_text
    monkeypatch.setattr(hkinv, "_list_text", lambda root, rec: NoSearch(real(root, rec) or ""))
    ask = ["/bin/bash", "/usr/bin/mawk", "/lib/x"] + ["/nope/%d" % n for n in range(200)]
    owners, ok = hkinv.container_file_owners(root, ask)
    assert ok and sorted(owners) == ["/bin/bash", "/lib/x", "/usr/bin/mawk"]


def test_an_apk_folder_over_path_max_has_no_paths(tmp_path):
    block = "P:x\nV:1\nF:" + "a" * 5000 + "\nR:b\nF:ok\nR:c\nR:" + "d" * 5000 + "\n"
    assert list(hkinv._apk_files(block)) == ["/ok/c"]


# -- containers ------------------------------------------------------------------------------------------------------

def engine_run(command, inspect=None, images=None, ps=None):
    prefix = command + "-"
    inspect = fixture(prefix + "inspect.json") if inspect is None else inspect
    ids = "\n".join(c["Id"] for c in json.loads(inspect)) + "\n" if ps is None else ps
    return fake_run(([command, "ps"], (0, ids, "")),
                    ([command, "image", "inspect"], (0, fixture(prefix + "image-inspect.json") if images is None else images, "")),
                    ([command, "inspect"], (0, inspect, "")))


def by_ctr(ctrs):
    return {c.name: c for c in ctrs}


def test_each_engines_fields_map():
    ctrs, ok = hkinv.containers(engine_run("docker"))
    got = by_ctr(ctrs)
    assert ok and len(got) == 4
    assert got["shop-web"] == Ctr(
        "docker", "shop-web", "example/shop:lts", "sha256:" + "8bfae45f" * 8, "2026-10-21", "always", False,
        [("tcp", "", 8000), ("tcp", "127.0.0.1", 9443), ("udp", "", 41535)], "shop_default", 2661043, False)
    assert got["test_run_a"].built == "2026-09-30"    # the image's date, not the container's

    ctrs, ok = hkinv.containers(engine_run("podman"), "podman")
    got = by_ctr(ctrs)
    assert ok and len(got) == 2
    assert got["model-server"] == Ctr(
        "podman", "model-server", "registry.example/tools/runtime:latest", "sha256:" + "9d22aa11" * 8, "2026-11-04", "no", True,
        [], "host", 42401, False)
    assert got["scratch"].built == "2026-10-30"    # as written, with its numeric offset
    assert got["scratch"].ports == [("tcp", "", 18080)] and got["scratch"].pid == 0


def test_an_engine_asks_its_own_image_store_by_the_images_id():
    run = engine_run("podman")
    hkinv.containers(run, "podman")
    asked = [c for c in run.calls if c[1:3] == ["image", "inspect"]]
    assert len(asked) == 1 and sorted(asked[0][3:]) == sorted(["181f34d5" * 8, "a0a0b1b1" * 8])
    assert all(c[0] == "podman" for c in run.calls)


def test_a_port_with_no_host_number_is_still_a_published_port():
    got = by_ctr(hkinv.containers(engine_run("docker"))[0])
    assert got["kept_on_failure"].ports == [("tcp", "", 0)]


def test_containers_flags_throwaway():
    got = by_ctr(hkinv.containers(engine_run("docker"))[0])
    assert got["test_run_a"].throwaway and got["one_shot"].throwaway
    assert not got["shop-web"].throwaway and not got["kept_on_failure"].throwaway


def test_a_systemd_unit_label_is_not_throwaway():
    got = by_ctr(hkinv.containers(engine_run("podman"), "podman")[0])
    assert got["model-server"].auto_remove and got["model-server"].restart == "no" and not got["model-server"].throwaway
    assert got["scratch"].throwaway


def test_env_is_never_read():
    items = json.loads(fixture("docker-inspect.json"))
    for item in items:
        item["Config"]["Env"] = ["HK_TEST_CANARY=never-shown"]
    ctrs, ok = hkinv.containers(engine_run("docker", inspect=json.dumps(items)))
    assert ok and len(ctrs) == 4 and "HK_TEST_CANARY" not in repr(ctrs)


def test_silent_docker_is_not_ok():
    engine = (["dockerd", "--version"], (0, "Docker version 29.0.0\n", ""))
    assert hkinv.containers(fake_run((["docker", "ps"], (1, "", "Cannot connect to the Docker daemon")), engine)) \
        == ([], False)
    assert hkinv.containers(fake_run((["docker", "ps"], (124, "", "")), engine)) == ([], False)
    ids = (0, "abc\n", "")
    for reply in ((124, "", ""), (1, "[]\n", "Cannot connect"), (0, "not json", ""), (0, '{"a": 1}', ""), (0, "", "")):
        assert hkinv.containers(fake_run((["docker", "ps"], ids), (["docker", "inspect"], reply))) == ([], False)


def test_no_docker_is_ok_with_none():
    assert hkinv.containers(fake_run()) == ([], True)
    assert hkinv.containers(fake_run(), "podman") == ([], True)


def test_a_docker_client_with_no_engine_is_ok_with_none():
    run = fake_run((["docker", "ps"], (1, "", "failed to connect to the docker API")))    # dockerd: 127
    assert hkinv.containers(run) == ([], True)


def test_an_installed_engine_that_does_not_answer_is_not_ok():
    for dockerd in ((0, "Docker version 29.0.0\n", ""), (124, "", ""), (126, "", "")):
        run = fake_run((["docker", "ps"], (1, "", "Cannot connect to the Docker daemon")),
                       (["dockerd", "--version"], dockerd))
        assert hkinv.containers(run) == ([], False)


def test_podman_that_does_not_answer_is_never_read_as_no_engine():
    run = fake_run((["podman", "ps"], (1, "", "boom")))
    assert hkinv.containers(run, "podman") == ([], False)


@pytest.mark.parametrize("stat, tty", [("50 (clangd) S 1 2 3 34825 5", 34825), ("50 (sshd) S 1 2 3 0 5", 0),
                                       ("50 (a) b) S 1 2 3 34825 5", 34825), ("50 (x) S 1 2 3 -1 5", 0),
                                       ("50 (x) S 1", 0), ("", 0)])
def test_a_controlling_terminal_is_read_from_field_7(stat, tty):
    assert hkinv._tty(stat) == tty


def test_no_containers_is_ok_with_none_and_asks_nothing_more():
    run = fake_run((["docker", "ps"], (0, "", "")))
    assert hkinv.containers(run) == ([], True) and len(run.calls) == 1


def test_a_container_gone_between_the_two_questions_costs_only_itself():
    inspect = json.dumps(json.loads(fixture("docker-inspect.json"))[:1])
    run = fake_run((["docker", "ps"], (0, "one\ntwo\n", "")), (["docker", "image"], (0, "[]\n", "")),
                   (["docker", "inspect"], (1, inspect, "Error: No such object: two")))
    ctrs, ok = hkinv.containers(run)
    assert ok and [c.name for c in ctrs] == ["shop-web"]


@pytest.mark.parametrize("images,ok", [
    ((0, "[]\n", ""), True),    # an engine that answers with no image has none: the date alone is missing
    ((124, "", ""), False), ((126, "", "cannot start"), False), ((127, "", "not found"), False),
    ((0, "not json", ""), False), ((1, "", "Cannot connect to the Docker daemon"), False),
    # what docker prints for a socket with no daemon behind it: an empty list and exit 1, the same as no image at all
    ((1, "[]\n", "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?"), False),
    ((125, "[]\n", "Error: no such image"), False)])
def test_an_image_with_no_answer_leaves_the_date_empty_and_says_so_only_when_it_did_not_answer(images, ok):
    """A timeout is not an answer, nor is an empty list with a failing exit."""
    inspect = fixture("docker-inspect.json")
    ids = "\n".join(c["Id"] for c in json.loads(inspect))
    run = fake_run((["docker", "ps"], (0, ids, "")), (["docker", "image"], images), (["docker", "inspect"], (0, inspect, "")))
    ctrs, got = hkinv.containers(run)
    assert got is ok and len(ctrs) == 4 and all(c.built == "" for c in ctrs)


def test_a_deleted_image_among_others_costs_only_its_own_date():
    """A container can outlive its image: the engine lists the images it has and exits 1, which is silence about the one date."""
    inspect = fixture("docker-inspect.json")
    ids = "\n".join(c["Id"] for c in json.loads(inspect))
    images = json.dumps(json.loads(fixture("docker-image-inspect.json"))[:1])
    run = fake_run((["docker", "ps"], (0, ids, "")), (["docker", "image"], (1, images, "Error: No such image: gone")),
                   (["docker", "inspect"], (0, inspect, "")))
    ctrs, ok = hkinv.containers(run)
    assert ok and len(ctrs) == 4 and any(c.built for c in ctrs)


def test_an_engine_that_cannot_be_started_is_not_ok_and_only_a_missing_one_is_none():
    for rc in (126, 124, 1):
        assert hkinv.containers(fake_run((["docker", "ps"], (rc, "", "permission denied")),
                                         (["dockerd", "--version"], (0, "Docker version 29.0.0\n", "")))) == ([], False)
    assert hkinv.containers(fake_run((["docker", "ps"], (127, "", "not found")))) == ([], True)


def running(item, ports, bindings=None, status=True):
    item = json.loads(json.dumps(item))
    item["State"] = {**item.get("State", {}), "Running": status}
    item["NetworkSettings"] = {"Ports": ports}
    item["HostConfig"]["PortBindings"] = bindings or {}
    return item


def one_ctr(item):
    ctrs, ok = hkinv.containers(engine_run("docker", inspect=json.dumps([item]), images="[]"))
    assert ok
    return ctrs[0]


def test_containers_can_leave_the_image_dates_unasked():
    """A caller that never reads the dates is not stopped by their failing, and does not ask for them."""
    run = fake_run((["docker", "ps"], (0, "a\n", "")), (["docker", "image", "inspect"], (1, "", "gone")),
                   (["docker", "inspect"], (0, fixture("docker-inspect.json"), "")))
    assert hkinv.containers(run)[1] is False
    run.calls.clear()
    ctrs, ok = hkinv.containers(run, dates=False)
    assert ok and ctrs and all(c.built == "" for c in ctrs)
    assert not [c for c in run.calls if c[:3] == ["docker", "image", "inspect"]]


def test_a_running_containers_ports_are_the_ones_it_really_publishes():
    """docker run -P and -p 80 have nothing (or a blank host port) in PortBindings, and the real number once it runs."""
    base = json.loads(fixture("docker-inspect.json"))[0]
    live = {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "32768"}], "443/tcp": None}
    assert one_ctr(running(base, live)).ports == [("tcp", "", 32768)]
    asked = {"80/tcp": [{"HostIp": "", "HostPort": ""}]}
    assert one_ctr(running(base, live, asked)).ports == [("tcp", "", 32768)]
    assert one_ctr(running(base, {"80/tcp": None}, asked)).ports == []    # it says nothing is published
    assert one_ctr(running(base, {}, asked)).ports == [("tcp", "", 0)]    # it says nothing: what was asked


def test_any_address_is_one_entry_per_port_however_the_engine_spells_it():
    """A running container lists 0.0.0.0 and :: as two entries for one port; a stopped one gives an empty address. All
    three mean any address, and one port is one entry."""
    base = json.loads(fixture("docker-inspect.json"))[0]
    live = {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}, {"HostIp": "::", "HostPort": "8080"}],
            "53/udp": [{"HostIp": "", "HostPort": "41535"}, {"HostIp": "127.0.0.1", "HostPort": "41535"},
                       {"HostIp": "0.0.0.0", "HostPort": "41535"}]}
    assert one_ctr(running(base, live)).ports == [("tcp", "", 8080), ("udp", "", 41535), ("udp", "127.0.0.1", 41535)]


def test_a_stopped_containers_ports_are_the_ones_it_was_asked_for():
    base = json.loads(fixture("docker-inspect.json"))[0]
    asked = {"80/tcp": [{"HostIp": "", "HostPort": "8080"}]}
    stale = {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "9999"}]}
    assert one_ctr(running(base, stale, asked, status=False)).ports == [("tcp", "", 8080)]


def test_nulls_and_odd_shapes_in_an_inspect_are_empty_fields():
    items = [{"Id": "a", "Name": "/bare", "Config": None, "HostConfig": {"PortBindings": None, "RestartPolicy": None}, "State": None},
             "not an object"]
    ctrs, ok = hkinv.containers(engine_run("docker", inspect=json.dumps(items), images="[]", ps="a\n"))
    assert ok and ctrs == [Ctr("docker", "bare", "", "", "", "", False, [], "", 0, True)]


# -- Go build info ---------------------------------------------------------------------------------------------------

MOD = b"path example.com/tool/cmd/tool\nmod example.com/tool v1.2.3 h1:abc=\ndep example.com/dep v0.1.0 h1:def=\nbuild -compiler=gc\n".replace(b" ", b"\t")
SENTINEL = b"\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6"


def uvarint(n):
    out = bytearray()
    while n >= 0x80:
        out.append(n & 0x7f | 0x80)
        n >>= 7
    return bytes(out) + bytes([n])


def go_string(data):
    return uvarint(len(data)) + data


def go_block(version=b"go1.26.10", mod=MOD, flags=2):
    wrapped = SENTINEL + mod + SENTINEL if mod else b""
    return b"\xff Go buildinf:" + bytes([8, flags]) + bytes(16) + go_string(version) + go_string(wrapped)


def go_binary(tmp_path, block=None, before=b""):
    """A file with the block at a 16-byte boundary after `before`, as a linker places it."""
    block = go_block() if block is None else block
    path = tmp_path / "binary"
    path.write_bytes(b"\x7fELF" + bytes(60) + before + bytes(-(64 + len(before)) % 16) + block + bytes(64))
    return str(path)


@pytest.fixture(autouse=True)
def no_off_limits(monkeypatch):
    """off-limits.txt is in a run's tar and not here: the tests' list stands in."""
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: [])


def test_go_info_reads_a_good_block(tmp_path):
    assert hkinv.go_info(go_binary(tmp_path)) == GoInfo("example.com/tool", "v1.2.3", "go1.26.10")


def test_go_info_keeps_the_first_word_of_a_go_version(tmp_path):
    assert hkinv.go_info(go_binary(tmp_path, go_block(b"go1.26.10 X:nodwarf5"))).go == "go1.26.10"


def test_go_info_with_no_module_has_only_the_go_version(tmp_path):
    assert hkinv.go_info(go_binary(tmp_path, go_block(mod=b""))) == GoInfo("", "", "go1.26.10")
    devel = b"path command-line-arguments\nmod example.com/tool (devel) \n".replace(b" ", b"\t")
    assert hkinv.go_info(go_binary(tmp_path, go_block(mod=devel))).version == "(devel)"


@pytest.mark.parametrize("block", [
    go_block(b"devel go1.26"),
    go_block(b"gox.1"),
    go_block(b"go"),
    go_block(b"go1.26\x00\x01"),
    go_block(b"go1.26\xff\xfe"),
    go_block(flags=0),    # the pointer form of Go before 1.18: nothing to read without the ELF's map
    b"\xff Go buildinf:" + bytes([8, 2]) + bytes(16) + uvarint(1 << 40) + b"go1.26",    # a length past the end
    b"\xff Go buildinf:" + bytes([8, 2]) + bytes(16) + b"\xff" * 16,    # a varint that never ends
    b"\xff Go buildinf:" + bytes([8, 2]) + bytes(3),    # cut short
])
def test_go_info_gives_no_version_on_garbage(tmp_path, block):
    assert hkinv.go_info(go_binary(tmp_path, block)) is None


def test_go_info_on_what_is_no_go_binary(tmp_path):
    put(tmp_path, "plain", "just text")
    assert hkinv.go_info(str(tmp_path / "plain")) is None
    assert hkinv.go_info(str(tmp_path / "gone")) is None
    fifo(tmp_path, "pipe")
    assert finishes(lambda: hkinv.go_info(str(tmp_path / "pipe"))) is None


def test_go_info_goes_past_the_magic_where_it_is_only_text(tmp_path):
    """A program that reads build info carries the magic in its strings, unaligned or with no block after it."""
    stray = b"\xff Go buildinf:"
    aligned_garbage = b"\xff Go buildinf:" + bytes(18)
    assert hkinv.go_info(go_binary(tmp_path, before=b"x" + stray + bytes(32) + aligned_garbage + bytes(32))).version == "v1.2.3"


def test_go_info_gives_up_on_a_file_of_aligned_magics(tmp_path, monkeypatch):
    """Each aligned magic costs a megabyte read; a file made of them must not cost the run its time."""
    junk = (b"\xff Go buildinf:" + bytes(18)) * 40
    path = go_binary(tmp_path, before=junk)    # a real block after forty false ones
    preads = []
    real = os.pread
    monkeypatch.setattr(os, "pread", lambda fd, n, pos: preads.append(n) or real(fd, n, pos))
    assert hkinv.go_info(path) is None
    assert len(preads) <= hkinv.GO_TRIES + 2


def test_go_info_finds_a_real_block_behind_a_few_false_ones(tmp_path):
    junk = (b"\xff Go buildinf:" + bytes(18)) * (hkinv.GO_TRIES - 2)
    assert hkinv.go_info(go_binary(tmp_path, before=junk)).version == "v1.2.3"


def test_go_info_finds_a_block_across_a_chunk_edge(tmp_path, monkeypatch):
    monkeypatch.setattr(hkinv, "GO_CHUNK", 72)
    assert hkinv.go_info(go_binary(tmp_path, before=bytes(128))).version == "v1.2.3"


def test_go_info_over_its_limit_is_none(tmp_path):
    assert hkinv.go_info(go_binary(tmp_path), limit=32) is None


def test_go_info_never_opens_an_off_limits_path(tmp_path, monkeypatch):
    path = go_binary(tmp_path)
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: [str(tmp_path)])
    real, opened = os.open, []
    monkeypatch.setattr(os, "open", lambda p, *a, **k: opened.append(str(p)) or real(p, *a, **k))
    assert hkinv.go_info(path) is None
    assert "binary" not in opened


def test_go_info_never_follows_a_link_into_an_off_limits_path(tmp_path, monkeypatch):
    pool = tmp_path / "pool"
    pool.mkdir()
    path = go_binary(pool)
    link(tmp_path, "opt/tool", path)
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: [str(pool)])
    assert hkinv.go_info(str(tmp_path / "opt" / "tool")) is None


@pytest.mark.parametrize("tree", ["proc", "sys"])
def test_a_walk_of_the_host_never_enters_the_kernels_own_trees(tmp_path, tree):
    """By name or through a link someone made; a container's root is another walk (`has_vpn` reads its /sys)."""
    put(tmp_path, tree + "/kernel/x.json", "{}")
    put(tmp_path, "home/kim/x.json", "{}")
    link(tmp_path, "home/kim/linked", "/%s/kernel/x.json" % tree)
    link(tmp_path, "home/kim/folder", "../../%s" % tree)
    root = str(tmp_path)
    assert hkinv._read(root, "/home/kim/x.json", 100, []) == b"{}"
    for path in ("/%s/kernel/x.json" % tree, "/home/kim/linked", "/home/kim/folder/kernel/x.json"):
        assert hkinv._read(root, path, 100, []) is None, path
        assert hkinv.file_hash(path, root) == "" and hkinv.go_info(path, root=root) is None
    assert hkinv.folder_names("/home/kim/folder", root) is None and hkinv.folder_names("/home/kim", root) == [
        "folder", "linked", "x.json"]
    assert hkinv._read(root, tree + "/kernel/x.json", 100) == b"{}"    # no off-limits list: not the host's own walk


def test_a_missing_off_limits_list_fails_the_run(tmp_path, monkeypatch):
    """As everywhere: a tool stops rather than read without the list."""
    def gone(path=None):
        raise FileNotFoundError("off-limits.txt")
    monkeypatch.setattr(hkinv.hktool, "off_limits", gone)
    with pytest.raises(OSError):
        hkinv.go_info(go_binary(tmp_path))
    with pytest.raises(OSError):
        hkinv.version_file(str(tmp_path))


# -- versions --------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("part,shaped", [
    ("2.1.318", True), ("537ebbf", True), ("0", True), ("deadbeef", True), ("3.13", True), ("1a", True), ("DEADBEEF", True),
    ("v1", False), ("bin", False), ("cafe", False), ("abcdef", False), ("", False), ("versions", False), ("defaced!", False),
    ("٣", False),
])
def test_version_shaped_parts(part, shaped):
    assert hkinv.version_shaped(part) is shaped


NODE_H = """\
#ifndef SRC_NODE_VERSION_H_
#define SRC_NODE_VERSION_H_

#define NODE_MAJOR_VERSION 26
#define NODE_MINOR_VERSION 1
#define NODE_PATCH_VERSION 0

#define NODE_VERSION_IS_LTS 0
"""


def test_version_file_info_and_node_header(tmp_path):
    put(tmp_path, "rocm/.info/version", "7.2.4\n")
    assert hkinv.version_file(str(tmp_path / "rocm")) == "7.2.4"
    put(tmp_path, "node/include/node/node_version.h", NODE_H)
    assert hkinv.version_file(str(tmp_path / "node")) == "26.1.0"
    (tmp_path / "plain").mkdir()
    assert hkinv.version_file(str(tmp_path / "plain")) == ""
    assert hkinv.version_file(str(tmp_path / "gone")) == ""


def test_version_file_takes_no_text_for_a_version(tmp_path):
    put(tmp_path, "a/.info/version", "not a version at all\n")
    assert hkinv.version_file(str(tmp_path / "a")) == ""
    put(tmp_path, "b/include/node/node_version.h", "#define NODE_MAJOR_VERSION 26\n")
    assert hkinv.version_file(str(tmp_path / "b")) == ""
    fifo(tmp_path, "c/.info/version")
    assert finishes(lambda: hkinv.version_file(str(tmp_path / "c"))) == ""


def test_version_file_never_follows_a_link_off_limits(tmp_path, monkeypatch):
    put(tmp_path, "pool/rocm/.info/version", "7.2.4\n")
    link(tmp_path, "opt/rocm", str(tmp_path / "pool" / "rocm"))
    assert hkinv.version_file(str(tmp_path / "opt" / "rocm")) == "7.2.4"
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: [str(tmp_path / "pool*")])
    assert hkinv.version_file(str(tmp_path / "opt" / "rocm")) == ""


# -- moved, and the old Python ---------------------------------------------------------------------------------------

def test_security_tool_keeps_its_names():
    security = load_run("security")
    for name in ("parse_ss", "beyond", "script_of", "clean_name", "Sock"):
        assert getattr(security, name) is getattr(hkinv, name)


def test_hkinv_on_python_39(tmp_path):
    py = py39()
    if py is None:
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    binary = go_binary(tmp_path)
    put(tmp_path, "root/usr/lib/os-release", "ID=debian\nVERSION_ID=12\n")
    link(tmp_path, "root/etc/os-release", "/usr/lib/os-release")
    put(tmp_path, "root/var/lib/dpkg/status", DPKG_STATUS)
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "off-limits.txt").write_text("")
    for name in ("hktool.py", "hkinv.py"):
        (tmp_path / "lib" / name).write_bytes((HK / "tools" / "_lib" / name).read_bytes())
    shim = textwrap.dedent('''
        import sys
        sys.path.insert(0, %(lib)r)
        import hkinv
        print(hkinv.container_packages(%(root)r)[0], hkinv.go_info(%(binary)r).go, hkinv.read_contained("/proc/self/root", "etc/os-release") is not None)
    ''') % {"lib": str(tmp_path / "lib"), "root": str(tmp_path / "root"), "binary": binary}
    r = subprocess.run([py, "-I", "-c", shim], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert r.stdout.split() == ["Debian:12", "go1.26.10", "True"]


# -- ss and a process name that is anyone's text ------------------------------------------------------------------------

LINE = "tcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:((%s))\n"


def test_a_crafted_process_name_can_add_a_pid_and_never_remove_the_real_one():
    name = 'x",pid=1,fd=3)'    # ss prints the name as it is
    got = hkinv.parse_ss(LINE % ('"%s,("real",pid=999,fd=7' % name))
    assert 999 in got[0].pids
    got = hkinv.parse_ss('tcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("x",pid=1,fd=3))",pid=999,fd=7))\n')
    assert 999 in got[0].pids


def test_a_process_name_holding_a_newline_is_one_socket_with_its_pid():
    got = hkinv.parse_ss('tcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("a\nb",pid=5,fd=3))\n'
                         'udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:(("c",pid=6,fd=4))\n')
    assert [(s.port, s.pids) for s in got] == [(80, [5]), (53, [6])]


def test_a_process_name_made_of_a_second_line_cannot_take_the_real_pid_away():
    """A comm holds 15 bytes of anything: `x`, a newline and a line that starts like a socket's."""
    for comm in ("x\ntcp y", "x\ntcp a b c d e", "\ntcp a b c :1 e"):
        got = hkinv.parse_ss('tcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("%s",pid=999,fd=3))\n'
                             'udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:(("c",pid=6,fd=4))\n' % comm)
        assert [(s.port, s.pids) for s in got if s.port in (80, 53)] == [(80, [999]), (53, [6])], comm


def test_real_ss_lines_still_read_with_several_users():
    got = hkinv.parse_ss('tcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=10,fd=6),("nginx",pid=11,fd=6))\n')
    assert got[0].names == ["nginx"] and got[0].pids == [10, 11]


def test_a_name_of_line_breaks_is_put_together_whatever_it_is_made_of():
    """Against the plain reading (each piece added to the line before it), over names and lines of every shape."""
    def plain(text):
        lines = []
        for line in text.splitlines():
            unfinished = bool(lines) and "users:(" in lines[-1] and not lines[-1].rstrip().endswith(")")
            fields = line.split()
            if lines and (len(fields) < 6 or fields[0].lower() not in hkinv.PROTOS or unfinished):
                lines[-1] += " " + line
            else:
                lines.append(line)
        return lines
    rng = random.Random(1)
    bits = ["\n", "\r", "\x85", " ", ")", "),(", "users:(", "tcp a b c :1 e", "x", '"', ",pid=7,fd=1)"]
    for _ in range(3000):
        text = "".join(LINE % ('"%s",pid=%d,fd=3' % ("".join(rng.choice(bits) for _ in range(rng.randrange(6))), 90 + n))
                       for n in range(rng.randrange(4))) + rng.choice(("", "\n \n", KERNELS, "udp"))
        assert [l for l in hkinv._ss_lines(text) if l] == [l for l in plain(text) if l], repr(text)


class Read(str):
    """A text that adds up the characters read of it, of the pieces it is cut into and of what is put together from them."""
    chars = 0

    def counted(name):
        def method(self, *args):
            Read.chars += len(self)
            got = getattr(str, name)(self, *args)
            return [Read(p) for p in got] if isinstance(got, list) else Read(got) if isinstance(got, str) else got
        return method
    splitlines, split, rstrip, endswith, __contains__, __add__ = map(
        counted, ("splitlines", "split", "rstrip", "endswith", "__contains__", "__add__"))


def test_a_socket_held_many_times_is_read_in_one_pass():
    """4,000 descriptors of one listener whose process's name is line breaks: 12,001 pieces. Counted, not timed, as a busy
    host blurs a clock. Each piece is read at most five times: cut from the text, split into fields, looked at for a users
    list, stripped, and its end looked at. A line read again at each of its pieces is read thousands of times."""
    text = "tcp LISTEN 0 5 0.0.0.0:80 0.0.0.0:* users:(%s)\n" % ",".join('("x\n\n\n",pid=77,fd=%d)' % i for i in range(4000))
    Read.chars = 0
    assert [(s.port, s.pids) for s in hkinv.parse_ss(Read(text))] == [(80, [77])]
    assert len(text) < Read.chars <= 5 * len(text)


def test_an_sctp_socket_is_read_as_the_others():
    got = hkinv.parse_ss('sctp LISTEN 0 5 0.0.0.0:41100 0.0.0.0:* users:(("relay",pid=9,fd=3))\n'
                         'dccp LISTEN 0 5 0.0.0.0:41101 0.0.0.0:*\n')
    assert [(s.proto, s.port, s.names) for s in got] == [("sctp", 41100, ["relay"])]
    assert hkinv.sock_flags(got[0], set(), set()) == ["exposed:sctp/41100"]


def test_an_sctp_sockets_printed_address_is_not_taken_for_its_address():
    """`ss` prints one of the addresses it holds, so it reads as `*`; the device it is bound to is the socket's own."""
    line = 'sctp LISTEN 0 5 %s:41100 0.0.0.0:* users:(("relay",pid=9,fd=3))\n'
    for printed in ("127.0.0.1", "0.0.0.0", "198.51.100.7", "*", "[::1]", "100.64.0.9"):
        [s] = hkinv.parse_ss(line % printed)
        assert (s.addr, hkinv.beyond(s)) == ("*", True), printed
    [s] = hkinv.parse_ss(line % "0.0.0.0%lo")
    assert (s.addr, s.iface, hkinv.beyond(s)) == ("*", "lo", False)


def test_no_tunnel_target_reaches_an_sctp_listener():
    """frp carries TCP and UDP, so a target on its port is not this listener; while the targets aren't known, every
    listener counts."""
    [sctp] = hkinv.parse_ss('sctp LISTEN 0 5 *:41100 *:*\n')
    [tcp] = hkinv.parse_ss('tcp LISTEN 0 5 *:41100 *:*\n')
    target = {("127.0.0.1", 41100)}
    assert hkinv.sock_flags(tcp, target, set())[1:] == ["exposed:tunnel/41100"]
    assert hkinv.sock_flags(sctp, target, set()) == ["exposed:sctp/41100"]
    assert hkinv.sock_flags(sctp, {hkinv.EVERY_LISTENER}, set()) == ["exposed:sctp/41100", "exposed:tunnel/41100"]


def test_an_sctp_socket_of_the_kernel_is_found_again_at_another_printed_address():
    line = 'sctp LISTEN 0 5 %s:41100 0.0.0.0:*\n'
    (rc, socks, _), calls = read_sockets_with((0, line % "127.0.0.1", ""), (0, line % "198.51.100.7", ""))
    assert rc == 0 and len(calls) == 2 and [(s.addr, s.port, s.names) for s in socks] == [("*", 41100, ["kernel"])]


def read_sockets_with(*replies):
    """hkinv.read_sockets over `replies` ((rc, text, stderr) each, one per `ss` call): its result, and the calls."""
    calls, replies = [], list(replies)

    def run(argv, timeout):
        calls.append((list(argv), timeout))
        return replies.pop(0)
    return hkinv.read_sockets(run), calls


KERNELS = 'tcp LISTEN 0 4096 0.0.0.0:41204 0.0.0.0:*\n'    # no users: no process, what a socket opened mid-read shows
NAMED = 'tcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=10,fd=6))\n'


def test_read_sockets_reads_once_when_every_socket_has_a_process_and_twice_when_one_has_none():
    (rc, socks, _), calls = read_sockets_with((0, NAMED, ""))
    assert rc == 0 and [s.port for s in socks] == [80] and calls == [(["ss", "-HltnupS"], hkinv.SS_TIMEOUT_S)]
    (rc, socks, _), calls = read_sockets_with((0, NAMED + KERNELS, ""), (0, NAMED, ""))
    assert rc == 0 and [s.port for s in socks] == [80] and calls == [(["ss", "-HltnupS"], hkinv.SS_TIMEOUT_S)] * 2


def test_read_sockets_gives_the_failing_reads_exit_and_stderr_and_no_sockets():
    got, calls = read_sockets_with((7, NAMED + KERNELS, "ss: first"))
    assert got == (7, [], "ss: first") and len(calls) == 1    # what it printed before it failed is no listing
    got, calls = read_sockets_with((0, NAMED + KERNELS, ""), (124, NAMED, "ss: second"))
    assert got == (124, [], "ss: second") and len(calls) == 2


# -- what a process has, and what a package is built for -------------------------------------------------------------

def test_open_files_are_the_paths_a_process_holds_open(tmp_path):
    fd = tmp_path / "70" / "fd"
    fd.mkdir(parents=True)
    for n, target in enumerate(["/usr/share/java/a.jar", "socket:[1]", "pipe:[2]", "anon_inode:[eventfd]", "/dev/null",
                                "/memfd:x (deleted)", "/var/lib/b.db (deleted)"]):
        os.symlink(target, str(fd / str(n)))
    assert hkinv.open_files(70, str(tmp_path)) == {"/usr/share/java/a.jar", "/var/lib/b.db"}
    assert hkinv.open_files(71, str(tmp_path)) == set()    # gone


def test_maps_are_read_whole_whatever_their_length(tmp_path):
    (tmp_path / "70").mkdir()
    line = "7e0000-7e1000 r--s 00000000 08:01 99 /data/%s\n" % ("x" * 100)
    (tmp_path / "70/maps").write_text(line * ((17 << 20) // len(line)) + "7f0000-7f1000 r-xp 00000000 08:01 1 /lib/libc.so.6\n")
    listed = {"/data/" + "x" * 100, "/usr/lib/libc.so.6"}    # as usr_merged spells them
    assert hkinv.mapped_files(70, str(tmp_path), listed) == (listed, set(), True)


def test_only_listed_files_and_replaced_code_are_kept_of_what_a_process_maps(tmp_path):
    """Whatever else it maps, and however long the paths: no package lists a file by one longer than PATH_MAX."""
    (tmp_path / "70").mkdir()
    long = "/srv" + "/" + "x" * hkinv.PATH_MAX
    lines = ["/srv/data%d" % n for n in range(1000)] + [long, long + " (deleted)", "/usr/lib/libz.so.1", "/opt/app.so (deleted)"]
    (tmp_path / "70/maps").write_text("".join("7f0-7f1 r-xp 00000000 08:01 %d %s\n" % (n + 1, path) for n, path in enumerate(lines)))
    assert hkinv.mapped_files(70, str(tmp_path), {"/usr/lib/libz.so.1", "/usr/lib/other.so"}) == (
        {"/usr/lib/libz.so.1"}, {"/opt/app.so"}, True)
    (tmp_path / "70/maps").write_text("7f0-7f1 r-xp 00000000 08:01 1 %s\n" % long)
    assert hkinv.mapped_files(70, str(tmp_path), {long}) == (set(), set(), True)    # read, and nothing of it kept


@pytest.mark.parametrize("os_id, version, name", [
    ("debian", "13", "Debian:13"), ("debian", "1300", ""), ("debian", "1" * 5000, ""), ("debian", "\u0661\u0663", ""),
    ("alpine", "3.24.1", "Alpine:v3.24"), ("alpine", "3." + "2" * 5000, ""), ("alpine", "3" * 5000 + ".2", ""),
    ("ubuntu", "24.04", "Ubuntu:24.04"), ("ubuntu", "\u0662\u0664.\u0660\u0664", "")])
def test_an_ecosystem_is_named_by_a_short_version_in_ascii_digits_alone(os_id, version, name):
    assert hkinv.ecosystem(OsInfo(os_id, version, "", "")) == name


DEBIAN_INFO = hkinv.OsInfo("debian", "13", "", "Debian 13")
ROCKY_INFO = hkinv.OsInfo("rocky", "9.8", "rhel centos fedora", "Rocky 9.8")


def test_machines_by_dpkg_and_rpm_in_one_call_and_unanswered_names_say_so():
    calls = []

    def run(argv, timeout=10, errors="replace"):
        calls.append(argv)
        out = {"dpkg-query": "libfoo1:amd64\tamd64\nfoo-php\tall\n", "rpm": "kernel\tx86_64\nkernel\tx86_64\nfoo\tnoarch\n"}
        return 1, out[argv[0]] + "package gone is not installed\n", ""
    assert hkinv.machines({"libfoo1:amd64", "foo-php"}, DEBIAN_INFO, run) == ({"libfoo1:amd64": {"amd64"}, "foo-php": {"all"}}, True)
    assert calls[0][:3] == ["dpkg-query", "-W", "-f=${binary:Package}\\t${Architecture}\\n"]
    assert hkinv.machines({"kernel", "foo", "gone"}, ROCKY_INFO, run) == ({"kernel": {"x86_64"}, "foo": {"noarch"}}, False)


def test_container_package_files_name_the_sources_whose_packages_are_all_architecture_independent(tmp_path):
    (tmp_path / "var/lib/dpkg/info").mkdir(parents=True)
    (tmp_path / "var/lib/dpkg/status").write_text(
        "".join("Package: %s\nStatus: install ok installed\nVersion: 1.0-1\nSource: %s\nArchitecture: %s\n\n" % row
                for row in [("libfoo1", "foo", "amd64"), ("foo-data", "foo", "all"), ("bar-php", "bar", "all"), ("baz", "baz", "amd64")]))
    for name, path in [("libfoo1", "/usr/lib/libfoo.so.1"), ("foo-data", "/usr/share/foo/x"), ("bar-php", "/usr/share/bar/i.php"),
                       ("baz", "/usr/bin/baz")]:
        (tmp_path / "var/lib/dpkg/info" / (name + ".list")).write_text("/.\n" + path + "\n")
    wanted = {("foo", "1.0-1"), ("bar", "1.0-1"), ("baz", "1.0-1"), ("gone", "1.0-1")}
    files, independent, ok = hkinv.container_package_files(str(tmp_path), wanted)
    assert ok and independent == {("bar", "1.0-1")}    # foo has a machine package
    assert {"/usr/lib/libfoo.so.1", "/usr/share/foo/x"} <= files[("foo", "1.0-1")]    # both its packages' files
    assert hkinv.container_package_files(str(tmp_path / "none"), wanted) == ({}, set(), False)


def test_container_package_files_leave_a_packages_folders_out(tmp_path):
    """A dpkg list names the folders of its files, ancestors included, which a process may hold open without running
    anything of the package; an apk record lists files only."""
    (tmp_path / "var/lib/dpkg/info").mkdir(parents=True)
    (tmp_path / "var/lib/dpkg/status").write_text(
        "Package: libfoo1\nStatus: install ok installed\nVersion: 1.0-1\nSource: foo\nArchitecture: amd64\n\n")
    (tmp_path / "var/lib/dpkg/info/libfoo1.list").write_text("/.\n/usr\n/usr/lib\n/usr/lib/foo\n/usr/lib/foo/libfoo.so.1\n")
    assert hkinv.container_package_files(str(tmp_path), {("foo", "1.0-1")})[0] == {("foo", "1.0-1"): {"/usr/lib/foo/libfoo.so.1"}}
    apk = tmp_path / "apk"
    (apk / "lib/apk/db").mkdir(parents=True)
    (apk / "lib/apk/db/installed").write_text("P:foo\nV:1.0-r0\nA:x86_64\nF:usr/lib\nR:libfoo.so.1\n\n")
    assert hkinv.container_package_files(str(apk), {("foo", "1.0-r0")})[0] == {("foo", "1.0-r0"): {"/usr/lib/libfoo.so.1"}}


@pytest.mark.parametrize("host_len, whole", [(253, True), (254, False)])
def test_a_target_host_name_is_read_up_to_the_longest_dns_name(host_len, whole):
    name = ("a" * 62 + ".") * 4 + "aaaa"    # 256 characters of labels
    name = name[:host_len - 1] + "b"
    assert len(name) == host_len
    targets, entries, shapes = hkinv._config_targets(('[[proxies]]\nlocalIP = "%s"\nlocalPort = 6543\n' % name).encode())
    assert (not shapes) is whole and bool(targets) is whole


def test_holds_script_by_name_or_by_an_interpreters_shebang_never_in_docs_or_tooling(tmp_path):
    def put(rel, text, mode=0o644):
        f = tmp_path / rel.lstrip("/")
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
        f.chmod(mode)
        return rel
    root = str(tmp_path)
    assert hkinv.holds_script(["/usr/lib/libfoo.so.1", "/usr/share/perl5/Foo.pm"], root)
    assert not hkinv.holds_script(["/usr/share/doc/foo/examples/demo.py", "/usr/share/apport/package-hooks/source_foo.py",
                                   "/usr/share/gdb/auto-load/libfoo.so-gdb.py", "/usr/share/gcc-16/python/x/__init__.py"], root)
    tool = put("/usr/bin/foo-tool", "#!/usr/bin/env python3\nprint(1)\n", 0o755)
    assert hkinv.holds_script([tool], root)
    assert hkinv.holds_script([put("/usr/bin/foo-perl", "#! /usr/bin/perl -w\n", 0o755)], root)
    assert not hkinv.holds_script([put("/usr/bin/foo-sh", "#!/bin/sh\n", 0o755)], root)    # a shell script: not these
    assert not hkinv.holds_script([put("/usr/bin/foo-ro", "#!/usr/bin/python3\n")], root)    # no one can run it
    assert not hkinv.holds_script([put("/usr/bin/pythonic", "#!/usr/bin/pythonista\n", 0o755)], root)

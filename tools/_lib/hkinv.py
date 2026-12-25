"""What is on a host, for the inventory and CVE tools (Python 3.9; the standard library and the tomli copy beside this
file): a safe path walker, package lists, containers, Go build info, version files, what runs and what is exposed, and
the socket and process readers the Security card shares.

Nothing here runs a program it doesn't know, and nothing read from a container decides anything: its text is a name
passed on as data. A path in a container is read only through read_contained, since a kernel walk would restart an
absolute link at our root, the host's; has_vpn's read of a container's sysfs is the one exception, through the same
walker but crossing mounts, since that sysfs is a mount read_contained doesn't enter. A host path goes through go_info,
version_file, file_hash or folder_names, which also keep to the host's off-limits list; a run without that list fails,
as every tool's does (hktool.off_limits). Those take a `root`, the host's own by default, that a test points at a temp
tree: the path they name and judge stays the host's.

`ok` in a return says the source answered; an empty list with ok true is an answer, and with ok false it says nothing."""
from collections import namedtuple
import fnmatch
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

import hktool
from hktool import run_cmd
import tomli    # tools/_lib/tomli: the parser Python ships as `tomllib` from 3.11, here for hosts on 3.9 and 3.10, and
#   used on every host, so that each reads a file alike (docs/deps.md)

Sock = namedtuple("Sock", "proto addr iface port names pids", defaults=((),))    # addr as ss prints it: *, 0.0.0.0, ...
OsInfo = namedtuple("OsInfo", "id version_id like pretty codename", defaults=("",))    # codename: noble, trixie, or ""
#   only ever compared with a tracker's release names, so it is kept as written
# origin: the repository's name; "" in no repository; None when the host didn't say (always, for rpm)
Pkg = namedtuple("Pkg", "name version source source_version origin")
# ports: (proto, host address, host port, container port) each, no repeats: "" is any address (the engine's 0.0.0.0, ::
# and unset), a host port 0 one the engine picks, a container port 0 one its key doesn't spell; addresses: a running one's own addresses on the engine's networks (a bridge's), as `_ip`
# spells them, () for none; shares: the name of the container whose network it is on (`--network container:<x>`), whose
# network, ports and addresses it then holds as its own, "" for none (containers, _shared)
Ctr = namedtuple("Ctr", "engine name image digest built restart auto_remove ports network pid throwaway addresses shares",
                 defaults=((), ""))
GoInfo = namedtuple("GoInfo", "module version go")
# deleted: of the exe alone; start: since boot, 0 unknown; tty: its number, 0 none; by_root: root runs it (_by_root)
Proc = namedtuple("Proc", "pid exe comm argv unit deleted root_key start tty by_root", defaults=(0, 0, False))

READ_LIMIT = 32 << 20
#   13 times the largest package database measured (2.5 MB dpkg status)
MAX_LINKS = 8
#   a real chain of symlinks is one or two; more is a loop
COMMAND_S = 30    # each question to a package manager or a container engine
#   over the longest whole inventory run measured (26.8 s, 2026-11-07)
DNF_S = 120    # dnf loads its whole cache to answer
SS_TIMEOUT_S = 10
#   ss answers in milliseconds; 10 s is a host in distress, not a slow answer

LOOPBACK_IFACES = {"lo"}
TAILNET_IFACES = {"tailscale0"}
TAILNET_NETS = (ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48"))
USER = re.compile(r'\("(.*?)",pid=([0-9]+)')    # [0-9]: \d takes other scripts' digits, which int reads as a pid
PID = re.compile(r'",pid=([0-9]+),fd=[0-9]+\)(?=,\(|\))')    # a process's entry ends so; its name is anyone's text
WILDCARDS = {"*", "0.0.0.0", "[::]", "::"}
# Interpreters, whose name alone says little: the key takes their script or module too (script_of). The engine's
# carry-over (hkcore/engine.py, _listen_who) reads old texts with the same rules.
INTERPRETER = re.compile(r"(python[\d.]*|node|nodejs|perl[\d.]*|ruby[\d.]*|php[\d.]*|bash|sh|dash|zsh|java)$")
SHELLS = {"bash", "sh", "dash", "zsh"}
VALUE_FLAGS = {"-W", "-X", "-cp", "-classpath", "--class-path", "-r", "--require"}    # their value is no script


def at(root, path):
    """A host path as it is found under `root`."""
    return os.path.join(root, path.lstrip("/"))


# -- the walker ------------------------------------------------------------------------------------------------------

def _names(path):
    """A path's names, last first, ready to pop."""
    return [n for n in reversed(path.split("/")) if n not in ("", ".")]


KERNEL_TREES = ("/proc", "/sys")    # the kernel's own files: opening or reading some of them acts (debugfs's), and no path
#   here leads there but by a link someone made. Not /dev: the walk opens no device, and what else is there (/dev/shm) is
#   memory any program keeps files in, as in /tmp


def _open_contained(root, rel, globs=None, one_fs=False, folder=False, ctimes=None):
    """A descriptor to read the regular file `rel` under `root`, or with `folder` to list the folder `rel`, or None. Raises
    OSError or ValueError on the way.
    With `one_fs`, a folder on another device than the root is a step too far (a bind mount, or the /proc and /sys of
    the container's own namespace); a file is not judged by its device, since overlayfs can give a file its own.

    Each step opens with O_PATH, which touches nothing: a FIFO can't block, and a device node in an image never sees an
    open from root on the host. Only a file seen to be regular is opened to read, through its own descriptor, so
    swapping the name afterwards reaches nothing else. `globs` are off-limits globs, for a walk of the host itself, which
    then never enters KERNEL_TREES either: a user can name the path, or put a link in it.
    `ctimes`, a list, gets the ctime of each symlink the walk passes (a link's own, as the O_PATH step sees it)."""
    globs = () if globs is None else (*globs, *KERNEL_TREES)
    chain = [os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)]    # no O_NOFOLLOW: a magic link (F8)
    root_dev = os.fstat(chain[0]).st_dev
    walked = []    # the name of each descriptor in chain after the first
    todo = _names(rel)
    links = 0
    try:
        while todo:
            name = todo.pop()
            if name == "..":
                if walked:    # at the root it stays at the root
                    walked.pop()
                    os.close(chain.pop())
                continue
            if globs and hktool.is_off_limits("/" + "/".join(walked + [name]), globs):
                return None
            fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=chain[-1])
            st = os.fstat(fd)
            mode = st.st_mode
            if stat.S_ISDIR(mode):
                if one_fs and st.st_dev != root_dev:
                    os.close(fd)
                    return None
                chain.append(fd)
                walked.append(name)
                continue
            try:
                if stat.S_ISLNK(mode):
                    links += 1
                    if links > MAX_LINKS:
                        return None
                    if ctimes is not None:
                        ctimes.append(st.st_ctime)
                    target = os.readlink(name, dir_fd=chain[-1])
                    if target.startswith("/"):
                        del walked[:]
                        while len(chain) > 1:
                            os.close(chain.pop())
                    todo.extend(_names(target))
                elif stat.S_ISREG(mode) and not todo:
                    return os.open("/proc/self/fd/%d" % fd, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
                else:
                    return None
            finally:
                os.close(fd)
        if folder:
            return os.open("/proc/self/fd/%d" % chain[-1], os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        return None    # it ended on a folder
    finally:
        for fd in chain:
            os.close(fd)


def _read(root, rel, limit, globs=None, one_fs=False):
    try:
        fd = _open_contained(root, rel, globs, one_fs)
        if fd is None:
            return None
        try:
            if os.fstat(fd).st_size > limit:
                return None
            parts, size = [], 0
            while True:
                part = os.read(fd, 1 << 20)
                size += len(part)
                if size > limit:    # it grew, or it says nothing of its size
                    return None
                if not part:
                    return b"".join(parts)
                parts.append(part)
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return None


def read_contained(root, rel, limit=READ_LIMIT):
    """The bytes of the regular file `rel` as seen from `root` (a /proc/<pid>/root path), or None: anything that isn't a
    regular file, over `limit` bytes, more than MAX_LINKS links, or any error. A symlink resolves against `root`, and
    `..` stops there. Under a root that is not the host's own, a folder on another device than the root (a bind
    mount, a container's /proc) is not entered."""
    return _read(root, rel, limit, one_fs=root != "/")


def _text(data):
    return data.decode("utf-8", "replace")


# -- the OS ----------------------------------------------------------------------------------------------------------

_OS_LINE = re.compile(r"([A-Z_]+)=(.*)")


def os_release(root="/"):
    """OsInfo from <root>/etc/os-release or usr/lib/os-release; every field "" when neither can be read."""
    data = read_contained(root, "etc/os-release")
    if data is None:
        data = read_contained(root, "usr/lib/os-release")
    values = {}
    for line in _text(data or b"").splitlines():
        m = _OS_LINE.fullmatch(line.strip())
        if m:
            values[m.group(1)] = m.group(2).strip().strip("\"'")
    codename = values.get("VERSION_CODENAME") or values.get("UBUNTU_CODENAME", "")
    return OsInfo(values.get("ID", ""), values.get("VERSION_ID", ""), values.get("ID_LIKE", ""), values.get("PRETTY_NAME", ""),
                  codename)


def ecosystem(info):
    """The feed's name for an OS, a host's or a container's, from a strict match on its ID and version, or ""."""
    if info.id == "debian" and re.fullmatch(r"\d+", info.version_id):
        return "Debian:" + info.version_id
    if info.id == "ubuntu" and re.fullmatch(r"\d\d\.\d\d", info.version_id):
        return "Ubuntu:%s%s" % (info.version_id, ":LTS" if " LTS" in info.pretty else "")
    m = re.match(r"(\d+\.\d+)(?:[._]|$)", info.version_id)
    if info.id == "alpine" and m:
        return "Alpine:v" + m.group(1)
    return ""


# -- packages on the host --------------------------------------------------------------------------------------------

DPKG_FORMAT = "${binary:Package}\\t${Version}\\t${source:Package}\\t${source:Version}\\t${db:Status-Abbrev}\\n"
RPM_FORMAT = "%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{SOURCERPM}\\n"
_APT_ORIGIN = re.compile(r"(?:^|,)o=(.*?)(?:,[a-z]=|$)")    # the value may hold spaces: Unofficial Multimedia Packages
_SOURCE_RPM = re.compile(r"(.+)-([^-]+-[^-]+)\.src\.rpm")


def _known(text):
    """A field's value; a tool's (none) or (unknown) is no value."""
    return "" if text.startswith("(") else text


def _parse_dpkg(text):
    """Pkg rows, origin None, from dpkg-query with DPKG_FORMAT. A package removed with its configuration kept (`rc`) is
    no longer installed; a field left empty means the package is its own source."""
    pkgs = []
    for line in text.splitlines():
        f = line.split("\t")
        if len(f) != 5 or f[4][1:2] in ("", "n", "c"):
            continue
        name, version, source, source_version = f[:4]
        pkgs.append(Pkg(name, version, _known(source) or name.split(":")[0], _known(source_version) or version, None))
    return pkgs


def _apt_origins(text):
    """{repository line: its `o=` value} from a bare `apt-cache policy`, the only place the value is printed."""
    origins, repo = {}, ""
    for line in text.splitlines():
        words = line.split(None, 1)
        if len(words) == 2 and words[0].isdigit():
            repo = words[1].strip()
        elif len(words) == 2 and words[0] == "release":
            m = _APT_ORIGIN.search(words[1].strip())
            if m:
                origins[repo] = m.group(1)
    return origins


def _apt_installed(text, origins):
    """{name: origin} from `apt-cache policy <names>`: the first repository listed under the installed version (***).
    One with no `o=` goes by its address, since it's still a repository; only dpkg's own status under that version means
    "in no repository". A native package is headed by its bare name, a foreign one by name:i386."""
    found, name, installed = {}, "", False
    for line in text.splitlines():
        if line.endswith(":") and not line.startswith(" "):
            name, installed = line[:-1], False
        elif line.startswith(" *** "):
            installed = True
            found[name] = ""
        elif line.startswith("      "):    # a repository, under its version
            repo = line.split(None, 1)[-1].strip()
            if installed and not found[name] and not repo.startswith("/"):
                found[name] = origins.get(repo) or repo
        elif line.startswith("     "):    # another version
            installed = False
    return found


def _dpkg_host(run):
    rc, out, _ = run(["dpkg-query", "-W", "-f=" + DPKG_FORMAT], COMMAND_S)
    pkgs = _parse_dpkg(out) if rc == 0 else []
    if not pkgs:
        return [], False
    rc_files, files, _ = run(["apt-cache", "policy"], COMMAND_S)
    rc_names, names, _ = run(["apt-cache", "policy"] + [p.name for p in pkgs], COMMAND_S)
    if rc_files != 0 or rc_names != 0:
        return pkgs, False
    origins = _apt_origins(files)
    if not origins:    # no repository is listed at all: every package would read as in none
        return pkgs, False
    found = _apt_installed(names, origins)
    return [p._replace(origin=found.get(p.name, found.get(p.name.split(":")[0]))) for p in pkgs], bool(found)


def _pacman_host(run):
    rc, out, _ = run(["pacman", "-Q"], COMMAND_S)
    rows = [line.split() for line in out.splitlines()] if rc == 0 else []
    pkgs = [Pkg(r[0], r[1], r[0], r[1], None) for r in rows if len(r) == 2]
    if not pkgs:
        return [], False
    rc, out, err = run(["pacman", "-Qm"], COMMAND_S)
    if rc != 0 and (out.strip() or err.strip() or rc != 1):    # exit 1 and silence: there is nothing foreign to list
        return pkgs, False
    foreign = {line.split()[0] for line in out.splitlines() if line.strip()}
    return [p._replace(origin="" if p.name in foreign else "pacman") for p in pkgs], True


def rpm_rows(text):
    """Pkg rows, origin None, from rpm's lines in RPM_FORMAT; a package with no source RPM is its own source."""
    pkgs = []
    for line in text.splitlines():
        f = line.split("\t")
        if len(f) != 3:
            continue
        m = _SOURCE_RPM.fullmatch(f[2])
        pkgs.append(Pkg(f[0], f[1], m.group(1) if m else f[0], m.group(2) if m else f[1], None))
    return pkgs


def _rpm_host(run):
    rc, out, _ = run(["rpm", "-qa", "--qf", RPM_FORMAT], COMMAND_S)
    pkgs = rpm_rows(out) if rc == 0 else []
    return pkgs, bool(pkgs)


def package_manager(os_info):
    """`dpkg`, `rpm` or `pacman`, by the OS's ID and ID_LIKE, since a host can have another family's tools installed."""
    family = set([os_info.id] + os_info.like.split())
    if family & {"debian", "ubuntu"}:
        return "dpkg"
    if family & {"rhel", "fedora", "centos"}:
        return "rpm"
    return "pacman"


def host_packages(os_info, run=run_cmd):
    """([Pkg], ok) from the family's package manager. Packages with ok false and origin None: the list is whole and the
    origin didn't answer."""
    return {"dpkg": _dpkg_host, "rpm": _rpm_host, "pacman": _pacman_host}[package_manager(os_info)](run)


def _dpkg_owner_lines(out, spelled):
    """{spelling: package} from `dpkg-query -S`: `pkg: path`, `a, b:amd64: path`. A diversion's line has words for a head."""
    found = {}
    for line in out.splitlines():
        head, _, path = line.partition(": ")
        names = head.split(", ")
        if path in spelled and not any(" " in n for n in names):
            found[path] = names[0]
    return found


def _pacman_owner_lines(out, paths):
    """{path: package} from `pacman -Qo`: `<path> is owned by <package> <version>`, whose middle words are translated."""
    found = {}
    longest_first = sorted(paths, key=len, reverse=True)
    for line in out.splitlines():
        words = line.rsplit(" ", 2)
        for path in longest_first if len(words) == 3 else ():
            if words[0].startswith(path + " "):
                found[path] = words[1]
                break
    return found


def _rpm_owner_lines(out, paths):
    """{path: package} from RPM_OWNER_FORMAT: each owner's files, since rpm's own lines don't say which path they answer."""
    found = {}
    for line in out.splitlines():
        name, _, path = line.partition("\t")
        if path in paths:
            found[path] = name
    return found


_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_DPKG_PATTERN = re.compile(r"[*?\[\\]")    # what makes `dpkg-query -S` read its argument as a pattern (its manual)
RPM_OWNER_FORMAT = "[%{=NAME}\\t%{FILENAMES}\\n]"


def owners(paths, os_info, run=run_cmd):
    """({path: package name}, ok) for host paths, asked in one call. A path no package owns gives no entry, and nor does
    one that is off-limits (the package managers stat what they are asked), holds a control character (their lines are
    read by their text, which a name like that can forge) or, for dpkg, holds a pattern character (it would answer for
    other paths): none of these is passed on. `ok` is False when the answer isn't whole: the program couldn't be asked,
    or it said nothing of some path; "nobody owns it" then says nothing. pacman's -q is not used: its bare names don't
    say which path each answers."""
    globs = hktool.off_limits()
    manager = package_manager(os_info)
    odd = (_CONTROL, _DPKG_PATTERN) if manager == "dpkg" else (_CONTROL,)
    paths = sorted(p for p in set(paths) if not any(o.search(p) for o in odd) and not hktool.is_off_limits(p, globs))
    if not paths:
        return {}, True
    names = {p: (p,) for p in paths}
    if manager == "dpkg":    # a database may list /bin/x for a process that runs /usr/bin/x
        names = {p: tuple({p} | set(_spellings(usr_merged(p)))) for p in paths}
    spelled = {s: p for p, spellings in names.items() for s in spellings}
    argv = {"dpkg": ["dpkg-query", "-S"], "pacman": ["pacman", "-Qo"], "rpm": ["rpm", "-qf", "--qf", RPM_OWNER_FORMAT]}
    rc, out, err = run(argv[manager] + sorted(spelled), COMMAND_S, errors="surrogateescape")
    if rc in (124, 126, 127):
        return {}, False
    if manager == "dpkg":
        found = _dpkg_owner_lines(out, spelled)
    elif manager == "pacman":
        found = _pacman_owner_lines(out, spelled)
    else:
        found = _rpm_owner_lines(out, spelled)
    owned = {spelled[s]: name for s, name in found.items()}
    said = out + err
    silent = [p for p in paths if p not in owned and not any(s in said for s in names[p])]
    return owned, not silent


KERNEL_FILE = {"dpkg": "/boot/vmlinuz-%s", "rpm": "/lib/modules/%s/vmlinuz"}    # pacman's running kernel is judged
#   by its release alone (the CVE tool's kernel_subject): an upgrade replaces its package before the reboot


def kernel_package(release, os_info, run=run_cmd):
    """(the package that owns the running kernel `release`, ok) on a dpkg or rpm host, by the file each family keeps it in
    and as that family's database spells it. "" with ok true is a kernel no package owns: a vendor's build, or a guest on
    its host's kernel."""
    path = KERNEL_FILE[package_manager(os_info)] % release
    owned, ok = owners([path], os_info, run)
    return owned.get(path, "").split(":")[0], ok


def files_only(lines):
    """The files among the paths of package lists, as a set. A list names its folders too, which a process may hold open
    without running anything of the package: in a dpkg or rpm list a folder with anything of the package under it is the
    parent of another line, and pacman marks one with a trailing `/` (apk lists files only). So both go. A folder a dpkg
    or rpm list names with nothing under it (an empty `conf.d`) can't be told from a file, so it stays, and counts like a
    file when held open."""
    paths = {line for line in lines if line.startswith("/")}    # dpkg adds lines about diversions
    folders = {p.rsplit("/", 1)[0] for p in paths} | {p.rstrip("/") for p in paths if p.endswith("/")} | {"/."}    # dpkg's root
    return {p for p in paths if not p.endswith("/") and p not in folders}


def package_files(names, os_info, run=run_cmd):
    """({path}, ok): every file the host's packages `names` list (`files_only`), in one call. ok False says nothing."""
    argv = {"dpkg": ["dpkg-query", "-L"], "pacman": ["pacman", "-Qlq"], "rpm": ["rpm", "-ql"]}
    rc, out, _ = run(argv[package_manager(os_info)] + sorted(names), COMMAND_S, errors="surrogateescape")
    return files_only(out.splitlines()), rc == 0


INDEPENDENT = frozenset(("all", "noarch", "any"))    # the machine of a package with no machine code in it: dpkg's word,
#   rpm's and apk's, pacman's. Interpreters read such code (PHP, Python, Perl, jars) and never map it.
_PACMAN_LOCAL = "var/lib/pacman/local"


def machines(names, os_info, run=run_cmd, root="/"):
    """({name: {machine}}, ok): what each of the host's packages `names` is built for, as its database spells it (one
    machine, or several for packages side by side). One call; pacman's own records are read instead, since the labels
    of `pacman -Qi` are translated. ok False when a name got no answer."""
    names = set(names)
    if package_manager(os_info) == "pacman":
        found = _pacman_machines(names, root)
    else:
        argv = {"dpkg": ["dpkg-query", "-W", "-f=${binary:Package}\\t${Architecture}\\n"],
                "rpm": ["rpm", "-q", "--qf", "%{NAME}\\t%{ARCH}\\n"]}[package_manager(os_info)]
        out = run(argv + sorted(names), COMMAND_S)[1]    # its exit says only that some name got no line
        found = {}
        for line in out.splitlines():
            name, _, machine = line.partition("\t")
            if name in names and machine:
                found.setdefault(name, set()).add(machine)
    return found, names <= set(found)


def _pacman_machines(names, root):
    """{name: {machine}} from each installed package's `desc` in a folder named name-version-release: a `%FIELD%` line,
    then its value, for its name and its machine."""
    found = {}
    try:
        folders = os.listdir(at(root, _PACMAN_LOCAL))
    except OSError:
        return found
    for folder in folders:
        if folder.rsplit("-", 2)[0] not in names:
            continue
        lines = _text(read_contained(root, "%s/%s/desc" % (_PACMAN_LOCAL, folder)) or b"").splitlines()
        fields = {key.strip("%"): value for key, value in zip(lines, lines[1:]) if key[:1] == "%" == key[-1:]}
        machine = fields.get("ARCH")
        if fields.get("NAME") in names and machine:
            found.setdefault(fields["NAME"], set()).add(machine)
    return found


def setuid_files(paths, root="/"):
    """Those of the files `paths` under `root` with the setuid or setgid bit. An off-limits path, by name or through a
    link, or one that isn't a regular file, is not one. Under a root that is not the host's own (a container's), a
    folder on another device is not entered: a setuid program sits in the image, and a bind-mounted volume there can be
    a host disk, asleep or off limits under a name the globs don't know."""
    globs = hktool.off_limits()
    found = set()
    for path in paths:
        try:
            fd = _open_contained(root, path, globs, one_fs=root != "/")
            if fd is None:
                continue
            try:
                if os.fstat(fd).st_mode & (stat.S_ISUID | stat.S_ISGID):
                    found.add(path)
            finally:
                os.close(fd)
        except (OSError, ValueError):
            continue
    return found



SCRIPT_SUFFIXES = (".py", ".pl", ".pm", ".php", ".rb")    # Python, Perl, PHP and Ruby code, read by an interpreter
_SCRIPT_SHEBANG = re.compile(rb"#![ \t]*\S*/(?:env[ \t]+(?:-\S+[ \t]+)*)?(?:python|perl|php|ruby)[0-9.]*(?:[ \t]|$)",
                             re.M)
SHEBANG_BYTES = 128    # a shebang is one line, and the kernel reads at most 256 bytes of it; 128 hold every one seen
SCRIPT_TOOLING = ("/usr/share/doc/", "/usr/share/apport/", "/usr/share/gdb/", "/usr/share/gcc", "/usr/share/lintian/",
                  "/usr/share/man/", "/usr/lib/debug/")    # code no service runs: examples, the crash reporter's and the
#   debugger's hooks (Ubuntu ships an apport hook, source_<package>.py, for most sources; gcc's libstdc++ printers sit in
#   /usr/share/gcc*/python), the packaging checker's. Measured on the fleet, 2026-11-11: with these in, a JDK counted
#   as held for its apport hook and its gdb helper, and libstdc++ for its printers


def holds_script(paths, root="/"):
    """True when one of a package's files `paths` under `root` is Python, Perl, PHP or Ruby code: named so
    (SCRIPT_SUFFIXES), or a regular file someone can run whose first line starts that interpreter. Docs and tooling no
    service runs (SCRIPT_TOOLING) are left out. Names are tried first,
    so a file is read only when none says so; an off-limits path or one through a link is not read, and under a root
    not the host's own (a container's) no folder on another device is entered, as in `setuid_files`."""
    paths = sorted(p for p in paths if not p.startswith(SCRIPT_TOOLING))
    if any(p.endswith(SCRIPT_SUFFIXES) for p in paths):
        return True
    globs = hktool.off_limits()
    for path in paths:
        try:
            fd = _open_contained(root, path, globs, one_fs=root != "/")
            if fd is None:
                continue
            try:
                if os.fstat(fd).st_mode & 0o111 and _SCRIPT_SHEBANG.match(os.read(fd, SHEBANG_BYTES)):
                    return True
            finally:
                os.close(fd)
        except (OSError, ValueError):
            continue
    return False

DNF_CACHE = "/var/cache/dnf"
_DNF_REPO = re.compile(r"(.+)-[0-9a-f]{16}")    # a cache folder is the repository's id, a dash and a hash
_DNF_REPOQUERY = ["dnf", "-C", "-q", "repoquery", "--installed", "--qf", "%{name}\\t%{from_repo}"]
_SYNC_INSTALLED = re.compile(r"(\S+) (\S+) (\S+) \[([^\]]*)\]")    # pacman -Sl: repo name version [installed]


def dnf_cache(root="/"):
    """(when dnf last wrote or checked a repository's metadata, the newest of them, or None with nothing in its cache;
    {repository id: whether its `repodata` holds an updateinfo file}). A repository with no `repodata` folder is not in
    the dict. The time is that of a file in `repodata`, since dnf touches one there when the metadata hasn't changed."""
    times, repos = [], {}
    for repo in folder_names(DNF_CACHE, root) or ():
        folder = "%s/%s/repodata" % (DNF_CACHE, repo)
        names = folder_names(folder, root)
        if names is None:
            continue
        m = _DNF_REPO.fullmatch(repo)
        key = m.group(1) if m else repo
        repos[key] = repos.get(key, False) or any("updateinfo" in n for n in names)
        for name in names:
            try:
                times.append(os.stat(at(root, folder + "/" + name)).st_mtime)
            except OSError:
                continue
    return max(times, default=None), repos


def dnf_repos(run=run_cmd):
    """({installed package name: {the repositories it came from}}, ok), from dnf's own cache. `@commandline` is a file
    installed by hand, and so is an empty field (dnf's history has no record of one). dnf prints a blank line after each;
    any other shape, a failure or nothing at all is ok False."""
    rc, out, _ = run(_DNF_REPOQUERY, DNF_S)
    found = {}
    for line in out.splitlines() if rc == 0 else ():
        if not line.strip():
            continue
        f = line.split("\t")
        if len(f) != 2 or not f[0]:
            return {}, False
        found.setdefault(f[0], set()).add(f[1] or "@commandline")    # no record of where it came from is no repository
    return found, bool(found)


def pacman_repos(run=run_cmd, prefer=()):
    """({installed package name: its repository}, ok), from `pacman -Sl`. A trailing bracket marks an installed package
    whatever language pacman speaks. A repository that holds a package at a version other than the installed one marks it
    too (`[installed: 2.0-1]`), so a plain `[installed]` is the repository that holds that very version, and wins. Among
    those the first of `prefer` that has it, else the first listed. A package in no repository is not listed (pacman -Qm
    names those)."""
    rc, out, _ = run(["pacman", "-Sl"], COMMAND_S)
    found = {}    # name: [repositories with the very version, repositories with another]
    for line in out.splitlines() if rc == 0 else ():
        if not line.rstrip().endswith("]"):
            continue
        m = _SYNC_INSTALLED.fullmatch(line.strip())
        if not m:
            return {}, False
        plain = not re.search(r"[\s:\uff1a]", m.group(4))    # `[installed: 2.0-1]` says another version, in any language
        found.setdefault(m.group(2), ([], []))[0 if plain else 1].append(m.group(1))
    chosen = {}
    for name, (same, other) in found.items():
        repos = same or other
        chosen[name] = next((r for r in repos if r in prefer), repos[0])
    return chosen, bool(chosen)


# -- packages in a container -----------------------------------------------------------------------------------------

# What a hostile database can cost is bounded by what is kept: each record keeps its own text (apk) or nothing (dpkg),
# and the paths are read as they go by, never built into a list. The records themselves are bounded by MAX_RECORDS: a
# file under READ_LIMIT can still hold millions of tiny ones with names of their own, and each becomes a query.
MAX_RECORDS = 100000    # a real host has a few thousand packages; an image fewer


class _TooMany(Exception):
    """A package database with more than MAX_RECORDS records: it reads as unread."""


def _blocks(text, gap):
    """The pieces of `text` between matches of `gap`, one at a time (re.split would build them all)."""
    start = 0
    for m in gap.finditer(text):
        yield text[start:m.start()]
        start = m.end()
    yield text[start:]


def _add(recs, rec):
    if len(recs) >= MAX_RECORDS:
        raise _TooMany
    recs.append(rec)


_Rec = namedtuple("_Rec", "name machine source version block")    # block: an apk record's text, None for dpkg (.list)
_PKG_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._:~-]{0,127}")    # a name or version; anything else is left out
_DPKG_GAP = re.compile(r"\n[ \t]*\n")
_APK_GAP = re.compile(r"\n\n")
_DPKG_SOURCE = re.compile(r"(\S+)(?:\s+\((\S+)\))?")
_DPKG_FIELD = re.compile(r"^(Package|Version|Status|Source|Architecture):(.*)$", re.M)
_APK_FIELD = re.compile(r"^([PVoA]):(.*)$", re.M)
_APK_PATH = re.compile(r"^([FR]):(.*)$", re.M)
_LIST_LINE = re.compile(r"[^\n]+")
_MERGED = re.compile(r"/(bin|sbin|lib|lib32|lib64|libx32)/")
PATH_MAX = 4096    # a longer folder or file name in an apk record is no path
#   Linux's own PATH_MAX
LIST_BUDGET = 4 * READ_LIMIT    # the bytes of .list files one question may read, hard links and all
#   10 times the most .list bytes measured on one host (12.9 MB)


def _good(*words):
    return all(_PKG_WORD.fullmatch(w) for w in words)


def _dpkg_status(text):
    """[_Rec] from dpkg's status file: what is installed. `Source: name (version)` names a source with a version of its
    own (a rebuilt binary's is not its source's)."""
    recs = []
    for block in _blocks(text, _DPKG_GAP):
        fields = {}
        for m in _DPKG_FIELD.finditer(block):    # lazily: findall would list every matching line
            fields.setdefault(m.group(1), m.group(2).strip())
        name, version = fields.get("Package", ""), fields.get("Version", "")
        if fields.get("Status", "").split()[-1:] != ["installed"]:
            continue
        m = _DPKG_SOURCE.fullmatch(fields.get("Source", ""))
        source, source_version = (m.group(1), m.group(2) or version) if m else (name, version)
        if _good(name, version, source, source_version):
            _add(recs, _Rec(name, fields.get("Architecture", ""), source, source_version, None))
    return recs


def _apk_installed(text):
    """[_Rec] from apk's installed file: P name, V version, o origin (its source), A its machine; the F and R lines stay
    in the record's text, for _apk_files."""
    recs = []
    for block in _blocks(text, _APK_GAP):
        fields = {}
        for m in _APK_FIELD.finditer(block):
            fields[m.group(1)] = m.group(2).strip()
        name, version = fields.get("P", ""), fields.get("V", "")
        source = fields.get("o") or name
        if _good(name, version, source):
            _add(recs, _Rec(name, fields.get("A", ""), source, version, block))
    return recs


def _apk_files(block):
    """The paths of an apk record, one at a time: F a folder, R a file in it. A folder or file name longer than PATH_MAX
    is no path (and its folder's files go with it), so one long F line is never joined to every R line after it."""
    folder = ""
    for m in _APK_PATH.finditer(block):    # lazily: a block of millions of lines is never listed
        key, value = m.group(1), m.group(2).strip()
        if len(value) > PATH_MAX:
            folder = None if key == "F" else folder
            continue
        if key == "F":
            folder = value + "/" if value else ""
        elif folder is not None:
            yield "/" + folder + value


def _database(root, info):
    """[_Rec] from the container's package database, the kind its ID says first; None with no database, for one that
    reads but holds no package (an empty or garbled file answers nothing), and for one over MAX_RECORDS."""
    dpkg = (("var/lib/dpkg/status",), _dpkg_status)
    apk = (("lib/apk/db/installed", "usr/lib/apk/db/installed"), _apk_installed)
    for places, parse in (apk, dpkg) if info.id == "alpine" else (dpkg, apk):
        for rel in places:
            data = read_contained(root, rel)
            if data is not None:
                try:
                    recs = parse(_text(data))
                except _TooMany:
                    return None
                if recs:
                    return recs
    return None


def container_packages(root):
    """(ecosystem, sorted [(source, source_version)]) read through the walker from a /proc/<pid>/root path: ecosystem
    `Debian:N`, `Ubuntu:X:LTS` or `Alpine:vX.Y`, or "" for an OS with none. None with no database, or one that holds no
    package."""
    info = os_release(root)
    recs = _database(root, info)
    if recs is None:
        return None
    return ecosystem(info), sorted({(r.source, r.version) for r in recs})


def usr_merged(path):
    """/bin/x as /usr/bin/x: a database may list one and a process run the other."""
    return "/usr" + path if _MERGED.match(path) else path


def _spellings(merged):
    """The ways a database may list a usr_merged path: itself, and /bin/x for /usr/bin/x."""
    plain = merged[4:] if merged.startswith("/usr") else ""
    return (merged, plain) if _MERGED.match(plain) else (merged,)


def _list_text(root, rec):
    for list_name in (rec.name, "%s:%s" % (rec.name, rec.machine)):
        data = read_contained(root, "var/lib/dpkg/info/%s.list" % list_name)
        if data is not None:
            return _text(data)
    return None


def _package_lists(root, recs):
    """(record, the paths its package lists, one at a time) for each of `recs`: an apk record's own, or the lines of its
    dpkg .list. None in their place when the .list can't be read, and for the rest once the lists read are together over
    LIST_BUDGET bytes."""
    budget = LIST_BUDGET
    for rec in recs:
        if rec.block is not None:
            yield rec, _apk_files(rec.block)
            continue
        text = _list_text(root, rec) if budget >= 0 else None
        budget -= len(text or "")
        yield rec, None if text is None or budget < 0 else (m.group() for m in _LIST_LINE.finditer(text))


def container_file_owners(root, paths):
    """({path: (source, source_version)}, ok) for those of `paths` a package in the container lists. A path no package
    lists gives no entry. `ok` is False when the answer isn't whole: the database or a package's list couldn't be read
    (`_package_lists`); "nobody owns it" then says nothing. Each package's list is passed over once, whatever the number
    of paths."""
    wanted = {}
    for path in paths:
        wanted.setdefault(usr_merged(path), []).append(path)
    spelled = {spelling: merged for merged in wanted for spelling in _spellings(merged)}
    recs = _database(root, os_release(root))
    if recs is None:
        return {}, False
    owners, ok = {}, True
    for rec, listed in _package_lists(root, recs if wanted else ()):
        if listed is None:
            ok = False
            continue
        for line in listed:
            if line in spelled:
                for path in wanted.pop(spelled[line], ()):
                    owners[path] = (rec.source, rec.version)
        if not wanted:
            break
    return owners, ok


def container_package_files(root, wanted):
    """({(source, source_version): {path}}, {those whose binary packages there are all architecture-independent}, ok),
    from one read of the container's database: every path the packages of each of `wanted` list, and which of them are
    scripts, jars or PHP that interpreters read and never map (INDEPENDENT). ok False when the database or one of their
    lists couldn't be read (`_package_lists`); what they list then says nothing."""
    recs = _database(root, os_release(root))
    if recs is None:
        return {}, set(), False
    found, independent, ok = {}, {}, True
    for rec, listed in _package_lists(root, [r for r in recs if (r.source, r.version) in wanted]):
        key = (rec.source, rec.version)
        independent[key] = independent.get(key, True) and rec.machine in INDEPENDENT
        if listed is None:
            ok = False
            continue
        found.setdefault(key, set()).update(files_only(listed))
    return found, {key for key, alone in independent.items() if alone}, ok


# -- containers ------------------------------------------------------------------------------------------------------

_DATE = re.compile(r"\d{4}-\d\d-\d\d")
UNIT_LABEL = "PODMAN_SYSTEMD_UNIT"


def _json_list(text):
    try:
        value = json.loads(text)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, list) else None


def _dict(value):
    return value if isinstance(value, dict) else {}


def _str(value):
    return value if isinstance(value, str) else ""


def _image_id(value):
    """An image's id by either engine's spelling: docker's has `sha256:` and podman's doesn't."""
    return _str(value).split(":")[-1]


def _built(run, command, ids):
    """{image id: date}, or None when the engine didn't answer (a timeout, no start, no list, or an empty list with a
    failing exit, which is also what docker prints with no daemon). A container can outlive its image, and the engine
    then still answers with the list of those it has: that is silence about the date only."""
    if not ids:
        return {}
    rc, out, _ = run([command, "image", "inspect"] + ids, COMMAND_S)
    items = _json_list(out)
    if rc in (124, 126, 127) or items is None or (rc != 0 and not items):
        return None
    built = {}
    for item in items:
        m = _DATE.match(_str(_dict(item).get("Created")))
        if m:
            built[_image_id(item.get("Id"))] = m.group(0)    # as written: an offset moves it by a day at most
    return built


def _ports(bindings):
    ports = []
    for key, hosts in _dict(bindings).items():
        inner, _, proto = key.partition("/")
        for h in hosts if isinstance(hosts, list) else ():
            port, addr = _str(_dict(h).get("HostPort")), _str(_dict(h).get("HostIp"))
            entry = (proto or "tcp", "" if addr in WILDCARDS else addr, _port(port) or 0, _port(inner) or 0)
            if entry not in ports:
                ports.append(entry)
    return ports


def _addresses(settings):
    """The container's own addresses from its NetworkSettings, as `_ip` spells them: each network's `IPAddress` and
    `GlobalIPv6Address`, and podman's (and an older docker's) top-level pair. Only what reads as an address counts;
    a stopped container has none ("")."""
    found = []
    for where in [settings] + [_dict(n) for n in _dict(settings.get("Networks")).values()]:
        for key in ("IPAddress", "GlobalIPv6Address"):
            text = _str(where.get(key))
            try:
                ipaddress.ip_address(text)
            except ValueError:
                continue
            if _ip(text) not in found:
                found.append(_ip(text))
    return tuple(found)


def _ctr(item, command, built):
    host, config, state = _dict(item.get("HostConfig")), _dict(item.get("Config")), _dict(item.get("State"))
    name = _str(item.get("Name"))
    restart = _str(_dict(host.get("RestartPolicy")).get("Name"))
    auto_remove = host.get("AutoRemove") is True
    labels = _dict(config.get("Labels"))
    pid = state.get("Pid")
    # a running container's real ports (-P and -p 80 get theirs when it starts); a stopped one has only what was asked
    settings = _dict(item.get("NetworkSettings"))
    live = _dict(settings.get("Ports"))
    bindings = live if state.get("Running") is True and live else host.get("PortBindings")
    return Ctr(command, name[1:] if name.startswith("/") else name, _str(config.get("Image")),
               _str(item.get("ImageDigest" if command == "podman" else "Image")), built.get(_image_id(item.get("Image")), ""),
               restart, auto_remove, _ports(bindings), _str(host.get("NetworkMode")),
               pid if isinstance(pid, int) else 0, (auto_remove or restart in ("no", "")) and UNIT_LABEL not in labels,
               _addresses(settings) if state.get("Running") is True else ())


def containers(run=run_cmd, command="docker", dates=True, timeout=COMMAND_S):
    """([Ctr], ok) as root's engine sees them, stopped ones too; `command` is docker or podman. No such command is ok with
    none, and so is a docker client on a host with no dockerd installed: nothing can run here; an engine that doesn't
    answer, or can't be started, is not ok; nor is one whose image dates didn't answer, unless `dates` is False: the
    dates are then not asked for, and every `built` is "". `timeout` is each question about the containers' (the dates'
    are COMMAND_S): a caller that wants the answer only for some words on the side asks with a short one.
    A container gone between the two questions just isn't listed.
    Config.Env is never read: `throwaway` is AutoRemove or restart policy `no` or none, with no unit running it."""
    rc, out, _ = run([command, "ps", "-aq", "--no-trunc"], timeout)
    if rc == 127:
        return [], True
    ids = out.split()
    if rc != 0:
        return [], command == "docker" and run(["dockerd", "--version"], timeout)[0] == 127
    if not ids:
        return [], True
    rc, out, _ = run([command, "inspect"] + ids, timeout)
    items = _json_list(out)
    if items is None or (rc != 0 and not items):
        return [], False
    items = [i for i in items if isinstance(i, dict)]
    built = _built(run, command, sorted({_str(i.get("Image")) for i in items} - {""})) if dates else {}
    return _shared([_ctr(i, command, built or {}) for i in items], [_str(i.get("Id")) for i in items]), built is not None


_SHARED = "container:"    # NetworkMode's head for a container on another's network: docker gives the other's full id


def _shared(ctrs, ids):
    """`ctrs` with each container on another's network (`NetworkMode` `container:<id or name>`, compose's
    `network_mode: service:<x>`, a VPN sidecar's app) holding the network, ports and addresses of the running container
    that owns it, and `shares` naming that one: what reaches the owner's address or published ports reaches it, so every
    reader sees it as it sees its owner. A chain is followed to its end. A loop, or a name or id that names no running
    container of this engine's listing (an owner gone or stopped, whose way in went with it), leaves it as it was: on a
    network with no port and no address. `ids` are the containers' full ids, beside `ctrs`."""
    named = {}
    for c, cid in zip(ctrs, ids):
        named.setdefault(c.name, c)
        if cid:
            named.setdefault(cid, c)

    def owner(c):
        seen = {c.name}
        while c.network.lower().startswith(_SHARED):
            c = named.get(c.network[len(_SHARED):])
            if c is None or c.name in seen:
                return None
            seen.add(c.name)
        return c if c.pid else None

    out = []
    for c in ctrs:
        o = owner(c) if c.network.lower().startswith(_SHARED) else None
        out.append(c._replace(network=o.network, ports=o.ports, addresses=o.addresses, shares=o.name) if o else c)
    return out


# -- Go build info ---------------------------------------------------------------------------------------------------

GO_MAGIC = b"\xff Go buildinf:"
GO_ALIGN = 16
GO_LIMIT = 1 << 30
#   3.3 times the largest executable measured (307 MB)
GO_CHUNK = 1 << 20
GO_BLOCK_MAX = 1 << 20
GO_TRIES = 16    # aligned magics that are not a block, before the file is given up on; a real binary has one
_GO_INLINE = 2    # the header's flag for strings stored in the block itself (Go 1.18 on)
_GO_HEADER = 32
_GO_SENTINEL = 16    # the bytes around the module text
_GO_VERSION = re.compile(r"go[0-9][ -~]{0,99}")
_GO_WORD = re.compile(r"[!-~]{1,256}")


def _go_string(data, pos):
    """(the bytes at `pos`, the position after them), the length before them as a varint; None past the end."""
    size = shift = 0
    while True:
        if pos >= len(data) or shift > 56:
            return None
        byte = data[pos]
        pos += 1
        size |= (byte & 0x7f) << shift
        shift += 7
        if byte < 0x80:
            break
    return (data[pos:pos + size], pos + size) if pos + size <= len(data) else None


def _go_block(data):
    """GoInfo from bytes starting at the magic, or None: a packed binary's are garbage, so the Go version must read as
    one, strictly."""
    if len(data) <= _GO_HEADER or not data[15] & _GO_INLINE:
        return None
    version = _go_string(data, _GO_HEADER)
    if version is None or not _GO_VERSION.fullmatch(version[0].decode("latin-1")):
        return None
    modinfo = _go_string(data, version[1])
    module = mod_version = ""
    for line in _text(modinfo[0][_GO_SENTINEL:-_GO_SENTINEL] if modinfo else b"").split("\n"):
        f = line.split("\t")
        if len(f) >= 3 and f[0] == "mod" and _GO_WORD.fullmatch(f[1]) and _GO_WORD.fullmatch(f[2]):
            module, mod_version = f[1], f[2]
            break
    return GoInfo(module, mod_version, version[0].decode("ascii").split()[0])


def _go_scan(fd, size):
    pos, tries = 0, 0
    while pos < size:
        chunk = os.pread(fd, GO_CHUNK + len(GO_MAGIC), pos)
        at = chunk.find(GO_MAGIC)
        while at >= 0:    # the magic also sits in the strings of a program that reads build info
            if (pos + at) % GO_ALIGN == 0:
                info = _go_block(os.pread(fd, GO_BLOCK_MAX, pos + at))
                if info:
                    return info
                tries += 1
                if tries >= GO_TRIES:
                    return None
            at = chunk.find(GO_MAGIC, at + 1)
        pos += GO_CHUNK
    return None


def go_info(path, limit=GO_LIMIT, root="/"):
    """GoInfo(module, version, go) from a host file's build info, read without a Go toolchain and without running it;
    None for anything else: no block, a block that doesn't read as one, the older form of Go before 1.18, a file over
    `limit` bytes, an off-limits path."""
    globs = hktool.off_limits()
    try:
        fd = _open_contained(root, path, globs)
        if fd is None:
            return None
        try:
            size = os.fstat(fd).st_size
            return _go_scan(fd, size) if size <= limit else None
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return None


# -- versions --------------------------------------------------------------------------------------------------------

_VERSION_SHAPED = re.compile(r"[0-9].*|[0-9a-fA-F]{7,}", re.S)
_VERSION_TEXT = re.compile(r"[0-9][0-9A-Za-z.+~_-]{0,63}")
_NODE_LINE = re.compile(r"#define\s+NODE_(MAJOR|MINOR|PATCH)_VERSION\s+(\d+)\s*$", re.M)
VERSION_FILE_LIMIT = 1 << 20
#   a version file is a line or two; a megabyte is not one


def version_shaped(part):
    """True for a path part that is a version: it starts with a digit, or is a hex string of 7 or more."""
    return bool(_VERSION_SHAPED.fullmatch(part))


def version_file(prefix, root="/"):
    """The version a host folder states: <prefix>/.info/version, or the NODE_*_VERSION lines of
    <prefix>/include/node/node_version.h, else "". An off-limits path, by name or through a link, is not read."""
    globs = hktool.off_limits()
    data = _read(root, prefix + "/.info/version", VERSION_FILE_LIMIT, globs)
    lines = _text(data or b"").split()
    if lines and _VERSION_TEXT.fullmatch(lines[0]) and len(lines) == 1:
        return lines[0]
    data = _read(root, prefix + "/include/node/node_version.h", VERSION_FILE_LIMIT, globs)
    parts = dict(_NODE_LINE.findall(_text(data or b"")))
    if len(parts) == 3:
        return "%s.%s.%s" % (parts["MAJOR"], parts["MINOR"], parts["PATCH"])
    return ""


def file_hash(path, root="/"):
    """`sha256:<12>` of a host file, or "": not a regular file, over GO_LIMIT bytes, an off-limits path, by name or
    through a link, or any error."""
    globs = hktool.off_limits()
    digest = hashlib.sha256()
    try:
        fd = _open_contained(root, path, globs)
        if fd is None:
            return ""
        try:
            if os.fstat(fd).st_size > GO_LIMIT:
                return ""
            part = os.read(fd, GO_CHUNK)
            while part:
                digest.update(part)
                part = os.read(fd, GO_CHUNK)
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return ""
    return "sha256:" + digest.hexdigest()[:12]


# -- folders ---------------------------------------------------------------------------------------------------------

def folder_names(path, root="/"):
    """The sorted names in a host folder, or None: no such folder, an off-limits path, by name or through a link, or any
    error. A name below it may itself be off-limits: the caller judges each before going on."""
    return _names_in(root, path, hktool.off_limits())


def _names_in(root, path, globs):
    try:
        fd = _open_contained(root, path, globs, folder=True)
        if fd is None:
            return None
        try:
            return sorted(os.listdir(fd))
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return None


def folder_modes(path, root="/"):
    """{name: its own mode, a link's not followed, or None} for the entries of a host folder, or None when the folder can't
    be listed (see folder_names). Each is judged from the descriptor the walker opened, by the path the walk really took,
    so a link in `path` can't lead the stat into an off-limits place: the walked path is judged, and an entry that is
    off-limits is not stat'ed."""
    globs = hktool.off_limits()
    try:
        fd = _open_contained(root, path, globs, folder=True)
        if fd is None:
            return None
        try:
            walked = os.readlink("/proc/self/fd/%d" % fd)    # where the walk ended, links followed
            base = os.path.realpath(root)
            if base != "/" and (walked == base or walked.startswith(base + "/")):
                walked = walked[len(base):] or "/"
            modes = {}
            for name in sorted(os.listdir(fd)):
                try:
                    off = hktool.is_off_limits(walked.rstrip("/") + "/" + name, globs)
                    modes[name] = None if off else os.lstat(name, dir_fd=fd).st_mode
                except OSError:
                    modes[name] = None
            return modes
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return None


def homes(root="/"):
    """The homes a person's tools can sit in: /root and each folder of /home that isn't off-limits."""
    globs = hktool.off_limits()
    found = ["/root"] + ["/home/" + name for name in _names_in(root, "/home", globs) or ()]
    return [h for h in found if not hktool.is_off_limits(h, globs)]


# -- other package managers ------------------------------------------------------------------------------------------

_DIST_INFO = re.compile(r"(.+)-([^-]+)\.dist-info")


NPM_NO_LOGS = "/nonexistent/npm-logs"


def _npm_tools(run):
    # no log file and no update check: npm would write both in root's home, and the check calls the registry. With
    # --logs-max=0 alone it deletes the logs already there, so it's pointed at a folder that doesn't exist, which it doesn't make
    rc, out, _ = run(["npm", "ls", "-g", "--depth=0", "--json", "--logs-max=0", "--logs-dir=" + NPM_NO_LOGS,
                      "--no-update-notifier"], COMMAND_S)
    if rc == 127:
        return [], True
    try:    # it exits 1 for a problem it lists beside its answer
        value = json.loads(out)
    except (ValueError, RecursionError):
        return [], False
    if not isinstance(value, dict):
        return [], False
    return [(name, _str(_dict(item).get("version"))) for name, item in _dict(value.get("dependencies")).items()], True


_CRATE = re.compile(r"(\S+) (\S+) \(.*\)")    # .crates2.json's keys: `name version (source)`


def _cargo_tools(user_homes, root):
    """([(name, version)], ok) from each home's `.cargo/.crates2.json`, read through the walker like uv's receipts: running
    cargo as root would run a binary out of a home. A home with no such file has no crates; one that doesn't parse
    hasn't answered."""
    globs = hktool.off_limits()
    found, ok = [], True
    for home in user_homes:
        data = _read(root, home + "/.cargo/.crates2.json", VERSION_FILE_LIMIT, globs)
        if data is None:
            continue
        try:
            installs = json.loads(data)["installs"]
        except (ValueError, RecursionError, KeyError, TypeError):
            installs = None
        if not isinstance(installs, dict):    # a JSON object's keys are all strings
            ok = False
            continue
        found.extend(m.group(1, 2) for m in map(_CRATE.fullmatch, installs) if m)
    return found, ok


def _snap_tools(run):
    rc, out, _ = run(["snap", "list"], COMMAND_S)
    if rc == 127:
        return [], True
    if rc != 0:
        return [], False
    rows = [line.split() for line in out.splitlines()[1:]]    # under its header
    return [(r[0], r[1]) for r in rows if len(r) >= 2], True


def _flatpak_tools(run):
    rc, out, _ = run(["flatpak", "list", "--app", "--columns=application,version"], COMMAND_S)
    if rc == 127:
        return [], True
    if rc != 0:
        return [], False
    rows = [line.split("\t") for line in out.splitlines() if line.strip()]
    return [(r[0], r[1] if len(r) > 1 else "") for r in rows], True


def _dist_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _uv_version(root, folder, tool, globs):
    """The version in the name of a uv tool's own dist-info folder, or ""."""
    for python in _names_in(root, folder + "/lib", globs) or ():
        for entry in _names_in(root, "%s/lib/%s/site-packages" % (folder, python), globs) or ():
            m = _DIST_INFO.fullmatch(entry)
            if m and _dist_name(m.group(1)) == _dist_name(tool) and _good(m.group(2)):
                return m.group(2)
    return ""


def _uv_tools(user_homes, root):
    """uv's tools read from their receipts and dist-info folders, because running `uv` writes in the home it's pointed
    at. A home belongs to whoever logs in there, so all of it goes through the walker and the off-limits list."""
    globs = hktool.off_limits()
    found = []
    for home in user_homes:
        base = home + "/.local/share/uv/tools"
        for tool in _names_in(root, base, globs) or ():
            folder = "%s/%s" % (base, tool)
            if _good(tool) and _read(root, folder + "/uv-receipt.toml", VERSION_FILE_LIMIT, globs) is not None:
                found.append((tool, _uv_version(root, folder, tool, globs)))
    return found


def lang_tools(run, user_homes, root="/"):
    """([(source, name, version)], [sources that didn't answer]) from npm, snap and flatpak, and uv's and cargo's own files
    in `user_homes`. A program that isn't there answers with none; one that can't start, or says something else, hasn't
    answered."""
    found, silent = [("uv",) + t for t in _uv_tools(user_homes, root)], []
    crates, ok = _cargo_tools(user_homes, root)
    found.extend(("cargo",) + tuple(t) for t in crates)
    if not ok:
        silent.append("cargo")
    for source, read in (("npm", _npm_tools), ("snap", _snap_tools), ("flatpak", _flatpak_tools)):
        tools, ok = read(run)
        found.extend((source,) + tuple(t) for t in tools)
        if not ok:
            silent.append(source)
    return found, silent


# -- sockets and processes (the Security card's, shared with the inventory) ------------------------------------------

def clean_name(text, limit=40):
    """A process name as one short printable run (it is untrusted; backticks stay, they are only text here)."""
    s = " ".join("".join(c if c.isprintable() else " " for c in str(text)).split())
    return s if len(s) <= limit else s[:limit - 1] + "…"


SS = ("ss", "-HltnupS")    # -S: SCTP too. Asking loads no module: the kernel loads SCTP's diag module only once
#   SCTP is in use (since 4.17; tried on a host that had not loaded SCTP). `ss` has no option for UDP-Lite
PROTOS = ("tcp", "udp", "sctp")    # the protocols it is asked for, as it names them


def _ss_lines(text):
    """The lines of `ss`, each whole: a process name can hold line breaks, and what follows one is the rest of its line.
    One pass, each line put together once from its pieces, however many a name's breaks make of it."""
    pieces, users, closed = [], False, False    # the line so far, whether it has a users list, whether it ends with ")"
    for piece in text.splitlines():
        fields = piece.split()
        # sound because `ss` ends a comm at its first ")" and a comm is 15 bytes: it can't both hold a newline and fake a
        # finished users list, so a line cut inside one is always unfinished, even when the rest looks like a socket
        unfinished = users and not closed
        if pieces and len(fields) >= 6 and fields[0].lower() in PROTOS and not unfinished:
            yield " ".join(pieces)
            pieces, users, closed = [], False, False
        pieces.append(piece)
        users = users or "users:(" in piece
        closed = piece.rstrip().endswith(")") if fields else closed
    yield " ".join(pieces)


def parse_ss(text):
    """Sockets from `ss -HltnupS`: Netid State Recv-Q Send-Q Local:Port Peer:Port [users:((\"name\",pid=..,fd=..),..)].
    A socket without users has the process `kernel` (nfsd, lockd). Lines that are not a socket are skipped. An SCTP
    socket can hold several addresses and `ss` prints one of them (iproute2 6.15, tried: a socket open to all can read
    as the address of its latest client), so its address is `*`: any, as far as the line tells."""
    socks = []
    for line in _ss_lines(text):
        f = line.split(None, 6)
        if len(f) < 6 or f[0].lower() not in PROTOS:
            continue
        host_part, _, port_text = f[4].rpartition(":")
        m = re.match(r"^(\[[^\]]*\]|[^%]*)(?:%(\S+))?$", host_part)
        port = _port(port_text)
        if not m or port is None:
            continue
        users = f[6] if len(f) > 6 else ""
        names = list(dict.fromkeys(n for n, _ in USER.findall(users)))    # each once, in order
        pids = list(dict.fromkeys(map(int, PID.findall(users))))    # a crafted name can add a pid, never take the real one away
        proto = f[0].lower()
        socks.append(Sock(proto, "*" if proto == "sctp" else m.group(1), m.group(2) or "", port, names or ["kernel"], pids))
    return socks


def settled(first, again):
    """`first`, with each socket that has no process (it reads as the kernel's) taken from the second read `again`
    instead: there as that read has it (with its process, if it now names one), or left out when it is gone. The rest
    of `first` stays as it was, and a socket on an address and port `first` didn't hold waits for the next run."""
    later = {}
    for s in again:
        later.setdefault((s.proto, s.addr, s.iface, s.port), []).append(s)
    out = []
    for s in first:
        if s.pids:
            out.append(s)
        else:
            out.extend(later.get((s.proto, s.addr, s.iface, s.port), ()))
    return out


def read_sockets(run):
    """(rc, sockets, stderr) from `ss -HltnupS`, the one reading the Security card, the inventory and the CVE watch
    share, so that all three say the same of a socket. `ss -p` reads every process's open files before it lists the
    sockets (iproute2 6.15, seen with strace), so a socket opened in between has no process and reads as the kernel's.
    That made 38 one-run findings `listen:udp/<port>:kernel` on four hosts and 2 `listen:tcp/<port>:kernel` on one,
    from 2026-11-04 to 11-14, each on an ephemeral port and each gone by the next run. So when a socket has no process,
    `ss` runs once more, and each such socket is taken from that read (`settled`): a listener the kernel really holds
    is still there. Nothing is stored between runs. When either read fails (any exit but 0), rc is its exit and no
    sockets come back: what it printed before it failed isn't the whole listing, and a cut last line reads as the
    kernel's."""
    rc, text, err = run(list(SS), SS_TIMEOUT_S)
    if rc != 0:
        return rc, [], err
    socks = parse_ss(text)
    if any(not s.pids for s in socks):    # one may have opened mid-read
        rc, text, err = run(list(SS), SS_TIMEOUT_S)
        if rc != 0:
            return rc, [], err
        socks = settled(socks, parse_ss(text))
    return 0, socks, ""


def listening(sock):
    """(address, IP versions) a listener takes connections at, read from the address `ss` prints, for `beyond` and
    `tunneled` alike: the address is None for any address. `*` is any address of both versions, `0.0.0.0` any IPv4 and
    `[::]` any IPv6 and no IPv4 (`ss` prints an IPv6 socket that takes IPv4 too as `*`); an IPv4 written in IPv6
    (`[::ffff:127.0.0.1]`, `[::ffff:0.0.0.0]`) is that IPv4. What is no address counts as any address of both."""
    try:
        ip = ipaddress.ip_address(sock.addr.strip("[]"))
    except ValueError:
        return None, (4, 6)
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return None if ip.is_unspecified else ip, (ip.version,)


def beyond(sock):
    """True unless the socket is on loopback or the tailnet."""
    if sock.iface in LOOPBACK_IFACES or sock.iface in TAILNET_IFACES:
        return False
    ip, _ = listening(sock)
    return ip is None or not (ip.is_loopback or any(ip in net for net in TAILNET_NETS))


def _script_arg(shell, argv):
    """What an interpreter was started with, as (kind, text): ("module", the name after -m), ("inline", "inline") for -c
    (and -e, --eval outside the shells), ("script", the first argument that is no flag, as given) or ("", "") when there
    is none (an interactive shell). A flag in VALUE_FLAGS takes the next word."""
    if not argv:
        return "", ""
    args = [str(a) for a in argv[1:]]
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-m":
            return ("module", args[i + 1]) if i + 1 < len(args) else ("", "")
        if a.startswith("-m") and not shell and not a.startswith("--"):
            return "module", a[2:]
        if a == "-c" or (shell and a.startswith("-") and not a.startswith("--") and "c" in a[1:]) or \
                (not shell and a in ("-e", "--eval")):
            return "inline", "inline"
        if a == "--":
            return ("script", args[i + 1]) if i + 1 < len(args) else ("", "")
        if a.startswith("-"):
            i += 2 if a in VALUE_FLAGS else 1
            continue
        return "script", a
    return "", ""


def script_of(comm, argv):
    """An interpreter's script or module from its argv: the module after -m, `inline` for -c (and -e, --eval
    outside the shells), else the first argument that is no flag, by basename. "" when `comm` is no interpreter
    or there is none (an interactive shell)."""
    kind, text = _script_arg(comm in SHELLS, argv) if INTERPRETER.match(comm) else ("", "")
    if kind == "script":
        return os.path.basename(text.rstrip("/")) or text
    return text


# Programs that run a file they are handed. Only these have a script: `less README` or `find /usr` was handed a file and
# runs none, and `nginx -c nginx.conf` is its own program.
_RUNS_SCRIPTS = re.compile(r"(python|perl|ruby|node|nodejs|php|lua|tclsh|sh|bash|dash|zsh|java)[\d.]*")


def script_path(exe, argv):
    """The absolute path of the script a process was started with, or "": only when `exe` is an interpreter, its first
    argument that is no option, when that is an absolute path (`python3 -u /usr/bin/x` is /usr/bin/x; `python3 -m foo` has
    none), without a closing slash, which the package managers don't spell. A pattern character is no path to ask a
    package manager about."""
    base = os.path.basename(exe)
    if not _RUNS_SCRIPTS.fullmatch(base):
        return ""
    kind, text = _script_arg(re.sub(r"[\d.]+$", "", base) in SHELLS, argv)
    if kind != "script" or not text.startswith("/") or set(text) & set("*?["):
        return ""
    return text.rstrip("/")


# -- what runs -------------------------------------------------------------------------------------------------------

_DELETED = " (deleted)"
_NOT_FILES = ("/dev/", "/memfd:", "/SYSV", "/anon")    # shared memory and devices, which have inodes and "(deleted)" too
_CONFIG_FLAGS = ("-c", "--config")    # frp's config flag (cmd/frpc/sub/root.go). Not read: `-c/path` (the value glued on)
#   and `-config`, which frp takes as `-c onfig`


def _cgroup_unit(text):
    """The *.service of system.slice in a /proc/<pid>/cgroup text, its own slices passed through; else "". A user's
    service sits under user.slice and a container's scope is no service."""
    for line in text.splitlines():
        parts = line.split(":", 2)[-1].strip("/").split("/")
        for part in parts[1:] if parts[0] == "system.slice" else ():
            if part.endswith(".service"):
                return hktool.unit_name(part) or ""
            if not part.endswith(".slice"):
                break
    return ""


def _proc_text(path, limit=1 << 16):
    try:
        with open(path, "rb") as f:
            return f.read(limit)
    except OSError:
        return b""


def _root_key(proc, pid):
    st = os.stat("%s/%s/root" % (proc, pid))
    return st.st_dev, st.st_ino


def host_root_key(proc="/proc"):
    """(st_dev, st_ino) of the host's root, as pid 1 sees it; None when it can't be read."""
    try:
        return _root_key(proc, 1)
    except OSError:
        return None


def _start_time(stat_text):
    """Field 22 of /proc/<pid>/stat, in clock ticks since boot; 0 when it can't be read. The comm before it may hold
    anything, a ")" too, so the fields are counted from the last one."""
    fields = stat_text.rpartition(")")[2].split()
    return int(fields[19]) if len(fields) > 19 and fields[19].isdecimal() else 0


def _tty(stat_text):
    """Field 7 of /proc/<pid>/stat: the number of the process's controlling terminal, 0 for none. Most programs a person
    or their editor starts have one, and a getty does too; `setsid`, a closed session and a tool with no terminal have
    none. Two processes on one terminal have one number: a container started with `-t` and its children share its
    console's, and a `docker exec -it` gets another."""
    fields = stat_text.rpartition(")")[2].split()
    return int(fields[4]) if len(fields) > 4 and fields[4].isdecimal() else 0


_ALL_ROOT = re.compile(r"^Uid:\t0\t0\t0\t0$", re.M)


def _by_root(status_text):
    """Whether a /proc/<pid>/status says that root runs the process: its real, effective, saved and filesystem user are
    all the host's root (a setuid program keeps the user who started it as its real one). The kernel writes a line break
    in the process's name, on a line above, as an escape. False when it can't be read."""
    return _ALL_ROOT.search(status_text) is not None


def processes(proc="/proc"):
    """[Proc] for every process with an exe, by pid; a kernel thread has none, and one that ends meanwhile isn't listed.
    root_key tells a container's process from the host's: a hardened unit has a mount namespace of its own and the same
    root, so a mount namespace of its own doesn't make a container (pid 1's makes the host's: `chrooted`). OSError when
    `proc` can't be listed."""
    found = []
    for name in sorted((n for n in os.listdir(proc) if n.isdigit()), key=int):
        base = "%s/%s" % (proc, name)
        try:
            exe = os.readlink(base + "/exe")
            root_key = _root_key(proc, name)
        except OSError:
            continue
        deleted = exe.endswith(_DELETED)
        argv = hktool.read_cmdline(name, os.path.dirname(proc.rstrip("/"))) or []
        stat = _text(_proc_text(base + "/stat"))
        found.append(Proc(int(name), exe[:-len(_DELETED)] if deleted else exe, _text(_proc_text(base + "/comm")).strip(),
                          argv, _cgroup_unit(_text(_proc_text(base + "/cgroup"))), deleted, root_key,
                          _start_time(stat), _tty(stat), _by_root(_text(_proc_text(base + "/status")))))
    return found


def read_procs(proc, silent):
    """(every process, the host's, the host's root key). A source that didn't answer goes on `silent`."""
    key = host_root_key(proc)
    try:
        procs = processes(proc) if key else []
    except OSError:
        procs = []
    if not procs:
        silent.append("processes")
    return procs, [p for p in procs if p.root_key == key], key


def _mount_ns(proc, pid):
    """The process's mount namespace as the kernel names it (`mnt:[4026531841]`); None when it can't be read."""
    try:
        return os.readlink("%s/%s/ns/mnt" % (proc, pid))
    except OSError:
        return None


def chrooted(procs, host_key, proc="/proc", root="/"):
    """The processes of `procs` off the host's root that are the host's all the same, in two ways.

    In pid 1's mount namespace, whatever its root link names. There a root of its own can only come from `chroot` (a
    container or a bwrap sandbox always has a mount namespace of its own), and the kernel prints a file by the path the
    reader's root reaches it by, so while that root sits on a mount of the host's tree (a folder of it, the host's
    /proc) its exe, maps and open files print by the host's own paths: a packaged browser's sandboxed children, rooted
    in an exited helper's `/proc/<pid>/fdinfo`, and a chroot whose folder is gone. A root on a mount the host's root
    doesn't reach (`nsenter --root` without `--mount`, a chroot disk unmounted with `umount -l`, the initramfs's rootfs)
    prints by that tree's paths: rare, left by an operator or the boot, and not guarded. Measured 2026-11-14 on a real
    host: 9 of 9 sandboxed browser children were in pid 1's mount namespace, every path they mapped the host's file by
    device and inode or one replaced since, and none opened through `/proc/<pid>/root`. The link texts are compared,
    nothing else; with pid 1's unread this way claims no one.

    Chrooted into a folder of the host's own tree, in any mount namespace: a daemon (avahi into /etc/avahi, postfix's
    pickup into its queue, rtkit into /proc, each in a hardened unit's namespace). Its `/proc/<pid>/root` link, read
    from the host, names that folder, and the folder found there (under `root`) has the process's root's device and
    inode. A container's root, or a sandbox's own, is one its mount namespace was switched to (`pivot_root`, or a mount
    moved onto `/`): its link reads `/`, which has the host's root's device and inode and not that root's, so it never
    is one (a sandbox bound to the host's root has the host's root, which `read_procs` already counts); nor is a folder
    deleted since (`(deleted)` names nothing). Judged by identity, so no container listing is needed; its exe
    and maps read as the host's paths, since the kernel draws them from the reader's root. The link's path is the
    process's to choose, so an off-limits one is never looked at: that process stays off the host's root."""
    found = []
    globs = hktool.off_limits()
    host_ns = _mount_ns(proc, 1)
    for p in procs:
        if host_key is None or p.root_key == host_key:
            continue
        if host_ns is not None and _mount_ns(proc, p.pid) == host_ns:
            found.append(p)
            continue
        try:
            folder = os.readlink("%s/%d/root" % (proc, p.pid))
            if hktool.is_off_limits(folder, globs):
                continue
            st = os.stat(at(root, folder))
        except OSError:
            continue
        if (st.st_dev, st.st_ino) == p.root_key:
            found.append(p)
    return found


def mapped_files(pid, proc="/proc"):
    """{path: deleted} for the files a process has mapped, from /proc/<pid>/maps; {} when it can't be read. `deleted` is
    of code: a segment mapped executable whose file is gone, which a library upgraded in place leaves; a deleted data
    file (a database's, an AIO ring's, ld.so.cache after an update) runs no code. Shared memory and the like have no
    inode of a file, or sit in /dev, /memfd:, /SYSV or /anon: they are not files. Read a line at a time and whole, with
    no cap: the libraries loaded at start sit at the top of the address space, so at the end of the file, and a search
    engine's index maps can run to tens of MB before them. The kernel bounds the file (`vm.max_map_count`, 1,048,576 on
    the fleet): at that bound, every line a distinct file, it read in 0.49 s at 200 MB (measured 2026-11-11). What is
    kept is one entry a file."""
    found = {}
    try:
        with open("%s/%s/maps" % (proc, pid), "rb") as f:
            for raw in f:
                parts = _text(raw).rstrip("\n").split(None, 5)
                if len(parts) < 6 or parts[4] == "0" or not parts[5].startswith("/") or parts[5].startswith(_NOT_FILES):
                    continue
                deleted = parts[5].endswith(_DELETED)
                path = parts[5][:-len(_DELETED)] if deleted else parts[5]
                found[path] = found.get(path, False) or (deleted and "x" in parts[1])    # a file maps in several segments
    except OSError:    # gone, or never readable: the process's maps say nothing
        return {}
    return found


def _fd_targets(pid, proc):
    """[(the descriptor's number, what it points to)] for a process's open file descriptors: a path, `socket:[inode]`,
    `pipe:[inode]` and the like. [] when they can't be read."""
    base = "%s/%s/fd" % (proc, pid)
    try:
        names = os.listdir(base)
    except OSError:
        return []
    found = []
    for name in names:
        try:
            found.append((name, os.readlink("%s/%s" % (base, name))))
        except OSError:    # closed meanwhile
            continue
    return found


def open_files(pid, proc="/proc"):
    """The paths of the files a process has open, beside mapped_files' maps: a JVM reads its .jar files so, with none
    mapped. Sockets, pipes, devices and shared memory are not files. A folder held open is listed as a path all the
    same (a plain open of one carries no flag that says so), and package lists leave out their folders that have something
    under them (`files_only`), so those match nothing; a folder a list names with nothing under it counts like a file."""
    found = set()
    for _, target in _fd_targets(pid, proc):
        if target.startswith("/") and not target.startswith(_NOT_FILES):
            found.add(target[:-len(_DELETED)] if target.endswith(_DELETED) else target)
    return found


_LISTENING = {"tcp": "0A", "tcp6": "0A", "udp": "07", "udp6": "07"}    # TCP_LISTEN; an unconnected UDP socket, as `ss -l`
SOCKETS_LIMIT = 16 << 20
#   about 100,000 sockets at 150 bytes a line: a busy server's namespace holds a few thousand


def listens(pid, proc="/proc"):
    """The listening TCP and unconnected UDP sockets a process holds, which `ss -l` lists too, in its own network
    namespace, which a container's is and `ss` on the host doesn't see: /proc/<pid>/net lists that namespace's sockets,
    its fds name its own. [(`tcp` or `udp`, port, bound to a loopback address)] each, [] for none; a port None for one
    whose address doesn't read. One that calls out over TCP or connected UDP doesn't listen."""
    inodes = {t[8:-1] for _, t in _fd_targets(pid, proc) if t.startswith("socket:[")}
    found = []
    for name, state in _LISTENING.items() if inodes else ():
        for line in _text(_proc_text("%s/%s/net/%s" % (proc, pid, name), SOCKETS_LIMIT)).splitlines()[1:]:
            f = line.split()
            if len(f) > 9 and f[3] == state and f[9] in inodes:
                found.append((name[:3],) + _local_address(f[1]))
    return found


IFF_TUN = 0x0001    # tun_flags' bit for a tun, not a tap (include/uapi/linux/if_tun.h)
VPN_DEVTYPES = {"DEVTYPE=wireguard", "DEVTYPE=ovpn"}
#   a WireGuard device's `uevent` line and that of OpenVPN's in-tree data-channel device: the driver core prints a
#   device type's name so (drivers/base/core.c), `wireguard` (drivers/net/wireguard/device.c) and `ovpn`
#   (drivers/net/ovpn/main.c, OVPN_FAMILY_NAME); neither device has tun_flags
SYSFS_LIMIT = 1 << 16
#   a sysfs attribute is one page at most, and stat gives each the page's size: 64 KiB is Linux's largest page (arm64)
_TUN_FLAGS = re.compile(r"0x[0-9a-f]{1,8}")    # the kernel prints tun_flags as "0x%x" (drivers/net/tun.c)


def has_vpn(pid, proc="/proc"):
    """Whether the network namespace of `pid` (a container's) has a VPN interface: a tun, a WireGuard device, or
    OpenVPN's in-tree data-channel device (`ovpn`). Its interfaces are the kernel's list of that namespace,
    /proc/<pid>/net/dev, read as `listens` reads its sockets, and each one's kind is told by what the kernel says of it
    in the sysfs the engine mounts at the container's /sys in that namespace: only the tun driver's devices have
    `tun_flags`, which alone decide for them (IFF_TUN set for a tun; a tap has IFF_TAP and is no VPN), and the others'
    `uevent` names their type (VPN_DEVTYPES). That sysfs is a mount of its own, which read_contained doesn't enter, so
    it is read with `_read` crossing mounts: the walker still keeps every step inside the container's root. A listed
    interface where neither reads (no `tun_flags`, and no `uevent`) counts as a VPN, as a listener whose address doesn't
    read reaches every way in (`_reaches`): can't tell, so it counts. A host's /sys bound over a container's own shows
    the host's devices, so each listed interface the host has no entry for counts too, which labels a container with no
    VPN in it. A list that can't be read (the process gone) is no VPN: every other read of the container fails then
    too. The tailnet's interface is left out by its name (TAILNET_IFACES, as `beyond` leaves it out on the host): it
    leads from the tailnet alone."""
    root = "%s/%s/root" % (proc, pid)
    for line in _text(_proc_text("%s/%s/net/dev" % (proc, pid))).splitlines()[2:]:
        name = line.partition(":")[0].strip()
        if name in TAILNET_IFACES:
            continue
        flags = _read(root, "sys/class/net/%s/tun_flags" % name, SYSFS_LIMIT)
        if flags is not None:
            flags = _text(flags).strip()
            if _TUN_FLAGS.fullmatch(flags) and int(flags, 16) & IFF_TUN:
                return True
            continue
        uevent = _read(root, "sys/class/net/%s/uevent" % name, SYSFS_LIMIT)
        if uevent is None or not VPN_DEVTYPES.isdisjoint(_text(uevent).split()):
            return True
    return False


_LOCAL = re.compile(r"([0-9A-F]{8}|[0-9A-F]{32}):([0-9A-F]{4})")


def _local_address(text):
    """(port, loopback) of a /proc/net table's local address, (None, False) for one that doesn't read. The kernel prints
    the address 32 bits at a time in the host's byte order, so the words are turned back into bytes in that order."""
    m = _LOCAL.fullmatch(text)
    if not m:
        return None, False
    words = m.group(1)
    ip = ipaddress.ip_address(b"".join(int(words[i:i + 8], 16).to_bytes(4, sys.byteorder) for i in range(0, len(words), 8)))
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return int(m.group(2), 16), ip.is_loopback


def cut_path(path):
    """(the path with each version-shaped part as *, those parts joined by /)."""
    kept, cut = [], []
    for part in path.split("/"):
        shaped = bool(part) and version_shaped(part)
        kept.append("*" if shaped else part)
        if shaped:
            cut.append(part)
    return "/".join(kept), "/".join(cut)


def row_name(p):
    """(name, cut, flags) of a process's row, so rows don't churn: its system unit, flagged `service`; an interpreter by
    its script or module, as `python+poller.py`, the interpreter's version left out; else its path with version-shaped
    parts as `*`. `cut` is what was cut, for the version column."""
    if p.unit:
        return p.unit, "", ["service"]
    program = os.path.basename(p.exe)
    script = script_of(program, p.argv)
    if script:
        return "%s+%s" % (re.sub(r"[\d.]+$", "", program), clean_name(script, 120)), "", []
    name, cut = cut_path(p.exe)
    return name, cut, []


# -- what is exposed -------------------------------------------------------------------------------------------------

TUNNEL_PROGRAMS_FILE = "tunnel-programs.txt"    # the site's, beside this file
TUNNEL_CONFIG_LIMIT = 1 << 20    # for every file of every tunnel of a run together, each counted as often as it is read
#   a tunnel config is a few KB; all of a host's together are no megabyte
TUNNEL_DEFAULT_IP = "127.0.0.1"
_IP_ADDR = re.compile(r"\binet6?\s+([0-9a-fA-F:.]+)")


def _ip(text):
    """An address in one spelling, for comparing: no brackets, an IPv4 in IPv6 as IPv4. What isn't an address (a name,
    `localhost` too) stays as it is, and so matches no listener by itself."""
    t = text.strip("[]")
    try:
        ip = ipaddress.ip_address(t)
    except ValueError:
        return t
    return str(ip.ipv4_mapped if ip.version == 6 and ip.ipv4_mapped is not None else ip)


LOCALHOST = "localhost"    # the one name `dialled` gives addresses for: both loopbacks (/etc/hosts may give only one of
#   them, another address, or no line at all: hosts files A, C and D in tests/fixtures/tunnel-reach.json)
BOTH_LOOPBACKS = (ipaddress.ip_address(TUNNEL_DEFAULT_IP), ipaddress.ip_address("::1"))


def target_address(text):
    """The address a tunnel's target names, in one spelling: as `_ip` reads it (a name in lower case), with 0.0.0.0 as
    127.0.0.1, which frp reaches the same listeners through (measured). `::` stays `::`: frp reaches both loopbacks
    through it (`dialled`). A name that isn't an address stays a name."""
    ip = _ip(text.strip("[]").lower())
    return TUNNEL_DEFAULT_IP if ip == "0.0.0.0" else ip


def dialled(ip):
    """The addresses frp tries for a target (as target_address spells it), or None for a name we can't place, which may
    be any of them. An address is itself. `localhost` and `::` are 127.0.0.1 and ::1: /etc/hosts gives `localhost` one
    loopback (hosts file A of tests/fixtures/tunnel-reach.json), both (B), the host's LAN address (C) or no line, when frp
    reaches nothing (D). The pair is exact under B, one address too many under A, both too many under D, and under C both
    too many and one short (it misses C's address). What frp reaches for `::` (both loopbacks) is measured (frp 0.72.0,
    2026-11-12), and so is what /etc/hosts gives a name (hosts files A to E change what frp reached); that Go dials `::`
    and then 0.0.0.0, and that a name goes on to DNS after /etc/hosts, is read in Go's 1.27.4 source, not observed."""
    if ip in (LOCALHOST, "::"):
        return BOTH_LOOPBACKS
    try:
        return (ipaddress.ip_address(ip),)
    except ValueError:
        return None


def here(ip, ips):
    """True when a tunnel target is this host's: an address frp tries for it is one of this host's addresses `ips` or on
    loopback, or it is a name we can't place, which counts as this host's, so a listener on its port is flagged: that
    fails toward a push."""
    tries = dialled(ip)
    return tries is None or any(str(a) in ips or a.is_loopback for a in tries)


def own_ips(run=run_cmd):
    """(this host's addresses, ok) from `ip -o addr`. Loopback is not added: `here` takes any loopback address itself."""
    rc, out, _ = run(["ip", "-o", "addr"], COMMAND_S)
    return {_ip(a) for a in _IP_ADDR.findall(out)}, rc == 0


def tunnel_programs(path=None):
    """The programs that carry a tunnel, from tunnel-programs.txt beside this file (or `path`): one name a line, `#`
    comments. None when there is no such file, or it can't be read: then no one has said whether a tunnel runs here,
    and nothing may read as "no tunnel" (TUNNEL_NO_LIST). A file with no name in it (comments only, or empty) is the
    site saying none does. The core ships one, naming `frpc` (the one program its reader understands); a site may
    replace it with its own. Read as UTF-8, with or without a byte order mark (some editors write one, and a mark in
    front of `frpc` would name no process). A file that isn't valid UTF-8 (UTF-16 or UTF-32 with a mark, Latin-1 with a
    byte over 127) is unreadable, so None: a list that names nothing for want of decoding would read as "no tunnel". A
    UTF-16 file with no mark is valid UTF-8 and reads as names with NULs in them, which no process has (no editor or
    tool on a host writes one unasked: not handled)."""
    p = Path(path) if path is not None else Path(__file__).with_name(TUNNEL_PROGRAMS_FILE)
    try:
        text = p.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return None
    return {line.split("#", 1)[0].strip() for line in text.splitlines()} - {""}


TUNNEL_NO_LIST = ("The tunnel-programs list (_lib/%s) is missing or unreadable, so no tunnel here is looked at and "
                  "a tunnel may publish any listener (an empty list says none runs)"
                  % TUNNEL_PROGRAMS_FILE)    # the words every card gives the state, so the three say one thing

CMDLINE_MAX = 160    # the longest a command line is shown in a finding or a card line (masked, hktool.mask_cmdline)
#   it bounds one long command (an `sh -c` script) taking a whole line; the cut is at the end, so the program and its
#   first flags show. Measured 2026-11-12 on one fleet's listening processes: 160 shows the whole command line of 96%,
#   the 100 it came with (48db5b7, no reason given) only 58%. A finding's key holds no command line (listen_key),
#   so a longer cut changes its words in place and pushes nothing again.

CHANGED_WORDS = ("Tunnel config changed since the tunnel started, so what runs may differ (a restart clears this line, "
                 "a reload doesn't)")    # the words every card gives it, so the three say one thing


def changed_line(tunnels):
    """The card's line for the tunnel programs a file of whose config changed since they started, or "": frp read them
    when it started, so what it runs may differ from what the cards review. Words only, on the Security card, the CVE
    watch and the inventory alike: no finding, no push. The start moves only when the program starts again, so a restart
    clears the line (and a stop, with no program) and a reload doesn't (docs/limitations.md). Each program is named with
    its command line (masked), so one of several of the same name can be told."""
    if not tunnels.changed:
        return ""
    return CHANGED_WORDS + ": " + "; ".join(
        "%s (%s)" % (clean_name(os.path.basename(p.exe)), hktool.mask_cmdline(p.argv, CMDLINE_MAX))
        for p in sorted(tunnels.changed, key=lambda p: p.pid))


def boot_moment():
    """When this host booted, as a time.time() moment: now less the time since boot by CLOCK_BOOTTIME, the clock a
    process's start in /proc/<pid>/stat counts in (field 22, in clock ticks). Not /proc/stat's `btime`, which is whole
    seconds."""
    return time.time() - time.clock_gettime(time.CLOCK_BOOTTIME)


CHANGED_SLACK_S = 1.0    # how much later than a program's start a file must have changed to count: the start is in
#   clock ticks (10 ms) and a file's time in the kernel's coarse clock (a jiffy, 4 to 10 ms); a second covers that
#   rounding, and a config written just before a restart (a deploy's write, then the start) stays before the start.
#   It doesn't cover a wall-clock step since the start: the boot moment is worked out now, so a step moves the start by
#   its size, and one over a second can show the line for a write before the start or hide one after it (rare, and the
#   line is words only)


def _config_file(argv):
    """The one config file a program was started with, and why not when there isn't one: (path, "") for exactly `-c x`,
    `-c=x`, `--config x` or `--config=x` after the program's name and nothing else; (None, TUNNEL_NO_CONFIG) for no
    argument at all; (None, TUNNEL_ARGS) for anything else. The same allow rule as the file's: other words may change what
    frp runs (`--config-dir d` runs the files of `d` and ignores `-c`; a subcommand ignores it too), and the reader
    doesn't read them, so a line that holds more than the one flag is not read, never guessed at."""
    args = argv[1:]
    if len(args) == 2 and args[0] in _CONFIG_FLAGS and args[1]:
        return args[1], ""
    flag, sep, value = args[0].partition("=") if len(args) == 1 else ("", "", "")
    if sep and flag in _CONFIG_FLAGS and value:
        return value, ""
    return None, TUNNEL_ARGS if args else TUNNEL_NO_CONFIG


_ASCII_DIGITS = re.compile(r"[0-9]{1,5}")


def _port(text):
    """The port `text` spells, or None. Our own rule, not str.isdigit's: that passes `²`, which int refuses, and int
    itself takes the digits of other scripts. ASCII digits only, 0 to 65535."""
    port = int(text) if _ASCII_DIGITS.fullmatch(text) else None
    return port if port is not None and port <= 65535 else None


def _config_port(value):
    """The port a parsed config value is, or None: a TOML integer from 0 to 65535. Not a bool (an int to Python), a
    float or a string: frp takes `22.0` as 22, but a value the reader would have to convert is one it doesn't read."""
    return value if type(value) is int and 0 <= value <= 65535 else None


_TARGET_HOST = re.compile(r"[A-Za-z0-9._:\[\]-]{1,253}")    # a name or an address; a template (`{{.Envs.X}}`) is neither
#   253: the longest DNS name
_LETTER_OR_DIGIT = re.compile(r"[A-Za-z0-9]")


def is_target_host(text):
    """True when `text` is a name or an address a tunnel target can have: the reader's own check of `localIP` and of a
    plugin's `localAddr` host, and the Security card's of a list line's. An address (`::`, `[::1]`), or a name with a
    letter or a digit in it. `*`, `%zone`, a template, and `-`, `:` or `[]` (no letter, no digit, no address) are none."""
    if _TARGET_HOST.fullmatch(text) is None:
        return False
    try:
        ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return _LETTER_OR_DIGIT.search(text) is not None
    return True


# frp 0.72.0's top-level config names, folded (`_fold`), because frp matches a name without case (`frpc verify` takes
# `SERVERADDR` and `clientid`): the json tags of ClientConfig and ClientCommonConfig in frp's pkg/config/v1/client.go
# (v0.72.0), 21 of them, and `version`, the one tag of APIMetadata (pkg/config/v1/api.go), which ClientCommonConfig
# embeds, so frp reads it at the top level: 22 names. `store` is left out on purpose: set, it makes frp take services
# from a store its admin API fills, which we don't read, so a file that sets it is not one we read whole. frp refuses a
# name it doesn't have (`json: unknown field`), so a name that is not here is a newer frp's or another program's: never
# harmless.
FRP_TOP_NAMES = frozenset((
    "proxies", "visitors", "auth", "user", "clientid", "serveraddr", "serverport", "natholestunserver", "dnsserver",
    "loginfailexit", "start", "log", "webserver", "metricsserver", "transport", "virtualnet", "featuregates",
    "udppacketsize", "metadatas", "includes", "version"))

# The shapes that make a tunnel config not read whole. Each is a why on the card: a fixed phrase that says what it is
# about, with no comma (the card joins whys with one) and never a word of the file (those files hold tokens).
SHAPE_TEMPLATE = "a template"    # frp fills `{{ ... }}` from its environment before it reads the file
SHAPE_INI = "an INI config"    # frp's old format: a `[common]` section line, wherever it stands
SHAPE_TOML = "not TOML we can parse"    # YAML, JSON, broken TOML, a file that is not UTF-8
SHAPE_NAME = "a top-level name we don't read"    # a store, a key from a newer frp, another program's table
SHAPE_TWICE = "a name in two spellings"    # two names of one table that frp matches as one: it takes one of them, and
#   the reader must not guess which
SHAPE_PROXIES = "proxies in a form we don't read"    # `proxies` that is not a list of tables (`[proxies]`, a word)
SHAPE_NO_TARGET = "a service with no target"    # frp publishes a plugin with no local address (static_file, socks5)
SHAPE_TARGET = "a target we can't read"    # a value frp fills from its environment, a port that is no port
SHAPE_INCLUDES = "includes in a form we don't read"
SHAPE_EMPTY = "nothing in it we read"    # empty or only comments: the main config may not be frp's file
TUNNEL_SHAPES = (SHAPE_TEMPLATE, SHAPE_INI, SHAPE_TOML, SHAPE_NAME, SHAPE_TWICE, SHAPE_PROXIES, SHAPE_NO_TARGET,
                 SHAPE_TARGET, SHAPE_INCLUDES, SHAPE_EMPTY)


def _ini_section(line):
    """The section a line names to go-ini, which frp asks first whether a file is INI (`DetectLegacyINIFormat`,
    pkg/config/load.go): after leading white space, a `[` and the text up to the line's last `]`. None for any other
    line. go-ini also needs the whole file to read as INI; the reader doesn't ask that, so it says INI a little more
    often than frp does, never less."""
    line = line.lstrip()
    end = line.rfind("]")
    return line[1:end] if line.startswith("[") and end > 0 else None


def _fold(node, shapes):
    """The parsed tree with every table's names folded as frp matches them, and SHAPE_TWICE in `shapes` when two names
    of one table fold to one. frp reads a config as JSON into its structs, and Go's encoding/json matches a name to a
    field the way `bytes.EqualFold` does: case aside, the long s (U+017F) is an `s` and the Kelvin sign (U+212A) a `k`,
    and no other character matches a letter of frp's names (checked over every rune). Python's `lower()` already takes
    the Kelvin sign to `k`; `casefold()` would be wrong, since it also takes `ß` to `ss` and `ﬆ` to `st`, which Go
    doesn't. Where two names fold to one, frp takes one of them and drops the other, so the file is not read whole; in a
    string map (`metadatas`) frp keeps both, and the reader still says so: it fails toward a push. Names keep their own
    spelling while the parser builds the tree and fold here, in one walk, so `[[Proxies]]` and `[[proxies]]` meet as two
    names of the top table, whatever header or dotted key wrote them."""
    if isinstance(node, dict):
        out = {}
        for key, value in node.items():
            name = key.replace("\u017f", "s").lower()    # the long s; lower() takes the Kelvin sign
            if name in out:
                shapes.add(SHAPE_TWICE)
            out[name] = _fold(value, shapes)
        return out
    if isinstance(node, list):
        return [_fold(item, shapes) for item in node]
    return node


def _service_target(service):
    """The (address, port) a service of a folded tree dials, or the shape when it has none we read. frp 0.72.0 hands
    every connection of a service with a plugin to the plugin and never dials the service's `localIP:localPort`
    (client/proxy/proxy.go), so only the plugin's `localAddr` is a target then, and a plugin without one (socks5,
    static_file) publishes something with no one target. Without a plugin frp dials `localIP` (127.0.0.1 unless set, and
    an empty one is not set: `ProxyBaseConfig.Complete` fills it with `util.EmptyOr`) and `localPort`. Those two places
    are the only ones a target is read from: the same names anywhere else (a metadata map, a header table) are no target."""
    if "plugin" in service:
        plugin = service["plugin"]
        addr = plugin.get("localaddr") if isinstance(plugin, dict) else None
        if addr is None:
            return SHAPE_NO_TARGET
        if not isinstance(addr, str):
            return SHAPE_TARGET
        host, _, port = addr.rpartition(":")
        ip, port = host or TUNNEL_DEFAULT_IP, _port(port)
    elif "localport" in service:
        ip, port = service.get("localip", TUNNEL_DEFAULT_IP), _config_port(service["localport"])
        if ip == "":
            ip = TUNNEL_DEFAULT_IP
    else:
        return SHAPE_NO_TARGET
    if port is None or not isinstance(ip, str) or not is_target_host(ip):
        return SHAPE_TARGET
    return target_address(ip), port


def _config_targets(data, main=True):
    """({(ip, port)}, [`includes` entries], {shape, ...}) from a tunnel config's bytes, `main` for the file on frp's
    command line and false for one its `includes` names (frp follows only the main config's `includes`, so an included
    file's are checked for their shape and given as none); no shape means it was read whole. Those files hold tokens: the
    file is read by frp 0.72.0's own steps or it is a shape (TUNNEL_SHAPES), and nothing of it is kept.
    - A template (`{{`) is one: frp fills it in before it reads the text. So is INI, in a main config: frp asks go-ini
      first, and a `[common]` section line makes the whole file INI to it (`_ini_section`), even one inside a TOML
      string. Neither is read on: what the text says is not what frp reads.
    - The rest is TOML, read by tomli (the parser Python ships as `tomllib`), the same copy on every host: a file it
      refuses is a shape, so is one that is not UTF-8. frp's parser (go-toml) and tomli agreed on every file tried.
    - Names are folded as frp matches them, and two names that fold to one are a shape (`_fold`).
    - Every top-level name is one of FRP_TOP_NAMES. `includes` is a list of strings, for the caller to follow. `proxies`
      is a list of tables, each a service that gives a target (`_service_target`) or a shape; `proxies = []` names none.
      What else a file holds (visitors, a service's other keys, metadata) is frp's to check, and frp refuses a name it
      doesn't know in each of its tables.
    - A main config that holds nothing (empty, or comments only) is a shape: the program may not be frp. An included
      file with nothing in it publishes nothing, and frp takes it so.
    A file read whole that names no service publishes nothing (a visitors-only frpc). Where a file has a shape but
    parses, the targets it does give are still returned, for the card to review."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return set(), [], {SHAPE_TOML}
    if "{{" in text:
        return set(), [], {SHAPE_TEMPLATE}
    if main and any(_ini_section(line) == "common" for line in text.split("\n")):    # go-ini's line break, as TOML's
        return set(), [], {SHAPE_INI}
    shapes = set()
    try:
        tree = _fold(tomli.loads(text), shapes)
    except (ValueError, RecursionError):    # TOMLDecodeError is a ValueError, and so is an integer past Python's digit
        #   limit, which tomli lets through; RecursionError: nesting past tomli's limit or Python's stack
        return set(), [], {SHAPE_TOML}
    if main and not tree:
        shapes.add(SHAPE_EMPTY)
    if not set(tree) <= FRP_TOP_NAMES:    # a store, [common] in an include, a newer frp's name, another program's table
        shapes.add(SHAPE_NAME)
    entries = tree.get("includes", [])
    if not (isinstance(entries, list) and all(isinstance(e, str) for e in entries)):
        shapes.add(SHAPE_INCLUDES)
        entries = []
    services = tree.get("proxies", [])
    if not (isinstance(services, list) and all(isinstance(s, dict) for s in services)):
        shapes.add(SHAPE_PROXIES)
        services = []
    targets = set()
    for service in services:
        got = _service_target(service)
        if isinstance(got, str):
            shapes.add(got)
        else:
            targets.add(got)
    return targets, entries if main else [], shapes


def _include_files(entry, names):
    """The paths an `includes` entry (absolute by now) names, or None when they can't be listed: a literal folder and a
    file pattern on the base name. A wildcard in the folder is never expanded, and a pattern is only `*` and `?`: frp
    matches with Go's `filepath.Match` (`pkg/config/load.go`), whose `[` classes and `\\` escapes differ from Python's
    (`[^a]` is "not a" in Go and "^ or a" in `fnmatch`), so a pattern with either is a file list we can't take.
    `names(folder)` is asked of the folder as it is. The entry is split as frp splits it, with Go's `filepath.Dir` and
    `filepath.Base`, which both ignore a trailing slash: `/etc/t/conf.d/` is the file `conf.d` in the folder
    `/etc/t/conf.d` (frp loads a file named like its folder), where `os.path.split` would give an empty pattern."""
    folder = entry[:entry.rfind("/") + 1]    # filepath.Dir; normpath cleans it, as Go's Clean does
    pattern = entry.rstrip("/").rpartition("/")[2]    # filepath.Base; slashes only give "" here and "/" in Go: no file either way
    if any(c in folder for c in "*?[\\") or any(c in pattern for c in "[\\"):
        return None
    folder = os.path.normpath(folder)
    listing = names(folder)
    if listing is None:
        return None
    match = re.compile(fnmatch.translate(pattern)).match    # what fnmatchcase(n, pattern) does
    return [os.path.join(folder, n) for n in listing if match(n)]


TUNNEL_NO_CONFIG = "no config named"    # why a tunnel program's targets aren't known: how it was started
TUNNEL_ARGS = "started with options the reader doesn't read"    # anything but the one config flag (_config_file)
TUNNEL_OWN_ROOT = "in a root of its own"
TUNNEL_NOT_ROOT = "not run by root"
TUNNEL_UNREAD = "config not read"    # ... or a file that failed: missing, refused or past the limit alike, so a path the
#   walker refused is never looked at again
TUNNEL_INCLUDE = "an include not read"


def _changed_at(root, path, globs):
    """When a host file last changed, through the walker; None when it can't be opened. Its ctime, not its mtime: a copy
    that keeps the old mtime (`cp -p`, `rsync -t`) and a file renamed into place change it too, and nothing can set it
    back. It moves on a chmod, a chown, a touch or a new hard link as well. The latest of that and the ctime of each
    symlink the path passes: a link re-pointed at an older file changes the link, not the file."""
    ctimes = []
    try:
        fd = _open_contained(root, path, globs, ctimes=ctimes)
        if fd is None:
            return None
        try:
            return max(ctimes + [os.fstat(fd).st_ctime])
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return None


def tunnel_targets(procs, programs, read=None, root="/", names=None, unknown=None, changed=None, stamp=None,
                   booted=None):
    """{(ip, port)} the running tunnels in `procs` reach, from the configs on their command lines and the files their
    `includes` name, one level deep: frp reads `includes` from the main config only and takes only proxies from an
    included file (`pkg/config/load.go`, v0.72.0), so an included file's own `includes` is not followed. A file is read
    once as each role it has (a main config, an include): its result is kept, never its bytes, and one that is both
    (a main config its own `includes` match, or another program's include) is read twice. A config and an include go
    through the one reader (`_config_targets`). `read(path)` gives a file's bytes or None; by default through the
    walker, never an off-limits path, and TUNNEL_CONFIG_LIMIT bytes in all: a file that no longer fits isn't read.
    `names(folder)` gives a folder's sorted names, its sub-folders left out, or None; by default through the walker,
    which refuses an off-limits folder at the step that names it, before opening it. A relative path is against the
    process's /proc/<pid>/cwd. `unknown`, if given, gets (program, why) for each reason a program's targets aren't
    known: TUNNEL_NO_CONFIG or TUNNEL_ARGS (how it was started: with no argument, or with more than the one config flag,
    `_config_file`), TUNNEL_OWN_ROOT, TUNNEL_UNREAD or TUNNEL_INCLUDE for a file or folder that gave nothing, or the
    shape `_config_targets` found in a file it didn't read whole. A file read whole that names no service (visitors
    only, an `includes` that matches nothing, an included file of comments only) publishes nothing, which is known, so
    it is no reason.
    `changed`, if given, gets each program's Proc when a file its reading took in (its config, each include read)
    changed more than CHANGED_SLACK_S after the program started: frp read them when it started, so what it runs may
    differ from what was read now. A file an `includes` pattern now matches that came after the start is one of them;
    an included file removed since is not seen (its folder's own time moves with every other file in it, measured: an
    includes folder of many files, of which the pattern takes a few, gave mostly false lines). `stamp(path)` gives when
    a file changed (`_changed_at` by default), and `booted` the boot moment (`boot_moment()` by default). A file that
    wasn't read is already a reason in `unknown`, so it is never also changed; a program whose start can't be read (0)
    is never changed."""
    if read is None or names is None or (changed is not None and stamp is None):
        globs = hktool.off_limits()
    if changed is not None:
        if stamp is None:
            def stamp(path):
                return _changed_at(root, path, globs)
        if booted is None:
            booted = boot_moment()
        tick = os.sysconf("SC_CLK_TCK")
        stamps = {}
    if read is None:
        left = [TUNNEL_CONFIG_LIMIT]

        def read(path):
            data = _read(root, path, left[0], globs)
            left[0] -= len(data or b"")
            return data
    if names is None:
        def names(folder):    # a folder a pattern matches is passed over, not read as a file
            modes = folder_modes(folder, root)
            return None if modes is None else [n for n, mode in modes.items() if mode is None or not stat.S_ISDIR(mode)]
    targets, files, folders = set(), {}, {}

    def listed(folder):
        if folder not in folders:
            folders[folder] = names(folder)
        return folders[folder]

    def taken(path, config):
        """(targets, includes entries, shapes) of a file as a main config or an include, or None when it wasn't read.
        What is kept is that result, never the file's bytes: an `includes` folder may hold files of a megabyte each, and
        holding them all is memory a user who writes one of those files can make a root process spend."""
        if (path, config) not in files:
            try:
                data = read(path) if path.startswith("/") else None
            except OSError:
                data = None
            files[path, config] = None if data is None else _config_targets(data, config)
        return files[path, config]

    for p in procs:
        if os.path.basename(p.exe) not in programs:
            continue
        try:
            cwd = os.readlink(os.path.join(root, "proc", str(p.pid), "cwd"))
        except OSError:
            cwd = None

        def absolute(path):    # an empty entry is `.`, as frp's filepath.Dir and Base read it: it names no file
            return path if path.startswith("/") else os.path.join(cwd, path or ".") if cwd is not None else None

        main, how = _config_file(p.argv)
        whys, reached = [how] if how else [], set()    # this program's
        took = []    # the files its reading took in
        todo = [(absolute(main) or main, TUNNEL_UNREAD, True)] if main else []    # (file, why it failed, a config)
        while todo:
            path, failed, config = todo.pop()
            got = taken(path, config)
            if got is None:
                whys.append(failed)
                continue
            took.append(path)
            found, entries, shapes = got
            reached |= found
            whys.extend(shapes)
            for entry in entries:
                entry = absolute(entry)
                matches = _include_files(entry, listed) if entry else None
                if matches is None:
                    whys.append(TUNNEL_INCLUDE)
                todo.extend((match, TUNNEL_INCLUDE, False) for match in matches or ())
        targets |= reached
        program = os.path.basename(p.exe)
        if unknown is not None:
            unknown.extend((program, why) for why in sorted(set(whys)))
        if changed is not None and p.start:
            started = booted + p.start / tick
            for what in took:
                if what not in stamps:
                    stamps[what] = stamp(what)
            if any(stamps[what] is not None and stamps[what] > started + CHANGED_SLACK_S for what in took):
                changed.append(p)
    return targets


def sock_flags(sock, targets, ips):
    """The exposed:* words of one listener: `exposed:<proto>/<port>` when `beyond`, and `exposed:tunnel/<port>` when
    `tunneled`: a tunnel's target on this host (its addresses `ips`) reaches it, or reaches every listener. A target at
    another host's address is that host's to judge, whatever listens here on the same port."""
    flags = ["exposed:%s/%d" % (sock.proto, sock.port)] if beyond(sock) else []
    if tunneled(sock, targets, ips):
        flags.append("exposed:tunnel/%d" % sock.port)
    return flags


EVERY_LISTENER = ("*", 0)    # a target that reaches every listener here: what read_exposure gives the CVE watch and the
#   inventory for a tunnel whose targets aren't known (the user's picks, 2026-11-11: such a tunnel may publish any of
#   them, and the inventory's rows say so as the CVE watch counts them)


def tunneled(sock, targets, ips):
    """True when a tunnel's target on this host (`here`, by its addresses `ips` as own_ips spells them) reaches this
    listener, or `targets` holds EVERY_LISTENER. One rule, measured with frp 0.72.0 (tests/fixtures/tunnel-reach.json): a
    connection to an address is taken by the listener at that address or at any address of its IP version (`listening`),
    and a target is the addresses frp tries for it (`dialled`). A name we can't place may be any of them, so it reaches
    every listener on its port here. No named target reaches an SCTP listener: frp carries no SCTP."""
    if EVERY_LISTENER in targets:
        return True
    if sock.proto == "sctp":
        return False
    at, versions = listening(sock)
    for ip, port in targets:
        if port != sock.port or not here(ip, ips):
            continue
        tries = dialled(ip)
        if tries is None or any(a.version in versions and at in (None, a) for a in tries):
            return True
    return False


def exposed_flags(socks, targets, own):
    """{pid: [exposed:* words]}, each word once, for the listeners in `socks`."""
    ips = {_ip(a) for a in own}
    found = {}
    for sock in socks:
        for flag in sock_flags(sock, targets, ips):
            for pid in sock.pids:
                words = found.setdefault(pid, [])
                if flag not in words:
                    words.append(flag)
    return found


def read_exposure(host_procs, other_procs, run, root, silent):
    """(sockets, Tunnels): read_sockets and read_tunnels, for the tools that flag each listener (the CVE watch and the
    inventory). While a tunnel's targets aren't known, the targets hold EVERY_LISTENER: such a tunnel may publish any
    listener here, so each one counts as exposed through it, in both tools alike, until its config reads again. So
    they do with no tunnel-programs list (missing or unreadable): which programs carry a tunnel isn't known, and no
    one has said none does."""
    rc, socks, _ = read_sockets(run)
    if rc != 0:
        silent.append("sockets")
    tunnels = read_tunnels(host_procs, other_procs, run, root, silent, tunnel_programs())
    if tunnels.unknown or not tunnels.listed:
        tunnels = tunnels._replace(targets=tunnels.targets | {EVERY_LISTENER})
    return socks, tunnels


Tunnels = namedtuple("Tunnels", "targets ips unknown changed listed")
#   targets: {(ip, port)}; ips: this host's addresses (own_ips); unknown: [(tunnel program, why its targets aren't
#   known)], sorted; changed: [Proc] of each tunnel program a file of whose config changed since it started
#   (tunnel_targets); listed: False when the tunnel-programs list is missing, so no tunnel was looked for


def read_tunnels(host_procs, other_procs, run, root, silent, programs):
    """Tunnels, for the `programs` that carry a tunnel (tunnel_programs(), read once by the caller so one answer decides
    everything it does; None is no list): the one reading of the tunnels the CVE watch, the Security card and the
    inventory share, and the one place that decides a tunnel's targets are unknown: it was started with no config named
    or with more than the one config flag, or in a root of its own, or root doesn't run it (whoever does chooses its
    files, so none is opened), or a config or include failed or isn't a file the reader fully reads (`_config_file` and
    `_config_targets` read by one allow rule, so what they don't understand is unknown, never harmless; a file read
    whole that names no service publishes nothing, and that is known). The Security card takes it from here and raises
    one finding a program, and says which program's config changed since it started; read_exposure adds EVERY_LISTENER
    for the CVE watch and the inventory, which say why in a line (`unknown_text`) and stay whole. With no
    tunnel-programs list nothing is looked for (`listed` false), and each card says so (TUNNEL_NO_LIST): a state that
    lasts until the list is put back, so no run is incomplete for it; read_exposure counts every listener as exposed
    meanwhile, as for targets that aren't known."""
    if programs is None:
        return Tunnels(set(), set(), [], [], False)
    unknown, changed = [], []
    targets = tunnel_targets([p for p in host_procs if p.by_root], programs, root=root, unknown=unknown, changed=changed)
    for procs, why in (([p for p in host_procs if not p.by_root], TUNNEL_NOT_ROOT), (other_procs, TUNNEL_OWN_ROOT)):
        unknown += [(os.path.basename(p.exe), why) for p in procs if os.path.basename(p.exe) in programs]
    ips = set()
    if targets:
        ips, ok = own_ips(run)
        if not ok:
            silent.append("addresses")
    return Tunnels(targets, ips, sorted(set(unknown)), changed, True)


def container_flags(c, targets, ips, socks=None, vpn=False):
    """The exposed:* words of a container on a network of its own (a bridge), or on another's (its owner's ports and
    addresses, `Ctr.shares`): each published port's, as a listener's (`sock_flags`), and `exposed:tunnel/<port>` for
    each tunnel target at one of its own addresses (`container_at`), which frp on this host reaches without any port
    published. A target named by a host name is never placed at a container (`dialled`). While a tunnel's targets aren't
    known (EVERY_LISTENER), a running container with an address (its own, or its owner's when it shares that network)
    is reached by it as every listener on the host is: `exposed:tunnel/*`, whatever it listens on. With `vpn` (its
    network has a VPN interface, `has_vpn`), whatever the VPN forwards reaches every listener there beyond loopback,
    since which port it forwards, if any, isn't read (the user's pick, 2026-12-05): `exposed:vpn/*`, one word, as the
    dozens of unconnected UDP sockets a program may hold, on ports that change every run, would otherwise each be one.
    Without `socks` these are the words of the whole container (the inventory's). With them, a process's listeners in
    the container's network namespace, its owner's for a sharer (`listens`), they are the words of the ways in that
    reach one of those (`_reaches`), which the CVE watch counts it exposed through; `tunnel/*` reaches every one, and
    `vpn/*` every one not bound to loopback alone."""
    flags = []
    for proto, addr, port, inner in c.ports:
        if port and _reaches(socks, proto, inner):
            flags += [f for f in sock_flags(Sock(proto, addr or "*", "", port, [], ()), targets, ips) if f not in flags]
    if vpn and (socks is None or any(not loopback for _, _, loopback in socks)):
        flags.append("exposed:vpn/*")
    if EVERY_LISTENER in targets:
        if c.addresses:
            flags = [f for f in flags if not f.startswith("exposed:tunnel/")] + ["exposed:tunnel/*"]
        return flags
    for ip, port in sorted(targets, key=lambda t: (t[1], t[0])):
        flag = "exposed:tunnel/%d" % port
        if flag not in flags and _reaches(socks, "", port) and container_at([c], ip, ips) is not None:
            flags.append(flag)
    return flags


def _reaches(socks, proto, port):
    """Whether a way into a container at its own address and `port` (a published port's container port by its
    `proto`; a tunnel target's by either, "") reaches one of `socks` (`listens`), or None, every listener. Docker's NAT
    and its proxy, podman's bridge and frp all deliver to the container's address, so a listener bound to a loopback
    address alone isn't reached. Where that can't be told, it is: a container port that didn't read (0), a protocol
    whose listeners aren't read (sctp), and a listener whose address didn't read."""
    if socks is None or not port or proto not in ("", "tcp", "udp"):
        return True
    return any(p is None or (p == port and proto in ("", kind) and not loopback) for kind, p, loopback in socks)


def container_at(ctrs, ip, ips):
    """The running container of `ctrs` that holds a tunnel target's address (as target_address spells it), or None:
    for an address only, never a name, and never one this host holds itself (`here`, by its addresses `ips`: a container
    on the host's network has no address of its own, and one that reports an address of the host's is the host's). Of
    an owner and those on its network (`shares`), all holding its address, it is the owner."""
    tries = dialled(ip)    # None for a name, and EVERY_LISTENER's `*` is none either; two for `localhost` and `::`
    if tries is None or len(tries) != 1 or here(ip, ips):
        return None
    held = [c for c in ctrs if c.pid and str(tries[0]) in c.addresses]
    return next((c for c in held if not c.shares), held[0] if held else None)    # the owner, not one on its network


def unknown_text(unknown):
    """`tunneld (a template), tunnelc (no config named)`: each program and why, its whys joined."""
    whys = {}
    for program, why in unknown:
        whys.setdefault(clean_name(program), []).append(why)
    return ", ".join("%s (%s)" % (p, ", ".join(w)) for p, w in sorted(whys.items()))


def unclaimed(socks, procs, taken, targets, ips):
    """`name:port` of each exposed listener held by a pid not in `taken`, and `kernel:<port>` of one the kernel holds.
    `taken` is what the caller has accounted for: the host's processes (the inventory leaves out an owned process whose
    package has no row, when the package list was answered) and the members of a host-network container. What is left
    is a process with a root and a mount namespace of its own that no container claims and that isn't chrooted into a
    folder of the host's tree, and one whose root can't be read (`processes` and `chrooted` skip it). A card line says
    so, since a row would be a false "not exposed". Only a listener in the host's network namespace is in `socks` at
    all: one in a network namespace of its own (a container with an address of its own) is never seen."""
    comm = {p.pid: p.comm for p in procs}
    found = set()
    for sock in socks:
        if not sock_flags(sock, targets, ips):
            continue
        for pid in sock.pids or [None]:
            if pid is None:
                found.add("kernel:%d" % sock.port)
            elif pid not in taken:
                found.add("%s:%d" % (clean_name(comm.get(pid) or (sock.names or ["pid %d" % pid])[0], 20), sock.port))
    return found

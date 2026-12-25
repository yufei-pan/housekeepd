"""Runs one tool on one host: the tool's overlaid files, the overlaid _lib and the host's off-limits.txt go as a
tar to WRAPPER (Python 3.9), which runs on the host itself (locally, or over ssh), unpacks the tar in a temp dir,
runs `run` with a timeout and reports the run's rusage on stderr."""
import codecs
from dataclasses import dataclass
import io
import json
import os
from pathlib import Path
import re
import select
import shlex
import subprocess
import tarfile
import threading
import time
from typing import Callable

from hkcore.config import Host
from hkcore.toolspec import Tool, expected_list, overlay_files, tool_files

OUTPUT_CAP = 1 << 20
#   it counts a run's raw stdout, before rows and images leave the text: the largest raw output in the fleet is the
#   inventory tool's on its largest host, about 136 KB (2,941 rows, 2026-11-14), 7.7 times under it, and the next is
#   the CVE watch's --detail output, 24 KB; it bounds a runaway tool's memory
STDERR_TAIL = 4096
#   display: a failure line's last lines
SSH_SETUP_S = 25       # core-side limit = tool.timeout + this: ssh connect (10 s) + the wrapper's 5 s grace + margin
DRAIN_S = 2            # how long the readers may take once the wrapper has exited
#   the readers end with the pipe; no run in the measured week needed more
READ_DATA_MAX = 1 << 30    # RLIMIT_DATA of every process of a tool without `changes`
#   what it maps to write to (its heap, 8 MiB for each thread's stack), so a source that sends without end ends that run
#   and nothing else. The largest of 192,630 runs to 2026-12-24 held 177 MiB in memory; what is mapped is more, and the
#   most seen is about 640 MiB (`npm ls -g`, which the inventory tool runs, on one host), so 1 GiB is 1.6 times that; node,
#   docker and ssh start under it too. A `changes` tool may start something big
CONTROL_PERSIST = "5m"
#   the host card asks each host every minute, so the shared connection lasts while housekeepd watches, and ends soon after
ALIVE_S = 10
#   ssh asks a silent host this often and gives up after 3 unanswered, 40 s: inside the 55 s the host card's run gets (its 30 s
#   and SSH_SETUP_S), so a host that went away reads as unreachable, and not as a run the core had to kill, which says nothing
CONTROL_FOLDER = re.compile(r"/[A-Za-z0-9/._+-]*")
CONTROL_WORD = re.compile(r"[A-Za-z0-9._+-]+")
#   a folder, and a user or host name, that a ControlPath can hold as it is (no blank, quote, `%` or `$`)
CONTROL_PATH_MAX = 90
#   a socket's path ends at 107 characters, and ssh first makes it as <ControlPath>.<16 characters>
SSH_REMARKS = ("ControlSocket ", "mux_client_", "Warning: Permanently added ")
#   how ssh starts what it says on stderr about a shared connection it could not use and a key it has just kept, while the
#   run goes on: never why a run failed
RUSAGE = b"HK-RUSAGE "
INCOMPLETE = 3         # a tool's exit when one of its sources did not answer (see hktool.INCOMPLETE)

# Python 3.9 (the oldest a watched host may have). argv: timeout host tool detail(1|0) by_hand(1|0) data(bytes, 0 for no
# limit) k=v ...; stdin: the tar.
WRAPPER = r'''
import io, json, os, resource, shutil, signal, subprocess, sys, tarfile, tempfile, time


def signal_group(pgid, sig):
    """False when nothing is left in the group to signal."""
    try:
        os.killpg(pgid, sig)
        return True
    except (ProcessLookupError, PermissionError):
        return False


def end_group(proc, grace):
    """SIGTERM to the run's whole process group, SIGKILL after `grace` s to whatever is left; reaps run."""
    signal_group(proc.pid, signal.SIGTERM)
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        proc.poll()
        if not signal_group(proc.pid, 0):
            return
        time.sleep(0.05)
    signal_group(proc.pid, signal.SIGKILL)
    proc.wait()


def main(argv):
    timeout, host, tool, detail, by_hand, most = float(argv[0]), argv[1], argv[2], argv[3] == "1", argv[4], int(argv[5])
    data = sys.stdin.buffer.read()
    work = tempfile.mkdtemp(prefix="hk-")
    try:
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            if hasattr(tarfile, "data_filter"):
                tar.extractall(work, filter="data")
            else:
                tar.extractall(work)
        env = dict(os.environ, HK_HOST=host, HK_TOOL=tool, HK_BY_HAND=by_hand, PYTHONPATH=work,
                   PYTHONDONTWRITEBYTECODE="1")
        cmd = [os.path.join(work, "run")] + (["--detail"] if detail else []) + argv[6:]
        if most:    # on this process, before it starts run, so everything the run starts has it
            hard = resource.getrlimit(resource.RLIMIT_DATA)[1]
            resource.setrlimit(resource.RLIMIT_DATA, (most if hard == resource.RLIM_INFINITY else min(most, hard), hard))
        try:
            proc = subprocess.Popen(cmd, cwd=work, stdin=subprocess.DEVNULL, env=env, start_new_session=True)
        except OSError as e:
            sys.stderr.write("cannot start run: %s\n" % e)
            return 127
        timed_out = False
        try:
            proc.wait(timeout)
            code = proc.returncode
            end_group(proc, 2)       # sweeps up what run left behind, even re-parented to init
        except subprocess.TimeoutExpired:
            end_group(proc, 5)
            code, timed_out = 124, True
        if code < 0:
            code = 128 - code
        u = resource.getrusage(resource.RUSAGE_CHILDREN)
        ru = {"utime": u.ru_utime, "stime": u.ru_stime, "maxrss_kb": u.ru_maxrss}
        if timed_out:
            ru["timed_out"] = True
        sys.stderr.write("\nHK-RUSAGE %s\n" % json.dumps(ru))
        return code
    finally:
        shutil.rmtree(work, ignore_errors=True)


sys.exit(main(sys.argv[1:]))
'''


@dataclass
class RunResult:
    tool: str
    host: str
    started: float
    ended: float
    exit: int | None
    timed_out: bool
    unreachable: bool
    output: str
    truncated: bool
    stderr_tail: str
    cpu_s: float | None
    maxrss_kb: int | None
    reason: str | None
    run_id: int | None = None    # the store's run row; set by the engine
    rows: list | None = None    # an inventory block's rows, None with no block; set by the engine
    rows_whole: bool = True    # False when a block never closed: its missing rows say nothing
    detail: bool = False    # it ran with --detail; set by the engine

    @property
    def ok(self):
        return self.exit == 0 and not self.timed_out and not self.unreachable

    @property
    def incomplete(self):
        """The tool ran and printed what it could, but one of its sources did not answer (exit 3)."""
        return self.exit == INCOMPLETE and not self.timed_out and not self.unreachable

    @property
    def wall_s(self):
        return self.ended - self.started


OFF_LIMITS_FILE = "off-limits.txt"    # hktool.OFF_LIMITS_FILE
HOSTS_LINES = "hosts.txt"    # the host card's site data: each line's first word names the host it is about


def off_limits_text(globs) -> bytes:
    """The host's off-limits globs as off-limits.txt: one per line (empty when it has none)."""
    return "".join("%s\n" % g for g in globs).encode("utf-8")


def bundle(files: dict[str, Path], lib_files: dict[str, Path], off_limits, host: str) -> bytes:
    """An in-memory tar for a run on `host`: off-limits.txt from `off_limits` (the host's globs, written even when there
    are none), the lib files, then the tool's files (relative path -> source file, as toolspec.overlay_files gives them).
    A tool file wins a name clash with a lib file; neither can replace off-limits.txt. What the site wrote down about
    another host stays here: of the `expected/<host>.txt` lists only the host's own goes (toolspec.expected_list), and of
    hosts.txt only its own lines. Modes are kept, the owner is root."""
    def another(rel):
        return rel.startswith("expected/") and rel.endswith(".txt") and rel != expected_list(host)

    def own_lines(path):
        return b"".join(line + b"\n" for line in Path(path).read_bytes().splitlines()
                        if line.split()[:1] and line.split()[0].lower() == host.lower().encode())

    def owner(info):
        info.uid = info.gid = 0
        info.uname = info.gname = "root"
        return info

    def put(name, data):
        info = owner(tarfile.TarInfo(name))
        info.size, info.mode, info.mtime = len(data), 0o644, int(time.time())
        tar.addfile(info, io.BytesIO(data))

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        put(OFF_LIMITS_FILE, off_limits_text(off_limits))
        for rel, path in [*((r, p) for r, p in lib_files.items() if r not in files), *files.items()]:
            if rel == HOSTS_LINES:
                put(rel, own_lines(path))
            elif rel != OFF_LIMITS_FILE and not another(rel):
                tar.add(path, arcname=rel, recursive=False, filter=owner)
    return buf.getvalue()


def _tool_tar(tool: Tool, lib_dirs, host: Host) -> bytes:
    """bundle() for a run on `host`. `lib_dirs` are the `_lib` folders pinned at start
    (toolspec.present_dirs); they and the tool's layers are walked strictly, so a site folder that has gone away
    (an install's swap, a half-installed copy) fails the run, never quietly runs the public files alone."""
    return bundle(tool_files(tool), overlay_files(lib_dirs), host.off_limits, host.name)


def wrapper_argv(python: str, tool: Tool, host: str, detail: bool, args: dict[str, str],
                 by_hand: bool = False) -> list[str]:
    # -I: nothing beside it is imported, such as a stray json.py in the folder a login starts in
    return [python, "-I", "-c", WRAPPER, str(tool.timeout), host, tool.name, "1" if detail else "0", "1" if by_hand else "0",
            str(0 if tool.changes else READ_DATA_MAX)] + ["%s=%s" % (k, v) for k, v in args.items()]


def _control_path(runtime, user: str, name: str):
    """The socket of the connection that the runs on the host `name` as `user` share, or None when a ControlPath can't
    hold it: ssh refuses one that is too long or has a blank, and reads `%` and `$` as its own. It is named by the host's
    name in hosts.toml, which is its own: ssh's `%C` is the same for two entries that reach one address in different ways
    (a ProxyCommand, a HostKeyAlias)."""
    folder = str(runtime or "")
    path = "%s/ssh-%s@%s" % (folder, user, name)
    if (CONTROL_FOLDER.fullmatch(folder) and CONTROL_WORD.fullmatch(user) and CONTROL_WORD.fullmatch(name)
            and len(path) <= CONTROL_PATH_MAX):
        return path
    return None


def ssh_argv(host: Host, user: str, remote: list[str], ssh: str = "ssh", runtime=None) -> list[str]:
    """The ssh command for one run. ssh takes the first value it reads of an option, so the host's own `ssh_options` win
    over what follows them, and all of it over the person's ssh config. A host whose key changed is refused, a new one's
    is kept (accept-new). The runs on a host share one connection per user, housekeepd's own (_control_path): its socket
    is in `runtime`, the folder of housekeepd's own socket, since a connection someone else opened checked the key by
    that one's options, and one housekeepd opened for others would end with it."""
    options = ["StrictHostKeyChecking=accept-new", "ServerAliveInterval=%d" % ALIVE_S, "ServerAliveCountMax=3"]
    shared = _control_path(runtime, user, host.name)
    if shared:
        options += ["ControlPath=" + shared, "ControlMaster=auto", "ControlPersist=" + CONTROL_PERSIST]
    else:
        options.append("ControlPath=none")
    return [ssh, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", *host.ssh_options,
            *(x for o in options for x in ("-o", o)), "-l", user, host.address,
            " ".join(shlex.quote(a) for a in remote)]


class _Output:
    """Keeps stdout up to OUTPUT_CAP bytes and passes each kept line to on_output."""
    limit = 1 << 16

    def __init__(self, on_output):
        self.parts, self.size, self.truncated, self.on_output = [], 0, False, on_output
        self.decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

    def add(self, text):
        if not text or self.truncated:
            return
        n = len(text.encode())
        if self.size + n > OUTPUT_CAP:
            self.truncated = True
            return
        self.parts.append(text)
        self.size += n
        if self.on_output is not None:
            try:
                self.on_output(text)
            except Exception:
                self.on_output = None    # a broken listener must not stall the run

    def piece(self, data):
        self.add(self.decoder.decode(data))

    def end(self):
        self.add(self.decoder.decode(b"", final=True))


class _Stderr:
    """Keeps the last STDERR_TAIL bytes of stderr and the wrapper's HK-RUSAGE line (taken out of the tail)."""
    limit = STDERR_TAIL

    def __init__(self):
        self.tail, self.rusage = b"", None

    def piece(self, data):
        if data.startswith(RUSAGE) and data.endswith(b"\n"):
            try:
                self.rusage = json.loads(data[len(RUSAGE):])
                return
            except ValueError:
                pass
        self.tail = (self.tail + data)[-STDERR_TAIL:]

    def end(self):
        pass


def _pump(stream, sink, stop):
    """Feeds sink.piece() each line of stream (a line longer than sink.limit in sink.limit pieces) until EOF
    or `stop` is set, then closes the stream: a straggler still writing gets SIGPIPE instead of blocking."""
    fd, buf = stream.fileno(), b""
    ready = select.poll()    # not select(), which refuses a file number of 1024 and up (the unit's LimitNOFILE is higher)
    ready.register(fd, select.POLLIN)
    try:
        while not stop.is_set():
            if not ready.poll(100):    # ms
                continue
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                break
            buf += chunk
            start = 0
            while True:
                i = buf.find(b"\n", start, start + sink.limit)
                if i >= 0:
                    cut = i + 1
                elif len(buf) - start >= sink.limit:
                    cut = start + sink.limit
                else:
                    break
                sink.piece(buf[start:cut])
                start = cut
            buf = buf[start:]
        if buf:
            sink.piece(buf)
        sink.end()
    finally:
        stream.close()


def _thread(target, *args):
    t = threading.Thread(target=target, args=args, daemon=True)
    t.start()
    return t


def _feed(stdin, data):
    try:
        stdin.write(data)
        stdin.close()
    except OSError:
        pass    # ssh gave up; its exit code and stderr say why


def run_tool(tool: Tool, host: Host, args: dict[str, str], detail: bool, *, lib_dirs,
             env: dict[str, str], on_output: Callable[[str], None] | None = None, by_hand: bool = False,
             runtime=None, ssh: str = "ssh", local_python: str = "/usr/bin/python3") -> RunResult:
    """Run `tool` on `host` and wait for it. Never raises for a failing tool or host: the result says what
    happened. on_output is called from a reader thread with each line of output as it arrives, newline
    included (so the pieces join to `output`); a single line longer than 64 KiB arrives in 64 KiB pieces.
    Output past OUTPUT_CAP is neither kept nor passed on. `by_hand` says a person asked for this run itself (the tool
    reads it with hktool.by_hand()); `runtime` is the folder of housekeepd's own socket (ssh_argv)."""
    if host.local:
        argv = wrapper_argv(local_python, tool, host.name, detail, args, by_hand)
        if tool.user and tool.user != "root":
            argv = ["runuser", "-u", tool.user, "--"] + argv
    else:
        argv = ssh_argv(host, tool.user, wrapper_argv("python3", tool, host.name, detail, args, by_hand), ssh, runtime)
    limit = tool.timeout + SSH_SETUP_S
    out, err = _Output(on_output), _Stderr()
    started = time.time()
    try:
        data = _tool_tar(tool, lib_dirs, host)
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env={**os.environ, **env})
    except OSError as e:
        why = "%s: %s" % (e.filename, e.strerror) if e.filename and e.strerror else e
        return RunResult(tool.name, host.name, started, time.time(), None, False, False, "", False, "", None, None,
                         "cannot start: %s" % why)
    stop = threading.Event()
    readers = [_thread(_pump, proc.stdout, out, stop), _thread(_pump, proc.stderr, err, stop)]
    _thread(_feed, proc.stdin, data)
    killed = False
    try:
        proc.wait(timeout=limit)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        killed = True
    drained = time.monotonic() + DRAIN_S
    for r in readers:
        r.join(max(0.0, drained - time.monotonic()))
    stop.set()    # a straggler that escaped the group kill may still hold the pipes: close them
    for r in readers:
        r.join(1)
    ended = time.time()
    out.on_output = None
    code = None if killed else (128 - proc.returncode if proc.returncode < 0 else proc.returncode)
    tail = err.tail.decode("utf-8", errors="replace").strip()
    if not host.local:
        tail = "\n".join(line for line in tail.splitlines() if not line.startswith(SSH_REMARKS)).strip()
    last = tail.splitlines()[-1].strip() if tail else ""
    unreachable = not host.local and code == 255 and err.rusage is None
    timed_out = killed or bool(isinstance(err.rusage, dict) and err.rusage.get("timed_out"))
    if timed_out:
        reason = "timed out after %g s" % (limit if killed else tool.timeout)
    elif unreachable:
        reason = "unreachable: " + (last or "ssh exit 255")
    elif code == INCOMPLETE:
        reason = "incomplete" + (": " + last if last else " (a source did not answer)")
    elif code != 0:
        reason = "exit %d" % code + (": " + last if last else "")
        if last == "MemoryError" and not tool.changes:
            reason += " (a tool that only reads may hold 1 GiB)"
    else:
        reason = None
    ru = err.rusage if isinstance(err.rusage, dict) else {}
    try:
        cpu_s = float(ru["utime"]) + float(ru["stime"])
        maxrss_kb = int(ru["maxrss_kb"])
    except (KeyError, TypeError, ValueError):
        cpu_s = maxrss_kb = None
    return RunResult(tool.name, host.name, started, ended, code, timed_out, unreachable, "".join(out.parts),
                     out.truncated, tail, cpu_s, maxrss_kb, reason)

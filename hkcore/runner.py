"""Runs one tool on one host: the tool folder and hktool.py go as a tar to WRAPPER (Python 3.9), which
runs on the host itself (locally, or over ssh), unpacks the tar in a temp dir, runs `run` with a timeout
and reports the run's rusage on stderr."""
import codecs
from dataclasses import dataclass
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import tarfile
import threading
import time
from typing import Callable

from hkcore.config import Host
from hkcore.toolspec import Tool

OUTPUT_CAP = 1 << 20
STDERR_TAIL = 4096
SSH_SETUP_S = 15       # the core-side limit is tool.timeout + this
DRAIN_S = 2            # how long the readers may take once the wrapper has exited
RUSAGE = b"HK-RUSAGE "

# Python 3.9 (vps). argv: timeout host tool detail(1|0) out_dir|- k=v ...; stdin: the tar.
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
    timeout, host, tool, detail, out = float(argv[0]), argv[1], argv[2], argv[3] == "1", argv[4]
    data = sys.stdin.buffer.read()
    work = tempfile.mkdtemp(prefix="hk-")
    try:
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            if hasattr(tarfile, "data_filter"):
                tar.extractall(work, filter="data")
            else:
                tar.extractall(work)
        env = dict(os.environ, HK_HOST=host, HK_TOOL=tool, PYTHONPATH=work, PYTHONDONTWRITEBYTECODE="1")
        if out != "-":
            env["HK_OUT"] = out
        cmd = [os.path.join(work, "run")] + (["--detail"] if detail else []) + argv[5:]
        try:
            proc = subprocess.Popen(cmd, cwd=work, stdin=subprocess.DEVNULL, env=env, start_new_session=True)
        except OSError as e:
            sys.stderr.write("cannot start run: %s\n" % e)
            return 127
        try:
            proc.wait(timeout)
            code = proc.returncode
            end_group(proc, 2)       # sweeps up what run left behind, even re-parented to init
        except subprocess.TimeoutExpired:
            end_group(proc, 5)
            code = 124
        if code < 0:
            code = 128 - code
        u = resource.getrusage(resource.RUSAGE_CHILDREN)
        sys.stderr.write("\nHK-RUSAGE %s\n" % json.dumps(
            {"utime": u.ru_utime, "stime": u.ru_stime, "maxrss_kb": u.ru_maxrss}))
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

    @property
    def ok(self):
        return self.exit == 0 and not self.timed_out and not self.unreachable

    @property
    def wall_s(self):
        return self.ended - self.started


def bundle(tool_dir: Path, lib_dir: Path) -> bytes:
    """An in-memory tar of the tool folder (modes kept, __pycache__ left out) plus hktool.py at the top."""
    def owner(info):
        info.uid = info.gid = 0
        info.uname = info.gname = "root"
        return info

    tool_dir = Path(tool_dir)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for path in sorted(tool_dir.rglob("*")):
            rel = path.relative_to(tool_dir)
            if "__pycache__" not in rel.parts:
                tar.add(path, arcname=str(rel), recursive=False, filter=owner)
        tar.add(Path(lib_dir) / "hktool.py", arcname="hktool.py", filter=owner)
    return buf.getvalue()


def wrapper_argv(python: str, timeout: float, host: str, tool: str, detail: bool, out_dir: str | None,
                 args: dict[str, str]) -> list[str]:
    return [python, "-c", WRAPPER, str(timeout), host, tool, "1" if detail else "0", out_dir or "-"] + [
        "%s=%s" % (k, v) for k, v in args.items()]


def ssh_argv(host: Host, user: str, remote: list[str], ssh: str = "ssh") -> list[str]:
    return [ssh, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", *host.ssh_options, "-l", user, host.address,
            " ".join(shlex.quote(a) for a in remote)]


class _Output:
    """Keeps stdout up to OUTPUT_CAP bytes and passes each kept line to on_output."""

    def __init__(self, on_output):
        self.parts, self.size, self.truncated, self.on_output = [], 0, False, on_output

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

    def read(self, stream):
        dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
        for piece in iter(lambda: stream.readline(1 << 16), b""):
            self.add(dec.decode(piece))
        self.add(dec.decode(b"", final=True))


class _Stderr:
    """Keeps the last STDERR_TAIL bytes of stderr and the wrapper's HK-RUSAGE line (taken out of the tail)."""

    def __init__(self):
        self.tail, self.rusage = b"", None

    def read(self, stream):
        for piece in iter(lambda: stream.readline(STDERR_TAIL), b""):
            if piece.startswith(RUSAGE) and piece.endswith(b"\n"):
                try:
                    self.rusage = json.loads(piece[len(RUSAGE):])
                    continue
                except ValueError:
                    pass
            self.tail = (self.tail + piece)[-STDERR_TAIL:]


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


def run_tool(tool: Tool, host: Host, args: dict[str, str], detail: bool, *, lib_dir: Path, out_dir: Path | None,
             env: dict[str, str], on_output: Callable[[str], None] | None = None, ssh: str = "ssh",
             local_python: str = "/usr/bin/python3") -> RunResult:
    """Run `tool` on `host` and wait for it. Never raises for a failing tool or host: the result says what
    happened. on_output gets each line of output (with its newline) as it arrives, from a reader thread."""
    if host.local:
        argv = wrapper_argv(local_python, tool.timeout, host.name, tool.name, detail,
                            str(out_dir) if out_dir is not None else None, args)
        if tool.user and tool.user != "root":
            argv = ["runuser", "-u", tool.user, "--"] + argv
    else:
        argv = ssh_argv(host, tool.user, wrapper_argv("python3", tool.timeout, host.name, tool.name, detail, None,
                                                      args), ssh)
    limit = tool.timeout + SSH_SETUP_S
    out, err = _Output(on_output), _Stderr()
    started = time.time()
    try:
        data = bundle(tool.path, lib_dir)
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env={**os.environ, **env})
    except OSError as e:
        return RunResult(tool.name, host.name, started, time.time(), None, False, False, "", False, "", None, None,
                         "cannot start: %s" % e)
    readers = [_thread(out.read, proc.stdout), _thread(err.read, proc.stderr)]
    _thread(_feed, proc.stdin, data)
    killed = False
    try:
        proc.wait(timeout=limit)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        killed = True
    for r in readers:
        r.join(DRAIN_S)
    ended = time.time()
    out.on_output = None    # a straggler holding the pipe adds nothing after we return
    code = None if killed else (128 - proc.returncode if proc.returncode < 0 else proc.returncode)
    tail = err.tail.decode("utf-8", errors="replace").strip()
    last = tail.splitlines()[-1].strip() if tail else ""
    unreachable = not host.local and code == 255 and err.rusage is None
    timed_out = killed or code == 124
    if timed_out:
        reason = "timed out after %g s" % (limit if killed else tool.timeout)
    elif unreachable:
        reason = "unreachable: " + (last or "ssh exit 255")
    elif code != 0:
        reason = "exit %d" % code + (": " + last if last else "")
    else:
        reason = None
    ru = err.rusage or {}
    try:
        cpu_s = float(ru["utime"]) + float(ru["stime"])
        maxrss_kb = int(ru["maxrss_kb"])
    except (KeyError, TypeError, ValueError):
        cpu_s = maxrss_kb = None
    return RunResult(tool.name, host.name, started, ended, code, timed_out, unreachable, "".join(out.parts),
                     out.truncated, tail, cpu_s, maxrss_kb, reason)

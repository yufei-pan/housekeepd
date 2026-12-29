"""Shared test helpers for housekeepd. `python3 hk_testlib.py fake-ntfy --port P --log FILE` serves a
FakeNtfy that appends each POST as a JSON line (nothing leaves this machine)."""
import argparse
from concurrent.futures import Future
from dataclasses import dataclass, field
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.machinery
import importlib.util
import itertools
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys
import threading
import time

HK = Path(__file__).resolve().parents[1]
HOSTS_TOML = HK / "tests" / "hosts.toml"    # the made-up test fleet; public tests never read a site's hosts.toml
FEED_FIXTURES = HK / "tests" / "fixtures" / "cve"    # cut from what the public feeds answered

_py39 = []


def py39():
    """Path of a Python 3.9 interpreter (from `uv python find 3.9`), or None; tests needing it skip."""
    if not _py39:
        try:
            r = subprocess.run(["uv", "python", "find", "3.9"], capture_output=True, text=True, timeout=30)
            path = r.stdout.strip() if r.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            path = ""
        _py39.append(path if path and os.access(path, os.X_OK) else None)
    return _py39[0]


def load_run(tool, root=None):
    """Import <root>/<tool>/run as a module (the file has no .py suffix); root defaults to housekeepd/tools. A module beside it
    is found, as in a run."""
    path = str(Path(root or HK / "tools") / tool / "run")
    if str(Path(path).parent) not in sys.path:
        sys.path.append(str(Path(path).parent))
    loader = importlib.machinery.SourceFileLoader("hk_tool_" + tool.replace("-", "_"), path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def modules_folder(root, packaged=(), bare=(), left=(), files=()):
    """A pacman host's kernel modules folder (`/usr/lib/modules`) under root, in the shape read on an Arch Linux host
    and an Arch Linux ARM one (2026-11-17), with made-up releases; returns its path. packaged {release: pkgbase}: a
    kernel package's folder (`pkgbase`, `modules.order`, `vmlinuz`, a `kernel` folder); bare: a kernel with no
    `pkgbase` (a self-built one, or an Arch Linux ARM generic one); left: a folder an upgrade left behind (DKMS output,
    no `modules.order`, no `pkgbase`); files: plain files beside them."""
    m = Path(root) / "modules"
    m.mkdir(parents=True, exist_ok=True)
    for release, kind in dict(packaged).items():
        (m / release / "kernel").mkdir(parents=True, exist_ok=True)
        (m / release / "pkgbase").write_text(kind + "\n")
        (m / release / "modules.order").write_text("kernel/fs/x.ko\n")
        (m / release / "vmlinuz").write_text("")
    for release in bare:
        (m / release / "kernel").mkdir(parents=True, exist_ok=True)
        (m / release / "modules.order").write_text("kernel/fs/x.ko\n")
    for release in left:
        (m / release / "updates" / "dkms").mkdir(parents=True, exist_ok=True)
    for name in files:
        (m / name).write_text("x\n")
    return str(m)


def make_tool(dir, name, toml, run):
    """Create <dir>/<name>/tool.toml and an executable <dir>/<name>/run; returns the tool folder."""
    folder = Path(dir) / name
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "tool.toml").write_text(toml)
    script = folder / "run"
    script.write_text(run)
    script.chmod(0o755)
    return folder


_FAKE_SSH = '''#!%(python)s
"""A stand-in for ssh: skips -o X and -l U, logs its argv, refuses down.invalid, else runs the command."""
import json, os, sys
args = sys.argv[1:]
with open(%(log)r, "a") as f:
    f.write(json.dumps(args) + "\\n")
rest = []
i = 0
while i < len(args):
    if args[i] in ("-o", "-l"):
        i += 2
        continue
    rest.append(args[i])
    i += 1
address, command = rest[0], " ".join(rest[1:])
if address == "down.invalid":
    sys.stderr.write("ssh: connect to host down.invalid port 22: Connection refused\\n")
    sys.exit(255)
env = {k: os.environ[k] for k in ("HOME", "TMPDIR") if k in os.environ}    # like ssh: not the caller's env
env["PATH"] = %(bin)r + ":/usr/bin:/bin"
os.execve("/bin/sh", ["sh", "-c", command], env)
'''


def make_fake_ssh(dir):
    """Write <dir>/ssh (see _FAKE_SSH) and <dir>/bin/python3 -> py39(); returns the ssh path.
    Skips the calling test when there is no Python 3.9."""
    py = py39()
    if py is None:
        import pytest
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    dir = Path(dir)
    (dir / "bin").mkdir(parents=True, exist_ok=True)
    link = dir / "bin" / "python3"
    if not link.exists():
        link.symlink_to(py)
    ssh = dir / "ssh"
    ssh.write_text(_FAKE_SSH % {"python": sys.executable, "log": str(dir / "ssh.log"), "bin": str(dir / "bin")})
    ssh.chmod(0o755)
    return ssh


def record_syncs(monkeypatch):
    """The order of every os.fsync, os.rename and os.replace from here on, as [("fsync", real path) | ("rename", src, dst)].
    A crash can't be staged in a test, so what a durable write promises is its order: data fsynced, then the
    rename, then the folder that holds the new name."""
    events = []
    real_fsync, real_rename, real_replace = os.fsync, os.rename, os.replace

    def fsync(fd):
        events.append(("fsync", os.path.realpath("/proc/self/fd/%d" % fd)))
        return real_fsync(fd)

    def rename(src, dst, **k):
        events.append(("rename", os.path.realpath(src), os.path.join(os.path.realpath(os.path.dirname(dst)),
                                                                     os.path.basename(dst))))
        return real_rename(src, dst, **k)

    def replace(src, dst, **k):    # os.replace is the same rename, over an existing name
        events.append(("rename", os.path.realpath(src), os.path.join(os.path.realpath(os.path.dirname(dst)),
                                                                     os.path.basename(dst))))
        return real_replace(src, dst, **k)
    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "rename", rename)
    monkeypatch.setattr(os, "replace", replace)
    return events


def tree_paths(folder):
    """The folder, and every file and folder under it, as real paths: what a durable rename must have fsynced."""
    out = [os.path.realpath(folder)]
    for base, dirs, names in os.walk(folder):
        out += [os.path.join(os.path.realpath(base), n) for n in dirs + names]
    return out


def wait_until(fn, timeout=30.0, every=0.02):
    """Call fn until it returns something true, and return that; AssertionError with its last value at the timeout, which
    only says when a failing test gives up: no passing wait came near it at load 230 (2026-11-17, four agent suites at
    once)."""
    deadline = time.monotonic() + timeout
    while True:
        value = fn()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise AssertionError("wait_until: still false after %s s, last value: %r" % (timeout, value))
        time.sleep(every)


MADE_FAKES = []    # every FakeClaude made since the last test ended, for tests/conftest.py's script-error check


class FakeClaude:
    """What make_fake_claude wrote: `.path` to spawn, and what those spawns did, from <dir>/claude.log. A spawn's
    number n counts from 0, in the order they started; n=None means all of them. A spawn whose script was wrong (no run
    for it, an unknown step, an order the real CLI doesn't produce) logs a script error, and the test fails at its end
    unless it set `script_errors_expected`."""

    def __init__(self, dir):
        self.dir = Path(dir)
        self.path = str(self.dir / "claude")
        self.script_errors_expected = False
        MADE_FAKES.append(self)

    def _log(self):
        try:
            text = (self.dir / "claude.log").read_text()
        except FileNotFoundError:
            return []
        lines = text.split("\n")
        lines.pop()    # what follows the last newline: nothing, or a line a spawn is still writing
        return [json.loads(line) for line in lines]

    def _field(self, name, n):
        return [e[name] for e in self._log() if name in e and n in (None, e["spawn"])]

    def script_errors(self, n=None):
        """Why each spawn's script was wrong, in its own words ("no script for spawn 2 ...")."""
        return self._field("script_error", n)

    def spawns(self):
        """One {"argv", "env", "cwd"} per spawn. argv is what the caller passed; env is HK_CASE, HK_AGENT, HK_SOCKET,
        HK_TOKEN_FILE and PATH, those that were set."""
        return [{k: e[k] for k in ("argv", "env", "cwd")} for e in self._log() if "argv" in e]

    def stdin(self, n=None):
        """The JSON lines written to stdin, as sent. A line that isn't a JSON object reads {"unparsed": text}."""
        return self._field("stdin", n)

    def user_lines(self, n=None):
        """The user lines written to stdin, as the CLI takes them: one with `shouldQuery` false starts no turn and is merged
        into its spawn's next one, whose content then holds both, a blank line between them. A line still waiting for
        that one is left out: nothing has been asked yet."""
        out, held = [], {}
        for entry in self._log():
            line = entry.get("stdin")
            if n not in (None, entry["spawn"]) or not isinstance(line, dict) or line.get("type") != "user":
                continue
            told = [*held.pop(entry["spawn"], ()), line["message"]["content"]]
            if line.get("shouldQuery") is False:
                held[entry["spawn"]] = told
            else:
                out.append({**line, "message": {**line["message"], "content": "\n\n".join(told)}})
        return out

    def signals(self, n=None):
        """The signal numbers received; a SIGKILL can't be seen."""
        return self._field("signal", n)

    def running(self, n=None):
        """The tool_use ids of the tool steps that began to run, in order: a SIGTERM cuts one of those with a result,
        where one after its tool_use and before its run exits with none, so the daemon seeing the tool_use is not
        enough for a test that stops a running tool."""
        return self._field("running", n)

    def mode(self, n):
        """The mode the n-th spawn's system/init reported."""
        return self._field("mode", n)[0]

    def forget_sessions(self):
        """Every session is gone, as when transcripts age out: a --resume now fails."""
        _write_json(self.dir / "sessions.json", {})


def _write_json(path, value):
    new = path.with_name(path.name + ".new")
    new.write_text(json.dumps(value))
    new.replace(path)


def make_fake_claude(dir, runs, sessions=(), capabilities=None):
    """Write <dir>/claude, a fake of the Claude Code CLI (tests/fake_claude.py has its steps). runs[n] is the list of
    steps of the n-th spawn, and a spawn that fails at startup (a --resume the fake doesn't know) takes its number
    too: give it []. sessions are ids a --resume finds from the start. capabilities are what its init lists: None for
    those probed on 2.1.325, [] for an old CLI that can't cancel what waits. Returns a FakeClaude. Made again for a folder
    that has run (a replay: a test's `play`), it keeps the spawn count and the sessions those spawns made, so a --resume
    finds them; `forget_sessions` drops them."""
    dir = Path(dir)
    dir.mkdir(parents=True, exist_ok=True)
    _write_json(dir / "script.json", runs)
    try:
        kept = json.loads((dir / "sessions.json").read_text())
    except FileNotFoundError:
        kept = {}
    _write_json(dir / "sessions.json", {**kept, **{sid: {"mode": "default"} for sid in sessions}})
    _write_json(dir / "cli.json", {"capabilities": capabilities})
    script = dir / "claude"
    script.write_text("#!/bin/sh\nexec %s -I %s --dir %s \"$@\"\n" % (
        shlex.quote(sys.executable), shlex.quote(str(HK / "tests" / "fake_claude.py")), shlex.quote(str(dir))))
    script.chmod(0o755)
    return FakeClaude(dir)


class UnixHTTPConnection(http.client.HTTPConnection):
    """An HTTP/1.1 connection to a unix socket (housekeepd's web.sock)."""

    def __init__(self, path, timeout=10):
        super().__init__("localhost", timeout=timeout)
        self.unix_path = str(path)

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        try:
            s.connect(self.unix_path)
        except OSError:
            s.close()
            raise
        self.sock = s


def unix_request(sock_path, method, path, body=None, headers=None, timeout=10):
    """One request over a unix socket: (status, headers with lower-case names, body bytes). A dict or list
    body goes as JSON."""
    headers = dict(headers or {})
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
        headers.setdefault("Content-Type", "application/json")
    conn = UnixHTTPConnection(sock_path, timeout)
    try:
        conn.request(method, path, body=body, headers=headers)
        r = conn.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
    finally:
        conn.close()


STALLED = ("dump_stack", "fs_wait_checkpoint", "? queue_io", "writeback_inodes", "worker_thread", "ret_from_fork")


def captured_trace(names=STALLED, *, at="08:00:00", unit="flush-8:16", end=" </TASK>", extra=(), pid=4242):
    """A capture's excerpt as firewatcher sends one of a kernel trace: its header, the kernel's own header for the trace, the
    matched line marked `-> `, the frames `names` (`? x`: one the kernel isn't sure of), another program's line among
    them, and `extra` lines after. `at`, `pid` and the addresses change from one report to the next."""
    stamp = "2026-11-01T%s+00:00 vps " % at
    frames = [stamp + "kernel:  %s+0x%x/0x%x" % (n, pid % 97 + 16, 4096) for n in names]
    frames.insert(2, stamp + "firewatcher[%d]: Capturing logs to /var/log/captured/2026-11/trace_2026-11-01T%s+0000.log"
                  % (pid, at.replace(":", "_")))    # as firewatcher names a capture: by its month and time
    return "\n".join(["Matched pattern: *Call Trace*", "Captured at: 2026-11-01T%s.%06d" % (at, pid),
                      stamp + "kernel: CPU: %d UID: 0 PID: %d Comm: kworker" % (pid % 7, pid),
                      stamp + "kernel: Workqueue: writeback wb_workfn (%s)" % unit,
                      "-> " + stamp + "kernel: Call Trace:", stamp + "kernel:  <TASK>", *frames, stamp + "kernel: " + end,
                      stamp + "kernel: RAX: 00000000%08x RBX: ffff000011112222" % pid, *(stamp + x for x in extra)])


CAPTURE = "/var/log/captured/2026-11/killed-process_2026-11-01T08_00_%02d.log"


def kill_line(n, name="batch-job"):
    """The kernel's line for a kill, `n` seconds after eight."""
    return "2026-11-01T08:00:%02d+00:00 vps kernel: Out of memory: Killed process %d (%s) total-vm:8000kB" % (n, 4242 + n, name)


def capture_event(*lines, always, path=CAPTURE % 0, says=None, ended=False, version="1.84", **more):
    """What firewatcher posts of one capture, in the form that a run of it on made-up lines gave: `lines` are the capture so
    far, those that hold a kill or an I/O error the ones it watches; `says` the lines its body tells (all it watches). 1.84
    posts a line of `always_notify` as it reads it, and the capture once more when it has `ended`; 1.81 only that, `always`."""
    seen = [x for x in lines if "Killed process" in x or "I/O error" in x]
    rule = "-" * 80
    excerpt = [rule, "Matched pattern: *Killed process*", "Matched line:    " + seen[0],
               "Captured at:     2026-11-01T08:00:00.497097", rule, "Logs since 2026-11-01T07:55:00.496548:", *("-> " + x if x in seen else x for x in lines)]
    excerpt += [rule, "End of capture at 2026-11-01T08:05:00.498614", "Captured %d lines after first match." % (len(lines) - 1),
                rule] if ended else []
    return {"source": "firewatcher", "version": version, "host": "vps", "pattern": "*Killed process*",
            "title": "vps: *Killed process*", "body": "%s\n%s" % (" / ".join(says or seen), path), "push": always,
            "always_notify": always, "excerpt": "\n".join(excerpt) + "\n", "path": path,
            "time": "2026-11-01T08:00:00.499723+00:00", **more}


@dataclass
class FakeRun:
    """A scripted manual run for FakeEngine.run_now. `error` is raised before the run (LookupError,
    ArgError, ...); `gate`, when set, holds the run after its first line until it is set."""
    lines: list = field(default_factory=list)
    exit: object = 0
    timed_out: bool = False
    unreachable: bool = False
    reason: object = None
    changes: bool = False
    needs_confirm: bool = False
    error: object = None
    gate: object = None


class FakeAgent:
    """`engine.agent` of a FakeEngine, as far as `/api/scout` reads it: `scout_result` is the case it opens, or the
    exception it raises."""

    def __init__(self):
        self.scout_result = 7

    def scout_now(self, now):
        if isinstance(self.scout_result, Exception):
            raise self.scout_result
        return self.scout_result


def as_streamed(text, size):
    """What a run's stream sends for `text` when it is read `size` characters at a time: the pieces of the server's own door
    (web._LineDoor), whole lines each, the last one's end aside. Every live view is fed so."""
    from hkcore.web import _LineDoor
    door = _LineDoor(lambda: ())
    out = [piece for i in range(0, len(text), size) for piece in door.feed(text[i:i + size])] + door.end()
    assert "".join(out) == text and all(piece.endswith("\n") for piece in out[:-1])
    return out


def history_answer(values, metric="m", host="hub", step=60, end=None, state=None):
    """What GET /api/history says of `values` (None: no sample), one every `step` seconds, the last at `end` (now): what a
    `history` callback of term gives back. `state`: the samples of a second metric, at the same times."""
    from hkcore import charts, term
    end = int(time.time()) if end is None else end
    start = end - step * (len(values) - 1)
    rows, states = ([(start + i * step, v, v, v, 1) for i, v in enumerate(of or ()) if v is not None] for of in (values, state))
    said = charts.answer(rows, start, end, term.BARS, every=step, now=end, state=None if state is None else states, state_every=step)
    unit = charts.unit_of(metric)
    return {"metric": metric, "host": host, "unit": unit, "first": None,
            "scale": charts.scale(said["low"][1], said["high"][1], unit) if rows else None, **said}


class FakeEngine:
    """Stands in for hkcore.engine.Engine behind hkcore.web.make_servers: scripted answers, recorded calls.
    Set status_result, inventory_result, self_result, metric_hosts_result {metric: [host]} (else who has a metric is read
    from the two below),
    history_result {(metric, host): [(ts, min, avg, max)]}, runs {tool: FakeRun} (tool_needs_code reads their
    `changes` and `needs_confirm`), installed_rows_result, installed_changes_result, installed_reads_result {host: (read, base)}. `run_cases` and
    `by_hand` hold each run_now's `case` and `by_hand`."""

    def __init__(self):
        self.last_tick = time.time()
        self.calls = []    # (method name, *arguments)
        self.run_cases = []    # run_now's `case`, call by call
        self.by_hand = []    # and its `by_hand`
        self.pages = []    # and its `page`
        self.events = []    # (client, payload, now)
        self.status_result = {"verdict": {"text": "All good", "need_you": 0, "notes": 0}, "generated": 0,
                              "findings": [], "cards": [], "hosts": [], "links": {"page": "", "zellij": ""},
                              "triage_name": "the model", "tools_off": [], "tools_off_line": "",
                              "agent": {"enabled": False, "why": "no [agent] command in the config", "running": [],
                                        "prompts": [], "limit": None, "limit_text": ""},
                              "scout": {"enabled": False, "why": "no [agent] command in the config", "at": "", "running": None,
                                        "last_at": None, "last_line": ""}}
        self.health_result = ""    # what stops it from its work, in words: /api/health answers 503 with them
        self.events_error = ""    # set by make_servers when the loopback listener can't be had
        self.agent = FakeAgent()
        self.inventory_result = []
        self.installed_rows_result = {"rows": [], "total": 0, "capped": False, "counts": {}}
        self.installed_changes_result = []
        self.installed_reads_result = {}
        self.self_result = {"pid": 1}
        self.metric_hosts_result = {}
        self.history_result = {}
        self.first_result = {}    # {(metric, host): the time of its oldest sample}
        self.runs = {}
        self.kept = {}    # (tool, host) -> what kept_detail answers, or an exception it raises
        self.tools = {}    # name -> toolspec.Tool, for code that reads engine.tools
        self.hosts = []    # config.Host list, for code that reads engine.hosts
        self.cases = None    # a CaseBook, for code that reads engine.cases
        self.metric_names_result = {}    # host -> [metric], or {metric: newest sample time}
        self.expectable = set()    # case ids mark_expected takes
        self.checks = {}    # case id -> what resolve_case answers for a case with a check (Engine.resolve_case's dict)
        self.items, self.expected = set(), set()    # (tool, host, key) baseline items, and the ones marked expected
        self.notes_result = {"notes": {}, "expected": {}}    # what notes() answers; set_notes() replaces a host's text
        self.notes_error = None    # set_notes() raises it when set (a refused save: cases.NotesStale)
        self._run_ids = itertools.count(1)
        self._lock = threading.Lock()

    def _call(self, *call):
        with self._lock:
            self.calls.append(call)

    def health(self, now):
        return self.health_result

    def status(self, now):
        self._call("status", now)
        return self.status_result

    def inventory(self):
        self._call("inventory")
        return self.inventory_result

    def installed_rows(self, host=None, kinds=(), words=(), limit=2000):
        self._call("installed_rows", host, tuple(kinds), tuple(words), limit)
        return self.installed_rows_result

    def installed_changes(self, host, since, kinds=(), words=()):
        self._call("installed_changes", host, since, tuple(kinds), tuple(words))
        return self.installed_changes_result

    def installed_reads(self, hosts):
        """{host: (read, base)}, the times of its latest whole run and of its first, or (None, None): a minute ago and a
        month ago unless `installed_reads_result` says otherwise ({host: (read, base)})."""
        self._call("installed_reads", tuple(hosts))
        now = time.time()
        return {h: self.installed_reads_result.get(h, (now - 60, now - 30 * 86400)) for h in hosts}

    def self_stats(self, now):
        self._call("self_stats", now)
        return self.self_result

    def metric_hosts(self, metric):
        self._call("metric_hosts", metric)
        if metric in self.metric_hosts_result:
            return list(self.metric_hosts_result[metric])
        return sorted({host for name, host in self.history_result if name == metric}
                      | {host for host, names in self.metric_names_result.items() if metric in names})

    def history(self, metric, host, since, until):
        self._call("history", metric, host, since, until)
        return [(*p, 1)[:5] for p in self.history_result.get((metric, host), [])]    # samples a row: 1 unless it says

    def first_sample(self, metric, host):
        return self.first_result.get((metric, host))

    def metric_names(self, host, prefix, since=None):
        """`metric_names_result[host]` is a list of names, or a {name: time of its newest sample} dict, which `since`
        filters as the store does. A call without `since` is recorded as it always was."""
        self._call("metric_names", host, prefix, *(() if since is None else (since,)))
        out = {}
        for at in sorted(self.metric_names_result) if host is None else [host]:
            have = self.metric_names_result.get(at, [])
            for m in have:
                if m.startswith(prefix) and (since is None or not isinstance(have, dict) or have[m] >= since):
                    out.setdefault(m, []).append(at)
        return dict(sorted(out.items()))

    def notes(self):
        self._call("notes")
        return self.notes_result

    def set_notes(self, host, text, now, read=None):
        from hkcore.cases import HOST_NOTES_MAX, TooLong
        self._call("set_notes", host, text)
        self.notes_read = read
        if self.notes_error is not None:
            raise self.notes_error
        name = next((h for h in self.notes_result["notes"] if h.lower() == str(host).lower()), None)
        if name is None:
            raise LookupError("unknown host %r" % host)
        if len(text.encode()) > HOST_NOTES_MAX:
            raise TooLong("host notes are at most %d bytes" % HOST_NOTES_MAX)
        self.notes_result["notes"][name] = text
        return text

    def append_notes(self, host, text, now):
        from hkcore.cases import HOST_NOTES_MAX, TooLong, _add_line
        self._call("append_notes", host, text)
        name = next((h for h in self.notes_result["notes"] if h.lower() == str(host).lower()), None)
        if name is None:
            raise LookupError("unknown host %r" % host)
        whole = _add_line(self.notes_result["notes"][name], text)
        if len(whole.encode()) > HOST_NOTES_MAX:
            raise TooLong("host notes are at most %d bytes" % HOST_NOTES_MAX)
        self.notes_result["notes"][name] = whole
        return whole

    def dismiss_case(self, case_id, now, reason="", by="the user"):
        return self.cases.dismiss(case_id, now, reason, by)

    def dismiss_cases(self, case_ids, now, reason="", by="the user"):
        """As the engine's: every case checked first (a list of several is one fold: captures of one source, host and
        title, the source being the note finding's tool, as Engine._fold_of reads it), then each dismissed."""
        self._call("dismiss_cases", list(case_ids), reason)
        ids = list(dict.fromkeys(case_ids))
        cases = [self.cases._case(cid) for cid in ids]

        def fold_of(c):
            f = self.cases.store.finding(c["finding_id"]) if c.get("finding_id") is not None else None
            return (f["tool"] if f else None, c["host"], c["title"])

        for case in cases[1:] if len(ids) > 1 else []:
            if any(c["kind"] != "capture" for c in (cases[0], case)) or fold_of(case) != fold_of(cases[0]):
                raise ValueError("case %d (%s: %s) is not in the fold of case %d" % (case["id"], case["host"],
                                                                                  case["title"], ids[0]))
        return [cid for cid in ids if self.cases.dismiss(cid, now, reason, by)]

    def resolve_case(self, case_id, now, reason="", by="the user"):
        """A scripted check's answer for a case in `checks`; any other goes to the CaseBook's word, as the engine's does."""
        self._call("resolve_case", case_id, reason)
        if case_id in self.checks:
            return dict(self.checks[case_id])
        case = self.cases.store.case(case_id)
        if case is None:
            raise LookupError("no case %r" % (case_id,))
        if case["closed"] is not None:
            return {"already": True, "closed": case["close_reason"]}
        self.cases.resolve(case_id, now, reason, by)
        return {"closed": self.cases.store.case(case_id)["close_reason"]}

    def accept_case(self, case_id, now, by="the user"):
        self._call("accept_case", case_id)
        return self.cases.accept(case_id, now, by)

    def mark_expected(self, case_id, now):
        self._call("mark_expected", case_id)
        if case_id not in self.expectable:
            raise LookupError("case %d has no baseline item to mark expected" % case_id)

    def expect(self, tool, host, key, now):
        self._call("expect", tool, host, key)
        hits = [k for t, h, k in self.items if (t, h) == (tool, host) and k.startswith(key + ":")]
        if (tool, host, key) not in self.items and len(hits) == 1:    # a listener's old port-only key
            key = hits[0]
        if (tool, host, key) not in self.items:
            raise LookupError("no baseline item %s on %s: %s" % (tool, host, key))
        self.expected.add((tool, host, key))
        return key

    def unexpect(self, tool, host, key):
        self._call("unexpect", tool, host, key)
        if (tool, host, key) not in self.items | self.expected:
            raise LookupError("no baseline item %s on %s: %s" % (tool, host, key))
        gone = (tool, host, key) in self.expected
        if gone:    # forgotten, as the engine does: until it is seen again, the name is nobody's
            self.expected.discard((tool, host, key))
            self.items.discard((tool, host, key))
        return gone

    def on_event(self, client, payload, now):
        self._call("on_event", client, payload, now)
        if not isinstance(payload, dict) or not isinstance(payload.get("title"), str) or not payload["title"].strip():
            raise ValueError("title: required text")
        with self._lock:
            self.events.append((client, payload, now))
            return len(self.events)

    def kept_detail(self, tool_name, host_name):
        """`kept[(tool, host)]`: the answer, or an exception to raise; else nothing is kept, as for a tool that keeps
        none."""
        self._call("kept_detail", tool_name, host_name)
        answer = self.kept.get((tool_name, host_name))
        if isinstance(answer, Exception):
            raise answer
        return answer if answer is not None else {"tool": tool_name, "host": host_name or "hub", "kept": False}

    def start_worker(self, target, args, name):
        """As Engine.start_worker: target(*args) on a thread of its own, and a Future of what it returns or raises
        (nothing here waits for it)."""
        future = Future()

        def work():
            try:
                future.set_result(target(*args))
            except BaseException as e:
                future.set_exception(e)

        threading.Thread(target=work, name=name, daemon=True).start()
        return future

    def tool_needs_code(self, name):
        run = self.runs.get(name)
        return bool(run is not None and (run.changes or run.needs_confirm))

    def run_in_turn(self, case_id, *asked, **how):
        return self.run_now(*asked, case=case_id, **how)

    def run_now(self, tool_name, host_name, raw_args, detail, on_output, *, by_hand, confirm=False, case=None,
                page=False):
        from hkcore.runner import RunResult
        self._call("run_now", tool_name, host_name, dict(raw_args), detail, confirm)
        self.by_hand.append(by_hand)
        self.pages.append(page)
        self.run_cases.append(case)
        run = self.runs.get(tool_name)
        if run is None:
            raise LookupError("unknown tool %r" % tool_name)
        if run.error is not None:
            raise run.error
        if (run.changes or run.needs_confirm) and not confirm:
            raise PermissionError("confirm required")
        started = time.time()

        def emit():    # like the runner: on_output is called from another thread
            for i, line in enumerate(run.lines):
                if i == 1 and run.gate is not None:
                    run.gate.wait(10)
                if on_output is not None:
                    on_output(line)

        reader = threading.Thread(target=emit)
        reader.start()
        reader.join()
        return RunResult(tool_name, host_name or "hub", started, time.time(), run.exit, run.timed_out,
                         run.unreachable, "".join(run.lines), False, "", None, None, run.reason,
                         run_id=next(self._run_ids))


class FakeLLM(ThreadingHTTPServer):
    """A local stand-in for the triage model's OpenAI-compatible API at `url` (http://127.0.0.1:<port>/v1).
    POST /v1/chat/completions answers the next of `replies`: a string (the message content), ("status", code),
    ("hang", seconds) (holds the request, then 200 with "{}" content), ("redirect", url) (a 302) or ("raw", pieces)
    (bytes written as they are, the status line and headers included, until the client goes). With no reply left it
    answers 500. GET /v1/models answers `models` (a list of ids) or one of those tuples.
    `requests`: (method, path, headers dict, body text) per request."""

    def __init__(self, port=0):
        super().__init__(("127.0.0.1", port), _LLMHandler)
        self.replies = []
        self.models = ["model-test"]
        self.requests = []
        self._released = threading.Event()
        self._thread = None

    @property
    def url(self):
        return "http://127.0.0.1:%d/v1" % self.server_port

    def bodies(self):
        """The JSON bodies of the chat requests, in order."""
        return [json.loads(r[3]) for r in self.requests if r[1].endswith("/chat/completions")]

    def start(self):
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._released.set()    # hung requests end now
        self.shutdown()
        self.server_close()


class _LLMHandler(BaseHTTPRequestHandler):
    def _answer(self, reply, content):
        server = self.server
        if isinstance(reply, tuple) and reply[0] == "status":
            self._send(reply[1], {"error": {"message": "scripted %d" % reply[1]}})
        elif isinstance(reply, tuple) and reply[0] == "redirect":
            self.send_response(302)
            self.send_header("Location", reply[1])
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif isinstance(reply, tuple) and reply[0] == "raw":
            self.close_connection = True
            try:
                for piece in reply[1]:
                    self.wfile.write(piece)
            except OSError:
                pass    # the client went first
        else:
            if isinstance(reply, tuple) and reply[0] == "hang":
                server._released.wait(reply[1])
                reply = content("{}")
            self._send(200, reply)

    def _send(self, code, obj):
        data = json.dumps(obj).encode()
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except OSError:
            pass    # the client gave up first

    def _record(self, body):
        self.server.requests.append((self.command, self.path, {k: v for k, v in self.headers.items()}, body))

    def do_GET(self):
        self._record("")
        if self.path.rstrip("/") != "/v1/models":
            return self._send(404, {"error": "no such path"})
        models = self.server.models
        self._answer(models if isinstance(models, tuple) else {"object": "list", "data": [
            {"id": m, "object": "model"} for m in models]}, lambda c: {"data": []})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        self._record(body)
        if self.path.rstrip("/") != "/v1/chat/completions":
            return self._send(404, {"error": "no such path"})
        replies = self.server.replies
        reply = replies.pop(0) if replies else ("status", 500)

        def content(text):
            return {"choices": [{"index": 0, "message": {"role": "assistant", "content": text,
                                                         "reasoning_content": "thinking"}}]}
        self._answer(content(reply) if isinstance(reply, str) else reply, content)

    def log_message(self, format, *args):
        pass


class FakeFeeds(ThreadingHTTPServer):
    """The public vulnerability feeds on loopback, built from what the real ones answered (tests/fixtures/cve): `osv`
    is the base of a fake OSV.dev, `kev` the URL of the known-exploited list. No test reaches a real feed.

    OSV answers by `hits` and `records`, each keyed (ecosystem, name, version): the IDs for a batch, the whole records
    for /v1/query. As the real one does, it pages at `page_size`, gives `{}` for a query with no hits, refuses over
    1000 queries or a family it doesn't know with a 400, and has hits for an ancient version (`ANCIENT`; two on Ubuntu), which a key in
    `hits` overrides. `dead_pages` makes every page after the first a 500. `kev_doc` is served as it
    stands, padded past the floor at the start.

    `vulns` holds records by ID for GET /v1/vulns/<id> (replies key "/v1/vulns"), the kernel's canary's real one
    from the start (KERNEL_CANARY); an ID it lacks is a 404 whose body is the error shape OSV gives a 400: `code` and
    `message`. `endless` names packages /v1/query must never be asked for.
    `redhat_records` holds Red Hat's by CVE for GET <redhat>/<CVE>.json (replies key
    "/redhat"), those of both kernel canaries (RHEL 8's and 9's, and the pacman host's, which is RHEL 10's) from the start;
    a CVE it lacks is Red Hat's 404, whose body is a JSON string holding `{"message":"Not Found"}`, and a record that is
    no object (the fixture's own 404 body) is a 404 with that body.

    `replies[path]` goes first, one a request: ("status", code[, body]), ("json", value), ("raw", bytes),
    ("redirect", url), ("hang", seconds), ("drip", seconds between bytes, count) for a body that trickles,
    ("wire", bytes) for those bytes and nothing else on the connection, or ("pass",) for the usual answer.
    `requests`: (method, path, headers dict, body text) per request."""

    OSV_MAX = 1000
    FAMILIES = ("Debian", "Ubuntu", "Alpine", "Go", "PyPI", "npm", "crates.io")
    ANCIENT = {("openssl", "0.9.8"), ("curl", "7.0.0"), ("stdlib", "1.20.0"), ("urllib3", "1.0"), ("lodash", "1.0.0"), ("time", "0.1.0")}
    ANCIENT_ID = "CVE-1999-0001"

    def __init__(self, port=0):
        super().__init__(("127.0.0.1", port), _FeedsHandler)
        self.hits = {}
        self.records = {}
        self.vulns = {KERNEL_CANARY: kernel_records()[KERNEL_CANARY]}
        self.redhat_records = {c: redhat_records()[c] for c in REDHAT_CANARIES}
        self.endless = set()    # package names whose /v1/query fails: a real one for a kernel never ends
        self.page_size = 1000
        self.dead_pages = False
        self.replies = {"/v1/querybatch": [], "/v1/query": [], "/v1/vulns": [], "/kev": [], "/redhat": []}
        self.kev_doc = padded_kev()
        self.requests = []
        self._released = threading.Event()
        self._thread = None

    @property
    def osv(self):
        return "http://127.0.0.1:%d" % self.server_port

    @property
    def kev(self):
        return self.osv + "/kev"

    @property
    def redhat(self):
        return self.osv + "/redhat"

    def add_kev(self, cve, vendor="VendorA", product="Widget", date="2020-01-02"):
        """One more known-exploited entry, the list's count kept true."""
        entries = self.kev_doc["vulnerabilities"]
        entries.append(dict(entries[0], cveID=cve, vendorProject=vendor, product=product, dateAdded=date))
        self.kev_doc["count"] = len(entries)

    def batches(self):
        """The `queries` list of each querybatch request, in order."""
        return [json.loads(r[3])["queries"] for r in self.requests if r[1] == "/v1/querybatch"]

    def start(self):
        self._thread = threading.Thread(target=self.serve_forever, args=(0.01,), daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._released.set()    # hung requests end now
        self.shutdown()
        self.server_close()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()


class _FeedsHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", headers=()):
        self.send_response(code)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, value, code=200):
        self._send(code, json.dumps(value).encode(), (("Content-Type", "application/json"),))

    def _refuse(self, message, status=400):
        self._json({"code": 5 if status == 404 else 3, "message": message}, status)

    def _page(self, items, token):
        """(this page, the next page's token or None) of `items`, from the offset a token names."""
        size = self.server.page_size
        start = int(token[2:]) if token else 0
        more = start + size < len(items)
        return items[start:start + size], "P:%d" % (start + size) if more else None

    def _batch(self, queries):
        if len(queries) > self.server.OSV_MAX:
            return self._refuse("too many queries")
        results = []
        for i, q in enumerate(queries):
            package = q["package"]
            if package["ecosystem"].split(":")[0] not in self.server.FAMILIES:
                return self._refuse("error in query at index %d: rpc error: code = InvalidArgument desc = "
                                    "invalid ecosystem" % i)
            if q.get("page_token") and self.server.dead_pages:
                return self._send(500, b"{}")
            key = (package["ecosystem"], package["name"], q["version"])
            ancient = [self.server.ANCIENT_ID] if key[1:] in self.server.ANCIENT else []
            if ancient and package["ecosystem"].startswith("Ubuntu"):
                ancient.append(self.server.ANCIENT_ID + "2")    # Ubuntu's canary needs two hits
            ids, token = self._page(self.server.hits.get(key, ancient), q.get("page_token"))
            result = {"vulns": [{"id": x, "modified": "2026-10-23T04:00:38.999424Z"} for x in ids]} if ids else {}
            if token:
                result["next_page_token"] = token
            results.append(result)
        self._json({"results": results})

    def _query(self, q):
        package = q["package"]
        if package["name"] in self.server.endless:
            return self._send(500, b"{}")
        records, token = self._page(self.server.records.get((package["ecosystem"], package["name"], q["version"]), []),
                                    q.get("page_token"))
        result = {"vulns": records} if records else {}
        if token:
            result["next_page_token"] = token
        self._json(result)

    def _answer(self, body):
        path = next((p for p in ("/v1/vulns", "/redhat") if self.path.startswith(p + "/")), self.path)
        replies = self.server.replies.get(path)
        if replies is None:
            return self._send(404)
        reply = replies.pop(0) if replies else ("pass",)
        kind = reply[0]
        if kind == "status":
            return self._send(reply[1], reply[2].encode() if len(reply) > 2 else b"")
        if kind == "json":
            return self._json(reply[1])
        if kind == "raw":
            return self._send(200, reply[1])
        if kind == "redirect":
            return self._send(302, b"", (("Location", reply[1]),))
        if kind == "hang":
            self.server._released.wait(reply[1])
            return self._send(200, b"{}")
        if kind == "drip":
            self.send_response(200)
            self.send_header("Content-Length", str(reply[2]))
            self.end_headers()
            for _ in range(reply[2]):
                if self.server._released.wait(reply[1]):
                    break
                self.wfile.write(b" ")
                self.wfile.flush()
            return
        if kind == "wire":
            self.close_connection = True
            return self.wfile.write(reply[1])
        if path == "/v1/vulns":
            record = self.server.vulns.get(self.path[len("/v1/vulns/"):])
            return self._json(record) if record else self._refuse("Bug not found.", 404)
        if path == "/redhat":
            record = self.server.redhat_records.get(self.path[len("/redhat/"):].rsplit(".json", 1)[0])
            if isinstance(record, dict):
                return self._json(record)
            return self._json(record if record is not None else '{"message":"Not Found"}', 404)    # its 404 as it came
        if path == "/kev":
            return self._json(self.server.kev_doc)
        data = json.loads(body)
        return self._batch(data["queries"]) if path == "/v1/querybatch" else self._query(data)

    def _record(self, body):
        self.server.requests.append((self.command, self.path, dict(self.headers), body))
        try:
            self._answer(body)
        except (BrokenPipeError, ConnectionResetError):
            pass    # the client gave up on a hung request

    def do_GET(self):
        self._record("")

    def do_POST(self):
        self._record(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())


def feed_fixture(name):
    """The parsed JSON of a captured answer in tests/fixtures/cve."""
    return json.loads((FEED_FIXTURES / name).read_text())


KERNEL_CANARY = "CVE-2026-31431"    # cvefeeds.KERNEL_CANARY's: the kernel entry a pacman host's run must find on the list


def kernel_entries():
    """KEV's real kernel entries (37) and six other entries, by CVE, as read 2026-11-28 (tests/fixtures/cve/kev-kernel.json
    says how it was cut)."""
    return {e["cveID"]: e for e in feed_fixture("kev-kernel.json")["vulnerabilities"]}


def kernel_records():
    """OSV's record of each of KEV's 37 kernel entries by CVE, None for OSV's 404, as read 2026-11-28
    (tests/fixtures/cve/osv-kernel.json says how it was cut)."""
    return feed_fixture("osv-kernel.json")["records"]


REDHAT_CANARIES = ("CVE-2024-1086", "CVE-2026-31431")    # cvefeeds.REDHAT_CANARIES': 8's and 9's, then 10's


def redhat_records():
    """Red Hat's record of each of the list's 38 kernel entries by CVE (Red Hat's 404 body for the one it has none of,
    CVE-2020-0041), as read 2026-12-12 (tests/fixtures/cve/redhat-kernel.json says how it was cut)."""
    return feed_fixture("redhat-kernel.json")["records"]


def redhat_entries():
    """The list's kernel entries as read 2026-12-12 by CVE: kernel_entries' 37 and the one added on 2026-12-09."""
    entries = {cve: e for cve, e in kernel_entries().items() if cve in redhat_records()}
    entries.update((e["cveID"], e) for e in feed_fixture("redhat-kernel.json")["kev"])
    return entries


def rpm_vercmp():
    """{(version-release a, version-release b): rpm's answer} from rpm 4.14, 4.16 and 4.19 alike, by the command the CVE
    tool runs (tests/fixtures/cve/rpm-vercmp.json says how they were read: every pair on all three); a pair two of them
    answered differently would be no pair (none was)."""
    said = {}
    for rows in feed_fixture("rpm-vercmp.json")["answers"].values():
        for a, b, c in rows:
            said.setdefault((a, b), set()).add(c)
    return {pair: c.pop() for pair, c in said.items() if len(c) == 1}


def padded_kev(size=1000):
    """The captured KEV list, its three real entries and the kernel's canary entry first, padded to `size` entries."""
    doc = feed_fixture("kev.json")
    real = doc["vulnerabilities"] + [kernel_entries()[KERNEL_CANARY]]
    doc["vulnerabilities"] = real + [dict(real[0], cveID="CVE-2000-%05d" % i) for i in range(size - len(real))]
    doc["count"] = len(doc["vulnerabilities"])    # the real list states its own length
    return doc


class FakeNtfy(ThreadingHTTPServer):
    """A local stand-in for ntfy.sh. posts: (path, headers dict, body) per POST; statuses: answers for
    successive POSTs (200 once they run out; a 3xx names /moved, where a GET is answered 200); gets: the paths of the
    GETs that came; refuse_headers: header names (any case) that ntfy answers 400 for, as it
    does for an Actions value it can't read: a POST that carries one is answered 400 and takes no entry of `statuses`."""

    def __init__(self, port=0, log=None):
        super().__init__(("127.0.0.1", port), _NtfyHandler)
        self.posts = []
        self.gets = []
        self.statuses = []
        self.refuse_headers = []
        self.log = log
        self._thread = None

    @property
    def url(self):
        return "http://127.0.0.1:%d/hk-topic" % self.server_port

    def start(self):
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self.shutdown()
        self.server_close()


class _NtfyHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        server = self.server
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        headers = {k: v for k, v in self.headers.items()}
        server.posts.append((self.path, headers, body))
        if server.log:
            with open(server.log, "a") as f:
                f.write(json.dumps({"path": self.path, "headers": headers, "body": body}) + "\n")
        if {h.lower() for h in server.refuse_headers} & {k.lower() for k in headers}:
            status = 400
        else:
            status = server.statuses.pop(0) if server.statuses else 200
        self.send_response(status)
        if 300 <= status < 400:
            self.send_header("Location", "http://127.0.0.1:%d/moved" % server.server_port)
        self.end_headers()

    def do_GET(self):
        self.server.gets.append(self.path)
        self.send_response(200)
        self.end_headers()

    def log_message(self, format, *args):
        pass


def _main():
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=["fake-ntfy"])
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--log")
    a = ap.parse_args()
    server = FakeNtfy(a.port, a.log).start()
    print("fake-ntfy listening on %s" % server.url, flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        server.stop()


if __name__ == "__main__":
    _main()

"""Shared test helpers for housekeepd. `python3 hk_testlib.py fake-ntfy --port P --log FILE` serves a
FakeNtfy that appends each POST as a JSON line (nothing leaves this machine)."""
import argparse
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
    """Import <root>/<tool>/run as a module (the file has no .py suffix); root defaults to housekeepd/tools."""
    path = str(Path(root or HK / "tools") / tool / "run")
    loader = importlib.machinery.SourceFileLoader("hk_tool_" + tool.replace("-", "_"), path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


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


def wait_until(fn, timeout=10.0, every=0.02):
    """Call fn until it returns something true, and return that; AssertionError with its last value at the timeout."""
    deadline = time.monotonic() + timeout
    while True:
        value = fn()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise AssertionError("wait_until: still false after %s s, last value: %r" % (timeout, value))
        time.sleep(every)


class FakeClaude:
    """What make_fake_claude wrote: `.path` to spawn, and what those spawns did, from <dir>/claude.log. A spawn's
    number n counts from 0, in the order they started; n=None means all of them."""

    def __init__(self, dir):
        self.dir = Path(dir)
        self.path = str(self.dir / "claude")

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

    def spawns(self):
        """One {"argv", "env", "cwd"} per spawn. argv is what the caller passed; env is HK_CASE, HK_AGENT, HK_SOCKET,
        HK_TOKEN_FILE and PATH, those that were set."""
        return [{k: e[k] for k in ("argv", "env", "cwd")} for e in self._log() if "argv" in e]

    def stdin(self, n=None):
        """The JSON lines written to stdin, as sent. A line that isn't a JSON object reads {"unparsed": text}."""
        return self._field("stdin", n)

    def signals(self, n=None):
        """The signal numbers received; a SIGKILL can't be seen."""
        return self._field("signal", n)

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


def make_fake_claude(dir, runs, sessions=()):
    """Write <dir>/claude, a fake of the Claude Code CLI (tests/fake_claude.py has its steps). runs[n] is the list of
    steps of the n-th spawn, and a spawn that fails at startup (a --resume the fake doesn't know) takes its number
    too: give it []. sessions are ids a --resume finds from the start. Returns a FakeClaude."""
    dir = Path(dir)
    dir.mkdir(parents=True, exist_ok=True)
    _write_json(dir / "script.json", runs)
    _write_json(dir / "sessions.json", {sid: {"mode": "default"} for sid in sessions})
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
    error: object = None
    gate: object = None


class FakeEngine:
    """Stands in for hkcore.engine.Engine behind hkcore.web.make_servers: scripted answers, recorded calls.
    Set status_result, inventory_result, self_result, metric_hosts_result {metric: [host]},
    history_result {(metric, host): [(ts, min, avg, max)]}, runs {tool: FakeRun} (tool_changes reads their
    `changes`)."""

    def __init__(self):
        self.last_tick = time.time()
        self.calls = []    # (method name, *arguments)
        self.events = []    # (client, payload, now)
        self.status_result = {"verdict": {"text": "All good", "need_you": 0, "notes": 0}, "generated": 0,
                              "findings": [], "cards": [], "hosts": [], "links": {"page": "", "zellij": ""},
                              "triage_name": "the model", "tools_off": [], "tools_off_line": "",
                              "agent": {"enabled": False, "why": "no [agent] command in the config", "running": [],
                                        "prompts": [], "limit": None, "limit_text": ""}}
        self.inventory_result = []
        self.self_result = {"pid": 1}
        self.metric_hosts_result = {}
        self.history_result = {}
        self.runs = {}
        self.tools = {}    # name -> toolspec.Tool, for code that reads engine.tools
        self.hosts = []    # config.Host list, for code that reads engine.hosts
        self.cases = None    # a CaseBook, for code that reads engine.cases
        self.metric_names_result = {}    # host -> [metric]
        self.expectable = set()    # case ids mark_expected takes
        self.items, self.expected = set(), set()    # (tool, host, key) baseline items, and the ones marked expected
        self.notes_result = {"notes": {}, "expected": {}}    # what notes() answers; set_notes() replaces a host's text
        self._run_ids = itertools.count(1)
        self._lock = threading.Lock()

    def _call(self, *call):
        with self._lock:
            self.calls.append(call)

    def status(self, now):
        self._call("status", now)
        return self.status_result

    def inventory(self):
        self._call("inventory")
        return self.inventory_result

    def self_stats(self, now):
        self._call("self_stats", now)
        return self.self_result

    def metric_hosts(self, metric):
        self._call("metric_hosts", metric)
        return list(self.metric_hosts_result.get(metric, []))

    def history(self, metric, host, since, until):
        self._call("history", metric, host, since, until)
        return list(self.history_result.get((metric, host), []))

    def metric_names(self, host, prefix):
        self._call("metric_names", host, prefix)
        return sorted(m for m in self.metric_names_result.get(host, []) if m.startswith(prefix))

    def notes(self):
        self._call("notes")
        return self.notes_result

    def set_notes(self, host, text, now):
        from hkcore.cases import HOST_NOTES_MAX, TooLong
        self._call("set_notes", host, text)
        name = next((h for h in self.notes_result["notes"] if h.lower() == str(host).lower()), None)
        if name is None:
            raise LookupError("unknown host %r" % host)
        if len(text.encode()) > HOST_NOTES_MAX:
            raise TooLong("host notes are at most %d bytes" % HOST_NOTES_MAX)
        self.notes_result["notes"][name] = text

    def dismiss_case(self, case_id, now):
        self.cases.dismiss(case_id, now)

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
        gone = (tool, host, key) in self.expected
        self.expected.discard((tool, host, key))
        return gone

    def on_event(self, client, payload, now):
        self._call("on_event", client, payload, now)
        if not isinstance(payload, dict) or not isinstance(payload.get("title"), str) or not payload["title"].strip():
            raise ValueError("title: required text")
        with self._lock:
            self.events.append((client, payload, now))
            return len(self.events)

    def tool_changes(self, name):
        run = self.runs.get(name)
        return bool(run is not None and run.changes)

    def run_now(self, tool_name, host_name, raw_args, detail, on_output, *, confirm=False):
        from hkcore.runner import RunResult
        self._call("run_now", tool_name, host_name, dict(raw_args), detail, confirm)
        run = self.runs.get(tool_name)
        if run is None:
            raise LookupError("unknown tool %r" % tool_name)
        if run.error is not None:
            raise run.error
        if run.changes and not confirm:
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
    ("hang", seconds) (holds the request, then 200 with "{}" content) or ("redirect", url) (a 302). With no reply
    left it answers 500. GET /v1/models answers `models` (a list of ids) or one of those tuples.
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


class FakeNtfy(ThreadingHTTPServer):
    """A local stand-in for ntfy.sh. posts: (path, headers dict, body) per POST; statuses: answers for
    successive POSTs (200 once they run out)."""

    def __init__(self, port=0, log=None):
        super().__init__(("127.0.0.1", port), _NtfyHandler)
        self.posts = []
        self.statuses = []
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
        status = server.statuses.pop(0) if server.statuses else 200
        self.send_response(status)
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

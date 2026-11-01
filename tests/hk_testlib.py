"""Shared test helpers for housekeepd. `python3 hk_testlib.py fake-ntfy --port P --log FILE` serves a
FakeNtfy that appends each POST as a JSON line (nothing leaves this machine)."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

HK = Path(__file__).resolve().parents[1]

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


def load_run(tool):
    """Import housekeepd/tools/<tool>/run as a module (the file has no .py suffix)."""
    path = str(HK / "tools" / tool / "run")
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


def unix_request(socket, method, path, body=None, headers=None):
    raise NotImplementedError("filled in by Task 6")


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

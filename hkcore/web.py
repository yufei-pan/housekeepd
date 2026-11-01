"""The HTTP API (design section 8): HTTP/1.1 on a root-only unix socket, which `tailscale serve` proxies to,
plus an optional loopback TCP listener that serves only /api/health and /api/events.

Who may act as the user: a request whose `Tailscale-User-Login` (set by tailscale serve) is the configured
login, or one carrying the CLI token (a file only root can read). Only root can reach the socket at all
(its folder is 0700, the socket 0600), so no other local process can forge the identity header. Event
clients (firewatcher) send their own token from `[tokens]`; the client name is its key."""
import datetime
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import queue
import re
import socket
import socketserver
import stat
import sys
import threading
import time
import traceback
from urllib.parse import parse_qs, unquote, urlsplit
import zoneinfo

from hkcore.config import parse_bool
from hkcore.toolspec import parse_duration

BODY_MAX = 64 * 1024
DISCARD_MAX = 1 << 20    # an oversized body up to this size is read and dropped, so the client sees the 413
HEALTH_STALE_S = 120
IDLE_S = 60    # a connection that sends nothing for this long is closed
CSP = ("default-src 'self'; img-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'")
TYPES = {"html": "text/html; charset=utf-8", "js": "text/javascript; charset=utf-8", "css": "text/css; charset=utf-8",
         "svg": "image/svg+xml", "png": "image/png", "ico": "image/x-icon", "jpg": "image/jpeg", "webp": "image/webp"}
_STATIC = re.compile(r"[A-Za-z0-9_.-]+\.(js|css|svg|png|ico)")
_OUT = re.compile(r"/out/(\d+)/([^/]+)")
_OUT_NAME = re.compile(r"[A-Za-z0-9_.-]+\.(svg|png|ico|jpg|webp)")    # images only: a tool's file is never a script
_SURROGATE = re.compile("[\ud800-\udfff]")


class _Reply(Exception):
    """An error answer: status and the `error` text."""

    def __init__(self, status, error):
        super().__init__(error)
        self.status, self.error = status, error


def _clean(value):
    """Lone surrogates (valid in JSON escapes, refused by sqlite and UTF-8) become U+FFFD, in every string."""
    if isinstance(value, str):
        return _SURROGATE.sub("�", value)
    if isinstance(value, list):
        return [_clean(v) for v in value]
    if isinstance(value, dict):
        return {_clean(k): _clean(v) for k, v in value.items()}
    return value


def _same(a, b):
    return bool(a) and bool(b) and hmac.compare_digest(a.encode(), b.encode())


def _done(r):
    return {"exit": r.exit, "timed_out": r.timed_out, "unreachable": r.unreachable, "reason": r.reason,
            "wall_s": round(r.wall_s, 3), "run_id": r.run_id}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "housekeepd"
    sys_version = ""
    timeout = IDLE_S

    # -- plumbing ----------------------------------------------------------------------------------

    def address_string(self):
        a = self.client_address
        return str(a[0]) if isinstance(a, tuple) and a else "unix"

    def log_message(self, format, *args):
        """One line per request (the request line and status), never headers or bodies."""
        message = (format % args).translate(self._control_char_table)
        sys.stderr.write("housekeepd: web %s %s\n" % (self.address_string(), message))

    def end_headers(self):
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def send_error(self, code, message=None, explain=None):
        """http.server's own errors (bad request line, unsupported method, ...) as JSON."""
        self.log_error("code %d, message %s", code, message)
        self.close_connection = True
        self._send(code, "application/json", json.dumps({"error": message or HTTPStatus(code).phrase}).encode())

    def _send(self, status, content_type, body, cache="no-store"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self._started = True
        if getattr(self, "command", None) != "HEAD":
            self.wfile.write(body)

    def _json(self, status, value):
        self._send(status, "application/json", json.dumps(value).encode())

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def _handle(self, method):
        self._started = self._body_read = False
        try:
            url = urlsplit(self.path)
            self._route(method, url.path, url.query)
        except _Reply as r:
            self.close_connection = True
            if not self._body_read:
                self._drain()    # so the client gets to read the answer instead of a broken pipe
            self._json(r.status, {"error": r.error})
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True    # the client went away
        except Exception as e:
            self.close_connection = True
            sys.stderr.write("housekeepd: web %s: %s\n%s" % (self.requestline.translate(self._control_char_table), e,
                                                              "".join(traceback.format_exception(e))))
            if not self._started:
                try:
                    self._json(500, {"error": "internal error"})
                except OSError:
                    pass

    # -- auth and bodies ---------------------------------------------------------------------------

    def _bearer(self):
        scheme, _, value = self.headers.get("Authorization", "").strip().partition(" ")
        return value.strip() if scheme.lower() == "bearer" else ""

    def _user(self):
        """The user: the Tailscale identity of the configured login, or the CLI token."""
        login = self.headers.get("Tailscale-User-Login", "").strip().lower()
        if _same(login, self.server.config.user_login.strip().lower()):
            return
        try:
            token = Path(self.server.config.cli_token).read_text().strip()
        except (OSError, UnicodeDecodeError):
            token = ""
        if not _same(self._bearer(), token):
            raise _Reply(403, "forbidden")

    def _event_client(self):
        token = self._bearer()
        for client, expected in self.server.config.tokens.items():
            if _same(token, expected.strip()):
                return client
        raise _Reply(401, "unauthorized")

    def _content_length(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        return n

    def _drain(self):
        """Reads and drops an unread request body of up to DISCARD_MAX bytes."""
        self._body_read = True
        n = self._content_length()
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower() or not 0 < n <= DISCARD_MAX:
            return
        try:
            while n > 0 and (piece := self.rfile.read(min(n, 1 << 16))):
                n -= len(piece)
        except OSError:
            pass

    def _body(self):
        self._body_read = True
        too_big = _Reply(413, "request body over 64 KiB")
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            data, total = b"", 0
            while True:
                try:
                    size = int(self.rfile.readline(1024).split(b";")[0].strip(), 16)
                except ValueError:
                    size = -1
                if size < 0:
                    raise _Reply(400, "bad chunked body")
                if size == 0:
                    while self.rfile.readline(1024).strip():    # trailers
                        pass
                    if total > BODY_MAX:
                        raise too_big
                    return data
                total += size
                if total > DISCARD_MAX:
                    raise too_big
                piece = self.rfile.read(size)    # past BODY_MAX: read on and dropped, so the 413 is seen
                if total <= BODY_MAX:
                    data += piece
                self.rfile.readline(1024)
        n = self._content_length()
        if n < 0:
            raise _Reply(400, "bad Content-Length")
        if n > BODY_MAX:
            self._drain()
            raise too_big
        return self.rfile.read(n)

    def _read_json(self):
        raw = self._body()
        try:
            return _clean(json.loads(raw))
        except (ValueError, RecursionError) as e:
            raise _Reply(400, "invalid JSON: %s" % e)

    # -- routes ------------------------------------------------------------------------------------

    def _route(self, method, path, query):
        srv = self.server
        if path == "/api/health":
            self._method(method, "GET")
            ok = srv.clock() - srv.engine.last_tick <= HEALTH_STALE_S
            return self._json(200 if ok else 503, {"ok": ok})
        if path == "/api/events":
            self._method(method, "POST")
            client = self._event_client()
            payload = self._read_json()
            try:
                eid = srv.engine.on_event(client, payload, srv.clock())
            except ValueError as e:
                raise _Reply(400, str(e))
            return self._json(202, {"id": eid})
        if not srv.full:
            raise _Reply(404, "not found")
        self._user()
        api = {"/api/status": lambda: srv.engine.status(srv.clock()), "/api/tools": srv.engine.inventory,
               "/api/self": lambda: srv.engine.self_stats(srv.clock())}
        if path in api:
            self._method(method, "GET")
            return self._json(200, api[path]())
        if path == "/api/history":
            self._method(method, "GET")
            return self._json(200, self._history(query))
        if path == "/api/run":
            self._method(method, "POST")
            return self._run()
        self._method(method, "GET")
        if path in ("/", "/index.html"):
            return self._file(srv.config.web_dir, "index.html")
        if path.startswith("/static/"):
            name = unquote(path[len("/static/"):])
            if _STATIC.fullmatch(name):
                return self._file(srv.config.web_dir, name)
        m = _OUT.fullmatch(path)
        if m and _OUT_NAME.fullmatch(unquote(m.group(2))):
            return self._file(Path(srv.config.out_dir) / m.group(1), unquote(m.group(2)))
        raise _Reply(404, "not found")

    @staticmethod
    def _method(method, allowed):
        if method != allowed:
            raise _Reply(405, "method not allowed: use %s" % allowed)

    def _file(self, folder, name):
        """A regular file of `folder` (never through a symlink, never a fifo or device)."""
        try:
            fd = os.open(os.path.join(folder, name), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError:
            raise _Reply(404, "not found")
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise _Reply(404, "not found")
            data = f.read()
        self._send(200, TYPES[name.rsplit(".", 1)[1]], data, cache="no-cache")

    def _history(self, query):
        q = parse_qs(query, keep_blank_values=True)

        def arg(name):
            return (q.get(name) or [""])[0].strip()

        metric, host = arg("metric"), arg("host")
        if not metric:
            raise _Reply(400, "metric: required")
        hosts = self.server.engine.metric_hosts(metric)
        if host:
            host = next((h for h in hosts if h.lower() == host.lower()), host)
        elif len(hosts) == 1:
            host = hosts[0]
        elif not hosts:
            raise _Reply(404, "no history for %s" % metric)
        else:
            raise _Reply(400, "host: required (%s has %s)" % (metric, ", ".join(hosts)))
        now = self.server.clock()
        if arg("from") or arg("to"):
            since = self._when(arg("from"), "from") if arg("from") else now - 86400
            until = self._when(arg("to"), "to") if arg("to") else now
        else:
            try:
                since, until = now - parse_duration(arg("since") or "24h"), now
            except ValueError as e:
                raise _Reply(400, "since: %s" % e)
        points = self.server.engine.history(metric, host, since, until)
        return {"metric": metric, "host": host, "points": [list(p) for p in points]}

    def _when(self, text, name):
        """A timestamp, or an ISO date/time (local time unless it names a zone)."""
        try:
            return float(text)
        except ValueError:
            pass
        try:
            t = datetime.datetime.fromisoformat(text)
        except ValueError:
            raise _Reply(400, "%s: expected an ISO time like 2026-11-01T08:00, got %r" % (name, text))
        if t.tzinfo is None:
            try:
                t = t.replace(tzinfo=zoneinfo.ZoneInfo(self.server.config.timezone or "UTC"))
            except (zoneinfo.ZoneInfoNotFoundError, ValueError):
                t = t.replace(tzinfo=datetime.timezone.utc)
        return t.timestamp()

    def _run(self):
        req = self._read_json()
        if not isinstance(req, dict):
            raise _Reply(400, "expected a JSON object")
        tool, host, args = req.get("tool"), req.get("host"), req.get("args") or {}
        if not isinstance(tool, str) or not tool.strip():
            raise _Reply(400, "tool: required")
        if host is not None and not isinstance(host, str):
            raise _Reply(400, "host: expected text")
        if not isinstance(args, dict):
            raise _Reply(400, "args: expected an object of name: value")
        flags = {}
        for name in ("detail", "confirm"):
            try:
                flags[name] = parse_bool(req.get(name, False))
            except ValueError as e:
                raise _Reply(400, "%s: %s" % (name, e))

        # The run goes on a thread of its own and its lines come through a queue, so a slow client never
        # holds up the tool's output. Errors come before the first line: the status is known by then.
        items = queue.SimpleQueue()

        def work():
            try:
                r = self.server.engine.run_now(tool.strip(), (host or "").strip() or None, args, flags["detail"],
                                               lambda text: items.put(("out", text)), confirm=flags["confirm"])
                items.put(("done", r))
            except Exception as e:
                items.put(("error", e))

        threading.Thread(target=work, name="hk-web-run", daemon=True).start()
        kind, value = items.get()
        if kind == "error":
            if isinstance(value, PermissionError):
                raise _Reply(409, "confirm required")
            if isinstance(value, LookupError):
                raise _Reply(404, str(value))
            if isinstance(value, ValueError):
                raise _Reply(400, str(value))
            raise value
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self._started = True
        while True:
            lines, last = [], False
            while True:
                if kind == "out":
                    lines.append({"out": value})
                else:
                    if kind == "error":    # after the run started: not raised by the engine today
                        sys.stderr.write("housekeepd: web: a run failed after it started: %r\n" % (value,))
                        value = {"exit": None, "timed_out": False, "unreachable": False,
                                 "reason": "housekeepd error: %s" % value, "wall_s": 0, "run_id": None}
                    else:
                        value = _done(value)
                    lines.append({"done": value})
                    last = True
                    break
                try:
                    kind, value = items.get_nowait()
                except queue.Empty:
                    break
            data = "".join(json.dumps(x) + "\n" for x in lines).encode()
            self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
            if last:
                self.wfile.write(b"0\r\n\r\n")
                return
            kind, value = items.get()


class _UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    full = True

    def __init__(self, path, engine, config, clock):
        self.engine, self.config, self.clock = engine, config, clock
        self._inode = None
        super().__init__(str(path), _Handler)

    def server_bind(self):
        path = Path(self.server_address)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.stat(path.parent).st_mode & stat.S_ISVTX:
            raise ValueError("%s: the socket needs a folder of its own, not a shared one like /tmp" % path)
        os.chmod(path.parent, 0o700)
        try:
            path.unlink()    # a stale socket of an earlier run
        except FileNotFoundError:
            pass
        super().server_bind()
        os.chmod(path, 0o600)
        self._inode = os.stat(path).st_ino

    def server_close(self):
        super().server_close()
        try:
            if os.stat(self.server_address).st_ino == self._inode:    # not a newer daemon's socket
                os.unlink(self.server_address)
        except OSError:
            pass


class _TCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True
    full = False

    def __init__(self, address, engine, config, clock):
        self.engine, self.config, self.clock = engine, config, clock
        host = address[0].strip("[]")
        self.address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        super().__init__((host, address[1]), _Handler)


def make_servers(engine, config, *, clock=time.time):
    """The unix-socket server on config.socket and, when config.events_listen is set, the loopback
    listener (health and events only). Not started: the caller runs serve_forever on each."""
    servers = [_UnixServer(config.socket, engine, config, clock)]
    if config.events_listen:
        try:
            servers.append(_TCPServer(tuple(config.events_listen), engine, config, clock))
        except BaseException:
            servers[0].server_close()
            raise
    return servers

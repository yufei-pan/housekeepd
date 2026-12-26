"""bin/housekeepd as a subprocess: a temp config, tiny local tools, a FakeNtfy, the events listener on a free
loopback port. No real host, nothing leaves this machine."""
import contextlib
import datetime
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import ANY
import zoneinfo

import pytest

from hk_testlib import HK, FakeEngine, FakeNtfy, make_fake_claude, make_tool, unix_request
from hkcore.config import Config, _system_timezone
from hkcore.store import Store
from hkcore.toolspec import UNAPPROVED, folder_digest

DAEMON = HK / "bin" / "housekeepd"
CALM = '#!/bin/sh\nprintf "## Calm\\n\\n\\`\\`\\`status\\nok all fine\\n\\`\\`\\`\\n"\n'
WORRY = ('#!/bin/sh\nprintf "## Worry\\n\\n\\`\\`\\`status\\nwarn [disk] disk at 91%%\\n\\`\\`\\`\\n'
         '\\`\\`\\`metrics\\nused_pct 91\\n\\`\\`\\`\\n"\n')


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


PORT_TRIES = 3    # the port is free when picked and bound later, so another worker can take it in between: seen once at
#   32 workers; three tries need three losses in a row
TAKEN = "no event can arrive: 127.0.0.1:"    # the daemon's start log when its events port is taken (bin/housekeepd)


class Daemon:
    def __init__(self, base, ntfy_url):
        self.base = base
        self.port = free_port()
        self.sock = base / "run" / "web.sock"
        self.token_file = base / "run" / "cli.token"
        self.log = base / "daemon.log"
        tools = base / "tools"
        (tools / "_lib").mkdir(parents=True)
        shutil.copy(HK / "tools" / "_lib" / "hktool.py", tools / "_lib" / "hktool.py")
        (base / "hosts.toml").write_text("[hub]\nlocal = true\n")
        (base / "hk.toml").write_text(
            'user_login = "owner@example.com"\nntfy_url = "%s"\nevents_listen = "127.0.0.1:%d"\n'
            'page_url = "https://page/"\n[tokens]\nvps-firewatcher = "t-vps"\n'
            '[paths]\nsocket = "%s"\ncli_token = "%s"\ndb = "%s"\nout = "%s"\ntools = "%s"\nhosts = "%s"\nweb = "%s"\n'
            % (ntfy_url, self.port, self.sock, self.token_file, base / "db" / "h.sqlite", base / "out", tools,
               base / "hosts.toml", base / "web"))
        self.tools = tools
        self.proc = None

    def start(self):
        """Starts the daemon and waits for its start log. One that runs without its events listener, because another
        worker took the port in the meantime, starts again on a new one."""
        for _ in range(PORT_TRIES - 1):
            if self._start():
                return self
            self.stop()
            self._new_port()
        assert self._start(), self.log.read_text()
        return self

    def _new_port(self):
        cfg = self.base / "hk.toml"
        old, self.port = self.port, free_port()
        cfg.write_text(cfg.read_text().replace('events_listen = "127.0.0.1:%d"' % old,
                                               'events_listen = "127.0.0.1:%d"' % self.port))

    def _start(self):
        """True when it started; False when it runs without its events listener, its port taken."""
        # Today's digest counts as sent, so it is never the push a test waits for, whatever the time of day.
        (self.base / "db").mkdir(exist_ok=True)
        before = self.log.read_text() if self.log.exists() else ""
        started = before.count("started: ")
        zone = zoneinfo.ZoneInfo(_system_timezone())    # the zone the daemon reads its day in
        store = Store(self.base / "db" / "h.sqlite")
        store.meta_set("digest_day", datetime.datetime.now(zone).date().isoformat())
        store.close()
        with open(self.log, "ab") as log:
            self.proc = subprocess.Popen([sys.executable, str(DAEMON), "--config", str(self.base / "hk.toml")],
                                         stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                         start_new_session=True)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            assert self.proc.poll() is None, self.log.read_text()
            try:
                if (unix_request(self.sock, "GET", "/api/health", timeout=2)[0] == 200
                        and self.log.read_text().count("started: ") > started):    # the web comes up before the start log
                    return TAKEN not in self.log.read_text()[len(before):]
            except OSError:
                pass
            time.sleep(0.1)
        raise AssertionError("housekeepd did not start:\n" + self.log.read_text())

    def get(self, path):
        token = self.token_file.read_text().strip()
        code, _, body = unix_request(self.sock, "GET", path, headers={"Authorization": "Bearer " + token})
        assert code == 200, body
        return json.loads(body)

    def stop(self):
        if self.proc is None or self.proc.poll() is not None:
            return
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        self.proc.wait(10)


def wait_for(check, timeout, step=0.2):
    deadline = time.monotonic() + timeout
    while True:
        value = check()
        if value or time.monotonic() > deadline:
            return value
        time.sleep(step)


@pytest.fixture
def daemon():
    base = Path(tempfile.mkdtemp(prefix="hkd-", dir="/tmp"))    # unix socket paths are limited to 108 bytes
    ntfy = FakeNtfy().start()
    d = None
    try:
        d = Daemon(base, ntfy.url)
        d.ntfy = ntfy
        yield d
    finally:
        if d is not None:
            d.stop()
        ntfy.stop()
        for pidfile in base.glob("*.pid"):    # a tool the daemon failed to stop
            try:
                os.kill(int(pidfile.read_text()), signal.SIGKILL)
            except (ValueError, ProcessLookupError):
                pass
        shutil.rmtree(base, ignore_errors=True)


def card_colors(status):
    return {c["tool"]: c["color"] for c in status["cards"]}


def test_daemon_starts_runs_cards_and_serves_status(daemon):
    make_tool(daemon.tools, "calm", 'title = "Calm"\ncard = true\nevery = "60s"\nhost = "hub"\n', CALM)
    make_tool(daemon.tools, "worry", 'title = "Worry"\ncard = true\nevery = "60s"\nhost = "hub"\n', WORRY)
    (daemon.base / "db").mkdir()
    store = Store(daemon.base / "db" / "h.sqlite")
    store.set_latest("gone", "hub", 907, "kept by latest", time.time(), None, None)
    store.close()
    old = time.time() - 8 * 86400
    for name in ("905", "907"):
        (daemon.base / "out" / name).mkdir(parents=True)
        (daemon.base / "out" / name / "x.png").write_bytes(b"png")
        os.utime(daemon.base / "out" / name, (old, old))
    (daemon.base / "out" / "906").mkdir()
    daemon.start()

    assert stat.S_IMODE(os.stat(daemon.token_file).st_mode) == 0o600 and len(daemon.token_file.read_text()) >= 32
    assert stat.S_IMODE(os.stat(daemon.sock).st_mode) == 0o600
    status = wait_for(lambda: (lambda s: s if len(s["cards"]) == 2 and "grey" not in card_colors(s).values()
                               and card_colors(s)["worry"] == "amber" else None)(daemon.get("/api/status")), 15)
    assert status, daemon.get("/api/status")
    assert card_colors(status) == {"calm": "green", "worry": "amber"}
    assert [f["text"] for f in status["findings"]] == ["disk at 91%"] and status["verdict"]["need_you"] == 1
    points = wait_for(lambda: daemon.get("/api/history?metric=worry.used_pct&since=1h")["points"], 3)
    assert points and points[0][1:] == [91.0, 91.0, 91.0]    # (a sample's time is rounded to the second)
    assert daemon.get("/api/self")["pid"] == daemon.proc.pid

    # the hourly out-folder cleanup ran at start: old folders go, except one `latest` names
    # only the planted folders: a run in progress has an out/<run id> of its own, made before it and removed after
    assert sorted(p.name for p in (daemon.base / "out").iterdir() if p.name in ("905", "906", "907")) == ["906", "907"]

    # the loopback listener: health and events, and an event push reaches the (fake) ntfy
    conn = http.client.HTTPConnection("127.0.0.1", daemon.port, timeout=5)
    conn.request("POST", "/api/events", body=json.dumps({"title": "disk stall", "body": "sdw", "host": "vps"}),
                 headers={"Authorization": "Bearer t-vps", "Content-Type": "application/json"})
    r = conn.getresponse()
    assert (r.status, json.loads(r.read())) == (202, {"id": 1})
    conn.request("GET", "/api/status", headers={"Authorization": "Bearer " + daemon.token_file.read_text()})
    assert conn.getresponse().status == 404
    conn.close()
    # the event opens a capture case (it pushes after the 3-minute wait, too long to wait for here)
    event = wait_for(lambda: next((f for f in daemon.get("/api/status")["findings"]
                                   if f["key"] == "event:1" and f["case"]), None), 10, 0.2)
    # vps is no host of this daemon's: the client speaks for itself
    assert event and event["text"] == "disk stall" and event["host"] == "vps-firewatcher", daemon.get("/api/status")
    assert daemon.ntfy.posts == []    # nothing pushed at once; the warn is digest-only
    assert "triage off (no triage_url or triage_key)" in daemon.log.read_text()


def test_daemon_status_says_the_agent_is_enabled(daemon, tmp_path):
    off = daemon.start().get("/api/status")["agent"]
    assert off["enabled"] is False and "command" in off["why"] and off["running"] == []
    daemon.stop()
    fake = make_fake_claude(tmp_path / "fake", [])
    with open(daemon.base / "hk.toml", "a") as f:
        f.write('[agent]\ncommand = "%s"\n' % fake.path)
    status = daemon.start().get("/api/status")
    assert status["agent"]["enabled"] is True and status["agent"]["why"] == ""
    assert "agent: on" in daemon.log.read_text()


def test_a_crash_between_an_approves_renames_is_undone_at_start(daemon):
    root = daemon.base / "db" / "agent-tools"
    old = make_tool(root, ".old-mine", 'title = "Mine"\nevery = "1h"\n', "#!/bin/sh\necho hi\n")
    (root / ".new-mine").mkdir()
    daemon.start()
    assert (root / "mine" / "run").is_file()
    assert not old.exists() and not (root / ".new-mine").exists()


def test_daemon_survives_a_broken_tool(daemon):
    make_tool(daemon.tools, "calm", 'title = "Calm"\ncard = true\nhost = "hub"\n', CALM)
    make_tool(daemon.tools, "bad", 'title = "Bad\ncard = true\n', CALM)    # invalid TOML
    make_tool(daemon.tools, "crashy", 'title = "Crashy"\ncard = true\nhost = "hub"\n', "#!/bin/sh\nexit 2\n")    # 3 would be an incomplete run
    daemon.start()
    tools = {t["name"]: t for t in daemon.get("/api/tools")}
    assert tools["bad"]["error"] and tools["calm"]["error"] is None
    status = wait_for(lambda: (lambda s: s if s["cards"] and all(sec["updated"] or sec["grey"] for c in s["cards"]
                                                               for sec in c["sections"]) else None)(
        daemon.get("/api/status")), 15)
    colors = card_colors(status)
    assert colors["calm"] == "green" and colors["crashy"] == "grey" and colors.get("bad") in ("grey", None)
    assert unix_request(daemon.sock, "GET", "/api/health")[0] == 200 and daemon.proc.poll() is None


def test_the_tool_list_names_the_hosts_of_a_tool_that_runs_on_any_host(daemon):
    """/api/tools (the page's Run form, `hk list`) never carries the word "any": clients get the fleet's names."""
    make_tool(daemon.tools, "anywhere", 'title = "Anywhere"\nchanges = true\nhost = "any"\n', CALM)
    make_tool(daemon.tools, "everywhere", 'title = "Everywhere"\nhost = "all"\n', CALM)
    make_tool(daemon.tools, "here", 'title = "Here"\nhost = "hub"\n', CALM)
    daemon.start()
    tools = {t["name"]: t["hosts"] for t in daemon.get("/api/tools")}
    assert tools == {"anywhere": ["hub"], "everywhere": ["hub"], "here": ["hub"]}


def test_daemon_exits_cleanly_on_sigterm_and_kills_tools(daemon):
    slow, manual = daemon.base / "slow.pid", daemon.base / "manual.pid"
    make_tool(daemon.tools, "slow", 'title = "Slow"\ncard = true\ntimeout = "120s"\nhost = "hub"\n',
              "#!/bin/sh\necho $$ > %s\nexec sleep 307\n" % slow)
    make_tool(daemon.tools, "manual", 'title = "Manual"\ntimeout = "120s"\nhost = "hub"\n',    # no card: run by hand
              "#!/bin/sh\necho started\necho $$ > %s\nexec sleep 308\n" % manual)
    daemon.start()
    answers = []
    token = daemon.token_file.read_text()

    def call():
        try:
            answers.append(unix_request(daemon.sock, "POST", "/api/run", body={"tool": "manual"},
                                        headers={"Authorization": "Bearer " + token}, timeout=20))
        except (http.client.IncompleteRead, ConnectionError):
            pass    # the stream cut as the daemon exits, which the end of the test allows
    client = threading.Thread(target=call)
    client.start()
    assert wait_for(lambda: slow.exists() and slow.read_text().strip() and manual.exists() and
                    manual.read_text().strip(), 10)
    pids = [int(slow.read_text()), int(manual.read_text())]
    for pid in pids:
        os.kill(pid, 0)    # running
    t = time.monotonic()
    daemon.proc.send_signal(signal.SIGTERM)
    assert daemon.proc.wait(10) == 0
    assert time.monotonic() - t < 10
    for pid in pids:
        assert wait_for(lambda: not Path("/proc/%d" % pid).exists(), 3), "a tool is still running"
    client.join(20)
    if answers:    # the stream may end with its done line, or be cut as the daemon exits
        assert answers[0][0] == 200 and answers[0][2].startswith(b'{"out": "started\\n"}')
    assert not daemon.sock.exists()
    log = daemon.log.read_text()
    assert "Traceback" not in log and "housekeepd: stopped\n" in log
    with contextlib.closing(sqlite3.connect(daemon.base / "db" / "h.sqlite")) as db:
        reasons = dict(db.execute("SELECT tool, reason FROM runs WHERE tool IN ('slow', 'manual')").fetchall())
    assert reasons == {"slow": "stopped by housekeepd shutdown", "manual": "stopped by housekeepd shutdown"}

    slow.unlink()
    daemon.start()    # a restart: the card the shutdown cut short is not grey
    sections = {c["tool"]: c for c in daemon.get("/api/status")["cards"]}["slow"]["sections"]
    assert [x["grey"] for x in sections] == [None] and daemon.get("/api/status")["findings"] == []
    assert wait_for(lambda: slow.exists() and slow.read_text().strip(), 10)
    daemon.proc.send_signal(signal.SIGTERM)
    assert daemon.proc.wait(10) == 0


def test_sigterm_mid_turn_continues_after_the_next_start(daemon, tmp_path):
    """A real SIGTERM: the child, in its own group, is ended within the grace, the row stays `running`, the exit is
    clean, and the next start continues the turn with --resume in `turn_mode`."""
    fake = make_fake_claude(tmp_path / "fake", [[{"text": "working"}], [{"text": "working again"}]])    # mid-turn
    with open(daemon.base / "hk.toml", "a") as f:
        f.write('[agent]\ncommand = "%s"\nturn_mode = "auto"\n' % fake.path)    # not the default
    (daemon.base / "db").mkdir(exist_ok=True)
    store = Store(daemon.base / "db" / "h.sqlite")
    cid = store.add_case(source="note", host="hub", kind="note", ident="n1", title="a note", opened=time.time(),
                         agent_state="queued",
                         agent_held=json.dumps({"text": "look at this", "typed": False, "at": time.time()}))
    store.close()

    def case():
        store = Store(daemon.base / "db" / "h.sqlite")
        try:
            return store.case(cid), [(ln["kind"], ln["text"]) for ln in store.lines(cid)]
        finally:
            store.close()

    daemon.start()
    assert wait_for(lambda: ("claude", "working") in case()[1], 10), daemon.log.read_text()
    t = time.monotonic()
    daemon.proc.send_signal(signal.SIGTERM)
    assert daemon.proc.wait(10) == 0
    assert time.monotonic() - t < 10
    assert fake.signals(0) == [15]
    row, seen = case()
    session = row["agent_session"]
    assert row["agent_state"] == "running" and row["agent_last"] == "" and session
    assert [line for line in seen if line[0] == "agent"] == [("agent", "started")]    # no failure line

    daemon.start()
    assert wait_for(lambda: ("claude", "working again") in case()[1], 10), daemon.log.read_text()
    argv = fake.spawns()[1]["argv"]
    assert argv[argv.index("--resume") + 1] == session
    assert argv[argv.index("--permission-mode") + 1] == "auto"
    assert case()[0]["agent_continued"] == 1
    assert ("agent", "restarted: housekeepd restarted") in case()[1]
    daemon.proc.send_signal(signal.SIGTERM)
    assert daemon.proc.wait(10) == 0
    log = daemon.log.read_text()
    assert "Traceback" not in log and "some threads did not finish" not in log


def test_a_start_whose_events_port_another_worker_took_starts_on_a_new_one(daemon):
    """The harness's own retry: a port taken between free_port and the daemon's bind (another worker's) costs a start."""
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", daemon.port))
        taken.listen()
        daemon.start()
        assert daemon.port != taken.getsockname()[1] and daemon.log.read_text().count(TAKEN) == 1
    conn = http.client.HTTPConnection("127.0.0.1", daemon.port, timeout=5)
    conn.request("GET", "/api/health")
    assert conn.getresponse().status == 200
    conn.close()


def test_a_taken_events_port_costs_only_the_events(daemon):
    """Another program holds the listener's port: the daemon starts, checks and serves the page, and says so."""
    make_tool(daemon.tools, "calm", 'title = "Calm"\ncard = true\nhost = "hub"\n', CALM)
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", daemon.port))
        taken.listen()
        assert daemon._start() is False
        assert unix_request(daemon.sock, "GET", "/api/health") == (200, ANY, b'{"ok": true}')
        assert daemon.get("/api/self")["events_error"] == "127.0.0.1:%d: Address already in use" % daemon.port
        assert "started: " in daemon.log.read_text() and ", events on" not in daemon.log.read_text()
        assert wait_for(lambda: card_colors(daemon.get("/api/status")) == {"calm": "green"}, 10)


def test_the_events_listener_starts_once_its_port_is_free():
    module, engine, port = _daemon_module(), FakeEngine(), free_port()
    base = Path(tempfile.mkdtemp(prefix="hkd-", dir="/tmp"))
    config = Config(socket=base / "run" / "web.sock", events_listen=("127.0.0.1", port), cli_token=base / "none")
    try:
        with socket.socket() as taken:
            taken.bind(("127.0.0.1", port))
            taken.listen()
            servers = module.web.make_servers(engine, config)
            assert len(servers) == 1 and engine.events_error
            module.retry_events(engine, config, servers)
            assert len(servers) == 1
        module.retry_events(engine, config, servers)
        assert len(servers) == 2 and engine.events_error == ""
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/health")
        assert conn.getresponse().status == 200
        conn.close()
        module.retry_events(engine, config, servers)    # and is not made twice
        assert len(servers) == 2
        servers[1].shutdown()
    finally:
        for s in servers:
            s.server_close()
        shutil.rmtree(base, ignore_errors=True)


def test_daemon_bad_config_exits_with_the_reason(tmp_path):
    cfg = tmp_path / "hk.toml"
    cfg.write_text('digest_at = "25:00"\n')
    r = subprocess.run([sys.executable, str(DAEMON), "--config", str(cfg)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 2 and "digest_at" in r.stderr and "Traceback" not in r.stderr


def test_a_process_name_that_is_not_utf8_is_read_at_a_stop():
    """The kernel cuts a name at 15 bytes, which can fall inside a character."""
    child = subprocess.Popen([sys.executable, "-c", "import sys; open('/proc/self/comm', 'wb').write(b'caf\\xc3'); "
                                                    "print('named', flush=True); sys.stdin.read()"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert child.stdout.readline() == b"named\n"
        assert child.pid in [pid for pid, _ in _daemon_module()._descendants(os.getpid())]
    finally:
        child.communicate()


def test_the_start_makes_the_token_known_to_the_redaction(daemon):
    """The token the daemon writes at its start is redacted in what it shows: here an event that quotes it."""
    daemon.start()
    token = daemon.token_file.read_text()
    conn = http.client.HTTPConnection("127.0.0.1", daemon.port, timeout=5)
    conn.request("POST", "/api/events", body=json.dumps({"title": "read " + token + " somewhere"}),
                 headers={"Authorization": "Bearer t-vps", "Content-Type": "application/json"})
    assert conn.getresponse().status == 202
    conn.close()
    said = json.dumps([f["text"] for f in daemon.get("/api/status")["findings"]])
    assert token not in said and "read [redacted] somewhere" in said


def test_the_cli_token_is_one_of_the_configs_secrets_and_never_in_its_repr(tmp_path):
    token = _daemon_module().write_token(tmp_path / "cli.token")
    assert token == (tmp_path / "cli.token").read_text() and len(token) >= 32
    config = Config(cli_secret=token, triage_key="the-triage-key")
    assert config.secrets() == ("the-triage-key", token) and token not in repr(config)


def test_a_second_daemon_leaves_the_live_one_alone(daemon):
    make_tool(daemon.tools, "calm", 'title = "Calm"\ncard = true\nhost = "hub"\n', CALM)
    daemon.start()
    token = daemon.token_file.read_text()
    r = subprocess.run([sys.executable, str(DAEMON), "--config", str(daemon.base / "hk.toml")], capture_output=True,
                       text=True, timeout=30)
    assert r.returncode == 1 and "another housekeepd is listening on %s" % daemon.sock in r.stderr
    assert "Traceback" not in r.stderr and daemon.token_file.read_text() == token
    assert unix_request(daemon.sock, "GET", "/api/health")[0] == 200 and daemon.get("/api/tools")


def test_a_file_where_the_socket_should_be_stops_the_start_and_is_kept(daemon):
    """The real start order: the first check (socket_in_use) finds nothing listening at a regular file, the token is
    written, then make_servers refuses: the journal line names the fix, the exit is 1, the file is not touched."""
    (daemon.base / "run").mkdir(mode=0o700)
    daemon.sock.write_bytes(b"not a socket\n")
    r = subprocess.run([sys.executable, str(DAEMON), "--config", str(daemon.base / "hk.toml")], capture_output=True,
                       text=True, timeout=30)
    assert r.returncode == 1 and "Traceback" not in r.stderr
    assert ("housekeepd: cannot listen: paths.socket names an existing file that is not a socket: %s (it is -rw-" % daemon.sock
            in r.stderr), r.stderr
    assert daemon.sock.read_bytes() == b"not a socket\n"


def test_daemon_startup_errors_name_the_file(daemon):
    (daemon.base / "hosts.toml").unlink()
    r = subprocess.run([sys.executable, str(DAEMON), "--config", str(daemon.base / "hk.toml")], capture_output=True,
                       text=True, timeout=30)
    assert (r.returncode, r.stderr.strip()) == (
        2, "housekeepd: %s: No such file or directory" % (daemon.base / "hosts.toml"))
    (daemon.base / "hosts.toml").write_text("[hub]\nlocal = true\n")
    (daemon.base / "db" / "h.sqlite").mkdir(parents=True)    # the database path is a folder
    r = subprocess.run([sys.executable, str(DAEMON), "--config", str(daemon.base / "hk.toml")], capture_output=True,
                       text=True, timeout=30)
    assert r.returncode == 2 and "housekeepd: %s: " % (daemon.base / "db" / "h.sqlite") in r.stderr
    assert "Traceback" not in r.stderr


@pytest.mark.parametrize("token, store_name, keys", [
    ("h.sqlite", "h.sqlite", "paths.cli_token and paths.db"),
    ("h", "h.new", "paths.db and paths.cli_token's temp file")])    # a start unlinks <cli_token>.new first
def test_a_store_named_as_the_cli_token_or_its_temp_is_refused_at_load_and_left_whole(daemon, token, store_name, keys):
    # R27: the start wrote a fresh token over paths.cli_token, so a store named there became a 43-byte token; and it
    # unlinked <cli_token>.new first, so a store named that was gone
    db = daemon.base / "db" / store_name
    db.parent.mkdir()
    store = Store(db)
    store.meta_set("digest_day", "2026-11-14")
    store.close()
    before = db.read_bytes()
    cfg = daemon.base / "hk.toml"
    cfg.write_text(cfg.read_text().replace('cli_token = "%s"' % daemon.token_file,
                                           'cli_token = "%s"' % (db.parent / token))
                   .replace('db = "%s"' % (daemon.base / "db" / "h.sqlite"), 'db = "%s"' % db))
    r = subprocess.run([sys.executable, str(DAEMON), "--config", str(cfg)], capture_output=True, text=True, timeout=30)
    assert (r.returncode, r.stderr.strip()) == (2, "housekeepd: %s: %s name the same file %s: "
                                                   "give each a file of its own" % (cfg, keys, os.path.realpath(db)))
    assert db.read_bytes() == before and not daemon.sock.exists()


def use_tools(daemon, folders):
    """paths.tools as a list of folders."""
    cfg = daemon.base / "hk.toml"
    old = 'tools = "%s"\n' % daemon.tools
    assert old in cfg.read_text()
    cfg.write_text(cfg.read_text().replace(old, "tools = [%s]\n" % ", ".join('"%s"' % f for f in folders)))


def test_named_tools_folder_missing_is_a_start_error(daemon):
    make_tool(daemon.tools, "calm", 'title = "Calm"\ncard = true\n', CALM)
    site = daemon.base / "site"
    use_tools(daemon, [daemon.tools, site])
    r = subprocess.run([sys.executable, str(DAEMON), "--config", str(daemon.base / "hk.toml")], capture_output=True,
                       text=True, timeout=30)
    assert (r.returncode, r.stderr.strip()) == (2, "housekeepd: %s: No such file or directory" % site)
    site.write_text("a file in its place")
    r = subprocess.run([sys.executable, str(DAEMON), "--config", str(daemon.base / "hk.toml")], capture_output=True,
                       text=True, timeout=30)
    assert (r.returncode, r.stderr.strip()) == (2, "housekeepd: %s: Not a directory" % site)
    assert not daemon.sock.exists()


def test_start_log_names_site_overrides(daemon):
    make_tool(daemon.tools, "x", 'title = "X"\ncard = true\n', CALM)
    site = daemon.base / "site"
    make_tool(site, "x", 'title = "X (site)"\n', WORRY)
    (site / "x" / "tool.toml").unlink()
    (site / "x" / "notes.txt").write_text("site only\n")
    use_tools(daemon, [daemon.tools, site])
    daemon.start()
    log = daemon.log.read_text()
    assert "housekeepd: site layer: 1 files override public ones (x/run); 1 added\n" in log
    assert log.index("site layer: ") < log.index("started: ")
    assert wait_for(lambda: card_colors(daemon.get("/api/status")).get("x") == "amber", 15)    # the site run ran


def test_start_log_names_added_lib_and_security_files(daemon):
    module = _daemon_module()
    assert module.site_layer_line(["/pub"], [], []) == "site layer: none"
    assert module.site_layer_line(["/pub", "/site"], [], ["_lib/site.py", "mine/run", "security/expected/a.txt"]) \
        == "site layer: 0 files override public ones; 3 added (_lib/site.py, security/expected/a.txt, …)"
    assert module.site_layer_line(["/pub", "/site"], ["a/run", "b/run"], ["_lib/site.py"]) \
        == "site layer: 2 files override public ones (a/run, b/run); 1 added (_lib/site.py)"


def test_site_layer_line_names_a_site_off_limits_file_as_ignored():
    module = _daemon_module()
    assert module.site_layer_line(["/pub", "/site"], ["x/off-limits.txt"], ["_lib/off-limits.txt", "_lib/a.py",
                                                                           "x/data/off-limits.txt"]) \
        == ("site layer: 0 files override public ones; 2 added (_lib/a.py, …); _lib/off-limits.txt, x/off-limits.txt"
            " (ignored: off-limits comes from hosts.toml)")


def test_start_log_names_each_hosts_off_limits_list(daemon):
    (daemon.base / "hosts.toml").write_text('[hub]\nlocal = true\noff_limits = ["/srv/pool*", "/srv/parity"]\n'
                                            '[other]\naddress = "192.0.2.9"\n')
    make_tool(daemon.tools, "calm", 'title = "Calm"\ncard = true\n', CALM)
    daemon.start()
    log = daemon.log.read_text()
    assert "housekeepd: off-limits: hub: /srv/pool*, /srv/parity\n" in log and "off-limits: other" not in log
    assert log.index("off-limits: ") < log.index("started: ")


def test_off_limits_lines_skip_hosts_without_a_list():
    from hkcore.config import Host
    module = _daemon_module()
    hosts = [Host("a", True, "a", [], False, [], ["/srv/pool*"]), Host("b", False, "b", [], False, [])]
    assert module.off_limits_lines(hosts) == ["off-limits: a: /srv/pool*"]


def test_triage_off_names_what_is_missing_in_the_log(daemon):
    conf = daemon.base / "hk.toml"
    conf.write_text('gufo_key = "k-only"\n' + conf.read_text())    # the old key name, and no url
    make_tool(daemon.tools, "calm", 'title = "Calm"\ncard = true\n', CALM)
    daemon.start()
    log = daemon.log.read_text()
    assert ", triage off (no triage_url)\n" in log and "k-only" not in log


def test_the_configs_own_fields_reach_the_model(daemon, fake_llm):
    fake_llm.replies = ['{"why": "a test"}']
    conf = daemon.base / "hk.toml"
    conf.write_text('triage_url = "%s"\ntriage_key = "k-1"\ntriage_extra = { cache_persist = false }\n' % fake_llm.url
                    + conf.read_text())
    make_tool(daemon.tools, "calm", 'title = "Calm"\ncard = true\n', CALM)
    daemon.start()
    token = daemon.token_file.read_text().strip()
    code, _, body = unix_request(daemon.sock, "POST", "/api/tell", {"text": "is it there?", "urgent": True},
                                 headers={"Authorization": "Bearer " + token})
    assert code == 201, body
    assert wait_for(fake_llm.bodies, 20) and fake_llm.bodies()[0]["cache_persist"] is False


def test_triage_line_says_on_with_the_name_or_what_is_missing():
    from hkcore.config import Config
    module = _daemon_module()
    assert module.triage_line(Config(triage_url="http://m:1/v1", triage_key="k", triage_name="owl")) \
        == "on at http://m:1/v1 (owl)"
    assert module.triage_line(Config(triage_url="http://m:1/v1", triage_key="k")) == "on at http://m:1/v1 (the model)"
    assert module.triage_line(Config(triage_key="k")) == "off (no triage_url)"
    assert module.triage_line(Config(triage_url="http://m:1/v1")) == "off (no triage_key)"
    assert module.triage_line(Config()) == "off (no triage_url or triage_key)"


def _daemon_module():
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader("hk_daemon_bin", str(DAEMON))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def test_clean_out_keeps_the_out_folder_under_its_cap_oldest_first_sparing_latest(tmp_path):
    from hkcore.store import Store
    d = _daemon_module()
    assert d.OUT_MAX_BYTES == 1 << 30
    now = time.time()
    out = tmp_path / "out"
    for run_id in range(1, 7):    # 6 folders of 100 bytes, run 1 oldest
        folder = out / str(run_id)
        folder.mkdir(parents=True)
        (folder / "x.png").write_bytes(b"x" * 100)
        os.utime(folder, (now - 7000 + run_id * 1000, now - 7000 + run_id * 1000))
    old = out / "9"
    old.mkdir()
    os.utime(old, (now - d.OUT_KEEP_S - 10,) * 2)
    store = Store(tmp_path / "h.sqlite")
    store.set_latest("power", "hub", 1, "", now, None, None)    # the oldest is a card's latest: spared
    d.clean_out(out, store, now, max_bytes=350)
    assert sorted(p.name for p in out.iterdir()) == ["1", "5", "6"]    # 600 bytes: 2, 3, 4 go
    d.clean_out(out, store, now, max_bytes=50)
    assert sorted(p.name for p in out.iterdir()) == ["1"]


def test_clean_out_takes_only_digit_named_run_folders_and_counts_only_those_toward_the_cap(tmp_path):
    """R27 round 1: a run's folder is named by its id, digits only (Engine._run), so `clean_out` removes, and counts toward
    the cap, only an ASCII digit-named real folder; the entries a state folder holds beside it, which are no run's, stay."""
    from hkcore.store import Store
    d = _daemon_module()
    now = time.time()
    state = tmp_path / "state"
    old = now - d.OUT_KEEP_S - 10
    others = ["agent-tools", "proposals", "agent", "7x", "x7", "-7", "7.5", "\u0663"]    # no digits-only ASCII name
    for name in others:
        (state / name).mkdir(parents=True)
        (state / name / "tool.toml").write_bytes(b"x" * 100)
        os.utime(state / name, (old, old))
    (state / "history.sqlite").write_bytes(b"x" * 5000)    # a file: never a run's folder, and bigger than the cap
    (state / "5").write_bytes(b"x")    # a file named like a run
    for name in ("5", "history.sqlite"):
        os.utime(state / name, (old, old))
    (state / "8").mkdir()
    (state / "8" / "x.png").write_bytes(b"x" * 100)
    os.utime(state / "8", (old, old))    # a run's, older than the keep time: goes
    (state / "9").mkdir()
    (state / "9" / "x.png").write_bytes(b"x" * 100)    # a run's, recent: stays, as the others don't count toward the cap
    store = Store(tmp_path / "h.sqlite")
    d.clean_out(state, store, now, max_bytes=150)
    assert sorted(p.name for p in state.iterdir()) == sorted(others + ["5", "9", "history.sqlite"])
    assert (state / "agent-tools" / "tool.toml").read_bytes() == b"x" * 100
    d.clean_out(state, store, now, max_bytes=50)    # over the cap: a run's folder goes, nothing else
    assert sorted(p.name for p in state.iterdir()) == sorted(others + ["5", "history.sqlite"])


def test_the_store_is_thinned_once_a_day():
    """Every keep time is in days, and a pass holds the store's lock while it reads both metric tables."""
    assert _daemon_module().THIN_S == 86400 and 'every("thin", THIN_S, store.thin, stop)' in DAEMON.read_text()


def test_digest_extras_merge_the_cases_the_safe_list_and_what_claude_waits_on():
    module = _daemon_module()
    asked = []

    class Part:
        def __init__(self, parts):
            self.parts = parts

        def digest_parts(self, *window):
            asked.append(window)
            return self.parts

    cases = Part({"look_lines": ["hub: ok"], "inbox_lines": [], "needs_claude": 1, "quiet": {}, "look_pending": False})
    safe = Part({"autofix_lines": ["vps: Restart app.service at 08:02 (app.service failed at 08:01)"],
                 "paused_lines": [], "autofixed_findings": [7]})
    agent = Part({"prompt_lines": ["hub: Claude is waiting: Which disk?"]})    # what waits now, whatever the window
    extras = module.digest_extras(cases, safe, agent, 100.0, 200.0)
    assert extras == {**cases.parts, **safe.parts, **agent.parts} and asked == [(100.0, 200.0), (100.0, 200.0), ()]


def test_agent_tools_load_after_the_store_opens(daemon):
    agent = daemon.base / "db" / "agent-tools"
    good = make_tool(agent, "mine", 'title = "Mine"\ncard = true\nevery = "5m"\nhost = "hub"\n', CALM)
    make_tool(agent, "unapproved", 'title = "No"\ncard = true\nevery = "5m"\nhost = "hub"\n', CALM)
    (daemon.base / "db").mkdir(exist_ok=True)
    store = Store(daemon.base / "db" / "h.sqlite")
    store.set_agent_tool("mine", folder_digest(good), "page", time.time(), None, None)
    store.close()
    daemon.start()
    tools = {t["name"]: t for t in daemon.get("/api/tools")}
    assert tools["mine"]["layer"] == "agent" and tools["mine"]["error"] is None    # live at the first start
    assert tools["unapproved"]["error"] == UNAPPROVED
    assert wait_for(lambda: any(c["id"] == "mine" and c["sections"][0]["markdown"]
                                for c in daemon.get("/api/status")["cards"]), 10)
    assert "tool unapproved is broken: " + UNAPPROVED in daemon.log.read_text()


def test_the_agent_folders_are_made_at_start(daemon):
    daemon.start()
    for name in ("agent-tools", "proposals"):
        assert stat.S_IMODE((daemon.base / "db" / name).stat().st_mode) == 0o700


def test_paths_that_cant_be_made_arent_fatal(daemon):
    (daemon.base / "a-file").write_text("in the way")
    with open(daemon.base / "hk.toml", "a") as f:    # [paths] is the file's last table
        f.write('agent_tools = "%s"\nproposals = "%s"\n' % (daemon.base / "a-file" / "t", daemon.base / "a-file" / "p"))
    make_tool(daemon.tools, "calm", 'title = "Calm"\ncard = true\nevery = "5m"\nhost = "hub"\n', CALM)
    daemon.start()
    assert {t["name"] for t in daemon.get("/api/tools")} == {"calm"}
    log = daemon.log.read_text()
    assert str(daemon.base / "a-file" / "t") in log and str(daemon.base / "a-file" / "p") in log


def test_the_daemon_has_a_scout_loop(daemon, tmp_path):
    fake = make_fake_claude(tmp_path / "fake", [[{"text": "Looked."}, {"result": "success", "text": "Looked."}]])
    with open(daemon.base / "hk.toml", "a") as config:
        config.write('[agent]\ncommand = "%s"\nturn_mode = "auto"\n[scout]\nat = "00:00"\n' % fake.path)
    daemon.start()

    def seen():
        status = daemon.get("/api/status")
        return status["scout"]["last_at"] or any(c["kind"] == "scout" for c in status["open_cases"])
    assert wait_for(seen, 30), daemon.log.read_text()
    assert wait_for(lambda: daemon.get("/api/status")["scout"]["last_line"] == "Looked.", 30), daemon.log.read_text()
    assert fake.mode(0) == "auto"    # `[agent] turn_mode`, as every turn


def test_a_queued_push_leaves_within_about_a_second(daemon):
    """The pump runs every PUMP_S, one second (2026-11-07): at 15 s every push waited 9.4 s at the median for it."""
    from hkcore.notify import PUMP_S
    assert PUMP_S == 1
    daemon.start()
    wait_for(lambda: daemon.get("/api/status"), 15)
    store = Store(daemon.base / "db" / "h.sqlite")
    try:
        time.sleep(2)    # past any push of the start itself
        before = len(daemon.ntfy.posts)
        queued = time.monotonic()
        store.queue_push("fail", "a queued push", "body", 4, time.time())
        assert wait_for(lambda: len(daemon.ntfy.posts) > before, 5, 0.05)
        assert time.monotonic() - queued < 2.5    # a second's period, and a little for the post itself
    finally:
        store.close()

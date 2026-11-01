import configparser
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import shutil
import socket
import subprocess
import threading
import time

import pytest

from hk_testlib import HK, FakeNtfy, py39

SCRIPT = HK / "watchdog" / "hk-watchdog"
HOME_OFFLINE = "hub: home is offline (router's public address does not answer)"
HUB_DOWN = "hub: hub is down (no answer over the tailnet)"
HK_DOWN = "hub: housekeepd is not answering (hub is up)"


class Health(ThreadingHTTPServer):
    """Stands in for housekeepd's /api/health: `mode` is "ok" (200 {"ok": true}), "bad" (200 {"ok": false}) or
    "error" (503)."""

    def __init__(self):
        super().__init__(("127.0.0.1", 0), _HealthHandler)
        self.mode = "ok"
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self):
        return "http://127.0.0.1:%d/api/health" % self.server_port


class _HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        mode = self.server.mode
        body = json.dumps({"ok": mode == "ok"}).encode()
        self.send_response(503 if mode == "error" else 200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


def listener():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(8)
    return s


def closed_address():
    s = listener()
    address = "127.0.0.1:%d" % s.getsockname()[1]
    s.close()
    return address


def address(s):
    return "127.0.0.1:%d" % s.getsockname()[1]


class Env:
    def __init__(self, tmp_path):
        self.py = py39()
        if self.py is None:
            pytest.skip("no Python 3.9 (uv python find 3.9)")
        self.health = Health()
        self.ntfy = FakeNtfy().start()
        self.home = listener()
        self.hub = listener()
        self.state = tmp_path / "state" / "state.json"
        self.conf = tmp_path / "hk-watchdog.conf"
        self.stderr = ""
        self.write_conf()

    def write_conf(self, ntfy_url=None, **extra):
        values = {"health_url": self.health.url, "hub": address(self.hub), "home": address(self.home),
                  "ntfy_url": self.ntfy.url if ntfy_url is None else ntfy_url,
                  "page_url": "https://hub.example/", "state": str(self.state), "fail_after": "3",
                  "timeout": "2"}
        values.update(extra)
        self.conf.write_text("[watchdog]\n" + "".join("%s = %s\n" % kv for kv in values.items()))

    def run(self):
        r = subprocess.run([self.py, str(SCRIPT), "--config", str(self.conf)], capture_output=True, text=True,
                           timeout=60)
        assert r.returncode == 0, r.stderr
        self.stderr += r.stderr
        return r

    def run_n(self, n):
        for _ in range(n):
            self.run()

    def saved(self):
        return json.loads(self.state.read_text())

    def titles(self):
        return [p[1]["Title"] for p in self.ntfy.posts]

    def close(self):
        self.health.shutdown()
        self.health.server_close()
        self.ntfy.stop()
        self.home.close()
        self.hub.close()


@pytest.fixture
def env(tmp_path):
    e = Env(tmp_path)
    yield e
    e.close()


def test_up_does_nothing(env):
    env.run_n(3)
    assert env.ntfy.posts == []
    assert env.saved() == {"fails": 0, "down_since": None, "pushed": False, "pending": None}


def test_push_once_after_three_failures_with_reason(env):
    env.health.mode = "error"
    env.run_n(2)
    assert env.ntfy.posts == []
    assert env.saved()["fails"] == 2
    env.run()
    assert [p[1]["Title"] for p in env.ntfy.posts] == [HK_DOWN]
    path, headers, body = env.ntfy.posts[0]
    assert path == "/hk-topic"
    assert headers["Priority"] == "5"
    assert headers["Click"] == "https://hub.example/"
    assert "Authorization" not in headers
    assert body
    env.run_n(2)
    assert [p[1]["Title"] for p in env.ntfy.posts] == [HK_DOWN]
    state = env.saved()
    assert state["fails"] == 5 and state["pushed"] is True and state["pending"] is None
    assert isinstance(state["down_since"], float)


def test_ok_false_counts_as_down(env):
    env.health.mode = "bad"
    env.run_n(3)
    assert env.titles() == [HK_DOWN]


def test_hub_down_and_home_offline_reasons(env):
    env.health.mode = "error"
    env.write_conf(hub=closed_address())
    env.run_n(3)
    assert env.titles() == [HUB_DOWN]
    env.ntfy.posts.clear()
    env.state.unlink()
    env.write_conf(hub=closed_address(), home=closed_address())    # home wins when both are unreachable
    env.run_n(3)
    assert env.titles() == [HOME_OFFLINE]


def test_back_push_after_a_down_push(env):
    env.health.mode = "error"
    env.run_n(3)
    state = env.saved()
    state["down_since"] = time.time() - 180
    env.state.write_text(json.dumps(state))
    env.health.mode = "ok"
    env.run()
    assert env.titles() == [HK_DOWN, "hub: housekeepd is back (down 3 min)"]
    path, headers, body = env.ntfy.posts[1]
    assert headers["Priority"] == "3"
    assert headers["Click"] == "https://hub.example/"
    assert env.saved() == {"fails": 0, "down_since": None, "pushed": False, "pending": None}
    env.run()
    assert len(env.ntfy.posts) == 2


def test_failed_push_is_retried_next_run(env):
    env.health.mode = "error"
    env.ntfy.statuses = [500]
    env.run_n(3)
    assert len(env.ntfy.posts) == 1
    pending = env.saved()["pending"]
    assert pending["title"] == HK_DOWN and pending["priority"] == 5 and pending["body"]
    env.run()
    assert env.titles() == [HK_DOWN, HK_DOWN]
    assert env.saved()["pending"] is None
    env.run()
    assert len(env.ntfy.posts) == 2


def test_no_back_push_when_never_pushed(env):
    env.health.mode = "error"
    env.run_n(2)
    env.health.mode = "ok"
    env.run()
    assert env.ntfy.posts == []
    assert env.saved() == {"fails": 0, "down_since": None, "pushed": False, "pending": None}


def test_down_push_that_never_got_out_is_dropped_on_recovery(env):
    env.health.mode = "error"
    env.ntfy.statuses = [500, 500]
    env.run_n(3)
    env.health.mode = "ok"
    env.ntfy.statuses = [500]
    env.run()    # retry of the down push fails again, then it is back: nobody heard of the outage
    assert env.saved() == {"fails": 0, "down_since": None, "pushed": False, "pending": None}


def test_empty_ntfy_url_logs_only(env):
    env.write_conf(ntfy_url="")
    env.health.mode = "error"
    env.run_n(3)
    assert env.ntfy.posts == []
    assert "down: housekeepd is not answering" in env.stderr


def test_unreadable_state_starts_fresh_and_logs_once(env):
    env.state.parent.mkdir(parents=True)
    env.state.write_text("{not json")
    r = env.run()
    assert r.stderr.count("starting fresh") == 1
    assert env.saved()["fails"] == 0
    assert "starting fresh" not in env.run().stderr
    assert not [p for p in env.state.parent.iterdir() if p.name != "state.json"]    # no temp files left


def test_missing_config_does_not_crash(tmp_path):
    py = py39()
    if py is None:
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    r = subprocess.run([py, str(SCRIPT), "--config", str(tmp_path / "nope.conf")], capture_output=True, text=True,
                       timeout=60)
    assert r.returncode == 0


def test_units_parse(tmp_path):
    service, timer = HK / "watchdog" / "hk-watchdog.service", HK / "watchdog" / "hk-watchdog.timer"

    def keys(path):
        p = configparser.ConfigParser(strict=False, interpolation=None)
        p.optionxform = str
        p.read(path)
        return {s: dict(p[s]) for s in p.sections()}

    s = keys(service)
    assert s["Service"]["Type"] == "oneshot"
    assert s["Service"]["ExecStart"] == "/usr/local/sbin/hk-watchdog"
    assert s["Service"]["StateDirectory"] == "hk-watchdog"
    t = keys(timer)
    assert t["Timer"] == {"OnBootSec": "2min", "OnUnitActiveSec": "1min", "AccuracySec": "10s"}
    assert t["Install"]["WantedBy"] == "timers.target"
    if shutil.which("systemd-analyze"):
        r = subprocess.run(["systemd-analyze", "verify", str(service), str(timer)], capture_output=True, text=True)
        problems = [l for l in (r.stdout + r.stderr).splitlines()
                    if l.strip() and "hk-watchdog" in l and "/usr/local/sbin/hk-watchdog" not in l
                    or l.strip() and "hk-watchdog" not in l]
        assert not problems, problems


def test_example_config_parses_to_the_defaults():
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader("hk_watchdog", str(SCRIPT))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    cfg = module.load_config(str(HK / "watchdog" / "hk-watchdog.conf.example"))
    assert cfg == {**module.DEFAULTS, "fail_after": 3, "timeout": 10}
    assert cfg["ntfy_url"] == "" and cfg["hub"] == "100.64.0.12:22"

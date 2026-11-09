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
EXAMPLE = HK / "watchdog" / "hk-watchdog.conf.example"
OFFLINE = "hub: hub's network is offline (%s does not answer)"
HOST_DOWN = "hub: hub is down or the watchdog cannot reach it (no answer at %s)"
STUCK = "hub: housekeepd is stuck (its checks stopped; hub is up)"
HK_DOWN = "hub: housekeepd is not answering (hub is up)"
FRESH = {"fails": 0, "down_since": None, "pushed": False, "pending": None}


class Health(ThreadingHTTPServer):
    """Stands in for housekeepd's /api/health: `mode` is "ok" (200 {"ok": true}), "stuck" (503 {"ok": false}),
    "bad" (200 {"ok": false}) or "broken" (500, not JSON)."""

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
        body = b"oops" if mode == "broken" else json.dumps({"ok": mode == "ok"}).encode()
        self.send_response({"stuck": 503, "broken": 500}.get(mode, 200))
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
    """A site conf (the tracked values) and an /etc conf (the topic and the local settings), as on the watcher."""

    def __init__(self, tmp_path):
        self.py = py39()
        if self.py is None:
            pytest.skip("no Python 3.9 (uv python find 3.9)")
        self.health = Health()
        self.ntfy = FakeNtfy().start()
        self.internet = listener()
        self.host = listener()
        self.state = tmp_path / "state" / "state.json"
        self.site = tmp_path / "hk-watchdog.site.conf"
        self.conf = tmp_path / "hk-watchdog.conf"
        self.stderr = ""
        self.write_conf()

    def write_conf(self, ntfy_url=None, site=None, **etc):
        """Site keys go in `site` (None drops a key); every other keyword goes in the /etc conf."""
        site_values = {"health_url": self.health.url, "host": address(self.host),
                       "internet": address(self.internet), "name": "hub", "page_url": "https://hub.example/"}
        site_values.update(site or {})
        etc_values = {"ntfy_url": self.ntfy.url if ntfy_url is None else ntfy_url, "state": str(self.state),
                      "fail_after": "3", "timeout": "2"}
        etc_values.update(etc)
        for path, values in ((self.site, site_values), (self.conf, etc_values)):
            path.write_text("[watchdog]\n" + "".join("%s = %s\n" % kv for kv in values.items() if kv[1] is not None))

    def argv(self):
        return ["--config", str(self.site), "--config", str(self.conf)]

    def run(self, code=0):
        r = subprocess.run([self.py, str(SCRIPT)] + self.argv(), capture_output=True, text=True, timeout=60)
        assert r.returncode == code, r.stderr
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
        self.internet.close()
        self.host.close()


@pytest.fixture
def env(tmp_path):
    e = Env(tmp_path)
    yield e
    e.close()


def test_up_does_nothing(env):
    env.run_n(3)
    assert env.ntfy.posts == []
    assert env.saved() == FRESH


def test_push_once_after_three_failures_with_reason(env):
    env.health.mode = "broken"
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


def test_ok_false_with_503_is_stuck(env):
    env.health.mode = "stuck"
    env.run_n(3)
    assert env.titles() == [STUCK]
    assert env.ntfy.posts[0][1]["Priority"] == "5"


def test_ok_false_with_200_is_stuck_too(env):
    env.health.mode = "bad"
    env.run_n(3)
    assert env.titles() == [STUCK]


def test_network_offline_and_host_down_wording(env):
    env.health.mode = "broken"
    gone = closed_address()
    env.write_conf(site={"host": gone})
    env.run_n(3)
    assert env.titles() == [HOST_DOWN % gone]
    env.ntfy.posts.clear()
    env.state.unlink()
    offline = closed_address()
    env.write_conf(site={"host": closed_address(), "internet": offline})    # the network wins when both fail
    env.run_n(3)
    assert env.titles() == [OFFLINE % offline]


def test_back_push_after_a_down_push(env):
    env.health.mode = "broken"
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
    assert env.saved() == FRESH
    env.run()
    assert len(env.ntfy.posts) == 2


def test_failed_push_is_retried_next_run(env):
    env.health.mode = "broken"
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
    env.health.mode = "broken"
    env.run_n(2)
    env.health.mode = "ok"
    env.run()
    assert env.ntfy.posts == []
    assert env.saved() == FRESH


def test_down_push_that_never_got_out_is_dropped_on_recovery(env):
    env.health.mode = "broken"
    env.ntfy.statuses = [500, 500]
    env.run_n(3)
    env.health.mode = "ok"
    env.ntfy.statuses = [500]
    env.run()    # retry of the down push fails again, then it is back: nobody heard of the outage
    assert env.saved() == FRESH


@pytest.mark.parametrize("topic", ["", None, "mistyped"])
def test_no_usable_topic_fails_the_unit(env, topic):
    if topic == "mistyped":    # "ntfy_url https://…" parses as a key named "ntfy_url https"
        env.conf.write_text(env.conf.read_text().replace("ntfy_url = ", "ntfy_url "))
    elif topic is None:
        env.conf.unlink()    # the hand-kept file is gone
    else:
        env.write_conf(ntfy_url="")
    env.health.mode = "broken"
    r = env.run(code=2)
    assert "ntfy_url" in r.stderr and "/hk-topic" not in r.stderr
    assert not env.state.exists() and env.ntfy.posts == []


def test_unreadable_state_starts_fresh_and_logs_once(env):
    env.state.parent.mkdir(parents=True)
    env.state.write_text("{not json")
    r = env.run()
    assert r.stderr.count("starting fresh") == 1
    assert env.saved()["fails"] == 0
    assert "starting fresh" not in env.run().stderr
    assert not [p for p in env.state.parent.iterdir() if p.name != "state.json"]    # no temp files left


def load_module():
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader("hk_watchdog", str(SCRIPT))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def test_config_tolerance(tmp_path, capsys):
    conf = tmp_path / "c.conf"
    conf.write_text("[Watchdog]\nntfy_url = https://ntfy.example/topic   # the topic\nHOST = 192.0.2.4:22 ; tailnet\n"
                    "health_url = http://x/\ninternet = 198.51.100.1:443\nname = hub\n"
                    "fail_after = inf\ntimeout = nan\n")
    cfg = load_module().load_config([str(conf)])
    assert cfg["ntfy_url"] == "https://ntfy.example/topic" and cfg["host"] == "192.0.2.4:22"
    assert cfg["fail_after"] == 3 and cfg["timeout"] == 10
    assert capsys.readouterr().err.count("is not a number") == 2


def test_this_host_offline_is_not_counted_and_never_pushes(env):
    dead = closed_address()
    env.health.mode = "broken"
    env.write_conf(site={"internet": dead}, ntfy_url="http://%s/t" % closed_address())
    env.run_n(5)
    assert env.stderr.count("this host is offline; not counted") == 5
    assert env.saved() == FRESH
    env.health.mode = "ok"
    env.write_conf()
    env.run()
    assert env.ntfy.posts == []
    assert env.saved() == FRESH


def test_network_offline_while_ntfy_answers_is_pushed(env):
    env.health.mode = "broken"
    gone = closed_address()
    env.write_conf(site={"internet": gone})
    env.run_n(3)
    assert env.titles() == [OFFLINE % gone]


@pytest.mark.parametrize("key", ["ntfy_url", "health_url"])
@pytest.mark.parametrize("bad", ["ntfy.sh/s3cr3t", "ftp://ntfy.example/s3cr3t", "https:///s3cr3t",
                                 "https://ntfy.example/s3 cr3t", "https://ntfy.example/s3cr3t\x01",
                                 "https://ntfy.example:99999/s3cr3t", "https://ntfy.example:x/s3cr3t"])
def test_url_that_is_not_http_is_a_start_error_without_the_value(env, key, bad):
    env.health.mode = "broken"
    if key == "ntfy_url":
        env.write_conf(ntfy_url=bad)
    else:
        env.write_conf(site={"health_url": bad})
    r = env.run(code=2)
    assert "%s is not an http(s) URL" % key in r.stderr and "s3" not in r.stderr, r.stderr
    assert not env.state.exists() and env.ntfy.posts == []


def test_url_scheme_case_is_tolerated(env):
    env.write_conf(ntfy_url=env.ntfy.url.replace("http://", "HTTP://"))
    env.health.mode = "broken"
    env.run_n(3)
    assert env.titles() == [HK_DOWN]


def test_flap_during_ntfy_failure_does_not_queue_a_second_down(env):
    env.health.mode = "broken"
    env.run_n(3)    # "down" delivered
    env.health.mode = "ok"
    env.write_conf(ntfy_url="http://%s/t" % closed_address())
    env.run()    # back is queued but cannot be sent
    assert env.saved()["pending"]["title"].startswith("hub: housekeepd is back")
    env.health.mode = "broken"
    env.run_n(3)    # down again; the phone's last message already says down
    state = env.saved()
    assert state["pending"] is None and state["pushed"] is True and state["fails"] == 3
    env.health.mode = "ok"
    env.write_conf()
    env.run()    # recovery: one back push
    assert env.titles()[0] == HK_DOWN and len(env.titles()) == 2 and "is back" in env.titles()[1]


def test_state_shape_is_checked_whole(env):
    env.state.parent.mkdir(parents=True)
    for bad in ({"fails": 1, "down_since": time.time(), "pushed": True, "pending": {"body": "b", "priority": 5}},
                {"fails": 4, "down_since": "x", "pushed": True, "pending": None},
                {"fails": -1, "down_since": None, "pushed": False, "pending": None},
                {"fails": 0, "down_since": None, "pushed": "no", "pending": None},
                {"fails": 0, "pushed": False, "pending": None}):
        env.state.write_text(json.dumps(bad))
        before = env.stderr
        env.run()
        assert env.stderr[len(before):].count("starting fresh") == 1, bad
        assert env.saved() == FRESH


def test_push_failure_logging_and_tries(env):
    env.health.mode = "broken"
    env.ntfy.statuses = [500, 500, 500]
    env.run_n(3)    # the push fails once at the third check
    assert env.stderr.count("push failed") == 1 and env.saved()["pending"]["tries"] == 1
    env.run_n(2)    # two more failures, quiet; one attempt a run (no double flush)
    assert env.stderr.count("push failed") == 1
    assert len(env.ntfy.posts) == 3
    env.run()
    assert len(env.ntfy.posts) == 4
    assert "pushed after 4 tries" in env.stderr


def test_durations(env):
    d = load_module().duration
    assert [d(s) for s in (0, 59, 60, 119, 840, 3599, 3600, 29240)] == [
        "1 min", "1 min", "1 min", "1 min", "14 min", "59 min", "1 h 0 min", "8 h 7 min"]


def test_units_parse(tmp_path):
    service, timer = HK / "watchdog" / "hk-watchdog.service", HK / "watchdog" / "hk-watchdog.timer"

    def keys(path):
        p = configparser.ConfigParser(strict=False, interpolation=None)
        p.optionxform = str
        p.read(path)
        return {s: dict(p[s]) for s in p.sections()}

    s = keys(service)
    assert s["Unit"]["Description"] == "Check that housekeepd answers and push through ntfy when it does not"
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


def test_example_config_has_every_key():
    module = load_module()
    cfg = module.load_config([str(EXAMPLE)])
    assert set(cfg) == set(module.REQUIRED) | set(module.DEFAULTS)
    assert all(cfg[k] for k in module.REQUIRED)
    assert cfg["ntfy_url"] == "https://ntfy.example.net/your-topic" and cfg["fail_after"] == 3 and cfg["timeout"] == 10
    assert cfg["state"] == module.DEFAULTS["state"]
    assert cfg["host"] == "100.64.0.1:22" and cfg["internet"] == "router.example.net:443" and cfg["name"] == "hub"
    assert cfg["health_url"] == "https://hub.example.ts.net:8443/api/health"


def test_no_site_defaults_in_the_code():
    module = load_module()
    assert set(module.DEFAULTS) == {"page_url", "state", "fail_after", "timeout"}
    assert module.DEFAULTS["page_url"] == ""
    assert module.REQUIRED == ("health_url", "host", "internet", "name", "ntfy_url")
    assert module.ALIASES == {"internet": "home"}
    assert module.CONFIGS == ("/etc/hk-watchdog.site.conf", "/etc/hk-watchdog.conf")


def test_two_conf_files_later_wins(env):
    env.write_conf(page_url="https://later.example/")    # the /etc conf also sets page_url
    cfg = load_module().load_config([str(env.site), str(env.conf)])
    assert cfg["page_url"] == "https://later.example/" and cfg["ntfy_url"] == env.ntfy.url
    assert cfg["name"] == "hub" and cfg["host"] == address(env.host)
    env.health.mode = "broken"
    env.run_n(3)
    assert env.titles() == [HK_DOWN] and env.ntfy.posts[0][1]["Click"] == "https://later.example/"


def test_a_missing_conf_file_is_skipped(env, tmp_path):
    cfg = load_module().load_config([str(tmp_path / "nope.conf"), str(env.site), str(env.conf)])
    assert cfg["name"] == "hub"


def test_home_is_read_as_internet(env):
    gone = closed_address()
    env.write_conf(site={"internet": None, "home": gone})
    module = load_module()
    assert module.load_config([str(env.site), str(env.conf)])["internet"] == gone
    env.health.mode = "broken"
    env.run_n(3)
    assert env.titles() == [OFFLINE % gone]
    # internet wins over home in the same file; a later file's home wins over an earlier file's internet
    env.write_conf(site={"home": closed_address()})
    assert module.load_config([str(env.site), str(env.conf)])["internet"] == address(env.internet)
    env.write_conf(home=gone)
    assert module.load_config([str(env.site), str(env.conf)])["internet"] == gone


@pytest.mark.parametrize("key", ["health_url", "host", "internet", "name", "ntfy_url"])
def test_missing_required_key_is_a_start_error_naming_it(env, capsys, key):
    if key == "ntfy_url":
        env.write_conf(ntfy_url="")
        env.conf.write_text(env.conf.read_text().replace("ntfy_url = \n", ""))
    else:
        env.write_conf(site={key: None})
    assert load_module().main(env.argv()) == 2
    err = capsys.readouterr().err
    assert key in err and str(env.site) in err and str(env.conf) in err    # it names the files it read
    assert not env.state.exists() and env.ntfy.posts == []


def test_empty_required_key_is_a_start_error(env, capsys):
    env.write_conf(site={"name": ""})
    assert load_module().main(env.argv()) == 2
    assert "name" in capsys.readouterr().err


def test_missing_required_key_fails_the_unit(env):
    env.write_conf(site={"host": None})
    r = env.run(code=2)
    assert "host" in r.stderr
    assert not env.state.exists() and env.ntfy.posts == []


def test_no_conf_files_at_all_is_a_start_error(tmp_path, capsys):
    module = load_module()
    assert module.main(["--config", str(tmp_path / "a.conf"), "--config", str(tmp_path / "b.conf")]) == 2
    err = capsys.readouterr().err
    assert all(k in err for k in module.REQUIRED) and "files read: none" in err


def test_unreadable_or_bad_conf_is_a_start_error_naming_the_file(env, capsys):
    module = load_module()
    env.conf.unlink()
    env.conf.mkdir()    # unreadable: a directory where the file should be (tests run as root, so no chmod 000)
    assert module.main(env.argv()) == 2
    assert str(env.conf) in capsys.readouterr().err
    env.conf.rmdir()
    for bad, where in (("[watchdog]\nntfy_url = https://secret.example/t0p\nsecret-t0p line with no equals\n",
                         "line 3"),
                        ("ntfy_url = https://secret.example/t0p\nsecret-t0p line with no equals\n", "line 2"),
                        ("[watchdog]\nntfy_url = https://secret.example/t0p\nntfy_url = https://secret.example/t0p\n",
                         "line 3")):
        env.conf.write_text(bad)
        assert module.main(env.argv()) == 2
        err = capsys.readouterr().err
        assert str(env.conf) in err and where in err, err
        assert "t0p" not in err and "secret" not in err, err    # the file's content never reaches the log
    assert not env.state.exists() and env.ntfy.posts == []
    with pytest.raises(module.ConfigError):
        module.load_config([str(env.site), str(env.conf)])


def test_topic_only_file_needs_no_section_header(env):
    env.conf.write_text("# the topic\nntfy_url = %s\nstate = %s\ntimeout = 2\n" % (env.ntfy.url, env.state))
    cfg = load_module().load_config([str(env.site), str(env.conf)])
    assert cfg["ntfy_url"] == env.ntfy.url and cfg["timeout"] == 2
    env.health.mode = "broken"
    env.run_n(3)
    assert env.titles() == [HK_DOWN]


def test_titles_use_the_configured_name(env):
    env.health.mode = "broken"
    env.run_n(3)
    state = env.saved()
    state["down_since"] = time.time() - 180
    env.state.write_text(json.dumps(state))
    env.health.mode = "ok"
    env.run()
    assert env.titles() == ["hub: housekeepd is not answering (hub is up)", "hub: housekeepd is back (down 3 min)"]
    env.ntfy.posts.clear()
    env.write_conf(site={"name": "web1"})
    env.health.mode = "stuck"
    env.run_n(3)
    assert env.titles() == ["web1: housekeepd is stuck (its checks stopped; web1 is up)"]


def test_the_state_is_on_disk_before_the_rename_and_its_folder_after(tmp_path, monkeypatch):
    import importlib.machinery
    import importlib.util
    from hk_testlib import record_syncs
    loader = importlib.machinery.SourceFileLoader("hk_watchdog_script", str(SCRIPT))
    script = importlib.util.module_from_spec(importlib.util.spec_from_loader("hk_watchdog_script", loader))
    loader.exec_module(script)
    events = record_syncs(monkeypatch)
    path = tmp_path / "state" / "state.json"
    script.save_state(str(path), dict(FRESH))
    assert json.loads(path.read_text()) == FRESH
    assert [e[0] for e in events] == ["fsync", "rename", "fsync"]
    assert events[0][1].startswith(str(tmp_path / "state" / ".state."))
    assert events[1][1:] == (events[0][1], str(path)) and events[2] == ("fsync", str(tmp_path / "state"))

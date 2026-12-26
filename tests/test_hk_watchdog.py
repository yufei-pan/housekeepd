import configparser
import email.header
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import shutil
import socket
import stat
import subprocess
import threading
import time

import pytest

from hk_testlib import HK, FakeNtfy, py39

SCRIPT = HK / "watchdog" / "hk-watchdog"
EXAMPLE = HK / "watchdog" / "hk-watchdog.conf.example"
OFFLINE = "hub: hub's network is offline (%s does not answer)"
HOST_DOWN = "hub: hub is down or the watchdog cannot reach it (no answer at %s)"
STUCK = "hub: housekeepd can't do its work: its checks stopped"    # an older housekeepd says no `why`
HK_DOWN = "hub: housekeepd is not answering (hub is up)"
NOT_PUSHING = "hub: housekeepd can't do its work: pushes failing since Sun 12:25"
FRESH = {"fails": 0, "down_since": None, "pushed": False, "pending": None, "heard": None, "other": 0}


class Health(ThreadingHTTPServer):
    """Stands in for housekeepd's /api/health: `mode` is "ok" (200 {"ok": true}), "stuck" (503 {"ok": false}),
    "bad" (200 {"ok": false}), "broken" (500, not JSON) or a function that says what a daemon's `Engine.health` says, ""
    while all is well; `why`, when set, goes with a false `ok`."""

    def __init__(self):
        super().__init__(("127.0.0.1", 0), _HealthHandler)
        self.mode, self.why = "ok", None
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self):
        return "http://127.0.0.1:%d/api/health" % self.server_port


class _HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        mode, why = self.server.mode, self.server.why
        if callable(mode):    # as web.py's route answers
            why = mode()
            mode = "stuck" if why else "ok"
        answer = {"ok": mode == "ok"}
        if mode != "ok" and why is not None:
            answer["why"] = why
        body = b"oops" if mode == "broken" else json.dumps(answer).encode()
        self.send_response({"stuck": 503, "broken": 500}.get(mode, 200))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


def listener():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(64)    # nothing accepts, and each failed check connects once: room for more checks than a test makes
    return s


def address(s):
    return "127.0.0.1:%d" % s.getsockname()[1]


class Env:
    """A site conf (the tracked values) and an /etc conf (the topic and the local settings), as on the watcher."""

    def __init__(self, tmp_path):
        self.py = py39()
        if self.py is None:
            pytest.skip("no Python 3.9 (uv python find 3.9)")
        self.held = []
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

    def closed_address(self):
        """An address that refuses every connect: a socket bound there but not listening, held until close(). A port
        freed at once was taken by a parallel test's listener (21 of 3000 runs of one test under `-n 32`), so a check
        meant to find nothing found it answering."""
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        self.held.append(s)
        return address(s)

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
        for s in self.held:
            s.close()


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
    gone = env.closed_address()
    env.write_conf(site={"host": gone})
    env.run_n(3)
    assert env.titles() == [HOST_DOWN % gone]
    env.ntfy.posts.clear()
    env.state.unlink()
    offline = env.closed_address()
    env.write_conf(site={"host": env.closed_address(), "internet": offline})    # the network wins when both fail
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
    assert env.titles() == [HK_DOWN, "hub: housekeepd works again (after 3 min)"]
    path, headers, body = env.ntfy.posts[1]
    assert body == "housekeepd answers and reports nothing wrong."
    assert headers["Priority"] == "3"
    assert headers["Click"] == "https://hub.example/"
    assert env.saved() == FRESH
    env.run()
    assert len(env.ntfy.posts) == 2


def test_what_housekeepd_says_stops_it_is_pushed_once_and_its_end_once(env):
    """On the hub every push failed for hours: housekeepd answers and says so, and this host has its own way to ntfy."""
    env.health.mode, env.health.why = "stuck", "pushes failing since Sun 12:25"
    env.run_n(2)
    assert env.ntfy.posts == []    # one failed try is over within a minute or two
    env.run_n(4)
    assert env.titles() == ["hub: housekeepd can't do its work: pushes failing since Sun 12:25"]
    _, headers, body = env.ntfy.posts[0]
    assert headers["Priority"] == "5"
    assert body == ("housekeepd can't do its work: pushes failing since Sun 12:25. 3 checks in a row failed (one a "
                    "minute).")
    env.health.mode = "ok"
    env.run_n(2)
    assert env.titles()[1:] == ["hub: housekeepd works again (after 1 min)"] and env.saved() == FRESH


@pytest.mark.parametrize("why, shown", [
    ("no host reached\r\nX-Evil: 1\x1b[31m since\tSun", "no host reached X-Evil: 1 [31m since Sun"), ("w " * 500, ("w " * 100)[:200]),
    ("", "its checks stopped"), (17, "its checks stopped"), (["x"], "its checks stopped")])
def test_housekeepds_words_are_one_printable_line(env, why, shown):
    env.health.mode, env.health.why = "bad", why
    env.run_n(3)
    assert env.titles() == ["hub: housekeepd can't do its work: " + shown.strip()]


@pytest.mark.parametrize("why", ["=?utf-8?B?ZXZpbA==?=", "Platte \u201edaten\u201c ist voll \u2013 97 %"],
                         ids=["an encoded word", "beyond ASCII"])
def test_words_a_header_cant_hold_as_they_are_reach_the_phone_as_text(env, why):
    """ntfy would decode the first; with the second as it is, the push would fail at every try."""
    env.health.mode, env.health.why = "stuck", why
    env.run_n(3)
    [title] = env.titles()
    [(raw, charset)] = email.header.decode_header(title)    # one word, the whole text
    assert raw.decode(charset) == "hub: housekeepd can't do its work: " + why


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_redirect_is_no_sent_push(env, status):
    env.health.mode = "broken"
    env.ntfy.statuses = [status]
    env.run_n(3)
    assert env.ntfy.gets == [] and env.saved()["pending"]["tries"] == 1 and "push failed (HTTP Error %d" % status in env.stderr
    env.run()
    assert env.titles() == [HK_DOWN, HK_DOWN] and env.saved()["pending"] is None


def test_a_state_that_cannot_be_saved_fails_the_unit(env):
    """Without its state it would count no failed check, or push the same thing every minute: the unit fails, up or down,
    so it is seen before it matters."""
    env.state.parent.write_text("a file where the folder should be")
    r = env.run(code=1)
    assert "cannot write state" in r.stderr and env.ntfy.posts == []
    env.health.mode = "broken"
    env.run(code=1)
    env.state.parent.unlink()
    env.run()
    assert env.saved()["fails"] == 1


def test_the_state_is_written_whole_before_its_sync_and_a_failed_save_leaves_nothing(tmp_path, monkeypatch):
    """A sync of a file whose text is still in the program saves an empty one; a temp file left at every failed save is one
    a minute."""
    module, sizes, real = load_module(), [], os.fsync

    def fsync(fd):
        st = os.fstat(fd)
        if stat.S_ISREG(st.st_mode):
            sizes.append(st.st_size)
        return real(fd)
    monkeypatch.setattr(os, "fsync", fsync)
    path = tmp_path / "state.json"
    assert module.save_state(str(path), dict(FRESH)) is True and sizes == [path.stat().st_size] != [0]
    (tmp_path / "folder").mkdir()
    assert not module.save_state(str(tmp_path / "folder"), dict(FRESH))
    assert sorted(os.listdir(tmp_path)) == ["folder", "state.json"]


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


def not_pushing(env):
    env.health.mode, env.health.why = "stuck", "pushes failing since Sun 12:25"


def test_a_hub_that_stops_answering_while_it_cant_push_is_pushed_too(env):
    """"Pushes failing" can last long; the hub going down meanwhile is news of its own, told once it holds. A deploy's
    restart in between is a check or two and says nothing."""
    not_pushing(env)
    env.run_n(3)
    env.health.mode = "broken"    # the restart
    env.run_n(2)
    not_pushing(env)
    env.run_n(2)
    env.health.mode = "broken"
    env.run_n(2)
    assert env.titles() == [NOT_PUSHING]    # two checks in a row, not four in all
    env.run()
    assert env.titles() == [NOT_PUSHING, HK_DOWN]
    assert env.ntfy.posts[1][1]["Priority"] == "5"
    assert env.ntfy.posts[1][2] == "housekeepd is not answering (hub is up). 10 checks in a row failed (one a minute)."
    env.run_n(10)
    assert len(env.ntfy.posts) == 2
    env.health.mode = "ok"
    env.run_n(2)
    assert env.titles()[2:] == ["hub: housekeepd works again (after 1 min)"] and env.saved() == FRESH


def test_a_hub_that_comes_back_still_unable_to_work_is_pushed_too(env):
    env.health.mode = "broken"
    env.run_n(3)
    not_pushing(env)
    env.run_n(3)
    env.run_n(5)
    assert env.titles() == [HK_DOWN, NOT_PUSHING]
    env.health.mode = "broken"    # and then gone again, for long enough
    env.run_n(3)
    assert env.titles() == [HK_DOWN, NOT_PUSHING, HK_DOWN]


def test_a_second_push_that_never_got_out_still_leaves_the_end_to_tell(env):
    """The phone's last word is "can't do its work": the "not answering" push waits on ntfy, and the hub is well again
    before it gets out. The phone hears the end, and not the push that is over."""
    not_pushing(env)
    env.run_n(3)
    env.health.mode = "broken"
    env.ntfy.statuses = [500]
    env.run_n(3)
    assert env.saved()["pending"]["title"] == HK_DOWN and env.saved()["heard"] == "ailing"
    env.health.mode = "ok"
    env.ntfy.statuses = [500]    # the waiting push's retry, at this run's start
    env.run()
    assert env.titles()[1:] == [HK_DOWN, HK_DOWN, "hub: housekeepd works again (after 1 min)"]    # two refused, then this
    assert env.saved() == FRESH


def test_another_outage_of_another_kind_replaces_a_works_again_that_waits(env):
    """"works again" can't get out and then the hub can't work: the phone's last word is "not answering", which this is
    not, so it goes out. (Down again instead would say nothing: the phone reads that already.)"""
    env.health.mode = "broken"
    env.run_n(3)
    env.health.mode = "ok"
    env.ntfy.statuses = [500]
    env.run()
    assert env.saved()["pending"]["title"].startswith("hub: housekeepd works again")
    not_pushing(env)
    env.ntfy.statuses = [500]
    env.run()    # the retry fails; one check so far
    env.ntfy.statuses = [500, 500]
    env.run_n(2)
    env.run()
    assert env.titles()[-1] == NOT_PUSHING and env.saved()["pending"] is None and env.saved()["heard"] == "ailing"


@pytest.mark.parametrize("pending", [None, {"title": HK_DOWN, "body": "b", "priority": 5, "tries": 2}],
                         ids=["its push got out", "its push waits"])
def test_a_state_saved_without_the_newer_keys_still_loads(env, pending):
    """An upgrade in the middle of an outage: nothing is pushed twice, and the end is told."""
    env.state.parent.mkdir(parents=True)
    env.state.write_text(json.dumps({"fails": 5, "down_since": time.time() - 300, "pushed": True, "pending": pending}))
    env.health.mode = "broken"
    env.run_n(4)
    assert env.titles() == ([] if pending is None else [HK_DOWN]) and "starting fresh" not in env.stderr
    env.health.mode = "ok"
    env.run()
    assert env.titles()[-1] == "hub: housekeepd works again (after 5 min)" and env.saved() == FRESH


@pytest.mark.parametrize("seconds, told", [(60, False), (150, False), (700, True)])
def test_how_long_the_hubs_ntfy_outage_is_before_this_host_says_so(env, tmp_path, seconds, told):
    """The daemon's own notifier and `Engine.health` on a clock of their own, the hub's ntfy away for `seconds` with a
    push made as it goes: a minute or two is over at a retry and says nothing; past 10 minutes the phone hears it, and
    hears its end once the retry has gone through."""
    from hkcore.notify import Notifier
    from test_hk_engine import NOW, feed, make_engine

    hubs_ntfy, engine = FakeNtfy().start(), make_engine(tmp_path / "hub")
    notifier = engine.notifier = engine.cases.notifier = Notifier(engine.store, engine.config, clock=engine.clock)
    env.health.mode = lambda: engine.health(engine.clock.t)
    try:
        notifier.queue("fail", "web1: demo.service failed", "b", 4)
        for t in range(seconds + 1000):    # the pump looks every second, the watchdog's timer every minute
            engine.clock.t = NOW + t
            engine.config.ntfy_url = "http://127.0.0.1:1/t" if t < seconds else hubs_ntfy.url    # port 1: refused
            notifier.pump(engine.clock.t)
            if t % 60 == 0:
                feed(engine, "host", "hub", [], step=0)
                engine.last_tick = engine.clock.t
                env.run()
        assert [p[1]["Title"] for p in hubs_ntfy.posts] == ["web1: demo.service failed"]
        if told:
            [down, back] = env.ntfy.posts
            assert down[1]["Title"].startswith("hub: housekeepd can't do its work: pushes failing since ")
            assert back[1]["Title"].startswith("hub: housekeepd works again (after ")
            assert back[2] == "housekeepd answers and reports nothing wrong."
        else:
            assert env.ntfy.posts == []
    finally:
        engine.close()
        engine.store.close()
        hubs_ntfy.stop()


def test_no_back_push_when_never_pushed(env):
    env.health.mode = "broken"
    env.run_n(2)
    env.health.mode = "ok"
    env.run()
    assert env.ntfy.posts == []
    assert env.saved() == FRESH


def test_down_push_that_never_got_out_is_dropped_on_recovery(env):
    env.health.mode = "broken"
    env.ntfy.statuses = [500]
    env.run_n(3)
    env.health.mode = "ok"
    env.ntfy.statuses = [500]
    env.run()    # retry of the down push fails again, then it is back: nobody heard of the outage
    assert env.titles() == [HK_DOWN, HK_DOWN] and env.saved() == FRESH    # so "works again" would say nothing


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


def test_an_ntfy_address_with_no_port_has_its_schemes():
    """Every real one is so. With a wrong port the hub's network going down reads as this host being offline, and nothing is
    ever pushed."""
    ntfy = load_module().ntfy_address
    assert ntfy("https://ntfy.example/topic") == "ntfy.example:443" and ntfy("http://ntfy.example/topic") == "ntfy.example:80"
    assert ntfy("https://ntfy.example:8443/topic") == "ntfy.example:8443"


def test_this_host_offline_is_not_counted_and_never_pushes(env):
    dead = env.closed_address()
    env.health.mode = "broken"
    env.write_conf(site={"internet": dead}, ntfy_url="http://%s/t" % env.closed_address())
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
    gone = env.closed_address()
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
    env.write_conf(ntfy_url="http://%s/t" % env.closed_address())
    env.run()    # back is queued but cannot be sent
    assert env.saved()["pending"]["title"].startswith("hub: housekeepd works again")
    env.health.mode = "broken"
    env.run_n(3)    # down again; the phone's last message already says down
    state = env.saved()
    assert state["pending"] is None and state["pushed"] is True and state["fails"] == 3
    env.health.mode = "ok"
    env.write_conf()
    env.run()    # recovery: one back push
    assert env.titles()[0] == HK_DOWN and len(env.titles()) == 2 and "works again" in env.titles()[1]


def test_state_shape_is_checked_whole(env):
    """An error over a state of another shape would come back every minute, in a unit that ends well all the same."""
    env.state.parent.mkdir(parents=True)
    push = {"title": "t", "body": "b", "priority": 5, "tries": 1, "kind": "down"}
    good = {"fails": 4, "down_since": 1700000000, "pushed": True, "pending": push, "heard": None, "other": 0}
    changes = [{"down_since": "x"}, {"fails": -1}, {"fails": "4"}, {"fails": True}, {"pushed": "no"}, {"heard": "up"}, {"other": -1},
               {"other": "1"}, {"pending": []}, {"pending": ["title", "body"]}, {"pending": {"body": "b", "priority": 5}},
               *({"pending": {**push, **part}} for part in ({"body": None}, {"priority": "5"}, {"priority": None}, {"tries": "1"},
                                                            {"tries": -1}))]
    no_key = {k: v for k, v in good.items() if k != "down_since"}
    for bad in (*({**good, **change} for change in changes), no_key, 7):
        env.state.write_text(json.dumps(bad))
        before = env.stderr
        env.run()
        assert env.stderr[len(before):].count("starting fresh") == 1, bad
        assert env.saved() == FRESH
    for state in (good, {**good, "down_since": 1700000000.5, "pending": {"title": "t", "body": "b", "priority": 3}}):
        env.state.write_text(json.dumps(state))
        assert load_module().load_state(str(env.state)) == state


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


def test_the_unit_names_no_conf_file(env, monkeypatch):
    """hk-watchdog.service starts it with no argument at all; every other test here gives --config."""
    module = load_module()
    monkeypatch.setattr(module, "CONFIGS", (str(env.site), str(env.conf)))
    assert module.main([]) == 0 and env.saved() == FRESH


def test_an_unexpected_error_is_logged_and_the_next_check_goes_on(env, monkeypatch, capsys):
    module = load_module()
    monkeypatch.setattr(module, "check", lambda *a: 1 / 0)
    assert module.main(env.argv()) == 0 and "run failed: ZeroDivisionError" in capsys.readouterr().err


def test_example_config_has_every_key():
    module = load_module()
    cfg = module.load_config([str(EXAMPLE)])
    assert set(cfg) == set(module.REQUIRED) | set(module.DEFAULTS)
    assert all(cfg[k] for k in module.REQUIRED)
    assert cfg["ntfy_url"] == "https://ntfy.example.net/your-topic" and cfg["fail_after"] == 3 and cfg["timeout"] == 10
    assert cfg["state"] == module.DEFAULTS["state"]
    assert cfg["host"] == "100.64.0.1:22" and cfg["internet"] == "router.example.net:443" and cfg["name"] == "hub"
    assert cfg["health_url"] == "https://hub.example.ts.net:8443/api/health"
    assert cfg["console_url"] == "https://kvm.example.ts.net/"


def test_no_site_defaults_in_the_code():
    module = load_module()
    assert set(module.DEFAULTS) == {"page_url", "state", "fail_after", "timeout", "console_url"}
    assert module.DEFAULTS["page_url"] == "" and module.DEFAULTS["console_url"] == ""
    assert module.REQUIRED == ("health_url", "host", "internet", "name", "ntfy_url")
    assert module.ALIASES == {"internet": "home"}
    assert module.CONFIGS == ("/etc/hk-watchdog.site.conf", "/etc/hk-watchdog.conf")


def test_console_url_puts_an_open_console_button_on_every_push_but_back(env):
    env.write_conf(site={"console_url": "https://kvm.example.ts.net/"})
    env.health.mode = "broken"
    env.run_n(3)
    assert env.ntfy.posts[0][1]["Actions"] == "view, Open console, https://kvm.example.ts.net/"
    assert env.ntfy.posts[0][1]["Click"] == "https://hub.example/"    # beside the Click it opens today
    env.health.mode = "ok"
    env.run()
    assert "Actions" not in env.ntfy.posts[1][1]    # the back push
    env.health.mode = "stuck"
    env.run_n(3)
    assert env.titles()[2] == STUCK and env.ntfy.posts[2][1]["Actions"] == "view, Open console, https://kvm.example.ts.net/"


def test_a_push_ntfy_refuses_for_its_button_goes_out_at_once_without_it(env):
    """An Actions value ntfy won't take is refused (400) every time: the push is sent again at once without it, so the
    phone gets the down push, and no retry loop starts."""
    env.write_conf(site={"console_url": "https://kvm.example.ts.net/"})
    env.ntfy.refuse_headers = ["Actions"]
    env.health.mode = "broken"
    env.run_n(3)
    [refused, resent] = env.ntfy.posts
    assert refused[1]["Actions"] == "view, Open console, https://kvm.example.ts.net/" and "Actions" not in resent[1]
    assert (resent[1]["Title"], resent[1]["Click"], resent[1]["Priority"], resent[2]) == (
        refused[1]["Title"], refused[1]["Click"], refused[1]["Priority"], refused[2])    # the same push, minus the button
    assert env.saved()["pending"] is None and env.titles() == [HK_DOWN, HK_DOWN]
    assert ("ntfy refused the push with its Open console button (HTTP 400); sending it without: " + HK_DOWN) in env.stderr
    assert "pushed: " + HK_DOWN in env.stderr and "kvm.example" not in env.stderr    # never the value
    env.run()    # still down: nothing more goes out, and nothing waits
    assert len(env.ntfy.posts) == 2


def test_a_refused_button_does_not_lose_the_down_push_when_the_host_comes_back_meanwhile(env):
    """The resend without the button fails too (ntfy 500): the push waits, and the next run, with the host up again,
    refuses and resends it once more, so the phone gets the down push and then the back one, not neither."""
    env.write_conf(site={"console_url": "https://kvm.example.ts.net/"})
    env.ntfy.refuse_headers = ["Actions"]
    env.ntfy.statuses = [500]    # the first resend
    env.health.mode = "broken"
    env.run_n(3)
    assert env.saved()["pending"]["tries"] == 1
    env.health.mode = "ok"
    env.run()
    assert env.saved()["pending"] is None
    delivered = [(p[1]["Title"], "Actions" in p[1]) for p in env.ntfy.posts[2:]]
    assert delivered == [(HK_DOWN, True), (HK_DOWN, False), ("hub: housekeepd works again (after 1 min)", False)]


def test_a_refusal_of_a_push_with_no_button_is_not_resent(env):
    """A 4xx for a push that has no Open console button (the back push) is not about the button: one request, and the
    retry logic as it was (the next run tries again)."""
    env.write_conf(site={"console_url": "https://kvm.example.ts.net/"})
    env.health.mode = "broken"
    env.run_n(3)
    env.health.mode = "ok"
    env.ntfy.statuses = [403]    # the back push is refused
    env.run()
    assert len(env.ntfy.posts) == 2 and "Actions" not in env.ntfy.posts[1][1]
    assert env.saved()["pending"]["tries"] == 1 and "refused the push with its Open console button" not in env.stderr
    env.run()    # the retry, as it always was
    assert len(env.ntfy.posts) == 3 and env.saved()["pending"] is None


def test_a_refusal_with_no_console_url_is_not_resent(env):
    env.ntfy.statuses = [400]
    env.health.mode = "broken"
    env.run_n(3)
    assert len(env.ntfy.posts) == 1 and env.saved()["pending"]["tries"] == 1
    assert "refused the push with its Open console button" not in env.stderr


def test_no_console_url_sends_no_actions_header(env):
    env.health.mode = "broken"
    env.run_n(3)
    assert "Actions" not in env.ntfy.posts[0][1]


@pytest.mark.parametrize("bad", ["https://kvm.example/a,b", "https://kvm.example/;x", "https://kvm.example/\"q",
                                 "https://kvm.example/'q", "ftp://kvm.example/", "kvm.example"])
def test_a_console_url_no_button_can_carry_is_dropped_and_the_push_still_goes(env, bad):
    env.write_conf(site={"console_url": bad})
    env.health.mode = "broken"
    env.run_n(3)    # exit 0 each time: the unit never fails for it
    # the words, not just the key: the tmp state path holds this test's name, which has "console_url" in it
    assert ("console_url is not an http(s) URL this watchdog can put in an ntfy button (no , ; or quotes); pushes go "
            "without the Open console button") in env.stderr and bad not in env.stderr
    assert len(env.ntfy.posts) == 1 and "Actions" not in env.ntfy.posts[0][1]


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
    gone = env.closed_address()
    env.write_conf(site={"internet": None, "home": gone})
    module = load_module()
    assert module.load_config([str(env.site), str(env.conf)])["internet"] == gone
    env.health.mode = "broken"
    env.run_n(3)
    assert env.titles() == [OFFLINE % gone]
    # internet wins over home in the same file; a later file's home wins over an earlier file's internet
    env.write_conf(site={"home": env.closed_address()})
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
    env.conf.write_bytes(b"ntfy_url = http://x/\xff\n")
    assert module.main(env.argv()) == 2 and "cannot use %s: not UTF-8 text" % env.conf in capsys.readouterr().err
    assert not env.state.exists() and env.ntfy.posts == []
    with pytest.raises(module.ConfigError):
        module.load_config([str(env.site), str(env.conf)])


def test_topic_only_file_needs_no_section_header(env):
    env.conf.write_text("; mine\n[watchdog]\nntfy_url = %s\n" % env.ntfy.url)    # a `;` comment first: no second header is added
    assert load_module().load_config([str(env.site), str(env.conf)])["ntfy_url"] == env.ntfy.url
    env.conf.write_text("\n# the topic\n\n; mine\nntfy_url = %s\nstate = %s\ntimeout = 2\n" % (env.ntfy.url, env.state))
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
    assert env.titles() == ["hub: housekeepd is not answering (hub is up)", "hub: housekeepd works again (after 3 min)"]
    env.ntfy.posts.clear()
    env.write_conf(site={"name": "web1"})
    env.health.mode = "stuck"
    env.run_n(3)
    assert env.titles() == ["web1: housekeepd can't do its work: its checks stopped"]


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

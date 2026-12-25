"""The housekeepd card (housekeepd/tools/housekeepd/run): findings and thresholds from /api/self fixtures, the summary
line and --detail table, and the tool against a real API: a FakeEngine behind make_servers, and a real Engine running the
tool itself (the daemon asking its own API while it runs the asker)."""
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time

import pytest

from hk_testlib import HK, FakeEngine, load_run, py39
from hkcore import blocks, web
from hkcore.config import Config, Host
from hkcore.engine import Engine
from hkcore.store import Store
from hkcore.toolspec import load_tools

hd = load_run("housekeepd")
TOKEN = "test-cli-token"


def tool(name="host", host="router", **kw):
    t = {"tool": name, "host": host, "runs_1h": 60, "failures_1h": 0, "timeouts_1h": 0, "unreachable_1h": 0, "mean_wall_s": 1.2,
         "max_wall_s": 2.0, "timeout_s": 30, "cpu_s_1h": 9.1, "max_rss_kb": 25000, "last_reason": None}
    t.update(kw)
    return t


def self_with(tools=(), **kw):
    data = {"pid": 1234, "uptime_s": 86400, "rss_kb": 81234, "cpu_s": 512.3, "cpu_s_1h": None, "threads": 14, "db_bytes": 312000000,
            "out_bytes": 1200000,
            "pushes": {"sent_24h": 3, "failed_24h": 0, "refused_24h": 0, "held_24h": 0, "queued": 0, "sent_today": 2,
                       "daily_cap": 100, "ntfy_url_set": True},
            "tools": list(tools), "broken_tools": []}
    pushes = kw.pop("pushes", None)
    data.update(kw)
    if pushes:
        data["pushes"] = {**data["pushes"], **pushes}
    return data


def keys(findings):
    return sorted((f.level, f.key) for f in findings)


def test_housekeepd_card_names_slow_failing_and_heavy_tools():
    data = self_with([tool("slow", "hub", mean_wall_s=20, timeout_s=30), tool("failing", "hub", failures_1h=3, runs_1h=6),
                      tool("heavy", "hub", max_rss_kb=300000), tool("fine", "hub")])
    f = hd.judge_self(data)
    assert {k for _, k in keys(f)} >= {"slow:slow@hub", "tool:failing@hub", "heavy:heavy@hub"}
    assert keys(f) == [("warn", "heavy:heavy@hub"), ("warn", "slow:slow@hub"), ("warn", "tool:failing@hub")]
    texts = {x.key: x.text for x in f}
    assert texts["tool:failing@hub"] == "failing on hub keeps failing (3 of 6 runs)"
    assert not any(x.text.startswith("hub") for x in f)


def test_thresholds_are_exact():
    def one(**kw):
        return keys(hd.judge_self(self_with([tool(**kw)])))
    # at least 3, and at least half the hour's runs (2026-11-07: 3 of 30 to 59 were load blips, half or more real faults)
    assert one(failures_1h=2, runs_1h=2) == [] and one(failures_1h=3, runs_1h=6) == [("warn", "tool:host@router")]
    assert one(failures_1h=3, runs_1h=7) == [] and one(failures_1h=3, runs_1h=59) == []
    assert one(failures_1h=29, runs_1h=60) == [] and one(failures_1h=30, runs_1h=60) == [("warn", "tool:host@router")]
    assert one(mean_wall_s=14.9) == [] and one(mean_wall_s=15.0) == [("warn", "slow:host@router")]
    assert one(timeout_s=None, mean_wall_s=99) == []    # a tool that has since been removed has no timeout to compare with
    assert one(max_rss_kb=262143) == [] and one(max_rss_kb=262144) == [("warn", "heavy:host@router")]
    assert one(cpu_s_1h=500) == []    # no CPU line for a tool: its one warn was a daily scan heavy by design
    assert keys(hd.judge_self(self_with(rss_kb=524287))) == [] and keys(hd.judge_self(self_with(rss_kb=524288))) == [("warn", "rss")]
    gib5 = 5 * 1024 ** 3
    assert keys(hd.judge_self(self_with(db_bytes=gib5 - 1))) == [] and keys(hd.judge_self(self_with(db_bytes=gib5))) == [("warn", "db")]


def test_unreachable_runs_do_not_count_as_failures():
    # the store counts failures without unreachable runs, and its failures already include timeouts
    assert keys(hd.judge_self(self_with([tool(failures_1h=0, unreachable_1h=60, runs_1h=60)]))) == []
    f = hd.judge_self(self_with([tool(failures_1h=3, timeouts_1h=3, unreachable_1h=10, runs_1h=6)]))
    assert [x.text for x in f] == ["host on router keeps failing (3 of 6 runs)"]    # timeouts are not added a second time
    assert keys(hd.judge_self(self_with([tool(failures_1h=2, timeouts_1h=2)]))) == []


def test_own_cpu_is_judged_like_a_heavy_tool():
    assert keys(hd.judge_self(self_with())) == []    # no cpu_s_1h yet: None before 10 minutes of samples
    assert keys(hd.judge_self(self_with(cpu_s_1h=None))) == [] and keys(hd.judge_self(self_with(cpu_s_1h=119.9))) == []
    f = hd.judge_self(self_with(cpu_s_1h=120))
    assert keys(f) == [("warn", "cpu")] and f[0].text == "housekeepd used 120 CPU s in the last hour"
    assert ("cpu_s_1h", 12.5) in hd.metrics(self_with(cpu_s_1h=12.5)) and "cpu_s_1h" not in dict(hd.metrics(self_with(cpu_s_1h=None)))


def test_broken_tools_are_warns_per_tool():
    f = hd.judge_self(self_with(broken_tools=[{"name": "bad", "error": "tool.toml: bad `every`"}, {"name": "worse", "error": None}]))
    assert keys(f) == [("warn", "broken:bad"), ("warn", "broken:worse")]
    assert f[0].text == "tool bad is broken: tool.toml: bad `every`"


def test_push_health_findings():
    assert keys(hd.judge_self(self_with())) == []
    assert keys(hd.judge_self(self_with(pushes={"failed_24h": 1}))) == [("warn", "push-failed")]
    f = hd.judge_self(self_with(pushes={"refused_24h": 2, "failed_24h": 1}))
    assert keys(f) == [("warn", "push-failed")] and "1 failed, 2 refused" in f[0].text
    since = "pushes failing since Sun 12:25 (ntfy unreachable: timed out)"    # the daemon's words, as /api/health has them
    assert [x[:] for x in hd.judge_self(self_with(pushes={"failing": since}))] == [("warn", "push-failed", since)]
    [both] = hd.judge_self(self_with(pushes={"failing": since, "refused_24h": 2}))    # one matter, one line
    assert both.text == since + "; pushes in the last 24 h: 2 refused"
    assert keys(hd.judge_self(self_with(pushes={"failing": ""}))) == []
    assert keys(hd.judge_self(self_with(pushes={"held_24h": 4, "queued": 3}))) == []    # held and queued are normal
    assert keys(hd.judge_self(self_with(pushes={"sent_today": 79}))) == [] and keys(hd.judge_self(self_with(pushes={"sent_today": 80}))) == [("warn", "push-cap")]
    assert keys(hd.judge_self(self_with(pushes={"ntfy_url_set": False}))) == [("note", "ntfy-off")]


def test_a_loopback_listener_that_isnt_there_is_a_warn():
    assert keys(hd.judge_self(self_with(events_error=""))) == []
    [f] = hd.judge_self(self_with(events_error="127.0.0.1:8446: Address already in use"))
    assert (f.level, f.key) == ("warn", "events")
    assert f.text == "no event can arrive (a firewatcher's captures): 127.0.0.1:8446: Address already in use"


def test_a_triage_model_that_does_not_answer_is_a_warn():
    assert keys(hd.judge_self(self_with(triage_error=""))) == []
    words = "the model has not answered since Sun 12:25, 3 cases wait"
    assert [f[:] for f in hd.judge_self(self_with(triage_error=words))] == [("warn", "triage", words)]


def test_a_client_whose_events_are_refused_is_a_warn_that_names_it():
    assert keys(hd.judge_self(self_with(events_refused=[]))) == []
    [f] = hd.judge_self(self_with(events_refused=["vps-firewatcher"]))
    assert f[:] == ("warn", "events-refused:vps-firewatcher",
                    "events from vps-firewatcher are refused: more came in 24 h than one client may send")


def test_summary_line():
    data = self_with([tool("host", "router", runs_1h=190, cpu_s_1h=30), tool("host", "vps", runs_1h=190, cpu_s_1h=36), tool("power", runs_1h=60, cpu_s_1h=0)])
    assert hd.summary(data) == "2 tools ran in the last hour · 440 runs/h · tools 1.1 CPU s/min · RSS 79 MiB · DB 312 MB"
    assert hd.summary({**data, "tools_loaded": 21, "tools_off": 0}).startswith("2 of 21 tools ran in the last hour · 440 runs/h")
    assert hd.summary({**data, "tools_loaded": 21, "tools_off": 2}).startswith(
        "2 of 21 tools ran in the last hour (2 off) · 440 runs/h")    # an off tool doesn't read as one that failed
    assert hd.summary(self_with([tool("host")])).startswith("1 tool ran in the last hour · ")
    # the daemon counts what ran among what it holds: a tool since removed has runs in the hour but is not held, and the
    # card never reads "3 of 2" (the count is the daemon's, not the card's from the runs)
    gone = {**data, "tools_loaded": 2, "tools_off": 0, "tools_ran": 2}
    gone["tools"] = data["tools"] + [tool("removed-since")]
    assert hd.summary(gone).startswith("2 of 2 tools ran in the last hour · ")
    assert hd.summary({**data, "tools_ran": 1}).startswith("1 tool ran in the last hour · ")    # no tools_loaded: older daemon
    text = hd.summary(self_with(db_bytes=2_500_000_000))
    assert text.endswith("DB 2.5 GB")
    hot = hd.summary(self_with(db_bytes=6 * 1024 ** 3, rss_kb=600 * 1024))
    assert "RSS {{warn:600 MiB}}" in hot and hot.endswith("DB {{warn:6.4 GB}}")    # at the rss and db warns


def test_detail_table_lists_every_tool_and_escapes(monkeypatch):
    data = self_with([tool("host", "router", last_reason="exit 1: a|b`\n```status\nfail [x] boom"), tool("power", "hub", timeout_s=None)])
    monkeypatch.setattr(hd, "fetch_self", lambda environ=None: data)
    plain, detailed = io.StringIO(), io.StringIO()
    assert hd.main([], out=plain) == 0 and hd.main(["--detail"], out=detailed) == 0
    assert "| Tool |" not in plain.getvalue() and "| Tool |" in detailed.getvalue()
    parsed = blocks.parse(detailed.getvalue())
    assert parsed.findings == [] and "| host | router | 60 |" in detailed.getvalue() and "| power | hub | 60 |" in detailed.getvalue()
    assert "\\|" in detailed.getvalue()
    m = parsed.metrics
    assert m["runs_1h"] == 120 and m["pushes_24h"] == 3 and round(m["rss_mb"], 1) == 79.3 and m["db_mb"] == 312 and m["cpu_s"] == 512.3


def test_housekeepd_tool_still_reads_self_through_api_get(monkeypatch):
    import hktool
    asked = []

    def fake(path, timeout=10, environ=None):
        asked.append(path)
        return answers.pop(0)
    monkeypatch.setattr(hktool, "api_get", fake)
    answers = [(200, self_with([tool("failing", "hub", failures_1h=5, runs_1h=5)]))]
    out = io.StringIO()
    assert hd.main([], out=out) == 0 and asked == ["/api/self"]
    assert [f.key for f in blocks.parse(out.getvalue()).findings] == ["tool:failing@hub"]
    for answer, why in (((0, None), "no answer from"), ((403, {"error": "no"}), "/api/self answered 403"),
                        ((200, ["not", "an", "object"]), "did not answer with an object")):
        answers.append(answer)
        with pytest.raises(ValueError, match=why):
            hd.fetch_self()


# -- against a real API --------------------------------------------------------------------------------------------

@pytest.fixture
def base():
    d = Path(tempfile.mkdtemp(prefix="hkh-", dir="/tmp"))    # unix socket paths are limited to 108 bytes
    try:
        yield d
    finally:
        shutil.rmtree(d, ignore_errors=True)


def serve(engine, config):
    servers = web.make_servers(engine, config)
    for s in servers:
        threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def stop():
        for s in servers:
            s.shutdown()
            s.server_close()
    return stop


def config_in(base, **kw):
    c = Config(socket=base / "run" / "web.sock", cli_token=base / "cli.token", web_dir=base / "web", out_dir=base / "out",
               tools_dirs=(HK / "tools",), events_listen=None, timezone="UTC", ntfy_url="https://ntfy/hk", **kw)
    c.cli_token.write_text(TOKEN)
    os.chmod(c.cli_token, 0o600)
    return c


def test_housekeepd_tool_against_a_real_api(base):
    engine = FakeEngine()
    engine.self_result = self_with([tool("failing", "hub", failures_1h=40)], pushes={"ntfy_url_set": False})
    config = config_in(base)
    stop = serve(engine, config)
    try:
        env = dict(os.environ, HK_SOCKET=str(config.socket), HK_TOKEN_FILE=str(config.cli_token), HK_HOST="hub", PYTHONPATH=str(HK / "tools" / "_lib"))
        r = subprocess.run([str(HK / "tools" / "housekeepd" / "run"), "--detail"], capture_output=True, text=True, env=env, timeout=30)
        assert r.returncode == 0, r.stderr
        parsed = blocks.parse(r.stdout)
        assert sorted((f.level, f.key) for f in parsed.findings) == [("note", "ntfy-off"), ("warn", "tool:failing@hub")]
        assert "1 tool ran in the last hour · 60 runs/h" in r.stdout and "| failing | hub |" in r.stdout
        assert any(c[0] == "self_stats" for c in engine.calls)
        # a wrong token or a missing socket greys the card: exit 1, a reason on stderr, nothing on stdout
        (base / "wrong.token").write_text("wrong")
        env["HK_TOKEN_FILE"] = str(base / "wrong.token")
        r = subprocess.run([str(HK / "tools" / "housekeepd" / "run")], capture_output=True, text=True, env=env, timeout=30)
        assert r.returncode == 1 and "/api/self answered 403" in r.stderr and r.stdout == ""
        env["HK_SOCKET"] = str(base / "nothing.sock")
        r = subprocess.run([str(HK / "tools" / "housekeepd" / "run")], capture_output=True, text=True, env=env, timeout=30)
        assert r.returncode == 1 and "cannot read /api/self" in r.stderr
    finally:
        stop()


def test_defaults_are_the_hk_paths():
    assert hd.DEFAULT_SOCKET == "/run/housekeepd/web.sock" and hd.DEFAULT_TOKEN == "/run/housekeepd/cli.token"
    from hkcore import cli
    assert (hd.DEFAULT_SOCKET, hd.DEFAULT_TOKEN) == (cli.DEFAULT_SOCKET, cli.DEFAULT_TOKEN)


def test_a_real_engine_run_of_the_tool_cannot_deadlock(base):
    """The daemon runs the tool, the tool asks the daemon's API, the API answers from a thread of its own: two runs in a
    row, the second one seeing the first in its numbers, with the web server and the engine both live."""
    config = config_in(base)
    store = Store(base / "history.sqlite")
    hosts = [Host("hub", True, "hub", [], False, [])]
    tools = {k: v for k, v in load_tools(HK / "tools", ["hub"], local="hub").items() if k == "housekeepd"}
    assert tools["housekeepd"].error is None
    engine = Engine(store, config, hosts, tools)
    stop = serve(engine, config)
    try:
        outputs = []
        for _ in range(2):
            started = time.monotonic()
            r = engine.run_now("housekeepd", "hub", {}, False, lambda line: None, by_hand=False)
            assert r.ok, (r.reason, r.stderr_tail, r.output)
            assert time.monotonic() - started < 10
            outputs.append(r.output)
        assert outputs[0].startswith("0 of 1 tool ran in the last hour · 0 runs/h")    # 1: the engine's own tool count
        assert outputs[1].startswith("1 of 1 tool ran in the last hour · 1 runs/h")    # the first run is in the second one's numbers
        parsed = blocks.parse(outputs[1])
        assert parsed.metrics["runs_1h"] == 1
        assert [(f.level, f.key) for f in parsed.findings] == []    # an ntfy url is set
    finally:
        stop()
        engine.close()
        store.close()


def test_housekeepd_on_python_39(base):
    py = py39()
    if py is None:
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    engine = FakeEngine()
    engine.self_result = self_with([tool()])
    config = config_in(base)
    stop = serve(engine, config)
    try:
        env = dict(os.environ, HK_SOCKET=str(config.socket), HK_TOKEN_FILE=str(config.cli_token), HK_HOST="hub", PYTHONPATH=str(HK / "tools" / "_lib"))
        r = subprocess.run([py, str(HK / "tools" / "housekeepd" / "run")], capture_output=True, text=True, env=env, timeout=30)
        assert r.returncode == 0, r.stderr
        assert "1 tool ran in the last hour · 60 runs/h" in r.stdout
    finally:
        stop()


def test_an_unscheduled_tool_is_never_heavy_or_slow_and_can_still_be_failing():
    reader = tool("reader", "hub", scheduled=False, max_rss_kb=500 * 1024, cpu_s_1h=300.0, mean_wall_s=500, timeout_s=540)
    assert hd.judge_self(self_with([reader])) == []
    f = hd.judge_self(self_with([{**reader, "failures_1h": 30}]))
    assert keys(f) == [("warn", "tool:reader@hub")]


def test_a_scheduled_tool_is_still_heavy():
    for extra in ({"scheduled": True}, {}):    # an older daemon's answer has no `scheduled`, and still judges
        t = tool("big", "hub", max_rss_kb=300000, mean_wall_s=20, timeout_s=30, **extra)
        assert keys(hd.judge_self(self_with([t]))) == [("warn", "heavy:big@hub"), ("warn", "slow:big@hub")]

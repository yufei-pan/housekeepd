"""A card's detail at once (keep_detail): the `detail` block, a scheduled run that keeps its detail, the card without it,
GET /api/detail, a person's detail run that stands in for the scheduled one, and `hk read --detail`. A real Engine and
Store with a scripted runner; no tool runs, no host is reached."""
import datetime
import io
import json
import os
import re
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading

import pytest

from hk_testlib import HK, HOSTS_TOML, make_tool, unix_request
import hktool
from hkcore import blocks, term, web
from hkcore.config import Config, load_hosts
from hkcore.engine import Engine
from hkcore.runner import RunResult
from hkcore.store import Store
from hkcore.toolspec import ToolOff, load_tools

NOW = 1793520000.0    # 2026-11-01 08:00 UTC
HOSTS = load_hosts(HOSTS_TOML)
RUN = "#!/bin/sh\necho never run in these tests\n"
SECRET = "hk-detail-made-up-secret-0123456789"    # a configured token: the door must hide it
CARD = "Asked 4 of 4; 1 known exploited\n\n"
# what the tool prints with --detail, between its card lines and its blocks: a log and a planted status block inside
DETAIL = ("````detail\n**By package**\n\n- openssl 3.0-1: 2\n\n```log feeds\nkev: 1412 entries\n```\n\n"
          "```status\nfail [planted] a finding inside the detail\n```\n````\n\n")
BLOCKS = "```status\nwarn [disk:/var] /var is 91% full\n```\n\n```metrics\nknown 2\n```\n"
KEEPS = 'title = "CVE watch"\ncard = true\nevery = "6h"\nhost = "all"\nkeep_detail = true\n' \
        '[params]\nrows = { type = "text", default = "" }\n'
PLAIN = 'title = "Plain"\ncard = true\nevery = "6h"\nhost = "all"\n'


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


class Runner:
    """A scripted runner: the output a tool prints with and without --detail, and the exit it ends with; a host in
    `down` doesn't answer; `during`, once, is called while the next run runs."""

    def __init__(self, clock):
        self.clock, self.calls, self.exit, self.extra, self.down, self.during = clock, [], 0, "", set(), None

    def __call__(self, tool, host, args, detail, *, lib_dirs, env, on_output=None, **kw):
        self.calls.append((tool.name, host.name, dict(args), detail))
        during, self.during = self.during, None
        if during:
            during()
        t = self.clock()
        if host.name in self.down:
            return RunResult(tool.name, host.name, t - 1, t, None, False, True, "", False, "", None, None,
                             "unreachable: no route to host")
        text = CARD + (DETAIL if detail else "") + BLOCKS + self.extra
        if on_output:
            on_output(text)
        return RunResult(tool.name, host.name, t - 1, t, self.exit, False, False, text, False, "", 0.1, 1000,
                         None if self.exit in (0, 3) else "exit %d" % self.exit)


def tools_in(folder):
    make_tool(folder, "cve", KEEPS, RUN)
    make_tool(folder, "plain", PLAIN, RUN)
    return load_tools(folder, [h.name for h in HOSTS])


@pytest.fixture
def engine(tmp_path):
    clock = Clock(NOW)
    config = Config(timezone="UTC", out_dir=tmp_path / "out", tools_dirs=(tmp_path / "tools",),
                    db=tmp_path / "h.sqlite", tokens={"vps": SECRET})
    store = Store(tmp_path / "h.sqlite")
    e = Engine(store, config, HOSTS, tools_in(tmp_path / "tools"), runner=Runner(clock), clock=clock, env={})
    yield e
    e.close()
    store.close()


def tick(engine):
    for f in engine.tick(engine.clock.t):
        f.result(10)


def section(engine, tool, host):
    card = next(c for c in engine.status(engine.clock.t)["cards"] if c["tool"] == tool)
    return next(s for s in card["sections"] if s["host"] == host)


def open_keys(engine, tool, host):
    return sorted(r["ident"] for r in engine.store.open_findings() if (r["tool"], r["host"]) == (tool, host))


# -- the `detail` block ---------------------------------------------------------------------------------------------

def test_a_detail_block_is_markdown_for_the_detail_view_alone():
    text = CARD + DETAIL + BLOCKS
    kinds = [s.kind for s in blocks.segments(text)]
    assert kinds == ["markdown", "detail", "status", "metrics"]    # the inner log and status are its text
    p = blocks.parse(text)
    assert [f.key for f in p.findings] == ["disk:/var"] and p.metrics == {"known": 2.0}    # nothing inside it counts
    card = blocks.drop_detail(text)
    assert "By package" not in card and "planted" not in card and "kev:" not in card
    assert [s.kind for s in blocks.segments(card)] == ["markdown", "status", "metrics"]
    assert blocks.parse(card) == p
    assert blocks.drop_detail(CARD + BLOCKS) == CARD + BLOCKS    # none: the text itself
    assert blocks.drop_detail(None) is None and blocks.drop_detail("") == ""
    assert blocks.drop_detail("a\n~~~ DETAIL more\nx\n~~~\nb\n") == "a\nb\n"    # any fence, any case, words after it
    assert blocks.drop_detail("a\n```detail\nnever closed\n```status\n") == "a\n"    # cut short: it runs to the end
    assert blocks.drop_detail("```log\n```detail\n```\n") == "```log\n```detail\n```\n"    # inside a log it's text


def test_report_detail_fences_what_it_is_given_and_drops_nothing_else():
    r = hktool.Report()
    r.md("2 files")
    r.detail("\n| a | b |\n|---|---|\n| 1 | 2 |\n\n")
    r.detail("   \n")    # nothing to show: no block
    r.detail("has ``` a fence:\n```log\nx\n```")
    r.status("warn", "x", key="k")
    out = io.StringIO()
    r.emit(out)
    text = out.getvalue()
    assert text.startswith("2 files\n\n```status\nwarn [k] x\n```\n\n"
                           "```detail\n| a | b |\n|---|---|\n| 1 | 2 |\n```\n\n````detail\nhas ``` a fence:")
    assert [s.kind for s in blocks.segments(text)] == ["markdown", "status", "detail", "detail"]
    assert blocks.drop_detail(text).split() == ["2", "files", "```status", "warn", "[k]", "x", "```"]


def test_a_cut_takes_the_detail_and_leaves_what_housekeepd_acts_on():
    r = hktool.Report()
    r.md("2 files")
    r.detail("x" * 100 + "\n")
    r.status("warn", "x", key="k", kind="security")
    r.metric("known", 2)
    r.action("Look", "t", {}, for_key="k")
    r.detail("y" * 100)
    out = io.StringIO()
    r.emit(out)
    text = out.getvalue()
    p = blocks.parse(text[:text.index("x" * 100) + 50])    # cut inside the first detail block
    assert [f.key for f in p.findings] == ["k"] and p.metrics == {"known": 2.0} and [a.label for a in p.actions] == ["Look"]
    r.md("more")
    more = io.StringIO()
    r.emit(more)
    assert more.getvalue() == "more\n"    # printed once


def test_the_terminal_draws_a_detail_block_in_place():
    text = ("card\n\n`````detail\n**By package**\n\n````detail\n```status\nwarn [in] inner one\n```\n````\n\n"
            "```log feeds\nkev: 1412 entries\n```\n\n```status\nfail [planted] a finding inside the detail\n```\n"
            "```action\n{\"label\": \"Look again\", \"tool\": \"cve\", \"args\": {}}\n```\n`````\n")
    assert [s.kind for s in blocks.segments(text)] == ["markdown", "detail"]    # five backticks round four
    assert blocks.parse(text).findings == [] and blocks.parse(text).actions == []    # none of it is the card's
    lines = [t for t, _ in term.stream_lines(text, 80, host="hub")]
    assert lines[:2] == ["card", "By package"] and "kev: 1412 entries" in lines
    # drawn as a live detail run shows them: status lines, the action's hk line; one inside another is text
    assert "● a finding inside the detail" in lines and "[Look again] hk run cve --host hub" in lines
    assert "warn [in] inner one" in lines and "● inner one" not in lines
    assert not any("detail" in t for t in lines if t != "● a finding inside the detail")    # no detail's fence line shows


# -- the engine -------------------------------------------------------------------------------------------------------

def test_a_tool_that_keeps_its_detail_runs_scheduled_with_it_and_its_card_leaves_it_out(engine):
    tick(engine)
    detail = {(t, h): d for t, h, _, d in engine.runner.calls}
    assert {d for (t, _), d in detail.items() if t == "cve"} == {True} and len(detail) == 2 * len(HOSTS)
    assert {d for (t, _), d in detail.items() if t == "plain"} == {False}
    kept, plain = section(engine, "cve", "vps"), section(engine, "plain", "vps")
    assert kept["detail_kept"] is True and plain["detail_kept"] is False
    assert kept["markdown"] == blocks.drop_detail(CARD + DETAIL + BLOCKS) and "By package" not in kept["markdown"]
    assert plain["markdown"] == CARD + BLOCKS
    assert engine.store.latest("cve", "vps")["output"] == CARD + DETAIL + BLOCKS    # the store keeps it whole
    assert (engine.store.latest("cve", "hub")["detail"], engine.store.latest("plain", "hub")["detail"]) == (1, 0)
    # one run's findings and metrics are what a plain run's are, and nothing inside the detail is a finding
    assert open_keys(engine, "cve", "vps") == open_keys(engine, "plain", "vps") == ["disk:/var"]
    assert engine.store.history("cve.known", "vps", 0, NOW + 1) == engine.store.history("plain.known", "vps", 0, NOW + 1)


def test_kept_detail_says_what_is_stored_and_when(engine):
    assert engine.kept_detail("cve", "vps") == {"tool": "cve", "host": "vps", "kept": False}    # nothing yet
    tick(engine)
    engine.clock.t += 3 * 3600
    got = engine.kept_detail("CVE", "root@VPS")    # named as a run names it
    run_id = engine.store.latest("cve", "vps")["run_id"]
    assert got == {"tool": "cve", "host": "vps", "kept": True, "run_id": run_id, "exit": 0, "at": NOW,
                   "said": "From the run at 08:00", "output": CARD + DETAIL + BLOCKS}    # no `why`: not grey
    engine.clock.t += 86400
    assert engine.kept_detail("cve", "vps")["said"] == "From the run at 2026-11-01 08:00"    # not today: its date
    assert engine.kept_detail("plain", "vps") == {"tool": "plain", "host": "vps", "kept": False}
    for tool, host in (("cve", None), ("cve", "nowhere"), ("nope", "vps")):
        with pytest.raises(LookupError):
            engine.kept_detail(tool, host)
    engine.set_tool_off("cve", "testing", "cli", engine.clock.t)
    with pytest.raises(ToolOff):
        engine.kept_detail("cve", "vps")


def test_a_detail_run_with_no_arguments_stands_in_for_the_scheduled_run(engine):
    tick(engine)
    before = engine.store.latest("cve", "hub")
    assert engine.next_due[("cve", "hub")] == NOW + 6 * 3600
    engine.clock.t += 600
    engine.runner.extra = "```status\nwarn [new] something new\n```\n"
    for detail, args in ((True, {"rows": "all"}), (False, {})):    # another run: shown, stored nowhere
        r = engine.run_now("cve", "hub", args, detail, None, by_hand=False)
        assert r.ok and engine.store.latest("cve", "hub") == before and open_keys(engine, "cve", "hub") == ["disk:/var"]
    assert engine.next_due[("cve", "hub")] == NOW + 6 * 3600    # the schedule stays
    r = engine.run_now("plain", "hub", {}, True, None, by_hand=False)    # a tool that keeps none: as before
    assert engine.store.latest("plain", "hub")["run_id"] != r.run_id
    r = engine.run_now("cve", "hub", {}, True, None, by_hand=False)    # the page's Run now, hk read --fresh
    latest = engine.store.latest("cve", "hub")
    assert (latest["run_id"], latest["detail"], latest["updated"]) == (r.run_id, 1, engine.clock.t)
    assert open_keys(engine, "cve", "hub") == ["disk:/var", "new"]    # its findings count, as a scheduled run's
    assert engine.kept_detail("cve", "hub")["run_id"] == r.run_id
    [row] = engine.store._dicts("SELECT scheduled FROM runs WHERE id = ?", (r.run_id,))
    assert row["scheduled"] == 0    # still a run someone asked for
    assert engine.next_due[("cve", "hub")] == engine.clock.t + 6 * 3600    # it was the scheduled run: the next waits


def test_a_twin_holds_the_run_slot_as_the_scheduled_run_does(engine):
    tick(engine)
    key = ("cve", "hub")
    engine.clock.t += 600
    engine.next_due[key] = 0    # due now
    started = []
    engine.runner.during = lambda: started.extend(engine.tick(engine.clock.t))    # a tick while the twin runs
    engine.runner.calls.clear()
    r = engine.run_now("cve", "hub", {}, True, None, by_hand=False)
    assert started == [] and engine.runner.calls == [("cve", "hub", {"rows": ""}, True)]    # no due run beside it
    assert engine.store.latest("cve", "hub")["run_id"] == r.run_id and key not in engine._running
    assert engine.next_due[key] == engine.clock.t + 6 * 3600
    engine.runner.during = lambda: engine._mark_due("hub")    # a changes tool ends on the host while the twin runs
    engine.run_now("cve", "hub", {}, True, None, by_hand=False)
    assert engine.next_due[key] == 0 and key not in engine._rerun    # the mark survives: the next tick reads it again
    engine.runner.during, engine.runner.down = None, {"hub"}    # its host is away: due again in a minute, as a scheduled one
    engine.run_now("cve", "hub", {}, True, None, by_hand=False)
    assert engine.next_due[key] == engine.clock.t + 60
    engine.runner.down = set()
    engine.run_now("cve", "hub", {}, True, None, by_hand=False)
    # a Run now while its scheduled run runs: shown, applied to nothing, and the running one keeps its slot
    before = engine.store.latest("cve", "hub")
    engine.runner.extra = "```status\nwarn [new] something new\n```\n"
    engine._running.add(key)
    engine.next_due[key] = 123.0
    r = engine.run_now("cve", "hub", {}, True, None, by_hand=False)
    assert r.ok and "something new" in r.output
    assert engine.store.latest("cve", "hub") == before and open_keys(engine, "cve", "hub") == ["disk:/var"]
    assert key in engine._running and engine.next_due[key] == 123.0


def test_a_failed_run_keeps_the_last_detail_and_its_exit_and_says_why(engine):
    engine.runner.exit = 3    # a source did not answer: kept, and so is its exit
    tick(engine)
    engine.runner.exit = 1
    engine.clock.t += 6 * 3600
    tick(engine)
    sec = section(engine, "cve", "vps")
    assert sec["grey"] == "exit 1" and sec["detail_kept"] is True
    got = engine.kept_detail("cve", "vps")
    assert got["kept"] and got["at"] == NOW and got["output"] == CARD + DETAIL + BLOCKS and got["exit"] == 3
    assert (got["said"], got["why"]) == ("From the run at 08:00", "runs since then failed: exit 1")    # the card's grey
    engine.clock.t += 8 * 86400
    engine.runner.down = {"vps"}
    tick(engine)
    engine.store.thin(engine.clock.t)    # the kept run's row is gone (7 days); the card's row keeps its exit
    assert engine.store._query("SELECT id FROM runs WHERE id = ?", (got["run_id"],)) == []
    got = engine.kept_detail("cve", "vps")
    assert got["exit"] == 3 and section(engine, "cve", "vps")["grey"] == "unreachable"
    assert (got["said"], got["why"]) == ("From the run at 2026-11-01 08:00", "the host is unreachable now")


def test_a_resolve_check_runs_as_the_scheduled_run_does(engine):
    tick(engine)
    case = engine.finding_case(next(r["id"] for r in engine.store.open_findings()
                                    if (r["tool"], r["host"], r["ident"]) == ("cve", "vps", "disk:/var")), NOW)
    engine.runner.calls.clear()
    answer = engine.resolve_case(case, engine.clock.t)
    assert answer["check"] == "still" and engine.runner.calls == [("cve", "vps", {"rows": ""}, True)]
    assert engine.kept_detail("cve", "vps")["run_id"] == answer["run"]    # applied as the scheduled one: kept


def test_a_row_an_older_housekeepd_wrote_is_no_detail(tmp_path):
    db = tmp_path / "h.sqlite"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE latest (tool TEXT, host TEXT, run_id INTEGER, output TEXT, updated REAL, grey_since REAL, "
                "grey_reason TEXT, PRIMARY KEY (tool, host))")
    con.execute("INSERT INTO latest VALUES ('cve', 'vps', 1, ?, ?, NULL, NULL)", (CARD + BLOCKS, NOW))
    con.commit()
    con.close()
    store = Store(db)    # gains the column in place
    clock = Clock(NOW + 60)
    e = Engine(store, Config(timezone="UTC", out_dir=tmp_path / "out", db=db), HOSTS, tools_in(tmp_path / "tools"),
               runner=Runner(clock), clock=clock, env={})
    try:
        assert store.latest("cve", "vps")["detail"] is None and store.latest("cve", "vps")["exit"] is None
        assert e.kept_detail("cve", "vps")["kept"] is False and section(e, "cve", "vps")["detail_kept"] is False
        store.set_latest("plain", "vps", 2, "x", NOW, None, None)
        assert (store.latest("plain", "vps")["detail"], store.latest("plain", "vps")["exit"]) == (0, None)
    finally:
        e.close()
        store.close()


def test_a_tool_without_a_schedule_cannot_keep_its_detail(tmp_path):
    for name, toml in (("asked", 'title = "A"\nhost = "hub"\nkeep_detail = true\n'),
                       ("fixer", 'title = "F"\nchanges = true\nhost = "any"\nkeep_detail = true\n'),
                       ("odd", 'title = "O"\ncard = true\nhost = "hub"\nkeep_detail = "sometimes"\n')):
        make_tool(tmp_path, name, toml, RUN)
    make_tool(tmp_path, "daily", 'title = "D"\nevery = "24h"\nhost = "hub"\nkeep_detail = true\n', RUN)
    make_tool(tmp_path, "card", 'title = "C"\ncard = true\nhost = "hub"\nkeep_detail = "yes"\n', RUN)
    tools = load_tools(tmp_path, [h.name for h in HOSTS])
    assert "keep_detail needs a schedule" in tools["asked"].error and "keep_detail needs" in tools["fixer"].error
    assert tools["odd"].error.startswith("keep_detail: ")
    assert (tools["daily"].error, tools["daily"].keep_detail) == (None, True)    # no card: hk read reads it
    assert (tools["card"].error, tools["card"].keep_detail) == (None, True)    # a card's default 60 s is a schedule


# -- GET /api/detail, and hk read -------------------------------------------------------------------------------------

@pytest.fixture
def srv():
    base = Path(tempfile.mkdtemp(prefix="hkd-", dir="/tmp"))
    try:
        clock = Clock(NOW)
        config = Config(socket=base / "run" / "web.sock", cli_token=base / "cli.token", web_dir=base, out_dir=base / "out",
                        events_listen=None, timezone="UTC", db=base / "h.sqlite", tokens={"vps": SECRET})
        config.cli_token.write_text("hk-detail-test-token\n")
        store = Store(config.db)
        engine = Engine(store, config, HOSTS, tools_in(base / "tools"), runner=Runner(clock), clock=clock, env={})
        servers = web.make_servers(engine, config, clock=clock)
        for s in servers:
            threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        try:
            yield engine, config
        finally:
            for s in servers:
                s.shutdown()
                s.server_close()
            engine.close()
            store.close()
    finally:
        shutil.rmtree(base, ignore_errors=True)


def get(config, path, method="GET"):
    status, _, raw = unix_request(config.socket, method, path, {} if method == "POST" else None,
                                  headers={"Authorization": "Bearer hk-detail-test-token"})
    return status, json.loads(raw)


def hk(config, *argv, env=None):
    env = {**{k: v for k, v in os.environ.items() if not k.startswith(("HK_", "COLUMNS", "NO_COLOR"))}, **(env or {})}
    r = subprocess.run([sys.executable, str(HK / "bin" / "hk"), "--socket", str(config.socket), "--token-file",
                        str(config.cli_token), *argv], capture_output=True, text=True, env=env, timeout=30)
    return r.returncode, r.stdout, r.stderr


def test_get_detail_answers_through_the_door(srv):
    engine, config = srv
    assert get(config, "/api/detail?tool=cve&host=vps") == (200, {"tool": "cve", "host": "vps", "kept": False})
    engine.runner.extra = "token here: %s\n" % SECRET
    tick(engine)
    engine.clock.t += 120
    status, got = get(config, "/api/detail?tool=cve&host=vps")
    assert status == 200 and got["kept"] is True and (got["said"], got["at"]) == ("From the run at 08:00", NOW)
    assert "why" not in got
    assert "By package" in got["output"] and SECRET not in got["output"] and "[redacted" in got["output"]
    assert get(config, "/api/detail?tool=cve")[0] == 404    # on several hosts: name one, as a run must
    assert get(config, "/api/detail?tool=nope&host=vps")[0] == 404
    assert get(config, "/api/detail?host=vps") == (400, {"error": "tool: required"})
    assert get(config, "/api/detail?tool=cve&host=vps", "POST")[0] == 405
    engine.set_tool_off("cve", "testing", "cli", engine.clock.t)
    assert get(config, "/api/detail?tool=cve&host=vps")[0] == 409


def test_hk_read_detail_prints_the_kept_detail_with_its_age_first(srv):
    engine, config = srv
    tick(engine)
    engine.clock.t += 3 * 3600
    engine.runner.calls.clear()
    code, out, err = hk(config, "read", "cve", "vps", "--detail")
    assert code == 0 and out == CARD + DETAIL + BLOCKS and engine.runner.calls == []    # no run: the stored one
    # its own age, from `at` (this test's clock is not the real one)
    assert re.fullmatch(r"From the run at 08:00, \d+[smhd] ago; hk read cve vps --detail --fresh runs it now\n", err)
    # a Claude turn on a case reads it the same: its own tool line in the case holds this output and these words
    assert hk(config, "read", "cve", "vps", "--detail", env={"HK_CASE": "7"}) == (code, out, err)
    assert engine.runner.calls == []
    code, out, err = hk(config, "read", "cve", "vps", "--detail", "--fresh")    # a run now, which is kept in turn
    assert code == 0 and engine.runner.calls == [("cve", "vps", {"rows": ""}, True)] and err == ""
    assert engine.kept_detail("cve", "vps")["at"] == engine.clock.t
    engine.runner.calls.clear()
    hk(config, "read", "cve", "vps", "--detail", "rows=all")    # another run than the scheduled one: run now
    hk(config, "read", "cve", "vps")    # no --detail: as before
    hk(config, "read", "plain", "vps", "--detail")    # keeps none: as before
    assert engine.runner.calls == [("cve", "vps", {"rows": "all"}, True), ("cve", "vps", {"rows": ""}, False),
                                   ("plain", "vps", {}, True)]
    code, _, err = hk(config, "read", "cve", "--detail")    # several hosts: the run says so, as before
    assert code == 2 and "runs on several hosts" in err


def test_hk_read_detail_exits_as_the_kept_run_did(srv):
    engine, config = srv
    engine.runner.exit = 3    # a source did not answer: its output is kept, and so is its exit
    tick(engine)
    engine.runner.exit = 1    # every run since fails, for 8 days
    engine.clock.t += 8 * 86400
    tick(engine)
    engine.store.thin(engine.clock.t)    # the kept run's own row is gone
    assert engine.store._query("SELECT id FROM runs WHERE id = ?", (engine.store.latest("cve", "hub")["run_id"],)) == []
    engine.runner.exit = 0    # a run now would exit 0
    engine.runner.calls.clear()
    code, out, err = hk(config, "read", "cve", "hub", "--detail")
    assert code == 3 and out == CARD + DETAIL + BLOCKS and engine.runner.calls == []
    said, last = err.splitlines()
    assert re.fullmatch(r"From the run at 2026-11-01 08:00, \d+[smhd] ago; runs since then failed: exit 1; "
                        r"hk read cve hub --detail --fresh runs it now", said) and last == "hk: exit 3"


def test_hk_read_detail_runs_a_keeping_tool_whose_card_came_from_a_plain_run(srv):
    engine, config = srv
    engine.store.set_latest("cve", "hub", None, CARD + BLOCKS, NOW, None, None)    # before it kept its detail, say
    assert section(engine, "cve", "hub")["detail_kept"] is False
    assert get(config, "/api/detail?tool=cve&host=hub")[1] == {"tool": "cve", "host": "hub", "kept": False}
    code, out, err = hk(config, "read", "cve", "hub", "--detail")
    assert code == 0 and out == CARD + DETAIL + BLOCKS and err == ""    # run now, live
    assert engine.runner.calls == [("cve", "hub", {"rows": ""}, True)]
    assert engine.kept_detail("cve", "hub")["kept"] is True    # that run was the scheduled one's twin: kept now

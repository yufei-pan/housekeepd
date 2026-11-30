"""`hk hold` (docs/design.md, "hk and hwstat"; README "Holding a container back"): the scout's hold of one container out
of tonight's update. housekeepd runs update-hold for it through run_now's door, as the scout turn's own run, with a
weigh start of its own: when the scout's daily look was due (`[scout] at`), never the turn's own start, so a look that
began late or by day can't hold past the night's run. Each refusal has a code; only a running scout turn holds."""
import datetime
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zoneinfo

import pytest

from hk_testlib import HK, make_tool, unix_request
from hkcore import engine as hkengine
from hkcore.cases import weigh_due
from hkcore.config import ScoutConfig
from hkcore.toolspec import load_tools
from test_hk_cli import base_env
from test_hk_engine import HOSTS, NOW, RUN, make_engine, make_tools, result
from test_hk_hold_door import INVENTORY, cve_finding, real_toml

AT = datetime.time(1, 0)
DUE = NOW - 7 * 3600    # NOW is 2026-11-01 08:00 UTC: that day's look was due at 01:00
HELD = "bot-core is held out of the update until 2026-11-02 01:00 UTC (night 1 of 7)"
OK = "```status\nok [hold] %s\n```\n" % HELD
REASON = "its settings live in the container: copy them out first"
SECRET = "gk-hold-test-secret-1"    # the config's triage key: a value the door redacts


def engine_with(tmp_path, at=AT):
    folder = tmp_path / "tools"
    make_tools(folder)
    make_tool(folder, "update-hold", real_toml("update-hold"), RUN)    # the shipped tool.toml, a stand-in run
    e = make_engine(tmp_path, tools=load_tools(folder, [h.name for h in HOSTS]), scout=ScoutConfig(at=at),
                    triage_key=SECRET)
    e.store.inventory_apply("vps", INVENTORY, True, e.clock.t)
    e.runner.script[("update-hold", "vps")] = OK
    return e


@pytest.fixture
def e(tmp_path):
    engine = engine_with(tmp_path)
    yield engine
    engine.close()
    engine.store.close()


def scout(e, opened=NOW, state="running"):
    cid = e.cases.open_scout(opened)
    e.store.update_case(cid, agent_state=state)
    return cid


def holds(e):
    return [c[2] for c in e.runner.calls if c[0] == "update-hold"]


def refused(e, code, case, container="bot-core", reason=REASON, host="vps"):
    with pytest.raises(hkengine.HoldRefused) as caught:
        e.hold(case, host, container, reason)
    assert caught.value.code == code and str(caught.value).endswith("[%s]" % code)
    return str(caught.value)


# -- the weigh's start: when the look was due -----------------------------------------------------------------------

UTC = datetime.timezone.utc
PACIFIC = zoneinfo.ZoneInfo("America/Los_Angeles")


def at(zone, *when):
    return datetime.datetime(*when, tzinfo=zone).timestamp()


@pytest.mark.parametrize("opened, due", [
    (at(UTC, 2026, 11, 1, 1, 0), at(UTC, 2026, 11, 1, 1, 0)),    # the scheduled look, on time
    (at(UTC, 2026, 11, 1, 1, 0, 40), at(UTC, 2026, 11, 1, 1, 0)),    # the daemon's 60 s loop opened it 40 s on
    (at(UTC, 2026, 11, 1, 4, 0), at(UTC, 2026, 11, 1, 1, 0)),    # housekeepd was down at 01:00: a late look
    (at(UTC, 2026, 11, 1, 14, 0), at(UTC, 2026, 11, 1, 1, 0)),    # a person's `hk scout` by day
    (at(UTC, 2026, 11, 1, 0, 59), at(UTC, 2026, 10, 31, 1, 0)),    # before the day's time: yesterday's look
    (at(UTC, 2026, 11, 1, 23, 59), at(UTC, 2026, 11, 1, 1, 0)),
])
def test_the_weighs_start_is_the_latest_time_the_look_was_due(opened, due):
    assert weigh_due(opened, AT, UTC) == due


def test_the_weighs_start_is_reckoned_in_the_configs_zone_across_a_clock_change():
    """2026-11-01 is the day Los Angeles leaves summer time (02:00 PDT becomes 01:00 PST): the look due at 01:00 that
    day is the first 01:00, PDT, and the next day's is 01:00 PST, 25 hours later."""
    assert weigh_due(at(PACIFIC, 2026, 11, 1, 9, 0), AT, PACIFIC) == at(UTC, 2026, 11, 1, 8, 0)
    assert weigh_due(at(PACIFIC, 2026, 11, 2, 9, 0), AT, PACIFIC) == at(UTC, 2026, 11, 2, 9, 0)
    assert weigh_due(at(PACIFIC, 2026, 11, 2, 0, 30), AT, PACIFIC) == at(UTC, 2026, 11, 1, 8, 0)


# -- Engine.hold ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("opened", [DUE, DUE + 40, NOW, NOW + 6 * 3600])
def test_a_hold_runs_update_hold_with_the_looks_due_time_never_the_turns_own_start(e, opened):
    case = scout(e, opened)
    assert e.hold(case, "vps", "bot-core", REASON) == HELD
    assert holds(e) == [{"container": "bot-core", "reason": REASON, "weigh_start": "%d" % DUE, "skip": ""}]


def test_a_hold_is_the_scout_turns_own_run_never_by_hand(e):
    case = scout(e)
    e.hold(case, "vps", "bot-core", REASON)
    row = e.store._db.execute("SELECT tool, host, case_id FROM runs ORDER BY id DESC LIMIT 1").fetchone()
    assert tuple(row) == ("update-hold", "vps", case)


def test_the_reason_reaches_the_hold_file_as_one_line_redacted(e):
    e.hold(scout(e), "vps", "bot-core", "first line\n\tsecond %s\x1b[31m red" % SECRET)
    reason = holds(e)[0]["reason"]
    assert SECRET not in reason and "\n" not in reason and "\t" not in reason and "\x1b" not in reason
    assert reason.startswith("first line second ") and reason.endswith(" [31m red")


@pytest.mark.parametrize("state", ["idle", "", "queued", "limited"])
def test_a_scout_case_with_no_turn_at_work_holds_nothing(e, state):
    words = refused(e, "no_scout_turn", scout(e, state=state))
    assert words.startswith("only a running scout turn holds a container") and holds(e) == []


def test_only_an_open_scout_case_holds(e):
    closed = scout(e)
    e.cases.close_scout(closed, NOW)
    note = e.store.add_case(host="vps", source="note", kind="note", title="a note", opened=NOW)
    e.store.update_case(note, agent_state="running")
    for case in (closed, note, 999999, None):
        refused(e, "no_scout_turn", case)
    assert holds(e) == []


def test_with_no_daily_time_no_look_was_due_and_nothing_is_held(tmp_path):
    e = engine_with(tmp_path, at=None)
    try:
        assert "([scout] at)" in refused(e, "not_scheduled", scout(e))
        assert holds(e) == []
    finally:
        e.close()
        e.store.close()


@pytest.mark.parametrize("reason", ["", "   ", "\n\t\x00", None, 7])
def test_a_reason_with_nothing_in_it_holds_nothing(e, reason):
    refused(e, "bad_reason", scout(e), reason=reason)
    assert holds(e) == []


def test_the_doors_refusals_come_back_with_their_codes(e):
    case = scout(e)
    assert "dns on vps is exposed" in refused(e, hkengine.HOLD_EXPOSED, case, container="dns")
    refused(e, hkengine.HOLD_UNKNOWN, case, container="not-there")
    cve_finding(e, "cve:kev/container/bot-core")
    refused(e, hkengine.HOLD_CVE, case)
    assert holds(e) == []


@pytest.mark.parametrize("code, words", [
    ("run_started", "update.service has started since the weigh began (2026-11-01 01:00 UTC): tonight's run is under "
                    "way or done, and the next night is the next weigh's to decide"),
    ("left_out", "this host's own update run leaves bot-core out of its container step whatever a hold says, so a hold "
                 "would change nothing"),
    ("held_too_long", "bot-core was held 7 nights in a row (from 2026-10-25): it updates tonight, at most 7 nights in "
                      "a row"),
])
def test_the_tools_own_refusal_comes_back_with_its_code(e, code, words):
    e.runner.script[("update-hold", "vps")] = "```status\nfail [hold:%s] %s\n```\n" % (code, words)
    assert refused(e, code, scout(e)) == "%s [%s]" % (words, code)


@pytest.mark.parametrize("run, code", [
    (lambda t: result("update-hold", "vps", t, "", exit=2, reason="exit 2: update-hold: container= must be ..."),
     "bad_argument"),
    (lambda t: result("update-hold", "vps", t, "", exit=1, reason="exit 1: Traceback"), "run_failed"),
    (lambda t: result("update-hold", "vps", t, OK, exit=None, timed_out=True, reason="timed out after 120 s"),
     "run_failed"),
    (lambda t: result("update-hold", "vps", t, "", exit=255, unreachable=True, reason="unreachable: ssh"), "run_failed"),
    (lambda t: result("update-hold", "vps", t, "no status line at all\n"), "run_failed"),
    (lambda t: result("update-hold", "vps", t, "```status\nwarn [hold] maybe\nfail [other] x\n```\n"), "run_failed"),
])
def test_a_run_that_did_not_end_well_says_whether_anything_is_held_is_not_known(e, run, code):
    e.runner.script[("update-hold", "vps")] = run(e.clock.t)
    words = refused(e, code, scout(e))
    if code == "run_failed":
        assert "whether the container is held is not known" in words


def test_an_argument_resolve_args_refuses_is_a_bad_argument(e):
    refused(e, "bad_argument", scout(e), container="")
    assert holds(e) == []


@pytest.mark.parametrize("host", ["nowhere", ""])
def test_a_host_the_tool_cant_run_on_is_a_lookup_error(e, host):
    with pytest.raises(LookupError):
        e.hold(scout(e), host, "bot-core", REASON)
    assert holds(e) == []


def test_each_route_level_code_is_pinned():
    """The codes are an API (`/api/hold`'s `code`, the words' last bracket): a rename must change this test."""
    assert (hkengine.HOLD_TOOL, hkengine.HOLD_NO_TURN, hkengine.HOLD_NO_AT, hkengine.HOLD_BAD_REASON,
            hkengine.HOLD_BAD_ARGUMENT, hkengine.HOLD_RUN_FAILED) == (
        "update-hold", "no_scout_turn", "not_scheduled", "bad_reason", "bad_argument", "run_failed")


# -- /api/hold and `hk hold` ----------------------------------------------------------------------------------------

@pytest.fixture
def srv(tmp_path):
    from test_hk_web import serve
    engine = engine_with(tmp_path)
    base = Path(tempfile.mkdtemp(prefix="hkh-", dir="/tmp"))
    try:
        ns, stop = serve(engine, base)
        (base / "cli.token").chmod(0o600)
        try:
            yield ns
        finally:
            stop()
    finally:
        engine.close()
        engine.store.close()
        shutil.rmtree(base, ignore_errors=True)


def api_hold(srv, body):
    status, _, answer = unix_request(srv.sock, "POST", "/api/hold", json.dumps(body).encode(),
                                     {"Authorization": "Bearer " + srv.token, "Content-Type": "application/json"})
    return status, json.loads(answer)


def hk_hold(srv, argv, case, input=None):
    """`hk hold ...` as a Claude turn runs it: HK_SOCKET, HK_TOKEN_FILE and HK_CASE set, under HK_AGENT."""
    env = base_env({"HK_CASE": str(case), "HK_AGENT": "1", "HK_SOCKET": str(srv.sock),
                    "HK_TOKEN_FILE": str(srv.config.cli_token)})
    r = subprocess.run([sys.executable, str(HK / "bin" / "hk"), "hold", *argv], capture_output=True, text=True,
                       timeout=60, env=env, input=input or "")
    return r.returncode, r.stdout, r.stderr


def test_the_route_holds_and_answers_201(srv):
    case = scout(srv.engine)
    status, answer = api_hold(srv, {"case": str(case), "host": "vps", "container": "bot-core", "reason": REASON})
    assert (status, answer) == (201, {"held": "bot-core", "host": "vps", "words": HELD})
    assert holds(srv.engine)[0]["weigh_start"] == "%d" % DUE


@pytest.mark.parametrize("body, status, code", [
    ({"host": "vps", "container": "dns", "reason": REASON}, 400, "hold_exposed"),
    ({"host": "vps", "container": "bot-core", "reason": " "}, 400, "bad_reason"),
    ({"host": "vps", "container": 7, "reason": REASON}, 400, "bad_container"),
    ({"container": "bot-core", "reason": REASON}, 400, "bad_host"),
    ({"host": "vps", "container": "bot-core"}, 400, "bad_reason"),
    ({"host": "nowhere", "container": "bot-core", "reason": REASON}, 404, "cannot_run"),
])
def test_the_routes_refusals_carry_their_codes(srv, body, status, code):
    got, answer = api_hold(srv, {"case": scout(srv.engine), **body})
    assert (got, answer["code"]) == (status, code) and holds(srv.engine) == []


@pytest.mark.parametrize("case", [None, "x", 999999, -1])
def test_a_route_call_naming_no_scout_turn_is_no_scout_turn(srv, case):
    status, answer = api_hold(srv, {**({} if case is None else {"case": case}), "host": "vps", "container": "bot-core",
                                    "reason": REASON})
    assert (status, answer["code"]) == (400, "no_scout_turn")


def test_a_run_that_failed_is_a_502(srv):
    srv.engine.runner.script[("update-hold", "vps")] = result("update-hold", "vps", srv.engine.clock.t, "", exit=1,
                                                              reason="exit 1: Traceback")
    status, answer = api_hold(srv, {"case": scout(srv.engine), "host": "vps", "container": "bot-core", "reason": REASON})
    assert (status, answer["code"]) == (502, "run_failed")


def test_a_page_caller_is_refused(srv):
    from test_hk_web import post
    status, answer = post(srv, "/api/hold", {"case": scout(srv.engine), "host": "vps", "container": "bot-core",
                                             "reason": REASON})
    assert (status, answer["code"]) == (403, "cli_only") and holds(srv.engine) == []


def test_hk_hold_reads_the_reason_from_a_heredoc_and_prints_the_tools_words(srv):
    code, out, err = hk_hold(srv, ["vps", "bot-core", "-"], scout(srv.engine), input="it's `odd` & $HOME: copy it\n")
    assert (code, out, err) == (0, HELD + "\n", "")
    assert holds(srv.engine)[0]["reason"] == "it's `odd` & $HOME: copy it"


def test_hk_hold_takes_the_reasons_words_and_json(srv):
    case = scout(srv.engine)
    code, out, _ = hk_hold(srv, ["--json", "vps", "bot-core", "copy", "--socket", "it", "out"], case)
    assert code == 0 and json.loads(out) == {"held": "bot-core", "host": "vps", "words": HELD}
    assert holds(srv.engine)[0]["reason"] == "copy --socket it out"    # the words are the reason, options and all


def test_hk_hold_prints_a_refusal_with_its_code_and_exits_2(srv):
    code, out, err = hk_hold(srv, ["vps", "dns", "a reason"], scout(srv.engine))
    assert code == 2 and out == "" and "dns on vps is exposed" in err and err.rstrip().endswith("[hold_exposed]")


@pytest.mark.parametrize("argv, env_case, words", [
    (["vps", "bot-core"], "1", "the host, the container and the reason are needed"),
    (["vps"], "1", "the host, the container and the reason are needed"),
    (["vps", "bot-core", "-"], "1", "the reason is needed"),
    (["vps", "bot-core", "why"], "", "HK_CASE must name the case"),
    (["vps", "bot-core", "why"], "x", "HK_CASE must name the case"),
    (["--force", "vps", "bot-core", "why"], "1", "unknown option: --force"),
])
def test_hk_hold_refuses_a_wrong_command_line_before_asking(srv, argv, env_case, words):
    code, out, err = hk_hold(srv, argv, env_case, input="  \n")
    assert code == 2 and out == "" and words in err and err.splitlines()[-1].startswith("Usage: hk hold")
    assert holds(srv.engine) == []


def test_hk_hold_help_says_how_and_exits_0(srv):
    code, out, _ = hk_hold(srv, ["-h"], "1")
    assert code == 0 and out.startswith("Usage: hk hold") and "<<'EOF'" in out and "[scout] at" in out


def test_hk_hold_waits_longer_than_the_holds_run_may_take(monkeypatch):
    """`hk hold` waits for the run's own end: its timeout is past update-hold's own (2m), where a GET's 15 s would cut
    a run still within its limit and leave whether it held unknown."""
    from hkcore import cli
    sent = []

    class Client:
        def post_json(self, path, body, timeout=cli.GET_TIMEOUT_S):
            sent.append((path, timeout))
            return {"words": HELD}

    monkeypatch.setenv("HK_CASE", "5")
    assert cli.cmd_hold(Client(), ["vps", "bot-core", "why"]) == 0
    tool_s = load_tools(HK / "tools", ["vps"], "vps")["update-hold"].timeout    # seconds
    assert sent == [("/api/hold", cli.HOLD_TIMEOUT_S)] and cli.HOLD_TIMEOUT_S > tool_s > cli.GET_TIMEOUT_S

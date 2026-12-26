"""The scout's turn: a real AgentRunner over the fake claude, the clock moved for the schedule and a child waited for."""
import datetime
import json
import sys
import threading

import pytest

from hk_testlib import HOSTS_TOML, make_fake_claude, wait_until
from hkcore import agentrules
from hkcore.agent import FAILING_KEY, AgentOff, AgentRunner, ScoutBusy
from hkcore.agent import TAKEN_OVER
from hkcore.cases import REPLACED, CaseBook
from hkcore.config import AgentConfig, Config, ScoutConfig, load_hosts
from hkcore.store import Store
from test_hk_agent import Clock, Notes, flag, marked, out_of_limit, play, row, said, settle, state, texts

NOW = 1793520000.0    # 2026-11-01 08:00 UTC
AT = NOW - 2.5 * 3600    # 05:30
DAY = 86400
CLOSING = "Looked at the release notes.\n\nNothing to file."
GOOD = [{"text": "Reading first."}, {"text": CLOSING}, {"result": "success", "text": CLOSING}]
NOTES = "the site's own words for the scout"
GENERAL_NOTES = "the site's words for every other turn"
TIMEOUT = "BASH_DEFAULT_TIMEOUT_MS"


@pytest.fixture
def fake(tmp_path):
    return make_fake_claude(tmp_path / "fake", [])


@pytest.fixture
def clock():
    return Clock(AT)


def make(tmp_path, fake, clock, *, at=datetime.time(5, 30), command=None, max_running=2):
    (tmp_path / "scout.md").write_text(NOTES)
    (tmp_path / "agent.md").write_text(GENERAL_NOTES)
    config = Config(db=tmp_path / "db" / "h.sqlite", socket=tmp_path / "web.sock", cli_token=tmp_path / "cli.token",
                    timezone="UTC", tokens={"vps": "known-event-token-1"},
                    agent=AgentConfig(command=fake.path if command is None else command, path=("/opt/hk-test-bin",),
                                      turn_mode="auto", max_running=max_running,
                                      notes=str(tmp_path / "agent.md")),
                    scout=ScoutConfig(at=at, model="scout-model", effort="high", notes=str(tmp_path / "scout.md"),
                                      reads=("/srv/docs",), max_new=3, max_waiting=10))
    config.db.parent.mkdir(parents=True, exist_ok=True)
    store = Store(config.db)
    hosts = load_hosts(HOSTS_TOML)
    cases = CaseBook(store, config, hosts, clock=clock)
    runner = AgentRunner(store, config, hosts, cases, Notes(), clock=clock)
    cases.agent = runner
    return runner


@pytest.fixture
def build(tmp_path, fake, clock):
    made = []

    def _build(**kw):
        made.append(make(tmp_path, fake, clock, **kw))
        return made[-1]
    yield _build
    for runner in made:
        runner.close()
        runner.store.close()


@pytest.fixture
def runner(build):
    return build()


def scouts(runner):
    return runner.store.cases(kind="scout")


def the_scout(runner):
    found = scouts(runner)
    assert len(found) == 1
    return found[0]["id"]


def looked(runner, clock):
    """The turn `maybe_scout` or `scout_now` started, to its end; the case."""
    cid = scouts(runner)[0]["id"]
    settle(runner, clock, cid)
    wait_until(lambda: row(runner, cid)["closed"] is not None)
    return cid


def failed_scout(runner, fake, clock, *later):
    """A scout whose turn died with a session kept: the case stays idle and failed. `later` is what later spawns do."""
    play(fake, [{"text": "half way"}, {"exit": 1}], *later)
    assert runner.maybe_scout(clock.t) is True
    cid = the_scout(runner)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "failed"
    return cid


def pushes(runner, words):
    return [args for args, _ in runner.notifier.pushes if words in args[1]]


# -- the schedule ---------------------------------------------------------------------------------------------------


def test_off_until_at_is_set(build, fake, clock):
    runner = build(at=None)
    assert runner.maybe_scout(clock.t) is False
    assert scouts(runner) == [] and runner.store.meta_get("scout_day") in (None, "")
    status = runner.scout_status()
    assert status["enabled"] is False and "[scout] at" in status["why"] and status["at"] == ""


def test_opens_once_at_at_and_writes_the_day_first(runner, fake, clock, monkeypatch):
    play(fake, GOOD)
    calls = []
    meta_set, add_case = runner.store.meta_set, runner.store.add_case
    monkeypatch.setattr(runner.store, "meta_set", lambda k, v: (calls.append(k), meta_set(k, v))[1])
    monkeypatch.setattr(runner.store, "add_case", lambda **kw: (calls.append("add_case"), add_case(**kw))[1])
    assert runner.maybe_scout(AT - 1) is False and calls == []
    assert runner.maybe_scout(AT) is True
    assert calls.index("scout_day") < calls.index("add_case")
    assert runner.store.meta_get("scout_day") == "2026-11-01"
    assert runner.maybe_scout(AT + 60) is False
    case = scouts(runner)[0]
    assert case["ident"] == "scout:%d" % AT and len(scouts(runner)) == 1
    looked(runner, clock)
    assert runner.maybe_scout(clock.t) is False and len(fake.spawns()) == 1


def test_restart_after_scout_day_does_not_look_twice(runner, fake, clock, monkeypatch):
    def dies(now):
        raise OSError("the daemon went down here")
    monkeypatch.setattr(runner.cases, "open_scout", dies)
    with pytest.raises(OSError):
        runner.maybe_scout(clock.t)
    monkeypatch.undo()
    again = AgentRunner(runner.store, runner.config, runner.hosts, runner.cases, runner.notifier, clock=clock)
    again.start(threading.Event())
    assert again.maybe_scout(clock.t + 60) is False
    assert scouts(runner) == [] and fake.spawns() == []


@pytest.mark.parametrize("held", ["running", "waiting", "closing", "queued", "limited"])
def test_the_next_days_look_replaces_one_still_on(runner, fake, clock, held):
    """No turn ends by its age (2026-11-07), so the next day's look is how a look nobody watches ends: whatever state
    yesterday's is in, it closes `replaced` and today's starts."""
    play(fake, GOOD)
    old = runner.cases.open_scout(AT - DAY)
    runner.store.update_case(old, agent_state=held, agent_resume_at=clock.t + 3600 if held == "limited" else None,
                             agent_held=json.dumps({"text": "", "typed": False, "at": AT - DAY}) if held == "queued" else None)
    assert runner.maybe_scout(clock.t) is True
    assert row(runner, old)["close_reason"] == REPLACED and row(runner, old)["agent_state"] == "idle"
    assert runner.store.meta_get("scout_day") == "2026-11-01"
    new = [c["id"] for c in scouts(runner) if c["id"] != old]
    assert len(new) == 1
    settle(runner, clock, new[0])
    assert row(runner, new[0])["close_reason"] == "looked"


def test_a_newer_look_denies_the_older_ones_prompt_and_ends_its_turn(runner, fake, clock):
    """A scout's prompt waits for the user, past any hour, until the next run of the job: then it is denied with words
    that say a newer run took over, its turn stops, and the new look starts."""
    play(fake, [{"ask": {"tool": "Bash", "input": {"command": "hk tell something"}}, "output": "never"}] + GOOD, GOOD)
    assert runner.maybe_scout(clock.t) is True
    old = the_scout(runner)
    wait_until(lambda: len(runner.store.open_prompts(old)) == 1)
    prompt = runner.store.open_prompts(old)[0]
    clock.t += DAY - 60
    runner.tick(clock.t)    # 24 hours on, still waiting
    assert runner.store.prompt(prompt["id"])["state"] == "open"
    clock.t += 60
    assert runner.maybe_scout(clock.t) is True
    assert runner.store.prompt(prompt["id"])["state"] == "denied"
    # the fake logs what it reads from its stdin in its own time: wait for the deny to arrive, not for a moment
    wait_until(lambda: {"behavior": "deny", "message": TAKEN_OVER} in [
        line["response"]["response"] for line in fake.stdin(0) if line.get("type") == "control_response"])
    assert "Claude asked to run `hk tell something`: %s" % TAKEN_OVER in texts(runner, old, "asked")
    assert "stopped: %s" % TAKEN_OVER in texts(runner, old, "agent")
    assert row(runner, old)["close_reason"] == REPLACED
    new = [c["id"] for c in scouts(runner) if c["id"] != old][0]
    settle(runner, clock, old)
    settle(runner, clock, new)
    assert row(runner, new)["close_reason"] == "looked" and len(fake.spawns()) == 2


def test_a_persons_look_started_earlier_today_is_todays_look(runner, fake, clock, tmp_path):
    """`hk scout` at 04:30 and `[scout] at` 05:30: the hand-run look is not stopped, its prompts are not denied, no
    second look opens, and the day is spent."""
    gate = tmp_path / "gate"
    play(fake, [{"wait_file": str(gate)}] + GOOD, GOOD)
    clock.t = AT - 3600
    cid = runner.scout_now(clock.t)
    wait_until(lambda: len(fake.spawns()) == 1)
    clock.t = AT
    assert runner.maybe_scout(clock.t) is False
    assert runner.store.meta_get("scout_day") == "2026-11-01"
    assert [c["id"] for c in scouts(runner)] == [cid] and row(runner, cid)["closed"] is None
    assert runner.maybe_scout(clock.t + 60) is False    # the day is spent
    gate.write_text("")
    settle(runner, clock, cid)
    assert row(runner, cid)["close_reason"] == "looked" and len(fake.spawns()) == 1


def test_a_persons_look_from_yesterday_is_replaced_at_at(runner, fake, clock, tmp_path):
    gate = tmp_path / "gate"
    play(fake, [{"wait_file": str(gate)}] + GOOD, GOOD)
    clock.t = AT - 3600 - DAY
    cid = runner.scout_now(clock.t)
    wait_until(lambda: len(fake.spawns()) == 1)
    clock.t = AT
    assert runner.maybe_scout(clock.t) is True
    assert row(runner, cid)["close_reason"] == REPLACED
    gate.write_text("")
    for c in scouts(runner):
        settle(runner, clock, c["id"])


def test_a_reply_running_on_a_closed_scout_is_no_scout_running(runner, fake, clock):
    play(fake, GOOD)
    old = runner.cases.open_scout(AT - DAY)
    runner.cases.close_scout(old, AT - DAY)
    runner.store.update_case(old, agent_state="running")
    assert runner.maybe_scout(clock.t) is True
    looked(runner, clock)


@pytest.mark.parametrize("left", ["idle", ""])
def test_yesterdays_failed_scout_closes_at_at(runner, fake, clock, left):
    play(fake, GOOD)
    old = runner.cases.open_scout(AT - DAY)
    runner.store.update_case(old, agent_state=left, agent_last="failed" if left else "")
    assert runner.maybe_scout(clock.t) is True
    assert row(runner, old)["close_reason"] == "failed"
    new = [c["id"] for c in scouts(runner) if c["id"] != old]
    assert len(new) == 1
    settle(runner, clock, new[0])


def test_it_takes_a_slot_at_at(build, fake, clock, tmp_path):
    runner = build(max_running=1)
    gate = tmp_path / "gate"
    play(fake, [{"wait_file": str(gate)}, {"result": "success", "text": "done"}], GOOD)
    busy = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.tell(busy, "go on", clock.t)
    wait_until(lambda: len(fake.spawns()) == 1)
    assert runner.maybe_scout(clock.t) is True
    cid = the_scout(runner)
    assert state(runner, cid) == "queued" and len(fake.spawns()) == 1
    gate.write_text("")
    settle(runner, clock, busy)
    # the freed slot is taken at a tick, and settle's last one may have run before busy's end freed it (R64)
    wait_until(lambda: runner.tick(clock.t) or len(fake.spawns()) == 2)
    assert flag(fake.spawns()[1]["argv"], "--permission-mode") == "auto"
    wait_until(lambda: said(fake, 1))
    assert "Do today's look." in said(fake, 1)[0]
    looked(runner, clock)


# -- hk scout: a person's look --------------------------------------------------------------------------------------


def test_hk_scout_takes_no_slot_and_leaves_scout_day(build, fake, clock, tmp_path):
    runner = build(max_running=1)
    gate = tmp_path / "gate"
    play(fake, [{"wait_file": str(gate)}, {"result": "success", "text": "done"}], GOOD)
    busy = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.tell(busy, "go on", clock.t)
    wait_until(lambda: len(fake.spawns()) == 1)
    cid = runner.scout_now(clock.t)
    wait_until(lambda: len(fake.spawns()) == 2)
    assert row(runner, cid)["kind"] == "scout"
    assert flag(fake.spawns()[1]["argv"], "--permission-mode") == "auto"
    assert runner.store.meta_get("scout_day") in (None, "")
    gate.write_text("")
    settle(runner, clock, busy)
    settle(runner, clock, cid)


def test_hk_scout_with_one_running_is_busy(runner, fake, clock, tmp_path):
    gate = tmp_path / "gate"
    play(fake, [{"wait_file": str(gate)}] + GOOD)
    cid = runner.scout_now(clock.t)
    with pytest.raises(ScoutBusy):
        runner.scout_now(clock.t)
    assert the_scout(runner) == cid
    gate.write_text("")
    settle(runner, clock, cid)


def test_two_taps_at_once_start_one(runner, fake, clock, tmp_path):
    gate = tmp_path / "gate"
    play(fake, [{"wait_file": str(gate)}] + GOOD)
    begin = threading.Barrier(4)
    got = []

    def tap():
        begin.wait()
        try:
            got.append(runner.scout_now(clock.t))
        except ScoutBusy:
            got.append(None)
    threads = [threading.Thread(target=tap) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len([g for g in got if g]) == 1 and len(scouts(runner)) == 1
    gate.write_text("")
    settle(runner, clock, the_scout(runner))


def test_a_failed_one_is_not_busy(runner, fake, clock):
    failed_scout(runner, fake, clock, GOOD)
    cid = runner.scout_now(clock.t)
    assert len(scouts(runner)) == 2
    settle(runner, clock, cid)


# -- what a scout's spawn gets --------------------------------------------------------------------------------------


def test_runs_dont_ask_with_its_own_rules_and_prompt(runner, fake, clock):
    play(fake, GOOD)
    runner.maybe_scout(clock.t)
    looked(runner, clock)
    argv = fake.spawns()[0]["argv"]
    assert flag(argv, "--permission-mode") == "auto" and fake.mode(0) == "auto"
    rules = json.loads(flag(argv, "--settings"))["permissions"]
    assert rules["allow"][:len(agentrules.SCOUT_ALLOW)] == list(agentrules.SCOUT_ALLOW)
    assert "Read(//srv/docs/**)" in rules["allow"] and rules["ask"] == []    # the core has no ask rule
    assert rules["deny"] == agentrules.deny_rules(runner.hosts)    # every turn's denies
    prompt = flag(argv, "--append-system-prompt")
    assert agentrules.SCOUT_FILE.read_text().strip() in prompt and NOTES in prompt and GENERAL_NOTES not in prompt
    assert (flag(argv, "--model"), flag(argv, "--effort")) == ("scout-model", "high")
    assert flag(argv, "--tools") == "Bash,Read,WebSearch,WebFetch" and "--strict-mcp-config" in argv    # `--tools` leaves MCP tools alone
    assert flag(argv, "--setting-sources") == "user" and flag(argv, "--system-prompt-snapshot") == "off"


def test_the_scouts_settings_hold_no_ask_for_a_tool_only_a_person_starts(runner, fake, clock):
    """The core has no ask rule, the scout's spawn included: a run of a tool only a person starts is the mode's to judge
    there as anywhere, whether the tool was loaded before the spawn or after."""
    from test_hk_agent import person_only
    play(fake, GOOD, GOOD)
    runner.maybe_scout(clock.t)
    looked(runner, clock)
    person_only(runner, "reboot")
    clock.t += DAY
    runner.maybe_scout(clock.t)
    looked(runner, clock)
    asks = [json.loads(flag(spawn["argv"], "--settings"))["permissions"]["ask"] for spawn in fake.spawns()]
    assert asks == [[], []]


def test_no_model_or_effort_set_passes_neither(build, fake, clock):
    runner = build()
    runner.config.scout.model = runner.config.scout.effort = ""
    play(fake, GOOD)
    runner.scout_now(clock.t)
    looked(runner, clock)
    argv = fake.spawns()[0]["argv"]
    assert "--model" not in argv and "--effort" not in argv


def test_a_general_turn_gets_the_general_rules_prompt_and_tools_not_the_scouts(runner, fake, clock):
    play(fake, GOOD)
    note = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.look(note, clock.t)
    settle(runner, clock, note)
    argv = fake.spawns()[0]["argv"]
    assert flag(argv, "--permission-mode") == "auto"    # `turn_mode` (here auto), as every turn
    rules = json.loads(flag(argv, "--settings"))["permissions"]
    assert rules["allow"] == list(agentrules.ALLOW) and rules["ask"] == []
    assert rules["deny"] == agentrules.deny_rules(runner.hosts)
    prompt = flag(argv, "--append-system-prompt")
    assert agentrules.SYSTEM_FILE.read_text().strip() in prompt and GENERAL_NOTES in prompt and NOTES not in prompt
    assert "--model" not in argv and "--effort" not in argv
    assert flag(argv, "--tools") == ",".join(agentrules.AGENT_TOOLS)
    assert row(runner, note)["closed"] is None


def test_a_typed_turn_and_an_untyped_turn_get_the_general_tools_and_no_mcp_server(runner, fake, clock):
    """A turn starts from declared inputs: no MCP server of the user's or their account's, and no settings, CLAUDE.md,
    skill or hook left in the working folder all turns share, only the user's own."""
    play(fake, GOOD, GOOD)
    typed = runner.ask(None, "hello", clock.t)
    settle(runner, clock, typed)
    note = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.tell(note, "look", clock.t)
    settle(runner, clock, note)
    assert [flag(s["argv"], "--tools") for s in fake.spawns()] == [",".join(agentrules.AGENT_TOOLS)] * 2
    assert all("--strict-mcp-config" in s["argv"] and "--mcp-config" not in s["argv"] for s in fake.spawns())
    assert [flag(s["argv"], "--setting-sources") for s in fake.spawns()] == ["user"] * 2


def test_a_typed_reply_uses_the_general_rules(runner, fake, clock):
    cid = failed_scout(runner, fake, clock, GOOD)
    runner.ask(cid, "try again your way", clock.t)
    settle(runner, clock, cid)
    argv = fake.spawns()[1]["argv"]
    assert flag(argv, "--permission-mode") == "auto"
    assert json.loads(flag(argv, "--settings"))["permissions"]["allow"] == list(agentrules.ALLOW)
    prompt = flag(argv, "--append-system-prompt")
    assert GENERAL_NOTES in prompt and NOTES not in prompt
    assert flag(argv, "--tools") == ",".join(agentrules.AGENT_TOOLS)
    assert "--model" not in argv


def test_a_scout_turn_has_the_bash_timeout_and_others_do_not(runner, fake, clock):
    cid = failed_scout(runner, fake, clock, GOOD, GOOD)
    runner.ask(cid, "a typed reply", clock.t)
    settle(runner, clock, cid)
    note = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.look(note, clock.t)
    settle(runner, clock, note)
    assert [s["env"].get(TIMEOUT) for s in fake.spawns()] == ["600000", None, None]


def test_first_message_is_scout_message_and_resume_is_words(runner, fake, clock):
    cid = failed_scout(runner, fake, clock, GOOD)
    first = said(fake, 0)[0]
    assert first.startswith("Now: 2026-11-01") and "You may file 3 suggestions today" in first
    assert first.endswith("\n\n" + agentrules.SCOUT_TASK) and "Its evidence:" not in first
    assert marked(fake, 0) == [("ours", first, True)]    # nobody typed it, and nothing follows: it starts the turn
    runner.tell(cid, "carry on", clock.t)
    settle(runner, clock, cid)
    assert said(fake, 1) == ["carry on"]
    assert flag(fake.spawns()[1]["argv"], "--resume") and fake.mode(1) == "auto"
    assert flag(fake.spawns()[1]["argv"], "--tools") == "Bash,Read,WebSearch,WebFetch"
    assert flag(fake.spawns()[1]["argv"], "--model") == "scout-model"    # the scout's flags are the same on a --resume


def test_session_gone_starts_over_with_a_fresh_message(runner, fake, clock):
    cid = failed_scout(runner, fake, clock, [], GOOD)
    fake.forget_sessions()
    runner.tell(cid, "carry on", clock.t)
    wait_until(lambda: len(fake.spawns()) == 3 and said(fake, 2))
    first = said(fake, 2)[0]
    assert "You may file" in first and "Do today's look." in first and first.endswith("carry on")
    assert "--session-id" in fake.spawns()[2]["argv"] and fake.mode(2) == "auto"
    wait_until(lambda: "Reading first." in texts(runner, cid, "claude"))
    settle(runner, clock, cid)
    assert row(runner, cid)["close_reason"] == "looked"


# -- a restart and a limit ------------------------------------------------------------------------------------------


def test_restart_mid_scout_stays_dont_ask(runner, fake, clock, tmp_path):
    play(fake, [{"text": "working"}, {"tool": "Bash", "input": {"command": "hk status"}, "seconds": 60}], GOOD)
    runner.maybe_scout(clock.t)
    cid = the_scout(runner)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    session = row(runner, cid)["agent_session"]
    runner.close()
    again = AgentRunner(runner.store, runner.config, runner.hosts, runner.cases, runner.notifier, clock=clock)
    runner.cases.agent = again
    try:
        again.start(threading.Event())
        wait_until(lambda: len(fake.spawns()) == 2)
        argv = fake.spawns()[1]["argv"]
        assert flag(argv, "--resume") == session and flag(argv, "--permission-mode") == "auto"
        assert flag(argv, "--tools") == "Bash,Read,WebSearch,WebFetch" and flag(argv, "--model") == "scout-model"
        assert fake.spawns()[1]["env"][TIMEOUT] == "600000"
        wait_until(lambda: said(fake, 1))
        assert said(fake, 1) == [agentrules.restart_message(None)]
        settle(again, clock, cid)
        assert row(again, cid)["close_reason"] == "looked"
        assert again.maybe_scout(clock.t) is False
    finally:
        again.close()


def test_limit_retry_stays_dont_ask(runner, fake, clock):
    reset = clock.t + 600
    play(fake, out_of_limit(reset), GOOD)
    runner.maybe_scout(clock.t)
    cid = the_scout(runner)
    settle(runner, clock, cid, "limited")
    clock.t = reset + 1
    runner.tick(clock.t)
    wait_until(lambda: len(fake.spawns()) == 2)
    argv = fake.spawns()[1]["argv"]
    assert flag(argv, "--permission-mode") == "auto" and flag(argv, "--tools") == "Bash,Read,WebSearch,WebFetch"
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == [agentrules.limit_message()]
    settle(runner, clock, cid)
    assert row(runner, cid)["close_reason"] == "looked"


def test_out_of_limit_is_limited_with_one_push(runner, fake, clock):
    reset = clock.t + 600
    play(fake, out_of_limit(reset), out_of_limit(reset + 600), GOOD)
    runner.maybe_scout(clock.t)
    cid = the_scout(runner)
    settle(runner, clock, cid, "limited")
    assert row(runner, cid)["agent_last"] == "limited" and row(runner, cid)["closed"] is None
    assert len(pushes(runner, "out of limit")) == 1 and pushes(runner, "failing") == []
    clock.t = reset + 1
    runner.tick(clock.t)
    wait_until(lambda: len(fake.spawns()) == 2)
    settle(runner, clock, cid, "limited")
    assert len(pushes(runner, "out of limit")) == 1
    clock.t = row(runner, cid)["agent_resume_at"] + 1
    runner.tick(clock.t)
    settle(runner, clock, cid)


# -- how it ends ----------------------------------------------------------------------------------------------------


def test_a_good_turn_closes_looked_with_its_closing_line(runner, fake, clock):
    play(fake, GOOD)
    runner.maybe_scout(clock.t)
    cid = looked(runner, clock)
    case = row(runner, cid)
    assert case["close_reason"] == "looked"
    assert json.loads(case["verdict"]) == {"why": ["Looked at the release notes."], "by": "Claude"}
    assert runner.cases.scout_summaries(7) == [CLOSING]
    assert runner.notifier.pushes == []


def test_good_scout_whose_exit_was_lost_closes_looked(runner, fake, clock):
    cid = runner.cases.open_scout(clock.t)
    runner.cases.add_agent_line(cid, clock.t, "claude", CLOSING)
    runner.store.update_case(cid, agent_state="closing", agent_last="ok", agent_session="a-session")
    runner.start(threading.Event())
    case = row(runner, cid)
    assert (case["agent_state"], case["close_reason"]) == ("idle", "looked") and fake.spawns() == []
    assert runner.cases.scout_summaries(7) == [CLOSING]


def test_a_stopped_exit_is_not_looked(runner, fake, clock):
    cid = runner.cases.open_scout(clock.t)
    runner.store.update_case(cid, agent_state="closing", agent_last="stopped", agent_session="a-session")
    runner.start(threading.Event())
    assert row(runner, cid)["closed"] is None


def test_a_stopped_turn_stays_open_until_at(runner, fake, clock, tmp_path):
    play(fake, [{"tool": "Bash", "input": {"command": "hk status"}, "seconds": 60}] + GOOD)
    cid = runner.scout_now(clock.t)
    wait_until(lambda: runner._procs[cid].tools)
    runner.stop_turn(cid, "", clock.t)
    settle(runner, clock, cid)
    assert row(runner, cid)["closed"] is None and row(runner, cid)["agent_last"] == "stopped"


def test_words_crossing_a_good_end_still_close_it(runner, fake, clock, tmp_path):
    gate = tmp_path / "gate"
    play(fake, GOOD + [{"wait_file": str(gate)}], [{"text": "my reply"}, {"result": "success", "text": "my reply"}])
    cid = runner.scout_now(clock.t)
    settle(runner, clock, cid, "closing")
    runner.ask(cid, "and one more thing", clock.t)
    gate.write_text("")
    wait_until(lambda: "my reply" in texts(runner, cid, "claude"))
    settle(runner, clock, cid)
    assert row(runner, cid)["close_reason"] == "looked"
    assert runner.cases.scout_summaries(7) == [CLOSING]
    assert flag(fake.spawns()[1]["argv"], "--permission-mode") == "auto"


def test_a_typed_reply_told_while_the_look_is_closing_starts_a_general_turn(runner, fake, clock, tmp_path):
    """The look's good result is in and its process is still alive (`closing`): a word told now is not told to the look.
    It is held typed for the exit (`_deliver`), which closes the look first, as it does for any word that waits, and starts
    a general turn: the general tools, notes and prompt, and a reply on the row (`agent_reply`)."""
    gate = tmp_path / "gate"
    play(fake, GOOD + [{"wait_file": str(gate)}], [{"text": "my reply"}, {"result": "success", "text": "my reply"}])
    cid = runner.scout_now(clock.t)
    settle(runner, clock, cid, "closing")
    runner.ask(cid, "and one more thing", clock.t)
    assert json.loads(row(runner, cid)["agent_held"])["typed"] is True
    gate.write_text("")
    wait_until(lambda: "my reply" in texts(runner, cid, "claude"))
    settle(runner, clock, cid)
    spawn = fake.spawns()[1]
    prompt = flag(spawn["argv"], "--append-system-prompt")
    assert is_general(spawn) and GENERAL_NOTES in prompt and NOTES not in prompt
    assert row(runner, cid)["agent_reply"] == 1 and row(runner, cid)["close_reason"] == "looked"


def test_a_reply_on_a_closed_scout_keeps_its_summary(runner, fake, clock):
    play(fake, GOOD, [{"text": "a reply"}, {"result": "success", "text": "a reply"}])
    runner.maybe_scout(clock.t)
    cid = looked(runner, clock)
    before = row(runner, cid)
    runner.ask(cid, "why that?", clock.t)
    wait_until(lambda: "a reply" in texts(runner, cid, "claude"))
    settle(runner, clock, cid)
    after = row(runner, cid)
    assert after["agent_last"] == "ok"
    assert [after[k] for k in ("closed", "close_reason", "verdict")] == [before[k] for k in ("closed", "close_reason", "verdict")]
    assert runner.cases.scout_summaries(7) == [CLOSING]


def test_a_failed_turn_stays_idle_and_pushes_failing_once(runner, fake, clock):
    cid = failed_scout(runner, fake, clock, GOOD)
    case = row(runner, cid)
    assert (case["agent_state"], case["agent_last"], case["closed"]) == ("idle", "failed", None)
    assert len(pushes(runner, "failing")) == 1
    assert runner.maybe_scout(clock.t + DAY) is True
    assert row(runner, cid)["close_reason"] == "failed"
    settle(runner, clock, [c["id"] for c in scouts(runner) if c["id"] != cid][0])


def test_a_scouts_prompt_waits_for_the_user_like_any_turns(runner, fake, clock):
    """In `turn_mode` (here auto), what isn't allowed asks, as on any turn; an answer lets it go on."""
    play(fake, [{"ask": {"tool": "Bash", "input": {"command": "ssh web1"}, "description": "go there"}, "output": "ok"}]
         + GOOD)
    runner.maybe_scout(clock.t)
    cid = the_scout(runner)
    wait_until(lambda: len(runner.store.open_prompts(cid)) == 1)
    runner.answer(prompt_id=runner.store.open_prompts(cid)[0]["id"], allow=False, who="page", now=clock.t)
    looked(runner, clock)
    assert runner.store.open_prompts(cid) == [] and row(runner, cid)["close_reason"] == "looked"


def test_a_tool_left_out_of_its_list_is_no_such_tool(runner, fake, clock):
    play(fake, [{"tool": "SendMessage", "input": {"to": "someone", "message": "hi"}}] + GOOD)
    runner.maybe_scout(clock.t)
    cid = looked(runner, clock)
    assert any("No such tool" in ln["detail"] for ln in runner.store.lines(cid) if ln["kind"] == "claude-tool")


# -- what the status says -------------------------------------------------------------------------------------------


def test_status_says_why_with_the_agent_off(build, fake, clock):
    runner = build(command="")
    status = runner.scout_status()
    assert status["enabled"] is False and status["why"] == "no [agent] command in the config"
    assert runner.maybe_scout(clock.t) is False
    assert runner.store.meta_get("scout_day") in (None, "") and scouts(runner) == []
    with pytest.raises(AgentOff):
        runner.scout_now(clock.t)
    assert scouts(runner) == []


def test_a_kept_word_line_is_not_a_looks_last_line(runner, fake, clock):
    """The word reaches Claude Code's queue during a text-only turn, which dies before starting it (a line queued when
    the CLI dies is at most an enqueue entry on disk: none in r0 `kill_queued_2nd`, the enqueue alone in r08 of the
    2026-11-16 probe; r21: a text-only turn leaves it queued): it is kept bare, with no note to check first."""
    play(fake, [{"text": "half way"}, {"wait_queued": True}, {"exit": 1}], GOOD)
    assert runner.maybe_scout(clock.t) is True
    cid = scouts(runner)[0]["id"]
    wait_until(lambda: runner._procs.get(cid) is not None and runner._procs[cid].saw_init)
    runner.ask(cid, "my word to the look", clock.t)
    settle(runner, clock, cid)
    lines = [ln["text"] for ln in runner.store.lines(cid) if ln["kind"] == "agent"]
    assert lines[-1] == agentrules.kept_words_line(False) and lines[-2].startswith("Claude Code exited")
    assert lines[-2] in runner.cases._scout_said(row(runner, cid))


def test_status_names_the_one_running_and_the_last_line(runner, fake, clock, tmp_path):
    assert runner.scout_status() == {"enabled": True, "why": "", "at": "05:30", "running": None, "last_at": None,
                                     "last_line": ""}
    gate = tmp_path / "gate"
    play(fake, [{"wait_file": str(gate)}] + GOOD)
    cid = runner.scout_now(clock.t)
    assert runner.scout_status()["running"] == cid
    gate.write_text("")
    looked(runner, clock)
    status = runner.scout_status()
    assert status["running"] is None and status["last_line"] == "Looked at the release notes."
    assert status["last_at"] == row(runner, cid)["closed"]


def test_status_says_a_look_that_failed(runner, fake, clock):
    cid = runner.cases.open_scout(clock.t - DAY)
    runner.store.update_case(cid, agent_state="idle", agent_last="failed")
    play(fake, GOOD)
    runner.maybe_scout(clock.t)
    status = runner.scout_status()
    assert (status["last_at"], status["last_line"]) == (clock.t, "failed")
    looked_id = [c["id"] for c in scouts(runner) if c["id"] != cid][0]
    settle(runner, clock, looked_id)


# -- a word typed to a look, and a file only the scout reads --------------------------------------------------------


def restarted(runner):
    """The runner that comes after a daemon stop: the old one closed, a new one started on the same store."""
    runner.close()
    again = AgentRunner(runner.store, runner.config, runner.hosts, runner.cases, runner.notifier, clock=runner.clock)
    runner.cases.agent = again
    again.start(threading.Event())
    return again


@pytest.mark.parametrize("cut", [False, True], ids=["whole", "cut by a restart"])
@pytest.mark.parametrize("who", ["a person", "the hour"])
def test_a_long_look_pushes_its_end_only_to_the_person_who_started_it(runner, fake, clock, who, cut):
    working = [{"text": "working"}, {"tool": "Bash", "input": {"command": "hk status"}, "seconds": 60}]
    play(fake, *([working] if cut else []), GOOD)
    if who == "a person":
        runner.scout_now(clock.t)
    else:
        runner.maybe_scout(clock.t)
    cid = the_scout(runner)
    wait_until(lambda: len(texts(runner, cid, "claude")) >= 1)
    clock.t += runner.TYPED_PUSH_S
    runner.tick(clock.t)
    again = restarted(runner) if cut else runner
    try:
        settle(again, clock, cid)
        assert row(again, cid)["close_reason"] == "looked"
        assert [args[2] for args in pushes(again, "Claude finished")] == (
            ["Looked at the release notes."] if who == "a person" else [])
    finally:
        again.close()


def test_a_word_typed_to_a_live_scout_stays_the_scouts_after_a_restart(runner, fake, clock):
    play(fake, [{"text": "working"}, {"tool": "Bash", "input": {"command": "hk status"}, "seconds": 60}], GOOD)
    runner.maybe_scout(clock.t)
    cid = the_scout(runner)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    runner.ask(cid, "also look at the backups", clock.t)
    wait_until(lambda: len(said(fake, 0)) == 2)    # it reached the process, which dies before it answers
    again = restarted(runner)
    try:
        wait_until(lambda: len(fake.spawns()) == 2)
        argv = fake.spawns()[1]["argv"]
        assert flag(argv, "--permission-mode") == "auto" and flag(argv, "--tools") == "Bash,Read,WebSearch,WebFetch"
        assert flag(argv, "--model") == "scout-model" and fake.spawns()[1]["env"][TIMEOUT] == "600000"
        wait_until(lambda: said(fake, 1))
        assert said(fake, 1) == [agentrules.restart_message("also look at the backups")]
        settle(again, clock, cid)
        assert row(again, cid)["close_reason"] == "looked"
    finally:
        again.close()


def test_a_word_typed_to_a_live_scout_while_the_daemon_stops_stays_the_looks(runner, fake, clock):
    """Told while the daemon stops, the word waits unwritten in the look's outbox, and the stop's hold makes it the look's
    (`_hold_words`), so the restart carries the look on as the look."""
    play(fake, [{"text": "working"}, {"tool": "Bash", "input": {"command": "hk status"}, "seconds": 60}], GOOD)
    runner.maybe_scout(clock.t)
    cid = the_scout(runner)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    runner._closed.set()    # the daemon's stop
    runner.ask(cid, "also look at the backups", clock.t)
    held = json.loads(row(runner, cid)["agent_held"])
    assert held["text"] == "also look at the backups" and held["typed"] is False
    again = restarted(runner)
    try:
        wait_until(lambda: len(fake.spawns()) == 2)
        assert is_the_scouts(fake.spawns()[1])
        wait_until(lambda: said(fake, 1))
        assert said(fake, 1) == [agentrules.restart_message("also look at the backups")]
        assert len(said(fake, 0)) == 1    # the old process, gone now, never took it: only the look's first message
        settle(again, clock, cid)
        assert row(again, cid)["close_reason"] == "looked" and row(again, cid)["agent_reply"] == 0
    finally:
        again.close()


def test_a_word_typed_while_a_scout_waits_for_a_slot_joins_its_look(build, fake, clock, tmp_path):
    runner = build(max_running=1)
    gate = tmp_path / "gate"
    play(fake, [{"wait_file": str(gate)}, {"result": "success", "text": "done"}], GOOD)
    busy = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.tell(busy, "go on", clock.t)
    wait_until(lambda: len(fake.spawns()) == 1)
    assert runner.maybe_scout(clock.t) is True
    cid = the_scout(runner)
    assert state(runner, cid) == "queued"
    runner.ask(cid, "and the backups too", clock.t)    # a person's words start at once, with no slot
    wait_until(lambda: len(fake.spawns()) == 2)
    argv = fake.spawns()[1]["argv"]
    assert flag(argv, "--permission-mode") == "auto" and flag(argv, "--tools") == "Bash,Read,WebSearch,WebFetch"
    assert fake.spawns()[1]["env"][TIMEOUT] == "600000"
    wait_until(lambda: said(fake, 1))
    first = said(fake, 1)[0]
    assert first.startswith("Now: 2026-11-01") and "You may file 3 suggestions today" in first    # the look's message
    assert first.endswith(agentrules.SCOUT_TASK + "\n\nand the backups too") and "Its evidence:" not in first    # words last
    assert [(whose, starts) for whose, _, starts in marked(fake, 1)] == [("ours", False), ("person", True)]
    settle(runner, clock, cid)
    assert row(runner, cid)["close_reason"] == "looked"
    gate.write_text("")
    settle(runner, clock, busy)


def test_a_word_typed_to_a_scout_waiting_for_the_limit_joins_the_look(runner, fake, clock):
    play(fake, out_of_limit(clock.t + 600), GOOD)
    runner.maybe_scout(clock.t)
    cid = the_scout(runner)
    settle(runner, clock, cid, "limited")
    runner.ask(cid, "never mind the limit", clock.t)
    wait_until(lambda: said(fake, 1))
    argv = fake.spawns()[1]["argv"]
    assert flag(argv, "--permission-mode") == "auto" and flag(argv, "--tools") == "Bash,Read,WebSearch,WebFetch"
    assert "never mind the limit" in said(fake, 1)[0]
    settle(runner, clock, cid)
    case = row(runner, cid)
    assert case["agent_reply"] == 0 and case["close_reason"] == "looked" and json.loads(case["verdict"])["why"] == ["Looked at the release notes."]


def test_a_word_joined_to_a_look_while_the_limit_is_still_on_is_kept(runner, fake, clock):
    """The turn the limit stops has read the word (`init`), so it is in the session the retry resumes, as any limited
    turn's words are, and the retry is still the look."""
    reset = clock.t + 600
    play(fake, out_of_limit(reset), out_of_limit(reset), GOOD)
    runner.maybe_scout(clock.t)
    cid = the_scout(runner)
    settle(runner, clock, cid, "limited")
    runner.ask(cid, "look at the unit too", clock.t)
    settle(runner, clock, cid, "limited")
    assert "look at the unit too" in said(fake, 1)[0] and row(runner, cid)["agent_reply"] == 0
    session = row(runner, cid)["agent_session"]
    clock.t = reset + 1
    runner.tick(clock.t)
    wait_until(lambda: len(fake.spawns()) == 3 and said(fake, 2))
    argv = fake.spawns()[2]["argv"]
    assert flag(argv, "--permission-mode") == "auto" and flag(argv, "--resume") == session
    assert said(fake, 2) == [agentrules.limit_message()]
    settle(runner, clock, cid)
    assert row(runner, cid)["close_reason"] == "looked"


def test_a_good_look_is_closed_before_anything_can_see_it_idle(runner, fake, clock):
    play(fake, GOOD)
    seen = []
    real = runner.cases.close_scout

    def close(case_id, now):
        seen.append(row(runner, case_id)["agent_state"])    # the row `maybe_scout` would read, were it to run just now
        return real(case_id, now)
    runner.cases.close_scout = close
    runner.maybe_scout(clock.t)
    looked(runner, clock)
    assert seen == ["closing"]    # the tick wrote it; the write after the exit, "idle", comes after the summary


def test_a_scout_notes_file_that_cant_be_read_stops_only_the_scout(runner, fake, clock, tmp_path):
    (tmp_path / "scout.md").unlink()
    assert runner.off_reason() == ""    # every other turn is unaffected
    why = runner.scout_status()["why"]
    assert "[scout] notes" in why and "scout.md" in why and runner.scout_status()["enabled"] is False
    assert runner.maybe_scout(clock.t) is False
    assert runner.store.meta_get("scout_day") in (None, "") and scouts(runner) == []
    with pytest.raises(AgentOff, match=r"\[scout\] notes"):
        runner.scout_now(clock.t)
    assert scouts(runner) == []
    play(fake, GOOD)
    cid = runner.ask(None, "hello", clock.t)    # `hk ask` still works
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok"


def test_a_turn_cut_off_by_a_restart_continues_with_the_scout_notes_unreadable(runner, fake, clock, tmp_path):
    play(fake, [{"text": "working"}, {"tool": "Bash", "input": {"command": "hk status"}, "seconds": 60}], GOOD)
    cid = runner.ask(None, "a question", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    (tmp_path / "scout.md").unlink()
    again = restarted(runner)
    try:
        wait_until(lambda: len(fake.spawns()) == 2)
        settle(again, clock, cid)
        assert row(again, cid)["agent_last"] == "ok"
        assert [args[1] for args, _ in again.notifier.pushes] == ["hub: Claude finished: a question"]
    finally:
        again.close()


def test_a_tap_on_a_scout_waiting_for_a_slot_starts_it(build, fake, clock, tmp_path):
    runner = build(max_running=1)
    gate = tmp_path / "gate"
    play(fake, [{"wait_file": str(gate)}, {"result": "success", "text": "done"}], GOOD)
    busy = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.tell(busy, "go on", clock.t)
    wait_until(lambda: len(fake.spawns()) == 1)
    runner.maybe_scout(clock.t)
    cid = the_scout(runner)
    assert state(runner, cid) == "queued"
    assert runner.scout_now(clock.t) == cid
    wait_until(lambda: len(fake.spawns()) == 2)
    assert len(scouts(runner)) == 1 and flag(fake.spawns()[1]["argv"], "--permission-mode") == "auto"
    settle(runner, clock, cid)
    gate.write_text("")
    settle(runner, clock, busy)


def test_a_tap_on_a_scout_waiting_for_the_limit_stays_busy_and_says_so(runner, fake, clock):
    play(fake, out_of_limit(clock.t + 600))
    runner.maybe_scout(clock.t)
    cid = the_scout(runner)
    settle(runner, clock, cid, "limited")
    with pytest.raises(ScoutBusy, match="limit"):
        runner.scout_now(clock.t)
    assert len(scouts(runner)) == 1 and len(fake.spawns()) == 1


def test_an_idle_scout_with_no_at_closes_after_seven_days(build, fake, clock):
    runner = build(at=None)
    cid = runner.cases.open_scout(clock.t)
    runner.store.update_case(cid, agent_state="idle", agent_last="failed")
    runner.store.add_line(cid, clock.t, "agent", "it died")
    clock.t += 7 * DAY - 60
    runner.cases.tick(clock.t)
    assert row(runner, cid)["closed"] is None
    clock.t += 120
    runner.cases.tick(clock.t)
    assert row(runner, cid)["close_reason"] == "idle for 7 days"


# -- a typed word and the scout's rules go together, on every road a spawn takes ---------------------------------------


def gated(tmp_path, fake, *held):
    """A [agent] command that waits, before it becomes the fake, for `<dir>/go.<n>` where n is its call's number in `held`.
    A call never released stays a process that has said nothing, and the daemon's stop kills it. Returns (path, dir)."""
    folder = tmp_path / "gates"
    folder.mkdir()
    path = tmp_path / "gated-claude"
    path.write_text('#!/bin/sh\nD=%s\nn=1\nwhile ! mkdir "$D/called.$n" 2>/dev/null; do n=$((n+1)); done\n'
                    'case " %s " in *" $n "*) while [ ! -e "$D/go.$n" ]; do sleep 0.02; done;; esac\n'
                    'exec %s "$@"\n' % (folder, " ".join(map(str, held)), fake.path))
    path.chmod(0o755)
    return str(path), folder


def is_the_scouts(spawn):
    argv = spawn["argv"]
    return (flag(argv, "--permission-mode") == "auto" and flag(argv, "--tools") == "Bash,Read,WebSearch,WebFetch"
            and flag(argv, "--model") == "scout-model" and spawn["env"].get(TIMEOUT) == "600000")


def test_a_word_that_joined_a_queued_look_keeps_the_look_the_scouts_across_a_restart_before_init(build, fake, clock, tmp_path):
    command, folder = gated(tmp_path, fake, 1)    # the first process never gets to say `init`
    runner = build(command=command)
    play(fake, GOOD)
    cid = runner.cases.open_scout(clock.t)
    runner.store.update_case(cid, agent_state="queued")    # waiting for a slot
    runner.ask(cid, "and the backups too", clock.t)
    proc = runner._procs[cid]
    wait_until(lambda: (folder / "called.1").exists() and "and the backups too" in proc.sent)
    assert not proc.saw_init
    (fake.dir / "sessions.json").write_text(json.dumps({proc.session: {"mode": "auto"}}))    # the CLI would know it
    again = restarted(runner)
    try:
        wait_until(lambda: len(fake.spawns()) == 1)
        assert is_the_scouts(fake.spawns()[0])
        settle(again, clock, cid)
        assert row(again, cid)["close_reason"] == "looked"
    finally:
        again.close()


def test_a_session_gone_on_a_resume_with_a_persons_word_starts_the_look_over_as_the_scout(build, fake, clock, tmp_path):
    command, folder = gated(tmp_path, fake, 2)
    runner = build(command=command)
    release = tmp_path / "release"    # the new session's turn waits, so its mark can be read while it runs
    cid = failed_scout(runner, fake, clock, [], [{"wait_file": str(release)}] + GOOD)
    fake.forget_sessions()
    runner.tell(cid, "carry on", clock.t)    # the second call: a --resume, held at the gate
    proc = runner._procs[cid]
    wait_until(lambda: (folder / "called.2").exists())
    runner.ask(cid, "and the backups too", clock.t)
    assert [w for w, _ in proc.outbox] == ["and the backups too"]    # a process that has said nothing is written no word
    (folder / "go.2").write_text("")
    wait_until(lambda: len(fake.spawns()) == 3)    # the first look, the --resume that found no session, the new one
    assert "--session-id" in fake.spawns()[2]["argv"] and is_the_scouts(fake.spawns()[2])
    # the person's word is still typed: past TYPED_PUSH_S this turn pushes its result, as the word would on a live look
    assert runner._procs[cid].typed_at is not None
    release.write_text("")
    settle(runner, clock, cid)
    assert row(runner, cid)["close_reason"] == "looked"


@pytest.mark.parametrize("closed", [True, False], ids=["a look that ended", "a look that failed"])
def test_a_reply_queued_on_a_scout_is_a_general_turn_not_the_look(runner, fake, clock, closed):
    play(fake, GOOD)
    cid = runner.cases.open_scout(clock.t)
    if closed:
        runner.cases.close_scout(cid, clock.t)    # looked
    runner.store.update_case(cid, agent_state="queued", agent_held=json.dumps({"text": "my reply", "typed": True, "at": clock.t}))
    runner.tick(clock.t)
    wait_until(lambda: len(fake.spawns()) == 1)
    argv = fake.spawns()[0]["argv"]
    assert flag(argv, "--permission-mode") == "auto" and flag(argv, "--tools") == ",".join(agentrules.AGENT_TOOLS)
    settle(runner, clock, cid)
    assert row(runner, cid)["close_reason"] == ("looked" if closed else None)    # a reply's summary never stands for a look


def test_a_scout_notes_file_that_breaks_after_a_look_started_is_no_outage(build, fake, clock, tmp_path):
    runner = build()
    play(fake, [{"text": "working"}, {"tool": "Bash", "input": {"command": "hk status"}, "seconds": 60}], GOOD)
    runner.maybe_scout(clock.t)
    cid = the_scout(runner)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    (tmp_path / "scout.md").unlink()    # the daemon restarts, and the file is gone when the look carries on
    again = restarted(runner)
    try:
        wait_until(lambda: state(again, cid) == "idle")
        assert row(again, cid)["agent_last"] == "failed" and "scout.md" in " ".join(texts(again, cid, "agent"))
        assert again.store.meta_get(FAILING_KEY) in (None, "") and again.notifier.pushes == []
        assert again._failing(clock.t) is False
    finally:
        again.close()


# -- a reply is never the look again: the row says so, however the turn is cut off -----------------------------------

REPLY_WORKING = [{"text": "on it"}, {"tool": "Bash", "input": {"command": "hk status"}, "seconds": 60}]
REPLY_SAID = "Restarted the unit as you asked."
REPLY_DONE = [{"text": REPLY_SAID}, {"result": "success", "text": REPLY_SAID}]


def is_general(spawn):
    argv = spawn["argv"]
    return (flag(argv, "--tools") == ",".join(agentrules.AGENT_TOOLS) and "--model" not in argv
            and TIMEOUT not in spawn["env"])


def a_look(runner, fake, clock, ended, *later):
    """A scout case that failed (a session kept, open) or ended well (`looked`); `later` is what its later spawns do."""
    if not ended:
        return failed_scout(runner, fake, clock, *later)
    play(fake, GOOD, *later)
    runner.maybe_scout(clock.t)
    return looked(runner, clock)


def never_a_look(runner, cid, ended):
    """The reply's words stand for no look: a failed one stays open, an ended one keeps the summary it closed with."""
    case = row(runner, cid)
    assert case["agent_reply"] == 1 and case["agent_last"] == "ok"
    if ended:
        assert case["close_reason"] == "looked" and json.loads(case["verdict"])["why"] == ["Looked at the release notes."]
    else:
        assert case["closed"] is None
    assert runner.cases.scout_summaries(7) == ([CLOSING] if ended else [])
    assert REPLY_SAID not in json.dumps(runner.cases.scout_last())


ENDED = pytest.mark.parametrize("ended", [False, True], ids=["a look that failed", "a look that ended"])


@ENDED
def test_a_reply_cut_off_after_init_by_a_restart_carries_on_as_a_general_turn(build, fake, clock, ended):
    runner = build()
    cid = a_look(runner, fake, clock, ended, REPLY_WORKING, REPLY_DONE)
    runner.ask(cid, "restart the unit", clock.t)
    wait_until(lambda: "on it" in texts(runner, cid, "claude"))    # past `init`: nothing held, nothing queued
    assert row(runner, cid)["agent_held"] is None
    again = restarted(runner)
    try:
        wait_until(lambda: len(fake.spawns()) == 3)
        assert is_general(fake.spawns()[1]) and is_general(fake.spawns()[2])
        settle(again, clock, cid)
        never_a_look(again, cid, ended)
    finally:
        again.close()


@ENDED
def test_a_reply_that_hit_the_limit_carries_on_as_a_general_turn(build, fake, clock, ended):
    runner = build()
    reset = clock.t + 600
    cid = a_look(runner, fake, clock, ended, out_of_limit(reset), REPLY_DONE)
    runner.ask(cid, "restart the unit", clock.t)
    settle(runner, clock, cid, "limited")
    clock.t = reset + 1
    runner.tick(clock.t)
    wait_until(lambda: len(fake.spawns()) == 3)
    assert is_general(fake.spawns()[1]) and is_general(fake.spawns()[2])
    settle(runner, clock, cid)
    never_a_look(runner, cid, ended)


def test_a_reply_with_its_good_result_closing_at_a_restart_is_not_a_look_closing(build, fake, clock):
    """`_after_restart` closes a scout whose good result the daemon's stop caught before its exit (the process's end
    wrote `closing`/`ok`), unless a person replied to it: then the result is the reply's, and the look it answered stays
    as it was (open, no summary)."""
    runner = build()
    cid = failed_scout(runner, fake, clock, [{"text": REPLY_SAID}, {"result": "success", "text": REPLY_SAID},
                                             {"ignore_term": True}, {"sleep": 30}])    # outlives the tick that closes it
    runner.ask(cid, "restart the unit", clock.t)
    # the close armed, not the result alone: `_on_result` sets the result first and arms the close after the result's
    # lines, and a tick between the two closes nothing; the close armed after it is due past the one tick below (R67)
    wait_until(lambda: runner._procs[cid].close_at is not None)
    clock.t += runner.CLOSE_GRACE_S + 0.5
    runner._next_from_the_queue, real = (lambda: None), runner._next_from_the_queue
    runner.tick(clock.t)
    runner._next_from_the_queue = real
    wait_until(lambda: state(runner, cid) == "closing")
    assert row(runner, cid)["agent_last"] == "" and row(runner, cid)["agent_reply"] == 1
    again = restarted(runner)    # the process's end, at the stop, writes `ok`: what the next start reads
    try:
        case = row(again, cid)
        assert case["closed"] is None and case["agent_reply"] == 1 and case["agent_state"] == "idle"
        assert again.cases.scout_summaries(7) == [] and REPLY_SAID not in json.dumps(again.cases.scout_last())
    finally:
        again.close()


def test_a_reply_running_at_a_restart_runs_with_the_scout_notes_unreadable(build, fake, clock, tmp_path):
    runner = build()
    cid = a_look(runner, fake, clock, False, REPLY_WORKING, REPLY_DONE)
    before = list(runner.notifier.pushes)    # the look's own failure
    runner.ask(cid, "restart the unit", clock.t)
    wait_until(lambda: "on it" in texts(runner, cid, "claude"))
    (tmp_path / "scout.md").unlink()    # a file only the scout reads
    again = restarted(runner)
    try:
        wait_until(lambda: len(fake.spawns()) == 3)
        settle(again, clock, cid)
        assert row(again, cid)["agent_last"] == "ok" and "scout.md" not in " ".join(texts(again, cid, "agent"))
        assert [args[1:3] for args, _ in again.notifier.pushes[len(before):]] == [
            ("hub: Claude finished: Scout: 2026-11-01", REPLY_SAID)]
    finally:
        again.close()


def test_a_look_that_never_had_a_reply_has_no_reply_mark_through_a_restart_and_a_limit(build, fake, clock, tmp_path):
    runner = build()
    reset = clock.t + 600
    play(fake, REPLY_WORKING, out_of_limit(reset), GOOD)
    runner.maybe_scout(clock.t)
    cid = the_scout(runner)
    wait_until(lambda: "on it" in texts(runner, cid, "claude"))
    again = restarted(runner)
    try:
        settle(again, clock, cid, "limited")
        clock.t = reset + 1
        again.tick(clock.t)
        wait_until(lambda: len(fake.spawns()) == 3)
        assert all(is_the_scouts(s) for s in fake.spawns())
        settle(again, clock, cid)
        assert row(again, cid)["close_reason"] == "looked" and row(again, cid)["agent_reply"] == 0
    finally:
        again.close()


IDLE = [sys.executable, "-I", "-c", "import sys; sys.stdin.read()"]    # does nothing until its stdin closes


def a_word_typed_during_the_popen_then_a_stop(runner, monkeypatch, clock):
    """The look's `Popen` is held while a person types a word to it, then the daemon stops; returns the case. The held
    `Popen` starts IDLE, not the fake Claude Code: the runner kills it at once (the stop caught it), and a fake killed at
    some point of its start-up would have taken a spawn number, or logged one, that the restarted look then lacks."""
    import hkcore.agent as agent
    inside, release, real = threading.Event(), threading.Event(), agent.subprocess.Popen

    def held(_argv, *args, **kw):
        inside.set()
        assert release.wait(10)
        return real(IDLE, *args, **kw)
    monkeypatch.setattr(agent.subprocess, "Popen", held)
    started = threading.Thread(target=runner.maybe_scout, args=(clock.t,))
    started.start()
    assert inside.wait(10)
    cid = the_scout(runner)
    runner.ask(cid, "and the backups too", clock.t)    # the process exists: the word goes to its outbox
    runner._closed.set()    # the daemon's stop
    release.set()
    started.join(10)
    monkeypatch.undo()
    wait_until(lambda: state(runner, cid) == "queued")
    return cid


def test_a_word_typed_to_a_look_during_its_popen_then_a_stop_leaves_the_look_the_scouts(runner, fake, clock, monkeypatch):
    play(fake, GOOD)
    cid = a_word_typed_during_the_popen_then_a_stop(runner, monkeypatch, clock)
    held = json.loads(row(runner, cid)["agent_held"])
    assert "and the backups too" in held["text"] and held["typed"] is False and fake.spawns() == []
    again = restarted(runner)
    try:
        again.tick(clock.t)    # a queued look starts at the tick
        wait_until(lambda: len(fake.spawns()) == 1)
        assert is_the_scouts(fake.spawns()[0])
        settle(again, clock, cid)
        assert row(again, cid)["close_reason"] == "looked" and row(again, cid)["agent_reply"] == 0
    finally:
        again.close()


def test_hk_scout_on_that_look_starts_it_as_the_scouts(runner, fake, clock, monkeypatch):
    play(fake, GOOD)
    cid = a_word_typed_during_the_popen_then_a_stop(runner, monkeypatch, clock)
    again = AgentRunner(runner.store, runner.config, runner.hosts, runner.cases, runner.notifier, clock=clock)
    runner.cases.agent = again
    try:
        assert again.scout_now(clock.t) == cid
        wait_until(lambda: len(fake.spawns()) == 1)
        assert is_the_scouts(fake.spawns()[0])
        settle(again, clock, cid)
        assert row(again, cid)["close_reason"] == "looked"
    finally:
        again.close()


# -- which broken file is an outage -------------------------------------------------------------------------------------


def test_a_broken_agent_notes_file_with_a_note_queued_is_the_outage(build, fake, clock, tmp_path):
    runner = build(max_running=1)
    gate = tmp_path / "gate"
    play(fake, [{"wait_file": str(gate)}, {"result": "success", "text": "done"}], GOOD)
    busy = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.tell(busy, "go on", clock.t)
    wait_until(lambda: len(fake.spawns()) == 1)
    waiting = runner.cases.open_note("another note", now=clock.t, host="hub")
    runner.tell(waiting, "go on", clock.t)
    assert state(runner, waiting) == "queued"
    (tmp_path / "agent.md").unlink()    # every turn reads it
    gate.write_text("")
    settle(runner, clock, busy)
    wait_until(lambda: runner.tick(clock.t) or state(runner, waiting) == "idle")    # its start is a tick's: R64's wait
    assert row(runner, waiting)["agent_last"] == "failed" and "agent.md" in " ".join(texts(runner, waiting, "agent"))
    assert runner.store.meta_get(FAILING_KEY) and len(pushes(runner, "Claude Code is failing")) == 1


def test_a_scout_turn_whose_shared_settings_file_breaks_is_the_outage(build, fake, clock, tmp_path):
    runner = build()
    settings = tmp_path / "settings.json"    # the one file a scout's turn and every other turn both read
    settings.write_text("{}")
    object.__setattr__(runner.config.agent, "settings", str(settings))
    cid = runner.cases.open_scout(clock.t)
    with runner._lock:
        proc = runner._admit(runner._case(cid), "", False, clock.t)
    settings.write_text("not json")
    runner._launch(proc, clock.t)
    assert "settings file" in " ".join(texts(runner, cid, "agent"))
    assert runner.store.meta_get(FAILING_KEY) and len(pushes(runner, "Claude Code is failing")) == 1


def replying(runner, fake, clock, tmp_path):
    """A reply on a failed look, held on a gate. It starts a minute before the next `at`: a day's clock move would trip the
    6-hour cap."""
    gate = tmp_path / "reply.go"
    cid = failed_scout(runner, fake, clock, [{"wait_file": str(gate)}] + REPLY_DONE, GOOD)
    clock.t += DAY - 60
    runner.ask(cid, "restart the unit", clock.t)
    wait_until(lambda: len(fake.spawns()) == 2)
    assert row(runner, cid)["agent_reply"] == 1 and state(runner, cid) == "running"
    return cid, gate


def stopped_look(runner, fake, clock, tmp_path):
    """A look a person stopped, its process still on its way out: the interrupt ends its turn at once, as the real CLI's
    did (p01 to p05 of the R57 probe), and the process stays until the gate, where the real one takes 0.3 to 0.7 s."""
    gate = tmp_path / "gate"
    play(fake, [{"linger": str(gate)}, {"wait_file": str(gate)}], GOOD)
    cid = runner.scout_now(clock.t)
    wait_until(lambda: len(fake.spawns()) == 1 and runner._procs[cid].saw_init)
    runner.stop_turn(cid, "", clock.t)
    assert state(runner, cid) == "closing" and row(runner, cid)["agent_last"] == "stopped"
    return cid, gate


def test_a_reply_running_at_the_next_at_costs_no_look(runner, fake, clock, tmp_path):
    cid, gate = replying(runner, fake, clock, tmp_path)
    clock.t += 60
    assert runner.maybe_scout(clock.t) is True
    new = [c["id"] for c in scouts(runner) if c["id"] != cid]
    assert len(new) == 1
    wait_until(lambda: len(fake.spawns()) == 3)
    assert is_the_scouts(fake.spawns()[2])
    assert row(runner, cid)["closed"] is None    # a person's conversation isn't closed under it
    settle(runner, clock, new[0])
    assert row(runner, new[0])["close_reason"] == "looked"
    gate.write_text("")
    settle(runner, clock, cid)
    assert row(runner, cid)["closed"] is None and row(runner, cid)["agent_last"] == "ok"
    clock.t += DAY
    play(fake, [], [], [], GOOD)    # the fourth spawn is the next day's look (the fake counts spawns across plays)
    assert runner.maybe_scout(clock.t) is True
    assert row(runner, cid)["close_reason"] == "failed"
    nxt = [c["id"] for c in scouts(runner) if c["closed"] is None][0]
    settle(runner, clock, nxt)
    assert row(runner, nxt)["close_reason"] == "looked"


def test_hk_scout_beside_a_reply_is_a_new_look_and_the_status_names_no_look(runner, fake, clock, tmp_path):
    cid, gate = replying(runner, fake, clock, tmp_path)
    assert runner.scout_status()["running"] is None
    new = runner.scout_now(clock.t)
    assert new != cid and runner.scout_status()["running"] == new
    settle(runner, clock, new)
    gate.write_text("")
    settle(runner, clock, cid)


def test_hk_scout_just_after_hk_stop_starts_a_new_look(runner, fake, clock, tmp_path):
    cid, gate = stopped_look(runner, fake, clock, tmp_path)
    assert runner.scout_status()["running"] is None
    new = runner.scout_now(clock.t)
    assert new != cid
    gate.write_text("")
    settle(runner, clock, new)
    settle(runner, clock, cid)
    assert row(runner, cid)["closed"] is None and row(runner, cid)["agent_last"] == "stopped"


def test_a_stopped_look_at_the_next_at_costs_no_look(runner, fake, clock, tmp_path):
    cid, gate = stopped_look(runner, fake, clock, tmp_path)
    assert runner.maybe_scout(clock.t) is True
    assert row(runner, cid)["closed"] is None    # its process lingers until the gate, so it isn't closed yet: the following `at` closes it
    gate.write_text("")
    settle(runner, clock, [c["id"] for c in scouts(runner) if c["id"] != cid][0])
    settle(runner, clock, cid)


def test_a_reply_waiting_for_the_limit_is_no_look(runner, fake, clock):
    cid = failed_scout(runner, fake, clock, out_of_limit(clock.t + 600), GOOD)
    runner.ask(cid, "restart the unit", clock.t)
    settle(runner, clock, cid, "limited")
    assert row(runner, cid)["agent_reply"] == 1
    new = runner.scout_now(clock.t)
    assert new != cid
    settle(runner, clock, new)


def test_a_good_look_in_closing_is_still_on(runner, fake, clock, tmp_path):
    gate = tmp_path / "gate"
    play(fake, GOOD + [{"wait_file": str(gate)}])
    cid = runner.scout_now(clock.t)
    settle(runner, clock, cid, "closing")
    assert row(runner, cid)["agent_last"] == ""
    with pytest.raises(ScoutBusy):
        runner.scout_now(clock.t)
    gate.write_text("")
    settle(runner, clock, cid)


def test_digest_reads_a_reply_on_a_failed_look_as_the_look_it_answered(runner, fake, clock, tmp_path):
    cid, gate = replying(runner, fake, clock, tmp_path)
    assert runner.cases._scout_said(row(runner, cid)).startswith("failed")
    gate.write_text("")
    settle(runner, clock, cid)


# -- words nobody typed that wait at a look's good end start no look on the case it closed ---------------------------

VERDICT = "The tool hk-x was approved."    # what `Proposals._tell` tells the case that proposed a tool: nobody typed it


def a_reply_to_the_closed_look(runner, fake, clock, cid):
    """The turn the waiting words started is a general turn with a reply on the row, on a case that stays as the look
    closed it (`looked`, its summary): not the look's own turn, whose tools, notes, model and timeout it would have."""
    spawn = fake.spawns()[1]
    prompt = flag(spawn["argv"], "--append-system-prompt")
    assert is_general(spawn), "the turn is the scout's own look: %s" % flag(spawn["argv"], "--tools")
    assert GENERAL_NOTES in prompt and NOTES not in prompt
    settle(runner, clock, cid)
    never_a_look(runner, cid, True)


def test_an_untyped_word_told_while_the_look_is_closing_starts_a_reply_not_a_look(runner, fake, clock, tmp_path):
    """`tell` is `ask` with nobody's typing: held untyped while the look is `closing`; its exit closes the look first
    (`_finish`) and starts a turn. The look is over, so the turn is a reply to it, as a typed word's is."""
    gate = tmp_path / "gate"
    play(fake, GOOD + [{"wait_file": str(gate)}], REPLY_DONE)
    cid = runner.scout_now(clock.t)
    settle(runner, clock, cid, "closing")
    runner.tell(cid, VERDICT, clock.t)
    assert json.loads(row(runner, cid)["agent_held"])["typed"] is False
    gate.write_text("")
    wait_until(lambda: REPLY_SAID in texts(runner, cid, "claude"))
    a_reply_to_the_closed_look(runner, fake, clock, cid)


def test_an_untyped_word_held_across_a_stop_just_after_the_looks_result_starts_a_reply_not_a_look(runner, fake, clock):
    """The look's good result is read and the daemon stops; a word nobody typed, told then, waits in the outbox, and the
    exit writes `closing`/`ok`. The restart closes the look (`_after_restart`) with the word queued, and the tick starts it."""
    play(fake, GOOD + [{"sleep": 30}], REPLY_DONE)
    cid = runner.scout_now(clock.t)
    wait_until(lambda: cid in runner._procs and runner._procs[cid].over)
    runner._closed.set()    # the daemon's stop
    runner.tell(cid, VERDICT, clock.t)
    again = restarted(runner)
    try:
        case = row(again, cid)
        assert (case["agent_state"], case["close_reason"]) == ("queued", "looked") and len(fake.spawns()) == 1
        assert json.loads(case["agent_held"]) == {"text": VERDICT, "typed": False, "at": clock.t}
        again.tick(clock.t)    # a queued word starts at the tick
        wait_until(lambda: REPLY_SAID in texts(again, cid, "claude"))
        a_reply_to_the_closed_look(again, fake, clock, cid)
    finally:
        again.close()


def test_a_look_asked_for_with_no_words_on_a_closed_look_starts_a_reply_not_a_look(runner, fake, clock):
    """`hk ask --case N --look` on a case a good look closed: no word, typed or not, and the case is not waiting for a look."""
    play(fake, GOOD, REPLY_DONE)
    runner.maybe_scout(clock.t)
    cid = looked(runner, clock)
    assert runner.look(cid, clock.t) is True
    wait_until(lambda: REPLY_SAID in texts(runner, cid, "claude"))
    a_reply_to_the_closed_look(runner, fake, clock, cid)

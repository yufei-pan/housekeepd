"""AgentRunner against the fake claude (tests/fake_claude.py): one conversation per case, its lines, its turn's edges.
Deadlines move by the test clock and runner.tick; a real child is waited for with wait_until, never a fixed sleep."""
import json
import os
import shlex
import stat
import threading

import pytest

from hkcore import agent as agent_module
from hkcore import agentrules
from hkcore.agent import AgentOff, AgentRunner
from hkcore.agentrules import NO_WORDS
from hkcore.cases import CaseBook
from hkcore.config import AgentConfig, Config, load_hosts
from hkcore.store import Store
from hk_testlib import HOSTS_TOML, make_fake_claude, wait_until

MISSING = "No conversation found with session ID"


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


class Notes:
    """A notifier that records what it was asked to push."""

    def __init__(self):
        self.pushes = []

    def queue(self, *args, **kw):
        self.pushes.append((args, kw))
        return len(self.pushes)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def fake(tmp_path):
    return make_fake_claude(tmp_path / "fake", [])


def play(fake, *runs, sessions=()):
    """What the fake does: one list of steps per spawn."""
    make_fake_claude(fake.dir, list(runs), sessions=sessions)


def make_config(tmp_path, command, **agent):
    agent.setdefault("path", ("/opt/hk-test-bin",))
    agent.setdefault("typed_mode", "auto")
    return Config(db=tmp_path / "db" / "h.sqlite", socket=tmp_path / "web.sock", cli_token=tmp_path / "cli.token",
                  tokens={"vps": "known-event-token-1"}, agent=AgentConfig(command=command, **agent))


def make_runner(tmp_path, command, clock, **agent):
    config = make_config(tmp_path, command, **agent)
    config.db.parent.mkdir(parents=True, exist_ok=True)
    store = Store(config.db)
    hosts = load_hosts(HOSTS_TOML)
    cases = CaseBook(store, config, hosts, clock=clock)
    return AgentRunner(store, config, hosts, cases, Notes(), clock=clock)


@pytest.fixture
def runner(tmp_path, fake, clock):
    r = make_runner(tmp_path, fake.path, clock)
    r.cases.agent = r
    yield r
    r.close()
    r.store.close()


def state(runner, cid):
    return runner.store.case(cid)["agent_state"]


def row(runner, cid):
    return runner.store.case(cid)


def lines(runner, cid, kind=None):
    return [ln for ln in runner.store.lines(cid) if kind in (None, ln["kind"])]


def texts(runner, cid, kind):
    return [ln["text"] for ln in lines(runner, cid, kind)]


def settle(runner, clock, cid, want="idle"):
    """Run the clock and the tick until the case reaches `want`: past each grace, as the daemon's tick would."""
    def done():
        clock.t += runner.CLOSE_GRACE_S + 0.5
        runner.tick(clock.t)
        return state(runner, cid) == want
    wait_until(done)


def user_lines(fake, n=None):
    return [line for line in fake.stdin(n) if line.get("type") == "user"]


def said(fake, n=None):
    return [line["message"]["content"] for line in user_lines(fake, n)]


def flag(argv, name):
    return argv[argv.index(name) + 1]


def never_overlap(fake):
    """Each spawn ended before the next one began, read from the fake's log in order."""
    alive = set()
    for entry in fake._log():
        if "argv" in entry:
            assert not alive, "spawn %s started beside %s" % (entry["spawn"], alive)
            alive.add(entry["spawn"])
        elif "exit" in entry:
            alive.discard(entry["spawn"])


GOOD = [{"result": "success", "text": "done"}]


def test_argv_and_env_are_exact(runner, fake, clock, tmp_path):
    play(fake, [{"text": "hi"}] + GOOD)
    cid = runner.ask(None, "hello", clock.t)
    settle(runner, clock, cid)
    spawn = fake.spawns()[0]
    session = row(runner, cid)["agent_session"]
    settings = flag(spawn["argv"], "--settings")
    prompt = flag(spawn["argv"], "--append-system-prompt")
    assert spawn["argv"] == ["-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose",
                             "--include-partial-messages", "--permission-prompt-tool", "stdio", "--session-id", session,
                             "--permission-mode", "auto", "--settings", settings, "--append-system-prompt", prompt]
    assert spawn["cwd"] == str(tmp_path / "db" / "agent")
    assert spawn["env"]["HK_AGENT"] == "1"
    assert spawn["env"]["HK_CASE"] == str(cid)
    assert spawn["env"]["HK_SOCKET"] == str(tmp_path / "web.sock")
    assert spawn["env"]["HK_TOKEN_FILE"] == str(tmp_path / "cli.token")
    assert spawn["env"]["PATH"].startswith("/opt/hk-test-bin:")


def test_typed_spawn_uses_typed_mode_and_others_use_default(runner, fake, clock):
    play(fake, GOOD, GOOD, GOOD)
    typed = runner.ask(None, "hello", clock.t)
    settle(runner, clock, typed)
    other = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.look(other, clock.t)
    settle(runner, clock, other)
    told = runner.cases.open_note("another", now=clock.t, host="hub")
    runner.tell(told, "your tool was approved", clock.t)
    settle(runner, clock, told)
    assert [flag(s["argv"], "--permission-mode") for s in fake.spawns()] == ["auto", "default", "default"]
    assert [fake.mode(n) for n in range(3)] == ["auto", "default", "default"]


def test_mode_is_passed_on_every_resume(runner, fake, clock):
    play(fake, GOOD, GOOD, GOOD)
    cid = runner.ask(None, "one", clock.t)
    settle(runner, clock, cid)
    runner.ask(cid, "two", clock.t)
    settle(runner, clock, cid)
    runner.tell(cid, "three", clock.t)
    settle(runner, clock, cid)
    spawns = fake.spawns()
    assert [flag(s["argv"], "--permission-mode") for s in spawns] == ["auto", "auto", "default"]
    assert all("--resume" in s["argv"] for s in spawns[1:])


def test_settings_and_prompt_are_passed_on_every_spawn(runner, fake, clock):
    play(fake, GOOD, GOOD)
    cid = runner.ask(None, "one", clock.t)
    settle(runner, clock, cid)
    runner.ask(cid, "two", clock.t)
    settle(runner, clock, cid)
    want = agentrules.settings_for(runner.config, runner.hosts)
    for spawn in fake.spawns():
        assert json.loads(flag(spawn["argv"], "--settings")) == want
        assert flag(spawn["argv"], "--append-system-prompt") == agentrules.system_prompt(runner.config, runner.hosts)


def test_first_message_only_on_a_new_session(runner, fake, clock):
    play(fake, GOOD, GOOD, GOOD)
    cid = runner.cases.open_note("the disk is odd", now=clock.t, host="hub")
    runner.ask(cid, "why?", clock.t)
    settle(runner, clock, cid)
    runner.ask(cid, "and now?", clock.t)
    settle(runner, clock, cid)
    runner.look(cid, clock.t)
    settle(runner, clock, cid)
    first, second, third = said(fake)
    assert "the disk is odd" in first and "<<DATA" in first and first.endswith("why?")
    assert second == "and now?"
    assert third == NO_WORDS


def test_first_message_quotes_a_captures_excerpt_and_redacts_known_secrets(runner, fake, clock):
    play(fake, GOOD)
    cid = runner.cases.open_for_event(1, "hub", "oom on hub", "a body", "EXCERPT known-event-token-1", False, clock.t)
    runner.look(cid, clock.t)
    settle(runner, clock, cid)
    message = said(fake)[0]
    assert "EXCERPT" in message
    assert "known-event-token-1" not in message
    assert message.endswith(NO_WORDS)


def test_a_turn_writes_you_claude_and_tool_lines_then_goes_idle(runner, fake, clock):
    play(fake, [{"text": "looking"},
                {"tool": "Bash", "input": {"command": "ls /"}, "output": "bin\netc"},
                {"text": "two folders\nand more"}] + GOOD)
    cid = runner.ask(None, "what is there", clock.t)
    assert state(runner, cid) in ("running", "idle")
    settle(runner, clock, cid)
    kinds = [ln["kind"] for ln in lines(runner, cid)]
    assert kinds == ["opened", "you", "agent", "claude", "claude-tool", "claude"]
    assert texts(runner, cid, "you") == ["what is there"]
    assert texts(runner, cid, "agent") == ["started"]
    assert texts(runner, cid, "claude") == ["looking", "two folders\nand more"]
    case = row(runner, cid)
    assert case["agent_last"] == "ok"
    assert case["agent_why"] == "two folders"
    assert runner.cases.brief(case)["why"] == "two folders"
    never_overlap(fake)


def test_claude_tool_is_not_the_tool_kind(runner, fake, clock):
    play(fake, [{"tool": "Bash", "input": {"command": "ls"}, "output": "a-file"},
                {"tool": "Read", "input": {"file_path": "/etc/hostname"}, "output": [{"type": "text", "text": "hub"}]},
                {"tool": "Grep", "input": {"pattern": "x" * 300}, "output": ""},
                {"tool": "Mystery", "input": {"other": 1}, "output": ""}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    got = lines(runner, cid, "claude-tool")
    assert [ln["text"] for ln in got] == ["Bash: ls", "Read: /etc/hostname", "Grep: " + "x" * 200, "Mystery"]
    assert got[0]["detail"] == "a-file"
    assert got[1]["detail"] == "hub"
    assert not lines(runner, cid, "tool")


def test_tool_results_in_every_real_shape_land(runner, fake, clock):
    """`is_error` is often absent, and a list may hold blocks with no text (ToolSearch's tool_reference)."""
    play(fake, [{"tool": "ToolSearch", "input": {"query": "select:X"},
                 "output": [{"type": "tool_reference", "tool_name": "X"}]},
                {"tool": "Read", "input": {"file_path": "/a"},
                 "output": [{"type": "tool_reference", "tool_name": "Y"}, {"type": "text", "text": "words"}]},
                {"text": "still reading"}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    got = lines(runner, cid, "claude-tool")
    assert [(ln["text"], ln["detail"]) for ln in got] == [("ToolSearch: select:X", ""), ("Read: /a", "words")]
    assert texts(runner, cid, "claude") == ["still reading"]
    assert row(runner, cid)["agent_last"] == "ok"


def test_tool_with_no_result_gets_its_line_when_the_turn_ends(runner, fake, clock):
    play(fake, [{"event": {"type": "assistant", "parent_tool_use_id": None, "message": {"content": [
        {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "sleep 1"}}]}}}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    got = lines(runner, cid, "claude-tool")
    assert [(ln["text"], ln["detail"]) for ln in got] == [("Bash: sleep 1", "(no output: the turn ended)")]


SECRET = "sk-ant-api03-" + "a1B2c3D4" * 4


def test_lines_are_scrubbed_before_they_are_stored(runner, fake, clock):
    play(fake, [{"text": "key is %s and known-event-token-1" % SECRET},
                {"tool": "Bash", "input": {"command": "curl -H 'x: %s' host" % SECRET},
                 "output": "got %s" % SECRET}] + GOOD)
    cid = runner.ask(None, "my key %s" % SECRET, clock.t)
    settle(runner, clock, cid)
    stored = json.dumps(lines(runner, cid)) + json.dumps(row(runner, cid))
    assert SECRET not in stored
    assert "known-event-token-1" not in stored
    assert "[redacted]" in row(runner, cid)["agent_why"]


def test_why_is_cut_after_redaction(runner, fake, clock):
    start = "x" * 190 + " "    # the secret straddles the 200-character cut
    play(fake, [{"text": start + SECRET}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    why = row(runner, cid)["agent_why"]
    assert len(why) == 200
    assert SECRET[:8] not in why


def test_subagent_events_are_not_stored(runner, fake, clock):
    play(fake, [{"event": {"type": "assistant", "parent_tool_use_id": None, "message": {"content": [
                    {"type": "tool_use", "id": "agent_1", "name": "Agent", "input": {"description": "dig"}}]}}},
                {"partial": "inner words", "parent": "agent_1"},
                {"text": "inner text", "parent": "agent_1"},
                {"tool": "Bash", "input": {"command": "inner-command"}, "output": "inner-output", "parent": "agent_1"},
                {"event": {"type": "user", "parent_tool_use_id": None, "message": {"content": [
                    {"type": "tool_result", "tool_use_id": "agent_1", "content": "it found it"}]}}}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    got = lines(runner, cid, "claude-tool")
    assert [(ln["text"], ln["detail"]) for ln in got] == [("Agent: dig", "it found it")]
    assert "inner" not in json.dumps(lines(runner, cid))


def test_live_names_the_running_tool_and_the_block_being_written(runner, fake, clock):
    play(fake, [{"partial": "Hel"}, {"partial": "lo"}, {"wait_message": True}, {"text": "Hello"},
                {"tool": "Bash", "input": {"command": "sleep 9"}, "seconds": 0.4, "task_started": True},
                {"wait_message": True}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: (runner.view(row(runner, cid))["live"] or {}).get("text") == "Hello")
    assert runner.view(row(runner, cid))["live"]["tool"] is None
    began = clock.t
    runner.ask(cid, "next", clock.t)
    live = wait_until(lambda: (runner.view(row(runner, cid))["live"] or {}).get("tool"))
    assert live == {"text": "Bash: sleep 9", "started": began}
    wait_until(lambda: lines(runner, cid, "claude-tool"))
    assert runner.view(row(runner, cid))["live"] is None    # the text ended with its line, the tool with its result
    runner.ask(cid, "end", clock.t)
    settle(runner, clock, cid)
    assert runner.view(row(runner, cid))["live"] is None


def test_live_is_scrubbed_when_built(runner, fake, clock):
    play(fake, [{"partial": "key %s and {{ok:x}}" % SECRET},
                {"tool": "Bash", "input": {"command": "use %s" % SECRET}, "seconds": 30}])
    cid = runner.ask(None, "go", clock.t)
    live = wait_until(lambda: (runner.view(row(runner, cid))["live"] or {}).get("tool"))
    assert SECRET not in live["text"]
    assert SECRET not in runner.view(row(runner, cid))["live"]["text"]


def test_message_mid_turn_goes_to_stdin(runner, fake, clock):
    play(fake, [{"text": "first"}, {"wait_message": True}, {"text": "second"}] + GOOD)
    cid = runner.ask(None, "one", clock.t)
    wait_until(lambda: lines(runner, cid, "claude"))
    assert runner.ask(cid, "two", clock.t) == cid
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 1
    assert said(fake)[1] == "two"
    line = user_lines(fake)[1]
    assert line == {"type": "user", "message": {"role": "user", "content": "two"}, "parent_tool_use_id": None,
                    "session_id": row(runner, cid)["agent_session"]}
    assert texts(runner, cid, "you") == ["one", "two"]


def closing_run(seconds=0.6):
    """A turn whose process stays alive that long after stdin's end."""
    return [{"text": "x"}] + GOOD + [{"sleep": seconds}]


def in_closing(runner, clock, cid):
    settle(runner, clock, cid, "closing")


def test_message_in_closing_is_held_and_resumes_at_exit(runner, fake, clock):
    play(fake, closing_run(), [{"text": "y"}] + GOOD)
    cid = runner.ask(None, "one", clock.t)
    in_closing(runner, clock, cid)
    runner.ask(cid, "two", clock.t)
    held = json.loads(row(runner, cid)["agent_held"])
    assert held == {"text": "two", "typed": True, "at": clock.t}
    settle(runner, clock, cid)
    never_overlap(fake)
    assert len(fake.spawns()) == 2
    assert "--resume" in fake.spawns()[1]["argv"]
    assert flag(fake.spawns()[1]["argv"], "--permission-mode") == "auto"
    assert said(fake, 1) == ["two"]
    assert row(runner, cid)["agent_held"] is None
    assert row(runner, cid)["agent_last"] == "ok"


def test_message_crossing_result_is_answered_before_the_close(runner, fake, clock):
    """A message written in the grace reaches the same process, and cancels the close."""
    play(fake, [{"text": "a"}, {"result": "success", "text": "one"},
                {"wait_user": True}, {"text": "b"}, {"result": "success", "text": "two"}])
    cid = runner.ask(None, "first", clock.t)
    wait_until(lambda: runner._procs[cid].close_at is not None)
    runner.ask(cid, "crossing", clock.t)
    clock.t += runner.CLOSE_GRACE_S + 1
    runner.tick(clock.t)
    assert state(runner, cid) == "running"
    wait_until(lambda: "b" in texts(runner, cid, "claude"))
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 1
    assert said(fake)[1] == "crossing"


@pytest.mark.parametrize("next_turn", [
    {"type": "system", "subtype": "init", "session_id": "s"},
    {"type": "assistant", "parent_tool_use_id": None, "message": {"content": [{"type": "thinking", "thinking": ""}]}},
], ids=["init", "assistant"])
def test_a_new_turn_within_the_grace_cancels_the_close(runner, fake, clock, monkeypatch, next_turn):
    """The CLI took a message that crossed `result` on the wire: its next turn's first event alone cancels the close."""
    play(fake, [{"result": "success", "text": "one"}, {"event": next_turn},
                {"wait_message": True}, {"result": "success", "text": "two"}])
    seen = []
    real = runner._on_event

    def counted(proc, event):
        real(proc, event)
        if event.get("type") == "result" or (seen and event.get("type") == next_turn["type"]):
            seen.append(event)

    monkeypatch.setattr(runner, "_on_event", counted)
    cid = runner.ask(None, "first", clock.t)
    wait_until(lambda: len(seen) == 2)
    clock.t += runner.CLOSE_GRACE_S + 1
    runner.tick(clock.t)
    assert state(runner, cid) == "running"
    runner.ask(cid, "go on", clock.t)
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 1


def test_two_replies_during_the_spawn_both_reach_claude(runner, fake, clock, monkeypatch):
    play(fake, [{"wait_message": True}, {"wait_message": True}] + GOOD)
    gate, in_popen = threading.Event(), threading.Event()
    real = agent_module.subprocess.Popen

    def gated(*args, **kw):
        in_popen.set()
        assert gate.wait(10)
        return real(*args, **kw)

    monkeypatch.setattr(agent_module.subprocess, "Popen", gated)
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    first = threading.Thread(target=runner.ask, args=(cid, "one", clock.t))
    first.start()
    assert in_popen.wait(10)
    assert state(runner, cid) == "running"
    runner.ask(cid, "two", clock.t)
    runner.ask(cid, "three", clock.t)
    gate.set()
    first.join(10)
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 1
    got = said(fake)
    assert got[0].endswith("one") and got[1:] == ["two", "three"]


def test_background_task_keeps_stdin_open_until_its_result(runner, fake, clock):
    play(fake, [{"background": {"id": "bg1", "description": "wait", "seconds": 0.5, "then_result": "FINISHED"}}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].tasks)
    wait_until(lambda: runner._procs[cid].result is not None)
    clock.t += runner.CLOSE_GRACE_S + 1
    runner.tick(clock.t)
    assert state(runner, cid) == "running"
    wait_until(lambda: "FINISHED" in texts(runner, cid, "claude"))
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok"
    assert len(fake.spawns()) == 1


def test_a_background_task_with_no_turn_after_it_still_closes(runner, fake, clock):
    play(fake, [{"background": {"id": "bg1", "description": "wait", "seconds": 0.2}}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].result is not None and not runner._procs[cid].tasks)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok"


def test_failure_is_an_agent_line_and_nothing_retries(runner, fake, clock):
    play(fake, [{"stderr": "some noise\nnot logged in"}, {"exit": 1}])
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: state(runner, cid) == "idle")
    assert texts(runner, cid, "agent") == ["started", "not logged in"]
    assert row(runner, cid)["agent_last"] == "failed"
    assert len(fake.spawns()) == 1


def test_failure_with_no_words_says_how_it_ended(runner, fake, clock):
    play(fake, [{"exit": 7}])
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: state(runner, cid) == "idle")
    assert "7" in texts(runner, cid, "agent")[-1]
    assert row(runner, cid)["agent_last"] == "failed"


def test_error_result_shows_claudes_words(runner, fake, clock):
    play(fake, [{"result": "error_during_execution", "text": "bad"}])
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert texts(runner, cid, "agent")[-1] == "bad"
    assert row(runner, cid)["agent_last"] == "failed"
    assert len(fake.spawns()) == 1


def test_a_flagged_success_shows_its_result_text(runner, fake, clock):
    play(fake, [{"result": "success", "is_error": True, "text": "Invalid API key"}])
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert texts(runner, cid, "agent")[-1] == "Invalid API key"
    assert row(runner, cid)["agent_last"] == "failed"


def test_a_crash_in_a_later_turn_is_not_the_earlier_good_result(runner, fake, clock):
    play(fake, [{"result": "success", "text": "one"}, {"wait_user": True}, {"stderr": "it broke"}, {"exit": 1}])
    cid = runner.ask(None, "first", clock.t)
    wait_until(lambda: runner._procs[cid].result is not None)
    runner.ask(cid, "second", clock.t)
    wait_until(lambda: state(runner, cid) == "idle")
    assert row(runner, cid)["agent_last"] == "failed"
    assert texts(runner, cid, "agent")[-1] == "it broke"


def test_a_spawn_that_cant_start_is_a_failure_line(runner, fake, clock, monkeypatch):
    def broken(*args, **kw):
        raise OSError("no such thing")

    monkeypatch.setattr(agent_module.subprocess, "Popen", broken)
    cid = runner.ask(None, "go", clock.t)
    assert state(runner, cid) == "idle"
    assert "no such thing" in texts(runner, cid, "agent")[-1]
    assert row(runner, cid)["agent_last"] == "failed"
    assert not runner.status_part()["running"]


def test_missing_session_starts_a_new_one_with_the_evidence_again(runner, fake, clock):
    play(fake, GOOD, [], [{"text": "fresh"}] + GOOD)
    cid = runner.cases.open_note("the disk is odd", now=clock.t, host="hub")
    runner.ask(cid, "one", clock.t)
    settle(runner, clock, cid)
    old = row(runner, cid)["agent_session"]
    fake.forget_sessions()
    runner.ask(cid, "two", clock.t)
    wait_until(lambda: "fresh" in texts(runner, cid, "claude"))
    settle(runner, clock, cid)
    spawns = fake.spawns()
    assert len(spawns) == 3
    assert flag(spawns[1]["argv"], "--resume") == old
    new = flag(spawns[2]["argv"], "--session-id")
    assert new != old and row(runner, cid)["agent_session"] == new
    message = said(fake, 2)[0]
    assert "the disk is odd" in message
    assert message.endswith("two") and NO_WORDS not in message    # the user's reply, not the no-words instruction
    assert row(runner, cid)["agent_last"] == "ok"
    assert not any(MISSING in text for text in texts(runner, cid, "agent"))


def test_a_reply_to_a_missing_session_is_not_lost(runner, fake, clock, monkeypatch):
    """Words that reached a --resume that then failed go on to the new session."""
    play(fake, GOOD, [], GOOD)
    cid = runner.ask(None, "one", clock.t)
    settle(runner, clock, cid)
    fake.forget_sessions()
    gate, in_popen = threading.Event(), threading.Event()
    real = agent_module.subprocess.Popen

    def gated(*args, **kw):
        in_popen.set()
        gate.wait(10)
        return real(*args, **kw)

    monkeypatch.setattr(agent_module.subprocess, "Popen", gated)
    first = threading.Thread(target=runner.ask, args=(cid, "two", clock.t))
    first.start()
    assert in_popen.wait(10)
    runner.ask(cid, "three", clock.t)
    monkeypatch.setattr(agent_module.subprocess, "Popen", real)
    gate.set()
    first.join(10)
    wait_until(lambda: len(fake.spawns()) == 3)
    settle(runner, clock, cid)
    assert said(fake, 2)[0].endswith("two\n\nthree")


def test_the_words_no_conversation_from_claude_never_start_a_new_session(runner, fake, clock):
    """The phrase counts only as what a failed --resume prints before any init: a turn can't say it into a new session."""
    play(fake, GOOD, [{"result": "error_during_execution", "text": MISSING + ": x"}])
    cid = runner.ask(None, "one", clock.t)
    settle(runner, clock, cid)
    runner.ask(cid, "two", clock.t)
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 2
    assert row(runner, cid)["agent_last"] == "failed"


def test_the_real_chaff_changes_nothing(runner, fake, clock):
    play(fake, [{"event": {"type": "user", "parent_tool_use_id": None,
                           "message": {"content": [{"type": "text", "text": "[Request interrupted]"}]}}},
                {"partial": "only"},
                {"tool": "Bash", "input": {"command": "ls"}, "output": "x"},
                {"wait_message": True}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: lines(runner, cid, "claude-tool"))
    assert texts(runner, cid, "agent") == ["started"]
    assert not lines(runner, cid, "claude")
    assert state(runner, cid) == "running"
    assert runner.view(row(runner, cid))["live"] == {"text": "only", "tool": None}
    runner.ask(cid, "go on", clock.t)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok"


def test_closed_case_can_be_asked_and_stays_closed(runner, fake, clock):
    play(fake, [{"text": "still here"}] + GOOD)
    cid = runner.cases.open_ask("an old question", clock.t)
    runner.cases.dismiss(cid, clock.t)
    closed = row(runner, cid)["closed"]
    assert closed is not None
    runner.ask(cid, "one more thing", clock.t)
    settle(runner, clock, cid)
    assert texts(runner, cid, "claude") == ["still here"]
    assert row(runner, cid)["closed"] == closed


def test_garbage_on_stdout_never_stops_the_reader(runner, fake, clock):
    play(fake, [{"noise": "not json at all"}, {"raw_hex": "ff0a"}, {"noise": "[1, 2]"}, {"noise": "\"text\""},
                {"event": {"type": "something-new", "x": {"y": 1}}},
                {"event": {"type": "assistant", "message": "not a dict"}},
                {"event": {"type": "assistant", "message": {"content": ["not a block", {"type": "text", "text": 5}]}}},
                {"event": {"type": "user", "message": {"content": [{"type": "tool_result", "content": {"odd": 1}}]}}},
                {"event": {"type": "stream_event", "event": {"type": "content_block_delta", "delta": "odd"}}},
                {"event": {"type": ["a", "list"]}},
                {"event": {"type": "system", "subtype": "background_tasks_changed", "tasks": "odd"}},
                {"huge": 9 << 20},
                {"text": "still reading"}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert texts(runner, cid, "claude") == ["still reading"]
    dropped = [t for t in texts(runner, cid, "agent") if "8 MiB" in t]
    assert len(dropped) == 1
    assert row(runner, cid)["agent_last"] == "ok"


def test_verdict_in_closing_is_held_and_resumes_at_exit(runner, fake, clock):
    play(fake, closing_run(), GOOD)
    cid = runner.ask(None, "one", clock.t)
    in_closing(runner, clock, cid)
    runner.tell(cid, "your tool was approved", clock.t)
    assert json.loads(row(runner, cid)["agent_held"]) == {"text": "your tool was approved", "typed": False,
                                                          "at": clock.t}
    settle(runner, clock, cid)
    never_overlap(fake)
    spawns = fake.spawns()
    assert len(spawns) == 2
    assert "--resume" in spawns[1]["argv"]
    assert flag(spawns[1]["argv"], "--permission-mode") == "default"
    assert said(fake, 1) == ["your tool was approved"]
    assert not texts(runner, cid, "you")[1:]


def test_two_messages_in_closing_both_reach_claude(runner, fake, clock):
    play(fake, closing_run(), GOOD)
    cid = runner.ask(None, "one", clock.t)
    in_closing(runner, clock, cid)
    at = clock.t
    runner.ask(cid, "typed reply", at)
    runner.tell(cid, "a verdict", at + 5)
    assert json.loads(row(runner, cid)["agent_held"]) == {"text": "typed reply\n\na verdict", "typed": True, "at": at}
    settle(runner, clock, cid)
    never_overlap(fake)
    assert len(fake.spawns()) == 2
    assert said(fake, 1) == ["typed reply\n\na verdict"]
    assert flag(fake.spawns()[1]["argv"], "--permission-mode") == "auto"


def test_tell_on_a_quiet_case_is_a_strict_spawn_with_its_own_words(runner, fake, clock):
    play(fake, GOOD)
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.tell(cid, "your tool was rejected", clock.t)
    settle(runner, clock, cid)
    assert said(fake)[0].endswith("your tool was rejected")
    assert not lines(runner, cid, "you")


def test_tell_mid_turn_goes_to_stdin(runner, fake, clock):
    play(fake, [{"wait_message": True}] + GOOD)
    cid = runner.ask(None, "one", clock.t)
    runner.tell(cid, "a verdict", clock.t)
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 1
    assert said(fake)[1] == "a verdict"
    assert texts(runner, cid, "you") == ["one"]


def test_tell_while_limited_or_queued_is_held(runner, fake, clock):
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    for want in ("limited", "queued"):
        runner.store.update_case(cid, agent_state=want, agent_held=None)
        runner.tell(cid, "a verdict", clock.t)
        assert state(runner, cid) == want
        assert json.loads(row(runner, cid)["agent_held"])["text"] == "a verdict"
    assert not fake.spawns()


def test_look_is_a_no_op_on_a_live_or_queued_turn(runner, fake, clock):
    play(fake, [{"wait_message": True}] + GOOD)
    cid = runner.ask(None, "one", clock.t)
    runner.look(cid, clock.t)
    runner.ask(cid, "two", clock.t)
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 1
    assert said(fake) == [said(fake)[0], "two"]
    other = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.store.update_case(other, agent_state="queued")
    runner.look(other, clock.t)
    assert len(fake.spawns()) == 1 and state(runner, other) == "queued"


def test_ask_with_no_words_is_refused_and_starts_nothing(runner, fake, clock):
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    with pytest.raises(ValueError):
        runner.ask(cid, "   ", clock.t)
    with pytest.raises(ValueError):
        runner.ask(None, "", clock.t)
    assert not fake.spawns() and not lines(runner, cid, "you")


def test_ask_on_no_such_case_is_a_lookup_error(runner, fake, clock):
    for call in (lambda: runner.ask(9999, "hi", clock.t), lambda: runner.look(9999, clock.t),
                 lambda: runner.tell(9999, "hi", clock.t)):
        with pytest.raises(LookupError):
            call()
    assert not fake.spawns()


def test_typed_words_reset_continued(runner, fake, clock):
    play(fake, GOOD)
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.store.update_case(cid, agent_continued=1)
    runner.ask(cid, "hello", clock.t)
    assert row(runner, cid)["agent_continued"] == 0
    settle(runner, clock, cid)


def test_a_state_left_by_an_old_process_doesnt_swallow_a_message(runner, fake, clock):
    """A row says running but nothing is alive (the daemon stopped): the message starts a process."""
    play(fake, GOOD)
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.store.update_case(cid, agent_state="running")
    runner.ask(cid, "hello", clock.t)
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 1


def test_view_says_whether_the_agent_is_on_and_why(runner, fake, clock, tmp_path):
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    view = runner.view(row(runner, cid))
    assert view["enabled"] is True and view["why"] == ""
    assert view["state"] == "" and view["session"] == "" and view["resume_cmd"] == ""
    assert view["prompts"] == [] and view["live"] is None
    assert view["limit"] is None and view["limit_text"] == "" and view["resume_at"] is None and view["last"] == ""
    assert runner.cases.detail(cid, clock.t)["agent"]["enabled"] is True
    assert (runner.status_part()["enabled"], runner.status_part()["why"]) == (True, "")
    runner.config.agent.command = ""
    off = runner.view(row(runner, cid))
    assert off["enabled"] is False and off["why"] == runner.off_reason() != ""
    assert (runner.status_part()["enabled"], runner.status_part()["why"]) == (False, off["why"])


def test_runner_lock_is_a_leaf(runner, fake, clock, monkeypatch):
    play(fake, [{"text": "one"}, {"tool": "Bash", "input": {"command": "ls"}, "output": "x"},
                {"wait_message": True}] + GOOD + [{"sleep": 0.3}], GOOD)
    calls = []

    def free_of_lock(owner, name):
        real = getattr(owner, name)

        def wrapped(*args, **kw):
            calls.append((name, runner._lock._is_owned()))
            return real(*args, **kw)
        monkeypatch.setattr(owner, name, wrapped)

    free_of_lock(agent_module.subprocess, "Popen")
    free_of_lock(runner, "_write")
    for name in ("add_agent_line", "open_ask", "evidence_for"):
        free_of_lock(runner.cases, name)
    cid = runner.ask(None, "hello", clock.t)
    wait_until(lambda: lines(runner, cid, "claude-tool"))
    runner.ask(cid, "more", clock.t)
    settle(runner, clock, cid, "closing")
    runner.ask(cid, "held", clock.t)
    settle(runner, clock, cid)
    assert {name for name, _ in calls} == {"Popen", "_write", "add_agent_line", "open_ask", "evidence_for"}
    assert not any(owned for _, owned in calls), [c for c in calls if c[1]]


@pytest.mark.parametrize("make,word", [
    (lambda tmp_path: "", "command"),
    (lambda tmp_path: "bin/claude", "absolute"),
    (lambda tmp_path: str(tmp_path / "not-there"), "executable"),
])
def test_no_command_means_off_with_a_reason(tmp_path, clock, make, word):
    r = make_runner(tmp_path, make(tmp_path), clock)
    reason = r.off_reason()
    assert word in reason
    cid = r.cases.open_note("a note", now=clock.t, host="hub")
    for call in (lambda: r.ask(None, "hi", clock.t), lambda: r.ask(cid, "hi", clock.t), lambda: r.look(cid, clock.t),
                 lambda: r.tell(cid, "hi", clock.t)):
        with pytest.raises(AgentOff) as e:
            call()
        assert str(e.value) == reason
    assert len(r.store.cases()) == 1 and not lines(r, cid, "you")
    r.close()
    r.store.close()


def test_a_file_that_isnt_executable_is_off(tmp_path, clock):
    plain = tmp_path / "plain"
    plain.write_text("#!/bin/sh\n")
    plain.chmod(stat.S_IRUSR | stat.S_IWUSR)
    r = make_runner(tmp_path, str(plain), clock)
    assert "executable" in r.off_reason()
    r.store.close()


def test_a_rules_error_means_off_with_its_text(tmp_path, fake, clock):
    r = make_runner(tmp_path, fake.path, clock, settings=str(tmp_path / "no-such.json"))
    assert "no-such.json" in r.off_reason()
    with pytest.raises(AgentOff):
        r.ask(None, "hi", clock.t)
    r.store.close()


def test_status_part_lists_running_cases(runner, fake, clock):
    play(fake, [{"wait_message": True}] + GOOD, [{"wait_message": True}] + GOOD)
    assert runner.status_part() == {"enabled": True, "why": "", "running": [], "prompts": [], "limit": None,
                                    "limit_text": ""}
    one = runner.ask(None, "one", clock.t)
    two = runner.ask(None, "two", clock.t)
    assert runner.status_part()["running"] == sorted([one, two])
    runner.ask(one, "go", clock.t)
    settle(runner, clock, one)
    assert runner.status_part()["running"] == [two]
    runner.ask(two, "go", clock.t)
    settle(runner, clock, two)
    assert runner.status_part()["running"] == []


def test_resume_cmd_is_built_once_with_its_folder(tmp_path, fake, clock):
    folder = tmp_path / "work folder"
    r = make_runner(tmp_path, fake.path, clock, cwd=str(folder))
    play(fake, GOOD)
    cid = r.ask(None, "go", clock.t)
    settle(r, clock, cid)
    session = row(r, cid)["agent_session"]
    assert r.view(row(r, cid))["resume_cmd"] == "cd %s && claude --resume %s" % (shlex.quote(str(folder)), session)
    assert folder.is_dir()
    assert fake.spawns()[0]["cwd"] == str(folder)
    r.close()
    r.store.close()


def test_close_ends_live_processes_and_writes_nothing_after(tmp_path, fake, clock):
    r = make_runner(tmp_path, fake.path, clock)
    play(fake, [{"text": "one"}, {"wait_message": True}] + GOOD)
    cid = r.ask(None, "go", clock.t)
    wait_until(lambda: lines(r, cid, "claude"))
    pid = r._procs[cid].popen.pid
    r.close()
    before = lines(r, cid)
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)
    assert lines(r, cid) == before
    assert state(r, cid) == "running"
    r.store.close()


def test_reader_lines_use_the_runner_clock(runner, fake, clock):
    play(fake, [{"text": "x"}] + GOOD)
    at = clock.t
    cid = runner.ask(None, "go", at)
    wait_until(lambda: lines(runner, cid, "claude"))
    assert lines(runner, cid, "claude")[0]["ts"] >= at
    settle(runner, clock, cid)


def test_detail_carries_the_view(runner, fake, clock):
    cid = runner.cases.open_ask("go", clock.t)
    detail = runner.cases.detail(cid, clock.t)
    assert detail["agent"] == runner.view(row(runner, cid))


def test_detail_has_no_agent_without_a_runner(tmp_path, clock):
    config = make_config(tmp_path, "")
    config.db.parent.mkdir(parents=True, exist_ok=True)
    store = Store(config.db)
    book = CaseBook(store, config, load_hosts(HOSTS_TOML), clock=clock)
    cid = book.open_ask("go", clock.t)
    assert book.detail(cid, clock.t)["agent"] is None
    store.close()


def test_engine_has_the_runner_and_status_says_so(tmp_path, clock):
    from hkcore.engine import Engine
    config = make_config(tmp_path, "")
    config.db.parent.mkdir(parents=True, exist_ok=True)
    store = Store(config.db)
    engine = Engine(store, config, load_hosts(HOSTS_TOML), {}, clock=clock)
    assert engine.cases.agent is engine.agent
    part = engine.status(clock.t)["agent"]
    assert part["enabled"] is False and part["why"] and part["running"] == []
    engine.close()
    store.close()


def test_off_limits_entry_that_makes_no_rule_gets_a_start_line():
    class Host:
        def __init__(self, name, off_limits):
            self.name, self.off_limits = name, off_limits

    hosts = [Host("web1", ["/", "/srv/data", "*"]), Host("vm1", ["/srv"])]
    got = agentrules.skipped_off_limits_lines(hosts)
    assert len(got) == 2
    assert all(line.startswith("off-limits: web1: ") for line in got)
    assert "'/'" in got[0] and "'*'" in got[1]
    assert not agentrules.skipped_off_limits_lines(hosts[1:])

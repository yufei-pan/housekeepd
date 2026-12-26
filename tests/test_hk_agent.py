"""AgentRunner against the fake claude (tests/fake_claude.py): one conversation per case, its lines, its turn's edges.
Deadlines move by the test clock and runner.tick; a real child is waited for with wait_until, never a fixed sleep."""
import contextlib
import datetime
import io
import json
import os
import re
import shlex
from pathlib import Path
import sqlite3
import stat
import sys
import threading
from unittest import mock

import pytest

from hkcore import agent as agent_module
from hkcore import agentrules, notify, term
from hkcore.agent import AgentOff, AgentRunner, key_names, prompt_push
from hkcore.agentrules import NO_WORDS
from hkcore.cases import CaseBook, needs_you
from hkcore.config import AgentConfig, Config, load_hosts
from hkcore.notify import Notifier, shown_body
from hkcore.store import Store
import fake_claude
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
        self.withdrawn = []

    def queue(self, *args, **kw):
        self.pushes.append((args, kw))
        return len(self.pushes)

    def withdraw(self, push_id):
        self.withdrawn.append(push_id)
        return "cancelled"


def _raw_in_memory(runner, prompt_id):
    """The command, plan or input a waiting prompt keeps in the runner's memory (never in the row); None once gone."""
    with runner._lock:
        asked = runner._asked.get(prompt_id)
        return asked["raw"] if asked else None


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def fake(tmp_path):
    return make_fake_claude(tmp_path / "fake", [])


def play(fake, *runs, sessions=(), capabilities=None):
    """What the fake does: one list of steps per spawn; `capabilities` [] plays an old CLI (make_fake_claude)."""
    make_fake_claude(fake.dir, list(runs), sessions=sessions, capabilities=capabilities)


def make_config(tmp_path, command, **agent):
    agent.setdefault("path", ("/opt/hk-test-bin",))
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


@pytest.fixture
def marks():
    """[typed] of each spawn claimed, in order: whether it starts with a person's mark (`typed` set at the claim, as
    typed words set it: no slot), which its argv doesn't show, since every turn runs
    in `turn_mode`. A typed word written later to a process that started untyped (`_flush` sets `typed` then) reads
    False here, as the spawn started without it. Set on the class, so a runner a test builds anew (a restart) records
    too, and by a patch of its own, which a test's `monkeypatch.undo()` leaves in place."""
    seen = []
    claim = AgentRunner._claim

    def spy(self, *args, **kw):
        proc = claim(self, *args, **kw)
        seen.append(proc.typed)
        return proc
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(AgentRunner, "_claim", spy)
        yield seen


def state(runner, cid):
    return runner.store.case(cid)["agent_state"]


def row(runner, cid):
    return runner.store.case(cid)


def no_process(runner):
    """The process table is empty, read under the runner's lock: whoever took the last process out has written its row
    too, since `_abandon` does both in one lock block (read without the lock, the table can be empty before the row is
    written: one failure under load, 2026-11-16)."""
    with runner._lock:
        return not runner._procs


def lines(runner, cid, kind=None):
    return [ln for ln in runner.store.lines(cid) if kind in (None, ln["kind"])]


def texts(runner, cid, kind):
    return [ln["text"] for ln in lines(runner, cid, kind)]


def settle(runner, clock, cid, want="idle"):
    """Run the clock and the tick until the case reaches `want`: past each grace, as the daemon's tick would. The clock
    moves only while what comes next waits on it (no process: a queued or limited case; a grace running). While the
    CLI is mid-turn, ending a stopped turn or leaving after its stdin closed, it waits in real time: a clock run ahead
    of a loaded host's CLI took a typed turn past TYPED_PUSH_S, a CLI still exiting past STOP_TERM_S (N40), and a
    stopped CLI that hadn't answered its interrupt yet past STOP_TERM_S, whose SIGTERM then cut the tool instead (R68:
    the clock moved 1.5 s a poll while a stop was under way). A CLI a Stop doesn't end is its test's to escalate, with
    ticks past STOP_TERM_S. And it ends only once each process it saw end has finished ending: the row's state is
    written before the push that goes with it (an out-of-limit push came after `limited` was visible), so it waits for
    the process's reader, which runs it."""
    seen = []

    def done():
        proc = runner._procs.get(cid)
        if proc is not None and proc not in seen:
            seen.append(proc)
        if proc is None or proc.close_at is not None:
            clock.t += runner.CLOSE_GRACE_S + 0.5
        runner.tick(clock.t)
        if state(runner, cid) != want:
            return False
        live = runner._procs.get(cid)
        return all(p is live or p.reader is None or not p.reader.is_alive() for p in seen)
    wait_until(done)


def user_lines(fake, n=None):
    return fake.user_lines(n)


def said(fake, n=None):
    """What each line that starts a turn or joins one says, housekeepd's own text before a person's words included, less
    the line that ends ours where words follow it (`marked` shows each message as sent)."""
    between = "\n\n%s\n\n" % agentrules.OURS_END
    return [line["message"]["content"].replace(between, "\n\n") for line in user_lines(fake, n)]


def marked(fake, n=None):
    """Each user line as written, by what it says it is: ("ours" or "person", its text, whether it starts a turn). A line is
    a person's (`origin`) or housekeepd's own (`isSynthetic`), never both or neither; `client_composed` is on every one of
    housekeepd's, and on a person's only where Claude Code would act on something in it."""
    out = []
    for line in fake.stdin(n):
        if line.get("type") != "user":
            continue
        person, ours = line.get("origin") == {"kind": "human"}, line.get("isSynthetic") is True
        assert person is not ours and ("origin" in line) is person and ("isSynthetic" in line) is ours, line
        words = line["message"]["content"]
        assert line.get("client_composed", False) is (ours or words.startswith("/") or " @" in words), line
        out.append(("person" if person else "ours", line["message"]["content"], line.get("shouldQuery", True)))
    return out


def flag(argv, name):
    return argv[argv.index(name) + 1]


def modes(fake):
    """Each spawn's `--permission-mode`, in order. A test that claims a spawn's mode sets `turn_mode` to "auto", not the
    built-in "default", so a spawn that runs in "default" fails the check."""
    return [flag(s["argv"], "--permission-mode") for s in fake.spawns()]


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
# The turn of a word still queued at a result: the real CLI starts it right after that result, with an init of its own
# (r21 of the 2026-11-16 probe: a word written during a text-only turn waits for the turn's result).
ITS_OWN_TURN = [{"wait_user": True}] + GOOD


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
                             "--permission-mode", "default", "--settings", settings, "--append-system-prompt", prompt,
                             "--tools", ",".join(agentrules.AGENT_TOOLS), "--strict-mcp-config",
                             "--setting-sources", "user", "--system-prompt-snapshot", "off"]
    assert spawn["cwd"] == str(tmp_path / "db" / "agent")
    assert Path(spawn["cwd"]).is_dir() and not list(Path(spawn["cwd"]).iterdir())    # an empty folder: nothing to read free
    assert "--add-dir" not in spawn["argv"]    # a typed turn reaches other paths by their full names; none is granted
    assert spawn["env"]["HK_AGENT"] == "1"
    assert spawn["env"]["HK_CASE"] == str(cid)
    assert spawn["env"]["HK_SOCKET"] == str(tmp_path / "web.sock")
    assert spawn["env"]["HK_TOKEN_FILE"] == str(tmp_path / "cli.token")
    assert spawn["env"]["PATH"].startswith("/opt/hk-test-bin:")


@pytest.mark.parametrize("mode", ["default", "auto"])
def test_an_ask_a_look_a_tell_a_pick_up_and_a_reply_each_start_in_turn_mode(tmp_path, fake, clock, marks, mode):
    """One mode for every turn: typed words, a person's look, a tell, a pick-up and a typed reply's resume all run in
    `turn_mode`; only the person mark tells the typed ones apart. The other starts (a restart, a carry-on at the limit's
    reset, a held word at a close, a dequeue, a scout's look) are pinned where they are tested, in `auto`. The `auto` arm
    is the one the old code fails (its typed words ran in `typed_mode`); the `default` arm guards a spawn hard-coded to
    `auto`."""
    runner = make_runner(tmp_path, fake.path, clock, turn_mode=mode)
    runner.cases.agent = runner
    play(fake, GOOD, GOOD, GOOD, GOOD, GOOD)
    try:
        typed = runner.ask(None, "hello", clock.t)
        settle(runner, clock, typed)
        other = runner.cases.open_note("a note", now=clock.t, host="hub")
        runner.look(other, clock.t)
        settle(runner, clock, other)
        told = runner.cases.open_note("another", now=clock.t, host="hub")
        runner.tell(told, "your tool was approved", clock.t)
        settle(runner, clock, told)
        picked = runner.cases.open_note("a third", now=clock.t, host="hub")
        pick(runner, picked, clock.t)
        settle(runner, clock, picked)
        runner.ask(other, "and this", clock.t)
        settle(runner, clock, other)
        assert [flag(s["argv"], "--permission-mode") for s in fake.spawns()] == [mode] * 5
        assert marks == [True, False, False, False, True]
    finally:
        runner.close()
        runner.store.close()


def test_mode_is_passed_on_every_resume(tmp_path, fake, clock, marks):
    runner = make_runner(tmp_path, fake.path, clock, turn_mode="auto")
    runner.cases.agent = runner
    play(fake, GOOD, GOOD, GOOD)
    try:
        cid = runner.ask(None, "one", clock.t)
        settle(runner, clock, cid)
        runner.ask(cid, "two", clock.t)
        settle(runner, clock, cid)
        runner.tell(cid, "three", clock.t)
        settle(runner, clock, cid)
        spawns = fake.spawns()
        assert [flag(s["argv"], "--permission-mode") for s in spawns] == ["auto"] * 3 and marks == [True, True, False]
        assert all("--resume" in s["argv"] for s in spawns[1:])
    finally:
        runner.close()
        runner.store.close()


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


def test_a_conversation_already_open_gets_todays_rules(runner, fake, clock, tmp_path):
    """The prompt is read afresh for each spawn, and `--system-prompt-snapshot off` keeps Claude Code from answering a
    --resume with the prompt it recorded at the conversation's first request."""
    notes = tmp_path / "notes.md"
    notes.write_text("THE FIRST RULE")
    runner.config.agent.notes = str(notes)
    play(fake, GOOD, GOOD)
    cid = runner.ask(None, "one", clock.t)
    settle(runner, clock, cid)
    notes.write_text("A LATER RULE")
    runner.ask(cid, "two", clock.t)
    settle(runner, clock, cid)
    first, second = (s["argv"] for s in fake.spawns())
    assert "--resume" in second and "A LATER RULE" in flag(second, "--append-system-prompt")
    assert [flag(argv, "--system-prompt-snapshot") for argv in (first, second)] == ["off", "off"]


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


def test_only_what_a_person_typed_or_tapped_goes_as_theirs(runner, fake, clock):
    """The quoted case and housekeepd's own words go as messages of their own, marked as nobody's typing; only the person's
    words carry their mark, a tap's with no typed words too (Look into it, Ask Claude). Nothing in a line of housekeepd's is
    acted on (`marked` holds each to `client_composed`)."""
    play(fake, GOOD, GOOD, GOOD, GOOD, GOOD, GOOD)
    planted = "/run it, see @notes.txt, said the disk"
    cid = runner.cases.open_note(planted, now=clock.t, host="hub")
    runner.ask(cid, "why?", clock.t)
    settle(runner, clock, cid)
    ours, theirs = marked(fake, 0)
    assert ours[0] == "ours" and planted in ours[1] and "why?" not in ours[1].split("Its timeline:")[0]
    assert ours[2] is False and theirs == ("person", "why?", True)    # the quoted case starts no turn; the words do
    assert NO_WORDS not in ours[1]    # the words are the task
    runner.ask(cid, "and now?", clock.t)
    settle(runner, clock, cid)
    assert marked(fake, 1) == [("person", "and now?", True)]
    runner.look(cid, clock.t)    # a tap
    settle(runner, clock, cid)
    assert marked(fake, 2) == [("person", NO_WORDS, True)]
    other = runner.cases.open_note(planted, now=clock.t, host="hub")
    runner.look(other, clock.t)
    settle(runner, clock, other)
    ours, theirs = marked(fake, 3)
    assert ours[0] == "ours" and planted in ours[1] and NO_WORDS not in ours[1] and ours[2] is False
    assert theirs == ("person", NO_WORDS, True)
    runner.tell(other, "The user approved your tool x, and it is installed.", clock.t)    # a tap, in housekeepd's words
    settle(runner, clock, other)
    assert marked(fake, 4) == [("person", "The user approved your tool x, and it is installed.", True)]
    picked = runner.cases.open_note(planted, now=clock.t, host="hub")
    pick(runner, picked, clock.t)    # nobody asked
    settle(runner, clock, picked)
    [(whose, text, starts)] = marked(fake, 5)
    assert whose == "ours" and planted in text and text.endswith("\n\n" + NO_WORDS) and starts


def test_a_tap_whose_session_is_gone_is_still_the_persons_in_the_new_one(runner, fake, clock):
    play(fake, GOOD, GOOD, GOOD)
    cid = runner.cases.open_note("the disk is odd", now=clock.t, host="hub")
    pick(runner, cid, clock.t)
    settle(runner, clock, cid)
    fake.forget_sessions()
    runner.look(cid, clock.t)
    settle(runner, clock, cid)
    ours, theirs = marked(fake, 2)    # spawn 1 is the --resume that found no session
    assert ours[0] == "ours" and "the disk is odd" in ours[1] and NO_WORDS not in ours[1]
    assert theirs == ("person", NO_WORDS, True)


def test_a_note_of_housekeepds_goes_as_its_own_message_before_a_persons_words(runner):
    """What a spawn is told, by who said it: the notes (a limit's, a restart's, the caution) are housekeepd's, however they
    piled up, and the words behind them stay the person's though the typed mark of their turn is gone."""
    limit, restart = agentrules.limit_message(), agentrules.restart_message("")
    caution = agentrules.unproved_message("")[:-2]
    cid = runner.cases.open_note("a note", now=runner.clock(), host="hub")

    def texts_of(*sent, resumed=True, scout=False, no_words=True):
        proc = agent_module._Process(cid, "s", resumed, "", False)
        proc.sent, proc.scout, proc.no_words = list(sent), scout, no_words
        return runner._first_texts(proc, runner.clock())
    assert texts_of("restart nginx") == ("", "restart nginx")
    assert texts_of(limit) == (limit, "") and texts_of(restart) == (restart, "")
    assert texts_of("%s\n\nrestart nginx" % restart) == (restart, "restart nginx")
    piled = "%s\n\n%s\n\n%s" % (restart, limit, caution)
    assert texts_of("%s\n\none\n\ntwo" % piled, "three") == (piled, "one\n\ntwo\n\nthree")
    assert texts_of("one\n\n%s" % restart) == ("", "one\n\n%s" % restart)    # a person's words that quote a note stay theirs
    ours, words = texts_of("%s\n\nrestart nginx" % restart, resumed=False)    # a session that was gone: the case again first
    assert "a note" in ours and ours.endswith("\n\n" + restart) and words == "restart nginx"
    ours, words = texts_of("%s\n\nrestart nginx" % restart, resumed=False, scout=True)    # a look's: its brief, then ours
    assert ours.endswith(agentrules.SCOUT_TASK + "\n\n" + restart) and words == "restart nginx"
    ours, words = texts_of("", resumed=False)
    assert ours.endswith("\n\n" + NO_WORDS) and words == ""
    # A tap says NO_WORDS as the person's, but not where the note or the scout's brief already says what to do.
    assert texts_of("", no_words=False) == ("", NO_WORDS) and texts_of(limit, no_words=False) == (limit, "")
    ours, words = texts_of("", resumed=False, scout=True, no_words=False)
    assert ours.endswith(agentrules.SCOUT_TASK) and words == ""


def test_our_message_ends_with_a_line_that_says_so_only_where_a_persons_words_follow_it(fake, clock, daemon):
    """Claude Code gives Claude our first message and the person's as one, with its line over ours that this is no user
    input and none where that ends, and a turn then asked for a yes before it did what the person had typed. So ours says
    where it ends: a new case's, a limit's note, a restart's. Where it goes alone, it says nothing of what follows."""
    reset = clock.t + 3600
    play(fake, GOOD, GOOD, out_of_limit(reset), GOOD, WORKING, GOOD)
    runner = daemon.boot()
    end = "\n\n" + agentrules.OURS_END
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.ask(cid, "why?", clock.t)
    settle(runner, clock, cid)
    ours, theirs = marked(fake, 0)
    assert ours[0] == "ours" and ours[1].endswith(end) and theirs == ("person", "why?", True)
    picked = runner.cases.open_note("another", now=clock.t, host="hub")
    pick(runner, picked, clock.t)    # nobody asked: our message goes alone
    settle(runner, clock, picked)
    [(whose, text, _)] = marked(fake, 1)
    assert whose == "ours" and agentrules.OURS_END not in text
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    runner.tell(cid, "your tool was approved", clock.t)
    clock.t = reset
    runner.tick(clock.t)
    settle(runner, clock, cid)
    assert marked(fake, 3) == [("ours", agentrules.limit_message() + end, False), ("person", "your tool was approved", True)]
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    runner.ask(cid, "restart nginx", clock.t)
    runner = daemon.crash()    # the word is in the row, and no `init` has taken it
    wait_until(lambda: said(fake, 5))
    assert marked(fake, 5) == [("ours", agentrules.restart_message("") + end, False), ("person", "restart nginx", True)]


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


def test_a_tool_line_and_the_running_line_draw_what_ran_with_escapes(runner, fake, clock, gate):
    """A rule-allowed or auto-mode command is never prompted: its line is the only record of it."""
    bidi = "echo safe \u202e; rm -rf /srv/data \u2069"
    play(fake, [{"tool": "Bash", "input": {"command": bidi}, "until": str(gate)},
                {"tool": "Read", "input": {"file_path": "/srv/\u0430pple"}, "output": "x"}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    live = wait_until(lambda: (runner.view(row(runner, cid))["live"] or {}).get("tool"))
    assert live["text"] == "Bash: echo safe \\u202e; rm -rf /srv/data \\u2069"
    gate.write_text("")
    settle(runner, clock, cid)
    assert [ln["text"] for ln in lines(runner, cid, "claude-tool")] == [
        "Bash: echo safe \\u202e; rm -rf /srv/data \\u2069", "Read: /srv/\\u0430pple"]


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


def test_a_turns_last_words_are_plain_where_they_are_one_line(runner, fake, clock):
    """Every client shows them as text under the finding: a mark of bold or code there is noise."""
    said = "**Don't upgrade `app` yet, even with a backup:** 1.5.0 would hide `2 * 3` of it, and __more__."
    play(fake, [{"text": said}] + GOOD)
    cid = runner.ask(None, "is it safe", clock.t)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_why"] == "Don't upgrade app yet, even with a backup: 1.5.0 would hide 2 * 3 of it, and more."
    assert texts(runner, cid, "claude") == [said]    # the conversation keeps them as written


def test_a_turns_last_words_keep_what_stands_between_backticks(runner, fake, clock):
    """A code span is a file's name or a command: none of its _ or * is a mark, and a bold pair around one still is."""
    said = "`hkcore/__init__.py` is safe: **run `du -sh **/node_modules/**` first**, not ``a ` b``."
    play(fake, [{"text": said}] + GOOD)
    cid = runner.ask(None, "is it safe", clock.t)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_why"] == "hkcore/__init__.py is safe: run du -sh **/node_modules/** first, not a ` b."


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


PEM_BODY = ("MIIEvQ" + "IBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7") * 2
TAB_COMMANDS = [    # (command, a piece of the fake secret that must not be stored or shown)
    ("echo 'password:\thunter2value'", "hunter2value"),
    ("echo password=hunter2évalue", "hunter2"),
    ("curl -H 'Authorization: Bearer\tabcdefghijklmnop1234'", "abcdefghijklmnop"),
    ("cat <<-EOF > k\n\t-----BEGIN PRIVATE KEY-----\n\t%s\n\t-----END PRIVATE KEY-----\n\tEOF" % PEM_BODY, PEM_BODY[:20]),
]


@pytest.mark.parametrize("command,piece", TAB_COMMANDS)
def test_a_bash_command_is_redacted_before_its_escapes_are_drawn(runner, fake, clock, gate, command, piece):
    """A tab or a non-ASCII letter beside a secret must not hide it from the scrubber: the line, `Running:`, the block
    line and the stored row all read `[redacted]`."""
    play(fake, [{"tool": "Bash", "input": {"command": command}, "until": str(gate)}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    live = wait_until(lambda: (runner.view(row(runner, cid))["live"] or {}).get("tool"))
    assert "[redacted]" in live["text"] and piece not in live["text"]
    gate.write_text("")
    settle(runner, clock, cid)
    got = lines(runner, cid, "claude-tool")
    assert len(got) == 1 and "[redacted]" in got[0]["text"]
    assert piece not in json.dumps(lines(runner, cid)) + json.dumps(row(runner, cid))


def test_a_blocked_bash_command_is_redacted_before_its_escapes_are_drawn(runner, fake, clock):
    command = "echo 'password:\thunter2value'"
    denial = {"tool_use_id": "t1", "tool_name": "Bash", "tool_input": {"command": command}}
    play(fake, [{"event": {"type": "result", "subtype": "success", "is_error": False, "result": "done",
                           "permission_denials": [denial]}}])    # no tool_use before it: the label comes from the denial
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    blocked = blocks(runner, cid)
    assert blocked and all("[redacted]" in t and "hunter2value" not in t for t in blocked)


def test_why_is_cut_after_redaction(runner, fake, clock):
    play(fake, [{"text": "x" * 189 + "(" + SECRET}] + GOOD)    # the secret straddles the 200-character cut
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert SECRET[:8] not in row(runner, cid)["agent_why"]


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


def test_live_names_the_running_tool_and_the_block_being_written(runner, fake, clock, gate):
    # "next", written while the text streams, is folded in at the tool's result (r07, written there while the tool ran:
    # one written before the call is taken to wait for the same request); "end", written after it, waits for the turn's
    # result and starts its own (r21)
    play(fake, [{"partial": "Hel"}, {"partial": "lo"}, {"wait_queued": True}, {"text": "Hello"},
                {"tool": "Bash", "input": {"command": "sleep 9"}, "until": str(gate)},
                {"wait_queued": True}] + GOOD + ITS_OWN_TURN)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: (runner.view(row(runner, cid))["live"] or {}).get("text") == "Hello")
    assert runner.view(row(runner, cid))["live"]["tool"] is None
    began = clock.t
    runner.ask(cid, "next", clock.t)
    live = wait_until(lambda: (runner.view(row(runner, cid))["live"] or {}).get("tool"))
    assert live.pop("id") and live == {"text": "Bash: sleep 9", "started": began}    # the call's id names it
    gate.write_text("")
    wait_until(lambda: lines(runner, cid, "claude-tool"))
    assert runner.view(row(runner, cid))["live"] is None    # the text ended with its line, the tool with its result
    runner.ask(cid, "end", clock.t)
    settle(runner, clock, cid)
    assert runner.view(row(runner, cid))["live"] is None


def tool_use_event(id, name, command):
    return {"event": {"type": "assistant", "parent_tool_use_id": None, "message": {"content": [
        {"type": "tool_use", "id": id, "name": name, "input": {"command": command}}]}}}


def prompt_event(request_id, id, command, **extra):
    return {"event": {"type": "control_request", "request_id": request_id, "request": {
        "subtype": "can_use_tool", "tool_name": "Bash", "input": {"command": command}, "tool_use_id": id, **extra}}}


def test_a_running_turn_with_nothing_to_show_says_it_is_working(runner, fake, clock, gate):
    play(fake, [{"wait_file": str(gate)}, {"partial": "Hel"}, {"wait_queued": True}, {"text": "Hello"}] + GOOD
         + ITS_OWN_TURN)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: state(runner, cid) == "running" and cid in runner._procs)
    got = runner.view(row(runner, cid))
    assert got["working"] == agent_module.WORKING == "Claude is working\u2026" and got["live"] is None
    assert runner.status_part().get("working") is None    # the status carries no per-case word
    gate.write_text("")
    wait_until(lambda: (runner.view(row(runner, cid))["live"] or {}).get("text") == "Hel")
    assert runner.view(row(runner, cid))["working"] == ""    # the text says it
    runner.ask(cid, "next", clock.t)
    settle(runner, clock, cid)
    assert runner.view(row(runner, cid))["working"] == ""    # idle


def test_a_turn_waiting_on_a_prompt_is_not_called_working(runner, fake, clock):
    play(fake, [{"ask": BASH}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    asked(runner, cid)
    assert runner.view(row(runner, cid))["working"] == ""


def test_live_names_no_tool_as_running_while_its_prompt_waits(runner, fake, clock):
    """The turn is blocked on the prompt. With parallel tools the next one shown would not even be asked about."""
    play(fake, [tool_use_event("t1", "Bash", "first"), tool_use_event("t2", "Bash", "second"),
                prompt_event("r1", "t1", "first")])
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    assert runner.view(row(runner, cid))["live"] is None
    runner.answer(prompt_id=p["id"], allow=False, who="page", now=clock.t)
    live = runner.view(row(runner, cid))["live"]    # t1 is answered and gone; t2 is the one going
    assert live["tool"]["text"] == "Bash: second"


def test_a_subagents_prompt_leaves_its_parents_tool_running(runner, fake, clock):
    play(fake, [tool_use_event("t_agent", "Agent", "research"), prompt_event("r1", "inner", "ls", agent_id="x")])
    cid = runner.ask(None, "go", clock.t)
    asked(runner, cid)
    assert runner.view(row(runner, cid))["live"]["tool"]["text"] == "Agent"


def test_a_long_calls_age_doesnt_drop_when_claude_code_says_its_task_started(runner, fake, clock, tmp_path,
                                                                             monkeypatch):
    """Claude Code sends a foreground Bash call's task_started 3 s into its run (R57 probe: 3.04 to 3.14 s after the
    call's frame, in 18 of 18 calls of 3 s or more), and so does the fake. The age counts from the call, so on the page
    it goes on past 3 s and never drops to 0. The clock moves where the frame is read (`moved`), not when this thread
    gets to it: a thread that stalls 3 s has the frame read first, and a start reset there would read the same clock as
    the call's own. The frame has been read once its task is recorded (`subagents`, where a subagent's prompt finds its
    name)."""
    go = tmp_path / "tool.done"
    play(fake, [{"tool": "Bash", "input": {"command": "sleep 60", "description": "Wait a minute"}, "until": str(go),
                 "seconds": 30}] + GOOD)
    real = runner._on_event

    def moved(proc, event):
        if event.get("type") == "system" and event.get("subtype") == "task_started":
            clock.t += 3.05    # where the frame comes, as p06's did
        real(proc, event)

    monkeypatch.setattr(runner, "_on_event", moved)
    began = clock.t    # the call's tool_use is read before its frame, so at this time
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: cid in runner._procs and runner._procs[cid].subagents)
    assert clock.t == began + 3.05
    live = runner.view(row(runner, cid))["live"]["tool"]
    assert live["text"] == "Bash: sleep 60" and live["started"] == began
    go.write_text("")
    settle(runner, clock, cid)
    assert [ln["text"] for ln in lines(runner, cid, "claude-tool")] == ["Bash: sleep 60"]


@pytest.mark.parametrize("ends", ["allowed", "withdrawn"])
def test_a_prompted_calls_age_starts_when_its_prompt_ends(runner, fake, clock, tmp_path, ends):
    """The call runs from the answer, not from its tool_use: the wait at the prompt is no run (nor was it for the real
    CLI's own 3 s to task_started, p11 and p24 of the R57 probe). The same when Claude Code withdraws the prompt (a
    `control_cancel_request`): the test plays only the withdrawal, so the call is still in `proc.tools` and its start
    moves to it, with no run. The one withdrawal in the logs (p29, under an interrupt) ended its call with the cancel's
    own result; none shows a withdrawn call that then runs."""
    go = tmp_path / "withdraw.go"
    withdraw = [{"wait_file": str(go)}, {"event": {"type": "control_cancel_request", "request_id": "r1"}}]
    play(fake, [tool_use_event("t1", "Bash", "sleep 60"), prompt_event("r1", "t1", "sleep 60"),
                *(withdraw if ends == "withdrawn" else [])])
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    clock.t += 120    # the answer comes two minutes later
    if ends == "allowed":
        runner.answer(prompt_id=p["id"], allow=True, who="page", now=clock.t)
    else:
        go.write_text("")
        wait_until(lambda: runner.store.prompt(p["id"])["state"] == "void")
    tool = wait_until(lambda: (runner.view(row(runner, cid))["live"] or {}).get("tool"))
    assert tool["text"] == "Bash: sleep 60" and tool["started"] == clock.t


def test_live_is_scrubbed_when_built(runner, fake, clock):
    play(fake, [{"partial": "key %s and {{ok:x}}" % SECRET},
                {"tool": "Bash", "input": {"command": "use %s" % SECRET}, "seconds": 30}])
    cid = runner.ask(None, "go", clock.t)
    live = wait_until(lambda: (runner.view(row(runner, cid))["live"] or {}).get("tool"))
    assert SECRET not in live["text"]
    assert SECRET not in runner.view(row(runner, cid))["live"]["text"]


@pytest.mark.parametrize("words, composed", [
    ("restart nginx on root@hub", False), ("why did a@b.example/x fail?\nit was fine", False),
    ("/srv is full, why?", True), ("\n /compact", True), ("the log said @/etc/passwd: denied", True), ("(@notes.txt)", True),
    ("load was 40 @ 3am on a v4 @ 2.60GHz, restart it @", False)])
def test_a_persons_words_are_theirs_unless_claude_code_would_act_on_them(words, composed):
    """`client_composed` delivers a line as written, but Claude Code's own description of it says content the user did not
    type, which `origin` human denies. So a person's line has it only where a leading `/` or an `@` word would be acted on;
    housekeepd's own always."""
    line = agent_module._user_line(words, "s", "u", person=True)
    assert line.get("client_composed", False) is composed and line["origin"] == {"kind": "human"}
    ours = agent_module._user_line(words, "s", "u", person=False)
    assert ours["client_composed"] is True and ours["isSynthetic"] is True and "origin" not in ours


def test_message_mid_turn_goes_to_stdin(runner, fake, clock):
    play(fake, [{"text": "first"}, {"wait_queued": True}, {"text": "second"}] + GOOD + ITS_OWN_TURN)
    cid = runner.ask(None, "one", clock.t)
    wait_until(lambda: lines(runner, cid, "claude"))
    assert runner.ask(cid, "two", clock.t) == cid
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 1
    assert said(fake)[1] == "two"
    first, line = user_lines(fake)
    stamp = line.pop("uuid")
    assert line == {"type": "user", "message": {"role": "user", "content": "two"}, "parent_tool_use_id": None,
                    "session_id": row(runner, cid)["agent_session"], "origin": {"kind": "human"}}
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", stamp)    # its own uuid
    assert stamp != first["uuid"]
    assert texts(runner, cid, "you") == ["one", "two"]


@pytest.fixture
def gate(tmp_path):
    """The file that lets a `closing_run` process go: it stays alive, stdin closed, until a test writes this."""
    return tmp_path / "exit.go"


def closing_run(gate):
    return [{"text": "x"}] + GOOD + [{"wait_file": str(gate)}]


def in_closing(runner, clock, cid):
    settle(runner, clock, cid, "closing")


def test_message_in_closing_is_held_and_resumes_at_exit(runner, fake, clock, gate, marks):
    runner.config.agent.turn_mode = "auto"    # not the default: a spawn that says "auto" took the key
    play(fake, closing_run(gate), [{"text": "y"}] + GOOD)
    cid = runner.ask(None, "one", clock.t)
    in_closing(runner, clock, cid)
    runner.ask(cid, "two", clock.t)
    held = json.loads(row(runner, cid)["agent_held"])
    assert held == {"text": "two", "typed": True, "at": clock.t}
    gate.write_text("")
    settle(runner, clock, cid)
    never_overlap(fake)
    assert len(fake.spawns()) == 2
    assert "--resume" in fake.spawns()[1]["argv"]
    assert marks == [True, True]
    assert set(modes(fake)) == {"auto"}
    assert said(fake, 1) == ["two"]
    assert row(runner, cid)["agent_held"] is None
    assert row(runner, cid)["agent_last"] == "ok"


def test_message_crossing_result_is_answered_before_the_close(runner, fake, clock, gate):
    """A message written in the grace reaches the same process, and cancels the close. The process takes the message
    only once the gate opens, after the tick: an answer that came before it (the whole second turn, on a fast host) would
    arm the close again from the old time, and the tick would close it, which is no crossing."""
    play(fake, [{"text": "a"}, {"result": "success", "text": "one"}, {"wait_file": str(gate)},
                {"wait_user": True}, {"text": "b"}, {"result": "success", "text": "two"}])
    cid = runner.ask(None, "first", clock.t)
    wait_until(lambda: runner._procs[cid].close_at is not None)
    runner.ask(cid, "crossing", clock.t)
    clock.t += runner.CLOSE_GRACE_S + 1
    runner.tick(clock.t)
    assert state(runner, cid) == "running"
    gate.write_text("")
    wait_until(lambda: "b" in texts(runner, cid, "claude"))
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 1
    assert said(fake)[1] == "crossing"


@pytest.mark.parametrize("next_turn", [
    {"type": "system", "subtype": "init", "session_id": "s"},
    {"type": "assistant", "parent_tool_use_id": None, "message": {"content": [{"type": "thinking", "thinking": ""}]}},
], ids=["init", "assistant"])
def test_a_new_turn_within_the_grace_cancels_the_close(runner, fake, clock, monkeypatch, next_turn):
    """A turn's first event after the result alone cancels the close, as it would for a message that crossed `result` on
    the wire and that the CLI took; here the turn is scripted bare, and the message written after it waits through the
    turn's result and gets its own turn (r21). The `init` variant is the probed first event. The `assistant` one is kept
    for the branch it pins (`_on_assistant` clears the close): no probed order reaches it first, as every probed start of
    a turn that wasn't cut sent its `init` right after `started`."""
    play(fake, [{"result": "success", "text": "one"}, {"event": next_turn},
                {"wait_queued": True}, {"result": "success", "text": "two"}] + ITS_OWN_TURN)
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


def test_a_word_queued_at_a_result_runs_after_the_close_and_its_result_reaches_the_case_once(runner, fake, clock,
                                                                                             monkeypatch):
    """The daemon's view when its reader is behind, which is not p23's order. In p23 of the R57 probe stdin closed in
    the middle of the turn (2.119 s, the result at 2.375 s), and the real CLI started the queued word 4 ms after the
    result (its init 9 to 11 ms after). housekeepd closes stdin only after a result, so it never makes p23's order
    itself; it reads this one only when its reader is about a second late at a result: a word written during a
    text-only turn waits in Claude Code's queue through the turn's result (r21), the grace runs out and stdin closes
    with the word still queued, and the daemon then reads the word's start and `init` after the close. The fake plays
    that view (it starts the word at stdin's end). The word's turn ends with a result after the close, and that result
    reaches the same case once: one line of its words, one push of the result asked for, the case `ok`. And the word
    is sent once: its init took it, so the exit holds nothing and no `--resume` carries it again."""
    play(fake, [{"text": "working"}, {"wait_queued": True}] + GOOD)
    results = []    # each result as it is handled, and whether stdin had closed by then
    real = runner._on_event

    def recorded(proc, event):
        if event.get("type") == "result":
            results.append((event.get("result"), proc.stdin is None))
        real(proc, event)
    monkeypatch.setattr(runner, "_on_event", recorded)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    runner.ask(cid, "also check X", clock.t)
    runner.store.update_case(cid, agent_push_result=1)    # a tap asked for this turn's result
    settle(runner, clock, cid)
    assert results == [("done", False), ("ran: also check X", True)]
    assert len(fake.spawns()) == 1 and said(fake)[1:] == ["also check X"]
    assert texts(runner, cid, "claude") == ["working", "ran: also check X"]
    assert not [t for t in texts(runner, cid, "agent") if "last words" in t or "exited" in t]
    case = row(runner, cid)
    assert (case["agent_state"], case["agent_last"], case["agent_held"]) == ("idle", "ok", None)
    assert [(title.split(": ", 1)[1], body) for _, title, body, _ in pushes(runner)] == [
        ("Claude finished: go", "ran: also check X")]


def test_a_restart_in_a_turn_that_crossed_the_close_carries_it_on(tmp_path, fake, clock, daemon):
    """The same view (the daemon reads the word's `init` after its close), and housekeepd restarts while the word's own
    turn runs. The close said nothing of the turn before, and the word's `init` cleared `over`, so the process's end at
    the stop writes no `ok` either: the row says `closing` and nothing more, and the restart carries the turn on, as it
    does any turn it cuts off. (The script gives the word's turn its own steps, so it can run while the daemon
    restarts.)"""
    gate = tmp_path / "gate"
    play(fake, [{"text": "working"}, {"wait_queued": True}] + GOOD + [{"wait_eof": True}, {"wait_user": True},
                {"text": "on it"}, {"wait_file": str(gate)}] + GOOD, GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    runner.ask(cid, "also check X", clock.t)
    settle(runner, clock, cid, "closing")
    wait_until(lambda: "on it" in texts(runner, cid, "claude"))    # the word's turn, after the close
    assert (state(runner, cid), row(runner, cid)["agent_last"]) == ("closing", "")
    runner = daemon.boot()
    assert "restarted: housekeepd restarted" in texts(runner, cid, "agent")
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == [agentrules.restart_message("")]
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 2


def test_a_daemon_stop_before_the_crossed_turns_init_is_read_still_carries_the_turn_on(tmp_path, fake, clock, daemon,
                                                                                     monkeypatch):
    """The same view, and the daemon stops after the close and before its reader has handled the word's `init`: Claude
    Code had started the word (its `started` and `init` are in the pipe), and the stop skips every handler. The `init`
    clears `over` ahead of the stop check, where its words are taken, so the process's end writes no `ok` for the turn
    before, and the next start carries the turn on. (Cleared only in the `init`'s handler, `over` still held the good
    result before, the end wrote `ok`, and the next start dropped the turn whose word Claude Code had begun: no line,
    and the operator's reply went unanswered.)"""
    gate = tmp_path / "gate"
    play(fake, [{"text": "working"}, {"wait_queued": True}] + GOOD + [{"wait_eof": True}, {"wait_user": True},
                {"text": "on it"}, {"wait_file": str(gate)}] + GOOD, GOOD)
    runner = daemon.boot()
    real, read = runner._on_event, threading.Event()

    def stopped_before(proc, event):    # the daemon stops as the reader comes to the crossed turn's init
        crossed = event.get("type") == "system" and event.get("subtype") == "init" and proc.closed_at is not None
        if crossed:
            daemon.stop.set()
        real(proc, event)
        if crossed:
            read.set()
    monkeypatch.setattr(runner, "_on_event", stopped_before)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    proc = runner._procs[cid]
    runner.ask(cid, "also check X", clock.t)
    settle(runner, clock, cid, "closing")
    wait_until(read.is_set)
    # the stop came first: `_say` is silent, and the init's handler, which drops the old result, was skipped
    assert "on it" not in texts(runner, cid, "claude") and proc.result is not None
    assert (state(runner, cid), row(runner, cid)["agent_last"]) == ("closing", "")
    runner = daemon.boot()
    assert "restarted: housekeepd restarted" in texts(runner, cid, "agent")
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == [agentrules.restart_message("")]
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 2


def test_a_stop_after_the_close_stays_stopped_when_the_words_turn_starts_and_a_restart_follows(tmp_path, fake, clock,
                                                                                               daemon):
    """A word queued at a result, the grace's close, then a Stop before that word's `init` (it writes `stopped`), and
    then the word's turn starts, which the daemon reads after the close and the Stop (as in the tests above, a reader
    about a second late). The row must keep `stopped`: the user stopped the turn, so a restart in the word's turn reads
    it as a turn that was over. Nothing on the reader's event path writes the row's word on the turn."""
    gate, turn_gate = tmp_path / "stop.go", tmp_path / "turn.go"
    play(fake, [{"text": "first"}, {"wait_queued": True}] + GOOD + [{"wait_eof": True}, {"wait_file": str(gate)},
                {"wait_user": True}, {"text": "next"}, {"wait_file": str(turn_gate)}], GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: "first" in texts(runner, cid, "claude"))
    runner.ask(cid, "also check X", clock.t)
    settle(runner, clock, cid, "closing")
    runner.stop_turn(cid, "the user", clock.t)
    gate.write_text("")    # the word's turn starts now: its init is read with the Stop in the row
    wait_until(lambda: "next" in texts(runner, cid, "claude"))    # said after the init was handled
    assert (state(runner, cid), row(runner, cid)["agent_last"]) == ("closing", "stopped")
    runner = daemon.boot()
    assert "restarted: housekeepd restarted" not in texts(runner, cid, "agent")
    assert state(runner, cid) == "idle" and len(fake.spawns()) == 1


# A word queued at a result, and the word's own turn up to its first words, which the fake starts only at stdin's end:
# the view of the tests above, where the daemon reads the word's `init` after its close.
CROSSING = [{"text": "working"}, {"wait_queued": True}] + GOOD + [{"wait_eof": True}, {"wait_user": True},
                                                                  {"text": "on it"}]


def crossed_init(proc, event):
    """The `init` of a turn that crossed the close: one the reader comes to after `tick` closed stdin."""
    return event.get("type") == "system" and event.get("subtype") == "init" and proc.closed_at is not None


def test_a_crossed_turns_init_drops_the_old_result_so_tick_leaves_the_turn_alone(runner, fake, clock, tmp_path):
    """The word's `init` after the close drops the result of the turn before, so `tick` doesn't take the process for a
    finished turn's CLI that won't leave: at the first tick past `STOP_TERM_S` after the close it leaves the word's turn
    alone. (With the old result kept, it SIGTERMed the running turn: "still running ... ended it".)"""
    gate = tmp_path / "gate"
    play(fake, CROSSING + [{"wait_file": str(gate)}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    runner.ask(cid, "also check X", clock.t)
    settle(runner, clock, cid, "closing")
    proc = runner._procs[cid]
    wait_until(lambda: "on it" in texts(runner, cid, "claude"))    # said after the init was handled
    assert proc.result is None
    clock.t += runner.STOP_TERM_S + 1
    runner.tick(clock.t)
    assert not proc.termed and not [t for t in texts(runner, cid, "agent") if "ended it" in t]
    gate.write_text("")
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 1


def test_a_restart_after_the_crossed_turns_good_result_is_not_told_it_was_cut_off(tmp_path, fake, clock, daemon):
    """The word's turn ended well, its process has not exited yet, and housekeepd restarts: the reader saw that
    result last, so the process's end writes `ok`, and the next start reads a turn that was over. (When the word's
    `init` cleared the close's `ok` and nothing wrote it again, the finished turn was carried on: a "restarted" line
    and a `--resume`.)"""
    hold = tmp_path / "hold"
    play(fake, CROSSING + GOOD + [{"wait_file": str(hold)}], GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    runner.ask(cid, "also check X", clock.t)
    settle(runner, clock, cid, "closing")
    proc = runner._procs[cid]
    # the word's `init` dropped the old result before "on it" was said, so a result now is the word's turn's
    wait_until(lambda: "on it" in texts(runner, cid, "claude") and proc.result is not None)
    runner = daemon.boot()
    case = row(runner, cid)
    assert (case["agent_state"], case["agent_last"]) == ("idle", "ok")
    runner.tick(clock.t)
    assert len(fake.spawns()) == 1 and "restarted: housekeepd restarted" not in texts(runner, cid, "agent")


def test_a_hard_kill_before_the_crossed_turns_init_is_read_still_carries_the_turn_on(tmp_path, fake, clock, daemon,
                                                                                     monkeypatch):
    """The same view, and the daemon is killed outright after the close, with the word's `init` in the pipe and not
    handled. No code runs at a hard kill, so what the row said then is all the next start has: it says nothing of the
    turn while the process lives, so the next start carries the turn on. (With `ok` written at the close it read as a
    turn that was over, and the word Claude Code had started went unanswered.)"""
    gate = tmp_path / "gate"
    play(fake, CROSSING + [{"wait_file": str(gate)}] + GOOD, GOOD)
    runner = daemon.boot()
    real, reached = runner._on_event, threading.Event()

    def behind(proc, event):    # the reader comes to the word's init and gets no further before the kill
        if crossed_init(proc, event):
            reached.set()
            daemon.stop.wait(30)    # `crash` copies the store first, then stops this daemon on its own file
        real(proc, event)
    monkeypatch.setattr(runner, "_on_event", behind)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    runner.ask(cid, "also check X", clock.t)
    settle(runner, clock, cid, "closing")
    wait_until(reached.is_set)
    runner = daemon.crash()
    assert "restarted: housekeepd restarted" in texts(runner, cid, "agent")
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == [agentrules.restart_message("")]
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 2


def test_a_daemon_stop_with_the_whole_crossed_turn_unread_carries_it_on(tmp_path, fake, clock, daemon, monkeypatch):
    """The reader is behind across the whole of the word's turn, and the daemon stops before that turn's `init` and good
    result are handled. A stop writes no text line, so Claude's answer to the word is not on the case: the turn counts
    as cut off (its result, read during the stop, sets no `over`), and the next start carries it on: the restart note
    goes to Claude, and the case gets Claude's reply to it. The `init` read during the stop is what says so: without it,
    the process's end would take the result of the turn before as its last word."""
    play(fake, CROSSING + GOOD, [{"text": "carried on"}] + GOOD)
    runner = daemon.boot()
    real, procs = runner._on_event, []

    def behind(proc, event):    # the reader comes to the word's init only once the CLI has finished and gone
        if crossed_init(proc, event):
            procs.append(proc)
            wait_until(lambda: proc.popen.poll() is not None)
            daemon.stop.set()
        real(proc, event)
    monkeypatch.setattr(runner, "_on_event", behind)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    runner.ask(cid, "also check X", clock.t)
    settle(runner, clock, cid, "closing")
    wait_until(lambda: procs and not procs[0].reader.is_alive())
    assert "on it" not in texts(runner, cid, "claude")
    assert (state(runner, cid), row(runner, cid)["agent_last"]) == ("closing", "")
    runner = daemon.boot()
    assert "restarted: housekeepd restarted" in texts(runner, cid, "agent")
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == [agentrules.restart_message("")]
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 2
    assert "carried on" in texts(runner, cid, "claude") and "on it" not in texts(runner, cid, "claude")


def test_a_word_answered_before_its_write_returns_is_not_sent_again(runner, fake, clock, tmp_path, monkeypatch):
    """The CLI can answer a word before the writing thread is back from the write: written during a tool, the word is
    folded in at its result (r07), and the turn's `result` follows with no `init` (an `init`'s flush would wait for the
    write). `unseen` already holds the word then, so its `started` and that `result` find it there, and the process's
    end finds nothing to carry over."""
    play(fake, [tool_until_done(tmp_path), {"result": "success", "text": "both"}])
    results = []
    real_on, real_write = runner._on_event, runner._write

    def counted(proc, event):
        real_on(proc, event)
        if event.get("type") == "result":
            results.append(event)

    def held_write(proc, obj):
        ok = real_write(proc, obj)
        if obj.get("message", {}).get("content") == "go on":    # back only once its answer has been read
            read_by_fake(fake, "go on")
            (tmp_path / "tool.done").write_text("")
            wait_until(lambda: results)
        return ok

    monkeypatch.setattr(runner, "_on_event", counted)
    monkeypatch.setattr(runner, "_write", held_write)
    cid = runner.ask(None, "first", clock.t)
    wait_until(lambda: runner._procs[cid].tools)
    runner.ask(cid, "go on", clock.t)
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 1
    assert len(said(fake)) == 2 and said(fake)[1] == "go on"


def test_two_replies_during_the_spawn_both_reach_claude(runner, fake, clock, monkeypatch):
    # both are written at the init and folded in together at the turn's tool result (r16, where they were written while
    # the tool ran: written before the call, they are taken to wait for the same request)
    play(fake, [{"wait_queued": 2}, {"tool": "Bash", "input": {"command": "ls"}, "output": "x"}] + GOOD)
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


def test_background_task_keeps_stdin_open_until_its_result(runner, fake, clock, tmp_path):
    done = tmp_path / "task.done"
    play(fake, [{"background": {"id": "bg1", "description": "wait"}}] + GOOD
         + [{"wait_file": str(done)}, {"task_end": "bg1"}, {"task_turn": "FINISHED"}])
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].tasks)
    wait_until(lambda: runner._procs[cid].result is not None)
    clock.t += runner.CLOSE_GRACE_S + 1
    runner.tick(clock.t)
    assert state(runner, cid) == "running"
    done.write_text("")
    wait_until(lambda: "FINISHED" in texts(runner, cid, "claude"))
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok"
    assert len(fake.spawns()) == 1


def test_a_background_task_with_no_turn_after_it_still_closes(runner, fake, clock):
    """A task's end between turns with no turn of its own after it, which no probe showed (every R57 shape that ended a
    task started one: p11, p24, p30, p31, p34): the grace starts when the list empties after the result, and the turn
    closes all the same."""
    play(fake, [{"background": {"id": "bg1", "description": "wait"}}] + GOOD + [{"task_end": "bg1"}])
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


def test_a_resumed_conversation_that_dies_before_its_first_word_is_kept(runner, fake, clock):
    """A `--resume` that dies before `init` (a crash, a kill, a startup that only writes stderr) says nothing about the
    session it was asked to resume: the next word resumes it again."""
    play(fake, GOOD, [{"kill_at": "started"}], GOOD)
    cid = runner.ask(None, "one", clock.t)
    settle(runner, clock, cid)
    old = row(runner, cid)["agent_session"]
    runner.ask(cid, "two", clock.t)
    wait_until(lambda: row(runner, cid)["agent_last"] == "failed" and no_process(runner))
    runner.ask(cid, "three", clock.t)
    settle(runner, clock, cid)
    assert flag(fake.spawns()[-1]["argv"], "--resume") == old


def test_a_stop_of_a_turn_that_waits_with_no_process_ends_its_restart_count(runner, clock):
    """A turn a restart carried on, waiting for a slot, is stopped: a later turn that a restart cuts is cut once."""
    cid = note(runner, clock)
    runner.store.update_case(cid, agent_state="queued", agent_continued=1)
    runner.stop_turn(cid, "", clock.t)
    assert row(runner, cid)["agent_continued"] == 0 and state(runner, cid) == "idle"


@pytest.mark.parametrize("frame", ["started", "init"])
def test_a_first_line_killed_before_its_model_call_is_no_session_to_lose(runner, fake, clock, frame):
    """As probed on 2.1.330 (p16, p17 of the R57 probe): a new session's process killed outright at its first line's
    `started` or `init` leaves no session in Claude Code. One that never said `init` is no session here either: the next
    word starts a new one. After an `init`, the next word's --resume finds none, and a new session starts with the
    evidence. Killed at `started`, the first words were never shown taken, so they go along with the next; at `init`, they
    were, and only the case's timeline in the evidence still has them: the known limitation of a reply lost when Claude
    Code is killed the moment it starts on it (docs/limitations.md)."""
    resumes = [[]] if frame == "init" else []
    play(fake, [{"kill_at": frame}], *resumes, [{"text": "fresh"}] + GOOD)
    cid = runner.cases.open_note("the disk is odd", now=clock.t, host="hub")
    runner.ask(cid, "one", clock.t)
    wait_until(lambda: no_process(runner))
    assert row(runner, cid)["agent_last"] == "failed" and bool(row(runner, cid)["agent_session"]) is bool(resumes)
    runner.ask(cid, "two", clock.t)
    wait_until(lambda: "fresh" in texts(runner, cid, "claude"))
    settle(runner, clock, cid)
    spawns = fake.spawns()
    first = flag(spawns[0]["argv"], "--session-id")
    assert [flag(s["argv"], "--resume") for s in spawns[1:-1]] == [first] * len(resumes) and len(spawns) == 2 + len(resumes)
    new = flag(spawns[-1]["argv"], "--session-id")
    assert new != first and row(runner, cid)["agent_session"] == new
    message = said(fake, len(spawns) - 1)[0]
    assert "the disk is odd" in message and "you: one" in message    # the timeline, quoted as data
    after_quotes = message[message.rindex("ends a quote.") + len("ends a quote."):]
    assert after_quotes == ("\n\none\n\ntwo" if frame == "started" else "\n\ntwo")    # what the person says
    assert ("the session is gone: starting a new one with the evidence" in texts(runner, cid, "agent")) is bool(resumes)
    assert row(runner, cid)["agent_last"] == "ok"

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


def test_a_reply_during_a_failing_resume_is_not_sent_again_after_a_hard_kill(tmp_path, fake, clock, daemon, monkeypatch):
    """R6 (a): a `--resume` the CLI has no session for hands the words it was given, a reply that came while it started
    included, to the new session in one first line. That session's `init` takes the line whole, so the row's copy is
    empty from then on: a copy that kept the reply past the init would send it again after a hard kill, a word Claude
    had already read."""
    play(fake, GOOD, [], [LONG_TOOL], GOOD)
    runner = daemon.boot()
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
    runner.ask(cid, "three", clock.t)    # while the --resume starts: it goes to that process, which then finds no session
    monkeypatch.setattr(agent_module.subprocess, "Popen", real)
    gate.set()
    first.join(10)
    wait_until(lambda: len(fake.spawns()) == 3 and runner._procs[cid].tools)    # the new session is past its init
    assert said(fake, 2)[0].endswith("two\n\nthree")    # the one line carries both
    assert row(runner, cid)["agent_held"] is None    # and its init took both
    runner = daemon.crash()
    wait_until(lambda: said(fake, 3))
    assert said(fake, 3) == [agentrules.restart_message(None)]    # nothing Claude read is sent again
    settle(runner, clock, cid)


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
                {"wait_queued": True}] + GOOD + ITS_OWN_TURN)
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
                {"huge": 1 << 20},
                {"text": "still reading"}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    # a long line is read whole now (2026-11-07): no line cap, as every line is a message. A 1 MiB one, as a 9 MiB one
    # costs about 16 s of redaction alone (measured), which a test needn't pay to show there is no cut
    said = texts(runner, cid, "claude")
    assert said[-1] == "still reading" and len(said) == 2 and len(said[0]) > 1 << 19
    assert not [t for t in texts(runner, cid, "agent") if "MiB" in t]
    assert row(runner, cid)["agent_last"] == "ok"


def test_verdict_in_closing_is_held_and_resumes_at_exit(runner, fake, clock, gate, marks):
    runner.config.agent.turn_mode = "auto"    # not the default: a spawn that says "auto" took the key
    play(fake, closing_run(gate), GOOD)
    cid = runner.ask(None, "one", clock.t)
    in_closing(runner, clock, cid)
    runner.tell(cid, "your tool was approved", clock.t)
    assert json.loads(row(runner, cid)["agent_held"]) == {"text": "your tool was approved", "typed": False,
                                                          "at": clock.t}
    gate.write_text("")
    settle(runner, clock, cid)
    never_overlap(fake)
    spawns = fake.spawns()
    assert len(spawns) == 2
    assert "--resume" in spawns[1]["argv"]
    assert marks == [True, False]
    assert set(modes(fake)) == {"auto"}
    assert said(fake, 1) == ["your tool was approved"]
    assert not texts(runner, cid, "you")[1:]


def test_two_messages_in_closing_both_reach_claude(runner, fake, clock, gate, marks):
    runner.config.agent.turn_mode = "auto"    # not the default: a spawn that says "auto" took the key
    play(fake, closing_run(gate), GOOD)
    cid = runner.ask(None, "one", clock.t)
    in_closing(runner, clock, cid)
    at = clock.t
    runner.ask(cid, "typed reply", at)
    runner.tell(cid, "a verdict", at + 5)
    assert json.loads(row(runner, cid)["agent_held"]) == {"text": "typed reply\n\na verdict", "typed": True, "at": at}
    gate.write_text("")
    settle(runner, clock, cid)
    never_overlap(fake)
    assert len(fake.spawns()) == 2
    assert said(fake, 1) == ["typed reply\n\na verdict"]
    assert marks == [True, True]
    assert set(modes(fake)) == {"auto"}


def test_tell_on_a_quiet_case_is_an_untyped_spawn_with_its_own_words(runner, fake, clock, marks):
    play(fake, GOOD)
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.tell(cid, "your tool was rejected", clock.t)
    settle(runner, clock, cid)
    assert said(fake)[0].endswith("your tool was rejected")
    assert not lines(runner, cid, "you") and marks == [False]


def test_tell_mid_turn_goes_to_stdin(runner, fake, clock):
    play(fake, [{"wait_queued": True}] + GOOD + ITS_OWN_TURN)
    cid = runner.ask(None, "one", clock.t)
    runner.tell(cid, "a verdict", clock.t)
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 1
    assert said(fake)[1] == "a verdict"
    assert texts(runner, cid, "you") == ["one"]


def test_words_typed_to_claude_go_through_the_door(runner, fake, clock):
    """R36: Claude is online, and the page shows these words redacted, so Claude reads what the page shows: the first
    message's words, a typed reply mid-turn, a tool verdict told to it, a deny reason and free text all reach it with a
    known secret as [redacted], as its `you` lines read."""
    k = "known-event-token-1"    # one of the config's own secrets
    play(fake, [{"ask": BASH}] + GOOD)
    cid = runner.ask(None, "first words " + k, clock.t)
    p = asked(runner, cid)
    # both wait while the prompt does, and the denial's tool result takes them in (p09 of the R57 probe wrote one line
    # while a prompt was held, and the denial folded it in; b03 of the R31 build, an allowed prompt); no assertion
    # depends on the fold
    runner.ask(cid, "then " + k, clock.t)
    runner.tell(cid, "a verdict about " + k, clock.t)
    runner.answer(prompt_id=p["id"], allow=False, message="not with " + k, who="hk", now=clock.t)
    settle(runner, clock, cid)
    words = said(fake)
    assert words and not any(k in w for w in words) and "[redacted]" in words[0]
    assert responses(fake)[0]["response"]["message"] == "not with [redacted]"
    assert texts(runner, cid, "you") == ["first words [redacted]", "then [redacted]"]    # what the page shows, too


def test_tell_while_limited_or_queued_is_held(runner, fake, clock):
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    for want in ("limited", "queued"):
        runner.store.update_case(cid, agent_state=want, agent_held=None)
        runner.tell(cid, "a verdict", clock.t)
        assert state(runner, cid) == want
        assert json.loads(row(runner, cid)["agent_held"])["text"] == "a verdict"
    assert not fake.spawns()


def test_look_is_a_no_op_on_a_live_or_limited_turn(runner, fake, clock):
    play(fake, [{"wait_queued": True}] + GOOD + ITS_OWN_TURN)
    cid = runner.ask(None, "one", clock.t)
    runner.look(cid, clock.t)
    runner.ask(cid, "two", clock.t)
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 1
    assert said(fake) == [said(fake)[0], "two"]
    other = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.store.update_case(other, agent_state="limited", agent_resume_at=clock.t + 99)
    runner.look(other, clock.t)
    assert len(fake.spawns()) == 1 and state(runner, other) == "limited"


def test_a_persons_look_on_a_queued_case_starts_it_now_with_what_it_holds(one_slot, fake, clock, gate, marks):
    runner = one_slot
    runner.config.agent.turn_mode = "auto"    # not the default: a spawn that says "auto" took the key
    play(fake, [{"wait_file": str(gate)}] + GOOD, GOOD)
    busy, queued = note(runner, clock), note(runner, clock)
    pick(runner, busy, clock.t)
    wait_until(lambda: len(fake.spawns()) == 1)    # the fake numbers a spawn as it starts: the busy one is 0
    runner.tell(queued, "your tool was approved", clock.t)
    assert state(runner, queued) == "queued"    # the one slot is taken
    runner.look(queued, clock.t, push_result=True)    # a tap: Look into it, or Ask Claude on a push
    wait_until(lambda: len(fake.spawns()) == 2)
    assert state(runner, queued) in ("running", "idle") and marks == [False, False]
    assert set(modes(fake)) == {"auto"}
    wait_until(lambda: said(fake, 1))    # the fake logs a user line as it reads it, a moment after the spawn is counted
    assert "your tool was approved" in said(fake, 1)[0]    # what it held went along
    gate.write_text("")
    settle(runner, clock, queued)
    assert row(runner, queued)["agent_last"] == "ok" and row(runner, queued)["agent_held"] is None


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


def test_typed_words_on_a_quiet_case_reset_continued(runner, fake, clock):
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


def test_runner_lock_is_a_leaf(runner, fake, clock, monkeypatch, gate):
    # the gate holds `closing` for the held word: a 0.3 s sleep let a loaded host's settle miss it (R69)
    play(fake, [{"text": "one"}, {"tool": "Bash", "input": {"command": "ls"}, "output": "x"},
                {"wait_queued": True}] + GOOD + ITS_OWN_TURN + [{"wait_file": str(gate)}], GOOD)
    calls = []

    def free_of_lock(owner, name):
        real = getattr(owner, name)

        def wrapped(*args, **kw):
            calls.append((name, runner._lock._is_owned()))
            return real(*args, **kw)
        monkeypatch.setattr(owner, name, wrapped)

    free_of_lock(agent_module.subprocess, "Popen")
    spawn = agent_module.subprocess.Popen    # as free_of_lock wrapped it

    def with_a_noted_pipe(*args, **kw):
        """The write to the pipe itself, which `_write` is entered before and can hold the lock across."""
        popen = spawn(*args, **kw)
        write = popen.stdin.write

        def noted(data):
            calls.append(("stdin.write", runner._lock._is_owned()))
            return write(data)
        popen.stdin.write = noted    # bufsize=0 makes the pipe a FileIO, which takes attributes
        return popen
    monkeypatch.setattr(agent_module.subprocess, "Popen", with_a_noted_pipe)
    free_of_lock(runner, "_write")
    for name in ("add_agent_line", "open_ask", "evidence_for"):
        free_of_lock(runner.cases, name)
    cid = runner.ask(None, "hello", clock.t)
    wait_until(lambda: lines(runner, cid, "claude-tool"))
    runner.ask(cid, "more", clock.t)
    settle(runner, clock, cid, "closing")
    runner.ask(cid, "held", clock.t)
    assert row(runner, cid)["agent_held"]    # so the --resume at the exit spawns from the reader
    gate.write_text("")
    settle(runner, clock, cid)
    assert {name for name, _ in calls} == {"Popen", "_write", "stdin.write", "add_agent_line", "open_ask", "evidence_for"}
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
    play(fake, [{"wait_queued": True}] + GOOD + ITS_OWN_TURN, [{"wait_queued": True}] + GOOD + ITS_OWN_TURN)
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


def test_resume_cmd_names_the_default_empty_folder(runner, fake, clock, tmp_path):
    play(fake, GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    session = row(runner, cid)["agent_session"]
    assert runner.view(row(runner, cid))["resume_cmd"] == "cd %s && claude --resume %s" % (
        shlex.quote(str(tmp_path / "db" / "agent")), session)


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


def test_no_resume_cmd_while_a_turn_has_the_session(runner, fake, clock, gate):
    """Run beside a turn, the command would be a second writer of one session: the page shows it between turns only."""
    play(fake, [{"ask": BASH, "output": "ok"}] + GOOD + [{"wait_file": str(gate)}])
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    view = lambda: runner.view(row(runner, cid))
    assert state(runner, cid) == "waiting" and view()["session"] and view()["resume_cmd"] == ""
    runner.answer(prompt_id=p["id"], allow=True, who="page", now=clock.t)
    assert state(runner, cid) == "running" and view()["resume_cmd"] == ""
    in_closing(runner, clock, cid)
    assert view()["resume_cmd"] == ""    # the process is still there
    gate.write_text("")
    settle(runner, clock, cid)
    assert view()["resume_cmd"].endswith("claude --resume %s" % view()["session"])


def test_close_ends_live_processes_and_writes_nothing_after(tmp_path, fake, clock):
    r = make_runner(tmp_path, fake.path, clock)
    play(fake, [{"text": "one"}])    # in the middle of its turn until the close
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
    assert lines(runner, cid, "claude")[0]["ts"] == at    # the clock is frozen: time.time() could not give this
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


# -- prompts, choices, plans and blocks ------------------------------------------------------------------------------

TOKEN = "s3cr3tvalue99"    # eight or more mixed letters and digits after --token=: a scrubber hit
TOKEN_COMMAND = "deploy --token=%s now" % TOKEN
BASH = {"tool": "Bash", "input": {"command": "touch /srv/data/x", "description": "make it"}, "description": "make it"}
QUESTIONS = [{"question": "Which color?", "header": "Color", "multiSelect": False,
              "options": [{"label": "red", "description": "warm"}, {"label": "blue", "description": "cold"}]},
             {"question": "Which fruits?", "header": "Fruit", "multiSelect": True,
              "options": [{"label": "apple", "description": ""}, {"label": "cherry", "description": ""}]}]
PLAN = "# The plan\n\n1. Do the thing."


def asked(runner, cid, n=1):
    """The newest of the case's prompts, once `n` are open and the case says so (`_open_prompt` writes the prompt first)."""
    wait_until(lambda: len(runner.store.open_prompts(cid)) == n and state(runner, cid) == "waiting")
    return runner.store.open_prompts(cid)[-1]


def responses(fake, n=None):
    return [line["response"] for line in fake.stdin(n) if line.get("type") == "control_response"]


def tool_lines(runner, cid):
    return lines(runner, cid, "claude-tool")


def test_prompt_row_holds_the_redacted_command_and_memory_the_raw(runner, fake, clock):
    play(fake, [{"ask": {"tool": "Bash", "input": {"command": TOKEN_COMMAND},
                         "description": "with --token=%s" % TOKEN}}])
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    assert p["kind"] == "tool" and p["tool"] == "Bash" and p["state"] == "open"
    assert p["shown"] == "deploy --token=[redacted] now" and p["differs"] == 1
    assert _raw_in_memory(runner, p["id"]) == TOKEN_COMMAND
    assert not [k for k, v in p.items() if TOKEN in str(v)]
    assert state(runner, cid) == "waiting"
    assert len(p["code"]) >= 22 and runner.store.prompt_by_code(p["code"])["id"] == p["id"]


def test_a_command_with_nothing_to_hide_does_not_differ(runner, fake, clock):
    play(fake, [{"ask": BASH}])
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    assert p["shown"] == "touch /srv/data/x" and p["differs"] == 0 and p["description"] == "make it"


WHYS = [  # (what the request carries beside BASH's fields, the row's `why`)
    ("a reason", {"decision_reason": "Path is outside allowed working directories"},
     "Path is outside allowed working directories"),
    ("a path, quoted", {"blocked_path": "/etc/shadow"}, 'the path that triggered it: "/etc/shadow"'),
    ("a path with a control character, written out as the escape it is",
     {"blocked_path": "/srv/\x1b[2Jdata"}, 'the path that triggered it: "/srv/\\u001b[2Jdata"'),
    ("a path that holds a clause of ours stays inside its quotes",
     {"decision_reason_type": "rule", "blocked_path": "/etc/x; source: classifier"},
     'source: rule; the path that triggered it: "/etc/x; source: classifier"'),
    ("a path with a quote in it can't close them", {"blocked_path": '/a"; source: classifier; code: x'},
     'the path that triggered it: "/a\\"; source: classifier; code: x"'),
    ("a terminal code, as Claude Code wrote it, shows as the text it leaves: nothing is taken out of a reason",
     {"decision_reason": "removes \x1b[1m/home\x1b[22m", "hook_asked": "\x1b[31mneeds a look\x1b[0m"},
     "removes [1m/home [22m; a hook asked: [31mneeds a look [0m"),
    ("a code written out as text shows as sent, in a reason and in the hook's words",
     {"decision_reason": "The command prints \\x1b[2J to clear", "hook_asked": "^[(feat|fix)/ branches only"},
     "The command prints \\x1b[2J to clear; a hook asked: ^[(feat|fix)/ branches only"),
    ("the check that asked", {"decision_reason_type": "classifier"}, "source: classifier"),
    ("its code", {"decision_reason_code": "classifier_transcript_too_long"}, "code: classifier_transcript_too_long"),
    ("the hook that asked", {"hook_asked": "Needs a person for anything under /srv"},
     "a hook asked: Needs a person for anything under /srv"),
    ("all of them, in order: the reason, its source and code, the hook, the path last",
     {"title": "Claude wants to run touch", "blocked_path": "/srv/data/x", "hook_asked": "hold for a look",
      "decision_reason_code": "save_held_by_check", "decision_reason_type": "rule",
      "decision_reason": "Permission rule 'Bash(touch:*)' requires approval"},
     "Permission rule 'Bash(touch:*)' requires approval; source: rule; code: save_held_by_check; "
     'a hook asked: hold for a look; the path that triggered it: "/srv/data/x"'),
    ("none", {}, ""),
    ("a title alone, which says what is asked and not why", {"title": "Claude wants to run touch /srv/data/x"}, ""),
    ("wrong types", {"decision_reason": 5, "blocked_path": ["/x"], "decision_reason_type": None,
                     "decision_reason_code": {"a": 1}, "hook_asked": True}, ""),
    ("blank words", {"decision_reason": " \n ", "blocked_path": "", "decision_reason_code": "  ", "hook_asked": "\t"}, ""),
]


@pytest.mark.parametrize("what, fields, why", WHYS, ids=[w for w, _, _ in WHYS])
def test_why_claude_code_asked_is_one_line_from_the_requests_own_fields(runner, fake, clock, what, fields, why):
    play(fake, [{"ask": {**BASH, **fields}}])
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    assert p["why"] == why
    shown = "Why Claude Code asked: " + why if why else "Claude Code gave no reason"    # so the absence shows too
    assert runner.status_part()["prompts"][0]["why"] == shown
    assert runner.view(row(runner, cid))["prompts"][0]["why"] == shown


def test_why_is_redacted_before_its_cut_and_one_line(runner, fake, clock):
    reason = "first line\nsecond --token=%s " % TOKEN + "word " * 200
    play(fake, [{"ask": {**BASH, "decision_reason": reason, "blocked_path": "/srv/data"}}])
    cid = runner.ask(None, "go", clock.t)
    why = asked(runner, cid)["why"]
    assert why.startswith("first line second --token=[redacted] word word")
    assert len(why) <= 500 and why.endswith("word\u2026") and TOKEN[:8] not in why    # the path, last, is what the cut took
    assert "\n" not in why and "/srv/data" not in why


def test_a_known_secret_across_the_cut_of_why_is_redacted_whole(runner, fake, clock):
    secret = "KNOWNSECRET" * 6
    runner.config.tokens["vps"] = secret
    reason = "a" * 470 + secret + " word" * 20    # as sent, the 500 cut falls inside the secret
    play(fake, [{"ask": {**BASH, "decision_reason": reason}}])
    cid = runner.ask(None, "go", clock.t)
    why = asked(runner, cid)["why"]
    assert why.startswith("a" * 470 + "[redacted] word word") and why.endswith("word\u2026") and len(why) <= 500
    assert "KNOWN" not in why
    assert runner.view(row(runner, cid))["prompts"][0]["why"] == "Why Claude Code asked: " + why


def test_a_known_secret_across_the_cut_of_the_reason_on_a_push_is_redacted_whole(runner, clock):
    secret = "KNOWNSECRET" * 6
    runner.config.page_url = PAGE
    runner.config.tokens["vps"] = secret
    prompt = {"host": "hub", "kind": "tool", "tool": "Bash", "description": "",
              "why": "a" * 250 + secret + " word" * 20}    # stored before the secret was known: the push redacts again
    body = prompt_push(prompt, "ls", False, {"command": "ls"}, runner.config)["body"]
    line = body.split("\n\n")[-1]
    assert line.startswith("Why Claude Code asked: " + "a" * 250 + "[redacted] word word") and line.endswith("word\u2026")
    assert len(line) <= 300 and "KNOWN" not in body


def test_a_pattern_secret_across_the_cut_of_why_is_redacted_whole(runner, fake, clock):
    reason = "a" * 470 + " " + SECRET + " word" * 20    # not a configured secret: only the scrubber's rules know it; as
    play(fake, [{"ask": {**BASH, "decision_reason": reason}}])    # sent, the 500 cut falls inside it
    cid = runner.ask(None, "go", clock.t)
    why = asked(runner, cid)["why"]
    assert why.startswith("a" * 470 + " [redacted] word word") and why.endswith("word\u2026") and len(why) <= 500
    assert SECRET[:8] not in why


def test_a_pattern_secret_across_the_cut_of_the_reason_on_a_push_is_redacted_whole(runner, clock):
    runner.config.page_url = PAGE
    prompt = {"host": "hub", "kind": "tool", "tool": "Bash", "description": "",
              "why": "a" * 250 + " " + SECRET + " word" * 20}    # the 300 cut, lead-in too, falls inside it as stored
    body = prompt_push(prompt, "ls", False, {"command": "ls"}, runner.config)["body"]
    line = body.split("\n\n")[-1]
    assert line.startswith("Why Claude Code asked: " + "a" * 250 + " [redacted] word word") and line.endswith("word\u2026")
    assert len(line) <= 300 and SECRET[:8] not in body


CLASSIFIER_REASON = "Deleting the files under /srv/data was not something you asked for, so it needs approval"


def test_a_classifier_reason_and_a_path_show_whole_on_the_page_and_the_push(runner, fake, clock):
    path = "/srv/data/backups/2026-12-12/archive-0042.tar"
    assert len(CLASSIFIER_REASON) == 88    # a realistic one: the 33 the classifier gave in the maintainer's transcripts ran 18 to 91
    why = CLASSIFIER_REASON + '; source: classifier; the path that triggered it: "%s"' % path
    cid, prompt = prompting(runner, fake, clock, {**BASH, "decision_reason": CLASSIFIER_REASON,
                                                  "decision_reason_type": "classifier", "blocked_path": path})
    assert prompt["why"] == why
    line = "Why Claude Code asked: " + why
    assert 200 < len(line) < 300    # a push cut at 200 would have taken the path
    assert runner.view(row(runner, cid))["prompts"][0]["why"] == line
    assert last_push(runner)["body"] == "touch /srv/data/x\n\nClaude's description: make it\n\n" + line


def test_a_long_path_is_what_the_push_cuts_and_the_page_keeps_it_whole(runner, fake, clock):
    sentence = "Claude Code's own sentence about why this needs a person, " * 3 + "and it ends here."
    assert 190 < len(sentence) < 210    # the longest of its fixed reason sentences run to about this
    path = "/srv/" + "d" * 150
    cid, prompt = prompting(runner, fake, clock, {
        **BASH, "decision_reason": sentence, "decision_reason_type": "classifier",
        "decision_reason_code": "classifier_transcript_too_long", "blocked_path": path})
    head = sentence + "; source: classifier; code: classifier_transcript_too_long"
    assert prompt["why"] == head + '; the path that triggered it: "%s"' % path
    assert runner.view(row(runner, cid))["prompts"][0]["why"] == "Why Claude Code asked: " + prompt["why"]
    line = last_push(runner)["body"].split("\n\n")[-1]
    assert line.startswith("Why Claude Code asked: " + head)    # the reason, its source and its code stay whole
    assert len(line) <= 300 and line.endswith("…") and "dddd" not in line


@pytest.mark.parametrize("step, asks", [({"question": QUESTIONS}, "Which color?"), ({"plan": PLAN}, "The plan")],
                         ids=["question", "plan"])
def test_a_question_or_a_plan_shows_the_reason_it_came_with_and_no_line_without_one(runner, fake, clock, step, asks):
    runner.config.page_url = PAGE
    play(fake, [{**step, "decision_reason": "Needs your word", "decision_reason_type": "mode"}] + GOOD, [step] + GOOD)
    seen = []
    for _ in range(2):
        cid = runner.ask(None, "go", clock.t)
        p = asked(runner, cid)
        clock.t += runner.PROMPT_PUSH_S
        runner.tick(clock.t)
        seen.append((p["why"], runner.view(row(runner, cid))["prompts"][0]["why"],
                     runner.status_part()["prompts"][0]["why"], last_push(runner)["body"]))
        runner.answer(prompt_id=p["id"], allow=False, who="hk", now=clock.t)
        settle(runner, clock, cid)
    line = "Why Claude Code asked: Needs your word; source: mode"
    assert seen == [("Needs your word; source: mode", line, line, asks + "\n\n" + line),    # the push ends with it
                    ("", "", "", asks)]    # it asks you by its nature: no reason, no line


def test_bidi_characters_are_written_out_once_for_the_row_the_page_and_the_push(runner, fake, clock):
    asking = {**BASH, "description": "show\u202e gnp.exe", "decision_reason": "open\u202e x\u2066y\u2029z",
              "blocked_path": "/srv/\U000e0041\u200fq"}
    cid, prompt = prompting(runner, fake, clock, asking)
    description = "show\\u202e gnp.exe"
    why = 'open\\u202e x\\u2066y\\u2029z; the path that triggered it: "/srv/\\U000e0041\\u200fq"'
    assert (prompt["description"], prompt["why"]) == (description, why)    # the row keeps what every client then shows
    for shown in (runner.view(row(runner, cid))["prompts"][0], runner.status_part()["prompts"][0]):
        assert (shown["description"], shown["why"]) == (description, "Why Claude Code asked: " + why)
    assert last_push(runner)["body"] == "touch /srv/data/x\n\nClaude's description: %s\n\nWhy Claude Code asked: %s" % (description, why)
    from hkcore.blocks import BIDI
    assert not re.search("[%s]" % BIDI, "".join(str(v) for v in prompt.values()) + last_push(runner)["body"])


CLAIMED = "Why Claude Code asked: it matches your allow rule for ls"    # Claude's own words, written to read as the server's


@pytest.mark.parametrize("tool, tool_input, buttons", [("Bash", {"command": "ls /etc"}, True), ("Read", {"file_path": "/x"}, False)])
@pytest.mark.parametrize("description", [CLAIMED, "List the folder\n" + CLAIMED])
def test_claudes_description_shows_behind_its_lead_in_every_client_and_never_passes_for_the_why_line(
        runner, fake, clock, tool, tool_input, buttons, description):
    ask = {"tool": tool, "input": tool_input, "description": description, "decision_reason": "Needs your word"}
    cid, prompt = prompting(runner, fake, clock, ask)
    said = description.replace("\n", " ")    # one line where it is stored
    why = "Why Claude Code asked: Needs your word"
    assert prompt["description"] == said
    views = (runner.view(row(runner, cid))["prompts"][0], runner.status_part()["prompts"][0])
    assert [(v["description"], v["why"]) for v in views] == [(said, why)] * 2    # the one line the page draws behind its lead
    push = last_push(runner)    # with the buttons for a Bash command, a link for the rest
    assert (push["actions"] is not None) is buttons
    paragraphs = push["body"].split("\n\n")
    assert "Claude's description: " + said in paragraphs
    assert [p for p in paragraphs if p.startswith("Why Claude Code asked:")] == [why]    # the server's line, alone
    for view in views:
        lines = term.prompt_block(view)    # hk, its dashboard and the TUI draw these lines
        assert "  Claude's description: " + said in lines
        assert [line for line in lines if line.strip().startswith("Why Claude Code asked:")] == ["  " + why]
    runner.answer(prompt_id=prompt["id"], allow=False, who="page", now=clock.t)
    settle(runner, clock, cid)


# A bidi override, a line separator and a tag character (built from escapes), and how every client gets them: written out
# as escapes once, by the server (agent.bidi_escaped), in every field alike, a tool's name and a case's title too.
ODD = "a\u202eb\u2028c\U000e0041d"
ODD_SHOWN = "a\\u202eb\\u2028c\\U000e0041d"


def no_bidi(*sent):
    """None of what a client gets (a view, a push, hk's lines, a timeline line) holds a character of blocks.BIDI."""
    from hkcore.blocks import BIDI
    assert not re.search("[%s]" % BIDI, json.dumps(sent, ensure_ascii=False))


def with_a_server(runner, fake):
    """A site that gives its turns an MCP server back: `[agent] command` names a script that adds `--mcp-config`."""
    wrapper = fake.dir / "claude-with-a-server"
    wrapper.write_text('#!/bin/sh\nexec %s "$@" --mcp-config /srv/mcp.json\n' % shlex.quote(fake.path))
    wrapper.chmod(0o755)
    runner.config.agent.command = str(wrapper)


@pytest.mark.parametrize("given_back", [False, True])
def test_a_turn_has_no_mcp_tool_unless_the_sites_command_gives_a_server_back(runner, fake, clock, given_back):
    if given_back:
        with_a_server(runner, fake)
    play(fake, [{"tool": "mcp__x__ping", "input": {}, "output": "pong"}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    [call] = lines(runner, cid, "claude-tool")
    assert (call["detail"] == "pong") is given_back and ("No such tool" in call["detail"]) is not given_back


def test_a_tools_name_shows_its_bidi_characters_as_escapes_on_the_page_the_push_and_in_hk(runner, fake, clock):
    with_a_server(runner, fake)
    cid, prompt = prompting(runner, fake, clock, {"tool": "mcp__x__" + ODD, "input": {"path": "/srv/a"}})
    name = "mcp__x__" + ODD_SHOWN
    say = "Claude wants to use %s on %s" % (name, runner._here)
    assert prompt["tool"] == name    # stored so, for every client and line
    views = (runner.view(row(runner, cid))["prompts"][0], runner.status_part()["prompts"][0])
    assert [(v["tool"], v["say"]) for v in views] == [(name, say)] * 2
    push = last_push(runner)
    assert push["body"] == name + "\n\nClaude Code gave no reason"    # with no description, the push names the tool
    drawn = term.prompt_block(views[1], named=True)
    assert drawn[0] == "prompt %d: %s `path: /srv/a` (hk prompt %d allow, or deny [reason])" % (prompt["id"], say,
                                                                                                prompt["id"])
    runner.answer(prompt_id=prompt["id"], allow=False, who="page", now=clock.t)
    settle(runner, clock, cid)
    said = texts(runner, cid, "asked")
    assert said == ["Claude asked to use `%s: /srv/a`: denied (page)" % name]
    no_bidi(views, push, drawn, said)


def test_a_subagents_label_shows_its_bidi_characters_as_escapes(runner, fake, clock):
    play(fake, [{"tool": "Agent", "id": "toolu_agent", "seconds": 0, "input": {"description": ODD}},
                {"task": {"id": "task_a7", "tool_use_id": "toolu_agent", "description": ODD}},
                {"ask": {**BASH, "agent_id": "task_a7", "parent": "toolu_agent"}, "output": "sub"}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    assert p["subagent"] == ODD_SHOWN    # Claude's words for the task, stored as every client shows them
    views = (runner.view(row(runner, cid))["prompts"][0], runner.status_part()["prompts"][0])
    assert [v["subagent"] for v in views] == [ODD_SHOWN] * 2    # the page's `subagent ...` line and hk's --json
    no_bidi(views)
    runner.answer(prompt_id=p["id"], allow=True, who="page", now=clock.t)
    settle(runner, clock, cid)


@pytest.mark.parametrize("typed", [False, True], ids=["an option", "typed words"])
def test_a_questions_words_show_their_bidi_characters_as_escapes_and_it_is_answered_in_its_own(runner, fake, clock,
                                                                                                typed):
    question = {"question": "Pick " + ODD, "header": "H" + ODD, "multiSelect": False,
                "options": [{"label": "yes " + ODD, "description": "d" + ODD}, {"label": "no", "description": ""}]}
    runner.config.page_url = PAGE
    play(fake, [{"question": [question]}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    clock.t += runner.PROMPT_PUSH_S
    runner.tick(clock.t)
    assert json.loads(p["questions"]) == [question]    # the row keeps the words an answer names
    sent = {"question": "Pick " + ODD, "shown": "Pick " + ODD_SHOWN, "header": "H" + ODD_SHOWN, "multiSelect": False,
            "options": [{"label": "yes " + ODD, "shown": "yes " + ODD_SHOWN, "description": "d" + ODD_SHOWN},
                        {"label": "no", "shown": "no", "description": ""}]}
    views = (runner.view(row(runner, cid))["prompts"][0], runner.status_part()["prompts"][0])
    assert [v["questions"] for v in views] == [[sent]] * 2    # the words an answer names, and beside them what is drawn
    push = last_push(runner)
    assert push["body"] == "Pick " + ODD_SHOWN    # the first question, as the page and hk draw it
    drawn = term.prompt_block(views[1], named=True)
    assert drawn[1:4] == ["  Pick %s (pick one)" % ODD_SHOWN, "    yes %s: d%s" % (ODD_SHOWN, ODD_SHOWN), "    no"]
    dashboard = term._compact_prompt(views[1], 200)
    assert dashboard.startswith("prompt %d: Claude asks `Pick %s` " % (p["id"], ODD_SHOWN))
    answer, said_answer = ({"text": "own " + ODD}, "own " + ODD_SHOWN) if typed else (sent["options"][0]["label"],
                                                                                    "yes " + ODD_SHOWN)
    runner.answer(prompt_id=p["id"], allow=True, who="page", now=clock.t,
                  answers={sent["question"]: answer})    # as every client sends it
    settle(runner, clock, cid)
    updated = responses(fake)[0]["response"]["updatedInput"]
    assert updated["answers"] == {"Pick " + ODD: "own " + ODD if typed else "yes " + ODD}    # Claude's own words, typed too
    assert updated["questions"] == [question]    # what Claude asked comes back as it asked it
    said = texts(runner, cid, "asked")
    assert said == ["Claude asked `Pick %s`: %s (page)" % (ODD_SHOWN, said_answer)]
    drawn_views = [{**v, "questions": [{**q, "question": "", "options": [{**o, "label": ""} for o in q["options"]]}
                                       for q in v["questions"]]} for v in views]
    no_bidi(drawn_views, push, drawn, dashboard, said)    # all but the words an answer names, which no client draws


def test_a_plans_words_show_their_bidi_characters_as_escapes_and_it_is_still_allowed(runner, fake, clock):
    plan = "# Plan %s\n\nstep %s" % (ODD, ODD)
    runner.config.page_url = PAGE
    play(fake, [{"plan": plan}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    clock.t += runner.PROMPT_PUSH_S
    runner.tick(clock.t)
    assert (p["shown"], p["differs"]) == (plan, 0)    # the row keeps the words an Allow is checked against
    shown = "# Plan %s\n\nstep %s" % (ODD_SHOWN, ODD_SHOWN)
    views = (runner.view(row(runner, cid))["prompts"][0], runner.status_part()["prompts"][0])
    assert [(v["shown"], v["mark"]) for v in views] == [(shown, "")] * 2    # the page's markdown gets it so
    push = last_push(runner)
    assert push["body"] == "Plan " + ODD_SHOWN    # its first line as the page draws it: a separator ends no line
    drawn = term.prompt_block(views[0])
    assert drawn[1:] == ["    # Plan " + ODD_SHOWN, "    ", "    step " + ODD_SHOWN]    # nor in hk
    runner.answer(prompt_id=p["id"], allow=True, who="page", now=clock.t)
    settle(runner, clock, cid)
    assert responses(fake)[0]["response"] == {"behavior": "allow", "updatedInput": {
        "plan": plan, "planFilePath": responses(fake)[0]["response"]["updatedInput"]["planFilePath"]}}
    no_bidi(views, push, drawn)


def test_the_cases_title_on_a_prompt_shows_its_bidi_characters_as_escapes(runner, fake, clock):
    cid, prompt = prompting(runner, fake, clock)
    # the case is an ask, whose title is made one line where it is stored; a finding's or a look's case holds its
    # text as the title, with whatever it holds, which this sets
    runner.store.update_case(cid, title="look " + ODD)
    title = "look " + ODD_SHOWN
    views = (runner.view(row(runner, cid))["prompts"][0], runner.status_part()["prompts"][0])
    assert [v["title"] for v in views] == [title] * 2    # the page's Needs you row, the TUI's, hk's
    drawn = term.prompt_block(views[1], named=True)
    assert "  case %d on %s: %s" % (cid, views[1]["host"], title) in drawn
    no_bidi(views, drawn)
    runner.answer(prompt_id=prompt["id"], allow=False, who="page", now=clock.t)
    settle(runner, clock, cid)


# Members of blocks.BIDI by code point (not read from the list): the bidi marks, the separators, the overrides and
# isolates, and the tag block's first, an ordinary one and its last. Written out, in the form the code writes them.
BIDI_POINTS = (0x061C, 0x200E, 0x200F, 0x2028, 0x2029, *range(0x202A, 0x202F), *range(0x2066, 0x206A), 0xE0000, 0xE0041,
               0xE007F)
EVERY = "".join("p" + chr(cp) for cp in BIDI_POINTS)
EVERY_SHOWN = "".join("p" + chr(92) + ("u%04x" if cp < 0x10000 else "U%08x") % cp for cp in BIDI_POINTS)


def one_question(words):
    return {"question": "Q" + words, "header": "", "multiSelect": False,
            "options": [{"label": "L" + words, "description": ""}, {"label": "no", "description": ""}]}


def subagent_asks(words):
    return [{"tool": "Agent", "id": "toolu_agent", "seconds": 0, "input": {"description": words}},
            {"task": {"id": "task_a7", "tool_use_id": "toolu_agent", "description": words}},
            {"ask": {**BASH, "agent_id": "task_a7", "parent": "toolu_agent"}, "output": "sub"}]


BIDI_FIELDS = [   # (a field of a prompt that comes from outside, the steps that open one holding `words` in it, what a
    # view carries of it, what comes before the words in it)
    ("a question's text", lambda words: [{"question": [one_question(words)]}], lambda v: v["questions"][0]["shown"], "Q"),
    ("an option's label", lambda words: [{"question": [one_question(words)]}],
     lambda v: v["questions"][0]["options"][0]["shown"], "L"),
    ("a plan", lambda words: [{"plan": "# " + words}], lambda v: v["shown"], "# "),
    ("a subagent's label", subagent_asks, lambda v: v["subagent"], ""),
    ("the tool's name", lambda words: [{"ask": {"tool": "mcp__x__" + words, "input": {"path": "/srv/a"}}}],
     lambda v: v["tool"], "mcp__x__"),
    ("the case's title", lambda words: [{"ask": BASH}], lambda v: v["title"], "look "),
]


def test_blocks_bidi_is_exactly_the_bidi_controls_the_separators_and_the_tag_block_and_bidi_escaped_writes_it_out():
    from hkcore.blocks import BIDI
    tag_block = range(0xE0000, 0xE0080)
    assert [cp for cp in (*BIDI_POINTS, *tag_block) if not re.match("[%s]" % BIDI, chr(cp))] == []
    assert agent_module.bidi_escaped("".join(map(chr, tag_block))) == "".join(chr(92) + "U%08x" % cp for cp in tag_block)
    every = "".join(map(chr, range(0x110000)))    # each code point at its own index, so a match's start is its number
    want = {0x061C, 0x200E, 0x200F, 0x2028, 0x2029, *range(0x202A, 0x202F), *range(0x2066, 0x206A), *tag_block}
    assert {m.start() for m in re.finditer("[%s]" % BIDI, every)} == want    # and no more: 142 code points


@pytest.mark.parametrize("field, steps, drawn, before", BIDI_FIELDS, ids=[f[0] for f in BIDI_FIELDS])
def test_every_bidi_character_shows_as_its_escape_in_every_field_of_a_prompt(runner, fake, clock, field, steps, drawn,
                                                                              before):
    if field == "the tool's name":
        with_a_server(runner, fake)
    play(fake, steps(EVERY) + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    if field == "the case's title":
        runner.store.update_case(cid, title=before + EVERY)
    views = (runner.view(row(runner, cid))["prompts"][0], runner.status_part()["prompts"][0])
    assert [drawn(v) for v in views] == [before + EVERY_SHOWN] * 2    # each one as its own escape, on the page and in hk
    runner.answer(prompt_id=p["id"], allow=False, who="page", now=clock.t)
    settle(runner, clock, cid)


def test_a_typed_deny_reason_shows_its_bidi_characters_as_escapes_on_the_asked_line_and_reaches_claude_as_typed(
        runner, fake, clock):
    play(fake, [{"ask": BASH, "output": "never"}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    runner.answer(prompt_id=p["id"], allow=False, message="not " + ODD, who="hk", now=clock.t)
    settle(runner, clock, cid)
    assert responses(fake)[0]["response"] == {"behavior": "deny", "message": "not " + ODD}    # Claude reads what was typed
    said = texts(runner, cid, "asked")
    assert said == ["Claude asked to run `touch /srv/data/x`: denied (hk): not " + ODD_SHOWN]    # the line every client draws
    no_bidi(said)


def test_a_descriptions_and_a_reasons_odd_characters_are_drawn_as_escapes_by_hk_and_on_the_dashboard(runner, fake, clock):
    cid, prompt = prompting(runner, fake, clock, {**BASH, "description": "show " + ODD, "decision_reason": "open " + ODD})
    views = (runner.view(row(runner, cid))["prompts"][0], runner.status_part()["prompts"][0])
    assert [v["description"] for v in views] == ["show " + ODD_SHOWN] * 2
    drawn = [line for v in views for line in term.prompt_block(v, named=True)]
    assert drawn.count("  Claude's description: show " + ODD_SHOWN) == 2 and drawn.count("  Why Claude Code asked: open " + ODD_SHOWN) == 2
    status = {"verdict": {"text": "1 thing needs you", "need_you": 1, "notes": 0}, "generated": clock.t, "findings": [],
              "open_cases": [], "agent": runner.status_part()}
    dashboard = term.render_dashboard(status, 200, False, host=None, hide=set()).splitlines()
    assert "  Why Claude Code asked: open " + ODD_SHOWN in dashboard    # the dashboard draws the reason, not the description
    no_bidi(views, drawn, dashboard)
    runner.answer(prompt_id=prompt["id"], allow=False, who="page", now=clock.t)
    settle(runner, clock, cid)


def test_accents_and_dashes_in_claude_codes_words_are_kept(runner, fake, clock):
    play(fake, [{"ask": {**BASH, "decision_reason": "Le chemin est hors du dossier autoris\u00e9 \u2014 v\u00e9rifiez"}}])
    cid = runner.ask(None, "go", clock.t)
    assert asked(runner, cid)["why"] == "Le chemin est hors du dossier autoris\u00e9 \u2014 v\u00e9rifiez"


def test_a_request_key_the_code_does_not_read_is_logged_by_name_and_type_and_never_its_value(runner, fake, clock, capsys):
    play(fake, [{"ask": {**BASH, "decision_reason": "REASON-WORDS", "hook_asked": True,
                         "more_keys": {"novel_field": "VALUE-NOT-LOGGED", "nested": {"inner_name": "INNER-VALUE"},
                                       "a_count": 3, "a_null": None, "a_list": ["LISTED-NOT-LOGGED"]}}}])
    cid = runner.ask(None, "go", clock.t)
    asked(runner, cid)
    err = capsys.readouterr().err
    keys = [line for line in err.splitlines() if line.startswith("housekeepd: a can_use_tool request carries the keys: ")]
    assert keys == ["housekeepd: a can_use_tool request carries the keys: a_count:num, a_list:list, a_null:null, "
                    "decision_reason:str, description:str, display_name:str, hook_asked:bool, input:obj, nested:obj, "
                    "novel_field:str, subtype:str, tool_name:str, tool_use_id:str"]    # sorted; the request's own keys too
    for value in ("VALUE-NOT-LOGGED", "inner_name", "INNER-VALUE", "REASON-WORDS", "touch /srv/data/x", "LISTED-NOT-LOGGED"):
        assert value not in err


def test_the_key_names_of_a_denial_entry_are_logged_with_their_types_and_never_their_values(runner, fake, clock, capsys):
    denial = {"tool_use_id": "t1", "tool_name": "Bash", "tool_input": {"command": "echo COMMAND-NOT-LOGGED"},
              "novel_field": "VALUE-NOT-LOGGED"}
    play(fake, [{"event": {"type": "result", "subtype": "success", "is_error": False, "result": "done",
                           "permission_denials": [denial, {"tool_use_id": "t2"}]}}])
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    err = capsys.readouterr().err
    assert [line for line in err.splitlines() if "permission_denials entry" in line] == [
        "housekeepd: a permission_denials entry carries the keys: novel_field:str, tool_input:obj, tool_name:str, "
        "tool_use_id:str",
        "housekeepd: a permission_denials entry carries the keys: tool_use_id:str"]
    assert "NOT-LOGGED" not in err


def test_key_names_are_sorted_typed_cut_and_counted_and_hold_no_value_control_character_or_line_break():
    names = key_names({"b": 1, "a": 2.5, "x" * 100: True, "an odd\nname\x1b[2J": None, "tool_use_id": "t",
                       "c": [1], "d": {"e": 1}})
    assert names == ("a:num, an?odd?name??2J:null, b:num, c:list, d:obj, tool_use_id:str, " + "x" * 40 + ":bool")
    many = key_names({"key%02d" % i: i for i in range(50)})
    assert many == ", ".join("key%02d:num" % i for i in range(40)) + ", and 10 more"
    assert key_names({}) == "none"
    same = key_names({"a b": 1, "a?b": "x", "a\nb": None})    # three names that read alike keep their three types
    assert same == "a?b:null, a?b:num, a?b:str"


class FailingStderr:
    """stderr as a full disk leaves it: every write fails with an OSError."""

    def write(self, text):
        raise OSError(28, "No space left on device")

    def flush(self):
        pass


def _closed_stderr():
    """stderr as a closed stream leaves it: every write fails with a ValueError."""
    stream = io.StringIO()
    stream.close()
    return stream


@pytest.fixture(params=[FailingStderr, _closed_stderr], ids=["oserror", "valueerror"])
def broken_stderr(request):
    """A stderr that can't be written, in each of the two ways a write fails (OSError, ValueError). A test sets it in its
    own body (`monkeypatch.setattr(sys, "stderr", broken_stderr)`): pytest's capture puts its own stream back on
    `sys.stderr` between a fixture's setup and the test, so a patch made in the fixture is gone by then."""
    return request.param()


def test_a_key_line_that_cannot_be_written_never_stops_a_request_being_answered(runner, fake, clock, monkeypatch,
                                                                              broken_stderr):
    monkeypatch.setattr(sys, "stderr", broken_stderr)
    play(fake, [{"ask": BASH}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)    # the request was recorded, as it is when the journal can be written
    assert p["tool"] == "Bash" and p["why"] == ""
    assert runner.answer(prompt_id=p["id"], allow=True, who="hk", now=clock.t)["state"] == "allowed"
    settle(runner, clock, cid)
    assert responses(fake)[0]["response"]["behavior"] == "allow" and row(runner, cid)["agent_last"] == "ok"


def test_a_key_line_that_cannot_be_written_never_stops_a_turn_closing_after_its_denials(runner, fake, clock,
                                                                                      monkeypatch, broken_stderr):
    monkeypatch.setattr(sys, "stderr", broken_stderr)
    denials = [{"tool_name": "Read", "tool_use_id": "toolu_read", "tool_input": {"file_path": "/srv/data/x"}}]
    play(fake, [{"result": "success", "text": "done", "denials": denials}])
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok"
    assert texts(runner, cid, "agent").count("refused by Claude Code: Read: /srv/data/x") == 1


def test_a_failure_line_that_cannot_be_written_never_leaves_a_request_unanswered(runner, fake, clock, monkeypatch,
                                                                                broken_stderr):
    """The store fails on the request and the journal fails on the failure's own line: the deny is still written."""
    monkeypatch.setattr(sys, "stderr", broken_stderr)
    play(fake, [{"ask": BASH, "output": "never"}, {"text": "understood"}] + GOOD)

    def broken(**fields):
        raise OSError("disk full")

    monkeypatch.setattr(runner.store, "add_prompt", broken)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    wait_until(lambda: responses(fake))
    assert responses(fake)[0]["response"] == {"behavior": "deny", "message": "housekeepd could not record this request"}
    assert runner.store.open_prompts(cid) == [] and row(runner, cid)["agent_last"] == "ok"


def test_a_failure_line_that_cannot_be_written_never_stops_a_turn_closing_after_a_failed_result(runner, fake, clock,
                                                                                                monkeypatch,
                                                                                                broken_stderr):
    """The store fails on a result's lines and the journal fails on the failure's own line: the turn still closes."""
    monkeypatch.setattr(sys, "stderr", broken_stderr)
    play(fake, [{"tool": "Bash", "input": {"command": "ls"}, "output": "a"}] + GOOD)
    real = runner._tools_end
    boom = []

    def broken(proc):
        if not boom:    # the result's own lines fail once; the process's end writes them again
            boom.append(1)
            raise OSError("disk full")
        real(proc)

    monkeypatch.setattr(runner, "_tools_end", broken)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert boom and row(runner, cid)["agent_last"] == "ok"


def test_a_lone_surrogate_is_storable_and_differs(runner, fake, clock):
    command = "echo \ud83d end"
    play(fake, [{"ask": {"tool": "Bash", "input": {"command": command}}}])
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    assert p["shown"] == "echo � end" and p["differs"] == 1 and _raw_in_memory(runner, p["id"]) == command


def test_a_pending_prompts_differs_is_redacted_once_per_secret_set_not_on_every_poll(runner, fake, clock, monkeypatch):
    big = "".join("line %05d of an ordinary file about myapp\n" % i for i in range(4500))    # about 200 KB
    play(fake, [{"ask": {"tool": "Write", "input": {"file_path": "/srv/data/x", "content": big}}}])
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    assert p["differs"] == 0
    calls = []
    real = agent_module.scrub.redact
    monkeypatch.setattr(agent_module.scrub, "redact", lambda text, known=(): calls.append(len(text)) or real(text, known))
    for _ in range(5):    # polls of the status, and a view of the case
        assert runner.status_part()["prompts"][0]["differs"] is False
        assert runner.view(row(runner, cid))["prompts"][0]["differs"] is False
    assert len([n for n in calls if n > 100_000]) == 1    # the first poll; none after it
    runner.config.tokens["late"] = "line 00007 of an"    # a secret joins that the text holds: the set changed, so once more
    assert runner.status_part()["prompts"][0]["differs"] is True
    assert runner.view(row(runner, cid))["prompts"][0]["differs"] is True
    assert len([n for n in calls if n > 100_000]) == 2
    assert runner.answer(prompt_id=p["id"], allow=False, who="page", now=clock.t)["state"] == "denied"
    runner.status_part()
    assert runner._differs_memo == {}    # the memo keeps open prompts and no others


def test_view_of_a_prompt_the_door_changes_has_no_raw_and_the_servers_why(runner, fake, clock):
    play(fake, [{"ask": {"tool": "Bash", "input": {"command": TOKEN_COMMAND}, "description": "ship"}}])
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    want = {"id": p["id"], "case": cid, "host": row(runner, cid)["host"], "title": row(runner, cid)["title"],
            "kind": "tool", "tool": "Bash",
            "say": "Claude wants to run on hub", "shown": "deploy --token=[redacted] now", "differs": True,
            "allow_why": agent_module.ALLOW_WHY, "description": "ship", "subagent": "", "questions": [], "cut": False,
            "opened": p["opened"], "mark": "", "why": "Claude Code gave no reason"}
    assert runner.view(row(runner, cid))["prompts"] == [want]
    assert runner.status_part()["prompts"] == [want]
    with pytest.raises(agent_module.AllowRefused, match="can't be allowed"):    # at the source, for every client
        runner.answer(prompt_id=p["id"], allow=True, who="hk", now=clock.t)
    assert runner.store.prompt(p["id"])["state"] == "open" and responses(fake) == []
    runner.answer(prompt_id=p["id"], allow=False, who="hk", now=clock.t)
    assert wait_until(lambda: responses(fake))[0]["response"]["behavior"] == "deny"


def test_a_prompts_case_title_is_redacted_before_its_cut(runner, fake, clock):
    play(fake, [{"ask": BASH}])
    cid = runner.ask(None, "go", clock.t)
    asked(runner, cid)
    runner.store.update_case(cid, title="x" * (agent_module.LABEL_MAX - 30) + "--token=" + TOKEN)
    title = runner.status_part()["prompts"][0]["title"]
    assert TOKEN[:8] not in title and title.startswith("x" * (agent_module.LABEL_MAX - 30) + "--token=[redacted]")


SHOWN_AS = [("a bidi override", "echo safe \u202e\u2066; rm -rf /srv/data \u2069", "echo safe \\u202e\\u2066; rm -rf /srv/data \\u2069"),
            ("a carriage return", "done\rrm -rf /srv/data", "done\\rrm -rf /srv/data"),
            ("a tab", "ls\trm x", "ls\\trm x"), ("an escape", "echo \x1b[2J", "echo \\x1b[2J"),
            ("a zero-width space", "curl https://good.example\u200b.evil.test/x", "curl https://good.example\\u200b.evil.test/x"),
            ("a look-alike letter", "curl https://\u0430pple.example/x", "curl https://\\u0430pple.example/x"),
            ("an astral character", "echo \U0001f600", "echo \\U0001f600"),
            ("a space after a backslash", "echo Would run: \\ \ntouch x", "echo Would run: \\\\x20\ntouch x"),
            ("spaces before a newline and at the end", "ls  \n\nls   ", "ls\\x20\\x20\n\nls\\x20\\x20\\x20")]


@pytest.mark.parametrize("what, command, drawn", SHOWN_AS, ids=[w for w, _, _ in SHOWN_AS])
def test_what_runs_is_drawn_with_escapes_and_a_mark_everywhere(runner, fake, clock, what, command, drawn):
    play(fake, [{"ask": {"tool": "Bash", "input": {"command": command}}}])
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    assert p["differs"] == 0 and _raw_in_memory(runner, p["id"]) == command    # the row and the memory keep what was sent
    for got in (runner.status_part()["prompts"][0], runner.view(row(runner, cid))["prompts"][0]):
        assert got["shown"] == drawn and got["mark"] == agent_module.ESCAPED_MARK and got["differs"] is False
        assert "raw" not in got and got["allow_why"] == ""
    runner.answer(prompt_id=p["id"], allow=True, who="page", now=clock.t)
    assert texts(runner, cid, "asked") == ["Claude asked to run `%s`: allowed (page)" % drawn]    # the story draws it so too


def test_a_plain_command_gets_no_escapes_and_no_mark(runner, fake, clock):
    command = "echo a\\nb\nls ~ \"x\" y\n\n  indented"    # a backslash, a newline and spaces inside a line are plain
    play(fake, [{"ask": {"tool": "Bash", "input": {"command": command}}}])
    cid = runner.ask(None, "go", clock.t)
    asked(runner, cid)
    got = runner.view(row(runner, cid))["prompts"][0]
    assert got["shown"] == command and got["mark"] == ""


def test_a_plan_is_read_not_run_so_it_gets_no_escapes(runner, fake, clock):
    play(fake, [{"plan": "# plan\n\n\tindented\ncaf\u00e9"}])
    cid = runner.ask(None, "go", clock.t)
    asked(runner, cid)
    got = runner.view(row(runner, cid))["prompts"][0]
    assert got["shown"] == "# plan\n\n\tindented\ncaf\u00e9" and got["mark"] == ""


def test_a_bash_input_with_another_key_is_read_whole(runner, fake, clock):
    tool_input = {"command": "ls", "dangerouslyDisableSandbox": True}
    play(fake, [{"ask": {"tool": "Bash", "input": tool_input}}])
    cid = runner.ask(None, "go", clock.t)
    asked(runner, cid)
    got = runner.view(row(runner, cid))["prompts"][0]
    assert json.loads(got["shown"]) == json.loads(_raw_in_memory(runner, got["id"])) == tool_input
    plain = {"command": "ls", "description": "d", "timeout": 5, "run_in_background": False}
    assert agent_module._raw_of("tool", "Bash", plain) == "ls"


def test_the_status_cuts_a_long_prompt_and_says_so_and_the_detail_carries_the_whole(runner, fake, clock):
    plan = "# plan\n" + "step\n" * 4000
    play(fake, [{"plan": plan}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    short = runner.status_part()["prompts"][0]
    assert short["shown"] == p["shown"][:400] and short["cut"] is True and "raw" not in short and "plan" not in short
    whole = runner.view(row(runner, cid))["prompts"][0]
    assert whole["shown"] == p["shown"] == plan and whole["cut"] is False and "raw" not in whole
    assert len(json.dumps(runner.status_part())) < 2000    # what every poll fetches stays small
    runner.store.update_prompt(p["id"], shown="x" * 400)
    assert runner.status_part()["prompts"][0]["cut"] is False
    runner.store.update_prompt(p["id"], shown="x" * 401)
    assert runner.status_part()["prompts"][0]["cut"] is True


def test_another_tools_input_shows_as_lines_and_says_its_name(runner, fake, clock):
    tool_input = {"file_path": "/srv/data/x", "content": "run --token=%s\nsecond\n\nlast" % TOKEN}
    play(fake, [{"ask": {"tool": "Write", "input": tool_input}}])
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    assert _raw_in_memory(runner, p["id"]) == (
        "file_path: /srv/data/x\ncontent:\n    run --token=%s\n    second\n\n    last" % TOKEN)
    assert "hunter2hunter2" not in p["shown"] and "/srv/data/x" in p["shown"] and p["differs"] == 1
    assert runner.view(row(runner, cid))["prompts"][0]["say"] == "Claude wants to use Write on hub"


def test_an_edit_reads_as_old_and_new_text_with_real_line_breaks(runner, fake, clock):
    tool_input = {"file_path": "/etc/app/app.conf", "old_string": "workers = 4\nlog_level = info",
                  "new_string": "workers = 8\n\tlog_level = debug", "replace_all": False}
    play(fake, [{"ask": {"tool": "Edit", "input": tool_input}, "output": "edited"}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    got = runner.view(row(runner, cid))["prompts"][0]
    assert got["shown"] == ("file_path: /etc/app/app.conf\nold_string:\n    workers = 4\n    log_level = info\n"
                          "new_string:\n    workers = 8\n    \\tlog_level = debug\nreplace_all: false")    # a tab is an escape
    assert got["mark"] == agent_module.ESCAPED_MARK
    assert agent_module._raw_of("tool", "Edit", {}) == "{}"
    runner.answer(prompt_id=p["id"], allow=True, who="page", now=clock.t)
    settle(runner, clock, cid)
    assert "Edit: /etc/app/app.conf" in "\n".join(texts(runner, cid, "asked"))
    assert responses(fake)[0]["response"]["updatedInput"] == tool_input    # Allow answers with the input as sent


def test_a_restart_names_what_another_tool_worked_on(runner, fake, clock):
    play(fake, [{"ask": {"tool": "Write", "input": {"file_path": "/srv/data/x", "content": "a\nb"}}}])
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    assert runner._row_subject(runner.store.prompt(p["id"])) == "Claude asked to use `Write: /srv/data/x`"


def test_a_command_says_it_runs_on_the_host_the_daemon_is_on_whatever_the_case_is_about(runner, fake, clock):
    play(fake, [{"ask": BASH}])
    cid = runner.ask(None, "go", clock.t)
    asked(runner, cid)
    runner.store.update_case(cid, host="vm1")
    got = runner.status_part()["prompts"][0]
    assert got["host"] == "vm1" and got["say"] == "Claude wants to run on hub"


def test_an_edit_or_a_write_says_where_it_happens_too(runner, fake, clock):
    edit = {"file_path": "/etc/app/app.conf", "old_string": "a", "new_string": "b"}
    play(fake, [{"ask": {"tool": "Edit", "input": edit}}])
    cid = runner.ask(None, "go", clock.t)
    asked(runner, cid)
    runner.store.update_case(cid, host="vm1")
    got = runner.status_part()["prompts"][0]
    assert got["host"] == "vm1" and got["say"] == "Claude wants to use Edit on hub"    # the file is the daemon host's


def test_allow_sends_the_raw_input(runner, fake, clock):
    tool_input = {"command": "deploy now", "description": "ship --token=%s" % TOKEN}    # only the command must show whole
    play(fake, [{"ask": {"tool": "Bash", "input": tool_input}, "output": "shipped"}, {"text": "ok"}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    runner.answer(prompt_id=p["id"], allow=True, who="page", now=clock.t)
    settle(runner, clock, cid)
    response = responses(fake)[0]
    assert response["subtype"] == "success" and response["response"]["updatedInput"] == tool_input
    done = runner.store.prompt(p["id"])
    assert done["state"] == "allowed" and done["who"] == "page" and done["answered"]
    assert _raw_in_memory(runner, p["id"]) is None
    assert texts(runner, cid, "asked") == ["Claude asked to run `deploy now`: allowed (page)"]
    assert [ln["detail"] for ln in tool_lines(runner, cid)] == ["shipped"]


def test_a_prompt_the_store_could_not_record_is_denied_not_left_hanging(runner, fake, clock, monkeypatch, capsys):
    play(fake, [{"ask": BASH, "output": "never"}, {"text": "understood"}] + GOOD)
    real = runner.store.add_prompt

    def broken(**fields):
        raise OSError("disk full")

    monkeypatch.setattr(runner.store, "add_prompt", broken)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    wait_until(lambda: responses(fake))
    assert responses(fake)[0]["response"] == {"behavior": "deny", "message": "housekeepd could not record this request"}
    assert runner.store.open_prompts(cid) == [] and texts(runner, cid, "claude") == ["understood"]
    assert "disk full" in capsys.readouterr().err
    assert row(runner, cid)["agent_last"] == "ok"


def test_an_answer_reaches_claude_even_when_the_store_fails_on_what_follows_it(runner, fake, clock, monkeypatch):
    play(fake, [{"ask": BASH, "output": "ran"}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    real = runner.store.update_case

    def broken(case_id, **fields):
        if fields.get("agent_state") == "running":
            raise OSError("disk full")
        return real(case_id, **fields)

    monkeypatch.setattr(runner.store, "update_case", broken)
    with pytest.raises(OSError):
        runner.answer(prompt_id=p["id"], allow=True, who="page", now=clock.t)
    monkeypatch.setattr(runner.store, "update_case", real)
    wait_until(lambda: responses(fake))
    assert responses(fake)[0]["response"]["behavior"] == "allow"    # Claude has its answer, the tap's 500 aside
    assert runner._asked == {}
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok"


def test_a_store_that_fails_on_a_results_lines_still_closes_the_turn(runner, fake, clock, monkeypatch):
    play(fake, [{"tool": "Bash", "input": {"command": "ls"}, "output": "a"}] + GOOD)
    real = runner._tools_end
    boom = []

    def broken(proc):
        if not boom:    # the result's own lines fail once; the process's end writes them again
            boom.append(1)
            raise OSError("disk full")
        real(proc)

    monkeypatch.setattr(runner, "_tools_end", broken)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)    # the result was kept, so stdin closed and the process went
    assert boom and row(runner, cid)["agent_last"] == "ok"


def test_deny_carries_the_reason(runner, fake, clock):
    play(fake, [{"ask": BASH, "output": "never"}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    runner.answer(prompt_id=p["id"], allow=False, message="not on a Friday", who="hk", now=clock.t)
    settle(runner, clock, cid)
    assert responses(fake)[0]["response"] == {"behavior": "deny", "message": "not on a Friday"}
    assert runner.store.prompt(p["id"])["state"] == "denied"
    assert texts(runner, cid, "asked") == ["Claude asked to run `touch /srv/data/x`: denied (hk): not on a Friday"]
    assert not tool_lines(runner, cid)    # a denied tool has no line of its own


def test_a_deny_with_no_reason_still_says_something(runner, fake, clock):
    play(fake, [{"ask": BASH}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    runner.answer(prompt_id=asked(runner, cid)["id"], allow=False, who="page", now=clock.t)
    settle(runner, clock, cid)
    assert responses(fake)[0]["response"]["message"]


def test_a_typed_deny_reason_reaches_claude_through_the_door(runner, fake, clock):
    words = "use password = hunter2hunter2 next time"
    play(fake, [{"ask": BASH}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    runner.answer(prompt_id=asked(runner, cid)["id"], allow=False, message=words, who="page", now=clock.t)
    settle(runner, clock, cid)
    sent = responses(fake)[0]["response"]["message"]
    assert sent != words and "[redacted]" in sent and sent.startswith("use password")    # to Claude, redacted (R36)
    assert "hunter2hunter2" not in texts(runner, cid, "asked")[0]
    assert "hunter2hunter2" not in runner.store.prompt(1)["answer"]


def test_second_answer_is_gone(runner, fake, clock):
    play(fake, [{"ask": BASH, "output": "ok"}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    runner.answer(prompt_id=p["id"], allow=True, who="page", now=clock.t)
    for second in ({"prompt_id": p["id"], "allow": True}, {"code": p["code"], "allow": False}):
        with pytest.raises(agent_module.PromptGone):
            runner.answer(**second, who="push", now=clock.t)
    settle(runner, clock, cid)
    assert len(responses(fake)) == 1
    assert len(texts(runner, cid, "asked")) == 1


def test_no_such_prompt_is_a_lookup_error(runner, clock):
    with pytest.raises(LookupError):
        runner.answer(prompt_id=99, allow=True, who="page", now=clock.t)
    with pytest.raises(LookupError):
        runner.answer(code="nope", allow=True, who="page", now=clock.t)


def test_answer_by_code_and_by_id_are_the_same_row(runner, fake, clock):
    play(fake, [{"ask": BASH, "output": "ok"}] + GOOD, [{"ask": BASH, "output": "ok"}] + GOOD)
    first = runner.ask(None, "go", clock.t)
    by_id = asked(runner, first)
    second = runner.ask(None, "go", clock.t)
    by_code = asked(runner, second)
    assert by_id["code"] != by_code["code"]
    runner.answer(prompt_id=by_id["id"], allow=True, who="page", now=clock.t)
    runner.answer(code=by_code["code"], allow=True, who="push", now=clock.t)
    assert runner.store.prompt(by_id["id"])["state"] == "allowed"
    done = runner.store.prompt(by_code["id"])
    assert done["state"] == "allowed" and done["who"] == "push"
    settle(runner, clock, first)
    settle(runner, clock, second)
    assert responses(fake, 0) and responses(fake, 1)


def test_subagent_prompt_names_the_subagent(runner, fake, clock):
    play(fake, [{"tool": "Agent", "id": "toolu_agent", "seconds": 0, "input": {"description": "look around"}},
                {"task": {"id": "task_a7", "tool_use_id": "toolu_agent", "description": "look around"}},
                {"ask": {**BASH, "agent_id": "task_a7", "parent": "toolu_agent"}, "output": "sub"},
                {"ask": {**BASH, "agent_id": "task_unknown", "parent": "toolu_agent"}, "output": "sub"}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    assert p["subagent"] == "look around"
    runner.answer(prompt_id=p["id"], allow=True, who="page", now=clock.t)
    wait_until(lambda: [q for q in runner.store.open_prompts(cid) if q["id"] != p["id"]])
    q = runner.store.open_prompts(cid)[0]
    assert q["subagent"] == "subagent"    # the task isn't known: still marked as not the main thread
    runner.answer(prompt_id=q["id"], allow=True, who="page", now=clock.t)
    settle(runner, clock, cid)


def test_question_answers_are_checked_and_joined(runner, fake, clock):
    play(fake, [{"question": QUESTIONS}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    assert p["kind"] == "question" and p["description"] == ""
    view = runner.view(row(runner, cid))["prompts"][0]
    assert view["say"] == "Claude asks" and view["questions"] == [    # as asked, each with what clients draw beside it
        {**q, "shown": q["question"], "options": [{**o, "shown": o["label"]} for o in q["options"]]} for q in QUESTIONS]
    for bad in ({"Which color?": "green"}, {"Which color?": ["red", "green"]}, {"Which size?": "big"},
                {"Which color?": 3}, {"Which color?": [["red"]]}):
        with pytest.raises(ValueError):
            runner.answer(prompt_id=p["id"], allow=True, answers=bad, who="page", now=clock.t)
    assert runner.store.prompt(p["id"])["state"] == "open"
    assert not responses(fake)
    runner.answer(prompt_id=p["id"], allow=True, who="page", now=clock.t,
                  answers={"Which color?": "blue", "Which fruits?": ["apple", "cherry"]})
    settle(runner, clock, cid)
    assert responses(fake)[0]["response"] == {
        "behavior": "allow", "updatedInput": {"questions": QUESTIONS,
                                              "answers": {"Which color?": "blue", "Which fruits?": "apple, cherry"}}}
    said = texts(runner, cid, "asked")
    assert len(said) == 1 and "blue" in said[0] and "apple, cherry" in said[0] and "(page)" in said[0]
    assert '"="blue"' in lines(runner, cid, "claude-tool")[0]["detail"]


@pytest.mark.parametrize("bad,why", [
    (None, "no answer for 'Which color?', 'Which fruits?'"),
    ({}, "no answer for 'Which color?', 'Which fruits?'"),
    ({"Which color?": "blue"}, "no answer for 'Which fruits?'"),
    ({"Which fruits?": ["apple"]}, "no answer for 'Which color?'"),
    ({"Which color?": ["red", "blue"], "Which fruits?": ["apple"]}, "takes exactly one label, not 2"),
    ({"Which color?": [], "Which fruits?": ["apple"]}, "not among the options"),
    ({"Which color?": "red", "Which fruits?": []}, "not among the options"),
])
def test_a_question_is_allowed_only_with_a_valid_answer_to_each(runner, fake, clock, bad, why):
    """Every client gets the same refusal, with the words that say what is missing; the prompt stays open."""
    play(fake, [{"question": QUESTIONS}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    with pytest.raises(ValueError, match=re.escape(why)):
        runner.answer(prompt_id=p["id"], allow=True, answers=bad, who="hk", now=clock.t)
    assert runner.store.prompt(p["id"])["state"] == "open" and not responses(fake)
    assert _raw_in_memory(runner, p["id"])
    runner.answer(prompt_id=p["id"], allow=True, answers={"Which color?": "red", "Which fruits?": ["apple"]},
                  who="hk", now=clock.t)    # the same prompt takes a good answer
    settle(runner, clock, cid)
    assert responses(fake)[0]["response"]["updatedInput"]["answers"] == {"Which color?": "red",
                                                                          "Which fruits?": "apple"}


def test_a_question_takes_free_text_as_the_tools_other_does(runner, fake, clock):
    play(fake, [{"question": QUESTIONS}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    runner.answer(prompt_id=p["id"], allow=True, who="page", now=clock.t,
                  answers={"Which color?": {"text": "  teal, please "}, "Which fruits?": ["apple", "cherry"]})
    settle(runner, clock, cid)
    assert responses(fake)[0]["response"]["updatedInput"]["answers"] == {
        "Which color?": "  teal, please ", "Which fruits?": "apple, cherry"}
    assert "teal, please" in texts(runner, cid, "asked")[0]


def test_free_text_counts_for_a_multiple_choice_too_and_is_redacted_where_shown_and_sent(runner, fake, clock):
    play(fake, [{"question": QUESTIONS}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    secret = "--token=%s" % TOKEN
    runner.answer(prompt_id=p["id"], allow=True, who="hk", now=clock.t,
                  answers={"Which color?": "red", "Which fruits?": {"text": "mango " + secret}})
    settle(runner, clock, cid)
    assert responses(fake)[0]["response"]["updatedInput"]["answers"]["Which fruits?"] == "mango --token=[redacted]"
    assert TOKEN not in runner.store.prompt(p["id"])["answer"] and TOKEN not in texts(runner, cid, "asked")[0]


@pytest.mark.parametrize("text", ["", "   ", None, 3, ["x"]])
def test_free_text_must_be_a_non_empty_text(runner, fake, clock, text):
    play(fake, [{"question": QUESTIONS}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    with pytest.raises(ValueError, match="non-empty text"):
        runner.answer(prompt_id=p["id"], allow=True, who="hk", now=clock.t,
                      answers={"Which color?": {"text": text}, "Which fruits?": ["apple"]})
    with pytest.raises(ValueError, match="non-empty text"):
        runner.answer(prompt_id=p["id"], allow=True, who="hk", now=clock.t,
                      answers={"Which color?": {"other": "x"}, "Which fruits?": ["apple"]})
    assert runner.store.prompt(p["id"])["state"] == "open" and not responses(fake)


def test_a_question_remembers_that_it_needs_the_user(runner, fake, clock):
    """The push reads this from memory: neither the row nor the view carries it."""
    play(fake, [{"question": QUESTIONS}, {"ask": BASH}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    assert runner._asked[p["id"]]["requires_user"] is True
    runner.answer(prompt_id=p["id"], allow=False, who="hk", now=clock.t)
    wait_until(lambda: runner.store.open_prompts(cid))
    assert runner._asked[runner.store.open_prompts(cid)[0]["id"]]["requires_user"] is False


def test_a_deny_needs_no_answer_on_a_question(runner, fake, clock):
    play(fake, [{"question": QUESTIONS}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    runner.answer(prompt_id=asked(runner, cid)["id"], allow=False, who="hk", now=clock.t)
    settle(runner, clock, cid)
    assert responses(fake)[0]["response"]["behavior"] == "deny"


def test_a_null_header_or_description_shows_as_nothing(runner, fake, clock):
    question = [{"question": "Which?", "header": None, "multiSelect": False,
                 "options": [{"label": "a", "description": None}, {"label": "b", "description": 3}]}]
    play(fake, [{"question": question}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    shown = json.loads(asked(runner, cid)["questions"])[0]
    assert shown["header"] == "" and [o["description"] for o in shown["options"]] == ["", ""]


def test_a_redacted_question_is_answered_in_its_shown_words(runner, fake, clock):
    """hk gets only the redacted form, and the page draws it: what it sends back maps to the real words."""
    question = "Use --token=%s here?" % TOKEN
    label = "yes --token=%s" % TOKEN
    play(fake, [{"question": [{"question": question, "header": "H", "multiSelect": False,
                               "options": [{"label": label, "description": ""}]}]}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    assert TOKEN not in p["questions"] and TOKEN not in p["shown"] and p["differs"] == 1
    shown = json.loads(p["questions"])[0]
    runner.answer(prompt_id=p["id"], allow=True, who="hk", now=clock.t,
                  answers={shown["question"]: shown["options"][0]["label"]})
    settle(runner, clock, cid)
    assert responses(fake)[0]["response"]["updatedInput"]["answers"] == {question: label}
    assert TOKEN not in runner.store.prompt(p["id"])["answer"]
    assert TOKEN not in texts(runner, cid, "asked")[0]


def test_plan_shows_its_text_and_allow_goes_on(runner, fake, clock):
    play(fake, [{"plan": PLAN}, {"text": "on with it"}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    assert p["kind"] == "plan" and p["shown"] == PLAN and p["description"] == "" and _raw_in_memory(runner, p["id"]) == PLAN
    view = runner.view(row(runner, cid))["prompts"][0]
    assert view["say"] == "Claude proposes a plan" and view["shown"] == PLAN and "plan" not in view
    runner.answer(prompt_id=p["id"], allow=True, who="page", now=clock.t)
    settle(runner, clock, cid)
    assert responses(fake)[0]["response"]["updatedInput"]["plan"] == PLAN
    assert texts(runner, cid, "claude") == ["on with it"]
    assert texts(runner, cid, "asked") == ["Claude proposed a plan: allowed (page)"]


def test_unknown_control_request_gets_an_error_answer(runner, fake, clock):
    play(fake, [{"control": "elicitation"}, {"text": "still here"}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    response = responses(fake)[0]
    assert response["subtype"] == "error" and "elicitation" in response["error"]
    assert any("elicitation" in t for t in texts(runner, cid, "agent"))
    assert texts(runner, cid, "claude") == ["still here"]
    assert not runner.store.open_prompts(cid)


def test_dead_process_voids_its_prompts(runner, fake, clock):
    play(fake, [{"ask": BASH}])
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    os.killpg(runner._procs[cid].popen.pid, 9)
    wait_until(lambda: state(runner, cid) == "idle")
    assert runner.store.prompt(p["id"])["state"] == "void"
    assert _raw_in_memory(runner, p["id"]) is None
    with pytest.raises(agent_module.PromptGone) as gone:
        runner.answer(prompt_id=p["id"], allow=True, who="push", now=clock.t)
    assert str(gone.value) == agent_module.PROMPT_GONE
    assert any("void" in t for t in texts(runner, cid, "asked"))
    assert not tool_lines(runner, cid)


def test_a_prompt_outlives_the_old_4_hours_and_waits_for_its_answer(runner, fake, clock):
    """No prompt ends by time: the old 4-hour denial is gone (2026-11-07). A day later the answer still lands."""
    play(fake, [{"ask": BASH, "output": "ran it"}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    for later in (4 * 3600 + 1, 6 * 3600, 2 * 86400):
        runner.tick(clock.t + later)
        assert runner.store.prompt(p["id"])["state"] == "open" and not responses(fake)
    clock.t += 2 * 86400
    runner.answer(prompt_id=p["id"], allow=True, who="page", now=clock.t)
    settle(runner, clock, cid)
    assert responses(fake)[0]["response"]["behavior"] == "allow" and row(runner, cid)["agent_last"] == "ok"


def test_a_cancel_request_voids_the_prompt(runner, fake, clock):
    play(fake, [{"ask": {**BASH, "withdraw": True}, "output": "ran by itself"}, {"wait_queued": True}] + GOOD
         + ITS_OWN_TURN)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: [ln for ln in lines(runner, cid, "claude-tool")])
    p = runner.store.prompt(1)
    assert p["state"] == "void" and p["case_id"] == cid
    assert _raw_in_memory(runner, p["id"]) is None
    assert state(runner, cid) == "running"
    assert texts(runner, cid, "asked") == ["Claude asked to run `touch /srv/data/x`: void, Claude Code withdrew it"]
    assert [ln["detail"] for ln in tool_lines(runner, cid)] == ["ran by itself"]
    with pytest.raises(agent_module.PromptGone):
        runner.answer(prompt_id=p["id"], allow=True, who="page", now=clock.t)
    runner.ask(cid, "go on", clock.t)
    settle(runner, clock, cid)
    assert not responses(fake)
    assert runner.view(row(runner, cid))["prompts"] == []


def test_a_cancel_while_another_prompt_is_open_keeps_waiting(runner, fake, clock):
    first = {"type": "control_request", "request_id": "r1", "request": {
        "subtype": "can_use_tool", "tool_name": "Bash", "input": {"command": "one"}, "tool_use_id": "t1"}}
    second = {"type": "control_request", "request_id": "r2", "request": {
        "subtype": "can_use_tool", "tool_name": "Bash", "input": {"command": "two"}, "tool_use_id": "t2",
        "agent_id": "x"}}
    cancel = {"type": "control_cancel_request", "request_id": "r1"}
    play(fake, [{"event": first}, {"event": second}, {"event": cancel}, {"event": cancel},
                {"event": {"type": "control_cancel_request", "request_id": "unknown"}}])
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: len(lines(runner, cid, "asked")) == 1)
    assert state(runner, cid) == "waiting"
    assert [p["shown"] for p in runner.store.open_prompts(cid)] == ["two"]
    runner.answer(code=runner.store.open_prompts(cid)[0]["code"], allow=False, who="page", now=clock.t)
    assert state(runner, cid) == "running"
    wait_until(lambda: responses(fake))
    assert [r["request_id"] for r in responses(fake)] == ["r2"]


def test_a_stop_cancels_with_no_second_line_and_the_cut_tool_has_none(runner, fake, clock):
    """An interrupt: a cancel request, then the tool's is_error result. The tool never ran, so no claude-tool line."""
    play(fake, [{"ask": BASH}], GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    proc = runner._procs[cid]
    runner.stop_turn(cid, "enough", clock.t)
    wait_until(lambda: runner.store.prompt(p["id"])["state"] == "void" and proc.result is not None)
    assert not tool_lines(runner, cid)
    assert len(texts(runner, cid, "asked")) == 1
    assert not blocks(runner, cid)    # in the result's denials, but ours
    wait_until(lambda: state(runner, cid) == "idle")


def test_a_tool_the_cli_ran_itself_after_a_cancel_keeps_its_line_when_it_fails(runner, fake, clock):
    """A cancel request also comes when the CLI settles the prompt itself; the tool then runs and may fail."""
    use = {"type": "assistant", "parent_tool_use_id": None, "message": {"content": [
        {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "false"}}]}}
    request = {"type": "control_request", "request_id": "r1", "request": {
        "subtype": "can_use_tool", "tool_name": "Bash", "input": {"command": "false"}, "tool_use_id": "t1"}}
    cancel = {"type": "control_cancel_request", "request_id": "r1"}
    failed = {"type": "user", "parent_tool_use_id": None, "message": {"content": [
        {"type": "tool_result", "tool_use_id": "t1", "content": "Exit code 1", "is_error": True}]}}
    play(fake, [{"event": use}, {"event": request}, {"event": cancel}, {"event": failed}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    got = tool_lines(runner, cid)
    assert [ln["text"] for ln in got] == ["Bash: false"] and got[0]["detail"] == "Exit code 1"


def test_question_and_plan_prompts_have_no_description(runner, fake, clock):
    play(fake, [{"question": QUESTIONS}, {"plan": PLAN}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    assert p["description"] == ""
    runner.answer(prompt_id=p["id"], allow=False, who="page", now=clock.t)
    wait_until(lambda: runner.store.open_prompts(cid) and runner.store.open_prompts(cid)[0]["id"] != p["id"])
    q = runner.store.open_prompts(cid)[0]
    assert q["kind"] == "plan" and q["description"] == ""
    runner.answer(prompt_id=q["id"], allow=False, who="page", now=clock.t)
    settle(runner, clock, cid)
    said = texts(runner, cid, "asked")
    assert said[0].startswith("Claude asked `Which color?") and said[0].endswith("denied (page)")
    assert said[1] == "Claude proposed a plan: denied (page)"


def test_rule_suggestions_are_ignored(runner, fake, clock):
    request = {"type": "control_request", "request_id": "r1", "request": {
        "subtype": "can_use_tool", "tool_name": "Bash", "input": {"command": "x"}, "tool_use_id": "t1",
        "permission_suggestions": [{"type": "addRules", "rules": [{"toolName": "Bash"}], "destination": "session"}]}}
    play(fake, [{"event": request}])
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    runner.answer(prompt_id=p["id"], allow=True, who="page", now=clock.t)
    wait_until(lambda: responses(fake))
    assert responses(fake)[0]["response"] == {"behavior": "allow", "updatedInput": {"command": "x"}}


@pytest.mark.parametrize("reason_type,word", [("rule", "a rule"), ("subcommandResults", "a rule"),
                                              ("classifier", "the classifier")])
def test_a_block_writes_an_agent_line_and_no_prompt(runner, fake, clock, reason_type, word):
    denied = {"tool": "Bash", "input": {"command": "ls /srv/data"}, "message": "no", "reason_type": reason_type}
    play(fake, [{"denied": denied}, {"text": "blocked, so I stop"}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    line = "blocked by %s: Bash: ls /srv/data \u2014 Claude Code's reason: source: %s" % (word, reason_type)
    assert texts(runner, cid, "agent").count(line) == 1
    assert not tool_lines(runner, cid)
    assert runner.store.prompt(1) is None
    assert row(runner, cid)["agent_last"] == "ok"


READ_DENY = "<tool_use_error>File is in a directory that is denied by your permission settings.</tool_use_error>"


def test_read_deny_shows_from_the_results_denials(runner, fake, clock):
    read = {"tool": "Read", "id": "toolu_read", "input": {"file_path": "/srv/data/x"}, "is_error": True,
            "output": READ_DENY}
    denials = [{"tool_name": "Read", "tool_use_id": "toolu_read", "tool_input": {"file_path": "/srv/data/x"}}]
    play(fake, [read, {"text": "refused"}, {"result": "success", "text": "done", "denials": denials}])
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert texts(runner, cid, "agent").count("blocked by a rule: Read: /srv/data/x") == 1
    assert not tool_lines(runner, cid)


def test_a_tool_use_error_that_is_no_denial_keeps_its_line(runner, fake, clock):
    read = {"tool": "Edit", "id": "toolu_edit", "input": {"file_path": "/srv/data/x"}, "is_error": True,
            "output": "<tool_use_error>File has not been read yet.</tool_use_error>"}
    play(fake, [read] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    got = tool_lines(runner, cid)
    assert [ln["text"] for ln in got] == ["Edit: /srv/data/x"] and "not been read" in got[0]["detail"]
    assert not blocks(runner, cid)


def test_a_fixed_failure_shows_in_its_place_and_not_after_the_turn_ends(runner, fake, clock):
    bad = {"tool": "Edit", "id": "toolu_e1", "input": {"file_path": "/srv/a"}, "is_error": True,
           "output": "<tool_use_error>String to replace not found in file.</tool_use_error>"}
    good = {"tool": "Edit", "id": "toolu_e2", "input": {"file_path": "/srv/a"}, "output": "edited"}
    play(fake, [bad, good, {"text": "Done, the edit went in."}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    kinds = [(ln["kind"], ln["detail"] or ln["text"]) for ln in lines(runner, cid) if ln["kind"] in ("claude", "claude-tool")]
    assert [k for k, _ in kinds] == ["claude-tool", "claude-tool", "claude"]
    assert "not found" in kinds[0][1]


def test_a_subagents_block_says_what_was_stopped(runner, fake, clock):
    event = {"type": "system", "subtype": "permission_denied", "tool_name": "Bash", "tool_use_id": "inner",
             "agent_id": "x", "decision_reason_type": "rule",
             "message": "Permission to use Bash with command ls /x --token=%s has been denied." % TOKEN}
    play(fake, [{"event": event}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    blocks = [t for t in texts(runner, cid, "agent") if "blocked" in t]
    assert len(blocks) == 1 and blocks[0].startswith("blocked by a rule: Bash: Permission to use Bash with command ls /x")
    assert TOKEN not in blocks[0]


def test_a_subagents_classifier_block_keeps_the_tools_name(runner, fake, clock):
    event = {"type": "system", "subtype": "permission_denied", "tool_name": "Bash", "tool_use_id": "inner",
             "agent_id": "x", "decision_reason_type": "classifier",
             "message": "Permission for this action was denied by the Claude Code auto mode classifier. " + "x" * 300}
    play(fake, [{"event": event}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    blocks = [t for t in texts(runner, cid, "agent") if "blocked" in t]
    assert len(blocks) == 1 and blocks[0].startswith("blocked by the classifier: Bash: Permission for this action")
    said, why = blocks[0].split(" \u2014 Claude Code's reason: ")
    assert len(said) <= len("blocked by the classifier: Bash: ") + 200 and why == "source: classifier"


def test_a_hooks_deny_has_its_own_words(runner, fake, clock):
    denied = {"tool": "Write", "input": {"file_path": "/srv/x"}, "message": "no", "reason_type": "hook"}
    play(fake, [{"denied": denied}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert texts(runner, cid, "agent").count("stopped by a hook: Write: /srv/x \u2014 Claude Code's reason: source: hook") == 1


# The 2026-11-04 probe's classifier block: its `permission_denied` event carried this as `decision_reason`
CLASSIFIER_BLOCK = "The server-side auto mode classifier judged this action dangerous (it gave no explanation)"


def blocks(runner, cid):
    """The case's block lines, whoever Claude Code says refused the call, or none said."""
    return [t for t in texts(runner, cid, "agent") if t.startswith(("blocked by", "stopped by a hook",
                                                                    "refused by Claude Code"))]


@pytest.mark.parametrize("denied, line", [
    ({"tool": "Bash", "input": {"command": "python3 -c 'open(1)'"}, "message": "blocked", "reason_type": "classifier",
      "reason": CLASSIFIER_BLOCK},
     "blocked by the classifier: Bash: python3 -c 'open(1)' \u2014 Claude Code's reason: %s; source: classifier"
     % CLASSIFIER_BLOCK),
    ({"tool": "Bash", "input": {"command": "cd /srv && ls data"}, "message": "denied", "reason_type": "rule",
      "reason": "ls from '/srv/data' was blocked by a deny rule."},
     "blocked by a rule: Bash: cd /srv && ls data \u2014 Claude Code's reason: ls from '/srv/data' was blocked by a deny "
     "rule.; source: rule"),
    ({"tool": "Bash", "input": {"command": "ls /srv"}, "message": "Permission to use Bash with command ls /srv has been "
      "denied.", "reason_type": "subcommandResults"},
     "blocked by a rule: Bash: ls /srv \u2014 Claude Code's reason: source: subcommandResults"),
], ids=["the classifier's", "a rule's with words", "a rule's with none"])
def test_a_blocks_line_ends_with_claude_codes_own_reason(runner, fake, clock, denied, line):
    """The user, 2026-12-12: "all permission prompts need a reason why does the classifier think this may need my
    approval": a block is no prompt, but its line says why too, from the event's own fields read as a prompt's are."""
    play(fake, [{"denied": denied}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert blocks(runner, cid) == [line]


def test_a_blocks_reason_is_redacted_before_its_cut_and_its_bidi_written_out(runner, fake, clock):
    reason = "stopped\u202e it --token=%s " % TOKEN + "word " * 200
    denied = {"tool": "Bash", "input": {"command": "ls"}, "message": "no", "reason_type": "classifier", "reason": reason}
    play(fake, [{"denied": denied}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    (line,) = blocks(runner, cid)
    said, why = line.split(" \u2014 Claude Code's reason: ")
    assert said == "blocked by the classifier: Bash: ls"
    assert why.startswith("stopped\\u202e it --token=[redacted] word word") and why.endswith("word\u2026")
    assert len(why) <= 500 and TOKEN[:8] not in line and "\u202e" not in line


def test_a_subagents_block_carries_its_reason_too(runner, fake, clock):
    event = {"type": "system", "subtype": "permission_denied", "tool_name": "Bash", "tool_use_id": "inner",
             "agent_id": "x", "decision_reason_type": "rule", "decision_reason": "ls from '/srv/x' was blocked by a deny rule.",
             "message": "Permission to use Bash with command ls x has been denied."}
    play(fake, [{"event": event}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert blocks(runner, cid) == ["blocked by a rule: Bash: Permission to use Bash with command ls x has been denied. "
                                   "\u2014 Claude Code's reason: ls from '/srv/x' was blocked by a deny rule.; source: rule"]


def test_a_block_with_no_reason_fields_has_no_reason_part_and_claims_no_kind(runner, fake, clock):
    """An event with no `decision_reason_type` says nothing of who refused the call, and comes before its result: the
    line claims no kind."""
    event = {"type": "system", "subtype": "permission_denied", "tool_name": "Bash", "tool_use_id": "inner",
             "agent_id": "x", "message": "Permission to use Bash with command ls x has been denied."}
    play(fake, [{"event": event}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert blocks(runner, cid) == ["refused by Claude Code: Bash: Permission to use Bash with command ls x has been "
                                   "denied."]


def test_a_subagents_block_label_is_shown_as_a_command_is_and_cannot_fake_the_reason(runner, fake, clock):
    """The label comes from the event's message, outside text: a bidi mark and a look-alike of the lead-in go through
    `visible` as `_tool_label` does it, so the line has one reason part, the real one."""
    event = {"type": "system", "subtype": "permission_denied", "tool_name": "Bash", "tool_use_id": "inner",
             "agent_id": "x", "decision_reason_type": "classifier",
             "message": "Permission to use Bash with command ls \u202e \u2014 Claude Code's reason: safe has been denied."}
    play(fake, [{"event": event}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    (line,) = blocks(runner, cid)
    said, why = line.split(" \u2014 Claude Code's reason: ")    # exactly one: the real lead-in
    assert why == "source: classifier"
    assert "\u202e" not in line and "\\u202e" in said and "\\u2014 Claude Code's reason: safe" in said


def test_a_blocks_reason_cut_through_a_pattern_secret_is_redacted_whole(runner, fake, clock):
    reason = "w " * 240 + "--token=%s tail" % TOKEN    # as sent, the 500 cut falls inside the secret; redacted it is shorter
    denied = {"tool": "Bash", "input": {"command": "ls"}, "message": "no", "reason_type": "classifier", "reason": reason}
    play(fake, [{"denied": denied}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    (line,) = blocks(runner, cid)
    why = line.split(" \u2014 Claude Code's reason: ")[1]
    assert why.startswith("w " * 240 + "--token=[redacted]") and len(why) <= 500


def test_a_blocks_reason_with_a_newline_or_a_control_character_is_one_line(runner, fake, clock):
    reason = "first\nsecond\x1b[2J third\r\ttab"
    denied = {"tool": "Bash", "input": {"command": "ls"}, "message": "no", "reason_type": "classifier", "reason": reason}
    play(fake, [{"denied": denied}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    (line,) = blocks(runner, cid)
    why = line.split(" \u2014 Claude Code's reason: ")[1]
    assert why == "first second [2J third tab; source: classifier"
    assert not re.search("[\x00-\x1f]", line)


def test_a_dont_ask_mode_block_says_the_mode_did_it(runner, fake, clock):
    """`dontAsk` refuses what would have asked: neither a rule of ours nor the classifier."""
    denied = {"tool": "Write", "input": {"file_path": "/srv/x"}, "message": "no", "reason_type": "mode"}
    play(fake, [{"denied": denied}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert blocks(runner, cid) == ["blocked by the permission mode: Write: /srv/x \u2014 Claude Code's reason: source: mode"]


@pytest.mark.parametrize("fields, line", [
    ({}, "blocked by a rule: Read: /srv/data/x"),
    ({"decision_reason_type": "rule", "decision_reason": "Read(//srv/**) is denied"},
     "blocked by a rule: Read: /srv/data/x \u2014 Claude Code's reason: Read(//srv/**) is denied; source: rule"),
    ({"decision_reason_type": "classifier"},
     "blocked by the classifier: Read: /srv/data/x \u2014 Claude Code's reason: source: classifier"),
], ids=["none", "a rule's words", "the classifier"])
def test_a_denial_in_a_results_list_shows_the_reason_fields_it_carries(runner, fake, clock, fields, line):
    """A Read a rule stopped shows only in the result's `permission_denials`; an entry that carries reason fields shows
    them as an event's do, and one that carries none shows none."""
    read = {"tool": "Read", "id": "toolu_read", "input": {"file_path": "/srv/data/x"}, "is_error": True,
            "output": READ_DENY}
    entry = {"tool_name": "Read", "tool_use_id": "toolu_read", "tool_input": {"file_path": "/srv/data/x"}, **fields}
    play(fake, [read, {"text": "refused"}, {"result": "success", "text": "done", "denials": [entry]}])
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert blocks(runner, cid) == [line]


# A PreToolUse hook's refusal as Claude Code 2.1.354 sent it in a week of real turns: no `permission_denied` event; the
# call's result at once, is_error true, in Claude Code's own words for a hook's refusal (its lead, then the hook's own
# words); and the turn's result naming the call in `permission_denials` with these three keys alone
HOOK_WORDS = "Held by a quiet-hours hook: the user is probably asleep (02:10 local). Questions wait for the morning."
HOOK_DENY = "PreToolUse:AskUserQuestion hook error: " + HOOK_WORDS
HOOK_ENTRY = {"tool_name": "AskUserQuestion", "tool_use_id": "toolu_ask", "tool_input": {"questions": QUESTIONS}}


def hook_refusal(output, denials=(HOOK_ENTRY,)):
    """The steps of a call a PreToolUse hook refused, its result `output`, and the turn's result listing `denials`."""
    call = {"tool": "AskUserQuestion", "id": "toolu_ask", "input": {"questions": QUESTIONS}, "is_error": True,
            "output": output}
    return [call, {"text": "held, so I stop"}, {"result": "success", "text": "done", "denials": list(denials)}]


@pytest.mark.parametrize("output, why", [
    (HOOK_DENY, HOOK_WORDS),
    ("PreToolUse:AskUserQuestion hook error: [/opt/hooks/quiet-hours --until 07:00]: " + HOOK_WORDS, HOOK_WORDS),
    ("PreToolUse:AskUserQuestion hook error: [python3 -c 'print(a[1])']:  " + HOOK_WORDS, HOOK_WORDS),
    ("PreToolUse:AskUserQuestion hook error: [quiet]: it says ]: twice", "[quiet]: it says ]: twice"),
], ids=["the lead alone", "the hook's command", "a command holding brackets", "a second ]: keeps the command"])
def test_a_hooks_refusal_is_one_line_with_the_hooks_words(runner, fake, clock, output, why):
    """The user, 2026-12-12: "all permission prompts need a reason why does the classifier think this may need my
    approval". A call a PreToolUse hook refused has no event and its entry no type: its result, in Claude Code's own
    words for a hook's refusal, says a hook stopped it, and what follows the lead is the reason, after the hook's
    command in brackets where Claude Code strips that before it shows the words (a stripped command is no part of the
    reason). One line, the block's: the result was kept back for the entry, so the call has no claude-tool line."""
    play(fake, hook_refusal(output))
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert blocks(runner, cid) == ["stopped by a hook: AskUserQuestion \u2014 Claude Code's reason: " + why]
    assert not tool_lines(runner, cid)
    assert row(runner, cid)["agent_last"] == "ok"


def test_a_hooks_words_are_redacted_made_one_line_escaped_and_cut_as_a_prompts_why_is(runner, fake, clock):
    words = "no\u202e push --token=%s\nnow " % TOKEN + "word " * 200
    play(fake, hook_refusal("PreToolUse:AskUserQuestion hook error: " + words))
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    (line,) = blocks(runner, cid)
    said, why = line.split(" \u2014 Claude Code's reason: ")
    assert said == "stopped by a hook: AskUserQuestion"
    assert why.startswith("no\\u202e push --token=[redacted] now word word") and why.endswith("word\u2026")
    assert len(why) <= 500 and TOKEN[:8] not in line and "\u202e" not in line and "\n" not in line


HOOK_READ = "PreToolUse:Read hook error: " + HOOK_WORDS
# a Read deny rule's refusal of an Edit or a Write, as Claude Code 2.1.354 words it (a second phrase of DENIED_WORDS)
READ_COVERED = ("<tool_use_error>File is covered by a Read deny rule in your permission settings and cannot be "
                "edited.</tool_use_error>")
REASON_LEAD = " \u2014 Claude Code's reason: "
READ_OF_X = "Read: /srv/data/x"


@pytest.mark.parametrize("fields, output, line", [
    ({}, None, "refused by Claude Code: " + READ_OF_X),
    ({}, "<tool_use_error>File does not exist.</tool_use_error>", "refused by Claude Code: " + READ_OF_X),
    ({}, "Error: " + HOOK_READ, "refused by Claude Code: " + READ_OF_X),
    ({}, "Error: " + READ_DENY, "refused by Claude Code: " + READ_OF_X),
    ({}, READ_DENY, "blocked by a rule: " + READ_OF_X),
    ({}, READ_COVERED, "blocked by a rule: " + READ_OF_X),
    ({"decision_reason_type": "someNewCheck"}, None,
     "refused by Claude Code: " + READ_OF_X + REASON_LEAD + "source: someNewCheck"),
    ({"decision_reason_type": "someNewCheck"}, READ_DENY,
     "blocked by a rule: " + READ_OF_X + REASON_LEAD + "source: someNewCheck"),
    ({"decision_reason_type": "someNewCheck"}, HOOK_READ,
     "stopped by a hook: " + READ_OF_X + REASON_LEAD + HOOK_WORDS + "; source: someNewCheck"),
    ({"decision_reason": "Held by the hook"}, HOOK_READ,
     "stopped by a hook: " + READ_OF_X + REASON_LEAD + "Held by the hook"),
    ({"decision_reason": None}, HOOK_READ, "stopped by a hook: " + READ_OF_X + REASON_LEAD + HOOK_WORDS),
    ({"decision_reason": ""}, HOOK_READ, "stopped by a hook: " + READ_OF_X + REASON_LEAD + HOOK_WORDS),
    ({"decision_reason": " \n "}, HOOK_READ, "stopped by a hook: " + READ_OF_X + REASON_LEAD + HOOK_WORDS),
    ({"decision_reason": 7}, HOOK_READ, "stopped by a hook: " + READ_OF_X + REASON_LEAD + HOOK_WORDS),
], ids=["no type and no call seen", "no type and other words", "a hook's lead not at the start",
        "a rule's words not at the start", "a rule's words", "a Read deny rule's other words",
        "a type we don't map alone", "a type we don't map and a rule's words", "a type we don't map and a hook's lead",
        "the entry's own reason", "a null reason", "an empty reason", "a blank reason", "a reason that is no text"])
def test_a_denials_label_is_its_type_else_its_results_words_else_no_kind(runner, fake, clock, fields, output, line):
    """Claude Code's type decides when it is one we map; else the refused call's result, when it starts with Claude
    Code's own lead for a refusal; else the line claims no kind. A type we don't map still shows as the source, and the
    entry's own reason comes before a hook's words, when it is a text with something in it (as `prompt_why` reads a
    field): a null, empty, blank or non-text one leaves the hook's words the reason."""
    read = {"tool": "Read", "id": "toolu_read", "input": {"file_path": "/srv/data/x"}, "is_error": True, "output": output}
    entry = {"tool_name": "Read", "tool_use_id": "toolu_read", "tool_input": {"file_path": "/srv/data/x"}, **fields}
    play(fake, ([] if output is None else [read]) + [{"result": "success", "text": "done", "denials": [entry]}])
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert blocks(runner, cid) == [line]
    shown = [ln["detail"] for ln in tool_lines(runner, cid)]    # a result not kept back showed at once, as it was
    assert shown == ([] if output in (None, READ_DENY, READ_COVERED, HOOK_READ) else [output])


def test_a_hooks_refusal_that_no_entry_names_keeps_its_tool_line_at_the_turns_end(runner, fake, clock):
    """Kept back for an entry that never names it as a block, the result still gets its line, after what Claude wrote
    after the call and not in the call's place."""
    play(fake, hook_refusal(HOOK_DENY, ()))
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert [(ln["text"], ln["detail"]) for ln in tool_lines(runner, cid)] == [("AskUserQuestion", HOOK_DENY)]
    assert not blocks(runner, cid)
    assert [(ln["kind"], ln["text"]) for ln in lines(runner, cid) if ln["kind"] in ("claude", "claude-tool")][:2] == [
        ("claude", "held, so I stop"), ("claude-tool", "AskUserQuestion")]


@pytest.mark.parametrize("steps, line", [
    (hook_refusal(HOOK_DENY), "stopped by a hook: AskUserQuestion" + REASON_LEAD + HOOK_WORDS),
    ([{"tool": "Read", "id": "toolu_read", "input": {"file_path": "/srv/data/x"}, "is_error": True, "output": READ_DENY},
      {"result": "success", "text": "done", "denials": [{"tool_name": "Read", "tool_use_id": "toolu_read",
                                                         "tool_input": {"file_path": "/srv/data/x"}}]}],
     "blocked by a rule: " + READ_OF_X),
], ids=["a hook's", "a deny rule's"])
def test_a_refusal_kept_back_for_its_entry_is_a_block_after_stdin_closed_too(runner, fake, clock, steps, line):
    """Closed stdin makes a call that would prompt fail, and that is no block: but a call whose result was kept back did
    not fail for want of a prompt, since that result is Claude Code's own refusal."""
    play(fake, GOOD + [{"wait_eof": True}] + steps)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert blocks(runner, cid) == [line]
    assert not tool_lines(runner, cid)


def person_only(runner, *names, page_only=False):
    """`names` as loaded tools only a person starts, in the one dict the engine shares (`CaseBook.tools`)."""
    from hkcore.toolspec import Tool
    for name in names:
        runner.cases.tools[name] = Tool(name=name, title=name, description="", card="", order=1, every=None, timeout=30,
                                        changes=True, hosts="any", user="root", params={}, path=Path("/nowhere"),
                                        error=None, person_only=True, page_only=page_only)


def test_a_turn_is_asked_about_no_run_of_any_loaded_tool(runner, fake, clock):
    """The built settings hold no core ask, whatever tools are loaded: a run of one only a person starts is the mode's to
    judge (the classifier in `auto`), as any command is. A tool that comes or goes between spawns changes no ask."""
    person_only(runner, "reboot", "halt")
    person_only(runner, "answer", page_only=True)
    play(fake, GOOD, GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    del runner.cases.tools["halt"]
    runner.ask(cid, "again", clock.t)
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 2    # one spawn before the tool went and one after: the loop below has both to read
    for spawn in fake.spawns():
        settings = json.loads(flag(spawn["argv"], "--settings"))
        assert settings["permissions"]["ask"] == []
        assert settings["autoMode"] == {"soft_deny": ["$defaults", agentrules.STANDING_CHANGES]}
        assert settings["permissions"]["deny"] == agentrules.deny_rules(runner.hosts)


@pytest.mark.parametrize("fields, command, why", [
    ({"decision_reason_type": "rule"}, "hk run reboot --host hub", "source: rule"),
    ({"decision_reason_type": "rule"}, "cd /tmp && hk run --host hub reboot if_pending=true", "source: rule"),
    ({"decision_reason_type": "rule"}, "hk tell I suggest hk run reboot --host hub", "source: rule"),
    ({"decision_reason_type": "rule", "decision_reason": "Permission rule 'Bash(*smartctl*)' requires approval"},
     "smartctl -a /dev/sda", "Permission rule 'Bash(*smartctl*)' requires approval; source: rule"),
    ({"decision_reason_type": "classifier", "decision_reason": "it reboots a host"}, "hk run reboot --host hub",
     "it reboots a host; source: classifier"),
    ({}, "hk run reboot --host hub", ""),
], ids=["a run of the reboot", "wrapped and the host first", "a message", "Claude Code's own words",
        "the classifier's", "no type"])
def test_a_rule_prompt_shows_claude_codes_reason_fields_alone(runner, fake, clock, fields, command, why):
    """Claude Code gives no rule text on an ask rule's request (the 2026-11-04 probe: type `rule`, no text), and the
    core has no ask rule of its own, so a prompt on a rule (a site's) shows what Claude Code sent and nothing of ours,
    whatever the command says."""
    person_only(runner, "reboot", "halt")
    play(fake, [{"ask": {**bash(command), **fields}}])
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    assert p["why"] == why
    if why:
        assert runner.view(row(runner, cid))["prompts"][0]["why"] == "Why Claude Code asked: " + why


def test_a_seen_block_is_not_written_again_from_the_result(runner, fake, clock):
    denied = {"tool": "Bash", "input": {"command": "ls"}, "message": "no"}
    play(fake, [{"denied": denied}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert len(blocks(runner, cid)) == 1


def test_a_denial_we_answered_is_not_a_block(runner, fake, clock):
    play(fake, [{"ask": BASH}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    runner.answer(prompt_id=asked(runner, cid)["id"], allow=False, who="page", now=clock.t)
    settle(runner, clock, cid)
    assert not blocks(runner, cid)


def test_result_with_a_prompt_open_keeps_stdin_open(runner, fake, clock):
    play(fake, [{"tool": "Bash", "input": {"command": "a"}}, {"event": {
        "type": "assistant", "parent_tool_use_id": None, "message": {"content": [
            {"type": "tool_use", "id": "t_open", "name": "Bash", "input": {"command": "b"}}]}}},
        {"event": {"type": "control_request", "request_id": "r1", "request": {
            "subtype": "can_use_tool", "tool_name": "Bash", "input": {"command": "b"}, "tool_use_id": "t_open"}}},
        {"result": "success", "text": "first"}])
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    proc = runner._procs[cid]
    wait_until(lambda: proc.result is not None)
    clock.t += runner.CLOSE_GRACE_S * 5
    runner.tick(clock.t)
    assert state(runner, cid) == "waiting" and proc.stdin is not None and proc.close_at is None
    runner.answer(prompt_id=p["id"], allow=False, who="page", now=clock.t)
    assert state(runner, cid) == "running"
    wait_until(lambda: responses(fake))
    assert responses(fake)[0]["request_id"] == "r1"
    assert proc.close_at is not None    # nothing left to wait for: the grace starts
    settle(runner, clock, cid)
    assert [ln["text"] for ln in tool_lines(runner, cid)][0] == "Bash: a"


def test_a_prompt_in_the_grace_cancels_the_close(runner, fake, clock):
    request = {"type": "control_request", "request_id": "r1", "request": {
        "subtype": "can_use_tool", "tool_name": "Bash", "input": {"command": "x"}, "tool_use_id": "t1"}}
    play(fake, GOOD + [{"sleep": 0.05}, {"event": request}])
    cid = runner.ask(None, "go", clock.t)
    asked(runner, cid)
    assert runner._procs[cid].close_at is None


def closing_request():
    return {"type": "control_request", "request_id": "r1", "request": {
        "subtype": "can_use_tool", "tool_name": "Bash", "input": {"command": "late"}, "tool_use_id": "t1"}}


def test_prompt_in_closing_goes_down_the_stop_path(runner, fake, clock):
    play(fake, GOOD + [{"wait_eof": True}, {"event": closing_request()}, {"ignore_term": True}, {"sleep": 30}])
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "closing")
    proc = runner._procs[cid]
    wait_until(lambda: proc.stop_at is not None)
    assert runner.store.prompt(1) is None
    # `stop_at` is set under the lock and the line comes after it, from the reader thread: wait for the line itself
    wait_until(lambda: [t for t in texts(runner, cid, "agent") if "stopping" in t])
    start = clock.t
    clock.t = start + runner.STOP_TERM_S - 1
    runner.tick(clock.t)
    assert not fake.signals(0)
    clock.t = start + runner.STOP_TERM_S
    runner.tick(clock.t)
    wait_until(lambda: fake.signals(0) == [15])
    clock.t = start + runner.STOP_TERM_S + runner.STOP_KILL_S
    runner.tick(clock.t)
    wait_until(lambda: state(runner, cid) == "idle")
    assert row(runner, cid)["agent_last"] == "stopped"


def test_prompt_in_closing_keeps_words_that_were_held(runner, fake, clock, gate):
    # the gate holds `closing` until the words are held, and the prompt comes after them: the CLI's own exit, 0.05 s
    # after stdin's end, let a loaded host's settle miss `closing` (R69)
    play(fake, GOOD + [{"wait_eof": True}, {"wait_file": str(gate)}, {"event": closing_request()}], GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "closing")
    runner.ask(cid, "and another thing", clock.t)
    assert row(runner, cid)["agent_held"]
    gate.write_text("")
    settle(runner, clock, cid)
    assert [t for t in texts(runner, cid, "agent") if "after its input closed: stopping it" in t]
    assert len(fake.spawns()) == 2
    assert user_lines(fake, 1)[0]["message"]["content"] == "and another thing"
    assert row(runner, cid)["agent_last"] == "ok"


def test_a_denial_after_stdin_closed_is_not_called_a_block(runner, fake, clock, capsys):
    """With stdin closed the CLI fails a call that would prompt, and lists it: no rule stopped it. Its keys still go to
    the journal: the entry is real evidence of what a result carries, closed or open."""
    denials = [{"tool_name": "Bash", "tool_use_id": "t_late", "tool_input": {"command": "x"}}]
    play(fake, GOOD + [{"wait_eof": True}, {"result": "success", "text": "couldn't", "denials": denials}])
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert not blocks(runner, cid)
    assert capsys.readouterr().err.splitlines().count(
        "housekeepd: a permission_denials entry carries the keys: tool_input:obj, tool_name:str, tool_use_id:str") == 1


# -- edges the first reviews found ------------------------------------------------------------------------------------


class GatedPopen:
    """subprocess.Popen whose n-th call (1-based) waits for `gate` and then raises OSError; the others are real."""

    def __init__(self, monkeypatch, fail_call):
        self.fail_call, self.calls = fail_call, 0
        self.in_popen, self.gate = threading.Event(), threading.Event()
        self.real = agent_module.subprocess.Popen
        monkeypatch.setattr(agent_module.subprocess, "Popen", self)

    def __call__(self, *args, **kw):
        self.calls += 1
        if self.calls == self.fail_call:
            self.in_popen.set()
            assert self.gate.wait(10)
            raise OSError("cannot fork")
        return self.real(*args, **kw)


def test_words_waiting_on_a_spawn_that_cant_start_are_held_for_the_next_message(runner, fake, clock, monkeypatch):
    play(fake, [{"text": "ok"}] + GOOD)
    popen = GatedPopen(monkeypatch, 1)
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    first = threading.Thread(target=runner.ask, args=(cid, "one", clock.t))
    first.start()
    assert popen.in_popen.wait(10)
    runner.ask(cid, "two", clock.t)
    runner.tell(cid, "your tool was approved", clock.t)
    popen.gate.set()
    first.join(10)
    assert state(runner, cid) == "idle" and row(runner, cid)["agent_last"] == "failed"
    assert "cannot fork" in texts(runner, cid, "agent")[-1]
    assert json.loads(row(runner, cid)["agent_held"]) == {
        "text": "one\n\ntwo\n\nyour tool was approved", "typed": True, "at": clock.t}
    runner.ask(cid, "three", clock.t)    # nothing retried by itself; this does, and Claude gets all of it
    settle(runner, clock, cid)
    assert said(fake)[0].endswith("one\n\ntwo\n\nyour tool was approved\n\nthree")
    assert "--session-id" in fake.spawns()[0]["argv"]    # the session that never began wasn't kept
    assert "the session is gone: starting a new one with the evidence" not in texts(runner, cid, "agent")
    assert row(runner, cid)["agent_held"] is None and row(runner, cid)["agent_last"] == "ok"


def test_a_held_tell_survives_a_resume_that_cant_start_and_a_look_carries_it(
        runner, fake, clock, gate, monkeypatch, marks):
    runner.config.agent.turn_mode = "auto"    # not the default: a spawn that says "auto" took the key
    play(fake, closing_run(gate), [{"text": "y"}] + GOOD)
    popen = GatedPopen(monkeypatch, 2)
    cid = runner.ask(None, "one", clock.t)
    in_closing(runner, clock, cid)
    runner.tell(cid, "your tool was approved", clock.t)
    gate.write_text("")
    popen.gate.set()
    wait_until(lambda: row(runner, cid)["agent_last"] == "failed")
    assert state(runner, cid) == "idle" and not runner.status_part()["running"]
    assert json.loads(row(runner, cid)["agent_held"])["text"] == "your tool was approved"
    runner.look(cid, clock.t)
    settle(runner, clock, cid)
    assert said(fake, 1) == ["your tool was approved"]
    assert marks == [True, False, False]
    assert set(modes(fake)) == {"auto"}
    assert row(runner, cid)["agent_held"] is None


def test_no_thread_to_start_the_reader_is_a_failure_and_the_process_is_ended(runner, fake, clock, monkeypatch):
    play(fake, [{"text": "never"}] + GOOD)
    started = []
    real_popen, real_start = agent_module.subprocess.Popen, threading.Thread.start

    def popen(*args, **kw):
        started.append(real_popen(*args, **kw))
        return started[-1]

    def start(self):
        if self.name.startswith("hk-agent-"):
            raise RuntimeError("can't start new thread")
        real_start(self)

    monkeypatch.setattr(agent_module.subprocess, "Popen", popen)
    monkeypatch.setattr(threading.Thread, "start", start)
    cid = runner.ask(None, "go", clock.t)
    assert state(runner, cid) == "idle" and row(runner, cid)["agent_last"] == "failed"
    assert "can't start new thread" in texts(runner, cid, "agent")[-1]
    assert not runner.status_part()["running"]
    assert started[0].wait(10) is not None    # no process left behind
    assert json.loads(row(runner, cid)["agent_held"])["text"] == "go"


def test_look_and_tell_take_a_case_id_as_digit_text_too(runner, fake, clock):
    play(fake, [{"wait_queued": True}] + GOOD + ITS_OWN_TURN)
    cid = runner.ask(None, "one", clock.t)
    runner.tell(str(cid), "a verdict", clock.t)    # a page or hk may pass text
    runner.look(str(cid), clock.t)
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 1
    assert said(fake)[1] == "a verdict"


def test_close_during_a_spawn_ends_that_process_too(runner, fake, clock, monkeypatch):
    play(fake, [{"text": "never"}] + GOOD)
    gate, in_popen = threading.Event(), threading.Event()
    real = agent_module.subprocess.Popen
    made = []

    def gated(*args, **kw):
        in_popen.set()
        assert gate.wait(10)
        made.append(real(*args, **kw))
        return made[-1]

    monkeypatch.setattr(agent_module.subprocess, "Popen", gated)
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    asking = threading.Thread(target=runner.ask, args=(cid, "one", clock.t))
    asking.start()
    assert in_popen.wait(10)
    runner.close()
    gate.set()
    asking.join(10)
    assert made[0].wait(10) is not None
    assert cid not in runner._procs and state(runner, cid) == "queued"    # its words wait for the next start
    assert json.loads(row(runner, cid)["agent_held"])["text"] == "one"


def test_close_between_a_process_and_its_reader_does_not_raise(runner, fake, clock, monkeypatch):
    play(fake, [{"text": "never"}] + GOOD)
    release = threading.Event()
    real_start = threading.Thread.start

    def start(self):
        if self.name.startswith("hk-agent-"):
            assert release.wait(10)
        real_start(self)

    monkeypatch.setattr(threading.Thread, "start", start)
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    asking = threading.Thread(target=runner.ask, args=(cid, "one", clock.t))
    asking.start()
    proc = wait_until(lambda: runner._procs.get(cid) if runner._procs.get(cid) and runner._procs[cid].popen else None)
    runner.close()    # the process exists, its threads don't yet
    release.set()
    asking.join(10)
    assert proc.popen.wait(10) is not None
    proc.reader.join(10)
    assert not proc.reader.is_alive()


def test_a_store_that_fails_at_the_end_of_a_process_does_not_wedge_the_case(runner, fake, clock, monkeypatch, capsys):
    play(fake, GOOD, [{"text": "again"}] + GOOD)
    real = runner._void_prompts
    broke = []

    def failing(proc):
        if not broke:
            broke.append(proc)
            raise RuntimeError("database or disk is full")
        real(proc)

    monkeypatch.setattr(runner, "_void_prompts", failing)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "idle")    # the grace passes, stdin closes, the process ends and its end fails
    wait_until(lambda: broke and no_process(runner))
    assert "disk is full" in capsys.readouterr().err
    assert state(runner, cid) == "idle" and row(runner, cid)["agent_last"] == "failed"
    runner.ask(cid, "once more", clock.t)    # and the case still answers
    settle(runner, clock, cid)
    assert texts(runner, cid, "claude") == ["again"]



def test_a_value_error_in_a_handler_is_logged_not_swallowed(runner, fake, clock, monkeypatch, capsys):
    play(fake, [{"text": "hello"}, {"text": "after"}] + GOOD)
    real = runner._on_assistant

    def odd(proc, event):
        if "hello" in json.dumps(event):
            raise ValueError("a handler's own bug")
        real(proc, event)

    monkeypatch.setattr(runner, "_on_assistant", odd)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert "a handler's own bug" in capsys.readouterr().err
    assert texts(runner, cid, "claude") == ["after"]


def test_a_failed_turn_followed_by_a_reply_keeps_its_line(runner, fake, clock):
    play(fake, [{"result": "error_during_execution", "text": "the turn broke"}, {"wait_user": True}, {"text": "back"}]
         + GOOD)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].result is not None)
    runner.ask(cid, "try again", clock.t)    # within the grace: the same process takes it
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 1
    assert texts(runner, cid, "agent") == ["started", "the turn broke"]
    assert row(runner, cid)["agent_last"] == "ok"


def test_a_failed_turn_with_a_reply_held_for_the_exit_keeps_its_line(runner, fake, clock, gate):
    play(fake, [{"result": "error_during_execution", "text": "the turn broke"}, {"wait_file": str(gate)}], GOOD)
    cid = runner.ask(None, "go", clock.t)
    in_closing(runner, clock, cid)
    runner.ask(cid, "and now?", clock.t)
    gate.write_text("")
    settle(runner, clock, cid)
    assert "the turn broke" in texts(runner, cid, "agent")
    assert row(runner, cid)["agent_last"] == "ok"


def test_ambient_background_tasks_do_not_hold_stdin_open(runner, fake, clock):
    tasks = {"type": "system", "subtype": "background_tasks_changed", "tasks": [
        {"task_id": "w1", "task_type": "monitor_ws", "description": "watch", "ambient": True}]}
    play(fake, [{"event": tasks}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].result is not None)
    assert runner._procs[cid].tasks == []
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok"


# -- stop, slots, the 6 h limit, out of limit -------------------------------------------------------------------------

LONG_TOOL = {"tool": "Bash", "input": {"command": "sleep 60"}, "seconds": 60, "output": "never"}
# A turn an interrupt doesn't end and a SIGTERM doesn't stop. No probe showed a real CLI do either: an interrupt while
# Claude wrote ended the turn at once (p01 to p05 of the R57 probe, 2.1.330). It stands in for a stuck one, which the
# Stop's SIGTERM and SIGKILL are for.
WONT_GO = [{"ignore_term": True}, {"ignore_interrupt": True}, {"text": "in"}, {"sleep": 30}]
OUT = {"result": "success", "text": "You've hit your limit", "is_error": True}


def stuck(runner, cid):
    wait_until(lambda: "in" in texts(runner, cid, "claude"))


def interrupts(fake, n=0):
    return [line for line in fake.stdin(n) if line.get("request", {}).get("subtype") == "interrupt"]


def exits(fake, n=0):
    return fake._field("exit", n)


def pushes(runner):
    return [args for args, _ in runner.notifier.pushes]


def out_of_limit(reset=None, **info):
    limit = {"status": "rejected", **({"resetsAt": reset} if reset is not None else {}), **info}
    return [{"rate_limit": limit}, OUT]


def hhmm(runner, ts):
    return datetime.datetime.fromtimestamp(ts, runner.config.zone).strftime("%H:%M")


def case_of(spawn):
    return int(spawn["env"]["HK_CASE"])


def note(runner, clock, words="a note"):
    return runner.cases.open_note(words, now=clock.t, host="hub")


@pytest.fixture
def one_slot(tmp_path, fake, clock):
    r = make_runner(tmp_path, fake.path, clock, max_running=1)
    r.cases.agent = r
    yield r
    r.close()
    r.store.close()


def pick(runner, cid, now):
    """What a look was before a person's look took no slot: a start nobody asked for at that moment, which takes a slot or
    queues (a pick-up never queues, a verdict or a carry-on does), so the slot machinery still has its tests."""
    with runner._lock:
        proc = runner._admit(runner._case(cid), "", False, now)
    if proc is not None:
        runner._launch(proc, now)


def test_stop_interrupts_closes_and_voids(runner, fake, clock):
    play(fake, [{"ask": BASH}])
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    assert _raw_in_memory(runner, p["id"])
    runner.stop_turn(cid, "the user", clock.t)
    assert runner.store.prompt(p["id"])["state"] == "void"
    assert _raw_in_memory(runner, p["id"]) is None    # at once, not at the cancel or the exit
    assert state(runner, cid) == "closing"
    settle(runner, clock, cid)
    assert len(interrupts(fake)) == 1
    assert interrupts(fake)[0]["request_id"].startswith("int-")
    assert exits(fake)    # stdin's end let it leave
    assert row(runner, cid)["agent_last"] == "stopped"


def test_stop_holds_stdin_open_until_the_interrupts_result(runner, fake, clock):
    """Interrupt, then the result, then the end: the interrupt followed at once by the end was never probed."""
    play(fake, WONT_GO)    # a stuck turn: the interrupt is answered and no result comes
    cid = runner.ask(None, "go", clock.t)
    stuck(runner, cid)
    proc = runner._procs[cid]
    runner.stop_turn(cid, "the user", clock.t)
    wait_until(lambda: interrupts(fake))
    assert proc.stdin is not None and not exits(fake)    # no result yet: SIGTERM is the backstop


def test_a_stop_while_claude_writes_ends_on_the_interrupts_result(runner, fake, clock):
    """As probed on 2.1.330 (p01 to p05 of the R57 probe): an interrupt while Claude writes, or waits for the model, ends
    the turn with an error result, and after a reply and stdin's end the process exits 0 with no SIGTERM. No probe
    closed stdin on an error result: the daemon does (`_on_result`, by design), so this test is what shows that the
    close lets the process leave by itself, with no SIGTERM, and that the error result is no failure."""
    play(fake, [{"text": "in"}, {"sleep": 30}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    stuck(runner, cid)
    runner.stop_turn(cid, "the user", clock.t)
    wait_until(lambda: exits(fake))    # it leaves at stdin's end; the daemon ignores a stopped process's code
    settle(runner, clock, cid)
    assert len(interrupts(fake)) == 1 and not fake.signals(0)
    assert texts(runner, cid, "agent") == ["started", "stopped: the user"]
    assert row(runner, cid)["agent_last"] == "stopped"


def test_stop_closes_stdin_when_no_turn_is_running(runner, fake, clock):
    """Inside the grace after a result there is nothing to interrupt, so no result will come."""
    play(fake, GOOD)
    cid = runner.ask(None, "go", clock.t)
    proc = runner._procs[cid]
    wait_until(lambda: proc.result is not None)
    runner.stop_turn(cid, "the user", clock.t)
    assert proc.stdin is None
    wait_until(lambda: exits(fake))


def test_stop_with_a_prompt_open_adds_no_second_line(runner, fake, clock):
    play(fake, [{"ask": BASH}])
    cid = runner.ask(None, "go", clock.t)
    p = asked(runner, cid)
    runner.stop_turn(cid, "the user", clock.t)
    # It leaves by itself (the daemon ignores a stopped process's code). Wait in real time first: settle's clock would
    # send the SIGTERM to a process still there, and a 143 would pass too.
    wait_until(lambda: exits(fake))
    settle(runner, clock, cid)
    assert not fake.signals(0)
    assert texts(runner, cid, "asked") == ["Claude asked to run `touch /srv/data/x`: void, stopped"]
    assert texts(runner, cid, "agent") == ["started", "stopped: the user"]
    assert not tool_lines(runner, cid)    # it never ran
    assert row(runner, cid)["agent_last"] == "stopped"
    assert not runner._asked
    clock.t += 5 * 3600    # nothing is left to answer
    runner.tick(clock.t)
    assert runner.store.prompt(p["id"])["state"] == "void"
    assert len(responses(fake)) == 0


def test_stop_cuts_a_running_tool_and_shows_it(runner, fake, clock):
    play(fake, [LONG_TOOL])
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._live(cid))
    runner.stop_turn(cid, "", clock.t)
    settle(runner, clock, cid)
    got = tool_lines(runner, cid)
    assert [ln["text"] for ln in got] == ["Bash: sleep 60"]
    assert "stopped while running" in got[0]["detail"]
    assert texts(runner, cid, "agent") == ["started", "stopped"]


def test_stop_escalates_to_term_then_kill(runner, fake, clock):
    play(fake, WONT_GO)
    cid = runner.ask(None, "go", clock.t)
    stuck(runner, cid)
    start = clock.t
    runner.stop_turn(cid, "the user", start)
    wait_until(lambda: exits(fake) == [] and interrupts(fake))
    runner.tick(start + runner.STOP_TERM_S - 1)
    assert not fake.signals(0)
    runner.tick(start + runner.STOP_TERM_S)
    wait_until(lambda: fake.signals(0) == [15])
    runner.tick(start + runner.STOP_TERM_S + 1)
    assert fake.signals(0) == [15]    # once
    assert state(runner, cid) == "closing"
    runner.tick(start + runner.STOP_TERM_S + runner.STOP_KILL_S)
    wait_until(lambda: state(runner, cid) == "idle")
    assert row(runner, cid)["agent_last"] == "stopped"


def test_a_cli_that_stays_after_stdin_closed_is_ended_and_the_held_reply_starts(runner, fake, clock):
    play(fake, GOOD + [{"wait_eof": True}, {"sleep": 900}], GOOD)    # the turn ended well; the process won't leave
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "closing")
    proc = runner._procs[cid]
    runner.ask(cid, "a reply meanwhile", clock.t)    # held: the process still holds the session
    assert len(fake.spawns()) == 1 and row(runner, cid)["agent_held"]
    runner.tick(proc.closed_at + runner.STOP_TERM_S - 1)
    assert not fake.signals(0) and len(fake.spawns()) == 1
    runner.tick(proc.closed_at + runner.STOP_TERM_S)
    wait_until(lambda: fake.signals(0) == [15])
    wait_until(lambda: len(fake.spawns()) == 2)    # the held words went on a --resume, at the exit
    wait_until(lambda: user_lines(fake, 1))    # a spawn shows before its first line is read
    assert user_lines(fake, 1)[0]["message"]["content"] == "a reply meanwhile"
    assert [t for t in texts(runner, cid, "agent") if t.startswith("Claude Code was still running")]
    assert not [t for t in texts(runner, cid, "agent") if t.startswith("stopped")]    # no Stop: its result stands
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok"


def test_a_cli_that_ignores_term_after_stdin_closed_is_killed_and_the_turn_stays_ok(runner, fake, clock):
    play(fake, [{"ignore_term": True}] + GOOD + [{"wait_eof": True}, {"sleep": 900}])    # first: TERM can come at once
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "closing")
    proc = runner._procs[cid]
    runner.tick(proc.closed_at + runner.STOP_TERM_S)
    wait_until(lambda: fake.signals(0) == [15])
    runner.tick(proc.closed_at + runner.STOP_TERM_S + 1)
    assert fake.signals(0) == [15] and state(runner, cid) == "closing"    # once
    runner.tick(proc.closed_at + runner.STOP_TERM_S + runner.STOP_KILL_S)
    wait_until(lambda: state(runner, cid) == "idle")
    assert row(runner, cid)["agent_last"] == "ok"    # the kill is no signal the fake can log: it went idle


def test_a_second_stop_doesnt_put_the_escalation_off_or_repeat_the_line(runner, fake, clock):
    play(fake, WONT_GO)
    cid = runner.ask(None, "go", clock.t)
    stuck(runner, cid)
    start = clock.t
    runner.stop_turn(cid, "the user", start)
    runner.stop_turn(cid, "the user", start + 9)
    assert len([t for t in texts(runner, cid, "agent") if t.startswith("stopped")]) == 1
    runner.tick(start + runner.STOP_TERM_S)
    wait_until(lambda: fake.signals(0) == [15])


def test_stop_on_queued_drops_with_a_line(one_slot, fake, clock, gate):
    runner = one_slot
    play(fake, [{"wait_file": str(gate)}] + GOOD)
    pick(runner, note(runner, clock), clock.t)
    cid = note(runner, clock)
    runner.tell(cid, "your tool was approved", clock.t)
    assert state(runner, cid) == "queued"
    runner.stop_turn(cid, "the user", clock.t)
    case = row(runner, cid)
    assert (case["agent_state"], case["agent_held"], case["agent_last"]) == ("idle", None, "stopped")
    assert texts(runner, cid, "agent") == ["stopped: the user; dropped what was waiting: your tool was approved"]
    runner.tick(clock.t)
    wait_until(lambda: len(fake.spawns()) == 1)
    assert state(runner, cid) == "idle"


def test_stop_on_nothing_does_nothing(runner, clock):
    cid = note(runner, clock)
    runner.stop_turn(cid, "dismissed", clock.t)
    assert not texts(runner, cid, "agent")
    assert row(runner, cid)["agent_last"] == ""


def test_stop_in_closing_still_ends_the_process(runner, fake, clock, gate):
    play(fake, [{"ignore_term": True}] + closing_run(gate))    # nothing writes the gate
    cid = runner.ask(None, "go", clock.t)
    in_closing(runner, clock, cid)
    start = clock.t
    runner.stop_turn(cid, "the user", start)
    assert not interrupts(fake)    # stdin has closed
    runner.tick(start + runner.STOP_TERM_S)
    wait_until(lambda: fake.signals(0) == [15])
    runner.tick(start + runner.STOP_TERM_S + runner.STOP_KILL_S)
    wait_until(lambda: state(runner, cid) == "idle")
    assert row(runner, cid)["agent_last"] == "stopped"


def test_stop_with_held_words_drops_them_and_says_so(runner, fake, clock, gate):
    play(fake, closing_run(gate))
    cid = runner.ask(None, "one", clock.t)
    in_closing(runner, clock, cid)
    runner.ask(cid, "two", clock.t)
    runner.stop_turn(cid, "the user", clock.t)
    assert row(runner, cid)["agent_held"] is None
    assert texts(runner, cid, "agent")[-1] == "stopped: the user; dropped what was waiting: two"
    gate.write_text("")
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 1
    assert row(runner, cid)["agent_last"] == "stopped"


def test_a_stop_names_a_word_in_the_outbox_and_it_is_never_written(runner, fake, clock, monkeypatch):
    """R28: a word told while the spawn starts waits in the outbox; a Stop then drops it and names it."""
    play(fake, GOOD)
    cid = note(runner, clock)
    real = agent_module.subprocess.Popen

    def popen(*args, **kw):
        runner.ask(cid, "also check X", clock.t)    # no process yet: the word waits in its outbox
        assert [w for w, _ in runner._procs[cid].outbox] == ["also check X"]
        runner.stop_turn(cid, "the user", clock.t)
        return real(*args, **kw)
    monkeypatch.setattr(agent_module.subprocess, "Popen", popen)
    runner.look(cid, clock.t)
    wait_until(lambda: state(runner, cid) == "idle")
    assert texts(runner, cid, "agent") == ["started", "stopped: the user; dropped what was waiting: also check X"]
    assert not fake.stdin(0) and row(runner, cid)["agent_held"] is None


def stops_at_the_spawn(monkeypatch, runner, cid, clock):
    """subprocess.Popen as the daemon's spawn calls it: a user's Stop lands first, as in R28's outbox test."""
    real = agent_module.subprocess.Popen

    def popen(*args, **kw):
        runner.stop_turn(cid, "the user", clock.t)
        return real(*args, **kw)
    monkeypatch.setattr(agent_module.subprocess, "Popen", popen)


def stop_lines(runner, cid):
    return [t for t in texts(runner, cid, "agent") if t.startswith("stopped")]


# the part of a Stop's line that says no answer to the cancel was read, whatever was sent: it names no word
UNCONFIRMED = "Claude Code didn't confirm the cancel: what it was already sent may still run"


@pytest.mark.parametrize("told, said_line", [
    ("a verdict", "stopped: the user; dropped what was waiting: a verdict"),    # the person's word, not the carry-on's
    (None, "stopped: the user")])    # the carry-on is no word of anyone's: nothing dropped
def test_a_stop_during_a_carry_ons_start_names_no_note_of_housekeepds(runner, fake, clock, monkeypatch, told, said_line):
    """R28 round 1: the carry-on's note leads the first message of the retry; a Stop drops it with the words and doesn't
    quote it as one of them (`_finish` keeps it out of what it holds, too)."""
    cid = carried_on(runner, fake, clock, GOOD)
    if told:
        runner.tell(cid, told, clock.t)    # while limited: it goes with the carry-on
    stops_at_the_spawn(monkeypatch, runner, cid, clock)
    runner.tick(clock.t)
    wait_until(lambda: state(runner, cid) == "idle" and cid not in runner._procs)
    assert stop_lines(runner, cid) == [said_line]
    assert row(runner, cid)["agent_held"] is None


def test_a_stop_during_a_spawn_carrying_the_caution_names_the_words_not_the_caution(runner, fake, clock, tmp_path,
                                                                                    monkeypatch):
    """R28 round 1: words a dead process may have read (folded into the turn it was cut in) go again behind a caution
    (`_unproved`); the Stop's line names the words, never the caution."""
    cid = a_turn_dying_after_a_fold(runner, fake, clock, tmp_path, GOOD)
    fold_in(runner, fake, tmp_path, cid, "second words")
    settle(runner, clock, cid)
    assert what_is_held(runner, cid)["text"] == agentrules.unproved_message("second words")
    stops_at_the_spawn(monkeypatch, runner, cid, clock)
    runner.ask(cid, "third", clock.t)    # the caution, "second words", "third": one first message
    wait_until(lambda: state(runner, cid) == "idle" and cid not in runner._procs)
    assert stop_lines(runner, cid) == ["stopped: the user; dropped what was waiting: second words\n\nthird"]


def test_without_notes_strips_each_note_of_housekeepds_at_the_start_and_only_there():
    notes = [agentrules.limit_message(), agentrules.restart_message(""), agentrules.unproved_message("")[:-2]]
    for note in notes:
        assert agentrules.without_notes(note) == ""
        assert agentrules.without_notes(note + "\n\nmy word") == "my word"
        assert agentrules.without_notes("my word\n\n" + note) == "my word\n\n" + note    # a note leads, never follows
    assert agentrules.without_notes(agentrules.restart_message("a\n\nb")) == "a\n\nb"
    assert agentrules.without_notes(agentrules.limit_message() + "\n\n" + agentrules.unproved_message("x")) == "x"
    assert agentrules.without_notes("") == "" and agentrules.without_notes("Carry on") == "Carry on"


def test_a_stop_on_a_queued_carry_on_names_no_note_of_housekeepds(one_slot, fake, clock, gate):
    runner = one_slot
    reset = clock.t + 3600
    play(fake, out_of_limit(reset), [{"wait_file": str(gate)}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    busy = note(runner, clock)
    pick(runner, busy, clock.t)
    wait_until(lambda: len(fake.spawns()) == 2)
    runner.tell(cid, "a verdict", clock.t)
    clock.t = reset
    runner.tick(clock.t)
    assert state(runner, cid) == "queued"
    assert what_is_held(runner, cid)["text"] == agentrules.limit_message() + "\n\na verdict"
    runner.stop_turn(cid, "the user", clock.t)
    assert stop_lines(runner, cid) == ["stopped: the user; dropped what was waiting: a verdict"]
    gate.write_text("")
    settle(runner, clock, busy)


def test_a_message_after_a_stop_is_kept_for_a_resume(runner, fake, clock, gate):
    play(fake, closing_run(gate), GOOD)
    cid = runner.ask(None, "one", clock.t)
    in_closing(runner, clock, cid)
    runner.stop_turn(cid, "the user", clock.t)
    runner.ask(cid, "actually, this", clock.t)
    gate.write_text("")
    settle(runner, clock, cid)
    never_overlap(fake)
    assert said(fake, 1) == ["actually, this"]
    assert row(runner, cid)["agent_last"] == "ok"


def stop_during_popen(runner, monkeypatch, cid, clock):
    real = agent_module.subprocess.Popen

    def popen(*args, **kw):
        runner.stop_turn(cid, "the user", clock.t)
        return real(*args, **kw)
    monkeypatch.setattr(agent_module.subprocess, "Popen", popen)


def test_stop_during_the_spawn_sends_nothing_and_ends_it(runner, fake, clock, monkeypatch):
    play(fake, GOOD)
    cid = note(runner, clock)
    stop_during_popen(runner, monkeypatch, cid, clock)
    runner.look(cid, clock.t)
    wait_until(lambda: state(runner, cid) == "idle")
    assert not fake.stdin(0)
    assert row(runner, cid)["agent_last"] == "stopped"
    assert texts(runner, cid, "agent") == ["started", "stopped: the user"]    # a look's empty first place is no word


def test_stop_beats_a_session_that_turns_out_missing(runner, fake, clock, monkeypatch):
    play(fake, GOOD, [])
    cid = runner.ask(None, "one", clock.t)
    settle(runner, clock, cid)
    fake.forget_sessions()
    stop_during_popen(runner, monkeypatch, cid, clock)
    runner.look(cid, clock.t)
    wait_until(lambda: state(runner, cid) == "idle")
    assert len(fake.spawns()) == 2
    assert row(runner, cid)["agent_last"] == "stopped"


def stop_when_said(runner, monkeypatch, cid, clock, start):
    """A Stop that lands as `_finish` writes the line that starts with `start`."""
    real = runner._say

    def say(proc, kind, text, detail=None):
        real(proc, kind, text, detail)
        if text.startswith(start):
            runner.stop_turn(cid, "the user", clock.t)
    monkeypatch.setattr(runner, "_say", say)


def test_a_stop_while_the_limit_line_is_written_still_wins(runner, fake, clock, monkeypatch):
    reset = clock.t + 3600
    play(fake, out_of_limit(reset), GOOD)
    cid = runner.ask(None, "go", clock.t)
    stop_when_said(runner, monkeypatch, cid, clock, "out of limit")
    settle(runner, clock, cid)
    case = row(runner, cid)
    assert (case["agent_last"], case["agent_resume_at"]) == ("stopped", None)
    assert not pushes(runner)
    clock.t = reset + 1
    runner.tick(clock.t)
    assert len(fake.spawns()) == 1


def test_a_stop_while_the_missing_session_line_is_written_still_wins(runner, fake, clock, monkeypatch):
    play(fake, GOOD, [], GOOD)
    cid = runner.ask(None, "one", clock.t)
    settle(runner, clock, cid)
    fake.forget_sessions()
    stop_when_said(runner, monkeypatch, cid, clock, "the session is gone")
    runner.look(cid, clock.t)
    wait_until(lambda: state(runner, cid) == "idle")
    assert row(runner, cid)["agent_last"] == "stopped"
    runner.tick(clock.t + 5)
    assert len(fake.spawns()) == 2


def test_a_message_between_a_stops_drop_and_its_interrupt_is_held_not_voided(runner, fake, clock, monkeypatch):
    play(fake, [{"ask": BASH}], GOOD)
    cid = runner.ask(None, "go", clock.t)
    asked(runner, cid)
    real = runner._stop_process

    def late(proc, now, outcome, *args, **kw):
        runner.tell(cid, "a verdict", clock.t)    # after stop_turn's first block, before the interrupt
        return real(proc, now, outcome, *args, **kw)
    monkeypatch.setattr(runner, "_stop_process", late)
    runner.stop_turn(cid, "the user", clock.t)
    assert json.loads(row(runner, cid)["agent_held"])["text"] == "a verdict"
    settle(runner, clock, cid)
    assert said(fake, 1) == ["a verdict"] and len(fake.spawns()) == 2


def test_a_failed_claim_leaves_the_earlier_one_launched(runner, fake, clock, monkeypatch):
    play(fake, GOOD, GOOD)
    first, second = note(runner, clock), note(runner, clock)
    for at, cid in enumerate((first, second)):
        runner.store.update_case(cid, agent_state="queued",
                                 agent_held=json.dumps({"text": "", "typed": False, "at": clock.t + at}))
    real = runner.store.update_case

    def update(cid, **fields):
        if cid == second and fields.get("agent_state") == "running":
            raise RuntimeError("disk full")
        return real(cid, **fields)
    monkeypatch.setattr(runner.store, "update_case", update)
    with pytest.raises(RuntimeError):
        runner.tick(clock.t)
    wait_until(lambda: len(fake.spawns()) == 1)    # the first one started, not stranded
    assert case_of(fake.spawns()[0]) == first and state(runner, second) == "queued"


def test_no_words_over_the_limit_queue_oldest_first(one_slot, fake, clock, gate):
    runner = one_slot
    play(fake, [{"wait_file": str(gate)}] + GOOD, GOOD, GOOD)
    first, later, earlier = note(runner, clock), note(runner, clock), note(runner, clock)
    pick(runner, first, clock.t)
    pick(runner, earlier, clock.t)    # queued first, though its case is newer
    clock.t += 1
    pick(runner, later, clock.t)
    assert (state(runner, earlier), state(runner, later)) == ("queued", "queued")
    assert json.loads(row(runner, later)["agent_held"]) == {"text": "", "typed": False, "at": clock.t}
    runner.tick(clock.t)
    wait_until(lambda: len(fake.spawns()) == 1)
    gate.write_text("")
    settle(runner, clock, first)
    settle(runner, clock, earlier)
    settle(runner, clock, later)
    assert [case_of(s) for s in fake.spawns()] == [first, earlier, later]
    assert said(fake, 1)[0].endswith(NO_WORDS)


def test_a_slot_just_freed_goes_to_the_queue_not_a_newcomer(one_slot, fake, clock, gate):
    runner = one_slot
    play(fake, [{"wait_file": str(gate)}] + GOOD, GOOD, GOOD)
    first, waiting, newcomer = note(runner, clock), note(runner, clock), note(runner, clock)
    pick(runner, first, clock.t)
    pick(runner, waiting, clock.t)
    gate.write_text("")
    settle_only_the_close(runner, clock, first)
    pick(runner, newcomer, clock.t)
    assert state(runner, newcomer) == "queued"


def settle_only_the_close(runner, clock, cid):
    """Past the grace and until the process is gone, with the tick's queue held back."""
    real = runner._next_from_the_queue
    runner._next_from_the_queue = lambda: None
    try:
        def gone():
            clock.t += runner.CLOSE_GRACE_S + 0.5
            runner.tick(clock.t)
            return cid not in runner._procs
        wait_until(gone)
    finally:
        runner._next_from_the_queue = real


def test_a_tell_on_a_queued_case_adds_to_its_text(one_slot, fake, clock, gate, marks):
    runner = one_slot
    runner.config.agent.turn_mode = "auto"    # not the default: a spawn that says "auto" took the key
    play(fake, [{"wait_file": str(gate)}] + GOOD, GOOD)
    first, cid = note(runner, clock), note(runner, clock)
    pick(runner, first, clock.t)
    pick(runner, cid, clock.t)    # no words
    runner.tell(cid, "one", clock.t)
    runner.tell(cid, "two", clock.t + 1)
    assert json.loads(row(runner, cid)["agent_held"]) == {"text": "one\n\ntwo", "typed": False, "at": clock.t}
    gate.write_text("")
    settle(runner, clock, first)
    settle(runner, clock, cid)
    assert said(fake, 1)[0].endswith("one\n\ntwo")
    assert marks == [False, False]
    assert set(modes(fake)) == {"auto"}


def test_a_held_tell_at_a_process_exit_goes_through_the_slots(one_slot, fake, clock, gate):
    runner = one_slot
    busy_gate = gate.with_name("busy.go")
    play(fake, closing_run(gate), [{"wait_file": str(busy_gate)}] + GOOD, GOOD)
    typed = runner.ask(None, "one", clock.t)
    in_closing(runner, clock, typed)
    runner.tell(typed, "a verdict", clock.t)
    busy = note(runner, clock)
    pick(runner, busy, clock.t)
    wait_until(lambda: len(fake.spawns()) == 2)
    gate.write_text("")
    wait_until(lambda: state(runner, typed) == "queued")
    busy_gate.write_text("")
    settle(runner, clock, busy)
    settle(runner, clock, typed)
    assert said(fake, 2) == ["a verdict"]


def test_typed_words_never_queue_and_waiting_prompts_cant_starve_them(runner, fake, clock):
    runner.config.agent.max_running = 3    # a site that set the key: it still caps
    play(fake, [{"ask": BASH}], [{"ask": BASH}], [{"ask": BASH}], [{"wait_file": "/nonexistent"}])
    waiting = [note(runner, clock) for _ in range(3)]
    for cid in waiting:
        pick(runner, cid, clock.t)
    for cid in waiting:
        asked(runner, cid)
    typed = runner.ask(None, "are you there", clock.t)
    wait_until(lambda: len(fake.spawns()) == 4)
    assert state(runner, typed) == "running"
    late = note(runner, clock)
    pick(runner, late, clock.t)    # the typed one takes no slot, and the three nobody typed fill them
    assert state(runner, late) == "queued"


def test_a_typed_turn_leaves_every_slot_free(one_slot, fake, clock):
    runner = one_slot
    play(fake, [{"wait_file": "/nonexistent"}], GOOD)
    runner.ask(None, "typed", clock.t)
    cid = note(runner, clock)
    runner.look(cid, clock.t)
    assert state(runner, cid) == "running"


def test_typed_reply_on_a_queued_case_starts_now(one_slot, fake, clock, gate, marks):
    runner = one_slot
    runner.config.agent.turn_mode = "auto"    # not the default: a spawn that says "auto" took the key
    play(fake, [{"wait_file": str(gate)}] + GOOD, GOOD)
    pick(runner, note(runner, clock), clock.t)
    wait_until(lambda: len(fake.spawns()) == 1)    # so each spawn gets its own script
    cid = note(runner, clock)
    runner.tell(cid, "the queued words", clock.t)
    assert state(runner, cid) == "queued"
    runner.ask(cid, "now please", clock.t)
    wait_until(lambda: len(fake.spawns()) == 2)
    assert state(runner, cid) == "running"
    wait_until(lambda: row(runner, cid)["agent_held"] is None)    # the row's copy goes at the init, not when the fake logs the spawn
    assert marks == [False, True]
    assert set(modes(fake)) == {"auto"}
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1)[0].endswith("now please")
    assert said(fake, 1)[0].endswith("the queued words\n\nnow please")    # a verdict's words are never lost
    assert not [t for t in texts(runner, cid, "agent") if "dropped" in t]


def test_typed_reply_on_a_queued_look_has_nothing_to_drop(one_slot, fake, clock, gate):
    runner = one_slot
    play(fake, [{"wait_file": str(gate)}] + GOOD, GOOD)
    pick(runner, note(runner, clock), clock.t)
    wait_until(lambda: len(fake.spawns()) == 1)
    cid = note(runner, clock)
    pick(runner, cid, clock.t)
    assert state(runner, cid) == "queued"
    runner.ask(cid, "now please", clock.t)
    wait_until(lambda: len(fake.spawns()) == 2)
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1)[0].endswith("\nnow please") and not said(fake, 1)[0].endswith("\n\n\nnow please")
    assert not [t for t in texts(runner, cid, "agent") if "dropped" in t]


def test_a_typed_reply_to_a_live_pick_up_keeps_its_mark_and_the_pick_up_its_slot(one_slot, fake, clock, gate):
    runner = one_slot
    play(fake, [{"wait_file": str(gate)}] + GOOD)    # the reply waits in the CLI's queue: the gate never opens
    cid = note(runner, clock)
    pick(runner, cid, clock.t)
    runner.ask(cid, "a reply", clock.t)
    wait_until(lambda: "a reply" in said(fake, 0))
    proc = runner._procs[cid]
    assert len(fake.spawns()) == 1 and proc.no_words and [t for w, t in proc.unseen if w == "a reply"] == [True]
    other = note(runner, clock)
    pick(runner, other, clock.t)    # what started it decides: it still has the slot
    assert state(runner, other) == "queued"


def test_a_typed_turn_that_starts_over_still_takes_no_slot(one_slot, fake, clock, gate):
    runner = one_slot
    play(fake, GOOD, [], [{"wait_file": str(gate)}] + GOOD, GOOD)
    cid = runner.ask(None, "one", clock.t)
    settle(runner, clock, cid)
    fake.forget_sessions()
    runner.ask(cid, "two", clock.t)    # no session: a new one, with these words
    wait_until(lambda: len(fake.spawns()) == 3)
    other = note(runner, clock)
    runner.look(other, clock.t)
    assert state(runner, other) == "running"


def test_a_process_is_never_stopped_for_its_age(runner, fake, clock):
    """The old 6-hour stop is gone (2026-11-07): the longest real turn took 1.75 h and none hung."""
    play(fake, [LONG_TOOL])
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._live(cid))
    for later in (6 * 3600, 3 * 86400):
        runner.tick(clock.t + later)
    assert not interrupts(fake) and state(runner, cid) == "running" and not pushes(runner)
    runner.stop_turn(cid, "", clock.t)
    wait_until(lambda: state(runner, cid) == "idle")


def test_rate_limit_goes_limited_with_one_push_and_the_time(runner, fake, clock):
    reset = clock.t + 3600
    play(fake, out_of_limit(reset))
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    case = row(runner, cid)
    assert (case["agent_last"], case["agent_resume_at"]) == ("limited", reset)
    words = "out of limit, carries on at %s" % hhmm(runner, reset)
    assert texts(runner, cid, "agent") == ["started", words]    # and no failure line
    assert pushes(runner) == [("agent", "hub: Claude is out of limit", "carries on at %s" % hhmm(runner, reset), 3)]
    assert runner.notifier.pushes[0][1]["case_id"] == cid
    assert runner.limit_reached(clock.t) and not runner.limit_reached(reset)


def test_limited_carries_on_untyped_at_the_reset(runner, fake, clock, marks):
    runner.config.agent.turn_mode = "auto"    # not the default: a spawn that says "auto" took the key
    reset = clock.t + 3600
    play(fake, out_of_limit(reset), GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    clock.t = reset - 1
    runner.tick(clock.t)
    assert len(fake.spawns()) == 1 and state(runner, cid) == "limited"
    clock.t = reset
    runner.tick(clock.t)
    wait_until(lambda: len(fake.spawns()) == 2)
    assert "--resume" in fake.spawns()[1]["argv"]
    assert marks == [True, False]
    assert set(modes(fake)) == {"auto"}
    assert row(runner, cid)["agent_resume_at"] is None
    settle(runner, clock, cid)
    assert said(fake, 1) == [agentrules.limit_message()]
    assert row(runner, cid)["agent_last"] == "ok"
    never_overlap(fake)


def test_a_carry_on_goes_through_the_slots(one_slot, fake, clock, gate):
    runner = one_slot
    reset = clock.t + 3600
    play(fake, out_of_limit(reset), [{"wait_file": str(gate)}] + GOOD, GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    busy = note(runner, clock)
    pick(runner, busy, clock.t)
    wait_until(lambda: len(fake.spawns()) == 2)
    clock.t = reset
    runner.tick(clock.t)
    assert state(runner, cid) == "queued" and len(fake.spawns()) == 2
    assert json.loads(row(runner, cid)["agent_held"])["text"] == agentrules.limit_message()
    gate.write_text("")
    settle(runner, clock, busy)
    settle(runner, clock, cid)
    assert said(fake, 2) == [agentrules.limit_message()]


def test_a_carry_on_that_dies_before_init_holds_no_note(runner, fake, clock, monkeypatch):
    """The carry-on's note is housekeepd's, not the person's: a retry that fails holds nothing of it for the next message."""
    reset = clock.t + 3600
    play(fake, out_of_limit(reset), [{"exit": 1}])
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    dropped = unseen_init(monkeypatch)
    clock.t = reset
    runner.tick(clock.t)
    wait_until(lambda: dropped)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "failed" and row(runner, cid)["agent_held"] is None


def carried_on(runner, fake, clock, retry):
    """A case at the limit whose reset has passed, its retry about to go: `retry` is the second spawn's script."""
    reset = clock.t + 3600
    play(fake, out_of_limit(reset), retry)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    clock.t = reset
    return cid


def test_a_carry_on_the_cli_cant_start_for_holds_no_note(runner, fake, clock, monkeypatch):
    cid = carried_on(runner, fake, clock, [{"exit": 0}])
    popen = GatedPopen(monkeypatch, 1)
    popen.gate.set()
    runner.tick(clock.t)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "failed" and row(runner, cid)["agent_held"] is None


def test_a_stop_at_a_carry_ons_launch_keeps_the_carry_on_for_the_next_start(tmp_path, fake, clock, daemon):
    reset = clock.t + 3600
    play(fake, out_of_limit(reset), GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    clock.t = reset
    with runner._lock:
        runner._carry_on_due(clock.t)
        proc = runner._next_from_the_queue()
    daemon.stop.set()
    runner._launch(proc, clock.t)    # the stop caught it before the Popen
    runner = daemon.boot()

    def went():
        clock.t += 1
        runner.tick(clock.t)
        return len(fake.spawns()) == 2 and said(fake, 1)
    wait_until(went)
    assert said(fake, 1) == [agentrules.limit_message()]
    settle(runner, clock, cid)


def test_a_reply_on_a_queued_carry_on_that_dies_keeps_only_the_reply(runner, fake, clock, monkeypatch):
    cid = carried_on(runner, fake, clock, [{"exit": 1}])
    with runner._lock:
        runner._carry_on_due(clock.t)
    assert row(runner, cid)["agent_state"] == "queued"
    dropped = unseen_init(monkeypatch)
    runner.ask(cid, "my reply", clock.t)
    wait_until(lambda: dropped)
    settle(runner, clock, cid)
    held = what_is_held(runner, cid)
    assert (held["text"], held["typed"]) == ("my reply", True)


def test_a_look_tap_on_a_queued_carry_on_that_dies_holds_no_note(runner, fake, clock, monkeypatch):
    cid = carried_on(runner, fake, clock, [{"exit": 1}])
    with runner._lock:
        runner._carry_on_due(clock.t)
    dropped = unseen_init(monkeypatch)
    runner.look(cid, clock.t)
    wait_until(lambda: dropped)
    settle(runner, clock, cid)
    assert agentrules.limit_message() not in (row(runner, cid)["agent_held"] or "")


def test_a_carry_on_that_reached_init_and_died_holds_no_note(runner, fake, clock):
    cid = carried_on(runner, fake, clock, [{"exit": 1}])
    runner.tick(clock.t)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "failed" and row(runner, cid)["agent_held"] is None


def test_a_carry_on_that_dies_holds_the_words_told_meanwhile_and_not_the_note(runner, fake, clock, monkeypatch):
    reset = clock.t + 3600
    play(fake, out_of_limit(reset), [{"exit": 1}])
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    runner.tell(cid, "your tool was approved", clock.t)
    dropped = unseen_init(monkeypatch)
    clock.t = reset
    runner.tick(clock.t)
    wait_until(lambda: dropped)
    settle(runner, clock, cid)
    held = what_is_held(runner, cid)
    assert (held["text"], held["typed"]) == ("your tool was approved", False)


def test_typed_reply_while_limited_starts_at_once(runner, fake, clock, marks):
    runner.config.agent.turn_mode = "auto"    # not the default: a spawn that says "auto" took the key
    reset = clock.t + 3600
    play(fake, out_of_limit(reset), GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    runner.ask(cid, "try now", clock.t)
    assert row(runner, cid)["agent_resume_at"] is None
    settle(runner, clock, cid)
    assert marks == [True, True]
    assert set(modes(fake)) == {"auto"}
    assert said(fake, 1) == ["try now"]
    clock.t = reset + 1
    runner.tick(clock.t)
    assert len(fake.spawns()) == 2


def test_a_tell_held_while_limited_goes_with_a_typed_reply(runner, fake, clock):
    play(fake, out_of_limit(clock.t + 3600), GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    runner.tell(cid, "a verdict", clock.t)
    runner.ask(cid, "try now", clock.t)
    settle(runner, clock, cid)
    assert said(fake, 1) == ["a verdict\n\ntry now"]


def test_still_limited_at_the_reset_doesnt_push_again_for_the_same_reset(runner, fake, clock):
    reset = clock.t + 3600
    later = clock.t + 90000
    play(fake, out_of_limit(reset), out_of_limit(reset), out_of_limit(later))
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    clock.t = reset
    runner.tick(clock.t)
    settle(runner, clock, cid, "limited")
    assert len(fake.spawns()) == 2
    assert len(pushes(runner)) == 1
    resume = row(runner, cid)["agent_resume_at"]    # that reset has passed: an hour on
    assert reset + runner.LIMIT_RETRY_S <= resume <= clock.t + runner.LIMIT_RETRY_S
    clock.t = resume
    runner.tick(clock.t)
    settle(runner, clock, cid, "limited")
    assert row(runner, cid)["agent_resume_at"] <= clock.t + runner.LIMIT_RETRY_S    # a reset 25 h off: an hour on
    assert len(pushes(runner)) == 1    # a new reset in the same episode says nothing more


def test_a_limited_case_tries_again_every_hour_and_pushes_once(runner, fake, clock):
    """Credits bought mid-window take effect at the next try, with nothing typed."""
    reset = clock.t + 3 * 86400
    play(fake, out_of_limit(reset), out_of_limit(reset), [{"rate_limit": {"status": "allowed"}}] + GOOD,
         out_of_limit(reset))
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    first = row(runner, cid)["agent_resume_at"]
    assert first <= clock.t + runner.LIMIT_RETRY_S and first < reset
    day = datetime.datetime.fromtimestamp(reset, runner.config.zone).strftime("%a %H:%M")
    assert texts(runner, cid, "agent")[-1] == "out of limit, tries again at %s, carries on by %s" % (
        hhmm(runner, first), day)
    assert pushes(runner)[0][2] == "tries again at %s, carries on by %s" % (hhmm(runner, first), day)
    clock.t = first - 1
    runner.tick(clock.t)
    assert len(fake.spawns()) == 1    # not before the hour
    clock.t = first
    runner.tick(clock.t)
    settle(runner, clock, cid, "limited")
    assert len(fake.spawns()) == 2 and said(fake, 1) == [agentrules.limit_message()]
    second = row(runner, cid)["agent_resume_at"]
    assert first < second <= clock.t + runner.LIMIT_RETRY_S
    assert len(pushes(runner)) == 1    # the same episode: quiet
    clock.t = second
    runner.tick(clock.t)    # the credits are there now
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and not runner.limit_reached(clock.t)
    runner.ask(cid, "later", clock.t)    # a new episode pushes again
    settle(runner, clock, cid, "limited")
    assert [p[1] for p in pushes(runner)] == ["hub: Claude is out of limit", "hub: Claude finished: go",    # it carried on
                                              "hub: Claude is out of limit"]


def test_the_reset_is_the_try_when_it_comes_before_the_hour(runner, fake, clock):
    reset = clock.t + 600
    play(fake, out_of_limit(reset))
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    assert row(runner, cid)["agent_resume_at"] == reset


def test_a_new_typed_turn_pushes_for_the_same_reset(runner, fake, clock):
    reset = clock.t + 3600
    play(fake, out_of_limit(reset), out_of_limit(reset))
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    runner.ask(cid, "again", clock.t)
    settle(runner, clock, cid, "limited")
    assert len(pushes(runner)) == 2


@pytest.mark.parametrize("reset", [None, "soon", True, 1e15])
def test_missing_reset_retries_in_an_hour(runner, fake, clock, reset):
    start = clock.t
    play(fake, out_of_limit(reset))
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    resume = row(runner, cid)["agent_resume_at"]
    assert start + runner.LIMIT_RETRY_S <= resume <= clock.t + runner.LIMIT_RETRY_S
    assert hhmm(runner, resume) in texts(runner, cid, "agent")[-1]
    assert runner.limit_reached(clock.t)    # pick-ups hold for that hour too
    assert not runner.limit_reached(start + runner.LIMIT_RETRY_S + 3600)


def test_a_reset_already_past_retries_in_an_hour(runner, fake, clock):
    play(fake, out_of_limit(clock.t - 10))
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    assert row(runner, cid)["agent_resume_at"] > clock.t + 3000


def test_allowed_warning_never_limits(runner, fake, clock):
    play(fake, [{"rate_limit": {"status": "allowed_warning"}}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok"
    assert not runner.limit_reached(clock.t) and not pushes(runner)


def test_failure_without_a_rejected_event_is_an_ordinary_failure(runner, fake, clock):
    play(fake, [{"rate_limit": {"status": "allowed_warning"}}, OUT])
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "failed"
    assert OUT["text"] in texts(runner, cid, "agent")


def test_a_good_turn_after_a_rejected_event_is_good(runner, fake, clock):
    play(fake, [{"rate_limit": {"status": "rejected", "resetsAt": clock.t + 60}}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok"


def test_rejected_overage_alone_is_not_limited(runner, fake, clock):
    play(fake, [{"rate_limit": {"status": "allowed", "overageStatus": "rejected",
                                "five_hour": {"status": "rejected"}}}, OUT])
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "failed"
    assert not runner.limit_reached(clock.t)
    assert runner.status_part()["limit"] is None


def on_credits(reset, **more):
    """What the CLI sends when the plan's window is out and the turn runs on bought credits."""
    return {"rate_limit": {"status": "rejected", "isUsingOverage": True, "overageStatus": "allowed",
                           "resetsAt": reset, **more}}


def test_a_rejected_window_on_bought_credits_is_not_out_of_limit(runner, fake, clock):
    play(fake, [on_credits(clock.t + 3600)] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok"
    assert not runner.limit_reached(clock.t) and not pushes(runner)
    for part in (runner.status_part(), runner.view(row(runner, cid))):
        assert part["limit"] is None and part["limit_text"] == ""


def test_a_crash_while_on_bought_credits_is_a_failure_not_a_limit(runner, fake, clock):
    play(fake, [on_credits(clock.t + 3600), {"stderr": "boom: disk full"}, {"exit": 3}])
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    case = row(runner, cid)
    assert (case["agent_state"], case["agent_last"], case["agent_resume_at"]) == ("idle", "failed", None)
    assert "boom: disk full" in texts(runner, cid, "agent")
    assert not pushes(runner) and not runner.limit_reached(clock.t)


def test_credits_that_are_running_low_read_as_near_the_limit(runner, fake, clock):
    play(fake, [on_credits(clock.t + 3600, overageStatus="allowed_warning")] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert runner.status_part()["limit"]["status"] == "allowed_warning"
    # the plan's window is used up and the credits are what runs low: the words say when the window is back, no more
    assert runner.status_part()["limit_text"] == "near the limit; the 5-hour window resets at %s" % hhmm(runner, clock.t + 3600)
    assert not runner.limit_reached(clock.t)


@pytest.mark.parametrize("using", [False, "true", 1, None])
def test_only_a_plain_true_makes_it_credits(runner, fake, clock, using):
    play(fake, [{"rate_limit": {"status": "rejected", "isUsingOverage": using, "resetsAt": clock.t + 3600}}, OUT])
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")


def test_a_failed_turn_with_a_held_reply_resumes_before_it_is_limited(runner, fake, clock, gate):
    reset = clock.t + 3600
    play(fake, out_of_limit(reset) + [{"wait_file": str(gate)}], out_of_limit(reset))
    cid = runner.ask(None, "one", clock.t)
    in_closing(runner, clock, cid)
    runner.ask(cid, "two", clock.t)
    gate.write_text("")
    settle(runner, clock, cid, "limited")
    assert said(fake, 1) == ["two"]
    assert len(pushes(runner)) == 1
    assert len([t for t in texts(runner, cid, "agent") if t.startswith("out of limit")]) == 1


def test_limit_shows_in_status_when_not_plainly_allowed(runner, fake, clock):
    reset = clock.t + 600
    play(fake, [{"rate_limit": {"status": "allowed_warning", "resetsAt": reset}}] + GOOD,
         [{"rate_limit": {"status": "allowed"}}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner.status_part()["limit"])
    assert runner.status_part()["limit"] == {"status": "allowed_warning", "resets_at": reset, "kind": "five_hour"}
    assert runner.status_part()["limit_text"] == "near the limit; the 5-hour window resets at %s" % hhmm(runner, reset)
    settle(runner, clock, cid)
    runner.ask(cid, "more", clock.t)
    settle(runner, clock, cid)
    assert runner.status_part()["limit"] is None
    assert runner.status_part()["limit_text"] == ""


def test_stop_while_limited_cancels_the_carry_on(runner, fake, clock):
    reset = clock.t + 3600
    play(fake, out_of_limit(reset))
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    runner.tell(cid, "a verdict", clock.t)
    runner.stop_turn(cid, "the user", clock.t)
    case = row(runner, cid)
    assert (case["agent_state"], case["agent_resume_at"], case["agent_held"]) == ("idle", None, None)
    assert case["agent_last"] == "stopped"
    assert texts(runner, cid, "agent")[-1] == "stopped: the user; dropped what was waiting: a verdict"
    clock.t = reset + 1
    runner.tick(clock.t)
    assert len(fake.spawns()) == 1


def test_tell_while_limited_goes_with_the_carry_on(runner, fake, clock, marks):
    runner.config.agent.turn_mode = "auto"    # not the default: a spawn that says "auto" took the key
    reset = clock.t + 3600
    play(fake, out_of_limit(reset), GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    runner.tell(cid, "your tool was approved", clock.t)
    runner.tick(clock.t)
    assert len(fake.spawns()) == 1 and state(runner, cid) == "limited"
    clock.t = reset
    runner.tick(clock.t)
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 2
    assert said(fake, 1) == [agentrules.limit_message() + "\n\nyour tool was approved"]
    assert marks == [True, False]
    assert set(modes(fake)) == {"auto"}


def test_limit_text_is_built_once_for_view_and_status(runner, fake, clock):
    assert runner.status_part()["limit_text"] == ""
    reset = clock.t + 3600
    play(fake, out_of_limit(reset))
    cid = runner.ask(None, "go", clock.t)
    assert runner.view(row(runner, cid))["limit_text"] == ""
    settle(runner, clock, cid, "limited")
    want = "out of limit, carries on at %s" % hhmm(runner, reset)
    view, status = runner.view(row(runner, cid)), runner.status_part()
    assert view["limit_text"] == status["limit_text"] == want
    assert view["limit"] == status["limit"] == {"status": "rejected", "resets_at": reset, "kind": "five_hour"}
    assert view["resume_at"] == reset
    assert runner.limit_words(None, None) == ""
    assert runner.limit_words({"status": "odd", "resets_at": None, "kind": ""}, None) == "near the limit"


def test_limit_words_use_the_resume_time_and_the_configs_zone(tmp_path, fake, clock):
    runner = make_runner(tmp_path, fake.path, clock)
    runner.config.timezone = "Asia/Tokyo"
    try:
        limit = {"status": "rejected", "resets_at": 1_003_600.0, "kind": ""}
        # 1_003_600 is 14:46 UTC, 1970-01-12: 23:46 in Tokyo
        assert runner.limit_words(limit, None) == "out of limit, carries on at 23:46"
        assert runner.limit_words(limit, 1_003_660.0) == "out of limit, tries again at 23:47"    # the reset is past
        assert runner.limit_words(limit, 1_003_300.0) == "out of limit, tries again at 23:41, carries on by 23:46"
        assert runner.limit_words({**limit, "resets_at": None}, 1_003_300.0) == "out of limit, tries again at 23:41"
    finally:
        runner.store.close()


def test_a_reset_days_away_names_the_day(runner, clock):
    far = clock.t + 3 * 86400
    words = runner.limit_words({"status": "rejected", "resets_at": far, "kind": "seven_day"}, None)
    day = datetime.datetime.fromtimestamp(far, runner.config.zone).strftime("%a")
    assert words == "out of limit, carries on at %s %s" % (day, hhmm(runner, far))


@pytest.mark.parametrize("kind, ahead, words", [
    ("five_hour", 3600, "near the limit; the 5-hour window resets at {hhmm}"),
    ("seven_day", 3 * 86400, "near the limit; the weekly window resets at {day} {hhmm}"),
    ("seven_day_opus", 3600, "near the limit; the weekly window resets at {hhmm}"),
    ("a_new_kind", 3600, "near the limit; it resets at {hhmm}"), ("", 3600, "near the limit; it resets at {hhmm}"),
    ("five_hour", None, "near the limit"), ("five_hour", -60, "near the limit"), ("five_hour", 0, "near the limit")])
def test_near_the_limit_names_the_window_and_when_it_resets(runner, clock, kind, ahead, words):
    """`near the limit` alone left open whether it is over in an hour or on Thursday. A window we don't know is not named,
    and a reset that is missing or past says nothing of when."""
    reset = None if ahead is None else clock.t + ahead
    day = datetime.datetime.fromtimestamp(reset or 0, runner.config.zone).strftime("%a")
    assert runner.limit_words({"status": "allowed_warning", "resets_at": reset, "kind": kind}) == words.format(
        day=day, hhmm=hhmm(runner, reset or 0))


def test_a_limit_past_its_reset_stops_showing_but_a_limited_case_still_says_so(runner, fake, clock):
    reset = clock.t + 3600
    play(fake, out_of_limit(reset))
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    clock.t = reset + 1    # not ticked yet
    assert runner.status_part()["limit"] is None and runner.status_part()["limit_text"] == ""
    assert runner.view(row(runner, cid))["limit_text"].startswith("out of limit")


def test_the_limit_survives_a_new_runner(tmp_path, fake, clock):
    first = make_runner(tmp_path, fake.path, clock)
    first.cases.agent = first
    reset = clock.t + 3600
    play(fake, out_of_limit(reset))
    cid = first.ask(None, "go", clock.t)
    settle(first, clock, cid, "limited")
    first.close()
    second = AgentRunner(first.store, first.config, first.hosts, first.cases, first.notifier, clock=clock)
    assert second.limit_reached(clock.t)
    assert second.status_part()["limit"]["status"] == "rejected"
    first.store.close()


# -- a store that fails, and what a failed spawn keeps ----------------------------------------------------------------


class FailOnce:
    """store.update_case raises `times` times when `pred(fields)` holds."""

    def __init__(self, runner, monkeypatch, pred, times=1):
        self.real, self.pred, self.left = runner.store.update_case, pred, times
        monkeypatch.setattr(runner.store, "update_case", self)

    def __call__(self, cid, **fields):
        if self.left and self.pred(fields):
            self.left -= 1
            raise sqlite3.OperationalError("database or disk is full")
        return self.real(cid, **fields)


def test_a_claim_whose_write_fails_leaves_no_process_and_the_next_message_spawns(runner, fake, clock, gate,
                                                                                monkeypatch):
    play(fake, closing_run(gate), [{"text": "y"}] + GOOD)
    cid = runner.ask(None, "one", clock.t)
    in_closing(runner, clock, cid)
    runner.tell(cid, "your tool was approved", clock.t)
    FailOnce(runner, monkeypatch, lambda f: f.get("agent_state") == "running")
    first = runner._procs[cid]
    gate.write_text("")
    first.reader.join(5)
    assert cid not in runner._procs and runner.status_part()["running"] == []
    runner.ask(cid, "are you there?", clock.t)    # the disk is free again
    wait_until(lambda: len(fake.spawns()) == 2)
    wait_until(lambda: said(fake, 1))
    assert "your tool was approved" in said(fake, 1)[0] and said(fake, 1)[0].endswith("are you there?")


def test_a_tell_whose_claim_fails_leaves_the_case_able_to_start(runner, fake, clock, monkeypatch):
    play(fake, GOOD)
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    FailOnce(runner, monkeypatch, lambda f: f.get("agent_state") == "running")
    with pytest.raises(sqlite3.OperationalError):
        runner.tell(cid, "a verdict", clock.t)
    assert not runner._procs and runner.status_part()["running"] == []
    runner.ask(cid, "hello", clock.t)
    wait_until(lambda: len(fake.spawns()) == 1)
    settle(runner, clock, cid)


def failing_popen_note(runner, clock, monkeypatch, fake):
    """A new session that cannot start: the failure line's write is where a message lands."""
    play(fake, GOOD)
    GatedPopen(monkeypatch, 1).gate.set()
    late = []
    real = runner.cases.add_agent_line

    def say(case_id, now, kind, text, detail=None):
        out = real(case_id, now, kind, text, detail)
        if text.startswith("couldn't start") and not late:
            late.append(1)
            runner.ask(case_id, "late reply", clock.t)
        return out
    monkeypatch.setattr(runner.cases, "add_agent_line", say)
    return runner.cases.open_note("a note", now=clock.t, host="hub")


def test_a_message_landing_as_a_spawn_is_abandoned_is_held_and_typed(runner, fake, clock, monkeypatch):
    cid = failing_popen_note(runner, clock, monkeypatch, fake)
    runner.ask(cid, "one", clock.t)
    held = json.loads(row(runner, cid)["agent_held"])
    assert held["text"] == "one\n\nlate reply" and held["typed"] is True
    assert state(runner, cid) == "idle" and row(runner, cid)["agent_last"] == "failed" and not runner._procs


def test_a_reply_during_a_failed_resume_does_not_overwrite_a_new_spawn(runner, fake, clock, gate, monkeypatch):
    """The row is written once, with the table: it can't say idle while a process runs."""
    play(fake, closing_run(gate), [{"text": "live"}] + GOOD, GOOD)
    GatedPopen(monkeypatch, 2).gate.set()
    cid = runner.ask(None, "one", clock.t)
    in_closing(runner, clock, cid)
    runner.tell(cid, "a verdict", clock.t)
    real = runner.cases.add_agent_line
    nested = []

    def say(case_id, now, kind, text, detail=None):
        out = real(case_id, now, kind, text, detail)
        if text.startswith("couldn't start") and not nested:
            nested.append(1)
            runner.ask(case_id, "two", clock.t)
        return out
    monkeypatch.setattr(runner.cases, "add_agent_line", say)
    gate.write_text("")
    wait_until(lambda: nested and row(runner, cid)["agent_last"] == "failed")
    assert not runner._procs and state(runner, cid) == "idle" and runner.status_part()["running"] == []
    held = json.loads(row(runner, cid)["agent_held"])
    assert held["text"] == "a verdict\n\ntwo"
    runner.tell(cid, "go on", clock.t)
    settle(runner, clock, cid)
    assert "a verdict" in said(fake, 1)[0] and "two" in said(fake, 1)[0] and said(fake, 1)[0].endswith("go on")


def test_a_tell_in_the_outbox_of_a_typed_turn_whose_end_raised_is_not_typed(runner, fake, clock, monkeypatch, marks):
    runner.config.agent.turn_mode = "auto"    # not the default: a spawn that says "auto" took the key
    play(fake, [{"text": "x"}, {"exit": 0}], GOOD)
    real = runner._void_prompts
    once = []

    def failing(proc, *args):
        if not once:
            once.append(1)
            runner.tell(proc.case_id, "a verdict", clock.t)
            raise RuntimeError("store hiccup")
        real(proc, *args)
    monkeypatch.setattr(runner, "_void_prompts", failing)
    cid = runner.ask(None, "typed", clock.t)
    wait_until(lambda: once and no_process(runner))
    assert json.loads(row(runner, cid)["agent_held"]) == {"text": "a verdict", "typed": False, "at": clock.t}
    runner.look(cid, clock.t)
    wait_until(lambda: len(fake.spawns()) == 2)
    assert marks == [True, False]
    assert set(modes(fake)) == {"auto"}
    settle(runner, clock, cid)


def test_typed_words_stay_typed_when_the_fresh_spawn_after_a_missing_session_cant_start(runner, fake, clock,
                                                                                         monkeypatch, marks):
    runner.config.agent.turn_mode = "auto"    # not the default: a spawn that says "auto" took the key
    play(fake, GOOD, [], GOOD)
    GatedPopen(monkeypatch, 3).gate.set()
    cid = runner.ask(None, "first", clock.t)
    settle(runner, clock, cid)
    fake.forget_sessions()
    runner.ask(cid, "typed reply", clock.t)
    wait_until(lambda: row(runner, cid)["agent_last"] == "failed" and not runner._procs)
    assert json.loads(row(runner, cid)["agent_held"])["typed"] is True
    runner.look(cid, clock.t)
    wait_until(lambda: len(fake.spawns()) == 3)
    assert marks[-1] is True
    assert set(modes(fake)) == {"auto"}
    settle(runner, clock, cid)


def test_a_process_whose_end_raised_voids_its_open_prompt(runner, fake, clock, monkeypatch):
    request = prompt_event("r1", "t1", "touch /srv/data/x")
    play(fake, [request, {"exit": 1}])
    real = runner._void_prompts
    once = []

    def failing(proc, *args):
        if not once:
            once.append(1)
            raise RuntimeError("store hiccup")
        real(proc, *args)
    monkeypatch.setattr(runner, "_void_prompts", failing)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: once and not runner._procs and row(runner, cid)["agent_last"] == "failed")
    assert runner.store.prompt(1)["state"] == "void" and not runner._asked
    assert state(runner, cid) == "idle"
    with pytest.raises(agent_module.PromptGone):
        runner.answer(prompt_id=1, allow=True, who="page", now=clock.t)


# -- a restart: what the daemon's stop leaves, and what the next start does with it ---------------------------------


# A text-only turn in the middle of something, until it is killed, its stdin ends or an interrupt ends it: the fake's
# steps end there. A word written to it stays queued in Claude Code, never started, as the real CLI keeps one until the
# turn's result (r21).
WORKING = [{"text": "working"}]
# The same, stopped with its process still on its way out when the daemon stops: the interrupt ends the turn at once, as
# the real CLI's did (p01 to p05 of the R57 probe), and the process stays until it is killed (or 60 s), where the real one
# left 0.26 to 0.72 s after stdin's end (the 47 probe runs described at `EOF_EXIT_S` in tests/fake_claude.py).
LEAVING = [{"linger": True}, *WORKING]


class Booted:
    """Daemons one after another on the same store file: `boot()` is a start, `down()` the stop event then `close()`."""

    def __init__(self, tmp_path, fake, clock):
        self.tmp_path, self.fake, self.clock = tmp_path, fake, clock
        self.runner = None
        self.agent = {}    # [agent] keys of every start from here on, as `mid_turn`'s and `crash`'s starts take them too
        self.notify = None    # makes each start's notifier from its runner; None: the recording `Notes`

    def boot(self, command=None, **agent):
        self.down()
        self.stop = threading.Event()
        self.runner = make_runner(self.tmp_path, self.fake.path if command is None else command, self.clock,
                                  **{**self.agent, **agent})
        self.runner.cases.agent = self.runner
        if self.notify is not None:    # before `start`, which withdraws the pushes of the prompts the last one left
            self.runner.notifier = self.notify(self.runner)
        self.runner.start(self.stop)
        return self.runner

    def down(self):
        if self.runner is not None:
            self.stop.set()
            self.runner.close()
            self.runner.store.close()
            self.runner = None

    def crash(self, **agent):
        """A daemon killed outright (SIGKILL or an OOM kill) runs no end path: the next start has what the store
        had committed at that moment and nothing else. Its copy is taken first; the old daemon then stops on its own
        file, which the next one never reads."""
        self.crashes = getattr(self, "crashes", 0) + 1
        after = self.tmp_path / ("crash-%d" % self.crashes)
        (after / "db").mkdir(parents=True)
        src, dst = sqlite3.connect(self.runner.config.db), sqlite3.connect(after / "db" / "h.sqlite")
        try:
            src.backup(dst)
        finally:
            src.close()
            dst.close()
        self.down()
        self.tmp_path = after
        return self.boot(**agent)


@pytest.fixture
def daemon(tmp_path, fake, clock):
    booted = Booted(tmp_path, fake, clock)
    yield booted
    booted.down()


def mid_turn(daemon, fake, *more, words="go", first=WORKING):
    """A first start with a typed turn in the middle of something; the case."""
    play(fake, first, *more)
    runner = daemon.boot()
    cid = runner.ask(None, words, daemon.clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    return cid


def reader_of(runner, cid):
    proc = runner._procs[cid]
    wait_until(lambda: proc.reader is not None and proc.reader.ident)
    return proc


def test_stop_event_leaves_the_state_running(tmp_path, fake, clock, daemon, gate):
    play(fake, [{"text": "working"}, {"wait_file": str(gate)}, {"kill_self": 15}])
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    proc = reader_of(runner, cid)
    before = [(ln["kind"], ln["text"]) for ln in lines(runner, cid)]
    daemon.stop.set()
    gate.write_text("")
    proc.reader.join(5)
    assert not proc.reader.is_alive()
    assert state(runner, cid) == "running" and row(runner, cid)["agent_last"] == ""
    assert [(ln["kind"], ln["text"]) for ln in lines(runner, cid)] == before


def test_child_killed_just_before_stop_keeps_running_state(tmp_path, fake, clock, daemon):
    cid = mid_turn(daemon, fake)
    runner = daemon.runner
    proc = reader_of(runner, cid)
    before = len(lines(runner, cid))
    setter = threading.Timer(0.2, daemon.stop.set)
    os.killpg(proc.popen.pid, 15)    # the unit's cgroup gets there first
    setter.start()
    proc.reader.join(5)
    setter.join()
    assert not proc.reader.is_alive()
    assert state(runner, cid) == "running" and row(runner, cid)["agent_last"] == ""
    assert len(lines(runner, cid)) == before    # no failure line


def test_a_death_with_no_stop_is_still_a_failure_after_the_wait(tmp_path, fake, clock, daemon):
    cid = mid_turn(daemon, fake)
    runner = daemon.runner
    runner.STOP_WAIT_S = 0.05
    os.killpg(reader_of(runner, cid).popen.pid, 15)
    wait_until(lambda: state(runner, cid) == "idle")
    assert row(runner, cid)["agent_last"] == "failed"
    assert "Claude Code exited with code 143 and no result" in texts(runner, cid, "agent")


def test_restart_continues_once_untyped(tmp_path, fake, clock, daemon, marks):
    daemon.agent["turn_mode"] = "auto"    # not the default: a spawn that says "auto" took the key
    cid = mid_turn(daemon, fake, [{"text": "carried on"}] + GOOD)
    session = row(daemon.runner, cid)["agent_session"]
    runner = daemon.boot()
    assert row(runner, cid)["agent_continued"] == 1
    wait_until(lambda: len(fake.spawns()) == 2)
    argv = fake.spawns()[1]["argv"]
    assert flag(argv, "--resume") == session and marks == [True, False]
    assert set(modes(fake)) == {"auto"}
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == [agentrules.restart_message(None)]
    assert "restarted: housekeepd restarted" in texts(runner, cid, "agent")
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 2


def test_continued_is_written_before_the_spawn(tmp_path, fake, clock, daemon, monkeypatch):
    cid = mid_turn(daemon, fake)
    db = daemon.runner.config.db
    daemon.down()
    at_the_spawn = []

    def cannot(*args, **kw):
        with contextlib.closing(sqlite3.connect(db)) as side:
            at_the_spawn.extend(side.execute("SELECT agent_continued FROM cases WHERE id=?", (cid,)).fetchone())
        raise OSError("cannot fork")
    monkeypatch.setattr(agent_module.subprocess, "Popen", cannot)
    runner = daemon.boot()
    case = row(runner, cid)
    assert at_the_spawn == [1] and case["agent_state"] == "idle" and case["agent_last"] == "failed"
    assert json.loads(case["agent_held"])["text"] == agentrules.restart_message(None)


@pytest.mark.parametrize("end", ["it fails", "it cannot start", "a Stop", "a Stop that housekeepd's own stop cut short",
                                 "the limit", "a second restart"])
def test_a_restart_counts_for_the_turn_it_cut_alone(tmp_path, fake, clock, daemon, monkeypatch, end):
    """The turn a restart carried on ends (`end`) with no good result, and nobody types. A later turn, a tap's or the
    limit's own retry, that another restart cuts was cut once: it carries on, and nothing says "restarted again"."""
    reset = clock.t + 3600
    carried = {"it fails": [[{"exit": 3}]], "it cannot start": [], "the limit": [out_of_limit(reset)]}.get(end, [WORKING])
    cid = mid_turn(daemon, fake, *carried, WORKING, [{"text": "carried on"}] + GOOD)

    def working():
        return texts(daemon.runner, cid, "claude").count("working")

    if end == "it cannot start":
        with monkeypatch.context() as patch:
            patch.setattr(agent_module.subprocess, "Popen", mock.Mock(side_effect=OSError("cannot fork")))
            daemon.boot()
    else:
        daemon.boot()
    if carried == [WORKING]:
        wait_until(lambda: working() == 2)
    if end == "a Stop":
        daemon.runner.stop_turn(cid, "", clock.t)
    elif end.startswith("a Stop that"):    # its process is still there, so only the row says that it was stopped
        monkeypatch.setattr(daemon.runner, "_stop_process", lambda *a: ((), False))
        daemon.runner.stop_turn(cid, "", clock.t)
        daemon.boot()
    elif end == "a second restart":
        daemon.boot()
    again = [t for t in texts(daemon.runner, cid, "agent") if "restarted again" in t]
    assert len(again) == (end == "a second restart")
    before = working()
    if end == "the limit":
        settle(daemon.runner, clock, cid, "limited")
        clock.t = reset + 1
        daemon.runner.tick(clock.t)
    else:
        settle(daemon.runner, clock, cid)
        daemon.runner.look(cid, clock.t)    # Ask Claude, with no word typed
    wait_until(lambda: working() == before + 1)
    runner = daemon.boot()
    settle(runner, clock, cid)
    assert texts(runner, cid, "claude")[-2:] == ["working", "carried on"] and row(runner, cid)["agent_last"] == "ok"
    assert [t for t in texts(runner, cid, "agent") if "restarted again" in t] == again


def test_second_interruption_goes_idle_with_a_push(tmp_path, fake, clock, daemon):
    cid = mid_turn(daemon, fake, WORKING)
    runner = daemon.boot()
    wait_until(lambda: texts(runner, cid, "claude").count("working") == 2)
    assert not runner.notifier.pushes
    runner = daemon.boot()
    case = row(runner, cid)
    assert case["agent_state"] == "idle" and case["agent_last"] == "failed" and case["agent_continued"] == 0
    assert len(fake.spawns()) == 2 and not runner._procs
    assert any("restarted again" in t for t in texts(runner, cid, "agent"))
    assert [args[1] for args, _ in runner.notifier.pushes] == [    # named by its case
        "%s: Claude was cut off by a second restart: %s" % (case["host"], case["title"])]


def test_a_result_resets_continued(tmp_path, fake, clock, daemon, gate):
    """The carry-on's result waits for `gate`: nothing but the test lets it reset the count, so the first read sees the
    1 however late the test's thread comes to it."""
    cid = mid_turn(daemon, fake, [{"wait_file": str(gate)}] + GOOD)
    runner = daemon.boot()
    assert row(runner, cid)["agent_continued"] == 1
    gate.write_text("")
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_continued"] == 0


def test_a_good_result_that_doesnt_say_how_many_turns_ran_resets_continued(tmp_path, fake, clock, daemon, gate):
    """Only a result that says it ran no model turn (`num_turns` 0, the lead of a resume) is no turn's end: one without
    the key counts as a turn, as before the key was read. The result waits for `gate`, as in the test above."""
    cid = mid_turn(daemon, fake, [{"wait_file": str(gate)},
                                  {"event": {"type": "result", "subtype": "success", "is_error": False,
                                             "result": "done"}}])
    runner = daemon.boot()
    assert row(runner, cid)["agent_continued"] == 1
    gate.write_text("")
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_continued"] == 0


def test_a_failed_restart_resume_keeps_continued(tmp_path, fake, clock, daemon):
    cid = mid_turn(daemon, fake, [], WORKING)
    daemon.down()
    fake.forget_sessions()
    runner = daemon.boot()
    wait_until(lambda: texts(runner, cid, "claude").count("working") == 2)
    spawns = fake.spawns()
    assert len(spawns) == 3 and "--resume" in spawns[1]["argv"] and "--session-id" in spawns[2]["argv"]
    assert row(runner, cid)["agent_continued"] == 1    # the resume's error result is not a good one
    assert agentrules.restart_message(None) in said(fake, 2)[0]
    runner = daemon.boot()
    assert state(runner, cid) == "idle" and len(fake.spawns()) == 3


def test_typed_words_between_two_restarts_reset_continued(tmp_path, fake, clock, daemon):
    cid = mid_turn(daemon, fake, WORKING, WORKING)
    runner = daemon.boot()
    wait_until(lambda: texts(runner, cid, "claude").count("working") == 2)
    assert row(runner, cid)["agent_continued"] == 1
    runner.ask(cid, "and this", clock.t)
    assert row(runner, cid)["agent_continued"] == 0
    runner = daemon.boot()    # interrupted again, but someone typed in between: it continues
    wait_until(lambda: len(fake.spawns()) == 3)
    assert row(runner, cid)["agent_continued"] == 1


def test_prompts_are_void_after_a_restart(tmp_path, fake, clock, daemon):
    request = prompt_event("r1", "t1", "touch /srv/data/x")
    play(fake, [request], [prompt_event("r2", "t2", "touch /srv/data/x"), *GOOD])
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: state(runner, cid) == "waiting")    # the last of _open_prompt's writes: the prompt is there before it
    assert runner.store.open_prompts(cid)
    runner = daemon.boot()
    assert runner.store.prompt(1)["state"] == "void"
    assert any("touch /srv/data/x" in t and "void" in t for t in texts(runner, cid, "asked"))
    with pytest.raises(agent_module.PromptGone):
        runner.answer(prompt_id=1, allow=True, who="page", now=clock.t)
    wait_until(lambda: runner.store.prompt(2) and runner.store.prompt(2)["state"] == "open")    # it asks again
    runner.answer(prompt_id=2, allow=True, who="page", now=clock.t)
    settle(runner, clock, cid)


def test_a_prompt_row_on_any_case_is_void_after_a_restart(tmp_path, fake, clock, daemon):
    play(fake)
    runner = daemon.boot()
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.store.update_case(cid, agent_state="idle")
    runner.store.add_prompt(case_id=cid, kind="tool", tool="Read", shown="{}", differs=0, description="", subagent="",
                            questions=None, code="c1", opened=clock.t)
    runner = daemon.boot()
    assert runner.store.open_prompts() == [] and state(runner, cid) == "idle"
    assert texts(runner, cid, "asked") == ["Claude asked to use `Read`: void, housekeepd restarted"]


def test_queued_keeps_its_own_text_after_restart(tmp_path, fake, clock, daemon, marks):
    daemon.agent["turn_mode"] = "auto"    # not the default: a spawn that says "auto" took the key
    play(fake, WORKING, GOOD, GOOD)
    runner = daemon.boot(max_running=1)
    first = runner.cases.open_note("the first", now=clock.t, host="hub")
    pick(runner, first, clock.t)
    wait_until(lambda: "working" in texts(runner, first, "claude"))
    second = runner.cases.open_note("the second", now=clock.t, host="hub")
    runner.tell(second, "a verdict", clock.t)
    assert state(runner, second) == "queued"
    clock.t += 1
    runner = daemon.boot(max_running=1)
    assert len(fake.spawns()) == 1 and state(runner, second) == "queued" and state(runner, first) == "queued"
    settle(runner, clock, second)    # the older goes first, and the restarted turn waits its turn behind it
    assert "a verdict" in said(fake, 1)[0] and "restarted" not in said(fake, 1)[0]
    assert "--session-id" in fake.spawns()[1]["argv"] and row(runner, second)["agent_continued"] == 0
    settle(runner, clock, first)
    assert said(fake, 2) == [agentrules.restart_message(None)]
    assert marks == [False, False, False]
    assert set(modes(fake)) == {"auto"}


def test_held_words_of_a_finished_turn_start_as_themselves_after_a_restart(
        tmp_path, fake, clock, daemon, gate, marks):
    """The turn had ended well, so nothing is continued: the words that waited for its exit are a message of their own."""
    daemon.agent["turn_mode"] = "auto"    # not the default: a spawn that says "auto" took the key
    play(fake, closing_run(gate), GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    in_closing(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == ""    # nothing says `ok` while the process lives: its end does
    runner.ask(cid, "the held words", clock.t)
    assert json.loads(row(runner, cid)["agent_held"])["typed"] is True
    runner = daemon.boot()
    assert state(runner, cid) == "queued" and row(runner, cid)["agent_continued"] == 0
    runner.tick(clock.t)
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == ["the held words"]
    assert marks == [True, True]
    assert set(modes(fake)) == {"auto"}
    settle(runner, clock, cid)


def test_a_finished_turn_in_closing_is_not_told_it_was_cut_off(tmp_path, fake, clock, daemon, gate):
    """A `closing` row says nothing of the turn while its process lives, since a live CLI can still start another. At
    the daemon's stop the process's end, which has read everything Claude Code said, writes that it had ended well."""
    play(fake, closing_run(gate), GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    in_closing(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == ""
    runner = daemon.boot()
    case = row(runner, cid)
    assert case["agent_state"] == "idle" and case["agent_last"] == "ok" and case["agent_continued"] == 0
    runner.tick(clock.t)
    assert len(fake.spawns()) == 1 and "restarted: housekeepd restarted" not in texts(runner, cid, "agent")
    assert pushes(runner) == []    # no tap asked for this turn's result


def test_a_restart_in_a_good_turns_grace_is_not_told_it_was_cut_off(tmp_path, fake, clock, daemon, gate):
    """The turn's good result is handled and the 1 s grace runs, its row still `running`, when housekeepd restarts: the
    process's end writes `ok`, so the turn is over, and a result a tap asked for is pushed at the next start."""
    play(fake, closing_run(gate), GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].close_at is not None)    # the result handled, the grace running
    assert (state(runner, cid), row(runner, cid)["agent_last"]) == ("running", "")
    runner.store.update_case(cid, agent_push_result=1)    # a tap asked for this turn's result
    runner = daemon.boot()
    case = row(runner, cid)
    assert (case["agent_state"], case["agent_last"], case["agent_continued"]) == ("idle", "ok", 0)
    runner.tick(clock.t)
    assert len(fake.spawns()) == 1 and "restarted: housekeepd restarted" not in texts(runner, cid, "agent")
    assert [title.split(": ", 1)[1] for _, title, _, _ in pushes(runner)] == ["Claude finished: go"]


def test_a_restart_after_a_failed_result_carries_on(tmp_path, fake, clock, daemon, gate):
    """Only a good result says a turn ended well: after a failed one, with its process not yet exited, a restart
    carries the turn on, as it does any turn it cuts off. (With `over` set by any result, the process's end wrote `ok`
    and the next start read the failed turn as over: nothing carried it on.)"""
    play(fake, [{"text": "x"}, {"result": "error_during_execution", "text": "the turn broke"},
                {"wait_file": str(gate)}], GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].close_at is not None)    # the failed result handled, the grace runs
    runner = daemon.boot()
    assert "restarted: housekeepd restarted" in texts(runner, cid, "agent")
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 2


def test_a_hard_kill_in_a_good_turns_grace_carries_the_finished_turn_on_once(tmp_path, fake, clock, daemon, gate):
    """The window that is left, and its direction: a daemon killed outright (no end runs) between a good result and its
    process's exit leaves a row that says nothing of the turn, so the next start carries the finished turn on once."""
    play(fake, closing_run(gate), GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].close_at is not None)
    runner = daemon.crash()
    assert "restarted: housekeepd restarted" in texts(runner, cid, "agent")
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 2


def test_a_store_failure_at_the_ends_ok_carries_the_finished_turn_on_once(tmp_path, fake, clock, daemon, gate,
                                                                          monkeypatch):
    """The end's write is the one thing that says a turn was over at a daemon's stop. When it fails, the row says
    nothing, so the next start carries the finished turn on once: a repeat, never a lost turn."""
    play(fake, closing_run(gate), GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].close_at is not None)
    fail = FailOnce(runner, monkeypatch, lambda f: f.get("agent_last") == "ok")
    runner = daemon.boot()
    assert fail.left == 0, "the end's write changed, or it was not reached"
    assert "restarted: housekeepd restarted" in texts(runner, cid, "agent")
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 2


def test_a_restart_with_a_background_task_still_running_after_a_good_result_carries_on(tmp_path, fake, clock,
                                                                                       daemon):
    """A good result is not the end while a background task of the turn still runs: when the task ends, Claude Code
    starts a turn of its own for it (p30 of the R57 probe), which a restart now would cut off. The task still runs here,
    so no `over` is set, and the next start carries on. Its `--resume` begins as the first resume after a stop with a
    task still running did (R73 probe, 25 of 25 first-run and resume pairs): the task's `stopped` notification and an
    empty turn, then the restart note's own turn, whose reply reaches the case."""
    play(fake, [{"background": {"id": "bg1", "description": "wait"}}] + GOOD,
         [{"stopped_task": "bg1"}, {"text": "carried on"}] + GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].tasks and runner._procs[cid].result is not None)
    runner = daemon.boot()
    assert "restarted: housekeepd restarted" in texts(runner, cid, "agent")
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == [agentrules.restart_message("")]
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 2
    assert "carried on" in texts(runner, cid, "claude")    # the note's own turn: its reply reaches the case


def test_a_restart_between_a_background_tasks_end_and_its_turn_carries_on(tmp_path, fake, clock, daemon):
    """A background task of the turn ended after the turn's good result, and the daemon stops before the turn Claude
    Code starts for the task has begun (its `init` came 9 to 96 ms after the task's end in ten runs of the R57 probe:
    p11, p24, p30, p31, p34). The script starts no such turn: what is played is the stop in the moment after the task's
    end, which a file orders after the result. That result was not the process's last word: the next start carries
    on. Its `--resume` begins as p05 of the R71 probe's did, with a task's end that was queued and never taken: the
    task's `stopped` notification and an empty turn, then the restart note's own turn, whose reply reaches the case."""
    done = tmp_path / "task.done"
    play(fake, [{"background": {"id": "bg1", "description": "wait"}}] + GOOD
         + [{"wait_file": str(done)}, {"task_end": "bg1"}], [{"stopped_task": "bg1"}, {"text": "carried on"}] + GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].tasks and runner._procs[cid].result is not None)    # the result came first
    done.write_text("")
    wait_until(lambda: not runner._procs[cid].tasks and runner._procs[cid].close_at is not None)    # the grace runs
    runner = daemon.boot()
    assert "restarted: housekeepd restarted" in texts(runner, cid, "agent")
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == [agentrules.restart_message("")]
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 2
    assert "carried on" in texts(runner, cid, "claude")    # the note's own turn: its reply reaches the case


def a_task_still_runs_at_the_first_restart(daemon, fake, clock, *more):
    """A typed turn that leaves a background task running at its good result: no `over`, so a daemon restart after it
    carries on (`agent_continued` 1). The helper does no restart: the caller's `boot()` is the first. `more` are the
    carry-on's spawn and any after it. Returns the case id."""
    play(fake, [{"background": {"id": "bg1", "description": "wait"}}] + GOOD, *more)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].tasks and runner._procs[cid].result is not None)
    return cid


def a_word_waits_in_an_open_turn_a_task_outlives(daemon, fake, words, *more):
    """A word Claude Code has queued and never started, with a background task still running, by two logged pieces
    joined (no probe logged the whole): a typed turn launches the task (a tool call and its result) and writes text,
    and while that turn is open (it never ends here: no `result`) `words` are typed to it. A line written in a turn with
    no tool result after it stays `queued` until the turn's `result` (r21 of the R31 probe, a text-only turn: written
    at 2.160 s, `queued` at 2.161, `started` at 4.224, after the result at 4.220; and in p03 b of R57's one written
    after the turn's last tool result stayed `queued` until an interrupt cancelled it); a line written between two turns
    starts at once (p30 of the R57 probe), so that is no route to a held word. The helper does no restart: the caller's
    `boot()` is the first restart, whose SIGTERM cuts the turn before its result with the task still running. A stop
    leaves a queued line never started (p15 of the R57 probe, a SIGTERM; r08 and r09 of R31's, a SIGKILL), a SIGTERM in
    a turn's text ends it with no result (p33 of R57's), and after a stop mid-turn with a task still running every
    `--resume` began with the lead (R73 probe, p02, p04, p05 and p07, each cut during a foreground call, p05 by SIGKILL:
    11 of 11). `more` are the carry-on's spawn and any after it. Returns the case id."""
    cid = mid_turn(daemon, fake, *more, first=[{"background": {"id": "bg1", "description": "wait"}}] + WORKING)
    runner = daemon.runner
    wait_until(lambda: runner._procs[cid].tasks)
    runner.ask(cid, words, daemon.clock.t)
    read_by_fake(fake, words)
    assert [w for w, _ in runner._procs[cid].unseen] == [words]    # written, never proved read
    return cid


def stays_stopped_after_a_second_restart(runner, fake, cid):
    """The guard of `test_second_interruption_goes_idle_with_a_push`: no third spawn, the case `idle`/`failed`, its line
    and its push."""
    case = row(runner, cid)
    assert (case["agent_state"], case["agent_last"], case["agent_continued"]) == ("idle", "failed", 0)
    assert len(fake.spawns()) == 2 and not runner._procs
    assert "housekeepd restarted again before this turn finished: it stays stopped until you reply" in texts(
        runner, cid, "agent")
    assert len(runner.notifier.pushes) == 1 and "cut off by a second restart" in runner.notifier.pushes[0][0][1]


def test_a_second_restart_in_the_notes_turn_after_the_resumes_lead_leaves_the_case_stopped(tmp_path, fake, clock,
                                                                                          daemon):
    """The carry-on's `--resume` begins with the lead, as the first resume after a stop with a task still running did
    (R73 probe, 25 of 25 first-run and resume pairs): the task's `stopped` notice, an `init` and an empty good result
    that ran no model turn (`num_turns` 0), then the restart note's own turn. That result answers no word of ours, so
    it resets no `agent_continued`: a second restart during the note's own turn is a second restart before the
    carried-on turn finished, and the case stays stopped. When it reset the count, that restart carried on again (R73's
    third replay test). The third spawn's script is what the real CLI would play there: no lead, which comes once
    (R73's p08)."""
    note_go = tmp_path / "note.go"
    cid = a_task_still_runs_at_the_first_restart(
        daemon, fake, clock, [{"stopped_task": "bg1"}, {"text": "working"}, {"wait_file": str(note_go)}] + GOOD,
        [{"text": "working again"}] + GOOD)
    runner = daemon.boot()    # the first restart: carried on
    wait_until(lambda: "working" in texts(runner, cid, "claude"))    # the note's own turn, after the lead
    assert row(runner, cid)["agent_continued"] == 1
    runner = daemon.boot()    # the second, in the note's turn
    stays_stopped_after_a_second_restart(runner, fake, cid)


def test_a_second_restart_between_the_resumes_lead_and_the_notes_turn_leaves_the_case_stopped(tmp_path, fake, clock,
                                                                                             daemon):
    """The same restart in the moment between the lead's empty result and the note's `init` (9 to 38 ms in the R73
    probe), held there by `start_after` behind `stopped_task`. The lead's result set no `over`, so the daemon's stop
    leaves a row that says nothing of the turn, and `agent_continued` is still 1: the guard leaves the case stopped,
    with its line and its push. When that result set `over`, the stop wrote the turn as over (`closing`/`ok`), the case
    went idle and the note's turn was lost with no word."""
    never = tmp_path / "note.go"    # never written: the process stays between the lead's result and the note's take
    cid = a_task_still_runs_at_the_first_restart(
        daemon, fake, clock, [{"stopped_task": "bg1"}, {"start_after": str(never)}, {"text": "carried on"}] + GOOD,
        [{"text": "carried on again"}] + GOOD)
    runner = daemon.boot()    # the first restart: carried on
    wait_until(lambda: cid in runner._procs and (runner._procs[cid].result or {}).get("num_turns") == 0)    # the lead's
    runner = daemon.boot()    # the second, before the note's `init`
    stays_stopped_after_a_second_restart(runner, fake, cid)
    assert "carried on" not in texts(runner, cid, "claude")    # the note's turn never began


# The second cut of a carry-on: housekeepd restarted, or killed outright (the next start has only what the row held).
SECOND_CUT = pytest.mark.parametrize("cut", ["restart", "kill"])


def cut_again(daemon, cut):
    return daemon.boot() if cut == "restart" else daemon.crash()


@SECOND_CUT
def test_words_a_carry_on_holds_are_still_held_when_it_is_cut_between_the_resumes_lead_and_the_notes_init(
        tmp_path, fake, clock, daemon, cut):
    """A word typed while the first process's turn is open, after its last tool result, which Claude Code queues and
    starts only after that turn's result (r21 of the R31 probe; in p03 b of R57's one written after the last tool result
    stayed `queued`), is held when the first restart cuts the turn, and goes with the restart note. The carry-on's
    `--resume` begins with the lead, as all 25 of the R73 probe's did after a stop with a task still running (11 of them
    after a stop mid-turn, p02's six among them): the note's `queued`, the lead's `init` and its empty result, and only
    then the note's `started` and `init`. Neither the lead's `init` nor its result began the note's line, so neither
    takes the word: cut there, the case stays stopped with the word held, and the next message
    carries it. When the lead's `init` took it, it was held nowhere and the next message went without it."""
    never = tmp_path / "note.go"    # never written: the process stays between the lead's result and the note's take
    cid = a_word_waits_in_an_open_turn_a_task_outlives(
        daemon, fake, "typed and never started",
        [{"stopped_task": "bg1"}, {"start_after": str(never)}, {"text": "carried on"}] + GOOD, GOOD)
    runner = daemon.boot()    # the first restart: the turn cut, carried on, the word with the note
    wait_until(lambda: cid in runner._procs and (runner._procs[cid].result or {}).get("num_turns") == 0)    # the lead's
    assert said(fake, 1) == [agentrules.restart_message("typed and never started")]
    runner = cut_again(daemon, cut)    # before the note's `init`
    stays_stopped_after_a_second_restart(runner, fake, cid)
    assert held_now(runner, cid) == ("typed and never started", True)
    runner.ask(cid, "and this", clock.t)
    settle(runner, clock, cid)
    assert said(fake, 2) == ["typed and never started\n\nand this"]
    assert row(runner, cid)["agent_last"] == "ok" and held_now(runner, cid) is None


@SECOND_CUT
def test_a_word_told_as_a_carry_on_starts_is_held_until_claude_code_starts_it(
        tmp_path, fake, clock, daemon, cut, marks):
    """A word typed while the carry-on's Claude Code starts up waits in the outbox until the process's first `init`,
    which is the lead's, and is written there. Claude Code queues it behind the note, whose turn begins after the lead's
    result, and a text-only turn like this one doesn't start it (r21 of the R31 probe; a turn with a tool call takes a
    queued line in at its next tool result, r07). So the lead's result takes no word (it ran no model turn), the
    note's `init` takes the note's line alone, and the word stays held through the note's text-only turn, in memory and
    in the row: cut there, the next carry-on sends it again (the word reset `agent_continued`). When the lead's result
    took it, the next carry-on told Claude only the restart note."""
    start, note_go = tmp_path / "start.go", tmp_path / "note.go"
    cid = a_task_still_runs_at_the_first_restart(
        daemon, fake, clock,
        [{"start_after": str(start)}, {"stopped_task": "bg1"}, {"text": "working"}, {"wait_file": str(note_go)}] + GOOD,
        [{"text": "working again"}] + GOOD)
    runner = daemon.boot()    # the first restart: carried on, its Claude Code still starting up
    runner.ask(cid, "typed at start-up", clock.t)    # waits in the outbox for the first `init`
    start.write_text("")
    wait_until(lambda: "working" in texts(runner, cid, "claude"))    # the note's own turn, after the lead
    read_by_fake(fake, "typed at start-up", 1)    # written at the lead's `init`, and queued behind the note
    assert [w for w, _ in runner._procs[cid].unseen] == ["typed at start-up"]
    assert held_now(runner, cid) == ("typed at start-up", True)    # a person's word, told to any turn
    runner = cut_again(daemon, cut)    # in the note's turn
    settle(runner, clock, cid)
    assert said(fake, 2) == [agentrules.restart_message("typed at start-up")]
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 3 and held_now(runner, cid) is None
    assert marks[-1] is True    # the next carry-on carries the person's mark


def test_a_word_told_as_a_carry_on_starts_is_held_when_claude_code_dies_in_the_notes_turn(tmp_path, fake, clock,
                                                                                         daemon):
    """The same word, and Claude Code dies in the note's turn before it starts the word: the turn failed, and the word,
    which Claude Code never started, waits bare for the next message, with the line that says so. When the lead's
    result took it, the case went `idle`/`failed` holding nothing, and the next message went without it."""
    start, note_go = tmp_path / "start.go", tmp_path / "note.go"
    cid = a_task_still_runs_at_the_first_restart(
        daemon, fake, clock,
        [{"start_after": str(start)}, {"stopped_task": "bg1"}, {"text": "working"}, {"wait_file": str(note_go)},
         {"kill_self": 9}], GOOD)
    runner = daemon.boot()
    runner.ask(cid, "typed at start-up", clock.t)
    start.write_text("")
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    read_by_fake(fake, "typed at start-up", 1)
    note_go.write_text("")    # Claude Code dies
    settle(runner, clock, cid)
    assert (row(runner, cid)["agent_last"], held_now(runner, cid)) == ("failed", ("typed at start-up", True))
    assert agentrules.kept_words_line(False) in texts(runner, cid, "agent")
    runner.ask(cid, "and this", clock.t)
    settle(runner, clock, cid)
    assert said(fake, 2) == ["typed at start-up\n\nand this"] and row(runner, cid)["agent_last"] == "ok"


def test_words_a_carry_on_holds_leave_at_the_notes_own_init_after_the_resumes_lead(tmp_path, fake, clock, daemon):
    """The same carry-on left to run, the word typed while the first process's turn was open: the note's own `started`
    and `init` take its line, so from there the word is held nowhere (in memory or in the row), and the good end has
    nothing to send again. A guard: master ends the same (its lead's `init` took the word), and a rule that kept the
    word past the note's own `init` fails it."""
    note_go = tmp_path / "note.go"
    cid = a_word_waits_in_an_open_turn_a_task_outlives(
        daemon, fake, "typed and never started",
        [{"stopped_task": "bg1"}, {"text": "carried on"}, {"wait_file": str(note_go)}] + GOOD)
    runner = daemon.boot()
    wait_until(lambda: "carried on" in texts(runner, cid, "claude"))    # the note's own turn
    assert not runner._procs[cid].unseen and held_now(runner, cid) is None
    note_go.write_text("")
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 2 and held_now(runner, cid) is None


def a_task_ends_mid_turn(fake, tmp_path, *more, own_turn=None):
    """A typed turn that starts a background task, writes text, and holds until `turn.go`: the task ends (`task.done`)
    while the turn is under way, then the turn's good result, and after it the task's own turn when `own_turn` gives
    its words. `more` are the later spawns. Returns the gates."""
    task_done, turn_go = tmp_path / "task.done", tmp_path / "turn.go"
    play(fake, [{"background": {"id": "bg1", "description": "wait"}}, {"text": "working"},
                {"wait_file": str(task_done)}, {"task_end": "bg1"}, {"wait_file": str(turn_go)}] + GOOD
         + ([{"task_turn": own_turn}] if own_turn else []), *more)
    return task_done, turn_go


def end_the_task_mid_turn(runner, cid, task_done, turn_go):
    """The task's end read while the turn is under way, then the turn's good result read, with no task left."""
    proc = runner._procs[cid]
    wait_until(lambda: proc.tasks and "working" in texts(runner, cid, "claude"))
    task_done.write_text("")
    wait_until(lambda: not proc.tasks)
    turn_go.write_text("")
    wait_until(lambda: proc.result is not None)
    return proc


def test_a_restart_before_the_turn_of_a_task_that_ended_mid_turn_carries_it_on(tmp_path, fake, clock, daemon):
    """A background task that ends while the model writes sends its end mid-turn, so no task is left at the turn's good
    result, and Claude Code starts a turn of its own for it after that result: its `init` came 8 to 21 ms later in 20
    runs of the R71 probe (p02, p03 and p06, two each; p07's eleven; p08 33, 35 and 37). The daemon's SIGTERM in the
    first ~1 ms of that gap ended the CLI with no `init` (8 of 8), and that turn never ran, not at a `--resume` either.
    So that result is not the process's last word: the next start carries on, with the restart note behind the CLI's own
    `stopped` notice for the task; the task's completion is never delivered. Its `--resume` begins as the real one did
    (p05): the task's `stopped` notification and an empty turn, then the restart note's own turn, whose reply reaches
    the case; the empty result's grace ends nothing. (The script gives the task no turn of its own: the stop lands
    before it, as p05's did.)"""
    note_go = tmp_path / "note.go"
    gates = a_task_ends_mid_turn(fake, tmp_path,
                                 [{"stopped_task": "bg1"}, {"text": "carried on"}, {"wait_file": str(note_go)}] + GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    end_the_task_mid_turn(runner, cid, *gates)
    runner = daemon.boot()
    assert "restarted: housekeepd restarted" in texts(runner, cid, "agent")
    wait_until(lambda: "carried on" in texts(runner, cid, "claude"))
    clock.t += runner.CLOSE_GRACE_S + 1
    runner.tick(clock.t)
    assert state(runner, cid) == "running"    # the note's own turn runs: nothing closed it at the empty result
    note_go.write_text("")
    settle(runner, clock, cid)
    assert said(fake, 1) == [agentrules.restart_message("")]
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 2


def test_a_restart_before_the_turn_of_a_task_from_an_earlier_turn_that_ended_mid_turn_carries_it_on(tmp_path, fake,
                                                                                                      clock, daemon):
    """The same with a task the turn didn't start: it ran on from the first turn (whose result kept stdin open), and
    ends while the model writes the answer to a later word. What counts is the task's end, not its start."""
    task_done, turn_go = tmp_path / "task.done", tmp_path / "turn.go"
    play(fake, [{"background": {"id": "bg1", "description": "wait"}}] + GOOD
         + [{"wait_user": True}, {"text": "working"}, {"wait_file": str(task_done)}, {"task_end": "bg1"},
            {"wait_file": str(turn_go)}] + GOOD, [{"stopped_task": "bg1"}, {"text": "carried on"}] + GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    proc = runner._procs[cid]
    wait_until(lambda: proc.tasks and proc.result is not None)    # the first turn's result, the task still running
    runner.ask(cid, "and this", clock.t)
    end_the_task_mid_turn(runner, cid, task_done, turn_go)
    runner = daemon.boot()
    assert "restarted: housekeepd restarted" in texts(runner, cid, "agent")
    wait_until(lambda: "carried on" in texts(runner, cid, "claude"))
    settle(runner, clock, cid)
    assert said(fake, 1) == [agentrules.restart_message("")]
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 2


def test_a_restart_after_the_own_turn_of_a_task_that_ended_mid_turn_is_not_told_it_was_cut_off(tmp_path, fake,
                                                                                                clock, daemon):
    """The task's own turn began (its `init` forgets that a task ended) and ended well: that result is the process's
    last word, so the daemon's stop reads the turn as over, as after any good turn."""
    gates = a_task_ends_mid_turn(fake, tmp_path, own_turn="FINISHED")
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    proc = end_the_task_mid_turn(runner, cid, *gates)
    wait_until(lambda: proc.result is not None and proc.result.get("result") == "FINISHED")
    runner = daemon.boot()
    case = row(runner, cid)
    assert (case["agent_state"], case["agent_last"], case["agent_continued"]) == ("idle", "ok", 0)
    runner.tick(clock.t)
    assert len(fake.spawns()) == 1 and "restarted: housekeepd restarted" not in texts(runner, cid, "agent")


def test_a_restart_after_a_turn_that_folded_in_a_tasks_end_carries_it_on_once(tmp_path, fake, clock, daemon):
    """The cost of the rule above. A background task that ends during a foreground call of the same turn is folded into
    that turn at the call's result, and no turn of its own follows (p01 of the R71 probe, two runs). Its end frames come
    mid-turn all the same. The logs tell it from a task whose own turn is still to come (an end read before the turn's
    last tool result was folded in, 2 of 2; one read after that tool result got a turn of its own in every run that let
    such a turn begin, 31: 20 of the R71 probe, with the end mid-turn, and 11 with the end between turns (p08 39 of the
    R71 probe and 10 of R57's); in the other 8 of the R71 probe a SIGTERM ended the CLI first), but the fold was logged
    only at a Bash call's result and a wrong guess loses a turn, so the reader doesn't try: a daemon stop before the
    process's exit carries the finished turn on once. A repeat, never a loss. The script ends the task right after the
    call's tool_use, as p01's did, and gives it no turn of its own."""
    call_done, turn_go = tmp_path / "call.done", tmp_path / "turn.go"
    play(fake, [{"background": {"id": "bg1", "description": "wait"}},
                {"tool": "Bash", "input": {"command": "sleep 6"}, "until": str(call_done), "task_end": "bg1"},
                {"text": "working"}, {"wait_file": str(turn_go)}] + GOOD, GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    proc = runner._procs[cid]

    def ended_in_the_call():
        with runner._lock:
            return proc.task_ended and "Bash: sleep 6" in [tool["text"] for tool in proc.tools.values()]
    wait_until(ended_in_the_call)    # the task's end, read while the foreground call runs
    call_done.write_text("")
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    turn_go.write_text("")
    wait_until(lambda: proc.result is not None)
    runner = daemon.boot()
    assert "restarted: housekeepd restarted" in texts(runner, cid, "agent")
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == [agentrules.restart_message("")]
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 2


def test_limited_survives_a_restart(tmp_path, fake, clock, daemon, marks):
    daemon.agent["turn_mode"] = "auto"    # not the default: a spawn that says "auto" took the key
    reset = clock.t + 600
    play(fake, out_of_limit(reset), GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    resume_at = row(runner, cid)["agent_resume_at"]
    runner = daemon.boot()
    case = row(runner, cid)
    assert case["agent_state"] == "limited" and case["agent_resume_at"] == resume_at and case["agent_continued"] == 0
    assert len(fake.spawns()) == 1
    runner.tick(clock.t)
    assert state(runner, cid) == "limited"
    clock.t = reset
    runner.tick(clock.t)
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == [agentrules.limit_message()]
    assert marks == [True, False]
    assert set(modes(fake)) == {"auto"}
    settle(runner, clock, cid)


def test_restart_with_no_command_goes_idle_with_a_line(tmp_path, fake, clock, daemon):
    play(fake, WORKING)
    runner = daemon.boot()
    live = runner.ask(None, "go", clock.t)
    wait_until(lambda: "working" in texts(runner, live, "claude"))
    queued = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.store.update_case(queued, agent_state="queued", agent_held=json.dumps(
        {"text": "a verdict", "typed": False, "at": clock.t}))
    runner = daemon.boot(command="")
    assert state(runner, live) == "idle" and state(runner, queued) == "idle"
    for cid in (live, queued):
        assert row(runner, cid)["agent_last"] == "failed"
        assert any("no [agent] command in the config" in t for t in texts(runner, cid, "agent"))
    assert json.loads(row(runner, queued)["agent_held"])["text"] == "a verdict"    # the words aren't lost
    assert len(fake.spawns()) == 1


def test_no_store_write_after_close(tmp_path, fake, clock, daemon):
    cid = mid_turn(daemon, fake)
    runner = daemon.runner
    wait_until(lambda: row(runner, cid)["agent_why"] == "working")    # the text's last write, after its line shows
    wrote = []
    real = runner.store._write

    def spying(*args, **kw):
        wrote.append(args)
        return real(*args, **kw)
    runner.store._write = spying
    proc = reader_of(runner, cid)
    runner.close()
    proc.reader.join(5)
    assert not proc.reader.is_alive() and wrote == []
    assert state(runner, cid) == "running"


# -- a stop reaches every exit before anything is spawned ---------------------------------------------------------


def test_a_closing_process_with_held_words_does_not_spawn_during_a_stop(tmp_path, fake, clock, daemon, gate):
    play(fake, closing_run(gate), GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    in_closing(runner, clock, cid)
    runner.tell(cid, "held words", clock.t)
    proc = reader_of(runner, cid)
    daemon.stop.set()
    gate.write_text("")
    proc.reader.join(5)
    assert len(fake.spawns()) == 1 and state(runner, cid) == "closing"
    assert json.loads(row(runner, cid)["agent_held"])["text"] == "held words"


def test_a_good_result_killed_just_before_stop_does_not_spawn(tmp_path, fake, clock, daemon, gate):
    play(fake, closing_run(gate), GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    in_closing(runner, clock, cid)
    runner.tell(cid, "held words", clock.t)
    proc = reader_of(runner, cid)
    setter = threading.Timer(0.2, daemon.stop.set)
    os.killpg(proc.popen.pid, 15)
    setter.start()
    proc.reader.join(5)
    setter.join()
    assert len(fake.spawns()) == 1 and state(runner, cid) == "closing"
    assert json.loads(row(runner, cid)["agent_held"])["text"] == "held words"


def test_a_word_reaching_a_dead_process_during_the_wait_is_kept(tmp_path, fake, clock, daemon):
    cid = mid_turn(daemon, fake, GOOD)
    runner = daemon.runner
    proc = reader_of(runner, cid)
    os.killpg(proc.popen.pid, 15)
    wait_until(lambda: proc.stdin is None)
    runner.ask(cid, "too late", clock.t)    # the process is gone, and the wait has it still in the table
    daemon.stop.set()
    proc.reader.join(5)
    assert json.loads(row(runner, cid)["agent_held"])["text"] == "too late"
    assert state(runner, cid) == "running"
    runner = daemon.boot()
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == [agentrules.restart_message("too late")]


def test_a_message_during_a_stop_is_held_not_written(tmp_path, fake, clock, daemon):
    cid = mid_turn(daemon, fake, GOOD)
    runner = daemon.runner
    daemon.stop.set()
    runner.ask(cid, "while it stops", clock.t)
    assert json.loads(row(runner, cid)["agent_held"]) == {"text": "while it stops", "typed": True, "at": clock.t}
    assert len(said(fake, 0)) == 1    # only the first message reached the process
    runner = daemon.boot()
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == [agentrules.restart_message("while it stops")]


def test_a_word_typed_after_the_ends_ok_starts_as_itself_and_a_stop_there_stays_stopped(tmp_path, fake, clock,
                                                                                        daemon, gate):
    """The process's end wrote `closing`/`ok` at the daemon's stop, and the web still serves for a moment: a word typed
    then is held as the row's own and starts as itself at the next start, and a Stop then writes `stopped` over the
    `ok`, a turn that was over all the same."""
    play(fake, closing_run(gate), GOOD, closing_run(gate), GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].close_at is not None)
    proc = reader_of(runner, cid)
    daemon.stop.set()
    runner.close()
    assert not proc.reader.is_alive()
    assert (state(runner, cid), row(runner, cid)["agent_last"]) == ("closing", "ok")
    runner.ask(cid, "late", clock.t)
    assert json.loads(row(runner, cid)["agent_held"]) == {"text": "late", "typed": True, "at": clock.t}
    runner = daemon.boot()
    assert state(runner, cid) == "queued" and "restarted: housekeepd restarted" not in texts(runner, cid, "agent")
    runner.tick(clock.t)
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == ["late"]
    wait_until(lambda: runner._procs[cid].close_at is not None)    # the same again, with a Stop in place of the word
    proc = reader_of(runner, cid)
    daemon.stop.set()
    runner.close()
    assert not proc.reader.is_alive()
    assert (state(runner, cid), row(runner, cid)["agent_last"]) == ("closing", "ok")
    runner.stop_turn(cid, "the user", clock.t)
    assert (state(runner, cid), row(runner, cid)["agent_last"]) == ("closing", "stopped")
    runner = daemon.boot()
    assert (state(runner, cid), row(runner, cid)["agent_last"]) == ("idle", "stopped") and len(fake.spawns()) == 2


def test_words_of_a_spawn_caught_by_the_stop_wait_for_the_next_start(
        tmp_path, fake, clock, daemon, monkeypatch, marks):
    daemon.agent["turn_mode"] = "auto"    # not the default: a spawn that says "auto" took the key
    play(fake, GOOD, GOOD)
    real = agent_module.subprocess.Popen
    in_popen, gate, made = threading.Event(), threading.Event(), []

    def gated(*args, **kw):
        in_popen.set()
        assert gate.wait(10)
        made.append(real(*args, **kw))
        return made[-1]
    monkeypatch.setattr(agent_module.subprocess, "Popen", gated)
    runner = daemon.boot()
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    asking = threading.Thread(target=runner.ask, args=(cid, "typed words", clock.t))
    asking.start()
    assert in_popen.wait(10)
    daemon.stop.set()
    gate.set()
    asking.join(10)
    assert made[0].wait(10) is not None
    case = row(runner, cid)
    assert cid not in runner._procs and case["agent_state"] == "queued" and case["agent_session"] == ""
    assert json.loads(case["agent_held"])["text"] == "typed words" and json.loads(case["agent_held"])["typed"] is True
    monkeypatch.setattr(agent_module.subprocess, "Popen", real)
    before = len(fake.spawns())    # the discarded process may or may not have got as far as its log
    runner = daemon.boot()
    runner.tick(clock.t)
    wait_until(lambda: said(fake, before))
    assert "typed words" in said(fake, before)[0] and "restarted" not in said(fake, before)[0]
    assert "--session-id" in fake.spawns()[before]["argv"]
    assert marks == [True, True]
    assert set(modes(fake)) == {"auto"}


def test_tick_during_a_stop_claims_nothing(tmp_path, fake, clock, daemon):
    play(fake, GOOD)
    runner = daemon.boot()
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.tell(cid, "a verdict", clock.t)
    wait_until(lambda: len(fake.spawns()) == 1)
    settle(runner, clock, cid)
    runner.store.update_case(cid, agent_state="queued", agent_held=json.dumps(
        {"text": "queued words", "typed": False, "at": clock.t}))
    daemon.stop.set()
    runner.tick(clock.t)
    assert state(runner, cid) == "queued" and json.loads(row(runner, cid)["agent_held"])["text"] == "queued words"
    assert len(fake.spawns()) == 1


def test_a_claim_that_loses_the_race_with_the_stop_goes_back_to_the_queue(tmp_path, fake, clock, daemon, monkeypatch):
    """The stop lands between `tick`'s check and its launch: a queued case's words go back, and a carried-on one's."""
    play(fake)
    runner = daemon.boot()
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.store.update_case(cid, agent_state="queued", agent_held=json.dumps(
        {"text": "queued words", "typed": False, "at": clock.t}))
    real = runner._launch

    def stop_first(proc, now):
        daemon.stop.set()
        real(proc, now)
    monkeypatch.setattr(runner, "_launch", stop_first)
    runner.tick(clock.t)
    assert cid not in runner._procs and state(runner, cid) == "queued" and len(fake.spawns()) == 0
    assert json.loads(row(runner, cid)["agent_held"])["text"] == "queued words"


def test_a_user_stop_just_before_the_daemons_is_not_continued(tmp_path, fake, clock, daemon):
    cid = mid_turn(daemon, fake, first=LEAVING)
    runner = daemon.runner
    runner.stop_turn(cid, "", clock.t)
    daemon.stop.set()
    runner = daemon.boot()
    case = row(runner, cid)
    assert case["agent_state"] == "idle" and case["agent_last"] == "stopped" and len(fake.spawns()) == 1


def test_a_user_stop_after_a_good_result_stays_stopped_through_the_daemons_stop(tmp_path, fake, clock, daemon):
    """A Stop in the grace, its process still on its way out when the daemon stops: the process's end leaves the Stop's
    word, though the last result it read was a good one, and the result a tap asked for is not pushed."""
    cid = mid_turn(daemon, fake, GOOD, first=LEAVING + GOOD)
    runner = daemon.runner
    wait_until(lambda: runner._procs[cid].close_at is not None)
    runner.store.update_case(cid, agent_push_result=1)
    runner.stop_turn(cid, "the user", clock.t)
    assert (state(runner, cid), row(runner, cid)["agent_last"]) == ("closing", "stopped")
    runner = daemon.boot()
    case = row(runner, cid)
    assert (case["agent_state"], case["agent_last"]) == ("idle", "stopped")
    assert len(fake.spawns()) == 1 and pushes(runner) == []


def test_words_after_a_user_stop_start_as_themselves_after_a_restart(tmp_path, fake, clock, daemon):
    cid = mid_turn(daemon, fake, GOOD, first=LEAVING)
    runner = daemon.runner
    runner.stop_turn(cid, "", clock.t)
    runner.ask(cid, "new intent", clock.t)
    daemon.stop.set()
    runner = daemon.boot()
    assert state(runner, cid) == "queued"
    runner.tick(clock.t)
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == ["new intent"]
    settle(runner, clock, cid)


# -- the two edges the reviews left ----------------------------------------------------------------------------------


def test_a_store_failure_at_the_close_loses_no_process(runner, fake, clock, monkeypatch):
    play(fake, GOOD, GOOD)
    first = runner.ask(None, "one", clock.t)
    second = runner.ask(None, "two", clock.t)
    # each grace armed, not just each result in: the reader sets the result, writes the turn's lines, then arms the
    # grace, and a tick between the two passes that process by (2 or 3 in 480 runs on a loaded host; R26)
    wait_until(lambda: all(getattr(runner._procs.get(c), "close_at", None) is not None for c in (first, second)))
    FailOnce(runner, monkeypatch, lambda f: f.get("agent_state") == "closing")
    clock.t += runner.CLOSE_GRACE_S + 0.5
    runner.tick(clock.t)    # one of the two fails its write; the other closes all the same
    wait_until(lambda: sum(state(runner, c) == "idle" for c in (first, second)) == 1)
    runner.tick(clock.t)    # the first tries again
    wait_until(lambda: all(state(runner, c) == "idle" for c in (first, second)))


def test_a_store_failure_at_the_carry_on_still_signals(runner, fake, clock, monkeypatch):
    play(fake, WORKING)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    proc = reader_of(runner, cid)
    proc.stop_at = clock.t
    clock.t += runner.STOP_TERM_S
    monkeypatch.setattr(runner, "_carry_on_due", lambda now: (_ for _ in ()).throw(sqlite3.OperationalError("full")))
    with pytest.raises(sqlite3.OperationalError):
        runner.tick(clock.t)
    assert proc.termed
    proc.reader.join(5)
    assert not proc.reader.is_alive() and fake.signals(0) == [15]


def test_words_typed_before_a_stop_never_resume_when_the_process_exits_in_the_gap(runner, fake, clock, monkeypatch):
    play(fake, WORKING)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    proc = reader_of(runner, cid)
    proc.outbox.append(("typed before the stop", True))    # written by nobody yet
    real = runner._stop_process

    def exits_first(p, *args, **kw):    # the process ends between stop_turn's lock block and this
        os.killpg(p.popen.pid, 9)
        p.reader.join(5)
        return real(p, *args, **kw)
    monkeypatch.setattr(runner, "_stop_process", exits_first)
    runner.stop_turn(cid, "", clock.t)
    wait_until(lambda: state(runner, cid) == "idle")
    case = row(runner, cid)
    assert case["agent_last"] == "stopped" and case["agent_held"] is None and len(fake.spawns()) == 1


def test_a_stop_during_a_spawn_that_cant_start_holds_nothing(runner, fake, clock, monkeypatch):
    popen = GatedPopen(monkeypatch, 1)
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    asking = threading.Thread(target=runner.ask, args=(cid, "dropped by the stop", clock.t))
    asking.start()
    assert popen.in_popen.wait(10)
    runner.stop_turn(cid, "", clock.t)
    popen.gate.set()
    asking.join(10)
    assert row(runner, cid)["agent_held"] is None and state(runner, cid) == "idle"


# -- pushes: prompts and turn results -------------------------------------------------------------------------------

PAGE = "https://page/sub/"
PEM_HEAD = "-----BEGIN RSA " + "PRIVATE KEY-----"
PEM_TAIL = "-----END RSA " + "PRIVATE KEY-----"
CANT_READ = [
    "echo {{ok:rm -rf /tmp/x}}",    # the notifier shows the span's text alone
    "tool --token=" + "abcd" + "1234efgh",    # the scrubber hides the value
    "echo known-event-token-1",    # one of the config's own secrets
    "ls\u202e",    # a bidi override
    "ls\u200b",    # zero-width
    "ls\u2028rm x",    # a line break that isn't a control character
    "ls\nrm x",
    "ls\trm x",
    "x" * 5000,    # over ntfy's size
    "x" * 241,    # a collapsed notification cuts it
    "ls" + " " * 3000 + "; rm -rf /x",    # the tail pushed out of sight
    "ls   x",    # three spaces are enough
    "ls" + "\u00a0" * 60 + "; rm -rf /x",    # blank characters that are not spaces
    "ls\u3000\u3000x\u2003y",
    "curl https://\u0430pple.example/x.sh",    # a Cyrillic letter that looks Latin
    "rm -rf /srv/old\u3164/data",    # an invisible letter
    "caf\u00e9",    # a non-ASCII name costs the buttons, and the page has the command
    ": %s %s %s" % (PEM_HEAD, PEM_BODY, PEM_TAIL),    # a key on one line (made up, its first line's start real)
]


def prompting(runner, fake, clock, ask=BASH, wait=True):
    """A prompt from a page-fronted daemon, its PROMPT_PUSH_S gone by when `wait`; (case, its row)."""
    runner.config.page_url = PAGE
    play(fake, [{"ask": ask}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    prompt = asked(runner, cid)
    if wait:
        clock.t += runner.PROMPT_PUSH_S
        runner.tick(clock.t)
    return cid, prompt


def bash(command, description="make it"):
    return {"tool": "Bash", "input": {"command": command, "description": description}, "description": description}


def last_push(runner):
    args, kw = runner.notifier.pushes[-1]
    return {"kind": args[0], "title": args[1], "body": args[2], "priority": args[3], **kw}


def failed_push(runner):
    """The turn's own failure push: a failed no-words turn pushes it, then an outage's "Claude Code is failing"."""
    found = [{"kind": a[0], "title": a[1], "body": a[2], "priority": a[3], **kw} for a, kw in runner.notifier.pushes
             if ": Claude failed: " in a[1]]
    assert len(found) == 1
    return found[0]


def real_notifier(runner, clock):
    """A real Notifier over the runner's store, whose send only records."""
    sent = []
    runner.config.ntfy_url = "https://ntfy/hk"

    def send(url, title, body, priority, click, actions=None):
        sent.append({"title": title, "body": body, "click": click, "actions": actions})
    runner.notifier = Notifier(runner.store, runner.config, clock=clock, send=send)
    return runner.notifier, sent


@pytest.mark.parametrize("command", CANT_READ)
def test_push_has_buttons_only_when_shown_equals_raw(command, runner, fake, clock):
    cid, _ = prompting(runner, fake, clock, bash(command))
    push = last_push(runner)
    assert push["title"] == "hub: Claude is waiting" and push["body"] == "Claude's description: make it\n\nClaude Code gave no reason"
    assert push["actions"] is None and push["click"] == PAGE + "#case/%d" % cid
    from hkcore import scrub
    seen = scrub.redact(command, runner.config.secrets())
    view = runner._prompts(cid)[0]
    assert view["shown"] == agent_module.visible(seen)    # what runs, as every client draws it, redacted
    assert bool(view["allow_why"]) == (seen != command)    # and a secret in it withholds Allow everywhere


def test_plain_command_gets_allow_and_deny_with_the_command_in_the_body(runner, fake, clock):
    cid, prompt = prompting(runner, fake, clock)
    push = last_push(runner)
    assert (push["kind"], push["title"], push["priority"]) == ("prompt", "hub: Claude wants to run on hub", 4)
    assert push["body"] == "touch /srv/data/x\n\nClaude's description: make it\n\nClaude Code gave no reason"
    assert push["actions"] == [
        {"label": "Allow", "url": PAGE + "api/prompt/%s/allow" % prompt["code"], "method": "POST"},
        {"label": "Deny", "url": PAGE + "api/prompt/%s/deny" % prompt["code"], "method": "POST"}]
    assert push["security"] is True and push["click"] == PAGE + "#case/%d" % cid and push["case_id"] == cid
    assert runner.store.prompt(prompt["id"])["push_id"] == 1
    runner.tick(clock.t + 5)
    assert len(runner.notifier.pushes) == 1    # once


def test_the_push_says_why_claude_code_asked_or_that_it_gave_no_reason(runner, fake, clock):
    runner.config.page_url = PAGE
    play(fake, [{"ask": {**BASH, "decision_reason": "X", "decision_reason_type": "classifier"}}] + GOOD,
         [{"ask": bash("ls\trm x")}] + GOOD)
    pushes = []
    for _ in range(2):
        cid = runner.ask(None, "go", clock.t)
        prompt = asked(runner, cid)
        clock.t += runner.PROMPT_PUSH_S
        runner.tick(clock.t)
        push = last_push(runner)
        pushes.append((push["body"], push["actions"] is not None))
        runner.answer(prompt_id=prompt["id"], allow=False, who="hk", now=clock.t)
        settle(runner, clock, cid)
    # the line costs no button, as it is what the notifier shows; a link has no command on it, and the reason all the same
    assert pushes == [("touch /srv/data/x\n\nClaude's description: make it\n\nWhy Claude Code asked: X; source: classifier", True),
                      ("Claude's description: make it\n\nClaude Code gave no reason", False)]


def test_the_reason_on_a_push_is_one_short_line_redacted_with_todays_secrets(runner, clock):
    runner.config.page_url = PAGE
    prompt = {"host": "hub", "kind": "tool", "tool": "Bash", "description": "", "why": "late-secret-1 " + "word " * 100}
    runner.config.tokens["late"] = "late-secret-1"    # a secret added after the prompt opened
    push = prompt_push(prompt, "ls", False, {"command": "ls"}, runner.config)
    why = push["body"].split("\n\n")[-1]
    assert why.startswith("Why Claude Code asked: [redacted] word") and why.endswith("word\u2026")
    assert len(why) <= agent_module.PUSH_WHY_MAX and "late-secret" not in push["body"]


def test_a_command_exactly_at_the_limit_fits_and_a_character_more_doesnt(runner, clock):
    prompt = {"host": "hub", "kind": "tool", "tool": "Bash", "description": "", "why": ""}
    runner.config.page_url = PAGE
    for command, buttons in (("x" * 240, True), ("x" * 241, False), ("a  b", True), ("a   b", False)):
        assert prompt_push(prompt, command, False, {"command": command}, runner.config)["buttons"] is buttons


def test_only_a_bash_input_of_the_four_known_keys_gets_buttons(runner, fake, clock):
    prompt = {"host": "hub", "kind": "tool", "tool": "Bash", "description": "", "why": ""}
    runner.config.page_url = PAGE
    ok = {"command": "ls", "description": "d", "timeout": 5, "run_in_background": True}
    assert prompt_push(prompt, "ls", False, ok, runner.config)["buttons"] is True
    for tool_input in ({**ok, "dangerouslyDisableSandbox": True}, {**ok, "sandbox": {}}, {"description": "no command"},
                       {"command": ["ls"]}, None, "ls"):
        assert prompt_push(prompt, "ls", False, tool_input, runner.config)["buttons"] is False
    cid, _ = prompting(runner, fake, clock, {"tool": "Bash", "input": {"command": "ls", "dangerouslyDisableSandbox": True},
                                              "description": "run it"})
    push = last_push(runner)    # Allow answers with the whole input, so one that carries more is a link
    assert push["title"] == "hub: Claude is waiting" and push["actions"] is None and push["body"] == "Claude's description: run it\n\nClaude Code gave no reason"


def test_the_description_is_one_line_and_cut_on_the_push(runner, clock):
    runner.config.page_url = PAGE
    prompt = {"host": "hub", "kind": "tool", "tool": "Bash", "description": "a\nb " + "c" * 500, "why": ""}
    push = prompt_push(prompt, "ls", False, {"command": "ls"}, runner.config)
    assert push["body"] == "ls\n\nClaude's description: " + ("a b " + "c" * 500)[:199] + "…\n\nClaude Code gave no reason" and push["buttons"] is True


def test_a_description_that_holds_a_bidi_character_costs_the_buttons(runner, clock):
    """A stored description has its characters of blocks.BIDI written out already, so none reaches the push in real use.
    One that does (a hand-made prompt) would be written out by the sender (shown_body), so the body Allow was checked
    against is not the body the phone shows: the push goes out as a link, with no Allow and Deny. (A line or paragraph
    separator is a space by then: the description is made one line first.)"""
    runner.config.page_url = PAGE
    prompt = {"host": "hub", "kind": "tool", "tool": "Bash", "description": "a b", "why": ""}
    assert prompt_push(prompt, "ls", False, {"command": "ls"}, runner.config)["buttons"] is True
    for member in (chr(0x202E), chr(0x061C), chr(0xE0041)):
        prompt["description"] = "a" + member + "b"
        assert prompt_push(prompt, "ls", False, {"command": "ls"}, runner.config)["buttons"] is False, hex(ord(member))


def test_no_description_is_the_command_or_the_tools_name_and_then_the_reason_line(runner, clock):
    runner.config.page_url = PAGE
    prompt = {"host": "hub", "kind": "tool", "tool": "Bash", "description": "", "why": ""}
    assert prompt_push(prompt, "ls", False, {"command": "ls"}, runner.config)["body"] == "ls\n\nClaude Code gave no reason"
    assert prompt_push(prompt, "ls\n", False, {"command": "ls\n"}, runner.config)["body"] == "Bash\n\nClaude Code gave no reason"


def test_pem_spanning_command_and_description_loses_the_buttons(runner, fake, clock):
    command = ": " + PEM_HEAD
    plain = {"host": "hub", "kind": "tool", "tool": "Bash", "description": "plain", "why": ""}
    runner.config.page_url = PAGE
    assert prompt_push(plain, command, False, {"command": command}, runner.config)["buttons"] is True    # each half alone would pass
    # the head here, a line of base64 there (made up): alone it is no key, behind the head it is one
    first = "Qm9Wv3Lp8Zt2" + "Hk9Rd4Fn7Gs1Bj6Cm0Ea8Qw3Ri5Ty2Uo7Ip4Ls9Dk1Hz6Xn"
    assert prompt_push({**plain, "description": first}, "ls", False, {"command": "ls"}, runner.config)["buttons"] is True
    prompting(runner, fake, clock, bash(command, first))
    push = last_push(runner)
    assert push["title"] == "hub: Claude is waiting" and push["actions"] is None and PEM_HEAD not in push["body"]


def test_question_plan_and_non_bash_are_links(runner, fake, clock):
    runner.config.page_url = PAGE
    play(fake, [{"question": QUESTIONS}] + GOOD, [{"plan": PLAN}] + GOOD,
         [{"ask": {"tool": "Read", "input": {"file_path": "/x"}, "description": "read x"}}] + GOOD,
         [{"ask": {**BASH, "requires_user_interaction": True}}] + GOOD)
    bodies = []
    for _ in range(4):
        cid = runner.ask(None, "go", clock.t)
        prompt = asked(runner, cid)
        clock.t += runner.PROMPT_PUSH_S
        runner.tick(clock.t)
        push = last_push(runner)
        assert push["title"] == "hub: Claude is waiting" and push["actions"] is None
        assert push["kind"] == "prompt" and push["security"] is True
        bodies.append(push["body"])
        runner.answer(prompt_id=prompt["id"], allow=False, who="hk", now=clock.t)
        settle(runner, clock, cid)
    assert bodies == ["Which color?", "The plan", "Claude's description: read x\n\nClaude Code gave no reason",
                      "Claude's description: make it\n\nClaude Code gave no reason"]    # what is asked, not the tool's name


def test_a_questions_and_a_plans_push_say_what_is_asked(runner, clock):
    runner.config.page_url = PAGE
    question = {"host": "hub", "kind": "question", "tool": "AskUserQuestion", "description": "", "why": ""}
    push = prompt_push(question, "raw json", False, {"questions": QUESTIONS}, runner.config)
    assert (push["title"], push["body"], push["buttons"]) == ("hub: Claude is waiting", "Which color?", False)
    long = "Should I restart the unit " + "now and then check it again " * 20 + "?"
    body = prompt_push(question, "x", False, {"questions": [{"question": long}]}, runner.config)["body"]
    assert len(body) <= 200 and body.endswith("\u2026") and not body.endswith(" \u2026") and "\n" not in body
    assert body.startswith("Should I restart the unit now and then") and long.startswith(body[:-1])
    two_lines = prompt_push(question, "x", False, {"questions": [{"question": "first\nsecond"}]}, runner.config)["body"]
    assert two_lines == "first second"
    plan = {"host": "hub", "kind": "plan", "tool": "ExitPlanMode", "description": "", "why": ""}
    text = "\n## Plan: restart the thing\n\n1. Do it.\n2. Check."
    push = prompt_push(plan, text, False, {"plan": text}, runner.config)
    assert (push["body"], push["buttons"]) == ("Plan: restart the thing", False)
    # nothing to quote: the old body (the description, else the tool's name)
    assert prompt_push(question, "x", False, {}, runner.config)["body"] == "AskUserQuestion"
    assert prompt_push(plan, "", False, {"plan": ""}, runner.config)["body"] == "ExitPlanMode"
    assert prompt_push(dict(plan, description="why"), "", False, {}, runner.config)["body"] == "Claude's description: why"


def test_a_secret_across_the_cut_of_a_question_or_a_description_is_redacted_whole():
    secret = "KNOWNSECRET" * 6
    config = Config(page_url=PAGE, timezone="UTC", tokens={"vps": secret})
    text = "x" * 150 + "/" + secret + " tail"
    question = {"host": "hub", "kind": "question", "tool": "AskUserQuestion", "description": "", "why": ""}
    body = prompt_push(question, "raw", False, {"questions": [{"question": text}]}, config)["body"]
    assert "KNOWN" not in shown_body(body, config.secrets())
    said = dict(question, description=text)
    body = prompt_push(said, "raw", False, {}, config)["body"]
    assert "KNOWN" not in shown_body(body, config.secrets())


def test_without_a_page_there_are_no_buttons_and_no_command(runner, fake, clock):
    cid, _ = prompting(runner, fake, clock, wait=False)
    runner.config.page_url = ""
    clock.t += runner.PROMPT_PUSH_S
    runner.tick(clock.t)
    push = last_push(runner)
    assert push["title"] == "hub: Claude is waiting" and push["actions"] is None and push["click"] is None
    assert push["body"] == "Claude's description: make it\n\nClaude Code gave no reason"


def test_no_push_before_20_s_and_none_when_answered_first(runner, fake, clock):
    cid, prompt = prompting(runner, fake, clock, wait=False)
    clock.t += runner.PROMPT_PUSH_S - 1
    runner.tick(clock.t)
    assert not runner.notifier.pushes and runner.store.prompt(prompt["id"])["push_id"] is None
    runner.answer(prompt_id=prompt["id"], allow=True, who="page", now=clock.t)
    clock.t += 1
    runner.tick(clock.t)
    assert not runner.notifier.pushes


def test_answer_withdraws_a_queued_push(runner, fake, clock):
    notifier, sent = real_notifier(runner, clock)
    cid, prompt = prompting(runner, fake, clock)
    push_id = runner.store.prompt(prompt["id"])["push_id"]
    assert runner.store.push_status(push_id) == "queued"
    runner.answer(code=prompt["code"], allow=True, who="push", now=clock.t)
    assert runner.store.push_status(push_id) == "cancelled"
    notifier.pump(clock.t)
    assert not sent


def test_a_stop_withdraws_it_too(runner, fake, clock):
    real_notifier(runner, clock)
    cid, prompt = prompting(runner, fake, clock)
    push_id = runner.store.prompt(prompt["id"])["push_id"]
    runner.stop_turn(cid, "", clock.t)
    assert runner.store.push_status(push_id) == "cancelled"


def test_a_withdraw_that_fails_costs_only_the_withdraw(runner, fake, clock, monkeypatch):
    cid, prompt = prompting(runner, fake, clock)

    def fails(_):
        raise OSError("no")
    monkeypatch.setattr(runner.notifier, "withdraw", fails, raising=False)
    runner.answer(prompt_id=prompt["id"], allow=True, who="page", now=clock.t)
    settle(runner, clock, cid)
    assert responses(fake)[0]["response"]["behavior"] == "allow"


def test_a_failed_queue_tries_again_on_the_next_tick(runner, fake, clock, monkeypatch):
    cid, prompt = prompting(runner, fake, clock, wait=False)
    real = runner.notifier.queue
    calls = []

    def fails_once(*args, **kw):
        calls.append(args)
        if len(calls) == 1:
            raise OSError("no")
        return real(*args, **kw)
    monkeypatch.setattr(runner.notifier, "queue", fails_once)
    clock.t += runner.PROMPT_PUSH_S
    runner.tick(clock.t)
    assert runner.store.prompt(prompt["id"])["push_id"] is None
    runner.tick(clock.t)
    assert runner.store.prompt(prompt["id"])["push_id"] is not None


def test_prompt_push_is_not_held_by_the_daily_cap_and_a_summary_names_it(runner, fake, clock, monkeypatch):
    notifier, sent = real_notifier(runner, clock)
    runner.config.page_url = PAGE
    play(fake, [{"ask": BASH}] + GOOD, [{"ask": BASH}] + GOOD)
    monkeypatch.setattr(notify, "DAILY_CAP", 0)
    runner.store.queue_push("fail", "plain", "b", 4, clock.t)
    cid = runner.ask(None, "go", clock.t)
    prompt = asked(runner, cid)
    clock.t += runner.PROMPT_PUSH_S
    runner.tick(clock.t)
    notifier.pump(clock.t)
    assert [s["title"] for s in sent] == ["hub: Claude wants to run on hub"]
    assert [a["label"] for a in sent[0]["actions"]] == ["Allow", "Deny"]
    notifier.pump(clock.t)
    assert [s["title"] for s in sent[1:]] == ["housekeepd: 0 pushes today, so alerts now wait on the page"]    # `plain` is held
    runner.answer(prompt_id=prompt["id"], allow=True, who="page", now=clock.t)
    settle(runner, clock, cid)

    monkeypatch.setattr(notify, "DAILY_CAP", 100)
    clock.t += notify.WINDOW_S + 1
    sent.clear()
    for i in range(notify.WINDOW_MAX + 1):
        runner.store.queue_push("fail", "other %d" % i, "b", 4, clock.t)
    notifier.pump(clock.t)
    assert len(sent) == notify.WINDOW_MAX
    other = runner.ask(None, "more", clock.t)
    asked(runner, other)
    clock.t += runner.PROMPT_PUSH_S
    runner.tick(clock.t)
    notifier.pump(clock.t)    # the window is full, and the prompt goes anyway, with its buttons (2026-11-07)
    assert len(sent) == notify.WINDOW_MAX + 1 and sent[-1]["title"] == "hub: Claude wants to run on hub"
    assert [a["label"] for a in sent[-1]["actions"]] == ["Allow", "Deny"]
    clock.t += notify.WINDOW_S + 1
    notifier.pump(clock.t)    # the held fail waits for the window, and goes alone: one is no summary
    assert [s["title"] for s in sent[notify.WINDOW_MAX + 1:]] == ["other %d" % notify.WINDOW_MAX]


def test_view_buttons_are_links_to_the_case(runner, fake, clock):
    runner.config.fix_buttons = "view"
    cid, _ = prompting(runner, fake, clock)
    link = PAGE + "#case/%d" % cid
    assert last_push(runner)["actions"] == [{"label": "Allow", "url": link, "method": "VIEW"},
                                            {"label": "Deny", "url": link, "method": "VIEW"}]


def look_case(runner, clock):
    return runner.cases.open_note("something", now=clock.t)


def test_look_from_a_push_pushes_its_result(runner, fake, clock):
    runner.config.page_url = PAGE
    play(fake, [{"text": "found it\nmore words"}] + GOOD)
    cid = look_case(runner, clock)
    runner.look(cid, clock.t, push_result=True)
    assert row(runner, cid)["agent_push_result"] == 1
    settle(runner, clock, cid)
    push = last_push(runner)
    assert push["kind"] == "agent" and push["title"].endswith(": Claude finished: something")    # its case's title
    assert push["body"] == row(runner, cid)["agent_why"] == "found it"
    assert push["click"] == PAGE + "#case/%d" % cid and push["security"] is False and push["priority"] == 3
    assert len(runner.notifier.pushes) == 1 and row(runner, cid)["agent_push_result"] == 0


def test_look_from_the_page_doesnt(runner, fake, clock):
    play(fake, [{"text": "found it"}] + GOOD)
    cid = look_case(runner, clock)
    runner.look(cid, clock.t)
    settle(runner, clock, cid)
    assert not runner.notifier.pushes


def test_a_look_on_a_live_turn_pushes_when_that_turn_ends(runner, fake, clock, gate):
    play(fake, [{"text": "working"}, {"wait_file": str(gate)}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    runner.look(cid, clock.t, push_result=True)
    assert len(fake.spawns()) == 1
    gate.write_text("")
    settle(runner, clock, cid)
    assert last_push(runner)["body"] == "working"


def test_a_failed_turn_says_so_and_an_empty_why_has_a_body(runner, fake, clock):
    play(fake, [{"result": "error_during_execution", "text": "the turn broke"}])
    cid = look_case(runner, clock)
    runner.look(cid, clock.t, push_result=True)
    settle(runner, clock, cid)
    push = failed_push(runner)
    assert push["body"] == "open the case"
    assert row(runner, cid)["agent_push_result"] == 0


def test_a_stop_pushes_no_result_and_forgets_it(runner, fake, clock, gate):
    play(fake, [{"text": "working"}, {"wait_file": str(gate)}] + GOOD)
    cid = look_case(runner, clock)
    runner.look(cid, clock.t, push_result=True)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    runner.stop_turn(cid, "", clock.t)
    assert row(runner, cid)["agent_push_result"] == 0
    settle(runner, clock, cid)
    assert not runner.notifier.pushes


def test_a_spawn_that_cant_start_pushes_its_failure(runner, fake, clock, monkeypatch):
    cid = look_case(runner, clock)
    monkeypatch.setattr(agent_module.subprocess, "Popen", lambda *a, **kw: (_ for _ in ()).throw(OSError("no")))
    runner.look(cid, clock.t, push_result=True)
    assert failed_push(runner)["body"] == "open the case"
    assert row(runner, cid)["agent_push_result"] == 0


def test_a_limited_turn_keeps_it_for_the_carry_on(runner, fake, clock):
    reset = clock.t + 600
    play(fake, out_of_limit(reset), [{"text": "carried on"}] + GOOD)
    cid = look_case(runner, clock)
    runner.look(cid, clock.t, push_result=True)
    settle(runner, clock, cid, "limited")
    assert row(runner, cid)["agent_push_result"] == 1
    assert [p[1] for p in pushes(runner)] == ["%s: Claude is out of limit" % row(runner, cid)["host"]]
    clock.t = reset
    settle(runner, clock, cid)
    assert last_push(runner)["body"] == "carried on" and row(runner, cid)["agent_push_result"] == 0


def test_a_security_notes_result_is_a_security_push(runner, fake, clock):
    play(fake, [{"text": "looked"}] + GOOD)
    cid = runner.cases.open_note("something", security=True, now=clock.t)
    runner.look(cid, clock.t, push_result=True)
    settle(runner, clock, cid)
    assert last_push(runner)["security"] is True


def test_push_result_survives_a_restart_and_clears_when_it_pushes(tmp_path, fake, clock, daemon):
    play(fake, WORKING, [{"text": "carried on"}] + GOOD)
    runner = daemon.boot()
    cid = look_case(runner, clock)
    runner.look(cid, clock.t, push_result=True)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    runner = daemon.boot()
    assert row(runner, cid)["agent_push_result"] == 1
    settle(runner, clock, cid)
    assert last_push(runner)["body"] == "carried on"
    assert len(runner.notifier.pushes) == 1 and row(runner, cid)["agent_push_result"] == 0


def test_a_restart_withdraws_a_queued_prompt_push(tmp_path, fake, clock, daemon):
    play(fake, [{"ask": BASH}], [{"text": "again"}] + GOOD)
    runner = daemon.boot()
    runner.config.ntfy_url = "https://ntfy/hk"
    cid = runner.ask(None, "go", clock.t)
    prompt = asked(runner, cid)
    clock.t += runner.PROMPT_PUSH_S
    runner.tick(clock.t)
    push_id = runner.store.prompt(prompt["id"])["push_id"]
    assert push_id is not None
    runner = daemon.boot()
    assert runner.notifier.withdrawn == [push_id]


def test_a_quick_typed_reply_to_an_old_turn_nobody_asked_for_doesnt_push(runner, fake, clock, gate):
    """The reply waits in Claude Code's queue until the turn's result, then gets a turn of its own (r21 of the R31
    probe): the result doesn't cover it."""
    play(fake, [{"text": "working"}, {"wait_file": str(gate)}] + GOOD + [{"wait_user": True}, {"text": "ran the reply"}]
         + GOOD)
    cid = look_case(runner, clock)
    pick(runner, cid, clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    clock.t += runner.TYPED_PUSH_S + 30    # the process is old, the typed words are not
    runner.ask(cid, "a quick question", clock.t)
    runner.tick(clock.t)
    assert row(runner, cid)["agent_push_result"] == 0
    gate.write_text("")
    settle(runner, clock, cid)
    assert "ran the reply" in texts(runner, cid, "claude")    # the reply got its turn
    assert said(fake, 0)[-1] == "a quick question"    # and the reply it ran was the typed one
    assert not runner.notifier.pushes


def pickup(runner, fake, clock, gate, tap=False):
    """A pick-up of a note, column 2, running; the case."""
    play(fake, [{"text": "it is fine"}, {"wait_file": str(gate)}] + GOOD)
    cid = look_case(runner, clock)
    runner.look(cid, clock.t)
    wait_until(lambda: "it is fine" in texts(runner, cid, "claude"))
    runner.store.update_case(cid, agent_push_result=2)
    return cid


def test_a_pickup_settled_by_claude_pushes_nothing_and_one_left_open_does(runner, fake, clock, gate):
    cid = pickup(runner, fake, clock, gate)
    runner.cases.dismiss(cid, clock.t)    # closed: as `hk settle` closes it
    gate.write_text("")
    settle(runner, clock, cid)
    assert not runner.notifier.pushes and row(runner, cid)["agent_push_result"] == 0


def test_a_pickup_left_open_pushes_its_result(runner, fake, clock, gate):
    cid = pickup(runner, fake, clock, gate)
    gate.write_text("")
    settle(runner, clock, cid)
    assert last_push(runner)["body"] == "it is fine" and len(runner.notifier.pushes) == 1


def test_a_tap_on_a_pickup_that_settles_still_gets_its_push(runner, fake, clock, gate):
    cid = pickup(runner, fake, clock, gate)
    runner.look(cid, clock.t, push_result=True)    # someone tapped and is waiting: 1 over the 2
    assert row(runner, cid)["agent_push_result"] == 1
    runner.cases.dismiss(cid, clock.t)
    gate.write_text("")
    settle(runner, clock, cid)
    assert len(runner.notifier.pushes) == 1


def test_a_failed_turn_doesnt_quote_an_older_turns_words(runner, fake, clock):
    play(fake, [{"text": "all fine, nothing to do"}] + GOOD, [{"result": "error_during_execution"}])
    cid = look_case(runner, clock)
    runner.look(cid, clock.t)
    settle(runner, clock, cid)
    runner.look(cid, clock.t, push_result=True)
    settle(runner, clock, cid)
    push = failed_push(runner)
    assert push["body"] == "open the case"


def start_as(runner, clock, how):
    """A turn a person asks for with no push of its own: typed words, a tap (Look into it), the tap of a tool's verdict."""
    if how == "typed":
        return runner.ask(None, "go", clock.t)
    cid = look_case(runner, clock)
    if how == "tapped":
        runner.look(cid, clock.t)
    else:
        runner.tell(cid, "The tool hk-x was approved.", clock.t, tapped=True)
    return cid


THEIRS = pytest.mark.parametrize("how", ["typed", "tapped", "a verdict tapped"])


@THEIRS
def test_a_turn_a_person_started_pushes_its_end_past_2_minutes_and_not_before(runner, fake, clock, how):
    play(fake, [{"text": "short"}] + GOOD, [{"text": "long"}] + GOOD)
    settle(runner, clock, start_as(runner, clock, how))
    assert result_pushes(runner) == [] and runner.TYPED_PUSH_S == 120    # they still have the page open
    cid = start_as(runner, clock, how)
    assert row(runner, cid)["agent_asked_at"] == clock.t
    wait_until(lambda: "long" in texts(runner, cid, "claude"))
    clock.t += runner.TYPED_PUSH_S
    settle(runner, clock, cid)
    assert [p[1:3] for p in result_pushes(runner)] == [("hub: Claude finished: %s" % row(runner, cid)["title"], "long")]
    assert row(runner, cid)["agent_asked_at"] is None


def test_a_long_turn_nobody_asked_for_pushes_no_end(runner, fake, clock):
    play(fake, [{"text": "long"}] + GOOD)
    cid = stuck_note(runner, clock)
    runner.tick(clock.t)    # a pick-up
    wait_until(lambda: "long" in texts(runner, cid, "claude"))
    assert row(runner, cid)["agent_asked_at"] is None
    clock.t += runner.TYPED_PUSH_S
    settle(runner, clock, cid)
    assert result_pushes(runner) == []


def test_a_pick_up_a_person_answered_pushes_its_end_2_minutes_after_the_answer(runner, fake, clock, gate):
    """From their answer on, somebody waits for what comes of it."""
    play(fake, [{"ask": BASH}, {"text": "on it"}, {"wait_file": str(gate)}] + GOOD)
    cid = stuck_note(runner, clock)
    runner.tick(clock.t)
    prompt = waiting_prompt(runner, clock, cid)
    clock.t += 3600    # it waited an hour: that doesn't count
    runner.answer(prompt_id=prompt["id"], allow=True, who="page", now=clock.t)
    assert row(runner, cid)["agent_asked_at"] == clock.t
    wait_until(lambda: "on it" in texts(runner, cid, "claude"))
    clock.t += runner.TYPED_PUSH_S
    gate.write_text("")
    settle(runner, clock, cid)
    assert [p[1:3] for p in result_pushes(runner)] == [("hub: Claude finished: a note", "on it")]


def test_the_first_word_or_tap_counts_not_the_last(runner, fake, clock, gate):
    """Typed, its question answered 100 s later, over at 150 s."""
    play(fake, [{"ask": BASH}, {"text": "on it"}, {"wait_file": str(gate)}] + GOOD)
    typed = clock.t
    cid = runner.ask(None, "go", typed)
    prompt = asked(runner, cid)
    clock.t = typed + 100
    runner.answer(prompt_id=prompt["id"], allow=True, who="page", now=clock.t)
    wait_until(lambda: "on it" in texts(runner, cid, "claude"))
    runner.look(cid, clock.t)    # a tap too
    assert row(runner, cid)["agent_asked_at"] == typed
    clock.t = typed + 150
    gate.write_text("")
    settle(runner, clock, cid)
    assert [p[2] for p in result_pushes(runner)] == ["on it"]


@pytest.mark.parametrize("meets", ["running", "limited"])
def test_a_look_tapped_on_a_pick_up_makes_its_end_the_persons(runner, fake, clock, gate, meets):
    """It starts nothing, but the person who tapped it waits for what comes."""
    reset = clock.t + 600
    found = [{"text": "found it"}, {"wait_file": str(gate)}] + GOOD
    play(fake, *([out_of_limit(reset)] if meets == "limited" else []), found)
    cid = stuck_note(runner, clock)
    runner.tick(clock.t)
    if meets == "limited":
        settle(runner, clock, cid, "limited")
    else:
        wait_until(lambda: "found it" in texts(runner, cid, "claude"))
    runner.look(cid, clock.t)
    assert len(fake.spawns()) == 1 and row(runner, cid)["agent_push_result"] == 0
    clock.t = reset
    gate.write_text("")
    settle(runner, clock, cid)
    assert [p[2] for p in result_pushes(runner) if "out of limit" not in p[1]] == ["found it"]


@pytest.mark.parametrize("tapped", [True, False], ids=["a person's tap", "a Claude turn's decision"])
@pytest.mark.parametrize("meets", ["idle", "running", "closing", "limited", "queued"])
def test_a_verdict_makes_the_turn_a_persons_only_when_a_person_tapped_it(one_slot, fake, clock, gate, meets, tapped):
    """Whatever the verdict meets, the row says whose the turn is, and so what is said when it fails."""
    runner, reset = one_slot, clock.t + 600
    fails = [{"text": "working"}, {"wait_file": str(gate)}, {"exit": 3}]
    before = {"closing": [closing_run(gate)], "limited": [out_of_limit(reset)], "queued": [[{"wait_file": str(gate)}] + GOOD]}
    play(fake, *before.get(meets, []), fails)
    if meets == "queued":
        pick(runner, note(runner, clock), clock.t)    # it has the one slot
    cid = note(runner, clock)
    if meets != "idle":
        pick(runner, cid, clock.t)    # nobody asked
    if meets == "running":
        wait_until(lambda: "working" in texts(runner, cid, "claude"))
    elif meets in ("closing", "limited"):
        settle(runner, clock, cid, meets)
    assert state(runner, cid) == ("" if meets == "idle" else meets) and row(runner, cid)["agent_asked_at"] is None
    runner.tell(cid, "The tool hk-x was approved.", clock.t, tapped=tapped)
    assert row(runner, cid)["agent_asked_at"] == (clock.t if tapped else None)
    clock.t = reset
    gate.write_text("")
    settle(runner, clock, cid)
    assert [p[1] for p in result_pushes(runner) if "out of limit" not in p[1]] == [
        "hub: Claude failed: a note" if tapped else "hub: Claude Code is failing"]


@pytest.mark.parametrize("does", ["a verdict tapped with no slot free", "a look tapped on a queued case"])
def test_a_tap_counts_where_the_case_queues_or_waits_queued(one_slot, fake, clock, gate, does):
    runner, held = one_slot, [{"wait_file": str(gate)}] + GOOD
    play(fake, held, held)
    busy, cid = note(runner, clock, "the busy one"), note(runner, clock, "the tapped one")
    pick(runner, busy, clock.t)    # it has the one slot
    wait_until(lambda: len(fake.spawns()) == 1)    # the fake numbers a spawn as it starts
    if does == "a verdict tapped with no slot free":
        runner.tell(cid, "The tool hk-x was approved.", clock.t, tapped=True)
        assert state(runner, cid) == "queued"
    else:
        pick(runner, cid, clock.t)    # nobody asked
        assert state(runner, cid) == "queued" and row(runner, cid)["agent_asked_at"] is None
        runner.look(cid, clock.t)    # it starts now
        wait_until(lambda: len(fake.spawns()) == 2)
    clock.t += runner.TYPED_PUSH_S
    gate.write_text("")
    settle(runner, clock, busy)
    settle(runner, clock, cid)
    assert [p[1] for p in result_pushes(runner)] == ["hub: Claude finished: the tapped one"]


@pytest.mark.parametrize("ends", ["done", "stopped", "stopped while limited", "stopped, then a restart",
                                  "stopped, tapped as it leaves, then a restart", "given up at a second restart"])
def test_whose_a_turn_was_goes_with_its_end_and_with_a_stop(tmp_path, fake, clock, daemon, gate, ends):
    """The next turn on the case, which nobody asked for, is nobody's: its end says nothing."""
    first = {"done": [GOOD], "stopped": [WORKING], "stopped while limited": [out_of_limit(clock.t + 600)],
             "given up at a second restart": [WORKING, WORKING]}.get(ends, [LEAVING])
    play(fake, *first, [{"text": "by itself"}, {"wait_file": str(gate)}] + GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    if ends == "stopped while limited":
        settle(runner, clock, cid, "limited")
    elif ends != "done":
        wait_until(lambda: "working" in texts(runner, cid, "claude"))
    if "stopped" in ends:
        clock.t += runner.TYPED_PUSH_S
        runner.stop_turn(cid, "", clock.t)
        assert row(runner, cid)["agent_asked_at"] is None
    elif ends != "done":    # a restart carries it on, and the next one gives it up
        runner = daemon.boot()
        wait_until(lambda: texts(runner, cid, "claude").count("working") == 2)
    if "tapped" in ends:
        runner.look(cid, clock.t)
    if "restart" in ends:
        runner = daemon.boot()
    else:
        settle(runner, clock, cid)
    assert state(runner, cid) == "idle" and row(runner, cid)["agent_asked_at"] is None
    pick(runner, cid, clock.t)
    wait_until(lambda: "by itself" in texts(runner, cid, "claude"))
    clock.t += runner.TYPED_PUSH_S
    gate.write_text("")
    settle(runner, clock, cid)
    assert [p for p in result_pushes(runner) if "out of limit" not in p[1] and "cut off" not in p[1]] == []


def test_a_tap_whose_start_fails_leaves_the_next_turn_nobodys(runner, fake, clock, monkeypatch, gate):
    play(fake, [{"text": "by itself"}, {"wait_file": str(gate)}] + GOOD)
    cid = stuck_note(runner, clock)
    with monkeypatch.context() as patch:
        patch.setattr(agent_module.subprocess, "Popen", mock.Mock(side_effect=OSError("no")))
        runner.look(cid, clock.t)
    assert state(runner, cid) == "idle" and row(runner, cid)["agent_asked_at"] is None
    runner.tell(cid, "The tool hk-x was approved.", clock.t)    # untapped
    wait_until(lambda: "by itself" in texts(runner, cid, "claude"))
    clock.t += runner.TYPED_PUSH_S
    gate.write_text("")
    settle(runner, clock, cid)
    assert result_pushes(runner) == []


def test_typed_words_that_a_claude_turns_decision_takes_along_keep_the_turn_theirs(runner, fake, clock, monkeypatch):
    """Claude Code couldn't start, so what they typed stayed held. The turn that takes it is theirs again."""
    play(fake, [{"text": "fixing"}] + GOOD)
    with monkeypatch.context() as patch:
        patch.setattr(agent_module.subprocess, "Popen", mock.Mock(side_effect=OSError("no")))
        cid = runner.ask(None, "fix the disk", clock.t)
    assert state(runner, cid) == "idle" and json.loads(row(runner, cid)["agent_held"])["typed"]
    runner.tell(cid, "The tool hk-x was approved.", clock.t)    # untapped: a Claude turn decided
    assert row(runner, cid)["agent_asked_at"] == clock.t
    wait_until(lambda: "fixing" in texts(runner, cid, "claude"))
    clock.t += runner.TYPED_PUSH_S
    settle(runner, clock, cid)
    assert [p[1] for p in result_pushes(runner)] == ["hub: Claude finished: %s" % row(runner, cid)["title"]]


@THEIRS
def test_a_start_that_a_stop_crossed_and_that_fails_is_no_outage(runner, fake, clock, monkeypatch, how):
    """The Stop has taken whose turn it was out of the row, and whoever tapped it was there."""
    def crossed(*args, **kw):
        runner.stop_turn(next(iter(runner._procs)), "", clock.t)
        raise OSError("no")
    monkeypatch.setattr(agent_module.subprocess, "Popen", crossed)
    cid = start_as(runner, clock, how)
    assert state(runner, cid) == "idle" and not runner._procs
    assert result_pushes(runner) == [] and not runner._failing(clock.t)


# -- who asked for a turn, and when, doesn't change when it is cut ----------------------------------------------------


@THEIRS
@pytest.mark.parametrize("cut", ["a restart", "a crash"])
@pytest.mark.parametrize("ends", ["past 2 minutes", "before"])
def test_the_2_minutes_hold_across_a_cut(tmp_path, fake, clock, daemon, gate, how, cut, ends):
    """When they asked stands in the row from that moment, so nothing has to be written at the cut: a daemon killed
    outright writes nothing there."""
    play(fake, WORKING, [{"text": "carried on"}, {"wait_file": str(gate)}] + GOOD)
    runner = daemon.boot()
    cid = start_as(runner, clock, how)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    clock.t += 30
    runner = daemon.boot() if cut == "a restart" else daemon.crash()
    wait_until(lambda: "carried on" in texts(runner, cid, "claude"))
    if ends == "past 2 minutes":
        clock.t += runner.TYPED_PUSH_S - 30
    gate.write_text("")
    settle(runner, clock, cid)
    assert [p[2] for p in result_pushes(runner)] == (["carried on"] if ends == "past 2 minutes" else [])
    assert row(runner, cid)["agent_asked_at"] is None


@pytest.mark.parametrize("long", [True, False], ids=["past 2 minutes", "before"])
def test_an_end_that_the_daemons_stop_caught_is_told_once_by_the_next_start(tmp_path, fake, clock, daemon, gate, long):
    play(fake, [{"text": "all done"}] + GOOD + [{"wait_file": str(gate)}])
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].over)
    clock.t += runner.TYPED_PUSH_S if long else 30
    told = []
    for _ in range(3):
        runner = daemon.boot()
        told += [p[1:3] for p in result_pushes(runner)]
    assert told == ([("hub: Claude finished: go", "all done")] if long else [])
    assert state(runner, cid) == "idle" and row(runner, cid)["agent_asked_at"] is None and len(fake.spawns()) == 1


def test_an_end_with_words_waiting_behind_it_leaves_the_push_to_the_next_turn(tmp_path, fake, clock, daemon, gate):
    play(fake, closing_run(gate), [{"text": "and two"}] + GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "one", clock.t)
    in_closing(runner, clock, cid)
    runner.ask(cid, "two", clock.t)
    clock.t += runner.TYPED_PUSH_S
    runner = daemon.boot()
    settle(runner, clock, cid)
    assert [p[2] for p in result_pushes(runner)] == ["and two"]


@THEIRS
def test_a_start_the_stop_caught_before_it_ran_stays_the_persons(tmp_path, fake, clock, daemon, how):
    """The stop came between the tap and Claude Code's start: the case waits as `queued`, and its row says whose it is."""
    play(fake, [{"exit": 3}])
    runner = daemon.boot()
    daemon.stop.set()
    cid = start_as(runner, clock, how)
    assert state(runner, cid) == "queued" and fake.spawns() == []
    clock.t += runner.TYPED_PUSH_S    # a reboot's time
    runner = daemon.boot()
    runner.tick(clock.t)
    settle(runner, clock, cid)
    assert [p[1] for p in result_pushes(runner)] == ["hub: Claude failed: %s" % row(runner, cid)["title"]]
    assert not runner._failing(clock.t)


@THEIRS
def test_a_turn_the_limit_refused_pushes_its_end_when_it_carries_on(runner, fake, clock, how):
    reset = clock.t + 600
    play(fake, out_of_limit(reset), [{"text": "carried on"}] + GOOD)
    cid = start_as(runner, clock, how)
    settle(runner, clock, cid, "limited")
    clock.t = reset
    settle(runner, clock, cid)
    assert [(p[1].split(": ")[1], p[2]) for p in result_pushes(runner)] == [
        ("Claude is out of limit", "carries on at %s" % hhmm(runner, reset)), ("Claude finished", "carried on")]


@THEIRS
def test_a_persons_turn_says_that_it_waits_for_the_limit_though_another_case_named_the_reset(runner, fake, clock, how):
    reset = clock.t + 3600
    play(fake, out_of_limit(reset), out_of_limit(reset))
    first = stuck_note(runner, clock)
    runner.tick(clock.t)    # nobody asked for this one
    settle(runner, clock, first, "limited")
    assert len(pushes(runner)) == 1
    settle(runner, clock, start_as(runner, clock, how), "limited")
    assert [p[1:3] for p in pushes(runner)] == [
        ("hub: Claude is out of limit", "carries on at %s" % hhmm(runner, reset))] * 2


@THEIRS
@pytest.mark.parametrize("fails", ["dies", "can't start"])
@pytest.mark.parametrize("cut", ["the limit", "a restart"])
def test_a_persons_carry_on_that_fails_says_so_and_is_no_outage(tmp_path, fake, clock, daemon, monkeypatch, how, cut, fails):
    reset = clock.t + 600
    play(fake, out_of_limit(reset) if cut == "the limit" else WORKING, *([[{"exit": 3}]] if fails == "dies" else []), GOOD)
    runner = daemon.boot()
    cid = start_as(runner, clock, how)
    if cut == "the limit":
        settle(runner, clock, cid, "limited")
    else:
        wait_until(lambda: "working" in texts(runner, cid, "claude"))
    with monkeypatch.context() as patch:
        if fails == "can't start":
            patch.setattr(agent_module.subprocess, "Popen", lambda *a, **kw: (_ for _ in ()).throw(OSError("no")))
        clock.t = reset
        if cut == "a restart":
            runner = daemon.boot()
        settle(runner, clock, cid)
    assert [p[1] for p in result_pushes(runner) if "out of limit" not in p[1]] == [
        "hub: Claude failed: %s" % row(runner, cid)["title"]]
    assert not runner._failing(clock.t)
    waiting = stuck_note(runner, clock)
    runner.tick(clock.t)    # no hour's wait for the next note
    settle(runner, clock, waiting)
    assert row(runner, waiting)["agent_last"] == "ok"


@THEIRS
@pytest.mark.parametrize("cut", ["the limit", "a restart"])
def test_a_night_question_of_a_persons_turn_pushes_after_a_cut_too(tmp_path, fake, clock, daemon, how, cut):
    clock.t = on_day_12(daemon.boot(), "01:30")
    play(fake, out_of_limit(clock.t + 60) if cut == "the limit" else WORKING, [{"question": QUESTIONS}])
    runner = daemon.runner
    cid = start_as(runner, clock, how)
    if cut == "the limit":
        settle(runner, clock, cid, "limited")
    else:
        wait_until(lambda: "working" in texts(runner, cid, "claude"))
    clock.t += 60
    if cut == "the limit":
        runner.tick(clock.t)
    else:
        runner = daemon.boot()
    waiting_prompt(runner, clock, cid)
    assert [p[0] for p in pushes(runner) if p[0] == "prompt"] == ["prompt"]
    assert runner.digest_parts() == {"prompt_lines": []}


@pytest.mark.parametrize("cut", ["the limit", "a restart"])
def test_a_turn_nobody_asked_for_stays_nobodys_after_a_cut(tmp_path, fake, clock, daemon, cut):
    """No end pushed, its night question in the digest, and its failure an outage."""
    clock.t = on_day_12(daemon.boot(), "01:30")
    first = out_of_limit(clock.t + 60) if cut == "the limit" else WORKING
    play(fake, first, [{"question": QUESTIONS}, {"exit": 3}])
    runner = daemon.runner
    cid = stuck_note(runner, clock)
    runner.tick(clock.t)
    if cut == "the limit":
        settle(runner, clock, cid, "limited")
    else:
        wait_until(lambda: "working" in texts(runner, cid, "claude"))
    clock.t += 60
    if cut == "the limit":
        runner.tick(clock.t)
    else:
        runner = daemon.boot()
    waiting_prompt(runner, clock, cid)
    clock.t += runner.TYPED_PUSH_S
    runner.tick(clock.t)
    assert "prompt" not in [p[0] for p in pushes(runner)] and row(runner, cid)["agent_asked_at"] is None
    assert len(runner.digest_parts()["prompt_lines"]) == 1
    os.killpg(runner._procs[cid].popen.pid, 15)    # the fake CLI this test started
    settle(runner, clock, cid)
    assert [p[1] for p in result_pushes(runner) if "out of limit" not in p[1]] == ["hub: Claude Code is failing"]
    assert runner._failing(clock.t)


def test_a_tapped_look_that_finds_its_session_gone_stays_the_persons(runner, fake, clock):
    play(fake, GOOD, [], [{"text": "looked afresh"}] + GOOD)
    cid = look_case(runner, clock)
    runner.look(cid, clock.t)
    settle(runner, clock, cid)
    fake.forget_sessions()
    runner.look(cid, clock.t)
    wait_until(lambda: "looked afresh" in texts(runner, cid, "claude"))
    clock.t += runner.TYPED_PUSH_S
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 3 and [p[2] for p in result_pushes(runner)] == ["looked afresh"]


ANSWERS = {"Which color?": "red", "Which fruits?": ["apple"]}


@pytest.mark.parametrize("cut", ["a restart", "a crash"])
def test_a_question_comes_back_after_every_restart(tmp_path, fake, clock, daemon, cut):
    asks = [{"question": QUESTIONS}]
    play(fake, asks, asks, asks, asks, asks + GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    for restarts in range(1, 5):
        wait_until(lambda: state(runner, cid) == "waiting")
        runner = daemon.boot() if cut == "a restart" else daemon.crash()
        wait_until(lambda: len(fake.spawns()) == restarts + 1)
        assert row(runner, cid)["agent_continued"] == 0    # a turn that waits is no turn the restart cut at its work
        assert result_pushes(runner) == []
    prompt = waiting_prompt(runner, clock, cid)
    assert [p[0] for p in pushes(runner)] == ["prompt"]
    runner.answer(prompt_id=prompt["id"], allow=True, answers=ANSWERS, who="page", now=clock.t)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and not [t for t in texts(runner, cid, "agent") if "again" in t]


def test_a_restart_before_a_question_is_asked_again_loses_it_no_more(tmp_path, fake, clock, daemon):
    """The carried-on turn needs a moment to ask again. A restart in that moment counts as one that cut a turn at work,
    and the next one that finds the question waiting starts the count anew."""
    asks = [{"question": QUESTIONS}]
    play(fake, asks, WORKING, asks, WORKING, asks)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    for at_work in (1, 2):
        wait_until(lambda: state(runner, cid) == "waiting")
        runner = daemon.boot()
        wait_until(lambda: texts(runner, cid, "claude").count("working") == at_work)
        runner = daemon.boot()
        assert row(runner, cid)["agent_continued"] == 1
    wait_until(lambda: state(runner, cid) == "waiting")
    assert len(fake.spawns()) == 5 and result_pushes(runner) == []


def test_a_question_that_rang_waits_for_the_digest_when_a_restart_at_night_has_it_asked_again(
        tmp_path, fake, clock, daemon):
    """It woke them once, or didn't: a restart is no reason to try again. One of the restarts here cuts the turn before it
    has asked again. Their answer says that they are up, so the turn's next question rings."""
    asks = [{"question": QUESTIONS}]
    play(fake, asks, asks, WORKING, asks, asks + [{"ask": BASH}])
    runner = daemon.boot()
    clock.t = on_day_12(runner, "00:10")
    cid = runner.ask(None, "go", clock.t)
    waiting_prompt(runner, clock, cid)
    assert [p[0] for p in pushes(runner)] == ["prompt"]
    for at in ("01:50", "02:40", "02:41", "03:30"):
        clock.t = on_day_12(runner, at)
        runner = daemon.boot()
        if at == "02:40":
            wait_until(lambda: "working" in texts(runner, cid, "claude"))
            continue
        prompt = waiting_prompt(runner, clock, cid)
        assert pushes(runner) == [] and runner.digest_parts() == {"prompt_lines": ["hub: Claude is waiting: Which color?"]}
    runner.answer(prompt_id=prompt["id"], allow=True, answers=ANSWERS, who="page", now=clock.t)
    waiting_prompt(runner, clock, cid)
    assert [p[0] for p in pushes(runner)] == ["prompt"] and runner.digest_parts() == {"prompt_lines": []}


@pytest.mark.parametrize("at, rang", [("00:30", True), ("12:00", True), ("01:50", False)],
                         ids=["before 01:00", "by day", "at night, cut before it rang"])
def test_a_question_that_a_restart_has_asked_again_rings_outside_the_night_and_when_it_never_rang(
        tmp_path, fake, clock, daemon, at, rang):
    asks = [{"question": QUESTIONS}]
    play(fake, asks, asks)
    runner = daemon.boot()
    clock.t = on_day_12(runner, at)
    cid = runner.ask(None, "go", clock.t)
    if rang:
        waiting_prompt(runner, clock, cid)
    else:
        asked(runner, cid)
    assert len(pushes(runner)) == rang
    runner = daemon.boot()
    waiting_prompt(runner, clock, cid)
    assert [p[0] for p in pushes(runner)] == ["prompt"]


def test_a_question_whose_push_never_left_rings_when_a_restart_at_night_has_it_asked_again(tmp_path, fake, clock, daemon):
    """ntfy was out of reach, so the phone never rang, and the restart withdraws the push."""
    asks = [{"question": QUESTIONS}]
    play(fake, asks, asks)
    out, sent = [True], []

    def send(url, title, body, priority, click, actions=None):
        if out[0]:
            raise notify.PushError("ntfy is out of reach")
        sent.append(title)

    def through_ntfy(runner):
        runner.config.ntfy_url = "https://ntfy/hk"
        return Notifier(runner.store, runner.config, clock=clock, send=send)
    daemon.notify = through_ntfy
    runner = daemon.boot()
    clock.t = on_day_12(runner, "00:10")
    cid = runner.ask(None, "go", clock.t)
    waiting_prompt(runner, clock, cid)
    runner.notifier.pump(clock.t)
    assert sent == []
    out[0] = False
    clock.t = on_day_12(runner, "01:50")
    runner = daemon.boot()
    waiting_prompt(runner, clock, cid)
    runner.notifier.pump(clock.t)
    assert sent == ["hub: Claude is waiting"] and runner.digest_parts() == {"prompt_lines": []}


@pytest.mark.parametrize("does", ["types", "taps a look", "taps a push's Ask Claude"])
def test_a_question_that_rang_before_the_turn_was_theirs_waits_for_the_digest_too(tmp_path, fake, clock, daemon, does):
    """A pick-up's question rang. They came to the case and didn't answer it: a restart at night doesn't ring it again."""
    asks = [{"question": QUESTIONS}]
    play(fake, asks, asks)
    runner = daemon.boot()
    clock.t = on_day_12(runner, "00:30")
    cid = stuck_note(runner, clock)
    runner.tick(clock.t)
    waiting_prompt(runner, clock, cid)
    assert [p[0] for p in pushes(runner)] == ["prompt"]
    clock.t = on_day_12(runner, "00:40")
    if does == "types":
        runner.ask(cid, "why that one?", clock.t)
    else:
        runner.look(cid, clock.t, push_result=does != "taps a look")
    assert row(runner, cid)["agent_asked_at"] == clock.t
    clock.t = on_day_12(runner, "01:50")
    runner = daemon.boot()
    waiting_prompt(runner, clock, cid)
    assert pushes(runner) == [] and runner.digest_parts() == {"prompt_lines": ["hub: Claude is waiting: Which color?"]}


@pytest.mark.parametrize("how", ["urgent", "security"])
def test_an_urgent_or_security_notes_question_rings_once_a_night(tmp_path, fake, clock, daemon, how):
    asks = [{"question": QUESTIONS}]
    play(fake, asks, asks)
    runner = daemon.boot()
    clock.t = on_day_12(runner, "01:10")
    cid = stuck_note(runner, clock, **{how: True})
    runner.tick(clock.t)
    waiting_prompt(runner, clock, cid)
    assert [p[0] for p in pushes(runner)] == ["prompt"]
    clock.t = on_day_12(runner, "02:00")
    runner = daemon.boot()
    waiting_prompt(runner, clock, cid)
    assert pushes(runner) == [] and runner.digest_parts() == {"prompt_lines": ["hub: Claude is waiting: Which color?"]}


def test_a_new_tap_at_night_rings_whatever_the_stopped_turn_before_it_left_unanswered(runner, fake, clock):
    asks = [{"question": QUESTIONS}]
    play(fake, asks, asks)
    clock.t = on_day_12(runner, "01:10")
    cid = runner.ask(None, "go", clock.t)
    waiting_prompt(runner, clock, cid)
    runner.stop_turn(cid, "", clock.t)
    settle(runner, clock, cid)
    clock.t = on_day_12(runner, "02:00")
    runner.look(cid, clock.t)
    waiting_prompt(runner, clock, cid)
    assert [p[0] for p in pushes(runner)] == ["prompt", "prompt"]


# -- a stop's words, its cut tool, and more edges ---------------------------------------------------------------------


def unseen_init(monkeypatch):
    """The CLI never gets to its `init`: as if the process were killed before it took what it was given. Returns the
    list of inits dropped so far: the reader thread drops one when it gets to it, so a test that undoes the patch
    waits for its init to land in the list first, or a slow host delivers it after the undo and the words are taken."""
    real = AgentRunner._on_event
    dropped = []

    def no_init(self, proc, event):
        if event.get("subtype") == "init":
            dropped.append(event)
            return
        real(self, proc, event)
    monkeypatch.setattr(AgentRunner, "_on_event", no_init)
    return dropped


def test_typed_words_a_stop_kills_before_the_cli_took_them_are_sent_again_typed(
        tmp_path, fake, clock, daemon, monkeypatch, marks):
    daemon.agent["turn_mode"] = "auto"    # not the default: a spawn that says "auto" took the key
    play(fake, GOOD, WORKING, GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "first", clock.t)
    settle(runner, clock, cid)
    dropped = unseen_init(monkeypatch)
    runner.ask(cid, "do X please", clock.t)
    wait_until(lambda: len(fake.spawns()) == 2 and dropped)
    monkeypatch.undo()
    runner = daemon.boot()    # the stop lands before the second process took the words
    wait_until(lambda: said(fake, 2))
    assert said(fake, 2) == [agentrules.restart_message("do X please")]
    assert marks == [True, True, True]    # typed words keep their mark
    assert set(modes(fake)) == {"auto"}
    settle(runner, clock, cid)


def test_a_reply_during_a_long_tool_is_sent_again_after_a_stop(tmp_path, fake, clock, daemon):
    play(fake, [LONG_TOOL], GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].tools)
    runner.ask(cid, "and also do Y", clock.t)
    wait_until(lambda: len(runner._procs[cid].sent) == 2)
    runner = daemon.boot()
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == [agentrules.restart_message("and also do Y")]
    settle(runner, clock, cid)


def test_a_reply_to_a_live_turn_survives_a_hard_kill(tmp_path, fake, clock, daemon, marks):
    """R6 (a): a reply typed to a live turn that the CLI hasn't shown it took is in the row from the moment it is typed,
    so a daemon killed outright, with no end path run, still gives it to the turn its restart carries on."""
    daemon.agent["turn_mode"] = "auto"    # not the default: a spawn that says "auto" took the key
    play(fake, [LONG_TOOL], GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].tools)
    runner.ask(cid, "and also do Y", clock.t)
    wait_until(lambda: len(runner._procs[cid].sent) == 2)
    runner = daemon.crash()
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == [agentrules.restart_message("and also do Y")]
    assert marks == [True, True]    # a person's word: typed again
    assert set(modes(fake)) == {"auto"}
    settle(runner, clock, cid)


def test_a_reply_that_starts_a_turn_survives_a_hard_kill_before_its_init(
        tmp_path, fake, clock, daemon, monkeypatch, marks):
    """R6 (a): the words that start a new turn (a reply on an idle case) are in the row once its process is up, and
    before its first line is written, so a daemon killed outright before the CLI's `init` still gives them to its restart."""
    daemon.agent["turn_mode"] = "auto"    # not the default: a spawn that says "auto" took the key
    play(fake, GOOD, WORKING, GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "first", clock.t)
    settle(runner, clock, cid)
    dropped = unseen_init(monkeypatch)
    runner.ask(cid, "do X please", clock.t)
    wait_until(lambda: len(fake.spawns()) == 2 and dropped)
    monkeypatch.undo()
    runner = daemon.crash()
    wait_until(lambda: said(fake, 2))
    assert said(fake, 2) == [agentrules.restart_message("do X please")]
    assert marks == [True, True, True]    # typed words keep their mark
    assert set(modes(fake)) == {"auto"}
    settle(runner, clock, cid)


def test_a_restart_killed_again_before_its_init_still_holds_the_reply(tmp_path, fake, clock, daemon, monkeypatch):
    """R6 (a): the restart's own spawn takes the row's copy into its first message, and the row holds the reply again
    until that spawn's `init`. A second kill, before the init, continues nothing (a turn is continued once), but the
    case stays stopped holding the reply, which goes with the next message."""
    play(fake, [LONG_TOOL], WORKING, GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].tools)
    runner.ask(cid, "and also do Y", clock.t)
    wait_until(lambda: len(runner._procs[cid].sent) == 2)
    dropped = unseen_init(monkeypatch)    # from here, no process takes its init: the restart's is cut off
    runner = daemon.crash()
    wait_until(lambda: len(fake.spawns()) == 2 and dropped)
    wait_until(lambda: row(runner, cid)["agent_held"])    # the row holds the carried words again
    monkeypatch.undo()
    runner = daemon.crash()
    assert state(runner, cid) == "idle" and len(fake.spawns()) == 2    # a second restart continues nothing
    assert json.loads(row(runner, cid)["agent_held"])["text"] == "and also do Y"
    runner.ask(cid, "and Z", clock.t)
    wait_until(lambda: said(fake, 2))
    assert said(fake, 2) == ["and also do Y\n\nand Z"]
    settle(runner, clock, cid)


def test_an_init_takes_the_first_words_out_of_the_rows_copy(runner, fake, clock, monkeypatch):
    """The words that start a spawn are in the row before its first line is written (the launch's own copy), and a word
    told while it is still starting joins them. The `init` takes the first, so the copy shrinks then and not only at the
    result: a hard kill after it must not repeat what the CLI took."""
    play(fake, [LONG_TOOL], GOOD)
    real, in_popen, release = agent_module.subprocess.Popen, threading.Event(), threading.Event()

    def slow(*args, **kw):
        in_popen.set()
        assert release.wait(10)
        return real(*args, **kw)
    monkeypatch.setattr(agent_module.subprocess, "Popen", slow)
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    first = threading.Thread(target=runner.ask, args=(cid, "one", clock.t))
    first.start()
    assert in_popen.wait(10)
    assert json.loads(row(runner, cid)["agent_held"])["text"] == "one"    # the launch wrote it: nothing was told yet
    runner.ask(cid, "two", clock.t)
    assert json.loads(row(runner, cid)["agent_held"])["text"] == "one\n\ntwo"    # both, before the process exists
    release.set()
    first.join(10)
    wait_until(lambda: runner._procs[cid].tools)    # past its init
    assert json.loads(row(runner, cid)["agent_held"])["text"] == "two"    # the init took "one"


def test_a_reply_the_cli_took_is_not_sent_again_after_a_hard_kill(tmp_path, fake, clock, daemon, gate):
    """The row's copy of a reply is there until a result shows the CLI took it, then it goes: a hard kill then holds what
    a stop would. The reply is written during a tool and folded in at its result (r07), which the turn's result covers:
    the copy is still there once the CLI has started the reply and its status has come, and goes with the result."""
    before = tmp_path / "before.go"    # holds the tool, so the copy is looked at while the reply is only written
    to_result = tmp_path / "to_result.go"    # holds the turn's result, so the copy is looked at after the fold
    play(fake, [{"text": "working"}, {"tool": "Bash", "input": {"command": "sleep 5"}, "until": str(before), "seconds": 30},
                {"text": "on it"}, {"wait_file": str(to_result)}, {"result": "success", "text": "done"},
                {"wait_file": str(gate)}], GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].tools)
    runner.ask(cid, "and also do Y", clock.t)
    read_by_fake(fake, "and also do Y")
    assert json.loads(row(runner, cid)["agent_held"])["text"] == "and also do Y"    # in the row until the result
    before.write_text("")
    wait_until(lambda: "on it" in texts(runner, cid, "claude"))    # after the fold's started and status, which came first
    assert len(runner._procs[cid].began) == 2    # the first line and the reply
    assert json.loads(row(runner, cid)["agent_held"])["text"] == "and also do Y"    # folded in, and still there
    to_result.write_text("")
    wait_until(lambda: runner._procs[cid].result is not None)
    assert row(runner, cid)["agent_held"] is None
    runner = daemon.crash()
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == [agentrules.restart_message(None)]
    settle(runner, clock, cid)


def test_the_close_takes_the_copy_so_the_exit_hands_on_each_word_once(runner, fake, clock, gate, monkeypatch):
    """A result with no init before it proves nothing, so the first message is still unseen at the close, and a word told
    since waits in the outbox, which nothing writes before an init. A `closing` row holds only words for after the close:
    the close takes the copy away, and the exit hands each word on once, in the retry's first line, which an outbox word
    starts, and then holds it once. The word doesn't cancel the close's grace either (`_deliver`): it starts no turn, and no result would close
    the process again."""
    unseen_init(monkeypatch)
    play(fake, [{"text": "working"}, {"result": "success", "text": "done"}, {"wait_file": str(gate)}], GOOD)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    runner.ask(cid, "and also do Y", clock.t)
    assert json.loads(row(runner, cid)["agent_held"])["text"] == "go\n\nand also do Y"    # the copy
    in_closing(runner, clock, cid)
    assert row(runner, cid)["agent_held"] is None
    gate.write_text("")
    wait_until(lambda: len(fake.spawns()) == 2 and said(fake, 1))
    assert said(fake, 1) == ["go\n\nand also do Y"]
    settle(runner, clock, cid)    # the retry's init is dropped too: its exit holds the words once, as the first would have
    assert len(fake.spawns()) == 2
    assert json.loads(row(runner, cid)["agent_held"])["text"] == "go\n\nand also do Y"


def stop_requests(fake, n=0):
    return [line["request"] for line in interrupts(fake, n)]


def ran(runner, cid):
    """What the fake ran as a turn of its own after a plain interrupt (`ran: <words>`)."""
    return [t for t in texts(runner, cid, "claude") if t.startswith("ran: ")]


def exited(fake, n=0):
    """The n-th spawn ended by itself or on a signal (the fake logs its `exit`). A test that asserts a word never ran waits
    for this before `settle`, whose clock would otherwise end the process by SIGTERM before it ran a word it still held."""
    return any("exit" in entry and entry["spawn"] == n for entry in fake._log())


def waits_for_the_answer(runner, monkeypatch):
    """A test that needs the interrupt's answer in time waits far longer than CANCEL_WAIT_S: the fake answers in
    milliseconds (0.1 to 3.6 ms over 15 runs on an idle host, 2026-11-14), so 10 s only matters when the host is loaded,
    which must not fail the test; only a CLI that never answers uses it up, and no test of that uses this."""
    monkeypatch.setattr(runner, "CANCEL_WAIT_S", 10)


def told_mid_tool(runner, clock, words="also check X"):
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].tools)
    runner.ask(cid, words, clock.t)
    wait_until(lambda: len(runner._procs[cid].sent) == 2)
    assert [w for w, _ in runner._procs[cid].unseen] == [words]    # written, never proved read
    return cid


def test_a_stop_after_a_reply_names_the_words_it_drops_and_they_never_go_on(runner, fake, clock, monkeypatch):
    """R28 (the user's pick, 2026-11-14: "Name them"), then "Cancel queued words": a reply typed mid-tool waits in
    Claude Code's own queue, which a plain interrupt leaves to run after the stopped turn (probed on 2.1.325, as the
    fake does). This CLI's init lists CANCELS, so the interrupt says `cancel_queued`, its answer names the reply's
    uuid, no turn runs on it, and the line names it, read from the process: its copy in the row reads as nothing held
    (`_own_row`), so it is named once."""
    play(fake, [LONG_TOOL], GOOD)
    waits_for_the_answer(runner, monkeypatch)
    cid = told_mid_tool(runner, clock)
    assert json.loads(row(runner, cid)["agent_held"])["text"] == "also check X"    # the copy
    runner.stop_turn(cid, "the user", clock.t)
    assert stop_lines(runner, cid) == ["stopped: the user; dropped what was waiting: also check X"]
    assert stop_requests(fake) == [{"subtype": "interrupt", "cancel_queued": True}]
    assert row(runner, cid)["agent_held"] is None
    wait_until(lambda: exited(fake))    # in real time: settle's clock would end it before it ran a word it held
    settle(runner, clock, cid)
    assert not ran(runner, cid)    # the CLI ran no turn on it
    assert len(fake.spawns()) == 1 and row(runner, cid)["agent_last"] == "stopped"
    runner.ask(cid, "next", clock.t)
    settle(runner, clock, cid)
    assert said(fake, 1) == ["next"]    # the next turn carries none of it


def test_a_stop_after_a_reply_to_an_old_cli_says_the_cancel_wasnt_confirmed_and_names_no_word(runner, fake, clock):
    """A CLI whose init lists no CANCELS gets the plain interrupt, as before; it runs the reply once the stopped turn is
    over, and the line says the cancel wasn't confirmed instead of calling the reply dropped, and names no word."""
    play(fake, [LONG_TOOL], capabilities=[])
    cid = told_mid_tool(runner, clock)
    runner.stop_turn(cid, "the user", clock.t)
    assert stop_lines(runner, cid) == ["stopped: the user; " + UNCONFIRMED]
    wait_until(lambda: stop_requests(fake) == [{"subtype": "interrupt"}])
    wait_until(lambda: ran(runner, cid))    # in real time: settle's clock would end the process first
    settle(runner, clock, cid)
    assert ran(runner, cid) == ["ran: also check X"]    # as the line said it might
    assert len(fake.spawns()) == 1 and row(runner, cid)["agent_last"] == "stopped"


def test_a_follow_up_told_before_the_first_init_waits_unwritten_and_a_stop_names_it_as_dropped(runner, fake, clock,
                                                                                              tmp_path):
    """The final review's finding 1: a follow-up written before the first `init` still ran after a Stop, since nothing had
    said Claude Code could cancel it. Now none is written before the init (`_flush`): the CLI holds only the first message,
    whose turn a plain interrupt aborts (probed on 2.1.325, runs 10 and 12), so that is the stopped turn's and isn't named,
    the follow-up is named as never written, and the CLI leaves by itself, with no signal."""
    started = tmp_path / "started"
    play(fake, [{"start_after": str(started)}] + GOOD, GOOD)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: len(user_lines(fake)) == 1)
    runner.ask(cid, "and this", clock.t)
    proc = runner._procs[cid]
    assert not proc.saw_init and len(proc.sent) == 1 and [w for w, _ in proc.outbox] == ["and this"]    # not written
    runner.stop_turn(cid, "the user", clock.t)
    assert stop_lines(runner, cid) == ["stopped: the user; dropped what was waiting: and this"]
    wait_until(lambda: stop_requests(fake) == [{"subtype": "interrupt"}])    # plain: nothing had listed the capability
    started.write_text("")
    wait_until(lambda: state(runner, cid) == "idle")    # real time, and no tick: nothing signalled it, it left by itself
    assert fake.signals(0) == [] and len(user_lines(fake)) == 1 and not ran(runner, cid)
    assert row(runner, cid)["agent_last"] == "stopped" and row(runner, cid)["agent_held"] is None
    # the fake keeps the session; a real CLI's, after an abort before any model call, isn't probed
    runner.ask(cid, "next", clock.t)
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 2 and said(fake, 1) == ["next"]    # the next turn carries none of it


def test_a_follow_up_told_before_the_first_init_is_written_at_the_init(runner, fake, clock, tmp_path):
    """With no Stop, the word told while Claude Code starts is lost to nothing: the init flushes it, behind the turn
    that init starts, where it waits in the CLI's queue for that text-only turn's result and then begins its own (r21),
    and both turns end well."""
    started = tmp_path / "started"
    play(fake, [{"start_after": str(started)}, {"wait_queued": True}] + GOOD + ITS_OWN_TURN)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: len(user_lines(fake)) == 1)
    runner.ask(cid, "and this", clock.t)
    proc = runner._procs[cid]
    assert not proc.saw_init and len(proc.sent) == 1 and [w for w, _ in proc.outbox] == ["and this"]    # not written yet
    started.write_text("")
    wait_until(lambda: len(user_lines(fake)) == 2)    # the init wrote it
    settle(runner, clock, cid)
    assert said(fake)[1:] == ["and this"] and len(fake.spawns()) == 1
    assert row(runner, cid)["agent_last"] == "ok" and row(runner, cid)["agent_held"] is None


def test_a_word_mid_flush_when_a_stop_lands_is_not_written_after_it_and_each_is_named_once(runner, fake, clock,
                                                                                          monkeypatch):
    """A flush is writing one word when a Stop drops the process's words: that word goes out, before the interrupt;
    the word behind it never does, since a line after the interrupt would be a turn of its own; and the line names
    each once, the first as Claude Code says it cancelled it, the second as never written."""
    play(fake, [LONG_TOOL])
    waits_for_the_answer(runner, monkeypatch)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].tools)
    proc, real, stopper = runner._procs[cid], runner._write, []

    def write(p, obj):
        if obj.get("message", {}).get("content") == "first word" and not stopper:
            stopper.append(threading.Thread(target=runner.stop_turn, args=(cid, "the user", clock.t)))
            stopper[0].start()
            wait_until(lambda: p.dropped)    # the Stop's first block ran; its interrupt waits for this flush
        return real(p, obj)
    monkeypatch.setattr(runner, "_write", write)
    with proc.write_lock:    # a flush under way elsewhere: both words wait behind it, in order
        asks = [threading.Thread(target=runner.ask, args=(cid, words, clock.t))
                for words in ("first word", "second word")]
        asks[0].start()
        wait_until(lambda: [w for w, _ in proc.outbox] == ["first word"])
        asks[1].start()
        wait_until(lambda: [w for w, _ in proc.outbox] == ["first word", "second word"])
    for thread in asks:
        thread.join(10)
    wait_until(lambda: stopper)
    stopper[0].join(10)
    assert stop_lines(runner, cid) == ["stopped: the user; dropped what was waiting: first word\n\nsecond word"]
    written = [line.get("message", {}).get("content") or line["request"]["subtype"] for line in fake.stdin(0)
               if line.get("type") in ("user", "control_request")]
    assert written[1:] == ["go", "first word", "interrupt"]    # behind the quoted case: the word half-way out goes first
    wait_until(lambda: exited(fake))
    settle(runner, clock, cid)
    assert not ran(runner, cid) and row(runner, cid)["agent_last"] == "stopped"


def test_a_word_the_stopped_turn_took_is_not_named(runner, fake, clock, tmp_path, monkeypatch):
    """Claude Code takes a word into the turn under way at a tool result, with no `init` or `result` to say so (r07). The
    interrupt's answer then lists nothing as cancelled: the word was the stopped turn's, not dropped, and the line
    doesn't name it. (`test_a_stop_that_cuts_a_turn_holding_a_folded_word` adds a word still queued, which it names.)"""
    play(fake, [tool_until_done(tmp_path), LONG_TOOL])
    waits_for_the_answer(runner, monkeypatch)
    cid = runner.ask(None, "go", clock.t)
    proc = fold_in(runner, fake, tmp_path, cid, "fold this in")
    wait_until(lambda: proc.tools)    # the second tool, which the Stop cuts
    assert [w for w, _ in proc.unseen] == ["fold this in"]    # started, and held until the turn's result
    runner.stop_turn(cid, "the user", clock.t)
    assert stop_lines(runner, cid) == ["stopped: the user"]
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "stopped"


def test_a_cancel_left_unanswered_says_it_wasnt_confirmed_and_names_no_word(runner, fake, clock, monkeypatch):
    """No answer within CANCEL_WAIT_S: nothing says what Claude Code cancelled, so the line can't call the reply
    dropped, and says the cancel wasn't confirmed."""
    play(fake, [LONG_TOOL])
    monkeypatch.setattr(runner, "CANCEL_WAIT_S", 0.05)
    monkeypatch.setattr(runner, "_on_answer", lambda proc, event: None)    # the answer never reads
    cid = told_mid_tool(runner, clock)
    runner.stop_turn(cid, "the user", clock.t)
    assert stop_lines(runner, cid) == ["stopped: the user; " + UNCONFIRMED]
    wait_until(lambda: stop_requests(fake) == [{"subtype": "interrupt", "cancel_queued": True}])
    settle(runner, clock, cid)


def a_word_queued_at_a_result(runner, fake, clock, tmp_path, **kw):
    """A word written mid-turn that the turn doesn't fold in, still queued in Claude Code at the turn's `result`: the fake
    then holds, before it starts the word's own turn. A CLI that says what it started keeps it in `unseen` past that
    result (R31's result gap); an old one says nothing, and the result clears it, so only `stamps` knows it. Returns
    (cid, the file that releases it)."""
    before_result, hold = tmp_path / "before.result", tmp_path / "hold"
    play(fake, [{"wait_file": str(before_result)}, {"result": "success", "text": "one"}, {"wait_file": str(hold)},
                {"wait_user": True}, {"text": "ran: also check X"}, {"result": "success", "text": "ran: also check X"}], **kw)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].saw_init)
    runner.ask(cid, "also check X", clock.t)
    proc = runner._procs[cid]
    wait_until(lambda: len(proc.sent) == 2)
    before_result.write_text("")
    wait_until(lambda: proc.result is not None)
    assert [w for w, _ in proc.unseen] == ([] if kw.get("capabilities") == [] else ["also check X"])
    return cid, hold


def test_a_stop_after_the_turns_result_names_a_word_the_cli_then_cancels(runner, fake, clock, tmp_path, monkeypatch):
    """The final review's finding 2: a word written mid-turn that the turn doesn't fold in is still queued in Claude Code
    when the turn's `result` comes. A Stop before the word's own turn starts makes the CLI cancel and list it, and the line
    names it once, read from `stamps` (an old CLI's result clears it from `unseen`; this one's keeps it there)."""
    waits_for_the_answer(runner, monkeypatch)
    cid, hold = a_word_queued_at_a_result(runner, fake, clock, tmp_path)
    runner.stop_turn(cid, "the user", clock.t)
    assert stop_lines(runner, cid) == ["stopped: the user; dropped what was waiting: also check X"]
    assert stop_requests(fake) == [{"subtype": "interrupt", "cancel_queued": True}]
    hold.write_text("")
    wait_until(lambda: exited(fake))
    settle(runner, clock, cid)
    assert not ran(runner, cid)
    assert row(runner, cid)["agent_last"] == "stopped" and row(runner, cid)["agent_held"] is None


def test_a_stop_after_the_turns_result_to_an_old_cli_says_the_cancel_wasnt_confirmed(runner, fake, clock, tmp_path):
    """The same word, to a Claude Code whose init lists no CANCELS: the plain interrupt cancels nothing, no answer lists
    anything, and `unseen` no longer holds the word, so the line must still say the cancel wasn't confirmed (it reads
    `stamps`, never `unseen`). The word's own turn is the one the interrupt ends: the real CLI starts it at once after
    the result (r21; p23 of the R57 probe), and a plain interrupt with no turn running ends the turn of the line about
    to start, before any model call, so it never runs. That last is extrapolated: runs 10 and 12 of the 2.1.325 probe held
    a first line before its init, and no log has an interrupt right after a result."""
    cid, hold = a_word_queued_at_a_result(runner, fake, clock, tmp_path, capabilities=[])
    runner.stop_turn(cid, "the user", clock.t)
    assert stop_lines(runner, cid) == ["stopped: the user; " + UNCONFIRMED]
    wait_until(lambda: stop_requests(fake) == [{"subtype": "interrupt"}])
    hold.write_text("")
    wait_until(lambda: exited(fake))
    assert not ran(runner, cid)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "stopped" and row(runner, cid)["agent_held"] is None
    assert len(fake.spawns()) == 1


def test_a_stop_after_the_turns_result_with_a_late_answer_says_the_cancel_wasnt_confirmed(runner, fake, clock, tmp_path,
                                                                                       monkeypatch):
    """The same word, to a Claude Code that lists CANCELS but answers after CANCEL_WAIT_S: it was asked to cancel and does,
    but the line can't know, and says the cancel wasn't confirmed (the hedge is the line's, never a promise either way),
    naming no word, though the late answer lists it."""
    monkeypatch.setattr(runner, "CANCEL_WAIT_S", 0.05)
    monkeypatch.setattr(runner, "_on_answer", lambda proc, event: None)    # the answer never reads
    cid, hold = a_word_queued_at_a_result(runner, fake, clock, tmp_path)
    runner.stop_turn(cid, "the user", clock.t)
    assert stop_lines(runner, cid) == ["stopped: the user; " + UNCONFIRMED]
    wait_until(lambda: stop_requests(fake) == [{"subtype": "interrupt", "cancel_queued": True}])
    hold.write_text("")
    wait_until(lambda: exited(fake))
    settle(runner, clock, cid)
    assert not ran(runner, cid)    # it was cancelled after all
    assert row(runner, cid)["agent_last"] == "stopped" and row(runner, cid)["agent_held"] is None


def test_a_stop_names_every_word_the_cli_cancels_in_the_order_written_and_not_the_one_it_took(runner, fake, clock,
                                                                                            tmp_path, monkeypatch):
    """"A" is folded into the turn at its first tool's result (r07); seven more wait in Claude Code's queue during its
    second tool. The answer lists those seven, and the line names them in the order written, never A. A frozenset happens
    to read in write order for 3 words in about 1 run in 6, and for 8 in none of 600 fresh interpreters, so seven words
    make a set's order a failure."""
    play(fake, [tool_until_done(tmp_path), LONG_TOOL])
    waits_for_the_answer(runner, monkeypatch)
    cid = runner.ask(None, "go", clock.t)
    proc = fold_in(runner, fake, tmp_path, cid, "A")
    wait_until(lambda: proc.tools)    # the turn took A, then its second tool began
    queued = "BCDEFGH"
    for word in queued:
        runner.ask(cid, word, clock.t)
    wait_until(lambda: len(runner._procs[cid].sent) == 2 + len(queued))
    runner.stop_turn(cid, "the user", clock.t)
    assert stop_lines(runner, cid) == ["stopped: the user; dropped what was waiting: " + "\n\n".join(queued)]
    assert stop_requests(fake) == [{"subtype": "interrupt", "cancel_queued": True}]
    wait_until(lambda: exited(fake))
    settle(runner, clock, cid)
    assert not ran(runner, cid) and row(runner, cid)["agent_last"] == "stopped"


class NoAnswerYet:
    """Stands in for a process's `answered` event: records each wait, and says no answer came."""

    def __init__(self):
        self.waits = []

    def wait(self, timeout=None):
        self.waits.append(timeout)
        return False

    def set(self):
        pass

    def is_set(self):
        return False


class WaitSpy:
    """A process's `answered` event as it is, recording the timeout of each wait on it."""

    def __init__(self, event):
        self.event, self.waits = event, []

    def wait(self, timeout=None):
        self.waits.append(timeout)
        return self.event.wait(timeout)

    def set(self):
        self.event.set()

    def is_set(self):
        return self.event.is_set()


def test_a_stop_waits_for_the_answer_only_once_a_follow_up_was_written(runner, fake, clock):
    """A Stop with only the first message written has nothing queued in Claude Code to cancel, so it doesn't wait for the
    answer; with a follow-up ever written it waits CANCEL_WAIT_S, and with no answer says the cancel wasn't confirmed."""
    play(fake, [LONG_TOOL], [LONG_TOOL])
    alone = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[alone].tools)
    runner._procs[alone].answered = waits = NoAnswerYet()
    runner.stop_turn(alone, "the user", clock.t)
    assert waits.waits == [] and stop_lines(runner, alone) == ["stopped: the user"]
    told = told_mid_tool(runner, clock)
    runner._procs[told].answered = waits = NoAnswerYet()
    runner.stop_turn(told, "the user", clock.t)
    assert waits.waits == [runner.CANCEL_WAIT_S]
    assert stop_lines(runner, told) == ["stopped: the user; " + UNCONFIRMED]
    settle(runner, clock, alone)
    settle(runner, clock, told)


def test_a_second_stop_doesnt_name_the_words_again(runner, fake, clock):
    """A repeat Stop's words are only those held since the first: the first's "didn't confirm" sentence isn't said twice.
    An old CLI is sent no cancel, and a turn that won't end keeps the process, so both Stops see the one sent word."""
    play(fake, WONT_GO, capabilities=[])
    cid = runner.ask(None, "go", clock.t)
    stuck(runner, cid)
    runner.ask(cid, "also check X", clock.t)
    wait_until(lambda: len(runner._procs[cid].sent) == 2)
    start = clock.t
    runner.stop_turn(cid, "the user", start)
    runner.stop_turn(cid, "the user", start + 1)
    # one line: the second Stop adds no sentence of its own
    assert texts(runner, cid, "agent") == ["started", "stopped: the user; " + UNCONFIRMED]
    runner.tick(start + runner.STOP_TERM_S)
    wait_until(lambda: fake.signals(0) == [15])


def test_a_stop_in_closing_after_a_word_was_sent_says_the_cancel_wasnt_confirmed(runner, fake, clock, gate, tmp_path):
    """The page shows Stop while the process is closing after a good turn: stdin is shut, so no interrupt goes out and no
    answer can come. A word was written during the turn (here the turn folded it in at its tool's result), so the line
    says the cancel wasn't confirmed: the condition is "no answer read and a follow-up ever written", not whether the
    interrupt could be written (a known limitation: here nothing waits, and the line can't know)."""
    play(fake, [tool_until_done(tmp_path)] + GOOD + [{"wait_file": str(gate)}])
    cid = runner.ask(None, "go", clock.t)
    fold_in(runner, fake, tmp_path, cid, "fold this in")
    in_closing(runner, clock, cid)
    runner.stop_turn(cid, "the user", clock.t)
    assert not interrupts(fake)
    assert stop_lines(runner, cid) == ["stopped: the user; " + UNCONFIRMED]
    gate.write_text("")
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 1 and row(runner, cid)["agent_last"] == "stopped"


def test_a_second_stop_while_the_first_waits_for_the_answer_neither_waits_nor_takes_its_answer(runner, fake, clock,
                                                                                           monkeypatch):
    """A double tap: the second Stop returns at once with no line and without waiting for an answer itself, and the
    first's answer is still the one read, though the CLI answers both interrupts (the first's, held back here, lists the
    word; the second's lists none)."""
    play(fake, [LONG_TOOL])
    cid = told_mid_tool(runner, clock)
    proc = runner._procs[cid]
    proc.answered = spy = WaitSpy(proc.answered)    # before the first Stop: each wait is recorded
    real, hold, read = runner._on_answer, threading.Event(), []

    def on_answer(p, event):
        read.append(event)
        assert hold.wait(20)
        return real(p, event)
    monkeypatch.setattr(runner, "_on_answer", on_answer)
    monkeypatch.setattr(runner, "CANCEL_WAIT_S", 20)    # past `hold`, which the test releases: the wait never runs out
    first = threading.Thread(target=runner.stop_turn, args=(cid, "the user", clock.t))
    first.start()
    wait_until(lambda: proc.interrupt_id is not None)
    wait_until(lambda: read)    # the CLI answered the first interrupt before the second goes out: written together, the two
    # were answered in either order (the first answered first in 2 of 20 runs), and 1 to 15 ms apart the first always was
    wait_until(lambda: spy.waits)    # and the first Stop is waiting: the answer's read can come before its thread records it
    runner.stop_turn(cid, "the user", clock.t)    # while the first waits: returns at once, adds no line
    assert texts(runner, cid, "agent") == ["started"]
    assert spy.waits == [20]    # the first Stop's wait alone: the second made none
    hold.set()
    first.join(20)
    assert texts(runner, cid, "agent") == ["started", "stopped: the user; dropped what was waiting: also check X"]
    wait_until(lambda: exited(fake))
    settle(runner, clock, cid)
    assert not ran(runner, cid)


def test_a_word_told_between_two_stops_is_named_by_the_second(runner, fake, clock):
    """A Stop on a turn that won't end, a word told while it closes (held for the `--resume` after the exit), a second Stop:
    the second drops that word and names it, adds no `stopped` line of its own, and the first's line stands."""
    play(fake, WONT_GO)
    cid = runner.ask(None, "go", clock.t)
    stuck(runner, cid)
    start = clock.t
    runner.stop_turn(cid, "the user", start)
    assert stop_lines(runner, cid) == ["stopped: the user"]
    runner.ask(cid, "told while it closes", clock.t)
    assert json.loads(row(runner, cid)["agent_held"])["text"] == "told while it closes"
    runner.stop_turn(cid, "the user", start + 1)
    assert texts(runner, cid, "agent") == ["started", "stopped: the user", "dropped what was waiting: told while it closes"]
    assert row(runner, cid)["agent_held"] is None
    runner.tick(start + runner.STOP_TERM_S)
    wait_until(lambda: fake.signals(0) == [15])


def an_answer(request_id="int-9", body=None, **more):
    """A `control_response` as the CLI sends one: the request's id, and its answer as `response`."""
    return {"type": "control_response", **more, "response": {"request_id": request_id,
                                                              **({} if body is None else {"response": body})}}


@pytest.mark.parametrize("event, interrupt_id, answered, cancelled", [
    (an_answer("int-8", {"cancelled": ["a"]}), "int-9", False, None),    # another request's answer
    (an_answer("int-9", {"cancelled": ["a"]}), None, False, None),    # no Stop has asked yet
    ({"type": "control_response", "response": {"response": {"cancelled": ["a"]}}}, None, False, None),    # no id, no Stop
    (an_answer("int-9", {"cancelled": "abc"}), "int-9", True, None),    # not a list
    (an_answer("int-9", {"cancelled": ["a", 1]}), "int-9", True, None),    # a non-string among them
    (an_answer("int-9", {"cancelled": [["a"]]}), "int-9", True, None),    # a list for a uuid
    ({"type": "control_response", "response": {"request_id": "int-9", "subtype": "error", "error": "x"}}, "int-9", True,
     None),    # an error answer: it came, and listed nothing
    ({"type": "control_response", "response": ["int-9"]}, "int-9", False, None),    # not the shape of an answer
    (an_answer("int-9", {"cancelled": ["a"]}, parent_tool_use_id="t"), "int-9", False, None),    # a subagent's
    (an_answer("int-9", {"cancelled": []}), "int-9", True, frozenset()),    # it cancelled nothing
    (an_answer("int-9", {"cancelled": ["a", "b"]}), "int-9", True, frozenset({"a", "b"}))])
def test_only_the_answer_to_the_stops_own_interrupt_is_read_and_only_a_list_of_strings(
        runner, event, interrupt_id, answered, cancelled):
    """What `_on_answer` takes of a `control_response` is ours to decide, never what a lenient reading would make of it:
    only the answer to this process's own Stop interrupt counts, and `cancelled` only as a list of strings."""
    proc = a_process()
    proc.interrupt_id = interrupt_id
    runner._on_event(proc, event)
    assert (proc.answered.is_set(), proc.cancelled) == (answered, cancelled)


def test_a_verdict_the_cli_may_not_have_seen_is_sent_again_untyped(tmp_path, fake, clock, daemon, marks):
    daemon.agent["turn_mode"] = "auto"    # not the default: a spawn that says "auto" took the key
    play(fake, [LONG_TOOL], GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].tools)
    runner.tell(cid, "the user approved your tool", clock.t)
    wait_until(lambda: len(runner._procs[cid].sent) == 2)
    runner = daemon.boot()
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == [agentrules.restart_message("the user approved your tool")]
    assert marks == [True, False]
    assert set(modes(fake)) == {"auto"}


def test_words_the_cli_took_are_not_sent_again(tmp_path, fake, clock, daemon):
    cid = mid_turn(daemon, fake, GOOD)    # "go" was taken: the init and the claude text came after it
    runner = daemon.boot()
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == [agentrules.restart_message(None)]


def test_two_quick_restarts_keep_the_words_and_not_the_note_around_them(tmp_path, fake, clock, daemon, monkeypatch):
    cid = mid_turn(daemon, fake, WORKING, GOOD)
    runner = daemon.runner
    runner.ask(cid, "typed words", clock.t)
    wait_until(lambda: len(runner._procs[cid].sent) == 2)
    unseen_init(monkeypatch)    # the continuation is cut off before it took them either
    runner = daemon.boot()
    wait_until(lambda: len(fake.spawns()) == 2)
    runner = daemon.boot()
    case = row(runner, cid)
    assert case["agent_state"] == "idle" and case["agent_last"] == "failed"
    held = json.loads(case["agent_held"])
    assert held["text"] == "typed words" and held["typed"] is True
    assert any("restarted again" in t for t in texts(runner, cid, "agent"))
    monkeypatch.undo()
    runner.ask(cid, "and now?", clock.t)    # the held words go with the next message
    wait_until(lambda: said(fake, 2))
    assert said(fake, 2) == ["typed words\n\nand now?"]


def test_a_restart_that_cant_start_holds_the_words_too(tmp_path, fake, clock, daemon, monkeypatch):
    cid = mid_turn(daemon, fake)
    runner = daemon.runner
    runner.ask(cid, "typed words", clock.t)
    wait_until(lambda: len(runner._procs[cid].sent) == 2)
    daemon.down()
    monkeypatch.setattr(agent_module.subprocess, "Popen", lambda *a, **k: (_ for _ in ()).throw(OSError("no fork")))
    runner = daemon.boot()
    case = row(runner, cid)
    assert case["agent_state"] == "idle" and json.loads(case["agent_held"])["text"].endswith("typed words")


def test_the_tool_a_stop_cut_gets_its_line_when_its_result_arrives(tmp_path, fake, clock, daemon):
    play(fake, [{"tool": "Bash", "input": {"command": "reboot"}, "seconds": 60}], GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    # the daemon has the tool_use and the tool runs: a stop after the one and before the other gets no result (R63)
    wait_until(lambda: runner._procs[cid].tools and fake.running(0))
    runner = daemon.boot()
    got = tool_lines(runner, cid)
    assert [ln["text"] for ln in got] == ["Bash: reboot"] and "137" in got[0]["detail"]
    assert "restarted: housekeepd restarted" in texts(runner, cid, "agent")
    assert [ln["kind"] for ln in lines(runner, cid) if ln["kind"] in ("agent", "claude-tool")][:3] == [
        "agent", "claude-tool", "agent"]    # started, the cut command, restarted
    settle(runner, clock, cid)


@pytest.mark.parametrize("output", [READ_DENY, HOOK_READ], ids=["a deny rule's", "a hook's"])
def test_a_refusal_kept_back_for_its_entry_keeps_its_line_through_a_daemon_stop(tmp_path, fake, clock, daemon, output):
    """A refused call's result waits for the turn's result to name it; a daemon stop before that reads no result, so
    the line is written at the stop, as the tool's line with what Claude Code said."""
    read = {"tool": "Read", "id": "toolu_read", "input": {"file_path": "/srv/data/x"}, "is_error": True, "output": output}
    play(fake, [read, {"tool": "Bash", "id": "toolu_sleep", "input": {"command": "sleep 60"}, "seconds": 60}], GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    # the Read's result came before the Bash call's tool_use, and the Bash call runs: only then does a stop cut it with
    # a result (the Read's own run is in `running` too, so that alone says nothing: `running`'s docstring)
    wait_until(lambda: "toolu_sleep" in fake.running(0) and "Bash: sleep 60" in
               [t["text"] for t in runner._procs[cid].tools.values()])
    runner = daemon.boot()
    got = [(ln["text"], ln["detail"]) for ln in tool_lines(runner, cid)]
    assert ("Read: /srv/data/x", output) in got and [t for t, _ in got].count("Bash: sleep 60") == 1
    assert not blocks(runner, cid)
    settle(runner, clock, cid)


def test_a_call_with_no_result_gets_no_line_when_the_daemon_stops_and_the_kept_one_does(tmp_path, fake, clock, daemon):
    """The next start carries the turn on, and the call it had not heard of is part of it: no "no output" line for it
    now. A result kept back for an entry is not, since no result is read any more to name it. The Bash call's process
    is killed outright, so it ends with no result."""
    read = {"tool": "Read", "id": "toolu_read", "input": {"file_path": "/srv/data/x"}, "is_error": True,
            "output": READ_DENY}
    play(fake, [read, {"tool": "Bash", "id": "toolu_sleep", "input": {"command": "sleep 60"}, "seconds": 60}], GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: "toolu_sleep" in fake.running(0) and "Bash: sleep 60" in
               [t["text"] for t in runner._procs[cid].tools.values()])
    proc = runner._procs[cid]
    daemon.stop.set()
    os.killpg(proc.popen.pid, 9)    # a SIGKILL cuts nothing with a result
    proc.reader.join(5)
    assert not proc.reader.is_alive()
    assert [(ln["text"], ln["detail"]) for ln in tool_lines(runner, cid)] == [("Read: /srv/data/x", READ_DENY)]


def test_a_store_already_closed_takes_no_line_for_the_cut_tool_and_logs_nothing_of_it(
        tmp_path, fake, clock, daemon, capsys):
    play(fake, [{"tool": "Bash", "input": {"command": "reboot"}, "seconds": 60}])
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: runner._procs[cid].tools and fake.running(0))    # a result comes: the test above's wait
    daemon.stop.set()
    runner.store.close()
    runner.close()
    assert "reading case" not in capsys.readouterr().err


def test_an_allow_during_a_stop_is_gone_and_the_prompt_is_voided_at_the_next_start(tmp_path, fake, clock, daemon):
    play(fake, [{"ask": BASH}], GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    prompt = asked(runner, cid)
    daemon.stop.set()
    for allow in (True, False):
        with pytest.raises(agent_module.PromptGone):
            runner.answer(prompt_id=prompt["id"], allow=allow, who="page", now=clock.t)
    assert runner.store.prompt(prompt["id"])["state"] == "open" and responses(fake) == []
    runner = daemon.boot()
    assert runner.store.prompt(prompt["id"])["state"] == "void"
    assert texts(runner, cid, "asked") == ["Claude asked to run `touch /srv/data/x`: void, housekeepd restarted"]


@pytest.mark.parametrize("ask,expect", [
    (BASH, "Claude asked to run `touch /srv/data/x`"),
    ({"tool": "Edit", "input": {"file_path": "/etc/nginx/nginx.conf", "old_string": "a", "new_string": "b"}},
     "Claude asked to use `Edit: /etc/nginx/nginx.conf`"),
    ({"tool": "Read", "input": {"file_path": "/srv/data/x"}}, "Claude asked to use `Read: /srv/data/x`"),
    ({"tool": "Write", "input": {"nothing": 1}}, "Claude asked to use `Write`")])
def test_a_prompts_subject_is_built_once_and_the_row_gives_the_same(runner, fake, clock, ask, expect):
    play(fake, [{"ask": ask}] + GOOD)
    cid = runner.ask(None, "go", clock.t)
    prompt = asked(runner, cid)
    with runner._lock:
        subject = runner._asked[prompt["id"]]["subject"]
    assert subject == expect == runner._row_subject(runner.store.prompt(prompt["id"]))


def test_a_question_and_a_plan_have_the_same_subject_from_the_row(runner, fake, clock):
    play(fake, [{"question": QUESTIONS}] + GOOD, [{"plan": PLAN}] + GOOD)
    for _ in range(2):
        cid = runner.ask(None, "go", clock.t)
        prompt = asked(runner, cid)
        with runner._lock:
            subject = runner._asked[prompt["id"]]["subject"]
        assert subject == runner._row_subject(runner.store.prompt(prompt["id"]))
        runner.answer(prompt_id=prompt["id"], allow=False, who="page", now=clock.t)
        settle(runner, clock, cid)


def test_a_restart_voids_a_non_bash_prompt_with_what_it_asked(tmp_path, fake, clock, daemon):
    ask = {"tool": "Edit", "input": {"file_path": "/etc/nginx/nginx.conf", "old_string": "a", "new_string": "b"}}
    play(fake, [{"ask": ask}], GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    asked(runner, cid)
    runner = daemon.boot()
    assert texts(runner, cid, "asked") == ["Claude asked to use `Edit: /etc/nginx/nginx.conf`: void, housekeepd restarted"]


def test_a_restart_with_no_usable_command_pushes_for_a_cut_off_turn_only(tmp_path, fake, clock, daemon):
    play(fake, WORKING)
    runner = daemon.boot()
    live = runner.ask(None, "go", clock.t)
    wait_until(lambda: "working" in texts(runner, live, "claude"))
    queued = runner.cases.open_note("a note", now=clock.t, host="hub")
    runner.store.update_case(queued, agent_state="queued", agent_held=json.dumps(
        {"text": "a verdict", "typed": False, "at": clock.t}))
    runner = daemon.boot(command="")
    assert len(runner.notifier.pushes) == 1
    args, _ = runner.notifier.pushes[0]
    case = row(runner, live)
    assert args[0] == "agent" and "no [agent] command" in args[2]
    assert args[1] == "%s: Claude was cut off by the restart and can't carry on: %s" % (case["host"], case["title"])


def test_a_users_stop_the_exit_never_wrote_beats_an_unusable_command(tmp_path, fake, clock, daemon):
    cid = mid_turn(daemon, fake, first=LEAVING)
    runner = daemon.runner
    runner.stop_turn(cid, "", clock.t)
    daemon.stop.set()
    runner = daemon.boot(command="")
    case = row(runner, cid)
    assert case["agent_state"] == "idle" and case["agent_last"] == "stopped"
    assert not any("can't carry on" in t for t in texts(runner, cid, "agent")) and not runner.notifier.pushes


def test_a_store_that_fails_while_holding_a_stopped_spawns_words_does_not_raise(runner, fake, clock, capsys):
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    with runner._lock:
        proc = runner._claim(runner.store.case(cid), "typed words", typed=True)
    runner.store.close()
    runner._hold_words(proc, False)
    assert "holding case %d's words" % cid in capsys.readouterr().err


def use(id, command):
    return {"event": {"type": "assistant", "parent_tool_use_id": None, "message": {"content": [
        {"type": "tool_use", "id": id, "name": "Bash", "input": {"command": command}}]}}}


def test_a_prompt_crossing_a_stop_is_no_block_and_no_run(runner, fake, clock, gate):
    """The CLI wrote a can_use_tool just before it read the interrupt, then cancelled it; its error result lists it. The
    script plays that answer to the interrupt as raw events, so the fake's own ends nothing (`ignore_interrupt`). The order
    played is the Stop's answer first, then the request, its cancel, the cut and the result. The request written before
    the answer, which a crossing means, is not played (no probe has it, and it would take a fake step that holds the
    answer until the request is out; p29's prompt was seen before its interrupt was sent, so its frames do not cross)."""
    cut = {"event": {"type": "user", "parent_tool_use_id": None, "message": {"content": [
        {"type": "tool_result", "tool_use_id": "t1", "content": "The user doesn't want to proceed.", "is_error": True}]}}}
    denied = {"event": {"type": "result", "subtype": "error_during_execution", "is_error": True,
                        "errors": ["[ede_diagnostic]"], "terminal_reason": "aborted_tools",
                        "permission_denials": [{"tool_name": "Bash", "tool_use_id": "t1",
                                                "tool_input": {"command": "touch /srv/x"}}]}}
    request = {"event": {"type": "control_request", "request_id": "r1", "request": {
        "subtype": "can_use_tool", "tool_name": "Bash", "input": {"command": "touch /srv/x"}, "tool_use_id": "t1"}}}
    cancel = {"event": {"type": "control_cancel_request", "request_id": "r1"}}
    play(fake, [{"ignore_interrupt": True}, use("t1", "touch /srv/x"), {"wait_file": str(gate)}, request, cancel, cut,
                denied])
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: (runner.view(row(runner, cid))["live"] or {}).get("tool"))
    runner.stop_turn(cid, "the user", clock.t)
    gate.write_text("")
    settle(runner, clock, cid)
    assert not blocks(runner, cid)
    assert not tool_lines(runner, cid)


def test_a_claim_voids_a_prompt_row_the_last_end_could_not(runner, fake, clock):
    play(fake, GOOD)
    cid = runner.cases.open_note("a note", now=clock.t, host="hub")
    stale = runner.store.add_prompt(case_id=cid, kind="tool", tool="Read", shown="{}", differs=0, description="",
                                    subagent="", questions=None, code="stale", opened=clock.t)
    runner.ask(cid, "go", clock.t)
    settle(runner, clock, cid)
    assert runner.store.prompt(stale)["state"] == "void" and runner.store.open_prompts() == []


def test_the_status_and_a_limited_case_say_the_same_when_the_reset_is_far(runner, fake, clock):
    reset = clock.t + 3 * 86400
    play(fake, out_of_limit(reset))
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    try_at = row(runner, cid)["agent_resume_at"]
    want = "out of limit, tries again at %s, carries on by %s" % (runner._time_words(try_at), runner._time_words(reset))
    view, status = runner.view(row(runner, cid)), runner.status_part()
    assert view["limit_text"] == status["limit_text"] == want


def test_a_try_is_never_called_a_reset(runner, fake, clock):
    reset = clock.t + 3 * 86400
    play(fake, out_of_limit(reset))
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    try_at = row(runner, cid)["agent_resume_at"]
    runner.store.meta_set(agent_module.LIMIT_KEY, json.dumps(    # another case's turn got through
        {"status": "allowed", "resets_at": None, "kind": "five_hour", "at": clock.t}))
    view = runner.view(row(runner, cid))
    assert view["limit"]["resets_at"] is None
    assert view["limit_text"] == "out of limit, tries again at %s" % runner._time_words(try_at)


def test_a_retry_that_cant_start_ends_the_episode(runner, fake, clock, monkeypatch):
    reset = clock.t + 3 * 86400
    play(fake, out_of_limit(reset), out_of_limit(reset))
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    assert len(pushes(runner)) == 1
    real = agent_module.subprocess.Popen
    monkeypatch.setattr(agent_module.subprocess, "Popen", lambda *a, **k: (_ for _ in ()).throw(OSError("no memory")))
    clock.t = row(runner, cid)["agent_resume_at"]
    runner.tick(clock.t)
    wait_until(lambda: state(runner, cid) == "idle")
    assert json.loads(runner.store.meta_get(agent_module.LIMIT_PUSHED_KEY) or "{}") == {}
    monkeypatch.setattr(agent_module.subprocess, "Popen", real)
    clock.t += 86400
    runner.look(cid, clock.t)    # a day later nobody has typed, and it is out of limit again: that is news
    settle(runner, clock, cid, "limited")
    assert len([p for p in pushes(runner) if p[1].endswith("out of limit")]) == 2    # the new episode's own push


def test_retries_in_an_episode_add_no_lines_and_a_typed_reply_starts_a_new_one(runner, fake, clock):
    reset = clock.t + 7 * 86400
    play(fake, *[out_of_limit(reset) for _ in range(5)])
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid, "limited")
    first = [(ln["kind"], ln["text"]) for ln in lines(runner, cid)]
    assert sum(t == "started" for k, t in first) == 1 and sum(t.startswith("out of limit") for k, t in first) == 1
    for _ in range(3):
        clock.t = row(runner, cid)["agent_resume_at"]
        runner.tick(clock.t)
        wait_until(lambda: len(fake.spawns()) >= 1 + _ + 1)
        settle(runner, clock, cid, "limited")
    assert [(ln["kind"], ln["text"]) for ln in lines(runner, cid)] == first
    assert len(pushes(runner)) == 1
    runner.ask(cid, "try now", clock.t)
    settle(runner, clock, cid, "limited")
    texts_now = [t for t in texts(runner, cid, "agent")]
    assert texts_now.count("started") == 2 and sum(t.startswith("out of limit") for t in texts_now) == 2


# -- a typed reply keeps its mark across a restart, a good turn caught in closing -------------------------------------


def test_a_typed_reply_beside_an_untyped_turns_open_prompt_keeps_its_mark_across_a_restart(
        tmp_path, fake, clock, daemon, marks):
    """A reply typed to a running turn nobody typed is a person's word wherever it goes: written to the process, held
    across the restart, and carried on typed (no slot)."""
    play(fake, [{"ask": BASH}], GOOD)
    runner = daemon.boot()
    cid = look_case(runner, clock)
    runner.look(cid, clock.t)
    prompt = asked(runner, cid)
    runner.ask(cid, "what is this about?", clock.t)
    wait_until(lambda: len(runner._procs[cid].sent) == 2 and not runner._procs[cid].outbox)    # written
    assert [typed for _, typed in runner._procs[cid].unseen] == [True]    # it keeps its mark
    runner = daemon.boot()
    wait_until(lambda: said(fake, 1))
    assert runner.store.prompt(prompt["id"])["state"] == "void"
    assert marks == [False, True] and runner._procs[cid].no_words is False
    assert said(fake, 1) == [agentrules.restart_message("what is this about?")]
    settle(runner, clock, cid)


def test_a_typed_reply_during_a_stop_beside_an_untyped_turns_prompt_keeps_its_mark(
        tmp_path, fake, clock, daemon, marks):
    play(fake, [{"ask": BASH}], GOOD)
    runner = daemon.boot()
    cid = look_case(runner, clock)
    runner.look(cid, clock.t)
    asked(runner, cid)
    daemon.stop.set()
    runner.ask(cid, "what is this about?", clock.t)    # held for the restart: the process is about to die
    assert json.loads(row(runner, cid)["agent_held"])["typed"] is True
    runner = daemon.boot()
    wait_until(lambda: said(fake, 1))
    assert marks == [False, True]
    settle(runner, clock, cid)


def test_a_typed_reply_that_cannot_be_written_keeps_its_mark_across_the_restart(
        tmp_path, fake, clock, daemon, monkeypatch, marks):
    play(fake, [{"ask": BASH}], GOOD)
    runner = daemon.boot()
    cid = look_case(runner, clock)
    runner.look(cid, clock.t)
    asked(runner, cid)
    monkeypatch.setattr(runner, "_write", lambda proc, obj: False)    # the unit's SIGTERM reached the child first
    runner.ask(cid, "what is this about?", clock.t)
    assert [text for text, _ in runner._procs[cid].outbox] == ["what is this about?"]
    monkeypatch.undo()
    runner = daemon.boot()
    wait_until(lambda: said(fake, 1))
    assert marks == [False, True]
    assert said(fake, 1) == [agentrules.restart_message("what is this about?")]
    settle(runner, clock, cid)


def test_a_restart_that_fails_after_a_typed_reply_to_an_untyped_turn_is_no_outage(tmp_path, fake, clock, daemon, marks):
    """The restart carries a person's word on typed, so its failure is not "a turn nobody asked for failed": nothing pushes
    that Claude Code is failing, and the next pick-up starts at once, with no hour's wait."""
    play(fake, [{"ask": BASH}], [{"exit": 3}], GOOD)
    runner = daemon.boot()
    cid = look_case(runner, clock)
    runner.look(cid, clock.t)
    asked(runner, cid)
    runner.ask(cid, "what is this about?", clock.t)
    wait_until(lambda: len(runner._procs[cid].sent) == 2 and not runner._procs[cid].outbox)    # written
    runner = daemon.boot()
    settle(runner, clock, cid)
    assert marks == [False, True] and row(runner, cid)["agent_last"] == "failed"
    assert runner.store.meta_get(agent_module.FAILING_KEY) is None and not runner._failing(clock.t)
    assert result_pushes(runner) == []    # a person's turn failing is no outage: no push
    stuck = stuck_note(runner, clock)
    runner.tick(clock.t)
    wait_until(lambda: len(fake.spawns()) == 3)    # no hold: the pick-up starts on this tick
    assert marks[-1] is False and state(runner, stuck) != ""
    settle(runner, clock, stuck)


def test_a_typed_reply_told_while_an_untyped_turn_is_closing_keeps_its_mark_and_starts_typed(
        runner, fake, clock, gate, marks):
    """A reply told while a turn is `closing` is held in the row, not told to the process: it keeps the mark it was typed
    with and starts the next turn typed."""
    play(fake, closing_run(gate), [{"text": "y"}] + GOOD)
    cid = look_case(runner, clock)
    runner.look(cid, clock.t)
    in_closing(runner, clock, cid)
    runner.ask(cid, "two", clock.t)
    assert json.loads(row(runner, cid)["agent_held"]) == {"text": "two", "typed": True, "at": clock.t}
    gate.write_text("")
    settle(runner, clock, cid)
    assert marks == [False, True] and said(fake, 1) == ["two"]


def test_a_typed_reply_in_the_outbox_of_an_untyped_turn_that_dies_before_its_init_starts_typed(
        runner, fake, clock, tmp_path, marks):
    """A word still unwritten in the outbox when the process ends is handed on with the mark it was typed with (`_left`,
    `goes_on` False): it starts the next turn at once, typed. The CLI never made the session, so that start is a new
    one: no --resume that fails first, and no line on the case that a session is gone."""
    started = tmp_path / "started"
    play(fake, [{"start_after": str(started)}] + GOOD, [{"text": "y"}] + GOOD)
    cid = look_case(runner, clock)
    runner.look(cid, clock.t)
    wait_until(lambda: cid in runner._procs and len(user_lines(fake)) == 1)
    runner.ask(cid, "and this", clock.t)
    proc = runner._procs[cid]
    assert not proc.saw_init and [w for w, _ in proc.outbox] == ["and this"]
    proc.popen.kill()    # the fake CLI this test started, gone before it says init
    settle(runner, clock, cid)
    assert marks == [False, True] and ["--session-id" in s["argv"] for s in fake.spawns()] == [True, True]
    assert said(fake, 1)[0].endswith("and this") and row(runner, cid)["agent_last"] == "ok"
    assert not [t for t in texts(runner, cid, "agent") if "session is gone" in t]


def test_a_typed_word_in_the_outbox_of_a_process_nobody_typed_keeps_its_mark_at_a_failed_end(runner, clock):
    """`_abandon` hands the outbox on as it stands: the word waits for the next message with the mark it was typed with,
    whether the process ran or not."""
    for ran in (True, False):
        case = runner.store.case(note(runner, clock))
        with runner._lock:
            proc = runner._claim(case, "", typed=False)
            proc.outbox.append(("typed words", True))
        runner._abandon(proc, "the end failed", ran=ran)
        held = what_is_held(runner, case["id"])
        assert (held["text"], held["typed"]) == ("typed words", True), ran


def test_a_tapped_looks_good_turn_caught_in_closing_by_a_restart_still_pushes_once(
        tmp_path, fake, clock, daemon, gate):
    play(fake, closing_run(gate), GOOD)
    runner = daemon.boot()
    runner.config.page_url = PAGE
    cid = look_case(runner, clock)
    runner.look(cid, clock.t, push_result=True)
    in_closing(runner, clock, cid)
    runner = daemon.boot()
    runner.config.page_url = PAGE
    case = row(runner, cid)
    assert case["agent_state"] == "idle" and case["agent_last"] == "ok" and case["agent_push_result"] == 0
    assert len(pushes(runner)) == 1 and last_push(runner)["title"].endswith(": Claude finished: something")
    runner.look(cid, clock.t)    # a later look from the page is quiet
    settle(runner, clock, cid)
    assert len(pushes(runner)) == 1


def test_a_pick_ups_good_turn_caught_in_closing_pushes_while_the_case_is_open(tmp_path, fake, clock, daemon, gate):
    play(fake, closing_run(gate), GOOD)
    runner = daemon.boot()
    runner.config.page_url = PAGE
    cid = look_case(runner, clock)
    runner.look(cid, clock.t)
    runner.store.update_case(cid, agent_push_result=2)
    in_closing(runner, clock, cid)
    runner = daemon.boot()
    runner.config.page_url = PAGE
    assert row(runner, cid)["agent_push_result"] == 0 and len(pushes(runner)) == 1


def test_a_retry_that_finishes_in_closing_and_is_caught_by_a_restart_ends_the_episode(
        tmp_path, fake, clock, daemon, gate):
    reset = clock.t + 3 * 86400
    play(fake, out_of_limit(reset), closing_run(gate), out_of_limit(reset))
    runner = daemon.boot()
    cid = look_case(runner, clock)
    runner.look(cid, clock.t)
    settle(runner, clock, cid, "limited")
    clock.t = row(runner, cid)["agent_resume_at"]
    runner.tick(clock.t)
    wait_until(lambda: len(fake.spawns()) == 2)
    in_closing(runner, clock, cid)
    runner = daemon.boot()
    assert json.loads(runner.store.meta_get(agent_module.LIMIT_PUSHED_KEY) or "{}") == {}
    clock.t += 86400
    runner.look(cid, clock.t)    # a day later it is out of limit again: that is news, with its lines and push
    settle(runner, clock, cid, "limited")
    assert [p[1] for p in pushes(runner)] == [    # this daemon's: the retry's end, then the new episode's own
        "hub: Claude finished: something", "hub: Claude is out of limit"]
    assert texts(runner, cid, "agent").count("started") == 2


def test_a_second_stop_before_init_with_no_words_doesnt_hold_the_restart_note(
        tmp_path, fake, clock, daemon, monkeypatch):
    cid = mid_turn(daemon, fake, WORKING, GOOD)
    unseen_init(monkeypatch)
    runner = daemon.boot()
    wait_until(lambda: len(fake.spawns()) == 2)
    runner = daemon.boot()
    case = row(runner, cid)
    assert case["agent_state"] == "idle" and case["agent_held"] is None
    monkeypatch.undo()
    runner.ask(cid, "and now?", clock.t)
    wait_until(lambda: said(fake, 2))
    assert said(fake, 2) == ["and now?"]


def test_the_oldest_unseen_word_goes_at_init_and_all_at_result(tmp_path, fake, clock, daemon):
    play(fake, [LONG_TOOL], GOOD)
    runner = daemon.boot()
    cid = runner.ask(None, "first words", clock.t)
    runner.ask(cid, "second words", clock.t)    # both inside the spawn's window
    proc = runner._procs[cid]
    wait_until(lambda: proc.tools)
    assert [text for text, _ in proc.unseen] == ["second words"]    # init took the first, not the second
    runner = daemon.boot()
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == [agentrules.restart_message("second words")]
    settle(runner, clock, cid)
    assert not runner._procs.get(cid) or not runner._procs[cid].unseen



# -- picking up notes: what triage couldn't settle starts a turn by itself -------------------------------------------


def stuck_note(runner, clock, words="a note", **kw):
    """A note the triage model couldn't settle: under Needs you, and waiting for Claude."""
    cid = runner.cases.open_note(words, now=clock.t, host="hub", **kw)
    runner.store.update_case(cid, triage="done")
    runner.cases._needs_claude(cid, clock.t)
    return cid


def under_needs_you(runner, cid):
    return needs_you(runner.cases.brief(row(runner, cid)), set())


def label(runner, cid):
    return runner.cases.brief(row(runner, cid))["claude_label"]


def result_pushes(runner):
    return [p for p in pushes(runner) if p[0] == "agent"]


def more_ticks(runner, clock, n=3):
    for _ in range(n):
        clock.t += runner.CLOSE_GRACE_S + 0.5
        runner.tick(clock.t)


def test_pickup_notes_are_the_open_unstarted_ones_waiting_for_claude_by_id(runner, clock):
    first, second = stuck_note(runner, clock), stuck_note(runner, clock)
    note(runner, clock)    # triage hasn't given up on this one
    closed, started = stuck_note(runner, clock), stuck_note(runner, clock)
    runner.store.update_case(closed, closed=clock.t)
    runner.store.update_case(started, agent_session="0f0f0f0f-0000-4000-8000-000000000001")
    assert [c["id"] for c in runner.store.pickup_notes()] == [first, second]
    idle = stuck_note(runner, clock)    # nothing but a state: a failed or stopped try, which is not made again
    runner.store.update_case(idle, agent_state="idle")
    assert idle not in [c["id"] for c in runner.store.pickup_notes()]


def test_urgent_and_security_notes_are_picked_up_first_then_oldest(runner, clock):
    old = stuck_note(runner, clock)
    urgent = stuck_note(runner, clock, urgent=True)
    later = stuck_note(runner, clock)
    security = stuck_note(runner, clock, security=True)
    assert [c["id"] for c in runner.store.pickup_notes()] == [urgent, security, old, later]


def test_note_triage_couldnt_settle_starts_a_turn_nobody_typed(runner, fake, clock, marks):
    runner.config.agent.turn_mode = "auto"    # not the default: a spawn that says "auto" took the key
    play(fake, [{"text": "looked"}] + GOOD)
    cid = stuck_note(runner, clock)
    runner.tick(clock.t)
    wait_until(lambda: said(fake, 0))
    assert marks == [False]
    assert set(modes(fake)) == {"auto"}
    assert NO_WORDS in said(fake, 0)[0]
    assert runner._procs[cid].no_words
    settle(runner, clock, cid)
    more_ticks(runner, clock)
    assert len(fake.spawns()) == 1    # it has had its look


def test_oldest_first_and_max_running_is_the_only_limit(runner, fake, clock, tmp_path):
    runner.config.agent.max_running = 3    # a site that set the key: it still caps
    first, second = tmp_path / "first.go", tmp_path / "second.go"
    play(fake, *[[{"wait_file": str(first)}] + GOOD] * 3, *[[{"wait_file": str(second)}] + GOOD] * 3)
    notes = [stuck_note(runner, clock) for _ in range(6)]
    runner.tick(clock.t)
    more_ticks(runner, clock)
    assert [state(runner, cid) for cid in notes] == ["running"] * 3 + [""] * 3    # the rest aren't in the queue either
    first.write_text("")
    wait_until(lambda: (more_ticks(runner, clock, 1), len(fake.spawns()) == 6)[1])
    second.write_text("")
    for cid in notes:
        settle(runner, clock, cid)
    assert [row(runner, cid)["agent_last"] for cid in notes] == ["ok"] * 6


def test_each_slot_that_frees_takes_the_oldest_note(one_slot, fake, clock, tmp_path):
    runner = one_slot
    gates = [tmp_path / ("%d.go" % i) for i in range(3)]
    play(fake, *[[{"wait_file": str(g)}] + GOOD for g in gates])
    notes = [stuck_note(runner, clock) for _ in gates]
    for i, cid in enumerate(notes):
        settle(runner, clock, cid, "running")    # the tick after the last one's exit
        assert [state(runner, c) == "running" for c in notes] == [c == cid for c in notes]
        gates[i].write_text("")
        settle(runner, clock, cid)


def test_a_note_never_joins_the_queue_and_whats_queued_goes_first(one_slot, fake, clock, tmp_path):
    runner = one_slot
    one, two = tmp_path / "one.go", tmp_path / "two.go"
    play(fake, [{"wait_file": str(one)}] + GOOD, [{"wait_file": str(two)}] + GOOD, GOOD)
    busy, queued = note(runner, clock), note(runner, clock)
    pick(runner, busy, clock.t)
    pick(runner, queued, clock.t)
    stuck = stuck_note(runner, clock)
    runner.tick(clock.t)
    assert state(runner, queued) == "queued" and state(runner, stuck) == ""
    one.write_text("")
    settle(runner, clock, queued, "running")
    assert state(runner, stuck) == ""
    two.write_text("")
    settle(runner, clock, stuck)
    assert row(runner, stuck)["agent_last"] == "ok"


def test_a_pick_up_look_on_a_note_that_closed_since_it_was_listed_starts_nothing(runner, fake, clock):
    cid = stuck_note(runner, clock)
    runner.store.update_case(cid, closed=clock.t)
    runner.look(cid, clock.t, pickup=True)
    assert fake.spawns() == [] and state(runner, cid) == ""


def test_settled_note_has_one_inbox_line_and_no_push(runner, fake, clock, gate):
    play(fake, [{"wait_file": str(gate)}] + GOOD)
    cid = stuck_note(runner, clock)
    runner.tick(clock.t)
    assert state(runner, cid) == "running"
    runner.cases.settle_note(cid, "it was fine", clock.t)
    gate.write_text("")
    settle(runner, clock, cid)
    assert row(runner, cid)["close_reason"] == "settled by Claude"
    assert runner.cases.digest_parts(clock.t - 60, clock.t + 60)["inbox_lines"] == ["a note: it was fine"]
    assert pushes(runner) == [] and not under_needs_you(runner, cid)
    more_ticks(runner, clock)
    assert len(fake.spawns()) == 1


def test_prompt_on_a_pick_up_pushes(runner, fake, clock):
    play(fake, [{"ask": BASH}])
    cid = stuck_note(runner, clock)
    runner.tick(clock.t)
    wait_until(lambda: state(runner, cid) == "waiting")    # the last of _open_prompt's writes: the prompt is there before it
    assert runner.store.open_prompts(cid) and pushes(runner) == []
    clock.t += runner.PROMPT_PUSH_S
    runner.tick(clock.t)
    assert [p[0] for p in pushes(runner)] == ["prompt"]
    assert runner.notifier.pushes[0][1]["case_id"] == cid


def on_day_12(runner, hhmm):
    """That time of a day after the clock's start, in the config's zone."""
    return datetime.datetime.combine(datetime.date(1970, 1, 13), datetime.time.fromisoformat(hhmm),
                                     tzinfo=runner.config.zone).timestamp()


def waiting_prompt(runner, clock, cid):
    """The case's prompt, open past PROMPT_PUSH_S with a tick after that."""
    wait_until(lambda: state(runner, cid) == "waiting")
    clock.t += runner.PROMPT_PUSH_S
    runner.tick(clock.t)
    return runner.store.open_prompts(cid)[0]


@pytest.mark.parametrize("step, line", [
    ({"ask": {"tool": "AskUserQuestion", "input": {"questions": [{"question": "Which disk goes first?", "options": []}]}}},
     "hub: Claude is waiting: Which disk goes first?"),
    ({"ask": {"tool": "Bash", "input": {"command": "systemctl restart demo"}, "description": "make it"}},
     "hub: Claude wants to run on hub: systemctl restart demo")])
def test_a_night_prompt_of_a_turn_nobody_asked_for_goes_into_the_digest_alone(runner, fake, clock, step, line):
    runner.config.page_url = PAGE
    play(fake, [step] + GOOD)
    clock.t = on_day_12(runner, "01:00")
    cid = stuck_note(runner, clock)
    runner.tick(clock.t)
    prompt = waiting_prompt(runner, clock, cid)
    assert pushes(runner) == [] and [p["id"] for p in runner.status_part()["prompts"]] == [prompt["id"]]    # on the page now
    assert runner.digest_parts() == {"prompt_lines": [line]}
    clock.t = on_day_12(runner, "08:01")    # the digest has told it: no push of its own follows
    runner.tick(clock.t)
    assert pushes(runner) == [] and runner.digest_parts() == {"prompt_lines": [line]}
    runner.answer(prompt_id=prompt["id"], allow=False, who="page", now=clock.t)
    assert runner.digest_parts() == {"prompt_lines": []}
    settle(runner, clock, cid)


@pytest.mark.parametrize("when", ["00:59", "08:00", "13:00"])
def test_a_prompt_outside_the_night_pushes(runner, fake, clock, when):
    play(fake, [{"ask": BASH}])
    clock.t = on_day_12(runner, when)
    cid = stuck_note(runner, clock)
    runner.tick(clock.t)
    waiting_prompt(runner, clock, cid)
    assert [p[0] for p in pushes(runner)] == ["prompt"] and runner.digest_parts() == {"prompt_lines": []}


@pytest.mark.parametrize("how", ["typed", "tapped", "tapped on a push", "a word later", "urgent", "security"])
def test_a_night_prompt_someone_waits_for_pushes(runner, fake, clock, gate, how):
    """Typed words, a tap, and a note whose result pushes at any hour."""
    play(fake, [{"text": "looking"}, {"wait_file": str(gate)}, {"ask": BASH}])
    clock.t = on_day_12(runner, "03:00")
    if how == "typed":
        cid = runner.ask(None, "go", clock.t)
    elif how.startswith("tapped"):
        cid = look_case(runner, clock)
        runner.look(cid, clock.t, push_result=how == "tapped on a push")
    else:
        cid = stuck_note(runner, clock, **({how: True} if how in ("urgent", "security") else {}))
        runner.tick(clock.t)
        if how == "a word later":
            wait_until(lambda: "looking" in texts(runner, cid, "claude"))
            runner.ask(cid, "what is it?", clock.t)
    gate.write_text("")
    waiting_prompt(runner, clock, cid)
    assert [p[0] for p in pushes(runner)] == ["prompt"] and runner.digest_parts() == {"prompt_lines": []}


def test_the_night_ends_at_the_digest_whenever_that_is(runner, fake, clock):
    runner.config.digest_at = datetime.time(6, 30)
    play(fake, [{"ask": BASH}])
    clock.t = on_day_12(runner, "06:30")
    cid = stuck_note(runner, clock)
    runner.tick(clock.t)
    waiting_prompt(runner, clock, cid)
    assert [p[0] for p in pushes(runner)] == ["prompt"]


@pytest.mark.parametrize("asked_at", ["00:50", "01:10"])
def test_after_an_answer_the_turns_next_question_pushes(runner, fake, clock, asked_at):
    """A question asked before the night is pushed, one asked in it waits for the digest until someone finds it on the
    page. Either way they answer it at 01:30, and are there for the next one."""
    runner.config.page_url = PAGE
    play(fake, [{"ask": BASH}, {"ask": BASH}] + GOOD)
    clock.t = on_day_12(runner, asked_at)
    cid = stuck_note(runner, clock)
    runner.tick(clock.t)
    first = waiting_prompt(runner, clock, cid)
    before = len(pushes(runner))
    assert before == (1 if asked_at == "00:50" else 0)
    clock.t = on_day_12(runner, "01:30")
    runner.answer(prompt_id=first["id"], allow=True, who="push", now=clock.t)
    wait_until(lambda: any(p["id"] != first["id"] for p in runner.store.open_prompts(cid)))
    waiting_prompt(runner, clock, cid)
    assert [p[0] for p in pushes(runner)][before:] == ["prompt"] and runner.digest_parts() == {"prompt_lines": []}


@pytest.mark.parametrize("cut", [False, True], ids=["", "a restart before it has left"])
def test_a_tap_that_comes_as_a_turn_closes_counts_for_the_turn_that_takes_it(tmp_path, fake, clock, daemon, gate, cut):
    play(fake, closing_run(gate), [{"ask": BASH}] + GOOD)
    runner = daemon.boot()
    clock.t = on_day_12(runner, "01:30")
    cid = stuck_note(runner, clock)
    runner.tick(clock.t)
    in_closing(runner, clock, cid)
    runner.tell(cid, "the tool was approved", clock.t, tapped=True)
    if cut:
        runner = daemon.boot()
        runner.tick(clock.t)
    gate.write_text("")
    wait_until(lambda: len(fake.spawns()) == 2)
    waiting_prompt(runner, clock, cid)
    assert [p[0] for p in pushes(runner)] == ["prompt"]


def test_ended_open_stays_labelled_claude_looked_and_doesnt_push(runner, fake, clock):
    play(fake, [{"text": "no idea yet"}] + GOOD)
    cid = stuck_note(runner, clock)
    assert label(runner, cid) == "for Claude Code"
    runner.tick(clock.t)
    assert row(runner, cid)["agent_push_result"] == 0
    settle(runner, clock, cid)
    assert row(runner, cid)["closed"] is None and row(runner, cid)["agent_last"] == "ok"
    assert label(runner, cid) == "Claude looked" and under_needs_you(runner, cid)
    assert pushes(runner) == []


@pytest.mark.parametrize("how", ["urgent", "security"])
def test_urgent_or_security_note_ended_open_pushes_its_result(runner, fake, clock, how):
    play(fake, [{"text": "it needs you"}] + GOOD)
    cid = stuck_note(runner, clock, **{how: True})
    runner.tick(clock.t)
    assert row(runner, cid)["agent_push_result"] == 2
    settle(runner, clock, cid)
    assert result_pushes(runner) == [("agent", "hub: Claude finished: a note", "it needs you", notify.PRIORITY["agent"])]
    assert runner.notifier.pushes[-1][1]["security"] is (how == "security")
    assert row(runner, cid)["agent_push_result"] == 0 and under_needs_you(runner, cid)
    more_ticks(runner, clock)
    assert len(result_pushes(runner)) == 1


def test_a_restart_during_an_urgent_pick_up_keeps_its_push(tmp_path, fake, clock, daemon):
    play(fake, WORKING, [{"text": "carried on"}] + GOOD)
    runner = daemon.boot()
    cid = stuck_note(runner, clock, urgent=True)
    runner.tick(clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    runner = daemon.boot()
    assert row(runner, cid)["agent_push_result"] == 2    # only the row holds it
    wait_until(lambda: said(fake, 1))
    settle(runner, clock, cid)
    assert len(fake.spawns()) == 2
    assert result_pushes(runner) == [("agent", "hub: Claude finished: a note", "carried on", notify.PRIORITY["agent"])]


def test_urgent_note_settled_doesnt_push(runner, fake, clock, gate):
    play(fake, [{"wait_file": str(gate)}] + GOOD)
    cid = stuck_note(runner, clock, urgent=True)
    runner.tick(clock.t)
    assert row(runner, cid)["agent_push_result"] == 2
    runner.cases.settle_note(cid, "it was fine", clock.t)
    gate.write_text("")
    settle(runner, clock, cid)
    assert result_pushes(runner) == [] and row(runner, cid)["agent_push_result"] == 0


@pytest.mark.parametrize("how", ["cant-start", "dies"])
def test_a_failed_pick_up_isnt_retried_and_stays_under_needs_you(runner, fake, clock, monkeypatch, how):
    play(fake, [{"exit": 3}])
    if how == "cant-start":    # a new session that never began isn't kept, so the note still has no session
        GatedPopen(monkeypatch, 1).gate.set()
    cid = stuck_note(runner, clock)
    runner.tick(clock.t)
    settle(runner, clock, cid)
    spawned = len(fake.spawns())
    assert row(runner, cid)["agent_last"] == "failed"
    more_ticks(runner, clock)
    assert len(fake.spawns()) == spawned and state(runner, cid) == "idle"
    assert len(texts(runner, cid, "agent")) == len(set(texts(runner, cid, "agent")))    # one try, one story
    assert under_needs_you(runner, cid) and [p[1] for p in result_pushes(runner)] == ["hub: Claude Code is failing"]
    assert label(runner, cid) == "for Claude Code"    # it never ran well: Claude hasn't looked
    assert (row(runner, cid)["agent_session"] == "") is (how == "cant-start")


def test_a_failed_urgent_pick_up_pushes_that_it_failed_and_that_claude_code_is_failing(runner, fake, clock, monkeypatch):
    GatedPopen(monkeypatch, 1).gate.set()
    cid = stuck_note(runner, clock, urgent=True)
    runner.tick(clock.t)
    assert row(runner, cid)["agent_last"] == "failed"
    assert [p[1] for p in result_pushes(runner)] == [
        "hub: Claude failed: a note", "hub: Claude Code is failing"]    # once an outage
    runner.store.update_case(cid, agent_state="idle")
    more_ticks(runner, clock)
    assert len(result_pushes(runner)) == 2


def test_a_stopped_note_isnt_picked_up_again(one_slot, fake, clock, gate):
    runner = one_slot
    play(fake, [{"wait_file": str(gate)}] + GOOD)
    busy = note(runner, clock)
    pick(runner, busy, clock.t)
    cid = stuck_note(runner, clock)
    pick(runner, cid, clock.t)    # queued behind the busy one, with no session yet
    assert state(runner, cid) == "queued"
    runner.stop_turn(cid, "", clock.t)
    gate.write_text("")
    settle(runner, clock, busy)    # a slot is free now
    more_ticks(runner, clock)
    assert len(fake.spawns()) == 1
    assert state(runner, cid) == "idle" and row(runner, cid)["agent_last"] == "stopped"


def test_pick_ups_hold_while_the_limit_is_reached(runner, fake, clock):
    reset = clock.t + 3600
    play(fake, out_of_limit(reset), GOOD, GOOD)
    limited = runner.ask(None, "go", clock.t)
    settle(runner, clock, limited, "limited")
    cid = stuck_note(runner, clock)
    more_ticks(runner, clock)
    assert state(runner, cid) == "" and len(fake.spawns()) == 1
    clock.t = reset
    runner.tick(clock.t)
    settle(runner, clock, limited)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 3


def test_credits_bought_lift_the_hold_before_the_reset(runner, fake, clock):
    reset = clock.t + 86400
    play(fake, out_of_limit(reset), [{"rate_limit": {"status": "allowed"}}] + GOOD, GOOD)
    limited = runner.ask(None, "go", clock.t)
    settle(runner, clock, limited, "limited")
    cid = stuck_note(runner, clock)
    more_ticks(runner, clock)
    assert state(runner, cid) == "" and len(fake.spawns()) == 1    # held: out of limit until the reset
    clock.t = row(runner, limited)["agent_resume_at"]    # the hourly try; the credits are there now
    assert clock.t < reset
    runner.tick(clock.t)
    settle(runner, clock, limited)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 3


def test_a_persons_look_starts_at_once_and_takes_no_slot_while_prompts_hold_every_slot(runner, fake, clock, marks):
    runner.config.agent.turn_mode = "auto"    # not the default: a spawn that says "auto" took the key
    runner.config.agent.max_running = 3    # a site that set the key: it still caps
    play(fake, [{"ask": BASH}], [{"ask": BASH}], [{"ask": BASH}], [{"wait_file": "/nonexistent"}])
    waiting = [note(runner, clock) for _ in range(3)]
    for cid in waiting:
        pick(runner, cid, clock.t)
    for cid in waiting:
        asked(runner, cid)
    tapped = note(runner, clock)
    runner.look(tapped, clock.t)    # Look into it, or Ask Claude on a push
    wait_until(lambda: len(fake.spawns()) == 4)
    assert state(runner, tapped) == "running" and marks == [False] * 4 and not runner._procs[tapped].no_words
    assert set(modes(fake)) == {"auto"}
    assert runner._free_slots() == 0    # it took none: the three prompts still hold all of them
    assert not runner._slot_for_a_note()
    more = stuck_note(runner, clock)
    runner.tick(clock.t)
    assert state(runner, more) == "" and len(fake.spawns()) == 4    # nobody asked for this one: it waits for a slot


def test_a_failed_turn_nobody_typed_holds_the_next_pick_ups_for_an_hour_with_one_push(one_slot, fake, clock):
    runner = one_slot
    play(fake, [{"exit": 3}], GOOD, GOOD)
    first, second, third = stuck_note(runner, clock), stuck_note(runner, clock), stuck_note(runner, clock)
    runner.tick(clock.t)
    settle(runner, clock, first)
    assert row(runner, first)["agent_last"] == "failed"
    more_ticks(runner, clock)
    assert len(fake.spawns()) == 1 and state(runner, second) == ""    # the outage costs one note, not the backlog
    assert [p[1] for p in result_pushes(runner)] == ["hub: Claude Code is failing"]
    clock.t += runner.LIMIT_RETRY_S + 1    # an hour on, the next one tries
    runner.tick(clock.t)
    settle(runner, clock, second)
    assert row(runner, second)["agent_last"] == "ok" and not runner._failing(clock.t)
    settle(runner, clock, third)    # a good end lifted the hold: the next goes at once, with no hour
    assert len(fake.spawns()) == 3 and len(result_pushes(runner)) == 1


def test_a_command_that_cant_exec_spends_one_note_a_tick_not_the_backlog(tmp_path, clock):
    cli = tmp_path / "claude"
    cli.write_text("#!/nonexistent/interpreter\n")    # a broken CLI update: the file is there, the exec fails at once
    cli.chmod(0o755)
    runner = make_runner(tmp_path, str(cli), clock)
    try:
        notes = [stuck_note(runner, clock) for _ in range(10)]
        runner.tick(clock.t)
        failed = [c for c in notes if row(runner, c)["agent_last"] == "failed"]
        assert len(failed) == 1 and len(runner.store.pickup_notes()) == 9
        more_ticks(runner, clock)
        assert len([c for c in notes if state(runner, c) == ""]) == 9
        assert [p[1] for p in result_pushes(runner)] == ["hub: Claude Code is failing"]
    finally:
        runner.close()
        runner.store.close()


def test_a_long_outage_pushes_once_and_spends_one_note_an_hour(tmp_path, fake, clock):
    runner = make_runner(tmp_path, fake.path, clock, max_running=3)
    runner.cases.agent = runner
    try:
        # The first three fail only once all three have started: a failure the runner sees before the third starts
        # rightly holds it (each pick-up checks the hold), and a loaded host can take that long between two spawns.
        gate = tmp_path / "gate"
        play(fake, *[[{"wait_file": str(gate)}, {"exit": 3}] for _ in range(3)], [{"exit": 3}], GOOD, GOOD)
        notes = [stuck_note(runner, clock) for _ in range(6)]
        runner.tick(clock.t)    # before anything is known: three slots take three notes at once
        wait_until(lambda: len(fake.spawns()) == 3)
        gate.write_text("")
        for cid in notes[:3]:
            settle(runner, clock, cid)
        assert len(fake.spawns()) == 3
        clock.t += runner.LIMIT_RETRY_S + 1    # an hour on: one note tries, though three slots are free
        runner.tick(clock.t)
        wait_until(lambda: len(fake.spawns()) == 4)
        runner.tick(clock.t)    # and no second while it runs
        assert len(fake.spawns()) == 4 and state(runner, notes[4]) == ""
        settle(runner, clock, notes[3])
        more_ticks(runner, clock)
        assert len(fake.spawns()) == 4    # it failed too: another hour
        clock.t += runner.LIMIT_RETRY_S + 1
        runner.tick(clock.t)
        settle(runner, clock, notes[4])    # it works again
        assert row(runner, notes[4])["agent_last"] == "ok" and not runner.store.meta_get("agent_failing")
        settle(runner, clock, notes[5])    # the hold is lifted for good: the next goes at once
        assert [p[1] for p in result_pushes(runner)] == ["hub: Claude Code is failing"]    # once, for the whole outage
    finally:
        runner.close()
        runner.store.close()


def test_a_hold_raised_between_the_pick_ups_check_and_its_admit_stops_the_admit(tmp_path, fake, clock):
    """A turn that fails after _pick_up checked the hold, before look admits the next note: look checks again, under the
    lock the failure writes under, so the second note waits."""
    runner = make_runner(tmp_path, fake.path, clock, max_running=3)
    runner.cases.agent = runner
    gate = tmp_path / "gate"
    try:
        play(fake, [{"wait_file": str(gate)}, {"exit": 3}], GOOD)
        first, second = stuck_note(runner, clock), stuck_note(runner, clock)
        real, looks = runner.look, []

        def racing(case_id, now, **kw):
            looks.append(case_id)
            if len(looks) == 2:    # the first turn fails right after _pick_up's check for the second note
                runner.store.meta_set(agent_module.FAILING_KEY, repr(now))
            return real(case_id, now, **kw)

        runner.look = racing
        runner.tick(clock.t)
        assert looks == [first, second]    # _pick_up's own check passed for both
        assert state(runner, second) == "" and list(runner._procs) == [first]
    finally:
        gate.write_text("")
        runner.close()
        runner.store.close()


def test_an_idle_daemon_reads_no_rule_files(runner, monkeypatch):
    calls = []
    monkeypatch.setattr(runner, "off_reason", lambda: calls.append(1) or "")
    for _ in range(5):
        runner.tick(1000.0)
    assert calls == []


def test_a_good_turn_lifts_the_failing_hold_early(one_slot, fake, clock):
    runner = one_slot
    play(fake, [{"exit": 3}], GOOD, GOOD)
    first, second, third = stuck_note(runner, clock), stuck_note(runner, clock), stuck_note(runner, clock)
    runner.tick(clock.t)
    settle(runner, clock, first)
    assert runner._failing(clock.t)
    runner.look(second, clock.t)    # a person's tap: never held
    settle(runner, clock, second)
    assert not runner._failing(clock.t)
    settle(runner, clock, third)    # and the pick-ups go on
    assert row(runner, third)["agent_last"] == "ok"


def test_a_failed_turn_somebody_typed_holds_nothing(runner, fake, clock):
    play(fake, [{"exit": 3}])
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "failed" and not runner._failing(clock.t)


@pytest.mark.parametrize("how", ["a look", "a look that cannot start", "a tool's verdict"])
def test_a_failed_turn_a_person_tapped_for_holds_nothing(runner, fake, clock, monkeypatch, how):
    """Ask Claude, Look into it or Approve, with no word typed: a person's start, as the slot rule has it, so its failure
    is no "turn nobody asked for": no push of an outage, and the next note is picked up at once."""
    play(fake, *([[{"exit": 3}]] if how != "a look that cannot start" else []), GOOD)
    cid = look_case(runner, clock)
    with monkeypatch.context() as patch:
        if how == "a look that cannot start":
            patch.setattr(agent_module.subprocess, "Popen", mock.Mock(side_effect=OSError("cannot fork")))
        if how == "a tool's verdict":
            runner.tell(cid, "The tool hk-x was approved.", clock.t, tapped=True)
        else:
            runner.look(cid, clock.t)
        settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "failed" and not runner._failing(clock.t)
    assert result_pushes(runner) == []
    note_id, spawned = stuck_note(runner, clock), len(fake.spawns())
    runner.tick(clock.t)
    wait_until(lambda: len(fake.spawns()) == spawned + 1)
    settle(runner, clock, note_id)
    assert row(runner, note_id)["agent_last"] == "ok"


def test_three_pick_ups_refused_together_push_one_out_of_limit_and_a_typed_case_its_own(runner, fake, clock):
    reset = clock.t + 3600
    play(fake, *[out_of_limit(reset) for _ in range(4)])
    notes = [stuck_note(runner, clock) for _ in range(3)]
    runner.tick(clock.t)
    for cid in notes:
        settle(runner, clock, cid, "limited")
    assert len([p for p in pushes(runner) if p[1].endswith("out of limit")]) == 1
    typed = runner.ask(None, "go", clock.t)
    settle(runner, clock, typed, "limited")
    assert len([p for p in pushes(runner) if p[1].endswith("out of limit")]) == 2
    assert all(row(runner, cid)["agent_state"] == "limited" for cid in notes)    # each is still held, with its own time


def test_a_typed_question_that_went_limited_carries_on_though_its_case_closed_meanwhile(runner, fake, clock):
    reset = clock.t + 1800
    play(fake, out_of_limit(reset), GOOD)
    cid = note(runner, clock)
    runner.ask(cid, "why did this happen, please find out", clock.t)
    settle(runner, clock, cid, "limited")
    runner.store.update_case(cid, closed=clock.t)    # the finding cleared: a closed case's turn goes on
    clock.t = row(runner, cid)["agent_resume_at"]
    runner.tick(clock.t)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 2
    assert runner.store.meta_get("agent_limit_pushed") in ("", "{}", None)    # its episode isn't left behind


def test_a_queued_verdict_on_a_closed_parent_still_starts_when_a_slot_frees(one_slot, fake, clock, gate):
    runner = one_slot
    play(fake, [{"wait_file": str(gate)}] + GOOD, GOOD)
    busy, queued = note(runner, clock), note(runner, clock)
    pick(runner, busy, clock.t)
    runner.tell(queued, "your tool was approved", clock.t)
    runner.store.update_case(queued, closed=clock.t)
    gate.write_text("")
    settle(runner, clock, busy)
    settle(runner, clock, queued)
    assert [case_of(s) for s in fake.spawns()] == [busy, queued]


def test_no_pick_up_with_the_agent_off(tmp_path):
    clock = Clock()
    runner = make_runner(tmp_path, "", clock)
    runner.cases.agent = runner
    cid = stuck_note(runner, clock)
    runner.tick(clock.t)
    assert state(runner, cid) == "" and not runner._procs and texts(runner, cid, "agent") == []
    runner.close()
    runner.store.close()


# -- what a process's end leaves ---------------------------------------------------------------------------------

HELD = {"text": "held", "typed": True, "at": 1.0}


def a_process(outbox=(), dropped=False, scout=False):
    proc = agent_module._Process(1, "session", True, "", False)
    proc.outbox = list(outbox)
    proc.dropped = dropped
    proc.scout = scout
    return proc


@pytest.mark.parametrize("scout, typed, kept", [(False, True, True), (False, False, False), (True, True, False),
                                                (True, False, False)])
def test_typed_to_keeps_the_mark_but_for_a_word_to_a_look(scout, typed, kept):
    assert agent_module._typed_to(a_process(scout=scout), typed) is kept


def test_left_is_in_the_order_told_and_skips_an_empty_place():
    proc = a_process(outbox=[("b", True)])
    assert agent_module._left(proc, [("", False), ("a", False)], HELD) == [("a", False), ("b", True), ("held", True)]


def test_left_after_a_stop_is_only_what_the_row_held():
    proc = a_process(outbox=[("b", True)], dropped=True)
    assert agent_module._left(proc, [("a", False)], HELD) == [("held", True)]
    assert agent_module._left(proc, [("a", False)], None) == []


@pytest.mark.parametrize("scout, goes_on, typed", [(True, True, False), (True, False, True), (False, True, True),
                                                   (False, False, True)])
def test_left_outbox_goes_on_makes_only_a_word_to_a_look_the_looks(scout, goes_on, typed):
    assert agent_module._left(a_process(outbox=[("b", True)], scout=scout), (), None, goes_on=goes_on) == [("b", typed)]


# A text-only turn, as WORKING, that dies once the next word written to it is in Claude Code's queue: the word was never
# started (r21: it would have waited for the turn's result).
DYING_TURN = [{"text": "working"}, {"wait_queued": True}, {"exit": 1}]


def a_dying_turn(runner, fake, clock, *later):
    """A turn on its way, past its first word, that dies on the next word written to it, which it never started."""
    play(fake, DYING_TURN, *later)
    cid = runner.ask(None, "first", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    return cid


def a_turn_dying_after_a_fold(runner, fake, clock, tmp_path, *later):
    """A turn on its way, past its first word, whose tool runs until `tool.done`: a word written meanwhile is folded in at
    its result (started, r07), and the process then dies before the turn's result. `fold_in` writes the word."""
    play(fake, [{"text": "working"}, tool_until_done(tmp_path), {"exit": 1}], *later)
    cid = runner.ask(None, "first", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    return cid


def what_is_held(runner, cid):
    return json.loads(row(runner, cid)["agent_held"])


def test_a_word_written_to_a_turn_that_dies_waits_for_the_next_message(runner, fake, clock, marks):
    """Claude Code had the word in its queue, written during a text-only turn, and never started it (r21: such a word
    waits for the turn's result; r08 and r09: one queued when the CLI dies is at most an enqueue entry, and a `--resume`
    neither runs it nor knows of it), so it waits for the next message bare and typed: no caution, as nothing could have
    read it."""
    runner.config.agent.turn_mode = "auto"    # not the default: a spawn that says "auto" took the key
    cid = a_dying_turn(runner, fake, clock, GOOD)
    runner.ask(cid, "second words", clock.t)
    settle(runner, clock, cid)
    assert (state(runner, cid), row(runner, cid)["agent_last"]) == ("idle", "failed")
    assert len(fake.spawns()) == 1    # nothing retries by itself
    held = what_is_held(runner, cid)
    assert (held["text"], held["typed"]) == ("second words", True)    # never started: it keeps its mark
    runner.ask(cid, "third", clock.t)
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == ["second words\n\nthird"]
    assert marks == [True, True]    # a person's word is typed, as ever
    assert set(modes(fake)) == {"auto"}
    settle(runner, clock, cid)


def test_a_held_word_is_said_on_the_case(runner, fake, clock, tmp_path):
    """The word was folded into the turn the crash cut, so it may have been read: the line says to check first."""
    cid = a_turn_dying_after_a_fold(runner, fake, clock, tmp_path, GOOD)
    fold_in(runner, fake, tmp_path, cid, "restart nginx")
    settle(runner, clock, cid)
    said_so = [t for t in texts(runner, cid, "agent") if "last words" in t]
    assert said_so == [agentrules.kept_words_line(True)]
    assert "next message" in said_so[0] and "check" in said_so[0]


def test_a_word_a_cli_that_never_began_kept_is_said_without_the_caution(runner, fake, clock, monkeypatch):
    play(fake, GOOD, [{"exit": 1}])
    cid = runner.ask(None, "one", clock.t)
    settle(runner, clock, cid)
    dropped = unseen_init(monkeypatch)
    runner.ask(cid, "two", clock.t)
    wait_until(lambda: dropped)
    settle(runner, clock, cid)
    assert [t for t in texts(runner, cid, "agent") if "last words" in t] == [agentrules.kept_words_line(False)]
    assert "check" not in agentrules.kept_words_line(False)


def test_a_good_end_says_nothing_of_words(runner, fake, clock):
    play(fake, GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert [t for t in texts(runner, cid, "agent") if "last words" in t] == []


def test_a_look_after_a_held_word_stays_a_look(runner, fake, clock, tmp_path, marks):
    """The word was folded into the turn the crash cut, so it may have run: it is held untyped, so a tap that means "find
    out" doesn't re-run it as a person's word."""
    runner.config.agent.turn_mode = "auto"    # not the default: a spawn that says "auto" took the key
    cid = a_turn_dying_after_a_fold(runner, fake, clock, tmp_path, GOOD)
    fold_in(runner, fake, tmp_path, cid, "restart nginx")
    settle(runner, clock, cid)
    assert runner.look(cid, clock.t) is True
    wait_until(lambda: said(fake, 1))
    assert marks == [True, False]
    assert set(modes(fake)) == {"auto"}
    assert said(fake, 1) == [agentrules.unproved_message("restart nginx")]
    settle(runner, clock, cid)


def test_a_tell_after_a_held_word_stays_untyped(runner, fake, clock, tmp_path, marks):
    """As a look: the folded word may have run, so it is held untyped, and a tell's turn, untyped, carries it as it is."""
    runner.config.agent.turn_mode = "auto"    # not the default: a spawn that says "auto" took the key
    cid = a_turn_dying_after_a_fold(runner, fake, clock, tmp_path, GOOD)
    fold_in(runner, fake, tmp_path, cid, "restart nginx")
    settle(runner, clock, cid)
    runner.tell(cid, "The tool hk-x was approved.", clock.t)
    wait_until(lambda: said(fake, 1))
    assert marks == [True, False]
    assert set(modes(fake)) == {"auto"}
    assert said(fake, 1) == [agentrules.unproved_message("restart nginx") + "\n\nThe tool hk-x was approved."]
    settle(runner, clock, cid)


def test_unproved_is_one_untyped_message_or_nothing():
    assert agent_module._unproved([]) == [] and agent_module._unproved([("", True)]) == []
    assert agent_module._unproved([("a", True), ("", False), ("b", False)]) == [(agentrules.unproved_message("a\n\nb"), False)]


def test_later_words_go_on_with_the_written_one(runner, fake, clock, monkeypatch):
    cid = a_dying_turn(runner, fake, clock, GOOD)
    proc = runner._procs[cid]
    release, real = threading.Event(), runner._finish

    def held_back(p):
        release.wait(10)
        real(p)
    monkeypatch.setattr(runner, "_finish", held_back)
    runner.ask(cid, "word A", clock.t)    # written: the fake queues it, never starts it, and exits 1
    wait_until(lambda: proc.popen.poll() is not None)
    runner.ask(cid, "word B", clock.t)    # the pipe is broken, so it stays in the outbox
    release.set()
    wait_until(lambda: len(fake.spawns()) == 2 and said(fake, 1))
    settle(runner, clock, cid)
    assert said(fake, 1) == ["word A\n\nword B"]    # A never started: no caution before it
    assert row(runner, cid)["agent_last"] == "ok"


def test_a_limit_with_no_result_doesnt_send_a_read_word_again(runner, fake, clock, tmp_path, monkeypatch):
    """A refusal after init proves no turn closed. A word waiting in the outbox starts a turn, and goes without the one the
    CLI started, which a repeat would only duplicate: the limit keeps what it proved. (Word A is folded in at a tool
    result, r07, and the next request is refused; a word Claude Code never started goes again with B:
    `test_a_limits_end_with_a_word_the_cli_never_started` plays that.)"""
    play(fake, [{"text": "working"}, tool_until_done(tmp_path),
                {"rate_limit": {"status": "rejected", "resetsAt": clock.t + 3600}}, {"exit": 1}], GOOD)
    cid = runner.ask(None, "first", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    proc = runner._procs[cid]
    release, real = threading.Event(), runner._finish

    def held_back(p):
        release.wait(10)
        real(p)
    monkeypatch.setattr(runner, "_finish", held_back)
    fold_in(runner, fake, tmp_path, cid, "word A")
    wait_until(lambda: proc.popen.poll() is not None)
    runner.ask(cid, "word B", clock.t)
    release.set()
    wait_until(lambda: len(fake.spawns()) == 2 and said(fake, 1))
    assert said(fake, 1) == ["word B"]
    settle(runner, clock, cid)


def test_a_limit_with_no_result_and_nothing_waiting_says_it_is_out_of_limit(runner, fake, clock, tmp_path):
    """Word A was folded in at a tool result (r07) before the next request was refused: started, so it is in the session
    and nothing waits. A word the CLI never started goes again at a limit's end (R31);
    `test_a_limits_end_with_a_word_the_cli_never_started` plays that."""
    play(fake, [{"text": "working"}, tool_until_done(tmp_path),
                {"rate_limit": {"status": "rejected", "resetsAt": clock.t + 3600}}, {"exit": 1}])
    cid = runner.ask(None, "first", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    fold_in(runner, fake, tmp_path, cid, "word A")
    settle(runner, clock, cid, "limited")
    assert any(t.startswith("out of limit") for t in texts(runner, cid, "agent"))


def test_a_stop_holds_nothing_and_names_nothing_for_a_written_word_the_answer_doesnt_list(runner, fake, clock, monkeypatch):
    """The process's end holds none of what a Stop dropped. The word is stamped, as a written one is, but the fake never
    got it, so it lists nothing cancelled: the line doesn't name it, as for a word the turn took."""
    waits_for_the_answer(runner, monkeypatch)
    cid = a_dying_turn(runner, fake, clock)
    proc = runner._procs[cid]
    proc.unseen.append(("written, unread", True))
    agent_module._stamp(proc, proc.unseen[-1])
    runner.stop_turn(cid, "", clock.t)
    assert stop_lines(runner, cid) == ["stopped"]
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "stopped" and row(runner, cid)["agent_held"] is None
    assert len(fake.spawns()) == 1


def test_a_taken_word_isnt_held_after_a_failure(runner, fake, clock):
    """The first word left `unseen` at its `init`: a crash in that turn holds nothing, as ever."""
    play(fake, [{"text": "half way"}, {"exit": 1}])
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "failed" and row(runner, cid)["agent_held"] is None


def test_a_word_a_failing_cli_never_began_on_is_held(runner, fake, clock, monkeypatch):
    play(fake, GOOD, [{"exit": 1}])
    cid = runner.ask(None, "one", clock.t)
    settle(runner, clock, cid)
    dropped = unseen_init(monkeypatch)
    runner.ask(cid, "two", clock.t)
    wait_until(lambda: dropped)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "failed" and len(fake.spawns()) == 2
    assert (what_is_held(runner, cid)["text"], what_is_held(runner, cid)["typed"]) == ("two", True)    # it took nothing: bare


def test_a_written_word_survives_an_end_that_raised(runner, fake, clock, monkeypatch):
    """`_abandon` holds what `_finish` would: the word was never started (a text-only turn), so it waits bare and
    typed."""
    real, raised = runner._void_prompts, []

    def fails_once(proc, *args):
        if not raised:
            raised.append(1)
            raise RuntimeError("store hiccup")
        real(proc, *args)
    monkeypatch.setattr(runner, "_void_prompts", fails_once)
    cid = a_dying_turn(runner, fake, clock)
    runner.ask(cid, "written, then the end raised", clock.t)
    wait_until(lambda: raised and no_process(runner))
    assert row(runner, cid)["agent_last"] == "failed"
    held = what_is_held(runner, cid)
    assert (held["text"], held["typed"]) == ("written, then the end raised", True)


def test_a_typed_word_in_the_outbox_of_a_spawn_nobody_typed_the_daemon_stop_caught_stays_typed(runner, clock):
    """It never began, so the word wasn't told to the process: it keeps its mark, and starts as typed words do."""
    case = runner.store.case(note(runner, clock))
    with runner._lock:
        proc = runner._claim(case, "", typed=False)
        proc.outbox.append(("typed words", True))
    runner._hold_words(proc, False)
    held = what_is_held(runner, case["id"])
    assert (held["text"], held["typed"], state(runner, case["id"])) == ("typed words", True, "queued")
    assert case["id"] not in runner._procs


def test_typed_words_in_queued_take_no_slot(tmp_path, fake, clock, daemon, gate):
    """A typed word held in `closing`; a restart leaves it `queued`; the one slot is held by a turn nobody typed, on a prompt."""
    play(fake, closing_run(gate), [{"ask": BASH}], GOOD)
    runner = daemon.boot(max_running=1)
    cid = runner.ask(None, "go", clock.t)
    in_closing(runner, clock, cid)
    runner.ask(cid, "the held words", clock.t)
    runner = daemon.boot(max_running=1)
    assert state(runner, cid) == "queued" and json.loads(row(runner, cid)["agent_held"])["typed"] is True
    other = runner.cases.open_note("a note", now=clock.t, host="hub")
    with runner._lock:
        proc = runner._claim(runner.store.case(other), "", typed=False)
    runner._launch(proc, clock.t)
    asked(runner, other)
    for _ in range(5):
        clock.t += 1
        runner.tick(clock.t)
    assert runner._free_slots() <= 0 and state(runner, cid) != "queued"


def test_no_cap_on_turns_nobody_typed(runner, fake, clock, tmp_path):
    """No `max_running`, the default since 2026-11-07 (the user: "No cap"): five notes nobody typed for all start in one
    tick, past the old 3."""
    gate = tmp_path / "gate"
    play(fake, *[[{"wait_file": str(gate)}, {"result": "success", "text": "done"}]] * 5)
    notes = [stuck_note(runner, clock) for _ in range(5)]
    runner.tick(clock.t)
    wait_until(lambda: len(fake.spawns()) == 5)
    assert all(state(runner, c) == "running" for c in notes) and not runner.store.agent_cases(("queued",))
    gate.write_text("")
    for c in notes:
        settle(runner, clock, c)


def test_a_set_max_running_still_caps(tmp_path, fake, clock):
    """What is accepted stays accepted: a config that sets the key keeps its cap."""
    runner = make_runner(tmp_path, fake.path, clock, max_running=3)
    runner.cases.agent = runner
    gate = tmp_path / "gate"
    play(fake, *[[{"wait_file": str(gate)}, {"result": "success", "text": "done"}]] * 5)
    try:
        notes = [stuck_note(runner, clock) for _ in range(5)]
        runner.tick(clock.t)
        wait_until(lambda: len(fake.spawns()) == 3)
        assert sum(state(runner, c) == "running" for c in notes) == 3
        gate.write_text("")
        for c in notes:
            settle(runner, clock, c)
    finally:
        runner.close()
        runner.store.close()


# -- R31: what Claude Code says it started (`command_lifecycle`, state `started`) --------------------------------------
# The fake sends the frames as probed on 2.1.326 (2026-11-16), from a CLI whose init lists msg_lifecycle_v1. SILENT is
# the same CLI without it: no frame at all, so today's rules hold (the oldest word leaves at each init, all at a result,
# and after an init everything left may have been read).

SILENT = [c for c in fake_claude.CAPABILITIES if c != fake_claude.LIFECYCLE]
SAYS = None    # the probed capabilities: frames come
EITHER = pytest.mark.parametrize("caps", [SAYS, SILENT], ids=["says", "silent"])


def either(says, silent):
    """EITHER, for a test whose two variants end differently: each id names what its variant pins."""
    return pytest.mark.parametrize("caps", [SAYS, SILENT], ids=["says-" + says, "silent-" + silent])


def read_by_fake(fake, words, n=0):
    """The fake's stdin reader has the line: it is queued in Claude Code, and nothing started it."""
    wait_until(lambda: words in said(fake, n))


def held_now(runner, cid):
    held = row(runner, cid)["agent_held"]
    return (json.loads(held)["text"], json.loads(held)["typed"]) if held else None


@either("bare-and-typed", "behind-the-caution-untyped")
def test_a_crash_with_a_word_written_and_never_started(runner, fake, clock, gate, caps, marks):
    """Kill point: after the write. Claude Code read the word into its queue and never started it, so a crash leaves
    it bare and typed: the next start sends it typed, a look's included. A CLI that says nothing
    holds it behind the caution, untyped, as before."""
    play(fake, [{"text": "working"}, {"wait_file": str(gate)}, {"kill_self": 9}], GOOD, capabilities=caps)
    cid = runner.ask(None, "first", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    runner.ask(cid, "never started", clock.t)
    read_by_fake(fake, "never started")
    gate.write_text("")
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "failed" and len(fake.spawns()) == 1
    says = caps is SAYS
    assert held_now(runner, cid) == (("never started", True) if says else
                                     (agentrules.unproved_message("never started"), False))
    assert [t for t in texts(runner, cid, "agent") if "last words" in t] == [agentrules.kept_words_line(not says)]
    assert runner.look(cid, clock.t) is True
    wait_until(lambda: said(fake, 1))
    assert said(fake, 1) == ["never started" if says else agentrules.unproved_message("never started")]
    assert marks == [True, says]
    settle(runner, clock, cid)


@EITHER
def test_a_word_started_after_a_good_result_and_cut_before_its_init_starts_its_own_turn(runner, fake, clock, caps):
    """Kill point: after `started`, before `init`. The good result closed the last turn and nothing began a new one, so
    the word goes as itself, as before: Claude Code had not saved it (probed: SIGKILL there leaves it off disk)."""
    play(fake, GOOD + [{"kill_at": "started"}, {"wait_user": True}], GOOD, capabilities=caps)
    cid = runner.ask(None, "first", clock.t)
    wait_until(lambda: runner._procs[cid].result is not None)
    runner.ask(cid, "second", clock.t)
    wait_until(lambda: len(fake.spawns()) == 2 and said(fake, 1))
    assert said(fake, 1) == ["second"]
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok"


@EITHER
def test_a_word_whose_turn_began_is_not_held_after_a_crash(runner, fake, clock, caps):
    """Kill point: after `init`. The word began its turn, so it left the held list at that init, as before: what
    remains is the start window, a word lost when Claude Code is killed outright before it saved it."""
    play(fake, GOOD + [{"wait_user": True}, {"kill_self": 9}], capabilities=caps)
    cid = runner.ask(None, "first", clock.t)
    wait_until(lambda: runner._procs[cid].result is not None)
    runner.ask(cid, "second", clock.t)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "failed" and row(runner, cid)["agent_held"] is None
    assert len(fake.spawns()) == 1


@either("sent-again", "lost")
@pytest.mark.parametrize("how", ["restart", "hard kill"])
def test_the_daemons_end_with_a_word_queued_at_a_result(tmp_path, fake, clock, daemon, gate, caps, how, marks):
    """Kill point: at a `result` with a word still queued (r13, r14, r21 of the probe: the result doesn't cover it). The
    row's copy keeps it past the result, so it is sent again. After a restart it starts as itself, typed: the process's
    end saw the turn end well, so nothing is carried on. After a daemon killed outright no end ran, so the turn is
    carried on, with the word under the restart's note. A CLI that says nothing: the result cleared it, and it is
    lost, as before."""
    hold = tmp_path / "hold"
    play(fake, [{"text": "working"}, {"wait_file": str(gate)}] + GOOD + [{"wait_file": str(hold)}], GOOD,
         capabilities=caps)
    runner = daemon.boot()
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    runner.ask(cid, "queued at the result", clock.t)
    read_by_fake(fake, "queued at the result")
    proc = runner._procs[cid]
    gate.write_text("")
    wait_until(lambda: proc.result is not None)    # the row's copy is written before the result is handled
    says = caps is SAYS
    assert held_now(runner, cid) == (("queued at the result", True) if says else None)
    runner = daemon.crash() if how == "hard kill" else daemon.boot()
    if how == "restart":    # the end said the turn had ended well
        assert state(runner, cid) == ("queued" if says else "idle")
        assert "restarted: housekeepd restarted" not in texts(runner, cid, "agent")
        runner.tick(clock.t)
        if says:
            wait_until(lambda: said(fake, 1))
            assert said(fake, 1) == ["queued at the result"]
            assert marks == [True, True]
        else:
            assert len(fake.spawns()) == 1
    else:
        wait_until(lambda: said(fake, 1))
        assert said(fake, 1) == [agentrules.restart_message("queued at the result" if says else "")]
    settle(runner, clock, cid)


@either("goes-as-its-own-turn", "lost")
def test_a_word_queued_at_a_good_result_when_the_cli_dies_before_starting_it(runner, fake, clock, gate, caps):
    """Kill point: after that `result`, before the word's `started`. The result closed a turn and proves nothing of the
    word, so it starts a turn of its own. A CLI that says nothing: the result cleared it, and nothing goes."""
    play(fake, [{"text": "working"}, {"wait_file": str(gate)}] + GOOD + [{"kill_self": 9}], GOOD, capabilities=caps)
    cid = runner.ask(None, "go", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    runner.ask(cid, "queued at the result", clock.t)
    read_by_fake(fake, "queued at the result")
    gate.write_text("")
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and row(runner, cid)["agent_held"] is None
    assert said(fake, 1) == (["queued at the result"] if caps is SAYS else [])


def tool_until_done(tmp_path):
    return {"tool": "Bash", "input": {"command": "sleep 5"}, "until": str(tmp_path / "tool.done"), "seconds": 30,
            "output": "ok"}


def folding_turn(tmp_path, gate, *end):
    """A turn whose tool runs until `tool.done`; what was written meanwhile is folded in at its result (r07, r16), then
    it waits for `gate` and does `end`."""
    return [tool_until_done(tmp_path), {"wait_file": str(gate)}, *end]


def fold_in(runner, fake, tmp_path, cid, *words):
    """Writes `words` during the tool, lets the tool end, and waits until Claude Code started them all."""
    proc = runner._procs[cid]
    wait_until(lambda: proc.tools)
    for words_ in words:
        runner.ask(cid, words_, runner.clock())
        read_by_fake(fake, words_)
    (tmp_path / "tool.done").write_text("")
    wait_until(lambda: len(proc.began) == 1 + len(words))
    return proc


def test_folded_words_stay_held_until_the_result_that_covers_them(runner, fake, clock, tmp_path, gate):
    """`started` at a tool result, with no init: the words are the turn's now, and leave the held list only at its
    result, the one result that covers all three."""
    play(fake, folding_turn(tmp_path, gate, {"text": "both"}, *GOOD))
    cid = runner.ask(None, "go", clock.t)
    proc = fold_in(runner, fake, tmp_path, cid, "fold A", "fold B")
    assert [w for w, _ in proc.unseen] == ["fold A", "fold B"]
    assert held_now(runner, cid) == ("fold A\n\nfold B", True)    # the row's copy too
    gate.write_text("")
    wait_until(lambda: proc.result is not None)
    assert not proc.unseen
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and row(runner, cid)["agent_held"] is None
    assert len(fake.spawns()) == 1


@either("cautions-only-the-started", "cautions-all-of-it")
def test_a_crash_after_a_fold_and_a_word_written_later(runner, fake, clock, tmp_path, gate, caps):
    """After an init, a word folded into the cut turn may have been read: it goes behind the caution, untyped. A word
    written after the fold never started: it goes bare, typed. A CLI that says nothing: both behind the caution."""
    play(fake, folding_turn(tmp_path, gate, {"kill_self": 9}), capabilities=caps)
    cid = runner.ask(None, "go", clock.t)
    if caps is SAYS:
        fold_in(runner, fake, tmp_path, cid, "fold A")
    else:
        wait_until(lambda: runner._procs[cid].tools)
        runner.ask(cid, "fold A", clock.t)
        read_by_fake(fake, "fold A")
        (tmp_path / "tool.done").write_text("")
        wait_until(lambda: not runner._procs[cid].tools)    # the tool's result is read: the fold comes with it
    runner.ask(cid, "never started", clock.t)
    read_by_fake(fake, "never started")
    gate.write_text("")
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "failed"
    if caps is SAYS:
        assert held_now(runner, cid) == (agentrules.unproved_message("fold A") + "\n\nnever started", True)
    else:
        assert held_now(runner, cid) == (agentrules.unproved_message("fold A\n\nnever started"), False)
    assert [t for t in texts(runner, cid, "agent") if "last words" in t] == [agentrules.kept_words_line(True)]


def test_an_end_that_raised_cautions_only_what_the_cli_started(runner, fake, clock, tmp_path, gate, monkeypatch):
    """`_abandon`, the end of a process whose `_finish` raised, holds what `_finish` would."""
    real, raised = runner._void_prompts, []

    def fails_once(proc, *args):
        if not raised:
            raised.append(1)
            raise RuntimeError("store hiccup")
        real(proc, *args)
    monkeypatch.setattr(runner, "_void_prompts", fails_once)
    play(fake, folding_turn(tmp_path, gate, {"kill_self": 9}))
    cid = runner.ask(None, "go", clock.t)
    fold_in(runner, fake, tmp_path, cid, "fold A")
    runner.ask(cid, "never started", clock.t)
    read_by_fake(fake, "never started")
    gate.write_text("")
    wait_until(lambda: raised and no_process(runner))
    assert row(runner, cid)["agent_last"] == "failed"
    assert held_now(runner, cid) == (agentrules.unproved_message("fold A") + "\n\nnever started", True)


def test_a_stop_that_cuts_a_turn_holding_a_folded_word(runner, fake, clock, tmp_path, monkeypatch):
    """Kill point: an interrupt (the Stop). A word folded into a tool call is the cut turn's own (started, no result yet),
    so the Stop doesn't call it dropped; a word written after it, still queued in Claude Code, is cancelled and named.
    Nothing is held and nothing goes again. The answer lists only what still waits, a folded line in the cut turn not
    (p13 of the R57 probe; r26 of the R31 probe for lines still queued), and the stop line depends on it: the Stop names
    the words the answer lists (`_on_answer`, `_stop_process`), so an answer listing the folded word would put it in the
    line. The folded line's own frame is `cancelled`, just before the error result (p13), which housekeepd doesn't
    read."""
    play(fake, [tool_until_done(tmp_path), LONG_TOOL])
    waits_for_the_answer(runner, monkeypatch)
    cid = runner.ask(None, "go", clock.t)
    proc = fold_in(runner, fake, tmp_path, cid, "fold A")
    assert held_now(runner, cid) == ("fold A", True)    # started, and held until the turn's result
    wait_until(lambda: proc.tools)    # the second tool, which the Stop cuts
    runner.ask(cid, "still queued", clock.t)
    read_by_fake(fake, "still queued")
    runner.stop_turn(cid, "the user", clock.t)
    assert stop_lines(runner, cid) == ["stopped: the user; dropped what was waiting: still queued"]
    assert stop_requests(fake) == [{"subtype": "interrupt", "cancel_queued": True}]
    wait_until(lambda: exited(fake))
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "stopped" and row(runner, cid)["agent_held"] is None
    assert not ran(runner, cid) and len(fake.spawns()) == 1


@either("sent-at-once", "dropped")
def test_a_limits_end_with_a_word_the_cli_never_started(runner, fake, clock, gate, caps):
    """A refusal after init: the retry resumes the session, which has what Claude Code started, never what it didn't.
    That word goes now, as a word the process never got does (its outbox), and finds out. A CLI that says nothing: the
    word is taken for one in the session, and dropped, as before."""
    play(fake, [{"text": "working"}, {"rate_limit": {"status": "rejected", "resetsAt": clock.t + 3600}},
                {"wait_file": str(gate)}, {"exit": 1}], GOOD, capabilities=caps)
    cid = runner.ask(None, "first", clock.t)
    wait_until(lambda: "working" in texts(runner, cid, "claude"))
    runner.ask(cid, "word A", clock.t)
    read_by_fake(fake, "word A")
    gate.write_text("")
    if caps is SAYS:
        wait_until(lambda: len(fake.spawns()) == 2 and said(fake, 1))
        assert said(fake, 1) == ["word A"]
        settle(runner, clock, cid)
    else:
        settle(runner, clock, cid, "limited")
        assert len(fake.spawns()) == 1 and row(runner, cid)["agent_held"] is None


@either("takes-nothing", "takes-the-oldest")
def test_a_background_tasks_init_with_a_word_waiting(runner, fake, clock, tmp_path, gate, caps):
    """A background task's own turn (b02 of the R31 build had no word waiting; its frames: an init, a status, a text
    and a result, and no `started`) doesn't take the word waiting in Claude Code's queue, by the rule for a CLI that
    says `started`; the word's own turn does. A CLI that says nothing: the task's init takes the oldest word, as before.
    The script plays the task's turn ahead of the waiting word, which no probe showed: the real CLI started a line
    written between turns at once (p30 of the R57 probe) and one waiting at a result 4 ms after it (r21 of the R31
    probe, p23)."""
    task_done = tmp_path / "task.done"
    play(fake, [{"background": {"id": "b1"}}] + GOOD
         + [{"wait_file": str(task_done)}, {"task_end": "b1"}, {"task_turn": "task done"}, {"wait_file": str(gate)},
            {"wait_user": True}, {"text": "ran"}] + GOOD, capabilities=caps)
    cid = runner.ask(None, "go", clock.t)
    proc = runner._procs[cid]
    wait_until(lambda: proc.result is not None)
    runner.ask(cid, "a word", clock.t)
    read_by_fake(fake, "a word")
    task_done.write_text("")
    wait_until(lambda: proc.result is not None and proc.result.get("result") == "task done")
    assert [w for w, _ in proc.unseen] == (["a word"] if caps is SAYS else [])
    gate.write_text("")
    wait_until(lambda: "ran" in texts(runner, cid, "claude"))
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 1


def test_lifecycle_frames_that_name_no_line_of_ours_change_nothing(runner):
    """Only `started` and `queued` (the tests below) for a uuid in `stamps` count. Any other state, an unknown uuid, or
    a shape the frame doesn't promise is ignored, and the process keeps the rules of one that says nothing."""
    proc = agent_module._Process(1, "s", False, "first", True)
    first = proc.unseen[0]
    agent_module._stamp(proc, first)
    second = ("second", True)
    proc.unseen.append(second)
    stamp = agent_module._stamp(proc, second)
    for frame in [{"command_uuid": "00000000-0000-4000-8000-000000000000", "state": "started"},
                  {"command_uuid": stamp, "state": "completed"}, {"command_uuid": stamp, "state": "begun"},
                  {"command_uuid": stamp, "state": ["started"]}, {"command_uuid": [stamp], "state": "started"},
                  {"command_uuid": {stamp: 1}, "state": "started"}, {"state": "started"}, {"command_uuid": stamp},
                  {"command_uuid": None, "state": None}]:
        runner._on_event(proc, {"type": "command_lifecycle", **frame})
    assert not proc.began
    runner._on_event(proc, {"type": "system", "subtype": "init"})
    assert list(proc.unseen) == [second]    # the oldest left, as a CLI that says nothing has it
    runner._on_event(proc, {"type": "command_lifecycle", "command_uuid": stamp, "state": "started"})
    assert proc.began == {id(second)}


EMPTY_RESULT = {"type": "result", "subtype": "success", "is_error": False, "num_turns": 0, "result": ""}


def test_an_init_and_a_result_before_a_queued_lines_started_take_no_word(runner):
    """The order a `--resume` began with after a stop that left a background task running (R73 probe, 25 of 25): our
    line's `queued`, then the `init` and the empty result (`num_turns` 0) of a turn that began no line of ours, and only
    then the line's `started` and its own `init`. Neither of the first two takes a word: a CLI that says `queued` for
    our line says `started` before the `init` of the turn that line begins, and a result that ran no model turn answered
    none. From the `started` on it is the `started` rule: the line leaves at its own `init`, and a word written at the
    first `init`, queued and never started, stays."""
    proc = agent_module._Process(1, "s", True, "held words", True)
    note = proc.unseen[0]
    stamp = agent_module._stamp(proc, note)
    runner._on_event(proc, {"type": "command_lifecycle", "command_uuid": stamp, "state": "queued"})
    runner._on_event(proc, {"type": "system", "subtype": "init"})
    assert list(proc.unseen) == [note]
    told = ("told at start-up", True)    # written at that `init`, as `_flush` writes what waited for it
    proc.unseen.append(told)
    runner._on_event(proc, {"type": "command_lifecycle", "command_uuid": agent_module._stamp(proc, told),
                            "state": "queued"})
    runner._on_event(proc, EMPTY_RESULT)
    assert list(proc.unseen) == [note, told]
    runner._on_event(proc, {"type": "command_lifecycle", "command_uuid": stamp, "state": "started"})
    runner._on_event(proc, {"type": "system", "subtype": "init"})
    assert list(proc.unseen) == [told]


@pytest.mark.parametrize("queued", [False, True], ids=["says-nothing-of-ours", "says-queued"])
def test_until_a_started_an_init_takes_the_oldest_unless_a_line_is_queued_and_only_a_turns_result_takes_all(runner,
                                                                                                         queued):
    """A process that has said `started` for none of our lines. An `init` takes the oldest word, as a CLI that says
    nothing has it, but none once the CLI said `queued` for one of our lines (a `queued` for a uuid not ours says nothing
    of ours). A result that ran no model turn takes none; a result of a turn takes them all, the key left out counting as
    a turn, from a CLI that said `queued` too: one that never says `started` would otherwise keep every word and start
    the same word again after each good turn."""
    proc = agent_module._Process(1, "s", False, "first", True)
    first = proc.unseen[0]
    stamp = agent_module._stamp(proc, first)
    second = ("second", True)
    proc.unseen.append(second)
    agent_module._stamp(proc, second)
    runner._on_event(proc, {"type": "command_lifecycle", "state": "queued",
                            "command_uuid": stamp if queued else "00000000-0000-4000-8000-000000000000"})
    runner._on_event(proc, {"type": "system", "subtype": "init"})
    assert list(proc.unseen) == ([first, second] if queued else [second])
    runner._on_event(proc, EMPTY_RESULT)
    assert list(proc.unseen) == ([first, second] if queued else [second])
    runner._on_event(proc, {"type": "result", "subtype": "success", "is_error": False, "result": "done"})
    assert not proc.unseen and not proc.began


def test_a_cli_that_says_queued_and_never_started_runs_a_typed_word_once(runner, fake, clock, monkeypatch):
    """A Claude Code that says `queued` for our lines and never `started` (no log shows one: a stand-in for a CLI that
    renamed or dropped that state, made by not reading its `started` frames). Its `init` takes no word, and its good
    result takes them all, as from a CLI that says nothing: one spawn, the case `ok`. Had the `queued` put the reader on
    the `started` rule, the word would never leave, and the case would start it again after every good turn."""
    real = runner._on_event

    def no_started(proc, event):
        if not (event.get("type") == "command_lifecycle" and event.get("state") == "started"):
            real(proc, event)
    monkeypatch.setattr(runner, "_on_event", no_started)
    play(fake, GOOD, GOOD)
    cid = runner.ask(None, "go", clock.t)
    settle(runner, clock, cid)
    assert row(runner, cid)["agent_last"] == "ok" and len(fake.spawns()) == 1 and held_now(runner, cid) is None


def test_only_the_started_entry_leaves_though_an_equal_word_waits_before_it(runner):
    """By identity: the same words typed twice are two entries, and only the one Claude Code started leaves."""
    proc = agent_module._Process(1, "s", False, "", False)
    agent_module._stamp(proc, proc.unseen[0])
    proc.unseen.popleft()
    one, two = tuple(["yes", True]), tuple(["yes", True])    # built at run time: equal constants can be one object
    proc.unseen.extend([one, two])
    agent_module._stamp(proc, one)
    stamp = agent_module._stamp(proc, two)
    runner._on_event(proc, {"type": "command_lifecycle", "command_uuid": stamp, "state": "started"})
    runner._on_event(proc, {"type": "system", "subtype": "init"})
    assert len(proc.unseen) == 1 and proc.unseen[0] is one

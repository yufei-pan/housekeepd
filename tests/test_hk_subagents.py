"""The subagents hook and its records (hkcore/subagents.py, bin/hk-subagents), and the count the status sends per session
and per turn of housekeepd's agent (hkcore/sessions.py). The events are shaped as Claude Code 2.1.322 sends them (the
probe logs of 2026-11-11); the processes are a made-up /proc, and every folder is a temp one."""
import io
import json
import math
import os
from pathlib import Path
import runpy
import shutil
import stat
import subprocess
import sys
import time

import pytest

from hkcore import sessions, subagents
from hk_testlib import HK, HOSTS_TOML
from test_hk_sessions import proc_entry, record

S1 = "0a3e1f52-6c1d-4b8e-9f3a-2d4c5b6a7e81"    # session ids as Claude Code gives them
S2 = "7f2b9c40-1e3d-4a5b-8c6d-9e0f1a2b3c4d"
A1, A2, A3 = "a1d871092e4a7dad9", "aedd3826fe825d92d", "a5b71b4f2f66c91cb"    # agent ids, likewise
T1, T2, MAIN_SHELL = "b6aqzhbwo", "bqv6eoi6i", "bis5r0msn"    # background task ids, likewise
CLAUDE, SHELL, OTHER = 5000, 5001, 6000    # a session's process, the shell it runs a hook under, another session's


@pytest.fixture
def box(tmp_path):
    """A made-up machine: two Claude Code sessions (CLAUDE and OTHER, each with its record), a hook shell under each,
    and the records folder. `box.hook(event)` runs the hook as Claude Code would under CLAUDE (or `under`)."""
    claude, proc, root = tmp_path / "claude", tmp_path / "proc", tmp_path / "agents"
    proc_entry(proc, CLAUDE, start="777")
    proc_entry(proc, SHELL, ppid=CLAUDE, argv=("/bin/sh", "-c", "hk-subagents"), comm="sh")
    proc_entry(proc, OTHER, start="888")
    proc_entry(proc, OTHER + 1, ppid=OTHER, argv=("/bin/sh",), comm="sh")
    record(claude, CLAUDE, S1, procStart="777")
    record(claude, OTHER, S2, procStart="888")

    class Box:
        pass
    b = Box()
    b.claude, b.proc, b.root = claude, proc, root
    b.hook = lambda data, under=SHELL, now=None: subagents.hook(data, root, pid=under, proc=proc, claude=claude, now=now)
    b.names = lambda: sorted(os.listdir(root)) if os.path.isdir(root) else []
    b.count = lambda: subagents.counts(root)
    b.start = lambda agent, under=SHELL: b.hook(event("SubagentStart", agent_id=agent, agent_type="general-purpose"),
                                                under)
    b.stop = lambda agent, *listed, under=SHELL, session=S1, now=None: b.hook(
        event("SubagentStop", session, agent_id=agent, agent_type="general-purpose", stop_hook_active=False,
              last_assistant_message="done", background_tasks=running(*listed)), under, now)
    b.main_stop = lambda *listed, under=SHELL, now=None: b.hook(
        event("Stop", stop_hook_active=False, background_tasks=running(*listed), session_crons=[]), under, now)
    b.background = lambda agent, task, tool="Bash", under=SHELL, now=None, **response: b.hook(
        event("PostToolUse", agent_id=agent, agent_type="general-purpose", tool_name=tool,
              tool_input={"command": "make test", "run_in_background": True},
              tool_response={"stdout": "", "stderr": "", "interrupted": False, **response,
                             **({"backgroundTaskId": task} if tool == "Bash" else {"taskId": task})}), under, now)
    b.age = lambda name, by: os.utime(root / name, (time.time() - by, time.time() - by))
    return b


def event(name, session=S1, **more):
    return json.dumps({"hook_event_name": name, "session_id": session, "cwd": "/srv/x", "transcript_path": "/x.jsonl",
                       **more}).encode()


def running(*ids):
    """`background_tasks` as Claude Code lists them: an agent id is a subagent, anything else a shell."""
    return [{"id": i, "type": "subagent", "status": "running", "description": "x", "agent_type": "general-purpose"}
            if i.startswith("a") else {"id": i, "type": "shell", "status": "running", "description": "x", "command": "x"}
            for i in ids]


def rec(agent, pid=CLAUDE, start="777"):
    return "%d.%s.%s" % (pid, start, agent)


def test_a_start_records_the_agent_under_its_sessions_process_and_its_stop_removes_it(box):
    box.start(A1)
    box.start(A2)
    assert box.names() == [rec(A1), rec(A2)]
    assert stat.S_IMODE(os.stat(box.root).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(box.root / rec(A1)).st_mode) == 0o600
    assert os.path.getsize(box.root / rec(A1)) == 0    # nothing but its name
    assert box.count() == {(CLAUDE, "777"): 2}
    box.stop(A1, A1, A2)    # its own list still names it, as Claude Code's does: its stop removes it
    assert box.count() == {(CLAUDE, "777"): 1}
    box.stop(A1, A2)    # twice, or a stop with no start: nothing to do
    box.stop(A3, A2, A3)
    box.start(A3, under=OTHER + 1)    # another session's
    assert box.count() == {(CLAUDE, "777"): 1, (OTHER, "888"): 1}
    box.hook(event("SubagentStop", agent_id=A2))    # a Claude Code that sends no list: the stop alone
    assert box.count() == {(OTHER, "888"): 1}


def test_an_agent_waiting_on_its_own_background_command_still_counts_until_it_ends(box):
    """A builder starts its test suite in the background and ends its turn to wait: SubagentStop, while its task runs.
    Its own record goes with its turn, and its task's, which the session's list names while it runs, counts it; its
    resume and its last stop end that."""
    box.start(A1)
    box.background(A1, T1)
    assert box.names() == [rec(A1), rec(A1 + "." + T1)] and box.count() == {(CLAUDE, "777"): 1}    # one agent
    box.stop(A1, A1, T1)    # waiting: its turn ended, its own task runs
    assert box.names() == [rec(A1 + "." + T1)] and box.count() == {(CLAUDE, "777"): 1}
    box.age(rec(A1 + "." + T1), 60)
    box.main_stop(T1)    # the main's list: the agent is gone from it, its task isn't
    assert box.count() == {(CLAUDE, "777"): 1}
    box.start(A1)    # the task ended and woke it
    box.main_stop(A1)
    assert box.names() == [rec(A1)]    # the ended task's record goes, the agent at work stays
    box.stop(A1, A1)    # done
    assert box.names() == [] and box.count() == {}


def test_a_monitor_is_a_task_like_a_background_command_and_a_foreground_command_is_none(box):
    box.start(A1)
    box.background(A1, T1, tool="Monitor")
    box.hook(event("PostToolUse", agent_id=A1, tool_name="Bash", tool_input={"command": "ls"},
                   tool_response={"stdout": "x", "stderr": "", "interrupted": False}))    # in the foreground
    box.hook(event("PostToolUse", agent_id=A1, tool_name="Bash", tool_response={"backgroundTaskId": "../x"}))
    box.hook(event("PostToolUse", agent_id=A1, tool_name="Bash", tool_response="x"))
    box.hook(event("PostToolUse", agent_id=A1, tool_name="Read", tool_response={"backgroundTaskId": T2}))
    box.hook(event("PostToolUse", tool_name="Bash", tool_response={"backgroundTaskId": T2}))    # the main agent's own
    assert box.names() == [rec(A1), rec(A1 + "." + T1)]
    box.stop(A1, A1, T1)
    assert box.count() == {(CLAUDE, "777"): 1}


def test_a_monitor_that_ends_quietly_stops_counting_at_claude_codes_own_timeout_for_it(box):
    """A Monitor whose command ends with no output wakes no one and fires nothing: its PostToolUse said when it ends at
    the latest (`timeoutMs`), and past that its waiting agent no longer counts. A persistent one runs until TaskStop or
    the session's end: it counts while lists name it. An agent running a turn counts whatever its Monitor does."""
    now = time.time()
    box.start(A1)
    box.background(A1, T1, tool="Monitor", now=now, timeoutMs=60000, persistent=False)
    box.start(A2)
    box.background(A2, T2, tool="Monitor", now=now, timeoutMs=60000, persistent=True)
    assert rec("%s.%s.%d" % (A1, T1, math.ceil(now + 60))) in box.names() and rec(A2 + "." + T2) in box.names()
    assert subagents.counts(box.root, now + 3600) == {(CLAUDE, "777"): 2}    # both run a turn: both count
    box.stop(A1, A1, T1, A2, T2)
    box.stop(A2, A2, T1, T2)    # both wait on their Monitors
    assert subagents.counts(box.root, now + 59) == {(CLAUDE, "777"): 2}
    assert subagents.counts(box.root, now + 61) == {(CLAUDE, "777"): 1}    # A1's ended by then at the latest
    assert subagents.counts(box.root, now + 86400) == {(CLAUDE, "777"): 1}    # A2's persistent one runs on
    for bad in ({"timeoutMs": "60000"}, {"timeoutMs": -1}, {"timeoutMs": True}, {}):    # no usable bound: no deadline
        box.background(A3, T1, tool="Monitor", now=now, **bad)
        assert rec(A3 + "." + T1) in box.names()


def test_an_agent_that_ends_while_the_main_agents_command_runs_is_done(box):
    """The list is the session's: the main agent's shell in it keeps no agent, only an agent's own task keeps it."""
    box.start(A1)
    box.start(A2)
    box.background(A2, T2)
    box.stop(A1, MAIN_SHELL, A1, A2, T2)
    assert box.names() == [rec(A2), rec(A2 + "." + T2)]
    box.stop(A2, MAIN_SHELL, A2)    # its task ended before it did
    assert box.count() == {}


def test_the_main_agents_stop_drops_the_records_of_agents_that_ended_unseen(box):
    """An agent the main agent's list doesn't name, with no task of its own in it, ended unseen (a kill from the task
    list, a hook that failed)."""
    for agent in (A1, A2, A3):
        box.start(agent)
    box.start(A1, under=OTHER + 1)
    for name in (rec(A1), rec(A2), rec(A3), rec(A1, OTHER, "888")):
        box.age(name, 60)
    box.main_stop(A2, A3)    # A1 ended unseen; A2 and A3 run; the other session's are its own
    assert box.names() == sorted([rec(A2), rec(A3), rec(A1, OTHER, "888")])
    box.start(A1)
    box.age(rec(A3), 60)
    box.main_stop(A1, A2)
    assert box.names() == sorted([rec(A1), rec(A2), rec(A1, OTHER, "888")])


def test_a_subagents_stop_decides_only_its_own_agent_as_claude_p_lists_no_foreground_one(box):
    """`claude -p` (housekeepd's turns) runs the Agent tool in the foreground, and no list names a foreground agent: A's
    SubagentStop carries [] while B works on (measured: B then ran 28 s more). Only the main agent's Stop, which can't
    come while it waits on B, settles the others."""
    box.start(A1)
    box.start(A2)
    box.start(A3)
    box.background(A3, T1)
    for name in (rec(A1), rec(A2), rec(A3), rec(A3 + "." + T1)):
        box.age(name, 20)
    box.stop(A1)    # its list: []
    assert box.names() == sorted([rec(A2), rec(A3), rec(A3 + "." + T1)]) and box.count() == {(CLAUDE, "777"): 2}
    box.stop(A2)
    box.main_stop()
    assert box.names() == []


def test_a_record_written_in_the_last_ten_seconds_outlives_a_list_that_misses_it(box):
    """The list may have been made before the agent started (RECENT_S): 5 s old it stays, 11 s old it goes."""
    assert subagents.RECENT_S == 10
    box.start(A1)
    box.start(A2)
    box.background(A2, T2)
    now = time.time()
    for name in (rec(A1), rec(A2), rec(A2 + "." + T2)):
        os.utime(box.root / name, (now - 5, now - 5))
    box.main_stop(now=now)
    assert box.names() == [rec(A1), rec(A2), rec(A2 + "." + T2)]
    box.main_stop(now=now + 6)
    assert box.names() == []
    box.start(A3)
    box.stop(A3, A3, now=time.time())    # its own stop: no grace, however new
    assert box.names() == []


def test_a_record_a_list_once_named_goes_at_the_first_list_that_misses_it(box):
    """The grace is for an agent that may have started after the list was made; one a list named was there before it.
    So a kill from the task list just after the launching turn's Stop named the agent goes at the Stop of the main
    agent's notice of it, however new; a record no list named yet keeps its grace, and a resume makes it new again."""
    box.start(A1)
    box.start(A2)
    box.background(A2, T2)
    box.main_stop(A1, A2, T2)    # names all three, all new
    assert box.names() == [rec(A1), rec(A2), rec(A2 + "." + T2)]
    assert {(box.root / n).stat().st_mtime for n in box.names()} == {0}    # marked as named
    box.stop(A2, A1, A2, T2)    # A2 waits on its task
    box.start(A3)    # started after that list: no list has named it
    box.main_stop(T2, now=time.time() + 3)    # A1 was killed from the task list, 3 s on
    assert box.names() == sorted([rec(A2 + "." + T2), rec(A3)])
    box.start(A2)    # its task woke it
    box.main_stop(now=time.time() + 3)    # a list made before the resume: the resume is new, its ended task isn't
    assert box.names() == sorted([rec(A2), rec(A3)])


def test_a_resumed_agent_counts_again_and_its_start_makes_it_new(box):
    """Its own background command ended and woke it, or SendMessage resumed it: SubagentStart again, same id."""
    box.start(A1)
    box.stop(A1, A1)
    assert box.count() == {}
    box.start(A1)
    assert box.count() == {(CLAUDE, "777"): 1}
    box.age(rec(A1), 3600)
    box.start(A1)
    assert time.time() - (box.root / rec(A1)).stat().st_mtime < 60    # so a list made before it can't take it


def test_a_clear_keeps_the_count_the_session_id_changes_but_not_the_process(box):
    """After /clear the agent's SubagentStop carries the session's new id: the record is the process's, so it goes."""
    box.start(A1)
    box.stop(A1, A1, session=S2)
    assert box.names() == []


def test_task_stop_removes_the_agent_or_the_task_it_names(box):
    """TaskStop ends an agent with no SubagentStop: its PostToolUse names it. A task it stops goes too, and with it what
    kept a waiting agent."""
    box.start(A1)
    box.start(A2)
    box.background(A2, T2)
    box.start(A3)
    box.background(A3, T1)
    box.hook(event("PostToolUse", tool_name="TaskStop", tool_input={"task_id": A2}, tool_response={"task_id": A2}))
    box.hook(event("PostToolUse", tool_name="TaskStop", tool_input={"task_id": T1}))
    box.hook(event("PostToolUse", tool_name="TaskStop", tool_input={"task_id": "../" + A1}))
    box.hook(event("PostToolUse", tool_name="TaskStop", tool_input="x"))
    assert box.names() == [rec(A1), rec(A3)]


def test_an_agent_an_api_error_ends_goes_at_its_stop_failure(box):
    """A usage limit, a model that doesn't exist: StopFailure with the agent's id in place of SubagentStop, and the
    main agent's Stop that follows comes too soon after its start for the list to drop it (RECENT_S)."""
    box.start(A1)
    box.background(A1, T1)
    box.start(A2)
    box.hook(event("StopFailure", agent_id=A1, agent_type="general-purpose", error="rate_limit",
                   last_assistant_message="API Error"))
    assert box.names() == [rec(A2)]
    box.hook(event("StopFailure", error="model_not_found"))    # the main agent's: no list, nothing to go by
    assert box.names() == [rec(A2)]


def test_a_stop_without_a_list_says_nothing(box):
    box.start(A1)
    box.age(rec(A1), 60)
    box.hook(event("Stop", stop_hook_active=False))    # a Claude Code that sends no list: not "nothing runs"
    box.hook(event("Stop", background_tasks="x"))
    box.hook(event("StopFailure", error="rate_limit"))    # an API error ended the turn: no list either
    assert box.names() == [rec(A1)]


@pytest.mark.parametrize("status", ["running", "pending", "a word Claude Code adds later", None])
def test_every_listed_entry_keeps_its_record_whatever_its_status(box, status):
    """Claude Code 2.1.322 lists only running and pending tasks: a status it renames later must change nothing, never
    drop every record at every Stop."""
    box.start(A1)
    box.start(A2)
    box.background(A2, T2)
    for name in box.names():
        box.age(name, 60)
    box.hook(event("Stop", background_tasks=[{"id": A1, "type": "subagent", "status": status},
                                             {"id": A2, "type": "subagent", "status": status},
                                             {"id": T2, "type": "shell", "status": status}]))
    assert box.names() == [rec(A1), rec(A2), rec(A2 + "." + T2)]


def test_a_subagents_stop_without_a_usable_agent_id_decides_nothing(box):
    """It is never the main agent's Stop: its list mustn't settle the session's records."""
    box.start(A1)
    box.main_stop(A1)    # named: a list that misses it would drop it at once
    for agent_id in ("worker@team", "", None, 7):
        box.hook(event("SubagentStop", agent_id=agent_id, background_tasks=[]))
    assert box.names() == [rec(A1)]


@pytest.mark.parametrize("data", [
    b"", b"not json", b"[]", b'"x"', b"\xff\xfe", event("SubagentStart", agent_id="../x"),
    event("SubagentStart", agent_id="a/b"), event("SubagentStart", agent_id=""), event("SubagentStart", agent_id="a" * 108),
    event("SubagentStart", agent_id=7), event("SubagentStart"), event("Notification", agent_id=A1),
    event("PreToolUse", tool_name="TaskStop", tool_input={"task_id": A1}),
    event("PostToolUse", tool_name="Bash", agent_id="a.b", tool_response={"backgroundTaskId": T1}),
    event("SubagentStart", agent_id="x.y"),    # with a dot it would read as agent x's task y: no record at all
    event("PostToolUse", tool_name="Bash", agent_id=A1, tool_response={"backgroundTaskId": "x.y"})])
def test_what_the_hook_cannot_use_writes_no_record(box, data):
    box.hook(data)
    assert box.names() == []


def test_the_longest_ids_still_make_a_name_the_file_system_takes(tmp_path):
    """The ID cap's reason: the widest pid (pid_max's limit), start time (64 bits) and deadline (epoch seconds to 2286)
    with two ids of 107 make a name of NAME_MAX, 255."""
    name = "%d.%s.%s.%s.%d" % (4194304, "1" * 20, "a" * 107, "b" * 107, 9999999999)
    assert len(name) == 255 == os.pathconf(tmp_path, "PC_NAME_MAX")
    (tmp_path / name).touch()
    assert subagents.TASK.fullmatch(name) and not subagents.ID.fullmatch("a" * 108)


def test_the_folder_is_made_by_the_first_hook_under_a_session_and_by_nothing_else(box):
    """So it means a hook ran under a Claude Code session: a test run as root outside one, or an event the hook has no
    use for, leaves none, and the status still says the subagents aren't tracked."""
    assert box.count() is None    # no folder: not tracked, never "none"
    proc_entry(box.proc, 7000)    # no session above it
    box.main_stop(under=7000)
    box.start(A1, under=7000)
    box.hook(event("UserPromptSubmit", prompt="x"))    # under the session, but nothing to do
    assert not box.root.exists()
    box.main_stop()
    assert box.root.is_dir() and box.count() == {}
    shutil.rmtree(box.root)
    box.start(A1)
    assert box.count() == {(CLAUDE, "777"): 1}


def test_a_hook_under_no_session_writes_no_record(box):
    proc_entry(box.proc, 7000)    # no record of its own, and none above it
    proc_entry(box.proc, 7001, ppid=7000)
    box.start(A1, under=7001)
    box.start(A1, under=9999)    # no such process
    assert not box.root.exists()


def test_the_session_is_found_up_to_8_levels_above_the_hook_and_no_further(box):
    assert subagents.UP == 8
    chain = list(range(5100, 5110))    # 5100 the session, each next one a child of the one before
    for pid, parent in zip(chain, [1] + chain):
        proc_entry(box.proc, pid, ppid=parent)
    record(box.claude, 5100, "deep")
    box.start(A1, under=5109)    # 9 levels below
    assert box.names() == []
    box.start(A1, under=5108)    # 8 levels below
    assert box.names() == [rec(A1, 5100, "5000")]


def test_a_dead_sessions_record_whose_pid_the_hooks_shell_has_now_is_passed_over(box):
    """A record names its process by `procStart`, as the status reads it: one a dead session left, its pid the hook's
    shell's now, isn't the shell's, so the agent is the live session's above it, and the session counts it."""
    proc_entry(box.proc, SHELL, ppid=CLAUDE, start="900", argv=("/bin/sh", "-c", "hk-subagents"), comm="sh")
    record(box.claude, SHELL, "dead", procStart="12")
    box.start(A1)
    assert box.names() == [rec(A1)]
    part = sessions.status_part(box.claude, {}, set(), {}, proc=box.proc, agents=box.count())
    assert [(s["id"], s["agents"]) for s in part["sessions"]] == [(S1, 1), (S2, 0)]
    record(box.claude, SHELL, "a-session", procStart="900")    # a record of the shell's own: the shell is a session
    box.start(A2)
    assert box.names() == [rec(A1), rec(A2, SHELL, "900")]


def test_a_sessions_record_caught_mid_write_is_still_its_own(box):
    """Claude Code's own reader rereads a live pid's record that doesn't parse: passing it over would lose the event."""
    (box.claude / "sessions" / ("%d.json" % CLAUDE)).write_text('{"pid": %d, "sessionId": "0a3e' % CLAUDE)
    box.start(A1)
    assert box.names() == [rec(A1)]


def test_a_folder_that_cannot_be_written_is_no_error(box, tmp_path):
    (tmp_path / "file").write_text("not a folder")
    for root in (tmp_path / "file", tmp_path / "file" / "below"):
        subagents.hook(event("SubagentStart", agent_id=A1), root, pid=SHELL, proc=box.proc, claude=box.claude)
    assert subagents.counts(tmp_path / "file") is None and subagents.counts(tmp_path / "none") is None


def test_a_record_another_hook_removes_meanwhile_is_no_error(box, monkeypatch):
    """Two hooks at once (two agents stopping): a file listed, then unlinked by the other before this one looks. The
    listing is in a fixed order, the raced file in the middle, so the loop must go on past it."""
    for agent in (A1, A2, A3):
        box.start(agent)
        box.age(rec(agent), 60)
    real_stat, real_listdir = os.stat, os.listdir

    def raced(path, *a, **kw):
        if Path(path).name == rec(A2):
            os.unlink(path)
        return real_stat(path, *a, **kw)
    monkeypatch.setattr(os, "listdir", lambda path: [rec(A1), rec(A2), rec(A3)] if Path(path) == box.root
                        else real_listdir(path))
    monkeypatch.setattr(os, "stat", raced)
    box.main_stop()
    monkeypatch.undo()
    assert box.names() == []


def test_a_task_stop_racing_another_hook_still_drops_the_rest(box, monkeypatch):
    """Two hooks drop the same record: the other unlinked it after this one listed it. The loop goes on, and the
    agent's other records go."""
    box.start(A1)
    box.background(A1, T1)
    box.background(A1, T2)
    box.start(A2)
    real_listdir = os.listdir

    def listed_then_raced(path):
        names = sorted(real_listdir(path))
        if Path(path) == box.root:
            os.unlink(box.root / rec(A1))    # the other hook's unlink lands after this listing
        return names
    monkeypatch.setattr(os, "listdir", listed_then_raced)
    box.hook(event("PostToolUse", tool_name="TaskStop", tool_input={"task_id": A1}))
    monkeypatch.undo()
    assert box.names() == [rec(A2)]


def test_counts_count_each_agent_once_by_its_own_record_or_its_tasks_and_nothing_else(box):
    box.start(A1)
    box.start(A2)
    box.background(A2, T2)    # its record and its task's: one agent
    box.start(A1, under=OTHER + 1)
    for name in (rec(A3 + "." + T1), rec(A3 + "." + T2)):    # A3 waits on two tasks: one agent
        (box.root / name).write_text("")
    (box.root / rec("a9d2034098c43bac6." + T1 + ".100")).write_text("")    # a Monitor past its end: none
    for junk in ("notes.txt", rec(A3) + ".", rec(A3) + ".b.c", rec(A3) + ".b.1.2", "." + rec(A3), "%d.777." % CLAUDE,
                 "x.777.%s" % A3):
        (box.root / junk).write_text("x")
    assert subagents.counts(box.root) == {(CLAUDE, "777"): 3, (OTHER, "888"): 1}


def test_the_folder_is_roots_on_tmpfs():
    assert subagents.FOLDER == Path("/run/housekeepd-subagents")


# -- the command: whatever happens, no output and exit 0 -----------------------------------------------------------

def _run(command, data):
    return subprocess.run([sys.executable, str(command)], input=data, capture_output=True, timeout=60,
                          env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                               "CLAUDE_CONFIG_DIR": "/nonexistent/hk-tests-claude"})


def test_the_hook_command_prints_nothing_and_exits_0_whatever_it_gets():
    """As Claude Code runs it: whatever the input, no output, exit 0. Here it runs under no Claude Code session (its
    config folder is made up), so it finds none and makes no folder: a run of the suite as root leaves none. JSON nested deeper than Python's recursion limit makes the parser raise RecursionError, which
    hook() doesn't catch: the command's own catch is what keeps the session safe."""
    for data in (b"", b"not json", b"\xff", event("Stop", background_tasks=[]), event("SubagentStop", agent_id=A1),
                 event("SubagentStart", agent_id=A1), b"[" * 300000, b'{"a": ' * 300000):
        r = _run(HK / "bin" / "hk-subagents", data)
        assert (r.returncode, r.stdout, r.stderr) == (0, b"", b""), data[:40]


@pytest.mark.parametrize("module", [
    'raise RuntimeError("half installed")\n',
    'FOLDER = "/nonexistent"\n\ndef hook(data, root):\n    raise KeyError("a bug")\n',
    'import sys\nFOLDER = "/nonexistent"\n\ndef hook(data, root):\n    sys.exit(3)\n'])
def test_the_hook_command_exits_0_and_prints_nothing_when_its_code_fails(tmp_path, module):
    """The command beside an hkcore whose subagents module fails to import, or whose hook raises or exits: an install
    caught half done, a bug. It is still silent and exits 0, so Claude Code shows no hook error and blocks nothing."""
    (tmp_path / "bin").mkdir()
    shutil.copy(HK / "bin" / "hk-subagents", tmp_path / "bin" / "hk-subagents")
    (tmp_path / "hkcore").mkdir()
    (tmp_path / "hkcore" / "__init__.py").write_text("")
    (tmp_path / "hkcore" / "subagents.py").write_text(module)
    r = _run(tmp_path / "bin" / "hk-subagents", event("SubagentStart", agent_id=A1))
    assert (r.returncode, r.stdout, r.stderr) == (0, b"", b"")


def test_the_hook_command_makes_no_folder_under_no_session(box, monkeypatch):
    """The command's own wiring, run in this process as a root test run would, under a process with no session."""
    monkeypatch.setattr(subagents, "FOLDER", box.root)
    proc_entry(box.proc, 7000)
    monkeypatch.setattr(os, "getppid", lambda: 7000)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(box.claude))
    real = subagents.hook
    monkeypatch.setattr(subagents, "hook", lambda data, root: real(data, root, proc=box.proc))
    for data in (event("SubagentStart", agent_id=A1), event("Stop", background_tasks=[])):
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
        with pytest.raises(SystemExit) as done:
            runpy.run_path(str(HK / "bin" / "hk-subagents"), run_name="__main__")
        assert done.value.code == 0
    assert not box.root.exists()


def test_the_hook_command_writes_its_folder(box, monkeypatch):
    """The command's own wiring, run in this process: its folder and its parent pointed at the made-up machine."""
    monkeypatch.setattr(subagents, "FOLDER", box.root)
    monkeypatch.setattr(os, "getppid", lambda: SHELL)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(box.claude))
    real = subagents.hook
    monkeypatch.setattr(subagents, "hook", lambda data, root: real(data, root, proc=box.proc))
    for data in (event("SubagentStart", agent_id=A1), event("SubagentStart", agent_id=A2),
                 event("SubagentStop", agent_id=A1, background_tasks=running(A1, A2))):
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
        with pytest.raises(SystemExit) as done:
            runpy.run_path(str(HK / "bin" / "hk-subagents"), run_name="__main__")
        assert done.value.code == 0
    assert box.names() == [rec(A2)]


# -- in the status --------------------------------------------------------------------------------------------------

def test_each_open_session_has_its_processes_working_subagents_and_the_words_for_them(tmp_path):
    claude, proc, root = tmp_path / "claude", tmp_path / "proc", tmp_path / "agents"
    record(claude, 301, "three", sessionId=S1, status="idle", startedAt=1)
    record(claude, 302, "one", sessionId=S2, status="waiting", startedAt=2)
    record(claude, 303, "none", startedAt=3)
    for pid in (301, 302, 303):
        proc_entry(proc, pid)    # start time 5000, as the records say
    root.mkdir()
    for name in [rec(a, 301, "5000") for a in (A1, A2, A3)] + [rec(A1, 302, "5000"),
                                                                 rec(A1 + "." + T1, 302, "5000"),    # its task
                                                                 rec(A1, 303, "4999"),    # an earlier process, pid reused
                                                                 rec(A1, 304, "5000")]:    # a process no longer running
        (root / name).write_text("")
    part = sessions.status_part(claude, {}, set(), {}, proc=proc, agents=subagents.counts(root))
    assert [(s["name"], s["state"], s["agents"], s["agents_words"]) for s in part["sessions"]] == [
        ("three", "idle", 3, "3 agents"), ("one", "waiting", 1, "1 agent"), ("none", "idle", 0, "")]
    assert (part["agents"], part["agents_words"]) == (4, "4 subagents")    # the total, so hk adds nothing up
    (root / rec(A2, 301, "5000")).unlink()
    (root / rec(A1, 302, "5000")).unlink()
    part = sessions.status_part(claude, {}, set(), {}, proc=proc, agents=subagents.counts(root))
    assert [s["agents_words"] for s in part["sessions"]] == ["2 agents", "1 agent", ""] and part["agents_note"] == ""
    assert part["agents_words"] == "3 subagents"    # 302's agent waits on its task: it still counts
    for name in os.listdir(root):
        (root / name).unlink()
    part = sessions.status_part(claude, {}, set(), {}, proc=proc, agents=subagents.counts(root))
    assert [s["agents"] for s in part["sessions"]] == [0, 0, 0] and part["agents_note"] == ""    # a folder: 0, not null
    assert (part["agents"], part["agents_words"]) == (0, "")


def test_with_no_hook_run_since_boot_the_status_says_subagents_are_not_tracked_never_none(tmp_path):
    claude, proc = tmp_path / "claude", tmp_path / "proc"
    record(claude, 311, "mine")
    record(claude, 312, "turn", sessionId=S2, entrypoint="sdk-cli")
    for pid in (311, 312):
        proc_entry(proc, pid)
    untracked = subagents.counts(tmp_path / "agents")
    part = sessions.status_part(claude, {12: S2}, set(), {}, proc=proc, agents=untracked)
    assert part["agents_note"] == "subagents not tracked: no hook has recorded since boot"
    assert [(s["agents"], s["agents_words"]) for s in part["sessions"]] == [(None, "")]
    assert [(t["agents"], t["agents_words"]) for t in part["agent"]["turns"]] == [(None, "")]
    assert [p["text"] for p in part["agent"]["parts"]] == ["housekeepd's agent: 1 turn"]    # the note says it, once
    assert (part["agents"], part["agents_words"]) == (None, "")
    turns_only = sessions.status_part(tmp_path / "empty", {12: S2}, set(), {}, proc=proc, agents=untracked)
    assert turns_only["agents_note"] == part["agents_note"]
    nothing = sessions.status_part(tmp_path / "empty", {}, set(), {}, proc=proc, agents=untracked)
    assert nothing["agents_note"] == ""    # nothing listed: nothing would read as none


def test_a_turn_of_housekeepds_agent_has_the_subagents_of_its_own_process(tmp_path):
    """Its record (a `claude -p` run, matched by session id, which --resume keeps) names its process."""
    claude, proc, root = tmp_path / "claude", tmp_path / "proc", tmp_path / "agents"
    record(claude, 321, "mine", startedAt=1)
    record(claude, 322, "turn-a", sessionId=S1, entrypoint="sdk-cli")
    record(claude, 323, "turn-b", sessionId=S2, entrypoint="sdk-cli", procStart="5001")    # pid reused: not this one
    for pid in (321, 322, 323):
        proc_entry(proc, pid)
    root.mkdir()
    for name in (rec(A1, 321, "5000"), rec(A1, 322, "5000"), rec(A2, 322, "5000"), rec(A3, 323, "5000")):
        (root / name).write_text("")
    part = sessions.status_part(claude, {7: S1, 9: S2, 4: "not-started-yet"}, {9}, {7: "Disk"}, proc=proc,
                                agents=subagents.counts(root))
    assert [(s["name"], s["agents"]) for s in part["sessions"]] == [("mine", 1)]
    assert [(t["case"], t["agents"], t["agents_words"]) for t in part["agent"]["turns"]] == [
        (7, 2, "2 agents"), (9, None, "agents not tracked"), (4, None, "agents not tracked")]    # never a blank 0
    assert [(p["text"], p.get("state")) for p in part["agent"]["parts"]] == [
        ("housekeepd's agent: 3 turns", None), (" · ", None), ("2 subagents", None), (" · ", None),
        ("subagents of 2 turns not tracked", None), (" · ", None), ("1 waiting for you (case 9)", "waiting")]
    assert part["agents_words"] == "1 subagent"    # the user's sessions' total: the turns' are in `parts`
    (root / rec(A3, 323, "5000")).unlink()
    record(claude, 323, "turn-b", sessionId=S2, entrypoint="sdk-cli")    # its record is right now: 0 at work
    part = sessions.status_part(claude, {9: S2}, set(), {}, proc=proc, agents=subagents.counts(root))
    assert [(t["agents"], t["agents_words"]) for t in part["agent"]["turns"]] == [(0, "")]
    one = sessions.agent_item({7: S1}, set(), {}, {7: 1})
    assert [p["text"] for p in one["parts"]] == ["housekeepd's agent: 1 turn", " · ", "1 subagent"]


@pytest.mark.parametrize("order", [sorted, lambda names: sorted(names, reverse=True)], ids=["turn-first", "turn-last"])
def test_a_terminal_resume_of_a_running_turn_is_the_users_session_and_the_turn_keeps_its_count(tmp_path, monkeypatch,
                                                                                                order):
    """`claude --resume <id>` in a terminal of a turn that runs: two live processes on one session id. The turn's
    record is its `claude -p` one (`entrypoint` `sdk-cli`, as Claude Code 2.1.322 writes it) whichever the folder lists
    last, and the terminal's is the user's session, with its own count."""
    claude, proc, root = tmp_path / "claude", tmp_path / "proc", tmp_path / "agents"
    record(claude, 4201, "turn", sessionId="S-turn", entrypoint="sdk-cli")
    record(claude, 4300, "terminal", sessionId="S-turn")    # `cli`
    for pid in (4201, 4300):
        proc_entry(proc, pid)
    root.mkdir()
    for name in (rec(A1, 4201, "5000"), rec(A2, 4201, "5000"), rec(A3, 4201, "5000"), rec(A1, 4300, "5000")):
        (root / name).write_text("")
    agents = subagents.counts(root)
    listdir = os.listdir
    monkeypatch.setattr(sessions.os, "listdir", lambda path: order(listdir(path)))
    assert sessions.os.listdir(claude / "sessions") == order(["4201.json", "4300.json"])
    part = sessions.status_part(claude, {12: "S-turn"}, set(), {}, proc=proc, agents=agents)
    assert [(t["case"], t["agents"], t["agents_words"]) for t in part["agent"]["turns"]] == [(12, 3, "3 agents")]
    assert [(s["name"], s["agents"]) for s in part["sessions"]] == [("terminal", 1)]
    assert part["agents_words"] == "1 subagent"


def task(kind, id, call, description, **more):
    """A `task_started` as Claude Code 2.1.330 sent it (the R57 probe's logs, p11 and p12), less its `prompt`."""
    return {"event": {"type": "system", "subtype": "task_started", "task_id": id, "run_id": "0mwr0pt9o-6f0dfac2", "tool_use_id": call,
                      "description": description, "is_backgrounded": False, "task_type": kind, **more}}


def ended(id, call):
    """The frames of a subagent's end, in the order they came there."""
    more = {"task_id": id, "run_id": "0mwr0pt9o-6f0dfac2"}
    return [{"event": {"type": "system", "subtype": "task_updated", **more, "patch": {"status": "completed", "end_time": 1795302444196}}},
            {"event": {"type": "system", "subtype": "task_notification", **more, "tool_use_id": call, "status": "completed",
                       "output_file": "", "summary": "DONE", "usage": {"total_tokens": 23925, "tool_uses": 1, "duration_ms": 8253}}}]


def test_a_case_says_which_subagents_its_turn_has_at_work_until_they_end_or_the_turn_does(tmp_path):
    """A real Engine and AgentRunner over the fake claude, which sends the real CLI's frames of two subagents, one of them
    in the background, and of a Bash call of one's own; the hook runs as Claude Code runs it. Who is at work is the hook's
    word, so the case and the turn's chip never differ; the stream gives each its description. The background one is still
    there when the main turn has said its words; a turn that is over has none, whatever records it left."""
    from hkcore.config import AgentConfig, Config, load_hosts
    from hkcore.engine import Engine
    from hkcore.store import Store
    from hk_testlib import make_fake_claude, wait_until
    said, done = tmp_path / "said", tmp_path / "done"
    listed = {"task_id": A1, "run_id": "0mwr0pt9o-6f0dfac2", "task_type": "local_agent", "subagent_type": "general-purpose",
              "description": "Read the \u202eweb log\n"}
    changed = lambda *tasks: {"event": {"type": "system", "subtype": "background_tasks_changed", "tasks": list(tasks)}}
    fake = make_fake_claude(tmp_path / "fake", [[
        changed(listed),    # a background one's list comes just before its task_started
        task("local_agent", A1, "toolu_01A", listed["description"], is_backgrounded=True, spawn_depth=1, subagent_type="general-purpose"),
        task("local_agent", A2, "toolu_01B", "Check the DNS records", spawn_depth=1, subagent_type="general-purpose"),
        task("local_bash", T1, "toolu_01C", "Sleep for six seconds", owned_by_subagent=True, parent_task_id=A2),
        {"text": "Two are at it."}, {"wait_file": str(said)}, *ended(A2, "toolu_01B"), {"result": "success", "text": "I'll wait for the log."},
        {"wait_file": str(done)}, *ended(A1, "toolu_01A"), changed()]])
    config = Config(timezone="UTC", db=tmp_path / "db" / "h.sqlite", socket=tmp_path / "web.sock", cli_token=tmp_path / "cli.token",
                    tools_dirs=(tmp_path / "tools",), agent=AgentConfig(command=fake.path))
    config.db.parent.mkdir()
    (tmp_path / "tools").mkdir()
    store = Store(config.db)
    claude, proc, root = tmp_path / "claude", tmp_path / "proc", tmp_path / "agents"
    engine = Engine(store, config, load_hosts(HOSTS_TOML), {}, claude_dir=claude, proc_root=proc, agents_dir=root)
    try:
        cid = engine.agent.ask(None, "why is the site slow?", time.time())
        agent = lambda: engine.cases.detail(cid, time.time())["agent"]
        chip = lambda: engine.status(time.time())["claude"]["agent"]["turns"][0]["agents"]
        wait_until(lambda: any(ln["text"] == "Two are at it." for ln in store.lines(cid)), timeout=30)
        assert (agent()["helpers"], chip()) == ("", None)    # no record of the process yet: not known, and nothing made up
        turn = engine.agent.turn_sessions()[cid]
        proc_entry(proc, 702)
        proc_entry(proc, 703, ppid=702, argv=("/bin/sh", "-c", "hk-subagents"), comm="sh")
        record(claude, 702, "agent-de", status="busy", sessionId=turn, entrypoint="sdk-cli")
        hook = lambda name, **more: subagents.hook(event(name, turn, **more), root, pid=703, proc=proc, claude=claude)
        for agent_id in (A2, A1):
            hook("SubagentStart", agent_id=agent_id, agent_type="general-purpose")
        proc_entry(proc, 800)    # a session of the user's beside the turn, with a subagent of its own: none of the case's
        record(claude, 800, "other", status="busy", sessionId=S1)
        (root / rec(A3, 800, "5000")).write_text("")
        # in the order they began; the Bash call is no subagent; Claude's words are one line, with nothing drawn reversed
        assert (agent()["helpers"], chip()) == ("2 subagents at work: Read the \\u202eweb log · Check the DNS records", 2)
        (root / rec("a0000000000000000", 702, "5000")).write_text("")    # one the stream never named
        assert agent()["helpers"].startswith("3 subagents at work: Read the") and chip() == 3
        (root / rec("a0000000000000000", 702, "5000")).unlink()
        hook("SubagentStop", agent_id=A2, background_tasks=running(A1))
        said.write_text("")
        wait_until(lambda: agent()["live"] is None and not agent()["working"], timeout=30)    # the main turn's result is in
        assert (agent()["helpers"], chip()) == ("1 subagent at work: Read the \\u202eweb log", 1)
        hook("SubagentStop", agent_id=A1, background_tasks=[])
        assert (agent()["helpers"], chip()) == ("", 0)
        hook("SubagentStart", agent_id=A1, agent_type="general-purpose")    # resumed: its words are still known
        assert agent()["helpers"] == "1 subagent at work: Read the \\u202eweb log"
        done.write_text("")
        wait_until(lambda: engine.agent.tick(time.time()) or not engine.agent.turn_sessions(), timeout=30)    # tick ends its stdin
        assert agent()["helpers"] == "" and rec(A1, 702, "5000") in os.listdir(root)    # the turn is over: a record left says nothing
    finally:
        engine.agent.close()
        engine.close()
        store.close()


def test_the_engines_status_counts_from_the_folder_it_was_given(tmp_path):
    from hkcore.config import Config, load_hosts
    from hkcore.engine import Engine
    from hkcore.store import Store
    claude, proc, root = tmp_path / "claude", tmp_path / "proc", tmp_path / "agents"
    record(claude, 401, "busy", status="busy")
    proc_entry(proc, 401)
    config = Config(timezone="UTC", db=tmp_path / "h.sqlite", tools_dirs=(tmp_path / "tools",))
    (tmp_path / "tools").mkdir()
    store = Store(config.db)
    engine = Engine(store, config, load_hosts(HOSTS_TOML), {}, claude_dir=claude, proc_root=proc, agents_dir=root)
    try:
        part = engine.status(time.time())["claude"]
        assert part["agents_note"] and [s["agents"] for s in part["sessions"]] == [None]    # no folder yet
        root.mkdir()
        for agent in (A1, A2):
            (root / rec(agent, 401, "5000")).write_text("")
        part = engine.status(time.time())["claude"]
        assert [(s["name"], s["agents"], s["agents_words"]) for s in part["sessions"]] == [("busy", 2, "2 agents")]
        assert part["agents_note"] == ""
    finally:
        engine.close()
        store.close()

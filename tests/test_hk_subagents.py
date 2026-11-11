"""The subagents hook and its records (hkcore/subagents.py, bin/hk-subagents), and the count the status sends per session
(hkcore/sessions.py). The events are shaped as Claude Code 2.1.322 sends them; the processes are a made-up /proc, and
every folder is a temp one."""
import io
import json
import os
from pathlib import Path
import runpy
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
    b.start = lambda agent, under=SHELL: b.hook(event("SubagentStart", agent_id=agent, agent_type="general-purpose"),
                                                under)
    b.stop = lambda agent, under=SHELL, session=S1: b.hook(event("SubagentStop", session, agent_id=agent,
                                                                 agent_type="general-purpose", stop_hook_active=False,
                                                                 last_assistant_message="done"), under)
    return b


def event(name, session=S1, **more):
    return json.dumps({"hook_event_name": name, "session_id": session, "cwd": "/srv/x", "transcript_path": "/x.jsonl",
                       **more}).encode()


def rec(agent, pid=CLAUDE, start="777"):
    return "%d.%s.%s" % (pid, start, agent)


def test_a_start_records_the_agent_under_its_sessions_process_and_its_stop_removes_it(box):
    box.start(A1)
    box.start(A2)
    assert box.names() == [rec(A1), rec(A2)]
    assert stat.S_IMODE(os.stat(box.root).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(box.root / rec(A1)).st_mode) == 0o600
    assert os.path.getsize(box.root / rec(A1)) == 0    # nothing but its name
    assert subagents.counts(box.root) == {(CLAUDE, "777"): 2}
    box.stop(A1)
    assert subagents.counts(box.root) == {(CLAUDE, "777"): 1}
    box.stop(A1)    # twice, or a stop with no start: nothing to do
    box.stop(A3)
    box.start(A3, under=OTHER + 1)    # another session's
    assert subagents.counts(box.root) == {(CLAUDE, "777"): 1, (OTHER, "888"): 1}


def test_a_resumed_agent_counts_again(box):
    """Its own background command ended and woke it, or SendMessage resumed it: SubagentStart again, same id."""
    box.start(A1)
    box.stop(A1)    # it ended its turn to wait on its own background command: not working
    assert subagents.counts(box.root) == {}
    box.start(A1)
    assert subagents.counts(box.root) == {(CLAUDE, "777"): 1}


def test_a_clear_keeps_the_count_the_session_id_changes_but_not_the_process(box):
    """After /clear the agent's SubagentStop carries the session's new id: the record is the process's, so it goes."""
    box.start(A1)
    box.stop(A1, session=S2)
    assert box.names() == []


def test_a_start_over_a_record_that_stayed_makes_it_new_again(box):
    box.start(A1)
    os.utime(box.root / rec(A1), (1, 1))
    box.start(A1)
    assert time.time() - (box.root / rec(A1)).stat().st_mtime < 60    # so a Stop's list made before it can't take it


def test_task_stop_removes_the_agent_it_names(box):
    """TaskStop ends an agent with no SubagentStop: its PostToolUse names it."""
    box.start(A1)
    box.start(A2)
    box.hook(event("PostToolUse", tool_name="TaskStop", tool_input={"task_id": A2}, tool_response={"task_id": A2}))
    box.hook(event("PostToolUse", tool_name="TaskStop", tool_input={"task_id": "b1ejxb8s6"}))    # a shell's
    box.hook(event("PostToolUse", tool_name="Bash", tool_input={"task_id": A1}))    # not TaskStop
    box.hook(event("PostToolUse", tool_name="TaskStop", tool_input="x"))
    assert box.names() == [rec(A1)]


def test_a_stop_of_the_main_agent_drops_what_its_list_of_running_tasks_does_not_name(box):
    now = time.time()
    for agent in (A1, A2, A3):
        box.start(agent)
    box.start(A1, under=OTHER + 1)
    for name in (rec(A1), rec(A2), rec(A1, OTHER, "888")):
        os.utime(box.root / name, (now - 60, now - 60))    # A3 started just now
    tasks = [{"id": A2, "type": "subagent", "status": "running", "agent_type": "general-purpose", "description": "x"},
             {"id": "b1ejxb8s6", "type": "shell", "status": "running", "command": "x", "description": "x"}]
    box.hook(event("Stop", background_tasks=tasks, stop_hook_active=False), now=now)
    # A1 ended unseen (a kill from the task list); A2 runs; A3 may have started after the list was made; the other
    # session's are its own
    assert box.names() == sorted([rec(A2), rec(A3), rec(A1, OTHER, "888")])
    box.hook(event("Stop", background_tasks=[], stop_hook_active=False), now=now + subagents.RECENT_S + 1)
    assert box.names() == [rec(A1, OTHER, "888")]


def test_a_stop_says_nothing_without_its_list_and_a_subagents_stop_is_not_the_sessions(box):
    box.start(A1)
    os.utime(box.root / rec(A1), (1, 1))
    box.hook(event("Stop", stop_hook_active=False))    # a Claude Code that sends no list: not "nothing runs"
    box.hook(event("Stop", background_tasks="x"))
    box.hook(event("Stop", background_tasks=[], agent_id=A2))    # inside a subagent: its list isn't the session's
    assert box.names() == [rec(A1)]
    box.hook(event("Stop", background_tasks=[{"id": A1, "type": "subagent", "status": "completed"}]))
    assert box.names() == [rec(A1)]    # named in the list, whatever its status: its own stop removes it


@pytest.mark.parametrize("data", [
    b"", b"not json", b"[]", b'"x"', b"\xff\xfe", event("SubagentStart", agent_id="../x"),
    event("SubagentStart", agent_id="a/b"), event("SubagentStart", agent_id=""), event("SubagentStart", agent_id="a" * 65),
    event("SubagentStart", agent_id=7), event("SubagentStart"), event("Notification", agent_id=A1),
    event("PreToolUse", tool_name="TaskStop", tool_input={"task_id": A1})])
def test_what_the_hook_cannot_read_writes_nothing_and_raises_nothing(box, data):
    box.hook(data)
    assert not box.root.exists()


def test_a_hook_under_no_session_writes_nothing(box):
    proc_entry(box.proc, 7000)    # no record of its own, and none above it
    proc_entry(box.proc, 7001, ppid=7000)
    box.start(A1, under=7001)
    box.start(A1, under=9999)    # no such process
    chain = list(range(8000, 8000 + subagents.UP + 2))    # a session further up than UP levels
    for pid, parent in zip(chain, [1] + chain):
        proc_entry(box.proc, pid, ppid=parent)
    record(box.claude, chain[0], "deep")
    box.start(A1, under=chain[-1])
    assert not box.root.exists()
    box.start(A1, under=chain[subagents.UP])    # UP levels up: found
    assert box.names() == [rec(A1, chain[0], "5000")]


def test_a_folder_that_cannot_be_written_is_no_error(box, tmp_path):
    (tmp_path / "file").write_text("not a folder")
    for root in (tmp_path / "file", tmp_path / "file" / "below"):
        subagents.hook(event("SubagentStart", agent_id=A1), root, pid=SHELL, proc=box.proc, claude=box.claude)
    assert subagents.counts(tmp_path / "file") == {} and subagents.counts(tmp_path / "none") == {}


def test_counts_read_only_record_names(box):
    box.start(A1)
    box.start(A2)
    box.start(A1, under=OTHER + 1)
    for junk in ("notes.txt", rec(A3) + ".tmp", "." + rec(A3), "%d.777." % CLAUDE, "x.777.%s" % A3):
        (box.root / junk).write_text("x")
    assert subagents.counts(box.root) == {(CLAUDE, "777"): 2, (OTHER, "888"): 1}


def test_the_folder_is_the_users_own_on_tmpfs():
    assert subagents.folder(0) == Path("/run/housekeepd-subagents")
    assert subagents.folder(1000) == Path("/run/user/1000/housekeepd-subagents")
    assert subagents.folder() == subagents.folder(os.geteuid())


def test_the_hook_command_prints_nothing_and_exits_0_whatever_it_gets():
    """As Claude Code runs it: whatever the input, and under no Claude Code session (as here, so it writes nothing),
    no output, exit 0."""
    for data in (b"", b"not json", b"\xff", event("Stop", background_tasks=[]), event("SubagentStop", agent_id=A1),
                 event("SubagentStart", agent_id=A1)):
        r = subprocess.run([sys.executable, str(HK / "bin" / "hk-subagents")], input=data, capture_output=True,
                           timeout=60, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                            "CLAUDE_CONFIG_DIR": "/nonexistent/hk-tests-claude"})
        assert (r.returncode, r.stdout, r.stderr) == (0, b"", b""), data


def test_the_hook_command_writes_its_folder(box, monkeypatch):
    """The command's own wiring, run in this process: its folder and its parent pointed at the made-up machine."""
    monkeypatch.setattr(subagents, "folder", lambda uid=None: box.root)
    monkeypatch.setattr(os, "getppid", lambda: SHELL)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(box.claude))
    real = subagents.hook
    monkeypatch.setattr(subagents, "hook", lambda data, root: real(data, root, proc=box.proc))
    for data in (event("SubagentStart", agent_id=A1), event("SubagentStart", agent_id=A2),
                 event("SubagentStop", agent_id=A1)):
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
                                                                 rec(A1, 303, "4999"),    # an earlier process, pid reused
                                                                 rec(A1, 304, "5000")]:    # a process no longer running
        (root / name).write_text("")
    got = sessions.open_sessions(claude, proc=proc, agents=subagents.counts(root))["sessions"]
    assert [(s["name"], s["state"], s["agents"], s["agents_words"]) for s in got] == [
        ("three", "idle", 3, "3 agents"), ("one", "waiting", 1, "1 agent"), ("none", "idle", 0, "")]
    (root / rec(A2, 301, "5000")).unlink()
    got = sessions.status_part(claude, {}, set(), {}, proc=proc, agents=subagents.counts(root))["sessions"]
    assert [s["agents_words"] for s in got] == ["2 agents", "1 agent", ""]
    assert [s["agents"] for s in sessions.open_sessions(claude, proc=proc)["sessions"]] == [0, 0, 0]    # none given


def test_the_engines_status_counts_from_the_folder_it_was_given(tmp_path):
    from hkcore.config import Config, load_hosts
    from hkcore.engine import Engine
    from hkcore.store import Store
    claude, proc, root = tmp_path / "claude", tmp_path / "proc", tmp_path / "agents"
    record(claude, 401, "busy", status="busy")
    proc_entry(proc, 401)
    root.mkdir()
    for agent in (A1, A2):
        (root / rec(agent, 401, "5000")).write_text("")
    config = Config(timezone="UTC", db=tmp_path / "h.sqlite", tools_dirs=(tmp_path / "tools",))
    (tmp_path / "tools").mkdir()
    store = Store(config.db)
    engine = Engine(store, config, load_hosts(HOSTS_TOML), {}, claude_dir=claude, proc_root=proc, agents_dir=root)
    try:
        got = engine.status(time.time())["claude"]["sessions"]
        assert [(s["name"], s["agents"], s["agents_words"]) for s in got] == [("busy", 2, "2 agents")]
    finally:
        engine.close()
        store.close()

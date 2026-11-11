"""The Claude Code sessions in the status (hkcore/sessions.py): made-up records in a temp config folder, and a made-up
/proc beside them (one test uses the real one), shaped as Claude Code 2.1.322 writes them. No real session is read."""
import builtins
import io
import json
import os
from pathlib import Path
import subprocess
import time

import pytest

from hkcore import sessions
from hkcore.config import AgentConfig, Config, load_hosts
from hkcore.engine import Engine
from hkcore.store import Store
from hk_testlib import HOSTS_TOML, make_fake_claude, wait_until

T0 = 1_794_350_000_000    # ms, as startedAt is written
ZELLIJ = "https://hub.example/main"


def open_sessions(folder, **kw):
    """The user's part of the status's `claude` (sessions.status_part with no turns of housekeepd's agent)."""
    part = sessions.status_part(folder, {}, set(), {}, **kw)
    return {k: part[k] for k in ("folder", "error", "sessions", "unreadable")}


def proc_entry(proc, pid, ppid=1, start="5000", argv=("claude",), comm="claude", state="S"):
    """A made-up /proc/<pid>: `stat` with the state, parent and start time where the kernel puts them (fields 3, 4 and
    22, after a command name that may hold spaces and parentheses), and `cmdline`, NUL-separated and NUL-ended."""
    d = Path(proc) / str(pid)
    d.mkdir(parents=True, exist_ok=True)
    (d / "stat").write_text("%d (%s) %s %d %s %s 0 0 0\n" % (pid, comm, state, ppid, " ".join(["0"] * 17), start))
    (d / "cmdline").write_bytes(b"".join(a.encode() + b"\0" for a in argv))


def record(folder, at, sid, **fields):
    """<folder>/sessions/<at>.json with every field the real records carry, the ones a test names replaced."""
    rec = {"pid": at, "sessionId": sid, "cwd": "/srv/%s" % sid, "startedAt": T0 + at, "procStart": "5000",
           "version": "2.1.322", "peerProtocol": 1, "peerFeatures": ["notify_idle"], "kind": "interactive",
           "entrypoint": "cli", "pidDomain": "linux:0123:pid:[4026531836]", "asksForConvertedSkills": False,
           "messagingSocketPath": "/tmp/made-up/%d.sock" % at, "name": sid, "nameSource": "user",
           "nameSince": T0, "updatedAt": T0 + 9, "status": "idle", "statusUpdatedAt": T0 + 9}
    rec.update(fields)
    for k in [k for k, v in rec.items() if v is ...]:
        del rec[k]    # `field=...`: the record doesn't have it
    path = Path(folder) / "sessions" / ("%d.json" % at)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rec))
    return path


@pytest.fixture
def opened(monkeypatch):
    """Every path opened while the test runs, through os.open or open()."""
    seen = []
    real_os_open, real_open = os.open, io.open

    def os_open(path, *a, **kw):
        seen.append(str(path))
        return real_os_open(path, *a, **kw)

    def py_open(path, *a, **kw):
        seen.append(str(path))
        return real_open(path, *a, **kw)
    monkeypatch.setattr(os, "open", os_open)
    monkeypatch.setattr(builtins, "open", py_open)
    monkeypatch.setattr(io, "open", py_open)
    return seen


def test_only_open_interactive_sessions_show_in_start_order_and_no_key_file_is_opened(tmp_path, opened):
    claude, proc = tmp_path / "claude", tmp_path / "proc"
    record(claude, 101, "busy-one", status="busy", bridgeSessionId="session_01AbCdEfGhIjKlMnOpQrStUv",
           startedAt=T0 + 50)
    record(claude, 102, "waits", status="waiting", waitingFor="input needed", startedAt=T0 + 10)    # started first
    record(claude, 103, "dead")    # no /proc/103: the record outlived its process
    record(claude, 104, "reused", procStart="1234")    # /proc/104 is another process, started at 5000
    record(claude, 105, "bg", kind="bg")
    record(claude, 108, "print-run", entrypoint="sdk-cli")    # `claude -p`: kind interactive, but nothing to open
    record(claude, 109, "exited", status="busy")    # its process exited and waits to be reaped
    (claude / "sessions" / "106.json").write_text('{"pid": 106, "sessionId": "torn"')    # cut short
    (claude / "sessions" / "107.json").write_text("not json")    # its process is gone too: nothing to count
    for pid in (101, 102, 104, 105, 106, 108):
        proc_entry(proc, pid)
    proc_entry(proc, 109, state="Z")
    for pid in (101, 102):
        (claude / "sessions" / ("%d.key" % pid)).write_text("peer-token-never-read")
    opened.clear()    # what the test wrote: from here on, only what the reader opens
    part = open_sessions(claude, proc=proc)
    assert part["error"] == "" and part["unreadable"] == 1 and part["folder"] == str(claude)
    assert [s["name"] for s in part["sessions"]] == ["waits", "busy-one"]
    waits, busy = part["sessions"]
    assert (waits["state"], waits["words"], waits["link"]) == ("waiting", "waiting for you (input needed)", "")
    assert busy == {"id": "busy-one", "name": "busy-one", "folder": "/srv/busy-one", "state": "working",
                    "words": "working", "agents": None, "agents_words": "",    # no counts given: not tracked
                    "link": "https://claude.ai/code/session_01AbCdEfGhIjKlMnOpQrStUv", "shell": ""}
    assert opened and not any(p.endswith(".key") for p in opened)
    assert {Path(p).name for p in opened if "/sessions/" in p} == {"101.json", "102.json", "104.json", "105.json",
                                                                  "106.json", "108.json"}    # a gone pid's isn't read


def test_a_state_claude_code_adds_later_and_a_missing_one_are_shown_as_such(tmp_path):
    claude, proc = tmp_path / "claude", tmp_path / "proc"
    record(claude, 201, "new-word", status="compacting")
    record(claude, 202, "no-word", status=...)
    record(claude, 203, "odd-word", status=7)
    record(claude, 204, "shell-word", status="shell")    # Claude idle, a shell command running: Claude Code says working
    for pid in (201, 202, 203, 204):
        proc_entry(proc, pid)
    got = {s["name"]: (s["state"], s["words"]) for s in open_sessions(claude, proc=proc)["sessions"]}
    assert got == {"new-word": ("unknown", 'state "compacting"'), "no-word": ("unknown", "state unknown"),
                   "odd-word": ("unknown", "state unknown"), "shell-word": ("working", "working")}


def test_a_record_missing_what_open_needs_is_unreadable_and_one_without_a_name_uses_its_folder(tmp_path):
    claude, proc = tmp_path / "claude", tmp_path / "proc"
    record(claude, 301, "no-start", procStart=...)
    record(claude, 302, "no-kind", kind=...)
    record(claude, 303, "wrong-pid", pid=999)
    record(claude, 304, "bool-pid", pid=True)
    record(claude, 308, "int-start", procStart=5000)    # Claude Code writes a string, and reads only a string
    record(claude, 305, "nameless", name=..., cwd="/srv/web-app/")
    record(claude, 306, "blank", name="  ", cwd=...)
    (claude / "sessions" / "307.json").write_text("[1, 2]")
    for pid in range(301, 309):
        proc_entry(proc, pid)
    part = open_sessions(claude, proc=proc)
    assert part["unreadable"] == 6
    assert [(s["name"], s["folder"]) for s in part["sessions"]] == [("web-app", "/srv/web-app/"), ("blank", "")]


def test_a_broken_record_older_than_its_pids_process_is_a_dead_sessions(tmp_path):
    """A record a crash left half-written: once its pid is reused it is older than the process that has the pid now,
    so it is skipped; one written since that process started may be its own, and counts. Times as the kernel gives
    them: btime in /proc/stat, the start time in clock ticks after it."""
    claude, proc = tmp_path / "claude", tmp_path / "proc"
    boot = 1_794_000_000
    proc.mkdir()
    (proc / "stat").write_text("cpu  1 2 3 4\nintr 1 2 3\nbtime %d\nprocesses 9\n" % boot)
    start = 600 * sessions.HZ    # each process started 10 minutes after boot
    for pid, written in ((401, boot + 590), (402, boot + 610), (403, boot + 600.5)):
        path = claude / "sessions" / ("%d.json" % pid)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('{"pid": %d, "sessionId": "torn' % pid)
        os.utime(path, (written, written))
        proc_entry(proc, pid, start=str(start))
    assert open_sessions(claude, proc=proc)["unreadable"] == 2    # 402 and 403: written after their start
    (proc / "stat").write_text("cpu  1 2 3 4\n")    # no btime: can't tell, so it counts
    assert open_sessions(claude, proc=proc)["unreadable"] == 3


def test_a_record_removed_between_the_listing_and_the_read_is_skipped_not_unreadable(tmp_path, monkeypatch):
    """Claude Code removes its record as the session ends: one listed and gone by the read is a session that ended,
    never "a record that could not be read" (which would also stop "none open")."""
    claude, proc = tmp_path / "claude", tmp_path / "proc"
    (claude / "sessions").mkdir(parents=True)
    proc_entry(proc, 601)    # its process still there for a moment as it exits
    real = os.listdir
    monkeypatch.setattr(sessions.os, "listdir", lambda path: real(path) + ["601.json"])
    assert open_sessions(claude, proc=proc) == {"folder": str(claude), "error": "", "sessions": [],
                                                         "unreadable": 0}


@pytest.mark.parametrize("state", ["Z", "X", "x"])
def test_an_exited_process_not_yet_reaped_is_not_open(tmp_path, state):
    claude, proc = tmp_path / "claude", tmp_path / "proc"
    record(claude, 501, "exited", status="busy")
    proc_entry(proc, 501, state=state)
    assert open_sessions(claude, proc=proc)["sessions"] == []
    proc_entry(proc, 501, state="R")
    assert [s["name"] for s in open_sessions(claude, proc=proc)["sessions"]] == ["exited"]


def test_a_real_process_is_open_while_it_runs_and_not_after(tmp_path):
    """The real /proc, with a real child: its start time is what Claude Code writes as procStart."""
    claude = tmp_path / "claude"
    child = subprocess.Popen(["sleep", "60"])
    try:
        start = (Path("/proc") / str(child.pid) / "stat").read_text().rsplit(")", 1)[1].split()[19]
        record(claude, child.pid, "real-child", procStart=start)
        assert [s["name"] for s in open_sessions(claude)["sessions"]] == ["real-child"]
        record(claude, child.pid, "real-child", procStart=str(int(start) + 1))
        assert open_sessions(claude)["sessions"] == []    # another process with this pid
        record(claude, child.pid, "real-child", procStart=start)
    finally:
        child.kill()
        child.wait()
    assert open_sessions(claude)["sessions"] == []


@pytest.mark.parametrize("bridge", [None, ..., "", "session_", "session_01Ab-Cd", "session_01Ab/../x",
                                    "https://claude.ai/code/session_01Ab", "SESSION_01Ab", "session_01Ab\n", 12,
                                    ["session_01Ab"]])
def test_a_bridge_id_that_is_not_one_gives_no_link(tmp_path, bridge):
    claude, proc = tmp_path / "claude", tmp_path / "proc"
    record(claude, 401, "s", bridgeSessionId=bridge)
    proc_entry(proc, 401)
    (s,) = open_sessions(claude, proc=proc)["sessions"]
    assert s["link"] == ""


def test_a_session_in_a_zellij_pane_gets_its_shell_link(tmp_path):
    claude, proc = tmp_path / "claude", tmp_path / "proc"
    proc_entry(proc, 900, ppid=1, argv=("/opt/bin/zellij", "--server", "/run/zellij/contract_version_1/my work"),
               comm="zellij")
    proc_entry(proc, 901, ppid=900, argv=("/bin/bash",), comm="bash")
    proc_entry(proc, 501, ppid=901)    # claude, under bash, under the server
    proc_entry(proc, 502, ppid=1)    # started outside zellij
    proc_entry(proc, 910, ppid=1, argv=("/opt/bin/zellij", "attach", "work"), comm="zellij")    # a client, not a server
    proc_entry(proc, 503, ppid=910)
    proc_entry(proc, 504, ppid=905)    # its parent has gone
    for pid in (501, 502, 503, 504):
        record(claude, pid, "s%d" % pid)
    shells = {s["name"]: s["shell"] for s in open_sessions(claude, zellij_url=ZELLIJ, proc=proc)["sessions"]}
    assert shells == {"s501": "https://hub.example/my%20work", "s502": "", "s503": "", "s504": ""}
    none = open_sessions(claude, proc=proc)["sessions"]    # no zellij_url: no shell links
    assert [s["shell"] for s in none] == ["", "", "", ""]


@pytest.mark.parametrize("base, session, want", [
    ("https://hub.example/", "work", "https://hub.example/work"),
    ("https://hub.example", "work", "https://hub.example/work"),
    ("https://hub.example/main", "work", "https://hub.example/work"),
    ("https://hub.example/main?x=1#y", "work", "https://hub.example/work"),
    ("https://hub.example/zellij/main", "work", "https://hub.example/zellij/work"),    # a base_url prefix stays
    ("https://hub.example/zellij/", "a/b?c#d:e", "https://hub.example/zellij/a%2Fb%3Fc%23d%3Ae"),
    ("https://hub.example/zellij/", "..", ""),
    ("https://hub.example/zellij/", "", ""),
    ("", "work", ""),
])
def test_the_shell_link_replaces_the_last_path_part(base, session, want):
    assert sessions.shell_url(base, session) == want


def test_a_folder_that_cannot_be_read_says_why_and_never_no_sessions(tmp_path):
    missing = open_sessions(tmp_path / "nowhere", proc=tmp_path)
    assert missing["sessions"] == [] and missing["error"] == "can't read %s: No such file or directory" % (
        tmp_path / "nowhere" / "sessions")
    (tmp_path / "file" ).mkdir()
    (tmp_path / "file" / "sessions").write_text("a file, not a folder")
    assert "Not a directory" in open_sessions(tmp_path / "file", proc=tmp_path)["error"]
    empty = tmp_path / "empty"
    (empty / "sessions").mkdir(parents=True)
    assert open_sessions(empty, proc=tmp_path) == {"folder": str(empty), "error": "", "sessions": [],
                                                            "unreadable": 0}


def test_the_agents_turns_are_its_item_and_never_the_users_chips(tmp_path):
    claude, proc = tmp_path / "claude", tmp_path / "proc"
    record(claude, 601, "mine", startedAt=T0)
    record(claude, 602, "agent-turn", entrypoint="sdk-cli")    # a turn of housekeepd's agent: matched by sessionId
    for pid in (601, 602):
        proc_entry(proc, pid)
    part = sessions.status_part(claude, {12: "agent-turn"}, set(), {12: "Disk almost full"}, proc=proc)
    assert [s["name"] for s in part["sessions"]] == ["mine"]
    assert part["agent"] == {"state": "working", "parts": [{"text": "housekeepd's agent: 1 turn"}],
                             "turns": [{"case": 12, "title": "Disk almost full", "state": "working",
                                        "words": "working", "agents": None, "agents_words": ""}]}
    nothing = sessions.status_part(claude, {}, {7}, {}, proc=proc)    # no turn: no item, and a print run is no chip
    assert nothing["agent"] is None and [s["name"] for s in nothing["sessions"]] == ["mine"]
    waits = sessions.status_part(claude, {12: "agent-turn"}, {12, 99}, {}, proc=proc)["agent"]
    assert waits["state"] == "waiting" and waits["turns"] == [{"case": 12, "title": "", "state": "waiting",
                                                                "words": "waiting for you", "agents": None,
                                                                "agents_words": ""}]
    assert waits["parts"] == [{"text": "housekeepd's agent: 1 turn"}, {"text": " · "},
                              {"text": "1 waiting for you (case 12)", "state": "waiting"}]


def test_the_agent_has_one_entry_per_turn_in_start_order_and_names_the_waiting_ones():
    """The page's chips and hk's line come from here (RULES 10): one entry per turn in the order the runner started them,
    oldest first like the user's sessions, each with its case's title; a turn on a case that closed keeps whatever title
    it was given. hk's line names the waiting cases in case order."""
    turns = {303: "c", 188: "a", 225: "b", 223: "d", 189: "e"}    # as the runner claimed them
    titles = {188: "Disk almost full on hub", 189: "smbd failed", 223: "A closed case's title", 225: "",
              303: "Rotate the app's log"}    # 223 closed: the engine gives the store's title
    item = sessions.agent_item(turns, {223, 303, 999}, titles)    # 999: a prompt on no running turn
    assert [t["case"] for t in item["turns"]] == [303, 188, 225, 223, 189]
    assert [(t["title"], t["state"], t["words"]) for t in item["turns"]] == [
        ("Rotate the app's log", "waiting", "waiting for you"), ("Disk almost full on hub", "working", "working"),
        ("", "working", "working"), ("A closed case's title", "waiting", "waiting for you"),
        ("smbd failed", "working", "working")]
    assert item["state"] == "waiting"
    assert "".join(p["text"] for p in item["parts"]) == ("housekeepd's agent: 5 turns · 2 waiting for you "
                                                         "(cases 223, 303)")
    assert [p["text"] for p in item["parts"] if p.get("state") == "waiting"] == ["2 waiting for you (cases 223, 303)"]
    later = sessions.agent_item({**turns, 101: "f"}, set(), titles)    # a turn starts on an older case: it goes last,
    assert [t["case"] for t in later["turns"]] == [303, 188, 225, 223, 189, 101]    # so no chip moves down
    calm = sessions.agent_item({7: "x", 4: "y"}, set(), {})
    assert calm["state"] == "working" and calm["parts"] == [{"text": "housekeepd's agent: 2 turns"}]
    assert [(t["case"], t["title"]) for t in calm["turns"]] == [(7, ""), (4, "")]    # no title known: "", not a guess
    assert sessions.agent_item({}, {1}, {1: "x"}) is None


def test_config_dir_follows_the_daemons_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "cc"))
    assert sessions.config_dir() == tmp_path / "cc"
    monkeypatch.delenv("CLAUDE_CONFIG_DIR")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    assert sessions.config_dir() == tmp_path / "home" / ".claude"


def test_one_status_call_costs_a_few_milliseconds_on_a_hundred_records(tmp_path):
    """The figure in sessions.py's docstring, kept honest: 100 live records, each in a zellij pane two levels down. The
    bound is loose (a loaded host): what it catches is a read per poll growing out of all proportion."""
    claude, proc = tmp_path / "claude", tmp_path / "proc"
    proc_entry(proc, 2, ppid=1, argv=("/usr/bin/zellij", "--server", "/run/zellij/work"), comm="zellij")
    for i in range(100):
        proc_entry(proc, 1000 + i, ppid=3000 + i)
        proc_entry(proc, 3000 + i, ppid=2, argv=("bash",), comm="bash")
        record(claude, 1000 + i, "s%d" % i, status=("busy", "idle", "waiting")[i % 3],
               entrypoint="sdk-cli" if i < 5 else "cli")    # the first 5 are turns of housekeepd's agent
        (claude / "sessions" / ("%d.key" % (1000 + i))).write_text("never read")
    turns = {i: "s%d" % i for i in range(5)}
    best = min(_timed(lambda: sessions.status_part(claude, turns, {1}, {}, zellij_url=ZELLIJ, proc=proc))
               for _ in range(5))
    part = sessions.status_part(claude, turns, {1}, {}, zellij_url=ZELLIJ, proc=proc)
    assert len(part["sessions"]) == 95 and all(s["shell"].endswith("/work") for s in part["sessions"])
    # 100 ms of CPU: 12x the 8.2 ms median in sessions.py's docstring, and 6x the slowest of 128 calls run 64 at a time
    # on a host at load 230 (15.4 ms; 2026-11-11). A read per poll grown out of all proportion still fails it
    assert best < 0.1, best


def _timed(fn):
    """The CPU time `fn` takes in this thread (where status_part does all its work), not the wall clock: on a loaded
    host the wall clock counts the wait for a CPU too, which made 228 ms of a 10 ms call under a full -n 32 run."""
    t = time.thread_time()
    fn()
    return time.thread_time() - t


# -- in the status --------------------------------------------------------------------------------------------------

def test_the_status_lists_the_sessions_and_the_running_turn_as_the_agents(tmp_path):
    """A real Engine and AgentRunner over the fake claude: a turn waiting on a prompt is the agent's amber item, its
    record is never one of the user's sessions, and the subagents its process has working are the turn's."""
    fake = make_fake_claude(tmp_path / "fake", [[{"ask": {"tool": "Bash", "input": {"command": "uptime"},
                                                          "description": "from the test"}, "output": "ok"},
                                                 {"result": "success", "text": "done"}]])
    config = Config(timezone="UTC", db=tmp_path / "db" / "h.sqlite", socket=tmp_path / "web.sock",
                    cli_token=tmp_path / "cli.token", tools_dirs=(tmp_path / "tools",), zellij_url=ZELLIJ,
                    agent=AgentConfig(command=fake.path, typed_mode="auto"))
    config.db.parent.mkdir()
    (tmp_path / "tools").mkdir()
    store = Store(config.db)
    claude, proc, agents = tmp_path / "claude", tmp_path / "proc", tmp_path / "agents"
    engine = Engine(store, config, load_hosts(HOSTS_TOML), {}, claude_dir=claude, proc_root=proc, agents_dir=agents)
    try:
        agents.mkdir()
        for name in ("701.5000.a1d871092e4a7dad9", "702.5000.aedd3826fe825d92d", "702.5000.a5b71b4f2f66c91cb",
                     "702.5000.a5b71b4f2f66c91cb.b6aqzhbwo"):    # the user's session's; the turn's two and a task
            (agents / name).write_text("")
        proc_entry(proc, 701)
        record(claude, 701, "mine", status="busy", bridgeSessionId="session_01Mine")
        assert engine.status(time.time())["claude"]["agent"] is None
        cid = engine.agent.ask(None, "what is the uptime?", time.time())
        wait_until(lambda: store.open_prompts(cid), timeout=30)
        turn = engine.agent.turn_sessions()[cid]
        assert isinstance(turn, str) and turn
        proc_entry(proc, 702)
        record(claude, 702, "agent-de", status="waiting", sessionId=turn, entrypoint="sdk-cli")
        part = engine.status(time.time())["claude"]
        assert [s["name"] for s in part["sessions"]] == ["mine"] and part["unreadable"] == 0    # skipped, not broken
        assert part["sessions"][0]["link"] == "https://claude.ai/code/session_01Mine"
        title = store.case(cid)["title"]
        assert part["agent"]["state"] == "waiting" and part["agent"]["turns"] == [
            {"case": cid, "title": title, "state": "waiting", "words": "waiting for you", "agents": 2,
             "agents_words": "2 agents"}]
        assert part["sessions"][0]["agents_words"] == "1 agent" and part["agents_note"] == ""
        assert [p["text"] for p in part["agent"]["parts"]][:3] == ["housekeepd's agent: 1 turn", " · ", "2 subagents"]
        assert title and title in [c["title"] for c in engine.status(time.time())["open_cases"]]    # the list's own
        proc_entry(proc, 703)
        record(claude, 703, "terminal", sessionId=turn)    # the user's `claude --resume` of it: the same id, `cli`
        part = engine.status(time.time())["claude"]
        assert [s["name"] for s in part["sessions"]] == ["mine", "terminal"] and part["unreadable"] == 0
        assert [t["agents"] for t in part["agent"]["turns"]] == [2]    # still the turn's own process's
        assert part["folder"] == str(claude) and part["error"] == ""
        store.update_case(cid, closed=time.time(), close_reason="fixed")    # a fix can close it while a prompt waits
        status = engine.status(time.time())
        assert cid not in [c["id"] for c in status["open_cases"]]
        assert status["claude"]["agent"]["turns"] == [{"case": cid, "title": title, "state": "waiting",
                                                       "words": "waiting for you", "agents": 2,
                                                       "agents_words": "2 agents"}]    # still shown, the store's title
    finally:
        engine.agent.close()
        engine.close()
        store.close()


def test_a_turn_started_on_an_older_case_comes_last_in_the_status(tmp_path):
    """A real Engine and AgentRunner over the fake claude: the runner's start order reaches the status. A turn on a newer
    case starts first, then one on an older case: the older case's chip is added after it, not before it."""
    ask = [{"ask": {"tool": "Bash", "input": {"command": "uptime"}, "description": "from the test"}, "output": "ok"},
           {"result": "success", "text": "done"}]
    fake = make_fake_claude(tmp_path / "fake", [ask, ask])
    config = Config(timezone="UTC", db=tmp_path / "db" / "h.sqlite", socket=tmp_path / "web.sock",
                    cli_token=tmp_path / "cli.token", tools_dirs=(tmp_path / "tools",),
                    agent=AgentConfig(command=fake.path, typed_mode="auto"))
    config.db.parent.mkdir()
    (tmp_path / "tools").mkdir()
    store = Store(config.db)
    engine = Engine(store, config, load_hosts(HOSTS_TOML), {}, claude_dir=tmp_path / "claude", proc_root=tmp_path / "proc")
    try:
        older = engine.cases.open_ask("the older case", time.time())
        newer = engine.cases.open_ask("the newer case", time.time())
        assert older < newer
        for cid in (newer, older):
            engine.agent.ask(cid, "look at it", time.time())
            wait_until(lambda: store.open_prompts(cid), timeout=30)
        turns = engine.status(time.time())["claude"]["agent"]["turns"]
        assert [(t["case"], t["title"], t["state"]) for t in turns] == [
            (newer, "the newer case", "waiting"), (older, "the older case", "waiting")]
    finally:
        engine.agent.close()
        engine.close()
        store.close()


def test_an_engine_made_without_a_folder_reads_the_daemons_own(monkeypatch, tmp_path):
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "cc"))
    config = Config(timezone="UTC", db=tmp_path / "h.sqlite", tools_dirs=(tmp_path / "tools",))
    (tmp_path / "tools").mkdir()
    store = Store(config.db)
    engine = Engine(store, config, load_hosts(HOSTS_TOML), {})
    try:
        part = engine.status(time.time())["claude"]
        assert part["folder"] == str(tmp_path / "cc") and part["error"].startswith("can't read ")
    finally:
        engine.close()
        store.close()

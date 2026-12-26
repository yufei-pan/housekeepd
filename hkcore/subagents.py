"""The subagents each Claude Code process has at work: kept by a Claude Code hook (`bin/hk-subagents`, README "The
subagents hook") and counted into the status (sessions.py), for the user's sessions and housekeepd's own turns alike. A
session's record says nothing of its subagents, and a transcript can't tell a finished agent from a running one (both
end on a tool result), so only the hook knows.

What the hooks do, measured on Claude Code 2.1.322 (2026-11-11, throwaway sessions):
- `SubagentStart` fires when an agent starts, and again, same `agent_id`, each time it resumes: when its own background
  task ends and wakes it, or when SendMessage resumes it.
- `SubagentStop` fires when its turn ends, also when it ends its turn to wait on its own background command, as a
  builder waits on its test suite. It is still at work then: its Bash call's PostToolUse (`agent_id`, and
  `tool_response.backgroundTaskId`; a Monitor's: `taskId`) said the task is its own, and while that task runs the
  agent counts. Claude Code's own record says `shell` meanwhile (the chip: working). A Monitor that ends with no output
  wakes no one and fires nothing: its PostToolUse also gives `timeoutMs` and `persistent`, and one that isn't
  persistent ends by that time at the latest, so it counts no longer than that.
- Every `SubagentStop` and every `Stop` carries `background_tasks`: the session's background work in flight (each `id`,
  `type` "subagent", "shell", "monitor" and more, `status`), the stopping agent itself still among it: only running and
  pending tasks (the filter in Claude Code's own code; only running was seen), and never one in the foreground: in
  `claude -p` an agent the main agent waits on is in no list. So a SubagentStop decides only its own agent, and the main
  agent's Stop (which can't come while it waits on a foreground agent) the rest: a record its list doesn't name is of an
  agent or a task that ended unseen (a kill from the task list, a hook that failed), and goes. A record no list has
  named yet is kept if it was written in the last RECENT_S (the agent may have started after the list was made); one a
  list named goes at once. `StopFailure` carries no list.
- TaskStop ends an agent with no `SubagentStop`. Its PostToolUse names it (`tool_input.task_id`): the record goes then.
  An agent whose turn an API error ends (a usage limit, a model that doesn't exist) gets `StopFailure` with its
  `agent_id` in place of `SubagentStop`: the record goes then too. A kill from the task list fires nothing for the
  agent; the main agent's notice of it ends in a Stop, whose list no longer names it.
- Esc leaves the agents running (an interactive session runs every agent in the background). A session that ends
  ends its agents with no `SubagentStop`.
- `/clear` gives the session a new id in the same process; its agents keep running, and their `SubagentStop` carries
  the new id. So a record is keyed by the Claude Code process (its pid and start time), which the session's record
  names too, not by the session id: the count follows the process through a `/clear`, and a record left by a process
  that died is never read again (that pid is gone, or is another process's).

One empty file per agent running a turn, `<pid>.<start time>.<agent id>`, and one per background task an agent started,
`<pid>.<start time>.<agent id>.<task id>` (`.<deadline>` after it for a Monitor that isn't persistent: epoch seconds),
in one folder: an event creates or unlinks files, so nothing needs a lock. An agent counts while it has either: its own
goes at its SubagentStop, and a task's while it runs. The folder is on tmpfs under /run, since every session ends at a
reboot, and with them all a record names. The hook makes it at the first event it records, one under a Claude Code
session it has found above it: an event it has no use for makes none, so a hook may have run while there is no folder.
Until there is one the status says the subagents aren't tracked, never that there are none. The daemon runs as root and
lists root's sessions: the hook in those sessions runs as root too, so both use FOLDER."""
import json
import math
import os
from pathlib import Path
import re
import time

from hkcore.sessions import PROC, _read, _stat, config_dir

# an agent's or a task's id ("a" and 16 hex digits, "b" and 8 more in 2.1.322): anything else names no file. A record
# is the pid and start time (/proc/<pid>/stat field 22) of the session's process, then the agent, then for a task the
# task and, for a Monitor, when it ends at the latest: more dots, so the two never match each other's pattern. 107 is
# the most two ids can take of a name under NAME_MAX (255): the rest is at most 41, a pid of 7 digits (pid_max's limit,
# 4194304), a start time of 20 (a 64-bit count), a deadline of 10 (epoch seconds to 2286, as a Monitor's timeout_ms is
# at most 1 h) and 4 dots.
ID = re.compile(r"[A-Za-z0-9_-]{1,107}")
RECORD = re.compile(r"([0-9]+)\.([0-9]+)\.(%s)" % ID.pattern)
TASK = re.compile(r"([0-9]+)\.([0-9]+)\.(%s)\.(%s)(?:\.([0-9]+))?" % (ID.pattern, ID.pattern))
# The tools whose PostToolUse names a background task the agent running them started, and the field naming it.
# Measured with Bash's `run_in_background` and a Monitor (2026-11-11). Claude Code's own code also sets
# `backgroundTaskId` for a command moved to the background at its timeout, seen twice in the agent's transcripts
# (2026-11-05 to 11-14) in the tool result (the hook's copy of it not checked), or by the user: not seen.
STARTS = {"Bash": "backgroundTaskId", "Monitor": "taskId"}
# A record this new, that no list has named yet, is kept by a list that doesn't name it: the agent may have started
# after the list was made. The hook took 10 ms at load 20, and up to 0.97 s run 64 at once on 32 cores (320 runs,
# 2026-11-11): 10 s is 10x that. All it costs: an agent that ended unseen before any list named it, in its first 10 s,
# keeps its record until the next list.
RECENT_S = 10.0
# Claude Code runs a hook under a shell: the session's process is two levels up. 8 leaves room for wrappers (env, nice,
# timeout) and still stops long before init.
UP = 8
FOLDER = Path("/run/housekeepd-subagents")    # root's: the daemon and the sessions it lists run as root


def at_work(root, now=None):
    """{(pid, start time): the ids of the subagents that Claude Code process has at work}, from the records in `root`: an
    agent counts while it runs a turn (its own record) or waits on a task of its own that still runs (the task's, until
    its deadline when it has one). None when there is no folder: the hook has recorded nothing since the boot, so
    nothing is known. (The hook makes it, as root and 0700, so it is never there and unreadable.)"""
    now = time.time() if now is None else now
    try:
        names = os.listdir(root)
    except OSError:
        return None
    agents = {}
    for name in names:
        m = RECORD.fullmatch(name) or TASK.fullmatch(name)
        if m and not (m.re is TASK and m.group(5) and int(m.group(5)) <= now):
            agents.setdefault((int(m.group(1)), m.group(2)), set()).add(m.group(3))
    return agents


def counts(root, now=None):
    """`at_work`, with how many in place of which; None when nothing is known."""
    agents = at_work(root, now)
    return None if agents is None else {key: len(ids) for key, ids in agents.items()}


def session_process(pid, proc=PROC, claude=None):
    """(pid, start time) of the Claude Code session `pid` runs under: the nearest of it and its parents, at most UP
    levels up, whose session record in `claude`/sessions (config_dir) is its own; None when there is none."""
    sessions = Path(config_dir() if claude is None else claude) / "sessions"
    for _ in range(UP + 1):
        live = _stat(proc, pid)    # None for pid 0, init's parent
        if live is None:
            return None
        if _own_record(sessions / ("%d.json" % pid), live[1]):
            return pid, live[1]
        pid = live[0]
    return None


def _own_record(path, start):
    """True when `path` is the session record of the process started at `start`: its `procStart` says so, as
    sessions._open checks, so a dead session's record whose pid a parent of the hook has now is passed over. One that
    doesn't parse is taken as the live process's, caught mid-write (Claude Code's own reader rereads such a record of
    a live pid): passing it over loses the event, and a dead one's needs both a write cut short and its pid reused by a
    parent. False when there is no record."""
    try:
        record = json.loads(_read(path))
    except ValueError:
        return True
    except OSError:
        return False
    return isinstance(record, dict) and record.get("procStart") == start


def hook(data, root, *, pid=None, proc=PROC, claude=None, now=None):
    """One hook call, `data` the JSON Claude Code sent on stdin, `pid` the hook's parent (this process's, by default).
    Input it can't use and a folder it can't write are no error here; anything else raises, and the command
    (bin/hk-subagents) is what keeps a session safe: it catches everything, prints nothing and exits 0. The folder is
    made at the first event it records, once a Claude Code session is found above the hook (a test run as root outside
    a session leaves none)."""
    try:
        event = json.loads(data)
    except ValueError:
        return
    if not isinstance(event, dict):
        return
    name, agent, tool = event.get("hook_event_name"), event.get("agent_id"), event.get("tool_name")
    agent = agent if isinstance(agent, str) and ID.fullmatch(agent) else None
    now = time.time() if now is None else now
    tasks = event.get("background_tasks") if isinstance(event.get("background_tasks"), list) else None
    if name == "SubagentStart" and agent:
        what = agent
    elif name == "PostToolUse" and tool in STARTS and agent:    # a task of its own, in the background
        response = event.get("tool_response") if isinstance(event.get("tool_response"), dict) else {}
        task, bound = response.get(STARTS[tool]), response.get("timeoutMs")
        if not (isinstance(task, str) and ID.fullmatch(task)):
            return    # in the foreground
        what = agent + "." + task
        # No persistent Monitor reaches here in 2.1.322: its code makes each one non-persistent, timeout at most 30 min
        # (10 in a `claude -p` with no stream input), while its remote flag `tengu_breezy_crescent` is on (its default,
        # and as served on 2026-11-11; the public build reads no local override of it)
        if tool == "Monitor" and response.get("persistent") is not True and type(bound) in (int, float) and bound > 0:
            what += ".%d" % math.ceil(now + bound / 1000)    # Claude Code's own end for it, at the latest
    elif name == "PostToolUse" and tool == "TaskStop":
        what = event["tool_input"].get("task_id") if isinstance(event.get("tool_input"), dict) else None
        if not (isinstance(what, str) and ID.fullmatch(what)):
            return
    elif name == "Stop" and tasks is not None or name == "SubagentStop" and agent or name == "StopFailure" and agent:
        what = None    # a SubagentStop with no usable agent id decides nothing: it is never the main agent's Stop
    else:
        return
    try:
        owner = session_process(os.getppid() if pid is None else pid, proc, claude)
        if owner is None:
            return
        os.makedirs(root, mode=0o700, exist_ok=True)    # "not tracked" ends with the first event recorded
        prefix = "%d.%s." % owner
        if name == "SubagentStart" or name == "PostToolUse" and tool != "TaskStop":
            Path(root, prefix + what).touch(mode=0o600)    # new again on a resume, for a list's RECENT_S
        elif name == "PostToolUse":
            _drop(root, prefix, what)
        elif tasks is not None and name != "StopFailure":
            _settle(root, prefix, tasks, agent if name == "SubagentStop" else None, now)
        else:    # the agent's turn ended, with no list: a Claude Code that sends none, or an API error
            _drop(root, prefix, agent)
    except OSError:
        pass    # a folder that can't be written: the session shows no subagents, as with no hook


def _drop(root, prefix, what):
    """The process's records naming `what`, an agent (its own and its tasks') or a task."""
    for name in os.listdir(root):
        if name.startswith(prefix) and what in name[len(prefix):].split("."):
            Path(root, name).unlink(missing_ok=True)


def _settle(root, prefix, tasks, stopping, now):
    """A list of what the session has in flight. At the main agent's Stop (`stopping` None), of the process's records an
    agent's stays while the list names it, a task's while the list names its task, and each it keeps is marked as named
    (its time set to 0); the rest go, but for those written in the last RECENT_S that no list has named yet: the list
    may have been made before they were. So a record a list once named goes at the first list that misses it, and a
    resume's touch makes it new again. At an agent's SubagentStop (`stopping` its id) only its own records are decided
    (in `claude -p` its list names no foreground agent, and a sibling may be one, still at work): its own goes, its
    turn having ended, and its tasks' stay while the list names them, so it counts while it waits on them. A task of
    its own that the list doesn't name ended before it stopped: it goes too."""
    running = {t.get("id") for t in tasks}
    names = [n for n in os.listdir(root)
             if n.startswith(prefix) and stopping in (None, n[len(prefix):].split(".")[0])]
    for name in names:
        task, agent = TASK.fullmatch(name), RECORD.fullmatch(name)
        if task:
            keep = task.group(4) in running
        elif agent:
            keep = agent.group(3) in running and agent.group(3) != stopping
        else:
            continue
        path = Path(root, name)
        try:
            if keep:
                os.utime(path, (0, 0))    # named: it was there before this list, so the next that misses it is right
            elif stopping or os.stat(path).st_mtime < now - RECENT_S:
                os.unlink(path)
        except FileNotFoundError:
            pass    # unlinked by another hook since the listdir

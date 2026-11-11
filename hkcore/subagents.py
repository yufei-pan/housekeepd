"""The subagents each Claude Code session has working: kept by a Claude Code hook (`bin/hk-subagents`, README "The
subagents hook") and counted into the status (sessions.py). A session's record says nothing of its subagents, and a
transcript can't tell a finished agent from a running one (both end on a tool result), so only the hook knows.

What the hooks do, measured on Claude Code 2.1.322 (2026-11-11, throwaway interactive sessions unless said):
- `SubagentStart` fires when an agent starts, and again, same `agent_id`, each time it resumes: when its own background
  command ends and wakes it, or when SendMessage resumes it.
- `SubagentStop` fires when its turn ends, also when it ends its turn to wait on its own background command: until that
  wakes it, it isn't working and isn't counted. A fork is an agent like any other (`agent_type` "fork", in `-p`).
- TaskStop ends an agent with no `SubagentStop`. Its PostToolUse names the agent (`tool_input.task_id`): the record
  goes then.
- Esc leaves the agents running (an interactive session runs every agent in the background). A session that ends
  ends its agents with no `SubagentStop`.
- `/clear` gives the session a new id in the same process; its agents keep running, and their `SubagentStop` carries
  the new id. So a record is keyed by the Claude Code process (its pid and start time), which the session's record
  names too, not by the session id: the count follows the process through a `/clear`, and a record left by a process
  that died is never read again (that pid is gone, or is another process's).
- Every `Stop` of the main agent carries `background_tasks`, what still runs (each `id`, `type` "subagent" or "shell",
  `status`): a record not among them is of an agent that ended unseen (a kill from the task list, a hook that failed),
  and goes, unless it was written in the last RECENT_S (an agent that started after that list was made).

One empty file per agent, `<pid>.<start time>.<agent id>`, in one folder: a start creates it, a stop unlinks it, so
nothing needs a lock. The folder is on tmpfs under /run, since every session ends at a reboot, and with them all a
record names. The hook and the daemon run as the same user (the sessions listed are the daemon's user's), so both find
the folder from that user alone (`folder`)."""
import json
import os
from pathlib import Path
import re
import time

from hkcore.sessions import PROC, _stat, config_dir

# an agent id ("a" and 16 hex digits in 2.1.322): anything else names no file; a record is the pid and start time
# (/proc/<pid>/stat field 22) of the session's process, then the agent
AGENT = re.compile(r"[A-Za-z0-9_-]{1,64}")
RECORD = re.compile(r"([0-9]+)\.([0-9]+)\.(%s)" % AGENT.pattern)
# A record this new is kept by a Stop whose list doesn't name it: the agent may have started after the list was made.
# The hook took 10 ms at load 20, and up to 0.97 s run 64 at once on 32 cores (320 runs, 2026-11-11): 10 s is 10x that.
# All it costs: an agent that started in those 10 s and ended unseen keeps its record until the next Stop.
RECENT_S = 10.0
# Claude Code runs a hook under a shell: the session's process is two levels up. 8 leaves room for wrappers (env, nice,
# timeout) and still stops long before init.
UP = 8


def folder(uid=None):
    """Where the records are, for the user `uid` (this process's): /run/housekeepd-subagents for root, else
    /run/user/<uid>/housekeepd-subagents (logind's tmpfs for a user; it exists while the user has a session or
    lingers)."""
    uid = os.geteuid() if uid is None else uid
    return Path("/run/housekeepd-subagents") if uid == 0 else Path("/run/user/%d/housekeepd-subagents" % uid)


def counts(root):
    """{(pid, start time): how many subagents that Claude Code process has working}, from the records in `root`; {}
    when there is no folder (no hook has run since the boot)."""
    out = {}
    try:
        names = os.listdir(root)
    except OSError:
        return out
    for name in names:
        m = RECORD.fullmatch(name)
        if m:
            key = (int(m.group(1)), m.group(2))
            out[key] = out.get(key, 0) + 1
    return out


def session_process(pid, proc=PROC, claude=None):
    """(pid, start time) of the Claude Code session `pid` runs under: the nearest of it and its parents, at most UP
    levels up, that has a session record in `claude`/sessions (config_dir); None when there is none."""
    sessions = Path(config_dir() if claude is None else claude) / "sessions"
    for _ in range(UP + 1):
        live = _stat(proc, pid)
        if live is None:
            return None
        if os.path.isfile(sessions / ("%d.json" % pid)):
            return pid, live[1]
        if live[0] <= 1:
            return None
        pid = live[0]
    return None


def hook(data, root, *, pid=None, proc=PROC, claude=None, now=None):
    """One hook call, `data` the JSON Claude Code sent on stdin, `pid` the hook's parent (this process's, by default).
    Whatever it holds, nothing is raised and nothing is printed: the hook can never stop or change a session."""
    try:
        event = json.loads(data)
    except ValueError:
        return
    if not isinstance(event, dict):
        return
    name = event.get("hook_event_name")
    if name in ("SubagentStart", "SubagentStop"):
        agent = event.get("agent_id")
    elif name == "PostToolUse" and event.get("tool_name") == "TaskStop":
        agent = event["tool_input"].get("task_id") if isinstance(event.get("tool_input"), dict) else None
    # the main agent's: a hook inside a subagent carries `agent_id`, and only the main agent's list is the session's
    elif name == "Stop" and isinstance(event.get("background_tasks"), list) and event.get("agent_id") is None:
        agent = ""
    else:
        return
    if name != "Stop" and not (isinstance(agent, str) and AGENT.fullmatch(agent)):
        return
    try:
        owner = session_process(os.getppid() if pid is None else pid, proc, claude)
        if owner is None:
            return
        prefix = "%d.%s." % owner
        if name == "SubagentStart":
            os.makedirs(root, mode=0o700, exist_ok=True)
            fd = os.open(Path(root) / (prefix + agent), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                os.utime(fd)    # a resume of an agent whose record stayed: new again, for a Stop's RECENT_S
            finally:
                os.close(fd)
        elif name == "Stop":
            _settle(root, prefix, event["background_tasks"], time.time() if now is None else now)
        else:
            _unlink(Path(root) / (prefix + agent))
    except OSError:
        pass    # a folder that can't be written: the session shows no subagents, as with no hook


def _unlink(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def _settle(root, prefix, tasks, now):
    """A main agent's Stop: the process's records of agents its list of what runs doesn't name go, all but those
    written in the last RECENT_S. Every id in the list keeps its record, whatever its type or status."""
    running = {t["id"] for t in tasks if isinstance(t, dict) and isinstance(t.get("id"), str)}
    try:
        names = os.listdir(root)
    except FileNotFoundError:
        return
    for name in names:
        if not name.startswith(prefix) or name[len(prefix):] in running or not RECORD.fullmatch(name):
            continue
        path = Path(root) / name
        try:
            if os.stat(path, follow_symlinks=False).st_mtime < now - RECENT_S:
                _unlink(path)
        except FileNotFoundError:
            pass

"""The Claude Code sessions open on this machine: the strip at the top of the page and hk's line under the verdict
(README, Claude Code). `status_part` is the status's `claude`, computed on every /api/status call, so it is as fresh as
the poll that shows it.

Each Claude Code process writes <config dir>/sessions/<pid>.json while it runs (checked on Claude Code 2.1.322): its
`pid`, `sessionId`, `cwd`, `startedAt` (ms), `procStart` (field 22 of /proc/<pid>/stat), `kind` (`interactive`,
`background`), `name`, `status` (`busy`, `idle`, `waiting`), `waitingFor` and `bridgeSessionId` (the Remote Control id,
null or absent with Remote Control off). A record outlives its process, so a session is open only while /proc/<pid>
exists with that start time. Only `<pid>.json` is ever opened there: the `<pid>.key` files beside them hold peer tokens.
What a record says is outside text (RULES 9): an id makes a link only in the shape Claude Code gives it, and the
clients show names and folders as text.

Cost, measured 2026-11-10 (best and median of 200 calls, on a host at load 400): 100 made-up live records under a
made-up /proc, each in a zellij pane two levels down, 5.8 and 8.2 ms a call with `zellij_url` set, 2.1 and 2.2 ms
without; 6 real sessions on the real /proc, 0.35 and 0.41 ms. The page polls every 15 s and `hk --watch` every 2 s, so
even the 100 cost one watch under 0.5 % of a core: the read has no memo and no interval."""
import json
import os
from pathlib import Path
import re
from urllib.parse import quote, urljoin

PROC = Path("/proc")
RECORD = re.compile(r"([0-9]+)\.json")    # a session's record, named by its process's pid
BRIDGE_ID = re.compile(r"session_[A-Za-z0-9]+")    # a Remote Control id as Claude Code writes it; else no link
REMOTE_PAGE = "https://claude.ai/code/"    # where a Remote Control session opens (the URL Claude Code gives for one)
STATES = {"busy": "working", "idle": "idle", "waiting": "waiting"}    # a record's `status`, as the clients name it
AGENT = "housekeepd's agent: "


def config_dir():
    """Claude Code's folder for this process's user, where its own agent's sessions write too: $CLAUDE_CONFIG_DIR when
    set, else ~/.claude."""
    return Path(os.environ["CLAUDE_CONFIG_DIR"]) if os.environ.get("CLAUDE_CONFIG_DIR") else Path.home() / ".claude"


def _read(path):
    """The bytes of a file, never through a symlink and never waiting on a fifo. OSError when it can't be read."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        return f.read()


def _stat(proc, pid):
    """(parent pid, start time) of a running process, from /proc/<pid>/stat; None when there is no such process."""
    try:
        text = _read(proc / str(pid) / "stat")
    except OSError:
        return None
    fields = text.rsplit(b")", 1)[-1].split()    # after the command's name, which may hold spaces and parentheses
    try:
        return int(fields[1]), fields[19].decode("ascii")    # fields 4 and 22: the ppid and the start time
    except (IndexError, ValueError):
        return None


def _zellij(proc, pid):
    """The zellij session process `pid` runs in: the last part of the socket path its `zellij --server <path>` ancestor
    serves (a pane's process tree leads up to it), else ""."""
    seen = set()    # a pid reused while this walks could lead back down: each is looked at once
    while pid > 1 and pid not in seen:
        seen.add(pid)
        try:
            argv = _read(proc / str(pid) / "cmdline").split(b"\0")
        except OSError:
            return ""
        if os.path.basename(argv[0]) == b"zellij" and b"--server" in argv[1:]:
            at = argv.index(b"--server") + 1
            path = argv[at] if at < len(argv) else b""
            return os.path.basename(path.rstrip(b"/")).decode("utf-8", "replace")
        parent = _stat(proc, pid)
        if parent is None:
            return ""
        pid = parent[0]
    return ""


def shell_url(zellij_url, session):
    """zellij's web client on `session`: `zellij_url` with its last path part replaced by the session's name, so a
    `web_client.base_url` prefix stays (zellij addresses a session by path, and has no way to address a tab)."""
    if not zellij_url or session in ("", ".", ".."):    # a dot name would climb the path instead of naming a session
        return ""
    return urljoin(zellij_url, quote(session, safe=""))


def _session(record, live, zellij_url, proc):
    status = record.get("status")
    state = STATES.get(status, "unknown") if isinstance(status, str) else "unknown"
    waiting_for = record["waitingFor"] if isinstance(record.get("waitingFor"), str) else ""
    words = {"working": "working", "idle": "idle",
             "waiting": "waiting for you" + (" (%s)" % waiting_for if waiting_for else "")}.get(state)
    if words is None:    # a status Claude Code added since: shown in its own word, quoted
        words = 'state "%s"' % status if isinstance(status, str) and status else "state unknown"
    folder = record["cwd"] if isinstance(record.get("cwd"), str) else ""
    name = record.get("name") if isinstance(record.get("name"), str) and record["name"].strip() else ""
    bridge = record.get("bridgeSessionId")
    return {"id": record["sessionId"], "pid": record["pid"],
            "name": name or os.path.basename(folder.rstrip("/")) or record["sessionId"][:8],
            "folder": folder, "started": record["startedAt"] / 1000, "state": state, "words": words,
            "waiting_for": waiting_for,
            "link": REMOTE_PAGE + bridge if isinstance(bridge, str) and BRIDGE_ID.fullmatch(bridge) else "",
            "shell": shell_url(zellij_url, _zellij(proc, live[0])) if zellij_url else ""}


def _valid(record, pid):
    """True for a record with what deciding "open" and naming it need: its own pid, an id, a start time and a kind."""
    def number(v):
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    return (isinstance(record, dict) and type(record.get("pid")) is int and record["pid"] == pid
            and isinstance(record.get("sessionId"), str) and record["sessionId"]
            and (isinstance(record.get("procStart"), str) or type(record.get("procStart")) is int)
            and number(record.get("startedAt")) and isinstance(record.get("kind"), str))


def open_sessions(folder, *, skip=frozenset(), zellij_url="", proc=PROC):
    """The interactive sessions open now whose records are in `folder`/sessions, oldest first, less those whose
    `sessionId` is in `skip`: {"folder", "error", "sessions", "unreadable"}. `error` says why the folder could not be
    read (then nothing was looked at: never "no sessions"); `unreadable` counts the records of running processes that
    don't parse, each a session that may be open."""
    where = Path(folder) / "sessions"
    out = {"folder": str(folder), "error": "", "sessions": [], "unreadable": 0}
    try:
        names = os.listdir(where)
    except OSError as e:
        out["error"] = "can't read %s: %s" % (where, e.strerror or e)
        return out
    found = []
    for entry in names:
        m = RECORD.fullmatch(entry)
        if not m:
            continue    # the .key files (peer tokens) and anything else: never opened
        pid = int(m.group(1))
        live = _stat(proc, pid)
        if live is None:
            continue    # its process is gone: the record outlived it
        try:
            record = json.loads(_read(where / entry))
        except (OSError, ValueError):
            record = None
        if not _valid(record, pid):
            out["unreadable"] += 1
            continue
        if str(record["procStart"]) != live[1] or record["kind"] != "interactive" or record["sessionId"] in skip:
            continue    # another process has its pid now; a background session; housekeepd's own turn
        found.append(_session(record, live, zellij_url, proc))
    out["sessions"] = sorted(found, key=lambda s: (s["started"], s["pid"]))    # a chip never moves under a finger
    return out


def agent_item(turns, waiting):
    """housekeepd's own agent as one item, from the cases its turns run on and those of them with a prompt open; None
    with no turn running. `parts` are its words in order, a part with `case` a link to that case, so each client
    shows the same words (RULES 10)."""
    cases = sorted(set(turns))
    if not cases:
        return None
    wait = sorted(set(waiting) & set(cases))
    if len(cases) == 1:
        parts = [{"text": AGENT + ("waiting for you on " if wait else "working on ")},
                 {"text": "case %d" % cases[0], "case": cases[0]}]
    else:
        parts = [{"text": "%s%d turns (cases " % (AGENT, len(cases))}]
        for i, cid in enumerate(cases):
            parts += [{"text": ", "}] if i else []
            parts.append({"text": str(cid), "case": cid})
        parts.append({"text": ")" + (", %d waiting for you" % len(wait) if wait else "")})
    return {"state": "waiting" if wait else "working", "cases": cases, "waiting": wait, "parts": parts}


def status_part(folder, turns, waiting, *, zellij_url="", proc=PROC):
    """The status's `claude`: the user's open sessions (open_sessions) and housekeepd's agent (agent_item). `turns`
    maps each running turn's case to its Claude session id: those records are the agent's, never the user's."""
    part = open_sessions(folder, skip=frozenset(turns.values()), zellij_url=zellij_url, proc=proc)
    part["agent"] = agent_item(turns, waiting)
    return part

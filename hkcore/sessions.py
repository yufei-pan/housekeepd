"""The Claude Code sessions open on this machine: the strip at the top of the page and hk's line under the verdict
(README, Claude Code). `status_part` is the status's `claude`, computed on every /api/status call, so it is as fresh as
the poll that shows it.

Each Claude Code process writes <config dir>/sessions/<pid>.json while it runs (checked on Claude Code 2.1.322, in its
own code too): its `pid`, `sessionId`, `cwd`, `startedAt` (ms), `procStart` (field 22 of /proc/<pid>/stat, a string),
`kind` (`interactive`; `bg`, `daemon`, `daemon-worker` for background ones), `entrypoint` (`cli`; `sdk-cli` for a
non-interactive run such as `claude -p`), `name`, `status` (`busy`, `shell`, `idle`, `waiting`: Claude Code's own UI
words `busy` and `shell` both as working), `waitingFor` and `bridgeSessionId` (the Remote Control id, null or absent
with Remote Control off). A record outlives its process, so a session is open only while /proc/<pid> exists, isn't a
zombie, and has that start time. Only `<pid>.json` is ever opened there: the `.key` files beside them hold peer tokens.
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
# a record's `status`, as the clients name it: `shell` is idle at Claude's level with a shell command running, which
# Claude Code's own list calls working
STATES = {"busy": "working", "shell": "working", "idle": "idle", "waiting": "waiting"}
HZ = os.sysconf("SC_CLK_TCK")    # the unit of /proc/<pid>/stat's start time: clock ticks since boot
AGENT = "housekeepd's agent: "
TURN_WORDS = {"working": "working", "waiting": "waiting for you"}    # a turn's state as the clients show it
# what the clients show while the subagents hook has recorded nothing since the boot (subagents.counts is None, no
# folder yet), in place of a count
UNTRACKED = "subagents not tracked: no hook has recorded since boot"
TURN_UNTRACKED = "agents not tracked"    # a turn whose process isn't found, while the rest are counted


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
    """(parent pid, start time) of a running process, from /proc/<pid>/stat; None when there is no such process, or it
    has exited and only waits to be reaped (state Z, or X as it goes)."""
    try:
        text = _read(proc / str(pid) / "stat")
    except OSError:
        return None
    fields = text.rsplit(b")", 1)[-1].split()    # after the command's name, which may hold spaces and parentheses
    try:
        if fields[0] in (b"Z", b"X", b"x"):    # field 3, the state
            return None
        return int(fields[1]), fields[19].decode("ascii")    # fields 4 and 22: the ppid and the start time
    except (IndexError, ValueError):
        return None


def _boot_time(proc):
    """When the machine booted (epoch seconds, whole), from /proc/stat's btime; None when it can't be read."""
    try:
        for line in _read(proc / "stat").splitlines():
            if line.startswith(b"btime "):
                return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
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


def agents_words(n):
    """A session's or a turn's working subagents as the clients show them; "" with none, or None (not tracked)."""
    return "%d agent%s" % (n, "" if n == 1 else "s") if n else ""


def _session(record, live, zellij_url, proc, agents):
    """The session as the status sends it, `agents` the subagents its process has working (subagents.py), None when
    they aren't tracked."""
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
    return {"id": record["sessionId"], "name": name or os.path.basename(folder.rstrip("/")) or record["sessionId"][:8],
            "folder": folder, "state": state, "words": words,
            "agents": agents, "agents_words": agents_words(agents),
            "link": REMOTE_PAGE + bridge if isinstance(bridge, str) and BRIDGE_ID.fullmatch(bridge) else "",
            "shell": shell_url(zellij_url, _zellij(proc, live[0])) if zellij_url else ""}


def _valid(record, pid):
    """True for a record with what deciding "open" and naming it need: its own pid, an id, a start time and a kind."""
    def number(v):
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    return (isinstance(record, dict) and type(record.get("pid")) is int and record["pid"] == pid
            and isinstance(record.get("sessionId"), str) and record["sessionId"]
            and isinstance(record.get("procStart"), str)
            and number(record.get("startedAt")) and isinstance(record.get("kind"), str))


def _open(folder, skip, zellij_url, proc, agents):
    """The interactive sessions open now whose records are in `folder`/sessions, oldest first, less non-interactive
    runs (`claude -p`, the SDK's CLI: `entrypoint` `sdk-cli`): {"folder", "error", "sessions", "unreadable"}, and
    {session id: (pid, start time)} of the live `claude -p` processes of the sessions in `skip`, housekeepd's turns.
    Each session's `agents` are its working subagents, from `agents` ({(pid, start time): count}, subagents.counts;
    None when they aren't tracked), so a count of a process no longer running is never read. `error` says why the
    folder could not be read (then nothing was looked at: never "no sessions"); `unreadable` counts the records that
    don't parse of processes running now, each a session that may be open. One last written before its process started
    is a dead session's, its pid reused since: it is skipped."""
    where = Path(folder) / "sessions"
    out, skipped = {"folder": str(folder), "error": "", "sessions": [], "unreadable": 0}, {}
    try:
        names = os.listdir(where)
    except OSError as e:
        out["error"] = "can't read %s: %s" % (where, e.strerror or e)
        return out, skipped
    found, boot = [], []    # boot: /proc/stat's btime, read once and only for a record that doesn't parse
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
        except FileNotFoundError:
            continue    # removed as its process ended
        except (OSError, ValueError):
            record = None
        if not _valid(record, pid):
            if not boot:
                boot.append(_boot_time(proc))
            if not _written_before(where / entry, live[1], boot[0]):
                out["unreadable"] += 1
            continue
        if record["procStart"] != live[1]:
            continue    # another process has its pid now
        if record.get("entrypoint") == "sdk-cli" and record["sessionId"] in skip:
            skipped[record["sessionId"]] = (pid, live[1])    # housekeepd's own turn, a `claude -p` run
            continue    # (a `claude --resume` of it in a terminal has the same id: it is the user's, listed below)
        if record["kind"] != "interactive" or record.get("entrypoint") == "sdk-cli":
            continue    # a background session; a print run
        found.append(((record["startedAt"], pid), _session(record, live, zellij_url, proc,
                                                           _count(agents, (pid, live[1])))))
    out["sessions"] = [s for _, s in sorted(found, key=lambda f: f[0])]    # a chip never moves under a finger
    return out, skipped


def turn_agents(folder, session, agents, proc=PROC):
    """The ids of the subagents that housekeepd's turn on `session` has at work, from `agents` (subagents.at_work): those
    its chip counts (status_part), as the turn's process is found the same way. Empty when they aren't tracked, or when
    that process isn't found."""
    return (agents or {}).get(_open(folder, (session,), "", proc, None)[1].get(session), frozenset())


def _count(agents, key):
    """The process's working subagents from subagents.counts' `agents`: None when they aren't tracked."""
    return None if agents is None else agents.get(key, 0)


def _written_before(path, start, boot):
    """True when the file was last written before the process started `start` clock ticks after `boot`: a record
    left by a dead session whose pid was reused. False when that can't be told (no boot time, no file time): such a
    record counts as unreadable, since a session may be open. btime is whole seconds, rounded down, so a record its
    own process wrote never reads as older."""
    if boot is None:
        return False
    try:
        return os.stat(path, follow_symlinks=False).st_mtime < boot + int(start) / HZ
    except (OSError, ValueError):
        return False


def agent_item(turns, waiting, titles, agents=None):
    """housekeepd's own agent, from {case id: Claude session id} of its running turns in the order they started (the
    runner's), the cases with a prompt open, {case id: title} and {case id: its working subagents, None when not known}
    (None when they aren't tracked); None with no turn running. Its turns can be reached only from the page, so `turns`
    has one entry per turn, oldest first as the user's sessions are: a turn that starts is added at the end, so no chip
    moves down under a finger. Each has `case`, `title` ("" when there is none), `state` (`working`, or `waiting` with a
    prompt open on its case), `words`, that state as the clients show it, and `agents` and `agents_words` as a session
    has; a turn whose count isn't known while others are says "agents not tracked", never a blank that reads as none.
    `parts` is the one-line form for hk, its words in order: the count, the subagents of all the turns, the turns whose
    subagents aren't tracked, then the waiting cases named (in case order), that part with `state` `waiting`. The item's
    `state` is `waiting` when any turn waits. Every word is built here, so each client shows the same (RULES 10)."""
    cases = list(turns)
    if not cases:
        return None
    counts = {cid: None if agents is None else agents.get(cid, 0) for cid in cases}
    wait = sorted(cid for cid in cases if cid in waiting)
    parts = [{"text": "%s%d turn%s" % (AGENT, len(cases), "" if len(cases) == 1 else "s")}]
    total = sum(n or 0 for n in counts.values())
    if total:
        parts += [{"text": " · "}, {"text": "%d subagent%s" % (total, "" if total == 1 else "s")}]
    unknown = sum(n is None for n in counts.values()) if agents is not None else 0    # untracked: the strip's note says
    if unknown:
        parts += [{"text": " · "}, {"text": "subagents of %d turn%s not tracked" % (unknown, "s" * (unknown != 1))}]
    if wait:
        named = ("case " if len(wait) == 1 else "cases ") + ", ".join(str(cid) for cid in wait)
        parts += [{"text": " · "}, {"text": "%d waiting for you (%s)" % (len(wait), named), "state": "waiting"}]
    states = {cid: "waiting" if cid in wait else "working" for cid in cases}
    return {"state": "waiting" if wait else "working", "parts": parts,
            "turns": [{"case": cid, "title": titles.get(cid) or "", "state": states[cid],
                       "words": TURN_WORDS[states[cid]], "agents": counts[cid],
                       "agents_words": TURN_UNTRACKED if counts[cid] is None and agents is not None
                       else agents_words(counts[cid])} for cid in cases]}


def status_part(folder, turns, waiting, titles, *, zellij_url="", proc=PROC, agents=None):
    """The status's `claude`: the user's open sessions (_open) and housekeepd's agent (agent_item). `turns` maps each
    running turn's case to its Claude session id, in the order the turns started: the `claude -p` records of those ids
    are the agent's, never the user's, and name each turn's process, whose subagents are its own (a turn whose record
    isn't found, or names another process than the one running, has them unknown: null, never 0). `agents` is
    subagents.counts: None while the hook has recorded nothing since the boot, and then `agents_note` says so in place
    of the counts (only with something listed, where none would read as no subagents); else it is "". `agents` and
    `agents_words` are the sessions' subagents in all and hk's words for them ("5 subagents", "" with none or
    untracked): built here, so no client adds them up."""
    part, skipped = _open(folder, frozenset(turns.values()), zellij_url, proc, agents)
    procs = {cid: skipped.get(session) for cid, session in turns.items()}
    part["agent"] = agent_item(turns, waiting, titles, None if agents is None else {
        cid: None if procs[cid] is None else agents.get(procs[cid], 0) for cid in turns})    # no process found: unknown
    part["agents_note"] = UNTRACKED if agents is None and (part["sessions"] or turns) else ""
    total = None if agents is None else sum(s["agents"] for s in part["sessions"])
    part["agents"], part["agents_words"] = total, "%d subagent%s" % (total, "" if total == 1 else "s") if total else ""
    return part

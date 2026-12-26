"""The engine (docs/design.md, The engine): schedules every card tool on each of its hosts, turns each run's
findings into open findings with the debounce, opens a case (cases.py) for a `fail` that passes it and for
each event, sends "Resolved" for a pushed fail that clears, tracks unreachable hosts and grey cards, and builds
the status JSON the page and `hk` show. The cases push, within their wait; the engine pushes only "Resolved".

The findings' state (streaks, the pushed flag) lives in the store, so a restart neither pushes an open
`fail` again nor reports anything resolved because the daemon was away. Runs happen on a thread pool;
everything that changes findings holds one lock, so two runs on the same host cannot both open (and push)
its unreachable finding. `on_output` callbacks are called from the runner's reader thread with the run's
output after image blocks are decoded (_run), and once more from the run's own thread for what is left at its end."""
import collections
from concurrent.futures import Future, ThreadPoolExecutor
import dataclasses
import datetime
import json
import os
from pathlib import Path
import re
import sys
import threading
import time
import traceback
import urllib.parse

from hkcore import agentrules, scrub, sessions, subagents, toolspec
from hkcore.agent import AgentOff, AgentRunner
from hkcore.blocks import (LEVEL_ORDER, LINE_CUT, LINE_MAX, Walker, buttons_for, drop_detail, drop_status_lines,
                           group_face, one_line, parse, verdict_text)
from hkcore.buttons import ButtonFilter
from hkcore.cases import (EXCERPT_MAX, FINDING_CASE, FIX_CHANGED, FIX_GONE, HOG_AGAIN_S, UNREACHABLE, USER, CaseBook,
                          _dismiss_refused, _reason, needs_you, note_refused, scout_turn_on, turn_name, weigh_due)
from hkcore.config import find_host
from hkcore.images import ImageFilter
from hkcore.inventory import InventoryFilter
from hkcore.notify import DAILY_CAP, PRIORITY, _lasted, clean_text, failing, tell_failing
from hkcore.proposals import Proposals
from hkcore.runner import OUTPUT_CAP, RunResult, run_tool
from hkcore.safelist import SafeList
from hkcore.toolspec import HOSTS_TOOL, INVENTORY_TOOL
from hkcore.triage import button_note, refused_restart

GREY_WARN_S = 600
#   ten 60 s runs: nothing stayed grey that long in the measured week, so it never misfired
SILENT_S = 3600    # twelve failed runs in a row of a 5-minute watch, or a failed run of the daily one and its repeat this long
#   after it. In the week to 2026-12-25 no 5-minute watch was silent for more than 11 minutes. The daily one was four times,
#   each for one run that a reboot had cut: so a failed run says it, never the clock. Such a cut run is run again in a
#   minute (RETRY_S), any other failed run of a watch in an hour at the latest
CVE_SILENT_S = 86400    # a day, five runs in a row of the 6-hourly CVE watch: the list it reads is somebody else's server,
#   and an outage there is no news within hours. In the 30 days to 2026-12-26 nothing its runs lacked was away for longer
#   than 12 hours
WATCHES = {"security": SILENT_S, "logins": SILENT_S, "setuid": SILENT_S, "cve": CVE_SILENT_S}    # the tools whose silence
#   could hide what they watch for (the user's picks, 2026-12-24 and, for `cve`, 2026-12-26): one with no fresh data for this
#   long, while its host answers, is a fail, which pushes once
HEALTH_STALE_S = 120    # the tick is "stale" past this: its longest ordinary gap in a week was 70.4 s
DEBOUNCE_RUNS = 2
#   one missed run of a 60 s tool is a blip: unreachable streaks of one run were seen in the week
UNREACHABLE_AFTER_S = 180
#   three 60 s runs: it filtered the one-run blips and let every real outage (373 s and longer) through
EVENT_KEEP_S = 86400
METRICS_MAX = 500    # metrics one run stores. The most a real run stored is 101 (the host card's, 2026-12-24): five times that
#   leaves room for a bigger host
FINDINGS_MAX = 1000    # findings a tool has open on one host, and security findings as many again: a run opens none past
#   it. The most a real run of one tool on one host printed is 172 (2026-12-25), so this is nearly six times that
EVENTS_DAY_MAX = 5000    # events one client may bring in 24 h, then TooManyEvents. It is there for the disk: the largest
#   event takes 194 KB of the store, so a sender gone wrong stops at about 1 GB a day, and 5000 is 34 times the busiest
#   real day (145 in 24 h)

GREY = "hk:grey"
STOPPED = "stopped by housekeepd shutdown"
STOPPING = "housekeepd is stopping"
NO_DEBOUNCE_EVERY_S = 3600    # a security finding from a tool this slow opens its case at the first sighting
#   a tool slower than hourly would take hours to confirm a security finding by two runs
RETRY_S = toolspec.DEFAULT_EVERY    # a run that never reached its host starts again after this: a card's own pace
EXPECTED_PARAM = "expected"    # a tool with this param gets the host's Expected item keys on every run
EXPECT_SETTLE_S = 10    # its card runs this long after the last Expected tap (or Undo) of a row, once: of 152 gaps of under
#   a minute between two taps 150 were shorter (to 2026-12-25), and 138 taps in five minutes had run one scan 138 times
OLD_KEYS = ("listen:",)    # item key prefixes whose keys gained a `:<who>` tail: `listen:tcp/9090` became
#   `listen:tcp/9090:cockpit.socket` on 2026-11-03, and a person may still type the old form (_item_keys)


def old_key(key):
    """The key `key` had before its prefix in OLD_KEYS gained a `:<who>` tail, or None."""
    for prefix in OLD_KEYS:
        head, sep, _ = key[len(prefix):].partition(":") if key.startswith(prefix) else ("", "", "")
        if sep and head:
            return prefix + head
    return None


CVE_TOOL = "cve"


def every_carrier(key):
    """`cve:kev:<ID>`, which names that CVE on everything that carries it, for a member's key `cve:kev/<carrier>:<ID>`
    (tools/cve/run), else None. The carrier holds no `:`, so the first one ends it, whatever the ID holds."""
    head, sep, ident = key.partition(":")[2].partition(":")
    return "cve:kev:" + ident if key.startswith("cve:kev/") and head != "kev/" and ident else None


def _core_ident(ident):
    """Idents the core owns: a tool's output can never open, refresh or close one of these."""
    return ident.startswith("hk:") or ident.startswith("event:")


FIX_REASON_MAX = 200    # UTF-8 bytes of the reason in a fix result, cut by scrub.cut
FIXING = "a fix is already running for this problem"    # a second tap while a tapped fix runs for it (409)
BUSY = "an auto-fix is running for this problem"    # a tap on a fix while the safe list fixes its problem (409)
# A run of a restart the site's list refuses that is not by hand (run_now's door), which says "unit-restart <unit>
# <why>" after it: a button's tap answers 400, a fix code's run ends "failed" with it as its reason, and an auto-run
# "could not run" (its rule pauses)
NOT_RUN = "not run: %s"
CUT_OFF = "its output was cut off"
# The first line of the card of a run whose output was cut: first, so no block the cut left open can take it in
CUT_NOTE = "{{warn:This run printed more than %d MiB: the rest is missing here, and nothing closes until a run is whole}}\n\n" % (
    OUTPUT_CAP >> 20)
OFF_WHY_MAX = 200    # characters of the reason a tool is off
OFF_NO_WHY = "turned off"    # the reason when nobody gave one: Tool.off is never empty while it's off


# A hold (a tool whose tool.toml says `holds_container`) passes run_now's door only for a container that is not exposed
# (the inventory's `exposed:*` flags: beyond loopback and the tailnet, a tunnel, a VPN in its network), that the
# inventory knows, and that carries no open CVE finding, which is always of a flaw known to be exploited (the user's pick
# of 2026-11-26: a hold never delays an exposed container or a known-exploited fix). Each refusal names its code, in its
# words and in /api/run's `code`.
HOLD_EXPOSED, HOLD_UNKNOWN, HOLD_CVE = "hold_exposed", "hold_not_in_inventory", "hold_cve"
# `hk hold` (Engine.hold): the scout's hold runs this core tool, which takes `container`, `reason` and `weigh_start` from
# the caller and `skip` from the tool's own default (a site's list of what its run leaves out); its own refusals are its
# status line's key, `hold:<code>`
HOLD_TOOL = "update-hold"
HOLD_NO_TURN, HOLD_NO_AT, HOLD_BAD_REASON = "no_scout_turn", "not_scheduled", "bad_reason"
HOLD_BAD_ARGUMENT, HOLD_RUN_FAILED = "bad_argument", "run_failed"
CVE_CARRIER = re.compile(r"[^A-Za-z0-9._+@-]")    # tools/cve/run's carrier(): anything past its set is `_`,
CVE_CARRIER_MAX = 103    # cut at its GROUP_NAME_MAX (a test holds both equal to the tool's)


def hold_cve_key(name):
    """The CVE watch's group key for a container carrier, `cve:kev/container/<name>`, the name cleaned and cut as
    tools/cve/run's carrier() does it."""
    return "cve:kev/container/" + CVE_CARRIER.sub("_", name)[:CVE_CARRIER_MAX]


class HoldRefused(ValueError):
    """run_now's door refused a hold, or `Engine.hold` did: the words (they end ` [<code>]`) and the refusal's `code`."""

    def __init__(self, code, words):
        super().__init__(words)
        self.code = code


class TooManyEvents(Exception):
    """A client past EVENTS_DAY_MAX (429): its event is not taken. What the sender does with it then is its own rule, so
    the housekeepd card names the client (`events_refused`)."""


class Stopping(Exception):
    """Engine.start_worker once close() has returned: the daemon exits next, so nothing starts (503 `stopping`)."""


def fix_result(r, known=()):
    """("worked" | "failed" | "not confirmed", reason) for a fix's run (docs/design.md, One-tap fixes):
    - worked: exit 0, not timed out, and every status line `ok` (no status lines at all also counts);
    - failed: the run did not end ok (a non-zero exit, timed out, unreachable) or any status line is `fail`;
    - not confirmed: exit 0 with a `note` or `warn` line ("still restarting"), or its output was cut off at the
      runner's cap (its final status lines may be among what was dropped).
    The reason is the first fail line's text (one line, at most FIX_REASON_MAX bytes, cut by scrub.cut with the
    `known` values), else, for a run that did not end ok, its own reason or "exit N", else the first other non-ok
    line's text; "" for worked."""
    lines = [f for f in parse(r.output).findings if f.level != "ok"]
    fails = [f for f in lines if f.level == "fail"]
    if fails:
        return "failed", _reason_cut(fails[0].text, known)
    if not r.ok:
        why = r.reason or ("exit %s" % r.exit if r.exit is not None else "failed")
        return "failed", _reason_cut(why, known)
    if r.truncated:
        return "not confirmed", CUT_OFF
    if lines:
        return "not confirmed", _reason_cut(lines[0].text, known)
    return "worked", ""


def _reason_cut(text, known):
    """One line of `text`, cut to FIX_REASON_MAX bytes as the door shows it (scrub.cut). A HoldRefused's
    words end ` [<code>]`, and the code is what a reader acts on: the words before it give way, never the code."""
    words = one_line(text)
    tail = " [%s]" % text.code if isinstance(text, HoldRefused) else ""
    if tail and words.endswith(tail):
        return scrub.cut(words[:-len(tail)], FIX_REASON_MAX - len(tail), known) + tail
    return scrub.cut(words, FIX_REASON_MAX, known)


def _ruling(state, f, row):
    """What the baseline makes of the security line `f` whose item is in `state` (None: no item) and whose open finding
    is `row` (None: not open): "expected" (no finding; an open row closes quietly), "hide" (no finding), a level (a
    plain finding at it, with no case and no push), or None (it stays a new security finding). The one place the
    server rules this, for the findings (_baseline) and the card's markdown (_section)."""
    if state == "expected":
        return "expected"
    if state == "known" or (state == "seen" and not (row and row["kind"] == "security")):
        shown = f.known if state == "known" else f.again
        return "hide" if shown in ("hide", "ok") else shown
    return None


def _printed(parsed):
    """What a run printed as findings: ident -> its worst Finding, with `ok` lines and the core's own idents left out.
    _fold makes a group's members one row of it."""
    current = {}
    for f in parsed.findings:
        if f.level == "ok" or _core_ident(f.ident):
            continue
        seen = current.get(f.ident)
        if seen is None or LEVEL_ORDER[f.level] > LEVEL_ORDER[seen.level]:
            current[f.ident] = f
    return current


def _could_not_tell(r, known=()):
    """Why a run can't say whether a finding is gone, or "" when it can: one that failed, timed out or never reached
    its host, an incomplete one (exit 3: a source that didn't answer may hold it), or one whose output was cut off at
    the runner's cap (what was past the cut may hold it). The one answer every place that acts on an absence asks; the
    three that act on one finding's absence ask it through `_could_not_tell_about`, which adds the keys the run says it
    could not look at."""
    if r.unreachable:
        return "the host did not answer"
    if r.timed_out:
        return "it timed out"
    if r.incomplete:
        return "a source it reads did not answer"
    if not r.ok:
        return _reason_cut(r.reason or ("exit %s" % r.exit if r.exit is not None else "it failed"), known)
    if r.truncated:
        return CUT_OFF
    return ""


def _could_not_tell_about(ident, unsure, parsed):
    """Why a run can't say whether the finding `ident` is gone, or "" when it can: the run's own answer (`unsure`,
    _could_not_tell's), else the words of the run's `unknown` line for it (the tool says it could not look there,
    `Parsed.unknown`): the line of its own key, or, for a key with a `/` after its prefix, the line `<prefix>:*/*`,
    which a tool prints when it can't name the keys it could not look at (`tunnel:*/*`). That one form is all that
    stands for more than its own text. The three places that act on one finding's absence ask it: `_apply_ok`'s close of
    a missing finding, its drop of the members of a group that a run did not print, and a Resolve check. The close looks
    at what the run printed first and never asks about a printed finding; the drop asks about a printed group; the
    Resolve check asks about its case's finding, printed or not, and counts a printed one as there only when the run was
    applied (`applied and ident in printed`)."""
    if unsure:
        return unsure
    prefix, _, rest = ident.partition(":")
    for key in (ident, prefix + ":*/*") if "/" in rest else (ident,):
        if key in parsed.unknown:
            return one_line(parsed.unknown[key]) or "it could not look at %s" % one_line(ident)
    return ""


def _unread(tool, parsed):
    """What a watch's run lacked when it could not ask what the watch is for, in the run's own words: its line `unknown
    [<tool>:*/*] <what>`, every key of the tool's own. None when it could, and for a tool that is no watch. The CVE watch
    prints it without the known-exploited list or its host's packages; a feed that covers one part is none of that."""
    return parsed.unknown.get(tool.name + ":*/*") if tool.name in WATCHES else None


def _by_finding(actions):
    """A run's buttons by the finding key each is for, so a finding looks only at its own."""
    out = {}
    for a in actions:
        out.setdefault(a.for_key, []).append(a)
    return out


def _fold(current):
    """Rewrites `current`: each group's members become one Finding under the group's key. Returns {group key: members}.
    One security member makes the row security, so a new CVE turns an amber group into a case."""
    groups = {}
    for ident, f in list(current.items()):
        if f.group:
            groups.setdefault(f.group, []).append(current.pop(ident))
    for key, members in groups.items():
        level, text = group_face(members[0].head, members)
        kind = "security" if any(m.kind == "security" for m in members) else ""
        current[key] = dataclasses.replace(members[0], key=key, text=text, level=level, kind=kind, group="", head="")
    return groups


def _kept(tool, row):
    """True when the stored output of (tool, host), `row` from `latest`, is the detail view's: the tool keeps its
    detail and the output is a whole --detail run's (a row an older housekeepd wrote is not)."""
    return bool(tool.keep_detail and row and row.get("detail") and row.get("output") is not None)


def _color(rank, grey):
    if rank >= LEVEL_ORDER["warn"]:
        return "red" if rank == LEVEL_ORDER["fail"] else "amber"
    if grey:
        return "grey"
    return "blue" if rank == LEVEL_ORDER["note"] else "green"


def tree_bytes(path):
    total = 0
    try:
        entries = os.scandir(path)
    except OSError:
        return 0
    with entries:
        for e in entries:
            try:
                if e.is_dir(follow_symlinks=False):
                    total += tree_bytes(e.path)
                else:
                    total += e.stat(follow_symlinks=False).st_size
            except OSError:
                pass
    return total



FOLD_MARK = " ×%d since %s"    # after a folded row's text: how many notes it stands for, and when the first came


def fold_notes(findings, zone, now):
    """Event notes that read the same (one tool, one host, the same text as shown, which holds what became of each push)
    and that Dismiss takes are one row, at the first one's place, so a capture that repeats is one line and one tap: its
    `cases` lists every note's case, oldest first; its `since` is the newest note's, so a repeat a minute ago reads as now;
    and its text ends with FOLD_MARK, how many and the first one's local time ("yesterday" before it when that was
    the day before today, its date when that was any other day: a note lives 24 h, but a night the clocks go forward
    holds two dates in 24 h), words that never go stale between polls. The verdict counts the rows, so a fold is one
    note there. Every other finding stays as it is, a tool's note too (its Dismiss is its own row's). One fold, at the
    source, for the page, hk and the digest alike."""
    out, at, first = [], {}, {}
    for f in findings:
        if f["dismiss"] is not True or not f["key"].startswith("event:"):
            out.append(f)
            continue
        key = (f["tool"], f["host"], f["text"])
        if key in at:
            at[key]["cases"].append(f["case"])
            at[key]["since"] = max(at[key]["since"], f["since"])
            first[key] = min(first[key], f["since"])
        else:
            at[key] = dict(f, cases=list(f["cases"]))
            first[key] = f["since"]
            out.append(at[key])
    today = datetime.datetime.fromtimestamp(now, zone).date()
    for key, f in at.items():
        if len(f["cases"]) > 1:
            start = datetime.datetime.fromtimestamp(first[key], zone)
            days = (today - start.date()).days    # dates, not 24 h spans: a night the clocks go forward has two in 24 h
            form = {0: "%H:%M", 1: "yesterday %H:%M"}.get(days, "%Y-%m-%d %H:%M")
            f["text"] += FOLD_MARK % (len(f["cases"]), start.strftime(form))
    return out


class Engine:
    def __init__(self, store, config, hosts, tools, *, runner=run_tool, notifier=None, clock=time.time,
                 pool_size=None, slow_pool_size=None, env=None, cases=None, claude_dir=None,
                 proc_root=sessions.PROC, agents_dir=None):
        self.store, self.config, self.hosts, self.tools = store, config, list(hosts), tools
        self.runner, self.notifier, self.clock = runner, notifier, clock
        self.env = dict(env or {})
        # the Claude Code sessions the status lists (sessions.py): the daemon's user's, where its agent's turns write
        self.claude_dir = Path(claude_dir) if claude_dir else sessions.config_dir()
        self.proc_root = Path(proc_root)    # where processes are looked up: a test passes a made-up one
        # the hook's records of the sessions' subagents (subagents.py): root's folder unless a test gives one
        self.agents_dir = Path(agents_dir) if agents_dir else subagents.FOLDER
        self._cpu_samples = collections.deque()    # (monotonic time, own cpu_s), one a minute for the last hour
        self._cpu_lock = threading.Lock()
        self._mono = time.monotonic
        self.zone = config.zone
        self.here = next((h.name for h in self.hosts if h.local), None)    # None: no host is local
        self.lib_dirs = toolspec.present_dirs(config.lib_dirs)    # pinned: a `_lib` gone at run time fails the run
        self.next_due = {}    # (tool, host) -> when it is due; missing means due now
        self._running = set()
        self._rerun = set()    # running instances to start again as soon as they finish
        self._last_ok = {}    # host -> time of its latest run that reached it; startup counts
        self._missed = {}    # (tool, host) -> when its runs in a row first missed the host, since its last outage (_alone)
        self._lock = threading.RLock()
        # (tool, host) -> _could_not_tell's answer for the run latest.run_id names, kept by _apply_ok: a Resolve check
        # that a newer run overtook reads it (resolve_case). Process state: the check and that run live in one process
        self._unsure = {}
        # the cases: a fail opens one instead of pushing; the CaseBook takes this engine's lock before its own
        self.cases = cases if cases is not None else CaseBook(store, config, hosts, notifier=notifier, clock=clock,
                                                              tools=tools)
        self.cases.outer = self._lock
        # the daily look numbers these findings, and a plain attention item naming one opens no case
        self.cases.fixable = self.fixable
        self._fixing = set()    # (host, key) of the findings a tapped fix is running for: no auto-fix starts then
        self.safe = SafeList(store, config, self.cases, self.tools, clock=clock, debounce=DEBOUNCE_RUNS,
                             fixing=self._fixing)    # offers, approved entries and their auto-runs
        self.cases.safe = self.safe
        self.agent = AgentRunner(store, config, hosts, self.cases, notifier, clock=clock)    # no side effect yet
        self.agent.at_work = lambda session: sessions.turn_agents(self.claude_dir, session, subagents.at_work(self.agents_dir),
                                                                  self.proc_root)
        self.cases.agent = self.agent
        self.proposals = self.cases.proposals = Proposals(self)    # no side effect yet
        # The fast pool defaults to the core count, as the slow one does: at a fixed 8 it was full in many spans of a
        # measured week (2026-11-07), queueing runs up to about 2 s, while the runs mostly wait on ssh
        self._pool = ThreadPoolExecutor(pool_size or os.cpu_count() or 1, thread_name_prefix="hk-run")
        # see tick. The slow runs wait on ssh, so the pool defaults to the core count: a restart runs them on every
        # host at once, and none queues behind the others
        self._slow_pool = ThreadPoolExecutor(slow_pool_size or os.cpu_count() or 1, thread_name_prefix="hk-slow")
        self._workers = set()    # the threads start_worker started: close() waits for them
        self._workers_lock = threading.Lock()
        self._closed = False    # close() found no worker left: start_worker starts none from then on
        self.started = clock()
        self.last_tick = self.started
        self.events_error = ""    # why the loopback listener isn't there (web.make_events_server), "" when it is
        self.events_refused = {}    # client -> when one of its events was last refused (EVENTS_DAY_MAX)
        self.stopping = False
        self._apply_tool_states()
        self._close_departed()

    def begin_stop(self):
        """The daemon is stopping (it ends running tools next): nothing new is scheduled, and the runs that end
        from now on only finish their run row, so a tool killed by the shutdown never greys its card."""
        self.stopping = True

    def close(self):
        """Waits for running tools and stops the pool, then waits for the workers (start_worker: the fix, auto-fix and
        API threads that run a tool outside the pools), so no run writes to the store once it returns (the loops, triage
        and a handler thread may, until store.close(); triage's own reads are no worker: bin/housekeepd gives that
        thread 2 s, and systemd's control-group kill ends a tool it left). Both pools hear first, so nothing queued on
        one starts while the other is waited for. A worker started while it waits is waited for too; none starts once
        it has returned."""
        for pool in (self._pool, self._slow_pool):
            pool.shutdown(wait=False, cancel_futures=True)
        for pool in (self._pool, self._slow_pool):
            pool.shutdown(wait=True)
        while True:
            with self._workers_lock:
                workers = list(self._workers)
                if not workers:
                    self._closed = True    # in the read that found none, under start_worker's lock: none slips in after
                    return
            for t in workers:
                t.join()

    def start_worker(self, target, args, name):
        """Runs target(*args) on a thread of its own that close() waits for: a fix, an auto-fix, the API's runs and
        Resolve checks start here (triage's reads are the one other thread that runs a tool outside the pools: it is
        no worker, see close()), so a stop finishes the run's row before the store closes (the stop's SIGTERM ends the
        tool). A Future of what target returns or raises; Stopping once close() has returned, before anything of
        target's is done: a caller that must write nothing when refused starts its whole action here (a fix tap)."""
        future = Future()

        def work():
            try:
                future.set_result(target(*args))
            except BaseException as e:    # the caller's to read, as a pool's future holds it (a fix catches its own)
                future.set_exception(e)
            finally:
                with self._workers_lock:
                    self._workers.discard(threading.current_thread())
        t = threading.Thread(target=work, name=name, daemon=True)
        with self._workers_lock:
            if self._closed:
                raise Stopping(STOPPING)
            t.start()    # under the lock: close() never sees an unstarted thread, and the thread (which discards
            self._workers.add(t)    # itself under the same lock) is in the set before it can leave it
        return future

    # -- hosts and tools -------------------------------------------------------------------------

    def _hosts_of(self, tool):
        if tool.hosts == "any":
            return list(self.hosts)
        return [h for h in self.hosts if h.name in tool.hosts]

    def _schedulable(self, tool):
        return tool.every is not None and not tool.changes

    def instances(self):
        tools = sorted(self.tools.values(), key=lambda t: (t.order, t.name))
        return [(t, h) for t in tools if self._schedulable(t) and not t.error and not t.off for h in self._hosts_of(t)]

    def reload_tools(self) -> dict:
        """Loads the tools again and updates the one shared dict in place: `{"ok", "note"}`. The update goes first and
        the delete after it, never `clear()`, so nothing that reads the dict meanwhile finds a working tool gone. A
        failed load keeps the old tools and says why; what it would have brought is live from the next start."""
        try:
            digests = toolspec.approved_digests(self.store.agent_tools())
            fresh = toolspec.load_all(self.config, [h.name for h in self.hosts], self.here, digests)
            with self._lock:    # marked before they're live: a tool that's off is never scheduled for a moment
                self._apply_tool_states(fresh)
                self.tools.update(fresh)
                for name in [n for n in self.tools if n not in fresh]:
                    del self.tools[name]
                for key in [k for k in self.next_due if k[0] not in fresh]:
                    del self.next_due[key]    # a tool that comes back is new again: due at once
                try:
                    self._close_departed()
                except Exception as e:    # the tools are live; the next start closes what is left
                    self._log("closing the findings of tools that left", e)
        except Exception as e:
            self._log("reloading the tools", e)
            return {"ok": False, "note": "the tools did not load, the old ones stay: %s" % one_line(e)}
        return {"ok": True, "note": "%d tools" % len(fresh)}

    # -- off is a state ----------------------------------------------------------------------------

    @staticmethod
    def _off_text(row):
        return "replaced by %s" % row["replaced_by"] if row["replaced_by"] else row["why"]

    def _apply_tool_states(self, tools=None):
        """Sets each tool's `off` from the rows: `tools`, or the live ones. Every load is followed by this."""
        with self._lock:
            off = {row["name"]: self._off_text(row) for row in self.store.tool_states()}
            for tool in (self.tools if tools is None else tools).values():
                tool.off = off.get(tool.name, "")

    def _tool_left(self, name):
        """The tool has gone or is off: what a run of it ends with must not open what nothing would close."""
        tool = self.tools.get(name)
        return tool is None or bool(tool.off)

    def set_tool_off(self, name, why, who, now, replaced_by="") -> bool:
        """Turns an installed tool off: True when that changed anything. LookupError for one that isn't installed. A
        tool already off keeps its date; a new reason replaces the old, and a replacement takes over from it. A
        swap pauses the safe-list entries of the card (turned off alone, its entries wait for it to come back)."""
        with self._lock:
            tool = self._tool_named(name)
            if tool is None:
                raise LookupError("unknown tool %r" % name)
            reason = one_line(why or "")[:OFF_WHY_MAX]
            state = self.store.tool_state(tool.name)
            if not replaced_by and state is not None:
                if not reason or reason == state["why"]:
                    return False
                self.store.set_tool_why(tool.name, reason)    # the same state, said better
                self._apply_tool_states()
                return True
            self.store.set_tool_off(tool.name, reason or OFF_NO_WHY, replaced_by, who, now)
            self.store.clear_grey(tool.name)    # nothing runs while it is off: a silence's hour starts when it is on again
            self._missed = {key: at for key, at in self._missed.items() if key[0] != tool.name}
            self._apply_tool_states()
            self._close_departed()
            if replaced_by:    # the new tool's findings are its own, so the rule would sit dead as active
                for entry in self.store.entries():
                    if entry["tool"] == tool.name and entry["state"] == "active":
                        self.safe.pause(entry["id"], "the card %s is off: %s" % (tool.name, tool.off), now)
            return True

    def set_tool_on(self, name, now) -> bool:
        """Clears the row, installed or not, so a tool removed while off can still be cleared: True when there was
        one. An installed tool is due at once, and one whose last run still goes runs again when it ends. LookupError for a
        name that is no tool's, here or off: a mistyped one never reads as on."""
        want = str(name).strip().lower()
        with self._lock:
            row = next((r for r in self.store.tool_states() if r["name"].lower() == want), None)
            if row is None:
                if self._tool_named(name) is None:
                    raise LookupError("unknown tool %r" % name)
                return False
            self.store.clear_tool_off(row["name"])
            self._apply_tool_states()
            self.due_now(row["name"])
            self._close_departed()
            return True

    def due_now(self, name):
        """Each instance of the tool is due now, and one still running runs again when it ends."""
        with self._lock:
            for tool, host in self.instances():
                if tool.name == name:
                    self._run_soon(tool.name, host.name)

    def _verify_agent_tool(self, tool):
        """An agent tool runs only as it was approved. A folder that isn't makes it a broken tool, from now on. Under the
        lock an Approve or a Remove holds while it swaps the folder and writes the row, so a run in flight sees both
        or neither, never the new folder against the old digest."""
        if tool.layer != "agent":
            return
        with self._lock:
            row = self.store.agent_tool(tool.name)
            if not toolspec.digest_matches(tool.path, row["digest"] if row else None):
                tool.error = toolspec.TAMPERED if row else toolspec.UNAPPROVED
                raise LookupError("tool %s is broken: %s" % (tool.name, tool.error))

    def _close_departed(self):
        """Findings of a tool that left the inventory (removed) or is off, or of a host a working tool no longer runs
        on, close silently; the first two are marked as the tool going, which cures nothing. A broken tool keeps all
        its findings (its spec may be cut short before `every` or `host`) until it is fixed and runs again."""
        names = {h.name for h in self.hosts}
        now = self.clock()
        for row in self.store.open_findings():
            if row["ident"].startswith("event:"):
                continue
            tool = self.tools.get(row["tool"])
            if row["tool"] == HOSTS_TOOL:
                keep = row["host"] in names
            elif tool is None or tool.off:
                keep = False
            else:
                keep = bool(tool.error) or (self._schedulable(tool) and
                                            row["host"] in {h.name for h in self._hosts_of(tool)})
            if not keep:
                off = "" if row["tool"] == HOSTS_TOOL else "removed" if tool is None else tool.off
                if off and row["kind"] == "security":    # it has not been new once since: its next sighting is
                    members = self.store.group_items(row["tool"], row["host"], row["ident"])
                    for key in [row["ident"]] + [i["key"] for i in members]:
                        self.store.delete_item(row["tool"], row["host"], key, state="seen")
                self._close(row, now, resolve=False, off=off)

    def _card_title(self, tool_name, host):
        tool = self.tools.get(tool_name)
        return tool_name if tool is None else toolspec.card_title(tool, host)

    @staticmethod
    def _label(tool):
        """The tool's title without its host, for finding texts (which never start with the host)."""
        return toolspec.label(tool)

    def _today(self):
        return datetime.datetime.fromtimestamp(self.clock(), self.zone).date()

    # -- scheduling ------------------------------------------------------------------------------

    def tick(self, now):
        """Starts every due instance that is not already running; returns their futures. A tool an hour apart or
        slower goes on a pool of its own: its runs may take minutes on every host, and no 60 s card waits behind them."""
        self.last_tick = now
        if self.stopping:
            return []
        try:
            with self._lock:
                self._expire(now)
        except Exception as e:
            self._log("expiring findings", e)
        try:
            with self._lock:
                self.safe.tick(now)    # auto-fixes past their check deadline are judged by their finding
        except Exception as e:
            self._log("judging auto-fixes", e)
        futures = []
        for tool, host in self.instances():
            key = (tool.name, host.name)
            with self._lock:
                if key in self._running or self.next_due.get(key, 0) > now:
                    continue
                self._running.add(key)
            try:
                pool = self._slow_pool if tool.every >= NO_DEBOUNCE_EVERY_S else self._pool
                futures.append(pool.submit(self._scheduled_run, tool, host))
            except RuntimeError:    # the pool is shut down: the daemon is stopping
                with self._lock:
                    self._running.discard(key)
        return futures

    def _scheduled_run(self, tool, host):
        key, r = (tool.name, host.name), None
        try:
            try:
                args = toolspec.resolve_args(tool, {}, self._today())
                run_id, r = self._run(tool, host, args, tool.keep_detail, None, True)
            except Exception as e:
                self._error(tool, host, e, self.clock())
                return
            self.apply(tool, host, run_id, r, self.clock())
        finally:
            self._slot_free(tool, key, r)

    def _slot_free(self, tool, key, r):
        """The instance's scheduled run (or its twin) has ended, with the result `r` (None: it raised). The next is a
        whole `every` away; a time it was marked due for while this one ran stands (`_rerun`). A run that never reached its
        host read nothing, so it is due again in RETRY_S: a reboot cut the daily and six-hourly cards' runs, and they
        stayed grey for a day (four times in a week, 2026-12). Not while the host has its unreachable finding: its cards
        are all due as soon as it answers (`_reached`). Nor when only this instance's runs miss a host that answers
        (`_alone`): that is no cut, and it keeps its pace. One of WATCHES whose run failed runs again in its time there at
        the latest, a daily one in an hour: what fails twice an hour apart is told (`_set_grey`)."""
        with self._lock:
            self._running.discard(key)
            if key in self._rerun:
                self._rerun.discard(key)
                return
            cut = (r is not None and r.unreachable and self._find(HOSTS_TOOL, key[1], UNREACHABLE) is None
                   and not self._alone(key, self.clock()))
            wait = RETRY_S if cut else tool.every
            if tool.name in WATCHES and (self.store.latest(*key) or {}).get("grey_since"):
                wait = min(wait, WATCHES[tool.name])
            self.next_due[key] = self.clock() + min(wait, tool.every)

    def _tool_env(self, host):
        """The environment for a run: the engine's own `env`, which the daemon builds with the configured paths of its
        API socket and CLI token (`HK_SOCKET`, `HK_TOKEN_FILE`). These reach the local ssh client only: a remote tool
        sees none of them, since ssh sends none. A local tool also learns them again from the config (the housekeepd
        card reads /api/self the way `hk` does), and the agent's command and path when there are any: only
        `HK_AGENT_COMMAND` and `HK_AGENT_PATH` are for the local host alone."""
        if not host.local:
            return self.env
        env = {**self.env, "HK_SOCKET": str(self.config.socket), "HK_TOKEN_FILE": str(self.config.cli_token)}
        if self.config.agent.command:
            env["HK_AGENT_COMMAND"] = self.config.agent.command
        if self.config.agent.path:
            env["HK_AGENT_PATH"] = ":".join(self.config.agent.path)
        return env

    def _run(self, tool, host, args, detail, on_output, scheduled, case=None, by_hand=False):
        """One run, with an output folder of its own (removed again when it stays empty). Its output is read once on
        the way through (blocks.Walker), which cuts a line over blocks.LINE_MAX (`_cut_line`), with a block for each
        kind that leaves the text: an image block is decoded into that folder (images.ImageFilter), and an inventory
        block's rows go to the result's `rows` (inventory.InventoryFilter): `on_output` and the returned output both
        carry the walked text, never the base64 or a row. A `unit-restart` button that is no fix leaves the same way
        (buttons.ButtonFilter, `_button_note`), so no card, finding, case, push, offer or auto-run is made with one from
        this run on: that is what a card shows, and no guard. The guard is run_now's door, which every run for a button, a
        code or a rule passes. Only a local tool learns the folder. A `run_on = "local"` tool
        runs here for every host, as that host (HK_HOST); a tool with an `expected` param gets the host's Expected item
        keys in it. `by_hand` says a person asked for this run itself, and the tool can read it (hktool.by_hand). An agent
        tool that isn't as approved raises LookupError instead."""
        self._verify_agent_tool(tool)
        if tool.run_on == "local" and not host.local:    # every run of it, scheduled, manual or triage's
            here = next((h for h in self.hosts if h.local), None)
            host = dataclasses.replace(here, name=host.name) if here else dataclasses.replace(host, local=True)
        if EXPECTED_PARAM in tool.params:    # never what the caller gave: only housekeepd's taps say expected
            args = {**args, EXPECTED_PARAM: " ".join(i["key"] for i in self.store.items(host=host.name,
                                                                                         state="expected")
                                                     if i["tool"] == tool.name)}
        run_id = self.store.start_run(tool.name, host.name, scheduled, self.clock(), case_id=case)
        out_dir = Path(self.config.out_dir) / str(run_id)
        started = self.clock()
        inv = InventoryFilter()
        walker = Walker({"action": ButtonFilter(lambda action: self._button_note(action, host.name)),
                         "image": ImageFilter(out_dir, run_id, self.config.secrets()),
                         "inventory": inv},    # last: its bad-rows line follows what a block left open gives
                        self._cut_line)
        fed, passed, lock = [], [], threading.Lock()
        listener, done = [on_output], []

        def pass_on(text):
            if not text:
                return
            passed.append(text)
            if listener[0] is not None:
                try:
                    listener[0](text)
                except Exception:
                    listener[0] = None    # a broken listener must not stop the walk

        def sink(text):
            with lock:
                if not done:    # a straggling reader thread's piece after the run ended goes nowhere
                    fed.append(text)
                    pass_on(walker.feed(text))

        try:
            r = self.runner(tool, host, args, detail, lib_dirs=self.lib_dirs,
                            env=self._tool_env(host), on_output=sink, by_hand=by_hand,
                            runtime=Path(self.config.socket).parent)
        except Exception as e:    # the run row is finished like any failed run
            self._log("running %s on %s" % (tool.name, host.name), e)
            r = RunResult(tool.name, host.name, started, self.clock(), None, False, False, "", False, "", None, None,
                          "housekeepd error: %s" % e)
        with lock:
            seen = "".join(fed)
            # Output the runner kept but never streamed (a fake runner; a piece kept just as the runner returned).
            # The runner keeps each piece before streaming it, and the cap and the decoder treat both alike, so
            # one of r.output and `seen` is a prefix of the other. When r.output is the shorter one (an error
            # result's "", a straggler's piece streamed after the runner joined its output) nothing is missing.
            if r.output.startswith(seen):
                pass_on(walker.feed(r.output[len(seen):]))
            pass_on(walker.end())
            done.append(True)
            output = "".join(passed)
        try:
            out_dir.rmdir()    # the folder is made by a run's first image (ImageFilter): most runs have none
        except OSError:
            pass
        return run_id, dataclasses.replace(r, run_id=run_id, output=output,
                                           reason=STOPPED if self.stopping else r.reason,
                                           rows=inv.rows if inv.seen else None, rows_whole=inv.whole,
                                           detail=bool(detail))

    def _cut_line(self, line):
        """What passes of an output line over LINE_MAX, cut as the door shows it, and words saying it was cut."""
        return scrub.head(line, LINE_MAX, self.config.secrets()) + LINE_CUT

    def _button_note(self, action, host_name):
        """Why a card's button goes (buttons.ButtonFilter's `refuse`), or None: a restart that is no fix
        (triage.restart_refusal), as the list reads at this run."""
        return button_note(self.tools, action, host_name)

    def _tool_named(self, tool_name):
        """The installed tool by name, case-insensitively, or None."""
        return self.tools.get(tool_name) or next(
            (t for n, t in list(self.tools.items()) if n.lower() == str(tool_name).strip().lower()), None)

    def tool_needs_code(self, tool_name):
        """True only for an installed, working tool with `changes` or `needs_confirm` (named as run_now names it): a
        page run of it carries the run code."""
        tool = self._tool_named(tool_name)
        return bool(tool is not None and not tool.error and (tool.changes or tool.needs_confirm))

    def _instance(self, tool_name, host_name):
        """(tool, host) a manual run names: the tool by name in any case, the host by name, address or alias, or none
        for a tool on one host. LookupError (ToolOff for a tool that's off) when they can't be run, saying why."""
        tool = self._tool_named(tool_name)
        if tool is None:
            raise LookupError("unknown tool %r" % tool_name)
        if tool.off:
            raise toolspec.ToolOff("%s is off: %s" % (tool.name, tool.off))
        if tool.error:
            raise LookupError("tool %s is broken: %s" % (tool.name, tool.error))
        hosts = self._hosts_of(tool)
        if not host_name:
            if len(hosts) != 1:
                raise LookupError("%s runs on several hosts: name one of %s" % (tool.name,
                                                                                 ", ".join(h.name for h in hosts)))
            return tool, hosts[0]
        host = find_host(self.hosts, host_name)
        if host is None:
            raise LookupError("unknown host %r" % host_name)
        if host not in hosts:
            raise LookupError("%s does not run on %s (only %s)" % (tool.name, host.name,
                                                                    ", ".join(h.name for h in hosts)))
        return tool, host

    def kept_detail(self, tool_name, host_name):
        """What the detail view of (tool, host) shows at once: `{tool, host, kept}`, and with `kept` the stored whole
        --detail output, its run (`run_id`, and `exit`, kept on the card's row, so it outlives the run's row), when it was
        stored (`at`, from which each client words a moving age), the server's words for that time (`said`) and, while
        the card is grey, why no run since has replaced it (`why`).
        `kept` is False for a tool that doesn't keep its detail, or before its first detail run is stored: the view then
        runs it live. LookupError (ToolOff) as a run of it would raise."""
        tool, host = self._instance(tool_name, host_name)
        row = self.store.latest(tool.name, host.name)
        out = {"tool": tool.name, "host": host.name, "kept": _kept(tool, row)}
        if out["kept"]:
            down = self._find(HOSTS_TOOL, host.name, UNREACHABLE) is not None
            grey = self._grey(tool, row, down)    # the card's own: the same rule greys it
            out.update(run_id=row["run_id"], exit=row["exit"], at=row["updated"], output=row["output"],
                       said=self._run_words(row["updated"]))
            if grey:
                out["why"] = "the host is unreachable now" if down else "runs since then failed: %s" % grey
        return out

    def _run_words(self, at):
        """"From the run at 14:00", with its date when that isn't today here."""
        when = datetime.datetime.fromtimestamp(at, self.zone)
        today = datetime.datetime.fromtimestamp(self.clock(), self.zone).date()
        return "From the run at %s" % when.strftime("%H:%M" if when.date() == today else "%Y-%m-%d %H:%M")

    def run_now(self, tool_name, host_name, raw_args, detail, on_output, *, by_hand, confirm=False, case=None,
                finding=None, page=False, via_hold=False):
        """The one door every run passes but a card's own (its scheduled run and the Resolve check's, with no
        arguments, which restart nothing): a button's tap, a fix code, a safe-list rule, triage's reads, `hk run` and
        the Tools list. A restart that triage.refused_restart names (asked here, now) runs only `by_hand` and naming no
        `case` (a run that names one is a model's: a Claude turn's, whose `hk` sends HK_CASE, or a read of triage's):
        otherwise ValueError(NOT_RUN), whatever stored button, code, offer or rule asked for it and whenever that was
        made. `by_hand` has no default, so a new
        caller has to say it: True only for a run that is the user's own word or a Claude turn's `hk run`, which only
        `hk run` and the Tools list send (`/api/run`'s `by_hand`), never a button, a code or a rule.
        A `person_only` tool (a reboot) runs only `by_hand`, or for a tap on its button, which the door checks itself
        (it keeps the automatic paths off the tool; it is no wall against a root process): `finding` ({tool, host, key},
        run_from_finding's) is open, this very run (tool, host, canonical arguments) is one of its card's current buttons
        (`_button_fix`, asked here, now), and the request names no case. A Claude turn's `hk run` of it is `by_hand`, as
        any `hk run` is: no rule of ours tells it from a typed one, and the permission mode judges the command (the
        classifier in `auto`). Otherwise ValueError(NOT_RUN % PERSON_ONLY), so a fix code, a rule, triage or a button
        drawn before its finding closed never runs it. Leaving `finding` out can only refuse.
        A `page_only` tool runs only for a request the page made (`page`: `/api/run` sets it from who asks, the page's
        login on a `page_devices` device, never the CLI token): a tap on a finding's or a detail view's button, or the
        Tools list. Otherwise ValueError(NOT_RUN % PAGE_ONLY), before its arguments are read, so `hk run`, a Claude
        turn, a fix code, a rule and triage never run it. For such a tool this replaces the `person_only` check: a
        detail view's button may be for no finding. Leaving `page` out can only refuse.
        A tool marked `holds_container` (a hold) runs, by hand too, only for a container the inventory has a row for,
        not exposed, with no open CVE finding (`_hold_door`): otherwise HoldRefused, a ValueError(NOT_RUN) with the
        refusal's `code`. A run that names a `case` is a model's, and a turn holds with `hk hold` (`Engine.hold`, which
        asks `scout_turn_on` itself and gives the weigh's start, never an argument, the turn's own word), so a run that
        names a case is HoldRefused with HOLD_NO_TURN unless it is `Engine.hold`'s own (`via_hold`, which only it sets
        and no request carries). A typed run names none, and its `weigh_start` is the person's own word.
        An unscheduled (manual) run, by hand or not: never touches findings or the card's latest output, except the
        scheduled run's twin: a detail run, with no arguments, of a tool that keeps its detail (`keep_detail`) runs
        exactly as its scheduled run does, so it is applied as one, and the card, its findings and the stored detail all
        follow it (the page's Run now, `hk read --fresh`). The twin takes the instance's run slot as the scheduled run
        does, so no scheduled run starts beside it, and frees it the same way (`_slot_free`). One that finds the slot
        taken (its scheduled run, or another twin, is running) is a plain manual run: shown, applied to nothing. `case`
        puts the case on the run's row, and says that a model wrote the arguments (a Claude turn's, or the triage
        model's). They leave this host for the one the tool reads (journal's `grep`), so they are redacted first, as
        every text a model is sent is: a search for a secret looks for `[redacted]` and finds nothing."""
        tool, host = self._instance(tool_name, host_name)
        if case is not None:
            raw_args = scrub.redact_tree(raw_args, self.config.secrets())
        if tool.page_only and not page:
            raise ValueError(NOT_RUN % (toolspec.PAGE_ONLY % tool.name))
        args = toolspec.resolve_args(tool, raw_args, self._today())
        if (tool.changes or tool.needs_confirm) and not confirm:
            raise PermissionError(toolspec.CONFIRM_REQUIRED)
        refused = None if by_hand and case is None else refused_restart(self.tools, tool.name, host.name, raw_args)
        if refused:
            raise ValueError(NOT_RUN % refused)
        if tool.person_only and not tool.page_only and not by_hand and not (
                case is None and isinstance(finding, dict)
                and self._button_fix(tool.name, host.name, raw_args, finding) is not None):
            raise ValueError(NOT_RUN % (toolspec.PERSON_ONLY % (tool.name, tool.name, host.name)))
        if tool.holds_container:
            if case is not None and not via_hold:    # a turn's run (`hk` sends HK_CASE): a turn holds through Engine.hold
                raise HoldRefused(HOLD_NO_TURN, NOT_RUN % (
                    "%s: only the scout's turn holds a container, with `hk hold`, which gives the weigh's start itself "
                    "[%s]" % (tool.name, HOLD_NO_TURN)))
            self._hold_door(tool, host, args[tool.holds_container])
        key, r = (tool.name, host.name), None
        twin = False
        if tool.keep_detail and detail and not raw_args:
            with self._lock:
                twin = key not in self._running
                if twin:
                    self._running.add(key)
        try:
            run_id, r = self._run(tool, host, args, detail, on_output, False, case, by_hand=by_hand and case is None)
            self.apply(tool, host, run_id, r, self.clock(), scheduled=twin)
        finally:
            if twin:
                self._slot_free(tool, key, r)
        if tool.changes:
            self._mark_due(host.name)
        return r

    def _hold_door(self, tool, host, name):
        """HoldRefused unless the container `name` may be held on `host`: the inventory has an open container row by
        that exact name with no `exposed:*` flag, and no open CVE finding has its group key (hold_cve_key). Asked at each
        run, from the store as it is now; nothing is written."""
        rows = [r for r in self.store.inventory_rows(host=host.name, kinds=("container",), words=(name,))["rows"]
                if r["name"] == name]
        if not rows:
            raise HoldRefused(HOLD_UNKNOWN, NOT_RUN % (
                "%s: the inventory has no container %s on %s, so whether it is exposed can't be told; a hold needs its "
                "row, which the inventory's next run adds [%s]" % (tool.name, name, host.name, HOLD_UNKNOWN)))
        exposed = sorted({f for r in rows for f in (r["flags"] or "").split() if f.startswith("exposed:")})
        if exposed:
            raise HoldRefused(HOLD_EXPOSED, NOT_RUN % (
                "%s: %s on %s is exposed (%s), and an exposed container is never held "
                "[%s]" % (tool.name, name, host.name, ", ".join(exposed), HOLD_EXPOSED)))
        key = hold_cve_key(name)
        if self.store.open_finding(CVE_TOOL, host.name, key) is not None:
            raise HoldRefused(HOLD_CVE, NOT_RUN % (
                "%s: %s on %s has an open CVE finding (%s), and a hold never delays its fix [%s]"
                % (tool.name, name, host.name, key, HOLD_CVE)))

    def hold(self, case_id, host_name, container, reason):
        """`hk hold` (`POST /api/hold`): one container held out of tonight's update for the scout turn running on
        `case_id`, by HOLD_TOOL through run_now's door, as that turn's own run (its row names the case; not `by_hand`;
        `via_hold`). The door refuses every other run that names a case, so a turn's hold reaches the tool only through
        here. Returns the tool's words for the hold it wrote. HoldRefused, its code in its words and in `code`, for:
        - `no_scout_turn`: the case is no open scout case with a turn at work (`scout_turn_on`, hk suggest's test too);
        - `not_scheduled`: no `[scout] at`, so no weigh was due before a night's run;
        - `bad_reason`: a reason with nothing in it once it is one line;
        - the door's (`hold_*`), and the tool's own (its `fail [hold:<code>]` line: `run_started`, `left_out`, ...);
        - `bad_argument`: an argument resolve_args or the tool refused (a ValueError, or the tool's exit 2);
        - `run_failed`: a run that did not end well, or ended with no status line of the tool's: whether anything is
          held is then not known.
        LookupError for a host the tool doesn't run on (ToolOff, a LookupError, when it is off).
        The weigh's start is the server's, never an argument: when the scheduled weigh the case belongs to was due
        (`weigh_due` of `[scout] at`), so a turn that began late, or a person's by day, has its holds refused once that
        night's run has started, and none of its holds reaches a later night. The reason is made one line and redacted of
        the config's secrets and scrub's patterns before it reaches the hold file, as every stored line is."""
        case = self.store.case(case_id) if isinstance(case_id, int) else None
        if not scout_turn_on(case):
            raise HoldRefused(HOLD_NO_TURN, "only a running scout turn holds a container: name its case in HK_CASE [%s]"
                              % HOLD_NO_TURN)
        at = self.config.scout.at
        if at is None:
            raise HoldRefused(HOLD_NO_AT, "the scout has no daily time ([scout] at), so no weigh was due before a night's "
                                          "run, and a hold is for the night after one [%s]" % HOLD_NO_AT)
        start = weigh_due(case["opened"], at, self.zone)
        why = scrub.redact(one_line(clean_text(reason if isinstance(reason, str) else "")), self.config.secrets()).strip()
        if not why:
            raise HoldRefused(HOLD_BAD_REASON, "a hold needs its reason: one line on what would go wrong tonight, and "
                                               "what to do first [%s]" % HOLD_BAD_REASON)
        try:
            r = self.run_now(HOLD_TOOL, host_name, {"container": container, "reason": why, "weigh_start": "%d" % start},
                             False, lambda text: None, by_hand=False, confirm=True, case=case_id, via_hold=True)
        except HoldRefused:
            raise
        except ValueError as e:    # resolve_args' ArgError: a container left out, say
            raise HoldRefused(HOLD_BAD_ARGUMENT, "%s [%s]" % (e, HOLD_BAD_ARGUMENT)) from None
        if r.exit == 2 and not r.timed_out and not r.unreachable:    # the tool's own refusal of an argument
            raise HoldRefused(HOLD_BAD_ARGUMENT, "%s refused an argument: %s [%s]" % (HOLD_TOOL, r.reason or "exit 2",
                                                                                      HOLD_BAD_ARGUMENT))
        if r.ok:
            for f in parse(r.output).findings:
                key = f.key if isinstance(f.key, str) else ""
                if f.level == "fail" and key.startswith("hold:") and key[len("hold:"):]:
                    code = key[len("hold:"):]
                    raise HoldRefused(code, "%s [%s]" % (f.text, code))
                if f.level == "ok" and key == "hold":
                    return f.text
        said = (r.reason or "it failed") if not r.ok else "no status line housekeepd reads"
        raise HoldRefused(HOLD_RUN_FAILED, "%s did not end well (%s): whether the container is held is not known [%s]"
                          % (HOLD_TOOL, said, HOLD_RUN_FAILED))

    def _mark_due(self, host_name, skip=None):
        """Every scheduled instance on the host is due now; one that is running starts again once it ends."""
        with self._lock:
            for t, h in self.instances():
                key = (t.name, h.name)
                if h.name == host_name and key != skip:
                    self.next_due[key] = 0
                    if key in self._running:
                        self._rerun.add(key)

    # -- applying a run ----------------------------------------------------------------------------

    def apply(self, tool, host, run_id, r, now, scheduled=True):
        """Records the run; a scheduled run also updates the card and the findings (not while stopping).
        Never raises."""
        try:
            if self.stopping:
                self.store.finish_run(run_id, dataclasses.replace(r, reason=STOPPED))
                return
            self.store.finish_run(run_id, r)
            if not scheduled:
                return
            here = tool.run_on == "local"    # it ran on this host: it says nothing about `host`
            with self._lock:
                last = self.store.latest(tool.name, host.name)
                if last and last["run_id"] is not None and last["run_id"] > run_id:    # a newer run was applied while this
                    return    # one ran (a Resolve check's, say): this older read of the host must not undo what that found
                if self._tool_left(tool.name):    # while it ran: nothing would ever close what this opens
                    return
                if r.unreachable and not here:
                    self._apply_unreachable(tool, host, r, now)
                    return
                if r.exit is not None and not here:    # the host answered: not "cannot start", nor a run the core killed
                    self._reached(tool, host, now)
                if r.ok or r.incomplete:
                    self._apply_ok(tool, host, run_id, r, now)
                else:
                    self._set_grey(tool, host, r.reason or "failed", now)
        except Exception as e:
            self._error(tool, host, e, now)

    def _apply_ok(self, tool, host, run_id, r, now):
        """A run that printed its findings. One that can't say a finding is gone (_could_not_tell: an incomplete run,
        exit 3, a source did not answer; or one cut off at the output cap) counts what it printed, new and changed
        findings alike, but acts on no absence (`unsure`, asked at three places below): it closes nothing for being
        missing and moves no miss streak, drops no group member and no inventory row. What the silent source, or the
        output past the cut, would have shown is not known to be gone. The card of a cut run says so first (CUT_NOTE):
        an incomplete run's own text names its silent source. A group's level and the open case's buttons follow what
        it printed, as for a whole run. A key the run says it could not look at (an
        `unknown [<key>]` line, `_could_not_tell_about`) is the same for that one finding alone: it neither closes nor
        moves its miss streak, and the rest of the run counts as whole. The key is a finding's own (or the form
        `<prefix>:*/*`): a group's key holds the group's row and its members, those the run did not print among them,
        also when it prints some (the group then shows what was printed); the key of one member of a group holds
        nothing. No shipped tool prints `unknown` for a member.
        A run stores its first METRICS_MAX metrics, and opens no finding past FINDINGS_MAX open ones for its tool and
        host, security findings counted apart. A finding with no room is on the card alone until there is some. The bound
        takes nothing from a whole run: what such a run does not print closes as ever and makes that room (a cut run
        closes nothing, so it makes none). The card says each of these on its first lines, the cut first: at the end, a
        block the run left open would take the line in.
        On the host housekeepd runs on, a watch's run that could not ask what it is for (_unread) is applied like any
        other, but it ends no silence: the row keeps the time of the first run in a row that failed or was such a one
        (`grey_since`; with no reason, as the card isn't grey), and the watch is silent once that is WATCHES' time ago. That
        host alone, so that a list nobody can read is one push: what another host lacked is its card's and its note's."""
        unsure = _could_not_tell(r)    # an ok or incomplete run: incomplete, cut off, or ""
        parsed = parse(r.output)
        said, metrics = CUT_NOTE if r.truncated else "", dict(list(parsed.metrics.items())[:METRICS_MAX])
        if metrics:
            self.store.add_samples(tool.name, host.name, metrics, now)
        if len(parsed.metrics) > METRICS_MAX:
            said += "{{dim:metrics: %d in this run, the first %d kept}}\n\n" % (len(parsed.metrics), METRICS_MAX)
        current = _printed(parsed)
        rows = {row["ident"]: row for row in self.store.open_findings()
                if row["tool"] == tool.name and row["host"] == host.name}
        expected = self._baseline(tool, host, current, rows, r.incomplete, now)
        groups = _fold(current)
        # The bound, on what would open now, so after the baseline and the fold: what is open already, a group's members
        # and what the baseline rules no finding take no room. Security findings have a room of their own, so plain ones
        # never take the place of one that would push
        room = {security: FINDINGS_MAX - sum((row["kind"] == "security") == security for row in rows.values())
                for security in (False, True)}
        left = 0
        for ident, f in list(current.items()):
            if ident not in rows:
                room[f.kind == "security"] -= 1
                if room[f.kind == "security"] < 0:
                    del current[ident]
                    left += 1
        if left:
            said += ("{{dim:findings: %d of this run not opened: at most %d plain and %d security findings are open at "
                     "once}}\n\n" % (left, FINDINGS_MAX, FINDINGS_MAX))
        unread, since = _unread(tool, parsed) if host.local else None, None
        if unread is not None:
            since = (self.store.latest(tool.name, host.name) or {}).get("grey_since") or now
        self.store.set_latest(tool.name, host.name, run_id, said + r.output, now, since, None, detail=r.detail, exit=r.exit)
        self._unsure[(tool.name, host.name)] = unsure    # always the answer of the run latest.run_id names
        if r.rows is not None and tool.name == INVENTORY_TOOL:    # another tool's block can't close the host's rows
            self.store.inventory_apply(host.name, r.rows, r.rows_whole and not unsure, now)
        grey = rows.get(GREY)
        if unread is not None and self._silent(tool, host, since, grey, now, True):
            self._say_silent(tool, host, since, unread, grey, "fail", now)
        elif grey is not None:
            self._close(grey, now)
        fixes = {(tool.name, host.name): _by_finding(parsed.actions)}    # read once, however many findings it printed
        quick = tool.every is not None and tool.every >= NO_DEBOUNCE_EVERY_S
        for ident, f in current.items():
            self._observe(tool.name, host.name, ident, rows.get(ident), key=f.key, level=f.level, text=f.text,
                          now=now, kind=f.kind, hold=f.hold if f.kind == "hog" else None,
                          debounce=not (quick and f.kind == "security"), members=groups.get(ident), fixes=fixes)
            if ident in groups:
                self.store.set_group(tool.name, host.name, ident, [m.ident for m in groups[ident]],
                                     not _could_not_tell_about(ident, unsure, parsed))
        for ident, row in rows.items():
            if ident in expected:
                self._close(row, now, resolve=False)    # an Expected item never counts as missing: it goes quietly
                continue
            if ident in current or _core_ident(ident) or _could_not_tell_about(ident, unsure, parsed):
                continue
            missing = row["missing_streak"] + 1
            if missing >= DEBOUNCE_RUNS:
                self._close(row, now)
            else:
                self.store.update_finding(row["id"], missing_streak=missing, seen_streak=0)
        self._auto_fixes(tool, host, fixes[tool.name, host.name], current, now)

    def _auto_fixes(self, tool, host, fixes, current, now):
        """The safe list looks at each warn or fail this run shows, with this run's buttons for it (its own, never
        older ones; none is still a look: a problem that came back pauses its entry only when the run shows the entry's
        own button, or none), and each auto-run it starts goes on a thread of its own: it never waits for triage."""
        for ident, f in current.items():
            if f.level not in ("warn", "fail"):
                continue
            buttons = buttons_for(fixes.get(ident, ()), host.name, ident)
            try:
                start = self.safe.consider(tool, host, self.store.open_finding(tool.name, host.name, ident), buttons,
                                           now)
            except Exception as e:    # the card's run stands whatever becomes of the safe list
                self._log("the safe list on %s %s" % (host.name, ident), e)
                continue
            if start is not None:
                self.start_worker(self._auto_work, (start,), "hk-autofix")

    def _auto_work(self, start):
        """An approved fix runs by itself, confirmed; its result goes back to the safe list. While housekeepd stops,
        the run is left as it is: the next start judges it by its finding."""
        try:
            r = self.run_now(start["tool"], start["host"], start["args"], False, None, by_hand=False, confirm=True)
            outcome = ("host down", r.reason or "unreachable") if r.unreachable else fix_result(r, self.config.secrets())
        except Exception as e:    # the tool went away, its args no longer pass, ...
            r, outcome = None, ("could not run", _reason_cut(e, self.config.secrets()) or type(e).__name__)
        if self.stopping:
            return
        try:
            with self._lock:
                self.safe.run_done(start["run"], r, outcome, self.clock())
        except Exception as e:
            self._log("the auto-fix result of safe run %d" % start["run"], e)

    def _baseline(self, tool, host, current, rows, incomplete, now):
        """The security baseline (docs/design.md) for this run's `security` findings, which it rewrites in `current`:
        - the first complete run of (tool, host) stores every one as a `known` item, once (the meta key says when);
        - a known item is a plain finding at its `known` level, or no finding at all when that is `hide`; a seen one
          that is not open as a security finding ("new means not seen before") is the same at its `again` level, which
          is how a finding that closed wrongly comes back: amber, with no case and no push;
        - an expected item is no finding (its idents are returned: an open row of one closes quietly);
        - anything else is new: it stays a security finding, and its case marks the item seen (_observe).
        A group's member is ruled as any line, by its group's open row; _fold makes one finding of what is left.
        Until the baseline is taken (only incomplete runs so far) every one is treated as known."""
        sec = {i: f for i, f in current.items() if f.kind == "security"}
        mark = "baseline:%s:%s" % (tool.name, host.name)
        taken = self.store.meta_get(mark) is not None
        if not taken and not incomplete:
            for ident, f in sec.items():
                if self.store.item(tool.name, host.name, ident) is None:
                    self.store.set_item(tool.name, host.name, ident, "known", f.text, now)
            self.store.meta_set(mark, repr(now))
            taken = True
        expected = set()
        for ident, f in sec.items():
            item = self.store.item(tool.name, host.name, ident) if taken else None
            state = item["state"] if item else ("known" if not taken else None)
            row = rows.get(f.group or ident)
            ruling = _ruling(state, f, row)
            if ruling == "expected":
                expected.add(ident)
                del current[ident]
            elif ruling == "hide":
                del current[ident]
            elif ruling:
                current[ident] = dataclasses.replace(f, level=ruling, kind="")
        return expected

    def _reached(self, tool, host, now):
        """A run the host answered (any exit; the wrapper's timeout is 124) proves it is up, whatever the tool did. A run
        that never came back, so that the core killed it, proves nothing."""
        self._last_ok[host.name] = now
        self._missed.pop((tool.name, host.name), None)
        down = self._find(HOSTS_TOOL, host.name, UNREACHABLE)
        if down and self._close(down, now):
            # what missed the host during the outage says nothing of its next run, which may be cut again
            self._missed = {key: at for key, at in self._missed.items() if key[1] != host.name}
            self._mark_due(host.name, skip=(tool.name, host.name))    # its other cards refresh at once

    def _alone(self, key, now):
        """True when the instance `key`'s runs have missed its host for UNREACHABLE_AFTER_S while the host answered other
        runs within that time: the host is there, and these runs are its own trouble, not a host that may just have gone."""
        return (now - self._missed.get(key, now) >= UNREACHABLE_AFTER_S
                and now - self._last_ok.get(key[1], self.started) < UNREACHABLE_AFTER_S)

    def _apply_unreachable(self, tool, host, r, now):
        key = (tool.name, host.name)
        self._missed.setdefault(key, now)
        self._set_grey(tool, host, r.reason or "unreachable", now, answered=self._alone(key, now))
        row = self._find(HOSTS_TOOL, host.name, UNREACHABLE)
        if row is None and now - self._last_ok.get(host.name, self.started) < UNREACHABLE_AFTER_S:
            return
        reason = (r.reason or "").removeprefix("unreachable:").strip() or "no answer"
        self._observe(HOSTS_TOOL, host.name, UNREACHABLE, row, key=UNREACHABLE,
                      level="warn" if host.may_be_off else "fail",
                      text="unreachable from %s (%s)" % (self.here or "housekeepd", reason), now=now, debounce=False)
        if row is None:    # one finding per host: its cards' grey warnings go, but one that pushed stays for its "Resolved"
            for other in self.store.open_findings():
                if other["host"] == host.name and other["ident"] == GREY and not other["pushed"]:
                    self._close(other, now, resolve=False)

    def _set_grey(self, tool, host, reason, now, *, answered=True):
        """Keeps the last good output, marks the card grey and, after GREY_WARN_S, opens the grey warning
        (not while the host is unreachable: its one host finding says it all). A tool that cannot reach a host
        other tools still reach (its login's key refused) warns this way too. For one of WATCHES that is silent (_silent) it
        is a fail: a rule case, which pushes once, and "Resolved" with its next run that ends the silence."""
        latest = self.store.latest(tool.name, host.name) or {}
        since = latest.get("grey_since") or now
        self.store.set_latest(tool.name, host.name, latest.get("run_id"), latest.get("output"),
                              latest.get("updated"), since, reason, detail=latest.get("detail"), exit=latest.get("exit"))
        if now - since > GREY_WARN_S and self._find(HOSTS_TOOL, host.name, UNREACHABLE) is None:
            prev = self._find(tool.name, host.name, GREY)
            silent = tool.name in WATCHES and self._silent(tool, host, since, prev, now, answered)
            self._say_silent(tool, host, since, reason, prev, "fail" if silent else "warn", now)

    def _say_silent(self, tool, host, since, reason, prev, level, now):
        self._observe(tool.name, host.name, GREY, prev, key=GREY, level=level, now=now,
                      text="%s: no fresh data for %s (%s)" % (self._label(tool), _lasted(now - since), reason),
                      debounce=level != "fail")    # an hour of failed runs is no blip

    def _silent(self, tool, host, since, prev, now, answered):
        """True when a watch's runs have failed, or could not ask what it is for (_unread), for its time in WATCHES on a host
        that answers: `since` the first of them, or the end of the host's last outage when that is later. A run that did not
        reach the host (`answered` false) makes no fail, as the host may just have gone, before its own finding says so; one
        that alone misses a host that answers is `answered` (_alone). `prev`, its open warning: a fail already said stays
        one."""
        if prev is not None and prev["level"] == "fail":
            return True
        if not answered:
            return False
        back = [f["closed"] for f in self.store.closed_findings(since) if f["host"] == host.name and f["ident"] == UNREACHABLE]
        return now - max([since, *back]) >= WATCHES[tool.name]

    def _error(self, tool, host, exc, now):
        self._log("%s on %s" % (tool.name, host.name), exc)
        try:
            with self._lock:
                if not self._tool_left(tool.name):
                    self._set_grey(tool, host, "housekeepd error: %s" % exc, now)
        except Exception as e:
            self._log("greying %s on %s" % (tool.name, host.name), e)

    @staticmethod
    def _log(what, exc):
        sys.stderr.write("housekeepd: %s: %s\n%s" % (what, exc, "".join(traceback.format_exception(exc))))

    # -- findings ----------------------------------------------------------------------------------

    def _find(self, tool, host, ident):
        return next((r for r in self.store.open_findings()
                     if r["tool"] == tool and r["host"] == host and r["ident"] == ident), None)

    def _observe(self, tool, host, ident, prev, *, key, level, text, now, debounce=True, expires=None, kind="",
                 hold=None, members=None, fixes=None):
        """One sighting of a finding. The streak counts consecutive sightings at the same level, so a
        finding that turns `fail` after a long `warn` still needs DEBOUNCE_RUNS sightings to push. `fixes` is the
        buttons of the run that shows it, as `_actions` caches them; without it they are read from the card's stored
        output, when a case asks. By `kind`:
        - "" (a card finding): a `fail` opens a rule case;
        - security (new, _baseline): a security case, at any level. `members`, for a group's finding, are its lines: a
          member with no item is new to the watch, and one its open case hasn't told is one more push (group_changed);
        - detector: a detector case (never pushed), or a rule case at `fail`;
        - hog: always a note, hidden until `hold` has passed and once judged harmless (_held); at the hold a hog case, at
          most one a day (HOG_AGAIN_S)."""
        if kind == "hog":
            level = "note"    # triage decides whether a hog pushes: never a warn or fail of its own
        fixes = {} if fixes is None else fixes

        def buttons(row):    # the card's current fix buttons for it
            card = {} if (tool, host) in fixes else {(tool, host): self.store.latest(tool, host) or {}}
            return self._actions(row, card, fixes)

        seen = prev["seen_streak"] + 1 if prev and prev["level"] == level else 1
        fid = self.store.upsert_finding(tool, host, ident, key=key, level=level, text=text, now=now,
                                        seen_streak=seen, missing_streak=0, expires=expires, kind=kind, hold=hold)
        if prev and (prev["text"] != text or prev["level"] != level) and self.cases.note_dismissed(prev):
            # a dismissed note in other words, or at another level, is a new one: shown again, and counted
            self.store.set_finding_case(fid, None)
        if prev and prev["kind"] == "detector" and prev["level"] != level and self.cases.closed_by_user(prev):
            self.store.set_finding_case(fid, None)    # the user's close was about the level it had then
        pushed = prev["pushed"] if prev else 0
        since = prev["first_seen"] if prev else now
        if prev and prev["case_id"] is not None:
            self.cases.finding_changed(fid, level, now)    # a rule case closes when its finding leaves fail
            # its open case takes the card's current buttons for it, from this run's output (refresh_actions)
            self.cases.refresh_actions(prev["case_id"], buttons(self.store.finding(fid)), now)
        passed = seen >= DEBOUNCE_RUNS or not debounce
        case_kind = None
        fresh = []
        if kind == "hog":
            case_kind = "hog" if now - since >= (hold or 0) and self._hog_due(fid, host, tool, ident, now) else None
        elif kind == "security":    # pushes once, however its case closes: never again once the item is seen
            lines = [(m.ident, m.text) for m in members] if members else [(ident, text)]
            fresh = [(k, t) for k, t in lines if self.store.item(tool, host, k) is None]
            case_kind = "security" if passed and fresh else None
        elif level == "fail":
            case_kind = "rule" if passed and not pushed else None
        elif kind == "detector":
            # not again once the user closed its case (read after the let-go above, so another level, or a dismissed
            # note's other words, still opens one)
            case_kind = "detector" if passed and not self.cases.closed_by_user(self.store.finding(fid)) else None
        if case_kind:
            # the case pushes (or not) within WAIT_S (cases.py); open_for_finding finds the open one
            row = self.store.finding(fid)
            self.cases.open_for_finding(row, case_kind, now, card=self._card_title(tool, host), actions=buttons(row))
            if case_kind == "security":
                for k, t in fresh:
                    self.store.set_item(tool, host, k, "seen", t, now)    # it has been new once
        if members:
            row = self.store.finding(fid)
            if row["case_id"] is not None:
                self.cases.group_changed(row["case_id"], row, [(m.ident, m.text) for m in members],
                                         {k for k, _ in fresh}, bool(case_kind), now)
        if level != "fail" and pushed:
            if self._resolve(prev, tool, host, text, since):
                self.store.set_pushed(fid, 0)

    def _hog_due(self, fid, host, tool, ident, now):
        """A hog past its hold opens a case unless it has one, or one closed less than HOG_AGAIN_S ago. A tap's `finding`
        case doesn't count: it gives way (open_for_finding)."""
        row = self.store.finding(fid)
        case = self.store.case(row["case_id"]) if row["case_id"] is not None else None
        if case is not None and case["closed"] is None and case["kind"] != FINDING_CASE:
            return False
        last = self.store.last_closed_case(host, "hog", "%s/%s" % (tool, ident))
        return last is None or now - last["closed"] >= HOG_AGAIN_S

    def _held(self, row, now):
        """A hog still inside its hold, or one the triage model judged harmless (CaseBook.hog_quiet): hidden from status, its
        card, the verdict and the digest's notes."""
        return row["kind"] == "hog" and (now - row["first_seen"] < (row["hold"] or 0) or self.cases.hog_quiet(row))

    # -- Expected ---------------------------------------------------------------------------------------

    def mark_expected(self, case_id, now):
        """The user tapped Expected on a case: its item, or every current member of its group, is expected from now on,
        its finding closes silently (no Resolved, even when it was pushed) and the case closes with the reason
        `expected`. LookupError when the case has no baseline item."""
        with self._lock:
            case = self.store.case(case_id)
            if case is None:
                raise LookupError("no case %r" % (case_id,))
            items = self.cases.expectable_items(case)
            if not items:
                raise LookupError("case %d has no baseline item to mark expected (or it is expected already)" % case_id)
            self.cases.expected(case_id, now)
            tool, _, ident = case["ident"].partition("/")
            self._expect_all(tool, case["host"], ident, items, now, done=case_id)

    def _expect_all(self, tool, host, ident, items, now, done=None):
        """`items` are expected from now on, and the open row of `ident` closes quietly, with its case when that isn't
        `done`: not the tapped case's own row, which may have closed long ago, with a plain one now showing it come back."""
        row = self._find(tool, host, ident)
        if row is not None:
            if row["case_id"] not in (None, done):
                self.cases.expected(row["case_id"], now)
            self._close(row, now, resolve=False)
        for item in items:
            self._expect_item(item, now)

    def expect(self, tool, host, key, now):
        """Expected by item, for one that has no case (a known listener such as Cockpit, a Security review's
        entry): the item is expected from now on, and its open finding and case close as mark_expected's do. A group's
        key marks every member not yet expected. A member's key marks that one, and its group stands with one fewer, unless
        it was the last: then the group goes as an item does. The tool and host are matched in any case, a listener's
        old port-only key names its one item on that port, and `cve:kev:<ID>` names every carrier's member of that CVE.
        Returns the key, the item's when it names one. LookupError when there is no such baseline item."""
        tool_name, host_name = self._item_names(tool, host)
        with self._lock:
            members = self.store.group_items(tool_name, host_name, str(key).strip())
            if members:
                self._expect_all(tool_name, host_name, str(key).strip(),
                                 [i for i in members if i["state"] != "expected"], now)
                return str(key).strip()
            keys = self._item_keys(tool_name, host_name, key)
            if not keys:
                raise self._no_item(tool_name, host_name, key)
            for k in keys:    # each in its own group: a carrier's members are its group
                item = self.store.item(tool_name, host_name, k)
                if any(i["key"] != item["key"] and i["state"] != "expected"
                       for i in self.store.group_items(tool_name, host_name, item["grp"])):
                    self._expect_item(item, now)
                else:
                    self._expect_all(tool_name, host_name, item["grp"] or item["key"], [item], now)
            return keys[0] if len(keys) == 1 else str(key).strip()

    def _item_keys(self, tool, host, key, state=None):
        """The keys of the items `key` names (in `state`, when given): the item of that key; for `cve:kev:<ID>`, that
        CVE's member on every carrier (`every_carrier`); for a listener's in its old form (OLD_KEYS: `listen:tcp/9090`), the
        one item that has it as its old key, when exactly one does. [] when none."""
        key = str(key).strip()
        mine = [i["key"] for i in self.store.items(host=host, state=state) if i["tool"] == tool]
        named = [k for k in mine if k == key]
        if named:
            return named
        if tool == CVE_TOOL and key.startswith("cve:kev:"):
            return [k for k in mine if every_carrier(k) == key]
        if any(key.startswith(p) and ":" not in key[len(p):] for p in OLD_KEYS):
            hits = [k for k in mine if old_key(k) == key]
            if len(hits) == 1:
                return hits
        return []

    @staticmethod
    def _no_item(tool, host, key):
        return LookupError("no baseline item %s on %s: %s" % (tool, host, str(key).strip()[:100]))

    def _expect_item(self, item, now):
        self.store.set_item(item["tool"], item["host"], item["key"], "expected", item["text"], now)
        self._run_soon(item["tool"], item["host"], EXPECT_SETTLE_S)    # its card counts the item expected

    def _item_names(self, tool, host):
        t = self._tool_named(tool)
        h = find_host(self.hosts, host)
        return t.name if t else str(tool).strip(), h.name if h else str(host).strip()

    def unexpect(self, tool, host, key):
        """Undo of Expected: the expected item, or each expected member of a group, is forgotten, so its next sighting
        counts it again, as new unless its case still lists it. True when there was one. A known or seen item nobody marked expected stays as it is (forgetting it
        would push a false "new"). The tool and host are matched in any case. LookupError when there is no such item, as
        expect() answers it: a mistyped name never reads as undone."""
        tool_name, host_name = self._item_names(tool, host)
        with self._lock:
            members = self.store.group_items(tool_name, host_name, str(key).strip())
            keys = [i["key"] for i in members] or self._item_keys(tool_name, host_name, key, "expected")
            if not keys and not self._item_keys(tool_name, host_name, key):
                raise self._no_item(tool_name, host_name, key)
            gone = any([self.store.delete_item(tool_name, host_name, k, state="expected") for k in keys])
            if gone:
                self._run_soon(tool_name, host_name, EXPECT_SETTLE_S)
            return gone

    @staticmethod
    def _entries(items, since):
        """{host: [{tool, key, text, since}]}: one entry an item, or a group's under its key: `<first text> and N more`."""
        groups = {}
        for i in items:
            groups.setdefault((i["host"], i["tool"], i["grp"] or i["key"]), []).append(i)
        out = {}
        for (host, tool, key), members in groups.items():
            more = " and %d more" % (len(members) - 1) if len(members) > 1 else ""
            out.setdefault(host, []).append({"tool": tool, "key": key, "text": members[0]["text"] + more,
                                             "since": since(members[0])})
        return out

    def expected_items(self):
        """{host: [{tool, key, text, since}]}: the items the user marked expected, with when."""
        return self._entries(self.store.items(state="expected"), lambda i: i["changed"] or i["first_seen"])

    # -- host notes --------------------------------------------------------------------------------------

    def known_items(self):
        """{host: [{tool, key, text, since}]}: the baseline items nobody marked expected that still show as a plain
        amber finding (a known listener such as Cockpit). A new item's security finding has its own case, and hidden
        known items (setuid files, login addresses) show nowhere: neither is listed."""
        shown = {(r["tool"], r["host"], r["ident"]) for r in self.store.open_findings() if r["kind"] != "security"}
        return self._entries([i for i in self.store.items() if i["state"] != "expected"
                              and ({(i["tool"], i["host"], i["grp"]), (i["tool"], i["host"], i["key"])} & shown)],
                             lambda i: i["first_seen"])

    def notes(self):
        """{"notes": {host: text} for every host, "expected": expected_items(), "known": known_items()}."""
        have = self.store.all_host_notes()
        with self._lock:
            known = self.known_items()
        return {"notes": {h.name: have.get(h.name, "") for h in self.hosts},
                "expected": self.expected_items(), "known": known}

    def _notes_host(self, host):
        """The configured host's name (any case of it). LookupError for an unknown host."""
        h = find_host(self.hosts, host)
        if h is None:
            raise LookupError("unknown host %r" % (str(host),))
        return h.name

    def set_notes(self, host, text, now, read=None):
        """Replaces a host's notes (any case of its name), edited from `read`, and gives them as stored (CaseBook.set_notes).
        LookupError for an unknown host, cases.TooLong over the limit, cases.NotesStale when they changed since `read`."""
        return self.cases.set_notes(self._notes_host(host), text, now, read)

    def append_notes(self, host, text, now):
        """Adds `text` as a new line to a host's notes (any case of its name), and gives them as stored. LookupError for an
        unknown host, cases.TooLong over the limit."""
        return self.cases.append_notes(self._notes_host(host), text, now)

    # -- one-tap fixes -------------------------------------------------------------------------------------

    def run_fix(self, code, now):
        """The tap on a fix button: uses the code (once) and runs exactly the fix it was issued for, confirmed, on a
        thread of its own; the result goes on the case and in a `fixresult` push. Returns the case id. The web route
        calls it through start_worker, so a closed engine refuses before the code is used. LookupError
        for an unknown code (an offer's code is not a fix code), PermissionError for one used or expired (FIX_GONE)
        or whose case's fix has changed since (FIX_CHANGED), RuntimeError(BUSY) while an auto-fix runs or is being
        checked for the case's problem, RuntimeError(FIXING) while another tapped fix runs for it (the code is kept
        in both); nothing runs. A restart the site's list refuses is stopped where every run is (run_now): the code
        is used, and the case and the result push say it failed, with NOT_RUN's words."""
        code = str(code)
        with self._lock:    # against an auto-fix starting in between: one problem, one fix
            known = self.store.fix_code(code)
            problem = self._problem(self.store.case(known["case_id"])) if known and known["kind"] == "fix" else None
            if problem is not None and self.store.safe_busy(*problem, now) is not None:
                raise RuntimeError(BUSY)    # the code stays unused: it works once the auto-fix is judged
            if problem is not None and problem in self._fixing:
                raise RuntimeError(FIXING)    # the code stays unused: one tapped fix at a time per problem
            row = self.store.use_fix_code(code, now)
            if row is None:
                if known is None or known["kind"] != "fix":
                    raise LookupError("no such fix")
                raise PermissionError(FIX_CHANGED if known["void"] == "changed" else FIX_GONE)
            if problem is not None:
                self._fixing.add(problem)    # no auto-fix for the same problem starts while this one runs
        self.store.add_line(row["case_id"], now, "fix", "fix started: %s" % row["label"])
        self.start_worker(self._fix_work, (row, problem), "hk-fix")
        return row["case_id"]

    def _problem(self, case):
        """(host, key) of the finding a case is about, or None."""
        f = self.store.finding(case["finding_id"]) if case and case.get("finding_id") is not None else None
        return (f["host"], f["ident"]) if f is not None else None

    def _fix_work(self, row, problem=None):
        cid, label = row["case_id"], row["label"]
        try:
            args = json.loads(row["args"] or "{}")
            r = self.run_now(row["tool"], row["host"], args if isinstance(args, dict) else {}, False, None,
                             by_hand=False, confirm=True)
            output = r.output
            state, reason = fix_result(r, self.config.secrets())
        except Exception as e:    # the tool went away, its args no longer pass, ...
            output, state, reason = "", "failed", _reason_cut(e, self.config.secrets()) or type(e).__name__
        finally:
            if problem is not None:
                with self._lock:
                    self._fixing.discard(problem)
        now = self.clock()
        text = "%s worked" % label if state == "worked" else "%s %s: %s" % (label, state, reason)
        try:
            detail = scrub.cut(output, EXCERPT_MAX, self.config.secrets()) if output else None
            self.store.add_line(cid, now, "fix", text, detail=detail)
            case = self.store.case(cid) or {}
            offer = None
            if state == "worked":    # only a fix that worked earns a safe-list offer (not "not confirmed")
                try:
                    offer = self.safe.offer_for_fix(self._fix_of_code(row, case), now)
                except Exception as e:    # the result push goes out whatever became of the offer
                    self._log("offering the fix of case %d for the safe list" % cid, e)
            if self.notifier is not None:    # the tap was the approval: this push counts toward the rate limit
                page = self.config.page_url
                body = [case.get("title") or label] + ([offer["words"]] if offer else [])
                actions = self._offer_actions(offer, cid)
                if state != "worked" and case:
                    try:
                        ask = self.cases._ask_action(case, now)
                    except Exception as e:    # the result push goes out whatever became of its button
                        self._log("offering Ask Claude on case %d" % cid, e)
                    else:
                        actions = [*(actions or ()), ask] if ask else actions
                self.notifier.queue("fixresult", "%s: %s" % (row["host"], text), "\n".join(body),
                                    PRIORITY["fixresult"], click=page + "#case/%d" % cid if page else None,
                                    actions=actions, case_id=cid)
        except Exception as e:
            self._log("recording the fix of case %d" % cid, e)

    @staticmethod
    def _fix_of_code(row, case):
        """The safe list's view of a fix code that ran (SafeList.offer_for_fix)."""
        args = json.loads(row["args"] or "{}")
        return {"host": case.get("host"), "finding_tool": row["finding_tool"], "finding_key": row["finding_key"],
                "finding_text": row["finding_text"], "card": row["card"], "fix_tool": row["tool"],
                "fix_host": row["host"], "args": args if isinstance(args, dict) else {}, "label": row["label"],
                "source": row["source"], "case_id": row["case_id"], "run_id": None}

    def _offer_actions(self, offer, cid):
        """The result push's button for an offer: it approves (fix_buttons "http"), or opens the case, whose page
        approves ("view"). None without an offer or a page_url."""
        page = self.config.page_url
        if offer is None or not page:
            return None
        if self.config.fix_buttons == "view":
            return [{"label": offer["button"], "url": page + "#case/%d" % cid, "method": "VIEW"}]
        return [{"label": offer["button"], "url": urllib.parse.urljoin(page, "api/safe/" + offer["code"]),
                 "method": "POST"}]

    def run_from_finding(self, tool_name, host_name, raw_args, detail, on_output, finding, *, confirm=False,
                         case=None, page=False):
        """A run from a finding's button on the home page (`/api/run` with `for`): (its result, an offer or None).
        The run goes ahead as run_now's would (a `changes` tool needs `confirm`: `for` never implies it). It can lead
        to an offer only when the finding ({tool, host, key}) is open, one of its card's current buttons is this very
        fix (tool, host and canonical arguments), and the fix worked; SafeList.offer_for_fix decides the rest.
        ValueError(NOT_RUN) from run_now's door for a restart the site's list refuses now, even if the button was drawn
        before the list named the unit: nothing ran, so no offer follows. The finding goes on to that door, which runs
        a `person_only` tool only for this very button on the open finding, from a request that names no case, and a
        `page_only` tool only for a request the page made (`page`, passed on). RuntimeError(BUSY) while an auto-fix
        runs or is being checked for the finding, RuntimeError(FIXING) while another tapped fix runs for it (as
        run_fix); nothing runs.
        While it runs, the finding's problem is in `_fixing`, so no auto-fix for it starts (as run_fix)."""
        fix = self._button_fix(tool_name, host_name, raw_args, finding)
        f_host = find_host(self.hosts, str(finding.get("host") or ""))
        problem = (f_host.name, str(finding.get("key"))) if f_host is not None else None
        if problem is not None:
            with self._lock:    # as run_fix: one problem, one fix
                if self.store.safe_busy(*problem, self.clock()) is not None:
                    raise RuntimeError(BUSY)    # nothing runs
                if problem in self._fixing:
                    raise RuntimeError(FIXING)    # nothing runs: one tapped fix at a time per problem
                self._fixing.add(problem)    # no auto-fix for the same problem starts while this one runs
        try:
            r = self.run_now(tool_name, host_name, raw_args, detail, on_output, by_hand=False, confirm=confirm,
                             case=case, finding=finding, page=page)
        finally:
            if problem is not None:
                with self._lock:
                    self._fixing.discard(problem)
        return r, self._offer_run(fix, r)

    def _offer_run(self, fix, r):
        """The safe-list offer a run earned: `fix` is what _button_fix said of it before it ran (None: no button's), `r`
        its result. None when it earned none."""
        if fix is None or fix_result(r)[0] != "worked":
            return None
        try:
            return self.safe.offer_for_fix({**fix, "run_id": r.run_id}, self.clock())
        except Exception as e:    # the run's result stands whatever became of the offer
            self._log("offering a run of %s for the safe list" % r.tool, e)
            return None

    def run_in_turn(self, case_id, tool_name, host_name, raw_args, detail, on_output, **how):
        """A Claude turn's `hk run` (`/api/run` naming the case hk sends), as run_now runs it. When it is the current button
        of that case's own open finding, and it worked, the case gets the safe-list offer that a tap on the button earns:
        a fix the user had Claude make can be learned too, and it still takes their one tap. The turn is told nothing of
        it."""
        case = self.store.case(case_id)
        f = self.store.finding(case["finding_id"]) if case and case["finding_id"] is not None else None
        fix = None    # read before the run: the card runs again after it, and its button may be gone
        if f is not None and f["closed"] is None:
            fix = self._button_fix(tool_name, host_name, raw_args, {"tool": f["tool"], "host": f["host"], "key": f["ident"]})
        r = self.run_now(tool_name, host_name, raw_args, detail, on_output, case=case_id, **how)
        self._offer_run(fix and {**fix, "case_id": case_id}, r)
        return r

    def _button_fix(self, tool_name, host_name, raw_args, finding):
        """The safe list's view of the run when it is one of the open finding's current buttons, else None."""
        tool = self._tool_named(tool_name)
        f_host = find_host(self.hosts, str(finding.get("host") or ""))
        if tool is None or f_host is None or not isinstance(raw_args, dict):
            return None
        hosts = self._hosts_of(tool)
        run_host = find_host(self.hosts, host_name) if host_name else (hosts[0] if len(hosts) == 1 else None)
        f_tool = self._tool_named(finding.get("tool"))
        row = self.store.open_finding(f_tool.name if f_tool else str(finding.get("tool")), f_host.name,
                                      str(finding.get("key")))
        if row is None or run_host is None:
            return None
        latest = {(row["tool"], row["host"]): self.store.latest(row["tool"], row["host"]) or {}}
        want = (tool.name, run_host.name, toolspec.canonical_args(raw_args))
        for a in self._actions(row, latest, {}):
            if (a["tool"], a["host"], toolspec.canonical_args(a["args"])) == want:
                return {"host": row["host"], "finding_tool": row["tool"], "finding_key": row["ident"],
                        "finding_text": row["text"], "card": self._card_title(row["tool"], row["host"]),
                        "fix_tool": tool.name, "fix_host": run_host.name, "args": a["args"],
                        "label": toolspec.fix_label(tool, tool.name, a["args"], known=self.config.secrets()),
                        "source": "card",
                        "case_id": row["case_id"]}
        return None

    def _run_soon(self, tool_name, host_name, wait=0):
        """The (tool, host) instance is due now, or `wait` s from now, each call from its own time, so many in a row are one
        run; a running one starts again once it ends (as _mark_due)."""
        with self._lock:
            key = (tool_name, host_name)
            self.next_due[key] = self.clock() + wait if wait else 0
            if key in self._running:
                self._rerun.add(key)

    def _close(self, row, now, resolve=True, off=""):
        """Closes the finding and its case (every close goes through here, but that of an event's note which CaseBook._suffix
        ends), after its "Resolved" push when it was pushed and `resolve` (a finding that departed or expired closes
        silently). A push that cannot be queued leaves it open, so the next run tries again. `off` (the reason) says the finding's tool was turned off:
        nothing got better, the close is marked on its row (`closed_off`), and the case, the digest and an auto-fix
        being checked or running do not call it fixed. True when it closed."""
        if resolve and row["pushed"] and not self._resolve(row, row["tool"], row["host"], row["text"],
                                                           row["first_seen"]):
            return False
        self.store.close_finding(row["id"], now, off=off)
        try:
            # an auto-fix being checked for it worked (or, `off` or quietly, was not checked): before its case closes
            self.safe.finding_closed(row, now, off=bool(off), unseen=not resolve)
        except Exception as e:
            self._log("the safe list on closing finding %d" % row["id"], e)
        try:
            self.cases.finding_closed(row["id"], now, gone=resolve, off=off)    # a cleared security item still pushes
        except Exception as e:    # the finding is closed whatever becomes of its case
            self._log("closing the case of finding %d" % row["id"], e)
        return True

    def _resolve(self, row, tool, host, text, since):
        """A pushed fail has cleared. "Resolved" follows only a fail push that reached the phone (sent, or merged
        into a summary); one still queued is cancelled instead, and one that failed, was refused or held, or went
        nowhere (ntfy off) gets nothing. True when the finding's pushed mark may go."""
        if self.notifier is not None and row["push_id"] is not None:
            if self.notifier.withdraw(row["push_id"]) not in ("sent", "merged"):
                return True
        return bool(self._push("resolved", tool, host, text, since, row["case_id"]))

    def _push(self, kind, tool, host, text, since, case_id):
        """Queues a push: its id (True when there is no notifier), or None (logged) when the notifier fails. A
        failed push never greys a card. `case_id`, the case whose alert this ends, says what it is about
        (Notifier._stale)."""
        if self.notifier is None:
            return True
        title = "%s%s: %s" % ("Resolved: " if kind == "resolved" else "", host, text)
        at = datetime.datetime.fromtimestamp(since, self.zone).strftime("%H:%M")
        lines = ["%s · since %s" % (self._card_title(tool, host), at), self.config.page_url]
        try:
            return self.notifier.queue(kind, title, "\n".join(x for x in lines if x), PRIORITY[kind],
                                       case_id=case_id) or True
        except Exception as e:
            self._log("queueing a %s push" % kind, e)
            return None

    def _expire(self, now):
        """Expired (event) findings close silently."""
        for row in self.store.open_findings():
            if row["expires"] is not None and row["expires"] <= now:
                self._close(row, now, resolve=False)

    # -- events ------------------------------------------------------------------------------------

    def on_event(self, client, payload, now):
        """An event (a firewatcher capture): stored, shown as a note for EVENT_KEEP_S, and a capture case opened,
        which triage judges and which pushes within WAIT_S by the rules (cases.py); nothing is pushed here. One that says
        again what a waiting capture said joins its case instead (CaseBook.join_event), with no note of its own. When it
        cannot be stored this raises, so the sender is told and can push it itself. `always_notify` (older senders:
        `push`) says the capture always pushes; `excerpt` is the capture's text, cut at EXCERPT_MAX bytes. A client past
        EVENTS_DAY_MAX is refused too (TooManyEvents), so a sender gone wrong doesn't fill the store.
        Its host is the one `client`, the token's name in the config, stands for (_client_host). The host the payload
        names decides nothing: the case's first line quotes it when it names another."""
        if not isinstance(payload, dict):
            raise ValueError("an event is a JSON object")
        title = payload.get("title")
        if not isinstance(title, str) or not title.strip():
            raise ValueError("title: required text")
        fields = {}
        for name, default in (("host", ""), ("body", ""), ("source", "firewatcher"), ("excerpt", "")):
            value = payload.get(name, default)
            if value is None and name == "excerpt":
                value = ""
            if not isinstance(value, str):
                raise ValueError("%s: expected text" % name)
            fields[name] = value.strip() if name in ("host", "source") else value
        always = payload.get("always_notify", payload.get("push", True))
        if not isinstance(always, bool):
            raise ValueError("%s: expected true or false" % ("always_notify" if "always_notify" in payload else "push"))
        watched, sent = self._client_host(client), fields["host"]
        host = watched.name if watched else client
        named = find_host(self.hosts, sent)
        own = named == watched if watched else sent == client
        title = title.strip()
        # the core adds "<host>: " itself (firewatcher's titles carry it); a name that is another watched host's stays
        for prefix in (host, sent if watched and named in (None, watched) else ""):
            rest = title[len(prefix) + 1:].strip() if prefix else ""
            if rest and title[:len(prefix) + 1].lower() == prefix.lower() + ":":
                title = rest
                break
        source = fields["source"] or "firewatcher"
        excerpt = scrub.cut(fields["excerpt"], EXCERPT_MAX, self.config.secrets())
        stored = {k: v for k, v in payload.items() if k != "excerpt"}    # the excerpt is kept on the case
        with self._lock:
            if self.store.events_of(client, now - 86400) >= EVENTS_DAY_MAX:
                self.events_refused[client] = now
                raise TooManyEvents("%s has sent %d events in 24 h: this one is not taken" % (client, EVENTS_DAY_MAX))
            eid = self.store.add_event(now, client, source, host, title, fields["body"], always, stored)
            if self.cases.join_event(host, title, fields["body"], excerpt, always, now, client=client,
                                     sent_host="" if own else sent) is not None:
                return eid    # the case it joined has its note
            fid = self.store.upsert_finding(source, host, "event:%d" % eid, key="event:%d" % eid, level="note",
                                            text=title, now=now, seen_streak=1, missing_streak=0,
                                            expires=now + EVENT_KEEP_S)
            self.cases.open_for_event(eid, host, title, fields["body"], excerpt, always, now, finding_id=fid,
                                      client=client, sent_host="" if own else sent)
        return eid

    def _client_host(self, client):
        """The watched host an event client stands for: the one its name in `[tokens]` names, whole or before its last
        `-` (`vps-firewatcher`), or None."""
        return find_host(self.hosts, client) or find_host(self.hosts, client.rpartition("-")[0])

    # -- status --------------------------------------------------------------------------------------

    def finding_case(self, finding_id, now):
        """The case a person's Look into it on this finding goes to: the one it has (open or closed), else a new `finding`
        case. One lock around the read and the opening, so two taps reach one case. LookupError when there is no such
        finding, or it has closed."""
        with self._lock:
            row = self.store.finding(finding_id)
            if row is None:
                raise LookupError("no finding %d" % finding_id)
            if row["closed"] is not None:
                raise LookupError("finding %d has closed: there is nothing to look into now" % finding_id)
            if row["case_id"] is not None:
                return row["case_id"]
            latest = {(row["tool"], row["host"]): self.store.latest(row["tool"], row["host"]) or {}}
            return self.cases.open_for_finding(row, FINDING_CASE, now, card=self._card_title(row["tool"], row["host"]),
                                               actions=self._actions(row, latest, {}))

    def dismiss_case(self, case_id, now, reason="", by=USER):
        """Dismiss on one case: dismiss_cases([case_id]) is True when this tap closed something, the case or its note."""
        return bool(self.dismiss_cases([case_id], now, reason, by))

    def dismiss_finding(self, finding_id, now, reason="", by=USER):
        """Dismiss on a note's own row, which needs no case to name: (the case id, True when this tap closed something).
        A finding whose case is open goes through that case, whose own rule answers (dismiss_cases: a refusal comes back as
        its ValueError), as does one whose closed case still stands for the note (a second tap: `already`). A finding with
        no case, or a closed one of another way, asks cases.note_refused, and a tool's note gets the `finding` case a Look
        into it would open (open_for_finding: decided, no triage, it never pushes), closed at once by the Dismiss. Either
        way the closed case stays linked to the note, which then leaves the page, the counts and the digest until it goes
        (CaseBook.note_dismissed). A warn's or a fail's row has none, as the status's `dismiss` says (_dismisses),
        whatever its case takes: a person's own look at it is dismissed on the case, and the finding stays.
        LookupError: no such finding, or it has closed. ValueError: no Dismiss takes it, why."""
        with self._lock:
            row = self.store.finding(finding_id)
            if row is None:
                raise LookupError("no finding %d" % finding_id)
            if row["closed"] is not None:
                raise LookupError("finding %d has closed: there is nothing to dismiss now" % finding_id)
            if row["level"] != "note":
                raise ValueError(note_refused(row))
            case = self.store.case(row["case_id"]) if row["case_id"] is not None else None
            if case is not None and (case["closed"] is None or self.cases.dismiss_refused(case) is None):
                cid = case["id"]    # dismiss_cases asks its own rule
            else:
                refused = note_refused(row)
                if refused:
                    raise ValueError(refused)
                latest = {(row["tool"], row["host"]): self.store.latest(row["tool"], row["host"]) or {}}
                cid = self.cases.open_for_finding(row, FINDING_CASE, now, card=self._card_title(row["tool"], row["host"]),
                                                  actions=self._actions(row, latest, {}))
        return cid, bool(self.dismiss_cases([cid], now, reason, by))

    def dismiss_cases(self, case_ids, now, reason="", by=USER):
        """Dismiss, `by` a person or a Claude turn (cases.turn_name): each case closes, and whatever it is doing or waiting to
        do stops, so nothing starts on it later. Not the turn that gave the Dismiss (_stop_turn): it goes on, and a restart
        or the usage limit carries it on.
        A tool case with an open proposal is a Reject, and its parent is told, with the reason when there is one. A
        capture's event note goes with it, silently (_close_note), also when the case had closed by itself before: the
        note's own Dismiss, and a fold's (several notes on one row), is this one. Returns the ids this tap closed
        something on (the case or its note), in the order given; the others had closed already, and the reason went
        nowhere for them.
        Every case is looked up and checked first (LookupError, ValueError naming it: a finding's case, unless it is a
        tool's note's or a person's own look, which Dismiss takes; a security case before its push; and in a list of
        several, one that is not a note of the first one's fold, by _fold_of), so a list
        that holds one it refuses changes nothing. The checks and the closes are under the
        engine's lock, so two taps close each case and note once. A turn stops only on a case this tap closed: one that
        had closed already keeps its turn (a look on a settled capture is what its Ask Claude is for). The stop and the
        telling are out of the case's locks: they write to a process."""
        ids = list(dict.fromkeys(case_ids))
        with self._lock:
            fold = None
            for cid in ids:
                case = self.cases._case(cid)
                if len(ids) > 1:    # one fold, or nothing: a typed range can't sweep up another note, or a push to come
                    which = self._fold_of(case)
                    fold = fold or which
                    if which is None:
                        raise ValueError("case %d (%s: %s) is not an event note: a list is one fold of notes, so nothing "
                                         "was dismissed" % (cid, case["host"], case["title"]))
                    if which != fold:
                        raise ValueError("case %d (%s: %s) is not in the fold of case %d (%s: %s): a list is one fold of "
                                         "notes, so nothing was dismissed"
                                         % (cid, case["host"], case["title"], ids[0], fold[1], fold[2]))
                refused = self.cases.dismiss_refused(case)
                if refused:
                    raise ValueError(refused if len(ids) == 1 else "case %d: %s" % (cid, refused))
        done, stop = [], []
        for cid in ids:
            if self.proposals.reject_case(cid, reason.strip(), now, by):
                done.append(cid)
                stop.append(cid)
                continue
            with self._lock:
                was_open = self.store.case(cid)["closed"] is None
                if self.cases.dismiss(cid, now, reason, by):
                    done.append(cid)
                    self._close_note(cid, now)
                    if was_open:
                        stop.append(cid)
        for cid in stop:
            self._stop_turn(cid, "dismissed", now, by)
        return done

    def _stop_turn(self, case_id, word, now, by):
        """Stops the turn of a case that `by`'s word closed. Not when that turn gave it: it ends by itself, and tells how it
        ended, as it would have. Called out of the locks: it writes to a process."""
        if by != turn_name(case_id):
            self.agent.stop_turn(case_id, word, now)

    def _fold_of(self, case):
        """What a fold of notes shares, (source, host, title), for a capture case; None for any other case. The title is
        the event's, fixed when the case opened, so a fold the page drew before triage decided still matches."""
        if case["kind"] != "capture":
            return None
        f = self.store.finding(case["finding_id"]) if case.get("finding_id") is not None else None
        return (f["tool"] if f else None, case["host"], case["title"])

    def _close_note(self, case_id, now):
        """A person ended capture case `case_id` (Dismiss, Resolve): its event note leaves the page and hk's count now,
        as an expired one does (_close with no Resolved push; nothing pushed for the note itself). The engine's lock is
        held. Nothing for another kind, or a note that has gone already."""
        case = self.store.case(case_id)
        row = self.cases.event_note(case) if case is not None else None
        if row is not None:
            self._close(row, now, resolve=False)

    def resolve_case(self, case_id, now, reason="", by=USER):
        """Resolve, the user's "I fixed it", or a Claude turn's (`by`, cases.turn_name): the answer, {"closed": how} or
        {"already": True, "closed": how}, and for a check {"check": "fixed" | "still" | "unknown", "words", "closed": how or
        None, "run"}. ValueError with the reason for a case that takes no Resolve (CaseBook.resolve_refused), LookupError
        for no such case.

        With no check behind the case the user's word closes it (CaseBook.resolve), and its turn stops, as on a Dismiss.
        With one (CaseBook.check_of) the finding's tool runs now on its host, as the user's run with its normal limits,
        and is applied as its scheduled run would be, out of the engine's lock while it runs. Then, under the lock:
        while housekeepd stops, apply applied nothing, so the answer is `unknown` whatever the run printed; a run that
        can't tell (_could_not_tell: it failed, timed out, didn't reach the host, was incomplete or was cut off), or one
        that says it could not look at the finding's key (an `unknown [<key>] <why>` line, `_could_not_tell_about`: the
        words are its why), leaves the case open, `unknown`, unless it was applied (ok or incomplete) and printed the
        finding, which is then still there; a finding the run closed, or a case that closed with it (a rule case whose
        finding left `fail`), is fixed; a finding it printed is still there; one it didn't print closes now, the usual
        way (_close: a Resolved push when it pushed, and its case closes as when its finding clears), with no wait for a
        second run: the debounce keeps the watch from a flap, and here a person says it is fixed and asked for this run.
        A finding the run printed is still there whatever became of its case (or of its row: a flap may have closed it
        and opened another, whose level and text are the answer); `closed` says how the case closed. When a scheduled
        run was applied while the check ran, that run read the host later, so it is judged as the check would be: its
        output is what is read, with the answer _apply_ok kept for it (`_unsure`; none kept reads as can't tell), and a
        finding it doesn't print closes on that one read unless it can't tell. Each check adds a `check` line with the
        run's whole output. The reason goes on that line and after the close reason. A person's own look
        (CaseBook.own_look) that the check left open, `still` or `unknown`, then closes by their word (CaseBook.resolve:
        `resolved by the user`), its turn stops as with no check, and the words say the finding stays on its card.

        One `unknown` is the person's to end, since no run will say the finding is gone: the run could tell as a whole,
        didn't print the finding, and has an `unknown` line for its key. Then their word closes the case, whatever its
        kind (CaseBook.resolve), and the finding with it, with no Resolved push; its turn stops and the words end
        `; closed on your word`. A security case still to push stays open, as for any close by word."""
        with self._lock:
            case = self.cases._case(case_id)
            if case["closed"] is not None:
                return {"already": True, "closed": self.cases.shown(case["close_reason"] or "")}
            refused = self.cases.resolve_refused(case)
            if refused:
                raise ValueError(refused)
            check = self.cases.check_of(case)
            if check is None:
                self.cases.resolve(case_id, now, reason, by)
                self._close_note(case_id, now)
        if check is None:
            self._stop_turn(case_id, "resolved", now, by)
            return {"closed": self.cases.shown(self.store.case(case_id)["close_reason"])}
        tool, f = check
        host = find_host(self.hosts, f["host"])
        # applied as a scheduled run, so it runs as one: with --detail for a tool that keeps its detail
        run_id, r = self._run(tool, host, toolspec.resolve_args(tool, {}, self._today()), tool.keep_detail, None, False)
        why = _reason(reason, self.config.secrets())
        with self._lock:
            now = self.clock()
            self.apply(tool, host, run_id, r, now)    # as a scheduled run: the card and the findings follow
            if tool.name in WATCHES and not (r.ok or r.incomplete):    # it frees no run slot: the repeat _slot_free gives
                self.next_due[tool.name, host.name] = min(self.next_due.get((tool.name, host.name), 0),
                                                          now + WATCHES[tool.name])
            last = self.store.latest(tool.name, host.name)    # a scheduled run applied while the check ran is newer: it
            superseded = bool(last and last["run_id"] is not None and last["run_id"] > run_id)    # read the host later
            read = parse(last["output"] if superseded else r.output)
            printed = _printed(read)
            _fold(printed)
            row, ident = self.store.finding(f["id"]), f["ident"]
            live = self.store.open_finding(tool.name, host.name, ident)    # a flap may have closed the case's row and
            where = "%s on %s" % (tool.name, host.name)    # opened a new one
            if superseded:    # it started after the tap, so it read the host after the fix: it is judged as the check is
                where = "a run of %s on %s that read the host after the check" % (tool.name, host.name)
            if self.stopping:    # apply applied nothing: whatever the check printed, it moved nothing
                unsure, applied = STOPPING, False
            elif superseded:    # only _apply_ok moves latest.run_id, so that run was applied, and its answer kept
                unsure, applied = self._unsure.get((tool.name, host.name), "its answer was not kept"), True
            else:
                unsure, applied = _could_not_tell(r, self.config.secrets()), r.ok or r.incomplete    # what apply applies
            run_told = not unsure    # the run could tell as a whole: only a line for this key can still be in the way
            unsure = _could_not_tell_about(ident, unsure, read)    # or the run says it could not look at this key
            gone = held = False
            if unsure and not (applied and ident in printed):    # a run that was applied and printed it: still there
                state, words = "unknown", "%s could not tell: %s" % (where, unsure)
                # `own`: the case's finding is no bar here; a closed case and a security case still to push are
                held = (run_told and row["closed"] is None
                        and _dismiss_refused(self.store.case(case_id), own=True) is None)
                if held:
                    words += "; closed on %s word" % ("your" if by == USER else "its")
            elif live is not None and ident in printed:    # whatever became of the case (a rule case that closed as its
                state, words = "still", "%s still shows it: %s %s" % (    # fail dropped to warn)
                    where, live["level"], one_line(live["text"]))
            elif row["closed"] is not None or self.store.case(case_id)["closed"] is not None:
                state, words = "fixed", "%s no longer shows it" % where
            else:
                state, words, gone = "fixed", "%s no longer shows it" % where, True
            whose, says = ("the user's check", "the user") if by == USER else ("a check by " + by, "it")
            self.store.add_line(case_id, now, "check", "%s: %s%s" % (
                whose, words, "; %s said: %s" % (says, why) if why else ""), detail=r.output or None, run_id=run_id)
            if gone and not self._close(row, now):    # its Resolved push could not be queued: the next run tries again
                words += "; the case closes at its next run (its Resolved push could not be queued)"
            case = self.store.case(case_id)
            own = not held and state != "fixed" and case["closed"] is None and self.cases.own_look(case) is not None
            word = held or own    # closes by the person's word
            if word:
                self.cases.resolve(case_id, now, by=by)    # its reason is on the check line, and joins the close reason below
                if held:    # after its case, which so reads `resolved by the user`: no run would ever end the finding
                    self._close(row, now, resolve=False)
                else:    # a person's own look the check left open: its finding stays on its card
                    words += "; the finding stays on its card until %s stops reporting it" % tool.name
                case = self.store.case(case_id)
            if why and case["closed"] is not None and case["closed"] >= now:    # it closed in this check: the reason too
                self.store.update_case(case_id, close_reason="%s: %s" % (case["close_reason"], why))
                case = self.store.case(case_id)
            closed = self.cases.shown(case["close_reason"]) if case["closed"] is not None else None
        if word:
            self._stop_turn(case_id, "resolved", now, by)
        return {"check": state, "words": words, "closed": closed, "run": run_id}

    def accept_case(self, case_id, now, by=USER):
        """Accept: the idea is accepted and a person's turn carries it out, quoting its title and body as data. AgentOff
        first, with nothing changed: an accepted idea nobody works on would look taken care of. False on a repeat, which
        starts nothing; but an accepted idea whose turn failed takes the tap again (`cases.accept`). Where `look` starts
        no turn the words go as typed words go, with no `you` line: a live process is told, one closing holds them for its
        `--resume`, and a limited case starts now. The turn that takes a person's Accept pushes its end however soon it
        comes (`push_result`, the user's pick, 2026-12-26: it is the tap after which they put the phone away). `by` a Claude
        turn (cases.turn_name), the conversation is told it in that turn's name, as housekeepd's own message (`tell`), and
        what starts is a start nobody asked for at that moment."""
        reason = self.agent.off_reason()
        if reason:
            raise AgentOff(reason)
        if not self.cases.accept(case_id, now, by):
            return False
        words = agentrules.accept_message(by)
        if by != USER:
            self.agent.tell(case_id, words, now)
        elif not self.agent.look(case_id, now, push_result=True, words=words):
            self.agent.ask(case_id, words, now, you=False)
        return True

    def _shown(self, opened, now):
        """The open findings `opened` that the page lists: not expired, not a hog inside its hold or judged harmless (_held),
        and not a note the user dismissed (CaseBook.note_dismissed). The one rule, for status and for fixable."""
        return [r for r in opened if (r["expires"] is None or r["expires"] > now) and not self._held(r, now)
                and not self.cases.note_dismissed(r)]

    def fixable(self, host, now):
        """{finding id: its row} for `host`'s findings that the page lists (_shown) with at least one fix button
        (_actions, but one that only reads: a unit's Log fixes nothing), at any level: what the page offers the user a
        tap that fixes. The daily look's evidence numbers exactly these and a plain attention item naming one opens no
        case (CaseBook._after_verdict), so the look and the page answer one question the same way. Takes no lock: the
        CaseBook calls it while it holds this engine's."""
        rows = [r for r in self._shown(self.store.open_findings(), now) if r["host"] == host]
        # each (tool, host)'s latest output once, however many findings it has: it can be 1 MiB (OUTPUT_CAP)
        latest = {k: self.store.latest(*k) for k in {(r["tool"], host) for r in rows}}
        cache = {}
        return {r["id"]: r for r in rows
                if any(not toolspec.only_reads(self.tools.get(a["tool"])) for a in self._actions(r, latest, cache))}

    def status(self, now):
        opened = self.store.open_findings()
        rows = self._shown(opened, now)
        secure = {(r["tool"], r["host"], r["ident"]): r for r in opened if r["kind"] == "security"}
        aside = {(r["tool"], r["host"], r["ident"]): r["text"] for r in opened
                 if self.cases.note_dismissed(r) or self._held(r, now)}
        latest = {(r["tool"], r["host"]): r for r in self.store.all_latest()}
        host_rank = {h.name: i for i, h in enumerate(self.hosts)}

        def card_order(name):
            if name == HOSTS_TOOL:
                return -1    # a host being down explains everything else on it
            tool = self.tools.get(name)
            return tool.order if tool else toolspec.DEFAULT_ORDER

        rows.sort(key=lambda r: (-LEVEL_ORDER.get(r["level"], 0), card_order(r["tool"]),
                                 host_rank.get(r["host"], len(host_rank)), r["first_seen"], r["id"]))
        linked = {r["case_id"] for r in rows if r["case_id"] is not None}
        counted = {r["case_id"] for r in rows if r["case_id"] is not None and r["level"] in ("warn", "fail")}
        open_cases = [{**c, "needs_you": needs_you(c, linked, counted)} for c in self.cases.briefs(open_only=True)]
        agent = self.agent.status_part()
        # a prompt on a closed case (a fix can close it while Claude's next prompt waits) is in no open case's count
        closed_waiting = {p["case"] for p in agent["prompts"]} - {c["id"] for c in open_cases}
        need = (sum(r["level"] in ("warn", "fail") for r in rows) + sum(c["needs_you"] for c in open_cases)
                + len(closed_waiting))
        actions = {}
        findings = [{"id": r["id"], "tool": r["tool"], "host": r["host"], "key": r["ident"], "level": r["level"],
                     "text": r["text"], "since": r["first_seen"], "actions": self._actions(r, latest, actions),
                     "case": r["case_id"], "kind": r["kind"] or "", "quiet": self._quiet(r),
                     "look": agent["enabled"] and r["case_id"] is None,    # the page's and hk's Look
                     "dismiss": self._dismisses(r),    # and Dismiss: of its case (cases.dismisses_note)
                     "cases": [r["case_id"]] if r["case_id"] is not None else []} for r in rows]
        for f in findings:    # the one place the suffixes are built: the page, hk and hwstat show them as sent
            for a in f["actions"]:    # the confirm's words: the fix tool's own label filled in, None without one
                tool = self.tools.get(a["tool"])
                a["fix_label"] = (toolspec.fix_label(tool, a["tool"], a["args"], cut=False) if tool and tool.label
                                  else None)
                a["reads"] = toolspec.only_reads(tool)    # a look (a unit's Log): it runs at one tap, with no confirm
            f["autofix"] = (self.safe.coverage(f["host"], f["tool"], f["key"], f["actions"], f["since"])
                            if f["actions"] else "")
            if f["quiet"]:
                f["text"] += " (kept quiet by %s)" % self.cases.triage_name
            if f["autofix"]:
                f["text"] += " (auto-fix %s)" % f["autofix"]
        findings = fold_notes(findings, self.zone, now)
        notes = sum(f["level"] == "note" for f in findings)    # rows, as the page, hk and the digest list them
        worst = {}
        for r in rows:
            k = (r["tool"], r["host"])
            worst[k] = max(worst.get(k, 0), LEVEL_ORDER.get(r["level"], 0))
        down = {r["host"] for r in rows if r["tool"] == HOSTS_TOOL and r["ident"] == UNREACHABLE}
        cards = []
        for tool in sorted(self.tools.values(), key=lambda t: (t.order, t.name)):
            if not tool.card or tool.changes or tool.off:
                continue
            hosts = self._hosts_of(tool)
            groups = [[h] for h in hosts] if tool.card == "per-host" else [hosts]
            for group in groups:
                sections = [self._section(tool, h, latest, worst, down, secure, aside) for h in group]
                rank = max((worst.get((tool.name, h.name), 0) for h in group), default=0)
                per_host = tool.card == "per-host"
                cards.append({"id": "%s@%s" % (tool.name, group[0].name) if per_host else tool.name,
                              "tool": tool.name,
                              "title": self._card_title(tool.name, group[0].name) if per_host else tool.title,
                              "order": tool.order, "color": _color(rank, any(s["grey"] for s in sections)),
                              "sections": sections, "folded": self._folded(tool, sections, now)})
        off = [{"name": r["name"], "why": self._off_text(r), "since": r["at"]} for r in self.store.tool_states()]
        # never in `need` too: a waiting suggestion is no problem, and one that needs you is not counted as waiting
        waiting = self.cases.suggestion_counts(now)["waiting"]
        # read after `agent`: a turn that starts in between is still left out of the user's sessions
        turns = self.agent.turn_sessions()
        titles = {c["id"]: c["title"] for c in open_cases}
        # a turn's case not among them (closed under it, as a fix can while Claude's next prompt waits, or past the
        # newest 200 that `open_cases` holds): the store's title
        titles.update({cid: (self.store.case(cid) or {}).get("title") for cid in turns if cid not in titles})
        return {"verdict": {"text": verdict_text(need, notes, waiting), "need_you": need, "notes": notes,
                            "suggestions": waiting},
                "generated": now, "findings": findings, "cards": cards,
                "tools_off": off,
                "tools_off_line": "Off: " + ", ".join("%s (%s)" % (o["name"], o["why"]) for o in off) if off else "",
                "open_cases": open_cases,
                "hosts": [{"name": h.name, "address": h.address, "aliases": list(h.aliases)} for h in self.hosts],
                "links": {"page": self.config.page_url, "zellij": self.config.zellij_url},
                "triage_name": self.cases.triage_name, "zone": str(self.zone),    # the page draws every time in it
                "agent": agent, "scout": self.agent.scout_status(),
                "claude": sessions.status_part(self.claude_dir, turns, {p["case"] for p in agent["prompts"]}, titles,
                                               zellij_url=self.config.zellij_url, proc=self.proc_root,
                                               agents=subagents.counts(self.agents_dir))}

    def _dismisses(self, row):
        """True for a note that Dismiss takes off: an event note, by a Dismiss of its capture case, and a tool's note
        (cases.note_refused), by a Dismiss of its open case (CaseBook.dismisses_note), or, with no case, of the finding
        itself (dismiss_finding)."""
        if row["case_id"] is None:
            return note_refused(row) is None
        if row["level"] != "note":
            return False
        case = self.store.case(row["case_id"])
        return bool(case and self.cases.dismisses_note(case))

    def _quiet(self, row):
        """True for a finding whose case triage kept quiet and which the page still lists: a capture's event note."""
        if row["case_id"] is None or row["level"] != "note":
            return False
        case = self.store.case(row["case_id"])
        return bool(case and case["decided"] == "quiet")

    def _section(self, tool, host, latest, worst, down, secure, aside):
        row = latest.get((tool.name, host.name)) or {}
        grey = self._grey(tool, row, host.name in down)
        return {"host": host.name, "run_id": row.get("run_id"),
                "markdown": self._card_text(tool, host, row, secure, aside),
                "updated": row.get("updated"), "grey": grey,
                "color": _color(worst.get((tool.name, host.name), 0), grey),
                "detail_kept": _kept(tool, row)}

    def _folded(self, tool, sections, now):
        """The hosts whose sections the clients draw as one line at the card's end (`web1, vps: ok`, as old as the oldest of
        them), in the fleet's order: those with nothing to read. That takes two words: the page's, that no finding is shown
        and the section isn't grey, and the tool's own (`Parsed.quiet`), as green alone says only that nothing is wrong: a
        GPU's temperature is green, and so is a host no feed covers. Nor is one here whose last run couldn't tell
        (`_unsure`), or came too long ago. The sections themselves stay whole in the status: a host's own dashboard, its
        findings' links and its detail read them there. A card of one host has none."""
        if tool.error or len(sections) < 2:
            return []
        late = 2 * tool.every + tool.timeout    # s: an on-time card is at most one period and one run old; past two, a run is missing
        return [s["host"] for s in sections if s["color"] == "green" and s["markdown"] and now - s["updated"] <= late
                and not self._unsure.get((tool.name, s["host"])) and parse(s["markdown"]).quiet]

    @staticmethod
    def _grey(tool, row, down):
        """Why the card of `row` (its latest row, or {}) is grey, or None: its host is unreachable (`down`), its tool
        is broken, or its runs fail."""
        if down:
            return "unreachable"
        if tool.error:
            return tool.error
        return row.get("grey_reason") if row.get("grey_since") else None

    def _card_text(self, tool, host, row, secure, aside):
        """The card's markdown: the latest output less its `detail` blocks (the detail view's alone), less the
        security lines the baseline rules no finding (a known item of a `known=hide` tool, an expected one: _ruling),
        and less the notes the page leaves out (`aside`, {(tool, host, ident): text}: those the user dismissed and the hogs of
        _held, matched on their words too), so the page and hk draw no colour the verdict does not count. A line with no item yet
        (still on its debounce) has no ruling and stays. `hk read` and the run keep the tool's whole output."""
        text = drop_detail(row.get("output"))
        mine = {ident: words for (t, h, ident), words in aside.items() if (t, h) == (tool.name, host.name)}
        if not text or ("sec" not in text.lower() and not mine):
            return text
        taken = self.store.meta_get("baseline:%s:%s" % (tool.name, host.name)) is not None

        def hidden(f):
            if f.kind != "security":
                return f.level == "note" and mine.get(f.ident) == f.text
            if f.level == "ok" or _core_ident(f.ident):
                return False
            item = self.store.item(tool.name, host.name, f.ident) if taken else None
            state = item["state"] if item else ("known" if not taken else None)    # as _baseline: known till taken
            return _ruling(state, f, secure.get((tool.name, host.name, f.group or f.ident))) in ("expected", "hide")

        return drop_status_lines(text, hidden)

    def _actions(self, row, latest, cache):
        """The fix buttons of the latest ok output whose `for` names this finding, less those of a tool that is off (a
        tap on one could only fail, and it would shadow the fix that works: the model's, after a swap) and less a
        restart the site's list refuses now (triage.refused_restart): the output may be older than the list."""
        k = (row["tool"], row["host"])
        if k not in cache:
            output = (latest.get(k) or {}).get("output")
            cache[k] = _by_finding(parse(output).actions) if output else {}
        return [b for b in buttons_for(cache[k].get(row["ident"], ()), row["host"], row["ident"])
                if not self._off(b["tool"])
                and refused_restart(self.tools, b["tool"], b["host"], b["args"]) is None]

    def _off(self, tool_name):
        tool = self.tools.get(tool_name)
        return tool is not None and bool(tool.off)

    # -- delegates -----------------------------------------------------------------------------------

    def inventory(self):
        """The tool list, each tool with the names of the tools it has turned off (`replaces`: removing it turns them
        on). A tool's `hosts` is always a list of host names: `host = "any"` reaches the clients as the fleet's names,
        as `"all"` does (the page and `hk list` read one answer, and no client maps "any" itself)."""
        states = self.store.tool_states()
        names = [h.name for h in self.hosts]
        return [{**t, "hosts": list(names) if t["hosts"] == "any" else t["hosts"],
                 "replaces": sorted(s["name"] for s in states if s["replaced_by"] == t["name"])}
                for t in toolspec.inventory(self.tools)]

    def installed_rows(self, host, kinds, words, limit):
        """What the inventory tool stored: the open rows of the fleet's hosts (`inventory` above is the tool list)."""
        return self.store.inventory_rows(host, kinds, words, limit, hosts=[h.name for h in self.hosts])

    def installed_changes(self, host, since, kinds, words):
        return self.store.inventory_changes(host, since, kinds, words, hosts=[h.name for h in self.hosts])

    def installed_reads(self, hosts):
        """{host: (read, base)}: when the inventory tool last stored a whole run of it, and its first, each None if never."""
        return self.store.inventory_reads(hosts)

    def history(self, metric, host, since, until):
        return self.store.history(metric, host, since, until)

    def metric_names(self, host, prefix, since=None):
        """{metric: its hosts}: the metrics of `host` (None: of every host) whose names start with `prefix` (literally),
        with a sample at or after `since` (a time) when it is given."""
        return self.store.metric_names(host, prefix, since)

    def metric_hosts(self, metric):
        """The hosts that have history for `metric` (the API's host is optional when there is one)."""
        return self.store.metric_hosts(metric)

    def _pushes_failing(self):
        """notify.failing, or None with no `ntfy_url`: nothing is pushed then, and an old refusal is no news."""
        return failing(self.store) if self.config.ntfy_url else None

    def health(self, now):
        """"" while housekeepd does its work, else what stops it, for /api/health: its scheduler stopped (which says it
        all), no run has reached any host, or its pushes have not gone out for GREY_WARN_S. Anyone who reaches the route
        may read the words, so they are only these and a time: no host, no error's text. Takes no lock of the engine's."""
        if now - self.last_tick > HEALTH_STALE_S:
            return "no check started since %s" % self._at(self.last_tick)
        out = []
        reached = max([self.started, *list(self._last_ok.values())])
        # Judged only while some tool asks a host that should be up at least twice in that time: with every such card
        # turned off, or every such host one that may be off, a gap this long says nothing. Either way round: a clock
        # set back leaves the schedule waiting for a time far ahead, with the scheduler still ticking
        if abs(now - reached) > GREY_WARN_S and any(
                t.run_on != "local" and t.every <= GREY_WARN_S / 2 and not h.may_be_off for t, h in self.instances()):
            out.append("no host reached since %s" % self._at(reached))
        stuck = self._pushes_failing()
        # not at the first failed try: an outage of a minute or two is over at a retry (at 1 and 3 minutes), and whoever
        # watches this route speaks after a few checks
        if stuck and now - stuck[0] >= GREY_WARN_S:
            out.append("pushes failing since %s" % self._at(stuck[0]))
            tell_failing(self.store, stuck, now)    # from here on only a push that goes out ends it
        return "; ".join(out)

    def _model_silent(self, now):
        """What the housekeepd card says of a triage model that does not answer, or "". Not in its first GREY_WARN_S: its
        server's restart takes a minute or two, and the next probe finds it back."""
        silent = self.cases.unanswered()
        if silent is None or now - silent[0] < GREY_WARN_S:
            return ""
        since, why, n = silent
        said = "%s has not answered since %s (%s)" % (self.cases.triage_name, self._at(since), why)
        return said + (", a case waits" if n == 1 else ", %d cases wait" % n) if n else said

    def _at(self, ts):
        return datetime.datetime.fromtimestamp(ts, self.zone).strftime("%a %H:%M")

    def _own_cpu_1h(self, cpu_s):
        """The daemon's own CPU seconds over the last hour, scaled to an hour when the samples cover less than that
        but at least 10 minutes; None before that. Samples are kept at most one a minute, back to an hour ago."""
        mono = self._mono()
        with self._cpu_lock:
            samples = self._cpu_samples
            if not samples or mono - samples[-1][0] >= 60:
                samples.append((mono, cpu_s))
            while len(samples) > 1 and samples[1][0] <= mono - 3600:    # keep the newest sample at or before the hour
                samples.popleft()
            then, before = samples[0]
        window = mono - then
        if window < 600:
            return None
        return round(max(0.0, cpu_s - before) * 3600.0 / window, 2)

    def self_stats(self, now):
        stat = Path("/proc/self/stat").read_text()
        fields = stat[stat.rindex(")") + 2:].split()    # fields[0] is field 3 (state) of proc(5)
        tck = os.sysconf("SC_CLK_TCK")
        utime, stime, threads, start = int(fields[11]), int(fields[12]), int(fields[17]), int(fields[19])
        boot = float(Path("/proc/uptime").read_text().split()[0])
        rss_pages = int(Path("/proc/self/statm").read_text().split()[1])
        counts = self.store.push_counts(now - 86400)
        stuck = self._pushes_failing()
        day = datetime.datetime.fromtimestamp(now, self.zone).date()
        midnight = datetime.datetime.combine(day, datetime.time(0), tzinfo=self.zone).timestamp()
        tools = []
        scheduled = {t.name for t, _ in self.instances()}
        for s in self.store.run_stats(now - 3600):
            tool = self.tools.get(s["tool"])
            tools.append({"tool": s["tool"], "host": s["host"], "runs_1h": s["runs"], "failures_1h": s["failures"],
                          "timeouts_1h": s["timeouts"], "unreachable_1h": s["unreachable"],
                          "mean_wall_s": s["mean_wall_s"], "max_wall_s": s["max_wall_s"],
                          "timeout_s": tool.timeout if tool else None, "cpu_s_1h": s["cpu_s"],
                          "max_rss_kb": s["max_rss_kb"], "last_reason": s["last_reason"],
                          "scheduled": s["tool"] in scheduled})
        return {"pid": os.getpid(), "uptime_s": max(0, int(boot - start / tck)),
                "rss_kb": rss_pages * os.sysconf("SC_PAGE_SIZE") // 1024, "cpu_s": round((utime + stime) / tck, 2),
                "cpu_s_1h": self._own_cpu_1h((utime + stime) / tck),
                "threads": threads, "db_bytes": self.store.size_bytes(), "out_bytes": tree_bytes(self.config.out_dir),
                "pushes": {"sent_24h": counts.get("sent", 0), "failed_24h": counts.get("failed", 0),
                           "refused_24h": counts.get("refused", 0), "held_24h": counts.get("held", 0),
                           # health's words, at once, and for the user's own card the reason
                           "failing": "pushes failing since %s (%s)" % (self._at(stuck[0]), stuck[1]) if stuck else "",
                           "queued": self.store.push_counts(0).get("queued", 0),
                           "sent_today": self.store.sent_since(midnight), "daily_cap": DAILY_CAP,
                           "ntfy_url_set": bool(self.config.ntfy_url)},
                # every tool held, broken and off ones included (the start log's `started: N tools`), how many of
                # those ran in the hour (a tool since removed has runs but is not held), and how many are off
                "tools_loaded": len(self.tools), "tools_off": sum(1 for t in self.tools.values() if t.off),
                "tools_ran": len({s["tool"] for s in tools} & set(self.tools)),
                "events_error": self.events_error,
                "triage_error": self._model_silent(now),
                # listed for a day after the last refusal: what was refused is gone unless its sender kept it
                "events_refused": sorted(c for c, t in list(self.events_refused.items()) if now - t < 86400),
                "tools": tools, "secret_paths": self.config.secret_problems(),
                "broken_tools": [{"name": t.name, "error": t.error} for _, t in sorted(self.tools.items())
                                 if t.error and not t.off]}

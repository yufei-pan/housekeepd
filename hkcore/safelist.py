"""The safe list (docs/design.md, The safe list): after a card's own fix button worked, housekeepd offers that exact
rule, and one tap approves it as an entry. An entry is five values compared exactly: the finding's host, its card
tool and key, the fix tool and the button's own arguments in canonical form (toolspec.canonical_args).

An offer is a one-time code in `fix_codes` with kind `offer`: it holds the five values, the finding's text, the
label and the case or run it came from. Nothing about the rule is ever taken from a request. Approving uses the code
once; a used or expired one is refused (OFFER_GONE) and an unknown one is a LookupError, and neither stores anything.

The engine owns one SafeList. Every method that changes something takes the engine's lock (`cases.outer`), so the
lock order stays engine, CaseBook, store. The words every client shows (the rule, the button) are built here once.

Runs (docs/design.md, The safe list): the engine calls `consider` for each open warn or fail finding its card's run
shows with buttons. An active entry whose rule matches one of them runs, once per episode of the finding and at most
once a day, through the engine (`run_done` brings the result back); its verdict is reached by the tool's run, then by
the finding (`finding_closed`, `tick`). A failure, a problem that came back, or a run that could not start pushes
once (CaseBook.autofix_alert) and pauses the entry. While a run is running or being checked, its host and key are
held (Store.safe_hold): a `fail` case for them waits for the verdict. A run that worked keeps holding them until
the slowest card that still shows the problem has had its check window, so that card's own next run clears its case
quietly; after that the case decides as it always did."""
import datetime
import json
import secrets
import time

from hkcore import scrub, toolspec
from hkcore.blocks import buttons_for, one_line, parse
from hkcore.cases import EXCERPT_MAX, TURN
from hkcore.triage import refused_restart

OFFER_TTL_S = 86400    # an offer lasts this long, whatever becomes of its case
#   a day, like a fix code (the maintainer's pick, 2026-11-07: a push read the next morning still works). Of the three
#   made by 2026-12-26 two were approved, 7 s and 10 s after they came, and one never
OFFER_GONE = "this offer was already used or has expired"
OFFER_BUTTON = "Do this automatically next time"
RESUME_BUTTON = "Resume auto-fix"
FINDING_TEXT_MAX = 120    # characters of the finding's text in the rule's words
#   twice the longest of the three offers made by 2026-12-26 (59): a problem with a fix of its own is said in few words,
#   and a longer text (half of all findings, up to 412) would hide the fix, which the line names after it
SAFE_VERBS = {"pause": "pause", "resume": "resume", "unpause": "resume", "remove": "remove", "rm": "remove",
              "delete": "remove"}    # the words for an entry's action, in the page's routes and in `hk safe`
VIAS = ("push", "case", "home", "list", "hk")    # approval channels: a label only, it never decides anything. A Claude
#   turn's `hk` has none: what is kept there is "by " and the turn's name (cases.turn_name), which reads the same way

AGAIN_S = 26 * 3600    # a finding first seen within this of the entry's last run start "came back" (a day, plus slack)
#   the user's pick "Once a day, then push" makes the day; 2 h of slack for a nightly job's start drifting
NEXT_NIGHT_S = 18 * 3600    # came back this long after or later: "again the next night"
#   a nightly job's next run lands about a day later: 18 h is past any rerun the same night
CHECK_RUNS, CHECK_MIN_S, CHECK_MAX_S = 3, 300, 1800    # the check deadline: CHECK_RUNS card runs, clamped
#   3 runs: a card finding closes 2 runs after its last sighting (60 s card p90 124 s, 5 min 602 s, 10 min 1,202 s,
#   2026-11-02 to 11-14), so 3 is 1.5 times that; the 5 min floor is 2.4 times a 60 s card's closing time, and 4.6 times
#   what the one safe-list run by 2026-12-26 took (its finding closed 65 s after its tool); the 30 min cap is 3 runs of a
#   10 min card
# results of a run whose tool started: they count for came back ("unchecked" ran too, and "at most once a day" counts it)
RAN = ("running", "checking", "worked", "failed", "unchecked")
AFTER_RESTART = "judged by the finding after a restart"
CARD_OFF = "its card was turned off"    # why a run ends unchecked
UNSEEN = "its finding was closed with no run seeing it clear"    # the other why: Expected, a person's word, a host gone
PAUSED = ". Auto-fix paused."
HOST_DOWN_TWICE = "the host stopped answering during the fix, twice"


def rule_words(host, card_label, finding_text, label, known=()):
    """The one line that says exactly what an entry does. The finding's text is outside text: a long one is cut as the door
    shows it with the `known` values."""
    text = one_line(finding_text or "")
    if len(text) > FINDING_TEXT_MAX:
        text = scrub.head(text, FINDING_TEXT_MAX - 1, known) + "…"
    return "From now on, on %s: when the %s card finds `%s`, %s, at most once a day." % (host, card_label, text, label)


def _via(via):
    """The channel an approval or a resume is kept with: a word of VIAS, or a Claude turn's name behind "by "."""
    return via if via in VIAS or str(via).startswith("by " + TURN) else "push"


def _args_of(row):
    try:
        args = json.loads(row["args"] or "{}")
    except ValueError:
        return {}
    return args if isinstance(args, dict) else {}


def _rule_of(row):
    """(host, card tool, key, fix tool, canonical args) of an offer row."""
    return (row["host"], row["finding_tool"], row["finding_key"], row["tool"], toolspec.canonical_args(_args_of(row)))


def not_confirmed_words(reason, ended=True):
    """What a run says when its tool ended "not confirmed" (a retry that found its unit running and started nothing, a
    restart still going, output cut at the cap): `not confirmed: <the tool's words>`, and "" for a run that was
    confirmed. `ended` is whether the tool reported: a run cut off by a restart has a `reason` too (AFTER_RESTART), but its
    tool never said anything."""
    return "not confirmed: %s" % reason if reason and ended else ""


def not_confirmed(reason, ended=True):
    """The same words for a line about a run, in brackets after it: the digest line and the case's timeline read it
    here, so they say the same."""
    words = not_confirmed_words(reason, ended)
    return " (%s)" % words if words else ""


def run_reason(run):
    """The words `hk safe` and the page show in brackets after a run's result, built here once for both. A run whose
    tool ran (checking, worked) says `not_confirmed_words()` and nothing else: a plain one has none, nor has one a restart
    cut off, so they read as the digest and the timeline read them. Any other result has one reason, its own words (the
    failure's text, why its card's check stopped), shown once."""
    if run["result"] in ("checking", "worked"):
        return not_confirmed_words(run["reason"], run["ended"] is not None)
    return run["reason"] or ""


def check_window(every):
    """How long after a fix a card that runs every `every` s gets to show the finding gone: CHECK_RUNS of its runs,
    clamped to CHECK_MIN_S..CHECK_MAX_S."""
    return min(CHECK_MAX_S, max(CHECK_MIN_S, CHECK_RUNS * (every or 0)))


def check_deadline(ended, every):
    """When the finding must have closed for a run that ended at `ended`, with a card that runs every `every` s."""
    return ended + check_window(every)


class SafeList:
    def __init__(self, store, config, cases, tools, *, clock=time.time, debounce=2, fixing=None):
        """`debounce` is the engine's sightings rule (a finding runs only once seen this many times in a row);
        `fixing` is the engine's set of (host, key) a tapped fix is running for. A run that was running when
        housekeepd stopped is judged by its finding from now on (it never reports back)."""
        self.store, self.config, self.cases, self.tools, self.clock = store, config, cases, tools, clock
        self.debounce = debounce
        self.fixing = fixing if fixing is not None else set()
        now = clock()
        for run in store.safe_runs(open_only=True):
            if run["result"] == "running":
                store.update_safe_run(run["id"], result="checking", deadline=now + CHECK_MAX_S, reason=AFTER_RESTART)

    def _lock(self):
        return self.cases.outer    # the engine's lock, once an Engine owns the CaseBook

    def _card_label(self, tool_name):
        tool = self.tools.get(tool_name)
        return toolspec.label(tool) if tool is not None else tool_name

    # -- offers ----------------------------------------------------------------------------------------

    def offer_for_fix(self, fix, now):
        """The offer for a fix that worked, or None when it doesn't qualify: the fix was a card's own button for its
        finding (source `card`), on the finding's own host, with a tool that says `auto = true`, giving no value to a
        param marked `auto = false` (toolspec.one_off); and no active entry has the rule. A paused entry's rule gets a
        "Resume auto-fix" offer. An offer still open for the same rule is shown again instead of a new one. `fix` holds
        host, finding_tool, finding_key, finding_text, card, fix_tool, fix_host, args, label, source, case_id and
        run_id. The answer carries the code (for the push button)."""
        host, ftool, fkey = fix.get("host"), fix.get("finding_tool"), fix.get("finding_key")
        if fix.get("source") != "card" or not host or not ftool or not fkey or fix.get("fix_host") != host:
            return None
        tool = self.tools.get(fix.get("fix_tool"))
        if tool is None or tool.error or tool.off or not tool.auto:
            return None
        args = {str(k): v for k, v in (fix.get("args") or {}).items()}
        if toolspec.one_off(tool, args):
            return None
        rule = (host, ftool, fkey, tool.name, toolspec.canonical_args(args))
        with self._lock():
            entry = self.store.entry_for(*rule)
            if entry is not None and entry["state"] == "active":
                return None
            entry_id = entry["id"] if entry is not None else None
            for row in self.store.offers(now):
                if _rule_of(row) == rule and row["entry_id"] == entry_id:
                    return self._offer_json(row, True)
            finding = self.store.open_finding(ftool, host, fkey)    # its text now, not at the case's opening
            text = finding["text"] if finding is not None else fix.get("finding_text") or ""
            label = fix.get("label") or toolspec.fix_label(tool, tool.name, args, known=self.config.secrets())
            code = secrets.token_urlsafe(16)
            self.store.add_fix_code(code, fix.get("case_id"), tool.name, host, args, label, now, now + OFFER_TTL_S,
                                    kind="offer", source="card", finding_tool=ftool, finding_key=fkey,
                                    finding_text=text, card=self._card_label(ftool), run_id=fix.get("run_id"),
                                    entry_id=entry_id)
            return self._offer_json(self.store.fix_code(code), True)

    def _offer_json(self, row, with_code):
        resume = row["entry_id"] is not None
        out = {"id": row["id"], "host": row["host"],
               "words": rule_words(row["host"], row["card"], row["finding_text"], row["label"], self.config.secrets()),
               "label": row["label"], "button": RESUME_BUTTON if resume else OFFER_BUTTON, "resume": resume,
               "entry": row["entry_id"], "case": row["case_id"], "run": row["run_id"], "expires": row["expires"]}
        if with_code:
            out["code"] = row["code"]
        return out

    def _open_offers(self, now):
        """The open offers as they may be shown now, oldest first: less one whose fix the site's list refuses
        (CaseBook.offered, asked now; nothing is written, so it shows again once the list allows it)."""
        return [r for r in self.store.offers(now) if self.cases.offered(r["tool"], r["host"], _args_of(r))]

    def offers(self, now, with_code=False):
        """The open offers, oldest first; the codes only `with_code` (page callers)."""
        return [self._offer_json(r, with_code) for r in self._open_offers(now)]

    def case_offer(self, case_id, now, with_code):
        """The open offer to show on a case: one it made, else one for the same finding (a later case of the same
        problem shows the offer an earlier one made). None when there is none."""
        case = self.store.case(case_id)
        if case is None:
            return None
        rows = self._open_offers(now)
        mine = [r for r in rows if r["case_id"] == case_id]
        if not mine and case["source"] == "finding":
            tool, _, key = (case["ident"] or "").partition("/")
            mine = [r for r in rows if (r["host"], r["finding_tool"], r["finding_key"]) == (case["host"], tool, key)]
        return self._offer_json(mine[-1], with_code) if mine else None

    # -- approving -------------------------------------------------------------------------------------

    def approve(self, *, code=None, offer_id=None, via, device, now):
        """Approves an offer, by its code (a button) or its id (`hk`, the list): the entry it makes, or the paused
        entry it resumes. LookupError for no such offer, PermissionError(OFFER_GONE) for one used or expired."""
        via, device = _via(via), str(device or "")
        with self._lock():
            if code is not None:
                row = self.store.fix_code(str(code))
            else:
                try:
                    row = self.store.offer(int(offer_id))
                except (TypeError, ValueError):
                    row = None
            if row is None or row["kind"] != "offer":
                raise LookupError("no such offer")
            if self.store.use_fix_code(row["code"], now, kind="offer") is None:
                raise PermissionError(OFFER_GONE)
            rule = _rule_of(row)
            entry = self.store.entry(row["entry_id"]) if row["entry_id"] is not None else None
            entry = entry or self.store.entry_for(*rule)
            if entry is None:
                fields = dict(zip(("host", "tool", "key", "fix_tool", "fix_args"), rule))
                eid = self.store.add_entry(
                    **fields, card=row["card"], finding_text=row["finding_text"], label=row["label"],
                    proposed_case=row["case_id"], proposed_run=row["run_id"], proposed_at=row["created"],
                    approved_at=now, approved_via=via, approved_device=device, state="active")
            else:
                eid = entry["id"]
                if entry["state"] != "active":
                    self._set_active(eid, via, device, now)
            return self.entry_json(self.store.entry(eid))

    # -- entries ---------------------------------------------------------------------------------------

    def _entry(self, entry_id):
        try:
            row = self.store.entry(int(entry_id))
        except (TypeError, ValueError):
            row = None
        if row is None:
            raise LookupError("no safe-list entry %s" % (str(entry_id)[:20],))
        return row

    def cant_run(self, row, tools=None):
        """Why the entry's next run could not start (its tool is missing, off, broken or no longer `auto`; or its
        card is off, which a typed Resume during a swap leaves it), or None. A card that isn't installed says nothing.
        `tools`: what to ask instead of the installed tools (a proposal's review, of its version)."""
        tools = self.tools if tools is None else tools
        tool = tools.get(row["fix_tool"])
        if tool is None:
            return "the tool %s is not installed" % row["fix_tool"]
        if tool.off:
            return "the tool %s is off: %s" % (row["fix_tool"], tool.off)
        if tool.error:
            return "the tool %s is broken: %s" % (row["fix_tool"], tool.error)
        if not tool.auto:
            return "the tool %s no longer has auto = true" % row["fix_tool"]
        refused = refused_restart(tools, tool.name, row["host"], _args_of({"args": row["fix_args"]}))
        if refused:    # the safe list says so beside the entry; run_now's door is what stops the run
            return refused
        card = tools.get(row["tool"])
        if card is not None and card.off:
            return "the card %s is off: %s" % (row["tool"], card.off)
        return None

    def entry_json(self, row):
        runs = self.store.safe_runs(entry_id=row["id"])
        last = runs[-1] if runs else None
        return {"id": row["id"], "host": row["host"], "tool": row["tool"], "card": row["card"], "key": row["key"],
                "fix_tool": row["fix_tool"], "fix_args": row["fix_args"], "label": row["label"],
                "finding_text": row["finding_text"],
                "words": rule_words(row["host"], row["card"], row["finding_text"], row["label"], self.config.secrets()),
                "state": row["state"], "paused_at": row["paused_at"], "pause_reason": row["pause_reason"],
                "approved": {"via": row["approved_via"], "device": row["approved_device"], "at": row["approved_at"]},
                "resumed": None if row["resumed_at"] is None else {"via": row["resumed_via"],
                                                                   "device": row["resumed_device"],
                                                                   "at": row["resumed_at"]},
                "proposed": {"case": row["proposed_case"], "run": row["proposed_run"], "at": row["proposed_at"]},
                "last_run": None if last is None else {"started": last["started"], "ended": last["ended"],
                                                       "result": last["result"], "reason": run_reason(last),
                                                       "case": last["case_id"]},
                "runs": len(runs), "cant_run": self.cant_run(row)}

    def entries(self):
        return [self.entry_json(r) for r in self.store.entries()]

    def pause(self, entry_id, reason, now):
        """Pauses the entry (one already paused keeps when and why). LookupError for no such entry."""
        with self._lock():
            row = self._entry(entry_id)
            if row["state"] != "paused":
                self.store.update_entry(row["id"], state="paused", paused_at=now, pause_reason=str(reason))
            return self.entry_json(self.store.entry(row["id"]))

    def _set_active(self, entry_id, via, device, now):
        """Active again, with who and when; its open "Resume auto-fix" offers have nothing left to do."""
        self.store.update_entry(entry_id, state="active", paused_at=None, pause_reason=None, resumed_at=now,
                                resumed_via=_via(via), resumed_device=str(device or ""))
        self.store.void_entry_offers(entry_id, "resumed", now)

    def resume(self, entry_id, via, device, now):
        """Resumes a paused entry, recording who and when (an active one is left as it is)."""
        with self._lock():
            row = self._entry(entry_id)
            if row["state"] != "active":
                self._set_active(row["id"], via, device, now)
            return self.entry_json(self.store.entry(row["id"]))

    def remove(self, entry_id, now):
        """Deletes the entry and its run rows (its runs stay on their cases' timelines); an open offer to resume it
        stops working. LookupError for no such entry."""
        with self._lock():
            row = self._entry(entry_id)
            self.store.void_entry_offers(row["id"], "removed", now)
            self.store.delete_entry(row["id"])
        return None

    def entry_of_case(self, case):
        """The entry (any state; an active one first, then the newest) for the case's finding (its host, card tool
        and key), or the one an auto-fix case is about (`safe:<entry>:<finding>`), as entry_json, or None."""
        if case.get("source") == "safe":
            try:
                row = self.store.entry(int((case.get("ident") or "").split(":")[1]))
            except (IndexError, ValueError):
                row = None
            return None if row is None else self.entry_json(row)
        if case.get("source") != "finding":
            return None
        tool, _, key = (case.get("ident") or "").partition("/")
        rows = [r for r in self.store.entries() if (r["host"], r["tool"], r["key"]) == (case["host"], tool, key)]
        if not rows:
            return None
        row = max(rows, key=lambda r: (r["state"] == "active", r["id"]))
        return self.entry_json(row)

    # -- runs ------------------------------------------------------------------------------------------

    @staticmethod
    def _button(entry, actions):
        """The button among `actions` that is exactly the entry's fix (tool, host, canonical arguments), or None."""
        for a in actions:
            if (a["tool"], a["host"], toolspec.canonical_args(a["args"])) == (entry["fix_tool"], entry["host"],
                                                                               entry["fix_args"]):
                return a
        return None

    @staticmethod
    def _open_before(entry, first_seen):
        """Whether a finding first seen then was open already when the entry was approved or last resumed: its rule starts
        with the problem's next appearance, so it never runs for that one."""
        return first_seen <= max(entry["approved_at"] or 0, entry["resumed_at"] or 0)

    def coverage(self, host, tool, key, actions, first_seen):
        """What a finding's row says of the safe list. "on" when an active entry will act on it (its host, card tool and
        key, one of its current buttons, and first seen since the entry was approved or resumed), "paused" when only a
        paused one has its rule, else ""."""
        states = {e["state"] for e in self.store.entries()
                  if (e["host"], e["tool"], e["key"]) == (host, tool, key) and self._button(e, actions)
                  and (e["state"] != "active" or not self._open_before(e, first_seen))}
        return "on" if "active" in states else "paused" if "paused" in states else ""

    def _episode(self, entry, row):
        """The finding is a new episode for the entry (P14): first seen after the approval (or the resume), seen
        `debounce` times in a row, and no run for its host and key (from any entry; a host-down one aside) started
        since it was first seen."""
        if self._open_before(entry, row["first_seen"]) or row["seen_streak"] < self.debounce:
            return False
        return not any(r["result"] != "host down"
                       for r in self.store.safe_runs(host=row["host"], key=row["ident"], since=row["first_seen"]))

    def _cant_start(self, entry, host, args, now, tools=None):
        """Why the entry's fix can't run on `host` with `args` now, or None. `tools` as in `cant_run`."""
        tools = self.tools if tools is None else tools
        why = self.cant_run(entry, tools)
        if why:
            return why
        tool = tools[entry["fix_tool"]]
        if tool.hosts != "any" and host not in tool.hosts:
            return "the tool %s does not run on %s" % (tool.name, host)
        try:
            toolspec.resolve_args(tool, args, datetime.datetime.fromtimestamp(now, self.config.zone).date())
        except ValueError as e:
            return "its arguments no longer pass: %s" % one_line(e)
        return None

    def consider(self, tool, host, row, actions, now):
        """A run of card `tool` on `host` shows the open finding `row` with these buttons (its own, from this run;
        maybe none; one that only reads is no fix, and counts as none): the start of an auto-run, {"run", "entry", "tool",
        "host", "args"}, for the engine to run and report with run_done; or None. A problem that came back pushes and pauses here only when the run shows the
        entry's own button, or none; a run starts only for an entry whose button is among them, and one that can't
        run pushes and pauses. Called under the engine's lock."""
        if row is None:
            return None
        key = row["ident"]
        actions = [a for a in actions if not toolspec.only_reads(self.tools.get(a["tool"]))]
        if self.store.safe_busy(host.name, key, now) is not None:    # a fix for it runs or is being checked
            return None    # (a worked one only holds the cases: a problem that comes back meanwhile is judged below)
        entries = [e for e in self.store.entries()
                   if (e["host"], e["tool"], e["key"]) == (host.name, tool.name, key) and e["state"] == "active"]
        with self._lock():
            new = [e for e in entries if self._episode(e, row)]
            for entry in new:    # each entry's came-back check first (R40): its own button in this run, or none at all
                if actions and self._button(entry, actions) is None:
                    continue    # this run offers a different fix for the problem: a different rule
                ran = [r for r in self.store.safe_runs(entry_id=entry["id"]) if r["result"] in RAN]
                if ran and row["first_seen"] - ran[-1]["started"] < AGAIN_S:
                    self._came_back(entry, row, ran[-1], actions, now)
                    return None
            ready = [(e, self._button(e, actions)) for e in new]
            ready = [(e, b) for e, b in ready if b is not None]
            if ready and any(r["result"] in RAN for r in self.store.safe_runs(host=host.name, key=key,
                                                                              since=now - AGAIN_S)):
                return None    # some entry's fix for this problem already ran today: its case takes the normal path
            for entry, button in ready[:1]:
                why = self._cant_start(entry, host.name, button["args"], now)
                if why:
                    self._alert(entry, row, "could not run",
                                "auto-fix can't run: %s (%s)" % (entry["label"], why), actions, now, started=now)
                    return None
                if (host.name, key) in self.fixing:    # a tapped fix for it is running: its result decides
                    return None
                fix = self.tools[entry["fix_tool"]]
                rid = self.store.add_safe_run(entry_id=entry["id"], host=host.name, key=key, finding_id=row["id"],
                                              finding_first_seen=row["first_seen"], case_id=row["case_id"],
                                              started=now, deadline=now + fix.timeout + CHECK_MAX_S,
                                              result="running")
                self._note(row["case_id"], now, "auto-fix started: %s" % entry["label"])
                return {"run": rid, "entry": entry["id"], "tool": fix.name, "host": host.name,
                        "args": dict(button["args"])}
        return None

    def _came_back(self, entry, row, last, actions, now):
        text = one_line(row["text"] or "")
        after = row["first_seen"] - last["started"]
        if after >= NEXT_NIGHT_S:
            why = "%s again the next night, after %s ran automatically" % (text, entry["label"])
        else:
            ago = "%d h" % (after // 3600) if after >= 3600 else "%d min" % max(1, after // 60)
            why = "%s again, %s after %s ran automatically" % (text, ago, entry["label"])
        self._alert(entry, row, "came back", why, actions, now, started=now)

    def run_done(self, run_id, r, outcome, now):
        """The engine's auto-run ended: `r` is its RunResult (None when it could not start) and `outcome` the
        engine's word on it, ("worked" | "not confirmed" | "failed" | "host down" | "could not run", reason).
        Host down is no run: nothing pauses, and the next sighting tries again. A failure pushes and pauses; a run
        that worked (or is not confirmed) is checked by its finding, or judged worked at once when that has already
        closed. A run already judged (after a restart) is left
        as it is. Called under the engine's lock."""
        with self._lock():
            run = self.store.safe_run(run_id)
            if run is None or run["result"] != "running":
                return
            entry = self.store.entry(run["entry_id"])
            state, reason = outcome
            run_ref = r.run_id if r is not None else None
            output = r.output if r is not None else None
            if state == "host down" and any(
                    x["result"] == "host down" and x["id"] != run_id and x["finding_id"] == run["finding_id"]
                    for x in self.store.safe_runs(entry_id=run["entry_id"])):
                # R41: a fix that cuts its own ssh session would be retried at every card run: the second time in
                # one episode it counts as a failed run
                state, reason = "failed", HOST_DOWN_TWICE
            if state == "host down":
                self.store.update_safe_run(run_id, result="host down", ended=now, reason=reason, run_id=run_ref)
                return
            if state in ("failed", "could not run"):
                self.store.update_safe_run(run_id, ended=now, run_id=run_ref)
                word = "auto-fix failed" if state == "failed" else "auto-fix can't run"
                why = "%s: %s (%s)" % (word, entry["label"], reason)
                finding = self.store.finding(run["finding_id"])
                if finding is None:    # thinned away across a long outage: no case to push on, but the result stands
                    self._end_unalerted(entry, run, state, why, now)
                else:
                    self._alert(entry, finding, state, why, self._buttons_now(entry), now, run=run, output=output)
                return
            finding = self.store.finding(run["finding_id"])
            if finding is not None and finding["closed_off"]:    # its card was turned off while the tool ran
                self._unchecked(run, now, ended=now, run_id=run_ref)
                return
            if finding is None or finding["closed"] is not None:    # it cleared (or is gone) while the tool still ran
                self.store.update_safe_run(run_id, ended=now, reason=reason, run_id=run_ref)
                self._worked(run, now)    # the verdict is in: no wait for the check deadline
                self._note(run["case_id"], now, "auto-fix worked: the finding cleared" + not_confirmed(reason), output)
                return
            card = self.tools.get(entry["tool"])
            deadline = check_deadline(now, card.every if card is not None else None)
            self.store.update_safe_run(run_id, result="checking", ended=now, deadline=deadline, reason=reason,
                                       run_id=run_ref)
            self._note(run["case_id"], now, "auto-fix ran: %s%s; the finding decides" % (
                entry["label"], not_confirmed(reason)), output)

    def finding_closed(self, row, now, off=False, unseen=False):
        """The finding closed: a run being checked for it worked (its digest line), unless `off` (its card was turned
        off) or `unseen` (closed quietly, with no run seeing it clear): then nothing says the fix worked and the run ends
        unchecked. Called under the engine's lock, before its case closes."""
        with self._lock():
            for run in self.store.safe_runs(host=row["host"], key=row["ident"], open_only=True):
                if run["finding_id"] == row["id"] and run["result"] == "checking":
                    if off or unseen:
                        self._unchecked(run, now, CARD_OFF if off else UNSEEN)
                    else:
                        self._worked(run, now)
                        self._note(run["case_id"], now, "auto-fix worked: the finding cleared"
                                   + not_confirmed(run["reason"], run["ended"] is not None))

    def _unchecked(self, run, now, why=CARD_OFF, **fields):
        """Nothing says whether the fix worked (`why`), so the run ends unchecked: never counted worked, never in the
        digest's fixed lines, and no failure either, so no push and no pause."""
        self.store.update_safe_run(run["id"], result="unchecked", judged=now, reason=why, **fields)
        self._note(run["case_id"], now, "auto-fix not checked: " + why)

    def _worked(self, run, now):
        """The run worked. Its host and key stay held until the verdict time plus the largest check window among
        the cards that still show a finding for them (none: no hold), so a slower card's next run clears its own
        case quietly instead of it pushing a problem the fix already cured."""
        window = max([check_window(getattr(self.tools.get(f["tool"]), "every", None))
                      for f in self.store.open_findings() if (f["host"], f["ident"]) == (run["host"], run["key"])],
                     default=0)
        self.store.update_safe_run(run["id"], result="worked", deadline=now + window, judged=now)

    def tick(self, now):
        """Runs past their deadline are judged by their finding: closed, it worked; seen again since the fix, it failed (a
        push, and the entry pauses); gone altogether (thinned), it failed too. Still open and not seen since, nobody
        knows yet: the run stays `checking` until a run of its card has looked, and holds nothing past its deadline, so
        the finding's case decides as any does. Each run is judged in its own try: one bad row never stops the others,
        and the first error is raised once all have been judged. Called under the engine's lock."""
        with self._lock():
            first = None
            for run in self.store.safe_runs(open_only=True):
                if run["deadline"] is None or run["deadline"] > now:
                    continue
                try:
                    self._judge(run, now)
                except Exception as e:
                    first = first or e
            if first is not None:
                raise first

    def _judge(self, run, now):
        entry = self.store.entry(run["entry_id"])
        finding = self.store.finding(run["finding_id"])
        if finding is None:
            self._end_unalerted(entry, run, "failed", "auto-fix failed: %s (the finding is gone)" % entry["label"],
                                now)
            return
        if finding["closed_off"]:    # its card was turned off: a run that never reported isn't a cure either
            self._unchecked(run, now)
            return
        if finding["closed"] is not None:
            self._worked(run, now)
            return
        # a tool that never reported was over by its timeout, or by the restart that cut it: the deadline counts from there
        if finding["last_seen"] <= (run["ended"] or run["deadline"] - CHECK_MAX_S):
            return    # nobody looked since the fix, or no run could tell: a later tick judges, once one has
        text = one_line(finding["text"] or "")
        if run["ended"] is None:    # the tool never reported (a restart, or a run that never came back)
            why = "auto-fix failed: %s ran, but %s is still there" % (entry["label"], text)
        elif run["reason"]:    # the tool ended, but its result was "not confirmed" (it keeps the reason)
            why = "auto-fix failed: %s could not confirm it worked, and %s is still there" % (entry["label"], text)
        else:
            why = "auto-fix failed: %s reported ok, but %s is still there" % (entry["label"], text)
        self._alert(entry, finding, "failed", why, self._buttons_now(entry), now, run=run)

    def _end_unalerted(self, entry, run, result, why, now):
        """The run's result when its finding can't be found: recorded, the entry pauses, and no push (there is no
        finding to put the case on)."""
        self.store.update_safe_run(run["id"], result=result, reason=why, ended=run["ended"] or now)
        if entry["state"] == "active":
            self.store.update_entry(entry["id"], state="paused", paused_at=now, pause_reason=why)

    def _buttons_now(self, entry):
        """The entry's card's current buttons for its finding (its latest output)."""
        latest = self.store.latest(entry["tool"], entry["host"]) or {}
        output = latest.get("output")
        return buttons_for(parse(output).actions, entry["host"], entry["key"]) if output else []

    def _alert(self, entry, finding, result, why, actions, now, *, run=None, started=None, output=None):
        """One push and one case for the entry's failure (CaseBook.autofix_alert), the run's result, and the pause.
        `run` is the run row it judges; without one (came back, could not run) a row is added, started now."""
        text = why + PAUSED
        actions = [a for a in actions if not getattr(self.tools.get(a["tool"]), "off", "")]    # a dead button is none
        for held in self.store.safe_runs(host=entry["host"], key=entry["key"]):    # the alert is the verdict now: a
            if held["result"] == "worked" and (held["deadline"] or 0) > now:       # worked run's grace ends, so the
                self.store.update_safe_run(held["id"], deadline=now)               # marked case pushes at once
        cid = self.cases.autofix_alert(finding, text, now, card=self._card(entry), actions=actions,
                                       entry_id=entry["id"], output=output)
        if run is None:
            self.store.add_safe_run(entry_id=entry["id"], host=entry["host"], key=entry["key"],
                                    finding_id=finding["id"], finding_first_seen=finding["first_seen"], case_id=cid,
                                    started=started, ended=started, result=result, reason=why)
        else:
            self.store.update_safe_run(run["id"], result=result, reason=why, case_id=cid)
        if entry["state"] == "active":
            self.store.update_entry(entry["id"], state="paused", paused_at=now, pause_reason=why)

    # -- the digest ------------------------------------------------------------------------------------

    def digest_parts(self, since, now):
        """What the digest adds (Notifier.maybe_digest's `extras`, beside CaseBook.digest_parts):
        - `autofix_lines`: `<host>: <label> at <HH:MM> (<finding text> at <HH:MM>)`, one per run that worked (its
          start, then the finding's first sighting) judged worked (`judged`, the verdict time) within [since, now],
          in host order then time. A run whose tool ended `not confirmed` (it keeps the tool's words as its `reason`:
          a retry that started nothing, say) has its line too, with ` (not confirmed: <the words>)` after it, so a no-op
          reads as one;
        - `paused_lines`: `<host>: <label>: paused since <Mon DD HH:MM> (<why>)`, one per paused entry, in every
          digest until it is resumed or removed;
        - `autofixed_findings`: the finding ids of `autofix_lines`, in the same order. The digest drops a finding
          from "Cleared" only while its fixed line is shown in that digest. A finding whose run is still pending
          shows as "Cleared" as usual; judged worked later, the next digest lists it as fixed too."""
        zone = self.config.zone
        order = {name: i for i, name in enumerate(self.cases._host_names())}

        def at(t, form="%H:%M"):
            return datetime.datetime.fromtimestamp(t, zone).strftime(form)

        fixed = []
        for run in self.store.safe_fixed(since, now):
            entry, finding = self.store.entry(run["entry_id"]), self.store.finding(run["finding_id"])
            if entry is None or finding is None:
                continue
            fixed.append(((order.get(run["host"], len(order)), run["host"], run["started"], run["id"]),
                          "%s: %s at %s (%s at %s)%s" % (run["host"], entry["label"], at(run["started"]),
                                                         one_line(finding["text"] or ""), at(finding["first_seen"]),
                                                         not_confirmed(run["reason"], run["ended"] is not None)),
                          finding["id"]))
        fixed.sort()
        paused = sorted((order.get(e["host"], len(order)), e["host"], e["paused_at"] or 0, e["id"],
                         "%s: %s: paused since %s (%s)" % (e["host"], e["label"],
                                                          at(e["paused_at"] or 0, "%b %d %H:%M"),
                                                          one_line(e["pause_reason"] or "")))
                        for e in self.store.entries() if e["state"] == "paused")
        return {"autofix_lines": [line for _, line, _ in fixed], "paused_lines": [p[-1] for p in paused],
                "autofixed_findings": [fid for _, _, fid in fixed]}

    def _card(self, entry):
        tool = self.tools.get(entry["tool"])
        return toolspec.card_title(tool, entry["host"]) if tool is not None else entry["card"]

    def _note(self, case_id, now, text, output=None):
        """A timeline line on the finding's case, while it is open."""
        case = self.store.case(case_id) if case_id is not None else None
        if case is not None and case["closed"] is None:
            self.store.add_line(case_id, now, "auto-fix", text,
                                detail=scrub.cut(output, EXCERPT_MAX, self.config.secrets()) if output else None)

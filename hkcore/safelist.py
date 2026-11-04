"""The safe list (docs/design.md, The safe list): after a card's own fix button worked, housekeepd offers that exact
rule, and one tap approves it as an entry. An entry is five values compared exactly: the finding's host, its card
tool and key, the fix tool and the button's own arguments in canonical form (toolspec.canonical_args).

An offer is a one-time code in `fix_codes` with kind `offer`: it holds the five values, the finding's text, the
label and the case or run it came from. Nothing about the rule is ever taken from a request. Approving uses the code
once; a used or expired one is refused (OFFER_GONE) and an unknown one is a LookupError, and neither stores anything.

The engine owns one SafeList. Every method that changes something takes the engine's lock (`cases.outer`), so the
lock order stays engine, CaseBook, store. The words every client shows (the rule, the button) are built here once."""
import json
import secrets
import sqlite3
import time

from hkcore import toolspec
from hkcore.blocks import one_line
from hkcore.store import SAFE_RUNS_KEEP_S  # noqa: F401 (the safe list's constant; the store thins by it)

OFFER_TTL_S = 86400    # an offer lasts this long, whatever becomes of its case
OFFER_GONE = "this offer was already used or has expired"
OFFER_BUTTON = "Do this automatically next time"
RESUME_BUTTON = "Resume auto-fix"
FINDING_TEXT_MAX = 120    # characters of the finding's text in the rule's words
VIAS = ("push", "case", "home", "list", "hk")    # approval channels: a label only, it never decides anything


def rule_words(host, card_label, finding_text, label):
    """The one line that says exactly what an entry does."""
    text = one_line(finding_text or "")
    if len(text) > FINDING_TEXT_MAX:
        text = text[:FINDING_TEXT_MAX - 1] + "…"
    return "From now on, on %s: when the %s card finds `%s`, %s, at most once a day." % (host, card_label, text, label)


def _args_of(row):
    try:
        args = json.loads(row["args"] or "{}")
    except ValueError:
        return {}
    return args if isinstance(args, dict) else {}


def _rule_of(row):
    """(host, card tool, key, fix tool, canonical args) of an offer row."""
    return (row["host"], row["finding_tool"], row["finding_key"], row["tool"], toolspec.canonical_args(_args_of(row)))


class SafeList:
    def __init__(self, store, config, cases, tools, *, clock=time.time):
        self.store, self.config, self.cases, self.tools, self.clock = store, config, cases, tools, clock

    def _lock(self):
        return self.cases.outer    # the engine's lock, once an Engine owns the CaseBook

    def _card_label(self, tool_name):
        tool = self.tools.get(tool_name)
        return toolspec.label(tool) if tool is not None else tool_name

    # -- offers ----------------------------------------------------------------------------------------

    def offer_for_fix(self, fix, now):
        """The offer for a fix that worked, or None when it doesn't qualify: the fix was a card's own button for its
        finding (source `card`), on the finding's own host, with a tool that says `auto = true`; and no active entry
        has the rule. A paused entry's rule gets a "Resume auto-fix" offer. An offer still open for the same rule is
        shown again instead of a new one. `fix` holds host, finding_tool, finding_key, finding_text, card, fix_tool,
        fix_host, args, label, source, case_id and run_id. The answer carries the code (for the push button)."""
        host, ftool, fkey = fix.get("host"), fix.get("finding_tool"), fix.get("finding_key")
        if fix.get("source") != "card" or not host or not ftool or not fkey or fix.get("fix_host") != host:
            return None
        tool = self.tools.get(fix.get("fix_tool"))
        if tool is None or tool.error or not tool.auto:
            return None
        args = {str(k): v for k, v in (fix.get("args") or {}).items()}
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
            label = fix.get("label") or toolspec.fix_label(tool, tool.name, args)
            code = secrets.token_urlsafe(16)
            self.store.add_fix_code(code, fix.get("case_id"), tool.name, host, args, label, now, now + OFFER_TTL_S,
                                    kind="offer", source="card", finding_tool=ftool, finding_key=fkey,
                                    finding_text=text, card=self._card_label(ftool), run_id=fix.get("run_id"),
                                    entry_id=entry_id)
            return self._offer_json(self.store.fix_code(code), True)

    def _offer_json(self, row, with_code):
        resume = row["entry_id"] is not None
        out = {"id": row["id"], "host": row["host"],
               "words": rule_words(row["host"], row["card"], row["finding_text"], row["label"]),
               "label": row["label"], "button": RESUME_BUTTON if resume else OFFER_BUTTON, "resume": resume,
               "entry": row["entry_id"], "case": row["case_id"], "run": row["run_id"], "expires": row["expires"]}
        if with_code:
            out["code"] = row["code"]
        return out

    def offers(self, now, with_code=False):
        """The open offers, oldest first; the codes only `with_code` (page callers)."""
        return [self._offer_json(r, with_code) for r in self.store.offers(now)]

    def case_offer(self, case_id, now, with_code):
        """The open offer to show on a case: one it made, else one for the same finding (a later case of the same
        problem shows the offer an earlier one made). None when there is none."""
        case = self.store.case(case_id)
        if case is None:
            return None
        rows = self.store.offers(now)
        mine = [r for r in rows if r["case_id"] == case_id]
        if not mine and case["source"] == "finding":
            tool, _, key = (case["ident"] or "").partition("/")
            mine = [r for r in rows if (r["host"], r["finding_tool"], r["finding_key"]) == (case["host"], tool, key)]
        return self._offer_json(mine[-1], with_code) if mine else None

    # -- approving -------------------------------------------------------------------------------------

    def approve(self, *, code=None, offer_id=None, via, device, now):
        """Approves an offer, by its code (a button) or its id (`hk`, the list): the entry it makes, or the paused
        entry it resumes. LookupError for no such offer, PermissionError(OFFER_GONE) for one used or expired."""
        via = via if via in VIAS else "push"
        device = str(device or "")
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
                try:
                    eid = self.store.add_entry(
                        **fields, card=row["card"], finding_text=row["finding_text"], label=row["label"],
                        proposed_case=row["case_id"], proposed_run=row["run_id"], proposed_at=row["created"],
                        approved_at=now, approved_via=via, approved_device=device, state="active")
                except sqlite3.IntegrityError:    # another process made it in between: that entry stands
                    eid = self.store.entry_for(*rule)["id"]
            else:
                eid = entry["id"]
                if entry["state"] != "active":
                    self._set_active(eid, via, device, now)
            return self.entry_json(self.store.entry(eid), now)

    # -- entries ---------------------------------------------------------------------------------------

    def _entry(self, entry_id):
        try:
            row = self.store.entry(int(entry_id))
        except (TypeError, ValueError):
            row = None
        if row is None:
            raise LookupError("no safe-list entry %s" % (str(entry_id)[:20],))
        return row

    def cant_run(self, row):
        """Why the entry's next run could not start (its tool is missing, broken or no longer `auto`), or None."""
        tool = self.tools.get(row["fix_tool"])
        if tool is None:
            return "the tool %s is not installed" % row["fix_tool"]
        if tool.error:
            return "the tool %s is broken: %s" % (row["fix_tool"], tool.error)
        if not tool.auto:
            return "the tool %s no longer has auto = true" % row["fix_tool"]
        return None

    def entry_json(self, row, now):
        runs = self.store.safe_runs(entry_id=row["id"])
        last = runs[-1] if runs else None
        return {"id": row["id"], "host": row["host"], "tool": row["tool"], "card": row["card"], "key": row["key"],
                "fix_tool": row["fix_tool"], "fix_args": row["fix_args"], "label": row["label"],
                "finding_text": row["finding_text"],
                "words": rule_words(row["host"], row["card"], row["finding_text"], row["label"]),
                "state": row["state"], "paused_at": row["paused_at"], "pause_reason": row["pause_reason"],
                "approved": {"via": row["approved_via"], "device": row["approved_device"], "at": row["approved_at"]},
                "resumed": None if row["resumed_at"] is None else {"via": row["resumed_via"],
                                                                   "device": row["resumed_device"],
                                                                   "at": row["resumed_at"]},
                "proposed": {"case": row["proposed_case"], "run": row["proposed_run"], "at": row["proposed_at"]},
                "last_run": None if last is None else {"started": last["started"], "ended": last["ended"],
                                                       "result": last["result"], "reason": last["reason"],
                                                       "case": last["case_id"]},
                "runs": len(runs), "cant_run": self.cant_run(row)}

    def entries(self, now):
        return [self.entry_json(r, now) for r in self.store.entries()]

    def pause(self, entry_id, reason, now):
        """Pauses the entry (one already paused keeps when and why). LookupError for no such entry."""
        with self._lock():
            row = self._entry(entry_id)
            if row["state"] != "paused":
                self.store.update_entry(row["id"], state="paused", paused_at=now, pause_reason=str(reason))
            return self.entry_json(self.store.entry(row["id"]), now)

    def _set_active(self, entry_id, via, device, now):
        self.store.update_entry(entry_id, state="active", paused_at=None, pause_reason=None, resumed_at=now,
                                resumed_via=via if via in VIAS else "push", resumed_device=str(device or ""))

    def resume(self, entry_id, via, device, now):
        """Resumes a paused entry, recording who and when (an active one is left as it is)."""
        with self._lock():
            row = self._entry(entry_id)
            if row["state"] != "active":
                self._set_active(row["id"], via, device, now)
            return self.entry_json(self.store.entry(row["id"]), now)

    def remove(self, entry_id, now):
        """Deletes the entry and its run rows (its runs stay on their cases' timelines); an open offer to resume it
        stops working. LookupError for no such entry."""
        with self._lock():
            row = self._entry(entry_id)
            self.store.void_entry_offers(row["id"], "removed", now)
            self.store.delete_entry(row["id"])
        return None

    def entry_of_case(self, case, now=None):
        """The entry (any state; an active one first, then the newest) for the case's finding (its host, card tool
        and key), as entry_json, or None."""
        if case.get("source") != "finding":
            return None
        tool, _, key = (case.get("ident") or "").partition("/")
        rows = [r for r in self.store.entries() if (r["host"], r["tool"], r["key"]) == (case["host"], tool, key)]
        if not rows:
            return None
        row = max(rows, key=lambda r: (r["state"] == "active", r["id"]))
        return self.entry_json(row, self.clock() if now is None else now)

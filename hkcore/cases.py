"""The CaseBook (design sections 2 and 4): every alert becomes a case, which waits up to WAIT_S for llm's why and
then pushes once, by the push rules of design 4.2.

A case's state lives in the store, so a restart keeps its deadline (it still pushes once, at the old time) and
puts a triage that was running back in the queue. The CaseBook has one lock of its own and also takes the
engine's lock (`outer`, set by the engine) first, because it reads and writes finding rows: lock order is engine,
then cases, and the CaseBook never calls the engine. Pushes are only rows queued with the notifier."""
import dataclasses
import datetime
import json
import re
import secrets
import sys
import threading
import time
import traceback
import urllib.parse

from hkcore import scrub
from hkcore.blocks import one_line, strip_spans
from hkcore.notify import PRIORITY
from hkcore.triage import llm_pushes

WAIT_S = 180    # from the case opening to its push, at the latest
P_ALERT, P_URGENT, P_JUDGE, P_LOOK = 0, 1, 2, 3    # triage queue priorities, the lowest first
HOG_AGAIN_S = 86400    # at most one hog case per (host, key) per day (Task 8)
FIX_TTL_S = 86400    # a one-tap fix code lasts until its case closes or this long (Task 11)
EXCERPT_MAX = 16384    # bytes of a capture's excerpt kept on its case
HOST_NOTES_MAX = 8192    # bytes (UTF-8) of one host's notes for llm
TITLE_IN_NOTE = 80    # characters of a case title quoted in a Noise or Should-have-pushed line
FIX_GONE = "this fix was already used or has expired"
TEACH = {"noise": "noise", "quiet": "noise", "should-push": "should-push", "missed": "should-push",
         "should-have-pushed": "should-push"}
TEACH_LINE = {"noise": "noise", "should-push": "should have pushed"}

FINDING_KINDS = ("rule", "security", "hog", "detector")
PUSH_KIND = {"rule": "fail"}    # the notifier kind a case pushes with; every other kind pushes as itself
SUFFIX = {"push": " (pushed)", "quiet": " (kept quiet by llm)", "digest": " (no verdict)"}
OFF = "llm off: no llm_key"


def priority_of(kind, urgent=False):
    if kind in ("rule", "security"):
        return P_ALERT
    if kind == "note":
        return P_URGENT if urgent else P_LOOK
    if kind in ("capture", "hog"):
        return P_JUDGE
    return P_LOOK


def cut_bytes(text, limit):
    """`text` cut to at most `limit` UTF-8 bytes (never mid-character)."""
    data = str(text).encode()
    return str(text) if len(data) <= limit else data[:limit].decode(errors="ignore")


def _verdict_of(case):
    """The stored verdict as a dict, or None."""
    try:
        v = json.loads(case.get("verdict") or "null")
    except ValueError:
        return None
    return v if isinstance(v, dict) else None


def teach_verb(verb):
    """`noise` or `should-push` for a teach verb and its synonyms (any case, `_` or spaces for `-`), else None."""
    return TEACH.get(re.sub(r"[\s_-]+", "-", str(verb).strip().lower()))


def quoted_title(title):
    """A case title as it goes into the user's trusted notes: plain one-line text (no spans, no control characters),
    no double quotes (so it cannot close its quotes), at most TITLE_IN_NOTE characters."""
    text = strip_spans(one_line(title)).replace('"', "'")
    return text if len(text) <= TITLE_IN_NOTE else text[:TITLE_IN_NOTE - 1].rstrip() + "…"


class TooLong(ValueError):
    """Host notes over HOST_NOTES_MAX."""


def _json_of(text, default):
    try:
        value = json.loads(text) if text else default
    except ValueError:
        return default
    return value if isinstance(value, type(default)) else default


def _as_dict(verdict):
    """A Verdict as a dict; a stored verdict (already a dict, _verdict_of) or None as it is."""
    return dataclasses.asdict(verdict) if dataclasses.is_dataclass(verdict) else verdict


class CaseBook:
    def __init__(self, store, config, hosts, *, notifier=None, clock=time.time):
        """`hosts` is taken for the interface's sake (the engine's own list); `clock` stamps the restart lines."""
        self.store, self.config, self.notifier = store, config, notifier
        self.zone = config.zone
        self.outer = threading.RLock()    # the engine's lock once an Engine uses this book (it sets this)
        self._lock = threading.RLock()
        self.llm_on = bool(getattr(config, "llm_key", ""))
        now = clock()
        with self._lock:
            for c in self.store.triage_rows(("running", "queued", "retry")):
                if not self.llm_on:    # the key was taken out: these cases are llm off now
                    self.store.update_case(c["id"], triage="off")
                elif c["triage"] == "running":    # a restart stopped its triage: it runs again
                    self.store.update_case(c["id"], triage="queued")
                    self.store.add_line(c["id"], now, "triage", "triage requeued after a restart")

    def _locked(self):
        return _Both(self.outer, self._lock)

    @staticmethod
    def _log(what, exc):
        sys.stderr.write("housekeepd: %s: %s\n%s" % (what, exc, "".join(traceback.format_exception(exc))))

    # -- opening -------------------------------------------------------------------------------------

    def open_for_finding(self, finding, kind, now, *, card="", actions=None):
        """The open case of this finding, or a new one. `finding` is its store row; `card` is its card's title
        and `actions` its card's buttons for it (the engine passes both, P6). The ident is `<tool>/<ident>`:
        findings are unique per tool, cases per (source, host, ident)."""
        if kind not in FINDING_KINDS:
            raise ValueError("open_for_finding: kind %r" % (kind,))
        ident = "%s/%s" % (finding["tool"], finding["ident"])
        with self._locked():
            case = self.store.open_case_for("finding", finding["host"], ident)
            if case is not None:
                if finding.get("case_id") != case["id"]:
                    self.store.set_finding_case(finding["id"], case["id"])
                return case["id"]
            cid = self.store.add_case(
                host=finding["host"], source="finding", kind=kind, title=finding["text"], ident=ident,
                finding_id=finding["id"], evidence="%s %s: %s" % (finding["level"], card or finding["tool"],
                                                                finding["text"]),
                opened=now, priority=priority_of(kind), deadline=now + WAIT_S,
                triage="queued" if self.llm_on else "off", security=int(kind == "security"), card=card,
                actions=json.dumps(actions) if actions else None)
            self.store.set_finding_case(finding["id"], cid)
            self.store.add_line(cid, now, "opened", "%s %s" % (finding["level"], finding["text"]))
            return cid

    def open_for_event(self, event_id, host, title, body, excerpt, always_notify, now, *, finding_id=None):
        """A capture case for event `event_id`; `finding_id` is the event's note finding (its text says what
        became of the push, and its expiry closes the case)."""
        with self._locked():
            cid = self.store.add_case(
                host=host, source="event", kind="capture", title=title, ident="event:%d" % event_id,
                event_id=event_id, finding_id=finding_id, evidence="%s\n%s" % (title, body or ""), opened=now,
                priority=P_JUDGE, deadline=now + WAIT_S, triage="queued" if self.llm_on else "off",
                always_notify=int(bool(always_notify)))
            if finding_id is not None:
                self.store.set_finding_case(finding_id, cid)
            self.store.add_line(cid, now, "opened", "capture: %s%s" % (title, " (always notify)" if always_notify
                                                                        else ""),
                                detail=cut_bytes(excerpt, EXCERPT_MAX) if excerpt else None)
            return cid

    # -- the push rule ----------------------------------------------------------------------------------

    def _finding_open(self, case):
        f = self.store.finding(case["finding_id"]) if case.get("finding_id") is not None else None
        if f is None or f["closed"] is not None or f["case_id"] != case["id"]:
            return None
        return f

    def decide(self, case, verdict, now):
        """push, quiet, digest or none for `case` (design 4.2); `verdict` is llm's (a Verdict or its dict) or
        None. It changes nothing."""
        v = _as_dict(verdict)
        say = v.get("push") if v else None
        kind = case["kind"]
        if kind == "rule":
            f = self._finding_open(case)
            return "push" if f is not None and f["level"] == "fail" else "none"
        if kind == "security":
            if case.get("source") == "finding":
                return "push" if self._finding_open(case) is not None else "none"
            return "push"
        if kind == "capture":
            if case.get("always_notify") or say is True:
                return "push"
            return "quiet" if say is False else "digest"
        if kind == "hog":
            return {True: "push", False: "quiet"}.get(say, "digest")
        if kind == "note":
            if case.get("security"):
                return "push"
            if case.get("urgent"):
                return "quiet" if say is False else "push"    # llm off: an urgent note still pushes (ruling 4)
            return "digest"
        return "digest"    # detector, look and review cases never push (P8)

    def _push(self, case, verdict, now):
        """Queues the case's push; (True, push id or None) when queued, (False, None) when the notifier failed
        (logged; the next tick tries again)."""
        if self.notifier is None:
            return True, None
        lines = []
        v = _as_dict(verdict)
        if v and v.get("why"):
            lines.append(scrub.push_why(v["why"], self.config.secrets()))
        if case["source"] == "finding":
            f = self.store.finding(case["finding_id"])
            text = f["text"] if f else case["title"]
            since = datetime.datetime.fromtimestamp(f["first_seen"] if f else case["opened"],
                                                    self.zone).strftime("%H:%M")
            lines.append("%s · since %s" % (case.get("card") or (f or {}).get("tool") or "", since))
        else:
            text = case["title"]
            event = self.store.event(case["event_id"]) if case.get("event_id") is not None else None
            lines.append((event or {}).get("body") or "")
        kind = PUSH_KIND.get(case["kind"], case["kind"])
        page = self.config.page_url
        fix = self._ensure_fix(case, verdict, now)
        actions = None
        if fix is not None and page:
            if getattr(self.config, "fix_buttons", "http") == "view":
                actions = [{"label": "Open case", "url": page + "#case/%d" % case["id"], "method": "VIEW"}]
            else:    # P22
                actions = [{"label": fix["label"], "url": urllib.parse.urljoin(page, "api/fix/" + fix["code"]),
                            "method": "POST"}]
        try:
            pid = self.notifier.queue(kind, "%s: %s" % (case["host"], text), "\n".join(x for x in lines if x),
                                      PRIORITY[kind], click=page + "#case/%d" % case["id"] if page else None,
                                      actions=actions, security=bool(case.get("security")), case_id=case["id"])
        except Exception as e:
            self._log("queueing the push of case %d" % case["id"], e)
            return False, None
        return True, pid

    # -- one-tap fixes (design 4.3) ---------------------------------------------------------------------

    @staticmethod
    def fix_of(case, verdict):
        """(tool, host, args) the case's fix button runs, or None: the card's own action for the finding comes
        first (planted text cannot steer it), then llm's checked fix."""
        for a in _json_of(case.get("actions"), []):
            if isinstance(a, dict) and isinstance(a.get("tool"), str) and a["tool"].strip():
                return a["tool"].strip(), a.get("host") or case["host"], dict(a.get("args") or {})
        v = _as_dict(verdict)
        fx = v.get("fix") if v else None
        if isinstance(fx, dict) and isinstance(fx.get("tool"), str) and fx["tool"].strip():
            return fx["tool"].strip(), fx.get("host") or case["host"], dict(fx.get("args") or {})
        return None

    def _ensure_fix(self, case, verdict, now):
        """The case's valid fix code ({"code", "label"}), issued now when it has a fix and none is valid; None when
        it has no fix or is closed. A code runs exactly that one fix, once, until the case closes or FIX_TTL_S."""
        if case.get("closed") is not None:
            return None
        have = self.store.case_fix_code(case["id"], now)
        if have is not None:
            return {"code": have["code"], "label": have["label"]}
        fix = self.fix_of(case, verdict)
        if fix is None:
            return None
        tool, host, args = fix
        args = {str(k): v if isinstance(v, (str, int, float, bool)) or v is None else str(v) for k, v in args.items()}
        label = " ".join(["Run:", tool] + [str(v) for v in args.values() if v not in (None, "")])
        code = secrets.token_urlsafe(16)
        self.store.add_fix_code(code, case["id"], tool, host, args, label, now, now + FIX_TTL_S)
        self.store.add_line(case["id"], now, "fix", "fix offered: %s" % label)
        return {"code": code, "label": label}

    def _apply(self, case, verdict, now, no_verdict=None):
        """Decides an undecided case and acts on it: the push, the note's suffix, the timeline lines (first the
        `no_verdict` reason, when given). False when its push could not be queued: it stays undecided, with no
        line, and the next tick tries again."""
        decision = self.decide(case, verdict, now)
        push_id = None
        if decision == "push":
            ok, push_id = self._push(case, verdict, now)
            if not ok:
                return False
        if no_verdict:
            self.store.add_line(case["id"], now, "no verdict", no_verdict)
        if decision == "push":
            f = self.store.finding(case["finding_id"]) if case.get("finding_id") is not None else None
            if case["source"] == "finding" and f is not None and f["level"] == "fail":    # P1: Resolved follows
                self.store.set_pushed(f["id"], 1, push_id)
        self.store.update_case(case["id"], decided=decision, decided_at=now, push_id=push_id)
        line = {"push": "pushed", "quiet": "kept quiet", "digest": "to the digest"}.get(decision)
        if line:
            self.store.add_line(case["id"], now, line, {"push": "pushed", "quiet": "kept quiet by llm",
                                                        "digest": "to the digest"}[decision])
        self._suffix(case, decision)
        case = self.store.case(case["id"])
        if decision == "none":
            self._close(case, "nothing to push: the finding cleared", now)
        else:
            self._settle(case, now)
            self._ensure_fix(self.store.case(case["id"]), verdict, now)    # the case page offers it too
        return True

    def _suffix(self, case, decision):
        """The event's note says what became of its push."""
        if case["source"] == "event" and decision in SUFFIX and case.get("finding_id") is not None:
            f = self.store.finding(case["finding_id"])
            if f is not None and f["closed"] is None:
                self.store.update_finding(f["id"], text=case["title"] + SUFFIX[decision])

    def _settle(self, case, now):
        """Closes what is done: a capture with its decision and its verdict (or with none coming: triage off or
        given up), and a hog llm kept quiet (its finding stays, as a note)."""
        if case["closed"] is not None or case["decided"] is None:
            return
        if case["kind"] == "capture" and (case["verdict"] or case["triage"] not in ("queued", "running", "retry")):
            self._close(case, "settled" if case["verdict"] else "no verdict coming", now)
        elif case["kind"] == "hog" and case["decided"] == "quiet":
            self._close(case, "kept quiet by llm", now)

    def _no_verdict_reason(self, case):
        triage = case["triage"]
        if triage == "off":
            return OFF if not self.llm_on else "llm off"
        if triage == "running":
            return "still triaging"
        if triage == "queued":
            ahead = [c for c in self.store.triage_rows(("queued", "running"))
                     if (c["priority"], c["id"]) < (case["priority"], case["id"])]
            return "queued behind %d" % len(ahead) if ahead else "still queued"
        last = next((ln["text"] for ln in reversed(self.store.lines(case["id"]))
                     if ln["kind"] == "triage" and ln["text"].startswith("triage failed: ")), "")
        return "llm " + last[len("triage failed: "):] if last else "llm unreachable"

    def tick(self, now):
        """Every open, undecided case past its deadline is decided without a verdict. One that has its verdict
        already (its push could not be queued then) is due at once, and pushes with it."""
        with self._locked():
            for case in reversed(self.store.cases(open_only=True, limit=1000000)):    # the oldest pushes first
                if case["decided"] is not None:
                    continue
                v = _verdict_of(case)
                if v is None and now < (case["deadline"] or 0):
                    continue
                try:
                    self._apply(case, v, now, no_verdict=None if v else self._no_verdict_reason(case))
                except Exception as e:    # one broken case never stops the others
                    self._log("deciding case %d" % case["id"], e)

    def verdict(self, case_id, verdict, dropped, now):
        """llm's verdict (or None, `dropped` saying why there is none) for the case. An undecided case is
        decided now; one already decided only gains the why."""
        with self._locked():
            case = self.store.case(case_id)
            if case is None:
                return
            v = _as_dict(verdict)
            self.store.update_case(case_id, triage="done", verdict=json.dumps(v) if v else case["verdict"])
            if v:
                self.store.add_line(case_id, now, "verdict", "\n".join(v.get("why") or []))
            else:
                self.store.add_line(case_id, now, "no verdict", dropped or "no verdict")
            if v and dropped:
                self.store.add_line(case_id, now, "fix dropped", dropped)
            case = self.store.case(case_id)
            if case["closed"] is not None:
                return
            if case["decided"] is None:
                self._apply(case, v, now)
            elif case["decided"] == "digest" and case["kind"] in ("capture", "hog") and v:
                # it went to the digest only because no verdict came in time (a verdict or always_notify
                # decides push or quiet): a late push still pushes, once; a late no-push only fixes the note
                if v.get("push") is True:
                    self.store.update_case(case_id, decided=None, decided_at=None)
                    self._apply(self.store.case(case_id), v, now)    # a failed queue: the next tick retries
                elif v.get("push") is False:
                    if case["kind"] == "hog":    # as if llm had kept it quiet in time: it closes, a quiet note
                        self.store.update_case(case_id, decided="quiet", decided_at=now)
                        self.store.add_line(case_id, now, "kept quiet", "kept quiet by llm")
                    self._suffix(case, "quiet")
                    self._settle(self.store.case(case_id), now)
                else:    # a why without a push or no-push: it stays in the digest
                    self._settle(case, now)
            else:
                self._settle(case, now)
            self._ensure_fix(self.store.case(case_id), v, now)    # a late fix: on the case page

    # -- closing --------------------------------------------------------------------------------------

    def _close(self, case, reason, now):
        if case["closed"] is not None:
            return
        if case["triage"] in ("queued", "retry"):
            self.store.update_case(case["id"], triage="off")
            self.store.add_line(case["id"], now, "triage", "closed before triage")
        self.store.update_case(case["id"], closed=now, close_reason=reason)
        self.store.add_line(case["id"], now, "closed", reason)
        self.store.expire_fix_codes(case["id"], now)

    def _case_of_finding(self, finding_id):
        f = self.store.finding(finding_id)
        if f is None or f["case_id"] is None:
            return None, f
        case = self.store.case(f["case_id"])
        return (case if case is not None and case["closed"] is None else None), f

    def finding_closed(self, finding_id, now):
        """The finding cleared (or expired, or left): its open case closes. One still undecided closes as `none`:
        no push and no Resolved (design 4.1)."""
        with self._locked():
            case, _ = self._case_of_finding(finding_id)
            if case is None:
                return
            if case["decided"] is None:
                self.store.update_case(case["id"], decided="none", decided_at=now)
                reason = "cleared before the push"
            else:
                if case["source"] == "finding":
                    self.store.add_line(case["id"], now, "resolved", "the finding cleared")
                reason = "the note expired" if case["source"] == "event" else "resolved"
            self._close(self.store.case(case["id"]), reason, now)

    def finding_changed(self, finding_id, level, now):
        """A finding was seen at `level`. A rule case whose finding is no longer `fail` closes and lets go of the
        finding, so its next `fail` opens a new case and pushes again (P4). A detector case whose finding turns
        `fail` does the same, so the rule case that pushes can open."""
        with self._locked():
            case, f = self._case_of_finding(finding_id)
            if case is None:
                return
            if case["kind"] == "rule" and level != "fail":
                reason = "no longer fail"
            elif case["kind"] == "detector" and level == "fail":
                reason = "now fail: a rule case follows"
            else:
                return
            if case["decided"] is None:
                self.store.update_case(case["id"], decided="none", decided_at=now)
            else:
                self.store.add_line(case["id"], now, "resolved", "the finding is %s now" % level)
            self._close(self.store.case(case["id"]), reason, now)
            self.store.set_finding_case(finding_id, None)

    def expected(self, case_id, now):
        """The user marked the case's item expected: an `expected` line, and the case closes (no push, when it
        had not pushed yet)."""
        with self._locked():
            case = self.store.case(case_id)
            if case is None:
                return
            self.store.add_line(case_id, now, "expected", "marked expected")
            if case["closed"] is None:
                if case["decided"] is None:
                    self.store.update_case(case_id, decided="none", decided_at=now)
                self._close(self.store.case(case_id), "expected", now)

    # -- the user's taps ---------------------------------------------------------------------------------

    def _case(self, case_id):
        case = self.store.case(case_id) if isinstance(case_id, int) else None
        if case is None:
            raise LookupError("no case %r" % (case_id,))
        return case

    def dismiss(self, case_id, now):
        """Dismiss: an open case that is not a finding's closes (`dismissed`), with no push. ValueError for a
        finding's case (it closes when its finding clears) and for a security case not decided yet (it pushes
        first): a tap can never silence a rule fail or a security push."""
        with self._locked():
            case = self._case(case_id)
            if case["source"] == "finding":
                raise ValueError("a %s case closes when its finding clears; it cannot be dismissed" % case["kind"])
            if case["closed"] is not None:
                return
            if (case.get("security") or case["kind"] == "security") and case["decided"] is None:
                raise ValueError("a security case pushes before it can be dismissed: try again in a few minutes")
            self.store.add_line(case_id, now, "dismissed", "dismissed by the user")
            if case["decided"] is None:
                self.store.update_case(case_id, decided="none", decided_at=now)
            self._close(self.store.case(case_id), "dismissed", now)

    def teach(self, case_id, verb, now):
        """Noise or Should have pushed (design 4.4, P24): one line in the host's notes for llm, on a case llm
        decides (a capture, a hog, an urgent note), open or closed. Returns the line."""
        which = teach_verb(verb)
        if which is None:
            raise ValueError("unknown tap %r: use noise or should-push" % (str(verb)[:40],))
        with self._locked():
            case = self._case(case_id)
            if not llm_pushes(case):
                raise ValueError("noise and should-push are only for cases llm decides (captures, hogs and urgent "
                                 "notes), not this %s case" % case["kind"])
            day = datetime.datetime.fromtimestamp(now, self.zone).date().isoformat()
            line = '%s: "%s" (%s)' % (TEACH_LINE[which], quoted_title(case["title"] or ""), day)
            notes = self.store.host_note(case["host"])
            text = notes + ("\n" if notes and not notes.endswith("\n") else "") + line
            if len(text.encode()) > HOST_NOTES_MAX:
                raise ValueError("the notes for %s are at their limit of %d bytes: shorten them on the page first"
                                 % (case["host"], HOST_NOTES_MAX))
            self.store.set_host_note(case["host"], text, now)
            self.store.add_line(case_id, now, "taught", line)
            return line

    def set_notes(self, host, text, now):
        """The user's own edit of a host's notes (the host is a configured name): replaced whole."""
        if len(str(text).encode()) > HOST_NOTES_MAX:
            raise TooLong("host notes are at most %d bytes" % HOST_NOTES_MAX)
        self.store.set_host_note(host, str(text), now)

    # -- what the page and hk read ------------------------------------------------------------------------

    @staticmethod
    def brief(case):
        why = (_verdict_of(case) or {}).get("why") or []
        return {"id": case["id"], "host": case["host"], "kind": case["kind"], "source": case["source"],
                "title": case["title"], "opened": case["opened"], "closed": case["closed"],
                "decided": case["decided"], "quiet": case["decided"] == "quiet",
                "needs_claude": bool(case.get("needs_claude")),
                "why": str(why[0]) if isinstance(why, list) and why else "", "triage": case["triage"]}

    def briefs(self, open_only=False, since=None):
        return [self.brief(c) for c in self.store.cases(open_only=open_only, since=since)]

    def detail(self, case_id, now, with_code=False):
        """The case with its evidence, verdict, timeline and fix ({"label", "code"} while a code is valid; the code
        only `with_code`, for the page). LookupError for no such case."""
        case = self._case(case_id)
        code = self.store.case_fix_code(case_id, now)
        fix = None
        if code is not None:
            fix = {"label": code["label"], **({"code": code["code"]} if with_code else {})}
        return {**case, **self.brief(case), "verdict": _verdict_of(case), "actions": _json_of(case.get("actions"), []),
                "lines": self.store.lines(case_id), "fix": fix}

    # -- the triage queue -------------------------------------------------------------------------------

    def next_triage(self):
        """The next case to triage: queued, lowest priority first, then the oldest; or None."""
        with self._lock:
            rows = self.store.triage_rows(("queued",))
            return rows[0] if rows else None

    def has_retry(self):
        with self._lock:
            return bool(self.store.triage_rows(("retry",)))

    def triage_started(self, case_id, now):
        with self._lock:
            self.store.update_case(case_id, triage="running")

    def triage_failed(self, case_id, reason, now):
        """The first failure waits for a retry once llm answers again; the second gives up."""
        with self._locked():
            case = self.store.case(case_id)
            if case is None:
                return
            tries = (case["tries"] or 0) + 1
            state = "retry" if tries == 1 else "gave-up"
            self.store.add_line(case_id, now, "triage", "triage failed: %s" % reason)
            if case["closed"] is not None:
                self.store.update_case(case_id, tries=tries)
                return
            self.store.update_case(case_id, tries=tries, triage=state)
            if state == "gave-up":
                self.store.add_line(case_id, now, "triage", "triage gave up")
            self._settle(self.store.case(case_id), now)

    def retry_ready(self, now):
        """llm answers again: every case waiting for its retry goes back in the queue."""
        with self._lock:
            for c in self.store.triage_rows(("retry",)):
                self.store.update_case(c["id"], triage="queued")
                self.store.add_line(c["id"], now, "triage", "llm answers again: triage requeued")

    # -- what triage reads ------------------------------------------------------------------------------

    def host_note(self, host):
        return self.store.host_note(host)

    def add_tool_line(self, case_id, now, text, output, run_id):
        self.store.add_line(case_id, now, "tool", text, detail=output, run_id=run_id)


class _Both:
    """Takes two locks in order and lets go of them in reverse."""

    def __init__(self, first, second):
        self.first, self.second = first, second

    def __enter__(self):
        self.first.acquire()
        self.second.acquire()
        return self

    def __exit__(self, *exc):
        self.second.release()
        self.first.release()
        return False

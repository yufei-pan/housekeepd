"""The CaseBook (docs/design.md, Cases): every alert becomes a case, which waits up to WAIT_S for the triage
model's why and then pushes once, by the push rules (docs/design.md, Push rules).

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
from hkcore.config import find_host
from hkcore.notify import ACTIONS_MAX, PRIORITY, clean_text, cut_bytes
from hkcore.store import MODEL
from hkcore.toolspec import canonical_args, fix_label, overlay_file
from hkcore.triage import cap_output, decides_push

WAIT_S = 180    # from the case opening to its push, at the latest
LATE_PUSH_S = 1800    # a capture or hog that went to the digest still pushes on a late push verdict this long
P_ALERT, P_URGENT, P_JUDGE, P_LOOK = 0, 1, 2, 3    # triage queue priorities, the lowest first
HOG_AGAIN_S = 86400    # at most one hog case per (host, key) per day
FIX_TTL_S = 86400    # a one-tap fix code lasts until its case closes or this long
ASK_IDLE_CLOSE_S = 7 * 86400    # an idle ask with no open prompt closes after this long with no new line
ASK_CODE_TTL_S = 86400    # an Ask Claude button's code lasts this long
ASK_LABEL = "Ask Claude"
TEXT_MAX = 16384    # bytes of typed words an ask takes; here so `hk` can read it: it can't import the agent
DETAIL_MAX = 16384    # bytes of a conversation line's detail kept, head and tail
EXCERPT_MAX = 16384    # bytes of a capture's excerpt kept on its case
HOST_NOTES_MAX = 8192    # bytes (UTF-8) of one host's notes for the triage model
TITLE_IN_NOTE = 80    # characters of a case title quoted in a Noise or Should-have-pushed line
FIX_GONE = "this fix was already used or has expired"
FIX_CHANGED = "this fix has changed: open the case for the current one"
TEACH = {"noise": "noise", "quiet": "noise", "should-push": "should-push", "missed": "should-push",
         "should-have-pushed": "should-push"}
TEACH_LINE = {"noise": "noise", "should-push": "should have pushed"}

FINDING_CASE = "finding"    # a finding's case that only a tap opened: no rule behind it, no triage, it never pushes
FINDING_KINDS = ("rule", "security", "hog", "detector", FINDING_CASE)
# the notifier kind a case pushes with; others push as themselves
PUSH_KIND = {"rule": "fail", "autofix": "fail", "tool": "proposal"}
SUFFIX = {"push": " (pushed)", "quiet": "", "digest": " (no verdict)"}    # quiet: Engine.status adds its suffix
OFF = "triage off: no triage_url or triage_key"
KEPT_QUIET = "kept quiet by " + MODEL
OPEN_CASE = "Open the case to review it."    # a push body when the case has nothing to say: ntfy shows "triggered" for none
SETTLED_BY = "Claude"    # who a settled note's verdict names: the answer is Claude's, not the triage model's
SHOWN_KINDS = ("kept quiet", "closed", "needs Claude Code", "triage", "no verdict")    # lines that may hold MODEL

NOTE_MAX = 4096    # bytes (UTF-8) of one inbox note
NOTE_TITLE = 80    # characters of a note's first line kept as its title
UNREACHABLE = "hk:unreachable"    # the engine's host-down finding: no daily look for that host
LOOK_EVIDENCE_MAX = 16384    # bytes of a daily look's evidence (open findings and the last day's cases)
LOOK_KINDS = ("look", "review")
CONVERSATION_KINDS = ("ask", "tool")    # no finding of their own: their colour comes from the conversation
NO_VERDICT_KINDS = CONVERSATION_KINDS + (FINDING_CASE,)    # triage never looks at these: nothing says a verdict is missing
SEEDED = re.compile(r"#.*\bseeded\b.*\bnot reviewed\b", re.I)    # a repo list entry nobody has reviewed yet
AFTER_WORDS = {"today": 0, "tomorrow": 1}


def priority_of(kind, urgent=False):
    if kind in ("rule", "security", "autofix"):
        return P_ALERT
    if kind == "note":
        return P_URGENT if urgent else P_LOOK
    if kind in ("capture", "hog"):
        return P_JUDGE
    return P_LOOK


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
    """Host notes over HOST_NOTES_MAX, or an inbox note over NOTE_MAX."""


def parse_after(value, today):
    """The local date a deferred note waits for: YYYY-MM-DD, `today` or `tomorrow` (any case, spaces around).
    ValueError otherwise."""
    if isinstance(value, datetime.date):
        return value
    text = value.strip().lower() if isinstance(value, str) else ""
    if text in AFTER_WORDS:
        return today + datetime.timedelta(days=AFTER_WORDS[text])
    try:
        return datetime.date.fromisoformat(text)
    except ValueError:
        raise ValueError("expected a date like 2026-11-09, today or tomorrow, got %r" % (str(value)[:40],))


LOOK_SECURITY = "a security problem in the daily look: "    # a security case a look opens: its title's start


def _attention(case):
    """A case a daily look opened (an attention item, or a security problem it found)."""
    return case.get("source") == "look" and (case.get("ident") or "").startswith("attention:")


IN_QUEUE = ("queued", "running")    # triage states of a case being triaged or about to be
PENDING_TRIAGE = ("waiting",) + IN_QUEUE + ("retry",)    # still in triage, or waiting for its date
NEEDS_YOU_KINDS = ("review", "look", "security", "tool")


def needs_you(brief, linked, counted=()):
    """True for an open case that waits on the user: one with a prompt waiting, unless the verdict already counts its
    finding (`counted`: the case ids of the warn and fail findings), whatever its triage state; or one with no shown
    finding of its own (`linked`: the case ids of the findings in status): a note for Claude Code, a Security review,
    what a daily look raised, a tool Claude wrote, and a security case with no finding. A case still in triage is
    not the user's yet. Counted in the verdict (Engine.status), listed by the page and `hk` (term.own_cases), so the
    three always agree."""
    if brief.get("closed") is not None:
        return False
    if brief.get("agent_state") == "waiting" and brief.get("id") not in counted:
        return True
    return (brief.get("id") not in linked and brief.get("triage") not in PENDING_TRIAGE
            and (bool(brief.get("needs_claude")) or brief.get("kind") in NEEDS_YOU_KINDS))


def _claude_label(case):
    """What a case waiting for Claude Code says: it keeps needs_claude until it closes, and has looked once it has a
    session and its last turn didn't fail or hit the limit."""
    if not case.get("needs_claude"):
        return ""
    looked = case.get("agent_session") and case.get("agent_last") not in ("failed", "limited")
    return "Claude looked" if looked else "for Claude Code"


def _dismiss_refused(case, orphan=False):
    """Why Dismiss is refused for this case, or None when it may be dismissed. `orphan`: its finding closed because
    its tool went off, so nothing will ever close the case but a tap."""
    if case["source"] == "finding" and not orphan:
        return "a %s case closes when its finding clears; it cannot be dismissed" % case["kind"]
    if case["closed"] is not None:
        return "the case is closed"
    if (case.get("security") or case["kind"] == "security") and case["decided"] is None:
        return "a security case pushes before it can be dismissed: try again in a few minutes"
    return None


def _same_title(title):
    return re.sub(r"\s+", " ", str(title or "")).strip().lower()


def _waits_for_triage(case):
    """A case that never pushes (a daily look, a review, a deferred note) and whose triage is still to come: no
    deadline decides it, its verdict does."""
    if case["triage"] not in PENDING_TRIAGE:
        return False
    return case["kind"] in LOOK_KINDS or (case["kind"] == "note" and not case.get("urgent"))


def _json_of(text, default):
    try:
        value = json.loads(text) if text else default
    except ValueError:
        return default
    return value if isinstance(value, type(default)) else default


def _fix_key(tool, host, args):
    return tool, host, canonical_args(args)


def _as_dict(verdict):
    """A Verdict as a dict; a stored verdict (already a dict, _verdict_of) or None as it is."""
    return dataclasses.asdict(verdict) if dataclasses.is_dataclass(verdict) else verdict


class CaseBook:
    def __init__(self, store, config, hosts, *, notifier=None, clock=time.time, tools=None):
        """`hosts` is the engine's own list (the daily look's hosts, in order); `clock` stamps the restart lines;
        `tools` (name -> Tool) gives the fix buttons their labels."""
        self.store, self.config, self.notifier, self.hosts = store, config, notifier, list(hosts)
        self.tools = tools if tools is not None else {}
        self.zone = config.zone
        self.outer = threading.RLock()    # the engine's lock once an Engine uses this book (it sets this)
        self.safe = None    # the engine's SafeList (it sets this): detail() shows a case's offer and entry
        self.agent = None    # the engine's AgentRunner (it sets this): detail() shows a case's conversation
        self.proposals = None    # the engine's Proposals (it sets this): detail() shows a tool case's review
        self.clock = clock
        self._lock = threading.RLock()
        self.triage_on = bool(getattr(config, "triage_on", False))
        self.triage_name = getattr(config, "triage_name", "") or "the model"
        now = clock()
        with self._lock:
            for c in self.store.triage_rows(("running", "queued", "retry")):
                if not self.triage_on:    # the url or key was taken out: these cases are triage off now
                    self.store.update_case(c["id"], triage="off")
                    if c["kind"] in LOOK_KINDS:    # only triage settles it: the next look queues it again
                        self._close(self.store.case(c["id"]), "triage off", now)
                    elif c["kind"] == "note":
                        self._needs_claude(c["id"], now)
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
        and `actions` its card's buttons for it (the engine passes both). The ident is `<tool>/<ident>`:
        findings are unique per tool, cases per (source, host, ident). A `finding` case (Engine.finding_case: a tap on
        a finding with no case) is decided from the start, so it never pushes, and gets no triage. It gives way to the
        case that would have opened without it, which then pushes as ever; a detector case wouldn't push, so it stays."""
        if kind not in FINDING_KINDS:
            raise ValueError("open_for_finding: kind %r" % (kind,))
        ident = "%s/%s" % (finding["tool"], finding["ident"])
        with self._locked():
            case = self.store.open_case_for("finding", finding["host"], ident)
            if case is not None and case["kind"] == FINDING_CASE and kind not in (FINDING_CASE, "detector"):
                self._close(case, "a %s case follows" % kind, now)
                case = None
            if case is not None:
                if finding.get("case_id") != case["id"]:
                    self.store.set_finding_case(finding["id"], case["id"])
                return case["id"]
            due = ({"decided": "none", "decided_at": now, "triage": "off"} if kind == FINDING_CASE else
                   {"deadline": now + WAIT_S, "triage": "queued" if self.triage_on else "off"})
            cid = self.store.add_case(
                host=finding["host"], source="finding", kind=kind, title=finding["text"], ident=ident,
                finding_id=finding["id"], evidence="%s %s: %s" % (finding["level"], card or finding["tool"],
                                                                finding["text"]),
                opened=now, priority=priority_of(kind), security=int(kind == "security"), card=card,
                actions=json.dumps(actions) if actions else None, **due)
            self.store.set_finding_case(finding["id"], cid)
            self.store.add_line(cid, now, "opened", "%s %s" % (finding["level"], finding["text"]))
            if kind == FINDING_CASE:    # decided already: the case page offers its card's fix as any decided case does
                self._ensure_fix(self.store.case(cid), None, now)
            return cid

    def open_for_event(self, event_id, host, title, body, excerpt, always_notify, now, *, finding_id=None):
        """A capture case for event `event_id`; `finding_id` is the event's note finding (its text says what
        became of the push, and its expiry closes the case)."""
        with self._locked():
            cid = self.store.add_case(
                host=host, source="event", kind="capture", title=title, ident="event:%d" % event_id,
                event_id=event_id, finding_id=finding_id, evidence="%s\n%s" % (title, body or ""), opened=now,
                priority=P_JUDGE, deadline=now + WAIT_S, triage="queued" if self.triage_on else "off",
                always_notify=int(bool(always_notify)))
            if finding_id is not None:
                self.store.set_finding_case(finding_id, cid)
            self.store.add_line(cid, now, "opened", "capture: %s%s" % (title, " (always notify)" if always_notify
                                                                        else ""),
                                detail=cut_bytes(excerpt, EXCERPT_MAX) if excerpt else None)
            return cid

    # -- the inbox and the daily look ------------------------------------------------------------------------

    def _day(self, now):
        return datetime.datetime.fromtimestamp(now, self.zone).date()

    def _host_names(self):
        return [getattr(h, "name", h) for h in self.hosts]

    def open_note(self, text, *, host=None, urgent=False, security=False, after=None, sender="", now):
        """An inbox note's case; returns its id. `text` is stripped, non-empty and at most NOTE_MAX UTF-8 bytes
        (TooLong, a ValueError, over that). `host` is any known name of a host (ValueError for none), the local
        host when not given. Security implies urgent. An urgent note is queued now (priority 1) and pushes by
        decide() at the latest WAIT_S from now; `after` is ignored for it. A deferred one waits for the daily look
        on or after `after` (a local date; today when None)."""
        body = clean_text(str(text)).strip()    # a lone surrogate can't be stored
        if not body:
            raise ValueError("a note needs text")
        size = len(body.encode())
        if size > NOTE_MAX:
            raise TooLong("a note is at most 4 KB (this one is %d bytes)" % size)
        if host is None or not str(host).strip():
            name = next((h.name for h in self.hosts if getattr(h, "local", False)), None)
            if name is None:
                raise ValueError("no host given, and no host is local")
        else:
            h = find_host(self.hosts, str(host))
            if h is None:
                raise ValueError("unknown host %r" % (str(host)[:60],))
            name = h.name
        urgent = bool(urgent or security)
        title = one_line(body.splitlines()[0])[:NOTE_TITLE]
        sender = one_line(clean_text(str(sender or "")))[:60]
        if urgent:
            fields = {"priority": P_URGENT, "deadline": now + WAIT_S, "triage": "queued" if self.triage_on else "off"}
            when = "security, urgent" if security else "urgent"
        else:
            day = after or self._day(now)
            fields = {"priority": P_LOOK, "deadline": None, "triage": "waiting", "after": day.isoformat()}
            when = "for the daily look on or after %s" % day.isoformat()
        with self._lock:
            cid = self.store.add_case(host=name, source="inbox", kind="note", title=title, ident="note",
                                      evidence=body, opened=now, urgent=int(urgent), security=int(bool(security)),
                                      sender=sender, **fields)
            self.store.add_line(cid, now, "opened", "note%s, %s" % (" from " + sender if sender else "", when))
        return cid

    def _home_host(self):
        """The host a conversation that is about no host sits on: the local one, else the first."""
        names = self._host_names()
        local = next((h.name for h in self.hosts if getattr(h, "local", False)), None)
        return local or (names[0] if names else "")

    def open_ask(self, text, now):
        """A new conversation's case; returns its id. Decided from the start, so tick never decides it. Its title is
        the first line, redacted before the cut so no part of a secret survives it. ValueError for no text."""
        body = scrub.redact(clean_text(str(text)), self.config.secrets()).strip()    # a lone surrogate can't be stored
        if not body:
            raise ValueError("an ask needs text")
        with self._lock:
            cid = self.store.add_case(host=self._home_host(), source="ask", kind="ask",
                                      title=one_line(body.splitlines()[0])[:NOTE_TITLE],
                                      ident="ask:" + secrets.token_hex(8), opened=now, decided="none", decided_at=now,
                                      triage="off")
            self.store.add_line(cid, now, "opened", "ask")
        return cid

    def open_tool_case(self, title, ident, now):
        """The case of a tool Claude wrote; returns its id. No triage, and due at once: the next tick pushes it."""
        title = clean_text(title)    # a lone surrogate can't be stored
        with self._lock:
            cid = self.store.add_case(host=self._home_host(), source="agent", kind="tool", title=title, ident=ident,
                                      opened=now, deadline=now, triage="off")
            self.store.add_line(cid, now, "opened", title)
        return cid

    def close_tool_case(self, case_id, reason, now):
        """The proposal behind a tool case was decided: it closes with no push."""
        with self._locked():
            case = self.store.case(case_id)
            if case is None or case["closed"] is not None:
                return
            if case["decided"] is None:
                self.store.update_case(case_id, decided="none", decided_at=now)
            self._close(self.store.case(case_id), clean_text(reason), now)

    def add_agent_line(self, case_id, now, kind, text, detail=None):
        """One line of a conversation; returns its id. A lone surrogate (a stream-json escape can carry one) becomes
        U+FFFD first, since it can't be stored. Everything is redacted before it is stored, and before `detail` is
        cut, so a cut can't leave half a secret that no pattern matches."""
        known = self.config.secrets()
        if detail is not None:
            detail = cap_output(scrub.redact(clean_text(detail), known), DETAIL_MAX)
        return self.store.add_line(case_id, now, kind, scrub.redact(clean_text(text), known), detail=detail)

    def maybe_look(self, now):
        """Once per local day, at or after `look_at` (meta `look_day`), queues the daily look at priority 3:
        - `Daily look: <host>` for each host without an open hk:unreachable finding;
        - every waiting note whose `after` is today or earlier;
        - `Security review: <host>` for each host with known baseline items not reviewed yet (meta `review:<host>`).
        With triage off only the due notes move: to the digest, needing Claude Code. True when it queued something."""
        local = datetime.datetime.fromtimestamp(now, self.zone)
        today = local.date().isoformat()
        at = datetime.datetime.combine(local.date(), self.config.look_at, tzinfo=self.zone).timestamp()
        if now < at or self.store.meta_get("look_day") == today:
            return False
        queued = 0
        with self._locked():
            self.store.meta_set("look_day", today)    # first: a restart mid-way never looks twice in a day
            down = {f["host"] for f in self.store.open_findings() if f["ident"] == UNREACHABLE}
            for c in self.store.triage_rows(("waiting",)):
                if (c["after"] or "") > today:
                    continue
                if self.triage_on:
                    self.store.update_case(c["id"], triage="queued", deadline=now + WAIT_S)
                    self.store.add_line(c["id"], now, "triage", "due: queued with the daily look")
                else:
                    self.store.update_case(c["id"], triage="off", deadline=now)
                    self._needs_claude(c["id"], now)
                queued += 1
            if not self.triage_on:
                return bool(queued)
            for host in self._host_names():
                if host not in down and self.store.open_case_for("look", host, "daily") is None:
                    self._queue_look(host, "look", "Daily look: %s" % host, "daily", "", now)
                    queued += 1
            known = {}
            for i in self.store.items(state="known"):
                known.setdefault(i["host"], {}).setdefault(i["tool"], []).append(i)
            reviewing = set()    # (tool, host) of reviews still waiting for their verdict (it sets review:…)
            for c in self.store.triage_rows(("queued", "running", "retry")):
                if c["kind"] == "review":
                    reviewing |= {(t, c["host"]) for t in (c["ident"] or "").partition(":")[2].split(",")}
            for host in self._host_names():    # after the looks: a review never holds up the digest
                due = sorted(t for t in known.get(host, {})
                             if self.store.meta_get("baseline:%s:%s" % (t, host)) is not None
                             and self.store.meta_get("review:%s:%s" % (t, host)) is None
                             and (t, host) not in reviewing)
                if due:
                    self._queue_look(host, "review", "Security review: %s" % host, "review:" + ",".join(due),
                                     self._review_evidence(host, [i for t in due for i in known[host][t]], due), now)
                    queued += 1
        return bool(queued)

    def _queue_look(self, host, kind, title, ident, evidence, now):
        cid = self.store.add_case(host=host, source="look", kind=kind, title=title, ident=ident, evidence=evidence,
                                  opened=now, priority=P_LOOK, deadline=now + WAIT_S, triage="queued")
        self.store.add_line(cid, now, "opened", title)
        return cid

    def _review_evidence(self, host, items, tools):
        """The first baselines of `tools` on the host (their known items, by key) and, when `security` is one of
        them, its repo list's entries still marked `seeded …, not reviewed`. A list that cannot be read says so."""
        lines = ["Known items on %s (its first baseline; nobody has reviewed them):" % host]
        lines += ["- %s %s: %s" % (i["tool"], i["key"], one_line(i["text"] or "")) for i in items]
        if "security" not in tools:
            return cap_output("\n".join(lines + ["", 'For each item, "item" is its key (after the tool name).']),
                              LOOK_EVIDENCE_MAX)
        rel = "security/expected/%s.txt" % host
        path = overlay_file(self.config.tools_dirs, rel)    # the site's list wins, as it does in the tool's tar
        lines += ["", "Entries in the Security card's expected list for %s, seeded and not reviewed:" % host]
        try:
            if path is None:
                raise FileNotFoundError(2, "no %s in any tools folder" % rel)
            seeded = [ln.strip() for ln in path.read_text(errors="replace").splitlines()
                      if ln.strip() and not ln.lstrip().startswith("#") and SEEDED.search(ln)]
        except OSError as e:
            lines.append("(the list could not be read: %s)" % (e.strerror or e))
        else:
            lines += ["- " + ln for ln in seeded] or ["(none)"]
        lines += ["", 'For a known item, "item" is its key (after the tool name). For a list entry, "item" is the '
                      'entry without its comment. Say which should be closed, moved to the tailnet, or are fine.']
        return cap_output("\n".join(lines), LOOK_EVIDENCE_MAX)

    def digest_parts(self, since, now):
        """What the digest adds (Notifier.maybe_digest's `extras`), for what happened since the last digest:
        - `look_lines`: the daily looks' digest lines, `<host>: <line>`, in host order;
        - `inbox_lines`: `<title>: <why's first line>` per note answered since then, open or closed;
        - `needs_claude`: open cases waiting for Claude Code;
        - `quiet`: {"capture": n, "hog": m} the triage model kept quiet;
        - `look_pending`: a daily look, review or due note is still queued or triaging;
        - `agent_tools_line`: on a local Monday, the agent tools no repo tool has folded in; else "". """
        with self._lock:
            rows = {c["id"]: c for c in self.store.cases(since=since, limit=1000000)}
            for c in self.store.cases(open_only=True, limit=1000000):
                rows.setdefault(c["id"], c)
            order = {name: i for i, name in enumerate(self._host_names())}
            cases = sorted(rows.values(), key=lambda c: (order.get(c["host"], len(order)), c["opened"], c["id"]))
            # what the looks opened that still needs the user comes first (the 8-line cap never cuts it before a
            # routine line), then each look's own lines; both in host order
            look_lines = ["%s: needs you: %s" % (c["host"], c["title"]) for c in cases
                          if _attention(c) and c["closed"] is None and c["opened"] >= since]
            for c in cases:
                if c["kind"] == "look" and c["ident"] == "daily" and (c["closed"] or 0) >= since:
                    look_lines += ["%s: %s" % (c["host"], line) for line in (_verdict_of(c) or {}).get("digest") or []]
            inbox = []
            for c in sorted(cases, key=lambda c: (c["decided_at"] or c["opened"], c["id"])):
                if c["kind"] != "note" or not any(ln["kind"] in ("verdict", "settled") and ln["ts"] >= since
                                                  for ln in self.store.lines(c["id"])):
                    continue
                why = (_verdict_of(c) or {}).get("why") or [""]
                inbox.append("%s: %s" % (c["title"], why[0]))
            quiet = {"capture": 0, "hog": 0}
            for c in cases:
                if c["decided"] == "quiet" and c["kind"] in quiet and (c["decided_at"] or 0) >= since:
                    quiet[c["kind"]] += 1
            return {"look_lines": look_lines, "inbox_lines": inbox,
                    "needs_claude": sum(1 for c in cases
                                        if c["closed"] is None and _claude_label(c) == "for Claude Code"),
                    "quiet": quiet, "agent_tools_line": self._agent_tools_line(now),
                    "look_pending": any(c["closed"] is None and c["triage"] in IN_QUEUE
                                        and _waits_for_triage(c) and c["kind"] != "review" for c in cases)}

    def _agent_tools_line(self, now):
        if datetime.datetime.fromtimestamp(now, self.zone).weekday() != 0:
            return ""
        names = [r["name"] for r in self.store.agent_tools()
                 if getattr(self.tools.get(r["name"]), "layer", "agent") == "agent"]
        return "Only on this machine: " + ", ".join(names) if names else ""

    # -- the safe list's auto-fixes ---------------------------------------------------------------------

    def held(self, case, now=None, running=False):
        """An auto-fix for this rule case's host and key is running or being checked, or has just worked and its
        slower cards are still being given their runs (Store.safe_hold): the case waits instead of deciding by its
        own deadline. `running`: only a fix still at work counts (Store.safe_busy; what the page shows). A restart
        keeps the hold, as it lives in the store."""
        if case.get("kind") != "rule" or case.get("source") != "finding" or case.get("closed") is not None:
            return False
        key = (case.get("ident") or "").partition("/")[2]
        now = self.clock() if now is None else now
        return (self.store.safe_busy if running else self.store.safe_hold)(case["host"], key, now) is not None

    def autofix_alert(self, finding, text, now, *, card, actions, entry_id, output=None):
        """An auto-fix failed, came back or could not run: one case pushes `text`, once. The finding's own open
        `rule` case, still undecided, carries it as its push's first line and pushes at once (its hold lifts with
        the verdict); failing that, another card's such case for the same host and key; otherwise a new `autofix`
        case, which always pushes after the wait. The run's output, when there is one, goes on the case. Returns
        the case's id."""
        with self._locked():
            detail = cut_bytes(output, EXCERPT_MAX) if output else None
            mine = self.store.case(finding["case_id"]) if finding.get("case_id") is not None else None
            cases = [mine] + [self.store.case(f["case_id"]) for f in self.store.open_findings()
                              if (f["host"], f["ident"]) == (finding["host"], finding["ident"])
                              and f["id"] != finding["id"] and f["case_id"] is not None]
            for case in cases:
                if case and case["kind"] == "rule" and case["closed"] is None and case["decided"] is None:
                    self.store.update_case(case["id"], autofix=text, deadline=min(case["deadline"] or now, now))
                    self.store.add_line(case["id"], now, "auto-fix", text, detail=detail)
                    return case["id"]
            cid = self.store.add_case(
                host=finding["host"], source="safe", kind="autofix", title=text,
                ident="safe:%d:%d" % (entry_id, finding["id"]), finding_id=finding["id"],
                evidence="%s\n%s %s: %s" % (text, finding["level"], card or finding["tool"], finding["text"]),
                opened=now, priority=priority_of("autofix"), deadline=now + WAIT_S,
                triage="queued" if self.triage_on else "off", card=card,
                actions=json.dumps(actions) if actions else None)
            self.store.add_line(cid, now, "opened", text)
            if detail:
                self.store.add_line(cid, now, "auto-fix", "the fix's output", detail=detail)
            return cid

    # -- the push rule ----------------------------------------------------------------------------------

    def _finding_open(self, case):
        f = self.store.finding(case["finding_id"]) if case.get("finding_id") is not None else None
        if f is None or f["closed"] is not None or f["case_id"] != case["id"]:
            return None
        return f

    def _off_orphan(self, case):
        """An open case whose finding closed because its tool went off (a security case's, finding_closed)."""
        f = self.store.finding(case["finding_id"]) if case.get("finding_id") is not None else None
        return bool(f and f["closed"] is not None and f["closed_off"] and f["case_id"] == case["id"])

    def _gone(self, case):
        """The security case's finding, when it cleared before the case pushed (it still pushes, once), else None."""
        f = self.store.finding(case["finding_id"]) if case.get("finding_id") is not None else None
        if f is None or f["closed"] is None or f["case_id"] != case["id"]:
            return None
        return f

    def decide(self, case, verdict, now):
        """push, quiet, digest or none for `case` (the push rules); `verdict` is the triage model's (a Verdict or its
        dict) or None. It changes nothing."""
        v = _as_dict(verdict)
        say = v.get("push") if v else None
        kind = case["kind"]
        if kind == "rule":
            f = self._finding_open(case)
            if case.get("autofix"):    # an auto-fix failed on it: that is pushed whatever became of the finding
                return "push"
            return "push" if f is not None and f["level"] == "fail" else "none"
        if kind == "autofix":    # the safe list's failure on a finding with no fail case of its own
            return "push"
        if kind == "tool":
            return "push"
        if kind == "ask":
            return "none"
        if kind == "security":
            if case.get("source") == "finding":    # one that appeared and went during the wait still pushes
                found = self._finding_open(case) is not None or self._gone(case) is not None
                return "push" if found else "none"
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
                return "quiet" if say is False else "push"    # triage off: an urgent note still pushes
            return "digest"
        return "digest"    # detector, look and review cases never push

    def _push(self, case, verdict, now):
        """Queues the case's push; (True, push id or None) when queued, (False, None) when the notifier failed
        (logged; the next tick tries again)."""
        if self.notifier is None:
            return True, None
        lines = [case["autofix"]] if case.get("autofix") else []    # an auto-fix's failure comes first
        v = _as_dict(verdict)
        if v and v.get("why"):
            lines.append(scrub.push_why(v["why"], self.config.secrets()))
        if case["source"] in ("finding", "safe"):
            f = self.store.finding(case["finding_id"])
            text = f["text"] if f and case["source"] == "finding" else case["title"]
            if case["kind"] == "security" and self._gone(case) is not None:
                text += ", %s after %d min" % ("its tool went off" if f["closed_off"] else "gone again",
                                                max(1, round((f["closed"] - f["first_seen"]) / 60.0)))
            since = datetime.datetime.fromtimestamp(f["first_seen"] if f else case["opened"],
                                                    self.zone).strftime("%H:%M")
            lines.append("%s · since %s" % (case.get("card") or (f or {}).get("tool") or "", since))
        else:
            text = case["title"]
            event = self.store.event(case["event_id"]) if case.get("event_id") is not None else None
            lines.append((event or {}).get("body") or "")
        kind = PUSH_KIND.get(case["kind"], case["kind"])
        page = self.config.page_url
        fix = None if self._spent(case) else self._ensure_fix(case, verdict, now)    # no button that dies at once
        actions = None
        if fix is not None and page:
            if self.config.fix_buttons == "view":
                actions = [{"label": "Open case", "url": page + "#case/%d" % case["id"], "method": "VIEW"}]
            else:    # joined onto page_url, so a page under a path keeps it
                actions = [{"label": fix["label"], "url": urllib.parse.urljoin(page, "api/fix/" + fix["code"]),
                            "method": "POST"}]
        if len(actions or ()) < ACTIONS_MAX:
            ask = self._ask_action(case, now)
            if ask is not None:
                actions = [*(actions or ()), ask]
        try:
            pid = self.notifier.queue(kind, "%s: %s" % (case["host"], text),
                                      "\n".join(x for x in lines if x) or OPEN_CASE,
                                      PRIORITY[kind], click=page + "#case/%d" % case["id"] if page else None,
                                      actions=actions, security=bool(case.get("security")), case_id=case["id"])
        except Exception as e:
            self._log("queueing the push of case %d" % case["id"], e)
            return False, None
        return True, pid

    def _ask_action(self, case, now):
        """A push's Ask Claude button, or None when the agent is off or the page has no URL. Its code is one look at
        this case, once, for ASK_CODE_TTL_S; a case closing doesn't end it, since a look on a closed case is what
        the button is for. With `fix_buttons = "view"`, a link to the case: no code."""
        page = self.config.page_url
        if not page or self.agent is None or self.agent.off_reason():
            return None
        if self.config.fix_buttons == "view":
            return {"label": ASK_LABEL, "url": page + "#case/%d" % case["id"], "method": "VIEW"}
        code = secrets.token_urlsafe(16)
        self.store.add_fix_code(code, case["id"], "", case["host"], {}, ASK_LABEL, now, now + ASK_CODE_TTL_S, kind="ask")
        return {"label": ASK_LABEL, "url": urllib.parse.urljoin(page, "api/ask/" + code), "method": "POST"}

    # -- one-tap fixes --------------------------------------------------------------------------------

    @staticmethod
    def fix_of(case, verdict):
        """(tool, host, args, source) the case's fix button runs, or None: the card's own action for the finding comes
        first (source `card`; planted text cannot steer it), then the triage model's checked fix (source `model`)."""
        for a in _json_of(case.get("actions"), []):
            if isinstance(a, dict) and isinstance(a.get("tool"), str) and a["tool"].strip():
                return a["tool"].strip(), a.get("host") or case["host"], dict(a.get("args") or {}), "card"
        v = _as_dict(verdict)
        fx = v.get("fix") if v else None
        if isinstance(fx, dict) and isinstance(fx.get("tool"), str) and fx["tool"].strip():
            return fx["tool"].strip(), fx.get("host") or case["host"], dict(fx.get("args") or {}), "model"
        return None

    @staticmethod
    def _same_fix(code, fix):
        """The stored code runs `fix` (tool, host, args, source): the same tool, host and canonical arguments. The
        source doesn't count: a model's fix that the card now gives as its own button is still the same fix, and its
        code keeps working (it keeps its source, so it still earns no safe-list offer)."""
        return fix is not None and (_fix_key(code["tool"], code["host"], _json_of(code["args"], {}))
                                    == _fix_key(*fix[:3]))

    def _ensure_fix(self, case, verdict, now):
        """The case's valid fix code ({"code", "label"}), issued now when it has a fix and none is valid; None when
        it has no fix or is closed. A code runs exactly that one fix, once, until the case closes, its card's button
        changes (refresh_actions) or FIX_TTL_S. The code keeps where the fix came from and, for a card's button on a
        finding's case, which finding it fixes."""
        if case.get("closed") is not None:
            return None
        have = self.store.case_fix_code(case["id"], now)
        if have is not None:
            return {"code": have["code"], "label": have["label"]}
        fix = self.fix_of(case, verdict)
        if fix is None:
            return None
        tool, host, args, source = fix
        args = {str(k): v if isinstance(v, (str, int, float, bool)) or v is None else str(v) for k, v in args.items()}
        label = fix_label(self.tools.get(tool), tool, args)
        finding = {}
        if source == "card" and case.get("source") == "finding":
            finding_tool, _, finding_key = (case.get("ident") or "").partition("/")
            finding = {"finding_tool": finding_tool, "finding_key": finding_key, "finding_text": case["title"],
                       "card": case.get("card")}
        elif source == "card" and case.get("source") == "safe":    # an auto-fix case: its finding's card and key
            f = self.store.finding(case["finding_id"]) if case.get("finding_id") is not None else None
            if f is not None:
                finding = {"finding_tool": f["tool"], "finding_key": f["ident"], "finding_text": f["text"],
                           "card": case.get("card")}
        code = secrets.token_urlsafe(16)
        self.store.add_fix_code(code, case["id"], tool, host, args, label, now, now + FIX_TTL_S, source=source,
                                **finding)
        self.store.add_line(case["id"], now, "fix", "fix offered: %s" % label)
        return {"code": code, "label": label}

    def refresh_actions(self, case_id, actions, now):
        """The finding's card ran again: its open case takes the card's current buttons. When the fix that follows
        from them (fix_of) is no longer the one its valid code runs, that code is void (`changed`, so a tap on a
        push that already went out says so), and a decided case gets a code for the new fix at once. A decided case
        whose code was used gets a new one only when the card's first button changed."""
        with self._locked():
            case = self.store.case(case_id)
            if case is None or case["closed"] is not None or case["source"] != "finding":
                return
            before = self.fix_of(case, None)
            self.store.update_case(case_id, actions=json.dumps(actions) if actions else None)
            case = self.store.case(case_id)
            want = self.fix_of(case, _verdict_of(case))
            have = self.store.case_fix_code(case_id, now)
            if have is not None:
                if self._same_fix(have, want):
                    return
                self.store.void_fix_code(have["code"], "changed", now)
                self.store.add_line(case_id, now, "fix", "fix changed: %s no longer matches the card's button"
                                    % have["label"])
            elif want is None or want[3] != "card" or (before is not None
                                                        and _fix_key(*before[:3]) == _fix_key(*want[:3])):
                return
            if case["decided"] is not None:
                self._ensure_fix(case, _verdict_of(case), now)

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
            if (case["source"] == "finding" and f is not None and f["level"] == "fail"
                    and f["closed"] is None):    # Resolved follows a pushed fail
                self.store.set_pushed(f["id"], 1, push_id)
        self.store.update_case(case["id"], decided=decision, decided_at=now, push_id=push_id)
        line = {"push": "pushed", "quiet": "kept quiet", "digest": "to the digest"}.get(decision)
        if line:
            self.store.add_line(case["id"], now, line, {"push": "pushed", "quiet": KEPT_QUIET,
                                                        "digest": "to the digest"}[decision])
        self._suffix(case, decision)
        if case["kind"] == "note" and not verdict and case["triage"] in ("off", "gave-up"):
            self._needs_claude(case["id"], now)    # no triage will settle it
        case = self.store.case(case["id"])
        if decision == "none":
            self._close(case, "nothing to push: the finding cleared", now)
        else:
            self._settle(case, now)
            self._ensure_fix(self.store.case(case["id"]), verdict, now)    # the case page offers it too
        return True

    def _suffix(self, case, decision):
        """The event's note says what became of its push. A quiet one keeps the plain title: the suffix that names
        the model is added where the text is shown (Engine.status)."""
        if case["source"] == "event" and decision in SUFFIX and case.get("finding_id") is not None:
            f = self.store.finding(case["finding_id"])
            if f is not None and f["closed"] is None:
                self.store.update_finding(f["id"], text=case["title"] + SUFFIX[decision])

    def _settle(self, case, now):
        """Closes what is done: a capture with its decision and its verdict (or with none coming: triage off or
        given up), and a hog the triage model kept quiet (its finding stays, as a note)."""
        if case["closed"] is not None or case["decided"] is None:
            return
        if case["kind"] == "capture" and (case["verdict"] or case["triage"] not in ("queued", "running", "retry")):
            self._close(case, "settled" if case["verdict"] else "no verdict coming", now)
        elif case["kind"] == "hog" and case["decided"] == "quiet":
            self._close(case, KEPT_QUIET, now)
        elif case["kind"] == "security" and self._gone(case) is not None and not self._off_orphan(case):
            self._close(case, "pushed; the item was gone again", now)
        elif self._spent(case):
            f = self.store.finding(case["finding_id"]) if case.get("finding_id") is not None else None
            still = f is not None and f["closed"] is None    # open at warn: finding_changed's reason
            if still:
                reason = "pushed; no longer fail"
            elif f is not None and f.get("closed_off"):    # its tool was turned off: nothing got better
                reason = "pushed; its tool is off: %s" % f["closed_off"]
            else:
                reason = "pushed; the problem cleared"
            self._close(case, reason, now)
            if still and f["case_id"] == case["id"]:
                self.store.set_finding_case(f["id"], None)    # a later fail opens a case of its own and pushes

    def _spent(self, case):
        """The case is an auto-fix failure's push whose problem is already gone (its finding closed, or a rule
        case's no longer `fail`): _settle closes it right after the push, so it carries no fix button."""
        if not (case["kind"] == "autofix" or (case["kind"] == "rule" and case.get("autofix"))):
            return False
        f = self.store.finding(case["finding_id"]) if case.get("finding_id") is not None else None
        if f is None or f["closed"] is not None:
            return True
        return case["kind"] == "rule" and f["level"] != "fail"

    def _no_verdict_reason(self, case):
        if case["kind"] in NO_VERDICT_KINDS:
            return None
        triage = case["triage"]
        if triage == "off":
            return OFF if not self.triage_on else "triage off"
        if triage == "running":
            return "still triaging"
        if triage == "queued":
            ahead = [c for c in self.store.triage_rows(IN_QUEUE)
                     if c["triage"] == "running" or (c["decided"] == "push", c["priority"], c["id"])
                     < (case["decided"] == "push", case["priority"], case["id"])]
            return "queued behind %d" % len(ahead) if ahead else "still queued"
        last = next((ln["text"] for ln in reversed(self.store.lines(case["id"]))
                     if ln["kind"] == "triage" and ln["text"].startswith("triage failed: ")), "")
        return MODEL + " " + (last[len("triage failed: "):] if last else "unreachable")

    def _judge_auto_fixes(self, now):
        """An auto-fix past its check deadline is judged before any held case is decided: the case then pushes with
        its failure, or closes, and never pushes twice. Called under the lock, by tick and verdict."""
        if self.safe is not None:
            try:
                self.safe.tick(now)
            except Exception as e:
                self._log("judging auto-fixes", e)

    def tick(self, now):
        """Every open, undecided case past its deadline is decided without a verdict. One that has its verdict
        already, or a security case whose item is gone again (its push could not be queued then), is due at once.
        An idle ask with no new line for ASK_IDLE_CLOSE_S and no open prompt closes."""
        with self._locked():
            self._judge_auto_fixes(now)
            for case in reversed(self.store.cases(open_only=True, limit=1000000)):    # the oldest pushes first
                if case["kind"] == "ask" and case["agent_state"] == "idle":
                    self._close_if_idle(case, now)
                if case["decided"] is not None or _waits_for_triage(case) or self.held(case, now):
                    continue
                v = _verdict_of(case)
                gone = case["kind"] == "security" and self._gone(case) is not None    # its push failed when it went
                if v is None and not gone and now < (case["deadline"] or 0):
                    continue
                try:
                    self._apply(case, v, now, no_verdict=None if v else self._no_verdict_reason(case))
                except Exception as e:    # one broken case never stops the others
                    self._log("deciding case %d" % case["id"], e)

    def _close_if_idle(self, case, now):
        last = self.store.last_line_ts(case["id"]) or case["opened"]
        if now - last > ASK_IDLE_CLOSE_S and not self.store.open_prompts(case["id"]):
            self._close(case, "idle for 7 days", now)

    def verdict(self, case_id, verdict, dropped, now):
        """The triage model's verdict (or None, `dropped` saying why there is none) for the case. An undecided case
        is decided now; one already decided only gains the why."""
        with self._locked():
            case = self.store.case(case_id)
            if case is None:
                return
            self._judge_auto_fixes(now)
            v = _as_dict(verdict)
            # Claude's answer on a note it settled stays: a late verdict only adds its line
            keep = not v or (_verdict_of(case) or {}).get("settled") is True
            self.store.update_case(case_id, triage="done", verdict=case["verdict"] if keep else json.dumps(v))
            if v:
                self.store.add_line(case_id, now, "verdict", "\n".join(v.get("why") or []))
            else:
                self.store.add_line(case_id, now, "no verdict", dropped or "no verdict")
            if v and dropped:
                self.store.add_line(case_id, now, "fix dropped", dropped)
            case = self.store.case(case_id)
            if case["closed"] is not None:
                return
            if case["decided"] is None and self.held(case, now):
                return    # an auto-fix decides first: the hold lifts at its verdict, and the next tick decides it
            if case["decided"] is None:
                self._apply(case, v, now)
            elif case["decided"] == "digest" and case["kind"] in ("capture", "hog") and v:
                # it went to the digest only because no verdict came in time (a verdict or always_notify
                # decides push or quiet): a late push still pushes, once, within LATE_PUSH_S of the case opening
                # (after that the why only lands on the case); a late no-push is as if it had been kept quiet
                if v.get("push") is True and now - case["opened"] <= LATE_PUSH_S:
                    self.store.update_case(case_id, decided=None, decided_at=None)
                    self._apply(self.store.case(case_id), v, now)    # a failed queue: the next tick retries
                elif v.get("push") is False:
                    self.store.update_case(case_id, decided="quiet", decided_at=now)
                    self.store.add_line(case_id, now, "kept quiet", KEPT_QUIET)
                    self._suffix(case, "quiet")
                    self._settle(self.store.case(case_id), now)
                else:    # a why without a push or no-push, or a push too late: it stays in the digest
                    self._settle(case, now)
            else:
                self._settle(case, now)
            if v:
                self._after_verdict(self.store.case(case_id), v, now)
            self._ensure_fix(self.store.case(case_id), v, now)    # a late fix: on the case page

    def _after_verdict(self, case, v, now):
        """What a verdict does beyond the push, by kind: a note closes when settled and otherwise needs Claude Code;
        a daily look opens its attention cases and closes with its digest lines; a review keeps its suggestions,
        stays open for the user and marks the host reviewed. Security in a deferred note or a look opens a
        security case, which pushes."""
        kind, cid = case["kind"], case["id"]
        if kind == "note":
            if v.get("security") and not case.get("urgent"):
                self._open_from(case, "inbox", "security", case["title"], "note:%d" % cid, v.get("why") or [], now)
            if v.get("settled") is True:
                self._close(case, "settled by " + MODEL, now)
            else:
                self._needs_claude(cid, now)
        elif kind == "look" and case["ident"] == "daily":
            attention = [a for a in v.get("attention") or [] if isinstance(a, dict)]
            open_att = [c for c in self.store.cases(open_only=True, limit=1000000)
                        if _attention(c) and c["host"] == case["host"]]
            already = {_same_title(c["title"]) for c in open_att}    # a plain item matches either kind
            already_sec = {_same_title(c["title"]) for c in open_att if c["kind"] == "security"}
            for n, a in enumerate(attention):
                title = a.get("title") or case["title"]
                sec = a.get("security") is True
                # a security item is still open only as a security case: one open as a plain case still pushes
                seen = (_same_title(LOOK_SECURITY + title) in already_sec if sec else
                        _same_title(title) in already or _same_title(LOOK_SECURITY + title) in already)
                if seen:
                    self.store.add_line(cid, now, "attention", "still open: %s" % title)
                    continue
                self._open_from(case, "look", "security" if sec else "look", (LOOK_SECURITY if sec else "") + title,
                                "attention:%d:%d" % (cid, n), a.get("why") or [], now)
            if v.get("security") and not any(a.get("security") is True for a in attention):
                why = v.get("why") or []
                title = LOOK_SECURITY + (str(why[0])[:NOTE_TITLE] if why else "?")
                if _same_title(title) in already_sec:
                    self.store.add_line(cid, now, "attention", "still open: %s" % title)
                else:
                    self._open_from(case, "look", "security", title, "attention:%d:security" % cid, why, now)
            self._close(self.store.case(cid), "looked", now)
        elif kind == "review":
            known = {i["key"]: i for i in self.store.items(host=case["host"])}
            for s in v.get("suggestions") or []:
                item = known.get(s.get("item")) if isinstance(s, dict) else None
                if item is not None:    # its Expected tap: the item route (known items have no case of their own)
                    s["expected"] = {"tool": item["tool"], "host": item["host"], "key": item["key"]}
            self.store.update_case(cid, verdict=json.dumps(v))
            for tool in (case["ident"] or "").partition(":")[2].split(","):    # review:<tool>[,<tool>]
                if tool:
                    self.store.meta_set("review:%s:%s" % (tool, case["host"]), repr(now))

    def _open_from(self, parent, source, kind, title, ident, why, now):
        """A case a verdict opened (a look's attention item, a security problem in a note or a look). It gets no
        triage of its own: the parent's why is its verdict, and it is decided at once (a security case pushes)."""
        v = {"why": list(why)}
        cid = self.store.add_case(
            host=parent["host"], source=source, kind=kind, title=title, ident=ident,
            evidence="from case %d (%s)" % (parent["id"], parent["title"]), opened=now,
            priority=priority_of(kind), deadline=now, triage="done", verdict=json.dumps(v),
            security=int(kind == "security"))
        self.store.add_line(cid, now, "opened", "from case %d: %s" % (parent["id"], parent["title"]))
        if v["why"]:
            self.store.add_line(cid, now, "verdict", "\n".join(v["why"]))
        self.store.add_line(parent["id"], now, "opened case", "case %d: %s" % (cid, title))
        self._apply(self.store.case(cid), v, now)    # a failed queue: the next tick tries again
        return cid

    def _needs_claude(self, case_id, now):
        case = self.store.case(case_id)
        if case is not None and not case["needs_claude"]:
            self.store.update_case(case_id, needs_claude=1)
            self.store.add_line(case_id, now, "needs Claude Code",
                                MODEL + " could not settle it: it waits for Claude Code")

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

    def settle_note(self, case_id, answer, now):
        """Claude's answer closes the note it is working on (`hk settle`): the answer becomes the verdict (`by` names
        Claude, not the triage model; its whole text is the `settled` line), so the
        digest's Inbox shows it through the code it has, and nothing pushes. LookupError for no such case. ValueError,
        with the reason, unless it is an open note that isn't a security matter and Claude is live on it; TooLong over
        NOTE_MAX bytes."""
        body = clean_text(str(answer)).strip()    # a lone surrogate can't be stored
        if not body:
            raise ValueError("settling needs an answer")
        size = len(body.encode())
        if size > NOTE_MAX:
            raise TooLong("an answer is at most %d KB (this one is %d bytes)" % (NOTE_MAX // 1024, size))
        body = scrub.redact(body, self.config.secrets())
        with self._locked():
            case = self.store.case(case_id)
            if case is None:
                raise LookupError("no case %d" % case_id)
            if case["kind"] != "note":
                raise ValueError("case %d is not a note: only a note can be settled" % case_id)
            if case["closed"] is not None:
                raise ValueError("case %d is already closed" % case_id)
            if case["security"]:
                raise ValueError("case %d is a security note: it stays open for the user" % case_id)
            if case["agent_state"] not in ("running", "waiting"):
                raise ValueError("Claude isn't running on case %d" % case_id)
            why = [line.strip() for line in body.splitlines() if line.strip()][:3]
            decided = {"decided": "digest", "decided_at": now} if case["decided"] is None else {}
            self.store.update_case(case_id, verdict=json.dumps({"why": why, "settled": True, "by": SETTLED_BY}), **decided)
            self.store.add_line(case_id, now, "settled", body)    # the whole answer, under its own name: not triage's
            self._close(self.store.case(case_id), "settled by Claude", now)

    def _case_of_finding(self, finding_id):
        f = self.store.finding(finding_id)
        if f is None or f["case_id"] is None:
            return None, f
        case = self.store.case(f["case_id"])
        return (case if case is not None and case["closed"] is None else None), f

    def finding_closed(self, finding_id, now, gone=False, off=""):
        """The finding cleared (or expired, or left): its open case closes. One still undecided closes as `none`:
        no push and no Resolved. An undecided security case whose finding cleared (`gone`: not one
        that departed or expired) pushes now instead, once, saying it is gone again; when its push cannot be
        queued it stays open and the next tick pushes it. `off` (the reason): its tool was turned off, which cures
        nothing: its case closes with those words, never as resolved, except a security case, which stays open
        (`_left_open`)."""
        with self._locked():
            for other in self.store.cases(open_only=True, limit=1000000):    # an auto-fix's case about it
                if other["source"] == "safe" and other["finding_id"] == finding_id and other["decided"] is not None:
                    # a failure still unpushed stays: the auto-fix failed whatever became of the finding, so it
                    # pushes (and settles, see _settle)
                    self._close(self.store.case(other["id"]), "its tool is off: %s" % off if off else "resolved", now)
            case, _ = self._case_of_finding(finding_id)
            if case is None:
                return
            if off and case["kind"] == "security" and case["source"] == "finding":
                self._left_open(case, off, now)
                return
            if case["decided"] is None and gone and case["kind"] == "security" and case["source"] == "finding":
                v = _verdict_of(case)
                self._apply(case, v, now, no_verdict=None if v else self._no_verdict_reason(case))
                return
            if case["decided"] is None and case.get("autofix"):
                return    # an auto-fix failed on it: the push follows (decide), then _settle closes the case
            if case["decided"] is None:
                self.store.update_case(case["id"], decided="none", decided_at=now)
                reason = "cleared before the push"
            else:
                if case["source"] == "finding" and not off:
                    self.store.add_line(case["id"], now, "resolved", "the finding cleared")
                reason = "the note expired" if case["source"] == "event" else "resolved"
            if off:
                reason = "its tool is off: %s" % off    # nothing got better; a closed line says why
            self._close(self.store.case(case["id"]), reason, now)

    def _left_open(self, case, off, now):
        """A security case whose tool went off stays open under Needs you, with a line saying so: nothing cleared the
        finding and nobody has reviewed it, so a swap or a switch must not hide a login or a listener. One that has
        not pushed yet pushes now, as for an item that went (a push that cannot be queued is retried at the next
        tick). Only a tap ends it: Dismiss, or Expected where the item is still known."""
        if case["decided"] is None:
            v = _verdict_of(case)
            self._apply(case, v, now, no_verdict=None if v else self._no_verdict_reason(case))
        self.store.add_line(case["id"], now, "off", "its tool is off (%s): nobody has reviewed this, so it stays open "
                                                    "until you do" % off)

    def finding_changed(self, finding_id, level, now):
        """A finding was seen at `level`. A rule case whose finding is no longer `fail` closes and lets go of the
        finding, so its next `fail` opens a new case and pushes again. A detector case whose finding turns
        `fail` does the same, so the rule case that pushes can open."""
        with self._locked():
            case, f = self._case_of_finding(finding_id)
            if case is None:
                return
            if case["kind"] == "rule" and level != "fail":
                if case["decided"] is None and case.get("autofix"):
                    return    # an auto-fix failed on it: it still pushes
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
            if case["closed"] is not None and case["source"] != "finding":
                return
            refused = _dismiss_refused(case, self._off_orphan(case))
            if refused:
                raise ValueError(refused)
            self.store.add_line(case_id, now, "dismissed", "dismissed by the user")
            if case["decided"] is None:
                self.store.update_case(case_id, decided="none", decided_at=now)
            self._close(self.store.case(case_id), "dismissed", now)

    def teach(self, case_id, verb, now):
        """Noise or Should have pushed: one line in the host's notes for the triage model, on a
        case it decides (a capture, a hog, an urgent note), open or closed. Returns the line."""
        which = teach_verb(verb)
        if which is None:
            raise ValueError("unknown tap %r: use noise or should-push" % (str(verb)[:40],))
        with self._locked():
            case = self._case(case_id)
            if not decides_push(case):
                raise ValueError("noise and should-push are only for cases triage decides (captures, hogs and "
                                 "urgent notes), not this %s case" % case["kind"])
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

    def level_of(self, case):
        """The case's colour as a finding level, the one source for the page and hk: the level of its open finding
        when it has one (a security listener is amber, like its card); without one a security case is `fail` and
        any other `warn`; a case kept quiet is `note`, a closed one `ok`. A conversation or a written tool is `note`
        unless a prompt waits (`warn`)."""
        if case["kind"] in CONVERSATION_KINDS:
            if case["closed"] is not None:
                return "ok"
            return "warn" if case.get("agent_state") == "waiting" else "note"
        if case["decided"] == "quiet":
            return "note"
        if case["closed"] is not None:
            return "ok"
        f = self.store.finding(case["finding_id"]) if case.get("finding_id") is not None else None
        if f is not None and f["closed"] is None and f["level"] in ("fail", "warn", "note"):
            return f["level"]
        return "fail" if case["kind"] == "security" or case.get("security") else "warn"

    def shown(self, text):
        """Stored text as it is shown: MODEL becomes triage_name (plain replace, never format). Only for the fields
        that may hold MODEL: close_reason, no_verdict and the SHOWN_KINDS timeline lines."""
        return text.replace(MODEL, self.triage_name) if isinstance(text, str) else text

    def brief(self, case):
        why = (_verdict_of(case) or {}).get("why") or []
        quiet = case["decided"] == "quiet"
        return {"id": case["id"], "host": case["host"], "kind": case["kind"], "source": case["source"],
                "title": case["title"], "opened": case["opened"], "closed": case["closed"],
                "decided": case["decided"], "quiet": quiet,
                "quiet_text": "kept quiet by %s" % self.triage_name if quiet else "",
                "needs_claude": bool(case.get("needs_claude")), "claude_label": _claude_label(case),
                "agent_state": case.get("agent_state") or "",
                "why": case.get("agent_why") or (str(why[0]) if isinstance(why, list) and why else ""),
                "triage": case["triage"], "level": self.level_of(case)}

    def briefs(self, open_only=False, since=None):
        return [self.brief(c) for c in self.store.cases(open_only=open_only, since=since)]

    def detail(self, case_id, now, with_code=False, after=None):
        """The case with its evidence, verdict, timeline and fix ({"label", "confirm_label", "tool", "host", "args",
        "code"} while a code is valid; `confirm_label` is the label uncut, None for a tool without one; the code only
        `with_code`, for the page), its open safe-list offer (`offer`, the code likewise
        only `with_code`), the entry for its finding (`safe`: {"entry", "state", "pause_reason", "words"}) and
        whether an auto-fix holds it (`autofix_running`: the page hides the fix button then), and its conversation
        (`agent`: AgentRunner.view, or None with no runner) and a tool case's review (`proposal`: Proposals.review,
        left out of a poll, which is not where it is read). `no_verdict` says why
        there is no why yet (None when there is one, or for a kind triage never sees). `after` (a line id): `lines`
        are only those added since, the prompts are cut like the status's (no `raw`), and there is no `evidence`: a poll
        is not where a command or the evidence is read (it is up to 64 KB, every 1.5 s). LookupError for no such case."""
        case = self._case(case_id)
        code = self.store.case_fix_code(case_id, now)
        fix = None
        if code is not None:
            args = _json_of(code["args"], {})
            tool = self.tools.get(code["tool"])    # the confirm's words: the whole argument, never cut like a push's
            fix = {"label": code["label"], "tool": code["tool"], "host": code["host"], "args": args,
                   "confirm_label": fix_label(tool, code["tool"], args, cut=False) if tool and tool.label else None,
                   **({"code": code["code"]} if with_code else {})}
        verdict = _verdict_of(case)
        lines = self.store.lines(case_id, after)
        no_verdict = None if verdict and verdict.get("why") else self.shown(self._why_missing(case))
        lines = [{**ln, "text": self.shown(ln["text"])} if ln["kind"] in SHOWN_KINDS else ln for ln in lines]
        offer = entry = None
        if self.safe is not None:
            offer = self.safe.case_offer(case_id, now, with_code)
            entry = self.safe.entry_of_case(case)
        safe = None if entry is None else {"entry": entry["id"], "state": entry["state"],
                                           "pause_reason": entry["pause_reason"], "words": entry["words"]}
        left = ("agent_held",) if after is None else ("agent_held", "evidence")    # a poll reads neither
        row = {k: v for k, v in case.items() if k not in left}    # held: raw words on their way to Claude, not shown
        return {**row, **self.brief(case), "close_reason": self.shown(case["close_reason"]), "verdict": verdict,
                "actions": _json_of(case.get("actions"), []), "lines": lines, "fix": fix, "no_verdict": no_verdict,
                "taps": self.taps(case), "triage_name": self.triage_name, "offer": offer, "safe": safe,
                "autofix_running": self.held(case, now, running=True),
                "agent": self.agent.view(case, with_code, cut=after is not None) if self.agent is not None else None,
                **({} if after is not None else
                   {"proposal": self.proposals.review(case) if self.proposals is not None else None})}

    def expectable_item(self, case):
        """The baseline item Expected on this case marks (the one rule for the tap and for Engine.mark_expected):
        a finding's case whose item is known or seen, open or closed. None when there is none, or it is expected
        already."""
        if case["source"] != "finding":
            return None
        tool, _, ident = (case["ident"] or "").partition("/")
        item = self.store.item(tool, case["host"], ident)
        return item if item is not None and item["state"] != "expected" else None

    def taps(self, case):
        """The taps this case takes now, in the order the page shows them: noise and should-push where triage
        decides, expected where expectable_item() finds an item, dismiss where dismiss() allows it, but never for a tool
        case, which has Approve and Reject. The page and hk show exactly these, so neither repeats the rules."""
        out = ["noise", "should-push"] if decides_push(case) else []
        if self.expectable_item(case) is not None:
            out.append("expected")
        if case["kind"] != "tool" and _dismiss_refused(case, self._off_orphan(case)) is None:
            out.append("dismiss")
        return out

    def _why_missing(self, case):
        """Why the case has no why from the triage model, in a few words, for the case page (MODEL for its name)."""
        if case["triage"] == "waiting":
            return "waits for the daily look on or after %s" % case["after"] if case.get("after") else "waiting"
        if case["triage"] in ("done", None):
            last = next((ln["text"] for ln in reversed(self.store.lines(case["id"])) if ln["kind"] == "no verdict"), "")
            return last or MODEL + " gave no why"
        with self._lock:
            return self._no_verdict_reason(case)

    # -- the triage queue -------------------------------------------------------------------------------

    def next_triage(self):
        """The next case to triage: queued, one that has not pushed before one that has, then lowest priority first,
        then the oldest; or None. Alerts, notes, the daily looks, reviews and due notes are all queued the same
        way."""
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
        """The first failure waits for a retry once the triage model answers again; the second gives up."""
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
                if case["kind"] in LOOK_KINDS:    # the next daily look queues it again
                    self._close(self.store.case(case_id), "triage gave up", now)
                elif case["kind"] == "note":
                    self._needs_claude(case_id, now)
            self._settle(self.store.case(case_id), now)

    def retry_ready(self, now):
        """The triage model answers again: every case waiting for its retry goes back in the queue."""
        with self._lock:
            for c in self.store.triage_rows(("retry",)):
                self.store.update_case(c["id"], triage="queued")
                self.store.add_line(c["id"], now, "triage", MODEL + " answers again: triage requeued")

    # -- what triage reads ------------------------------------------------------------------------------

    def host_note(self, host):
        return self.store.host_note(host)

    def evidence_for(self, case, now):
        """The evidence the triage model gets: a daily look's is read now (the host's open findings and its cases of
        the last 24 h, titles and first why lines); every other case's is what it opened with."""
        if case.get("kind") != "look" or case.get("ident") != "daily":
            return case.get("evidence") or ""
        host = case["host"]
        with self._locked():
            findings = [f for f in self.store.open_findings() if f["host"] == host]
            rows = {c["id"]: c for c in self.store.cases(since=now - 86400, limit=1000000)}
            for c in self.store.cases(open_only=True, limit=1000000):    # an old one still open: it is seen too
                rows.setdefault(c["id"], c)
            recent = sorted((c for c in rows.values() if c["host"] == host and c["id"] != case["id"]),
                            key=lambda c: (c["opened"], c["id"]), reverse=True)
        lines = ["Open findings on %s:" % host]
        lines += ["- %s %s: %s" % (f["level"], f["tool"], one_line(f["text"])) for f in findings] or ["(none)"]
        lines += ["", "Cases on %s still open or from the last 24 h:" % host]
        for c in reversed(recent):    # the oldest first
            why = (_verdict_of(c) or {}).get("why") or []
            lines.append("- %s, %s: %s%s" % (c["kind"], "open" if c["closed"] is None else "closed",
                                              one_line(c["title"] or ""),
                                              " (triage: %s)" % one_line(str(why[0])) if why else ""))
        if not recent:
            lines.append("(none)")
        return cap_output("\n".join(lines), LOOK_EVIDENCE_MAX)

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

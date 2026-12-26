"""The CaseBook (docs/design.md, Cases): every alert becomes a case, which waits up to WAIT_S for the triage
model's why and then pushes once, by the push rules (docs/design.md, Push rules).

A case's state lives in the store, so a restart keeps its deadline (it still pushes once, at the old time) and
puts a triage that was running back in the queue. The CaseBook has one lock of its own and also takes the
engine's lock (`outer`, set by the engine) first, because it reads and writes finding rows: lock order is engine,
then cases, and the CaseBook calls the engine only through `fixable`, which takes no lock. Pushes are only rows queued
with the notifier."""
import collections
import dataclasses
import datetime
import itertools
import json
import re
import secrets
import sys
import threading
import time
import traceback
import urllib.parse

from hkcore import scrub
from hkcore.blocks import _BIDI_CHARS, one_line, prose, strip_spans
from hkcore.config import find_host
from hkcore.notify import ACTIONS_MAX, BODY_MAX, LINE_MAX, PRIORITY, clean_text, cut_marked, cut_words
from hkcore.store import IDEA_PREFIX, KEEP_30D, MODEL
from hkcore.toolspec import canonical_args, expected_list, fix_label, only_reads, overlay_file
from hkcore.triage import cap_output, decides_push, find_tool, kernel_trace, refused_restart

WAIT_S = 180    # from the case opening to its push, at the latest
#   at xhigh, every triage's level: a simulation of the real alerts of 2026-11-03 to 11-07, with xhigh replay times,
#   put an alert's verdict at p50 48 s, p90 85 s, p99 132 s on an idle model server, so 180 s misses about 0.2% of them
#   (0.8% at the slower service ratio). Idle is what the server was: its /slots, sampled every 10 s from 2026-11-07 18:44
#   to 11-08 14:33 (6,465 samples), was busy 1.8% of the time and never held two requests at once. Shared the whole time
#   the same simulation misses 10 to 23%, from bursts of alerts, and a second lane can't help: the server's throughput
#   is fixed. The user kept 180 s on 2026-11-08 (docs/limitations.md). The replay answered tools from recordings, so
#   live xhigh verdicts may run somewhat longer.
LATE_PUSH_S = 1800    # a capture or hog that went to the digest still pushes on a late push verdict this long
#   half an hour, the user kept it (2026-11-14): of 178 capture and hog cases (2026-11-02 to 11-14) 5 verdicts came
#   after WAIT_S: one push at 188 s, the only late one, and quiet ones at 233 s and 39 to 54 min, the last three held
#   by daemon stops (21 of 25 stops took 0 to 3 s); the verdicts no daemon stop held came at p95 98 s, longest 233 s
P_ALERT, P_URGENT, P_JUDGE, P_LOOK = 0, 1, 2, 3    # triage queue priorities, the lowest first
HOG_AGAIN_S = 86400    # at most one hog case per (host, key) per day
#   a day: of 189 gaps between stretches of one hog (2026-11-02 to 11-14) 93% are inside 24 h with no break that splits
#   episodes; at 24 h the stretches opened 51 cases in 12 days, at 12 h it would be 72, at 6 h 96; a nightly job recurs
#   every 24 to 27.6 h, so each night gets its case
FIX_TTL_S = 86400    # a one-tap fix code lasts until its case closes or this long; a capture's, past its settling. An open
#   case's page then gets a new one for the same fix (tick)
#   the maintainer's pick (2026-11-07): a push read the next morning still works (the one fix code used in the
#   measured week was used 173 s after it was issued)
ASK_IDLE_CLOSE_S = 7 * 86400    # an idle ask with no open prompt closes after this long with no new line
#   a week with no line. No ask came near it: the longest of 41 (to 2026-12-25) was open 0.8 days. What it does end is
#   accepted suggestions nobody closed (IDEA_DONE_IDLE): 25 of 57 by then
ASK_CODE_TTL_S = 86400    # an Ask Claude button's code lasts this long
#   a day, like a fix code (the maintainer's pick, 2026-11-07: a push read the next morning still works). Not
#   measured: none of the 446 codes in the store on 2026-12-25 was ever used
ASK_LABEL = "Ask Claude"
TEXT_MAX = 16384    # bytes of typed words an ask takes; here so `hk` can read it: it can't import the agent
#   16 times the longest measured ask (2,696 bytes, p95 965)
DETAIL_MAX = 16384    # bytes of a conversation line's detail kept, head and tail
#   95% of measured tool lines fit whole; it is display only (Claude sees the real output)
EXCERPT_MAX = 16384    # bytes of a capture's excerpt kept on its case
#   the sender's own cap is 16 KiB too, so the whole event stays under the route's 64 KiB
SENT_HOST_MAX = 253    # characters of the host name an event's sender gave: the longest a DNS name can be (RFC 1035)
HOST_NOTES_MAX = 8192    # bytes (UTF-8) of one host's notes for the triage model
#   over 4 times the longest of three hosts' notes, 1,694 bytes (2026-12-25)
TITLE_IN_NOTE = 80    # characters of a case title quoted in a Noise or Should-have-pushed line
JOB_IN_NOTE = 210    # and of a hog's job there, which is so hardly ever cut again: the command as the host tool gives it
#   (160), the process's name (30 at most) and our words between the two (20 at most). The host tool writes each `|` as
#   `\|` after its cuts, so a command with many pipes can come to more
FIX_GONE = "this fix was already used or has expired"
FIX_CHANGED = "this fix has changed: open the case for the current one"
TEACH = {"noise": "noise", "quiet": "noise", "should-push": "should-push", "missed": "should-push",
         "should-have-pushed": "should-push"}
TEACH_LINE = {"noise": "noise", "should-push": "should have pushed"}
RESOLVE_WORDS = ("resolve", "resolved", "fixed")    # the route's and hk's, one list

FINDING_CASE = "finding"    # a finding's case that only a tap opened: no rule behind it, no triage, it never pushes
FINDING_KINDS = ("rule", "security", "hog", "detector", FINDING_CASE)
OWN_KINDS = (FINDING_CASE, "detector")    # a finding's cases that never push: the user's word closes them (own_look)
# the notifier kind a case pushes with; others push as themselves
PUSH_KIND = {"rule": "fail", "autofix": "fail", "tool": "proposal"}
SUFFIX = {"push": " (pushed)", "quiet": "", "digest": " (no verdict)"}    # quiet: Engine.status adds its suffix
OFF = "triage off: no triage_url or triage_key"
KEPT_QUIET = "kept quiet by " + MODEL
OPEN_CASE = "Open the case to review it."    # a push body when the case has nothing to say: ntfy shows "triggered" for none
SETTLED_BY = "Claude"    # who a settled note's verdict names: the answer is Claude's, not the triage model's
SHOWN_KINDS = ("kept quiet", "closed", "needs Claude Code", "triage", "no verdict")    # lines that may hold MODEL
OUTPUT_KINDS = ("tool", "claude-tool")    # lines that keep what a tool printed ("" for nothing): NULL once it is dropped
OUTPUT_GONE = "output no longer kept (%d days)" % (KEEP_30D // 86400)    # Store.thin drops it then; the line stays

NOTE_MAX = 4096    # bytes (UTF-8) of one inbox note
#   3 times the longest measured note (1,287 bytes)
NOTE_TITLE = 80    # characters of a note's first line kept as its title
INBOX_LINE_MAX = 700    # characters of a note's answer line in the digest, a longer one cut and marked: 40 of 46 stored
#   answers' lines were shorter, and one of 1,778 had pushed every plain note and every look's line out of a digest
UNREACHABLE = "hk:unreachable"    # the engine's host-down finding: no daily look for that host
# bytes of a daily look's evidence (open findings and its recent cases; the open items the looks raised, and what
# the last look closed, stand outside it, so a cut never reaches one). 16384 was passed on a busy day at the
# triage-xhigh branch's why lengths (the hub, 2026-11-06: about 16.3 KB), and a cut loses cases from the
# middle (cap_output keeps the first quarter and the last three quarters). 65536 is 4 times that busiest measured
# day and far inside the model's 262,144-token context.
LOOK_EVIDENCE_MAX = 65536
LOOK_KINDS = ("look", "review")
REPEATED_KINDS = ("suggestion", "look", "capture")    # a problem that comes back is counted on a case of these (_repeatable)
CONVERSATION_KINDS = ("ask", "tool", "scout", "suggestion")    # no finding of their own: their colour is the conversation's
NO_VERDICT_KINDS = CONVERSATION_KINDS + (FINDING_CASE,)    # triage never looks at these: nothing says a verdict is missing
SEEDED = re.compile(r"#.*\bseeded\b.*\bnot reviewed\b", re.I)    # a repo list entry nobody has reviewed yet
AFTER_WORDS = {"today": 0, "tomorrow": 1}

IDEA_KEY = re.compile(r"[a-z0-9][a-z0-9:._-]{0,80}")    # a suggestion's key, once read tolerantly (idea_key)
IDEA_EXPIRE_S = 30 * 86400    # a waiting suggestion closes `expired` this long after its last timeline line
#   a month, the scout design's line: twice the longest any of 57 suggestions waited for its first tap, 14.8 days
#   (2026-12-25; the median is 2.8)
DISMISS_REASON_MAX = 500    # characters of a Dismiss's (or a Resolve's) reason kept, a longer one cut and marked with `…`
#   104 of the 111 kept by 2026-12-25 were shorter
USER = "the user"    # who a tap's lines name: a person, at the page or `hk`
TURN = "Claude Code, working on case "    # or a Claude turn, whose `hk` sends its case: this and the case's number (turn_name)
RESOLVED_BY = "resolved by "    # a case that word closed as fixed, and whose word it was: never `dismissed`
RESOLVED_BY_LOOK = "resolved by the daily look"    # an item a look raised, which a later look's check found gone
SILENT = "triage_silent"    # meta key: [when a chat question first got no answer, why], "" once one has an answer
NO_RESOLVE = {    # kinds that never take Resolve, and why: each has its own words for how it ends
    "tool": "a tool case is approved or rejected, not resolved",
    "scout": "a scout's look is not a problem to resolve: Stop or Dismiss it",
    "suggestion": "a suggestion is accepted, kept as a task or dismissed (Done, once accepted)"}
IDEA_TAPS = {"new": ("accept", "task", "dismiss"), "task": ("accept", "dismiss"), "accepted": ("dismiss",)}
RETRY_TAPS = ("accept", "dismiss")    # an accepted idea whose turn failed (_cut_off): Accept starts it again
ACCEPT_WORDS = "The user accepted this suggestion. Work out the steps and carry them out."
WITHDRAWN = "withdrawn: "    # the start of the close reason of an idea the scout took back
IDEA_DONE_IDLE = "done: idle for 7 days"    # an accepted idea nobody closed: no person's reason
IDEA_RECENT_S = 90 * 86400    # how far back the scout is told of closed ideas one by one
#   three months, the user kept it (2026-11-14): the oldest idea is 8 days old, so none has aged past it yet; older
#   ones are counted, never dropped
REPEAT_S = 30 * 86400    # a closed case that a capture's problem may be counted on again: closed this long ago at most
#   three times the longest gap measured between two stalls of one disk (9 days, 2026-11-17 to 12-22). One that counts
#   repeats already stays open until the user ends it, so this bounds only the first time a problem comes back
HOST_LINES_MAX = 8    # New on hosts lines in the digest, then "… N more"
SCOUT_FIRST_WINDOW_S = 86400    # how far a first scout's inventory changes go back: it has no last run to start from
#   a day: the inventory runs every 6 hours, so a first look sees four reads of changes
KEPT_WORDS = "Claude Code ended before it showed it took your last words"    # the start of the line on a case whose words wait
IDLE_STATES = ("", "idle")    # no turn is at work on the case, or waiting to be
REPLACED = "replaced by the next day's look"    # how a scout still on at the next day's look closes


def _turn_failed(case):
    """No turn is at work on the case and the last one failed: what an accepted idea reads to offer Accept again."""
    return case["agent_state"] in IDLE_STATES and case["agent_last"] == "failed"


def _cut_off(case):
    """An open suggestion the user accepted whose last turn failed: nobody is doing what they approved. It waits under
    Needs you with Accept again, and never closes by itself."""
    return (case["kind"] == "suggestion" and case["closed"] is None and case["idea"] == "accepted"
            and _turn_failed(case))


def _full(cap, n):
    """A count at a cap the config sets; no cap (None, the default) is never full."""
    return cap is not None and n >= cap


def look_on(case):
    """A scout case's look is at work or waiting to be. A row that says a turn is going doesn't say the turn is the look: a
    reply isn't (`agent_reply`: once a case has had one, no later turn on it is), and a look a person stopped isn't, though
    its row says `closing` until its process has gone. One reading, for `hk scout`, the daily look, the status and the
    digest."""
    return (case["agent_state"] not in IDLE_STATES and not case["agent_reply"]
            and (case["agent_state"], case["agent_last"]) != ("closing", "stopped"))


def scout_turn_on(case):
    """The case (a row, or None) is an open scout case with a turn at work on it, running or waiting on a prompt: what
    `hk suggest`'s filing and `hk hold` must name. One test for the two."""
    return (case is not None and case["kind"] == "scout" and case["closed"] is None
            and case["agent_state"] in ("running", "waiting"))


def weigh_due(opened, at, zone):
    """When the scheduled weigh a scout case opened at `opened` (epoch seconds) belongs to was due: the local `at` of
    its day, or of the day before when that is still ahead of it. In an hour a clock change repeats, `at` is its first
    time, the one `maybe_scout` opens the day's look at. A hold takes this as its weigh's start, never the turn's own
    start: a scheduled turn that began late (housekeepd down at `at`, a slot or a limit) and a person's turn by day get
    the time the weigh was due, so a run that started since then refuses their holds (update-hold's `run_started`) and
    no hold of theirs reaches a later night, which the next weigh decides."""
    local = datetime.datetime.fromtimestamp(opened, zone)
    due = datetime.datetime.combine(local.date(), at, tzinfo=zone)
    if due.timestamp() > opened:
        due = datetime.datetime.combine(local.date() - datetime.timedelta(days=1), at, tzinfo=zone)
    return due.timestamp()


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


def resolve_verb(verb):
    """`resolve` for Resolve and its synonyms (any case, `_` or spaces for `-`), else None."""
    return "resolve" if re.sub(r"[\s_-]+", "-", str(verb).strip().lower()) in RESOLVE_WORDS else None


def quoted_title(title, known=(), most=TITLE_IN_NOTE):
    """A case title as it goes into the user's trusted notes: plain one-line text (no spans, no control characters, and
    each character of blocks.BIDI a space, as `one_line` makes a control character one: the notes are edited in a box,
    where a reversing mark or a separator would be drawn as it is), no double quotes (so it cannot close its quotes), at
    most `most` characters, a longer one cut as the door shows it with the `known` values (a title is outside
    text). It is not escaped here, so nothing stored holds an escape that could join a token."""
    text = strip_spans(one_line(_BIDI_CHARS.sub(" ", str(title)))).replace('"', "'")
    if len(text) <= most:
        return text
    return scrub.head(text, most - 1, known).rstrip() + "…"


# A hog's line, its finding's text and its case's title (tools/host/run, judge_hogs): the process's name, which of the two it
# is, and its command, after the pid and up to the paren that closes it. The process's ages stand after that paren; lines of
# an earlier form, and the stored cases of them, have them before the pid or nowhere
_HOG_LINE = re.compile(r"(?P<name>.+?) (?P<what>at|uses) \d+% of (?:a core|memory)\b.*?\bpid \d+: (?P<command>.*)\)"
                       r"(?:, started .*)?", re.S)
HOG_JOB = {"at": "%s busy on the CPU: %s", "uses": "%s using much memory: %s"}


def taught_words(case, known=()):
    """What a Noise or Should-have-pushed line quotes of its case: the title (quoted_title), or for a hog the job, its name
    and its command. The share, the pid and the ages in a hog's title are one run's, and the user's word is about the job:
    with the pid in the line, the model read the job's next run as another process (2026-12-25)."""
    hog = _HOG_LINE.fullmatch(case["title"] or "") if case["kind"] == "hog" else None
    if hog is None:
        return quoted_title(case["title"] or "", known)
    return quoted_title(HOG_JOB[hog["what"]] % (hog["name"], hog["command"]), known, JOB_IN_NOTE)


def _note_title(text, known):
    """A typed text's first line as its case's title: at most NOTE_TITLE characters, a longer one redacted with the `known`
    values first (so no part of a secret survives the cut), then cut at a word and marked."""
    line = one_line(text.splitlines()[0])
    return line if len(line) <= NOTE_TITLE else cut_words(scrub.redact(line, known), NOTE_TITLE)


def _first_paragraph(text):
    """A scout's filing up to its first blank line, and up to the second for one filed `Again: <what changed>` (_filing)."""
    parts = re.split(r"\n[ \t]*\n", text or "", maxsplit=2)
    return "\n".join(parts[:2] if parts[0].startswith("Again: ") else parts[:1]).strip()


class TooLong(ValueError):
    """Host notes over HOST_NOTES_MAX, or an inbox note over NOTE_MAX."""


class NotesStale(ValueError):
    """A save of host notes edited from a text the notes no longer read as (set_notes)."""


NOTES_STALE = "the notes or a secret changed since you read them: reload the notes"


def _add_line(notes, line):
    """`line` as a new line at the end of `notes`."""
    return notes + ("\n" if notes and not notes.endswith("\n") else "") + line


class SuggestRefused(ValueError):
    """Why a suggestion wasn't filed, or a tap on one was refused: the words are for the model or the person, who act on
    them; `status` and `code` for the route."""

    def __init__(self, status, code, words):
        super().__init__(words)
        self.status, self.code = status, code


def idea_key(key):
    """A suggestion's key as it is stored: lower case, spaces as `-`. Anything else stays for IDEA_KEY to refuse."""
    return "-".join(key.lower().split()) if isinstance(key, str) else ""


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


def turn_name(case_id):
    """The name a Claude turn's own taps carry (`by`), where a person's say USER."""
    return TURN + str(case_id)


def _closing(word, by, why):
    """A close reason: `word`, then whose it is when a Claude turn's (a person's goes without saying), then the reason."""
    return ": ".join(part for part in (word, "" if by == USER else by, why) if part)


def _turned_down(case):
    """An idea a person closed with their own say: `dismissed`, or `done: <words>`. The scout is told of these whatever
    their age, as what the user wants, so one a Claude turn closed (`_closing`) is none."""
    word, _, words = (case["close_reason"] or "").partition(": ")
    return not words.startswith(TURN) and (
        word == "dismissed" or (word == "done" and bool(words) and case["close_reason"] != IDEA_DONE_IDLE))


def _ended_by_word(case):
    """A word closed the case, and not housekeepd by itself: a Dismiss, a Resolve or a Done (the user's, or a Claude
    turn's), or the scout taking its suggestion back. A problem that comes back after that is a new one."""
    reason = case["close_reason"] or ""
    return (reason.partition(": ")[0] in ("dismissed", "done") and reason != IDEA_DONE_IDLE
            or reason.startswith((RESOLVED_BY + USER, RESOLVED_BY + TURN, WITHDRAWN)))


def captures_of(payload):
    """The captures an event (its stored payload) says it is of, the files that hold them: its `path`, and those of `paths`,
    which a sender gives when one event tells lines of several. Text from outside, only compared with what the same client
    sent; anything else there names none."""
    sent = json.loads(payload or "{}")
    more = sent.get("paths")
    return {p for p in (sent.get("path"), *(more if isinstance(more, list) else ())) if isinstance(p, str) and p.strip()}


def _case_hosts(case):
    """The hosts a case is about: a scout's filing may name several (`card` holds them all), any other case has one."""
    return case["card"].split(", ") if case["source"] == "scout" and case.get("card") else [case["host"]]


def _attention(case):
    """A case a daily look opened: an attention item."""
    return case.get("source") == "look" and (case.get("ident") or "").startswith("attention:")


def _resolved_by_look(case):
    """An attention item a daily look closed (its close reason is RESOLVED_BY_LOOK and the why)."""
    return (_attention(case) and case["closed"] is not None
            and (case["close_reason"] or "").startswith(RESOLVED_BY_LOOK + ": "))


IN_QUEUE = ("queued", "running")    # triage states of a case being triaged or about to be
PENDING_TRIAGE = ("waiting",) + IN_QUEUE + ("retry",)    # still in triage, or waiting for its date
NEEDS_YOU_KINDS = ("review", "look", "security", "tool")


def needs_you(brief, linked, counted=()):
    """True for an open case that waits on the user: one with a prompt waiting, unless the verdict already counts its
    finding (`counted`: the case ids of the warn and fail findings), whatever its triage state; one only their word ends
    (`yours`: CaseBook._yours); or one with no shown
    finding of its own (`linked`: the case ids of the findings in status): a note for Claude Code, a Security review,
    what a daily look raised, a tool Claude wrote, and a security case with no finding. A case still in triage is
    not the user's yet. Counted in the verdict (Engine.status), listed by the page and `hk` (term.own_cases), so the
    three always agree."""
    if brief.get("closed") is not None:
        return False
    if brief.get("agent_state") == "waiting" and brief.get("id") not in counted:
        return True
    if brief.get("yours"):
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


def note_refused(f):
    """Why a person's Dismiss can't set open finding row `f` aside, or None when it can: a card's or a detector's `note`
    (the user's pick of 2026-12-01, "Until it goes"). Not a warn or a fail; not a security item, which pushes and keeps
    its rules (Expected, or it clears); not a hog, whose case the triage model may push; and not an event's note, which
    its capture case's Dismiss closes (Engine.dismiss_cases). One rule for the case's taps, the status's `dismiss` and
    Engine.dismiss_finding."""
    if f["level"] != "note":
        return "a %s finding has no Dismiss: it closes when its tool no longer reports it" % f["level"]
    if f["kind"] == "security":
        return "a security finding has no Dismiss: it closes when it clears, or by Expected on its case"
    if f["kind"] == "hog":
        return "a hog has no Dismiss: triage decides whether its case pushes, and it closes when the process calms down"
    if f["ident"].startswith("event:"):
        return "an event's note goes with its capture case's Dismiss"
    return None


def _dismiss_refused(case, orphan=False, zone=None, verb="dismissed", note=False, own=False):
    """Why Dismiss is refused for this case, or None when it may be dismissed. `orphan`: its finding closed because
    its tool went off, so nothing will ever close the case but a tap. `note`: its finding is an open note a Dismiss sets
    aside until it goes (CaseBook.tool_note), so the case closes and stays linked to it. `own`: it is a person's own
    look at a warn or a fail (CaseBook.own_look), whose close hides nothing: the finding stays on its card either way.
    `zone` words the time a held case pushes. `verb` words the tap in the reason: Resolve closes where Dismiss may
    (resolve_refused), so it asks the same question, with no `note`: its word would close a note's case whose note goes
    on."""
    if case["source"] == "finding" and not orphan and not note and not own:
        return "a %s case closes when its finding clears; it cannot be dismissed" % case["kind"]
    if case["closed"] is not None:
        return "the case is closed"
    if (case.get("security") or case["kind"] == "security") and case["decided"] is None:
        due = case.get("deadline")
        when = " at %s" % datetime.datetime.fromtimestamp(due, zone).strftime("%H:%M") if due and zone else ""
        return "a security case pushes before it can be %s: try again after its push%s" % (verb, when)
    return None


# The end of a line, or of a sentence before a capital: "e.g. a disk" or "No. 5" ends none. An abbreviation before a
# capital does ("cf. SMART"), and the title is then half a sentence; the push's body holds the why whole
_SENTENCE_END = re.compile(r"\n+|(?<=[.!?]) +(?=[A-Z])")


def _first_sentence(why):
    """The first sentence of `why`, without its full stop."""
    return _SENTENCE_END.split(why, maxsplit=1)[0].rstrip(". ")


def _reason(text, secrets):
    """A reason as it is kept (a person's for a Dismiss or a Resolve, the model's silence): one line, redacted before the cut, so no part of a
    secret survives it, and a cut at a word that shows (cut_words)."""
    return cut_words(scrub.redact(one_line(clean_text(text or "")), secrets), DISMISS_REASON_MAX)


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
        # Engine.fixable (it sets this): host, now -> {finding id: row} of the findings the page lists with a fix
        # button. None, with no engine: a look's evidence numbers no finding then, and an item's `finding` is never one
        # the page lists (a finding whose own case is open is still read as that case: that link comes from the store)
        self.fixable = None
        self.agent = None    # the engine's AgentRunner (it sets this): detail() shows a case's conversation
        self.proposals = None    # the engine's Proposals (it sets this): detail() shows a tool case's review
        self.clock = clock
        self._lock = threading.RLock()
        self.triage_on = bool(getattr(config, "triage_on", False))
        self.triage_name = getattr(config, "triage_name", "") or "the model"
        now = clock()
        with self._lock:
            if not self.triage_on:    # nothing asks now: what was kept would read as news once triage is on again
                self.store.meta_set(SILENT, "")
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

    # -- a problem that comes back -----------------------------------------------------------------------

    def _repeatable(self, case, now):
        """{id: case} of what capture `case` may be counted on, the oldest first: the suggestions that name its host,
        and the items a daily look raised and the captures that pushed there, open or closed at most REPEAT_S ago.
        Not one that a word closed (_ended_by_word), an older filing of a key filed again since, a capture that was
        itself counted on another case, or one the user dismissed after it had settled (its `dismissed` line: its close
        reason stays). Nor another event of the case's own capture (_same_capture), or a case that such an event counts on
        already. One rule: what the triage model is shown (earlier_cases) and what its answer may name (_count)."""
        same = self._same_capture(case)
        own = {case["id"], *(c["id"] for c in same), *((_verdict_of(c) or {}).get("repeats") for c in same)}
        rows = {}
        for c in self.store.cases(since=now - REPEAT_S, limit=1000000) + self.store.cases(open_only=True, limit=1000000):
            if case["host"] not in _case_hosts(c) or c["id"] in own or _ended_by_word(c):
                continue
            if (c["kind"] == "look" and _attention(c)) or (
                    c["kind"] == "suggestion" and self.store.suggestion_by_key(c["ident"][len(IDEA_PREFIX):])["id"] == c["id"]) or (
                    c["kind"] == "capture" and c["decided"] == "push" and not (_verdict_of(c) or {}).get("repeats")
                    and not any(ln["kind"] == "dismissed" for ln in self.store.lines(c["id"]))):
                rows[c["id"]] = c
        return dict(sorted(rows.items()))

    def _same_capture(self, case):
        """The other cases of capture `case`'s own capture, the oldest first: those that an event of the same client opened which
        names it too (captures_of). Read from the stored events, so it holds for the 30 days they are kept."""
        event = self.store.event(case["event_id"]) if case["event_id"] is not None else None
        names = captures_of(event["payload"]) if event else ()
        return [self.store.case(cid) for cid, payload in self.store.client_captures(event["client"])
                if cid != case["id"] and names & captures_of(payload)] if names else []

    def alerts_of(self, case):
        """The cases by which the user knows of capture `case`'s capture already, the oldest first: its sender told a line of
        it at once, which always pushes, or an event of it has pushed. None for an event that always pushes itself: that is
        news. None too once another report has joined the case (join_event): what joined it may be a capture nobody told of,
        and the two share one question and one note."""
        if case["kind"] != "capture" or case["always_notify"] or self.reports_joined(case):
            return []
        return [c for c in self._same_capture(case) if c["always_notify"] or c["decided"] == "push"]

    def told(self, case):
        """What the user knows of capture `case`'s capture, for the triage model: (case id, when, what its event said) of
        each of its alerts. Redacted here, as the model's message cuts them all together (messages_for)."""
        return [(c["id"], c["opened"], scrub.redact(self.store.event(c["event_id"])["body"] or c["title"],
                                                    self.config.secrets())) for c in self.alerts_of(case)]

    def earlier_cases(self, case, now):
        """The cases a capture's verdict may name as the one it repeats, as text for the triage model: a line each with
        its id, its title and a capture's first why line (its title is only the log pattern that matched)."""
        lines = []
        for c in self._repeatable(case, now).values() if case.get("kind") == "capture" else ():
            why = ((_verdict_of(c) or {}).get("why") or [""]) if c["kind"] == "capture" else [""]
            words = self.came_back(c)
            lines.append("- id %d, %s of %s: %s%s%s" % (
                c["id"], {"look": "a daily look's item"}.get(c["kind"], c["kind"]), self._day(c["opened"]).isoformat(),
                one_line(c["title"] or ""), " (%s)" % one_line(str(why[0])) if why[0] else "", ", " + words if words else ""))
        return "\n".join(lines)

    def came_back(self, case):
        """How often the open case's problem came back (its `again` lines), in the words every client shows: "came back 6
        times since 03-02, last 03-19 14:05". "" for a case that counts none, or has closed."""
        if case["closed"] is not None or case["kind"] not in REPEATED_KINDS:
            return ""
        n, first, last = self.store.came_back(case["id"])
        if not n:
            return ""
        first, last = (datetime.datetime.fromtimestamp(ts, self.zone).strftime("%m-%d %H:%M") for ts in (first, last))
        return "came back once, %s" % last if n == 1 else "came back %d times since %s, last %s" % (n, first[:5], last)

    def _name(self, case):
        """What a case that counts is called: a capture's title is only the log pattern that matched, so the first
        sentence of its why, which titled its push; any other case's own title."""
        why = (_verdict_of(case) or {}).get("why") if case["kind"] == "capture" else None
        first = _first_sentence(scrub.push_why(why, self.config.secrets())) if why else ""
        return first or case["title"] or ""

    def _count(self, case, v, now):
        """A capture's verdict `v` names the case it repeats (`repeats`, an id). When it says push too and that case is
        one _repeatable allows, the case gets an `again` line at the capture's time and opens again if it had closed by
        itself, so one case counts the problem and waits under Needs you until the user ends it (_yours). The verdict
        keeps only an id that counted, for the push (_push). A line on the capture says which case, by its own title, so
        a wrong id shows as one."""
        named = v["repeats"]
        other = self._repeatable(case, now).get(named) if v.get("push") is True else None    # quiet: nothing to count
        if other is None:
            v["repeats"] = None
            self.store.update_case(case["id"], verdict=json.dumps(v))
            self.store.add_line(case["id"], now, "repeats", "not counted on case %d: %s" % (
                named, "no suggestion, item or pushed capture on %s that may count it" % case["host"]
                if v.get("push") is True else "the verdict says no push"))
            return
        self.store.add_line(named, case["opened"], "again", "case %d: %s" % (case["id"], (v.get("why") or [""])[0]))
        if other["closed"] is not None:
            self.store.update_case(named, closed=None, close_reason=None)
        self.store.add_line(case["id"], now, "repeats", "counted on case %d (%s): %s" % (
            named, one_line(self._name(other)), self.came_back(self.store.case(named))))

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
            if case is not None and case["kind"] == FINDING_CASE and kind not in OWN_KINDS:
                self._close(case, "a %s case follows" % kind, now)
                case = None
            if case is not None:
                if finding.get("case_id") != case["id"]:
                    self.store.set_finding_case(finding["id"], case["id"])
                if case["finding_id"] != finding["id"]:    # its row closed and a new one opened (a tool back): follow it
                    self.store.update_case(case["id"], finding_id=finding["id"])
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

    def open_for_event(self, event_id, host, title, body, excerpt, always_notify, now, *, finding_id=None, client="",
                       sent_host=""):
        """A capture case for event `event_id`; `finding_id` is the event's note finding (its text says what
        became of the push, and its expiry closes the case). Its first line names the `client` whose token sent it, before
        any word of the sender's, and quotes `sent_host`, the host the sender named when that is not the case's own."""
        with self._locked():
            cid = self.store.add_case(
                host=host, source="event", kind="capture", title=title, ident="event:%d" % event_id,
                event_id=event_id, finding_id=finding_id, evidence="%s\n%s" % (title, body or ""), opened=now,
                priority=P_JUDGE, deadline=now + WAIT_S, triage="queued" if self.triage_on else "off",
                always_notify=int(bool(always_notify)))
            if finding_id is not None:
                self.store.set_finding_case(finding_id, cid)
            self.store.add_line(cid, now, "opened", "capture%s: %s%s" % (
                self._sent_by(client, sent_host), title, " (always notify)" if always_notify else ""),
                                detail=scrub.cut(excerpt, EXCERPT_MAX, self.config.secrets()) if excerpt else None)
            return cid

    def _sent_by(self, client, sent_host):
        """` from <client>`, and the host its sender named when that is not the case's own (its own text: quoted, cut)."""
        by = " from " + client if client else ""
        if sent_host:
            by += " (host as sent: %s)" % json.dumps(scrub.head(sent_host, SENT_HOST_MAX, self.config.secrets()))
        return by

    def join_event(self, host, title, body, excerpt, always_notify, now, *, client="", sent_host=""):
        """The id of the waiting case this report of a capture joined, or None: then it opens its own (open_for_event). It joins
        while that case waits to be judged (queued and undecided, so for at most WAIT_S), and only when host and pattern are
        the same and both excerpts hold the same whole kernel trace (triage.kernel_trace): a storm of one happening is then
        one question. It becomes a `joined` line there, its excerpt whole. Never one that always pushes: that is the user's
        word on it. Another thing than _count, which counts on an old case what a verdict says came back: that one is
        decided `push`, and this one undecided."""
        trace = () if always_notify else kernel_trace(excerpt)
        if not trace:
            return None
        with self._locked():
            for case in self.store.triage_rows(("queued",)):
                if (case["kind"], case["host"], case["title"], case["decided"]) != ("capture", host, title, None) \
                        or case["always_notify"]:
                    continue
                first = next((ln["detail"] for ln in self.store.lines(case["id"]) if ln["kind"] == "opened"), "")
                if kernel_trace(first) == trace:
                    known = self.config.secrets()
                    line = scrub.head(one_line(body or ""), LINE_MAX, known)
                    self.store.add_line(case["id"], now, "joined", "capture%s with the same kernel trace%s" % (
                        self._sent_by(client, sent_host), ": " + line if line else ""),
                                        detail=scrub.cut(excerpt, EXCERPT_MAX, known))
                    return case["id"]
        return None

    def reports_joined(self, case):
        """How many reports have joined a capture's case (join_event)."""
        return sum(ln["kind"] == "joined" for ln in self.store.lines(case["id"])) if case["kind"] == "capture" else 0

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
        known = self.config.secrets()
        title = _note_title(body, known)
        sender = one_line(clean_text(str(sender or "")))
        sender = scrub.head(sender, 60, known)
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
                                      title=_note_title(body, self.config.secrets()),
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

    # -- the scout and its suggestions -------------------------------------------------------------------

    def open_scout(self, now):
        """The case of one scout turn, on the home host; returns its id. Decided from the start, like an ask."""
        with self._lock:
            cid = self.store.add_case(host=self._home_host(), source="scout", kind="scout",
                                      title="Scout: %s" % self._day(now).isoformat(), ident="scout:%d" % now,
                                      opened=now, decided="none", decided_at=now, triage="off")
            self.store.add_line(cid, now, "opened", "the scout's look")
        return cid

    def _closing_text(self, case_id):
        """The last `claude` line before the case's `closed` line: a typed reply later can't replace a summary."""
        text = ""
        for ln in self.store.lines(case_id):
            if ln["kind"] == "closed":
                break
            if ln["kind"] == "claude":
                text = ln["text"]
        return text

    def close_scout(self, case_id, now):
        """A good scout turn ended: its closing text's first line outside a fence is the case's why, and it closes `looked`.
        Nothing happens on a closed case."""
        with self._locked():
            case = self.store.case(case_id)
            if case is None or case["closed"] is not None:
                return
            first = [line.strip() for line in prose(self._closing_text(case_id)).splitlines() if line.strip()][:1]
            self.store.update_case(case_id, verdict=json.dumps({"why": first, "by": SETTLED_BY}))
            self._close(self.store.case(case_id), "looked", now)

    def scout_failed(self, case_id, now, reason="failed"):
        """A scout with no turn going when the next day's look comes: it closes `failed`, with no push of its own. One
        still on closes REPLACED (AgentRunner._take_over)."""
        with self._locked():
            self._close(self.store.case(case_id), reason, now)

    def scout_last(self):
        """{"last_at", "last_line"} of the scout that closed last: its closing text's first line, or how it ended."""
        rows = [c for c in self.store.cases(kind="scout", limit=1000000) if c["closed"] is not None]
        if not rows:
            return {"last_at": None, "last_line": ""}
        last = max(rows, key=lambda c: c["closed"])
        return {"last_at": last["closed"], "last_line": self._scout_said(last)}

    def scout_summaries(self, n):
        """The closing texts of the last `n` scout turns that ended well, newest first."""
        looked = (c for c in self.store.cases(kind="scout", limit=1000000) if c["close_reason"] == "looked")
        return list(itertools.islice(filter(None, (self._closing_text(c["id"]) for c in looked)), n))

    def scout_brief(self, now):
        """What the scout's first message is made of, computed here so it says nothing the server wouldn't hold to:
        - `hosts`, `first_run` (no scout has ended well yet);
        - `may_file`, what the limits leave today (None with no cap set), `waiting`, `held_by` (`waiting`, `today`, or ""
          when it may file);
        - `listeners`: {host: seeded entries} for each host with no key `listeners:<host>`. A host with none left has
          nothing to report and isn't held, nor has a host with no list at all; a list that exists and can't be read
          says so;
        - `dismissed` (and `done: <words>`, a person's reason too), `current`, `closed_recent`, each {key, title, at,
          state, reason}, newest filed first, and `closed_older`, how many left out;
        - `summaries`, the last seven closing texts;
        - `changes`, every inventory change but a package's since the last good run, and `package_changes`, {host: n}."""
        counts, limits = self.suggestion_counts(now), self.config.scout
        rooms = [cap - n for cap, n in ((limits.max_new, counts["today"]), (limits.max_waiting, counts["waiting"]))
                 if cap is not None]
        room = min(rooms) if rooms else None    # None: no cap is set, so nothing limits today's filing
        held_by = "" if room is None or room > 0 else "waiting" if _full(limits.max_waiting, counts["waiting"]) \
            else "today"
        hosts = [host.name for host in self.hosts]
        listeners = {}
        for host in hosts:
            if self.store.suggestion_by_key(idea_key("listeners:" + host)) is None:
                entries = self.seeded_entries(host)
                if entries is None or entries:
                    listeners[host] = ["(the list could not be read)"] if entries is None else entries
        ideas = {"dismissed": [], "current": [], "closed_recent": []}
        older = 0
        for case in self.store.suggestions():
            word, _, words = (case["close_reason"] or "").partition(": ")
            kept = "current" if case["closed"] is None else "dismissed" if _turned_down(case) else "closed_recent"
            if kept == "closed_recent" and case["closed"] < now - IDEA_RECENT_S:
                older += 1
                continue
            state = word or ("security" if case["kind"] == "security" else case["idea"])
            ideas[kept].append({"key": case["ident"][len(IDEA_PREFIX):], "title": case["title"], "state": state,
                                "at": case["closed"] or case["opened"], "reason": words})
        last = next((c for c in self.store.cases(kind="scout", limit=1000000) if c["close_reason"] == "looked"), None)
        since = last["opened"] if last else now - SCOUT_FIRST_WINDOW_S
        changes = self.store.inventory_changes(None, since, hosts=hosts)
        packages = collections.Counter(c["host"] for c in changes if c["kind"] == "package")
        return {"hosts": hosts, "may_file": None if room is None else max(room, 0), "waiting": counts["waiting"],
                "held_by": held_by, "first_run": last is None, "listeners": listeners, **ideas,
                "closed_older": older, "summaries": self.scout_summaries(7),
                "changes": [c for c in changes if c["kind"] != "package"], "package_changes": dict(packages)}

    def suggestion_counts(self, now):
        """{"waiting": open and untouched, "today": filed this local day, however they ended, "tasks": kept for later}.
        A --security filing is none of these, and one that waits under Needs you (_yours) is neither waiting nor a task:
        it is counted where its row stands."""
        midnight = datetime.datetime.combine(self._day(now), datetime.time(0), tzinfo=self.zone).timestamp()
        rows = [c for c in self.store.suggestions(since=midnight) if c["kind"] == "suggestion"]
        return {"waiting": sum(self._idea_waiting(c) for c in rows),
                "today": sum(c["opened"] >= midnight for c in rows),
                "tasks": sum(c["closed"] is None and c["idea"] == "task" and not self._yours(c) for c in rows)}

    def _idea_waiting(self, case):
        """A suggestion still as it was filed: open and untouched, so what every count of waiting suggestions takes,
        `max_waiting` too. A security filing isn't, nor one that counts a problem that comes back (_yours)."""
        return case["kind"] == "suggestion" and case["closed"] is None and case["idea"] == "new" and not self._yours(case)

    def _filing(self, scout_case, key, title, body, hosts, again, now):
        """The fields a filing shares, once what it says is checked and the key's memory allows it. SuggestRefused
        otherwise. A closed key takes `again`, whose line goes on top of the body. Under the lock."""
        scout = self.store.case(scout_case) if isinstance(scout_case, int) else None
        if not scout_turn_on(scout):
            raise SuggestRefused(400, "no_scout_turn", "only a running scout turn can file a suggestion")
        known = self.config.secrets()
        key = idea_key(key)
        if not IDEA_KEY.fullmatch(key):
            raise SuggestRefused(400, "bad_key", "a key starts with a letter or digit, then has letters, digits, `:`, "
                                                 "`.`, `_` or `-`, at most 81 in all")
        title = scrub.redact(one_line(clean_text(title or "")), known)    # a lone surrogate can't be stored
        if not title:    # no length cap: a push cuts a long one, and the route's body limit bounds it
            raise SuggestRefused(400, "bad_title", "a suggestion needs a title")
        text = scrub.redact(clean_text(body or ""), known).strip()
        if not text:
            raise SuggestRefused(400, "bad_body", "a suggestion needs a body")
        again = scrub.redact(one_line(clean_text(again or "")), known)
        if again:
            text = "Again: %s\n\n%s" % (again, text)
        names = []
        for word in hosts:
            host = find_host(self.hosts, str(word))
            if host is None:
                raise SuggestRefused(400, "bad_host", "unknown host %r: name one of %s"
                                     % (str(word)[:60], ", ".join(self._host_names())))
            if host.name not in names:
                names.append(host.name)
        last = self.store.suggestion_by_key(key)
        if last is not None and last["closed"] is None:
            raise SuggestRefused(409, "open", "%s is open already, as case %d: %s" % (key, last["id"], last["title"]))
        if last is not None and not again:
            day = datetime.datetime.fromtimestamp(last["closed"], self.zone).date().isoformat()
            raise SuggestRefused(409, "closed", '%s closed on %s (%s): file it again only with --again "what changed"'
                                 % (key, day, last["close_reason"]))
        return {"host": names[0] if names else self._home_host(), "title": title, "ident": IDEA_PREFIX + key,
                "evidence": text, "sender": str(scout_case), "card": ", ".join(names) if len(names) > 1 else None}

    def _file(self, filing, now, **fields):
        """A case from a checked filing, with a line on the scout's case that says so; returns its id."""
        cid = self.store.add_case(source="scout", opened=now, triage="off", **filing, **fields)
        self.store.add_line(cid, now, "opened", "from the scout, case %s" % filing["sender"])
        self.store.add_line(int(filing["sender"]), now, "opened case", "case %d: %s" % (cid, filing["title"]))
        return cid

    def suggest(self, scout_case, *, key, title, body, hosts=(), again="", security=False, now):
        """Files one suggestion for the live turn of `scout_case`; returns its id. It is decided from the start, so it
        never pushes, and waits for a tap. SuggestRefused says why not. `security` is open_scout_security."""
        if security:
            return self.open_scout_security(scout_case, key=key, title=title, body=body, hosts=hosts, again=again, now=now)
        with self._locked():
            filing = self._filing(scout_case, key, title, body, hosts, again, now)
            counts = self.suggestion_counts(now)
            if _full(self.config.scout.max_new, counts["today"]):
                raise SuggestRefused(429, "max_new", "%d filed today, the limit: keep the best" % counts["today"])
            if _full(self.config.scout.max_waiting, counts["waiting"]):
                raise SuggestRefused(429, "max_waiting", "%d are waiting, the limit: only --security files now, so keep "
                                                         "the best for when the list has room" % counts["waiting"])
            return self._file(filing, now, kind="suggestion", idea="new", decided="none", decided_at=now)

    def withdraw(self, scout_case, case_id, why, now):
        """The scout takes back a suggestion that is done, moot or replaced: it closes `withdrawn: <why>`, which the key's
        memory keeps as any close reason. Only for the live turn of `scout_case`, and only a suggestion as it was filed:
        waiting, with no tap, no word to Claude on it (a turn, once started, leaves `agent_state` set) and no repeat counted
        (_idea_waiting). SuggestRefused says why not."""
        with self._locked():
            if not scout_turn_on(self.store.case(scout_case) if isinstance(scout_case, int) else None):
                raise SuggestRefused(400, "no_scout_turn", "only a running scout turn can withdraw a suggestion")
            case = self.store.case(case_id)
            if case is None:
                raise SuggestRefused(404, "no_case", "no case %d" % case_id)
            why = _reason(why, self.config.secrets())
            if not why:
                raise SuggestRefused(400, "bad_why", "withdrawing needs its reason: what made it done, moot or replaced")
            if not self._idea_waiting(case) or case["agent_state"]:
                raise SuggestRefused(409, "not_waiting", "case %d is not a suggestion still waiting as it was filed: only "
                                                         "the user ends it" % case_id)
            self._close(case, WITHDRAWN + why, now)
            self.store.add_line(scout_case, now, "withdrew", "case %d (%s): %s" % (case_id, case["title"], why))

    def open_scout_security(self, scout_case, *, key, title, body, hosts=(), again="", now):
        """A security matter of the scout's: a security case under the key's memory, whatever the limits on suggestions.
        No count per run: the push window folds a flood of them into one summary push. It has no verdict and is due at
        once: the next tick pushes it, with the filing's first paragraph (_push)."""
        with self._locked():
            filing = self._filing(scout_case, key, title, body, hosts, again, now)
            return self._file(filing, now, kind="security", security=1, deadline=now)

    def _suggestion(self, case_id):
        """The open suggestion `case_id`. LookupError for no such case, ValueError for anything else."""
        case = self._case(case_id)
        if case["kind"] != "suggestion" or case["closed"] is not None:
            raise SuggestRefused(400, "not_a_suggestion", "case %d is not an open suggestion" % case_id)
        return case

    def accept(self, case_id, now, by=USER):
        """Accept, `by` a person or a Claude turn (turn_name): `idea` becomes `accepted`. True when it did; False on a
        repeat, which changes nothing, so the engine starts a turn only on True. An accepted idea whose turn failed (read
        from the case's agent state, nothing stored for it) takes the tap again: `agent_last` is cleared in the same step,
        so a second tap at once is a repeat. ValueError unless it is an open suggestion. The turn is the engine's."""
        with self._locked():
            case = self._suggestion(case_id)
            if case["idea"] == "accepted":
                if not _turn_failed(case):
                    return False
                self.store.update_case(case_id, agent_last="")
                self.store.add_line(case_id, now, "accepted", "accepted by %s again: the last turn failed" % by)
                return True
            self.store.update_case(case_id, idea="accepted")
            self.store.add_line(case_id, now, "accepted", "accepted by %s" % by)
            return True

    def make_task(self, case_id, now, by=USER):
        """Make it a task: it leaves the suggestions and stays until Accept or Dismiss, with no expiry. ValueError
        unless it is an open suggestion not accepted yet."""
        with self._locked():
            idea = self._suggestion(case_id)["idea"]
            if idea == "accepted":
                raise SuggestRefused(400, "accepted_already", "case %d is accepted already: Dismiss closes it" % case_id)
            if idea != "task":
                self.store.update_case(case_id, idea="task")
                self.store.add_line(case_id, now, "task", "kept as a task by %s" % by)

    def _age_suggestion(self, case, now):
        """A waiting suggestion expires, a task never does, and an accepted one is done once idle, unless it waits for the
        user (_yours). A turn at work holds both off: someone is on it."""
        if case["agent_state"] not in IDLE_STATES or self._yours(case):
            return
        if case["idea"] == "new" and now - (self.store.last_line_ts(case["id"]) or case["opened"]) >= IDEA_EXPIRE_S:
            self._close(case, "expired", now)
        elif case["idea"] == "accepted":
            self._close_if_idle(case, now, IDEA_DONE_IDLE)

    def _yours(self, case):
        """An open case that only the user's word ends, so it waits under Needs you (needs_you) and never closes by
        itself: accepted work that was cut off (_cut_off), and one that counts a problem that comes back (_count)."""
        return _cut_off(case) or bool(self.came_back(case))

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
        - `Security review: <host>` for each host with known baseline items not reviewed yet (meta `review:<host>`),
          leaving out a `triage = false` tool's.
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
                             if getattr(self.tools.get(t), "triage", True)
                             and self.store.meta_get("baseline:%s:%s" % (t, host)) is not None
                             and self.store.meta_get("review:%s:%s" % (t, host)) is None
                             and (t, host) not in reviewing)
                if due:
                    self._queue_look(host, "review", "Security review: %s" % host, "review:" + ",".join(due),
                                     self._review_evidence(host, [i for t in due for i in known[host][t]]), now)
                    queued += 1
        return bool(queued)

    def _queue_look(self, host, kind, title, ident, evidence, now):
        cid = self.store.add_case(host=host, source="look", kind=kind, title=title, ident=ident, evidence=evidence,
                                  opened=now, priority=P_LOOK, deadline=now + WAIT_S, triage="queued")
        self.store.add_line(cid, now, "opened", title)
        return cid

    def _seeded_list(self, host):
        """The entries of the host's repo list still marked `seeded …, not reviewed`. OSError for a list it can't read."""
        rel = "security/" + expected_list(host)
        path = overlay_file(self.config.tools_dirs, rel)    # the site's list wins, as it does in the tool's tar
        if path is None:
            raise FileNotFoundError(2, "no %s in any tools folder" % rel)
        return [ln.strip() for ln in path.read_text(errors="replace").splitlines()
                if ln.strip() and not ln.lstrip().startswith("#") and SEEDED.search(ln)]

    def seeded_entries(self, host):
        """The host's seeded entries. A host with no list at all has nothing to review: []. None is for a list that
        exists and can't be read."""
        try:
            return self._seeded_list(host)
        except FileNotFoundError:
            return []
        except OSError:
            return None

    def _review_evidence(self, host, items):
        """The first baselines of the reviewed tools on the host: their known items, by key. The host's seeded
        expected list is not here: the scout reviews it, through the `listeners:<host>` key (`seeded_entries`)."""
        lines = ["Known items on %s (its first baseline; nobody has reviewed them):" % host]
        lines += ["- %s %s: %s" % (i["tool"], i["key"], one_line(i["text"] or "")) for i in items]
        lines += ["", 'For each item, "item" is its key, copied exactly, without the tool name before it.']
        return cap_output("\n".join(lines), LOOK_EVIDENCE_MAX, self.config.secrets())

    def digest_parts(self, since, now):
        """What the digest adds (Notifier.maybe_digest's `extras`), for what happened since the last digest:
        - `look_first`: what the looks opened that still needs the user, `<host>: needs you: <title>`, then the hosts with no
          daily look, in one line, then one line for what the looks closed; the digest never cuts these (none had a push);
        - `look_lines`: the daily looks' own digest lines, `<host>: <line>`, in host order;
        - `inbox_lines`: `<title>: <why's first line>` per note answered since then, open or closed, one over
          INBOX_LINE_MAX cut and followed by `(case <id>)`;
        - `needs_claude`: open cases waiting for Claude Code;
        - `quiet`: {"capture": n, "hog": m} the triage model kept quiet;
        - `look_pending`: a daily look, review or due note is still queued or triaging;
        - `agent_tools_line`: on a local Monday, the agent tools no repo tool has folded in; else "";
        - `suggestion_lines`: the title of each idea filed since then, security ones too, oldest first; one a person has
          closed already (done, dismissed, expired) is left out: it no longer waits;
        - `suggestions_more`: how many wait beyond those;
        - `scout_line`: `_scout_line`;
        - `tasks_line`: on a local Monday, `Tasks: n waiting`; else "";
        - `host_lines`: `_host_lines`."""
        with self._lock:
            rows = {c["id"]: c for c in self.store.cases(since=since, limit=1000000)}
            for c in self.store.cases(open_only=True, limit=1000000):
                rows.setdefault(c["id"], c)
            order = {name: i for i, name in enumerate(self._host_names())}
            cases = sorted(rows.values(), key=lambda c: (order.get(c["host"], len(order)), c["opened"], c["id"]))
            # what the looks opened that still needs the user, then the hosts with no look (a digest with fewer looks reads as
            # a quiet morning), then one line for what they closed (it left Needs you; a day of many closes is still one
            # line); each look's own lines go apart, as only those may be cut. Each in host order
            look_first = ["%s: needs you: %s" % (c["host"], c["title"]) for c in cases
                          if _attention(c) and c["closed"] is None and c["opened"] >= since]
            # a look still open is named every day, however old: no newer one is queued while it waits
            missing = [c["host"] for c in cases if c["kind"] == "look" and c["ident"] == "daily"
                       and (c["closed"] is None or c["opened"] >= since)
                       and (c["close_reason"] or "") in ("", "triage gave up", "triage off")]
            if missing:
                look_first.append("No daily look in time at %s" % ", ".join(missing))
            closed = ["%s: %s" % (c["host"], c["title"]) for c in cases if _resolved_by_look(c) and c["closed"] >= since]
            if closed:
                names = "; ".join(closed)
                look_first.append("Closed by the daily look: %d (%s)" % (
                    len(closed), names if len(names) <= LINE_MAX else "see the page"))    # the names, if one line holds them
            look_lines = []
            for c in cases:
                if c["kind"] == "look" and c["ident"] == "daily" and (c["closed"] or 0) >= since:
                    look_lines += ["%s: %s" % (c["host"], line) for line in (_verdict_of(c) or {}).get("digest") or []]
            inbox = []
            for c in sorted(cases, key=lambda c: (c["decided_at"] or c["opened"], c["id"])):
                if c["kind"] != "note" or not any(ln["kind"] in ("verdict", "settled") and ln["ts"] >= since
                                                  for ln in self.store.lines(c["id"])):
                    continue
                why = (_verdict_of(c) or {}).get("why") or [""]
                line = "%s: %s" % (c["title"], why[0])
                if len(line) > INBOX_LINE_MAX:    # redacted before the cut, so no part of a secret survives it
                    plain = scrub.redact(one_line(strip_spans(clean_text(line))), self.config.secrets())
                    line = "%s (case %d)" % (cut_words(plain, INBOX_LINE_MAX), c["id"])
                inbox.append(line)
            counts = self.suggestion_counts(now)
            filed = [c for c in reversed(self.store.suggestions(since=since))
                     if c["opened"] >= since and c["closed"] is None]
            quiet = {"capture": 0, "hog": 0}
            for c in cases:
                if c["decided"] == "quiet" and c["kind"] in quiet and (c["decided_at"] or 0) >= since:
                    quiet[c["kind"]] += 1
            return {"look_first": look_first, "look_lines": look_lines, "inbox_lines": inbox,
                    "needs_claude": sum(1 for c in cases
                                        if c["closed"] is None and _claude_label(c) == "for Claude Code"),
                    "quiet": quiet, "agent_tools_line": self._agent_tools_line(now),
                    "suggestion_lines": [c["title"] for c in filed],
                    "suggestions_more": counts["waiting"] - sum(self._idea_waiting(c) for c in filed),
                    "scout_line": self._scout_line(cases, since, counts["waiting"]),
                    "tasks_line": self._tasks_line(counts["tasks"], now), "host_lines": self._host_lines(since),
                    "look_pending": any(c["closed"] is None and c["triage"] in IN_QUEUE
                                        and _waits_for_triage(c) and c["kind"] != "review" for c in cases)}

    def _scout_said(self, case):
        """What `case`, a scout, comes to in a few words: its closing text's first line, or how it stands."""
        if case["close_reason"] == "looked":
            return ((_verdict_of(case) or {}).get("why") or ["looked"])[0]
        if case["closed"] is None and look_on(case):
            return "waiting for the usage limit" if case["agent_state"] == "limited" else "still running"
        # closing `failed` adds nothing to the words the turn's end left on the case; a later turn's `started` is no reason
        reason = case["close_reason"] if case["close_reason"] != "failed" else ""
        # a reply is no reason: not one after the close, nor one before it (its first word is a `you` line)
        end = ("closed", "you") if case["agent_reply"] else ("closed",)
        lines = itertools.takewhile(lambda ln: ln["kind"] not in end, self.store.lines(case["id"]))
        words = reason or next((ln["text"] for ln in reversed(list(lines))
                                if ln["kind"] == "agent" and ln["text"] != "started"
                                and not ln["text"].startswith(KEPT_WORDS)), "")    # that line comes after the reason
        dismissed = (case["close_reason"] or "").startswith("dismissed")    # a person's, whatever the last turn did
        if (case["agent_last"] == "stopped" and not case["agent_reply"]) or dismissed:    # a look's Stop, the next day's look, or a Dismiss: its words say which
            return words or "stopped"
        return "failed: " + words if words else "failed"

    def _scout_line(self, cases, since, waiting):
        """`Scout: <what it said>`, of the newest scout opened since the last digest. One still on from before that
        counts: while it is, no other opens. So does one that closed `looked` since, though it opened before. With the list
        full it says so first, whether or not there was a look, then how many of its suggestions it withdrew since."""
        scouts = [c for c in cases if c["kind"] == "scout" and (c["opened"] >= since or (c["closed"] is None and look_on(c)) or (
            c["close_reason"] == "looked" and c["closed"] >= since))]
        said = [self._scout_said(max(scouts, key=lambda c: (c["opened"], c["id"])))] if scouts else []
        gone = sum((c["close_reason"] or "").startswith(WITHDRAWN) for c in cases)    # closed ones are since then
        if gone:
            said.insert(0, "withdrew %d suggestion%s" % (gone, "" if gone == 1 else "s"))
        if _full(self.config.scout.max_waiting, waiting):
            said.insert(0, "it has stopped filing: %d are waiting" % waiting)
        return "Scout: " + "; ".join(said) if said else ""

    def _tasks_line(self, tasks, now):
        if not tasks or datetime.datetime.fromtimestamp(now, self.zone).weekday() != 0:
            return ""
        return "Tasks: %d waiting" % tasks

    def _host_lines(self, since):
        """`<host>: <kind> <name>` for what is new on the fleet since the last digest, at most HOST_LINES_MAX and then
        `… n more`: a unit, a container, a binary flagged `service` (what is `throwaway` is no change). A service has a row of each kind under one name
        when its unit file is new too, and that is one thing: its unit says it."""
        new = [c for c in self.store.inventory_changes(None, since, kinds=("unit", "container", "binary"),
                                                       hosts=self._host_names()) if c["change"] == "new"]
        units = {(c["host"], c["name"]) for c in new if c["kind"] == "unit"}

        def kept(c):
            return c["kind"] != "binary" or "service" in c["flags"].split() and (c["host"], c["name"]) not in units

        lines = ["%s: %s %s" % (c["host"], c["kind"], c["name"]) for c in new if kept(c)]
        over = len(lines) - HOST_LINES_MAX
        return lines[:HOST_LINES_MAX] + (["… %d more" % over] if over > 0 else [])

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
            detail = scrub.cut(output, EXCERPT_MAX, self.config.secrets()) if output else None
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
        joined = [ln["text"] for ln in self.store.lines(case["id"]) if ln["kind"] == "joined"]
        if case.get("push_id") is not None and joined:    # one more push on a group's case: what it is for leads
            lines.insert(0, "%s since the last push" % joined[-1])
        v = _as_dict(verdict)
        same = self.store.case(v["repeats"]) if v and v.get("repeats") else None    # the case that counts it (_count)
        if same is not None and self.came_back(same):
            lines.append("%s: %s" % (one_line(self._name(same)), self.came_back(same)))
        why_at = None
        if v and v.get("why"):
            lines.append(scrub.push_why(v["why"], self.config.secrets()))
            why_at = len(lines) - 1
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
            first = _first_sentence(lines[why_at]) if case["kind"] == "capture" and why_at is not None else ""
            if first:    # titled by what the verdict says, and the body keeps the whole why, since a phone cuts a title
                lines.append("Matched: %s" % text)    # short; the log pattern that matched goes under it
                text = first
            event = self.store.event(case["event_id"]) if case.get("event_id") is not None else None
            lines.append(_first_paragraph(case["evidence"]) if case["source"] == "scout" else
                         (event or {}).get("body") or "")
        more = self.reports_joined(case)    # the body above is the first report's, and the why may be about another
        if more:
            lines.append("and %d more report%s, on the case" % (more, "" if more == 1 else "s"))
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
        body = "\n".join(x for x in lines if x) or OPEN_CASE
        over = len(body.encode()) - BODY_MAX
        if over > 0 and why_at is not None:    # the why carries the advice: it gives way, marked, for the lines after it
            lines[why_at] = cut_marked(lines[why_at], max(0, len(lines[why_at].encode()) - over))
            body = "\n".join(x for x in lines if x) or OPEN_CASE
        try:
            pid = self.notifier.queue(kind, "%s: %s" % (case["host"], text), body, PRIORITY[kind],
                                      click=page + "#case/%d" % (same or case)["id"] if page else None,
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

    def fix_of(self, case, verdict):
        """(tool, host, args, source) the case's fix button runs, or None: the card's own action for the finding comes
        first (source `card`; planted text cannot steer it; one that only reads, a Log button, is no fix), then the triage
        model's checked fix (source `model`).
        What the case's stored state says, whatever the site's list says today: `offered` asks that."""
        for a in _json_of(case.get("actions"), []):
            if isinstance(a, dict) and isinstance(a.get("tool"), str) and a["tool"].strip() and not only_reads(
                    find_tool(self.tools, a["tool"])):
                return a["tool"].strip(), a.get("host") or case["host"], dict(a.get("args") or {}), "card"
        v = _as_dict(verdict)
        fx = v.get("fix") if v else None
        if isinstance(fx, dict) and isinstance(fx.get("tool"), str) and fx["tool"].strip():
            return fx["tool"].strip(), fx.get("host") or case["host"], dict(fx.get("args") or {}), "model"
        return None

    def offered(self, tool, host, args):
        """Whether a fix may be shown or sent as a button now: not a `person_only` tool (no automatic path starts it)
        or a `page_only` one (only the page does), never a case's fix or a push's button (docs/design.md, "Tools only a
        person starts" and "Tools only the page starts"), and not a restart triage.refused_restart names, asked now and
        stored nowhere (docs/design.md, "Units whose restart is no fix"). Whether one runs is run_now's door."""
        found = find_tool(self.tools, tool)
        if found is not None and (found.person_only or found.page_only):
            return False
        return refused_restart(self.tools, tool, host, args) is None

    def _shown(self, code):
        """The stored code (a row, or None) as it may be shown now: None while `offered` says no."""
        if code is None or not self.offered(code["tool"], code["host"], _json_of(code["args"], {})):
            return None
        return code

    @staticmethod
    def _same_fix(code, fix):
        """The stored code runs `fix` (tool, host, args, source): the same tool, host and canonical arguments. The
        source doesn't count: a model's fix that the card now gives as its own button is still the same fix, and its
        code keeps working (it keeps its source, so it still earns no safe-list offer)."""
        return fix is not None and (_fix_key(code["tool"], code["host"], _json_of(code["args"], {}))
                                    == _fix_key(*fix[:3]))

    def _ensure_fix(self, case, verdict, now):
        """The case's valid fix code ({"code", "label"}), issued now when it has a fix and none is valid; None when
        it has no fix or is closed. A code runs exactly that one fix, once, until the case closes (a capture's settling
        aside: _close), its card's button changes (refresh_actions) or FIX_TTL_S. The code keeps where the fix came from and, for a card's button on a
        finding's case, which finding it fixes. A code the site's list hides (`_shown`) is still the case's one code:
        while it is hidden the case has no fix to send and gets no other."""
        if case.get("closed") is not None:
            return None
        have = self.store.case_fix_code(case["id"], now)
        if have is not None:    # one code a case: while the list refuses it, the case has no fix to send
            return {"code": have["code"], "label": have["label"]} if self._shown(have) else None
        fix = self.fix_of(case, verdict)
        if fix is None or not self.offered(*fix[:3]):
            return None
        tool, host, args, source = fix
        args = {str(k): v if isinstance(v, (str, int, float, bool)) or v is None else str(v) for k, v in args.items()}
        label = fix_label(self.tools.get(tool), tool, args, known=self.config.secrets())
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
        whose code was used gets a new one only when the card's first button changed. A code the list hides is kept
        as it is, whatever the card shows."""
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
                # a code the list hides stays as made, never voided for the list (a typo hides every restart): it shows
                # again once the list allows it, and until then the case offers Resolve only
                if not self._shown(have) or self._same_fix(have, want):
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
        self._suffix(case, decision, now)
        if case["kind"] == "note" and not verdict and case["triage"] in ("off", "gave-up"):
            self._needs_claude(case["id"], now)    # no triage will settle it
        case = self.store.case(case["id"])
        if decision == "none":
            self._close(case, "nothing to push: the finding cleared", now)
        else:
            self._settle(case, now)
            self._ensure_fix(self.store.case(case["id"]), verdict, now)    # the case page offers it too
        return True

    def _suffix(self, case, decision, now):
        """The event's note says what became of its push. A quiet one keeps the plain title: the suffix that names
        the model is added where the text is shown (Engine.status). One of a capture the user knows of (alerts_of) goes: the
        alert's own note stands."""
        if case["source"] == "event" and decision in SUFFIX and case.get("finding_id") is not None:
            f = self.store.finding(case["finding_id"])
            if f is not None and f["closed"] is None and decision == "quiet" and self.alerts_of(case):
                self.store.close_finding(f["id"], now)
            elif f is not None and f["closed"] is None:
                self.store.update_finding(f["id"], text=case["title"] + SUFFIX[decision])

    def _settle(self, case, now):
        """Closes what is done: a capture with its decision and its verdict (or with none coming: triage off or
        given up), and a hog the triage model kept quiet (its finding goes from the page: hog_quiet). Never one that is the user's to
        end (_yours): a capture can count a repeat before its own triage ends."""
        if case["closed"] is not None or case["decided"] is None or self._yours(case):
            return
        if case["kind"] == "capture" and (case["verdict"] or case["triage"] not in ("queued", "running", "retry")):
            self._close(case, "settled" if case["verdict"] else "no verdict coming", now, keep_fix=True)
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
        if case["kind"] in NO_VERDICT_KINDS or case["source"] == "scout":    # a scout's security case is a filed note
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
        An idle ask or scout with no new line for ASK_IDLE_CLOSE_S and no open prompt closes; suggestions age.
        A fix nobody tapped in its code's time gets a new code while its case is open: the page keeps the button, and the
        old push's stays dead."""
        with self._locked():
            self._judge_auto_fixes(now)
            for case in self.store.cases_whose_fix_ran_out(now):
                try:
                    self._ensure_fix(case, _verdict_of(case), now)
                except Exception as e:    # a fix that can't be offered never stops a case from being decided
                    self._log("the fix of case %d" % case["id"], e)
            for case in reversed(self.store.cases(open_only=True, limit=1000000)):    # the oldest pushes first
                if case["kind"] in ("ask", "scout") and case["agent_state"] == "idle":
                    self._close_if_idle(case, now)
                elif case["kind"] == "suggestion":
                    self._age_suggestion(case, now)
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

    def _close_if_idle(self, case, now, reason="idle for 7 days"):
        last = self.store.last_line_ts(case["id"]) or case["opened"]
        if now - last > ASK_IDLE_CLOSE_S and not self.store.open_prompts(case["id"]):
            self._close(case, reason, now)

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
            if v and dropped:    # a review and a look take no fix
                kind = {"review": "suggestions", "look": "attention"}.get(case["kind"], "fix dropped")
                self.store.add_line(case_id, now, kind, dropped.removeprefix(kind + ": "))    # clients add the kind
            case = self.store.case(case_id)
            if case["closed"] is not None:
                return
            if v and case["kind"] == "capture" and v.get("repeats") is not None:
                self._count(case, v, now)    # before the push, which says the count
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
                    self._suffix(case, "quiet", now)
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
        a daily look closes the items its check found gone (_look_resolved), opens its attention cases and closes with
        its digest lines; a review keeps its suggestions, stays open for the user and marks the host reviewed. An
        attention item opens no case when it names an open case on its host as its `case`, or as its `finding` one of
        the host's open findings whose own case that is (our link, not the model's word; the named case is tried first,
        then the finding's own) or one the page lists with a fix button (Engine.fixable), which is already the user's to
        tap; nor when its title matches an open item a look raised. None pushes: they go into the digest, and a tool's own
        security finding pushes by itself."""
        kind, cid = case["kind"], case["id"]
        if kind == "note":
            if v.get("settled") is True:
                self._close(case, "settled by " + MODEL, now)
            else:
                self._needs_claude(cid, now)
        elif kind == "look" and case["ident"] == "daily":
            self._look_resolved(case, v.get("resolved") or [], now)    # first: one it also raises opens again, as new
            attention = [a for a in v.get("attention") or [] if isinstance(a, dict)]
            open_here = {c["id"]: c for c in self.store.cases(open_only=True, limit=1000000)
                         if c["host"] == case["host"] and c["id"] != cid}
            already = {_same_title(c["title"]) for c in open_here.values() if _attention(c)}
            on_host = {f["id"]: f for f in self.store.open_findings() if f["host"] == case["host"]}
            fixable = self.fixable(case["host"], now) if self.fixable is not None else {}
            for n, a in enumerate(attention):
                title = a.get("title") or case["title"]
                # the open case the model says the item is about (R39), then the one a finding it names has (our link)
                named = open_here.get(a.get("case")) or open_here.get((on_host.get(a.get("finding")) or {}).get("case_id"))
                if named is not None:
                    # the look's line names the case by its own title, so a wrong id reads as one. The case itself gets no
                    # line: a line a day would stop an open ask or idea going idle
                    self.store.add_line(cid, now, "attention", "still open as case %d (%s): %s" % (
                        named["id"], one_line(named["title"] or ""), title))
                    continue
                # about a finding the page lists with a fix button: the user has it with its tap, and a case beside it was a
                # second answer to one question that could disagree with the first (by 2026-11-26 the looks had 11 reboot
                # cases open beside 6 hosts' "reboot pending" findings, one saying its host had no fix tool beside that
                # host's Reboot button). The line names the finding by its own text, so a wrong number shows as one
                found = fixable.get(a.get("finding"))
                if found is not None:
                    self.store.add_line(cid, now, "attention", "still shown as finding %d (%s): %s" % (
                        found["id"], one_line(found["text"] or ""), title))
                    continue
                if _same_title(title) in already:
                    self.store.add_line(cid, now, "attention", "still open: %s" % title)
                    continue
                self._open_item(case, title, "attention:%d:%d" % (cid, n), a.get("why") or [], now)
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

    def _look_resolved(self, look, items, now):
        """A daily look's `resolved` items ({"id", "why"}, triage._resolved): an open item a look raised on the look's
        host closes `resolved by the daily look: <why>` where the user's Resolve would close it (resolve_refused), except
        three kinds. One that counts a problem that comes back waits for the user's word (_yours). One with
        a turn at work closes by it too, which stops the turn; and one holding the user's words for Claude Code, which
        a close would lose. Each of them, closed or not, gets a line on the look's case; ids that are no such item share one
        line, since the model may name any number of them. Nothing pushes. A wrong close can come back: the next look may
        raise the item again, as a new case."""
        mine = {c["id"] for c in self.store.cases(open_only=True, limit=1000000)
                if _attention(c) and c["host"] == look["host"]}
        others = ["case %d" % item["id"] for item in items if item["id"] not in mine]
        for item in [i for i in items if i["id"] in mine]:
            cid = item["id"]
            case = self.store.case(cid)    # read now: an id named twice has closed by then
            if case["agent_state"] not in IDLE_STATES:
                refused = "a turn is at work on it"
            elif case["agent_held"]:
                refused = "it holds your words for Claude Code"
            elif self.came_back(case):
                refused = "it counts a problem that comes back: it closes by your own word"
            else:
                refused = self.resolve_refused(case)
            if refused:
                self.store.add_line(look["id"], now, "attention", "not resolved: case %d: %s" % (cid, refused))
                continue
            why = _reason(item["why"], self.config.secrets())
            self.store.add_line(cid, now, "resolved", "by the daily look, case %d: %s" % (look["id"], why))
            self._close(case, "%s: %s" % (RESOLVED_BY_LOOK, why), now)
            self.store.add_line(look["id"], now, "attention", "resolved case %d: %s" % (cid, case["title"]))
        if others:
            named = ", ".join(others[:3]) + (", … (%d in all)" % len(others) if len(others) > 3 else "")
            self.store.add_line(look["id"], now, "attention",
                                "not resolved: %s: not an open item a daily look raised on %s" % (named, look["host"]))

    def _open_item(self, look, title, ident, why, now):
        """The case of an attention item of `look`. It gets no triage of its own: the look's why is its verdict, and it is
        decided at once."""
        v = {"why": list(why)}
        cid = self.store.add_case(
            host=look["host"], source="look", kind="look", title=title, ident=ident,
            evidence="from case %d (%s)" % (look["id"], look["title"]), opened=now,
            priority=P_LOOK, deadline=now, triage="done", verdict=json.dumps(v))
        self.store.add_line(cid, now, "opened", "from case %d: %s" % (look["id"], look["title"]))
        if v["why"]:
            self.store.add_line(cid, now, "verdict", "\n".join(v["why"]))
        self.store.add_line(look["id"], now, "opened case", "case %d: %s" % (cid, title))
        self._apply(self.store.case(cid), v, now)

    def _needs_claude(self, case_id, now):
        case = self.store.case(case_id)
        if case is not None and not case["needs_claude"]:
            self.store.update_case(case_id, needs_claude=1)
            self.store.add_line(case_id, now, "needs Claude Code",
                                "it waits for you or Claude Code" if case["security"] else    # never the model's to settle
                                MODEL + " could not settle it: it waits for Claude Code")

    # -- closing --------------------------------------------------------------------------------------

    def _close(self, case, reason, now, keep_fix=False):
        """`keep_fix`: its push's Fix button works on for the code's own time (FIX_TTL_S). A capture settles as it pushes,
        so its button was dead when it reached the phone."""
        if case["closed"] is not None:
            return
        if case["triage"] in ("queued", "retry"):
            self.store.update_case(case["id"], triage="off")
            self.store.add_line(case["id"], now, "triage", "closed before triage")
        self.store.update_case(case["id"], closed=now, close_reason=reason)
        self.store.add_line(case["id"], now, "closed", reason)
        if not keep_fix:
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
            why = [line.strip() for line in (prose(body) or body).splitlines() if line.strip()][:3]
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
            for other in self.store.safe_cases(finding_id):    # an auto-fix's case about it
                if other["decided"] is not None:
                    # a failure still unpushed stays: the auto-fix failed whatever became of the finding, so it
                    # pushes (and settles, see _settle)
                    self._close(self.store.case(other["id"]), "its tool is off: %s" % off if off else "resolved", now)
            case, _ = self._case_of_finding(finding_id)
            if case is None or self.came_back(case):    # a capture open again for its count outlives its event's note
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
        tick). Only a tap ends it: Dismiss, or Expected where the item, or a member of its group, is still known."""
        if case["decided"] is None:
            v = _verdict_of(case)
            self._apply(case, v, now, no_verdict=None if v else self._no_verdict_reason(case))
        self.store.add_line(case["id"], now, "off", "its tool is off (%s): nobody has reviewed this, so it stays open "
                                                    "until you do" % off)

    def group_changed(self, case_id, finding, lines, fresh, told, now):
        """A group's run, on its open case: the title and evidence follow the count. `lines` are every member's (key, words),
        `fresh` the keys no item held before this run, and `told` says this run gave them their items: until then they
        wait on the debounce, off the list, for the run that passes it to tell them.
        `listed` is what this case has told, by key, for good: new words for a member don't move it, and neither does a tool
        going off, which forgets the items (_close_departed) while the case stays open. A fresh member it doesn't hold is
        what joined: a `joined` line, and a case that has decided goes through its decision once more, so a run that brings
        a new member is one more push. A failed queue leaves it undecided, for the next tick. An undecided case does nothing
        more: its one push carries the count. No list yet is the run that opened the case, since every build that prints `group` writes the list: nothing joined it."""
        with self._locked():
            case = self.store.case(case_id)
            if case is None or case["closed"] is not None:
                return
            head = "%s %s: %s" % (finding["level"], case["card"] or finding["tool"], finding["text"])
            listed = set(_json_of(case["listed"], []))
            joined = [t for k, t in lines if told and k in fresh and k not in listed] if case["listed"] else []
            self.store.update_case(case_id, title=finding["text"],
                                   evidence=scrub.cut("\n".join([head, *(t for _, t in lines)]), EXCERPT_MAX,
                                                      self.config.secrets()),
                                   listed=json.dumps(sorted(listed | {k for k, _ in lines if told or k not in fresh})))
            if not joined:
                return
            self.store.add_line(case_id, now, "joined", "%d more" % len(joined), detail="\n".join(joined))
            if case["decided"] is not None:
                self.store.update_case(case_id, decided=None, decided_at=None)
                self._apply(self.store.case(case_id), _verdict_of(case), now)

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
        had not pushed yet, or its alerts still wait to go out)."""
        with self._locked():
            case = self.store.case(case_id)
            if case is None:
                return
            self.store.add_line(case_id, now, "expected", "marked expected")
            self.store.cancel_case_pushes(case_id, PUSH_KIND.get(case["kind"], case["kind"]))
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

    def dismiss(self, case_id, now, reason="", by=USER):
        """True when it closed the case, False when it had closed already (the reason is not kept: how it closed
        stands). Dismiss: an open case that is not a finding's closes (`dismissed`, or `dismissed: <reason>`), with no push;
        an accepted suggestion closes `done`, or `done: <reason>`, since it was wanted. Two kinds of finding's case
        close the same way: one whose finding is an open note (tool_note), which stays linked to the note and so sets
        it aside until it goes (note_dismissed), and a person's own look or a detector's case at a warn or a fail
        (own_look, _let_go), and the finding stays on its card. ValueError for any other finding's case (it closes
        when its finding clears) and for a security case not decided yet (it pushes first): a tap can never silence a
        rule fail or a security push. The reason is redacted before the cut, so no part of a secret survives it. `by`: whose
        tap it is, which the line says, and the close reason too when it is a Claude turn's (turn_name).
        A capture that has closed (it settles by itself once triage has decided) while its event note is still on the
        page takes Dismiss for the note: a `dismissed` line, True, and Engine.dismiss_case closes the note; how the case
        closed stands."""
        why = _reason(reason, self.config.secrets())
        with self._locked():
            case = self._case(case_id)
            refused = self.dismiss_refused(case)
            if refused:
                raise ValueError(refused)
            if case["closed"] is not None and self.event_note(case) is not None:
                self.store.add_line(case_id, now, "dismissed", "its note dismissed by " + by + (": " + why if why else ""))
                self.store.expire_fix_codes(case_id, now)    # not a problem: nothing left to fix (_close, `keep_fix`)
                return True
            if case["closed"] is not None:
                return False
            own = self.own_look(case)
            self.store.add_line(case_id, now, "dismissed", "dismissed by " + by + (": " + why if why else ""))
            if case["decided"] is None:
                self.store.update_case(case_id, decided="none", decided_at=now)
            word = "done" if case["idea"] == "accepted" else "dismissed"    # the reason is the key's memory either way
            self._close(self.store.case(case_id), _closing(word, by, why), now)
            self._let_go(own)
            return True

    def dismiss_refused(self, case):
        """Why `dismiss` refuses this case, or None when it takes it (or answers that it had closed already): the one
        rule, so Engine.dismiss_cases can check every case of a list before it closes any. A tap's `finding` case or a
        detector's that has closed answers that it had, however it closed: neither ever pushes, and own_look reads open
        cases only."""
        note = self.tool_note(case) is not None
        if case["closed"] is not None and (case["source"] != "finding" or case["kind"] in OWN_KINDS
                                           or self.event_note(case) is not None or note):
            return None
        own = self.own_look(case) is not None
        return _dismiss_refused(case, self._off_orphan(case), self.zone, note=note, own=own)

    def own_look(self, case):
        """The open warn or fail that a case of the user's to close is about, else None: a person's own look (a `finding`
        case, which only a tap opens: Engine.finding_case) or a detector's case, still open and linked to its open finding,
        which is not a note (a note's case is tool_note's). Dismiss and Resolve's word close it (_dismiss_refused's
        `own`): neither kind ever pushes, so that hides nothing, since the finding stays on its card, counted, and the
        rule or security case it would open still opens and pushes (Engine._observe, open_for_finding). The one rule for
        the case page, `hk`, the TUI and the API."""
        if (case["closed"] is not None or case["source"] != "finding" or case["kind"] not in OWN_KINDS
                or case.get("finding_id") is None):
            return None
        f = self.store.finding(case["finding_id"])
        if f is None or f["closed"] is not None or f["case_id"] != case["id"] or f["level"] == "note":
            return None
        return f

    def _let_go(self, own):
        """A person's own look has closed (Dismiss, Resolve): its finding lets go of it, so a later Look into it opens a
        new case, and a note the finding turns into is never read as dismissed (note_dismissed reads a note's link). A
        detector's finding keeps the link, by which Engine._observe knows not to open a case again for the same warn (it
        lets go when the level changes). The closed case keeps its timeline and conversation under Closed. Nothing for
        None (not an own look)."""
        if own is not None and own["kind"] != "detector":
            self.store.set_finding_case(own["id"], None)

    def check_of(self, case):
        """The check behind the case, which Resolve runs: (tool, finding) when the case's finding is open and its tool
        can run it now (installed, working, on, scheduled and changing nothing, on the finding's host) and what that tool
        finds can be fixed (not `events`, such as a login, which happened); else None."""
        if case["closed"] is not None or case.get("finding_id") is None:
            return None
        f = self.store.finding(case["finding_id"])
        if f is None or f["closed"] is not None:
            return None
        tool = self.tools.get(f["tool"])
        if tool is None or tool.error or tool.off or tool.events or tool.every is None or tool.changes:
            return None
        if tool.hosts != "any" and f["host"] not in tool.hosts:
            return None
        return tool, f

    def resolve_refused(self, case):
        """Why Resolve is refused for this case, or None when it takes it. With a check (check_of) it runs the check.
        Without one the user's word closes the case wherever Dismiss may close it (_dismiss_refused: not a finding's
        case, which closes when its finding clears, but a person's own look or a detector's case at a warn or a fail
        (own_look), whose close hides nothing; not a tool's note's, which Dismiss closes but whose note goes on; and not a
        security case before it has pushed), so a fixed matter reads `resolved by the user` and not `dismissed`. A tool, a scout and a
        suggestion have their own words to end, and a daily look is triage's read of a host, not a problem."""
        if case["closed"] is not None:
            return "the case is closed"
        if case["kind"] in NO_RESOLVE:
            return NO_RESOLVE[case["kind"]]
        if case["kind"] == "look" and case["ident"] == "daily":
            return "a daily look is triage's read of the host: it closes by itself"
        if self.check_of(case) is not None:
            return None
        refused = _dismiss_refused(case, self._off_orphan(case), self.zone, "resolved",
                                   own=self.own_look(case) is not None)
        if refused is None:
            return None
        if case["source"] != "finding":
            return refused
        f = self.store.finding(case["finding_id"]) if case.get("finding_id") is not None else None
        tool = self.tools.get(f["tool"]) if f is not None else None
        if tool is not None and tool.events and f["closed"] is None:
            return "%s reports what happened, which no fix clears: it closes when the finding clears%s" % (
                tool.name, ", or tap Expected" if self.expectable_items(case) else "")
        return "a %s case closes when its finding clears, and the finding can't be checked again now" % case["kind"]

    def resolve(self, case_id, now, reason="", by=USER):
        """Resolve by a word, the user's or a Claude turn's (`by`, turn_name), for a case Resolve takes with no check, a
        person's own look its check left open, or a case whose check could not look at its finding's key
        (Engine.resolve_case decides which, under its lock): a `resolved` line, and the case closes `resolved by <by>` (or
        `...: <reason>`), never `dismissed`, with no push; an own look lets go of its finding (_let_go).
        True when it closed, False when it had closed already. ValueError, with resolve_refused's reason, for a case
        that takes no Resolve."""
        why = _reason(reason, self.config.secrets())
        with self._locked():
            case = self._case(case_id)
            if case["closed"] is not None:
                return False
            refused = self.resolve_refused(case)
            if refused:
                raise ValueError(refused)
            own = self.own_look(case)
            self.store.add_line(case_id, now, "resolved", "by " + by + (": " + why if why else ""))
            if case["decided"] is None:
                self.store.update_case(case_id, decided="none", decided_at=now)
            self._close(self.store.case(case_id), RESOLVED_BY + by + (": " + why if why else ""), now)
            self._let_go(own)
            return True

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
            line = '%s: "%s" (%s)' % (TEACH_LINE[which], taught_words(case, self.config.secrets()), day)
            text = scrub.redact(_add_line(self.store.host_note(case["host"]), line), self.config.secrets())
            if len(text.encode()) > HOST_NOTES_MAX:
                raise ValueError("the notes for %s are at their limit of %d bytes: shorten them on the page first"
                                 % (case["host"], HOST_NOTES_MAX))
            self.store.set_host_note(case["host"], text, now)
            self.store.add_line(case_id, now, "taught", line)
            return line

    def set_notes(self, host, text, now, read=None):
        """The user's own edit of a host's notes (the host is a configured name), replaced whole; gives the notes as they
        are stored, as the door shows them (_store_notes). `read` lists the text the client read, and each it sent since
        that may be stored (its save got no answer): NotesStale unless the notes read as one of them, each as the door
        shows it, so no save drops what its writer never saw. A save with no `read` is taken as it is. TooLong over the
        limit."""
        with self._locked():
            if read is not None:
                known = self.config.secrets()
                if scrub.redact(self.store.host_note(host), known) not in [scrub.redact(r, known) for r in read]:
                    raise NotesStale(NOTES_STALE)
            return self._store_notes(host, str(text), now)

    def append_notes(self, host, text, now):
        """`text` added as a new line at the end of a host's notes (`hk notes HOST --append`); gives the notes as they are
        stored (_store_notes). TooLong over the limit."""
        with self._locked():
            return self._store_notes(host, _add_line(self.store.host_note(host), str(text)), now)

    def _store_notes(self, host, text, now):
        """Stores a host's notes as the door shows them, and gives them: what is read is what is stored, so a text that
        was read and edited can be saved as it is. A secret typed into them is not kept."""
        text = scrub.redact(text, self.config.secrets())
        if len(text.encode()) > HOST_NOTES_MAX:
            raise TooLong("host notes are at most %d bytes" % HOST_NOTES_MAX)
        self.store.set_host_note(host, text, now)
        return text

    # -- what the page and hk read ------------------------------------------------------------------------

    def level_of(self, case):
        """The case's colour as a finding level, the one source for the page and hk: the level of its open finding
        when it has one (a security listener is amber, like its card); without one a security case is `fail` and
        any other `warn`; a case kept quiet is `note`, a closed one `ok`. A conversation or a written tool is `note`
        unless a prompt waits (`warn`), and so is an inbox note that waits for its day: nothing is asked of the user yet.
        One only the user's word ends (_yours) is `warn`."""
        if self._yours(case):
            return "warn"
        if case["kind"] in CONVERSATION_KINDS:
            if case["closed"] is not None:
                return "ok"
            return "warn" if case.get("agent_state") == "waiting" else "note"
        if case["decided"] == "quiet" or (case["triage"] == "waiting" and case["closed"] is None):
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
        again = self.came_back(case)    # the title says it, as sent: one place for the page, `hk` and the TUI
        title = "%s (%s)" % (self._name(case), again) if again else case["title"]
        return {"id": case["id"], "host": case["host"], "kind": case["kind"], "source": case["source"],
                "title": title,
                "opened": case["opened"], "closed": case["closed"],
                "decided": case["decided"], "quiet": quiet,
                "quiet_text": "kept quiet by %s" % self.triage_name if quiet else "",
                "needs_claude": bool(case.get("needs_claude")), "claude_label": _claude_label(case),
                "agent_state": case.get("agent_state") or "",
                "why": case.get("agent_why") or (str(why[0]) if isinstance(why, list) and why else ""),
                "triage": case["triage"], "level": self.level_of(case), "idea": case.get("idea") or "",
                "yours": self._yours(case),
                "hosts": _case_hosts(case)}

    def briefs(self, open_only=False, since=None):
        return [self.brief(c) for c in self.store.cases(open_only=open_only, since=since)]

    def detail(self, case_id, now, with_code=False, after=None):
        """The case with its evidence, verdict, timeline and fix ({"label", "confirm_label", "tool", "host", "args",
        "code"} while a code is valid; `label` is the button's own when the fix is its card's button, so one fix has one
        name there and on its finding's row; `confirm_label` is the tool's label uncut, None for a tool without one; the
        code only `with_code`, for the page), its open safe-list offer (`offer`, the code likewise
        only `with_code`), the entry for its finding (`safe`: {"entry", "state", "pause_reason", "words"}) and
        whether an auto-fix holds it (`autofix_running`: the page hides the fix button then), and its conversation
        (`agent`: AgentRunner.view, or None with no runner) and a tool case's review (`proposal`: Proposals.review,
        left out of a poll, which is not where it is read). `no_verdict` says why
        there is no why yet (None when there is one, or for a kind triage never sees). A line whose output has been
        dropped says so in `gone`, in the words every client shows. `after` (a line id): `lines`
        are only those added since, the prompts are cut like the status's, and there is no `evidence`: a poll
        is not where a command or the evidence is read (it is up to 64 KB, every 1.5 s). LookupError for no such case."""
        case = self._case(case_id)
        code = self._shown(self.store.case_fix_code(case_id, now))
        fix = None
        if code is not None:
            args = _json_of(code["args"], {})
            tool = self.tools.get(code["tool"])    # the confirm's words: the whole argument, never cut like a push's
            this = _fix_key(code["tool"], code["host"], args)
            own = next((a["label"] for a in _json_of(case.get("actions"), []) if isinstance(a, dict) and a.get("label")
                        and _fix_key(a.get("tool"), a.get("host") or case["host"], a.get("args") or {}) == this), None)
            fix = {"label": own or code["label"], "tool": code["tool"], "host": code["host"], "args": args,
                   "confirm_label": fix_label(tool, code["tool"], args, cut=False) if tool and tool.label else None,
                   **({"code": code["code"]} if with_code else {})}
        verdict = _verdict_of(case)
        lines = self.store.lines(case_id, after)
        no_verdict = None if verdict and verdict.get("why") else self.shown(self._why_missing(case))
        lines = [{**ln, "text": self.shown(ln["text"])} if ln["kind"] in SHOWN_KINDS
                 else {**ln, "gone": OUTPUT_GONE} if ln["kind"] in OUTPUT_KINDS and ln["detail"] is None
                 else ln for ln in lines]
        offer = entry = None
        if self.safe is not None:
            offer = self.safe.case_offer(case, now, with_code)
            entry = self.safe.entry_of_case(case)
        safe = None if entry is None else {"entry": entry["id"], "state": entry["state"],
                                           "pause_reason": entry["pause_reason"], "words": entry["words"]}
        left = ("agent_held", "listed") if after is None else ("agent_held", "listed", "evidence")    # a poll reads none
        row = {k: v for k, v in case.items() if k not in left}    # held: raw words on their way to Claude; listed: the server's
        return {**row, **self.brief(case), "close_reason": self.shown(case["close_reason"]), "verdict": verdict,
                "actions": _json_of(case.get("actions"), []), "lines": lines, "fix": fix, "no_verdict": no_verdict,
                "taps": self.taps(case), "expected_words": self.expected_words(case), "triage_name": self.triage_name,
                "zone": str(self.zone),
                "resolve_check": self.resolve_check(case), "resolve_why": self.resolve_why(case),
                "offer": offer, "safe": safe,
                "autofix_running": self.held(case, now, running=True),
                "agent": self.agent.view(case, cut=after is not None) if self.agent is not None else None,
                **({} if after is not None else
                   {"proposal": self.proposals.review(case) if self.proposals is not None else None})}

    def expectable_items(self, case):
        """The baseline items Expected on this case marks (the one rule for the tap and for Engine.mark_expected): a
        finding's case whose item is known or seen, open or closed, or its group's members not yet expected. [] when there
        is none, or it is expected already. A closed group case offers only what it told (`listed`), so its page never
        marks what it never named, and none while its group's open row belongs to another case: a tap would close that
        case too."""
        if case["source"] != "finding":
            return []
        tool, _, ident = (case["ident"] or "").partition("/")
        item = self.store.item(tool, case["host"], ident)
        if item is not None:
            return [item] if item["state"] != "expected" else []
        members = [i for i in self.store.group_items(tool, case["host"], ident) if i["state"] != "expected"]
        if case["closed"] is None:
            return members
        row = self.store.open_finding(tool, case["host"], ident)
        if row is not None and row["case_id"] not in (None, case["id"]):
            return []
        listed = set(_json_of(case["listed"], []))
        return [i for i in members if i["key"] in listed]

    def resolve_check(self, case):
        """What Resolve runs on this case, for the page (its button says what it checks): {"tool", "host"}, or None when
        it runs nothing (it closes the case by the user's word, or there is no Resolve)."""
        check = self.check_of(case) if self.resolve_refused(case) is None else None
        return {"tool": check[0].name, "host": check[1]["host"]} if check else None

    def resolve_why(self, case):
        """The page's dim line where Resolve would be, for an open case that has none and might be expected to: the
        refusal's own words. None when it has Resolve, or has its own words to end (a tool, a scout, a suggestion, a
        daily look)."""
        if case["kind"] in NO_RESOLVE or (case["kind"] == "look" and case["ident"] == "daily"):
            return None
        return self.resolve_refused(case) if case["closed"] is None else None

    def expected_words(self, case):
        """What Expected asks before it marks, the one source for the page, or None with nothing to mark."""
        items = self.expectable_items(case)
        if not items:
            return None
        if len(items) == 1:
            return "Mark this as expected on %s? It will not alert again." % case["host"]
        return "Mark these %d as expected on %s? A new one still alerts." % (len(items), case["host"])

    def taps(self, case):
        """The taps this case takes now, in the order hk lists them: resolve where resolve_refused() allows it (the
        page shows `resolve_check` for what it does), noise and should-push where triage
        decides, expected where expectable_items() finds any, dismiss where dismiss() allows it, but never for a tool
        case, which has Approve and Reject. An open suggestion's are by its `idea`. The page and hk show exactly these,
        so neither repeats the rules."""
        if case["kind"] == "suggestion":
            if case["closed"] is not None:
                return []
            return list(RETRY_TAPS if _cut_off(case) else IDEA_TAPS.get(case["idea"], ()))
        out = ["resolve"] if self.resolve_refused(case) is None else []
        out += ["noise", "should-push"] if decides_push(case) else []
        if self.expectable_items(case):
            out.append("expected")
        note, own = self.tool_note(case) is not None, self.own_look(case) is not None
        refused = _dismiss_refused(case, self._off_orphan(case), self.zone, note=note, own=own)
        if case["kind"] != "tool" and (refused is None
                                       or (case["closed"] is not None and self.event_note(case) is not None)):
            out.append("dismiss")
        return out

    def event_note(self, case):
        """A capture's event note while it is still on the page (its open finding row), else None. Dismiss takes it off:
        on the case, open or closed, and on the note itself (the status's `dismiss`), which is a Dismiss of this case."""
        if case["kind"] != "capture" or case.get("finding_id") is None:
            return None
        f = self.store.finding(case["finding_id"])
        return f if f is not None and f["closed"] is None else None

    def tool_note(self, case):
        """The open note a finding's case stands for, which its Dismiss sets aside until it goes (note_refused: a card's
        or a detector's `note`, linked to this case), else None. Only a case of a kind that never pushes (a tap's
        `finding` case, a detector's): a rule case that holds an auto-fix failure's push stays at `fail`'s rules after its
        finding dropped to note, and no Dismiss may close it before it pushed."""
        if case["source"] != "finding" or case["kind"] not in OWN_KINDS or case.get("finding_id") is None:
            return None
        f = self.store.finding(case["finding_id"])
        if f is None or f["closed"] is not None or f["case_id"] != case["id"] or note_refused(f):
            return None
        return f

    def closed_by_user(self, f):
        """True for open finding row `f` of a detector whose case has closed: the user's word is all that closes one while
        its finding shows at that level (finding_changed lets go of the case it closes)."""
        return f["case_id"] is not None and self._case_of_finding(f["id"])[0] is None

    def note_dismissed(self, f):
        """True for open finding row `f` when it is a note a person dismissed: its case, still linked, closed `dismissed`.
        The page, the counts, the card, the digest and the daily look leave it out (Engine._shown, evidence_for) until
        its tool stops reporting it (the row closes: a later one is new) or reports it in other words or at another level
        (Engine._observe lets go of the case). Reads the store only, so Engine.fixable may ask it under any lock."""
        if f["level"] != "note" or f["case_id"] is None:
            return False
        case = self.store.case(f["case_id"])
        return bool(case and case["closed"] is not None and case["source"] == "finding"
                    and (case["close_reason"] or "").startswith("dismissed"))

    def hog_quiet(self, f):
        """True for open finding row `f` when it is a hog the triage model judged harmless: its case closed kept quiet, or,
        for one back with no case (one opens at most every HOG_AGAIN_S), the last case of the same hog did; and it still
        names the command that case judged (the key is the process's name alone: another program under it was never
        judged). The page, its card, the counts and the daily look leave it out until a case opens on it again; that case
        is under Closed, and the digest counts it. One still being judged, one that pushed, one never judged (triage off)
        and one with no command to compare show."""
        if f["kind"] != "hog":
            return False
        case = self.store.case(f["case_id"]) if f["case_id"] is not None else \
            self.store.last_closed_case(f["host"], "hog", "%s/%s" % (f["tool"], f["ident"]))
        if not (case and case["closed"] is not None and case["decided"] == "quiet"):
            return False
        judged, seen = (_HOG_LINE.fullmatch(text or "") for text in (case["title"], f["text"]))
        return bool(judged and seen and judged["command"] == seen["command"])

    def dismisses_note(self, case):
        """The note's own Dismiss (the status's `dismiss`): the case is a capture whose note is open, or a finding's case
        whose note Dismiss sets aside (tool_note), and it takes Dismiss (`taps`), the one rule for the note's row, the case
        page and `hk case <id> dismiss`."""
        return (self.event_note(case) is not None or self.tool_note(case) is not None) and "dismiss" in self.taps(case)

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

    def triage_failed(self, case_id, reason, now, answered=False):
        """The first failure goes back in the queue at once when the model `answered` and only its reply was bad, and else
        waits for a retry once the model answers again; the second gives up."""
        with self._locked():
            case = self.store.case(case_id)
            if case is None:
                return
            tries = (case["tries"] or 0) + 1
            state = "gave-up" if tries > 1 else "queued" if answered else "retry"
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

    def chat_unanswered(self, reason, now):
        """A chat question to the triage model got no answer: the first one since the last answered is kept."""
        with self._lock:
            if not self.store.meta_get(SILENT):
                self.store.meta_set(SILENT, json.dumps([now, _reason(reason, self.config.secrets())]))

    def chat_answered(self):
        """The triage model answered a chat question, well or badly."""
        with self._lock:
            if self.store.meta_get(SILENT):
                self.store.meta_set(SILENT, "")

    def unanswered(self):
        """(since when, why, how many cases wait for a retry) while no chat question to the triage model has had an
        answer since `since`, else None. Its list of models says nothing here: a server that gives it and refuses or
        holds every chat is as silent."""
        with self._lock:
            kept = self.store.meta_get(SILENT)
            if not kept:
                return None
            since, why = json.loads(kept)
            return since, why, len(self.store.triage_rows(("retry",)))

    def retry_ready(self, now, probed=False):
        """Every case waiting for its retry goes back in the queue: the triage model answers again, or (`probed`) it
        can be reached again, as its list of models says."""
        with self._lock:
            for c in self.store.triage_rows(("retry",)):
                self.store.update_case(c["id"], triage="queued")
                self.store.add_line(c["id"], now, "triage", MODEL + (
                    " can be reached again" if probed else " answers again") + ": triage requeued")

    # -- what triage reads ------------------------------------------------------------------------------

    def host_note(self, host):
        return self.store.host_note(host)

    def _looked_at(self, tool):
        """Whether the daily look reads `tool`'s findings and the cases opened on them: not for a tool with `look =
        false` (a card whose findings aren't the local model's to raise again: what a look raises stands under Needs you)."""
        return getattr(self.tools.get(tool), "look", True)

    def evidence_for(self, case, now):
        """The evidence the triage model gets: a daily look's is read now (the open items the looks raised, the items
        they closed, the host's open findings, and its cases of the last 24 h or since the last look that read it (closed
        `looked`) began, whichever reaches further back: titles and first why lines, but nothing the scout filed, which
        it would raise as attention items, except a --security one, or a look finding the same hole would open a
        second case for it); every other case's is what it opened with. A finding the page lists with a
        fix button (Engine.fixable) carries its number, which an item's `finding` names it by. The open items and the
        closes come first and outside the cap, so every item the look may name by id (_look_resolved) is shown, and a
        look's closes are still there when the next one reads."""
        if case.get("kind") != "look" or case.get("ident") != "daily":
            return case.get("evidence") or ""
        host = case["host"]
        with self._locked():
            # a note the user dismissed is left out, as the page leaves it out: a look shown it would raise it again. So is
            # a hog triage judged harmless: looks raised one such process twice more, each a case under Needs you
            findings = [f for f in self.store.open_findings() if f["host"] == host and not self.note_dismissed(f)
                        and not self.hog_quiet(f) and self._looked_at(f["tool"])]
            fixable = self.fixable(host, now) if self.fixable is not None else {}
            last = self.store.last_closed_case(host, "look", "daily", "looked")    # the look before this one that read
            # the host (one that gave up or was dismissed closed nothing). A close lands after its look began, and
            # looks start minutes apart: a flat 24 h would drop it too soon
            since = min(now - 86400, last["opened"]) if last else now - 86400
            rows = {c["id"]: c for c in self.store.cases(since=since, limit=1000000)}
            for c in self.store.cases(open_only=True, limit=1000000):    # an old one still open: it is seen too
                rows.setdefault(c["id"], c)
            recent = sorted((c for c in rows.values() if c["host"] == host and c["id"] != case["id"]
                             and (c["source"] != "scout" or c["kind"] == "security")
                             and (c["source"] != "finding" or self._looked_at((c["ident"] or "").partition("/")[0]))),
                            key=lambda c: (c["opened"], c["id"]), reverse=True)

        def line(c):
            why = (_verdict_of(c) or {}).get("why") or []
            how = "open" if c["closed"] is None else "closed (%s)" % one_line(self.shown(c["close_reason"] or "?"))
            if c["closed"] is None:    # the id its verdict's `resolved` (a look's item) or an item's `case` names it by
                how += ", id %d" % c["id"]
            return "- %s, %s: %s%s" % (c["kind"], how, one_line(c["title"] or ""),
                                       " (triage: %s)" % one_line(str(why[0])) if why else "")
        items = [c for c in recent if c["closed"] is None and _attention(c)]
        closes = [c for c in recent if _resolved_by_look(c)]
        rest = [c for c in recent if not (c["closed"] is None and _attention(c)) and not _resolved_by_look(c)]
        head = ["Open items a daily look raised on %s:" % host]
        head += [line(c) for c in reversed(items)] or ["(none)"]    # the oldest first
        if closes:
            head += ["", "Items the looks closed on %s, since the last look or in the last 24 h:" % host]
            head += [line(c) for c in reversed(closes)]
        lines = ["Open findings on %s:" % host]
        # a finding the page lists with a fix button, at any level, has the number an item's `finding` names it by
        # (_after_verdict); every other line is as it was
        lines += ["- %s %s%s: %s" % (f["level"], f["tool"], ", finding %d" % f["id"] if f["id"] in fixable else "",
                                     one_line(f["text"])) for f in findings] or ["(none)"]
        lines += ["", "Cases on %s still open, or closed since the last look or in the last 24 h:" % host]
        lines += [line(c) for c in reversed(rest)] or ["(none)"]
        return "\n".join(head) + "\n\n" + cap_output("\n".join(lines), LOOK_EVIDENCE_MAX, self.config.secrets())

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

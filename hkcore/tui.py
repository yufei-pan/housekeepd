"""`hk tui`: housekeepd in one terminal, made for zellij's web client (docs/design.md, hk tui).

A list of what needs you, the notes, housekeepd's agent turns and the other open cases, which follows the status every
2 s; the dashboard; one item with its taps; a waiting prompt's answer; and the tools. Every screen is a function of what
the server sent (the status, a case's detail, the tool list) to (text, style) lines, as term.py's are, so tests feed it
fixtures. Every action is a route the page and `hk` already use, with the page's payloads, and a refused one shows the
server's words: nothing here decides what the server answers (RULES principle 10).

Keys act on the frame on screen. The list's cursor and an item's view are bound to the item's identity (`tool|host|key`
for a finding, a case's id, as the page keys them), never to a row number, and a tap's number is taken from the taps
drawn last, and not at all for a moment after a refresh changed them: so a refresh that moves things never turns a key
into an action on another item. No frame is drawn over a confirm, a typed line, a prompt's answer or a run's output: those
views don't follow the status.

Keys come through termios in cbreak mode, so Ctrl-C and Ctrl-Z stay signals; the view is on the alternate screen with the
cursor hidden and autowrap off (cli.WATCH_ON). Every way out (q, Ctrl-C, SIGTERM, an error) puts the terminal back, and so
does Ctrl-Z, until `fg`. Stdlib only: no curses, whose screen would be a second renderer of what term.py draws."""
import codecs
import os
import queue
import re
import select
import signal
import subprocess
import termios
import threading
import time
import tty
from dataclasses import dataclass

from hkcore import cli, term

USAGE = "Usage: hk tui"
HELP = """%s

A full-screen view of housekeepd for a terminal, kept up to date every 2 s:
  the list      what needs you (prompts, warn and fail findings, cases), the notes, housekeepd's agent turns and the
                other open cases, numbered in the server's order. Up/Down or j/k move, Enter opens, d the dashboard,
                t the tools, q quits.
  an item       a finding: its card and its taps, numbered (its fix buttons ask once, y or n, in the page's words; Look
                into it; a note's Dismiss). A case: what hk show prints and its taps (Expected asks once). f unfolds a
                case's tool outputs. o opens the case's conversation with Claude Code in a new zellij tab: between turns
                the page's resume command, during one `hk ask --case N`, which follows it (outside zellij it shows the
                command). p answers a prompt that waits on it. Up/Down scroll, Esc goes back.
  the tools     pick one, fill its parameters (Up/Down between them), Enter runs it; one that changes something asks
                once. A run's output shows as it comes; Esc goes back and the run goes on.
Made for, and checked only in, zellij's web client: another terminal works if it happens to, and a problem there is
fixed only when someone reports it (docs/limitations.md).
Exit: 0 left with q or Ctrl-C, 2 not a terminal or a wrong command line, 3 housekeepd not answering.""" % USAGE

INTERVAL_S = 2.0    # between refreshes: the dashboard's own --watch interval (cli.parse_dashboard)
ESC_WAIT_S = 0.1    # how long a lone Esc waits for the rest of an arrow key's bytes: vim's ttimeoutlen default
INERT_S = 0.6    # a tap list a refresh just changed takes no number for this long: the page's INERT_MS (app.js), for the
#   same reason: the key was meant for what stood there before
ZELLIJ_TIMEOUT_S = 10    # `zellij action` answered in 0.01 s (query-tab-names, 3 runs, 2026-11-16, on a loaded host):
#   this only stops a wedged session server from freezing the view
TURN_STATES = cli.ASK_ACTIVE + ("limited",)    # a turn is going, or due once a limit lifts: `o` follows it (hk ask)
MIN_ROWS = 6    # a frame shorter than this is cut at the bottom (its keys line goes first)
ALT_ON, ALT_OFF = "\x1b[?1049h", "\x1b[?1049l"
RAW = "raw"    # a line's style when it is drawn and fitted already (the dashboard's)
NEED, NOTES, TURNS, OTHER = "Needs you", "Notes", "housekeepd's agent", "Other open cases"
CASE_TAPS = {"resolve": "Resolve", "noise": "Noise", "should-push": "Should have pushed", "expected": "Expected",
             "accept": "Accept", "task": "Make it a task", "dismiss": "Dismiss"}    # the page's words for each verb


# -- what is drawn ----------------------------------------------------------------------------------

@dataclass
class Row:
    """One row of the list: `key` is the item's identity (the cursor follows it), `kind` prompt, finding, case or turn,
    `item` what the status sent for it."""
    key: str
    kind: str
    group: str
    item: dict


def _case_id(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else None


def finding_key(f):
    """A finding's identity, as the page keys its rows (app.js findingEls)."""
    return "f:%s|%s|%s" % (f.get("tool"), f.get("host"), f.get("key"))


def rows_of(status):
    """The list's rows in the server's order: what needs you (the prompts waiting, the warn and fail findings, then the
    open cases that need you and have no prompt, as the page's Needs you), the notes, the agent's turns
    (`claude.agent.turns`), then every other open case (the page's Cases), each case once."""
    findings = [f for f in status.get("findings") or [] if isinstance(f, dict)]
    prompts = [p for p in term._open_prompts(status) if _case_id(p.get("case")) and _case_id(p.get("id"))]
    cases = [c for c in status.get("open_cases") or [] if isinstance(c, dict) and _case_id(c.get("id"))]
    claude = status.get("claude") if isinstance(status.get("claude"), dict) else {}
    agent = claude.get("agent") if isinstance(claude.get("agent"), dict) else {}
    turns = [t for t in agent.get("turns") or [] if isinstance(t, dict) and _case_id(t.get("case"))]
    asking = {p["case"] for p in prompts}
    own = [c for c in cases if c.get("needs_you") is True and c["id"] not in asking]
    listed = asking | {c["id"] for c in own} | {t["case"] for t in turns} | {i for f in findings for i in term._ids(f)}
    rows = [Row("p:%d" % p["id"], "prompt", NEED, p) for p in prompts]
    rows += [Row(finding_key(f), "finding", NEED, f) for f in findings if f.get("level") in ("warn", "fail")]
    rows += [Row("c:%d" % c["id"], "case", NEED, c) for c in own]
    rows += [Row(finding_key(f), "finding", NOTES, f) for f in findings if f.get("level") == "note"]
    rows += [Row("t:%d" % t["case"], "turn", TURNS, t) for t in turns]
    rows += [Row("c:%d" % c["id"], "case", OTHER, c) for c in cases if c["id"] not in listed]
    return rows


def _case_meta(c):
    """What a case is, in the page's words (app.js caseMeta): a task, an idea, Claude Code's label, else its kind."""
    if c.get("kind") == "suggestion" and c.get("idea") in ("task", "new"):
        return "task" if c["idea"] == "task" else "idea"
    return str(c.get("claude_label") or c.get("kind") or "case")


def row_line(row, width):
    """(safe text, style) of one row, cut to `width`: a finding's case tag is kept whole, as the dashboard keeps it."""
    it = row.item
    if row.kind == "finding":
        return term._tagged(it, width, True), term.LEVEL_STYLE.get(it.get("level"), None)
    if row.kind == "prompt":
        text = "prompt %s: %s · case %s on %s: %s" % (it.get("id"), it.get("say") or "", it.get("case"), it.get("host"),
                                                      it.get("title") or "")
        return term.clip(term.safe(text), width), "yellow"
    if row.kind == "turn":
        text = "case %s %s: %s" % (it.get("case"), it.get("words") or it.get("state") or "", it.get("title") or "")
        return term.clip(term.safe(text), width), "yellow" if it.get("state") == "waiting" else None
    text = term._case_line(it) + ("" if row.group == NEED else " · " + _case_meta(it))
    return term.clip(term.safe(text), width), term._case_style(it)


def list_lines(status, rows, index, width, height, note=""):
    """The list as `height` (text, style) lines: the verdict, each group under its heading with its rows numbered, the
    row at `index` marked, scrolled so it shows, then the keys and `note`."""
    verdict = (status.get("verdict") or {}).get("text") if isinstance(status.get("verdict"), dict) else ""
    head = [(term.safe(verdict or "All good"), "bold")]
    if status.get("tools_off_line"):
        head.append((term.safe(status["tools_off_line"]), "dim"))
    foot = _note_lines(note, width) + [("↑↓ move · Enter open · d dashboard · t tools · q quit", "dim")]
    digits = len(str(len(rows))) if rows else 1
    body, at, group = [], 0, None
    for i, row in enumerate(rows):
        if row.group != group:
            group = row.group
            body.append(("", None))
            body.append((group + ":", "bold"))
        lead = "%s%*d " % ("> " if i == index else "  ", digits, i + 1)
        text, style = row_line(row, max(1, width - len(lead)))
        if i == index:
            at = len(body)
            style = " ".join(s for s in ("reverse", style) if s)
        body.append((lead + text, style))
    if not rows:
        body = [("", None), ("Nothing is open.", "dim")]
    room = max(0, height - len(head) - len(foot))
    top = max(0, at - room + 1)    # the marked row shows: at the bottom once the list is longer than the screen
    return fit(head, body, foot, height, top)[0]


def fit(head, body, foot, height, scroll):
    """(the frame's lines, the scroll used): `head`, then `body` from line `scroll` in the rows left, then `foot` at
    the bottom. A screen too short keeps the head and cuts the rest from the bottom."""
    room = max(0, height - len(head) - len(foot))
    scroll = max(0, min(scroll, len(body) - room))
    lines = head + body[scroll:scroll + room]
    lines += [("", None)] * (height - len(foot) - len(lines))
    return (lines + foot)[:height], scroll


def hard_wrap(lines, width):
    """(text, style) lines cut into pieces of at most `width` columns, at any character: nothing is folded or lost (a
    command, a table and a log keep every space), a colour span cut across pieces keeps its colour."""
    out = []
    for text, style in lines:
        while True:
            piece, text = term._split_word(text, max(1, width))
            out.append((piece, style))
            if not text:
                break
    return out


def _note_lines(note, width):
    return hard_wrap([(term.safe(line), "yellow") for line in note.splitlines()], width)[:4] if note else []


def tap_lines(taps, width):
    """The taps as `[1] Resolve  [2] Dismiss`, on as many lines as they take."""
    words = ["[%d] %s" % (i + 1, term.safe(t.label)) for i, t in enumerate(taps)]
    lines, cur = [], ""
    for w in words:
        if cur and term.vwidth(cur + "  " + w) > width:
            lines.append((cur, "bold"))
            cur = w
        else:
            cur = cur + "  " + w if cur else w
    return lines + ([(cur, "bold")] if cur else [])


def _age(ts, now):
    return term._age(now - ts) if isinstance(ts, (int, float)) and not isinstance(ts, bool) else "?"


def card_of(status, tool, host):
    """(title, section) of the card that shows `tool` on `host`, or None."""
    for card in status.get("cards") or []:
        if isinstance(card, dict) and card.get("tool") == tool:
            for sec in card.get("sections") or []:
                if isinstance(sec, dict) and sec.get("host") == host:
                    return card.get("title") or card.get("id") or tool, sec
    return None


def finding_lines(f, status, width, history=None):
    """A finding's view: its line, what it is and since when, the why of its case, then its card's text."""
    now = status.get("generated") or time.time()
    out = [(term._tagged(f, 10 ** 6, True), term.LEVEL_STYLE.get(f.get("level")))]
    out.append((term.safe("%s · %s · open %s" % (f.get("level"), f.get("tool"), _age(f.get("since"), now))), "dim"))
    why = next((c.get("why") for c in status.get("open_cases") or [] if isinstance(c, dict)
                and c.get("id") == f.get("case") and c.get("why")), None)
    if why:
        out.append((term.safe("Why: %s" % why), None))
    out = hard_wrap(out, width)
    card = card_of(status, f.get("tool"), f.get("host"))
    if card:
        title, sec = card
        out += [("", None), (term.safe("%s · %s · %s" % (title, sec.get("host"), _age(sec.get("updated"), now)
                                                         if sec.get("updated") else "no data")), "bold")]
        if sec.get("grey"):
            out += hard_wrap([(term.safe("○ " + str(sec["grey"])), "grey")], width)
        if sec.get("markdown"):
            here = history and (lambda metric, spec, h=sec.get("host"): history(metric, {"host": h, **spec}))
            out += [line for line in term.stream_lines(sec["markdown"], width, here, wrap_to=width)
                    if term.unmark(line[0]).strip()]
    return out


def agent_lines(c):
    """A case's conversation: its state, what runs, the limit, the prompts that wait (whole, from the detail), and how to
    open it."""
    a = c.get("agent") if isinstance(c.get("agent"), dict) else None
    if not a or not (a.get("state") or a.get("session") or a.get("prompts")):
        return []
    out = [("Claude Code: %s" % term.safe(a.get("state") or "idle"), "bold")]
    if a.get("working"):
        out.append((term.safe(a["working"]), "dim"))
    tool = (a.get("live") or {}).get("tool") if isinstance(a.get("live"), dict) else None
    if isinstance(tool, dict):
        out.append((term.safe("running: %s" % (str(tool.get("text") or "").splitlines() or [""])[0]), "dim"))
    if a.get("limit_text"):
        out.append((term.safe(a["limit_text"]), "dim"))
    if not a.get("enabled") and a.get("why"):
        out.append((term.safe(a["why"]), "dim"))
    for p in a.get("prompts") or []:
        if isinstance(p, dict):
            out += [(line, "yellow") for line in term.prompt_block(p)]
    if a.get("prompts"):
        out.append(("p answers it.", "dim"))
    if a.get("resume_cmd") or a.get("state") in TURN_STATES:
        out.append(("o opens it in a new tab.", "dim"))
    return out + [("", None)]


# -- taps and what they send --------------------------------------------------------------------------

@dataclass
class Tap:
    """One numbered tap: `label` as the page words it, `kind` what it does, `data` what it needs."""
    label: str
    kind: str
    data: object = None


def finding_taps(f):
    """A finding's taps, as its row on the page has them (app.js findingEl): the fix buttons the server sent, Look into it
    where `look`, a note's Dismiss where `dismiss`; then Open case N when it has one case."""
    taps = [Tap(a["label"], "button", a) for a in f.get("actions") or []
            if isinstance(a, dict) and a.get("label") and a.get("tool")]
    if f.get("look") is True:
        taps.append(Tap("Look into it", "look", f.get("id")))
    many = f.get("cases")
    ids = [i for i in (many if isinstance(many, list) else [f.get("case")]) if _case_id(i)]
    if f.get("dismiss") is True and _case_id(f.get("case")) and ids:
        taps.append(Tap("Dismiss", "dismiss-note", ids))
    if len(set(ids)) == 1:
        taps.append(Tap("Open case %d" % ids[0], "open-case", ids[0]))
    return taps


def _reasoned(c):
    """A Dismiss with an optional reason: what the scout filed (app.js caseEls `reasoned`), which reads the reason."""
    return c.get("source") == "scout" and c.get("kind") != "scout" and "dismiss" in (c.get("taps") or [])


def case_taps(c):
    """The taps the server sends for a case (`taps`), in its order, in the page's words."""
    taps = []
    for verb in c.get("taps") or []:
        if verb not in CASE_TAPS:
            continue
        label = CASE_TAPS[verb]
        if verb == "resolve" and isinstance(c.get("resolve_check"), dict):
            label = "Resolve: check now"
        elif verb == "dismiss" and _reasoned(c) and c.get("idea") == "accepted":
            label = "Done"
        taps.append(Tap(label, verb, verb))
    return taps


def button_request(a, f):
    """What a finding's fix button posts to /api/run (app.js runAction): `confirm` (never stood in for by `for`), and
    `for`, the finding it fixes."""
    req = {"tool": a["tool"], "args": a.get("args") or {}, "confirm": True}
    if a.get("host"):
        req["host"] = a["host"]
    req["for"] = {"tool": str(f.get("tool") or ""), "host": str(f.get("host") or ""), "key": str(f.get("key") or "")}
    return req


def form_request(tool, host, values):
    """What the Tools form posts (app.js toolEl): each field trimmed, an empty one left to the tool's default, the host,
    `detail` and `by_hand` (the user's own word); `confirm` is added once it is given."""
    args = {name: v.strip() for name, v in values.items() if v.strip()}
    return {"tool": tool["name"], "host": host, "args": args, "detail": True, "by_hand": True}


def _flat(text):
    """`text` on one line, as md.js's flat(): every control character a space, each run of spaces one."""
    return " ".join(term._CONTROL.sub(" ", str(text)).split())


def confirm_words(a, tools=()):
    """The confirm of a run, as the page words it (app.js confirmFor, md.js confirmText): the server's `fix_label` with
    the host and the tool's description; else the tool, the host and the arguments."""
    label = a.get("fix_label") if isinstance(a.get("fix_label"), str) else ""
    if _flat(label):
        t = next((t for t in tools if isinstance(t, dict) and t.get("name") == a.get("tool")), {})
        d = _flat(t.get("description") or "")
        return _flat(label) + (" on %s" % _flat(a["host"]) if a.get("host") else "") + "?" + ("\n" + d if d else "")
    args = ["%s=%s" % (_flat(k), _flat(v)) for k, v in (a.get("args") or {}).items()]
    return ("Run %s" % _flat(a.get("tool"))) + (" on %s" % _flat(a["host"]) if a.get("host") else "") + (
        " with %s" % ", ".join(args) if args else "") + "?"


def done_text(done):
    """(words, bad) for how a run ended, as the page says it (app.js doneText)."""
    if not isinstance(done, dict):
        return "The run ended without a result (connection lost?).", True
    secs = "%.1f s" % done["wall_s"] if isinstance(done.get("wall_s"), (int, float)) else ""
    why = ": %s" % done["reason"] if done.get("reason") else ""
    if done.get("unreachable"):
        return term.safe("Host unreachable%s." % why), True
    if done.get("timed_out"):
        return term.safe("Timed out after %s%s." % (secs, why)), True
    if done.get("exit") != 0:
        return term.safe("Failed (exit %s)%s." % (done.get("exit"), why)), True
    return "Done in %s." % secs, False


def offer_text(offer):
    """A run's safe-list offer, which the CLI token gets without its code: its words, and where to approve it."""
    return term.safe("Do this automatically next time? %s: approve it on the page, or hk safe approve %s"
                     % (offer.get("words") or "", offer.get("id")))


def tap_words(verb, answer, c):
    """What a case tap's answer says, in the page's words (app.js caseEls, tapWords, resolveTap)."""
    already = answer.get("closed") and "Closed already: %s" % answer["closed"] or "Accepted already."
    if verb == "resolve":
        if answer.get("already"):
            return already
        if answer.get("check"):
            return "%s.%s" % (answer.get("words") or "", " Closed: %s." % answer["closed"] if answer.get("closed") else "")
        return "Resolved."
    if answer.get("note"):
        return "Added to the notes for %s: %s" % (c.get("host"), answer["note"])
    if answer.get("already"):
        return already
    if verb == "accept":
        return "Accepted: each change takes a tap."
    if verb == "dismiss" and _reasoned(c):
        return "Done." if c.get("idea") == "accepted" else "Dismissed."
    return "Done."


def open_command(cid, agent):
    """(argv, words) that open case `cid`'s conversation, or (None, why not). During a turn (or one due once a limit
    lifts) `hk ask --case N`, which follows it and never writes to it; between turns the page's own resume command, built
    by the server (`resume_cmd`), which is the conversation itself."""
    agent = agent if isinstance(agent, dict) else {}
    if agent.get("state") in TURN_STATES:
        argv = ["hk", "ask", "--case", str(cid)]
        return argv, " ".join(argv)
    if isinstance(agent.get("resume_cmd"), str) and agent["resume_cmd"]:
        return ["sh", "-c", agent["resume_cmd"]], agent["resume_cmd"]
    return None, "No conversation on case %d yet." % cid


def tab_argv(cid, argv):
    """zellij's command for a new tab of the session this runs in, named for the case, running `argv`."""
    return ["zellij", "action", "new-tab", "--name", "case %d" % cid, "--"] + list(argv)


def question_answers(questions, picks, texts):
    """The answers a question prompt posts, as the page's form builds them (app.js questionsForm): per question its own
    words `{"text"}`, else the label picked, or for a pick-any the labels in the options' order."""
    out = {}
    for q, picked, text in zip(questions, picks, texts):
        if text is not None and text.strip():
            out[q.get("question")] = {"text": text}
        elif q.get("multiSelect"):
            out[q.get("question")] = [label for label in _labels(q) if label in picked]
        else:
            out[q.get("question")] = picked[0]
    return out


def _labels(q):
    return [str(o.get("label") if o.get("label") is not None else "") for o in q.get("options") or []
            if isinstance(o, dict)]


def initial_value(p):
    """A Tools form field as the page fills it (app.js paramInput): a date empty (the server's own today), a bool
    "true" or "false", a choice its default as the choice spells it, anything else its default."""
    default = p.get("default")
    if p.get("type") == "date":
        return ""
    if p.get("type") == "bool":
        return "true" if str(default).lower() == "true" else "false"
    if p.get("choices") and default is not None:
        return next((str(c) for c in p["choices"] if str(c).lower() == str(default).lower()), str(default))
    return "" if default is None else str(default)


# -- the terminal ---------------------------------------------------------------------------------------

class Screen:
    """The terminal: cbreak keys and the alternate screen while entered; frames written whole, and only when they
    changed. `saved` holds the modes taken at enter() until leave() puts them back: every way out reads it, a signal
    handler too."""

    def __init__(self, fd_in=0, fd_out=1):
        self.fd_in, self.fd_out = fd_in, fd_out
        self.saved = None
        self.shown = None

    def enter(self):
        self.saved = termios.tcgetattr(self.fd_in)    # before the change: from here on a way out puts these back
        tty.setcbreak(self.fd_in)
        self.put(ALT_ON + cli.WATCH_ON)
        self.shown = None    # whatever the screen holds now, the next frame is written whole

    def leave(self):
        saved, self.saved = self.saved, None
        if saved is None:
            return
        self.put(cli.WATCH_OFF + ALT_OFF)
        try:
            termios.tcsetattr(self.fd_in, termios.TCSADRAIN, saved)
        except termios.error:    # the terminal went: nothing to put back
            pass

    def put(self, text):
        """os.write, not a buffered write: a signal handler writes here too, and must not re-enter a buffer."""
        data = text.encode("utf-8", "replace")
        while data:
            try:
                data = data[os.write(self.fd_out, data):]
            except InterruptedError:
                continue
            except OSError:    # a closed terminal: nobody to show
                return

    def size(self):
        try:
            s = os.get_terminal_size(self.fd_out)    # the tty's own: COLUMNS from the environment would hide a resize
            return max(term.MIN_WIDTH, s.columns), max(MIN_ROWS, s.lines)
        except OSError:
            return 80, 24

    def show(self, lines):
        """Each line over the one before, cleared to its end, and the rest of the screen cleared: a full redraw that
        never blanks the screen first."""
        text = "\x1b[H" + "\n".join(line + "\x1b[K" for line in lines) + "\x1b[J"
        if text != self.shown:
            self.shown = text
            self.put(text)


KEY_NAMES = {"\x1b[A": "up", "\x1b[B": "down", "\x1b[C": "right", "\x1b[D": "left", "\x1bOA": "up", "\x1bOB": "down",
             "\x1bOC": "right", "\x1bOD": "left", "\x1b[5~": "pgup", "\x1b[6~": "pgdn", "\x1b[H": "home",
             "\x1b[F": "end", "\x1b[1~": "home", "\x1b[4~": "end", "\x1bOH": "home", "\x1bOF": "end", "\x1b[Z": "backtab"}
CONTROL_NAMES = {"\r": "enter", "\n": "enter", "\x7f": "backspace", "\x08": "backspace", "\t": "tab", "\x15": "ctrl-u"}
_SEQUENCE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|O[@-~])")
_PARTIAL = re.compile(r"\x1b(?:\[[0-?]*[ -/]*|O)?\Z")    # a sequence cut before its last byte, or a lone Esc


def parse_keys(text):
    """The keys in `text`: a name for an arrow, Enter and the like ("up", "enter", "esc"), else the character. An Esc
    that starts no sequence is "esc"; a sequence not listed (a focus or mouse report) and other control characters are
    nothing."""
    keys, i = [], 0
    while i < len(text):
        if text[i] == "\x1b":
            m = _SEQUENCE.match(text, i)
            if m:
                keys.append(KEY_NAMES.get(m.group()))
                i = m.end()
                continue
            keys.append("esc")
        else:
            c = text[i]
            keys.append(CONTROL_NAMES.get(c, c if c.isprintable() else None))
        i += 1
    return [k for k in keys if k]


class Keys:
    """Keys from the terminal, and the wake-ups (signals, a job's event) that come through `wake`."""

    def __init__(self, fd, wake):
        self.fd, self.wake = fd, wake
        self._decode = codecs.getincrementaldecoder("utf-8")("replace").decode

    def _take(self):
        try:
            data = os.read(self.fd, 4096)
        except (BlockingIOError, InterruptedError):
            return ""
        if not data:
            raise EOFError("the terminal closed")
        return self._decode(data)

    def read(self, timeout):
        """The keys typed by `timeout` seconds (None: until something comes), [] on a wake-up or the time."""
        ready = select.select([self.fd, self.wake], [], [], timeout)[0]
        if self.wake in ready:
            try:
                while os.read(self.wake, 512):
                    pass
            except (BlockingIOError, InterruptedError):
                pass
        if self.fd not in ready:
            return []
        text = self._take()
        if _PARTIAL.search(text) and select.select([self.fd], [], [], ESC_WAIT_S)[0]:
            text += self._take()    # an arrow key whose bytes came in two reads
        return parse_keys(text)


# -- views ----------------------------------------------------------------------------------------------

class View:
    """One screen. `polls`: it follows the status (or its own read) every INTERVAL_S, and a refresh redraws it; one that
    doesn't is drawn only on its own keys and events. `typing`: its keys are words, so q is a letter."""
    polls = True
    typing = False

    def __init__(self):
        self.note = ""
        self.busy = False

    def refresh(self, app):
        app.read_status()

    def frame(self, app, width, height):
        raise NotImplementedError

    def key(self, app, k):
        pass

    def feed(self, app, event):
        """A job's event: ("answer", then, value) or ("fail", then, Fail)."""
        kind, then, value = event
        self.busy = False
        if kind == "answer":
            then(app, value)
        else:
            self.note = value.message


class ListView(View):
    def __init__(self):
        super().__init__()
        self.at, self.index, self.rows = None, 0, []

    def frame(self, app, width, height):
        rows = rows_of(app.status)
        keys = [r.key for r in rows]
        index = keys.index(self.at) if self.at in keys else min(self.index, len(rows) - 1)
        self.rows, self.index = rows, max(0, index)    # what the next key acts on: this frame's rows
        self.at = rows[self.index].key if rows else None
        return list_lines(app.status, rows, self.index, width, height, app.blip or self.note)

    def key(self, app, k):
        step = {"down": 1, "j": 1, "up": -1, "k": -1, "pgdn": 10, "pgup": -10, "home": -10 ** 6, "g": -10 ** 6,
                "end": 10 ** 6, "G": 10 ** 6}.get(k)
        if step is not None and self.rows:
            self.index = max(0, min(len(self.rows) - 1, self.index + step))
            self.at = self.rows[self.index].key
        elif k == "enter" and self.rows:
            row = self.rows[self.index]
            if row.kind == "finding":
                app.push(FindingView(row.item))
            else:
                app.push(CaseView(row.item["case"] if row.kind in ("prompt", "turn") else row.item["id"]))
        elif k == "d":
            app.push(DashView())
        elif k == "t":
            app.push(ToolsView())
        self.note = ""


class DashView(View):
    def __init__(self):
        super().__init__()
        self._cache = (None, None)

    def frame(self, app, width, height):
        at = (id(app.status), width, height)
        if self._cache[0] != at:    # drawn once per status and size: its charts each ask for their history
            text = term.render_dashboard(app.status, width, app.color, history=app.history, rows=height)
            self._cache = (at, [(line, RAW) for line in text.rstrip("\n").split("\n")])
        foot = _note_lines(app.blip, width) + [("Esc back · q quit", "dim")]
        return fit([], self._cache[1], foot, height, 0)[0]

    def key(self, app, k):
        if k == "esc":
            app.pop()


class ItemView(View):
    """A finding or a case: a fixed head, a body that scrolls, then its numbered taps and keys."""

    def __init__(self):
        super().__init__()
        self.scroll, self.room, self.taps, self.labels, self.moved = 0, 10, [], None, 0.0

    def _drawn(self, taps):
        """Keeps the taps of this frame, which the number keys act on, and when a refresh last changed them."""
        labels = [(t.kind, t.label) for t in taps]
        if self.labels is not None and labels != self.labels:
            self.moved = time.monotonic()
        self.labels, self.taps = labels, taps

    def layout(self, app, head, body, keys, width, height):
        head = hard_wrap(head, width)
        foot = tap_lines(self.taps, width) + _note_lines(app.blip or self.note, width) + [(keys, "dim")]
        lines, self.scroll = fit(head, body, foot, height, self.scroll)
        self.room = max(1, height - len(head) - len(foot))
        return lines

    def scroll_key(self, k):
        step = {"down": 1, "j": 1, "up": -1, "k": -1, "pgdn": self.room, "pgup": -self.room, "home": -10 ** 9,
                "g": -10 ** 9, "end": 10 ** 9, "G": 10 ** 9}.get(k)
        if step is None:
            return False
        self.scroll = max(0, self.scroll + step)
        return True

    def tap_key(self, app, k):
        """A number key: the tap it names in the frame on screen. One a refresh just moved takes nothing."""
        if not (k.isdigit() and k != "0"):
            return False
        i = int(k) - 1
        if i >= len(self.taps) or self.busy:
            return True
        if time.monotonic() - self.moved < INERT_S:
            self.note = "The taps just changed: look, then press again."
            return True
        self.note = ""
        self.act(app, self.taps[i])
        return True

    def act(self, app, tap):
        raise NotImplementedError


class FindingView(ItemView):
    def __init__(self, f):
        super().__init__()
        self.f, self.id, self.gone = f, finding_key(f), False
        self._cache = (None, None)

    def frame(self, app, width, height):
        f = next((f for f in app.status.get("findings") or [] if isinstance(f, dict) and finding_key(f) == self.id), None)
        self.gone = f is None
        self.f = f or self.f
        at = (id(app.status), width, self.gone)
        if self._cache[0] != at:    # its card's charts ask for their history: once per status and width
            body = finding_lines(self.f, app.status, width, app.history)
            if self.gone:
                body = [("This finding is no longer open.", "yellow"), ("", None)] + body
            self._cache = (at, body)
        self._drawn([] if self.gone else finding_taps(self.f))
        head = [(term.safe("finding · %s · %s" % (self.f.get("host"), self.f.get("tool"))), "bold")]
        return self.layout(app, head, self._cache[1], "1-9 tap · ↑↓ scroll · Esc back · q quit", width, height)

    def key(self, app, k):
        if k == "esc":
            app.pop()
        elif not self.tap_key(app, k):
            self.scroll_key(k)

    def act(self, app, tap):
        f = self.f
        if tap.kind == "button":
            a = tap.data
            words = confirm_words(a, app.tools(self))
            req = button_request(a, f)
            title = words.split("\n")[0].rstrip("?")
            app.push(AskView(words, lambda app: app.push(RunView(app, title, req))))
        elif tap.kind == "look":
            self.note = "…"
            app.post(self, "/api/ask", {"finding": tap.data}, self._looking)
        elif tap.kind == "dismiss-note":
            self.note = "…"
            app.post(self, "/api/cases/%s/dismiss" % ",".join(map(str, tap.data)), {},
                     lambda app, r: self._said(app, "Dismissed."))
        elif tap.kind == "open-case":
            app.push(CaseView(tap.data))

    def _looking(self, app, answer):
        """Look into it, as the page has it: the server opened or found the case and started the turn; its case opens."""
        self.note = ""
        app.push(CaseView(answer["case"]))

    def _said(self, app, words):
        self.note = words
        app.refresh_soon()


class CaseView(ItemView):
    def __init__(self, cid):
        super().__init__()
        self.cid, self.c, self.detail = cid, None, False

    def refresh(self, app):
        try:
            self.c = app.client.get_json("/api/cases/%d" % self.cid)
            app.blip = ""
        except cli.Fail as e:
            app.blip = "hk: %s (trying again)" % e.message

    def frame(self, app, width, height):
        keys = "1-9 tap · o conversation · p prompt · f unfold · ↑↓ scroll · Esc back · q quit"
        if self.c is None:
            return self.layout(app, [("case %d" % self.cid, "bold")], [], keys, width, height)
        text = cli.case_text(self.c, self.detail, unfold="f").rstrip("\n").split("\n")
        self._drawn(case_taps(self.c))
        head = [(text[0], "bold")] + [(line, None) for line in text[1:2]]
        body = hard_wrap(agent_lines(self.c) + [(line, None) for line in text[2:]], width)
        return self.layout(app, head, body, keys, width, height)

    def key(self, app, k):
        if k == "esc":
            app.pop()
        elif self.c is None or self.tap_key(app, k) or self.scroll_key(k):
            return
        elif k == "f":
            self.detail = not self.detail
        elif k == "o":
            self.note = self.open(app)
        elif k == "p":
            prompts = [p for p in (self.c.get("agent") or {}).get("prompts") or [] if isinstance(p, dict)]
            if not prompts:
                self.note = "No prompt waits on this case."
            elif prompts[0].get("kind") == "question":
                app.push(QuestionView(self, prompts[0]))
            else:
                app.push(PromptView(self, prompts[0]))

    def open(self, app):
        """`o`: the conversation in a new zellij tab; outside zellij, the command to type."""
        argv, words = open_command(self.cid, self.c.get("agent"))
        if argv is None:
            return words
        if "ZELLIJ" not in os.environ:
            return "In a terminal: %s" % words
        try:
            r = subprocess.run(tab_argv(self.cid, argv), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                               timeout=ZELLIJ_TIMEOUT_S)
        except (OSError, subprocess.TimeoutExpired) as e:
            return "zellij: %s. In a terminal: %s" % (e, words)
        if r.returncode:
            said = (r.stderr.strip().splitlines() or ["exit %d" % r.returncode])[-1]
            return "zellij: %s. In a terminal: %s" % (said, words)
        return "Opened in a new tab: %s" % words

    def act(self, app, tap):
        c, verb = self.c, tap.data
        path = "/api/cases/%d/%s" % (c["id"], verb)

        def said(app, answer):
            self.note = tap_words(verb, answer, c)
            app.refresh_soon()

        if verb == "expected":
            app.push(AskView(str(c.get("expected_words") or "Mark it expected?"),
                             lambda app: app.post(self, path, {}, said)))
        elif verb == "dismiss" and _reasoned(c):
            app.push(AskView("Dismiss case %d: a reason, if you like (the scout reads it). Enter sends it." % c["id"],
                             lambda app, text: app.post(self, path, {"reason": text.strip()} if text.strip() else {},
                                                        said), line=True))
        else:
            check = c.get("resolve_check") if verb == "resolve" else None
            self.note = ("Running %s on %s…" % (check.get("tool"), check.get("host"))
                         if isinstance(check, dict) else "…")
            # a Resolve's check runs the finding's tool: the server ends it at the tool's timeout, as hk resolve waits
            app.post(self, path, {}, said, timeout=None if verb == "resolve" else cli.GET_TIMEOUT_S)


class AskView(View):
    """A y/n confirm (`then(app)` on y), or with `line` a line of words (`then(app, text)` on Enter). Esc says no."""
    polls = False

    def __init__(self, words, then, line=False):
        super().__init__()
        self.words, self.then, self.typing, self.text = words, then, line, ""

    def frame(self, app, width, height):
        body = hard_wrap([(term.safe(line), "bold" if i == 0 else None)
                          for i, line in enumerate(str(self.words).splitlines())], width)
        if self.typing:
            body += [("", None)] + hard_wrap([("> " + term.safe(self.text) + "_", None)], width)
            keys = "Enter send · Esc back"
        else:
            keys = "y yes · n no"
        return fit(body, [], _note_lines(self.note, width) + [(keys, "dim")], height, 0)[0]

    def key(self, app, k):
        if not self.typing:
            if k in ("y", "Y"):
                app.pop()
                self.then(app)
            elif k in ("n", "N", "esc"):
                app.pop()
        elif k == "esc":
            app.pop()
        elif k == "enter":
            app.pop()
            self.then(app, self.text)
        elif k == "backspace":
            self.text = self.text[:-1]
        elif k == "ctrl-u":
            self.text = ""
        elif len(k) == 1:
            self.text += k


class RunView(View):
    """A run's output as it comes (POST /api/run, streamed on a job), then how it ended and any safe-list offer. Esc goes
    back; a run left goes on, on the server."""
    polls = False

    def __init__(self, app, title, request):
        super().__init__()
        width = app.screen.size()[0]
        self.title, self.lines, self.done, self.failed = title, [], None, None
        self.scroll, self.top, self.room = None, 0, 10    # scroll None follows the end; `top` and `room` as last drawn
        self.live = term.LiveStream(width, app.color, render=lambda text: term.stream_lines(
            text, width, app.history, keep_blank=True))

        def work(emit):
            for event in app.client.stream_run(request):
                if isinstance(event.get("out"), str):
                    emit(("out", event["out"]))
                elif isinstance(event.get("done"), dict):
                    emit(("done", event["done"]))
            emit(("end", None))
        app.job(self, work)

    def feed(self, app, event):
        kind, value = event[0], event[-1]
        if kind == "out":
            self.lines += self.live.feed(value)
            return
        if self.done is None and self.failed is None:
            self.lines += self.live.finish()
            if kind == "done":
                self.done = value
            else:    # the stream ended with no result, or never started: the server's words
                self.failed = value.message if kind == "fail" else done_text(None)[0]
            app.refresh_soon()    # a fix changes what the list shows

    def frame(self, app, width, height):
        body = hard_wrap(self.lines, width)
        if self.done is not None:
            words, bad = done_text(self.done)
            foot = [(words, "red" if bad else "green")]
            if isinstance(self.done.get("offer"), dict):
                foot += hard_wrap([(offer_text(self.done["offer"]), "yellow")], width)
        elif self.failed is not None:
            foot = hard_wrap([(term.safe(self.failed), "red")], width)
        else:
            foot = [("Running… (Esc goes back; the run goes on)", "dim")]
        foot.append(("↑↓ scroll · Esc back · q quit", "dim"))
        head = hard_wrap([(term.safe(self.title), "bold")], width)
        self.room = max(1, height - len(head) - len(foot))
        lines, self.top = fit(head, body, foot, height, len(body) if self.scroll is None else self.scroll)
        if self.top >= len(body) - self.room:    # scrolled to the end: it follows the end again
            self.scroll = None
        return lines

    def key(self, app, k):
        step = {"down": 1, "j": 1, "up": -1, "k": -1, "pgdn": self.room, "pgup": -self.room, "home": -10 ** 9,
                "g": -10 ** 9}.get(k)
        if k == "esc":
            app.pop()
        elif k in ("end", "G"):
            self.scroll = None
        elif step is not None:
            self.scroll = max(0, self.top + step)


class PromptView(View):
    """A command's or a plan's prompt (whole, from the case's detail): a allows it, unless it is cut or the server says
    what would run differs (`allow_why`: only Deny), d denies it with an optional reason. The page's Allow, Deny."""
    polls = False

    def __init__(self, case_view, p):
        super().__init__()
        self.case_view, self.p, self.scroll = case_view, p, 0

    def allowed(self):
        return not (self.p.get("cut") or self.p.get("allow_why"))

    def frame(self, app, width, height):
        p = self.p
        head = hard_wrap([(term.safe("prompt %s on case %s" % (p.get("id"), p.get("case"))), "bold")], width)
        body = hard_wrap([(line, "yellow") for line in term.prompt_block(p)], width)
        keys = ("a allow · " if self.allowed() else "") + "d deny · ↑↓ scroll · Esc back"
        lines, self.scroll = fit(head, body, _note_lines(self.note, width) + [(keys, "dim")], height, self.scroll)
        return lines

    def key(self, app, k):
        if k == "esc":
            app.pop()
        elif k == "a" and self.allowed():
            self.answer(app, {"allow": True}, "Allowed.")
        elif k == "d":
            app.push(AskView("Deny prompt %s: a reason, if you like (Claude reads it). Enter denies it." % self.p.get("id"),
                             lambda app, text: self.answer(app, {"allow": False, **({"message": text.strip()}
                                                                                    if text.strip() else {})}, "Denied."),
                             line=True))
        elif k in ("down", "j", "pgdn"):
            self.scroll += 1
        elif k in ("up", "k", "pgup"):
            self.scroll = max(0, self.scroll - 1)

    def answer(self, app, body, words):
        if self.busy:
            return
        self.busy, self.note = True, "…"
        app.post(self, "/api/prompts/%s" % self.p.get("id"), body, lambda app, r: self.answered(app, words),
                 failed=self.refused)

    def answered(self, app, words):
        """Answered (or answered already): back to the case, which says so."""
        if self in app.stack:
            while app.stack[-1] is not self:
                app.pop()
            app.pop()
        self.case_view.note = words
        app.refresh_soon()

    def refused(self, app, e):
        if e.status == 410:    # gone: answered meanwhile (another device, the push), as the page reads it
            self.answered(app, "already answered")
        else:
            self.note = e.message


class QuestionView(PromptView):
    """A question prompt, one question at a time: a number picks an option (a pick-one moves on; a pick-any toggles, and
    Enter moves on), o gives your own words, d is the page's "Don't answer" (a deny), Esc goes back a question. The last
    answer sends them all."""

    def __init__(self, case_view, p):
        super().__init__(case_view, p)
        self.qs = [q for q in p.get("questions") or [] if isinstance(q, dict)]
        self.i, self.picks, self.texts = 0, [[] for _ in self.qs], [None for _ in self.qs]

    def frame(self, app, width, height):
        p = self.p
        head = hard_wrap([(term.safe("prompt %s on case %s: question %d of %d" % (p.get("id"), p.get("case"),
                                                                                  self.i + 1, len(self.qs))), "bold")],
                         width)
        if not self.qs:
            return fit(head, [("No question came with it: d denies it.", None)], [("d deny · Esc back", "dim")],
                       height, 0)[0]
        q = self.qs[self.i]
        body = [(term.safe(q["header"]), "dim")] if q.get("header") else []
        body.append((term.safe("%s (%s)" % (q.get("question"), "pick any" if q.get("multiSelect") else "pick one")), "bold"))
        for n, o in enumerate(o for o in q.get("options") or [] if isinstance(o, dict)):
            label = str(o.get("label") if o.get("label") is not None else "")
            mark = "[x]" if label in self.picks[self.i] else "[ ]"
            body.append((term.safe("%s %d %s%s" % (mark, n + 1, label, ": %s" % o["description"] if o.get("description")
                                                    else "")), None))
        if self.texts[self.i]:
            body.append((term.safe("your words: %s" % self.texts[self.i]), None))
        keys = "1-9 pick · o your own words · %sd don't answer · Esc back" % (
            "Enter next · " if q.get("multiSelect") else "")
        return fit(head, hard_wrap(body, width), _note_lines(self.note, width) + [(keys, "dim")], height, 0)[0]

    def key(self, app, k):
        if self.busy:
            return
        if not self.qs:
            super().key(app, k if k in ("d", "esc") else "")
            return
        q = self.qs[self.i]
        labels = _labels(q)
        if k.isdigit() and 0 < int(k) <= len(labels):
            label = labels[int(k) - 1]
            self.texts[self.i] = None
            if not q.get("multiSelect"):
                self.picks[self.i] = [label]
                self.next(app)
            elif label in self.picks[self.i]:
                self.picks[self.i].remove(label)
            else:
                self.picks[self.i].append(label)
        elif k == "enter" and q.get("multiSelect"):
            if self.picks[self.i] or self.texts[self.i]:
                self.next(app)
            else:
                self.note = "Still to answer: pick an option, or o for your own words."
        elif k == "o":
            app.push(AskView("Your own words for: %s" % q.get("question"), self.own, line=True))
        elif k == "d":
            app.push(AskView("Don't answer prompt %s: a reason, if you like (Claude reads it). Enter sends it."
                             % self.p.get("id"), lambda app, text: self.answer(app, {"allow": False, **(
                                 {"message": text.strip()} if text.strip() else {})}, "Denied."), line=True))
        elif k == "esc":
            if self.i:
                self.i -= 1
            else:
                app.pop()

    def own(self, app, text):
        if text.strip():
            self.texts[self.i], self.picks[self.i] = text, []
            self.next(app)

    def next(self, app):
        self.note = ""
        if self.i + 1 < len(self.qs):
            self.i += 1
            return
        self.answer(app, {"allow": True, "answers": question_answers(self.qs, self.picks, self.texts)}, "Sent.")


class ToolsView(View):
    """The tools as /api/tools gives them, in the page's order; Enter opens one's form."""

    def __init__(self):
        super().__init__()
        self.tools, self.at, self.index = None, None, 0

    def refresh(self, app):
        if self.tools is None:    # the list once: it changes when a tool is installed, not with the status
            try:
                self.tools = sorted((t for t in app.client.get_json("/api/tools") if isinstance(t, dict)),
                                    key=lambda t: (t.get("order") or 0, str(t.get("name"))))
                app.blip = ""
            except cli.Fail as e:
                app.blip = "hk: %s (trying again)" % e.message

    def frame(self, app, width, height):
        tools = self.tools or []
        names = [t.get("name") for t in tools]
        self.index = names.index(self.at) if self.at in names else max(0, min(self.index, len(tools) - 1))
        self.at = names[self.index] if tools else None
        body = []
        for i, t in enumerate(tools):
            what = ("off: %s" % t["off"] if t.get("off") else "broken: %s" % t["error"] if t.get("error")
                    else "changes" if t.get("changes") else "confirm" if t.get("needs_confirm") else "reads")
            line = term.safe("%s %s · %s · %s" % (">" if i == self.index else " ", t.get("name"), what,
                                                 t.get("title") or ""))
            body.append((term.clip(line, width), "reverse" if i == self.index else None))
        foot = []
        if tools:
            foot = hard_wrap([(term.safe(tools[self.index].get("description") or ""), "dim")], width)[:3]
        foot += _note_lines(app.blip or self.note, width) + [("↑↓ move · Enter fill and run · Esc back · q quit", "dim")]
        head = [("Tools", "bold")]
        room = max(1, height - len(head) - len(foot))
        return fit(head, body, foot, height, max(0, self.index - room + 1))[0]

    def key(self, app, k):
        tools = self.tools or []
        step = {"down": 1, "j": 1, "up": -1, "k": -1, "pgdn": 10, "pgup": -10}.get(k)
        if step is not None and tools:
            self.index = max(0, min(len(tools) - 1, self.index + step))
            self.at = tools[self.index].get("name")
        elif k == "esc":
            app.pop()
        elif k == "enter" and tools:
            t = tools[self.index]
            hosts = t.get("hosts")
            if t.get("off") or t.get("error"):
                self.note = "%s is %s" % (t.get("name"), "off: %s" % t["off"] if t.get("off") else "broken: %s" % t["error"])
            elif not hosts:
                self.note = "%s runs on no host." % t.get("name")
            else:
                every = [h.get("name") for h in app.status.get("hosts") or [] if isinstance(h, dict)]
                app.push(FormView(t, every if hosts == "any" else [str(h) for h in hosts]))


class FormView(View):
    """A tool's form, one field a line: the host when it runs on several, then its parameters as the page fills them
    (initial_value). Up and Down move between fields, Enter runs it (after one confirm for a tool that changes something
    or takes one)."""
    polls = False
    typing = True

    def __init__(self, tool, hosts):
        super().__init__()
        self.tool, self.hosts = tool, hosts
        params = [(n, p) for n, p in (tool.get("params") or {}).items() if isinstance(p, dict)]
        self.fields = ([("host", "one of: %s" % ", ".join(hosts))] if len(hosts) > 1 else []) + [
            (n, " · ".join(x for x in ("|".join(map(str, p["choices"])) if p.get("choices") else str(p.get("type") or ""),
                                       str(p.get("description") or ""),
                                       "default %s" % p["default"] if p.get("default") else "") if x)) for n, p in params]
        self.values = ([""] if len(hosts) > 1 else []) + [initial_value(p) for _, p in params]
        self.i = 0

    def frame(self, app, width, height):
        t = self.tool
        head = [(term.safe("Run %s%s" % (t.get("title") or t.get("name"),
                                         " on %s" % self.hosts[0] if len(self.hosts) == 1 else "")), "bold")]
        body = []
        for i, ((name, hint), value) in enumerate(zip(self.fields, self.values)):
            body.append(((">" if i == self.i else " ") + term.safe(" %s: %s" % (name, value)) + ("_" if i == self.i else ""),
                         "bold" if i == self.i else None))
            if hint:
                body.append(("    " + term.safe(hint), "dim"))
        if not self.fields:
            body.append(("No parameters.", "dim"))
        foot = _note_lines(self.note, width) + [("↑↓ field · type to edit · Enter run · Esc back", "dim")]
        return fit(hard_wrap(head, width), hard_wrap(body, width), foot, height, 0)[0]

    def key(self, app, k):
        if k == "esc":
            app.pop()
        elif k in ("down", "tab") and self.fields:
            self.i = (self.i + 1) % len(self.fields)
        elif k in ("up", "backtab") and self.fields:
            self.i = (self.i - 1) % len(self.fields)
        elif k == "enter":
            self.submit(app)
        elif not self.fields:
            return
        elif k == "backspace":
            self.values[self.i] = self.values[self.i][:-1]
        elif k == "ctrl-u":
            self.values[self.i] = ""
        elif len(k) == 1:
            self.values[self.i] += k

    def submit(self, app):
        t = self.tool
        several = len(self.hosts) > 1
        host = self.values[0].strip() if several else self.hosts[0]
        values = {name: v for (name, _), v in zip(self.fields[several:], self.values[several:])}
        req = form_request(t, host, values)
        title = "%s on %s" % (t.get("name"), host or "?")

        def run(app):
            app.push(RunView(app, title, req))
        if t.get("changes") or t.get("needs_confirm"):
            words = confirm_words({"tool": t.get("name"), "host": host, "args": req["args"]})
            app.push(AskView(words, lambda app: (req.update(confirm=True), run(app))))
        else:
            run(app)


# -- the loop -------------------------------------------------------------------------------------------

class App:
    """The views on a stack, the status they draw from, and the loop: refresh what the top view follows, draw it, take
    keys and the jobs' events. Every request runs on a job thread but the reads a refresh makes."""

    def __init__(self, client, screen, status):
        self.client, self.screen, self.status = client, screen, status
        self.stack = [ListView()]
        self.blip = ""    # why the last read failed, until one works: shown, and the view keeps trying
        self.next_poll = time.monotonic() + INTERVAL_S
        self.history = cli.history_values(client)
        self.color = cli.want_color("auto")
        self.events = queue.SimpleQueue()
        self.wake_r, self.wake_w = os.pipe()
        os.set_blocking(self.wake_r, False)
        os.set_blocking(self.wake_w, False)

    # what views call
    def push(self, view):
        self.stack.append(view)
        self.refresh_soon()

    def pop(self):
        self.stack.pop()
        self.refresh_soon()

    def refresh_soon(self):
        self.next_poll = 0.0

    def read_status(self):
        try:
            self.status = self.client.get_json("/api/status")
            self.blip = ""
        except cli.Fail as e:    # a blip once it is running: keep trying, as --watch does
            self.blip = "hk: %s (trying again)" % e.message

    def tools(self, view):
        """/api/tools, for a confirm's words; [] when it can't be read (the words then name the tool and its arguments)."""
        try:
            return self.client.get_json("/api/tools")
        except cli.Fail as e:
            view.note = "hk: %s" % e.message
            return []

    def job(self, view, work):
        """`work(emit)` on a thread of its own; each event it emits, and a Fail it raises as ("fail", None, Fail), goes
        to `view.feed` in the loop, while the view is still open. A request left goes on, on the server."""
        def run():
            try:
                work(lambda event: self._event(view, event))
            except cli.Fail as e:
                self._event(view, ("fail", None, e))
            except Exception as e:    # a bug here must not end the view: say it where the answer would be
                self._event(view, ("fail", None, cli.Fail(1, "%s: %s" % (type(e).__name__, e))))
        threading.Thread(target=run, name="hk-tui-job", daemon=True).start()

    def post(self, view, path, body, then, failed=None, timeout=cli.GET_TIMEOUT_S):
        """POST `body` to `path` on a job: `then(app, answer)`, or on a refusal `failed(app, Fail)` (else its words go to
        the view's note)."""
        view.busy = True

        def work(emit):
            try:
                answer = self.client.post_json(path, body, timeout=timeout)
            except cli.Fail as e:
                if failed is None:
                    raise
                emit(("answer", lambda app, _, e=e: failed(app, e), None))    # `e` itself: the name goes with the block
                return
            emit(("answer", then, answer))
        self.job(view, work)

    def _event(self, view, event):
        self.events.put((view, event))
        try:
            os.write(self.wake_w, b"j")
        except OSError:    # the pipe is full of wake-ups already
            pass

    # the loop
    def draw(self):
        width, height = self.screen.size()
        lines = self.stack[-1].frame(self, width, height)
        self.screen.show([text if style == RAW else term.paint(term.clip(text, width), style, self.color)
                          for text, style in lines[:height]])

    def loop(self, keys):
        while self.stack:
            top = self.stack[-1]
            if top.polls and time.monotonic() >= self.next_poll:
                top.refresh(self)
                self.next_poll = time.monotonic() + INTERVAL_S
            self.draw()
            wait = max(0.0, self.next_poll - time.monotonic()) if self.stack[-1].polls else None
            try:
                typed = keys.read(wait)
            except EOFError:
                return
            for k in typed:
                if not self.stack:
                    break
                view = self.stack[-1]
                if k == "q" and not view.typing:
                    self.stack = []
                else:
                    view.key(self, k)
            while True:
                try:
                    view, event = self.events.get_nowait()
                except queue.Empty:
                    break
                if view in self.stack:    # a view that was left drops what comes for it
                    view.feed(self, event)

    def run(self):
        signal.set_wakeup_fd(self.wake_w, warn_on_full_buffer=False)    # a signal wakes the loop: a resize redraws
        signal.signal(signal.SIGINT, self._quit)
        signal.signal(signal.SIGTERM, self._quit)
        signal.signal(signal.SIGTSTP, self._stop)
        signal.signal(signal.SIGWINCH, lambda *_: None)
        try:
            self.screen.enter()
            self.loop(Keys(self.screen.fd_in, self.wake_r))
        finally:
            self.screen.leave()
        return 0

    def _quit(self, signum, frame):
        """Ctrl-C and SIGTERM: the terminal back, and out at once: unwinding through a half-read answer helps no one,
        and the jobs' requests go on, on the server."""
        self.screen.leave()
        os._exit(0)

    def _stop(self, signum, frame):
        """Ctrl-Z: the terminal back, stopped as SIGTSTP stops, and on `fg` the view again, drawn whole."""
        self.screen.leave()
        signal.signal(signal.SIGTSTP, signal.SIG_DFL)
        os.kill(os.getpid(), signal.SIGTSTP)    # stopped here until SIGCONT
        signal.signal(signal.SIGTSTP, self._stop)
        self.screen.enter()


def main(client, argv):
    found, extra = cli.split_options(argv, USAGE)
    if found.get("--help"):
        cli.say(HELP + "\n")
        return 0
    if extra:
        raise cli.UsageError("unexpected argument: %s" % extra[0], USAGE)
    if not (os.isatty(0) and os.isatty(1)):
        raise cli.Fail(2, "hk tui needs a terminal: hk dashboard and hk status print without one")
    status = client.get_json("/api/status")    # the first read: housekeepd not answering stops here, as --watch does
    return App(client, Screen(0, 1), status).run()

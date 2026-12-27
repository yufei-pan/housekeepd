"""`hk tui`: housekeepd in one terminal, made for zellij's web client (docs/design.md, hk tui).

A list of what needs you, the notes, housekeepd's agent turns and the other open cases, which follows the status every
2 s; the dashboard; one item with its taps; and the tools. Every screen is a function of what the server sent (the
status, a case's detail, the tool list) to (text, style) lines, as term.py's are, so tests feed it fixtures. Every
action is a route the page and `hk` already use, with the page's payloads, and a refused one shows the server's words:
nothing here decides what the server answers (RULES principle 10).

Only Enter sends. A number (1 to 9) or Tab marks a tap, and Enter sends the marked one, only while the last frame drew
it in the window (a number and Enter typed together send at once); a confirm is a typed line that goes ahead on `y` and
Enter. So no key but Enter posts anything or runs `zellij`, and text typed or pasted with no line break in it (zellij's
web client on a touch device sends a paste as single characters, with no paste marks) can only mark, scroll, open a
view or quit. The list's cursor and the mark hold the item's and the tap's identity (`tool|host|key`
for a finding, a case's id, as the page keys them; a tap's kind, label and data), never a row number, so a refresh that
moves things keeps them on what they named or lets go. A key that opens or closes a view ends the keys read with it.
No frame is drawn over a confirm, a typed line or a run's output: those views don't follow the status. Text the terminal
marks as pasted (bracketed paste) is never typed keys: a typed field takes it as text while every other view drops it
with a note.

A frame is one fixed head row (two on the list), one window that scrolls, and one keys row: everything that grows (an
item's lines and its taps, a confirm's words and its typed line, a form's fields, a run's output) is a row of the
window, so only `fit` cuts, and each view names the row the window scrolls to (the cursor, the marked tap, the typed
line, a run's end). A note takes the window's last rows until the next key.

Keys come through termios in cbreak mode, so Ctrl-C and Ctrl-Z stay signals; the view is on the alternate screen with the
cursor hidden and autowrap off (cli.WATCH_ON). Every way out (q, Ctrl-C, SIGTERM, SIGQUIT, SIGHUP, an error) puts the
terminal back, and so does Ctrl-Z, until `fg`. Stdlib only: no curses, whose screen would be a second renderer of what
term.py draws."""
import codecs
import os
import queue
import re
import select
import shlex
import signal
import subprocess
import termios
import threading
import time
import tty
from dataclasses import dataclass

from hkcore import cli, term
from hkcore.blocks import bidi_escaped

USAGE = "Usage: hk tui"
HELP = """%s

A full-screen view of housekeepd for a terminal, kept up to date every 2 s:
  the list      what needs you (prompts, warn and fail findings, cases), the notes, housekeepd's agent turns and the
                other open cases, each under its own heading (Needs you, Notes, housekeepd's agent, Other open
                cases). Up/Down or j/k move, Enter opens, d the dashboard (whole, and it scrolls), t the tools, q quits.
  an item       a finding: its line, its taps, then its card. A case: its conversation with the prompts that wait on
                it, its taps, then what hk show prints. A number (1-9) or Tab marks a tap and Enter sends it: no other
                key sends anything. A fix button, Expected, an Allow, an Accept and a tool that changes something ask
                once, naming what they are about to do: type y, Enter. A command prompt has an Allow and a Deny tap
                (Deny takes a reason; a question is answered with hk prompt N answer). Open the conversation opens it
                in a new zellij tab, run by your own shell:
                between turns the page's resume command, during one `hk ask --case N`, which follows it (outside
                zellij it shows the command). f unfolds a case's tool outputs. Up/Down and PgUp/PgDn scroll, Esc
                goes back.
  the tools     pick one, fill its parameters (Up/Down between them), Enter runs it; one that changes something asks
                once, and a tool marked "page only" runs only from the page. A run's output shows as it comes; Esc
                goes back and the run goes on.
A paste goes into a field (a tool's parameter, a reason, a confirm's line) and is dropped anywhere else.
Made for, and checked only in, zellij's web client: another terminal works if it happens to, and a problem there is
fixed only when someone reports it (docs/limitations.md).
Exit: 0 left with q or Ctrl-C, 2 not a terminal or a wrong command line, 3 housekeepd not answering.""" % USAGE

INTERVAL_S = 2.0    # between refreshes: the dashboard's own --watch interval (cli.parse_dashboard)
ESC_WAIT_S = 0.1    # how long a lone Esc waits for the rest of an arrow key's bytes: vim's ttimeoutlen default
ZELLIJ_TIMEOUT_S = 10    # `zellij action` answered in 0.01 s (query-tab-names, 3 runs, 2026-11-16, on a loaded host):
#   this only stops a wedged session server from freezing the view
TURN_STATES = cli.ASK_ACTIVE + ("limited",)    # a turn is going, or due once a limit lifts: the tab follows it (hk ask)
TAP_KEYS = tuple("123456789")    # the keys that mark a tap: no isdigit(), which takes "²" (int() raises) and "０" (0)
YES = ("y", "yes")    # what a confirm's typed line goes ahead on, in any case, with Enter
PASTE_DROPPED = "Pasted text is dropped here: paste into a field."
ALT_ON, ALT_OFF = "\x1b[?1049h", "\x1b[?1049l"
PASTE_ON, PASTE_OFF = "\x1b[?2004h", "\x1b[?2004l"    # the terminal marks pasted text, so a paste is never taken for keys
PASTE_START, PASTE_END = "\x1b[200~", "\x1b[201~"    # the marks, which come around the pasted text
RAW = "raw"    # a line's style when it is painted and as wide as the screen already (the dashboard's)
NEED, NOTES, TURNS, OTHER = "Needs you", "Notes", "housekeepd's agent", "Other open cases"
CASE_TAPS = {"resolve": "Resolve", "noise": "Noise", "should-push": "Should have pushed", "expected": "Expected",
             "accept": "Accept", "task": "Make it a task", "dismiss": "Dismiss"}    # the page's words for each verb
OPEN_TAP = "Open the conversation"
LIST_KEYS = "↑↓ move · Enter open · d dashboard · t tools · q quit"
DASH_KEYS = "↑↓ scroll · Esc back · q quit"
TOOLS_KEYS = "↑↓ move · Enter open its form · Esc back · q quit"    # the form's own keys row says Enter there runs
FORM_KEYS = "↑↓ field · type to edit · Enter run · Esc back"
NO_FIELDS_KEYS = "↑↓ scroll · Enter run · Esc back · q quit"    # no typed line: q quits, the arrows scroll
ITEM_KEYS = "1-9 or Tab mark · Enter send · ↑↓ scroll · Esc back · q quit"
CASE_KEYS = "1-9 or Tab mark · Enter send · f unfold · ↑↓ scroll · Esc back · q quit"
LINE_KEYS = "Enter send · Esc back · ↑↓ scroll"
CONFIRM_KEYS = "y and Enter: yes · Enter or Esc: no · ↑↓ scroll"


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
    (`claude.agent.turns`), then every other open case (the page's Cases), each case at most once among the case rows (a
    case shown by its prompt, its turn or its finding has no case row of its own, unless it needs you with no prompt
    waiting: then it is a Needs you row)."""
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
    """What a case is, as `hk cases` says it: a task, an idea, Claude Code's label, else its kind as the server names it
    (the page words some kinds differently: app.js caseMeta, KIND_LABEL)."""
    if c.get("kind") == "suggestion" and c.get("idea") in ("task", "new"):
        return "task" if c["idea"] == "task" else "idea"
    return str(c.get("claude_label") or c.get("kind") or "case")


def row_line(row, width, color=True, hues=None):
    """(safe text, style) of one row, cut to `width`: a finding's case tag is kept whole, as the dashboard keeps it. A
    finding's and a case's host has its colour of `hues`."""
    it = row.item
    if row.kind == "finding":
        return term.clip(term._tagged(it, width, True, color, hues), width), term.LEVEL_STYLE.get(it.get("level"), None)
    if row.kind == "prompt":
        text = "prompt %s: %s · case %s on %s: %s" % (it.get("id"), it.get("say") or "", it.get("case"), it.get("host"),
                                                      it.get("title") or "")
        return term.clip(term.safe(text), width), "yellow"
    if row.kind == "turn":
        text = "case %s %s: %s" % (it.get("case"), it.get("words") or it.get("state") or "", it.get("title") or "")
        return term.clip(term.safe(text), width), "yellow" if it.get("state") == "waiting" else None
    text = term._case_line(it, hues) + term.safe("" if row.group == NEED else " · " + _case_meta(it))
    return term.clip(text, width), term._case_style(it)


def list_head(status):
    """The list's head: the verdict, and the line that says which tools are off, when one does."""
    verdict = (status.get("verdict") or {}).get("text") if isinstance(status.get("verdict"), dict) else ""
    head = [(term.safe(verdict or "All good"), "bold")]
    if status.get("tools_off_line"):
        head.append((term.safe(status["tools_off_line"]), "dim"))
    return head


def list_body(rows, index, width, color=True, hues=None):
    """The list's body: each group under its heading with its rows numbered, the row at `index` marked; and that
    row's place in the body, which the window scrolls to."""
    digits = len(str(len(rows))) if rows else 1
    body, at, group = [], None, None
    for i, row in enumerate(rows):
        if row.group != group:
            group = row.group
            body.append(("", None))
            body.append((group + ":", "bold"))
        lead = "%s%*d " % ("> " if i == index else "  ", digits, i + 1)
        # the marked row is drawn reversed, where a colour of its own would be a block over the name
        text, style = row_line(row, max(1, width - len(lead)), color, None if i == index else hues)
        if i == index:
            at = len(body)
            style = " ".join(s for s in ("reverse", style) if s)
        body.append((lead + text, style))
    if not rows:
        body = [("", None), ("Nothing is open.", "dim")]
    return body, at


def fit(head, body, foot, height, scroll):
    """(the frame's lines, the scroll used, the page a PgDn moves): `head`, then `body` from line `scroll` in the rows
    left, then `foot` at the bottom. A body cut at the bottom ends in a "… N more lines" row, so a cut is never silent
    (a command whose last line is hidden would be allowed unseen); that row is why a page is one row less than the room.
    A screen too short keeps the head and cuts the rest from the bottom; a body left one row shows the marker alone (the
    line it hides is counted), and one left none is hidden whole: no one runs a pane that short."""
    room = max(0, height - len(head) - len(foot))
    scroll = max(0, min(scroll, len(body) - room))
    shown = body[scroll:scroll + room]
    below = len(body) - scroll - room
    if below > 0 and room > 0:
        shown = shown[:-1] + [("… %d more lines" % (below + 1), "dim")]
    lines = head + shown
    lines += [("", None)] * (height - len(foot) - len(lines))
    return (lines + foot)[:height], scroll, max(1, room - 1)


def show_at(at, room):
    """The scroll of a body of `room` rows that shows its line `at`: as the last row, or just above fit's marker."""
    return max(0, at - max(room, 2) + 2)


def into_view(at, top, room, lead=0):
    """The scroll nearest `top` that shows body line `at` in `room` rows: unchanged when it shows already. Scrolling up
    to it shows the `lead` lines above it too (a group's heading), as far as the room leaves `at` in view."""
    if at - lead < top:
        return max(0, at - min(lead, max(0, room - 2)))
    return max(top, show_at(at, room))


def scroll_step(k, page, typing=False):
    """How far key `k` moves a scrolling view (a huge step is the start or the end), or None. In a view that is typed
    into, the letters are text: only the arrows and the page keys scroll."""
    letters = {} if typing else {"j": 1, "k": -1, "g": -10 ** 9, "G": 10 ** 9}
    return {"down": 1, "up": -1, "pgdn": page, "pgup": -page, "home": -10 ** 9, "end": 10 ** 9, **letters}.get(k)


def hard_wrap(lines, width):
    """(text, style) lines cut into pieces of at most `width` columns, at any character: nothing is folded or lost (a
    command, a table and a log keep every space). A colour span cut across pieces is coloured where its marks are, so a
    span wider than the screen leaves the pieces between its first and its last plain (term.wrap carries it over; a
    log line that wide in one colour span is not worth the code here)."""
    out = []
    for text, style in lines:
        while True:
            piece, text = term._split_word(text, max(1, width))
            out.append((piece, style))
            if not text:
                break
    return out


def titled(title, width, style="bold"):
    """A view's head row (`title`, clipped to the width when it is drawn) and the rows its body opens with: the title
    whole, wrapped, when it is too long for its row."""
    return [(title, style)], (hard_wrap([(title, style)], width) if term.vwidth(title) > width else [])


def note_rows(note, width, window):
    """A note on as many rows as it takes, up to the whole `window`: a longer one is cut by fit's own marker."""
    lines = hard_wrap([(term.safe(line), "yellow") for line in term.lines(note)], width) if note else []
    return fit([], lines, [], window, 0)[0] if len(lines) > window else lines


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


def finding_lines(f, status, width):
    """A finding's own lines: its line, what it is and since when, the why of its case."""
    now = status.get("generated") or time.time()
    out = [(term._tagged(f, 10 ** 6, True, hues=term._hues(status)), term.LEVEL_STYLE.get(f.get("level")))]
    out.append((term.safe("%s · %s · open %s" % (f.get("level"), f.get("tool"), _age(f.get("since"), now))), "dim"))
    why = next((c.get("why") for c in status.get("open_cases") or [] if isinstance(c, dict)
                and c.get("id") == f.get("case") and c.get("why")), None)
    if why:
        out.append((term.safe("Why: %s" % why), None))
    return hard_wrap(out, width)


def card_lines(f, status, width, history=None, color=True):
    """The text of the card that shows a finding: its heading with the host and the section's age, then the section."""
    card = card_of(status, f.get("tool"), f.get("host"))
    if not card:
        return []
    now = status.get("generated") or time.time()
    title, sec = card
    hues = term._hues(status)
    out = hard_wrap([(term._named(title, hues) + " · " + term._named(sec.get("host"), hues) + " · "
                      + (_age(sec.get("updated"), now) if sec.get("updated") else "no data"), "bold")], width)
    if sec.get("grey"):
        out += hard_wrap([(term.safe("○ " + str(sec["grey"])), "grey")], width)
    if sec.get("markdown"):
        out += term.section_lines(sec, width, history, color, hues=hues)
    return out


def agent_lines(c):
    """A case's conversation: its state, what runs, the limit, and the prompts that wait (whole, from the detail)."""
    a = c.get("agent") if isinstance(c.get("agent"), dict) else None
    if not a or not (a.get("state") or a.get("session") or a.get("prompts")):
        return []
    out = [("Claude Code: %s" % term.safe(a.get("state") or "idle"), "bold")]
    if a.get("working"):
        out.append((term.safe(a["working"]), "dim"))
    tool = (a.get("live") or {}).get("tool") if isinstance(a.get("live"), dict) else None
    if isinstance(tool, dict):
        out.append((term.safe("running: %s" % (term.lines(str(tool.get("text") or "")) or [""])[0]), "dim"))
    if a.get("helpers"):
        out.append((term.safe(a["helpers"]), "dim"))
    if a.get("limit_text"):
        out.append((term.safe(a["limit_text"]), "dim"))
    if not a.get("enabled") and a.get("why"):
        out.append((term.safe(a["why"]), "dim"))
    for p in a.get("prompts") or []:
        if isinstance(p, dict):    # a question's block says how to answer it: hk prompt N answer
            out += [(line, "yellow") for line in term.prompt_block(p)]
    return out


# -- taps and what they send --------------------------------------------------------------------------

@dataclass
class Tap:
    """One numbered tap: `label` as the page words it, `kind` what it does, `data` what it needs. Its identity, which a
    mark holds, is all three."""
    label: str
    kind: str
    data: object = None

    def id(self):
        return self.kind, self.label, self.data


def _page_only(a):
    return str(a.get("tool")).lower() in term.PAGE_ONLY


def finding_taps(f):
    """A finding's taps, as its row on the page has them (app.js findingEl): the fix buttons the server sent (but one of a
    tool only the page runs: page_only_lines), Look into it where `look`, a note's Dismiss where `dismiss` (of its cases,
    or of the finding itself when it has none); then Open case N when it has one case."""
    taps = [Tap(a["label"], "button", a) for a in f.get("actions") or []
            if isinstance(a, dict) and a.get("label") and a.get("tool") and not _page_only(a)]
    if f.get("look") is True:
        taps.append(Tap("Look into it", "look", f.get("id")))
    many = f.get("cases")
    ids = [i for i in (many if isinstance(many, list) else [f.get("case")]) if _case_id(i)]
    if f.get("dismiss") is True and _case_id(f.get("case")) and ids:
        taps.append(Tap("Dismiss", "dismiss-note", ids))
    elif f.get("dismiss") is True and not ids and _case_id(f.get("id")):
        taps.append(Tap("Dismiss", "dismiss-finding", f["id"]))
    if len(set(ids)) == 1:
        taps.append(Tap("Open case %d" % ids[0], "open-case", ids[0]))
    return taps


def page_only_lines(f):
    """A finding's fix buttons of a tool only the page runs (cli.know_tools), drawn as hk draws them: "[label] (only
    on the page)", with no number, since the CLI token's run of one is refused."""
    return [("  " + term.safe(term.run_command(str(a["tool"]), a.get("host"), a.get("args") or {}, a["label"])), "dim")
            for a in f.get("actions") or []
            if isinstance(a, dict) and a.get("label") and a.get("tool") and _page_only(a)]


def _reasoned(c):
    """A Dismiss with an optional reason: what the scout filed (app.js caseEls `reasoned`), which reads the reason."""
    return c.get("source") == "scout" and c.get("kind") != "scout" and "dismiss" in (c.get("taps") or [])


def prompt_taps(c):
    """Allow and Deny for each command prompt that waits on case `c` (from its detail), as the page has them: Allow
    unless the server says the prompt is cut (`cut`) or that what would run differs (`allow_why`). A question is
    answered with `hk prompt N answer` (its lines say so)."""
    a = c.get("agent") if isinstance(c.get("agent"), dict) else {}
    taps = []
    for p in a.get("prompts") or []:
        if not isinstance(p, dict) or p.get("kind") == "question" or not _case_id(p.get("id")):
            continue
        if not (p.get("cut") or p.get("allow_why")):
            taps.append(Tap("Allow prompt %d" % p["id"], "allow", p["id"]))
        taps.append(Tap("Deny prompt %d" % p["id"], "deny", p["id"]))
    return taps


def allow_words(p):
    """The confirm of an Allow: the command it lets run, whole, its lines indented as the case shows them. A number is typed
    for what was on the screen, and a refresh can have brought another prompt since."""
    return "\n".join(["Allow prompt %d?" % p["id"], "%s:" % (p.get("say") or "Claude wants to run")]
                     + ["    " + line for line in term.lines(str(p.get("shown") or ""))])


def accept_words(c):
    """The confirm of an Accept, naming the suggestion: the number may have been read as a prompt's tap, which turns
    into Accept once that prompt is answered elsewhere."""
    return "Accept case %d? Claude carries it out:\n    %s" % (c["id"], c.get("title") or "")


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


def tap_rows(taps, mark, width):
    """The taps one a row, `[1] Resolve`, the marked one drawn as the list's marked row; and the marked row's place. Only
    the first nine have a number, since no key types a tenth (`[10]` would be read as 1 then 0): Tab reaches the rest."""
    rows, at = [], None
    for i, t in enumerate(taps):
        marked = t.id() == mark
        if marked:
            at = len(rows)
        number = "[%d] " % (i + 1) if i < len(TAP_KEYS) else ""
        rows += hard_wrap([("%s%s%s" % ("> " if marked else "  ", number, term.safe(t.label)),
                            "reverse bold" if marked else "bold")], width)
    return rows, at


def button_request(a, f):
    """What a finding's button posts to /api/run (app.js runAction): `confirm` (never stood in for by `for`), and
    `for`, the finding it fixes; neither for one that only reads (`reads`), which fixes nothing."""
    req = {"tool": a["tool"], "args": a.get("args") or {}}
    if a.get("host"):
        req["host"] = a["host"]
    if a.get("reads") is True:
        return req
    req["confirm"] = True
    req["for"] = {"tool": str(f.get("tool") or ""), "host": str(f.get("host") or ""), "key": str(f.get("key") or "")}
    return req


def form_request(tool, host, values):
    """What the Tools form posts (app.js toolEl): each field trimmed, an empty one left to the tool's default, the host,
    `detail` and `by_hand` (the user's own word); `confirm` is added once it is given."""
    args = {name: v.strip() for name, v in values.items() if v.strip()}
    return {"tool": tool["name"], "host": host, "args": args, "detail": True, "by_hand": True}


def _flat(text):
    """`text` on one line, as md.js's flat(): first every control character and separator a space, each run of spaces
    one; then the rest of blocks.BIDI (bidi marks and overrides, the tag block) written out as escapes."""
    return bidi_escaped(" ".join(term._CONTROL.sub(" ", str(text)).split()))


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


def offer_lines(offer):
    """A run's safe-list offer, which the CLI token gets without its code (so with no button): the server's words, then
    its button's name and where to approve it."""
    return [term.safe(offer.get("words") or ""), term.safe("%s: on the page, or hk safe approve %s"
                                                          % (offer.get("button") or "Approve", offer.get("id")))]


def open_command(cid, agent):
    """The command that opens case `cid`'s conversation, or None when it has none yet. During a turn (or one due once a
    limit lifts) `hk ask --case N`, which follows it and never writes to it; between turns the page's own resume
    command, built by the server (`resume_cmd`), which is the conversation itself."""
    agent = agent if isinstance(agent, dict) else {}
    if agent.get("state") in TURN_STATES:
        return shlex.join(["hk", "ask", "--case", str(cid)])
    if isinstance(agent.get("resume_cmd"), str) and agent["resume_cmd"]:
        return agent["resume_cmd"]
    return None


def tab_argv(cid, command):
    """zellij's command for a new tab of the session this runs in, named for the case, running the shell `command` the
    way a tab the user opens by hand runs one: in their own interactive shell (`$SHELL -ic`; without `SHELL`,
    `/bin/sh -ic`, which reads no rc file), whose rc file (`~/.bashrc` for bash) sets what `hk` and `claude` need
    (PATH, and the variables of the account Claude Code runs under). A tab's command is started with the environment of
    the zellij server, not of the caller, so passing PATH alone (`env PATH=...`) would still drop the rest."""
    return ["zellij", "action", "new-tab", "--name", "case %d" % cid, "--", os.environ.get("SHELL") or "/bin/sh", "-ic",
            command]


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
        self.put(ALT_ON + cli.WATCH_ON + PASTE_ON)
        self.shown = None    # whatever the screen holds now, the next frame is written whole

    def leave(self):
        saved, self.saved = self.saved, None
        if saved is None:
            return
        self.put(PASTE_OFF + cli.WATCH_OFF + ALT_OFF)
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
            return max(term.MIN_WIDTH, s.columns), s.lines or 24    # 0 lines: a size nobody set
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
    that starts no sequence is "esc"; a sequence not listed (a focus or mouse report) is nothing; any other whitespace
    character (a no-break space, U+2028, a form feed: what a web page's text carries) is a space, as paste_text takes
    it, and any other control character is nothing."""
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
            keys.append(CONTROL_NAMES.get(c, c if c.isprintable() else " " if c.isspace() else None))
        i += 1
    return [k for k in keys if k]


@dataclass
class Paste:
    """Text the terminal marked as pasted (bracketed paste): never keys, whatever it holds."""
    text: str


def paste_text(text):
    """What a typed field takes of pasted `text`: every whitespace character a space (a line break, a tab, and what a web
    page carries: a no-break space, U+2028, a vertical tab; CR LF is one space), any other control character nothing."""
    return "".join(c for c in re.sub(r"\r\n|\s", " ", text) if c.isprintable())


class Keys:
    """Keys from the terminal, and the wake-ups (signals, a job's event) that come through `wake`. A paste, however many
    reads it takes, comes as one `Paste` once its end mark is in."""

    def __init__(self, fd, wake):
        self.fd, self.wake = fd, wake
        self._decode = codecs.getincrementaldecoder("utf-8")("replace").decode
        self._paste = None    # the chunks of a paste whose end mark has not come yet, else None
        self._held = ""    # the cut-off start of that end mark, which the next read finishes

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
        if self._paste is None and _PARTIAL.search(text) and select.select([self.fd], [], [], ESC_WAIT_S)[0]:
            text += self._take()    # an arrow key, or a paste's start mark, whose bytes came in two reads
        return self._scan(text)

    def _scan(self, text):
        """The keys and pastes in `text`, which goes on from where the last read stopped: a paste's body is whatever lies
        between its marks, and none of it is a key."""
        out, text, self._held = [], self._held + text, ""
        while text:
            if self._paste is None:
                at = text.find(PASTE_START)
                out += parse_keys(text if at < 0 else text[:at])
                if at < 0:
                    break
                self._paste, text = [], text[at + len(PASTE_START):]
                continue
            at = text.find(PASTE_END)
            if at >= 0:
                out.append(Paste("".join(self._paste) + text[:at]))
                self._paste, text = None, text[at + len(PASTE_END):]
                continue
            cut = next((n for n in range(len(PASTE_END) - 1, 0, -1) if text.endswith(PASTE_END[:n])), 0)
            self._paste.append(text[:len(text) - cut])
            self._held = text[len(text) - cut:]
            break
        return out


# -- views ----------------------------------------------------------------------------------------------

class View:
    """One screen. `polls`: it follows the status (or its own read) every INTERVAL_S, and a refresh redraws it; one that
    doesn't is drawn only on its own keys and events. `typing`: its keys are words, so q is a letter.
    `note` answers the last key until the next one; `busy` names a request on its way, while the view sends no other.
    `top` is the window's scroll; while `follow` holds, the window scrolls to the row the view names (layout)."""
    polls = True
    typing = False

    def __init__(self):
        self.note = ""
        self.busy = ""
        self.top, self.page, self.follow = 0, 10, True

    def refresh(self, app):
        app.read_status()

    def frame(self, app, width, height):
        raise NotImplementedError

    def key(self, app, k):
        pass

    def paste(self, app, text):
        """Pasted text: a field that is typed into takes it, every other view drops it and says so."""
        self.note = PASTE_DROPPED

    def feed(self, app, event):
        """A job's event: ("answer", then, value) or ("fail", then, Fail)."""
        kind, then, value = event
        self.busy = ""
        if kind == "answer":
            then(app, value)
        else:
            self.note = value.message

    def shown_note(self, app):
        """The note on screen: why the last read failed (a view that follows the status), the answer to the last key, or
        the request on its way."""
        return (app.blip if self.polls else "") or self.note or self.busy

    def layout(self, app, head, body, at, keys, width, height, lead=0):
        """The frame: `head` on its rows, then one window of the body from `top`, cut only by fit (its "… N more lines"
        row), with the note in its last rows, then the `keys` row. A pane too short for the head, one window row and
        the keys loses the head's last rows first. `at`: the body row the view names (None: none); while the view
        follows it, the window moves the least that shows it (and the `lead` rows above it, scrolling up: into_view).
        `follow` is then set from what is drawn, both ways: a window that shows the row follows it (scrolled back to it
        by hand, it takes it back), and one that doesn't lets go of it (a window of one row shows only fit's marker,
        and a note can take the row's place)."""
        head = [(term.clip(t, width), s) for t, s in head[:max(0, min(len(head), height - 2))]]
        window = max(0, height - len(head) - 1)
        notes = note_rows(self.shown_note(app), width, window)
        room = window - len(notes)
        if at is not None and self.follow:
            self.top = into_view(at, self.top, room, lead)
        shown, self.top, self.page = fit([], body, [], room, self.top)
        seen = room - (1 if len(body) - self.top > room else 0)    # the rows above fit's marker
        if at is not None:
            self.follow = self.top <= at < self.top + seen    # what this frame draws: Enter's check (ItemView.key)
        lines = head + shown + notes + [(term.clip(keys, width), "dim")]
        return lines[max(0, len(lines) - height):]

    def scroll_key(self, k):
        """A key that scrolls the window: it lets go of the named row."""
        step = scroll_step(k, self.page, self.typing)
        if step is None:
            return False
        self.top, self.follow = max(0, self.top + step), False
        return True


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
        head = list_head(app.status)
        body, at = list_body(rows, self.index, width, app.color, term._hues(app.status))
        over = [line for t, s in head if term.vwidth(t) > width for line in titled(t, width, s)[1]]
        if over:
            body, at = over + body, None if at is None else at + len(over)
        first = rows and (self.index == 0 or rows[self.index].group != rows[self.index - 1].group)
        return self.layout(app, head, body, at, LIST_KEYS, width, height, lead=2 if first else 0)    # and its heading

    def key(self, app, k):
        step = {"down": 1, "j": 1, "up": -1, "k": -1, "pgdn": 10, "pgup": -10, "home": -10 ** 6, "g": -10 ** 6,
                "end": 10 ** 6, "G": 10 ** 6}.get(k)
        if step is not None and self.rows:
            self.index = max(0, min(len(self.rows) - 1, self.index + step))
            self.at, self.follow = self.rows[self.index].key, True
        elif k == "enter" and self.rows:
            row = self.rows[self.index]
            if row.kind == "finding":
                app.push(FindingView(row.item))
            else:    # a prompt's row opens its case, where its Allow and Deny are taps
                app.push(CaseView(row.item["case"] if row.kind in ("prompt", "turn") else row.item["id"]))
        elif k == "d":
            app.push(DashView())
        elif k == "t":
            app.push(ToolsView())


class DashView(View):
    """What `hk dashboard` prints, whole: the window scrolls, so nothing in it is cut to fit."""

    def __init__(self):
        super().__init__()
        self._cache = (None, None)

    def frame(self, app, width, height):
        at = (id(app.status), width)
        if self._cache[0] != at:    # drawn once per status and width: its charts each ask for their history
            text = term.render_dashboard(app.status, width, app.color, history=app.history)
            self._cache = (at, [(line, RAW) for line in text.rstrip("\n").split("\n")])
        return self.layout(app, [], self._cache[1], None, DASH_KEYS, width, height)

    def key(self, app, k):
        if k == "esc":
            app.pop()
        else:
            self.scroll_key(k)


class ItemView(View):
    """A finding or a case: a head row, then its own lines, its taps one a row and its long text in the window. A number
    or Tab marks a tap, Enter sends the marked one."""
    keys = ITEM_KEYS

    def __init__(self):
        super().__init__()
        self.taps, self.mark = [], None

    def item_frame(self, app, head, own, extra, long, taps, width, height):
        """The frame of `own` lines, the `taps` (the mark kept on its tap, or let go when the tap changed or went), the
        `extra` rows after them, then the `long` text. These taps are what the next key marks."""
        self.taps = taps
        if self.mark not in [t.id() for t in taps]:
            self.mark = None
        rows, at = tap_rows(taps, self.mark, width)
        body = own + ([("", None)] if own and (rows or extra) else []) + rows + extra
        at = None if at is None else at + len(body) - len(rows) - len(extra)
        body += ([("", None)] if body and long else []) + long
        return self.layout(app, head, body, at, self.keys, width, height)

    def key(self, app, k):
        if k == "esc":
            app.pop()
        elif k in TAP_KEYS:
            if int(k) <= len(self.taps):
                self.mark, self.follow = self.taps[int(k) - 1].id(), True
        elif k in ("tab", "backtab"):
            ids = [t.id() for t in self.taps]
            if ids:
                i = ids.index(self.mark) if self.mark in ids else (-1 if k == "tab" else len(ids))
                self.mark, self.follow = ids[(i + (1 if k == "tab" else -1)) % len(ids)], True
        elif k == "enter":
            tap = next((t for t in self.taps if t.id() == self.mark), None)
            if tap is None or self.busy:    # one request at a time: the next would cross its answer
                return
            if not self.follow:    # the last frame did not draw the marked tap (scrolled away, a one-row window, a
                self.follow = True    # note in its place): Enter brings it back, sends nothing (layout sets `follow`)
                return
            self.mark = None
            self.act(app, tap)
        elif not self.scroll_key(k):
            self.other_key(app, k)

    def other_key(self, app, k):
        pass

    def act(self, app, tap):
        raise NotImplementedError

    def _said(self, app, words):
        """An answer's words, until the next key; the list it changed is read again."""
        self.note = words
        app.refresh_soon()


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
            own = finding_lines(self.f, app.status, width)
            if self.gone:
                own = [("This finding is no longer listed: it closed, or was dismissed.", "yellow")] + own
            self._cache = (at, (own, card_lines(self.f, app.status, width, app.history, app.color)))
        own, card = self._cache[1]
        head = [("finding · %s · %s" % (term._named(self.f.get("host"), term._hues(app.status)), term.safe(self.f.get("tool"))), "bold")]
        taps = [] if self.gone else finding_taps(self.f)
        extra = [] if self.gone else hard_wrap(page_only_lines(self.f), width)
        return self.item_frame(app, head, own, extra, card, taps, width, height)

    def act(self, app, tap):
        f = self.f
        if tap.kind == "button":
            a = tap.data
            words = confirm_words(a, app.tools(self))
            req = button_request(a, f)
            title = words.split("\n")[0].rstrip("?")
            run = lambda app: app.push(RunView(app, title, req))
            if a.get("reads") is True:    # a look (a unit's Log), as on the page: no confirm
                run(app)
            else:
                app.push(confirm(words, run))
        elif tap.kind == "look":
            app.post(self, "/api/ask", {"finding": tap.data}, self._looking)
        elif tap.kind == "dismiss-note":
            app.post(self, "/api/cases/%s/dismiss" % ",".join(map(str, tap.data)), {},
                     lambda app, answer: self._said(app, cli.dismiss_text(answer, tap.data)))
        elif tap.kind == "dismiss-finding":
            app.post(self, "/api/findings/%d/dismiss" % tap.data, {},
                     lambda app, answer: self._said(app, cli.finding_dismiss_text(answer, tap.data)))
        elif tap.kind == "open-case":
            app.push(CaseView(tap.data))

    def _looking(self, app, answer):
        """Look into it, as the page has it: the server opened or found the case and started the turn; its case opens."""
        app.push(CaseView(answer["case"]))


class CaseView(ItemView):
    keys = CASE_KEYS

    def __init__(self, cid):
        super().__init__()
        self.cid, self.c, self.detail = cid, None, False
        self.whole = {}    # its waiting prompts, whole (cli.case_news)

    def refresh(self, app):
        """The case whole at first, then only what is new, as `hk ask` polls it: a long one read whole held the keys, and
        the daemon, 0.3 to 0.7 s at every refresh. A turn writes its lines, its conversation, `why` (Claude's last words)
        and the row's `agent_*` as it goes, and a poll brings those as they are. Whole again once another field moved: a
        poll leaves the evidence and a tool's review out, which move with the case's title (a group that grew) and its end.
        A CVE group's member words can change with neither: its evidence then stays until another field moves, or the view
        is opened again."""
        get, c = app.client.get_json, None
        try:
            if self.c is not None:
                lines = self.c.get("lines") or []
                news = cli.case_news(get, self.cid, cli._after(lines), self.whole)
                if all(self.c.get(k) == v for k, v in news.items()
                       if k not in ("lines", "why") and k.partition("_")[0] != "agent"):
                    c = {**self.c, **news, "lines": lines + (news.get("lines") or [])}
            if c is None:
                c = get("/api/cases/%d" % self.cid)
                self.whole = cli.whole_prompts(c)
            self.c, app.blip = c, ""
        except cli.Fail as e:
            app.blip = "hk: %s (trying again)" % e.message

    def frame(self, app, width, height):
        if self.c is None:
            return self.item_frame(app, [("case %d" % self.cid, "bold")], [], [], [], [], width, height)
        text = cli.case_text(self.c, self.detail, unfold="f").rstrip("\n").split("\n")
        head, over = titled(text[0], width)
        conversation = agent_lines(self.c)
        own = over + hard_wrap([(text[1], None)] + ([("", None)] + conversation if conversation else []), width)
        command = open_command(self.cid, self.c.get("agent"))
        taps = prompt_taps(self.c) + case_taps(self.c) + ([Tap(OPEN_TAP, "open", command)] if command else [])
        long = text[2:]
        while long and not long[0]:    # the blank line before a part: item_frame puts one there
            long = long[1:]
        return self.item_frame(app, head, own, [], hard_wrap([(line, None) for line in long], width), taps, width,
                               height)

    def other_key(self, app, k):
        if k == "f" and self.c is not None:
            self.detail = not self.detail

    def open(self, command):
        """The conversation in a new zellij tab; outside zellij, the command to type."""
        if "ZELLIJ" not in os.environ:
            return "In a terminal: %s" % command
        try:
            r = subprocess.run(tab_argv(self.cid, command), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                               timeout=ZELLIJ_TIMEOUT_S)
        except (OSError, subprocess.TimeoutExpired) as e:
            return "zellij: %s. In a terminal: %s" % (e, command)
        if r.returncode:
            said = (r.stderr.strip().splitlines() or ["exit %d" % r.returncode])[-1]
            return "zellij: %s. In a terminal: %s" % (said, command)
        return "Opened in a new tab: %s" % command

    def act(self, app, tap):
        if tap.kind == "open":
            self.note = self.open(tap.data)
        elif tap.kind == "allow":
            p = next(p for p in self.c["agent"]["prompts"] if p.get("id") == tap.data)
            app.push(confirm(allow_words(p), lambda app: self.answer(app, tap.data, {"allow": True}, "Allowed.")))
        elif tap.kind == "deny":
            app.push(AskView("Deny prompt %d: a reason, if you like (Claude reads it). Enter denies it." % tap.data,
                             lambda app, text: self.answer(app, tap.data, {
                                 "allow": False, **({"message": text.strip()} if text.strip() else {})}, "Denied.")))
        else:
            self.tap(app, tap.data)

    def answer(self, app, pid, body, words):
        """A command prompt's answer, as the page posts it; a refusal (a 410 too: answered meanwhile, or no longer
        waiting) shows the server's words (View.feed)."""
        app.post(self, "/api/prompts/%d" % pid, body, lambda app, answer: self._said(app, words))

    def tap(self, app, verb):
        """One of the case's own taps, posted as the page posts it, its answer said in hk's words."""
        c = self.c
        path = "/api/cases/%d/%s" % (c["id"], verb)

        def said(app, answer, reason=""):
            self._said(app, cli.resolve_text(answer, c["id"], reason) if verb == "resolve"
                       else cli.tap_text(verb, answer, c["id"], reason))

        if verb in ("expected", "accept"):
            words = accept_words(c) if verb == "accept" else str(c.get("expected_words") or "Mark it expected?")
            app.push(confirm(words, lambda app: app.post(self, path, {}, said)))
        elif verb == "dismiss" and _reasoned(c):
            def dismiss(app, text):
                reason = text.strip()
                app.post(self, path, {"reason": reason} if reason else {}, lambda app, answer: said(app, answer, reason))
            app.push(AskView("Dismiss case %d: a reason, if you like (the scout reads it). Enter sends it." % c["id"],
                             dismiss))
        else:
            check = c.get("resolve_check") if verb == "resolve" else None
            # a Resolve's check runs the finding's tool: the server ends it at the tool's timeout, as hk resolve waits
            app.post(self, path, {}, said, timeout=None if verb == "resolve" else cli.GET_TIMEOUT_S,
                     wait=("Running %s on %s…" % (check.get("tool"), check.get("host"))
                           if isinstance(check, dict) else "…"))


class AskView(View):
    """A line typed under its words: Enter gives it to `then(app, text)`, Esc goes back with nothing. The words' first
    line is the head; the line is the body's last row, which the window scrolls to, however long the words or the text
    are. A confirm (confirm()) is one."""
    polls = False
    typing = True

    def __init__(self, words, then, keys=LINE_KEYS):
        super().__init__()
        self.words, self.then, self.keys, self.text = str(words), then, keys, ""

    def frame(self, app, width, height):
        lines = [term.safe(line) for line in term.lines(self.words)] or [""]
        head, over = titled(lines[0], width)
        body = over + hard_wrap([(line, None) for line in lines[1:]], width) + [("", None)]
        body += hard_wrap([("> " + term.safe(self.text) + "_", None)], width)
        return self.layout(app, head, body, len(body) - 1, self.keys, width, height)

    def key(self, app, k):
        if k == "esc":
            app.pop()
        elif k == "enter":
            app.pop()
            self.then(app, self.text)
        elif self.scroll_key(k):
            return
        elif k == "backspace":
            self.text, self.follow = self.text[:-1], True
        elif k == "ctrl-u":
            self.text, self.follow = "", True
        elif len(k) == 1:
            self.text, self.follow = self.text + k, True

    def paste(self, app, text):
        self.text, self.follow = self.text + paste_text(text), True


def confirm(words, then):
    """A confirm, the page's one: `words` and a typed line. `y` or `yes` and Enter is `then(app)`; Enter on anything
    else, or Esc, runs nothing. It opens at its top, and typing takes the window to the line: opened at the line, a long
    command showed its end alone, with nothing saying that more stood above it."""
    view = AskView(words, lambda app, text: then(app) if text.strip().lower() in YES else None, CONFIRM_KEYS)
    view.follow = False
    return view


class RunView(View):
    """A run's output as it comes (POST /api/run, streamed on a job), then how it ended and any safe-list offer, which
    the window follows; the head row says whether it runs, is done or failed. Esc goes back; a run left goes on, on the
    server."""
    polls = False

    def __init__(self, app, title, request):
        super().__init__()
        width = app.screen.size()[0]
        self.title, self.lines, self.done, self.failed = title, [], None, None
        self.live = term.LiveStream(width, app.color, render=lambda text: term.stream_lines(
            text, width, app.history, keep_blank=True, host=request.get("host"), color=app.color))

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
                self.failed = value.message if kind == "fail" else cli.RUN_CUT
            app.refresh_soon()    # a fix changes what the list shows

    def frame(self, app, width, height):
        body = hard_wrap(self.lines, width)
        state = "running"
        if self.done is not None:    # how it ended, and the offer, are the body's last rows: a long one scrolls
            code, why = cli.run_end(self.done)    # hk run's own words for how it ended
            state = "failed" if code else "done"
            end = [("Failed: " + why, "red") if code else ("Done.", "green")]
            if isinstance(self.done.get("offer"), dict):
                end += [(line, "yellow") for line in offer_lines(self.done["offer"])]
            body += hard_wrap(end, width)
        elif self.failed is not None:
            state = "failed"
            body += hard_wrap([(term.safe(self.failed), "red")], width)
        title = term.safe(self.title)
        head = [(term.clip(title, max(1, width - len(" · " + state))) + " · " + state, "bold")]
        keys = "↑↓ scroll · Esc back%s · q quit" % (", the run goes on" if state == "running" else "")
        return self.layout(app, head, body, len(body) - 1 if body else None, keys, width, height)

    def key(self, app, k):
        if k == "esc":
            app.pop()
        else:
            self.scroll_key(k)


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
            line = term.safe("%s %s · %s · %s" % (">" if i == self.index else " ", t.get("name"), _what(t),
                                                 t.get("title") or ""))
            body.append((term.clip(line, width), "reverse" if i == self.index else None))
        return self.layout(app, [("Tools", "bold")], body, self.index if tools else None, TOOLS_KEYS, width, height)

    def key(self, app, k):
        tools = self.tools or []
        step = {"down": 1, "j": 1, "up": -1, "k": -1, "pgdn": 10, "pgup": -10}.get(k)
        if step is not None and tools:
            self.index = max(0, min(len(tools) - 1, self.index + step))
            self.at, self.follow = tools[self.index].get("name"), True
        elif k == "esc":
            app.pop()
        elif k == "enter" and tools:
            t = tools[self.index]
            hosts = t.get("hosts") if isinstance(t.get("hosts"), list) else []    # the server names them, "any" too
            if t.get("off") or t.get("error"):
                self.note = "%s is %s" % (t.get("name"), _what(t))
            elif t.get("page_only"):
                self.note = "%s runs only from the page." % t.get("name")
            elif not hosts:
                self.note = "%s runs on no host." % t.get("name")
            else:
                app.push(FormView(t, [str(h) for h in hosts]))


def _what(t):
    """What a tool is, as hk list says it: off or broken with why, page only, changes, confirm or reads."""
    return ("off: %s" % t["off"] if t.get("off") else "broken: %s" % t["error"] if t.get("error")
            else "page only" if t.get("page_only") else "changes" if t.get("changes")
            else "confirm" if t.get("needs_confirm") else "reads")


class FormView(View):
    """A tool's form: its description, then one field a line: the host when it runs on several, then its parameters as
    the page fills them (initial_value). Up and Down move between fields, Enter runs it (after one confirm for a tool
    that changes something or takes one). A form with no fields has no typed line: its arrows scroll the description,
    and `q` quits."""
    polls = False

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

    @property
    def typing(self):
        return bool(self.fields)

    def frame(self, app, width, height):
        t = self.tool
        head, body = titled(term.safe("Run %s%s" % (t.get("title") or t.get("name"),
                                                    " on %s" % self.hosts[0] if len(self.hosts) == 1 else "")), width)
        if t.get("description"):
            body += hard_wrap([(term.safe(line), "dim") for line in term.lines(str(t["description"]))], width)
            body.append(("", None))
        at = None
        for i, ((name, hint), value) in enumerate(zip(self.fields, self.values)):
            body += hard_wrap([((">" if i == self.i else " ") + term.safe(" %s: %s" % (name, value))
                                + ("_" if i == self.i else ""), "bold" if i == self.i else None)], width)
            if i == self.i:
                at = len(body) - 1    # the row the cursor is on: what is typed shows
            if hint:
                body += hard_wrap([("    " + term.safe(hint), "dim")], width)
        if not self.fields:
            body.append(("No parameters.", "dim"))
        keys = FORM_KEYS if self.fields else NO_FIELDS_KEYS
        return self.layout(app, head, body, at, keys, width, height)

    def key(self, app, k):
        if k == "esc":
            app.pop()
        elif k in ("down", "tab") and self.fields:
            self.i, self.follow = (self.i + 1) % len(self.fields), True
        elif k in ("up", "backtab") and self.fields:
            self.i, self.follow = (self.i - 1) % len(self.fields), True
        elif k == "enter":
            self.submit(app)
        elif k in ("pgup", "pgdn", "home", "end"):
            self.scroll_key(k)
        elif not self.fields:
            self.scroll_key(k)    # a description longer than the pane scrolls with the arrows too
        elif k == "backspace":
            self.values[self.i], self.follow = self.values[self.i][:-1], True
        elif k == "ctrl-u":
            self.values[self.i], self.follow = "", True
        elif len(k) == 1:
            self.values[self.i], self.follow = self.values[self.i] + k, True

    def paste(self, app, text):
        if self.fields:
            self.values[self.i], self.follow = self.values[self.i] + paste_text(text), True
        else:
            super().paste(app, text)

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
            app.push(confirm(words, lambda app: (req.update(confirm=True), run(app))))
        else:
            run(app)


# -- the loop -------------------------------------------------------------------------------------------

class App:
    """The views on a stack, the status they draw from, and the loop: refresh what the top view follows, draw it, take
    keys and the jobs' events. The reads a refresh makes, `/api/tools` for a confirm's words and the history a chart asks
    for run in the loop; every request that acts runs on a job thread."""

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

    def post(self, view, path, body, then, timeout=cli.GET_TIMEOUT_S, wait="…"):
        """POST `body` to `path` on a job: `then(app, answer)`, or a refusal's words in the view's note. `wait` is the
        view's note meanwhile, and the view sends nothing else (`busy`)."""
        view.busy = wait
        self.job(view, lambda emit: emit(("answer", then, self.client.post_json(path, body, timeout=timeout))))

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
            wait = max(0.0, self.next_poll - time.monotonic()) if top.polls else None
            try:
                typed = keys.read(wait)
            except EOFError:
                return
            for k in typed:
                view = self.stack[-1]
                view.note = ""    # a note answers the last key: the next one clears it
                if isinstance(k, Paste):
                    view.paste(self, k.text)
                elif k == "q" and not view.typing:
                    self.stack = []
                else:
                    view.key(self, k)
                if not self.stack or self.stack[-1] is not view:
                    break    # the keys left were typed for a screen that is gone, and the new one is not drawn yet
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
        for sig in (signal.SIGTERM, signal.SIGQUIT, signal.SIGHUP):    # Ctrl-\ is a key, a closed terminal a hangup
            signal.signal(sig, self._quit)
        signal.signal(signal.SIGTSTP, self._stop)
        signal.signal(signal.SIGWINCH, lambda *_: None)
        try:
            self.screen.enter()
            self.loop(Keys(self.screen.fd_in, self.wake_r))
        finally:
            self.screen.leave()
        return 0

    def _quit(self, signum, frame):
        """Ctrl-C, SIGTERM, Ctrl-\\ and a hangup: the terminal back, and out at once: unwinding through a half-read answer
        helps no one, and the jobs' requests go on, on the server."""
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
    cli.know_tools(client)    # a button of a tool only the page runs is drawn so (term.run_command), never a tap
    return App(client, Screen(0, 1), status).run()

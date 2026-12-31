"""The terminal side of housekeepd: the markdown stream and the dashboard drawn as boxes (docs/design.md, hk
and hwstat).

Everything here is a pure function from text or the status JSON to text. Tool output is untrusted (journal
lines, process names): control characters are replaced before anything is drawn, so planted escape sequences
never reach the user's terminal. Colour is only added around text that has already been wrapped or clipped,
so no line ever counts an escape sequence toward its width."""
import itertools
import math
import re
import shlex
import time
import unicodedata
from types import SimpleNamespace

from hkcore import charts
from hkcore.blocks import (BAR, BAR_HUES, DESCRIPTION_LEAD, SPAN, SPAN_LEVELS, Settler, bar_of, bidi_escaped, lines, parse, segments,
                           span_level, verdict_text)
from hkcore.config import HUES, find_host

SPARKS = "▁▂▃▄▅▆▇█"
CODES = {"bold": "1", "dim": "2", "reverse": "7", "red": "31", "green": "32", "yellow": "33", "blue": "34", "grey": "90"}
# config.HUES in the 256 colours nearly every terminal has, as near to the page's as they come: the 16 have no eight left
# beside the levels'
HUE_CODES = {"blue": 69, "violet": 141, "pink": 205, "cyan": 38, "lime": 106, "clay": 173, "plum": 133, "slate": 103}
CODES.update(("hue-" + h, "38;5;%d" % n) for h, n in HUE_CODES.items())
LEVEL_STYLE = {"ok": "green", "note": "blue", "warn": "yellow", "fail": "red"}
MARKED = SPAN_LEVELS + HUES    # what a mark in drawn text can say: a colour span's level, or a bar's or a machine's colour
SPAN_STYLE = [{"dim": "dim"}.get(lv) or LEVEL_STYLE[lv] for lv in SPAN_LEVELS] + ["hue-" + h for h in HUES]
CARD_STYLE = {"green": "green", "blue": "blue", "amber": "yellow", "red": "red", "grey": "grey"}
LOG_TAIL = 20    # a log block's lines in a dashboard's box: as many as the page shows unfolded (web/md.js LOG_FOLD)
MAX_METRICS = charts.MAX_METRICS    # metrics a chart draws, a history chart's each one request to the history
TWO_COLUMNS = 100    # columns from which the cards go side by side
THREE_COLUMNS = 150    # and three across
# and four only where a box (74, inner 70) holds every column of Power (36, its notes beside) and Backups (51 with
# "vault not mounted", its notes beside or under): at a 240 to 257 column terminal (a wide zellij pane) that is three wide boxes
FOUR_COLUMNS = 300
MIN_WIDTH = 20
_ERROR = re.compile(r"(?i)error|fail|fatal|panic")
_HEADING = re.compile(r"^ {0,3}#{1,6}(\s|$)")
_BULLET = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+")
# **strong** and __strong__ as the web page reads them (web/md.js emphasis): the markers go, the text stays. An opening
# marker with no closing one takes the rest of its line, as no later one on it can close either: a line is read once.
# Group 1 is what stands before the marker, group 2 the text (None when nothing closes it).
_STRONG = (re.compile(r"()\*\*(?=\S)(?:(.+?)(?<=\S)\*\*|.*)"),
           re.compile(r"(^|[^A-Za-z0-9_])__(?=\S)(?:(.+?)(?<=\S)__(?![A-Za-z0-9_])|.*)"))
_LINE_END = re.compile(r"\r\n|\r|\n")    # the line breaks blocks.segments() splits on
_TABLE_SEP = re.compile(r"^\s*(?:\|\s*)?:?-+:?(?:\s*\|\s*:?-+:?)*\s*(?:\|\s*)?$")    # one way to read each blank
# A colour span inside drawn text is two marks, U+FDD0+i before it and U+FDE0+i after it (i: its index in MARKED, at most
# 16 of them). They are noncharacters, take no columns, and come only from _mark(): safe() replaces any in tool text.
_MARK_OPEN, _MARK_CLOSE = 0xFDD0, 0xFDE0
_MARKS = re.compile("[\ufdd0-\ufdef]")
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\ufdd0-\ufdef]")    # blocks.BIDI is written out before these
_CONTROL_KEEP_LAYOUT = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\ufdd0-\ufdef]")    # all but \n and \t
_TICKS = re.compile(r"`+")
_HELD = "\uffff"    # stands for a code span held aside: a noncharacter outside the colour marks' own
FINDING_INDENT = "    "    # a wrapped finding's other lines: deeper than a button's "  → ", so its words can't pass for one


def safe(text):
    """`text` as a terminal may draw it: first blocks.BIDI's characters (bidi marks and overrides, U+2028 and U+2029, the
    tag block) written out as escapes (bidi_escaped, as every client draws them), then tabs expanded, then every other
    control character (ESC, BEL, C1, a colour mark) replaced by U+FFFD."""
    return _CONTROL.sub("\ufffd", bidi_escaped(str(text)).replace("\t", "    "))


def defuse(text):
    """Like safe(), but newlines and tabs stay: tool output shown as it is (`hk run --raw` on a terminal)."""
    return _CONTROL_KEEP_LAYOUT.sub("\ufffd", bidi_escaped(text))


def _paint(text, style, color):
    if not color or not style or not text:
        return text
    return "\x1b[%sm%s\x1b[0m" % (";".join(CODES[s] for s in style.split()), text)


def paint(text, style, color):
    """`text` in `style` (when colour is on), its colour spans in their own colour on top. A span cut by a line
    break runs to the end of its first line and from the start of the next. Without colour the marks just go."""
    if not _MARKS.search(text):
        return _paint(text, style, color)
    if not color:
        return _MARKS.sub("", text)
    out, pos, cur = [], 0, None

    def both(level):
        return " ".join(x for x in (style, None if level is None else SPAN_STYLE[level]) if x)

    for m in _MARKS.finditer(text):
        code = ord(m.group())
        piece = text[pos:m.start()]
        if code >= _MARK_CLOSE:    # what came before was inside the span, even if it opened on an earlier line
            out.append(_paint(piece, both(code - _MARK_CLOSE), True))
            cur = None
        else:
            out.append(_paint(piece, both(cur), True))
            cur = code - _MARK_OPEN
        pos = m.end()
    out.append(_paint(text[pos:], both(cur), True))
    return "".join(out)


def _marked(level, text):
    """`text` (already safe) between the marks of a colour span of `level`, one of MARKED."""
    i = MARKED.index(level)
    return chr(_MARK_OPEN + i) + text + chr(_MARK_CLOSE + i) if text else ""


BAR_CELLS = 10    # of a bar: a tenth each, as near as the number beside it needs


def bar(value, mark=None, hue=None):
    """`███████░░░` in its `hue`, or `█████┃██░░░` with its mark between two cells, one column more. The mark is rounded as the
    fill is, so a bar a tenth or more short of it shows a cell of that, and one that is not past it has nothing filled
    behind it."""
    cells = "█" * int(value / 100 * BAR_CELLS + 0.5)
    cells += "░" * (BAR_CELLS - len(cells))

    def drawn(part):
        full = part.rstrip("░")
        return _marked(hue or "note", full) + _marked("dim", part[len(full):])
    if mark is None:
        return drawn(cells)
    at = int(mark / 100 * BAR_CELLS + 0.5)
    return drawn(cells[:at]) + "┃" + drawn(cells[at:])


def _mark(text):
    """Safe text with its bars ({{bar:93}}) drawn and its colour spans ({{level:text}}) turned into marks; a span may hold a
    code span (`...`), which stays as written, as on the page."""
    def one(m):
        level = span_level(m.group(1))
        return _marked(level, m.group(2)) if level else m.group(0)
    if "{{" not in text:
        return text
    return _beside_code(text, lambda rest: SPAN.sub(one, BAR.sub(lambda m: bar(*bar_of(m)), rest)))


def _beside_code(text, read):
    """`read(text)` with each code span of `text` held aside, whole: a colour span or bold may hold one, and nothing
    inside one is a mark, as on the page (web/md.js inline)."""
    text = text.replace(_HELD, "\ufffd")
    held, parts, last = [""], [], 0
    for start, end in _code_spans(text):
        parts.append(text[last:start])
        held.append(text[start:end])
        last = end
    words = read(_HELD.join(parts + [text[last:]])).split(_HELD)
    return "".join(code + w for code, w in zip(held, words))


def _code_spans(text):
    """(start, end) of each code span in `text`, as web/md.js codeSpans() finds them: a run of backticks closes on the
    next run as long as it, and one that has none stays text."""
    runs = [m.span() for m in _TICKS.finditer(text)]
    close, later = [None] * len(runs), {}    # each run's closing run; from the end, the next run of each length
    for i in reversed(range(len(runs))):
        n = runs[i][1] - runs[i][0]
        close[i], later[n] = later.get(n), i
    i = 0
    while i < len(runs):
        if close[i] is not None:
            yield runs[i][0], runs[close[i]][1]
            i = close[i]
        i += 1


def unmark(text):
    """Drawn text without its colour marks (what a line holds as plain text)."""
    return _MARKS.sub("", text)


# -- widths -----------------------------------------------------------------------------------------

_VS16 = "\ufe0f"


def _cw(ch):
    """Columns of one character on its own (a colour mark, a combining or format character: none)."""
    if "\ufdd0" <= ch <= "\ufdef" or ch == _VS16:
        return 0
    if unicodedata.combining(ch) or unicodedata.category(ch) in ("Mn", "Me", "Cf"):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def _clusters(text):
    """(piece, columns) of `text`, one at a time, cut where a terminal may cut: VS16 and colour marks stay with the
    character before them. VS16 turns a one-column base such as ⚠ into a two-column emoji, as terminals draw it; a
    colour mark between the base and its VS16 changes nothing. A generator: a caller that stops early (clip,
    _split_word) reads no further, so cutting a long line into pieces reads each character once, not the whole rest
    of the line for every piece."""
    piece, w, base = None, 0, None
    for c in text:
        if piece is not None and (c == _VS16 or "\ufdd0" <= c <= "\ufdef"):
            if c == _VS16 and base is not None and _VS16 not in piece and _cw(base) == 1:
                w += 1
            piece += c
        else:
            if piece is not None:
                yield piece, w
            mark = "\ufdd0" <= c <= "\ufdef"
            piece, w, base = c, _cw(c), None if mark or c == _VS16 else c
    if piece is not None:
        yield piece, w


def vwidth(text):
    """Columns `text` takes on a terminal (plain text: no escape sequences)."""
    return sum(w for _, w in _clusters(text))


def _close_open(text):
    """The close mark of the colour span left open at the end of `text`, or "" (its level then, or None)."""
    marks = _MARKS.findall(text)
    if marks and ord(marks[-1]) < _MARK_CLOSE:
        return chr(ord(marks[-1]) - _MARK_OPEN + _MARK_CLOSE), ord(marks[-1]) - _MARK_OPEN
    return "", None


def clip(text, width):
    """`text` cut to `width` columns, with … where it was cut (a colour span cut open is closed after the …). An
    emoji and its VS16 go together or not at all."""
    if vwidth(text) <= width:
        return text
    out, n = "", 0
    for piece, w in _clusters(text):
        if n + w > width - 1:
            break
        out, n = out + piece, n + w
    return out + "…" + _close_open(out)[0]


def _fits(text, room):
    """Whether `text` takes at most `room` columns, read only as far as it takes to tell: a long word is measured once
    per line it fills, not whole for every line."""
    n = 0
    for _, w in _clusters(text):
        n += w
        if n > room:
            return False
    return True


def _split_word(word, room):
    """The head of `word` that fits `room` columns (at least one piece: an emoji and its VS16 are never parted,
    and no character is lost), and the rest."""
    take, n = "", 0
    for piece, w in _clusters(word):
        if take and n + w > room:
            break
        take, n = take + piece, n + w
    return take, word[len(take):]


def wrap(text, width, indent=""):
    """`text` as lines of at most `width` columns (words kept whole when they fit; only a plain space breaks a line,
    so a no-break space keeps a number with its unit); the lead of the first line is kept and the following lines
    start with `indent`. A colour span that runs over a line break is closed at the end of each line and opened
    again at the start of the next."""
    cap = max(0, width // 2)    # an indent never takes more than half a line
    indent = indent[:cap]
    prefix = text[:len(text) - len(text.lstrip(" "))][:cap]
    cur, lines = "", []
    for word in (w for w in text.split(" ") if w):
        while word:
            room = width - vwidth(prefix) - vwidth(cur) - (1 if cur else 0)
            if _fits(word, room):
                cur += (" " if cur else "") + word
                break
            if cur:
                lines.append((prefix, cur))
                prefix, cur = indent, ""
                continue
            take, word = _split_word(word, max(1, width - vwidth(prefix)))    # a word longer than a line is cut
            lines.append((prefix, take))
            prefix = indent
    if cur or not lines:
        lines.append((prefix, cur))
    out, carry = [], None
    for lead, body in lines:
        if carry is not None:
            body = chr(_MARK_OPEN + carry) + body
        close, carry = _close_open(body)
        out.append(lead + body + close)
    return out


# -- sparkline --------------------------------------------------------------------------------------

def _bars(values, lo, hi):
    """One of ▁▂▃▄▅▆▇█ a value, on a scale from `lo` to `hi`; None is a blank."""
    if hi == lo:
        return "".join(" " if x is None else SPARKS[3] for x in values)
    return "".join(" " if x is None else SPARKS[round((x - lo) / (hi - lo) * (len(SPARKS) - 1))] for x in values)


def over_time(data, width):
    """An answer of GET /api/history (hkcore/charts.py) as bars in exactly `width` columns, its window from edge to edge, on
    the scale it came with: a column is the average of what was measured in it, the last value where the metric comes less
    often than the columns, and a blank in a hole and where nothing has been measured yet, or not any more."""
    start, span = data["from"], max(1, data["to"] - data["from"])
    cols, last, value = [None] * width, 0, None
    for t, _, avg, *_ in data["points"]:
        if avg is None:
            value = None
            continue
        k = min(width - 1, int((t - start) / span * width))
        if value is not None:
            for i in range(last + 1, k):
                cols[i] = value
        total, n = (total + avg, n + 1) if value is not None and k == last else (avg, 1)
        last, value = k, total / n
        cols[k] = value
    return _bars(cols, data["scale"][0], data["scale"][-1])


def sparkline(values, width):
    """`values` as ▁▂▃▄▅▆▇█ in exactly `width` columns: averaged down when there are more points than columns,
    stretched when there are fewer. Values that are not finite numbers are left out; "" when none is left, or when they
    are too large for a float to scale."""
    try:
        v = [float(x) for x in values if isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)]
        if not v or width < 1:
            return ""
        n = len(v)
        if n > width:
            v = [sum(v[i * n // width:(i + 1) * n // width]) / len(v[i * n // width:(i + 1) * n // width])
                 for i in range(width)]
        else:
            v = [v[i * n // width] for i in range(width)]
        return _bars(v, min(v), max(v))
    except (OverflowError, ValueError):
        return ""


# -- the markdown stream ----------------------------------------------------------------------------

PAGE_ONLY = frozenset()    # lower-case names of the tools only the page runs: hk run refuses them (the CLI fills it)
ONE_HOST = {}    # {lower-case name: its host} of the tools with one host, which hk run needs no --host for (the CLI fills it)
ANY_HOST = "<host>"    # a button's host in the output of a run typed with none, when nothing says where it went


def run_command(tool, host, args, label=None):
    """The `hk run` command line that does what an action button does, with no `--host` for a tool whose one host that is. A
    tool only the page runs has none, as hk run exits 2 on it: "(only on the page)", behind the button's `label` when the
    line is not drawn beside it."""
    if tool.lower() in PAGE_ONLY:
        return ("[%s] " % label if label else "") + "(only on the page)"
    if host and ONE_HOST.get(tool.lower()) == host:
        host = None
    parts = ["hk", "run", tool] + (["--host", host] if host else []) + ["%s=%s" % kv for kv in args.items()]
    return " ".join(shlex.quote(p) for p in parts)


def _fenced(kind, body):
    """`body` as a fenced `kind` block whose fence is longer than any backtick run inside it."""
    fence = "`" * max(3, max((len(m) for m in re.findall(r"`+", body)), default=0) + 1)
    return "%s%s\n%s\n%s" % (fence, kind, body, fence)


def _emit(out, text, style, wrap_to, mode="wrap", indent="", spans=False, ready=False):
    """Adds `text` as lines: made safe (unless it is `ready`, already safe), its colour spans marked (`spans`: card
    prose and tables), then wrapped or clipped to wrap_to."""
    if not ready:
        text = _mark(safe(text)) if spans else safe(text)
    if wrap_to is None:
        out.append((text, style))
    elif mode == "clip":
        out.append((clip(text, wrap_to), style))
    else:
        out.extend((line, style) for line in wrap(text, wrap_to, indent))


def plain(text):
    """Markdown prose without its **strong** / __strong__ markers; a code span keeps its own."""
    def unmarked(rest):
        for strong in _STRONG:
            rest = strong.sub(lambda m: m.group(0) if m.group(2) is None else m.group(1) + m.group(2), rest)
        return rest
    return _beside_code(text, unmarked)


def _cells(line, most):
    """A table row's cells, split as web/md.js splits them: on unescaped |, with \\| read as |. At most `most` (2 or
    more) of them: the last one then holds the rest of the row as it is written."""
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|") and not s.endswith("\\|"):
        s = s[:-1]
    return [_mark(plain(safe(c.strip().replace("\\|", "|")))) for c in re.split(r"(?<!\\)\|", s, maxsplit=most - 1)]


LAST_MIN = 12    # the last column wraps, as on the page, down to this many columns ("vault not mounted" in two)


def fit_columns(widths, room, gap=2):
    """[(column index, width)] of a table that fits `room`: the last column wraps down to LAST_MIN; if that is not
    enough it goes, and the column before it becomes the one that wraps, and so on (Backups loses its notes before
    its State, Power its Detail before its Age). A first column alone wraps to the room. Every width given fits as
    it is."""
    cols = list(enumerate(widths))
    rest = sum(w + gap for w in widths[:-1])    # what stands before the last column
    while True:
        i, w = cols[-1]
        if rest + w <= room:
            return cols
        if len(cols) == 1:
            return [(i, max(1, room))]
        if room - rest >= min(w, LAST_MIN):
            cols[-1] = (i, room - rest)
            return cols
        cols.pop()
        rest -= cols[-1][1] + gap


def _table(out, rows, width, wrap_to):
    """Markdown table rows as aligned columns (the header bold, the |---| row dropped). Wider than wrap_to, the last
    column wraps onto more lines, then goes and the one before it wraps (fit_columns). A last column with no heading, or
    in rows without a head, is a column of notes, as on the page (web/md.js table), and is never dropped: each note stands beside its row where it fits
    there whole, and else on lines of its own under it, dim. Drawing costs what the rows hold:
    a row's own cells are measured and drawn, no more of them than the terminal has columns, and a column that would
    start past the terminal's `width` isn't lined up (its cells follow after two spaces)."""
    room = wrap_to or width
    head = len(rows) > 1 and "-" in rows[1] and bool(_TABLE_SEP.match(rows[1]))
    grid = [_cells(r, max(2, room)) for i, r in enumerate(rows) if not (head and i == 1)]
    sizes = [[vwidth(c) for c in r] for r in grid]
    widths = [0] * max(map(len, grid))
    for row in sizes:
        for j, w in enumerate(row):
            widths[j] = max(widths[j], w)
    # md.js `noted`: 3 to 9 columns, no heading over the last; rows with no head at all, too, which the page makes room for by
    # narrowing. A row with more cells than that keeps them all: then the last column is no notes
    last = len(grid[0]) - 1
    noted = 2 <= last <= 8 and last == len(widths) - 1 and not (head and grid[0][last]) and widths[last] and any(widths[:last])
    if noted:    # the columns before the notes are the table
        del widths[last:]
    while widths and not widths[-1]:    # an empty last column takes no room
        widths.pop()
    if not widths:
        return
    cols = fit_columns(widths, wrap_to) if wrap_to is not None else list(enumerate(widths))
    pads, at = [], 0    # how wide each column before the last is drawn, and where the next one starts
    for _, w in cols[:-1]:
        at += w + 2
        pads.append(w if at <= room else 0)
    most = cols[-1][1]
    for i, (row, size) in enumerate(zip(grid, sizes)):
        if head and i == 0 and not any(size):    # it has no heading, as on the page
            continue
        lead = "".join(c + " " * (w - n) + "  " for c, n, w in zip(row, size, pads))
        end, n = (row[len(pads)], size[len(pads)]) if len(row) > len(pads) else ("", 0)
        pieces = wrap(end, most) if n > most else [end]
        note = row[last] if noted and len(row) > last else ""
        if note and (wrap_to is None or at + most + 2 + size[last] <= wrap_to):    # it fits beside its row, whole
            pieces[-1] += " " * (most - vwidth(pieces[-1]) if at + most + 2 <= room else 0) + "  " + note
            note = ""
        for k, piece in enumerate(pieces):
            _emit(out, ((lead if k == 0 else " " * at) + piece).rstrip(), "bold" if head and i == 0 else None, wrap_to,
                  "clip", ready=True)
        for line in wrap("  " + note, room, "  ") if note else ():
            _emit(out, line, "dim", wrap_to, "clip", ready=True)


def _dot(level, color):
    """What leads a finding's line: a dot in its level's colour or, without colour, a dot and the level's word."""
    return "● " if color else "● %s: " % level


def _code(out, body, wrap_to):
    for line in body.split("\n"):
        _emit(out, line, None, wrap_to, "clip")


BARS = 40    # columns of a chart's bars where there is room: a day in steps of about half an hour
BARS_WITH_WORDS = 24    # the least beside the words that follow them, one an hour of a day: narrower, the words go
BARS_MIN = 8    # and the least of all, a day in steps of three hours
SPANS = {"24h": "24 h", "7d": "7 days", "30d": "30 days", "365d": "1 year"}    # as the page's row of ranges says them


def _chart_line(label, room, data=None, numbers=None, state=None):
    """`Tank 72 % filling  ▆▆▅▄▂▁▂▃▅▆▆  31 to 80 %, lowest 05:10`: the last value, the word of its state where the chart
    has one (`state`, chart_states), the bars, and what they range over. `data` is an answer of GET /api/history, `numbers` a
    tool's own, which have no unit and no times. In a narrow place first the lowest goes, then the state's word, then the
    range, then since when, then bars, down to BARS_MIN."""
    nothing = safe(label) + ": (no data)"
    try:
        then = since = held = ""
        if data and data["points"]:
            last, low, high, unit, count = data["last"][1], data["low"][1], data["high"][1], data["unit"], data["count"]
            lowest, most = ", lowest " + charts.when(data["low"][0], time.time()), BARS
            if data["old"]:    # the last value is from before the window's end, and says so
                then = " (%s)" % charts.when(data["last"][0], time.time())
            if data["first"]:    # the history begins inside the window: the bars are not all of it
                since = "since " + charts.when(data["first"], time.time())
            if state and data.get("state") is not None:
                held = " " + safe(state["words"][data["state"]])
        else:
            numbers = [float(x) for x in numbers if isinstance(x, (int, float)) and not isinstance(x, bool)
                       and math.isfinite(x)] if isinstance(numbers, list) else []
            if not numbers:
                return nothing
            last, low, high, unit, count = numbers[-1], min(numbers), max(numbers), "", len(numbers)
            lowest, most = "", min(BARS, len(numbers))    # a few are not stretched across the line
        # one sample: no change could be seen, and its lowest is its highest
        over = "" if count < 2 else "no change" if low == high else charts.spread(low, high, unit) + charts.beyond(low, high, unit)
        if count < 2 or low == high:
            lowest = ""
        for word, said, tail in ((held, (since, over), lowest), (held, (since, over), ""), ("", (since, over), ""), ("", (since,), "")):
            head = "%s %s%s%s" % (safe(label), charts.amount(last, unit), word, then)
            spare = room - vwidth(head) - 2
            words = ", ".join(w for w in said if w) + tail
            words = "  " + words if words else ""
            if spare - vwidth(words) >= min(most, BARS_WITH_WORDS):
                break
        else:
            words = ""
        wide = max(BARS_MIN, min(most, spare - vwidth(words)))
        bars = sparkline(numbers, min(wide, len(numbers))) if numbers else over_time(data, wide)
        return "%s  %s%s" % (head, bars, words) if bars else nothing
    except (OverflowError, ValueError):    # numbers past what a float can scale
        return nothing


def chart_metrics(spec):
    """(the metrics a chart block asks for, the name it gives each, or "")."""
    many = isinstance(spec.get("metrics"), list)
    metrics = [str(m) for m in (spec["metrics"] if many else [spec.get("metric")]) if m]
    names = spec.get("names") if many else [spec.get("name")]
    names = [n if isinstance(n, str) else "" for n in names] if isinstance(names, list) else []
    return metrics, (names + [""] * len(metrics))[:len(metrics)]


def chart_states(spec):
    """The state a chart block gives each of the metrics that are drawn, as web/chart.js reads it: {"metric", "words": (for 0,
    for 1)}, or None."""
    states = spec.get("states") if isinstance(spec.get("metrics"), list) else [spec.get("state")]
    text = lambda v: isinstance(v, str) and v.strip()
    return [{"metric": s["metric"], "words": tuple(s[w] if text(s.get(w)) else w for w in ("off", "on"))}
            if isinstance(s, dict) and text(s.get("metric")) else None
            for s in (states if isinstance(states, list) else [])] + [None] * MAX_METRICS


def of_days(spec):
    """Whether a chart block is one of days (`days`, a whole number above 0)."""
    return isinstance(spec.get("days"), int) and spec["days"] is not True and spec["days"] > 0


DAY_SIGNS = {"good": ("·", "ok"), "failed": ("x", "fail"), "mended": ("!", "warn"), "none": ("-", "dim")}
#   a good day is a small sign: between squares, which many fonts draw wider than a cell, an x was hard to see


def _days(out, spec, width, history, wrap_to, hues=None):
    """A chart of days: a row for each result, its days as signs, the oldest first, as many rows side by side as fit; and
    under them what the signs that ask for a word mean."""
    room = wrap_to or width
    if spec.get("title"):
        _emit(out, str(spec["title"]), "bold", wrap_to, "clip")
    try:
        said = history(None, spec) if history else None
    except Exception:    # as in _chart
        said = None
    rows = said["rows"] if said else []
    more = len(chart_metrics(spec)[0]) - MAX_METRICS    # history asks for the first MAX_METRICS
    if not rows:
        _emit(out, "(no data)", None, wrap_to)
        _left_out(out, more, wrap_to)
        return
    names = [_named(r["name"], hues if r["name"] == r.get("host") else None) for r in rows]
    n = len(said["days"])
    wide = min(max(map(vwidth, names)), max(1, room - 2 - n))    # a name gives way, no day does
    drawn = []
    for name, row in zip((clip(name, wide) for name in names), rows):
        signs = (_marked(level, sign * len(list(run))) for (sign, level), run in itertools.groupby(DAY_SIGNS[d] for d in row["days"]))
        drawn.append(name + " " * (wide - vwidth(name)) + "  " + "".join(signs))
    across = max(1, (room + 3) // (wide + 2 + n + 3))
    for i in range(0, len(drawn), across):
        _emit(out, "   ".join(drawn[i:i + across]), None, wrap_to, "clip", ready=True)
    there = [d for d in ("failed", "mended", "none") if any(d in r["days"] for r in rows)]
    if there:
        _emit(out, "\u00a0 ".join("%s %s" % (DAY_SIGNS[d][0], said["words"][d]) for d in there), "dim", wrap_to)
    _left_out(out, more, wrap_to)


def _left_out(out, more, wrap_to):
    """The line under a chart that says how many of its block's lines it does not draw, when any."""
    if more > 0:
        _emit(out, "… %d more not shown" % more, "dim", wrap_to, "clip")


GRAPH_ROW = ""    # the style of a row of _chart_lines: painted as none, and what a cut box gives up first (render_dashboard)


def _chart_lines(out, lines, room, window, wrap_to):
    """Several lines of one drawing, [(name, kind, an answer of GET /api/history)]: a row for each, its name and its bars from 0
    to 100 in its kind's colour, over one window, which the first row says (`24 h`) where the bars have an hour a column beside
    it. Where every line began inside the window, its bars are not all of it, and the row says since when instead, as long as
    the bars keep BARS_MIN. No numbers: the rows under it say them."""
    names = [clip(safe(name), max(1, room - 2 - BARS_MIN)) for name, _, _ in lines]
    wide = max(map(vwidth, names))
    window, least = "  " + safe(window) if window else "", BARS_WITH_WORDS    # the block's own words
    firsts = [data["first"] for _, _, data in lines]
    if all(firsts):
        window, least = "  since " + charts.when(min(firsts), time.time()), BARS_MIN
    if room - wide - 2 - vwidth(window) < least:
        window = ""
    cols = max(BARS_MIN, min(BARS, room - wide - 2 - vwidth(window)))
    of = {"from": min(data["from"] for _, _, data in lines), "to": max(data["to"] for _, _, data in lines), "scale": [0, 100]}
    for name, (_, kind, data) in zip(names, lines):
        points = [[p[0]] + [None if v is None else min(100, max(0, v)) for v in p[1:4]] for p in data["points"]]
        row = "%s%s  %s" % (name, " " * (wide - vwidth(name)), over_time({**of, "points": points}, cols))
        hue = BAR_HUES.get(str(kind).lower())
        _emit(out, (_marked(hue, row) if hue else row) + _marked("dim", window), GRAPH_ROW, wrap_to, "clip", ready=True)
        window = ""


def _chart(out, spec, width, history, wrap_to, hues=None):
    """One line per series (_chart_line). A chart block is JSON in one of three forms:
      {"title": T, "metric": M, "name": N | "metrics": [M, ...], "names": [N, ...], "host": H,
       "since": "24h", "to": T | "from": T, "to": T}
          the numbers come from the history store through the `history` callback; a name is what a person reads for its
          metric, which is its own name without one. With "state": {"metric": M, "on": W, "off": W} ("states": [...] beside
          "metrics") the last value has the word for what that second metric, stored as 1 or 0, was at it. With "kinds":
          [K, ...], the words a bar takes, those in percent are the lines of one drawing (_chart_lines). "colors" and
          "scales" are the page's alone, which draws those of one unit, or all, in one: here each has its line, with its numbers;
      {"title": T, "days": 14, "metrics": [M, ...], "names": [N, ...]}
          what each day says of results stored as 1 or 0, on every host that has them (_days);
      {"title": T, "series": {"name": [number, ...], ...}}
          data the tool computed itself, drawn as it is. The web page draws the same three forms (web/chart.js)."""
    if of_days(spec):
        return _days(out, spec, width, history, wrap_to, hues)
    title, more, own, failed = str(spec.get("title") or ""), 0, False, []    # failed: why each chart's request did, or ""
    if isinstance(spec.get("series"), dict):
        series = [(str(name), {"numbers": vals}) for name, vals in spec["series"].items()]
    else:
        metrics, names = chart_metrics(spec)
        own, series, more = any(names), [], max(0, len(metrics) - MAX_METRICS)
        for metric, name, state in zip(metrics[:MAX_METRICS], names, chart_states(spec)):
            try:
                data, why = history(metric, {**spec, "state": state}) if history else None, ""
            except Exception as e:    # a chart that cannot be drawn is "(no data)", never a failed run
                data, why = None, "" if getattr(e, "status", None) == 404 else str(e)    # 404: no history of it (yet)
            series.append((name or metric, {"data": data, "state": state}))
            failed.append(why)
    renamed = bool(title) and len(series) == 1 and not own    # one chart that isn't named goes by the block's title
    if renamed:
        series = [(title, series[0][1])]
    elif title:
        _emit(out, title, "bold", wrap_to, "clip")
    back = "" if isinstance(spec.get("series"), dict) or spec.get("from") or spec.get("to") else (
        spec["since"] if isinstance(spec.get("since"), str) and spec["since"] else "24h")
    back = SPANS.get(back, back)    # the window of a block that counts back
    if isinstance(spec.get("kinds"), list) and not isinstance(spec.get("series"), dict):
        there = [(name, kind, values) for (name, values), kind in itertools.zip_longest(series, spec["kinds"][:len(series)])
                 if values["data"] and values["data"]["points"]]    # a metric with no history yet has no line
        lines = [(name, kind, values["data"]) for name, kind, values in there if values["data"]["unit"] == "%"]
        if lines:
            _chart_lines(out, lines, wrap_to or width, back, wrap_to)
        lost = [(name, why) for (name, _), why in zip(series, failed) if why]    # named under the drawing, as on the page
        if not there:    # said once: with the first reason, and by the title of an unnamed line, which stands nowhere else
            lost = [(title if renamed else "", lost[0][1] if lost else "")]
        for name, why in lost:
            said = "(no data%s)" % (": " + safe(why) if why else "")
            _emit(out, safe(name) + ": " + said if name else said, None, wrap_to)
        series, back = [(name, values) for name, _, values in there if values["data"]["unit"] != "%"], "" if lines else back
    # several charts that count back: their window, which the page's row of ranges or its time axes say
    if len(series) > 1 and back:
        _emit(out, "last " + back, "dim", wrap_to, "clip")
    for name, values in series:
        _emit(out, _chart_line(name, wrap_to or width, **values), None, wrap_to, "clip", ready=True)
    _left_out(out, more, wrap_to)


def stream_lines(text, width, history=None, *, wrap_to=None, keep_blank=False, host=None, card=False, box=None,
                 color=True, inside=False, hues=None):
    """The markdown stream as (plain text, style) lines: what the page draws of the same text (web/md.js renderMarkdown; a
    test holds the two together, block kind by block kind), but for a `metrics` block, which only the page draws, as a
    table: a run's view follows its last line, and a hundred metric names there push the report off the screen. A pipe,
    `--raw` and `hk history` have the numbers. `host` is the one the text came from: a button's `hk run`
    line names it, as a tap runs it there, and a chart that names none asks for its history. With `wrap_to`, lines are
    wrapped (prose, findings) or clipped (tables, code, logs) to that many columns; without it they stay whole and the
    terminal wraps them. Blank lines around markdown are dropped, or kept with `keep_blank`. A `detail` block's body is
    drawn in place; a `detail` inside one (`inside`) is text, as code is.
    `card`: a card's section, which has no button and no detail, as on the page. `box` is a card in one of the
    dashboard's boxes, where rows are few: one line a finding, and the last LOG_TAIL lines of a log under a line that
    counts the others; it is the command that prints them all.
    `color`: whether the lines are painted; without it a finding's line says its level in a word. `hues`: the hosts' own
    colours (_hues), for a chart of days, whose rows are hosts."""
    out, card = [], card or box is not None
    for seg in segments(text, keep_blank=keep_blank):
        kind = seg.kind
        if kind == "metrics" or card and kind in ("action", "detail"):
            continue
        if kind == "markdown":
            rows = []
            for line in seg.body.split("\n") + [None]:
                if line is not None and line.lstrip().startswith("|"):
                    rows.append(line)
                    continue
                if rows:
                    _table(out, rows, width, wrap_to)
                    rows = []
                if line is None:
                    break
                if _HEADING.match(line):
                    _emit(out, plain(line), "bold", wrap_to, spans=True)
                else:
                    m = _BULLET.match(line)
                    lead = len(line) - len(line.lstrip(" "))
                    _emit(out, plain(line), None, wrap_to, indent=" " * (m.end() if m else lead), spans=True)
        elif kind == "status":
            p = parse(_fenced("status", seg.body))
            for f in p.findings:
                _emit(out, _dot(f.level, color) + f.text, LEVEL_STYLE[f.level], wrap_to,
                      "wrap" if box is None else "clip", indent=FINDING_INDENT)
            for line in p.bad_lines:
                _emit(out, line, None, wrap_to)
        elif kind == "log":
            title = " ".join(seg.info.split()[1:])
            if title:
                _emit(out, title, "dim", wrap_to, "clip")
            rows = seg.body.rstrip("\n").split("\n") if seg.body.strip() else []
            earlier = 0 if box is None else max(0, len(rows) - LOG_TAIL)
            if earlier:
                _emit(out, "… %d earlier line%s: %s" % (earlier, "" if earlier == 1 else "s", box), "dim", wrap_to,
                      "clip")
            for line in rows[earlier:]:
                _emit(out, line, "red" if _ERROR.search(line) else None, wrap_to, "clip")
        elif kind == "chart":
            p = parse(_fenced("chart", seg.body))
            for spec in p.charts:
                _chart(out, {"host": host, **spec} if host and not of_days(spec) else spec, width, history, wrap_to, hues)
            if p.bad_lines:    # no JSON object: the block as it is, as code
                _code(out, seg.body, wrap_to)
        elif kind == "action":
            p = parse(_fenced("action", seg.body))
            for a in p.actions:
                _emit(out, "[%s] %s" % (a.label, run_command(a.tool, host or ANY_HOST, a.args)), None, wrap_to, "clip")
            for line in p.bad_lines:
                _emit(out, line, None, wrap_to)
        elif kind == "detail" and not inside:
            out.extend(stream_lines(seg.body, width, history, wrap_to=wrap_to, keep_blank=keep_blank, host=host,
                                    color=color, inside=True))
        else:    # code, and a detail inside a detail
            _code(out, seg.body, wrap_to)
    return out


def render_stream(text, width, color, history=None, host=None):
    """A tool's markdown for a terminal, as a run on `host` printed it. `history(metric, spec)` returns the numbers a
    chart block plots (or None, or raises why there are none); without it charts say "(no data)"."""
    return "".join(paint(t, s, color) + "\n"
                   for t, s in stream_lines(text, width, history, keep_blank=True, host=host, color=color))


def _table_tail(text):
    """Where the run of markdown table rows that ends `text` (whole lines) starts: a table is drawn once it is
    whole, so its columns line up the same however the output arrived. Blank lines above a row go with it."""
    starts = [0] + [m.end() for m in _LINE_END.finditer(text)]
    if starts[-1] == len(text):
        starts.pop()
    cut = len(text)
    for start in reversed(starts):
        line = text[start:cut].lstrip()
        if not line.startswith("|") and (line or cut == len(text)):
            break
        cut = start
    return cut


class LiveStream:
    """render_stream for output as the server streams it, whole lines at a time: `feed(piece)` returns what can be drawn
    now (what is outside a fence, and not a table that may still grow), `finish()` the rest. The pieces together draw exactly
    what render_stream draws for the whole. `render` (text to what is drawn, empty for "") takes render_stream's place:
    `hk tui` keeps the (text, style) lines of stream_lines, to fit them to its screen."""

    def __init__(self, width, color, history=None, render=None, host=None):
        self._render = render or (lambda text: render_stream(text, width, color, history, host))
        self._settler = Settler()
        self._held = []    # trailing table rows, drawn with the rest of their table

    def feed(self, piece):
        done = self._settler.feed(piece)
        cut = _table_tail(done)
        if not cut:    # nothing, or more rows of the table held
            self._held.append(done)
            return self._render("")
        ready, self._held = "".join(self._held) + done[:cut], [done[cut:]]
        return self._render(ready)

    def finish(self):
        rest, self._held = "".join(self._held) + self._settler.rest(), []
        return self._render(rest)


# -- the dashboard ----------------------------------------------------------------------------------

def resolve_host(status, text):
    """The name of the host `text` (name, user@name, address or alias) points at in the status JSON, else None."""
    hosts = [SimpleNamespace(name=h["name"], address=h.get("address") or "", aliases=h.get("aliases") or [])
             for h in status.get("hosts") or []]
    h = find_host(hosts, text)
    return h.name if h else None


def _age(seconds):
    s = max(0, int(seconds))
    if s < 60:
        return "%ds ago" % s
    if s < 3600:
        return "%dm ago" % (s // 60)
    if s < 86400:
        return "%dh ago" % (s // 3600)
    return "%dd ago" % (s // 86400)


NEED_SHOWN = 8    # warn and fail findings the dashboard lists before "+N more (hk status)"
FINDING_HINT = "hk ask --finding N: Claude looks into finding N, and changes nothing without asking."
NOTE_HINT = "hk case N dismiss: the note of case N goes, as Dismiss on the page (a fold's own command is under it)."
FINDING_NOTE_HINT = ("hk dismiss --finding N: the note of finding N goes until its tool reports it in other words, at "
                     "another level, or stops, as Dismiss on the page.")


def _hues(status):
    """{host name: its colour} of the hosts that have one (hosts.toml `color`)."""
    return {h["name"]: h["color"] for h in status.get("hosts") or [] if h.get("color") in HUES}


def _named(name, hues):
    """A host's name, safe, in its own colour."""
    hue = (hues or {}).get(name)
    return _marked(hue, safe(name)) if hue else safe(name)


def _finding_text(f, color=True, hues=None):
    """The finding's line, safe: its dot, the host in its own colour, the text."""
    return safe(_dot(f.get("level"), color)) + (_named(f["host"], hues) + ": " if f.get("host") else "") + safe(f["text"])


def _ids(f):
    """The case ids a finding's row stands for: the server's `cases` (several on a fold of notes), else its `case`."""
    many = f.get("cases")
    ids = many if isinstance(many, list) and many else [f.get("case")]
    return [i for i in ids if isinstance(i, int) and not isinstance(i, bool)]


def _case_tag(f):
    """` [case <id>]` for a finding that has a case (`hk case <id>`), ` [cases 12-21]` for a fold, else ""."""
    ids = _ids(f)
    return _case_ranges(ids) if ids else ""


def _bare_note(f):
    """A note the server says takes Dismiss and that has no case to name: `hk dismiss --finding` takes it."""
    return f.get("dismiss") is True and not _ids(f)


def _tagged(f, width, compact, color=True, hues=None):
    """The finding's line, its case tag kept whole after a clipped text in `compact` (the dashboard). In full (hk status)
    one the server says can be looked into, or dismissed with no case to name, has its number instead, for `hk ask
    --finding` and `hk dismiss --finding`."""
    tag = _case_tag(f) or (" [finding %s]" % f.get("id") if (f.get("look") is True or _bare_note(f)) and not compact
                           else "")
    text = _finding_text(f, color, hues)
    if compact and tag and vwidth(text) + len(tag) > width:
        return clip(text, max(1, width - len(tag))) + tag
    return text + tag


def own_cases(status, host):
    """The open cases that wait on the user but have no finding of their own: the ones the daemon flags
    `needs_you` (cases.needs_you), which its verdict counts too. A host's own are those that name it (`hosts`: a
    suggestion may name several)."""
    return [c for c in status.get("open_cases") or []
            if isinstance(c, dict) and c.get("needs_you") is True
            and (host is None or host in (c.get("hosts") or [c.get("host")]))]


def _case_style(c):
    """The case's colour from the daemon's `level` (cases.level_of), as the page colours it."""
    level = c.get("level") or ("fail" if c.get("kind") == "security" else "warn")
    return LEVEL_STYLE.get(level, "yellow")


def _case_line(c, hues=None):
    """The case's line, safe, its host in its own colour."""
    return safe("case %s " % c.get("id")) + _named(c.get("host") or "?", hues) + safe(": %s" % (c.get("title") or ""))


def case_ranges(ids):
    """`7`, or `12-13, 15-21, 25`: hk's words for a list of cases."""
    return _case_ranges(ids).strip()[1:-1].partition(" ")[2]


def _case_ranges(ids):
    """` [case 7]`, or ` [cases 12-13, 15-21, 25]`: the numbers sorted, runs of consecutive ones as ranges."""
    ids = sorted(set(ids))
    if len(ids) == 1:
        return " [case %d]" % ids[0]
    runs = []
    for i in ids:
        if runs and i == runs[-1][1] + 1:
            runs[-1][1] = i
        else:
            runs.append([i, i])
    return " [cases %s]" % ", ".join("%d" % a if a == b else "%d-%d" % (a, b) for a, b in runs)


def fold_command(f):
    """`hk case 41-42,44 dismiss` for a fold of notes the server sent (`cases`, more than one, and `dismiss`), else None:
    its own list, as hk case reads it, never an example."""
    ids = _ids(f)
    if f.get("dismiss") is not True or len(set(ids)) < 2:
        return None
    return "hk case %s dismiss" % case_ranges(ids).replace(" ", "")


def _note_lines(notes, width, color=True, hues=None):
    """The notes packed onto as few lines as they fit (whole notes, ` · ` between them), each line led by a blue dot
    (_dot) and dim, as (text, style). Each is a row as the server sent it: a fold of repeats is the server's (its ` ×N` text and
    its `cases`), never one of hk's own. A note too long for a line is cut, as findings are (`_tagged`): its text, never
    its case tag, so the case stays readable; a fold is wrapped instead, its other lines indented (FINDING_INDENT), as a
    cut case list would lose case numbers. One without a case is cut at the line's end."""
    dot = _dot("note", color).replace("●", _marked("note", "●"))
    room = width - vwidth(dot)
    lines, cur = [], ""
    for f in notes:
        label = (_named(f["host"], hues) + ": " if f.get("host") else "") + safe(f["text"])
        tag, many = _case_tag(f), len(set(_ids(f))) > 1
        item = label + tag
        if tag and vwidth(item) > room:    # too long for a line of its own: the case goes first
            if cur:
                lines.append(dot + cur)
                cur = ""
            if many:
                lines.extend(wrap(dot + item, width, FINDING_INDENT))
            else:
                lines.append(dot + clip(label, max(1, room - vwidth(tag))) + tag)
            continue
        joined = cur + " · " + item if cur else item
        if cur and vwidth(joined) > room:
            lines.append(dot + cur)
            joined = item
        cur = joined
    if cur:
        lines.append(dot + cur)
    return [(clip(line, width), "dim") for line in lines]


def _open_prompts(status, host=None):
    """What waits on the user in the status, or in a case's detail shaped {"agent": …}; `host` keeps only its own."""
    agent = status.get("agent") if isinstance(status.get("agent"), dict) else {}
    return [p for p in agent.get("prompts") or [] if isinstance(p, dict) and (host is None or p.get("host") == host)]


def _prompt_form(p):
    """How to answer it. A question's labels fill its questions in order; only `shown` says what would run."""
    if p.get("kind") == "question":
        return "(hk prompt %s answer <label>… or --other TEXT)" % p.get("id")
    if p.get("differs"):    # what would run isn't what anyone reads: the server refuses its Allow (`allow_why` says why)
        return "(hk prompt %s deny [reason])" % p.get("id")
    return "(hk prompt %s allow, or deny [reason])" % p.get("id")


def _prompt_lead(p):
    return "prompt %s: %s" % (p.get("id"), p.get("say") or "")


def _cut_tail(p):
    return "… (cut: hk ask --case %s shows it whole)" % p.get("case")


def _question_lines(p):
    """Each question and its options as the server sends them to be drawn (`shown`: a bidi mark, a separator or a tag
    character written out as an escape); `hk prompt N answer` takes a label in that form or as it is stored."""
    out = []
    for q in p.get("questions") or []:
        out.append("  %s (%s)" % (safe(q.get("shown")), "pick any" if q.get("multiSelect") else "pick one"))
        options = q.get("options") if isinstance(q.get("options"), list) else []
        for o in (o for o in options if isinstance(o, dict) and isinstance(o.get("label"), str)):
            out.append("    " + safe(str(o.get("shown")) + (": %s" % o["description"] if o.get("description") else "")))
    return out


def _differs_note(p):
    """The server's words for why a prompt can't be allowed, or None."""
    return "  " + safe(p["allow_why"]) if p.get("allow_why") else None


def _prompt_case(p, hues=None):
    """The case a prompt is about, safe: `case N on HOST: title`, the host in its own colour."""
    return safe("case %s on " % p.get("case")) + _named(p.get("host") or "?", hues) + safe(": %s" % (p.get("title") or ""))


def prompt_block(p, named=False, hues=None):
    """One prompt view as safe lines, whole and never wrapped, since wrap() folds a run of spaces and this is what
    would run. Only the first line starts at the left edge: what Claude wrote is indented, so it can't pass for a
    prompt. A prompt cut by the status names no way to allow it, and a question's words are all there, cut or not.
    `named`: a line says which case it is about (a list of prompts; `hk ask` is already in the one conversation), its host
    in its colour of `hues`, for a caller that paints."""
    if p.get("kind") == "question":
        out = [safe("%s %s" % (_prompt_lead(p), _prompt_form(p)))] + _question_lines(p)
    else:
        shown = lines(str(p.get("shown") or "")) or [""]
        tail = _cut_tail(p) if p.get("cut") else None
        if len(shown) > 1:
            out = [safe(_prompt_lead(p) + ("" if tail else " " + _prompt_form(p)))]
            out += ["    " + safe(line) for line in shown]
            out[-1] += safe(tail or "")
        elif tail:
            out = [safe("%s `%s%s" % (_prompt_lead(p), shown[0], tail))]
        else:
            out = [safe("%s `%s` %s" % (_prompt_lead(p), shown[0], _prompt_form(p)))]
    if named and p.get("title"):    # which conversation it is, before anyone answers
        out.append("  " + _prompt_case(p, hues))
    if p.get("description"):    # Claude's words, one line, behind the lead: never a line that reads as the why line
        out.append("  " + safe(DESCRIPTION_LEAD + str(p["description"])))
    if p.get("why"):    # the server's one line on why Claude Code asked, as it sent it
        out.append("  " + safe(p["why"]))
    note = _differs_note(p)
    if note:
        out.append(note)
    if p.get("mark"):
        out.append("  " + safe(p["mark"]))
    return out


def _limit_lines(status):
    agent = status.get("agent") if isinstance(status.get("agent"), dict) else {}
    return [safe(agent["limit_text"])] if agent.get("limit_text") else []


def _amber(text):
    """`text` (already safe) as an amber colour span."""
    return _marked("warn", text)


def claude_line(claude):
    """The dashboard's one line on the Claude Code sessions open on the hub (the status's `claude`, sessions.py), as
    (safe text with its colour marks, style), or None from a daemon that sends none: the counts by state, the names of
    those waiting for you in amber, the subagents they have working in all (never amber: an agent at work waits on no
    one), or in its place the server's words saying they aren't tracked, then housekeepd's agent in the server's words
    (`parts`, its turns' subagents among them), the part naming the cases that wait for you in amber. A folder that
    could not be read is a dim line saying why, never "none open", and the agent still follows it, as on the page. The
    agent's turns are not listed one by one: each prompt has its own lines under this one."""
    if not isinstance(claude, dict):
        return None
    agent = claude.get("agent") if isinstance(claude.get("agent"), dict) else None
    if agent:
        words = [(safe(str(p.get("text") or "")), p.get("state") == "waiting") for p in agent.get("parts") or []
                 if isinstance(p, dict)]
        agent = "".join(_amber(text) if amber else text for text, amber in words)
    if claude.get("error"):
        return "Claude: " + safe(claude["error"]) + (" · " + agent if agent else ""), "dim"
    open_ = [s for s in claude.get("sessions") or [] if isinstance(s, dict)]
    states = [s.get("state") for s in open_]
    waiting = [safe(s.get("name") or "?") for s in open_ if s.get("state") == "waiting"]
    unreadable = claude.get("unreadable") if isinstance(claude.get("unreadable"), int) else 0
    parts = ["%d open" % len(open_)] if open_ else [] if unreadable else ["none open"]    # an unreadable one may be open
    if states.count("working"):
        parts.append("%d working" % states.count("working"))
    if waiting:
        parts.append(_amber("%d waiting for you (%s)" % (len(waiting), ", ".join(waiting))))
    if states.count("idle"):
        parts.append("%d idle" % states.count("idle"))
    unknown = len(states) - states.count("working") - len(waiting) - states.count("idle")
    if unknown:
        parts.append("%d in another state" % unknown)
    if claude.get("agents_words"):    # the server's total: none from a daemon from before it was sent
        parts.append(safe(str(claude["agents_words"])))
    elif claude.get("agents_note"):    # the hook has recorded nothing since the boot: none counted is no "none"
        parts.append(safe(str(claude["agents_note"])))
    if unreadable:
        parts.append("%d record%s unreadable" % (unreadable, "" if unreadable == 1 else "s"))
    if agent:
        parts.append(agent)
    return "Claude: " + " · ".join(parts), None


def _compact_prompt(p, width):
    """One line. The way to answer shows only when all of what it answers does; otherwise it says where to read it."""
    if p.get("kind") == "question":
        text = '%s `%s`' % (_prompt_lead(p), " / ".join(str(q.get("shown")) for q in p.get("questions") or []))
        tail = " " + _prompt_form(p)
    elif p.get("cut"):
        text, tail = "%s `%s" % (_prompt_lead(p), p.get("shown")), _cut_tail(p)
    else:
        text, tail = "%s `%s`" % (_prompt_lead(p), p.get("shown")), " " + _prompt_form(p)
    text, tail = safe(text), safe(tail)
    if vwidth(text + tail) <= width:
        return text + tail
    short = " (hk ask --case %s)" % p.get("case")
    return clip(clip(text, max(1, width - len(short))) + short, width)


def _head(status, host, width, compact=False, room=None, keep=0, color=True):
    """The verdict line, the need-you findings with their actions, then the notes, as (plain, style) lines. In full
    (hk status) every finding is wrapped whole, a blank line between the groups. `compact` (the dashboard): one line
    per finding cut to the width, at most NEED_SHOWN of them, then the notes packed into dim lines (the same note on
    several cases folded into one). `room` (compact only, the watch view) is the rows that the cards leave when none of
    them is cut, `keep` the rows the head has whatever they take. A head with more lines than `room` gives up its notes,
    which become one count line (when they take more than one); one that also has more than `keep`, the findings' "→"
    button lines, then the end of the cases list, down to its "+N more" line. Where the buttons alone made room for the
    notes with no card cut, they are whole again. The verdict, the Claude line (claude_line), the findings, the prompts
    and the suggestions line are never cut, so the head can still have more."""
    hues = _hues(status)
    findings = [f for f in status.get("findings") or [] if host is None or f.get("host") == host]
    need = [f for f in findings if f["level"] in ("warn", "fail")]
    notes = [f for f in findings if f["level"] == "note"]
    cases = own_cases(status, host)
    if host is None and isinstance(status.get("verdict"), dict) and status["verdict"].get("text"):
        verdict = status["verdict"]["text"]
    else:
        # as the server counts (Engine.status): a prompt counts by itself only on a closed case, since an open one's case
        # or its finding is counted already
        waiting = ({p.get("case") for p in _open_prompts(status, host)}
                   - {c.get("id") for c in status.get("open_cases") or [] if isinstance(c, dict)})
        verdict = verdict_text(len(need) + len(cases) + len(waiting), len(notes))
    prompts = _open_prompts(status, host)
    asking = {p.get("case") for p in prompts}
    listed = [c for c in cases if c.get("id") not in asking]    # a case with a prompt is named by the prompt's lines
    top = ("red" if any(f["level"] == "fail" for f in need) or any(c.get("level") == "fail" for c in cases)
           else "yellow" if need or cases or prompts else "blue" if notes else "green")
    lines = []
    _emit(lines, verdict, "bold " + top, width)
    claude = claude_line(status.get("claude")) if compact and host is None else None
    if claude:    # one logical line, wrapped: never cut by the fitting below
        _emit(lines, claude[0], claude[1], width, ready=True)
    if host is None and status.get("tools_off_line"):
        _emit(lines, status["tools_off_line"], "dim", width, "clip" if compact else "wrap")
    if compact:
        for p in prompts[:NEED_SHOWN]:
            lines.append((_compact_prompt(p, width), "yellow"))
            if p.get("title"):    # the case it is about: the case row below is not drawn for a case with a prompt
                lines.append((clip("  " + _prompt_case(p, hues), width), "yellow"))
            if p.get("why"):
                lines.append((clip("  " + safe(p["why"]), width), "yellow"))
            note = _differs_note(p)
            if note:
                lines.append((clip(note, width), "yellow"))
            if p.get("mark"):
                lines.append((clip("  " + safe(p["mark"]), width), "yellow"))
        if len(prompts) > NEED_SHOWN:
            _emit(lines, "+%d more prompts (hk prompts)" % (len(prompts) - NEED_SHOWN), "dim", width, "clip")
        lines.extend((clip(line, width), "dim") for line in _limit_lines(status))
        need_lines, bare = [], []    # each finding's line then its buttons; the findings' lines alone
        for f in need[:NEED_SHOWN]:
            _emit(bare, _tagged(f, width, True, color, hues), LEVEL_STYLE[f["level"]], width, "clip", ready=True)
            need_lines.append(bare[-1])
            for a in f.get("actions") or []:
                _emit(need_lines, "  → " + run_command(a["tool"], a.get("host"), a.get("args") or {}, a.get("label")),
                      None, width, "clip")
        more_need = []
        if len(need) > NEED_SHOWN:
            _emit(more_need, "+%d more (hk status)" % (len(need) - NEED_SHOWN), "dim", width, "clip")
        note_lines = _note_lines(notes, width, color, hues)
        ideas_line = []
        ideas = (status.get("verdict") or {}).get("suggestions") if host is None else 0
        if ideas:
            _emit(ideas_line, "%d suggestion%s: hk show --suggestions" % (ideas, "" if ideas == 1 else "s"), "dim",
                  width, "clip")
        shown = min(len(listed), NEED_SHOWN)
        if room is not None:
            def size():
                return (len(lines) + len(need_lines) + len(more_need) + len(note_lines) + len(ideas_line) + shown
                        + (len(listed) > shown))
            whole_notes, uncut = note_lines, room    # `uncut`: the rows of a head that cuts no card
            if size() > room and len(note_lines) > 1:    # a card would be cut: the notes go first, where a count is shorter
                note_lines = []
                _emit(note_lines, "%d note%s: hk status" % (len(notes), "" if len(notes) == 1 else "s"), "dim", width,
                      "clip")    # one: a fold whose cases wrap
            room = max(room, keep)
            if size() > room:
                need_lines = bare    # then the buttons
                if size() - len(note_lines) + len(whole_notes) <= uncut:    # which made room for the notes themselves
                    note_lines = whole_notes
            while shown and size() > room:
                shown -= 1    # last the cases, down to the "+N more" line that takes the place of those cut
        lines.extend(need_lines + more_need + note_lines + ideas_line)
        for c in listed[:shown]:
            _emit(lines, _case_line(c, hues), _case_style(c), width, "clip", ready=True)
        if len(listed) > shown:
            _emit(lines, "+%d more cases (hk cases --open)" % (len(listed) - shown), "dim", width, "clip")
        return lines
    words = [line for p in prompts for line in prompt_block(p, named=True, hues=hues)]
    limit = _limit_lines(status)
    if words or limit:
        lines.append(("", None))
    lines.extend((line, "yellow") for line in words)
    lines.extend((line, "dim") for line in limit)
    for group in (need, notes):
        if group:
            lines.append(("", None))
        for f in group:
            _emit(lines, _tagged(f, width, False, color, hues), LEVEL_STYLE[f["level"]], width, indent=FINDING_INDENT,
                  ready=True)
            # a command is one line, never wrapped, so a copy pastes whole (the terminal folds it on screen)
            for a in f.get("actions") or []:
                _emit(lines, "  → " + run_command(a["tool"], a.get("host"), a.get("args") or {}, a.get("label")),
                      None, None)
            fold = fold_command(f)
            if fold:    # its own list: a range typed by hand could run into another note's case
                _emit(lines, "  → " + fold, "dim", None)
    if listed:
        lines.append(("", None))
    for c in listed:
        _emit(lines, _case_line(c, hues), _case_style(c), width, indent=FINDING_INDENT, ready=True)
    hints = [h for h, shown in ((FINDING_HINT, any(f.get("look") is True for f in need + notes)),
                                (NOTE_HINT, any(f.get("dismiss") is True and not _bare_note(f) for f in notes)),
                                (FINDING_NOTE_HINT, any(_bare_note(f) for f in notes))) if shown]
    if hints:
        lines.append(("", None))
    for h in hints:
        _emit(lines, h, "dim", width)
    return lines


def render_status(status, width, color, *, host=None):
    """Just the verdict and the findings (what `hk status` prints)."""
    return "".join(paint(t, s, color) + "\n" for t, s in _head(status, host, max(MIN_WIDTH, width), color=color))


def _box(title, dot, edge, right, body, width, color):
    """A card as lines of exactly `width` columns: ╭─ ● title ──── right ─╮, the body rows, ╰──╯. `title` is safe."""
    title = clip(title, max(1, width - 9))
    right = right if right and 7 + 2 + vwidth(title) + 2 + vwidth(right) <= width else ""
    fill = width - 7 - 2 - vwidth(title) - (1 + vwidth(right) if right else 0)
    e = lambda t: paint(t, edge, color)
    top = (e("╭─ ") + paint("●", dot, color) + " " + paint(title, "bold", color) + " " + e("─" * fill)
           + (" " + paint(right, "dim", color) + e(" ─╮") if right else e("──╮")))
    rows = []
    for text, style in body:
        text = clip(text, width - 4)
        rows.append(e("│") + " " + paint(text, style, color) + " " * (width - 4 - vwidth(text)) + " " + e("│"))
    return [top] + rows + [e("╰" + "─" * (width - 2) + "╯")]


def section_lines(sec, width, history, color, box=None, hues=None):
    """A card's section drawn, without its blank lines (`box` as in stream_lines). One that can't be drawn is a line that
    says so, as on the page, and the view goes on: what is in a card is a host's text, and one card never ends the rest."""
    out = []
    try:
        out = [line for line in stream_lines(sec["markdown"], width, history, wrap_to=width, host=sec.get("host"),
                                             card=True, box=box, color=color, hues=hues) if unmark(line[0]).strip()]
    except Exception as e:
        _emit(out, "This card could not be drawn: %s" % e, "red", width)
    return out


def _card_body(card, sections, folded, inner, now, history, color, hues=None):
    """(body lines, header age) of a card's box: each section's grey reason and markdown, without blank lines; with
    several sections, a line naming the host and the age of each. The hosts of `folded` (the server's: nothing to read in
    their sections) share the last line, as on the page, as old as the oldest of them."""
    body = []
    many = len(sections) > 1
    for sec in (s for s in sections if s["host"] not in folded):
        age = _age(now - sec["updated"]) if sec.get("updated") else None
        if many:
            body.append((clip("%s · %s" % (_named(sec["host"], hues), age or "no data"), inner), "bold"))
        if sec.get("grey"):
            _emit(body, "○ " + str(sec["grey"]), "grey", inner, indent="  ")
        if sec.get("markdown"):
            body.extend(section_lines(sec, inner, history, color, "hk read %s %s" % (card.get("tool"), sec["host"]), hues))
        elif not sec.get("grey"):
            body.append(("(no data yet)", "dim"))
    if folded:
        oldest = min(s["updated"] for s in sections if s["host"] in folded)
        for line in wrap("%s: %s · %s" % (", ".join(_named(h, hues) for h in folded), _marked("ok", "ok"), _age(now - oldest)),
                         inner):
            body.append((line, None))
    return body, (None if many else (age if sections else None))


def columns_for(width):
    """How many columns of cards fit `width`: one, two from TWO_COLUMNS, three from THREE_COLUMNS, four from
    FOUR_COLUMNS."""
    return 4 if width >= FOUR_COLUMNS else 3 if width >= THREE_COLUMNS else 2 if width >= TWO_COLUMNS else 1


def pack(heights, columns):
    """The column of each card, in order: each goes under the column that is shortest so far (the leftmost of a
    tie), as the page packs its cards, so a tall card leaves no gap beside it."""
    tops, out = [0] * columns, []
    for h in heights:
        c = tops.index(min(tops))
        out.append(c)
        tops[c] += h
    return out


BOX_MIN = 4    # a cut box is at least its title border, one body line, the "more" line (it must say it is cut, and
                # by how much) and its bottom border: with no body line it would show nothing of what it holds;
                # _floor adds the header lines it keeps besides
MORE_HINT = "run without -n"    # where the whole frame is seen: one-shot output is never fitted to the height; the
                                # same words fit `hwstat -n` and `hk dashboard -n`


def _floor(body):
    """The least height a cut box has: BOX_MIN and its leading header lines, the bold ones (a table's header, a
    `host · age` label of a card with several hosts, a heading), so that a cut box still shows a line of what the
    header heads: a header alone ("<host> · 1h ago", "Backup Job Last State") says nothing."""
    lead = 0
    while lead < len(body) and body[lead][1] == "bold":
        lead += 1
    return BOX_MIN + lead


def _packed_height(heights, columns):
    """The height of the tallest column once boxes of these heights are packed into `columns`."""
    tops = [0] * columns
    for h, c in zip(heights, pack(heights, columns)):
        tops[c] += h
    return max(tops)


def _fit(heights, floors, columns, room):
    """The boxes' heights, cut so that the packed columns fit `room` lines: a line at a time from the tallest box still
    over its floor. So the tallest are cut first, and the tallest column fills its room: a line less in one box is at most
    a line less in it, however the boxes then pack. At worst every box is at its floor."""
    heights = list(heights)
    while _packed_height(heights, columns) > room:
        tall = max(range(len(heights)), key=lambda i: (heights[i] > floors[i], heights[i], i))
        if heights[tall] <= floors[tall]:
            break
        heights[tall] -= 1
    return heights


def render_dashboard(status, width, color, *, host=None, hide=frozenset(), history=None, rows=None):
    """The terminal view of the home page: the verdict, the findings (one line each), then the cards as boxes packed
    into columns (two from 100 columns, three from 150, four from 300, one below). `host` (any spelling find_host
    takes) keeps only that host's findings and sections; `hide` drops cards by id or tool name. LookupError for a host
    the status does not know. `rows` (the watch view) fits the frame to that many terminal rows: at most rows - 1
    lines, as a frame of `rows` lines scrolls the screen by one through the newline after its last line. The head
    gives way to the cards (see _head) but keeps half the rows, less its notes; the tallest boxes are cut first, each
    keeping its header lines and ending with a line saying how many lines it hides (a graph's rows are hidden first); a
    frame still too tall (a tiny terminal) loses its bottom, its last line saying how many lines are cut."""
    width = max(MIN_WIDTH, width)
    name = None
    if host is not None:
        name = resolve_host(status, host)
        if name is None:
            raise LookupError("unknown host: %s" % host)
    hidden = {h.lower() for h in hide}
    now = status.get("generated") or time.time()
    columns = columns_for(width)
    box_w = (width - (columns - 1)) // columns
    boxes, hues = [], _hues(status)
    for card in status.get("cards") or []:
        if card.get("id", "").lower() in hidden or card.get("tool", "").lower() in hidden:
            continue
        sections = [s for s in card.get("sections") or [] if name is None or s.get("host") == name]
        if not sections:
            continue
        folded = card.get("folded") or [] if name is None else []    # a host's own dashboard shows its sections whole
        body, age = _card_body(card, sections, folded, box_w - 4, now, history, color, hues)
        color_name = card.get("color")
        edge = CARD_STYLE.get(color_name) if color_name in ("red", "amber") else "dim"
        boxes.append((_named(card.get("title") or card.get("id") or "?", hues), CARD_STYLE.get(color_name), edge, age, body))
    heights = [len(b[4]) + 2 for b in boxes]    # the body and the two borders
    limit = None if rows is None else max(1, rows - 1)
    room = keep = None
    if limit is not None:
        cards = 1 + _packed_height(heights, columns) if boxes else 0    # the blank line, then the cards whole
        # the head gives way to the cards by what they need, but keeps half the rows, less its notes: the cards are the
        # live part a watch view exists for, and the verdict and what needs you are the part it must not lose
        room, keep = limit - cards, limit // 2
    head = _head(status, name, width, compact=True, room=room, keep=keep, color=color)
    out = [paint(t, s, color) for t, s in head]
    if boxes:
        out.append("")
    fitted = heights
    if limit is not None and boxes:
        fitted = _fit(heights, [_floor(b[4]) for b in boxes], columns, limit - len(out))
    drawn = []
    for (title, dot, edge, age, body), height, most in zip(boxes, heights, fitted):
        if height > most:
            keep = most - 3    # the top border, the "more" line and the bottom border take the other three
            more = "… %d more lines: %s" % (len(body) - keep, MORE_HINT)
            # a graph's rows say no number, and the rows under it do: they go first, its last first
            gives = set([i for i, line in enumerate(body) if line[1] == GRAPH_ROW][-(len(body) - keep):])
            body = [line for i, line in enumerate(body) if i not in gives][:keep] + [(more, "dim")]
        drawn.append(_box(title, dot, edge, age, body, box_w, color))
    boxes = drawn
    stacks = [[] for _ in range(columns)]
    for box, c in zip(boxes, pack([len(b) for b in boxes], columns)):
        stacks[c].extend(box)
    for i in range(max((len(st) for st in stacks), default=0)):
        cells = [st[i] if i < len(st) else " " * box_w for st in stacks]
        out.append(" ".join(cells).rstrip())
    if limit is not None and len(out) > limit:
        kept = out[:limit - 1]
        if kept and not kept[-1]:    # the blank between the head and the cards would be right above the cut line:
            kept[-1] = out[limit - 1]    # the next line takes its place, so the rows are all used
        cut = "… %d more lines: %s, or a taller window" % (len(out) - len(kept), MORE_HINT)
        out = kept + [paint(clip(cut, width), "dim", color)]
    return "\n".join(out) + "\n"

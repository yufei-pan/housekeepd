"""The markdown stream: fenced typed blocks inside plain markdown (docs/design.md, The markdown stream).

segments() splits a text into markdown and fenced blocks with CommonMark fence rules, so text inside a
`log`, `code` or `detail` fence can never be mistaken for a block. parse() reads the blocks housekeepd acts on. A
`detail` block is markdown for the detail view alone: parse() reads none of it, so findings, metrics and card buttons
never come from one, and the card leaves it out (drop_detail); an action inside one draws as it does in a live detail
view."""
from dataclasses import dataclass, field
import json
import math
import re
import unicodedata

from hkcore.toolspec import parse_duration

LEVEL_ORDER = {"ok": 0, "note": 1, "warn": 2, "fail": 3}
_SYNONYMS = {"good": "ok", "info": "note", "warning": "warn", "error": "fail", "crit": "fail",
             "critical": "fail", "bad": "fail"}
KINDS = ("status", "metrics", "chart", "log", "action", "detail")
# An inline colour span in tool markdown: {{level:text}}, text one line without "{{" or "}}" (hktool's color() breaks
# both up), so a line is read in one pass. The level is read as a status level (any case, the synonyms, spaces around it:
# span_level) or dim. The page (web/md.js) and the terminal (term.py) colour it; plain-text uses (pushes, the digest)
# keep the text. A marker with any other level stays as written.
SPAN_LEVELS = ("ok", "note", "warn", "fail", "dim")
SPAN = re.compile(r"\{\{([ \tA-Za-z]+):((?:(?!\{\{)[^\n\r])+?)\}\}")
# A bar in tool markdown: {{bar:93}}, how full something is from 0 to 100, or {{bar:93/50}} with a mark at 50, and what it
# is of in a word, {{bar:93 cpu}} (hktool's bar()). The page (web/md.js) and the terminal (term.py) draw it; the number it
# stands for is text beside it, so a plain-text use leaves nothing in its place. What holds no plain number stays as written.
BAR = re.compile(r"\{\{[ \t]*bar[ \t]*:[ \t]*(-?[0-9]+(?:\.[0-9]+)?)[ \t]*(?:/[ \t]*(-?[0-9]+(?:\.[0-9]+)?)[ \t]*)?"
                 r"(?:([a-z]+)[ \t]*)?\}\}", re.I)
# Each kind's colour, of config.HUES. A bar of another word, or of none, is drawn in the notes' blue. CPU, memory and GPU are
# lines of one graph too, so theirs are three that no eye takes for each other (docs/design.md, "The colours that tell things apart").
BAR_HUES = {"cpu": "blue", "memory": "lime", "gpu": "pink", "disk": "cyan", "plan": "violet"}


def parse_level(word):
    w = word.strip().lower()
    if w in LEVEL_ORDER:
        return w
    return _SYNONYMS.get(w)


def span_level(word):
    """A colour span's level (one of SPAN_LEVELS), or None: a status level as parse_level reads it, or dim."""
    w = word.strip().lower()
    return "dim" if w == "dim" else parse_level(w)


def bar_of(m):
    """(value, mark or None, hue or None) of a BAR match, a number outside 0 to 100 as the nearer end."""
    value, mark = (None if n is None else min(100.0, max(0.0, float(n))) for n in m.groups()[:2])
    return value, mark, BAR_HUES.get((m.group(3) or "").lower())


def strip_bars(text):
    """`text` without its bars, each with the blank after it."""
    return re.sub(BAR.pattern + "[ \\t]?", "", str(text), flags=re.I)


def strip_spans(text):
    """`text` with every colour span replaced by its text and without its bars: for anything that goes out as plain text."""
    return SPAN.sub(lambda m: m.group(2) if span_level(m.group(1)) else m.group(0), strip_bars(text))


# Bidi marks and overrides, the line and paragraph separators (str.splitlines() breaks a line at them, a terminal doesn't),
# and the tag block, which draws nothing and reaches a model as text. Every client writes them out as escapes wherever it
# draws outside text (bidi_escaped: the page's el(), web/md.js esc() and inlineText(), term.safe() and defuse(), the
# push sender), the page through web/md.js bidiEscaped, held to this list by a test over every code point but the
# surrogates. What the API serves, `--json` and a piped `hk run` or `hk read` (with or without `--raw`) keep them as
# stored, but for a prompt's own texts, which the server writes out (docs/design.md, "Outside text: stored, served,
# drawn").
BIDI = "\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f"
_BIDI_CHARS = re.compile("[%s]" % BIDI)


def bidi_escaped(text):
    """`text` with each character of BIDI (the bidi controls, the line and paragraph separators and the tag characters)
    written out as Python's `unicode_escape` writes it (`\\u202e`, `\\U000e0041`, lower-case hex): drawn as it is, outside
    text would have the eye read it reversed, break a line where the page doesn't, or hide words. Each client calls it
    where it draws outside text, so every client shows the same words; a prompt's view also stores some texts in this
    form. Display only: a text that is matched, parsed or sent back is kept as stored. Idempotent, as what it writes is
    ASCII. Not agent.visible: that would escape every accent and dash."""
    return _BIDI_CHARS.sub(lambda m: m.group().encode("unicode_escape").decode(), str(text))


# What stands before Claude's own description of a tool call wherever it is drawn (a push, `hk`, the page's app.js, which
# keeps these words as its own copy, held to them by a test): the description is Claude's words, so a client never shows
# it as a line of its own, where it could pass for the server's "Why Claude Code asked:" line.
DESCRIPTION_LEAD = "Claude's description: "


def one_line(text):
    """`text` as one line: control characters (newlines too) become spaces, and runs of spaces one."""
    return " ".join("".join(" " if unicodedata.category(c) == "Cc" else c for c in str(text)).split())


def _plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def verdict_text(need_you, notes, suggestions=0):
    head = "All good" if not need_you else "%s %s you" % (_plural(need_you, "thing"),
                                                          "needs" if need_you == 1 else "need")
    return (head + (" · " + _plural(notes, "note") if notes else "")
            + (" · " + _plural(suggestions, "suggestion") if suggestions else ""))


@dataclass
class Segment:
    kind: str    # markdown, status, metrics, chart, log, action, detail, code
    info: str    # the fence's info string ("" for markdown)
    body: str
    span: tuple = field(default=(0, 0, 0), compare=False, repr=False)    # a fence: its line numbers (open, body end, end)


_LINES = re.compile(r"\r\n|\r|\n")    # CommonMark line endings; not U+2028, \x0b, \x1c and the rest of splitlines()


def lines(text):
    """`text` in lines, ending them where the page's renderer and the push end a line (`_LINES`: `\\n`, `\\r\\n`, `\\r`), not
    as str.splitlines() does, which also breaks at a form feed, NEL, U+2028 and the rest: those reach the clients' escaping
    (bidi_escaped, term.safe) on their line and show there. No line after a last line ending. The rule for ending the
    lines of a text drawn whole: hk and the TUI cut every multi-line part they draw with it (a plan; a case's evidence,
    timeline and notes; a tool's description), and so does the server for a proposed tool's diff (proposals._diff), so
    a separator in a file is one line of the diff, as the clients draw it. A part the server takes out of a longer text
    (a first or a last line) is still cut by str.splitlines(): only where it ends moves."""
    out = _LINES.split(text)
    if not out[-1]:
        out.pop()
    return out


_OPEN = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_CLOSE = re.compile(r"^ {0,3}(`{3,}|~{3,})[ \t]*$")


def _opens(line):
    """(marker, info) when `line` opens a fence, else None: at least three backticks or tildes after at most three
    spaces, and no backtick in a backtick fence's info (CommonMark). segments(), Settler and Walker ask this; web/md.js
    has its own copy, held to these by the parity test."""
    m = _OPEN.match(line)
    if m and not (m.group(1)[0] == "`" and "`" in m.group(2)):
        return m.group(1), m.group(2)
    return None


def _closes(fence, line):
    """Whether `line` closes the fence opened with the marker `fence`: the same character, at least as long, and
    nothing after it but spaces and tabs."""
    c = _CLOSE.match(line)
    return bool(c) and c.group(1)[0] == fence[0] and len(c.group(1)) >= len(fence)


def segments(text, *, keep_blank=False):
    """Markdown and fenced blocks, in order. Blank lines around markdown are dropped, or kept (a markdown segment
    may then hold only blank lines) so that a viewer can reproduce the source's spacing."""
    out = []
    md = []

    def flush_md():
        body = "\n".join(md)
        if keep_blank and md:
            out.append(Segment("markdown", "", body))
        elif body.strip():
            out.append(Segment("markdown", "", body.strip("\n")))
        md.clear()

    lines = _LINES.split(text)
    if lines and lines[-1] == "":
        lines.pop()
    i = 0
    while i < len(lines):
        o = _opens(lines[i])
        if o:
            fence, info = o[0], o[1].strip()
            body = []
            first = i
            i += 1
            while i < len(lines):
                if _closes(fence, lines[i]):
                    break
                body.append(lines[i])
                i += 1
            last = i
            i = min(i + 1, len(lines))    # past the closing line, when there is one
            flush_md()
            word = info.split(None, 1)[0].lower() if info else ""
            out.append(Segment(word if word in KINDS else "code", info, "\n".join(body), (first, last, i)))
        else:
            md.append(lines[i])
            i += 1
    flush_md()
    return out


def prose(text):
    """`text` without its fenced blocks: where one line of a person's or Claude's words is quoted (a push, a case's why), a
    chart's JSON or a line of code is no line of words."""
    return "\n".join(seg.body for seg in segments(text) if seg.kind == "markdown")


class Settler:
    """Feed it a run's output as the server streams it, whole lines at a time (web._LineDoor; only the run's last line may
    lack its end): `feed()` returns what stands outside any fence, which a live view can draw now, and holds the rest,
    from the line that opened a fence on. It reads each line once, so a long log fence costs no more than its length.
    Same fence rules as segments()."""

    def __init__(self):
        self._held = []
        self._fence = None

    def feed(self, piece):
        start = end = 0    # of the line being read; of what is settled
        for m in _LINES.finditer(piece):
            line, start = piece[start:m.start()], m.end()
            if self._fence is None:
                o = _opens(line)
                if o:
                    self._fence = o[0]
                else:
                    end = start
            elif _closes(self._fence, line):
                self._fence, end = None, start
        if not end:
            self._held.append(piece)
            return ""
        out, self._held = "".join(self._held) + piece[:end], [piece[end:]]
        return out

    def rest(self):
        """Everything still held (the stream ended)."""
        out, self._held, self._fence = "".join(self._held), [], None
        return out


LINE_MAX = 4096    # characters of a line that passes the walker; a longer one is cut
#   about twice the longest real line seen, 2,091 characters in a unit's journal over 40 days (2026-12-24; 1,000 in any
#   stored output)
LINE_CUT = " … (line cut: over %d characters)" % LINE_MAX    # no count of what went: a finding's words stay the same run to run


class Walker:
    """Reads a run's output once as it streams, with segments()'s fence rules, and hands each fence of a known kind to
    that kind's block; it knows no kind itself. `blocks` maps a fence's first info word, in lower case, to its block.
    A fence of any other word passes as it came, and a block's fence inside it (or inside another block) is text of
    the outer fence, as in segments().

    A line over LINE_MAX passes as `cut(line)` gives it, and is read so here too, so every reader after this one sees the
    same line; without `cut` it passes whole. A block gets its lines whole (an image's base64, a button's JSON), and a
    top-level `chart` keeps its own: its JSON is one line. A line that starts as a fence does passes whole too: the line
    that closes a fence has at least as many of its marks as the one that opened it, so a cut would leave it open.

    A block has four methods: open(info, raw), when its fence opens (`info` is the info string after the word, leading
    spaces dropped; `raw` the opening line with its line ending); line(line, raw), for each line of its body;
    close(raw), when its fence closes (`raw` the closing line), which returns the text that stands where the block
    stood; and end(), when the stream ends, which returns what stands for a block left open and any last line the
    block owes, or "".

    feed() returns the text to pass on now: whole lines only, so a partial last line, and a last "\r" that may be half
    of a "\r\n", wait for more. end() returns the rest, once: the held line read as a line, then each block's end(), in
    the order given, on a line of its own. The caller serialises the calls (Engine._run holds its lock around each)."""

    def __init__(self, blocks, cut=None):
        self._blocks, self._cut = blocks, cut
        self._tail = ""    # an incomplete last line
        self._fence = None    # the open fence's marker
        self._word = None    # its first info word, in lower case
        self._block = None    # the block that fence belongs to, or None for a fence of no known kind

    def feed(self, piece):
        data = self._tail + piece
        stop = len(data) - 1 if data.endswith("\r") else len(data)    # a "\r" may be half of a "\r\n"
        out, start = [], 0
        for m in _LINES.finditer(data, 0, stop):
            out.append(self._line(data[start:m.start()], data[start:m.end()]))
            start = m.end()
        self._tail = data[start:]
        return "".join(out)

    def end(self):
        tail, self._tail = self._tail, ""
        out = self._line(tail.removesuffix("\r"), tail) if tail else ""    # a lone "\r" ended it after all
        self._fence = self._word = self._block = None
        for block in self._blocks.values():
            last = block.end()
            if last and out and not out.endswith(("\n", "\r")):    # only end()'s own text can lack a line end
                out += "\n"
            out += last
        return out

    def _line(self, line, raw):
        """What one line (`raw` with its line ending) turns into."""
        if (len(line) > LINE_MAX and self._cut is not None and self._block is None and self._word != "chart"
                and not _OPEN.match(line)):
            short = self._cut(line)
            line, raw = short, short + raw[len(line):]
        if self._fence is None:
            o = _opens(line)
            if o is None:
                return raw
            self._fence = o[0]
            words = o[1].split(None, 1)
            self._word = words[0].lower() if words else None
            self._block = self._blocks.get(self._word)
            if self._block is None:
                return raw
            self._block.open(words[1] if len(words) > 1 else "", raw)
            return ""
        if _closes(self._fence, line):
            block, self._fence, self._word, self._block = self._block, None, None, None
            return raw if block is None else block.close(raw)
        if self._block is None:
            return raw
        self._block.line(line, raw)
        return ""


@dataclass
class Finding:
    level: str
    key: object    # str | None
    text: str
    kind: str = ""    # "" (a card finding), security, hog or detector: what the finding is, apart from its level
    hold: object = None    # float | None: seconds the condition must last before the finding counts
    known: str = "hide"    # what a known (baseline) item shows as: a status level, or hide
    again: str = "hide"    # what a seen item shows as when it is back with no open security finding: a level, or hide
    group: str = ""    # the key of the group it is a member of
    head: str = ""    # that group's words, which group_face counts

    @property
    def ident(self):
        return self.key if self.key else " ".join(self.text.split())


@dataclass
class Action:
    """A button a run printed. It has no host: it runs on the host whose run printed it, whatever its arguments say."""
    label: str
    tool: str
    args: dict
    for_key: object    # str | None


def buttons_for(actions, host, key):
    """The fix buttons among `actions` (a parse's of a run on `host`) whose `for` names the finding `key`, as
    {label, tool, host, args}."""
    return [{"label": a.label, "tool": a.tool, "host": host, "args": dict(a.args)}
            for a in actions if a.for_key == key]


@dataclass
class Parsed:
    findings: list = field(default_factory=list)
    metrics: dict = field(default_factory=dict)
    charts: list = field(default_factory=list)
    actions: list = field(default_factory=list)
    bad_lines: list = field(default_factory=list)
    unknown: dict = field(default_factory=dict)    # key -> the tool's words ("" for none): keys it could not look at
    quiet: bool = False    # the tool says that nothing in this output needs reading (a `status quiet` block)


_STATUS = re.compile(r"^(\S+?):?(?:\s+\[([^\]]+)\])?(?:\s+(\S.*))?$")
_METRIC_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")


# A status block's info: `status [word ...]`, words read in any case. A word is a kind (FINDING_KINDS or a synonym),
# hold=<duration>, known=<level|hide>, again=<level|hide> (with no again word it is whatever known is) or the bare word
# group; spaces around "=" are allowed. Any other word, or a bad value, is ignored and recorded in bad_lines, so a newer
# tool's attribute never breaks an older engine. With two kinds the first wins.
# The bare word `quiet` is about the run, not the block (Parsed.quiet): the tool says that nothing in its text needs
# reading this time (hktool's Report.quiet, an empty block). Both renderers skip a status block's info, so it draws nothing.
# `group` is for a security block alone: its first line, the head, gives the group's key and words, and the other lines
# are its members. A block without a good head reads as a plain one, with `status group` in bad_lines.
# A line `unknown [<key>] <why>` in any status block (the word in any case, the words optional) is no finding: the tool
# says it could not look at that key (hktool's Report.unknown), and it goes to Parsed.unknown, never to the findings or
# bad_lines. The engine leaves that key's open finding as it is (`_could_not_tell_about`, which also reads the one form
# `<prefix>:*/*`, such as `tunnel:*/*`). Without a key it is a bad line.
FINDING_KINDS = ("security", "hog", "detector")
_KIND_SYNONYMS = {"sec": "security"}
_HIDE = ("hide", "none", "off")
GROUP_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9:/._+@-]{0,120}")    # our rule for a group's key; never `hk:` or `event:`
_GROUP_WORD = re.compile(r"\sgroup(?=\s|$)", re.I)


def status_attrs(info, bad=None):
    """(kind, hold, known, again, grouped) from a status fence's info string. Bad words are appended to `bad` when
    given."""
    kind, hold, known, again, grouped = "", None, "hide", None, False
    words = "=".join(part.strip() for part in info.split("=")).split()[1:]    # words[0] is "status"
    for word in words:
        w = word.lower()
        name, sep, value = w.partition("=")
        try:
            if w == "group":
                grouped = True
            elif w == "quiet":
                pass    # parse() reads it: it is no attribute of the block's findings
            elif not sep:
                k = _KIND_SYNONYMS.get(w, w)
                if k not in FINDING_KINDS:
                    raise ValueError
                if kind:
                    raise ValueError    # a second kind: the first one wins
                kind = k
            elif name == "hold":
                hold = parse_duration(value)
            elif name in ("known", "again"):
                level = "hide" if value in _HIDE else parse_level(value)
                if level is None:
                    raise ValueError
                if name == "known":
                    known = level
                else:
                    again = level
            else:
                raise ValueError
        except ValueError:
            if bad is not None:
                bad.append("status %s" % word[:200])
    return kind, hold, known, known if again is None else again, grouped    # a returning item shows as `known` says, unless told


def parse(text):
    p = Parsed()
    for seg in segments(text):
        if seg.kind == "status":
            _parse_status(seg.body, p, status_attrs(seg.info, p.bad_lines))
            p.quiet = p.quiet or "quiet" in seg.info.lower().split()
        elif seg.kind == "metrics":
            _parse_metrics(seg.body, p)
        elif seg.kind == "chart":
            _parse_chart(seg.body, p)
        elif seg.kind == "action":
            _parse_actions(seg.body, p)
    return p


def _status_line(line, attrs):
    """A status block's line as a Finding with the block's attrs, or None when it is no finding."""
    m = _STATUS.match(line.strip())
    level = parse_level(m.group(1)) if m else None
    key = m.group(2).strip() if m and m.group(2) else None
    text = m.group(3).strip() if m and m.group(3) else key    # `fail [restic]`: the key is the text
    if level is None or not text:
        return None
    return Finding(level, key or None, text, *attrs)


def _unknown_line(line):
    """(key, why) of an `unknown [<key>] <why>` line ("" for no words), or None for any other line, one without a key
    included."""
    m = _STATUS.match(line.strip())
    if not m or m.group(1).lower() != "unknown" or not m.group(2) or not m.group(2).strip():
        return None
    return m.group(2).strip(), m.group(3).strip() if m.group(3) else ""


def _group_of(lines, attrs):
    """(key, text) of the head of a block of `lines` with these attrs, or None: the block isn't a group, or its first
    line is no good head (a status line under a key of GROUP_KEY's, with words of its own; its level isn't read)."""
    if not attrs[4] or attrs[0] != "security":
        return None
    f = _status_line(next((l for l in lines if l.strip()), ""), attrs[:4])
    if f is None or not f.key or not GROUP_KEY.fullmatch(f.key) or f.key.startswith(("hk:", "event:")) or f.text == f.key:
        return None
    return f.key, f.text


def _parse_status(body, p, attrs=("", None, "hide", "hide", False)):
    lines = _LINES.split(body)
    group = _group_of(lines, attrs)
    if attrs[4] and group is None:
        p.bad_lines.append("status group")
    shown = attrs[:4] + (group or ("", ""))
    head = group is not None    # the first line to come is the head, which is no finding
    for line in lines:
        line = line.strip()
        if not line:
            continue
        if head:
            head = False
            continue
        unknown = _unknown_line(line)
        if unknown is not None:
            p.unknown[unknown[0]] = unknown[1]
            continue
        f = _status_line(line, shown)
        if f is None:
            p.bad_lines.append(line)
        else:
            p.findings.append(f)


def group_face(head, members):
    """(level, text) a group shows with these members: the worst level, and the one member's own text or their count
    before the head's words. The engine's row and the card both come from here, so they can't disagree."""
    level = max((m.level for m in members), key=LEVEL_ORDER.__getitem__)
    return level, members[0].text if len(members) == 1 else "%d %s" % (len(members), head)


def drop_status_lines(text, hidden):
    """`text` without the lines of its status blocks whose finding `hidden(finding)` is true for (the finding carries its
    block's kind, so the caller rules each kind its own way); a block left with no line goes whole. A group block
    (`hidden` is asked of its members, never its head) shows as one line under the group's key, as group_face says, in a
    fence without the word `group`; with no member left it goes whole. The rest is as written. `text` itself when
    nothing is dropped."""
    lines = _LINES.split(text)
    drop, swap = set(), {}
    for seg in segments(text):
        if seg.kind != "status":
            continue
        attrs = status_attrs(seg.info)
        opened, last, end = seg.span
        body = range(opened + 1, last)
        group = _group_of(lines[opened + 1:last], attrs)
        if group is not None:
            head = next(i for i in body if lines[i].strip())
            found = (_status_line(lines[i], attrs[:4] + group) for i in body if i != head)
            members = [f for f in found if f is not None and not hidden(f)]
            drop.update(range(opened, end) if not members else body)
            if members:
                swap[opened] = _GROUP_WORD.sub("", lines[opened])
                level, words = group_face(group[1], members)
                swap[head] = "%s [%s] %s" % (level, group[0], words)
            continue
        plain = attrs[:4] + ("", "")
        gone = [i for i in body if (f := _status_line(lines[i], plain)) is not None and hidden(f)]
        if gone:
            drop.update(gone)
            if len(gone) == sum(1 for i in body if lines[i].strip()):
                drop.update(range(opened, end))
    return "\n".join(swap.get(i, l) for i, l in enumerate(lines) if i not in drop or i in swap) if drop else text


def drop_detail(text):
    """`text` without its `detail` blocks, fences and all: what a card shows of a whole run. `text` itself when it
    has none."""
    if not text or "detail" not in text.lower():    # every detail fence's info holds the word: most outputs skip the scan
        return text
    lines = _LINES.split(text)
    drop = set()
    for seg in segments(text):
        if seg.kind == "detail":
            drop.update(range(seg.span[0], seg.span[2]))
    return "\n".join(l for i, l in enumerate(lines) if i not in drop) if drop else text


def _parse_metrics(body, p):
    for line in _LINES.split(body):
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        try:
            value = float(parts[1]) if len(parts) == 2 else None
        except ValueError:
            value = None
        if value is None or not math.isfinite(value) or not _METRIC_NAME.match(parts[0]):
            p.bad_lines.append(line)
            continue
        p.metrics[parts[0]] = value


def _parse_chart(body, p):
    spec = _loads(body)
    if isinstance(spec, dict):
        p.charts.append(spec)
    elif body.strip():
        p.bad_lines.append(_LINES.split(body.strip())[0][:200])


def _loads(text):
    """json.loads, or None when the text is not JSON (deep nesting counts as not JSON)."""
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _json_objects(body):
    """The block as one JSON document (object or list), else one JSON object per non-empty line."""
    whole = _loads(body)
    if whole is not None:
        return (whole if isinstance(whole, list) else [whole]), []
    items, bad = [], []
    for line in _LINES.split(body):
        if not line.strip():
            continue
        item = _loads(line)
        if item is None:
            bad.append(line.strip()[:200])
        else:
            items.append(item)
    return items, bad


def _brief(item):
    try:
        return json.dumps(item)[:200]
    except (ValueError, RecursionError):
        return "(unreadable JSON)"


def _str_arg(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (str, int, float)):
        return str(v)
    return None


def _parse_actions(body, p):
    if not body.strip():
        return
    items, bad = _json_objects(body)
    p.bad_lines.extend(bad)
    for item in items:
        action = _make_action(item)
        if action is None:
            p.bad_lines.append(_brief(item))
        else:
            p.actions.append(action)


def _make_action(item):
    """The Action of one JSON object, or None. A `host` among its arguments is dropped (Action) in every spelling that
    `hk run`, which prints the button as a command line, reads as the host (cli.parse_run: any case, `--host`, a key
    holding `=`), so the page and the terminal send and print the same. Half a character (a JSON escape can hold a lone
    surrogate) reads as U+FFFD: the store and a push can't hold one."""
    from hkcore.scrub import clean_text    # here, not at the top: scrub imports this module
    if not isinstance(item, dict):
        return None
    label, tool, args, for_key = item.get("label"), item.get("tool"), item.get("args", {}), item.get("for")
    if not (isinstance(label, str) and label.strip() and isinstance(tool, str) and tool.strip()):
        return None
    if not isinstance(args, dict) or not (for_key is None or isinstance(for_key, str)):
        return None
    clean = {}
    for k, v in args.items():
        s = _str_arg(v)
        if s is None:
            return None
        if k.partition("=")[0].strip().lstrip("-").lower() != "host":
            clean[clean_text(k)] = clean_text(s)
    return Action(clean_text(label.strip()), clean_text(tool.strip()), clean, clean_text(for_key) if for_key else None)

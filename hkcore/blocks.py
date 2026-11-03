"""The markdown stream: fenced typed blocks inside plain markdown (design section 4).

segments() splits a text into markdown and fenced blocks with CommonMark fence rules, so text inside a
`log` or `code` fence can never be mistaken for a block. parse() reads the blocks housekeepd acts on."""
from dataclasses import dataclass, field
import json
import math
import re
import unicodedata

from hkcore.toolspec import parse_duration

LEVEL_ORDER = {"ok": 0, "note": 1, "warn": 2, "fail": 3}
_SYNONYMS = {"good": "ok", "info": "note", "warning": "warn", "error": "fail", "crit": "fail",
             "critical": "fail", "bad": "fail"}
KINDS = ("status", "metrics", "chart", "log", "action")
# An inline colour span in tool markdown: {{level:text}}, text one line without "}}". The level is read as a status
# level (any case, the synonyms, spaces around it: span_level) or dim. The page (web/md.js) and the terminal (term.py)
# colour it; plain-text uses (pushes, the digest) keep the text. A marker with any other level stays as written.
SPAN_LEVELS = ("ok", "note", "warn", "fail", "dim")
SPAN = re.compile(r"\{\{([ \tA-Za-z]+):([^\n\r]+?)\}\}")


def parse_level(word):
    w = word.strip().lower()
    if w in LEVEL_ORDER:
        return w
    return _SYNONYMS.get(w)


def span_level(word):
    """A colour span's level (one of SPAN_LEVELS), or None: a status level as parse_level reads it, or dim."""
    w = word.strip().lower()
    return "dim" if w == "dim" else parse_level(w)


def strip_spans(text):
    """`text` with every colour span replaced by its text: for anything that goes out as plain text."""
    return SPAN.sub(lambda m: m.group(2) if span_level(m.group(1)) else m.group(0), str(text))


def one_line(text):
    """`text` as one line: control characters (newlines too) become spaces, and runs of spaces one."""
    return " ".join("".join(" " if unicodedata.category(c) == "Cc" else c for c in str(text)).split())


def _plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def verdict_text(need_you, notes):
    head = "All good" if not need_you else "%s %s you" % (_plural(need_you, "thing"),
                                                          "needs" if need_you == 1 else "need")
    return head + (" · " + _plural(notes, "note") if notes else "")


@dataclass
class Segment:
    kind: str    # markdown, status, metrics, chart, log, action, code
    info: str    # the fence's info string ("" for markdown)
    body: str


_LINES = re.compile(r"\r\n|\r|\n")    # CommonMark line endings; not U+2028, \x0b, \x1c and the rest of splitlines()
_OPEN = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_CLOSE = re.compile(r"^ {0,3}(`{3,}|~{3,})[ \t]*$")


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
        m = _OPEN.match(lines[i])
        if m and not (m.group(1)[0] == "`" and "`" in m.group(2)):
            fence, info = m.group(1), m.group(2).strip()
            body = []
            i += 1
            while i < len(lines):
                c = _CLOSE.match(lines[i])
                if c and c.group(1)[0] == fence[0] and len(c.group(1)) >= len(fence):
                    i += 1
                    break
                body.append(lines[i])
                i += 1
            flush_md()
            word = info.split(None, 1)[0].lower() if info else ""
            out.append(Segment(word if word in KINDS else "code", info, "\n".join(body)))
        else:
            md.append(lines[i])
            i += 1
    flush_md()
    return out


class Settler:
    """Feed it a run's output piece by piece: `feed()` returns the part that is whole lines outside any fence (what
    a live view can draw now), and holds the rest (a partial line, or a fence still open) for more output. It scans
    each byte once, so a long log fence costs no more than its length. Same fence rules as segments()."""

    def __init__(self):
        self._parts = []    # the held text
        self._len = 0
        self._tail = ""    # its incomplete last line
        self._fence = None
        self._end = 0    # how much of the held text is settled

    def feed(self, piece):
        data = self._tail + piece
        base = self._len - len(self._tail)    # where data starts in the held text
        self._parts.append(piece)
        self._len += len(piece)
        stop = len(data) - 1 if data.endswith("\r") else len(data)    # a "\r" may be half of a "\r\n"
        start = 0
        for m in _LINES.finditer(data, 0, stop):
            line = data[start:m.start()]
            start = m.end()
            if self._fence is None:
                o = _OPEN.match(line)
                if o and not (o.group(1)[0] == "`" and "`" in o.group(2)):
                    self._fence = o.group(1)
                else:
                    self._end = base + start
            else:
                c = _CLOSE.match(line)
                if c and c.group(1)[0] == self._fence[0] and len(c.group(1)) >= len(self._fence):
                    self._fence = None
                    self._end = base + start
        self._tail = data[start:]
        if not self._end:
            return ""
        held = "".join(self._parts)
        out, rest = held[:self._end], held[self._end:]
        self._parts, self._len, self._end = ([rest] if rest else []), len(rest), 0
        return out

    def rest(self):
        """Everything still held (the stream ended)."""
        held = "".join(self._parts)
        self._parts, self._len, self._end, self._tail, self._fence = [], 0, 0, "", None
        return held


def settled(text):
    """How many characters at the start of `text` are whole lines outside any fence."""
    return len(Settler().feed(text))


@dataclass
class Finding:
    level: str
    key: object    # str | None
    text: str
    kind: str = ""    # "" (a card finding), security, hog or detector: what the finding is, apart from its level
    hold: object = None    # float | None: seconds the condition must last before the finding counts
    known: str = "hide"    # what a known (baseline) item shows as: a status level, or hide
    baseline: str = ""    # the baseline group: "" is the tool's own; a named one is taken on its own first sighting

    @property
    def ident(self):
        return self.key if self.key else " ".join(self.text.split())


@dataclass
class Action:
    label: str
    tool: str
    host: object    # str | None
    args: dict
    for_key: object    # str | None


@dataclass
class Parsed:
    findings: list = field(default_factory=list)
    metrics: dict = field(default_factory=dict)
    charts: list = field(default_factory=list)
    actions: list = field(default_factory=list)
    bad_lines: list = field(default_factory=list)


_STATUS = re.compile(r"^(\S+?):?(?:\s+\[([^\]]+)\])?(?:\s+(\S.*))?$")
_METRIC_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")


# A status block's info: `status [word ...]`, words read in any case. A word is a kind (FINDING_KINDS or a synonym),
# hold=<duration>, known=<level|hide> or baseline=<group> (BASELINE_NAME, case kept); spaces around "=" are allowed. Any other word, or a bad value, is ignored
# and recorded in bad_lines, so a newer tool's attribute never breaks an older engine. With two kinds the first wins.
FINDING_KINDS = ("security", "hog", "detector")
_KIND_SYNONYMS = {"sec": "security"}
_HIDE = ("hide", "none", "off")
BASELINE_NAME = re.compile(r"^[A-Za-z0-9_./-]{1,64}$")


def status_attrs(info, bad=None):
    """(kind, hold, known, baseline) from a status fence's info string. Bad words are appended to `bad` when given."""
    kind, hold, known, baseline = "", None, "hide", ""
    words = re.sub(r"\s*=\s*", "=", info).split()[1:]    # words[0] is "status"
    for word in words:
        w = word.lower()
        name, sep, value = w.partition("=")
        try:
            if not sep:
                k = _KIND_SYNONYMS.get(w, w)
                if k not in FINDING_KINDS:
                    raise ValueError
                if kind:
                    raise ValueError    # a second kind: the first one wins
                kind = k
            elif name == "hold":
                hold = parse_duration(value)
            elif name == "known":
                level = "hide" if value in _HIDE else parse_level(value)
                if level is None:
                    raise ValueError
                known = level
            elif name == "baseline":
                group = word.partition("=")[2]
                if not BASELINE_NAME.match(group):
                    raise ValueError
                baseline = group
            else:
                raise ValueError
        except ValueError:
            if bad is not None:
                bad.append("status %s" % word[:200])
    return kind, hold, known, baseline


def parse(text):
    p = Parsed()
    for seg in segments(text):
        if seg.kind == "status":
            _parse_status(seg.body, p, status_attrs(seg.info, p.bad_lines))
        elif seg.kind == "metrics":
            _parse_metrics(seg.body, p)
        elif seg.kind == "chart":
            _parse_chart(seg.body, p)
        elif seg.kind == "action":
            _parse_actions(seg.body, p)
    return p


def _parse_status(body, p, attrs=("", None, "hide", "")):
    for line in _LINES.split(body):
        line = line.strip()
        if not line:
            continue
        m = _STATUS.match(line)
        level = parse_level(m.group(1)) if m else None
        key = m.group(2).strip() if m and m.group(2) else None
        text = m.group(3).strip() if m and m.group(3) else key    # `fail [restic]`: the key is the text
        if level is None or not text:
            p.bad_lines.append(line)
            continue
        p.findings.append(Finding(level, key or None, text, *attrs))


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
        clean[str(k)] = s
    host = clean.pop("host", None)
    return Action(label.strip(), tool.strip(), host, clean, for_key or None)

"""The markdown stream: fenced typed blocks inside plain markdown (design section 4).

segments() splits a text into markdown and fenced blocks with CommonMark fence rules, so text inside a
`log` or `code` fence can never be mistaken for a block. parse() reads the blocks housekeepd acts on."""
from dataclasses import dataclass, field
import json
import math
import re

LEVEL_ORDER = {"ok": 0, "note": 1, "warn": 2, "fail": 3}
_SYNONYMS = {"good": "ok", "info": "note", "warning": "warn", "error": "fail", "crit": "fail",
             "critical": "fail", "bad": "fail"}
KINDS = ("status", "metrics", "chart", "log", "action")


def parse_level(word):
    w = word.strip().lower()
    if w in LEVEL_ORDER:
        return w
    return _SYNONYMS.get(w)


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


def segments(text):
    out = []
    md = []

    def flush_md():
        body = "\n".join(md)
        md.clear()
        if body.strip():
            out.append(Segment("markdown", "", body.strip("\n")))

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


def settled(text):
    """How many characters at the start of `text` are whole lines outside any fence: what a live view can draw
    now while the rest (a partial line, or a fence still open) waits for more output. Same fence rules as
    segments()."""
    fence = None
    start = end = 0
    for m in _LINES.finditer(text):
        line = text[start:m.start()]
        start = m.end()
        if fence is None:
            o = _OPEN.match(line)
            if o and not (o.group(1)[0] == "`" and "`" in o.group(2)):
                fence = o.group(1)
            else:
                end = start
        else:
            c = _CLOSE.match(line)
            if c and c.group(1)[0] == fence[0] and len(c.group(1)) >= len(fence):
                fence = None
                end = start
    return end


@dataclass
class Finding:
    level: str
    key: object    # str | None
    text: str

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


def parse(text):
    p = Parsed()
    for seg in segments(text):
        if seg.kind == "status":
            _parse_status(seg.body, p)
        elif seg.kind == "metrics":
            _parse_metrics(seg.body, p)
        elif seg.kind == "chart":
            _parse_chart(seg.body, p)
        elif seg.kind == "action":
            _parse_actions(seg.body, p)
    return p


def _parse_status(body, p):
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
        p.findings.append(Finding(level, key or None, text))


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

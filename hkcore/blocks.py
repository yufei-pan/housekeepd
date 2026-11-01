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


@dataclass
class Segment:
    kind: str    # markdown, status, metrics, chart, log, action, code
    info: str    # the fence's info string ("" for markdown)
    body: str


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

    lines = text.splitlines()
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


_STATUS = re.compile(r"^(\S+?):?(?:\s+\[([^\]]+)\])?\s+(\S.*)$")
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
    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        m = _STATUS.match(line)
        level = parse_level(m.group(1)) if m else None
        if level is None or (m.group(2) is None and re.fullmatch(r"\[[^\]]*\]", m.group(3))):
            p.bad_lines.append(line)
            continue
        key = m.group(2).strip() if m.group(2) else None
        p.findings.append(Finding(level, key or None, m.group(3).strip()))


def _parse_metrics(body, p):
    for line in body.splitlines():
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
    try:
        spec = json.loads(body)
    except ValueError:
        spec = None
    if isinstance(spec, dict):
        p.charts.append(spec)
    elif body.strip():
        p.bad_lines.append(body.strip().splitlines()[0])


def _json_objects(body):
    """The block as one JSON document (object or list), else one JSON object per non-empty line."""
    try:
        whole = json.loads(body)
        return (whole if isinstance(whole, list) else [whole]), []
    except ValueError:
        pass
    items, bad = [], []
    for line in body.splitlines():
        if not line.strip():
            continue
        try:
            items.append(json.loads(line))
        except ValueError:
            bad.append(line.strip())
    return items, bad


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
            p.bad_lines.append(json.dumps(item)[:200])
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

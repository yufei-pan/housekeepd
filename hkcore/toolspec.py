"""Tool specs: one folder per tool with tool.toml and an executable `run` (design section 3)."""
from dataclasses import dataclass, field
import datetime
import math
import os
from pathlib import Path
import re
import tomllib

from hkcore.config import parse_bool, str_list

PARAM_TYPES = ("date", "int", "number", "text", "bool", "choice", "host")
DEFAULT_EVERY = 60.0
DEFAULT_TIMEOUT = 30.0
DEFAULT_ORDER = 1000

_UNITS = {}
for _names, _secs in ((("s", "sec", "secs", "second", "seconds"), 1), (("m", "min", "mins", "minute", "minutes"), 60),
                      (("h", "hr", "hrs", "hour", "hours"), 3600), (("d", "day", "days"), 86400)):
    _UNITS.update({n: _secs for n in _names})
_PART = re.compile(r"\s*(\d+(?:\.\d+)?)\s*([a-z]*)\s*")


def parse_duration(text):
    """'60s', '5 min', '1 hour', '1h30m', '2d', '90' or 90 -> seconds. ValueError otherwise."""
    if isinstance(text, bool) or not isinstance(text, (str, int, float)):
        raise ValueError("not a duration: %r" % (text,))
    if isinstance(text, (int, float)):
        if not math.isfinite(text) or text < 0:
            raise ValueError("not a duration: %r" % (text,))
        return float(text)
    t = text.strip().lower()
    total, pos, parts = 0.0, 0, 0
    while pos < len(t):
        m = _PART.match(t, pos)
        if not m or m.end() == pos:
            break
        number, unit = float(m.group(1)), m.group(2)
        if unit == "" and not (parts == 0 and m.end() == len(t)):
            break    # a bare number is seconds only when it is the whole text
        if unit != "" and unit not in _UNITS:
            break
        total += number * _UNITS.get(unit, 1)
        pos, parts = m.end(), parts + 1
    if not t or pos != len(t):
        raise ValueError("not a duration: %r (use 60s, 5 min, 1h30m, 2 days)" % text)
    return total


@dataclass
class Param:
    name: str
    type: str
    default: object    # str | None
    choices: list = field(default_factory=list)
    description: str = ""


@dataclass
class Tool:
    name: str
    title: str
    description: str
    card: str    # "" | "one" | "per-host"
    order: int
    every: object    # float | None
    timeout: float
    changes: bool
    hosts: object    # list[str] | "any"
    user: str
    params: dict
    path: Path
    error: object    # str | None
    run_on: str = ""    # "" (on each of its hosts) or "local": each host's instance runs on this daemon's host


class ArgError(ValueError):
    pass


class _SpecError(Exception):
    pass


def _card(value):
    if value is None:
        return ""
    if isinstance(value, (bool, str)):
        v = re.sub(r"[\s_]+", "-", str(value).strip().lower())
        if v in ("per-host", "perhost"):
            return "per-host"
        if v == "one":
            return "one"
        if v == "":
            return ""
        try:
            return "one" if parse_bool(v) else ""
        except ValueError:
            pass
    raise _SpecError("card must be true, false or \"per-host\", not %r" % (value,))


def _hosts(value, host_names):
    if value is None:
        return ["hub"]
    items = value if isinstance(value, list) else [value]
    if not items or not all(isinstance(i, str) for i in items):
        raise _SpecError("host must be a name, a list of names, \"all\" or \"any\"")
    lowered = [i.strip().lower() for i in items]
    if len(items) == 1 and lowered[0] == "all":
        return list(host_names)
    if len(items) == 1 and lowered[0] == "any":
        return "any"
    known = {h.lower(): h for h in host_names}
    out = []
    for raw, low in zip(items, lowered):
        if low not in known:
            raise _SpecError("unknown host %r" % raw)
        out.append(known[low])
    return out


def _default_text(value):
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _params(table, host_names, today):
    if not isinstance(table, dict):
        raise _SpecError("[params] must be a table")
    out = {}
    for name, spec in table.items():
        if not isinstance(spec, dict):
            raise _SpecError("param %s must be a table like { type = \"int\" }" % name)
        ptype = str(spec.get("type", "text")).strip().lower()
        if ptype not in PARAM_TYPES:
            raise _SpecError("param %s: unknown type %r (one of %s)" % (name, ptype, ", ".join(PARAM_TYPES)))
        try:
            choices = str_list(spec.get("choices", []))
        except ValueError:
            raise _SpecError("param %s: choices must be a list" % name)
        if ptype == "host":
            choices = list(host_names)
        if ptype == "choice" and not choices:
            raise _SpecError("param %s: type choice needs choices" % name)
        default = _default_text(spec.get("default"))
        if default == "" and ptype != "text":
            default = None    # an empty default on a typed param means "no default"
        p = Param(name.lower(), ptype, default, choices, str(spec.get("description", "")))
        if p.default:
            try:
                _coerce(p, p.default, today)
            except ArgError as e:
                raise _SpecError("bad default: %s" % e)
        out[p.name] = p
    return out


def _flag(data, key):
    try:
        return parse_bool(data.get(key, False))
    except ValueError as e:
        raise _SpecError("%s: %s" % (key, e))


def _run_on(value, local):
    """`run_on`: "local", "here" or the local host's name, in any case, all meaning "local"; absent means ""."""
    if value is None:
        return ""
    v = value.strip().lower() if isinstance(value, str) else None
    if v in ("local", "here") or (v and local and v == local.lower()):
        return "local"
    raise _SpecError("run_on must be \"local\" (or \"here\"), not %r" % (value,))


def _fill(tool, data, host_names, today, local=None):
    """Set the tool's fields from tool.toml, one by one, so a later error leaves the earlier ones in place."""
    tool.title = str(data.get("title", tool.name))
    tool.description = str(data.get("description", ""))
    tool.card = _card(data.get("card", False))
    order = data.get("order", DEFAULT_ORDER)
    if isinstance(order, bool) or not isinstance(order, int):
        raise _SpecError("order must be a whole number")
    tool.order = order
    tool.changes = _flag(data, "changes")
    tool.hosts = _hosts(data.get("host"), host_names)
    tool.user = str(data.get("user", "root"))
    try:
        tool.timeout = parse_duration(data.get("timeout", DEFAULT_TIMEOUT))
        if tool.changes:
            tool.every = None
        elif "every" in data:
            tool.every = parse_duration(data["every"])
        else:
            tool.every = DEFAULT_EVERY if tool.card else None
    except ValueError as e:
        raise _SpecError(str(e))
    tool.params = _params(data.get("params", {}), host_names, today)
    tool.run_on = _run_on(data.get("run_on"), local)


def _load_one(folder, host_names, today, local=None):
    tool = Tool(name=folder.name, title=folder.name, description="", card="", order=DEFAULT_ORDER, every=None,
                timeout=DEFAULT_TIMEOUT, changes=False, hosts=[], user="root", params={}, path=folder, error=None)
    try:
        toml_path = folder / "tool.toml"
        if not toml_path.is_file():
            raise _SpecError("no tool.toml")
        try:
            data = tomllib.loads(toml_path.read_text())
        except (tomllib.TOMLDecodeError, UnicodeDecodeError, OSError) as e:
            raise _SpecError("tool.toml: %s" % e)
        _fill(tool, data, host_names, today, local)
        declared = data.get("name")
        if declared is not None and declared != folder.name:
            raise _SpecError("name %r differs from the folder name %r" % (declared, folder.name))
        run = folder / "run"
        if not run.is_file():
            raise _SpecError("no run program")
        if not os.access(run, os.X_OK):
            raise _SpecError("run is not executable")
    except _SpecError as e:
        tool.error = str(e)
    return tool


def load_tools(tools_dir, host_names, local=None):
    """One Tool per subfolder (not _* or .*). A broken tool is listed with `error` set; this never raises.
    `local` is this daemon's host name (a tool's `run_on` may name it)."""
    tools_dir = Path(tools_dir)
    try:
        folders = sorted(p for p in tools_dir.iterdir() if p.is_dir() and p.name[0] not in "_.")
    except OSError:
        return {}
    today = datetime.date.today()
    return {f.name: _load_one(f, host_names, today, local) for f in folders}


def _coerce(param, value, today):
    v = str(value).strip()
    t = param.type
    expected = t
    try:
        if t == "date":
            expected = "date (YYYY-MM-DD, today or yesterday)"
            low = v.lower()
            if low == "today":
                return today.isoformat()
            if low == "yesterday":
                return (today - datetime.timedelta(days=1)).isoformat()
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
                raise ValueError
            return datetime.date.fromisoformat(v).isoformat()
        if t == "int":
            if not re.fullmatch(r"[+-]?\d+", v):
                raise ValueError
            return str(int(v))
        if t == "number":
            if not math.isfinite(float(v)):
                raise ValueError
            return v
        if t == "bool":
            expected = "bool (true or false)"
            return "true" if parse_bool(v) else "false"
        if t in ("choice", "host"):
            expected = "one of " + ", ".join(param.choices)
            return {c.lower(): c for c in param.choices}[v.lower()]
    except (ValueError, KeyError):
        raise ArgError("%s: expected %s, got %r" % (param.name, expected, value))
    return v


def resolve_args(tool, raw, today):
    """Check raw `key=value` arguments against the tool's params; returns every param's final value."""
    given = {}
    for k, v in raw.items():
        key = str(k).strip().lower()
        if key not in tool.params:
            raise ArgError("%s: unknown parameter (this tool takes: %s)" % (k, ", ".join(tool.params) or "none"))
        given[key] = v
    out = {}
    for name, p in tool.params.items():
        value = given.get(name)
        if value is None or not str(value).strip():    # untouched form field: use the default
            value = p.default
        if value is None:
            raise ArgError("%s: required (expected %s)" % (name, p.type))
        out[name] = _coerce(p, value, today)
    return out


def label(tool):
    """The tool's title without its `{host}` placeholder (for finding texts and the tool list)."""
    return tool.title.replace("{host}", "").strip(" ·:-") or tool.name


def inventory(tools):
    """The tool list `hk list` and the page show: a title with `{host}` in it reads "<title> (each host)" there;
    the cards themselves still put the host in."""
    return [{
        "name": t.name, "title": label(t) + " (each host)" if "{host}" in t.title else t.title,
        "description": t.description, "card": t.card, "order": t.order,
        "every": t.every, "timeout": t.timeout, "changes": t.changes, "hosts": t.hosts, "user": t.user,
        "params": {n: {"type": p.type, "default": p.default, "choices": p.choices, "description": p.description}
                   for n, p in t.params.items()},
        "error": t.error,
    } for _, t in sorted(tools.items())]

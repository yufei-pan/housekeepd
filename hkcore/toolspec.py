"""Tool specs: one folder per tool with tool.toml and an executable `run` (design section 3)."""
from dataclasses import dataclass, field
import datetime
import math
import os
from pathlib import Path
import re
import tomllib

PARAM_TYPES = ("date", "int", "number", "text", "bool", "choice", "host")
DEFAULT_EVERY = 60.0
DEFAULT_TIMEOUT = 30.0
DEFAULT_ORDER = 1000

_DURATION = re.compile(r"^(?:(\d+(?:\.\d+)?)h)?(?:(\d+(?:\.\d+)?)m)?(?:(\d+(?:\.\d+)?)s?)?$")


def parse_duration(text):
    """'60s', '5m', '1h', '1h30m', '90' or 90 -> seconds. ValueError otherwise."""
    if isinstance(text, bool) or not isinstance(text, (str, int, float)):
        raise ValueError("not a duration: %r" % (text,))
    if isinstance(text, (int, float)):
        if not math.isfinite(text) or text < 0:
            raise ValueError("not a duration: %r" % (text,))
        return float(text)
    t = "".join(text.split()).lower()
    m = _DURATION.match(t) if t else None
    if not m or not any(m.groups()):
        raise ValueError("not a duration: %r (use 60s, 5m, 1h, 1h30m)" % text)
    h, mi, s = (float(g) if g else 0.0 for g in m.groups())
    return h * 3600 + mi * 60 + s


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
    host_names: list = field(default_factory=list)    # every known host, for `host` params


class ArgError(ValueError):
    pass


class _SpecError(Exception):
    pass


def _card(value):
    if value is True:
        return "one"
    if value is False or value is None:
        return ""
    if isinstance(value, str):
        v = re.sub(r"[\s_]+", "-", value.strip().lower())
        if v in ("", "false", "no"):
            return ""
        if v in ("one", "true", "yes"):
            return "one"
        if v in ("per-host", "perhost"):
            return "per-host"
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
        choices = spec.get("choices", [])
        if not isinstance(choices, list) or not all(isinstance(c, (str, int)) for c in choices):
            raise _SpecError("param %s: choices must be a list" % name)
        choices = [str(c) for c in choices]
        if ptype == "choice" and not choices:
            raise _SpecError("param %s: type choice needs choices" % name)
        p = Param(name.lower(), ptype, _default_text(spec.get("default")), choices, str(spec.get("description", "")))
        if p.default is not None:
            try:
                _coerce(p, p.default, today, host_names)
            except ArgError as e:
                raise _SpecError("bad default: %s" % e)
        out[p.name] = p
    return out


def _load_one(folder, host_names, today):
    name = folder.name
    toml_path = folder / "tool.toml"
    if not toml_path.is_file():
        raise _SpecError("no tool.toml")
    try:
        data = tomllib.loads(toml_path.read_text())
    except (tomllib.TOMLDecodeError, UnicodeDecodeError, OSError) as e:
        raise _SpecError("tool.toml: %s" % e)
    declared = data.get("name")
    if declared is not None and declared != name:
        raise _SpecError("name %r differs from the folder name %r" % (declared, name))
    run = folder / "run"
    if not run.is_file():
        raise _SpecError("no run program")
    if not os.access(run, os.X_OK):
        raise _SpecError("run is not executable")
    try:
        card = _card(data.get("card", False))
        changes = bool(data.get("changes", False))
        timeout = parse_duration(data.get("timeout", DEFAULT_TIMEOUT))
        if changes:
            every = None
        elif "every" in data:
            every = parse_duration(data["every"])
        else:
            every = DEFAULT_EVERY if card else None
        order = data.get("order", DEFAULT_ORDER)
        if isinstance(order, bool) or not isinstance(order, int):
            raise _SpecError("order must be a whole number")
    except ValueError as e:
        raise _SpecError(str(e))
    return Tool(name=name, title=str(data.get("title", name)), description=str(data.get("description", "")),
                card=card, order=order, every=every, timeout=timeout, changes=changes,
                hosts=_hosts(data.get("host"), host_names), user=str(data.get("user", "root")),
                params=_params(data.get("params", {}), host_names, today), path=folder, error=None,
                host_names=list(host_names))


def load_tools(tools_dir, host_names):
    """One Tool per subfolder (not _* or .*). A broken tool is listed with `error` set; this never raises."""
    tools = {}
    tools_dir = Path(tools_dir)
    try:
        folders = sorted(p for p in tools_dir.iterdir() if p.is_dir() and p.name[0] not in "_.")
    except OSError:
        return tools
    today = datetime.date.today()
    for folder in folders:
        try:
            tools[folder.name] = _load_one(folder, host_names, today)
        except _SpecError as e:
            tools[folder.name] = Tool(name=folder.name, title=folder.name, description="", card="",
                                      order=DEFAULT_ORDER, every=None, timeout=DEFAULT_TIMEOUT, changes=False,
                                      hosts=[], user="root", params={}, path=folder, error=str(e),
                                      host_names=list(host_names))
    return tools


_BOOL = {"true": "true", "yes": "true", "on": "true", "1": "true", "y": "true",
         "false": "false", "no": "false", "off": "false", "0": "false", "n": "false"}


def _coerce(param, value, today, host_names):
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
            return datetime.date.fromisoformat(v).isoformat() if re.fullmatch(r"\d{4}-\d{2}-\d{2}", v) else _bad()
        if t == "int":
            return str(int(v)) if re.fullmatch(r"[+-]?\d+", v) else _bad()
        if t == "number":
            return v if math.isfinite(float(v)) else _bad()
        if t == "bool":
            expected = "bool (true or false)"
            return _BOOL[v.lower()]
        if t == "choice":
            expected = "one of " + ", ".join(param.choices)
            return {c.lower(): c for c in param.choices}[v.lower()]
        if t == "host":
            expected = "a host name (%s)" % ", ".join(host_names)
            return {h.lower(): h for h in host_names}[v.lower()]
    except (ValueError, KeyError):
        raise ArgError("%s: expected %s, got %r" % (param.name, expected, value))
    if not v:
        raise ArgError("%s: expected text, got nothing" % param.name)
    return v


def _bad():
    raise ValueError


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
        if value is None:
            value = p.default
        if value is None:
            raise ArgError("%s: required (expected %s)" % (name, p.type))
        out[name] = _coerce(p, value, today, tool.host_names)
    return out


def inventory(tools):
    return [{
        "name": t.name, "title": t.title, "description": t.description, "card": t.card, "order": t.order,
        "every": t.every, "timeout": t.timeout, "changes": t.changes, "hosts": t.hosts, "user": t.user,
        "params": {n: {"type": p.type, "default": p.default, "choices": p.choices, "description": p.description}
                   for n, p in t.params.items()},
        "error": t.error,
    } for _, t in sorted(tools.items())]

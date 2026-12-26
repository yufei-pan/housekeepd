"""Tool specs: one folder per tool with tool.toml and an executable `run` (docs/design.md, Tools).

The tools come from a list of folders (`paths.tools`). A tool is the same-named subfolder of each; later folders win
file by file, and its tool.toml merges key by key: a later top-level key replaces that key, and `[params]` merges param by
param (a later param replaces that param whole; the others stay).
The agent layer is apart from that list: each subfolder of `paths.agent_tools` is a whole tool, nothing merged, and it
counts only while its digest is the one the user approved."""
from collections.abc import Sequence
from dataclasses import dataclass, field
import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import string
import sys
import tomllib

from hkcore.config import parse_bool, str_list

PARAM_TYPES = ("date", "int", "number", "text", "bool", "choice", "host")
DEFAULT_EVERY = 60.0
#   a card a minute, like the host card's; every shipped card tool sets its own
DEFAULT_TIMEOUT = 30.0
#   the host tool's own 30 s (p99 1.7 s on all but one big host); every shipped tool sets its own
DEFAULT_ORDER = 1000
CONFIRM_REQUIRED = "confirm required"    # a run that takes `confirm`, without it; `hk read` knows these words
# Why a `person_only` tool did not run (Engine.run_now's door), filled with the tool's name twice and the host's name:
# the automatic path that met it (no fix code, rule or triage starts such a tool, nor a button drawn before its finding
# closed), and what does start it (`hk run` too, a Claude turn's included: the permission mode judges that command)
PERSON_ONLY = ("%s is started by no automatic path (a fix code, a rule, triage, a button whose finding has closed): "
               "its button on an open finding, the Tools list, or hk run %s --host %s starts it")
# Why a `page_only` tool did not run (Engine.run_now's door), filled with the tool's name
PAGE_ONLY = "%s runs only from the page (a tap or the Tools list there)"
HOSTS_TOOL = "hosts"    # the core's own findings about whole hosts: a tool can't take the name (they share the key)
INVENTORY_TOOL = "inventory"    # the one tool whose `inventory` block is the host's whole inventory (Engine._apply_ok)
TAMPERED = "changed since you approved it"    # an agent tool whose folder isn't what its row in the store says
UNAPPROVED = "never approved: nobody reviewed this folder"    # a folder in the agent layer with no row at all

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
    if not math.isfinite(total):    # a number of 309 digits is infinity
        raise ValueError("not a duration: too long")
    return total


@dataclass
class Param:
    name: str
    type: str
    default: object    # str | None
    choices: list = field(default_factory=list)
    description: str = ""
    auto: bool = True    # false: a run that gives it a value is never the safe list's (no offer, so no rule): a
    #   person's one-off override, such as update-retry's `release` of a held container


def one_off(tool, args):
    """Whether `args` give a value to a param of `tool` marked `auto = false`: a person's one-off override
    (update-retry's `release` of a held container), which neither the safe list nor the triage model may repeat: a
    rule for it would undo every later hold. Keys in any case, as resolve_args reads them."""
    given = {str(k).strip().lower(): v for k, v in args.items()}
    return any(not p.auto and str(given.get(name) or "").strip() for name, p in tool.params.items())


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
    layers: tuple = ()    # the tool's own folders, public first; empty means (path,). path is the first layer.
    auto: bool = False    # the safe list may run it by itself (needs changes = true)
    person_only: bool = False    # no automatic path starts it, `hk run` does (changes, never auto): see Engine.run_now
    page_only: bool = False    # only the page starts it (needs changes or needs_confirm; never auto): run_now's door
    label: str = ""    # the fix's words, with {param} placeholders; "" means the "Run: tool args" form
    layer: str = "repo"    # "repo" (paths.tools) or "agent" (paths.agent_tools)
    off: str = ""    # why it's turned off; "" means it's on
    triage: bool = True    # false: off triage's belt, and its known items get no Security review
    look: bool = True    # false: the daily look's evidence leaves out its findings and the cases opened on them
    needs_confirm: bool = False    # a run takes a confirm, as a `changes` tool's does, though it changes nothing
    events: bool = False    # what it finds happened (a login) and stays in its window: no fix clears it, no Resolve check
    keep_detail: bool = False    # its scheduled runs pass --detail: the stored output is the detail view's, the card
    #   leaves out its `detail` blocks
    holds_container: str = ""    # the param naming a container this tool holds back from its update: run_now's door
    #   refuses an exposed container and one with an open CVE finding (needs changes, never auto)


class ToolOff(LookupError):
    """A run of a tool that's turned off; the text says why. A LookupError so that whatever handles a tool that can't
    be run handles this too; `/api/run` answers it with 409 before its LookupError branch."""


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


NO_HOST = "no host given, and no host in hosts.toml is local = true"


def _hosts(value, host_names, local=None):
    if value is None:
        if not local:
            raise _SpecError(NO_HOST)
        return [local]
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
        try:
            auto = parse_bool(spec.get("auto", True))
        except ValueError as e:
            raise _SpecError("param %s: auto: %s" % (name, e))
        p = Param(name, ptype, default, choices, str(spec.get("description", "")), auto)
        if p.default:
            try:
                _coerce(p, p.default, today)
            except ArgError as e:
                raise _SpecError("bad default: %s" % e)
        out[p.name] = p
    return out


def _flag(data, key, default=False):
    try:
        return parse_bool(data.get(key, default))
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
    tool.look = _flag(data, "look", True)    # first: a tool a later key breaks keeps its findings out of a look still
    tool.title = str(data.get("title", tool.name))
    tool.description = str(data.get("description", ""))
    tool.card = _card(data.get("card", False))
    order = data.get("order", DEFAULT_ORDER)
    if isinstance(order, bool) or not isinstance(order, int):
        raise _SpecError("order must be a whole number")
    tool.order = order
    tool.changes = _flag(data, "changes")
    tool.hosts = _hosts(data.get("host"), host_names, local)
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
    tool.auto = _flag(data, "auto")
    if tool.auto and not tool.changes:
        raise _SpecError("auto needs changes = true")
    tool.person_only = _flag(data, "person_only")
    if tool.person_only and not tool.changes:    # a scheduled card run never passes run_now's door: no mark there
        raise _SpecError("person_only needs changes = true")
    if tool.person_only and tool.auto:
        raise _SpecError("person_only can't have auto: the safe list would run it with no person")
    tool.label = _label(data.get("label", ""), tool.params)
    tool.triage = _flag(data, "triage", True)
    tool.needs_confirm = _flag(data, "needs_confirm")
    if tool.needs_confirm and (tool.card or "every" in data):
        raise _SpecError("needs_confirm can't have a card or every: a confirm can't be scheduled")
    tool.page_only = _flag(data, "page_only")
    # neither one is ever scheduled (a scheduled run never passes run_now's door), and a page run of either carries the
    # run code and takes the page's one confirm
    if tool.page_only and not (tool.changes or tool.needs_confirm):
        raise _SpecError("page_only needs changes = true or needs_confirm = true")
    if tool.page_only and tool.auto:
        raise _SpecError("page_only can't have auto: the safe list would run it with no person")
    tool.events = _flag(data, "events")
    tool.keep_detail = _flag(data, "keep_detail")
    if tool.keep_detail and tool.every is None:
        raise _SpecError("keep_detail needs a schedule (every, or a card): only a scheduled run keeps its detail")
    tool.holds_container = _holds_container(data.get("holds_container"), tool)
    # `runs_per_case` (2026-11-07) is read as nothing: its one user, the scout's web reader, is gone


def _holds_container(value, tool):
    """`holds_container`: the name of one of the tool's params (any case), the container it holds back from its update;
    absent is "". It needs `changes` (a scheduled run never passes run_now's door, where the mark is read) and can't
    be `auto` (the safe list would hold with nobody's word)."""
    if value is None:
        return ""
    name = value.strip().lower() if isinstance(value, str) else None
    if not name or name not in tool.params:
        raise _SpecError("holds_container must name one of the tool's params (%s), not %r"
                         % (", ".join(tool.params) or "it has none", value))
    if not tool.changes:
        raise _SpecError("holds_container needs changes = true: a scheduled run never passes run_now's door")
    if tool.auto:
        raise _SpecError("holds_container can't have auto: the safe list would hold a container with nobody's word")
    return name


def _label(value, params):
    """`label`: text whose `{name}` placeholders each name a param (any case); `{{` and `}}` are literal braces."""
    text = str(value)
    try:
        fields = list(string.Formatter().parse(text))
    except ValueError as e:
        raise _SpecError("label: %s" % e)
    for _, name, spec, conv in fields:
        if name is None:
            continue
        if spec or conv or name.lower() not in params or not re.fullmatch(r"\w+", name):
            written = name + ("!" + conv if conv else "") + (":" + spec if spec else "")
            raise _SpecError("label names {%s}, which is not a param" % written)
    return text


def _skipped(name):
    return name == "__pycache__" or name.startswith(".")


def _walk(folder, rel, out):
    with os.scandir(folder) as it:
        entries = sorted(it, key=lambda e: e.name)
    for e in entries:
        if _skipped(e.name):
            continue
        if e.is_dir(follow_symlinks=False):
            _walk(e.path, rel + e.name + "/", out)
        else:    # a file or a symlink (the tar keeps a symlink as one)
            out[rel + e.name] = Path(e.path)


def overlay_files(folders: Sequence[Path]) -> dict[str, Path]:
    """posix relative path -> the winning file: the one in the last folder that holds it. `__pycache__` and
    names starting with "." are left out at every level. Every folder must be there: callers pass only the
    folders that exist (a tool's layers, the `_lib` folders pinned at start), so one that has gone away since,
    such as a site folder mid-install, raises naming it instead of being skipped."""
    out = {}
    for folder in folders:
        _walk(folder, "", out)
    return dict(sorted(out.items()))


def overlay_file(folders: Sequence[Path], rel: str) -> Path | None:
    """The winning copy of one file (relative posix path) across `folders`: the last folder holding something by
    that name, so a broken site copy (a directory in its place) is what the reader then fails on, never quietly
    the public one. None when no folder has it."""
    for folder in reversed(list(folders)):
        path = Path(folder) / rel
        if os.path.lexists(path):
            return path
    return None


def expected_list(host: str) -> str:
    """A host's expected list in a tool's folder, by the one name everything reads it under: the host's name up to its
    first dot, in lower case (`security` opens that file for HK_HOST)."""
    return "expected/%s.txt" % host.split(".")[0].lower()


def tool_files(tool) -> dict[str, Path]:
    """The files a tool ships: its layers overlaid, without the top-level tool.toml (it is merged, not read at run
    time). A layer that was there at load time and is gone now raises."""
    files = overlay_files(tool.layers or (tool.path,))
    files.pop("tool.toml", None)
    return files


def present_dirs(folders: Sequence[Path]) -> tuple[Path, ...]:
    """The folders that exist now, in order: how the `_lib` folders are pinned at start (a tools folder may have
    none). Runs then walk exactly these, so one that goes away later fails the run, never drops out quietly."""
    return tuple(Path(f) for f in folders if Path(f).is_dir())


def _subfolders(tools_dir):
    """The names of the tool folders (and `_lib`) in one tools folder. Raises OSError naming the folder when it is
    missing, unreadable or not a directory."""
    with os.scandir(tools_dir) as it:
        return [e.name for e in it if not e.name.startswith(".") and e.is_dir()]


def overlay_summary(tools_dirs: Sequence[Path]) -> tuple[list[str], list[str]]:
    """(`<tool>/<rel>` of the files a later folder overrides, `<tool>/<rel>` of the files only a later folder has),
    `_lib` included, each sorted. The first folder is the public one."""
    tools_dirs = [Path(d) for d in tools_dirs]
    held = [{n for n in _subfolders(d) if n == "_lib" or not n.startswith("_")} for d in tools_dirs]
    overrides, added = [], []
    for name in sorted(set().union(*held)):
        public = overlay_files([tools_dirs[0] / name] if name in held[0] else [])
        later = overlay_files([d / name for d, names in zip(tools_dirs[1:], held[1:]) if name in names])
        for rel in later:
            (overrides if rel in public else added).append("%s/%s" % (name, rel))
    return sorted(overrides), sorted(added)


def _load_one(name, layers, host_names, today, local=None):
    tool = Tool(name=name, title=name, description="", card="", order=DEFAULT_ORDER, every=None,
                timeout=DEFAULT_TIMEOUT, changes=False, hosts=[], user="root", params={}, path=layers[0], error=None,
                layers=tuple(layers))
    try:
        data, found = {}, False
        for folder in layers:
            toml_path = folder / "tool.toml"
            try:
                text = toml_path.read_text()
            except FileNotFoundError:
                continue
            except (OSError, UnicodeDecodeError) as e:
                raise _SpecError("tool.toml: %s" % e)
            try:
                layer = tomllib.loads(text)
            except tomllib.TOMLDecodeError as e:
                raise _SpecError("tool.toml: %s" % (e if len(layers) == 1 else "%s: %s" % (toml_path, e)))
            under, over = data.get("params"), layer.get("params")
            if isinstance(over, dict):    # anything else is _params' to refuse; a name in any case is one param
                over = {n.lower(): spec for n, spec in over.items()}
                layer["params"] = {**under, **over} if isinstance(under, dict) else over
            data.update(layer)
            found = True
        if not found:
            raise _SpecError("no tool.toml")
        _fill(tool, data, host_names, today, local)
        declared = data.get("name")
        if declared is not None and declared != name:
            raise _SpecError("name %r differs from the folder name %r" % (declared, name))
        run = overlay_file(layers, "run")    # the winning run, whichever layer it is in
        if run is None or not run.is_file():
            raise _SpecError("no run program")
        if not os.access(run, os.X_OK):
            raise _SpecError("run is not executable")
    except _SpecError as e:
        tool.error = str(e)
    return tool


def load_tools(tools_dirs, host_names, local=None):
    """One Tool per subfolder (not _* or .*) of any of `tools_dirs` (one folder or a list, later ones winning).
    A broken tool is listed with `error` set. Raises OSError, whose filename is the folder, when a tools folder is
    missing, unreadable or not a directory: a site layer that is not there must stop the start, never be skipped.
    `local` is this daemon's host name: a tool with no `host` runs there, and `run_on` may name it."""
    if isinstance(tools_dirs, (str, os.PathLike)):
        tools_dirs = [tools_dirs]
    layers = {}
    for d in (Path(d) for d in tools_dirs):
        for name in _subfolders(d):
            if not name.startswith("_"):
                layers.setdefault(name, []).append(d / name)
    today = datetime.date.today()
    return {name: _load_one(name, layers[name], host_names, today, local) for name in sorted(layers)}


def _digest_entries(folder, rel, out):
    with os.scandir(folder) as it:
        for e in it:
            name = rel + os.fsencode(e.name)
            out.append((name, e))
            if e.is_dir(follow_symlinks=False):
                _digest_entries(e.path, name + b"/", out)


# What a proposal may hold in bytes: `hk tool propose` reads no further than this, and the server refuses past it.
PROPOSAL_BYTES_MAX = 256 * 1024
#   2.4 times the largest real tool folder (105,772 bytes)


def folder_digest(path) -> str:
    """"sha256:<hex>" over everything in the folder, sorted by relative path, dot names and `__pycache__` included: a
    file by its path, `mode & 0o777` and bytes, a symlink by its path and target (never followed), a subfolder by its
    path, anything else (a pipe, which is never opened) by its path. The folder's own mode and name don't count, so
    a frozen copy and its installed copy agree. Raises OSError when the folder can't be read."""
    entries = []
    _digest_entries(path, b"", entries)
    h = hashlib.sha256()
    for name, e in sorted(entries, key=lambda item: item[0]):    # no NUL in a path, so the fields can't run together
        if e.is_symlink():
            h.update(b"link\0%s\0%s\0" % (name, os.fsencode(os.readlink(e.path))))
        elif e.is_dir(follow_symlinks=False):
            h.update(b"dir\0%s\0" % name)
        elif e.is_file(follow_symlinks=False):
            with open(e.path, "rb") as f:
                body = hashlib.file_digest(f, "sha256").digest()
            h.update(b"file\0%s\0%o\0%s" % (name, os.lstat(e.path).st_mode & 0o777, body))
        else:
            h.update(b"other\0%s\0" % name)
    return "sha256:" + h.hexdigest()


def digest_matches(path, approved) -> bool:
    """The folder is what was approved. A folder that can't be read, or no approval at all, is not."""
    try:
        return approved is not None and folder_digest(path) == approved
    except OSError:
        return False


def load_folder(name, folder, host_names, local=None) -> Tool:
    """One folder as a whole tool of the agent layer."""
    tool = _load_one(name, [Path(folder)], host_names, datetime.date.today(), local)
    tool.layer = "agent"
    return tool


def load_agent_tools(folder, host_names, local, digests: dict, repo_names) -> dict[str, Tool]:
    """One Tool per subfolder of `folder` (not `.*` or `_*`) and per approved name in `digests` (name -> digest): a
    tool whose folder was deleted comes back broken, never quietly gone, with its findings kept; `hk tool rm` ends it by
    deleting the row. A folder that isn't there lists nothing, and one that can't be read is logged and lists nothing:
    the start goes on, and each approved tool loads from its own folder as usual (broken only if that can't be read).
    A folder with no approved digest gets `error = UNAPPROVED`, and one that isn't what was approved `TAMPERED`. A name a repo tool has is skipped with a log line: the
    repo tool wins."""
    try:
        names = [n for n in _subfolders(folder) if not n.startswith("_")]
    except (FileNotFoundError, NotADirectoryError):
        names = []
    except OSError as e:
        sys.stderr.write("housekeepd: agent tools folder %s can't be read: %s\n" % (folder, e))
        names = []
    tools = {}
    for name in sorted({*names, *digests}):
        if name in repo_names:
            sys.stderr.write("housekeepd: agent tool %s skipped: a repo tool has that name\n" % name)
            continue
        tool = load_folder(name, Path(folder) / name, host_names, local)
        if name not in digests:
            tool.error = UNAPPROVED
        elif not digest_matches(tool.path, digests[name]):
            tool.error = TAMPERED
        tools[name] = tool
    return tools


def load_all(config, host_names, local, digests: dict) -> dict[str, Tool]:
    """The repo tools and the agent tools. Raises OSError as `load_tools` and `load_agent_tools` do."""
    tools = load_tools(config.tools_dirs, host_names, local=local)
    return {**tools, **load_agent_tools(config.agent_tools_dir, host_names, local, digests, tools)}


def approved_digests(rows) -> dict:
    """`load_all`'s digests from the store's `agent_tools()` rows."""
    return {r["name"]: r["digest"] for r in rows}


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


def card_title(tool, host):
    """The title of the tool's card for `host`: a per-host card puts the host in its `{host}` placeholder, or after a
    " · " when it has none."""
    if tool.card != "per-host":
        return tool.title
    return tool.title.replace("{host}", host) if "{host}" in tool.title else "%s · %s" % (tool.title, host)


LABEL_VALUE_MAX = 80    # characters of an argument in a push's or an offer's label; a confirm shows it whole
#   none of today's is cut: the longest argument of any button is 62, the longest unit or container name 44 (2026-12-26)
_LABEL_PART = re.compile(r"\{\{|\}\}|\{(\w+)\}")


def _label_value(value, cut=True, known=()):
    from hkcore import scrub    # here, not at the top: scrub imports blocks, which imports this module
    v = " ".join(str(value).split())
    # a value is a tool's output (a status line's text): cut as the door shows it
    if not cut or len(v) <= LABEL_VALUE_MAX:
        return v
    return scrub.head(v, LABEL_VALUE_MAX - 1, known) + "\u2026"


def only_reads(tool: Tool | None) -> bool:
    """A known, working tool that changes nothing and takes no confirm (`journal`): its button on a finding is a look,
    which runs at one tap, and never the finding's fix (CaseBook.fix_of, SafeList.consider, Engine.fixable). One whose
    file did not load has no `changes` to go by, so it is none."""
    return tool is not None and not tool.error and not (tool.changes or tool.needs_confirm)


def fix_label(tool: Tool | None, tool_name: str, args: dict, cut: bool = True, known=()) -> str:
    """The words for running `tool_name` with `args`: the tool's `label` filled in (each value one-lined and, unless
    `cut` is False, cut to 80 characters; a missing or blank argument gives the param's default, else "", as resolve_args
    reads it), or "Run: <tool> <values>" when there is no tool or it has no label. Values are put in as text, never
    formatted, so a value can't steer the words. A confirm passes `cut` False: it shows each argument whole, and names
    after the label every given one that is a person's word (`auto = false`) and has no place in it: `Run the update steps
    again (update.service), release web-db`, where two such buttons would ask the same question."""
    if tool is None or not tool.label:
        return " ".join(["Run:", tool_name] + [str(v) for v in args.values() if v is not None and str(v).strip()])
    given = {str(k).strip().lower(): v for k, v in args.items() if v is not None and str(v).strip()}

    def fill(m):
        if m.group(1) is None:
            return m.group(0)[0]
        name = m.group(1).lower()
        value = given.get(name)
        if value is None:
            p = tool.params.get(name)
            value = p.default if p and p.default is not None else ""
        return _label_value(value, cut, known)
    words = _LABEL_PART.sub(fill, tool.label)
    if cut:
        return words
    placed = {m.group(1).lower() for m in _LABEL_PART.finditer(tool.label) if m.group(1)}
    return ", ".join([words] + ["%s %s" % (name, _label_value(given[name], False)) for name, p in tool.params.items()
                                if not p.auto and name in given and name not in placed])


def canonical_args(args: dict) -> str:
    """Arguments as one comparable text: keys stripped and lower-cased, values as stripped text, keys sorted."""
    return json.dumps({str(k).strip().lower(): str(v).strip() for k, v in args.items()}, sort_keys=True,
                      separators=(",", ":"), ensure_ascii=False)


def inventory(tools):
    """The tool list `hk list` and the page show: a title with `{host}` in it reads "<title> (each host)" there;
    the cards themselves still put the host in."""
    return [{
        "name": t.name, "title": label(t) + " (each host)" if "{host}" in t.title else t.title,
        "description": t.description, "card": t.card, "order": t.order,
        "every": t.every, "timeout": t.timeout, "changes": t.changes, "needs_confirm": t.needs_confirm,
        "page_only": t.page_only, "hosts": t.hosts,
        "user": t.user,
        "params": {n: {"type": p.type, "default": p.default, "choices": p.choices, "description": p.description}
                   for n, p in t.params.items()},
        "error": t.error, "auto": t.auto, "label": t.label, "layer": t.layer, "off": t.off, "reads": only_reads(t),
    } for _, t in sorted(tools.items())]

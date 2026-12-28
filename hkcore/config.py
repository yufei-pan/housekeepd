"""hosts.toml (how to reach each host) and housekeepd.toml (the daemon's own settings)."""
from dataclasses import dataclass, field
import datetime
import functools
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import sys
import tomllib
import zoneinfo

INSTALL_DIR = Path("/usr/local/lib/housekeepd")
LOCALTIME = "/etc/localtime"
# The colours that tell things apart, none near the levels' green, amber and red: a machine's own (hosts.toml `color`) and each
# kind of bar's (blocks.BAR_HUES). What each looks like: web/style.css `.h-*` and term.HUE_CODES.
HUES = ("blue", "violet", "pink", "cyan", "lime", "clay", "plum", "slate")

_BOOL = {"true": True, "yes": True, "on": True, "y": True, "1": True,
         "false": False, "no": False, "off": False, "n": False, "0": False}


def parse_bool(value):
    """True/False from a TOML bool or a tolerant spelling (true, Yes, on, 1, ...). ValueError otherwise."""
    if isinstance(value, bool):
        return value
    key = str(value).strip().lower()
    if isinstance(value, (bool, int, str)) and key in _BOOL:
        return _BOOL[key]
    raise ValueError("expected true or false")


def str_list(value):
    """A list of strings from a list or a single string. ValueError otherwise."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(v, (str, int)) and not isinstance(v, bool) for v in value):
        return [str(v) for v in value]
    raise ValueError("expected a list of strings")


@dataclass
class Host:
    name: str
    local: bool
    address: str
    ssh_options: list
    may_be_off: bool
    aliases: list
    off_limits: list = field(default_factory=list)    # path globs its tools never stat (off-limits.txt in every tar)
    color: str = ""    # the colour its name has on the page and in the terminal, one of HUES


def _off_limits(value):
    """off_limits: path globs from a list, or one string with commas between them."""
    if isinstance(value, str):
        return [g.strip() for g in value.split(",") if g.strip()]
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return [v.strip() for v in value if v.strip()]
    raise ValueError("expected a list of path globs")


def _off_limits_of(t, where):
    """Every key that spells off_limits (any case, with -, _ or nothing between the words), their globs together:
    a misspelt key never drops the list."""
    globs = []
    for key in t:
        if _is_off_limits_key(key):
            try:
                found = _off_limits(t[key])
            except ValueError as e:
                raise ValueError("%s %s: %s" % (where, key, e))
            for g in found:
                if g not in globs:
                    globs.append(g)
    return globs


def _is_off_limits_key(key):
    """off_limits in any case, with -, _, spaces or nothing between the words, singular too (off_limit)."""
    return re.fullmatch(r"offlimits?", re.sub(r"[-_\s]", "", str(key)).lower()) is not None


def _hue(t, where):
    """A host's `color` (or `colour`, in any case), "" for none; and for a word that is no colour "" too, said on stderr: a
    daemon never stops over how a name looks."""
    value = next((v for k, v in t.items() if k.strip().lower() in ("color", "colour")), "")
    word = str(value).strip().lower()
    if word and word not in HUES:
        sys.stderr.write("%s color: %r is none of %s: its name has no colour\n" % (where, value, ", ".join(HUES)))
        return ""
    return word


def load_hosts(path):
    """The hosts in file order. address defaults to the name; off_limits (path globs) to none."""
    path = Path(path)
    try:
        data = tomllib.loads(path.read_text())
    except tomllib.TOMLDecodeError as e:
        raise ValueError("%s: %s" % (path, e))
    hosts = []
    for name, t in data.items():
        if not isinstance(t, dict):
            if _is_off_limits_key(name):
                raise ValueError("%s: %s: off_limits belongs under a [host] table" % (path, name))
            continue

        def field_of(key, convert, default):
            if key not in t:
                return default
            try:
                return convert(t[key])
            except ValueError as e:
                raise ValueError("%s: [%s] %s: %s" % (path, name, key, e))

        def options(v):
            return shlex.split(v) if isinstance(v, str) else str_list(v)

        hosts.append(Host(name=name, local=field_of("local", parse_bool, False),
                          address=field_of("address", str, name), ssh_options=field_of("ssh_options", options, []),
                          may_be_off=field_of("may_be_off", parse_bool, False),
                          aliases=field_of("aliases", str_list, []),
                          off_limits=_off_limits_of(t, "%s: [%s]" % (path, name)),
                          color=_hue(t, "%s: [%s]" % (path, name))))
    return hosts


def find_host(hosts, text):
    """The host named by `name`, `user@name`, its address or an alias (case-insensitive), else None."""
    word = text.strip().rsplit("@", 1)[-1].lower()
    if not word:
        return None
    for h in hosts:
        if word in (h.name.lower(), h.address.lower(), *(a.lower() for a in h.aliases)):
            return h
    return None


def _zone_after_marker(target):
    marker = "zoneinfo/"
    return target.split(marker, 1)[1] if marker in target else None


def _system_timezone():
    tz = os.environ.get("TZ", "").strip().lstrip(":")
    if tz.startswith("/"):    # a path, not a zone name: take what follows zoneinfo/, else ask /etc/localtime
        tz = _zone_after_marker(tz) or ""
    if tz:
        return tz
    try:
        return _zone_after_marker(os.readlink(LOCALTIME)) or "UTC"
    except OSError:
        return "UTC"


@functools.lru_cache(maxsize=None)
def resolve_zone(name):
    """The tzinfo of a zone name, once per name. A name this machine cannot load (TZ=UTC0 is a POSIX rule, not a
    zone; a missing tzdata file) is UTC, said once on stderr: a daemon never stops over its clock's zone."""
    try:
        return zoneinfo.ZoneInfo(name or "UTC")
    except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError) as e:
        sys.stderr.write("housekeepd: time zone %r cannot be loaded (%s): using UTC\n" % (name, e))
        return datetime.timezone.utc


def _zone(value):
    name = str(value).strip()
    if not name:
        return ""    # empty means the system's zone
    try:
        zoneinfo.ZoneInfo(name)
        return name
    except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
        pass
    for known in zoneinfo.available_timezones():
        if known.lower() == name.lower():
            return known
    raise ValueError("expected a time zone name like Europe/Paris, and this one is not known")


def _time(value):
    if isinstance(value, datetime.time):
        return value.replace(second=0, microsecond=0)
    text = str(value).strip() if isinstance(value, (str, int)) and not isinstance(value, bool) else ""
    m = re.fullmatch(r"(\d{1,2})(?::(\d{2})(?::\d{2})?)?", text)
    if m and int(m.group(1)) < 24 and int(m.group(2) or 0) < 60:
        return datetime.time(int(m.group(1)), int(m.group(2) or 0))
    raise ValueError('expected a time like "08:00"')


def _listen(value):
    expected = 'expected "host:port" (or "" / false to turn it off)'
    if not isinstance(value, (str, int)):
        raise ValueError(expected)
    text = str(value).strip()
    if not text:
        return None
    if text.lower() in _BOOL:    # true/false/on/off/yes/no and 1/0, whether a string or an integer
        return ("127.0.0.1", 8446) if _BOOL[text.lower()] else None
    if text.isdigit():
        text = ":" + text
    host, sep, port = text.rpartition(":")
    if not sep or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError(expected)
    return (host or "127.0.0.1", int(port))


def tailnet_address(text):
    """An IP address as one normal text: brackets, a %zone and the IPv4-mapped IPv6 form taken off, IPv6 in
    its short lower-case form. ValueError when the text is no address."""
    ip = ipaddress.ip_address(str(text).strip().strip("[]").split("%")[0])
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip)


def _devices(value):
    """page_devices and page_viewers: addresses from a list or one string (commas or spaces between them), normalized, once
    each."""
    found = []
    for item in str_list(value):
        for word in re.split(r"[\s,]+", item.strip()):
            if not word:
                continue
            try:
                address = tailnet_address(word)
            except ValueError:
                raise ValueError("expected addresses, and one entry is not one: list `tailscale ip -4` of each phone "
                                 "or laptop")
            if address not in found:
                found.append(address)
    return tuple(found)


def _page_urls(value):
    """page_url: one address, or a list of them with the first the one everything links to."""
    if isinstance(value, dict):
        raise ValueError("expected an address or a list of them")
    if isinstance(value, list):
        return [v.strip() for v in str_list(value) if v.strip()] or [""]
    return [str(value)]


# A page elsewhere, or a path of this page itself ("/wall/"; "//" starts another host's address), in web/md.js safeHref's characters.
_LINK = re.compile(r"""(?:https?://[^/\x00-\x20\x7f-\x9f\\<>"'`]|/(?!/))[^\x00-\x20\x7f-\x9f\\<>"'`]*""", re.I)


def _links(value, path):
    """[links]: ((label, address), ...) in the file's order. A bad entry gets no button and is said on stderr: a daemon never
    stops over a button. The address stays out of the message: a key typed under the wrong table can be a secret."""
    if not isinstance(value, dict):
        sys.stderr.write("%s: links: expected a table of label = address: no buttons\n" % path)
        return ()
    found = []
    for label, url in value.items():
        if label.strip() and isinstance(url, str) and _LINK.fullmatch(url.strip()):
            found.append((label.strip(), url.strip()))
        else:
            sys.stderr.write("%s: links.%s: expected a label and its http(s) address, or a path such as /wall/: it gets no button\n"
                             % (path, label))
    return tuple(found)


def _json_fields(value):
    """A table that goes into a request as JSON, with nothing in it that JSON can't hold."""
    if not isinstance(value, dict):
        raise ValueError("expected a table, such as { cache_prompt = true }")
    try:
        json.dumps(value, allow_nan=False)
    except (TypeError, ValueError):
        raise ValueError("expected only text, numbers, true or false, lists and tables (JSON has no date and no nan)") from None
    return value


FIX_BUTTONS = {"http": "http", "post": "http", "run": "http", "view": "view", "open": "view", "case": "view"}


def _fix_buttons(value):
    """`http` (the button runs the fix) or `view` (it opens the case); a few synonyms, any case."""
    word = str(value).strip().lower()
    if word not in FIX_BUTTONS:
        raise ValueError('expected "http" or "view"')
    return FIX_BUTTONS[word]


PERMISSION_MODES = ("default", "auto", "acceptEdits", "plan", "dontAsk", "bypassPermissions", "manual")


def _permission_mode(value):
    """A permission mode in its canonical case, from any case or spacing; `manual` reads as `default`."""
    word = re.sub(r"[-_\s]", "", str(value)).lower()
    for mode in PERMISSION_MODES:
        if word == mode.lower():
            return "default" if mode == "manual" else mode
    raise ValueError("expected one of %s" % ", ".join(PERMISSION_MODES))


def _search_path(value):
    """Folders from a list, or one string with `:` between them (a list item may hold `:` too); blanks dropped."""
    return tuple(d.strip() for item in str_list(value) for d in item.split(":") if d.strip())


def _at_least_one(value):
    text = str(value).strip() if isinstance(value, (int, str)) and not isinstance(value, bool) else ""
    if not text.isdecimal() or int(text) < 1:
        raise ValueError("expected a whole number of at least 1")
    return int(text)


def _scout_at(value):
    """The scout's daily time; empty, or a word for off, means no scout."""
    if value is False or (isinstance(value, str) and value.strip().lower() in ("", "off", "no", "false", "none")):
        return None
    return _time(value)


def _scout_reads(value):
    """Absolute paths with no wildcard, from a list or one string; blanks dropped, a trailing slash read as none. Each
    becomes a permission rule of the scout's, where a wildcard would open more than the operator named."""
    found = []
    for item in str_list(value):
        path = item.strip()
        if path and not path.startswith("/"):
            raise ValueError("expected an absolute path")
        if re.search(r"[*?\[]", path):
            raise ValueError("expected a path with no wildcard")
        if path:
            found.append(path.rstrip("/") or "/")
    return tuple(found)


def _is_secret_paths_key(key):
    """secret_paths in any case, with -, _, spaces or nothing between the words, singular or plural, and the synonyms
    files, folders and dirs for paths: a misspelt key never drops the list."""
    return re.fullmatch(r"secrets?(paths?|files?|folders?|dirs?|directories)",
                        re.sub(r"[-_\s]", "", str(key)).lower()) is not None


def _secret_paths(value):
    """Absolute paths (a leading ~ is root's home: the daemon runs as root) with no wildcard, from a list or one string
    with commas between. A path that doesn't exist yet is kept: the daemon starts, and warns on its card until it is
    there (Config.secret_problems), since refusing to start would leave the fleet unwatched."""
    items = value.split(",") if isinstance(value, str) else str_list(value)
    found = []
    for item in items:
        path = os.path.expanduser(item.strip())
        if not path:
            continue
        if not path.startswith("/"):
            raise ValueError("expected an absolute path")
        if re.search(r"[*?\[]", path):
            raise ValueError("expected a path with no wildcard")
        path = path.rstrip("/") or "/"
        if path not in found:
            found.append(path)
    return tuple(found)


@dataclass
class AgentConfig:
    """`[agent]`: how the daemon runs Claude Code. An empty command means it doesn't."""
    command: str = ""
    cwd: str = ""    # where it runs; empty means Config.agent_cwd's default
    path: tuple = ()    # folders added to the child's PATH
    turn_mode: str = "default"    # the permission mode of every turn, whatever started it
    max_running: int | None = None    # how many starts nobody asked for at that moment run together; None: no cap
    # (the user, 2026-11-07: "No cap")
    notes: str = ""    # a file appended to the system prompt
    settings: str = ""    # a JSON file merged into the settings the child gets


@dataclass
class ScoutConfig:
    """`[scout]`: the daily look that reads across the fleet and files suggestions. Off until `at` is set."""
    at: datetime.time | None = None    # local time of its daily turn
    model: str = ""    # its `--model`; empty means what the agent uses
    effort: str = ""    # its `--effort`; likewise
    notes: str = ""    # a file appended to its system prompt
    reads: tuple = ()    # absolute paths it may read, files or folders
    # No cap by default (RULES.md rule 11: no limit until there is a problem; the user, 2026-11-07, on the old 3 and
    # 10: "no cap"). A set key still caps, as it always did. The push window folds a flood of filings' pushes.
    max_new: int | None = None    # suggestions it may file in a local day
    max_waiting: int | None = None    # with this many waiting, it files only security matters


@dataclass
class Config:
    user_login: str = ""
    page_devices: tuple = ()    # the tailnet addresses the page may be used from (normalized)
    page_viewers: tuple = ()    # those that may only look (web._VIEWED), such as a screen on a wall; one in both is the user's
    page_url: str = ""    # the page's address: what every push and link opens
    page_also: tuple = ()    # its other addresses (the rest of a page_url list): a POST from a page at one is the page's own
    links: tuple = ()    # ((label, address), ...): the header's buttons to the operator's own pages
    zellij_url: str = ""
    ntfy_url: str = ""
    triage_url: str = ""    # the triage model's OpenAI-compatible API (also read as gufo_url)
    triage_key: str = ""    # its key (also gufo_key); triage is on only with both url and key
    triage_model: str = ""    # empty means the first id its /models lists, asked with each chat (also gufo_model)
    triage_extra: dict = field(default_factory=dict)    # fields of the operator's own server, sent with every triage request
    triage_name: str = "the model"    # what texts call the triage model, as written
    fix_buttons: str = "http"    # a push's fix button: "http" runs it on the tap, "view" opens the case instead
    digest_at: datetime.time = datetime.time(8, 0)
    look_at: datetime.time = datetime.time(7, 30)    # the daily look, local time, before the digest
    timezone: str = "UTC"
    events_listen: object = ("127.0.0.1", 8446)    # tuple[str, int] | None
    tokens: dict = field(default_factory=dict)
    socket: Path = Path("/run/housekeepd/web.sock")
    cli_token: Path = Path("/run/housekeepd/cli.token")
    db: Path = Path("/var/lib/housekeepd/history.sqlite")
    out_dir: Path = Path("/var/lib/housekeepd/out")
    tools_dirs: tuple = (INSTALL_DIR / "tools",)    # later folders win file by file (toolspec.overlay_files)
    hosts_file: Path = Path("/etc/housekeepd/hosts.toml")    # beside housekeepd.toml
    web_dir: Path = INSTALL_DIR / "web"
    wall_dir: object = None    # paths.wall: a folder of the operator's own files, served at /wall/; None: no such page
    agent: AgentConfig = field(default_factory=AgentConfig)
    scout: ScoutConfig = field(default_factory=ScoutConfig)
    agent_tools: object = None    # paths.agent_tools; read agent_tools_dir, which has the default
    proposals: object = None    # paths.proposals; read proposals_dir, which has the default
    path: object = field(default=None, compare=False)    # the file load_config read it from, when it was given one
    secret_paths: tuple = ()    # files and folders whose contents are secrets: their values join secrets()
    cli_secret: str = field(default="", compare=False, repr=False)    # the token this start wrote to `cli_token`
    _secret_files: object = field(default=None, compare=False, repr=False)    # secret_paths' reader, made at first use

    # These three derive from `db`, so a non-standard install stays out of the real state folder.
    @property
    def agent_tools_dir(self):
        return Path(self.agent_tools) if self.agent_tools else self.db.parent / "agent-tools"

    @property
    def proposals_dir(self):
        return Path(self.proposals) if self.proposals else self.db.parent / "proposals"

    @property
    def agent_cwd(self):
        return Path(self.agent.cwd) if self.agent.cwd else self.db.parent / "agent"

    @property
    def lib_dirs(self):
        """Each tools folder's `_lib`, in the same order: overlaid, their files go at the top of every tool's tar."""
        return tuple(Path(d) / "_lib" for d in self.tools_dirs)

    @property
    def triage_on(self):
        """True when the triage model has both a url and a key: otherwise every case pushes by the rules."""
        return bool(self.triage_url and self.triage_key)

    @property
    def zone(self):
        """`timezone` as a tzinfo (see resolve_zone): what the engine, the notifier and the API reckon days in."""
        return resolve_zone(self.timezone)

    def secrets(self):
        """The values that must never leave in a push or reach the triage model: the triage key, every event token, the
        CLI token of this start and every value in the files under `secret_paths` (secretfiles.py, re-read when a file
        there changes), the non-empty ones. Every redaction point takes these as scrub.redact's `known`. The ntfy topic
        is not one: whoever reads the push has it already."""
        found = (self.triage_key, *self.tokens.values(), self.cli_secret)
        if self.secret_paths:
            found += self._reader().values()
        return tuple(dict.fromkeys(v for v in found if v))

    def _reader(self):
        from hkcore.secretfiles import SecretFiles    # here, not at the top: secretfiles imports scrub, which reaches config
        if self._secret_files is None or self._secret_files.paths != tuple(self.secret_paths):
            self._secret_files = SecretFiles(self.secret_paths)
        return self._secret_files

    def secret_file_count(self):
        """How many files under `secret_paths` the last read took values from (0 before the first secrets() call)."""
        return self._reader().files if self.secret_paths else 0

    def secret_problems(self):
        """[{"path", "reason"}] of every path under `secret_paths` that can't be read now, so nothing in it is redacted
        (a missing path, a folder that can't be listed, a file that isn't text). Paths and reasons, never a value."""
        if not self.secret_paths:
            return []
        reader = self._reader()
        reader.values()    # re-walks, so this is the state now
        return [{"path": p, "reason": r} for p, r in reader.problems]


# A key or token is one line; one holding a line feed is no usable header value either. Refused at load, so no known
# value holds a line feed (web._LineDoor sends at line feeds, N37/N49).
_LINE_FEED = "holds a line feed (a key or token is one line)"


def token_temp(path):
    """The file write_token makes the token in, then renames over `path`, unlinking whatever is there first."""
    path = Path(path)
    return path.with_name(path.name + ".new")


def _one_line(v):
    if isinstance(v, (dict, list)):
        raise ValueError("expected text")
    if "\n" in str(v).strip():    # the value never goes in the message
        raise ValueError(_LINE_FEED)
    return str(v)


def load_config(path=None):
    """Read housekeepd.toml; a missing file (or None) gives all defaults. A bad value raises one
    ValueError naming the file and the key."""
    data = {}
    if path is not None and Path(path).exists():
        try:
            data = tomllib.loads(Path(path).read_text())
        except tomllib.TOMLDecodeError as e:
            raise ValueError("%s: %s" % (path, e))

    def get(key, convert, setter, table=data, prefix=""):
        if key not in table:
            return
        try:
            setter(convert(table[key]))
        except ValueError as e:
            raise ValueError("%s: %s%s: %s" % (path, prefix, key, e))

    def text(v):
        if isinstance(v, (dict, list)):
            raise ValueError("expected text")
        return str(v)

    def as_path(v):
        if not isinstance(v, str) or not v.strip():
            raise ValueError("expected a path string")
        return Path(v)

    c = Config(timezone=_system_timezone(), path=os.path.abspath(path) if path is not None else None)
    for key in ("user_login", "zellij_url", "ntfy_url"):
        get(key, text, lambda v, key=key: setattr(c, key, v))
    get("page_url", _page_urls, lambda v: (setattr(c, "page_url", v[0]), setattr(c, "page_also", tuple(v[1:]))))
    c.links = _links(data.get("links", {}), path)
    # the gufo_* aliases are read first, so a non-empty triage_* key set too wins (an empty one never hides a
    # set alias); values are stripped, because a key copied with its trailing newline would make every request
    # fail as unreachable
    for attr in ("url", "key", "model"):
        for key in ("gufo_" + attr, "triage_" + attr):
            get(key, _one_line if attr == "key" else text,
                lambda v, name="triage_" + attr: setattr(c, name, v.strip() or getattr(c, name)))
    get("triage_extra", _json_fields, lambda v: setattr(c, "triage_extra", v))
    get("triage_name", text, lambda v: setattr(c, "triage_name", v.strip() or Config.triage_name))
    get("fix_buttons", _fix_buttons, lambda v: setattr(c, "fix_buttons", v))
    for key in ("page_devices", "page_viewers"):
        get(key, _devices, lambda v, key=key: setattr(c, key, v))
    get("timezone", _zone, lambda v: setattr(c, "timezone", v or c.timezone))
    get("digest_at", _time, lambda v: setattr(c, "digest_at", v))
    get("look_at", _time, lambda v: setattr(c, "look_at", v))
    get("events_listen", _listen, lambda v: setattr(c, "events_listen", v))
    for key in [k for k in data if _is_secret_paths_key(k)]:
        get(key, _secret_paths, lambda v: setattr(c, "secret_paths", tuple(dict.fromkeys(c.secret_paths + v))))
    tokens = data.get("tokens", {})
    if not isinstance(tokens, dict):
        raise ValueError("%s: tokens: expected a table of client = token" % path)
    c.tokens = {str(k): str(v) for k, v in tokens.items()}
    for k, v in c.tokens.items():
        if "\n" in v:    # the value never goes in the message
            raise ValueError("%s: tokens.%s: %s" % (path, k, _LINE_FEED))
    paths = data.get("paths", {})
    if not isinstance(paths, dict):
        raise ValueError("%s: paths: expected a table" % path)
    for attr, key in (("socket", "socket"), ("cli_token", "cli_token"), ("db", "db"), ("out_dir", "out"),
                      ("hosts_file", "hosts"), ("web_dir", "web"), ("wall_dir", "wall"),
                      ("agent_tools", "agent_tools"), ("proposals", "proposals")):
        get(key, as_path, lambda v, attr=attr: setattr(c, attr, v), table=paths, prefix="paths.")

    def folders(v):
        found = tuple(as_path(f) for f in str_list(v))
        if not found:
            raise ValueError("expected one folder or a list of them, got an empty list")
        return found

    get("tools", folders, lambda v: setattr(c, "tools_dirs", v), table=paths, prefix="paths.")
    # Each file the daemon keeps needs a path of its own: a start writes the token over paths.cli_token (through its
    # temp file, which it unlinks first) and unlinks what sits at paths.socket, so a store named at any was lost
    # (R27). Compared by real path. The folder keys aren't: the daemon makes nothing in `out` but run folders, which are
    # all `clean_out` removes from it, and `recover` takes from agent_tools and proposals only the `.new-*`, `.old-*` and
    # `.approving-*` leftovers of a propose or an Approve it made.
    named = {}
    for key, file in (("paths.socket", c.socket), ("paths.cli_token", c.cli_token), ("paths.db", c.db),
                      ("paths.hosts", c.hosts_file), ("the config file", c.path),
                      ("paths.cli_token's temp file", token_temp(c.cli_token))):
        if file is not None:
            named.setdefault(os.path.realpath(file), []).append(key)
    for real, keys in named.items():
        if len(keys) > 1:
            raise ValueError("%s: %s name the same file %s: give each a file of its own"
                             % (path, " and ".join(keys), real))
    agent = data.get("agent", {})
    if not isinstance(agent, dict):
        raise ValueError("%s: agent: expected a table" % path)
    for key, convert in (("command", text), ("cwd", text), ("notes", text), ("settings", text), ("path", _search_path),
                         ("turn_mode", _permission_mode), ("max_running", _at_least_one)):
        get(key, convert, lambda v, key=key: setattr(c.agent, key, v.strip() if isinstance(v, str) else v),
            table=agent, prefix="agent.")
    # `typed_mode` (2026-12-13) is read as nothing: every turn runs in `turn_mode`, typed words' too
    scout = data.get("scout", {})
    if not isinstance(scout, dict):
        raise ValueError("%s: scout: expected a table" % path)
    for key, convert in (("at", _scout_at), ("model", text), ("effort", text), ("notes", text), ("reads", _scout_reads),
                         ("max_new", _at_least_one), ("max_waiting", _at_least_one)):
        get(key, convert, lambda v, key=key: setattr(c.scout, key, v.strip() if isinstance(v, str) else v),
            table=scout, prefix="scout.")
    return c

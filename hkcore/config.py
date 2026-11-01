"""hosts.toml (how to reach each host) and housekeepd.toml (the daemon's own settings)."""
from dataclasses import dataclass, field
import datetime
import os
from pathlib import Path
import tomllib

INSTALL_DIR = Path("/usr/local/lib/housekeepd")


@dataclass
class Host:
    name: str
    local: bool
    address: str
    ssh_options: list
    may_be_off: bool
    aliases: list


def load_hosts(path):
    """The hosts in file order. address defaults to the name."""
    data = tomllib.loads(Path(path).read_text())
    hosts = []
    for name, t in data.items():
        if not isinstance(t, dict):
            continue
        hosts.append(Host(name=name, local=bool(t.get("local", False)), address=str(t.get("address", name)),
                          ssh_options=[str(o) for o in t.get("ssh_options", [])],
                          may_be_off=bool(t.get("may_be_off", False)),
                          aliases=[str(a) for a in t.get("aliases", [])]))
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


def _system_timezone():
    tz = os.environ.get("TZ", "").strip().lstrip(":")
    if tz:
        return tz
    try:
        target = os.readlink("/etc/localtime")
    except OSError:
        return "UTC"
    marker = "zoneinfo/"
    return target.split(marker, 1)[1] if marker in target else "UTC"


def _time(text):
    h, m = str(text).strip().split(":")[:2]
    return datetime.time(int(h), int(m))


def _listen(text):
    text = str(text).strip()
    if not text:
        return None
    host, _, port = text.rpartition(":")
    return (host or "127.0.0.1", int(port))


@dataclass
class Config:
    user_login: str = ""
    page_url: str = ""
    zellij_url: str = ""
    ntfy_url: str = ""
    digest_at: datetime.time = datetime.time(8, 0)
    timezone: str = "UTC"
    events_listen: object = ("127.0.0.1", 8446)    # tuple[str, int] | None
    tokens: dict = field(default_factory=dict)
    socket: Path = Path("/run/housekeepd/web.sock")
    cli_token: Path = Path("/run/housekeepd/cli.token")
    db: Path = Path("/var/lib/housekeepd/history.sqlite")
    out_dir: Path = Path("/var/lib/housekeepd/out")
    tools_dir: Path = INSTALL_DIR / "tools"
    lib_dir: Path = INSTALL_DIR / "tools" / "_lib"
    hosts_file: Path = INSTALL_DIR / "hosts.toml"
    web_dir: Path = INSTALL_DIR / "web"


def load_config(path=None):
    """Read housekeepd.toml; a missing file (or None) gives all defaults."""
    data = {}
    if path is not None and Path(path).exists():
        data = tomllib.loads(Path(path).read_text())
    c = Config(timezone=str(data.get("timezone") or _system_timezone()))
    for key in ("user_login", "page_url", "zellij_url", "ntfy_url"):
        if key in data:
            setattr(c, key, str(data[key]))
    if "digest_at" in data:
        c.digest_at = _time(data["digest_at"])
    if "events_listen" in data:
        c.events_listen = _listen(data["events_listen"])
    c.tokens = {str(k): str(v) for k, v in data.get("tokens", {}).items()}
    paths = data.get("paths", {})
    for attr, key in (("socket", "socket"), ("cli_token", "cli_token"), ("db", "db"), ("out_dir", "out"),
                      ("tools_dir", "tools"), ("hosts_file", "hosts"), ("web_dir", "web")):
        if key in paths:
            setattr(c, attr, Path(paths[key]))
    c.lib_dir = c.tools_dir / "_lib"
    return c

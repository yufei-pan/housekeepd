"""The packaging of housekeepd: manifest lines, tool folders, the unit, the example config."""
import configparser
import os
from pathlib import Path

from hkcore.config import load_config, load_hosts
from hkcore.toolspec import load_tools
from hk_testlib import HK

REPO = HK.parent
HOST_NAMES = [h.name for h in load_hosts(HK / "hosts.toml")]


def core_checkout():
    """The core checkout, found as deploy/install.sh finds it: $HOUSEKEEPD_CORE, else the site's checkout file."""
    if os.environ.get("HOUSEKEEPD_CORE"):
        return Path(os.environ["HOUSEKEEPD_CORE"])
    return REPO / (REPO / "deploy" / "core-checkout").read_text().splitlines()[0].strip()    # relative to the repo


def source(src):
    """A manifest source as a path: `core:<path>` is <path> in the core checkout, anything else is in this repo."""
    if src.startswith("core:"):
        return core_checkout() / src[len("core:"):].lstrip("/")
    return REPO / src


def manifest_rows():
    rows = []
    for line in (REPO / "install" / "files.tsv").read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            rows.append(tuple(line.split("\t")))
    return rows


def test_manifest_lists_every_housekeepd_entry_point():
    rows = {r[3]: r for r in manifest_rows()}
    expected = {
        "/usr/local/lib/housekeepd/hkcore": ("hub", "dir", "housekeepd/hkcore", "housekeepd.service"),
        "/usr/local/lib/housekeepd/tools": ("hub", "dir", "housekeepd/tools", "housekeepd.service"),
        "/usr/local/lib/housekeepd/web": ("hub", "dir", "housekeepd/web", "-"),
        "/usr/local/lib/housekeepd/hosts.toml": ("hub", "0644", "housekeepd/hosts.toml", "housekeepd.service"),
        "/usr/local/lib/housekeepd/bin/housekeepd": ("hub", "0755", "housekeepd/bin/housekeepd", "housekeepd.service"),
        "/usr/local/bin/hk": ("hub", "0755", "housekeepd/bin/hk", "-"),
        "/etc/systemd/system/housekeepd.service": ("hub", "0644", "housekeepd/systemd/housekeepd.service", "housekeepd.service"),
        "/etc/hk-watchdog.site.conf": ("vps", "0644", "housekeepd-site/watchdog/hk-watchdog.site.conf", "-"),
        "/usr/local/sbin/hk-watchdog": ("vps", "0755", "housekeepd/watchdog/hk-watchdog", "-"),
        "/etc/systemd/system/hk-watchdog.service": ("vps", "0644", "housekeepd/watchdog/hk-watchdog.service", "-"),
        "/etc/systemd/system/hk-watchdog.timer": ("vps", "0644", "housekeepd/watchdog/hk-watchdog.timer", "hk-watchdog.timer"),
    }
    for dest, (host, mode, src, restart) in expected.items():
        assert dest in rows, dest
        assert (rows[dest][0], rows[dest][1], rows[dest][2], rows[dest][4]) == (host, mode, src, restart)
        path = source(src)
        assert path.is_dir() if mode == "dir" else path.is_file(), src
    # no manifest source is missing, and no destination is listed twice for one host
    for r in manifest_rows():
        assert len(r) == 5, r
        path = source(r[2])
        assert path.is_dir() if r[1] in ("dir", "commit") else path.is_file(), r
    # the watchdog's site conf lands before the binary that needs its required keys
    dests = [r[3] for r in manifest_rows()]
    assert dests.index("/etc/hk-watchdog.site.conf") < dests.index("/usr/local/sbin/hk-watchdog")
    keys = [(r[0], r[3]) for r in manifest_rows()]
    assert len(keys) == len(set(keys))
    # the swap (2026-11-01): `hwstat` is hk's terminal view, and the old helper is gone
    assert rows["/usr/local/bin/hwstat"][2] == "housekeepd/bin/hk"
    assert "/usr/local/bin/hwstat_extra.py" not in rows
    # the deployed core commit is recorded beside the core (a commit line's source is the core folder)
    assert rows["/usr/local/lib/housekeepd/VERSION"] == ("hub", "commit", "core:", "/usr/local/lib/housekeepd/VERSION", "-")
    assert source("core:") == core_checkout() and core_checkout().is_dir()


def test_directory_installs_ship_no_tests_or_symlinks_out_of_tree():
    for r in manifest_rows():
        if r[1] != "dir":
            continue
        root = source(r[2]).resolve()
        for p in source(r[2]).rglob("*"):
            if p.is_symlink():
                assert root in p.resolve().parents, "%s points outside %s" % (p, r[2])
    ai = HK / "tools" / "site-a" / "extra.py"
    assert ai.is_file() and not ai.is_symlink()


def test_every_tool_folder_is_valid():
    tools = load_tools(HK / "tools", HOST_NAMES, local="hub")
    assert [n for n, t in tools.items() if t.error] == []
    assert {"host", "updates", "security", "guests", "gpus",
            "housekeepd", "unit-restart", "journal", "unit-status", "setuid", "logins", "disk-trend"} <= set(tools)


def test_card_orders_are_unique():
    tools = load_tools(HK / "tools", HOST_NAMES, local="hub")
    orders = [t.order for t in tools.values() if t.card]
    assert len(orders) == len(set(orders)), sorted(orders)


def test_example_config_loads():
    c = load_config(HK / "housekeepd.toml.example")
    d = load_config(None)
    assert c == d    # every key shown is its default, so nothing changes
    assert c.tokens == {} and c.zellij_url == "" and c.ntfy_url == ""
    text = (HK / "housekeepd.toml.example").read_text()
    for key in ("user_login", "page_devices", "page_url", "zellij_url", "ntfy_url", "digest_at", "timezone", "events_listen",
                "[tokens]", "[paths]", "vps-firewatcher", "hub-firewatcher"):
        assert key in text, key
    assert "never paste it anywhere else" in text
    assert "tailscale ip -4 on each phone or laptop you browse from" in text
    assert "Never list a server; list only your phone and laptop" in text


SKILL = "housekeepd/docs/inbox.md"


def test_manifest_installs_the_inbox_skill():
    rows = {(r[0], r[3]): r for r in manifest_rows()}
    dest = "/home/ops/notes/inbox.md"
    assert rows[("hub", dest)] == ("hub", "0644", SKILL, dest, "-")
    text = (REPO / SKILL).read_text()
    head, sep, body = text.partition("\n---\n")
    assert text.startswith("---\n") and sep, "front matter"
    meta = dict(line.split(":", 1) for line in head[4:].splitlines() if line.strip())
    assert meta["name"].strip() == "inbox"
    desc = meta["description"].strip().lower()
    for word in ("hk tell", "later", "urgent", "outside", "not for"):
        assert word in desc, word
    assert len(body.strip().splitlines()) < 60
    for word in ("hk tell", "--urgent", "--security", "--after", "--host", "--from", "4 KB", "hub", "root",
                 "read-only", "Claude Code", "llm"):
        assert word in body, word


def test_example_config_has_the_triage_keys_and_loads():
    text = (HK / "housekeepd.toml.example").read_text()
    lines = text.splitlines()
    want = {"triage_url": 'triage_url = ""', "triage_key": 'triage_key = ""', "triage_model": 'triage_model = ""',
            "triage_name": 'triage_name = "the model"', "fix_buttons": 'fix_buttons = "http"',
            "look_at": 'look_at = "07:30"'}
    for key, line in want.items():
        assert line in lines, key
        i = lines.index(line)
        assert lines[i - 1].startswith("# "), "%s has no comment" % key
    i = lines.index(want["triage_key"])
    comment = " ".join(ln.lstrip("# ") for ln in lines[i - 3:i])
    assert "Its API key; copied in at deploy time; never print or paste it" in comment and "llm_key" in comment
    for alias in ("gufo_url", "gufo_model"):    # each alias is named next to its key
        assert alias in text, alias
    c = load_config(HK / "housekeepd.toml.example")
    assert c == load_config(None)
    assert (c.triage_url, c.triage_key, c.triage_model, c.triage_name, c.fix_buttons) == ("", "", "", "the model",
                                                                                          "http")
    assert c.look_at.strftime("%H:%M") == "07:30"


def test_unit_file_keys():
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.optionxform = str
    cp.read(HK / "systemd" / "housekeepd.service")
    s = cp["Service"]
    assert s["ExecStart"] == "/usr/bin/python3 /usr/local/lib/housekeepd/bin/housekeepd"
    assert s["Restart"] == "always" and s["RestartSec"] == "5"
    assert s["RuntimeDirectory"] == "housekeepd" and s["RuntimeDirectoryMode"] == "0700"
    assert s["StateDirectory"] == "housekeepd"
    assert s["StateDirectoryMode"] == "0700"    # the history database and run outputs are root's alone (R51)
    assert s["Environment"] == "HOME=/root" and s["Nice"] == "5"
    assert cp["Install"]["WantedBy"] == "multi-user.target"
    assert cp["Unit"]["After"] == "network-online.target tailscaled.service"

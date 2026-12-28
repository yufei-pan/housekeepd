"""The packaging of housekeepd: tool folders, the unit, the example config."""
import configparser

from hkcore.config import load_config, load_hosts
from hkcore.toolspec import load_tools
from hk_testlib import HK, HOSTS_TOML, load_run

HOST_NAMES = [h.name for h in load_hosts(HOSTS_TOML)]


def test_every_public_tool_folder_is_valid():
    tools = load_tools(HK / "tools", HOST_NAMES, local="hub")
    assert {n: t.error for n, t in tools.items() if t.error} == {}
    assert {"host", "updates", "security", "guests", "gpus", "housekeepd", "unit-restart", "journal", "unit-status",
            "setuid", "logins", "disk-trend", "inventory", "cve", "reboot", "container-updates"} <= set(tools)
    assert "web" not in tools    # the scout's web reader is gone (2026-11-07): the scout has WebSearch and WebFetch
    # with no host given, gpus and guests run on the local host; a site overlay names other hosts or a user
    assert (tools["gpus"].hosts, tools["gpus"].user) == (["hub"], "root")
    assert (tools["guests"].hosts, tools["guests"].title) == (["hub"], "Guests")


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
    for key in ("user_login", "page_devices", "page_viewers", "page_url", "zellij_url", "links = ", "ntfy_url", "digest_at", "timezone",
                "events_listen", "[tokens]", "[paths]"):
        assert key in text, key
    assert "never paste it anywhere else" in text
    assert "tailscale ip -4 on each phone or laptop you browse from" in text
    assert "Never list a server; list only your phone and laptop" in text
    for token in ("vps-firewatcher", "hub-firewatcher"):    # the event clients' token names, as examples
        assert "# %s = " % token in text, token


def test_example_config_has_the_triage_keys_and_loads():
    text = (HK / "housekeepd.toml.example").read_text()
    lines = text.splitlines()
    want = {"triage_url": 'triage_url = ""', "triage_key": 'triage_key = ""', "triage_model": 'triage_model = ""',
            "triage_extra": "triage_extra = {}",
            "triage_name": 'triage_name = "the model"', "fix_buttons": 'fix_buttons = "http"',
            "look_at": 'look_at = "07:30"'}
    for key, line in want.items():
        assert line in lines, key
        i = lines.index(line)
        assert lines[i - 1].startswith("# "), "%s has no comment" % key
    i = lines.index(want["triage_key"])
    comment = " ".join(ln.lstrip("# ") for ln in lines[i - 3:i])
    assert "Its API key; never print or paste it" in comment and "gufo_key" in comment
    for alias in ("gufo_url", "gufo_model"):    # each alias is named next to its key
        assert alias in text, alias
    # no commented-out assignment beside the live one: uncommented, the key stands twice and the daemon does not start
    assert not [ln for ln in lines if ln.lstrip("# ").startswith("triage_extra =") and ln.startswith("#")]
    c = load_config(HK / "housekeepd.toml.example")
    assert c == load_config(None)
    assert (c.triage_url, c.triage_key, c.triage_model, c.triage_name, c.fix_buttons) == ("", "", "", "the model",
                                                                                          "http")
    assert c.look_at.strftime("%H:%M") == "07:30"


def test_example_config_documents_every_agent_key():
    lines = (HK / "housekeepd.toml.example").read_text().splitlines()
    assert "[agent]" in lines
    agent = lines[lines.index("[agent]"):]
    agent = agent[:next(i for i, ln in enumerate(agent) if ln == "[paths]")]
    for key in ("command", "cwd", "path", "turn_mode", "max_running", "notes", "settings"):
        assert any(ln.startswith("# %s = " % key) for ln in agent), key
    paths = lines[lines.index("[paths]"):]
    for key in ("agent_tools", "proposals", "wall"):
        assert any(ln.startswith("# %s = " % key) for ln in paths), key


def test_unit_file_keys():
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.optionxform = str
    cp.read(HK / "systemd" / "housekeepd.service")
    s = cp["Service"]
    assert s["ExecStart"] == "/usr/bin/python3 /usr/local/lib/housekeepd/bin/housekeepd"
    assert s["Restart"] == "always" and s["RestartSec"] == "5"
    assert s["RuntimeDirectory"] == "housekeepd" and s["RuntimeDirectoryMode"] == "0700"
    assert s["StateDirectory"] == "housekeepd"
    assert s["StateDirectoryMode"] == "0700"    # the history database and run outputs are root's alone
    assert s["Environment"] == "HOME=/root" and s["Nice"] == "5"
    assert s["LimitNOFILE"] == "4096:524288"    # one number alone would lower the hard limit of all it starts
    assert cp["Install"]["WantedBy"] == "multi-user.target"
    assert cp["Unit"]["After"] == "network-online.target tailscaled.service"


def test_the_measured_tool_timeouts():
    """Sized from a week of runs (2026-11-07): guests' longest took 10.7 s against 15; some journal runs reached the
    inner 25 s. Each inner timeout stays inside its tool's, with run_cmd's 4 s to end a late child."""
    tools = load_tools(HK / "tools", HOST_NAMES, local="hub")
    assert (tools["guests"].timeout, tools["journal"].timeout, tools["host"].timeout) == (30, 60, 30)
    journal = load_run("journal")
    assert journal.TIMEOUT_S == 55 and journal.TIMEOUT_S + 4 <= tools["journal"].timeout

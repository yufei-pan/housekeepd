from datetime import date
import dataclasses
import errno
import io
import re
import tarfile

import pytest

from hk_testlib import make_tool
import os
from pathlib import Path
import shutil

from hkcore import toolspec
from hkcore.config import Config
from hkcore.runner import bundle
from hkcore.toolspec import (TAMPERED, UNAPPROVED, ArgError, NO_HOST, canonical_args, fix_label, folder_digest, inventory,
                             load_agent_tools, load_all, load_folder, load_tools as _load_tools, overlay_file,
                             overlay_files, overlay_summary, parse_duration, present_dirs, resolve_args, tool_files)

HOSTS = ["hub", "router", "vm1", "gpu1", "web1", "vps", "kvm"]
RUN = "#!/bin/sh\necho hi\n"


def load_tools(tools_dirs, host_names, local="hub"):
    """load_tools with hub as the local host, as in hosts.toml (a tool with no host runs there)."""
    return _load_tools(tools_dirs, host_names, local=local)


def test_durations():
    assert [parse_duration(x) for x in ("60s", "5m", "1h", "1h30m", "90", 90, " 2M ")] == [60, 300, 3600, 5400, 90, 90, 120]


def test_duration_synonyms():
    assert [parse_duration(x) for x in ("5min", "2 sec", "1 hour", "3 hrs", "10 mins", "30 seconds", "1 day", "2d",
                                         "1 hour 30 minutes", "1.5h", "2 Days")] == \
        [300, 2, 3600, 10800, 600, 30, 86400, 172800, 5400, 5400, 172800]
    for secs, words in ((1, "s sec secs second seconds"), (60, "m min mins minute minutes"), (3600, "h hr hrs hour hours"),
                        (86400, "d day days")):
        assert {parse_duration("2 " + word) for word in words.split()} == {2 * secs}


@pytest.mark.parametrize("bad", ["", "abc", "5x", "-5s", "1h 5", "90 5m", True, None, "9" * 309, "9" * 400 + "d", "1e999", "nan", "inf"])
def test_bad_durations(bad):
    with pytest.raises(ValueError):
        parse_duration(bad)


def test_tool_loads_with_defaults(tmp_path):
    make_tool(tmp_path, "power", 'title = "Power"\ncard = true\n', RUN)
    t = load_tools(tmp_path, HOSTS)["power"]
    assert (t.card, t.every, t.timeout, t.changes, t.hosts, t.user, t.error) == ("one", 60, 30, False, ["hub"], "root", None)
    assert t.order == 1000 and t.title == "Power" and t.path == tmp_path / "power"


def test_a_tools_user_and_description_are_read(tmp_path):
    """With its user unread, a tool runs as root."""
    make_tool(tmp_path, "gpus", 'title = "G"\nuser = "alice"\ndescription = "What it does"\n', RUN)
    t = load_tools(tmp_path, HOSTS)["gpus"]
    listed = inventory({"gpus": t})[0]
    assert (t.user, listed["user"], listed["description"], t.error) == ("alice", "alice", "What it does", None)


def test_non_card_tool_is_not_scheduled_and_changes_ignores_every(tmp_path):
    make_tool(tmp_path, "plain", 'title = "P"\n', RUN)
    make_tool(tmp_path, "fix", 'title = "F"\ncard = true\nchanges = true\nevery = "5m"\n', RUN)
    make_tool(tmp_path, "slow", 'title = "S"\nevery = "5m"\ntimeout = "2m"\n', RUN)
    tools = load_tools(tmp_path, HOSTS)
    assert tools["plain"].every is None
    assert tools["fix"].every is None and tools["fix"].changes
    assert tools["slow"].every == 300 and tools["slow"].timeout == 120


def test_host_all_and_per_host(tmp_path):
    make_tool(tmp_path, "host", 'title = "Host"\nhost = "all"\ncard = "per-host"\n', RUN)
    t = load_tools(tmp_path, HOSTS)["host"]
    assert t.hosts == HOSTS and t.card == "per-host"


def test_host_list_and_any(tmp_path):
    make_tool(tmp_path, "two", 'title = "T"\nhost = ["vm1", "gpu1"]\n', RUN)
    make_tool(tmp_path, "anyone", 'title = "A"\nhost = "Any"\n', RUN)
    tools = load_tools(tmp_path, HOSTS)
    assert tools["two"].hosts == ["vm1", "gpu1"] and tools["anyone"].hosts == "any"


def test_unknown_host_is_an_error(tmp_path):
    make_tool(tmp_path, "t", 'title = "T"\nhost = "nowhere"\n', RUN)
    assert "nowhere" in load_tools(tmp_path, HOSTS)["t"].error


@pytest.mark.parametrize("value,expected", [('"per_host"', "per-host"), ('"Per-Host"', "per-host"), ("true", "one"),
                                            ("false", ""), ('"one"', "one"), ('"PER HOST"', "per-host"), ('"perhost"', "per-host"),
                                            ('""', "")])
def test_card_accepts_variants(tmp_path, value, expected):
    make_tool(tmp_path, "t", 'title = "T"\ncard = %s\n' % value, RUN)
    t = load_tools(tmp_path, HOSTS)["t"]
    assert (t.card, t.error) == (expected, None)


def test_broken_tool_is_listed_not_raised(tmp_path):
    make_tool(tmp_path, "bad", "this is [not toml", RUN)
    make_tool(tmp_path, "renamed", 'name = "other"\ntitle = "X"\n', RUN)
    make_tool(tmp_path, "named", 'name = "named"\ntitle = "X"\n', RUN)
    noexec = make_tool(tmp_path, "noexec", 'title = "X"\n', RUN)
    (noexec / "run").chmod(0o644)
    (tmp_path / "norun").mkdir()
    (tmp_path / "norun" / "tool.toml").write_text('title = "X"\n')
    (tmp_path / "notoml").mkdir()
    tools = load_tools(tmp_path, HOSTS)
    assert all(tools[n].error for n in ("bad", "renamed", "noexec", "norun", "notoml")) and tools["named"].error is None
    assert tools["bad"].name == "bad" and tools["bad"].title == "bad"


def test_good_tool_next_to_broken_one_still_loads(tmp_path):
    make_tool(tmp_path, "bad", "[[[", RUN)
    make_tool(tmp_path, "good", 'title = "G"\n', RUN)
    assert load_tools(tmp_path, HOSTS)["good"].error is None


@pytest.mark.parametrize("toml, words", [
    ("card = 5", "card must be"), ('card = "both"', "card must be"),
    ("host = []", "host must be"), ("host = 5", "host must be"), ('host = ["hub", 5]', "host must be"),
    ('[params]\np = "int"', "param p must be a table"), ("[params]\np = { choices = 5 }", "param p: choices must be a list"),
    ("timeout = -1", "not a duration"), ("every = inf", "not a duration"), ("every = nan", "not a duration"),
    ('label = "Do {p:>9}"\n[params]\np = {}', "label names {p:>9}"), ('label = "Do {a-b}"\n[params]\na-b = {}', "label names {a-b}")])
def test_one_wrong_key_breaks_its_tool_and_no_other(tmp_path, toml, words):
    """A mistake in one tool.toml neither ends the load of every tool, so that the daemon does not start, nor loads as a
    tool that runs nowhere or without end."""
    make_tool(tmp_path, "t", toml + "\n", RUN)
    make_tool(tmp_path, "good", 'title = "G"\n', RUN)
    tools = load_tools(tmp_path, HOSTS)
    assert words in (tools["t"].error or "no error") and tools["good"].error is None


def test_underscore_and_dot_folders_are_not_tools(tmp_path):
    make_tool(tmp_path, "_lib", 'title = "x"\n', RUN)
    make_tool(tmp_path, ".hidden", 'title = "x"\n', RUN)
    make_tool(tmp_path, "real", 'title = "x"\n', RUN)
    (tmp_path / "file.txt").write_text("x")
    assert list(load_tools(tmp_path, HOSTS)) == ["real"]


def test_missing_or_unreadable_tools_folder_raises_naming_it(tmp_path):
    pub = tmp_path / "pub"
    make_tool(pub, "sec", 'title = "S"\n', RUN)
    site = tmp_path / "site"
    with pytest.raises(OSError, match=re.escape(str(site))) as e:
        load_tools([pub, site], HOSTS)
    assert e.value.filename == str(site)
    site.write_text("a file, not a folder")
    with pytest.raises(OSError, match=re.escape(str(site))):
        load_tools([pub, site], HOSTS)
    with pytest.raises(OSError, match=re.escape(str(tmp_path / "none"))):
        load_tools(tmp_path / "none", HOSTS)


def test_unreadable_tools_folder_raises(tmp_path, monkeypatch):    # root reads everything: patch the listing
    import hkcore.toolspec as toolspec
    pub = tmp_path / "pub"
    make_tool(pub, "sec", 'title = "S"\n', RUN)
    real = toolspec.os.scandir

    def scandir(path):
        if str(path) == str(tmp_path / "site"):
            raise PermissionError(13, "Permission denied", str(path))
        return real(path)

    (tmp_path / "site").mkdir()
    monkeypatch.setattr(toolspec.os, "scandir", scandir)
    with pytest.raises(PermissionError, match=re.escape(str(tmp_path / "site"))):
        load_tools([pub, tmp_path / "site"], HOSTS)


def two_layers(tmp_path):
    pub, site = tmp_path / "pub", tmp_path / "site"
    make_tool(pub, "sec", 'title = "Security"\ncard = true\nhost = "all"\n[params]\nn = { type = "int", default = 3 }\n', RUN)
    (pub / "sec" / "expected").mkdir()
    (pub / "sec" / "expected" / "hub.txt").write_text("public\n")
    site.mkdir()
    return pub, site


def test_site_run_replaces_public_run_and_adds_files(tmp_path):
    pub, site = two_layers(tmp_path)
    (site / "sec" / "expected").mkdir(parents=True)
    (site / "sec" / "run").write_text("#!/bin/sh\necho site\n")
    (site / "sec" / "run").chmod(0o755)
    (site / "sec" / "expected" / "a.txt").write_text("site\n")
    t = load_tools([pub, site], HOSTS)["sec"]
    assert t.error is None and t.path == pub / "sec" and t.layers == (pub / "sec", site / "sec")
    files = tool_files(t)
    assert files == {"expected/a.txt": site / "sec" / "expected" / "a.txt",
                     "expected/hub.txt": pub / "sec" / "expected" / "hub.txt", "run": site / "sec" / "run"}


def test_site_tool_toml_merges_key_by_key(tmp_path):
    pub, site = two_layers(tmp_path)
    (site / "sec").mkdir()
    (site / "sec" / "tool.toml").write_text('host = "router"\n')
    t = load_tools([pub, site], HOSTS)["sec"]
    assert t.error is None and t.hosts == ["router"] and t.title == "Security" and t.card == "one"
    assert t.params["n"].default == "3"


def test_a_site_param_replaces_the_public_param_of_that_name_and_the_others_stay(tmp_path):
    pub, site = two_layers(tmp_path)
    make_tool(pub, "sec", 'title = "Security"\n[params]\nn = { type = "int", default = 3, description = "How many" }\n'
                          'unit = { type = "text" }\n', RUN)
    (site / "sec").mkdir()
    toml = site / "sec" / "tool.toml"
    toml.write_text('[params]\nN = { type = "text", default = "x" }\nm = { type = "bool", default = true }\n')
    t = load_tools([pub, site], HOSTS)["sec"]
    assert t.error is None and list(t.params) == ["n", "unit", "m"]    # the public order, then the site's own
    n = t.params["n"]    # whole, never field by field; its name in any case
    assert (n.type, n.default, n.description) == ("text", "x", "")
    assert t.params["unit"].default is None and t.params["m"].default == "true"
    toml.write_text('params = "n"\n')
    assert load_tools([pub, site], HOSTS)["sec"].error == "[params] must be a table"


def test_a_params_name_in_any_case_is_one_param_through_every_folder(tmp_path):
    folders = [tmp_path / d for d in ("pub", "site", "local")]
    make_tool(folders[0], "sec", 'title = "S"\n[params]\nn = { type = "int", default = "three" }\n', RUN)
    for folder, name, value in ((folders[1], "N", 1), (folders[2], "n", 2)):
        (folder / "sec").mkdir(parents=True)
        (folder / "sec" / "tool.toml").write_text('[params]\n%s = { type = "int", default = %d }\n' % (name, value))
    t = load_tools(folders[:2], HOSTS)["sec"]    # the public param is replaced, so never read
    assert t.error is None and t.params["n"].default == "1"
    assert load_tools(folders, HOSTS)["sec"].params["n"].default == "2"    # the last folder wins


def test_site_only_tool_loads(tmp_path):
    pub, site = two_layers(tmp_path)
    make_tool(site, "mine", 'title = "Mine"\n', RUN)
    tools = load_tools([pub, site], HOSTS)
    assert sorted(tools) == ["mine", "sec"]
    assert tools["mine"].error is None and tools["mine"].layers == (site / "mine",)


def test_site_run_not_executable_breaks_the_tool(tmp_path):    # the winning run is the one checked
    pub, site = two_layers(tmp_path)
    (site / "sec").mkdir()
    (site / "sec" / "run").write_text("#!/bin/sh\n")
    assert load_tools([pub, site], HOSTS)["sec"].error == "run is not executable"
    (site / "sec" / "run").unlink()
    (site / "sec" / "run").mkdir()
    assert load_tools([pub, site], HOSTS)["sec"].error == "no run program"


def test_site_tool_toml_that_cannot_be_read_breaks_the_tool(tmp_path):
    pub, site = two_layers(tmp_path)
    (site / "sec" / "tool.toml").mkdir(parents=True)
    assert load_tools([pub, site], HOSTS)["sec"].error.startswith("tool.toml: ")
    (site / "sec" / "tool.toml").rmdir()
    (site / "sec" / "tool.toml").write_text("[[[")
    assert str(site / "sec" / "tool.toml") in load_tools([pub, site], HOSTS)["sec"].error


def test_overlay_file_last_folder_wins_and_none_when_absent(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    (a / "x").mkdir(parents=True)
    (a / "x" / "f.txt").write_text("a")
    (a / "only-a").write_text("a")
    (b / "x").mkdir(parents=True)
    (b / "x" / "f.txt").write_text("b")
    assert overlay_file([a, b], "x/f.txt") == b / "x" / "f.txt"
    assert overlay_file([a, b], "only-a") == a / "only-a"
    assert overlay_file([a, b, tmp_path / "none"], "x/f.txt") == b / "x" / "f.txt"
    assert overlay_file([a, b], "x/none.txt") is None
    (b / "only-a").mkdir()    # a broken site copy wins, so its reader fails instead of reading the public one
    assert overlay_file([a, b], "only-a") == b / "only-a"


def test_overlay_skips_pycache_and_dot_names(tmp_path):
    a = tmp_path / "a"
    for rel in ("run", ".git/config", "__pycache__/x.pyc", "sub/__pycache__/y.pyc", "sub/.hidden", "sub/ok"):
        (a / rel).parent.mkdir(parents=True, exist_ok=True)
        (a / rel).write_text("x")
    (a / "link").symlink_to("run")
    assert sorted(overlay_files([a])) == ["link", "run", "sub/ok"]
    with pytest.raises(FileNotFoundError, match=re.escape(str(tmp_path / "none"))):    # strict: never skipped
        overlay_files([tmp_path / "none", a])


def test_present_dirs_pins_the_folders_that_exist(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "f").write_text("x")
    assert present_dirs([tmp_path / "none", tmp_path / "a", tmp_path / "f"]) == (tmp_path / "a",)


def test_tool_without_host_runs_on_the_local_host(tmp_path):
    make_tool(tmp_path, "t", 'title = "T"\n', RUN)
    assert load_tools(tmp_path, HOSTS + ["base"], local="base")["t"].hosts == ["base"]


def test_tool_without_host_and_no_local_host_is_broken(tmp_path):
    make_tool(tmp_path, "t", 'title = "T"\n', RUN)
    make_tool(tmp_path, "u", 'title = "U"\nhost = "router"\n', RUN)
    tools = load_tools(tmp_path, HOSTS, local=None)
    assert tools["t"].error == NO_HOST == "no host given, and no host in hosts.toml is local = true"
    assert tools["u"].error is None


def test_overlay_summary_lists_overrides_and_added(tmp_path):
    pub, site = two_layers(tmp_path)
    (pub / "_lib").mkdir()
    (pub / "_lib" / "hktool.py").write_text("")
    (site / "_lib").mkdir()
    (site / "_lib" / "off-limits.txt").write_text("/srv/pool*\n")
    (site / "sec" / "expected").mkdir(parents=True)
    (site / "sec" / "expected" / "hub.txt").write_text("site\n")
    (site / "sec" / "expected" / "router.txt").write_text("site\n")
    (site / "sec" / "__pycache__").mkdir()
    (site / "sec" / "__pycache__" / "x.pyc").write_text("")
    make_tool(site, "mine", 'title = "Mine"\n', RUN)
    assert overlay_summary([pub, site]) == (
        ["sec/expected/hub.txt"],
        ["_lib/off-limits.txt", "mine/run", "mine/tool.toml", "sec/expected/router.txt"])
    assert overlay_summary([pub]) == ([], [])


PARAMS = '''title = "Power day"
[params]
day = { type = "date", default = "today" }
n = { type = "int", default = 5 }
mode = { type = "choice", choices = ["fast", "slow"], default = "fast", description = "How" }
who = { type = "host" }
flag = { type = "bool", default = false }
x = { type = "number", default = "1.5" }
'''


@pytest.fixture
def power_day(tmp_path):
    make_tool(tmp_path, "power-day", PARAMS, RUN)
    return load_tools(tmp_path, HOSTS)["power-day"]


def test_params_load(power_day):
    assert power_day.error is None
    assert power_day.params["mode"].choices == ["fast", "slow"] and power_day.params["mode"].description == "How"
    assert power_day.params["n"].default == "5" and power_day.params["who"].default is None


def test_resolve_args_date_defaults_and_errors(power_day):
    d = date(2026, 11, 1)
    base = {"who": "hub"}
    assert resolve_args(power_day, base, d) == {"day": "2026-11-01", "n": "5", "mode": "fast", "who": "hub",
                                                "flag": "false", "x": "1.5"}
    assert resolve_args(power_day, dict(base, DAY="yesterday"), d)["day"] == "2026-10-31"
    assert resolve_args(power_day, dict(base, day=" 2026-10-02 "), d)["day"] == "2026-10-02"
    assert resolve_args(power_day, dict(base, Day="TODAY"), d)["day"] == "2026-11-01"
    for bad in ("11/01", "2026-02-30"):    # a day that does not exist never reaches a tool
        with pytest.raises(ArgError, match="day: expected date"):
            resolve_args(power_day, dict(base, day=bad), d)
    with pytest.raises(ArgError, match="color"):
        resolve_args(power_day, dict(base, color="x"), d)


def test_resolve_args_types(power_day):
    d = date(2026, 11, 1)
    r = resolve_args(power_day, {"who": "hub", "n": "7", "mode": "SLOW", "flag": "Yes", "x": "2"}, d)
    assert (r["n"], r["mode"], r["flag"], r["x"]) == ("7", "slow", "true", "2")
    # one number has one text: an approved fix is known by its arguments' text
    assert [resolve_args(power_day, {"who": "hub", "n": n}, d)["n"] for n in ("+5", "005", "-5", "5")] == ["5", "5", "-5", "5"]
    for key, bad in (("n", "7.5"), ("mode", "medium"), ("flag", "maybe"), ("x", "abc"), ("x", "nan")):
        with pytest.raises(ArgError, match=key):
            resolve_args(power_day, {"who": "hub", key: bad}, d)


def test_missing_required_names_the_key(power_day):
    with pytest.raises(ArgError, match="who"):
        resolve_args(power_day, {}, date(2026, 11, 1))


def test_host_param_must_be_a_known_host(power_day):
    d = date(2026, 11, 1)
    assert resolve_args(power_day, {"who": "GPU1"}, d)["who"] == "gpu1"
    with pytest.raises(ArgError, match="who"):
        resolve_args(power_day, {"who": "nowhere"}, d)


def test_empty_value_means_use_the_default(power_day):
    d = date(2026, 11, 1)
    r = resolve_args(power_day, {"who": "hub", "day": "", "n": "  ", "mode": ""}, d)
    assert (r["day"], r["n"], r["mode"]) == ("2026-11-01", "5", "fast")
    with pytest.raises(ArgError, match="who"):
        resolve_args(power_day, {"who": ""}, d)


def test_host_param_offers_the_known_hosts_in_the_inventory(power_day):
    assert power_day.params["who"].choices == HOSTS
    assert inventory({"power-day": power_day})[0]["params"]["who"]["choices"] == HOSTS
    assert not hasattr(power_day, "host_names")


@pytest.mark.parametrize("value", ['"false"', '"No"', '"off"', "false", "0"])
def test_changes_false_spellings_are_false(tmp_path, value):
    make_tool(tmp_path, "t", 'title = "T"\ncard = true\nchanges = %s\n' % value, RUN)
    t = load_tools(tmp_path, HOSTS)["t"]
    assert (t.changes, t.every, t.error) == (False, 60, None)


def test_changes_true_spellings_and_garbage(tmp_path):
    make_tool(tmp_path, "yes", 'title = "T"\ncard = true\nchanges = "Yes"\n', RUN)
    make_tool(tmp_path, "junk", 'title = "T"\nchanges = "maybe"\n', RUN)
    tools = load_tools(tmp_path, HOSTS)
    assert tools["yes"].changes and tools["yes"].every is None
    assert "changes" in tools["junk"].error


def test_choices_may_be_one_string(tmp_path):
    make_tool(tmp_path, "t", 'title = "T"\n[params]\nm = { type = "choice", choices = "only" }\n', RUN)
    assert load_tools(tmp_path, HOSTS)["t"].params["m"].choices == ["only"]


def test_broken_tool_keeps_the_fields_it_parsed(tmp_path):
    folder = make_tool(tmp_path, "t", 'title = "Nice"\ncard = "per-host"\norder = 7\nhost = "all"\n', RUN)
    (folder / "run").chmod(0o644)
    t = load_tools(tmp_path, HOSTS)["t"]
    assert t.error and (t.title, t.card, t.order, t.hosts) == ("Nice", "per-host", 7, HOSTS)
    make_tool(tmp_path, "r", 'name = "other"\ntitle = "R"\ncard = true\n', RUN)
    r = load_tools(tmp_path, HOSTS)["r"]
    assert r.error and r.title == "R" and r.card == "one"


def test_bad_param_definition_is_a_tool_error(tmp_path):
    make_tool(tmp_path, "a", 'title = "x"\n[params]\np = { type = "wat" }\n', RUN)
    make_tool(tmp_path, "b", 'title = "x"\n[params]\np = { type = "choice" }\n', RUN)
    make_tool(tmp_path, "c", 'title = "x"\n[params]\np = { type = "date", default = "soon" }\n', RUN)
    tools = load_tools(tmp_path, HOSTS)
    assert all(tools[n].error for n in "abc")


def test_inventory_shape(tmp_path, power_day):
    make_tool(tmp_path, "a-first", 'title = "A"\n', RUN)
    tools = load_tools(tmp_path, HOSTS)
    inv = inventory(tools)
    assert [i["name"] for i in inv] == ["a-first", "power-day"]
    assert set(inv[0]) == {"name", "title", "description", "card", "order", "every", "timeout", "changes", "needs_confirm",
                           "page_only", "hosts", "user", "params", "error", "auto", "label", "layer", "off", "reads"}
    assert inv[1]["params"]["mode"] == {"type": "choice", "default": "fast", "choices": ["fast", "slow"], "description": "How"}


def test_inventory_says_which_tool_only_reads(tmp_path):    # the page draws a detail's button by it, and asks or not
    for name, more in (("journal", ""), ("answer", "needs_confirm = true\n"), ("restart", "changes = true\n")):
        make_tool(tmp_path, name, 'title = "T"\n' + more, RUN)
    make_tool(tmp_path, "broken", 'title = "x\n', RUN)
    assert {t["name"]: t["reads"] for t in inventory(load_tools(tmp_path, HOSTS))} == {
        "journal": True, "answer": False, "restart": False, "broken": False}


def test_inventory_says_each_host_for_a_host_title(tmp_path):    # M5
    make_tool(tmp_path, "host", 'title = "{host}"\ncard = "per-host"\nhost = "all"\n', RUN)
    make_tool(tmp_path, "disks", 'title = "Disks · {host}"\ncard = "per-host"\nhost = "all"\n', RUN)
    make_tool(tmp_path, "power", 'title = "Power"\ncard = true\n', RUN)
    titles = {i["name"]: i["title"] for i in inventory(load_tools(tmp_path, HOSTS))}
    assert titles == {"host": "host (each host)", "disks": "Disks (each host)", "power": "Power"}


def test_empty_default_is_no_default_except_for_text(tmp_path):
    make_tool(tmp_path, "t", 'title = "T"\n[params]\nn = { type = "int", default = "" }\ns = { type = "text", default = "" }\n'
                           'd = { type = "date", default = "" }\n', RUN)
    t = load_tools(tmp_path, HOSTS)["t"]
    assert t.error is None and t.params["n"].default is None and t.params["s"].default == ""
    with pytest.raises(ArgError, match=r"^n: required"):
        resolve_args(t, {"d": "today"}, date(2026, 11, 1))
    assert resolve_args(t, {"n": "3", "d": "today"}, date(2026, 11, 1))["s"] == ""


@pytest.mark.parametrize("value", ["local", "here", "HUB", " Local "])
def test_run_on_local_and_its_synonyms(tmp_path, value):
    make_tool(tmp_path, "t", 'every = "5m"\nhost = "all"\nrun_on = "%s"\n' % value, RUN)
    t = load_tools(tmp_path, HOSTS, local="hub")["t"]
    assert t.error is None and t.run_on == "local"


def test_run_on_must_be_local(tmp_path):
    make_tool(tmp_path, "t", 'every = "5m"\nhost = "all"\nrun_on = "gpu1"\n', RUN)
    make_tool(tmp_path, "u", 'every = "5m"\n', RUN)
    tools = load_tools(tmp_path, HOSTS, local="hub")
    assert "run_on" in tools["t"].error
    assert tools["u"].error is None and tools["u"].run_on == ""


RESTART = ('title = "Restart"\nchanges = true\nhost = "any"\nauto = "yes"\nlabel = "Restart {unit}"\n'
           '[params]\nunit = { type = "text" }\n')


def test_auto_and_label_are_read(tmp_path):
    make_tool(tmp_path, "r", RESTART, RUN)
    make_tool(tmp_path, "plain", 'title = "P"\n', RUN)
    tools = load_tools(tmp_path, HOSTS)
    assert (tools["r"].auto, tools["r"].label, tools["r"].error) == (True, "Restart {unit}", None)
    assert (tools["plain"].auto, tools["plain"].label) == (False, "")


def test_auto_without_changes_is_a_spec_error(tmp_path):
    make_tool(tmp_path, "t", 'title = "T"\nauto = true\n', RUN)
    make_tool(tmp_path, "junk", 'title = "T"\nchanges = true\nauto = "maybe"\n', RUN)
    tools = load_tools(tmp_path, HOSTS)
    assert tools["t"].error == "auto needs changes = true"
    assert "auto" in tools["junk"].error


PERSON = 'title = "Reboot"\nchanges = true\nperson_only = true\nlabel = "Reboot"\nhost = "any"\n'


def test_person_only_is_read_and_defaults_to_false(tmp_path):
    make_tool(tmp_path, "reboot", PERSON, RUN)
    make_tool(tmp_path, "plain", 'title = "P"\nchanges = true\n', RUN)
    tools = load_tools(tmp_path, HOSTS)
    assert (tools["reboot"].person_only, tools["reboot"].error) == (True, None)
    assert tools["plain"].person_only is False


def test_person_only_needs_changes_and_refuses_auto(tmp_path):
    make_tool(tmp_path, "ro", 'title = "T"\nperson_only = true\n', RUN)
    make_tool(tmp_path, "both", PERSON + "auto = true\n", RUN)
    make_tool(tmp_path, "junk", 'title = "T"\nchanges = true\nperson_only = "maybe"\n', RUN)
    tools = load_tools(tmp_path, HOSTS)
    assert tools["ro"].error == "person_only needs changes = true"
    assert tools["both"].error == "person_only can't have auto: the safe list would run it with no person"
    assert "person_only" in tools["junk"].error


HOLD = 'title = "Hold"\nchanges = true\nhost = "any"\n'
HOLD_PARAMS = '[params]\ncontainer = { type = "text" }\nreason = { type = "text" }\n'


def test_holds_container_names_a_param_in_any_case_and_defaults_to_none(tmp_path):
    make_tool(tmp_path, "hold", HOLD + 'holds_container = " Container "\n' + HOLD_PARAMS, RUN)
    make_tool(tmp_path, "plain", HOLD + HOLD_PARAMS, RUN)
    tools = load_tools(tmp_path, HOSTS)
    assert (tools["hold"].holds_container, tools["hold"].error) == ("container", None)
    assert tools["plain"].holds_container == ""


@pytest.mark.parametrize("toml, error", [
    (HOLD + 'holds_container = "name"\n' + HOLD_PARAMS, "holds_container must name one of the tool's params "
                                                         "(container, reason), not 'name'"),
    (HOLD + 'holds_container = true\n' + HOLD_PARAMS, "holds_container must name one of the tool's params"),
    (HOLD + 'holds_container = ""\n' + HOLD_PARAMS, "holds_container must name one of the tool's params"),
    ('title = "Hold"\nholds_container = "container"\n' + HOLD_PARAMS,
     "holds_container needs changes = true: a scheduled run never passes run_now's door"),
    (HOLD + 'auto = true\nholds_container = "container"\n' + HOLD_PARAMS,
     "holds_container can't have auto: the safe list would hold a container with nobody's word"),
])
def test_a_holds_container_that_cant_be_obeyed_is_a_broken_tool(tmp_path, toml, error):
    make_tool(tmp_path, "hold", toml, RUN)
    assert load_tools(tmp_path, HOSTS)["hold"].error.startswith(error)


def test_a_params_auto_defaults_to_true_and_a_bad_one_is_a_broken_tool(tmp_path):
    make_tool(tmp_path, "retry", 'title = "R"\nchanges = true\nauto = true\n[params]\nunit = { type = "text" }\n'
                                 'release = { type = "text", default = "", auto = "no" }\n', RUN)
    make_tool(tmp_path, "junk", 'title = "J"\n[params]\nx = { type = "text", auto = "maybe" }\n', RUN)
    tools = load_tools(tmp_path, HOSTS)
    assert tools["retry"].error is None
    assert (tools["retry"].params["unit"].auto, tools["retry"].params["release"].auto) == (True, False)
    assert tools["junk"].error == "param x: auto: expected true or false"


@pytest.mark.parametrize("args, one", [({"unit": "u.service", "release": "bot-core"}, True),
                                       ({"unit": "u.service", "RELEASE": "bot-core"}, True),
                                       ({" Release ": " bot-core "}, True),
                                       ({"release": 7}, True),
                                       ({"unit": "u.service", "release": ""}, False),
                                       ({"unit": "u.service", "release": "  "}, False),
                                       ({"release": None}, False),
                                       ({"unit": "u.service"}, False), ({}, False)])
def test_one_off_is_a_value_for_a_param_marked_auto_false_in_any_case(tmp_path, args, one):
    """What the safe list's offer and triage's fix check both read (a person's one-off: update-retry's `release`)."""
    from hkcore.toolspec import one_off
    make_tool(tmp_path, "retry", 'title = "R"\nchanges = true\nauto = true\n[params]\nunit = { type = "text" }\n'
                                 'release = { type = "text", default = "", auto = false }\n', RUN)
    tool = load_tools(tmp_path, HOSTS)["retry"]
    assert tool.error is None and one_off(tool, args) is one


def test_label_naming_an_unknown_param_is_a_spec_error(tmp_path):
    make_tool(tmp_path, "t", 'title = "T"\nchanges = true\nlabel = "Restart {x}"\n[params]\nunit = {}\n', RUN)
    make_tool(tmp_path, "pos", 'title = "T"\nlabel = "Restart {}"\n', RUN)
    make_tool(tmp_path, "fmt", 'title = "T"\nlabel = "Restart {unit!r}"\n[params]\nunit = {}\n', RUN)
    make_tool(tmp_path, "brace", 'title = "T"\nlabel = "Restart {unit"\n[params]\nunit = {}\n', RUN)
    make_tool(tmp_path, "ok", 'title = "T"\nlabel = "Set {{x}} to {Unit}"\n[params]\nunit = {}\n', RUN)
    tools = load_tools(tmp_path, HOSTS)
    assert tools["t"].error == "label names {x}, which is not a param"
    assert tools["pos"].error == "label names {}, which is not a param"
    assert tools["fmt"].error == "label names {unit!r}, which is not a param"
    assert tools["brace"].error.startswith("label: ")
    assert tools["ok"].error is None


def _restart_tool(tmp_path):
    make_tool(tmp_path, "r", RESTART + 'mode = { type = "text", default = "now" }\n', RUN)
    t = load_tools(tmp_path, HOSTS)["r"]
    assert t.error is None
    return t


def test_fix_label_fills_checked_args_and_cuts_long_values(tmp_path):
    t = _restart_tool(tmp_path)
    assert fix_label(t, "unit-restart", {"unit": "demo.service"}) == "Restart demo.service"
    long = fix_label(t, "unit-restart", {"unit": "a" * 100})
    assert long.endswith("\u2026") and len(long) <= len("Restart ") + 80
    assert fix_label(t, "unit-restart", {"unit": "  two\n words  "}) == "Restart two words"
    assert fix_label(t, "unit-restart", {}) == "Restart "
    t.label = "{{literal}} {unit} {mode}"
    assert fix_label(t, "unit-restart", {"unit": "{mode}"}) == "{literal} {mode} now"    # a value is never re-read


def test_fix_label_uncut_keeps_the_whole_argument_on_one_line(tmp_path):    # R28: a confirm shows the whole tree
    t = _restart_tool(tmp_path)
    tree = ("/srv/" + "d" * 150 + "\n/more").replace("\n", " \n ")
    assert fix_label(t, "unit-restart", {"unit": tree}, cut=False) == "Restart /srv/" + "d" * 150 + " /more"
    assert fix_label(t, "unit-restart", {"unit": tree}).endswith("\u2026")    # pushes and offers keep the cut


def test_a_confirm_names_each_given_argument_that_is_a_persons_word(tmp_path):
    """Two held containers' buttons differ only in `release`, which the label has no place for: their confirms were the
    same question."""
    t = _restart_tool(tmp_path)
    t.params["mode"] = dataclasses.replace(t.params["mode"], auto=False)
    args = {"unit": "a.service", "MODE": " later\nthan now "}
    assert fix_label(t, "unit-restart", args, cut=False) == "Restart a.service, mode later than now"
    assert fix_label(t, "unit-restart", {"unit": "a.service", "mode": "{unit}" + "d" * 150}, cut=False).endswith(
        ", mode {unit}" + "d" * 150)    # whole, and never read as a place
    assert fix_label(t, "unit-restart", args) == "Restart a.service"    # a push and an offer keep the tool's own words
    for blank in ({}, {"mode": " "}):    # not given: the tool's default runs, and nothing is overridden
        assert fix_label(t, "unit-restart", {"unit": "a.service", **blank}, cut=False) == "Restart a.service"
    t.label = "Restart {unit} {Mode}"    # the label names it already
    assert fix_label(t, "unit-restart", {"unit": "a.service", "mode": "later"}, cut=False) == "Restart a.service later"
    t.params["mode"] = dataclasses.replace(t.params["mode"], auto=True)
    t.label = "Restart {unit}"    # a setting of the fix, not a person's word: the tool's label leaves it out on purpose
    assert fix_label(t, "unit-restart", {"unit": "a.service", "mode": "later"}, cut=False) == "Restart a.service"


def test_fix_label_reads_a_blank_argument_as_not_given(tmp_path):
    t = _restart_tool(tmp_path)    # as resolve_args does: a blank field takes the param's default, else ""
    t.label = "[{unit}] [{mode}]"
    assert fix_label(t, "unit-restart", {"unit": "  ", "mode": " \t"}) == "[] [now]"
    assert fix_label(None, "unit-restart", {"unit": "demo", "mode": "  "}) == "Run: unit-restart demo"


def test_fix_label_without_template_is_the_run_form(tmp_path):
    assert fix_label(None, "unit-restart", {"unit": "demo"}) == "Run: unit-restart demo"
    t = _restart_tool(tmp_path)
    t.label = ""
    assert fix_label(t, "unit-restart", {"unit": "demo", "mode": ""}) == "Run: unit-restart demo"


def test_canonical_args_ignores_key_case_spacing_and_order():
    assert canonical_args({"Unit": " demo.service ", "b": 1}) == canonical_args({"b": "1", "unit": "demo.service"})
    assert canonical_args({"unit": "Demo"}) != canonical_args({"unit": "demo"})
    assert canonical_args({"u": "\u00e9"}) == '{"u":"\u00e9"}'


def test_unit_restart_is_auto_with_a_label():
    real = Path(__file__).resolve().parent.parent / "tools"
    t = load_tools(real, HOSTS)["unit-restart"]
    assert (t.error, t.changes, t.auto, t.label) == (None, True, True, "Restart {unit}")


def test_inventory_lists_auto_and_label(tmp_path):
    make_tool(tmp_path, "r", RESTART, RUN)
    make_tool(tmp_path, "plain", 'title = "P"\n', RUN)
    inv = {i["name"]: i for i in inventory(load_tools(tmp_path, HOSTS))}
    assert (inv["r"]["auto"], inv["r"]["label"]) == (True, "Restart {unit}")
    assert (inv["plain"]["auto"], inv["plain"]["label"]) == (False, "")


# -- the agent layer: the digest, the loader, the collision rule

CARD = 'title = "Mine"\ncard = true\nevery = "5m"\nhost = "hub"\n'


def test_digest_covers_tool_toml_modes_dot_names_and_symlinks(tmp_path):
    folder = make_tool(tmp_path, "mine", CARD, RUN)
    (folder / "sub").mkdir()
    (folder / "sub" / "data.txt").write_text("one\n")
    start = folder_digest(folder)
    assert start.startswith("sha256:") and len(start) == len("sha256:") + 64
    assert folder_digest(folder) == start
    copy = tmp_path / "copy"
    shutil.copytree(folder, copy, symlinks=True)
    assert folder_digest(copy) == start    # the same tree anywhere has the same value

    def changed_and_back(change, back):
        change()
        assert folder_digest(folder) != start
        back()
        assert folder_digest(folder) == start

    toml = folder / "tool.toml"
    changed_and_back(lambda: toml.write_text(CARD + "# a word\n"), lambda: toml.write_text(CARD))
    changed_and_back(lambda: (folder / "run").chmod(0o700), lambda: (folder / "run").chmod(0o755))
    data = folder / "sub" / "data.txt"
    changed_and_back(lambda: data.write_text("two\n"), lambda: data.write_text("one\n"))
    changed_and_back(lambda: data.rename(folder / "sub" / "data2.txt"),
                     lambda: (folder / "sub" / "data2.txt").rename(data))
    for added in (folder / ".hidden", folder / "sub" / ".hidden"):
        changed_and_back(lambda: added.write_text("x"), added.unlink)
    cache = folder / "__pycache__"
    changed_and_back(cache.mkdir, cache.rmdir)
    empty = folder / "empty"
    changed_and_back(empty.mkdir, empty.rmdir)
    link = folder / "link"
    changed_and_back(lambda: link.symlink_to("run"), link.unlink)
    link.symlink_to("run")
    one = folder_digest(folder)
    link.unlink()
    link.symlink_to("tool.toml")    # a symlink counts by its target, and is never followed
    assert folder_digest(folder) != one
    link.unlink()
    pipe = folder / "pipe"
    os.mkfifo(pipe)    # never opened: reading one would hang the run
    assert folder_digest(folder) != start
    pipe.unlink()
    assert folder_digest(folder) == start


def test_a_link_to_a_folder_is_a_link_in_the_digest_and_in_what_a_run_ships(tmp_path):
    """What it points to is no part of the tool, wherever it leads (back up the tree too)."""
    folder, other = make_tool(tmp_path / "tools", "mine", CARD, RUN), tmp_path / "other"
    other.mkdir()
    (folder / "data").symlink_to(other)
    (folder / "up").symlink_to(".")
    before = folder_digest(folder)
    (other / "later").write_text("x")
    assert folder_digest(folder) == before
    assert sorted(overlay_files([folder])) == ["data", "run", "tool.toml", "up"]
    with tarfile.open(fileobj=io.BytesIO(bundle(overlay_files([folder]), {}, [], "hub"))) as tar:
        assert tar.getmember("data").issym() and tar.getmember("up").issym()


def test_digest_tells_a_file_from_its_name_and_bytes_shifted(tmp_path):
    a = make_tool(tmp_path, "a", "x", "yz")
    b = make_tool(tmp_path, "b", "xy", "z")
    assert folder_digest(a) != folder_digest(b)


def test_digest_of_a_name_that_is_not_utf8(tmp_path):
    folder = make_tool(tmp_path, "mine", CARD, RUN)
    start = folder_digest(folder)
    with open(os.path.join(os.fsencode(folder), b"odd-\xff"), "w") as f:
        f.write("x")
    assert folder_digest(folder) != start


def test_agent_folder_missing_is_empty(tmp_path):
    assert load_agent_tools(tmp_path / "nothing", HOSTS, "hub", {}, ()) == {}
    (tmp_path / "file").write_text("x")
    assert load_agent_tools(tmp_path / "file", HOSTS, "hub", {}, ()) == {}    # a path that could not be made
    assert load_agent_tools(tmp_path / "file" / "under", HOSTS, "hub", {}, ()) == {}


def test_an_approved_tool_with_no_folder_comes_back_broken_never_gone(tmp_path):
    digests = {"mine": "sha256:abc"}
    (tmp_path / "agent").mkdir()
    for folder in (tmp_path / "nothing", tmp_path / "agent"):    # the whole folder gone, then an empty one
        tools = load_agent_tools(folder, HOSTS, "hub", digests, ())
        assert list(tools) == ["mine"] and tools["mine"].error == TAMPERED


def test_an_unlistable_agent_folder_is_logged_and_its_approved_tools_still_load(tmp_path, monkeypatch, capsys):
    folder = make_tool(tmp_path / "agent", "mine", CARD, RUN)
    digests = {"mine": folder_digest(folder)}

    def broken(path):
        raise OSError(errno.EIO, "Input/output error", str(path))
    monkeypatch.setattr(toolspec, "_subfolders", broken)
    tools = load_agent_tools(tmp_path / "agent", HOSTS, "hub", digests, ())    # no raise: the start goes on
    assert list(tools) == ["mine"] and tools["mine"].error is None    # its own folder reads fine
    assert "agent tools folder %s can't be read" % (tmp_path / "agent") in capsys.readouterr().err
    monkeypatch.undo()
    tools = load_agent_tools(tmp_path / "nothing", HOSTS, "hub", {}, ())
    assert tools == {} and capsys.readouterr().err == ""    # plainly missing is not worth a line


def test_an_underscore_folder_in_the_agent_layer_is_no_tool(tmp_path):
    make_tool(tmp_path / "agent", "_lib", CARD, RUN)
    assert load_agent_tools(tmp_path / "agent", HOSTS, "hub", {}, ()) == {}


def test_agent_tool_is_the_whole_folder_with_no_merge(tmp_path):
    folder = make_tool(tmp_path / "agent", "mine", CARD, RUN)
    (tmp_path / "agent" / "note.txt").write_text("a loose file is not a tool")
    make_tool(tmp_path / "agent", ".new-mine", CARD, RUN)
    tools = load_agent_tools(tmp_path / "agent", HOSTS, "hub", {"mine": folder_digest(folder)}, ())
    assert list(tools) == ["mine"]    # dot folders are an install in progress
    t = tools["mine"]
    assert t.layers == (folder,) and t.path == folder and t.layer == "agent" and t.off == ""
    assert t.error is None and t.card == "one" and t.every == 300.0
    alone = load_folder("mine", folder, HOSTS, "hub")
    assert alone.layer == "agent" and alone.layers == (folder,) and alone.error is None
    assert load_tools(tmp_path / "agent", HOSTS)["mine"].layer == "repo"


def test_unapproved_or_changed_agent_tool_is_broken(tmp_path):
    agent = tmp_path / "agent"
    good = make_tool(agent, "good", CARD, RUN)
    edited = make_tool(agent, "edited", CARD, RUN)
    digests = {"good": folder_digest(good), "edited": folder_digest(edited)}
    make_tool(agent, "new", CARD, RUN)    # no row
    (edited / "run").write_text(RUN + "echo more\n")
    tools = load_agent_tools(agent, HOSTS, "hub", digests, ())
    assert tools["good"].error is None
    assert tools["edited"].error == TAMPERED and tools["new"].error == UNAPPROVED    # never approved is not "changed"
    assert TAMPERED == "changed since you approved it" and "never approved" in UNAPPROVED
    # approved as it is, broken for another reason: that reason shows
    odd = make_tool(agent, "odd", 'title = "Odd"\nhost = "nowhere"\n', RUN)
    digests["odd"] = folder_digest(odd)
    assert "unknown host" in load_agent_tools(agent, HOSTS, "hub", digests, ())["odd"].error


def test_repo_tool_wins_over_an_agent_folder_of_the_same_name(tmp_path, capfd):
    repo = tmp_path / "repo"
    theirs = make_tool(repo, "same", 'title = "Repo"\nhost = "hub"\n', RUN)
    agent = tmp_path / "state" / "agent-tools"
    mine = make_tool(agent, "same", 'title = "Agent"\nhost = "hub"\n', RUN)
    only = make_tool(agent, "only", 'title = "Only"\nhost = "hub"\n', RUN)
    digests = {"same": folder_digest(mine), "only": folder_digest(only)}
    tools = load_all(Config(db=tmp_path / "state" / "h.sqlite", tools_dirs=(repo,)), HOSTS, "hub", digests)
    assert sorted(tools) == ["only", "same"]
    assert tools["same"].title == "Repo" and tools["same"].path == theirs and tools["same"].layer == "repo"
    assert tools["only"].layer == "agent"
    assert "same" in capfd.readouterr().err


def test_load_all_raises_for_a_repo_folder_that_is_gone(tmp_path):
    with pytest.raises(OSError):
        load_all(Config(db=tmp_path / "h.sqlite", tools_dirs=(tmp_path / "gone",)), HOSTS, "hub", {})


def test_inventory_has_a_layer(tmp_path):
    make_tool(tmp_path / "repo", "theirs", 'title = "T"\nhost = "hub"\n', RUN)
    make_tool(tmp_path / "agent-tools", "mine", 'title = "M"\nhost = "hub"\n', RUN)
    config = Config(db=tmp_path / "h.sqlite", tools_dirs=(tmp_path / "repo",))
    items = {i["name"]: i for i in inventory(load_all(config, HOSTS, "hub", {}))}
    assert items["theirs"]["layer"] == "repo" and items["mine"]["layer"] == "agent"


def test_new_keys_default_to_what_tools_do_today(tmp_path):
    make_tool(tmp_path, "plain", 'title = "Plain"\ncard = true\n', RUN)
    t = load_tools(tmp_path, HOSTS)["plain"]
    assert (t.triage, t.needs_confirm, t.error) == (True, False, None)
    assert inventory({"plain": t})[0]["needs_confirm"] is False
    assert t.look is True    # the daily look reads a tool's findings unless it says look = false


def test_look_false_is_read(tmp_path):
    make_tool(tmp_path, "quiet", 'title = "Q"\nlook = false\n', RUN)
    t = load_tools(tmp_path, HOSTS)["quiet"]
    assert (t.look, t.triage, t.error) == (False, True, None)


def test_look_false_holds_on_a_tool_a_later_key_breaks(tmp_path):
    """A broken tool keeps its open findings, so its look = false must hold too: it is read before any other key."""
    make_tool(tmp_path, "quiet", 'title = "Q"\nlook = false\norder = "2"\n', RUN)
    t = load_tools(tmp_path, HOSTS)["quiet"]
    assert t.look is False and "order" in t.error


def test_new_keys_are_read(tmp_path):
    make_tool(tmp_path, "asker", 'title = "A"\ntriage = false\nneeds_confirm = "Yes"\nruns_per_case = 30\n', RUN)
    t = load_tools(tmp_path, HOSTS)["asker"]
    assert (t.triage, t.needs_confirm, t.error) == (False, True, None)    # runs_per_case is read as nothing
    assert t.changes is False and inventory({"asker": t})[0]["needs_confirm"] is True


@pytest.mark.parametrize("extra", ["card = true", 'card = "per-host"', 'every = "1h"'])
def test_needs_confirm_with_a_card_or_every_is_a_broken_tool_that_says_why(tmp_path, extra):
    make_tool(tmp_path, "t", 'title = "T"\nneeds_confirm = true\n%s\n' % extra, RUN)
    t = load_tools(tmp_path, HOSTS)["t"]
    assert "needs_confirm" in t.error and "can't be scheduled" in t.error
    from hkcore.triage import belt
    assert belt({"t": t}) == []    # a broken tool is not on triage's belt, where a confirm can never be given


@pytest.mark.parametrize("line", ['needs_confirm = "maybe"', 'triage = 3', 'look = "maybe"', 'push_at_once = "maybe"'])
def test_a_bad_key_makes_a_broken_tool_naming_it(tmp_path, line):
    make_tool(tmp_path, "t", 'title = "T"\n%s\n' % line, RUN)
    assert line.split(" ")[0] in load_tools(tmp_path, HOSTS)["t"].error

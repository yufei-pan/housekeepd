from datetime import time
import os
from pathlib import Path

import pytest

from hk_testlib import HOSTS_TOML
import hkcore.config as config_mod
from hkcore.config import Config, ScoutConfig, find_host, load_config, load_hosts


def test_hosts_file_in_repo_has_the_seven_hosts_in_order():
    hosts = load_hosts(HOSTS_TOML)
    assert [h.name for h in hosts] == ["hub", "router", "vm1", "gpu1", "web1", "vps", "kvm"]
    by = {h.name: h for h in hosts}
    assert by["hub"].local and not by["router"].local
    assert by["router"].address == "router" and by["kvm"].address == "100.64.0.7"
    assert by["vm1"].may_be_off and by["gpu1"].may_be_off and not by["vps"].may_be_off
    assert by["kvm"].ssh_options == ["-o", "HostKeyAlias=kvm", "-o", "StrictHostKeyChecking=yes"]
    assert by["vm1"].aliases == ["192.0.2.74"] and by["vps"].aliases == []


def test_default_hosts_file_is_beside_the_config():
    c = load_config(None)
    assert c.hosts_file == Path("/etc/housekeepd/hosts.toml")    # beside /etc/housekeepd/housekeepd.toml


def test_config_keeps_the_path_it_was_loaded_from(tmp_path):
    f = tmp_path / "hk.toml"
    f.write_text("")
    assert load_config(f).path == str(f) and load_config(None).path is None
    assert load_config(f) == load_config(None)    # where it came from isn't a setting


def test_find_host_strips_user_and_matches_alias():
    hosts = load_hosts(HOSTS_TOML)
    assert find_host(hosts, "ops@192.0.2.74").name == "vm1" and find_host(hosts, "OPS@GPU1").name == "gpu1"
    assert find_host(hosts, "100.64.0.7").name == "kvm"
    assert find_host(hosts, "nowhere") is None and find_host(hosts, "") is None


def test_missing_config_gives_defaults(tmp_path):
    c = load_config(tmp_path / "none.toml")
    assert c.socket == Path("/run/housekeepd/web.sock") and c.ntfy_url == "" and c.digest_at == time(8, 0) and c.events_listen == ("127.0.0.1", 8446)
    assert c.cli_token == Path("/run/housekeepd/cli.token") and c.db == Path("/var/lib/housekeepd/history.sqlite")
    assert c.out_dir == Path("/var/lib/housekeepd/out")
    assert c.tools_dirs == (Path("/usr/local/lib/housekeepd/tools"),)
    assert c.lib_dirs == (Path("/usr/local/lib/housekeepd/tools/_lib"),)
    assert c.hosts_file == Path("/etc/housekeepd/hosts.toml") and c.web_dir == Path("/usr/local/lib/housekeepd/web")
    assert c.user_login == "" and c.page_url == "" and c.zellij_url == "" and c.tokens == {}
    assert c == load_config(None)


def test_timezone_default_follows_tz_env(tmp_path, monkeypatch):
    monkeypatch.setenv("TZ", "Europe/Berlin")
    assert load_config(tmp_path / "none.toml").timezone == "Europe/Berlin"
    monkeypatch.delenv("TZ")
    assert load_config(tmp_path / "none.toml").timezone  # from /etc/localtime or UTC


def test_config_file_values(tmp_path):
    f = tmp_path / "hk.toml"
    f.write_text('''user_login = "me@example.com"
page_url = "https://x/"
zellij_url = "https://z/"
ntfy_url = "http://127.0.0.1:1/t"
digest_at = "07:30"
timezone = "Asia/Tokyo"
events_listen = "0.0.0.0:9000"
[tokens]
vps-firewatcher = "abc"
[paths]
socket = "/tmp/s.sock"
cli_token = "/tmp/t"
db = "/tmp/h.sqlite"
out = "/tmp/out"
tools = "/tmp/tools"
hosts = "/tmp/hosts.toml"
web = "/tmp/web"
wall = "/tmp/wall"
''')
    c = load_config(f)
    assert (c.user_login, c.page_url, c.zellij_url, c.ntfy_url) == ("me@example.com", "https://x/", "https://z/", "http://127.0.0.1:1/t")
    assert c.digest_at == time(7, 30) and c.timezone == "Asia/Tokyo" and c.events_listen == ("0.0.0.0", 9000)
    assert c.tokens == {"vps-firewatcher": "abc"}
    assert (c.socket, c.cli_token, c.db, c.out_dir) == (Path("/tmp/s.sock"), Path("/tmp/t"), Path("/tmp/h.sqlite"), Path("/tmp/out"))
    assert (c.tools_dirs, c.lib_dirs, c.hosts_file, c.web_dir) == ((Path("/tmp/tools"),), (Path("/tmp/tools/_lib"),), Path("/tmp/hosts.toml"), Path("/tmp/web"))
    assert c.wall_dir == Path("/tmp/wall") and load_config(None).wall_dir is None


def test_page_url_takes_a_list_whose_first_address_is_the_one_everything_links_to(tmp_path):
    def urls(value):
        c = load_config(write(tmp_path, "hk.toml", "page_url = %s\n" % value))
        return c.page_url, c.page_also
    assert urls('"https://hub.example.ts.net:8443/"') == ("https://hub.example.ts.net:8443/", ())
    assert urls('["https://hk.example.ts.net/", " https://hub.example.ts.net:8443/ ", ""]') == (
        "https://hk.example.ts.net/", ("https://hub.example.ts.net:8443/",))
    assert urls('"\\thttps://hk.example.ts.net/, https://hub.example.ts.net:8443/ ,"') == (    # as page_devices takes it
        "https://hk.example.ts.net/", ("https://hub.example.ts.net:8443/",))
    assert urls("[]") == ("", ()) == urls('""')
    for bad in ('["https://x/", ["https://y/"]]', '{a = "https://x/"}'):
        with pytest.raises(ValueError, match=r"hk\.toml: page_url"):
            urls(bad)


def test_links_are_buttons_in_the_files_order_and_a_bad_one_never_stops_the_daemon(tmp_path, capsys):
    def links(text):
        return load_config(write(tmp_path, "hk.toml", text)).links
    assert links('links = { Screen = "https://screen.example.ts.net/", "Films at home" = " HTTP://films.example/a?b=c#d ", '
                 'Atlas = "https://atlas.example/", Wall = "/wall/" }\nzellij_url = "https://z/"\n') == (
        ("Screen", "https://screen.example.ts.net/"), ("Films at home", "HTTP://films.example/a?b=c#d"),
        ("Atlas", "https://atlas.example/"), ("Wall", "/wall/"))    # a path of the page itself
    assert capsys.readouterr().err == "" and load_config(None).links == ()
    bad = ['"javascript:alert(1)"', '"screen.example.ts.net"', '"wall/"', '"//evil.example/"', '"/\\\\evil.example/"',
           '"https:///x"', '"https://a b/"', '"https://a/\\"x"', '""', "5", '["https://a/"]',
           '{url = "https://a/"}']    # what safeHref in web/md.js refuses, and what is no text
    assert links("[links]\n" + "".join("b%d = %s\n" % x for x in enumerate(bad)) + '" " = "https://a/"\nGood = "https://a/"\n') == (
        ("Good", "https://a/"),)
    said = capsys.readouterr().err.splitlines()
    assert len(said) == len(bad) + 1 and "hk.toml: links.b0: " in said[0] and "gets no button" in said[0]
    assert not any("alert" in line or "a b" in line for line in said)    # a key typed under the wrong table can be a secret
    assert links('links = "https://a/"\n') == () and "links: expected a table" in capsys.readouterr().err


def test_paths_tools_takes_a_list_or_one_string(tmp_path):
    c = load_config(write(tmp_path, "hk.toml", '[paths]\ntools = ["/a", "/b"]\n'))
    assert c.tools_dirs == (Path("/a"), Path("/b")) and c.lib_dirs == (Path("/a/_lib"), Path("/b/_lib"))
    c = load_config(write(tmp_path, "hk.toml", '[paths]\ntools = "/a"\n'))
    assert c.tools_dirs == (Path("/a"),) and c.lib_dirs == (Path("/a/_lib"),)


@pytest.mark.parametrize("value", ["[]", '["/a", ""]', '["/a", true]', "{}"])
def test_paths_tools_empty_list_is_an_error(tmp_path, value):
    with pytest.raises(ValueError, match="paths.tools"):
        load_config(write(tmp_path, "hk.toml", "[paths]\ntools = %s\n" % value))


def test_two_paths_keys_naming_one_file_are_refused_naming_both_and_the_path(tmp_path):
    # R27: a start writes the token over paths.cli_token, so the store named there became a token. Judged by real path
    db = tmp_path / "db" / "h.sqlite"
    (tmp_path / "db").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "db")
    real = os.path.realpath(db)
    for body, keys in (('db = "%s"\ncli_token = "%s"\n' % (db, db), "paths.cli_token and paths.db"),
                       ('db = "%s"\nsocket = "%s/link/../db/h.sqlite"\n' % (db, tmp_path), "paths.socket and paths.db"),
                       ('db = "%s"\nhosts = "%s/link/h.sqlite"\n' % (db, tmp_path), "paths.db and paths.hosts")):
        f = write(tmp_path, "hk.toml", "[paths]\n" + body)
        with pytest.raises(ValueError) as e:
            load_config(f)
        assert str(e.value) == "%s: %s name the same file %s: give each a file of its own" % (f, keys, real), body
    f = write(tmp_path, "hk.toml", '[paths]\ncli_token = "%s"\n' % (tmp_path / "hk.toml"))
    with pytest.raises(ValueError, match="paths.cli_token and the config file name the same file"):
        load_config(f)
    # a folder key naming the db's folder is no clash: the daemon removes from a folder only what it made there (clean_out
    # takes only digit-named run folders). It is not the default layout: the default out is /var/lib/housekeepd/out, beside
    # /var/lib/housekeepd/history.sqlite
    f = write(tmp_path, "hk.toml", '[paths]\ndb = "%s"\nout = "%s"\nagent_tools = "%s"\n' % (db, db.parent, db.parent))
    assert load_config(f).db == db
    assert load_config(None) == load_config(tmp_path / "none.toml")    # the defaults still load


def test_the_token_files_temp_name_is_a_file_of_its_own_too(tmp_path):
    # a start unlinks <cli_token>.new before it writes the token there (write_token), so a store named that is gone
    (tmp_path / "d").mkdir()
    real = os.path.realpath(tmp_path / "d" / "h.new")
    for key in ("db", "socket", "hosts"):
        f = write(tmp_path, "hk.toml", '[paths]\ncli_token = "%s"\n%s = "%s"\n' % (tmp_path / "d" / "h", key,
                                                                               tmp_path / "d" / "h.new"))
        with pytest.raises(ValueError) as e:
            load_config(f)
        assert str(e.value) == ("%s: paths.%s and paths.cli_token's temp file name the same file %s: give each a file "
                                "of its own" % (f, key, real)), key
    f = write(tmp_path, "hk.toml", '[paths]\ncli_token = "%s"\n' % (tmp_path / "hk"))
    assert load_config(f).cli_token == tmp_path / "hk"    # hk.new is no file of the config's
    f = write(tmp_path, "hk.new", '[paths]\ncli_token = "%s"\n' % (tmp_path / "hk"))    # but here the config is hk.new
    with pytest.raises(ValueError, match="the config file and paths.cli_token's temp file name the same file"):
        load_config(f)


def test_default_tools_dirs_is_the_public_folder_only():
    assert config_mod.Config().tools_dirs == (Path("/usr/local/lib/housekeepd/tools"),)


def test_events_listen_empty_turns_it_off(tmp_path):
    f = tmp_path / "hk.toml"
    f.write_text('events_listen = ""\n')
    assert load_config(f).events_listen is None


def write(tmp_path, name, text):
    f = tmp_path / name
    f.write_text(text)
    return f


def test_hosts_booleans_and_lists_are_tolerant(tmp_path):
    f = write(tmp_path, "hosts.toml", '[a]\nlocal = "false"\nmay_be_off = "Yes"\naliases = "203.0.113.4"\n'
                                       'ssh_options = "-o Foo=bar"\n[b]\nlocal = "true"\n')
    a, b = load_hosts(f)
    assert (a.local, a.may_be_off, a.aliases, a.ssh_options) == (False, True, ["203.0.113.4"], ["-o", "Foo=bar"])
    assert b.local is True


def test_hosts_off_limits_is_a_list_of_globs_and_defaults_to_none(tmp_path):
    f = write(tmp_path, "hosts.toml", '[a]\noff_limits = ["/srv/pool*", "/srv/parity"]\n[b]\n[c]\noff_limits = "/srv/x"\n')
    a, b, c = load_hosts(f)
    assert (a.off_limits, b.off_limits, c.off_limits) == (["/srv/pool*", "/srv/parity"], [], ["/srv/x"])
    with pytest.raises(ValueError, match=r"\[a\] off_limits"):
        load_hosts(write(tmp_path, "h.toml", "[a]\noff_limits = 5\n"))


def test_hosts_off_limits_key_spellings_and_comma_strings_never_drop_the_list(tmp_path):
    """A misspelt key or one string of several globs must not fail open."""
    f = write(tmp_path, "hosts.toml", '[a]\noff-limits = ["/srv/pool*"]\n[b]\nOff_Limits = "/srv/pool*, /srv/parity"\n'
                                       '[c]\noffLimits = " /srv/x ,, "\n"off limits" = ["/srv/y"]\n')
    a, b, c = load_hosts(f)
    assert a.off_limits == ["/srv/pool*"] and b.off_limits == ["/srv/pool*", "/srv/parity"]
    assert c.off_limits == ["/srv/x", "/srv/y"]
    d = write(tmp_path, "d.toml", '[a]\noff_limit = ["/srv/x", "/srv/y", "/srv/x"]\n[b]\noff_limits = "/srv/z, /srv/z"\n')
    a, b = load_hosts(d)
    assert a.off_limits == ["/srv/x", "/srv/y"] and b.off_limits == ["/srv/z"]    # singular key; each glob once
    for top in ('off_limits = ["/srv/x"]\n[a]\n', 'Off-Limit = "/srv/x"\n[a]\n'):
        with pytest.raises(ValueError, match=r"top\.toml: .*off_limits belongs under a \[host\] table"):
            load_hosts(write(tmp_path, "top.toml", top))
    for bad in ('"off-limits" = 5', 'OFFLIMITS = true', 'off_limits = ["/a", 3]', 'off_limits = {a = "/b"}'):
        with pytest.raises(ValueError, match=r"h\.toml: \[a\] .*(?i:off.?limits)"):
            load_hosts(write(tmp_path, "h.toml", "[a]\n%s\n" % bad))


def test_a_hosts_color_is_one_of_a_few_and_another_word_never_stops_the_daemon(tmp_path, capsys):
    from hkcore.config import HUES
    f = write(tmp_path, "hosts.toml", '[a]\ncolor = " Blue "\n[b]\n[c]\ncolor = "red"\n[d]\ncolor = 5\n[e]\nColour = "pink"\n')
    assert [h.color for h in load_hosts(f)] == ["blue", "", "", "", "pink"]    # red, amber and green say how something is
    said = capsys.readouterr().err.splitlines()
    assert len(said) == 2 and "[c] color: 'red' is none of blue, violet," in said[0] and "[d] color: 5" in said[1]
    assert not {"red", "amber", "green", "yellow", "grey"} & set(HUES)


def test_bad_hosts_value_names_file_and_key(tmp_path):
    f = write(tmp_path, "hosts.toml", '[a]\nlocal = "maybe"\n')
    with pytest.raises(ValueError, match=r"hosts\.toml.*\[a\].*local"):
        load_hosts(f)
    g = write(tmp_path, "h2.toml", '[a]\naliases = 5\n')
    with pytest.raises(ValueError, match=r"h2\.toml.*\[a\].*aliases"):
        load_hosts(g)
    h = write(tmp_path, "h3.toml", "[a\n")
    with pytest.raises(ValueError, match="h3.toml"):
        load_hosts(h)


@pytest.mark.parametrize("line", ['digest_at = "8am"', 'digest_at = "25:00"', 'digest_at = 8.5', 'events_listen = "h:abc"',
                                  'events_listen = "nocolon"', 'events_listen = "h:99999"', "[paths]\ndb = 5"])
def test_bad_config_names_file_and_key(tmp_path, line):
    f = write(tmp_path, "hk.toml", line + "\n")
    key = line.split("=")[0].strip("[] \n").split("\n")[-1] if not line.startswith("[") else "db"
    with pytest.raises(ValueError, match=r"hk\.toml.*" + key):
        load_config(f)


def test_tolerant_config_forms(tmp_path):
    f = write(tmp_path, "hk.toml", 'digest_at = "8"\nevents_listen = false\n')
    c = load_config(f)
    assert c.digest_at == time(8, 0) and c.events_listen is None
    g = write(tmp_path, "hk2.toml", 'digest_at = 08:30:00\nevents_listen = "off"\n')
    assert (load_config(g).digest_at, load_config(g).events_listen) == (time(8, 30), None)
    h = write(tmp_path, "hk3.toml", 'digest_at = "7:05"\nevents_listen = ":9100"\n')
    assert (load_config(h).digest_at, load_config(h).events_listen) == (time(7, 5), ("127.0.0.1", 9100))


def test_tz_that_is_a_path_falls_through_to_localtime(tmp_path, monkeypatch):
    link = tmp_path / "localtime"
    link.symlink_to("/usr/share/zoneinfo/Asia/Tokyo")
    monkeypatch.setattr(config_mod, "LOCALTIME", str(link))
    monkeypatch.setenv("TZ", ":/etc/localtime")
    assert load_config(tmp_path / "none.toml").timezone == "Asia/Tokyo"
    monkeypatch.setenv("TZ", "/usr/share/zoneinfo/Europe/Berlin")
    assert load_config(tmp_path / "none.toml").timezone == "Europe/Berlin"
    monkeypatch.setenv("TZ", "")
    assert load_config(tmp_path / "none.toml").timezone == "Asia/Tokyo"
    monkeypatch.delenv("TZ")
    monkeypatch.setattr(config_mod, "LOCALTIME", str(tmp_path / "missing"))
    assert load_config(tmp_path / "none.toml").timezone == "UTC"


def test_empty_timezone_means_the_system_one(tmp_path, monkeypatch):
    monkeypatch.setenv("TZ", "Europe/Berlin")
    for value in ('""', '"   "'):
        f = write(tmp_path, "hk.toml", "timezone = %s\n" % value)
        assert load_config(f).timezone == "Europe/Berlin"


def test_unknown_timezone_is_named(tmp_path):
    f = write(tmp_path, "hk.toml", 'timezone = "Amercia/VPS"\n')
    with pytest.raises(ValueError, match=r"hk\.toml: timezone: expected a time zone name"):
        load_config(f)
    g = write(tmp_path, "hk2.toml", 'timezone = "America/Los_Angeles"\n')
    assert load_config(g).timezone == "America/Los_Angeles"


def test_integer_digest_and_numeric_string_port(tmp_path):
    f = write(tmp_path, "hk.toml", 'digest_at = 8\nevents_listen = "9000"\n')
    c = load_config(f)
    assert c.digest_at == time(8, 0) and c.events_listen == ("127.0.0.1", 9000)
    g = write(tmp_path, "hk2.toml", 'digest_at = 25\n')
    with pytest.raises(ValueError, match="digest_at"):
        load_config(g)


def test_events_listen_integers_read_like_the_strings(tmp_path):
    for value, expected in (("0", None), ('"0"', None), ("1", ("127.0.0.1", 8446)), ('"1"', ("127.0.0.1", 8446)),
                            ("9000", ("127.0.0.1", 9000)), ('"h:9001"', ("h", 9001))):
        f = write(tmp_path, "hk.toml", "events_listen = %s\n" % value)
        assert load_config(f).events_listen == expected, value
    for bad in ('":0"', '"h:0"', "70000", '"h:65536"'):
        with pytest.raises(ValueError, match="events_listen"):
            load_config(write(tmp_path, "hk.toml", "events_listen = %s\n" % bad))


def test_timezone_is_matched_case_insensitively(tmp_path):
    f = write(tmp_path, "hk.toml", 'timezone = "europe/berlin"\n')
    assert load_config(f).timezone == "Europe/Berlin"
    with pytest.raises(ValueError, match="timezone: expected a time zone name"):
        load_config(write(tmp_path, "hk2.toml", 'timezone = "europe/nowhere"\n'))


@pytest.mark.parametrize("key", ["page_devices", "page_viewers"])
def test_page_devices_are_tolerant_and_normalized(tmp_path, key):
    for value, want in (('"100.64.0.9"', ("100.64.0.9",)),
                        ('" 100.64.0.9 , FD7A:115C:A1E0:0:0:0:0:9 100.64.0.10"', ("100.64.0.9", "fd7a:115c:a1e0::9",
                                                                                   "100.64.0.10")),
                        ('["100.64.0.9", " [fd7a:115c:a1e0::9] ", "::ffff:100.64.0.9"]', ("100.64.0.9", "fd7a:115c:a1e0::9")),
                        ('[]', ()), ('""', ())):
        c = load_config(write(tmp_path, "hk.toml", "%s = %s\n" % (key, value)))
        assert {"page_devices": c.page_devices, "page_viewers": c.page_viewers} == {"page_devices": (), "page_viewers": (), key: want}, value
    assert load_config(None).page_devices == load_config(None).page_viewers == ()


@pytest.mark.parametrize("value", ['"phone"', '["100.64.0.9", "100.64.0.999"]', "5", "[true]", "{a = 1}"])
def test_bad_page_devices_name_file_and_key(tmp_path, value):
    for key in ("page_devices", "page_viewers"):
        f = write(tmp_path, "hk.toml", "%s = %s\n" % (key, value))
        with pytest.raises(ValueError, match=r"hk\.toml: %s: " % key):
            load_config(f)


def test_a_system_zone_that_cannot_be_loaded_is_utc_said_once(tmp_path, monkeypatch, capsys):
    import datetime
    from hkcore.engine import Engine
    from hkcore.notify import Notifier
    from hkcore.store import Store

    config_mod.resolve_zone.cache_clear()
    monkeypatch.setenv("TZ", "UTC0")    # a POSIX TZ rule, not a zone name
    c = load_config(tmp_path / "none.toml")
    assert c.timezone == "UTC0" and c.zone is datetime.timezone.utc
    store = Store(tmp_path / "h.sqlite")
    try:
        assert Notifier(store, c).zone is datetime.timezone.utc    # it raised before, stopping the daemon at start
        engine = Engine(store, c, [], {})
        assert engine.zone is datetime.timezone.utc
        engine.close()
    finally:
        store.close()
    assert capsys.readouterr().err.count("time zone 'UTC0' cannot be loaded") == 1
    assert load_config(tmp_path / "none.toml").zone is datetime.timezone.utc
    monkeypatch.setenv("TZ", "Asia/Tokyo")
    assert str(load_config(tmp_path / "none.toml").zone) == "Asia/Tokyo"


def test_triage_keys_strip(tmp_path):
    f = tmp_path / "hk.toml"
    f.write_text('triage_url = " http://h:1/v1 "\ntriage_key = "k-123456\\n"\ntriage_model = "m"\n'
                 'triage_name = " owl "\n')
    c = load_config(f)
    assert (c.triage_url, c.triage_key, c.triage_model) == ("http://h:1/v1", "k-123456", "m")    # a newline is fatal
    assert c.triage_name == "owl" and c.triage_on


def test_a_key_or_token_holding_a_line_feed_is_refused_naming_the_key_not_the_value(tmp_path):
    """web._LineDoor sends at line feeds, so no known value may hold one (N37); a triage key or event token across
    lines (a TOML multi-line string) is refused at load (N49), with the key named and the value never shown."""
    for body, name in (('triage_key = """k-first-line\nk-second-line"""\n', "triage_key"),
                       ('gufo_key = "k-first-line\\nk-second-line"\n', "gufo_key"),
                       ('[tokens]\nphone = """t-first-line\nt-second-line"""\n', "tokens.phone")):
        with pytest.raises(ValueError) as e:
            load_config(write(tmp_path, "hk.toml", body))
        assert name + ": holds a line feed" in str(e.value) and "first-line" not in str(e.value), body
    c = load_config(write(tmp_path, "hk.toml", 'triage_key = "k-1\\r"\n[tokens]\nphone = "t-1234"\n'))
    assert (c.triage_key, c.tokens) == ("k-1", {"phone": "t-1234"})    # a trailing CR is still stripped


@pytest.mark.parametrize("body", ['triage_extra = { cache_persist = false, options = { n = 2 } }\n',
                                  '[triage_extra]\ncache_persist = false\noptions.n = 2\n'])
def test_triage_extra_is_a_table_of_the_servers_own_fields(tmp_path, body):
    assert load_config(write(tmp_path, "hk.toml", body)).triage_extra == {"cache_persist": False, "options": {"n": 2}}
    assert load_config(None).triage_extra == {}


@pytest.mark.parametrize("value", ['"cache_persist=false"', "true", "[1]", "{ day = 2026-01-01 }", "{ n = nan }"])
def test_triage_extra_that_no_request_could_carry_stops_the_start(tmp_path, value):
    """Found at the first case, it would fail every triage."""
    with pytest.raises(ValueError, match="hk.toml: triage_extra: expected "):
        load_config(write(tmp_path, "hk.toml", "triage_extra = %s\n" % value))


def test_gufo_aliases_turn_triage_on(tmp_path):
    c = load_config(write(tmp_path, "hk.toml", 'gufo_url = "http://m:1/v1"\ngufo_key = "k"\ngufo_model = "x"\n'))
    assert (c.triage_url, c.triage_key, c.triage_model, c.triage_on) == ("http://m:1/v1", "k", "x", True)
    assert "k" in c.secrets()


def test_triage_key_wins_over_its_alias(tmp_path):
    c = load_config(write(tmp_path, "hk.toml", 'triage_key = "new"\ngufo_key = "old"\ngufo_url = "http://a/v1"\n'
                                    'triage_url = "http://b/v1"\ntriage_model = ""\ngufo_model = "m"\n'))
    assert (c.triage_url, c.triage_key) == ("http://b/v1", "new")
    assert c.triage_model == "m"    # an empty triage_* key never hides a set alias
    assert c.secrets() == ("new",)


def test_triage_off_without_url_or_key(tmp_path):
    c = load_config(None)
    assert c.triage_url == "" and not c.triage_on and c.triage_name == "the model"
    assert not load_config(write(tmp_path, "hk.toml", 'gufo_key = "k"\n')).triage_on
    assert not load_config(write(tmp_path, "hk.toml", 'triage_url = "http://m/v1"\n')).triage_on
    assert load_config(write(tmp_path, "hk.toml", 'triage_name = ""\n')).triage_name == "the model"


def test_secrets_are_the_key_the_topic_and_the_tokens():
    from hkcore.config import Config
    c = Config(triage_key="gk-1234567", ntfy_url="https://ntfy.sh/firewatcher-abc123", tokens={"a": "t-1", "b": "t-2"})
    assert c.secrets() == ("gk-1234567", "t-1", "t-2")    # not the topic: the push's reader has it
    assert Config().secrets() == ()


@pytest.mark.parametrize("value, want", [("http", "http"), (" HTTP ", "http"), ("post", "http"), ("view", "view"),
                                         ("Open", "view")])
def test_fix_buttons_default_and_tolerant(tmp_path, value, want):
    assert load_config(tmp_path / "none.toml").fix_buttons == "http"
    f = tmp_path / "hk.toml"
    f.write_text('fix_buttons = "%s"\n' % value)
    assert load_config(f).fix_buttons == want


def test_bad_fix_buttons_names_file_and_key(tmp_path):
    f = tmp_path / "hk.toml"
    f.write_text('fix_buttons = "sms"\n')
    with pytest.raises(ValueError, match=r"hk.toml: fix_buttons: expected \"http\" or \"view\""):
        load_config(f)


def test_look_at_defaults_to_0730_and_takes_the_digest_spellings(tmp_path):
    assert load_config(None).look_at == time(7, 30)
    assert load_config(write(tmp_path, "hk.toml", 'look_at = "6:45"\n')).look_at == time(6, 45)
    with pytest.raises(ValueError, match="look_at"):
        load_config(write(tmp_path, "bad.toml", 'look_at = "7.30am"\n'))


def write_config(tmp_path, text):
    path = tmp_path / "housekeepd.toml"
    path.write_text(text)
    return path


def test_agent_defaults_mean_off():
    a = config_mod.Config().agent
    assert (a.command, a.cwd, a.path, a.turn_mode, a.max_running, a.notes, a.settings) == ("", "", (), "default", None, "", "")


def test_agent_keys_are_read_tolerantly(tmp_path):
    c = load_config(write_config(tmp_path, '[agent]\ncommand = " /opt/claude "\ncwd = "/srv/a"\nturn_mode = "AUTO"\n'
                                           'path = "/a:/b"\nmax_running = 5\nnotes = "/n.md"\nsettings = "/s.json"\n'))
    a = c.agent
    assert (a.command, a.cwd, a.turn_mode, a.path, a.max_running, a.notes, a.settings) == (
        "/opt/claude", "/srv/a", "auto", ("/a", "/b"), 5, "/n.md", "/s.json")
    for word, want in (("manual", "default"), ("MANUAL", "default"), ("acceptedits", "acceptEdits"),
                       ("accept-edits", "acceptEdits"), (" dontask ", "dontAsk"), ("Plan", "plan"),
                       ("bypasspermissions", "bypassPermissions"), ("default", "default")):
        assert load_config(write_config(tmp_path, '[agent]\nturn_mode = "%s"\n' % word)).agent.turn_mode == want, word
    for value, want in (('["/a", "/b:/c"]', ("/a", "/b", "/c")), ('" /a : :/b "', ("/a", "/b")), ('""', ()), ("[]", ())):
        assert load_config(write_config(tmp_path, "[agent]\npath = %s\n" % value)).agent.path == want, value
    assert load_config(write_config(tmp_path, '[agent]\nmax_running = "2"\n')).agent.max_running == 2


@pytest.mark.parametrize("line, key", [
    ("max_running = 0", "agent.max_running"), ("max_running = -1", "agent.max_running"),
    ("max_running = 1.5", "agent.max_running"), ("max_running = true", "agent.max_running"),
    ('max_running = "many"', "agent.max_running"), ('turn_mode = "yolo"', "agent.turn_mode"),
    ("turn_mode = 3", "agent.turn_mode"), ("path = 3", "agent.path"), ("command = []", "agent.command"),
    ("cwd = []", "agent.cwd"), ("notes = []", "agent.notes"), ("settings = []", "agent.settings"),
])
def test_bad_agent_value_names_its_key(tmp_path, line, key):
    with pytest.raises(ValueError) as e:
        load_config(write_config(tmp_path, "[agent]\n%s\n" % line))
    assert key in str(e.value)


@pytest.mark.parametrize("value", ['"auto"', '"dontAsk"', '"yolo"', "3"])
def test_typed_mode_still_loads_and_changes_nothing(tmp_path, value):
    """`typed_mode` set the mode of typed turns until 2026-12-13; every turn now runs in `turn_mode`. A config that still
    has it loads as one without it, whatever its value."""
    for rest, want in (("", "default"), ('turn_mode = "plan"\n', "plan")):
        with_it = load_config(write_config(tmp_path, "[agent]\ntyped_mode = %s\n%s" % (value, rest)))
        assert with_it.agent == load_config(write_config(tmp_path, "[agent]\n%s" % rest)).agent, rest
        assert with_it.agent.turn_mode == want and not hasattr(with_it.agent, "typed_mode")


def test_agent_that_is_no_table_is_named(tmp_path):
    with pytest.raises(ValueError, match="agent: expected a table"):
        load_config(write_config(tmp_path, 'agent = "on"\n'))


def test_agent_paths_default_beside_the_db(tmp_path):
    c = load_config(write_config(tmp_path, '[paths]\ndb = "%s/h.sqlite"\n' % tmp_path))
    assert c.agent_tools_dir == tmp_path / "agent-tools"
    assert c.proposals_dir == tmp_path / "proposals"
    assert c.agent_cwd == tmp_path / "agent"
    assert load_config(None).agent_tools_dir == Path("/var/lib/housekeepd/agent-tools")


def test_agent_paths_can_be_set(tmp_path):
    c = load_config(write_config(tmp_path, '[paths]\ndb = "/d/h.sqlite"\nagent_tools = "/t"\nproposals = "/p"\n'
                                           '[agent]\ncwd = "/w"\n'))
    assert (c.agent_tools_dir, c.proposals_dir, c.agent_cwd) == (Path("/t"), Path("/p"), Path("/w"))
    with pytest.raises(ValueError, match="paths.agent_tools"):
        load_config(write_config(tmp_path, "[paths]\nagent_tools = 3\n"))


def test_scout_is_off_by_default():
    for c in (Config(), load_config(None)):
        assert c.scout == ScoutConfig()
        assert c.scout.at is None and c.scout.reads == () and (c.scout.max_new, c.scout.max_waiting) == (None, None)


def test_scout_keys(tmp_path):
    c = load_config(write(tmp_path, "c.toml", """
[scout]
at = "05:30"
model = " opus "
effort = "xhigh"
notes = "/srv/scout-notes.md"
reads = ["/srv/notes/", "/srv/one file.txt", "  "]
max_new = 5
max_waiting = "20"
"""))
    assert c.scout == ScoutConfig(at=time(5, 30), model="opus", effort="xhigh", notes="/srv/scout-notes.md",
                                  reads=("/srv/notes", "/srv/one file.txt"), max_new=5, max_waiting=20)


@pytest.mark.parametrize("line", ['at = ""', "at = false", 'at = "off"'])
def test_an_empty_scout_at_is_off(tmp_path, line):
    assert load_config(write(tmp_path, "c.toml", "[scout]\n%s\n" % line)).scout.at is None


def test_scout_reads_takes_one_string(tmp_path):
    assert load_config(write(tmp_path, "c.toml", '[scout]\nreads = "/srv/notes"\n')).scout.reads == ("/srv/notes",)


@pytest.mark.parametrize("line", ['at = "25:00"', 'reads = ["relative/path"]', 'reads = ["/a/*"]', "max_new = 0", 'max_waiting = "x"'])
def test_a_bad_scout_key_is_a_start_error_naming_it(tmp_path, line):
    path = write(tmp_path, "c.toml", "[scout]\n%s\n" % line)
    with pytest.raises(ValueError, match=r"c\.toml: scout\.%s: " % line.split()[0]):
        load_config(path)


@pytest.mark.parametrize("entry", ["/a/b?", "/a/[bc]", "~/notes", "notes"])
def test_a_scout_read_is_absolute_with_no_wildcard(tmp_path, entry):
    with pytest.raises(ValueError, match="scout.reads"):
        load_config(write(tmp_path, "c.toml", '[scout]\nreads = ["%s"]\n' % entry))


def test_a_scout_that_is_no_table_is_an_error(tmp_path):
    with pytest.raises(ValueError, match="scout: expected a table"):
        load_config(write(tmp_path, "c.toml", 'scout = "05:30"\n'))


def test_a_bad_value_is_never_echoed_in_the_error_since_it_is_logged_before_the_stderr_door(tmp_path):
    # R46: a secret pasted into the wrong key reaches the journal raw if the error quotes it; the error names the
    # file, the key and what was expected, never the value
    secret = "Zq8wXy7vUt6sRp5oN4m"
    hosts = write(tmp_path, "hosts.toml", '[web]\nlocal = "%s"\n' % secret)
    for body in ('digest_at = "%s"', 'look_at = "%s"', 'events_listen = "%s"', 'timezone = "%s"', 'page_devices = "%s"',
                 'fix_buttons = "%s"', 'secret_paths = ["%s"]', 'secret_paths = ["/x/%s*"]', 'user_login = ["%s"]',
                 '[paths]\ndb = ["%s"]', '[agent]\nturn_mode = "%s"', '[agent]\nmax_running = "%s"',
                 '[scout]\nat = "%s"', '[scout]\nreads = ["%s"]', '[scout]\nreads = ["/%s?"]'):
        with pytest.raises(ValueError) as e:
            load_config(write(tmp_path, "hk.toml", body % secret + "\n"))
        assert secret not in str(e.value) and "hk.toml: " in str(e.value) and "expected" in str(e.value), body
    with pytest.raises(ValueError) as e:
        load_hosts(hosts)
    assert secret not in str(e.value) and "local" in str(e.value)

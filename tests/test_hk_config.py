from datetime import time
from pathlib import Path

from hk_testlib import HK
from hkcore.config import find_host, load_config, load_hosts


def test_hosts_file_in_repo_has_the_seven_hosts_in_order():
    hosts = load_hosts(HK / "hosts.toml")
    assert [h.name for h in hosts] == ["hub", "router", "vm1", "gpu1", "web1", "vps", "kvm"]
    by = {h.name: h for h in hosts}
    assert by["hub"].local and not by["router"].local
    assert by["router"].address == "router" and by["kvm"].address == "100.64.0.7"
    assert by["vm1"].may_be_off and by["gpu1"].may_be_off and not by["vps"].may_be_off
    assert by["kvm"].ssh_options == ["-o", "HostKeyAlias=kvm", "-o", "StrictHostKeyChecking=yes"]
    assert by["vm1"].aliases == ["192.0.2.74"] and by["vps"].aliases == []


def test_find_host_strips_user_and_matches_alias():
    hosts = load_hosts(HK / "hosts.toml")
    assert find_host(hosts, "ops@192.0.2.74").name == "vm1" and find_host(hosts, "OPS@GPU1").name == "gpu1"
    assert find_host(hosts, "100.64.0.7").name == "kvm"
    assert find_host(hosts, "nowhere") is None and find_host(hosts, "") is None


def test_missing_config_gives_defaults(tmp_path):
    c = load_config(tmp_path / "none.toml")
    assert c.socket == Path("/run/housekeepd/web.sock") and c.ntfy_url == "" and c.digest_at == time(8, 0) and c.events_listen == ("127.0.0.1", 8446)
    assert c.cli_token == Path("/run/housekeepd/cli.token") and c.db == Path("/var/lib/housekeepd/history.sqlite")
    assert c.out_dir == Path("/var/lib/housekeepd/out")
    assert c.tools_dir == Path("/usr/local/lib/housekeepd/tools") and c.lib_dir == c.tools_dir / "_lib"
    assert c.hosts_file == Path("/usr/local/lib/housekeepd/hosts.toml") and c.web_dir == Path("/usr/local/lib/housekeepd/web")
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
''')
    c = load_config(f)
    assert (c.user_login, c.page_url, c.zellij_url, c.ntfy_url) == ("me@example.com", "https://x/", "https://z/", "http://127.0.0.1:1/t")
    assert c.digest_at == time(7, 30) and c.timezone == "Asia/Tokyo" and c.events_listen == ("0.0.0.0", 9000)
    assert c.tokens == {"vps-firewatcher": "abc"}
    assert (c.socket, c.cli_token, c.db, c.out_dir) == (Path("/tmp/s.sock"), Path("/tmp/t"), Path("/tmp/h.sqlite"), Path("/tmp/out"))
    assert (c.tools_dir, c.lib_dir, c.hosts_file, c.web_dir) == (Path("/tmp/tools"), Path("/tmp/tools/_lib"), Path("/tmp/hosts.toml"), Path("/tmp/web"))


def test_events_listen_empty_turns_it_off(tmp_path):
    f = tmp_path / "hk.toml"
    f.write_text('events_listen = ""\n')
    assert load_config(f).events_listen is None

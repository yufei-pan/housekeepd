"""The host card tool (housekeepd/tools/host/run): readers on fixtures, judges directly, one whole run."""
import io
import json
import re
import subprocess
import textwrap

import pytest

from hk_testlib import HK, load_run, py39

host = load_run("host")
HOSTS = ["hub", "router", "vm1", "gpu1", "web1", "vps", "kvm"]


def keys(judged):
    return [(f.level, f.key) for f in judged.findings]


def fake_run(table=None, calls=None):
    """A run_cmd stand-in: `table` maps a command prefix tuple to (rc, out, err); anything else is 127."""
    table = table or {}

    def run(argv, timeout=10):
        if calls is not None:
            calls.append(list(argv))
        for n in range(len(argv), 0, -1):
            hit = table.get(tuple(argv[:n]))
            if hit is not None:
                return hit
        return 127, "", "%s: not found" % argv[0]
    return run


# -- hosts.txt -----------------------------------------------------------------------------------

def test_hosts_txt_parses_for_all_seven():
    hosts = host.load_hosts()
    assert sorted(hosts) == sorted(HOSTS)
    for name in HOSTS:
        assert hosts[name]["purpose"] and hosts[name]["core"]
    assert hosts["hub"]["core"][0] == "pveproxy.service" and "earlyoom.service" in hosts["hub"]["core"]
    assert hosts["web1"]["container"] == ["nextcloud-aio-nextcloud"]
    assert hosts["gpu1"]["core"] == ["llm.service", "sshd.service"]
    assert hosts["router"]["purpose"].startswith("Router and firewall")


def test_hosts_txt_is_tolerant():
    text = "# comment\n\nHUB  Purpose   a b  c\nhub CORE x.service  y.service\nhub core z.service\nbad\nhub colour red\n"
    h = host.parse_hosts(text)
    assert h["hub"]["purpose"] == "a b c" and h["hub"]["core"] == ["x.service", "y.service", "z.service"]


def test_hosts_in_hosts_toml_all_have_a_line():
    import tomllib
    names = list(tomllib.loads((HK / "hosts.toml").read_text()))
    assert sorted(names) == sorted(host.load_hosts())


# -- disks -----------------------------------------------------------------------------------------

MOUNTS = """\
/dev/sda1 / ext4 rw,relatime 0 0
/dev/sda2 /boot ext4 rw 0 0
proc /proc proc rw 0 0
tmpfs /run tmpfs rw 0 0
/dev/loop0 /snap/core squashfs ro 0 0
srv:/x /srv/nfs nfs4 rw 0 0
//nas/x /srv/smb cifs rw 0 0
mergerfs /srv/pool fuse.mergerfs rw 0 0
/dev/sdb1 /srv/pool_data/a1 f2fs rw 0 0
/dev/sdc1 /srv/pool_parity/p1 ext4 rw 0 0
/dev/sdd1 /srv/parity/p1 xfs rw 0 0
mergerfs /srv/storage fuse.mergerfs rw 0 0
/dev/sde1 /srv/rodata ext4 ro,relatime 0 0
/dev/sda1 /var/lib/bindmount ext4 rw 0 0
/dev/sdf1 /srv/with\\040space ext4 rw 0 0
cgroup2 /sys/fs/cgroup cgroup2 rw 0 0
"""


def test_disk_targets_skip_virtual_readonly_and_pool():
    targets = host.disk_targets(host.read_mounts(MOUNTS))
    assert targets == ["/", "/boot", "/srv/storage", "/srv/with space"]


def test_pool_paths_are_never_statted():
    stat_calls = []

    def statvfs(path):
        stat_calls.append(path)
        return (100, 50)    # total, free

    usage = host.collect_disks(host.read_mounts(MOUNTS), statvfs)
    assert not [p for p in stat_calls if "pool" in p or "parity" in p]
    assert set(usage) == {"/", "/boot", "/srv/storage", "/srv/with space"}
    assert usage["/"] == (50, 100)    # used, total


def test_disk_levels():
    f = host.judge_disks({"/": (96, 100), "/boot": (91, 100), "/ok": (50, 100), "/srv/x": (95, 100), "/srv/y": (90, 100)})
    assert ("fail", "disk:/") in keys(f) and ("warn", "disk:/boot") in keys(f)
    assert ("fail", "disk:/srv/x") in keys(f) and ("warn", "disk:/srv/y") in keys(f)
    assert ("warn", "disk:/ok") not in keys(f) and ("fail", "disk:/ok") not in keys(f)
    text = {fi.key: fi.text for fi in f.findings}
    assert text["disk:/"] == "/ at 96% (4 B free)"


def test_disk_free_text():
    f = host.judge_disks({"/": (96 * 2 ** 30, 100 * 2 ** 30)})
    assert f.findings[0].text == "/ at 96% (4.0 GiB free)"


def test_slug():
    assert host.slug("/") == "root" and host.slug("/srv/storage") == "mnt_storage"
    assert host.slug("/srv/with space/x-y") == "mnt_with_space_x_y"


# -- nvme and ssd ----------------------------------------------------------------------------------

def nvme(ctrl, **smart):
    return {"ctrl": ctrl, "smart": smart, "temp": 40.0, "model": "M"}


def test_nvme_critical_warning_is_fail():
    f = host.judge_nvme([nvme("nvme0", critical_warning=4, percent_used=1, media_errors=0)])
    assert keys(f) == [("fail", "nvme:nvme0")]


def test_nvme_wear_and_media_errors_warn():
    f = host.judge_nvme([nvme("nvme1", critical_warning=0, percent_used=90, media_errors=3),
                         nvme("nvme2", critical_warning=0, percent_used=89, media_errors=0), nvme("nvme3")])
    assert keys(f) == [("warn", "nvme-wear:nvme1"), ("warn", "nvme-media:nvme1")]


def test_read_nvme_json_via_run_cmd(tmp_path):
    (tmp_path / "sys/class/nvme/nvme0").mkdir(parents=True)
    (tmp_path / "sys/class/nvme/nvme0/model").write_text("NV1000 \n")
    (tmp_path / "sys/class/nvme/nvme0/hwmon8").mkdir()
    (tmp_path / "sys/class/nvme/nvme0/hwmon8/temp1_input").write_text("41850\n")
    (tmp_path / "sys/class/nvme/nvme0/nvme0n1").mkdir()
    calls = []
    run = fake_run({("nvme", "smart-log", "/dev/nvme0"): (0, json.dumps({"critical_warning": 0, "percent_used": 3}), "")}, calls)
    devs = host.collect_nvme(tmp_path, run)
    assert devs[0]["ctrl"] == "nvme0" and devs[0]["temp"] == pytest.approx(41.85) and devs[0]["model"] == "NV1000"
    assert devs[0]["smart"]["percent_used"] == 3
    assert calls == [["nvme", "smart-log", "/dev/nvme0", "-o", "json"]]


def sys_block(tmp_path, name, rotational):
    d = tmp_path / "sys/block" / name / "queue"
    d.mkdir(parents=True)
    (d / "rotational").write_text("%d\n" % rotational)


def test_rotational_disks_are_never_queried(tmp_path):
    sys_block(tmp_path, "sda", 0)
    sys_block(tmp_path, "sdb", 1)
    sys_block(tmp_path, "sdc", 1)
    sys_block(tmp_path, "nvme0n1", 0)
    sys_block(tmp_path, "sr0", 0)
    ssds, hdds = host.list_sd_disks(tmp_path)
    assert ssds == ["sda"] and hdds == ["sdb", "sdc"]
    calls = []
    run = fake_run({("smartctl",): (0, json.dumps({"smart_status": {"passed": True}}), "")}, calls)
    health = host.collect_ssd_health(ssds, run)
    assert health == {"sda": "ok"}
    assert calls == [["smartctl", "-n", "standby", "-H", "-j", "/dev/sda"]]


def test_ssd_health_states():
    passed = (0, json.dumps({"smart_status": {"passed": True}}), "")
    failed = (4, json.dumps({"smart_status": {"passed": False}}), "")
    standby = (2, "", "Device is in STANDBY mode, exiting\n")
    assert host.ssd_health(fake_run({("smartctl",): passed}), "sda") == "ok"
    assert host.ssd_health(fake_run({("smartctl",): failed}), "sda") == "fail"
    assert host.ssd_health(fake_run({("smartctl",): standby}), "sda") == "standby"
    assert host.ssd_health(fake_run({}), "sda") is None
    assert host.ssd_health(fake_run({("smartctl",): (1, "not json", "")}), "sda") is None
    f = host.judge_ssds({"sda": "fail", "sdb": "standby", "sdc": "ok", "sdd": None})
    assert keys(f) == [("fail", "smart:sda")]


# -- units -----------------------------------------------------------------------------------------

def test_failed_core_unit_is_fail_other_is_warn_with_restart_action():
    r = host.judge_units("vps", failed=["logrotate.service", "frps.service"], states={}, core=host.load_hosts()["vps"]["core"])
    assert ("warn", "unit:logrotate.service") in keys(r) and ("fail", "unit:frps.service") in keys(r)
    acts = {a.args["unit"]: a for a in r.actions}
    assert acts["logrotate.service"].args == {"host": "vps", "unit": "logrotate.service"}
    assert acts["logrotate.service"].tool == "unit-restart" and acts["logrotate.service"].label == "Restart logrotate.service"
    assert acts["logrotate.service"].for_key == "unit:logrotate.service"
    text = {f.key: f.text for f in r.findings}
    assert text["unit:frps.service"] == "frps.service failed"


def test_update_units_are_left_to_the_updates_card():
    r = host.judge_units("gpu1", failed=["update.service", "apt-daily-upgrade.service", "dnf-automatic.service"],
                         states={}, core=["llm.service"])
    assert r.findings == [] and r.actions == []


def test_activating_core_service_is_not_failed():
    st = {"llm.service": ("loaded", "activating"), "sshd.service": ("loaded", "reloading"),
          "a.service": ("loaded", "deactivating")}
    r = host.judge_units("gpu1", [], st, ["llm.service", "sshd.service", "a.service"])
    assert r.findings == []


def test_stopped_core_service_is_fail():
    st = {"llm.service": ("loaded", "inactive"), "sshd.service": ("loaded", "active"), "gone.service": ("not-found", "inactive")}
    r = host.judge_units("gpu1", [], st, ["llm.service", "sshd.service", "gone.service"])
    assert keys(r) == [("fail", "core:llm.service")]
    assert r.findings[0].text == "llm.service is not running"


def test_a_failed_core_unit_is_reported_once():
    st = {"llm.service": ("loaded", "failed")}
    r = host.judge_units("gpu1", ["llm.service"], st, ["llm.service"])
    assert keys(r) == [("fail", "unit:llm.service")]


def test_tailscaled_down_is_fail_and_absent_is_fine():
    down = host.judge_units("vps", [], {"tailscaled.service": ("loaded", "inactive")}, [])
    assert keys(down) == [("fail", "tailscaled")] and down.findings[0].text == "tailscaled is inactive"
    r = host.judge_units("vps", ["tailscaled.service"], {"tailscaled.service": ("loaded", "failed")}, [])
    assert keys(r) == [("fail", "tailscaled")]    # once, with the button
    assert r.actions[0].args == {"host": "vps", "unit": "tailscaled.service"} and r.actions[0].for_key == "tailscaled"
    for ok in ("active", "activating", "reloading"):
        assert host.judge_units("vps", [], {"tailscaled.service": ("loaded", ok)}, []).findings == []
    assert host.judge_units("router", [], {"tailscaled.service": ("not-found", "inactive")}, []).findings == []
    assert host.judge_units("router", [], {}, []).findings == []


def test_nextcloud_container_ignored_while_update_runs():
    cont = {"nextcloud-aio-nextcloud": False}
    r = host.judge_units("web1", [], {"update.service": ("loaded", "activating")}, [], cont)
    assert r.findings == []
    r = host.judge_units("web1", [], {"update.service": ("loaded", "active")}, [], cont)
    assert r.findings == []
    r = host.judge_units("web1", [], {"update.service": ("loaded", "inactive")}, [], cont)
    assert keys(r) == [("fail", "container:nextcloud-aio-nextcloud")]
    assert r.findings[0].text == "nextcloud-aio-nextcloud is not running"
    assert host.judge_units("web1", [], {}, [], {"nextcloud-aio-nextcloud": True}).findings == []
    assert host.judge_units("web1", [], {}, [], {"nextcloud-aio-nextcloud": None}).findings == []


def test_parse_show_pairs_by_order_so_aliases_match():
    text = "Id=ssh.service\nLoadState=loaded\nActiveState=active\n\nId=nope.service\nLoadState=not-found\nActiveState=inactive\n"
    st = host.parse_show(text, ["sshd.service", "nope.service"])
    assert st == {"sshd.service": ("loaded", "active"), "nope.service": ("not-found", "inactive")}
    # a count mismatch falls back to the Id
    st = host.parse_show("Id=a.service\nLoadState=loaded\nActiveState=active\n", ["a.service", "b.service"])
    assert st == {"a.service": ("loaded", "active")}


def test_parse_failed():
    text = "● a.service loaded failed failed A thing\nb.timer  loaded failed failed B\n\nnot a unit line here\n"
    assert host.parse_failed(text) == ["a.service", "b.timer"]


def test_collect_units_makes_one_show_call(tmp_path):
    calls = []
    show = "Id=a.service\nLoadState=loaded\nActiveState=active\n\nId=tailscaled.service\nLoadState=loaded\nActiveState=active\n\nId=update.service\nLoadState=loaded\nActiveState=inactive\n"
    run = fake_run({("systemctl", "list-units"): (0, "x.service loaded failed failed X\n", ""),
                    ("systemctl", "show"): (0, show, "")}, calls)
    failed, st = host.collect_units(["a.service"], run)
    assert failed == ["x.service"] and st["tailscaled.service"] == ("loaded", "active")
    shows = [c for c in calls if c[:2] == ["systemctl", "show"]]
    assert len(shows) == 1 and shows[0][:4] == ["systemctl", "show", "-p", "Id,LoadState,ActiveState"]
    assert shows[0][4:] == ["a.service", "tailscaled.service", "update.service"]


# -- cpu, net, processes -----------------------------------------------------------------------------

def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def stat_line(user, idle):
    return "cpu  %d 0 0 %d 0 0 0 0 0 0\ncpu0 1 2 3\n" % (user, idle)


def test_cpu_and_net_rates_from_two_snapshots(tmp_path):
    write(tmp_path / "proc/stat", stat_line(100, 900))
    a = host.cpu_times(tmp_path)
    write(tmp_path / "proc/stat", stat_line(150, 950))
    b = host.cpu_times(tmp_path)
    assert host.cpu_pct(a, b) == pytest.approx(50.0)
    assert host.cpu_pct(a, a) == 0.0
    for name, rx, tx in (("eth0", 1000, 500), ("lo", 5, 5), ("veth12", 1, 1), ("docker0", 1, 1), ("br-0123456789ab", 1, 1)):
        write(tmp_path / "sys/class/net" / name / "statistics/rx_bytes", "%d\n" % rx)
        write(tmp_path / "sys/class/net" / name / "statistics/tx_bytes", "%d\n" % tx)
    s1 = host.net_snapshot(tmp_path)
    write(tmp_path / "sys/class/net/eth0/statistics/rx_bytes", "3000\n")
    write(tmp_path / "sys/class/net/eth0/statistics/tx_bytes", "1500\n")
    write(tmp_path / "sys/class/net/lo/statistics/rx_bytes", "999999\n")
    s2 = host.net_snapshot(tmp_path)
    rates = host.net_rates(s1, s2, 2.0, tmp_path)
    assert rates["eth0"] == (1000.0, 500.0)
    assert host.net_totals(rates, tmp_path) == (1000.0, 500.0)    # lo, veth, docker and br- are skipped


def test_bridge_with_ports_is_not_summed_twice(tmp_path):
    for name in ("eth0", "vmbr0"):
        write(tmp_path / "sys/class/net" / name / "statistics/rx_bytes", "10\n")
        write(tmp_path / "sys/class/net" / name / "statistics/tx_bytes", "10\n")
    write(tmp_path / "sys/class/net/vmbr0/brif/eth0/x", "")
    s1 = host.net_snapshot(tmp_path)
    write(tmp_path / "sys/class/net/eth0/statistics/rx_bytes", "110\n")
    write(tmp_path / "sys/class/net/vmbr0/statistics/rx_bytes", "110\n")
    rates = host.net_rates(s1, host.net_snapshot(tmp_path), 1.0, tmp_path)
    assert host.net_totals(rates, tmp_path) == (100.0, 0.0)


def proc(tmp_path, pid, comm, ticks, rss_pages):
    fields = ["S"] + ["0"] * 10 + [str(ticks), "0"] + ["0"] * 10
    write(tmp_path / "proc" / str(pid) / "stat", "%d (%s) %s\n" % (pid, comm, " ".join(fields)))
    write(tmp_path / "proc" / str(pid) / "statm", "100 %d 0 0 0 0 0\n" % rss_pages)


def test_top_processes(tmp_path):
    names = {1: "a", 2: "b (x)", 3: "c", 4: "d", 5: "e"}
    for pid, name in names.items():
        proc(tmp_path, pid, name, 100 * pid, 1000 * (6 - pid))
    s1 = host.proc_snapshot(tmp_path, self_pid=99)
    for pid, name in names.items():
        proc(tmp_path, pid, name, 100 * pid + 10 * pid * pid, 1000 * (6 - pid))
    s2 = host.proc_snapshot(tmp_path, self_pid=99)
    assert s1[2][1] == "b (x)"
    cpu, mem = host.top_procs(s1, s2, 1.0, clk_tck=100, page_size=4096, n=3)
    assert [p[2] for p in cpu] == ["e", "d", "c"]
    assert cpu[0][0] == pytest.approx(250.0)    # 250 ticks at 100 Hz over 1 s
    assert [p[2] for p in mem] == ["a", "b (x)", "c"] and mem[0][0] == 1000 * 5 * 4096


def test_process_names_stay_text():
    assert host.clean("a`b\nfail [x] y") == "a?b?fail_?x?_y"
    for bad in ("```", "\n```status", "| x |", "<script>", "javascript:", "{\"label\"}"):
        c = host.clean(bad)
        assert "`" not in c and "\n" not in c and "|" not in c and "<" not in c and "{" not in c


# -- the whole run -----------------------------------------------------------------------------------

SENSORS = {"k10temp-pci-00c3": {"Adapter": "PCI", "Tctl": {"temp1_input": 54.5}, "Tccd1": {"temp1_input": 50.0}},
           "spd5118-i2c-1-51": {"Adapter": "x", "temp1": {"temp1_input": 47.0}},
           "spd5118-i2c-1-53": {"Adapter": "x", "temp1": {"temp1_input": 48.25}}}


def build_root(tmp_path):
    write(tmp_path / "proc/stat", stat_line(100, 900))
    write(tmp_path / "proc/meminfo", "MemTotal: 262144000 kB\nMemAvailable: 150000000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\nCached: 1000 kB\n")
    write(tmp_path / "proc/loadavg", "1.50 1.00 0.50 1/100 1234\n")
    write(tmp_path / "proc/cpuinfo", "model name\t: Test CPU\ncpu MHz\t\t: 3100.0\n")
    (tmp_path / "boot").mkdir()
    write(tmp_path / "proc/self/mounts", "/dev/sda1 / ext4 rw 0 0\n/dev/sda2 /boot ext4 rw 0 0\nmergerfs /srv/pool fuse.mergerfs rw 0 0\n")
    proc(tmp_path, 7, "worker", 100, 5000)
    write(tmp_path / "sys/class/net/eth0/statistics/rx_bytes", "1000\n")
    write(tmp_path / "sys/class/net/eth0/statistics/tx_bytes", "1000\n")
    write(tmp_path / "sys/class/net/eth0/operstate", "up\n")
    write(tmp_path / "sys/class/nvme/nvme0/model", "NV1\n")
    sys_block(tmp_path, "sda", 0)
    sys_block(tmp_path, "sdb", 1)
    return tmp_path


RUN_TABLE = {
    ("sensors", "-j"): (0, json.dumps(SENSORS), ""),
    ("nvme", "smart-log", "/dev/nvme0"): (0, json.dumps({"critical_warning": 0, "percent_used": 2, "media_errors": 0}), ""),
    ("smartctl",): (0, json.dumps({"smart_status": {"passed": True}}), ""),
    ("systemctl", "list-units"): (0, "frps.service loaded failed failed FRP\n", ""),
    ("systemctl", "show"): (0, "Id=x\nLoadState=loaded\nActiveState=active\n", ""),
}


def parse_output(text):
    blocks = {}
    for m in re.finditer(r"```(\w+)\n(.*?)\n```", text, re.S):
        blocks.setdefault(m.group(1), []).append(m.group(2))
    return blocks


def test_main_local_fixture(tmp_path, monkeypatch):
    root = build_root(tmp_path)
    monkeypatch.setenv("HK_HOST", "hub")
    out = io.StringIO()
    rc = host.main([], root=root, run=fake_run(RUN_TABLE), interval=0, out=out)
    assert rc == 0
    text = out.getvalue()
    assert text.startswith("Proxmox host:")
    assert "CPU " in text and "MEM " in text and "Disks ok (2)" in text and "NVMe ok (1)" in text and "Net " in text
    assert "DIMM 48" in text and "54 °C" in text
    blocks = parse_output(text)
    metrics = dict(l.split() for l in blocks["metrics"][0].splitlines())
    for name in ("cpu_pct", "load1", "cpu_mhz", "cpu_temp_c", "mem_used_pct", "mem_avail_bytes", "swap_used_bytes",
                 "dimm_temp_c", "net_rx_bps", "net_tx_bps", "disk_pct.root", "disk_pct.boot", "nvme_temp_c.nvme0"):
        if name == "nvme_temp_c.nvme0":
            continue    # the fixture has no hwmon temperature
        assert name in metrics, name
    assert float(metrics["load1"]) == 1.5 and float(metrics["dimm_temp_c"]) == 48.25
    assert "mnt_pool" not in text
    assert any(l.startswith("fail [unit:frps.service]") for l in blocks["status"][0].splitlines())
    action = json.loads(blocks["action"][0])
    assert action == {"label": "Restart frps.service", "tool": "unit-restart",
                      "args": {"host": "hub", "unit": "frps.service"}, "for": "unit:frps.service"}


def test_main_detail_has_the_tables(tmp_path, monkeypatch):
    root = build_root(tmp_path)
    monkeypatch.setenv("HK_HOST", "hub")
    for plumbing in ("veth9", "lo"):
        write(root / "sys/class/net" / plumbing / "statistics/rx_bytes", "1\n")
        write(root / "sys/class/net" / plumbing / "statistics/tx_bytes", "1\n")
    out = io.StringIO()
    host.main(["--detail"], root=root, run=fake_run(RUN_TABLE), interval=0, out=out)
    text = out.getvalue()
    for word in ("Filesystems", "NVMe", "SATA/SAS SSD", "HDDs: watched by smartd", "Interfaces", "Top processes", "Failed units"):
        assert word in text, word
    assert "| eth0 |" in text and "veth9" not in text and "| lo |" not in text


def test_main_survives_an_empty_root(tmp_path, monkeypatch):
    monkeypatch.setenv("HK_HOST", "kvm")
    out = io.StringIO()
    assert host.main([], root=tmp_path, run=fake_run(), interval=0, out=out) == 0
    assert out.getvalue().startswith("KVM")


def test_whole_run_on_python_39(tmp_path):
    py = py39()
    if py is None:
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    root = build_root(tmp_path / "root")
    shim = textwrap.dedent('''
        import json, sys
        sys.path.insert(0, %(lib)r)
        sys.path.insert(0, %(tests)r)
        from pathlib import Path
        from hk_testlib import load_run
        TABLE = %(table)r
        def run(argv, timeout=10):
            for n in range(len(argv), 0, -1):
                hit = TABLE.get(tuple(argv[:n]))
                if hit is not None:
                    return hit
            return 127, "", "not found"
        mod = load_run("host")
        sys.exit(mod.main([], root=Path(%(root)r), run=run, interval=0))
    ''') % {"lib": str(HK / "tools" / "_lib"), "tests": str(HK / "tests"), "table": RUN_TABLE, "root": str(root)}
    import os
    env = dict(os.environ, HK_HOST="hub")
    r = subprocess.run([py, "-c", shim], capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stderr
    blocks = parse_output(r.stdout)
    assert "cpu_pct" in blocks["metrics"][0] and "disk_pct.root" in blocks["metrics"][0]
    assert "Disks ok (2)" in r.stdout

"""The hub guests card (housekeepd/tools/guests/run): QEMU guests from /etc/pve and pid files, containers from the lxc
cgroups, on a fake root. Nothing here runs qm or pct."""
import io
import os
import subprocess
import textwrap

import pytest

from hk_testlib import HK, load_run, py39
from hkcore import blocks

mod = load_run("guests")
BTIME = 1_000_000_000
NOW = BTIME + 90_000.0    # one day and one hour after boot
TICKS = mod.CLK_TCK


def stat_line(pid, comm, utime=0, stime=0, start_ticks=0):
    """/proc/<pid>/stat: fields after `)` start at the state; utime is field 11, stime 12 and starttime 19 of those."""
    rest = ["S", "1", "1", "1", "0", "-1", "0", "0", "0", "0", "0", str(utime), str(stime), "0", "0", "20", "0", "1", "0", str(start_ticks)]
    return "%d (%s) %s\n" % (pid, comm, " ".join(rest))


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def qemu(root, vmid, name, pid=None, memory="1024", onboot=None, mem_pages=2048, start_ticks=100 * TICKS, utime=5 * TICKS, extra=""):
    write(root / "etc/pve/qemu-server" / ("%s.conf" % vmid),
          "# comment: ignored\nname: %s\nmemory: %s\n%s%s\n[snap]\nname: not-this\nmemory: 1\n" % (
              name, memory, "onboot: %d\n" % onboot if onboot is not None else "", extra))
    if pid:
        write(root / "run/qemu-server" / ("%s.pid" % vmid), "%d\n" % pid)
        write(root / "proc" / str(pid) / "cmdline", "/usr/bin/kvm\0-id\0%s\0-name\0%s\0" % (vmid, name))
        write(root / "proc" / str(pid) / "stat", stat_line(pid, "kvm", utime, 0, start_ticks))
        write(root / "proc" / str(pid) / "statm", "5000 %d 10 1 0 1 0\n" % mem_pages)
        write(root / "proc/stat", "cpu  1 2 3\nbtime %d\n" % BTIME)


def lxc(root, vmid, hostname, running=True, usec=0, current=300 * 1024 * 1024, limit="max", onboot=None):
    write(root / "etc/pve/lxc" / ("%s.conf" % vmid), "hostname: %s\n%s" % (hostname, "onboot: %d\n" % onboot if onboot is not None else ""))
    if running:
        base = root / "sys/fs/cgroup/lxc" / str(vmid)
        write(base / "cpu.stat", "usage_usec %d\nuser_usec 1\n" % usec)
        write(base / "memory.current", "%d\n" % current)
        write(base / "memory.max", limit + "\n")


def go(root, **kw):
    out = io.StringIO()
    assert mod.main([], root=root, interval=0, now=NOW, out=out, **kw) == 0
    return out.getvalue(), blocks.parse(out.getvalue())


def test_guests_from_pve_fixture(tmp_path):
    qemu(tmp_path, "110", "vm1", pid=4242, memory="12288", onboot=1, mem_pages=3 * 1024 * 1024)    # 12 GiB resident
    qemu(tmp_path, "120", "desk1", onboot=0)
    qemu(tmp_path, "130", "desk2")
    lxc(tmp_path, "200", "web", usec=0, current=300 * 1024 * 1024, limit=str(1024 * 1024 * 1024))
    lxc(tmp_path, "201", "old", running=False, onboot=1)
    text, parsed = go(tmp_path)
    assert text.split("\n\n")[0].splitlines() == [
        "| VMID | Name | Kind | CPU | Memory | Uptime |", "|---|---|---|---|---|---|",
        "| 110 | vm1 | VM | 0% | 12.0G/12.0G | 1d0h |",
        "| 200 | web | CT | 0% | 300M/1.0G | n/a |"]
    assert "stopped: 120 desk1, 130 desk2, 201 old" in text
    assert [(f.level, f.key) for f in parsed.findings] == [("note", "stopped:201")]    # only a stopped onboot guest
    assert parsed.metrics["mem_bytes.110"] == 12 * 1024 ** 3 and parsed.metrics["mem_bytes.200"] == 300 * 1024 * 1024
    assert parsed.metrics["cpu_pct.110"] == 0 and "cpu_pct.120" not in parsed.metrics


def test_snapshot_sections_and_pve9_memory_form(tmp_path):
    qemu(tmp_path, "110", "vm", memory="current=8192,max=12288")
    guest = mod.collect(tmp_path)[0]
    assert guest["name"] == "vm" and guest["mem_mb"] == 8192    # the [snap] section's name and memory are ignored
    assert mod.conf_mem_mb({}) == 512 and mod.conf_mem_mb({"memory": "2048"}) == 2048


def test_a_recycled_pid_is_not_a_running_guest(tmp_path):
    qemu(tmp_path, "110", "vm1", pid=4242)
    write(tmp_path / "proc/4242/cmdline", "/usr/bin/kvm\0-id\0999\0")    # another guest took the pid
    text, parsed = go(tmp_path)
    assert "stopped: 110 vm1" in text and "| 110 |" not in text


def test_cpu_percent_over_the_sampling_window(tmp_path):
    qemu(tmp_path, "110", "vm1", pid=4242)
    lxc(tmp_path, "200", "web")
    guests = mod.collect(tmp_path)
    pcts = mod.cpu_pcts(guests, {"110": 10 * TICKS, "200": 1_000_000}, {"110": 11 * TICKS, "200": 3_000_000}, 2.0)
    assert pcts == {"110": pytest.approx(50.0), "200": pytest.approx(100.0)}    # percent of one core, so 8 busy cores are 800


def test_guest_names_are_untrusted(tmp_path):
    qemu(tmp_path, "110", "```| fail [x] <script>", pid=4242)
    text, parsed = go(tmp_path)
    assert [seg.kind for seg in blocks.segments(text)] == ["markdown", "metrics"] and parsed.findings == [] and not parsed.bad_lines
    row = [l for l in text.splitlines() if l.startswith("| 110 ")][0]
    import re
    assert len(re.split(r"(?<!\\)\|", row.strip()[1:-1])) == 6    # one row of six cells
    assert "`` `\\| fail [x] <script>" in row    # three backticks at its start open no block


def test_no_guests(tmp_path):
    text, parsed = go(tmp_path)
    assert text.startswith("No guests on this host.") and parsed.findings == []
    for name in ("qemu-server", "lxc"):    # served, and no guest in it
        (tmp_path / "etc/pve" / name).mkdir(parents=True)
    assert go(tmp_path)[0] == text


@pytest.mark.parametrize("how", ["empty", "leftovers", "not connected"])
def test_configs_that_are_not_served_are_not_no_guests(tmp_path, monkeypatch, how):
    """pve-cluster down: the folder it serves is the empty one below it, or answers an error. The guests may run on."""
    pve = tmp_path / "etc/pve"
    pve.mkdir(parents=True)
    if how == "leftovers":
        (pve / "local").mkdir()
    if how == "not connected":
        def gone(path):
            raise OSError(107, "Transport endpoint is not connected", path)
        monkeypatch.setattr(mod.os, "listdir", gone)
    out = io.StringIO()
    assert mod.main([], root=tmp_path, interval=0, now=NOW, out=out) == 3    # nothing closes for being missing
    assert "can't be read: /etc/pve is not served" in out.getvalue() and "No guests" not in out.getvalue()
    assert blocks.parse(out.getvalue()).findings == []


def test_guests_on_python_39(tmp_path):
    py = py39()
    if py is None:
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    qemu(tmp_path, "110", "vm1", pid=4242, onboot=1)
    qemu(tmp_path, "120", "desk", onboot=1)
    shim = textwrap.dedent('''
        import sys
        sys.path.insert(0, %(lib)r)
        sys.path.insert(0, %(tests)r)
        from hk_testlib import load_run
        from pathlib import Path
        sys.exit(load_run("guests").main([], root=Path(%(root)r), interval=0, now=%(now)r))
    ''') % {"lib": str(HK / "tools" / "_lib"), "tests": str(HK / "tests"), "root": str(tmp_path), "now": NOW}
    r = subprocess.run([py, "-c", shim], capture_output=True, text=True, env=dict(os.environ, HK_HOST="hub"), timeout=60)
    assert r.returncode == 0, r.stderr
    assert "| 110 | vm1 | VM |" in r.stdout and "note [stopped:120]" in r.stdout


def test_uptime_under_a_minute_is_seconds():
    assert [mod.duration(s) for s in (30, 59, 60, 61, 3599, 3600, 86399, 90000)] == ["30s", "59s", "1m0s", "1m1s", "59m59s", "1h0m", "23h59m", "1d1h"]

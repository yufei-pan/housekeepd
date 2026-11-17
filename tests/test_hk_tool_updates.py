"""The Updates card tool (housekeepd/tools/updates/run): readers and judges on fixtures, one whole run."""
import io
import json
import os
import re
import subprocess
import textwrap
import time

import pytest

from hk_testlib import HK, load_run, py39
from hkcore.blocks import strip_spans

mod = load_run("updates")
FIX = HK / "tests" / "fixtures" / "journal"
Row = mod.Row

# gpu1's last update run, made up in the shape of a real one (journalctl _SYSTEMD_INVOCATION_ID=...), then `=== SHOW` and the unit's systemctl show values
GPU1_JOURNAL, GPU1_SHOW = (FIX / "gpu1.invocation.txt").read_text().split("=== SHOW\n")
VPS_JOURNAL, VPS_SHOW = (FIX / "vps.update.txt").read_text().split("=== SHOW\n")
GPU1_WHEN = "Sun 2026-11-01 04:01:34 PST"


def row(unit="update.service", result="success", when=GPU1_WHEN, age=3600, reboot="", label="", timer=False, invocation=""):
    return Row(label, unit, result, when, age, reboot, timer, invocation)


def tuples(findings):
    return [tuple(f) for f in findings]


# -- the failed step -----------------------------------------------------------------------------------

def test_gpu1_agent_cli_failure_is_a_warn():
    assert "Result=exit-code" in GPU1_SHOW and GPU1_WHEN in GPU1_SHOW
    f = mod.judge_updates([row(result="exit-code")], {"update.service": GPU1_JOURNAL})
    assert tuples(f) == [("warn", "update:update.service",
                          "daily update failed at agent-cli (ops) (update.service ended 'exit-code', Sun 2026-11-01 04:01 PST)")]


def test_web1_and_vps_item_lines():
    journal = "== disk: starting\n== disk: ok\n== pihole: starting\nboom\n== pihole: FAILED\n== certbot: FAILED\n== all ok\n"
    assert mod.failed_steps(journal) == ["pihole", "certbot"]
    f = mod.judge_updates([row(result="exit-code")], {"update.service": journal})
    assert f[0].text.startswith("daily update failed at pihole, certbot (update.service ended")


def test_summary_lines_of_vm1_and_hub():
    journal = "==== summary ====\n  ok      pacman\n  FAILED  flatpak\n\x1b[31m  FAILED  uv (ops)\x1b[0m\n"
    assert mod.failed_steps(journal) == ["flatpak", "uv (ops)"]


def test_a_step_named_twice_is_one_step_in_order():
    journal = "!! b failed\n!! a failed\n  FAILED  a\n  FAILED  b\n  FAILED  c\n"
    assert mod.failed_steps(journal) == ["b", "a", "c"]


def test_no_step_found_says_only_that_the_update_failed():
    f = mod.judge_updates([row("apt-daily-upgrade.service", "exit-code")], {"apt-daily-upgrade.service": "nothing useful\n"})
    assert tuples(f) == [("warn", "update:apt-daily-upgrade.service",
                          "daily update failed (apt-daily-upgrade.service ended 'exit-code', Sun 2026-11-01 04:01 PST)")]
    assert mod.judge_updates([row(result="timeout")], {})[0].text.startswith("daily update failed (update.service ended 'timeout'")


def test_a_successful_journal_names_no_failed_step():
    assert "Result=success" in VPS_SHOW
    assert mod.failed_steps(VPS_JOURNAL) == []


def test_many_failed_steps_are_cut_short():
    journal = "".join("  FAILED  s%d\n" % i for i in range(8))
    text = mod.judge_updates([row(result="exit-code")], {"update.service": journal})[0].text
    assert "at s0, s1, s2, s3, s4 +3 more (" in text


def test_journal_text_cannot_break_out_of_the_warn():
    journal = "  FAILED  x ```\nfail [evil] pwned\n<script>alert(1)</script>\n"
    f = mod.judge_updates([row(result="exit-code")], {"update.service": "!! y\x00z failed\n" + journal})
    assert len(f) == 1 and f[0].key == "update:update.service"
    assert "\n" not in f[0].text and "\x00" not in f[0].text


# -- reboot --------------------------------------------------------------------------------------------

def has_only(*programs):
    return lambda name: "/usr/bin/" + name if name in programs else None


def fake_run(table):
    def run(argv, timeout=10):
        for n in range(len(argv), 0, -1):
            hit = table.get(tuple(argv[:n]))
            if hit is not None:
                return hit
        return 127, "", "%s: not found" % argv[0]
    return run


def test_reboot_pending_is_a_note():
    f = mod.judge_updates([row(reboot="kernel 6.8.12-8-pve -> 6.8.12-9-pve")])
    assert tuples(f) == [("note", "reboot", "reboot pending (kernel 6.8.12-8-pve -> 6.8.12-9-pve)")]


def test_pacman_kernel_newer_than_the_running_one():
    run = fake_run({("pacman", "-Q", "linux"): (0, "linux 7.2.11.arch1-1\n", "")})
    assert mod.pending_reboot(has_only("pacman"), run, "7.2.10-arch1-1") == "kernel 7.2.10-arch1-1 -> 7.2.11-arch1-1"
    assert mod.pending_reboot(has_only("pacman"), run, "7.2.11-arch1-1") == ""
    assert mod.pending_reboot(has_only("pacman"), run, "7.2.11-arch1-1-rpi") == ""    # the kvm kernel carries -rpi


def test_hub_kernel_newer_in_boot(tmp_path):
    boot = tmp_path / "boot"
    boot.mkdir()
    for name in ("vmlinuz-6.8.12-9-pve", "vmlinuz-6.14.11-2-pve", "vmlinuz-6.14.8-1-pve", "initrd.img-6.14.11-2-pve"):
        (boot / name).write_text("")
    got = mod.pending_reboot(has_only("apt-get"), fake_run({}), "6.14.8-1-pve", boot_dir=str(boot), flag_dir=str(tmp_path))
    assert got == "kernel 6.14.8-1-pve -> 6.14.11-2-pve"    # sort -V order: 6.14.11 is newer than 6.8.12
    assert mod.pending_reboot(has_only("apt-get"), fake_run({}), "6.14.11-2-pve", boot_dir=str(boot), flag_dir=str(tmp_path)) == ""


def test_apt_reboot_required_names_the_packages(tmp_path):
    boot = tmp_path / "boot"
    boot.mkdir()
    (tmp_path / "reboot-required").write_text("*** System restart required ***\n")
    (tmp_path / "reboot-required.pkgs").write_text("libc6\nlinux-image-6.1\nlibc6\n")
    got = mod.pending_reboot(has_only("apt-get"), fake_run({}), "6.1.0", boot_dir=str(boot), flag_dir=str(tmp_path))
    assert got == "for libc6,linux-image-6.1"


@pytest.mark.parametrize("pkgs", [None, "", "\n \n"])    # no package file, an empty one, one of blank lines
def test_apt_reboot_required_with_no_package_named_reads_right_on_the_card_and_in_the_run(tmp_path, pkgs):
    boot = tmp_path / "boot"
    boot.mkdir()
    (tmp_path / "reboot-required").write_text("*** System restart required ***\n")
    if pkgs is not None:
        (tmp_path / "reboot-required.pkgs").write_text(pkgs)
    got = mod.pending_reboot(has_only("apt-get"), fake_run({}), "6.1.0", boot_dir=str(boot), flag_dir=str(tmp_path))
    assert got == "reboot-required is set, no package named"
    assert tuples(mod.judge_updates([row(reboot=got)])) == [
        ("note", "reboot", "reboot pending (reboot-required is set, no package named)")]


def test_vps_needs_restarting_rc_1_is_a_reboot():
    cmd = ("dnf", "-q", "needs-restarting", "-r")
    assert mod.pending_reboot(has_only("dnf"), fake_run({cmd: (1, "", "")}), "6.1") == "core packages updated since boot"
    assert mod.pending_reboot(has_only("dnf"), fake_run({cmd: (0, "", "")}), "6.1") == ""
    assert mod.pending_reboot(has_only("dnf"), fake_run({}), "6.1") is None    # dnf not answering is no answer: not "none"


def test_a_check_that_could_not_run_is_none_never_nothing_pending(tmp_path):
    """"" says "asked, and nothing is pending"; None says "no answer". The reboot tool's if_pending tells them apart."""
    pacman = ("pacman", "-Q", "linux")
    for answer in [(1, "", "error: could not open the database"), (124, "", ""), (127, "", "pacman: not found"),
                   (0, "", ""), (0, "linux\n", "")]:    # no rc 0, or no version to read
        assert mod.pending_reboot(has_only("pacman"), fake_run({pacman: answer}), "7.2.11-arch1-1") is None, answer
    cmd = ("dnf", "-q", "needs-restarting", "-r")
    for rc in (2, 124, 126, 127):
        assert mod.pending_reboot(has_only("dnf"), fake_run({cmd: (rc, "", "")}), "6.1") is None, rc
    assert mod.pending_reboot(lambda name: None, fake_run({}), "6.1") is None    # no package manager: nothing was asked
    boot = tmp_path / "boot"
    flags = tmp_path / "flags"
    flags.mkdir()
    apt = lambda boot_dir, flag_dir: mod.pending_reboot(has_only("apt-get"), fake_run({}), "6.1.0", boot_dir=str(boot_dir),
                                                        flag_dir=str(flag_dir))
    assert apt(boot, flags) is None    # /boot can't be listed, and no flag says otherwise
    boot.mkdir()
    assert apt(boot, flags) == ""    # /boot listed (no newer kernel), no flag: asked and answered
    (flags / "reboot-required").mkdir()    # a folder where the flag file is: it can't be read
    assert apt(boot, flags) is None
    (flags / "reboot-required").rmdir()
    (flags / "reboot-required").write_text("")
    assert apt(tmp_path / "no-boot", flags) == "reboot-required is set, no package named"    # a flag answers on its own


# -- stale, never, units -------------------------------------------------------------------------------

def test_stale_and_never_ran():
    stale = mod.judge_updates([row(age=37 * 3600, when="Fri 2026-10-30 03:00:12 PDT")])
    assert tuples(stale) == [("warn", "update-stale:update.service", "update.service has not run since Fri 2026-10-30 03:00 PDT")]
    assert mod.judge_updates([row(age=36 * 3600 - 1)]) == []
    never = mod.judge_updates([row("dnf-automatic.service", when="", age=None, timer=True)])
    assert tuples(never) == [("warn", "update-never:dnf-automatic.service", "dnf-automatic.service has never run (is its timer enabled?)")]
    never = mod.judge_updates([row("update.service", when="", age=None)])    # no timer: nothing to ask about
    assert tuples(never) == [("warn", "update-never:update.service", "update.service has never run")]
    assert mod.judge_updates([row(when="", age=None, result="exit-code")])[0].key == "update:update.service"    # failed wins
    assert mod.judge_updates([row(age=None)]) == []    # a time that cannot be read is not called stale


def test_unit_choice():
    assert mod.pick_unit(has_only("pacman")) == "update.service"
    assert mod.pick_unit(has_only("apt-get")) == "update.service"
    assert mod.pick_unit(has_only("apt-get", "unattended-upgrade")) == "apt-daily-upgrade.service"
    assert mod.pick_unit(has_only("dnf")) == "dnf-automatic.service"
    assert mod.pick_unit(has_only()) is None


def test_when_text_formats():
    assert mod.when_text(GPU1_WHEN) == "Sun 2026-11-01 04:01 PST"
    assert mod.when_text(GPU1_WHEN, short=True) == "Sun 04:01 PST"
    assert mod.when_text("Sat 2026-10-31 12:03:00 UTC", short=True) == "Sat 12:03 UTC"    # kvm runs on UTC
    assert mod.when_text("Sat 2026-10-31 12:03:00") == "Sat 2026-10-31 12:03" and mod.when_text("Sat 2026-10-31 12:03:00", short=True) == "Sat 12:03"    # no zone printed, none shown
    assert mod.when_text("") == "never ran"
    assert mod.when_text("yesterday-ish") == "yesterday-ish"
    t = mod.parse_when(GPU1_WHEN)
    assert t == time.mktime((2026, 11, 1, 4, 1, 34, 0, 0, -1)) and mod.parse_when("n/a") is None and mod.parse_when("") is None


# -- collecting + whole runs -------------------------------------------------------------------------------

MISSING = {"Result": "success", "LoadState": "not-found", "ActiveState": "inactive"}    # systemd 257's answer for a
#   unit that doesn't exist: rc 0, these, and every other property asked for empty


class Systemd:
    """systemctl and journalctl stand-ins. units: {unit: {property: value}}, a unit not in it answering as MISSING;
    journals: {invocation id or unit: text};
    entries: the journal's entries, as dicts in the shape of `journalctl -o json`. A `journalctl -o json` call matches
    them the way journalctl does (a field named twice is an OR, different fields are an AND) and answers the newest
    -n of them, one JSON object a line, or nothing (rc 0, as the real one answers with -q) when none matches.
    `shown`, when set, is what that call prints instead. `silent(argv)`, when it says so, makes that call give no
    answer: exit `silent_rc` (1 a failure, 124 run_cmd's timeout) and no output."""

    def __init__(self, units, journals=None, pacman="linux 7.2.11.arch1-1\n", entries=None, shown=None, silent=None,
                 silent_rc=1):
        self.units, self.journals, self.calls, self.pacman = units, journals or {}, [], pacman
        self.entries, self.shown, self.silent, self.silent_rc = entries or [], shown, silent, silent_rc

    def match(self, argv):
        wanted = {}
        for a in argv[1:]:
            if "=" in a and not a.startswith("-"):
                wanted.setdefault(a.split("=", 1)[0], set()).add(a.split("=", 1)[1])
        hits = [e for e in self.entries if all(e.get(k) in v for k, v in wanted.items())]
        hits.sort(key=lambda e: int(e["__REALTIME_TIMESTAMP"]))
        return "".join(json.dumps(e) + "\n" for e in hits[-int(argv[argv.index("-n") + 1]):])

    def __call__(self, argv, timeout=10):
        self.calls.append(list(argv))
        if self.silent and self.silent(argv):
            return self.silent_rc, "", "" if self.silent_rc == 124 else "Failed to connect to bus\n"
        if argv[:2] == ["systemctl", "show"]:
            props = self.units.get(argv[2], MISSING)
            wanted = [argv[i + 1] for i, a in enumerate(argv) if a == "-p"]
            return 0, "".join("%s=%s\n" % (p, props.get(p, "")) for p in wanted), ""
        if argv[0] == "journalctl":
            if "json" in argv:
                return 0, self.match(argv) if self.shown is None else self.shown, ""
            if argv[1].startswith("_SYSTEMD_INVOCATION_ID="):
                return 0, self.journals.get(argv[1].split("=", 1)[1], ""), ""
            if argv[1] == "-u":
                return 0, self.journals.get(argv[2], ""), ""
        if argv[:3] == ["pacman", "-Q", "linux"]:
            return (0, self.pacman, "") if self.pacman is not None else (1, "", "error: could not open the database\n")
        return 127, "", "not found"


GPU1_UNITS = {"update.service": {"Result": "exit-code", "ExecMainExitTimestamp": GPU1_WHEN, "InvocationID": "0123456789abcdef0123456789abcdef",
                                 "LoadState": "loaded"}}
GPU1_NOW = time.mktime((2026, 11, 1, 9, 0, 0, 0, 0, -1))


NO_UPDATER = str(HK / "tests" / "no-such-updater")    # no host-side file decides a test


def go(argv, systemd, has=None, now=GPU1_NOW, release="7.2.11-arch1-1", tmp=None, reboot_updater=NO_UPDATER,
       retry_file=None, **extra):
    out = io.StringIO()
    empty = {"boot_dir": str(tmp), "flag_dir": str(tmp)} if tmp else {}    # apt hosts read /boot and /var/run
    rc = mod.main(argv, run=systemd, has=has or has_only("pacman"), now=now, release=release, out=out,
                  reboot_updater=reboot_updater, retry_file=retry_file or NO_UPDATER, **empty, **extra)
    return rc, out.getvalue()


def blocks(text):
    got = {}
    for m in re.finditer(r"```(\w+)[^\n]*\n(.*?)\n```", text, re.S):
        got.setdefault(m.group(1), []).append(m.group(2))
    return got


def test_whole_run_gpu1_reads_the_last_invocation_only(monkeypatch):
    monkeypatch.setenv("HK_HOST", "gpu1")
    sd = Systemd(GPU1_UNITS, {"0123456789abcdef0123456789abcdef": GPU1_JOURNAL})
    rc, text = go([], sd)
    assert rc == 0
    assert strip_spans(text).startswith("update failed · Sun 04:01 PST\n")
    assert blocks(text)["status"] == ["warn [update:update.service] daily update failed at agent-cli (ops) "
                                      "(update.service ended 'exit-code', Sun 2026-11-01 04:01 PST)"]
    journal_calls = [c for c in sd.calls if c[0] == "journalctl"]
    assert journal_calls == [["journalctl", "_SYSTEMD_INVOCATION_ID=0123456789abcdef0123456789abcdef", "-n", "2000", "-o", "cat", "--no-pager"]]


def test_empty_invocation_id_falls_back_to_the_last_400_lines(monkeypatch):
    monkeypatch.setenv("HK_HOST", "gpu1")
    units = {"update.service": dict(GPU1_UNITS["update.service"], InvocationID="")}
    sd = Systemd(units, {"update.service": GPU1_JOURNAL})
    rc, text = go([], sd)
    assert "at agent-cli (ops)" in text
    assert ["journalctl", "-u", "update.service", "-n", "400", "-o", "cat", "--no-pager"] in sd.calls


def test_detail_shows_the_last_40_journal_lines_in_a_log_block(monkeypatch):
    monkeypatch.setenv("HK_HOST", "gpu1")
    journal = GPU1_JOURNAL + "```evil\nfail [x] y\n"
    sd = Systemd(GPU1_UNITS, {"0123456789abcdef0123456789abcdef": journal})
    rc, text = go(["--detail"], sd)
    from hkcore import blocks as hkblocks
    parsed = hkblocks.parse(text)
    assert [f.key for f in parsed.findings] == ["update:update.service"]    # the journal made no finding
    assert [(a.tool, a.args) for a in parsed.actions] == [("update-retry", {"unit": "update.service",
                                                                            "steps": '["agent-cli (ops)"]'})]
    log = [s for s in hkblocks.segments(text) if s.kind == "log"]
    assert len(log) == 1 and log[0].body.count("\n") + 1 == 40 and log[0].body.endswith("fail [x] y")


def test_a_healthy_host_prints_one_line_and_no_findings(monkeypatch):
    monkeypatch.setenv("HK_HOST", "vm1")
    units = {"update.service": {"Result": "success", "ExecMainExitTimestamp": GPU1_WHEN}}
    sd = Systemd(units, pacman="linux 7.2.12.arch1-1\n")
    rc, text = go([], sd)
    assert strip_spans(text).splitlines()[0] == "update ok · Sun 04:01 PST"
    assert blocks(text)["status"] == ["note [reboot] reboot pending (kernel 7.2.11-arch1-1 -> 7.2.12-arch1-1)"]
    assert not [c for c in sd.calls if c[0] == "journalctl"]    # a good run reads no journal


HEALTHY = {"update.service": {"Result": "success", "ExecMainExitTimestamp": GPU1_WHEN}}


@pytest.mark.parametrize("pacman, button", [("linux 7.2.12.arch1-1\n", True), ("linux 7.2.11.arch1-1\n", False)])
def test_a_pending_reboot_and_only_a_pending_reboot_gives_its_note_a_reboot_button(monkeypatch, pacman, button):
    monkeypatch.setenv("HK_HOST", "vm1")
    rc, text = go([], Systemd(HEALTHY, pacman=pacman))    # go's release is 7.2.11-arch1-1
    from hkcore import blocks as hkblocks
    actions = [(a.label, a.tool, a.args, a.for_key, a.host) for a in hkblocks.parse(text).actions]
    assert actions == ([("Reboot", "reboot", {"if_pending": "true"}, "reboot", None)] if button else [])    # on the run's own host


def test_a_failed_update_with_a_pending_reboot_has_both_buttons(monkeypatch):
    monkeypatch.setenv("HK_HOST", "gpu1")
    sd = Systemd(GPU1_UNITS, {"0123456789abcdef0123456789abcdef": GPU1_JOURNAL}, pacman="linux 7.2.12.arch1-1\n")
    rc, text = go([], sd)
    assert [(a.tool, a.for_key) for a in actions_of(text)] == [("reboot", "reboot"), ("update-retry", "update:update.service")]


def test_timer_stands_in_when_the_unit_forgot_its_last_run(monkeypatch):
    monkeypatch.setenv("HK_HOST", "hub")
    units = {"update.service": {"Result": "success", "ExecMainExitTimestamp": ""},
             "update.timer": {"LastTriggerUSec": "Sat 2026-10-31 03:00:01 PDT"}}
    rc, text = go([], Systemd(units), release="7.2.11-arch1-1")
    assert strip_spans(text).startswith("update ok · Sat 03:00 PDT")
    units["update.timer"]["LastTriggerUSec"] = "n/a"
    rc, text = go([], Systemd(units))
    assert strip_spans(text).startswith("update never ran\n") and "update-never:update.service" in text


# systemd's own journal entries, in the fields of real ones (`journalctl -o json` on a systemd 257 host; the host, boot,
# machine and invocation ids, the unit and the times made up; the key order is as journald prints it, which is none).
INVOCATION = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
UNIT_SUCCESS = "7ad2d189f7e94e70a38c781354912448"
UNIT_FAILURE_RESULT = "d9b373ed55a64feb8242e02dbe79a49c"
RESULT_CALL = ["journalctl", "-q", "-o", "json", "-n", "1", "--no-pager", "UNIT=update.service", "_PID=1",
               "MESSAGE_ID=" + UNIT_SUCCESS, "MESSAGE_ID=" + UNIT_FAILURE_RESULT]


def systemd_line(unit, message_id, message, at, invocation=INVOCATION, us=250000, **more):
    entry = {"_SOURCE_REALTIME_TIMESTAMP": "%d%06d" % (at, us - 4), "__SEQNUM_ID": "5f3c0a9d1b2e4c68a7d4e09b1c2f3a45",
             "_SELINUX_CONTEXT": "unconfined\n", "_EXE": "/usr/lib/systemd/systemd", "_TRANSPORT": "journal",
             "_SYSTEMD_UNIT": "init.scope", "_CAP_EFFECTIVE": "1ffffffffff", "__SEQNUM": "1048576",
             "_BOOT_ID": "a1b2c3d4e5f60718293a4b5c6d7e8f90", "_SYSTEMD_CGROUP": "/init.scope", "CODE_FUNC": "unit_log_success",
             "_MACHINE_ID": "00112233445566778899aabbccddeeff", "UNIT": unit, "_COMM": "systemd", "SYSLOG_IDENTIFIER": "systemd",
             "MESSAGE": message, "_PID": "1", "_GID": "0", "__REALTIME_TIMESTAMP": "%d%06d" % (at, us), "CODE_LINE": "6061",
             "_CMDLINE": "/sbin/init", "_HOSTNAME": "vm1", "CODE_FILE": "src/core/unit.c", "SYSLOG_FACILITY": "3", "TID": "1",
             "_RUNTIME_SCOPE": "system", "_SYSTEMD_SLICE": "-.slice", "PRIORITY": "6", "MESSAGE_ID": message_id,
             "__MONOTONIC_TIMESTAMP": "86400000000", "_UID": "0"}
    if invocation:
        entry["INVOCATION_ID"] = invocation
    entry.update(more)
    return entry


def deactivated(at, unit="update.service", **more):
    return systemd_line(unit, UNIT_SUCCESS, "%s: Deactivated successfully." % unit, at, **more)


def failed_with(at, result="exit-code", unit="update.service", **more):
    return systemd_line(unit, UNIT_FAILURE_RESULT, "%s: Failed with result '%s'." % (unit, result), at, us=500000,
                        UNIT_RESULT=result, PRIORITY="4", CODE_FUNC="unit_log_failure", CODE_LINE="6072", **more)


def around(at, unit="update.service"):
    """What else systemd logs about a run that ended at `at`: the start, the finish and the CPU line after it."""
    return [systemd_line(unit, "7d4958e842da4a758f6c1cdc7b36dcc5", "Starting %s - Daily Update Service..." % unit, at - 300,
                         JOB_ID="4242", JOB_TYPE="start"),
            systemd_line(unit, "39f53479d3a045ac8e11786248231fbf", "Finished %s - Daily Update Service." % unit, at,
                         us=250154, JOB_ID="4242", JOB_TYPE="start", JOB_RESULT="done"),
            systemd_line(unit, "ae8f7b866b0347b9af31fe1c80b127c0", "%s: Consumed 1min 2.500s CPU time, 1.5G memory peak, "
                         "10.0M memory swap peak." % unit, at, us=250264)]


def skipped(at, unit="update.service"):
    """A start that did not run: a Condition= that failed, and an ExecCondition= that did."""
    return [systemd_line(unit, "39f53479d3a045ac8e11786248231fbf", "Condition check resulted in %s - Daily Update Service "
                         "being skipped." % unit, at, JOB_ID="931900", JOB_TYPE="start", JOB_RESULT="done"),
            systemd_line(unit, "0e4284a0caca4bfc81c0bb6786972673", "%s: Skipped due to 'exec-condition'." % unit, at + 1,
                         UNIT_RESULT="exec-condition", CODE_FUNC="unit_log_skip", CODE_LINE="6083")]


def forged(at, message_id=UNIT_SUCCESS, unit="update.service"):
    """What a process in the unit can write with `logger --journald`: any field without an underscore, including UNIT=
    and MESSAGE_ID=. The trusted ones (_PID, _SYSTEMD_UNIT) are journald's own."""
    return {"__REALTIME_TIMESTAMP": "%d000001" % at, "UNIT": unit, "MESSAGE_ID": message_id, "_PID": "1845161",
            "MESSAGE": "%s: Deactivated successfully." % unit, "_SYSTEMD_UNIT": unit, "SYSLOG_IDENTIFIER": "logger",
            "_COMM": "logger", "PRIORITY": "6", "INVOCATION_ID": INVOCATION}


EXIT = int(mod.parse_when(GPU1_WHEN))
ZONE = time.strftime("%Z", time.localtime(EXIT))
NO_TIMER = {"update.service": {"Result": "success", "ExecMainExitTimestamp": ""}}    # a reboot erased the unit's memory
TIMER = dict(NO_TIMER, **{"update.timer": {"LoadState": "loaded", "LastTriggerUSec": "Sat 2026-10-31 03:00:01 PDT"}})


def test_after_a_reboot_a_successful_run_reads_ok_with_its_time_from_the_journal(monkeypatch):
    monkeypatch.setenv("HK_HOST", "vm1")
    sd = Systemd(NO_TIMER, entries=around(EXIT)[:2] + [deactivated(EXIT)] + around(EXIT)[2:])
    rc, text = go([], sd)
    assert strip_spans(text).startswith("update ok · Sun 04:01 %s\n" % ZONE)
    assert "update-never" not in text and "status" not in blocks(text)    # no finding
    assert RESULT_CALL in sd.calls
    r = mod.collect(Systemd(NO_TIMER, entries=[deactivated(EXIT)]), has_only("pacman"), GPU1_NOW, "x")[0]
    assert (r.result, r.age, r.invocation) == ("success", GPU1_NOW - EXIT, INVOCATION)
    assert mod.when_text(r.when) == "Sun 2026-11-01 04:01 " + ZONE


def test_after_a_reboot_a_failed_run_reads_failed_and_raises_the_finding_a_live_failure_raises(monkeypatch):
    monkeypatch.setenv("HK_HOST", "vm1")
    entries = [deactivated(EXIT - 86400)] + around(EXIT - 86400) + [failed_with(EXIT)] + around(EXIT)
    sd = Systemd(NO_TIMER, {INVOCATION: GPU1_JOURNAL}, entries=entries)
    rc, text = go([], sd)
    assert strip_spans(text).startswith("update failed · Sun 04:01 %s\n" % ZONE)
    [status] = blocks(text)["status"]
    assert status == ("warn [update:update.service] daily update failed at agent-cli (ops) "
                      "(update.service ended 'exit-code', Sun 2026-11-01 04:01 %s)" % ZONE)
    live = mod.judge_updates([row(result="exit-code", when=mod.stamp_text(EXIT))], {"update.service": GPU1_JOURNAL})
    assert status == "warn [%s] %s" % (live[0].key, live[0].text)    # the same finding, key and words


def test_a_timer_unit_after_a_reboot_takes_its_failed_result_from_the_journal_too(monkeypatch):
    monkeypatch.setenv("HK_HOST", "hub")
    rc, text = go([], Systemd(TIMER, entries=[deactivated(EXIT - 86400), failed_with(EXIT, "timeout")]))
    assert strip_spans(text).startswith("update failed · Sun 04:01 %s\n" % ZONE)    # the run's time, not the timer's
    assert "daily update failed (update.service ended 'timeout', Sun 2026-11-01 04:01 %s)" % ZONE in text
    rc, text = go([], Systemd(TIMER, entries=[failed_with(EXIT - 86400), deactivated(EXIT)]))    # the newest decides
    assert strip_spans(text).startswith("update ok · Sun 04:01 %s\n" % ZONE) and "status" not in blocks(text)


def test_the_units_own_time_comes_first_then_the_journal_then_the_timer(monkeypatch):
    monkeypatch.setenv("HK_HOST", "hub")
    own = {"update.service": {"Result": "success", "ExecMainExitTimestamp": GPU1_WHEN}}
    sd = Systemd(own, entries=[failed_with(EXIT + 3600)])
    rc, text = go([], sd)
    assert strip_spans(text).startswith("update ok · Sun 04:01 PST") and not [c for c in sd.calls if "json" in c]    # no read
    rc, text = go([], Systemd(TIMER, entries=[deactivated(EXIT)]))
    assert strip_spans(text).startswith("update ok · Sun 04:01 %s\n" % ZONE)    # the journal's, not the timer's
    sd = Systemd(TIMER, entries=around(EXIT) + skipped(EXIT + 60))    # no result line: the timer's time and the unit's Result
    rc, text = go([], sd)
    assert strip_spans(text).startswith("update ok · Sat 03:00 PDT") and RESULT_CALL in sd.calls
    rc, text = go([], Systemd(dict(TIMER, **{"update.service": {"Result": "exit-code", "ExecMainExitTimestamp": ""}})))
    assert strip_spans(text).startswith("update failed · Sat 03:00 PDT")    # the unit's own Result, with no line to say better


@pytest.mark.parametrize("entries", [
    [],
    around(EXIT),    # the start, the finish and the CPU line, but no result line
    skipped(EXIT),    # a start skipped by a Condition: not a run (what `-u UNIT -n 1` showed as the newest line)
    [deactivated(EXIT, unit="other.service"), failed_with(EXIT, unit="other.service")],
    [forged(EXIT), forged(EXIT + 1, UNIT_FAILURE_RESULT)],    # a process in the unit is not systemd
])
def test_no_result_line_is_still_never_ran_and_the_hint_asks_about_a_timer_only_when_there_is_one(entries, monkeypatch):
    monkeypatch.setenv("HK_HOST", "vm1")
    rc, text = go([], Systemd(NO_TIMER, entries=entries))
    assert strip_spans(text).startswith("update never ran\n")
    assert blocks(text)["status"] == ["warn [update-never:update.service] update.service has never run"]
    timer = dict(NO_TIMER, **{"update.timer": {"LoadState": "loaded", "LastTriggerUSec": "n/a"}})
    rc, text = go([], Systemd(timer, entries=entries))
    assert blocks(text)["status"] == ["warn [update-never:update.service] update.service has never run (is its timer enabled?)"]


def test_a_start_skipped_by_a_condition_is_not_a_run(monkeypatch):
    monkeypatch.setenv("HK_HOST", "vm1")
    entries = [deactivated(EXIT)] + around(EXIT)[1:] + skipped(EXIT + 86400)    # a skipped start, a day after the run
    r = mod.collect(Systemd(NO_TIMER, entries=entries), has_only("pacman"), GPU1_NOW + 86400, "x")[0]
    assert (r.result, r.when) == ("success", mod.stamp_text(EXIT))    # the run's time, not the skip's


def test_a_process_in_the_unit_cannot_forge_a_result(monkeypatch):
    monkeypatch.setenv("HK_HOST", "vm1")
    entries = [failed_with(EXIT, "exit-code"), forged(EXIT + 600)]    # a run that failed, then a forged "Deactivated successfully"
    r = mod.collect(Systemd(NO_TIMER, entries=entries), has_only("pacman"), GPU1_NOW, "x")[0]
    assert (r.result, r.when) == ("exit-code", mod.stamp_text(EXIT))


@pytest.mark.parametrize("shown", [
    "", "-- No entries --\n", "not json\n", "[1]\n", "{}\n", "\n" + json.dumps(deactivated(EXIT)) + "\n",    # only the first line counts
    json.dumps(dict(deactivated(EXIT), __REALTIME_TIMESTAMP="1793600000")) + "\n",    # not journald's 16 digits
    json.dumps(dict(deactivated(EXIT), __REALTIME_TIMESTAMP=1793600000250000)) + "\n",    # not a string
    json.dumps(around(EXIT)[2]) + "\n",    # journalctl ignoring the match would show the CPU line: no result
])
def test_a_journal_answer_of_another_shape_says_nothing(shown):
    assert mod.journal_last_run(Systemd(NO_TIMER, shown=shown), "update.service") is None


def test_odd_fields_of_a_result_line_fall_back_without_a_crash():
    when = mod.stamp_text(EXIT)
    line = lambda e: Systemd(NO_TIMER, shown=json.dumps(e) + "\n")
    assert mod.journal_last_run(line(dict(failed_with(EXIT), UNIT_RESULT=None)), "update.service") == (when, "failed", INVOCATION)
    assert mod.journal_last_run(line(dict(failed_with(EXIT), UNIT_RESULT=["a", "b"])), "update.service") == (when, "failed", INVOCATION)
    assert mod.journal_last_run(line(dict(deactivated(EXIT), INVOCATION_ID="../../x")), "update.service") == (when, "success", "")
    assert mod.journal_last_run(line(dict(deactivated(EXIT, invocation=None))), "update.service") == (when, "success", "")


def test_a_failing_journalctl_is_no_answer():
    def failing(argv, timeout=10):    # no permission, no journal: it can't be asked, which is not "no line"
        return (1, json.dumps(deactivated(EXIT)) + "\n", "") if argv[0] == "journalctl" else Systemd(NO_TIMER)(argv, timeout)
    with pytest.raises(mod.hktool.NoAnswer):
        mod.journal_last_run(failing, "update.service")
    with pytest.raises(mod.hktool.NoAnswer):
        mod.last_run(failing, "update.service")


def test_the_retry_button_after_a_reboot_reads_the_failed_run_by_its_invocation(monkeypatch):
    monkeypatch.setenv("HK_HOST", "vm1")
    entries = around(EXIT - 86400) + [failed_with(EXIT)] + around(EXIT)
    sd = Systemd(NO_TIMER, {INVOCATION: GPU1_JOURNAL, "update.service": "!! yesterday failed\n"}, entries=entries)
    rc, text = go([], sd)    # systemd has no InvocationID after a reboot: the journal's line gives it
    assert [(a.tool, a.args) for a in actions_of(text)] == [("update-retry", {"unit": "update.service",
                                                                              "steps": '["agent-cli (ops)"]'})]
    assert ["journalctl", "_SYSTEMD_INVOCATION_ID=" + INVOCATION, "-n", "2000", "-o", "cat", "--no-pager"] in sd.calls
    assert not [c for c in sd.calls if c[:2] == ["journalctl", "-u"]]    # not the last 400 lines of several runs
    # an entry with no INVOCATION_ID (nothing in a result line promises one) still works, from the last 400 lines
    sd = Systemd(NO_TIMER, {"update.service": GPU1_JOURNAL}, entries=[failed_with(EXIT, invocation=None)])
    rc, text = go([], sd)
    assert [(a.tool, a.args["steps"]) for a in actions_of(text)] == [("update-retry", '["agent-cli (ops)"]')]
    assert ["journalctl", "-u", "update.service", "-n", "400", "-o", "cat", "--no-pager"] in sd.calls


def test_kvm_uses_boot_time(tmp_path, monkeypatch):
    monkeypatch.setenv("HK_HOST", "kvm")
    kvm, up = tmp_path / "appliance-update", tmp_path / "uptime"
    kvm.write_text("#!/bin/sh\n")
    kvm.chmod(0o755)
    up.write_text("7200.00 12345.00\n")
    units = {"update.service": {"Result": "success", "ExecMainExitTimestamp": ""}, "update.timer": {"LastTriggerUSec": "n/a"}}
    now = time.mktime((2026, 11, 1, 10, 30, 0, 0, 0, -1))
    rows = mod.collect(Systemd(units), has_only("pacman"), now, "x", reboot_updater=str(kvm), uptime=str(up))
    assert rows[0].when.endswith(time.strftime("%Z", time.localtime(now))) and mod.when_text(rows[0].when, short=True) == "Sun 08:30 " + time.strftime("%Z", time.localtime(now))
    assert rows[0].age == 7200
    rows = mod.collect(Systemd(units), has_only("pacman"), now, "x", reboot_updater=str(tmp_path / "nope"), uptime=str(up))
    assert rows[0].when == ""    # not a kvm: never ran
    line = [deactivated(int(now - 3600))]    # a journal that survived: its line comes before the boot time
    rows = mod.collect(Systemd(units, entries=line), has_only("pacman"), now, "x", reboot_updater=str(kvm), uptime=str(up))
    assert rows[0].age == 3600


def test_apps_line_beside_apt_and_dnf(monkeypatch, tmp_path):
    monkeypatch.setenv("HK_HOST", "web1")
    units = {"apt-daily-upgrade.service": {"Result": "success", "ExecMainExitTimestamp": "Sat 2026-10-31 06:12:00 UTC"},
             "update.service": {"Result": "success", "ExecMainExitTimestamp": GPU1_WHEN, "LoadState": "loaded"}}
    now = mod.parse_when(GPU1_WHEN) + 3600
    rc, text = go([], Systemd(units), has=has_only("apt-get", "unattended-upgrade"), now=now, tmp=tmp_path)
    lines = strip_spans(text).splitlines()
    assert lines[0] == "update ok · Sat 06:12 UTC" and lines[1] == "apps · update ok · Sun 04:01 PST"
    # a host whose update.service is the package update has no apps line, and one without the unit neither
    units["update.service"]["LoadState"] = "not-found"
    rc, text = go([], Systemd(units), has=has_only("apt-get", "unattended-upgrade"), now=now, tmp=tmp_path)
    assert len(text.split("```")[0].strip().splitlines()) == 1


def test_apps_failure_names_its_own_unit(monkeypatch):
    rows = [row("dnf-automatic.service"), row("update.service", "exit-code", label="apps")]
    f = mod.judge_updates(rows, {"update.service": "== librespeed: FAILED\n"})
    assert tuples(f)[0][:2] == ("warn", "update:update.service") and "at librespeed (update.service ended" in f[0].text
    assert mod.card_lines(rows)[1].startswith("apps · {{warn:update failed}}")


def test_no_package_manager_is_a_note(monkeypatch):
    monkeypatch.setenv("HK_HOST", "odd")
    rc, text = go([], Systemd({}), has=has_only())
    assert rc == 0 and "note [update-unknown]" in text


def test_systemctl_without_an_answer_fails_the_tool(monkeypatch, capsys, tmp_path):
    """No Result for the unit greys the card (exit 1), also when systemd answers nothing at all: the unit's Result is
    the first thing it is asked, so no other read's silence makes that exit 3."""
    monkeypatch.setenv("HK_HOST", "odd")
    rc, text = go([], Systemd({"update.service": {}}))
    assert rc == 1 and text == "" and "no Result" in capsys.readouterr().err
    for has in (has_only("pacman"), has_only("apt-get", "unattended-upgrade")):
        sd = Systemd(HEALTHY, silent=lambda argv: argv[0] == "systemctl")
        rc, text = go([], sd, has=has, tmp=tmp_path)
        assert rc == 1 and text == "" and "no Result" in capsys.readouterr().err
        assert len([c for c in sd.calls if c[0] == "systemctl"]) == 1    # nothing more is asked


def test_whole_tool_on_python_39(tmp_path):
    py = py39()
    if py is None:
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    journal = tmp_path / "journal.txt"
    journal.write_text(GPU1_JOURNAL)
    shim = textwrap.dedent('''
        import sys
        sys.path.insert(0, %(lib)r)
        sys.path.insert(0, %(tests)r)
        from hk_testlib import load_run
        mod = load_run("updates")
        JOURNAL = open(%(journal)r).read()
        def run(argv, timeout=10):
            if argv[:2] == ["systemctl", "show"]:
                props = {"Result": "exit-code", "ExecMainExitTimestamp": %(when)r, "InvocationID": "abc", "LoadState": "loaded"}
                wanted = [argv[i + 1] for i, a in enumerate(argv) if a == "-p"]
                return 0, "".join("%%s=%%s\\n" %% (p, props.get(p, "")) for p in wanted), ""
            if argv[0] == "journalctl":
                return 0, JOURNAL, ""
            if argv[:3] == ["pacman", "-Q", "linux"]:
                return 0, "linux 7.2.12.arch1-1\\n", ""
            return 127, "", "not found"
        sys.exit(mod.main(["--detail"], run=run, has=lambda n: "/x/" + n if n == "pacman" else None, release="7.2.11-arch1-1"))
    ''') % {"lib": str(HK / "tools" / "_lib"), "tests": str(HK / "tests"), "journal": str(journal), "when": GPU1_WHEN}
    r = subprocess.run([py, "-c", shim], capture_output=True, text=True, env=dict(os.environ, HK_HOST="gpu1"), timeout=60)
    assert r.returncode == 0, r.stderr
    assert "warn [update:update.service] daily update failed at agent-cli (ops)" in r.stdout
    assert "note [reboot] reboot pending (kernel 7.2.11-arch1-1 -> 7.2.12-arch1-1)" in r.stdout
    assert "```log" in r.stdout


def test_state_words_are_coloured():
    lines = mod.card_lines([mod.Row("", "a.service", "success", "Sun 2026-11-01 04:01:34 PST", 60, "", False, ""),
                            mod.Row("apps", "b.service", "exit-code", "Sun 2026-11-01 04:01:34 PST", 60, "", False, ""),
                            mod.Row("", "c.service", "success", "Sun 2026-11-01 04:01:34 PST", mod.STALE + 1, "", False, ""),
                            mod.Row("", "d.service", "success", "", None, "", False, "")])
    assert lines == ["{{ok:update ok}} · Sun 04:01 PST", "apps · {{warn:update failed}} · Sun 04:01 PST",
                     "{{warn:update stale}} · {{warn:Sun 04:01 PST}}", "{{warn:update never ran}}"]


# -- the Retry button (update-retry) -------------------------------------------------------------------------

def actions_of(text):
    from hkcore import blocks as hkblocks
    return hkblocks.parse(text).actions


def failed_run(journal, monkeypatch, **kw):
    monkeypatch.setenv("HK_HOST", "gpu1")
    sd = Systemd(GPU1_UNITS, {"0123456789abcdef0123456789abcdef": journal})
    return go([], sd, **kw)


def test_updates_button_carries_unit_and_exact_steps(monkeypatch):
    long = "demo-cli (user) " + "x" * 90    # over the 60 the text shows, under the 120 a step may have
    journal = "!! app (all hosts) failed\n\x1b[31m  FAILED  %s\x1b[0m\n  FAILED  app (all hosts)\n" % long
    rc, text = failed_run(journal, monkeypatch)
    from hkcore.blocks import Action
    assert actions_of(text) == [Action("Retry", "update-retry", None,
                                       {"unit": "update.service", "steps": json.dumps(["app (all hosts)", long],
                                                                                      separators=(",", ":"))},
                                       "update:update.service")]
    [status] = blocks(text)["status"]
    assert status.startswith("warn [update:update.service] daily update failed at app (all hosts), demo-cli (user) x")
    assert "…" in status    # the text is cut as before; the button is not
    rc, text = failed_run("nothing useful\n", monkeypatch)    # update.service with no named step, no whole line
    assert actions_of(text) == []


@pytest.mark.parametrize("journal", [
    "".join("!! s%d failed\n" % i for i in range(11)),    # more than 10 names
    "!! " + "x" * 121 + " failed\n",    # a name over 120 characters
    "!! a\x1bb failed\n",    # a control character (not an ANSI sequence)
    "!! a\x07b failed\n",
])
def test_updates_button_absent_when_steps_cannot_be_carried_exactly(journal, monkeypatch):    # Review Focus 5
    rc, text = failed_run(journal, monkeypatch)
    assert rc == 0 and actions_of(text) == []
    assert blocks(text)["status"][0].startswith("warn [update:update.service] daily update failed at ")


def test_updates_button_absent_for_skipped_step_and_stale_findings(monkeypatch, tmp_path):
    rules = tmp_path / "update-retry.txt"
    rules.write_text("skip GPU1 update.service agent-cli (ops)\n")
    rc, text = failed_run(GPU1_JOURNAL, monkeypatch, retry_file=str(rules))
    assert actions_of(text) == [] and "update:update.service" in text
    rules.write_text("skip gpu1 update.service other step\n")
    rc, text = failed_run(GPU1_JOURNAL, monkeypatch, retry_file=str(rules))
    assert len(actions_of(text)) == 1
    updater = tmp_path / "updater"
    updater.write_text("#!/bin/sh\n")
    updater.chmod(0o755)
    up = tmp_path / "uptime"
    up.write_text("100.0 0\n")
    monkeypatch.setenv("HK_HOST", "kvm")
    sd = Systemd(GPU1_UNITS, {"0123456789abcdef0123456789abcdef": GPU1_JOURNAL})
    rc, text = go([], sd, reboot_updater=str(updater), uptime=str(up))    # the rebooting updater never retries
    assert actions_of(text) == [] and "update:update.service" in text
    monkeypatch.setenv("HK_HOST", "vm1")
    stale = {"update.service": {"Result": "success", "ExecMainExitTimestamp": GPU1_WHEN}}
    rc, text = go([], Systemd(stale), now=GPU1_NOW + 3 * 86400)
    assert "update-stale:update.service" in text and actions_of(text) == []
    rc, text = go([], Systemd({"update.service": {"Result": "success", "ExecMainExitTimestamp": ""}}))
    assert "update-never:update.service" in text and actions_of(text) == []


def test_broken_retry_rules_give_no_button_and_say_so(monkeypatch, tmp_path):
    rules = tmp_path / "update-retry.txt"
    rules.write_text("skip gpu1\n")
    rc, text = failed_run(GPU1_JOURNAL, monkeypatch, retry_file=str(rules))
    assert rc == 0 and actions_of(text) == []
    assert any(line.startswith("warn [update-retry-rules] ") and "line 1" in line for line in blocks(text)["status"][0].split("\n"))


# -- a read with no answer ---------------------------------------------------------------------------------------------

GPU1_ID = "0123456789abcdef0123456789abcdef"
JOURNALCTL = lambda argv: argv[0] == "journalctl"    # noqa: E731


@pytest.mark.parametrize("rc", [1, 124])    # journalctl failing, or run_cmd's timeout
@pytest.mark.parametrize("units", [GPU1_UNITS, {"update.service": dict(GPU1_UNITS["update.service"], InvocationID="")}])
def test_a_journal_with_no_answer_makes_the_card_one_line_and_exit_3(monkeypatch, units, rc):
    """The run's own journal or, with no run id, the unit's last 400 lines: no status line, finding or button."""
    monkeypatch.setenv("HK_HOST", "gpu1")
    sd = Systemd(units, {GPU1_ID: GPU1_JOURNAL, "update.service": GPU1_JOURNAL}, silent=JOURNALCTL, silent_rc=rc)
    line = "update status not read: journalctl for update.service's log gave no answer\n"
    assert go([], sd) == (3, line)
    assert go(["--detail"], sd) == (3, line)


APT_UNITS = {"apt-daily-upgrade.service": {"Result": "success", "ExecMainExitTimestamp": GPU1_WHEN},
             "update.service": {"Result": "success", "ExecMainExitTimestamp": GPU1_WHEN, "LoadState": "loaded"}}


PACMAN_OK, APT = "linux 7.2.11.arch1-1\n", has_only("apt-get", "unattended-upgrade")


@pytest.mark.parametrize("read, units, silent, pacman, has", [
    ("systemctl show update.timer", NO_TIMER, lambda argv: "update.timer" in argv, PACMAN_OK, None),    # "never ran"
    ("systemctl show update.service", APT_UNITS, lambda argv: argv[-2:] == ["-p", "LoadState"], PACMAN_OK, APT),
    ("systemctl show update.service", GPU1_UNITS, lambda argv: "InvocationID" in argv, PACMAN_OK, None),    # the run's id
    ("journalctl for update.service's last result", NO_TIMER, lambda argv: "json" in argv, PACMAN_OK, None),
    ("the pending-reboot check", HEALTHY, None, None, None),    # "nothing pending"
    ("the pending-reboot check", GPU1_UNITS, None, None, None),    # and a failed run's Retry with it
])
def test_a_read_with_no_answer_makes_the_card_one_line_and_exit_3(monkeypatch, tmp_path, read, units, silent, pacman,
                                                                   has):
    """Each read the card judges from. No answer is never "never ran", no apps line, the unit's last 400 lines, the
    timer's time in place of the last run's result (after a reboot), or "nothing pending"."""
    monkeypatch.setenv("HK_HOST", "gpu1")
    sd = Systemd(units, {GPU1_ID: GPU1_JOURNAL}, pacman=pacman, silent=silent)
    assert go([], sd, has=has, tmp=tmp_path) == (3, "update status not read: %s gave no answer\n" % read)


def test_a_run_id_read_with_no_answer_never_falls_back_to_an_older_run(monkeypatch):
    """The id's read gave no answer while the unit's last 400 lines hold an older run's failed step: no step and no
    Retry are offered. Only an id that answered with no lines still falls back to them."""
    monkeypatch.setenv("HK_HOST", "gpu1")
    older = {"update.service": "!! old-step failed\n"}
    sd = Systemd(GPU1_UNITS, older, silent=lambda argv: argv[1].startswith("_SYSTEMD_INVOCATION_ID="))
    rc, text = go([], sd)
    assert rc == 3 and "old-step" not in text and actions_of(text) == []
    assert not [c for c in sd.calls if c[:2] == ["journalctl", "-u"]]
    rc, text = go([], Systemd(GPU1_UNITS, older))    # the id answered, with no lines
    assert rc == 0 and "daily update failed at old-step" in text


def test_a_silent_journal_leaves_an_open_cases_retry_as_it_was(tmp_path, monkeypatch):
    """The engine with the card's real output: on exit 3 with no finding printed, the open finding, the case a person
    opened on it and that case's Retry code stay as they were. A run that printed the finding without its button
    would void the code ("this fix has changed")."""
    from hkcore.toolspec import load_tools
    from hk_testlib import make_tool
    from test_hk_engine import HOSTS, RUN, feed, make_engine, make_tools
    folder = tmp_path / "tools"
    make_tools(folder)
    make_tool(folder, "update-retry", (HK / "tools" / "update-retry" / "tool.toml").read_text(), RUN)
    engine = make_engine(tmp_path, tools=load_tools(folder, [h.name for h in HOSTS]))
    monkeypatch.setenv("HK_HOST", "vps")
    journals = {GPU1_ID: GPU1_JOURNAL}
    try:
        rc, text = go([], Systemd(GPU1_UNITS, journals))
        feed(engine, "updates", "vps", [], extra=text, exit=rc, step=600)
        finding = engine.store.open_finding("updates", "vps", "update:update.service")
        case = engine.finding_case(finding["id"], engine.clock.t)    # a person's Look into it
        code = engine.store.case_fix_code(case, engine.clock.t)["code"]
        assert engine.store.fix_code(code)["tool"] == "update-retry"
        rc, text = go([], Systemd(GPU1_UNITS, journals, silent=JOURNALCTL))
        for _ in range(3):
            feed(engine, "updates", "vps", [], extra=text, exit=rc, step=600)
        assert engine.store.fix_code(code)["void"] is None
        assert engine.store.case_fix_code(case, engine.clock.t)["code"] == code
        assert engine.store.open_finding("updates", "vps", "update:update.service")["id"] == finding["id"]
        assert rc == 3
    finally:
        engine.close()
        engine.store.close()

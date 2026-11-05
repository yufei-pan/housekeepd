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


def row(unit="update.service", result="success", when=GPU1_WHEN, age=3600, reboot="", label=""):
    return Row(label, unit, result, when, age, reboot)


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


def test_vps_needs_restarting_rc_1_is_a_reboot():
    cmd = ("dnf", "-q", "needs-restarting", "-r")
    assert mod.pending_reboot(has_only("dnf"), fake_run({cmd: (1, "", "")}), "6.1") == "core packages updated since boot"
    assert mod.pending_reboot(has_only("dnf"), fake_run({cmd: (0, "", "")}), "6.1") == ""
    assert mod.pending_reboot(has_only("dnf"), fake_run({}), "6.1") == ""    # dnf not answering is not a reboot


# -- stale, never, units -------------------------------------------------------------------------------

def test_stale_and_never_ran():
    stale = mod.judge_updates([row(age=37 * 3600, when="Fri 2026-10-30 03:00:12 PDT")])
    assert tuples(stale) == [("warn", "update-stale:update.service", "update.service has not run since Fri 2026-10-30 03:00 PDT")]
    assert mod.judge_updates([row(age=36 * 3600 - 1)]) == []
    never = mod.judge_updates([row("dnf-automatic.service", when="", age=None)])
    assert tuples(never) == [("warn", "update-never:dnf-automatic.service", "dnf-automatic.service has never run (is its timer enabled?)")]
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

class Systemd:
    """systemctl and journalctl stand-ins. units: {unit: {property: value}}; journals: {invocation id or unit: text}."""

    def __init__(self, units, journals=None, pacman="linux 7.2.11.arch1-1\n"):
        self.units, self.journals, self.calls, self.pacman = units, journals or {}, [], pacman

    def __call__(self, argv, timeout=10):
        self.calls.append(list(argv))
        if argv[:2] == ["systemctl", "show"]:
            props = self.units.get(argv[2])
            if props is None:
                return 0, "LoadState=not-found\n", ""
            wanted = [argv[i + 1] for i, a in enumerate(argv) if a == "-p"]
            return 0, "".join("%s=%s\n" % (p, props.get(p, "")) for p in wanted), ""
        if argv[0] == "journalctl":
            if argv[1].startswith("_SYSTEMD_INVOCATION_ID="):
                return 0, self.journals.get(argv[1].split("=", 1)[1], ""), ""
            if argv[1] == "-u":
                return 0, self.journals.get(argv[2], ""), ""
        if argv[:3] == ["pacman", "-Q", "linux"]:
            return 0, self.pacman, ""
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


def test_timer_stands_in_when_the_unit_forgot_its_last_run(monkeypatch):
    monkeypatch.setenv("HK_HOST", "hub")
    units = {"update.service": {"Result": "success", "ExecMainExitTimestamp": ""},
             "update.timer": {"LastTriggerUSec": "Sat 2026-10-31 03:00:01 PDT"}}
    rc, text = go([], Systemd(units), release="7.2.11-arch1-1")
    assert strip_spans(text).startswith("update ok · Sat 03:00 PDT")
    units["update.timer"]["LastTriggerUSec"] = "n/a"
    rc, text = go([], Systemd(units))
    assert strip_spans(text).startswith("update never ran\n") and "update-never:update.service" in text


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


def test_systemctl_without_an_answer_fails_the_tool(monkeypatch, capsys):
    monkeypatch.setenv("HK_HOST", "odd")
    rc, text = go([], Systemd({"update.service": {}}))
    assert rc == 1 and text == "" and "no Result" in capsys.readouterr().err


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
    lines = mod.card_lines([mod.Row("", "a.service", "success", "Sun 2026-11-01 04:01:34 PST", 60, ""),
                            mod.Row("apps", "b.service", "exit-code", "Sun 2026-11-01 04:01:34 PST", 60, ""),
                            mod.Row("", "c.service", "success", "Sun 2026-11-01 04:01:34 PST", mod.STALE + 1, ""),
                            mod.Row("", "d.service", "success", "", None, "")])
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

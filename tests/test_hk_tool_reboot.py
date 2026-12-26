"""The reboot tool (housekeepd/tools/reboot/run), with fake systemctl, systemd-run and dnf, and a pacman host's kernel
modules folder made in a temp folder: nothing here reboots. It reads what the host boots into and hands the reboot to
systemd as its last command. No automatic path starts it (tool.toml `person_only`): tests/test_hk_person_only.py."""
import datetime
import io
import os
import subprocess
import time

import pytest

from hk_testlib import HK, load_run, modules_folder, py39

mod = load_run("reboot")


@pytest.fixture(autouse=True)
def host(monkeypatch):
    monkeypatch.setenv("HK_HOST", "vps")


class Fake:
    """A recording `run`. units: {unit: (LoadState, ActiveState)}, an unlisted unit is not-found; scheduled: the
    reboot's own service is loaded; run_rc and run_err: systemd-run's answer; show_rc: {unit: rc} for a `systemctl show`
    that does not answer (1, or 124 for a timeout); race: a tap that raced this one makes the reboot's unit just as
    systemd-run is called, so systemd-run fails and the service is loaded; dnf_rc: what `dnf -q needs-restarting -r`
    exits with (1 = a reboot is needed; 124 = it timed out)."""

    def __init__(self, units, scheduled=False, run_rc=0, run_err="", show_rc=None, race=False, dnf_rc=None,
                 dnf_plugin=True):
        self.units, self.scheduled, self.run_rc, self.run_err = units, scheduled, run_rc, run_err
        self.dnf_plugin = dnf_plugin
        self.show_rc, self.race, self.dnf_rc = show_rc or {}, race, dnf_rc
        self.calls = []

    def __call__(self, argv, timeout=10):
        self.calls.append(list(argv))
        if argv[:2] == ["systemctl", "show"]:
            unit = argv[-1]
            if unit in self.show_rc:
                return self.show_rc[unit], "", "Failed to connect to bus" if self.show_rc[unit] == 1 else ""
            load, active = (("loaded", "activating") if unit == mod.UNIT + ".service" and self.scheduled
                            else self.units.get(unit, ("not-found", "inactive")))
            wanted = argv[argv.index("-p") + 1].split(",")
            values = {"LoadState": load, "ActiveState": active}
            return 0, "".join("%s=%s\n" % (p, values[p]) for p in wanted), ""
        if argv[0] == "systemd-run":
            if self.race:
                self.scheduled = True
                return 1, "", "Failed to start transient timer unit: Unit housekeepd-reboot.timer was already loaded.\n"
            return self.run_rc, "Running timer as unit: housekeepd-reboot.timer\n", self.run_err
        if argv[:2] == ["dnf", "-q"] and self.dnf_rc is not None:
            if not self.dnf_plugin:    # dnf without needs-restarting: exit 1, its words on stderr (Rocky 9, dnf 4.14)
                return 1, "", "No such command: needs-restarting. Please use /usr/bin/dnf --help\n"
            words = {0: "No core libraries or services have been updated since boot-up.\n",
                     1: "Reboot is required to fully utilize these updates.\n"}
            return self.dnf_rc, words.get(self.dnf_rc, ""), ""
        return 127, "", "%s: not found" % argv[0]


def only(*programs):
    return lambda name: "/usr/bin/" + name if name in programs else None


def go(fake, has=only(), release="6.1", consoles=None, tmp=None, args=(), proc_stat=None, modules_dir=None):
    buf = io.StringIO()
    empty = str(HK / "tests" / "no-such-folder")    # no /boot, /var/run or modules folder of the host running the tests
    rc = mod.main(list(args), run=fake, has=has, release=release, out=buf,
                  consoles=consoles if consoles is not None else empty, boot_dir=tmp or empty, flag_dir=tmp or empty,
                  proc_stat=str(proc_stat or empty), modules_dir=str(modules_dir or empty))
    return rc, buf.getvalue()


# A pacman host running 7.2.10-arch1-1. PENDING: a newer kernel installed beside it (kernel-modules-hook kept the
# running one's folder). BOOTED: the running one is the newest installed, and the previous kernel's folder is still
# there (the state after a reboot into what was installed, where the hook's cleanup has not moved it yet).
PENDING = {"7.2.10-arch1-1": "linux", "7.2.11-arch1-1": "linux"}
BOOTED = {"7.2.9-arch1-1": "linux", "7.2.10-arch1-1": "linux"}
GONE = {"7.2.11-arch1-1": "linux"}    # an upgrade without the hook replaced the running kernel's folder
NOT_A_FOLDER = __file__    # a file where the modules folder is: it can't be listed, so the check has no answer


def test_the_reboot_is_left_to_systemd_and_scheduling_is_the_runs_last_command(tmp_path):    # Review Focus 1
    fake = Fake(units={"update.service": ("loaded", "inactive")})
    rc, out = go(fake, has=only("pacman"), release="7.2.10-arch1-1", modules_dir=modules_folder(tmp_path, PENDING))
    assert rc == 0 and fake.calls[-1] == mod.reboot_argv(["update.service"])
    assert not any(c[:2] == ["systemctl", "reboot"] or c[0] in ("reboot", "shutdown") for c in fake.calls)
    assert "Rebooting vps in 10 s: kernel 7.2.10-arch1-1 -> 7.2.11-arch1-1" in out and "ok [reboot] reboot in 10 s" in out
    assert "waits" not in out


def test_the_running_kernels_own_kind_decides_whether_a_reboot_is_pending(tmp_path):
    """linux and linux-lts installed, booted into lts: a newer stock kernel is not what boots next, a newer lts is. The
    kernels are read from their folders: pacman is not asked."""
    lts = {"6.12.58-1-lts": "linux-lts", "7.2.10-arch1-1": "linux", "7.2.11-arch1-1": "linux"}
    fake = Fake(units={"update.service": ("loaded", "inactive")})
    rc, out = go(fake, has=only("pacman"), release="6.12.58-1-lts", args=["if_pending=true"],
                 modules_dir=modules_folder(tmp_path / "a", lts))
    assert "already done: vps runs 6.12.58-1-lts" in out and not [c for c in fake.calls if c[0] == "systemd-run"]
    fake = Fake(units={"update.service": ("loaded", "inactive")})
    rc, out = go(fake, has=only("pacman"), release="6.12.58-1-lts", args=["if_pending=true"],
                 modules_dir=modules_folder(tmp_path / "b", dict(lts, **{"6.12.59-1-lts": "linux-lts"})))
    assert "Rebooting vps in 10 s: kernel 6.12.58-1-lts -> 6.12.59-1-lts" in out and fake.calls[-1][0] == "systemd-run"
    assert not [c for c in fake.calls if c[0] == "pacman"]


def test_the_argv_is_exactly_this():
    assert mod.reboot_argv(["update.service"]) == [
        "systemd-run", "--unit=housekeepd-reboot", "--description=housekeepd: a reboot asked for on its page or with hk run",
        "--on-active=10s", "--timer-property=AccuracySec=1s", "--timer-property=RemainAfterElapse=no", "--collect",
        "--property=After=update.service", "--", "systemctl", "reboot"]
    assert mod.reboot_argv([])[-4:] == ["--collect", "--", "systemctl", "reboot"]


@pytest.mark.parametrize("state", ["activating", "active", "reloading", "deactivating"])
def test_a_running_update_is_waited_for_and_said(state):    # Review Focus 4: a running oneshot is `activating`
    fake = Fake(units={"apt-daily-upgrade.service": ("loaded", state), "update.service": ("loaded", "inactive")})
    rc, out = go(fake, has=only("apt-get"))
    assert "--property=After=apt-daily-upgrade.service" in fake.calls[-1]
    assert "Rebooting vps once apt-daily-upgrade.service ends: " in out and " in 10 s" not in out    # not "in 10 s"
    assert "It is running now, so the reboot waits for it, however long that takes." in out
    assert "`systemctl stop housekeepd-reboot.timer housekeepd-reboot.service` on the host cancels it." in out
    assert "ok [reboot] reboot once apt-daily-upgrade.service ends" in out


def test_two_running_updates_are_both_named():
    fake = Fake(units={"apt-daily-upgrade.service": ("loaded", "activating"), "update.service": ("loaded", "activating")})
    rc, out = go(fake, has=only("apt-get"))
    assert "Rebooting vps once update.service and apt-daily-upgrade.service end: " in out and " in 10 s" not in out
    assert "They are running now, so the reboot waits for them, however long that takes." in out
    assert "reboot once update.service and apt-daily-upgrade.service end" in out


@pytest.mark.parametrize("state", ["inactive", "failed"])
def test_an_update_that_is_not_running_is_ordered_after_but_not_waited_for(state):
    fake = Fake(units={"update.service": ("loaded", state)})
    rc, out = go(fake)
    assert "--property=After=update.service" in fake.calls[-1] and "waits" not in out and "reboot in 10 s" in out
    assert "Rebooting vps in 10 s: " in out and "cancels" not in out


def test_only_loaded_update_units_are_ordered_after():
    fake = Fake(units={"update.service": ("loaded", "inactive"), "dnf-automatic.service": ("not-found", "inactive")})
    go(fake, has=only("pacman"))
    assert [a for a in fake.calls[-1] if a.startswith("--property=After=")] == ["--property=After=update.service"]


def test_a_second_tap_while_one_is_scheduled_starts_nothing_new():    # Review Focus 3
    fake = Fake(units={}, scheduled=True)
    rc, out = go(fake)
    assert rc == 0 and not any(c[0] == "systemd-run" for c in fake.calls)
    assert "note [reboot] a reboot is already scheduled here: nothing new was started" in out
    assert "`systemctl stop housekeepd-reboot.timer housekeepd-reboot.service` on the host cancels the reboot" in out
    assert "Rebooting" not in out and "waiting for" not in out    # no update runs: it goes within its 10 s


def test_a_second_tap_says_when_the_scheduled_reboot_waits_on_an_update():
    fake = Fake(units={"update.service": ("loaded", "activating"), "apt-daily-upgrade.service": ("loaded", "active")},
                scheduled=True)
    rc, out = go(fake)
    assert not any(c[0] == "systemd-run" for c in fake.calls)
    assert ("note [reboot] a reboot is already scheduled here, waiting for update.service and apt-daily-upgrade.service "
            "to end: nothing new was started") in out
    assert "`systemctl stop housekeepd-reboot.timer housekeepd-reboot.service` on the host cancels the reboot" in out


def test_the_status_line_cuts_systemd_runs_error_at_the_one_documented_limit():
    assert mod.ERROR_CELL == 200
    rc, out = go(Fake(units={}, run_rc=1, run_err="x" * 500 + "\nsecond line\n"))
    line = [l for l in out.splitlines() if l.startswith("fail [reboot] systemd-run failed: ")][0]
    assert line == "fail [reboot] systemd-run failed: " + "x" * 199 + "…" and "second" not in out
    whole = "Failed to start transient timer unit: Unit housekeepd-reboot.timer was already loaded."
    assert len(whole) <= mod.ERROR_CELL    # the longest message known shows whole
    assert whole in go(Fake(units={}, run_rc=1, run_err=whole + "\n"))[1]


def test_the_cancel_words_name_both_units():
    assert mod.CANCEL == "systemctl stop housekeepd-reboot.timer housekeepd-reboot.service"


def test_a_tap_that_races_another_answers_already_scheduled_with_the_console_link(tmp_path):
    path = tmp_path / "consoles.txt"
    path.write_text("vps https://kvm.example.ts.net/\n")
    fake = Fake(units={"update.service": ("loaded", "inactive")}, race=True)
    rc, out = go(fake, consoles=path)
    assert [c[0] for c in fake.calls].count("systemd-run") == 1    # it tried, and failed: "already loaded"
    assert "note [reboot] a reboot is already scheduled here: nothing new was started" in out
    assert "systemd-run failed" not in out and "fail [" not in out
    assert "If it doesn't come back: [open its console](https://kvm.example.ts.net/)" in out    # the one scheduled will


def test_a_systemd_run_that_fails_with_nothing_scheduled_is_still_a_fail():
    fake = Fake(units={}, run_rc=1, run_err="boom\n")
    rc, out = go(fake)
    assert "fail [reboot] systemd-run failed: boom" in out and "already scheduled" not in out
    assert [c[:2] for c in fake.calls[-2:]] == [["systemd-run", "--unit=housekeepd-reboot"],
                                                ["systemctl", "show"]]    # it looked again before it said so


@pytest.mark.parametrize("rc", [1, 124])
def test_a_systemctl_that_does_not_answer_for_an_update_unit_refuses(rc, tmp_path):
    fake = Fake(units={"update.service": ("loaded", "activating")}, show_rc={"apt-daily-upgrade.service": rc})
    got, out = go(fake, has=only("pacman"), release="7.2.10-arch1-1", modules_dir=modules_folder(tmp_path, PENDING))
    assert got == 0 and not any(c[0] == "systemd-run" for c in fake.calls)    # nothing was scheduled
    assert ("fail [reboot] systemctl did not answer, so nothing was scheduled: can't tell whether a daily update is "
            "running, and a reboot could cut it") in out
    assert "reboot in 10 s" not in out and "kernel 7.2.10-arch1-1 -> 7.2.11-arch1-1" in out


def test_a_failed_show_of_the_reboots_own_service_reads_as_not_scheduled_and_systemd_run_decides():
    fake = Fake(units={}, show_rc={"housekeepd-reboot.service": 1})
    rc, out = go(fake)
    assert fake.calls[-1][0] == "systemd-run" and "ok [reboot] reboot in 10 s" in out


def test_no_pending_reboot_still_reboots_and_says_so(tmp_path):
    rc, out = go(Fake(units={}), has=only("pacman"), release="7.2.10-arch1-1",
                 modules_dir=modules_folder(tmp_path, BOOTED))
    assert "Rebooting vps in 10 s: no reboot is pending (it runs 7.2.10-arch1-1)" in out


def test_the_kernel_that_runs_is_asked_of_the_host_itself():
    """No run on a host gives a `release`; the other tests here do."""
    assert "(it runs %s)" % os.uname().release in go(Fake(units={}), release=None)[1]


def test_the_reason_is_the_updates_cards_own(tmp_path):
    (tmp_path / "vmlinuz-6.14.11-2-pve").write_text("")
    rc, out = go(Fake(units={}), has=only("apt-get"), release="6.14.8-1-pve", tmp=str(tmp_path))
    assert "Rebooting vps in 10 s: kernel 6.14.8-1-pve -> 6.14.11-2-pve" in out


def test_systemd_run_failing_is_a_fail_with_its_words():
    rc, out = go(Fake(units={}, run_rc=1, run_err="Unknown assignment: JobTimeoutSec=90min\nmore\n"))
    assert rc == 0 and "fail [reboot] systemd-run failed: Unknown assignment: JobTimeoutSec=90min" in out
    assert "more" not in out and "Rebooting" not in out
    rc, out = go(Fake(units={}, run_rc=124))
    assert "fail [reboot] systemd-run failed: exit 124" in out


def test_the_console_link_shows_for_a_listed_host_only(tmp_path):
    path = tmp_path / "consoles.txt"
    path.write_text("# c\nhub https://hub-kvm.example/\nVPS https://kvm.example.ts.net/\n")
    assert "If it doesn't come back: [open its console](https://kvm.example.ts.net/)" in go(Fake(units={}), consoles=path)[1]
    assert "open its console" not in go(Fake(units={}), consoles=tmp_path / "none.txt")[1]
    assert "open its console" not in go(Fake(units={}, run_rc=1), consoles=path)[1]    # nothing goes down
    assert "open its console" in go(Fake(units={}, scheduled=True), consoles=path)[1]    # the one scheduled will
    path.write_text("hub https://hub-kvm.example/\n")    # another host's: its power button would be pressed there
    assert "open its console" not in go(Fake(units={}), consoles=path)[1]


@pytest.mark.parametrize("line", ["vps", "vps ftp://x/", "vps https://a b", "vps https://a/ extra",
                                  "vps https://a/(x)", "vps https://a/<b>"])
def test_a_bad_consoles_line_warns_and_the_reboot_still_goes_ahead(tmp_path, line):
    path = tmp_path / "consoles.txt"
    path.write_text(line + "\n")
    fake = Fake(units={})
    rc, out = go(fake, consoles=path)
    assert 'warn [console] consoles.txt line 1: not "<host> <url>"' in out and fake.calls[-1][0] == "systemd-run"
    assert "open its console" not in out


def test_console_for_reads_the_first_line_naming_the_host(tmp_path):
    path = tmp_path / "consoles.txt"
    path.write_text("﻿\n  # a comment\nhub https://a.example/\nHUB https://b.example/\nweb1 bad\n")
    assert mod.console_for("Hub", str(path)) == ("https://a.example/", ['consoles.txt line 5: not "<host> <url>"'])
    assert mod.console_for("vps", str(tmp_path / "none.txt")) == (None, [])
    assert mod.console_for("vps", str(tmp_path))[0] is None and "can't be read" in mod.console_for("vps", str(tmp_path))[1][0]


def test_if_pending_with_nothing_pending_schedules_nothing_and_says_it_is_done(tmp_path):
    stat = tmp_path / "stat"
    stat.write_text("cpu  1 2 3\nbtime 1700000000\nprocesses 5\n")
    since = time.strftime("%Y-%m-%d %H:%M %Z", time.localtime(1700000000))
    fake = Fake(units={"update.service": ("loaded", "inactive")})
    rc, out = go(fake, has=only("pacman"), release="7.2.10-arch1-1", args=["if_pending=true"], proc_stat=stat,
                 modules_dir=modules_folder(tmp_path, BOOTED))    # the old kernel's folder is still there
    assert rc == 0 and out == "```status\nok [reboot] already done: vps runs 7.2.10-arch1-1 since %s\n```\n" % since
    assert not any(c[0] == "systemd-run" for c in fake.calls)    # a tap on a note that outlived the reboot is harmless
    assert "Rebooting" not in out and "open its console" not in out


def test_if_pending_without_a_boot_time_still_says_done(tmp_path):
    rc, out = go(Fake(units={}), has=only("pacman"), release="7.2.10-arch1-1", args=["if_pending=true"],
                 modules_dir=modules_folder(tmp_path, BOOTED))
    assert "ok [reboot] already done: vps runs 7.2.10-arch1-1\n" in out


def test_if_pending_with_a_pending_reboot_schedules_as_ever(tmp_path):
    fake = Fake(units={"update.service": ("loaded", "inactive")})
    rc, out = go(fake, has=only("pacman"), release="7.2.10-arch1-1", args=["if_pending=true"],
                 modules_dir=modules_folder(tmp_path, PENDING))
    assert fake.calls[-1] == mod.reboot_argv(["update.service"]) and "already done" not in out
    assert "Rebooting vps in 10 s: kernel 7.2.10-arch1-1 -> 7.2.11-arch1-1" in out


def test_if_pending_with_the_running_kernels_folder_gone_reboots_into_what_is_installed(tmp_path):
    """An upgrade replaced the running kernel's folder: a reboot is pending though no folder has its release."""
    fake = Fake(units={"update.service": ("loaded", "inactive")})
    rc, out = go(fake, has=only("pacman"), release="7.2.10-arch1-1", args=["if_pending=true"],
                 modules_dir=modules_folder(tmp_path, GONE))
    assert fake.calls[-1] == mod.reboot_argv(["update.service"]) and "already done" not in out
    assert "Rebooting vps in 10 s: kernel 7.2.10-arch1-1 -> 7.2.11-arch1-1" in out
    assert not [c for c in fake.calls if c[0] == "pacman"]


# A check that could not run (hktool.pending_reboot gives None): a pacman host's modules folder that can't be listed,
# dnf timing out, not found or without its needs-restarting command. It is not "nothing pending", so the run does not
# say "already done".
NO_ANSWER = [dict(has=only("pacman"), modules_dir=NOT_A_FOLDER), dict(has=only("dnf"), dnf_rc=124),
             dict(has=only("dnf"), dnf_rc=127), dict(has=only("dnf"), dnf_rc=2),
             dict(has=only("dnf"), dnf_rc=1, dnf_plugin=False), dict(has=only())]


@pytest.mark.parametrize("case", NO_ANSWER)
def test_if_pending_with_a_check_that_could_not_run_goes_ahead_and_says_so(case):
    case = dict(case)
    has, modules = case.pop("has"), case.pop("modules_dir", None)
    fake = Fake(units={"update.service": ("loaded", "inactive")}, **case)
    rc, out = go(fake, has=has, release="7.2.10-arch1-1", args=["if_pending=true"], modules_dir=modules)
    assert rc == 0 and fake.calls[-1] == mod.reboot_argv(["update.service"])    # the person asked from a note that said so
    assert "already done" not in out
    assert "Rebooting vps in 10 s: could not check whether a reboot is pending, so it goes ahead (it runs 7.2.10-arch1-1)" in out
    assert "ok [reboot] reboot in 10 s" in out


@pytest.mark.parametrize("args", [[], ["if_pending=false"]])
def test_without_if_pending_a_check_that_could_not_run_reboots_and_says_so(args):
    fake = Fake(units={})
    rc, out = go(fake, has=only("pacman"), release="7.2.10-arch1-1", args=args, modules_dir=NOT_A_FOLDER)
    assert fake.calls[-1][0] == "systemd-run"
    assert "Rebooting vps in 10 s: could not check whether a reboot is pending (it runs 7.2.10-arch1-1)" in out
    assert "so it goes ahead" not in out and "no reboot is pending" not in out


def test_the_could_not_check_words_reach_every_branch_of_the_run():
    """Waiting behind an update, a systemd-run that fails, and a second tap: each prints the reason line first."""
    args, cant = ["if_pending=true"], dict(has=only("pacman"), modules_dir=NOT_A_FOLDER)
    waits = go(Fake(units={"update.service": ("loaded", "activating")}), args=args, **cant)[1]
    assert "Rebooting vps once update.service ends: could not check whether a reboot is pending, so it goes ahead" in waits
    failed = go(Fake(units={}, run_rc=1, run_err="boom\n"), args=args, **cant)[1]
    assert "vps: could not check whether a reboot is pending, so it goes ahead" in failed and "fail [reboot] systemd-run" in failed
    again = go(Fake(units={}, scheduled=True), args=args, **cant)[1]
    assert "vps: could not check whether a reboot is pending, so it goes ahead" in again and "already scheduled" in again


def test_if_pending_with_dnf_saying_nothing_is_pending_is_still_already_done():
    """The control: dnf answered 0, so "" and not None: the tap on a note that outlived its reboot stays harmless."""
    fake = Fake(units={}, dnf_rc=0)
    rc, out = go(fake, has=only("dnf"), args=["if_pending=true"])
    assert "ok [reboot] already done: vps runs 6.1" in out and not any(c[0] == "systemd-run" for c in fake.calls)
    fake = Fake(units={}, dnf_rc=1)
    rc, out = go(fake, has=only("dnf"), args=["if_pending=true"])
    assert "Rebooting vps in 10 s: core packages updated since boot" in out and fake.calls[-1][0] == "systemd-run"


@pytest.mark.parametrize("args", [[], ["if_pending=false"], ["IF_PENDING=False"]])
def test_without_if_pending_it_reboots_even_with_nothing_pending(args, tmp_path):    # the Tools list, `hk run reboot`
    fake = Fake(units={})
    rc, out = go(fake, has=only("pacman"), release="7.2.10-arch1-1", args=args,
                 modules_dir=modules_folder(tmp_path, BOOTED))
    assert fake.calls[-1][0] == "systemd-run" and "already done" not in out


def test_if_pending_must_be_true_or_false(capsys):
    fake = Fake(units={})
    assert go(fake, args=["if_pending=maybe"])[0] == 2 and fake.calls == []
    assert "if_pending must be true or false" in capsys.readouterr().err


def test_boot_time_reads_btime_and_nothing_else(tmp_path):
    f = tmp_path / "stat"
    f.write_text("btime 1700000000\n")
    assert mod.boot_time(str(f)) == time.strftime("%Y-%m-%d %H:%M %Z", time.localtime(1700000000))
    f.write_text("cpu 1\nbtime soon\n")
    assert mod.boot_time(str(f)) == "" and mod.boot_time(str(tmp_path / "none")) == ""


def test_the_tool_takes_if_pending_as_a_bool_that_defaults_to_false():
    """tools/updates/run's Reboot action carries if_pending=true (tests/test_hk_tool_updates.py): the real tool.toml takes
    it as the canonical text the door compares, and a run with no argument (the Tools list, `hk run`) resolves to false."""
    from hkcore.toolspec import canonical_args, load_tools, resolve_args
    tool = load_tools(HK / "tools", ["vps"])["reboot"]
    assert tool.error is None and list(tool.params) == ["if_pending"] and tool.params["if_pending"].type == "bool"
    today = datetime.date(2026, 11, 13)
    assert resolve_args(tool, {"if_pending": "true"}, today) == {"if_pending": "true"}
    assert resolve_args(tool, {}, today) == {"if_pending": "false"}
    assert canonical_args({"if_pending": "true"}) == '{"if_pending":"true"}'


def test_whole_tool_on_python_39(tmp_path):
    """The real file under Python 3.9, its own run_cmd and shutil.which, with PATH holding only fake systemctl,
    systemd-run and dnf: no real one can be reached. A dnf host, so no folder of the host running the tests is read
    (it can't be given a modules folder: a pacman host would read the real one)."""
    py = py39()
    if py is None:
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    bin_dir, argv_file = tmp_path / "bin", tmp_path / "systemd-run.argv"
    bin_dir.mkdir()
    fakes = {
        "systemctl": '#!/bin/sh\nfor a; do u=$a; done\n'
                     'case "$u" in update.service) printf "LoadState=loaded\\nActiveState=activating\\n";;\n'
                     '*) printf "LoadState=not-found\\nActiveState=inactive\\n";; esac\n',
        "systemd-run": '#!/bin/sh\nprintf "%%s\\n" "$@" > %s\necho "Running timer as unit: x.timer" >&2\n' % argv_file,
        "dnf": '#!/bin/sh\necho "Reboot is required to fully utilize these updates."\nexit 1\n',    # a reboot is needed
    }
    for name, text in fakes.items():
        (bin_dir / name).write_text(text)
        (bin_dir / name).chmod(0o755)
    env = {"PATH": str(bin_dir), "PYTHONPATH": str(HK / "tools" / "_lib"), "HK_HOST": "vps", "HOME": str(tmp_path)}
    r = subprocess.run([py, str(HK / "tools" / "reboot" / "run")], capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stderr
    assert "Rebooting vps once update.service ends: core packages updated since boot" in r.stdout
    assert "It is running now, so the reboot waits for it" in r.stdout and "reboot once update.service ends" in r.stdout
    assert argv_file.read_text().splitlines() == mod.reboot_argv(["update.service"])[1:]

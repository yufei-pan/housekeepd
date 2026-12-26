"""The unit-restart fix tool (housekeepd/tools/unit-restart/run), with a fake systemctl."""
import io
import re
import subprocess
import sys

import pytest

from hk_testlib import HK, load_run
from hkcore.toolspec import load_tools

mod = load_run("unit-restart")


class Fake:
    """A systemctl stand-in. `show` is the property dict systemctl show answers with."""

    def __init__(self, show=None, restart_rc=0, before=None):
        self.calls = []
        self.show = {"LoadState": "loaded", "ActiveState": "active", "SubState": "running", "Result": "success",
                     "Type": "simple", "UnitFileState": "enabled", "InactiveEnterTimestamp": ""}
        self.before = {**self.show, **(before or {})}    # what it answers until the restart
        self.show.update(show or {})
        self.restart_rc = restart_rc

    def restarted(self):
        """The units it was asked to restart."""
        return [c[-1] for c in self.calls if c[1] == "restart"]

    def __call__(self, argv, timeout=10):
        self.calls.append(list(argv))
        if argv[1] == "restart":
            return self.restart_rc, "", "" if self.restart_rc == 0 else "Failed to restart x.service: Unit x.service not found.\n"
        if argv[1] == "status":
            return 0, "● smbd.service - Samba\n   Active: active (running)\n", ""
        if argv[1] == "show":
            return 0, "".join("%s=%s\n" % kv for kv in (self.show if self.restarted() else self.before).items()), ""
        return 127, "", ""


def go(argv, fake):
    out = io.StringIO()
    rc = mod.main(argv, run=fake, out=out)
    return rc, out.getvalue()


@pytest.mark.parametrize("arg", ["--now", "a b", "", "-x", "a;b", "$(x)", "a/b", "a\nb"])
def test_unit_restart_rejects_option_like_names(arg):
    fake = Fake()
    rc, out = go(["unit=" + arg], fake)
    assert rc == 2 and fake.calls == [] and out == ""


def test_bare_option_is_rejected_too():
    fake = Fake()
    assert go(["--now"], fake)[0] == 2 and go([], fake)[0] == 2 and fake.calls == []


def test_a_restart_says_at_once_that_it_runs_and_waits_out_a_slow_start():
    """A start took 62 s. Its run says what it does before it waits (the page and `hk run` draw each line as it comes), and
    the tool's own limit in tool.toml covers its four systemctl calls."""
    out, waited, seen = io.StringIO(), [], []
    fake = Fake({"ActiveState": "failed", "Result": "exit-code"}, restart_rc=1)

    def run(argv, timeout=10):
        waited.append(timeout)
        if argv[1] == "restart":
            seen.append(out.getvalue())
        return fake(argv, timeout)
    assert mod.main(["unit=keep"], run=run, out=out) == 0
    assert seen == ["Restarting `keep.service`, for 90 s at most.\n"] and out.getvalue().startswith(seen[0])
    assert re.search(r"^fail \[restart\] keep\.service is failed", out.getvalue(), re.M)
    assert max(waited) > 62 and load_tools(HK / "tools", ["hub"])["unit-restart"].timeout >= sum(waited)


def test_unit_restart_adds_service_suffix_and_uses_double_dash():
    fake = Fake()
    rc, out = go(["unit=smbd"], fake)
    assert rc == 0
    assert ["systemctl", "restart", "--", "smbd.service"] in fake.calls
    assert ["systemctl", "status", "--no-pager", "-n", "20", "--", "smbd.service"] in fake.calls
    show = ["systemctl", "show", "-p", "LoadState,ActiveState,SubState,Result,Type,UnitFileState,InactiveEnterTimestamp",
            "--", "smbd.service"]
    assert fake.calls[0] == fake.calls[-1] == show    # before, and after
    assert "```log" in out and "ok [restart] smbd.service is active" in out


def test_other_unit_suffixes_are_kept_and_bare_argument_works():
    for kind in "socket timer mount automount path slice scope swap device".split():    # no host has a `srv-data.mount.service`
        fake = Fake()
        go(["foo." + kind], fake)
        assert fake.restarted() == ["foo." + kind]
    fake = Fake()
    go(["unit=my@inst.service"], fake)
    assert fake.restarted() == ["my@inst.service"]
    fake = Fake()
    go(["unit= smbd "], fake)
    assert fake.restarted() == ["smbd.service"]


@pytest.mark.parametrize("unit", ["reboot.target", "app.target", "app.TARGET", " multi-user.target "])
@pytest.mark.parametrize("asked", ["0", "1"])
def test_a_target_is_never_restarted_not_even_by_hand(unit, asked, monkeypatch, capsys):
    monkeypatch.setenv("HK_BY_HAND", asked)
    fake = Fake()
    assert go(["unit=" + unit], fake) == (2, "") and fake.calls == []
    assert capsys.readouterr().err == "unit-restart: %s is a target, and unit-restart takes none\n" % unit.strip()


@pytest.mark.parametrize("before", [
    {"ActiveState": "active", "UnitFileState": "static"}, {"ActiveState": "failed", "UnitFileState": "static"},
    {"ActiveState": "failed", "UnitFileState": "disabled"}, {"ActiveState": "activating", "UnitFileState": "disabled"},
    {"ActiveState": "deactivating", "UnitFileState": ""}, {"ActiveState": "inactive", "UnitFileState": "enabled"},
    {"ActiveState": "inactive", "UnitFileState": "enabled-runtime"},
    {"ActiveState": "inactive", "UnitFileState": "generated"},    # a quadlet's service, an fstab mount
    # one that was stopped after it ran: a timer's or a socket's service, one another unit starts
    {"ActiveState": "inactive", "UnitFileState": "static", "InactiveEnterTimestamp": "Thu 2026-12-24 10:00:00 UTC"},
    {"ActiveState": "inactive", "UnitFileState": "disabled", "InactiveEnterTimestamp": "Thu 2026-12-24 10:00:00 UTC"}])
def test_a_unit_that_is_meant_to_run_is_restarted(before):
    fake = Fake(before=before)
    rc, out = go(["unit=x"], fake)
    assert rc == 0 and fake.restarted() == ["x.service"] and "ok [restart] x.service is active" in out


@pytest.mark.parametrize("before, why", [
    # as systemd shows a static unit that never ran, `systemd-poweroff.service` among them
    ({"ActiveState": "inactive", "SubState": "dead", "UnitFileState": "static", "InactiveEnterTimestamp": ""},
     "it is inactive, static and has not run since boot"),
    ({"ActiveState": "inactive", "UnitFileState": "disabled"}, "it is inactive, disabled and has not run since boot"),
    ({"ActiveState": "inactive", "UnitFileState": ""}, "it is inactive, not enabled and has not run since boot"),
    ({"LoadState": "not-found", "ActiveState": "inactive", "UnitFileState": ""}, "there is no such unit"),
    ({"ActiveState": "", "UnitFileState": "enabled"}, "systemctl did not say what state it is in")])
def test_a_unit_nobody_runs_is_started_only_by_hand(before, why, monkeypatch, capsys):
    fake = Fake(before=before)
    assert go(["unit=x"], fake) == (2, "") and fake.restarted() == []
    assert capsys.readouterr().err == ("unit-restart: x.service: %s; a restart is for a unit that is meant to run "
                                       "(hk run unit-restart starts it by hand)\n" % why)
    monkeypatch.setenv("HK_BY_HAND", "1")
    fake = Fake(before=before)
    rc, out = go(["unit=x"], fake)
    assert rc == 0 and fake.restarted() == ["x.service"] and "ok [restart] x.service is active" in out


def test_failed_restart_is_a_fail_finding():
    fake = Fake({"ActiveState": "failed", "Result": "exit-code"}, restart_rc=1)
    rc, out = go(["unit=smbd"], fake)
    assert rc == 0
    assert re.search(r"^fail \[restart\] .*smbd\.service.*failed", out, re.M)
    assert "Failed to restart" in out


@pytest.mark.parametrize("state", [{"ActiveState": "active"}, {"ActiveState": "reloading"},
                                   {"ActiveState": "inactive", "Type": "oneshot", "Result": "success"}],
                         ids=["still up", "reloading", "oneshot"])
def test_a_refused_restart_is_never_ok_whatever_state_the_unit_is_left_in(state):
    """systemd refused it (a dependency failed, no manual start allowed) and the old process runs on: "is active" alone
    would close the problem with nothing restarted."""
    rc, out = go(["unit=x"], Fake(state, restart_rc=1))
    assert rc == 0 and "ok [restart]" not in out
    assert "fail [restart] x.service is %s after restart (restart failed)\n" % state["ActiveState"] in out


def test_the_answer_shows_what_systemctl_said_and_says_so_when_it_said_nothing():
    """A restart cut at its limit leaves no error text, and a unit that isn't there no status, which must not end the run
    before its answer."""
    out = go(["unit=x"], Fake())[1]
    assert "Active: active (running)" in out and "no status output" not in out and "restart error" not in out
    fake = Fake({"ActiveState": "failed"}, restart_rc=124)
    rc, out = go(["unit=x"], lambda argv, timeout=10: (fake(argv)[0], fake(argv)[1] if argv[1] == "show" else "", ""))
    assert rc == 0 and "(no status output)" in out and "systemctl restart exited 124" in out
    assert "fail [restart] x.service is failed after restart" in out


def test_inactive_after_restart_is_fail():
    rc, out = go(["unit=smbd"], Fake({"ActiveState": "inactive", "Type": "simple"}))
    assert re.search(r"^fail \[restart\] .*inactive", out, re.M)


def test_oneshot_that_ran_and_finished_is_ok():
    rc, out = go(["unit=logrotate"], Fake({"ActiveState": "inactive", "SubState": "dead", "Type": "oneshot", "Result": "success"}))
    assert rc == 0 and "ok [restart] logrotate.service ran and finished" in out


def test_oneshot_that_failed_is_fail():
    rc, out = go(["unit=logrotate"], Fake({"ActiveState": "failed", "SubState": "failed", "Type": "oneshot", "Result": "exit-code"}))
    assert re.search(r"^fail \[restart\] .*logrotate\.service is failed", out, re.M)
    rc, out = go(["unit=logrotate"], Fake({"ActiveState": "inactive", "Type": "oneshot", "Result": "exit-code"}))
    assert "fail [restart]" in out


def test_restart_that_timed_out_while_starting_is_a_note():
    rc, out = go(["unit=slow"], Fake({"ActiveState": "activating", "SubState": "start"}, restart_rc=124))
    assert re.search(r"^note \[restart\] slow\.service is still restarting", out, re.M)
    rc, out = go(["unit=slow"], Fake({"ActiveState": "activating"}, restart_rc=0))
    assert "fail [restart]" in out    # a clean restart that is still "activating" is not a timeout


def test_reloading_is_ok():
    assert "ok [restart]" in go(["unit=x"], Fake({"ActiveState": "reloading"}))[1]


def test_flags_are_not_taken_for_the_unit():
    fake = Fake()
    rc, _ = go(["--detail", "smbd"], fake)
    assert rc == 0 and fake.restarted() == ["smbd.service"]
    assert go(["--detail"], Fake())[0] == 2
    assert go(["--detail", "unit=-x"], Fake())[0] == 2


def test_cut_restart_states():
    rc, out = go(["unit=slow"], Fake({"ActiveState": "deactivating", "SubState": "stop-sigterm"}, restart_rc=124))
    assert re.search(r"^note \[restart\] slow\.service is still restarting", out, re.M)
    rc, out = go(["unit=slow"], Fake({"ActiveState": "active"}, restart_rc=124))
    assert "ok [restart] slow.service is active" in out
    rc, out = go(["unit=slow"], Fake({"ActiveState": "failed", "Result": "timeout"}, restart_rc=124))
    assert "fail [restart]" in out
    rc, out = go(["unit=slow"], Fake({"ActiveState": "inactive"}, restart_rc=124))
    assert "fail [restart]" in out


def test_the_program_itself_reads_its_arguments_and_exits_as_main_says(tmp_path):
    """The runner starts the file, it doesn't import it. PATH holds only a made-up systemctl."""
    fake, log = tmp_path / "systemctl", tmp_path / "log"
    fake.write_text('#!/bin/sh\necho "$@" >> %s\n[ "$1" = show ] && printf "ActiveState=active\\n"\nexit 0\n' % log)
    fake.chmod(0o755)
    env = {"PATH": str(tmp_path), "PYTHONPATH": str(HK / "tools" / "_lib"), "HK_HOST": "vps"}

    def start(*args):
        return subprocess.run([sys.executable, str(HK / "tools" / "unit-restart" / "run"), *args], env=env, capture_output=True,
                              text=True, timeout=60)
    r = start("unit=--now")
    assert (r.returncode, r.stdout) == (2, "") and "need unit=<name>" in r.stderr and not log.exists()
    r = start("unit=x")
    assert r.returncode == 0 and "ok [restart] x.service is active" in r.stdout, r.stderr
    assert "restart -- x.service" in log.read_text().splitlines()

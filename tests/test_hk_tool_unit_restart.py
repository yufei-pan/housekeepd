"""The unit-restart fix tool (housekeepd/tools/unit-restart/run), with a fake systemctl."""
import io
import re

import pytest

from hk_testlib import load_run

mod = load_run("unit-restart")


class Fake:
    """A systemctl stand-in. `show` is the property dict systemctl show answers with."""

    def __init__(self, show=None, restart_rc=0):
        self.calls = []
        self.show = {"ActiveState": "active", "SubState": "running", "Result": "success", "Type": "simple"}
        self.show.update(show or {})
        self.restart_rc = restart_rc

    def __call__(self, argv, timeout=10):
        self.calls.append(list(argv))
        if argv[1] == "restart":
            return self.restart_rc, "", "" if self.restart_rc == 0 else "Failed to restart x.service: Unit x.service not found.\n"
        if argv[1] == "status":
            return 0, "● smbd.service - Samba\n   Active: active (running)\n", ""
        if argv[1] == "show":
            return 0, "".join("%s=%s\n" % kv for kv in self.show.items()), ""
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


def test_unit_restart_adds_service_suffix_and_uses_double_dash():
    fake = Fake()
    rc, out = go(["unit=smbd"], fake)
    assert rc == 0
    assert fake.calls[0] == ["systemctl", "restart", "--", "smbd.service"]
    assert ["systemctl", "status", "--no-pager", "-n", "20", "--", "smbd.service"] in fake.calls
    assert ["systemctl", "show", "-p", "ActiveState,SubState,Result,Type", "--", "smbd.service"] in fake.calls
    assert "```log" in out and "ok [restart] smbd.service is active" in out


def test_other_unit_suffixes_are_kept_and_bare_argument_works():
    fake = Fake()
    go(["foo.timer"], fake)
    assert fake.calls[0][-1] == "foo.timer"
    fake = Fake()
    go(["unit=my@inst.service"], fake)
    assert fake.calls[0][-1] == "my@inst.service"
    fake = Fake()
    go(["unit= smbd "], fake)
    assert fake.calls[0][-1] == "smbd.service"


def test_failed_restart_is_a_fail_finding():
    fake = Fake({"ActiveState": "failed", "Result": "exit-code"}, restart_rc=1)
    rc, out = go(["unit=smbd"], fake)
    assert rc == 0
    assert re.search(r"^fail \[restart\] .*smbd\.service.*failed", out, re.M)
    assert "Failed to restart" in out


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
    assert rc == 0 and fake.calls[0] == ["systemctl", "restart", "--", "smbd.service"]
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

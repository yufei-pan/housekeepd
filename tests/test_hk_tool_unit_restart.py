"""The unit-restart fix tool (housekeepd/tools/unit-restart/run), with a fake systemctl."""
import io
import re

import pytest

from hk_testlib import load_run

mod = load_run("unit-restart")


class Fake:
    def __init__(self, active="active", restart_rc=0):
        self.calls = []
        self.active = active
        self.restart_rc = restart_rc

    def __call__(self, argv, timeout=10):
        self.calls.append(list(argv))
        if argv[1] == "restart":
            return self.restart_rc, "", "" if self.restart_rc == 0 else "Failed to restart x.service: Unit x.service not found.\n"
        if argv[1] == "status":
            return 0, "● smbd.service - Samba\n   Active: active (running)\n", ""
        if argv[1] == "is-active":
            return (0 if self.active == "active" else 3), self.active + "\n", ""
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
    assert ["systemctl", "is-active", "--", "smbd.service"] in fake.calls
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
    fake = Fake(active="failed", restart_rc=1)
    rc, out = go(["unit=smbd"], fake)
    assert rc == 0
    assert re.search(r"^fail \[restart\] .*smbd\.service.*failed", out, re.M)
    assert "Failed to restart" in out


def test_inactive_after_restart_is_fail():
    rc, out = go(["unit=smbd"], Fake(active="inactive"))
    assert re.search(r"^fail \[restart\] .*inactive", out, re.M)

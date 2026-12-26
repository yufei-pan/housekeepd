"""The unit-status evidence tool (housekeepd/tools/unit-status/run), with a fake systemctl."""
import io
import re

import pytest

from hk_testlib import load_run

mod = load_run("unit-status")


class Fake:
    def __init__(self, rc=0, out="", err=""):
        self.calls, self.rc, self.out, self.err = [], rc, out, err

    def __call__(self, argv, timeout=10):
        self.calls.append(list(argv))
        return self.rc, self.out, self.err


def go(argv, fake):
    out = io.StringIO()
    rc = mod.main(argv, run=fake, out=out)
    return rc, out.getvalue()


def test_unit_status_runs_systemctl_status_read_only():
    fake = Fake(0, "● smbd.service - Samba\n     Active: active (running)\n")
    rc, out = go(["unit=smbd"], fake)
    assert rc == 0 and fake.calls == [["systemctl", "status", "--no-pager", "--full", "-n", "30", "--", "smbd"]]
    assert out.startswith("`smbd` is active") and "```log" in out and "Active: active (running)" in out
    assert "```status" not in out


def test_unit_status_reports_inactive_and_missing():
    rc, out = go(["unit=frps.service"], Fake(3, "× frps.service - FRP\n     Active: failed (Result: exit-code)\n"))
    assert rc == 0 and out.startswith("`frps.service` is not running (systemctl status exit 3)")
    assert "Active: failed" in out
    rc, out = go(["unit=nosuch"], Fake(4, "", "Unit nosuch.service could not be found.\n"))
    assert rc == 0 and out.startswith("`nosuch` is not a known unit (systemctl status exit 4)")
    assert "could not be found" in out and "```status" not in out


def test_unit_status_failing_otherwise_is_exit_1(capsys):
    rc, out = go(["unit=smbd"], Fake(1, "● smbd.service - Samba\n     Active: inactive (dead)\n"))
    assert rc == 0 and out.startswith("`smbd` is not running (systemctl status exit 1)")
    for code in (1, 2):    # nothing printed: systemctl could not look (a template, a bus failure), not "not running"
        rc, out = go(["unit=getty@"], Fake(code, "", "Failed to get properties: Access denied\n"))
        assert rc == 1 and out == "" and "Access denied" in capsys.readouterr().err
    assert go(["unit=smbd"], Fake(124))[0] == 1
    assert go(["unit=smbd"], Fake(127, "", "systemctl: not found"))[0] == 1
    assert "unit-status:" in capsys.readouterr().err


@pytest.mark.parametrize("argv", [["unit=--now"], ["unit=-x"], ["unit=a b"], ["unit=a/b"], ["unit=$(x)"], ["unit="], [],
                                  ["--now"], ["unit=a\nb"]])
def test_unit_status_refuses_option_like_names(argv, capsys):
    fake = Fake()
    rc, out = go(argv, fake)
    assert rc == 2 and fake.calls == [] and out == ""
    assert "unit-status:" in capsys.readouterr().err


def test_unit_status_output_is_capped_and_one_block():
    body = "".join("line %d ````\n" % i for i in range(500)) + "z" * 5000 + "\n"
    rc, out = go(["unit=docker"], Fake(0, body))
    m = re.search(r"^(`{3,})log[^\n]*\n(.*?)\n\1$", out, re.S | re.M)
    lines = m.group(2).split("\n")
    assert rc == 0 and len(m.group(1)) == 5 and len(lines) == 201 and lines[-1] == "(… 301 more lines)"


def test_a_word_across_the_cut_of_a_long_line_goes_whole():
    """The last lines are the unit's journal's: a part of a key there would be known by no rule of the redaction."""
    rc, out = go(["unit=docker"], Fake(0, "w " * 480 + "K" * 100 + " after\n"))
    assert rc == 0 and "w w…\n" in out and "K" not in out

"""The update-retry fix tool (housekeepd/tools/update-retry/run), with a fake systemctl and journalctl: the step
hand-off file is written just before the start, holds exactly the unit, the time and the steps, and is gone after."""
import contextlib
import io
import json
import os
import signal
import stat
import subprocess
import sys

import pytest

from hk_testlib import HK, load_run, wait_until

mod = load_run("update-retry")
NOW = 1_800_000_000
STEPS = ["app (all hosts)", "demo-cli (user)"]


class Fake:
    """systemctl and journalctl. `active`: ActiveState before the start; `result`: Result after it; `journal`: the
    new run's journal; `reads`: the update script reads and deletes the hand-off file, as a site script does."""

    def __init__(self, only, active="inactive", result="success", journal="", start_rc=0, reads=False, show_rc=0,
                 invocation="abc", skipped=False, err=None, prev="prev", show_rc_after=0):
        self.only, self.active, self.result, self.journal = only, active, result, journal
        self.start_rc, self.reads, self.show_rc, self.invocation = start_rc, reads, show_rc, invocation
        self.journalctl_rc = 0
        self.log_rc, self.older = 0, None    # the run's own journal read's exit; what `-u` answers (None: as the run's)
        self.prev, self.show_rc_after = prev, show_rc_after    # prev: the InvocationID before any start ("" never ran)
        self.skipped, self.err, self.ran = skipped, err, False    # skipped: the start makes no new run (id unchanged)
        self.printed = ""    # what the script's only_read printed to the journal
        self.own = "Finished Daily update.\n"    # systemd's own lines about a run, all there is for one that logged nothing
        self.calls, self.seen = [], None    # seen: the hand-off file's text and mode when the unit started

    def __call__(self, argv, timeout=10):
        self.calls.append((list(argv), timeout))
        if argv[:2] == ["systemctl", "show"]:
            if self.show_rc or (self.ran and self.show_rc_after):
                return self.show_rc or self.show_rc_after, "", "Failed to connect to bus"
            props = {"ActiveState": self.active, "Result": self.result,
                     "InvocationID": self.invocation if self.ran else self.prev}
            wanted = [p for i, a in enumerate(argv) if a == "-p" for p in argv[i + 1].split(",")]
            return 0, "".join("%s=%s\n" % (p, props.get(p, "")) for p in wanted), ""
        if argv[:2] == ["systemctl", "start"]:
            self.ran = not self.skipped
            if os.path.exists(self.only):
                self.seen = (open(self.only).read(), stat.S_IMODE(os.stat(self.only).st_mode))
                if self.reads:    # takes the file and says so, as the site script does
                    steps = self.seen[0].splitlines()[2:]
                    self.printed = "== retry of: %s\n" % ", ".join(steps)
                    os.unlink(self.only)
            if self.err is not None:
                return self.start_rc, "", self.err
            return self.start_rc, "", "" if self.start_rc == 0 else "Job for update.service failed.\n"
        if argv[0] == "journalctl":
            text = self.printed + self.journal
            exact = [a[len("MESSAGE="):] for a in argv if a.startswith("MESSAGE=")]
            if exact:    # the exact-message lookup of one line in the run's invocation, whatever its length
                return self.journalctl_rc, ("%s\n" % exact[0]) if exact[0] in text.split("\n") else "", ""
            if argv[1] == "-u" and self.older is not None:
                return 0, self.older, ""
            if argv[1].startswith("_SYSTEMD_INVOCATION_ID="):
                return self.log_rc, "" if self.log_rc else text or self.own, ""
            return 0, text, ""
        return 127, "", "not found"

    def started(self):
        return [(a, t) for a, t in self.calls if a[:2] == ["systemctl", "start"]]


def go(argv, fake, tmp_path, rules=None, updater=None):
    out = io.StringIO()
    rc = mod.main(argv, run=fake, out=out, now=NOW, only_file=fake.only,
                  rules_file=rules or str(tmp_path / "no-rules.txt"),
                  reboot_updater=updater or str(tmp_path / "no-updater"))
    return rc, out.getvalue()


@pytest.fixture(autouse=True)
def host(monkeypatch):
    monkeypatch.setenv("HK_HOST", "vps")


def steps_arg(steps):
    return "steps=" + json.dumps(steps, ensure_ascii=False, separators=(",", ":"))


def test_retry_writes_the_handoff_then_starts_then_removes_it(tmp_path):
    only = str(tmp_path / "update-only")
    fake = Fake(only, reads=True)    # the script took it, as the README says it must
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
    assert rc == 0
    assert fake.seen == ("update.service\n%d\napp (all hosts)\ndemo-cli (user)\n" % NOW, 0o600)
    assert fake.started() == [(["systemctl", "start", "--", "update.service"], 85 * 60)]
    assert not os.path.exists(only) and os.listdir(str(tmp_path)) == []    # no temp file left either
    assert "ok [retry] update.service ended success" in out


def test_the_questions_about_the_unit_and_its_new_run_name_them(tmp_path):
    """The stand-in answers for any unit and any run. `systemctl show` with no unit answers for systemd itself, so a running
    update would be started again; the hand-off's line asked for without the run's id would be found in an older run's
    journal, and without `-o cat` journalctl prints "-- No entries --": an `ok` for a run that did every step."""
    fake = Fake(str(tmp_path / "only"), reads=True)
    assert "ok [retry]" in go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)[1]
    asked, line = [a for a, _ in fake.calls], "MESSAGE=== retry of: app (all hosts), demo-cli (user)"
    assert [a for a in asked if a[1] == "show"] == [
        ["systemctl", "show", "-p", "ActiveState,InvocationID", "--", "update.service"],
        ["systemctl", "show", "-p", "Result,InvocationID", "--", "update.service"]]
    assert [a for a in asked if line in a] == [
        ["journalctl", "_SYSTEMD_INVOCATION_ID=abc", line, "-o", "cat", "-n", "1", "--no-pager"]]


@pytest.mark.parametrize("where", ["no folder", "disk full"])
def test_a_hand_off_that_cant_be_written_starts_nothing_and_leaves_nothing(tmp_path, monkeypatch, where):
    """Started without its file, the update would run every step, not the failed ones."""
    folder = tmp_path / "run"
    if where == "disk full":
        def full(*a, **k):
            raise OSError(28, "No space left on device")
        monkeypatch.setattr(os, "replace", full)
        folder.mkdir()
    fake = Fake(str(folder / "only"))
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
    assert rc == 0 and fake.started() == [] and "fail [retry] could not write the step hand-off %s: " % fake.only in out
    assert not folder.exists() or os.listdir(str(folder)) == []


@pytest.mark.parametrize("start_rc, result, words", [
    (1, "success", "systemctl start update.service exited 1: Job for update.service failed."),
    (0, "exit-code", "update.service ended 'exit-code'")])
def test_the_start_and_the_result_must_both_be_good(tmp_path, start_rc, result, words):
    """Either one alone says the update failed."""
    fake = Fake(str(tmp_path / "only"), start_rc=start_rc, result=result, reads=True)
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
    assert rc == 0 and "fail [retry] " + words in out and "ok [retry]" not in out


def test_retry_fails_when_the_script_never_took_the_handoff(tmp_path):
    only = str(tmp_path / "update-only")
    # a script that never reads the file, or ignored a stale one, prints no `== retry of:` line: every step ran
    fake = Fake(only, journal="== app (all hosts)\n== demo-cli (user)\n")
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
    assert rc == 0 and not os.path.exists(only) and fake.seen is not None
    assert "fail [retry] the update script did not take the step hand-off, so every step ran" in out
    assert "ok [retry]" not in out
    fake = Fake(only, journal="== retry of: app (all hosts)\n")    # another list of steps is not this hand-off
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
    assert "fail [retry] the update script did not take the step hand-off" in out
    long = "".join("line %d\n" % i for i in range(2500))    # a long journal is no excuse: the line is looked up
    rc, out = go(["unit=update.service", steps_arg(STEPS)], Fake(only, journal=long), tmp_path)
    assert "fail [retry] the update script did not take the step hand-off, so every step ran" in out
    rc, out = go(["unit=update.service", steps_arg(STEPS)], Fake(only, journal=long, reads=True), tmp_path)
    assert "ok [retry] update.service ended success" in out    # taken, whatever the journal's length
    fake = Fake(only, invocation="")    # no invocation id: not confirmed, no ok
    fake.older = "== app (all hosts)\nFinished Daily update.\n"    # the unit's last lines, which say nothing about this run
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
    assert "note [retry] could not tell whether the step hand-off was taken" in out and "ok [retry]" not in out
    fake = Fake(only, reads=True)
    fake.journalctl_rc = 1    # journalctl failed
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
    assert "note [retry] could not tell whether the step hand-off was taken" in out
    fake = Fake(only, result="exit-code", journal="== app (all hosts)\n", start_rc=1)    # a failed run keeps its text
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
    assert "fail [retry] update.service ended 'exit-code'; the step hand-off was not taken" in out
    assert "every step ran" not in out
    fake = Fake(only, result="exit-code", journal="!! app (all hosts) failed\n", start_rc=1)
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
    assert "failed again at app (all hosts); the step hand-off was not taken" in out
    rc, out = go(["unit=apt-daily-upgrade.service", steps_arg(STEPS)], Fake(only), tmp_path)    # no hand-off: no line
    assert "ok [retry] apt-daily-upgrade.service ended success" in out


def test_retry_reports_a_start_that_made_no_new_run(tmp_path):
    only = str(tmp_path / "update-only")
    old = "== retry of: app (all hosts), demo-cli (user)\n!! demo-cli (user) failed\n"    # the previous run's journal
    # a Condition* not met: rc 0, Result and journal are the previous run's
    for result, journal in (("success", "== retry of: app (all hosts), demo-cli (user)\n"), ("exit-code", old)):
        fake = Fake(only, result=result, journal=journal, reads=True, skipped=True)
        rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
        assert rc == 0 and not os.path.exists(only)
        assert "fail [retry] update.service did not run: systemd skipped the start (a condition is not met)" in out
        assert "ok [retry]" not in out and "```log" not in out and "failed again" not in out
        assert not any(a[0] == "journalctl" for a, _ in fake.calls)    # the old journal is never read
    # a refused start (masked): rc != 0 with systemctl's own message
    fake = Fake(only, start_rc=1, skipped=True, err="Failed to start update.service: Unit update.service is masked.\n")
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
    assert ("fail [retry] systemctl start update.service exited 1: Failed to start update.service: "
            "Unit update.service is masked.") in out
    assert "hand-off was not taken" not in out and not any(a[0] == "journalctl" for a, _ in fake.calls)
    fake = Fake(only, skipped=True)    # a whole unit, no hand-off: the same
    rc, out = go(["unit=apt-daily-upgrade.service"], fake, tmp_path)
    assert "fail [retry] apt-daily-upgrade.service did not run: systemd skipped the start" in out


def test_retry_reports_the_skipped_start_of_a_unit_that_never_ran(tmp_path):
    """No InvocationID before and none after: still no new run, a `fail`, and the (empty) journal is never read."""
    only = str(tmp_path / "update-only")
    fake = Fake(only, prev="", invocation="", skipped=True, reads=True)
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
    assert rc == 0 and not os.path.exists(only)
    assert "fail [retry] update.service did not run: systemd skipped the start (a condition is not met)" in out
    assert "ok [retry]" not in out and not any(a[0] == "journalctl" for a, _ in fake.calls)


@pytest.mark.parametrize("prev", ["prev", ""], ids=["ran before", "never ran"])
def test_a_start_that_waits_behind_another_job_says_so_and_shows_no_older_run(tmp_path, prev):
    """The start's time is up and the unit has no new id, so its run has not begun: the journal and Result are the last
    run's, and the Updates card judges ours when it comes."""
    fake = Fake(str(tmp_path / "only"), journal="!! demo-cli (user) failed\n", start_rc=124, skipped=True, prev=prev)
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
    assert rc == 0 and not os.path.exists(fake.only) and not [a for a, _ in fake.calls if a[0] == "journalctl"]
    assert out == ("```status\nnote [retry] update.service has not started after 85 min: it waits behind another job; the "
                   "Updates card will judge it\n```\n")


@pytest.mark.parametrize("silent, out_of_time", [
    ("systemctl show update.service", "has not ended after 85 min, and systemd gave no answer about it"),
    ("journalctl for update.service's log", "is still running after 85 min"),    # systemctl had named the new run
])
@pytest.mark.parametrize("start_rc, want", [
    (0, "note [retry] systemctl start update.service exited 0, but {silent} gave no answer after it, so the run is not "
        "confirmed; the Updates card will judge it"),
    (1, "fail [retry] systemctl start update.service exited 1: Job for update.service failed."),
    (124, "note [retry] update.service {out_of_time}; the Updates card will judge it"),
])
def test_a_read_after_the_start_with_no_answer_leaves_the_verdict_to_the_start(tmp_path, silent, out_of_time, start_rc,
                                                                               want):
    """The start ran, but the unit's state or its new run's journal can't be read afterwards (rc 1 or run_cmd's 124):
    the start's own exit decides, never an `ok`, and no step is named, though the unit's last 400 lines hold an older
    run's failed step. A start that ran out of time reads "still running" only where systemd answered."""
    only = str(tmp_path / "update-only")
    for rc in (1, 124):
        fake = Fake(only, result="exit-code" if start_rc == 1 else "success", journal="!! demo-cli (user) failed\n",
                    start_rc=start_rc, reads=True)
        fake.older = "!! old-step failed\n"
        if silent.startswith("systemctl"):
            fake.show_rc_after = rc
        else:
            fake.log_rc = rc
        code, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
        assert code == 0 and len(fake.started()) == 1 and not os.path.exists(only)
        assert out == "```status\n%s\n```\n" % want.format(silent=silent, out_of_time=out_of_time)
        assert not [a for a, _ in fake.calls if a[:2] == ["journalctl", "-u"]]


@pytest.mark.parametrize("own, log", [
    ("Failed to start Daily update.\n", "```log apt-daily-upgrade.service, last 40 journal lines\nFailed to start Daily "
     "update.\n```\n\n"),
    ("", ""),
], ids=["systemd's own lines", "not even those: the journal lost them"])
def test_a_new_run_that_logged_nothing_names_no_step_of_an_older_run(tmp_path, own, log):
    """The new run failed before it logged while the unit's last 400 lines hold an older run's failed step: the report names
    no step, and those lines are never read."""
    only = str(tmp_path / "update-only")
    fake = Fake(only, result="exit-code", journal="", start_rc=1)
    fake.older, fake.own = "!! old-step failed\n", own
    code, out = go(["unit=apt-daily-upgrade.service"], fake, tmp_path)
    assert code == 0 and out == log + "```status\nfail [retry] apt-daily-upgrade.service ended 'exit-code'\n```\n"
    assert not [a for a, _ in fake.calls if a[:2] == ["journalctl", "-u"]]


def test_a_journal_that_lost_the_run_cannot_say_the_hand_off_was_not_taken(tmp_path):
    only = str(tmp_path / "update-only")
    fake = Fake(only, journal="")    # the unit ran and ended well; not one line of the run can be read back
    fake.own = ""
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
    assert rc == 0 and fake.seen is not None
    assert "note [retry] could not tell whether the step hand-off was taken" in out
    assert "did not take" not in out and "ok [retry]" not in out


def test_retry_does_not_start_when_systemctl_does_not_answer(tmp_path):
    only = str(tmp_path / "update-only")
    fake = Fake(only, show_rc=124)
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
    assert rc == 0 and fake.started() == [] and fake.seen is None and not os.path.exists(only)
    assert "note [retry] systemctl did not answer, so nothing was started; the Updates card will judge it" in out
    assert "fail" not in out


def test_retry_removes_the_handoff_when_the_start_raises(tmp_path):
    only = str(tmp_path / "update-only")

    class Boom(Fake):
        def __call__(self, argv, timeout=10):
            if argv[:2] == ["systemctl", "start"]:
                raise KeyboardInterrupt    # the tool is stopped mid-start
            return super().__call__(argv, timeout)

    with pytest.raises(KeyboardInterrupt):
        go(["unit=update.service", steps_arg(STEPS)], Boom(only), tmp_path)
    assert not os.path.exists(only)


def test_the_program_itself_removes_the_hand_off_when_it_is_stopped(tmp_path):
    """The runner starts the file, and stops it with a SIGTERM at the tool's time limit. PATH holds only a made-up systemctl
    whose start waits; the program is the tool's own but for where the hand-off goes."""
    fake, only, waits = tmp_path / "systemctl", tmp_path / "only", tmp_path / "waits"
    fake.write_text('#!%s\nimport sys, time\nif sys.argv[1] == "start":\n    open(%r, "w").close()\n    time.sleep(60)\n'
                    'print("ActiveState=inactive\\nInvocationID=a")\n' % (sys.executable, str(waits)))
    fake.chmod(0o755)
    code = ("import runpy, sys, hktool\nhktool.ONLY_FILE = sys.argv.pop(1)\nsys.argv.pop(0)\n"
            "runpy.run_path(sys.argv[0], run_name='__main__')")
    p = subprocess.Popen([sys.executable, "-c", code, str(only), str(HK / "tools" / "update-retry" / "run"), "unit=update.service",
                          steps_arg(STEPS)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
                         env={"PATH": str(tmp_path), "PYTHONPATH": str(HK / "tools" / "_lib"), "HK_HOST": "vps"})
    try:
        wait_until(lambda: waits.exists() or p.poll() is not None)
        assert only.exists(), p.communicate()
        p.terminate()
        assert p.wait(30) == 143 and not only.exists()
    finally:
        with contextlib.suppress(ProcessLookupError):    # the made-up systemctl; the process group is this test's own
            os.killpg(p.pid, signal.SIGKILL)
        p.communicate()


def test_retry_with_no_steps_writes_no_file(tmp_path):
    only = str(tmp_path / "update-only")
    for argv in (["unit=apt-daily-upgrade.service"], ["unit=dnf-automatic.service", "steps=[]"],
                 ["unit=apt-daily-upgrade.service", steps_arg(["pkg"])]):    # a whole unit reads no hand-off
        fake = Fake(only)
        rc, out = go(argv, fake, tmp_path)
        assert rc == 0 and fake.seen is None and len(fake.started()) == 1 and "ok [retry]" in out
    rules = tmp_path / "rules.txt"
    rules.write_text("whole vps update.service\n")
    fake = Fake(only)
    rc, out = go(["unit=update.service", "steps="], fake, tmp_path, rules=str(rules))
    assert rc == 0 and fake.seen is None and len(fake.started()) == 1


def test_retry_refuses_a_running_unit_and_a_refused_host(tmp_path):
    only = str(tmp_path / "update-only")
    for state in ("active", "activating"):
        fake = Fake(only, active=state)
        rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
        assert rc == 0 and fake.started() == [] and fake.seen is None and not os.path.exists(only)
        assert ("note [retry] update.service is running now, so nothing was started; the Updates card will judge "
                "it") in out and "fail" not in out
    rules = tmp_path / "rules.txt"
    rules.write_text("skip VPS update.service demo-cli (user)\n")
    fake = Fake(only)
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path, rules=str(rules))
    assert rc == 0 and fake.calls == [] and "fail [retry] a site rule skips retries when demo-cli (user) fails" in out
    fake = Fake(only)
    rc, out = go(["unit=update.service"], fake, tmp_path)    # no step and no whole line
    assert rc == 0 and fake.calls == [] and "fail [retry] no failed step was named" in out
    updater = tmp_path / "updater"
    updater.write_text("#!/bin/sh\n")
    updater.chmod(0o755)
    fake = Fake(only)
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path, updater=str(updater))
    assert rc == 0 and fake.calls == [] and "fail [retry] this host's update ends with a reboot" in out
    rules.write_text("skip vps\n")
    fake = Fake(only)
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path, rules=str(rules))
    assert rc == 0 and fake.calls == [] and "fail [retry] the retry rules can't be read: rules.txt line 1" in out


def test_retry_reports_steps_that_failed_again(tmp_path):
    only = str(tmp_path / "update-only")
    journal = "== retry of: app (all hosts), demo-cli (user)\n!! demo-cli (user) failed\n  FAILED  demo-cli (user)\n"
    fake = Fake(only, result="exit-code", journal=journal, start_rc=1)
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
    assert rc == 0 and not os.path.exists(only)
    assert "fail [retry] update.service ended 'exit-code': failed again at demo-cli (user)" in out
    assert "```log" in out and "!! demo-cli (user) failed" in out    # the new run's journal, for the case
    fake = Fake(only, result="exit-code", journal="== retry of: x\nerror: no step named x\n", start_rc=1)
    rc, out = go(["unit=update.service", steps_arg(["x"])], fake, tmp_path)
    assert "fail [retry] update.service ended 'exit-code'\n" in out
    fake = Fake(only, start_rc=124)    # cut off: the unit runs on, and the finding decides
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
    assert rc == 0 and "note [retry] update.service is still running after 85 min" in out
    assert not os.path.exists(only)


@pytest.mark.parametrize("argv", [
    ["unit=update.service", "steps=app"],    # not JSON
    ["unit=update.service", 'steps=["a\\u0007b"]'],
    ["unit=update.service", 'steps=["a\\ud800b"]'],    # a lone surrogate can't be written to the file
    ["unit=update.service", "steps=" + "[" * 100000],    # nested past the parser's depth
    ["unit=update.service", steps_arg(["s%d" % i for i in range(11)])],
    ["unit=update.service", steps_arg(["x" * 121])],
    ["unit=smbd.service", steps_arg(STEPS)],    # never an arbitrary unit
    ["unit=--now"],
    [],
])
def test_retry_bad_steps_exit_2(argv, tmp_path, capsys):
    fake = Fake(str(tmp_path / "update-only"))
    rc, out = go(argv, fake, tmp_path)
    assert rc == 2 and out == "" and fake.calls == [] and "update-retry: " in capsys.readouterr().err


def test_unit_name_is_tolerant_of_case_and_spaces(tmp_path):
    fake = Fake(str(tmp_path / "update-only"))
    rc, out = go(["unit= Update.Service ", steps_arg(STEPS)], fake, tmp_path)
    assert rc == 0 and fake.started()[0][0][-1] == "update.service"


# -- release: the Updates card's Upgrade now on a held container (README "Holding a container back") -------------------

HELD = "2000000000\t2031-06-10\t2031-06-10\t%s\tcopy the settings out first\n"
UPGRADE = ["unit=update.service", steps_arg(["docker containers"])]


class Watching(Fake):
    """Fake, and what the hold file said when the unit started."""

    def __init__(self, only, hold, **kw):
        super().__init__(only, reads=True, **kw)
        self.hold, self.at_start = hold, None

    def __call__(self, argv, timeout=10):
        if argv[:2] == ["systemctl", "start"]:
            self.at_start = open(self.hold).read() if os.path.exists(self.hold) else None
        return super().__call__(argv, timeout)


def upgrade(tmp_path, fake, release, rules=None, updater=None, lock=None, unit_step=UPGRADE):
    out = io.StringIO()
    rc = mod.main(unit_step + ["release=" + release], run=fake, out=out, now=NOW, only_file=fake.only,
                  rules_file=rules or str(tmp_path / "no-rules.txt"), reboot_updater=updater or str(tmp_path / "no-updater"),
                  hold_file=str(tmp_path / "hold"), hold_lock=lock or str(tmp_path / "hold.lock"))
    return rc, out.getvalue()


def test_upgrade_now_removes_that_line_before_the_start_and_the_other_holds_stay(tmp_path):
    (tmp_path / "hold").write_text(HELD % "bot-core" + HELD % "web")
    fake = Watching(str(tmp_path / "only"), str(tmp_path / "hold"))
    rc, out = upgrade(tmp_path, fake, "bot-core")
    assert rc == 0 and "ok [retry] update.service ended success" in out and "released the hold on bot-core" in out
    assert fake.at_start == HELD % "web"    # the run that follows obeys every other hold
    assert fake.seen[0] == "update.service\n%d\ndocker containers\n" % NOW    # and reruns only the step that held it


def test_upgrade_now_with_no_line_left_still_runs_the_step(tmp_path):
    fake = Watching(str(tmp_path / "only"), str(tmp_path / "hold"))
    rc, out = upgrade(tmp_path, fake, "bot-core")
    assert rc == 0 and "bot-core had no hold to release" in out and len(fake.started()) == 1


def test_upgrade_now_while_the_unit_runs_releases_nothing(tmp_path):
    (tmp_path / "hold").write_text(HELD % "bot-core")
    fake = Watching(str(tmp_path / "only"), str(tmp_path / "hold"), active="activating")
    rc, out = upgrade(tmp_path, fake, "bot-core")
    assert rc == 0 and fake.started() == [] and "note [retry]" in out
    assert (tmp_path / "hold").read_text() == HELD % "bot-core"


def test_a_hold_file_that_cant_be_read_starts_nothing(tmp_path):
    (tmp_path / "hold").mkdir()    # a folder where the file should be: it can't be read
    fake = Watching(str(tmp_path / "only"), str(tmp_path / "hold"))
    rc, out = upgrade(tmp_path, fake, "bot-core")
    assert rc == 0 and fake.started() == [] and "fail [retry] could not release the hold on bot-core" in out


def test_a_release_whose_lock_cant_be_taken_starts_nothing_and_keeps_every_line(tmp_path):
    """The lock's folder is missing, so release_hold fails and the hold file is left as it was."""
    (tmp_path / "hold").write_text(HELD % "bot-core" + HELD % "web")
    fake = Watching(str(tmp_path / "only"), str(tmp_path / "hold"))
    rc, out = upgrade(tmp_path, fake, "bot-core", lock=str(tmp_path / "no-folder" / "hold.lock"))
    assert rc == 0 and fake.started() == [] and "fail [retry] could not release the hold on bot-core" in out
    assert (tmp_path / "hold").read_text() == HELD % "bot-core" + HELD % "web" and not os.path.exists(fake.only)


def test_a_release_whose_rewrite_fails_starts_nothing_and_leaves_the_file_as_it_was(tmp_path, monkeypatch):
    """The rename of the new hold file onto the old one raises (a full or failing disk): the release is a `fail`, nothing
    is started, the old file is as it was, and no temp file is left beside it."""
    path = tmp_path / "hold"
    path.write_text(HELD % "bot-core" + HELD % "web")
    real = os.replace

    def replace(src, dst, *a, **kw):
        if str(dst) == str(path):
            raise OSError(28, "No space left on device")
        return real(src, dst, *a, **kw)

    monkeypatch.setattr(os, "replace", replace)
    fake = Watching(str(tmp_path / "only"), str(path))
    rc, out = upgrade(tmp_path, fake, "bot-core")
    assert rc == 0 and fake.started() == [] and "fail [retry] could not release the hold on bot-core" in out
    assert "No space left on device" in out
    assert path.read_text() == HELD % "bot-core" + HELD % "web" and not os.path.exists(fake.only)
    assert sorted(os.listdir(str(tmp_path))) == ["hold", "hold.lock"]


def test_a_refused_upgrade_now_keeps_the_hold(tmp_path):
    """A site rule, a host whose update reboots it, a unit whose state systemctl did not give: each refusal comes
    before the release, so the container stays held."""
    (tmp_path / "hold").write_text(HELD % "bot-core")
    rules = tmp_path / "rules.txt"
    rules.write_text("skip vps update.service docker containers\n")
    fake = Watching(str(tmp_path / "only"), str(tmp_path / "hold"))
    rc, out = upgrade(tmp_path, fake, "bot-core", rules=str(rules))
    assert rc == 0 and fake.calls == [] and "fail [retry] a site rule skips retries when docker containers fails" in out
    assert (tmp_path / "hold").read_text() == HELD % "bot-core"
    updater = tmp_path / "updater"
    updater.write_text("#!/bin/sh\n")
    updater.chmod(0o755)
    fake = Watching(str(tmp_path / "only"), str(tmp_path / "hold"))
    rc, out = upgrade(tmp_path, fake, "bot-core", updater=str(updater))
    assert rc == 0 and fake.calls == [] and "fail [retry] this host's update ends with a reboot" in out
    assert (tmp_path / "hold").read_text() == HELD % "bot-core"
    fake = Watching(str(tmp_path / "only"), str(tmp_path / "hold"), show_rc=1)    # systemctl gives no state
    rc, out = upgrade(tmp_path, fake, "bot-core")
    assert rc == 0 and fake.started() == [] and "note [retry] systemctl did not answer" in out
    assert (tmp_path / "hold").read_text() == HELD % "bot-core"


@pytest.mark.parametrize("unit", ["apt-daily-upgrade.service", "dnf-automatic.service"])
def test_release_goes_only_with_the_unit_that_reads_the_hold_file(tmp_path, unit, capsys):
    """Only update.service's run obeys holds: with another unit the line would go and that run would update no
    container. Exit 2, the file as it was, nothing started."""
    (tmp_path / "hold").write_text(HELD % "bot-core")
    fake = Watching(str(tmp_path / "only"), str(tmp_path / "hold"))
    rc, out = upgrade(tmp_path, fake, "bot-core", unit_step=["unit=" + unit])
    assert rc == 2 and out == "" and fake.calls == []
    assert "release= goes only with unit=update.service" in capsys.readouterr().err
    assert (tmp_path / "hold").read_text() == HELD % "bot-core"


def test_release_with_update_service_in_any_case_is_still_taken(tmp_path):
    (tmp_path / "hold").write_text(HELD % "bot-core")
    fake = Watching(str(tmp_path / "only"), str(tmp_path / "hold"))
    rc, out = upgrade(tmp_path, fake, "bot-core", unit_step=["unit= Update.Service ", UPGRADE[1]])
    assert rc == 0 and "released the hold on bot-core" in out and not (tmp_path / "hold").exists()


@pytest.mark.parametrize("silent", ["systemctl show update.service", "journalctl for update.service's log"])
def test_a_read_with_no_answer_after_an_upgrade_now_still_says_it_released_the_hold(tmp_path, silent):
    """The start's own exit decides the verdict, and the report still says the line was removed."""
    (tmp_path / "hold").write_text(HELD % "bot-core" + HELD % "web")
    fake = Watching(str(tmp_path / "only"), str(tmp_path / "hold"))
    if silent.startswith("systemctl"):
        fake.show_rc_after = 1
    else:
        fake.log_rc = 1
    rc, out = upgrade(tmp_path, fake, "bot-core")
    assert rc == 0 and len(fake.started()) == 1 and (tmp_path / "hold").read_text() == HELD % "web"
    assert out.startswith("released the hold on bot-core\n") and "note [retry] systemctl start update.service exited 0, " \
        "but %s gave no answer after it" % silent in out


@pytest.mark.parametrize("release", ["bot,core", "bot core", "-x", "b"])
def test_a_release_that_is_no_container_name_exits_2(tmp_path, release, capsys):
    fake = Fake(str(tmp_path / "only"))
    rc, out = upgrade(tmp_path, fake, release)
    assert rc == 2 and out == "" and fake.calls == [] and "release=" in capsys.readouterr().err


def test_release_is_marked_never_the_safe_lists():
    from hkcore.toolspec import load_tools
    from hk_testlib import HK
    tool = load_tools(HK / "tools", ["hub"], "hub")["update-retry"]
    assert tool.error is None and tool.auto and tool.params["release"].auto is False
    assert tool.params["steps"].auto and tool.params["unit"].auto


def test_the_confirm_of_upgrade_now_names_the_container():
    from hkcore.toolspec import fix_label, load_tools
    from hk_testlib import HK
    tool = load_tools(HK / "tools", ["hub"], "hub")["update-retry"]
    ask = lambda **args: fix_label(tool, tool.name, {"unit": "update.service", **args}, cut=False)
    assert ask(steps='["compose"]', release="web-db") == "Run the update steps again (update.service), release web-db"
    assert ask(steps='["compose"]') == "Run the update steps again (update.service)"    # a plain Retry

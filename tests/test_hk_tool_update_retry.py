"""The update-retry fix tool (housekeepd/tools/update-retry/run), with a fake systemctl and journalctl: the step
hand-off file is written just before the start, holds exactly the unit, the time and the steps, and is gone after."""
import io
import json
import os
import stat

import pytest

from hk_testlib import load_run

mod = load_run("update-retry")
NOW = 1_800_000_000
STEPS = ["app (all hosts)", "demo-cli (user)"]


class Fake:
    """systemctl and journalctl. `active`: ActiveState before the start; `result`: Result after it; `journal`: the
    new run's journal; `reads`: the update script reads and deletes the hand-off file, as a site script does."""

    def __init__(self, only, active="inactive", result="success", journal="", start_rc=0, reads=False):
        self.only, self.active, self.result, self.journal = only, active, result, journal
        self.start_rc, self.reads = start_rc, reads
        self.calls, self.seen = [], None    # seen: the hand-off file's text and mode when the unit started

    def __call__(self, argv, timeout=10):
        self.calls.append((list(argv), timeout))
        if argv[:2] == ["systemctl", "show"]:
            props = {"ActiveState": self.active, "Result": self.result, "InvocationID": "abc"}
            wanted = [p for i, a in enumerate(argv) if a == "-p" for p in argv[i + 1].split(",")]
            return 0, "".join("%s=%s\n" % (p, props.get(p, "")) for p in wanted), ""
        if argv[:2] == ["systemctl", "start"]:
            if os.path.exists(self.only):
                self.seen = (open(self.only).read(), stat.S_IMODE(os.stat(self.only).st_mode))
                if self.reads:
                    os.unlink(self.only)
            return self.start_rc, "", "" if self.start_rc == 0 else "Job for update.service failed.\n"
        if argv[0] == "journalctl":
            return 0, self.journal, ""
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
    fake = Fake(only)
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
    assert rc == 0
    assert fake.seen == ("update.service\n%d\napp (all hosts)\ndemo-cli (user)\n" % NOW, 0o600)
    assert fake.started() == [(["systemctl", "start", "--", "update.service"], 85 * 60)]
    assert not os.path.exists(only) and os.listdir(str(tmp_path)) == []    # no temp file left either
    assert "ok [retry] update.service ended success" in out
    fake = Fake(only, reads=True)    # the script took it: nothing left to remove, no error
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
    assert rc == 0 and "ok [retry]" in out and not os.path.exists(only)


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
        assert "fail [retry] update.service is running now" in out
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
    fake = Fake(only, result="exit-code", journal="error: no step named x\n", start_rc=1)
    rc, out = go(["unit=update.service", steps_arg(["x"])], fake, tmp_path)
    assert "fail [retry] update.service ended 'exit-code'\n" in out
    fake = Fake(only, start_rc=124)    # cut off: the unit runs on, and the finding decides
    rc, out = go(["unit=update.service", steps_arg(STEPS)], fake, tmp_path)
    assert rc == 0 and "note [retry] update.service is still running after 85 min" in out
    assert not os.path.exists(only)


@pytest.mark.parametrize("argv", [
    ["unit=update.service", "steps=app"],    # not JSON
    ["unit=update.service", 'steps=["a\\u0007b"]'],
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

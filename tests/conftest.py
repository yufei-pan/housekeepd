"""Puts housekeepd/ (for hkcore) and housekeepd/tools/_lib/ (for hktool) on sys.path. An Engine a test makes lists
the Claude Code sessions of a folder that doesn't exist, never the sessions of whoever runs the tests: a test that
wants some passes its own `claude_dir`. No test lists the kernel folder of the machine running it
(`/usr/lib/modules`): a test that wants one passes its own `modules_dir`."""
import os
from pathlib import Path
import sys

HK = Path(__file__).resolve().parents[1]
for p in (HK, HK / "tools" / "_lib", HK / "tests"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
os.environ["CLAUDE_CONFIG_DIR"] = "/nonexistent/hk-tests-claude"

import pytest


@pytest.fixture
def fake_llm():
    from hk_testlib import FakeLLM
    server = FakeLLM().start()
    yield server
    server.stop()


@pytest.fixture(autouse=True)
def no_host_kernel_folder(monkeypatch):
    """A test that lists /usr/lib/modules fails. The Updates card's pacman check lists it whenever a test leaves out its
    own modules_dir, and a test machine with no kernel folder (the Docker harness) would pass with the result unread.
    os.walk and glob list through os.scandir, so it is watched too."""
    def watch(list_dir):
        def guarded(path=None):
            if isinstance(path, (str, os.PathLike)) and os.path.normpath(os.fspath(path)) == "/usr/lib/modules":
                raise AssertionError("a test listed /usr/lib/modules, the kernel folder of the machine running it")
            return list_dir() if path is None else list_dir(path)
        return guarded

    monkeypatch.setattr(os, "listdir", watch(os.listdir))
    monkeypatch.setattr(os, "scandir", watch(os.scandir))


@pytest.fixture(autouse=True)
def fake_claude_script_errors():
    """A test whose fake Claude Code hit a script error fails, unless the test expects one: a fake that exits 3 looks
    like any failed turn to housekeepd, so the test's own assertions may never notice (a resend with no run scripted for
    it ended a case `failed` while the test passed on "idle"). It reads each fake's folder once, after the fixtures
    that end its processes and remove their folders have torn down (a fake in its own session that a fixture's kill
    can't reach may still log after it), so a fake belongs under `tmp_path`, never in a folder a fixture removes: a
    missing folder fails the test too, as a log nobody could read says nothing."""
    from hk_testlib import MADE_FAKES
    yield
    made = list(MADE_FAKES)
    MADE_FAKES.clear()
    expected = {f.dir for f in made if f.script_errors_expected}    # by folder: a replay (`play`) makes another FakeClaude
    gone, wrong = [], []
    for folder, fake in {f.dir: f for f in made}.items():    # and its log is read once, not once per FakeClaude
        if not folder.is_dir():
            gone.append("the fake Claude Code's folder was gone before its log was read: %s" % folder)
        elif folder not in expected:
            wrong += ["the fake Claude Code logged a script error (its script, or a bug in the fake): %s: %s"
                      % (folder, e) for e in fake.script_errors()]
    if gone or wrong:
        pytest.fail("; ".join(gone + wrong))

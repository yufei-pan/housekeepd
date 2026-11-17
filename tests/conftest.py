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
    own modules_dir, and a test machine with no kernel folder (the Docker harness) would pass with the result unread."""
    listdir = os.listdir

    def guarded(path=None):
        if isinstance(path, (str, os.PathLike)) and os.path.normpath(os.fspath(path)) == "/usr/lib/modules":
            raise AssertionError("a test listed /usr/lib/modules, the kernel folder of the machine running it")
        return listdir() if path is None else listdir(path)

    monkeypatch.setattr(os, "listdir", guarded)

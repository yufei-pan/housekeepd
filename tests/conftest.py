"""Puts housekeepd/ (for hkcore) and housekeepd/tools/_lib/ (for hktool) on sys.path. An Engine a test makes lists
the Claude Code sessions of a folder that doesn't exist, never the sessions of whoever runs the tests: a test that
wants some passes its own `claude_dir`."""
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

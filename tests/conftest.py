"""Puts housekeepd/ (for hkcore) and housekeepd/tools/_lib/ (for hktool) on sys.path."""
from pathlib import Path
import sys

HK = Path(__file__).resolve().parents[1]
for p in (HK, HK / "tools" / "_lib", HK / "tests"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import pytest


@pytest.fixture
def fake_llm():
    from hk_testlib import FakeLLM
    server = FakeLLM().start()
    yield server
    server.stop()

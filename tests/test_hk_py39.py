import ast
import subprocess

import pytest

from hk_testlib import HK, py39

TOOL_FILES = sorted(list((HK / "tools").glob("*/run")) + list((HK / "tools" / "_lib").glob("*.py")))


def test_tools_and_wrapper_compile_on_python_39(tmp_path):
    py = py39()
    if py is None:
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    files = [str(f) for f in TOOL_FILES]
    code = "import sys\nfor f in sys.argv[1:]:\n    compile(open(f).read(), f, 'exec')\n"
    script = tmp_path / "compile_all.py"
    script.write_text(code)
    r = subprocess.run([py, str(script)] + files, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    try:
        from hkcore import runner
    except ImportError:
        pytest.skip("hkcore.runner does not exist yet (Task 2)")
    wrapper = getattr(runner, "WRAPPER", None)
    if wrapper is None:
        pytest.skip("hkcore.runner has no WRAPPER yet")
    w = tmp_path / "wrapper.py"
    w.write_text(wrapper)
    r = subprocess.run([py, str(script), str(w)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_tools_parse_with_feature_version_39():
    assert TOOL_FILES, "tools/_lib/hktool.py should exist"
    for f in TOOL_FILES:
        ast.parse(f.read_text(), str(f), feature_version=(3, 9))

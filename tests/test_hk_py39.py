import ast
import subprocess

import pytest

from hk_testlib import HK, py39

TOOL_FILES = sorted(list((HK / "tools").glob("*/run")) + list((HK / "tools").glob("*/*.py"))
                    + list((HK / "tools" / "_lib" / "tomli").glob("*.py")))    # the vendored parser runs on 3.9 too


COMPILE_ALL = "import sys\nfor f in sys.argv[1:]:\n    compile(open(f).read(), f, 'exec')\n"


def compile_on_39(tmp_path, files):
    py = py39()
    if py is None:
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    script = tmp_path / "compile_all.py"
    script.write_text(COMPILE_ALL)
    r = subprocess.run([py, str(script)] + [str(f) for f in files], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_tools_compile_on_python_39(tmp_path):
    assert TOOL_FILES
    compile_on_39(tmp_path, TOOL_FILES)


def test_wrapper_compiles_on_python_39(tmp_path):
    try:
        from hkcore import runner
    except ImportError:
        pytest.skip("hkcore.runner is missing")
    wrapper = getattr(runner, "WRAPPER", None)
    if wrapper is None:
        pytest.skip("hkcore.runner has no WRAPPER yet")
    w = tmp_path / "wrapper.py"
    w.write_text(wrapper)
    compile_on_39(tmp_path, [w])


def test_tools_parse_with_feature_version_39():
    assert TOOL_FILES, "tools/_lib/hktool.py should exist"
    for f in TOOL_FILES:
        ast.parse(f.read_text(), str(f), feature_version=(3, 9))

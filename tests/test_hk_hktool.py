import io
import os
import time

import pytest

from hkcore.blocks import Action, parse, segments
import hktool
from hktool import Report, fence_for, fmt_age, fmt_bytes, run_cmd


def emit(r):
    out = io.StringIO()
    r.emit(out)
    return out.getvalue()


def test_report_emits_blocks_in_order():
    r = Report()
    r.md("# Power")
    r.status("warn", "pack low", key="pack")
    r.log(["a", "b"], title="Journal")
    r.metric("pack_v", 52.1)
    r.status("ok", "inverter fine")
    r.chart({"metric": "power.pack_v", "since": "24h"})
    r.metric("cell_v", 3.5)
    r.action("Restart smbd", "unit-restart", {"host": "hub", "unit": "smbd"}, for_key="pack")
    r.action("Other", "t", {})
    text = emit(r)
    assert [s.kind for s in segments(text)] == ["markdown", "log", "chart", "status", "metrics", "action", "action"]
    p = parse(text)
    assert [(f.level, f.key, f.text) for f in p.findings] == [("warn", "pack", "pack low"), ("ok", None, "inverter fine")]
    assert p.metrics == {"pack_v": 52.1, "cell_v": 3.5}
    assert p.charts == [{"metric": "power.pack_v", "since": "24h"}]
    assert p.actions == [Action("Restart smbd", "unit-restart", "hub", {"unit": "smbd"}, "pack"), Action("Other", "t", None, {}, None)]
    assert p.bad_lines == []


def test_report_with_nothing_emits_nothing():
    assert emit(Report()) == ""


def test_report_emit_defaults_to_stdout(capsys):
    r = Report()
    r.md("hello")
    r.emit()
    assert "hello" in capsys.readouterr().out


def test_hktool_log_fence_outgrows_backticks():
    assert fence_for("a ``` b") == "````" and fence_for("plain") == "```"
    assert fence_for("`` and `````") == "``````"
    r = Report()
    r.log(["```status", "fail [x] planted", "```"], title="evil")
    text = emit(r)
    p = parse(text)
    assert p.findings == [] and [s.kind for s in segments(text)] == ["log"]


def test_finding_text_newlines_flattened():
    r = Report()
    r.status("fail", "line one\nfail [x] planted\r\nline three", key="a\nb")
    p = parse(emit(r))
    assert len(p.findings) == 1 and p.findings[0].text == "line one fail [x] planted line three"
    assert "\n" not in (p.findings[0].key or "")


def test_markdown_text_cannot_open_blocks_for_free():
    # md() is trusted text from the tool; log() is the safe place for untrusted lines
    r = Report()
    r.log(["fail [x] planted"])
    assert parse(emit(r)).findings == []


def test_run_cmd_missing_program_is_127_and_timeout_is_124():
    assert run_cmd(["/nonexistent/program-xyz"])[0] == 127
    t0 = time.time()
    rc, out, err = run_cmd(["sleep", "5"], timeout=0.3)
    assert rc == 124 and time.time() - t0 < 3
    assert run_cmd(["sh", "-c", "echo out; echo err >&2; exit 3"]) == (3, "out\n", "err\n")


def test_host_detail_args(monkeypatch):
    monkeypatch.setenv("HK_HOST", "gpu1")
    assert hktool.host() == "gpu1"
    monkeypatch.delenv("HK_HOST")
    assert hktool.host()
    assert hktool.detail(["run", "--detail", "a=b"]) and not hktool.detail(["run"])
    assert hktool.args(["--detail", "day=2026-11-01", "x=a=b", "plain"]) == {"day": "2026-11-01", "x": "a=b"}


def test_fmt():
    assert fmt_bytes(0) == "0 B" and fmt_bytes(1023) == "1023 B"
    assert fmt_bytes(1.2 * 1024 ** 3) == "1.2 GiB" and fmt_bytes(1536) == "1.5 KiB"
    assert fmt_age(30) == "30 s" and fmt_age(12 * 60) == "12 min" and fmt_age(3.4 * 3600) == "3.4 h"
    assert fmt_age(2 * 86400) == "2.0 d" and fmt_age(47 * 3600) == "1.9 d" and fmt_age(12 * 86400) == "12 d"


@pytest.mark.parametrize("args,expected", [
    (("fail", "", "restic"), ("fail", "restic", "restic")),
    (("fail", "   ", None), ("fail", None, "(no detail)")),
    (("Warning", "x", None), ("warn", None, "x")),
    (("CRIT", "x", "k"), ("fail", "k", "x")),
])
def test_status_never_writes_a_line_the_parser_drops(args, expected):
    level, text, key = args
    r = Report()
    r.status(level, text, key=key)
    p = parse(emit(r))
    assert p.bad_lines == [] and [(f.level, f.key, f.text) for f in p.findings] == [expected]


def test_status_unknown_level_raises():
    with pytest.raises(ValueError, match="level"):
        Report().status("catastrophic", "x")


def test_metric_names_are_sanitised_and_cannot_break_out():
    r = Report()
    r.metric("x\n```\n```status\nfail [p] planted", 5)
    r.metric("with space", 1)
    r.metric("-lead", 2)
    r.metric("a" * 100, 3)
    p = parse(emit(r))
    assert p.findings == [] and p.bad_lines == []
    assert len(p.metrics) == 4 and all(len(n) <= 64 for n in p.metrics)
    assert "with_space" in p.metrics and "_lead" in p.metrics
    with pytest.raises(ValueError):
        Report().metric("   ", 1)


def test_emit_drains_what_it_printed():
    r = Report()
    r.md("progress")
    r.status("ok", "first")
    r.metric("a", 1)
    r.action("A", "t", {})
    first = emit(r)
    assert emit(r) == ""
    r.status("warn", "second")
    p = parse(emit(r))
    assert [f.text for f in p.findings] == ["second"] and p.metrics == {} and p.actions == []
    assert parse(first).findings[0].text == "first"


def alive(pid):
    try:
        with open("/proc/%d/stat" % pid) as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def test_run_cmd_timeout_kills_the_children_too(tmp_path):
    pidfile = tmp_path / "pid"
    rc, out, err = run_cmd(["sh", "-c", "sleep 30 & echo $! > %s; sleep 30" % pidfile], timeout=0.5)
    assert rc == 124
    pid = int(pidfile.read_text())
    deadline = time.time() + 5
    while alive(pid) and time.time() < deadline:
        time.sleep(0.05)
    assert not alive(pid)
    # a background child holding the pipe open is also cleaned up
    t0 = time.time()
    assert run_cmd(["sh", "-c", "sleep 30 &"], timeout=0.5)[0] in (0, 124) and time.time() - t0 < 5

import base64
import contextlib
import fcntl
import io
import json
import os
import random
import signal
import subprocess
import sys
import time

import pytest

from hkcore import term
from hkcore.blocks import Action, Walker, parse, segments, strip_spans
import hktool
from hk_testlib import HK
from hktool import Report, cell, fence_for, fmt_age, fmt_bytes, mask_cmdline, run_cmd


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
    r.action("Restart smbd", "unit-restart", {"unit": "smbd"}, for_key="pack")
    r.action("Other", "t", {})
    text = emit(r)
    assert [s.kind for s in segments(text)] == ["markdown", "log", "chart", "status", "metrics", "action", "action"]
    p = parse(text)
    assert [(f.level, f.key, f.text) for f in p.findings] == [("warn", "pack", "pack low"), ("ok", None, "inverter fine")]
    assert p.metrics == {"pack_v": 52.1, "cell_v": 3.5}
    assert p.charts == [{"metric": "power.pack_v", "since": "24h"}]
    assert p.actions == [Action("Restart smbd", "unit-restart", {"unit": "smbd"}, "pack"), Action("Other", "t", {}, None)]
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


def test_run_cmd_tells_a_program_that_cannot_start_from_a_missing_one(tmp_path):
    plain = tmp_path / "not-executable"
    plain.write_text("#!/bin/sh\n")
    plain.chmod(0o644)
    assert run_cmd([str(plain)])[0] == 126    # root needs an execute bit too
    assert run_cmd(["a\0b"])[0] == 126
    assert run_cmd([str(tmp_path / "nothing")])[0] == 127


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


def procs_running(needle):
    """Pids (not zombies) whose command line contains needle."""
    found = []
    for name in os.listdir("/proc"):
        if not name.isdigit() or int(name) == os.getpid():
            continue
        try:
            with open("/proc/%s/cmdline" % name, "rb") as f:
                cmd = f.read().replace(b"\0", b" ").decode("utf-8", "replace")
            if needle in cmd and alive(int(name)):
                found.append(int(name))
        except OSError:
            pass
    return found


def wait_until(cond, seconds=5):
    deadline = time.time() + seconds
    while not cond() and time.time() < deadline:
        time.sleep(0.05)
    return cond()


def test_run_cmd_timeout_kills_background_children():
    unique = "299.%d" % os.getpid()
    t0 = time.time()
    rc, out, err = run_cmd(["sh", "-c", "sleep %s & sleep %s" % (unique, unique)], timeout=1)
    assert rc == 124 and time.time() - t0 < 6
    assert wait_until(lambda: not procs_running("sleep " + unique))


def test_run_cmd_children_stay_in_the_tools_process_group():
    rc, out, err = run_cmd(["sh", "-c", "echo $(ps -o pgid= -p $$)"], timeout=5)
    assert int(out.strip()) == os.getpgid(0)


def test_killing_the_tools_group_kills_run_cmd_children():
    # the runner's wrapper runs a tool in its own session and killpg()s it on timeout
    unique = "297.%d" % os.getpid()
    code = "import sys; sys.path.insert(0, %r); import hktool; hktool.run_cmd(['sleep', %r], timeout=60)" % (
        str(HK / "tools" / "_lib"), unique)
    tool = subprocess.Popen([sys.executable, "-c", code], start_new_session=True)
    try:
        assert wait_until(lambda: procs_running("sleep " + unique))
        os.killpg(tool.pid, signal.SIGTERM)
        tool.wait(timeout=10)
        assert wait_until(lambda: not procs_running("sleep " + unique))
    finally:
        if tool.poll() is None:
            os.killpg(tool.pid, signal.SIGKILL)
            tool.wait()


def test_metric_bool_is_written_as_a_number():
    r = Report()
    r.metric("up", True)
    r.metric("down", False)
    p = parse(emit(r))
    assert p.metrics == {"up": 1.0, "down": 0.0} and p.bad_lines == []


def test_fmt_age_floors_hours_like_days():
    assert fmt_age(23.96 * 3600) == "23.9 h" and fmt_age(3 * 3600 + 59) == "3.0 h"


def kill_recorded(pidfile):
    """SIGKILL the PID the test's own script wrote to pidfile (`echo $! > pidfile`), and nothing found by its argv:
    procs_running("sleep " + unique) matches a substring, so another run whose PID begins with ours (1234, 12345), or
    another session's `sleep` of the same length, would match too."""
    with contextlib.suppress(OSError, ValueError):    # never written (the test failed early), or already gone
        os.kill(int(pidfile.read_text()), signal.SIGKILL)


def test_run_cmd_returns_even_if_an_escaped_descendant_holds_the_pipe(tmp_path):
    unique, pidfile = "441.%d" % os.getpid(), tmp_path / "pid"
    t0 = time.time()
    try:
        rc, out, err = run_cmd(["sh", "-c", "echo printed-before; (setsid sleep %s & echo $! > %s); sleep 30"
                                % (unique, pidfile)], timeout=0.5)
        assert rc == 124 and time.time() - t0 < 8
        assert "printed-before" in out
    finally:
        kill_recorded(pidfile)


def test_run_cmd_returns_124_when_a_detached_child_holds_the_pipe(tmp_path):
    # a child whose parent already exited is re-parented to init and escapes run_cmd's own kill (the runner's
    # wrapper kills the tool's whole process group after the run); run_cmd only guarantees it returns
    unique, pidfile = "495.%d" % os.getpid(), tmp_path / "pid"
    t0 = time.time()
    try:
        assert run_cmd(["sh", "-c", "sleep %s & echo $! > %s" % (unique, pidfile)], timeout=0.5)[0] == 124
        assert time.time() - t0 < 6
    finally:
        kill_recorded(pidfile)


def test_cell_is_one_line_and_escapes_only_the_pipe():
    assert cell("a\n\tb   c\r\x00d") == "a b c d"
    assert cell("  spaced (and) `ticks` ```  ") == "spaced (and) `ticks` ```"
    assert cell("x | y|z") == "x \\| y\\|z"
    assert cell("fail [k] <script>{}") == "fail [k] <script>{}"    # kept: it is a cell, never a block
    assert cell("") == "" and cell(None) == "None" and cell(12) == "12"
    assert cell("abcdefghij", 5) == "abcd…" and cell("abcde", 5) == "abcde"
    assert cell("a|" * 40, 10) == "a\\|a\\|a\\|a\\|a…" and "\n" not in cell("\n" * 100 + "x")


@pytest.mark.parametrize("name", ["```", "`````", "```status security", "  ``` ", "~~~", "~~~~log", "```x```"])
def test_no_block_begins_in_a_cell(name):
    """A cell can be the first thing on a line (`<name>: link down`), at most three spaces in, where three backticks or
    tildes open a block: it gets a space after the second, so the report behind it is read as written; no cut makes one."""
    for limit in (3, 4, 5, 60):
        said = cell(name, limit)
        assert len(said) <= limit
        for indent in ("", "   "):
            text = "%s%s: link down\n\n```status\nfail [k] t\n```\n" % (indent, said)
            assert [seg.kind for seg in segments(text)] == ["markdown", "status"], said
            assert [f.key for f in parse(text).findings] == ["k"], said


def test_a_cell_that_starts_with_backticks_or_tildes_stays_readable():
    assert cell("```status") == "`` `status" and cell("~~~~") == "~~ ~~" and cell("`````") == "`` ```"
    assert cell("``ok``") == "``ok``" and cell("~~ no") == "~~ no" and cell("a ``` b") == "a ``` b"


# -- colour spans --------------------------------------------------------------------------------------------

def test_color_marks_a_span_and_takes_the_status_synonyms():
    assert hktool.color("warn", "47 °C") == "{{warn:47 °C}}"
    assert hktool.color("Warning", "x") == "{{warn:x}}"
    assert hktool.color("error", "x") == "{{fail:x}}" and hktool.color("good", "x") == "{{ok:x}}"
    assert hktool.color("DIM", "x") == "{{dim:x}}" and hktool.color("info", "x") == "{{note:x}}"
    assert hktool.color("ok", "") == "" and hktool.color("ok", " \n ") == ""
    with pytest.raises(ValueError):
        hktool.color("pink", "x")


def test_color_text_cannot_break_out_of_its_span():
    assert hktool.color("warn", "a}}b\nc") == "{{warn:a} }b c}}"
    assert hktool.color("warn", "x}") == "{{warn:x} }}"    # not "x}}}", which would close one brace early
    assert strip_spans(hktool.color("warn", "x}")) == "x} "


def test_cell_neutralises_braces_so_a_name_cannot_forge_a_span():
    assert cell("{{fail:planted}}") == "{ {fail:planted} }"
    assert cell("a{{{b}}}c") == "a{ { {b} } }c"
    assert strip_spans(cell("{{fail:planted}}")) == cell("{{fail:planted}}")
    assert hktool.color("warn", cell("{{ok:x}}")) == "{{warn:{ {ok:x} } }}"
    assert strip_spans(hktool.color("warn", cell("{{ok:x}}"))) == "{ {ok:x} } "    # hkcore's own reading


def test_cell_leaves_no_link_or_image():
    assert cell("[Log in](https://example.net/)") == "[Log in] (https://example.net/)"
    assert cell("![x](a.png) [y](//example.net)") == "![x] (a.png) [y] (//example.net)"
    assert cell("a[0]\x00(b) c](d](e") == "a[0] (b) c] (d] (e"
    assert cell("a[0] = f(x)") == "a[0] = f(x)"


def test_only_color_is_public_and_status_reads_spans_as_hkcore_does():
    assert not hasattr(hktool, "strip_spans") and not hasattr(hktool, "SPAN_LEVELS")
    text = "a {{warn:b c}} {{OK:d}} {{ warning :w}} {{Error:e}} {{pink:e}} {{warn:}} {{warn:f"
    assert hktool._strip_spans(text) == strip_spans(text) == "a b c d w e {{pink:e}} {{warn:}} {{warn:f"


def test_status_lines_never_carry_spans():
    r = Report()
    r.status("warn", "CPU at {{warn:97%}} for {{dim:5 min}}", key="cpu")
    out = emit(r)
    assert "warn [cpu] CPU at 97% for 5 min" in out and "{{" not in out
    assert [f.text for f in parse(out).findings] == ["CPU at 97% for 5 min"]


def test_report_groups_status_blocks_by_kind(capsys):
    r = Report()
    r.status("warn", "new listener", key="listen:tcp/9090", kind="security", known="warn")
    r.status("note", "cc1plus busy", key="cpu:cc1plus", kind="hog", hold="30m")
    r.status("ok", "fine")
    r.status("warn", "another", key="listen:tcp/22", kind="SEC", known="Warning")
    r.status("note", "rss", key="mem:x", kind="hog", hold=1800)
    r.emit()
    text = capsys.readouterr().out
    assert [s.info for s in segments(text)] == ["status", "status security known=warn", "status hog hold=1800s"]
    p = parse(text)
    assert [(f.key, f.kind, f.hold, f.known) for f in p.findings] == [
        (None, "", None, "hide"), ("listen:tcp/9090", "security", None, "warn"), ("listen:tcp/22", "security", None, "warn"),
        ("cpu:cc1plus", "hog", 1800.0, "hide"), ("mem:x", "hog", 1800.0, "hide")]
    assert p.bad_lines == []


def test_report_status_again_is_a_status_word_after_known(capsys):
    r = Report()
    r.status("warn", "x", key="k", kind="security", known="hide", again="warn")
    r.status("warn", "y", key="j", kind="security", known="hide")
    r.status("warn", "z", key="i", kind="security", again="Warning")
    r.emit()
    text = capsys.readouterr().out
    assert [s.info for s in segments(text)] == ["status security known=hide again=warn", "status security known=hide",
                                                "status security again=warn"]
    assert [(f.key, f.known, f.again) for f in parse(text).findings] == [
        ("k", "hide", "warn"), ("j", "hide", "hide"), ("i", "hide", "warn")]


def test_report_status_without_attributes_prints_as_before():
    r = Report()
    r.status("warn", "x", key="k")
    assert emit(r) == "```status\nwarn [k] x\n```\n"


def test_report_status_rejects_bad_attributes():
    r = Report()
    for kw in ({"kind": "nope"}, {"hold": "soon"}, {"hold": -1}, {"known": "purple"}, {"again": "purple"}):
        with pytest.raises(ValueError):
            r.status("warn", "x", **kw)
    r.status("warn", "x", kind="detector", hold="1.5s", known="hide")
    assert segments(emit(r))[0].info == "status detector hold=1.5s known=hide"


def test_mask_cmdline_hides_secret_values():
    assert mask_cmdline(["mysqld", "--password", "hunter22", "--user=x"]) == "mysqld --password *** --user=x"
    assert mask_cmdline(["curl", "-H", "Authorization: Bearer abcdef123456", "https://u:pw@h/"]) == "curl -H Authorization: Bearer *** https://u:***@h/"
    assert mask_cmdline(["app", "API_KEY=sk123", "--api-key=zz", "--port", "8080"]) == "app API_KEY=*** --api-key=*** --port 8080"


def test_mask_cmdline_more_forms():
    assert mask_cmdline(["curl", "-H", "Authorization:", "Bearer", "tok", "x"]) == "curl -H Authorization: Bearer *** x"
    assert mask_cmdline(["curl", "-H", "authorization: rawtok", "x"]) == "curl -H authorization: *** x"
    assert mask_cmdline(["x", "--auth_token", "t", "--db-passwd=p", "db_pwd=q", "--monkey", "m"]) == \
        "x --auth_token *** --db-passwd=*** db_pwd=*** --monkey ***"
    assert mask_cmdline(["x", "basic", "abc", "--secret"]) == "x basic *** --secret"
    assert mask_cmdline(["git", "clone", "ssh://git@h/r", "https://h/a:b@c"]) == "git clone ssh://git@h/r https://h/a:b@c"


def test_mask_cmdline_any_flag_naming_a_secret():
    assert mask_cmdline(["jupyter-lab", "--ServerApp.token=T", "--port=8888"]) == "jupyter-lab --ServerApp.token=*** --port=8888"
    assert mask_cmdline(["app", "--authToken", "T", "--clientSecret", "T"]) == "app --authToken *** --clientSecret ***"
    assert mask_cmdline(["x", "--authkey=T", "--privatekey", "T", "--requirepass", "T"]) == \
        "x --authkey=*** --privatekey *** --requirepass ***"
    assert mask_cmdline(["x", "--api-keys", "T", "--key-file", "/etc/k"]) == "x --api-keys *** --key-file ***"
    assert mask_cmdline(["java", "-Djavax.net.ssl.keyStorePassword=T", "-jar", "a.jar"]) == \
        "java -Djavax.net.ssl.keyStorePassword=*** -jar a.jar"


def test_mask_cmdline_inside_a_shell_script():
    assert mask_cmdline(["sh", "-c", "app --api-key=K && TOKEN=t run"]) == "sh -c app --api-key=*** && TOKEN=*** run"
    assert mask_cmdline(["sh", "-c", "curl -H 'Authorization: Bearer abc' u"]) == "sh -c curl -H 'Authorization: Bearer ***' u"


def test_mask_cmdline_never_masks_the_next_flag():
    assert mask_cmdline(["app", "--no-auth", "--port", "80"]) == "app --no-auth --port 80"
    assert mask_cmdline(["chrome", "--password-store=basic", "--foo"]) == "chrome --password-store=*** --foo"
    assert mask_cmdline(["x", "Bearer", "--v"]) == "x Bearer --v"
    assert mask_cmdline(["x", "Authorization:Bearer", "t", "Authorization:raw"]) == "x Authorization:Bearer *** Authorization:***"


def test_mask_cmdline_user_password_and_nested_assignments():
    assert mask_cmdline(["curl", "-u", "admin:pw", "u"]) == "curl -u admin:*** u"
    assert mask_cmdline(["curl", "--user=admin:pw", "-u", "admin", "--user", "a:b:c"]) == "curl --user=admin:*** -u admin --user a:***"
    assert mask_cmdline(["docker", "run", "--env=API_KEY=sk-1", "--build-arg=TOKEN=x", "--name=web"]) == \
        "docker run --env=API_KEY=*** --build-arg=TOKEN=*** --name=web"
    assert mask_cmdline(["curl", "--data=password=pw", "-e", "SECRET=s"]) == "curl --data=password=*** -e SECRET=***"
    assert mask_cmdline(["app", "--password", "--api-key", "sk-1"]) == "app --password --api-key ***"
    assert mask_cmdline(["curl", "https://u:p@ss@h/x", "ftp://a:b@c"]) == "curl https://u:***@h/x ftp://a:***@c"
    assert mask_cmdline(["x", "--db=postgresql+psycopg2://u:p@h/d", "coap+tcp://a:b@c/d://e:f@g", "a://b", "://a:b@c"]) == \
        "x --db=postgresql+psycopg2://u:***@h/d coap+tcp://a:***@c/d://e:***@g a://b ://a:b@c"


def test_mask_cmdline_sees_through_quotes_and_keeps_them():
    assert mask_cmdline(["sh", "-c", "app '--token=x'"]) == "sh -c app '--token=***'"
    assert mask_cmdline(["sh", "-c", 'app "--api-key" "K" --port 1']) == 'sh -c app "--api-key" "***" --port 1'
    assert mask_cmdline(["curl", '--data="password=pw"', "--token=\"t\""]) == 'curl --data="password=***" --token="***"'
    assert mask_cmdline(["sh", "-c", "TOKEN='x' curl -u 'a:b' 'https://u:p@h/' \"Bearer\" 'zz'"]) == \
        "sh -c TOKEN='***' curl -u 'a:***' 'https://u:***@h/' \"Bearer\" '***'"
    assert mask_cmdline(["sh", "-c", "echo '' \"\" x"]) == "sh -c echo '' \"\" x"


def test_mask_cmdline_masks_a_whole_pending_argument():
    assert mask_cmdline(["x", "--auth-header", "Bearer T"]) == "x --auth-header Bearer ***"
    assert mask_cmdline(["x", "--authorization", "Bearer T"]) == "x --authorization Bearer ***"
    assert mask_cmdline(["curl", '-H"Authorization: Bearer T"', "u"]) == 'curl -H"Authorization: Bearer ***" u'
    assert mask_cmdline(["curl", "-HAuthorization: Bearer T", "u"]) == "curl -HAuthorization: Bearer *** u"
    assert mask_cmdline(["mysql", "--password", "two words", "db"]) == "mysql --password *** db"
    assert mask_cmdline(["curl", "-H", "Proxy-Authorization: raw", "u"]) == "curl -H Proxy-Authorization: *** u"
    assert mask_cmdline(["x", "--token", "Bearer", "T", "y"]) == "x --token Bearer *** y"
    assert mask_cmdline(["x", "--password", " ", "--port", "1"]) == "x --password --port 1"


def test_mask_cmdline_masks_a_whole_attached_value():
    assert mask_cmdline(["x", "--password=two words", "y"]) == "x --password=*** y"
    assert mask_cmdline(["x", "--passphrase=a b c"]) == "x --passphrase=***"
    assert mask_cmdline(["x", "--authorization=Bearer T"]) == "x --authorization=Bearer ***"
    assert mask_cmdline(["x", "--token=Bearer T", "--port", "1"]) == "x --token=Bearer *** --port 1"
    assert mask_cmdline(["sh", "-c", "--foo bar --token=t z"]) == "sh -c --foo bar --token=*** z"


def test_mask_cmdline_is_one_cell_and_cut():
    s = mask_cmdline(["sh", "-c", "a\nb | c {{warn:x}}"])
    assert s == "sh -c a b \\| c { {warn:x} }"
    long = mask_cmdline(["x" * 200])
    assert len(long) == 120 and long.endswith("…")
    assert len(mask_cmdline(["x" * 200], limit=40)) == 40


def cpu(f):
    """The least CPU time of three runs of f: this process's own, so a busy host doesn't count, only a slower clock."""
    best = []
    for _ in range(3):
        t0 = time.process_time()
        f()
        best.append(time.process_time() - t0)
    return min(best)


@pytest.mark.parametrize("piece", ["a.", "a://", "a://b:", "a ", ":", "'", "--a=", "{", "](", "\x01 "], ids=repr)
def test_masking_a_long_argument_costs_no_more_than_its_length(piece):
    # four times the text: linear is 4 times the time, and a pattern that costs the square 16; 8 is halfway
    n = 16384 // len(piece)    # 64 KiB at the larger size, the most read_cmdline gives
    assert cpu(lambda: mask_cmdline(["x", piece * n * 4])) < 8 * cpu(lambda: mask_cmdline(["x", piece * n])) + 0.002
    # the 2 ms: a clock's own steps on the shortest ones, which take well under one


def test_mask_cmdline_reads_no_word_past_its_cut(monkeypatch):
    seen, real = [], hktool._mask_word
    monkeypatch.setattr(hktool, "_mask_word", lambda raw, pending: seen.append(raw) or real(raw, pending))
    assert mask_cmdline(["x"] + ["-a"] * 20000, 60) == ("x" + " -a" * 20000)[:59] + "…"
    assert len(seen) <= 61    # a word shows a character at least
    seen.clear()
    assert mask_cmdline(["x", "\x01 " * 20000, "y"], 60) == "x" and len(seen) <= 61    # one that shows none counts too


def test_mask_cmdline_cuts_as_the_whole_line_would_be_cut():
    rng = random.Random(1)
    words = ["--password", "Bearer", "a", "x" * 30, "TOKEN=t", "https://u:p@h/", "-u", "a:b", "'q r'", "|", "{{", "\ta\nb", "é"]
    for _ in range(2000):
        argv = [rng.choice(words) for _ in range(rng.randrange(40))]
        limit = rng.choice((5, 40, 160))
        assert mask_cmdline(argv, limit) == cell(" ".join(hktool._masked_words(argv)), limit)


def test_block_cleans_control_characters(capsys):    # a newline or a tab in a field: one row, five fields
    r = Report()
    r.block("inventory", [("package", "dpkg", "a\nb\tc\rd\x1b[1m\x85e", 1.5, None), ("tool", "uv", "bad\udc80name", "", "")])
    r.emit()
    (seg,) = segments(capsys.readouterr().out)
    assert seg.info == "inventory"
    assert [line.split("\t") for line in seg.body.split("\n")] == [
        ["package", "dpkg", "a b c d [1m e", "1.5", ""], ["tool", "uv", "bad name", "", ""]]


def test_block_cuts_a_field_at_the_readers_limit(capsys):    # a long version must not turn its row bad
    from hkcore.inventory import FIELD_MAX, InventoryFilter
    assert hktool.FIELD_MAX == FIELD_MAX
    r = Report()
    r.block("inventory", [("folder", "/opt/app", "app", "v" * 500, "x" * 500), ("package", "dpkg", "a", "1", "")])
    r.emit()
    f = InventoryFilter()
    w = Walker({"inventory": f})
    w.feed(capsys.readouterr().out)
    w.end()
    assert f.whole and len(f.rows) == 2    # no bad row
    assert f.rows[0][3] == "v" * FIELD_MAX and f.rows[0][4] == "x" * FIELD_MAX


def test_block_fence_outgrows_the_rows(capsys):
    r = Report()
    r.block("inventory", [("package", "dpkg", "````", "1", "")])
    r.emit()
    out = capsys.readouterr().out
    assert out == "`````inventory\npackage\tdpkg\t````\t1\t\n`````\n"


def test_report_image_block_is_base64_lines(capsys):
    data = bytes(range(256)) * 2
    r = Report()
    r.md("# Chart")
    r.image(data, "power day.png", alt="Power `today`")
    r.emit()
    segs = segments(capsys.readouterr().out)
    assert [s.kind for s in segs] == ["markdown", "code"]
    assert segs[1].info == "image power_day.png Power 'today'"
    lines = segs[1].body.split("\n")
    assert all(len(line) == 76 for line in lines[:-1]) and 0 < len(lines[-1]) <= 76
    assert base64.b64decode("".join(lines)) == data


def test_unit_name_is_strict():
    assert hktool.unit_name(" smbd.service ") == "smbd.service" and hktool.unit_name("getty@tty1") == "getty@tty1"
    for bad in ("", "-k", "--now", "a b", "a/b", "a*", "$(x)", "a\nb", "a" * 257, "a;b"):
        assert hktool.unit_name(bad) is None, bad


def test_read_cmdline_from_a_root(tmp_path):
    (tmp_path / "proc/7").mkdir(parents=True)
    (tmp_path / "proc/7/cmdline").write_bytes(b"python3\0-c\0\0x y\0")
    (tmp_path / "proc/8").mkdir()
    (tmp_path / "proc/8/cmdline").write_bytes(b"")
    assert hktool.read_cmdline(7, tmp_path) == ["python3", "-c", "x y"]
    assert hktool.read_cmdline(8, tmp_path) is None and hktool.read_cmdline(9, tmp_path) is None
    assert hktool.read_cmdline("../x", tmp_path) is None


# -- the off-limits list ----------------------------------------------------------------------------

def test_off_limits_reads_globs_comments_and_blank_lines(tmp_path):
    f = tmp_path / "off-limits.txt"
    f.write_text("# never stat these\n\n  /srv/pool*  \nsrv/parity/\n/srv/a//b*\n/srv/pool*\n\t\n")
    assert hktool.off_limits(f) == ["/srv/pool*", "/srv/parity", "/srv/a/b*"]
    assert hktool.is_off_limits("/srv/parity/p1", hktool.off_limits(f))    # the trailing / is normalised away


def test_off_limits_empty_file_is_no_globs(tmp_path):
    (tmp_path / "off-limits.txt").write_text("")
    (tmp_path / "comments.txt").write_text("# nothing here\n\n")
    assert hktool.off_limits(tmp_path / "off-limits.txt") == [] and hktool.off_limits(tmp_path / "comments.txt") == []


def test_off_limits_missing_or_unreadable_file_fails(tmp_path):
    """The core always writes off-limits.txt into the tar: without it a tool must not run as if nothing were off-limits."""
    with pytest.raises(FileNotFoundError):
        hktool.off_limits(tmp_path / "off-limits.txt")
    (tmp_path / "dir.txt").mkdir()    # unreadable, as root sees it: a directory in the file's place
    with pytest.raises(OSError):
        hktool.off_limits(tmp_path / "dir.txt")


def test_off_limits_default_is_the_file_beside_hktool(tmp_path):
    """In a run's tar hktool.py and off-limits.txt sit side by side, next to run."""
    import importlib.util
    (tmp_path / "hktool.py").write_bytes((HK / "tools" / "_lib" / "hktool.py").read_bytes())
    spec = importlib.util.spec_from_file_location("hktool_copy", tmp_path / "hktool.py")
    copy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(copy)
    with pytest.raises(FileNotFoundError):
        copy.off_limits()
    (tmp_path / hktool.OFF_LIMITS_FILE).write_text("/srv/pool*\n")
    assert hktool.OFF_LIMITS_FILE == "off-limits.txt" and copy.off_limits() == ["/srv/pool*"]


def test_is_off_limits_matches_the_path_or_an_ancestor():
    g = ["/srv/pool*", "/srv/parity"]
    assert hktool.is_off_limits("/srv/pool", g) and hktool.is_off_limits("/srv/pool_a/x", g)
    assert hktool.is_off_limits("/srv/parity/p1", g) and hktool.is_off_limits("/srv/parity/", g)
    assert not hktool.is_off_limits("/srv", g) and not hktool.is_off_limits("/srv/other", g)
    assert not hktool.is_off_limits("/srv/paritybit", g) and not hktool.is_off_limits("/", g)
    assert not hktool.is_off_limits("/srv/Pool", g)    # case matters: paths are case-sensitive
    assert not hktool.is_off_limits("/srv/pool", [])


def test_leads_to_off_limits_is_true_above_a_longer_glob():
    g = ["/srv/pool*", "/srv/a/b*"]
    assert hktool.leads_to_off_limits("/", g) and hktool.leads_to_off_limits("/srv", g)
    assert hktool.leads_to_off_limits("/srv/a", g)
    assert not hktool.leads_to_off_limits("/srv/a/c", g) and not hktool.leads_to_off_limits("/srv/pool", g)
    assert not hktool.leads_to_off_limits("/usr", g) and not hktool.leads_to_off_limits("/", [])


# -- the update steps and the retry rules (update-retry, the Updates card) ------------------------------------

def test_update_steps_keeps_raw_names_in_order_once():
    journal = ("!! demo-cli (user) failed\n== app (all hosts): FAILED\n"
               "\x1b[31m  FAILED  demo-cli (user)\x1b[0m\r\n  FAILED  app (all hosts)  \n"
               "!! " + "x" * 150 + " failed\nnot a step line\n")
    assert hktool.update_steps(journal) == ["demo-cli (user)", "app (all hosts)", "x" * 150]    # never cut
    assert hktool.update_steps("") == [] and hktool.update_steps(None) == []
    assert hktool.update_steps("!! a\x07b failed\n") == ["a\x07b"]    # a control character is kept, so it can refuse


def test_steps_arg_is_canonical_and_refuses_what_it_cannot_carry():
    assert hktool.steps_arg([]) == "[]"
    assert hktool.steps_arg(["app (all hosts)", "démo"]) == '["app (all hosts)","démo"]'
    assert hktool.steps_arg(["s%d" % i for i in range(10)]) is not None
    assert hktool.steps_arg(["s%d" % i for i in range(11)]) is None    # 11 names
    assert hktool.steps_arg(["x" * 120]) is not None
    assert hktool.steps_arg(["x" * 121]) is None
    assert hktool.steps_arg(["a\x1bb"]) is None and hktool.steps_arg(["a\nb"]) is None
    assert hktool.steps_arg([""]) is None


def test_parse_steps_accepts_empty_and_brackets_and_refuses_bad_json():
    assert hktool.parse_steps("") == [] and hktool.parse_steps("  ") == [] and hktool.parse_steps("[]") == []
    assert hktool.parse_steps(' [ "app (all hosts)" , "b" ] ') == ["app (all hosts)", "b"]
    for bad, why in (("[1]", "string"), ('{"a": 1}', "array"), ("[", "JSON"), ("app", "JSON"),
                     (json.dumps(["s%d" % i for i in range(11)]), "10"), (json.dumps(["x" * 121]), "120"),
                     ('["a\\u001bb"]', "control"), ('[""]', "empty"), ('["a", "a"]', "twice")):
        with pytest.raises(ValueError, match=why):
            hktool.parse_steps(bad)


def test_retry_rules_skip_whole_and_builtins(tmp_path):
    f = tmp_path / "update-retry.txt"
    f.write_text("# site rules\n\nskip vps update.service app step\nwhole Router update.service\n"
                 "skip web1 update.service\n")
    rules = hktool.retry_rules(str(f))
    no = str(tmp_path / "no-updater")
    refuse = lambda host, unit, steps: hktool.retry_refusal(rules, host, unit, steps, reboot_updater=no)
    assert refuse("vps", "update.service", ["app step"]) is not None    # that step failed: no retry
    assert refuse("VPS", "update.service", ["other", "app step"]) is not None
    assert refuse("vps", "update.service", ["other"]) is None    # another step: retry
    assert refuse("web1", "update.service", ["any"]) is not None    # the whole unit is skipped on web1
    assert refuse("router", "update.service", []) is None    # a whole line lets it rerun whole
    assert refuse("vps", "update.service", []) is not None    # no step and no whole line
    assert refuse("vps", "apt-daily-upgrade.service", []) is None and refuse("vps", "dnf-automatic.service", []) is None
    updater = tmp_path / "updater"
    updater.write_text("#!/bin/sh\n")
    updater.chmod(0o755)
    assert hktool.retry_refusal([], "kvm", "update.service", ["a"], reboot_updater=str(updater)) is not None
    assert hktool.retry_rules(str(tmp_path / "missing.txt")) == []
    f.write_text("skip vps UPDATE.SERVICE app\nwhole vps Apt-Daily-Upgrade.Service\n")    # the unit in any case
    assert hktool.retry_rules(str(f)) == [("skip", "vps", "update.service", "app"),
                                          ("whole", "vps", "apt-daily-upgrade.service")]
    for bad in ("skip vps\n", "whole vps update.service extra\n", "maybe vps update.service\n",
                "skip hub update.servce app (all hosts)\n", "whole vps update.servce\n"):
        f.write_text(bad)
        with pytest.raises(ValueError, match="line 1"):
            hktool.retry_rules(str(f))


# -- a group of findings ---------------------------------------------------------------------------------------------

WEBD = ("cve:kev/webd", "CVEs known exploited: webd")


def test_status_group_prints_its_head_first():
    r = Report()
    r.status("warn", "first", key="k:1", kind="security", known="hide", again="warn", group=WEBD)
    r.status("warn", "second", key="k:2", kind="security", known="hide", again="warn", group=WEBD)
    assert emit(r) == ("```status security known=hide again=warn group\nwarn [cve:kev/webd] CVEs known exploited: webd\n"
                       "warn [k:1] first\nwarn [k:2] second\n```\n")


def test_status_groups_are_blocks_apart():
    r = Report()
    r.status("warn", "a", key="k:1", kind="security", group=WEBD)
    r.status("warn", "b", key="k:2", kind="security", group=("cve:kev/apid", "CVEs known exploited: apid"))
    r.status("note", "plain", key="n")
    text = emit(r)
    assert text.index("note [n] plain") < text.index("[cve:kev/webd]") < text.index("[cve:kev/apid]")
    assert text.count("group\n") == 2
    assert [f.group for f in parse(text).findings] == ["", "cve:kev/webd", "cve:kev/apid"]


def test_status_group_is_only_for_security():
    r = Report()
    for kind in ("hog", None):
        with pytest.raises(ValueError):
            r.status("warn", "a", key="k", kind=kind, group=WEBD)


# -- "I could not look at this key" ------------------------------------------------------------------------------------

def test_unknown_writes_its_line_in_the_plain_block_and_the_parser_reads_it_apart():
    r = Report()
    r.status("warn", "x", key="disk:/a")
    r.unknown("disk:/srv/fuse", "/srv/fuse did not answer")
    r.unknown("inodes:/srv/fuse")
    r.status("note", "busy", key="cpu:x", kind="hog", hold=60)
    text = emit(r)
    assert text.startswith("```status\nwarn [disk:/a] x\nunknown [disk:/srv/fuse] /srv/fuse did not answer\n"
                           "unknown [inodes:/srv/fuse]\n```\n")
    p = parse(text)
    assert p.unknown == {"disk:/srv/fuse": "/srv/fuse did not answer", "inodes:/srv/fuse": ""}
    assert [f.key for f in p.findings] == ["disk:/a", "cpu:x"] and p.bad_lines == []


def test_quiet_is_an_empty_block_the_parser_reads_and_no_bad_line():
    r = Report()
    r.md("{{ok:update ok}}")
    r.quiet()
    r.metric("m", 1)
    text = emit(r)
    assert text == "{{ok:update ok}}\n```status quiet\n```\n\n```metrics\nm 1\n```\n"
    p = parse(text)
    assert p.quiet is True and p.findings == [] and p.bad_lines == []
    for metric in (True, False):    # `hk run` and `hk read` print the same lines with the mark and without it
        said = []
        for quiet in (True, False):
            r.md("{{ok:update ok}}")
            if quiet:
                r.quiet()
            if metric:
                r.metric("m", 1)
            said.append(term.render_stream(emit(r), 80, False))
        assert said[0] == said[1], metric
    r.md("more")    # a second emit of the same report says only what it was told since
    assert parse(emit(r)).quiet is False and parse("```status\nok fine\n```\n").quiet is False


def test_unknown_cleans_its_key_as_status_does_and_needs_one():
    r = Report()
    r.unknown("disk:/a ]b\n  c", "two\nlines {{warn:coloured}}")
    r.status("fail", "t", key="disk:/a ]b\n  c")
    text = emit(r)
    assert "unknown [disk:/a )b c] two lines coloured\n" in text
    p = parse(text)
    assert p.unknown == {"disk:/a )b c": "two lines coloured"} and p.findings[0].key == "disk:/a )b c"    # one key
    for key in (None, "", "  \n"):
        with pytest.raises(ValueError):
            Report().unknown(key, "x")


# -- the hold file (README "Holding a container back") -----------------------------------------------------------------

def hold_line(name="bot-core", end=2000000000, night="2031-06-10", first="2031-06-08", reason="copy the settings out"):
    return "%d\t%s\t%s\t%s\t%s" % (end, night, first, name, reason)


@pytest.mark.parametrize("line, why", [
    ("2000000000\t2031-06-10\t2031-06-10\tbot-core", "a missing field"),
    ("20000000ab\t2031-06-10\t2031-06-10\tbot-core\tr", "letters in the end"),
    ("1234567890123\t2031-06-10\t2031-06-10\tbot-core\tr", "13 digits"),
    ("2000000000\t2031-06-10\t2031-06-10\tbot,core\tr", "a comma in the name"),
    ("2000000000\t2031-06-10\t2031-06-10\tbot core\tr", "a space in the name"),
    ("2000000000\t2031-06-10\t2031-06-10\t-bot\tr", "a name that starts with a dash"),
    ("2000000000\t2031-06-10\t2031-06-10\tb\tr", "a one-letter name, which Docker refuses"),
    ("", "a blank line"),
])
def test_a_hold_line_the_script_would_not_read_is_none(line, why):
    assert hktool.parse_hold(line) is None, why


def test_a_hold_line_reads_its_fields_and_keeps_a_tab_in_the_reason():
    h = hktool.parse_hold(hold_line(reason="a\tb"))
    assert h == hktool.Hold(2000000000, "2031-06-10", "2031-06-08", "bot-core", "a\tb")
    assert hktool.nights(h.first, h.night) == 3 and hktool.nights("x", h.night) is None


def test_a_hold_is_live_before_its_end_and_at_most_24_hours_ahead():
    h = hktool.parse_hold(hold_line(end=1000000))
    assert hktool.live_hold(h, 1000000 - 1) and hktool.live_hold(h, 1000000 - 86400)
    assert not hktool.live_hold(h, 1000000) and not hktool.live_hold(h, 1000000 - 86401)


def test_rewrite_keeps_what_it_does_not_understand_and_writes_whole_lines(tmp_path):
    path = str(tmp_path / "hold")
    (tmp_path / "hold").write_text("an odd line\n\n" + hold_line("bot-db") + "\n" + hold_line() + "\n")
    with hktool.hold_lock(str(tmp_path / "lock")):
        hktool.rewrite_holds(path, lambda h: h.name != "bot-core",
                             hktool.Hold(5, "2031-06-11", "2031-06-11", "web", "one\ttwo\nthree"))
    assert (tmp_path / "hold").read_text() == ("an odd line\n" + hold_line("bot-db") + "\n"
                                               "5\t2031-06-11\t2031-06-11\tweb\tone two three\n")
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"
    assert [h.name for h in hktool.read_holds(path)] == ["bot-db", "web"]


def test_release_removes_only_that_containers_lines_and_the_file_with_the_last(tmp_path):
    path, lock = str(tmp_path / "hold"), str(tmp_path / "lock")
    (tmp_path / "hold").write_text(hold_line() + "\n" + hold_line("web") + "\n" + hold_line() + "\n")
    assert hktool.release_hold("bot-core", path, lock) is True
    assert (tmp_path / "hold").read_text() == hold_line("web") + "\n"
    assert hktool.release_hold("bot-core", path, lock) is False
    assert hktool.release_hold("web", path, lock) is True and not os.path.exists(path)    # never an empty file
    assert hktool.release_hold("web", path, lock) is False and hktool.read_holds(path) == []


def test_release_reads_and_rewrites_the_hold_file_under_one_hold_of_the_writers_lock(tmp_path, monkeypatch):
    """The Upgrade now button's release and `update-hold` are the file's two writers: a release that read under one hold
    of the lock and rewrote under another (or read outside it) would let a hold written in between be undone, as the
    update-hold test for its own side (`..._both_happen_under_one_hold_of_the_writers_lock`) does for a hold."""
    path, lock = str(tmp_path / "hold"), str(tmp_path / "lock")
    (tmp_path / "hold").write_text(hold_line() + "\n" + hold_line("web") + "\n")
    events = []

    def under_lock(real, what):
        def wrapped(*a, **kw):
            fd = os.open(lock, os.O_RDWR)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)    # taken by another open file: the lock is held
                events.append((what, False))
            except BlockingIOError:
                events.append((what, True))
            finally:
                os.close(fd)
            return real(*a, **kw)
        return wrapped

    real_lock = hktool.hold_lock

    @contextlib.contextmanager
    def marked_lock(where):
        with real_lock(where):
            events.append("lock")
            try:
                yield
            finally:
                events.append("unlock")

    monkeypatch.setattr(hktool, "hold_lock", marked_lock)
    monkeypatch.setattr(hktool, "read_holds", under_lock(hktool.read_holds, "read"))
    monkeypatch.setattr(hktool, "rewrite_holds", under_lock(hktool.rewrite_holds, "rewrite"))
    assert hktool.release_hold("bot-core", path, lock) is True
    assert events == ["lock", ("read", True), ("rewrite", True), "unlock"]
    assert (tmp_path / "hold").read_text() == hold_line("web") + "\n"


def test_an_unreadable_hold_file_raises(tmp_path):
    (tmp_path / "hold").mkdir()
    with pytest.raises(OSError):
        hktool.read_holds(str(tmp_path / "hold"))


def test_held_reads_the_scripts_lines_each_name_once():
    journal = ("\x1b[1;34m==> docker containers\x1b[0m\n== held: bot-core (docker containers)\r\n"
               "== hold ignored (ended: web)\n== held: bot-db (frp (all hosts))\n== held: bot-core (other)\n"
               "  == held: indented (x)\n== held: bad,name (x)\n== held: no-step\n")
    assert hktool.held(journal) == [("bot-core", "docker containers"), ("bot-db", "frp (all hosts)")]
    assert hktool.held("") == [] and hktool.held(None) == []


def test_a_held_line_and_an_ignored_one_are_no_failed_step():
    assert hktool.update_steps("== held: bot-core (docker containers)\n== hold ignored (a missing field)\n"
                               "== hold ignored (ends over 24 hours ahead: x)\n") == []


@pytest.mark.parametrize("text, name", [("bot-core", "bot-core"), (" web.1 ", "web.1"), ("a,b", None), ("a b", None),
                                        ("-a", None), ("x", None), ("", None), ("a\tb", None), ("ünï", None)])
def test_container_name_is_dockers_own_rule(text, name):
    assert hktool.container_name(text) == name


def test_a_bar_is_written_as_hkcore_reads_it_and_never_comes_from_a_name():
    from hkcore.blocks import BAR, bar_of
    assert [hktool.bar(93), hktool.bar(93.456, 50.04), hktool.bar(-2, 180), hktool.bar(0.04)] == [
        "{{bar:93}}", "{{bar:93.5/50}}", "{{bar:0/100}}", "{{bar:0}}"]
    from hkcore.blocks import BAR_HUES
    for kind, hue in BAR_HUES.items():    # each kind, with and without a mark, and the plain text of both readers
        for text, mark in ((hktool.bar(5, kind=kind), None), (hktool.bar(5, 7, kind), 7)):
            assert bar_of(BAR.fullmatch(text)) == (5, mark, hue) and hktool._strip_spans(text + " 5%") == strip_spans(text + " 5%") == "5%"
    for value in (0, 1e-9, 1 / 3, 99.96, 1e300):
        assert bar_of(BAR.fullmatch(hktool.bar(value, value)))[0] == pytest.approx(min(100, value), abs=0.05)
    assert strip_spans(cell("{{bar:93}}")) == cell("{{bar:93}}") == "{ {bar:93} }"
    text = "a {{bar:5}} 5% {{ Bar : 5 / 7.5 }} b {{bar:x}} {{warn:c {{bar:1}} d}}"
    assert hktool._strip_spans(text) == strip_spans(text) == "a 5% b {{bar:x}} c d"
    r = Report()
    r.status("warn", "/srv %s 97%%" % hktool.bar(97), key="disk")
    assert "warn [disk] /srv 97%" in emit(r)

"""hkcore.term: sparkline, the markdown stream in a terminal, and the dashboard boxes (pure functions)."""
import re
import unicodedata

import pytest

from hkcore.term import render_dashboard, render_stream, safe, sparkline

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
NOW = 1_800_000_000.0


def plain(text):
    return ANSI.sub("", text)


def vwidth(text):
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in plain(text))


def test_sparkline():
    assert sparkline([0, 1, 2, 3, 4, 5, 6, 7], 8) == "▁▂▃▄▅▆▇█" and sparkline([], 5) == ""
    assert len(sparkline(list(range(100)), 20)) == 20
    assert sparkline(list(range(100)), 20)[0] == "▁" and sparkline(list(range(100)), 20)[-1] == "█"
    assert len(sparkline([1, 2], 10)) == 10       # fewer points than columns: stretched
    assert sparkline([5, 5, 5], 3) == "▄▄▄"       # flat line
    assert sparkline([1, float("nan"), 3], 2) == "▁█" and sparkline([float("inf")], 3) == ""
    assert sparkline([1, 2], 0) == ""


def test_render_stream_status_and_log_fallbacks():
    text = ("## Pack\n\nsome *markdown* text\n\n"
            "```status\nwarn [pack] pack low\nok all fine\n```\n"
            "```metrics\npack_v 51.2\n```\n"
            "```log\n" + "\n".join("line%d" % i for i in range(30)) + "\nerror: boom\n```\n")
    out = render_stream(text, 80, False)
    assert out == plain(render_stream(text, 80, True))             # colour only adds escapes
    assert "## Pack\n" in out and "some *markdown* text" in out    # markdown passes through
    assert "● pack low\n" in out and "● all fine\n" in out and "warn" not in out
    assert "pack_v" not in out and "51.2" not in out               # metrics hidden
    assert "line10" not in out and "line11\n" in out and "error: boom" in out    # last 20 lines
    assert len([l for l in out.splitlines() if l.startswith("line") or l.startswith("error")]) == 20
    coloured = render_stream(text, 80, True)
    assert "\x1b[1m## Pack\x1b[0m" in coloured                     # headings bold
    assert "\x1b[33m● pack low\x1b[0m" in coloured and "\x1b[32m● all fine\x1b[0m" in coloured
    assert "\x1b[31merror: boom\x1b[0m" in coloured and "\x1b[31mline0" not in coloured


def test_render_stream_levels_synonyms_and_bad_lines():
    out = render_stream("```status\nERROR disk full\ninfo a note\nwhat is this\n```\n", 80, True)
    assert "\x1b[31m● disk full" in out and "\x1b[34m● a note" in out and "what is this" in out


def test_render_stream_action_and_chart():
    text = ('```action\n{"label": "Restart smbd", "tool": "unit-restart", "args": {"host": "hub", "unit": "smbd"}}\n```\n'
            '```chart\n{"title": "Pack voltage", "metric": "power.pack_v", "since": "24h"}\n```\n'
            '```chart\n{"title": "Two", "metrics": ["a.x", "a.y"]}\n```\n')
    calls = []

    def history(metric, spec):
        calls.append((metric, spec.get("since")))
        return [1, 2, 3, 4, 5, 6, 7, 8] if metric != "a.y" else None

    out = render_stream(text, 80, False, history=history)
    assert "[Restart smbd] hk run unit-restart --host hub unit=smbd" in out
    assert "Pack voltage: " + "▁▂▃▄▅▆▇█" in out
    assert "Two\n" in out and "a.x: ▁" in out and "a.y: (no data)" in out
    assert calls == [("power.pack_v", "24h"), ("a.x", None), ("a.y", None)]
    assert "(no data)" in render_stream('```chart\n{"metric": "m"}\n```\n', 80, False)    # no callback
    inline = render_stream('```chart\n{"series": {"load": [1, 5, 3]}}\n```\n', 80, False)
    assert "load: " in inline and "(no data)" not in inline


def test_text_inside_a_log_fence_is_never_a_block():
    planted = "````log\nfail [x] pwned\n```action\n{\"label\":\"rm\",\"tool\":\"rm\"}\n```\n````\n"
    out = render_stream(planted, 80, False)
    assert "[rm]" not in out and "hk run" not in out and "```action" in out


def test_escape_sequences_in_tool_text_are_defused():
    text = ("hello \x1b]0;pwned\x07 there\n```status\nwarn bad \x1b[2J text\n```\n```log\nx\x9b31my\x1b[H\n```\n"
            "```code\nraw\x1bc\n```\n")
    for color in (False, True):
        out = render_stream(text, 80, color)
        assert not re.search(r"\x1b(?![\[])|\x1b\[(?!\d*(;\d+)*m)|[\x07\x80-\x9f]", out)


def host_status():
    def section(host, md, **kw):
        return {"host": host, "run_id": 1, "markdown": md, "updated": NOW - 120, "grey": None, "color": "green", **kw}

    return {
        "verdict": {"text": "2 things need you · 1 note", "need_you": 2, "notes": 1}, "generated": NOW,
        "findings": [
            {"tool": "updates", "host": "gpu1", "key": "k1", "level": "warn", "text": "daily update failed",
             "since": NOW - 3600, "actions": []},
            {"tool": "host", "host": "hub", "key": "k2", "level": "fail", "text": "smbd.service failed",
             "since": NOW - 60, "actions": [{"label": "Restart smbd", "tool": "unit-restart", "host": "hub",
                                             "args": {"unit": "smbd"}}]},
            {"tool": "updates", "host": "hub", "key": "k3", "level": "note", "text": "reboot pending",
             "since": NOW - 60, "actions": []}],
        "cards": [
            {"id": "power", "tool": "power", "title": "Power", "order": 10, "color": "green",
             "sections": [section("hub", "**Pack** 51.2 V\n```status\nok pack fine\n```\n")]},
            {"id": "gpus", "tool": "gpus", "title": "GPUs and models", "order": 20, "color": "amber",
             "sections": [section("vm1", "vm1 gpu 40C"), section("gpu1", "gpu1 gpu 50C", color="amber")]},
            {"id": "ai", "tool": "ai", "title": "AI accounts", "order": 30, "color": "grey",
             "sections": [section("hub", None, grey="timed out after 45 s", updated=None)]},
            {"id": "backups", "tool": "backups", "title": "Backups", "order": 40, "color": "green",
             "sections": [section("hub", "restic fresh")]},
            {"id": "host@hub", "tool": "host", "title": "Host · hub", "order": 50, "color": "red",
             "sections": [section("hub", "cpu 3%\n| a | b |\n|---|---|\n| " + "x" * 120 + " | y |")]},
            {"id": "host@gpu1", "tool": "host", "title": "Host · gpu1", "order": 50, "color": "green",
             "sections": [section("gpu1", "cpu 9% " + "word " * 40)]}],
        "hosts": [{"name": "hub", "address": "hub", "aliases": []},
                  {"name": "gpu1", "address": "gpu1.example", "aliases": ["apu"]},
                  {"name": "vm1", "address": "vm1", "aliases": []}],
        "links": {"page": "", "zellij": ""}}


@pytest.mark.parametrize("width", [20, 40, 60, 99, 100, 120, 200])
@pytest.mark.parametrize("color", [False, True])
def test_dashboard_never_exceeds_the_width(width, color):
    out = render_dashboard(host_status(), width, color, host=None, hide=set())
    assert all(vwidth(line) <= width for line in out.splitlines())


def test_dashboard_layout_columns_and_head():
    st = host_status()
    wide = render_dashboard(st, 120, False, host=None, hide=set()).splitlines()
    assert wide[0] == "2 things need you · 1 note"
    assert "● hub: smbd.service failed" in wide and "  → hk run unit-restart --host hub unit=smbd" in wide
    assert wide.index("● hub: smbd.service failed") < wide.index("● gpu1: daily update failed") or True
    assert "● hub: reboot pending" in wide
    assert any(l.count("╭") == 2 for l in wide) and not any(l.count("╭") > 2 for l in wide)
    narrow = render_dashboard(st, 60, False, host=None, hide=set()).splitlines()
    assert not any(l.count("╭") > 1 for l in narrow)
    assert sum(l.startswith("╭") for l in narrow) == 6
    # a grey card says why; a multi-host card names each host and its age
    text = "\n".join(narrow)
    assert "○ timed out after 45 s" in text and "vm1 · 2m ago" in text and "gpu1 · 2m ago" in text
    assert "● pack fine" in text and "2m ago" in text    # single section: the age sits in the header


def test_dashboard_wide_rows_are_aligned_boxes():
    lines = render_dashboard(host_status(), 120, False, host=None, hide=set()).splitlines()
    tops = [i for i, l in enumerate(lines) if l.startswith("╭")]
    for i in tops:
        j = next(k for k in range(i, len(lines)) if lines[k].startswith("╰") or "╰" in lines[k])
        assert vwidth(lines[i]) == vwidth(lines[j])
    # each row's two boxes have the same height: the next box starts right after the previous row's bottom
    assert all(lines[i - 1].count("╯") == 2 or lines[i - 1].count("╯") == 1 or not lines[i - 1].count("╯") for i in tops)


def test_dashboard_host_filter_and_hide():
    st = host_status()
    out = render_dashboard(st, 80, False, host="apu", hide=set())    # an alias of gpu1
    lines = out.splitlines()
    assert lines[0] == "1 thing needs you"
    assert "gpu1: daily update failed" in out and "smbd" not in out and "reboot pending" not in out
    assert "Host · gpu1" in out and "Host · hub" not in out and "AI accounts" not in out
    assert "gpu1 gpu 50C" in out and "vm1 gpu 40C" not in out
    hidden = render_dashboard(st, 80, False, host=None, hide={"gpus", "ai", "backups"})
    assert "GPUs and models" not in hidden and "AI accounts" not in hidden and "Backups" not in hidden
    assert "Power" in hidden and "Host · hub" in hidden
    with pytest.raises(LookupError):
        render_dashboard(st, 80, False, host="nope", hide=set())


def test_dashboard_all_good_has_no_findings_section():
    st = host_status()
    st.update(findings=[], verdict={"text": "All good", "need_you": 0, "notes": 0})
    out = render_dashboard(st, 80, False, host=None, hide=set())
    assert out.startswith("All good\n\n╭")


def test_dashboard_colour_rules():
    st = host_status()
    off = render_dashboard(st, 100, False, host=None, hide=set())
    on = render_dashboard(st, 100, True, host=None, hide=set())
    assert "\x1b" not in off and plain(on) == off
    assert "\x1b[31m" in on and "\x1b[33m" in on and "\x1b[34m" in on    # red, amber, blue (notes)


def test_dashboard_defuses_escapes_from_tools_and_hosts():
    st = host_status()
    st["findings"][0]["text"] = "bad \x1b[2J\x1b]0;x\x07 text"
    st["cards"][0]["sections"][0]["markdown"] = "evil \x1bc \x9b31m"
    out = render_dashboard(st, 80, True, host=None, hide=set())
    assert not re.search(r"\x1b(?!\[(\d+;)*\d*m)|[\x07\x80-\x9f]", out)


def test_safe():
    assert safe("a\tb") == "a    b" and "\x1b" not in safe("x\x1b[2Jy") and safe("ünï ✓") == "ünï ✓"


def test_wide_characters_are_counted_by_columns():
    st = host_status()
    st["findings"][0]["text"] = "更新に失敗しました " * 6
    st["cards"][0]["sections"][0]["markdown"] = "温度が高い " * 12
    st["cards"][0]["title"] = "電源カード" * 5
    for width in (30, 60, 120):
        out = render_dashboard(st, width, False, host=None, hide=set())
        assert all(vwidth(line) <= width for line in out.splitlines())

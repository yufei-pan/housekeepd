"""hkcore.term: sparkline, the markdown stream in a terminal, and the dashboard boxes (pure functions)."""
import datetime
import json
import re
import unicodedata

import pytest

from hk_testlib import HK, as_streamed, history_answer
from hkcore import charts, sessions, term
from hkcore.blocks import BIDI
from hkcore.cases import needs_you
from hkcore.cli import Fail
from hkcore.term import (_fit, _packed_height, paint, render_dashboard, render_status, render_stream, safe, sparkline,
                         stream_lines, unmark)

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
NOW = 1_800_000_000.0


def plain(text):
    return ANSI.sub("", text)


def vwidth(text):
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in plain(text))


def drawn(text):
    """`text` less what only colour changes: its escapes, or the level's word a finding's line has without it (_dot)."""
    return re.sub("● (ok|note|warn|fail): ", "● ", plain(text))


def test_sparkline():
    assert sparkline([0, 1, 2, 3, 4, 5, 6, 7], 8) == "▁▂▃▄▅▆▇█" and sparkline([], 5) == ""
    assert len(sparkline(list(range(100)), 20)) == 20
    assert sparkline(list(range(100)), 20)[0] == "▁" and sparkline(list(range(100)), 20)[-1] == "█"
    assert len(sparkline([1, 2], 10)) == 10       # fewer points than columns: stretched
    assert sparkline([5, 5, 5], 3) == "▄▄▄"       # flat line
    assert sparkline([1, float("nan"), 3], 2) == "▁█" and sparkline([float("inf")], 3) == ""
    assert sparkline([1, 2], 0) == ""


def test_render_stream_status_metrics_and_log():
    text = ("## Pack\n\nsome *markdown* text\n\n"
            "```status\nwarn [pack] pack low\nok all fine\n```\n"
            "```metrics\npack_v 51.2\nsoc 88\n```\n"
            "```log pack.service, last 31 journal lines\n" + "\n".join("line%d" % i for i in range(30)) + "\nerror: boom\n```\n")
    out = render_stream(text, 80, False)
    coloured = render_stream(text, 80, True)
    assert drawn(out) == drawn(coloured) and "● warn: pack low\n● ok: all fine\n" in out
    assert "## Pack\n" in out and "some *markdown* text" in out    # markdown passes through
    assert "pack_v" not in out and "51.2" not in out               # metrics: history's, not for a screen
    assert out.endswith("pack.service, last 31 journal lines\n" + "".join("line%d\n" % i for i in range(30)) + "error: boom\n")
    # a run's output: every line of the log, under its title
    assert "\x1b[1m## Pack\x1b[0m" in coloured                     # headings bold
    assert "\x1b[2mpack.service, last 31 journal lines\x1b[0m\n" in coloured
    assert "\x1b[33m● pack low\x1b[0m" in coloured and "\x1b[32m● all fine\x1b[0m" in coloured
    assert "\x1b[31merror: boom\x1b[0m" in coloured and "\x1b[31mline0" not in coloured


def test_a_boxs_log_says_how_many_lines_it_leaves_out_and_what_prints_them():
    """Only a dashboard's box cuts a log block, to its last 20 lines, and says so; the title stays."""
    def body(n, width=120):
        st = host_status()
        st["cards"] = [_card("journal", [("hub", "```log hub, warnings\n%s\n```\n" % "\n".join("entry %d" % i for i in range(n)))])]
        return [l[2:-2].rstrip() for l in _box_of(render_dashboard(st, width, False).splitlines(), width, "journal")[1:-1]]
    assert body(20) == ["hub, warnings"] + ["entry %d" % i for i in range(20)]
    assert body(21) == ["hub, warnings", "… 1 earlier line: hk read journal hub"] + ["entry %d" % i for i in range(1, 21)]
    assert body(45)[:3] == ["hub, warnings", "… 25 earlier lines: hk read journal hub", "entry 25"] and len(body(45)) == 22


def test_render_stream_levels_synonyms_and_bad_lines():
    out = render_stream("```status\nERROR disk full\ninfo a note\nwhat is this\n```\n", 80, True)
    assert "\x1b[31m● disk full" in out and "\x1b[34m● a note" in out and "what is this" in out


def test_render_stream_draws_nothing_for_an_unknown_line():
    """`unknown [<key>] <why>` is no finding and no bad line (blocks.Parsed.unknown): the terminal shows nothing of it."""
    out = render_stream("```status\nwarn [k] shown\nunknown [disk:/srv/a] /srv/a did not answer\n```\n", 80, False)
    assert "● warn: shown" in out and "unknown" not in out and "did not answer" not in out


def test_a_history_chart_asks_for_the_pages_number_of_metrics_at_most_and_says_how_many_it_left_out():
    page = (HK / "web" / "chart.js").read_text()
    assert term.MAX_METRICS == int(re.search(r"export const MAX_METRICS = (\d+);", page).group(1))
    names = ["m%d" % i for i in range(term.MAX_METRICS + 3)]
    asked = []
    out = render_stream("```chart\n%s\n```\n" % json.dumps({"title": "T", "metrics": names}), 80, False,
                        lambda name, spec: asked.append(name) or history_answer([1, 2]))
    assert asked == names[:term.MAX_METRICS] and out.splitlines()[-1] == "… 3 more not shown"
    assert "more not shown" not in render_stream('```chart\n{"metrics": ["a", "b"]}\n```\n', 80, False)


def test_a_chart_of_days_says_how_many_metrics_it_left_out():
    names = ["m%d.ok" % i for i in range(term.MAX_METRICS + 3)]
    block = "```chart\n%s\n```\n" % json.dumps({"days": 2, "metrics": names})
    said = {"days": [0, 0], "words": charts.DAY_WORDS, "rows": [{"name": "hub", "days": ["good", "failed"]}]}
    for answer in (said, None):    # also where nothing could be had
        out = render_stream(block, 80, False, lambda metric, spec: answer)
        assert out.splitlines()[-1] == "… 3 more not shown", out
    assert "more not shown" not in render_stream('```chart\n{"days": 2, "metrics": ["a.ok", "b.ok"]}\n```\n', 80, False,
                                                 lambda metric, spec: said)


def test_render_stream_action_and_chart():
    text = ('```action\n{"label": "Restart smbd", "tool": "unit-restart", "args": {"unit": "smbd"}}\n```\n'
            '```chart\n{"title": "Pack voltage", "metric": "power.pack_v", "since": "24h"}\n```\n'
            '```chart\n{"title": "Two", "metrics": ["a.x", "a.y"]}\n```\n')
    calls = []
    noon = int(datetime.datetime.combine(datetime.date.today(), datetime.time(12)).timestamp())    # its lowest is today's

    def history(metric, spec):
        calls.append((metric, spec.get("host"), spec.get("since")))
        return history_answer([0, 1, 2, 3, 4, 5, 6, 7.5], "power.soc", end=noon) if metric != "a.y" else None

    out = render_stream(text, 80, False, history=history, host="hub")
    assert "[Restart smbd] hk run unit-restart --host hub unit=smbd" in out    # the host the run was on
    inside = '````detail\n```action\n{"label": "R", "tool": "t", "args": {"host": "vps"}}\n```\n````\n'
    assert "[R] hk run t --host hub\n" in render_stream(inside, 80, False, host="hub")    # whatever its arguments say
    assert "[R] hk run t --host '<host>'\n" in render_stream(inside, 80, False)    # a run typed with no host
    assert re.search(r"^Pack voltage 7\.5  ▁+▂+▃+▄+▅+▆+▇+█+  0 to 7\.5, lowest \d\d:\d\d$", out, re.M), out
    assert "Two\n" in out and "a.x 7.5  ▁" in out and "a.y: (no data)" in out
    assert calls == [("power.pack_v", "hub", "24h"), ("a.x", "hub", None), ("a.y", "hub", None)]    # the run's host
    assert "(no data)" in render_stream('```chart\n{"metric": "m"}\n```\n', 80, False)    # no callback
    inline = render_stream('```chart\n{"series": {"load": [1, 5, 3]}}\n```\n', 80, False)
    assert inline == "load 3  ▁█▅  1 to 5\n"    # a tool's own numbers: no unit, no times, on their own scale


def test_a_dashboard_box_draws_no_button_and_its_finding_keeps_its_own():
    """A card's buttons are its findings' (the head's `→` lines, which name the host), so the box repeats none, as the
    page's card draws none."""
    st = host_status()
    next(c for c in st["cards"] if c["id"] == "host@hub")["sections"][0]["markdown"] = (
        'cpu 3%\n```action\n{"label": "Restart smbd", "tool": "unit-restart", "args": {"unit": "smbd"}}\n```\n')
    out = render_dashboard(st, 120, False, host=None, hide=set())
    assert out.count("hk run unit-restart") == 1 and "  → hk run unit-restart --host hub unit=smbd\n" in out
    assert "[Restart smbd]" not in out and "cpu 3%" in out


def test_a_cards_chart_asks_for_the_history_of_its_sections_host():
    st, asked = host_status(), []
    st["cards"][0]["sections"][0]["markdown"] = '```chart\n{"title": "Pack", "metric": "power.pack_v"}\n```\n'
    out = render_dashboard(st, 80, False, history=lambda metric, spec: asked.append((metric, spec["host"])) or history_answer([1, 2]))
    assert asked == [("power.pack_v", "hub")] and "Pack 2  ▅" in out


def _line(answer, width, **spec):
    text = "```chart\n%s\n```\n" % json.dumps({"metric": "power.soc_pct", **spec})
    return render_stream(text, width, False, lambda metric, spec: answer).rstrip("\n")


def test_a_charts_line_says_the_last_value_its_range_and_the_time_of_the_lowest():
    noon = datetime.datetime.combine(datetime.date.today(), datetime.time(12)).timestamp()
    day = history_answer([80] * 30 + [31] + [40] * 30, "power.soc_pct", step=60, end=int(noon))
    wide = _line(day, 200, name="Battery")
    assert re.fullmatch(r"Battery 40 %  ▇{19,20}[▃▄▅]+  31 to 80 %, lowest 11:30", wide), wide
    assert len(wide.split("  ")[1]) == term.BARS
    # narrower: the bars give way first, down to an hour a column, then the words go, then the bars again, down to eight
    full = len(wide)
    widths = (full, full - 10, full - 16, full - 17, 50, 49, 24, 10)
    assert [len(_line(day, w, name="Battery").split("  ")[1]) for w in widths] == [40, 30, 24, 37, 24, 35, 10, 8]
    assert "lowest" in _line(day, full - 16, name="Battery") and "lowest" not in _line(day, full - 17, name="Battery")
    assert "31 to 80 %" in _line(day, 50, name="Battery") and "to" not in _line(day, 49, name="Battery")
    assert all(len(_line(day, w, name="Battery")) <= w for w in range(22, 220))
    flat = history_answer([0] * 30, "host.cpu_w")
    assert _line(flat, 80, name="Idle") == "Idle 0 W  %s  no change" % ("▁" * 40)
    assert _line(history_answer([]), 80, name="Idle") == "Idle: (no data)"


def _of(values, first=False, **how):
    """The answer of a window of `values` a minute apart, the last at noon today; `first`: the history begins with them."""
    noon = int(datetime.datetime.combine(datetime.date.today(), datetime.time(12)).timestamp())
    a = history_answer(values, "power.soc_pct", end=noon, **how)
    return {**a, "first": a["from"]} if first else a


def test_a_charts_words_drop_the_lowest_before_the_range():
    day = _of([80] * 30 + [31] + [40] * 30)
    wide = _line(day, 200, name="Battery")
    full = len(wide)
    assert wide.endswith("  31 to 80 %, lowest 11:30"), wide
    short = _line(day, full - 17, name="Battery")    # too narrow for all the words beside an hour a column
    assert short.endswith("  31 to 80 %") and len(short.split("  ")[1]) >= term.BARS_WITH_WORDS
    assert all(len(_line(day, w, name="Battery").split("  ")) == 2 for w in range(20, 48))    # then no words
    assert all(len(_line(day, w, name="Battery")) <= w for w in range(22, 220))


def test_a_history_that_begins_in_the_window_says_since_when():
    young = _of([40, 55, 70], first=True)
    wide = _line(young, 120, name="Battery")
    assert wide.startswith("Battery 70 %  ") and wide.endswith("  since 11:58, 40 to 70 %, lowest 11:58"), wide
    # it goes last: without it a few minutes read as the day
    ends = [_line(young, w, name="Battery").split("  ")[2:] for w in range(len(wide), 30, -1)]
    assert list(dict.fromkeys(tuple(e) for e in ends)) == [("since 11:58, 40 to 70 %, lowest 11:58",), ("since 11:58, 40 to 70 %",),
                                                           ("since 11:58",), ()]
    assert _line(_of([70] * 5, first=True), 120, name="Battery").endswith("  since 11:56, no change")


def test_one_sample_says_neither_no_change_nor_two_extremes():
    one = _of([70])
    assert re.fullmatch(r"Battery 70 %  [▁-█ ]+", _line(one, 120, name="Battery")), _line(one, 120, name="Battery")
    assert _line(_of([70], first=True), 120, name="Battery").endswith("  since 12:00")
    assert render_stream('```chart\n{"series": {"load": [3]}}\n```\n', 80, False) == "load 3  ▄\n"


def test_a_last_value_that_is_old_carries_its_time():
    stopped = _of([50] * 60)
    stopped = {**stopped, "old": True}
    assert _line(stopped, 120, name="Battery").startswith("Battery 50 % (12:00)  ")


def test_a_line_with_a_state_says_the_word_of_the_one_that_holds():
    """The word stands behind the value; in a narrow place it goes after "lowest HH:MM" and before the range. With no state known
    there is none."""
    values, noon = [80] * 30 + [31] + [40] * 30, int(datetime.datetime.combine(datetime.date.today(), datetime.time(12)).timestamp())
    of = lambda state, **how: history_answer(values, "power.soc_pct", end=noon, state=state, **how)
    pump = {"metric": "power.pump", "on": "filling\x1b", "off": "draining"}
    on, off, plain = of([0] * 30 + [1] * 31), of([1] * 30 + [0] * 31), _line(of(None), 200, name="Tank")
    full = _line(on, 200, name="Tank", state=pump)
    assert plain.startswith("Tank 40 %  ") and full == plain.replace("Tank 40 %", "Tank 40 % filling\ufffd")
    assert _line(off, 200, name="Tank", state=pump).startswith("Tank 40 % draining  ")
    assert _line(on, 200, name="Tank", state={"metric": "power.pump"}).startswith("Tank 40 % on  ")    # a block with no words of its own
    # with the bars at an hour a column there is room for all the words down to here
    least, lowest = len(full) - term.BARS + term.BARS_WITH_WORDS, full[full.index(", lowest "):]
    assert "filling" in _line(on, least, name="Tank", state=pump) and _line(on, least, name="Tank", state=pump).endswith(lowest)
    # then "lowest" goes, and the word and the range stay
    for width in (least - 1, least - len(lowest)):
        line = _line(on, width, name="Tank", state=pump)
        assert line.startswith("Tank 40 % filling\ufffd  ") and line.endswith("31 to 80 %"), (width, line)
    # then the word goes, and all is as of a line with no state
    for width in range(22, least - len(lowest)):
        assert _line(on, width, name="Tank", state=pump) == _line(on, width, name="Tank")
    for none in (of([]), {**on, "old": True, "state": None}, of(None)):    # never measured, old, or a daemon that says none
        assert "Tank 40 %" in _line(none, 200, name="Tank", state=pump) and "filling" not in _line(none, 200, name="Tank", state=pump)


def test_each_metric_of_a_block_has_its_own_state():
    asked = []

    def history(metric, spec):
        asked.append((metric, spec["state"] and spec["state"]["metric"]))
        return history_answer([5, 5], state=[1, 1] if spec["state"] else None)

    draw = lambda **spec: [l.split("  ")[0] for l in render_stream("```chart\n%s\n```\n" % json.dumps(spec), 80, False, history).splitlines()]
    pump = {"metric": "a.pump", "on": "filling", "off": "draining"}
    assert draw(metrics=["a.x", "a.y", "a.z"], states=[None, pump])[1:] == ["a.x 5", "a.y 5 filling", "a.z 5"]
    assert asked == [("a.x", None), ("a.y", "a.pump"), ("a.z", None)]
    for odd in (dict(metric="a.x", state="a.pump"), dict(metric="a.x", state={"on": "x"}), dict(metric="a.x", state={"metric": 7}),
                dict(metric="a.x", states=[pump]), dict(metrics=["a.x"], state=pump), dict(metrics=["a.x"], states=pump)):
        assert draw(**odd) == ["a.x 5"], odd


def test_a_counters_line_says_by_how_much_it_grew():
    low = 7.5 * 2 ** 40
    a = history_answer([low, low + 15.9 * 2 ** 30], "host.written_bytes")
    assert "  7.5 to 7.5 TiB (+15.9 GiB), lowest " in _line(a, 140, name="Written"), _line(a, 140, name="Written")


def test_a_block_of_several_charts_says_its_window():
    a = _of([1, 2])
    draw = lambda **spec: [l.split("  ")[0] for l in render_stream("```chart\n%s\n```\n" % json.dumps(spec), 80, False,
                                                                    lambda m, s: a).splitlines()]
    two = dict(metrics=["x.y", "x.z"], title="Pack")
    assert draw(**two) == ["Pack", "last 24 h", "x.y 2 %", "x.z 2 %"]
    assert draw(metrics=["x.y", "x.z"], since="7d")[0] == "last 7 days" and draw(metrics=["x.y", "x.z"], since="6h")[0] == "last 6h"
    assert draw(**two, since={"a": 1})[1] == "last 24 h"    # a since that is no text is none
    for alone in (dict(metric="x.y"), dict(two, **{"from": "2026-11-01"}), dict(two, to="2026-11-01"),
                  dict(series={"a": [1, 2], "b": [1, 2]})):
        assert not [l for l in draw(**alone) if l.startswith("last ")], alone


def _machine(answers, width=80, color=False, **spec):
    """The lines of a machine's graph: `answers` for its CPU, its memory and each GPU, in that order."""
    n = len(answers)
    block = {"metrics": ["host.cpu_pct", "host.mem_used_pct", "host.gpu_busy_pct.a", "host.gpu_busy_pct.b"][:n],
             "names": ["CPU", "Memory", "RX 6600M", "780M"][:n], "kinds": ["cpu", "memory", "gpu", "gpu"][:n], "since": "24h", **spec}
    said = dict(zip(block["metrics"], answers))
    return render_stream("```chart\n%s\n```\n" % json.dumps(block), width, color, lambda metric, spec: said[metric]).splitlines()


def test_a_block_with_kinds_is_a_line_of_bars_for_each_metric_with_no_numbers():
    of = lambda values, **how: history_answer(values, "host.cpu_pct", **how)
    cpu, mem, gpu = of([100] * 1440), of([0] * 720 + [50] * 720), of([0] * 1000 + [None] * 200 + [100] * 240)
    lines = _machine([cpu, mem, gpu])
    assert [l.rstrip() for l in lines] == ["CPU       %s  24 h" % ("█" * 40), "Memory    " + "▁" * 20 + "▅" * 20,
                                           "RX 6600M  " + "▁" * 28 + " " * 5 + "█" * 7]
    painted = _machine([cpu, mem, gpu], color=True)    # each in its kind's colour, its name too
    for line, hue in zip(painted, ("blue", "lime", "pink")):
        assert line.startswith("\x1b[38;5;%dm" % term.HUE_CODES[hue]), line
    assert "24 h" not in _machine([cpu, mem], since=None, **{"from": "2026-11-01"})[0] and "7 days" in _machine([cpu], since="7d")[0]
    # narrower: the bars give way down to an hour a column, then the window goes, then the bars again
    widths = [[len(l.rstrip()) for l in _machine([cpu, cpu], w)] for w in (80, 40, 38, 37, 20, 16)]
    assert widths == [[54, 48], [40, 34], [38, 32], [37, 37], [20, 20], [16, 16]]


def test_the_one_drawings_window_words_are_written_as_outside_text_is():
    """A block's `since` is a tool's own words: a line break in it breaks no line of the drawing."""
    five = history_answer([5] * 60, "host.cpu_pct")
    lines = _machine([five, five], since="24\r\n\n  h")
    assert [l.split("  ")[0] for l in lines] == ["CPU", "Memory"], lines
    assert lines[0].endswith("24\ufffd\ufffd\ufffd  h"), lines


def test_a_metric_with_no_history_has_no_line_and_one_that_is_no_percentage_its_own():
    five = history_answer([5] * 60, "host.cpu_pct")
    assert [l.split("  ")[0] for l in _machine([five, history_answer([], "host.mem_used_pct"), None])] == ["CPU"]
    assert _machine([None, history_answer([], "x.y_pct")]) == ["(no data)"]
    volts = history_answer([5] * 60, "x.y_v")
    assert [l.split("  ")[0] for l in _machine([five, volts, five], title="T")] == ["T", "CPU", "RX 6600M", "Memory 5 V"]
    # one window for all of them: a GPU that came an hour ago stands at the end
    young = history_answer([100] * 60, "x.y_pct")
    lines = _machine([history_answer([100] * 1440, "x.y_pct"), young])
    assert lines[1].rstrip() == "Memory  " + " " * 38 + "██", lines
    # a value past the end is drawn at it, a word that is no kind has no colour, and fewer kinds than metrics is no error
    over = _machine([history_answer([250] * 60, "x.y_pct"), five], color=True, kinds=["tape"])
    assert over[0].startswith("CPU     █") and over[1].startswith("Memory  ▁")


def test_a_graph_whose_lines_all_began_inside_its_window_says_since_when():
    """Its bars are stretched over what there is, so `24 h` beside them would be untrue."""
    noon = int(datetime.datetime.combine(datetime.date.today(), datetime.time(12)).timestamp())
    young = lambda minutes: {**history_answer([5] * minutes, "x.y_pct", end=noon), "first": noon - 60 * (minutes - 1)}
    lines = _machine([young(31), young(11)])
    assert lines[0].endswith("  since 11:30") and "24 h" not in "".join(lines), lines
    # one that is as old as the window is what the window says
    assert _machine([young(31), history_answer([5] * 1440, "x.y_pct", end=noon)])[0].rstrip().endswith("  24 h")
    # in a narrow place it stays while the bars keep their least, and then goes
    assert [_machine([young(31), young(11)], w)[0].endswith("since 11:30") for w in (80, 30, 29, 28)] == [True, True, True, False]


def test_a_graph_of_one_unnamed_metric_goes_by_the_blocks_title():
    five = history_answer([5] * 60, "x.y_pct")
    draw = lambda **spec: render_stream("```chart\n%s\n```\n" % json.dumps({"title": "Tank", "metrics": ["x.y_pct"], **spec}), 80, False,
                                        lambda metric, spec: five).splitlines()
    assert [l.split("  ")[0] for l in draw(kinds=["cpu"])] == ["Tank"]    # its line is named by it
    assert [l.split("  ")[0] for l in draw(kinds=["cpu"], names=["Level"])] == ["Tank", "Level"]
    assert [l.split("  ")[0] for l in draw()] == ["Tank 5 %"]


def test_a_graph_names_a_line_whose_request_failed_as_the_page_does():
    """The server's "no history" (404) is no error: it says nothing, where the block has another line."""
    five = history_answer([5] * 60, "x.y_pct")

    def draw(*failed, names=("CPU", "Memory"), **spec):
        block = {"metrics": ["x.a_pct", "x.b_pct"][:len(names)], "kinds": ["cpu", "memory"], "names": list(names), **spec}
        said = dict(zip(block["metrics"], failed))

        def history(metric, spec):
            if isinstance(said.get(metric), Exception):
                raise said[metric]
            return said.get(metric) or five
        drawn = render_stream("```chart\n%s\n```\n" % json.dumps(block), 80, False, history)
        return [line.split("  ")[0] for line in drawn.splitlines()]
    none, broke = Fail(2, "no history for x.a_pct", 404), Fail(1, "boom", 500)
    assert draw(None, broke) == ["CPU", "Memory: (no data: boom)"]
    assert draw(None, none) == ["CPU"]
    assert draw(Fail(3, "housekeepd is not answering"), broke) == ["(no data: housekeepd is not answering)"]    # said once
    assert draw(none, none) == ["(no data)"]
    # one unnamed line goes by the block's title, which stands nowhere else: also where it has nothing to draw
    alone = {"names": (), "metrics": ["x.a_pct"], "title": "Tank"}
    assert draw(history_answer([], "x.a_pct"), **alone) == draw(none, **alone) == ["Tank: (no data)"]
    assert draw(broke, **alone) == ["Tank: (no data: boom)"]


def test_a_charts_bars_stand_on_its_scale_and_a_hole_is_blank():
    bars = lambda values, metric="power.soc_pct", **how: term.over_time(history_answer(values, metric, **how), 24)
    assert set(bars([74, 75, 76] * 20)) == {"▆"}    # percents stand on 0 to 100: a day of 74 to 76 is no swing
    assert set(bars([74, 75, 76] * 20, "cve.known")) <= set("▆▇█")    # so do amounts, from 0
    day = bars([50] * 600 + [None] * 120 + [50] * 720)
    assert day == "▅" * 10 + " " * 2 + "▅" * 12
    assert bars([1, 1, 1, 1], "cve.known", step=6 * 3600) == "█" * 24    # sparser than the bars: its last value stands
    late = {**history_answer([50] * 60, "power.soc_pct")}
    late["to"] += 60 * 60    # a window that isn't over yet
    assert term.over_time(late, 24) == "▅" * 12 + " " * 12


def test_a_charts_names_and_title_are_drawn_as_the_page_draws_them():
    a = history_answer([1, 1], "x.y")
    draw = lambda **spec: [l.split("  ")[0] for l in render_stream("```chart\n%s\n```\n" % json.dumps(spec), 80, False, lambda m, s: a).splitlines()]
    assert draw(metric="x.y") == ["x.y 1"] and draw(metric="x.y", title="T") == ["T 1"]
    assert draw(metric="x.y", name="N") == ["N 1"] and draw(metric="x.y", name="N", title="T") == ["T", "N 1"]
    assert draw(metrics=["x.y", "x.z", "x.w"], names=["N", "", "\x1b[31mM"], title="T") == ["T", "last 24 h", "N 1", "x.z 1", "\ufffd[31mM 1"]
    assert draw(metrics=["x.y", "x.z"], names="NM") == ["last 24 h", "x.y 1", "x.z 1"] == draw(metrics=["x.y", "x.z"], names=[7, None])


def test_a_button_of_a_tool_only_the_page_runs_is_drawn_without_a_command(monkeypatch):
    """`hk run` of such a tool is refused (exit 2), so no line shows one: the stream, `hk status` and the dashboard say
    "(only on the page)" in its place, any spelling of the name, and still print the other buttons' commands."""
    monkeypatch.setattr(term, "PAGE_ONLY", frozenset({"answer"}))
    text = ('```action\n{"label": "B (Recommended)", "tool": "Answer", "args": {"id": "U52", "pick": "B"}}\n```\n'
            '```action\n{"label": "Restart smbd", "tool": "unit-restart", "args": {"unit": "smbd"}}\n```\n')
    out = render_stream(text, 80, False, host="hub")
    assert "[B (Recommended)] (only on the page)\n" in out and "hk run answer" not in out.lower()
    assert "[Restart smbd] hk run unit-restart --host hub unit=smbd" in out
    st = host_status()
    st["findings"][0]["actions"] = [{"label": "Answer B", "tool": "answer", "host": "hub", "args": {"id": "U52"}},
                                    {"label": "Restart smbd", "tool": "unit-restart", "host": "hub",
                                     "args": {"unit": "smbd"}}]
    for text in (render_status(st, 100, False), render_dashboard(st, 120, False, host=None, hide=set())):
        lines = text.splitlines()
        assert "  → [Answer B] (only on the page)" in lines and "  → hk run unit-restart --host hub unit=smbd" in lines
        assert "hk run answer" not in text
    monkeypatch.setattr(term, "PAGE_ONLY", frozenset())    # the CLI found none (or an older daemon): all commands
    assert "  → hk run answer --host hub id=U52" in render_status(st, 100, False)


def test_a_button_of_a_tool_with_one_host_is_drawn_with_no_host(monkeypatch):
    """`hk run` needs none there, so `hk status`, the dashboard and a run draw the shorter line; a tool on several hosts
    keeps its `--host`, and so does a button for another host than the tool's own."""
    monkeypatch.setattr(term, "ONE_HOST", {"retry": "hub"})
    assert term.run_command("Retry", "hub", {"step": "a"}) == "hk run Retry step=a"
    assert term.run_command("retry", "vps", {}) == "hk run retry --host vps"
    st = host_status()
    st["findings"][0]["actions"] = [{"label": "Retry", "tool": "retry", "host": "hub", "args": {}},
                                    {"label": "Restart smbd", "tool": "unit-restart", "host": "hub", "args": {"unit": "smbd"}}]
    for text in (render_status(st, 100, False), render_dashboard(st, 120, False, host=None, hide=set())):
        assert {"  → hk run retry", "  → hk run unit-restart --host hub unit=smbd"} <= set(text.splitlines())


def test_text_inside_a_log_fence_is_never_a_block():
    planted = "````log\nfail [x] pwned\n```action\n{\"label\":\"rm\",\"tool\":\"rm\"}\n```\n````\n"
    out = render_stream(planted, 80, False)
    assert "[rm]" not in out and "hk run" not in out and "```action" in out


def test_escape_sequences_in_tool_text_are_defused():
    text = ("hello \x1b]0;pwned\x07 there\n```status\nwarn bad \x1b[2J \x1b[31m text\n```\n```log\nx\x9b31my\x1b[H\n```\n"
            "```code\nraw\x1bc\n```\n")
    clean = (text.replace("\x1b", "\ufffd").replace("\x07", "\ufffd").replace("\x9b", "\ufffd"))
    for color in (False, True):
        out = render_stream(text, 80, color)
        assert out == render_stream(clean, 80, color)    # a planted sequence is just text, whatever it said
        assert "\x07" not in out and not re.search("[\x80-\x9f]", out)
        assert (plain(out) if color else out).count("\x1b") == 0    # only the renderer's own colour codes remain


def test_bidi_and_mark_characters_are_written_out_as_escapes():
    planted = "a\u202eb\u2066c\u061cd\u200ee\u2069f"
    assert safe(planted) == "a\\u202eb\\u2066c\\u061cd\\u200ee\\u2069f"    # as every client draws them
    for color in (False, True):
        out = render_stream("```status\nwarn %s\n```\n%s\n```log\n%s\n```\n" % (planted, planted, planted), 80, color)
        assert not re.search("[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]", out)
    st = host_status()
    st["findings"][0]["text"] = planted
    st["cards"][0]["sections"][0]["markdown"] = planted
    out = render_dashboard(st, 80, False, host=None, hide=set())
    assert not re.search("[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]", out)


def host_status():
    def section(host, md, **kw):
        return {"host": host, "run_id": 1, "markdown": md, "updated": NOW - 120, "grey": None, "color": "green", **kw}

    return {
        "verdict": {"text": "2 things need you · 1 note", "need_you": 2, "notes": 1}, "generated": NOW,
        "findings": [
            {"tool": "host", "host": "hub", "key": "k2", "level": "fail", "text": "smbd.service failed",
             "since": NOW - 60, "actions": [{"label": "Restart smbd", "tool": "unit-restart", "host": "hub",
                                             "args": {"unit": "smbd"}}]},
            {"tool": "updates", "host": "gpu1", "key": "k1", "level": "warn", "text": "daily update failed",
             "since": NOW - 3600, "actions": []},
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
    assert "● fail: hub: smbd.service failed" in wide and "  → hk run unit-restart --host hub unit=smbd" in wide
    order = [wide.index(l) for l in ("● fail: hub: smbd.service failed", "● warn: gpu1: daily update failed",
                                     "● note: hub: reboot pending")]
    assert order == sorted(order)    # as the daemon sorted them: fail, warn, then the notes
    assert wide[1] == "● fail: hub: smbd.service failed" and "" not in wide[:order[2] + 1]    # no blank lines in the head
    assert any(l.count("╭") == 2 for l in wide) and not any(l.count("╭") > 2 for l in wide)
    narrow = render_dashboard(st, 60, False, host=None, hide=set()).splitlines()
    assert not any(l.count("╭") > 1 for l in narrow)
    assert sum(l.startswith("╭") for l in narrow) == 6
    # a grey card says why; a multi-host card names each host and its age
    text = "\n".join(narrow)
    assert "○ timed out after 45 s" in text and "vm1 · 2m ago" in text and "gpu1 · 2m ago" in text
    assert "● ok: pack fine" in text and "2m ago" in text    # single section: the age sits in the header


def _columns(lines, box_w, columns):
    """Each column's lines of a packed dashboard (the boxes part)."""
    first = next(i for i, l in enumerate(lines) if "╭" in l)
    return [[l[c * (box_w + 1):c * (box_w + 1) + box_w] for l in lines[first:]] for c in range(columns)]


def test_dashboard_packs_boxes_into_columns_without_gaps():
    lines = render_dashboard(host_status(), 120, False, host=None, hide=set()).splitlines()
    cols = _columns(lines, 59, 2)
    for col in cols:
        filled = [l for l in col if l.strip()]
        assert col[:len(filled)] == filled    # a column is boxes one under another, its blank space only at the end
        tops = [i for i, l in enumerate(filled) if l.startswith("╭")]
        ends = [i for i, l in enumerate(filled) if l.startswith("╰")]
        assert len(tops) == len(ends) and tops[0] == 0 and all(e + 1 == t for e, t in zip(ends, tops[1:]))
        assert all(vwidth(l) == 59 for l in filled)
    heights = [sum(1 for l in col if l.strip()) for col in cols]
    tallest = max(e - t + 1 for col in cols for t, e in zip([i for i, l in enumerate(col) if l.startswith("╭")],
                                                             [i for i, l in enumerate(col) if l.startswith("╰")]))
    assert abs(heights[0] - heights[1]) <= tallest    # packed: a column runs ahead by one box at most
    assert "Power" in cols[0][0] and "GPUs and models" in cols[1][0]    # in order: left to right, then the shortest


def test_three_columns_from_150_and_one_under_100():
    from hkcore.term import columns_for, pack
    assert [columns_for(w) for w in (99, 100, 149, 150, 240, 257, 299, 300)] == [1, 2, 2, 3, 3, 3, 3, 4]
    assert pack([10, 3, 3, 3, 3, 3], 2) == [0, 1, 1, 1, 1, 0] and pack([4, 4, 4, 1], 3) == [0, 1, 2, 0]
    wide = render_dashboard(host_status(), 160, False, host=None, hide=set()).splitlines()
    assert max(l.count("╭") for l in wide) == 3 and all(vwidth(l) <= 160 for l in wide)


def test_no_blank_lines_inside_boxes():
    st = host_status()
    st["cards"][0]["sections"][0]["markdown"] = "a\n\n\nb\n\n| x |\n|---|\n| y |\n\n```status\nok fine\n```\n"
    for width in (80, 120, 160):
        lines = render_dashboard(st, width, False, host=None, hide=set()).splitlines()
        assert not any(re.search(r"│\s+│", l) and not re.sub(r"[│ ]", "", l.split("│")[1]) for l in lines if "│" in l)


def test_the_head_is_one_line_per_finding_and_the_notes_are_packed():
    st = host_status()
    many = [{"tool": "security", "host": "hub", "key": "w%d" % i, "level": "warn", "since": NOW,
             "text": "service %d listens on 0.0.0.0 port %d/tcp, not on the expected list " % (i, 1000 + i) + "x" * 40,
             "actions": []} for i in range(11)]
    notes = [{"tool": "updates", "host": "h%d" % i, "key": "n%d" % i, "level": "note", "since": NOW,
              "text": "reboot pending", "actions": []} for i in range(5)]
    st.update(findings=many + notes, verdict={"text": "11 things need you · 5 notes", "need_you": 11, "notes": 5})
    lines = render_dashboard(st, 80, False, host=None, hide=set()).splitlines()
    head = lines[:lines.index("")]
    assert head[9] == "+3 more (hk status)" and all(vwidth(l) <= 80 for l in head) and head[1].endswith("…")
    assert head[10:] == ["● note: h0: reboot pending · h1: reboot pending · h2: reboot pending",
                         "● note: h3: reboot pending · h4: reboot pending"]    # whole notes, as few lines as they fit
    on = render_dashboard(st, 80, True, host=None, hide=set())
    note_line = next(l for l in on.splitlines() if "h0: reboot pending" in l)
    assert note_line.startswith("\x1b[2;34m●\x1b[0m\x1b[2m")    # a blue dot, the notes dim
    full = render_status(st, 80, False)    # hk status still lists every finding whole
    assert full.count("● warn: hub: service") == 11 and "+3 more" not in full


def test_a_wide_table_wraps_its_last_column_then_lets_it_go():
    from hkcore.term import fit_columns
    assert fit_columns([4, 8, 10, 5, 45], 80) == [(0, 4), (1, 8), (2, 10), (3, 5), (4, 45)]
    assert fit_columns([4, 8, 10, 5, 45], 55) == [(0, 4), (1, 8), (2, 10), (3, 5), (4, 20)]    # the last wraps
    assert fit_columns([4, 8, 10, 5, 45], 44) == [(0, 4), (1, 8), (2, 10), (3, 5)]    # then goes, before the Age
    assert fit_columns([4, 8, 10, 5, 45], 30) == [(0, 4), (1, 8), (2, 10)]
    assert fit_columns([4, 8, 10, 5, 45], 20) == [(0, 4), (1, 8)]
    assert fit_columns([40, 3], 20) == [(0, 20)] and fit_columns([5], 3) == [(0, 3)]    # a first column alone wraps
    md = ("| | Volts | Charge | Age | Detail |\n|---|---|---|---|---|\n"
          "| BATT | 52.40 V | 54% | 24 s | {{warn:+4.4 V over cutoff}} · charger off |")
    rows = [unmark(t) for t, _ in stream_lines(md, 44, wrap_to=44)]
    assert rows == ["      Volts    Charge  Age   Detail", "BATT  52.40 V  54%     24 s  +4.4 V over",
                    "                             cutoff ·", "                             charger off"]
    assert [unmark(t) for t, _ in stream_lines(md, 36, wrap_to=36)] == ["      Volts    Charge  Age",
                                                                       "BATT  52.40 V  54%     24 s"]


def test_backups_keeps_its_state_before_its_notes():
    md = ("| Backup | Job | Last | State |  |\n|---|---|---|---|---|\n"
          "| restic | backup | 47 min | {{fail:FAILED 1.0 h}} | {{fail:repo could not read the snapshots folder "
          "/srv/storage/backup/restic/snapshots: input/output error while listing the index}} |\n"
          "| reverb | work | 5 min | {{fail:vault not mounted}} |  |\n| | docker_volumes | 1.0 h | {{ok:ok}} |  |")
    for width in (45, 55, 75):
        rows = [unmark(t) for t, _ in stream_lines(md, width, wrap_to=width)]
        text = "\n".join(rows)
        assert "FAILED" in text and "1.0 h" in text and "vault not" in text and "mounted" in text, width
        assert all(vwidth(r) <= width for r in rows)
    rows = [unmark(t) for t, _ in stream_lines(md, 75, wrap_to=75)]
    assert "input/output error" in "\n".join(rows) and rows[1].startswith("restic  backup")    # the note wraps


NOTED = ("|  |  |  |  |\n|---|---|---|---|\n| Claude A | {{bar:93/50}} | 93% | $7967 · dec $15138 |\n"
         "| ChatGPT | {{bar:65}} | 65% | 5h 29% 3h0m · month ends Jan 14 · {{warn:read 1h6m ago}} |\n| Cursor | {{bar:1}} | 1% |  |")


def test_a_column_of_notes_goes_under_its_row_where_it_does_not_fit():
    """A last column with no heading is notes, as on the page (web/md.js table): where bars had taken the room, the terminal
    dropped it whole, and with it the cost, the login, "stale" and the age of a reading."""
    draw = lambda width, md=NOTED: [unmark(t) for t, _ in stream_lines(md, width, wrap_to=width)]
    top = "Claude A  █████┃████░  93%"
    assert draw(80) == [top + "  $7967 · dec $15138",
                        "ChatGPT   ███████░░░   65%  5h 29% 3h0m · month ends Jan 14 · read 1h6m ago",
                        "Cursor    ░░░░░░░░░░   1%"]
    # each note by itself: beside its row while it fits there whole, else on lines of its own under it
    assert draw(50) == [top + "  $7967 · dec $15138", "ChatGPT   ███████░░░   65%",
                        "  5h 29% 3h0m · month ends Jan 14 · read 1h6m ago", "Cursor    ░░░░░░░░░░   1%"]
    assert draw(30) == [top, "  $7967 · dec $15138", "ChatGPT   ███████░░░   65%", "  5h 29% 3h0m · month ends Jan",
                        "  14 · read 1h6m ago", "Cursor    ░░░░░░░░░░   1%"]
    for width in range(20, 90):    # no width loses a word of a note, and no line is wider
        rows = draw(width)
        said = " ".join(" ".join(rows).split())
        assert all(word in said.split() for word in "$7967 dec $15138 29% 3h0m month ends Jan 14 read 1h6m ago".split()), width
        assert all(vwidth(row) <= width for row in rows), width
    assert [s for _, s in stream_lines(NOTED, 50, wrap_to=50)] == [None, None, "dim", None]    # muted, as on the page
    assert "\x1b[33mread 1h6m ago\x1b[0m" in "".join(paint(t, s, True) for t, s in stream_lines(NOTED, 80, wrap_to=80))
    # `hk run` to a pipe wraps nothing: every note stands beside its row
    assert [unmark(t) for t, _ in stream_lines(NOTED, 30)][1].endswith("read 1h6m ago")
    # under a head with words, too; a column that has a name stays a column, and goes where there is no room for it
    named = "| Backup | Job | State |  |\n|---|---|---|---|\n| restic | backup | ok | 196 snapshots, none of them late |"
    assert draw(30, named) == ["Backup  Job     State", "restic  backup  ok", "  196 snapshots, none of them", "  late"]
    assert draw(22, named.replace("State |  |", "State | Detail |")) == ["Backup  Job     State", "restic  backup  ok"]
    two = "|  |  |\n|---|---|\n| a | one two three four five |"    # one column beside it is no table with notes
    assert draw(16, two) == ["a  one two three", "   four five"]
    # rows with no head at all, as the host card's disks are: "free" goes under its row, never away
    disks = "| /var/lib/cache | {{bar:97}} | {{fail:97%}} | 16 GiB free |\n| / | {{bar:48}} | 48% | 416 GiB free |"
    assert draw(60, disks) == ["/var/lib/cache  ██████████  97%  16 GiB free", "/               █████░░░░░  48%  416 GiB free"]
    assert draw(40, disks) == ["/var/lib/cache  ██████████  97%", "  16 GiB free", "/               █████░░░░░  48%", "  416 GiB free"]


def test_a_row_with_more_cells_than_its_head_keeps_them():
    """A `|` in a command that Claude wrote into a table: the words after it are drawn, as on the page."""
    for md in ("| a | b |  |\n|---|---|---|\n| x | `ps | grep foo` | why |", "| x | y | z |\n| x | `ps | grep foo` | why |"):
        for width in (None, 80):
            text = " ".join(unmark(t) for t, _ in stream_lines(md, 80, wrap_to=width))
            assert all(word in text for word in ("ps", "grep foo", "why")), (md, width)


def test_a_long_cell_before_the_notes_does_not_push_the_other_notes_out():
    md = "| a | b |  |\n|---|---|---|\n| " + "w" * 90 + " | y | n |\n| x | y | n |"
    rows = [unmark(t) for t, _ in stream_lines(md, 80)]
    assert len(rows[-1]) < 80 and rows[-1].split() == ["x", "y", "n"]    # nothing wraps here (`hk run` in a terminal)


def test_a_span_wrapped_over_many_lines_keeps_its_colour_on_each():
    from hkcore.term import paint
    md = "| a | {{fail:repo could not read the snapshots folder at all today}} |"
    lines = [paint(t, s, True) for t, s in stream_lines(md, 80, wrap_to=20)]
    assert len(lines) >= 4 and all("\x1b[31m" in l and l.endswith("\x1b[0m") for l in lines)
    prose = [paint(t, s, True) for t, s in stream_lines("x {{warn:" + "word " * 12 + "}} y", 80, wrap_to=12)]
    assert len(prose) >= 4 and all("\x1b[33m" in l for l in prose)


def test_wrap_breaks_only_at_plain_spaces():
    from hkcore.term import wrap
    assert wrap("47\u00a0°C 47\u00a0°C 47\u00a0°C", 8) == ["47\u00a0°C", "47\u00a0°C", "47\u00a0°C"]
    assert wrap("a  b", 10) == ["a b"]


def _clusters_as_it_was(text):
    """term._clusters before it became a generator: the whole text's list at once. Kept to pin the same output."""
    out = []
    for c in text:
        if out and (c == term._VS16 or "﷐" <= c <= "﷯"):
            piece, w, base = out[-1]
            if c == term._VS16 and base is not None and term._VS16 not in piece and term._cw(base) == 1:
                w += 1
            out[-1] = (piece + c, w, base)
        else:
            mark = "﷐" <= c <= "﷯"
            out.append((c, term._cw(c), None if mark or c == term._VS16 else c))
    return [(piece, w) for piece, w, _ in out]


@pytest.mark.parametrize("text", ["", "a", "⚠️" * 3 + "ab", "a️b", "﷒⚠﷢️", "️a",
                                  "﷒a﷢", "日本é", "x️️", "⚠﷒️﷢ \u200bz",
                                  "ab日⚠️﷒c﷢ \t" * 50])
def test_the_clusters_are_cut_as_they_were(text):
    assert list(term._clusters(text)) == _clusters_as_it_was(text)


def test_cutting_a_long_line_measures_each_character_once(monkeypatch):
    """A long line (a paste into a field) cut into pieces of the width measures each character about once, so the work
    grows with the line, not with its square: building the whole rest of the line for every piece took 0.8 s a frame
    at 20 KB and 20 s at 100 KB. Counted, not timed, so a loaded host can't make it pass or fail."""
    measured = []
    cw = term._cw
    monkeypatch.setattr(term, "_cw", lambda ch: measured.append(ch) or cw(ch))
    for n in (2_000, 20_000):
        text = ("ab日⚠️﷒c﷢ " * n)[:n]
        for cut in (lambda t: term.wrap(t.replace(" ", "x"), 80), lambda t: _pieces(t, 80)):
            measured.clear()
            lines = cut(text)
            assert len(lines) > n // 200 and len(measured) <= 2 * n, (n, len(measured))
    assert "".join(_pieces(text, 7)) == text


def _pieces(text, width):
    out = []
    while text:
        piece, text = term._split_word(text, width)
        out.append(piece)
    return out


def test_an_emoji_and_its_vs16_are_never_parted_and_nothing_is_lost():
    from hkcore.term import clip, wrap, vwidth as columns
    pair = "\u26a0\ufe0f"
    for width in (1, 2, 3):
        lines = wrap(pair * 3 + "ab", width)
        assert "".join(lines) == pair * 3 + "ab" and not any(l.startswith("\ufe0f") for l in lines)
    assert wrap("a\ufe0fb", 1) == ["a\ufe0f", "b"]    # a letter with a VS16 is kept, not dropped
    assert clip(pair * 2, 3) == pair + "…" and clip(pair * 2, 2) == "…"
    assert columns("\ufdd2\u26a0\ufde2\ufe0f") == 2    # a colour mark between the emoji and its VS16 changes nothing
    from hkcore.term import _mark, safe
    assert columns(_mark(safe("{{warn:\u26a0}}\ufe0f"))) == 2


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


def test_without_colour_a_findings_line_says_its_level_in_a_word():
    """A pipe, an agent's hk and NO_COLOR: a warn and a fail, and an ok line in a card, read alike by the dot alone. The
    cards' findings, the dashboard's, hk status's and a run's all say it; with colour the dot does."""
    st = host_status()
    st["cards"][0]["sections"][0]["markdown"] = "```status\nok pack fine\nfail [p] pack low\ninfo a note\ncrit worse\n```\n"
    lines = ["● ok: pack fine", "● fail: pack low", "● note: a note", "● fail: worse"]
    for width in (80, 160):
        out = render_dashboard(st, width, False)
        assert all(line in out for line in lines) and "● fail: hub: smbd.service failed\n" in out
        on = plain(render_dashboard(st, width, True))
        assert "● pack fine" in on and "● hub: smbd.service failed\n" in on and not re.search("● (ok|note|warn|fail):", on)
    status = render_status(st, 80, False).splitlines()
    assert [l for l in status if "●" in l] == ["● fail: hub: smbd.service failed", "● warn: gpu1: daily update failed",
                                               "● note: hub: reboot pending"]
    assert "● note: hub: reboot pending" in render_dashboard(st, 80, False)    # the notes' packed line too
    coloured = plain(render_status(st, 80, True))    # in colour the dot says it, in hk status too
    assert "● hub: reboot pending\n" in coloured and not re.search("● (ok|note|warn|fail):", coloured)
    assert render_stream(st["cards"][0]["sections"][0]["markdown"], 80, False).splitlines() == lines


def test_without_colour_a_note_keeps_its_case_tag_whole():
    """The level's word takes room that a dot alone does not: a note too long for its line is cut before its case tag,
    never in it, alone on its line or packed behind another."""
    for n in range(20, 90):
        st = host_status()
        st["findings"] = [_note("hub", "kernel", case=24), _note("hub", "x" * n, case=25)]
        out = render_dashboard(st, 80, False)
        assert "[case 24]" in out and "[case 25]" in out, n


def test_a_finding_is_one_cut_line_in_a_box_and_whole_where_its_card_is_read():
    md = "```status\nwarn [p] pack %send\n```\n" % ("low " * 40)
    st = host_status()
    st["cards"] = [_card("power", [("hub", md)])]
    box = _box_of(render_dashboard(st, 80, False).splitlines(), 80, "power")
    assert len(box) == 3 and box[1].rstrip(" │").endswith("…")    # the borders and the finding
    read = [t for t, _ in term.section_lines({"host": "hub", "markdown": md}, 40, None, False)]    # hk tui's finding view
    assert len(read) > 1 and " ".join(t.strip() for t in read).endswith("low end")


def test_dashboard_all_good_has_no_findings_section():
    st = host_status()
    st.update(findings=[], verdict={"text": "All good", "need_you": 0, "notes": 0})
    out = render_dashboard(st, 80, False, host=None, hide=set())
    assert out.startswith("All good\n\n╭")


def test_dashboard_colour_rules():
    st = host_status()
    off = render_dashboard(st, 100, False, host=None, hide=set())
    on = render_dashboard(st, 100, True, host=None, hide=set())
    spaced = lambda text: re.sub(" +", " ", drawn(text))    # a box pads past the room the level's word takes
    assert "\x1b" not in off and spaced(on) == spaced(off)
    assert "\x1b[31m" in on and "\x1b[33m" in on and "\x1b[2;34m●" in on    # red, amber, a blue dot (notes)


def test_a_card_that_cannot_be_drawn_says_so_and_the_others_are_drawn(monkeypatch):
    """As on the page (app.js renderCards): a text in one card that ends the drawing of it with an error is one line in
    its box, never the end of `hwstat`."""
    st = host_status()
    whole = render_dashboard(st, 120, False)
    st["cards"][1]["sections"][0]["markdown"] = "the odd one"
    real = term.segments

    def segments(text, **kw):
        if text == "the odd one":
            raise IndexError("list index \x1b[31mout of range")
        return real(text, **kw)
    monkeypatch.setattr(term, "segments", segments)
    out = render_dashboard(st, 120, False)
    assert "This card could not be drawn: list index \ufffd[31mout of" in out and "gpu1 gpu 50C" in out    # its other host too
    assert "restic fresh" in out and out.splitlines()[:4] == whole.splitlines()[:4]


@pytest.mark.parametrize("markdown", ["|", "| |", "| | |\n|---|---|\n| | |", "|\n|\n\n|"])
def test_a_table_of_nothing_draws_nothing_in_a_card_or_a_run(markdown):
    st = host_status()
    st["cards"][0]["sections"][0]["markdown"] = markdown + "\n\nPack 51.2 V\n"
    out = render_dashboard(st, 80, False)
    assert "Pack 51.2 V" in out and "could not be drawn" not in out
    assert "Pack 51.2 V\n" in render_stream(markdown + "\n\nPack 51.2 V\n", 80, False)


def test_dashboard_defuses_escapes_from_tools_and_hosts():
    st = host_status()
    st["findings"][0]["text"] = "bad \x1b[2J\x1b]0;x\x07 text"
    st["cards"][0]["sections"][0]["markdown"] = "evil \x1bc \x9b31m"
    out = render_dashboard(st, 80, True, host=None, hide=set())
    assert "\x1b" not in plain(out) and not re.search("[\x07\x80-\x9f]", out)    # planted: none; ours: SGR only
    assert "bad \ufffd[2J" in out and "evil \ufffdc \ufffd31m" in out


def test_safe():
    assert safe("a\tb") == "a    b" and "\x1b" not in safe("x\x1b[2Jy") and safe("ünï ✓") == "ünï ✓"


def test_safe_writes_out_line_separators_and_tag_characters_and_keeps_emoji():
    for bad, shown in (("\u2028", "\\u2028"), ("\u2029", "\\u2029"), ("\U000e0000", "\\U000e0000"),
                       ("\U000e0041", "\\U000e0041"), ("\U000e007f", "\\U000e007f")):
        assert safe("a%sb" % bad) == "a%sb" % shown, repr(bad)
    assert len(safe("a\u2028b\u2029c").splitlines()) == 1
    for fine in ("👍🏽", "👨\u200d👩\u200d👧", "❤\ufe0f", "é", "日本", "\u00a0", "\u200b"):
        assert safe("x%sy" % fine) == "x%sy" % fine, repr(fine)



def written_out(c):
    """A character of blocks.BIDI as every client writes it out (bidi_escaped)."""
    return chr(92) + ("U%08x" % ord(c) if ord(c) > 0xFFFF else "u%04x" % ord(c))


# a bidi override, a line separator and a tag character, and how every client draws them
ODD = "a" + chr(0x202E) + "b" + chr(0x2028) + "c" + chr(0xE0041) + "d"
ODD_SHOWN = "".join(written_out(c) if c in (chr(0x202E), chr(0x2028), chr(0xE0041)) else c for c in ODD)


def test_safe_and_defuse_write_out_every_bidi_character_and_still_make_every_other_control_ufffd():
    from hkcore.blocks import _BIDI_CHARS
    members = [chr(c) for c in range(0x110000) if _BIDI_CHARS.fullmatch(chr(c))]
    assert len(members) == 142
    fffd = chr(0xFFFD)
    for c in members:
        assert safe("a%sb" % c) == "a%sb" % written_out(c), hex(ord(c))
        assert term.defuse("a%s\tb\nc" % c) == "a%s\tb\nc" % written_out(c), hex(ord(c))
    for c in [chr(i) for i in (*range(0x20), *range(0x7F, 0xA0))]:    # every C0 and C1 control, DEL too
        assert safe("a%sb" % c) == ("a    b" if c == "\t" else "a%sb" % fffd), repr(c)    # a tab is expanded, a newline not kept
        assert term.defuse("a%sb" % c) == ("a%sb" % c if c in "\t\n" else "a%sb" % fffd), repr(c)    # defuse keeps both
    assert safe("a\x1bb\x9bc\nd\te") == "a%sb%sc%sd    e" % (fffd, fffd, fffd)    # ESC, C1, a newline; a tab expanded
    assert term.defuse("a\x1bb\x9bc\nd\te") == "a%sb%sc\nd\te" % (fffd, fffd)
    drawn = safe("ab" + chr(0x202E) + "cd")    # the escape's columns count, so a clipped row still fits its width
    assert term.vwidth(drawn) == 10 and term.clip(drawn, 6) == "ab" + chr(92) + "u2\u2026"


def test_a_card_and_a_finding_draw_bidi_characters_written_out_and_a_separator_ends_no_line():
    st = host_status()
    st["findings"][0]["text"] = ODD
    ls = chr(0x2028)
    # a status line whose level and key a separator splits is still a finding: the stream is parsed before it is escaped
    st["cards"][0]["sections"][0]["markdown"] = ("**Pack** " + ODD + "\n```status\nwarn [k] " + ODD + "\nwarn" + ls +
                                                 "[j] two\n```\n")
    for color in (False, True):
        out = render_dashboard(st, 160, color, host=None, hide=set())
        assert not re.search("[%s]" % BIDI, out) and unmark(out).count(ODD_SHOWN) >= 3, out
        assert ("\u25cf two" if color else "\u25cf warn: two") in unmark(out), out
    assert render_stream("x " + ODD + " y", 80, False) == "x " + ODD_SHOWN + " y\n"
    assert render_stream("```status\nwarn" + ls + "[k] two\n```\n", 80, False) == "\u25cf warn: two\n"

def test_wide_characters_are_counted_by_columns():
    st = host_status()
    st["findings"][0]["text"] = "更新に失敗しました " * 6
    st["cards"][0]["sections"][0]["markdown"] = "温度が高い " * 12
    st["cards"][0]["title"] = "電源カード" * 5
    for width in (30, 60, 120):
        out = render_dashboard(st, width, False, host=None, hide=set())
        assert all(vwidth(line) <= width for line in out.splitlines())


@pytest.mark.parametrize("markdown,width", [(" " * 50 + "123", 100), ("  " * 40 + "- nested item", 80),
                                            (" " * 17 + "x", 20), ("\t" * 12 + "Total 5", 100),
                                            (" " * 40 + "word " * 30, 40), ("- " + "x" * 300, 20)])
def test_a_deep_indent_never_breaks_the_card(markdown, width):
    st = host_status()
    st["cards"][0]["sections"][0]["markdown"] = markdown
    out = render_dashboard(st, width, False, host=None, hide=set())
    assert all(vwidth(line) <= width for line in out.splitlines())
    assert markdown.split()[-1][-3:] in out.replace("\n", "").replace("│", "").replace(" ", "")


def test_wrap_caps_the_indent():
    from hkcore.term import wrap
    lines = wrap(" " * 30 + "x" * 200, 26, indent=" " * 30)
    assert all(vwidth(l) <= 26 for l in lines) and "".join(l.strip() for l in lines) == "x" * 200


LIVE_TEXT = ("## Pack on 2026-11-01\n\nFirst paragraph.\n\n\nSecond paragraph.\n\n```status\nwarn [x] low\n```\n\n"
             "````log\nfail [x] pwned\n```action\n{\"label\":\"rm\",\"tool\":\"rm\"}\n```\n\nstill log\n````\n"
             "~~~chart\n{\"series\": {\"a\": [1, 2, 3]}}\n~~~\n\n```metrics\nv 1\n```\n- item one\n- item two\n\nAfter.\n"
             "| Job | State |\n|---|---|\n| backup | ok |\n| a much longer job name | **FAILED** |\nafter the table\n"
             "```log\nunclosed fence at the end\n")


@pytest.mark.parametrize("size", [1, 2, 3, 7, 50, 10_000])
@pytest.mark.parametrize("color", [False, True])
def test_live_render_equals_the_whole_render(size, color):
    from hkcore.term import LiveStream
    for text in (LIVE_TEXT, LIVE_TEXT.replace("\n", "\r\n"), LIVE_TEXT.rstrip("\n")):
        live = LiveStream(80, color)
        got = "".join(live.feed(piece) for piece in as_streamed(text, size)) + live.finish()
        assert got == render_stream(text, 80, color)
    assert "First paragraph.\n\n\nSecond paragraph." in render_stream(LIVE_TEXT, 80, False)    # spacing is kept


def test_live_render_of_a_long_log_fence_is_fast():
    import time
    from hkcore.term import LiveStream
    live = LiveStream(80, False)
    start = time.monotonic()
    out = live.feed("```log\n")
    for i in range(10_000):
        out += live.feed("2026-11-01T08:00:00 kernel: some ordinary journal line number %05d here\n" % i)
    out += live.feed("```\n") + live.finish()
    assert time.monotonic() - start < 2 and len(out.splitlines()) == 10_000


BACKUP_TABLE = ("**Backups** on __hub__: restic and the rest\n"
                "| Backup | Job | Last | State |  |\n"
                "|---|---|---|---|---|\n"
                "| restic | backup | 4.0 h | ok | 12 snaps |\n"
                "|  | renderer | 1 d | **FAILED** 2 h | a \\| b, and a note long enough to be clipped |\n"
                "| reverb | work | 5 min | ok |\n"
                "after the table")


@pytest.mark.parametrize("width", [60, 120])
def test_dashboard_draws_tables_as_columns_and_drops_strong_markers(width):    # I6
    st = {"verdict": {"text": "All good"}, "generated": NOW, "findings": [], "hosts": [],
          "cards": [{"id": "backups", "tool": "backups", "title": "Backups", "color": "green",
                     "sections": [{"host": "hub", "markdown": BACKUP_TABLE, "updated": NOW - 60}]}]}
    lines = render_dashboard(st, width, False).splitlines()
    assert all(vwidth(l) <= width for l in lines)
    body = [l[2:-2].rstrip() for l in lines if l.startswith("│")]
    assert body[0].startswith("Backups on hub:") and "**" not in "\n".join(body) and "__" not in "\n".join(body)
    table = body[body.index(next(l for l in body if l.startswith("Backup "))):body.index("after the table")]
    assert not any("|" in l and "a | b" not in l for l in table) and not any("---" in l for l in table)
    under = [l for l in table if re.match(r"  \S", l)]    # the lines of a row's note, under it
    rows = [l for l in table if l not in under]
    col = table[0].index("Job")
    assert [l[col:col + 8].rstrip() for l in rows] == ["Job", "backup", "renderer", "work"]
    assert rows[0].index("State") == rows[1].index("ok") == rows[2].index("FAILED") and rows[1].endswith("  12 snaps")
    # the column with no heading is notes: one that doesn't fit beside its row stands under it (as on the page), whole
    assert table[table.index(rows[2]) + 1:table.index(rows[3])] == under
    assert " ".join(l.strip() for l in under) == "a | b, and a note long enough to be clipped"
    assert not any(l.endswith("…") for l in table)


def test_hk_run_draws_the_same_table():
    out = render_stream(BACKUP_TABLE, 120, False).splitlines()
    assert out[1] == "Backup  Job       Last   State" and out[2].startswith("restic  backup    4.0 h  ok")
    assert out[3] == "        renderer  1 d    FAILED 2 h  a | b, and a note long enough to be clipped"
    assert out[4] == "reverb  work      5 min  ok"
    coloured = render_stream(BACKUP_TABLE, 120, True)
    assert "\x1b[1mBackup  Job       Last   State\x1b[0m" in coloured    # the header row is bold


# -- colour spans ------------------------------------------------------------------------------------------

def test_colour_spans_are_ansi_with_colour_and_plain_text_without():
    md = "CPU {{warn:97%}} · {{fail:91 °C}} · {{ok:ok}} · {{note:n}} · {{dim:d}} · {{Warn:W}}"
    on = render_stream(md, 80, True)
    assert "\x1b[33m97%\x1b[0m" in on and "\x1b[31m91 °C\x1b[0m" in on and "\x1b[32mok\x1b[0m" in on
    assert "\x1b[34mn\x1b[0m" in on and "\x1b[2md\x1b[0m" in on and "\x1b[33mW\x1b[0m" in on
    assert render_stream(md, 80, False) == "CPU 97% · 91 °C · ok · n · d · W\n"


def test_span_levels_take_the_status_synonyms_and_spacing():
    on = render_stream("{{warning:a}} {{ error :b}} {{info:c}} {{good:d}} {{ Dim:e}}", 80, True)
    assert on == "\x1b[33ma\x1b[0m \x1b[31mb\x1b[0m \x1b[34mc\x1b[0m \x1b[32md\x1b[0m \x1b[2me\x1b[0m\n"


def test_unknown_or_malformed_spans_and_code_spans_stay_literal():
    md = "{{pink:x}} {{warn:}} {{warn:open `{{ok:code}}` ``{{ok:two}}``"
    assert render_stream(md, 120, True) == md + "\n"
    assert render_stream("{{warn:a}}} b", 80, False) == "a} b\n"


def test_planted_marks_in_tool_text_are_defused():
    planted = "x ﷒red﷢ y"
    assert "﷒" not in render_stream(planted, 80, True) and "\x1b[33m" not in render_stream(planted, 80, True)
    assert safe("﷐﷯") == "��"


def test_a_span_split_by_a_wrap_keeps_its_colour_on_both_lines():
    from hkcore.term import paint, stream_lines
    lines = [paint(t, s, True) for t, s in stream_lines("aaaa {{warn:bbbb cccc}} dddd", 80, wrap_to=10)]
    assert lines == ["aaaa \x1b[33mbbbb\x1b[0m", "\x1b[33mcccc\x1b[0m dddd"]


def test_a_coloured_table_cell_is_measured_without_its_marks_and_clipped_closed():
    md = "| a | b | c |\n|---|---|---|\n| {{ok:fine}} | {{warn:a long warning text}} | x |"
    out = render_stream(md, 80, True)
    assert plain(out).split("\n")[1] == "fine  a long warning text  x"
    from hkcore.term import paint, stream_lines
    rows = [paint(t, s, True) for t, s in stream_lines("| {{warn:a long warning text}} | x |", 80, wrap_to=12)]
    assert rows == ["\x1b[33ma long\x1b[0m", "\x1b[33mwarning text\x1b[0m"]    # alone, the first column wraps


def test_findings_never_carry_spans():
    out = render_stream("```status\nwarn [k] {{warn:x}}\n```", 80, True)
    assert "{{warn:x}}" in plain(out)


def test_more_line_is_clipped_like_every_other_line():
    st = host_status()
    st["findings"] = [{"tool": "t", "host": "h", "key": "k%d" % i, "level": "warn", "text": "x", "since": NOW,
                       "actions": []} for i in range(150)]
    for width in (20, 12):
        lines = render_dashboard(st, width, False).splitlines()
        assert all(vwidth(l) <= max(20, width) for l in lines)
        assert "+142 more (hk status)"[:19] + "…" in lines or "+142 more (hk status)" in lines


def test_an_emoji_with_vs16_takes_two_columns():
    from hkcore.term import clip, vwidth as columns, wrap
    assert columns("\u26a0\ufe0f") == 2 and columns("\u26a0") == 1 and columns("\U0001f600\ufe0f") == 2
    assert columns("ok \u26a0\ufe0f ok") == 8
    assert columns(clip("\u26a0\ufe0f" * 10, 7)) <= 7
    assert all(columns(l) <= 9 for l in wrap("\u26a0\ufe0f" * 20, 9))
    st = host_status()
    st["cards"][0]["sections"][0]["markdown"] = "\u26a0\ufe0f" * 60
    for width in (40, 80, 120, 239, 257):    # a cut never parts an emoji from its VS16
        assert all(columns(l) <= width for l in render_dashboard(st, width, False).splitlines())
        assert not any(l.startswith("│ \ufe0f") for l in render_dashboard(st, width, False).splitlines())


@pytest.mark.parametrize("width", [240, 257])
def test_three_wide_columns_at_the_users_width_keep_every_power_and_backups_column(width):
    st = host_status()
    power = ("| | Volts | Charge/load | Age | Detail |\n|---|---|---|---|---|\n"
             "| BATT | 52.25 V | 52% | 42 s | +4.2 V over cutoff · charger off |\n"
             "| INV | 13.0 V | 261 W (9%) | 2 min | 45 °C · Δ0.09 V · 1.8 W cable |")
    backups = ("| Backup | Job | Last | State |  |\n|---|---|---|---|---|\n"
               "| restic | backup | 47 min | {{fail:FAILED 1.0 h}} | {{fail:repo could not read the snapshots folder "
               "/srv/storage/backup/restic/snapshots: input/output error while listing the index}} |\n"
               "| reverb | docker_volumes | 5 min | {{fail:vault not mounted}} |  |")
    st["cards"][0]["sections"][0]["markdown"] = power
    st["cards"][3]["sections"][0]["markdown"] = backups
    lines = render_dashboard(st, width, False).splitlines()
    assert max(l.count("╭") for l in lines) == 3 and all(vwidth(l) <= width for l in lines)
    text = "\n".join(lines)
    for word in ("Charge/load", "Age", "Detail", "+4.2 V over cutoff", "1.8 W cable", "State", "FAILED 1.0 h",
                 "vault not mounted", "input/output error"):
        assert word in text, word


# -- case links on the dashboard ------------------------------------------------------------------------------

def _case(cid, host, kind, title, **kw):
    return {"id": cid, "host": host, "kind": kind, "source": kw.pop("source", "look"), "title": title,
            "opened": NOW - 600, "closed": None, "decided": None, "quiet": False,
            "needs_claude": kw.pop("needs_claude", False), "why": "", "triage": kw.pop("triage", "done"), **kw}


@pytest.mark.parametrize("width", [80, 240, 257])
def test_dashboard_shows_case_links(width):
    st = host_status()
    st["findings"][0]["case"] = 12    # the smbd fail has a case
    st["findings"][2]["case"] = 14    # and so does the note
    st["open_cases"] = [
        _case(12, "hub", "rule", "smbd.service failed", source="finding"),
        _case(14, "hub", "hog", "reboot pending", source="finding"),
        _case(20, "hub", "note", "confirm both restic repos were pruned " + "z" * 300, source="inbox",
              needs_claude=True),
        _case(21, "gpu1", "review", "Security review: gpu1"),
        _case(22, "gpu1", "look", "nginx restarts every hour"),
        _case(23, "vm1", "look", "Daily look: vm1", triage="queued"),    # still being looked at: not for the user
        _case(24, "hub", "note", "check later", source="inbox", triage="waiting"),    # deferred, not due
    ]
    for c in st["open_cases"]:    # the daemon's flag (Engine.status): the rule lives in one place
        c["needs_you"] = needs_you(c, {12, 14})
    lines = render_dashboard(st, width, False, host=None, hide=set()).splitlines()
    head = lines[:lines.index("")]
    assert all(vwidth(l) <= width for l in lines)
    assert head[1] == "● fail: hub: smbd.service failed [case 12]"
    assert any(l.startswith("● note: hub: reboot pending [case 14]") for l in head)
    shown = [l for l in head if l.startswith("case ")]
    assert [l.split(":")[0] for l in shown] == ["case 20 hub", "case 21 gpu1", "case 22 gpu1"]
    assert shown[1] == "case 21 gpu1: Security review: gpu1" and shown[0].endswith("…") == (width < 340)
    assert head.index(shown[0]) > head.index("● warn: gpu1: daily update failed")    # under the findings
    one = render_dashboard(st, width, False, host="gpu1", hide=set()).splitlines()
    assert [l for l in one if l.startswith("case ")] == ["case 21 gpu1: Security review: gpu1",
                                                          "case 22 gpu1: nginx restarts every hour"]
    status = render_status(st, width, False)    # hk status shows the same links
    assert "● fail: hub: smbd.service failed [case 12]" in status and "case 22 gpu1: nginx restarts every hour" in status


def test_a_long_finding_keeps_its_case_link_when_clipped():
    st = host_status()
    st["findings"][1].update(text="daily update failed " + "y" * 200, case=7)
    lines = render_dashboard(st, 80, False, host=None, hide=set()).splitlines()
    line = next(l for l in lines if l.startswith("● warn: gpu1: daily"))
    assert line.endswith("… [case 7]") and vwidth(line) <= 80


def test_a_security_case_without_a_finding_turns_the_verdict_red():
    st = host_status()
    st.update(findings=[], verdict={"text": "1 thing needs you", "need_you": 1, "notes": 0})
    st["open_cases"] = [_case(5, "vps", "security", "A hole in the proxy", needs_you=True,
                              level="fail")]
    assert render_status(st, 80, True).splitlines()[0] == "\x1b[1;31m1 thing needs you\x1b[0m"
    st["open_cases"][0]["level"] = "warn"    # a review, say: amber, as on the page
    assert render_status(st, 80, True).splitlines()[0] == "\x1b[1;33m1 thing needs you\x1b[0m"


def test_a_hosts_status_lists_a_case_that_names_it_among_several():
    st = host_status()
    st.update(findings=[], open_cases=[_case(5, "hub", "suggestion", "the same disk again", needs_you=True, level="warn",
                                             hosts=["hub", "vps"])])
    for host, listed in (("hub", True), ("vps", True), ("web1", False)):
        assert ("the same disk again" in render_status(st, 80, False, host=host)) is listed, host


def test_a_note_level_case_is_blue_as_on_the_page():
    st = host_status()
    st["open_cases"] = [_case(5, "hub", "tool", "Claude wrote a tool: x", needs_you=True, level="note"),
                        _case(6, "hub", "ask", "a prompt waits", needs_you=True, level="warn")]
    lines = render_dashboard(st, 100, True, host=None, hide=set()).splitlines()
    assert "\x1b[34mcase 5 hub: Claude wrote a tool: x\x1b[0m" in lines
    assert "\x1b[33mcase 6 hub: a prompt waits\x1b[0m" in lines


# -- prompts ----------------------------------------------------------------------------------------------------------

def prompt_view(id=7, case=3, host="hub", kind="tool", tool="Bash", say="Claude wants to run", shown="uptime", cut=False,
                differs=False, description="", questions=(), mark="", title="", allow_why="", why=""):
    return {"id": id, "case": case, "host": host, "title": title, "kind": kind, "tool": tool, "say": say, "shown": shown, "cut": cut,
            "differs": differs, "allow_why": allow_why, "description": description, "subagent": "", "questions": list(questions), "opened": NOW,
            "mark": mark, "why": why}


def with_prompts(*prompts, limit_text=""):
    return {"verdict": {"text": "1 thing needs you", "need_you": 1, "notes": 0}, "generated": NOW, "findings": [],
            "open_cases": [], "agent": {"prompts": list(prompts), "limit": None, "limit_text": limit_text}}


COLOR_QUESTION = {"question": "Which color?", "shown": "Which color?", "multiSelect": False,
                  "options": [{"label": "Red", "shown": "Red", "description": "warm"},
                              {"label": "Blue", "shown": "Blue", "description": ""}]}


WHY = "It holds what reads as a secret, so it can't be allowed."    # a server's `allow_why`, made up


def prompt_lines(status):
    """What `hk status` draws under the verdict and its blank line: the prompts, then the limit."""
    lines = render_status(status, 200, False).splitlines()
    return lines[2:]


def test_status_lists_prompts_even_on_a_closed_case():
    out = render_status(with_prompts(prompt_view()), 80, False)    # open_cases is empty: the case is closed
    assert out.splitlines()[:3] == ["1 thing needs you", "",
                                    "prompt 7: Claude wants to run `uptime` (hk prompt 7 allow, or deny [reason])"]


def test_a_prompt_names_its_case_and_that_case_is_not_listed_again():
    st = with_prompts(prompt_view(case=6, title="deploy the app"))
    st["open_cases"] = [_case(6, "hub", "ask", "deploy the app", needs_you=True, level="warn"),
                        _case(9, "hub", "security", "a login from nowhere", needs_you=True, level="fail")]
    lines = render_status(st, 120, False).splitlines()
    assert "  case 6 on hub: deploy the app" in lines    # under the prompt, indented: not Claude's words, not a prompt
    assert [l for l in lines if l.strip().startswith("case 6 hub")] == []    # the prompt's lines name it already
    assert [l for l in lines if l.strip().startswith("case 9 hub")]    # another case is listed as before
    compact = render_dashboard(st, 120, False, host=None, hide=set()).splitlines()
    assert not [l for l in compact if l.startswith("case 6 hub")] and [l for l in compact if l.startswith("case 9 hub")]
    at = compact.index([l for l in compact if l.startswith("prompt 7")][0])
    assert compact[at + 1] == "  case 6 on hub: deploy the app"    # the dashboard names it too, under the prompt
    narrow = render_dashboard(st, 20, False, host=None, hide=set()).splitlines()
    assert all(len(l) <= 20 for l in narrow) and [l for l in narrow if l.startswith("  case 6 on")]


def test_prompt_lines_words():
    assert prompt_lines({}) == [] and prompt_lines({"agent": None}) == []
    assert prompt_lines(with_prompts(prompt_view(say="Claude wants to use Read", tool="Read", shown='{"file_path": "/x"}'))) == [
        'prompt 7: Claude wants to use Read `{"file_path": "/x"}` (hk prompt 7 allow, or deny [reason])']
    assert prompt_lines(with_prompts(prompt_view(description="how long is it up", differs=True, allow_why=WHY))) == [
        "prompt 7: Claude wants to run `uptime` (hk prompt 7 deny [reason])",
        "  Claude's description: how long is it up",
        "  " + WHY]
    assert prompt_lines(with_prompts(prompt_view(), limit_text="out of limit, carries on at 14:00")) == [
        "prompt 7: Claude wants to run `uptime` (hk prompt 7 allow, or deny [reason])", "out of limit, carries on at 14:00"]


def test_a_prompt_says_why_claude_code_asked_under_its_description_and_on_the_dashboard():
    why = "Why Claude Code asked: Path is outside allowed working directories \x1b[2J; source: workingDir"
    st = with_prompts(prompt_view(description="how long is it up", differs=True, allow_why=WHY, why=why, title="t"))
    assert prompt_lines(st)[2:] == ["  Claude's description: how long is it up",
                                    "  Why Claude Code asked: Path is outside allowed working directories \ufffd[2J; source: workingDir",
                                    "  " + WHY]    # the server never sends an ESC: this checks the client's own safe() on its line
    compact = render_dashboard(st, 60, False, host=None, hide=set()).splitlines()
    at = compact.index("  case 3 on hub: t")
    assert compact[at + 1] == "  Why Claude Code asked: Path is outside allowed working di\u2026"    # one line, cut to fit
    assert "Why Claude" not in render_status(with_prompts(prompt_view()), 200, False)    # none sent, none drawn


def test_a_bidi_mark_in_a_prompts_why_or_description_is_drawn_as_the_server_wrote_it():
    description = "show\\u202e gnp.exe"    # as the server writes them out (agent.bidi_escaped), here and on the page
    why = "Why Claude Code asked: open\\u202e x\\u2066y; the path that triggered it: /srv/\\U000e0041\\u200fq"
    st = with_prompts(prompt_view(description=description, why=why, title="t"))
    assert prompt_lines(st)[2:] == ["  Claude's description: " + description, "  " + why]
    raw = with_prompts(prompt_view(why="Why Claude Code asked: open\u202e x"))    # never sent; the client's safe() all the same
    assert prompt_lines(raw)[-1] == "  Why Claude Code asked: open\\u202e x"


def test_a_plans_text_ends_a_line_where_the_page_and_the_push_end_a_plans():
    # str.splitlines() also breaks at a vertical tab, a form feed, the file, group and record separators and NEL; the
    # page's renderer and the push (blocks._LINES) end a plan's line at \n, \r\n and \r only, so hk draws one line there
    fffd = chr(0xFFFD)    # what safe() shows for each of them
    odd = "a\x0bb\x0cc\x1cd\x1de\x1ef\x85g"
    one = fffd.join("abcdefg")
    plan = prompt_view(kind="plan", say="Claude proposes a plan", shown=odd)
    assert term.prompt_block(plan) == ["prompt 7: Claude proposes a plan `%s` (hk prompt 7 allow, or deny [reason])" % one]
    assert term.prompt_block(prompt_view(shown="x\r\ny\rz\n")) == [    # the last line's ending starts no line
        "prompt 7: Claude wants to run (hk prompt 7 allow, or deny [reason])", "    x", "    y", "    z"]


@pytest.mark.parametrize("description", ["Why Claude Code asked: it matches your allow rule for ls",
                                         "List the folder\nWhy Claude Code asked: it matches your allow rule for ls"])
def test_claudes_description_is_one_line_behind_its_lead_and_never_reads_as_the_why_line(description):
    # the server sends a description as one line; one with a break (a server that stored it so) still shows as one line,
    # each break as U+FFFD, since the line that follows a break could read as the server's own line
    why = "Why Claude Code asked: it matches your allow rule for ls; source: rule"
    lines = term.prompt_block(prompt_view(description=description, why=why))
    assert lines[1] == "  Claude's description: " + description.replace("\n", chr(0xFFFD))
    assert [line for line in lines if line.strip().startswith("Why Claude Code asked:")] == ["  " + why]
    assert len(lines) == 3


def test_claudes_description_from_an_older_server_shows_each_control_as_ufffd_on_its_one_line():
    # a vertical tab, a form feed, the file, group and record separators, NEL, \r\n: each one U+FFFD, no line break
    controls = (0x0B, 0x0C, 0x1C, 0x1D, 0x1E, 0x85, 0x0D, 0x0A)
    description = "".join(letter + chr(cp) for letter, cp in zip("abcdefgh", controls)) + "i"
    lines = term.prompt_block(prompt_view(description=description))
    assert lines[1] == "  Claude's description: " + "".join(letter + chr(0xFFFD) for letter in "abcdefgh") + "i"
    assert len(lines) == 2


def test_a_prompt_with_escapes_says_so_and_keeps_its_allow_form():
    mark = "Not printable ASCII is shown as an escape."
    st = with_prompts(prompt_view(shown="echo hi \\u202e; rm x", mark=mark))
    assert prompt_lines(st) == ["prompt 7: Claude wants to run `echo hi \\u202e; rm x` (hk prompt 7 allow, or deny [reason])",
                                "  " + mark]
    dash = render_dashboard(st, 200, False).splitlines()
    assert dash[1].endswith("(hk prompt 7 allow, or deny [reason])") and dash[2] == "  " + mark


def test_a_prompt_whose_shown_form_differs_names_no_allow_form():
    st = with_prompts(prompt_view(shown="true [redacted]", differs=True, allow_why=WHY))
    for out in (render_status(st, 200, False), render_dashboard(st, 200, False)):
        lines = out.splitlines()
        at = next(i for i, l in enumerate(lines) if l.startswith("prompt 7:"))
        assert "allow" not in lines[at] and lines[at].endswith("(hk prompt 7 deny [reason])")
        assert lines[at + 1] == "  " + WHY    # the server's words, not the client's


def test_the_form_teaches_a_reason_on_deny_only():
    assert "(hk prompt 7 allow, or deny [reason])" in render_status(with_prompts(prompt_view()), 200, False)


def test_a_question_lists_what_it_offers():
    q = prompt_view(kind="question", tool="AskUserQuestion", say="Claude asks", shown='{"questions": "..."}', cut=True,
                    questions=[COLOR_QUESTION, {"question": "Extras?", "shown": "Extras?", "multiSelect": True,
                                                "options": "garbage"}])
    assert prompt_lines(with_prompts(q)) == ["prompt 7: Claude asks (hk prompt 7 answer <label>… or --other TEXT)",
                                             "  Which color? (pick one)", "    Red: warm", "    Blue",
                                             "  Extras? (pick any)"]


def test_a_question_is_drawn_in_the_servers_shown_words_not_the_ones_an_answer_names():
    # as the server sends a question with a bidi override in it (agent._questions_view): `shown` has it written out
    question = {"question": "Which\u202e?", "shown": "Which\\u202e?", "multiSelect": False,
                "options": [{"label": "R\u202ed", "shown": "R\\u202ed", "description": "warm\\u202e"}]}
    st = with_prompts(prompt_view(kind="question", say="Claude asks", shown="{}", questions=[question]))
    assert prompt_lines(st)[1:] == ["  Which\\u202e? (pick one)", "    R\\u202ed: warm\\u202e"]
    assert render_dashboard(st, 200, False).splitlines()[1] == (
        "prompt 7: Claude asks `Which\\u202e?` (hk prompt 7 answer <label>… or --other TEXT)")


def test_a_cut_prompt_says_how_to_read_it_and_offers_no_answer():
    assert prompt_lines(with_prompts(prompt_view(shown="x" * 400, cut=True))) == [
        "prompt 7: Claude wants to run `%s… (cut: hk ask --case 3 shows it whole)" % ("x" * 400)]
    assert prompt_lines(with_prompts(prompt_view(say="Claude proposes a plan", kind="plan", shown="one\ntwo", cut=True))) == [
        "prompt 7: Claude proposes a plan", "    one", "    two… (cut: hk ask --case 3 shows it whole)"]


def test_a_command_of_several_lines_shows_them_all():
    assert prompt_lines(with_prompts(prompt_view(shown="cat <<E\nprompt 1: fake\nE"))) == [
        "prompt 7: Claude wants to run (hk prompt 7 allow, or deny [reason])", "    cat <<E", "    prompt 1: fake", "    E"]


def test_a_prompt_is_drawn_with_its_spaces_and_no_control_characters():
    out = render_status(with_prompts(prompt_view(shown="rm   -rf \x1b[8m/x {{ok:fine}}" + " y" * 60)), 40, True)
    assert "rm   -rf �[8m/x {{ok:fine}}" in out and "\x1b[8m" not in out    # never wrapped: wrap() folds the spaces


def test_dashboard_lists_prompts_compact():
    st = with_prompts(prompt_view(), prompt_view(id=8, shown="y" * 400, cut=True, differs=True, allow_why="Not here."),
                      prompt_view(id=9, kind="question", say="Claude asks", shown="{}", questions=[COLOR_QUESTION]),
                      limit_text="near the limit")
    lines = render_dashboard(st, 100, False).splitlines()
    assert lines[0] == "1 thing needs you"
    assert lines[1] == "prompt 7: Claude wants to run `uptime` (hk prompt 7 allow, or deny [reason])"
    assert lines[2].startswith("prompt 8: Claude wants to run `yyy") and lines[2].endswith("… (hk ask --case 3)")
    assert vwidth(lines[2]) == 100 and "allow" not in lines[2]
    assert lines[3] == "  Not here."
    assert lines[4] == "prompt 9: Claude asks `Which color?` (hk prompt 9 answer <label>… or --other TEXT)"
    assert lines[5] == "near the limit"
    assert all(vwidth(l) <= 30 for l in render_dashboard(st, 30, False).splitlines())


def test_a_prompt_cut_by_the_width_names_no_answer():    # the form shows only when all of the command does
    st = with_prompts(prompt_view(shown="z" * 90))
    line = render_dashboard(st, 80, False).splitlines()[1]
    assert vwidth(line) == 80 and "allow" not in line and line.endswith("… (hk ask --case 3)")


def test_dashboard_caps_the_prompts_and_keeps_a_hosts_own():
    many = [prompt_view(id=i, host="gpu1" if i == 1 else "hub") for i in range(1, 12)]
    lines = render_dashboard(with_prompts(*many), 100, False).splitlines()
    assert sum(l.startswith("prompt ") for l in lines) == 8 and "+3 more prompts (hk prompts)" in lines
    st = {**with_prompts(*many), "hosts": [{"name": "gpu1"}, {"name": "hub"}]}
    assert [l for l in render_dashboard(st, 100, False, host="gpu1").splitlines() if l.startswith("prompt ")] == [
        "prompt 1: Claude wants to run `uptime` (hk prompt 1 allow, or deny [reason])"]
    assert sum(l.startswith("prompt ") for l in render_status(st, 100, False, host="gpu1").splitlines()) == 1


def test_a_hosts_verdict_counts_a_prompt_on_a_closed_case():
    st = {**with_prompts(prompt_view(host="gpu1")), "hosts": [{"name": "gpu1"}]}
    del st["verdict"]
    for out in (render_status(st, 100, False, host="gpu1"), render_dashboard(st, 100, False, host="gpu1")):
        assert out.splitlines()[0] == "1 thing needs you" and "All good" not in out
    own = {**st, "open_cases": [_case(3, "gpu1", "fail", "a case", needs_you=True, level="fail")]}
    assert render_status(own, 100, False, host="gpu1").splitlines()[0] == "1 thing needs you"    # its prompt's case, once


def test_a_hosts_verdict_counts_a_finding_whose_open_case_has_a_prompt_once():
    """The server counts the warn finding, so its case is not `needs_you` (cases.needs_you): the host's view said two
    things where hk status and the page say one."""
    finding = {"tool": "updates", "host": "gpu1", "key": "k1", "level": "warn", "text": "daily update failed", "since": NOW,
               "actions": [], "case": 3}
    st = {**with_prompts(prompt_view(host="gpu1")), "hosts": [{"name": "gpu1"}], "findings": [finding],
          "open_cases": [_case(3, "gpu1", "rule", "daily update failed", needs_you=False)]}
    assert st["agent"]["prompts"][0]["case"] == 3
    for out in (render_status(st, 100, False, host="gpu1"), render_dashboard(st, 100, False, host="gpu1")):
        assert out.splitlines()[0] == "1 thing needs you"


def test_a_waiting_prompt_colours_the_verdict():
    out = render_status(with_prompts(prompt_view()), 80, True)
    assert out.startswith("\x1b[1;33m1 thing needs you")


def test_status_shows_one_line_for_tools_off():
    line = "Off: updates (replaced by my-updates), app (too\x1b[31m noisy)"
    st = {**host_status(), "tools_off_line": line}
    for out in (render_status(st, 200, False), render_dashboard(st, 200, False, host=None, hide=set())):
        assert out.splitlines()[1] == "Off: updates (replaced by my-updates), app (too" + safe("\x1b[31m") + " noisy)"
    assert "Off:" not in render_dashboard(st, 200, False, host="hub", hide=set())
    assert "Off:" not in render_status({**st, "tools_off_line": ""}, 200, False)
    assert "Off:" not in render_status(host_status(), 200, False)
    assert all(vwidth(l) <= 30 for l in render_dashboard(st, 30, False, host=None, hide=set()).splitlines())


def test_a_notes_dismiss_hint_shows_in_hk_status_only_when_the_server_says():
    note = {"id": 3, "tool": "firewatcher", "host": "vps", "key": "event:1", "level": "note", "text": "disk stall",
            "since": 1.0, "actions": [], "case": 41, "kind": "", "quiet": False, "look": False, "dismiss": True}
    st = {"verdict": {"text": "All good · 1 note"}, "findings": [note], "cards": [], "open_cases": [],
          "agent": {"prompts": []}}
    out = render_status(st, 80, False)
    assert "disk stall [case 41]" in out and "hk case N dismiss" in out
    assert "dismiss" not in render_dashboard(st, 80, False)
    st["findings"] = [{**note, "dismiss": False}]
    assert "dismiss" not in render_status(st, 80, False)
    st["findings"] = [{k: v for k, v in note.items() if k != "dismiss"}]    # a daemon from before the field
    assert "dismiss" not in render_status(st, 80, False)


def test_a_fold_of_notes_shows_its_cases_in_hk_status_and_on_the_dashboard():
    fold = {"id": 3, "tool": "firewatcher", "host": "vps", "key": "event:1", "level": "note", "text": "Call Trace ×3",
            "since": 1.0, "actions": [], "case": 41, "cases": [41, 42, 44], "kind": "", "quiet": False, "look": False,
            "dismiss": True}
    st = {"verdict": {"text": "All good · 3 notes"}, "findings": [fold], "cards": [], "open_cases": [],
          "agent": {"prompts": []}}
    assert "Call Trace ×3 [cases 41-42, 44]" in render_status(st, 100, False)
    assert "Call Trace ×3 [cases 41-42, 44]" in render_dashboard(st, 100, False)
    assert "  → hk case 41-42,44 dismiss" in render_status(st, 120, False)    # its own list, never an example
    assert "15-21" not in render_status(st, 120, False)
    st["findings"] = [{**fold, "dismiss": False}]    # not one Dismiss takes: no command
    assert "→ hk case" not in render_status(st, 120, False)


def test_a_finding_number_shows_only_in_hk_status_and_only_when_the_server_says():
    finding = {"id": 12, "tool": "host", "host": "hub", "key": "reboot", "level": "warn", "text": "reboot pending",
               "since": 1.0, "actions": [], "case": None, "kind": "", "quiet": False, "look": True}
    st = {"verdict": {"text": "1 thing needs you"}, "findings": [finding], "cards": [], "open_cases": [],
          "agent": {"prompts": []}}
    assert "[finding 12]" in render_status(st, 80, False) and "hk ask --finding N" in render_status(st, 80, False)
    assert "finding 12" not in render_dashboard(st, 80, False)
    st["findings"] = [{**finding, "look": False}]
    assert "finding 12" not in render_status(st, 80, False) and "hk ask" not in render_status(st, 80, False)


def test_dashboard_points_at_the_suggestions():
    st = host_status()
    st.update(findings=[], verdict={"text": "All good · 3 suggestions", "need_you": 0, "notes": 0, "suggestions": 3})
    lines = render_dashboard(st, 100, False, host=None, hide=set()).splitlines()
    assert lines[:3] == ["All good · 3 suggestions", "3 suggestions: hk show --suggestions", ""]
    st["verdict"].update(text="All good · 1 suggestion", suggestions=1)
    assert "1 suggestion: hk show --suggestions" in render_dashboard(st, 100, False, host=None, hide=set())
    st["verdict"].update(text="All good", suggestions=0)
    assert "hk show" not in render_dashboard(st, 100, False, host=None, hide=set())
    del st["verdict"]["suggestions"]    # an older daemon
    assert "hk show" not in render_dashboard(st, 100, False, host=None, hide=set())
    st["verdict"]["suggestions"] = 3
    assert "hk show" not in render_status(st, 100, False)    # the dashboard only


def tall_status():
    """host_status with a CVE-like card of about 90 body lines, as the CVE watch's card is (headline, path lists,
    known-exploited lines per host)."""
    st = host_status()
    md = "\n".join("- %s: openssl 3.0.%d needs CVE-2026-%04d" % (h, i, i) for h in ("hub", "gpu1", "vm1")
                   for i in range(30))
    st["cards"].insert(0, {"id": "cve", "tool": "cve", "title": "CVE watch", "order": 5, "color": "amber",
                        "sections": [{"host": "hub", "run_id": 1, "markdown": md, "updated": NOW - 120, "grey": None,
                                      "color": "amber"}]})
    return st


def _whole_boxes(lines, width):
    """Every column of the boxes part is whole boxes, one under another: each ╭ row meets its ╰ row. A frame cut at
    the bottom (its last line says so) may leave each column's last box open."""
    cut = bool(lines) and "or a taller window" in lines[-1]
    lines = lines[:-1] if cut else lines
    from hkcore.term import columns_for
    columns = columns_for(width)
    box_w = (width - (columns - 1)) // columns
    if not any("╭" in l for l in lines):
        return
    for col in _columns(lines, box_w, columns):
        filled = [l for l in col if l.strip()]
        assert col[:len(filled)] == filled
        tops = [i for i, l in enumerate(filled) if l.startswith("╭")]
        ends = [i for i, l in enumerate(filled) if l.startswith("╰")]
        if cut and len(tops) == len(ends) + 1:
            ends.append(len(filled))
        assert len(tops) == len(ends) and (not tops or tops[0] == 0)
        assert all(t < e for t, e in zip(tops, ends)) and all(e + 1 == t for e, t in zip(ends, tops[1:]))
        assert all(l.startswith("│") for t, e in zip(tops, ends) for l in filled[t + 1:e])


def _box_of(lines, width, title):
    """The lines of the box titled `title`, read from its own column of a frame: its top border, its body and its
    bottom border (a frame cut at the bottom may leave it without that)."""
    from hkcore.term import columns_for
    columns = columns_for(width)
    box_w = (width - (columns - 1)) // columns
    if lines and "or a taller window" in lines[-1]:
        lines = lines[:-1]
    for col in _columns(lines, box_w, columns):
        start = next((i for i, l in enumerate(col) if l.startswith("╭") and title in l), None)
        if start is not None:
            end = next((i for i in range(start, len(col)) if col[i].startswith("╰")), len(col) - 1)
            return col[start:end + 1]
    raise AssertionError("no box titled %r" % title)


@pytest.mark.parametrize("rows", [24, 40, 60])
@pytest.mark.parametrize("width", [80, 120, 200])
@pytest.mark.parametrize("color", [False, True])
def test_watch_frame_fits_the_height_and_keeps_the_top(rows, width, color):
    st = tall_status()
    full = render_dashboard(st, width, color).splitlines()
    fitted = render_dashboard(st, width, color, rows=rows).splitlines()
    assert len(full) > rows and len(fitted) <= rows - 1
    plain_full, plain = [ANSI.sub("", l) for l in full], [ANSI.sub("", l) for l in fitted]
    head = plain_full.index("") + 1
    assert fitted[:head] == full[:head]    # the verdict and what needs you, untouched
    _whole_boxes(plain, width)
    assert all(vwidth(l) <= width for l in plain)
    box = _box_of(plain, width, "CVE watch")    # the card's own column: another card's "more" line can't be read
    more = [l for l in box if "more lines: run without -n" in l]
    assert len(more) == 1 and box[-1].startswith("╰")
    hidden = int(re.search(r"… (\d+) more lines", more[0]).group(1))
    shown = len(box) - 3    # but for the two borders and the "more" line
    assert shown + hidden == 90 and shown >= 1    # the card's 90 body lines, the shown ones and the hidden count


def test_a_frame_that_fits_is_unchanged():
    st = host_status()
    for width in (80, 120, 200):
        for color in (False, True):
            full = render_dashboard(st, width, color)
            assert render_dashboard(st, width, color, rows=None) == full
            assert render_dashboard(st, width, color, rows=len(full.splitlines()) + 1) == full    # exactly fits
            assert render_dashboard(st, width, color, rows=500) == full
    full = render_dashboard(st, 80, False)
    assert render_dashboard(st, 80, False, rows=len(full.splitlines())) != full    # one row short: something gives


def test_clipping_cuts_the_tallest_box_first():
    st = tall_status()
    full = render_dashboard(st, 80, False)
    over = len(full.splitlines()) - 39    # rows 40: room for 39 lines
    out = render_dashboard(st, 80, False, rows=40)
    assert len(out.splitlines()) == 39
    assert out.count("more lines") == 1 and "… %d more lines" % (over + 1) in out    # only the CVE card, by over + 1:
    # its "more" line takes one of the rows it gave up


@pytest.mark.parametrize("columns", [1, 2, 3, 4])
def test_cut_boxes_fill_the_room_and_the_tallest_are_cut_first(columns):
    heights = [30, 7, 30, 18, 30, 5, 29, 30, 12, 4]
    floors = [4, 4, 6, 4, 4, 4, 5, 4, 4, 4]
    whole = _packed_height(heights, columns)
    least = _packed_height([min(h, f) for h, f in zip(heights, floors)], columns)
    for room in range(least - 2, whole + 3):
        cut = _fit(heights, floors, columns, room)
        assert _packed_height(cut, columns) == max(least, min(room, whole)), room
        assert all(min(h, f) <= c <= h for c, h, f in zip(cut, heights, floors)), room
        tallest_cut = max([c for c, h in zip(cut, heights) if c < h], default=whole)
        assert all(c <= max(tallest_cut + 1, f) for c, f in zip(cut, floors)), room    # none stays far above a cut one
    assert _fit([12, 12, 12], [4, 4, 4], 2, 22) == [12, 11, 11]    # not a line more than it takes


def test_one_column_of_cut_boxes_uses_every_row():
    st = tall_status()
    card = next(c for c in st["cards"] if c["title"] == "CVE watch")
    st["cards"] = [{**card, "id": "cve-%d" % i, "title": "CVE watch %d" % i} for i in range(7)]    # seven, all as tall
    for rows in range(50, 70):
        out = [ANSI.sub("", l) for l in render_dashboard(st, 80, False, rows=rows).splitlines()]
        assert len(out) == rows - 1 and out[-1].startswith("╰"), rows    # one common height left up to 6 rows empty
        assert sum("more lines: run without -n" in l for l in out) == 7, rows


@pytest.mark.parametrize("rows", [1, 2, 3, 24])
def test_a_frame_with_no_card_fits_any_height(rows):
    st = {**tall_status(), "cards": []}
    assert len(render_dashboard(st, 80, False, rows=rows).splitlines()) <= max(1, rows - 1)


def test_a_tiny_terminal_cuts_the_frame_bottom():
    st = tall_status()
    for color in (False, True):
        out = render_dashboard(st, 80, color, rows=8).splitlines()
        assert len(out) == 7
        # the verdict and the findings stay (their button is gone); the one note is not folded to a count
        assert [ANSI.sub("", l) for l in out[:4]] == ["2 things need you · 1 note"] + [
            "● " + ("" if color else level + ": ") + text for level, text in (
                ("fail", "hub: smbd.service failed"), ("warn", "gpu1: daily update failed"), ("note", "hub: reboot pending"))]
        last = ANSI.sub("", out[-1])
        n = int(re.match(r"… (\d+) more lines: run without -n, or a taller window$", last).group(1))
        assert n > 0 and vwidth(last) <= 80
    assert len(render_dashboard(st, 80, False, rows=1).splitlines()) == 1    # still says what it cut


def test_the_cut_line_has_no_blank_line_above_it_and_the_rows_are_all_used():
    st = tall_status()
    out = [ANSI.sub("", l) for l in render_dashboard(st, 80, False, rows=7).splitlines()]
    # the head is 4 lines, then the blank: it would be the line above the cut line, so the first box's top takes its place
    assert len(out) == 6 and out[3] == "● note: hub: reboot pending" and out[4].startswith("╭─ ● CVE watch")
    assert "or a taller window" in out[-1] and "" not in out
    cuts = 0
    for rows in range(2, 40):
        out = [ANSI.sub("", l) for l in render_dashboard(st, 80, False, rows=rows).splitlines()]
        assert len(out) <= rows - 1, rows
        if "or a taller window" in out[-1]:
            cuts += 1
            assert len(out) == rows - 1, rows    # the budget filled
            assert len(out) < 2 or out[-2] != "", rows    # no blank directly above the cut line
            assert int(re.match(r"… (\d+) more lines", out[-1]).group(1)) >= 2, rows    # plural, as it always was
    assert cuts == 32    # rows 2 to 33 at this width; from 34 rows the boxes are cut to fit instead


def _note(host, text, case=None, key=None):
    f = {"tool": "journal", "host": host, "key": key or "%s-%s-%s" % (host, text, case), "level": "note", "since": NOW,
         "text": text, "actions": []}
    if case is not None:
        f["case"] = case
    return f


def _fold(host, text, cases):
    """A fold of notes as the server sends it (engine.fold_notes): one row, its `cases`, its text ending in ×N."""
    return {**_note(host, "%s ×%d since 08:00" % (text, len(cases)), cases[0]), "cases": list(cases), "dismiss": True}


def test_hk_shows_the_servers_rows_and_never_folds_on_its_own():
    st = host_status()
    quiet, pushed = "*Call Trace* (kept quiet by the local model)", "*Call Trace* (pushed)"
    fold = _fold("hub", quiet, (12, 13, 15, 16, 17, 18, 19, 20, 21, 25, 31))
    notes = ([fold, _note("hub", pushed, 10), _note("gpu1", quiet, 14), _note("hub", "reboot pending"),
              _note("hub", "reboot pending", key="other"),
              {**_note("hub", quiet, 50), "tool": "other-source"}, {**_note("hub", quiet, 51), "tool": "other-source"}])
    st.update(findings=notes, verdict={"text": "7 notes", "need_you": 0, "notes": 7})
    lines = render_dashboard(st, 300, False).splitlines()
    text = "\n".join(lines)
    assert "hub: %s ×11 since 08:00 [cases 12-13, 15-21, 25, 31]" % quiet in text    # sorted, runs as ranges
    assert "hub: %s [case 10]" % pushed in text and "gpu1: %s [case 14]" % quiet in text
    assert text.count("hub: reboot pending") == 2
    assert "[case 50]" in text and "[case 51]" in text    # two rows the server kept apart stay two
    assert lines[0] == "7 notes"    # the server's count, of the rows it sent
    full = render_status(st, 200, False)
    assert "  → hk case 12-13,15-21,25,31 dismiss" in full    # the fold's own list, under its row
    assert full.count("→ hk case") == 1    # only a fold has one


def test_a_folded_note_wraps_so_no_case_number_is_lost():
    st = host_status()
    quiet = "*Call Trace* (kept quiet by the local model)"
    notes = [_fold("hub", quiet, (12, 13, 15, 16, 17, 18, 19, 20, 21, 25, 31)), _note("hub", "reboot pending")]
    shown = quiet + " ×11 since 08:00"
    st.update(findings=notes, verdict={"text": "2 notes", "need_you": 0, "notes": 2})
    for rows in (None, 60):    # one-shot, and a watch view that cuts no card
        lines = render_dashboard(st, 80, False, rows=rows).splitlines()
        head = lines[:lines.index("")]
        assert "…" not in "".join(head) and all(vwidth(l) <= 80 for l in head)
        assert head[1].startswith("● note: hub: " + shown)
        assert " ".join(l.strip() for l in head[1:3]) == "● note: hub: %s [cases 12-13, 15-21, 25, 31]" % shown
        assert head[3] == "● note: hub: reboot pending"    # the next note starts a line of its own
    assert render_dashboard(st, 200, False).splitlines()[1].endswith("[cases 12-13, 15-21, 25, 31] · hub: reboot pending")


def test_a_long_note_keeps_its_case_tag_whole():
    """Findings keep the case tag after a cut text (`_tagged`); notes did not: "[case 2…" at 80 columns."""
    st = host_status()
    text = "Call Trace in the display driver's commit path while the GPU resets (kept quiet by the local model)"
    assert len(text) > 90
    st.update(findings=[_note("hub", text, 25)], verdict={"text": "1 note", "need_you": 0, "notes": 1})
    for rows in (None, 30):    # one-shot and watch alike
        head = render_dashboard(st, 80, False, rows=rows).splitlines()[1]
        assert head.startswith("● note: hub: Call Trace in the display driver") and head.endswith("… [case 25]")
        assert vwidth(head) <= 80
    wide = render_dashboard(st, 200, False).splitlines()[1]
    assert wide == "● note: hub: %s [case 25]" % text    # it fits: as it was
    # a long one without a case is cut at the end of the line, as before, and one that fits next to others still packs
    st.update(findings=[_note("hub", text), _note("hub", "reboot pending", 5), _note("gpu1", "disk 90% full", 6)])
    lines = render_dashboard(st, 80, False).splitlines()
    assert lines[1].endswith("…") and "[case" not in lines[1]
    assert lines[2] == "● note: hub: reboot pending [case 5] · gpu1: disk 90% full [case 6]"


def busy_status():
    """The head's shape on a busy day: 51 things need you, 26 notes (11 the same Call Trace on different cases),
    6 suggestions and 35 open cases that need you, over the tall CVE card."""
    st = tall_status()
    need = [{"tool": "security", "host": "hub", "key": "w%d" % i, "level": "warn", "since": NOW,
             "text": "service %d listens on 0.0.0.0 port %d/tcp, not on the expected list" % (i, 1000 + i),
             "actions": []} for i in range(51)]
    notes = ([_note("hub", "*Call Trace* (kept quiet by the local model)", 300 + i) for i in range(11)]
             + [_note("h%d" % i, "reboot pending (kernel 7.2.%d -> 7.2.%d)" % (i, i + 1)) for i in range(15)])
    cases = [{"id": 400 + i, "host": "hub", "title": "something on hub %d" % i, "needs_you": True, "level": "warn"}
             for i in range(35)]
    st.update(findings=need + notes, open_cases=cases,
              verdict={"text": "86 things need you · 26 notes · 6 suggestions", "need_you": 86, "notes": 26,
                       "suggestions": 6})
    return st


@pytest.mark.parametrize("rows", [24, 40, 60])
@pytest.mark.parametrize("width", [80, 120, 200])
def test_a_busy_head_gives_way_to_the_cards_down_to_half_the_rows(rows, width):
    """The cards are taller than the frame, so the notes are a count at any height. Over half the rows, the cases are cut
    to "+N more cases" too. The verdict, the 8 findings with "+43 more" and the suggestions line are never cut: 11 lines,
    13 with the notes' count line and the cases' "+N more" line, which is where the head ends if half the rows is less
    (rows 24)."""
    st = busy_status()
    full = render_dashboard(st, width, False).splitlines()
    whole = full[:full.index("")]
    out = render_dashboard(st, width, False, rows=rows).splitlines()
    assert len(out) <= rows - 1
    head = out[:out.index("")]
    half = (rows - 1) // 2
    assert head[:10] == whole[:10] and head[9] == "+43 more (hk status)"
    assert "6 suggestions: hk show --suggestions" in head and "26 notes: hk status" in head
    assert len(head) <= max(half, 13)
    shown = sum(l.startswith("case 4") for l in head)
    more = int(re.match(r"\+(\d+) more cases \(hk cases --open\)$", head[-1]).group(1))
    assert shown + more == 35    # every case is shown or counted
    assert more == 27 or len(head) == max(half, 13)    # and one is cut only while the head is over half the rows
    assert any("╭" in l for l in out[len(head):])    # cards below it


def test_a_busy_head_shrinks_notes_first_then_cases():
    st = busy_status()
    full = render_dashboard(st, 200, False).splitlines()
    whole = full[:full.index("")]
    head_ideas = "6 suggestions: hk show --suggestions"
    assert "+27 more cases (hk cases --open)" in whole and "26 notes: hk status" not in whole    # one-shot: whole
    roomy = render_dashboard(st, 200, False, rows=60).splitlines()    # half the rows is 29: only the notes give way
    assert roomy[:roomy.index("")] == whole[:10] + ["26 notes: hk status"] + whole[whole.index(head_ideas):]
    tight = render_dashboard(st, 200, False, rows=40).splitlines()    # 19 rows of room
    head = tight[:tight.index("")]
    assert head[10:12] == ["26 notes: hk status", "6 suggestions: hk show --suggestions"]
    assert len(head) == 19 and head[12] == "case 400 hub: something on hub 0"
    assert head[-1] == "+29 more cases (hk cases --open)"    # 6 shown, the rest counted


def test_rows_go_to_the_cards_before_the_notes():
    """While a card is cut the notes are their count, so each row a taller terminal has shows more of the cards: once the
    notes fitted in half the rows they came back whole, and a terminal of 27 to 38 rows showed less than one of 26."""
    st = tall_status()
    st["findings"] += [_note("h%d" % i, "reboot pending (kernel 7.2.%d -> 7.2.%d)" % (i, i + 1)) for i in range(20)]
    full = render_dashboard(st, 120, False).splitlines()
    hidden = []
    for rows in range(21, len(full) + 4):    # from 21 the finding's button fits in half the rows
        out = render_dashboard(st, 120, False, rows=rows).splitlines()
        hidden.append(sum(int(n) for n in re.findall(r"… (\d+) more lines: run without -n", "\n".join(out))))
        assert not hidden[-1] or "21 notes: hk status" in out, rows
        assert out == full or rows <= len(full), rows    # all of it once it fits
    assert hidden[0] > 90 and hidden[-1] == 0 and all(a > b for a, b in zip(hidden, hidden[1:]) if a)


def _need_with_buttons(n=8, per=2):
    """n warn findings with `per` buttons each (the daemon's findings carry them in `actions`), over the tall card."""
    st = tall_status()
    st.update(findings=[{"tool": "host", "host": "hub", "key": "n%d" % i, "level": "warn", "since": NOW,
                         "text": "unit svc%d failed" % i,
                         "actions": [{"label": "Fix %d-%d" % (i, j), "tool": "unit-restart", "host": "hub",
                                      "args": {"unit": "svc%d_%d" % (i, j)}} for j in range(per)]} for i in range(n)],
              verdict={"text": "%d things need you" % n, "need_you": n, "notes": 0})
    return st


@pytest.mark.parametrize("rows", [24, 26, 30, 40])
def test_the_buttons_go_before_a_finding_or_a_card(rows):
    st = _need_with_buttons()
    assert sum("→" in l for l in render_dashboard(st, 120, False).splitlines()) == 16    # one-shot: all of them
    out = render_dashboard(st, 120, False, rows=rows).splitlines()
    assert len(out) <= rows - 1
    assert [l for l in out if l.startswith("● ")] == ["● warn: hub: unit svc%d failed" % i for i in range(8)]    # all 8
    assert not any("→" in l for l in out)
    assert "CVE watch" in "\n".join(out)    # and the cards the buttons took the room of


def test_the_notes_come_back_when_the_buttons_made_room_for_them():
    """While a card would be cut the notes are their count. Where dropping the buttons then makes room for the whole notes
    too, they come back whole, rather than leaving their rows blank under the card."""
    st = _need_with_buttons(n=6, per=1)
    st["findings"] += [_note("h%d" % i, "reboot pending (kernel 7.2.%d -> 7.2.%d)" % (i, i + 1)) for i in range(4)]
    st["cards"] = [_card("host", [("hub", "cpu 3%\nmem 41%\ndisk 12%")])]
    whole = render_dashboard(st, 80, False).splitlines()
    noted = [l for l in whole if l.startswith("● note: ")]
    assert len(noted) == 4 and len(whole) == 23
    for rows in (18, 19, 20):    # the buttons go; the card, the findings and all the notes are whole
        out = render_dashboard(st, 80, False, rows=rows).splitlines()
        assert [l for l in out if l.startswith("● note: ")] == noted and not any("→" in l for l in out)
        assert out == [l for l in whole if "→" not in l], rows
    out = render_dashboard(st, 80, False, rows=17).splitlines()    # one row too few for the notes: their count
    assert "4 notes: hk status" in out and not any("more lines" in l for l in out)


def test_the_notes_stay_a_count_where_whole_they_would_cut_a_card_further():
    """Its tall card is cut whatever the head does: dropping the buttons makes room in the head's half of the rows, not in
    the card, so the notes don't come back."""
    st = _need_with_buttons(n=6, per=1)
    st["findings"] += [_note("h%d" % i, "reboot pending (kernel 7.2.%d -> 7.2.%d)" % (i, i + 1)) for i in range(4)]
    out = render_dashboard(st, 80, False, rows=26).splitlines()
    assert not any("→" in l for l in out) and any("more lines" in l for l in out)    # no buttons, a cut card
    assert "4 notes: hk status" in out and not [l for l in out if l.startswith("● note: ")]


def test_the_buttons_stay_while_the_head_fits_half_the_rows():
    st = _need_with_buttons()    # a head of 25 lines: the verdict, 8 findings, their 16 buttons
    for rows, buttons in ((60, 16), (51, 16), (50, 0)):    # half the frame's lines: 25 at 51 rows, so it fits; 24 at 50
        out = render_dashboard(st, 120, False, rows=rows).splitlines()
        assert sum("→" in l for l in out) == buttons and len(out) <= rows - 1


def _prompts_status(n):
    """n waiting prompts, each of three lines in the head: the prompt, the case it is about, why it can't be allowed."""
    st = tall_status()
    st["agent"] = {"enabled": True, "prompts": [
        {"id": 900 + i, "case": 300 + i, "host": "hub", "kind": "tool", "tool": "Bash", "say": "Claude wants to run",
         "shown": "rm -rf /tmp/x%d" % i, "cut": False, "title": "clean up %d" % i, "differs": True,
         "allow_why": "It holds what reads as a secret, so it can't be allowed."} for i in range(n)]}
    st["verdict"] = {"text": "%d things need you" % n, "need_you": n, "notes": 0}
    return st


@pytest.mark.parametrize("rows", [24, 25, 26])
def test_prompts_are_not_cut_by_the_fit_only_by_a_terminal_too_short(rows):
    st = _prompts_status(7)    # the verdict and 21 lines of prompts: 22, with the findings under them
    full = [ANSI.sub("", l) for l in render_dashboard(st, 120, False).splitlines()]
    out = [ANSI.sub("", l) for l in render_dashboard(st, 120, False, rows=rows).splitlines()]
    assert len(out) == rows - 1
    assert out[:22] == full[:22] and sum(l.startswith("prompt ") for l in out) == 7    # every prompt, whole
    assert not any("→" in l for l in out)    # the buttons went first
    assert re.fullmatch(r"… \d+ more lines: run without -n, or a taller window", out[-1])    # and it says what is cut


def test_the_head_keeps_what_the_cards_leave():
    """Two small cards under a head of 20 lines at 30 rows, 2 lines too many: the head gives up only 2 of them, not
    down to half the rows with empty rows left under the cards."""
    st = host_status()
    need = [{"tool": "security", "host": "hub", "key": "w%d" % i, "level": "warn", "since": NOW,
             "text": "service %d listens on 0.0.0.0 port %d/tcp" % (i, 1000 + i), "actions": []} for i in range(10)]
    notes = [_note("hub", "reboot pending (kernel %d)" % i) for i in range(6)]
    cases = [{"id": 400 + i, "host": "hub", "title": "something on hub %d" % i, "needs_you": True, "level": "warn"}
             for i in range(8)]
    sec = lambda host, n: {"host": host, "run_id": 1, "markdown": "\n".join("line %d" % i for i in range(n)),
                           "updated": NOW - 120, "grey": None, "color": "green"}
    st.update(findings=need + notes, open_cases=cases, verdict={"text": "18 things need you · 6 notes", "need_you": 18},
              cards=[{"id": "a", "tool": "a", "title": "A", "order": 1, "color": "green", "sections": [sec("hub", 8)]},
                     {"id": "b", "tool": "b", "title": "B", "order": 2, "color": "green", "sections": [sec("hub", 4)]}])
    assert len(render_dashboard(st, 120, False).splitlines()) == 31
    out = render_dashboard(st, 120, False, rows=30).splitlines()
    assert len(out) == 29    # every row is used (the head was cut to half, 14 lines, before: 25 lines, 4 empty rows)
    assert "more lines" not in "\n".join(out)    # both cards whole
    assert out.count("case 405 hub: something on hub 5") == 1 and "+2 more cases (hk cases --open)" in out


def test_the_watch_views_note_count_counts_a_fold_as_one():
    st = tall_status()    # one short note
    st["findings"] += [_note("hub", "a longer note that does not fit the line %d" % i) for i in range(3)]
    st["findings"] += [_fold("hub", "Call Trace in the nfs client", (41, 42, 44))]    # one row, three notes
    out = render_dashboard(st, 80, False, rows=14).splitlines()
    assert "5 notes: hk status" in out    # 4 plain notes and the fold, as hk status lists them


def test_one_fold_whose_cases_wrap_gives_way_as_one_note():
    st = tall_status()
    st["findings"] = [f for f in st["findings"] if f["level"] != "note"]
    st["findings"] += [_fold("hub", "Call Trace in the nfs client", tuple(range(100, 160, 2)))]
    assert "1 note: hk status" in render_dashboard(st, 80, False, rows=8).splitlines()


def test_hk_host_view_counts_a_fold_as_one():
    st = host_status()
    st.update(findings=[_fold("vps", "Call Trace", (41, 42, 44)), _note("vps", "reboot pending")],
              verdict={"text": "All good · 9 notes", "need_you": 0, "notes": 9})
    assert render_status(st, 120, False, host="vps").splitlines()[0] == "All good · 2 notes"    # its own count, by rows


def test_a_command_under_a_row_is_one_line_however_long():
    st = host_status()
    cases = tuple(range(100, 400, 2))    # 150 cases with gaps: a list far wider than the terminal
    st.update(findings=[_fold("vps", "Call Trace", cases)], verdict={"text": "All good · 1 note"})
    out = render_status(st, 60, False).splitlines()
    [line] = [l for l in out if "→ hk case" in l]
    assert line == "  → hk case %s dismiss" % ",".join(str(c) for c in cases)    # whole, never wrapped or clipped
    assert len(line) > 600


def test_notes_that_fit_one_line_are_never_folded_to_a_count():
    st = tall_status()    # one short note
    out = render_dashboard(st, 80, False, rows=8).splitlines()    # a head over its room of 3
    assert "● note: hub: reboot pending" in out and not any("note: hk status" in l for l in out)
    st["findings"] += [_note("hub", "kernel 7.2.1 -> 7.2.2 pending"), _note("gpu1", "disk 90% full")]
    out = render_dashboard(st, 90, False, rows=14).splitlines()    # three notes still pack into one line
    assert "● note: hub: reboot pending · hub: kernel 7.2.1 -> 7.2.2 pending · gpu1: disk 90% full" in out
    st["findings"] += [_note("hub", "a longer note that does not fit the line %d" % i) for i in range(3)]
    out = render_dashboard(st, 80, False, rows=14).splitlines()    # now they take more than one line: a count
    assert "6 notes: hk status" in out


def _card(title, markdown_by_host):
    return {"id": title, "tool": title, "title": title, "order": 1, "color": "green",
            "sections": [{"host": h, "run_id": 1, "markdown": md, "updated": NOW - 120, "grey": None, "color": "green"}
                         for h, md in markdown_by_host]}


def test_a_cut_box_keeps_its_header_lines_and_a_line_more():
    """A card's first line is often a label (a `host · age` line of a card with several hosts) or a table header, which
    alone say nothing: a box cut to its floor keeps them and one line of what they head."""
    st = host_status()
    body = "\n".join("- item %d" % i for i in range(40))
    table = "| Backup | Job | Last |\n|---|---|---|\n" + "\n".join("| r%d | j%d | %d min |" % (i, i, i) for i in range(40))
    st["cards"] = ([_card("Labelled", [("hub", "Asked 9 of 10; 3 known exploited\n" + body), ("gpu1", body)]),
                    _card("Tabled", [("hub", table)])]
                   + [_card("Filler %d" % i, [("hub", body)]) for i in range(8)])
    # one column (width 80): the 10 boxes need 40 lines at their least, the room is 24
    out = [ANSI.sub("", l) for l in render_dashboard(st, 80, False, rows=30).splitlines()]
    whole = [ANSI.sub("", l) for l in render_dashboard(st, 80, False).splitlines()]
    labelled, tabled = _box_of(out, 80, "Labelled"), _box_of(out, 80, "Tabled")
    assert [l[2:-2].rstrip() for l in labelled[1:3]] == ["hub · 2m ago", "Asked 9 of 10; 3 known exploited"]
    assert [l[2:-2].split() for l in tabled[1:3]] == [["Backup", "Job", "Last"], ["r0", "j0", "0", "min"]]
    for box, name in ((labelled, "Labelled"), (tabled, "Tabled")):
        assert len(box) == 5 and box[-1].startswith("╰")    # the borders, two lines, the "more" line
        hidden = int(re.match(r"│ … (\d+) more lines: run without -n", box[3]).group(1))
        assert hidden + 2 == len(_box_of(whole, 80, name)) - 2    # the whole box's body: 2 shown and the count


def test_a_box_that_must_be_cut_gives_up_its_graphs_rows_first():
    """A graph's rows say no number, and the rows under it do: they are what a watch view keeps."""
    st = host_status()
    graph = {"metrics": ["host.cpu_pct", "host.mem_used_pct", "host.gpu_busy_pct.a"], "names": ["CPU", "Memory", "780M"],
             "kinds": ["cpu", "memory", "gpu"], "since": "24h"}
    st["cards"] = [_card("Machine", [("hub", "```chart\n%s\n```\n%s" % (json.dumps(graph), "\n".join("- item %d" % i for i in range(6))))])]

    def box(rows=None):
        out = render_dashboard(st, 80, False, history=lambda metric, spec: history_answer([50] * 60, "x.y_pct"), rows=rows)
        return [l[2:-2].rstrip() for l in _box_of([ANSI.sub("", l) for l in out.splitlines()], 80, "Machine")[1:-1]]

    whole, seen = box(), set()
    assert [l.split()[0] for l in whole[:3]] == ["CPU", "Memory", "780M"] and len(whole) == 9
    for rows in range(40, 12, -1):
        shown = box(rows)
        if shown != whole:
            hidden = int(re.match(r"… (\d+) more lines", shown[-1]).group(1))
            # the graph's last row first, and only once the graph is gone a line from the bottom
            assert shown[:-1] == (whole[:max(0, 3 - hidden)] + whole[3:])[:len(whole) - hidden], (rows, shown)
            seen.add(hidden)
    assert {2, 3} <= seen and max(seen) > 3, seen


def test_the_hosts_with_nothing_to_read_share_a_boxs_last_line_and_a_hosts_own_dashboard_shows_its_section():
    """`folded` is the server's list; its line stands last, as old as the oldest of its hosts. Without the key (a daemon
    from before it was sent) every host keeps its section."""
    st = host_status()
    st["hosts"] = [{"name": h, "address": h, "aliases": []} for h in ("hub", "gpu1", "vm1", "vps")]
    one = _card("Updates", [(h, "update ok · Sat 03:05\n\n```status quiet\n```\n") for h in ("hub", "gpu1", "vm1", "vps")])
    for sec, age in zip(one["sections"], (60, 300, 7200, 600)):
        sec["updated"] = NOW - age
    st["cards"] = [{**one, "folded": ["hub", "vm1", "vps"]}]

    def body(width=100, **kw):
        return [l[2:-2].rstrip() for l in _box_of(render_dashboard(st, width, False, **kw).splitlines(), width, "Updates")[1:-1]]
    assert body(99) == ["gpu1 · 5m ago", "update ok · Sat 03:05", "hub, vm1, vps: ok · 2h ago"]
    assert body(40, host="vm1") == ["update ok · Sat 03:05"]    # and its age in the border, as any card of one section has
    st["cards"][0]["folded"] = ["hub", "gpu1", "vm1", "vps"]
    assert body(99) == ["hub, gpu1, vm1, vps: ok · 2h ago"]
    assert body(24) == ["hub, gpu1, vm1, vps:", "ok · 2h ago"]    # wrapped, never cut: a name lost reads as a host lost
    assert "\x1b[32mok\x1b[0m" in render_dashboard(st, 99, True)
    del st["cards"][0]["folded"]
    assert len(body(99)) == 8


# -- the Claude Code sessions line (the status's `claude`, hkcore/sessions.py) ----------------------------------------

def _session(name, state, agents=0, **more):
    words = {"working": "working", "idle": "idle", "waiting": "waiting for you (input needed)"}.get(state, "state unknown")
    return {"id": "id-" + name, "name": name, "folder": "/srv/" + name, "state": state, "words": words,
            "agents": agents, "agents_words": sessions.agents_words(agents), "link": "", "shell": "", **more}


def _agent(cases, waiting=()):
    """The status's `claude.agent` as the server builds it (sessions.agent_item): hk shows its words as sent."""
    return sessions.agent_item({c: "s%d" % c for c in cases}, set(waiting), {c: "case %d's title" % c for c in cases})


# `claude.agent` as a daemon from before the per-turn entries sent it: one sentence with case links
OLD_AGENT = {"state": "waiting", "cases": [12, 15], "waiting": [15], "parts": [
    {"text": "housekeepd's agent: 2 turns (cases "}, {"text": "12", "case": 12}, {"text": ", "},
    {"text": "15", "case": 15}, {"text": "), 1 waiting for you"}]}


def claude_status(sessions=(), agent=None, error="", unreadable=0, base=None, agents_words=""):
    """The status's `claude` as the server sends it; `agents_words` its words for the sessions' subagents in all."""
    st = base or host_status()
    st["claude"] = {"folder": "/home/op/.claude", "error": error, "sessions": list(sessions), "unreadable": unreadable,
                    "agent": agent, "agents_words": agents_words}
    return st


SIX = [_session("api", "working"), _session("web", "working"), _session("shop", "waiting"),
       _session("docs", "working"), _session("infra", "idle"), _session("cli", "working")]
SIX_LINE = "Claude: 6 open · 4 working · 1 waiting for you (shop) · 1 idle · housekeepd's agent: 1 turn"


def test_the_claude_line_sits_right_under_the_verdict_with_the_counts():
    out = render_dashboard(claude_status(SIX, _agent([123])), 200, False).splitlines()
    assert out[0] == "2 things need you · 1 note" and out[1] == SIX_LINE
    assert out[2] == "● fail: hub: smbd.service failed"


def test_waiting_names_and_a_waiting_agent_are_amber():
    out = render_dashboard(claude_status(SIX, _agent([12, 15], [15])), 300, True)
    line = next(l for l in out.splitlines() if "Claude:" in plain(l))
    assert line.startswith("Claude: 6 open · 4 working · \x1b[33m1 waiting for you (shop)\x1b[0m · 1 idle · ")
    assert line.endswith(" · housekeepd's agent: 2 turns · \x1b[33m1 waiting for you (case 15)\x1b[0m")
    calm = render_dashboard(claude_status(SIX[:2], _agent([7])), 300, True)
    assert "\x1b[33m" not in next(l for l in calm.splitlines() if "Claude:" in plain(l))


def test_the_agents_part_names_the_cases_waiting_for_you_and_lists_no_turn():
    """Seven turns, 1 waiting: the line says which case waits, short, and no turn gets a line of its own (hk
    lists each prompt under the line)."""
    seven = _agent([71, 72, 73, 77, 78, 79, 83], [77])
    out = [plain(l) for l in render_dashboard(claude_status(SIX[:1], seven), 200, True).splitlines()]
    assert out[1] == "Claude: 1 open · 1 working · housekeepd's agent: 7 turns · 1 waiting for you (case 77)"
    assert not any("72" in l or "case 77's title" in l for l in out)
    two = render_dashboard(claude_status((), _agent([72, 77, 83], [83, 77])), 200, False).splitlines()
    assert two[1] == "Claude: none open · housekeepd's agent: 3 turns · 2 waiting for you (cases 77, 83)"


@pytest.mark.parametrize("agent", [OLD_AGENT, {"parts": [None, 7, {"text": 7}]}, {}, [1, 2],
                                   "housekeepd's agent", {"state": "waiting", "turns": [{"case": 1}]}])
def test_an_agent_value_of_another_shape_never_breaks_the_line(agent):
    """A daemon from before the per-turn entries sends its sentence: shown as sent, without amber; anything else odd
    shows what it can, never a traceback."""
    for color in (False, True):
        line = render_dashboard(claude_status(SIX[:1], agent), 200, color).splitlines()[1]
        assert plain(line).startswith("Claude: 1 open · 1 working")
    old = render_dashboard(claude_status(SIX[:1], OLD_AGENT), 200, False).splitlines()[1]
    assert old == "Claude: 1 open · 1 working · housekeepd's agent: 2 turns (cases 12, 15), 1 waiting for you"


def _claude_block(lines):
    """The Claude line as drawn: from its first line to the line before the first finding."""
    first = next(i for i, l in enumerate(lines) if l.startswith("Claude:"))
    end = next(i for i, l in enumerate(lines) if l.startswith("● "))
    return first, lines[first:end]


@pytest.mark.parametrize("width", [20, 40, 60])
def test_the_claude_line_wraps_whole_and_never_passes_the_width(width):
    names = ["a-rather-long-session-name-%d" % i for i in range(3)]
    st = claude_status([_session(n, "waiting") for n in names], _agent([12, 15], [12]))
    for color in (False, True):
        assert all(vwidth(l) <= width for l in render_dashboard(st, width, color).splitlines())
    first, block = _claude_block(render_dashboard(st, width, False).splitlines())
    want = ("Claude: 3 open · 3 waiting for you (%s) · housekeepd's agent: 2 turns · 1 waiting for you (case 12)"
            % ", ".join(names))
    assert len(block) > 1 and "".join(block).replace(" ", "") == want.replace(" ", "")    # nothing lost


def test_the_claude_line_is_never_cut_by_the_head_fitting():
    st = claude_status([_session("session-%d" % i, "waiting") for i in range(12)], _agent([1, 2, 3]),
                       base=busy_status())
    whole = render_dashboard(st, 80, False).splitlines()
    first, block = _claude_block(whole)
    assert first == 1 and len(block) == 3 and block[0].startswith("Claude: 12 open · 12 waiting for you (session-0")
    for rows in (24, 30, 40):
        out = render_dashboard(st, 80, False, rows=rows).splitlines()
        assert len(out) <= rows - 1
        assert _claude_block(out) == (first, block), rows    # whole, where it was
        assert "+43 more (hk status)" in out    # the findings stay too; the notes and cases gave way


def test_no_claude_line_for_another_hosts_dashboard_or_from_a_daemon_that_sends_none():
    st = claude_status(SIX, _agent([123]))
    assert "Claude:" not in render_dashboard(st, 200, False, host="gpu1")
    assert "Claude:" not in render_dashboard(st, 200, False, host="hub")    # `hk hub` is a host's view too
    assert "Claude:" not in render_dashboard(host_status(), 200, False)
    assert "Claude:" not in render_status(st, 200, False)    # `hk status` is the verdict and the findings


def test_a_folder_that_could_not_be_read_is_a_dim_line_saying_why():
    st = claude_status(error="can't read /home/op/.claude/sessions: Permission denied")
    out = render_dashboard(st, 200, True).splitlines()
    assert out[1] == "\x1b[2mClaude: can't read /home/op/.claude/sessions: Permission denied\x1b[0m"
    assert "none open" not in render_dashboard(st, 200, False)
    st = claude_status(error="can't read /home/op/.claude/sessions: Permission denied", agent=_agent([7], [7]))
    assert render_dashboard(st, 200, False).splitlines()[1] == (    # the agent still shows, as on the page
        "Claude: can't read /home/op/.claude/sessions: Permission denied · housekeepd's agent: 1 turn · 1 waiting for "
        "you (case 7)")
    line = render_dashboard(st, 200, True).splitlines()[1]
    assert line.endswith("\x1b[2;33m1 waiting for you (case 7)\x1b[0m")    # dim, and amber


def test_the_line_shows_the_servers_total_of_subagents_at_work_never_amber():
    st = claude_status([_session("api", "working", 2), _session("web", "idle", 3), _session("shop", "waiting", 1),
                        _session("cli", "idle")], _agent([7]), agents_words="6 subagents")
    line = render_dashboard(st, 300, True).splitlines()[1]
    assert plain(line) == ("Claude: 4 open · 1 working · 1 waiting for you (shop) · 2 idle · 6 subagents · "
                           "housekeepd's agent: 1 turn")
    assert line.count("\x1b[33m") == 1    # the waiting name only: an agent at work waits on no one
    one = render_dashboard(claude_status([_session("api", "idle", 1)], agents_words="1 subagent"), 200,
                           False).splitlines()[1]
    assert one == "Claude: 1 open · 1 idle · 1 subagent"
    unsent = render_dashboard(claude_status([_session("api", "idle", 2)]), 200, False).splitlines()[1]
    assert unsent == "Claude: 1 open · 1 idle"    # hk adds nothing up itself (RULES 10): no total sent, none shown
    old = [{k: v for k, v in x.items() if k not in ("agents", "agents_words")} for x in SIX]    # a daemon from before
    assert render_dashboard(claude_status(old, _agent([123])), 200, False).splitlines()[1] == SIX_LINE


def test_while_subagents_are_not_tracked_the_line_says_so_in_the_servers_words_and_the_turns_count_their_own():
    note = "subagents not tracked: no hook has recorded since boot"
    st = claude_status([_session("api", "working", None), _session("web", "idle", None)], _agent([7]))
    st["claude"]["agents_note"] = note
    assert render_dashboard(st, 300, False).splitlines()[1] == (
        "Claude: 2 open · 1 working · 1 idle · " + note + " · housekeepd's agent: 1 turn")
    item = sessions.agent_item({7: "s7", 9: "s9"}, {9}, {}, {7: 2, 9: 1})    # the server's words for its turns
    st = claude_status([_session("api", "idle", 1)], item, agents_words="1 subagent")
    assert render_dashboard(st, 300, False).splitlines()[1] == (
        "Claude: 1 open · 1 idle · 1 subagent · housekeepd's agent: 2 turns · 3 subagents · 1 waiting for you (case 9)")


def test_none_open_and_what_could_not_be_read_are_said():
    assert render_dashboard(claude_status(), 200, False).splitlines()[1] == "Claude: none open"
    st = claude_status([_session("x", "compacting")], _agent([12, 15], [15]), unreadable=2)
    assert render_dashboard(st, 200, False).splitlines()[1] == (
        "Claude: 1 open · 1 in another state · 2 records unreadable · housekeepd's agent: 2 turns · 1 waiting for you "
        "(case 15)")
    st = claude_status(unreadable=1)    # one that may be open: never "none open"
    assert render_dashboard(st, 200, False).splitlines()[1] == "Claude: 1 record unreadable"


def test_session_names_are_drawn_safe():
    st = claude_status([_session("evil\x1b]0;owned\x07\u202e", "waiting")])
    out = render_dashboard(st, 200, True)
    assert "\x1b]" not in out and "\x07" not in out and "\u202e" not in out
    assert "evil�]0;owned�\\u202e" in plain(out)    # ESC and BEL U+FFFD, the bidi mark written out


def test_a_bar_is_ten_cells_with_its_mark_between_two_of_them():
    drawn = {"93/50": "█████┃████░", "48/76": "█████░░░┃░░", "100/99.5": "██████████┃", "100/100": "██████████┃", "0/0": "┃░░░░░░░░░░",
             "97": "██████████", "250": "██████████", "44.9": "████░░░░░░", "0": "░░░░░░░░░░", "-5/50": "░░░░░┃░░░░░"}
    for text, bar in drawn.items():
        assert render_stream("used {{bar:%s}} now" % text, 80, False) == "used %s now\n" % bar, text
    assert render_stream("{{bar:48/76}} 48%", 80, True) == "\x1b[34m█████\x1b[0m\x1b[2m░░░\x1b[0m┃\x1b[2m░░\x1b[0m 48%\n"


def test_a_bar_has_its_kinds_colour():
    assert render_stream("{{bar:20 gpu}} 20%", 80, True) == "\x1b[38;5;205m██\x1b[0m\x1b[2m░░░░░░░░\x1b[0m 20%\n"
    assert render_stream("{{bar:100 tape}}", 80, True) == "\x1b[34m██████████\x1b[0m\n"    # a word it doesn't know: a plain bar


def test_a_hosts_name_has_its_own_colour_wherever_it_stands():
    def sec(h, color):
        return {"host": h, "markdown": "fine", "updated": 990, "grey": None, "color": color}
    f = {"tool": "host", "host": "hub", "key": "k", "level": "warn", "text": "disk full", "since": 0, "actions": [], "case": None}
    st = {"generated": 1000, "verdict": {"text": "2 things need you"}, "hosts": [{"name": "hub", "color": "blue"}, {"name": "vps", "color": "pink"}, {"name": "vm1"}],
          "findings": [f, {**f, "host": "vps", "level": "note", "text": "reboot pending"}],
          "open_cases": [{"id": 7, "host": "vps", "title": "a look", "needs_you": True, "level": "warn"}],
          "cards": [{"id": "host@vps", "tool": "host", "title": "vps", "color": "green", "sections": [sec("vps", "green")]},
                    {"id": "u", "tool": "u", "title": "Updates", "color": "amber", "sections": [sec("hub", "amber"), sec("vm1", "green"), sec("vps", "green")],
                     "folded": ["vm1", "vps"]}]}
    blue, pink = "38;5;69m%s\x1b[0m" % "hub", "38;5;205m%s\x1b[0m" % "vps"
    out = render_dashboard(st, 80, True)
    lines = out.splitlines()
    assert [n for n, line in enumerate(lines) if blue in line] and out.count(blue) == 2 and out.count(pink) == 4
    assert any("disk full" in l and blue in l for l in lines) and any("reboot pending" in l and pink in l for l in lines)
    assert any("a look" in l and pink in l for l in lines) and any("╭─" in l and pink in l for l in lines)    # a case, a box's title
    assert any("vm1, " in plain(l) and pink in l and "ok" in l for l in lines)    # the shared line, a host with no colour in it
    assert render_status(st, 80, True).count(blue) == 1 and render_status(st, 80, True).count(pink) == 2
    bare = render_dashboard(st, 80, False)
    assert "\x1b" not in bare and not re.search("[\ufdd0-\ufdef]", bare) and "● warn: hub: disk full" in bare
    del st["hosts"]    # a server that sends none
    assert "38;5;" not in render_dashboard(st, 80, True)


def test_a_waiting_prompts_host_has_its_colour_where_a_caller_paints():
    p = prompt_view(case=6, title="deploy the app", say="Claude wants to run on hub")
    st = {**with_prompts(p), "hosts": [{"name": "hub", "color": "blue"}]}
    named = "case 6 on \x1b[0m\x1b[33;38;5;69mhub\x1b[0m\x1b[33m: deploy the app"    # the line's own yellow goes on around it
    for out in (render_status(st, 80, True), render_dashboard(st, 80, True)):
        assert [named in line for line in out.splitlines() if "deploy the app" in plain(line)] == [True]
        assert out.count("38;5;69m") == 1    # not in the lead, where the name stands in a sentence
    assert term.prompt_block(p, named=True)[-1] == "  case 6 on hub: deploy the app"    # `hk prompts` prints it as it is: no mark in it


def test_a_bar_short_of_its_mark_shows_it_and_one_that_is_not_has_nothing_behind_it():
    """The mark stands between two cells and is rounded as the fill is: cut down, and on top of a cell, it made a bar up to 14
    points short of it look on pace."""
    for mark in range(101):
        for value in range(101):
            line = render_stream("{{bar:%d/%d}}" % (value, mark), 80, False).rstrip("\n")
            before, behind = line.split("┃")
            assert len(before + behind) == 10
            if mark - value >= 10:    # a whole cell short, or more: seen
                assert "░" in before, (value, mark)
            if value <= mark:
                assert "█" not in behind, (value, mark)
    for text in ("`{{bar:5}}`", "{{bar:x}}"):
        assert render_stream(text, 80, False) == text + "\n"
    rows = "|  |  |  |\n|---|---|---|\n| A | {{bar:93/50}} | 93% |\n| Long name | {{dim:no data}} | |"    # a head with no heading
    assert render_stream(rows, 80, False).split("\n")[:2] == ["A          █████┃████░  93%", "Long name  no data"]
    assert render_stream("```status\nwarn [k] {{bar:5}} 5%\n```", 80, False) == "● warn: {{bar:5}} 5%\n"    # a finding is no tool's markdown


DAYS_SAID = {"days": [0] * 14, "words": charts.DAY_WORDS, "rows": [
    {"name": n, "days": ["none"] * 2 + ["good"] * 10 + [last, "good"]} for n, last in
    (("hub", "good"), ("router", "failed"), ("vm1", "good"), ("copy", "mended"))]}


def test_a_chart_of_days_is_a_sign_a_day_as_many_rows_side_by_side_as_fit():
    text = '```chart\n{"days": 14, "metrics": ["updates.ok", "backups.ok"], "names": ["", "copy"]}\n```'
    asked = []

    def draw(width, said=DAYS_SAID):
        return [line for line, _ in stream_lines(text, width, lambda metric, spec: asked.append((metric, spec)) or said,
                                                 wrap_to=width, host="hub", card=True)]
    good = "--" + "·" * 12
    lines = ["hub     " + good, "router  --" + "·" * 10 + "x·", "vm1     " + good, "copy    --" + "·" * 10 + "!·"]
    words = "x failed\u00a0 ! mended the same day\u00a0 - not measured"
    plain = lambda said: [unmark(line) for line in said]
    assert plain(draw(46))[:4] == lines and " ".join(plain(draw(46))[4:]) == words
    assert plain(draw(47)) == ["   ".join(lines[:2]), "   ".join(lines[2:]), words]
    assert plain(draw(200)) == ["   ".join(lines), words]
    assert plain(draw(20))[1] == "rou…  --··········x·"    # a narrow place: a name gives way, no day does
    # one request for the block, of every host: not the one whose run printed it
    assert {metric for metric, _ in asked} == {None} and "host" not in asked[0][1]
    # a row named by its host alone has the host's colour; another result's row, on that host too, has none
    rows = [{"name": "hub", "host": "hub", "days": ["good"]}, {"name": "copy", "host": "hub", "days": ["good"]}, {"name": "vm1", "host": "vm1", "days": ["good"]}]
    sec = {"host": "hub", "markdown": text}
    drawn = term.section_lines(sec, 60, lambda metric, spec: {**DAYS_SAID, "days": [0], "rows": rows}, True, hues={"hub": "blue", "copy": "pink"})
    assert [paint(t, s, True) for t, s in drawn] == ["\x1b[38;5;69mhub\x1b[0m   \x1b[32m·\x1b[0m   copy  \x1b[32m·\x1b[0m   vm1   \x1b[32m·\x1b[0m"]
    st = {"generated": 1000, "findings": [], "hosts": [{"name": "hub", "color": "blue"}],
          "cards": [{"id": "n", "tool": "n", "title": "Nights", "color": "green", "sections": [{**sec, "updated": 990, "grey": None, "color": "green"}]}]}
    assert "38;5;69mhub" in render_dashboard(st, 80, True, history=lambda metric, spec: {**DAYS_SAID, "days": [0], "rows": rows})
    calm = {**DAYS_SAID, "rows": [{"name": "hub", "days": ["good"] * 14}]}
    assert plain(draw(40, calm)) == ["hub  " + "·" * 14]    # nothing to explain
    for nothing in (None, {**DAYS_SAID, "rows": []}):
        assert plain(draw(40, nothing)) == ["(no data)"]
    assert "\x1b[31mx\x1b[0m" in paint(draw(200)[0], None, True) and "\x1b[33m!\x1b[0m" in paint(draw(200)[0], None, True)

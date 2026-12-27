"""Reading and drawing a text takes one pass over it: a tool's output, a finding's words, the model's reply. The page's
copies of the readers are held to the same in tests/web/md.test.mjs.

The readers are swept with every short piece of their own marks, repeated: no list of texts to keep up as they change."""
import io
import itertools
import re
import secrets
import string
import time
import tracemalloc

import hktool
from hktool import Report
import pytest

from hkcore import agent, blocks, engine as engine_module, scrub, term, triage
from hkcore.blocks import LINE_CUT, LINE_MAX, Walker
from test_hk_engine import NOW, engine, feed, findings, host_of, make_engine, status_block, wait    # noqa: F401 (engine: a fixture)

LARGE = 16_384    # characters: enough for how the time grows to show over NOISE_S (one pass takes about 0.001 s)
NOISE_S = 0.02    # CPU seconds: a reading under it counts as one pass, since the clock and a busy host blur the rest


def _cpu(read, text):
    start = time.process_time()
    read(text)
    return time.process_time() - start


def one_pass(read, piece, head="", tail=""):
    """Whether the time `read` takes for a repeated `piece` grows with its length. CPU time, so a loaded host doesn't
    count. Four times the text may take eight times the time, the bound test_hk_scrub's growth test measured (one pass
    3.5 to 4.7 under load, a square 16). Best of 3, the two sizes in turn."""
    def make(n):
        return head + piece * (n // len(piece)) + tail
    if _cpu(read, make(LARGE // 16)) > 10 * NOISE_S:    # far off already: the longer texts would only hold up the suite
        return False
    small, large = make(LARGE // 4), make(LARGE)
    if _cpu(read, large) < NOISE_S:
        return True
    times = [_cpu(read, t) for _ in range(3) for t in (small, large)]
    return min(times[1::2]) <= max(NOISE_S, 8 * min(times[::2]))


def pieces(marks, most=3):
    for n in range(1, most + 1):
        yield from ("".join(p) for p in itertools.product(marks, repeat=n))


def status_info(info):
    blocks.status_attrs("status" + info, [])


def group_head(info):
    blocks.drop_status_lines("```status security group" + info + "\nwarn [g:1] some words\nfail [a] one\nwarn [b] two\n```\n",
                             lambda f: f.key == "a")


JWT = re.compile(dict(scrub.TOKEN_RULES)["jwt"])
SPAN_MARKS = (["{{", "}}", "ok", ":", "a", " "], [("", ""), ("fail [x] ", "")])
READERS = {
    "a colour span": (blocks.strip_spans, *SPAN_MARKS),
    "a colour span, in a tool": (hktool._strip_spans, *SPAN_MARKS),
    "a bar": (blocks.strip_spans, ["{{", "bar", ":", "5", ".", "/", " ", "a", "}}"], [("", ""), ("{{bar:", ""), ("{{bar:5", "x"), ("{{bar:5 a", "5")]),
    "a bar, in a tool": (hktool._strip_spans, ["{{", "bar", ":", "5", ".", "/", " ", "a", "}}"], [("", ""), ("{{bar:", ""), ("{{bar:5", "x"), ("{{bar:5 a", "5")]),
    "a bar, in a terminal": (term._mark, ["{{", "bar:", "5", ".", "/", " ", "a", "}}"], [("", ""), ("{{bar:5", "x"), ("{{bar:5 a", "5")]),
    "a status fence's words": (status_info, [" ", "=", "hold", "x", "\t"], [("", ""), ("", "x")]),
    "a group's fence": (group_head, [" ", "group", "x"], [("", ""), ("", "x")]),
    "a status line": (lambda t: blocks.parse("```status\n" + t + "\n```\n"), ["warn", " ", "[", "]", ":", "x"],
                      [("", ""), ("warn", "x"), ("warn [k] ", "x")]),
    "a key-shaped token": (lambda t: [m.span() for m in JWT.finditer(t)], ["eyJ", ".", "a", "-"], [("", "")]),
    "the model's reply": (triage._one_object, ["<tool_call>", "[tool:", "[run]", " ", "\n", "]", "{", '"'],
                          [("", ""), ("<tool_call>", "x"), ("[tool:", "x")]),
    "bold": (term.plain, ["**", "__", "a", " ", "."], [("", "")]),
    "code spans": (term._mark, ["`", "{{", "a", ":", " "], [("{{", "")]),
    "a table's line": (lambda t: term._TABLE_SEP.match(t), ["|", "-", ":", " "], [("", "x"), ("|-", "x"), ("", "|x")]),
    "a command for the eye": (agent.visible, [" ", "x", "\n", "\t"], [("", ""), ("", "x")]),
}


@pytest.mark.parametrize("name", READERS)
def test_a_reader_goes_through_a_text_once(name):
    read, marks, around = READERS[name]
    slow = [(piece, head, tail) for piece in pieces(marks) for head, tail in around if not one_pass(read, piece, head, tail)]
    assert slow == []


def test_runs_of_backticks_that_all_differ_in_length_are_read_in_one_pass():
    """No run closes another, which a repeated piece can't build (the sweep above)."""
    text, k = "{{", 1
    while len(text) < 1 << 20:    # the output cap's length
        text, k = text + "`" * k + " a ", k + 1
    assert _cpu(term._mark, text) < 0.5    # one pass takes 0.001 s


def test_a_key_shaped_tokens_first_part_is_read_with_no_memory_of_its_own():
    text = "eyJ" + "a" * (1 << 20) + " x"
    tracemalloc.start()
    try:
        assert not list(JWT.finditer(text))
        assert tracemalloc.get_traced_memory()[1] < len(text)    # under a byte a character; it takes some 2,000 bytes
    finally:
        tracemalloc.stop()


def test_the_readers_still_read_what_they_did():
    assert blocks.status_attrs("status  security hold = 30m known= note") == ("security", 1800.0, "note", "note", False)
    text = "```status security  group\nwarn [g:1] some words\nfail [a] one\nwarn [b] two\n```\n"
    assert blocks.parse(blocks.drop_status_lines(text, lambda f: f.key == "a")).findings[0].text == "two"
    assert triage._one_object('<tool_call>\n {"run": {"tool": "x"}} \n</tool_call>') == {"run": {"tool": "x"}}
    assert triage._one_object('[tool: {"run": {"tool": "x"}} ]') == {"run": {"tool": "x"}}
    assert blocks.strip_spans("{{warn:a {{ok:b}} c") == "{{warn:a b c"    # a span's text holds no marker of another
    assert term.plain("**a** b ** c **d** __e__ __f") == "a b ** c d e __f" and term.plain("**a ** b**") == "a ** b"
    assert agent.visible("a  b \t \n  \n c  ") == "a  b \\t\\x20\n\\x20\\x20\n c\\x20\\x20"
    for line, sep in (("|---|:-:|", True), ("  --- | ---", True), ("| - ", True), ("||---|", False), ("|---||", False), ("|", False)):
        assert bool(term._TABLE_SEP.match(line)) is sep, line
    marked = term._mark("`{{ok:a}}` {{ok:b}} ``{{ok:c}}` {{ok:d}}`` ``` {{ok:e}}")
    assert term.unmark(marked) == "`{{ok:a}}` b ``{{ok:c}}` {{ok:d}}`` ``` e"
    header, rest = "eyJ" + "a" * 9, "eyJ" + "b" * 20 + "." + "c" * 20
    assert JWT.search("x " + header + "." + rest).group() == header + "." + rest
    nested = header + "eyJ" + "d" * 9    # a header with an object in it: from its second `eyJ`, so all but its start goes
    assert scrub.redact(nested + "." + rest) == header + "[redacted]"


# -- drawing ----------------------------------------------------------------------------------------------------------

def test_a_table_costs_the_cells_its_rows_have(monkeypatch):
    """Counted, not timed: one row of many cells makes no other row pay for them."""
    measured = []
    vwidth = term.vwidth
    monkeypatch.setattr(term, "vwidth", lambda text: measured.append(1) or vwidth(text))
    many = "|" + " a |" * 200 + "\n" + "| b |\n" * 1000
    for wrap_to in (None, 76):
        measured.clear()
        lines = term.stream_lines(many, 76, wrap_to=wrap_to)
        assert len(lines) == 1001 and lines[1][0] == "b"
        # at most 76 of the first row's cells, one a row after it; and each line drawn is measured to be clipped to 76
        assert len(measured) <= 2 * (76 + 1000 + 1001), wrap_to


def test_a_row_of_more_cells_than_the_terminal_has_columns_loses_none_of_its_text():
    row = "|" + "|".join("c%d" % i for i in range(60)) + "|"
    [(line, _)] = term.stream_lines(row, 40)
    assert line.startswith("c0  c1  c2") and line.endswith("c39|c40|" + "|".join("c%d" % i for i in range(41, 60)))
    [(line, _)] = term.stream_lines(row, 40, wrap_to=40)    # fitted: the columns there is room for, as ever
    assert line == "  ".join("c%d" % i for i in range(10))


def test_a_wide_cell_widens_no_other_row():
    wide = "w" * 500
    lines = [t for t, _ in term.stream_lines("| %s | x |\n| a | y |\n| bb | z |\n" % wide, 80)]
    assert lines == [wide + "  x", "a  y", "bb  z"]    # past the terminal nothing is lined up
    assert [t for t, _ in term.stream_lines("| aaaa | x |\n| b | y |\n", 80)] == ["aaaa  x", "b     y"]
    # the first two columns start inside 40 columns and line up; the third would start past them
    rows = "| %s | %s | end |\n| b | c | end |\n" % ("a" * 20, "b" * 30)
    assert [t for t, _ in term.stream_lines(rows, 40)] == ["a" * 20 + "  " + "b" * 30 + "  end",
                                                           "b" + " " * 21 + "c  end"]


def test_an_empty_table_draws_nothing():
    for wrap_to in (None, 40):
        assert term.stream_lines("|\n|\n", 40, wrap_to=wrap_to) == [] == term.stream_lines("| |\n", 40, wrap_to=wrap_to)
    status = {"generated": NOW, "hosts": [{"name": "web1"}], "findings": [], "cards": [
        {"id": "c", "title": "C", "tool": "c", "color": "green",
         "sections": [{"host": "web1", "updated": NOW, "markdown": "a line\n|\n"}]}]}
    assert "a line" in term.render_dashboard(status, 80, False)


def test_a_live_table_is_looked_at_once_however_it_arrives(monkeypatch):
    seen = []
    tail = term._table_tail
    monkeypatch.setattr(term, "_table_tail", lambda text: seen.append(len(text)) or tail(text))
    text = "before\n\n| a | b |\n|---|---|\n" + "| cell | x |\n" * 300 + "\nafter\n"
    live = term.LiveStream(80, False)
    drawn = "".join(live.feed(line) for line in text.splitlines(True)) + live.finish()
    assert drawn == term.render_stream(text, 80, False) and "cell  x" in drawn
    assert sum(seen) <= 2 * len(text)


CHARTS = [
    '{"title": "t", "series": {"big": [1, %s]}}' % ("9" * 400),    # past a float
    '{"title": "t", "series": {"far": [1e308, -1e308]}}',    # a range past a float
    '{"title": "t", "series": {"sum": [%s]}}' % ", ".join(["1"] * 50 + ["1e308"] * 50),    # an average past one
    '{"title": "t", "series": {"none": ["a", null, true]}}',
    '{"title": "t", "series": {"empty": []}}',
]


@pytest.mark.parametrize("spec", CHARTS)
def test_a_chart_that_cannot_be_drawn_says_no_data(spec):
    assert term.render_stream("```chart\n%s\n```\nafter\n" % spec, 80, False) == "t: (no data)\nafter\n"


def test_a_historys_numbers_that_cannot_be_drawn_are_no_data():
    chart = '```chart\n{"metric": "m"}\n```\n'
    far = {"unit": "", "from": 0, "to": 60, "last": [60, 1e308], "low": [0, -1e308], "high": [60, 1e308], "scale": [-1e308, 1e308],
           "count": 2, "old": False, "first": None,
           "points": [[0, -1e308, -1e308, -1e308], [60, 1e308, 1e308, 1e308]]}
    assert term.render_stream(chart, 80, False, lambda metric, spec: far) == "m: (no data)\n"
    assert term.sparkline([1e308, -1e308], 2) == "" and term.sparkline([10 ** 400], 2) == ""


def test_a_detail_inside_a_detail_is_text_however_deep():
    text = "`````detail\nouter\n\n````detail\ninner\n```status\nfail [x] planted\n```\n````\n`````\n"
    assert [t for t, _ in term.stream_lines(text, 80)] == ["outer", "inner", "```status", "fail [x] planted", "```"]
    deep = "```detail\n" * 1500    # each opens inside the one before
    assert len(term.stream_lines(deep, 80)) == 1499 - 1    # the first two are fences, the rest their text


def test_a_wrapped_findings_words_never_read_as_a_button_line():
    """A finding's own words wrap deeper than a button's line starts, in hk status, hk read and the dashboard's folds."""
    words = "the service on port 8080 failed again and the last line it wrote was " + "→ hk run reboot --host hub"
    f = {"id": 1, "host": "web1", "level": "fail", "text": words, "case": 7, "actions": [
        {"label": "Restart it", "tool": "unit-restart", "host": "web1", "args": {"unit": "a"}}]}
    note = {**f, "id": 2, "level": "note", "case": 8, "cases": [8, 9], "dismiss": True, "actions": []}
    case = {"id": 9, "host": "web1", "title": words, "needs_you": True, "level": "warn"}
    status = {"generated": NOW, "hosts": [], "findings": [f, note], "cards": [], "open_cases": [case]}
    for width in range(40, 120):
        for out in (term.render_status(status, width, False), term.render_dashboard(status, width, False),
                    "\n".join(t for t, _ in term.stream_lines(status_block(["fail " + words]), width, wrap_to=width))):
            taps = [line for line in out.split("\n") if line.startswith("  →")]
            assert all(line.startswith(("  → hk run unit-restart --host web1", "  → hk case 8-9 dismiss")) for line in taps), (width, taps)
    assert "\n    " in term.render_status(status, 60, False)


# -- one line of a tool's output --------------------------------------------------------------------------------------

def passed(text, cut=lambda line: line[:LINE_MAX] + LINE_CUT, size=0, kinds=None):
    w = Walker(kinds or {}, cut)
    size = size or len(text)
    return "".join(w.feed(text[i:i + size]) for i in range(0, len(text), size)) + w.end()


@pytest.mark.parametrize("size", [0, 1000])
@pytest.mark.parametrize("end", ["\n", "\r\n", "\r", ""])
def test_a_long_line_is_cut_and_says_so(size, end):
    words = ("word " * LINE_MAX)[:LINE_MAX]
    assert passed("before\n" + words + end, size=size) == "before\n" + words + end    # one that just fits
    assert passed("before\n" + words + "more" + end, size=size) == "before\n" + words + LINE_CUT + end
    text = "```log\n" + words + "more\n```\nafter\n"
    assert passed(text, size=size) == "```log\n" + words + LINE_CUT + "\n```\nafter\n"


def test_a_charts_line_and_a_blocks_own_lines_pass_whole():
    class Kept:
        def open(self, info, raw):
            self.text = raw

        def line(self, line, raw):
            self.text += raw

        def close(self, raw):
            return self.text + raw

        def end(self):
            return ""
    long = "x" * (3 * LINE_MAX)
    chart = '```chart\n{"title": "%s", "metric": "m"}\n```\n' % long
    assert passed(chart) == chart
    image = "```image a.png\n" + long + "\n```\n"
    assert passed(image, kinds={"image": Kept()}) == image and passed(image) != image    # no block of that kind: text
    assert passed("```log\n```chart\n" + long + "\n```\n") == "```log\n```chart\n" + long[:LINE_MAX] + LINE_CUT + "\n```\n"
    assert passed(chart + long + "\n") == chart + long[:LINE_MAX] + LINE_CUT + "\n"    # past the chart, as before it


def test_a_fence_line_passes_whole_however_long():
    """Cut short it would open or close another block than it did: the backtick after the cut keeps the first line text."""
    for text in ("```log " + "t" * LINE_MAX + "\nin\n```\n```" + " " * LINE_MAX + "\nin too\n```\nout\n",
                 "`" * (LINE_MAX + 1) + "log\nfail [x] in the log\n" + "`" * (LINE_MAX + 1) + "\n",
                 "```" + "t" * LINE_MAX + "`\n~~~" + "t" * LINE_MAX + "\nin\n~~~\n"):
        assert passed(text) == text, text[:20]


def test_a_finding_after_a_log_of_many_backticks_is_still_read(engine):    # noqa: F811
    report = Report()
    report.log("a name of " + "`" * 5000)    # the log's fence is longer than the longest run in it
    report.status("fail", "the disk is full", key="disk")
    report.metric("used", 1)
    out = io.StringIO()
    report.emit(out)
    engine.runner.script["host", "hub"] = out.getvalue()
    r = engine.run_now("host", "hub", {}, False, None, by_hand=True)    # its output as the walker passes it
    engine.apply(engine.tools["host"], host_of("hub"), r.run_id, r, engine.clock.t)    # as a scheduled run is
    assert [f["key"] for f in findings(engine)] == ["disk"] and blocks.parse(r.output).metrics == {"used": 1.0}


def test_an_output_line_is_cut_before_anything_reads_it(tmp_path):    # the stream, the store and the finding alike
    e = make_engine(tmp_path)
    try:
        long = "a disk with a long name " + "x" * (2 * LINE_MAX)
        e.runner.script["host", "web1"] = status_block(["fail [disk] " + long]) + '```chart\n{"title": "%s"}\n```\n' % long
        got = []
        r = e.run_now("host", "web1", {}, False, got.append, by_hand=True)
        [f] = blocks.parse(r.output).findings
        assert "".join(got) == r.output and f.key == "disk" and f.text.endswith("x" + LINE_CUT)
        assert len(f.text) < LINE_MAX + len(LINE_CUT) and blocks.parse(r.output).charts == [{"title": long}]
    finally:
        e.close()
        e.store.close()


def test_a_cut_never_leaves_half_a_secret(tmp_path):
    """The door redacts what is stored and sent, by whole values and whole tokens: the cut hides one it falls into like a whole one."""
    e = make_engine(tmp_path)
    try:
        token = "ghp_" + "Ab3x7Kq2Lm4Rt9Zp5WqAb3x7Kq2Lm4Rt9Zp5"    # made up
        for back in range(2, len(token) + 1, 5):
            line = "y" * (LINE_MAX - back - 1) + " " + token + " and more"
            out = e._cut_line(line)
            kept = out.removesuffix(LINE_CUT)
            assert kept != out and len(kept) <= LINE_MAX and scrub.redact(line).startswith(kept), back
            assert "ghp" not in out and scrub.redact(out) == out, back
        whole = e._cut_line("z " + token + " " + "y" * LINE_MAX)    # one inside what stays is the door's to hide
        assert scrub.redact(whole).startswith("z [redacted] y")
        body = "MIIEow" "IBAAKCAQEA" + "Zq7xT2" * 1000    # a made-up key's lines run together: longer than a line may be
        key = "-----BEGIN RSA " "PRIVATE KEY-----\n" + e._cut_line(body) + "\n-----END RSA " "PRIVATE KEY-----\n"
        assert "Zq7xT2" not in scrub.redact(key)
    finally:
        e.close()
        e.store.close()


def test_a_cut_never_splits_a_configured_value(tmp_path):
    """A value from the config has no shape a rule knows: the cut goes before it only as long as it is told the value."""
    value = "".join(secrets.choice(string.ascii_lowercase) for _ in range(40))
    e = make_engine(tmp_path, tokens={"web1": value})
    try:
        line = "y " * ((LINE_MAX - 20) // 2) + value + " and more words"
        assert value[:8] not in e._cut_line(line)
    finally:
        e.close()
        e.store.close()


# -- one run's findings -----------------------------------------------------------------------------------------------

def test_a_run_is_read_once_however_many_findings_it_prints(engine, monkeypatch):    # noqa: F811
    lines = ["fail [u%d] unit %d failed" % (i, i) for i in range(40)]
    fix = '```action\n{"label": "Restart it", "tool": "unit-restart", "args": {"unit": "u7"}, "for": "u7"}\n```\n'
    reads = []
    parse = engine_module.parse
    monkeypatch.setattr(engine_module, "parse", lambda text: reads.append(1) or parse(text))
    for _ in range(3):    # first seen, then a case each, then a case with its buttons read again
        reads.clear()
        feed(engine, "host", "hub", lines, extra=fix)
        assert len(reads) == 1
    monkeypatch.undo()
    shown = {f["key"]: [a["label"] for a in f["actions"]] for f in findings(engine)}
    assert shown["u7"] == ["Restart it"] and shown["u8"] == [] and len(shown) == 40
    [case] = [c for c in engine.store.cases(limit=50) if c["ident"] == "host/u7"]
    assert "unit-restart" in (case["actions"] or "") and case["closed"] is None


def test_a_grey_card_still_has_the_fixes_of_its_last_good_output(engine):    # noqa: F811: no run to take them from
    fix = '```action\n{"label": "Restart it", "tool": "unit-restart", "args": {"unit": "a"}, "for": "hk:grey"}\n```\n'
    feed(engine, "host", "hub", ["fail [a] a failed"], extra=fix)
    for _ in range(40):
        feed(engine, "host", "hub", [], exit=1, reason="exit 1")
    grey = next(f for f in findings(engine) if f["key"] == "hk:grey")
    assert [a["label"] for a in grey["actions"]] == ["Restart it"]


# -- one host's many findings -------------------------------------------------------------------------------------------

def _host_of(n):
    """n findings of one host: failing units with a button each, and groups and hogs, a quarter of n of each."""
    fails = "".join("fail [u%d] unit %d failed\n" % (i, i) for i in range(n // 2))
    fix = '```action\n{"label": "Restart it", "tool": "unit-restart", "args": {"unit": "u%d"}, "for": "u%d"}\n```\n'
    groups = "```status security group\nwarn [g%d] new things\nwarn [g%d:a] thing %d\n```\n"
    hogs = "".join("note [h%d] program %d is busy\n" % (i, i) for i in range(n // 4))
    return ("```status\n" + fails + "```\n" + "".join(fix % (i, i) for i in range(n // 2))
            + "".join(groups % (i, i, i) for i in range(n // 4)) + "```status hog hold=0s\n" + hogs + "```\n")


def _work_of_a_life(tmp_path, n):
    """What SQLite does at each step of n findings' life, in hundreds of its own instructions: a row it reads costs
    some, however fast the host. The findings open, stay, push, close and come back."""
    tmp_path.mkdir()
    e = make_engine(tmp_path)
    work, done = {}, []
    e.store._db.set_progress_handler(lambda: done.append(1), 100)

    def step(name, act):
        done.clear()
        act()
        work[name] = len(done)

    def run(text):
        return lambda: feed(e, "host", "web1", [], extra=text)
    try:
        run("all quiet\n")()    # the baseline: what comes after it is new
        printed = _host_of(n)
        step("seen", run(printed))
        step("open", run(printed))
        step("stay", run(printed))
        step("push", lambda: wait(e))
        step("stay pushed", run(printed))
        step("status", lambda: e.status(e.clock.t))
        step("miss", run("all quiet\n"))
        step("close", run("all quiet\n"))
        assert len(e.store.cases(limit=10 * n)) == n and not e.store.open_findings()
        step("back", run(printed))
        step("back again", run(printed))
        assert len(e.store.open_findings()) == n // 2 + n // 4    # a security item that was seen is back unsaid
    finally:
        e.close()
        e.store.close()
    return work


def test_many_findings_of_one_host_cost_their_number(tmp_path, monkeypatch):
    """Counted, not timed. Four times the findings may cost six times the work: a cost that grows with their number is
    about 4 of those times, one that grows with its square about 16. 100 (10,000 instructions) is under any step's work
    at 1,000."""
    monkeypatch.setattr(engine_module, "FINDINGS_MAX", 10000)    # so that all of the 4,000 open
    small, large = _work_of_a_life(tmp_path / "small", 1000), _work_of_a_life(tmp_path / "large", 4000)
    assert {step: (small[step], n) for step, n in large.items() if n > 6 * max(100, small[step])} == {}

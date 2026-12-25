"""Reading and drawing a text takes one pass over it: a tool's output, a finding's words, the model's reply. The page's
copies of the readers are held to the same in tests/web/md.test.mjs.

The readers are swept with every short piece of their own marks, repeated: no list of texts to keep up as they change."""
import itertools
import re
import time

import pytest

from hkcore import blocks, engine as engine_module, scrub, term, triage
from test_hk_engine import NOW, status_block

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
READERS = {
    "a colour span": (blocks.strip_spans, ["{{", "}}", "ok", ":", "a", " "], [("", ""), ("fail [x] ", "")]),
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
}


@pytest.mark.parametrize("name", READERS)
def test_a_reader_goes_through_a_text_once(name):
    read, marks, around = READERS[name]
    slow = [(piece, head, tail) for piece in pieces(marks) for head, tail in around if not one_pass(read, piece, head, tail)]
    assert slow == []


def test_a_listener_items_words_are_read_once():
    said = "cron listens on 0.0.0.0 port 25, not on the expected list (cron -f) "
    assert engine_module._listen_who(said.strip()) == "cron"
    assert one_pass(engine_module._listen_who, said * 8)


def test_the_readers_still_read_what_they_did():
    assert blocks.status_attrs("status  security hold = 30m known= note") == ("security", 1800.0, "note", "note", False)
    text = "```status security  group\nwarn [g:1] some words\nfail [a] one\nwarn [b] two\n```\n"
    assert blocks.parse(blocks.drop_status_lines(text, lambda f: f.key == "a")).findings[0].text == "two"
    assert triage._one_object('<tool_call>\n {"run": {"tool": "x"}} \n</tool_call>') == {"run": {"tool": "x"}}
    assert triage._one_object('[tool: {"run": {"tool": "x"}} ]') == {"run": {"tool": "x"}}
    assert blocks.strip_spans("{{warn:a {{ok:b}} c") == "{{warn:a b c"    # a span's text holds no marker of another
    assert term.plain("**a** b ** c **d** __e__ __f") == "a b ** c d e __f" and term.plain("**a ** b**") == "a ** b"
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
    assert term.render_stream(chart, 80, False, lambda metric, spec: [1e308, -1e308]) == "m: (no data)\n"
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

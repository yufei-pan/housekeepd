"""Reading and drawing a text takes one pass over it: a tool's output, a finding's words, the model's reply. The page's
copies of the readers are held to the same in tests/web/md.test.mjs.

The readers are swept with every short piece of their own marks, repeated: no list of texts to keep up as they change."""
import itertools
import re
import time

import pytest

from hkcore import blocks, engine as engine_module, scrub, term, triage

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

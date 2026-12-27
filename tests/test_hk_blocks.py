import base64
import itertools
import json
import os
import re

import pytest

from hkcore import blocks
from hkcore.blocks import Action, Finding, LEVEL_ORDER, parse, parse_level, segments
from hkcore.buttons import ButtonFilter
from hkcore.images import DROPPED, ImageFilter
from hkcore.inventory import InventoryFilter


def test_levels_and_synonyms():
    assert LEVEL_ORDER == {"ok": 0, "note": 1, "warn": 2, "fail": 3}
    assert [parse_level(w) for w in ("OK", "good", "Info", "warning", "ERROR", "crit", "critical", "bad", "note", "fail", "warn")] == \
        ["ok", "ok", "note", "warn", "fail", "fail", "fail", "fail", "note", "fail", "warn"]
    assert parse_level("nope") is None


def test_status_lines_levels_keys_and_synonyms():
    p = parse("```status\nok all fine\nWARNING [disk:/] / at 91%\nerror [x] boom\n```\n")
    assert [(f.level, f.key, f.text) for f in p.findings] == [("ok", None, "all fine"), ("warn", "disk:/", "/ at 91%"), ("fail", "x", "boom")]


def test_status_line_edge_cases():
    p = parse("```status\nwarn   spaced   out  \nnote [k]\nnote text with [brackets] inside\nwhat is this\n\n```")
    assert [(f.level, f.key, f.text) for f in p.findings] == [("warn", None, "spaced   out"),
                                                              ("note", "k", "k"),
                                                              ("note", None, "text with [brackets] inside")]
    assert p.bad_lines == ["what is this"]


def test_level_alone_is_a_bad_line_but_level_and_key_uses_the_key_as_text():
    p = parse("```status\nfail\nok [restic]\nfail [restic]   \n```")
    assert [(f.level, f.key, f.text) for f in p.findings] == [("ok", "restic", "restic"), ("fail", "restic", "restic")]
    assert p.bad_lines == ["fail"]


def test_ident_is_key_or_collapsed_text():
    assert Finding("warn", None, "a   b").ident == "a b" and Finding("warn", "k", "a").ident == "k"


def test_metrics_and_bad_lines():
    p = parse("```metrics\npack_v 52.1\ncell_v 3.5\nbad line here\nx nan-ish\n```")
    assert p.metrics == {"pack_v": 52.1, "cell_v": 3.5} and len(p.bad_lines) == 2


def test_metric_names_and_values():
    p = parse("```metrics\nrate-1.x 1e3\n-bad 1\nx nan\ny inf\nz -4\n```")
    assert p.metrics == {"rate-1.x": 1000.0, "z": -4.0} and len(p.bad_lines) == 3


def test_action_json():
    p = parse('```action\n{"label": "Restart smbd", "tool": "unit-restart", "args": {"unit": "smbd"}, "for": "unit:smbd"}\n```')
    assert p.actions == [Action("Restart smbd", "unit-restart", {"unit": "smbd"}, "unit:smbd")]


def test_a_button_runs_on_the_host_its_run_was_on():
    p = parse('```action\n{"label": "A", "tool": "t", "args": {"host": "hub", "unit": "smbd"}, "for": "k"}\n```')
    assert p.actions == [Action("A", "t", {"unit": "smbd"}, "k")]    # a `host` among its arguments is dropped
    assert blocks.buttons_for(p.actions, "vps", "k") == [{"label": "A", "tool": "t", "host": "vps", "args": {"unit": "smbd"}}]


@pytest.mark.parametrize("key", ["host", "Host", "HOST", "--host", "-Host", " host ", "--HOST ", "host=x", "--host=x"])
def test_every_spelling_hk_reads_as_the_host_is_dropped_from_a_button(key):
    body = json.dumps({"label": "A", "tool": "t", "args": {key: "@hub", "unit": "smbd"}})
    assert parse("```action\n%s\n```" % body).actions == [Action("A", "t", {"unit": "smbd"}, None)]


@pytest.mark.parametrize("key", ["hosts", "hostname", "x-host", "ho st"])
def test_a_parameter_that_is_no_spelling_of_host_stays(key):
    body = json.dumps({"label": "A", "tool": "t", "args": {key: "v"}})
    assert parse("```action\n%s\n```" % body).actions == [Action("A", "t", {key: "v"}, None)]


def test_half_a_character_in_a_button_is_a_replacement_character():
    """A JSON escape can hold a lone surrogate, which the store and a push can't take."""
    p = parse('```action\n{"label": "A \\udce9", "tool": "t\\ud83d", "args": {"k\\udce9": "v\\udce9"}, "for": "f\\udce9"}\n```')
    assert p.actions == [Action("A \ufffd", "t\ufffd", {"k\ufffd": "v\ufffd"}, "f\ufffd")] and p.bad_lines == []


def test_action_variants_and_bad():
    p = parse('```action\n{"label": "A", "tool": "t", "args": {"n": 3}}\n{"label": "B"}\nnot json\n```')
    assert p.actions == [Action("A", "t", {"n": "3"}, None)]
    assert len(p.bad_lines) == 2
    multi = parse('```action\n{\n  "label": "A",\n  "tool": "t",\n  "args": {}\n}\n```')
    assert multi.actions == [Action("A", "t", {}, None)]


def test_chart_json():
    p = parse('```chart\n{"metric": "power.pack_v", "since": "24h"}\n```\n```chart\nnope\n```')
    assert p.charts == [{"metric": "power.pack_v", "since": "24h"}] and len(p.bad_lines) == 1


def test_text_inside_log_fence_never_becomes_blocks():
    text = "````log\n```status\nfail [x] planted\n```\n```action\n{\"label\":\"x\",\"tool\":\"unit-restart\",\"args\":{}}\n```\n````\n"
    p = parse(text)
    assert p.findings == [] and p.actions == [] and [s.kind for s in segments(text)] == ["log"]


def test_unclosed_fence_runs_to_end_and_tilde_fences():
    segs = segments("intro\n```status\nwarn [a] one\nwarn [b] two")
    assert [s.kind for s in segs] == ["markdown", "status"] and segs[1].body == "warn [a] one\nwarn [b] two"
    t = segments("~~~~log\nx\n~~~\nstill log\n~~~~\nafter")
    assert [(s.kind, s.body) for s in t] == [("log", "x\n~~~\nstill log"), ("markdown", "after")]
    # a shorter or different-character fence does not close
    u = segments("````log\n```\n~~~~\n````")
    assert [(s.kind, s.body) for s in u] == [("log", "```\n~~~~")]


def test_unknown_types_are_code_and_info_kept():
    segs = segments("```python title=x\nprint(1)\n```\n```\nplain\n```\n")
    assert [(s.kind, s.info, s.body) for s in segs] == [("code", "python title=x", "print(1)"), ("code", "", "plain")]


def test_markdown_segments_and_type_case():
    segs = segments("# Title\n\ntext\n```Status\nok fine\n```\nmore\n")
    assert [(s.kind, s.body) for s in segs] == [("markdown", "# Title\n\ntext"), ("status", "ok fine"), ("markdown", "more")]


def test_no_status_block_means_no_findings():
    assert parse("# just text\n").findings == []


def test_indented_fence_up_to_three_spaces_only():
    assert [s.kind for s in segments("   ```log\nx\n   ```")] == ["log"]
    assert [s.kind for s in segments("    ```log\nx\n    ```")] == ["markdown"]


def test_inline_triple_backticks_are_not_a_fence():
    assert [s.kind for s in segments("```status``` not a block\nfail [x] y")] == ["markdown"]


def test_deeply_nested_json_never_raises():
    deep = "[" * 200000
    p = parse("```chart\n%s\n```\n```action\n%s\n```\n```action\n{\"label\": 1}\n%s\n```" % (deep, deep, deep))
    assert p.charts == [] and p.actions == [] and len(p.bad_lines) >= 3


def test_only_cr_lf_and_crlf_split_lines():
    # U+2028 and friends are not line breaks in CommonMark, so they must not split lines here either
    text = "```status\nwarn [a] one\u2028fail [b] smuggled\r\nok [c] fine\rok [d] cr\n```\n"
    p = parse(text)
    assert [(f.level, f.key) for f in p.findings] == [("warn", "a"), ("ok", "c"), ("ok", "d")]
    assert p.findings[0].text == "one\u2028fail [b] smuggled"
    segs = segments("line one\u2028still markdown\n```log\nx\n```")
    assert [s.kind for s in segs] == ["markdown", "log"] and "\u2028" in segs[0].body


def test_what_is_settled_is_what_stands_outside_an_open_fence():
    from hkcore.blocks import Settler

    def feed(*pieces):
        s = Settler()
        return [s.feed(piece) for piece in pieces] + [s.rest()]
    assert feed("a\nb\n", "c\n") == ["a\nb\n", "c\n", ""]
    assert feed("a\n```status\nok x\n", "warn y\n", "```\nafter\n") == [    # held from the line that opened it on
        "a\n", "", "```status\nok x\nwarn y\n```\nafter\n", ""]
    assert feed("````log\n```\n", "still log\n```\n") == ["", "", "````log\n```\nstill log\n```\n"]
    assert feed("````log\n```\n````\n") == ["````log\n```\n````\n", ""]
    assert feed("~~~\n```\n") == ["", "~~~\n```\n"] and feed("`not a fence` \nx\n") == ["`not a fence` \nx\n", ""]
    assert feed("a\r\nb\r```x\r\n", "y\n") == ["a\r\nb\r", "", "```x\r\ny\n"]
    assert feed("a\n", "the run's last line") == ["a\n", "", "the run's last line"]    # the one line that may lack its end


def test_strip_spans_is_the_plain_text_of_a_colour_span():
    from hkcore.blocks import strip_spans
    assert strip_spans("BATT {{ok:54%}} · {{Fail:9 V}} over") == "BATT 54% · 9 V over"
    assert strip_spans("{{pink:x}} {{warn:}} {{warn:a\nb}}") == "{{pink:x}} {{warn:}} {{warn:a\nb}}"
    assert strip_spans("{{warn:a}}}") == "a}"
    assert strip_spans("{{warning:a}} {{ error :b}} {{Info:c}} {{good:d}} {{DIM:e}} {{constructor:f}}") == \
        "a b c d e {{constructor:f}}"    # the status levels' synonyms and spacing, and dim


def test_status_block_attributes():
    p = parse("```status security known=warn\nwarn [listen:tcp/9090] x\n```\n```status hog hold=30m\nnote [cpu:cc1plus] y\n```\n```status\nfail [z] z\n```")
    assert [(f.kind, f.hold, f.known) for f in p.findings] == [("security", None, "warn"), ("hog", 1800.0, "hide"), ("", None, "hide")]
    assert p.bad_lines == []


def test_status_attributes_are_tolerant():
    p = parse("```STATUS  Sec   HOLD = 1h30m  Known=Warning\nwarn [a] a\n```\n```status detector known=None\nnote b\n```\n"
              "```status hog hold=1800s known=off\nnote c\n```")
    assert [(f.kind, f.hold, f.known) for f in p.findings] == [("security", 5400.0, "warn"), ("detector", None, "hide"),
                                                               ("hog", 1800.0, "hide")]
    assert p.bad_lines == []


def test_unknown_attribute_is_ignored_and_reported():
    p = parse("```status Security bogus hold=soon\nwarn [k] x\n```")
    assert [(f.level, f.key, f.text, f.kind, f.hold, f.known) for f in p.findings] == [("warn", "k", "x", "security", None, "hide")]
    assert len(p.bad_lines) == 2 and "bogus" in p.bad_lines[0] and "soon" in p.bad_lines[1]


def test_two_kinds_first_wins_and_a_bad_known_keeps_the_last_good_one():
    p = parse("```status hog security known=warn known=purple\nnote x\n```")
    assert [(f.kind, f.known) for f in p.findings] == [("hog", "warn")]
    assert len(p.bad_lines) == 2


def test_again_says_what_a_seen_item_shows_as_when_it_is_back():
    p = parse("```status security known=hide again=warn\nwarn [a] a\n```\n```status security known=warn again=hide\nwarn [b] b\n```\n"
              "```STATUS SEC AGAIN = Warning\nwarn [c] c\n```\n```status security again=none\nwarn [d] d\n```\n"
              "```status security again=note\nwarn [e] e\n```")
    assert [(f.key, f.known, f.again) for f in p.findings] == [
        ("a", "hide", "warn"), ("b", "warn", "hide"), ("c", "hide", "warn"), ("d", "hide", "hide"), ("e", "hide", "note")]
    assert p.bad_lines == []


def test_again_with_no_word_follows_known():
    p = parse("```status security known=warn\nwarn [a] a\n```\n```status security\nwarn [b] b\n```\n"
              "```status security again=note known=warn\nwarn [c] c\n```\n```status security known=note\nwarn [d] d\n```\n"
              "```status security known=warn again=purple\nwarn [e] e\n```")
    assert [(f.key, f.known, f.again) for f in p.findings] == [
        ("a", "warn", "warn"), ("b", "hide", "hide"), ("c", "warn", "note"), ("d", "note", "note"), ("e", "warn", "warn")]


def test_a_bad_again_is_ignored_and_reported_like_a_bad_known():
    p = parse("```status security again=purple\nwarn [k] x\n```")
    assert [(f.known, f.again) for f in p.findings] == [("hide", "hide")] and len(p.bad_lines) == 1


def test_phase1_status_blocks_parse_as_before():
    text = "# Disks\n\n```status\nok all fine\nWARNING [disk:/] / at 91%\nerror [x] boom\n```\n```metrics\nused 3\n```\n"
    p = parse(text)
    assert p.findings == [Finding("ok", None, "all fine"), Finding("warn", "disk:/", "/ at 91%"), Finding("fail", "x", "boom")]
    assert [(f.kind, f.hold, f.known) for f in p.findings] == [("", None, "hide")] * 3
    assert p.bad_lines == []


def test_kind_never_changes_a_findings_ident():
    assert Finding("warn", "k", "x", kind="security").ident == Finding("warn", "k", "x").ident == "k"
    assert Finding("note", None, " a  b ", kind="hog", hold=60.0).ident == "a b"


def test_attributes_inside_a_log_fence_never_count():
    p = parse("````log\n```status security\nwarn [k] x\n```\n````")
    assert p.findings == [] and p.bad_lines == []


def test_verdict_text_third_part():
    assert blocks.verdict_text(0, 0) == "All good"
    assert blocks.verdict_text(0, 0, 3) == "All good · 3 suggestions"
    assert blocks.verdict_text(0, 0, 1) == "All good · 1 suggestion"
    assert blocks.verdict_text(2, 3, 3) == "2 things need you · 3 notes · 3 suggestions"
    assert blocks.verdict_text(1, 0, 2) == "1 thing needs you · 2 suggestions"


def _hide(*texts):
    return lambda f: any(t in f.text for t in texts)


def test_drop_status_lines_keeps_the_rest_as_written():
    text = ("Intro\n\n```status security known=hide\nwarn [a] alpha one\nwarn [b] beta two\n```\n"
            "```status\nwarn [c] alpha plain\nnote [e] alpha note\n```\n~~~log\nwarn [d] alpha in a log\n~~~\n")
    out = blocks.drop_status_lines(text, _hide("alpha"))
    assert out == ("Intro\n\n```status security known=hide\nwarn [b] beta two\n```\n"
                   "~~~log\nwarn [d] alpha in a log\n~~~\n")    # every status block; a log is no finding
    kinds = []
    blocks.drop_status_lines(text, lambda f: kinds.append((f.key, f.kind)))    # each line carries its block's kind
    assert kinds == [("a", "security"), ("b", "security"), ("c", ""), ("e", "")]
    assert blocks.drop_status_lines(text, lambda f: False) is text


def test_drop_status_lines_drops_a_block_left_empty_and_survives_odd_fences():
    text = "a\n````status security\nwarn [a] alpha\n\n````\nb\n"
    assert blocks.drop_status_lines(text, _hide("alpha")) == "a\nb\n"
    unclosed = "a\n```status sec\nwarn [a] alpha\nwarn [b] beta"    # no closing line: the block runs to the end
    assert blocks.drop_status_lines(unclosed, _hide("alpha")) == "a\n```status sec\nwarn [b] beta"
    crlf = "```status security\r\nwarn [a] alpha\r\nwarn [b] beta\r\n```\r\n"
    assert parse(blocks.drop_status_lines(crlf, _hide("alpha"))).findings[0].key == "b"
    assert blocks.drop_status_lines("", _hide("x")) == ""


# -- a group block: one thing, its members each their own ------------------------------------------------------------

HEAD_WORDS = "CVEs known exploited: webd"
GROUP_HEAD = "warn [cve:kev/webd] " + HEAD_WORDS
GROUP_FENCE = "status security known=hide again=warn group"
ONE, TWO, THREE = ("warn [cve:kev/webd:CVE-2026-100%d] CVE-2026-100%d known exploited" % (n, n) for n in (1, 2, 3))


def fenced(info, *lines):
    return "```%s\n%s\n```\n" % (info, "\n".join(lines))


def test_a_group_block_gives_members_and_no_head():
    p = parse(fenced(GROUP_FENCE, GROUP_HEAD, ONE, TWO))
    assert [f.key for f in p.findings] == ["cve:kev/webd:CVE-2026-1001", "cve:kev/webd:CVE-2026-1002"]
    assert {(f.group, f.head) for f in p.findings} == {("cve:kev/webd", HEAD_WORDS)} and p.bad_lines == []
    assert p.findings[0].kind == "security" and p.findings[0].again == "warn"


def test_group_word_is_read_in_any_case():
    for word in ("GROUP", "Group"):
        p = parse(fenced("status security " + word, GROUP_HEAD, ONE))
        assert [f.group for f in p.findings] == ["cve:kev/webd"] and p.bad_lines == []


def test_a_bad_group_head_reads_as_plain_lines():
    for head in ("warn no key", "warn [hk:x] t", "warn [event:1] t", "warn [a b] t", "warn [k]", "what is this"):
        p = parse(fenced(GROUP_FENCE, head, ONE, TWO))
        assert not any(f.group or f.head for f in p.findings), head
        assert "status group" in p.bad_lines, head
        assert {"cve:kev/webd:CVE-2026-1001", "cve:kev/webd:CVE-2026-1002"} <= {f.key for f in p.findings}, head


def test_group_on_a_plain_block_is_ignored():
    p = parse(fenced("status group", GROUP_HEAD, ONE))
    assert [f.key for f in p.findings] == ["cve:kev/webd", "cve:kev/webd:CVE-2026-1001"]
    assert not any(f.group for f in p.findings)


def test_group_face():
    one, two = Finding("warn", "a", "its own words"), Finding("fail", "b", "other words")
    assert blocks.group_face("CVEs", [one]) == ("warn", "its own words")
    assert blocks.group_face("CVEs", [one, one]) == ("warn", "2 CVEs")
    assert blocks.group_face("CVEs", [one, two]) == ("fail", "2 CVEs")


def test_drop_status_lines_shows_a_group_as_one_line():
    text = "before\n\n" + fenced(GROUP_FENCE, GROUP_HEAD, ONE, TWO, THREE) + "\nafter\n"
    out = blocks.drop_status_lines(text, lambda f: f.key == "cve:kev/webd:CVE-2026-1002")
    assert "warn [cve:kev/webd] 2 " + HEAD_WORDS in out.splitlines()
    assert "```status security known=hide again=warn" in out.splitlines() and "group\n" not in out
    assert "CVE-2026-100" not in out and "before" in out and "after" in out
    [f] = parse(out).findings
    assert (f.key, f.text, f.kind, f.group) == ("cve:kev/webd", "2 " + HEAD_WORDS, "security", "")


def test_drop_status_lines_shows_a_group_even_with_nothing_hidden():
    out = blocks.drop_status_lines(fenced(GROUP_FENCE, GROUP_HEAD, ONE, TWO), lambda f: False)
    assert [f.text for f in parse(out).findings] == ["2 " + HEAD_WORDS]


def test_drop_status_lines_with_one_member_left_shows_its_text():
    out = blocks.drop_status_lines(fenced(GROUP_FENCE, GROUP_HEAD, ONE, TWO), lambda f: f.key.endswith("1002"))
    assert "warn [cve:kev/webd] CVE-2026-1001 known exploited" in out.splitlines()


def test_drop_status_lines_drops_a_group_left_empty():
    text = "before\n\n" + fenced(GROUP_FENCE, GROUP_HEAD, ONE, TWO) + "\nafter\n"
    out = blocks.drop_status_lines(text, lambda f: f.key.startswith("cve:kev/webd:"))
    assert "status" not in out and "cve:kev" not in out and "before" in out and "after" in out


def test_hidden_is_never_asked_of_a_groups_head():
    asked = []
    blocks.drop_status_lines(fenced(GROUP_FENCE, GROUP_HEAD, ONE), lambda f: asked.append(f.key))
    assert asked == ["cve:kev/webd:CVE-2026-1001"]


# -- the walker: one reading of a run's output as it streams, a block per kind -----------------------------------------

WALK_SHAPES = ("```", "````", "~~~", "~~~~",    # bare fences: both characters, lengths 3 and 4
               "```action", "```ACTION x", "```image a b", "```Image", "```inventory", "```INVENTORY  y",
               "   ```inventory", "    ```action", "```action `x`", "text", "")    # 3 spaces open one, 4 don't
WALK_WORDS = ("action", "image", "inventory")
_RAW_LINES = re.compile(r"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+\Z")    # blocks._LINES's lines, each with its ending


class _Record:
    """A block that records what the walker hands it, in one log the blocks share: [word, info, body, closed]."""

    def __init__(self, word, log):
        self.word, self.log = word, log

    def open(self, info, raw):
        self.log.append([self.word, info, [], False])

    def line(self, line, raw):
        self.log[-1][2].append(line)

    def close(self, raw):
        self.log[-1][3] = True
        return ""

    def end(self):
        return ""


def _walk_expected(text):
    """What segments() says the recording blocks get, and the text less those fences' lines."""
    raw = _RAW_LINES.findall(text)
    lines = blocks._LINES.split(text)
    if lines and lines[-1] == "":
        lines.pop()
    assert len(raw) == len(lines)
    want, drop = [], set()
    for seg in segments(text):
        words = seg.info.split(None, 1)
        if seg.kind != "markdown" and words and words[0].lower() in WALK_WORDS:
            first, last, end = seg.span
            want.append([words[0].lower(), words[1] if len(words) > 1 else "", lines[first + 1:last], end > last])
            drop.update(range(first, end))
    return want, "".join(line for i, line in enumerate(raw) if i not in drop)


def test_the_walker_hands_its_blocks_exactly_the_fences_segments_reads():
    """Every text of up to 3 lines from WALK_SHAPES, with each line ending, with and without one at the end, fed whole
    and one character at a time: enumerated, so every outcome is forced. 3 lines reach every kind with every way its
    fence can end; after a closed fence the walker is back where it started."""
    runs = 0
    for k in (1, 2, 3):
        for combo in itertools.product(WALK_SHAPES, repeat=k):
            for ending in ("\n", "\r\n", "\r"):
                for last in (ending, ""):
                    text = ending.join(combo) + last
                    want, passed = _walk_expected(text)
                    for pieces in ([text], list(text)):
                        log = []
                        w = blocks.Walker({word: _Record(word, log) for word in WALK_WORDS})
                        out = "".join(w.feed(piece) for piece in pieces) + w.end()
                        assert (log, out) == (want, passed), (text, len(pieces))
                        runs += 1
    assert runs == 43380


PNG = b"\x89PNG\r\n\x1a\n" + bytes(range(16))
PNG64 = base64.b64encode(PNG).decode()
ROW = "package\tdpkg\topenssl\t3.5.1\t"


def _act(unit):
    return '{"label": "Restart it", "tool": "unit-restart", "args": {"unit": "%s"}}' % unit


def _gone(action):
    return "gone %s" % action.args["unit"] if action.args["unit"].startswith("gone") else None


def _three(out, refuse=_gone):
    """The engine's walker: the three blocks, inventory last."""
    inv = InventoryFilter()
    return inv, blocks.Walker({"action": ButtonFilter(refuse), "image": ImageFilter(out, 7), "inventory": inv})


def _walked(w, text, split=False):
    return "".join(w.feed(piece) for piece in (list(text) if split else [text])) + w.end()


def test_the_walker_reads_all_three_kinds_in_one_pass_and_none_inside_a_log_fence(tmp_path):
    inner = ("```inventory\n" + ROW + "\nbad row\n```\n"
             "```action\n" + _act("a.service") + "\n" + _act("gone.service") + "\n```\n"
             "```image disk.png Disk use\n" + PNG64 + "\n```\n")
    inv, w = _three(tmp_path)
    assert _walked(w, "top\n" + inner + "between\n````log\n" + inner + "````\nlast\n") == (
        "top\n```action\n" + _act("a.service") + "\n```\n{{dim:gone gone.service}}\n![Disk use](7-1.png)\n"
        "between\n````log\n" + inner + "````\nlast\n{{dim:inventory: 1 bad rows dropped}}\n")
    assert inv.rows == [tuple(ROW.split("\t"))] and inv.seen and inv.whole
    assert os.listdir(tmp_path) == ["7-1.png"] and (tmp_path / "7-1.png").read_bytes() == PNG


@pytest.mark.parametrize("split", [False, True], ids=["whole", "split"])
def test_a_stream_cut_inside_each_kind_of_fence(tmp_path, split):
    inv, w = _three(tmp_path / "inventory")    # nothing of the block passes; its rows are kept, and it isn't whole
    assert _walked(w, "top\n```inventory\n" + ROW + "\nbad row", split) == "top\n{{dim:inventory: 1 bad rows dropped}}\n"
    assert inv.rows == [tuple(ROW.split("\t"))] and inv.seen and not inv.whole
    inv, w = _three(tmp_path / "action")    # the fence with no closing line, less the refused button, a dim line for it
    out = _walked(w, "```action\n" + _act("a.service") + "\n" + _act("gone.service"), split)
    assert out == "```action\n" + _act("a.service") + "\n{{dim:gone gone.service}}\n"
    assert [a.args["unit"] for a in parse(out).actions] == ["a.service"]    # read as closed at the end of the text
    inv, w = _three(tmp_path / "image")    # the dropped line, and no file
    assert _walked(w, "```image p.png\n" + PNG64, split) == DROPPED and not (tmp_path / "image").exists()
    inv, w = _three(tmp_path / "log")    # any other fence: its lines pass as they came
    assert _walked(w, "```log\nline one\nline two", split) == "```log\nline one\nline two"
    assert not inv.seen and inv.rows == []


@pytest.mark.parametrize("split", [False, True], ids=["whole", "split"])
def test_an_image_fence_closed_by_a_lone_cr_as_the_last_byte_shows_its_image(tmp_path, split):
    inv, w = _three(tmp_path)
    assert _walked(w, "```image p.png Disk\r" + PNG64 + "\r```\r", split) == "![Disk](7-1.png)\n"
    assert (tmp_path / "7-1.png").read_bytes() == PNG


def test_bad_rows_and_then_a_fence_left_open_end_the_text_on_a_line_of_their_own(tmp_path):
    bad = "```inventory\nbad row\n```\n"
    inv, w = _three(tmp_path / "image")    # the line is not lost inside the image
    assert _walked(w, bad + "```image p.png\n" + PNG64 + "\n") == DROPPED + "{{dim:inventory: 1 bad rows dropped}}\n"
    inv, w = _three(tmp_path / "action")    # nor written into an action fence whose only button went
    out = _walked(w, bad + "```action\n" + _act("gone.service") + "\n")
    assert out == "{{dim:gone gone.service}}\n{{dim:inventory: 1 bad rows dropped}}\n"
    assert [s.kind for s in segments(out)] == ["markdown"]


def test_a_refused_button_in_a_json_list_or_a_multi_line_object_left_open_after_bad_rows_leaves_only_its_dim_line(tmp_path):
    """The block reads the whole fence as one JSON document, and the bad-rows line is no part of it."""
    for body in ("[" + _act("gone.service") + "]",
                 '{\n  "label": "Restart it", "tool": "unit-restart",\n  "args": {"unit": "gone.service"}\n}'):
        inv, w = _three(tmp_path)
        out = _walked(w, "```inventory\nbad row\n```\n```action\n" + body + "\n")
        assert out == "{{dim:gone gone.service}}\n{{dim:inventory: 1 bad rows dropped}}\n", body


def test_bad_rows_and_then_an_action_fence_left_open_with_a_kept_and_a_refused_button(tmp_path):
    """The fence, then the refused button's dim line, then the bad-rows line, which ends the text on a line of its own
    and is no part of the fence."""
    inv, w = _three(tmp_path)
    out = _walked(w, "```inventory\nbad row\n```\n```action\n" + _act("a.service") + "\n" + _act("gone.service") + "\n")
    assert out == ("```action\n" + _act("a.service") + "\n{{dim:gone gone.service}}\n"
                   "{{dim:inventory: 1 bad rows dropped}}\n")
    assert [a.args["unit"] for a in parse(out).actions] == ["a.service"]


class _Owes:
    """A block that is never opened and owes `last` at the end."""

    def __init__(self, last):
        self.last = last

    def open(self, info, raw):
        raise AssertionError("never opened")

    def line(self, line, raw):
        raise AssertionError("never opened")

    def close(self, raw):
        raise AssertionError("never opened")

    def end(self):
        return self.last


def test_the_walkers_end_asks_the_blocks_in_the_order_given_each_on_a_line_of_its_own():
    w = blocks.Walker({"c": _Owes("three\n"), "a": _Owes(""), "b": _Owes("two\n")})    # not in key order
    assert w.feed("one\nz") == "one\n"
    assert w.end() == "z\nthree\ntwo\n"    # a line end goes in before the first block that gives text
    w = blocks.Walker({"a": _Owes("")})
    assert w.feed("z") == "" and w.end() == "z"    # and none before a block that gives ""


def test_quiet_is_read_from_a_status_fence_alone_and_changes_none_of_its_findings():
    for text in ("```status quiet\n```\n", "```status QUIET\n\n```\n", "```status security hold=5m quiet\nwarn [k] x\n```\n",
                 "text\n\n```status\nok fine\n```\n```status quiet"):
        assert parse(text).quiet is True and parse(text).bad_lines == [], text
    [f] = parse("```status security known=warn quiet\nwarn [k] x\n```\n").findings
    assert (f.level, f.key, f.kind, f.known) == ("warn", "k", "security", "warn")
    for text in ("quiet\n", "```log quiet\nquiet\n```\n", "````log\n```status quiet\n```\n````\n", "```status\nquiet\n```\n",
                 "````detail\n```status quiet\n```\n````\n", "```status quieter\n```\n"):
        assert parse(text).quiet is False, text


def test_an_unknown_line_names_a_key_the_tool_could_not_look_at():
    p = parse("```status\nfail [disk:/] / at 96%\nunknown [disk:/srv/a] /srv/a did not answer\nUNKNOWN: [inodes:/srv/a]\n"
              "Unknown [k]   spaced  words  \nunknown\nunknown no key here\nunknown [ ] blank key\n```\n"
              "```status security\nunknown [listen:tcp/1] could not read\n```\n")
    assert p.unknown == {"disk:/srv/a": "/srv/a did not answer", "inodes:/srv/a": "", "k": "spaced  words",
                         "listen:tcp/1": "could not read"}
    assert [f.key for f in p.findings] == ["disk:/"]    # never a finding
    assert p.bad_lines == ["unknown", "unknown no key here", "unknown [ ] blank key"]    # no key: a bad line, as before
    assert parse("```status\nfail [x] y\n```").unknown == {}


def test_a_bar_leaves_nothing_in_plain_text_and_what_is_no_number_stays():
    from hkcore.blocks import BAR, bar_of, strip_bars, strip_spans
    assert strip_spans("/srv {{bar:97}} {{fail:97%}} · 2 GiB") == "/srv 97% · 2 GiB"
    assert strip_spans("{{ BAR : 93.5 / 50 }} 93%, {{bar:-3/1}}") == "93%, "
    assert strip_spans("{{warn:a {{bar:5}} b}}") == "a b"    # as both clients read it: the bar first
    odd = "{{bar:}} {{bar:x}} {{bar:1e3}} {{bar:5/}} {{bar:/5}} {{bar:5/5/5}} {{bar:nan}} {{bar:5%}} {bar:5} {{bar:\u0665}} {{bar 5}} {{bar:5 cpu now}} {{bar:cpu}}"
    assert strip_spans(odd) == strip_bars(odd) == odd
    ends = {"{{bar:93.5/50}}": (93.5, 50, None), "{{bar:250/-4}}": (100, 0, None), "{{bar:0}}": (0, None, None),
            "{{bar:%s}}" % ("9" * 4000): (100, None, None), "{{bar:93 cpu}}": (93, None, "blue"),
            "{{ bar : 5 / 7 Memory }}": (5, 7, "violet"), "{{bar:5 tape}}": (5, None, None)}    # a word it doesn't know: a plain bar
    assert {text: bar_of(BAR.fullmatch(text)) for text in ends} == ends
    assert strip_spans("CPU {{bar:97 cpu}} 97%, {{bar:5/6 tape }} 5%") == "CPU 97%, 5%"

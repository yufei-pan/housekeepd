from hkcore.blocks import Action, Finding, LEVEL_ORDER, parse, parse_level, segments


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
    p = parse('```action\n{"label": "Restart smbd", "tool": "unit-restart", "args": {"host": "hub", "unit": "smbd"}, "for": "unit:smbd"}\n```')
    assert p.actions == [Action("Restart smbd", "unit-restart", "hub", {"unit": "smbd"}, "unit:smbd")]


def test_action_variants_and_bad():
    p = parse('```action\n{"label": "A", "tool": "t", "args": {"n": 3}}\n{"label": "B"}\nnot json\n```')
    assert p.actions == [Action("A", "t", None, {"n": "3"}, None)]
    assert len(p.bad_lines) == 2
    multi = parse('```action\n{\n  "label": "A",\n  "tool": "t",\n  "args": {}\n}\n```')
    assert multi.actions == [Action("A", "t", None, {}, None)]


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


def test_settled_is_the_part_that_ends_outside_a_fence():
    from hkcore.blocks import settled
    assert settled("") == 0 and settled("no newline yet") == 0
    assert settled("a\nb\npartial") == 4
    text = "a\n```status\nok x\n"
    assert settled(text) == 2                      # the fence is still open
    assert settled(text + "```\nafter") == len(text) + 4
    assert settled("````log\n```\nstill log\n```\n") == 0 and settled("````log\n```\n````\n") == 17
    assert settled("~~~\n```\n") == 0 and settled("`not a fence` \nx\n") == 17
    assert settled("a\r\nb\r\n```x\r") == 6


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


def test_status_baseline_group_keeps_its_case_and_a_bad_one_is_reported():
    p = parse("```status security known=hide Baseline = /Var\nwarn [a] a\n```\n"
              "```status security baseline=has*star\nwarn [b] b\n```\n```status security\nwarn [c] c\n```")
    assert [f.baseline for f in p.findings] == ["/Var", "", ""]
    assert len(p.bad_lines) == 1 and "has*star" in p.bad_lines[0]

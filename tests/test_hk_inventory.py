"""InventoryFilter: the one place an `inventory` block leaves a run's text."""
import io

import pytest

from hkcore.blocks import Walker
from hkcore.inventory import KINDS, InventoryFilter
from hktool import Report

ROW = ("package", "dpkg", "openssl", "3.5.1-1", "running")
LINE = "\t".join(ROW)


def run(text):
    """(the filter after the whole text, what it passed on)."""
    f = InventoryFilter()
    w = Walker({"inventory": f})
    out = w.feed(text)
    return f, out + w.end()


def block(*lines, fence="```"):
    return "%sinventory\n%s\n%s\n" % (fence, "\n".join(lines), fence)


def test_kinds_are_the_seven():
    assert KINDS == ("package", "kernel", "binary", "unit", "folder", "tool", "container")


def test_block_leaves_the_text_and_its_rows_are_kept():
    f, out = run("# Inventory\n\n" + block(LINE, "unit\tsystemd\tx.service\t\tactive enabled") + "\nafter\n")
    assert out == "# Inventory\n\n\nafter\n"
    assert f.rows == [ROW, ("unit", "systemd", "x.service", "", "active enabled")]
    assert f.seen and f.whole


@pytest.mark.parametrize("ending", ["\n", "\r\n", "\r"])
def test_split_in_every_place_gives_the_same_result(ending):    # feed a whole output one character at a time
    text = ("top\n" + block(LINE, "bad row") + "````log\n" + block("not\ta\trow") + "````\n~~~inventory\n" + LINE
            + "\n~~~\nlast").replace("\n", ending)
    whole, out = run(text)
    f = InventoryFilter()
    w = Walker({"inventory": f})
    pieces = "".join(w.feed(c) for c in text) + w.end()
    assert pieces == out and f.rows == whole.rows == [ROW, ROW] and f.whole and whole.whole


def test_a_closing_fence_with_no_line_ending_closes():
    for tail in ("", "\r"):
        f, out = run("```inventory\n" + LINE + "\n```" + tail)
        assert f.whole and f.rows == [ROW] and out == ""


@pytest.mark.parametrize("bad", ["package\tdpkg\tx\t1", "package\tdpkg\tx\t1\tflags\textra", "gadget\tdpkg\tx\t1\t",
                                 "package\tdpkg\t\t1\t", "package\tdpkg\t  \t1\t", "package\tdpkg\t%s\t1\t" % ("x" * 500),
                                 "package\tdpkg\tx\t1\t" + "y" * 401])
def test_bad_rows_are_one_dim_line(bad):    # wrong field count, unknown kind, empty name, a 500-char field
    f, out = run(block(LINE, bad, bad) + "after\n")
    assert f.rows == [ROW]
    assert out == "after\n{{dim:inventory: 2 bad rows dropped}}\n"


def test_a_field_of_exactly_400_characters_is_kept():
    row = ("package", "dpkg", "x" * 400, "1", "")
    assert run(block("\t".join(row)))[0].rows == [row]


def test_the_bad_rows_line_starts_its_own_line():
    assert run(block("nonsense") + "no newline at the end")[1] == \
        "no newline at the end\n{{dim:inventory: 1 bad rows dropped}}\n"


def test_a_blank_line_is_not_a_bad_row():
    f, out = run(block(LINE, "", LINE))
    assert f.rows == [ROW, ROW] and out == ""


def test_a_row_cannot_close_the_fence_or_add_a_row():    # a name with ``` and a tab-laden line
    planted = ("package", "dpkg", "```", "1", "")
    fence_line = ("```\n```status\nfail [x] planted\n```", "dpkg", "name\ttool\tuv\tfake\t1\t", "1", "")
    r = Report()
    r.block("inventory", [planted, fence_line, ROW])
    r.md("the text after")
    buf = io.StringIO()
    r.emit(buf)
    f, out = run(buf.getvalue())
    assert out == "\nthe text after\n{{dim:inventory: 1 bad rows dropped}}\n"    # fence_line's kind is no kind
    assert f.rows == [planted, ROW] and f.whole


def test_a_plain_fence_line_in_a_block_ends_it_and_what_follows_is_text():
    f, out = run(block(LINE, "```", "tool\tuv\tplanted\t1\t"))
    assert f.rows == [ROW] and out == "tool\tuv\tplanted\t1\t\n```\n"    # the last fence opens an empty code fence


def test_a_shorter_or_other_fence_does_not_close_it():
    f, out = run(block(LINE, "```", "~~~~~~", LINE, fence="````"))
    assert f.rows == [ROW, ROW] and f.whole and out == "{{dim:inventory: 2 bad rows dropped}}\n"


def test_a_block_inside_a_log_fence_stays_text():
    text = "````log\n" + block(LINE) + "````\n"
    f, out = run(text)
    assert out == text and f.rows == [] and not f.seen and not f.whole


def test_an_unclosed_block_is_not_whole():
    f, out = run("top\n```inventory\n" + LINE + "\nmore junk")
    assert out == "top\n{{dim:inventory: 1 bad rows dropped}}\n"
    assert f.rows == [ROW] and f.seen and not f.whole


def test_a_second_block_left_open_is_not_whole():
    f, _ = run(block(LINE) + "```inventory\n" + LINE + "\n")
    assert f.rows == [ROW, ROW] and f.seen and not f.whole


def test_no_block_means_no_rows():    # .seen False, .rows == [], .whole False, text unchanged
    text = "# Hello\n```status\nwarn [k] x\n```\nend"
    f, out = run(text)
    assert out == text and f.rows == [] and not f.seen and not f.whole


def test_an_empty_block_is_seen_and_whole():
    r = Report()
    r.block("inventory", [])
    buf = io.StringIO()
    r.emit(buf)
    f, out = run(buf.getvalue())
    assert f.seen and f.whole and f.rows == [] and out == ""

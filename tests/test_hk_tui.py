"""hkcore/tui.py, `hk tui`: its screens as functions of status fixtures shaped as Engine.status sends them, what each
action posts (the page's payloads), the loop driven with scripted keys, and keys driven through a pty against a fake
API on a Unix socket."""
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import shutil
import signal
import socketserver
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
from http.server import BaseHTTPRequestHandler

import pytest

from hk_testlib import HK
from hkcore import cli, sessions, term, tui
from hkcore.agent import SHOWN_MAX
from hkcore.blocks import BIDI
from hkcore.tui import App    # by name: the private leak gate reads the module's name and this one as a domain
from test_hk_term import NOW, ODD, ODD_SHOWN, host_status, written_out

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
TOKEN = "tui-test-token"
RESUME = "cd /var/lib/housekeepd/agent && claude --resume 0b7e4c1a-5d2f-4e8a-9c3b-1a2b3c4d5e6f"


# -- fixtures shaped as the server sends them ---------------------------------------------------------

def _case(cid, host, kind, title, **kw):
    """A brief, as cases.CaseBook.brief and Engine.status send it."""
    return {"id": cid, "host": host, "kind": kind, "source": kw.pop("source", "finding"), "title": title,
            "opened": NOW - 3600, "closed": None, "decided": "", "quiet": False, "quiet_text": "", "needs_claude": False,
            "claude_label": "", "agent_state": "", "why": "", "triage": "done", "level": "warn", "idea": "",
            "yours": False, "hosts": [host], "needs_you": False, **kw}


PROMPT = {"id": 31, "case": 24, "host": "gpu1", "title": "why is gpu1 slow", "kind": "tool", "tool": "Bash",
          "say": "Claude wants to run on hub", "shown": "nvidia-smi -q", "cut": False, "differs": False,
          "allow_why": "", "description": "Read the GPU's state", "subagent": "", "questions": [], "opened": NOW - 30,
          "mark": ""}
QUESTION = dict(PROMPT, id=33, kind="question", tool="AskUserQuestion", say="Claude asks", shown="", questions=[
    {"question": "Which disk?", "shown": "Which disk?",
     "options": [{"label": "sda", "shown": "sda"}, {"label": "sdb", "shown": "sdb", "description": "the new one"}]}])
CHANGES = {"name": "unit-restart", "title": "Restart a unit", "order": 2, "changes": True, "hosts": ["hub"],
           "description": "Restarts a unit.",
           "params": {"unit": {"type": "text", "default": None, "choices": [], "description": "a unit"}}}
JOURNAL = {"name": "journal", "title": "Journal", "order": 1, "hosts": ["hub"],
           "params": {"since": {"type": "text", "default": "1h", "choices": [], "description": ""}}}


NO_FIELDS = {"name": "plain", "title": "Plain", "order": 3, "hosts": ["hub"], "params": {},
             "description": "\n".join("line %d" % i for i in range(1, 61))}    # a form of 62 rows and no field
NO_FIELDS_KEYS = "↑↓ scroll · Enter run · Esc back · q quit"


def status():
    """test_hk_term's host_status with what Engine.status adds: ids, case links, Look and Dismiss, the fix's words, the
    open cases, a prompt waiting and housekeepd's agent's turns (sessions.agent_item)."""
    st = host_status()
    fail, warn, note = st["findings"]
    fail.update(id=11, case=None, kind="", quiet=False, look=True, dismiss=False, cases=[], autofix="")
    fail["actions"][0]["fix_label"] = "Restart smbd"
    warn.update(id=12, case=21, kind="", quiet=False, look=False, dismiss=False, cases=[21], autofix="")
    note.update(id=13, case=None, kind="", quiet=False, look=True, dismiss=False, cases=[], autofix="")
    st["findings"].append({"id": 14, "tool": "firewatcher", "host": "hub", "key": "event:9", "level": "note",
                           "text": "*Call Trace* (kept quiet by the model)", "since": NOW - 600, "actions": [], "case": 22,
                           "kind": "", "quiet": True, "look": False, "dismiss": True, "cases": [22], "autofix": ""})
    st["open_cases"] = [
        _case(26, "vm1", "ask", "a turn at work", level="note", agent_state="running", source="ask"),
        _case(25, "hub", "suggestion", "an idea from the scout", level="note", idea="new", source="scout"),
        _case(24, "gpu1", "ask", "why is gpu1 slow", needs_you=True, agent_state="waiting", source="ask"),
        _case(23, "hub", "look", "disk sectors", needs_you=True, agent_state="idle", source="look"),
        _case(22, "hub", "capture", "*Call Trace*", level="note", source="capture"),
        _case(21, "gpu1", "rule", "daily update failed")]
    st["agent"] = {"enabled": True, "why": "", "running": [24, 26], "prompts": [dict(PROMPT, cut=True)], "limit": None,
                   "limit_text": ""}
    titles = {c["id"]: c["title"] for c in st["open_cases"]}
    st["claude"] = {"folder": "/home/op/.claude", "error": "", "sessions": [], "unreadable": 0, "agents_words": "",
                    "agent": sessions.agent_item({26: "s26", 24: "s24"}, {24}, titles)}
    return st


def case_detail(cid, **kw):
    """A case's detail as GET /api/cases/<id> answers it (cases.CaseBook.detail): the fields hk show and the TUI read."""
    brief = next(c for c in status()["open_cases"] if c["id"] == cid)
    agent = {"enabled": True, "why": "", "state": brief["agent_state"], "session": "", "resume_cmd": "",
             "prompts": [], "live": None, "working": "", "limit": None, "limit_text": "", "resume_at": None, "last": ""}
    agent.update(kw.pop("agent", {}))
    return {**brief, "evidence": "the evidence", "verdict": {"why": ["it looks like this"]}, "no_verdict": None,
            "proposal": None, "fix": None, "lines": [{"id": 1, "ts": NOW - 3600, "kind": "opened", "text": "opened"}],
            "taps": ["resolve", "dismiss"], "expected_words": None, "resolve_check": None, "resolve_why": None,
            "sender": "", "close_reason": "", "triage_name": "the model", "agent": agent, **kw}


def answer(case, path):
    """What GET `path` of a case answers (web.py, CaseBook.detail): the whole, or with `?after=` only the lines added since,
    with no evidence and no review, and each prompt cut as the status's are. A copy, as one read is no part of the next."""
    case, after = json.loads(json.dumps(case)), re.search(r"\?after=(\d+)", path)
    if after is None:
        return case
    case["lines"] = [ln for ln in case["lines"] if ln["id"] > int(after.group(1))]
    for p in case["agent"]["prompts"]:
        p.update(shown=p["shown"][:SHOWN_MAX], cut=p["cut"] or len(p["shown"]) > SHOWN_MAX)
    return {k: v for k, v in case.items() if k not in ("evidence", "proposal")}


def plain(text):
    return ANSI.sub("", text)


def _app(st=None, **kw):
    """What a view's frame reads of the app, with no loop behind it."""
    return type("App", (), {"status": st if st is not None else status(), "blip": "", "history": None, "color": False,
                            **kw})()


def texts(lines):
    return [t for t, _ in lines]


def _list(st, index, width, height):
    """The list's frame with the cursor on row `index`."""
    view = tui.ListView()
    view.at = tui.rows_of(st)[index].key
    return texts(view.frame(_app(st), width, height))


# -- the list ------------------------------------------------------------------------------------------

def test_rows_are_in_the_servers_order_each_case_once():
    rows = tui.rows_of(status())
    assert [(r.group, r.key) for r in rows] == [
        (tui.NEED, "p:31"), (tui.NEED, "f:host|hub|k2"), (tui.NEED, "f:updates|gpu1|k1"), (tui.NEED, "c:23"),
        (tui.NOTES, "f:updates|hub|k3"), (tui.NOTES, "f:firewatcher|hub|event:9"),
        (tui.TURNS, "t:26"), (tui.TURNS, "t:24"),
        (tui.OTHER, "c:25")]    # 21 and 22 are their findings' rows, 24 its prompt's and its turn's, 26 its turn's


def test_a_cases_meta_is_a_task_an_idea_claudes_label_or_its_kind():
    assert tui._case_meta({"kind": "suggestion", "idea": "task"}) == "task"
    assert tui._case_meta({"kind": "suggestion", "idea": "new"}) == "idea"
    assert tui._case_meta({"kind": "suggestion", "idea": "accepted"}) == "suggestion"
    assert tui._case_meta({"kind": "ask", "claude_label": "asked Claude"}) == "asked Claude"
    assert tui._case_meta({"kind": "look"}) == "look" and tui._case_meta({}) == "case"
    st = status()
    next(c for c in st["open_cases"] if c["id"] == 25).update(idea="task")    # the scout's idea, kept as a task
    row = next(r for r in tui.rows_of(st) if r.key == "c:25")
    assert tui.row_line(row, 100)[0] == "case 25 hub: an idea from the scout · task"


def test_rows_take_odd_values_without_breaking():
    st = status()
    st["findings"].append("not a finding")
    st["open_cases"] += [{"id": True}, {"id": "7"}, None]
    st["agent"]["prompts"].append({"id": 32})    # no case: not a row
    st["claude"]["agent"]["turns"].append({"case": None})
    assert [r.key for r in tui.rows_of(st)] == [r.key for r in tui.rows_of(status())]
    assert tui.rows_of({}) == []


def test_list_numbers_the_rows_marks_the_cursor_and_fits_the_screen():
    st = status()
    for width, height in ((100, 30), (40, 12), (20, 6)):
        lines = _list(st, 2, width, height)
        assert len(lines) == height and all(term.vwidth(t) <= width for t in lines)
    lines = _list(st, 2, 100, 30)
    assert lines[0] == "2 things need you · 1 note"
    assert "Needs you:" in lines and "Notes:" in lines and "housekeepd's agent:" in lines and "Other open cases:" in lines
    assert "  1 prompt 31: Claude wants to run on hub · case 24 on gpu1: why is gpu1 slow" in lines
    assert "> 3 ● warn: gpu1: daily update failed [case 21]" in lines    # the cursor's row
    assert "  4 case 23 hub: disk sectors" in lines
    assert "  7 case 26 working: a turn at work" in lines and "  8 case 24 waiting for you: why is gpu1 slow" in lines
    assert "  9 case 25 hub: an idea from the scout · idea" in lines
    assert lines[-1] == tui.LIST_KEYS


def test_the_cursor_row_is_reverse_and_each_row_has_its_levels_colour():
    view = tui.ListView()
    view.at = tui.rows_of(status())[2].key
    style = {t[:4]: s for t, s in view.frame(_app(), 100, 30)}    # by the row's number
    assert style["  1 "] == "yellow"    # a prompt waits
    assert style["  2 "] == "red"    # a fail finding
    assert style["> 3 "] == "reverse yellow"    # the cursor's row (a warn finding): reversed, in its colour
    assert style["  4 "] == "yellow"    # a case that needs you, level warn
    assert style["  5 "] == "blue" and style["  6 "] == "blue"    # the notes
    assert style["  7 "] is None    # a turn at work
    assert style["  8 "] == "yellow"    # a turn that waits for you
    assert style["  9 "] == "blue"    # an idea, level note


def test_a_hosts_name_has_its_colour_in_the_list_and_in_a_findings_view_but_not_in_the_marked_row():
    st = status()
    st["hosts"] = [{"name": "hub", "color": "blue"}, {"name": "gpu1", "color": "pink"}]
    view = tui.ListView()
    view.at = tui.rows_of(st)[1].key
    row = {t[:4]: term.paint(t, s, True) for t, s in view.frame(_app(st), 100, 30)}
    blue, pink = "38;5;69mhub\x1b[0m", "38;5;205mgpu1\x1b[0m"
    assert pink in row["  1 "] and "38;5;69m" not in row["  1 "]    # a prompt: its case's host, not one that a sentence names
    assert pink in row["  3 "] and blue in row["  4 "]    # a finding and a case
    assert "hub" in row["> 2 "] and "38;5;" not in row["> 2 "]    # reversed, a colour would be a block over the name
    f = st["findings"][0]
    painted = [term.paint(t, s, True) for t, s in tui.finding_lines(f, st, 80) + tui.card_lines(f, st, 80)]
    assert sum(blue in line for line in painted) == 2 and painted[0].count(blue) == 1    # its line, its card's heading
    f, card = {**f, "tool": "nights"}, {"id": "n", "tool": "nights", "title": "hub", "sections": [
        {"host": "hub", "updated": NOW, "markdown": '```chart\n{"days": 1, "metric": "x.ok"}\n```'}]}
    days = {"days": [0], "words": {}, "rows": [{"name": "hub", "host": "hub", "days": ["good"]}]}
    card = [term.paint(t, s, True) for t, s in tui.card_lines(f, {**st, "cards": [card]}, 80, lambda metric, spec: days)]
    assert card[0].count(blue) == 2 and blue in card[1]    # a card that is all the host's own, and its row in a chart of days
    assert blue in term.paint(*tui.FindingView(f).frame(_app(st), 100, 30)[0], True)
    assert all("38;5;" not in term.paint(t, s, True) for t, s in tui.finding_lines(f, status(), 80))


def test_an_empty_list_says_nothing_is_open():
    lines = texts(tui.ListView().frame(_app({}), 60, 6))
    assert lines[1:3] == ["", "Nothing is open."] and lines[-1] == tui.LIST_KEYS and len(lines) == 6


def test_the_cursor_row_shows_when_the_list_is_longer_than_the_screen():
    st = status()
    rows = tui.rows_of(st)
    view = tui.ListView()
    app = _app(st)
    seen, tops = [], []
    for at in list(range(len(rows))) + list(range(len(rows) - 2, -1, -1)):    # down to the last row and back up
        view.at = rows[at].key
        lines = texts(view.frame(app, 100, 8))
        assert sum(t.startswith("> ") for t in lines) == 1 and lines[0] == "2 things need you · 1 note"
        assert len(lines) == 8 and next(t for t in lines if t.startswith("> ")).startswith("> %d " % (at + 1))
        seen.append(lines)
        tops.append(view.top)
    assert any(re.fullmatch(r"… \d+ more lines", t) for t in seen[0])
    assert not any("more lines" in t for t in seen[len(rows) - 1])    # the last row has nothing below it
    assert tops[len(rows)] == tops[len(rows) - 1] > 0    # one row up shows already: the window stays where it is
    assert tops[-1] == 0 and seen[-1][1:3] == ["", "Needs you:"]    # the first row of a group shows its heading


def test_a_list_of_ten_numbers_its_rows_to_the_width_of_the_last():
    st = status()
    st["findings"].append(dict(st["findings"][3], key="event:10", id=15, case=None, cases=[], dismiss=False))
    assert len(tui.rows_of(st)) == 10
    lines = _list(st, 9, 100, 40)
    assert any(t.startswith("   1 prompt 31:") for t in lines) and any(t.startswith("   9 case 24 waiting") for t in lines)
    assert any(t.startswith("> 10 case 25") for t in lines)
    st["findings"] += [dict(st["findings"][3], key="event:%d" % i, id=100 + i, case=None, cases=[], dismiss=False)
                       for i in range(100, 200)]    # 110 rows: the numbers take three columns, as the last takes
    lines = _list(st, 0, 100, 60)
    assert any(t.startswith(">   1 prompt 31:") for t in lines) and any(t.startswith("   10 ● note: hub") for t in lines)


def test_a_cut_body_says_how_many_lines_it_hides():
    body = [("line %d" % i, None) for i in range(10)]
    head, foot = [("head", None)], [("keys", None)]
    lines, scroll, page = tui.fit(head, body, foot, 6, 0)
    assert texts(lines) == ["head", "line 0", "line 1", "line 2", "… 7 more lines", "keys"] and page == 3
    lines, scroll, _ = tui.fit(head, body, foot, 6, 4)    # a page down: the marker counts what is left
    assert texts(lines) == ["head", "line 4", "line 5", "line 6", "… 3 more lines", "keys"]
    lines, scroll, _ = tui.fit(head, body, foot, 6, 99)    # the end shows the last line, with no marker
    assert texts(lines) == ["head", "line 6", "line 7", "line 8", "line 9", "keys"] and scroll == 6
    assert texts(tui.fit(head, body[:4], foot, 6, 0)[0]) == ["head", "line 0", "line 1", "line 2", "line 3", "keys"]


def test_a_cut_with_one_row_left_is_the_marker_and_never_silent():
    body = [("line %d" % i, None) for i in range(3)]
    head, foot = [("head", None)], [("keys", None)]
    lines, _, page = tui.fit(head, body, foot, 3, 0)
    assert texts(lines) == ["head", "… 3 more lines", "keys"] and page == 1    # the one row is the marker
    assert texts(tui.fit(head, body[:1], foot, 3, 0)[0]) == ["head", "line 0", "keys"]    # one line fits whole
    assert texts(tui.fit(head, body, foot, 2, 0)[0]) == ["head", "keys"]    # no row at all: no one runs that


def test_a_long_title_is_cut_its_case_tag_kept_and_control_characters_replaced():
    st = status()
    st["findings"][1]["text"] = "evil \x1b[2J title " + "x" * 200
    row = next(t for t in _list(st, 0, 60, 30) if " 3 " in t[:5])
    assert row.endswith("… [case 21]") and term.vwidth(row) <= 60 and "\x1b" not in row and "�" in row


def test_prompt_case_and_turn_rows_replace_control_characters_and_cut_a_long_title():
    st = status()
    evil = "evil \x1b[2J title " + "x" * 200
    st["agent"]["prompts"][0].update(title=evil, say="says \x1b[31m red")
    for c in st["open_cases"]:
        c["title"] = evil
    for t in st["claude"]["agent"]["turns"]:
        t["title"] = evil
    rows = tui.rows_of(st)
    assert {r.kind for r in rows} == {"prompt", "finding", "case", "turn"}
    for r in rows:
        if r.kind != "finding":
            text, _ = tui.row_line(r, 60)
            assert term.vwidth(text) <= 60 and "\x1b" not in text and "�" in text and text.endswith("…"), (r.key, text)


def test_a_head_row_too_long_for_the_width_is_whole_at_the_top_of_the_body():
    st = status()
    st["tools_off_line"] = "Tools off: " + ", ".join("tool%d (broken)" % i for i in range(12))
    lines = _list(st, 0, 60, 30)
    assert lines[0] == "2 things need you · 1 note" and lines[1].endswith("…") and term.vwidth(lines[1]) <= 60
    assert "".join(lines[2:6]) == st["tools_off_line"]    # the whole line (203 characters), wrapped, opens the body
    assert "> 1 prompt 31" in "\n".join(lines)


def test_the_cursor_follows_the_item_across_a_refresh_that_reorders_the_list():
    st = status()
    view = tui.ListView()
    app = _app(st)
    view.frame(app, 100, 30)
    view.key(app, "down")
    view.key(app, "down")    # on the warn finding, the third row
    assert view.at == "f:updates|gpu1|k1"
    st2 = status()
    st2["findings"] = [st2["findings"][1], st2["findings"][0]] + st2["findings"][2:]    # the two swap
    st2["agent"]["prompts"] = []    # and the prompt row goes
    app.status = st2
    lines = texts(view.frame(app, 100, 30))
    assert view.rows[view.index].key == "f:updates|gpu1|k1" and "> 1 ● warn: gpu1: daily update failed [case 21]" in lines


# -- an item ---------------------------------------------------------------------------------------------

def test_a_findings_taps_are_its_rows_on_the_page():
    fail, warn, note, capture = status()["findings"]
    assert [(t.label, t.kind) for t in tui.finding_taps(fail)] == [("Restart smbd", "button"), ("Look into it", "look")]
    assert [(t.label, t.kind) for t in tui.finding_taps(warn)] == [("Open case 21", "open-case")]
    assert [(t.label, t.kind, t.data) for t in tui.finding_taps(capture)] == [
        ("Dismiss", "dismiss-note", [22]), ("Open case 22", "open-case", 22)]
    fold = dict(capture, cases=[22, 27, 28])
    assert [(t.label, t.data) for t in tui.finding_taps(fold)] == [("Dismiss", [22, 27, 28])]    # one tap for the fold
    bare = dict(note, dismiss=True)    # a tool's note with no case: its Dismiss names the finding, after Look into it
    assert [(t.label, t.kind, t.data) for t in tui.finding_taps(bare)] == [
        ("Look into it", "look", 13), ("Dismiss", "dismiss-finding", 13)]


def test_a_tools_notes_dismiss_posts_its_finding_and_says_so():
    st = status()
    st["findings"][2]["dismiss"] = True
    client = _Client(st)
    app = _drive(client, [tui.FindingView(st["findings"][2])], [["2"], ["enter"]])    # [1] Look into it, [2] Dismiss
    assert client.posts == [("/api/findings/13/dismiss", {})]
    assert "finding 13 on hub: dismissed (case 23): reboot pending" in texts(app.stack[-1].frame(app, 100, 30))
    del client.st["findings"][2]    # the next status: the note has left it, though it is still open
    app.status = client.st
    assert "This finding is no longer listed: it closed, or was dismissed." in texts(app.stack[-1].frame(app, 100, 30))


def test_a_button_of_a_tool_only_the_page_runs_is_drawn_so_and_is_no_tap(monkeypatch):
    """cli.know_tools fills term.PAGE_ONLY from /api/tools: the CLI token's run of such a tool is refused, so its
    button is drawn as hk draws it, with no number."""
    monkeypatch.setattr(term, "PAGE_ONLY", frozenset({"unit-restart"}))
    st = status()
    fail = st["findings"][0]
    assert [t.label for t in tui.finding_taps(fail)] == ["Look into it"]
    assert tui.page_only_lines(fail) == [("  [Restart smbd] (only on the page)", "dim")]
    lines = texts(tui.FindingView(fail).frame(_app(st), 100, 30))
    assert "  [Restart smbd] (only on the page)" in lines and "  [1] Look into it" in lines
    assert not any(t.startswith("  [2]") for t in lines)


def test_a_button_that_only_reads_runs_at_one_tap_as_on_the_page():
    st = status()
    log = {"label": "Log", "tool": "journal", "host": "hub", "args": {"unit": "smbd"}, "fix_label": None, "reads": True}
    st["findings"][0]["actions"].append(log)
    assert tui.button_request(log, st["findings"][0]) == {"tool": "journal", "host": "hub", "args": {"unit": "smbd"}}
    client = _Client(st)
    app = _drive(client, [tui.FindingView(st["findings"][0])], [["2"], ["enter"]])    # [1] Restart smbd, [2] Log
    assert client.posts == [("/api/run", {"tool": "journal", "host": "hub", "args": {"unit": "smbd"}})]
    assert isinstance(app.stack[-1], tui.RunView)    # no confirm in between
    client = _Client(st)
    app = _drive(client, [tui.FindingView(st["findings"][0])], [["1"], ["enter"]])
    assert client.posts == [] and isinstance(app.stack[-1], tui.AskView)    # the fix still asks


def test_a_fix_button_posts_what_the_page_posts():
    fail = status()["findings"][0]
    a = fail["actions"][0]
    assert tui.button_request(a, fail) == {"tool": "unit-restart", "host": "hub", "args": {"unit": "smbd"},
                                           "confirm": True, "for": {"tool": "host", "host": "hub", "key": "k2"}}
    tools = [{"name": "unit-restart", "description": "Restarts a systemd unit\nand says how it went."}]
    assert tui.confirm_words(a, tools) == "Restart smbd on hub?\nRestarts a systemd unit and says how it went."
    assert tui.confirm_words(dict(a, fix_label=None), tools) == "Run unit-restart on hub with unit=smbd?"
    assert tui.confirm_words({"tool": "reboot", "host": "hub", "args": {}}) == "Run reboot on hub?"



def test_a_fix_confirm_makes_a_control_or_separator_a_space_first_then_writes_out_the_rest_as_the_page_does():
    ls, rlo, tag = chr(0x2028), chr(0x202E), chr(0xE0041)
    a = {"tool": "t" + ls + rlo + "x", "host": "h" + tag, "args": {"k\x07": "v" + ls + ls + " w" + chr(0x2066)}}
    assert tui.confirm_words(a) == "Run t %sx on h%s with k=v w%s?" % (written_out(rlo), written_out(tag),
                                                                       written_out(chr(0x2066)))
    tools = [{"name": "t" + ls + rlo + "x", "description": "does" + tag + "\nthis"}]
    assert tui.confirm_words(dict(a, fix_label="Restart" + ls + rlo + "it"), tools) == (
        "Restart %sit on h%s?\ndoes%s this" % (written_out(rlo), written_out(tag), written_out(tag)))


def test_a_case_draws_bidi_characters_written_out_in_hk_show_and_its_row_and_a_separator_ends_no_line():
    c = case_detail(23, title="t " + ODD, evidence="first " + ODD + "\nsecond",
                    lines=[{"id": 1, "ts": NOW, "kind": "tool", "text": "ran " + ODD + "\nmore", "detail": "out " + ODD + "\nend"}])
    whole = cli.case_text(c, detail=True)
    assert not re.search("[%s]" % BIDI, whole)
    assert "\nt %s\n" % ODD_SHOWN in whole and "\nEvidence:\n  first %s\n  second\n" % ODD_SHOWN in whole
    assert "ran %s\n" % ODD_SHOWN in whole and " more\n" in whole and " out %s\n" % ODD_SHOWN in whole
    assert "\u25b8 2 lines of output folded" in cli.case_text(c)    # the separator in the output ends no line
    st = status()
    next(x for x in st["open_cases"] if x["id"] == 25)["title"] = ODD
    line = tui.row_line(next(r for r in tui.rows_of(st) if r.key == "c:25"), 200)[0]
    assert ODD_SHOWN in line and not re.search("[%s]" % BIDI, line)

def test_every_place_hk_and_the_tui_split_a_text_into_lines_ends_a_line_at_a_newline_only(capsys):
    """term.lines, not str.splitlines: a line separator is drawn as its escape on its line, never a line break. One row
    for each place that splits a text: the notes view, a timeline line and its output count in `hk ask`, the running
    line of `hk ask` (and its --json value), the TUI's note rows, the words over a typed line, running line and tool
    description; and the prompt and turn rows, which write a separator out with term.safe. The three splits of `hk
    show` (cli._indented, and case_text's timeline text and its count of folded output lines) have no row: the test
    above, of `hk show` and the case's row, covers them."""
    ls = chr(0x2028)
    odd, esc = "a" + ls + "b", chr(92) + "u2028"
    shown = "a" + esc + "b"

    class Client:
        def get_json(self, path):
            return {"lines": [], "agent": {"state": "running", "live": {"tool": {"id": 1, "text": odd}}}}

    def follow(as_json):
        cli._follow(Client(), 7, 0, False, as_json, True)
        return capsys.readouterr().out

    form = tui.FormView({"name": "t", "description": odd, "params": {}}, ["hub"])
    prompt = tui.Row("p:31", "prompt", tui.NEED, dict(PROMPT, say="wants " + odd, title="t" + odd))
    turn = tui.Row("t:24", "turn", tui.TURNS, {"case": 24, "words": "waits" + odd, "title": "t" + odd})
    live = {"agent": {"state": "running", "live": {"tool": {"text": odd}}}}
    table = [
        ("hk notes", cli._shown("n" + ls + "m\n"), "n" + esc + "m\n"),
        ("hk ask: a timeline line", cli._line_text({"kind": "tool", "text": odd, "detail": odd}, 7),
         "tool: %s\n    \u25b8 1 line of output (hk case 7 --detail)\n" % shown),
        ("hk ask: running", follow(False), "running: %s\n" % shown),
        ("hk ask --json: running", json.loads(follow(True).split("\n")[0])["running"], odd),
        ("tui: a note", tui.note_rows(odd, 80, 10), [(shown, "yellow")]),
        ("tui: the words over a typed line", texts(tui.AskView(odd, lambda app, t: None).frame(_app(), 80, 20))[0], shown),
        ("tui: running", [t for t, _ in tui.agent_lines(live) if t.startswith("running")], ["running: " + shown]),
        ("tui: a tool's description", texts(form.frame(_app(), 80, 20))[1], shown),
        ("tui: a prompt row", ls in tui.row_line(prompt, 300)[0], False),
        ("tui: a turn row", ls in tui.row_line(turn, 300)[0], False),
    ]
    for name, got, want in table:
        assert got == want, (name, got)
    assert shown in tui.row_line(prompt, 300)[0] and shown in tui.row_line(turn, 300)[0]

def test_the_tools_form_posts_what_the_page_posts():
    t = {"name": "journal", "params": {"unit": {"type": "text", "default": "all"}, "grep": {"type": "text", "default": ""},
                                       "day": {"type": "date", "default": "today"},
                                       "dry": {"type": "bool", "default": "true"},
                                       "array": {"type": "choice", "default": "BETA", "choices": ["beta", "other"]}}}
    values = {n: tui.initial_value(p) for n, p in t["params"].items()}
    assert values == {"unit": "all", "grep": "", "day": "", "dry": "true", "array": "beta"}
    assert tui.form_request(t, "gpu1", dict(values, grep="  oops ")) == {
        "tool": "journal", "host": "gpu1", "args": {"unit": "all", "grep": "oops", "dry": "true", "array": "beta"},
        "detail": True, "by_hand": True}


def test_a_cases_taps_are_the_servers_in_the_pages_words():
    assert [t.label for t in tui.case_taps(case_detail(23, taps=["resolve", "noise", "should-push", "expected",
                                                                  "dismiss", "unknown-verb"]))] == [
        "Resolve", "Noise", "Should have pushed", "Expected", "Dismiss"]
    assert [t.label for t in tui.case_taps(case_detail(23, resolve_check={"tool": "host", "host": "hub"}))] == [
        "Resolve: check now", "Dismiss"]
    idea = case_detail(25, taps=["accept", "task", "dismiss"])
    assert [t.label for t in tui.case_taps(idea)] == ["Accept", "Make it a task", "Dismiss"]
    assert [t.label for t in tui.case_taps(dict(idea, idea="accepted", taps=["dismiss"]))] == ["Done"]


def test_allow_and_deny_are_taps_named_for_their_prompt():
    """One pair for each command prompt that waits; no Allow where the server says the prompt is cut or what would run
    differs; none for a question, which hk prompt answers."""
    c = case_detail(24, agent={"state": "waiting", "prompts": [PROMPT, dict(PROMPT, id=32, cut=True),
                                                               dict(PROMPT, id=34, differs=True, allow_why="it differs"),
                                                               QUESTION, {"id": "x"}, "odd"]})
    assert [(t.label, t.kind, t.data) for t in tui.prompt_taps(c)] == [
        ("Allow prompt 31", "allow", 31), ("Deny prompt 31", "deny", 31), ("Deny prompt 32", "deny", 32),
        ("Deny prompt 34", "deny", 34)]
    assert tui.prompt_taps(case_detail(23)) == [] and tui.prompt_taps({"agent": None}) == []


class _Post:
    """A client that answers every POST with one scripted answer."""

    def __init__(self, answer):
        self.answer = answer

    def post_json(self, path, body, timeout=cli.GET_TIMEOUT_S):
        return self.answer


TAPS = {"dismiss": lambda c: cli._tap_case(c, ["7", "dismiss"], False),
        "dismiss why": lambda c: cli._tap_case(c, ["7", "dismiss", "why"], False),
        "accept": lambda c: cli._tap_case(c, ["7", "accept"], False),
        "accept why": lambda c: cli._tap_case(c, ["7", "accept", "why"], False),
        "expected": lambda c: cli._tap_case(c, ["7", "expected"], False),
        "task": lambda c: cli._tap_case(c, ["7", "task"], False),
        "resolve": lambda c: cli._resolve(c, 7, "", False),
        "resolve why": lambda c: cli._resolve(c, 7, "because", False),
        "fold": lambda c: cli._dismiss_list(c, [4, 5, 7], "", False),
        "fold of one": lambda c: cli._dismiss_list(c, [4], "r", False)}
STILL = "disk on hub still shows it: warn 2 sectors reallocated"    # the words engine.check_case sends: where, then the finding
NOTE = {"ok": True, "note": "smbd restarts are noise\x1b[2J"}
FOLD = {"ok": True, "host": "hub", "title": "Call Trace"}
HOW = "case 7: closed already (how isn't known)"
STAYS = "; the finding stays on its card until disk stops reporting it"    # a person's own look closed after its check


@pytest.mark.parametrize("call,answer,code,out,err", [
    ("dismiss", {"ok": True}, 0, "case 7: dismissed", ""),
    ("expected", {"ok": True}, 0, "case 7: marked expected", ""),
    ("task", {"ok": True}, 0, "case 7: kept as a task", ""),
    ("accept", {"ok": True}, 0, "case 7: accepted", ""),
    ("accept why", {"ok": True}, 0, "case 7: accepted",
     "hk: a reason is kept only with resolve and dismiss: this one wasn't\n"),
    ("dismiss", {"ok": True, "already": True}, 0, HOW, ""),
    ("dismiss why", {"ok": True, "already": True}, 0, HOW + ": the reason wasn't kept", ""),
    ("dismiss", {"ok": True, "already": True, "closed": "settled by owl"}, 0, "case 7: closed already (settled by owl)", ""),
    ("accept", {"ok": True, "already": True}, 0, "case 7: accepted already", ""),
    ("dismiss", NOTE, 0, "case 7: added to the host's notes: smbd restarts are noise�[2J", ""),
    ("resolve", {"ok": True}, 0, "case 7: resolved", ""),
    ("resolve", {"ok": True, "closed": "resolved by you"}, 0, "case 7: resolved by you", ""),
    ("resolve", {"ok": True, "already": True, "closed": "fixed"}, 0, "case 7: closed already (fixed)", ""),
    ("resolve why", {"ok": True, "already": True}, 0, HOW + ": the reason wasn't kept", ""),
    ("resolve", {"ok": True, "check": "fixed", "words": "gone", "closed": "fixed"}, 0,
     "case 7: fixed: gone (closed: fixed)", ""),
    ("resolve", {"ok": True, "check": "still", "words": STILL}, 1, "case 7: still there: " + STILL, ""),
    ("resolve", {"ok": True, "check": "still", "words": STILL + STAYS, "closed": "resolved by the user"}, 1,
     "case 7: still there: " + STILL + STAYS + " (closed: resolved by the user)", ""),    # a person's own look
    ("resolve", {"ok": True, "check": "unknown", "words": ""}, 1, "case 7: not known: ", ""),
    ("fold", dict(FOLD, dismissed=[4, 5], closed_already=[]), 0, "2 notes dismissed: hub: Call Trace", ""),
    ("fold", dict(FOLD, dismissed=[4], closed_already=[5, 7]), 0,
     "1 note dismissed: hub: Call Trace; closed already: cases 5, 7", ""),
    ("fold", dict(FOLD, dismissed=[], closed_already=[4, 5, 7]), 0, "closed already: hub: Call Trace (cases 4-5, 7)", ""),
    ("fold", {"ok": True, "dismissed": [4, 5], "closed_already": []}, 0, "2 notes dismissed: cases 4-5, 7", ""),
    ("fold of one", {"ok": True}, 0, "case 4: dismissed", ""),
    ("fold of one", {"ok": True, "already": True}, 0, HOW.replace("7", "4") + ": the reason wasn't kept", "")])
def test_hk_says_for_a_taps_answer_what_it_said_before_the_tui_shared_it(capsys, call, answer, code, out, err):
    """hk case, hk resolve and the fold's Dismiss: the words are cli's tap_text, resolve_text and dismiss_text now."""
    assert TAPS[call](_Post(answer)) == code
    assert capsys.readouterr() == (out + "\n", err)


@pytest.mark.parametrize("done,code,err", [
    ({"exit": 0}, 0, ""), ({"exit": 1, "reason": "exit 1: boom\x1b[0m"}, 1, "hk: exit 1: boom�[0m\n"),
    ({"exit": 3}, 3, "hk: exit 3\n"), ({"exit": 300}, 1, "hk: exit 300\n"), ({"exit": -2}, 130, "hk: exit -2\n"),
    ({"exit": None}, 1, "hk: no exit status\n"), ({"exit": 1, "timed_out": True, "reason": "slow"}, 124, "hk: slow\n"),
    ({"exit": 0, "timed_out": True}, 124, "hk: timed out\n"), ({"unreachable": True}, 255, "hk: host unreachable\n"),
    ({"unreachable": True, "reason": "ssh: no route"}, 255, "hk: ssh: no route\n")])
def test_hk_run_says_how_a_run_ended_as_it_did_before(capsys, done, code, err):
    assert cli._run_exit(done) == code
    assert capsys.readouterr() == ("", err)


def test_a_case_shows_its_conversation_its_taps_then_what_hk_show_prints():
    c = case_detail(23, agent={"state": "idle", "session": "s", "resume_cmd": RESUME, "limit_text": "near the limit"})
    view = tui.CaseView(23)
    view.c = c
    lines = texts(view.frame(_app(), 100, 40))
    text = cli.case_text(c, unfold="f").rstrip("\n").split("\n")
    assert lines[0] == text[0]
    assert lines[1:9] == [text[1], "", "Claude Code: idle", "near the limit", "", "  [1] Resolve", "  [2] Dismiss",
                          "  [3] Open the conversation"]    # what it is and what can be done, then the long text
    assert all(t in lines for t in text[2:] if t) and lines[-1] == tui.CASE_KEYS


def test_the_conversation_lines_show_a_waiting_prompt_whole():
    long = dict(PROMPT, shown="cd /srv\n  nvidia-smi -q\n  echo \"the middle\"\ntail -n 5 log",
                description="Reads the GPU\nand logs it")
    c = case_detail(24, agent={"state": "waiting", "prompts": [long]})
    lines = texts(tui.agent_lines(c))
    assert lines[0] == "Claude Code: waiting"
    for want in ("cd /srv", "nvidia-smi -q", "the middle", "tail -n 5 log", "Reads the GPU", "and logs it"):
        assert any(want in t for t in lines), want


def test_the_conversation_lines_say_what_runs_the_limit_and_why_the_agent_is_off():
    running = case_detail(24, agent={"state": "running", "session": "s", "working": "reading the journal",
                                     "live": {"tool": {"text": "journalctl -u smbd\nsecond line"}},
                                     "helpers": "1 subagent at work: Read the \x1b[31mlog", "limit_text": "near the limit"})
    assert texts(tui.agent_lines(running)) == ["Claude Code: running", "reading the journal", "running: journalctl -u smbd",
                                               "1 subagent at work: Read the \ufffd[31mlog", "near the limit"]
    off = case_detail(24, agent={"enabled": False, "why": "switched off in the config", "state": "", "session": "s"})
    assert texts(tui.agent_lines(off)) == ["Claude Code: idle", "switched off in the config"]
    assert tui.agent_lines(case_detail(23, agent={"state": "", "session": ""})) == []    # nothing to say: no lines


def test_a_waiting_prompt_says_why_claude_code_asked_in_its_case_and_on_the_dashboard():
    why = "Why Claude Code asked: Path is outside allowed working directories"
    c = case_detail(24, agent={"state": "waiting", "prompts": [dict(PROMPT, why=why)]})
    view = tui.CaseView(24)
    view.c = c
    assert "  " + why in texts(view.frame(_app(), 100, 40))    # the server's line, as it came
    st = status()
    st["agent"]["prompts"][0]["why"] = "Claude Code gave no reason"
    assert "  Claude Code gave no reason" in texts(tui.DashView().frame(_app(st), 120, 30))


def test_a_question_waiting_shows_its_text_and_how_to_answer_it_and_has_no_taps():
    c = case_detail(24, agent={"state": "waiting", "prompts": [QUESTION]})
    lines = texts(tui.agent_lines(c))
    assert any("Which disk? (pick one)" in t for t in lines) and any("sdb: the new one" in t for t in lines)
    assert any("hk prompt 33 answer <label>" in t for t in lines)
    assert tui.prompt_taps(c) == []


@pytest.mark.parametrize("state", ["queued", "running", "waiting", "closing", "limited"])    # not tui.TURN_STATES
def test_the_conversation_tap_follows_a_turn_that_is_going(state):    # itself: a state dropped would be a second writer
    assert tui.open_command(24, {"state": state, "resume_cmd": RESUME}) == "hk ask --case 24"


def test_a_tab_runs_its_command_in_the_users_interactive_shell(monkeypatch):
    """zellij starts a tab's command in the zellij server's environment: the user's shell rc file (`~/.bashrc` for bash)
    gives it what `hk` and `claude` need, as it does in a tab opened by hand. The command is the shell's own words: the
    words "In a terminal:" shows."""
    monkeypatch.setenv("SHELL", "/made/up/zsh")
    assert tui.tab_argv(24, "hk ask --case 24") == [
        "zellij", "action", "new-tab", "--name", "case 24", "--", "/made/up/zsh", "-ic", "hk ask --case 24"]
    assert tui.tab_argv(23, RESUME)[-3:] == ["/made/up/zsh", "-ic", RESUME]
    monkeypatch.setenv("SHELL", "")    # no shell named: sh
    assert tui.tab_argv(24, "hk ask --case 24")[-3:-1] == ["/bin/sh", "-ic"]
    monkeypatch.delenv("SHELL")
    assert tui.tab_argv(24, "hk ask --case 24")[-3:-1] == ["/bin/sh", "-ic"]


@pytest.mark.parametrize("state", ["idle", ""])
def test_the_conversation_tap_opens_the_conversation_itself_between_turns(state):
    assert tui.open_command(23, {"state": state, "resume_cmd": RESUME}) == RESUME
    assert tui.open_command(23, {"state": state, "resume_cmd": ""}) is None
    assert tui.open_command(23, None) is None
    for resume, labels in ((RESUME, ["Resolve", "Dismiss", tui.OPEN_TAP]), ("", ["Resolve", "Dismiss"])):
        view = tui.CaseView(23)
        view.c = case_detail(23, agent={"state": state, "resume_cmd": resume})
        view.frame(_app(), 100, 30)
        assert [t.label for t in view.taps] == labels    # no conversation yet: no tap


def test_a_resume_offer_is_said_in_the_servers_words_and_its_buttons_name():
    offer = {"id": 5, "words": "From now on, on hub: when the Host card finds `smbd failed`, restart smbd, at most once a "
             "day.", "button": "Resume auto-fix", "resume": True}
    assert tui.offer_lines(offer) == [offer["words"], "Resume auto-fix: on the page, or hk safe approve 5"]
    new = {"id": 6, "words": "From now on\x1b[2J", "button": "Do this automatically next time", "resume": False}
    assert tui.offer_lines(new) == ["From now on�[2J",
                                    "Do this automatically next time: on the page, or hk safe approve 6"]


def test_keys():
    assert tui.parse_keys("\x1b[A\x1b[Bjk\r\x1b") == ["up", "down", "j", "k", "enter", "esc"]
    assert tui.parse_keys("\x1bOA\x1b[5~\x1b[6~\x7f\x15\t\x1b[Z") == ["up", "pgup", "pgdn", "backspace", "ctrl-u", "tab",
                                                                      "backtab"]
    assert tui.parse_keys("\x1bq") == ["esc", "q"]    # Esc then q: never a sequence
    assert tui.parse_keys("\x1b[I\x1b[<0;3;4M\x01é") == ["é"]    # a focus or mouse report, a control: nothing
    assert tui.parse_keys("a\tb\r\nc") == ["a", "tab", "b", "enter", "enter", "c"]    # the named keys stay named
    assert tui._PARTIAL.search("\x1b") and tui._PARTIAL.search("x\x1b[1") and not tui._PARTIAL.search("\x1b[A")


def test_a_paste_with_no_marks_keeps_its_spaces_as_keys_into_a_field():
    """zellij's web client on a touch device sends a paste one character at a time: whatever whitespace a web page
    carries (a no-break space, U+2028, a vertical tab, a form feed, an ideographic space) is a space, as in a marked
    paste (paste_text), and any other control character is nothing. A space sends nothing in any view
    (test_only_enter_sends)."""
    text = "disk\u00a0full a\u2028b\x0bc\x0cd\u3000e\x00f\x07g"
    assert tui.parse_keys(text) == list("disk full a b c d efg")
    assert tui.paste_text(text) == "disk full a b c d efg"    # the one rule for both paths
    view = tui.FormView(CHANGES, ["hub"])    # the unit field
    _drive(_Client(), [tui.ToolsView(), view], [[k] for k in tui.parse_keys(text)])
    assert view.values == ["disk full a b c d efg"]


def _marked(lines):
    return [t for t in lines if t.startswith("> [")]


def test_only_the_digits_one_to_nine_mark_a_tap():
    st = status()
    view = tui.FindingView(st["findings"][0])    # [1] Restart smbd, [2] Look into it
    app = _app(st)
    view.frame(app, 100, 30)
    for k in ("²", "③", "０", "٠", "0", "x", "up", "10", "3", "9"):    # superscript, circled, full-width, Arabic-Indic
        view.key(app, k)
        assert view.mark is None, k
    view.key(app, "2")
    assert view.mark == ("look", "Look into it", 11) and _marked(texts(view.frame(app, 100, 30))) == [
        "> [2] Look into it"]
    view.key(app, "0")    # marks nothing: the mark stays where it was
    assert view.mark == ("look", "Look into it", 11)


def test_the_mark_stays_on_its_tap_across_a_refresh_and_goes_when_the_tap_changes():
    st = status()
    fail = st["findings"][0]
    fail["actions"].append({"label": "Reset smbd", "tool": "unit-reset", "host": "hub", "args": {"unit": "smbd"}})
    view = tui.FindingView(fail)
    app = _app(st)
    view.frame(app, 100, 30)
    view.key(app, "2")
    assert _marked(texts(view.frame(app, 100, 30))) == ["> [2] Reset smbd"]
    st2 = status()    # a refresh that puts the other button first: the mark goes with its tap, to its new number
    st2["findings"][0]["actions"].insert(0, dict(fail["actions"][1]))
    app.status = st2
    assert _marked(texts(view.frame(app, 100, 30))) == ["> [1] Reset smbd"]
    st3 = status()    # its arguments changed: another tap, and the mark lets go
    st3["findings"][0]["actions"].insert(0, dict(fail["actions"][1], args={"unit": "nmbd"}))
    app.status = st3
    assert _marked(texts(view.frame(app, 100, 30))) == [] and view.mark is None
    view.key(app, "1")
    app.status = status()    # the tap goes
    assert _marked(texts(view.frame(app, 100, 30))) == [] and view.mark is None
    view.key(app, "enter")    # nothing marked: nothing is sent (act would raise here: it has no app to post with)
    note = status()["findings"][3]    # a fold's Dismiss that gains a case keeps its label, and is another tap
    note.update(cases=[22, 27], case=22, dismiss=True)
    view = tui.FindingView(note)
    st4 = status()
    st4["findings"][3] = note
    app.status = st4
    view.frame(app, 100, 30)
    view.key(app, "1")
    assert view.mark == ("dismiss-note", "Dismiss", [22, 27])
    note["cases"] = [22, 27, 28]
    view.frame(app, 100, 30)
    assert view.mark is None


def test_tab_marks_the_next_tap_and_reaches_a_tenth():
    prompts = [dict(PROMPT, id=40 + i, cut=True) for i in range(9)]    # nine Deny taps, then Resolve and Dismiss
    view = tui.CaseView(24)
    view.c = case_detail(24, agent={"state": "", "prompts": prompts})
    app = _app()
    view.frame(app, 100, 60)
    labels = [t.label for t in view.taps]
    assert len(labels) == 11 and labels[9] == "Resolve"
    for _ in range(10):
        view.key(app, "tab")
    lines = texts(view.frame(app, 100, 60))
    assert view.mark[1] == "Resolve" and "> Resolve" in lines and _marked(lines) == []    # the tenth has no number
    view.key(app, "tab")
    view.key(app, "tab")    # past the last: the first again
    assert view.mark[1] == "Deny prompt 40"
    view.key(app, "backtab")
    assert view.mark[1] == "Dismiss"
    view.mark = None
    view.key(app, "backtab")    # from no mark, Shift-Tab marks the last
    assert view.mark[1] == "Dismiss"


def test_taps_ten_and_up_are_drawn_with_no_number_since_no_key_types_one():
    """A case with two command prompts, five verbs and a conversation has ten taps: `[10]` would be read as 1 then 0,
    and 1 marks Allow prompt 31. Only the first nine are numbered; Tab reaches a later one."""
    prompts = [PROMPT, dict(PROMPT, id=32)]
    view = tui.CaseView(24)
    view.c = case_detail(24, taps=["resolve", "noise", "should-push", "expected", "dismiss"],
                         agent={"state": "idle", "session": "s", "resume_cmd": RESUME, "prompts": prompts})
    app = _app()
    lines = texts(view.frame(app, 100, 60))
    taps = [t for t in lines if re.match(r"[ >] (\[\d+\] )?(Allow|Deny|Resolve|Noise|Should|Expected|Dismiss|Open the)", t)]
    assert len(view.taps) == 10 and taps == [
        "  [1] Allow prompt 31", "  [2] Deny prompt 31", "  [3] Allow prompt 32", "  [4] Deny prompt 32",
        "  [5] Resolve", "  [6] Noise", "  [7] Should have pushed", "  [8] Expected", "  [9] Dismiss",
        "  Open the conversation"]
    assert not any("[10]" in t for t in lines)
    for k in ("1", "0"):    # typing what the old picture said: 1 marks Allow, and the 0 marks nothing more
        view.key(app, k)
    assert view.mark == ("allow", "Allow prompt 31", 31)
    for _ in range(9):
        view.key(app, "tab")
    assert view.mark[1] == "Open the conversation" and "> Open the conversation" in texts(view.frame(app, 100, 60))


def test_a_marked_tap_is_scrolled_into_view_on_a_short_pane():
    st = status()
    view = tui.FindingView(st["findings"][3])    # the capture: [1] Dismiss, [2] Open case 22
    view.f["text"] = "a long text " * 40
    app = _app(st)
    for height in range(4, 12):
        view.mark, view.top, view.follow = None, 0, True
        view.frame(app, 20, height)
        view.key(app, "2")
        lines = texts(view.frame(app, 20, height))
        assert len(lines) == height and any(t.startswith("> [2] Open case") for t in lines), height


def test_a_forms_active_field_is_scrolled_into_view():
    tool = {"name": "many", "description": "what it does\nin two lines",
            "params": {"p%d" % i: {"type": "text", "description": "number %d" % i} for i in range(12)}}
    view = tui.FormView(tool, ["hub"])
    for height in (6, 8, 10, 30):
        for i in list(range(len(view.fields))) + list(range(len(view.fields) - 1, -1, -1)):
            view.i = i
            lines = texts(view.frame(_app(), 40, height))
            assert len(lines) == height and "> p%d: _" % i in lines, (height, i)
    view.i, view.values[8] = 8, "zz"
    assert "> p8: zz_" in texts(view.frame(_app(), 40, 10))
    view.i = 0
    assert texts(view.frame(_app(), 40, 30))[1:3] == ["what it does", "in two lines"]    # the description, in the form


def test_a_form_with_no_fields_scrolls_its_description_with_the_arrows():
    view = tui.FormView(NO_FIELDS, ["hub"])
    app = _app()
    first = texts(view.frame(app, 80, 10))
    assert first[:2] == ["Run Plain on hub", "line 1"] and first[-2] == "… 55 more lines"    # the pane shows 7 of 62
    assert first[-1] == NO_FIELDS_KEYS and not view.typing    # no typed line: its keys row names the scroll keys
    view.key(app, "down")
    assert texts(view.frame(app, 80, 10))[1] == "line 2"
    view.key(app, "down")
    view.key(app, "up")
    assert texts(view.frame(app, 80, 10))[1] == "line 2"
    view.key(app, "pgdn")    # the page keys did already
    assert texts(view.frame(app, 80, 10))[1] == "line 9"
    for k in ("x", "tab", "backspace"):    # nothing here takes text, and these are no scroll keys
        view.key(app, k)
    assert texts(view.frame(app, 80, 10))[1] == "line 9"
    view.key(app, "j")    # as in any view that is not typed into, j and k scroll a line, g and G go to the ends
    assert texts(view.frame(app, 80, 10))[1] == "line 10"
    view.key(app, "k")
    assert texts(view.frame(app, 80, 10))[1] == "line 9"
    view.key(app, "G")
    assert texts(view.frame(app, 80, 10))[-2:] == ["No parameters.", NO_FIELDS_KEYS]
    view.key(app, "g")
    assert texts(view.frame(app, 80, 10))[1] == "line 1"


def test_q_quits_from_a_form_with_no_fields_and_is_a_letter_in_one_with_fields():
    """`q` outside a typed line quits (App.loop asks the view's `typing`); a form with no fields has no typed line."""
    app = _drive(_Client(), [tui.ToolsView(), tui.FormView(NO_FIELDS, ["hub"])], [["q"]])
    assert app.stack == []
    view = tui.FormView(JOURNAL, ["hub"])    # one field: a typed line
    app = _drive(_Client(), [tui.ToolsView(), view], [["q"]])
    assert len(app.stack) == 3 and view.values == ["1hq"] and view.typing


def test_hard_wrap_loses_and_folds_nothing():
    text = "a  b" + "x" * 30 + "  |  " + "日本" * 5
    pieces = tui.hard_wrap([(text, "dim")], 7)
    assert "".join(p for p, _ in pieces) == text and all(term.vwidth(p) <= 7 for p, _ in pieces)
    assert {s for _, s in pieces} == {"dim"} and tui.hard_wrap([("", None)], 5) == [("", None)]


def test_a_long_note_covers_the_window_for_one_key_and_the_keys_row_stays():
    words = "x" * 2400    # a finding's text, whole, in a check's words: 30 rows at 80 columns
    view = tui.CaseView(23)
    view.c, view.note = case_detail(23), words
    shown = texts(view.frame(_app(), 80, 24))
    assert len(shown) == 24 and shown[-1] == tui.CASE_KEYS and shown[0].startswith("case 23 · hub")
    assert shown[1:22] == ["x" * 80] * 21 and shown[22] == "… 9 more lines"    # 30 rows in a window of 22
    view.note = "one line"
    shown = texts(view.frame(_app(), 80, 24))
    assert shown[-2:] == ["one line", tui.CASE_KEYS] and "  [1] Resolve" in shown
    assert tui.note_rows("", 80, 5) == [] and tui.note_rows("a\nb", 80, 0) == []


class _RunApp:
    """What a RunView asks of the app, with no job behind it."""
    color, history, blip = False, None, ""

    def __init__(self):
        self.screen = type("Screen", (), {"size": lambda self: (80, 24)})()

    def job(self, view, work):
        pass

    def refresh_soon(self):
        pass


def test_a_long_end_to_a_run_is_the_bodys_last_rows_and_scrolls_the_keys_stay():
    app = _RunApp()
    view = tui.RunView(app, "unit-restart on hub", {})
    view.lines = [("out %d" % i, None) for i in range(30)]
    keys = "↑↓ scroll · Esc back · q quit"
    view.done = {"exit": 1, "reason": "exit 1: " + "boom " * 360, "offer": {"id": 5, "words": "From now on", "button": "Go"}}
    shown = texts(view.frame(app, 80, 24))
    assert shown[0] == "unit-restart on hub · failed"
    assert len(shown) == 24 and shown[-3:] == ["From now on", "Go: on the page, or hk safe approve 5", keys]
    assert "boom" in shown[-4]
    seen = set(shown)
    for _ in range(40):    # PgUp to the top: the output is there, then back down to the offer
        view.key(app, "pgup")
        seen |= set(texts(view.frame(app, 80, 24)))
    assert "out 0" in seen and any(t.startswith("Failed: exit 1: boom") for t in seen)
    view.key(app, "end")
    assert texts(view.frame(app, 80, 24))[-2:] == ["Go: on the page, or hk safe approve 5", keys]
    view.done = {"exit": 0}
    shown = texts(view.frame(app, 80, 24))
    assert shown[-3:] == ["out 29", "Done.", keys] and shown[0] == "unit-restart on hub · done"


def test_a_run_that_ends_while_scrolled_up_says_so_in_its_head_row():
    app = _RunApp()
    view = tui.RunView(app, "journal on hub", {})
    view.lines = [("out %d" % i, None) for i in range(100)]
    assert texts(view.frame(app, 80, 24))[0] == "journal on hub · running"
    for _ in range(3):
        view.key(app, "pgup")
    view.frame(app, 80, 24)
    view.feed(app, ("out", "more\n"))
    view.feed(app, ("done", {"exit": 1, "reason": "exit 1: gone"}))
    shown = texts(view.frame(app, 80, 24))
    assert shown[0] == "journal on hub · failed" and "Failed: exit 1: gone" not in shown    # scrolled up, it stays
    view.key(app, "end")
    assert "Failed: exit 1: gone" in texts(view.frame(app, 80, 24))
    long = tui.RunView(app, "a title much too long for its row " * 5, {})
    assert texts(long.frame(app, 40, 10))[0].endswith("… · running")    # the state is never cut


def test_a_sixty_line_confirm_opens_at_its_top_and_typing_scrolls_to_its_line():
    """Opened at its end, a long command showed its last lines alone, with nothing saying that its start stood above."""
    view = tui.confirm("\n".join("line %d" % i for i in range(1, 61)), lambda app: None)
    app = _app()
    first = texts(view.frame(app, 80, 24))
    assert first[:2] == ["line 1", "line 2"] and "> _" not in first and "line 60" not in first
    assert re.fullmatch(r"… \d+ more lines", first[-2]) and first[-1] == tui.CONFIRM_KEYS
    view.key(app, "y")    # typing takes the window to the line
    typed = texts(view.frame(app, 80, 24))
    assert typed[-2] == "> y_" and "line 60" in typed
    for _ in range(80):
        view.key(app, "up")
    assert "line 2" in texts(view.frame(app, 80, 24))
    short = texts(tui.confirm("Restart smbd on hub?", lambda app: None).frame(app, 80, 24))
    assert "> _" in short and not any("more lines" in t for t in short)    # a short question looks as it did


def test_the_dashboard_view_is_what_hk_dashboard_draws_and_scrolls():
    """Whole, as `hk dashboard` prints it: fitted to the window it cut its boxes and said "run without -n", where there is
    no -n, and no key showed the rest."""
    st = status()
    st["cards"][0]["sections"][0]["markdown"] = "\n".join("- reading %d" % i for i in range(60))
    drawn = term.render_dashboard(st, 120, False).rstrip("\n").split("\n")
    assert len(drawn) > 60
    view, app = tui.DashView(), _app(st)
    lines = texts(view.frame(app, 120, 30))
    assert lines == drawn[:28] + ["… %d more lines" % (len(drawn) - 28), "↑↓ scroll · Esc back · q quit"]
    seen = set(lines)
    for _ in range(len(drawn) // 28 + 1):
        view.key(app, "pgdn")
        seen |= set(texts(view.frame(app, 120, 30)))
    assert set(drawn) <= seen and texts(view.frame(app, 120, 30))[-2] == drawn[-1]
    top = view.top
    app.status = json.loads(json.dumps(st))    # a refresh keeps the place
    view.frame(app, 120, 30)
    view.key(app, "k")
    assert view.top == top - 1 and "run without -n" not in "".join(seen)
    view.key(app, "home")
    assert texts(view.frame(app, 120, 30)) == lines


# -- the loop, driven with scripted keys ---------------------------------------------------------------

class _Client:
    """housekeepd's API for an App driven with no terminal: reads answered from fixtures, every POST and run kept."""

    def __init__(self, st=None, cases=None, tools=()):
        self.st = st or status()
        self.cases = {cid: case_detail(cid) for cid in (21, 22, 23, 24, 25, 26)}
        self.cases.update(cases or {})
        self.tools, self.posts, self.reads, self.lock = list(tools), [], [], threading.Lock()

    def get_json(self, path, timeout=None):
        self.reads.append(path)
        if path == "/api/status":
            return self.st
        if path == "/api/tools":
            return self.tools
        if path.startswith("/api/history"):
            return {"points": []}
        return answer(self.cases[int(re.fullmatch(r"/api/cases/(\d+)(\?after=\d+)?", path).group(1))], path)

    def post_json(self, path, body, timeout=None):
        with self.lock:
            self.posts.append((path, body))
        if path.startswith("/api/findings/"):    # a note's Dismiss answers with the note it set aside
            return {"ok": True, "case": 23, "host": "hub", "text": "reboot pending"}
        return {"ok": True, "case": 23}

    def stream_run(self, request):
        with self.lock:
            self.posts.append(("/api/run", request))
        yield {"done": {"exit": 0}}


class _Keys:
    """The reads of keys, scripted: each batch is what one read returns; then the terminal closes."""

    def __init__(self, batches):
        self.batches = list(batches)

    def read(self, timeout):
        if not self.batches:
            raise EOFError
        return self.batches.pop(0)


def _drive(client, views, batches, size=(100, 30)):
    """App.loop with `views` pushed over the list and `batches` as the reads of keys, until they run out; then its jobs
    are waited for, so whatever they would post has been posted. The app, with `frames` as drawn."""
    frames = []
    screen = type("Screen", (), {"size": lambda self: size, "show": lambda self, lines: frames.append(lines)})()
    app = App(client, screen, client.st)
    app.stack += views
    app.refresh_soon()    # the top view reads what it follows before its first frame, as a pushed one does
    app.frames = frames
    try:
        app.loop(_Keys(batches))
    finally:
        for th in threading.enumerate():
            if th.name == "hk-tui-job":
                th.join(30)
        os.close(app.wake_r)
        os.close(app.wake_w)
    while not app.events.empty():    # what the jobs answered after the last read, as the loop would hand it on
        view, event = app.events.get_nowait()
        if view in app.stack:
            view.feed(app, event)
    return app


def _acting():
    """Every view that can act, over the list as the keys reach it: a finding, a case with a waiting prompt (and its
    conversation), a confirm, a reason line, the tools list and a form of a tool that changes something."""
    st = status()
    f = st["findings"][0]
    waiting = case_detail(24, agent={"state": "waiting", "prompts": [PROMPT], "resume_cmd": RESUME})
    tools = [JOURNAL, CHANGES]

    def finding():
        return [tui.FindingView(f)]

    def case():
        return [tui.CaseView(24)]

    def confirm():
        req = tui.button_request(f["actions"][0], f)
        return [tui.FindingView(f), tui.confirm("Restart smbd on hub?",
                                                lambda app: app.push(tui.RunView(app, "Restart smbd", req)))]

    def reason():
        cv = tui.CaseView(24)
        return [cv, tui.AskView("Deny prompt 31: a reason", lambda app, text: cv.answer(app, 31, {"allow": False}, "x"))]

    def tools_list():
        return [tui.ToolsView()]

    def form():
        return [tui.ToolsView(), tui.FormView(CHANGES, ["hub"])]
    return {"finding": finding, "case": case, "confirm": confirm, "reason": reason, "tools": tools_list,
            "form": form}, (st, {24: waiting}, tools)


PASTED_AS_KEYS = ["see 2 lines below", "rm -rf /tmp/a", "error 1 of 3", "1y", "pa", "yes", "disk\u00a0full 1\u2028y"]
ONE_KEYS = [chr(c) for c in range(0x20, 0x7f)] + ["tab", "backtab", "up", "down", "left", "right", "pgup", "pgdn",
                                                  "home", "end", "esc"]


@pytest.mark.parametrize("name", ["finding", "case", "confirm", "reason", "tools", "form"])
def test_only_enter_sends(monkeypatch, name):
    """Every printable key, Tab, the arrows and Esc, one at a time, and texts a paste with no marks (a touch device)
    holds, read together and one key a read: nothing is posted and no zellij runs, in any view that can act. Also
    after a tap is marked (six Tabs): the texts, and then each key that is no character (Esc, the arrows, PgDn...)."""
    ran = []
    monkeypatch.setattr(tui.subprocess, "run", lambda *a, **kw: ran.append(a))
    monkeypatch.setenv("ZELLIJ", "0")
    views, (st, cases, tools) = _acting()
    runs = [[[k]] for k in ONE_KEYS]
    runs += [[tui.parse_keys(text)] for text in PASTED_AS_KEYS] + [[[k] for k in text] for text in PASTED_AS_KEYS]
    runs.append([["tab"]] * 6 + [[k] for k in "".join(PASTED_AS_KEYS)])    # with a tap marked first
    runs += [[["tab"]] * 6 + [[k]] for k in ONE_KEYS if len(k) > 1]    # and Esc, the arrows, PgDn... after a mark
    for batches in runs:
        client = _Client(st, cases, tools)
        app = _drive(client, views[name](), batches)
        assert client.posts == [] and ran == [], (name, batches)
        assert len(app.frames) >= 1
    client = _Client(st, cases, tools)    # and Enter does send, where something is marked or typed
    sent = {"finding": [["2"], ["enter"]], "case": [["1"], ["enter"], ["y"], ["enter"]], "confirm": [["y"], ["enter"]],
            "reason": [["enter"]], "tools": [["enter"], ["enter"]], "form": [["enter"], ["y"], ["enter"]]}[name]
    _drive(client, views[name](), sent)
    assert client.posts, name


def test_enter_with_nothing_marked_sends_nothing_and_a_tap_is_sent_once():
    client = _Client()
    note = client.st["findings"][3]    # the capture: [1] Dismiss, [2] Open case 22
    app = _drive(client, [tui.FindingView(note)], [["enter"], ["enter"], ["1"], ["enter"]])
    assert client.posts == [("/api/cases/22/dismiss", {})]
    assert app.stack[-1].mark is None and "case 22: dismissed" in texts(app.stack[-1].frame(app, 100, 30))
    for batches in ([["1"], ["enter"], ["enter"], ["enter"]], [["1", "enter", "enter"]]):    # the second read: still once
        client = _Client()
        _drive(client, [tui.FindingView(note)], batches)
        assert client.posts == [("/api/cases/22/dismiss", {})], batches


def test_enter_while_an_answer_is_on_its_way_sends_nothing():
    client = _Client()
    view = tui.CaseView(23)
    view.busy = "…"    # Resolve was sent and its answer has not come: a second tap would cross it
    app = _drive(client, [view], [["1"], ["enter"], ["2"], ["enter"]])
    assert client.posts == [] and view.mark == ("dismiss", "Dismiss", "dismiss")
    assert "…" in texts(view.frame(app, 100, 30))


def test_a_tenth_tap_is_sent_with_tab_and_enter():
    prompts = [dict(PROMPT, id=40 + i, cut=True) for i in range(9)]
    client = _Client(cases={24: case_detail(24, agent={"state": "", "prompts": prompts})})
    _drive(client, [tui.CaseView(24)], [["tab"]] * 10 + [["enter"]])
    assert client.posts == [("/api/cases/24/resolve", {})]


def test_enter_sends_only_a_tap_that_is_drawn_marked_in_the_window():
    """Mark Allow under a long command's text, scroll until it is gone, Enter: the window goes back to the tap and
    nothing is sent; the next Enter sends it, with its tap and its command in view."""
    def read():
        return _Client(cases={24: case_detail(24, evidence="evidence line\n" * 60,
                                              agent={"state": "waiting", "prompts": [PROMPT]})})
    size, scroll = (100, 12), [["1"]] + [["pgdn"]] * 3

    def shown(app):
        return [plain(t) for t in app.frames[-1]]
    client = read()
    app = _drive(client, [tui.CaseView(24)], scroll, size)
    assert client.posts == [] and not any("Allow prompt 31" in t for t in shown(app))    # marked, and out of the window
    assert app.stack[-1].mark == ("allow", "Allow prompt 31", 31)
    client = read()
    app = _drive(client, [tui.CaseView(24)], scroll + [["enter"]], size)
    assert client.posts == [] and "> [1] Allow prompt 31" in shown(app)    # back in the window, and not sent
    assert app.stack[-1].mark is not None
    client = read()
    app = _drive(client, [tui.CaseView(24)], scroll + [["enter"], ["enter"]], size)
    assert client.posts == [] and shown(app)[0] == "Allow prompt 31?"    # and an Allow asks first
    client = read()
    _drive(client, [tui.CaseView(24)], scroll + [["enter"], ["enter"]] + YES, size)
    assert client.posts == [("/api/prompts/31", {"allow": True})]
    client = read()    # the scroll and the Enter in one read: no frame between them, and still nothing is sent
    app = _drive(client, [tui.CaseView(24)], [["1"], ["pgdn", "pgdn", "pgdn", "enter"]], size)
    assert client.posts == [] and shown(app)[0] != "Allow prompt 31?"    # and no question either


def _long_command():
    """A case waiting on a command prompt whose command is 40 lines long, with 60 lines of evidence below its taps."""
    command = "\n".join("cmd line %d" % i for i in range(40))
    return _Client(cases={24: case_detail(24, evidence="evidence line\n" * 60,
                                          agent={"state": "waiting", "prompts": [dict(PROMPT, shown=command)]})})


def _drawn(app):
    return [plain(t) for t in app.frames[-1]]


ALLOW = ("/api/prompts/31", {"allow": True})
YES = [["y"], ["enter"]]    # the answer to a confirm
MARKED_ALLOW = "> [1] Allow prompt 31"


def _sent(reads, size):
    """What the posts are after `reads` on the long-command case in a pane of `size`, and the last frame."""
    client = _long_command()
    app = _drive(client, [tui.CaseView(24)], reads, size)
    return client.posts, _drawn(app)


def test_enter_sends_nothing_when_the_window_shows_no_row_of_the_tap():
    """`layout` sets `follow` both ways, from the last frame: a window of one row shows only fit's "… N more lines"
    marker, and a note can take all but one row of a larger one. Enter then brings the tap into view and sends nothing,
    and the Enter after it sends (a tap drawn marked)."""
    for reads in ([["1"], ["enter"]], [["1"], ["enter"], ["enter"]]):    # three rows: head, one window row, keys
        posts, frame = _sent(reads, (100, 3))
        assert posts == [] and not any("Allow prompt" in t for t in frame), reads    # never drawn, never sent
    posts, frame = _sent([["1"]], (100, 4))    # four rows: two window rows, the tap and the marker
    assert frame[1] == MARKED_ALLOW and posts == []
    assert _sent([["1"], ["enter"]] + YES, (100, 4))[0] == [ALLOW]    # drawn marked: Enter sends
    posts, frame = _sent([["1"], [tui.Paste("x")]], (100, 4))    # a note of one row leaves the marker alone
    assert tui.PASTE_DROPPED in frame and not any("Allow prompt" in t for t in frame) and posts == []
    posts, frame = _sent([["1"], [tui.Paste("x")], ["enter"]], (100, 4))    # Enter takes the note away and the tap back
    assert posts == [] and frame[1] == MARKED_ALLOW
    assert _sent([["1"], [tui.Paste("x")], ["enter"], ["enter"]] + YES, (100, 4))[0] == [ALLOW]


def test_enter_sends_a_tap_only_while_its_row_is_above_the_marker():
    """A 40-line command in a 12-row pane: marking Allow scrolls the window so that its row is the last one above
    "… N more lines"; one line up puts it under the marker (hidden), and Enter then sends nothing and brings it back;
    one line down keeps it drawn, and Enter sends it. A number and Enter read together send at once."""
    size = (100, 12)
    posts, frame = _sent([["1"]], size)
    assert frame[-3] == MARKED_ALLOW and re.fullmatch(r"… \d+ more lines", frame[-2]) and posts == []
    posts, frame = _sent([["1"], ["up"]], size)
    assert MARKED_ALLOW not in frame and re.fullmatch(r"… \d+ more lines", frame[-2])
    posts, frame = _sent([["1"], ["up"], ["enter"]], size)
    assert posts == [] and frame[-3] == MARKED_ALLOW    # sent nothing, and the tap is back in view
    assert _sent([["1"], ["up"], ["enter"], ["enter"]] + YES, size)[0] == [ALLOW]
    posts, frame = _sent([["1"], ["down"]], size)
    assert MARKED_ALLOW in frame and posts == []
    assert _sent([["1"], ["down"], ["enter"]] + YES, size)[0] == [ALLOW]
    assert _sent([["1", "enter"]] + YES, size)[0] == [ALLOW]    # typed together: deliberate, at once


def test_enter_sends_a_tap_the_window_was_scrolled_back_to_by_hand():
    """Scrolled away (PgDn), then back up a line a read until the tap is drawn marked: the next Enter sends it."""
    size, away = (100, 12), [["1"]] + [["pgdn"]] * 3
    n = next(n for n in range(1, 200) if MARKED_ALLOW in _sent(away + [["up"]] * n, size)[1])
    assert n > 1 and MARKED_ALLOW not in _sent(away, size)[1]    # the tap was out of the window, and several lines up
    assert _sent(away + [["up"]] * n + [["enter"]] + YES, size)[0] == [ALLOW]
    posts, frame = _sent(away + [["up"]] * (n - 1) + [["enter"]], size)    # a line short of it: not drawn, not sent
    assert posts == [] and frame[0] != "Allow prompt 31?"    # not asked either


def test_a_number_after_a_scroll_brings_its_tap_into_view_drawn_marked():
    size, away = (100, 12), [["1"]] + [["pgdn"]] * 3
    assert MARKED_ALLOW not in _sent(away, size)[1]    # scrolled away from the tap
    assert MARKED_ALLOW in _sent(away + [["1"]], size)[1]    # its number brings the row back, drawn marked
    assert "> [2] Deny prompt 31" in _sent(away + [["2"]], size)[1]    # another number brings its row too


def test_a_number_and_enter_typed_together_after_a_scroll_send_at_once():
    """The design's ruling: keys typed together are deliberate, so the pair sends though no frame drew the tap."""
    size, away = (100, 12), [["1"]] + [["pgdn"]] * 3
    assert _sent(away + [["1", "enter"]] + YES, size)[0] == [ALLOW]


def test_tab_after_a_scroll_brings_the_next_tap_into_view():
    size, away = (100, 12), [["1"]] + [["pgdn"]] * 3
    assert "> [2] Deny prompt 31" in _sent(away + [["tab"]], size)[1]    # Tab marks the next tap, drawn


def _expected():
    c = case_detail(23, taps=["resolve", "expected", "dismiss"], expected_words="Mark this as expected on hub?")
    return _Client(cases={23: c}), [tui.CaseView(23)], [["2"], ["enter"]], ("/api/cases/23/expected", {})


def _fix():
    client = _Client(tools=[{"name": "unit-restart", "description": "Restarts a unit."}])
    return client, [tui.FindingView(client.st["findings"][0])], [["1"], ["enter"]], (
        "/api/run", {"tool": "unit-restart", "args": {"unit": "smbd"}, "confirm": True, "host": "hub",
                     "for": {"tool": "host", "host": "hub", "key": "k2"}})


def _changes():
    client = _Client(tools=[CHANGES])
    return client, [tui.ToolsView(), tui.FormView(CHANGES, ["hub"])], [list("smbd"), ["enter"]], (
        "/api/run", {"tool": "unit-restart", "host": "hub", "args": {"unit": "smbd"}, "detail": True, "by_hand": True,
                     "confirm": True})


@pytest.mark.parametrize("make", [_fix, _expected, _changes], ids=["fix button", "expected", "a tool that changes"])
def test_a_confirm_goes_ahead_only_on_y_and_enter(make):
    for no in ([["enter"]], [["esc"]], [list("no"), ["enter"]], [list("yy"), ["enter"]], [list("yes please"), ["enter"]],
               [["y"]], [["y"], ["esc"]], [list("1y")]):
        client, views, opening, _ = make()
        app = _drive(client, views, opening + no)
        assert client.posts == [], no
        assert not isinstance(app.stack[-1], tui.RunView)
    for yes in ("y", "Y", "yes", " YES "):
        client, views, opening, want = make()
        _drive(client, views, opening + [list(yes), ["enter"]])
        assert client.posts == [want], yes


def test_the_conversation_tap_runs_zellij_only_on_enter(monkeypatch):
    ran = []
    monkeypatch.setattr(tui.subprocess, "run", lambda argv, **kw: ran.append(argv) or subprocess.CompletedProcess(
        argv, 0, "", ""))
    monkeypatch.setenv("ZELLIJ", "0")
    monkeypatch.setenv("SHELL", "/made/up/sh")
    client = _Client(cases={23: case_detail(23, agent={"state": "idle", "session": "s", "resume_cmd": RESUME})})
    app = _drive(client, [tui.CaseView(23)], [["3"], ["o"], ["p"]])
    assert ran == []
    app = _drive(client, [tui.CaseView(23)], [["3"], ["enter"]])
    assert ran == [["zellij", "action", "new-tab", "--name", "case 23", "--", "/made/up/sh", "-ic", RESUME]]
    assert "Opened in a new tab: " + RESUME in "".join(texts(app.stack[-1].frame(app, 200, 30)))
    assert client.posts == []
    monkeypatch.delenv("SHELL")    # no shell named: the tab runs /bin/sh
    _drive(client, [tui.CaseView(23)], [["3"], ["enter"]])
    assert ran[-1][5:8] == ["--", "/bin/sh", "-ic"] and ran[-1][-1] == RESUME


def test_an_open_case_is_read_whole_once_and_then_polled_for_what_is_new():
    """As `hk ask` polls (cli.case_news): a case read whole at every refresh held the keys for as long as the read took. A
    turn's lines, state and waiting prompt come with the poll, and so do the row's own fields that the server moves with
    them (`why` is Claude's last words, `agent_*` the turn's state), and the prompt is still shown whole. A rule case:
    a prompt waiting on a conversation case moves its `level` too, a field beside them."""
    lines = [{"id": i, "ts": NOW - 60 + i, "kind": "claude", "text": "line %d" % i} for i in (1, 2)]
    case = case_detail(21, lines=lines, evidence="what it rests on", agent_state="running", agent_why="line 2",
                       why="line 2", agent_last="", agent={"state": "running"})
    client = _Client(cases={21: case})
    app, view = _app(client=client), tui.CaseView(21)

    def refresh(times=1):
        client.reads.clear()
        for _ in range(times):
            view.refresh(app)
        return client.reads

    assert refresh(2) == ["/api/cases/21", "/api/cases/21?after=2"]
    case["lines"] += [{"id": 3, "ts": NOW, "kind": "claude", "text": "line 3"}]    # Claude says something
    case.update(agent_why="line 3", why="line 3")
    assert refresh() == ["/api/cases/21?after=2"] and view.c["why"] == view.c["agent_why"] == "line 3"
    long = "printf %s " + "x" * 900    # a tool call, then a prompt that waits
    case["lines"] += [{"id": 4, "ts": NOW, "kind": "claude-tool", "text": "Bash: ls", "detail": "a"}]
    case.update(agent_state="waiting")
    case["agent"].update(state="waiting", prompts=[dict(PROMPT, shown=long)])
    assert refresh(2) == ["/api/cases/21?after=3", "/api/cases/21", "/api/cases/21?after=4"]    # the prompt's whole, once
    assert view.c["agent_state"] == "waiting"
    drawn = "\n".join(texts(view.frame(app, 1200, 60)))
    assert "line 1" in drawn and drawn.count("Bash: ls") == 1 and long in drawn and "what it rests on" in drawn
    assert "Allow prompt 31" in drawn and "Claude Code: waiting" in drawn
    case.update(agent_state="idle", agent_last="ok")    # the turn ends
    case["agent"].update(state="idle", prompts=[], last="ok")
    assert refresh() == ["/api/cases/21?after=4"] and view.c["agent_last"] == "ok"
    drawn = "\n".join(texts(view.frame(app, 1200, 60)))
    assert "Claude Code: idle" in drawn and "Allow prompt" not in drawn and "what it rests on" in drawn


def test_an_open_case_is_read_whole_again_when_more_than_its_conversation_moved():
    """A poll leaves the evidence and a tool's review out: they move with the title (a group that grew) or the end."""
    client = _Client(cases={23: case_detail(23, evidence="two listeners")})
    app, view = _app(client=client), tui.CaseView(23)
    view.refresh(app)
    client.cases[23].update(title="disk sectors, 3 now", evidence="three listeners")
    client.reads.clear()
    view.refresh(app)
    assert client.reads == ["/api/cases/23?after=1", "/api/cases/23"]
    drawn = "\n".join(texts(view.frame(app, 100, 40)))
    assert "three listeners" in drawn and "disk sectors, 3 now" in drawn

    def down(path):
        raise cli.Fail(3, "housekeepd is not answering")
    client.get_json = down    # a read that fails leaves what was read on screen, and says why
    view.refresh(app)
    lines = texts(view.frame(app, 100, 40))
    assert "hk: housekeepd is not answering (trying again)" in lines and "  three listeners" in lines


def test_a_note_is_cleared_by_the_next_key():
    client = _Client()
    app = _drive(client, [], [[tui.Paste("x")]])
    assert app.stack[-1].note == tui.PASTE_DROPPED
    app = _drive(client, [], [[tui.Paste("x")], ["down"]])
    assert app.stack[-1].note == ""


# -- every frame, enumerated ------------------------------------------------------------------------------

def _frames():
    """Every view, with a short body and a long one: (name, a fresh view in its state, the status it draws, how many head
    rows it has, its head row at a width or None, its keys row, the start of the row it names or None)."""
    st = status()
    many = status()
    many["findings"] += [dict(many["findings"][3], key="event:%d" % i, id=100 + i, case=None, cases=[], dismiss=False,
                              text="note %d " % i + "word " * (i % 7)) for i in range(60)]
    many["tools_off_line"] = "Tools off: " + "x, " * 40
    long_f = dict(st["findings"][0], text="smbd.service failed " * 12)
    with_long = dict(st, findings=[long_f])
    long_case = case_detail(24, evidence="evidence line\n" * 50,
                            agent={"state": "waiting", "resume_cmd": RESUME, "prompts": [
                                dict(PROMPT, shown="\n".join("line %d" % i for i in range(40)))]})
    tools = [dict(JOURNAL, name="tool%d" % i, title="a tool " * (i % 5)) for i in range(50)]
    form_tool = dict(CHANGES, description="what it does " * 30,
                     params={"p%d" % i: {"type": "text", "description": "number %d " % i * 4} for i in range(12)})
    case_head = cli.case_text(case_detail(23)).split("\n")[0]
    long_head = cli.case_text(long_case).split("\n")[0]
    run_keys = "↑↓ scroll · Esc back%s · q quit"

    def lst(status_, at):
        view = tui.ListView()
        view.at = tui.rows_of(status_)[at].key
        return view

    def item(view, status_, c=None, mark=None):
        if c is not None:
            view.c = c
        view.frame(_app(status_), 100, 30)
        if mark:
            view.key(_app(status_), mark)
        return view

    def run(lines, done):
        view = tui.RunView(_RunApp(), "journal on hub " * 4, {})
        view.lines, view.done = [("out %d" % i, None) for i in range(lines)], done
        return view

    def run_head(state):
        return lambda w: term.clip("journal on hub " * 4, w - len(" · " + state)) + " · " + state

    def ask(words, text):
        view = tui.AskView(words, lambda app, t: None)
        view.text = text
        return view

    def long_confirm(typed=""):    # a question opens at its top: the view names its typed line once a key is typed
        view = tui.confirm("\n".join("line %d" % i for i in range(60)), lambda app: None)
        if typed:
            view.key(None, typed)
        return view

    def tools_view(ts, index):
        view = tui.ToolsView()
        view.tools, view.index = ts, index
        return view

    def form(tool, i):
        view = tui.FormView(tool, ["hub", "gpu1"])
        view.i = i
        return view

    def clipped(text):
        return lambda w: term.clip(text, w)

    verdict = clipped("2 things need you · 1 note")
    reason = "Deny prompt 31: a reason, if you like"
    form_keys = "↑↓ field · type to edit · Enter run · Esc back"
    tools_keys = "↑↓ move · Enter open its form · Esc back · q quit"    # its words, not the constant: this pins them
    return [
        ("list", lambda: lst(st, 0), st, 1, verdict, tui.LIST_KEYS, "> 1 "),
        ("list long", lambda: lst(many, 40), many, 2, verdict, tui.LIST_KEYS, "> 41 "),
        ("dashboard", tui.DashView, st, 0, None, "↑↓ scroll · Esc back · q quit", None),
        ("dashboard long", tui.DashView, many, 0, None, "↑↓ scroll · Esc back · q quit", None),
        ("finding", lambda: item(tui.FindingView(st["findings"][1]), st), st, 1, clipped("finding · gpu1 · updates"),
         tui.ITEM_KEYS, None),
        ("finding long", lambda: item(tui.FindingView(long_f), with_long, mark="2"), with_long, 1,
         clipped("finding · hub · host"), tui.ITEM_KEYS, "> [2] Look into it"),
        ("case", lambda: item(tui.CaseView(23), st, case_detail(23)), st, 1, clipped(case_head), tui.CASE_KEYS, None),
        ("case long", lambda: item(tui.CaseView(24), st, long_case, mark="5"), st, 1, clipped(long_head), tui.CASE_KEYS,
         "> [5] Open the"),
        ("reason", lambda: ask(reason, ""), st, 1, clipped(reason), tui.LINE_KEYS, "> _"),
        ("reason long", lambda: ask(reason + " and more" * 9, "pasted " * 450), st, 1, clipped(reason + " and more" * 9),
         tui.LINE_KEYS, "_"),
        ("confirm", lambda: tui.confirm("Restart smbd on hub?", lambda app: None), st, 1,
         clipped("Restart smbd on hub?"), tui.CONFIRM_KEYS, "> _"),
        ("confirm long", long_confirm, st, 1, clipped("line 0"), tui.CONFIRM_KEYS, None),
        ("confirm long, typed", lambda: long_confirm("y"), st, 1, clipped("line 0"), tui.CONFIRM_KEYS, "> y_"),
        ("run", lambda: run(2, {"exit": 0}), st, 1, run_head("done"), run_keys % "", "Done."),
        ("run long", lambda: run(200, None), st, 1, run_head("running"), run_keys % ", the run goes on", "out 199"),
        ("tools", lambda: tools_view([JOURNAL, CHANGES], 1), st, 1, clipped("Tools"), tools_keys, "> unit-restart"),
        ("tools long", lambda: tools_view(tools, 33), st, 1, clipped("Tools"), tools_keys, "> tool33 "),
        ("form", lambda: form(JOURNAL, 1), st, 1, clipped("Run Journal"), form_keys, "> since: 1h_"),
        ("form long", lambda: form(form_tool, 9), st, 1, clipped("Run Restart a unit"), form_keys, "> p8: _"),
        ("form with no fields", lambda: tui.FormView(NO_FIELDS, ["hub"]), st, 1, clipped("Run Plain on hub"),
         NO_FIELDS_KEYS, None)]


FRAMES = _frames()
NOTES = ["", "a short note", "x" * 2400]


@pytest.mark.parametrize("width", range(20, 121))
def test_every_frame_has_its_head_its_window_and_its_keys_row(monkeypatch, width):
    """Every view, a short body and a long one, every height from 3 to 40 rows and every note: exactly `height` rows, the
    head first and the keys row last, none wider than the width, a body cut below ending in its marker with the right
    count, and the row the view names in the window whenever the window has two rows and no note shows."""
    bodies, drawn = [], {}
    layout, render = tui.View.layout, term.render_dashboard

    def spy(self, app, head, body, *rest, **kw):    # how long the body was: the marker's count is checked against it
        bodies.append(len(body))
        return layout(self, app, head, body, *rest, **kw)

    def once(status_, width_, color, **kw):    # a pure function: a dashboard of the same rows is drawn once here
        key = (id(status_), width_, color, kw.get("rows"))
        if key not in drawn:
            drawn[key] = render(status_, width_, color, **kw)
        return drawn[key]
    monkeypatch.setattr(tui.View, "layout", spy)
    monkeypatch.setattr(term, "render_dashboard", once)
    for name, make, st, n_head, head, keys, named in FRAMES:
        view = make()
        app = _app(st)
        for height in range(3, 41):
            for note in NOTES:
                view.note = note
                lines = texts(view.frame(app, width, height))
                where = (name, width, height, len(note))
                assert len(lines) == height, where
                assert all(term.vwidth(t) <= width for t in lines), where
                assert lines[-1] == term.clip(keys, width), where
                shown_head = min(n_head, height - 2)
                if head:
                    assert lines[0] == head(width), where
                window = height - shown_head - 1
                room = window - len(tui.note_rows(note, width, window))
                below = bodies[-1] - view.top - room
                if room > 0 and below > 0:
                    assert lines[shown_head + room - 1] == "… %d more lines" % (below + 1), where
                if named and not note and window >= 2:
                    assert any(t.startswith(named) or named == "_" and t.endswith(named)
                               for t in lines[shown_head:shown_head + room]), (where, lines)
        view.note = ""


def test_a_pane_three_rows_tall_keeps_its_head_a_window_row_and_its_keys():
    st = status()
    st["tools_off_line"] = "Tools off: x"
    view = tui.ListView()
    lines = texts(view.frame(_app(st), 60, 3))
    assert lines[0] == "2 things need you · 1 note" and lines[2] == tui.LIST_KEYS    # the head's second row gave way
    assert re.fullmatch(r"… \d+ more lines", lines[1])    # the one window row is fit's marker: a cut is never silent
    view = tui.FindingView(st["findings"][0])
    lines = texts(view.frame(_app(st), 60, 3))
    assert lines[0] == "finding · hub · host" and lines[2] == term.clip(tui.ITEM_KEYS, 60)
    assert re.fullmatch(r"… \d+ more lines", lines[1])    # (a body left one row shows the marker alone)


# -- through a pty, against a fake API ---------------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"    # a run's stream ends when the connection does

    def log_message(self, *args):
        pass

    def address_string(self):
        return "local"

    def _send(self, code, value):
        data = json.dumps(value).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _allowed(self):
        if self.headers.get("Authorization") != "Bearer " + TOKEN:
            self._send(401, {"error": "token"})
            return False
        return True

    def do_GET(self):
        srv = self.server
        if not self._allowed():
            return
        path = self.path.split("?")[0]
        with srv.lock:
            srv.requests.append(("GET", self.path, None))
            answers = {"/api/status": srv.status, "/api/tools": srv.tools, "/api/history": {"points": []}}
            m = re.fullmatch(r"/api/cases/(\d+)", path)
            value = srv.cases.get(int(m.group(1))) if m else answers.get(path)
            value = answer(value, self.path) if m and value is not None else value
        time.sleep(srv.delays.get(path, 0))    # a slow read: the view is blocked in it, and keys pile up
        self._send(404, {"error": "not found"}) if value is None else self._send(200, value)

    def do_POST(self):
        srv = self.server
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if not self._allowed():
            return
        with srv.lock:
            srv.requests.append(("POST", self.path, body))
            answer = srv.answers.get(self.path)
        if answer is not None:
            return self._send(*answer)
        if self.path != "/api/run":
            return self._send(200, {"ok": True})
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        if srv.run_cut:
            self.send_header("Transfer-Encoding", "chunked")    # as the real server streams a run (web.py)
        self.end_headers()
        if srv.run_cut == "between":    # one whole chunk, then the connection ends: no result, no closing chunk
            line = (json.dumps({"out": "smbd is active\n"}) + "\n").encode()
            self.wfile.write(b"%x\r\n%s\r\n" % (len(line), line))
            return
        if srv.run_cut == "inside":    # a chunk that says 64 bytes (0x40), of which the first 17 are written
            self.wfile.write(b'40\r\n{"out": "smbd is ')
            return
        for line in srv.run_lines:
            self.wfile.write((json.dumps({"out": line}) + "\n").encode())
            self.wfile.flush()
        if srv.run_done is not None:    # None: the stream ends here, before its last line, the one with the result
            self.wfile.write((json.dumps({"done": srv.run_done}) + "\n").encode())


class FakeAPI(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """housekeepd's API as far as `hk tui` reads it: scripted answers, and every request kept (method, path, body)."""
    daemon_threads = True

    def __init__(self, path):
        super().__init__(path, _Handler)
        self.lock = threading.Lock()
        self.status, self.tools, self.requests, self.answers, self.delays = status(), [], [], {}, {}
        self.cases = {cid: case_detail(cid) for cid in (21, 22, 23, 24, 25, 26)}
        self.run_lines = ["## Restarted\n", "smbd is active\n"]
        self.run_done = {"exit": 0, "wall_s": 0.4, "run_id": 5}
        self.run_cut = ""    # "between": the connection ends between two chunks; "inside": in the middle of a chunk

    def posts(self, path=None):
        with self.lock:
            return [(p, b) for m, p, b in self.requests if m == "POST" and (path is None or p == path)]

    def gets(self, path):
        with self.lock:
            return sum(1 for m, p, _ in self.requests if m == "GET" and p.split("?")[0] == path)


@pytest.fixture
def api():
    base = Path(tempfile.mkdtemp(prefix="hkt-", dir="/tmp"))
    try:
        (base / "token").write_text(TOKEN + "\n")
        srv = FakeAPI(str(base / "web.sock"))
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        srv.sock, srv.token_file, srv.base = str(base / "web.sock"), str(base / "token"), base
        try:
            yield srv
        finally:
            srv.shutdown()
            srv.server_close()
    finally:
        shutil.rmtree(base, ignore_errors=True)


class Term:
    """`hk tui` on a pty of `cols` x `rows`: keys in, the frames out. The deadlines only stop a hung run: a loaded host
    can spend seconds on Python's start."""

    def __init__(self, api, env=None, cols=100, rows=30):
        self.master, self.slave = pty.openpty()
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        clean = {k: v for k, v in os.environ.items()
                 if not k.startswith(("HK_", "ZELLIJ", "COLUMNS", "LINES", "NO_COLOR", "TERM"))}
        # Its own process group, in the test's session: a group whose parent is outside the session is orphaned, and the
        # kernel drops a SIGTSTP sent to one (the Ctrl-Z test), as it does when pytest itself runs under `setsid`.
        self.p = subprocess.Popen([sys.executable, str(HK / "bin" / "hk"), "--socket", api.sock, "--token-file",
                                   api.token_file, "tui"], stdin=self.slave, stdout=self.slave, stderr=self.slave,
                                  env={**clean, **(env or {})}, close_fds=True, preexec_fn=os.setpgrp)
        self.out = b""

    def pump(self, seconds=0.05):
        end = time.monotonic() + seconds
        while True:
            r = select.select([self.master], [], [], max(0.0, end - time.monotonic()))[0]
            if r:
                try:
                    data = os.read(self.master, 65536)
                except OSError:
                    return
                if not data:
                    return
                self.out += data
            if time.monotonic() >= end:
                return

    def frame(self):
        """The screen as the last frame left it, without colour."""
        return plain(self.out.decode(errors="replace").rsplit("\x1b[H", 1)[-1])

    def until(self, want, timeout=60):
        """Reads until `want` (text, or a test of the frame) is on screen; the frame."""
        test = want if callable(want) else (lambda f: want in f)
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if test(self.frame()):
                return self.frame()
            assert self.p.poll() is None, "hk tui ended: %r" % self.out[-2000:]
            self.pump(0.1)
        raise AssertionError("not on screen in %d s: %r\n%s" % (timeout, want, self.frame()))

    def press(self, *keys):
        for k in keys:
            os.write(self.master, {"enter": b"\r", "esc": b"\x1b", "up": b"\x1b[A", "down": b"\x1b[B",
                                   "pgup": b"\x1b[5~", "pgdn": b"\x1b[6~", "home": b"\x1b[H", "end": b"\x1b[F",
                                   "tab": b"\t", "backtab": b"\x1b[Z", "backspace": b"\x7f"}.get(k, k.encode()))
            self.pump(0.15 if k == "esc" else 0.05)    # an Esc waits ESC_WAIT_S for an arrow key's bytes

    def tap(self, n):
        """Marks tap `n` and sends it."""
        self.press(str(n))
        self.until("> [%d]" % n)
        self.press("enter")

    def send(self, text):
        """`text` in one write, so the TUI reads it together: a paste with no marks, or keys typed faster than a frame."""
        os.write(self.master, text.encode())
        self.pump(0.1)

    def trickle(self, text):
        """`text` one character each 2 ms, as zellij's web client sends a paste on a touch device (no paste marks)."""
        for c in text:
            os.write(self.master, c.encode())
            self.pump(0.002)

    def paste(self, text, chunk=None, split_end=False):
        """`text` as a terminal sends a paste (bracketed paste): between its marks, in one write, or `chunk` bytes at a
        time with the TUI reading in between (`split_end`: the end mark cut in two reads)."""
        end = tui.PASTE_END
        data = (tui.PASTE_START + text + (end[:3] if split_end else end)).encode()
        for i in range(0, len(data), chunk or len(data)):
            os.write(self.master, data[i:i + (chunk or len(data))])
            self.pump(0.002)
        if split_end:
            os.write(self.master, end[3:].encode())
        self.pump(0.1)

    def wait_for_get(self, api, path, count=1, timeout=60):
        """Until the TUI has asked for `path` `count` times: it is blocked in the read when `delays` slows it."""
        end = time.monotonic() + timeout
        while api.gets(path) < count:
            assert time.monotonic() < end, "no GET %s" % path
            self.pump(0.02)

    def ended(self, timeout=30):
        end = time.monotonic() + timeout
        while self.p.poll() is None and time.monotonic() < end:
            self.pump(0.1)
        self.pump(0.2)
        return self.p.poll()

    def cooked(self):
        """The terminal is as it was: canonical and echoing."""
        lflag = termios.tcgetattr(self.slave)[3]
        return bool(lflag & termios.ICANON) and bool(lflag & termios.ECHO)

    def close(self):
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait(10)
        os.close(self.master)
        os.close(self.slave)


@pytest.fixture
def screen(api):
    made = []

    def start(**kw):
        made.append(Term(api, **kw))
        return made[-1]
    yield start
    for t in made:
        t.close()


def _restored(t):
    text = t.out.decode(errors="replace")
    return t.cooked() and text.rstrip().endswith(cli.WATCH_OFF + tui.ALT_OFF)


def _back_to(t, api, path, want):
    """Esc, then waits until the view below is on screen (`want`) and has made its read (`path`): the keys before it
    were handled by then, and a request they started has gone out. A barrier, not a pause."""
    before = api.gets(path)
    t.press("esc")
    t.until(want)
    t.wait_for_get(api, path, before + 1)


def test_a_fix_button_marked_then_sent_asks_once_and_posts_the_pages_run(api, screen):
    api.tools = [{"name": "unit-restart", "description": "Restarts a unit."}]
    t = screen()
    t.until("2 things need you")
    t.press("down", "enter")    # the second row: the fail finding
    t.until("  [1] Restart smbd")
    assert "  [2] Look into it" in t.frame()
    t.press("enter")    # nothing marked: nothing happens
    t.tap(1)
    t.until("Restart smbd on hub?")
    assert "Restarts a unit." in t.frame() and "> _" in t.frame()
    t.press("esc")    # Esc says no
    t.until(lambda f: "  [1] Restart smbd" in f and "> [1]" not in f)    # the mark went with the Enter that sent it
    t.tap(1)
    t.until("Restart smbd on hub?")
    t.press("enter")    # Enter alone says no
    t.until("  [1] Restart smbd")
    t.tap(1)
    t.until("Restart smbd on hub?")
    t.press("y")
    t.until("> y_")
    assert api.posts("/api/run") == []    # a y is not an answer until Enter
    t.press("enter")
    t.until("Done.")
    assert "smbd is active" in t.frame() and "Restarted" in t.frame() and "Restart smbd on hub · done" in t.frame()
    assert api.posts("/api/run") == [("/api/run", {"tool": "unit-restart", "args": {"unit": "smbd"}, "confirm": True,
                                                   "host": "hub", "for": {"tool": "host", "host": "hub", "key": "k2"}})]
    t.press("esc")
    t.until("[1] Restart smbd")
    t.press("esc")
    t.until(tui.LIST_KEYS)
    t.press("q")
    assert t.ended() == 0 and _restored(t)


def test_a_refused_run_shows_the_servers_words(api, screen):
    api.answers["/api/run"] = (409, {"error": "a fix for this problem is running"})
    t = screen()
    t.until("2 things need you")
    t.press("down", "enter")
    t.until("[1] Restart smbd")
    t.tap(1)
    t.until("Restart smbd on hub?")
    t.press("y", "enter")
    t.until("a fix for this problem is running")


def test_a_refresh_that_reorders_the_list_keeps_the_key_on_its_item(api, screen):
    t = screen()
    t.until("2 things need you")
    t.press("down")    # the fail finding, second
    t.until("> 2 ● fail: hub: smbd.service failed")
    st = status()
    other = {"id": 15, "tool": "host", "host": "gpu1", "key": "k9", "level": "fail", "text": "nfsd.service failed",
             "since": NOW - 5, "actions": [{"label": "Restart nfsd", "tool": "unit-restart", "host": "gpu1",
                                            "args": {"unit": "nfsd"}, "fix_label": "Restart nfsd"}],
             "case": None, "kind": "", "quiet": False, "look": True, "dismiss": False, "cases": [], "autofix": ""}
    st["findings"].insert(0, other)    # a new fail goes first: the old second row is now third
    with api.lock:
        api.status = st
    t.until(">  3 ● fail: hub: smbd.service failed")    # the refresh moved the cursor with its item
    assert "   2 ● fail: gpu1: nfsd.service failed" in t.frame()
    t.press("enter")
    t.until("[1] Restart smbd")
    t.tap(1)
    t.until("Restart smbd on hub?")
    t.press("y", "enter")
    t.until("Done.")
    assert [b["for"] for _, b in api.posts("/api/run")] == [{"tool": "host", "host": "hub", "key": "k2"}]


def test_case_taps_post_the_pages_bodies_and_say_the_answer(api, screen):
    api.cases[23] = case_detail(23, taps=["resolve", "expected", "dismiss"], expected_words="Mark this as expected on hub?")
    api.answers["/api/cases/23/resolve"] = (200, {"ok": True, "check": "still", "words": STILL})
    t = screen()
    t.until("2 things need you")
    t.press("down", "down", "down", "enter")    # case 23
    t.until("[1] Resolve")
    assert "[2] Expected" in t.frame() and "[3] Dismiss" in t.frame()
    t.tap(2)
    t.until("Mark this as expected on hub?")
    t.press("enter")    # no
    t.until("[1] Resolve")
    assert api.posts() == []
    t.tap(2)
    t.until("Mark this as expected on hub?")
    t.press("y", "enter")
    t.until("case 23: marked expected")    # hk's words
    t.tap(1)
    t.until("case 23: still there: " + STILL)
    assert api.posts() == [("/api/cases/23/expected", {}), ("/api/cases/23/resolve", {})]
    api.answers["/api/cases/23/dismiss"] = (400, {"error": "a look case closes when its finding clears"})
    t.tap(3)
    t.until("a look case closes when its finding clears")


def test_a_scouts_dismiss_takes_an_optional_reason(api, screen):
    api.cases[25] = case_detail(25, taps=["accept", "task", "dismiss"])
    t = screen()
    t.until("2 things need you")
    t.press(*["down"] * 8, "enter")    # case 25, the last row
    t.until("[3] Dismiss")
    t.tap(3)
    t.until("a reason, if you like")
    t.press(*"not now q")    # a q here is a letter
    t.press("enter")
    t.until("case 25: dismissed")
    assert api.posts() == [("/api/cases/25/dismiss", {"reason": "not now q"})]


def test_an_allow_and_an_accept_name_what_the_yes_is_for(api, screen):
    """"1, Enter" is typed for the screen that was read; a refresh that comes between can put another prompt under the 1, and
    a command nobody had read would run as root. The same with a suggestion's Accept."""
    api.cases[24] = case_detail(24, agent={"state": "waiting", "prompts": [PROMPT]})
    t = screen()
    t.until("2 things need you")
    t.press("enter")
    t.until("[1] Allow prompt 31")
    other = dict(PROMPT, id=32, shown="set -e\nrm -rf /tmp/x   y")
    with api.lock:    # 31 was answered on the phone, and Claude's next command waits
        api.cases[24] = case_detail(24, agent={"state": "waiting", "prompts": [other]})
    t.until("[1] Allow prompt 32")
    t.tap(1)
    t.until("Allow prompt 32?")
    assert all(line in t.frame() for line in ("Claude wants to run on hub:", "    set -e", "    rm -rf /tmp/x   y"))
    t.press("enter")    # no
    t.until("[1] Allow prompt 32")
    assert api.posts() == []
    t.tap(1)
    t.until("Allow prompt 32?")
    t.press("y", "enter")
    t.until("Allowed.")
    assert api.posts() == [("/api/prompts/32", {"allow": True})]


def test_an_accept_asks_once_naming_the_suggestion_and_the_other_taps_do_not(api, screen):
    api.cases[25] = case_detail(25, taps=["accept", "task", "dismiss"], title="Move the logs to the big disk")
    t = screen()
    t.until("2 things need you")
    t.press(*["down"] * 8, "enter")
    t.until("[1] Accept")
    t.tap(1)
    t.until("Accept case 25? Claude carries it out:")
    assert "    Move the logs to the big disk" in t.frame()
    t.press("esc")    # no
    t.until("[1] Accept")
    assert api.posts() == []
    t.tap(1)
    t.until("Accept case 25?")
    t.press("y", "enter")
    t.until("case 25: accepted")
    t.tap(2)    # Make it a task: at once
    t.until("case 25: kept as a task")
    assert api.posts() == [("/api/cases/25/accept", {}), ("/api/cases/25/task", {})]


def test_allow_and_deny_answer_a_waiting_prompt(api, screen):
    api.cases[24] = case_detail(24, agent={"state": "waiting", "prompts": [PROMPT]})
    t = screen()
    t.until("2 things need you")
    t.press("enter")    # the prompt's row opens its case
    t.until("[2] Deny prompt 31")
    assert "  [1] Allow prompt 31" in t.frame() and "nvidia-smi -q" in t.frame()
    t.tap(1)
    t.until("Allow prompt 31?")
    t.press("y", "enter")
    t.until("Allowed.")
    t.tap(2)
    t.until("a reason, if you like")
    t.press(*"use the log", "enter")
    t.until("Denied.")
    assert api.posts() == [("/api/prompts/31", {"allow": True}), ("/api/prompts/31", {"allow": False,
                                                                                       "message": "use the log"})]
    api.answers["/api/prompts/31"] = (410, {"error": "this prompt was already answered or is no longer waiting"})
    t.tap(1)
    t.until("Allow prompt 31?")
    t.press("y", "enter")
    t.until("this prompt was already answered or is no longer waiting")    # the server's words, not a shorter guess


def test_each_prompt_has_its_own_taps(api, screen):
    two = [PROMPT, dict(PROMPT, id=32, shown="rm -rf /tmp/x")]
    api.status["agent"]["prompts"] = [dict(p, cut=True) for p in two]
    api.cases[24] = case_detail(24, agent={"state": "waiting", "prompts": two})
    t = screen()
    t.until("2 things need you")
    t.press("down", "enter")    # the second prompt's row: its case, with both prompts and their taps
    t.until("[4] Deny prompt 32")
    assert "[3] Allow prompt 32" in t.frame() and "rm -rf /tmp/x" in t.frame()
    t.tap(3)
    t.until("Allow prompt 32?")
    t.press("y", "enter")
    t.until("Allowed.")
    assert api.posts() == [("/api/prompts/32", {"allow": True})]


def test_a_finding_cards_heading_is_wrapped_with_the_rest_and_keeps_the_host_and_age():
    st = status()
    for card in st["cards"]:
        card["title"] = "Disk usage and free space by filesystem"
    lines = tui.card_lines(st["findings"][0], st, 30)
    assert all(term.vwidth(t) <= 30 for t, _ in lines)
    text = "".join(t for t, _ in lines)
    assert "Disk usage and free space by filesystem · hub · 2m ago" in text    # the section's age: NOW - 120 s


RESTART_BUTTON = '```action\n{"label": "Restart x", "tool": "unit-restart", "args": {"unit": "x"}}\n```\n'


def test_a_findings_card_draws_no_button_and_every_line_of_a_log():
    """The view's taps are the finding's own buttons, and the page draws none in a card; its window scrolls, so a log is
    whole."""
    st = status()
    log = "```log hub, warnings\n%s\n```\n" % "\n".join("entry %d" % i for i in range(45))
    next(c for c in st["cards"] if c["id"] == "host@hub")["sections"][0]["markdown"] = RESTART_BUTTON + log
    lines = [t for t, _ in tui.card_lines(st["findings"][0], st, 80)]
    assert lines[1:] == ["hub, warnings"] + ["entry %d" % i for i in range(45)]    # under the card's heading


def test_a_card_that_cannot_be_drawn_is_a_line_in_its_findings_view(monkeypatch):
    def broken(*args, **kw):
        raise ValueError("odd text")
    monkeypatch.setattr(term, "stream_lines", broken)
    st = status()
    lines = texts(tui.FindingView(st["findings"][0]).frame(_app(st), 100, 30))
    assert "This card could not be drawn: odd text" in lines and "  [1] Restart smbd" in lines


def test_a_buttons_line_in_a_runs_output_names_the_host_of_the_run():
    app = _RunApp()
    view = tui.RunView(app, "pack on vps", {"tool": "pack", "host": "vps"})
    view.feed(app, ("out", RESTART_BUTTON))
    view.feed(app, ("done", {"exit": 0}))
    assert "[Restart x] hk run unit-restart --host vps unit=x" in "\n".join(t for t, _ in view.lines)


@pytest.mark.parametrize("kw,says", [(dict(differs=True, allow_why="what would run differs from what you read"),
                                      "what would run differs"), (dict(cut=True), "cut: hk ask --case 24 shows it whole")])
def test_a_prompt_the_server_calls_cut_or_different_has_only_deny(api, screen, kw, says):
    api.cases[24] = case_detail(24, agent={"state": "waiting", "prompts": [dict(PROMPT, **kw)]})
    t = screen()
    t.until("2 things need you")
    t.press("enter")
    t.until("[1] Deny prompt 31")
    assert "Allow prompt" not in t.frame() and says in t.frame()
    t.tap(1)    # Deny opens its reason line, and Esc leaves it with nothing sent
    t.until("a reason, if you like")
    t.press(*"anything")
    _back_to(t, api, "/api/cases/24", "[1] Deny prompt 31")
    _back_to(t, api, "/api/status", tui.LIST_KEYS)
    assert api.posts() == []


def test_a_question_shows_its_text_and_how_to_answer_it_and_has_no_taps(api, screen):
    api.cases[24] = case_detail(24, agent={"state": "waiting", "prompts": [QUESTION]})
    t = screen()
    t.until("2 things need you")
    t.press("enter")
    t.until("Which disk? (pick one)")
    assert "sdb: the new one" in t.frame() and "hk prompt 33 answer <label>" in t.frame()
    assert "Allow" not in t.frame() and "Deny" not in t.frame()


def test_a_long_prompt_shows_whole_and_marking_allow_scrolls_to_its_end(api, screen):
    shown = "\n".join("line %d" % i for i in range(1, 62))    # 61 lines on 24 rows
    api.cases[24] = case_detail(24, agent={"state": "waiting", "prompts": [dict(PROMPT, shown=shown)]})
    t = screen(rows=24)
    t.until("2 things need you")
    t.press("enter")
    t.until("Claude Code: waiting")
    first = t.frame()
    assert re.search(r"… \d+ more lines", first) and "line 1\r" in first and "line 61" not in first
    t.press("1")    # Allow, below the command: marking it shows the command's end above it
    t.until(lambda f: "> [1] Allow prompt 31" in f and "line 61" in f)
    t.press("home")
    t.until("line 1\r")
    t.press("pgdn")
    t.until(lambda f: "line 1\r" not in f and "line 21" in f)    # a page is the 21 rows the marker leaves
    t.press("1", "enter")    # the question opens at the command's top, and says that more follows
    t.until("Allow prompt 31?")
    asked = t.frame()
    assert "line 1\r" in asked and re.search(r"… \d+ more lines", asked) and "line 61" not in asked
    assert api.posts() == []


def test_a_note_dismiss_the_server_answers_as_closed_already_says_so(api, screen):
    api.answers["/api/cases/22/dismiss"] = (200, {"ok": True, "already": True, "closed": "settled by owl"})
    t = screen()
    t.until("2 things need you")
    t.press(*["down"] * 5, "enter")
    t.until("[2] Open case 22")
    t.tap(1)
    t.until("case 22: closed already (settled by owl)")
    assert "dismissed" not in t.frame()


def test_a_folds_dismiss_says_what_hk_says(api, screen):
    api.status["findings"][3].update(cases=[22, 27])
    api.answers["/api/cases/22,27/dismiss"] = (200, {"ok": True, "dismissed": [], "closed_already": [22, 27],
                                                      "host": "hub", "title": "Call Trace"})
    t = screen()
    t.until("2 things need you")
    t.press(*["down"] * 5, "enter")
    t.until("[1] Dismiss")
    t.tap(1)
    t.until("closed already: hub: Call Trace (cases 22, 27)")
    assert api.posts() == [("/api/cases/22,27/dismiss", {})]


def test_a_failed_run_and_a_resume_offer_are_said_in_hks_words_and_the_servers(api, screen):
    api.tools = [{"name": "unit-restart", "description": "Restarts a unit."}]
    api.run_done = {"exit": 1, "wall_s": 0.4, "reason": "exit 1: boom", "offer": {
        "id": 5, "words": "From now on, on hub: restart smbd, at most once a day.", "button": "Resume auto-fix",
        "resume": True}}
    t = screen()
    t.until("2 things need you")
    t.press("down", "enter")
    t.until("[1] Restart smbd")
    t.tap(1)
    t.until("Restart smbd on hub?")
    t.press("y", "enter")
    t.until("Failed: exit 1: boom")
    assert "From now on, on hub: restart smbd, at most once a day." in t.frame()
    assert "Resume auto-fix: on the page, or hk safe approve 5" in t.frame() and "Restart smbd on hub · failed" in t.frame()


# -- keys that were not typed for the frame they act on ---------------------------------------------------

def test_keys_read_together_never_act_on_a_view_that_was_not_drawn(api, screen):
    api.tools = [JOURNAL]
    api.cases[25] = case_detail(25, taps=["accept", "task", "dismiss"])
    t = screen()
    t.until("2 things need you")
    t.press("down", "enter")    # a finding: "1y" in one write marks a tap and opens nothing
    t.until("[1] Restart smbd")
    t.send("1y")
    t.until("> [1] Restart smbd")
    assert "Restart smbd on hub?" not in t.frame()
    _back_to(t, api, "/api/status", tui.LIST_KEYS)
    assert api.posts() == []
    t.press("t")    # two Enters in one read: the second is for a form that was not drawn
    t.until("> journal · reads · Journal")
    t.send("\r\r")
    t.until("Run Journal on hub")
    t.press("esc")
    t.until(tui.TOOLS_KEYS)
    _back_to(t, api, "/api/status", tui.LIST_KEYS)    # (the tools list reads nothing again; the list does)
    assert api.posts() == []
    t.press("G", "enter")    # a typed line sent with its Enter and a q behind it: the q is not a quit
    t.until("[3] Dismiss")
    t.tap(3)
    t.until("a reason, if you like")
    t.send("not now\rq")
    t.until("case 25: dismissed")
    t.pump(0.3)
    assert t.p.poll() is None and api.posts() == [("/api/cases/25/dismiss", {"reason": "not now"})]


def test_a_key_typed_while_a_view_loads_marks_and_sends_nothing(api, screen):
    """Typed ahead while a case's read blocked: the number marks its tap once the frame is drawn, and only Enter sends."""
    api.cases[23] = case_detail(23, taps=["resolve", "dismiss"])
    api.delays["/api/cases/23"] = 2.0
    t = screen()
    t.until("2 things need you")
    t.press("down", "down", "down", "enter")
    t.wait_for_get(api, "/api/cases/23")
    t.press("1")
    t.until("> [1] Resolve")
    assert api.posts() == []
    t.press("enter")
    t.until("case 23: resolved")
    assert api.posts() == [("/api/cases/23/resolve", {})]


def test_a_key_typed_while_a_confirms_words_load_is_only_typed(api, screen):
    """The confirm's words come from /api/tools, read before the confirm is drawn: a y typed meanwhile is text in its
    line, and nothing runs until Enter."""
    api.tools = [{"name": "unit-restart", "description": "Restarts a unit."}]
    api.delays["/api/tools"] = 2.0
    t = screen()
    t.until("2 things need you")
    t.press("down", "enter")
    t.until("[1] Restart smbd")
    before = api.gets("/api/tools")
    t.press("1", "enter")
    t.wait_for_get(api, "/api/tools", before + 1)
    t.press("y")
    t.until("> y_")
    assert api.posts("/api/run") == [] and "Restart smbd on hub?" in t.frame()
    t.press("enter")
    t.until("Done.")


def test_look_into_it_posts_the_finding_and_opens_its_case(api, screen):
    api.answers["/api/ask"] = (202, {"case": 23})
    t = screen()
    t.until("2 things need you")
    t.press("down", "enter")
    t.until("[2] Look into it")
    t.tap(2)
    t.until("case 23 · hub · look")
    assert api.posts() == [("/api/ask", {"finding": 11})]


def test_a_notes_dismiss_posts_its_cases(api, screen):
    t = screen()
    t.until("2 things need you")
    t.press(*["down"] * 5, "enter")    # the capture's note
    t.until("[2] Open case 22")
    t.tap(1)
    t.until("case 22: dismissed")
    assert api.posts() == [("/api/cases/22/dismiss", {})]


def test_the_tools_form_runs_with_the_pages_payload_and_confirms_a_change(api, screen):
    api.tools = [dict(CHANGES, hosts=["hub", "gpu1", "vm1"]), JOURNAL,    # a tool on "any" host: the server names them
                 {"name": "answer", "title": "Answer", "order": 3, "needs_confirm": True, "page_only": True,
                  "hosts": ["hub"], "params": {}}]
    t = screen()
    t.until("2 things need you")
    t.press("t")
    t.until("> journal · reads · Journal")    # the page's order
    assert "answer · page only · Answer" in t.frame()
    t.press("enter")
    t.until("Run Journal on hub")
    t.press("backspace", "backspace", "2", "d", "enter")
    t.until("Done.")
    t.press("esc")
    t.until("↑↓ field")
    t.press("esc")
    t.until(tui.TOOLS_KEYS)
    t.press("down", "enter")
    t.until("one of: hub, gpu1, vm1")
    assert "Restarts a unit." in t.frame()    # its description, in its form
    t.press(*"gpu1", "down", *"smbd", "enter")
    t.until("Run unit-restart on gpu1 with unit=smbd?")
    t.press("y", "enter")
    t.until("Done.")
    t.press("esc")
    t.until("↑↓ field")
    t.press("esc")
    t.until(tui.TOOLS_KEYS)
    t.press("down", "enter")    # page only: no form
    t.until("answer runs only from the page.")
    assert "Run Answer" not in t.frame()
    assert api.posts() == [
        ("/api/run", {"tool": "journal", "host": "hub", "args": {"since": "2d"}, "detail": True, "by_hand": True}),
        ("/api/run", {"tool": "unit-restart", "host": "gpu1", "args": {"unit": "smbd"}, "detail": True, "by_hand": True,
                      "confirm": True})]


def _fake_zellij(base):
    """A `zellij` that writes its arguments to a file, one a line, and answers as new-tab does."""
    exe = base / "bin" / "zellij"
    exe.parent.mkdir(exist_ok=True)
    exe.write_text("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %s\necho 3\n" % (base / "zellij.args"))
    exe.chmod(0o755)
    return base / "zellij.args"


@pytest.mark.parametrize("state,command", [("idle", RESUME), ("running", "hk ask --case 23")])
def test_the_conversation_tap_opens_a_new_zellij_tab_inside_zellij(api, screen, state, command):
    api.cases[23] = case_detail(23, agent={"state": state, "session": "s", "resume_cmd": RESUME})
    args = _fake_zellij(api.base)
    path = "%s:%s" % (api.base / "bin", os.environ.get("PATH", ""))
    t = screen(env={"ZELLIJ": "0", "PATH": path, "SHELL": "/made/up/shell"})
    t.until("2 things need you")
    t.press("down", "down", "down", "enter")
    t.until("[3] Open the conversation")
    t.press("3", "o")
    t.until("> [3] Open the conversation")
    assert not args.exists()    # a mark runs nothing
    t.press("enter")
    t.until("Opened in a new tab:")
    # the tab's command runs in the user's own interactive shell, not in the zellij server's environment
    assert args.read_text().splitlines() == ["action", "new-tab", "--name", "case 23", "--", "/made/up/shell", "-ic",
                                             command]
    assert api.posts() == []


@pytest.mark.parametrize("state,words", [("idle", "cd /var/lib/housekeepd/agent && claude --resume"),
                                         ("running", "hk ask --case 23")])
def test_the_conversation_tap_outside_zellij_shows_the_command_and_runs_nothing(api, screen, state, words):
    api.cases[23] = case_detail(23, agent={"state": state, "session": "s", "resume_cmd": RESUME})
    args = _fake_zellij(api.base)    # on the PATH, and it must not be called
    t = screen(env={"PATH": "%s:%s" % (api.base / "bin", os.environ.get("PATH", ""))})
    t.until("2 things need you")
    t.press("down", "down", "down", "enter")
    t.until("[3] Open the conversation")
    t.tap(3)
    t.until("In a terminal: " + words)
    assert not args.exists()


def test_texts_trickled_as_a_touch_device_pastes_post_nothing_and_run_no_zellij(api, screen):
    """zellij's web client on a touch device sends a paste as single characters, a few ms apart, with no paste marks and
    no line breaks: in every view that can act, they mark, scroll or are typed, and nothing is sent. A q outside a typed
    line quits (the docstring of hkcore/tui.py says so)."""
    api.tools = [CHANGES]
    api.cases[24] = case_detail(24, agent={"state": "waiting", "prompts": [PROMPT], "resume_cmd": RESUME})
    args = _fake_zellij(api.base)
    t = screen(env={"ZELLIJ": "0", "PATH": "%s:%s" % (api.base / "bin", os.environ.get("PATH", ""))})
    words = "".join(PASTED_AS_KEYS)
    t.until("2 things need you")
    t.press("down", "enter")    # a finding
    t.until("[2] Look into it")
    t.trickle(words)
    _back_to(t, api, "/api/status", tui.LIST_KEYS)
    t.press("up", "enter")    # a case with a waiting prompt, and its conversation
    t.until("[5] Open the conversation")
    t.trickle(words)
    _back_to(t, api, "/api/status", tui.LIST_KEYS)
    t.press("down", "enter")    # a confirm
    t.until("[1] Restart smbd")
    t.tap(1)
    t.until("Restart smbd on hub?")
    t.trickle(words)
    _back_to(t, api, "/api/status", "[2] Look into it")    # Esc leaves the confirm with the words typed, run nothing
    _back_to(t, api, "/api/status", tui.LIST_KEYS)
    t.press("up", "enter")    # a reason line
    t.until("[2] Deny prompt 31")
    t.tap(2)
    t.until("a reason, if you like")
    t.trickle(words)
    _back_to(t, api, "/api/cases/24", "[2] Deny prompt 31")
    _back_to(t, api, "/api/status", tui.LIST_KEYS)
    t.press("t")    # the tools list, then a form
    t.until("> unit-restart · changes")
    t.trickle(words)
    t.press("enter")
    t.until("Run Restart a unit on hub")
    t.trickle(words)
    t.press("esc")
    t.until(tui.TOOLS_KEYS)
    _back_to(t, api, "/api/status", tui.LIST_KEYS)
    assert api.posts() == [] and not args.exists()
    t.trickle("see q")    # a q outside a typed line is a quit, pasted or typed: nothing is sent, and the terminal is back
    assert t.ended() == 0 and _restored(t) and api.posts() == [] and not args.exists()


@pytest.mark.parametrize("how", ["q", "sigint", "sigterm", "sigquit", "sighup"])
def test_the_terminal_comes_back(api, screen, how):
    """Every way out. The signals are sent to the process: from a pty child that is no foreground group no key reaches
    it, and what Ctrl-C and Ctrl-\\ do is send SIGINT and SIGQUIT (ISIG, asserted below, keeps them signals)."""
    t = screen()
    t.until("2 things need you")
    assert not t.cooked()
    assert termios.tcgetattr(t.slave)[3] & termios.ISIG    # Ctrl-C and Ctrl-Z stay signals: cbreak, not raw
    if how == "q":
        t.press("q")
    else:
        t.p.send_signal({"sigint": signal.SIGINT, "sigterm": signal.SIGTERM, "sigquit": signal.SIGQUIT,
                         "sighup": signal.SIGHUP}[how])
    assert t.ended() == 0 and _restored(t), t.out[-300:]


def test_an_error_gives_the_terminal_back(api, screen):
    t = screen()
    t.until("2 things need you")
    st = status()
    del st["findings"][0]["text"]    # nothing the server sends: drawing it raises
    with api.lock:
        api.status = st
    assert t.ended() == 1 and t.cooked()
    text = t.out.decode(errors="replace")
    assert (cli.WATCH_OFF + tui.ALT_OFF) in text and text.index(cli.WATCH_OFF + tui.ALT_OFF) < text.index("Traceback")


def test_ctrl_z_gives_the_terminal_back_until_fg(api, screen):
    """Needs Term's own process group (see there): the kernel drops a SIGTSTP for an orphaned one."""
    t = screen()
    t.until("2 things need you")
    t.out = b""
    t.p.send_signal(signal.SIGTSTP)
    t.pump(0.5)
    end = time.monotonic() + 10
    while Path("/proc/%d/stat" % t.p.pid).read_text().rsplit(")", 1)[1].split()[0] != "T":    # it stops, as SIGTSTP does
        assert time.monotonic() < end, "Ctrl-Z did not stop hk tui"
        t.pump(0.05)
    assert t.cooked()
    assert (cli.WATCH_OFF + tui.ALT_OFF) in t.out.decode(errors="replace")
    t.p.send_signal(signal.SIGCONT)
    t.until(lambda f: "2 things need you" in f and t.out.decode(errors="replace").rfind(tui.ALT_ON)
            > t.out.decode(errors="replace").rfind(tui.ALT_OFF))
    assert not t.cooked()
    t.press("q")
    assert t.ended() == 0 and _restored(t)


def test_a_blip_keeps_trying_and_a_first_read_that_fails_is_exit_3(api, screen, tmp_path):
    t = screen()
    t.until("2 things need you")
    token = Path(api.token_file)
    token.unlink()
    t.until("hk: housekeepd is not answering on")
    tmp = token.with_name("token.new")
    tmp.write_text(TOKEN)
    os.replace(tmp, token)
    t.until(lambda f: "not answering" not in f and "2 things need you" in f)
    master, slave = pty.openpty()
    try:
        p = subprocess.run([sys.executable, str(HK / "bin" / "hk"), "--socket", str(tmp_path / "none.sock"),
                            "--token-file", str(tmp_path / "t"), "tui"], stdin=slave, stdout=slave,
                           stderr=subprocess.PIPE, text=True, timeout=60)
    finally:
        os.close(master)
        os.close(slave)
    assert p.returncode == 3 and p.stderr.startswith("hk: housekeepd is not answering")


def test_not_a_terminal_help_and_an_agent(api):
    def hk(*argv, env=None):
        return subprocess.run([sys.executable, str(HK / "bin" / "hk"), "--socket", api.sock, "--token-file",
                               api.token_file, *argv], capture_output=True, text=True, timeout=60,
                              stdin=subprocess.DEVNULL, env={**os.environ, **(env or {})})
    r = hk("tui")
    assert r.returncode == 2 and "needs a terminal" in r.stderr
    r = hk("tui", "-h")
    assert r.returncode == 0 and "zellij's web client" in r.stdout and "docs/limitations.md" in r.stdout
    assert "Enter sends it" in r.stdout and "type y, Enter" in r.stdout
    groups = "each under its own heading (Needs you, Notes, housekeepd's agent, Other open cases)"
    assert groups in " ".join(r.stdout.split())    # its groups, whatever the wrap
    assert 'a tool marked "page only" runs only from the page.' in r.stdout
    assert max(len(line) for line in r.stdout.splitlines()) <= 120
    assert hk("tui", "x").returncode == 2
    r = subprocess.run([sys.executable, str(HK / "bin" / "hk"), "tui"], capture_output=True, text=True, timeout=60,
                       env={**os.environ, "HK_AGENT": "1"})
    assert r.returncode == 2 and "hk tui" in r.stderr and "as the user" in r.stderr
    assert "tui" in cli.HELP and cli.COMMANDS["tui"] == "tui"


def test_hk_show_prints_what_it_did(api):
    """case_text is hk show's text, now shared with the TUI: the output is unchanged, its taps line last."""
    api.cases[23] = case_detail(23, lines=[{"id": 1, "ts": NOW, "kind": "tool", "text": "ran x", "detail": "a\nb"}])
    r = subprocess.run([sys.executable, str(HK / "bin" / "hk"), "--socket", api.sock, "--token-file", api.token_file,
                        "show", "23"], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    assert r.returncode == 0
    assert "▸ 2 lines of output folded (--detail shows them)" in r.stdout
    assert r.stdout.endswith("\nTaps: hk case 23 resolve | dismiss\n")
    assert r.stdout.startswith("case 23 · hub · look · open · opened ")


def test_the_guards_route_k_replaced_are_gone():
    """Only Enter sends, so no tap waits out a time after a refresh (`INERT_S`, `settle(`, the "The taps are new" note),
    nothing typed while a view loads is dropped (`Keys.drop`, `_ignore`, `draw(forget=...)`), and a note is bounded by
    the window, not by a count of rows (`NOTE_ROWS`). A command prompt's Allow and Deny are taps of its case, so the
    prompt's own view and the key that answered it are gone (`PromptView`, `prompt_of`), and the conversation tap runs
    the user's own shell, with no `sh -c` layer in the command."""
    for path in (HK / "hkcore" / "tui.py", HK / "docs" / "design.md"):
        text = path.read_text()
        for name in ("INERT_S", "drop(", "NOTE_ROWS", "settle(", "The taps are new", "PromptView", "prompt_of", "_ignore",
                     "forget=", "sh -c"):
            assert name not in text, (path.name, name)
    assert "def " + "settle" not in Path(__file__).read_text()


# -- a marked paste is text, never keys ------------------------------------------------------------------------

MARKED = "ab" + tui.PASTE_START + "see 2\r\ny\x1b[2J\x1b[A1q" + tui.PASTE_END + "c"
MARKED_KEYS = ["a", "b", tui.Paste("see 2\r\ny\x1b[2J\x1b[A1q"), "c"]


@pytest.mark.parametrize("cut", range(len(MARKED) + 1))
def test_a_paste_is_one_item_however_the_reads_cut_it(cut):
    """The bytes come in two writes, cut at every offset, marks included: the second is written the moment the first
    is read, as zellij writes a mark and its text back to back, so the shipped ESC_WAIT_S holds a cut-off start mark."""
    r, w = os.pipe()
    wake_r, wake_w = os.pipe()
    chunks = [c for c in (MARKED[:cut], MARKED[cut:]) if c]

    class Keys(tui.Keys):
        def _take(self):
            text = super()._take()
            if chunks:
                os.write(w, chunks.pop(0).encode())
            return text
    keys, got = Keys(r, wake_r), []
    try:
        os.write(w, chunks.pop(0).encode())
        while chunks or select.select([r], [], [], 0)[0]:
            got += keys.read(5)
        assert got == MARKED_KEYS
    finally:
        for fd in (r, w, wake_r, wake_w):
            os.close(fd)


def test_a_paste_going_on_holds_the_start_of_its_end_mark_until_the_next_read():
    keys = tui.Keys(0, 0)
    assert keys._scan(tui.PASTE_START + "abc" + tui.PASTE_END[:4]) == []
    assert keys._scan(tui.PASTE_END[4:] + "d") == [tui.Paste("abc"), "d"]
    assert keys._scan(tui.PASTE_START + "x\x1b") == [] and keys._scan("[2Jy" + tui.PASTE_END) == [tui.Paste("x\x1b[2Jy")]
    assert keys._scan("\x1b[201~q") == ["q"]    # a stray end mark is nothing, as any report we don't know


def test_a_field_takes_pasted_text_with_line_breaks_as_spaces_and_no_control_characters():
    assert tui.paste_text("a\r\nb\rc\nd\te\x1b[2Jf\x00g") == "a b c d e[2Jfg"
    # what a web page's text carries: a no-break space, a line separator, a vertical tab and a form feed are spaces too
    assert tui.paste_text("disk\u00a0full a\u2028b c\x0bd\x0ce\u3000f") == "disk full a b c d e f"


PASTED = "see 2 lines below\r\n1 yes please\r\ny\r\n1\ry\rq\r\n"    # digits, Enter, y and q: all of it acts if typed


def test_pasted_text_posts_nothing_and_answers_no_confirm(api, screen):
    api.tools = [CHANGES]
    api.cases[23] = case_detail(23, taps=["resolve", "dismiss"])
    t = screen()
    t.until("2 things need you")
    out = t.out.decode(errors="replace")
    assert tui.ALT_ON + cli.WATCH_ON + tui.PASTE_ON in out    # the terminal is asked to mark pastes
    t.paste(PASTED)    # the list: the Enters would open rows, the digits and y do nothing, and the q would quit
    t.until(tui.PASTE_DROPPED)
    assert t.p.poll() is None and "2 things need you" in t.frame() and api.posts() == []
    t.press("down", "enter")    # a finding
    t.until("[1] Restart smbd")
    t.paste(PASTED)
    t.until(tui.PASTE_DROPPED)
    assert "Restart smbd on hub?" not in t.frame() and "  [1] Restart smbd" in t.frame()
    t.press("esc")
    t.until("2 things need you")
    t.press("down", "down", "enter")    # a case
    t.until("[2] Dismiss")
    t.paste(PASTED)
    t.until(tui.PASTE_DROPPED)
    assert "  [1] Resolve" in t.frame()
    t.press("esc")
    t.until("2 things need you")
    t.press("t")    # a form that changes something: its field takes the text, the Enters in it are spaces
    t.until("> unit-restart · changes")
    t.press("enter")
    t.until("Run Restart a unit on hub")
    t.paste("smbd\ry\r")    # (the pty turns a CR into an NL, and the field takes both as a space)
    t.until("unit: smbd y")
    assert "Run unit-restart on hub" not in t.frame() and api.posts() == []
    t.press("enter")    # the confirm names what the field took
    t.until("Run unit-restart on hub with unit=smbd y?")
    t.press("esc")
    t.until("↑↓ field")
    t.press("esc")
    t.until(tui.TOOLS_KEYS)
    t.press("esc")
    t.until("2 things need you")
    t.press("q")
    assert t.ended() == 0 and _restored(t) and tui.PASTE_OFF + cli.WATCH_OFF + tui.ALT_OFF in t.out.decode(errors="replace")
    assert api.posts() == []


def test_a_large_paste_split_across_reads_posts_nothing_and_answers_no_confirm(api, screen):
    api.tools = [CHANGES]
    log = "1 yes please\r\ny\r\n" * 6000    # 100 KB: more than a pty holds, so the TUI reads it in pieces
    t = screen()
    t.until("2 things need you")
    t.press("down", "enter")
    t.until("[1] Restart smbd")
    t.paste(log, chunk=4096, split_end=True)    # a finding: nothing is tapped, and no confirm opens to answer
    t.until(tui.PASTE_DROPPED)
    assert "Restart smbd on hub?" not in t.frame() and api.posts() == []
    t.press("esc")
    t.until("2 things need you")
    t.press("t")
    t.until("> unit-restart · changes")
    t.press("enter")
    t.until("Run Restart a unit on hub")
    t.paste("smbd\r\n" + log, chunk=4096, split_end=True)    # a form: the field takes all of it, and nothing runs
    t.until(lambda f: "1 yes please" in f and "_" in f)    # the end of the field shows, where the cursor is
    assert "Run unit-restart on hub" not in t.frame() and api.posts() == []
    t.press("esc")    # Esc goes back, and the field's text is never sent
    t.until(tui.TOOLS_KEYS)
    assert api.posts() == []


def test_a_paste_into_a_confirms_line_is_text_and_runs_nothing_without_enter(api, screen):
    api.tools = [{"name": "unit-restart", "description": "Restarts a unit."}]
    api.cases[25] = case_detail(25, taps=["accept", "task", "dismiss"])
    t = screen()
    t.until("2 things need you")
    t.press("down", "enter")
    t.until("[1] Restart smbd")
    t.tap(1)
    t.until("Restart smbd on hub?")
    t.paste("y\ny")    # the line takes "y y", which is no yes
    t.until("> y y_")
    assert api.posts("/api/run") == []
    t.press("enter")
    t.until("[1] Restart smbd")
    t.press("esc")
    t.until("2 things need you")
    t.press("G", "enter")
    t.until("[3] Dismiss")
    t.tap(3)
    t.until("a reason, if you like")
    t.paste("not now\rand q\r")    # a typed line: the text, the breaks spaces; the Enters in it send nothing
    t.until("> not now and q _")
    assert api.posts() == []
    t.press("enter")
    t.until("case 25: dismissed")
    assert api.posts() == [("/api/cases/25/dismiss", {"reason": "not now and q"})]


def test_a_3_kb_paste_into_a_reason_shows_the_cursor_and_the_keys_and_up_reaches_the_question(api, screen):
    api.cases[24] = case_detail(24, agent={"state": "waiting", "prompts": [PROMPT]})
    t = screen(cols=60, rows=24)
    t.until("2 things need you")
    t.press("enter")
    t.until("[2] Deny prompt 31")
    t.tap(2)
    t.until("a reason, if you like")
    log = "".join("%04d a log line of the kind one pastes\n" % i for i in range(75))    # 3 KB
    t.paste(log)
    t.until(lambda f: "0074 a log line of the kind one pastes _" in f and tui.LINE_KEYS in f)
    assert "Deny prompt 31: a reason" in t.frame()    # the head row keeps the question's start
    t.press(*["up"] * 60)
    t.until("er denies it.")    # the question, whole (wrapped at the 60th column), at the top of the window
    assert api.posts() == []
    t.press("x")    # typing takes the window back to the line
    t.until("pastes x_")


# -- smaller rules ---------------------------------------------------------------------------------------------

def _end_of(how, api):
    """Set the fake's run to end with no result: "clean" (the connection closes with no result line) or "between" (it
    closes after a whole chunk, with no closing chunk: a server killed while the run is quiet)."""
    if how == "clean":
        api.run_done = None
    else:
        api.run_cut = how


def _run_in_the_tui(api, screen):
    api.tools = [{"name": "unit-restart", "description": "Restarts a unit."}]
    t = screen()
    t.until("2 things need you")
    t.press("down", "enter")
    t.until("[1] Restart smbd")
    t.tap(1)
    t.until("Restart smbd on hub?")
    t.press("y", "enter")
    return t


def _hk_run(api):
    return subprocess.run([sys.executable, str(HK / "bin" / "hk"), "--socket", api.sock, "--token-file", api.token_file,
                           "run", "unit-restart", "--host", "hub"], capture_output=True, text=True, timeout=60,
                          stdin=subprocess.DEVNULL)


@pytest.mark.parametrize("how", ["clean", "between"])
def test_a_run_whose_stream_ends_with_no_result_says_so(api, screen, how):
    """The stream ends with no result line, either closed with none ("clean": the fake sends none when `run_done` is
    None) or closed between two chunks ("between": http.client reads a close at a chunk's end as the stream's end, so a
    server killed while a run is quiet reads like this): the words are the ones for no result, and hk run's. A close
    inside a chunk is the other cut (test_a_run_cut_inside_a_chunk_says_housekeepd_stopped_answering)."""
    _end_of(how, api)
    t = _run_in_the_tui(api, screen)
    t.until("housekeepd closed the connection before the run finished")    # hk run's words
    assert "Done." not in t.frame() and "smbd is active" in t.frame() and "stopped answering" not in t.frame()


@pytest.mark.parametrize("how", ["clean", "between"])
def test_hk_run_whose_stream_ends_with_no_result_exits_3_with_the_same_words(api, how):
    _end_of(how, api)
    r = _hk_run(api)
    assert r.returncode == 3 and "smbd is active" in r.stdout
    assert r.stderr == "hk: housekeepd closed the connection before the run finished\n"


def test_a_run_cut_inside_a_chunk_says_housekeepd_stopped_answering(api, screen):
    """A connection that ends inside a chunk (what a killed server leaves while it writes one) raises in http.client:
    the words are the ones for a broken connection, not the no-result ones above (a close between two chunks)."""
    api.run_cut = "inside"
    t = _run_in_the_tui(api, screen)
    t.until("housekeepd stopped answering on %s before the run finished" % api.sock)
    assert "Done." not in t.frame() and "closed the connection" not in t.frame()


def test_hk_run_cut_inside_a_chunk_exits_3_with_the_same_words(api):
    api.run_cut = "inside"
    r = _hk_run(api)
    assert r.returncode == 3
    assert r.stderr == "hk: housekeepd stopped answering on %s before the run finished\n" % api.sock

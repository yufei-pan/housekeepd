"""hkcore/tui.py, `hk tui`: its screens as functions of status fixtures shaped as Engine.status sends them, what each
action posts (the page's payloads), and keys driven through a pty against a fake API on a Unix socket."""
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import shlex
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
from test_hk_term import NOW, host_status

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
TOKEN = "tui-test-token"
RESUME = "cd /var/lib/housekeepd/agent && claude --resume 0b7e4c1a-5d2f-4e8a-9c3b-1a2b3c4d5e6f"


# -- fixtures shaped as the server sends them ---------------------------------------------------------

def _case(cid, host, kind, title, **kw):
    """A brief, as cases.CaseBook.brief and Engine.status send it."""
    return {"id": cid, "host": host, "kind": kind, "source": kw.pop("source", "finding"), "title": title,
            "opened": NOW - 3600, "closed": None, "decided": "", "quiet": False, "quiet_text": "", "needs_claude": False,
            "claude_label": "", "agent_state": "", "why": "", "triage": "done", "level": "warn", "idea": "",
            "hosts": [host], "needs_you": False, **kw}


PROMPT = {"id": 31, "case": 24, "host": "gpu1", "title": "why is gpu1 slow", "kind": "tool", "tool": "Bash",
          "say": "Claude wants to run on hub", "shown": "nvidia-smi -q", "cut": False, "differs": False,
          "allow_why": "", "description": "Read the GPU's state", "subagent": "", "questions": [], "opened": NOW - 30,
          "mark": ""}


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


def plain(text):
    return ANSI.sub("", text)


# -- the list ------------------------------------------------------------------------------------------

def test_rows_are_in_the_servers_order_each_case_once():
    rows = tui.rows_of(status())
    assert [(r.group, r.key) for r in rows] == [
        (tui.NEED, "p:31"), (tui.NEED, "f:host|hub|k2"), (tui.NEED, "f:updates|gpu1|k1"), (tui.NEED, "c:23"),
        (tui.NOTES, "f:updates|hub|k3"), (tui.NOTES, "f:firewatcher|hub|event:9"),
        (tui.TURNS, "t:26"), (tui.TURNS, "t:24"),
        (tui.OTHER, "c:25")]    # 21 and 22 are their findings' rows, 24 its prompt's and its turn's, 26 its turn's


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
    rows = tui.rows_of(st)
    for width, height in ((100, 30), (40, 12), (20, 6)):
        lines = tui.list_lines(st, rows, 2, width, height)
        assert len(lines) == height and all(term.vwidth(term.clip(t, width)) <= width for t, _ in lines)
    lines = [t for t, _ in tui.list_lines(st, rows, 2, 100, 30)]
    assert lines[0] == "2 things need you · 1 note"
    assert "Needs you:" in lines and "Notes:" in lines and "housekeepd's agent:" in lines and "Other open cases:" in lines
    assert "  1 prompt 31: Claude wants to run on hub · case 24 on gpu1: why is gpu1 slow" in lines
    assert "> 3 ● gpu1: daily update failed [case 21]" in lines    # the cursor's row
    assert "  4 case 23 hub: disk sectors" in lines
    assert "  7 case 26 working: a turn at work" in lines and "  8 case 24 waiting for you: why is gpu1 slow" in lines
    assert "  9 case 25 hub: an idea from the scout · idea" in lines
    assert lines[-1].startswith("↑↓ move · Enter open")


def test_the_cursor_row_shows_when_the_list_is_longer_than_the_screen():
    st = status()
    rows = tui.rows_of(st)
    for at in range(len(rows)):
        lines = [t for t, _ in tui.list_lines(st, rows, at, 100, 8)]
        assert sum(t.startswith("> ") for t in lines) == 1 and lines[0] == "2 things need you · 1 note"
        assert len(lines) == 8 and next(t for t in lines if t.startswith("> ")).startswith("> %d " % (at + 1))
    top = [t for t, _ in tui.list_lines(st, rows, 0, 100, 8)]
    assert any(re.fullmatch(r"… \d+ more lines", t) for t in top)
    last = [t for t, _ in tui.list_lines(st, rows, len(rows) - 1, 100, 8)]
    assert not any("more lines" in t for t in last)    # the last row has nothing below it


def test_a_list_of_ten_numbers_its_rows_to_the_width_of_the_last():
    st = status()
    st["findings"].append(dict(st["findings"][3], key="event:10", id=15, case=None, cases=[], dismiss=False))
    rows = tui.rows_of(st)
    assert len(rows) == 10
    lines = [t for t, _ in tui.list_lines(st, rows, 9, 100, 40)]
    assert any(t.startswith("   1 prompt 31:") for t in lines) and any(t.startswith("   9 case 24 waiting") for t in lines)
    assert any(t.startswith("> 10 case 25") for t in lines)
    st["findings"] += [dict(st["findings"][3], key="event:%d" % i, id=100 + i, case=None, cases=[], dismiss=False)
                       for i in range(100, 200)]    # 110 rows: the numbers take three columns, as the last takes
    rows = tui.rows_of(st)
    lines = [t for t, _ in tui.list_lines(st, rows, 0, 100, 60)]
    assert any(t.startswith(">   1 prompt 31:") for t in lines) and any(t.startswith("   10 ● hub") for t in lines)


def test_a_cut_body_says_how_many_lines_it_hides():
    body = [("line %d" % i, None) for i in range(10)]
    head, foot = [("head", None)], [("keys", None)]
    lines, scroll, page = tui.fit(head, body, foot, 6, 0)
    assert [t for t, _ in lines] == ["head", "line 0", "line 1", "line 2", "… 7 more lines", "keys"] and page == 3
    lines, scroll, _ = tui.fit(head, body, foot, 6, 4)    # a page down: the marker counts what is left
    assert [t for t, _ in lines] == ["head", "line 4", "line 5", "line 6", "… 3 more lines", "keys"]
    lines, scroll, _ = tui.fit(head, body, foot, 6, 99)    # the end shows the last line, with no marker
    assert [t for t, _ in lines] == ["head", "line 6", "line 7", "line 8", "line 9", "keys"] and scroll == 6
    assert [t for t, _ in tui.fit(head, body[:4], foot, 6, 0)[0]] == ["head", "line 0", "line 1", "line 2", "line 3", "keys"]


def test_a_cut_with_one_row_left_is_the_marker_and_never_silent():
    body = [("line %d" % i, None) for i in range(3)]
    head, foot = [("head", None)], [("keys", None)]
    lines, _, page = tui.fit(head, body, foot, 3, 0)
    assert [t for t, _ in lines] == ["head", "… 3 more lines", "keys"] and page == 1    # the one row is the marker
    assert [t for t, _ in tui.fit(head, body[:1], foot, 3, 0)[0]] == ["head", "line 0", "keys"]    # one line fits whole
    assert [t for t, _ in tui.fit(head, body, foot, 2, 0)[0]] == ["head", "keys"]    # no row at all: no one runs that


def test_a_long_title_is_cut_its_case_tag_kept_and_control_characters_replaced():
    st = status()
    st["findings"][1]["text"] = "evil \x1b[2J title " + "x" * 200
    lines = [t for t, _ in tui.list_lines(st, tui.rows_of(st), 0, 60, 30)]
    row = next(t for t in lines if " 3 " in t[:5])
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


def test_the_cursor_follows_the_item_across_a_refresh_that_reorders_the_list():
    st = status()
    view = tui.ListView()
    app = type("App", (), {"status": st, "blip": ""})()
    view.frame(app, 100, 30)
    view.key(app, "down")
    view.key(app, "down")    # on the warn finding, the third row
    assert view.at == "f:updates|gpu1|k1"
    st2 = status()
    st2["findings"] = [st2["findings"][1], st2["findings"][0]] + st2["findings"][2:]    # the two swap
    st2["agent"]["prompts"] = []    # and the prompt row goes
    app.status = st2
    lines = [t for t, _ in view.frame(app, 100, 30)]
    assert view.rows[view.index].key == "f:updates|gpu1|k1" and "> 1 ● gpu1: daily update failed [case 21]" in lines


# -- an item ---------------------------------------------------------------------------------------------

def test_a_findings_taps_are_its_rows_on_the_page():
    fail, warn, note, capture = status()["findings"]
    assert [(t.label, t.kind) for t in tui.finding_taps(fail)] == [("Restart smbd", "button"), ("Look into it", "look")]
    assert [(t.label, t.kind) for t in tui.finding_taps(warn)] == [("Open case 21", "open-case")]
    assert [(t.label, t.kind, t.data) for t in tui.finding_taps(capture)] == [
        ("Dismiss", "dismiss-note", [22]), ("Open case 22", "open-case", 22)]
    fold = dict(capture, cases=[22, 27, 28])
    assert [(t.label, t.data) for t in tui.finding_taps(fold)] == [("Dismiss", [22, 27, 28])]    # one tap for the fold


def test_a_fix_button_posts_what_the_page_posts():
    fail = status()["findings"][0]
    a = fail["actions"][0]
    assert tui.button_request(a, fail) == {"tool": "unit-restart", "host": "hub", "args": {"unit": "smbd"},
                                           "confirm": True, "for": {"tool": "host", "host": "hub", "key": "k2"}}
    tools = [{"name": "unit-restart", "description": "Restarts a systemd unit\nand says how it went."}]
    assert tui.confirm_words(a, tools) == "Restart smbd on hub?\nRestarts a systemd unit and says how it went."
    assert tui.confirm_words(dict(a, fix_label=None), tools) == "Run unit-restart on hub with unit=smbd?"
    assert tui.confirm_words({"tool": "reboot", "host": "hub", "args": {}}) == "Run reboot on hub?"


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
    ("dismiss", NOTE, 0, "case 7: added to the host's notes: smbd restarts are noise\ufffd[2J", ""),
    ("resolve", {"ok": True}, 0, "case 7: resolved", ""),
    ("resolve", {"ok": True, "closed": "resolved by you"}, 0, "case 7: resolved by you", ""),
    ("resolve", {"ok": True, "already": True, "closed": "fixed"}, 0, "case 7: closed already (fixed)", ""),
    ("resolve why", {"ok": True, "already": True}, 0, HOW + ": the reason wasn't kept", ""),
    ("resolve", {"ok": True, "check": "fixed", "words": "gone", "closed": "fixed"}, 0,
     "case 7: fixed: gone (closed: fixed)", ""),
    ("resolve", {"ok": True, "check": "still", "words": STILL}, 1, "case 7: still there: " + STILL, ""),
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
    ({"exit": 0}, 0, ""), ({"exit": 1, "reason": "exit 1: boom\x1b[0m"}, 1, "hk: exit 1: boom\ufffd[0m\n"),
    ({"exit": 3}, 3, "hk: exit 3\n"), ({"exit": 300}, 1, "hk: exit 300\n"), ({"exit": -2}, 130, "hk: exit -2\n"),
    ({"exit": None}, 1, "hk: no exit status\n"), ({"exit": 1, "timed_out": True, "reason": "slow"}, 124, "hk: slow\n"),
    ({"exit": 0, "timed_out": True}, 124, "hk: timed out\n"), ({"unreachable": True}, 255, "hk: host unreachable\n"),
    ({"unreachable": True, "reason": "ssh: no route"}, 255, "hk: ssh: no route\n")])
def test_hk_run_says_how_a_run_ended_as_it_did_before(capsys, done, code, err):
    assert cli._run_exit(done) == code
    assert capsys.readouterr() == ("", err)


def test_a_case_shows_what_hk_show_prints_and_its_conversation():
    c = case_detail(23, agent={"state": "idle", "session": "s", "resume_cmd": RESUME, "limit_text": "near the limit"})
    view = tui.CaseView(23)
    view.c = c
    app = type("App", (), {"blip": ""})()
    lines = [t for t, _ in view.frame(app, 100, 40)]
    text = cli.case_text(c, unfold="f").rstrip("\n").split("\n")
    assert lines[:2] == text[:2]
    assert lines[2:5] == ["Claude Code: idle", "near the limit", "o opens it in a new tab."]
    body = [t for t in lines if t]
    assert all(t in body for t in text[2:] if t) and "[1] Resolve  [2] Dismiss" in lines


def test_the_conversation_lines_show_a_waiting_prompt_whole():
    long = dict(PROMPT, shown="cd /srv\n  nvidia-smi -q\n  echo \"the middle\"\ntail -n 5 log",
                description="Reads the GPU\nand logs it")
    c = case_detail(24, agent={"state": "waiting", "prompts": [long]})
    lines = [t for t, _ in tui.agent_lines(c)]
    assert lines[0] == "Claude Code: waiting" and "p answers prompt 31." in lines
    for want in ("cd /srv", "nvidia-smi -q", "the middle", "tail -n 5 log", "Reads the GPU", "and logs it"):
        assert any(want in t for t in lines), want


def test_a_question_waiting_shows_its_text_and_says_how_to_answer_it():
    q = dict(PROMPT, id=33, kind="question", tool="AskUserQuestion", say="Claude asks", shown="", questions=[
        {"question": "Which disk?", "options": [{"label": "sda"}, {"label": "sdb", "description": "the new one"}]}])
    c = case_detail(24, agent={"state": "waiting", "prompts": [q]})
    lines = [t for t, _ in tui.agent_lines(c)]
    assert any("Which disk? (pick one)" in t for t in lines) and any("sdb: the new one" in t for t in lines)
    assert any("hk prompt 33 answer <label>" in t for t in lines) and "o opens it in a new tab." in lines
    assert not any(t.startswith("p answers") for t in lines)    # a question is answered with hk prompt
    assert tui.prompt_of(c)["id"] == 33 and tui.prompt_of(case_detail(24)) is None


def test_p_answers_the_prompt_the_row_named_else_the_first():
    c = case_detail(24, agent={"state": "waiting", "prompts": [PROMPT, dict(PROMPT, id=32)]})
    assert tui.prompt_of(c)["id"] == 31 and tui.prompt_of(c, 32)["id"] == 32 and tui.prompt_of(c, 99)["id"] == 31
    assert "p answers prompt 32." in [t for t, _ in tui.agent_lines(c, 32)]


@pytest.mark.parametrize("state", ["queued", "running", "waiting", "closing", "limited"])    # not tui.TURN_STATES
def test_o_follows_a_turn_that_is_going(state):    # itself: a state dropped from it would be a second writer
    argv, words = tui.open_command(24, {"state": state, "resume_cmd": RESUME})
    assert argv == ["hk", "ask", "--case", "24"] and words == "hk ask --case 24"


def test_a_tab_runs_its_command_in_the_users_interactive_shell(monkeypatch):
    """zellij starts a tab's command in the zellij server's environment: the user's shell rc file (`~/.bashrc` for bash)
    gives it what `hk` and `claude` need, as it does in a tab opened by hand."""
    monkeypatch.setenv("SHELL", "/made/up/zsh")
    assert tui.tab_argv(24, ["hk", "ask", "--case", "24"]) == [
        "zellij", "action", "new-tab", "--name", "case 24", "--", "/made/up/zsh", "-ic", "hk ask --case 24"]
    assert tui.tab_argv(23, ["sh", "-c", RESUME])[-3:] == [
        "/made/up/zsh", "-ic", "sh -c 'cd /var/lib/housekeepd/agent && claude --resume 0b7e4c1a-5d2f-4e8a-9c3b-1a2b3c4d5e6f'"]
    monkeypatch.setenv("SHELL", "")    # no shell named: sh
    assert tui.tab_argv(24, ["hk", "ask", "--case", "24"])[-3:-1] == ["/bin/sh", "-ic"]
    monkeypatch.delenv("SHELL")
    assert tui.tab_argv(24, ["hk", "ask", "--case", "24"])[-3:-1] == ["/bin/sh", "-ic"]


@pytest.mark.parametrize("state", ["idle", ""])
def test_o_opens_the_conversation_itself_between_turns(state):
    argv, words = tui.open_command(23, {"state": state, "resume_cmd": RESUME})
    assert argv == ["sh", "-c", RESUME] and words == RESUME
    assert tui.open_command(23, {"state": state, "resume_cmd": ""}) == (None, "No conversation on case 23 yet.")
    assert tui.open_command(23, None) == (None, "No conversation on case 23 yet.")


def test_a_resume_offer_is_said_in_the_servers_words_and_its_buttons_name():
    offer = {"id": 5, "words": "From now on, on hub: when the Host card finds `smbd failed`, restart smbd, at most once a "
             "day.", "button": "Resume auto-fix", "resume": True}
    assert tui.offer_lines(offer) == [offer["words"], "Resume auto-fix: on the page, or hk safe approve 5"]
    new = {"id": 6, "words": "From now on\x1b[2J", "button": "Do this automatically next time", "resume": False}
    assert tui.offer_lines(new) == ["From now on\ufffd[2J",
                                    "Do this automatically next time: on the page, or hk safe approve 6"]


def test_keys():
    assert tui.parse_keys("\x1b[A\x1b[Bjk\r\x1b") == ["up", "down", "j", "k", "enter", "esc"]
    assert tui.parse_keys("\x1bOA\x1b[5~\x1b[6~\x7f\x15\t\x1b[Z") == ["up", "pgup", "pgdn", "backspace", "ctrl-u", "tab",
                                                                      "backtab"]
    assert tui.parse_keys("\x1bq") == ["esc", "q"]    # Esc then q: never a sequence
    assert tui.parse_keys("\x1b[I\x1b[<0;3;4M\x01é") == ["é"]    # a focus or mouse report, a control: nothing
    assert tui._PARTIAL.search("\x1b") and tui._PARTIAL.search("x\x1b[1") and not tui._PARTIAL.search("\x1b[A")


def _item_app(st):
    return type("App", (), {"status": st, "blip": "", "history": None})()


def test_only_the_digits_one_to_nine_name_a_tap():
    st = status()
    view = tui.FindingView(st["findings"][0])
    acted = []
    view.act = lambda app, tap: acted.append(tap.label)
    app = _item_app(st)
    view.frame(app, 100, 30)
    view.moved -= tui.INERT_S + 1    # the first frame's moment has passed
    for k in ("²", "③", "０", "٠", "0", "x", "up", "10"):    # a superscript, circled, full-width and Arabic-Indic digit
        assert view.tap_key(app, k) is False
    assert acted == [] and view.tap_key(app, "1") and view.tap_key(app, "9") and acted == ["Restart smbd"]


def test_a_tap_number_takes_nothing_while_the_taps_are_new():
    st = status()
    view = tui.FindingView(st["findings"][0])
    acted = []
    view.act = lambda app, tap: acted.append(tap.label)
    app = _item_app(st)
    view.frame(app, 100, 30)    # the view's first frame: a digit typed while it loaded was meant for something else
    assert view.tap_key(app, "1") and acted == [] and view.note == "The taps are new: look, then press again."
    view.moved -= tui.INERT_S + 0.01
    view.frame(app, 100, 30)    # the same taps: nothing moved them
    assert view.tap_key(app, "1") and acted == ["Restart smbd"] and view.note == ""


def test_only_the_taps_that_were_drawn_take_a_number():
    """A short pane cuts the tap rows from the bottom, and a number then names nothing that is on screen (a hidden
    Look into it would start a turn)."""
    st = status()
    view = tui.FindingView(st["findings"][0])    # [1] Restart smbd, [2] Look into it: two rows at 20 columns
    acted = []
    view.act = lambda app, tap: acted.append(tap.label)
    app = _item_app(st)
    for height, labels in ((30, ["Restart smbd", "Look into it"]), (3, ["Restart smbd", "Look into it"]),
                           (2, ["Restart smbd"]), (1, [])):
        lines = [t for t, _ in view.frame(app, 20, height)]
        assert [t.label for t in view.taps] == labels and len(lines) == height, height
        assert all(any(t.startswith("[%d]" % (i + 1)) for t in lines) for i in range(len(labels)))
        view.moved -= tui.INERT_S + 1
        for k in "12":
            view.tap_key(app, k)
        assert acted == labels, height    # a number acts only on a tap whose row was drawn
        acted.clear()


def test_a_tap_whose_data_changed_is_new_too():
    """A fold's Dismiss that gains a case keeps its label: the key was meant for the fold as it was."""
    st = status()
    note = st["findings"][3]
    note.update(cases=[22, 27], case=22, dismiss=True)
    view = tui.FindingView(note)
    acted = []
    view.act = lambda app, tap: acted.append((tap.label, tap.data))
    app = _item_app(st)
    view.frame(app, 100, 30)
    view.moved -= tui.INERT_S + 1
    view.frame(app, 100, 30)
    assert view.tap_key(app, "1") and acted == [("Dismiss", [22, 27])]
    note["cases"] = [22, 27, 28]
    view.frame(app, 100, 30)
    assert view.taps[0].label == "Dismiss" and view.tap_key(app, "1") and acted == [("Dismiss", [22, 27])]
    assert "are new" in view.note


def test_a_forms_active_field_is_scrolled_into_view():
    tool = {"name": "many", "params": {"p%d" % i: {"type": "text", "description": "number %d" % i} for i in range(12)}}
    view = tui.FormView(tool, ["hub"])
    for height in (6, 8, 10, 30):
        for i in range(len(view.fields)):
            view.i = i
            lines = [t for t, _ in view.frame(_item_app(status()), 40, height)]
            assert len(lines) == height and "> p%d: _" % i in lines, (height, i)
    view.i, view.values[8] = 8, "zz"
    assert "> p8: zz_" in [t for t, _ in view.frame(_item_app(status()), 40, 10)]


def test_hard_wrap_loses_and_folds_nothing():
    text = "a  b" + "x" * 30 + "  |  " + "日本" * 5
    pieces = tui.hard_wrap([(text, "dim")], 7)
    assert "".join(p for p, _ in pieces) == text and all(term.vwidth(p) <= 7 for p, _ in pieces)
    assert {s for _, s in pieces} == {"dim"} and tui.hard_wrap([("", None)], 5) == [("", None)]


def test_a_long_note_is_cut_with_a_marker_and_the_body_and_keys_stay():
    words = "x" * 2400    # a finding's text, whole, in a check's words: 30 rows at 80 columns
    lines = tui._note_lines(words, 80)
    assert len(lines) == tui.NOTE_ROWS and lines[:-1] == [("x" * 80, "yellow")] * (tui.NOTE_ROWS - 1)
    assert lines[-1][0] == "… 27 more lines"    # 30 rows, the first 3 kept
    assert tui._note_lines("one line", 80) == [("one line", "yellow")] and tui._note_lines("", 80) == []
    view = tui.CaseView(23)
    view.c, view.note = case_detail(23), words
    shown = [t for t, _ in view.frame(_item_app(status()), 80, 24)]
    assert len(shown) == 24 and shown[-1].startswith("1-9 tap") and "[1] Resolve  [2] Dismiss" in shown
    assert sum(t.startswith("x" * 80) for t in shown) == tui.NOTE_ROWS - 1 and "… 27 more lines" in shown
    assert sum(1 for t in shown if t) >= 12    # and the case's own text has the rest


class _RunApp:
    """What a RunView asks of the app, with no job behind it."""
    color, history = False, None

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
    view.done = {"exit": 1, "reason": "exit 1: " + "boom " * 360, "offer": {"id": 5, "words": "From now on", "button": "Go"}}
    shown = [t for t, _ in view.frame(app, 80, 24)]
    assert len(shown) == 24 and shown[-3:] == ["From now on", "Go: on the page, or hk safe approve 5",
                                                "↑↓ scroll · Esc back · q quit"] and "boom" in shown[-4]
    seen = set(shown)
    for _ in range(40):    # PgUp to the top: the output is there, then back down to the offer
        view.key(app, "pgup")
        seen |= {t for t, _ in view.frame(app, 80, 24)}
    assert "out 0" in seen and any(t.startswith("Failed: exit 1: boom") for t in seen)
    view.key(app, "end")
    shown = [t for t, _ in view.frame(app, 80, 24)]
    assert shown[-2:] == ["Go: on the page, or hk safe approve 5", "↑↓ scroll · Esc back · q quit"]
    view.done = {"exit": 0}
    view.scroll = None
    assert [t for t, _ in view.frame(app, 80, 24)][-2:] == ["Done.", "↑↓ scroll · Esc back · q quit"]
    assert [t for t, _ in view.frame(app, 80, 24)][-3] == "out 29"


def test_the_dashboard_view_is_what_hk_dashboard_draws():
    st = status()
    app = type("App", (), {"status": st, "color": False, "history": None, "blip": ""})()
    lines = [t for t, _ in tui.DashView().frame(app, 120, 30)]
    drawn = term.render_dashboard(st, 120, False, rows=30).rstrip("\n").split("\n")
    assert lines[:len(drawn)] == drawn and lines[-1] == "Esc back · q quit" and len(lines) == 30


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
        self.end_headers()
        for line in srv.run_lines:
            self.wfile.write((json.dumps({"out": line}) + "\n").encode())
            self.wfile.flush()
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

    def posts(self, path=None):
        with self.lock:
            return [(p, b) for m, p, b in self.requests if m == "POST" and (path is None or p == path)]

    def gets(self, path):
        with self.lock:
            return sum(1 for m, p, _ in self.requests if m == "GET" and p == path)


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
                                   "pgup": b"\x1b[5~", "pgdn": b"\x1b[6~", "home": b"\x1b[H",
                                   "backspace": b"\x7f"}.get(k, k.encode()))
            self.pump(0.15 if k == "esc" else 0.05)    # an Esc waits ESC_WAIT_S for an arrow key's bytes

    def send(self, text):
        """`text` in one write, so the TUI reads it together: a paste, or keys typed faster than a frame."""
        os.write(self.master, text.encode())
        self.pump(0.1)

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

    def settle(self):
        """Waits out a view's first moments, in which a tap's number takes nothing (INERT_S)."""
        self.pump(tui.INERT_S + 0.15)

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


def test_a_fix_button_confirmed_n_runs_nothing_y_posts_the_pages_run(api, screen):
    api.tools = [{"name": "unit-restart", "description": "Restarts a unit."}]
    t = screen()
    t.until("2 things need you")
    t.press("down", "enter")    # the second row: the fail finding
    t.until("[1] Restart smbd  [2] Look into it")
    t.settle()
    t.press("1")
    t.until("Restart smbd on hub?")
    assert "Restarts a unit." in t.frame()
    t.press("esc")    # Esc says no, as n does
    t.until("[1] Restart smbd")
    assert api.posts("/api/run") == []
    t.press("1")
    t.until("Restart smbd on hub?")
    t.press("n")
    t.until("[1] Restart smbd")
    t.press("1")
    t.until("Restart smbd on hub?")
    assert api.posts("/api/run") == []    # a no ran nothing
    t.press("y")
    t.until("Done.")
    assert "smbd is active" in t.frame() and "Restarted" in t.frame()
    assert api.posts("/api/run") == [("/api/run", {"tool": "unit-restart", "args": {"unit": "smbd"}, "confirm": True,
                                                   "host": "hub", "for": {"tool": "host", "host": "hub", "key": "k2"}})]
    t.press("esc")
    t.until("[1] Restart smbd")
    t.press("esc")
    t.until("↑↓ move · Enter open")
    t.press("q")
    assert t.ended() == 0 and _restored(t)


def test_a_refused_run_shows_the_servers_words(api, screen):
    api.answers["/api/run"] = (409, {"error": "a fix for this problem is running"})
    t = screen()
    t.until("2 things need you")
    t.press("down", "enter")
    t.until("[1] Restart smbd")
    t.settle()
    t.press("1")
    t.until("Restart smbd on hub?")
    t.press("y")
    t.until("a fix for this problem is running")


def test_a_refresh_that_reorders_the_list_keeps_the_key_on_its_item(api, screen):
    t = screen()
    t.until("2 things need you")
    t.press("down")    # the fail finding, second
    t.until("> 2 ● hub: smbd.service failed")
    st = status()
    other = {"id": 15, "tool": "host", "host": "gpu1", "key": "k9", "level": "fail", "text": "nfsd.service failed",
             "since": NOW - 5, "actions": [{"label": "Restart nfsd", "tool": "unit-restart", "host": "gpu1",
                                            "args": {"unit": "nfsd"}, "fix_label": "Restart nfsd"}],
             "case": None, "kind": "", "quiet": False, "look": True, "dismiss": False, "cases": [], "autofix": ""}
    st["findings"].insert(0, other)    # a new fail goes first: the old second row is now third
    with api.lock:
        api.status = st
    t.until(">  3 ● hub: smbd.service failed")    # the refresh moved the cursor with its item
    assert "   2 ● gpu1: nfsd.service failed" in t.frame()
    t.press("enter")
    t.until("[1] Restart smbd")
    t.settle()
    t.press("1")
    t.until("Restart smbd on hub?")
    t.press("y")
    t.until("Done.")
    assert [b["for"] for _, b in api.posts("/api/run")] == [{"tool": "host", "host": "hub", "key": "k2"}]


def test_case_taps_post_the_pages_bodies_and_say_the_answer(api, screen):
    api.cases[23] = case_detail(23, taps=["resolve", "expected", "dismiss"], expected_words="Mark this as expected on hub?")
    api.answers["/api/cases/23/resolve"] = (200, {"ok": True, "check": "still", "words": STILL})
    t = screen()
    t.until("2 things need you")
    t.press("down", "down", "down", "enter")    # case 23
    t.until("[1] Resolve  [2] Expected  [3] Dismiss")
    t.settle()
    t.press("2")
    t.until("Mark this as expected on hub?")
    t.press("n")
    t.until("[1] Resolve")
    assert api.posts() == []
    t.press("2")
    t.until("Mark this as expected on hub?")
    t.press("y")
    t.until("case 23: marked expected")    # hk's words
    t.press("1")
    t.until("case 23: still there: " + STILL)
    assert api.posts() == [("/api/cases/23/expected", {}), ("/api/cases/23/resolve", {})]
    api.answers["/api/cases/23/dismiss"] = (400, {"error": "a look case closes when its finding clears"})
    t.press("3")
    t.until("a look case closes when its finding clears")


def test_a_scouts_dismiss_takes_an_optional_reason(api, screen):
    api.cases[25] = case_detail(25, taps=["accept", "task", "dismiss"])
    t = screen()
    t.until("2 things need you")
    t.press(*["down"] * 8, "enter")    # case 25, the last row
    t.until("[1] Accept  [2] Make it a task  [3] Dismiss")
    t.settle()
    t.press("3")
    t.until("a reason, if you like")
    t.press(*"not now q")    # a q here is a letter
    t.press("enter")
    t.until("case 25: dismissed")
    assert api.posts() == [("/api/cases/25/dismiss", {"reason": "not now q"})]


def test_p_answers_a_waiting_prompt_from_the_whole_detail(api, screen):
    api.cases[24] = case_detail(24, agent={"state": "waiting", "prompts": [PROMPT]})
    t = screen()
    t.until("2 things need you")
    t.press("enter")    # the prompt's row opens its case
    t.until("p answers prompt 31.")
    t.press("p")
    t.until("a allow · d deny")
    t.press("a")
    t.until("Allowed.")
    t.press("p")
    t.until("a allow · d deny")
    t.press("d")
    t.until("a reason, if you like")
    t.press(*"use the log", "enter")
    t.until("Denied.")
    assert api.posts() == [("/api/prompts/31", {"allow": True}), ("/api/prompts/31", {"allow": False,
                                                                                       "message": "use the log"})]
    api.answers["/api/prompts/31"] = (410, {"error": "this prompt was already answered or is no longer waiting"})
    t.press("p")
    t.until("a allow · d deny")
    t.press("a")
    t.until("this prompt was already answered or is no longer waiting")    # the server's words, not a shorter guess


def test_a_finding_cards_heading_is_wrapped_with_the_rest_and_keeps_the_host_and_age():
    st = status()
    for card in st["cards"]:
        card["title"] = "Disk usage and free space by filesystem"
    lines = tui.finding_lines(st["findings"][0], st, 30)
    assert all(term.vwidth(t) <= 30 for t, _ in lines)
    text = "".join(t for t, _ in lines)
    assert "Disk usage and free space by filesystem · hub · 2m ago" in text    # the section's age: NOW - 120 s


def _after_keys(t, api, case, *keys):
    """Presses `keys` and then Esc, which goes back to the case and so reads it again: the read that follows proves the
    keys were handled, and a request they started has gone out by then. A barrier, not a pause."""
    before = api.gets("/api/cases/%d" % case)
    t.press(*keys, "esc")
    t.until("p answers prompt")
    t.wait_for_get(api, "/api/cases/%d" % case, before + 1)


@pytest.mark.parametrize("kw,says", [(dict(differs=True, allow_why="what would run differs from what you read"),
                                      "what would run differs"), (dict(cut=True), "")])
def test_a_prompt_the_server_calls_cut_or_different_offers_only_deny(api, screen, kw, says):
    api.cases[24] = case_detail(24, agent={"state": "waiting", "prompts": [dict(PROMPT, **kw)]})
    t = screen()
    t.until("2 things need you")
    t.press("enter")
    t.until("p answers prompt 31.")
    t.press("p")
    t.until("d deny")
    assert "a allow" not in t.frame() and says in t.frame()
    _after_keys(t, api, 24, "a")
    assert api.posts() == []


def test_a_question_shows_its_text_and_p_says_how_to_answer_it(api, screen):
    q = dict(PROMPT, id=33, kind="question", tool="AskUserQuestion", say="Claude asks", shown="", questions=[
        {"question": "Which disk?", "options": [{"label": "sda"}, {"label": "sdb", "description": "the new one"}]}])
    api.cases[24] = case_detail(24, agent={"state": "waiting", "prompts": [q]})
    t = screen()
    t.until("2 things need you")
    t.press("enter")
    t.until("Which disk? (pick one)")
    assert "sdb: the new one" in t.frame() and "hk prompt 33 answer <label>" in t.frame()
    t.press("p")
    t.until("Answer a question with hk prompt 33 answer <label>")
    t.pump(0.3)
    assert api.posts() == [] and "a allow" not in t.frame()


def test_p_answers_the_prompt_of_the_row_that_opened_the_case(api, screen):
    two = [dict(PROMPT, cut=True), dict(PROMPT, id=32, shown="rm -rf /tmp/x", cut=True)]
    api.status["agent"]["prompts"] = two
    api.cases[24] = case_detail(24, agent={"state": "waiting", "prompts": [
        PROMPT, dict(PROMPT, id=32, shown="rm -rf /tmp/x")]})
    t = screen()
    t.until("2 things need you")
    t.press("down", "enter")    # the second prompt's row
    t.until("p answers prompt 32.")
    t.press("p")
    t.until("prompt 32 on case 24")
    assert "rm -rf /tmp/x" in t.frame() and "nvidia-smi" not in t.frame()
    t.press("a")
    t.until("Allowed.")
    assert api.posts() == [("/api/prompts/32", {"allow": True})]


def test_a_long_prompt_says_it_is_cut_and_pages_to_its_last_line(api, screen):
    shown = "\n".join("line %d" % i for i in range(1, 62))    # 61 lines on 24 rows
    api.cases[24] = case_detail(24, agent={"state": "waiting", "prompts": [dict(PROMPT, shown=shown)]})
    t = screen(rows=24)
    t.until("2 things need you")
    t.press("enter")
    t.until("Claude Code: waiting")
    assert re.search(r"… \d+ more lines", t.frame())    # the case's body is cut: it says so
    t.press("p")
    t.until("a allow · d deny")
    first = t.frame()
    assert re.search(r"… \d+ more lines", first) and "line 1\r" in first and "line 61" not in first
    t.press("pgdn")
    t.until(lambda f: "line 1\r" not in f and "line 21" in f)    # a page is the 21 rows the marker leaves
    t.press("pgdn", "pgdn")
    t.until("line 61")
    assert "more lines" not in t.frame()    # the end has nothing below it
    t.press("pgup")
    t.until("more lines")
    t.press("home")
    t.until("line 1\r")


def test_a_note_dismiss_the_server_answers_as_closed_already_says_so(api, screen):
    api.answers["/api/cases/22/dismiss"] = (200, {"ok": True, "already": True, "closed": "settled by owl"})
    t = screen()
    t.until("2 things need you")
    t.press(*["down"] * 5, "enter")
    t.until("[1] Dismiss  [2] Open case 22")
    t.settle()
    t.press("1")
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
    t.settle()
    t.press("1")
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
    t.settle()
    t.press("1")
    t.until("Restart smbd on hub?")
    t.press("y")
    t.until("Failed: exit 1: boom")
    assert "From now on, on hub: restart smbd, at most once a day." in t.frame()
    assert "Resume auto-fix: on the page, or hk safe approve 5" in t.frame()


# -- keys that were not typed for the frame they act on ---------------------------------------------------

def test_keys_read_together_never_act_on_a_view_that_was_not_drawn(api, screen):
    api.tools = [{"name": "journal", "title": "Journal", "order": 1, "hosts": ["hub"],
                  "params": {"since": {"type": "text", "default": "1h", "choices": [], "description": ""}}}]
    api.cases[24] = case_detail(24, agent={"state": "waiting", "prompts": [PROMPT]})
    api.cases[25] = case_detail(25, taps=["accept", "task", "dismiss"])
    t = screen()
    t.until("2 things need you")
    t.press("down", "enter")    # a finding: "1y" in one write opens its confirm, which y then never answers
    t.until("[1] Restart smbd")
    t.settle()
    t.send("1y")
    t.until("Restart smbd on hub?")
    t.pump(0.5)
    assert api.posts("/api/run") == []
    t.press("esc")
    t.until("[1] Restart smbd")
    t.press("esc")
    t.until("2 things need you")
    t.press("t")    # two lines pasted: the second Enter is for a form that was not drawn
    t.until("> journal · reads · Journal")
    t.send("\r\r")
    t.until("Run Journal on hub")
    t.pump(0.5)
    assert api.posts() == [] and "Done." not in t.frame()
    t.press("esc")
    t.until("> journal")
    t.press("esc")
    t.until("2 things need you")
    t.press("g", "enter")    # the prompt row: "pa" in one write opens the prompt, which a then never allows
    t.until("p answers prompt 31.")
    t.send("pa")
    t.until("a allow · d deny")
    t.pump(0.5)
    assert api.posts() == []
    t.press("esc")
    t.until("p answers prompt 31.")
    t.press("esc")
    t.until("2 things need you")
    t.press("G", "enter")    # a typed line pasted with its Enter and a q behind it: the q is not a quit
    t.until("[3] Dismiss")
    t.settle()
    t.press("3")
    t.until("a reason, if you like")
    t.send("not now\rq")
    t.until("case 25: dismissed")
    t.pump(0.3)
    assert t.p.poll() is None and api.posts() == [("/api/cases/25/dismiss", {"reason": "not now"})]


def test_a_key_typed_while_a_view_loads_is_dropped_before_its_frame_shows(api, screen):
    api.cases[24] = case_detail(24, agent={"state": "waiting", "prompts": [PROMPT]})
    api.delays["/api/cases/24"] = 2.0
    t = screen()
    t.until("2 things need you")
    t.press("enter")    # the prompt's row: its case's read blocks for 2 s
    t.wait_for_get(api, "/api/cases/24")
    t.press("p")    # typed meanwhile, for the list that is still on screen: it must not open a prompt it never saw
    t.until("p answers prompt 31.")
    t.pump(0.6)
    assert "d deny" not in t.frame() and api.posts() == []
    t.press("p")    # a key typed after the frame is the user's
    t.until("a allow · d deny")


def test_a_key_typed_while_a_confirms_words_load_is_dropped_too(api, screen):
    """The confirm's words come from /api/tools, read before the confirm is drawn: a y typed meanwhile is not an answer."""
    api.tools = [{"name": "unit-restart", "description": "Restarts a unit."}]
    api.delays["/api/tools"] = 2.0
    t = screen()
    t.until("2 things need you")
    t.press("down", "enter")
    t.until("[1] Restart smbd")
    t.settle()
    before = api.gets("/api/tools")
    t.press("1")
    t.wait_for_get(api, "/api/tools", before + 1)
    t.press("y")    # typed for a confirm nobody has seen yet
    t.until("Restart smbd on hub?")
    t.pump(0.6)
    assert api.posts("/api/run") == [] and "Restart smbd on hub?" in t.frame()
    t.press("y")
    t.until("Done.")


def test_a_number_typed_while_a_case_loads_taps_nothing(api, screen):
    api.cases[23] = case_detail(23, taps=["resolve", "dismiss"])
    api.delays["/api/cases/23"] = 2.0
    t = screen()
    t.until("2 things need you")
    t.press("down", "down", "down", "enter")
    t.wait_for_get(api, "/api/cases/23")
    t.press("1")
    t.until("[1] Resolve  [2] Dismiss")
    t.pump(1.0)    # its frame is not new any more, and the number was dropped: nothing was resolved
    assert api.posts() == []


def test_look_into_it_posts_the_finding_and_opens_its_case(api, screen):
    api.answers["/api/ask"] = (202, {"case": 23})
    t = screen()
    t.until("2 things need you")
    t.press("down", "enter")
    t.until("[2] Look into it")
    t.settle()
    t.press("2")
    t.until("case 23 · hub · look")
    assert api.posts() == [("/api/ask", {"finding": 11})]


def test_a_notes_dismiss_posts_its_cases(api, screen):
    t = screen()
    t.until("2 things need you")
    t.press(*["down"] * 5, "enter")    # the capture's note
    t.until("[1] Dismiss  [2] Open case 22")
    t.settle()
    t.press("1")
    t.until("case 22: dismissed")
    assert api.posts() == [("/api/cases/22/dismiss", {})]


def test_the_tools_form_runs_with_the_pages_payload_and_confirms_a_change(api, screen):
    api.tools = [{"name": "unit-restart", "title": "Restart a unit", "order": 2, "changes": True, "hosts": "any",
                  "params": {"unit": {"type": "text", "default": None, "choices": [], "description": "a unit"}}},
                 {"name": "journal", "title": "Journal", "order": 1, "hosts": ["hub"],
                  "params": {"since": {"type": "text", "default": "1h", "choices": [], "description": ""}}}]
    t = screen()
    t.until("2 things need you")
    t.press("t")
    t.until("> journal · reads · Journal")    # the page's order
    t.press("enter")
    t.until("Run Journal on hub")
    t.press("backspace", "backspace", "2", "d", "enter")
    t.until("Done.")
    t.press("esc")
    t.until("↑↓ field")
    t.press("esc")
    t.until("↑↓ move · Enter fill and run")
    t.press("down", "enter")
    t.until("one of: hub, gpu1, vm1")    # "any": every host
    t.press(*"gpu1", "down", *"smbd", "enter")
    t.until("Run unit-restart on gpu1 with unit=smbd?")
    t.press("y")
    t.until("Done.")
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


@pytest.mark.parametrize("state,command", [("idle", ["sh", "-c", RESUME]), ("running", ["hk", "ask", "--case", "23"])])
def test_o_opens_a_new_zellij_tab_inside_zellij(api, screen, state, command):
    api.cases[23] = case_detail(23, agent={"state": state, "session": "s", "resume_cmd": RESUME})
    args = _fake_zellij(api.base)
    path = "%s:%s" % (api.base / "bin", os.environ.get("PATH", ""))
    t = screen(env={"ZELLIJ": "0", "PATH": path, "SHELL": "/made/up/shell"})
    t.until("2 things need you")
    t.press("down", "down", "down", "enter")
    t.until("o opens it in a new tab.")
    t.press("o")
    t.until("Opened in a new tab:")
    # the tab's command runs in the user's own interactive shell, not in the zellij server's environment
    assert args.read_text().splitlines() == ["action", "new-tab", "--name", "case 23", "--", "/made/up/shell", "-ic",
                                             shlex.join(command)]
    assert api.posts() == []


@pytest.mark.parametrize("state,words", [("idle", "cd /var/lib/housekeepd/agent && claude --resume"),
                                         ("running", "hk ask --case 23")])
def test_o_outside_zellij_shows_the_command_and_runs_nothing(api, screen, state, words):
    api.cases[23] = case_detail(23, agent={"state": state, "session": "s", "resume_cmd": RESUME})
    args = _fake_zellij(api.base)    # on the PATH, and it must not be called
    t = screen(env={"PATH": "%s:%s" % (api.base / "bin", os.environ.get("PATH", ""))})
    t.until("2 things need you")
    t.press("down", "down", "down", "enter")
    t.until("o opens it in a new tab.")
    t.press("o")
    t.until("In a terminal: " + words)
    t.pump(0.5)
    assert not args.exists()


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


# -- pasted text is text, never keys ------------------------------------------------------------------------

MARKED = "ab" + tui.PASTE_START + "see 2\r\ny\x1b[2J\x1b[A1q" + tui.PASTE_END + "c"
MARKED_KEYS = ["a", "b", tui.Paste("see 2\r\ny\x1b[2J\x1b[A1q"), "c"]


@pytest.mark.parametrize("cut", range(len(MARKED) + 1))
def test_a_paste_is_one_item_however_the_reads_cut_it(monkeypatch, cut):
    """A writer thread cuts the bytes in two writes at every offset, marks included; the reader takes what it gets."""
    monkeypatch.setattr(tui, "ESC_WAIT_S", 10)    # a cut-off mark waits for its rest: the time a loaded host may need
    r, w = os.pipe()
    wake_r, wake_w = os.pipe()

    def write():
        for chunk in (MARKED[:cut], MARKED[cut:]):
            if chunk:
                os.write(w, chunk.encode())
                time.sleep(0.01)
    writer = threading.Thread(target=write)
    keys, got = tui.Keys(r, wake_r), []
    try:
        writer.start()
        end = time.monotonic() + 30
        while time.monotonic() < end and (writer.is_alive() or len(got) < len(MARKED_KEYS)):
            got += keys.read(0.3)
        writer.join()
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


def test_a_paste_that_began_before_a_views_first_frame_is_dropped_whole():
    r, w = os.pipe()
    wake_r, wake_w = os.pipe()
    keys = tui.Keys(r, wake_r)
    try:
        os.write(w, (tui.PASTE_START + "1y\r").encode())    # typed while the view loaded: its end comes after the frame
        keys.drop()
        os.write(w, ("more" + tui.PASTE_END + "x").encode())
        assert keys.read(5) == ["x"]
        os.write(w, b"typed")
        keys.drop()
        os.write(w, b"y")
        assert keys.read(5) == ["y"]
    finally:
        for fd in (r, w, wake_r, wake_w):
            os.close(fd)


def test_a_field_takes_pasted_text_with_line_breaks_as_spaces_and_no_control_characters():
    assert tui.paste_text("a\r\nb\rc\nd\te\x1b[2Jf\x00g") == "a b c d e[2Jfg"


PASTED = "see 2 lines below\r\n1 yes please\r\ny\r\n1\ry\rq\r\n"    # digits, Enter, y and q: all of it acts if typed


def test_pasted_text_posts_nothing_and_answers_no_confirm(api, screen):
    api.tools = [{"name": "unit-restart", "title": "Restart a unit", "changes": True, "hosts": ["hub"],
                  "params": {"unit": {"type": "text", "default": None, "choices": [], "description": "a unit"}}}]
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
    t.settle()
    t.paste(PASTED)
    t.until(tui.PASTE_DROPPED)
    assert "Restart smbd on hub?" not in t.frame() and "[1] Restart smbd" in t.frame()
    t.press("esc")
    t.until("2 things need you")
    t.press("down", "down", "enter")    # a case
    t.until("[1] Resolve  [2] Dismiss")
    t.settle()
    t.paste(PASTED)
    t.until(tui.PASTE_DROPPED)
    assert "[1] Resolve  [2] Dismiss" in t.frame() and "Resolve" not in t.frame().split("[1]")[0]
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
    t.pump(0.3)
    assert api.posts() == []
    t.press("n")
    t.press("esc")
    t.until("↑↓ move · Enter fill and run")
    t.press("esc")
    t.until("2 things need you")
    t.press("q")
    assert t.ended() == 0 and _restored(t) and tui.PASTE_OFF + cli.WATCH_OFF + tui.ALT_OFF in t.out.decode(errors="replace")
    assert api.posts() == []


def test_a_large_paste_split_across_reads_posts_nothing_and_answers_no_confirm(api, screen):
    api.tools = [{"name": "unit-restart", "title": "Restart a unit", "changes": True, "hosts": ["hub"],
                  "params": {"unit": {"type": "text", "default": None, "choices": [], "description": "a unit"}}}]
    log = "1 yes please\r\ny\r\n" * 6000    # 100 KB: more than a pty holds, so the TUI reads it in pieces
    t = screen()
    t.until("2 things need you")
    t.press("down", "enter")
    t.until("[1] Restart smbd")
    t.settle()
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
    t.until("1 yes please")    # the end of the field shows, where the cursor is
    t.pump(0.3)
    assert "Run unit-restart on hub" not in t.frame() and api.posts() == []
    t.press("esc")    # Esc goes back, and the field's text is never sent
    t.until("↑↓ move · Enter fill and run")
    assert api.posts() == []


def test_a_confirm_that_is_not_a_typed_line_drops_a_paste_and_a_typed_line_takes_it(api, screen):
    api.tools = [{"name": "unit-restart", "description": "Restarts a unit."}]
    t = screen()
    t.until("2 things need you")
    t.press("down", "enter")
    t.until("[1] Restart smbd")
    t.settle()
    t.press("1")
    t.until("Restart smbd on hub?")
    t.paste("y\r\ny")    # the y in it is no answer
    t.until(tui.PASTE_DROPPED)
    t.pump(0.3)
    assert api.posts("/api/run") == [] and "Restart smbd on hub?" in t.frame()
    t.press("n")
    t.press("esc")
    t.until("2 things need you")
    api.cases[25] = case_detail(25, taps=["accept", "task", "dismiss"])
    t.press("G", "enter")
    t.until("[3] Dismiss")
    t.settle()
    t.press("3")
    t.until("a reason, if you like")
    t.paste("not now\rand q\r")    # a typed line: the text, the breaks spaces; the Enters in it send nothing
    t.until("> not now and q _")
    assert api.posts() == []
    t.press("enter")
    t.until("case 25: dismissed")
    assert api.posts() == [("/api/cases/25/dismiss", {"reason": "not now and q"})]


# -- smaller rules ---------------------------------------------------------------------------------------------

def test_d_while_an_answer_is_on_its_way_is_ignored():
    pushed = []
    app = type("App", (), {"push": lambda self, view: pushed.append(view)})()
    view = tui.PromptView(None, PROMPT)
    view.busy = True    # Allow was just pressed: a deny typed now would be lost
    view.key(app, "d")
    assert pushed == []
    view.busy = False
    view.key(app, "d")
    assert len(pushed) == 1 and isinstance(pushed[0], tui.AskView)


def test_a_prompt_in_a_pane_one_row_tall_for_its_command_shows_the_cut():
    view = tui.PromptView(None, dict(PROMPT, shown="\n".join("echo %d" % i for i in range(5))))
    lines = [t for t, _ in view.frame(None, 60, 3)]    # the head, one row for the body, the keys
    assert len(lines) == 3 and re.fullmatch(r"… \d+ more lines", lines[1]) and lines[2].startswith("a allow")


def test_a_run_whose_stream_ends_with_no_result_says_so(api, screen):
    """The server closed the stream before its last line, the one with the result: hk run exits 3 with these words."""
    api.tools = [{"name": "unit-restart", "description": "Restarts a unit."}]
    api.run_done = None
    t = screen()
    t.until("2 things need you")
    t.press("down", "enter")
    t.until("[1] Restart smbd")
    t.settle()
    t.press("1")
    t.until("Restart smbd on hub?")
    t.press("y")
    t.until("housekeepd closed the connection before the run finished")    # hk run's words
    assert "Done." not in t.frame() and "smbd is active" in t.frame()    # what arrived is shown


def test_hk_run_whose_stream_ends_with_no_result_exits_3_with_the_same_words(api):
    api.run_done = None
    r = subprocess.run([sys.executable, str(HK / "bin" / "hk"), "--socket", api.sock, "--token-file", api.token_file,
                        "run", "unit-restart", "--host", "hub"], capture_output=True, text=True, timeout=60,
                       stdin=subprocess.DEVNULL)
    assert r.returncode == 3 and "smbd is active" in r.stdout
    assert r.stderr == "hk: housekeepd closed the connection before the run finished\n"

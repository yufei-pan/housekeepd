"""hkcore/tui.py, `hk tui`: its screens as functions of status fixtures shaped as Engine.status sends them, what each
action posts (the page's payloads), and keys driven through a pty against a fake API on a Unix socket."""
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
    lines = [t for t, _ in tui.list_lines(st, rows, 8, 100, 8)]
    assert any(t.startswith("> 9 ") for t in lines) and lines[0] == "2 things need you · 1 note"


def test_a_long_title_is_cut_its_case_tag_kept_and_control_characters_replaced():
    st = status()
    st["findings"][1]["text"] = "evil \x1b[2J title " + "x" * 200
    lines = [t for t, _ in tui.list_lines(st, tui.rows_of(st), 0, 60, 30)]
    row = next(t for t in lines if " 3 " in t[:5])
    assert row.endswith("… [case 21]") and term.vwidth(row) <= 60 and "\x1b" not in row and "�" in row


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


@pytest.mark.parametrize("verb,answer,words", [
    ("resolve", {"ok": True, "closed": "resolved by you"}, "Resolved."),
    ("resolve", {"ok": True, "already": True, "closed": "fixed"}, "Closed already: fixed"),
    ("resolve", {"ok": True, "check": "still", "words": "still there: smbd failed"}, "still there: smbd failed."),
    ("resolve", {"ok": True, "check": "fixed", "words": "gone", "closed": "fixed"}, "gone. Closed: fixed."),
    ("noise", {"ok": True, "note": "smbd restarts are noise"}, "Added to the notes for hub: smbd restarts are noise"),
    ("accept", {"ok": True}, "Accepted: each change takes a tap."), ("accept", {"ok": True, "already": True},
                                                                      "Accepted already."),
    ("dismiss", {"ok": True}, "Done."), ("expected", {"ok": True}, "Done.")])
def test_a_taps_answer_in_the_pages_words(verb, answer, words):
    assert tui.tap_words(verb, answer, case_detail(23)) == words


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


def test_a_waiting_prompt_shows_whole_in_its_case():
    c = case_detail(24, agent={"state": "waiting", "prompts": [PROMPT]})
    lines = [t for t, _ in tui.agent_lines(c)]
    assert lines[0] == "Claude Code: waiting" and "p answers it." in lines
    assert any("nvidia-smi -q" in t for t in lines)


@pytest.mark.parametrize("state", tui.TURN_STATES)
def test_o_follows_a_turn_that_is_going(state):
    argv, words = tui.open_command(24, {"state": state, "resume_cmd": RESUME})
    assert argv == ["hk", "ask", "--case", "24"] and words == "hk ask --case 24"
    assert tui.tab_argv(24, argv) == ["zellij", "action", "new-tab", "--name", "case 24", "--", "hk", "ask", "--case",
                                      "24"]


@pytest.mark.parametrize("state", ["idle", ""])
def test_o_opens_the_conversation_itself_between_turns(state):
    argv, words = tui.open_command(23, {"state": state, "resume_cmd": RESUME})
    assert argv == ["sh", "-c", RESUME] and words == RESUME
    assert tui.tab_argv(23, argv)[-3:] == ["sh", "-c", RESUME]
    assert tui.open_command(23, {"state": state, "resume_cmd": ""}) == (None, "No conversation on case 23 yet.")
    assert tui.open_command(23, None) == (None, "No conversation on case 23 yet.")


def test_a_questions_answers_are_shaped_as_the_pages():
    qs = [{"question": "Which?", "options": [{"label": "a"}, {"label": "b"}]},
          {"question": "Any?", "multiSelect": True, "options": [{"label": "x"}, {"label": "y"}, {"label": "z"}]},
          {"question": "Words?", "options": [{"label": "p"}]}]
    assert tui.question_answers(qs, [["b"], ["z", "x"], []], [None, None, " my own "]) == {
        "Which?": "b", "Any?": ["x", "z"], "Words?": {"text": " my own "}}


@pytest.mark.parametrize("done,words", [
    ({"exit": 0, "wall_s": 1.25}, ("Done in 1.2 s.", False)),
    ({"exit": 1, "wall_s": 1.0, "reason": "exit 1: boom"}, ("Failed (exit 1): exit 1: boom.", True)),
    ({"exit": None, "timed_out": True, "wall_s": 30.0}, ("Timed out after 30.0 s.", True)),
    ({"unreachable": True, "reason": "ssh: no route"}, ("Host unreachable: ssh: no route.", True)),
    (None, ("The run ended without a result (connection lost?).", True))])
def test_a_runs_end_in_the_pages_words(done, words):
    assert tui.done_text(done) == words


def test_keys():
    assert tui.parse_keys("\x1b[A\x1b[Bjk\r\x1b") == ["up", "down", "j", "k", "enter", "esc"]
    assert tui.parse_keys("\x1bOA\x1b[5~\x1b[6~\x7f\x15\t\x1b[Z") == ["up", "pgup", "pgdn", "backspace", "ctrl-u", "tab",
                                                                      "backtab"]
    assert tui.parse_keys("\x1bq") == ["esc", "q"]    # Esc then q: never a sequence
    assert tui.parse_keys("\x1b[I\x1b[<0;3;4M\x01é") == ["é"]    # a focus or mouse report, a control: nothing
    assert tui._PARTIAL.search("\x1b") and tui._PARTIAL.search("x\x1b[1") and not tui._PARTIAL.search("\x1b[A")


def test_hard_wrap_loses_and_folds_nothing():
    text = "a  b" + "x" * 30 + "  |  " + "日本" * 5
    pieces = tui.hard_wrap([(text, "dim")], 7)
    assert "".join(p for p, _ in pieces) == text and all(term.vwidth(p) <= 7 for p, _ in pieces)
    assert {s for _, s in pieces} == {"dim"} and tui.hard_wrap([("", None)], 5) == [("", None)]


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
        self.status, self.tools, self.requests, self.answers = status(), [], [], {}
        self.cases = {cid: case_detail(cid) for cid in (21, 22, 23, 24, 25, 26)}
        self.run_lines = ["## Restarted\n", "smbd is active\n"]
        self.run_done = {"exit": 0, "wall_s": 0.4, "run_id": 5}

    def posts(self, path=None):
        with self.lock:
            return [(p, b) for m, p, b in self.requests if m == "POST" and (path is None or p == path)]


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
        self.p = subprocess.Popen([sys.executable, str(HK / "bin" / "hk"), "--socket", api.sock, "--token-file",
                                   api.token_file, "tui"], stdin=self.slave, stdout=self.slave, stderr=self.slave,
                                  env={**clean, **(env or {})}, close_fds=True)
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
                                   "backspace": b"\x7f"}.get(k, k.encode()))
            self.pump(0.15 if k == "esc" else 0.05)    # an Esc waits ESC_WAIT_S for an arrow key's bytes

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
    t.press("1")
    t.until("Restart smbd on hub?")
    assert "Restarts a unit." in t.frame()
    t.press("n")
    t.until("[1] Restart smbd")
    t.press("1")
    t.until("Restart smbd on hub?")
    assert api.posts("/api/run") == []    # a no ran nothing
    t.press("y")
    t.until("Done in 0.4 s.")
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
    t.press("1")
    t.until("Restart smbd on hub?")
    t.press("y")
    t.until("Done in")
    assert [b["for"] for _, b in api.posts("/api/run")] == [{"tool": "host", "host": "hub", "key": "k2"}]


def test_case_taps_post_the_pages_bodies_and_say_the_answer(api, screen):
    api.cases[23] = case_detail(23, taps=["resolve", "expected", "dismiss"], expected_words="Mark this as expected on hub?")
    api.answers["/api/cases/23/resolve"] = (200, {"ok": True, "check": "still", "words": "still there: 2 sectors"})
    t = screen()
    t.until("2 things need you")
    t.press("down", "down", "down", "enter")    # case 23
    t.until("[1] Resolve  [2] Expected  [3] Dismiss")
    t.press("2")
    t.until("Mark this as expected on hub?")
    t.press("n")
    t.until("[1] Resolve")
    assert api.posts() == []
    t.press("2")
    t.until("Mark this as expected on hub?")
    t.press("y")
    t.until("Done.")
    t.press("1")
    t.until("still there: 2 sectors.")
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
    t.press("3")
    t.until("a reason, if you like")
    t.press(*"not now q")    # a q here is a letter
    t.press("enter")
    t.until("Dismissed.")
    assert api.posts() == [("/api/cases/25/dismiss", {"reason": "not now q"})]


def test_p_answers_a_waiting_prompt_from_the_whole_detail(api, screen):
    api.cases[24] = case_detail(24, agent={"state": "waiting", "prompts": [PROMPT]})
    t = screen()
    t.until("2 things need you")
    t.press("enter")    # the prompt's row opens its case
    t.until("p answers it.")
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
    api.answers["/api/prompts/31"] = (410, {"error": "that prompt isn't waiting any more"})
    t.press("p", "a")
    t.until("already answered")


def test_a_prompt_whose_command_differs_offers_only_deny(api, screen):
    api.cases[24] = case_detail(24, agent={"state": "waiting", "prompts": [dict(
        PROMPT, differs=True, allow_why="what would run differs from what you read")]})
    t = screen()
    t.until("2 things need you")
    t.press("enter", "p")
    t.until("d deny")
    assert "a allow" not in t.frame() and "what would run differs" in t.frame()
    t.press("a")
    t.pump(0.5)
    assert api.posts() == []


def test_a_question_is_answered_as_the_page_answers_it(api, screen):
    q = dict(PROMPT, kind="question", tool="AskUserQuestion", say="Claude asks", shown="", questions=[
        {"question": "Which disk?", "options": [{"label": "sda"}, {"label": "sdb", "description": "the new one"}]},
        {"question": "Which checks?", "multiSelect": True, "options": [{"label": "smart"}, {"label": "fsck"}]},
        {"question": "Anything else?", "options": [{"label": "no"}]}])
    api.cases[24] = case_detail(24, agent={"state": "waiting", "prompts": [q]})
    t = screen()
    t.until("2 things need you")
    t.press("enter", "p")
    t.until("Which disk? (pick one)")
    t.press("2")
    t.until("Which checks? (pick any)")
    t.press("enter")
    t.until("Still to answer")
    t.press("2", "1", "enter")
    t.until("Anything else?")
    t.press("o")
    t.until("Your own words for: Anything else?")
    t.press(*"keep sdb", "enter")
    t.until("Sent.")
    assert api.posts() == [("/api/prompts/31", {"allow": True, "answers": {
        "Which disk?": "sdb", "Which checks?": ["smart", "fsck"], "Anything else?": {"text": "keep sdb"}}})]


def test_look_into_it_posts_the_finding_and_opens_its_case(api, screen):
    api.answers["/api/ask"] = (202, {"case": 23})
    t = screen()
    t.until("2 things need you")
    t.press("down", "enter")
    t.until("[2] Look into it")
    t.press("2")
    t.until("case 23 · hub · look")
    assert api.posts() == [("/api/ask", {"finding": 11})]


def test_a_notes_dismiss_posts_its_cases(api, screen):
    t = screen()
    t.until("2 things need you")
    t.press(*["down"] * 5, "enter")    # the capture's note
    t.until("[1] Dismiss  [2] Open case 22")
    t.press("1")
    t.until("Dismissed.")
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
    t.until("Done in")
    t.press("esc", "esc", "down", "enter")
    t.until("one of: hub, gpu1, vm1")    # "any": every host
    t.press(*"gpu1", "down", *"smbd", "enter")
    t.until("Run unit-restart on gpu1 with unit=smbd?")
    t.press("y")
    t.until("Done in")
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
    t = screen(env={"ZELLIJ": "0", "PATH": "%s:%s" % (api.base / "bin", os.environ.get("PATH", ""))})
    t.until("2 things need you")
    t.press("down", "down", "down", "enter")
    t.until("o opens it in a new tab.")
    t.press("o")
    t.until("Opened in a new tab:")
    assert args.read_text().splitlines() == ["action", "new-tab", "--name", "case 23", "--"] + command
    assert api.posts() == []


def test_o_outside_zellij_shows_the_command(api, screen):
    api.cases[23] = case_detail(23, agent={"state": "idle", "session": "s", "resume_cmd": RESUME})
    t = screen()
    t.until("2 things need you")
    t.press("down", "down", "down", "enter")
    t.until("o opens it in a new tab.")
    t.press("o")
    t.until("In a terminal: cd /var/lib/housekeepd/agent && claude --resume")


@pytest.mark.parametrize("how", ["q", "ctrl-c", "sigterm"])
def test_the_terminal_comes_back(api, screen, how):
    t = screen()
    t.until("2 things need you")
    assert not t.cooked()
    if how == "q":
        t.press("q")
    elif how == "ctrl-c":
        t.p.send_signal(signal.SIGINT)
    else:
        t.p.send_signal(signal.SIGTERM)
    assert t.ended() == 0 and _restored(t)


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
    t = screen()
    t.until("2 things need you")
    t.out = b""
    t.p.send_signal(signal.SIGTSTP)
    t.pump(0.5)
    stopped = Path("/proc/%d/stat" % t.p.pid).read_text().rsplit(")", 1)[1].split()[0] == "T"
    if stopped:    # its group may be orphaned under the test runner: then the kernel drops the stop, and it goes on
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

"""AgentRunner drives the real Claude Code CLI: one conversation per case, one process per conversation at a time
(docs/design.md, Running Claude Code).

A spawn writes `running` first, so anything that arrives while the process starts waits in its outbox. A reader thread
turns the stream into timeline lines and `live`. At a `result` with nothing left to do, a short grace starts; when it
runs out stdin closes and the state is `closing`. A message then is held in the store and starts `--resume` at exit, so
two processes never share a session.

Locks: the engine's, the CaseBook's, this runner's, the store's, in that order. This runner's lock is a leaf: under it
only memory and the store are touched, never the CaseBook, a pipe or Popen. Each process has its own write lock, which
is never taken while holding this runner's: they meet only when the process is gone, in `_finish`."""
from collections import deque
import io
import json
import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import threading
import time
import traceback
import uuid

from hkcore import agentrules, scrub, triage
from hkcore.blocks import one_line, strip_spans
from hkcore.notify import clean_text

CLOSE_GRACE_S = 1.0    # after a result: a message crossing it, or the CLI's next turn, keeps the process
STDERR_KEEP = 4096    # bytes of a process's stderr kept for its failure line
LINE_MAX = 8 << 20    # a longer line from the CLI is dropped to its newline
WHY_MAX = 200    # characters of `agent_why`
LABEL_MAX = 200    # characters of a tool's argument on its line, Bash's command apart
STDERR_WAIT_S = 1.0    # for the last of stderr once the process is gone
KILL_WAIT_S = 1.0
STRICT_MODE = "default"
HOLDING_STATES = ("queued", "limited")    # no process, but one is due: words wait, a no-words start has nothing to do
LABEL_FIELDS = ("file_path", "path", "pattern", "query", "url", "description", "prompt")
NO_OUTPUT = "(no output: the turn ended)"
# What a failed --resume prints (stderr, and a result's errors). It counts only before any init of a --resume, where
# nothing but the CLI itself can have written it.
NO_SESSION = "No conversation found with session ID"


class AgentOff(RuntimeError):
    """Claude Code can't be run; the text says why (AgentRunner.off_reason)."""


def result_words(event):
    """The words of a result: `result` on a success, which may still be flagged is_error; every other subtype has no
    such key and carries `errors`."""
    if event.get("subtype") == "success":
        words = event.get("result")
        return words if isinstance(words, str) else ""
    errors = event.get("errors")
    return "; ".join(map(str, errors)) if isinstance(errors, list) else ""


def _good(event):
    return not event.get("is_error", event.get("subtype") != "success")


def _blocks(event):
    """The content blocks of an assistant or user event; a shape the stream doesn't promise has none."""
    message = event.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    return [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []


def _output_of(content):
    """A tool_result's content: text, or a list of text blocks."""
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ""
    return "\n".join(b["text"] for b in content if isinstance(b, dict) and isinstance(b.get("text"), str))


def _user_line(text, session):
    return {"type": "user", "message": {"role": "user", "content": text}, "parent_tool_use_id": None,
            "session_id": session}


def _held_of(case):
    return json.loads(case["agent_held"]) if case["agent_held"] else None


def _with_held(held, text, typed, at):
    """`agent_held` after one more message: appended after a blank line, typed if any was, `at` the first's."""
    if not held:
        return {"text": text, "typed": bool(typed), "at": at}
    return {"text": "%s\n\n%s" % (held["text"], text), "typed": bool(held["typed"] or typed), "at": held["at"]}


class _Process:
    """One spawn of the CLI. `outbox` holds (text, typed) until written; `sent` is every message it was given, so a
    --resume that turns out to have no session can pass them on."""

    def __init__(self, case_id, session, mode, resumed, words):
        self.case_id, self.session, self.mode, self.resumed = case_id, session, mode, resumed
        self.sent = [words]
        self.outbox = deque()
        self.write_lock = threading.RLock()
        self.popen = self.stdin = None
        self.reader = self.stderr_reader = None
        self.stderr = b""
        self.close_at = None    # when stdin closes, if nothing new happens first
        self.saw_init = False
        self.result = None    # the last result, until a new turn starts
        self.tasks = []    # background tasks, from the last background_tasks_changed
        self.tools = {}    # tool_use id -> {"text", "started"}, the tools with no result yet, in order
        self.live_text = ""


class AgentRunner:
    CLOSE_GRACE_S = CLOSE_GRACE_S
    STDERR_KEEP = STDERR_KEEP
    LINE_MAX = LINE_MAX

    def __init__(self, store, config, hosts, cases, notifier=None, *, clock=time.time):
        self.store, self.config, self.hosts, self.cases = store, config, list(hosts), cases
        self.notifier, self.clock = notifier, clock
        self._lock = threading.RLock()
        self._procs = {}    # case id -> its _Process, from the moment a spawn claims the case
        self._stop = None    # the daemon's stop event, from start()
        self._closed = threading.Event()

    @staticmethod
    def _log(what, exc):
        sys.stderr.write("housekeepd: %s: %s\n%s" % (what, exc, "".join(traceback.format_exception(exc))))

    # -- on or off -----------------------------------------------------------------------------------

    def _rules(self):
        """(settings JSON, system prompt) for a spawn, read fresh. RulesError when a file they need can't be used."""
        settings = agentrules.settings_for(self.config, self.hosts)
        return json.dumps(settings), agentrules.system_prompt(self.config, self.hosts)

    def off_reason(self):
        """"" when Claude Code can be run, else why it can't."""
        command = self.config.agent.command
        if not command:
            return "no [agent] command in the config"
        if not os.path.isabs(command):
            return "[agent] command %s is not an absolute path" % command
        if not (os.path.isfile(command) and os.access(command, os.X_OK)):
            return "[agent] command %s is not an executable file" % command
        try:
            self._rules()
        except agentrules.RulesError as e:
            return str(e)
        return ""

    def _require_on(self):
        reason = self.off_reason()
        if reason:
            raise AgentOff(reason)

    # -- the daemon's calls -----------------------------------------------------------------------------

    def start(self, stop):
        """Called once the web servers are up, since Claude's `hk` needs the socket."""
        self._stop = stop

    def tick(self, now):
        """Closes stdin of every process whose grace ran out."""
        due = []
        with self._lock:
            for proc in self._procs.values():
                if proc.close_at is not None and now >= proc.close_at:
                    proc.close_at = None
                    self.store.update_case(proc.case_id, agent_state="closing")
                    due.append(proc)
        for proc in due:
            self._close_stdin(proc)

    def close(self, timeout=2.0):
        """Ends the live processes and waits for their readers; nothing is written to the store from here on, so each
        case keeps the state it had."""
        self._closed.set()
        with self._lock:
            procs = [p for p in self._procs.values() if p.popen is not None]
        for proc in procs:
            self._signal(proc, signal.SIGTERM)
        deadline = time.monotonic() + timeout
        for proc in procs:
            proc.reader.join(max(0.0, deadline - time.monotonic()))
        for proc in procs:
            if proc.reader.is_alive():
                self._signal(proc, signal.SIGKILL)
                proc.reader.join(KILL_WAIT_S)

    @staticmethod
    def _signal(proc, sig):
        try:
            os.killpg(proc.popen.pid, sig)
        except OSError:    # it has gone
            pass

    # -- what the user and the rest of the daemon ask for -------------------------------------------------

    def _case(self, case_id):
        case = self.store.case(case_id)
        if case is None:
            raise LookupError("no case %r" % (case_id,))
        return case

    def ask(self, case_id, text, now):
        """Typed words, on a case or (None) on a new one; returns the case. ValueError for no words."""
        self._require_on()
        text = str(text)
        if not text.strip():
            raise ValueError("an ask needs text")
        cid = self._case(case_id)["id"] if case_id is not None else self.cases.open_ask(text, now)
        self.cases.add_agent_line(cid, now, "you", text)
        self.store.update_case(cid, agent_continued=0)
        self._deliver(cid, text, True, now)
        return cid

    def tell(self, case_id, text, now):
        """A message nobody typed, with its own text: delivered as `ask` is, but strict, and with no `you` line."""
        self._require_on()
        self._case(case_id)
        self._deliver(case_id, str(text), False, now)

    def look(self, case_id, now, *, push_result=False):
        """The no-words start: find out what happened. A live or queued turn makes it a no-op. `push_result` is taken
        now, and acted on once a turn's end can push."""
        self._require_on()
        with self._lock:
            case = self._case(case_id)
            if case_id in self._procs or case["agent_state"] in HOLDING_STATES:
                return
            proc = self._claim(case, "", self._mode(False))
        self._launch(proc, now)

    def _mode(self, typed):
        return self.config.agent.typed_mode if typed else STRICT_MODE

    def _deliver(self, case_id, text, typed, now):
        """By state: a live process's stdin; held while it closes, or for a queued or limited case (typed words don't
        wait there); otherwise a spawn. The test is the process, not the row: a row can outlive its process."""
        send = spawn = None
        with self._lock:
            case = self._case(case_id)
            proc = self._procs.get(case_id)
            if proc is not None and case["agent_state"] != "closing":
                proc.close_at = None
                proc.outbox.append((text, typed))
                send = proc
            elif proc is not None or (not typed and case["agent_state"] in HOLDING_STATES):
                held = _with_held(_held_of(case), text, typed, now)
                self.store.update_case(case_id, agent_held=json.dumps(held))
            else:
                spawn = self._claim(case, text, self._mode(typed))
        if send is not None:
            self._flush(send)
        if spawn is not None:
            self._launch(spawn, now)

    # -- a spawn ------------------------------------------------------------------------------------------

    def _claim(self, case, words, mode, *, fresh=False):
        """Under the lock: the case is `running`, and has a process that doesn't exist yet. From here a message waits
        in its outbox. `fresh`, or no session yet: a new session."""
        session = "" if fresh else case["agent_session"]
        proc = _Process(case["id"], session or str(uuid.uuid4()), mode, bool(session), words)
        self._procs[case["id"]] = proc
        self.store.update_case(case["id"], agent_state="running", agent_session=proc.session, agent_held=None,
                               agent_last="")
        return proc

    def _first_text(self, proc, now):
        """What a spawn's first line says: the words alone on a resume, the quoted case and the words on a new
        session."""
        words = "\n\n".join(w for w in proc.sent if w)
        if proc.resumed:
            return words or agentrules.NO_WORDS
        case = self._case(proc.case_id)
        return agentrules.first_message(case, triage.full_evidence(self.cases, case, now),
                                        self.store.lines(proc.case_id), words, now=now, zone=self.config.zone,
                                        known=self.config.secrets())

    def _argv(self, proc):
        settings, prompt = self._rules()
        return [self.config.agent.command, "-p", "--input-format", "stream-json", "--output-format", "stream-json",
                "--verbose", "--include-partial-messages", "--permission-prompt-tool", "stdio",
                "--resume" if proc.resumed else "--session-id", proc.session, "--permission-mode", proc.mode,
                "--settings", settings, "--append-system-prompt", prompt]

    def _env(self, proc):
        path = [*self.config.agent.path, os.environ.get("PATH", "")]
        return {**os.environ, "PATH": ":".join(p for p in path if p), "HK_CASE": str(proc.case_id), "HK_AGENT": "1",
                "HK_SOCKET": str(self.config.socket), "HK_TOKEN_FILE": str(self.config.cli_token)}

    def _launch(self, proc, now):
        """Starts the claimed process and writes its first line, then whatever came meanwhile. A process that can't
        start is a failure line, like one that dies at once: `ask` still answers with its case."""
        try:
            first = self._first_text(proc, now)
            argv = self._argv(proc)
            cwd = self.config.agent_cwd
            Path(cwd).mkdir(parents=True, exist_ok=True)
            self._say(proc, "agent", "started")
            popen = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     bufsize=0, cwd=cwd, env=self._env(proc), start_new_session=True)
        except Exception as e:
            self._say(proc, "agent", "couldn't start Claude Code: %s" % e)
            with self._lock:
                self._procs.pop(proc.case_id, None)
                self.store.update_case(proc.case_id, agent_state="idle", agent_last="failed")
            return
        name = "hk-agent-%d" % proc.case_id
        proc.reader = threading.Thread(target=self._read, args=(proc,), name=name, daemon=True)
        proc.stderr_reader = threading.Thread(target=self._read_stderr, args=(proc,), name=name, daemon=True)
        with proc.write_lock:    # held until the first line is out, so nothing overtakes it; the reader's end waits too
            proc.popen, proc.stdin = popen, popen.stdin
            proc.stderr_reader.start()
            proc.reader.start()
            self._write(proc, _user_line(first, proc.session))
            self._flush(proc)

    # -- stdin ----------------------------------------------------------------------------------------------

    def _write(self, proc, obj):
        """One JSON line to the process, under its write lock; False when it can't take it."""
        data = (json.dumps(obj) + "\n").encode()
        try:
            while data:
                data = data[proc.stdin.write(data):]
        except (OSError, ValueError, AttributeError):    # it has gone, or its stdin has closed
            return False
        return True

    def _flush(self, proc):
        """What waits in the outbox, in order. A line leaves it only once written, so `_finish` finds what didn't get
        through. Nothing is written before the process exists: `_launch` flushes then."""
        with proc.write_lock:
            while proc.stdin is not None and proc.outbox:
                text, _ = proc.outbox[0]
                if not self._write(proc, _user_line(text, proc.session)):
                    return
                proc.outbox.popleft()
                proc.sent.append(text)

    def _close_stdin(self, proc):
        """Write and then close loses nothing: the CLI still takes what was queued."""
        with proc.write_lock:
            self._flush(proc)
            self._drop_stdin(proc)

    @staticmethod
    def _drop_stdin(proc):
        with proc.write_lock:
            stdin, proc.stdin = proc.stdin, None
            if stdin is not None:
                try:
                    stdin.close()
                except OSError:
                    pass

    # -- the reader -------------------------------------------------------------------------------------------

    def _read(self, proc):
        """Every line to its handler until the process ends. Nothing on stdout can stop this: not noise, broken text,
        an oversized line nor an event in a shape nobody expected."""
        # readline on the unbuffered pipe itself would read one byte per call
        with io.BufferedReader(proc.popen.stdout, 1 << 16) as stream:
            while True:
                raw = stream.readline(self.LINE_MAX)
                if not raw:
                    break
                if len(raw) >= self.LINE_MAX and not raw.endswith(b"\n"):
                    while raw and not raw.endswith(b"\n"):
                        raw = stream.readline(self.LINE_MAX)
                    self._say(proc, "agent", "dropped a line from Claude Code over %d MiB" % (self.LINE_MAX >> 20))
                    continue
                try:
                    event = json.loads(raw.decode(errors="replace"))
                    if isinstance(event, dict):
                        self._on_event(proc, event)
                except (ValueError, RecursionError):
                    pass
                except Exception as e:    # one event never ends the conversation
                    self._log("reading case %d's stream" % proc.case_id, e)
        try:
            self._finish(proc)
        except Exception as e:
            self._log("ending case %d's process" % proc.case_id, e)

    def _read_stderr(self, proc):
        with proc.popen.stderr as stream:
            while chunk := stream.read(1 << 16):
                proc.stderr = (proc.stderr + chunk)[-self.STDERR_KEEP:]

    def _say(self, proc, kind, text, detail=None):
        if not self._closed.is_set():
            self.cases.add_agent_line(proc.case_id, self.clock(), kind, text, detail)

    def _on_event(self, proc, event):
        """Only what is listed here is read, by `.get`; the stream is full of other things. A subagent's events aren't
        the conversation: its parent's Agent tool line and result are."""
        kind = event.get("type")
        handler = {"system": self._on_system, "stream_event": self._on_stream, "assistant": self._on_assistant,
                   "user": self._on_user, "result": self._on_result,
                   "control_request": self._on_control}.get(kind) if isinstance(kind, str) else None
        if handler is not None and not event.get("parent_tool_use_id") and not self._closed.is_set():
            handler(proc, event)

    def _on_system(self, proc, event):
        subtype = event.get("subtype")
        with self._lock:
            if subtype == "init":    # a new turn: whatever crossed the last result is being answered
                proc.saw_init = True
                proc.close_at = proc.result = None
            elif subtype == "task_started":
                tool = proc.tools.get(event.get("tool_use_id"))
                if tool is not None:
                    tool["started"] = self.clock()
            elif subtype == "background_tasks_changed":
                tasks = event.get("tasks")
                proc.tasks = tasks if isinstance(tasks, list) else []
                self._arm_close(proc)

    def _on_stream(self, proc, event):
        inner = event.get("event")
        delta = inner.get("delta") if isinstance(inner, dict) and inner.get("type") == "content_block_delta" else None
        if isinstance(delta, dict) and delta.get("type") == "text_delta" and isinstance(delta.get("text"), str):
            with self._lock:
                proc.live_text += delta["text"]

    def _on_assistant(self, proc, event):
        with self._lock:
            proc.close_at = None
        for block in _blocks(event):
            kind = block.get("type")
            if kind == "text" and isinstance(block.get("text"), str) and block["text"].strip():
                self._say(proc, "claude", block["text"])
                self.store.update_case(proc.case_id, agent_why=self._why_of(block["text"]))
                with self._lock:
                    proc.live_text = ""
            elif kind == "tool_use":
                with self._lock:
                    proc.tools[block.get("id")] = {"text": self._tool_label(block.get("name"), block.get("input")),
                                                   "started": self.clock()}

    def _why_of(self, text):
        """The first line with words in it, plain. The cut comes after the redaction, so it can't leave half a secret
        that no pattern matches."""
        for line in scrub.redact(clean_text(text), self.config.secrets()).splitlines():
            plain = one_line(strip_spans(line))
            if plain:
                return plain[:WHY_MAX]
        return ""

    def _tool_label(self, name, tool_input):
        """`Bash: <command>`, `<Tool>: <what it works on>` cut after redaction, or the tool's name."""
        name = name if isinstance(name, str) else "tool"
        fields = tool_input if isinstance(tool_input, dict) else {}
        if name == "Bash" and isinstance(fields.get("command"), str):
            return "Bash: %s" % fields["command"]
        for field in LABEL_FIELDS:
            value = fields.get(field)
            if isinstance(value, str) and value:
                return "%s: %s" % (name, scrub.redact(clean_text(value), self.config.secrets())[:LABEL_MAX])
        return name

    def _on_user(self, proc, event):
        for block in _blocks(event):
            if block.get("type") != "tool_result":    # a text block is never a result: an interrupt sends one
                continue
            id = block.get("tool_use_id")
            with self._lock:
                tool = proc.tools.pop(id, None) if isinstance(id, str) else None
            if tool is not None:
                self._say(proc, "claude-tool", tool["text"], _output_of(block.get("content")))

    def _tools_end(self, proc):
        """A tool with no result by the turn's end still gets its line."""
        with self._lock:
            tools, proc.tools = proc.tools, {}
        for tool in tools.values():
            self._say(proc, "claude-tool", tool["text"], NO_OUTPUT)

    def _on_result(self, proc, event):
        self._tools_end(proc)
        with self._lock:
            proc.result = event
            proc.live_text = ""
            self._arm_close(proc)

    def _arm_close(self, proc):
        """Under the lock: the grace starts when a turn has ended and nothing can still need stdin; a background task
        or an open prompt keeps it open. A task's end usually starts a turn of its own, whose init cancels this."""
        if proc.tasks:
            proc.close_at = None
        elif proc.result is not None and proc.stdin is not None and not self.store.open_prompts(proc.case_id):
            proc.close_at = self.clock() + self.CLOSE_GRACE_S

    def _on_control(self, proc, event):
        """A request the runner doesn't serve gets an error answer, or the turn would hang."""
        request = event.get("request") if isinstance(event.get("request"), dict) else {}
        subtype = request.get("subtype")
        self._say(proc, "agent", "refused a request from Claude Code: %s" % (subtype,))
        with proc.write_lock:
            self._write(proc, {"type": "control_response", "response": {
                "subtype": "error", "request_id": event.get("request_id"),
                "error": "housekeepd does not handle %s" % (subtype,)}})

    # -- what comes after a process ends ------------------------------------------------------------------------

    def _session_missing(self, proc):
        """A --resume of a session that isn't there: its own words, before any init. A turn can't fake this."""
        if not proc.resumed or proc.saw_init:
            return False
        words = result_words(proc.result) if proc.result else ""
        return NO_SESSION in words or NO_SESSION in proc.stderr.decode(errors="replace")

    def _failure_words(self, proc, code):
        """The result's own words, else the last line of stderr, else how it ended."""
        words = result_words(proc.result).strip() if proc.result else ""
        if words:
            return words
        lines = [ln for ln in proc.stderr.decode(errors="replace").splitlines() if ln.strip()]
        return lines[-1] if lines else "Claude Code exited with code %s and no result" % code

    def _finish(self, proc):
        """The process is gone. Held words and whatever never got through start `--resume`; a good turn goes idle; a
        session that isn't there starts over once with the evidence and every word it was given; anything else is a
        failure line, and nothing retries by itself."""
        code = proc.popen.wait()
        proc.stderr_reader.join(STDERR_WAIT_S)
        self._drop_stdin(proc)    # from here no one flushes this outbox, and a message still reaches it until below
        if self._closed.is_set():
            return
        self._tools_end(proc)
        missing = self._session_missing(proc)
        good = proc.result is not None and _good(proc.result)
        with self._lock:
            waiting = proc.outbox or self._case(proc.case_id)["agent_held"]
        if not (good or missing or waiting):    # before the state, so whoever sees `failed` finds its line
            self._say(proc, "agent", self._failure_words(proc, code))
        if missing:
            self._say(proc, "agent", "the session is gone: starting a new one with the evidence")
        now = self.clock()
        spawn = None
        with self._lock:
            del self._procs[proc.case_id]
            case = self._case(proc.case_id)
            held = _held_of(case)
            for text, typed in proc.outbox:
                held = _with_held(held, text, typed, now)
            typed = bool(held and held["typed"])
            words = held["text"] if held else ""
            if missing:
                spawn = self._claim(case, words, self._mode(True) if typed else proc.mode, fresh=True)
                spawn.sent = [*proc.sent, words]
            elif held:
                spawn = self._claim(case, words, self._mode(typed))
            else:
                self.store.update_case(proc.case_id, agent_state="idle", agent_last="ok" if good else "failed")
        if spawn is not None:
            self._launch(spawn, now)

    # -- what the page and hk read -------------------------------------------------------------------------------

    def _prompts(self, case_id=None):
        return [{"id": p["id"], "case": p["case_id"], "kind": p["kind"], "tool": p["tool"], "shown": p["shown"],
                 "opened": p["opened"]} for p in self.store.open_prompts(case_id)]

    def _live(self, case_id):
        """The block being written and the running tool, scrubbed as they are shipped; None when there is neither."""
        with self._lock:
            proc = self._procs.get(case_id)
            if proc is None:
                return None
            text = proc.live_text
            tool = dict(list(proc.tools.values())[-1]) if proc.tools else None
        if not text and tool is None:
            return None
        known = self.config.secrets()
        if tool is not None:
            tool["text"] = scrub.redact(clean_text(tool["text"]), known)
        return {"text": scrub.redact(clean_text(text), known), "tool": tool}

    def view(self, case, with_code=False):
        """The `agent` part of a case's detail. `resume_cmd` is built here and nowhere else."""
        why = self.off_reason()
        session = case.get("agent_session") or ""
        resume = "cd %s && claude --resume %s" % (shlex.quote(str(self.config.agent_cwd)), session) if session else ""
        return {"enabled": not why, "why": why, "state": case.get("agent_state") or "", "session": session,
                "resume_cmd": resume, "prompts": self._prompts(case["id"]), "live": self._live(case["id"]),
                "limit": None, "limit_text": "", "resume_at": case.get("agent_resume_at"),
                "last": case.get("agent_last") or ""}

    def status_part(self, raw_prompts=False):
        """The `agent` part of the status."""
        why = self.off_reason()
        with self._lock:
            running = sorted(self._procs)
        return {"enabled": not why, "why": why, "running": running, "prompts": self._prompts(), "limit": None,
                "limit_text": ""}

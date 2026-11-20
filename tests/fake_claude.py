"""A stand-in for `claude -p --input-format stream-json --output-format stream-json`, speaking the protocol as
probed on 2.1.318, and its interrupts as probed on 2.1.325. Written by hk_testlib.make_fake_claude; stdlib only, run
with `python3 -I`.

`--dir` holds script.json (runs[n] is the n-th spawn's list of steps), sessions.json, cli.json (the capabilities init
lists: null for the probed ones, [] for an old CLI) and claude.log. A spawn that fails at startup (bad flags, an
unknown or used session) still takes its number: give it `[]`. A reader thread sorts stdin; the main thread runs the
steps. Step vocabulary: the handlers below, named do_<step>. The first step of a run is an implied wait_user, after a
`start_after` if the run begins with one. After the last step it waits for stdin's end. Anything a test author got
wrong (a step it doesn't know, or one that leaves out a key it needs, a spawn past the script, an `ask` without
`--permission-prompt-tool stdio`) prints why on stderr, logs it as a script error and exits 3. So does a step that
raises for any other reason, a bug in this fake included: its traceback on stderr names the line.

An interrupt with `cancel_queued`, from a CLI that lists CANCELS, drops every message waiting and lists the uuids of
those that had one; a plain one leaves them, and once the script's steps are done each gets a turn of its own, as the
real CLI runs them after the interrupted turn. A plain interrupt with no turn running aborts the turn of the message
it was about to take (before an init, as probed): init, then `[Request interrupted by user]` and an error result.

Like the real stream, it carries things a daemon must ignore: hook events before the first init of a new session, a
`status` without a mode, thinking blocks, `thinking_tokens`, and (with `--include-partial-messages`) the stream events
around every tool_use. Error results have `errors` and no `result`; a question or plan prompt has no `description`.

A message with a uuid gets `command_lifecycle` frames, as probed on 2.1.326 (2026-11-16), from a CLI whose capabilities
list `msg_lifecycle_v1` (none from an old one): `queued` when stdin is read, `started` when a turn takes it (before
the `init` of the turn it begins, or with no `init` when a tool result folds it into the turn under way), `completed`
for a folded one just before the turn's `result` and for the turn's own one just after it, `cancelled` for the turn's
own one after an interrupt's error result and for each that `cancel_queued` drops. A background task's own turn has an
`init` and a `result` and no frame.

As to when a message starts, it plays the orders the real CLI was seen to produce, and where no log shows one, the
inferences listed below. A message written while a turn runs is taken into it only at a tool result, where every message
waiting is folded in (r07, r16 of that probe; b03 of the R31 build, a line written while a prompt waits). One written in
a text-only turn stays queued through the turn's `result` and then begins a turn of its own (r21), which the script
gives it with a `wait_user`. No step starts a message in the middle of a text-only turn.

What it plays that the real CLI was not seen to (a later real-CLI probe is to settle these):
- a new session's hook frames come after the first line's `started` (real: before `queued`, r07);
- a message still queued when the steps end is never started, unless a plain interrupt came (above) (real: r21 starts
  it after the result);
- a subagent's tool result takes nothing in and sends no status (not probed);
- a plain interrupt in a text-only stretch is answered and the turn goes on (not probed);
- steps that end in mid-turn: at stdin's end it exits with no result, by the last result's code (real: the turn
  finishes, b02 `close_queued`);
- a message written before a tool_use, or at the init, is taken in at that tool's result (not probed: the probes wrote
  theirs while the tool ran or its prompt waited);
- a denial's or a refusal's result takes in what waits (not probed);
- a result while a permission prompt is open, a prompt after a result, a can_use_tool with no tool_use before it (not
  probed);
- a cancel answer's list leaves out a message already folded in (not probed; r26 lists only lines still queued);
- a SIGTERM that cuts a running tool after a fold: its status names the folded lines too (not probed; b02
  `term_started_mid`, a SIGTERM right after a fold's `started` with no tool running, had a status naming both);
- a rejected `rate_limit_event` followed by an exit with no result (the rejected shape is assumed: of the probes only
  the R31 build's `.full` logs kept raw frames, and their rate limit events are `allowed` and `allowed_warning`)."""
from collections import deque
from contextlib import contextmanager
import fcntl
import json
import os
import re
import signal
import sys
import threading
import time
import traceback
import uuid

LOG_ENV = ("HK_CASE", "HK_AGENT", "HK_SOCKET", "HK_TOKEN_FILE", "PATH", "BASH_DEFAULT_TIMEOUT_MS")
# As init listed them on 2.1.325 (2026-11-14).
CAPABILITIES = ["interrupt_receipt_v1", "interrupt_cancel_queued_v1", "interrupt_send_now_v1",
                "interrupt_requeue_taken_v1", "msg_lifecycle_v1", "request_marker_lists_v1",
                "ask_user_question_unanswered_v1", "lifecycle_wakeup_source_v1", "sdk_mcp_tools_list_changed",
                "sdk_mcp_manifests", "mcp_read_resource_v1", "mcp_tool_ui_meta_v1", "ui_surface_v1",
                "mcp_call_result_not_for_model_v1", "mcp_call_check_permissions_v1", "voice_call_talk_line_v1",
                "withdrawn_files_note_v2", "ui_pane_widget_v1", "reload_plugins_refuse_if_busy_v1"]
CANCELS = "interrupt_cancel_queued_v1"
LIFECYCLE = "msg_lifecycle_v1"    # its command_lifecycle frames
# As init listed them on 2.1.318, less the user's MCP tools: no Grep or Glob, and `Agent` is called by that name but listed as Task.
TOOLS = ["Task", "AskUserQuestion", "Bash", "CronCreate", "CronDelete", "CronList", "DesignSync", "Edit", "EnterPlanMode",
         "EnterWorktree", "ExitPlanMode", "ExitWorktree", "ListAgents", "LSP", "Monitor", "NotebookEdit", "PushNotification",
         "Read", "RemoteTrigger", "ReportFindings", "ScheduleWakeup", "SendMessage", "Skill", "TaskStop", "ToolSearch",
         "WebFetch", "WebSearch", "Workflow", "Write"]
# What a call of a tool `--tools` left out gets. Not captured yet (M17 checks it on the real CLI): no rule, no prompt, no denial.
NO_SUCH_TOOL = "<tool_use_error>Error: No such tool available: %s</tool_use_error>"
EOF_EXIT_S = 0.05
BAD_SCRIPT = 3
TASK_AFTER_S = 2    # a foreground Bash gets a task_started when it runs longer: short ones had none (threshold not probed)
SESSION_ID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
# A step's name is the first of these it holds: {"result":…,"text":…} is a result.
STEPS = ("wait_user", "wait_queued", "result", "tool", "ask", "question", "plan", "control", "denied", "task",
         "background", "rate_limit", "partial", "text", "noise", "raw_hex", "huge", "event", "stderr", "sleep", "exit",
         "kill_self", "kill_at", "ignore_term", "wait_file", "wait_eof", "answer_words", "start_after")
# Words as the real CLI printed them.
CUT = ("The user doesn't want to proceed with this tool use. The tool use was rejected (eg. if it was a file edit, the "
       "new_string was NOT written to the file). STOP what you are doing and wait for the user to tell you how to "
       "proceed.")
CUT_RUNNING = (CUT + " Correction to the text above: this call was stopped while running, not refused before it ran. "
               "It may have run in part or in full, and its changes may have been written. No permission prompt was "
               "involved. Work it started elsewhere (a remote command, a background process) may still be running, so "
               "check before starting the same work again. The instruction to stop and wait still stands.")
DONT_ASK = ("Permission to use %s has been denied because Claude Code is running in don't ask mode. IMPORTANT: You *may* "
            "attempt to accomplish this action using other tools that might naturally be used to accomplish this goal, e.g. "
            "using head instead of cat. But you *should not* attempt to work around this denial in malicious ways, e.g. do "
            "not use your ability to run tests to execute non-test actions. You should only try to work around this "
            "restriction in reasonable ways that do not attempt to bypass the intent behind this denial. If you believe "
            "this capability is essential to complete the user's request, STOP and explain to the user what you were "
            "trying to do and why you need this permission. Let the user decide how to proceed.")
INTERRUPTED = "[Request interrupted by user for tool use]"
INTERRUPTED_START = "[Request interrupted by user]"    # a turn an interrupt ended before any model call
DIAGNOSTIC = "[ede_diagnostic] result_type=user last_content_type=n/a stop_reason=tool_use"
CLOSED_WAITING = "Tool permission request failed: AbortError: Tool permission stream closed before response received"
CLOSED = "Tool permission request failed: AbortError: Stream closed"


class Aborted(Exception):
    """An interrupt ended the turn: the rest of its steps are skipped, up to the next wait_user."""


def write_all(fd, data):
    try:
        while data:
            data = data[os.write(fd, data):]
    except OSError:    # the host closed its end
        pass


def flag(argv, name):
    """The value of `--name value` or `--name=value`."""
    for i, arg in enumerate(argv):
        if arg == name and i + 1 < len(argv):
            return argv[i + 1]
        if arg.startswith(name + "="):
            return arg[len(name) + 1:]
    return None


class Fake:
    def __init__(self, dir, argv):
        self.dir = dir
        self.argv = argv
        self.log_fd = os.open(os.path.join(dir, "claude.log"), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        self.partial = "--include-partial-messages" in argv
        self.prompts_to_host = flag(argv, "--permission-prompt-tool") == "stdio"
        listed = flag(argv, "--tools")
        self.strict_mcp = "--strict-mcp-config" in argv    # the only thing that takes MCP tools away; `--tools` doesn't
        self.tools = TOOLS if listed is None else listed.split(",")
        self.spawn = None
        self.sid = None
        self.mode = None
        self.sticky_plan = False    # a resume without the flag, of a session that ended in plan
        self.known = {}    # sessions.json as this spawn found it
        self.registered = False
        self.first_turn = True
        self.ignore_term = False
        self.last_error = False    # the last result's is_error, which a clean stdin close exits with
        self.cur = None    # (tool_use id, task id or None, parent) of the tool running now, for SIGTERM
        self.emit_lock = threading.RLock()    # a signal handler emits too
        self.ids = 0
        self.denials = []    # this turn's, for a result that names none
        self.tasks = []    # live background tasks
        self.cond = threading.Condition()    # guards the five below
        self.messages = deque()
        self.answers = {}    # request_id -> the control_response's "response"
        self.eof = False
        self.busy = None    # "tool" or "prompt": what an interrupt can end
        self.interrupted = None    # the interrupt's request_id, once one arrived while busy
        self.between = True    # no turn: before the first message is taken, and while waiting for the next
        self.doomed = None    # the message a plain interrupt between turns aborts the turn of
        self.run_queued = False    # a plain interrupt came: the messages left after the steps each get a turn
        self.answers_of = {}    # an interrupt's request_id -> the "response" of its answer
        self.current = None    # the message the turn now running was given
        self.own = None    # its uuid, which `completed` follows the turn's result
        self.folded = []    # the uuids taken into the turn under way since, `completed` just before its result
        self.kill_at = None    # a lifecycle state: the process SIGKILLs itself right after its next frame of it
        self.turn_open = False    # a wait_user began a turn whose result hasn't come
        self.capabilities = CAPABILITIES

    # --- the log, and leaving

    def log(self, **fields):
        os.write(self.log_fd, (json.dumps({"spawn": self.spawn, **fields}) + "\n").encode())

    def exit(self, rc):
        self.log(exit=rc)
        os._exit(rc)

    def bad_script(self, why):
        """A script that asked for what the fake can't play, or for an order the real CLI doesn't produce. Logged, so
        the test that made this fake fails (tests/conftest.py) unless it says it expects one."""
        self.log(script_error=why)
        write_all(2, ("fake claude: %s\n" % why).encode())
        self.exit(BAD_SCRIPT)

    def fail(self, message):
        """A startup refusal as the real one prints it: the message on stderr, exit 1, nothing on stdout."""
        write_all(2, (message + "\n").encode())
        self.exit(1)

    def exit_on_eof(self):
        """Stdin ended and nothing is left to do. The real exit code follows the last result."""
        time.sleep(EOF_EXIT_S)
        self.exit(1 if self.last_error else 0)    # background tasks die with the process

    def on_signal(self, signum, frame):
        self.log(signal=signum)
        if signum == signal.SIGTERM:
            if self.ignore_term:
                return
            cur = self.cur    # as probed: a running tool is cut, its result and a status follow, no result, exit 143
            if cur:
                id, task, parent = cur
                if task:
                    self.task_end(task, id, "stopped")
                self.tool_result(id, "Exit code 137", True, parent, goes_on=False)
                if not parent:    # naming the turn's lines, and folding in none that waits (b02 of the R31 build)
                    self.status()
            self.exit(143)
        if signum == signal.SIGINT:
            self.exit(0)    # not probed: read from the binary's print-mode handler
        self.log(exit=-signum)    # SIGHUP: not probed
        signal.signal(signum, signal.SIG_DFL)
        os.kill(os.getpid(), signum)

    # --- sessions

    @contextmanager
    def locked(self):
        with open(os.path.join(self.dir, "lock"), "w") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            yield

    def read_json(self, name, default):
        try:
            with open(os.path.join(self.dir, name)) as f:
                return json.load(f)
        except FileNotFoundError:
            return default

    def write_json(self, name, value):
        tmp = os.path.join(self.dir, name + ".new")
        with open(tmp, "w") as f:
            json.dump(value, f)
        os.replace(tmp, os.path.join(self.dir, name))

    def begin(self):
        """Take the next spawn number, settle the session and the mode, log the spawn."""
        resume = flag(self.argv, "--resume")
        asked = flag(self.argv, "--permission-mode")
        with self.locked():
            self.spawn = self.read_json("count.json", 0)
            self.write_json("count.json", self.spawn + 1)
            self.known = self.read_json("sessions.json", {})
            listed = self.read_json("cli.json", {}).get("capabilities")
            self.capabilities = CAPABILITIES if listed is None else listed
            self.sid = resume or flag(self.argv, "--session-id") or str(uuid.uuid4())
            last = self.known.get(self.sid, {}).get("mode")
            if asked:
                self.mode = "default" if asked == "manual" else asked
            else:    # plan sticks across a resume; anything else is the user's settings default, as seen
                self.sticky_plan = last == "plan"
                self.mode = "plan" if self.sticky_plan else "auto"
            for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
                signal.signal(signum, self.on_signal)
            # one live process to a session: the kernel drops this lock on any death, so SIGKILL can't make it over-count
            self.session_lock = os.open(os.path.join(self.dir, "lock-" + re.sub(r"\W", "_", self.sid)), os.O_CREAT | os.O_RDWR, 0o644)
            try:
                fcntl.flock(self.session_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                self.log(overlap=self.sid)
            # the spawn's line last: a reader that sees it sees all the spawn logged (its overlap, if any)
            self.log(argv=self.argv, env={k: os.environ[k] for k in LOG_ENV if k in os.environ}, cwd=os.getcwd(),
                     mode=self.mode)

    def check_startup(self):
        """The refusals the real CLI makes before it reads a message (messages from 2.1.318)."""
        argv = self.argv
        printing = "-p" in argv or "--print" in argv
        input_format, output_format = flag(argv, "--input-format"), flag(argv, "--output-format")
        if input_format == "stream-json" and output_format != "stream-json":
            self.fail("Error: --input-format=stream-json requires output-format=stream-json.")
        if input_format == "stream-json" and not printing:
            self.fail("Error: --input-format=stream-json requires --print.")
        if not (printing and input_format == output_format == "stream-json"):
            self.bad_script("it speaks only -p --input-format stream-json --output-format stream-json")
        if "--verbose" not in argv:
            self.fail("Error: When using --print, --output-format=stream-json requires --verbose")
        resume, session_id = flag(argv, "--resume"), flag(argv, "--session-id")
        if session_id and resume:    # the real one allows it with --fork-session, which the fake doesn't speak
            self.fail("Error: --session-id can only be used with --continue or --resume if --fork-session is also "
                      "specified.")
        if session_id and not SESSION_ID.match(session_id):
            self.fail("Error: Invalid session ID. Must be a valid UUID.")
        if session_id and session_id in self.known:    # it has a transcript, once a message was taken
            self.fail("Error: Session ID %s is already in use." % session_id)
        if resume and resume not in self.known:
            # Both: the message on stderr, and one result on stdout (no init before it), then exit 1.
            message = "No conversation found with session ID: %s" % resume
            write_all(2, (message + "\n").encode())
            self.emit({"type": "result", "subtype": "error_during_execution", "duration_ms": 0, "duration_api_ms": 0,
                       "is_error": True, "num_turns": 0, "stop_reason": None, "session_id": resume,
                       "total_cost_usd": 0, "permission_denials": [], "uuid": str(uuid.uuid4()), "errors": [message],
                       "result_index": 0})
            self.exit(1)

    def register(self):
        """The session has a transcript from the first message taken: a --resume finds it, a --session-id can't be reused."""
        if self.registered:
            return
        self.registered = True
        with self.locked():
            sessions = self.read_json("sessions.json", {})
            sessions[self.sid] = {"mode": self.mode}
            self.write_json("sessions.json", sessions)

    def set_mode(self, mode):
        self.mode = mode
        with self.locked():
            sessions = self.read_json("sessions.json", {})
            if self.sid in sessions:    # forget_sessions may have run since
                sessions[self.sid] = {"mode": mode}
                self.write_json("sessions.json", sessions)

    # --- stdin

    def read_stdin(self):
        for raw in os.fdopen(0, "rb"):
            try:
                line = json.loads(raw)
            except ValueError:
                line = None
            if not isinstance(line, dict):
                self.log(stdin={"unparsed": raw.decode(errors="replace")})
                continue
            self.sort(line)
        with self.cond:
            self.eof = True
            self.cond.notify_all()

    def sort(self, line):
        kind = line.get("type")
        request = line.get("request") if isinstance(line.get("request"), dict) else {}
        response = line.get("response") if isinstance(line.get("response"), dict) else {}
        is_interrupt = kind == "control_request" and request.get("subtype") == "interrupt"
        answer_now = False
        if kind == "user" and isinstance(line.get("uuid"), str):    # before it can be taken, and so started
            self.lifecycle(line["uuid"], "queued")
        with self.cond:
            self.log(stdin=line)    # one step with the queuing: a line seen logged is already queued or answered
            if kind == "user":
                self.messages.append(line)
            elif kind == "control_response":
                self.answers[response.get("request_id")] = response
            elif is_interrupt:
                stamped = [m["uuid"] for m in self.messages if isinstance(m.get("uuid"), str)]
                if request.get("cancel_queued") is True and CANCELS in self.capabilities:    # an old CLI ignores it
                    self.messages.clear()
                    for stamp in stamped:    # before the answer, which the step may send once `interrupted` is set
                        self.lifecycle(stamp, "cancelled")
                    self.answers_of[line.get("request_id")] = {"still_queued": [], "cancelled": stamped}
                else:
                    self.run_queued = True
                    if not self.busy and self.between and self.messages:    # the turn it was about to start
                        self.doomed = self.messages[0]
                    self.answers_of[line.get("request_id")] = {
                        "still_queued": stamped if CANCELS in self.capabilities else []}
                if self.busy:    # the step in progress answers it, in the order seen
                    self.interrupted = line.get("request_id")
                else:
                    answer_now = True
            self.cond.notify_all()
        if answer_now:
            self.answer_interrupt(line.get("request_id"))

    def next_message(self):
        with self.cond:
            self.between = True
            self.cond.wait_for(lambda: self.messages or self.eof)
            if self.messages:
                line = self.messages.popleft()
                self.between = False
            else:
                line = None
        if line is None:
            self.exit_on_eof()
        self.register()
        if isinstance(line.get("uuid"), str):
            self.lifecycle(line["uuid"], "started")
        return line

    def stamp_of(self, line):
        return line.get("uuid") if isinstance(line.get("uuid"), str) else None

    # --- stdout

    def emit(self, obj):
        with self.emit_lock:
            write_all(1, (json.dumps(obj) + "\n").encode())

    def event(self, type, **fields):
        self.emit({"type": type, **fields, "uuid": str(uuid.uuid4()), "session_id": self.sid})

    def system(self, subtype, **fields):
        self.event("system", subtype=subtype, **fields)

    def lifecycle(self, stamp, state):
        """A command_lifecycle frame, as a message with a uuid gets them from a CLI that lists LIFECYCLE. A `kill_at`
        of that state kills the process there, frame or no frame: the line has reached that state all the same."""
        if LIFECYCLE in self.capabilities:
            self.event("command_lifecycle", command_uuid=stamp, state=state)
        if state == self.kill_at:
            self.log(kill_at=state)
            os.kill(os.getpid(), signal.SIGKILL)

    def status(self, stamps=None):
        """The `status` that comes before each model request, naming the uuids of the turn's lines (as seen): `stamps`
        where the caller gives them (a turn's opening), else the turn's own line and the ones folded into it."""
        if stamps is None:
            stamps = [s for s in (self.own, *self.folded) if s]
        self.system("status", status="requesting", **({"user_message_uuids": list(stamps)} if stamps else {}))

    def stream(self, event):
        """A stream_event, which exists only with --include-partial-messages."""
        if self.partial:
            self.event("stream_event", event=event, parent_tool_use_id=None)

    def new_id(self, prefix):
        with self.cond:
            self.ids += 1
            return "%s_%d" % (prefix, self.ids)

    def assistant(self, block, parent=None):
        self.event("assistant", message={"role": "assistant", "content": [block]}, parent_tool_use_id=parent)

    def tool_use(self, tool, input, parent=None, id=None):
        """The tool_use event, with the stream events a streaming run puts around it (not for a subagent's)."""
        id = id or self.new_id("toolu")
        streamed = self.partial and not parent
        block = {"type": "tool_use", "id": id, "name": tool, "input": input, "caller": {"type": "direct"}}
        if streamed:
            self.stream({"type": "message_start", "message": {"role": "assistant", "content": []}})
            self.stream({"type": "content_block_start", "index": 0, "content_block": {**block, "input": {}}})
            for part in ("", json.dumps(input)):
                self.stream({"type": "content_block_delta", "index": 0,
                             "delta": {"type": "input_json_delta", "partial_json": part}})
        self.assistant(block, parent)
        if streamed:
            self.stream({"type": "content_block_stop", "index": 0})
            self.stream({"type": "message_delta", "delta": {"stop_reason": "tool_use", "stop_sequence": None}})
            self.stream({"type": "message_stop"})
        return id

    def tool_result(self, id, content, is_error=None, parent=None, goes_on=True):
        """`is_error` is absent on a non-Bash success, as seen; `content` may be a list holding blocks with no text,
        such as ToolSearch's tool_reference. `goes_on` False: an interrupt or a SIGTERM cut the tool, and no model
        request follows."""
        block = {"type": "tool_result", "tool_use_id": id, "content": content}
        if is_error is not None:
            block["is_error"] = is_error
        self.event("user", message={"role": "user", "content": [block]}, parent_tool_use_id=parent)
        if goes_on and not parent:
            self.next_request()

    def next_request(self):
        """After a tool result the turn goes on to its next model request: every message waiting is taken into it, each
        `started` with no init, then the status names the turn's lines. As probed after a Bash result (r07, r16 of the
        2026-11-16 probe), after an allowed prompt's (b03 of the R31 build), and, with nothing waiting, the status alone
        (b02 of the R31 build). Not probed, and taken to be the same, as the turn goes on to its next request all the
        same: any other tool result (a denial, a refusal, no such tool, an answered question or plan), and a message
        written before the tool call (the probes wrote theirs while the tool ran or its prompt waited). A subagent's tool
        result (`parent`) takes nothing in and sends no status: not probed either."""
        with self.cond:
            taken = list(self.messages)
            self.messages.clear()
        for line in taken:
            self.register()
            stamp = self.stamp_of(line)
            if stamp:
                self.folded.append(stamp)
                self.lifecycle(stamp, "started")
        self.status()

    def refuse(self, tool, id, input, message, reason_type, parent=None):
        """A refusal that never reached a prompt, as captured: its system event, then its tool_result, whose user event
        carries the decision. The result lists it, whatever refused it."""
        self.system("permission_denied", tool_name=tool, tool_use_id=id, message=message,
                    decision_reason_type=reason_type)
        self.event("user", message={"role": "user", "content": [{"type": "tool_result", "content": message,
                                                                 "is_error": True, "tool_use_id": id}]},
                   parent_tool_use_id=parent, tool_use_result="Error: " + message,
                   tool_result_meta=[{"id": id, "non_execution_kind": "permission-rule",
                                      "permission_decision": {"decision": "reject", "source": "config",
                                                              "reason_type": reason_type}}])
        self.denials.append({"tool_name": tool, "tool_use_id": id, "tool_input": input})
        if not parent:
            self.next_request()

    def init(self):
        self.system("init", cwd=os.getcwd(), tools=self.tools, permissionMode=self.mode, capabilities=self.capabilities)

    def turn(self, doomed=False, stamps=()):
        """What opens a turn. A new session's first one has its hooks before the init, a resumed plan session a
        status naming plan; every turn has the init, a status with no mode (naming the uuids of the turn's lines, as
        seen), and a thinking block, but one an interrupt ended before any model call (`doomed`)."""
        if self.first_turn:
            self.first_turn = False
            if self.sticky_plan:
                self.system("status", status=None, permissionMode="plan")
            elif flag(self.argv, "--session-id"):
                hook = str(uuid.uuid4())
                fields = {"hook_id": hook, "hook_name": "SessionStart:startup", "hook_event": "SessionStart"}
                self.system("hook_started", **fields)
                self.system("hook_response", **fields, output="", stdout="", stderr="", exit_code=0,
                            outcome="success")
        self.init()
        self.status(stamps)
        if doomed:
            return
        self.system("thinking_tokens", estimated_tokens=50, estimated_tokens_delta=50)
        self.assistant({"type": "thinking", "thinking": "", "signature": "c2ln"})

    def result(self, subtype, text="", is_error=None, denials=None, terminal="completed", stop="end_turn", lines=True):
        """Success has `result`. Every other subtype has `errors` and no `result` (as seen). The turn's lines end around
        it (`lines`; a background task's own turn has none): a folded one's `completed` just before it, the turn's own
        one's just after (r07, r16, r17 of the 2026-11-16 probe), or `cancelled` after an interrupt's error result
        (r25, r26). A folded line in an interrupted turn wasn't probed: it gets `cancelled` too."""
        is_error = subtype != "success" if is_error is None else is_error
        self.last_error = is_error
        words = {"result": text} if subtype == "success" else {"errors": [text or DIAGNOSTIC]}
        own, folded = (self.own, self.folded) if lines else (None, [])
        if lines:
            self.own, self.folded, self.turn_open = None, [], False
        state = "cancelled" if terminal.startswith("aborted") else "completed"
        for stamp in folded:
            self.lifecycle(stamp, state)
        self.event("result", subtype=subtype, is_error=is_error, duration_ms=0, duration_api_ms=0, num_turns=1,
                   stop_reason=stop, total_cost_usd=0, terminal_reason=terminal,
                   permission_denials=self.denials if denials is None else denials, **words)
        if own:
            self.lifecycle(own, state)

    def task_end(self, task, id, status):
        self.system("task_notification", task_id=task, run_id="run_" + task, tool_use_id=id, output_file="",
                    summary="", status=status)

    # --- control requests

    def interrupt_text(self):
        """The user event after an interrupted tool_result, a text block as seen."""
        self.event("user", message={"role": "user", "content": [{"type": "text", "text": INTERRUPTED}]},
                   parent_tool_use_id=None)

    def answer_interrupt(self, request_id):
        self.emit({"type": "control_response", "response": {
            "subtype": "success", "request_id": request_id,
            "response": self.answers_of.get(request_id, {"still_queued": []})}})

    def abort_turn(self, request_id, id=None, parent=None, text="", task=None):
        """An interrupt ended the step: in the order seen, the interrupt's answer, the task's end, the cut
        tool_result, a text user event, an error result. The caller has already sent whatever must come before
        the answer (a cancel request)."""
        self.answer_interrupt(request_id)
        if task:
            self.task_end(task, id, "stopped")
        if id:
            self.tool_result(id, text, True, parent, goes_on=False)
        self.interrupt_text()
        self.result("error_during_execution", "", None, None, "aborted_tools", "tool_use")
        raise Aborted

    def control(self, withdraw=False, **request):
        """Send a control_request (as probed, nothing else on its envelope) and wait for its answer. Returns
        (kind, id, answer): kind is "answered", "closed" (stdin ended while waiting), "gone" (it had ended
        already, so nothing was sent), "interrupted" (a cancel request was sent) or "withdrawn" (cancelled by the
        CLI, which then goes on without an answer)."""
        if not self.prompts_to_host:
            self.bad_script("%s needs --permission-prompt-tool stdio" % request["subtype"])
        id = self.new_id("req")
        with self.cond:
            if self.eof:
                return "gone", id, None
            self.busy = "prompt"
        self.emit({"type": "control_request", "request_id": id, "request": request})
        if withdraw:
            self.emit({"type": "control_cancel_request", "request_id": id})
        with self.cond:
            if not withdraw:
                self.cond.wait_for(lambda: self.interrupted or id in self.answers or self.eof)
            interrupt, answer = self.interrupted, self.answers.get(id)
            self.busy, self.interrupted = None, None
        if interrupt:
            self.emit({"type": "control_cancel_request", "request_id": id})
            return "interrupted", id, interrupt
        if withdraw:
            return "withdrawn", id, None
        return ("answered", id, answer) if answer is not None else ("closed", id, None)

    def absent(self, tool, id, parent):
        """`--tools` is what the turn has: anything else is no such tool, before any rule or mode. `Agent` is listed as
        Task, and an MCP tool is the user's, which `--tools` doesn't name and `--strict-mcp-config` takes away."""
        if ("Task" if tool == "Agent" else tool) in self.tools or tool.startswith("mcp__") and not self.strict_mcp:
            return False
        self.tool_result(id, NO_SUCH_TOOL % tool, True, parent)
        return True

    def prompt(self, tool, input, parent=None, withdraw=False, **extra):
        """A can_use_tool: returns (tool_use id, updatedInput) if allowed. A deny, a refusal or a closed stdin gets its
        tool_result here, and returns (tool_use id, None), as does `dontAsk`'s refusal. An interrupt aborts the turn."""
        id = self.tool_use(tool, input, parent)
        if self.absent(tool, id, parent):
            return id, None
        if self.mode == "dontAsk":    # no prompt at all, and the script goes on
            self.refuse(tool, id, input, DONT_ASK % tool, "mode", parent)
            return id, None
        kind, request_id, answer = self.control(withdraw, subtype="can_use_tool", tool_name=tool, display_name=tool,
                                                input=input, tool_use_id=id, **extra)
        if kind == "withdrawn":    # the CLI allowed it by itself in the meantime
            return id, input
        denial = {"tool_name": tool, "tool_use_id": id, "tool_input": input}
        if kind == "interrupted":
            self.denials.append(denial)
            self.abort_turn(answer, id, parent, CUT)
        if kind in ("closed", "gone"):
            self.denials.append(denial)
            self.tool_result(id, CLOSED_WAITING if kind == "closed" else CLOSED, True, parent)
            return id, None
        said = answer.get("response") if isinstance(answer.get("response"), dict) else {}
        if said.get("behavior") == "allow":
            return id, said.get("updatedInput", input)
        self.denials.append(denial)
        self.tool_result(id, said.get("message", answer.get("error", "denied")), True, parent)
        return id, None

    # --- the steps

    def do_wait_user(self, step):
        if self.turn_open:    # the real CLI starts a line mid-turn only at a tool result
            self.bad_script("wait_user while a turn is under way: give that turn its result first")
        self.current = self.next_message()
        self.turn_open = True
        self.own, self.folded = self.stamp_of(self.current), []
        self.denials = []
        with self.cond:
            doomed = self.doomed is self.current
        self.turn(doomed, [self.own] if self.own else ())
        if doomed:    # as probed: the answer, the init, a text user event and an error result, before any model call
            self.event("user", message={"role": "user", "content": [{"type": "text", "text": INTERRUPTED_START}]},
                       parent_tool_use_id=None)
            self.result("error_during_execution", "", None, None, "aborted_streaming", None)
            raise Aborted

    def do_wait_queued(self, step):
        """Waits until `wait_queued` messages (true: 1) wait in the queue, or stdin has ended, and takes none: the turn
        goes on, and they stay queued until a tool result folds them in or, after the turn's result, a `wait_user` takes
        the first. A test's way to hold the turn until what it writes has reached the CLI. The wait is 60 s at most, as
        the other waits' are (a line's `queued` came 1 to 6 ms after its write in all 31 later lines of the 2026-11-16
        probes), and then a script error: the test never wrote what it waits for."""
        count = 1 if step["wait_queued"] is True else step["wait_queued"]
        with self.cond:
            came = self.cond.wait_for(lambda: len(self.messages) >= count or self.eof, 60)
        if not came:
            self.bad_script("wait_queued: %d message(s) did not wait within 60 s" % count)

    def do_kill_at(self, step):
        """The process kills itself (SIGKILL) right after its next `command_lifecycle` frame of that state, where the
        probes killed it: `started` before the `init` of the turn a line begins, for a line after a good result (r0
        "kill_started_2nd" of the 2026-11-16 probe), or at a tool result's fold (r10). Not a first line killed at its
        `started` (r02 to r04): run() takes the first line before any step, so the step can't be placed before it."""
        self.kill_at = step["kill_at"]

    def do_partial(self, step):
        if not self.partial:
            self.bad_script("partial needs --include-partial-messages")
        self.event("stream_event", event={"type": "content_block_delta", "index": 0,
                                          "delta": {"type": "text_delta", "text": step["partial"]}},
                   parent_tool_use_id=step.get("parent"))

    def do_text(self, step):
        self.assistant({"type": "text", "text": step["text"]}, step.get("parent"))

    def do_tool(self, step):
        """Optional "id" names the tool_use, for a script whose later steps refer to it; "until" is a file the tool
        waits for, instead of `seconds`. A Bash tool that runs over TASK_AFTER_S seconds has a task_started (and a
        task_notification); "task_started": true/false forces it."""
        parent, seconds = step.get("parent"), step.get("seconds", 0)
        with self.cond:
            self.busy, self.interrupted = "tool", None    # before tool_use: the host may interrupt on seeing it
        id = self.tool_use(step["tool"], step.get("input", {}), parent, step.get("id"))
        if self.absent(step["tool"], id, parent):
            with self.cond:
                self.busy = None
            return
        if self.mode == "auto":
            self.system("permission_check_status", tool_use_id=id, status="checking")
            self.system("permission_check_status", tool_use_id=id, status="done")
        task = None
        if step["tool"] == "Bash" and step.get("task_started", seconds > TASK_AFTER_S):
            task = self.new_id("task")
            self.system("task_started", task_id=task, run_id="run_" + task, tool_use_id=id, task_type="local_bash",
                        is_backgrounded=False, description=step.get("input", {}).get("description", ""))
        self.cur = (id, task, parent)
        until = step.get("until")    # a file: the tool runs until it exists (or `seconds`, 60 s when 0)
        with self.cond:
            if until:
                end = time.monotonic() + (seconds or 60)
                while not self.interrupted and not os.path.exists(until) and time.monotonic() < end:
                    self.cond.wait(0.01)
            else:
                self.cond.wait_for(lambda: self.interrupted, seconds)
            interrupt = self.interrupted
            self.busy, self.interrupted = None, None
        self.cur = None
        if interrupt:
            self.abort_turn(interrupt, id, parent, CUT_RUNNING, task)
        if task:
            self.task_end(task, id, "completed")
        is_error = step.get("is_error", False if step["tool"] == "Bash" else None)
        self.tool_result(id, step.get("output", ""), is_error, parent)

    def do_ask(self, step):
        """"description" is sent only when given: Bash and Read requests had one, a question or plan none."""
        ask = step["ask"]
        extra = {k: ask[k] for k in ("agent_id", "requires_user_interaction", "description") if k in ask}
        id, allowed = self.prompt(ask["tool"], ask.get("input", {}), ask.get("parent"), ask.get("withdraw", False),
                                  **extra)
        if allowed is not None:
            self.tool_result(id, step.get("output", ""), False if ask["tool"] == "Bash" else None, ask.get("parent"))

    def do_question(self, step):
        id, allowed = self.prompt("AskUserQuestion", {"questions": step["question"]}, requires_user_interaction=True)
        if allowed is not None:
            answers = allowed.get("answers")
            self.tool_result(id, 'Your questions have been answered: %s. You can now continue with these answers in mind.'
                             % ", ".join('"%s"="%s"' % pair for pair in answers.items())
                             if answers else "The user did not answer the questions.")

    def do_plan(self, step):
        input = {"plan": step["plan"], "planFilePath": os.path.join(os.getcwd(), "plan.md")}
        id, allowed = self.prompt("ExitPlanMode", input, requires_user_interaction=True)
        if allowed is not None:
            self.set_mode("default")
            self.system("status", status=None, permissionMode="default")
            self.tool_result(id, "User has approved your plan. You can now start coding.")

    def do_control(self, step):
        kind, id, answer = self.control(subtype=step["control"])
        if kind == "interrupted":    # no tool_result to cut
            self.abort_turn(answer)

    def do_denied(self, step):
        denied = step["denied"]
        tool, input = denied["tool"], denied.get("input", {})
        id = self.tool_use(tool, input)
        self.refuse(tool, id, input, denied["message"], denied.get("reason_type", "rule"))

    def do_task(self, step):
        task = step["task"]
        fields = {"task_id": task["id"], "run_id": "run_" + task["id"], "tool_use_id": task["tool_use_id"],
                  "description": task.get("description", ""), "subagent_type": "general-purpose"}
        self.system("task_started", **fields, task_type="local_agent", is_backgrounded=False)
        self.system("task_progress", **fields, last_tool_name="Bash", usage={"total_tokens": 0, "tool_uses": 0})

    def background_changed(self, add=None, drop=None):
        with self.cond:
            self.tasks = [t for t in self.tasks if t["task_id"] != drop] + ([add] if add else [])
            tasks = list(self.tasks)
        self.system("background_tasks_changed", tasks=tasks)

    def do_background(self, step):
        bg = step["background"]
        description = bg.get("description", "")
        id = self.tool_use("Bash", {"command": description, "description": description, "run_in_background": True})
        self.background_changed(add={"task_id": bg["id"], "run_id": "run_" + bg["id"], "task_type": "local_bash",
                                     "description": description})
        self.system("task_started", task_id=bg["id"], run_id="run_" + bg["id"], tool_use_id=id,
                    description=description, is_backgrounded=True, task_type="local_bash")
        self.tool_result(id, "Command running in background with ID: %s" % bg["id"])
        threading.Thread(target=self.finish_background, args=(bg, id), daemon=True).start()

    def finish_background(self, bg, id):
        """It ends after `seconds`, or once the file `until` names exists (60 s at most)."""
        if "until" in bg:
            self.do_wait_file({"wait_file": bg["until"]})
        else:
            time.sleep(bg.get("seconds", 0))
        self.task_end(bg["id"], id, "completed")
        self.background_changed(drop=bg["id"])
        if "then_result" in bg:    # as seen: a new turn of its own, an init that no line started (b02 of the R31 build)
            self.turn()
            self.assistant({"type": "text", "text": bg["then_result"]})
            self.result("success", bg["then_result"], False, [], lines=False)

    def do_result(self, step):
        self.result(step["result"], step.get("text", ""), step.get("is_error"), step.get("denials"))

    def do_rate_limit(self, step):
        """The rejected shape is assumed: the R31 build's `.full` logs, the only probes that kept raw frames, hold
        `allowed` and `allowed_warning` events only, none rejected."""
        self.event("rate_limit_event", rate_limit_info={"rateLimitType": "five_hour", **step["rate_limit"]})

    def do_noise(self, step):
        with self.emit_lock:
            write_all(1, (step["noise"] + "\n").encode())

    def do_raw_hex(self, step):
        with self.emit_lock:
            write_all(1, bytes.fromhex(step["raw_hex"]))

    def do_huge(self, step):
        """One valid event, step["huge"] bytes before its newline, so only its size is wrong."""
        head = '{"type":"assistant","message":{"content":[{"type":"text","text":"'
        tail = '"}]}}'
        with self.emit_lock:
            write_all(1, (head + "x" * (step["huge"] - len(head) - len(tail)) + tail + "\n").encode())

    def do_event(self, step):
        self.emit({"uuid": str(uuid.uuid4()), "session_id": self.sid, **step["event"]})

    def do_stderr(self, step):
        text = step["stderr"]
        write_all(2, (text if text.endswith("\n") else text + "\n").encode())

    def do_sleep(self, step):
        time.sleep(step["sleep"])

    def do_wait_file(self, step):
        """Waits (60 s at most) until the file exists: a test releases the process by writing it, with no timer."""
        end = time.monotonic() + 60
        while not os.path.exists(step["wait_file"]) and time.monotonic() < end:
            time.sleep(0.01)

    def do_start_after(self, step):
        """Only as a run's first step: the CLI's start-up lasts until the file exists (60 s at most), so what is written
        meanwhile (messages, an interrupt) reaches it before its first init. How long the real one's start-up lasts is not
        probed."""
        self.do_wait_file({"wait_file": step["start_after"]})

    def run_the_queued(self):
        """After a plain interrupt, each message still waiting once the steps are done gets a turn of its own, as the
        real CLI runs them (probed on 2.1.325): a good result saying `ran: <its words>`."""
        while True:
            with self.cond:
                if not self.messages:
                    return
            try:
                self.do_wait_user({})
            except Aborted:
                continue
            words = "ran: %s" % (self.current.get("message") or {}).get("content")
            self.assistant({"type": "text", "text": words})
            self.result("success", words)

    def do_wait_eof(self, step):
        """Waits (60 s at most) until stdin has ended: what follows happens with the input closed, with no timer."""
        with self.cond:
            self.cond.wait_for(lambda: self.eof, 60)

    def do_answer_words(self, step):
        """A turn with a good result for every further word, until stdin ends: as the real CLI starts on a word at once."""
        while True:
            self.do_wait_user(step)
            self.result("success", step["answer_words"])

    def do_exit(self, step):
        self.exit(step["exit"])

    def do_kill_self(self, step):
        os.kill(os.getpid(), step["kill_self"])

    def do_ignore_term(self, step):
        self.ignore_term = step["ignore_term"]

    # --- the run

    def run(self):
        self.begin()
        self.check_startup()
        runs = self.read_json("script.json", [])
        if self.spawn >= len(runs):
            self.bad_script("no script for spawn %d (the script has %d)" % (self.spawn, len(runs)))
        steps = runs[self.spawn]
        lead = steps[:1] if steps and "start_after" in steps[0] else []
        steps = steps[len(lead):]
        if not (steps and steps[0].get("wait_user")):
            steps = [{"wait_user": True}] + steps
        steps = lead + steps
        threading.Thread(target=self.read_stdin, daemon=True).start()
        skipping = False
        for step in steps:
            if skipping and "wait_user" not in step:
                continue
            name = next((k for k in STEPS if k in step), None)
            if name is None:
                self.bad_script("unknown step %r" % (step,))
            try:
                skipping = False
                getattr(self, "do_" + name)(step)
            except Aborted:
                skipping = True
            except Exception as e:    # a step with a key it needs left out is a test author's mistake, like an unknown step
                write_all(2, traceback.format_exc().encode())
                self.bad_script("step %r failed: %r" % (step, e))
        if self.run_queued:
            self.run_the_queued()
        with self.cond:
            self.cond.wait_for(lambda: self.eof)
        self.exit_on_eof()


if __name__ == "__main__":
    Fake(sys.argv[2], sys.argv[3:]).run()    # sys.argv[1] is --dir

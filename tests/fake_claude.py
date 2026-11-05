"""A stand-in for `claude -p --input-format stream-json --output-format stream-json`, speaking the protocol as
probed on 2.1.318. Written by hk_testlib.make_fake_claude; stdlib only, run with `python3 -I`.

`--dir` holds script.json (runs[n] is the n-th spawn's list of steps), sessions.json and claude.log. A reader
thread sorts stdin; the main thread runs the steps. Step vocabulary: the handlers below, named do_<step>. The first
step of a run is an implied wait_user. After the last step it waits for stdin's end. Anything a test author got
wrong (a step it doesn't know, a spawn past the script) prints why on stderr and exits 3."""
from collections import deque
from contextlib import contextmanager
import fcntl
import json
import os
import signal
import sys
import threading
import time
import uuid

LOG_ENV = ("HK_CASE", "HK_AGENT", "HK_SOCKET", "HK_TOKEN_FILE", "PATH")
TOOLS = ["Agent", "AskUserQuestion", "Bash", "Edit", "ExitPlanMode", "Glob", "Grep", "Read", "ToolSearch", "Write"]
EOF_EXIT_S = 0.05
BAD_SCRIPT = 3
# A step's name is the first of these it holds: {"result":…,"text":…} is a result.
STEPS = ("wait_user", "wait_message", "result", "tool", "ask", "question", "plan", "control", "denied", "task",
         "background", "rate_limit", "partial", "text", "noise", "raw_hex", "huge", "event", "stderr", "sleep", "exit",
         "kill_self", "ignore_term")


def write_all(fd, data):
    try:
        while data:
            data = data[os.write(fd, data):]
    except OSError:    # the host closed its end
        pass


def flag(argv, name):
    return argv[argv.index(name) + 1] if name in argv[:-1] else None


class Fake:
    def __init__(self, dir, argv):
        self.dir = dir
        self.argv = argv
        self.log_fd = os.open(os.path.join(dir, "claude.log"), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        self.spawn = None
        self.sid = None
        self.mode = None
        self.ignore_term = False
        self.emit_lock = threading.Lock()
        self.ids = 0
        self.denials = []    # this turn's, for a result that names none
        self.tasks = []    # live background tasks
        self.cond = threading.Condition()    # guards the five below
        self.messages = deque()
        self.answers = {}    # request_id -> the control_response's "response"
        self.eof = False
        self.in_tool = False
        self.interrupted = False

    # --- the log, and leaving

    def log(self, **fields):
        os.write(self.log_fd, (json.dumps({"spawn": self.spawn, **fields}) + "\n").encode())

    def exit(self, rc):
        self.log(exit=rc)
        os._exit(rc)

    def bad_script(self, why):
        write_all(2, ("fake claude: %s\n" % why).encode())
        self.exit(BAD_SCRIPT)

    def exit_on_eof(self):
        time.sleep(EOF_EXIT_S)
        self.exit(0)    # background tasks die with the process

    def on_signal(self, signum, frame):
        self.log(signal=signum)
        if signum == signal.SIGTERM and self.ignore_term:
            return
        self.log(exit=-signum)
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
        """Take the next spawn number, settle the session and the mode, log the spawn. False: no such session."""
        resume = flag(self.argv, "--resume")
        asked = flag(self.argv, "--permission-mode")
        with self.locked():
            self.spawn = self.read_json("count.json", 0)
            self.write_json("count.json", self.spawn + 1)
            sessions = self.read_json("sessions.json", {})
            known = resume is None or resume in sessions
            self.sid = resume or flag(self.argv, "--session-id") or str(uuid.uuid4())
            last = sessions.get(self.sid, {}).get("mode")
            if asked:
                self.mode = "default" if asked == "manual" else asked
            else:
                self.mode = "plan" if last == "plan" else "default"
            if known:
                sessions[self.sid] = {"mode": self.mode}
                self.write_json("sessions.json", sessions)
            for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
                signal.signal(signum, self.on_signal)
            self.log(argv=self.argv, env={k: os.environ[k] for k in LOG_ENV if k in os.environ}, cwd=os.getcwd(),
                     mode=self.mode)
        return known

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
            self.log(stdin=line)
            self.sort(line)
        with self.cond:
            self.eof = True
            self.cond.notify_all()

    def sort(self, line):
        kind = line.get("type")
        request = line.get("request") if isinstance(line.get("request"), dict) else {}
        response = line.get("response") if isinstance(line.get("response"), dict) else {}
        is_interrupt = kind == "control_request" and request.get("subtype") == "interrupt"
        with self.cond:
            if kind == "user":
                self.messages.append(line)
            elif kind == "control_response":
                self.answers[response.get("request_id")] = response
            elif is_interrupt and self.in_tool:
                self.interrupted = True
            self.cond.notify_all()
        if is_interrupt:
            self.emit({"type": "control_response",
                       "response": {"subtype": "success", "request_id": line.get("request_id")}})

    def next_message(self):
        with self.cond:
            self.cond.wait_for(lambda: self.messages or self.eof)
            if self.messages:
                return self.messages.popleft()
        self.exit_on_eof()

    # --- stdout

    def emit(self, obj):
        with self.emit_lock:
            write_all(1, (json.dumps(obj) + "\n").encode())

    def event(self, type, **fields):
        self.emit({"type": type, **fields, "uuid": str(uuid.uuid4()), "session_id": self.sid})

    def system(self, subtype, **fields):
        self.event("system", subtype=subtype, **fields)

    def new_id(self, prefix):
        with self.cond:
            self.ids += 1
            return "%s_%d" % (prefix, self.ids)

    def assistant(self, block, parent=None):
        self.event("assistant", message={"role": "assistant", "content": [block]}, parent_tool_use_id=parent)

    def tool_use(self, tool, input, parent=None, id=None):
        id = id or self.new_id("toolu")
        self.assistant({"type": "tool_use", "id": id, "name": tool, "input": input}, parent)
        return id

    def tool_result(self, id, content, is_error=False, parent=None):
        self.event("user", message={"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": id, "content": content, "is_error": is_error}]},
            parent_tool_use_id=parent)

    def init(self):
        self.system("init", cwd=os.getcwd(), tools=TOOLS, permissionMode=self.mode)

    def result(self, subtype, text="", is_error=None, denials=None):
        self.event("result", subtype=subtype, is_error=subtype != "success" if is_error is None else is_error,
                   result=text, permission_denials=self.denials if denials is None else denials)

    # --- control requests

    def control(self, **request):
        """Send a control_request (as probed, nothing else on its envelope) and wait for its answer."""
        id = self.new_id("req")
        self.emit({"type": "control_request", "request_id": id, "request": request})
        with self.cond:
            self.cond.wait_for(lambda: id in self.answers or self.eof)
            answer = self.answers.get(id)
        if answer is None:    # stdin ended: nobody can answer now
            self.exit_on_eof()
        return answer

    def prompt(self, tool, input, description="", parent=None, **extra):
        """A can_use_tool: returns (tool_use id, updatedInput) if allowed. A deny or a refusal gets its tool_result
        here, and returns (tool_use id, None)."""
        id = self.tool_use(tool, input, parent)
        answer = self.control(subtype="can_use_tool", tool_name=tool, input=input, description=description,
                              tool_use_id=id, **extra)
        said = answer.get("response") if isinstance(answer.get("response"), dict) else {}
        if said.get("behavior") == "allow":
            return id, said.get("updatedInput", input)
        self.denials.append({"tool_name": tool, "tool_use_id": id, "tool_input": input})
        self.tool_result(id, said.get("message", answer.get("error", "denied")), True, parent)
        return id, None

    # --- the steps; do_tool alone returns True, when the rest of the turn is off

    def do_wait_user(self, step):
        self.next_message()
        self.denials = []
        self.init()

    def do_wait_message(self, step):
        self.next_message()

    def do_partial(self, step):
        self.event("stream_event", event={"type": "content_block_delta", "index": 0,
                                          "delta": {"type": "text_delta", "text": step["partial"]}},
                   parent_tool_use_id=step.get("parent"))

    def do_text(self, step):
        self.assistant({"type": "text", "text": step["text"]}, step.get("parent"))

    def do_tool(self, step):
        """Optional "id" names the tool_use, for a script whose later steps refer to it."""
        parent = step.get("parent")
        with self.cond:
            self.in_tool, self.interrupted = True, False    # before tool_use: the host may interrupt on seeing it
        id = self.tool_use(step["tool"], step.get("input", {}), parent, step.get("id"))
        task = None
        if step["tool"] == "Bash":
            task = self.new_id("task")
            self.system("task_started", task_id=task, tool_use_id=id, task_type="local_bash", is_backgrounded=False,
                        description=step.get("input", {}).get("description", ""))
        with self.cond:
            self.cond.wait_for(lambda: self.interrupted, step.get("seconds", 0))
            interrupted = self.interrupted
            self.in_tool = False
        if task:
            self.system("task_notification", task_id=task, tool_use_id=id, output_file="", summary="",
                        status="stopped" if interrupted else "completed")
        if interrupted:
            self.tool_result(id, "Interrupted by the host", True, parent)
            self.result("error_during_execution")
            return True
        self.tool_result(id, step.get("output", ""), step.get("is_error", False), parent)

    def do_ask(self, step):
        ask = step["ask"]
        extra = {k: ask[k] for k in ("agent_id", "requires_user_interaction") if k in ask}
        id, allowed = self.prompt(ask["tool"], ask.get("input", {}), ask.get("description", ""), ask.get("parent"),
                                  **extra)
        if allowed is not None:
            self.tool_result(id, step.get("output", ""), False, ask.get("parent"))

    def do_question(self, step):
        id, allowed = self.prompt("AskUserQuestion", {"questions": step["question"]}, requires_user_interaction=True)
        if allowed is not None:
            answers = allowed.get("answers")
            said = ('Your questions have been answered: %s. You can now continue with these answers in mind.'
                    % ", ".join('"%s"="%s"' % pair for pair in answers.items())
                    if answers else "The user did not answer the questions.")
            self.tool_result(id, step.get("output", said))

    def do_plan(self, step):
        input = {"plan": step["plan"], "planFilePath": os.path.join(os.getcwd(), "plan.md")}
        id, allowed = self.prompt("ExitPlanMode", input, requires_user_interaction=True)
        if allowed is not None:
            self.set_mode("default")
            self.system("status", status=None, permissionMode="default")
            self.tool_result(id, step.get("output", "User has approved your plan. You can now start coding."))

    def do_control(self, step):
        self.control(subtype=step["control"])

    def do_denied(self, step):
        denied = step["denied"]
        tool, input = denied["tool"], denied.get("input", {})
        id = self.tool_use(tool, input)
        fields = {"decision_reason": denied["reason"]} if "reason" in denied else {}
        self.system("permission_denied", tool_name=tool, tool_use_id=id, message=denied["message"],
                    decision_reason_type=denied.get("reason_type", "rule"), **fields)
        self.tool_result(id, denied["message"], True)
        self.denials.append({"tool_name": tool, "tool_use_id": id, "tool_input": input})

    def do_task(self, step):
        task = step["task"]
        self.system("task_started", task_id=task["id"], tool_use_id=task["tool_use_id"], task_type="local_agent",
                    description=task.get("description", ""), subagent_type="general-purpose", is_backgrounded=False)

    def background_changed(self, add=None, drop=None):
        with self.cond:
            self.tasks = [t for t in self.tasks if t["task_id"] != drop] + ([add] if add else [])
            tasks = list(self.tasks)
        self.system("background_tasks_changed", tasks=tasks)

    def do_background(self, step):
        bg = step["background"]
        description = bg.get("description", "")
        id = self.tool_use("Bash", {"command": description, "description": description, "run_in_background": True})
        self.background_changed(add={"task_id": bg["id"], "task_type": "local_bash", "description": description})
        self.system("task_started", task_id=bg["id"], tool_use_id=id, description=description, is_backgrounded=True,
                    task_type="local_bash")
        self.tool_result(id, "Command running in background with ID: %s" % bg["id"])
        threading.Thread(target=self.finish_background, args=(bg, id), daemon=True).start()

    def finish_background(self, bg, id):
        time.sleep(bg.get("seconds", 0))
        self.system("task_notification", task_id=bg["id"], tool_use_id=id, status="completed", output_file="",
                    summary=bg.get("description", ""))
        self.background_changed(drop=bg["id"])
        if "then_result" in bg:    # as seen: a new turn of its own
            self.init()
            self.assistant({"type": "text", "text": bg["then_result"]})
            self.result("success", bg["then_result"], False, [])

    def do_result(self, step):
        self.result(step["result"], step.get("text", ""), step.get("is_error"), step.get("denials"))

    def do_rate_limit(self, step):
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

    def do_exit(self, step):
        self.exit(step["exit"])

    def do_kill_self(self, step):
        os.kill(os.getpid(), step["kill_self"])

    def do_ignore_term(self, step):
        self.ignore_term = step["ignore_term"]

    # --- the run

    def run(self):
        if not self.begin():
            write_all(2, ("No conversation found with session ID: %s\n" % self.sid).encode())
            self.exit(1)
        runs = self.read_json("script.json", [])
        if self.spawn >= len(runs):
            self.bad_script("no script for spawn %d (the script has %d)" % (self.spawn, len(runs)))
        steps = runs[self.spawn]
        if not (steps and steps[0].get("wait_user")):
            steps = [{"wait_user": True}] + steps
        threading.Thread(target=self.read_stdin, daemon=True).start()
        skipping = False
        for step in steps:
            if skipping and "wait_user" not in step:
                continue
            name = next((k for k in STEPS if k in step), None)
            if name is None:
                self.bad_script("unknown step %r" % (step,))
            skipping = getattr(self, "do_" + name)(step) is True
        with self.cond:
            self.cond.wait_for(lambda: self.eof)
        self.exit_on_eof()


if __name__ == "__main__":
    Fake(sys.argv[2], sys.argv[3:]).run()    # sys.argv[1] is --dir

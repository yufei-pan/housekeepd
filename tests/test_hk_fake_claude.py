"""The fake `claude`: each test drives it as the daemon will, with Popen and raw JSON lines."""
import io
import itertools
import json
import os
import signal
import subprocess
import threading
import time

import pytest

import fake_claude
from hk_testlib import make_fake_claude, wait_until

SID = "11111111-1111-4111-8111-111111111111"
OTHER = "22222222-2222-4222-8222-222222222222"
DONE = {"result": "success", "text": "done"}
# What the daemon passes before its session and mode flags; `start` puts it in front of the test's own.
BASE = ["-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose",
        "--include-partial-messages", "--permission-prompt-tool", "stdio"]
CUT = "The user doesn't want to proceed with this tool use."


class Proc:
    """One fake process: send JSON lines, collect what it prints."""

    numbers = itertools.count()

    def __init__(self, fake, *args, cwd=None, env=None):
        self.stderr_path = "%s.%d.stderr" % (fake.path, next(self.numbers))    # one file per process
        self.sid = next((args[i + 1] for i, a in enumerate(args[:-1]) if a in ("--session-id", "--resume")), SID)
        with open(self.stderr_path, "wb") as err:
            self.p = subprocess.Popen([fake.path, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err,
                                      cwd=cwd, env=env, bufsize=0)
        self.raw = []    # every stdout line, as bytes
        self.events = []    # the ones that parse
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        # buffered, as the daemon reads it (hkcore/agent.py): a line read off the unbuffered pipe itself takes one read
        # call per byte, about 2 s for the 9 MiB line unloaded, and past wait_until's 30 s on a host at load 370
        for line in io.BufferedReader(self.p.stdout, 1 << 16):
            self.raw.append(line)
            try:
                self.events.append(json.loads(line))
            except ValueError:
                pass

    def send(self, obj):
        self.p.stdin.write((json.dumps(obj) + "\n").encode())

    def say(self, text, uuid=None):
        self.send({"type": "user", "message": {"role": "user", "content": text}, "parent_tool_use_id": None,
                   "session_id": self.sid, **({"uuid": uuid} if uuid else {})})

    def answer(self, request_id, response):
        self.send({"type": "control_response",
                   "response": {"subtype": "success", "request_id": request_id, "response": response}})

    def interrupt(self, **request):
        self.send({"type": "control_request", "request_id": "int-1", "request": {"subtype": "interrupt", **request}})

    def close(self):
        self.p.stdin.close()

    def of(self, type, subtype=None):
        return [e for e in self.events if e.get("type") == type and (subtype is None or e.get("subtype") == subtype)]

    def next(self, type, subtype=None, count=1):
        """Wait for the count-th event of that type, and return it."""
        wait_until(lambda: len(self.of(type, subtype)) >= count)
        return self.of(type, subtype)[count - 1]

    def request(self, count=1):
        return self.next("control_request", count=count)

    def tool_results(self):
        return [b for e in self.of("user") for b in e["message"]["content"] if b.get("type") == "tool_result"]

    def blocks(self, kind):
        """The content blocks of that kind in assistant events: the daemon reads text and tool_use, and ignores the
        thinking blocks the fake sends unasked."""
        return [b for e in self.of("assistant") for b in e["message"]["content"] if b["type"] == kind]

    def tail(self, since):
        """(type, subtype) of every event after the first `since`."""
        return [(e["type"], e.get("subtype")) for e in self.events[since:]]

    def finish(self):
        """Close stdin if still open, wait for the exit and the last output; returns the exit code."""
        if not self.p.stdin.closed:
            self.close()
        rc = self.p.wait(10)
        self.reader.join(10)
        return rc

    def stderr(self):
        with open(self.stderr_path, "rb") as f:
            return f.read().decode()


@pytest.fixture
def start():
    procs = []

    def _start(fake, *args, base=True, **kw):
        args = args or ("--session-id", SID, "--permission-mode", "manual")
        procs.append(Proc(fake, *(BASE if base else ()), *args, **kw))
        return procs[-1]
    yield _start
    for proc in procs:
        if proc.p.poll() is None:
            proc.p.kill()
            proc.p.wait()
        proc.reader.join(10)
        proc.p.stdout.close()
        if not proc.p.stdin.closed:
            try:
                proc.p.stdin.close()
            except OSError:
                pass


def test_init_reports_the_mode_and_comes_again_each_turn(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[DONE, {"wait_user": True}, DONE]])
    proc = start(fake)
    proc.say("one")
    init = proc.next("system", "init")
    assert init["permissionMode"] == "default"    # manual reads default
    assert init["session_id"] == SID
    assert init["cwd"] == os.getcwd()
    assert "Bash" in init["tools"]
    proc.next("result")
    assert len(proc.of("system", "init")) == 1
    proc.say("two")
    assert proc.next("system", "init", 2)["permissionMode"] == "default"
    proc.next("result", count=2)
    assert proc.finish() == 0
    assert fake.mode(0) == "default"


def test_the_flag_sets_the_mode(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[]])
    proc = start(fake, "--session-id", SID, "--permission-mode", "auto")
    proc.say("x")
    assert proc.next("system", "init")["permissionMode"] == "auto"
    assert proc.finish() == 0
    assert fake.mode(0) == "auto"


def test_the_flag_may_be_written_with_an_equals_sign(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[]])
    proc = start(fake, "--session-id=%s" % SID, "--permission-mode=plan")
    proc.say("x")
    assert proc.next("system", "init")["permissionMode"] == "plan"
    assert proc.finish() == 0


def test_resume_of_an_unknown_session_prints_the_message_and_a_result(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[]])
    proc = start(fake, "--resume", SID, "--permission-mode", "default")
    proc.say("never read")    # as seen: a queued line is ignored and the process exits by itself
    assert proc.p.wait(10) == 1
    proc.reader.join(10)
    assert proc.stderr() == "No conversation found with session ID: %s\n" % SID
    assert fake.spawns()[0]["argv"] == [*BASE, "--resume", SID, "--permission-mode", "default"]
    assert len(proc.events) == 1    # one result, and no init before it
    done = proc.events[0]
    assert done["type"] == "result" and done["subtype"] == "error_during_execution" and done["is_error"] is True
    assert done["errors"] == ["No conversation found with session ID: %s" % SID]
    assert "result" not in done
    assert done["session_id"] == SID and done["num_turns"] == 0 and done["permission_denials"] == []


def test_resume_finds_a_listed_session_and_one_it_made_until_they_are_forgotten(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[DONE], [DONE], [DONE], []], sessions=[OTHER])
    listed = start(fake, "--resume", OTHER)
    listed.say("x")
    assert listed.next("system", "init")["session_id"] == OTHER
    assert listed.finish() == 0

    made = start(fake, "--session-id", SID)
    made.say("x")
    made.next("result")
    assert made.finish() == 0
    again = start(fake, "--resume", SID)
    again.say("x")
    again.next("result")
    assert again.finish() == 0

    fake.forget_sessions()
    gone = start(fake, "--resume", SID)
    assert gone.finish() == 1
    assert "No conversation found with session ID: %s" % SID in gone.stderr()


def test_a_session_exists_once_a_message_was_taken(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[], [DONE], []])
    silent = start(fake, "--session-id", SID)    # closed before any message: no transcript yet
    assert silent.finish() == 0
    again = start(fake, "--session-id", SID)    # so the same id is free
    again.say("x")
    again.next("result")
    assert again.finish() == 0
    used = start(fake, "--session-id", SID)    # and now it is not
    assert used.p.wait(10) == 1
    used.reader.join(10)
    assert used.stderr() == "Error: Session ID %s is already in use.\n" % SID
    assert used.raw == []    # nothing on stdout, as seen


def test_session_id_refusals_use_the_real_words(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[], []], sessions=[OTHER])
    bad = start(fake, "--session-id", "not-a-uuid")
    assert bad.p.wait(10) == 1
    assert bad.stderr() == "Error: Invalid session ID. Must be a valid UUID.\n"
    both = start(fake, "--resume", OTHER, "--session-id", SID)
    assert both.p.wait(10) == 1
    assert both.stderr() == ("Error: --session-id can only be used with --continue or --resume if --fork-session is "
                             "also specified.\n")


def test_the_flags_the_daemon_must_pass_are_checked(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[], [], [], []])
    fake.script_errors_expected = True    # a refused flag set is the fake's own check
    no_verbose = start(fake, "-p", "--input-format", "stream-json", "--output-format", "stream-json", base=False)
    assert no_verbose.p.wait(10) == 1
    assert no_verbose.stderr() == "Error: When using --print, --output-format=stream-json requires --verbose\n"
    no_output = start(fake, "-p", "--input-format", "stream-json", "--verbose", base=False)
    assert no_output.p.wait(10) == 1
    assert no_output.stderr() == "Error: --input-format=stream-json requires output-format=stream-json.\n"
    no_print = start(fake, "--input-format", "stream-json", "--output-format", "stream-json", "--verbose", base=False)
    assert no_print.p.wait(10) == 1
    assert no_print.stderr() == "Error: --input-format=stream-json requires --print.\n"
    text_mode = start(fake, "-p", "--verbose", base=False)    # the fake speaks stream-json only
    assert text_mode.p.wait(10) == 3
    assert "stream-json" in text_mode.stderr()


def test_a_prompt_needs_the_prompt_tool_and_a_partial_needs_its_flag(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"ask": {"tool": "Bash", "input": {}}}], [{"partial": "x"}]])
    fake.script_errors_expected = True
    flags = ["-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose"]
    ask = start(fake, *flags, "--include-partial-messages", "--session-id", SID, base=False)
    ask.say("x")
    assert ask.p.wait(10) == 3
    assert "--permission-prompt-tool stdio" in ask.stderr()
    assert ask.of("control_request") == []
    partial = start(fake, *flags, "--permission-prompt-tool", "stdio", "--session-id", OTHER, base=False)
    partial.say("x")
    assert partial.p.wait(10) == 3
    assert "--include-partial-messages" in partial.stderr()


def test_plan_sticks_on_a_resume_without_the_flag(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[DONE], [DONE], [DONE]])
    first = start(fake, "--session-id", SID, "--permission-mode", "plan")
    first.say("x")
    assert first.next("system", "init")["permissionMode"] == "plan"
    assert all(s["status"] == "requesting" for s in first.of("system", "status"))    # none names plan, as seen
    assert first.finish() == 0

    resumed = start(fake, "--resume", SID)
    resumed.say("x")
    assert resumed.next("system", "init")["permissionMode"] == "plan"
    assert resumed.finish() == 0
    assert fake.mode(1) == "plan"
    status = resumed.of("system", "status")[0]    # as seen, a status naming plan comes before the init
    assert status["permissionMode"] == "plan"
    assert resumed.events.index(status) < resumed.events.index(resumed.of("system", "init")[0])

    told = start(fake, "--resume", SID, "--permission-mode", "default")    # the flag wins, and the session leaves plan
    told.say("x")
    assert told.next("system", "init")["permissionMode"] == "default"
    assert told.finish() == 0


def test_without_the_flag_only_plan_sticks_and_the_rest_is_auto(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[DONE], [DONE], [DONE]])
    first = start(fake, "--session-id", SID, "--permission-mode", "manual")
    first.say("x")
    assert first.finish() == 0
    resumed = start(fake, "--resume", SID)    # the user's settings default, not what the session ended with
    resumed.say("x")
    assert resumed.next("system", "init")["permissionMode"] == "auto"
    assert resumed.finish() == 0
    assert fake.mode(1) == "auto"
    fresh = start(fake, "--session-id", OTHER)
    fresh.say("x")
    assert fresh.next("system", "init")["permissionMode"] == "auto"
    assert fresh.finish() == 0


def test_allowing_a_plan_leaves_plan_mode_and_denying_stays(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"plan": "# deny me"}, DONE], [{"plan": "# allow me"}, DONE], [DONE]])
    denied = start(fake, "--session-id", SID, "--permission-mode", "plan")
    denied.say("x")
    req = denied.request()
    assert req["request"]["tool_name"] == "ExitPlanMode"
    assert req["request"]["input"]["plan"] == "# deny me"
    assert req["request"]["requires_user_interaction"] is True
    assert "description" not in req["request"]    # as seen
    denied.answer(req["request_id"], {"behavior": "deny", "message": "change it"})
    denied.next("result")
    assert denied.tool_results()[0]["is_error"] is True
    assert denied.tool_results()[0]["content"] == "change it"
    assert denied.finish() == 0

    allowed = start(fake, "--resume", SID)
    allowed.say("x")
    assert allowed.next("system", "init")["permissionMode"] == "plan"
    req = allowed.request()
    allowed.answer(req["request_id"], {"behavior": "allow", "updatedInput": req["request"]["input"]})
    wait_until(lambda: [e for e in allowed.of("system", "status") if e.get("permissionMode") == "default"])
    allowed.next("result")
    assert "is_error" not in allowed.tool_results()[0]    # absent on a non-Bash success, as seen
    assert allowed.finish() == 0

    after = start(fake, "--resume", SID)    # it left plan, so a resume without the flag gives the settings default
    after.say("x")
    assert after.next("system", "init")["permissionMode"] == "auto"
    assert after.finish() == 0


def test_a_prompt_round_trip_has_the_probed_shape(tmp_path, start):
    ask = {"tool": "Bash", "input": {"command": "ls /x"}, "description": "list it"}
    fake = make_fake_claude(tmp_path, [[{"ask": ask, "output": "the listing"}, {"ask": ask, "output": "never shown"},
                                        DONE]])
    proc = start(fake)
    proc.say("x")
    req = proc.request()
    body = req["request"]
    use = proc.blocks("tool_use")[0]
    assert use == {"type": "tool_use", "id": body["tool_use_id"], "name": "Bash", "input": {"command": "ls /x"},
                   "caller": {"type": "direct"}}
    assert body["subtype"] == "can_use_tool"
    assert body["tool_name"] == "Bash" and body["display_name"] == "Bash"
    assert body["input"] == {"command": "ls /x"}
    assert body["description"] == "list it"
    assert "agent_id" not in body and "requires_user_interaction" not in body
    assert req["request_id"]
    assert set(req) == {"type", "request_id", "request"}    # as probed: nothing else on the envelope

    proc.answer(req["request_id"], {"behavior": "allow", "updatedInput": body["input"]})
    wait_until(lambda: proc.tool_results())
    result = proc.tool_results()[0]
    assert result == {"type": "tool_result", "tool_use_id": body["tool_use_id"], "content": "the listing",
                      "is_error": False}

    second = proc.request(2)
    assert second["request_id"] != req["request_id"]
    proc.answer(second["request_id"], {"behavior": "deny", "message": "no thanks"})
    done = proc.next("result")
    result = proc.tool_results()[1]
    assert result["is_error"] is True
    assert result["content"] == "no thanks"
    assert done["permission_denials"] == [{"tool_name": "Bash", "tool_use_id": second["request"]["tool_use_id"],
                                           "tool_input": {"command": "ls /x"}}]
    assert proc.finish() == 0


def test_a_prompt_has_a_description_only_when_the_step_gives_one(tmp_path, start):
    questions = [{"question": "Which?", "header": "Pick", "multiSelect": False, "options": []}]
    fake = make_fake_claude(tmp_path, [[{"ask": {"tool": "Read", "input": {"file_path": "/x"}}},
                                        {"question": questions}, {"plan": "# p"}, DONE]])
    proc = start(fake)
    proc.say("x")
    for n in (1, 2, 3):
        req = proc.request(n)
        assert "description" not in req["request"]
        assert req["request"]["display_name"] == req["request"]["tool_name"]
        proc.answer(req["request_id"], {"behavior": "allow", "updatedInput": req["request"]["input"]})
    proc.next("result")
    assert proc.finish() == 0


def test_a_refused_prompt_is_an_error_result(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"ask": {"tool": "Bash", "input": {}}, "output": "no"}, DONE]])
    proc = start(fake)
    proc.say("x")
    req = proc.request()
    proc.send({"type": "control_response",
               "response": {"subtype": "error", "request_id": req["request_id"], "error": "not supported"}})
    proc.next("result")
    assert proc.tool_results()[0]["is_error"] is True
    assert proc.tool_results()[0]["content"] == "not supported"
    assert proc.finish() == 0


def test_a_subagent_prompt_carries_agent_id_equal_to_task_id(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[
        {"task": {"id": "a70f", "tool_use_id": "toolu_agent", "description": "sub"}},
        {"ask": {"tool": "Bash", "input": {"command": "touch x"}, "agent_id": "a70f",
                 "requires_user_interaction": True}, "output": ""},
        DONE]])
    proc = start(fake)
    proc.say("x")
    started = proc.next("system", "task_started")
    assert started["tool_use_id"] == "toolu_agent"
    assert started["description"] == "sub"
    assert started["task_type"] == "local_agent"
    assert proc.next("system", "task_progress")["task_id"] == "a70f"
    body = proc.request()["request"]
    assert body["agent_id"] == started["task_id"]
    assert body["requires_user_interaction"] is True


def test_an_answer_to_a_question_is_logged_as_sent(tmp_path, start):
    questions = [{"question": "Which?", "header": "Pick", "multiSelect": True,
                  "options": [{"label": "a", "description": ""}, {"label": "b", "description": ""}]}]
    fake = make_fake_claude(tmp_path, [[{"question": questions}, {"question": questions}, DONE]])
    proc = start(fake)
    proc.say("x")
    req = proc.request()
    assert req["request"]["tool_name"] == "AskUserQuestion"
    assert req["request"]["input"] == {"questions": questions}
    assert req["request"]["requires_user_interaction"] is True
    proc.answer(req["request_id"], {"behavior": "allow",
                                    "updatedInput": {"questions": questions, "answers": {"Which?": "a, b"}}})
    wait_until(lambda: proc.tool_results())
    assert "is_error" not in proc.tool_results()[0]    # absent on a non-Bash success, as seen
    assert '"Which?"="a, b"' in proc.tool_results()[0]["content"]
    sent = [m for m in fake.stdin(0) if m["type"] == "control_response"]
    assert sent[0]["response"]["response"]["updatedInput"]["answers"] == {"Which?": "a, b"}

    req = proc.request(2)
    proc.answer(req["request_id"], {"behavior": "deny", "message": "The user is not available to answer."})
    proc.next("result")
    assert proc.tool_results()[1] == {"type": "tool_result", "tool_use_id": req["request"]["tool_use_id"],
                                      "content": "The user is not available to answer.", "is_error": True}


def test_a_withdrawn_prompt_is_cancelled_and_the_tool_runs(tmp_path, start):
    ask = {"tool": "Bash", "input": {"command": "ls"}, "withdraw": True}
    fake = make_fake_claude(tmp_path, [[{"ask": ask, "output": "ran by itself"}, DONE]])
    proc = start(fake)
    proc.say("x")
    req = proc.request()
    cancel = proc.next("control_cancel_request")
    assert cancel == {"type": "control_cancel_request", "request_id": req["request_id"]}    # as seen: nothing else
    done = proc.next("result")
    assert proc.tool_results() == [{"type": "tool_result", "tool_use_id": req["request"]["tool_use_id"],
                                    "content": "ran by itself", "is_error": False}]
    assert done["permission_denials"] == []
    proc.answer(req["request_id"], {"behavior": "deny", "message": "too late"})    # for a request that is gone
    assert proc.finish() == 0
    assert len(proc.tool_results()) == 1


def test_interrupt_ends_a_tool_in_the_order_seen(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[
        {"tool": "Bash", "input": {"command": "sleep 60"}, "output": "never", "seconds": 60},
        {"text": "not after an interrupt"},
        {"result": "success", "text": "not after an interrupt"},
        {"wait_user": True},
        {"result": "success", "text": "second turn"}]])
    proc = start(fake)
    proc.say("x")
    started = proc.next("system", "task_started")    # 3 s into the run: the cut comes after it
    use = proc.blocks("tool_use")[0]
    assert started["tool_use_id"] == use["id"]
    assert started["task_type"] == "local_bash"
    assert started["is_backgrounded"] is False
    assert not proc.of("system", "task_notification")
    seen = len(proc.events)
    proc.interrupt()
    done = proc.next("result")
    assert proc.tail(seen) == [("control_response", None), ("system", "task_notification"), ("user", None),
                               ("user", None), ("result", "error_during_execution")]
    answer = proc.events[seen]
    assert answer["response"] == {"subtype": "success", "request_id": "int-1", "response": {"still_queued": []}}
    assert proc.of("system", "task_notification")[0]["task_id"] == started["task_id"]
    assert proc.of("system", "task_notification")[0]["status"] == "stopped"
    cut = proc.tool_results()[0]
    assert cut["tool_use_id"] == use["id"] and cut["is_error"] is True
    assert cut["content"].startswith(CUT) and "stopped while running" in cut["content"]
    assert proc.of("user")[1]["message"]["content"] == [
        {"type": "text", "text": "[Request interrupted by user for tool use]"}]
    assert done["subtype"] == "error_during_execution" and done["is_error"] is True
    assert done["terminal_reason"] == "aborted_tools"
    assert done["errors"] and "result" not in done    # an error result has errors and no result
    assert done["permission_denials"] == []
    assert {"type": "control_request", "request_id": "int-1", "request": {"subtype": "interrupt"}} in fake.stdin(0)

    proc.say("again")    # the session goes on
    assert proc.next("result", count=2)["result"] == "second turn"
    assert proc.finish() == 0    # its last result was a good one
    assert not any(b.get("text") == "not after an interrupt" for b in proc.blocks("text"))


LONG = {"tool": "Bash", "input": {"command": "sleep 20"}, "output": "never", "seconds": 60}
U1, U2 = "2ee365b0-ad81-496a-b59d-1ae4121deb0e", "0743504f-8a73-430a-b615-11fe2c727eb1"


def lifecycle(proc):
    return [(e["command_uuid"], e["state"]) for e in proc.of("command_lifecycle")]


def test_init_lists_the_probed_capabilities_and_an_old_cli_none(tmp_path, start):
    fake = make_fake_claude(tmp_path / "new", [[DONE]])
    proc = start(fake)
    proc.say("x")
    assert "interrupt_cancel_queued_v1" in proc.next("system", "init")["capabilities"]
    old = make_fake_claude(tmp_path / "old", [[DONE]], capabilities=[])
    proc = start(old)
    proc.say("x")
    assert proc.next("system", "init")["capabilities"] == []


U3, U4 = "6a0d3c47-5b1e-4f0a-9c2d-8e7f6a5b4c3d", "9b8a7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"


def marks(proc):
    """The frames a daemon could read for its lines, in order: each lifecycle frame, each init and result, and a status
    that names lines."""
    out = []
    for e in proc.events:
        if e.get("type") == "command_lifecycle":
            out.append((e["command_uuid"], e["state"]))
        elif e.get("type") == "result" or e.get("subtype") == "init":
            out.append(e.get("subtype") if e.get("type") == "system" else "result")
        elif e.get("subtype") == "status" and "user_message_uuids" in e:
            out.append(("status", *e["user_message_uuids"]))
    return out


def test_lifecycle_frames_come_as_probed(tmp_path, start):
    """As probed on 2.1.326 (r07, r16 of 2026-11-16): the first line starts before its init; two lines written during a
    tool start together at its result (the fold) with no init, and one result covers all three, the folded ones'
    `completed` before it and the turn's own after; a line written then, to an idle CLI, begins a turn of its own (a line
    written at the result itself, r12 to r14, is not played here)."""
    go = tmp_path / "tool.done"
    fake = make_fake_claude(tmp_path / "f", [[{"tool": "Bash", "input": {"command": "sleep 5"}, "until": str(go),
                                               "seconds": 30, "output": ""}, {"text": "both"}, DONE,
                                              {"wait_user": True}, DONE]])
    proc = start(fake)
    proc.say("x", U1)
    wait_until(lambda: proc.blocks("tool_use"))
    proc.say("a", U2)
    proc.say("b", U3)
    wait_until(lambda: len(fake.stdin(0)) == 3)    # a line is logged in the step that queues it: both are queued by now
    go.write_text("")
    wait_until(lambda: (U1, "completed") in lifecycle(proc))
    proc.say("c", U4)
    proc.next("result", count=2)
    assert proc.finish() == 0
    wait_until(lambda: (U4, "completed") in lifecycle(proc))
    assert marks(proc) == [(U1, "queued"), (U1, "started"), "init", ("status", U1), (U2, "queued"), (U3, "queued"),
                           (U2, "started"), (U3, "started"), ("status", U1, U2, U3), (U2, "completed"),
                           (U3, "completed"), "result", (U1, "completed"), (U4, "queued"), (U4, "started"), "init",
                           ("status", U4), "result", (U4, "completed")]


@pytest.mark.parametrize("capabilities", [[], ["interrupt_cancel_queued_v1"]])
def test_a_cli_that_doesnt_list_msg_lifecycle_sends_no_frame(tmp_path, start, capabilities):
    fake = make_fake_claude(tmp_path, [[LONG, DONE, {"wait_user": True}, DONE]], capabilities=capabilities)
    proc = start(fake)
    proc.say("x", U1)
    wait_until(lambda: proc.blocks("tool_use"))
    proc.say("queued", U2)
    wait_until(lambda: len(fake.stdin(0)) == 2)
    proc.interrupt(cancel_queued=True)    # [] ignores it and runs the line; the other cancels it: neither gets a frame
    proc.next("result")
    proc.finish()
    assert not proc.of("command_lifecycle")


def test_a_background_tasks_own_turn_starts_no_line(tmp_path, start):
    """As seen on 2.1.326 (b02 of the R31 build): the task's end brings an init and a result of its own, and no line
    gets a frame for it."""
    go = tmp_path / "task.done"
    fake = make_fake_claude(tmp_path / "f", [[{"background": {"id": "b1", "until": str(go), "then_result": "task done"}},
                                              DONE]])
    proc = start(fake)
    proc.say("x", U1)
    proc.next("result")
    go.write_text("")
    assert proc.next("result", count=2)["result"] == "task done"
    assert proc.finish() == 0
    # the launch's tool result has a status naming the turn's line, as after any tool result (b02); the task's turn none
    assert marks(proc) == [(U1, "queued"), (U1, "started"), "init", ("status", U1), ("status", U1), "result",
                           (U1, "completed"), "init", "result"]


def frame_names(proc):
    """The frames of the turns as a list of names, in the order they came. Kept: `init`, `status` and `task_started`
    (as their subtype), a task's `task_notification` (as `end <status>`), the background list (as `tasks=<n>`), and a
    `user` or `result` event (as its type), and an `assistant` event that carries text or a tool_use (as `assistant`).
    Not kept: the other system frames, `command_lifecycle`, stream events, thinking blocks and control frames."""
    out = []
    for e in proc.events:
        if e.get("type") == "system" and e.get("subtype") == "task_notification":
            out.append("end %s" % e["status"])
        elif e.get("type") == "system" and e.get("subtype") == "background_tasks_changed":
            out.append("tasks=%d" % len(e["tasks"]))
        elif e.get("type") == "system" and e.get("subtype") in ("init", "status", "task_started"):
            out.append(e["subtype"])
        elif e.get("type") in ("result", "user") \
                or e.get("type") == "assistant" and e["message"]["content"][0]["type"] in ("text", "tool_use"):
            out.append(e["type"])
    return out


def test_a_task_that_ends_while_the_model_writes_gets_its_turn_after_the_turns_result(tmp_path, start):
    """As probed on 2.1.330 (p02, p03 of the R71 probe, two runs each): the task's end comes mid-turn, while the text
    streams and before the complete text message, the text and the result follow, and the task's own turn begins only
    after that result (its init 8 to 21 ms later), never inside the turn."""
    go, said = tmp_path / "task.done", tmp_path / "said"
    task = {"id": "b1", "until": str(go), "then_result": "task done"}
    fake = make_fake_claude(tmp_path / "f", [[{"background": task}, {"partial": "1 2"}, {"wait_file": str(said)},
                                              {"text": "1 2 3"}, DONE]])
    proc = start(fake)
    proc.say("x", U1)
    wait_until(lambda: any(e["event"]["delta"]["type"] == "text_delta" for e in proc.of("stream_event")
                           if e["event"]["type"] == "content_block_delta"))    # the text is streaming
    go.write_text("")
    proc.next("system", "background_tasks_changed", 2)
    said.write_text("")
    assert proc.next("result", count=2)["result"] == "task done"
    assert proc.finish() == 0
    launch = ["init", "status", "assistant", "tasks=1", "task_started", "user", "status"]
    assert frame_names(proc) == [*launch, "end completed", "tasks=0", "assistant", "result",
                                 "init", "status", "assistant", "result"]


def test_a_task_that_ends_during_a_foreground_call_is_folded_in_with_no_turn_of_its_own(tmp_path, start):
    """As probed on 2.1.330 (p01 of the R71 probe, two runs): the task's end comes mid-call, and the call's result takes
    it into the turn under way. No turn of its own follows the turn's result."""
    go, call_done = tmp_path / "task.done", tmp_path / "call.done"
    fake = make_fake_claude(tmp_path / "f", [[{"background": {"id": "b1", "until": str(go), "then_result": "never"}},
                                              {"tool": "Bash", "input": {"command": "sleep 6"}, "until": str(call_done),
                                               "task_started": False}, DONE]])
    proc = start(fake)
    proc.say("x", U1)
    wait_until(lambda: len(proc.blocks("tool_use")) == 2)
    go.write_text("")
    proc.next("system", "background_tasks_changed", 2)
    call_done.write_text("")
    proc.next("result")
    assert proc.finish() == 0    # stdin's end, after the turn: the exit comes, with no other turn before it
    launch = ["init", "status", "assistant", "tasks=1", "task_started", "user", "status"]
    assert frame_names(proc) == [*launch, "assistant", "end completed", "tasks=0", "user", "status", "result"]


def own_turn_script(go, said, **task):
    """A turn that starts a background task, streams a few words, and ends with a result once `said` exists; the task
    ends (`go`) meanwhile, so its own turn waits for that result."""
    return [{"background": {"id": "b1", "until": str(go), "then_result": "its own turn", **task}}, {"partial": "1 2"},
            {"wait_file": str(said)}, {"text": "1 2 3"}, DONE]


def end_the_task_and_the_turn(proc, go, said):
    """The turn under way when the task ends, then the turn's result."""
    proc.say("x", U1)
    wait_until(lambda: any(e["event"]["type"] == "content_block_delta" and e["event"]["delta"]["type"] == "text_delta"
                           for e in proc.of("stream_event")))
    go.write_text("")
    proc.next("system", "background_tasks_changed", 2)    # the end, mid-turn
    said.write_text("")
    return proc.next("result")


def test_a_sigterm_while_a_gate_holds_the_tasks_own_turn_ends_the_process_with_no_init(tmp_path, start):
    """As probed on 2.1.330 (p05, p07 of the R71 probe: 8 of 8 SIGTERMs in the first ~1 ms after the result): the
    process exits 143 and the task's own turn never begins. No test can aim a signal at that millisecond, so
    `then_after` holds the turn in it until a file exists, and the signal lands in the hold. The test first checks that
    the hold holds: five gaps after the result (the real inits came 8 to 21 ms after it; the gap is 9 ms here) no `init`
    has come and the process lives, so the signal does land in the hold."""
    go, said, never = tmp_path / "task.done", tmp_path / "said", tmp_path / "never"
    fake = make_fake_claude(tmp_path / "f", [own_turn_script(go, said, then_after=str(never))])
    proc = start(fake)
    end_the_task_and_the_turn(proc, go, said)
    time.sleep(5 * fake_claude.TASK_TURN_AFTER_S)    # a fake that ignored the gate would have begun the turn by now
    assert len(proc.of("system", "init")) == 1 and proc.p.poll() is None
    proc.p.send_signal(signal.SIGTERM)
    assert proc.finish() == 143
    assert len(proc.of("system", "init")) == 1 and len(proc.of("result")) == 1


def test_the_gate_of_a_tasks_own_turn_opens_it(tmp_path, start):
    """The control of the test above: with the file there the turn begins, and runs to its result. The hold, not the
    task's end or the signal's time, kept it from beginning."""
    go, said, open_gate = tmp_path / "task.done", tmp_path / "said", tmp_path / "gate"
    fake = make_fake_claude(tmp_path / "f", [own_turn_script(go, said, then_after=str(open_gate))])
    proc = start(fake)
    end_the_task_and_the_turn(proc, go, said)
    open_gate.write_text("")
    assert proc.next("result", count=2)["result"] == "its own turn"
    assert proc.finish() == 0
    assert len(proc.of("system", "init")) == 2


def test_a_sigterm_right_after_the_result_ends_the_process_before_the_tasks_own_turn(tmp_path, start):
    """As probed on 2.1.330 (p07 termd_0 and termd_1, p05: 8 of 8): a SIGTERM read 0 or 1 ms after the result ends the
    process with no `init`; in those runs the line's `completed` came 5 to 14 ms after the result, after the signal. The
    fake sends its `completed` right after the result and signals itself at it (`kill_at` of `completed`, no gate), so
    the process ends there, before the gap opens, with `completed` its last frame. That stands for the first ms only:
    the real `completed` of the 20 runs that let the `init` out came 2 to 8 ms after the result, at or after the end of
    that part, and a SIGTERM read at it let the `init` out."""
    go, said = tmp_path / "task.done", tmp_path / "said"
    fake = make_fake_claude(tmp_path / "f", [[{"kill_at": "completed", "signal": 15}, *own_turn_script(go, said)]])
    proc = start(fake)
    end_the_task_and_the_turn(proc, go, said)
    assert proc.finish() == 143
    assert len(proc.of("system", "init")) == 1 and len(proc.of("result")) == 1
    assert proc.events[-1] == proc.of("command_lifecycle")[-1] and proc.events[-1]["state"] == "completed"


def test_a_sigterm_after_the_first_ms_lets_the_tasks_own_turns_init_and_status_out_first(tmp_path, start):
    """As probed on 2.1.330 (p07 termd_2 to termd_24: 11 of 11, the SIGTERM read 2 to 24 ms after the result, in 8 of
    them before the `init`): the turn's `init` and `status` (naming no line) come out, and the exit 143 follows, with no
    result. The fake signals itself at `taken`, TASK_TURN_DROP_S after the result: the probes' boundary, which the model
    calls the CLI taking the task's end off its queue (no frame shows it)."""
    go, said = tmp_path / "task.done", tmp_path / "said"
    fake = make_fake_claude(tmp_path / "f", [[{"kill_at": "taken", "signal": 15}, *own_turn_script(go, said)]])
    proc = start(fake)
    end_the_task_and_the_turn(proc, go, said)
    assert proc.finish() == 143
    assert frame_names(proc)[-3:] == ["result", "init", "status"]
    assert len(proc.of("result")) == 1 and "user_message_uuids" not in proc.of("system", "status")[-1]


def test_a_resume_after_a_dropped_tasks_turn_begins_with_its_stopped_notice_and_an_empty_turn(tmp_path, start):
    """As probed on 2.1.330 (the --resume after p05 of the R71 probe, two runs): the task's notification says
    `stopped`, then a turn with no model call (an init and an empty good result, `num_turns` 0, no status) before the
    line's own `started`, init and turn."""
    fake = make_fake_claude(tmp_path / "f", [[{"stopped_task": "b1"}, DONE]], sessions=[SID])
    proc = start(fake, "--resume", SID)
    proc.say("x", U1)
    proc.next("result", count=2)
    assert proc.finish() == 0
    notice = proc.of("system", "task_notification")
    assert [(n["task_id"], n["status"], n["output_file"]) for n in notice] == [("b1", "stopped", "")]
    assert proc.events.index(notice[0]) < proc.events.index(proc.of("system", "init")[0])
    empty = proc.of("result")[0]
    assert (empty["subtype"], empty["is_error"], empty["result"], empty["num_turns"]) == ("success", False, "", 0)
    assert "terminal_reason" not in empty    # the real one had no such key (p05's resume `.log.full`)
    assert marks(proc) == [(U1, "queued"), "init", "result", (U1, "started"), "init", ("status", U1), "result",
                           (U1, "completed")]


def test_a_stopped_task_on_a_new_session_is_a_script_error(tmp_path, start):
    fake = make_fake_claude(tmp_path / "f", [[{"stopped_task": "b1"}, DONE]])
    fake.script_errors_expected = True
    proc = start(fake)
    assert proc.finish() == 3
    assert fake.script_errors() == ["stopped_task needs a --resume: a new session has no task"]


def test_a_resumes_stopped_notice_comes_before_the_first_lines_queued(tmp_path, start):
    """As probed on 2.1.330 (the --resume after p05 of the R71 probe, two runs): the notice came 0.451 and 0.452 s after
    the spawn, the first line's `queued` 24 and 32 ms later. The line is written, and read, while the start-up is held
    (`start_after`); the notice is out before the reader starts, as a new session's hooks are. The reader's `queued`
    came first when the notice was a step run after it."""
    go = tmp_path / "start.go"
    fake = make_fake_claude(tmp_path / "f", [[{"start_after": str(go)}, {"stopped_task": "b1"}, DONE]], sessions=[SID])
    proc = start(fake, "--resume", SID)
    proc.say("x", U1)
    wait_until(lambda: (U1, "queued") in lifecycle(proc))
    go.write_text("")
    proc.next("result", count=2)
    assert proc.finish() == 0
    notice, queued = proc.of("system", "task_notification")[0], proc.of("command_lifecycle")[0]
    assert queued["state"] == "queued" and proc.events.index(notice) < proc.events.index(queued)


def test_a_stopped_task_after_the_first_lines_steps_is_a_script_error(tmp_path, start):
    """A resume's notice and empty turn come before the first line is taken, so a script that puts `stopped_task` after
    other steps is refused before any frame goes out: the test writes no line."""
    fake = make_fake_claude(tmp_path / "f", [[DONE, {"stopped_task": "b1"}]], sessions=[SID])
    fake.script_errors_expected = True
    proc = start(fake, "--resume", SID)
    assert proc.finish() == 3
    assert [e.split(":")[0] for e in fake.script_errors()] == ["stopped_task is a lead step"]
    assert not proc.of("system")


def test_a_stopped_task_whose_line_never_comes_is_a_script_error(tmp_path):
    """The empty turn waits for the first line, 60 s at most, as the other waits do; a test that never writes it gets a
    script error and not a turn that began on nothing. Run in this process, with the 60 s over at once."""
    fake, frames = in_process(tmp_path, "--resume", SID)
    fake.cond.wait_for = lambda predicate, timeout=None: predicate()    # the wait ran out
    with pytest.raises(Exited) as left:
        fake.do_stopped_task({"stopped_task": "b1"})
    assert left.value.args == (3,)
    assert [e["script_error"] for e in map(json.loads, (tmp_path / "claude.log").read_text().splitlines())
            if "script_error" in e] == ["stopped_task: no line was written within 60 s"]
    assert not frames


def test_cancel_queued_drops_what_waits_and_lists_the_stamped(tmp_path, start):
    """As probed (2.1.325, run 7): the waiting message is cancelled before the answer, which lists it, and no turn runs
    on it, not even a turn the script would give the next message. An unstamped one goes too, unlisted: not probed, and
    housekeepd stamps every line, so it never sends one. The tool has no task_started, which on a host slow enough to
    take 3 s to the interrupt would come between `seen` and it."""
    fake = make_fake_claude(tmp_path, [[{**LONG, "task_started": False}, DONE, {"wait_user": True}, DONE]])
    proc = start(fake)
    proc.say("x", U1)
    wait_until(lambda: proc.blocks("tool_use"))
    proc.say("queued", U2)
    proc.say("unstamped")
    wait_until(lambda: (U2, "queued") in lifecycle(proc) and len(fake.stdin(0)) == 3)
    seen = len(proc.events)
    proc.interrupt(cancel_queued=True)
    proc.next("result")
    assert proc.tail(seen)[:2] == [("command_lifecycle", None), ("control_response", None)]
    assert proc.events[seen + 1]["response"]["response"] == {"still_queued": [], "cancelled": [U2]}
    assert proc.finish() == 1    # the interrupted turn's error result is the last
    # the interrupted turn's own line is cancelled after its error result (r26 of the 2026-11-16 probe)
    assert lifecycle(proc) == [(U1, "queued"), (U1, "started"), (U2, "queued"), (U2, "cancelled"), (U1, "cancelled")]
    assert len(proc.of("system", "init")) == 1 and len(proc.of("result")) == 1


def test_a_plain_interrupt_leaves_what_waits_to_run_after_the_turn(tmp_path, start):
    """As probed (runs 1 to 3 and 6): the answer lists a stamped message as still queued, and once the interrupted turn
    is over the message runs as a turn of its own."""
    fake = make_fake_claude(tmp_path, [[LONG, DONE]])
    proc = start(fake)
    proc.say("x")
    wait_until(lambda: proc.blocks("tool_use"))
    proc.say("queued", U2)
    wait_until(lambda: len(fake.stdin(0)) == 2)
    proc.interrupt()
    assert proc.next("control_response")["response"]["response"] == {"still_queued": [U2]}
    assert proc.next("result", count=2)["result"] == "ran: queued"
    assert proc.of("result")[0]["terminal_reason"] == "aborted_tools"
    assert proc.finish() == 0
    assert proc.blocks("text")[-1]["text"] == "ran: queued"


def test_an_old_cli_ignores_cancel_queued_and_runs_what_waits(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[LONG, DONE]], capabilities=[])
    proc = start(fake)
    proc.say("x", U1)
    wait_until(lambda: proc.blocks("tool_use"))
    proc.say("queued", U2)
    wait_until(lambda: len(fake.stdin(0)) == 2)
    proc.interrupt(cancel_queued=True)
    assert proc.next("control_response")["response"]["response"] == {"still_queued": []}
    assert proc.next("result", count=2)["result"] == "ran: queued"
    assert proc.finish() == 0


def test_before_init_a_plain_interrupt_aborts_the_first_and_the_second_runs(tmp_path, start):
    """As probed (runs 10 and 12): the answer, then the first message's turn ends before any model call, and the second
    message runs."""
    gate = tmp_path / "go"
    fake = make_fake_claude(tmp_path / "f", [[{"start_after": str(gate)}, DONE]])
    proc = start(fake)
    proc.say("ALPHA", U1)
    proc.say("BRAVO", U2)
    proc.interrupt()
    assert proc.next("control_response")["response"]["response"] == {"still_queued": [U1, U2]}
    assert not proc.of("system", "init")    # the start-up holds it
    gate.write_text("")
    first = proc.next("result")
    assert (first["subtype"], first["terminal_reason"], first["stop_reason"]) == (
        "error_during_execution", "aborted_streaming", None)
    assert proc.of("user")[0]["message"]["content"] == [{"type": "text", "text": "[Request interrupted by user]"}]
    upto = proc.events.index(first)
    assert not [e for e in proc.events[:upto] if e["type"] == "assistant"]    # no model call: not even a thinking block
    assert proc.next("result", count=2)["result"] == "ran: BRAVO"
    assert len(proc.of("system", "init")) == 2
    assert proc.finish() == 0


def test_before_init_cancel_queued_drops_both_and_no_turn_runs(tmp_path, start):
    """As probed (run 9): both stamped messages are cancelled and listed, no init comes, and stdin's end exits 0."""
    gate = tmp_path / "go"
    fake = make_fake_claude(tmp_path / "f", [[{"start_after": str(gate)}, DONE]])
    proc = start(fake)
    proc.say("ALPHA", U1)
    proc.say("BRAVO", U2)
    proc.interrupt(cancel_queued=True)
    assert proc.next("control_response")["response"]["response"] == {"still_queued": [], "cancelled": [U1, U2]}
    gate.write_text("")
    assert proc.finish() == 0
    assert not proc.of("system", "init") and not proc.of("result")
    assert json.loads((tmp_path / "f" / "sessions.json").read_text()) == {}    # no message taken, no session


def test_interrupt_ends_a_prompt_in_the_order_seen(tmp_path, start):
    """As probed on 2.1.330 (p29 of the R57 probe, both runs): the prompt's `control_cancel_request`
    first, then the interrupt's answer, the cut tool_result (the short words), `[Request interrupted by user for tool
    use]` and an error result `aborted_tools`, with the open prompt counted as a denial."""
    ask = {"tool": "Bash", "input": {"command": "touch x"}}
    fake = make_fake_claude(tmp_path, [[{"ask": ask}, {"text": "not after an interrupt"}, DONE]])
    proc = start(fake)
    proc.say("x")
    req = proc.request()
    seen = len(proc.events)
    proc.interrupt()
    done = proc.next("result")
    assert proc.tail(seen) == [("control_cancel_request", None), ("control_response", None), ("user", None),
                               ("user", None), ("result", "error_during_execution")]
    assert proc.events[seen] == {"type": "control_cancel_request", "request_id": req["request_id"]}
    cut = proc.tool_results()[0]
    assert cut["content"].startswith(CUT) and "stopped while running" not in cut["content"]    # the short form
    assert done["permission_denials"] == [{"tool_name": "Bash", "tool_use_id": req["request"]["tool_use_id"],
                                           "tool_input": {"command": "touch x"}}]    # the open prompt counts as one
    assert done["errors"] and "result" not in done
    assert proc.p.poll() is None    # the process lives on
    assert proc.finish() == 1    # and a clean close exits with the last result: an error one
    assert not proc.blocks("text")


def test_closing_stdin_during_a_prompt_denies_it_and_the_turn_goes_on(tmp_path, start):
    ask = {"tool": "Bash", "input": {"command": "touch x"}}
    fake = make_fake_claude(tmp_path, [[{"ask": ask}, {"ask": ask}, {"result": "success", "text": "gave up"}]])
    proc = start(fake)
    proc.say("x")
    first = proc.request()
    proc.close()
    done = proc.next("result")
    assert done["subtype"] == "success" and done["result"] == "gave up"
    assert [(r["is_error"], r["content"]) for r in proc.tool_results()] == [
        (True, "Tool permission request failed: AbortError: Tool permission stream closed before response received"),
        (True, "Tool permission request failed: AbortError: Stream closed")]
    assert len(proc.of("control_request")) == 1    # the second was never written
    assert [d["tool_use_id"] for d in done["permission_denials"]] == [b["id"] for b in proc.blocks("tool_use")]
    assert first["request"]["tool_use_id"] == proc.blocks("tool_use")[0]["id"]
    assert proc.finish() == 0
    assert not proc.of("control_cancel_request")


def test_a_bash_call_of_exactly_three_seconds_has_a_task_started(tmp_path, start):
    """As probed on 2.1.330 (the R57 probe's `sleep 3` calls, p06 to p08, six runs): a foreground Bash `sleep 3` ran
    3.14 to 3.22 s from its assistant frame to its result, with its task_started 3.05 s after that frame, a few ms
    before its task_notification. None came in a call that ran 1.525 s or less (the `sleep 20` calls cut at 1.5 s,
    p13 to p15), and the shortest foreground call with one ran 3.136 s, so the threshold lies in (1.525, 3.136] s of
    run time (a wait at a permission prompt not counted). The fake sends the frame `TASK_AFTER_S`, 3 s, its own choice
    inside that bound, into the run: a step of exactly that long gets it, just before its end (a strict `>` gave it
    none). The call runs its 3 s here, with no interrupt: one sent after 3 s on a stalled host would find the call
    done."""
    fake = make_fake_claude(tmp_path, [[{"tool": "Bash", "input": {"command": "sleep 3"}, "seconds": 3}, DONE]])
    proc = start(fake)
    proc.say("x")
    assert proc.next("system", "task_started")["tool_use_id"] == proc.blocks("tool_use")[0]["id"]
    assert proc.next("system", "task_notification")["status"] == "completed"
    assert proc.next("result")["result"] == "done"
    assert proc.tool_results()[0]["tool_use_id"] == proc.blocks("tool_use")[0]["id"]
    assert proc.finish() == 0


def test_a_long_bash_calls_task_started_comes_three_seconds_into_its_run(tmp_path, start):
    """As probed on 2.1.330 (p18 of the R57 probe, `sleep 4`): the call's task_started 3.09 and 3.05 s after the
    assistant frame that carries it, not at its start; its task_notification at its end, then its result. The call began
    after the line was written, so a frame 3 s into it can't be seen sooner than that after the write, however loaded
    the host. The frames from the tool_use go out in p18's order, without the `rate_limit_event` and the second line's
    `queued` that its log has between the stream events and the task frame: this script has no step that sends a
    rate_limit_event, and the test writes one line."""
    fake = make_fake_claude(tmp_path, [[{"tool": "Bash", "input": {"command": "sleep 4"}, "seconds": 4}, DONE]])
    proc = start(fake)
    written = time.monotonic()
    proc.say("x")
    started = proc.next("system", "task_started")
    # 3, not `TASK_AFTER_S`, which a change of it would move with: the real frames came 3.04 to 3.14 s in and the probes
    # bound the threshold to (1.525, 3.136] s, where the fake's 3 s is its own choice (it was 2 once)
    assert time.monotonic() - written >= 3
    proc.next("result")
    assert proc.finish() == 0
    use = next(n for n, e in enumerate(proc.events) if e["type"] == "assistant" and proc.blocks("tool_use")[0] in
               e["message"]["content"])
    assert proc.tail(use)[:7] == [("assistant", None), ("stream_event", None), ("stream_event", None),
                                  ("stream_event", None), ("system", "task_started"), ("system", "task_notification"),
                                  ("user", None)]
    assert started["tool_use_id"] == proc.tool_results()[0]["tool_use_id"] == proc.blocks("tool_use")[0]["id"]
    assert proc.of("system", "task_notification")[0]["status"] == "completed"


def test_a_bash_call_cut_sooner_than_three_seconds_has_no_task_started(tmp_path, start):
    """As probed on 2.1.330 (the `sleep 20` calls of p13 and p14 of the R57 probe, cut by an interrupt 1.5 s in, both
    runs): neither a task_started nor a task_notification, only the cut result. The call began after the line was
    written and was cut before the interrupt's answer went out, so an answer seen sooner than `TASK_AFTER_S` after the
    write was a cut sooner than that into the run. On a host slow enough to take longer, both frames may come."""
    fake = make_fake_claude(tmp_path, [[LONG, DONE]])
    proc = start(fake)
    written = time.monotonic()
    proc.say("x")
    wait_until(lambda: proc.blocks("tool_use"))
    proc.interrupt()
    proc.next("control_response")
    soon = time.monotonic() - written < fake_claude.TASK_AFTER_S
    assert proc.next("result")["terminal_reason"] == "aborted_tools"
    assert proc.finish() == 1
    task = [e["subtype"] for e in proc.of("system") if e["subtype"] in ("task_started", "task_notification")]
    assert task == [] if soon else task in ([], ["task_started", "task_notification"])
    assert proc.tool_results()[0]["is_error"] is True


def test_a_short_bash_call_has_no_task_frames_and_a_result_carries_its_output_error_and_parent(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[
        {"tool": "Bash", "input": {"command": "false"}, "output": "Exit code 1", "is_error": True, "seconds": 0.01},
        {"tool": "Bash", "input": {"command": "slow"}, "seconds": 0.01},
        {"tool": "Read", "input": {"file_path": "/x"}, "output": [{"type": "text", "text": "body"}],
         "parent": "toolu_p"},
        DONE]])
    proc = start(fake)
    proc.say("x")
    proc.next("result")
    assert not proc.of("system", "task_started")    # a short Bash has none, as seen: nor a task_notification
    assert not proc.of("system", "task_notification")
    assert proc.tool_results()[0]["is_error"] is True
    assert proc.tool_results()[0]["content"] == "Exit code 1"
    assert proc.tool_results()[2]["content"] == [{"type": "text", "text": "body"}]
    assert proc.of("assistant")[-1]["parent_tool_use_id"] == "toolu_p"
    assert proc.of("user")[2]["parent_tool_use_id"] == "toolu_p"
    assert proc.of("user")[0]["parent_tool_use_id"] is None


def test_a_tool_and_a_process_can_wait_for_a_file_instead_of_a_timer(tmp_path, start):
    tool_gate, exit_gate = tmp_path / "tool.go", tmp_path / "exit.go"
    fake = make_fake_claude(tmp_path / "f", [[
        {"tool": "Bash", "input": {"command": "slow"}, "until": str(tool_gate)}, DONE, {"wait_file": str(exit_gate)}]])
    proc = start(fake)
    proc.say("x")
    proc.next("system", "init")
    wait_until(lambda: proc.blocks("tool_use"))
    assert not proc.tool_results() and not proc.of("result")    # held as long as the file is missing
    tool_gate.write_text("")
    proc.next("result")
    assert len(proc.tool_results()) == 1
    proc.close()
    assert proc.p.poll() is None    # stdin's end alone doesn't end it: the second file does
    exit_gate.write_text("")
    assert proc.finish() == 0


def test_a_step_can_wait_for_stdins_end_instead_of_a_timer(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[DONE, {"wait_eof": True}, {"text": "after the end"}]])
    proc = start(fake)
    proc.say("x")
    proc.next("result")
    wait_until(lambda: proc.p.poll() is None)
    assert not proc.of("assistant")[1:]    # stdin is open: the step holds
    proc.close()
    proc.next("assistant")
    assert proc.finish() == 0


def test_write_then_close_still_processes_the_message(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"result": "success", "text": "one"}, {"wait_user": True},
                                        {"result": "success", "text": "two"}]])
    proc = start(fake)
    proc.say("first")
    proc.next("result")
    proc.say("second")
    proc.close()
    assert proc.finish() == 0
    assert [e["result"] for e in proc.of("result")] == ["one", "two"]
    assert len(proc.of("system", "init")) == 2


def test_closing_with_nothing_queued_exits_0(tmp_path, start):
    for at, script in (("wait_user", [DONE, {"wait_user": True}, {"result": "success", "text": "never"}]),
                       ("end", [DONE])):
        fake = make_fake_claude(tmp_path / at, [script])
        proc = start(fake)
        proc.say("x")
        wait_until(lambda: proc.of("system", "init"))
        proc.next("result")
        assert proc.finish() == 0, at
        assert "never" not in [e["result"] for e in proc.of("result")], at
        assert not [e for e in fake._log() if e.get("exit") not in (None, 0)]


def test_a_clean_close_exits_with_the_last_result(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"result": "error_during_execution", "text": "bad"}]])
    proc = start(fake)
    proc.say("x")
    proc.next("result")
    assert proc.finish() == 1
    assert {"spawn": 0, "exit": 1} in fake._log()


def test_a_spawn_closed_before_any_message_exits_0(tmp_path, start):
    """A new session's hook frames come at start-up all the same (p28 of the R57 probe, 2.1.330), and nothing else."""
    fake = make_fake_claude(tmp_path, [[DONE]])
    proc = start(fake)
    assert proc.finish() == 0
    assert proc.tail(0) == [("system", "hook_started"), ("system", "hook_response")]


def test_a_line_written_during_a_text_only_turn_waits_for_its_result_and_begins_its_own(tmp_path, start):
    """As probed on 2.1.326 (r21 of 2026-11-16): `wait_queued` holds the turn until the line is queued and takes nothing;
    the line stays queued through the turn's result, then starts, with an init of its own, after the first line's
    `completed`."""
    fake = make_fake_claude(tmp_path, [[{"wait_queued": True}, {"result": "success", "text": "one"},
                                        {"wait_user": True}, {"result": "success", "text": "two"}]])
    proc = start(fake)
    proc.say("one", U1)
    proc.next("system", "init")
    assert not proc.of("result")
    proc.say("two", U2)
    assert proc.next("result", count=2)["result"] == "two"
    assert proc.finish() == 0
    wait_until(lambda: (U2, "completed") in lifecycle(proc))
    assert marks(proc) == [(U1, "queued"), (U1, "started"), "init", ("status", U1), (U2, "queued"), "result",
                           (U1, "completed"), (U2, "started"), "init", ("status", U2), "result", (U2, "completed")]


def test_wait_queued_counts_what_waits_and_goes_on_at_stdins_end(tmp_path, start):
    """`wait_queued: 2` holds until two lines wait; a tool result then folds both in, with r16's frame order. Both are
    written before the tool call, as p06 to p08 of the R57 probe wrote theirs (at the init, at the model's first output,
    with the first line), which the tool's result folded in all the same. At stdin's end it holds no longer: the turn
    goes on to its result, as the real CLI finishes a turn whose stdin closed (b02 of the R31 build)."""
    fake = make_fake_claude(tmp_path / "two", [[{"wait_queued": 2}, {"tool": "Bash", "input": {"command": "ls"}}, DONE]])
    proc = start(fake)
    proc.say("x", U1)
    proc.next("system", "init")
    proc.say("a", U2)
    wait_until(lambda: (U2, "queued") in lifecycle(proc))
    assert not proc.blocks("tool_use")    # one line waits: still held
    proc.say("b", U3)
    proc.next("result")
    assert proc.finish() == 0
    assert marks(proc) == [(U1, "queued"), (U1, "started"), "init", ("status", U1), (U2, "queued"), (U3, "queued"),
                           (U2, "started"), (U3, "started"), ("status", U1, U2, U3), (U2, "completed"),
                           (U3, "completed"), "result", (U1, "completed")]
    closed = make_fake_claude(tmp_path / "closed", [[{"wait_queued": True}, {"result": "success", "text": "went on"}]])
    proc = start(closed)
    proc.say("x")
    proc.next("system", "init")
    proc.close()
    assert proc.next("result")["result"] == "went on"
    assert proc.finish() == 0


def test_a_tool_result_brings_a_status_naming_the_turns_lines(tmp_path, start):
    """As seen on 2.1.326 (b02 of the R31 build): with nothing waiting, a tool result is followed by a status naming the
    turn's own line, before the model's next request; a background launch's result too."""
    fake = make_fake_claude(tmp_path, [[{"tool": "Bash", "input": {"command": "ls"}, "output": "x"},
                                        {"background": {"id": "b1", "seconds": 0}}, DONE]])
    proc = start(fake)
    proc.say("x", U1)
    proc.next("result")
    assert proc.finish() == 0
    after = [proc.events[proc.events.index(e) + 1] for e in proc.of("user")]
    assert [(e["type"], e.get("subtype"), e.get("user_message_uuids")) for e in after] == [("system", "status", [U1])] * 2


def test_a_sigterm_cuts_the_tool_and_starts_nothing_that_waits(tmp_path, start):
    """As seen on 2.1.326 (b02 of the R31 build, "term_queued"): a SIGTERM during a tool cuts it; its result and a
    status naming the turn's own line follow, and the line waiting is never started."""
    fake = make_fake_claude(tmp_path, [[LONG, DONE]])
    proc = start(fake)
    proc.say("x", U1)
    wait_until(lambda: proc.blocks("tool_use") and fake.running(0))    # cut once it runs (FakeClaude.running, R63)
    proc.say("queued", U2)
    wait_until(lambda: (U2, "queued") in lifecycle(proc))
    proc.p.send_signal(signal.SIGTERM)
    assert proc.p.wait(10) == 143
    proc.reader.join(10)
    assert lifecycle(proc) == [(U1, "queued"), (U1, "started"), (U2, "queued")]
    assert proc.events[-1]["subtype"] == "status" and proc.events[-1]["user_message_uuids"] == [U1]


@pytest.mark.parametrize("capabilities", [None, []], ids=["frames", "no-frames"])
def test_kill_at_started_dies_before_the_turn_the_line_begins(tmp_path, start, capabilities):
    """Where a probe killed it (r0, "kill_started_2nd", of 2026-11-16): after a good result the next line starts, and the
    process dies by SIGKILL before that turn's init. A CLI that sends no frames dies at the same point."""
    fake = make_fake_claude(tmp_path, [[DONE, {"kill_at": "started"}, {"wait_user": True}, DONE]],
                            capabilities=capabilities)
    proc = start(fake)
    proc.say("x", U1)
    proc.next("result")
    if capabilities is None:
        wait_until(lambda: (U1, "completed") in lifecycle(proc))
    proc.say("y", U2)
    assert proc.p.wait(10) == -signal.SIGKILL
    proc.reader.join(10)
    assert len(proc.of("system", "init")) == 1 and len(proc.of("result")) == 1
    assert lifecycle(proc) == ([(U1, "queued"), (U1, "started"), (U1, "completed"), (U2, "queued"), (U2, "started")]
                               if capabilities is None else [])
    assert {"spawn": 0, "kill_at": "started"} in fake._log()


def test_kill_at_started_dies_at_a_folds_started_before_the_status_naming_both(tmp_path, start):
    """Where a probe killed it (r10 of 2026-11-16): a line written while a tool ran starts at the tool's result, with no
    init, and the process dies by SIGKILL right after that `started`: the last frame is the line's, and no status names
    both lines."""
    go = tmp_path / "tool.done"
    fake = make_fake_claude(tmp_path / "f", [[{"wait_user": True}, {"kill_at": "started"},
                                              {"tool": "Bash", "input": {"command": "sleep 5"}, "until": str(go),
                                               "seconds": 30, "output": ""}, DONE]])
    proc = start(fake)
    proc.say("x", U1)
    wait_until(lambda: proc.blocks("tool_use"))
    proc.say("y", U2)
    wait_until(lambda: len(fake.stdin(0)) == 2)    # a line is logged in the step that queues it
    go.write_text("")
    assert proc.p.wait(10) == -signal.SIGKILL
    proc.reader.join(10)
    assert len(proc.tool_results()) == 1 and not proc.of("result") and len(proc.of("system", "init")) == 1
    assert marks(proc) == [(U1, "queued"), (U1, "started"), "init", ("status", U1), (U2, "queued"), (U2, "started")]
    assert proc.events[-1]["type"] == "command_lifecycle"
    assert {"spawn": 0, "kill_at": "started"} in fake._log()


def test_a_new_sessions_hooks_come_before_any_line_is_read(tmp_path, start):
    """As probed on 2.1.330 (every new session of the R57 probe; p27 wrote nothing for 3 s and had them all the same):
    the SessionStart hook's frames come at start-up, before the first line's `queued`."""
    fake = make_fake_claude(tmp_path, [[DONE]])
    proc = start(fake)
    proc.say("x", U1)
    proc.next("result")
    assert proc.finish() == 0
    assert proc.tail(0)[:3] == [("system", "hook_started"), ("system", "hook_response"), ("command_lifecycle", None)]


HOLDS = {"sleep": {"sleep": 60}, "wait_file": {"wait_file": "/nonexistent/r57"}, "wait_queued": {"wait_queued": 5},
         "wait_eof": {"wait_eof": True}}


@pytest.mark.parametrize("hold", [*HOLDS, "steps_ended"])
def test_a_plain_interrupt_outside_a_tool_ends_the_turn_and_what_waits_runs_after(tmp_path, start, hold):
    """As probed on 2.1.330 (p01, p02 of the R57 probe): an interrupt while the model writes is answered at once (listing
    the waiting line as still queued), and the turn ends: `[Request interrupted by user]`, an error result
    `aborted_streaming` with stop_reason null, the line `cancelled`. The waiting line then starts a turn of its own. The
    text is out in every case, and each holds the turn another way: every step that holds a turn, and the end of the
    steps with the turn open, plays model output. (p04, an interrupt on the `init`, before any output, is not a case.)"""
    fake = make_fake_claude(tmp_path, [[{"text": "1\n2\n3"}, *([HOLDS[hold]] if hold in HOLDS else []), DONE]
                                       if hold in HOLDS else [{"text": "1\n2\n3"}]])
    proc = start(fake)
    proc.say("count", U1)
    wait_until(lambda: proc.blocks("text"))
    proc.say("two", U2)
    wait_until(lambda: (U2, "queued") in lifecycle(proc))
    seen = len(proc.events)
    proc.interrupt()
    first = proc.next("result")
    assert proc.events[seen]["response"]["response"] == {"still_queued": [U2]}
    assert proc.tail(seen)[:3] == [("control_response", None), ("user", None), ("result", "error_during_execution")]
    assert proc.events[seen + 1]["message"]["content"] == [{"type": "text", "text": "[Request interrupted by user]"}]
    assert (first["terminal_reason"], first["stop_reason"], first["errors"]) == (
        "aborted_streaming", None, ["[ede_diagnostic] result_type=user last_content_type=n/a stop_reason=null"])
    assert proc.next("result", count=2)["result"] == "ran: two"
    assert proc.finish() == 0
    assert marks(proc) == [(U1, "queued"), (U1, "started"), "init", ("status", U1), (U2, "queued"), "result",
                           (U1, "cancelled"), (U2, "started"), "init", ("status", U2), "result", (U2, "completed")]
    assert proc.blocks("text")[0]["text"] == "1\n2\n3" and len(proc.blocks("text")) == 2    # nothing more of the first


def test_cancel_queued_outside_a_tool_drops_what_waits_and_ends_the_turn(tmp_path, start):
    """As probed on 2.1.330 (p03 of the R57 probe): the waiting line is cancelled before the answer, which lists it, and
    the turn ends as a plain interrupt ends it; nothing else runs. The exit 1 at stdin's end is extrapolated: R31's r26
    (an `aborted_tools` result, then exit 1) is the only log of one, and none closes stdin after a text-only abort."""
    fake = make_fake_claude(tmp_path, [[{"text": "1"}, {"sleep": 60}, DONE, {"wait_user": True}, DONE]])
    proc = start(fake)
    proc.say("count", U1)
    wait_until(lambda: proc.blocks("text"))
    proc.say("two", U2)
    wait_until(lambda: (U2, "queued") in lifecycle(proc))
    seen = len(proc.events)
    proc.interrupt(cancel_queued=True)
    assert proc.next("result")["terminal_reason"] == "aborted_streaming"
    assert proc.events[seen + 1]["response"]["response"] == {"still_queued": [], "cancelled": [U2]}
    assert proc.finish() == 1
    assert marks(proc) == [(U1, "queued"), (U1, "started"), "init", ("status", U1), (U2, "queued"), (U2, "cancelled"),
                           "result", (U1, "cancelled")]


def test_an_interrupt_after_a_fold_cancels_the_folded_line_and_lists_only_the_queued(tmp_path, start):
    """As probed on 2.1.330 (p13 of the R57 probe): a line folded in at a tool result is no longer queued, so a
    `cancel_queued` answer lists only the line still waiting; the folded one is `cancelled` just before the error result
    and the turn's own just after it."""
    go = tmp_path / "tool.done"
    fake = make_fake_claude(tmp_path / "f", [[{"tool": "Bash", "input": {"command": "sleep 3"}, "until": str(go),
                                               "seconds": 30}, LONG, DONE]])
    proc = start(fake)
    proc.say("x", U1)
    wait_until(lambda: proc.blocks("tool_use"))
    proc.say("folded", U2)
    wait_until(lambda: (U2, "queued") in lifecycle(proc))
    go.write_text("")
    wait_until(lambda: len(proc.blocks("tool_use")) == 2)
    proc.say("queued", U3)
    wait_until(lambda: (U3, "queued") in lifecycle(proc))
    proc.interrupt(cancel_queued=True)
    assert proc.next("result")["terminal_reason"] == "aborted_tools"
    assert proc.next("control_response")["response"]["response"] == {"still_queued": [], "cancelled": [U3]}
    assert proc.finish() == 1
    assert marks(proc) == [(U1, "queued"), (U1, "started"), "init", ("status", U1), (U2, "queued"), (U2, "started"),
                           ("status", U1, U2), (U3, "queued"), (U3, "cancelled"), (U2, "cancelled"), "result",
                           (U1, "cancelled")]


def test_ignore_interrupt_answers_and_ends_nothing(tmp_path, start):
    """The stand-in for a stuck turn, which no probe showed: the interrupt is answered and the turn goes on."""
    gate = tmp_path / "go"
    fake = make_fake_claude(tmp_path / "f", [[{"ignore_interrupt": True}, {"text": "in"}, {"wait_file": str(gate)},
                                              DONE]])
    proc = start(fake)
    proc.say("x", U1)
    wait_until(lambda: proc.blocks("text"))
    proc.interrupt()
    proc.next("control_response")
    gate.write_text("")
    assert proc.next("result")["result"] == "done"
    assert proc.finish() == 0
    assert (U1, "completed") in lifecycle(proc)


def test_a_turn_the_steps_left_open_finishes_with_a_result_at_stdins_end(tmp_path, start):
    """As probed on 2.1.330 (p22 of the R57 probe; b02 `close_queued` of the R31 build): stdin's end in mid-turn lets
    the turn finish, with a good result and its line `completed`, and the exit is 0."""
    fake = make_fake_claude(tmp_path, [[{"text": "1\n2"}]])
    proc = start(fake)
    proc.say("count", U1)
    wait_until(lambda: proc.blocks("text"))
    proc.close()
    assert proc.next("result")["subtype"] == "success"
    assert proc.finish() == 0
    assert marks(proc)[-2:] == ["result", (U1, "completed")]


def test_a_line_queued_in_a_turn_open_at_stdins_end_runs_after_its_result(tmp_path, start):
    """As probed on 2.1.330 (p23 of the R57 probe, both runs): a line written during a text-only turn, then stdin's end
    with the turn still open. The turn finishes with its result, the line starts at once after it (its `started`, its
    own init and status, its result, its `completed`), and the exit, 0, follows that result. The script has no
    `wait_user` for it: the fake starts it by itself, as the real CLI does."""
    fake = make_fake_claude(tmp_path, [[{"text": "1\n2"}]])
    proc = start(fake)
    proc.say("count", U1)
    wait_until(lambda: proc.blocks("text"))
    proc.say("reply BRAVO", U2)
    wait_until(lambda: (U2, "queued") in lifecycle(proc))
    proc.close()
    assert proc.finish() == 0
    assert marks(proc) == [(U1, "queued"), (U1, "started"), "init", ("status", U1), (U2, "queued"), "result",
                           (U1, "completed"), (U2, "started"), "init", ("status", U2), "result", (U2, "completed")]
    assert [r["result"] for r in proc.of("result")] == ["", "ran: reply BRAVO"]
    assert proc.events[-1] == proc.of("command_lifecycle")[-1]    # nothing after the line's `completed`: the exit


def test_lines_still_waiting_after_the_last_result_each_run_at_stdins_end(tmp_path, start):
    """The steps end on a result with two lines waiting, and no `wait_user` for them. No log shows this: p23 and r21 had
    one line waiting, and Claude Code may join lines queued together into one turn (not probed). So this is the fake's
    own order, listed in its docstring as played with no log behind it: at stdin's end each line gets a turn, in the
    order written, and the exit follows the last one's result."""
    fake = make_fake_claude(tmp_path, [[{"wait_queued": 2}, DONE]])
    proc = start(fake)
    proc.say("x", U1)
    proc.next("system", "init")
    proc.say("one", U2)
    proc.say("two", U3)
    proc.next("result")
    proc.close()
    assert proc.finish() == 0
    assert [r["result"] for r in proc.of("result")] == ["done", "ran: one", "ran: two"]
    assert marks(proc) == [(U1, "queued"), (U1, "started"), "init", ("status", U1), (U2, "queued"), (U3, "queued"),
                           "result", (U1, "completed"), (U2, "started"), "init", ("status", U2), "result",
                           (U2, "completed"), (U3, "started"), "init", ("status", U3), "result", (U3, "completed")]


def test_a_sigterm_at_a_folds_started_lets_its_status_out_first(tmp_path, start):
    """As probed on 2.1.330 (p18 of the R57 probe; b02 `term_started_mid` of the R31 build): a SIGTERM that lands as a
    tool result folds a line in, with no tool running, lets the status naming both lines out, then exits 143 with no
    result."""
    go = tmp_path / "tool.done"
    fake = make_fake_claude(tmp_path / "f", [[{"wait_user": True}, {"kill_at": "started", "signal": 15},
                                              {"tool": "Bash", "input": {"command": "sleep 4"}, "until": str(go),
                                               "seconds": 30, "output": ""}, DONE]])
    proc = start(fake)
    proc.say("x", U1)
    wait_until(lambda: proc.blocks("tool_use"))
    proc.say("y", U2)
    wait_until(lambda: (U2, "queued") in lifecycle(proc))
    go.write_text("")
    assert proc.p.wait(10) == 143
    proc.reader.join(10)
    assert marks(proc)[-2:] == [(U2, "started"), ("status", U1, U2)] and not proc.of("result")
    assert {"spawn": 0, "signal": 15} in fake._log()


@pytest.mark.parametrize("frame", ["started", "init"])
def test_a_sigterm_at_a_later_lines_started_lets_its_init_and_status_out_first(tmp_path, start, frame):
    """As probed on 2.1.330 (p19 at the `started`, p20 at the `init`, of the R57 probe; b02 `term_started_2nd`, b05 of
    the R31 build): a SIGTERM at the `started` or the `init` of a line after a good result lets that turn's init and
    status out, then exits 143 with no result."""
    fake = make_fake_claude(tmp_path, [[DONE, {"kill_at": frame, "signal": 15}, {"wait_user": True}, DONE]])
    proc = start(fake)
    proc.say("x", U1)
    proc.next("result")
    wait_until(lambda: (U1, "completed") in lifecycle(proc))
    proc.say("y", U2)
    assert proc.p.wait(10) == 143
    proc.reader.join(10)
    assert marks(proc)[-3:] == [(U2, "started"), "init", ("status", U2)] and len(proc.of("result")) == 1


@pytest.mark.parametrize("frame,sig,rc,sent", [
    ("started", signal.SIGKILL, -signal.SIGKILL, []), ("started", signal.SIGTERM, 143, []),
    ("init", signal.SIGKILL, -signal.SIGKILL, ["init"])], ids=["kill-started", "term-started", "kill-init"])
def test_a_first_line_stopped_before_its_model_call_leaves_no_session(tmp_path, start, frame, sig, rc, sent):
    """As probed on 2.1.330 (p16, p17, p25 of the R57 probe; r02 to r05 of the R31 probe): a first line killed at its
    `started` or its `init`, or SIGTERMed at its `started`, dies there with nothing more sent, and leaves no session: a
    --resume finds no conversation."""
    fake = make_fake_claude(tmp_path, [[{"kill_at": frame, "signal": sig}, DONE], [DONE]])
    proc = start(fake)
    proc.say("x", U1)
    assert proc.p.wait(10) == rc
    proc.reader.join(10)
    assert [e.get("subtype") or e.get("state") for e in proc.events] == [
        "hook_started", "hook_response", "queued", "started", *sent]
    sessions = tmp_path / "sessions.json"
    assert not sessions.exists() or json.loads(sessions.read_text()) == {}
    resumed = start(fake, "--resume", SID)
    resumed.say("again")
    assert resumed.finish() == 1
    assert resumed.of("result")[0]["errors"] == ["No conversation found with session ID: %s" % SID]


def test_a_first_line_sigtermed_at_its_init_lets_its_status_out_and_keeps_the_session(tmp_path, start):
    """As probed on 2.1.330 (p26 of the R57 probe; b04 of the R31 build): a SIGTERM at the first line's `init` lets the
    status out, exits 143 with no result, and the line is saved: a --resume goes on with the session."""
    fake = make_fake_claude(tmp_path, [[{"kill_at": "init", "signal": signal.SIGTERM}, DONE], [DONE]])
    proc = start(fake)
    proc.say("x", U1)
    assert proc.p.wait(10) == 143
    proc.reader.join(10)
    assert marks(proc) == [(U1, "queued"), (U1, "started"), "init", ("status", U1)] and not proc.of("result")
    resumed = start(fake, "--resume", SID)
    resumed.say("again")
    assert resumed.next("result")["subtype"] == "success"
    assert resumed.finish() == 0


def test_a_line_written_while_a_prompt_waits_starts_at_the_answers_tool_result(tmp_path, start):
    """As probed on 2.1.326 (b03 of the R31 build, an allowed prompt): the line stays queued while the prompt waits and
    through the answer; the tool's result takes it in (`started`, no init) and a status names both lines, then one result
    covers both."""
    fake = make_fake_claude(tmp_path, [[{"ask": {"tool": "Bash", "input": {"command": "touch x"}}}, {"text": "both"},
                                        DONE]])
    proc = start(fake)
    proc.say("x", U1)
    req = proc.request()
    proc.say("y", U2)
    wait_until(lambda: (U2, "queued") in lifecycle(proc))
    assert (U2, "started") not in lifecycle(proc)    # held while the prompt waits
    seen = len(proc.events)
    proc.answer(req["request_id"], {"behavior": "allow", "updatedInput": req["request"]["input"]})
    proc.next("result")
    assert proc.finish() == 0
    after = proc.events[seen:]
    tool_result = next(n for n, e in enumerate(after) if e.get("type") == "user")
    started = next(n for n, e in enumerate(after) if e.get("type") == "command_lifecycle"
                   and e.get("command_uuid") == U2 and e.get("state") == "started")
    assert tool_result < started    # through the answer: taken in at the tool's result, not at the answer
    assert marks(proc) == [(U1, "queued"), (U1, "started"), "init", ("status", U1), (U2, "queued"), (U2, "started"),
                           ("status", U1, U2), (U2, "completed"), "result", (U1, "completed")]


def test_two_messages_during_the_spawn_are_both_taken(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[DONE, {"wait_user": True}, DONE]])
    proc = start(fake)
    proc.say("one")
    proc.say("two")
    proc.close()
    assert proc.finish() == 0
    assert len(proc.of("result")) == 2


def test_closing_stdin_kills_a_background_task(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[
        {"background": {"id": "bg1", "seconds": 60, "description": "long", "then_result": "never"}}, DONE]])
    proc = start(fake)
    proc.say("x")
    proc.next("result")
    assert proc.next("system", "task_started")["is_backgrounded"] is True
    proc.close()
    assert proc.finish() == 0
    assert not proc.of("system", "task_notification")
    assert [e["result"] for e in proc.of("result")] == ["done"]


def test_background_task_gives_a_later_result(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[
        {"background": {"id": "bg1", "seconds": 0.2, "description": "long", "then_result": "finished"}},
        {"result": "success", "text": "started it"}]])
    proc = start(fake)
    proc.say("x")
    assert proc.next("result")["result"] == "started it"
    changed = proc.next("system", "background_tasks_changed")
    assert [t["task_id"] for t in changed["tasks"]] == ["bg1"]
    assert proc.next("system", "task_started")["task_id"] == "bg1"
    assert proc.next("result", count=2)["result"] == "finished"
    assert proc.next("system", "task_notification") == proc.of("system", "task_notification")[0]
    assert proc.of("system", "task_notification")[0]["status"] == "completed"
    assert proc.next("system", "background_tasks_changed", 2)["tasks"] == []
    assert len(proc.of("system", "init")) == 2    # the later result is a new turn
    assert proc.finish() == 0


def test_it_logs_argv_env_and_signals(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"tool": "Bash", "input": {"command": "x"}, "seconds": 60}]])
    cwd = tmp_path / "work"
    cwd.mkdir()
    env = {"PATH": "/made/up:" + os.environ["PATH"], "HK_CASE": "7", "HK_AGENT": "1", "HK_SOCKET": "/s",
           "HK_TOKEN_FILE": "/t", "NOT_LOGGED": "secret"}
    proc = start(fake, "--session-id", SID, "--permission-mode", "manual", cwd=cwd, env=env)
    proc.say("x")
    started = proc.next("system", "task_started")
    wait_until(lambda: fake.running(0))    # the SIGTERM below cuts a running tool (R63); the frame came 3 s into it
    spawn = fake.spawns()[0]
    assert set(spawn) == {"argv", "env", "cwd"}
    assert spawn["argv"] == [*BASE, "--session-id", SID, "--permission-mode", "manual"]
    assert spawn["env"] == {k: v for k, v in env.items() if k != "NOT_LOGGED"}
    assert spawn["cwd"] == str(cwd)
    assert fake.stdin(0)[0]["message"]["content"] == "x"
    assert fake.stdin() == fake.stdin(0)
    assert fake.signals() == []
    proc.p.send_signal(signal.SIGTERM)
    assert proc.p.wait(10) == 143    # as probed: it handles SIGTERM and exits 128+15, it is not killed by it
    assert fake.signals(0) == [signal.SIGTERM]
    assert fake.signals() == [signal.SIGTERM]
    assert fake.signals(1) == []
    assert {"spawn": 0, "exit": 143} in fake._log()
    proc.reader.join(10)
    # as probed: the running tool is cut, then a status (b02 of the R31 build, 0.8 s in: no task frame), and no result.
    # Cut after its task_started, the task ends `stopped` too, which no log shows
    assert proc.of("system", "task_notification")[0]["task_id"] == started["task_id"]
    assert proc.of("system", "task_notification")[0]["status"] == "stopped"
    assert proc.tool_results() == [{"type": "tool_result", "tool_use_id": started["tool_use_id"],
                                    "content": "Exit code 137", "is_error": True}]
    assert proc.events[-1]["subtype"] == "status"
    assert proc.of("result") == []


def test_sigterm_with_no_tool_running_prints_nothing_and_exits_143(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"sleep": 60}]])
    proc = start(fake)
    proc.say("x")
    wait_until(lambda: proc.blocks("thinking"))    # the turn's opening is all out
    seen = len(proc.events)
    proc.p.send_signal(signal.SIGTERM)
    assert proc.p.wait(10) == 143
    proc.reader.join(10)
    assert proc.tail(seen) == []


def test_sigint_and_sighup(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"sleep": 60}], [{"sleep": 60}]])
    for sig, sid, rc in ((signal.SIGINT, SID, 0), (signal.SIGHUP, OTHER, -signal.SIGHUP)):    # neither probed
        proc = start(fake, "--session-id", sid)
        proc.say("x")
        proc.next("system", "init")
        proc.p.send_signal(sig)
        assert proc.p.wait(10) == rc
    assert fake.signals(0) == [signal.SIGINT] and fake.signals(1) == [signal.SIGHUP]


def test_ignore_term_logs_it_and_lives_until_kill(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"ignore_term": True}, {"text": "ready"}, {"sleep": 60}]])
    proc = start(fake)
    proc.say("x")
    wait_until(lambda: {"type": "text", "text": "ready"} in proc.blocks("text"))    # after the step that sets
    #   ignore_term: the first line's init comes before any step
    proc.close()    # neither stdin's end nor SIGTERM stops a sleep
    proc.p.send_signal(signal.SIGTERM)
    wait_until(lambda: fake.signals(0) == [signal.SIGTERM])
    assert proc.p.poll() is None
    proc.p.kill()
    assert proc.p.wait(10) == -signal.SIGKILL


def test_exit_and_kill_self_end_the_process_with_no_result(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"stderr": "boom"}, {"exit": 3}, DONE], [{"kill_self": 9}, DONE]])
    first = start(fake)
    first.say("x")
    assert first.p.wait(10) == 3
    second = start(fake, "--session-id", OTHER)    # the second process leaves the first one's stderr alone
    second.say("x")
    assert second.p.wait(10) == -9
    assert first.stderr() == "boom\n"
    assert second.stderr() == ""
    assert {"spawn": 0, "exit": 3} in fake._log()
    second.reader.join(10)
    assert first.of("result") == [] and second.of("result") == []


def test_output_that_is_not_an_event(tmp_path, start):
    unknown = {"type": "some_new_event", "field": 1}
    fake = make_fake_claude(tmp_path, [[{"noise": "not json"}, {"raw_hex": "ff0a"}, {"huge": 9 << 20},
                                        {"event": unknown}, DONE]])
    proc = start(fake)
    proc.say("x")
    assert proc.next("result")["result"] == "done"
    assert b"not json\n" in proc.raw
    assert b"\xff\n" in proc.raw
    huge = max(proc.raw, key=len)
    assert len(huge) == (9 << 20) + 1
    assert json.loads(huge)["type"] == "assistant"    # only its size is wrong
    sent = proc.of("some_new_event")[0]
    assert sent["field"] == 1 and sent["session_id"] == SID and sent["uuid"]


def test_the_text_steps_and_the_rate_limit_have_the_probed_shape(tmp_path, start):
    """The probed shapes, but for the rejected rate limit (assumed, see `do_rate_limit`), a subagent's text and a success
    with is_error, which no log here has."""
    fake = make_fake_claude(tmp_path, [[
        {"partial": "ab"},
        {"text": "hello", "parent": "toolu_p"},
        {"rate_limit": {"status": "rejected", "resetsAt": 1793863200}},
        {"rate_limit": {"status": "allowed_warning"}},
        {"result": "error_during_execution", "text": "bad", "denials": [{"tool_name": "Bash"}]},
        {"wait_user": True},
        {"result": "success", "is_error": True}]])
    proc = start(fake)
    proc.say("x")
    done = proc.next("result")
    assert done["subtype"] == "error_during_execution" and done["is_error"] is True
    assert done["errors"] == ["bad"] and "result" not in done
    assert done["permission_denials"] == [{"tool_name": "Bash"}]
    delta = proc.of("stream_event")[0]
    assert delta["event"] == {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "ab"}}
    assert delta["parent_tool_use_id"] is None
    said = [e for e in proc.of("assistant") if e["message"]["content"][0]["type"] == "text"][0]
    assert said["message"]["content"] == [{"type": "text", "text": "hello"}]
    assert said["parent_tool_use_id"] == "toolu_p"
    limits = [e["rate_limit_info"] for e in proc.of("rate_limit_event")]
    assert limits[0]["status"] == "rejected" and limits[0]["resetsAt"] == 1793863200 and limits[0]["rateLimitType"]
    assert limits[1]["status"] == "allowed_warning" and "resetsAt" not in limits[1]
    for e in proc.events:
        assert e["session_id"] == SID and e["uuid"]
    assert len({e["uuid"] for e in proc.events}) == len(proc.events)
    proc.say("y")
    done = proc.next("result", count=2)
    assert done["subtype"] == "success" and done["is_error"] is True and done["permission_denials"] == []
    assert done["result"] == ""    # a success has result, whatever its is_error says
    assert proc.finish() == 1    # the last result was an error one


def test_an_error_result_without_words_carries_the_diagnostic(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"result": "error_max_turns"}]])
    proc = start(fake)
    proc.say("x")
    done = proc.next("result")
    assert done["subtype"] == "error_max_turns" and done["is_error"] is True
    assert done["errors"] and done["errors"][0].startswith("[ede_diagnostic]") and "result" not in done


def test_the_stream_carries_what_a_daemon_must_ignore(tmp_path, start):
    # Everything here was seen in real output and is not among what the daemon reads.
    fake = make_fake_claude(tmp_path, [[{"tool": "Bash", "input": {"command": "ls"}, "output": "x"}, DONE]])
    proc = start(fake, "--session-id", SID, "--permission-mode", "auto")
    proc.say("x")
    proc.next("result")
    kinds = [(e["type"], e.get("subtype")) for e in proc.events]
    # a new session's hooks come before its first init
    assert kinds[:3] == [("system", "hook_started"), ("system", "hook_response"), ("system", "init")]
    hook = proc.of("system", "hook_started")[0]
    assert proc.of("system", "hook_response")[0]["hook_id"] == hook["hook_id"]
    # a status with no permissionMode, thinking, and the checks around a tool in auto
    assert [e for e in proc.of("system", "status")] and "permissionMode" not in proc.of("system", "status")[0]
    assert proc.of("system", "status")[0]["status"] == "requesting"
    assert proc.of("system", "thinking_tokens")
    thinking = proc.blocks("thinking")[0]
    assert "text" not in thinking and thinking["thinking"] == ""
    assert [e["status"] for e in proc.of("system", "permission_check_status")] == ["checking", "done"]
    # the stream events around the tool_use, none of them a text delta
    events = [e["event"] for e in proc.of("stream_event")]
    assert [e["type"] for e in events] == ["message_start", "content_block_start", "content_block_delta",
                                           "content_block_delta", "content_block_stop", "message_delta",
                                           "message_stop"]
    assert all("text" not in e.get("delta", {}) for e in events)
    assert events[2]["delta"]["type"] == "input_json_delta"
    assert json.loads(events[3]["delta"]["partial_json"]) == {"command": "ls"}
    assert proc.blocks("tool_use")[0]["caller"] == {"type": "direct"}
    # the block's start comes before the assistant event that completes it, and its stop after, as seen
    at = proc.events.index(next(e for e in proc.of("assistant") if e["message"]["content"][0]["type"] == "tool_use"))
    assert [e["event"]["type"] for e in proc.events[:at] if e["type"] == "stream_event"][-1] == "content_block_delta"
    assert [e["event"]["type"] for e in proc.events[at:] if e["type"] == "stream_event"][0] == "content_block_stop"


def test_a_resume_has_no_hooks_and_stream_events_need_their_flag(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[DONE], [{"tool": "Bash", "input": {"command": "ls"}}, DONE]], sessions=[SID])
    resumed = start(fake, "--resume", SID)
    resumed.say("x")
    resumed.next("result")
    assert not resumed.of("system", "hook_started")
    assert resumed.finish() == 0
    quiet = start(fake, "--resume", SID, "--permission-mode", "manual")
    quiet.say("x")
    quiet.next("result")
    assert len(quiet.of("stream_event")) == 7    # with the flag in BASE
    assert quiet.finish() == 0

    plain = make_fake_claude(tmp_path / "plain", [[{"tool": "Bash", "input": {"command": "ls"}}, DONE]])
    flags = [a for a in BASE if a != "--include-partial-messages"]
    proc = start(plain, *flags, "--session-id", OTHER, base=False)
    proc.say("x")
    proc.next("result")
    assert proc.of("stream_event") == []
    assert proc.finish() == 0


def test_a_denied_step_never_reaches_the_host(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[
        {"denied": {"tool": "Bash", "input": {"command": "rm x"}, "reason_type": "classifier", "message": "blocked"}},
        DONE]])
    proc = start(fake)
    proc.say("x")
    done = proc.next("result")
    assert proc.of("control_request") == []
    use = proc.blocks("tool_use")[0]
    denied = proc.of("system", "permission_denied")[0]
    assert denied["tool_name"] == "Bash"
    assert denied["tool_use_id"] == use["id"]
    assert denied["decision_reason_type"] == "classifier"
    assert denied["message"] == "blocked"
    assert proc.tool_results()[0] == {"type": "tool_result", "tool_use_id": use["id"], "content": "blocked",
                                      "is_error": True}
    assert done["permission_denials"] == [{"tool_name": "Bash", "tool_use_id": use["id"],
                                           "tool_input": {"command": "rm x"}}]


def test_another_control_subtype_waits_and_logs_the_answer(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"control": "elicitation"}, DONE]])
    proc = start(fake)
    proc.say("x")
    req = proc.request()
    assert req["request"]["subtype"] == "elicitation"
    assert not proc.of("result")
    answer = {"type": "control_response",
              "response": {"subtype": "error", "request_id": req["request_id"], "error": "not supported"}}
    proc.send(answer)
    proc.next("result")
    assert answer in fake.stdin(0)


def test_a_spawn_past_the_script_fails_loudly(tmp_path, start):
    fake = make_fake_claude(tmp_path, [])
    fake.script_errors_expected = True
    proc = start(fake)
    assert proc.p.wait(10) == 3
    assert "no script for spawn 0" in proc.stderr()
    assert fake.script_errors() == ["no script for spawn 0 (the script has 0)"]    # logged, for the test's teardown
    assert len(fake.spawns()) == 1


def test_a_step_it_does_not_know_fails_loudly(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"no_such_step": 1}]])
    fake.script_errors_expected = True
    proc = start(fake)
    proc.say("x")
    assert proc.p.wait(10) == 3
    assert "no_such_step" in proc.stderr() and "no_such_step" in fake.script_errors()[0]


def test_a_step_missing_a_key_fails_loudly(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"denied": {"tool": "Bash"}}]])    # a denial with no message
    fake.script_errors_expected = True
    proc = start(fake)
    proc.say("x")
    assert proc.p.wait(10) == 3
    assert "KeyError: 'message'" in proc.stderr() and "KeyError('message')" in fake.script_errors()[0]    # no crash, no exit 1


def test_a_wait_user_inside_a_turn_fails_loudly(tmp_path, start):
    """The real CLI starts a line during a turn only at a tool result (r21 of 2026-11-16): a script that would start one
    mid-turn, with an init of its own and no result before it, is a test author's mistake."""
    fake = make_fake_claude(tmp_path, [[{"text": "half way"}, {"wait_user": True}, DONE]])
    fake.script_errors_expected = True
    proc = start(fake)
    proc.say("x")
    proc.say("y")
    assert proc.p.wait(10) == 3
    proc.reader.join(10)    # the exit says the fake is gone, not that the reader has parsed its last line
    assert "wait_user while a turn is under way" in proc.stderr() and fake.script_errors()
    assert len(proc.of("system", "init")) == 1


def test_the_log_reader_skips_a_line_still_being_written(tmp_path):
    fake = make_fake_claude(tmp_path, [[DONE]])
    log = tmp_path / "claude.log"
    log.write_text(json.dumps({"spawn": 0, "stdin": {"type": "user"}}) + '\n{"spawn": 0, "stdin": {"ty')
    assert fake.stdin() == [{"type": "user"}]
    log.write_text(json.dumps({"spawn": 0, "stdin": {"type": "user"}}) + "\n")
    assert fake.stdin() == [{"type": "user"}]


def test_helpers_write_the_promised_files(tmp_path):
    fake = make_fake_claude(tmp_path / "new", [[DONE]], sessions=[SID])
    assert fake.path == str(tmp_path / "new" / "claude")
    assert os.access(fake.path, os.X_OK)
    assert json.loads((tmp_path / "new" / "script.json").read_text()) == [[DONE]]
    assert SID in json.loads((tmp_path / "new" / "sessions.json").read_text())
    assert json.loads((tmp_path / "new" / "cli.json").read_text()) == {"capabilities": None}
    assert fake.spawns() == [] and fake.stdin() == [] and fake.signals() == []


def test_wait_until_returns_the_value_or_raises_with_the_last_one():
    values = iter([0, "", "ok"])
    assert wait_until(lambda: next(values), timeout=5, every=0.001) == "ok"
    with pytest.raises(AssertionError, match="still-false-value"):
        wait_until(_Falsy, timeout=0.01)


class _Falsy:
    def __bool__(self):
        return False

    def __repr__(self):
        return "still-false-value"


# -- dontAsk, from the events the real CLI printed ------------------------------------------------------------

DONT_ASK = ("--session-id", SID, "--permission-mode", "dontAsk")
MODE_TEXT = ("Permission to use %s has been denied because Claude Code is running in don't ask mode. IMPORTANT: You *may* "
             "attempt to accomplish this action using other tools that might naturally be used to accomplish this goal, "
             "e.g. using head instead of cat. But you *should not* attempt to work around this denial in malicious ways, "
             "e.g. do not use your ability to run tests to execute non-test actions. You should only try to work around "
             "this restriction in reasonable ways that do not attempt to bypass the intent behind this denial. If you "
             "believe this capability is essential to complete the user's request, STOP and explain to the user what you "
             "were trying to do and why you need this permission. Let the user decide how to proceed.")


def test_dont_ask_refuses_with_no_control_request(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[
        {"ask": {"tool": "Bash", "input": {"command": "hk tell x"}, "description": "tell"}, "output": "never"},
        {"question": [{"question": "Which?", "options": []}]},
        {"plan": "the plan"},
        {"tool": "Bash", "input": {"command": "hk list"}, "output": "the list"},
        DONE]])
    proc = start(fake, *DONT_ASK)
    proc.say("x")
    done = proc.next("result")
    assert proc.next("system", "init")["permissionMode"] == "dontAsk"
    assert proc.of("control_request") == []
    used = proc.blocks("tool_use")
    assert [b["name"] for b in used] == ["Bash", "AskUserQuestion", "ExitPlanMode", "Bash"]
    denied = proc.of("system", "permission_denied")
    assert [(d["tool_name"], d["tool_use_id"], d["decision_reason_type"]) for d in denied] == \
        [(b["name"], b["id"], "mode") for b in used[:3]]
    assert [d["message"] for d in denied] == [MODE_TEXT % b["name"] for b in used[:3]]
    results = proc.tool_results()
    assert [r["content"] for r in results[:3]] == [d["message"] for d in denied]
    assert all(r["is_error"] is True for r in results[:3])
    assert results[3]["content"] == "the list"    # the script goes on
    refused = [e for e in proc.of("user") if e.get("tool_result_meta")]
    assert [e["tool_result_meta"] for e in refused] == [
        [{"id": b["id"], "non_execution_kind": "permission-rule",
          "permission_decision": {"decision": "reject", "source": "config", "reason_type": "mode"}}] for b in used[:3]]
    assert refused[0]["tool_use_result"] == "Error: " + MODE_TEXT % "Bash"
    assert [d["tool_use_id"] for d in done["permission_denials"]] == [b["id"] for b in used[:3]]
    assert done["permission_denials"][0] == {"tool_name": "Bash", "tool_use_id": used[0]["id"],
                                             "tool_input": {"command": "hk tell x"}}
    assert done["subtype"] == "success"
    assert proc.finish() == 0


def test_dont_ask_needs_no_prompt_tool(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"ask": {"tool": "Write", "input": {}}}, DONE]])
    proc = start(fake, "-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose", *DONT_ASK,
                 base=False)
    proc.say("x")
    assert proc.next("system", "permission_denied")["tool_name"] == "Write"
    proc.next("result")
    assert proc.finish() == 0


def test_a_deny_rules_refusal_is_as_captured(tmp_path, start):
    words = "Permission to use Bash with command hk suggest has been denied."
    fake = make_fake_claude(tmp_path, [[
        {"denied": {"tool": "Bash", "input": {"command": "hk suggest"}, "message": words,
                    "reason_type": "subcommandResults"}}, DONE]])
    proc = start(fake, *DONT_ASK)
    proc.say("x")
    done = proc.next("result")
    (use,) = proc.blocks("tool_use")
    assert proc.next("system", "permission_denied")["decision_reason_type"] == "subcommandResults"
    (refused,) = [e for e in proc.of("user") if e.get("tool_result_meta")]
    assert refused["tool_result_meta"][0]["permission_decision"] == {"decision": "reject", "source": "config",
                                                                     "reason_type": "subcommandResults"}
    # As captured, the result lists a deny rule's refusal too.
    assert [d["tool_use_id"] for d in done["permission_denials"]] == [use["id"]]
    assert proc.finish() == 0


def test_a_prompt_in_another_mode_still_reaches_the_host(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"ask": {"tool": "Bash", "input": {"command": "ls"}}}, DONE]])
    proc = start(fake)
    proc.say("x")
    proc.answer(proc.request()["request_id"], {"behavior": "allow"})
    proc.next("result")
    assert proc.of("system", "permission_denied") == []
    assert proc.finish() == 0


def test_tool_list_has_no_grep_or_glob(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[DONE]])
    proc = start(fake, *DONT_ASK)
    proc.say("x")
    tools = proc.next("system", "init")["tools"]
    assert "Grep" not in tools and "Glob" not in tools
    assert "Task" in tools and "Agent" not in tools
    assert {"AskUserQuestion", "Bash", "Read", "ToolSearch", "WebFetch", "WebSearch", "Write"} <= set(tools)
    proc.next("result")
    assert proc.finish() == 0


# -- --tools: what a turn has ----------------------------------------------------------------------------------------


def test_tools_names_what_init_lists_and_refuses_the_rest(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[
        {"tool": "Bash", "input": {"command": "hk list"}, "output": "the list"},
        {"tool": "SendMessage", "input": {"to": "x"}},
        {"ask": {"tool": "CronList", "input": {}}, "output": "never"},
        DONE]])
    proc = start(fake, "--session-id", SID, "--permission-mode", "default", "--tools", "Bash,Read")
    proc.say("x")
    proc.next("result")
    assert proc.next("system", "init")["tools"] == ["Bash", "Read"]
    assert proc.of("control_request") == [] and proc.of("system", "permission_denied") == []
    results = proc.tool_results()
    assert results[0]["content"] == "the list"
    assert [r["is_error"] for r in results[1:]] == [True, True]
    assert "No such tool available: SendMessage" in results[1]["content"]
    assert "No such tool available: CronList" in results[2]["content"]


@pytest.mark.parametrize("strict", [False, True])
def test_strict_mcp_config_alone_takes_mcp_tools_away(tmp_path, start, strict):
    """`--tools` doesn't name an MCP tool, so it stays (the real CLI listed 160 under `--tools Bash,Read`); only
    `--strict-mcp-config` drops it."""
    fake = make_fake_claude(tmp_path, [[{"tool": "mcp__demo__ping", "input": {}, "output": "pong"}, DONE]])
    proc = start(fake, "--session-id", SID, "--permission-mode", "default", "--tools", "Bash,Read",
                 *(("--strict-mcp-config",) if strict else ()))
    proc.say("x")
    proc.next("result")
    [result] = proc.tool_results()
    if strict:
        assert result["is_error"] and "No such tool available: mcp__demo__ping" in result["content"]
    else:
        assert result["content"] == "pong" and not result.get("is_error")


def test_agent_is_listed_as_task(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"tool": "Agent", "input": {"prompt": "x"}, "output": "done"}, DONE]])
    proc = start(fake, "--session-id", SID, "--permission-mode", "default", "--tools", "Task")
    proc.say("x")
    proc.next("result")
    assert proc.tool_results()[0]["content"] == "done"


def test_no_tools_flag_lists_them_all(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[DONE]])
    proc = start(fake, "--session-id", SID, "--permission-mode", "default")
    proc.say("x")
    proc.next("result")
    assert "SendMessage" in proc.next("system", "init")["tools"]


def test_a_second_process_on_a_live_session_is_logged_as_an_overlap(tmp_path, start):
    """The fuzz harness counts these: the kernel drops the session's lock on any death, so only a live one counts."""
    fake = make_fake_claude(tmp_path, [[DONE]] * 3)
    one = start(fake, "--session-id", SID, "--permission-mode", "manual")
    wait_until(lambda: len(fake.spawns()) == 1)
    two = start(fake, "--resume", SID, "--permission-mode", "manual")
    wait_until(lambda: len(fake.spawns()) == 2)
    assert [e["overlap"] for e in fake._log() if "overlap" in e] == [SID]
    one.p.kill()
    one.p.wait()
    two.p.kill()
    two.p.wait()
    start(fake, "--resume", SID, "--permission-mode", "manual")    # the others are dead: no lock held
    wait_until(lambda: len(fake.spawns()) == 3)
    assert len([e for e in fake._log() if "overlap" in e]) == 1


# --- races inside the fake. Each window is a few milliseconds wide from outside, so these run the fake in this process:
# the state a reader thread leaves is made by `sort`, where the test says, and a hook runs where the thread would.


class Exited(Exception):
    """The in-process fake's exit: args[0] is its code."""


def in_process(tmp_path, *flags):
    """A fake_claude.Fake driven by the test: its frames go to a list, `exit` raises Exited, and the turn it is given is
    the first line's. Returns (fake, frames)."""
    fake = fake_claude.Fake(str(tmp_path), [*BASE, "--session-id", SID, "--permission-mode", "manual", *flags])
    fake.spawn, fake.sid, fake.mode = 0, SID, "default"
    frames = []
    fake.emit = frames.append

    def leave(rc):
        raise Exited(rc)
    fake.exit = leave
    return fake, frames


def user_line(text, uuid):
    return {"type": "user", "message": {"role": "user", "content": text}, "parent_tool_use_id": None, "session_id": SID,
            "uuid": uuid}


INTERRUPT = {"type": "control_request", "request_id": "int-1", "request": {"subtype": "interrupt"}}


def test_finish_ends_a_cut_turn_before_it_runs_a_waiting_line(tmp_path):
    """The steps ended with the turn open, and the interrupt that cuts it was read just before `finish` looked: `sort`
    leaves `cut` and `run_queued` set together, the turn still open, a line waiting. The line ran in the open turn at
    once, a script error (exit 3, "wait_user while a turn is under way"); the turn ends first, then the line runs."""
    fake, frames = in_process(tmp_path)
    fake.sort(user_line("one", U1))
    fake.do_wait_user({})
    fake.sort(user_line("two", U2))
    fake.sort(INTERRUPT)
    fake.eof = True    # stdin's end, read since
    with pytest.raises(Exited) as left:
        fake.finish()
    assert left.value.args == (0,)
    results = [f for f in frames if f.get("type") == "result"]
    assert [(r["terminal_reason"], r.get("result")) for r in results] == [
        ("aborted_streaming", None), ("completed", "ran: two")]


def test_a_waiting_line_waits_on_while_a_stuck_turn_stays_open(tmp_path, start):
    """The steps end with a stuck turn open (`ignore_interrupt`) and a line waiting, after a plain interrupt that set
    `run_queued` as it does anywhere. Stdin's end gives the stuck turn its result, and `finish`'s `turn_open` guard
    keeps it from running the waiting line inside that open turn (without the guard the process exits 3, "wait_user
    while a turn is under way"). After that result the line starts at once, as a turn of its own, and the exit follows
    its result, as the real CLI's did (p23 of the R57 probe, r21 of R31's). The race test above pins the same guard in a
    cut turn."""
    gate = tmp_path / "go"
    fake = make_fake_claude(tmp_path / "f", [[{"ignore_interrupt": True}, {"text": "in"}, {"wait_file": str(gate)}]])
    proc = start(fake)
    proc.say("x", U1)
    wait_until(lambda: proc.blocks("text"))
    proc.say("y", U2)
    wait_until(lambda: (U2, "queued") in lifecycle(proc))
    proc.interrupt()
    proc.next("control_response")
    gate.write_text("")
    assert proc.finish() == 0    # stdin's end gives the stuck turn its result, then the line its own turn
    assert [r["result"] for r in proc.of("result")] == ["", "ran: y"]
    assert marks(proc)[-7:] == ["result", (U1, "completed"), (U2, "started"), "init", ("status", U2), "result",
                                (U2, "completed")]


def test_an_interrupt_in_an_absent_tools_result_frames_is_answered(tmp_path):
    """A tool `--tools` left out has no step to cut: it isn't busy, so an interrupt read between its tool_use and its
    result is answered at once and ends the turn at the next check, as at any other moment. It was busy with nothing to
    answer it: the interrupt sat in `interrupted`, never answered."""
    fake, frames = in_process(tmp_path, "--tools", "Bash")
    fake.sort(user_line("one", U1))
    fake.do_wait_user({})
    emit_tool_use = fake.tool_use

    def tool_use_then_interrupt(*args, **kw):
        id = emit_tool_use(*args, **kw)
        fake.sort(INTERRUPT)
        return id
    fake.tool_use = tool_use_then_interrupt
    fake.do_tool({"tool": "Edit", "input": {}})
    assert [f for f in frames if f.get("type") == "control_response"][0]["response"]["request_id"] == "int-1"
    with pytest.raises(fake_claude.Aborted):
        fake.check_cut()


def test_a_background_turn_leaves_the_main_threads_burst_alone(tmp_path):
    """`finish_background` plays its turn in a thread of its own: the flag that makes a SIGTERM wait for the frames of
    the main thread's burst isn't its to clear. It cleared it, so a SIGTERM in the main thread's fold exited before
    the fold's status."""
    fake, frames = in_process(tmp_path)
    fake.burst = True    # the main thread is sending a fold's frames
    fake.finish_background({"id": "bg1", "then_result": "done"}, "toolu_1")
    assert fake.burst


def held_by_this_thread(fake):
    """Whether this thread holds `cond`: a step under it can't be split by another thread's (a background task's)."""
    return fake.cond._is_owned()


def frames_under_cond(fake, frames, *kinds):
    """Makes `fake` record, for each frame it sends whose type or subtype is one of `kinds`, whether `cond` was held as
    it went out. Returns the list: (the kind, held)."""
    held = []

    def emit(frame):
        frames.append(frame)
        kind = frame.get("subtype") or frame.get("type")
        if kind in kinds:
            held.append((kind, held_by_this_thread(fake)))
    fake.emit = emit
    return held


def test_a_tasks_end_frames_and_the_noting_of_its_end_are_one_step(tmp_path):
    """The end's frames went out and the end was noted for its own turn (`task_turns`) in two steps, and a tool result of
    the main thread between them took the frames for older than the result and the note for newer: the end was in the
    turn before the result, and no fold took it in, so its own turn followed the result (the real CLI folded such an end,
    p01 of the R71 probe). Run in this process, each frame is looked at as it goes out: `cond` is held, and the end is
    noted. That no other thread can take `cond` between the frames and the note is the code's one block, which this test
    doesn't see: the race itself was shown on a copy with a stall in the task's thread."""
    fake, frames = in_process(tmp_path)
    fake.task_turns = []    # a line's turn is under way
    held = frames_under_cond(fake, frames, "task_notification", "background_tasks_changed")
    task = {"id": "bg1", "then_result": "done"}
    fake.finish_background(task, "toolu_1")
    assert held == [("task_notification", True), ("background_tasks_changed", True)]
    assert fake.task_turns == [task]


def test_a_tool_results_frame_and_its_fold_of_the_ended_tasks_are_one_step(tmp_path):
    """The converse of the test above: a result's `user` frame went out and the fold (`task_turns` cleared) came after it,
    in `next_request`, in two steps, so an end noted between them had its frames after the result and was folded in all
    the same, and lost its turn. The same for a rule's refusal (`refuse`). A subagent's result, and the result of a tool
    that was cut, fold nothing. As above, what is looked at is `cond` held as the frame goes out, and the fold made."""
    fake, frames = in_process(tmp_path)
    task = {"id": "bg1", "then_result": "done"}
    held = frames_under_cond(fake, frames, "user")
    for result in (lambda: fake.tool_result("toolu_1", "ok"),
                   lambda: fake.refuse("Bash", "toolu_2", {}, "no", "rule")):
        fake.task_turns = [task]
        result()
        assert fake.task_turns == []
    assert held == [("user", True), ("user", True)]
    for result in (lambda: fake.tool_result("toolu_3", "ok", parent="toolu_9"),
                   lambda: fake.tool_result("toolu_4", "cut", True, goes_on=False)):
        fake.task_turns = [task]
        result()
        assert fake.task_turns == [task]


def test_the_background_list_frame_goes_out_in_the_step_that_changes_the_list(tmp_path):
    """Two threads that change the list (a task starts, another ends) took the list in one step and sent it in a second:
    the frames could go out against the order of the lists, and the last one left a stale list, which the daemon reads
    as the tasks still running and as an end that didn't happen. The frame goes out with `cond` held."""
    fake, frames = in_process(tmp_path)
    held = frames_under_cond(fake, frames, "background_tasks_changed")
    one = {"task_id": "a", "task_type": "local_bash"}
    fake.background_changed(add=one)
    fake.background_changed(add={"task_id": "b", "task_type": "local_bash"}, drop="a")
    assert held == [("background_tasks_changed", True)] * 2
    assert [[t["task_id"] for t in f["tasks"]] for f in frames if f.get("subtype") == "background_tasks_changed"] == [
        ["a"], ["b"]]


def test_a_sigterm_in_a_background_turn_still_cuts_the_running_tool(tmp_path):
    """The main thread's tool is running and the signal lands in the background turn's frames: the tool is cut, its
    result and the status come, then exit 143, as with no background turn. The background turn's burst had the signal
    wait for its end, which exited with the tool's result never sent."""
    fake, frames = in_process(tmp_path)
    fake.cur = ("toolu_1", None, None)    # the tool the main thread runs
    send_init = fake.init

    def init_then_sigterm():
        send_init()
        fake.on_signal(signal.SIGTERM, None)
    fake.init = init_then_sigterm
    with pytest.raises(Exited) as left:
        fake.finish_background({"id": "bg1", "then_result": "done"}, "toolu_2")
    assert left.value.args == (143,)
    assert [b["content"] for f in frames if f.get("type") == "user" for b in f["message"]["content"]] == ["Exit code 137"]


def test_a_linger_comes_before_the_first_line_so_an_early_interrupt_cant_skip_it(tmp_path, start):
    """`linger` is a mode of the process, not a step of the turn: an interrupt that dooms the first line (read before it
    is taken) skips the rest of that turn's steps, the linger with them, and the process left 50 ms after stdin's end."""
    start_gate, release = tmp_path / "start", tmp_path / "release"
    fake = make_fake_claude(tmp_path / "f", [[{"start_after": str(start_gate)}, {"linger": str(release)}, {"text": "x"}]])
    proc = start(fake)
    proc.say("x", U1)
    proc.interrupt()
    wait_until(lambda: len(fake.stdin(0)) == 2)    # both read before the line is taken: it is doomed
    start_gate.write_text("")
    assert proc.next("result")["terminal_reason"] == "aborted_streaming"
    proc.close()
    with pytest.raises(subprocess.TimeoutExpired):    # on its way out until the file exists
        proc.p.wait(0.5)
    release.write_text("")
    assert proc.finish() == 1


def test_an_interrupt_with_a_background_task_running_and_no_turn_is_answered_and_the_task_goes_on(tmp_path, start):
    """As probed on 2.1.330 (p30 of the R57 probe, both runs): between turns, with a background task running, an interrupt
    gets its answer and nothing else; the task ends on its own later and its turn follows."""
    go = tmp_path / "task.done"
    fake = make_fake_claude(tmp_path / "f", [[{"background": {"id": "b1", "until": str(go), "then_result": "task done"}},
                                              DONE]])
    proc = start(fake)
    proc.say("x", U1)
    proc.next("result")
    seen = len(proc.events)
    proc.interrupt()
    proc.next("control_response")
    assert proc.tail(seen) == [("control_response", None)]
    assert proc.events[seen]["response"]["response"] == {"still_queued": []}
    go.write_text("")
    assert proc.next("result", count=2)["result"] == "task done"
    assert proc.finish() == 0
    assert proc.of("system", "task_notification")[0]["status"] == "completed"


def test_an_interrupt_between_a_tool_use_and_its_prompt_cuts_the_tool_use_and_sends_no_prompt(tmp_path):
    """As probed on 2.1.330 (p32 and p35 of the R57 probe, two runs each): an interrupt read after the tool_use and before
    its can_use_tool sends no prompt. The answer comes, then the tool_use's own result with the refusal's words, then
    `[Request interrupted by user]` (not the one for a tool) and an error result `aborted_streaming`, with no denial: the
    turn ended outside a prompt. The interrupt is read here after the message's `message_stop`, as p35's was (sent on it),
    so the result's stop_reason is the tool_use's; p32's, read before the `message_stop`, had null. (Run in this process:
    the real window, from the `message_stop` to the prompt, was 25 to 32 ms (p09, p29). p35's driver sent the interrupt
    on the `message_stop`, the window's first moment, in both runs; the later part of the window is not probed, so
    this test runs in process.)"""
    fake, frames = in_process(tmp_path)
    fake.sort(user_line("one", U1))
    fake.do_wait_user({})
    emit_tool_use = fake.tool_use
    sent = []

    def tool_use_then_interrupt(*args, **kw):
        sent.append(emit_tool_use(*args, **kw))
        fake.sort(INTERRUPT)    # the reader thread reads it as the tool_use goes out
        return sent[0]
    fake.tool_use = tool_use_then_interrupt
    with pytest.raises(fake_claude.Aborted):
        fake.do_ask({"ask": {"tool": "Bash", "input": {"command": "touch x"}}})
    after = frames[[f.get("type") for f in frames].index("control_response"):]
    assert [f["event"]["type"] for f in frames if f.get("type") == "stream_event"][-1] == "message_stop"    # it had ended
    assert [f["type"] for f in after] == ["control_response", "user", "user", "result", "command_lifecycle"]
    cut = after[1]["message"]["content"][0]
    assert (cut["tool_use_id"], cut["is_error"], cut["content"]) == (sent[0], True, fake_claude.CUT)
    assert after[2]["message"]["content"] == [{"type": "text", "text": "[Request interrupted by user]"}]
    assert (after[3]["terminal_reason"], after[3]["stop_reason"], after[3]["permission_denials"]) == (
        "aborted_streaming", "tool_use", [])
    assert after[3]["errors"] == [fake_claude.DIAGNOSTIC]
    assert after[4]["state"] == "cancelled" and not [f for f in frames if f.get("type") == "control_request"]

"""The fake `claude`: each test drives it as the daemon will, with Popen and raw JSON lines."""
import json
import os
import signal
import subprocess
import threading

import pytest

from hk_testlib import make_fake_claude, wait_until

SID = "11111111-1111-4111-8111-111111111111"
OTHER = "22222222-2222-4222-8222-222222222222"
DONE = {"result": "success", "text": "done"}


class Proc:
    """One fake process: send JSON lines, collect what it prints."""

    def __init__(self, fake, *args, cwd=None, env=None):
        self.stderr_path = fake.path + ".stderr"
        with open(self.stderr_path, "wb") as err:
            self.p = subprocess.Popen([fake.path, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err,
                                      cwd=cwd, env=env, bufsize=0)
        self.raw = []    # every stdout line, as bytes
        self.events = []    # the ones that parse
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        for line in self.p.stdout:
            self.raw.append(line)
            try:
                self.events.append(json.loads(line))
            except ValueError:
                pass

    def send(self, obj):
        self.p.stdin.write((json.dumps(obj) + "\n").encode())

    def say(self, text):
        self.send({"type": "user", "message": {"role": "user", "content": text}, "parent_tool_use_id": None,
                   "session_id": SID})

    def answer(self, request_id, response):
        self.send({"type": "control_response",
                   "response": {"subtype": "success", "request_id": request_id, "response": response}})

    def interrupt(self):
        self.send({"type": "control_request", "request_id": "int-1", "request": {"subtype": "interrupt"}})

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
        return [e["message"]["content"][0] for e in self.of("user")]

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

    def _start(fake, *args, **kw):
        procs.append(Proc(fake, *(args or ("--session-id", SID, "--permission-mode", "manual")), **kw))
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


def test_resume_of_an_unknown_session_fails_with_the_real_words(tmp_path, start):
    fake = make_fake_claude(tmp_path, [])
    proc = start(fake, "--resume", SID, "--permission-mode", "default")
    assert proc.p.wait(10) == 1
    assert "No conversation found with session ID: %s" % SID in proc.stderr()
    assert fake.spawns()[0]["argv"] == ["--resume", SID, "--permission-mode", "default"]


def test_resume_finds_a_listed_session_and_one_it_made_until_they_are_forgotten(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[DONE], [DONE], [DONE]], sessions=[OTHER])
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


def test_plan_sticks_on_a_resume_without_the_flag(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[DONE], [DONE], [DONE]])
    first = start(fake, "--session-id", SID, "--permission-mode", "plan")
    first.say("x")
    assert first.next("system", "init")["permissionMode"] == "plan"
    assert first.finish() == 0

    resumed = start(fake, "--resume", SID)
    resumed.say("x")
    assert resumed.next("system", "init")["permissionMode"] == "plan"
    assert resumed.finish() == 0
    assert fake.mode(1) == "plan"

    told = start(fake, "--resume", SID, "--permission-mode", "default")    # the flag wins, and the session leaves plan
    told.say("x")
    assert told.next("system", "init")["permissionMode"] == "default"
    assert told.finish() == 0


def test_only_plan_sticks(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[DONE], [DONE]])
    first = start(fake, "--session-id", SID, "--permission-mode", "auto")
    first.say("x")
    assert first.finish() == 0
    resumed = start(fake, "--resume", SID)
    resumed.say("x")
    assert resumed.next("system", "init")["permissionMode"] == "default"
    assert resumed.finish() == 0


def test_allowing_a_plan_leaves_plan_mode_and_denying_stays(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"plan": "# deny me"}, DONE], [{"plan": "# allow me"}, DONE], [DONE]])
    denied = start(fake, "--session-id", SID, "--permission-mode", "plan")
    denied.say("x")
    req = denied.request()
    assert req["request"]["tool_name"] == "ExitPlanMode"
    assert req["request"]["input"]["plan"] == "# deny me"
    assert req["request"]["requires_user_interaction"] is True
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
    assert allowed.next("system", "status")["permissionMode"] == "default"
    allowed.next("result")
    assert allowed.tool_results()[0]["is_error"] is False
    assert allowed.finish() == 0

    after = start(fake, "--resume", SID)
    after.say("x")
    assert after.next("system", "init")["permissionMode"] == "default"
    assert after.finish() == 0


def test_a_prompt_round_trip_has_the_probed_shape(tmp_path, start):
    ask = {"tool": "Bash", "input": {"command": "ls /x"}, "description": "list it"}
    fake = make_fake_claude(tmp_path, [[{"ask": ask, "output": "the listing"}, {"ask": ask, "output": "never shown"},
                                        DONE]])
    proc = start(fake)
    proc.say("x")
    req = proc.request()
    body = req["request"]
    use = proc.next("assistant")["message"]["content"][0]
    assert use == {"type": "tool_use", "id": body["tool_use_id"], "name": "Bash", "input": {"command": "ls /x"}}
    assert body["subtype"] == "can_use_tool"
    assert body["tool_name"] == "Bash"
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
    assert proc.tool_results()[0]["is_error"] is False
    assert '"Which?"="a, b"' in proc.tool_results()[0]["content"]
    sent = [m for m in fake.stdin(0) if m["type"] == "control_response"]
    assert sent[0]["response"]["response"]["updatedInput"]["answers"] == {"Which?": "a, b"}

    req = proc.request(2)
    proc.answer(req["request_id"], {"behavior": "deny", "message": "The user is not available to answer."})
    proc.next("result")
    assert proc.tool_results()[1] == {"type": "tool_result", "tool_use_id": req["request"]["tool_use_id"],
                                      "content": "The user is not available to answer.", "is_error": True}


def test_interrupt_ends_a_tool_with_error_during_execution(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[
        {"tool": "Bash", "input": {"command": "sleep 60"}, "output": "never", "seconds": 60},
        {"text": "not after an interrupt"},
        {"result": "success", "text": "not after an interrupt"},
        {"wait_user": True},
        {"result": "success", "text": "second turn"}]])
    proc = start(fake)
    proc.say("x")
    started = proc.next("system", "task_started")
    use = proc.next("assistant")["message"]["content"][0]
    assert started["tool_use_id"] == use["id"]
    assert started["task_type"] == "local_bash"
    assert started["is_backgrounded"] is False
    assert not proc.of("system", "task_notification")
    proc.interrupt()
    done = proc.next("result")
    assert done["subtype"] == "error_during_execution"
    assert done["is_error"] is True
    assert proc.next("system", "task_notification")["task_id"] == started["task_id"]
    assert proc.tool_results()[0]["is_error"] is True
    assert {"type": "control_request", "request_id": "int-1", "request": {"subtype": "interrupt"}} in fake.stdin(0)

    proc.say("again")    # the session goes on
    assert proc.next("result", count=2)["result"] == "second turn"
    assert proc.finish() == 0
    assert not any(e["message"]["content"][0].get("text") == "not after an interrupt" for e in proc.of("assistant"))


def test_a_tool_runs_its_time_and_reports_at_the_end(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[
        {"tool": "Bash", "input": {"command": "false"}, "output": "Exit code 1", "is_error": True, "seconds": 0.01},
        {"tool": "Read", "input": {"file_path": "/x"}, "output": [{"type": "text", "text": "body"}],
         "parent": "toolu_p"},
        DONE]])
    proc = start(fake)
    proc.say("x")
    proc.next("result")
    assert proc.next("system", "task_notification")["status"] == "completed"
    assert len(proc.of("system", "task_started")) == 1    # for Bash only
    assert proc.tool_results()[0]["is_error"] is True
    assert proc.tool_results()[0]["content"] == "Exit code 1"
    assert proc.tool_results()[1]["content"] == [{"type": "text", "text": "body"}]
    assert proc.of("assistant")[1]["parent_tool_use_id"] == "toolu_p"
    assert proc.of("user")[1]["parent_tool_use_id"] == "toolu_p"
    assert proc.of("user")[0]["parent_tool_use_id"] is None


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
                       ("end", [DONE]),
                       ("wait_message", [{"wait_message": True}, {"result": "success", "text": "never"}])):
        fake = make_fake_claude(tmp_path / at, [script])
        proc = start(fake)
        proc.say("x")
        wait_until(lambda: proc.of("system", "init"))
        if at != "wait_message":
            proc.next("result")
        assert proc.finish() == 0, at
        assert "never" not in [e["result"] for e in proc.of("result")], at
        assert not [e for e in fake._log() if e.get("exit") not in (None, 0)]


def test_a_spawn_closed_before_any_message_exits_0(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[DONE]])
    proc = start(fake)
    assert proc.finish() == 0
    assert proc.events == []


def test_wait_message_takes_a_message_in_the_same_turn(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"wait_message": True}, {"result": "success", "text": "both"}]])
    proc = start(fake)
    proc.say("one")
    proc.next("system", "init")
    assert not proc.of("result")
    proc.say("two")
    assert proc.next("result")["result"] == "both"
    assert len(proc.of("system", "init")) == 1
    assert [m["message"]["content"] for m in fake.stdin(0)] == ["one", "two"]
    assert proc.finish() == 0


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
    proc = start(fake, "-p", "--session-id", SID, "--permission-mode", "manual", cwd=cwd, env=env)
    proc.say("x")
    proc.next("system", "task_started")
    spawn = fake.spawns()[0]
    assert set(spawn) == {"argv", "env", "cwd"}
    assert spawn["argv"] == ["-p", "--session-id", SID, "--permission-mode", "manual"]
    assert spawn["env"] == {k: v for k, v in env.items() if k != "NOT_LOGGED"}
    assert spawn["cwd"] == str(cwd)
    assert fake.stdin(0)[0]["message"]["content"] == "x"
    assert fake.stdin() == fake.stdin(0)
    assert fake.signals() == []
    proc.p.send_signal(signal.SIGTERM)
    assert proc.p.wait(10) == -signal.SIGTERM    # dies of it, as a real process would
    assert fake.signals(0) == [signal.SIGTERM]
    assert fake.signals() == [signal.SIGTERM]
    assert fake.signals(1) == []
    assert {"spawn": 0, "exit": -signal.SIGTERM} in fake._log()


def test_ignore_term_logs_it_and_lives_until_kill(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"ignore_term": True}, {"sleep": 60}]])
    proc = start(fake)
    proc.say("x")
    proc.next("system", "init")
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
    assert first.stderr() == "boom\n"
    assert {"spawn": 0, "exit": 3} in fake._log()
    second = start(fake, "--session-id", OTHER)
    second.say("x")
    assert second.p.wait(10) == -9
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
    assert done["subtype"] == "error_during_execution" and done["is_error"] is True and done["result"] == "bad"
    assert done["permission_denials"] == [{"tool_name": "Bash"}]
    delta = proc.of("stream_event")[0]
    assert delta["event"] == {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "ab"}}
    assert delta["parent_tool_use_id"] is None
    said = proc.of("assistant")[0]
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
    assert proc.finish() == 0


def test_a_denied_step_never_reaches_the_host(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[
        {"denied": {"tool": "Bash", "input": {"command": "rm x"}, "reason_type": "classifier", "message": "blocked"}},
        DONE]])
    proc = start(fake)
    proc.say("x")
    done = proc.next("result")
    assert proc.of("control_request") == []
    use = proc.of("assistant")[0]["message"]["content"][0]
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


def test_closing_during_a_prompt_exits_0(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"ask": {"tool": "Bash", "input": {}}, "output": "x"}, DONE]])
    proc = start(fake)
    proc.say("x")
    proc.request()
    assert proc.finish() == 0
    assert proc.of("result") == []


def test_a_spawn_past_the_script_fails_loudly(tmp_path, start):
    fake = make_fake_claude(tmp_path, [])
    proc = start(fake)
    assert proc.p.wait(10) == 3
    assert "no script for spawn 0" in proc.stderr()
    assert len(fake.spawns()) == 1


def test_a_step_it_does_not_know_fails_loudly(tmp_path, start):
    fake = make_fake_claude(tmp_path, [[{"no_such_step": 1}]])
    proc = start(fake)
    proc.say("x")
    assert proc.p.wait(10) == 3
    assert "no_such_step" in proc.stderr()


def test_helpers_write_the_promised_files(tmp_path):
    fake = make_fake_claude(tmp_path / "new", [[DONE]], sessions=[SID])
    assert fake.path == str(tmp_path / "new" / "claude")
    assert os.access(fake.path, os.X_OK)
    assert json.loads((tmp_path / "new" / "script.json").read_text()) == [[DONE]]
    assert SID in json.loads((tmp_path / "new" / "sessions.json").read_text())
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

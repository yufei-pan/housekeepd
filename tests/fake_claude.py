"""A stand-in for `claude -p --input-format stream-json --output-format stream-json`, speaking the protocol as
probed on 2.1.318, its interrupts as probed on 2.1.325, and the orders below as probed on 2.1.330. Written by
hk_testlib.make_fake_claude; stdlib only, run with `python3 -I`.

`--dir` holds script.json (runs[n] is the n-th spawn's list of steps), sessions.json, cli.json (the capabilities init
lists: null for the probed ones, [] for an old CLI) and claude.log. A spawn that fails at startup (bad flags, an unknown
or used session) still takes its number: give it `[]`. A reader thread sorts stdin; the main thread runs the steps. Step
vocabulary: the handlers below, named do_<step>. The first step of a run is an implied wait_user, after the lead steps a
run may begin with (`LEAD_STEPS`). After the last step it waits for stdin's end; a turn still open goes
on meanwhile, as the model would, and stdin's end lets it finish with a result (p22; b02 `close_queued` of the R31 build)
or an interrupt ends it. A line still waiting then starts at once, as a turn of its own, and the exit follows its
result (p23); with several waiting, each gets a turn in the order written, which no log shows (listed below). Anything a
test author got wrong (a step it doesn't know, or one that leaves out a key it needs, a spawn past the script, an `ask`
without `--permission-prompt-tool stdio`) prints why on stderr, logs it as a script error and exits 3. So does a step
that raises for any other reason, a bug in this fake included: its traceback on stderr names the line.

An interrupt with `cancel_queued`, from a CLI that lists CANCELS, drops every message waiting and lists the uuids of
those that had one, never one a tool result already took in (p13 of the R57 probe); a plain one leaves them, and each
gets a turn of its own after the interrupted turn, as the real CLI runs them at once (p02, p14). An interrupt ends the
turn under way wherever it lands: a running tool or an open prompt is cut (`aborted_tools`; with the prompt's
`control_cancel_request` first, p29), and anything else, model output or the wait before it, ends with `[Request
interrupted by user]` and an error result (`aborted_streaming`, p01 to p05); so does one between a tool_use and its
prompt, which is then never sent: the tool_use gets a result with the refusal's words, and no denial is counted (p32
and p35). p32's interrupt was read before the tool_use message's `message_stop` (stop_reason null, the stream's last two
events after the user text); p35's was sent on that `message_stop`, in the 25 to 32 ms before the prompt would have gone
out (the stream had ended: stop_reason `tool_use`), which is the order the fake plays. Later in that window is not probed.
Nor is an interrupt while the model streams a tool_use's input, from its `content_block_start` to the assistant frame
that completes the call (a few tenths of a second per tool_use in the probes): none was sent there, p32's came at that
frame. No step plays it either, as `tool_use()` sends the whole block at once.
With no turn running, it aborts the turn of the message waiting to start, before any model call: the init and status,
the user text and the error result (as probed on 2.1.325); with a background task running and no turn, it is answered
and the task goes on (p30).

Like the real stream, it carries things a daemon must ignore: a new session's hook events at start-up, before any
message is read (every probe), a `status` without a mode, thinking blocks, `thinking_tokens`, and (with
`--include-partial-messages`) the stream events around every tool_use. Error results have `errors` and no `result`; a
question or plan prompt has no `description`.

A message with a uuid gets `command_lifecycle` frames, as probed on 2.1.326 (2026-11-16), from a CLI whose capabilities
list `msg_lifecycle_v1` (none from an old one): `queued` when stdin is read, `started` when a turn takes it (before
the `init` of the turn it begins, or with no `init` when a tool result folds it into the turn under way), `completed`
for a folded one just before the turn's `result` and for the turn's own one just after it, `cancelled` for a folded one
just before an interrupt's error result and the turn's own one just after it (p13, p14), and for each that
`cancel_queued` drops. A background task's own turn has an `init` and a `result` and no frame.

As to when a message starts, it plays the orders the real CLI was seen to produce. A message written while a turn runs
is taken into it at the next tool result of the turn's own (not a subagent's: p12), where every message waiting is
folded in: whether it was written while the tool ran or its prompt waited (r07, r16 of the R31 probe; b03 of the R31
build), before the tool_use or at the init (p06 to p08), and whatever the result was: a run, an allowed or denied
prompt's, a rule's refusal (p09, p10). One written in a text-only turn stays queued through the turn's `result` and then
begins a turn of its own (r21, p23), which the script gives it with a `wait_user`; once the steps are done and stdin has
ended, the fake starts it by itself, right after the result of the turn the close found open, if any (p23). No step
starts a message in the middle of a text-only turn. A session exists once its first line's turn is past its `init` and
`status`: a first line killed at its `started` or `init`, or SIGTERMed at its `started`, leaves none, and a `--resume`
then finds no conversation (p16, p17, p25); one SIGTERMed at its `init` is kept (p26); a SIGKILL after the `init` is
below. A SIGTERM lets the frames under way out first, as the real CLI's did: a tool result's or a fold's `status`, a
turn's `init` and `status` (p18 to p20, p26), and then exits 143 with no result.

A foreground Bash call's `task_started` comes 3 s into its run (`TASK_AFTER_S`), and only when it runs that long: one
cut sooner by an interrupt or a SIGTERM has none (p13 to p15), nor its `task_notification`. A background call's comes
at once (p30, p31, p34).

A background task's end, its `task_notification` and the `background_tasks_changed` that drops it, goes out when it
ends, mid-turn too, and its turn of its own (`then_result`: an init no line started, its text, a result) follows.
Between turns that turn comes at once (b02 of the R31 build), in a thread of its own, with no order against what the
main thread sends meanwhile. A task that ends while a line's turn is under way waits for that turn: a tool result
the turn goes on from folds its end in (a refusal's too; not a subagent's, nor one an interrupt or a SIGTERM cut), and
it gets no turn of its own (p01 of the R71 probe); otherwise its turn comes TASK_TURN_AFTER_S after that turn's result
(p02, p03; a second such task's, after the turn before it). A SIGTERM in the first TASK_TURN_DROP_S of that gap exits
with no init, and one later lets the init and status out first (p05, p07); `then_after` holds the first part until a
file exists, for a test that stops there, and `kill_at` of `taken` signals at the second. The `--resume` after a
SIGTERM in the first part begins with the task's `stopped` notification and an empty turn (`stopped_task`, p05); after
one in the second it has neither (p07 termd_8, the one resume looked at).

What it plays that no log showed:
- an `ignore_interrupt` step: an interrupt is answered and ends nothing, a stand-in for a CLI whose turn is stuck, which
  the daemon's SIGTERM backstop is for (no probe showed one);
- a `linger` step: the exit at stdin's end waits for a file, or for a signal (60 s at most), where a test needs a process
  still on its way out. The real exit took 0.26 to 0.72 s (`EOF_EXIT_S` has the run set), the fake's own is 0.05 s;
- an `ignore_term` step: SIGTERM is ignored, a stand-in for a process that won't go (every SIGTERM probe exited 143);
- a call of a tool `--tools` leaves out: its result is `NO_SUCH_TOOL`'s, with no rule, prompt or denial (the scout's M17
  recorded only "no such tool" for such calls, with no text; no R57 log has one);
- an interrupt read between a tool_use and the start of a tool that needs no prompt (a rule allows it, as `sleep` was
  in the probes): it cuts a running tool (`CUT_RUNNING`, `aborted_tools`). No log has an interrupt there: p32 and p35
  are a tool that needed a prompt;
- the words of the turn a waiting line gets after a plain interrupt or at stdin's end (`ran: <its words>`), which the
  real model chose;
- several lines waiting at a result or at stdin's end, each as its own turn in the order written: p23 and r21 had one
  line waiting, and no probe wrote two during a text-only turn. Claude Code may join lines queued together into one
  turn (not probed; the `status` frame's `user_message_uuids` is a list);
- a line waiting after a failed result that wasn't an interrupt's: at stdin's end it runs as a good turn, and the exit
  is 0 after it. The logs' failed results with a line waiting are an interrupt's (p02, p14), where the line starts at
  once; p23's result was a good one;
- a rejected `rate_limit_event` followed by an exit with no result (the rejected shape is assumed: the probes' `.full`
  logs hold `allowed` and `allowed_warning` events only, and a rejected one can't be provoked on purpose);
- a plain interrupt with no turn open dooms the line about to start, wherever the script stands. 2.1.325's runs 10 and 12,
  as the tests cite them, show it before the line's init; no log has an interrupt right after a result, where the real
  CLI starts a waiting line at once (p23), so what it would do there is not known;
- a session that outlives a SIGKILL after the first line's `init`: p17 (a kill at the `init`) shows none, and R31
  measured the line saved 95 to 385 ms after `started`, where the status comes about 30 ms after it, so a `kill_self`
  right after the turn's opening keeps a session the real CLI most likely wouldn't. A SIGKILL later in the first turn
  was not tried;
- the exit code 1 at stdin's end after a text-only abort: R31's r26 (an `aborted_tools` result, then exit 1) is the only
  log, and none closes stdin after a text-only abort with nothing after it;
- a Bash call with no `task_started` for a step that says `"task_started": false`, however long it runs, where every
  foreground call of 3 s or more had one (a test that reads frames by index across a long call keeps it out of the
  way); and a prompted Bash (`ask`) never gets one, though no probe has a prompted call that ran 3 s after its allow
  (p11's and p24's ran 0.13 to 0.21 s and had none, which fits a timer that starts at the allow);
- a `task_notification` `stopped` for a call an interrupt or a SIGTERM cuts after its `task_started`: every cut in the
  logs came sooner, with neither frame (p13 to p15; b02 of the R31 build);
- a withdrawn `ask` (`"withdraw": true`) whose call then runs, as if the CLI allowed it by itself in the meantime: the
  prompt, its `control_cancel_request`, then the call's own result. The only logged withdrawal (p29 a and b, under an
  interrupt) cut its call: the rejection's result came 3 ms after the cancel;
- a background task's end folded in at any tool result the turn goes on from, as a waiting message is (so not at a
  subagent's, nor at a cut tool's): the one logged fold was at a Bash call's result (p01 of the R71 probe);
- a task's own turn after an interrupt's error result, for a task that ended in the interrupted turn; and several tasks
  that end in one turn, each with a turn of its own after it, in the order they ended: no probe had either;
- a task's own turn before a line waiting at the same result (`after_turn` runs before the script's next `wait_user`).
  No probe had both; the real order is probably the reverse, since a waiting line started at once (r21, p23) and a
  task's own turn 8 to 21 ms after the result (p02, p03);
- no order between the frames of a task's turn that comes between turns (a thread of its own) and the main thread's:
  a line taken as that turn plays may have its frames interleave with it. No test plays both at once, and no probe had
  two turns open at once;

What the logs show that it doesn't play:
- a message waiting at a result while stdin is still open: the real CLI starts it at once (r21, p23). Here a script's
  `wait_user` starts it; with none left, it waits for stdin's end and starts then, after any turn still open has its
  result;
- the background subagent's prompt still open at the main turn's result (p24): `control()` holds its step until the
  answer, so the main turn's own result can't go out meanwhile. A prompt sent after a result (p11) is playable (a
  `result` step, then an `ask` with `parent` and `agent_id`); a background agent's own frames are not (`do_task` sends
  `is_backgrounded` false, and no step ends a local agent with a `task_notification`);
- an interrupt in a background task's own turn (p31, p34): it ends that turn like any other, with no frame for a line.
  The turn takes no time here, so none lands in it;
- what an interrupt's abort sends besides its answer, the user text and the error result: the partial text the model
  had (p01 to p03, p05, p31), which housekeepd shows as a line of Claude's, and the stream's `message_delta` and
  `message_stop` after the user text (p01 to p03, p05, p31, p32), which it ignores;
- the `stop_reason` of an `aborted_streaming` result in a turn that ran a tool earlier (p05): `tool_use` there, null
  here, which housekeepd doesn't read. (An `aborted_tools` result says `tool_use` here as there, p29, and so does a
  cut tool_use that never got its prompt, p35.);
- p32's null: a tool_use cut before its prompt, with the interrupt read before the message's `message_stop`, had
  `stop_reason` null. The fake sends the whole stream before `check_cut` can run, so a cut tool_use always says
  `tool_use` here (p35's), which housekeepd doesn't read;
- p04: a turn an interrupt ends at its `init` has no thinking block, which housekeepd doesn't read. Here the block comes,
  unless the interrupt was read before the line was taken;
- a SIGTERM read 2 ms or later after a result that a task's own turn follows (p07, termd_2 to termd_24, 11 runs, the
  signal before the `init` in the 8 of 2 to 8 ms): the real CLI exited 143 0.37 to 0.62 s after the signal, and in
  three of the 11 runs (termd_2 c, termd_3 a, termd_8 a) began the model call (`message_start`) first. Here it exits
  right after the `status`;
- the line's `completed` before a task's own turn: it came 2 to 8 ms after the result in the 20 runs that let the `init`
  out (p02 a and b, p03 a and b, p06 a and b, p07's eleven, p08 33, 35 and 37), at or after the end of the gap's first
  part, and 5 to 14 ms after it in the 8 runs that dropped the turn, after the signal. A SIGTERM read in the millisecond
  of `completed` or the next let the `init` out (p07 termd_3 a to c, termd_4). Here it goes out right after the result,
  before the gap opens, so a `kill_at` of `completed` ends the process before the gap, where the real `completed` came
  at or after the end of its first part;
- a SIGTERM while the model writes, no tool running (p33): the stream's text deltas went on for 0.40 to 0.53 s after the
  signal (housekeepd adds them to a live text), then exit 143 with no assistant text and no result. Here it exits at
  once;
- the turn's text in the result stdin's end gives a turn the steps left open (p22): empty here (a good result's words
  are unread);
- an allowed `ask`'s run: the real CLI runs the call after the allow (p11, p24: 0.13 to 0.21 s from the allow to the
  result), and here the result goes out at the answer. No time runs, so no interrupt or SIGTERM can cut an allowed
  prompted call, and no frame comes;
- a background task's `task_updated` frame just before its `task_notification`, that notification's `summary` and
  `output_file` (empty here), the `origin` on its own turn's `result` and the `queued_turn_count` (0) on every real
  `result` (p01 to p03 of the R71 probe), and the real `tool_use_id` of a `stopped` notice (its task's launching call:
  here made up from the task's id; p05's resume), none of which housekeepd reads; and the 9 to 96 ms from a task's
  end between turns to its turn's `init` (R57's p11, p24, p30, p31, p34), where the fake starts the turn at once.
A test may still script, as raw `event` steps, a `can_use_tool` with no tool_use before it, which no probe showed: every
one had its tool_use first (b03; p09, p11, p24)."""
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
# What a call of a tool `--tools` left out gets: no rule, no prompt, no denial. The text is not captured: the scout's M17
# recorded only "no such tool" for `ListAgents`, `SendMessage` and `CronList`.
NO_SUCH_TOOL = "<tool_use_error>Error: No such tool available: %s</tool_use_error>"
# The fake's beat between stdin's end and its exit; its first commit kept no reason for 0.05. The real CLI took 0.264 to
# 0.715 s after stdin's end in the 47 R57 probe runs (p01 to p35, 0.264 s the shortest, in p30_a and p31's no-launch run)
# that closed it with nothing left to run: every run that closed stdin but p22 and p23 (a turn open at the close) and p28
# (2.0 s, no measured cause: its start-up hooks had ended 0.9 to 1.1 s before the exit). No test needs that window but the
# ones that ask for it with `linger`, and 665 fakes of one suite run (about 6230 tests) end at stdin's end: the real wait
# would add about 140 to 440 s of worker time to it.
EOF_EXIT_S = 0.05
LINGER_MAX_S = 60    # `linger`'s cap, as the other waits': twice wait_until's 30 s, so a test that never releases it fails
# on its own timeout first, and the process still ends
BAD_SCRIPT = 3
# A foreground Bash step gets its task_started this far into its run, when it runs that long: a step of exactly 3 s too,
# as a real `sleep 3` did, the frame a few ms before its task_notification. R57 probe, 2.1.330: the real frame came
# 3.04 to 3.14 s after the assistant frame that carries the call, in 18 of 18 foreground calls that ran 3 s or more
# (sleeps of 3, 4 and 6 s, p06 to p08, p12 to p15, p18, p24; p12's in a subagent), and in none that ran 1.525 s or less
# (the `sleep 20` calls cut at 1.5 s by an interrupt, p13 and p14, or a SIGTERM, p15). The measured bound on the real
# threshold is (1.525, 3.136] s of run time after the allow: for a call a rule allows, after the assistant frame that
# carries it, where 3.136 s is the shortest foreground run with a frame (p06 b). A wait at a permission prompt is no run:
# p11's and p24's prompted calls had 3.2 to 10.4 s from the assistant frame to the result, ran 0.13 to 0.21 s after the
# allow, and got none. A background call's came at once (0.04 to 0.05 s after its assistant frame, p30, p31, p34), as
# `background` sends it.
TASK_AFTER_S = 3
# A background task that ends while a line's turn is under way, and that no tool result of that turn folds in, gets its
# own turn this long after that turn's result (a second such task, after the turn before it). R71 probe, 2.1.330: with
# the task's end after the turn's last tool result, the `init` came 8 to 21 ms after the result (median 9 ms) in all 20
# runs that let it out (p02 a and b, p03 a and b, p06 a and b, p07's eleven, p08 33, 35 and 37); a SIGTERM read 0 or 1
# ms after the result let none out (p05 a and b, p07 termd_0 and termd_1, 8 runs); an end during a foreground call was
# folded in at the call's result, with no turn of its own (p01, two runs).
TASK_TURN_AFTER_S = 0.009
# The first part of that gap, in which a SIGTERM ends the process with no `init`. R71 probe: a SIGTERM read 0 or 1 ms
# after the result (the driver's own clock, about +-1 ms) dropped the turn in 8 of 8 runs (p05; p07 termd_0, termd_1),
# and with one read 2 ms or later the `init` and `status` came out (after the signal in the 8 runs of 2 to 8 ms, before
# it from 12 ms) and the exit 143 followed, in 11 of 11 (p07 termd_2 to termd_24): the boundary lies between 1 and 2 ms,
# so 2. What the CLI does there is not logged: the transcript's dequeue of the end came 4 to 19 ms after the `init` in
# those 11 runs, so "the CLI has taken the end off its queue" is the model's name for that point (`kill_at` of `taken`),
# not a frame.
TASK_TURN_DROP_S = 0.002
# What a run may begin with, before its first line is taken: how the process starts (`start_after`), what it finds in
# the session (`stopped_task`), what it will do (`kill_at`) and how it will leave (`linger`). A turn's own steps can't
# carry them: an interrupt that cuts the turn first skips them.
LEAD_STEPS = ("start_after", "stopped_task", "kill_at", "linger")
SESSION_ID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
# A step's name is the first of these it holds: {"result":…,"text":…} is a result.
STEPS = ("wait_user", "wait_queued", "result", "tool", "ask", "question", "plan", "control", "denied", "task",
         "background", "rate_limit", "partial", "text", "noise", "raw_hex", "huge", "event", "stderr", "sleep", "exit",
         "kill_self", "kill_at", "ignore_term", "ignore_interrupt", "linger", "wait_file", "wait_eof", "answer_words",
         "start_after", "stopped_task")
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
INTERRUPTED_START = "[Request interrupted by user]"    # a turn an interrupt ended outside a tool or a prompt
DIAGNOSTIC = "[ede_diagnostic] result_type=user last_content_type=n/a stop_reason=tool_use"
# Such a turn's error result: `stop_reason=null` with no tool before it in the turn, as at the init (p04); after one, the
# tool_use's (p05), and so for a tool_use cut before its prompt once its message had ended (p35, DIAGNOSTIC; p32's
# landed before the message's end: null). The fake says null for an `aborted_streaming` result except for that cut tool_use:
# no hkcore code reads stop_reason, and the words of an error result reach a line only when housekeepd didn't stop the
# turn (a Stop's own result is no failure).
STREAM_DIAGNOSTIC = "[ede_diagnostic] result_type=user last_content_type=n/a stop_reason=null"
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
        self.ignore_interrupt = False
        self.linger = None    # a file the exit at stdin's end waits for, or True: none, until a signal ends it (LINGER_MAX_S)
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
        self.cut = False    # an interrupt came in a turn with nothing busy: the turn ends at the next check_cut
        self.doomed = None    # the message a plain interrupt between turns aborts the turn of
        self.run_queued = False    # a plain interrupt came: the messages left after the steps each get a turn
        self.answers_of = {}    # an interrupt's request_id -> the "response" of its answer
        self.current = None    # the message the turn now running was given
        self.own = None    # its uuid, which `completed` follows the turn's result
        self.folded = []    # the uuids taken into the turn under way since, `completed` just before its result
        self.kill_at = None    # (lifecycle state, signal): the process signals itself right after its next frame of it
        self.turn_open = False    # a line was taken and its turn's result hasn't come (guarded by `cond` too)
        # from a line's take to its turn's result being out, the background tasks that ended meanwhile and wait for that
        # result to get their own turns (`after_turn`); None outside such a turn (guarded by `cond` too)
        self.task_turns = None
        self.burst = False    # frames the real CLI sends in one go are going out: a SIGTERM waits for their end
        self.term_pending = False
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
        end = time.monotonic() + (LINGER_MAX_S if self.linger else 0)
        while time.monotonic() < end and not (isinstance(self.linger, str) and os.path.exists(self.linger)):
            time.sleep(0.01)
        time.sleep(EOF_EXIT_S)
        self.exit(1 if self.last_error else 0)    # background tasks die with the process

    def on_signal(self, signum, frame):
        self.log(signal=signum)
        if signum == signal.SIGTERM:
            if self.ignore_term:
                return
            if self.burst:    # the frames under way go out first, and end_burst exits (p18 to p20, p26)
                self.term_pending = True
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
        """The session has a transcript from its first turn's `init` on: a --resume finds it, a --session-id can't be
        reused."""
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
                    if not (self.busy or self.turn_open or self.ignore_interrupt) and self.messages:
                        self.doomed = self.messages[0]    # the turn it was about to start
                    self.answers_of[line.get("request_id")] = {
                        "still_queued": stamped if CANCELS in self.capabilities else []}
                if self.busy and not self.ignore_interrupt:    # the step in progress answers it, in the order seen
                    self.interrupted = line.get("request_id")
                elif self.turn_open and not self.ignore_interrupt:    # the answer, then the main thread ends the turn
                    self.answer_interrupt(line.get("request_id"))    # (check_cut), in the order seen (p01 to p05)
                    self.cut = True
                else:
                    answer_now = True
            self.cond.notify_all()
        if answer_now:
            self.answer_interrupt(line.get("request_id"))

    def next_message(self):
        """Takes the next line, which opens its turn. A later line's `started`, `init` and `status` go out in one go;
        the first line's `init` comes after its start-up work, so a SIGTERM at its `started` ends it there (p25)."""
        with self.cond:
            self.cond.wait_for(lambda: self.messages or self.eof)
            if self.messages:
                line = self.messages.popleft()
                self.turn_open = True    # with the take: an interrupt from here ends this turn
                self.task_turns = []
            else:
                line = None
        if line is None:
            self.exit_on_eof()
        self.burst = not self.first_turn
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
        of that state signals the process there, frame or no frame: the line has reached that state all the same."""
        if LIFECYCLE in self.capabilities:
            self.event("command_lifecycle", command_uuid=stamp, state=state)
        self.killed_at(state)

    def killed_at(self, frame):
        """A `kill_at` of this frame (a lifecycle state, `init`, or `taken`) signals the process now."""
        if self.kill_at and frame == self.kill_at[0]:
            signum, self.kill_at = self.kill_at[1], None
            self.log(kill_at=frame)
            os.kill(os.getpid(), signum)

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
        self.burst = goes_on and not parent
        if goes_on and not parent:
            with self.cond:    # one step with the fold of the tasks that ended: see `fold_ended`
                self.event("user", message={"role": "user", "content": [block]}, parent_tool_use_id=parent)
                self.fold_ended()
            self.next_request()
        else:
            self.event("user", message={"role": "user", "content": [block]}, parent_tool_use_id=parent)

    def fold_ended(self):
        """A background task that ended since the turn's last tool result is folded in by this one, with no frame: it
        gets no turn of its own (p01 of the R71 probe, a Bash result's; the transcript shows the fold, the stream
        nothing). Called with `cond` held, in the same step as the result's `user` frame, and `finish_background` notes an
        end in the same step as its frames: so an end whose frames came before the result is folded, and one whose
        frames came after it is not, whichever thread runs first."""
        if self.task_turns:
            self.task_turns.clear()

    def next_request(self):
        """After a tool result the turn goes on to its next model request: every message waiting is taken into it, each
        `started` with no init, then the status names the turn's lines. As probed after a Bash result (r07, r16 of the
        R31 probe), after an allowed prompt's (b03 of the R31 build), a denied one's and a rule's refusal (p09, p10 of the
        R57 probe), for a message written before the tool call (p06 to p08), and, with nothing waiting, the status alone
        (b02 of the R31 build). Taken to be the same, as the turn goes on to its next request all the same: no such tool,
        an answered question or plan. A subagent's tool result (`parent`) takes nothing in and sends no status (p12). The
        tasks that ended since the last tool result were folded in with the result's frame (`fold_ended`)."""
        self.burst = True
        with self.cond:
            taken = list(self.messages)
            self.messages.clear()
        for line in taken:
            stamp = self.stamp_of(line)
            if stamp:
                self.folded.append(stamp)
                self.lifecycle(stamp, "started")
        self.status()
        self.end_burst()

    def end_burst(self):
        """The frames the real CLI sends in one go are out: a SIGTERM that came meanwhile exits now, as on_signal would
        have with no tool running."""
        self.burst = False
        if self.term_pending:
            self.exit(143)

    def refuse(self, tool, id, input, message, reason_type, parent=None):
        """A refusal that never reached a prompt, as captured: its system event, then its tool_result, whose user event
        carries the decision. The result lists it, whatever refused it."""
        self.system("permission_denied", tool_name=tool, tool_use_id=id, message=message,
                    decision_reason_type=reason_type)
        with self.cond:    # one step with the fold of the tasks that ended, as in `tool_result`
            self.event("user", message={"role": "user", "content": [{"type": "tool_result", "content": message,
                                                                     "is_error": True, "tool_use_id": id}]},
                       parent_tool_use_id=parent, tool_use_result="Error: " + message,
                       tool_result_meta=[{"id": id, "non_execution_kind": "permission-rule",
                                          "permission_decision": {"decision": "reject", "source": "config",
                                                                  "reason_type": reason_type}}])
            if not parent:
                self.fold_ended()
        self.denials.append({"tool_name": tool, "tool_use_id": id, "tool_input": input})
        if not parent:
            self.next_request()

    def init(self):
        self.system("init", cwd=os.getcwd(), tools=self.tools, permissionMode=self.mode, capabilities=self.capabilities)
        self.killed_at("init")

    def hooks(self):
        """A new session's SessionStart hook, at start-up: before any message is read, so before the first `queued`
        (every new session of the R57 probe; r07 of the R31 probe)."""
        if flag(self.argv, "--session-id"):
            hook = str(uuid.uuid4())
            fields = {"hook_id": hook, "hook_name": "SessionStart:startup", "hook_event": "SessionStart"}
            self.system("hook_started", **fields)
            self.system("hook_response", **fields, output="", stdout="", stderr="", exit_code=0, outcome="success")

    def turn(self, doomed=False, stamps=(), burst=True):
        """What opens a turn. A resumed plan session's first one has a status naming plan; every turn has the init, a
        status with no mode (naming the uuids of the turn's lines, as seen), and a thinking block, but one an interrupt
        ended before any model call (`doomed`). The session exists from here: the real CLI saved the line once past its
        init (p26), and a first line killed before then left none (p16, p17, p25). A background task's turn that comes
        between turns runs in a thread of its own and is no `burst`: that flag is the main thread's, which a SIGTERM
        waits for. One that waited for a line's turn runs in the main thread (`after_turn`), and is."""
        if burst:
            self.burst = True
        if self.first_turn:
            self.first_turn = False
            if self.sticky_plan:
                self.system("status", status=None, permissionMode="plan")
        self.init()
        self.status(stamps)
        self.register()
        if burst:
            self.end_burst()
        if doomed:
            return
        self.system("thinking_tokens", estimated_tokens=50, estimated_tokens_delta=50)
        self.assistant({"type": "thinking", "thinking": "", "signature": "c2ln"})

    def result(self, subtype, text="", is_error=None, denials=None, terminal="completed", stop="end_turn", lines=True):
        """Success has `result`. Every other subtype has `errors` and no `result` (as seen). The turn's lines end around
        it (`lines`; a background task's own turn has none): a folded one's `completed` just before it, the turn's own
        one's just after (r07, r16, r17 of the R31 probe), or after an interrupt's error result `cancelled`, a folded
        one's before it too (r25, r26; p13, p14 of the R57 probe)."""
        is_error = subtype != "success" if is_error is None else is_error
        self.last_error = is_error
        words = {"result": text} if subtype == "success" else {"errors": [text or DIAGNOSTIC]}
        own, folded = (self.own, self.folded) if lines else (None, [])
        if lines:
            self.close_turn()
        state = "cancelled" if terminal.startswith("aborted") else "completed"
        for stamp in folded:
            self.lifecycle(stamp, state)
        self.event("result", subtype=subtype, is_error=is_error, duration_ms=0, duration_api_ms=0, num_turns=1,
                   stop_reason=stop, total_cost_usd=0, terminal_reason=terminal,
                   permission_denials=self.denials if denials is None else denials, **words)
        if own:
            self.lifecycle(own, state)
        if lines:
            self.after_turn()

    def after_turn(self):
        """A line's turn has its result out: each background task that ended in it, and that no tool result folded in,
        gets a turn of its own now, in this thread, before anything else the script does (p02, p03 of the R71 probe): the
        first TASK_TURN_AFTER_S after that result, each later one TASK_TURN_AFTER_S after the turn before it. A SIGTERM in
        the first TASK_TURN_DROP_S of the gap exits with no `init`, and the turn never runs (p05, p07: one read 0 or 1 ms
        after the result dropped it, one read 2 ms or later did not); one after that part lets the `init` and `status` out
        first (`task_turn`'s burst), and stdin's end changes nothing (p06). An interrupt's error result is followed by them
        too (not probed)."""
        with self.cond:
            ended, self.task_turns = self.task_turns or [], None
        for bg in ended:
            self.task_turn(bg, TASK_TURN_AFTER_S, burst=True)

    def close_turn(self):
        """The turn's result is going out: an interrupt from here finds no turn, and one that came too late to cut it
        has had its answer, as the real one's did when it crossed the result."""
        with self.cond:
            self.turn_open, self.cut = False, False
        self.own, self.folded = None, []

    def check_cut(self, tool=None):
        """An interrupt came while the turn had nothing busy (model output, or the wait before it): it was answered at
        once, and the turn ends here, before anything else of it, as probed on 2.1.330 (p01 to p05 of the R57 probe):
        `[Request interrupted by user]`, an error result `aborted_streaming`, the lines `cancelled`. The real one also
        sent the partial text it had and the stream's last two events (`message_delta`, `message_stop`), which a step
        here never has. A plain interrupt's waiting lines run after it. `tool` is (id, parent) of a tool_use that went out
        with no result, its message ended: its result, with the refusal's words, comes first, and the result's stop_reason
        is the tool_use's, as for an interrupt between a tool_use and its prompt, which was then never sent (p35; p32's
        came before the message's end, with stop_reason null)."""
        with self.cond:
            cut, self.cut = self.cut, False
        if not cut:
            return
        if tool:
            self.tool_result(tool[0], CUT, True, tool[1], goes_on=False)
        self.event("user", message={"role": "user", "content": [{"type": "text", "text": INTERRUPTED_START}]},
                   parent_tool_use_id=None)
        self.result("error_during_execution", DIAGNOSTIC if tool else STREAM_DIAGNOSTIC, None, None, "aborted_streaming",
                    "tool_use" if tool else None)    # the tool_use's message had ended (p35); a text's hadn't
        raise Aborted

    def go_busy(self, kind):
        """A tool or a prompt begins, unless an interrupt already cut the turn: then the turn ends here instead."""
        with self.cond:
            if not self.cut:
                self.busy, self.interrupted = kind, None
                return
        self.check_cut()

    def wait(self, until, seconds, poll=None):
        """Waits up to `seconds` for `until()`, looked at on every notify or each `poll` seconds, or for an interrupt that
        cuts the turn, which then ends here. Returns until()'s last value."""
        end = time.monotonic() + seconds
        with self.cond:
            while not (until() or self.cut) and time.monotonic() < end:
                self.cond.wait(min(poll or seconds, max(0, end - time.monotonic())))
            got = until()
        self.check_cut()
        return got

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

    def control(self, withdraw=False, parent=None, **request):
        """Send a control_request (as probed, nothing else on its envelope) and wait for its answer. Returns
        (kind, id, answer): kind is "answered", "closed" (stdin ended while waiting), "gone" (it had ended
        already, so nothing was sent), "interrupted" (a cancel request was sent) or "withdrawn" (cancelled by the
        CLI, which then goes on without an answer)."""
        if not self.prompts_to_host:
            self.bad_script("%s needs --permission-prompt-tool stdio" % request["subtype"])
        id = self.new_id("req")
        with self.cond:
            cut = self.cut
            if self.eof and not cut:
                return "gone", id, None
            if not cut:
                self.busy, self.interrupted = "prompt", None
        # an interrupt that cut the turn before the prompt went out ends it here, the tool_use cut with it (p32, p35)
        self.check_cut((request["tool_use_id"], parent) if "tool_use_id" in request else None)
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

    def listed(self, tool):
        """Whether the turn has the tool: `--tools` names it. `Agent` is listed as Task, and an MCP tool is the user's,
        which `--tools` doesn't name and `--strict-mcp-config` takes away."""
        return ("Task" if tool == "Agent" else tool) in self.tools or tool.startswith("mcp__") and not self.strict_mcp

    def absent(self, tool, id, parent):
        """`--tools` is what the turn has: anything else is no such tool, before any rule or mode."""
        if self.listed(tool):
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
        kind, request_id, answer = self.control(withdraw, parent, subtype="can_use_tool", tool_name=tool,
                                                display_name=tool, input=input, tool_use_id=id, **extra)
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
        self.own, self.folded = self.stamp_of(self.current), []
        self.denials = []
        with self.cond:
            doomed = self.doomed is self.current
        self.turn(doomed, [self.own] if self.own else ())
        if doomed:    # as probed: the answer, the init, a text user event and an error result, before any model call
            self.event("user", message={"role": "user", "content": [{"type": "text", "text": INTERRUPTED_START}]},
                       parent_tool_use_id=None)
            self.result("error_during_execution", STREAM_DIAGNOSTIC, None, None, "aborted_streaming", None)
            raise Aborted

    def do_wait_queued(self, step):
        """Waits until `wait_queued` messages (true: 1) wait in the queue, or stdin has ended, and takes none: the turn
        goes on, and they stay queued until a tool result folds them in or, after the turn's result, a `wait_user` takes
        the first, or stdin's end starts each (`finish`). A test's way to hold the turn until what it writes has reached
        the CLI. The wait is 60 s at most, as the other waits' are (a line's `queued` came 1 to 6 ms after its write in
        all 31 later lines of the 2026-11-16 probes), and then a script error: the test never wrote what it waits
        for."""
        count = 1 if step["wait_queued"] is True else step["wait_queued"]
        came = self.wait(lambda: len(self.messages) >= count or self.eof, 60)
        if not came:
            self.bad_script("wait_queued: %d message(s) did not wait within 60 s" % count)

    def do_kill_at(self, step):
        """The process kills itself (SIGKILL) right after its next frame of that kind, a `command_lifecycle` state or
        `init`, where the probes killed it: `started` before the `init` of the turn a line begins, for a line after a
        good result (r0 "kill_started_2nd" of the R31 probe), at a tool result's fold (r10), or, as a run's first step,
        the first line at its `started` or its `init`: a SIGKILL there leaves no session (r02 to r05; p16, p17 of the R57
        probe). With `"signal": 15` it is a SIGTERM instead, where the R57 probe sent its own (p18 to p20, p25, p26): at
        the first line's `started` it leaves no session either (p25), at its `init` the session is kept (p26). `taken`
        is the point the model calls the CLI taking a background task's end off its queue to answer it: TASK_TURN_DROP_S
        after the result of the turn the task ended in, or, with `then_after`, when the gate opens (the probes' boundary;
        no frame shows it). A SIGTERM there lets the task's `init` and `status` out first, as p07's termd_2 to termd_8
        did (the signal came before the `init`; in termd_12, termd_16 and termd_24 the `init` was out already)."""
        self.kill_at = (step["kill_at"], step.get("signal", signal.SIGKILL))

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
        waits for, instead of `seconds`. A Bash tool that runs TASK_AFTER_S seconds has a task_started that far into its
        run, as the real one's came, and a task_notification at its end; one an interrupt or a SIGTERM cuts sooner, or
        that ends sooner, has none. "task_started": false sends none, however long it runs."""
        parent, seconds = step.get("parent"), step.get("seconds", 0)
        if self.listed(step["tool"]):
            self.go_busy("tool")    # before tool_use: the host may interrupt on seeing it
        else:    # nothing runs, so nothing is busy to answer an interrupt: one is answered at once, as anywhere else
            self.check_cut()
        id = self.tool_use(step["tool"], step.get("input", {}), parent, step.get("id"))
        if self.absent(step["tool"], id, parent):
            return
        if self.mode == "auto":
            self.system("permission_check_status", tool_use_id=id, status="checking")
            self.system("permission_check_status", tool_use_id=id, status="done")
        until = step.get("until")    # a file: the tool runs until it exists (or `seconds`, 60 s when 0)
        began = time.monotonic()
        end = began + ((seconds or 60) if until else seconds)
        self.cur = (id, None, parent)
        self.log(running=id)    # from here a SIGTERM cuts it with a result (on_signal); before, it exits with none
        task = None
        if step["tool"] == "Bash" and step.get("task_started") is not False and began + TASK_AFTER_S <= end \
                and not self.run_until(until, began + TASK_AFTER_S):
            task = self.start_task(id, step, parent)    # still running TASK_AFTER_S in
        self.run_until(until, end)
        with self.cond:
            interrupt = self.interrupted
            self.busy, self.interrupted = None, None
        self.cur = None
        if interrupt:
            self.abort_turn(interrupt, id, parent, CUT_RUNNING, task)
        if task:
            self.task_end(task, id, "completed")
        is_error = step.get("is_error", False if step["tool"] == "Bash" else None)
        self.tool_result(id, step.get("output", ""), is_error, parent)

    def run_until(self, until, end):
        """The running tool's wait: until the monotonic `end`, the file `until` exists, or an interrupt comes. True when
        it ended sooner than `end`."""
        with self.cond:
            while not self.interrupted and not (until and os.path.exists(until)) and time.monotonic() < end:
                self.cond.wait(0.01 if until else max(0, end - time.monotonic()))
            return bool(self.interrupted or until and os.path.exists(until))

    def start_task(self, id, step, parent):
        """A foreground Bash call's task_started. `cur` names the task first, so a SIGTERM that comes once the frame is
        out ends the task too."""
        task = self.new_id("task")
        self.cur = (id, task, parent)
        self.system("task_started", task_id=task, run_id="run_" + task, tool_use_id=id, task_type="local_bash",
                    is_backgrounded=False, description=step.get("input", {}).get("description", ""))
        return task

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
        """The list frame goes out in the step that changes the list, so two changes from two threads send their lists in
        the order the list changed, and the last frame is the list as it stands. (Lock order: `cond`, then `emit_lock`,
        as `sort` takes them.)"""
        with self.cond:
            self.tasks = [t for t in self.tasks if t["task_id"] != drop] + ([add] if add else [])
            self.system("background_tasks_changed", tasks=list(self.tasks))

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
        """It ends after `seconds`, or, with `until`, once the file it names exists (60 s at most; `seconds` is ignored
        then): its `task_notification` and the `background_tasks_changed` that drops it, at once, wherever the main
        thread stands (as seen, mid-turn too: p01 to p03 of the R71 probe). With `then_result`, a turn of its own
        follows. Ended between turns, the turn comes at once, in this thread: its turn takes no time, so no interrupt
        lands in it (the real one's ends under one, p31, p34) and it is no `burst` of the main thread's; its frames
        and the main thread's are not ordered (a line taken meanwhile, a `kill_at` of `init` meant for that line's turn
        may fall to this one). Ended while a line's turn is under way, it waits for that turn (`after_turn`), unless a
        tool result the turn goes on from folds the end in first (`fold_ended`)."""
        if "until" in bg:
            end = time.monotonic() + 60
            while not os.path.exists(bg["until"]) and time.monotonic() < end:
                time.sleep(0.01)
        else:
            time.sleep(bg.get("seconds", 0))
        with self.cond:    # the end's frames and its noting are one step (`fold_ended`); `cond` is held when frames go out
            self.task_end(bg["id"], id, "completed")
            self.background_changed(drop=bg["id"])
            if "then_result" not in bg:
                return
            later = self.task_turns is not None
            if later:
                self.task_turns.append(bg)
        if not later:    # as seen: a new turn of its own, right after the end (b02 of the R31 build)
            self.task_turn(bg, 0, burst=False)

    def task_turn(self, bg, after, burst):
        """A background task's own turn, which no line started: an init and a status naming none, its text, and a result
        with no lifecycle frame (b02 of the R31 build; p02, p03 of the R71 probe). It begins `after` seconds from now.
        With `burst` (the turn that waited for a line's turn, `after_turn`) the gap has two parts, as the real CLI's did
        (p05, p07): in the first TASK_TURN_DROP_S a SIGTERM exits 143 at once, with no `init`; from then on (`kill_at` of
        `taken` signals there: the model's name for the CLI taking the end off its queue, which no frame shows) a SIGTERM
        waits for the turn's `init` and `status` and exits after them. `then_after` holds the first part until that file
        exists (60 s at most): a test that needs a stop before the turn stretches the gap, and a gate drops any stop
        before its file. The gate ends when the turn's 10 ms poll sees the file, and only then is `burst` set, so a
        SIGTERM between the file's appearing and that poll still exits at once, with no `init`: a test that stops after
        opening the gate waits for the turn's `init` first. With a gate, `taken` comes when it opens."""
        gate = bg.get("then_after")
        first = min(after, TASK_TURN_DROP_S) if burst else after
        if gate is None:
            time.sleep(first)
        else:
            end = time.monotonic() + 60
            while not os.path.exists(gate) and time.monotonic() < end:
                time.sleep(0.01)
        if burst:
            self.burst = True
            self.killed_at("taken")
            if gate is None:
                time.sleep(after - first)
        self.turn(burst=burst)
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
        """A raw event, as the test wrote it. A `result` closes the turn as a result step does, and sends no lifecycle
        frame."""
        result = step["event"].get("type") == "result"
        if result:
            with self.cond:
                self.turn_open, self.cut = False, False
        self.emit({"uuid": str(uuid.uuid4()), "session_id": self.sid, **step["event"]})
        if result:
            self.after_turn()

    def do_stderr(self, step):
        text = step["stderr"]
        write_all(2, (text if text.endswith("\n") else text + "\n").encode())

    def do_sleep(self, step):
        """Time passing; in a turn, the model at work, which an interrupt ends (check_cut)."""
        self.wait(lambda: False, step["sleep"])

    def do_wait_file(self, step):
        """Waits (60 s at most) until the file exists: a test releases the process by writing it, with no timer. In a
        turn, the model at work, which an interrupt ends (check_cut)."""
        self.wait(lambda: os.path.exists(step["wait_file"]), 60, 0.01)

    def do_start_after(self, step):
        """Only as one of a run's lead steps (`LEAD_STEPS`, with a `kill_at` or a `linger` beside it): the CLI's start-up
        lasts until the file exists (60 s at most), so what is written meanwhile (messages, an interrupt) reaches it before
        its first init. The real one's first `queued` came 0.44 to 0.92 s after the spawn when the line was written at
        once (the 52 new sessions of p01 to p26 of the R57 probe)."""
        self.do_wait_file({"wait_file": step["start_after"]})

    def stopped_notice(self, step):
        """The first of a `--resume` run's lead steps `stopped_task` (`LEAD_STEPS`): the session's last process was
        SIGTERMed after a turn's result and before the turn a background task's end was to get (the task named here),
        and the resumed CLI begins as p05 of the R71 probe did (two runs): the task's `task_notification`, status
        `stopped`, before any line is read, so before the first line's `queued` (the notice 0.452 and 0.451 s after the
        spawn, the `queued` 0.476 and 0.483 s), as a new session's hooks come (`hooks`). The turn follows:
        `do_stopped_task`."""
        if not flag(self.argv, "--resume"):
            self.bad_script("stopped_task needs a --resume: a new session has no task")
        task = step["stopped_task"]
        self.system("task_notification", task_id=task, tool_use_id="toolu_" + task, status="stopped", output_file="",
                    summary="Background shell command didn't finish before the previous session ended")

    def do_stopped_task(self, step):
        """Once the first line is queued, or stdin has ended (60 s at most, as the other waits': a test that neither
        writes a line nor ends stdin gets a script error), a turn with no model call and no frame for the line, as the
        resumed CLI of p05 had: an init and an empty good result (`num_turns` 0, no `terminal_reason` key, no status, no
        text). The line's own turn follows, its `started` and init after that result."""
        with self.cond:
            came = self.cond.wait_for(lambda: self.messages or self.eof, 60)
        if not came:
            self.bad_script("stopped_task: no line was written within 60 s")
        self.init()
        self.last_error = False
        self.event("result", subtype="success", is_error=False, duration_ms=0, duration_api_ms=0, num_turns=0,
                   stop_reason=None, total_cost_usd=0, permission_denials=[], result="",
                   origin={"kind": "task-notification"})

    def run_the_queued(self):
        """Each message still waiting once the steps are done gets a turn of its own: after a plain interrupt, as the
        real CLI runs them (probed on 2.1.325; p02 and p14 of the R57 probe, on 2.1.330), and at stdin's end (p23, which
        had one line waiting; with several, one turn each is the fake's own order): a good result saying `ran: <its
        words>`."""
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
        """Waits (60 s at most) until stdin has ended: what follows happens with the input closed, with no timer. In a
        turn, an interrupt ends it (check_cut)."""
        self.wait(lambda: self.eof, 60)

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

    def do_linger(self, step):
        """From here the exit at stdin's end waits until the file exists (true: no file, so until a signal ends it; 60 s
        at most). The real CLI left 0.26 to 0.72 s after stdin's end (47 R57 probe runs, described at EOF_EXIT_S; 2 s in
        p28, whose cause is not known), where EOF_EXIT_S is 0.05 s: a test that needs a process still on its way out, a
        stopped turn's when the daemon stops or the next look starts, stretches that."""
        self.linger = step["linger"]

    def do_ignore_interrupt(self, step):
        """From here an interrupt is answered (a `cancel_queued` still drops what waits) and ends nothing: no tool, no
        prompt, no turn. No probe showed a CLI do this: it stands in for one whose turn is stuck, which is what the
        daemon's SIGTERM backstop is for."""
        with self.cond:
            self.ignore_interrupt = step["ignore_interrupt"]

    # --- the run

    def run(self):
        self.begin()
        self.check_startup()
        runs = self.read_json("script.json", [])
        if self.spawn >= len(runs):
            self.bad_script("no script for spawn %d (the script has %d)" % (self.spawn, len(runs)))
        steps = runs[self.spawn]
        lead = next((i for i, step in enumerate(steps) if not any(k in step for k in LEAD_STEPS)), len(steps))
        lead, steps = steps[:lead], steps[lead:]    # before the first line is taken
        if any("stopped_task" in step for step in steps):
            self.bad_script("stopped_task is a lead step: put it first in the run, before the steps of the first "
                            "line's turn")
        if not (steps and steps[0].get("wait_user")):
            steps = [{"wait_user": True}] + steps
        steps = lead + steps
        self.hooks()
        for step in lead:    # before any line is read, so before the first `queued`
            if "stopped_task" in step:
                self.stopped_notice(step)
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
                self.check_cut()    # an interrupt between two steps of a turn ends it before the next
                getattr(self, "do_" + name)(step)
            except Aborted:
                skipping = True
            except Exception as e:    # a step with a key it needs left out is a test author's mistake, like an unknown step
                write_all(2, traceback.format_exc().encode())
                self.bad_script("step %r failed: %r" % (step, e))
        self.finish()

    def finish(self):
        """After the last step: a plain interrupt's leftovers each get a turn, and then it waits for stdin's end. A turn
        the steps left open goes on meanwhile, as the model would: an interrupt ends it (check_cut), and stdin's end
        lets it finish with a result, as the real one's did (p22 of the R57 probe; b02 `close_queued` of the R31 build).
        Then a line still waiting starts at once, after that result, as a turn of its own, and the exit follows its
        result (p23 of the R57 probe, r21 of R31's: one line each; several get a turn each, in order, as the module's
        list of what no log showed says)."""
        while True:
            with self.cond:
                run = self.run_queued and not self.turn_open    # `sort` sets `cut` with it: a cut turn ends first
            if run:
                self.run_the_queued()
            with self.cond:
                self.cond.wait_for(lambda: self.eof or self.cut)
            try:
                self.check_cut()
            except Aborted:
                continue
            break
        if self.turn_open:
            self.result("success", "")
        self.run_the_queued()
        self.exit_on_eof()


if __name__ == "__main__":
    Fake(sys.argv[2], sys.argv[3:]).run()    # sys.argv[1] is --dir

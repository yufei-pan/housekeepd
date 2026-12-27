"""AgentRunner drives the real Claude Code CLI: one conversation per case, one process per conversation at a time
(docs/design.md, Running Claude Code).

A spawn writes `running` first, so anything that arrives while the process starts waits in its outbox. A reader thread
turns the stream into timeline lines and `live`. At a `result` with nothing left to do, a short grace starts; when it
runs out stdin closes and the state is `closing`. A message then is held in the store and starts `--resume` at exit, so
two processes never share a session.

Locks: the scout's start, the engine's, the CaseBook's, this runner's, the store's, in that order. This runner's lock is a
leaf: under it only memory and the store are touched, never the CaseBook, a pipe or Popen. Each process has its own write
lock, which is never taken while holding this runner's: they meet only when the process is gone, in `_finish`."""
from collections import deque
import datetime
import io
import itertools
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import signal
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
import uuid

from hkcore import agentrules, scrub, triage
from hkcore.blocks import _LINES, DESCRIPTION_LEAD, bidi_escaped, one_line, prose, strip_spans
from hkcore.cases import IDLE_STATES, REPLACED, look_on
from hkcore.notify import PRIORITY, clean_text, cut_words, shown_body
from hkcore.term import plain

# Every number here has its reason beside it (RULES.md rule 11). Measured figures are from the store of a real
# fleet, 2026-11-02 to 2026-11-07. A prompt never ends by time: it waits for an answer, its turn's end, or the
# next run of the scheduled job that started it (`maybe_scout`). An answer after an hour costs a cold re-read of the
# conversation, since Claude's prompt cache keeps a turn for an hour: that is a cost, never a reason to deny. No
# process ends by its age either: the longest real turn was 1.75 h and none hung, Claude Code bounds its own tool
# calls, a person can Stop any turn, and the one turn nobody watches, the scout's, ends when the next day's starts.
CLOSE_GRACE_S = 1.0    # after a result: a message crossing it, or the CLI's next turn, keeps the process. 1 s: where a
# task's end was waiting at the end of a turn, the CLI's own next turn began within 0.13 s, all 18 times (238
# conversations, 2026-11-05 to 12-25); the next nearest came 1.2 s later, from a task still running, which keeps stdin
# open by itself. A miss costs one --resume
STOP_WAIT_S = 1.0    # a process that didn't end by itself: the unit's SIGTERM can reach it before the daemon's stop event
# (systemd signals the whole cgroup at once, so the race is milliseconds; the measured stops took 0 to 3 s in all)
NIGHT_FROM = datetime.time(1, 0)    # from here to `digest_at` a prompt of a turn nobody asked for goes into the digest,
# with no push of its own: it would wake someone for a turn that waits for its answer anyway. The hour is a call: late
# enough for a person still up, and in time for the looks that start in the night
PROMPT_PUSH_S = 20    # a prompt still open after this long pushes, so someone at the page isn't pinged: half of the
# measured prompts were answered within 9.2 s and 36% were still open at 20 s (2026-11-07)
TYPED_PUSH_S = 120    # a person's turn this long after their first word or tap pushes its result when it ends: 79% of
# measured turns ended inside it, so a person still at the page sees the result there (2026-11-07). An Accept's end pushes
# however soon (`Engine.accept_case`)
STOP_TERM_S = 10    # a stopped process with no exit after this long gets SIGTERM. 0 of 343 process starts (2026-11-05 to
# 12-25) needed it after a good turn, which would have left a line on the case (`tick`); a user Stop that needs it leaves
# none. 10 s is far past an interrupt's answer, so one still there ignored it
STOP_KILL_S = 5    # and SIGKILL this long after that: the measured service stops each took 0 to 3 s after SIGTERM
CANCEL_WAIT_S = 1.0    # for a cancelling interrupt's answer, which lists the words the Stop's line names: Claude Code
# 2.1.325 answered every interrupt after its init within 9 ms (6 probes, 2026-11-14: five during a running Bash tool,
# 3 to 9 ms, and one during model output, 2 ms); a Stop tap waits this long at most, and past it the line says the
# cancel wasn't confirmed
CANCELS = "interrupt_cancel_queued_v1"    # in `system/init`'s capabilities: an interrupt can cancel the messages that
# wait, and its answer lists the uuids of those it cancelled (probed on 2.1.325, 2026-11-14; in the Agent SDK's public
# docs, "Requires Claude Code v2.1.219 or later", read 2026-12-26)
LIMIT_RETRY_S = 3600    # a `limited` case tries again this often when its reset is unknown or further off, or at its
# reset if that comes first; also how long pick-ups wait after a failed turn nobody asked for. One failed try an hour costs
# a spawn, and with the maintainer's plan a limit is rare (the maintainer's pick, 2026-11-07). Not measured: one limit
# event from 2026-11-02 to 11-14; look again at the next out-of-limit episode
STDERR_KEEP = 4096    # bytes of a process's stderr kept for its failure line: the line is display, its last few lines
WHY_MAX = 200    # characters of `agent_why`
SHOWN_MAX = 400    # characters of a prompt's `shown` in the status and in a detail polled with `after`
PUSH_COMMAND_MAX = 240    # a command longer than this, or with a run of three spaces, goes on a push as a link
PUSH_INPUT_KEYS = frozenset("command description timeout run_in_background".split())    # all a Bash Allow may carry
LABEL_MAX = 200    # characters of a tool's argument on its line, Bash's command apart
PUSH_DESCRIPTION_MAX = 200    # characters of a prompt's description on its push
PROMPT_WHY_MAX = 500    # characters of a prompt's `why`, cut at a word: the 33 different reasons the auto mode
# classifier gave in the maintainer's transcripts (to 2026-12-12) ran 18 to 91 characters, and the longest of Claude
# Code's own fixed reason sentences seen in its 2.1.346 binary (a sample, not all) run to about 200, so this keeps them
# whole beside a path and our labels, and is still a short paragraph on a phone
PUSH_WHY_MAX = 300    # characters of the reason line on a prompt's push, its lead-in too: a fixed reason sentence of Claude
# Code's, about 200 (PROMPT_WHY_MAX's comment), with the 23-character lead-in and the source and the code beside it (about
# 20 and 40 more) fits whole, so a cut takes the path, which comes last: the prompt's own input, which the case page and
# `hk ask --case N` show whole (Needs you and `hk status` cut it), holds it, and on a push only a Bash command with
# buttons carries that input (a push that is a link has none, so there a long reason can push the path out); and a
# push stays a few lines
KEY_NAME_MAX = 40    # characters of a request key's name in its journal line: the longest name in Claude Code's 2.1.346
# text is `decision_reason_hook_plugin_id`, 30
KEYS_MAX = 40    # key names in one journal line: about 25 request names are known in that text, so this keeps
# every one, with room for what a later version adds
STDERR_WAIT_S = 1.0    # for the last of stderr once the process is gone
KILL_WAIT_S = 1.0
LIMIT_KEY = "agent_limit"    # meta: the last rate_limit_event, as JSON, so the hold survives a restart
FAILING_KEY = "agent_failing"    # meta: when a turn nobody asked for last failed, until one ends well: pick-ups wait
# LIMIT_RETRY_S from then, and then go one at a time
LIMIT_PUSHED_KEY = "agent_limit_pushed"    # meta: {case id: the reset value its turn's push named}
EPOCH_MAX = 1e11    # seconds; a `resetsAt` past this isn't a time we can read
HOLDING_STATES = ("queued", "limited")    # no process, but one is due: untyped words wait
OVER = {"agent_push_result": 0, "agent_asked_at": None}    # what a turn's end and a Stop clear: nobody waits for it now
LIVE_STATES = ("running", "waiting")    # a process at work: the row's `agent_held` is only its copy (`_hold_words`)
LABEL_FIELDS = ("file_path", "path", "pattern", "query", "url", "description", "prompt")
NO_OUTPUT = "(no output: the turn ended)"
WORKING = "Claude is working\u2026"    # what every client says while a turn runs and nothing else shows it
PROMPT_GONE = "this prompt was already answered or is no longer waiting"
TAKEN_OVER = "a newer run of this scheduled look took over"    # a prompt's denial and the Stop's line, on `_take_over`
DENIED = "The user denied this."
PROMPT_KINDS = {"AskUserQuestion": "question", "ExitPlanMode": "plan"}    # any other tool is kind `tool`
# How a tool_result reads when Claude Code refused the call itself, with no `permission_denied` event: a deny rule's
# refusal (`<tool_use_error>` and its permission words: a Read a rule stopped is one) or a PreToolUse hook's
# (HOOK_REFUSAL). Only the result's permission_denials says the call was refused, so such a line is kept back until
# then, and the entry's block line is its one line. These words (`_refusal_of`) decide that a result is kept back, so
# that its entry is a block even once stdin has closed (`_denials`), and which words the block line uses, and nothing
# else; a kept-back result that no entry names gets its tool's line at the turn's end (`_tools_end`). Any other failure
# shows at once, so it can't appear after what followed it.
TOOL_ERROR = "<tool_use_error>"
DENIED_WORDS = ("denied by your permission settings", "covered by a Read deny rule")
# Claude Code's own rule for a PreToolUse hook's refusal (2.1.354: `^PreToolUse:\S+ hook error: `), with the part it
# strips before it shows the hook's words, the hook's command in brackets and `: `
# (`\[(?:[^[\]]|\[[^[\]]*\])*\]: \s*(?=\S)(?![\s\S]*\]: )`). Matched at the start, never searched for inside.
HOOK_REFUSAL = re.compile(r"PreToolUse:\S+ hook error: (?:\[(?:[^\[\]]|\[[^\[\]]*\])*\]: \s*(?=\S)(?![\s\S]*\]: ))?")
# What a failed --resume prints (stderr, and a result's errors). It counts only before any init of a --resume, where
# nothing but the CLI itself can have written it.
NO_SESSION = "No conversation found with session ID"
SCOUT_DAY_KEY = "scout_day"    # meta: the local day the schedule last looked, written first so a restart can't look twice
SCOUT_BASH_TIMEOUT_MS = "600000"    # for a prompt that forgets its `timeout`: Bash backgrounds a call at 120 s by default
# 10 minutes is Claude Code's own ceiling for a Bash call's timeout, and covers the longest `hk read cve` (281 s, once)


class AgentOff(RuntimeError):
    """Claude Code can't be run; the text says why (AgentRunner.off_reason)."""


class ScoutBusy(Exception):
    """A scout is on already: one runs at a time. The text names its case."""


# A prompt the door changes: what a person reads isn't what would run (docs/lessons.md, 2026-11-05). Its view says so,
# and AgentRunner.answer refuses its Allow from every client.
ALLOW_WHY = ("This command or plan holds what reads as a secret, which housekeepd shows to no one, so it can't be "
             "allowed. Deny it and ask Claude to read the secret from its file instead, so what it runs shows whole.")


# Why Claude Code asked: the request's own reason fields as one line (`prompt_why`), and what every client shows of it
# (`why_line`). Claude Code's words only ever show: nothing reads them for meaning but the check on a push's body, which
# decides its Allow and Deny buttons (`prompt_push`) and so reads this line as text, not as a reason.
WHY_LEAD = "Why Claude Code asked: "
NO_REASON = "Claude Code gave no reason"
# What a block's line (`_blocked`) says before Claude Code's reason for it: its event's or its entry's own fields read
# as a prompt's are, a hook's words in the refused call's result among them (`_denials`)
BLOCK_WHY_LEAD = " \u2014 Claude Code's reason: "


# A block line's words for each `decision_reason_type` we map on a refusal: `rule` and `subcommandResults` are a deny
# rule's (both in the 2026-11-04 probe, and `subcommandResults` on every deny rule's event in a week of real turns,
# December 2026), `mode` is `dontAsk`'s refusal of what would have asked. Claude Code's other types (2.1.354 lists
# `workingDir`, `safetyCheck`, `sandboxOverride`, `asyncAgent`, `permissionPromptTool` and `other`) are ours unmapped:
# they decide nothing (the result's words may, else REFUSED) and show as the reason's `source:`
BLOCKED_BY = {"classifier": "blocked by the classifier", "hook": "stopped by a hook",
              "mode": "blocked by the permission mode", "rule": "blocked by a rule", "subcommandResults": "blocked by a rule"}
REFUSED = "refused by Claude Code"    # a refusal whose kind neither Claude Code's type nor its result's words say


def _refusal_of(output):
    """The kind of refusal a refused call's result says by Claude Code's own words, as a `decision_reason_type`: `hook`
    for a PreToolUse hook's lead (HOOK_REFUSAL), `rule` for a deny rule's `<tool_use_error>`; "" for any other text."""
    if HOOK_REFUSAL.match(output):
        return "hook"
    if output.startswith(TOOL_ERROR) and any(w in output for w in DENIED_WORDS):
        return "rule"
    return ""


def _blocked_by(fields, kept=""):
    """Who stopped a call, in a block line's words: the event's or the entry's own `decision_reason_type` when it is one
    in BLOCKED_BY, else what the call's kept-back result `kept` says (`_refusal_of`; an event has none, since it comes
    before its call's result), else REFUSED, which claims no kind."""
    return BLOCKED_BY.get(fields.get("decision_reason_type")) or BLOCKED_BY.get(_refusal_of(kept), REFUSED)


def _hook_words(output):
    """What the PreToolUse hook that refused a call says, as Claude Code shows it: the result after HOOK_REFUSAL's match
    (its lead, and the hook's command where Claude Code strips it); "" for a result with no such lead."""
    lead = HOOK_REFUSAL.match(output)
    return output[lead.end():] if lead else ""


def prompt_why(request):
    """Why Claude Code asked, as it says in a `can_use_tool` request, in one line, "" when it gives no reason: the
    reason as Claude Code forwards it (`decision_reason`: its own sentence, or a PreToolUse hook's words when the hook
    asked), then which of its checks asked (`decision_reason_type`: `classifier`, `rule`, `mode`, ...) and its code
    (`decision_reason_code`: a code from Claude Code's own set, such as `classifier_transcript_too_long`; new values are
    additive), what the hook that asked says when a PreToolUse hook asked with a rule or a check (`hook_asked`), and last
    the path that set it off (`blocked_path`; the prompt's own input holds it too, so a cut takes it first). Each only
    when it is a text with something in it. The path is outside text and is written as a JSON string (`json.dumps`:
    quotes and backslashes escaped, a control character as `\\u001b`), so one that holds "; source: classifier" can't
    read as a clause of ours. Raw otherwise, not redacted: `_why` (which `_open_prompt` and the block lines call)
    redacts it and makes it one line (a control character in any other field becomes a space), escapes its bidi
    characters and cuts it. A terminal code in it, as Claude Code or a hook wrote it, is not taken out: it shows as the
    text it leaves after the line is made one (a raw ESC is a space, so `[1m` shows), the same in every client. `title` is left out: it is the prompt's own
    sentence ("Claude wants to read foo.txt"), which says what is asked and not why, and the command shows that
    already."""
    parts = []
    for field, form in (("decision_reason", "%s"), ("decision_reason_type", "source: %s"),
                        ("decision_reason_code", "code: %s"), ("hook_asked", "a hook asked: %s"),
                        ("blocked_path", "the path that triggered it: %s")):
        value = request.get(field)
        if isinstance(value, str) and value.strip():
            parts.append(form % (json.dumps(value, ensure_ascii=False) if field == "blocked_path" else value))
    return "; ".join(parts)


_NOT_NAME = re.compile("[^A-Za-z0-9_]")


def _json_type(value):
    """The JSON type of a parsed value, in the short words of a key line (bool before num: `True` is an int)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "num"
    if isinstance(value, str):
        return "str"
    return "list" if isinstance(value, list) else "obj"


def key_names(value):
    """The top-level keys of a `can_use_tool` request or a `permission_denials` entry as one text for the journal, each
    as `name:type` (`str`, `num`, `bool`, `null`, `list` or `obj`; never a value): the request's fields are known only
    from Claude Code's SDK docs and its binary's text, and this is how a real request shows which names it carries and
    of what type (a field that arrives as a flag where a sentence was read would otherwise look like no reason). A name
    is text from outside: sorted, cut at KEY_NAME_MAX characters, any character outside [A-Za-z0-9_] shown as `?`, and
    at most KEYS_MAX of them with the rest counted, so what the line can hold of a key is at most KEYS_MAX names of
    KEY_NAME_MAX word characters and a type each: no value, no control character, no line break."""
    keys = sorted({(_NOT_NAME.sub("?", str(name)[:KEY_NAME_MAX]), _json_type(item))
                   for name, item in value.items()})
    text = ", ".join("%s:%s" % key for key in keys[:KEYS_MAX])
    if len(keys) > KEYS_MAX:
        text += ", and %d more" % (len(keys) - KEYS_MAX)
    return text or "none"


# A code span as web/md.js reads one: a run of backticks up to the next run as long.
_CODE_SPAN = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)")


def _plain_line(line):
    """`line` of Claude's words as plain text: no colour spans and no marks of bold or code. What stands between
    backticks stays as written, its `_` and `*` too (a file's name, a command), so it is held aside, under U+FDD0 (a
    noncharacter, no text's own), while the marks around it go."""
    held = []

    def hold(m):
        held.append(m.group(2))
        return "\ufdd0"

    words = plain(strip_spans(_CODE_SPAN.sub(hold, line.replace("\ufdd0", "")))).replace("`", "").split("\ufdd0")
    return "".join(w + code for w, code in zip(words, held + [""]))


def why_line(kind, why):
    """The line every client shows under a prompt for its row's `why`, built here and nowhere else. A command or a
    tool's call with none says so, so the absence shows; a question or a plan, which asks the person by its nature,
    shows one only when Claude Code gave a reason."""
    if why:
        return WHY_LEAD + why
    return NO_REASON if kind == "tool" else ""


class AllowRefused(ValueError):
    """An Allow on a prompt whose command the door changes (ALLOW_WHY)."""


class PromptGone(Exception):
    """The prompt isn't waiting any more: answered, withdrawn, or its process is gone (the 410)."""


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


def _ran_a_turn(result):
    """False for a result that says it ran no model turn (`num_turns` 0): every one in the probes' logs was the empty
    turn a `--resume` begins with, or a failed `--resume`'s error (`_on_result`). One without the key counts as a
    turn."""
    return result.get("num_turns") != 0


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


def _say_of(kind, tool, here):
    """The lead-in every client shows above a prompt, built here and nowhere else. A command, an Edit and a Write all
    happen on `here`, the host the daemon is on, whatever host the case is about."""
    if kind == "question":
        return "Claude asks"
    if kind == "plan":
        return "Claude proposes a plan"
    return "Claude wants to run on %s" % here if tool == "Bash" else "Claude wants to use %s on %s" % (tool, here)


def _raw_of(kind, tool, tool_input):
    """What the user reads for this input, before any redaction: the command, the plan, or the input as JSON. A Bash
    input with a key beyond PUSH_INPUT_KEYS (`dangerouslyDisableSandbox`) is read as JSON whole, since Allow answers
    with all of it. Another tool's input is one `key: value` line each, and a value of several lines on its own lines
    under its key, indented: an Edit's old and new text, a Write's content, with real line breaks."""
    fields = tool_input if isinstance(tool_input, dict) else {}
    if tool == "Bash":
        field = fields.get("command") if PUSH_INPUT_KEYS.issuperset(fields) else None
    else:
        field = fields.get("plan") if kind == "plan" else None
    if isinstance(field, str):
        return field
    if kind == "tool" and tool != "Bash" and fields:
        return "\n".join(_key_lines(key, value) for key, value in fields.items())
    return json.dumps(tool_input, ensure_ascii=False)


def _key_lines(key, value):
    if not isinstance(value, str):
        return "%s: %s" % (key, json.dumps(value, ensure_ascii=False))
    if "\n" not in value:
        return "%s: %s" % (key, value)
    return "%s:\n%s" % (key, "\n".join("    " + line if line else line for line in value.split("\n")))


# anything but printable ASCII, and the spaces that end a line: a run of them is looked at from its first, once
_NOT_PLAIN = re.compile(r"[^\n -~]|(?<! ) +(?=\n|\Z)")
ESCAPED_MARK = ("Not printable ASCII (a tab, a bidi mark, a look-alike letter) or a space at a line's end is shown as an "
                "escape such as \\u202e or \\x20.")


def visible(text):
    """`text` as every client draws what would run: printable ASCII and newline as they are, anything else (a tab too)
    as a Python escape (`\\t`, `\\x1b`, `\\u202e`), and so is a space that ends a line, `\\x20`: after a backslash it
    makes `echo \\ ` and the next line two commands that read as one. Built here once; the page and hk show it as sent."""
    return _NOT_PLAIN.sub(lambda m: "\\x20" * len(m.group()) if m.group()[0] == " "
                          else m.group().encode("unicode_escape").decode(), text)


def _questions_of(tool_input):
    """The questions of an AskUserQuestion input, keeping only what has the promised shape."""
    questions = tool_input.get("questions") if isinstance(tool_input, dict) else None
    return [q for q in questions if isinstance(q, dict) and isinstance(q.get("question"), str)] \
        if isinstance(questions, list) else []


def _labels_of(question):
    options = question.get("options")
    return [o["label"] for o in options if isinstance(o, dict) and isinstance(o.get("label"), str)] \
        if isinstance(options, list) else []


def _questions_view(stored):
    """A question prompt's stored `questions` (`_shown_questions`' JSON; NULL for another kind) as every view sends
    them. A question's `question` and an option's `label` stay as stored, the words an answer names and `_chosen`
    matches; beside each, `shown` is the form clients draw, with blocks.BIDI's characters written out as escapes
    (`bidi_escaped`): one text can't be both, as an escaped label sent back would name no option. A `header` and an
    option's `description`, which no answer names, come in that form alone."""
    return [{**q, "shown": bidi_escaped(q["question"]), "header": bidi_escaped(q["header"]),
             "options": [{**o, "shown": bidi_escaped(o["label"]), "description": bidi_escaped(o["description"])}
                         for o in q["options"]]}
            for q in json.loads(stored)] if stored else []


# What Claude Code acts on in a message's text: a leading `/` (a command) and an `@` that begins a word (a file it attaches).
# The one in an address (`root@hub`) begins none, and one before a space or at the end (`40 @ 3am`) names nothing.
_ACTED_ON = re.compile(r"\A\s*/|(?<![\w.+-])@(?=\S)")


def _user_line(text, session, stamp, *, person):
    """One message for the CLI; `stamp` is its uuid (`_stamp`), by which an interrupt's answer names it. Each says what it
    is, in the fields the Agent SDK reference has for it (SDKUserMessage, read 2026-12-24): whose it is, `person`, what they
    typed or tapped (`origin`), or housekeepd's own text and what it quotes (`isSynthetic`); and `client_composed`, which
    delivers the text as written, with nothing in it acted on (_ACTED_ON). That one is on every line of housekeepd's, but on
    a person's only where their words (a pasted log line, say) hold something that would be: Claude Code's own description
    of the field calls such a message content the user did not type (read in 2.1.358), which `origin` human denies."""
    return {"type": "user", "message": {"role": "user", "content": text}, "parent_tool_use_id": None,
            "session_id": session, "uuid": stamp,
            **({"client_composed": True} if not person or _ACTED_ON.search(text) else {}),
            **({"origin": {"kind": "human"}} if person else {"isSynthetic": True})}


def _stamp(proc, entry):
    """A new uuid for one user line, kept with the `unseen` entry the line carries."""
    stamp = str(uuid.uuid4())
    proc.stamps[stamp] = entry
    return stamp


def _held_of(case):
    return json.loads(case["agent_held"]) if case["agent_held"] else None


def _own_row(case):
    """The row as the end of its process reads it: a `running` or `waiting` row's `agent_held` is only that process's
    copy of what it was told (`_hold_words`), which its memory holds too, so it reads as nothing held."""
    return {**case, "agent_held": None} if case["agent_state"] in LIVE_STATES and case["agent_held"] else case


def _joined(*words):
    """Messages, each after a blank line; an empty one adds no gap."""
    return "\n\n".join(w for w in words if w)


def _with_held(held, text, typed, at):
    """`agent_held` after one more message: appended after a blank line, typed if any was, `at` the first's."""
    if not held:
        return {"text": text, "typed": bool(typed), "at": at}
    return {"text": _joined(held["text"], text), "typed": bool(held["typed"] or typed), "at": held["at"]}


def _words_for(case, text, typed):
    """(words, typed) for a spawn: what the case holds, then `text`."""
    held = _held_of(case)
    if not held:
        return text, bool(typed)
    return _joined(held["text"], text), bool(held["typed"] or typed)


def _held_text(told, at):
    """`agent_held` for words a process's end leaves (`_left`)."""
    return json.dumps({"text": _joined(*(w for w, _ in told)), "typed": any(t for _, t in told), "at": at})


def _typed_to(proc, typed):
    """What a word told to this process keeps of `typed`: a word to a scout's look is the look's, so whatever carries the
    look on is the look again; any other keeps its mark. The rule itself; each caller knows the word was told to it."""
    return bool(typed) and not proc.scout


def _left(proc, given, held, *, goes_on=False, outbox=None):
    """[(text, typed)] a process's end leaves, in the order told: `given`, written with nothing to prove it was taken; what
    never reached it; then what the row held, which came last. A user's Stop dropped all but the row's. `goes_on`: the next
    turn carries this one on, so the outbox counts as told to it. `outbox`: a copy of it taken before `given`, where a
    flush may move a word from one to the other meanwhile: such a word counts twice, never not at all."""
    outbox = [(w, _typed_to(proc, t) if goes_on else t) for w, t in (proc.outbox if outbox is None else outbox)]
    mine = () if proc.dropped else (*((w, t) for w, t in given if w), *outbox)
    return [*mine, *([(held["text"], held["typed"])] if held else ())]


def _unproved(given):
    """`given` after an end that proves nothing of it: one message that says so, never typed, so a look or a tell that
    carries it stays what it is, and a person's next word marks the turn typed as it does anyway."""
    words = _joined(*(w for w, _ in given))
    return [(agentrules.unproved_message(words), False)] if words else []


def _no_carry_on(given):
    """`given` without `_carry_on_due`'s note: a retry's failed end keeps what was told meanwhile, never the note. A stop's
    end does keep it: its next start is the retry."""
    note = agentrules.limit_message()
    return [(w[len(note):].lstrip("\n") if w.startswith(note) else w, t) for w, t in given]


def _started(proc, given):
    """(started, never): `given`, entries of `unseen`, split by whether the CLI said it started each one's line, each part
    in order. By identity, on the entries themselves (`_no_carry_on` rebuilds them, and an equal word may be one it never
    started). A process that never said it started a line: anything written may have been taken, so all is `started`."""
    given = tuple(given)
    if not proc.began:
        return given, ()
    return tuple(e for e in given if id(e) in proc.began), tuple(e for e in given if id(e) not in proc.began)


def _take_started(proc):
    """What the CLI started leaves `unseen`; True when any did. In place, as `_flush` appends to it under no lock of the
    reader's: an append lands after the snapshot's entries, so their places hold."""
    gone = 0
    for place, entry in enumerate(tuple(proc.unseen)):
        if id(entry) in proc.began:
            del proc.unseen[place - gone]
            gone += 1
    return gone > 0


def _asked_line(kind, raw, tool_input):
    """What a question or a plan asks, for its push: the first question's text, or the plan's first line (a heading's
    marks off), "" when there is none. A plan's lines end where the page's renderer ends them (`\\n`, `\\r\\n`, `\\r`:
    blocks._LINES), so a line or paragraph separator stays in the line, and shows as its escape there as on the page."""
    if kind == "question":
        questions = _questions_of(tool_input)
        return questions[0]["question"] if questions else ""
    if kind == "plan":
        lines = [line.lstrip("#*>- \t") for line in _LINES.split(str(raw))]
        return next((line for line in lines if line.strip()), "")
    return ""


def prompt_push(prompt, raw, requires_user, tool_input, config):
    """{"title", "body", "buttons"} of a prompt's push; `prompt` is its row with the case's `host`. Allow and Deny go
    only on a Bash prompt that a collapsed notification shows whole: the command is at most PUSH_COMMAND_MAX characters
    with no run of three spaces (a tail pushed out of sight), the input holds nothing but PUSH_INPUT_KEYS (Allow
    answers with all of it), the command is ASCII and printable (a look-alike letter, a blank character or a bidi mark
    would have the eye read what doesn't run; a non-ASCII filename costs the buttons), and the body is what the
    notifier will show, checked as it will transform it, so a private key with its head in the command and its body in
    the description counts. Anything else is a link, and the command isn't on it. Never the command in a title: a title
    is cut and made one line. A question or a plan has no buttons, and its body is the first question or the plan's
    first line, not the tool's name; its characters of blocks.BIDI are written out as escapes after the redaction and
    before the cut, as every client shows a question's and a plan's words (the description and the tool's name are
    stored so). The length comes first: `raw` can be megabytes, and the patterns would read it all.
    Claude's description, when there is one, comes behind DESCRIPTION_LEAD, as every client shows it, so it can't
    pass for the line that follows; the lead stands outside the cut to PUSH_DESCRIPTION_MAX characters.
    Last on every push comes why Claude Code asked (`why_line`), redacted with today's secrets before its cut to
    PUSH_WHY_MAX, as every client shows it."""
    description = cut_words(prompt["description"] or "", PUSH_DESCRIPTION_MAX)
    description = DESCRIPTION_LEAD + description if description else ""
    here = prompt.get("here") or prompt["host"]
    why = cut_words(scrub.redact(why_line(prompt["kind"], prompt["why"]), config.secrets()), PUSH_WHY_MAX)
    body = "\n\n".join([raw] + [part for part in (description, why) if part])
    if (config.page_url and prompt["kind"] == "tool" and prompt["tool"] == "Bash" and not requires_user
            and len(raw) <= PUSH_COMMAND_MAX and "   " not in raw and raw.isascii() and raw.isprintable()
            and isinstance(tool_input, dict) and isinstance(tool_input.get("command"), str)
            and PUSH_INPUT_KEYS.issuperset(tool_input)
            and shown_body(body, config.secrets()) == body):
        return {"title": "%s: %s" % (prompt["host"], _say_of("tool", "Bash", here)), "body": body, "buttons": True}
    # redacted before the cut: half a secret is one the notifier's redaction can't match. Only the first 4 KB can show,
    # cut by scrub.cut, so no half of a token is left at the cut.
    secrets = config.secrets()
    asked = cut_words(bidi_escaped(scrub.redact(scrub.cut(_asked_line(prompt.get("kind"), raw, tool_input), 4096,
                                                          secrets), secrets)), PUSH_DESCRIPTION_MAX)
    said = cut_words(scrub.redact(scrub.cut(prompt["description"] or "", 4096, secrets), secrets), PUSH_DESCRIPTION_MAX)
    said = DESCRIPTION_LEAD + said if said else ""
    return {"title": "%s: Claude is waiting" % prompt["host"],
            "body": "\n\n".join(part for part in (asked or said or prompt["tool"], why) if part), "buttons": False}


class _Process:
    """One spawn of the CLI. `outbox` holds (text, typed) until written, which is not before its first `init`; `sent` is
    every message it was given, so a --resume that turns out to have no session can pass them on; `unseen` is the words
    (text, typed) written to it that the CLI may not have taken in, which a stop that kills it may have cost them: they
    are held again. Once the CLI has said it started one of its lines (a `command_lifecycle` frame, state `started`:
    `began`), only what it started leaves, at the next `init` (a line that begins a turn) or `result` (a line folded
    into the turn under way), and an `init` it started nothing for (a background task's own turn) takes none. Until
    then, as from a CLI that never says so: the oldest leaves at each `init`, all of them at a `result`. But an `init`
    takes none once the CLI has said `queued` for one of our lines (`tells_starts`: it says `started` before the `init`
    of the turn a line of ours begins), and a `result` that ran no model turn (`_ran_a_turn`) takes none: neither
    began a line of ours, as a `--resume`'s empty lead turn didn't. The first message has its place too, even with no
    words (empty text), so its `init` takes that and not the next word; an empty one is never held.
    `stamps` names the entry each written line carried by the line's uuid, so a Stop can name what the CLI says it
    cancelled, and a lifecycle frame the entry it names. `over` is the reader's last word on the turn, which only its end
    acts on (`_finish`, at a daemon's stop): set at each `result` the reader handles (one read while the daemon stops
    doesn't count, nor one that ran no model turn: `_on_result`), true only for a good one that left no background task
    running and saw none end since the turn's `init` (`task_ended`: Claude Code may still start a turn of its own for
    that end), and cleared at every `init`, as `task_ended` is. Where the runner says a last turn "had ended well", it
    means `over`. Only the reader thread touches them."""

    def __init__(self, case_id, session, resumed, words, typed):
        self.case_id, self.session, self.resumed = case_id, session, resumed
        self.no_words = not typed    # what started it, which never changes: a slot is taken for its whole life
        self.scout = False    # a scout's own turn: its tools, rules, prompt and first message. Set by `_claim`
        self.started = None    # when it was claimed: set by `_claim`
        self.sent = [words]
        self.unseen = deque([(words, typed)])
        self.outbox = deque()
        self.write_lock = threading.RLock()
        self.popen = self.stdin = None
        self.reader = self.stderr_reader = None
        self.stderr = b""
        self.close_at = None    # when stdin closes, if nothing new happens first
        self.closed_at = None    # when `tick` closed it after a turn: the CLI has STOP_TERM_S to exit, then it is ended
        self.saw_init = False
        self.result = None    # the last result, until a new turn starts
        # the reader's word: a good result left no task running, none ended in its turn, and no turn began since
        self.over = False
        self.task_ended = False    # a background task ended since the last `init`
        self.tasks = []    # background tasks, from the last background_tasks_changed
        self.tools = {}    # tool_use id -> {"text", "started"[, "output" kept back]}: no line yet, in order
        self.live_text = ""
        self.subagents = {}    # task id -> its description, a Bash call's task too
        self.prompted = set()    # tool_use ids that had a prompt: a denial of one is ours, not a block
        self.blocked = set()    # tool_use ids with a block's line
        self.stop_at = None    # when this process began to be stopped
        self.termed = False
        self.limit = None    # its last rate_limit_event, as `_limit_of` reads it
        self.dropped = False    # a user's Stop: what it was given and what waits in its outbox are gone for good
        self.stamps = {}    # uuid -> the `unseen` entry its user line carried
        self.began = set()    # id() of each entry whose line the CLI said it started; `stamps` keeps them alive
        # the CLI said `queued` for one of our lines, so it says `started` before the `init` of the turn a line of ours
        # begins: until its first `started`, an `init` began none of ours. R31's probe: `queued`, then `started`, both
        # before the line's `init` (33 of 33 runs); R73's: a `--resume`'s empty lead turn, its `init` and result between
        # the note's `queued` and its `started` (25 of 25)
        self.tells_starts = False
        self.cancels = False    # its init said an interrupt can cancel what waits (CANCELS)
        self.interrupt_id = None    # the Stop's interrupt, whose answer lists what it cancelled
        self.answered = threading.Event()    # set when that answer has come
        self.cancelled = None    # the uuids the answer listed as cancelled; None when it listed none
        self.kept = False    # its row holds its copy of what it was told (`_hold_words`), to change as the CLI takes it
        self.typed = bool(typed)    # a typed word started it


class AgentRunner:
    CLOSE_GRACE_S = CLOSE_GRACE_S
    STOP_WAIT_S = STOP_WAIT_S
    STDERR_KEEP = STDERR_KEEP
    PROMPT_PUSH_S = PROMPT_PUSH_S
    TYPED_PUSH_S = TYPED_PUSH_S
    STOP_TERM_S = STOP_TERM_S
    STOP_KILL_S = STOP_KILL_S
    CANCEL_WAIT_S = CANCEL_WAIT_S
    LIMIT_RETRY_S = LIMIT_RETRY_S

    def __init__(self, store, config, hosts, cases, notifier=None, *, clock=time.time):
        self.store, self.config, self.hosts, self.cases = store, config, list(hosts), cases
        self._here = next((h.name for h in self.hosts if h.local), None) or "housekeepd"    # where a command runs
        self.notifier, self.clock = notifier, clock
        self.at_work = lambda session: ()    # the ids of the subagents a turn's session has at work: the engine sets it
        self._lock = threading.RLock()
        self._procs = {}    # case id -> its _Process, from the moment a spawn claims the case; in claim order
        self._differs_memo = {}    # prompt id -> (known set, text, does the door change it): see _differs
        self._asked = {}    # prompt id -> what only memory holds of an open prompt: the raw input above all
        self._interrupts = itertools.count(1)
        self._stop = None    # the daemon's stop event, from start()
        self._closed = threading.Event()
        self._scout_start = threading.Lock()    # the check that none is on, through its claim: one runs at a time

    @staticmethod
    def _journal(text):
        """The one writer of the journal (stderr). A write that fails (a full or closed stderr: OSError, ValueError) is
        dropped: no line is worth an answer, and the callers write one on the way to recording or denying a request
        (`_on_control`), to closing a turn (`_on_result`, `_denials`) and to reading the next line, none of which it may
        stop."""
        try:
            sys.stderr.write(text)
        except (OSError, ValueError):
            pass

    @staticmethod
    def _log(what, exc):
        AgentRunner._journal("housekeepd: %s: %s\n%s" % (what, exc, "".join(traceback.format_exception(exc))))

    @staticmethod
    def _note(text):
        """A line for the journal that is no failure, in `_log`'s form."""
        AgentRunner._journal("housekeepd: %s\n" % text)

    # -- on or off -----------------------------------------------------------------------------------

    def _rules(self, kind=""):
        """(settings JSON, system prompt) for a spawn of this kind, read fresh. RulesError when a file they need can't be
        used."""
        settings = agentrules.settings_for(self.config, self.hosts, kind)
        return json.dumps(settings), agentrules.system_prompt(self.config, self.hosts, kind)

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

    def scout_off_reason(self):
        """"" when the scout can look, else why not: `off_reason`, then a file only the scout reads. That one stops the scout
        alone, never a turn that doesn't read it."""
        reason = self.off_reason()
        if reason:
            return reason
        try:
            self._rules("scout")
        except agentrules.RulesError as e:
            return "the scout can't look, see [scout] notes: %s" % e
        return ""

    def _require_on(self):
        reason = self.off_reason()
        if reason:
            raise AgentOff(reason)

    # -- the daemon's calls -----------------------------------------------------------------------------

    def start(self, stop):
        """Called once the web sockets listen, since Claude's `hk` needs them, and before anything is served, so this
        runs alone. Picks up what the last stop left: no prompt from then can be answered; each turn it cut off continues
        once. A `queued` or `limited` case needs nothing here: `tick` starts them as it always does. A failure costs that
        case its continuation, never the daemon its start."""
        self._stop = stop
        now = self.clock()
        try:
            self._void_old_prompts(now)
            why = self.off_reason()
            for case in self.store.agent_cases(("running", "waiting", "closing", *(("queued",) if why else ()))):
                try:
                    self._after_restart(case, why, now)
                except Exception as e:
                    self._log("continuing case %d" % case["id"], e)
        except Exception as e:
            self._log("picking up after a restart", e)

    def _gone_idle(self, case_id):
        with self._lock:
            self.store.update_case(case_id, agent_state="idle", agent_last="failed", agent_resume_at=None,
                                   agent_continued=0, **OVER)
            self._forget_push(case_id)

    def _void_old_prompts(self, now):
        """Whatever case holds them: only this daemon's memory can answer a prompt, and it has none of these."""
        for prompt in self.store.open_prompts():
            if self.store.answer_prompt(id=prompt["id"], state="void", answer="", who="", now=now) is not None:
                self.cases.add_agent_line(prompt["case_id"], now, "asked",
                                          "%s: void, housekeepd restarted" % self._row_subject(prompt))
                self._withdraw(prompt["push_id"])

    def _after_restart(self, case, why, now):
        """One case the last stop left with no process. Words it holds are never dropped here: they stay held when it
        goes idle, and go along when it carries on, with their marks: a word typed to a scout's look was made the look's
        (`_typed_to`), so the look carries on as the look. Carried on, they hold the note's place in `unseen` until
        `_Process`'s rules take it, so a second stop before then holds them again, and a daemon killed outright leaves
        them in the row (`_hold_words`). A turn that waited for an answer (`waited`) was cut at no work of its own: no
        count stops it and it starts the count anew, so its question comes back after every restart."""
        cid, held, waited = case["id"], _held_of(case), case["agent_state"] == "waiting"
        if case["agent_state"] == "closing" and case["agent_last"] in ("stopped", "ok"):
            # the turn was over, by a Stop (`stop_turn` wrote its word when it was called) or by a good result (the
            # process's end wrote its word at the daemon's stop, `_finish`), and the exit never got to go idle: nothing
            # to continue. Words after it start by themselves.
            with self._lock:
                if held:
                    self.store.update_case(cid, agent_state="queued", agent_continued=0)
                else:    # as `_finish` ends a turn
                    self.store.update_case(cid, agent_state="idle", agent_continued=0, **OVER)
                    self._forget_push(cid)
            if case["agent_last"] == "ok" and case["kind"] == "scout" and not case["agent_reply"]:    # a closed one is no-op
                self.cases.close_scout(cid, now)
            if case["agent_last"] == "ok" and not held and self._wants_result(case, now):
                self._push_result(case, "ok")
        elif why:
            self.cases.add_agent_line(cid, now, "agent", "can't carry on after the restart: %s" % why)
            self._gone_idle(cid)
            if case["agent_state"] != "queued":    # a queued case never ran: only a cut-off turn is news
                self._push(cid, "Claude was cut off by the restart and can't carry on: %s" % case["title"], why)
        elif case["agent_continued"] and not waited:
            self.cases.add_agent_line(cid, now, "agent", "housekeepd restarted again before this turn finished: it "
                                                         "stays stopped until you reply")
            self._gone_idle(cid)
            self._push(cid, "Claude was cut off by a second restart: %s" % case["title"], "open the case to carry on")
        else:
            # first: a death from here on doesn't get a second go
            self.store.update_case(cid, agent_continued=0 if waited else 1)
            self.cases.add_agent_line(cid, now, "agent", "restarted: housekeepd restarted")
            words, typed = (held["text"], held["typed"]) if held else ("", False)
            with self._lock:
                proc = self._admit(case, agentrules.restart_message(words), typed, now)
                if proc is not None:
                    proc.unseen = deque([(words, typed)])    # a second stop holds the words, not the note
            if proc is not None:
                self._launch(proc, now)

    def tick(self, now):
        """Closes stdin of every process whose grace ran out, ends a stopped one that won't go and a finished one that
        stays after stdin closed, pushes a prompt open for PROMPT_PUSH_S, and
        starts what waits for a slot: a `limited` case at its reset becomes a queued one, so one queue decides who is
        next, and a slot the queue leaves free picks up a note. The close writes `closing` and nothing of the turn: a
        live CLI can still start another by itself (a word queued at the result), so only the process's end says the
        turn was over (`_finish`). A store that fails on one process costs only that process its close, which the next
        tick tries again; nothing else in this tick waits on it."""
        if self._stopping():
            return
        due, term, kill, lingering = [], [], [], []
        with self._lock:
            for proc in self._procs.values():
                if proc.close_at is not None and now >= proc.close_at:
                    fields = {"agent_state": "closing"}
                    if proc.kept:    # a `closing` row holds only words for after the close: the copy goes (`_hold_words`)
                        fields["agent_held"] = None
                    try:
                        self.store.update_case(proc.case_id, **fields)
                    except Exception as e:
                        self._log("closing case %d" % proc.case_id, e)
                    else:
                        proc.close_at, proc.closed_at, proc.kept = None, now, False
                        due.append(proc)
                if proc.stop_at is not None and now >= proc.stop_at + self.STOP_TERM_S + self.STOP_KILL_S:
                    kill.append(proc)
                elif proc.stop_at is not None and now >= proc.stop_at + self.STOP_TERM_S and not proc.termed:
                    proc.termed = True
                    term.append(proc)
                if proc.stop_at is None and proc.closed_at is not None and proc.result is not None:
                    # a good turn's CLI that won't leave once stdin is closed (a hook or a plugin's server holds it): its
                    # result stands and held words start a --resume at the exit, so this is no Stop
                    if now >= proc.closed_at + self.STOP_TERM_S + self.STOP_KILL_S:
                        kill.append(proc)
                    elif now >= proc.closed_at + self.STOP_TERM_S and not proc.termed:
                        proc.termed = True
                        term.append(proc)
                        lingering.append(proc)
        for proc in due:
            self._close_stdin(proc)
        for proc in lingering:
            self._say(proc, "agent", "Claude Code was still running %d s after its turn ended: ended it"
                      % self.STOP_TERM_S)
        for proc in term:
            self._signal(proc, signal.SIGTERM)
        for proc in kill:
            self._signal(proc, signal.SIGKILL)
        self._push_prompts(now)
        with self._lock:
            self._carry_on_due(now)
        while (proc := self._next_from_the_queue()) is not None:    # one at a time: a claim that fails strands no other
            self._launch(proc, now)
        self._pick_up(now)

    def _stopping(self):
        """The daemon's stop event is set, or `close()` was called. From here nothing spawns, and a process's end leaves
        its row for the next start. What the next start reads is still done: the words are written when a spawn or a
        message they were meant for can't happen now, and the frames that say which of them a process took are still
        read; a process's end says when its last turn had ended well (`_finish`, from `over`, which an `init` clears in
        `_on_event` ahead of this check); and a tool the stop cut gets its line (`_say`'s `cut`, from `_on_user`). A
        call from outside that lands in a stop (an `ask`, a Stop) writes its own lines as at any time, and an `ask`'s
        words are held for the next start. Skipping any of these while stopping loses what the next start needs."""
        return self._closed.is_set() or (self._stop is not None and self._stop.is_set())

    def close(self, timeout=2.0):
        """Ends the live processes and waits for their readers; each case keeps the state it had, but one whose
        process's last turn had ended well (`over`), with no Stop: its end writes `closing`/`ok` (`_finish`)."""
        self._closed.set()
        with self._lock:
            procs = [p for p in self._procs.values() if p.popen is not None]
        for proc in procs:
            self._signal(proc, signal.SIGTERM)
        deadline = time.monotonic() + timeout
        for proc in procs:
            self._join(proc.reader, max(0.0, deadline - time.monotonic()))
        for proc in procs:
            if proc.reader.is_alive():
                self._signal(proc, signal.SIGKILL)
                self._join(proc.reader, KILL_WAIT_S)

    @staticmethod
    def _join(thread, timeout):
        try:
            thread.join(timeout)
        except RuntimeError:    # `_launch` hasn't started it, and will see the flag and end the process
            pass

    @staticmethod
    def _signal(proc, sig):
        if proc.popen is None:    # its Popen is still running; `_launch` sees stop_at and closes it
            return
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

    def _reached(self, case, now):
        """Under the lock: a person's word or tap reached this case's turn, whether it runs, waits or is about to start. The
        first one's time goes in the row (`agent_asked_at`), where it stays until the turn ends or is stopped (OVER), whatever
        cuts it in between: a restart, the limit, a daemon killed outright. No time there: the turn is nobody's. Its end
        pushes nothing (but an urgent or security note's: `_wants_result`), its prompt waits for the digest at night, and its
        failure is one nobody sees (`_note_failure`)."""
        if case["agent_asked_at"] is None:
            self.store.update_case(case["id"], agent_asked_at=now)

    def _wants_result(self, case, now):
        """This turn's end, at `now`, pushes: it comes TYPED_PUSH_S or more after a person's first word or tap (`_reached`), or
        `agent_push_result` says so: 1, a tap on a push or an Accept asked for it; 2, a pick-up of an urgent or security
        note, which pushes only while the note is open: Claude settling it is "no push" (a digest line instead)."""
        asked_at, push = case["agent_asked_at"], case["agent_push_result"]
        return asked_at is not None and now - asked_at >= self.TYPED_PUSH_S or push == 1 \
            or push == 2 and case["closed"] is None

    def ask(self, case_id, text, now, *, you=True):
        """Typed words, on a case or (None) on a new one; returns the case. ValueError for no words. `you` False: a
        person's tap with words of its own (Accept's), which go as typed words go, under the tap's own line."""
        self._require_on()
        text = str(text)
        if not text.strip():
            raise ValueError("an ask needs text")
        cid = self._case(case_id)["id"] if case_id is not None else self.cases.open_ask(text, now)
        if you:
            self.cases.add_agent_line(cid, now, "you", text)
        self.store.update_case(cid, agent_continued=0)
        with self._lock:    # someone typed: the next time this case is out of limit is worth a push of its own
            self._forget_push(cid)
        self._deliver(cid, text, True, now)
        return cid

    def tell(self, case_id, text, now, *, tapped=False):
        """What was decided, in housekeepd's words (a tool's verdict): delivered as `ask` is, but untyped, so a turn it
        starts goes through the slots unless a typed reply held for the case goes along, and with no `you` line. Claude
        gets it as the person's (`_user_line`), or as housekeepd's own message where a Claude turn decided
        (`agentrules.turns_part` tells the two), so nothing else may come this way. `tapped`: a person's tap made these
        words, so the turn that takes them is theirs (`_reached`)."""
        self._require_on()
        self._deliver(self._case(case_id)["id"], str(text), False, now, tapped)

    def look(self, case_id, now, *, push_result=False, pickup=False, words=""):
        """The no-words start: find out what happened. A live turn, or a case waiting for the limit to lift, makes it a
        no-op, but the tap still counts: that turn is a person's now (`_reached`), and with `push_result` (a tap on a push,
        an Accept) its end pushes however soon. Both are kept in the row, so a restart keeps them. A person's look (every
        caller but `_pick_up`) starts at once, typed only when a typed reply held for the case goes along, and takes no slot:
        `max_running` limits only the starts nobody asked for at that moment. A case queued for a slot starts now, with what it holds. `pickup` is
        `_pick_up`'s: it starts only a note still open and untouched, only into a free slot, and an urgent or security
        note says in the row that its turn's end pushes. `words` take NO_WORDS' place in the first message. False when no
        turn started, so words given here went nowhere."""
        self._require_on()
        with self._lock:
            case = self._case(case_id)
            case_id = case["id"]    # "5" and 5 are one case
            if not pickup:
                self._reached(case, now)
            if push_result:
                self.store.update_case(case_id, agent_push_result=1)
            if case_id in self._procs or case["agent_state"] == "limited":
                return False
            if pickup:
                if case["closed"] is not None or case["agent_state"] or not self._slot_for_a_note() \
                        or self._failing(now):    # under the lock _note_failure writes the hold under: none slips by
                    return False
                if case["urgent"] or case["security"]:
                    self.store.update_case(case_id, agent_push_result=2)
            kept = (_held_of(case) or {}).get("text", "")    # a spawn that never started kept the words it was given
            words, typed = _words_for(case, "" if words in kept else words, False)    # what it left waiting goes along
            if pickup:
                proc = self._admit(case, words, typed, now)
            else:
                proc = self._claim(case, words, typed=typed)
                proc.no_words = False
        if proc is not None:
            self._launch(proc, now)
        return True

    @staticmethod
    def _scouts(case, typed):
        """A scout's own turn, decided at the door: one nobody typed, or typed words that find its look waiting, for a slot
        or for a limit, which join it. Never on a case that has had a reply (`agent_reply`, written by `_claim`): the row
        says whose turn it was, since `init` takes the words' marks away. Never on a closed one: its look is over, and
        words that wait at its end (`_finish` closes it first), typed or not, are a reply to it."""
        return case["kind"] == "scout" and case["closed"] is None and not case["agent_reply"] and (
            not typed or case["agent_state"] in HOLDING_STATES and not (_held_of(case) or {}).get("typed"))

    def _deliver(self, case_id, text, typed, now, tapped=False):
        """By state: a live process's stdin; held while it closes, or for a queued or limited case (typed words don't
        wait there); otherwise a spawn, through the slots unless typed. A typed reply on a queued case starts now and
        takes what was queued along, so a verdict's words are never lost. The test is the process, not the row: a row
        can outlive its process. Words for a live process are in the row before they are written (`_hold_words`), so a
        daemon killed outright still has them. While the daemon stops, a live process is about to die with whatever is
        written to it, so the words wait unwritten in its outbox, held for the restart; a spawn keeps its words the same
        way. Typed or `tapped`, the words are a person's, and so is the turn that takes them, wherever they wait for it."""
        send = spawn = None
        with self._lock:
            case = self._case(case_id)
            proc = self._procs.get(case_id)
            if typed or tapped:
                self._reached(case, now)
            if proc is not None and case["agent_state"] != "closing":
                if not self._stopping():    # else it waits unwritten, and `_hold_words` holds it for the restart
                    if proc.saw_init:    # the word starts a turn, whose result closes again; before an init it is written
                        proc.close_at = None    # to nobody, so a close that waits (a result with no init) must not be lost
                    send = proc
                proc.outbox.append((text, typed))
                self._hold_words(proc, True)
            elif proc is not None or (not typed and case["agent_state"] in HOLDING_STATES):
                held = _with_held(_held_of(case), text, typed, now)
                self.store.update_case(case_id, agent_held=json.dumps(held))
            else:
                words, typed = _words_for(case, text, typed)    # what a failed spawn left waiting goes along
                if typed:    # held words it takes along make it their turn
                    self._reached(case, now)
                spawn = self._admit(case, words, typed, now)
        if send is not None:
            self._flush(send)
        if spawn is not None:
            self._launch(spawn, now)

    # -- slots ---------------------------------------------------------------------------------------------

    def _free_slots(self):
        """Slots left for a start nobody asked for at that moment: always one with no `max_running` (the default)."""
        cap = self.config.agent.max_running
        return 1 if cap is None else cap - sum(p.no_words for p in self._procs.values())

    def _admit(self, case, words, typed, now):
        """Under the lock: a claimed process, or None when a no-words start has to wait its turn. Typed words never
        wait and take no slot. Someone already queued goes first, even with a slot just freed."""
        if typed or (self._free_slots() > 0 and not self.store.agent_cases(("queued",))):
            return self._claim(case, words, typed=typed)
        at = (_held_of(case) or {}).get("at", now)
        self.store.update_case(case["id"], agent_state="queued", agent_resume_at=None,
                               agent_held=json.dumps({"text": words, "typed": False, "at": at}))
        return None

    def _next_from_the_queue(self):
        """The oldest queued case, claimed, or None when there is none, or no slot is free and none is typed. One claim per
        call, and the caller launches it before the next, so a store failure on a later claim can't leave an earlier one
        unlaunched."""
        with self._lock:
            if self._stopping():    # or a stop landing in `tick`'s loop would claim and give back the same case forever
                return None
            queued = sorted(self.store.agent_cases(("queued",)), key=lambda c: _held_of(c)["at"])
            if self._free_slots() <= 0:    # a person's words a stop left here take no slot, as they never do
                queued = [c for c in queued if _held_of(c)["typed"]]
            if not queued:
                return None
            words, typed = _words_for(queued[0], "", False)
            return self._claim(queued[0], words, typed=typed)

    def _slot_for_a_note(self):
        """A slot is free and nobody is queued, so `_admit` would claim: a note never joins the queue."""
        with self._lock:
            return not self._stopping() and self._free_slots() > 0 and not self.store.agent_cases(("queued",))

    def _failing(self, now):
        """A turn nobody asked for failed within LIMIT_RETRY_S: the next pick-ups wait, so one outage (the login gone, the
        network) doesn't spend every waiting note's only try."""
        stored = self.store.meta_get(FAILING_KEY)
        return bool(stored) and now < float(stored) + self.LIMIT_RETRY_S

    def _note_failure(self, case, now):
        """Under the lock: a turn failed; `case` is its row as the end found it. One nobody asked for (`_reached`) may be an
        outage: the pick-ups wait. True the first time in an outage (the meta row stays until a turn ends well), which is
        when the push goes. A person's turn, a tap's too, says nothing here: they see its failure where they asked, and past
        TYPED_PUSH_S its own push says it."""
        if case["agent_asked_at"] is not None:
            return False
        first = not self.store.meta_get(FAILING_KEY)
        self.store.meta_set(FAILING_KEY, repr(now))
        return first

    def _push_failing(self, case_id):
        self._push(case_id, "Claude Code is failing", "A turn nobody asked for failed. New notes wait an hour before Claude "
                   "Code tries one; a note's own Ask Claude still starts at once. Open the case for why.")

    def _pick_up(self, now):
        """Each free slot takes the oldest note triage couldn't settle, unless the agent is off or the limit is reached;
        what is left waits for the next tick, in no queue. Only a note nothing has happened to: `agent_state` is empty.
        A pick-up that couldn't start has no session either, and isn't tried again. After a failed turn nobody asked for,
        none starts for LIMIT_RETRY_S, and then one at a time (never a second while that one runs) until a turn ends
        well: a long outage spends a note an hour."""
        notes = self.store.pickup_notes()    # first: an idle daemon has nothing else to read
        if not notes or not self._slot_for_a_note() or self._failing(now) or self.limit_reached(now) \
                or self.off_reason():
            return
        probing = bool(self.store.meta_get(FAILING_KEY))
        with self._lock:
            if probing and any(p.no_words for p in self._procs.values()):
                return
        for note in notes:
            if not self._slot_for_a_note() or self._failing(now):    # a spawn that can't start fails in `look` itself
                return
            self.look(note["id"], now, pickup=True)
            if probing:
                return

    def _carry_on_due(self, now):
        """Under the lock: each `limited` case past its reset joins the queue, with the carry-on's words and then
        whatever was told to it meanwhile."""
        for case in self.store.agent_cases(("limited",)):
            if now >= case["agent_resume_at"]:
                held = _held_of(case) or {"text": "", "at": now}
                self.store.update_case(case["id"], agent_state="queued", agent_resume_at=None, agent_held=json.dumps(
                    {"text": _joined(agentrules.limit_message(), held["text"]), "typed": False, "at": held["at"]}))

    # -- the scout -----------------------------------------------------------------------------------------

    def _open_scouts(self):
        return self.store.cases(open_only=True, kind="scout", limit=1000000)

    def _live_scout(self):
        """The open scout whose look is on, or None. Newest first."""
        return next((c for c in self._open_scouts() if look_on(c)), None)

    def maybe_scout(self, now):
        """Once a local day, at or after `[scout] at`: writes the day first, closes `failed` what an earlier look left
        with no turn going, ends an earlier day's look still on (`_take_over`), and opens one that takes a slot like any
        start nobody asked for at that moment. A look still on that was opened today (a person's `hk scout` before `at`)
        is today's look: the day is written and nothing opens. True when it opened one. The agent off is no day spent: it
        looks when it comes back."""
        at = self.config.scout.at
        if at is None or self.scout_off_reason():
            return False
        local = datetime.datetime.fromtimestamp(now, self.config.zone)
        today = local.date().isoformat()
        if now < datetime.datetime.combine(local.date(), at, tzinfo=self.config.zone).timestamp() \
                or self.store.meta_get(SCOUT_DAY_KEY) == today:
            return False
        with self._scout_start:
            self.store.meta_set(SCOUT_DAY_KEY, today)    # first: a restart mid-way never looks twice in a day
            looked_today = False
            for case in self._open_scouts():
                if case["agent_state"] in IDLE_STATES:
                    self.cases.scout_failed(case["id"], now)
                elif look_on(case):
                    if datetime.datetime.fromtimestamp(case["opened"], self.config.zone).date().isoformat() == today:
                        looked_today = True
                    else:
                        self._take_over(case["id"], now)
            if looked_today:
                return False
            cid = self.cases.open_scout(now)
            with self._lock:
                proc = self._admit(self._case(cid), "", False, now)
        if proc is not None:
            self._launch(proc, now)
        return True

    def _take_over(self, case_id, now):
        """The next day's look replaces one still on: it is the one way a look nobody watches ends, since no turn ends
        by its age. A prompt it holds is denied with words that say so, its turn stops as a Stop does, and its case
        closes `replaced`. A word typed to it that it held goes with the Stop, as any Stop's does."""
        with self._lock:
            open_now = [(id, asked) for id, asked in self._asked.items() if asked["proc"].case_id == case_id]
        for id, asked in open_now:
            try:
                self._settle(id, asked, "denied", {"behavior": "deny", "message": TAKEN_OVER}, TAKEN_OVER,
                             "housekeepd", now, TAKEN_OVER)
            except PromptGone:    # answered in the meantime
                pass
        self.stop_turn(case_id, TAKEN_OVER, now)
        self.cases.scout_failed(case_id, now, REPLACED)

    def scout_now(self, now):
        """A person's look, beside the schedule: `hk scout`, or the page. It starts at once with no slot, as any tap does,
        and leaves the day alone; returns its case. AgentOff, or ScoutBusy with one on already. One that waits for a slot
        is started now, as any tap starts it; one waiting for the limit to lift stays so, and says that."""
        reason = self.scout_off_reason()
        if reason:
            raise AgentOff(reason)
        with self._scout_start:
            live = self._live_scout()
            if live is not None:
                if live["agent_state"] == "queued":
                    self.look(live["id"], now)
                    return live["id"]
                raise ScoutBusy("the scout is already looking, on case %d%s" % (
                    live["id"], ", and waits for the limit to lift" if live["agent_state"] == "limited" else ""))
            cid = self.cases.open_scout(now)
            self.look(cid, now)
        return cid

    def scout_status(self):
        """`status.scout`: `enabled` is whether the daily look runs, `why` says why not, and `at` is its time, "" with none
        set, so a client tells a look stopped by a fault from no look asked for; `running` is the case of the one on, or
        None; `last_at` and `last_line` are when the last one closed and how it ended. `hk scout` needs the agent and
        the scout's own files, not an `at`."""
        at = self.config.scout.at
        why = self.scout_off_reason() or ("" if at else "no [scout] at in the config")
        live = self._live_scout()
        return {"enabled": not why, "why": why, "at": at.strftime("%H:%M") if at else "",
                "running": live["id"] if live else None, **self.cases.scout_last()}

    # -- stopping ------------------------------------------------------------------------------------------

    def stop_turn(self, case_id, why, now):
        """Ends what the case is doing, and drops what waits for it, saying so: the line names the words dropped, in the
        order told (`_stop_process`'s, then the row's held words; never housekeepd's own notes, `without_notes`), and says
        when Claude Code didn't confirm the cancel. Nothing going on: nothing to do. Under no lock: it writes to the
        process and the CaseBook, and may wait up to CANCEL_WAIT_S for the answer."""
        with self._lock:
            case = self._case(case_id)
            proc = self._procs.get(case["id"])
            cid, held = case["id"], _held_of(case if proc is None else _own_row(case))    # not what it was told
            first = proc is not None and proc.stop_at is None
            if proc is None and case["agent_state"] in ("", "idle"):
                return
            drops = proc is not None and not proc.dropped    # a second Stop's are only what was held since the first
            fields = {"agent_held": None, "agent_resume_at": None, **OVER}
            if proc is None:
                fields.update(agent_state="idle", agent_last="stopped", agent_continued=0)
            else:    # `stopped` now as well as at the exit: a daemon stopping first writes no Stop's word at the exit
                fields.update(agent_state="closing", agent_last="stopped")
            self.store.update_case(cid, **fields)
            if proc is not None:    # marked in the block that drops the words: a message landing between the two
                if proc.stop_at is None:    # would be sent to the process and then voided with nothing holding it
                    proc.stop_at = now
                proc.close_at = None
                proc.dropped = True    # and the process may exit before _stop_process clears its outbox
                proc.kept = False    # its copy went with the held words
            self._forget_push(cid)
        gone, unconfirmed = self._stop_process(proc, now, "void, stopped", drops) if proc is not None else ((), False)
        told = [*gone, *([(held["text"], held["typed"])] if held else [])]
        words = _joined(*(agentrules.without_notes(w) for w, _ in told))
        said = ["stopped: %s" % why if why else "stopped"] if proc is None or first else []
        said += ["dropped what was waiting: %s" % words] if words else []
        said += ["Claude Code didn't confirm the cancel: what it was already sent may still run"] if unconfirmed else []
        if said:
            self.cases.add_agent_line(cid, now, "agent", "; ".join(said))

    def _stop_process(self, proc, now, outcome, drops):
        """`stop_at` first: the interrupt's own error result is no failure. The state is `closing`, so a message from
        here on is held for a `--resume` at exit. An interrupt, and stdin's end once the interrupt's `result` comes
        (`_on_result`), or at once when no turn is running: a prompt open at stdin's end alone would be denied and
        the model would go on. `tick` escalates from `stop_at`. The interrupt cancels what waits in Claude Code when this
        process's `init` listed CANCELS (design.md, Stop).
        Returns (gone, unconfirmed), for `drops`, the Stop that dropped the words (a repeat Stop: nothing): `gone` is
        [(text, typed)] in the order told, what was never written (a first message the Stop beat, the outbox) and what
        the answer lists as cancelled; `unconfirmed` is True when no answer was read though a follow-up was ever written,
        so what was sent may still run."""
        with self._lock:
            if proc.stop_at is None:
                proc.stop_at = now
            proc.close_at = None
            if self._procs.get(proc.case_id) is proc:
                self.store.update_case(proc.case_id, agent_state="closing")
        self._void_prompts(proc, outcome)
        with proc.write_lock:    # no flush is half-way under it, so each word is in one place
            given, outbox = tuple(proc.unseen), tuple(proc.outbox)
            written = tuple(proc.stamps.items())    # (uuid, entry) in the order written: `unseen` loses entries, this not
            cancel, asked = proc.cancels, False
            if proc.dropped:
                proc.outbox.clear()
            if proc.stdin is not None:
                request_id = "int-%d" % next(self._interrupts)
                if drops:    # before the write: the answer can be read before it returns
                    proc.interrupt_id = request_id
                asked = self._write(proc, {"type": "control_request", "request_id": request_id, "request": {
                    "subtype": "interrupt", **({"cancel_queued": True} if cancel else {})}})
            if proc.result is not None or proc.stdin is None:    # no turn to interrupt, so no result will come
                self._close_stdin(proc)
        if not drops:
            return (), False
        cancelled = None    # the uuids Claude Code says it cancelled; None when it said nothing of them
        if cancel and asked and len(written) > 1 and proc.answered.wait(self.CANCEL_WAIT_S):    # a follow-up was written
            cancelled = proc.cancelled
        stamped = {id(entry) for _, entry in written}
        gone = [entry for entry in given if id(entry) not in stamped]    # never written: a first message the Stop beat
        if cancelled is not None:    # the words it lists, in the order written: a `result` may have cleared one from `unseen`
            gone += [entry for stamp, entry in written if stamp in cancelled]
        return [*gone, *outbox], cancelled is None and len(written) > 1    # not narrowed by `asked`: that is a guess too

    def _push(self, case_id, title, body, security=False):
        """A push about a conversation. A failure here costs only the push."""
        if self.notifier is None:
            return
        page = self.config.page_url
        try:
            self.notifier.queue("agent", "%s: %s" % (self._case(case_id)["host"], title), body, PRIORITY["agent"],
                                click=page + "#case/%d" % case_id if page else None, security=security, case_id=case_id)
        except Exception as e:
            self._log("queueing a push of case %d" % case_id, e)

    def _push_result(self, case, last):
        """A turn's end, for a case `_wants_result`, named by its title. A failed turn quotes nobody: `agent_why` may be
        an older turn's."""
        failed = last == "failed"
        self._push(case["id"], "Claude %s: %s" % ("failed" if failed else "finished", case["title"]),
                   "open the case" if failed else case["agent_why"] or "open the case",
                   security=bool(case["kind"] == "note" and case["security"]))

    def _push_prompts(self, now):
        """Each prompt open for PROMPT_PUSH_S with no push yet, but one the digest carries (`_for_the_digest`). Under
        the lock, where `_prompt_over` takes it out of memory: an answer either stops this or finds the push_id it has to
        withdraw. A failure waits for the next tick."""
        if self.notifier is None:
            return
        with self._lock:
            for id, asked in self._asked.items():
                if now - asked["opened"] >= self.PROMPT_PUSH_S:
                    try:
                        if not self._for_the_digest(asked):
                            self._push_prompt(id, asked)
                    except Exception as e:
                        self._log("queueing the push of prompt %d" % id, e)

    def _for_the_digest(self, asked):
        """Under the lock: the prompt goes into the digest and is never pushed: asked between NIGHT_FROM and `digest_at`, by
        a turn that nobody typed or tapped (`_reached`), and whose result nobody waits for either (`_wants_result`: an urgent
        or a security note's question pushes at any hour, as its result does). It is the hour it was asked at that counts, so
        it isn't pushed as well once the digest has gone."""
        case, opened = self._case(asked["proc"].case_id), asked["opened"]
        at = datetime.datetime.fromtimestamp(opened, self.config.zone).time()
        return (NIGHT_FROM <= at < self.config.digest_at.replace(tzinfo=None) and case["agent_asked_at"] is None
                and not self._wants_result(case, opened))

    def digest_parts(self):
        """What the digest adds (Notifier.maybe_digest's `extras`): `prompt_lines`, `<host>: <what its push would say>`
        for each prompt that waits and that no push told, oldest first."""
        lines = []
        with self._lock:
            for id, asked in self._asked.items():
                if self._for_the_digest(asked):
                    push = self._prompt_text(self.store.prompt(id), asked)
                    lines.append("%s: %s" % (push["title"], push["body"].split("\n\n", 1)[0]))
        return {"prompt_lines": lines}

    def _prompt_text(self, row, asked):
        return prompt_push({**row, "host": self._case(row["case_id"])["host"], "here": self._here}, asked["raw"],
                           asked["requires_user"], asked["input"], self.config)

    def _push_prompt(self, id, asked):
        row = self.store.prompt(id)
        if row["push_id"] is not None or row["state"] != "open":
            return
        push = self._prompt_text(row, asked)
        page = self.config.page_url
        link = page + "#case/%d" % row["case_id"] if page else None
        # security: never held by the daily cap, and named first in a summary, where its buttons are lost
        self.store.update_prompt(id, push_id=self.notifier.queue(
            "prompt", push["title"], push["body"], PRIORITY["prompt"], click=link,
            actions=self._prompt_actions(row, link) if push["buttons"] else None, security=True,
            case_id=row["case_id"]))

    def _prompt_actions(self, row, link):
        if self.config.fix_buttons == "view":
            return [{"label": label, "url": link, "method": "VIEW"} for label in ("Allow", "Deny")]
        return [{"label": label, "method": "POST", "url": urllib.parse.urljoin(
            self.config.page_url, "api/prompt/%s/%s" % (row["code"], label.lower()))} for label in ("Allow", "Deny")]

    def _withdraw(self, push_id):
        """A prompt's push still queued goes, now its prompt is over. A failure costs only that; a tap on it is a 410."""
        if self.notifier is not None and push_id is not None:
            try:
                self.notifier.withdraw(push_id)
            except Exception as e:
                self._log("withdrawing push %d" % push_id, e)

    # -- out of limit: what the last rate_limit_event said, kept in meta -------------------------------------

    def _limit_of(self, event):
        """The event as we keep it, or None for a shape the stream doesn't promise. Only `status` decides anything; a
        `rejected` elsewhere in the event (`overageStatus`, a window) is not read. The one exception is the CLI's own: a
        `rejected` window with `isUsingOverage` true is a turn running on bought credits, so it reads as allowed (as
        `allowed_warning` when the overage itself is)."""
        info = event.get("rate_limit_info")
        status = info.get("status") if isinstance(info, dict) else None
        if not isinstance(status, str):
            return None
        if status == "rejected" and info.get("isUsingOverage") is True:
            status = "allowed_warning" if info.get("overageStatus") == "allowed_warning" else "allowed"
        reset = info.get("resetsAt")
        usable = isinstance(reset, (int, float)) and not isinstance(reset, bool) and 0 < reset < EPOCH_MAX
        kind = info.get("rateLimitType")
        return {"status": self._seen(one_line(status))[:LABEL_MAX], "resets_at": reset if usable else None,
                "kind": self._seen(one_line(kind))[:LABEL_MAX] if isinstance(kind, str) else "", "at": self.clock()}

    def _on_rate_limit(self, proc, event):
        limit = self._limit_of(event)
        if limit is not None:
            with self._lock:
                proc.limit = limit
                self.store.meta_set(LIMIT_KEY, json.dumps(limit))

    def _retry_at(self, limit, now):
        """When a case this limit stopped tries again: the reset if it is within LIMIT_RETRY_S, else that long from now.
        More credits bought in the meantime take effect at the next try, with nothing typed."""
        reset = limit["resets_at"]
        return reset if reset is not None and now < reset <= now + self.LIMIT_RETRY_S else now + self.LIMIT_RETRY_S

    def _limit_until(self, limit):
        """When this limit is over: its reset, or LIMIT_RETRY_S after it was seen when the reset is missing or past."""
        reset = limit["resets_at"]
        return reset if reset is not None and reset > limit["at"] else limit["at"] + self.LIMIT_RETRY_S

    def _stored_limit(self):
        stored = self.store.meta_get(LIMIT_KEY)
        return json.loads(stored) if stored else None

    def limit_reached(self, now):
        """The last rate_limit_event said `rejected`, and that limit isn't over yet. What holds the pick-ups."""
        limit = self._stored_limit()
        return bool(limit and limit["status"] == "rejected" and now < self._limit_until(limit))

    def _time_words(self, ts):
        """HH:MM in the config's timezone, with the weekday when it is a day or more away (a weekly limit)."""
        at = datetime.datetime.fromtimestamp(ts, self.config.zone)
        return at.strftime("%H:%M" if ts - self.clock() < 86400 else "%a %H:%M")

    def _when(self, reset, resume_at):
        """When Claude carries on, in words true of the case: at the reset when that is its next try; at its next try
        when the reset is unknown or already past; both when it tries before the reset. A limit always has one of the
        two."""
        if resume_at is None:
            resume_at = reset
        if reset is not None and reset > resume_at:
            return "tries again at %s, carries on by %s" % (self._time_words(resume_at), self._time_words(reset))
        if reset is not None and reset == resume_at:
            return "carries on at %s" % self._time_words(reset)
        return "tries again at %s" % self._time_words(resume_at)

    def limit_words(self, limit, resume_at=None):
        """The sentence every client shows for a `limit`, built here and nowhere else."""
        if limit is None:
            return ""
        if limit["status"] != "rejected":
            reset, kind = limit["resets_at"], limit["kind"]
            if reset is None or reset <= self.clock():
                return "near the limit"
            # the window in a clause of its own: on bought credits it is the one used up, and the credits run low
            window = ("the 5-hour window" if kind == "five_hour" else
                      "the weekly window" if kind.startswith("seven_day") else "it")    # seven_day_opus and its like too
            return "near the limit; %s resets at %s" % (window, self._time_words(reset))
        return "out of limit, " + self._when(limit["resets_at"], resume_at)

    def _limit_part(self, case=None):
        """(limit, limit_text) for a status or a case: None and "" when plainly allowed, or when the last word has run
        out. A `limited` case says so whatever the last event since then was: it does wait for its own time, and a try
        is no reset. The status names the earliest next try of the cases waiting, so it reads as theirs do."""
        stored = self._stored_limit()
        now = self.clock()
        limit, until = None, None
        if stored and stored["status"] != "allowed" and now < self._limit_until(stored):
            limit = {k: stored[k] for k in ("status", "resets_at", "kind")}
            until = self._limit_until(stored)
        if case is not None and case.get("agent_state") == "limited":
            until = case.get("agent_resume_at")
            if not (limit and limit["status"] == "rejected"):
                limit = {"status": "rejected", "resets_at": None, "kind": ""}
        elif case is None and limit and limit["status"] == "rejected":
            tries = [c["agent_resume_at"] for c in self.store.agent_cases(("limited",)) if c["agent_resume_at"]]
            until = min(tries, default=until)
        return limit, self.limit_words(limit, until)

    def _episodes(self):
        """Under the lock: {case id: the reset its push named} for each case in an out-of-limit episode."""
        stored = self.store.meta_get(LIMIT_PUSHED_KEY)
        return json.loads(stored) if stored else {}

    def _forget_push(self, case_id):
        """Under the lock: the episode ends."""
        pushed = self._episodes()
        if pushed.pop(str(case_id), None) is not None:
            self.store.meta_set(LIMIT_PUSHED_KEY, json.dumps(pushed))

    def _claim_push(self, case_id, reset, theirs=True):
        """Under the lock: True once until the episode ends (typed words, a Stop or a turn that ends otherwise forget
        it), however often the case tries again and goes `limited` once more. While it lasts a retry adds no line to the
        timeline: the episode has its one. A turn that is nobody's (not `theirs`) pushes only if no other case's episode
        already named this reset: one limit, one push for the account, whoever ran into it first. Its episode is kept all
        the same."""
        pushed = self._episodes()
        if str(case_id) in pushed:
            return False
        named = reset if reset is not None else "none"
        known = named in pushed.values()
        pushed[str(case_id)] = named
        self.store.meta_set(LIMIT_PUSHED_KEY, json.dumps(pushed))
        return theirs or not known

    # -- prompts: the row holds what is shown, memory the raw input ------------------------------------------

    def answer(self, *, prompt_id=None, code=None, allow, message=None, answers=None, who, now):
        """Answers an open prompt, by id or by code; returns its row. LookupError for no such prompt, PromptGone when it
        isn't waiting, ValueError for an Allow on a question without a valid answer to each one (the prompt staying
        open). `answers` is {question: label | [labels] | {"text": free text}}. Only `updatedInput` comes from the raw
        input; `message` and free text go to Claude through the door (scrub.redact), as everything typed to it does."""
        row = self.store.prompt(prompt_id) if prompt_id is not None else self.store.prompt_by_code(code)
        if row is None:
            raise LookupError("no prompt %r" % (prompt_id if prompt_id is not None else code,))
        with self._lock:
            asked = self._asked.get(row["id"])
            # while the daemon stops, an answer would go to a process about to die and leave no trace: the prompt is
            # voided, with its line, at the next start
            if asked is None or row["state"] != "open" or self._stopping():
                raise PromptGone(PROMPT_GONE)
            self._reached(self._case(row["case_id"]), now)    # in this block: the turn's end can't have cleared the row yet
        if allow and row["kind"] != "question" and (row["differs"] or scrub.redact(asked["raw"], self.config.secrets())
                                                    != asked["raw"]):
            raise AllowRefused(ALLOW_WHY)    # at the source: an old page, the API and a typed allow read redacted text too
        if not allow:
            typed = str(message) if message is not None and str(message).strip() else ""
            seen = self._seen(typed)
            # the asked line shows the typed reason's bidi characters, separators and tag characters as escapes, as it
            # shows a typed answer's; a line break in what was typed stays in it (hk's timeline splits the line there)
            outcome = "denied (%s): %s" % (who, bidi_escaped(seen)) if typed else "denied (%s)" % who
            sent = scrub.redact(typed, self.config.secrets())    # a deny reason reaches Claude: through the door
            return self._settle(row["id"], asked, "denied", {"behavior": "deny", "message": sent or DENIED},
                                seen, who, now, outcome)
        updated, picked = asked["input"], {}
        if row["kind"] == "question":
            chosen = self._chosen(updated, answers)
            updated = {**updated, "answers": chosen}
            picked = {self._seen(q): self._seen(a) for q, a in chosen.items()}
        # the line quotes the answers as every client draws the options (Claude's labels; typed words get the same)
        outcome = "%s (%s)" % ("; ".join(map(bidi_escaped, picked.values())) or "allowed", who)
        return self._settle(row["id"], asked, "allowed", {"behavior": "allow", "updatedInput": updated},
                            json.dumps(picked) if picked else "", who, now, outcome)

    def _subject(self, kind, tool, shown, questions, tool_input):
        """A prompt's `asked` line lead-in, built here for the line when it opens and for the one a restart voids. A
        question's words, a command's and the tool's name (escaped where it is stored) read as the prompt shows them."""
        if kind == "plan":
            return "Claude proposed a plan"
        if kind == "question":
            return "Claude asked `%s`" % " / ".join(bidi_escaped(q["question"]) for q in questions)
        if tool == "Bash":
            return "Claude asked to run `%s`" % visible(shown)
        return "Claude asked to use `%s`" % self._tool_label(tool, tool_input)

    def _row_subject(self, prompt):
        """The same from the row alone, when the memory that held the input has gone with a restart: `shown` is the
        redacted input, as JSON or as `key: value` lines."""
        try:
            tool_input = json.loads(prompt["shown"])
        except ValueError:    # another tool's `key: value` lines: a top-level one names what it works on
            tool_input = dict(line.split(": ", 1) for line in prompt["shown"].split("\n") if ": " in line)
        return self._subject(prompt["kind"], prompt["tool"], prompt["shown"],
                             json.loads(prompt["questions"]) if prompt["questions"] else [], tool_input)

    def _differs(self, p, text):
        """Does the door change what would run? The row's own answer from when it opened, or `text` redacted again, so a
        key added to a secret file since counts too. The second is a pass over the whole text on every poll of the status
        and every view, so it is kept per prompt and recomputed only when the secret set or the text changes (a pending
        200 KB Write cost 70 ms of CPU a poll before: tests/test_hk_agent.py pins that it is not redacted twice)."""
        if p["differs"]:
            return True
        known = self.config.secrets()
        memo = self._differs_memo.get(p["id"])
        if memo is not None and memo[0] == known and memo[1] == text:
            return memo[2]
        answer = scrub.redact(text, known) != text
        self._differs_memo[p["id"]] = (known, text, answer)
        return answer

    def _seen(self, text):
        """Outside text in the form a column, a line or `hk` may hold."""
        return scrub.redact(clean_text(text), self.config.secrets())

    def _text(self, value):
        """A text field of the input in its shown form; whatever else it holds (null, a number) shows as nothing."""
        return self._seen(value) if isinstance(value, str) else ""

    def _chosen(self, tool_input, answers):
        """{question: "label, label"} or {question: "the text"} in the raw words, for an Allow on a question. Clients
        read the redacted form, so that is accepted as well as the raw one. ValueError, saying what is wrong, unless
        every question has an answer: from its options (exactly one label for a single choice, at least one for a
        multiple one), or free text, as the tool's own "Other" takes, given as `{"text": "…"}` and not empty."""
        answers = {} if answers is None else answers
        if not isinstance(answers, dict):
            raise ValueError('answers are {question: label, [labels] or {"text": "…"}}')
        questions = _questions_of(tool_input)
        offered = {}
        for question in questions:
            offered.setdefault(self._seen(question["question"]), question)
            offered[question["question"]] = question
        chosen = {}
        for words, picks in answers.items():
            question = offered.get(words)
            if question is None:
                raise ValueError("no question %r" % (words,))
            if isinstance(picks, dict):
                text = picks.get("text")
                if not isinstance(text, str) or not text.strip():
                    raise ValueError("free text for %r must be a non-empty text" % (words,))
                chosen[question["question"]] = scrub.redact(text, self.config.secrets())    # typed: to Claude, redacted
                continue
            labels = {}
            for label in _labels_of(question):
                labels.setdefault(self._seen(label), label)
                labels[label] = label
            picks = picks if isinstance(picks, list) else [picks]
            if not picks or not all(isinstance(pick, str) and pick in labels for pick in picks):
                raise ValueError("not among the options of %r: %r" % (words, picks))
            if not question.get("multiSelect") and len(picks) != 1:
                raise ValueError("%r takes exactly one label, not %d" % (words, len(picks)))
            chosen[question["question"]] = ", ".join(labels[pick] for pick in picks)
        left = [self._seen(q["question"]) for q in questions if q["question"] not in chosen]
        if left:
            raise ValueError("no answer for %s" % ", ".join(repr(q) for q in left))
        return chosen

    def _settle(self, id, asked, state, response, answer, who, now, outcome):
        """One caller only gets past the store's update. The line and the state come before the pipe, so the timeline
        reads in order; the grace comes after it, so stdin can't close first."""
        row = self.store.answer_prompt(id=id, state=state, answer=answer, who=who, now=now)
        if row is None:
            raise PromptGone(PROMPT_GONE)
        proc = asked["proc"]
        try:
            if state == "denied":
                with self._lock:
                    proc.tools.pop(asked["tool_use_id"], None)
            self._prompt_over(id, asked, outcome)
        finally:    # a store that fails on the line or the state must not leave Claude waiting for this answer
            with proc.write_lock:
                self._write(proc, {"type": "control_response", "response": {
                    "subtype": "success", "request_id": asked["request_id"], "response": response}})
        with self._lock:
            self._arm_close(proc)
        return row

    def _prompt_over(self, id, asked, outcome):
        """Memory forgets it, its `asked` line, a push still queued is withdrawn, and the case goes back to `running` when
        nothing else waits. A call it held and that is still there (allowed, or the prompt withdrawn) runs from now."""
        proc = asked["proc"]
        with self._lock:
            self._asked.pop(id, None)
            tool = proc.tools.get(asked["tool_use_id"])
            if tool is not None:    # the wait for the answer is no run; and it shows again only from here (`_live`)
                tool["started"] = self.clock()
        try:
            self._say(proc, "asked", "%s: %s" % (asked["subject"], outcome))
        except Exception as e:    # the line is the story's, not the answer's: the state below still has to follow
            self._log("the asked line of prompt %d" % id, e)
        with self._lock:
            self._withdraw(self.store.prompt(id)["push_id"])
            if self._procs.get(proc.case_id) is proc and not self.store.open_prompts(proc.case_id) \
                    and self._case(proc.case_id)["agent_state"] == "waiting":
                self.store.update_case(proc.case_id, agent_state="running")

    def _open_prompt(self, proc, request_id, request):
        """A `can_use_tool` becomes a row and a memory entry. In `closing` nothing can answer it: the Stop path. Its
        `why` is `prompt_why`'s line, read to at most 4 * PROMPT_WHY_MAX bytes (`scrub.cut`: never mid-character, and
        a cut one as the door shows it), redacted, its characters of blocks.BIDI written out as escapes,
        as the description's are, so the page, the push and the terminal show the same text (not in `_seen`: `shown` is
        what an Allow compares), and only then cut to PROMPT_WHY_MAX characters (half a secret is one no redaction can
        match, and the cut counts what shows). The description is Claude's own words and is stored as one line, escaped
        and redacted as the tool's name is, so no client has a line of it that could pass for the reason line; each draws
        it behind DESCRIPTION_LEAD. A character is at most 4 bytes, so the bytes read hold the
        PROMPT_WHY_MAX characters the cut can keep. A redaction changes a text's length either way (a secret longer than
        `[redacted]`, 10 characters, shortens it; a known value of 6 to 9 characters lengthens it), so a reason longer
        than the bytes read, with secrets early in it that shrink the rest below PROMPT_WHY_MAX characters, shows a
        shorter line, its end gone, with no ellipsis: rare, and nothing a redaction hides shows."""
        name = request.get("tool_name") if isinstance(request.get("tool_name"), str) else "tool"
        # escaped where stored, as `why`, so every client shows the same: a separator is written out before the name is
        # made one line, not turned into a space by it
        tool = one_line(bidi_escaped(self._seen(name)))[:LABEL_MAX]
        kind = PROMPT_KINDS.get(name, "tool")
        tool_input = request.get("input", {})
        raw = _raw_of(kind, name, tool_input)
        shown = self._seen(raw)
        tool_use_id = request.get("tool_use_id")
        tool_use_id = tool_use_id if isinstance(tool_use_id, str) else None
        questions = self._shown_questions(tool_input) if kind == "question" else None
        subject = self._subject(kind, tool, shown, questions, tool_input)
        description = request.get("description")
        why = self._why(request)
        with self._lock:
            closing = proc.stdin is None or self._case(proc.case_id)["agent_state"] == "closing"
            if not closing:
                agent_id = request.get("agent_id")
                subagent = "" if agent_id is None else bidi_escaped(
                    self._seen(proc.subagents.get(str(agent_id)) or "subagent"))    # Claude's words for its task
                id = self.store.add_prompt(
                    case_id=proc.case_id, kind=kind, tool=tool, shown=shown, differs=int(shown != raw),
                    description=one_line(bidi_escaped(self._seen(description))) if isinstance(description, str) else "",
                    subagent=subagent,
                    why=why, questions=json.dumps(questions) if questions is not None else None,
                    code=secrets.token_urlsafe(16), opened=self.clock())
                self._asked[id] = {"proc": proc, "request_id": request_id, "tool_use_id": tool_use_id,
                                   "input": tool_input, "raw": raw, "subject": subject, "opened": self.clock(),
                                   "requires_user": request.get("requires_user_interaction") is True}
                proc.prompted.add(tool_use_id)
                proc.close_at = None
                self.store.update_case(proc.case_id, agent_state="waiting")
            elif proc.stop_at is not None:    # it crossed a Stop: as a prompt the Stop voided, neither a block nor a run
                proc.prompted.add(tool_use_id)
                proc.tools.pop(tool_use_id, None)
            first = closing and proc.stop_at is None
            if first:
                proc.stop_at = self.clock()
        if first:
            self._say(proc, "agent", "Claude Code asked about %s after its input closed: stopping it" % tool)

    def _why(self, fields):
        """`prompt_why`'s line of `fields` (a request's, or a `permission_denied` event's or a denial's), in the form a
        row or a line keeps: read to at most 4 * PROMPT_WHY_MAX bytes, redacted, its bidi characters escaped, and then
        cut to PROMPT_WHY_MAX characters at a word, so the cut counts what shows (`_open_prompt` says why each step
        comes where it does)."""
        known = self.config.secrets()
        return cut_words(bidi_escaped(self._seen(scrub.cut(prompt_why(fields), 4 * PROMPT_WHY_MAX, known))),
                         PROMPT_WHY_MAX)

    def _shown_questions(self, tool_input):
        """A question prompt's `questions`, each string redacted by itself, so what comes back from a client can be matched."""
        shown = []
        for question in _questions_of(tool_input):
            options = question.get("options") if isinstance(question.get("options"), list) else []
            shown.append({"question": self._seen(question["question"]),
                          "header": self._text(question.get("header")),
                          "options": [{"label": self._seen(o["label"]),
                                       "description": self._text(o.get("description"))}
                                      for o in options if isinstance(o, dict) and isinstance(o.get("label"), str)],
                          "multiSelect": bool(question.get("multiSelect"))})
        return shown

    def _on_cancel(self, proc, event):
        """The CLI no longer waits for this prompt: no answer goes back, and its tool_result still comes. A prompt
        already voided has had its say."""
        request_id = event.get("request_id")
        with self._lock:
            found = [(id, asked) for id, asked in self._asked.items()
                     if asked["proc"] is proc and asked["request_id"] == request_id]
        for id, asked in found:
            if self.store.answer_prompt(id=id, state="void", answer="", who="", now=self.clock()) is not None:
                self._prompt_over(id, asked, "void, Claude Code withdrew it")
            with self._lock:
                self._asked.pop(id, None)
                self._arm_close(proc)

    def _void_prompts(self, proc, outcome="void, the process ended"):
        """The process is gone or going, and nothing can answer for it now. The prompt leaves memory here, so its raw input
        stops at once and a later cancel request has nothing to say; the tool leaves too, so its cut result has no
        line."""
        voided = self.store.void_prompts(proc.case_id, self.clock())
        for id in voided:
            with self._lock:
                asked = self._asked.get(id)
                if asked is not None:
                    proc.tools.pop(asked["tool_use_id"], None)
            if asked is not None:
                self._prompt_over(id, asked, outcome)

    def _blocked(self, proc, id, tool, by, why=""):
        """One `agent` line per tool_use id for what Claude Code refused (a rule, the classifier, a hook, the mode), `by`
        `_blocked_by`'s words; no claude-tool line. `why`, `_why`'s line of the event or the entry that said so, ends
        it after BLOCK_WHY_LEAD."""
        with self._lock:
            if id in proc.blocked:
                return
            proc.blocked.add(id)
            running = proc.tools.pop(id, None)
        reason = BLOCK_WHY_LEAD + why if why else ""
        self._say(proc, "agent", "%s: %s%s" % (by, running["text"] if running else tool, reason))

    def _denials(self, proc, event):
        """A result's permission_denials: a Read a rule stopped, or a call a PreToolUse hook refused, shows only here.
        What a prompt led to isn't a block. Once stdin has closed, an entry is a block when its call's result was kept
        back, and only then: that result is Claude Code's own refusal (`_refusal_of`), while a call that failed because
        no prompt could be sent reads otherwise. An entry's label is `_blocked_by`'s, from its type or else its call's
        kept-back result, and a hook's words in that result are its reason unless the entry carries a `decision_reason`
        of its own that is a text with something in it (as `prompt_why` reads a field). Each entry that is a dict also
        writes its key line to the journal (`key_names`), whatever its tool_use_id says and whether stdin is open."""
        denials = event.get("permission_denials")
        open_stdin = proc.stdin is not None
        for denial in denials if isinstance(denials, list) else []:
            if isinstance(denial, dict):
                self._note("a permission_denials entry carries the keys: %s" % key_names(denial))
            id = denial.get("tool_use_id") if isinstance(denial, dict) else None
            if not isinstance(id, str) or id in proc.prompted:
                continue
            with self._lock:
                kept = proc.tools.get(id, {}).get("output", "")
            if not open_stdin and not kept:
                continue
            fields, words, own = denial, _hook_words(kept), denial.get("decision_reason")
            if words and not (isinstance(own, str) and own.strip()):    # as `prompt_why` reads a field
                fields = {**denial, "decision_reason": words}
            self._blocked(proc, id, self._tool_label(denial.get("tool_name"), denial.get("tool_input")),
                          _blocked_by(denial, kept), self._why(fields))

    # -- a spawn ------------------------------------------------------------------------------------------

    def _claim(self, case, words, *, typed=False, fresh=False, scout=None):
        """Under the lock: the case is `running`, and has a process that doesn't exist yet. From here a message waits
        in its outbox. `fresh`, or no session yet: a new session. `scout` is given by a spawn that replaces a process of
        its own turn; else `_scouts` decides. The row records a reply (`agent_reply`) for every later turn."""
        session = "" if fresh else case["agent_session"]
        proc = _Process(case["id"], session or str(uuid.uuid4()), bool(session), words, typed)
        proc.started = self.clock()
        proc.scout = self._scouts(case, typed) if scout is None else scout
        if proc.scout:
            proc.unseen = deque([(words, _typed_to(proc, typed))])
        self.store.void_prompts(case["id"], proc.started)    # a row the last end couldn't void: no prompt of this one yet
        self.store.update_case(case["id"], agent_state="running", agent_session=proc.session, agent_held=None,
                               agent_last="", agent_resume_at=None,
                               agent_reply=int(case["kind"] == "scout" and not proc.scout))
        self._procs[case["id"]] = proc    # after the write: one that fails leaves no process behind to wedge the case
        return proc

    def _first_texts(self, proc, now):
        """(ours, words) a spawn starts on. `ours`: the quoted case or the scout's brief on a new session, then
        housekeepd's own notes and what a Claude turn decided, or NO_WORDS where nothing else says what to do; "" when only
        words go. `words`: what a person typed or tapped, "" for none. Every word a caller hands in is a person's (`ask`,
        Accept's `look`, the verdict `tell` carries) but a Claude turn's decision, which says so (`turns_part`), and
        housekeepd's own notes only ever stand before them, so what `without_notes` and `turns_part` leave
        is theirs, whatever the typed mark of the turn became. A tap with no words of its own (Look into it, Ask Claude)
        says NO_WORDS, as theirs: `no_words` tells it from a start nobody asked for."""
        told = _joined(*proc.sent)
        words = agentrules.without_notes(told)
        notes = told[:len(told) - len(words)].strip()
        # the person's words go through the door like every other text bound for Claude, which is online: the page
        # shows them redacted, so Claude reads what the page shows (rule 10)
        known = self.config.secrets()
        turns, words = agentrules.turns_part(scrub.redact(words, known).strip())
        notes = _joined(notes, turns)
        if not (words or notes or proc.scout or proc.no_words):
            words = agentrules.NO_WORDS
        task = notes or ("" if words else agentrules.NO_WORDS)
        if proc.resumed:
            return task, words
        if proc.scout:
            return _joined(agentrules.scout_message(self.cases.scout_brief(now), now=now, zone=self.config.zone,
                                                    known=known), notes), words
        case = self._case(proc.case_id)
        return _joined(agentrules.first_message(case, triage.full_evidence(self.cases, case, now),
                                                self.store.lines(proc.case_id), now=now, zone=self.config.zone,
                                                known=known), task), words

    def _argv(self, proc):
        settings, prompt = self._rules("scout" if proc.scout else "")
        scout = self.config.scout
        chosen = [*(("--model", scout.model) if scout.model else ()),
                  *(("--effort", scout.effort) if scout.effort else ())] if proc.scout else []
        return [self.config.agent.command, "-p", "--input-format", "stream-json", "--output-format", "stream-json",
                "--verbose", "--include-partial-messages", "--permission-prompt-tool", "stdio",
                "--resume" if proc.resumed else "--session-id", proc.session,
                "--permission-mode", self.config.agent.turn_mode,    # every turn's, whatever started it
                "--settings", settings, "--append-system-prompt", prompt,
                "--tools", ",".join(agentrules.SCOUT_TOOLS if proc.scout else agentrules.AGENT_TOOLS),
                *agentrules.DECLARED, *chosen]

    def _env(self, proc):
        path = [*self.config.agent.path, os.environ.get("PATH", "")]
        return {**os.environ, "PATH": ":".join(p for p in path if p), "HK_CASE": str(proc.case_id), "HK_AGENT": "1",
                "HK_SOCKET": str(self.config.socket), "HK_TOKEN_FILE": str(self.config.cli_token),
                **({"BASH_DEFAULT_TIMEOUT_MS": SCOUT_BASH_TIMEOUT_MS} if proc.scout else {})}

    def _launch(self, proc, now):
        """Starts the claimed process and writes its first line; what is told before its first `init` waits in the
        outbox (`_flush`). Its words go to the row first (`_hold_words`), so a hard kill in its start-up keeps them. A
        process that can't start is a failure line, like one that dies at once: `ask` still answers with its case. One
        the daemon's stop caught never ran, and its words wait for the next start."""
        if self._stopping():
            self._hold_words(proc, False)
            return
        self._hold_words(proc, True)    # its words are in the row before the first line is written, outside write_lock
        entry = proc.unseen[0]    # the first line's place, read before the reader starts: an `init` takes it from there
        try:
            ours, words = self._first_texts(proc, now)
            argv = self._argv(proc)
            cwd = self.config.agent_cwd
            Path(cwd).mkdir(parents=True, exist_ok=True)
            with self._lock:
                quiet = str(proc.case_id) in self._episodes()    # a retry in an out-of-limit episode: its one line is out
            if not quiet:
                self._say(proc, "agent", "started")
            popen = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     bufsize=0, cwd=cwd, env=self._env(proc), start_new_session=True)
        except Exception as e:
            # a file only the scout reads stops only the scout's turn: no outage. One every turn reads is the outage
            scout_file = proc.scout and isinstance(e, agentrules.RulesError) and not self.off_reason()
            self._abandon(proc, "couldn't start Claude Code: %s" % e, outage=not scout_file)
            return
        name = "hk-agent-%d" % proc.case_id
        proc.reader = threading.Thread(target=self._read, args=(proc,), name=name, daemon=True)
        proc.stderr_reader = threading.Thread(target=self._read_stderr, args=(proc,), name=name, daemon=True)
        failure = None
        with proc.write_lock:    # held until the first line is out, so nothing overtakes it; the reader's end waits too
            proc.popen, proc.stdin = popen, popen.stdin
            caught = self._stopping()    # and close() may have looked before this process existed
            if not caught:
                try:
                    proc.stderr_reader.start()
                    proc.reader.start()
                except Exception as e:    # no thread to be had
                    failure = e
                else:
                    if proc.stop_at is None:    # only this one line: the words told meanwhile go at the first `init`
                        # Ours before a person's words: `shouldQuery` false appends it and starts no turn, and Claude
                        # Code merges it into the next line, theirs, which starts one. So the two are one place in
                        # `unseen`, the words', and a line of ours that goes alone starts the turn itself. Claude reads
                        # the two as one message, so ours then says where it ends (OURS_END). A quoted log line with
                        # the same words can't pass for it: what others wrote stands between DATA markers, and
                        # OURS_END comes after the last of them.
                        stamp = _stamp(proc, entry)
                        if ours and words:
                            ours = _joined(ours, agentrules.OURS_END)
                            self._write(proc, {**_user_line(ours, proc.session, str(uuid.uuid4()), person=False),
                                               "shouldQuery": False})
                        if not self._write(proc, _user_line(words or ours, proc.session, stamp, person=bool(words))):
                            proc.stamps.pop(stamp)
                    else:    # a Stop came during the Popen: no message, so it has nothing to do but leave
                        self._drop_stdin(proc)
        if caught or failure is not None:
            self._discard(proc, popen)
        if caught:
            self._hold_words(proc, False)
        elif failure is not None:
            self._abandon(proc, "couldn't start Claude Code: %s" % failure)

    def _discard(self, proc, popen):
        """A process nobody will read: ended, reaped, its pipes closed (a started stderr reader closes its own)."""
        try:
            os.killpg(popen.pid, signal.SIGKILL)
        except OSError:
            pass
        popen.wait()
        self._drop_stdin(proc)
        popen.stdout.close()
        if proc.stderr_reader.ident is None:
            popen.stderr.close()

    def _hold_words(self, proc, began):
        """What a stop of this process leaves. What it was given that it may not have taken (`unseen`, which an `init`
        or a `result` takes from as `_Process` says), and whatever never reached it, go to `agent_held` with their typed
        flag, before anything held already: the next start sends them again, and a repeat is better than a loss. This
        runs at the daemon's stop, and before that when the process is launched (the words that start it, before its
        first line is written), each time a word is told to the live process and each time an `init` or a `result`
        takes some of them by `_Process`'s rules (`kept`), so a daemon killed outright (SIGKILL or an OOM kill) leaves
        the row what a stop would. Only the few statements from `_claim` to `_launch` leave a spawn's words in memory alone. That copy is the whole of a `running` or `waiting` row's `agent_held`
        (`_own_row`): such a row holds no words of its own, and a close or a Stop takes the copy away. At the daemon's
        stop, a process that began leaves its state as it is, for the next start to continue, unless its end then writes
        `closing`/`ok` (`_finish`: `over` set and no Stop). One that never did (`began` False) is no turn to
        continue: it leaves the table and its row goes back to `queued`, a new session that never began unkept, so the
        words start as themselves. A user's Stop in the same moment has dropped them. A store that fails costs the
        words, never the caller: this runs where a closed store is possible."""
        try:
            with self._lock:
                if not began:
                    if self._procs.get(proc.case_id) is not proc:
                        return
                    del self._procs[proc.case_id]
                if proc.dropped:
                    return
                case = self._case(proc.case_id)
                copy = case["agent_state"] in LIVE_STATES
                outbox = tuple(proc.outbox)    # first: the reader and a flush change both under no lock of ours
                unseen = tuple(proc.unseen)
                if began and not (any(w for w, _ in unseen) or outbox):    # the first message's place may be empty
                    if copy and case["agent_held"]:    # the CLI took what the copy held
                        self.store.update_case(proc.case_id, agent_held=None)
                    proc.kept = False
                    return
                held = None if copy else _held_of(case)
                told = _left(proc, unseen, held, goes_on=began or proc.scout, outbox=outbox)
                fields = {"agent_held": _held_text(told, held["at"] if held else proc.started)}
                if not began:
                    fields["agent_state"] = "queued"
                    if not proc.resumed:
                        fields["agent_session"] = ""
                self.store.update_case(proc.case_id, **fields)
                proc.kept = began and copy
        except Exception as e:
            self._log("holding case %d's words" % proc.case_id, e)

    def _abandon(self, proc, line, *, ran=False, outage=True):
        """The process never ran (`ran` False: a new session never began, so it isn't kept), or its end couldn't be
        handled (`ran`): the case goes `idle` and `failed`, its prompts are void, and the words Claude was given and
        never answered (`ran` False: all of them; else what is unseen or in the outbox) wait in `agent_held` for the next
        message. Nothing retries. The line and the prompts come first, while the process is still in the table, so a
        message meanwhile lands in its outbox; then one lock block takes the process out, reads the words and writes
        the row, so none can be lost or overwrite a new spawn. A store that fails still can't wedge the case: the
        process leaves the table before anything is written. While the daemon stops, nothing here applies: the next
        start decides. `outage` False: a file the rules need can't be read (`[scout] notes`), which is no outage of Claude
        Code: the case fails, and the note pick-ups and the "failing" push are left alone."""
        if self._stopping():
            self._hold_words(proc, ran)
            return
        with self._lock:
            if self._procs.get(proc.case_id) is not proc:    # the end got further than this
                return
        try:
            if line:
                self._say(proc, "agent", line)
            self._void_prompts(proc)
        except Exception as e:
            self._log("closing case %d's process" % proc.case_id, e)
        with self._lock:
            if self._procs.get(proc.case_id) is not proc:
                return
            del self._procs[proc.case_id]
            for id in [id for id, asked in self._asked.items() if asked["proc"] is proc]:
                del self._asked[id]    # even when the store couldn't void the row: nothing can answer for it now
            case = _own_row(self._case(proc.case_id))
            held = _held_of(case)
            if ran and proc.saw_init:    # as `_finish`: what it started may have been read, what it never started not
                began, never = _started(proc, proc.unseen)
                given = [*_unproved(_no_carry_on(began)), *_no_carry_on(never)]
            else:
                given = _no_carry_on(proc.unseen if ran else [(w, proc.typed) for w in proc.sent])
            told = _left(proc, given, held)
            fields = {"agent_state": "idle", "agent_last": "failed", "agent_continued": 0, **OVER,
                      "agent_held": _held_text(told, held["at"] if held else self.clock()) if told else None}
            if not (ran or proc.resumed):
                fields["agent_session"] = ""
            self._forget_push(proc.case_id)    # nothing is tried again: the episode, if any, is over
            self.store.update_case(proc.case_id, **fields)
            now = self.clock()    # a Stop (`dropped`) cleared whose turn it was, and was there to see it
            outage = outage and not proc.dropped and self._note_failure(case, now)
        if self._wants_result(case, now) and not proc.dropped:
            self._push_result(case, "failed")
        if outage:    # a different push: the first note to fail in an outage says that all the others wait
            self._push_failing(proc.case_id)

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
        """What waits in the outbox, in order, each line with its uuid. A line leaves it only once written, so `_finish`
        finds what didn't get through (a process that ends before its first `init` hands it all over). Nothing is
        written before the process's first `init` (`_on_system` flushes then): the CLI holds only the first message
        until then, so a Stop's plain interrupt leaves no follow-up queued in it to run, and the words told meanwhile
        are named as never written. Nor once a Stop has dropped the words: a line after the interrupt would be a turn
        of its own."""
        with proc.write_lock:
            while proc.stdin is not None and proc.outbox and proc.saw_init and not proc.dropped:
                text, typed = proc.outbox[0]
                seen = (text, _typed_to(proc, typed))
                # before the write, so the `init` or `result` the CLI sends after it finds the entry in `unseen`, where
                # both rules act (the reader takes no lock over `unseen`). A silent CLI's `result` of a turn read
                # between the append and the write clears it too, as it clears every word in `unseen`, so the word is
                # not held: that CLI's known limitation
                # (docs/limitations.md, "A reply can be lost if Claude Code is killed outright...", its last part)
                proc.unseen.append(seen)
                stamp = _stamp(proc, seen)    # a `started` finds its line through `stamps`, set before the write
                shown = scrub.redact(text, self.config.secrets())
                if not self._write(proc, _user_line(shown, proc.session, stamp,    # whose it is: as `_first_texts` says
                                                    person=bool(agentrules.turns_part(shown)[1]))):
                    proc.stamps.pop(stamp)
                    try:    # it never got through; the reader, which takes no lock, may have cleared it
                        if proc.unseen[-1] is seen:
                            proc.unseen.pop()
                    except IndexError:
                        pass
                    return
                proc.outbox.popleft()
                proc.sent.append(text)

    def _close_stdin(self, proc):
        """Write and then close loses nothing: the CLI still takes what was queued. Before the first `init` nothing is
        written (`_flush`), and the outbox goes to `_finish` with the process's end."""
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
        a long line nor an event in a shape nobody expected."""
        try:
            # readline on the unbuffered pipe itself would read one byte per call
            with io.BufferedReader(proc.popen.stdout, 1 << 16) as stream:
                while raw := stream.readline():    # no length cap: every line is a message, and none was ever near 8 MiB
                    self._line(proc, stream, raw)
        except Exception as e:    # the pipe itself failed: the process is as good as gone
            self._log("reading case %d's pipe" % proc.case_id, e)
        try:
            self._finish(proc)
        except Exception as e:
            self._log("ending case %d's process" % proc.case_id, e)
            try:
                self._abandon(proc, None, ran=True)    # the table must not keep it
            except Exception as e:
                self._log("freeing case %d" % proc.case_id, e)

    def _line(self, proc, stream, raw):
        try:
            try:
                event = json.loads(raw.decode(errors="replace"))
            except (ValueError, RecursionError):    # noise; only the parse is excused
                return
            if isinstance(event, dict):
                self._on_event(proc, event)
        except Exception as e:    # one event never ends the conversation
            self._log("reading case %d's stream" % proc.case_id, e)

    def _read_stderr(self, proc):
        with proc.popen.stderr as stream:
            while chunk := stream.read(1 << 16):
                proc.stderr = (proc.stderr + chunk)[-self.STDERR_KEEP:]

    def _say(self, proc, kind, text, detail=None, *, cut=False):
        """A line on the case, none while the daemon stops, except a tool the stop cut (`cut`): that happened, and the
        next start's story needs it. A store already closed takes no line then."""
        stopping = self._stopping()
        if stopping and not cut:
            return
        try:
            self.cases.add_agent_line(proc.case_id, self.clock(), kind, text, detail)
        except sqlite3.ProgrammingError:
            if not stopping:
                raise

    def _on_event(self, proc, event):
        """Only what is listed here is read, by `.get`; the stream is full of other things. A subagent's events aren't
        the conversation: its parent's Agent tool line and result are. A stop skips every handler but a `user` event's,
        so what the process's end needs is done ahead of that check: the words a frame proves taken leave `unseen`, and
        an `init` clears `over` (once a turn begins, the last result is not the process's last word) and `task_ended`
        (the note of a task's end holds until the next turn begins, whichever turn that is)."""
        kind = event.get("type")
        if kind == "command_lifecycle":    # of our lines (2.1.326, R31): `started`, the CLI took that line into a
            # turn; `queued`, it has that line waiting, and in every probed run it said `started` before the `init`
            # of a turn that line begins (`tells_starts`)
            stamp = event.get("command_uuid")
            entry = proc.stamps.get(stamp) if isinstance(stamp, str) else None
            state = event.get("state")
            if entry is not None and state == "started":
                proc.began.add(id(entry))
            elif entry is not None and state == "queued":
                proc.tells_starts = True
            return
        handler = {"system": self._on_system, "stream_event": self._on_stream, "assistant": self._on_assistant,
                   "user": self._on_user, "result": self._on_result, "control_request": self._on_control,
                   "control_cancel_request": self._on_cancel, "control_response": self._on_answer,
                   "rate_limit_event": self._on_rate_limit}.get(kind) if isinstance(kind, str) else None
        if handler is None or event.get("parent_tool_use_id"):
            return
        # before the stop check: a process that took its words at a stop need not be given them again. A `result`
        # with no `init` before it is a failed --resume, which took none.
        taken = False
        if kind == "system" and event.get("subtype") == "init" or kind == "result" and proc.saw_init:
            if proc.began:    # it says what it started: that leaves, and only that (a word queued at a result stays)
                taken = _take_started(proc)
            elif kind == "result":
                if _ran_a_turn(event):    # a turn's result takes them all; a `--resume`'s empty turn ran none
                    proc.unseen.clear()
                    taken = True
            elif proc.unseen and not proc.tells_starts:
                proc.unseen.popleft()    # the oldest began this turn; a later one is taken only when its result says so
                taken = True
        if taken and proc.kept:
            with self._lock:    # where a close or a Stop takes the copy away
                if proc.kept and self._procs.get(proc.case_id) is proc:
                    self._hold_words(proc, True)    # the row's copy loses what the CLI took
        if kind == "system" and event.get("subtype") == "init":
            proc.over = proc.task_ended = False    # a turn began: counted even when the stop skips its handler
        if not self._stopping() or kind == "user":    # a user event: the tool the stop cut shows how it ended
            handler(proc, event)

    def _on_system(self, proc, event):
        subtype = event.get("subtype")
        if subtype == "permission_denied":
            id = event.get("tool_use_id")
            by = _blocked_by(event)
            name = event.get("tool_name")
            message = event.get("message")
            with self._lock:
                known = id in proc.tools
            name = name if isinstance(name, str) else "tool"
            if not known and isinstance(message, str):    # a subagent's call: its own words say what it was, shown as
                # `_tool_label` shows another tool's field (redacted, cut, then `visible`), so a mark in them can't end
                # the label or fake the reason that follows it
                name = "%s: %s" % (name, visible(self._seen(one_line(message))[:LABEL_MAX]))
            self._blocked(proc, id if isinstance(id, str) else None, name, by, self._why(event))
            return
        failed = None
        with self._lock:
            if subtype == "init":    # a new turn: whatever crossed the last result is being answered
                proc.saw_init = True
                capabilities = event.get("capabilities")
                proc.cancels = isinstance(capabilities, list) and CANCELS in capabilities
                if proc.result is not None and not _good(proc.result) and proc.stop_at is None:
                    failed = proc.result    # the failed turn gets its line; a stop's own result is no failure
                proc.close_at = proc.result = None
            elif subtype == "task_started":    # not the start of a call's run (a foreground Bash call's comes 3 s into
                # it): it records the task's description, where a subagent's prompt finds its name
                if isinstance(event.get("task_id"), str) and isinstance(event.get("description"), str):
                    proc.subagents[event["task_id"]] = event["description"]
            elif subtype == "background_tasks_changed":
                tasks = event.get("tasks")
                # ambient ones are watchers and the like, never activity: they may not end by themselves
                tasks = [t for t in tasks if not (isinstance(t, dict) and t.get("ambient"))] \
                    if isinstance(tasks, list) else []
                # a list without a task it had: that task ended, and Claude Code tells the model in a turn of its own
                # after this turn's result, unless a tool result of this turn comes after the end and takes it in
                # (R71 probe: a Bash call's result, the only fold logged). The reader doesn't look for that tool
                # result: an end it took in is noted all the same
                proc.task_ended = proc.task_ended or any(t not in tasks for t in proc.tasks)
                proc.tasks = tasks
                self._arm_close(proc)
        if subtype == "init":    # what was told before the first one is written now, behind the turn it starts
            self._flush(proc)
        if failed is not None:
            self._say(proc, "agent", result_words(failed).strip() or "the turn failed (%s)" % failed.get("subtype"))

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
                with self._lock:    # `started`: the age the page shows is how long the call has run, from here, or
                    # from the end of the prompt that held it (`_prompt_over`)
                    proc.tools[block.get("id")] = {"text": self._tool_label(block.get("name"), block.get("input")),
                                                   "started": self.clock()}

    def _why_of(self, text):
        """The first line with words in it, outside any fence (a chart's or code's lines are none), without its marks of bold
        and code (_plain_line), cut at a word: every client shows it as plain text. The cut comes after the redaction, so it can't leave half a secret that no pattern matches."""
        for line in prose(scrub.redact(clean_text(text), self.config.secrets())).splitlines():
            words = one_line(_plain_line(line))
            if words:
                return cut_words(words, WHY_MAX)
        return ""

    def _tool_label(self, name, tool_input):
        """`Bash: <command>`, `<Tool>: <what it works on>` cut after redaction, or the tool's name; what is shown is
        redacted first and then goes through `visible`, so a bidi mark or a look-alike reads as the escape it is in the
        only record of what ran, and a tab or a non-ASCII letter beside a secret can't hide it from the scrubber."""
        name = name if isinstance(name, str) else "tool"
        fields = tool_input if isinstance(tool_input, dict) else {}
        if name == "Bash" and isinstance(fields.get("command"), str):
            return "Bash: %s" % visible(scrub.redact(clean_text(fields["command"]), self.config.secrets()))
        for field in LABEL_FIELDS:
            value = fields.get(field)
            if isinstance(value, str) and value:
                return "%s: %s" % (name, visible(scrub.redact(clean_text(value), self.config.secrets())[:LABEL_MAX]))
        return name

    def _on_user(self, proc, event):
        for block in _blocks(event):
            if block.get("type") != "tool_result":    # a text block is never a result: an interrupt sends one
                continue
            id = block.get("tool_use_id")
            output = _output_of(block.get("content"))
            failed = block.get("is_error") is True
            with self._lock:
                tool = proc.tools.get(id) if isinstance(id, str) else None
                if tool is None:
                    continue
                if failed and _refusal_of(output):    # the result's permission_denials says whether it was refused
                    tool["output"] = output
                    continue
                del proc.tools[id]
                if not self._stopping():
                    self._arm_close(proc)
            self._say(proc, "claude-tool", tool["text"], output, cut=True)

    def _tools_end(self, proc, *, stopping=False):
        """A tool with no result by the turn's end still gets its line. So does one whose line was kept back, and only
        that one when the daemon stops (`stopping`, at the process's end): no `result` is read then that could name it,
        while a tool with no result is part of the turn the next start carries on."""
        with self._lock:
            tools = list(proc.tools.values())
            proc.tools = {}
        for tool in tools:
            if not stopping or "output" in tool:
                self._say(proc, "claude-tool", tool["text"], tool.get("output", NO_OUTPUT), cut=stopping)

    def _on_result(self, proc, event):
        """A turn's end. `over` is set here, behind the stop check as every handler but a `user` event's is: a result
        read while the daemon stops doesn't count, since the text of its turn read during the stop never reached the
        case (`_say` writes only a cut tool's line then). The next start carries it on, once: it sends the restart note,
        and the case gets Claude's reply to it. Every good result with `num_turns` 0 in the probes' logs (27, R71's and
        R73's) was the empty turn a `--resume` begins with after a stop that left a background task with no end in
        its transcript, which answers no word of ours; a failed `--resume`'s error result has 0 too. So a result that
        ran no model turn sets no `over` and resets no `agent_continued` (`_finish` still reads it as a good end when
        Claude Code dies by itself right after it, outside a daemon's stop), and until the CLI has said `started` for a
        line of ours `_on_event` takes no word at it (`_Process`: after that, any result takes the lines the CLI
        started). A result without the key counts as a turn."""
        turn = _ran_a_turn(event)
        with self._lock:    # first: a store that fails on a line below must not lose the result, or stdin never closes
            proc.result = event
            if turn:
                # a task still running, or one that ended in this turn, can start a turn of its own after this result
                proc.over = _good(event) and not proc.tasks and not proc.task_ended
            proc.live_text = ""
            if proc.closed_at is not None:    # a turn that crossed the close: its exit is waited for from here
                proc.closed_at, proc.termed = self.clock(), False
        try:
            self._denials(proc, event)
            self._tools_end(proc)
        except Exception as e:
            self._log("the lines of a result", e)
        with self._lock:
            self._arm_close(proc)
            stopping = proc.stop_at is not None
        if stopping:    # the interrupt has been answered: nothing is left for stdin to carry but its end
            self._close_stdin(proc)
        if turn and _good(event):    # the turn is done: the next restart may continue a new one. An error result isn't.
            self.store.update_case(proc.case_id, agent_continued=0)

    def _arm_close(self, proc):
        """Under the lock: the grace starts when a turn has ended and nothing can still need stdin; a background task
        or an open prompt keeps it open. A task's end usually starts a turn of its own, whose init
        cancels this."""
        if proc.tasks:
            proc.close_at = None
        elif proc.result is not None and proc.stdin is not None and not self.store.open_prompts(proc.case_id):
            proc.close_at = self.clock() + self.CLOSE_GRACE_S

    def _on_answer(self, proc, event):
        """A `control_response`: only the answer to the Stop's interrupt is read, for the uuids Claude Code says it
        cancelled, a list of strings or nothing (`_stop_process`)."""
        response = event.get("response")
        if not isinstance(response, dict) or proc.interrupt_id is None \
                or response.get("request_id") != proc.interrupt_id:
            return
        said = response.get("response")
        cancelled = said.get("cancelled") if isinstance(said, dict) else None
        if isinstance(cancelled, list) and all(isinstance(stamp, str) for stamp in cancelled):
            proc.cancelled = frozenset(cancelled)
        proc.answered.set()

    def _on_control(self, proc, event):
        """A `can_use_tool` is a prompt. Any other request gets an error answer, or the turn would hang."""
        request = event.get("request") if isinstance(event.get("request"), dict) else {}
        subtype = request.get("subtype")
        if subtype == "can_use_tool":
            self._note("a can_use_tool request carries the keys: %s" % key_names(request))
            try:
                self._open_prompt(proc, event.get("request_id"), request)
            except Exception as e:    # a prompt that was never recorded can't be answered by anyone: deny it, or it hangs
                self._log("opening a prompt", e)
                with self._lock:
                    recorded = any(a["proc"] is proc and a["request_id"] == event.get("request_id")
                                   for a in self._asked.values())
                if not recorded:
                    with proc.write_lock:
                        self._write(proc, {"type": "control_response", "response": {
                            "subtype": "success", "request_id": event.get("request_id"),
                            "response": {"behavior": "deny", "message": "housekeepd could not record this request"}}})
            return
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

    def _daemon_stopping(self, proc, code):
        """Whether the daemon is stopping, asked before anything else on every exit. The unit's SIGTERM can reach
        the child a moment before the daemon's stop event is set, so a process that didn't end by itself gets
        STOP_WAIT_S for the event to show. Ending by itself is a `result` followed by the exit stdin's end gives (0, or 1
        after an error result): the code only buys the wait, and decides nothing."""
        if self._stop is not None and not (proc.result is not None and code in (0, 1)):
            self._stop.wait(self.STOP_WAIT_S)
        return self._stopping()

    def _finish(self, proc):
        """The process is gone. Held words and whatever never got through (the outbox: words told before the process's
        first `init`, which is when they are written, so a process that dies without one hands them on) start `--resume`
        at once, even after a failed start; a
        good or stopped turn goes idle; a failed one the limit refused waits for its reset; a session that isn't there
        starts over once with the evidence and every word it was given; anything else is a failure line, and nothing else
        retries by itself: words written and not proved taken go with whatever does start, or wait in `agent_held` for
        the next message. While the daemon stops, none of that: the words are held, a tool's line kept back for a
        result's permission_denials is written (no result is read any more), and the row stays for the next start,
        which continues the turn, unless the reader saw the last turn end well (`over`) and no Stop came. Then the end
        writes `closing`/`ok`, which the next start reads as a turn that was over. Only the end can say so: a live CLI
        can start another turn by itself (a word queued at the result, a background task's own turn), and only now has
        the reader read the pipe to its end."""
        code = proc.popen.wait()
        proc.stderr_reader.join(STDERR_WAIT_S)
        self._drop_stdin(proc)    # from here no one flushes this outbox, and a message still reaches it until below
        if self._daemon_stopping(proc, code):
            self._hold_words(proc, True)
            with self._lock:    # where a Stop writes its own word. After the words, which read the row's state. A write
                # that fails costs one carry-on of a finished turn (`_read` logs it), never a turn
                if proc.over and proc.stop_at is None:
                    self.store.update_case(proc.case_id, agent_state="closing", agent_last="ok")
            self._tools_end(proc, stopping=True)    # a line kept back for a result's permission_denials, read no more
            return
        self._void_prompts(proc)
        self._tools_end(proc)
        now = self.clock()
        stopped = proc.stop_at is not None
        missing = not stopped and self._session_missing(proc)
        good = proc.result is not None and _good(proc.result)
        limited = not (good or missing or stopped) and proc.limit is not None and proc.limit["status"] == "rejected"
        resume_at = None
        # what is still unseen came after a result that closed a turn: that result proves nothing of it, so it starts a turn
        # of its own. `limited` alone proves no turn closed: it needs a result after an `init`, as `good` does, and a retry
        # resumes the session, which has what the CLI took; what it says it never started goes as its outbox does. On any
        # other end nothing retries for it: it goes along with whatever does start, or waits for the next message
        closed_a_turn = proc.saw_init and proc.result is not None and (good or limited)
        began, never = _started(proc, proc.unseen)
        if closed_a_turn or not (limited or proc.saw_init):
            began, never = (), proc.unseen
        elif limited:
            began = ()
        # it took the first word, so what it started since may have been read: held untyped, with a caution
        caution = _unproved(_no_carry_on(began))
        unseen = [*caution, *(u for u in _no_carry_on(never) if u[0])]
        if limited:
            resume_at = self._retry_at(proc.limit, now)
            with self._lock:
                waiting = proc.outbox or unseen or _own_row(self._case(proc.case_id))["agent_held"]
                quiet = str(proc.case_id) in self._episodes()    # a retry: the episode has its line already
            if not (waiting or quiet):    # before the state, as a failure's line is; words waiting go first and find out
                self._say(proc, "agent", self.limit_words(proc.limit, resume_at))
        elif not (good or missing or stopped):    # before the state, so whoever sees `failed` finds its line
            self._say(proc, "agent", self._failure_words(proc, code))
        if missing:
            self._say(proc, "agent", "the session is gone: starting a new one with the evidence")
        if proc.scout and good and proc.stop_at is None:    # whatever waits: words after it aren't its turn. First, and
            try:    # under no lock: no row says idle with a good look open, and a spawn below starts after the summary
                self.cases.close_scout(proc.case_id, now)
            except Exception as e:    # it closes `failed` at the next `at`; a spawn still has to start
                self._log("closing scout case %d" % proc.case_id, e)
        spawn = None
        push = outage = kept = False
        result_of = None    # the row and the word, when this turn's end pushes its result
        with self._lock:
            del self._procs[proc.case_id]
            if proc.stop_at is not None:    # a Stop that came while the lines above were written still beats both
                missing = limited = False
            if not missing:    # this turn is over, so a restart counts from the next one; a session started over is
                fields = {"agent_continued": 0}    # still the turn that the restart cut
                if not (proc.resumed or proc.saw_init or proc.result):    # as `_abandon`: a session that never began is none
                    fields["agent_session"] = ""
                self.store.update_case(proc.case_id, **fields)
            case = _own_row(self._case(proc.case_id))
            held = _held_of(case)
            told = _left(proc, () if missing else unseen, held, goes_on=missing)    # the new session carries on this one
            typed = any(t for _, t in told)
            words = _joined(*(w for w, _ in told))
            if missing:
                # a person's word that waited in the outbox for an init that never came marks the turn typed (`_Process.typed`),
                # though `goes_on` made it the look's, so the look stays a look: `typed` says which of the two the turn is,
                # `person` whether a person typed into it
                person = typed or proc.typed or any(t for _, t in proc.outbox)
                spawn = self._claim(case, words, typed=person, fresh=True, scout=proc.scout and not typed)
                spawn.sent = [*proc.sent, words]
                # the old process took none of its words, so they all lead the one first line; its one `init` takes that
                # line whole, so they are one entry here (as in `_after_restart`), never one per message: a copy that
                # kept the later ones past the init would send a word Claude had read again after a hard kill
                carried = [u for u in (*proc.unseen, *spawn.unseen) if u[0]]
                spawn.unseen = deque([(_joined(*(w for w, _ in carried)), any(t for _, t in carried))])
                spawn.no_words = proc.no_words and not typed
            elif told and (closed_a_turn or proc.outbox or held or limited):
                spawn = self._admit(case, words, typed, now)
            elif limited:
                self.store.update_case(proc.case_id, agent_state="limited", agent_last="limited",
                                       agent_resume_at=resume_at, agent_held=None)
                push = self._claim_push(proc.case_id, proc.limit["resets_at"], case["agent_asked_at"] is not None)
            else:
                last = "stopped" if proc.stop_at is not None else "ok" if good else "failed"
                self.store.update_case(proc.case_id, agent_state="idle", agent_last=last, **OVER,
                                       agent_held=_held_text(told, now) if told else None)
                kept = bool(told)
                self._forget_push(proc.case_id)
                if last == "ok" and self.store.meta_get(FAILING_KEY):
                    self.store.meta_set(FAILING_KEY, "")    # it works again
                outage = last == "failed" and self._note_failure(case, now)
                if self._wants_result(case, now) and last != "stopped":    # a stop has said so already
                    result_of = (case, last)
        if kept:    # the words wait for the next message, and nothing else says so
            self._say(proc, "agent", agentrules.kept_words_line(bool(caution)))
        if push:
            self._push(proc.case_id, "Claude is out of limit", self._when(proc.limit["resets_at"], resume_at))
        if result_of is not None:
            self._push_result(*result_of)
        if outage:
            self._push_failing(proc.case_id)
        if spawn is not None:
            self._launch(spawn, now)

    # -- what the page and hk read -------------------------------------------------------------------------------

    def _prompts(self, case_id=None, cut=False):
        """What every client shows of the open prompts. What would run goes through `visible`, so a character the eye
        can't read as it runs shows as an escape, and `mark` says so (or is empty). `cut`, for the status that every
        client polls, cuts `shown` to SHOWN_MAX characters and says so (`cut`): a case's detail carries the whole of it.
        `differs`: the door changes what would run, so it can't be allowed, and `allow_why` (for a command or a plan;
        "" otherwise) is the server's words for why, the same on every client. `why` is the line that says why Claude
        Code asked (`why_line`), which every client shows as it comes. A plan's and a question's `shown`, the case's
        `title` and what clients draw of each question (`_questions_view`) have their characters of blocks.BIDI written
        out as escapes (`bidi_escaped`), as `tool`, `description`, `subagent` and `why` have where they are stored, so
        every client draws the words as sent and none reads one reversed or hidden. A separator in the title is written
        out before the title is made one line, as it is in a tool's name and a description, and not turned into a
        space. A description is one line, as stored."""
        views, open_prompts = [], self.store.open_prompts(case_id)
        if case_id is None:    # the status sees every open prompt: the memo keeps those and no others
            self._differs_memo = {p["id"]: self._differs_memo[p["id"]] for p in open_prompts
                                  if p["id"] in self._differs_memo}
        for p in open_prompts:
            text = p["shown"]
            if p["kind"] == "tool":
                shown = visible(text)
                marked = shown != text
            else:    # a plan and a question's words are read, not run: only what draws them reversed or hidden is escaped
                shown, marked = bidi_escaped(text), False
            differs = self._differs(p, text)
            over = cut and len(shown) > SHOWN_MAX
            case = self._case(p["case_id"])
            views.append({"id": p["id"], "case": p["case_id"], "host": case["host"],
                          "title": one_line(bidi_escaped(self._seen(case["title"] or "")))[:LABEL_MAX],
                          "kind": p["kind"], "tool": p["tool"], "say": _say_of(p["kind"], p["tool"], self._here),
                          "shown": shown[:SHOWN_MAX] if over else shown, "cut": over, "differs": differs,
                          "allow_why": ALLOW_WHY if differs and p["kind"] != "question" else "",
                          "description": p["description"], "subagent": p["subagent"], "why": why_line(p["kind"], p["why"]),
                          "questions": _questions_view(p["questions"]), "opened": p["opened"],
                          "mark": ESCAPED_MARK if marked else ""})
        return views

    def _live(self, case_id):
        """The block being written and the running tool, scrubbed as they are shipped; None when there is neither."""
        with self._lock:
            proc = self._procs.get(case_id)
            if proc is None:
                return None
            text = proc.live_text
            # a prompt waiting for one of its tools blocks the turn: nothing is running, whatever comes next
            blocked = any(a["proc"] is proc and a["tool_use_id"] in proc.tools for a in self._asked.values())
            going = [(k, t) for k, t in proc.tools.items() if "output" not in t]
            tool = {**going[-1][1], "id": going[-1][0]} if going and not blocked else None    # the id names the call
        if not text and tool is None:
            return None
        known = self.config.secrets()
        if tool is not None:
            tool["text"] = scrub.redact(clean_text(tool["text"]), known)
        return {"text": scrub.redact(clean_text(text), known), "tool": tool}

    def _working(self, case):
        """A turn is running and no prompt, text or tool says so: its first seconds, and the silence between events."""
        with self._lock:
            proc = self._procs.get(case["id"])
            turn = proc is not None and proc.result is None and proc.stop_at is None
        return turn and case.get("agent_state") == "running" and not self.store.open_prompts(case["id"])

    def _helpers(self, case_id):
        """The subagents the case's turn has at work, in the words every client shows as they come: `2 subagents at work:
        Check the DNS records · Read the web log`, "" with none. Who is at work is the hook's word (`at_work`), the one the
        turn's chip counts by: the stream doesn't tell one that waits on its own background command from one that is done.
        What each does is Claude's own description of its task, in the order they began. It is a field of its own, as they
        run on after the main turn's words are out, and beside a command of its own. Nothing is kept: a process that ended
        has none, and neither has a restarted daemon's new one."""
        with self._lock:
            proc = self._procs.get(case_id)
            if proc is None:
                return ""
            session, tasks = proc.session, dict(proc.subagents)
        ids = self.at_work(session)
        if not ids:
            return ""
        doing = [one_line(bidi_escaped(self._seen(words)))[:LABEL_MAX] for id, words in tasks.items() if id in ids]
        return "%d subagent%s at work" % (len(ids), "" if len(ids) == 1 else "s") + (
            ": " + " · ".join(filter(None, doing)) if any(doing) else "")

    def view(self, case, cut=False):
        """The `agent` part of a case's detail. `resume_cmd` is built here and nowhere else, and is empty while a turn's
        process has the session: run then, it would be a second writer of one conversation, and a later resume could miss
        what one of them wrote. `cut` is a detail polled with `after`: its prompts are cut like the status's; whoever
        reads one fetches the detail whole."""
        why = self.off_reason()
        session = case.get("agent_session") or ""
        limit, limit_text = self._limit_part(case)
        idle = case.get("agent_state") not in (*LIVE_STATES, "closing")
        resume = "cd %s && claude --resume %s" % (shlex.quote(str(self.config.agent_cwd)), session) if session and idle \
            else ""
        live = self._live(case["id"])
        return {"enabled": not why, "why": why, "state": case.get("agent_state") or "", "session": session,
                "resume_cmd": resume, "prompts": self._prompts(case["id"], cut),
                "live": live, "working": WORKING if live is None and self._working(case) else "",
                "helpers": self._helpers(case["id"]),
                "limit": limit, "limit_text": limit_text, "resume_at": case.get("agent_resume_at"),
                "last": case.get("agent_last") or ""}

    def turn_sessions(self):
        """{case id: Claude session id} of every process the runner has, in the order they were claimed (`_procs` is a
        dict, and a claim adds its case at the end; a process that ends and starts again in one step is claimed again,
        so it goes last): the sessions the status's list of the user's Claude Code sessions leaves out, as housekeepd's
        own, and the order the page's chips keep (sessions.status_part)."""
        with self._lock:
            return {cid: proc.session for cid, proc in self._procs.items()}

    def status_part(self):
        """The `agent` part of the status, which every client polls: its prompts' `shown` is cut."""
        why = self.off_reason()
        with self._lock:
            running = sorted(self._procs)
        limit, limit_text = self._limit_part()
        return {"enabled": not why, "why": why, "running": running, "prompts": self._prompts(cut=True),
                "limit": limit, "limit_text": limit_text}

"""Helper shipped with every housekeepd tool (Python 3.9; standard library only).

A tool builds a Report and prints it: markdown, then the status blocks, one metrics block and one action
block per action. Put untrusted text (journal lines, process names) in log(), never in md().

Status blocks: a plain `status` block for card findings, then one block per distinct (kind, hold, known, again, group)
given to status(), its fence info carrying them: ```status security known=warn, ```status hog hold=1800s. kind says what
the finding is (security, hog or detector), apart from how bad it is; hold is how long the condition must last before it
counts; known is how a known (baseline) item shows (a level, or hide); again is how an item seen before shows when it
is back with no open security finding (a level, or hide, the default); group=(key, words) makes security findings one
finding, one case and one push, each keeping its own key: the block carries the bare word `group`, and its first line,
the head, gives the key and words. Command lines go through mask_cmdline().

"I could not look at this key": unknown(key, text) prints `unknown [<key>] <text>` in the plain status block, for a key
whose read failed while the rest of the run stands (a mount that did not answer). It is no finding: housekeepd leaves
that key's open finding as it is (no miss counted, nothing closed, and a Resolve check on it answers the state
`unknown`, "<tool> on <host> could not tell: <text>"), opens nothing for it, and counts every other finding of the run
as on any whole run. A finding the run prints under the same key is that finding, and the line is ignored for it. The
key is a finding's own; where the tool can't name what it could not look at, `<prefix>:*/*` stands for every key of
that prefix with a `/` after it (`tunnel:*/*`, every target's key), and nothing else in a key is a pattern. A security
group's key holds the group's row and its members, those the run did not print among them, also when it prints some
(the group then shows what was printed); the key of one member holds nothing, and no shipped tool prints `unknown` for a
member.

"Nothing here needs reading": quiet() prints an empty ```status quiet block, which draws nothing. It is the tool's word on
this run: every part of the card's text says that all is well, and nothing in it is a value someone looks for or a thing
that was not asked. On a card with several hosts housekeepd then gives the hosts that say so, and have no finding, one line
(`web1, vps: ok`) in place of their sections; the text stays a tap away, and on the host's own dashboard. A card of
measures (temperatures, speeds) never says it. A tool that doesn't say it always shows its text.

A `detail` block (detail(text)) is markdown only the detail view shows: the card leaves it out, and a whole run, the
stored detail, hk read and a case's timeline draw it in place, after the findings: a report prints it last, so that the
cut of an output over housekeepd's cap (1 MiB) takes it first. Findings, metrics and card buttons never come from it;
an action inside one draws as it does in a live detail view. A tool that prints its --detail part this way can set
`keep_detail = true` in tool.toml: its scheduled runs then pass --detail, and one run gives both the card and the detail.

An `inventory` block (block("inventory", rows), each row (kind, source, name, version, flags)) is what is on the host:
its rows go to housekeepd's table and never show on the card, but only for the tool named `inventory`: any other
tool's block is dropped, rows and all, with no error. A tool that can't read one of its sources exits 3, so
what that source would have listed doesn't go gone.

Exit codes: 0 when every read the run makes answered, or a read that did not is said in an unknown() line (above).
INCOMPLETE (3) when one of the tool's sources did not answer (a command timed out, a status file could not be read) and
the run can't say which keys it would have decided: print everything else as usual and exit 3, unless the card's readers
raise NoAnswer, which prints one line instead, except for a read made only for a run's notes (see `NoAnswer`).
housekeepd then applies the findings the run printed (new and changed ones count) but closes none for being missing, so
a silent source never "resolves" a problem it would have shown; the housekeepd card names a tool that is often
incomplete. Any other exit fails the run: the card goes grey and keeps its last good output and findings. Where one read
of a run fails, the keys it would decide are known, and it stays failed until someone acts (a mount whose filesystem
does not answer), exit 0 and print unknown() for those keys instead: exit 3 holds every other finding of the card from
closing for as long, and a Resolve check that reads it answers "could not tell" for a finding it did not print, which
suits a source that fails for a run or two, not one that stays failed. Exit 2 means a refused argument
(`hk run --help`): it fails a scheduled run like any other, but a run someone asked for by hand isn't counted as a
failure, since it was answered where it was typed.

Colour: color(level, text) marks a span of card text as {{level:text}} (level ok, note, warn, fail or dim). The page
and the terminal colour it (green, blue, amber, red, muted); pushes and the digest show the bare text. Use it in md()
text and table cells: a value at its own finding's level, never above (no finding: amber at most); normal values plain. Put untrusted text
through cell() first (cell() breaks up "{{" and "}}", so a process name can never open a span): color("warn",
cell(name)). Status lines never carry spans: status() drops the markers and keeps the text. A tool that never calls
color() prints exactly what it printed before.

Bars: bar(93) shows how full something is, 0 to 100, and bar(93, 50) puts a line on it at 50 (what it should have come to by
now), in md() text and table cells. kind="cpu", "memory", "gpu", "disk" or "plan" (what is used of a paid plan) gives it that
kind's colour, the same on every card. Alone in a table's cell it takes the width the other columns leave. Write the number
beside it: pushes, the digest, the model and a status line get no bar."""
import base64
from collections import namedtuple
import contextlib
import datetime
import fcntl
import fnmatch
import http.client
import json
import os
from pathlib import Path
import posixpath
import re
import signal
import socket
import subprocess
import sys
import time
import unicodedata

INCOMPLETE = 3    # the exit when one of the tool's sources did not answer (see above)


class NoAnswer(Exception):
    """A read gave no answer (its command failed or timed out); str() names the read. A reader raises it rather than
    return an empty answer, so no caller can take the silence for "nothing there". The card's `main` catches it once,
    prints one line naming the read and exits INCOMPLETE, with no finding: a finding printed without its button would
    void an open case's fix code (the Updates card). A read made only for a run's notes (the Updates card's; no button
    follows it) is caught by the card itself, which prints the rest and exits INCOMPLETE."""


_LEVELS = {"ok": "ok", "good": "ok", "note": "note", "info": "note", "warn": "warn", "warning": "warn",
           "fail": "fail", "error": "fail", "crit": "fail", "critical": "fail", "bad": "fail"}


_KINDS = {"security": "security", "sec": "security", "hog": "hog", "detector": "detector"}
_HIDE = ("hide", "none", "off")
_UNITS = {}
for _names, _secs in ((("s", "sec", "secs", "second", "seconds"), 1), (("m", "min", "mins", "minute", "minutes"), 60),
                      (("h", "hr", "hrs", "hour", "hours"), 3600), (("d", "day", "days"), 86400),
                      (("w", "wk", "wks", "week", "weeks"), 7 * 86400)):
    _UNITS.update(dict.fromkeys(_names, _secs))
_DURATION = re.compile(r"\s*(\d+(?:\.\d+)?)\s*([a-z]*)\s*")


def seconds(value):
    """A hold or a time span as seconds: a number, or a duration text as tool.toml reads it ('30m', '1h30m', '90')."""
    if isinstance(value, bool):
        raise ValueError("not a duration: %r" % (value,))
    if isinstance(value, (int, float)):
        if not value >= 0 or value == float("inf"):
            raise ValueError("not a duration: %r" % (value,))
        return float(value)
    t = str(value).strip().lower()
    total, pos = 0.0, 0
    while pos < len(t):
        m = _DURATION.match(t, pos)
        if not m or m.end() == pos or (m.group(2) == "" and not (pos == 0 and m.end() == len(t))):
            break
        if m.group(2) and m.group(2) not in _UNITS:
            break
        total += float(m.group(1)) * _UNITS.get(m.group(2), 1)
        pos = m.end()
    if not t or pos != len(t):
        raise ValueError("not a duration: %r (use 1800, 30m, 1h30m)" % (value,))
    return total


def _status_info(kind, hold, known, again, group):
    words = ["status"]
    if kind:
        words.append(kind)
    if hold is not None:
        words.append("hold=%ss" % (int(hold) if hold == int(hold) else repr(hold)))
    if known:
        words.append("known=" + known)
    if again:
        words.append("again=" + again)
    if group:
        words.append("group")
    return " ".join(words)


_SPAN = re.compile(r"\{\{([ \tA-Za-z]+):((?:(?!\{\{)[^\n\r])+?)\}\}")    # a colour span (hkcore/blocks.py SPAN)


def color(level, text):
    """`text` as a colour span for the card: {{level:text}}. level: ok, note, warn, fail or dim (the status synonyms
    such as warning and error work too). The text is made one line and "}}" in it is broken up, so the span always
    closes where it should; empty text gives ""."""
    lv = _span_level(str(level))
    if lv is None:
        raise ValueError("unknown colour level %r (use ok, note, warn, fail or dim)" % (level,))
    t = _unbrace(_one_line(text))
    if t.endswith("}"):    # "x}" + "}}" would close after the first two of the three
        t += " "
    return "{{%s:%s}}" % (lv, t) if t else ""


_BAR = re.compile(r"\{\{[ \t]*bar[ \t]*:[ \t]*-?[0-9]+(?:\.[0-9]+)?[ \t]*(?:/[ \t]*-?[0-9]+(?:\.[0-9]+)?[ \t]*)?"
                  r"(?:[a-z]+[ \t]*)?\}\}[ \t]?", re.I)
#   a bar and the blank after it (hkcore/blocks.py strip_bars)


def bar(value, mark=None, kind=None):
    """A bar that shows `value`, 0 to 100, with a line at `mark` when that is given, in the colour of its `kind`: "cpu",
    "memory", "gpu", "disk" or "plan" (what is used of a paid plan). {{bar:93}}, {{bar:93/50}}, {{bar:93 cpu}}."""
    ends = ["%g" % round(min(100, max(0, n)), 1) for n in (value, mark) if n is not None]
    return "{{bar:%s%s}}" % ("/".join(ends), " " + kind if kind else "")


def _span_level(word):
    w = word.strip().lower()
    return "dim" if w == "dim" else _LEVELS.get(w)


def _strip_spans(text):
    """`text` with each colour span replaced by its text (a marker with an unknown level stays) and without its bars."""
    return _SPAN.sub(lambda m: m.group(2) if _span_level(m.group(1)) else m.group(0), _BAR.sub("", str(text)))


def _unbrace(text):
    """"{{" and "}}" broken up with a space, so text can never open or close a colour span."""
    return re.sub(r"\}(?=\})", "} ", re.sub(r"\{(?=\{)", "{ ", text))


def host():
    return os.environ.get("HK_HOST") or os.uname().nodename


def by_hand():
    """A person asked for this run itself (a typed `hk run`, the page's Tools list): no button, fix code, rule, triage
    or Claude turn did."""
    return os.environ.get("HK_BY_HAND") == "1"


OFF_LIMITS_FILE = "off-limits.txt"    # housekeepd writes the host's list (hosts.toml off_limits) into every tool's tar


def off_limits(path=None):
    """The off-limits path globs: paths a tool must never stat(), statvfs() or scan. housekeepd writes them, from the
    host's off_limits in hosts.toml, to off-limits.txt next to the tool's run (beside this file in the tar); `path`
    reads another file. One glob per line, '#' comments and blank lines ignored, each line stripped and normalised
    (posixpath.normpath), with a leading / added to a line without one. An empty file means no globs. A file that is
    missing or cannot be read raises OSError: the tool fails rather than run without the list."""
    p = Path(path) if path is not None else Path(__file__).with_name(OFF_LIMITS_FILE)
    with open(str(p), encoding="utf-8", errors="surrogateescape") as f:
        text = f.read()
    globs = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        g = posixpath.normpath("/" + line.lstrip("/"))
        if g not in globs:
            globs.append(g)
    return globs


def _parts(path):
    return [c for c in posixpath.normpath("/" + str(path).lstrip("/")).split("/") if c]


def is_off_limits(path, globs):
    """True when `path`, or one of its ancestors, matches one of `globs` component by component (fnmatchcase on
    each component, the same number of components): with /srv/pool*, /srv/pool and /srv/pool_a/x are off-limits,
    /srv is not."""
    parts = _parts(path)
    for g in globs:
        gp = _parts(g)
        if len(gp) <= len(parts) and all(fnmatch.fnmatchcase(c, pat) for c, pat in zip(parts, gp)):
            return True
    return False


def leads_to_off_limits(path, globs):
    """True when `path` matches the leading components of a glob that is longer than it: something below `path`
    may be off-limits, so a scan lists `path` by name instead of starting at it."""
    parts = _parts(path)
    for g in globs:
        gp = _parts(g)
        if len(gp) > len(parts) and all(fnmatch.fnmatchcase(c, pat) for c, pat in zip(parts, gp)):
            return True
    return False


def detail(argv):
    return "--detail" in argv


def args(argv):
    """The key=value pairs in argv (everything else is ignored)."""
    out = {}
    for a in argv:
        if "=" in a and not a.startswith("-"):
            k, v = a.split("=", 1)
            out[k.strip().lower()] = v
    return out


def expected_keys(text):
    """housekeepd's Expected keys from the `expected` parameter: words split on spaces or commas."""
    return set(k for k in re.split(r"[\s,]+", text or "") if k)


def fence_for(body):
    """A backtick fence longer than any backtick run in body, so the body cannot close it."""
    longest = max((len(m) for m in re.findall(r"`+", body)), default=0)
    return "`" * max(3, longest + 1)


def _one_line(text):
    return " ".join(str(text).split())


_NOT_IN_A_FIELD = re.compile("[\\x00-\\x1f\\x7f-\\x9f\\ud800-\\udfff]")    # control characters, and what can't print


_NOT_IN_A_CELL = re.compile("[\\x00-\\x1f\\x7f-\\x9f\\ud800-\\udfff\\s]+")    # _NOT_IN_A_FIELD's, and whitespace
_OPENS_A_BLOCK = re.compile(r"^(``(?=`)|~~(?=~))")    # at the start of a line, at most three spaces in (hkcore/blocks.py)


FIELD_MAX = 400    # characters; a block's field, as hkcore/inventory.py's FIELD_MAX takes it (a test holds them equal)


def _field(value):
    """One tab-separated field: None is empty, and nothing in it can end the field, the row or the output; a long one
    is cut, since the reader drops a whole row for one."""
    return _NOT_IN_A_FIELD.sub(" ", "" if value is None else str(value))[:FIELD_MAX]


class Report:
    def __init__(self):
        self._parts = []      # md / log / chart text, in the order added
        self._details = []    # detail blocks, printed last
        self._findings = {}    # (kind, hold, known, again, group key) -> status lines, in first-use order
        self._heads = {}    # group key -> its words
        self._metrics = []
        self._actions = []
        self._quiet = False

    def md(self, text):
        self._parts.append(str(text).rstrip("\n"))

    def detail(self, text):
        """Markdown for the detail view alone, as a ```detail block (the card leaves it out), printed after everything
        else (`emit`). Its fence is longer than any backtick run in it, so a `log` or table inside stays inside."""
        body = str(text).strip("\n")
        if body.strip():
            fence = fence_for(body)
            self._details.append("%sdetail\n%s\n%s" % (fence, body, fence))

    def status(self, level, text, key=None, kind=None, hold=None, known=None, again=None, group=None):
        """A finding. kind: security (or sec), hog or detector; none for a card finding. hold: seconds or a
        duration text ('30m'). known: a level or hide, for a baseline item already known. again: a level or hide, for
        an item seen before that is back with no open security finding (default: what `known` says). group: (key,
        words), for a security finding only: every finding of that key shows as one, `<n> <words>` or, alone, its own
        text, and each keeps its own key. The parser judges the group's key: a bad one reads as plain lines."""
        lv = _LEVELS.get(str(level).strip().lower())
        if lv is None:
            raise ValueError("unknown level %r (use ok, note, warn or fail)" % (level,))
        kd = _KINDS.get(str(kind).strip().lower()) if kind else ""
        if kd is None:
            raise ValueError("unknown kind %r (use security, hog or detector)" % (kind,))
        if group is not None and kd != "security":
            raise ValueError("group is only for kind security, not %r" % (kind,))
        kn, ag = None, None
        for name, value in (("known", known), ("again", again)):
            if value is not None:
                w = str(value).strip().lower()
                shown = "hide" if w in _HIDE else _LEVELS.get(w)
                if shown is None:
                    raise ValueError("unknown %s %r (use a level or hide)" % (name, value))
                kn, ag = (shown, ag) if name == "known" else (kn, shown)
        hd = seconds(hold) if hold is not None else None
        k = _one_line(key).replace("]", ")") if key else ""
        t = _one_line(_strip_spans(text)) or k or "(no detail)"    # status lines carry no colour
        gk = ""
        if group is not None:
            gk = _one_line(group[0]).replace("]", ")")
            self._heads.setdefault(gk, _one_line(_strip_spans(group[1])))
        self._findings.setdefault((kd, hd, kn, ag, gk), []).append("%s%s %s" % (lv, " [%s]" % k if k else "", t))

    def unknown(self, key, text=None):
        """"I could not look at `key`": an `unknown [<key>] <text>` line in the plain status block (see the module's
        docstring). The key (or `<prefix>:*/*`) is required and cleaned as status() cleans one; the words are optional,
        one line, no colour."""
        k = _one_line(key).replace("]", ")") if key is not None else ""
        if not k:
            raise ValueError("unknown needs a key")
        t = _one_line(_strip_spans(text)) if text is not None else ""
        self._findings.setdefault(("", None, None, None, ""), []).append("unknown [%s]%s" % (k, " " + t if t else ""))

    def quiet(self):
        """Nothing in this run's text needs reading (see the module's docstring): an empty ```status quiet block."""
        self._quiet = True

    def metric(self, name, value):
        n = re.sub(r"[^A-Za-z0-9_.-]", "_", str(name).strip())[:64]
        if not n:
            raise ValueError("empty metric name")
        if n[0] in ".-":
            n = "_" + n[1:]
        if isinstance(value, bool):
            value = int(value)
        self._metrics.append("%s %s" % (n, repr(float(value)) if not isinstance(value, int) else value))

    def log(self, lines, title=None):
        body = lines if isinstance(lines, str) else "\n".join(str(x) for x in lines)
        fence = fence_for(body)
        info = "log" + (" " + _one_line(title).replace("`", "'") if title else "")
        self._parts.append("%s%s\n%s\n%s" % (fence, info, body, fence))

    def image(self, data, name, alt=""):
        """An image for the card: a ```image <name> <alt> block, the bytes as base64 in 76-character lines."""
        n = "_".join(str(name).replace("`", "'").split()) or "image"
        a = _one_line(alt).replace("`", "'")
        b = base64.b64encode(bytes(data)).decode("ascii")
        body = "\n".join(b[i:i + 76] for i in range(0, len(b), 76))
        self._parts.append("```image %s%s\n%s\n```" % (n, " " + a if a else "", body))

    def block(self, info, rows):
        """A fenced block of rows (a ```inventory, say): each row a tuple of fields, joined by tabs, each field's
        control characters replaced and its length cut to FIELD_MAX, so a field can't add a field or a row or make a bad
        row, and the fence longer than any in them."""
        body = "".join("\t".join(_field(f) for f in row) + "\n" for row in rows)
        fence = fence_for(body)
        self._parts.append("%s%s\n%s%s" % (fence, info, body, fence))

    def chart(self, spec):
        self._parts.append("```chart\n%s\n```" % json.dumps(spec))

    def action(self, label, tool, args, for_key=None):
        item = {"label": label, "tool": tool, "args": dict(args)}
        if for_key:
            item["for"] = for_key
        self._actions.append(json.dumps(item))

    def emit(self, out=None):
        """Print what was added since the last emit (a tool may emit progress, then more): the card's text, the findings,
        the metrics, the buttons, then the detail blocks. The runner cuts an output over its cap at the end, and the
        detail is the one part that grows with what a host holds, so it is what a cut takes."""
        out = out or sys.stdout
        blocks = list(self._parts)
        plain = ("", None, None, None, "")
        for attrs in sorted(self._findings, key=lambda a: a != plain):    # stable: the plain block, then first use
            lines, gk = self._findings[attrs], attrs[4]
            head = ["%s [%s] %s" % (lines[0].split(None, 1)[0], gk, self._heads[gk])] if gk else []
            blocks.append("```%s\n%s\n```" % (_status_info(*attrs), "\n".join(head + lines)))
        if self._quiet:    # on the line after the block before it: a terminal prints each blank line around a block
            blocks.append((blocks.pop() + "\n" if blocks else "") + "```status quiet\n```")    # that draws nothing
        if self._metrics:
            blocks.append("```metrics\n%s\n```" % "\n".join(self._metrics))
        for a in self._actions:
            blocks.append("```action\n%s\n```" % a)
        blocks += self._details
        self._parts, self._details, self._findings, self._heads, self._metrics, self._actions = [], [], {}, {}, [], []
        self._quiet = False
        if blocks:
            out.write("\n\n".join(blocks) + "\n")
            out.flush()


def run_cmd(argv, timeout=10, errors="replace", cwd=None, env=None):
    """(returncode, stdout, stderr). 127 when the program is missing, or is a script whose interpreter is (the kernel gives
    the same error), 126 when it exists but could not be started (no permission, no memory for a fork), 124 on timeout;
    never raises.
    errors: how bytes that are not UTF-8 are decoded ("surrogateescape" keeps them apart, for file names).
    cwd, env: the child's folder and whole environment, by default the tool's own.
    On timeout the child and the descendants still linked to it are killed; one that detached (its parent
    exited first) is not found here, and the runner's kill of the tool's process group after the run sweeps
    it up. The child stays in the tool's own process group so that kill reaches it. Returns within about
    4 s of the timeout even if a detached process holds the pipes (the output read so far is returned)."""
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, errors=errors, cwd=cwd, env=env)
    except FileNotFoundError:
        return 127, "", "%s: not found" % argv[0]
    except (OSError, ValueError) as e:
        return 126, "", str(e)
    try:
        out, err = proc.communicate(timeout=timeout)
        return proc.returncode, out, err
    except subprocess.TimeoutExpired:
        pass
    victims = _family(proc.pid)
    _signal_all(victims, signal.SIGTERM)
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline and any(_alive(p) for p in victims):
        time.sleep(0.05)
    _signal_all(victims | _family(proc.pid), signal.SIGKILL)
    try:
        out, err = proc.communicate(timeout=2)
    except subprocess.TimeoutExpired as e:    # something that escaped still holds the pipes
        out, err = _decode(e.output, errors), _decode(e.stderr, errors)
        for pipe in (proc.stdout, proc.stderr):
            try:
                pipe.close()
            except OSError:
                pass
    return 124, out or "", err or ""


def _decode(data, errors="replace"):
    if isinstance(data, bytes):
        return data.decode("utf-8", errors)
    return data or ""


def _parents():
    """{pid: parent pid} for every process in /proc."""
    out = {}
    for name in os.listdir("/proc"):
        if name.isdigit():
            try:
                with open("/proc/%s/stat" % name) as f:
                    out[int(name)] = int(f.read().rsplit(")", 1)[1].split()[1])
            except (OSError, ValueError, IndexError):
                pass
    return out


def _family(pid):
    """pid and every descendant of it, found through the parent pids in /proc."""
    parents = _parents()
    family, grew = {pid}, True
    while grew:
        grew = False
        for child, parent in parents.items():
            if parent in family and child not in family:
                family.add(child)
                grew = True
    return family


def _alive(pid):
    try:
        with open("/proc/%d/stat" % pid) as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except (OSError, IndexError):
        return False


def _signal_all(pids, sig):
    for pid in pids:
        try:
            os.kill(pid, sig)
        except OSError:
            pass


def cell(text, limit=60):
    """Untrusted text as one markdown table cell: every run of whitespace, control characters (newlines included) and
    what cannot be printed (a surrogate left by a name that is not UTF-8) becomes one space, the ends are trimmed, the
    text is cut at `limit` characters with an ellipsis, and `|` is written `\\|` (the page splits a row on an unescaped
    `|` only), "{{" and "}}" become "{ {" and "} }" (so the text cannot forge a colour span), "](" becomes "] (" (so
    it cannot be a link or an image), and three backticks or tildes at its start get a space after the second (a cell
    can be the first thing on a line, where they open a block). Everything else is kept: it is text on one line, so no
    block can begin in a cell."""
    s = _unbrace(" ".join(_NOT_IN_A_CELL.sub(" ", str(text)).split())).replace("](", "] (")
    s = _OPENS_A_BLOCK.sub(r"\1 ", s)    # before the cut, which keeps the start: the space counts in `limit`
    if len(s) > limit:
        s = s[:max(0, limit - 1)] + "…"
    return s.replace("|", "\\|")


def cut_line(line, limit):
    """`line` in at most `limit` characters, marked with an ellipsis where it was cut: at its last space or tab when that
    lies in the second half, else where it is. A key holds neither, so one across the cut goes whole: a part of it would be
    known by no rule of the redaction, which reads the line after this."""
    if len(line) <= limit:
        return line
    cut = line[:limit - 1]
    space = max(cut.rfind(" "), cut.rfind("\t"))
    return (cut[:space] if space >= limit // 2 else cut) + "…"


_SECRET_NAME = re.compile(r"pass|pwd|secret|token|key|auth", re.I)
_ASSIGN = re.compile(r"^([A-Za-z_][\w.-]*)=")
_AUTH_HEADER = re.compile(r"authorization:(.*)$", re.I)    # searched: -HAuthorization:, Proxy-Authorization:
_SCHEMES = ("bearer", "basic", "digest", "token", "negotiate", "ntlm")
_USER_FLAGS = ("-u", "--user")    # curl -u user:password
# Of the scheme, only its last character: a pattern over the whole of it is tried from each of its characters, and costs
# the square of a long word's length. The password goes up to the last @: p@ss.
_URL_PASSWORD = re.compile(r"([a-z0-9+.-]://[^/\s:@]*):[^/\s]*@", re.I)


def _unquote(word):
    """(leading quotes, the word without them, trailing quotes): the rules match the middle, the quotes are kept."""
    core = word.strip("'\"")
    lead = word[:len(word) - len(word.lstrip("'\""))]
    return lead, core, word[len(lead) + len(core):]


def _stars(value):
    """The value written ***, its quotes kept."""
    lead, _, trail = _unquote(value)
    return lead + "***" + trail


def _mask_value(value):
    """A flag's or NAME='s value with a NAME=secret inside it masked (--env=API_KEY=***), else as it is."""
    lead, core, trail = _unquote(value)
    m = _ASSIGN.match(core)
    if not (m and _SECRET_NAME.search(m.group(1))):
        return value
    return lead + m.group(0) + _stars(core[m.end():]) + trail


def _mask_user(value):
    """user:password as user:***; a bare user name stays."""
    lead, core, trail = _unquote(value)
    user, sep, _ = core.partition(":")
    return lead + user + ":***" + trail if sep else value


def _pending_value(value, pending):
    """A pending value masked, its leading scheme word kept: (text, what is still pending after it)."""
    words = value.split()
    if not words:
        return value, pending
    if pending == "user":
        return _mask_user(value.strip()), None
    if _unquote(words[0])[1].lower() in _SCHEMES:    # Bearer T: the token is what follows
        return (words[0], "mask") if len(words) == 1 else (words[0] + " " + _stars(" ".join(words[1:])), None)
    return _stars(value.strip()), None


def _starts_flag(text):
    return _unquote(text.lstrip())[1].startswith("-")


def _mask_word(raw, pending):
    """One word outside a pending value: (masked word, what the next word is)."""
    lead, word, trail = _unquote(raw)
    if not word:    # only quotes
        return raw, pending
    pending = None
    a = _AUTH_HEADER.search(word)
    if a:    # Authorization: (its value follows), or glued as Authorization:Bearer or Authorization:tok
        if a.group(1).lower() in _SCHEMES:
            pending = "mask"
        elif a.group(1):
            word = word[:a.start(1)] + "***"
        else:
            pending = "auth"
    elif word.lower() in ("bearer", "basic"):
        pending = "mask"
    elif word.startswith("-"):
        name, sep, value = word.partition("=")
        if _SECRET_NAME.search(name):
            if value:
                word = name + "=" + _stars(value)
            else:
                pending = "mask"
        elif name in _USER_FLAGS:
            if sep:
                word = name + "=" + _mask_user(value)
            else:
                pending = "user"
        elif sep:
            word = name + "=" + _mask_value(value)
    else:
        word = _mask_value(word)
    return lead + _URL_PASSWORD.sub(lambda u: u.group(1) + ":***@", word) + trail, pending


def _masked_words(argv):
    """argv's words as mask_cmdline shows them, one by one; a pending value is one, whatever it holds."""
    pending = None    # what comes next: "mask", "auth" (an Authorization value) or "user" (-u's value)
    for arg in (str(a) for a in argv):
        if pending and arg.strip() and not _starts_flag(arg):
            text, pending = _pending_value(arg, pending)
            yield text
            continue
        lead, core, trail = _unquote(arg.strip())
        name, sep, value = core.partition("=")
        if (len(value.split()) > 1 and name.startswith("-") and not re.search(r"\s", name)
                and _SECRET_NAME.search(name)):
            text, pending = _pending_value(value, "mask")    # --password=two words: all of the value
            yield lead + name + "=" + text + trail
            continue
        for raw in arg.split():
            if pending and not _starts_flag(raw):
                text, pending = _pending_value(raw, pending)
            else:
                text, pending = _mask_word(raw, pending)
            yield text


def mask_cmdline(argv, limit=120):
    """A command line as one cell, with secret values written ***. Quotes at a word's ends are kept but do not
    hide it from the rules:
    - a flag (-x, --x, -Dx) or a NAME= word whose name holds pass, pwd, secret, token, key or auth, in any case,
      has its value masked: --x=*** or NAME=***, or the next argument for --x v (all of it: --password "two words"
      gives --password ***, and --password="two words" gives --password=***). Another flag's attached value gets the NAME= rule too (--env=API_KEY=***);
    - -u and --user keep the user and mask the password: -u admin:***;
    - the value after Bearer or Basic, and after Authorization: or Proxy-Authorization: (a scheme word there
      stays: Authorization: Bearer ***);
    - the password in scheme://user:pass@ (user:***@).
    A following argument that starts with "-" is never masked (it is the next flag). An argument that is not a
    pending value is split on whitespace, so a script given to sh -c is masked word by word. Then cut at `limit`
    as cell() does; the words past the cut are not read."""
    out, room = [], limit
    for text in _masked_words(argv):
        out.append(text)
        room -= max(1, len(_NOT_IN_A_CELL.sub("", text)))    # what cell() leaves of it, at least
        if room < 0:
            break
    return cell(" ".join(out), limit)


UNIT_NAME = re.compile(r"[A-Za-z0-9@._:\-]{1,256}")


def unit_name(text):
    """A systemd unit name from untrusted text (trimmed), or None when it is not acceptable: only letters, digits and
    @ . _ : -, at most 256 characters, never a leading dash, so a command never reads it as an option."""
    unit = str(text).strip()
    if unit.startswith("-") or not UNIT_NAME.fullmatch(unit):
        return None
    return unit


def read_cmdline(pid, root="/"):
    """The process's argv from <root>/proc/<pid>/cmdline (its first 64 KiB), or None (gone, a kernel thread, not
    readable)."""
    try:
        with open(os.path.join(str(root), "proc", str(int(pid)), "cmdline"), "rb") as f:
            data = f.read(65536)
    except (OSError, ValueError):
        return None
    argv = [a.decode("utf-8", "replace") for a in data.split(b"\0") if a]
    return argv or None


DEFAULT_SOCKET = "/run/housekeepd/web.sock"    # as `hk` uses them
DEFAULT_TOKEN = "/run/housekeepd/cli.token"


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.unix_path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        try:
            s.connect(self.unix_path)
        except OSError:
            s.close()
            raise
        self.sock = s


def api_get(path, timeout=10, environ=None):
    """GET `path` (/api/history?metric=...) from the daemon's API: (HTTP status, the parsed JSON or None).
    It goes over the unix socket HK_SOCKET with the bearer from HK_TOKEN_FILE (the runner sets both for local
    tools; the defaults are hk's paths). (0, None) when there is no answer: no socket, no token, refused, timed
    out. A body that is not JSON gives (status, None). Never raises."""
    environ = os.environ if environ is None else environ
    sock = environ.get("HK_SOCKET") or DEFAULT_SOCKET
    token_file = environ.get("HK_TOKEN_FILE") or DEFAULT_TOKEN
    try:
        with open(token_file, encoding="utf-8") as f:
            token = f.read().strip()
        conn = _UnixConnection(sock, timeout)
        try:
            conn.request("GET", path, headers={"Authorization": "Bearer " + token})
            r = conn.getresponse()
            status, body = r.status, r.read()
        finally:
            conn.close()
    except (OSError, http.client.HTTPException, ValueError):
        return 0, None
    try:
        return status, json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        return status, None


def fmt_bytes(n):
    n = float(n)
    if n < 1024:
        return "%d B" % n
    for unit in ("KiB", "MiB", "GiB", "TiB", "PiB"):
        n /= 1024.0
        if n < 1024 or unit == "PiB":
            return "%.1f %s" % (n, unit)


def fmt_age(seconds):
    s = float(seconds)
    if s < 60:
        return "%d s" % s
    if s < 3600:
        return "%d min" % (s // 60)
    if s < 86400:
        return "%.1f h" % (int(s // 360) / 10.0)
    if s < 10 * 86400:
        return "%.1f d" % (int(s // 8640) / 10.0)    # floored, so 47 h is 1.9 d
    return "%d d" % (s // 86400)


# -- the daily update's failed steps, and their retry (the Updates card and update-retry) ----------------------

UPDATE_UNITS = ("update.service", "apt-daily-upgrade.service", "dnf-automatic.service")    # the units the card reads
WHOLE_UNITS = ("apt-daily-upgrade.service", "dnf-automatic.service")    # one step each: a retry reruns them whole
# An appliance OS that keeps its journal and unit state in tmpfs, and whose update ends with a reboot, ships this
# updater (the KVM-over-IP one). Where it is installed, the boot time stands in for the update's last run, and a
# failed update is never retried (a retry would reboot the host).
REBOOT_UPDATER = "/usr/bin/pikvm-update"
STEPS_MAX = 10    # at most this many failed steps travel in update-retry's `steps`
#   10 times the most failed steps a real failed update named (1)
STEP_MAX = 120    # characters in one step name
# The hand-off from update-retry to the update script, for one run (see README "Retrying a failed update"):
# line 1 the unit, line 2 the epoch seconds it was written, then one step name a line.
ONLY_FILE = "/run/housekeepd-update-only"
RETRY_RULES_FILE = "update-retry.txt"    # the site's retry rules, beside this file (see retry_rules)

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")    # a terminal colour code
# How the update scripts name a failed step: `  FAILED  x` in a summary, `== x: FAILED` and `!! x failed`
STEP_PATTERNS = (re.compile(r"^\s*FAILED\s+(\S.*)$"), re.compile(r"^== (.+): FAILED$"), re.compile(r"^!! (.+) failed$"))


def update_steps(journal):
    """The failed steps a unit's journal names, raw (ANSI colour codes removed, spaces and tabs around each name
    trimmed, nothing cut or cleaned), in order of first appearance, each once. The update scripts name a failure
    twice (`!! x failed` while running, `  FAILED  x` in the summary): that is one step."""
    steps = []
    for raw in ANSI.sub("", journal or "").replace("\r", "").split("\n"):
        for pattern in STEP_PATTERNS:
            m = pattern.match(raw)
            if m:
                step = m.group(1).strip(" \t")
                if step and step not in steps:
                    steps.append(step)
                break
    return steps


def _steps_problem(steps):
    """Why `steps` can't travel as update-retry's `steps` exactly, or None."""
    if len(steps) > STEPS_MAX:
        return "more than %d steps" % STEPS_MAX
    for s in steps:
        if not isinstance(s, str):
            return "a step is not a string"
        if not s:
            return "a step name is empty"
        if len(s) > STEP_MAX:
            return "a step name is over %d characters" % STEP_MAX
        if any(unicodedata.category(c) in ("Cc", "Cs") for c in s):    # a lone surrogate can't be written
            return "a step name has a control character"
    if len(set(steps)) != len(steps):
        return "a step is named twice"
    return None


def steps_arg(steps):
    """update-retry's `steps` for these failed steps: the canonical JSON array (no spaces, UTF-8 kept), or None
    when they can't be carried exactly (too many, too long, empty, a control character). Never a cut list."""
    steps = list(steps)
    if _steps_problem(steps) is not None:
        return None
    return json.dumps(steps, ensure_ascii=False, separators=(",", ":"))


def parse_steps(text):
    """The step names in update-retry's `steps`: "" or a JSON array of strings, within the bounds of steps_arg.
    Raises ValueError with the reason."""
    t = str(text or "").strip()
    if not t:
        return []
    try:
        steps = json.loads(t)
    except (ValueError, RecursionError):
        raise ValueError("steps is not JSON: expected a JSON array of step names, such as [\"app\"]")
    if not isinstance(steps, list):
        raise ValueError("steps must be a JSON array of step names")
    if any(not isinstance(s, str) for s in steps):
        raise ValueError("each step must be a string")
    problem = _steps_problem(steps)
    if problem:
        raise ValueError("steps: " + problem + " (at most %d names of 1-%d characters, no control characters)"
                         % (STEPS_MAX, STEP_MAX))
    return steps


def retry_rules(path=None):
    """The site's retry rules from update-retry.txt beside this file (or `path`); a missing file means none. Each
    line is `skip HOST UNIT [STEP]` (no retry for that unit on that host, or only when STEP, the rest of the line,
    is among the failed steps) or `whole HOST UNIT` (a failed run of the unit that names no step may rerun whole);
    UNIT is one of UPDATE_UNITS, in any case, and anything else is an error;
    `#` lines and blank lines are ignored. Returns tuples ("skip", host, unit, step or None) and ("whole", host,
    unit), hosts lower-cased. Raises ValueError naming the line for anything else, so no rule is silently lost."""
    p = Path(path) if path is not None else Path(__file__).with_name(RETRY_RULES_FILE)
    try:
        with open(str(p), encoding="utf-8", errors="replace") as f:
            text = f.read()
    except FileNotFoundError:
        return []
    rules = []
    units = {u.lower(): u for u in UPDATE_UNITS}
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 3)
        verb = parts[0].lower()
        unit = units.get(parts[2].lower()) if len(parts) >= 3 else None    # a mistyped unit must not match nothing
        if verb == "skip" and len(parts) >= 3 and unit:
            rules.append(("skip", parts[1].lower(), unit, parts[3].strip() if len(parts) == 4 else None))
        elif verb == "whole" and len(parts) == 3 and unit:
            rules.append(("whole", parts[1].lower(), unit))
        else:
            raise ValueError("%s line %d: expected `skip HOST UNIT [STEP]` or `whole HOST UNIT`, UNIT one of %s"
                             % (p.name, n, ", ".join(UPDATE_UNITS)))
    return rules


def retry_refusal(rules, host, unit, steps, reboot_updater=REBOOT_UPDATER):
    """Why a failed run of `unit` on `host` that named `steps` gets no retry, or None when it may be retried:
    the host's update ends with a reboot; a site rule skips the unit, or one of the failed steps; or no step was
    named and the unit may not rerun whole (apt-daily-upgrade and dnf-automatic always may, others need a `whole`
    rule)."""
    if os.access(reboot_updater, os.X_OK):
        return "this host's update ends with a reboot, so it is never retried"
    h = str(host).lower()
    for rule in rules:
        if rule[0] == "skip" and rule[1] == h and rule[2] == unit:
            if rule[3] is None:
                return "a site rule skips retries of %s on %s" % (unit, host)
            if rule[3] in steps:
                return "a site rule skips retries when %s fails on %s" % (rule[3], host)
    if not steps and unit not in WHOLE_UNITS and ("whole", h, unit) not in rules:
        return "no failed step was named, and no site rule lets %s rerun whole on %s" % (unit, host)
    return None


# A unit's ActiveState while it runs: a oneshot such as the daily update is `activating` until it ends
RUNNING = ("active", "activating", "reloading", "deactivating")


def clean_step(text, limit=60):
    """A failed step's name as one short printable line (it came from a journal): what can't print becomes a space, a
    run of spaces one, and a line over `limit` characters is cut with an ellipsis (None: never cut)."""
    s = "".join(c if c.isprintable() else " " for c in str(text))
    s = " ".join(s.split())
    return s if limit is None or len(s) <= limit else s[:limit - 1] + "…"


def version_key(name):
    """A sort key that orders kernel versions the way `sort -V` does, except that a release candidate (`-rc1`) is older
    than its final release, where `sort -V` orders the rc after the final (the final's name ends first, and `-rc` is
    more text)."""
    key = [(2, int(t), "") if t.isdigit() else (0 if re.fullmatch(r"[-.~_]?rc", t) else 3, 0, t)
           for t in re.findall(r"\d+|\D+", name)]
    return key + [(1, 0, "")]    # the name's end: after an rc, before a number or text that goes on


def kernel_kinds(modules_dir="/usr/lib/modules"):
    """{release: kind} of the kernels installed on a pacman host, {} for none, None when the folder did not answer. A
    kernel is installed where a folder of the modules folder holds `modules.order`: a file of every kernel package (the
    mark pacman's own depmod hook tests to tell an installed kernel's folder from one being removed), and of a
    self-built kernel's `make modules_install`. The folder's name is the kernel's release, what `uname -r` prints when
    it runs (modprobe finds its modules in that folder). Its `pkgbase`, where the package wrote one (the file
    mkinitcpio's pacman hook finds kernels by; Arch Linux ARM's generic kernels write none), is its kind: `linux`,
    `linux-lts`, `linux-rpi`, "" for none. None when the folder, a `modules.order` or a `pkgbase` there can't be read;
    {} with no modules folder (a container), an answer."""
    try:
        names = os.listdir(modules_dir)
    except FileNotFoundError:
        return {}    # no modules folder (a container): no kernel here, an answer
    except OSError:
        return None    # the folder did not answer
    kinds = {}
    for name in names:
        folder = os.path.join(modules_dir, name)
        try:
            os.stat(os.path.join(folder, "modules.order"))
        except (FileNotFoundError, NotADirectoryError):
            continue    # no kernel's folder: one an upgrade left behind (DKMS output in it), a helper's, a file
        except OSError:
            return None    # it can't be told whether this is a kernel
        try:
            with open(os.path.join(folder, "pkgbase"), errors="replace") as f:
                kinds[name] = f.read().strip()    # compared, never shown
        except FileNotFoundError:
            kinds[name] = ""    # a kernel whose package writes no pkgbase, or a self-built one
        except OSError:
            return None
    return kinds


def pending_reboot(has, run, release, boot_dir="/boot", flag_dir="/var/run", modules_dir="/usr/lib/modules"):
    """Why a reboot is pending, "" when none is, None when the check could not run: the Updates card's note, and what
    the reboot tool says it boots into. A source that did not answer gives None, never "": on a pacman host the modules
    folder, a kernel's `modules.order` or its `pkgbase` there and unreadable; dnf timing out, not found or without its
    needs-restarting command; the reboot-required flag unreadable, or /boot unreadable with no flag. A source that
    answered "nothing here" gives "": no /boot folder, no modules folder or no kernel in it. On None the Updates card says
    so in a line of its own and leaves an open reboot note as it is (`unknown [reboot]`), and the reboot tool's
    `if_pending` goes ahead (tools/reboot/run). With no package manager nothing is asked: the Updates card never calls it
    (it shows "update status unknown" and exits 0)."""
    if has("pacman"):
        # The installed kernels by their folders (`kernel_kinds`), so a host with two kinds compares each with its own.
        # pacman is not asked: no package name to guess, no package version to turn into a release.
        kinds = kernel_kinds(modules_dir)
        if kinds is None:
            return None
        newest = {}    # kind: its newest release, in `sort -V` order
        for name in sorted(kinds, key=version_key):
            newest[kinds[name]] = name
        if release in kinds:
            # The running kernel is installed: the newest of its kind is what its kind boots next (another kind is the
            # boot loader's choice, not read). Not "any other of its kind":
            # kernel-modules-hook keeps the old kernel's folder until a cleanup at boot moves it, and for good where
            # that cleanup is not enabled, so the note would outlive the reboot.
            k = newest[kinds[release]]
            return "kernel %s -> %s" % (release, k) if k != release else ""
        if not newest:
            return ""    # no kernel installed here (a container on its host's kernel): none to compare, an answer
        # The running kernel is no longer installed: an upgrade replaced it, and one of what is installed boots next
        # (the newest of each kind is named, since it can't be told which kind is the running one's)
        return "kernel %s -> %s" % (release, " or ".join(sorted(newest.values(), key=version_key)))
    if has("apt-get"):
        # Proxmox kernels never set reboot-required, so the newest kernel in /boot is compared too
        try:
            names = [n[len("vmlinuz-"):] for n in os.listdir(boot_dir) if n.startswith("vmlinuz-")]
        except FileNotFoundError:
            names = []    # no /boot (a container): no kernel there to compare, an answer
        except OSError:
            names = None    # /boot did not answer: the kernels are not compared
        k = sorted(names, key=version_key)[-1] if names else ""
        if k and k != release:
            return "kernel %s -> %s" % (release, k)
        try:
            with open(os.path.join(flag_dir, "reboot-required")):
                pass
        except FileNotFoundError:
            return "" if names is not None else None    # no flag: an answer, but /boot may have said otherwise
        except OSError:
            return None    # the flag can't be read (no permission, a folder in its place)
        try:
            with open(os.path.join(flag_dir, "reboot-required.pkgs"), errors="replace") as f:
                pkgs = sorted(set(line.strip() for line in f if line.strip()))
        except OSError:
            pkgs = []
        if not pkgs:    # the flag with no package file: a hand-made flag, or a file that can't be read
            return "reboot-required is set, no package named"
        return "for " + ",".join(clean_step(p, 40) for p in pkgs)
    if has("dnf"):
        rc, out, _ = run(["dnf", "-q", "needs-restarting", "-r"], 30)
        # dnf's own words: 1 = a reboot is needed, 0 = none is; anything else (124 timeout, 127 not found) is no answer.
        # Without its plugin dnf also exits 1, with nothing on stdout ("No such command" goes to stderr); the command
        # itself prints its answer on stdout, -q or not (both read on Rocky 9's dnf 4.14, 2026-11-17)
        if rc == 1 and out.strip():
            return "core packages updated since boot"
        return "" if rc == 0 else None
    return None    # no package manager the Updates tool knows: nothing was asked


def read_journal(run, unit, invocation):
    """The unit's last run's journal text: its invocation when systemd knows the id, else its last 400 lines. The
    invocation's text is what its processes logged plus systemd's own lines about the run (`INVOCATION_ID=` from pid 1:
    "Main process exited", "Failed with result"; its processes carry `_SYSTEMD_INVOCATION_ID=`, systemd's lines do not),
    so a run that failed before it logged still says why. An id whose read answered with no line at all is returned as it
    is, never the last 400 lines in its place: they would be an older run's, naming its failed step and offering a Retry
    for it. systemd logs lines of its own about every run, so no line means a journal that lost them, and a caller for whom
    that would read as "nothing happened" checks for it. Even the invocation is capped (2000 lines, newest kept) so a
    runaway unit cannot flood the tool. Raises NoAnswer when journalctl gives none (rc != 0: it failed, or run_cmd's 124
    timeout): an unread journal names no step."""
    if invocation:
        # `+` is journalctl's OR: the run's own processes, or pid 1's lines about the run
        rc, out, _ = run(["journalctl", "_SYSTEMD_INVOCATION_ID=" + invocation, "+", "INVOCATION_ID=" + invocation,
                          "_PID=1", "-n", "2000", "-o", "cat", "--no-pager"], 20)
        if rc != 0:
            raise NoAnswer("journalctl for %s's log" % unit)
        return out
    rc, out, _ = run(["journalctl", "-u", unit, "-n", "400", "-o", "cat", "--no-pager"], 20)
    if rc != 0:
        raise NoAnswer("journalctl for %s's log" % unit)
    return out


# -- a hold: one container kept out of one night's update (tools/update-hold; README "Holding a container back") ------

# One line per held container, five tab-separated fields: the end (epoch seconds), the night it is for and the first
# night of this run of holds (local dates, YYYY-MM-DD), the container's name, and the reason (the rest of the line).
# The site's update script reads only the end and the name; the reason is never printed, matched or run there.
HOLD_FILE = "/var/lib/housekeepd-update-hold"
# Its two writers (update-hold, and update-retry releasing one container) take turns on this lock; in /run, so no lock
# outlives a boot. The update script only reads: a writer renames a whole new file into place.
HOLD_LOCK = "/run/housekeepd-update-hold.lock"
HOLD_UNIT = "update.service"    # the unit whose run obeys the holds: the site's own update script
HOLD_S = 24 * 3600    # a hold ends this long after the weigh that wrote it began, which is when the next daily weigh
#   begins (the R22 design's table); the update script ignores a line that ends further ahead than this
HOLD_NIGHTS_MAX = 7    # nights in a row one container may be held; the night after, it updates (the user's pick,
#   2026-11-26, Q47 "7 nights (Recommended)")
CONTAINER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]+")    # Docker's own rule for a container's name
# The update script's line for each container a live line kept out of its run, and the step that obeyed it (the Upgrade
# now button reruns that step): `== held: <name> (<step>)`, colour codes out. A name holds no space or `(`.
HELD_LINE = re.compile(r"^== held: (%s) \((.+)\)$" % CONTAINER_NAME.pattern)    # the one name rule, not a copy
_HOLD_END = re.compile(r"[0-9]{1,12}")    # the end the update script takes: 1 to 12 digits

Hold = namedtuple("Hold", "end night first name reason")


def container_name(text):
    """A container's name from outside text (trimmed), or None when it can't be one (Docker's rule: two characters or
    more, a letter or digit first, then letters, digits, `_`, `.` and `-`): no comma, space or tab, so it can add no
    name to dockcheck's exclusions and no field to the hold file."""
    name = str(text).strip()
    return name if CONTAINER_NAME.fullmatch(name) else None


def skip_names(text):
    """(names, "") from a `skip` param (container-updates', update-hold's): container names with commas or spaces
    between, each once, in order; (None, the first word) when a word is not a container name (CONTAINER_NAME, Docker's
    own rule). One reader, so the two tools a site gives the same list read it alike."""
    names = []
    for word in re.split(r"[\s,]+", str(text)):
        if word and not CONTAINER_NAME.fullmatch(word):
            return None, word
        if word and word not in names:
            names.append(word)
    return names, ""


def hold_field(text):
    """Text as the hold file's last field: control characters (a tab and a line end among them) and other spacing become
    one space, the ends trimmed, nothing cut."""
    return " ".join(_NOT_IN_A_FIELD.sub(" ", str(text)).split())


def night_of(start):
    """The night a weigh that began at `start` (epoch seconds) is for: its local date here, YYYY-MM-DD."""
    return time.strftime("%Y-%m-%d", time.localtime(start))


def nights(first, night):
    """How many nights a run of holds from `first` to `night` (YYYY-MM-DD) spans, both counted; None when either is
    not a date."""
    try:
        return (datetime.date.fromisoformat(night) - datetime.date.fromisoformat(first)).days + 1
    except (TypeError, ValueError):
        return None


def parse_hold(line):
    """The Hold a line of the hold file holds, or None when the update script would not read it either: fewer than
    five tab-separated fields, an end that is not 1 to 12 digits, or a name that can't be a container's. The nights are
    not checked here (the script never reads them): `nights` answers None for one that is not a date."""
    f = line.split("\t")
    if len(f) < 5 or not _HOLD_END.fullmatch(f[0]) or container_name(f[3]) != f[3]:
        return None
    return Hold(int(f[0]), f[1], f[2], f[3], "\t".join(f[4:]))


def _hold_lines(path):
    """The hold file's lines, blank ones left out; [] when there is no file. OSError when it can't be read."""
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as f:
            text = f.read()
    except FileNotFoundError:
        return []
    return [line for line in text.split("\n") if line.strip()]


def read_holds(path=HOLD_FILE):
    """The holds the file's lines give, in file order, each line that does not read left out (parse_hold); [] when
    there is no file. OSError when it can't be read."""
    return [h for h in map(parse_hold, _hold_lines(path)) if h is not None]


def live_hold(hold, now):
    """Whether the update script obeys the line now: before its end, and its end at most HOLD_S ahead."""
    return now < hold.end <= now + HOLD_S


@contextlib.contextmanager
def hold_lock(path=HOLD_LOCK):
    """The writers' turn: flock on `path` (made 0600 if missing) while the block runs. The lock is the open file's, so
    the holder's exit releases it."""
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def rewrite_holds(path, keep, add=None):
    """Writes the hold file again, under the caller's hold_lock: each line for which keep(its Hold) is true, every line
    that does not read as it was (a writer never edits away what it doesn't understand: the script names each such line
    in its journal), then `add`. Atomic: a 0600 temp file beside it, then a rename, so the script reads the old file or
    the new one, never a part. A file left with no line is removed: no empty file is written."""
    lines = []
    for line in _hold_lines(path):
        hold = parse_hold(line)
        if hold is None or keep(hold):
            lines.append(line)
    if add is not None:
        lines.append("%d\t%s\t%s\t%s\t%s" % (add.end, add.night, add.first, add.name, hold_field(add.reason)))
    if not lines:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        return
    tmp = "%s.%s.tmp" % (path, os.urandom(6).hex())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as f:
            f.write("".join(line + "\n" for line in lines))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def release_hold(name, path=HOLD_FILE, lock=HOLD_LOCK):
    """Removes every line for container `name` (the Upgrade now button's release): True when there was one. OSError
    when the file can't be read or written."""
    with hold_lock(lock):
        if not any(h.name == name for h in read_holds(path)):
            return False
        rewrite_holds(path, lambda h: h.name != name)
        return True


def held(journal):
    """[(name, step)] of the update script's `== held: <name> (<step>)` lines in a run's journal (HELD_LINE, colour
    codes out), in order of first appearance, each name once. The step is raw, for the Upgrade now button to carry."""
    out, seen = [], set()
    for raw in ANSI.sub("", journal or "").replace("\r", "").split("\n"):
        m = HELD_LINE.match(raw)
        if m and m.group(1) not in seen:
            seen.add(m.group(1))
            out.append((m.group(1), m.group(2)))
    return out

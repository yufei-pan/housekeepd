"""`hk`: the command line over housekeepd's API (docs/design.md, hk and hwstat), and `hwstat`, the terminal view
of the home page. The same program: `hwstat` is `hk dashboard` with hwstat's own options.

    hk [dashboard] [--watch] [-n SEC] [--no-ai] [--no-bak] [--color[=auto|always|never]] [[user@]host]
    hk status [--json]            hk list [--json]            hk history [<metric>] [--host H] [--since 24h] [--json]
    hk run <tool> [--host H] [--detail] [--raw] [key=value | --key value ...]
    hk cases [--open] [--json]    hk case <id> [--detail] [--json]    hk notes [HOST] [--set TEXT | --append TEXT]
    hk show [<id>] [--open] [--detail] [--json]    hk show --suggestions [--json]
    hk read <tool> [host] [--detail [--fresh]] [key=value ...]    hk settle [--] <answer>...
    hk tell [--urgent] [--security] [--after DATE] [--host H] [--from NAME] TEXT... | -
    hk case <id> resolve|dismiss|noise|should-push|expected|accept|task [reason...]    hk expected HOST TOOL KEY [--undo]
    hk resolve <id> [--json] [reason...]    hk dismiss --finding N [--json] [reason...]
    hk suggest --key KEY --title TITLE [--host H]... [--again WHY] [--security] [--json] BODY... | -
    hk suggest --withdraw CASE [--json] WHY... | -
    hk hold [--json] HOST CONTAINER REASON... | -
    hk safe [--json]              hk safe pause|resume|remove ENTRY    hk safe approve OFFER
    hk ask [--case N] [--no-wait] [--json] TEXT... | -    hk ask --case N [--look]    hk ask --finding N    hk stop <case>
    hk prompts [--json]    hk prompt <id> allow|deny [reason...]    hk prompt <id> answer [<label>...] [--other TEXT]...
    hk inventory [HOST] [WORDS...] [--host H] [--kind K] [--changes 7d] [--limit N] [--json]
    hk scout [--json]    hk tui

Every request opens its own connection (housekeepd closes the connection after any error answer). Exit codes:
0 ok, 1 something needs you (`status`) or housekeepd answered with an error, 2 a wrong command line (the
server's message for a refused argument), 3 housekeepd not answering or refusing us, and for `run` the tool's own
exit (3 from a tool: it ran, but one of its sources did not answer), 124 timed out, 255 host unreachable."""
import http.client
import json
import math
import os
import re
import shlex
import shutil
import signal
import socket
import stat
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, urlencode

from hkcore import charts, term
from hkcore.cases import HOST_NOTES_MAX, NOTE_MAX, RESOLVE_WORDS, TEXT_MAX, teach_verb
from hkcore.config import parse_bool
from hkcore.inventory import KINDS
from hkcore.safelist import SAFE_VERBS, VIAS
from hkcore.toolspec import CONFIRM_REQUIRED, PROPOSAL_BYTES_MAX

DEFAULT_SOCKET = "/run/housekeepd/web.sock"
DEFAULT_TOKEN = "/run/housekeepd/cli.token"
GET_TIMEOUT_S = 15
#   15 s: 20 times the slowest GET measured (0.74 s, a closed case of 600 KB read whole; typical reads 0.06 to 0.15 s;
#   2026-12-24 on a host at load 117)
DASH_ARGS = "[--watch] [-n SEC] [--no-ai] [--no-bak] [--color=auto|always|never] [[user@]host]"
RUN_USAGE = "Usage: hk run <tool> [--host H] [--detail] [--raw] [key=value | --key value ...]"
READ_USAGE = "Usage: hk read <tool> [host] [--host H] [--detail [--fresh]] [--raw] [key=value | --key value ...]"
HISTORY_USAGE = ("Usage: hk history <metric> [--host H] [--since 24h | --from T --to T] [--json]   |   "
                 "hk history [--host H] [--since 24h] [--json]")
STATUS_USAGE = "Usage: hk status [--json]"
LIST_USAGE = "Usage: hk list [--json]"
CASES_USAGE = ("Usage: hk cases [--open] [--json]   |   hk case <id> [--detail] [--json]   |   "
               "hk case <id> resolve|dismiss|noise|should-push|expected|accept|task")
CASE_USAGE = ("Usage: hk case <id> [--detail] [--json]   |   hk case <id> noise|should-push|expected [--json]   |   "
              "hk case <id> resolve|dismiss|accept|task [--json] [reason...]")
RESOLVE_USAGE = "Usage: hk resolve <id> [--json] [reason...]"
DISMISS_USAGE = "Usage: hk dismiss --finding N [--json] [reason...]   (a case: hk case <id> dismiss)"
SHOW_USAGE = "Usage: hk show [<id>] [--open] [--detail] [--json]   |   hk show --suggestions [--json]"
SUGGEST_USAGE = ("Usage: hk suggest --key KEY --title TITLE [--host H]... [--again WHY] [--security] [--json] "
                 "BODY... | -   |   hk suggest --withdraw CASE [--json] WHY... | -   (with HK_CASE set)")
SETTLE_USAGE = "Usage: hk settle [--json] [--] <answer>...   |   hk settle -   (with HK_CASE set)"
HOLD_USAGE = "Usage: hk hold [--json] HOST CONTAINER REASON... | -   (with HK_CASE set)"
HOLD_TIMEOUT_S = 180
#   180 s: the most one run of update-hold takes before housekeepd answers, and 31 s more. That is its tool.toml's
#   timeout (2m = 120 s) and the runner's own allowances past it (runner.SSH_SETUP_S 25, DRAIN_S 2, and two 1 s joins
#   of the readers: 149 s in all), then 31 s for the door, the store and the route. `hk hold` so hears a run that was
#   killed at its limit, and never reports "not answering" (exit 3) for a hold that landed; the scout's prompt asks
#   for a Bash timeout above it
EXPECTED_USAGE = "Usage: hk expected HOST TOOL KEY [--undo] [--json]"
TELL_USAGE = "Usage: hk tell [--urgent] [--security] [--after DATE] [--host H] [--from NAME] [--json] TEXT... | -"
SAFE_USAGE = ("Usage: hk safe [list|ls] [--json]   |   hk safe pause|resume|remove ENTRY [--json]   |   "
              "hk safe approve|accept OFFER [--json]")
ASK_USAGE = ("Usage: hk ask [--case N] [--no-wait] [--json] TEXT... | -   |   hk ask --case N [--look] [--no-wait] [--json]"
             "   |   hk ask --finding N [--no-wait] [--json] [TEXT... | -]")
STOP_USAGE = "Usage: hk stop <case> [--json]"
SCOUT_USAGE = "Usage: hk scout [--json]"
PROMPT_USAGE = ("Usage: hk prompts [--json]   |   hk prompt <id> allow|deny [reason...] [--json]   |   "
                "hk prompt <id> answer [<label>...] [--other TEXT]... [--json]")
TOOL_USAGE = ("Usage: hk tool propose <folder> [--replaces TOOL]... [--json]   |   hk tool approve <id> [--json]   |   "
              "hk tool reject <id> [--json] [reason...]\n"
              "       hk tool rm|remove|delete <name> [--json]   |   hk tool disable|off <name> [--json] [reason...]   |   "
              "hk tool enable|on <name> [--json]")
INVENTORY_USAGE = "Usage: hk inventory [HOST] [WORDS...] [--host H] [--kind K] [--changes 7d] [--limit N] [--json]"
NOTES_USAGE = "Usage: hk notes [HOST] [--set TEXT [--read FILE] | --append TEXT] [--json]   (TEXT - reads stdin)"
HELP = """Usage: hk [command] [options]

Commands:
  dashboard   the verdict, what needs you, then a box per thing housekeepd watches (the default; this is
              also what the `hwstat` command shows).  hk dashboard -h  lists its options.
  status      the verdict and the findings; exit 1 when something needs you.  --json for the raw answer.
  list        every tool: reads, changes, confirm or page only (or why it is off or broken), hosts, parameters, title
              (also: ls, tools).  --json for the raw answer.
  run         run a tool and stream its output:
                hk run <tool> [--host H] [--detail] [--raw] [key=value | --key value ...]
              exit = the tool's exit (3: incomplete, a source did not answer), 124 timed out,
              255 host unreachable, 2 a refused argument.
  read        run a tool that only reads, the same way; a tool that changes something or takes a confirm is refused:
                hk read <tool> [host] [--host H] [--detail [--fresh]] [--raw] [key=value | --key value ...]
              --detail of a tool that keeps its detail (keep_detail) prints its last run's, saying how old it is;
              --fresh runs it now
  history     a metric over time as a sparkline with min/avg/max (also: hist):
                hk history <metric> [--host H] [--since 24h | --from T --to T] [--json]
              or, with no metric, the names there are:
                hk history [--host H] [--since 24h] [--json]
  inventory   what the inventory tool stored of each host, or what changed in a window (also: inv):
                hk inventory [HOST] [WORDS...] [--host H] [--kind K] [--changes 7d] [--limit N] [--json]
  cases       one line per case: id, state, host, kind, age, title — the triage model's why (also: case).
                hk cases [--open] [--json]
  case <id>   one case: header, evidence, why, fix, then the timeline, tool outputs folded:
                hk case <id> [--detail] [--json]      (--detail unfolds them; also: cases <id>)
              and the page's taps on it, a reason printed and exit 2 when the case cannot take one:
                hk case <id> resolve [reason...]   you or Claude fixed it (as hk resolve)
                hk case <id> dismiss          close it, no push: it was not a problem; a capture's note goes with
                                              it, also once the case has closed (hk status names a note's case)
                hk case 12-13,15-21 dismiss       a fold of notes at once, as hk status prints under its row
                hk case <id> noise            triage should have kept it quiet (also: quiet); a line in its notes
                hk case <id> should-push      triage should have pushed it (also: missed, should-have-pushed)
                hk case <id> expected         its security item is fine: Expected from now on (also: expect)
              a suggestion's too; after dismiss, accept or task every later word is the reason:
                hk case <id> accept           Claude carries it out (also: accepted)
                hk case <id> task             keep it for later, with no expiry (also: make-it-a-task)
                hk case <id> dismiss [reason...]   close it; the scout reads the reason
  resolve     you or Claude fixed it (also: resolved, fixed); every word after the id is the reason:
                hk resolve <id> [--json] [reason...]
              a case about a finding runs the finding's check now and closes only if it is gone (exit 1 when it is
              still there or the check could not tell), but a look you opened at a warn or a fail, or a detector's
              case, closes all the same, and so does a finding the check says it could not look at, on your word;
              another case closes as resolved by you, never as dismissed
  dismiss     a note with no case to name, by its finding (N from hk status, [finding N]); the reason is kept:
                hk dismiss --finding N [--json] [reason...]
              it leaves the page, the counts and the digest until its tool reports it in other words, at another
              level, or stops
  show        the cases or one case, as cases and case show them; it never taps a case:
                hk show [<id>] [--open] [--detail] [--json]
                hk show --suggestions [--json]     the suggestions waiting, then the tasks
  settle      Claude's answer to the note it works on (HK_CASE); it closes the note, and the digest shows it:
                hk settle [--json] [--] <answer>...    (hk settle - reads stdin)
  suggest     the scout's filing of one idea (HK_CASE; hk suggest -h says it all):
                hk suggest --key KEY --title TITLE [--host H]... [--again WHY] [--security] [--json] BODY... | -
              or its taking back one that is done, moot or replaced, which closes with the reason:
                hk suggest --withdraw CASE [--json] WHY... | -
  hold        the scout's hold of one container out of tonight's update (HK_CASE; hk hold -h says it all):
                hk hold [--json] HOST CONTAINER REASON... | -
  scout       start the scout's look now, beside its daily one; one runs at a time:
                hk scout [--json]
  tui         a full-screen view for a terminal: what needs you as a list, the dashboard, an item's taps, prompts and
              the tools, kept up to date; made for zellij's web client (hk tui -h says it all)
  expected    Expected by item (a known listener, a Security review's entry), or its Undo (also: expect):
                hk expected HOST TOOL KEY [--undo] [--json]
  tell        leave a note for housekeepd's agent, now or for the daily look (hk tell -h says it all):
                hk tell [--urgent] [--security] [--after DATE] [--host H] [--from NAME] TEXT... | -
  notes       the hosts' notes for the triage model; set or add to one host's (also: note):
                hk notes [HOST] [--set TEXT [--read FILE] | --append TEXT]   (TEXT - reads stdin)
  safe        the safe list: the fixes housekeepd runs by itself, then the open offers (also: safe-list):
                hk safe [list|ls] [--json]
                hk safe pause|resume|remove ENTRY   (also: unpause; rm, delete)
                hk safe approve OFFER               (also: accept; the verb and the id in either order; 12 or '#12')
  ask         talk to Claude Code: prints the conversation until the turn ends, with prompts and how to answer them
              (hk ask -h says it all):
                hk ask [--case N] [--no-wait] [--json] TEXT... | -
                hk ask --case N [--look]            (no words: follow it from its start; --look starts a turn)
                hk ask --finding N                  (N from hk status: its case, opened if it has none, and a turn)
  stop        end what Claude Code is doing on a case:
                hk stop <case>
  prompt      answer what Claude Code waits on (hk prompts lists them; also: prompts):
                hk prompt <id> allow|deny [reason...]
                hk prompt <id> answer [<label>...] [--other TEXT]...
  tool        turn a tool off, whichever layer it is in: it stops running and has no card, its findings close, and
              the verdict's next line and every digest say so. Enable brings it back, due at once:
                hk tool disable <name> [reason...]  (also: off)
                hk tool enable <name>               (also: on)
              and the tools Claude Code writes, which run only once you approve them:
                hk tool propose <folder> [--replaces TOOL]...   send a folder for review (--replaces: approving turns that
                                                                repo tool off and runs this instead)
                hk tool approve <id>                exactly what was reviewed goes live
                hk tool reject <id> [reason...]
                hk tool rm <name>                   delete an approved tool (also: remove, delete); what it replaced
                                                    turns back on

Global options (anywhere): --socket PATH ($HK_SOCKET, default %s)
                           --token-file PATH ($HK_TOKEN_FILE, default %s)""" % (DEFAULT_SOCKET, DEFAULT_TOKEN)


class UsageError(Exception):
    """A wrong command line: `<prog>: <message>` (when there is one) and the usage line, exit 2."""

    def __init__(self, message, usage):
        super().__init__(message)
        self.message, self.usage = message, usage


class Fail(Exception):
    """`hk: <message>` on stderr and this exit code; `status`, when housekeepd's answer was the refusal."""

    def __init__(self, code, message, status=None):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


# -- the daemon -------------------------------------------------------------------------------------

def _leave_on_ctrl_c(code, out=b"", err=b""):
    """Ctrl-C writes these bytes and ends the process on the spot, from wherever it is. A KeyboardInterrupt only exists
    to unwind, and unwinding through a half-made socket or response is what makes the standard library complain after
    Ctrl-C. `os.write`, not `say`: a buffered write inside a handler can re-enter the writer it interrupted."""
    def leave(signum, frame):
        for fd, data in ((1, out), (2, err)):
            try:
                os.write(fd, data)
            except OSError:    # a closed pipe or terminal: nobody to tell
                pass
        os._exit(code)
    signal.signal(signal.SIGINT, leave)


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        try:
            s.connect(self.path)
        except BaseException:
            s.close()
            raise
        self.sock = s


class Client:
    def __init__(self, sock, token_file):
        self.sock, self.token_file = sock, token_file

    def _down(self):
        return Fail(3, "housekeepd is not answering on %s (systemctl status housekeepd)" % self.sock)

    def _token(self):
        try:
            token = Path(self.token_file).read_text().strip()
        except PermissionError:
            raise Fail(3, "run as root")
        except FileNotFoundError:
            raise self._down()    # housekeepd writes the token when it starts
        except (OSError, UnicodeDecodeError) as e:
            raise Fail(3, "cannot read %s: %s" % (self.token_file, getattr(e, "strerror", None) or e))
        if not token or not token.isascii() or not token.isprintable():
            raise Fail(3, "%s does not hold a token" % self.token_file)
        return token

    def open(self, method, path, body=None, timeout=GET_TIMEOUT_S):
        """(connection, response) of one request; any answer other than 2xx is raised as Fail."""
        headers = {"Authorization": "Bearer " + self._token()}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        conn = _UnixConnection(self.sock, timeout)
        try:
            try:
                conn.request(method, path, body=data, headers=headers)
            except (BrokenPipeError, ConnectionResetError):
                pass    # it stopped reading, and may have said why (a body over a route's limit): no answer is "down"
            resp = conn.getresponse()
            if not 200 <= resp.status < 300:
                self._refused(resp.status, resp.read())
        except PermissionError:
            conn.close()
            raise Fail(3, "run as root")
        except (OSError, http.client.HTTPException):
            conn.close()
            raise self._down()
        except BaseException:
            conn.close()
            raise
        return conn, resp

    def _refused(self, status, raw):
        try:
            message = term.safe(json.loads(raw)["error"])
        except (ValueError, KeyError, TypeError):
            message = "housekeepd answered HTTP %d" % status
        if status in (401, 403):
            raise Fail(3, "housekeepd refused the token in %s (run as root)" % self.token_file)
        raise Fail(2 if 400 <= status < 500 else 1, message, status)

    def get_json(self, path, method="GET", body=None, timeout=GET_TIMEOUT_S):
        conn, resp = self.open(method, path, body, timeout=timeout)
        try:
            return json.loads(resp.read())
        except (OSError, http.client.HTTPException):
            raise self._down()
        except ValueError:
            raise Fail(1, "housekeepd sent something that is not JSON")
        finally:
            conn.close()

    def post_json(self, path, body, timeout=GET_TIMEOUT_S):
        return self.get_json(path, "POST", body, timeout)

    def stream_run(self, payload):
        """The events of POST /api/run, one dict per line, as they arrive."""
        conn, resp = self.open("POST", "/api/run", payload, timeout=None)
        try:
            while True:
                line = resp.readline()
                if not line:
                    return
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if isinstance(event, dict):
                    yield event
        except (OSError, http.client.HTTPException):
            raise Fail(3, "housekeepd stopped answering on %s before the run finished" % self.sock)
        finally:
            conn.close()


# -- options ----------------------------------------------------------------------------------------

@dataclass
class DashOptions:
    interval: object = None    # seconds between frames; None draws once
    hide: set = field(default_factory=set)
    color: str = "auto"
    host: object = None
    help: bool = False
    bare: bool = False    # a line with no command word: what was typed there may be a mistyped command


def dash_usage(name):
    return "Usage: %s %s" % (name, DASH_ARGS)


DASH_HELP = """%s

The verdict, what needs you, then a box per thing housekeepd watches, fitted to the terminal
(COLUMNS, or the tty, default 80; two columns from 100, three from 150, four from 300). Findings
are one line each: the first 8 of what needs you, then "+N more (hk status)"; the same note on
several cases is one entry naming them all, wrapped onto more lines when it is long.
With --watch or -n the view also fits the terminal's height (LINES, or the tty, default 24), so
the top shows. When it doesn't fit, the notes become a count first (only when they take more than
one line). Then the head gives way to the cards while it has more than half the rows: the "→"
button lines go, then the cases list is cut to "+N more cases". Where dropping those buttons
makes room for the notes too, the notes stay whole. The verdict, the findings, the prompts and
the suggestions line are never cut that way, so the head can be longer. The tallest boxes are
cut first, each keeping at least its header lines and one more, and ending "… N more
lines: run without -n". A terminal too short for the verdict and the findings shows their top and
a last line saying how many lines are cut. Without --watch or -n the whole view is printed.

Options:
  --watch                 Redraw every 2 s (or -n). While housekeepd doesn't answer, the last view stays with a line
                          under it that says so.
  -n|--interval SEC       Seconds between redraws (implies --watch).
  --no-ai                 Hide the AI accounts card.
  --no-bak                Hide the Backups card.
  --color=auto|always|never, --no-color
                          Colour is on for a terminal, or when the parent is watch(1); NO_COLOR turns it off.
                          Without it a finding's line says its level: "● warn: ..."
  [user@]host             Only that host's findings and cards.

Exit: 0 shown, 2 wrong options, 3 housekeepd not answering."""


def parse_dashboard(argv, prog="hk", usage_name=None):
    """The options of `hk dashboard` / `hwstat`, the way hwstat read them. UsageError for a wrong command line."""
    usage = dash_usage(usage_name or prog)
    opts = DashOptions(bare=usage_name == "hk")
    interval = unknown = None
    positional = []
    args = list(argv)
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        name, eq, value = a.partition("=") if a.startswith("--") else (a, "", "")
        low = name.lower() if a.startswith("--") else a
        # Behind a bare line's one word that is no command, -h is the dashboard's: that word is its host.
        if a in ("-h", "--help") and not (opts.bare and positional
                                          and (len(positional) > 1 or positional[0].lower() in COMMANDS)):
            opts.help = True
            return opts
        if low == "--watch":
            interval = interval if interval is not None else "2"
        elif low in ("-n", "--interval") or (re.fullmatch(r"-n.+", a) and not a.startswith("--")):
            if low in ("-n", "--interval") and not eq:
                if i >= len(args):
                    raise UsageError("%s needs a seconds value" % a, usage)
                interval, i = args[i], i + 1
            else:
                interval = value if eq else a[2:].lstrip("=")
        elif low == "--no-gpu":
            pass    # it hid the GPUs' own card, until 2026-12-29: they stand in their host's now
        elif low == "--no-ai":
            opts.hide.add("ai")
        elif low == "--no-bak":
            opts.hide.add("backups")
        elif low == "--color":
            opts.color = value.lower() if eq else "always"
            if eq and opts.color not in ("auto", "always", "never"):
                raise UsageError("--color must be auto, always, or never (got: %s)" % value, usage)
        elif low == "--no-color":
            opts.color = "never"
        elif a == "--":
            positional.extend(args[i:])
            break
        elif a.startswith("-") and not (opts.bare and positional):    # behind a bare line's word, it is that word's own
            unknown = unknown or a
        else:
            positional.append(a)
    hint = "Usage: hk [command] [options]   (hk -h)"
    if opts.bare and positional and positional[0].lower() in COMMANDS:    # an option was typed ahead of it
        word = positional[0].lower()
        raise UsageError("%s is a command: it comes first (hk %s -h lists its options)" % (word, word), hint)
    if unknown:
        raise UsageError("unknown option: %s" % unknown, usage)
    if len(positional) > 1:
        if opts.bare:
            why = ""    # options only behind the word: it may well be a host, so say what its dashboard won't take
            if all(a.startswith("-") for a in positional[1:]):
                why = ", and a host's dashboard takes no %s" % positional[1]
            raise UsageError("no command named %s%s" % (positional[0], why), hint)
        raise UsageError(None, usage)
    opts.host = positional[0] if positional else None
    if interval is not None:
        try:
            seconds = float(interval)
        except ValueError:
            seconds = 0.0
        if not (math.isfinite(seconds) and seconds > 0):
            raise UsageError("interval must be a positive number of seconds (got: %s)" % interval, usage)
        opts.interval = seconds
    return opts


def take_color(argv, usage):
    """(mode, argv without the colour options): --color[=auto|always|never] and --no-color, as the dashboard reads them."""
    mode, rest = "auto", []
    for a in argv:
        low = a.lower()
        if low == "--color":
            mode = "always"
        elif low.startswith("--color="):
            mode = low[len("--color="):]
            if mode not in ("auto", "always", "never"):
                raise UsageError("--color must be auto, always, or never (got: %s)" % a[len("--color="):], usage)
        elif low == "--no-color":
            mode = "never"
        else:
            rest.append(a)
    return mode, rest


def split_options(argv, usage, *, flags=(), valued=(), repeated=(), words_from=None, words=False):
    """({'--name': True | value}, positionals). `--name=value` and `--name value` both work; names are not case
    sensitive; anything else starting with a dash is an unknown option. A `repeated` option keeps a list of its values.
    With `words_from` N, the first positional after N others starts the words: from there on everything is a
    positional, so free text keeps its dashes (`--` does the same earlier). A function in its place says, from the
    positionals so far, whether they have started. `words`: the positionals are free text that options may stand among, so
    only `--` keeps its dashes, and the refusal of an unknown option says so."""
    started = words_from if callable(words_from) else lambda words: words_from is not None and len(words) > words_from
    found, positional = {}, []
    args = list(argv)
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a == "--":
            positional.extend(args[i:])
            break
        if a in ("-h", "--help"):
            found["--help"] = True
            continue
        if not a.startswith("-") or a == "-":    # `-` alone is stdin
            positional.append(a)
            if started(positional):
                positional.extend(args[i:])
                break
            continue
        name, eq, value = a.partition("=")
        low = name.lower()
        if low in flags:
            try:
                on = parse_bool(value) if eq else True    # --urgent=no is no --urgent
            except ValueError as e:
                raise UsageError("%s: %s" % (name, e), usage)
            if on:
                found[low] = True
            else:
                found.pop(low, None)
        elif low in valued or low in repeated:
            if not eq:
                if i >= len(args):
                    raise UsageError("%s needs a value" % name, usage)
                value, i = args[i], i + 1
            if low in repeated:
                found.setdefault(low, []).append(value)
            else:
                found[low] = value
        else:
            raise UsageError("unknown option: %s%s" % (a, " (put -- before words that start with a dash)"
                                                       if words or words_from is not None else ""), usage)
    return found, positional


# -- terminal helpers -------------------------------------------------------------------------------

def under_watch():
    """watch(1) pipes our stdout, so isatty() says no: look at the parents."""
    pid = os.getppid()
    for _ in range(4):
        if pid <= 1:
            return False
        try:
            if Path("/proc/%d/comm" % pid).read_text().strip() == "watch":
                return True
            pid = int(Path("/proc/%d/stat" % pid).read_text().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            return False
    return False


def want_color(mode):
    if mode == "always":    # an explicit choice beats the ambient NO_COLOR, as in ls(1)
        return True
    if mode == "never" or "NO_COLOR" in os.environ:
        return False
    if os.environ.get("TERM", "") in ("", "dumb"):
        return False
    return sys.stdout.isatty() or under_watch()


def term_width():
    return max(term.MIN_WIDTH, shutil.get_terminal_size(fallback=(80, 24)).columns)


def term_rows():
    """The terminal's rows: LINES, then the tty, else 24 (shutil's order)."""
    return shutil.get_terminal_size(fallback=(80, 24)).lines


HISTORY_S = 60    # how long an answer of the history stands in a view that is drawn again and again, as on the page (app.js
#   CHART_CACHE_MS): a card's metrics come once a minute, and the graphs of eight machines are about 19 requests a drawing


def history_values(client):
    """The `history` callback of term: GET /api/history's answer for a chart's metric, in as many slices as a line has bars,
    asked for once in HISTORY_S; Fail where the daemon gives none, which is not kept. With no metric: GET /api/days' answer for
    a chart of days, its first term.MAX_METRICS metrics, as many as the server takes."""
    kept = {}    # address -> (when it was asked, the answer)

    def fetch(metric, spec):
        if metric is None:
            route, q, keys = "days", [("days", spec["days"])], ("host", "to")
            named = list(zip(*term.chart_metrics(spec)))[:term.MAX_METRICS]
            q += [pair for one in named for pair in zip(("metric", "name"), one)]
        else:
            route, q, keys = "history", [("metric", metric), ("points", term.BARS)], ("host", "since", "from", "to")
            if spec.get("state"):    # one of term.chart_states
                q.append(("state", spec["state"]["metric"]))
        for key in keys:
            if spec.get(key) and (key != "since" or isinstance(spec[key], str)):    # as the page: one that is no text is none
                q.append((key, str(spec[key])))
        path = "/api/%s?%s" % (route, urlencode(q))
        at, said = kept.get(path, (0.0, None))
        if said is None or time.monotonic() - at >= HISTORY_S:
            kept[path] = at, said = time.monotonic(), client.get_json(path)
        return said
    return fetch


def know_tools(client):
    """Tells term what the server's tool list (GET /api/tools, the page's too) says of the tools whose buttons it draws: the
    ones only the page runs (`page_only`), drawn "(only on the page)" and not as an `hk run` command that is refused, and
    the host of each that has one (`hosts`), whose command needs no `--host`. A daemon that does not say leaves every button
    a command with its host."""
    try:
        tools = client.get_json("/api/tools")
    except Fail:
        tools = []
    term.PAGE_ONLY = frozenset(str(t["name"]).lower() for t in tools if t.get("page_only"))
    term.ONE_HOST = {str(t["name"]).lower(): t["hosts"][0] for t in tools if len(t.get("hosts") or ()) == 1}


def say(text, file=None):
    f = file or sys.stdout
    f.write(text)
    f.flush()


# -- commands ---------------------------------------------------------------------------------------

def frame(client, opts, history, rows=None):
    status = client.get_json("/api/status")
    if opts.host is not None and term.resolve_host(status, opts.host) is None:
        known = ", ".join(h["name"] for h in status.get("hosts") or [])
        raise Fail(2, ("no command or host named %s (hk -h lists the commands; hosts: %s)" if opts.bare
                       else "unknown host: %s (known: %s)") % (opts.host, known))
    know_tools(client)
    return term.render_dashboard(status, term_width(), want_color(opts.color), host=opts.host, hide=opts.hide,
                                 history=history, rows=rows)


# A refreshing view hides the cursor and turns autowrap off. A line the terminal draws wider than computed (the width of
# an emoji with VS16 differs between terminals) is then cut at the edge, not wrapped onto a row of its own: a wrapped
# line would push the frame's first line, the verdict, off the top. Both are put back, on Ctrl-C and Ctrl-Z too.
WATCH_ON = "\x1b[?25l\x1b[?7l"
WATCH_OFF = "\x1b[?7h\x1b[?25h"


def _stop_with_the_terminal_back(signum, frame):
    """Ctrl-Z in a refreshing view: the shell gets the cursor and autowrap back, the process stops as SIGTSTP stops
    it, and `fg` (SIGCONT) takes them away again before the next frame. `os.write`, as in `_leave_on_ctrl_c`: a
    buffered write inside a handler can re-enter the writer it interrupted."""
    def put(data):
        try:
            os.write(1, data.encode())
        except OSError:    # a closed terminal: nobody to tell
            pass
    put(WATCH_OFF)
    signal.signal(signal.SIGTSTP, signal.SIG_DFL)
    os.kill(os.getpid(), signal.SIGTSTP)    # stopped here until SIGCONT
    signal.signal(signal.SIGTSTP, _stop_with_the_terminal_back)
    put(WATCH_ON)


def kept_frame(text, why, rows, color):
    """The last frame drawn, `text`, and under it why the read after it failed: a restart of housekeepd leaves the last
    answer on screen. A frame that fills the terminal's `rows` gives its last line up for it."""
    lines = text.rstrip("\n").split("\n")[:max(0, rows - 2)]
    why = term.clip(term.safe("hk: %s (trying again)" % why), term_width())
    return "\n".join(lines + [term.paint(why, "yellow", color)]) + "\n"


def cmd_dashboard(client, opts, usage_name):
    if opts.help:
        say(DASH_HELP % dash_usage(usage_name) + "\n")
        return 0
    history = history_values(client)    # one for every frame: it keeps its answers for a minute
    if opts.interval is None:
        say(frame(client, opts, history))
        return 0
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    tty = sys.stdout.isatty()
    _leave_on_ctrl_c(0, WATCH_OFF.encode() if tty else b"")    # Ctrl-C is how a refreshing view ends: no error, tty as it was
    if tty:
        signal.signal(signal.SIGTSTP, _stop_with_the_terminal_back)
        say(WATCH_ON)
    last = ""
    try:
        while True:
            started = time.monotonic()
            try:
                text = last = frame(client, opts, history, term_rows())    # read each frame: a resized window refits
            except Fail as e:
                if not last or e.code == 2:
                    raise
                text = kept_frame(last, e.message, term_rows(), want_color(opts.color))    # a blip: keep trying
            say("\x1b[H\x1b[2J" + text)
            time.sleep(max(0.0, opts.interval - (time.monotonic() - started)))
    finally:
        if tty:
            say(WATCH_OFF)


def cmd_status(client, argv):
    mode, argv = take_color(argv, STATUS_USAGE)
    found, extra = split_options(argv, STATUS_USAGE, flags=("--json",))
    if found.get("--help"):
        say(STATUS_USAGE + "\n\nThe verdict and the findings; exit 1 when something needs you.\n")
        return 0
    if extra:
        raise UsageError("unexpected argument: %s" % extra[0], STATUS_USAGE)
    status = client.get_json("/api/status")
    if "--json" in found:
        say(json.dumps(status) + "\n")
    else:
        know_tools(client)
        say(term.render_status(status, term_width(), want_color(mode)))
    verdict = status.get("verdict") if isinstance(status.get("verdict"), dict) else {}
    return 1 if verdict.get("need_you") else 0


def param_text(name, p):
    kind = "|".join(map(str, p["choices"])) if p.get("choices") else str(p.get("type", "?"))
    default = p.get("default")
    return "%s:%s%s" % (name, kind, "" if default is None else "=%s" % default)


def cmd_list(client, argv):
    found, extra = split_options(argv, LIST_USAGE, flags=("--json",))
    if found.get("--help"):
        say(LIST_USAGE + "\n\nEvery tool: name (\"(agent)\" after an agent's), reads, changes, confirm or page only (only\n"
            "the page runs it, never hk run), hosts, parameters (name:type=default), title.\n"
            "One that's off or broken says so and why instead.\n")
        return 0
    if extra:
        raise UsageError("unexpected argument: %s" % extra[0], LIST_USAGE)
    tools = client.get_json("/api/tools")
    if "--json" in found:
        say(json.dumps(tools) + "\n")
        return 0
    rows = []
    for t in tools:
        name = term.safe(t["name"]) + (" (agent)" if t.get("layer") == "agent" else "")
        if t.get("off"):
            rows.append((name, "off: " + term.safe(t["off"]), None, None, None))
            continue
        if t.get("error"):
            rows.append((name, "broken: " + term.safe(t["error"]), None, None, None))
            continue
        hosts = t.get("hosts")
        mode = ("page only" if t.get("page_only") else "changes" if t.get("changes")
                else "confirm" if t.get("needs_confirm") else "reads")
        rows.append((name, mode,
                     term.safe(hosts if isinstance(hosts, str) else ",".join(hosts or [])),
                     term.safe(" ".join(param_text(n, p) for n, p in (t.get("params") or {}).items())),
                     term.safe(t.get("title") or "")))
    widths = [max((term.vwidth(r[i]) for r in rows if r[2] is not None), default=0) for i in range(4)]
    widths[0] = max([term.vwidth(r[0]) for r in rows], default=0)    # a broken tool's error does not widen the columns
    out = []
    for r in rows:
        cells = [r[i] + " " * (widths[i] - term.vwidth(r[i])) for i in range(4) if r[i] is not None] \
            if r[2] is not None else [r[0] + " " * (widths[0] - term.vwidth(r[0])), r[1]]
        out.append("  ".join(cells + ([r[4]] if r[4] else [])).rstrip() + "\n")
    say("".join(out))
    return 0


def _kv(token):
    m = re.fullmatch(r"([A-Za-z_][\w.-]*)=(.*)", token, re.S)
    return (m.group(1), m.group(2)) if m else None


def parse_run(argv, usage=RUN_USAGE, host_word=False):
    """(tool, host, args, detail, raw, fresh) of `hk run`, or None for help; `--key value`, `--key=value` and
    `key=value` are parameters. With `host_word`, as `hk read` has it, a second bare word is the host. `--fresh` is
    hk read's (a run now, never the stored detail); `hk run` always runs now, so it takes the word and needs it not."""
    tool = host = None
    args, detail, raw, fresh = {}, False, False, False
    rest = list(argv)
    i = 0
    only_positional = False
    while i < len(rest):
        a = rest[i]
        i += 1
        if not only_positional and a == "--":
            only_positional = True
        elif not only_positional and a in ("-h", "--help"):
            return None
        elif not only_positional and a.startswith("--"):
            name, eq, value = a[2:].partition("=")
            low = name.lower()
            if low == "host":
                if not eq:
                    if i >= len(rest):
                        raise UsageError("--host needs a value", usage)
                    value, i = rest[i], i + 1
                host = value
            elif low in ("detail", "raw", "fresh"):
                try:
                    on = parse_bool(value) if eq else True
                except ValueError as e:
                    raise UsageError("--%s: %s" % (low, e), usage)
                if low == "detail":
                    detail = on
                elif low == "raw":
                    raw = on
                else:
                    fresh = on
            else:
                if not eq:
                    nxt = rest[i] if i < len(rest) else None
                    # before the tool name a bare --flag is a flag (`--dry unit-restart`); a value then needs `=`
                    if tool is not None and nxt is not None and not nxt.startswith("--") and _kv(nxt) is None:
                        value, i = nxt, i + 1
                    else:
                        value = "true"    # a flag: `--dry` is dry=true
                args[name] = value
        elif not only_positional and a.startswith("-") and len(a) > 1:
            raise UsageError("unknown option: %s" % a, usage)
        elif _kv(a):    # a tool name has no "=", so key=value may come before it
            key, value = _kv(a)
            if key.lower() == "host":
                host = value
            else:
                args[key] = value
        elif tool is None:
            tool = a
        elif host_word and host is None:
            host = a
        else:
            raise UsageError("unexpected argument: %s (parameters are key=value)" % a, usage)
    if tool is None:
        raise UsageError("a tool name is needed (see: hk list)", usage)
    return tool, host, args, detail, raw, fresh


PARAM_HELP = "Write a value with an = in it as grep=a=b or --grep=a=b: --grep a=b reads as two, grep=true and a=b.\n"
RUN_CUT = "housekeepd closed the connection before the run finished"    # a run's stream ended with no `done`
# Why Claude Code's own `hk` (HK_AGENT set) runs nothing and taps nothing with no case in HK_CASE: the case a run or a tap
# names is what tells a turn's from the user's (a run that names none reaches the door as by hand)
NO_TURN_CASE = ("a Claude turn's run or tap names its case, which tells it from the user's own, and HK_CASE here is not a "
                "case number. Leave HK_CASE as it was set")


def _turn_case():
    """The case number HK_CASE holds ("" for none, or for anything else: a case is digits)."""
    case = os.environ.get("HK_CASE", "").strip()
    return case if case.isascii() and case.isdigit() else ""


def _tap_body(reason=""):
    """The body of a tap on a case, a finding or the safe list: its reason, and the turn's own case when a Claude turn types
    it, whose tap it then is, by name."""
    case = _turn_case()
    if "HK_AGENT" in os.environ and not case:
        raise Fail(2, NO_TURN_CASE)
    return {**({"reason": reason} if reason else {}), **({"case": case} if case else {})}


def cmd_run(client, argv):
    parsed = parse_run(argv)
    if parsed is None:
        say(RUN_USAGE + "\n\nRuns the tool on housekeepd and streams its output (rendered on a terminal, raw markdown\n"
            "otherwise or with --raw). A tool that changes something or takes a confirm is run: typing the command is the confirmation,\n"
            "except for a tool only the page runs (hk list says \"page only\"): that one is refused here.\n"
            + PARAM_HELP
            + "Exit: the tool's own, 124 timed out, 255 host unreachable, 2 a refused argument or a tool only the page runs.\n")
        return 0
    tool, host, args, detail, raw, _ = parsed
    if "HK_AGENT" in os.environ and not _turn_case():
        raise Fail(2, NO_TURN_CASE)
    # every `hk run` sends `by_hand`, a Claude turn's too: a run that names no case is the user's own word, so a unit on
    # the site's no-restart list runs; the case a turn's run names (`_stream_tool`) is what makes the door refuse a
    # restart that is no fix for it (docs/design.md, "Units whose restart is no fix"), and any hold of update-hold
    # (a turn holds with `hk hold`, which gives the weigh's start itself)
    payload = {"tool": tool, "args": args, "detail": detail, "confirm": True, "by_hand": True}
    return _stream_tool(client, payload, host, raw)


def cmd_read(client, argv):
    parsed = parse_run(argv, READ_USAGE, host_word=True)
    if parsed is None:
        say(READ_USAGE + "\n\nRuns a tool that only reads, as hk run does, and never needs a tap: it is the same request\n"
            "with no confirmation, so a tool that takes a confirm is refused. The word after the tool is the host.\n"
            "--detail of a tool that keeps its detail (keep_detail in its tool.toml) prints the detail of its last\n"
            "run at once, and says first, on stderr, how old it is; --fresh, or any key=value, runs it now instead.\n"
            + PARAM_HELP
            + "Exit: the tool's own, 124 timed out, 255 host unreachable, 2 a refused argument or such a tool.\n")
        return 0
    tool, host, args, detail, raw, fresh = parsed
    if detail and not args and not fresh:
        kept = _kept_detail(client, tool, host)
        if kept is not None:
            return _show_kept(client, kept, raw)
    try:
        return _stream_tool(client, {"tool": tool, "args": args, "detail": detail}, host, raw)
    except Fail as e:
        if e.status == 409 and e.message == CONFIRM_REQUIRED:
            raise Fail(2, "%s takes a confirm: use hk run" % tool) from None
        raise


def _kept_detail(client, tool, host):
    """The stored detail of (tool, host) from GET /api/detail, or None to run it now: the tool keeps none, nothing is
    stored yet, or housekeepd refused (an older one has no such route; a run says what is wrong with the rest)."""
    q = {"tool": tool}
    if host:
        q["host"] = host
    try:
        kept = client.get_json("/api/detail?" + urlencode(q))
    except Fail as e:
        if e.status is None:    # not answering, or the token refused: a run would fail alike
            raise
        return None
    return kept if kept.get("kept") else None


def _show_kept(client, kept, raw):
    """Prints a stored detail as a run's output is printed, first on stderr (a pipe or a cut result keeps it) the
    server's words for when its run was, how long ago, and why none since replaced it, and returns the exit its run
    had."""
    words = "%s, %s" % (kept["said"], _age_of(kept["at"]))
    if kept.get("why"):
        words += "; " + kept["why"]
    again = "hk read %s %s --detail --fresh" % (kept["tool"], kept["host"])
    say("%s; %s runs it now\n" % (term.safe(words), term.safe(again)), sys.stderr)
    output = kept["output"]
    tty = sys.stdout.isatty()
    if tty and not raw:
        know_tools(client)
        say(term.render_stream(output, term_width(), want_color("auto"), history_values(client), kept["host"]))
    else:
        say(term.defuse(output) if tty else output)
    return _run_exit({"exit": kept["exit"]})


def _stream_tool(client, payload, host, raw):
    """POST /api/run, its output as it comes; the exit code. Every run sends the turn's own case when `HK_CASE` is set:
    the run's row names the case it was for, and the case also selects the door's refusal of a restart that is no fix
    and of a hold (a turn holds with `hk hold`), which a run with no case is spared."""
    if host:
        payload["host"] = host
    case = _turn_case()
    if case:
        payload["case"] = case
    tty = sys.stdout.isatty()
    live = None
    if tty and not raw:
        know_tools(client)
        live = term.LiveStream(term_width(), want_color("auto"), history_values(client),
                               host=host or term.ONE_HOST.get(payload["tool"].lower()))    # typed with none: its one host
    done = None
    try:
        for event in client.stream_run(payload):
            if isinstance(event.get("done"), dict):
                done = event["done"]
            elif isinstance(event.get("out"), str):
                if live:
                    say(live.feed(event["out"]))
                else:    # raw: as it came, except that a terminal never gets the tool's control sequences
                    say(term.defuse(event["out"]) if tty else event["out"])
    finally:
        if live:
            say(live.finish())    # also when the stream was cut: what arrived is drawn
    if done is None:
        raise Fail(3, RUN_CUT)
    return _run_exit(done)


def run_end(done):
    """(exit code, why) of a finished run: why is the reason (`exit 1: <last stderr line>`) or the plain cause, as safe
    text, for a failure (a nonzero code); `hk tui` says it too."""
    code = done.get("exit")
    if done.get("timed_out"):
        code, why = 124, "timed out"
    elif done.get("unreachable"):
        code, why = 255, "host unreachable"
    elif not isinstance(code, int) or isinstance(code, bool):
        code, why = 1, "no exit status"
    else:
        code, why = (code if 0 <= code <= 255 else 128 - code if code < 0 else 1), "exit %d" % code
    return code, term.safe(done.get("reason") or why)


def _run_exit(done):
    """The exit code of a finished run; a failure says why on stderr."""
    code, why = run_end(done)
    if code:
        say("hk: %s\n" % why, sys.stderr)
    return code


def _metric_list(client, found):
    """`hk history` with no metric: the names there are, those with a sample in the time a read of one would show."""
    if found.get("--from") or found.get("--to"):
        raise UsageError("--from and --to go with a metric: the list takes --since", HISTORY_USAGE)
    since = found.get("--since") or "24h"
    data = client.get_json("/api/metrics?" + urlencode({"since": since, "host": found.get("--host") or ""}))
    if "--json" in found:
        say(json.dumps(data) + "\n")
        return 0
    names, host = data.get("metrics") or [], data.get("host")
    say(term.safe("%s · last %s · %s metric%s" % (host or "every host", since, len(names) or "no",
                                                  "" if len(names) == 1 else "s")) + "\n")
    if names:
        say("".join(_table([[term.safe(m)] + ([] if host else [term.safe(", ".join(data["hosts"][m]))]) for m in names])))
    return 0


def cmd_history(client, argv):
    found, positional = split_options(argv, HISTORY_USAGE, flags=("--json",),
                                      valued=("--host", "--since", "--from", "--to"))
    if found.get("--help"):
        say(HISTORY_USAGE + "\n\nA sparkline of the metric with its last value, min (when), avg and max (when), its unit where its\n"
            "name has one and the number of samples; a blank in it is a time with no sample. --json for the\n"
            "points, every one ([time, min, avg, max]). --since takes 30m, 24h, 7d (default 24h), back from --to\n"
            "when that is given; --from/--to take ISO times.\n"
            "With no metric: the names with a sample in that time, one a line, each with the hosts that have it\n"
            "(--host H: that host's alone). A name no host has is refused (exit 2); \"no data\" is a metric that is\n"
            "there, with no sample in that time.\n")
        return 0
    if len(positional) > 1:
        raise UsageError("unexpected argument: %s" % positional[1], HISTORY_USAGE)
    if not positional:
        return _metric_list(client, found)
    q = {"metric": positional[0]}
    for key in ("host", "since", "from", "to"):
        if found.get("--" + key):
            q[key] = found["--" + key]
    width = min(60, term_width())
    data = client.get_json("/api/history?" + urlencode(q if "--json" in found else {**q, "points": width}))
    if "--json" in found:
        say(json.dumps(data) + "\n")
        return 0
    points = data.get("points") or []
    where = "%s on %s" % (term.safe(data.get("metric", positional[0])), term.safe(data.get("host", "?")))
    back = q.get("since", "24h")
    span = "from %s to %s" % (q["from"], q.get("to", "now")) if "from" in q else "%s up to %s" % (back, q["to"]) if "to" in q \
        else "last %s" % back
    if not points:
        say(term.clip("%s · %s · no data" % (where, span), term_width()) + "\n")
        return 0
    now = time.time()
    if data["first"]:
        span += ", since " + charts.when(data["first"], now)
    span += " · %d sample%s" % (data["count"], "" if data["count"] == 1 else "s")
    amount = lambda v: charts.amount(v, data["unit"])
    words = "last %s%s · min %s (%s) · avg %s · max %s%s (%s)" % (
        amount(data["last"][1]), " (%s)" % charts.when(data["last"][0], now) if data["old"] else "", amount(data["low"][1]), charts.when(data["low"][0], now), amount(data["avg"]),
        amount(data["high"][1]), charts.beyond(data["low"][1], data["high"][1], data["unit"]), charts.when(data["high"][0], now))
    say("\n".join([term.clip("%s · %s" % (where, span), term_width()), term.over_time(data, width),
                   *term.wrap(words, term_width())]) + "\n")
    return 0


# -- inventory --------------------------------------------------------------------------------------

INVENTORY_HELP = """%s

What the inventory tool stored, one row a line: host, kind, source, name, version, flags. A program's flags say
`running`, and what it exposes (`exposed:*`), as of the host's last whole read; one not running then keeps its row
without them for 7 days. Each word must be in a row's name or source, in any case. A word that names a host (when
several do, the first) is the host instead; --host H names it outright, and a -- anywhere on the line makes every word
a word, so `hk inventory -- web1` searches that word on every host. At most 64 words.

With no words and no --kind, or a host alone: the counts per host, then every row but the packages (their counts are in
the first lines; --kind package lists them).

Options:
  --host H        The host, by name, address or alias: every word is then a word.
  --kind K        Only these kinds, comma-separated or repeated: %s.
  --changes 7d    What changed in that window instead, packages included: new, changed or gone, newest first. A
                  container that no unit runs, with --rm or restart policy no, is no change: its row is listed. It
                  says which hosts were not read whole inside the window (stderr, first), and says "nothing changed"
                  only of the hosts that were, naming them.
  --limit N       How many rows or changes at most (a whole number above 0; default all); a read that was cut says
                  so on stderr, first.
  --json          The raw answer.

Exit: 0 shown, even with nothing to show; 2 a wrong command line; 3 housekeepd not answering."""
COLUMN_MAX = 40    # a longer cell sticks out, and doesn't pad every other row


def _table(rows):
    """Lines of `rows`, each a list of safe cells, in columns. The last column isn't padded."""
    widths = [min(COLUMN_MAX, max(term.vwidth(r[i]) for r in rows)) for i in range(len(rows[0]) - 1)]
    return ["  ".join([c + " " * (w - term.vwidth(c)) for c, w in zip(r, widths)] + r[-1:]).rstrip() + "\n" for r in rows]


def _kind_count(kind, n):
    return "%d %s" % (n, kind if n == 1 else "binaries" if kind == "binary" else kind + "s")


def _count_lines(counts):
    rows = [[term.safe(host), ", ".join(_kind_count(k, kinds[k]) for k in KINDS if k in kinds)]
            for host, kinds in counts.items()]
    return _table(rows) if rows else []


def _row_lines(rows):
    return _table([[term.safe(r[k]) or "-" for k in ("host", "kind", "source", "name", "version", "flags")] for r in rows])


def _change_lines(changes):
    def version(c):
        return ("%s -> %s" % (c["was"], c["version"])) if c["change"] == "changed" else c["version"]

    return _table([[_stamp(c["at"])] + [term.safe(v) or "-" for v in (c["host"], c["change"], c["kind"], c["source"],
                                                                      c["name"], version(c), c["flags"])]
                   for c in changes])


def _scope(data, hosts=None):
    """What a read covered, as the server settled it: `vps, kinds unit, matching openssl`. `hosts`: these only, by name."""
    parts = [", ".join(term.safe(h) for h in hosts) if hosts else term.safe(data["host"]) if data["host"] else "all hosts"]
    if data["kinds"] and not data.get("overview"):
        parts.append("kinds " + ",".join(data["kinds"]))
    if data["words"]:
        parts.append("matching " + term.safe(" ".join(data["words"])))
    return ", ".join(parts)


def _read_note(read, changes):
    """What an answer says of a host it could not speak for, or None when the host was read whole inside the window.
    `changes`: the answer is a changes one (rows have no window)."""
    name = term.safe(read["host"])
    if read["state"] == "never":
        return "%s: never been read whole by the inventory tool\n" % name
    if read["state"] == "late":
        return "%s: last read whole %s, so %s\n" % (name, term._age(read["age"]),
                                                    "what changed since is not known" if changes else "its rows are as of then")
    if read["state"] == "new":
        return "%s: first read whole %s, so nothing older is known\n" % (name, term._age(read["base_age"]))
    return None


def _notes(data, changes):
    """The notes of the hosts that were not read whole inside the window, one line each."""
    return [n for n in (_read_note(r, changes) for r in data["reads"]) if n]


def _show_changes(data, window):
    changes = data["changes"]
    if data["capped"]:
        say(_capped(changes, data), sys.stderr)
    say("".join(_notes(data, True)), sys.stderr)    # first, and not on stdout: a pipe or a cut result keeps it
    if not changes:
        fresh = [r["host"] for r in data["reads"] if r["state"] == "fresh"]
        if not fresh:
            say("not known what changed in the last %s (%s): no host's whole reads cover it\n"
                % (term.safe(window), _scope(data)))
        else:    # of the hosts read whole inside the window, and no other
            say("nothing changed in the last %s (%s)\n" % (term.safe(window), _scope(
                data, None if len(fresh) == len(data["reads"]) else fresh)))
        return 0
    n = data["total"]
    say("%d change%s in the last %s, newest first\n" % (n, "" if n == 1 else "s", term.safe(window))
        + "".join(_change_lines(changes)))
    return 0


def _capped(rows, data):
    return "showing %d of %d: narrow it with a host, words or --kind, or raise --limit\n" % (len(rows), data["total"])


def cmd_inventory(client, argv):
    found, words = split_options(argv, INVENTORY_USAGE, flags=("--json",), valued=("--changes", "--limit", "--host"),
                                 repeated=("--kind",))
    if found.get("--help"):
        say(INVENTORY_HELP % (INVENTORY_USAGE, ", ".join(KINDS)) + "\n")
        return 0
    limit = _utf8(found["--limit"]).strip() if "--limit" in found else ""    # the route says if it is no number of rows
    changes = _utf8(found.get("--changes", "")).strip()
    q = {"q": " ".join(_utf8(word) for word in words).strip(), "host": _utf8(found.get("--host", "")).strip(),
         "kind": ",".join(_utf8(kind) for kind in found.get("--kind", ())), "changes": changes, "limit": limit,
         "literal": "1" if "--" in argv else ""}
    data = client.get_json("/api/inventory?" + urlencode({name: value for name, value in q.items() if value}))
    if "--json" in found:
        say(json.dumps(data) + "\n")
        return 0
    if changes:
        return _show_changes(data, changes)
    rows, counts, host = data["rows"], data["counts"], data["host"]
    if not counts or (host and host not in counts):
        say("nothing stored %s: the inventory tool stores rows when a scheduled run ends\n"
            % ("for %s yet" % term.safe(host) if host else "yet"))
        return 0
    if data["capped"]:
        say(_capped(rows, data), sys.stderr)    # first, and not on stdout: a pipe or a cut result keeps it
    say("".join(_notes(data, False)), sys.stderr)
    out = []
    if data["overview"]:
        out += _count_lines({host: counts[host]} if host else counts)
        out.append("left out of the rows: %s (hk inventory --kind %s lists them)\n"
                   % (", ".join(data["left_out"]), ",".join(data["left_out"])))
    out += _row_lines(rows) if rows else ["no row matches (%s)\n" % _scope(data)]
    say("".join(out))
    return 0


# -- cases, tell, notes ---------------------------------------------------------------------------

TELL_HELP = """%s

Leaves a note for housekeepd's agent (the triage model). The note opens a case (source inbox). It checks
the note with its read-only tools and answers in the 08:00 digest ("Inbox:") or as a case. A note it cannot
settle that way goes to Claude Code, which starts on it by itself, once, where it is set up; until it is
settled the note stays under Needs you. Use it for a follow-up check the user agreed to, something to look
at later, or something urgent found outside your own task.
With triage off, an urgent note pushes untriaged after 3 minutes, and a deferred one waits for
Claude Code under Needs you.

TEXT            The note: the remaining words, joined by spaces. `-` alone reads the whole note from
                stdin instead (use it for several lines or text with quotes). At most 4 KB (4096 bytes,
                UTF-8). Put -- before words that start with a dash.
--after DATE    Deferred, the default: the note waits for the first daily look (07:30, local time) on
                or after DATE. DATE is YYYY-MM-DD (a local date), today or tomorrow; default today
                (the next daily look).
--urgent        Looked at now; the usual push rules decide whether the phone buzzes. --after is then
                ignored, and the answer says so.
--security      A security matter: looked at now and always pushed (implies --urgent).
--host H        The host the note is about (name, address or alias; default: the daemon's own host).
--from NAME     Who is telling: an agent, project or session name, shown on the case (also --sender).
--json          Print housekeepd's answer as JSON ({"case", "when", "triage"?, "note"?};
                "triage": "off" says triage_url or triage_key is not set, so nothing triages
                the note).

Options may come before or after the words, in any case; --urgent=no and the like are read as booleans.

Prints one line:
  case <id>: triaged now
  case <id>: waits for the daily look on or after YYYY-MM-DD
and with triage off (no triage_url or triage_key):
  case <id>: pushes in 3 min without a why (triage off)      (urgent or security)
  case <id>: waits for Claude Code (triage off)              (deferred)
and on a second line any note from housekeepd (--after ignored for an urgent note).
`hk case <id>` shows the case and the answer later; `hk cases --open` lists what is still open.

Exit: 0 told, 1 housekeepd failed (a server error; the reason is on stderr), 2 refused with the
reason on stderr (empty or over 4 KB, a bad date, an unknown host, a wrong option; nothing is
told), 3 housekeepd not answering or not run as root (it needs root's CLI token).

Examples:
  hk tell --after 2026-11-09 --from nightly-backup "confirm both restic repos were pruned on 2026-11-08"
  hk tell --urgent --host gpu1 --from my-agent "the model server stopped answering after the 14:00 update"
  printf '%%s\\n' "line one" "line two" | hk tell --from my-agent -"""

CASES_HELP = """%s

hk cases lists the newest 200 cases, newest first; a closed one is kept for a year, and opens by its number when the
list no longer shows it (hk case N). One line each:
  <id> <state> <host> <kind> <age> <title> — <the first line of the why, or "kept quiet by …">
state is open, needs-claude (a note triage could not settle), claude-looked (such a note Claude has looked at) or
closed. --open lists the open ones only. hk show --suggestions lists the suggestions waiting, then the tasks.
hk case <id> shows one case: its header, evidence, the triage model's why and suggestions, the fix on offer (tap it
on the page or the push), then the timeline with tool outputs folded; --detail unfolds them.
--json prints housekeepd's answer as it is. Exit: 0 shown, 2 no such case, 3 housekeepd not answering."""

NOTES_HELP = """%s

The notes the triage model reads for each host (the page edits them too; "Noise" and "Should have pushed" taps add
lines). With no HOST, every host's notes. With HOST, that host's notes as they are.
--set TEXT replaces that host's notes; --append TEXT adds TEXT as a new line. TEXT `-` reads stdin.
A secret in TEXT is not kept: it is saved as `[redacted]`, and hk says so.
--read FILE names the `hk notes HOST` output TEXT was edited from: if the notes changed since, the save is refused
(reload and edit again).
A host's notes are at most 8192 bytes. --json prints housekeepd's answer (notes and Expected items).
Exit: 0 done, 2 unknown host, over the limit, a refused save or a wrong option, 3 housekeepd not answering."""

SAFE_HELP = """%s

The safe list: each entry is a fix housekeepd runs by itself, at most once a day, when its card finds that problem
again; an offer is a fix that worked once, waiting for your approval. With no action (or `list`, `ls`), one line per
entry (its state, host, card, key and fix, when and how it was approved and resumed, its last run,
and why it is paused or can't run), then the open offers (approve one with its id; the page and the
push approve them too).
  pause ENTRY      stop running it until resumed
  resume ENTRY     run it again, from the next time the problem appears (also: unpause)
  remove ENTRY     forget it (also: rm, delete)
  approve OFFER    make the offer an entry, or resume its entry (also: accept)
The action and the id may come in either order; `12`, `'#12'` (an unquoted #12 is a shell comment) and `entry 12`
all name 12; `entry` goes with pause, resume and remove, `offer` with approve. --json prints housekeepd's
answer as it is. Exit: 0 done, 2 no such entry or offer, an offer already used or expired, or a wrong command line,
3 housekeepd not answering."""


def _stdin_text():
    return sys.stdin.buffer.read().decode("utf-8", "replace").rstrip("\n")    # a log has bytes that aren't UTF-8


def _utf8(text):
    """Text for a request body: an argument's bytes that weren't UTF-8 (Python keeps them as lone surrogates) become
    U+FFFD, as a stdin read does."""
    return text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def _case_state(c):
    if c.get("closed") is not None:
        return "closed"
    if c.get("claude_label") == "Claude looked":
        return "claude-looked"
    return "needs-claude" if c.get("needs_claude") else "open"


def _age_of(ts):
    return term._age(time.time() - ts) if isinstance(ts, (int, float)) else "?"


def _stamp(ts, fmt="%Y-%m-%d %H:%M"):
    return time.strftime(fmt, time.localtime(ts)) if isinstance(ts, (int, float)) else "?"


# one case: `12`, `#12`, `case/12`, or its tag as hk prints it (`[case 12]`), one word: quoted when it holds spaces
CASE_ID = re.compile(r"\s*\[?\s*(?:#|cases?[\s/#:]*)?(\d+)\s*\]?\s*", re.I)


def _case_id(text, usage=CASE_USAGE):
    """The id in `12`, `#12`, `case/12`, `case 12` or the tag hk prints after a note, `[case 12]`; UsageError otherwise."""
    m = CASE_ID.fullmatch(text)
    if not m or len(m.group(1)) > 12:
        raise UsageError("a case id is a number (got: %s)" % text, usage)
    return int(m.group(1))


def cmd_cases(client, argv):
    """hk cases / hk case: the list, or one case when an id is given (either word does both)."""
    found, positional = split_options(argv, CASES_USAGE, flags=("--json", "--open", "--detail"), words_from=_reason_started)
    if found.get("--help"):
        say(CASES_HELP % CASES_USAGE + "\n")
        return 0
    positional = _joined(positional)    # hk's tag pasted unquoted, `[case 41]`, is one word here
    if len(positional) > 1:
        return _tap_case(client, positional, "--json" in found)
    return _show_cases(client, found, positional)


def cmd_show(client, argv):
    """hk show: what hk cases and hk case print, and nothing else: the two-word form that taps a case isn't here, so a
    rule can let it through with no tap."""
    found, positional = split_options(argv, SHOW_USAGE, flags=("--json", "--open", "--detail", "--suggestions"))
    if found.get("--help"):
        say(CASES_HELP % SHOW_USAGE + "\n")
        return 0
    if "--suggestions" in found:
        if positional:
            raise UsageError("--suggestions lists them all: it takes no case id", SHOW_USAGE)
        return _show_suggestions(client, "--json" in found)
    positional = _joined(positional)
    if len(positional) > 1:
        raise UsageError("one case id at most: hk show only reads (hk case %s taps it)" % " ".join(positional),
                         SHOW_USAGE)
    return _show_cases(client, found, positional, SHOW_USAGE)


def _settle_args(argv):
    """(--json, --help, the answer's words). Options only before the answer's first word; `--` ends them, and from the
    first other word on everything is the answer. A word that looks like an option (`--name`) but isn't one is refused:
    a typo mustn't close the note with itself as the answer. `-` alone is stdin; `- a bullet` is text."""
    as_json = helped = False
    i = 0
    while i < len(argv):
        a = argv[i]
        name, eq, value = a.partition("=")
        if a == "--":
            i += 1
            break
        if a in ("-h", "--help"):
            helped = True
        elif name.lower() == "--json":
            try:
                as_json = parse_bool(value) if eq else True
            except ValueError as e:
                raise UsageError("%s: %s" % (name, e), SETTLE_USAGE)
        elif re.match(r"--[A-Za-z]", a):
            raise UsageError("unknown option: %s (put -- before an answer that starts like one)" % a, SETTLE_USAGE)
        else:
            break
        i += 1
    return as_json, helped, argv[i:]


def cmd_settle(client, argv):
    as_json, helped, words = _settle_args(argv)
    if helped:
        say(SETTLE_USAGE + "\n\nClaude's answer to the note it is working on, the case in HK_CASE. It closes the note, the "
            "digest's Inbox\nshows the answer's first line, and nothing pushes. Words are joined by spaces; `-` alone reads "
            "the answer from stdin;\n--json only before the answer, and -- before an answer that starts with a dash. "
            "At most 4 KB. Refused unless the case is an\nopen note, not a security matter, with Claude running on it. "
            "Exit: 0 settled, 2 refused with the reason, 3 housekeepd not answering.\n")
        return 0
    case = os.environ.get("HK_CASE", "").strip()
    if not case.isascii() or not case.isdigit():
        raise UsageError("HK_CASE must name the case: hk settle answers only the case Claude was started on", SETTLE_USAGE)
    answer = _stdin_text() if words == ["-"] else _utf8(" ".join(words))
    if not answer.strip():
        raise UsageError("the answer is needed", SETTLE_USAGE)
    reply = client.post_json("/api/settle", {"case": int(case), "answer": answer})
    say(json.dumps(reply) + "\n" if as_json else "case %s: settled\n" % reply.get("case"))
    return 0


def _show_suggestions(client, as_json):
    """The waiting suggestions, then the tasks, from the status's open cases: one list for the page and for this. One
    that only the user's word ends (`yours`) is a row under Needs you, in `hk status`, and not listed here too."""
    open_cases = client.get_json("/api/status").get("open_cases") or []
    ideas = [c for c in open_cases if isinstance(c, dict) and c.get("kind") == "suggestion" and not c.get("yours")]
    waiting, tasks = ([c for c in ideas if c.get("idea") == idea] for idea in ("new", "task"))
    if as_json:
        say(json.dumps({"waiting": waiting, "tasks": tasks}) + "\n")
        return 0
    out = []
    for name, rows in (("Waiting", waiting), ("Tasks", tasks)):
        if rows:
            out.append(name + ":\n")
        out += [term.safe("  %s %s %s %s" % (c.get("id"), ", ".join(map(str, c.get("hosts") or [])), _age_of(c.get("opened")),
                                             c.get("title") or "")) + "\n" for c in rows]
    say("".join(out) or "No suggestions waiting.\n")
    return 0


def _show_cases(client, found, positional, usage=CASE_USAGE):
    """The list, or the one case in `positional`; `usage` is the command's own, for a case id that isn't one."""
    if positional:
        return _show_case(client, _case_id(positional[0], usage), "--json" in found, "--detail" in found)
    data = client.get_json("/api/cases" + ("?open=1" if "--open" in found else ""))
    if "--json" in found:
        say(json.dumps(data) + "\n")
        return 0
    out = []
    for c in data.get("cases") or []:
        line = "%s %s %s %s %s %s" % (c.get("id"), _case_state(c), c.get("host"), c.get("kind"),
                                      _age_of(c.get("opened")), c.get("title") or "")
        if c.get("why") or c.get("quiet_text"):
            line += " — " + str(c.get("why") or c["quiet_text"])
        out.append(term.safe(line) + "\n")
    say("".join(out))
    return 0


TAP_WORDS = {"dismiss": "dismiss", "dismissed": "dismiss", "close": "dismiss", "expected": "expected",
             "expect": "expected", "accept": "accept", "accepted": "accept", "task": "task", "make-it-a-task": "task",
             **{word: "resolve" for word in RESOLVE_WORDS}}
TAP_DONE = {"dismiss": "dismissed", "expected": "marked expected", "accept": "accepted", "task": "kept as a task"}
REASON_TAPS = ("resolve", "dismiss", "accept", "task")    # with the id first, the words after one of these are its reason
# a fold's cases as hk prints them (`[cases 12-13, 15-21, 25]`), one word: quoted when it holds spaces
_ONE = r"#?\d{1,12}(?:-\d{1,12})?"
CASE_LIST = re.compile(r"\s*\[?\s*(?:cases?[\s/#:]*)?(%s(?:\s*,\s*%s)*)\s*,?\s*\]?\s*" % (_ONE, _ONE), re.I)
REQUEST_LINE_MAX = 65536 - 64    # bytes of ids one Dismiss request carries: http.server reads the request line with
#   readline(65537) and answers 414 past 65,536 bytes; 64 for "POST /api/cases/", "/dismiss HTTP/1.1" and the line end


def _joined(words):
    """The words with a list typed across several at the start (`12-13, 15-21, 25`, or hk's tag pasted unquoted,
    `[cases 12-13, 15-21]`) as one word: the longest run of leading words that reads as one list, in one pass."""
    words = list(words)
    for k in range(len(words), 1, -1):
        if CASE_LIST.fullmatch(" ".join(words[:k])):
            return [" ".join(words[:k])] + words[k:]
    return words


def _case_ref(word):
    """A case id, or a list of them (with a comma or a range), as one word."""
    return bool(CASE_ID.fullmatch(word) or (CASE_LIST.fullmatch(word) and re.search(r"[,-]", word)))


def _case_list(word, usage=CASE_USAGE):
    """The ids in `12-13,15-21,25` (or the bracketed form hk prints), in order, each once; UsageError for a range
    that runs backwards."""
    m = CASE_LIST.fullmatch(word)
    if not m:
        raise UsageError("a case list is ids and ranges joined by commas, such as 12-13,15-21 (got: %s)" % word,
                         usage)
    spans = []
    for part in m.group(1).split(","):
        a, _, b = part.strip().lstrip("#").partition("-")
        lo, hi = int(a), int(b or a)
        if hi < lo:
            raise UsageError("the range %s runs backwards" % part.strip(), usage)
        spans.append((lo, hi))
    size = sum((hi - lo + 1) * (len(str(hi)) + 1) for lo, hi in spans)    # counted before anything is built
    if size > REQUEST_LINE_MAX:
        raise UsageError("the list names %d cases, more than one request carries: check the range (a fold is the list "
                         "hk status prints)" % sum(hi - lo + 1 for lo, hi in spans), usage)
    return list(dict.fromkeys(i for lo, hi in spans for i in range(lo, hi + 1)))


def _tap_word(text):
    """The API verb for a tap word (any case; `should have pushed` may be several words), else None."""
    word = re.sub(r"[\s_-]+", "-", text.strip().lower())
    return TAP_WORDS.get(word) or teach_verb(word)


def _reason_started(words):
    """`hk case <id> dismiss|accept|task` has a word after it: that word starts the reason."""
    words = _joined(words)
    return len(words) > 2 and _case_ref(words[0]) and _tap_word(words[1]) in REASON_TAPS


def _tap_case(client, positional, as_json):
    """hk case <id> <verb>, the id and the verb in either order, and with the id first the reason of a verb that has
    one: every later word, so a number in it is no second id."""
    reason = ""
    if _reason_started(positional):
        positional, reason = positional[:2], _utf8(" ".join(positional[2:]))
    ids = [i for i, p in enumerate(positional) if _case_ref(p)]
    if len(ids) != 1 or ids[0] not in (0, len(positional) - 1):
        raise UsageError("one case id and one action are needed", CASE_USAGE)
    ref = positional.pop(ids[0])
    verb = _tap_word(" ".join(positional))
    if verb is None:
        raise UsageError("unknown action: %s (resolve, dismiss, noise, should-push, expected, accept or task)"
                         % " ".join(positional), CASE_USAGE)
    if not CASE_ID.fullmatch(ref):
        if verb != "dismiss":
            raise UsageError("only dismiss takes several cases (a fold of notes): %s one case at a time" % verb,
                             CASE_USAGE)
        return _dismiss_list(client, _case_list(ref), reason, as_json)
    cid = _case_id(ref)
    if verb == "resolve":
        return _resolve(client, cid, reason, as_json)
    answer = client.post_json("/api/cases/%d/%s" % (cid, verb), _tap_body(reason))
    if reason and verb != "dismiss":
        say("hk: a reason is kept only with resolve and dismiss: this one wasn't\n", sys.stderr)
    say(json.dumps(answer) + "\n" if as_json else tap_text(verb, answer, cid, reason) + "\n")
    return 0


def tap_text(verb, answer, cid, reason=""):
    """The line `hk case <id> <verb>` says for the server's answer (hk resolve's own line for a Resolve; `hk tui` says
    these too): safe text, no newline. `reason` is what was sent with it."""
    if answer.get("already") and verb == "dismiss":
        kept = ": the reason wasn't kept" if reason else ""
        return term.safe("case %d: closed already (%s)%s" % (cid, answer.get("closed") or "how isn't known", kept))
    if answer.get("already"):
        return "case %d: accepted already" % cid
    if answer.get("note"):
        return term.safe("case %d: added to the host's notes: %s" % (cid, answer["note"]))
    return "case %d: %s" % (cid, TAP_DONE.get(verb, "done"))


def _dismiss_list(client, ids, reason, as_json):
    """hk case 12-13,15-21 dismiss: one Dismiss of a fold of notes (the server takes a list only when it is one fold:
    one source, host and title), said with the fold's host and title."""
    answer = client.post_json("/api/cases/%s/dismiss" % ",".join(map(str, ids)), _tap_body(reason))
    say(json.dumps(answer) + "\n" if as_json else dismiss_text(answer, ids, reason) + "\n")
    return 0


def dismiss_text(answer, ids, reason=""):
    """The line for the server's answer to a Dismiss of `ids`: a fold of notes (said with the fold's host and title), or
    one case (tap_text's). `hk tui` says it too. Safe text, no newline."""
    if len(ids) == 1:
        return tap_text("dismiss", answer, ids[0], reason)
    done, before = answer.get("dismissed") or [], answer.get("closed_already") or []
    what = "%s: %s" % (answer["host"], answer["title"]) if answer.get("host") else "cases " + term.case_ranges(ids)
    if done:
        line = "%d note%s dismissed: %s" % (len(done), "" if len(done) == 1 else "s", what)
        line += "; closed already: case%s %s" % ("" if len(before) == 1 else "s", term.case_ranges(before)) if before else ""
    else:
        line = "closed already: %s (case%s %s)" % (what, "" if len(before) == 1 else "s", term.case_ranges(before))
    return term.safe(line)


def cmd_dismiss(client, argv):
    """hk dismiss --finding N [reason...]: Dismiss on a note's own row, which may have no case to name (the page's Dismiss
    on that row); every word after the options is the reason. A case is `hk case <id> dismiss`: a bare number is refused,
    since a case's id and a finding's can be the same number."""
    found, words = split_options(argv, DISMISS_USAGE, flags=("--json",), valued=("--finding",), words_from=0)
    if found.get("--help"):
        say(DISMISS_USAGE + "\n\nDismiss on a note, by its finding's number (hk status prints it, [finding N]): the note "
            "leaves the page, the\ncounts and the digest, with no push, until its tool reports it in other words or at "
            "another level, or stops\nreporting it (a later report is then a new note). A note of an event goes as it does "
            "on its case. A warn,\na fail, a hog and a security item take no Dismiss. Every word after the options is the "
            "reason, kept with\nthe case that records the Dismiss. Exit: 0 dismissed (now or before), 2 it takes no "
            "Dismiss, no such finding or\na wrong command line, 3 housekeepd not answering.\n")
        return 0
    if "--finding" not in found:
        raise UsageError("the note's finding is needed: --finding N, as hk status prints it (a case: hk case <id> "
                         "dismiss)", DISMISS_USAGE)
    fid = _finding_id(found["--finding"], DISMISS_USAGE)
    reason = _utf8(" ".join(words))
    answer = client.post_json("/api/findings/%d/dismiss" % fid, _tap_body(reason))
    say(json.dumps(answer) + "\n" if "--json" in found else finding_dismiss_text(answer, fid, reason) + "\n")
    return 0


def finding_dismiss_text(answer, fid, reason=""):
    """The line for the server's answer to a Dismiss of finding `fid` (`hk tui` says it too): its host and the note's
    words, so a number typed for the wrong note is seen at once. Safe text, no newline."""
    host = " on %s" % answer["host"] if answer.get("host") else ""
    words = ": %s" % answer["text"] if answer.get("text") else ""
    if answer.get("already"):
        kept = "; the reason wasn't kept" if reason else ""
        return term.safe("finding %d%s: closed already (case %s: %s%s)%s" % (
            fid, host, answer.get("case"), answer.get("closed") or "how isn't known", kept, words))
    return term.safe("finding %d%s: dismissed (case %s)%s" % (fid, host, answer.get("case"), words))


def _resolve(client, cid, reason, as_json):
    """Resolve, for hk resolve and hk case <id> resolve: exit 0 when the case closed with no check or after a check that
    found the finding gone, or had closed before; 1 when its check found the finding still there or could not tell,
    also when the case closed on the person's word all the same (the line says so). A check runs the finding's tool, so
    the wait is the tool's: the server ends it at the tool's timeout, and hk waits for that answer as hk run does."""
    answer = client.post_json("/api/cases/%d/resolve" % cid, _tap_body(reason), timeout=None)
    say(json.dumps(answer) + "\n" if as_json else resolve_text(answer, cid, reason) + "\n")
    return 0 if answer.get("already") or answer.get("check") in (None, "fixed") else 1


def resolve_text(answer, cid, reason=""):
    """The line for the server's answer to a Resolve (`hk tui` says it too): closed already, resolved, or what its
    check found. Safe text, no newline."""
    check = answer.get("check")
    if answer.get("already"):
        kept = ": the reason wasn't kept" if reason else ""
        return term.safe("case %d: closed already (%s)%s" % (cid, answer.get("closed") or "how isn't known", kept))
    if check is None:
        return term.safe("case %d: %s" % (cid, answer.get("closed") or "resolved"))
    head = {"fixed": "fixed", "still": "still there", "unknown": "not known"}.get(check, str(check))
    closed = " (closed: %s)" % answer["closed"] if answer.get("closed") else ""
    return term.safe("case %d: %s: %s%s" % (cid, head, answer.get("words") or "", closed))


def cmd_resolve(client, argv):
    found, positional = split_options(argv, RESOLVE_USAGE, flags=("--json",), words_from=1)
    if found.get("--help"):
        say(RESOLVE_USAGE + "\n\nYou or Claude fixed the case. On a case about a finding (a failing check, a security item, "
            "a hog),\nit runs that finding's tool on its host now, as its scheduled run would, and closes the case only if "
            "the\nfinding is gone; otherwise the case stays open and hk says what is still there. A case you opened "
            "with Look\ninto it on a warn or a fail, or a detector's, closes all the same, as resolved by you, and "
            "the finding stays\non its card. Where the check ran but says it could not look at this one finding, "
            "your word ends it: the case\nand the finding close (a security case not before it has pushed). On a case "
            "with no finding (a note, a\ncapture, an ask, a security note once it has pushed), it closes it as "
            "resolved by you: never as dismissed,\nwhich means it was not a problem. Every word after the id is the "
            "reason, kept with the case.\nExit: 0 closed (with no check, or after one that found the finding gone) or "
            "closed before, 1 still there\nor the check could not tell, also when the case closed on your word all the "
            "same, 2 the case takes no\nResolve or a wrong command line, 3 housekeepd not answering.\n")
        return 0
    if not positional:
        raise UsageError("a case id is needed", RESOLVE_USAGE)
    return _resolve(client, _case_id(positional[0], RESOLVE_USAGE), _utf8(" ".join(positional[1:])), "--json" in found)


def cmd_expected(client, argv):
    found, positional = split_options(argv, EXPECTED_USAGE, flags=("--undo", "--json"))
    if found.get("--help"):
        say(EXPECTED_USAGE + "\n\nMarks one baseline item Expected (it stops counting against the Security card and "
            "never pushes),\nor with --undo forgets that mark: its next sighting counts it again, and pushes unless its case is still open. KEY is "
            "the item's\nkey as the page lists it (security: listen:tcp/9090:cockpit.socket, setuid: "
            "setuid:/usr/bin/sudo,\nlogins: login:root@203.0.113.9); a listener's port alone (listen:tcp/9090) "
            "names it when one program\nholds that port; a program's UDP ports in the host's ephemeral range are one "
            "item,\nlisten:udp/ephemeral:<program>, never a port of them; cve: cve:kev/openssl (all of one package's CVEs; cve:kev/program/webd "
            "and cve:kev/container/db\nname a program no package owns and a container), cve:kev/openssl:CVE-2026-1001 "
            "(one), or cve:kev:CVE-2026-1001 (that CVE on\neverything that carries it now). --undo\ntakes the same keys. "
            "Words after TOOL are joined by spaces. Exit: 0 done, 2 no such item or a wrong\ncommand line, 3 housekeepd "
            "not answering.\n")
        return 0
    if len(positional) < 3:
        raise UsageError("HOST, TOOL and KEY are needed", EXPECTED_USAGE)
    host, tool, key = positional[0], positional[1], " ".join(positional[2:])
    undo = "--undo" in found
    answer = client.post_json("/api/expected", {"host": host, "tool": tool, "key": key, "expected": not undo})
    if "--json" in found:
        say(json.dumps(answer) + "\n")
    elif not undo:
        say(term.safe("%s %s %s: expected" % (host, tool, answer.get("key") or key)) + "\n")
    elif answer.get("changed"):
        say(term.safe("%s %s %s: no longer expected (it counts again at its next sighting)" % (host, tool, key)) + "\n")
    else:
        say(term.safe("%s %s %s: was not marked expected; nothing to undo" % (host, tool, key)) + "\n")
    return 0


def _indented(text, lead="  "):
    return "".join(lead + term.safe(line) + "\n" for line in term.lines(str(text)) or [""])


def _show_case(client, cid, as_json, detail):
    c = client.get_json("/api/cases/%d" % cid)
    if as_json:
        say(json.dumps(c) + "\n")
        return 0
    out = case_text(c, detail)
    taps = [t for t in c.get("taps") or [] if isinstance(t, str)]
    if taps:
        out += "\n" + term.safe("Taps: hk case %s %s" % (c.get("id"), " | ".join(taps))) + "\n"
    say(out)
    return 0


def case_text(c, detail=False, unfold="--detail"):
    """One case's detail (GET /api/cases/<id>) as `hk show <id>` prints it, less its taps: the header, title, evidence,
    why, the fix on offer and the timeline, tool outputs folded unless `detail` (a fold names `unfold`, what unfolds
    it). Safe text, every line ending "\\n"; `hk tui` shows the same."""
    head = "case %s · %s · %s · %s · opened %s (%s)" % (c.get("id"), c.get("host"), c.get("kind"), _case_state(c),
                                                        _stamp(c.get("opened")), _age_of(c.get("opened")))
    out = [term.safe(head) + "\n", term.safe(c.get("title") or "") + "\n"]
    if c.get("closed") is not None:
        out.append(term.safe("closed %s: %s" % (_stamp(c["closed"]), c.get("close_reason") or "")) + "\n")
    if c.get("sender"):
        out.append(term.safe("from %s" % c["sender"]) + "\n")
    if c.get("evidence"):
        out += ["\nEvidence:\n", _indented(c["evidence"])]
    v = c.get("verdict") if isinstance(c.get("verdict"), dict) else {}
    why = "Why (%s)" % (v.get("by") or c.get("triage_name") or "the model")    # a settled note names Claude
    for name, key, bullet in ((why, "why", ""), ("Suggestions", "suggestions", "- "),
                              ("Digest lines", "digest", "- ")):
        items = v.get(key)
        if isinstance(items, list) and items:
            out.append("\n%s:\n" % name)
            for x in items:
                out += _suggested(x) if isinstance(x, dict) else [_indented(bullet + str(x))]
    if c.get("no_verdict") and not (isinstance(v.get("why"), list) and v["why"]):
        out.append("\n" + term.safe("No verdict yet: %s" % c["no_verdict"]) + "\n")
    out += _proposal_lines(c.get("proposal"))
    fix = c.get("fix") if isinstance(c.get("fix"), dict) else None
    if fix and fix.get("label"):
        # the name is the page's: a push's button has the tool's, which may be longer, so none is said for it
        out.append("\n" + term.safe("Fix: %s (one tap)" % fix["label"]) + "\n")
    lines = c.get("lines") or []
    if lines:
        out.append("\nTimeline:\n")
    for ln in lines:
        text = term.lines(str(ln.get("text") or "")) or [""]
        kind = str(ln.get("kind") or "")    # a line whose text is, or starts with the word(s) of, its kind (`kept quiet by …`) reads once
        once = text[0] == kind or text[0].startswith(kind + " ")    # at a word boundary: "your backup" keeps its `you:`
        what = "%s: %s" % (kind, text[0]) if kind and not once else text[0]
        out.append(term.safe("  %s  %s" % (_stamp(ln.get("ts"), "%m-%d %H:%M"), what)) + "\n")
        out += [_indented(t, " " * 15) for t in text[1:]]
        if ln.get("gone"):    # an output dropped since: never read as a tool that printed nothing
            out.append(" " * 15 + "▸ " + term.safe(ln["gone"]) + "\n")
        elif ln.get("detail"):
            if detail:
                out.append(_indented(ln["detail"], " " * 15))
            else:
                n = len(term.lines(str(ln["detail"])))
                out.append(" " * 15 + "▸ %d line%s of output folded (%s shows them)\n"
                           % (n, "" if n == 1 else "s", unfold))
    return "".join(out)


def _suggested(s):
    """A Security review's suggestion as the page draws it (app.js suggestionsEl): the item and the words, then, where the
    item is one Expected can mark (`expected`: {"tool", "host", "key"}), its tap's command."""
    out = [_indented("- %s: %s" % (s.get("item"), s.get("suggestion")))]
    ex = s.get("expected")
    if isinstance(ex, dict):
        out.append("    → " + term.safe(shlex.join(["hk", "expected", str(ex.get("host")), str(ex.get("tool")),
                                                    str(ex.get("key"))])) + "\n")
    return out


def _proposal_lines(p):
    """A tool case's review for a person in a terminal: the diff, or every file for a new tool. --json has them all."""
    if not isinstance(p, dict):
        return []
    out = ["\nProposal %s (%s):\n" % (p.get("id"), term.safe(str(p.get("state"))))]
    out += [_indented(str(x)) for x in p.get("words") or []]
    out += [_indented("Note: " + str(x)) for x in p.get("notes") or []]
    out += [_indented(str(f.get("text"))) for f in p.get("facts_words") or [] if isinstance(f, dict)]
    if p.get("follows"):
        out.append("\nWhat follows:\n")
        out += [_indented("- " + str(x)) for x in p["follows"]]
    for r in p.get("replaces") or []:
        out += ["\n" + term.safe("Against the repo tool %s:" % r.get("name")) + "\n", _indented(r.get("diff") or "")]
    if p.get("diff"):
        out += ["\nAgainst the approved version:\n", _indented(p["diff"])]
    shown = set(p.get("undiffed") or [])    # too large to diff: shown whole
    for f in [f for f in p.get("files") or [] if p.get("new") or f.get("path") in shown]:
        size = ", %d line%s" % (f["lines"], "" if f["lines"] == 1 else "s") if isinstance(f.get("lines"), int) else ""
        out += ["\n" + term.safe("%s (%s%s):" % (f.get("path"), f.get("mode"), size)) + "\n",
                _indented(f.get("text") or "")]
    if p.get("state") == "open":
        out.append("\n" + term.safe("Decide: hk tool approve %s | hk tool reject %s [reason]" % (p.get("id"), p.get("id")))
                   + "\n")
    if p.get("reason"):
        out.append(term.safe("Reason: %s" % p["reason"]) + "\n")
    return out


SUGGEST_HELP = """%s

The scout files one idea with this, on a case running a scout turn (HK_CASE). The server decides everything: the
refusals are words to act on, exit 2. KEY names the idea for good: lower case, spaces read as `-`, then letters, digits
and `:._-`, at most 81. A key with an open case can't be filed; a closed one comes back only with --again saying what
changed, which goes on top of the body. A title is one line.
--host names what it is about (repeat it for more; none means the home host). --security files a security matter,
pushed at once with the title and the body's first paragraph. Options end at the first other word; `-` alone reads the body from stdin,
which is how a body keeps its quotes, backticks and rule words:

  hk suggest --key old-cron --title 'An old cron job' - <<'EOF'
  What it found, and why it matters.
  EOF

hk suggest --withdraw CASE WHY takes back a suggestion that is done, moot or replaced by another. It closes with the
reason, which the scout's next runs read. Only one still waiting as it was filed: the user has not tapped it, nor
talked to Claude about it, and a security matter is never withdrawn.

Exit: 0 filed or withdrawn, 2 refused with the reason or a wrong command line, 3 housekeepd not answering."""


def cmd_suggest(client, argv):
    found, words = split_options(argv, SUGGEST_USAGE, flags=("--security", "--json"),
                                 valued=("--key", "--title", "--again", "--withdraw"), repeated=("--host",), words_from=0)
    if found.get("--help"):
        say(SUGGEST_HELP % SUGGEST_USAGE + "\n")
        return 0
    case = os.environ.get("HK_CASE", "").strip()
    if not case.isascii() or not case.isdigit():
        raise UsageError("HK_CASE must name the case: only a running scout turn files a suggestion", SUGGEST_USAGE)
    if "--withdraw" in found:
        extra = sorted(set(found) - {"--withdraw", "--json"})
        if extra:
            raise UsageError("--withdraw takes a suggestion back: it goes with its reason, not with %s" % ", ".join(extra),
                             SUGGEST_USAGE)
        why = _stdin_text() if words == ["-"] else _utf8(" ".join(words))
        if not why.strip():
            raise UsageError("the reason is needed (the words, or - to read stdin)", SUGGEST_USAGE)
        answer = client.post_json("/api/suggest/withdraw", {"case": case, "why": why, "withdraw": _case_id(
            found["--withdraw"], SUGGEST_USAGE)})
        say(json.dumps(answer) + "\n" if "--json" in found else "case %s: withdrawn\n" % answer.get("case"))
        return 0
    for name in ("--key", "--title"):
        if name not in found:
            raise UsageError("%s is needed" % name, SUGGEST_USAGE)
    body = _stdin_text() if words == ["-"] else _utf8(" ".join(words))
    if not body.strip():
        raise UsageError("the body is needed (the words, or - to read stdin)", SUGGEST_USAGE)
    request = {"case": case, "key": _utf8(found["--key"]), "title": _utf8(found["--title"]), "body": body,
               "hosts": [_utf8(host) for host in found.get("--host", [])], "security": "--security" in found}
    if "--again" in found:
        request["again"] = _utf8(found["--again"])
    answer = client.post_json("/api/suggest", request)
    say(json.dumps(answer) + "\n" if "--json" in found else "case %s: filed\n" % answer.get("case"))
    return 0


HOLD_HELP = """%s

The scout holds one container out of tonight's update with this, on a case running a scout turn (HK_CASE), when
installing it tonight unattended would lose data or leave it down. housekeepd decides the rest: the hold runs
update-hold through the door every hold passes, its weigh's start is when the scout's daily look was due ([scout] at),
never the turn's own start, and it ends when the next one is due. REASON is one line a phone shows: what would go wrong
tonight, and what to do first. Options end at the reason's first word (put `--` before a reason that starts with a
dash); `-` alone after CONTAINER reads the reason from stdin, which is how it keeps quotes and words a rule would match
in an argument:

  hk hold web1 app-db - <<'EOF'
  The new image's install file mounts /data, which this container does not: copy it out and add the mount first.
  EOF

Exit: 0 held, 2 refused, with the reason, which ends with its code in brackets (an exposed container, one with an open
known-exploited CVE, a run that already started since the look was due, too many nights in a row, ...)
except for a host the tool doesn't run on or a tool turned off, 1 the hold's run did not end well (whether it is held
is not known), 3 housekeepd not answering."""


def cmd_hold(client, argv):
    found, words = split_options(argv, HOLD_USAGE, flags=("--json",), words_from=2)
    if found.get("--help"):
        say(HOLD_HELP % HOLD_USAGE + "\n")
        return 0
    case = os.environ.get("HK_CASE", "").strip()
    if not case.isascii() or not case.isdigit():
        raise UsageError("HK_CASE must name the case: only a running scout turn holds a container", HOLD_USAGE)
    if len(words) < 3:
        raise UsageError("the host, the container and the reason are needed", HOLD_USAGE)
    host, container, rest = words[0], words[1], words[2:]
    reason = _stdin_text() if rest == ["-"] else _utf8(" ".join(rest))
    if not reason.strip():
        raise UsageError("the reason is needed (the words, or - to read stdin)", HOLD_USAGE)
    answer = client.post_json("/api/hold", {"case": case, "host": _utf8(host), "container": _utf8(container),
                                            "reason": reason}, timeout=HOLD_TIMEOUT_S)
    say(json.dumps(answer) + "\n" if "--json" in found else term.safe(str(answer.get("words") or "")) + "\n")
    return 0


def cmd_tell(client, argv):
    found, words = split_options(argv, TELL_USAGE, flags=("--urgent", "--security", "--json"),
                                 valued=("--after", "--host", "--from", "--sender"), words=True)
    if found.get("--help"):
        say(TELL_HELP % TELL_USAGE + "\n")
        return 0
    text = _stdin_text() if words == ["-"] else _utf8(" ".join(words))
    if not text.strip():
        raise UsageError("the note's text is needed (the words, or - to read stdin)", TELL_USAGE)
    size = len(text.strip().encode())
    if size > NOTE_MAX:    # the server's limit and wording, checked here: a huge body never reaches it
        raise Fail(2, "a note is at most %d KB (this one is %d bytes)" % (NOTE_MAX // 1024, size))
    body = {"text": text, "urgent": "--urgent" in found, "security": "--security" in found}
    for key, names in (("after", ("--after",)), ("host", ("--host",)), ("from", ("--from", "--sender"))):
        for name in names:
            if found.get(name):
                body[key] = found[name]
    answer = client.post_json("/api/tell", body)
    if "--json" in found:
        say(json.dumps(answer) + "\n")
        return 0
    when = str(answer.get("when") or "")
    if answer.get("triage") == "off":
        what = "pushes in 3 min without a why (triage off)" if when == "now" else "waits for Claude Code (triage off)"
    else:
        what = "triaged now" if when == "now" else "waits for " + when
    line = "case %s: %s" % (answer.get("case"), what)
    say(term.safe(line) + "\n" + (term.safe(answer["note"]) + "\n" if answer.get("note") else ""))
    return 0


def _notes_host(client, notes, text):
    """The configured name of host `text` (any case, or an address or alias the status knows); Fail 2 if none."""
    for name in notes:
        if name.lower() == text.strip().lower():
            return name
    name = term.resolve_host(client.get_json("/api/status"), text)
    if name is None or name not in notes:
        raise Fail(2, "unknown host: %s (known: %s)" % (text, ", ".join(notes)))
    return name


def _notes_read(name):
    """The notes a --set was edited from: `hk notes HOST` output in file `name` (`-` stdin), as it is. Fail 2 when the
    file can't be read."""
    if name == "-":
        return sys.stdin.buffer.read().decode("utf-8", "replace")
    try:
        with open(name, "rb") as f:
            return f.read().decode("utf-8", "replace")
    except OSError as e:
        raise Fail(2, "can't read %s: %s" % (name, e.strerror or e))


def _shown(notes):
    """A host's notes as `hk notes HOST` prints them."""
    return "".join(term.safe(line) + "\n" for line in term.lines(notes))


def cmd_notes(client, argv):
    found, positional = split_options(argv, NOTES_USAGE, flags=("--json",), valued=("--set", "--append", "--read"))
    if found.get("--help"):
        say(NOTES_HELP % NOTES_USAGE + "\n")
        return 0
    if "--set" in found and "--append" in found:
        raise UsageError("--set or --append, not both", NOTES_USAGE)
    if "--read" in found and "--set" not in found:
        raise UsageError("--read goes with --set", NOTES_USAGE)
    if found.get("--read") == "-" and found.get("--set") == "-":
        raise UsageError("--set - and --read - can't both read stdin", NOTES_USAGE)
    if len(positional) > 1:
        raise UsageError("unexpected argument: %s (quote the text)" % positional[1], NOTES_USAGE)
    change = "--set" if "--set" in found else "--append" if "--append" in found else None
    if change and not positional:
        raise UsageError("%s needs a HOST" % change, NOTES_USAGE)
    data = client.get_json("/api/notes")
    notes = data.get("notes") if isinstance(data.get("notes"), dict) else {}
    if change is None and "--json" in found:
        say(json.dumps(data) + "\n")
        return 0
    if not positional:
        out = []
        for host, text in notes.items():
            out.append(term.safe(host) + (":\n" + _indented(text) if text else ": (none)\n"))
        say("".join(out))
        return 0
    host = _notes_host(client, notes, positional[0])
    current = notes.get(host) or ""
    if change is None:
        say(_shown(current))
        return 0
    text = _stdin_text() if found[change] == "-" else _utf8(found[change])
    if change == "--append" and not text.strip():
        raise UsageError("--append needs text", NOTES_USAGE)
    if len(text.encode()) > HOST_NOTES_MAX:    # the server's limit and wording, checked before sending
        raise Fail(2, "host notes are at most %d bytes" % HOST_NOTES_MAX)
    read = current
    if "--read" in found:
        # FILE as `hk notes HOST` prints the notes now: the notes themselves (the print can't be undone exactly: control
        # characters are shown escaped); anything else goes as it is, and the server refuses it as stale
        raw = _notes_read(found["--read"])
        read = current if raw == _shown(current) else raw[:-1] if raw.endswith("\n") else raw
    path = "/api/notes/" + quote(host, safe="") + ("/append" if change == "--append" else "")
    # a whole save sends the notes as read here, so the server can refuse it when they changed since
    answer = client.post_json(path, {"text": text} if change == "--append" else {"text": text, "read": read})
    if "--json" in found:
        say(json.dumps(answer) + "\n")
    else:    # the answer's notes are the notes as stored: hidden where the door hides
        stored = answer.get("notes")
        stored = stored if isinstance(stored, str) else text
        added = change == "--append"
        whole = stored.endswith(text) if added else stored == text
        done = "line added to the notes" if added else "notes saved (%d bytes)" % len(stored.encode())
        note = "" if whole else ": part of it looks like a secret and is stored as [redacted]"
        say(term.safe("%s: %s%s" % (host, done, note)) + "\n")
    return 0


_SAFE_VERBS = SAFE_VERBS | {"approve": "approve", "accept": "approve"}    # the routes' verbs, and the CLI's approve
_SAFE_ID = re.compile(r"(entry|offer)?[/#:]?(\d{1,12})", re.I)
_SHELL_HASH = " (an unquoted #12 is a shell comment: type 12)"


def _safe_action(positional):
    """(verb, id) from `pause 12`, `12 UNPAUSE`, `rm #12`, `approve offer 3`: one verb and one id in either order,
    each argument split on whitespace; None for `list`/`ls` alone. The noun (`entry`, `offer`), when given, must
    match the verb: approve takes an offer's id, the others an entry's. UsageError otherwise."""
    words = [w for arg in positional for w in arg.split()]
    if len(words) == 1 and words[0].lower() in ("list", "ls"):
        return None
    nouns, ids, verbs, bad = set(), [], [], []
    for w in words:
        if w.lower() in ("entry", "offer"):
            nouns.add(w.lower())
        elif m := _SAFE_ID.fullmatch(w):
            ids.append(int(m.group(2)))
            if m.group(1):
                nouns.add(m.group(1).lower())
        elif w.lower() in _SAFE_VERBS:
            verbs.append(_SAFE_VERBS[w.lower()])
        else:
            bad.append(w)
    if bad:
        raise UsageError("unknown action: %s (pause, resume, remove or approve)" % bad[0], SAFE_USAGE)
    if len(ids) != 1 or len(verbs) != 1:
        raise UsageError("one action and one id are needed" + (_SHELL_HASH if verbs and not ids else ""), SAFE_USAGE)
    if len(nouns) > 1:
        raise UsageError("an id names an entry or an offer, not both", SAFE_USAGE)
    if nouns == {"offer"} and verbs[0] != "approve":
        raise UsageError("an offer is only approved (`approve N`); pause, resume and remove take an entry's id",
                         SAFE_USAGE)
    if nouns == {"entry"} and verbs[0] == "approve":
        raise UsageError("approve takes an offer's id; `resume ENTRY` resumes an entry", SAFE_USAGE)
    return verbs[0], ids[0]


def _left(ts):
    """`5h` for a time 5 hours from now."""
    return term._age(ts - time.time()).removesuffix(" ago") if isinstance(ts, (int, float)) else "?"


def _who_when(word, tap):
    """`approved <when> via push`, `resumed <when> by Claude Code, working on case 12`: a tap on the safe list."""
    via = str(tap.get("via"))
    return "%s %s %s" % (word, _stamp(tap.get("at")), "via " + via if via in VIAS else via)


def _safe_entry_line(e):
    line = "#%s %s · %s · %s" % (    # the rule's words, as the page shows them
        e.get("id"), e.get("state"), e.get("words"), _who_when("approved", e.get("approved") or {}))
    if e.get("resumed"):
        line += " · " + _who_when("resumed", e["resumed"])
    last = e.get("last_run")
    if isinstance(last, dict):
        runs = e.get("runs") or 0
        # the words the server builds for the run (`safelist.run_reason`), as the page shows them: none, "not confirmed:
        # <the tool's words>", or a failure's text
        why = " (%s)" % last["reason"] if last.get("reason") else ""
        line += " · last %s %s%s · %d run%s" % (last.get("result"), _age_of(last.get("started")), why, runs,
                                                "" if runs == 1 else "s")
    else:
        line += " · not run yet"
    if e.get("state") == "paused":
        line += " · paused since %s: %s" % (_stamp(e.get("paused_at")), e.get("pause_reason") or "")
    if e.get("cant_run"):
        line += " · can't run: %s" % e["cant_run"]
    return term.safe(line) + "\n"


def _safe_offer_line(o):
    when = "expires in %s" % _left(o.get("expires"))
    if o.get("resume"):
        when = "resumes entry #%s; %s" % (o.get("entry"), when)
    return term.safe("#%s %s: %s (%s)" % (o.get("id"), o.get("host"), o.get("words"), when)) + "\n"


def cmd_safe(client, argv):
    """hk safe: the entries and open offers, or one action on an entry or an offer."""
    found, positional = split_options(argv, SAFE_USAGE, flags=("--json",))
    if found.get("--help"):
        say(SAFE_HELP % SAFE_USAGE + "\n")
        return 0
    action = _safe_action(positional) if positional else None
    if action:
        verb, num = action
        if verb == "approve":
            answer = client.post_json("/api/safe/offer/%d/approve" % num, _tap_body())
        else:
            answer = client.post_json("/api/safe/entry/%d/%s" % (num, verb), _tap_body())
        if "--json" in found:
            say(json.dumps(answer) + "\n")
        elif isinstance(answer.get("entry"), dict):
            say(_safe_entry_line(answer["entry"]))
        else:
            say("#%d removed\n" % num)
        return 0
    data = client.get_json("/api/safe")
    if "--json" in found:
        say(json.dumps(data) + "\n")
        return 0
    entries, offers = data.get("entries") or [], data.get("offers") or []
    out = [_safe_entry_line(e) for e in entries]
    if offers:
        out += ["offers:\n"] + [_safe_offer_line(o) for o in offers]
    say("".join(out) or "no safe-list entries\n")
    return 0


# -- talking to Claude Code -------------------------------------------------------------------------

ASK_HELP = """%s

Talks to Claude Code on a new case, or on case N (12, '#12' or case/12). The words are the remaining arguments, joined by
spaces, and never read as a case or a verb; `-` alone reads them from stdin. At most 16 KB. Options go before the words:
from the first word on, everything is the text, dashes included (`hk ask why does rsync -a fail`, `hk ask what does
--socket do`); put -- before a first word that starts with a dash. With --case N and no words it types nothing: it
prints that case's conversation from its start, whole, with the prompts that wait, and follows it. --look also starts a
turn, with no words, to find out what happened.

--finding N (12, '#12', finding/12 or the tag hk status shows, '[finding 12]', after a finding with no case) goes to
that finding's case, opening one if it has none, and starts that same turn: it finds out why and changes nothing without
asking. A case it opens closes when the finding clears, or, on a warn or a fail, when you Dismiss
or Resolve it, or, on a tool's note, when you Dismiss it, and doesn't push for opening. A finding that has closed is
refused. Words after it are typed on that case, as with --case.

Prints the case's number, then every new line until the turn ends: `you:`, `claude:`, `tool:` (its output folded, hk case N
--detail unfolds it), `asked:`, `agent:`. Only the first line of each starts at the left edge. Each prompt that opens prints
once, with how to answer it from another shell. What Claude wrote is shown as text, whatever it looks like, and a prompt
shows the redacted command, saying so when that isn't all of it: the page has the rest. While a command runs, one
`running:` line names it; a turn that shows nothing for a few seconds prints one `Claude is working…` line. When the
subagents it has at work change, one line says how many there are and what each does.
--no-wait     Return once housekeepd has it.
--json        One JSON object per line: {"case"}, {"line"}, {"prompt"}, {"running"}, {"helpers"}, {"working"}, and last {"done":
              {"case", "state", "last", "limit_text"}}. With --no-wait, housekeepd's answer; with no words as well (--case N), nothing is
              posted, so it prints the case's lines, then done.

Exit: 0 the turn ended well, 1 it failed, was stopped or is out of limit (which says when it carries on), or the agent is
off (the reason is printed), 2 refused with the reason, 3 housekeepd not answering, 130 Ctrl-C, which leaves the turn
running."""

PROMPT_HELP = """%s

Answers what Claude Code waits on; with no id, lists what waits (a long command is cut there: hk ask --case N shows it whole).
Every allow covers that one call. The id and the verb may come in either order.
  allow            run it (also: yes). A reason goes only with deny: Claude reads it as your words.
  deny [reason]    don't (also: no). Options go before the reason, which keeps any dashes in it.
  answer           for a question: each label goes to the first question that offers it (any case) and can still take it;
                   each --other TEXT is free text for the next question with no answer, in question order. Quote a label
                   with spaces. A label typed as `hk prompts` draws it is taken too, when no question takes it as
                   stored: a bidi control, a line or paragraph separator or a tag character is drawn as an escape
                   such as \\u202e, so quote that label or the shell drops the backslash. Every question needs an answer.
--json prints housekeepd's answer. Exit: 0 answered, 2 a wrong command line, or no such prompt waiting, 3 housekeepd not
answering."""

ASK_ACTIVE = ("queued", "running", "waiting", "closing")    # a turn is on its way; `last` means nothing until it leaves
ASK_POLL_S = 1
ASK_QUIET_POLLS = 3    # polls (seconds) `hk ask` prints nothing before it says the turn is going on
ASK_DOWN_S = 60    # how long a poll waits out housekeepd not answering: a restart carries the turn on
#   7 times the longest measured restart (1 to 8 s)
ASK_WHO = {"claude-tool": "tool"}
_PROMPT_ID = re.compile(r"#?(\d{1,12})")
_PROMPT_VERBS = {"allow": "allow", "yes": "allow", "deny": "deny", "no": "deny", "answer": "answer"}


def _line_text(line, cid):
    """A timeline line as text: only its first line starts at the left edge, so nothing in it can pass for a prompt."""
    words = term.lines(str(line.get("text") or "")) or [""]
    who = line.get("kind") or "?"
    out = [term.safe("%s: %s" % (ASK_WHO.get(who, who), words[0])) + "\n"]
    out += [("    " + term.safe(w)).rstrip() + "\n" for w in words[1:]]
    if line.get("gone"):
        out.append("    ▸ " + term.safe(line["gone"]) + "\n")
    elif line.get("detail"):
        n = len(term.lines(str(line["detail"])))
        out.append("    ▸ %d line%s of output (hk case %d --detail)\n" % (n, "" if n == 1 else "s", cid))
    return "".join(out)


def _poll_case(client, path):
    """A case's detail. Housekeepd not answering is waited out for ASK_DOWN_S, saying so once: its restart doesn't end
    the turn. Fail once that is over, and at once for any other answer."""
    since = None
    while True:
        try:
            return client.get_json(path)
        except Fail as e:
            if e.code != 3:
                raise
            if since is None:
                since = time.monotonic()
                say("hk: housekeepd is not answering: trying for %d s, the turn goes on\n" % ASK_DOWN_S, sys.stderr)
            elif time.monotonic() - since > ASK_DOWN_S:
                raise
        time.sleep(ASK_POLL_S)


def _after(lines, after=0):
    """The highest line id of `lines`, or `after`: what the next poll asks from. It only ever moves up, since a clock
    stepping back can reorder the lines."""
    return max([after] + [line.get("id") or 0 for line in lines])


def case_news(get, cid, after, whole):
    """What is new on case `cid` for a client that keeps up with it (`hk ask`, `hk tui`): its detail since line `after`
    (`?after=`), a few KB however long the case is. A prompt that comes cut is replaced by its whole, read once with the
    case: `whole` ({prompt id: prompt}) keeps those from one poll to the next. `get(path)` is the client's own read."""
    case = get("/api/cases/%d?after=%d" % (cid, after))
    agent = case.get("agent") if isinstance(case.get("agent"), dict) else {}
    prompts = agent.get("prompts") or []
    if any(p.get("cut") and p.get("id") not in whole for p in prompts):
        whole.update(whole_prompts(get("/api/cases/%d" % cid)))
    case["agent"] = {**agent, "prompts": [whole.get(p.get("id"), p) if p.get("cut") else p for p in prompts]}
    return case


def whole_prompts(case):
    """{prompt id: prompt} of a case read whole."""
    agent = case.get("agent") if isinstance(case.get("agent"), dict) else {}
    return {p.get("id"): p for p in agent.get("prompts") or []}


def _ask_exit(agent, asked):
    """`last` once the turn has ended. A case followed with nothing typed may never have had a conversation."""
    if not asked and not agent.get("state"):
        return 0
    return 0 if agent.get("last") == "ok" else 1


def _follow(client, cid, after, wait, as_json, asked):
    """Prints what is new on the case (case_news), and with `wait` goes on until its turn ends; the exit code. One more
    poll once the turn has ended: a line can land between the lines and the state of one answer."""
    printed, whole, ended, running, helped, said, quiet = set(), {}, False, None, "", False, 0
    while True:
        case = case_news(lambda path: _poll_case(client, path), cid, after, whole)
        agent, lines = case["agent"], case.get("lines") or []
        after = _after(lines, after)
        for line in lines:
            said, quiet = False, 0
            say(json.dumps({"line": line}) + "\n" if as_json else _line_text(line, cid))
        for p in agent["prompts"]:
            if p.get("id") not in printed:
                printed.add(p.get("id"))
                said, quiet = False, 0
                say(json.dumps({"prompt": p}) + "\n" if as_json else "".join(w + "\n" for w in term.prompt_block(p)))
        tool = (agent.get("live") or {}).get("tool") if isinstance(agent.get("live"), dict) else None
        if not isinstance(tool, dict):
            running = None    # nothing runs: the next tool is named again
        elif (tool.get("id") or tool.get("text")) != running:    # the call's id; `started` is no key: it moves to
            running = tool.get("id") or tool.get("text")    # a prompt's answer. A long command is not a silent wait
            said, quiet = False, 0
            first = (term.lines(str(tool.get("text") or "")) or [""])[0]
            say(json.dumps({"running": first}) + "\n" if as_json else term.safe("running: %s" % first) + "\n")
        helpers = agent.get("helpers") or ""    # the server's words for the turn's subagents: said when they change
        if helpers != helped:
            helped = helpers
            if helpers:
                said, quiet = False, 0
                say(json.dumps({"helpers": helpers}) + "\n" if as_json else term.safe(helpers) + "\n")
        working = agent.get("working")    # the server's words for a turn that shows nothing: said once per silence
        quiet += 1
        if isinstance(working, str) and working and not said and quiet > ASK_QUIET_POLLS:
            said = True
            say(json.dumps({"working": working}) + "\n" if as_json else term.safe(working) + "\n")
        active = agent.get("state") in ASK_ACTIVE
        if not wait or (ended and not active):
            break
        ended = not active
        if active:
            time.sleep(ASK_POLL_S)
    if as_json:
        say(json.dumps({"done": {"case": cid, "state": agent.get("state"), "last": agent.get("last"),
                                 "limit_text": agent.get("limit_text")}}) + "\n")
    elif agent.get("last") == "limited" and agent.get("limit_text"):
        say(term.safe(agent["limit_text"]) + "\n")
    return _ask_exit(agent, asked) if wait else 0


# one finding: `12`, `#12`, `finding/12`, `finding 12`, or its tag as hk status prints it (`[finding 12]`); shaped as
# CASE_ID, with the route's cap of 12 digits (web._ID_DIGITS), so an id the server would refuse is refused here
FINDING_ID = re.compile(r"\s*\[?\s*(?:#|findings?[\s/#:]*)?(\d{1,12})\s*\]?\s*", re.I)


def _finding_id(text, usage=ASK_USAGE):
    """The id in `12`, `#12`, `finding/12`, `finding 12` or the tag hk status prints after a note, `[finding 12]`;
    UsageError otherwise."""
    m = FINDING_ID.fullmatch(text)
    if not m:
        raise UsageError("a finding's id is a number, from hk status (got: %s)" % text, usage)
    return int(m.group(1))


def cmd_ask(client, argv):
    found, words = split_options(argv, ASK_USAGE, flags=("--no-wait", "--json", "--look"),
                                 valued=("--case", "--finding"), words_from=0)
    if found.get("--help"):
        say(ASK_HELP % ASK_USAGE + "\n")
        return 0
    if "--case" in found and "--finding" in found:
        raise UsageError("--case or --finding, not both", ASK_USAGE)
    cid = _case_id(found["--case"], ASK_USAGE) if "--case" in found else None
    finding = {"finding": _finding_id(found["--finding"])} if "--finding" in found else {}
    text = _stdin_text() if words == ["-"] else _utf8(" ".join(words))
    if words and not text.strip():
        raise UsageError("the words are blank", ASK_USAGE)
    if cid is None and not words and not finding:
        raise UsageError("--look needs --case N" if "--look" in found else "the words are needed, or --case N", ASK_USAGE)
    if len(text.encode()) > TEXT_MAX:    # the server's limit and wording: a huge body never reaches it
        raise Fail(2, "an ask is at most %d bytes" % TEXT_MAX)
    wait, as_json = "--no-wait" not in found, "--json" in found
    after = 0
    body = {"text": text, **finding} if words else {"look": True, **finding} if "--look" in found or finding else None
    if cid is not None:    # no such case is a refusal; and with words, only what comes after them is new
        lines = client.get_json("/api/cases/%d" % cid).get("lines") or []
        after = _after(lines) if body else 0
    if body is not None:
        reply = client.post_json("/api/ask", {**body, **({"case": cid} if cid is not None else {})})
        cid = reply["case"]
        if not wait:
            say(json.dumps(reply) + "\n" if as_json else "case %d: Claude has it (hk ask --case %d follows it)\n" % (cid, cid))
            return 0
    _leave_on_ctrl_c(130, err=("hk: case %d goes on: hk ask --case %d follows it, hk stop %d ends it\n"
                               % (cid, cid, cid)).encode())    # from the case number on, a Ctrl-C says the turn goes on
    say(json.dumps({"case": cid}) + "\n" if as_json else "case %d\n" % cid)
    return _follow(client, cid, after, wait, as_json, body is not None)


def cmd_stop(client, argv):
    found, positional = split_options(argv, STOP_USAGE, flags=("--json",))
    if found.get("--help"):
        say(STOP_USAGE + "\n\nEnds what Claude Code is doing on the case and drops what waits for it, saying so on the "
            "case; a prompt it\nwaits on is void. With nothing going on there is nothing to do. Exit: 0 done, 2 no such "
            "case, 3 housekeepd not answering.\n")
        return 0
    if len(positional) != 1:
        raise UsageError("one case id is needed", STOP_USAGE)
    cid = _case_id(positional[0], STOP_USAGE)
    answer = client.post_json("/api/ask/%d/stop" % cid, {})
    say(json.dumps(answer) + "\n" if "--json" in found else "case %d: stop sent\n" % cid)
    return 0


def cmd_scout(client, argv):
    found, positional = split_options(argv, SCOUT_USAGE, flags=("--json",))
    if found.get("--help"):
        say(SCOUT_USAGE + "\n\nStarts the scout's look now, on a case of its own, and leaves its daily one as it is. Exit: 0 "
            "started, 1 the scout can't look\n(Claude Code is off, or the `[scout] notes` file can't be read: the message says which), "
            "2 one is running already,\n3 housekeepd not answering.\n")
        return 0
    if positional:
        raise UsageError("hk scout takes no words", SCOUT_USAGE)
    answer = client.post_json("/api/scout", {})
    say(json.dumps(answer) + "\n" if "--json" in found else "case %d: the scout is looking\n" % answer["case"])
    return 0


# Each `hk tool` verb, lower case: the one table `cmd_tool` dispatches from.
TOOL_VERBS = ("propose", "approve", "reject", "rm", "remove", "delete", "disable", "off", "enable", "on")
_TOOL_OFF = ("disable", "off")
_TOOL_REMOVE = ("rm", "remove", "delete")
_TOOL_OPTIONS = {"flags": ("--json",), "repeated": ("--replaces",), "words_from": 2}


def _tool_words(argv):
    """The positionals after `hk tool`, read as cmd_tool reads them: the verb and the name, in either order, then words."""
    found, positional = split_options(argv, TOOL_USAGE, **_TOOL_OPTIONS)
    if len(positional) > 1 and positional[0].lower() not in TOOL_VERBS and positional[1].lower() in TOOL_VERBS:
        positional[:2] = [positional[1], positional[0]]
    return found, positional


def _folder_files(folder):
    """({path: text}, [the paths that are executable]) of a proposal's folder. A symlink at any depth, anything but a
    plain file, and what isn't UTF-8 are refused by path (a file map can't show them), and so is a folder past the size
    the server would take, before it is all read."""
    root = os.path.abspath(folder)
    files, executable, total = {}, [], 0

    def refuse(path, why):
        raise Fail(2, "%s %s" % (path, why))

    try:
        if os.path.islink(root):
            refuse(root, "is a symlink: propose the folder itself")
        if not os.path.isdir(root):
            refuse(root, "is not a folder")
        for base, dirs, names in os.walk(root):
            for name in sorted(dirs + names):
                path = os.path.join(base, name)
                rel = os.path.relpath(path, root)
                st = os.lstat(path)
                if stat.S_ISLNK(st.st_mode):
                    refuse(rel, "is a symlink: a file map can't show it")
                if stat.S_ISDIR(st.st_mode):
                    continue
                if not stat.S_ISREG(st.st_mode):
                    refuse(rel, "is not a plain file")
                total += st.st_size
                if total > PROPOSAL_BYTES_MAX:
                    refuse(folder, "holds over 256 KB")
                try:
                    with open(path, encoding="utf-8", newline="") as f:
                        files[rel] = f.read()
                    if st.st_mode & 0o111:
                        executable.append(rel)
                except UnicodeDecodeError:
                    refuse(rel, "isn't UTF-8 text: binary can't be reviewed")
    except OSError as e:
        raise Fail(2, "can't read %s: %s" % (folder, e))
    return files, executable


def _tool_propose(client, found, positional):
    if len(positional) < 2:
        raise UsageError("hk tool propose needs a folder", TOOL_USAGE)
    if len(positional) > 2:
        raise UsageError("unexpected argument: %s" % positional[2], TOOL_USAGE)
    folder = positional[1]
    replaces = [word.strip() for value in found.get("--replaces", ()) for word in value.split(",") if word.strip()]
    files, executable = _folder_files(folder)
    body = {"name": os.path.basename(os.path.abspath(folder)), "files": files, "replaces": replaces,
            "executable": executable}
    if os.environ.get("HK_CASE", "").strip():
        body["case"] = os.environ["HK_CASE"].strip()
    answer = client.post_json("/api/tools/propose", body)
    say(json.dumps(answer) + "\n" if "--json" in found else
        "proposal %s waits for the user (case %s). Nothing runs until they approve it.\n"
        % (answer.get("proposal"), answer.get("case"))
        + "".join(term.safe("Note: %s" % x) + "\n" for x in answer.get("notes") or ()))
    return 0


def _tool_decide(client, word, found, positional):
    if len(positional) < 2:
        raise UsageError("a proposal's id is needed", TOOL_USAGE)
    m = re.fullmatch(r"\s*#?(\d{1,12})\s*", positional[1])
    if not m:
        raise UsageError("a proposal's id is a number (got: %s)" % positional[1], TOOL_USAGE)
    pid = int(m.group(1))
    words = positional[2:]
    if words and word == "approve":
        raise UsageError("unexpected argument: %s" % words[0], TOOL_USAGE)
    answer = client.post_json("/api/proposals/%d/%s" % (pid, word), {"reason": " ".join(words)} if words else {})
    if "--json" in found:
        say(json.dumps(answer) + "\n")
    elif word == "reject":
        say(term.safe("proposal %d rejected: %s" % (pid, answer.get("tool"))) + "\n")
    else:
        off = "".join("; %s is off" % x for x in answer.get("off") or ())
        live = "is installed" if answer.get("loaded") else "is installed, not live yet: %s" % answer.get("note")
        say(term.safe("%s %s%s" % (answer.get("tool"), live, off)) + "\n")
    return 0


def _tool_remove(client, found, positional):
    if len(positional) < 2:
        raise UsageError("a tool's name is needed", TOOL_USAGE)
    if len(positional) > 2:
        raise UsageError("unexpected argument: %s" % positional[2], TOOL_USAGE)
    answer = client.post_json("/api/tools/%s/remove" % quote(positional[1], safe=""), {})
    if "--json" in found:
        say(json.dumps(answer) + "\n")
    else:
        on = "".join("; %s is on" % x for x in answer.get("on") or ())
        live = "is removed" if answer.get("loaded") else "is removed, not live yet: %s" % answer.get("note")
        say(term.safe("%s %s%s" % (answer.get("tool"), live, on)) + "\n")
    return 0


def cmd_tool(client, argv):
    found, positional = _tool_words(argv)
    if found.get("--help"):
        say(TOOL_USAGE + "\n\nProposing changes nothing: the folder is frozen as sent and a case opens for the user. "
            "Approving installs\nexactly that copy, and with --replaces turns those repo tools off as one step. Removing "
            "an approved tool\nturns back on what it replaced; a repo tool is not removed, only turned off.\n\n"
            "A tool that's off stops running and has no card, and its findings close; a repo tool's "
            "folder stays.\nThe verdict's next line and every digest say it's off. Enable brings it back, due at once, "
            "and works\nfor a name no longer installed. Exit: 0 done or nothing to do, 2 no such tool, 3 housekeepd not "
            "answering.\nThe verb and the name may come in either order; off again with new words replaces the reason.\n")
        return 0
    word = positional[0].lower() if positional else ""
    if word not in TOOL_VERBS:
        raise UsageError("hk tool <verb> <name>: the verb is one of %s" % ", ".join(TOOL_VERBS), TOOL_USAGE)
    if word == "propose":
        return _tool_propose(client, found, positional)
    if found.get("--replaces"):
        raise UsageError("--replaces goes with hk tool propose", TOOL_USAGE)
    if word in ("approve", "reject"):
        return _tool_decide(client, word, found, positional)
    if word in _TOOL_REMOVE:
        return _tool_remove(client, found, positional)
    if len(positional) < 2:
        raise UsageError("a tool's name is needed", TOOL_USAGE)
    name, words = positional[1], positional[2:]
    off = word in _TOOL_OFF
    if words and not off:
        raise UsageError("unexpected argument: %s" % words[0], TOOL_USAGE)
    answer = client.post_json("/api/tools/%s/%s" % (quote(name, safe=""), word),
                              {"why": " ".join(words)} if words else {})
    if "--json" in found:
        say(json.dumps(answer) + "\n")
    elif answer.get("changed"):
        say("%s is %s\n" % (term.safe(name), "off" if off else "on"))
    else:
        say("%s was %s\n" % (term.safe(name), "already off" if off else "not off"))
    return 0


def answers_from_labels(questions, labels, others=()):
    """{question: [labels] | {"text": TEXT}} in question order, keyed and labelled in the words the server matches
    (`question`, `label`). Each label goes to the first question that offers it (any case) and can still take it: a
    single choice takes one, and a multiple one each label once, so `yes no` answers two yes-or-no questions. A label
    is read as stored first, and only when no question can take it so, as hk draws it (`shown`: a bidi control, a
    separator or a tag character written out as an escape such as `\\u202e`), so a label copied from the screen is
    taken too. Each text then goes to the next question with no answer. Fail 2 for a label nowhere, an empty text,
    more texts than questions left, or a question left with no answer."""
    picked = {}
    for word in labels:
        match = next((hit for form in ("label", "shown") for hit in _takers(questions, picked, word, form)), None)
        if match is None:
            raise Fail(2, "no question left takes %s; use --other TEXT for your own words" % word)
        picked[match[0]] = picked.get(match[0], []) + [match[1]]
    left = [q for q in questions if q["question"] not in picked]
    for text in others:
        if not text.strip():
            raise Fail(2, "--other needs text")
        if not left:
            raise Fail(2, "more answers than questions")
        picked[left.pop(0)["question"]] = {"text": text}
    if left:
        raise Fail(2, "no answer for: %s" % left[0].get("shown", left[0]["question"]))
    return {q["question"]: picked[q["question"]] for q in questions}


def _takers(questions, picked, word, form):
    """(question, label) for each question, in order, that can still take `word`: its first option, not taken yet,
    whose `form` (`label` or `shown`) is `word` in any case; none from a single choice that has an answer."""
    for q in questions:
        taken = picked.get(q["question"], [])
        if taken and not q.get("multiSelect"):
            continue
        options = q.get("options") if isinstance(q.get("options"), list) else []
        offered = [o for o in options if isinstance(o, dict) and isinstance(o.get("label"), str)]
        match = next((o["label"] for o in offered if o["label"] not in taken and isinstance(o.get(form), str)
                      and o[form].lower() == word.lower()), None)
        if match is not None:
            yield q["question"], match


def _waiting_prompts(client):
    agent = client.get_json("/api/status").get("agent")
    return (agent.get("prompts") or []) if isinstance(agent, dict) else []


def _list_prompts(client, as_json):
    status = client.get_json("/api/status")
    if as_json:
        agent = status.get("agent") if isinstance(status.get("agent"), dict) else {}
        say(json.dumps(agent.get("prompts") or []) + "\n")
        return 0
    lines = [line for p in term._open_prompts(status) for line in term.prompt_block(p, named=True)]
    say("".join(line + "\n" for line in lines) or "no prompt is waiting\n")
    return 0


def _question_answers(client, prompt_id, labels, others):
    """The answers of `hk prompt <id> answer`, from the question as it waits. Only a question: the server takes an allow
    for what it is, and on a command the answers would be dropped and the command run."""
    row = next((p for p in _waiting_prompts(client) if p.get("id") == prompt_id), None)
    if row is None:
        raise Fail(2, "prompt %d isn't waiting (hk prompts lists those that are)" % prompt_id)
    if row.get("kind") != "question":
        raise Fail(2, "prompt %d is not a question: hk prompt %d allow|deny" % (prompt_id, prompt_id))
    return answers_from_labels(row.get("questions") or [], labels, others)


def _prompt_options(argv):
    """(options, words) of `hk prompt`. A reason (after deny) ends the options at its first word, so it keeps its dashes;
    answer takes its --other texts anywhere."""
    def split(words_from):
        return split_options(argv, PROMPT_USAGE, flags=("--json",), repeated=("--other",), words_from=words_from)
    found, words = split(2)
    if any(w.lower() == "answer" for w in words[:2]):
        found, words = split(None)
    return found, words


def cmd_prompt(client, argv):
    found, words = _prompt_options(argv)
    others, as_json = found.get("--other", []), "--json" in found
    if found.get("--help"):
        say(PROMPT_HELP % PROMPT_USAGE + "\n")
        return 0
    if not words and not others:
        return _list_prompts(client, as_json)
    head = words[:2]
    ids = [m for m in map(_PROMPT_ID.fullmatch, head) if m]
    verbs = [_PROMPT_VERBS[w.lower()] for w in head if w.lower() in _PROMPT_VERBS]
    if len(head) != 2 or len(ids) != 1 or len(verbs) != 1:
        raise UsageError("one prompt id and one of allow, deny or answer are needed", PROMPT_USAGE)
    prompt_id, verb, rest = int(ids[0].group(1)), verbs[0], words[2:]
    if others and verb != "answer":
        raise UsageError("--other goes with answer", PROMPT_USAGE)
    if verb == "answer":
        body = {"allow": True, "answers": _question_answers(client, prompt_id, rest, others)}
    else:
        body = {"allow": verb == "allow"}
        if rest and verb == "deny":
            body["message"] = " ".join(rest)
    answer = client.post_json("/api/prompts/%d" % prompt_id, body)
    if rest and verb == "allow":
        say("hk: a reason goes only with deny: Claude wasn't told that one\n", sys.stderr)
    done = {"allow": "allowed", "deny": "denied", "answer": "answered"}[verb]
    say(json.dumps(answer) + "\n" if as_json else "prompt %d: %s\n" % (prompt_id, done))
    return 0


# -- entry ------------------------------------------------------------------------------------------

FREE_TEXT_OPTIONS = {"ask": ("--no-wait", "--json", "--look", "--case", "--finding", "-h", "--help"),
                     "dismiss": ("--finding", "--json", "-h", "--help"),
                     "settle": ("--json", "-h", "--help"),    # what may stand before the words of these verbs
                     "suggest": ("--key", "--title", "--host", "--again", "--withdraw", "--security", "--json", "-h", "--help"),
                     "hold": ("--json", "-h", "--help")}
SUGGEST_VALUED = ("--key", "--title", "--host", "--again", "--withdraw")


def take_globals(argv):
    """(argv without --socket/--token-file, socket, token file). For `ask`, `settle`, `suggest`, `hold` and `dismiss` they are
    taken only before the words: from the first word on, everything is the text, so `hk ask what does --socket do` asks that, and
    an option's value is no word. `hk prompt` does the same for a reason: it starts at the third word (after the id and
    the verb), unless that is `answer`, whose words take options anywhere. So does `hk case`, for a verb with a reason."""
    sock = os.environ.get("HK_SOCKET") or DEFAULT_SOCKET
    token = os.environ.get("HK_TOKEN_FILE") or DEFAULT_TOKEN
    rest = []
    verb, seen = None, False
    words = []    # `hk prompt` and `hk case`: their words so far (the id and the verb come first, then a reason)
    i = 0
    while i < len(argv):
        a = argv[i]
        i += 1
        if a == "--":
            rest.extend(argv[i - 1:])
            break
        name, eq, value = a.partition("=")
        if name in ("--socket", "--token-file"):
            if not eq:
                if i >= len(argv):
                    raise UsageError("%s needs a value" % name, "Usage: hk [command] [options]   (hk -h)")
                value, i = argv[i], i + 1
            if name == "--socket":
                sock = value
            else:
                token = value
            continue
        if not seen and not a.startswith("-"):
            seen, verb = True, COMMANDS.get(a.lower())
        elif verb == "prompt":
            if name.lower() == "--other" and not eq and i < len(argv):
                rest.append(a)    # its value is no word
                a, i = argv[i], i + 1
            elif not a.startswith("-") or a == "-":
                words.append(a.lower())
                if len(words) > 2 and "answer" not in words[:2]:
                    rest.extend(argv[i - 1:])    # a reason: it starts here
                    break
        elif verb in ("cases", "resolve"):
            if not a.startswith("-") or a == "-":
                words.append(a)
                if _reason_started(words) or (verb == "resolve" and len(words) > 1):
                    rest.extend(argv[i - 1:])    # a reason: it starts here
                    break
        elif verb in FREE_TEXT_OPTIONS and name.lower() not in FREE_TEXT_OPTIONS[verb]:
            rest.extend(argv[i - 1:])    # the first word: the text starts here
            break
        elif (name.lower() in ("--case", "--finding") or verb == "suggest" and name.lower() in SUGGEST_VALUED) \
                and not eq and i < len(argv):
            rest.append(a)
            a, i = argv[i], i + 1
        rest.append(a)
    return rest, sock, token


COMMANDS = {"dashboard": "dashboard", "status": "status", "list": "list", "ls": "list", "tools": "list", "run": "run",
            "history": "history", "hist": "history", "cases": "cases", "case": "cases", "tell": "tell",
            "notes": "notes", "note": "notes", "expected": "expected", "expect": "expected",
            "safe": "safe", "safe-list": "safe", "safe_list": "safe", "safelist": "safe",
            "show": "show", "read": "read", "settle": "settle", "ask": "ask", "stop": "stop", "prompt": "prompt",
            "prompts": "prompt", "tool": "tool", "inventory": "inventory", "inv": "inventory", "suggest": "suggest",
            "hold": "hold", "scout": "scout", "tui": "tui", "dismiss": "dismiss",
            **{word: "resolve" for word in RESOLVE_WORDS}}
AGENT_REFUSED = {"ask": "an agent doesn't type as the user: hk ask is the user's",
                 "prompt": "an agent answers no prompt, its own or another's: that is the user's",
                 "prompts": "an agent answers no prompt, so it has no use for their list: that is the user's",
                 "tui": "an agent doesn't act as the user: hk tui taps, runs and answers prompts as the user"}


def agent_refusal(argv, env):
    """Why Claude Code's own `hk` won't run this command line (`HK_AGENT` set), or None: the verbs that are the user's
    (AGENT_REFUSED, and `hk tool approve|reject`), in any case, however wrapped or quoted. `argv` is the line as `main`
    dispatches it, `--socket` and `--token-file` already taken (`take_globals`), and a tool line is read as `cmd_tool`
    reads it (`_tool_words`: the verb and the name in either order), so no option or spelling hides a verb. Any other
    spelling runs as it would without `HK_AGENT` (a verb in any case, an option before it); `cmd_run` and `_tap_body`
    refuse a run and a tap with no case number in `HK_CASE`. This narrows an agent; it doesn't wall it in."""
    if "HK_AGENT" not in env or not argv:
        return None
    verb = argv[0].lower()
    if verb in AGENT_REFUSED:
        return AGENT_REFUSED[verb]
    if verb == "tool":
        try:
            positional = _tool_words(argv[1:])[1]
        except UsageError:    # a line `cmd_tool` refuses with the same error: nothing runs
            return None
        if positional and positional[0].lower() in ("approve", "reject"):
            return "an agent approves no tool, its own or another's: that is the user's"
    return None


def main(argv, prog="hk"):
    """Runs one command line and returns the exit code."""
    _leave_on_ctrl_c(130)    # Ctrl-C ends it where it is; a command with something to say or undo sets its own
    try:
        sys.stdout.reconfigure(errors="replace")
    except (AttributeError, ValueError):
        pass
    try:
        argv, sock, token = take_globals(list(argv))
        why = agent_refusal(argv, os.environ) if prog != "hwstat" else None    # the verb dispatched; hwstat has none
        if why:
            raise Fail(2, why)
        client = Client(sock, token)
        if prog == "hwstat":    # hwstat's own options, whatever the first word is
            return cmd_dashboard(client, parse_dashboard(argv, prog), prog)
        word = argv[0].lower() if argv else ""
        command = COMMANDS.get(word)
        if word in ("help", "-h", "--help"):
            say(HELP + "\n")
            return 0
        if command == "dashboard":
            return cmd_dashboard(client, parse_dashboard(argv[1:], prog, "hk dashboard"), "hk dashboard")
        if command is None:    # no command: the dashboard, with whatever options and host were typed
            return cmd_dashboard(client, parse_dashboard(argv, prog, "hk"), "hk")
        if command == "tui":
            from hkcore import tui    # here: tui is built on this module
            return tui.main(client, argv[1:])
        return {"status": cmd_status, "list": cmd_list, "run": cmd_run, "history": cmd_history, "cases": cmd_cases,
                "tell": cmd_tell, "notes": cmd_notes, "expected": cmd_expected,
                "safe": cmd_safe, "show": cmd_show, "read": cmd_read, "settle": cmd_settle, "ask": cmd_ask,
                "stop": cmd_stop, "prompt": cmd_prompt, "tool": cmd_tool, "inventory": cmd_inventory,
                "suggest": cmd_suggest, "hold": cmd_hold, "scout": cmd_scout, "resolve": cmd_resolve,
                "dismiss": cmd_dismiss}[command](client, argv[1:])
    except UsageError as e:
        if e.message:
            say("%s: %s\n" % (prog, term.safe(e.message)), sys.stderr)
        say(e.usage + "\n", sys.stderr)
        return 2
    except Fail as e:
        say("hk: %s\n" % term.safe(e.message), sys.stderr)
        return e.code
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())    # `hk run x | head`: no traceback at exit
        return 141

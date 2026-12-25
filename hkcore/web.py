"""The HTTP API (docs/design.md, The page and the API): HTTP/1.1 on a root-only unix socket, which
`tailscale serve` proxies to, plus an optional loopback TCP listener that serves only /api/health and /api/events.

Who may act as the user: a request made on the socket itself with the CLI token (a file only root can read; one that
carries `Tailscale-User-Login` or `X-Forwarded-For` came through the proxy, where the token counts for nothing), or one whose
`Tailscale-User-Login` (set by tailscale serve) is the configured login AND whose last X-Forwarded-For entry
(the one serve adds: the device the request came from) is listed in `page_devices`. serve stamps an untagged
device with its owner's login, so on a tailnet whose servers are untagged and owned by the user, any process
on any of them would carry the user's login: the device list is what keeps them out. A request with an
identity header that is not let in gets a 403 naming its device, so adding a new phone is one line. Only root
can reach the socket at all (its folder is 0700, the socket 0600), so no other local user can forge the headers; a
root process can (docs/limitations.md, "The agent runs as root, and its rules narrow it without walling it in").
Event clients (firewatcher) send their own token from `[tokens]`; the client name is its key.

Every POST must say `Content-Type: application/json` and must not come from another web origin (`Origin`
other than page_url's, or `Sec-Fetch-Site` cross-site/same-site): a web page the user opens elsewhere cannot
send that without a CORS preflight, which is never answered. A request body is always read in full or the
connection closes, so its bytes are never taken for a next request; after a chunked one it closes in any case. A
caller who isn't let in is answered before its body is read: only one we know may have us wait for the rest of it.

Those header checks only stop browsers: another client (the ntfy app's HTTP action button) sends no `Origin`
or `Sec-Fetch-Site`. So a page run of a tool that takes a confirm (`changes` or `needs_confirm`) must also carry
the run code, a secret made once per daemon start that only `/api/status` hands out (to page callers only): a
request can only have it by reading it from us. CLI-token runs (`hk`, root only) need no code. A push's fix button POSTs to `/api/fix/<code>`, a one-time code
housekeepd issued for exactly one proposed fix (cases.py): it runs that fix once, and nothing else. A push's Ask Claude,
Allow and Deny work the same way (`/api/ask/<code>`, `/api/prompt/<code>/allow|deny`) and read nothing from their body.
Every other route that talks to Claude Code carries the run code from a page, since `allow` on a small integer id is
exactly what a fake button would send."""
import datetime
import email.errors
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import queue
import re
import secrets
import socket
import socketserver
import stat
import sys
import threading
import time
import traceback
from urllib.parse import parse_qs, unquote, urlsplit

from hkcore import scrub
from hkcore.agent import PROMPT_GONE, AgentOff, AllowRefused, PromptGone, ScoutBusy
from hkcore.cases import TEXT_MAX, NotesMarkers, SuggestRefused, TooLong, parse_after, resolve_verb, teach_verb
from hkcore.config import find_host, parse_bool, tailnet_address
from hkcore.engine import BUSY, FIXING, HOLD_RUN_FAILED, HoldRefused, Stopping, TooManyEvents
from hkcore.inventory import KINDS, OVERVIEW_KINDS, READ_LATE_S, WORDS_MAX
from hkcore.proposals import ProposalRefused
from hkcore.safelist import OFFER_GONE, SAFE_VERBS
from hkcore.toolspec import CONFIRM_REQUIRED, ToolOff, parse_duration

BODY_MAX = 64 * 1024    # the largest real body is an event, about 17 KB: its excerpt is cut at 16 KiB by its sender
PROPOSE_BODY_MAX = 512 * 1024    # POST /api/tools/propose: a whole tool's text, as JSON: PROPOSAL_BYTES_MAX (256 KiB)
# with room for JSON's escapes
RUN_CODE_REFUSED = "this run needs the page's run code: reload the page"
DISCARD_MAX = 1 << 20    # an oversized body up to this size is read and dropped, so the client sees the 413 and not
# a reset. 16 times the route's limit: no real client has sent an oversized body, so the figure is a call
LISTEN_BACKLOG = 128    # socketserver's 5 overflows on a burst of hk or page calls: a client with a timeout gets EAGAIN
CONNECTIONS_MAX = 128    # held at once by each listener, a thread and a file each; past it a new one is answered 503 at
# once. What the page and `hk` need: at most 3 seen at a time on a real hub. A proxy opens one connection here for each
# request in flight (over HTTP/2 a browser is not held to six of them), and the page has at most 4 history fetches
# (web/app.js) and a few other requests in flight, so six devices at once, with a few turns and terminals running `hk`,
# would need about 60. Twice that, and one listener's callers can use up neither the daemon's files (LimitNOFILE in its
# unit) nor the other listener's room
LINGER_S = 1    # how long a refused caller's connection lasts after its answer, at most: a body follows its head at once
FULL = b'{"error": "housekeepd has too many connections open: try again"}'
LOG_LINE_MAX = 200    # characters of a refused request's line in the journal, which says which route it asked for: the
# longest one the page and `hk` send with its arguments is under it, and http.server reads lines of up to 64 KiB
POLLED = ("/api/status", "/api/self")    # answers a client polls: their door keeps the last answer's strings (scrub.Door)
_DEFAULT_PORTS = {"http": 80, "https": 443}
IDLE_S = 120    # a connection that sends nothing for this long is closed. Longer than `tailscale serve`'s 90 s idle
# keep-alive (its IdleConnTimeout), so the proxy closes its spare connections first: at 60 s this server closed them,
# about 800 "Request timed out" lines a day, and a request sent as one closed could fail
CSP = ("default-src 'self'; img-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'")
TYPES = {"html": "text/html; charset=utf-8", "js": "text/javascript; charset=utf-8", "css": "text/css; charset=utf-8",
         "svg": "image/svg+xml", "png": "image/png", "ico": "image/x-icon", "jpg": "image/jpeg"}
_LAST_PIECE = re.compile(r"[^/?&= ]*\Z")    # what follows a request line's last separator
_STATIC = re.compile(r"[A-Za-z0-9_.-]+\.(js|css|svg|png|ico)")
_OUT = re.compile(r"/out/(\d+)/([^/]+)")
_OUT_NAME = re.compile(r"[A-Za-z0-9_.-]+\.(png|jpg)")    # what images.ImageFilter writes, by magic bytes: nothing else is served
_SURROGATE = re.compile("[\ud800-\udfff]")
_FIX = re.compile(r"/api/fix/([^/]+)")
_CASE = re.compile(r"/api/cases/(\d+)(?:/([^/]+))?")
_CASE_LIST = re.compile(r"/api/cases/(\d+(?:,\d+)+)/([^/]+)")    # a fold of notes: several cases, one Dismiss
_FINDING = re.compile(r"/api/findings/(\d+)/([^/]+)")    # a note's row: its Dismiss, which needs no case to name
_NOTES = re.compile(r"/api/notes/([^/]+)")
_NOTES_ADD = re.compile(r"/api/notes/([^/]+)/(?i:append|add)")    # a new line, added at the store
_SAFE_CODE = re.compile(r"/api/safe/([^/]+)")
_SAFE_ENTRY = re.compile(r"/api/safe/entry/([^/]+)/([^/]+)")    # the id and the verb, in either order
_SAFE_OFFER = re.compile(r"/api/safe/offer/([^/]+)/([^/]+)")
_ASK_STOP = re.compile(r"/api/ask/(\d+)/stop")
_ASK_CODE = re.compile(r"/api/ask/([^/]+)")
_PROMPT = re.compile(r"/api/prompts/(\d+)")
_PROMPT_CODE = re.compile(r"/api/prompt/([^/]+)/([^/]+)")
_TOOL_VERB = re.compile(r"/api/tools/([^/]+)/([^/]+)")
TOOL_OFF_VERBS = {"disable": True, "off": True, "enable": False, "on": False}    # the word in the path: is it turning off?
TOOL_REMOVE_VERBS = ("remove", "rm", "delete")
_PROPOSAL_VERB = re.compile(r"/api/proposals/(\d{1,18})/([^/]+)")
_KIND_WORDS = {**{k: k for k in KINDS}, **{k + "s": k for k in KINDS}, "binaries": "binary"}    # ?kind=, in lower case
_LIMIT = re.compile(r"[0-9]{1,9}")


def _read_state(host, at, base, now, since=None):
    """One host's whole reads, for an inventory answer. `at` is the latest, `base` the first. `state`:
    never (no whole read), late (older than READ_LATE_S, or than the window's `since`: nothing was read inside it),
    new (`since` is before the first read: nothing older is known, and nothing can show as new before it) or fresh."""
    age = None if at is None else max(0.0, now - at)
    base_age = None if base is None else max(0.0, now - base)
    if at is None:
        state = "never"
    elif age > READ_LATE_S or (since is not None and at < since):
        state = "late"
    elif since is not None and since < base:
        state = "new"
    else:
        state = "fresh"
    return {"host": host, "at": at, "base": base, "age": age, "base_age": base_age, "state": state}


_CASE_REF = re.compile(r"\s*#?(\d{1,12})\s*")
_ID_DIGITS = 12    # no case or prompt has a longer id (and sqlite and int() refuse what is far longer)
ASK_GONE = "this button was already used or has expired"
# What a page caller may say it approved or resumed from. Any other value reads as "push" on the code route and as
# "list" on the entry route; the offer-by-id route always records "list".
PAGE_VIAS = ("case", "home", "list")
_LINE_DEFECTS = (email.errors.MissingHeaderBodySeparatorDefect, email.errors.FirstHeaderLineIsContinuationDefect,
                 email.errors.InvalidHeaderDefect)    # not the MIME-body ones a multipart Content-Type gives


class _Reply(Exception):
    """An error answer: status, the `error` text, and the refusal's machine `code` when it has one."""

    def __init__(self, status, error, code=None):
        super().__init__(error)
        self.status, self.error, self.code = status, error, code


def _clean(value):
    """Lone surrogates (valid in JSON escapes, refused by sqlite and UTF-8) become U+FFFD, in every string."""
    if isinstance(value, str):
        return _SURROGATE.sub("�", value)
    if isinstance(value, list):
        return [_clean(v) for v in value]
    if isinstance(value, dict):
        return {_clean(k): _clean(v) for k, v in value.items()}
    return value


def _same(a, b):
    return bool(a) and bool(b) and hmac.compare_digest(a.encode(), b.encode())


def _origin(url):
    """(scheme, host, port) of a URL or an Origin header, or None."""
    try:
        u = urlsplit(url.strip())
        port = u.port
    except ValueError:
        return None
    scheme = u.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not u.hostname:
        return None
    return scheme, u.hostname.lower(), port or _DEFAULT_PORTS[scheme]


_PEM_HEAD, _PEM_TAIL = re.compile(scrub.PEM_HEAD), re.compile(scrub.PEM_TAIL)
# A line the first two private-key rules' body can hold: their own character class (scrub.PEM_BODY), so a block they
# take from the stored copy (indented in YAML, a k8s secret) is held whole here too. A line with any other character
# stops them.
_PEM_BODY = re.compile(scrub.PEM_BODY + "*")
# A body run of the third rule (a key with a prefix on every line), and a line that ends in a piece its cut branch
# takes when the text ends there: the rule's own pieces. A DEK-Info header counts as a run too: the rule's start reads
# an encrypted traditional key's head, DEK-Info and ciphertext as two gaps, each up to its reach, and a hold that
# measured one span from the head to the ciphertext sent a key logged as journal entries (one per key line) of about
# 3.5 KB or more live, where the stored copy hides it (2026-11-15). A stray DEK-Info line restarts the wait (a delay
# only).
_PEM_RUN, _PEM_CUT = re.compile(scrub.PEM_RUN + "|" + scrub.DEK_INFO), re.compile(scrub.PEM_CUT)
_PEM_ARMOUR = re.compile(scrub.PEM_ARMOUR_CUT)    # an END line cut short, which the rule takes up to the end of the text
_LINES = re.compile(r"[^\n]*\n|[^\n]+")


def _opens(line):
    """Whether `line` leaves a private-key block open: a head after its last tail."""
    last = None
    for last in _PEM_HEAD.finditer(line):
        pass
    return last is not None and not _PEM_TAIL.search(line, last.end())


# How far apart two body runs of one key may be for the hold to wait for the next: the journal gap's reach, the longer of
# the stored copy's two (scrub.JOURNAL_REACH, 12,288; PEM_REACH is 1,024). The stored rule takes the longer one only for
# a gap that ends at a MESSAGE field, and the hold takes it for every gap: holding longer than needed only delays
# output. With PEM_REACH a key logged as `journalctl -o json` entries (one per key line, 1 to 1.4 KB each) showed 78 of
# its 90 body lines live, 0 in the stored copy (2026-11-15).
HOLD_REACH = max(scrub.PEM_REACH, scrub.JOURNAL_REACH)


class _Reach:
    """Whether the private-key rules could still reach past the lines so far, in one view of them (_LineDoor holds two:
    the lines as they are, and as the strip pass reads them). `on` while a head opened in this view and no line has
    ended every rule's reach since."""

    def __init__(self):
        self.on, self.body, self.gap, self.since_head, self.cut = False, True, 0, 0, False

    def step(self, line, ends=None):
        """Take `line`; whether a key rule could still reach past it. `ends` is the same line read as the end of the
        text (the strip pass drops codes that only spaces and codes follow to the end): the state goes on from `line`,
        since more text came, but the answer also counts what the rules would take were the text to end there, as the
        door's redaction of a hold that ends here reads it."""
        if ends is not None and ends != line:
            last = _Reach()
            last.__dict__.update(self.__dict__)
            return last.step(ends) | self.step(line)
        if _opens(line):    # a new head: every rule starts again from it
            self.on, self.body, self.gap, self.since_head = True, True, 0, 0
            self.cut = _PEM_CUT.search(line) is not None
            return True
        if not self.on:
            return False
        if _PEM_TAIL.search(line):    # a tail, and no head open after it
            self.on = False
            return False
        self.body = self.body and _PEM_BODY.fullmatch(line) is not None
        first = _PEM_RUN.search(line)
        if first and self.gap + first.start() <= HOLD_REACH:    # the next body run of the chain
            last = first
            for last in _PEM_RUN.finditer(line, first.end()):
                pass
            self.gap, start, before = len(line) - last.end(), last.end(), 0
        else:
            self.gap, start, before = self.gap + len(line), 0, self.gap
        cut_end = _PEM_ARMOUR.search(line, start)    # the rule's cut END line, within reach of the last run
        if cut_end and before + cut_end.start() - start <= scrub.PEM_REACH:
            # The rule may take the text's end up to PEM_REACH after the cut line's own end, and with five or more
            # dashes in a row it may start at the last five, so its end is anywhere up to the line's: anchor there.
            # The hold then waits HOLD_REACH from the anchor, longer than the rule's PEM_REACH needs (a delay only).
            self.gap = 0
        if line.strip(" \t\r\n"):    # blank lines leave the cut branch as it was: it takes them after its piece
            end = _PEM_CUT.search(line)
            self.cut = end is not None and self.since_head + end.start() <= scrub.PEM_REACH
        self.since_head += len(line)
        self.on = self.body or self.gap <= HOLD_REACH or self.cut
        return self.on


class _LineDoor:
    """A run's output redacted as it streams, so the stream sends what the door makes of the stored copy, for a key that
    has its BEGIN line, while every gap the key rule reads in it (the head to a DEK-Info header or the first body run,
    the header to the ciphertext, one run to the next) is within HOLD_REACH: the joined output is then scrub.redact of
    the joined input. scrub's only rules that span lines are the private-key ones, and the stream holds only for those
    that start at a head. The ones that start with no BEGIN line (the mirror, read back from a key's END line, and the
    branches that start at a first body line) are not held for: a key whose BEGIN line is not in the output shows in a
    live run, though the stored copy hides it (a known limitation, docs/limitations.md: "A private key whose BEGIN line
    is not in the output shows in a live run"). The same holds past HOLD_REACH: the hold ends, and the lines after the gap
    reach the stream as a key with no BEGIN line: the stream sends them as they come, so they may show live where the
    stored copy hides them (from the END line up, the mirror; the same limitation). So a line that leaves a head open (no tail after it) starts a hold, and the hold lasts while any of
    those rules could still reach past its last line (_Reach):
    - the first two (a block of base64 lines, with or without its END line): while every line since the head is one
      their body holds (`_PEM_BODY`, their own class);
    - the third (a prefix, a quote mark or a colour code on every line, or a journal entry per line): while at most
      HOLD_REACH characters have passed since the head or the last body run (`_PEM_RUN`: a body run or a DEK-Info
      header) within reach of the one before, or while the held text ends in a piece its cut branch would take were the
      text to end there (`_PEM_CUT`; blank lines after it keep that so), or while at most HOLD_REACH characters have
      passed since an END line cut short (`_PEM_ARMOUR`) that came within scrub.PEM_REACH of the last body run.
    The door reads a text with terminal codes twice, as it is and with its codes out (scrub.strip_codes: a head, a
    body line or a value the codes split is whole there), so the hold reads each line both ways, the second with
    lengths in stripped characters, and lasts while either could reach past. A line that brings a tail and leaves no
    head open after it ends a view's reach (two keys run together stay one). Then
    what was held goes out as scrub.redact of it, the door's own redaction: no rule can reach past it, so the stored
    copy hides it alike. Holding longer than needed only delays output. A run that ends inside a hold sends
    scrub.redact of what was held. Runs have timeouts and their output a 1 MiB cap, so the hold always ends. `known`
    is a function giving the current known set, asked for each piece of output: a key added to a secret file mid-run
    counts from the next piece (Config.secrets re-reads only when a file changed).
    Its invariant: no known value holds a line feed. It sends at line feeds, and only the private-key rules are held
    across them, so a known value across a line feed, or a cut piece of one, would go out a line at a time where the
    door hides it. secretfiles.values_of never yields one (each line of a key file is a value of its own;
    test_no_value_of_any_reader_holds_a_line_feed pins it over every reader), and load_config refuses a triage key
    (config._one_line) or an event token (an inline check in load_config) that holds one, so it holds by construction.
    A `\r` is another matter: no value read from a secret file holds one (a CR ends a name-value pair and a line as a
    line feed does), but a config token can (neither check refuses a `\r`). The stream doesn't send at one."""

    def __init__(self, known):
        self.known, self.held, self.partial = known, [], ""
        self.raw, self.stripped = _Reach(), _Reach()

    def feed(self, text):
        """What to send for a piece of output: a list of texts, empty while a block is held. A line longer than the
        runner's 64 KiB piece comes in pieces; its unfinished end is kept until its newline or the end of the run, so a
        token across a piece edge is redacted whole, as in the stored copy (the run's 1 MiB cap bounds what is kept)."""
        text = self.partial + text
        cut = text.rfind("\n") + 1
        text, self.partial = text[:cut], text[cut:]
        return self._lines(text, self.known()) if text else []

    def _hold(self, line, mid):
        """Take `line` into a hold; whether a key rule could still reach past it, in either view. `mid` is the line
        with its codes out as a line more text follows (scrub.strip_codes without ends), or `line` itself when it has
        none: _lines strips each line once for this and the head check."""
        self.held.append(line)
        if mid is line:
            return self.raw.step(line) | self.stripped.step(line)
        return self.raw.step(line) | self.stripped.step(mid, scrub.strip_codes(line)[0])

    def _lines(self, text, known):
        """What to send for whole lines of output (the last may lack its newline at the end of a run)."""
        if not self.held and not _PEM_HEAD.search(text) and not (
                scrub.has_ansi(text) and _PEM_HEAD.search(scrub.strip_codes(text, False)[0])):
            return [scrub.redact(text, known)]
        out, plain = [], []

        def flush():
            if plain:
                out.append(scrub.redact("".join(plain), known))
                plain.clear()

        for line in _LINES.findall(text):
            mid = scrub.strip_codes(line, False)[0] if scrub.has_ansi(line) else line    # stripped once per line
            if self.held:
                if not self._hold(line, mid):    # no key rule reaches past this line: the door's redaction of the hold
                    out.append(scrub.redact("".join(self.held), known))
                    self.held = []
            elif _opens(line) or (mid is not line and _opens(mid)):
                flush()
                self._hold(line, mid)
            else:
                plain.append(line)
        flush()
        return out

    def end(self):
        known = self.known()
        out = self._lines(self.partial, known) if self.partial else []
        self.partial = ""
        if self.held:
            out.append(scrub.redact("".join(self.held), known))
            self.held = []
        return out


def _done(r, offer=None):
    """A run's `done` line; `offer` is the safe-list offer a run for a finding earned (null when none)."""
    return {"exit": r.exit, "timed_out": r.timed_out, "unreachable": r.unreachable, "reason": r.reason,
            "wall_s": round(r.wall_s, 3), "run_id": r.run_id, "offer": offer}


def _id_and_word(a, b):
    """(id, word) from two path parts in either order (the id is the one of digits), or None."""
    a, b = unquote(a).strip(), unquote(b).strip()
    for num, word in ((a, b), (b, a)):
        if num.isascii() and num.isdigit() and 0 < len(num) <= 12:
            return int(num), word.lower()
    return None


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "housekeepd"
    sys_version = ""
    timeout = IDLE_S

    # -- plumbing ----------------------------------------------------------------------------------

    def address_string(self):
        a = self.client_address
        return str(a[0]) if isinstance(a, tuple) and a else "unix"

    def log_message(self, format, *args):
        """One line per refused or failed request (the request line and status, see log_request) or http.server error,
        never headers or bodies."""
        message = (format % args).translate(self._control_char_table)
        sys.stderr.write("housekeepd: web %s %s\n" % (self.address_string(), message))

    def end_headers(self):
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def log_request(self, code="-", size="-"):
        """Only a refusal or a failure (status 400 and up) is logged. An answered request is a read, or a tap whose
        effect the store keeps (a case's timeline, a run's record), so it writes no line: when every answer was logged,
        the polls (the page's, a case page's, `hk`'s dashboard's) were most of the host's journal, and a list of the
        polled paths kept missing the next poll. The request line is cut to LOG_LINE_MAX."""
        try:
            status = int(code)
        except (TypeError, ValueError):
            status = 0
        if not 0 < status < 400:
            self.log_message('"%s" %s %s', self._line(), str(status or code), str(size))

    def _line(self):
        """The request line as the journal gets it. A cut one ends after its last whole piece, since the redaction reads
        it after the cut and half a secret is one no rule matches."""
        if len(self.requestline) <= LOG_LINE_MAX:
            return self.requestline
        return _LAST_PIECE.sub("", self.requestline[:LOG_LINE_MAX]) + " ..."

    def send_error(self, code, message=None, explain=None):
        """http.server's own errors (bad request line, unsupported method, ...) as JSON, logged once (by send_response)
        like every answer. Only the status's own phrase: `message` quotes the request."""
        self.close_connection = True
        self._json(code, {"error": HTTPStatus(code).phrase})

    def _send(self, status, content_type, body, cache="no-store"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self._started = True
        self.wfile.write(body)

    def _json(self, status, value):
        """Every JSON answer leaves here, redacted (the door: docs/design.md, Secrets): each string, dict keys included,
        with the config's secrets and scrub's patterns, so the page, hk and a Claude Code turn all read one answer.
        The store keeps its text raw; this runs after the answer is built, outside every lock."""
        door = self.server.doors.get(urlsplit(self.path).path) if status == 200 else None
        known = self.server.config.secrets()
        self._send(status, "application/json",
                   json.dumps(door.tree(value, known) if door else scrub.redact_tree(value, known)).encode())

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except OSError as e:    # the client went away before the answer was written
            self.close_connection = True
            sys.stderr.write("housekeepd: web %s: connection lost: %s\n" % (self.address_string(), e))

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def _handle(self, method):
        self._started = self._body_read = self._let_in = False
        self._chunked, self._length = False, 0
        try:
            self._framing()
            if (self._chunked or self._length) and method != "POST":
                self.close_connection = True    # its body is never read: it must not be taken for a next request
            try:
                url = urlsplit(self.path)
            except ValueError:
                raise _Reply(400, "bad request target")
            try:
                self._route(method, url.path, url.query)
            except Stopping as e:    # the engine has closed: start_worker refused at the door, before the route wrote or ran anything
                raise _Reply(503, str(e), code="stopping")
        except _Reply as r:
            self.close_connection = True
            if self._let_in:    # a caller we know: its body is read first, so it gets the answer and no broken pipe
                self._drain()
            self._json(r.status, {"error": r.error, **({"code": r.code} if r.code else {})})
            if not self._let_in and (self._chunked or self._length):
                self._linger()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            raise    # the client went away: handle_one_request logs one line
        except Exception as e:
            self.close_connection = True
            sys.stderr.write("housekeepd: web %s: %s\n%s" % (self._line().translate(self._control_char_table), e,
                                                              "".join(traceback.format_exception(e))))
            if not self._started:
                try:
                    self._json(500, {"error": "internal error"})
                except OSError:
                    pass
        finally:
            if (self._chunked or self._length) and not self._body_read:
                self.close_connection = True

    # -- auth and bodies ---------------------------------------------------------------------------

    def _bearer(self):
        scheme, _, value = self.headers.get("Authorization", "").strip().partition(" ")
        return value.strip() if scheme.lower() == "bearer" else ""

    def _user(self):
        """Who the user is acting through: "page" (the configured login's Tailscale identity from a device in
        page_devices) or "cli" (the CLI token, on the socket itself: never a request the proxy forwarded, which carries
        `Tailscale-User-Login` or `X-Forwarded-For`; `hk` sends neither). A refused identity is answered with what was
        refused (its device, or its login)."""
        config = self.server.config
        login = self.headers.get("Tailscale-User-Login", "").strip()
        refused = None
        if login:
            device, shown = self._device()
            if device is None or device not in config.page_devices:
                refused = "this device (%s) is not in page_devices" % shown
            elif not _same(login.lower(), config.user_login.strip().lower()):
                refused = "this login (%s) is not user_login" % login[:100]
            else:
                self._let_in = True
                return "page"
        if "Tailscale-User-Login" in self.headers or "X-Forwarded-For" in self.headers:
            raise _Reply(403, refused or "forbidden")
        try:
            token = Path(config.cli_token).read_text().strip()
        except (OSError, UnicodeDecodeError):
            token = ""
        if not _same(self._bearer(), token):
            raise _Reply(403, "forbidden")
        self._let_in = True
        return "cli"

    def _device(self):
        """(address, shown) of the device tailscale serve forwarded the request from: its last X-Forwarded-For
        entry. address is None when there is none or it is no address; shown is the text for a refusal."""
        last = ",".join(self.headers.get_all("X-Forwarded-For") or []).split(",")[-1].strip()
        if not last:
            return None, "no X-Forwarded-For"
        try:
            address = tailnet_address(last)
        except ValueError:
            return None, last[:64]
        return address, address

    def _post_guard(self):
        """POSTs from another web origin are refused, and every POST must be JSON (see the module text)."""
        site = self.headers.get("Sec-Fetch-Site", "").strip().lower()
        origin = self.headers.get("Origin")
        page = _origin(self.server.config.page_url)
        if site in ("cross-site", "same-site") or (origin is not None and (page is None or _origin(origin) != page)):
            raise _Reply(403, "cross-site request refused")
        if self.headers.get_content_type() != "application/json":
            raise _Reply(415, "Content-Type must be application/json")

    def _event_client(self):
        token = self._bearer()
        for client, expected in self.server.config.tokens.items():
            if _same(token, expected.strip()):
                self._let_in = True
                return client
        raise _Reply(401, "unauthorized")

    def _framing(self):
        """How the request body is framed (RFC 9112 section 6): chunked, a Content-Length, or none. Anything
        two parties could read differently (both headers, two lengths, another coding) is 400 and closes. After a
        chunked body the connection closes whatever the answer: only its own parser says where the body ends."""
        if any(isinstance(d, _LINE_DEFECTS) for d in self.headers.defects):
            raise _Reply(400, "malformed header line")    # http.client drops every header after it, lengths too
        te = self.headers.get_all("Transfer-Encoding") or []
        cl = self.headers.get_all("Content-Length") or []
        if (te and cl) or len(cl) > 1:
            raise _Reply(400, "ambiguous request body framing")
        if te:
            if ",".join(te).strip().lower() != "chunked":
                raise _Reply(400, "unsupported Transfer-Encoding")
            self._chunked = self.close_connection = True
        elif cl:
            value = cl[0].strip(" \t")    # str.strip() would also take \x1c-\x1f, which int() refuses
            if not (value.isascii() and value.isdigit()):
                raise _Reply(400, "bad Content-Length")
            self._length = int(value)

    def _drain(self):
        """Reads and drops an unread request body of up to DISCARD_MAX bytes (the connection closes anyway)."""
        if self._body_read:
            return
        self._body_read = True
        n = self._length
        if self._chunked or not 0 < n <= DISCARD_MAX:
            return
        try:
            while n > 0 and (piece := self.rfile.read(min(n, 1 << 16))):
                n -= len(piece)
        except OSError:
            pass

    def _linger(self):
        """After a stranger's answer: what is left of its body may still come for LINGER_S, and is dropped, so a caller that
        sends its head and then its body reads the answer instead of a broken pipe."""
        end = time.monotonic() + LINGER_S
        try:
            self.connection.shutdown(socket.SHUT_WR)
            while (left := end - time.monotonic()) > 0:
                self.connection.settimeout(left)
                if not self.connection.recv(1 << 16):
                    return
        except OSError:
            pass

    def _body(self, limit=BODY_MAX):
        self._body_read = True
        too_big = _Reply(413, "request body over %d KiB" % (limit // 1024))
        if self._chunked:
            data, total = b"", 0
            while True:
                try:
                    size = int(self.rfile.readline(1024).split(b";")[0].strip(), 16)
                except ValueError:
                    size = -1
                if size < 0:
                    raise _Reply(400, "bad chunked body")
                if size == 0:
                    while self.rfile.readline(1024).strip():    # trailers
                        pass
                    if total > limit:
                        raise too_big
                    return data
                total += size
                if total > DISCARD_MAX:
                    raise too_big
                piece = self.rfile.read(size)    # past the limit: read on and dropped, so the 413 is seen
                if total <= limit:
                    data += piece
                self.rfile.readline(1024)
        if self._length > limit:
            self._body_read = False
            self._drain()
            raise too_big
        return self.rfile.read(self._length)

    def _read_json(self, limit=BODY_MAX):
        raw = self._body(limit)
        try:
            return _clean(json.loads(raw))
        except (ValueError, RecursionError) as e:
            raise _Reply(400, "invalid JSON: %s" % e)

    # -- routes ------------------------------------------------------------------------------------

    def _route(self, method, path, query):
        srv = self.server
        if path == "/api/health":
            self._method(method, "GET")
            why = srv.engine.health(srv.clock())
            return self._json(503 if why else 200, {"ok": False, "why": why} if why else {"ok": True})
        if path == "/api/events":
            self._method(method, "POST")
            self._post_guard()
            client = self._event_client()
            payload = self._read_json()
            try:
                eid = srv.engine.on_event(client, payload, srv.clock())
            except ValueError as e:
                raise _Reply(400, str(e))
            except TooManyEvents as e:
                raise _Reply(429, str(e))
            return self._json(202, {"id": eid})
        if not srv.full:
            raise _Reply(404, "not found")
        if method == "POST":
            self._post_guard()
        who = self._user()
        api = {"/api/status": lambda: self._status(who),
               "/api/tools": srv.engine.inventory,
               "/api/self": lambda: srv.engine.self_stats(srv.clock())}
        if path in api:
            self._method(method, "GET")
            return self._json(200, api[path]())
        if path == "/api/history":
            self._method(method, "GET")
            return self._json(200, self._history(query))
        if path == "/api/metrics":
            self._method(method, "GET")
            return self._json(200, self._metrics(query))
        if path == "/api/inventory":
            self._method(method, "GET")
            return self._json(200, self._inventory(query))
        if path == "/api/run":
            self._method(method, "POST")
            return self._run(who)
        if path == "/api/detail":
            self._method(method, "GET")
            return self._json(200, self._detail(query))
        routed = self._case_routes(method, path, query, who)
        if routed is None:
            routed = self._safe_routes(method, path, who)
        if routed is None:
            routed = self._agent_routes(method, path, who)
        if routed is None:
            routed = self._tool_routes(method, path, who)
        if routed is not None:
            return routed
        self._method(method, "GET")
        if path in ("/", "/index.html"):
            return self._file(srv.config.web_dir, "index.html")
        if path.startswith("/static/"):
            name = unquote(path[len("/static/"):])
            if _STATIC.fullmatch(name):
                return self._file(srv.config.web_dir, name)
        m = _OUT.fullmatch(path)
        if m and _OUT_NAME.fullmatch(unquote(m.group(2))):
            return self._file(Path(srv.config.out_dir) / m.group(1), unquote(m.group(2)))
        raise _Reply(404, "not found")

    def _case_routes(self, method, path, query, who):
        """The cases, a note's Dismiss by its finding, the one-tap fix, host notes, Expected by item, and what a turn says
        through hk (tell, settle, the scout's suggest, its withdrawal and hold); None when `path` is none of them."""
        srv, now = self.server, self.server.clock()
        if m := _FIX.fullmatch(path):
            self._method(method, "POST")
            self._body()    # the ntfy app's `{}`: read so it is never taken for a next request
            try:    # on a worker, as a Resolve's check is: a stop that has returned refuses (Stopping) before run_fix
                # uses the code or writes the case's line; run_fix's own errors come back through result()
                cid = srv.engine.start_worker(srv.engine.run_fix, (unquote(m.group(1)), now), "hk-fix-tap").result()
            except LookupError:
                raise _Reply(404, "no such fix")
            except PermissionError as e:    # used or expired (FIX_GONE), or the case's fix changed (FIX_CHANGED)
                raise _Reply(410, str(e))
            except RuntimeError as e:    # an auto-fix is running for its problem (BUSY): the code is kept
                raise _Reply(409, str(e))
            self._json(202, {"case": cid})
            return True
        if path == "/api/cases":
            self._method(method, "GET")
            q = parse_qs(query, keep_blank_values=True)
            try:
                open_only = parse_bool((q.get("open") or ["0"])[0] or "0")
            except ValueError as e:
                raise _Reply(400, "open: %s" % e)
            since = (q.get("since") or [""])[0].strip()
            self._json(200, {"cases": srv.engine.cases.briefs(open_only=open_only,
                                                              since=self._when(since, "since") if since else None)})
            return True
        if m := _CASE_LIST.fullmatch(path):
            self._method(method, "POST")
            if unquote(m.group(2)).strip().lower() != "dismiss":
                raise _Reply(400, "only dismiss takes several cases (a fold of notes): %s one case at a time"
                             % unquote(m.group(2))[:40])
            parts = m.group(1).split(",")
            if any(len(p) > 12 for p in parts):    # no case has such an id
                raise _Reply(404, "no such case")
            req = self._object()
            self._run_code(who, req)
            self._json(200, self._dismiss_list([int(p) for p in parts], req, now))
            return True
        if m := _FINDING.fullmatch(path):
            self._method(method, "POST")
            if unquote(m.group(2)).strip().lower() != "dismiss":
                raise _Reply(400, "unknown action %r: a finding takes dismiss" % unquote(m.group(2))[:40])
            fid = self._id_of(m.group(1), "finding")
            req = self._object()
            self._run_code(who, req)
            self._json(200, self._dismiss_finding(fid, req, now))
            return True
        if m := _CASE.fullmatch(path):
            if len(m.group(1)) > 12:    # no case has such an id (and int() refuses over 4300 digits)
                raise _Reply(404, "no such case")
            cid, verb = int(m.group(1)), m.group(2)
            if verb is None:
                self._method(method, "GET")
                if srv.engine.cases.store.case(cid) is None:    # the resource before its query
                    raise _Reply(404, "no case %d" % cid)
                after = self._after(query)
                try:
                    self._json(200, srv.engine.cases.detail(cid, now, with_code=who == "page", after=after))
                except LookupError as e:
                    raise _Reply(404, str(e))
                return True
            self._method(method, "POST")
            req = self._object()
            self._run_code(who, req)
            self._json(200, self._case_tap(cid, unquote(verb), req, now))
            return True
        if path == "/api/notes":
            self._method(method, "GET")
            self._json(200, srv.engine.notes())
            return True
        m = _NOTES_ADD.fullmatch(path) or _NOTES.fullmatch(path)
        if m:
            self._method(method, "POST")
            req = self._object()
            self._run_code(who, req)
            text = req.get("text")
            if not isinstance(text, str):
                raise _Reply(400, "text: required text")
            add = m.re is _NOTES_ADD
            if add and not text.strip():
                raise _Reply(400, "text: nothing to add")
            read = req.get("read")    # a whole save: the notes as the client read them, which the save was edited from
            if not add and read is not None and not isinstance(read, str):
                raise _Reply(400, "read: the notes as read, as text")
            try:
                if add:
                    srv.engine.append_notes(unquote(m.group(1)), text, now)
                    answer = {"ok": True}
                else:    # the notes view as it reads now (numbered markers): the client's next `read`
                    answer = {"ok": True, "notes": srv.engine.set_notes(unquote(m.group(1)), text, now, read)}
            except LookupError as e:
                raise _Reply(404, str(e))
            except TooLong as e:
                raise _Reply(413, str(e))
            except NotesMarkers as e:
                raise _Reply(409, str(e), code=e.code)
            self._json(200, answer)
            return True
        if path == "/api/expected":
            self._method(method, "POST")
            req = self._object()
            self._run_code(who, req)
            self._json(200, self._expected(req, now))
            return True
        if path == "/api/tell":
            self._method(method, "POST")
            req = self._object()
            self._run_code(who, req)    # a page caller, like every POST that changes state
            self._json(201, self._tell(req, now))
            return True
        if path == "/api/settle":
            self._method(method, "POST")
            req = self._object()
            if who == "page":    # Claude's word on its own case: nothing on the page says this
                raise _Reply(403, "only hk settle settles a note")
            case, answer = self._case_of(req.get("case")), req.get("answer")
            if case is None:
                raise _Reply(400, "case: required")
            if not isinstance(answer, str):
                raise _Reply(400, "answer: required text")
            self._agent_call(lambda: srv.engine.cases.settle_note(case, answer, now))
            self._json(200, {"case": case})
            return True
        if path == "/api/suggest":
            self._method(method, "POST")
            req = self._object()
            if who == "page":    # the scout's filing: nothing on the page says this
                raise _Reply(403, "only hk suggest files a suggestion", code="cli_only")
            self._json(201, {"case": self._suggest(req, now)})
            return True
        if path == "/api/suggest/withdraw":
            self._method(method, "POST")
            req = self._object()
            if who == "page":    # a person has Dismiss: nothing on the page says this
                raise _Reply(403, "only hk suggest --withdraw withdraws a suggestion", code="cli_only")
            self._json(200, {"case": self._withdraw(req, now)})
            return True
        if path == "/api/hold":
            self._method(method, "POST")
            req = self._object()
            if who == "page":    # the scout's hold: nothing on the page says this
                raise _Reply(403, "only hk hold holds a container", code="cli_only")
            self._json(201, self._hold(req))
            return True
        return None

    def _safe_routes(self, method, path, who):
        """The safe list: its entries and open offers, approving an offer, and an entry's pause, resume and remove;
        None when `path` is none of them."""
        if path != "/api/safe" and not path.startswith("/api/safe/"):
            return None
        srv, now = self.server, self.server.clock()
        safe = srv.engine.safe
        page = who == "page"
        device = (self._device()[0] or "") if page else ""
        if path == "/api/safe":
            self._method(method, "GET")
            self._json(200, {"entries": safe.entries(), "offers": safe.offers(now, with_code=page)})
            return True
        if m := _SAFE_ENTRY.fullmatch(path):
            self._method(method, "POST")
            req = self._object()
            self._run_code(who, req)
            parts = _id_and_word(m.group(1), m.group(2))
            verb = SAFE_VERBS.get(parts[1]) if parts else None
            if verb is None:
                raise _Reply(400, "unknown action: use pause, resume or remove with an entry's id")
            via = str(req.get("via") or "").strip().lower()    # a page says where it was tapped, as the code route's
            via = (via if via in PAGE_VIAS else "list") if page else "hk"
            try:
                if verb == "pause":
                    entry = safe.pause(parts[0], "paused on the page" if page else "paused with hk", now)
                elif verb == "resume":
                    entry = safe.resume(parts[0], via, device, now)
                else:
                    safe.remove(parts[0], now)
                    self._json(200, {"removed": parts[0]})
                    return True
            except LookupError as e:
                raise _Reply(404, str(e))
            self._json(200, {"entry": entry})
            return True
        if m := _SAFE_OFFER.fullmatch(path):
            self._method(method, "POST")
            self._run_code(who, self._object())
            parts = _id_and_word(m.group(1), m.group(2))
            if parts is None:
                raise _Reply(404, "no such offer")
            if parts[1] != "approve":
                raise _Reply(400, "unknown action: use approve with an offer's id")
            return self._approve(offer_id=parts[0], via="list" if page else "hk", device=device, now=now)
        if m := _SAFE_CODE.fullmatch(path):
            self._method(method, "POST")
            raw = self._body()    # a body too big or badly framed answers as everywhere, and closes
            try:    # the ntfy app's button sends `{}` or nothing; a page sends where it was tapped
                req = _clean(json.loads(raw)) if raw.strip() else {}
            except (ValueError, RecursionError):
                req = {}
            req = req if isinstance(req, dict) else {}
            via = str(req.get("via") or "").strip().lower()
            via = (via if via in PAGE_VIAS else "push") if page else "hk"
            return self._approve(code=unquote(m.group(1)), via=via, device=device, now=now)
        return None

    def _agent_routes(self, method, path, who):
        """Talking to Claude Code: an ask, its stop, the answer to a prompt, and a scout's look; None when `path` is none
        of them."""
        if path not in ("/api/ask", "/api/scout") and not path.startswith(("/api/ask/", "/api/prompts/", "/api/prompt/")):
            return None
        now = self.server.clock()
        agent = self.server.engine.agent
        if path == "/api/scout":
            self._method(method, "POST")
            self._run_code(who, self._object())
            try:
                self._json(202, {"case": agent.scout_now(now)})
            except ScoutBusy as e:
                raise _Reply(409, str(e), code="running")
            except AgentOff as e:
                raise _Reply(503, str(e), code="agent_off")
            return True
        if path == "/api/ask":
            self._method(method, "POST")
            req = self._object()
            self._run_code(who, req)
            self._json(202, {"case": self._ask(req, now)})
            return True
        if m := _ASK_STOP.fullmatch(path):
            self._method(method, "POST")
            self._run_code(who, self._object())
            case = self._id_of(m.group(1), "case")
            self._agent_call(lambda: agent.stop_turn(case, "", now))
            self._json(200, {"ok": True})
            return True
        if m := _ASK_CODE.fullmatch(path):
            self._method(method, "POST")
            self._body()    # the ntfy app's `{}`: read so it is never taken for a next request, and never looked at
            self._json(202, {"case": self._ask_by_code(unquote(m.group(1)), now)})
            return True
        if m := _PROMPT.fullmatch(path):
            self._method(method, "POST")
            req = self._object()
            self._run_code(who, req)
            allow, message = req.get("allow"), req.get("message")
            if not isinstance(allow, bool):    # never by truth: `{"allow": "false"}` is not an Allow
                raise _Reply(400, "allow: expected true or false")
            if message is not None and not isinstance(message, str):
                raise _Reply(400, "message: expected text")
            prompt = self._id_of(m.group(1), "prompt")
            self._agent_call(lambda: agent.answer(prompt_id=prompt, allow=allow, message=message,
                                                  answers=req.get("answers"), who="page" if who == "page" else "hk",
                                                  now=now))
            self._json(200, {"ok": True})
            return True
        if m := _PROMPT_CODE.fullmatch(path):
            self._method(method, "POST")
            self._body()    # like /api/fix/: the word in the path is the whole answer
            word = unquote(m.group(2)).strip().lower()
            if word not in ("allow", "deny"):
                raise _Reply(404, "not found")
            self._agent_call(lambda: agent.answer(code=unquote(m.group(1)), allow=word == "allow", who="push", now=now))
            self._json(200, {"ok": True})
            return True
        raise _Reply(404, "not found")

    def _tool_routes(self, method, path, who):
        """Proposing and deciding on a tool, removing it, turning it off and on; None when `path` is none of them."""
        if path == "/api/tools/propose":
            self._method(method, "POST")
            return self._propose(who)
        m = _PROPOSAL_VERB.fullmatch(path)
        if m is not None:
            self._method(method, "POST")
            return self._proposal_verb(int(m.group(1)), unquote(m.group(2)).strip().lower(), who)
        m = _TOOL_VERB.fullmatch(path)
        if m is None:
            return None
        self._method(method, "POST")
        req = self._object()
        self._run_code(who, req)
        name, engine, now = unquote(m.group(1)), self.server.engine, self.server.clock()
        word = unquote(m.group(2)).strip().lower()
        if word in TOOL_REMOVE_VERBS:
            self._json(200, self._proposal_call(lambda: engine.proposals.remove(name, who, now)))
            return True
        off = TOOL_OFF_VERBS.get(word)
        if off is None:
            raise _Reply(400, "unknown action: use disable, enable or remove")
        why = req.get("why")
        if why is not None and not isinstance(why, str):
            raise _Reply(400, "why: expected text")
        try:
            changed = engine.set_tool_off(name, why, who, now) if off else engine.set_tool_on(name, now)
        except LookupError as e:
            raise _Reply(404, str(e))
        self._json(200, {"ok": True, "changed": changed})
        return True

    def _propose(self, who):
        """{"name", "files": {path: text}, "replaces"?: [names] or "a,b", "case"?: the parent, a number or "#12",
        "executable"?: [paths]}."""
        req = self._object(PROPOSE_BODY_MAX)
        self._run_code(who, req)
        replaces = req.get("replaces") or []
        if isinstance(replaces, str):
            replaces = [word.strip() for word in replaces.split(",") if word.strip()]
        if not isinstance(replaces, list):
            raise _Reply(400, "replaces: expected a list of tool names")
        parent = req.get("case")
        if parent is not None:
            m = _CASE_REF.fullmatch(str(parent))
            if m is None:
                raise _Reply(400, "case: expected a case id")
            parent = int(m.group(1))
        executable = req.get("executable")    # the paths that were executable where they were sent from
        srv = self.server
        made = self._proposal_call(lambda: srv.engine.proposals.propose(
            req.get("name"), req.get("files"), replaces, parent, who, srv.clock(),
            executable if isinstance(executable, list) else []))
        self._json(201, made)
        return True

    def _proposal_verb(self, proposal_id, word, who):
        req = self._object()
        self._run_code(who, req)
        srv = self.server
        proposals, now = srv.engine.proposals, srv.clock()
        if word == "approve":
            answer = self._proposal_call(lambda: proposals.approve(proposal_id, who, now))
        elif word == "reject":
            reason = req.get("reason")
            if reason is not None and not isinstance(reason, str):
                raise _Reply(400, "reason: expected text")
            answer = self._proposal_call(lambda: proposals.reject(proposal_id, reason, who, now))
        else:
            raise _Reply(400, "unknown action: use approve or reject")
        self._json(200, answer)
        return True

    @staticmethod
    def _proposal_call(call):
        """The Proposals call, its refusals as their answers."""
        try:
            return call()
        except PermissionError as e:    # PROPOSAL_GONE
            raise _Reply(410, str(e))
        except LookupError as e:
            raise _Reply(404, str(e))
        except ValueError as e:
            raise _Reply(400, str(e))
        except ProposalRefused as e:    # the copy changed, or the folder can't be written
            raise _Reply(409, str(e))

    @staticmethod
    def _agent_call(call):
        """The AgentRunner's call, its refusals as their answers. Never 401 or 403: `hk` reads those as a bad token."""
        try:
            return call()
        except AgentOff as e:
            raise _Reply(503, str(e))
        except PromptGone:
            raise _Reply(410, PROMPT_GONE)
        except AllowRefused as e:    # its own code, so a client can tell it from a malformed answer
            raise _Reply(400, str(e), code="allow_refused")
        except LookupError as e:
            raise _Reply(404, str(e))
        except ValueError as e:
            raise _Reply(400, str(e))

    @staticmethod
    def _id_of(digits, what):
        if len(digits) > _ID_DIGITS:
            raise _Reply(404, "no such %s" % what)
        return int(digits)

    def _ask(self, req, now):
        """{"text", "case"?}: typed words, on a case or a new one. {"case", "look": true}: the no-words start. {"finding"}
        (the id in the status) in place of "case": that finding's case, opened now if it has none, and the no-words start
        unless there are words. The case id, in every case; words win when a request has both."""
        text, case = req.get("text"), self._case_of(req.get("case"))
        finding = self._case_of(req.get("finding"), "finding")
        if finding is not None and case is not None:
            raise _Reply(400, "finding: a request names a case or a finding, not both")
        if text is not None and not isinstance(text, str):
            raise _Reply(400, "text: expected text")
        try:
            look = parse_bool(req.get("look", False))
        except ValueError as e:
            raise _Reply(400, "look: %s" % e)
        if text is not None and len(text.encode()) > TEXT_MAX:
            raise _Reply(413, "an ask is at most %d bytes" % TEXT_MAX)
        engine = self.server.engine
        agent = engine.agent
        if finding is not None:
            reason = agent.off_reason()    # first: with the agent off no case opens for nothing
            if reason:
                raise _Reply(503, reason)
            case, look = self._agent_call(lambda: engine.finding_case(finding, now)), True
        if look and not (text or "").strip():
            if case is None:
                raise _Reply(400, "look: needs a case")
            self._agent_call(lambda: agent.look(case, now))
            return case
        if text is None:
            raise _Reply(400, "text: required, or look with a case")
        return self._agent_call(lambda: agent.ask(case, text, now))

    def _case_of(self, value, what="case"):
        """A request's `case` or `finding`: an int or digit text; None when it names none. An id no row can have is a
        404, as an unknown one is (sqlite refuses an int that big)."""
        if value is None:
            return None
        if isinstance(value, str) and value.strip().isascii() and value.strip().isdigit():
            return self._id_of(value.strip(), what)
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            return self._id_of(str(value), what)
        raise _Reply(400, "%s: expected a %s's number" % (what, what))

    def _ask_by_code(self, code, now):
        """A push's Ask Claude: one look at the case the code was issued for. With the agent off the code is kept, so
        the button works once it is back."""
        engine = self.server.engine
        known = engine.store.fix_code(code)
        if known is None or known["kind"] != "ask":
            raise _Reply(404, "no such code")
        reason = engine.agent.off_reason()
        if reason:
            raise _Reply(503, reason)
        row = engine.store.use_fix_code(code, now, kind="ask")
        if row is None:
            raise _Reply(410, ASK_GONE)
        self._agent_call(lambda: engine.agent.look(row["case_id"], now, push_result=True))
        return row["case_id"]

    def _after(self, query):
        """The `after` of a case's poll: a line id, or None when there is none. Anything else is 400."""
        text = (parse_qs(query, keep_blank_values=True).get("after") or [""])[0].strip()
        if not text:
            return None
        if not (text.isascii() and text.isdigit() and len(text) <= 18):
            raise _Reply(400, "after: expected a line's id")
        return int(text)

    def _approve(self, *, code=None, offer_id=None, via, device, now):
        try:
            entry = self.server.engine.safe.approve(code=code, offer_id=offer_id, via=via, device=device, now=now)
        except LookupError:
            raise _Reply(404, "no such offer")
        except PermissionError:
            raise _Reply(410, OFFER_GONE)
        self._json(201, {"entry": entry})
        return True

    def _tell(self, req, now):
        """{"text", "urgent"?, "security"?, "after"?, "host"?, "from"?}: an inbox note (`hk tell`)."""
        text = req.get("text")
        if not isinstance(text, str):
            raise _Reply(400, "text: required text")
        flags = {}
        for name in ("urgent", "security"):
            try:
                flags[name] = parse_bool(req.get(name, False))
            except ValueError as e:
                raise _Reply(400, "%s: %s" % (name, e))
        for name in ("after", "host", "from"):
            if req.get(name) is not None and not isinstance(req[name], str):
                raise _Reply(400, "%s: expected text" % name)
        cases = self.server.engine.cases
        after = None
        if (req.get("after") or "").strip():
            try:
                after = parse_after(req["after"], datetime.datetime.fromtimestamp(now, self.server.config.zone).date())
            except ValueError as e:
                raise _Reply(400, "after: %s" % e)
        try:
            cid = cases.open_note(text, host=req.get("host"), after=after, sender=req.get("from") or "", now=now,
                                  **flags)
        except TooLong as e:
            raise _Reply(413, str(e))
        except ValueError as e:
            raise _Reply(400, str(e))
        case = cases.store.case(cid)
        answer = {"case": cid, "when": "now" if case["urgent"] else "the daily look on or after %s" % case["after"]}
        if not cases.triage_on:    # nothing triages it: the CLI says what happens instead
            answer["triage"] = answer["gufo"] = "off"    # "gufo" is the old name, kept for older clients
        if case["urgent"] and after is not None:
            answer["note"] = "--after ignored for an urgent note"
        return answer

    def _run_code(self, who, req):
        """A page caller's POST to a route that needs it carries the run code (`code`), whatever its headers say:
        the ntfy app sends none of the browser ones. CLI-token callers need none."""
        code = req.get("code") if isinstance(req, dict) else None
        if who == "page" and (not isinstance(code, str) or not _same(code, self.server.run_code)):
            raise _Reply(403, RUN_CODE_REFUSED)

    def _object(self, limit=BODY_MAX):
        """The JSON object of the body; an empty body is {}."""
        raw = self._body(limit)
        if not raw.strip():
            return {}
        try:
            req = _clean(json.loads(raw))
        except (ValueError, RecursionError) as e:
            raise _Reply(400, "invalid JSON: %s" % e)
        if not isinstance(req, dict):
            raise _Reply(400, "expected a JSON object")
        return req

    def _case_tap(self, cid, verb, req, now):
        """resolve or dismiss (`reason` is optional for both), noise or should-push (and their synonyms), expected, or a
        suggestion's accept and task, on case `cid`. A repeated accept, or a resolve or dismiss of a case closed already,
        is a success that says `already` (and, for those two, how it closed). Resolve answers Engine.resolve_case's
        dict: a check's outcome is a success whatever it found (`check` says what)."""
        engine = self.server.engine
        word = verb.strip().lower()
        if word not in ("dismiss", "expected", "expect", "accept", "task") and teach_verb(verb) is None \
                and resolve_verb(verb) is None:
            raise _Reply(400, "unknown action %r: use resolve, dismiss, noise, should-push, expected, accept or task"
                         % verb[:40])
        if engine.cases.store.case(cid) is None:
            raise _Reply(404, "no case %d" % cid)
        reason = req.get("reason")
        if reason is not None and not isinstance(reason, str):
            raise _Reply(400, "reason: expected text", code="bad_reason")
        try:
            if resolve_verb(verb):    # a check runs its tool: on a worker, so a stop finishes its row (start_worker)
                return {"ok": True, **engine.start_worker(engine.resolve_case, (cid, now, reason or ""),
                                                          "hk-resolve").result()}
            if word == "dismiss":
                if engine.dismiss_case(cid, now, reason or ""):
                    return {"ok": True}
                return {"ok": True, "already": True,
                        "closed": engine.cases.shown(engine.cases.store.case(cid)["close_reason"] or "")}
            if word in ("expected", "expect"):
                engine.mark_expected(cid, now)
                return {"ok": True}
            if word == "accept":
                return {"ok": True} if engine.accept_case(cid, now) else {"ok": True, "already": True}
            if word == "task":
                engine.cases.make_task(cid, now)
                return {"ok": True}
            return {"ok": True, "note": engine.cases.teach(cid, verb, now)}
        except AgentOff as e:
            raise _Reply(503, str(e), code="agent_off")
        except SuggestRefused as e:    # a tap on something that is not an open suggestion, or not for this idea now
            raise _Reply(e.status, str(e), code=e.code)
        except (LookupError, ValueError) as e:    # the case exists: what is left is the reason it cannot
            raise _Reply(400, str(e))

    def _dismiss_finding(self, fid, req, now):
        """Dismiss on a note's own row (Engine.dismiss_finding): {"ok", "case", "host", "text"}: the case that holds the
        Dismiss and the note it set aside (a finding's number alone says nothing: `hk dismiss --finding` prints them), with
        `already` and `closed` (how it closed) when the note had been dismissed already. 404 for no such finding or one
        that has closed, 400 (`no_dismiss`) for one no Dismiss takes (a warn, a fail, a hog, a security item)."""
        engine = self.server.engine
        reason = req.get("reason")
        if reason is not None and not isinstance(reason, str):
            raise _Reply(400, "reason: expected text", code="bad_reason")
        try:
            cid, done = engine.dismiss_finding(fid, now, reason or "")
        except LookupError as e:
            raise _Reply(404, str(e))
        except ValueError as e:
            raise _Reply(400, str(e), code="no_dismiss")
        row = engine.store.finding(fid)    # still open, still linked to the case: the Dismiss keeps it
        said = {"ok": True, "case": cid, "host": row["host"], "text": row["text"]}
        if done:
            return said
        return {**said, "already": True, "closed": engine.cases.shown(engine.cases.store.case(cid)["close_reason"] or "")}

    def _dismiss_list(self, ids, req, now):
        """Dismiss on several cases at once, a fold of event notes (Engine.dismiss_cases): {"ok", "dismissed": the ids this
        tap closed something on, "closed_already": the ids that had closed already, in the order sent, and the fold's
        "host" and "title"}. Nothing changes when one
        of them refuses (400 naming it) or does not exist (404)."""
        engine = self.server.engine
        reason = req.get("reason")
        if reason is not None and not isinstance(reason, str):
            raise _Reply(400, "reason: expected text", code="bad_reason")
        ids = list(dict.fromkeys(ids))
        try:
            done = engine.dismiss_cases(ids, now, reason or "")
        except LookupError as e:
            raise _Reply(404, str(e))
        except ValueError as e:
            raise _Reply(400, str(e))
        first = engine.cases.store.case(ids[0])    # the fold's: every case in the list shares its host and title
        return {"ok": True, "dismissed": done, "closed_already": [i for i in ids if i not in done],
                "host": first["host"], "title": first["title"]}

    def _suggest(self, req, now):
        """{case, key, title, body, hosts?, again?, security?}: one idea of a running scout turn; returns its case. The
        book decides; a field of the wrong type is refused here, under the code of what it fills."""
        for name in ("key", "title", "body"):
            if not isinstance(req.get(name), str):
                raise _Reply(400, "%s: required text" % name, code="bad_" + name)
        again = req.get("again") or ""
        if not isinstance(again, str):
            raise _Reply(400, "again: expected text", code="bad_again")
        hosts = req.get("hosts") or []
        hosts = [hosts] if isinstance(hosts, str) else hosts
        if not isinstance(hosts, list) or not all(isinstance(host, str) for host in hosts):
            raise _Reply(400, "hosts: expected a list of host names", code="bad_host")
        try:
            security = parse_bool(req.get("security", False))
        except ValueError as e:
            raise _Reply(400, "security: %s" % e, code="bad_security")
        try:
            case = self._case_of(req.get("case"))
        except _Reply:    # no case at all can be a scout's: the book says so, with its code
            case = None
        try:
            return self.server.engine.cases.suggest(case, key=req["key"], title=req["title"], body=req["body"], hosts=hosts,
                                                    again=again, security=security, now=now)
        except SuggestRefused as e:
            raise _Reply(e.status, str(e), code=e.code)

    def _withdraw(self, req, now):
        """{case, withdraw, why}: the running scout turn on `case` takes back the suggestion `withdraw`; returns its case.
        The book decides, as for `_suggest`."""
        if not isinstance(req.get("why"), str):
            raise _Reply(400, "why: required text", code="bad_why")
        try:
            named = self._case_of(req.get("withdraw"))
        except _Reply as e:    # not a number, or one no row can have: the route's codes for those too
            said, code = ("no such case", "no_case") if e.status == 404 else ("expected a case's number", "bad_case")
            raise _Reply(e.status, "withdraw: " + said, code=code)
        if named is None:
            raise _Reply(400, "withdraw: the suggestion's case is required", code="bad_case")
        try:
            scout = self._case_of(req.get("case"))
        except _Reply:    # no case at all can be a scout's: the book says so, with its code
            scout = None
        try:
            self.server.engine.cases.withdraw(scout, named, req["why"], now)
        except SuggestRefused as e:
            raise _Reply(e.status, str(e), code=e.code)
        return named

    def _hold(self, req):
        """{case, host, container, reason}: the scout's hold of one container for tonight (Engine.hold), run on an engine
        worker so a stop finishes its run's row; returns {held, host, words}, the tool's words. Every refusal has its
        code: a field of the wrong type is refused here under the code of what it fills, the rest are the engine's."""
        for name in ("host", "container", "reason"):
            if not isinstance(req.get(name), str):
                raise _Reply(400, "%s: required text" % name, code="bad_" + name)
        try:
            case = self._case_of(req.get("case"))
        except _Reply:    # no case at all can be a scout's: the engine says so, with its code
            case = None
        engine = self.server.engine
        try:
            words = engine.start_worker(engine.hold, (case, req["host"], req["container"], req["reason"]),
                                        "hk-hold").result()
        except HoldRefused as e:
            raise _Reply(502 if e.code == HOLD_RUN_FAILED else 400, str(e), code=e.code)
        except ToolOff as e:
            raise _Reply(409, str(e), code="tool_off")
        except LookupError as e:    # a host the tool doesn't run on, or the tool gone or broken
            raise _Reply(404, str(e), code="cannot_run")
        return {"held": req["container"].strip(), "host": req["host"].strip(), "words": words}

    def _expected(self, req, now):
        """{"host", "tool", "key", "expected"}: Expected by item (true, the default) or its Undo (false)."""
        fields = {}
        for name in ("host", "tool", "key"):
            value = req.get(name)
            if not isinstance(value, str) or not value.strip():
                raise _Reply(400, "%s: required text" % name)
            fields[name] = value
        try:
            want = parse_bool(req.get("expected", True))
        except ValueError as e:
            raise _Reply(400, "expected: %s" % e)
        engine = self.server.engine
        if not want:
            return {"ok": True, "changed": engine.unexpect(fields["tool"], fields["host"], fields["key"])}
        try:
            key = engine.expect(fields["tool"], fields["host"], fields["key"], now)
        except LookupError as e:
            raise _Reply(404, str(e))
        return {"ok": True, "changed": True, "key": key}

    def _status(self, who):
        """The engine's status; a page caller also gets the run code. A prompt's command is cut here for every caller:
        the whole of it is in the case's detail."""
        status = self.server.engine.status(self.server.clock())
        return {**status, "run_code": self.server.run_code} if who == "page" else status

    @staticmethod
    def _method(method, allowed):
        if method != allowed:
            raise _Reply(405, "method not allowed: use %s" % allowed)

    def _file(self, folder, name):
        """A regular file of `folder` (never through a symlink, never a fifo or device)."""
        try:
            fd = os.open(os.path.join(folder, name), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError:
            raise _Reply(404, "not found")
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise _Reply(404, "not found")
            data = f.read()
        self._send(200, TYPES[name.rsplit(".", 1)[1]], data, cache="no-cache")

    def _history(self, query):
        q = parse_qs(query, keep_blank_values=True)

        def arg(name):
            return (q.get(name) or [""])[0].strip()

        metric, host = arg("metric"), arg("host")
        if not metric:
            raise _Reply(400, "metric: required")
        hosts = self.server.engine.metric_hosts(metric)
        if host:    # as a run takes it (a name, an alias, an address, user@): a chart asks with the word its run was typed with
            host = getattr(find_host(self.server.engine.hosts, host), "name", host)
            host = next((h for h in hosts if h.lower() == host.lower()), host)
        elif len(hosts) == 1:
            host = hosts[0]
        elif not hosts:
            raise _Reply(404, "no history for %s" % metric)
        else:
            raise _Reply(400, "host: required (%s has %s)" % (metric, ", ".join(hosts)))
        now = self.server.clock()
        if arg("from") or arg("to"):
            since = self._when(arg("from"), "from") if arg("from") else now - 86400
            until = self._when(arg("to"), "to") if arg("to") else now
        else:
            since, until = self._ago(arg("since") or "24h", now), now
        points = self.server.engine.history(metric, host, since, until)
        return {"metric": metric, "host": host, "points": [list(p) for p in points]}

    def _detail(self, query):
        """GET /api/detail?tool=&host=: what a card's detail view shows at once (Engine.kept_detail). `host` may be left
        out for a tool on one host. 404 for a tool or host a run couldn't name, 409 for a tool that's off."""
        q = parse_qs(query, keep_blank_values=True)
        tool, host = ((q.get(name) or [""])[0].strip() for name in ("tool", "host"))
        if not tool:
            raise _Reply(400, "tool: required")
        try:
            return self.server.engine.kept_detail(tool, host or None)
        except ToolOff as e:
            raise _Reply(409, str(e))
        except LookupError as e:
            raise _Reply(404, str(e))

    @staticmethod
    def _ago(text, now):
        """The time `text` (a duration, as /api/history's `since` takes it) before `now`; 400 when it is not one."""
        try:
            return now - parse_duration(text)
        except ValueError as e:
            raise _Reply(400, "since: %s" % e)

    def _metrics(self, query):
        """{"host", "metrics"}: the host's metric names starting with `prefix` (taken literally). Both are required;
        a host is matched to a configured one in any case. With `since` (a duration, as /api/history's), only the
        names with a sample in the last that long: a caller that reads that window asks for no other."""
        q = parse_qs(query, keep_blank_values=True)
        host, prefix, since = ((q.get(name) or [""])[0].strip() for name in ("host", "prefix", "since"))
        for name, value in (("host", host), ("prefix", prefix)):
            if not value:
                raise _Reply(400, "%s: required" % name)
        since = self._ago(since, self.server.clock()) if since else None
        names = [h.name for h in self.server.engine.hosts]
        host = next((h for h in names if h.lower() == host.lower()), host)
        return {"host": host, "metrics": self.server.engine.metric_names(host, prefix, since)}

    def _inventory(self, query):
        """What the inventory tool stored: {"rows", "total", "capped", "counts"}, or with `changes` a window's
        {"changes", "total", "capped", "since", "reads"}, newest first, and both with the `host`, `kinds`, `words` and
        `reads` the read settled on. With no `host` asked, the first word of `q` that names a host is the host (`literal` says no word
        does): this one rule, so no client guesses. The rest of `q` narrows either answer, as `kind` does. A read that
        asks for no words and no kind is the overview (`overview`: every kind but `left_out`). `reads` is, for each host
        asked, its latest and first whole run and whether the answer can speak for it (_read_state): fresh, late, new or never."""
        q = parse_qs(query, keep_blank_values=True)

        def arg(name):
            return (q.get(name) or [""])[0].strip()

        engine = self.server.engine
        host, words = arg("host"), arg("q").split()
        try:
            literal = parse_bool(arg("literal") or "0")
        except ValueError as e:
            raise _Reply(400, "literal: %s" % e, code="bad_literal")
        if len(words) > WORDS_MAX:
            raise _Reply(400, "q: at most %d words" % WORDS_MAX, code="bad_words")
        if host:
            named = find_host(engine.hosts, host)
            if named is None:
                raise _Reply(400, "host: no host named %s (%s)" % (host, ", ".join(h.name for h in engine.hosts)),
                             code="bad_host")
            host = named.name
        else:
            host = None
            for word in () if literal else words:
                named = find_host(engine.hosts, word)
                if named is not None:
                    host = named.name
                    words.remove(word)
                    break
        asked = arg("kind").lower().replace(",", " ").split()
        bad = [word for word in asked if word not in _KIND_WORDS]
        if bad:
            raise _Reply(400, "kind: no kind named %s (%s)" % (bad[0], ", ".join(KINDS)), code="bad_kind")
        kinds = [_KIND_WORDS[word] for word in asked]
        limit = arg("limit") or None    # none asked: every row (a reader that wants fewer asks)
        if limit is not None and (not _LIMIT.fullmatch(limit) or not int(limit)):
            raise _Reply(400, "limit: expected a whole number of rows above 0, at most 9 digits", code="bad_limit")
        limit = int(limit) if limit else None
        settled = {"host": host, "kinds": list(kinds), "words": words}
        now = self.server.clock()
        since = None
        if arg("changes"):
            try:
                since = now - parse_duration(arg("changes"))
            except ValueError as e:
                raise _Reply(400, "changes: %s" % e, code="bad_duration")
        fleet = [host] if host else [h.name for h in engine.hosts]
        reads = [_read_state(name, at, base, now, since) for name, (at, base) in engine.installed_reads(fleet).items()]
        if since is not None:
            found = engine.installed_changes(host, since, kinds, words)[::-1]    # the store's order is oldest first
            capped = limit is not None and len(found) > limit
            return {"changes": found[:limit] if capped else found, "total": len(found), "capped": capped, "since": since,
                    "reads": reads, **settled}
        overview = not words and not kinds
        if overview:
            kinds = OVERVIEW_KINDS
        left_out = [k for k in KINDS if k not in OVERVIEW_KINDS] if overview else []
        return {**engine.installed_rows(host, kinds, words, limit), **{**settled, "kinds": list(kinds)},
                "overview": overview, "left_out": left_out, "reads": reads}

    def _when(self, text, name):
        """A timestamp, or an ISO date/time (local time unless it names a zone)."""
        try:
            return float(text)
        except ValueError:
            pass
        try:
            t = datetime.datetime.fromisoformat(text)
        except ValueError:
            raise _Reply(400, "%s: expected an ISO time like 2026-11-01T08:00, got %r" % (name, text))
        if t.tzinfo is None:
            t = t.replace(tzinfo=self.server.config.zone)
        return t.timestamp()

    def _run(self, who):
        req = self._read_json()
        if not isinstance(req, dict):
            raise _Reply(400, "expected a JSON object")
        tool, host, args = req.get("tool"), req.get("host"), req.get("args") or {}
        if not isinstance(tool, str) or not tool.strip():
            raise _Reply(400, "tool: required")
        if host is not None and not isinstance(host, str):
            raise _Reply(400, "host: expected text")
        if not isinstance(args, dict):
            raise _Reply(400, "args: expected an object of name: value")
        flags = {}
        for name in ("detail", "confirm", "by_hand"):
            try:
                flags[name] = parse_bool(req.get(name, False))
            except ValueError as e:
                raise _Reply(400, "%s: %s" % (name, e))
        case = self._case_of(req.get("case"))
        if self.server.engine.tool_needs_code(tool.strip()):
            self._run_code(who, req)
        finding = req.get("for")    # the finding whose button this is: only then may the run earn an offer
        if not (isinstance(finding, dict) and all(isinstance(finding.get(k), str) for k in ("tool", "host", "key"))):
            finding = None

        # The run goes on an engine worker (start_worker: a stop waits for it, so its row is finished) and its lines
        # come through a queue, so a slow client never holds up the tool's output, nor a stop. Errors come before the
        # first line: the status is known by then.
        items = queue.SimpleQueue()

        def work():
            try:
                out = lambda text: items.put(("out", text))
                page = who == "page"    # the page's login on a page device: only then does a `page_only` tool run
                if finding is None:
                    # `by_hand` as sent, and `case`, which names a Claude turn's run (hk sends HK_CASE): the door reads
                    # the two (`Engine.run_now`: a person_only tool runs for either; a restart that is no fix, only
                    # by hand with no case)
                    asked = (tool.strip(), (host or "").strip() or None, args, flags["detail"], out)
                    how = {"by_hand": flags["by_hand"], "confirm": flags["confirm"], "page": page}
                    r = (self.server.engine.run_now(*asked, **how) if case is None
                         else self.server.engine.run_in_turn(case, *asked, **how))
                    offer = None
                else:
                    r, offer = self.server.engine.run_from_finding(tool.strip(), (host or "").strip() or None, args,
                                                                   flags["detail"], out, finding,
                                                                   confirm=flags["confirm"], case=case, page=page)
                if offer is not None and who != "page":
                    offer = {k: v for k, v in offer.items() if k != "code"}
                items.put(("done", (r, offer)))
            except Exception as e:
                items.put(("error", e))

        self.server.engine.start_worker(work, (), "hk-web-run")
        kind, value = items.get()
        if kind == "error":
            if isinstance(value, PermissionError):
                raise _Reply(409, CONFIRM_REQUIRED)
            if isinstance(value, RuntimeError) and str(value) in (BUSY, FIXING):    # a fix runs for the finding
                raise _Reply(409, str(value))
            if isinstance(value, ToolOff):
                raise _Reply(409, str(value))
            if isinstance(value, LookupError):
                raise _Reply(404, str(value))
            if isinstance(value, ValueError):    # a refused argument, or a door's refusal (a hold's carries its code)
                raise _Reply(400, str(value), code=getattr(value, "code", None))
            raise value
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Cache-Control", "no-store")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self._started = True
        door = _LineDoor(self.server.config.secrets)
        while True:
            lines, last = [], False
            while True:
                if kind == "error":    # after the first line (the engine does not do that): the stream is cut
                    raise value
                if kind == "out":
                    lines += [{"out": text} for text in door.feed(value)]
                else:
                    lines += [{"out": text} for text in door.end()]
                    lines.append({"done": scrub.redact_tree(_done(*value), self.server.config.secrets())})
                    last = True
                    break
                try:
                    kind, value = items.get_nowait()
                except queue.Empty:
                    break
            data = "".join(json.dumps(x) + "\n" for x in lines).encode()
            if data:    # a held block sends nothing yet, and an empty chunk would end the stream
                self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
            if last:
                self.wfile.write(b"0\r\n\r\n")
                return
            kind, value = items.get()


class _Threaded(socketserver.ThreadingMixIn):
    """A thread for each connection, at most CONNECTIONS_MAX at once: one more is answered at once, by the accepting
    thread, which never waits for a slot."""
    daemon_threads = True
    request_queue_size = LISTEN_BACKLOG

    def __init__(self, *args):
        self._slots = threading.BoundedSemaphore(CONNECTIONS_MAX)
        super().__init__(*args)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            try:    # a new connection's send buffer is empty, so this never blocks
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n"
                                b"Content-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(FULL), FULL))
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:    # no thread started, so none gives the slot back
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class _UnixServer(_Threaded, socketserver.UnixStreamServer):
    full = True

    def __init__(self, path, engine, config, clock):
        self.engine, self.config, self.clock = engine, config, clock
        self.run_code = secrets.token_urlsafe(18)    # page runs that change something carry it (module text)
        self.doors = {path: scrub.Door() for path in POLLED}
        self._inode = None
        super().__init__(str(path), _Handler)

    def server_bind(self):
        path = Path(self.server_address)
        try:
            path.parent.mkdir(mode=0o700, parents=True)
        except FileExistsError:
            pass
        st = os.stat(path.parent)
        if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
            raise ValueError("%s: the socket's folder %s must be root's and 0700 (it is %04o, owner uid %d): "
                             "fix it, or set paths.socket to a folder of its own"
                             % (path, path.parent, stat.S_IMODE(st.st_mode), st.st_uid))
        try:    # only a socket is ever removed below: a file of the operator's at this path is never ours to delete
            kind = os.lstat(path).st_mode
            if not stat.S_ISSOCK(kind):
                raise ValueError("paths.socket names an existing file that is not a socket: %s (it is %s): move it, or "
                                 "set paths.socket to another path" % (path, stat.filemode(kind)))
        except FileNotFoundError:
            pass
        if socket_in_use(path):
            raise OSError("another housekeepd is listening on %s" % path)
        try:
            path.unlink()    # a dead socket of an earlier run
        except FileNotFoundError:
            pass
        super().server_bind()
        os.chmod(path, 0o600)
        self._inode = os.stat(path).st_ino

    def server_close(self):
        super().server_close()
        try:
            if os.stat(self.server_address).st_ino == self._inode:    # not a newer daemon's socket
                os.unlink(self.server_address)
        except OSError:
            pass


class _TCPServer(_Threaded, socketserver.TCPServer):
    allow_reuse_address = True
    full = False

    def __init__(self, address, engine, config, clock):
        self.engine, self.config, self.clock = engine, config, clock
        self.doors = {}
        host = address[0].strip("[]")
        self.address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        super().__init__((host, address[1]), _Handler)


def socket_in_use(path):
    """True when something answers on the unix socket `path`."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(2)
        try:
            s.connect(str(path))
        except (FileNotFoundError, ConnectionRefusedError):
            return False    # nothing there, or a dead socket file
        except OSError:
            return True    # alive but busy (a full accept queue is EAGAIN or a timeout), or not ours to judge
        return True


def make_servers(engine, config, *, clock=time.time):
    """The unix-socket server on config.socket and, when there is one, the loopback listener (make_events_server). Not
    started: the caller runs serve_forever on each."""
    servers = [_UnixServer(config.socket, engine, config, clock)]
    events = make_events_server(engine, config, clock=clock)
    return [*servers, events] if events else servers


def make_events_server(engine, config, *, clock=time.time):
    """The loopback listener on config.events_listen (health and events only), or None with none asked for, or when its
    address can't be had now (another program holds the port): `engine.events_error` then says so on the housekeepd
    card. The page, the pushes and every check work without it, so it never keeps the daemon from starting."""
    if not config.events_listen:
        return None
    try:
        server = _TCPServer(tuple(config.events_listen), engine, config, clock)
    except OSError as e:
        engine.events_error = "%s:%d: %s" % (*config.events_listen, e.strerror or e)
        return None
    engine.events_error = ""
    return server

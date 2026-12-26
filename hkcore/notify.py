"""The notifier: ntfy pushes with a rate limit, a daily cap and retries, and the daily digest.

`queue` only writes a row (the engine calls it under its lock). `pump` and `maybe_digest` do the HTTP, on
the daemon's own threads, and never touch the engine. Everything that must survive a restart (the queue, the
retry times, the day of the last digest) lives in the Store."""
import base64
import datetime
import http.client
import json
import threading
import time
import urllib.error
import urllib.request

from hkcore import scrub
from hkcore.scrub import clean_text
from hkcore.blocks import bidi_escaped, one_line, strip_spans

# Every number here has its reason beside it (RULES.md rule 11). Measured: the store of a real fleet,
# 2026-11-02 to 2026-11-07.
# The push window is notification flood control, at the user's choice (2026-11-07, "Keep 4 per 10 min"): past 4 pushes
# in 10 minutes the rest wait and go as one summary. A prompt push is outside it (WINDOW_FREE): a person is blocked on
# it, and a summary can't carry its Allow button. In the measured week only prompts were ever held by it.
WINDOW_S = 600
WINDOW_MAX = 4
WINDOW_FREE = ("digest", "prompt")    # kinds that neither count toward the window nor wait for it
PUMP_S = 1    # how often the pump looks for a due push. At 15 s every push waited 9.4 s at the median (p95 14.7 s)
# for the pump alone; a pump with nothing due is one indexed SELECT, so a queued push now leaves within a second
DAILY_CAP = 100    # ntfy.sh allows 250 messages a day per IP, shared with the site's other pingers: 100 keeps well
# inside it. The busiest measured day sent under half of the cap (nearly all security, which the cap never holds)
RETRY_DELAYS = (60, 120, 240, 480, 960)    # then every 16 minutes until the push goes out or is withdrawn: the last
# delay is how late a push can be once ntfy is back. A short failure is over at the first retry (2 of 293 pushes,
# 2026-11-02 to 11-14); a long one lasted three hours (2026-12-13), and what it holds up is still news after it
BODY_MAX = 4000    # bytes: ntfy's message limit is 4096 bytes (its server's "message limit"), less room for its framing
TITLE_MAX = 250    # characters: display only; the longest real title is 186
# ntfy priority per push kind. Every kind the CaseBook pushes is here: a case pushes with its own kind.
PRIORITY = {"fail": 4, "resolved": 3, "digest": 3, "security": 4, "capture": 4, "note": 4, "hog": 4, "fixresult": 3,
            "proposal": 4, "prompt": 4, "agent": 3, "held": 4,
            "back": 2}    # low: nothing to do on it, it only ends an outage that was told (tell_failing)
LINE_MAX = 160     # characters per title line in a summary push
LABEL_MAX = 40     # characters per action button label
ACTIONS_MAX = 3    # ntfy refuses a push with more than three actions
REFUSED = (401, 403)    # never retried; a 429 (ntfy's burst limit, which refills in seconds) is retried
BAD_URL = "ntfy_url is not a URL a push can go to"    # the whole reason: what urllib says quotes the URL, and so the topic
RATE_LIMITED = "rate limited"    # a waiting push's `error` while it is held back by the window
LOOK_WAIT_S = 900    # the digest waits at most this long past digest_at for the daily look (here, not in cases.py):
# the look starts 30 min before the digest, and a day's last look closed at most 17 min after that (52 days to 2026-12-25)
LOOK_LINES_MAX = 8    # lines of the looks' own in the digest, then "… N more on the page"; never what needs the user
TOLD_FAILING = "pushes_failing_told"    # meta key: the [since, reason] that health last gave for pushes that fail


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)    # a redirect is no sent push: the 3xx is an HTTPError, and neither
# the title nor a button's one-time code goes to another address


class PushError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def _row(push_id, kind, title, body, priority, click=None, actions=None, security=False):
    """The fields _attempt and pump read, for a push row this module just inserted."""
    return {"id": push_id, "kind": kind, "title": title, "body": body, "priority": priority, "attempts": 0,
            "error": None, "click": click, "actions": actions, "security": int(bool(security))}


def scrub_push(text, known=()):
    """Secret patterns out of push text (hkcore/scrub.py). `_attempt` runs it on every push's title and body;
    summary and digest lines run it on their one-line form before they are cut, so a colour span or a control
    character cannot split a secret past the patterns and a cut never leaves a token too short for them to see.
    `known` are the config's own secrets (Config.secrets()), taken out whatever their form."""
    return scrub.redact(text, known)


def shown_body(text, known=()):
    """What a push's body reads as on the phone: redacted, then blocks.BIDI's characters written out as escapes
    (bidi_escaped, as every client draws outside text), in that order, since the patterns read the text as it came.
    `_attempt` sends this, and a prompt's Allow is offered only when it equals the raw body, so the check and the send
    can't drift: a body that holds such a character costs its buttons."""
    return bidi_escaped(scrub_push(strip_spans(clean_text(text)), known))


def _oneline(text):
    """One line of plain text: control characters become spaces and colour spans their text (pushes, the digest)."""
    return one_line(strip_spans(clean_text(text)))


def _header(text):
    """A header-safe value: one line, and RFC 2047 encoded when it is not plain ASCII (ntfy decodes it), or when it holds
    `=?`, the start of such an encoded word, so the phone shows the text as it was written."""
    text = _oneline(text)
    if text.isascii() and "=?" not in text:
        return text
    return "=?UTF-8?B?%s?=" % base64.b64encode(text.encode()).decode()


def cut_bytes(text, limit):
    """`text` cut to at most `limit` UTF-8 bytes (never mid-character; a lone surrogate becomes U+FFFD)."""
    return clean_text(text).encode()[:limit].decode(errors="ignore")


def cut_marked(text, limit):
    """`text` cut to at most `limit` UTF-8 bytes, at a word when one ends in the second half, the cut marked with a
    closing `…` (3 bytes) inside the limit."""
    text = clean_text(text)
    if len(text.encode()) <= limit:
        return text
    if limit < 3:
        return ""
    cut = cut_bytes(text, limit - 3)
    word = max(cut.rfind(" "), cut.rfind("\n"))
    return (cut[:word] if word >= max(1, len(cut) // 2) else cut).rstrip() + "…"


def cut_words(text, limit):
    """`text` as one line of at most `limit` characters, cut at a word and marked with an ellipsis."""
    text = one_line(text)
    if len(text) <= limit:
        return text
    cut = text[:limit - 1]
    space = cut.rfind(" ")
    return (cut[:space] if space >= limit // 2 else cut).rstrip(" ,;:.") + "…"


def _label(text):
    """A button label for ntfy's simple Actions format: `,`, `;` and `=` (its separators) and quotes become
    spaces, then one line of at most LABEL_MAX characters."""
    text = "".join(" " if c in ",;=\"'" else c for c in clean_text(text))
    return _oneline(text)[:LABEL_MAX].strip() or "Open"


def actions_header(actions):
    """ntfy's simple Actions format, one action per `;`: a POST is an http action that sends `{}` as JSON, a VIEW
    opens the URL. Both clear the notification. Actions without a URL are skipped, and at most ACTIONS_MAX go."""
    parts = []
    for a in actions or ():
        if not isinstance(a, dict) or not a.get("url"):
            continue
        label, url = _label(a.get("label") or ""), _oneline(a["url"])
        if str(a.get("method") or "").strip().upper() == "VIEW":
            parts.append("view, %s, %s, clear=true" % (label, url))
        else:
            parts.append("http, %s, %s, method=POST, headers.Content-Type=application/json, body={}, clear=true"
                         % (label, url))
    return "; ".join(parts[:ACTIONS_MAX])


def send_ntfy(url, title, body, priority, click, timeout=10, actions=None):
    """One push. `click` is the link the notification opens; `actions` a list of {"label", "url", "method"}. PushError
    when ntfy didn't take it, whatever the reason; its words never quote the URL, whose path is the topic."""
    headers = {"Title": _header(cut_words(_oneline(title), TITLE_MAX)), "Priority": str(int(priority)),
               "Content-Type": "text/plain; charset=utf-8"}
    if click:
        headers["Click"] = _header(click)
    buttons = actions_header(actions)
    if buttons:
        headers["Actions"] = _header(buttons)
    # the last bound of every push, marked: only a digest whose never-dropped lines pass BODY_MAX alone gets here
    data = cut_marked(body, BODY_MAX).encode()
    try:    # the request too: a URL with no scheme raises here
        with _OPENER.open(urllib.request.Request(url, data=data, headers=headers, method="POST"), timeout=timeout) as r:
            r.read()
    except urllib.error.HTTPError as e:
        raise PushError("ntfy answered %d" % e.code, e.code)
    except http.client.InvalidURL:
        raise PushError(BAD_URL) from None
    except (urllib.error.URLError, http.client.HTTPException, OSError) as e:
        raise PushError("ntfy unreachable: %s" % e)
    except ValueError:    # last: a certificate's error is an OSError and a ValueError
        raise PushError(BAD_URL) from None


def summary_text(pushes, known=()):
    """The body of a summary push: one line per push title (cut at LINE_MAX characters), security ones first.
    Over BODY_MAX bytes, plain lines go first and become "… N more on the page"; when even the security lines do
    not fit, the last line is "… N more security alerts on the page"."""
    titles = [(p.get("security"), cut_words(scrub_push(_oneline(p["title"]), known), LINE_MAX)) for p in pushes]    # scrub, then cut
    sec, plain = [t for s, t in titles if s], [t for s, t in titles if not s]

    def build(ns, np):
        lines = sec[:ns] + plain[:np]
        if np < len(plain):
            lines.append("… %d more on the page" % (len(plain) - np))
        if ns < len(sec):
            lines.append("… %d more security alerts on the page" % (len(sec) - ns))
        return "\n".join(lines)

    # no more lines than BODY_MAX can fit (each costs a byte or more and its line end), so no more are tried
    ns, np = min(len(sec), BODY_MAX), min(len(plain), BODY_MAX)
    while (ns > 0 or np > 0) and len(build(ns, np).encode()) > BODY_MAX:
        if np > 0:
            np -= 1
        else:
            ns -= 1
    return build(ns, np)


CLEARED_MAX = 20    # lines of "Cleared since the last digest", then one "… N more"


def _lasted(seconds):
    minutes = max(0, int(round(seconds / 60.0)))
    if minutes < 60:
        return "%d min" % minutes
    if minutes < 48 * 60:
        return "%d h %d min" % divmod(minutes, 60) if minutes % 60 else "%d h" % (minutes // 60)
    return "%d d %d h" % (minutes // 1440, minutes % 1440 // 60)


def _plural(n, one, many=None):
    return "%d %s" % (n, one if n == 1 else (many or one + "s"))


def quiet_line(quiet, page_url, name):
    """`<name> kept 4 captures and 1 hog alert quiet: <page>#cases` (`name` is triage_name, as written), or None when
    the triage model kept nothing quiet."""
    parts = [_plural(n, word) for n, word in ((quiet.get("capture", 0), "capture"),
                                              (quiet.get("hog", 0), "hog alert")) if n]
    if not parts:
        return None
    return "%s kept %s quiet%s" % (name, " and ".join(parts), ": %s#cases" % page_url if page_url else "")


def digest_text(status, pushes_24h, events_24h, page_url, cleared=(), zone=None, known=(), extras=None):
    """(title, body) of the daily digest from engine.status(): first what Claude waits on that no push told
    (`extras`' `prompt_lines`, AgentRunner.digest_parts); before even that, what the daily looks raised that needs
    the user, the `No daily look in time at ...` line and the one line for what they closed (`look_first`, none of
    them in the Daily look section); then open warn/fail lines, then notes; then, from
    `extras` (CaseBook.digest_parts and SafeList.digest_parts), the Daily look (at most LOOK_LINES_MAX lines), the
    Inbox answers, the Suggestions filed and how many more wait, what is New on hosts, what was Fixed automatically,
    every Auto-fix paused, the notes needing Claude Code, what triage kept quiet, and the scout's and Monday's tasks
    lines; then the warn and fail findings `cleared` since the last digest (closed store rows: host,
    text, first seen, how long it lasted), the 24 h numbers and the page link. Over BODY_MAX bytes, cleared lines go
    first (they are over), then the open notes, which a person can only know, then the look lines, the fixed ones, the
    host lines, the suggestions, the inbox lines, and last the open warn and fail lines; what
    Claude waits on never goes (it had no push), nor a `look_first` line (nothing a look says pushes), nor a paused
    line (a pause is never forgotten), the scout's line, the
    tasks line and the `Off:` line of each tool that's off. A finding in `extras["autofixed_findings"]` (the ids of the
    fixed lines, in order)
    is not also listed as cleared while its fixed line is shown; one whose line was cut stays in the cleared lines."""
    rank = {"fail": 0, "warn": 1, "note": 2}
    zone = zone or datetime.timezone.utc
    extras = extras or {}
    rows = sorted((f for f in status["findings"] if f["level"] in rank), key=lambda f: rank[f["level"]])
    lines = [scrub_push(_oneline("%s %s: %s" % (f["level"], f["host"], f["text"])), known) for f in rows]
    # No line is cut here by a count of its own (a tool's, the model's, the scout's): the body's BODY_MAX bound below
    # drops whole lines and says "… N more on the page". Two kinds come in cut already: an inbox line
    # (cases.INBOX_LINE_MAX), and a question's, which says what its push would (agent.prompt_push).
    waits = [scrub_push(_oneline(x), known) for x in extras.get("prompt_lines") or ()]
    waits = ["Claude waits for your answer:"] + waits if waits else []
    first = [scrub_push(_oneline(x), known) for x in extras.get("look_first") or ()]    # no head: each says what it is
    looks = [scrub_push(_oneline(x), known) for x in extras.get("look_lines") or ()]
    inbox = [scrub_push(_oneline(x), known) for x in extras.get("inbox_lines") or ()]
    fixed = [scrub_push(_oneline(x), known) for x in extras.get("autofix_lines") or ()]
    paused = [scrub_push(_oneline(x), known) for x in extras.get("paused_lines") or ()]
    ideas = [scrub_push(_oneline(x), known) for x in extras.get("suggestion_lines") or ()]
    fresh = [scrub_push(_oneline(x), known) for x in extras.get("host_lines") or ()]
    ideas_more = extras.get("suggestions_more") or 0
    tail = ["Auto-fix paused:"] + paused if paused else []
    for off in status.get("tools_off") or ():
        since = datetime.datetime.fromtimestamp(off["since"], zone).strftime("%Y-%m-%d")
        tail.append(scrub_push(_oneline("Off: %s: %s (since %s)" % (off["name"], off["why"], since)), known))
    if extras.get("agent_tools_line"):
        tail.append(scrub_push(_oneline(extras["agent_tools_line"]), known))
    if extras.get("needs_claude"):
        tail.append("Needs Claude Code: %s" % _plural(extras["needs_claude"], "note"))
    quiet = quiet_line(extras.get("quiet") or {}, page_url, status.get("triage_name") or "the model")
    if quiet:
        tail.append(quiet)
    tail += [scrub_push(_oneline(extras[k]), known) for k in ("scout_line", "tasks_line") if extras.get(k)]
    # `autofixed_findings`: the ids of `autofix_lines`, in order. A finding with a fixed line leaves "Cleared" only
    # while that line is shown.
    ids = list(extras.get("autofixed_findings") or ())
    gone = [(c.get("id"), scrub_push(_oneline("%s %s: %s" % (c["level"], c["host"], c["text"])), known)
             + " (first seen %s, lasted %s)" % (datetime.datetime.fromtimestamp(c["first_seen"], zone).strftime("%a %H:%M"),
                                                _lasted(c["closed"] - c["first_seen"]))) for c in cleared]
    footer = ["Pushed in the last 24 h: %d (%d resolved), held %d, failed %d" % (
        pushes_24h.get("sent", 0), pushes_24h.get("resolved", 0), pushes_24h.get("held", 0),
        pushes_24h.get("failed", 0)), "Events in the last 24 h: %d" % events_24h]
    if page_url:
        footer.append(page_url)

    def section(head, items, n):
        if not items:
            return []
        return [head] + items[:n] + (["… %d more on the page" % (len(items) - n)] if n < len(items) else [])

    def suggestions(n):
        if not ideas_more:
            return section("Suggestions:", ideas, n)
        return (section("Suggestions:", ideas, n) or ["Suggestions:"]) + ["%d %swaiting" % (ideas_more, "more " if ideas else "")]

    def new_on_hosts(n):    # a cut says no number: `fresh` may end in a `… n more` of its own
        if not fresh:
            return []
        return ["New on hosts:"] + fresh[:n] + (["… more in hk inventory --changes 1d"] if n < len(fresh) else [])

    shown_beside = {}    # the cleared lines beside `fk` fixed lines, read through `gone` once each, not once a try

    def build(n, lk, ik, fk, k, hk, sk):
        left = len(lines) - n    # the notes are the last of `lines`: where only they were cut, the line says notes
        more = ["... and %s on the page" % (_plural(left, "more note") if n >= urgent else "%d more" % left)] if left else []
        if fk not in shown_beside:
            hidden = set(ids[:fk])
            shown_beside[fk] = [text for cid, text in gone if cid is None or cid not in hidden]
        shown = shown_beside[fk]
        part = (["Cleared since the last digest:"] + shown[:k] + (["… %d more" % (len(shown) - k)]
                                                                  if k < len(shown) else []) if shown else [])
        return "\n".join(first + waits + lines[:n] + more + section("Daily look:", looks, lk) + section("Inbox:", inbox, ik)
                         + suggestions(sk) + new_on_hosts(hk)
                         + section("Fixed automatically:", fixed, fk) + tail + part + footer)

    # no section tries more lines than BODY_MAX can fit (each costs a byte or more and its line end)
    counts = [min(n, BODY_MAX) for n in (len(lines), min(len(looks), LOOK_LINES_MAX), len(inbox), len(fixed),
                                         min(len(gone), CLEARED_MAX), len(fresh), len(ideas))]
    urgent = sum(f["level"] != "note" for f in rows)    # of `lines`, the first ones
    # what goes first: cleared, open notes, look, fixed, host lines, suggestions, inbox, open warn and fail lines
    for i, keep in ((4, 0), (0, urgent), (1, 0), (3, 0), (5, 0), (6, 0), (2, 0), (0, 0)):
        while counts[i] > keep and len(build(*counts).encode()) > BODY_MAX:
            counts[i] -= 1
    return "housekeepd: " + status["verdict"]["text"], build(*counts)


def _retry_delay(tries):
    """How long a push waits after its `tries`th failed try."""
    return RETRY_DELAYS[min(tries, len(RETRY_DELAYS)) - 1]


def failing(store):
    """(since, reason) while pushes don't go out, or None: some push's last try failed and none has gone out after it (one
    that went out in the same pump pass is not after it).
    `since` is when the oldest such push was made, or the last push that went out if that is later; `reason` is the
    newest one's error, which holds no secret. Read from the rows, so it outlives a restart; a push withdrawn since, or
    one that only waits for its turn in the window, says nothing. But once it was told (`tell_failing`) only a push that
    goes out ends it: a withdrawal is no proof that ntfy is back."""
    sent = store.last_sent() or 0
    stuck = [p for p in store.unsent_pushes() if p["error"] != RATE_LIMITED
             and p["next_try"] - (_retry_delay(p["attempts"]) if p["status"] == "queued" else 0) >= sent]
    told = json.loads(store.meta_get(TOLD_FAILING) or "null")
    if told and told[0] >= sent:
        return told[0], stuck[-1]["error"] if stuck else told[1]
    if told:    # one has gone out since: over for good, also once that push's row is thinned
        store.meta_set(TOLD_FAILING, "")
    return (max(sent, min(p["created"] for p in stuck)), stuck[-1]["error"]) if stuck else None


def tell_failing(store, stuck, now):
    """Someone is told what `failing` gave (Engine.health, which the watchdog reads): kept in the store, so a restart
    doesn't take it back either. Only a push that goes out ends it, so when none waits any more (their findings cleared,
    or ntfy refused them) a quiet one is queued to be that one. Once an outage: a refused one is not queued again."""
    words = json.dumps(stuck)
    if store.meta_get(TOLD_FAILING) != words:
        store.meta_set(TOLD_FAILING, words)
    store.queue_push_once("back", "housekeepd: pushes go out again",
                          "An alert from that time may not have gone out. The page shows what is open.",
                          PRIORITY["back"], now, stuck[0])


class Notifier:
    def __init__(self, store, config, *, clock=time.time, send=send_ntfy):
        self.store, self.config, self.clock, self.send = store, config, clock, send
        self.zone = config.zone
        self._lock = threading.Lock()    # one sender at a time (pump and maybe_digest); not the engine's
        if not config.ntfy_url:    # nothing is pushed now, so an outage that was told is over with it, also once a URL is back
            store.meta_set(TOLD_FAILING, "")

    def queue(self, kind, title, body, priority, *, click=None, actions=None, security=False, case_id=None):
        """Queues a push; returns its id. `click` is the link it opens (`page_url` when None); `actions` a list
        of {"label", "url", "method": "POST" | "VIEW"}, stored as JSON; `security` puts it first in a summary."""
        return self.store.queue_push(kind, title, body, priority, self.clock(), click=click,
                                     actions=json.dumps(actions) if actions else None, security=security,
                                     case_id=case_id)

    def withdraw(self, push_id):
        """What became of a push whose finding has cleared. One still queued (waiting for its turn or a retry) is
        cancelled, so the phone never gets a fail that is already over: "cancelled". Otherwise its status (sent,
        merged, held, disabled, or `refused` or `failed`: ntfy wouldn't take it), or None when there is no such push.
        Only writes a row, like queue."""
        if self.store.cancel_push(push_id):
            return "cancelled"
        return self.store.push_status(push_id)

    # -- sending -------------------------------------------------------------------------------------

    def _midnight(self, now):
        day = datetime.datetime.fromtimestamp(now, self.zone).date()
        return datetime.datetime.combine(day, datetime.time(0), tzinfo=self.zone).timestamp()

    def _attempt(self, p, now):
        """One send of push row `p`. Returns True when it went out; False when it was not sent (refused,
        failed, waiting for a retry) with the row updated; None when ntfy could not be reached at all."""
        try:
            actions = json.loads(p.get("actions") or "null")
        except ValueError:
            actions = None    # a broken actions column never stops the push itself
        try:
            known = self.config.secrets()
            # the title and each button label: one line (a separator a space), redacted, then blocks.BIDI's other
            # characters written out as escapes; the body keeps its lines (shown_body)
            title, body = bidi_escaped(scrub_push(_oneline(p["title"]), known)), shown_body(p["body"], known)
            if isinstance(actions, list):    # a button label is as free text as the body
                actions = [dict(a, label=bidi_escaped(scrub_push(_oneline(a.get("label") or ""), known)))
                           if isinstance(a, dict) else a for a in actions]
            self.send(self.config.ntfy_url, title, body, p["priority"], p.get("click") or self.config.page_url,
                      actions=actions if isinstance(actions, list) else None)
        except PushError as e:
            # a push that is over keeps in `next_try` when it was last tried (`failing` reads it)
            tries = p["attempts"] + 1
            if e.status in REFUSED:
                self.store.update_push(p["id"], status="refused", error=str(e), next_try=now)
            elif tries > len(RETRY_DELAYS) and 400 <= (e.status or 0) < 500 and e.status != 429:
                # ntfy answers, and won't take this one: only then is a push given up
                self.store.update_push(p["id"], status="failed", error=str(e), next_try=now)
            else:
                self.store.update_push(p["id"], attempts=tries, error=str(e), next_try=now + _retry_delay(tries))
            return None if e.status is None else False
        self.store.update_push(p["id"], status="sent", sent=now, error=None)
        return True

    def _hold(self, p, now):
        """The day's cap holds push `p` back. The first one of a local day queues one line that says alerts now wait on
        the page, as `security`, which the cap never holds: a unit that keeps failing and coming back can use the day's
        pushes up by itself, and another host's fail would then wait unseen."""
        self.store.update_push(p["id"], status="held")
        last = self.store.last_created("held")
        if last is None or last < self._midnight(now):
            self.store.queue_push("held", "housekeepd: %d pushes today, so alerts now wait on the page" % DAILY_CAP,
                                  "Until midnight only security alerts, Claude's questions and the digest still push.\n"
                                  "The first one that waits: %s" % p["title"], PRIORITY["held"], now, security=True)

    def _stale(self, p, now):
        """A waiting push that would now tell the phone something untrue."""
        if p["kind"] == "resolved":
            # The same thing failed again and that push got out first (each push retries on a clock of its own): this
            # one would read as that fail's end. Judged here, not when the fail is queued: a fail that clears before it
            # gets out is cancelled itself, and then this is still the phone's news
            return self.store.overtaken(p["id"], p["case_id"])
        return p["kind"] == "held" and p["created"] < self._midnight(now)    # its "until midnight" is over

    def pump(self, now):
        with self._lock:
            due = self.store.due_pushes(now)
            if not due:
                return
            if not self.config.ntfy_url:
                for p in due:
                    self.store.update_push(p["id"], status="disabled")
                return
            sent_today = self.store.sent_since(self._midnight(now))
            in_window = self.store.sent_since(now - WINDOW_S, exclude_kinds=WINDOW_FREE)

            # A summary is never folded into a later one: a retried summary waits for a slot of its own.
            waiting = [p for p in due if p["kind"] not in WINDOW_FREE + ("summary",) and p["error"] == RATE_LIMITED]
            if len(waiting) >= 2 and in_window < WINDOW_MAX and sent_today < DAILY_CAP:
                title = "housekeepd: %d more alerts" % len(waiting)
                body = summary_text(waiting, self.config.secrets())
                top = max(p["priority"] for p in waiting)    # a merged fail still pops over
                # No actions and no click of its own: it opens the page.
                security = any(p.get("security") for p in waiting)
                summary = self.store.queue_push("summary", title, body, top, now, security=security)
                for p in waiting:
                    self.store.update_push(p["id"], status="merged")
                merged = {p["id"] for p in waiting}
                due = [_row(summary, "summary", title, body, top, security=security)] \
                    + [p for p in due if p["id"] not in merged]
            for p in due:
                if self.store.push_status(p["id"]) != "queued":    # withdrawn while the ones before it were being sent
                    continue
                if self._stale(p, now):
                    self.store.cancel_push(p["id"])
                    continue
                # A security push is never held by the daily cap (a maintainer's call), nor is the digest, which says how
                # many were; both still count toward it.
                if sent_today >= DAILY_CAP and not p.get("security") and p["kind"] != "digest":
                    self._hold(p, now)
                    continue
                if p["kind"] not in WINDOW_FREE and in_window >= WINDOW_MAX:
                    if p["error"] != RATE_LIMITED:
                        self.store.update_push(p["id"], error=RATE_LIMITED)
                    continue
                result = self._attempt(p, now)
                if result:
                    sent_today += 1
                    if p["kind"] not in WINDOW_FREE:
                        in_window += 1
                elif result is None:
                    break    # ntfy is unreachable: the rest wait for their own turn instead of each timing out

    # -- the digest ----------------------------------------------------------------------------------

    def maybe_digest(self, now, status, extras=None):
        """Sends today's digest when it is past `digest_at` local time and none went out today. True when
        one was made (sent, or recorded as disabled). `extras` is CaseBook.digest_parts() merged with
        SafeList.digest_parts(); digest_text leaves a finding in its `autofixed_findings` out of the cleared lines
        only while that finding's fixed line is shown in the digest. While `extras`' `look_pending` says the daily
        look is still running, the digest waits, at most LOOK_WAIT_S past `digest_at`, then goes without the rest."""
        with self._lock:
            local = datetime.datetime.fromtimestamp(now, self.zone)
            today = local.date().isoformat()
            at = datetime.datetime.combine(local.date(), self.config.digest_at.replace(tzinfo=None), tzinfo=self.zone)
            if self.store.meta_get("digest_day") == today or now < at.timestamp():
                return False
            if extras and extras.get("look_pending") and now < at.timestamp() + LOOK_WAIT_S:
                return False
            counts = self.store.push_counts(now - 86400)
            kinds = self.store.push_kinds(now - 86400)
            previous = self.store.last_created("digest")
            cleared = self.store.closed_findings(now - 86400 if previous is None else previous)
            title, body = digest_text(    # yesterday's digest is not one of the "pushed" numbers
                status, {"sent": sum(v for k, v in kinds.items() if k != "digest"),
                         "resolved": kinds.get("resolved", 0), "held": counts.get("held", 0),
                         "failed": counts.get("failed", 0)},
                len(self.store.events(now - 86400)), self.config.page_url, cleared=cleared, zone=self.zone,
                known=self.config.secrets(), extras=extras)
            # The day is marked before the row is queued, so a restart does not make a second digest. Delivery
            # is at-least-once, like every push: a crash after ntfy accepted it but before the row says
            # `sent` resends it from the queue.
            self.store.meta_set("digest_day", today)
            pid = self.store.queue_push("digest", title, body, PRIORITY["digest"], now)
            if not self.config.ntfy_url:
                self.store.update_push(pid, status="disabled")
            else:
                self._attempt(_row(pid, "digest", title, body, PRIORITY["digest"]), now)
            return True

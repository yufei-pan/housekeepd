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
from hkcore.blocks import one_line, strip_spans

WINDOW_S = 600
WINDOW_MAX = 4
DAILY_CAP = 100
RETRY_DELAYS = (60, 120, 240, 480, 960)
BODY_MAX = 4000    # bytes
TITLE_MAX = 250
# ntfy priority per push kind. Every kind the CaseBook pushes is here (P9): a case pushes with its own kind.
PRIORITY = {"fail": 4, "event": 4, "resolved": 3, "digest": 3, "rule": 4, "security": 4, "capture": 4, "note": 4,
            "hog": 4, "fixresult": 3}
LINE_MAX = 160     # characters per title line in a summary push
LABEL_MAX = 40     # characters per action button label
ACTIONS_MAX = 3    # ntfy refuses a push with more than three actions
REFUSED = (401, 403)    # never retried; a 429 (ntfy's burst limit, which refills in seconds) is retried (R61)
RATE_LIMITED = "rate limited"    # a waiting push's `error` while it is held back by the window


class PushError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def _row(push_id, kind, title, body, priority, click=None, actions=None):
    """The fields _attempt reads, for a push row this module just inserted."""
    return {"id": push_id, "kind": kind, "title": title, "body": body, "priority": priority, "attempts": 0,
            "error": None, "click": click, "actions": actions}


def scrub_push(text, known=()):
    """Secret patterns out of push text (P29, hkcore/scrub.py). `_attempt` runs it on every push's title and body;
    summary and digest lines run it on their one-line form before they are cut, so a colour span or a control
    character cannot split a secret past the patterns and a cut never leaves a token too short for them to see.
    `known` are the config's own secrets (Config.secrets()), taken out whatever their form."""
    return scrub.redact(text, known)


def _clean(text):
    """`text` as str with lone surrogates (which cannot be encoded) turned into U+FFFD."""
    return "".join("\ufffd" if "\ud800" <= c <= "\udfff" else c for c in str(text))


def _oneline(text):
    """One line of plain text: control characters become spaces and colour spans their text (pushes, the digest)."""
    return one_line(strip_spans(_clean(text)))


def _header(text):
    """A header-safe value: one line, and RFC 2047 encoded when it is not plain ASCII (ntfy decodes it)."""
    text = _oneline(text)
    if text.isascii():
        return text
    return "=?UTF-8?B?%s?=" % base64.b64encode(text.encode()).decode()


def _cut_bytes(text, limit):
    return _clean(text).encode()[:limit].decode(errors="ignore")


def _label(text):
    """A button label for ntfy's simple Actions format: `,`, `;` and `=` (its separators) and quotes become
    spaces, then one line of at most LABEL_MAX characters."""
    text = "".join(" " if c in ",;=\"'" else c for c in _clean(text))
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
    """One push. `click` is the link the notification opens; `actions` a list of {"label", "url", "method"}."""
    headers = {"Title": _header(_oneline(title)[:TITLE_MAX]), "Priority": str(int(priority)),
               "Content-Type": "text/plain; charset=utf-8"}
    if click:
        headers["Click"] = _header(click)
    buttons = actions_header(actions)
    if buttons:
        headers["Actions"] = _header(buttons)
    request = urllib.request.Request(url, data=_cut_bytes(body, BODY_MAX).encode(), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as r:
            r.read()
    except urllib.error.HTTPError as e:
        raise PushError("ntfy answered %d" % e.code, e.code)
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as e:
        raise PushError("ntfy unreachable: %s" % e, None)


def summary_text(pushes, known=()):
    """The body of a summary push: one line per push title (cut at LINE_MAX characters), security ones first.
    Over BODY_MAX bytes, plain lines go first and become "… N more on the page"; when even the security lines do
    not fit, the last line is "… N more security alerts on the page"."""
    sec = [scrub_push(_oneline(p["title"]), known)[:LINE_MAX] for p in pushes if p.get("security")]    # scrub, then cut
    plain = [scrub_push(_oneline(p["title"]), known)[:LINE_MAX] for p in pushes if not p.get("security")]

    def build(ns, np):
        lines = sec[:ns] + plain[:np]
        if np < len(plain):
            lines.append("… %d more on the page" % (len(plain) - np))
        if ns < len(sec):
            lines.append("… %d more security alerts on the page" % (len(sec) - ns))
        return "\n".join(lines)

    ns, np = len(sec), len(plain)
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


def digest_text(status, pushes_24h, events_24h, page_url, cleared=(), zone=None, known=()):
    """(title, body) of the daily digest from engine.status(): open warn/fail lines, then notes, then the warn and
    fail findings `cleared` since the last digest (closed store rows: host, text, first seen, how long it lasted),
    the 24 h numbers and the page link. Over BODY_MAX bytes, cleared lines go first, then open ones."""
    rank = {"fail": 0, "warn": 1, "note": 2}
    zone = zone or datetime.timezone.utc
    rows = sorted((f for f in status["findings"] if f["level"] in rank), key=lambda f: rank[f["level"]])
    lines = [scrub_push(_oneline("%s %s: %s" % (f["level"], f["host"], f["text"])), known)[:300] for f in rows]
    gone = [scrub_push(_oneline("%s %s: %s" % (c["level"], c["host"], c["text"])), known)[:200] + " (first seen %s, lasted %s)" % (
        datetime.datetime.fromtimestamp(c["first_seen"], zone).strftime("%a %H:%M"),
        _lasted(c["closed"] - c["first_seen"])) for c in cleared]
    footer = ["Pushed in the last 24 h: %d (%d resolved), held %d, failed %d" % (
        pushes_24h.get("sent", 0), pushes_24h.get("resolved", 0), pushes_24h.get("held", 0),
        pushes_24h.get("failed", 0)), "Events in the last 24 h: %d" % events_24h]
    if page_url:
        footer.append(page_url)

    def build(n, k):
        more = ["... and %d more on the page" % (len(lines) - n)] if n < len(lines) else []
        part = (["Cleared since the last digest:"] + gone[:k] + (["… %d more" % (len(gone) - k)] if k < len(gone) else [])
                if gone else [])
        return "\n".join(lines[:n] + more + part + footer)

    n, k = len(lines), min(len(gone), CLEARED_MAX)
    while (n > 0 or k > 0) and len(build(n, k).encode()) > BODY_MAX:
        if k > 0:
            k -= 1
        else:
            n -= 1
    return "housekeepd: " + status["verdict"]["text"], build(n, k)


class Notifier:
    def __init__(self, store, config, *, clock=time.time, send=send_ntfy):
        self.store, self.config, self.clock, self.send = store, config, clock, send
        self.zone = config.zone
        self._lock = threading.Lock()    # one sender at a time (pump and maybe_digest); not the engine's

    def queue(self, kind, title, body, priority, *, click=None, actions=None, security=False, case_id=None):
        """Queues a push; returns its id. `click` is the link it opens (`page_url` when None); `actions` a list
        of {"label", "url", "method": "POST" | "VIEW"}, stored as JSON; `security` puts it first in a summary."""
        return self.store.queue_push(kind, title, body, priority, self.clock(), click=click,
                                     actions=json.dumps(actions) if actions else None, security=security,
                                     case_id=case_id)

    def withdraw(self, push_id):
        """What became of a push whose finding has cleared. One still queued (waiting for its turn or a retry) is
        cancelled, so the phone never gets a fail that is already over: "cancelled". Otherwise its status (sent,
        merged, failed, refused, held, disabled), or None when there is no such push. Only writes a row, like queue."""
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
            title, body = scrub_push(_oneline(p["title"]), known), scrub_push(strip_spans(_clean(p["body"])), known)
            self.send(self.config.ntfy_url, title, body, p["priority"], p.get("click") or self.config.page_url,
                      actions=actions if isinstance(actions, list) else None)
        except PushError as e:
            if e.status in REFUSED:
                self.store.update_push(p["id"], status="refused", error=str(e))
            elif p["attempts"] < len(RETRY_DELAYS):
                self.store.update_push(p["id"], attempts=p["attempts"] + 1, error=str(e),
                                       next_try=now + RETRY_DELAYS[p["attempts"]])
            else:
                self.store.update_push(p["id"], status="failed", error=str(e))
            return None if e.status is None else False
        self.store.update_push(p["id"], status="sent", sent=now, error=None)
        return True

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
            in_window = self.store.sent_since(now - WINDOW_S, exclude_kinds=("digest",))

            # A summary is never folded into a later one: a retried summary waits for a slot of its own.
            waiting = [p for p in due if p["kind"] not in ("digest", "summary") and p["error"] == RATE_LIMITED]
            if len(waiting) >= 2 and in_window < WINDOW_MAX and sent_today < DAILY_CAP:
                title = "housekeepd: %d more alerts" % len(waiting)
                body = summary_text(waiting, self.config.secrets())
                top = max(p["priority"] for p in waiting)    # a merged fail still pops over
                # No actions and no click of its own: it opens the page.
                summary = self.store.queue_push("summary", title, body, top, now,
                                                security=any(p.get("security") for p in waiting))
                for p in waiting:
                    self.store.update_push(p["id"], status="merged")
                due = [_row(summary, "summary", title, body, top)] + [p for p in due if p not in waiting]
            for p in due:
                if sent_today >= DAILY_CAP:
                    self.store.update_push(p["id"], status="held")
                    continue
                if p["kind"] != "digest" and in_window >= WINDOW_MAX:
                    if p["error"] != RATE_LIMITED:
                        self.store.update_push(p["id"], error=RATE_LIMITED)
                    continue
                result = self._attempt(p, now)
                if result:
                    sent_today += 1
                    if p["kind"] != "digest":
                        in_window += 1
                elif result is None:
                    break    # ntfy is unreachable: the rest wait for their own turn instead of each timing out

    # -- the digest ----------------------------------------------------------------------------------

    def maybe_digest(self, now, status):
        """Sends today's digest when it is past `digest_at` local time and none went out today. True when
        one was made (sent, or recorded as held/disabled)."""
        with self._lock:
            local = datetime.datetime.fromtimestamp(now, self.zone)
            today = local.date().isoformat()
            at = datetime.datetime.combine(local.date(), self.config.digest_at.replace(tzinfo=None), tzinfo=self.zone)
            if self.store.meta_get("digest_day") == today or now < at.timestamp():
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
                known=self.config.secrets())
            # The day is marked before the row is queued, so a restart does not make a second digest. Delivery
            # is at-least-once, like every push: a crash after ntfy accepted it but before the row says
            # `sent` resends it from the queue.
            self.store.meta_set("digest_day", today)
            pid = self.store.queue_push("digest", title, body, PRIORITY["digest"], now)
            if not self.config.ntfy_url:
                self.store.update_push(pid, status="disabled")
            elif self.store.sent_since(self._midnight(now)) >= DAILY_CAP:
                self.store.update_push(pid, status="held")
            else:
                self._attempt(_row(pid, "digest", title, body, PRIORITY["digest"]), now)
            return True

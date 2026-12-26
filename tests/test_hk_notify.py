import base64
import datetime
import json
import socket
import threading
import time
from email.header import decode_header, make_header
from zoneinfo import ZoneInfo

import pytest

from hk_testlib import FakeNtfy
from hkcore import engine, notify
from hkcore.config import Config
from hkcore.notify import (BODY_MAX, LABEL_MAX, DAILY_CAP, PRIORITY, RETRY_DELAYS, WINDOW_MAX, WINDOW_S, Notifier, PushError,
                           digest_text, quiet_line, send_ntfy)
from hkcore.store import Store

T = 1793520000.0    # 2026-11-01 08:00 UTC
VPS = ZoneInfo("America/Los_Angeles")
PAGE = "https://page/"


def ts(text):
    return datetime.datetime.fromisoformat(text).timestamp()


def iso(t, zone=VPS):
    return datetime.datetime.fromtimestamp(t, zone).isoformat()


def decoded(value):
    return str(make_header(decode_header(value)))


@pytest.fixture
def ntfy():
    server = FakeNtfy().start()
    yield server
    server.stop()


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "h.sqlite")
    yield s
    s.close()


def closed():
    """An address that refuses every connect."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return "127.0.0.1:%d" % s.getsockname()[1]


def make(store, ntfy, tz="UTC", url=True, **kw):
    cfg = Config(ntfy_url=ntfy.url if url else "", page_url=PAGE, timezone=tz)
    return Notifier(store, cfg, **kw)


def statuses_of(store):
    return [r["status"] for r in store._dicts("SELECT status FROM pushes ORDER BY id")]


STATUS = {"verdict": {"text": "1 thing needs you · 2 notes", "need_you": 1, "notes": 2},
          "findings": [
              {"tool": "updates", "host": "gpu1", "key": "k1", "level": "warn",
               "text": "daily update failed at agent-runner (ops)"},
              {"tool": "reboot", "host": "hub", "key": "k2", "level": "note", "text": "reboot pending (kernel 7.0)"},
              {"tool": "x", "host": "vps", "key": "k3", "level": "note", "text": "something\nelse"}]}
GOOD = {"verdict": {"text": "All good", "need_you": 0, "notes": 0}, "findings": []}


# -- send_ntfy ---------------------------------------------------------------------------------------

def test_send_ntfy_headers_and_no_token(ntfy):
    send_ntfy(ntfy.url, "vps: frps.service failed", "body", 4, "https://page/")
    path, headers, body = ntfy.posts[0]
    assert path == "/hk-topic" and body == "body"
    assert headers["Title"] == "vps: frps.service failed" and headers["Priority"] == "4"
    assert headers["Click"] == "https://page/" and "Authorization" not in headers
    assert headers["Content-Type"] == "text/plain; charset=utf-8"


def test_send_ntfy_header_safe_title_and_cut_body(ntfy):
    send_ntfy(ntfy.url, "a\r\nb" + "x" * 400 + "·", "é" * 3000, 3, "")
    _, headers, body = ntfy.posts[0]
    assert "Click" not in headers and "\n" not in headers["Title"]
    title = decoded(headers["Title"])
    assert title.startswith("a b") and len(title) <= 250
    assert len(body.encode()) <= BODY_MAX and body.endswith("…") and set(body[:-1]) == {"é"}    # the cut says so
    send_ntfy(ntfy.url, "digest · 1 thing", "b", 3, "")
    assert decoded(ntfy.posts[1][1]["Title"]) == "digest · 1 thing"


def test_control_characters_never_reach_the_title(ntfy):
    send_ntfy(ntfy.url, "vps: \x1b[31mfrps failed\x1b[0m \x00x\x7f", "b", 4, "")
    title = ntfy.posts[0][1]["Title"]
    assert title == "vps: [31mfrps failed [0m x" and not any(ord(c) < 32 or ord(c) == 127 for c in title)


def test_lone_surrogates_are_replaced_not_raised(ntfy):
    send_ntfy(ntfy.url, "a\ud800b", "x\udfffy", 4, "https://p/\ud800")
    _, headers, body = ntfy.posts[0]
    assert decoded(headers["Title"]) == "a\ufffdb" and body == "x\ufffdy"


def test_digest_retry_does_not_use_a_window_slot(ntfy, store):
    n = make(store, ntfy)
    ntfy.statuses = [500]
    assert n.maybe_digest(T, GOOD) is True    # the first attempt fails, the retry is due at T + 60
    assert len(ntfy.posts) == 1
    for i in range(4):
        store.queue_push("fail", "a%d" % i, "b", 4, T + 60)
    n.pump(T + 60)
    assert len(ntfy.posts) == 1 + 1 + 4 and statuses_of(store) == ["sent"] * 5


def test_garbage_reply_is_a_retryable_error(store):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            c.recv(65536)
            c.sendall(b"this is not http\r\n\r\n")
            c.close()
    threading.Thread(target=serve, daemon=True).start()
    url = "http://127.0.0.1:%d/t" % srv.getsockname()[1]
    try:
        with pytest.raises(PushError) as e:
            send_ntfy(url, "t", "b", 3, "", timeout=2)
        assert e.value.status is None
        n = Notifier(store, Config(ntfy_url=url, timezone="UTC"))
        store.queue_push("fail", "a", "b", 4, T)
        n.pump(T)
        assert store._dicts("SELECT status, attempts FROM pushes") == [{"status": "queued", "attempts": 1}]
    finally:
        srv.shutdown(socket.SHUT_RDWR)
        srv.close()


def test_send_ntfy_errors(ntfy):
    ntfy.statuses = [403, 500]
    with pytest.raises(PushError) as e:
        send_ntfy(ntfy.url, "t", "b", 3, "")
    assert e.value.status == 403
    with pytest.raises(PushError) as e:
        send_ntfy(ntfy.url, "t", "b", 3, "")
    assert e.value.status == 500
    ntfy.stop()
    with pytest.raises(PushError) as e:
        send_ntfy(ntfy.url, "t", "b", 3, "", timeout=2)
    assert e.value.status is None


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_redirect_is_no_sent_push(ntfy, status):
    ntfy.statuses = [status]
    with pytest.raises(PushError) as e:
        send_ntfy(ntfy.url, "t", "b", 3, "")
    assert e.value.status == status and ntfy.gets == [] and len(ntfy.posts) == 1    # not followed, and no word went there


@pytest.mark.parametrize("url", ["ntfy.example/s3cr3t-topic", "s3cr3t-topic", "http://127.0.0.1:x/s3cr3t-topic",
                                 "http://127.0.0.1:1/s3cr3t topic"])
def test_a_url_no_push_can_go_to_is_a_failed_try_that_never_quotes_it(ntfy, store, url):
    n = make(store, ntfy)
    n.config.ntfy_url = url
    store.queue_push("fail", "a", "b", 4, T)
    n.pump(T)
    row = store._dicts("SELECT * FROM pushes")[0]
    assert (row["status"], row["attempts"], row["error"]) == ("queued", 1, notify.BAD_URL)
    assert notify.failing(store) == (T, notify.BAD_URL)


def test_an_encoded_word_a_text_brings_reaches_the_phone_as_it_was_written(ntfy):
    text = "vps: =?utf-8?B?ZXZpbA==?= failed"    # ntfy decodes such a word, so sent as it is it would read otherwise
    send_ntfy(ntfy.url, text, "b", 4, "")
    sent = ntfy.posts[0][1]["Title"]
    assert sent.startswith("=?UTF-8?B?") and "=?" not in sent[2:-2] and decoded(sent) == text    # one word, the whole text


def test_a_long_title_ends_at_a_word_with_a_mark(ntfy):
    send_ntfy(ntfy.url, "hub: " + "disks " * 60, "b", 4, "")
    title = decoded(ntfy.posts[0][1]["Title"])
    assert len(title) <= notify.TITLE_MAX and title.endswith(" disks…")


# -- the queue, window, cap, retries ---------------------------------------------------------------------

def test_no_ntfy_url_records_disabled(ntfy, store):
    n = make(store, ntfy, url=False, clock=lambda: T)
    n.queue("fail", "vps: down", "b", 4)
    n.pump(T)
    assert statuses_of(store) == ["disabled"] and ntfy.posts == []
    assert n.maybe_digest(T, GOOD) is True and ntfy.posts == []
    assert statuses_of(store) == ["disabled", "disabled"]


def test_queue_only_enqueues(ntfy, store):
    n = make(store, ntfy, clock=lambda: T)
    pid = n.queue("fail", "vps: down", "b", 4)
    assert statuses_of(store) == ["queued"] and ntfy.posts == []
    assert store.due_pushes(T)[0]["id"] == pid


def test_a_push_withdrawn_while_the_round_sends_the_ones_before_it_is_not_sent(ntfy, store):
    """A finding can clear while an earlier push of the same round is on its way: the round read its list before that."""
    sent = []

    def send(url, title, body, priority, click, timeout=10, actions=None):
        sent.append(title)
        if title == "first":
            assert n.withdraw(second) == "cancelled"

    n = make(store, ntfy, send=send)
    store.queue_push("fail", "first", "b", 4, T)
    second = store.queue_push("fail", "second", "b", 4, T)
    store.queue_push("fail", "third", "b", 4, T)
    n.pump(T)
    assert sent == ["first", "third"] and statuses_of(store) == ["sent", "cancelled", "sent"]


def test_window_sends_four_then_one_summary(ntfy, store):
    n = make(store, ntfy)
    for i in range(7):
        store.queue_push("fail", "host%d: down" % i, "b%d" % i, 4, T)
    n.pump(T)
    assert len(ntfy.posts) == WINDOW_MAX == 4
    n.pump(T + 300)
    assert len(ntfy.posts) == 4
    n.pump(T + WINDOW_S + 1)
    assert len(ntfy.posts) == 5
    _, headers, body = ntfy.posts[4]
    assert headers["Title"] == "housekeepd: 3 more alerts" and headers["Priority"] == "4"    # the merged fails' priority
    assert body.splitlines() == ["host4: down", "host5: down", "host6: down"]
    assert statuses_of(store) == ["sent"] * 4 + ["merged"] * 3 + ["sent"]
    n.pump(T + 2 * WINDOW_S + 5)
    assert len(ntfy.posts) == 5


def test_summary_takes_the_highest_priority(ntfy, store):
    n = make(store, ntfy)
    for i in range(4):
        store.queue_push("event", "a%d" % i, "b", 3, T)
    store.queue_push("event", "low", "b", 3, T)
    store.queue_push("fail", "bad", "b", 4, T)
    n.pump(T)
    n.pump(T + WINDOW_S + 1)
    assert ntfy.posts[4][1]["Title"] == "housekeepd: 2 more alerts" and ntfy.posts[4][1]["Priority"] == "4"


def test_digest_does_not_use_a_window_slot(ntfy, store):
    n = make(store, ntfy)
    n.maybe_digest(T, GOOD)
    for i in range(4):
        store.queue_push("fail", "a%d" % i, "b", 4, T + 60)
    n.pump(T + 60)
    assert len(ntfy.posts) == 5


def test_single_waiting_push_is_sent_as_itself(ntfy, store):
    n = make(store, ntfy)
    for i in range(5):
        store.queue_push("fail", "host%d: down" % i, "b", 4, T)
    n.pump(T)
    n.pump(T + WINDOW_S + 1)
    assert [p[1]["Title"] for p in ntfy.posts][4] == "host4: down"


def test_new_push_after_window_is_sent_at_once(ntfy, store):
    n = make(store, ntfy)
    for i in range(4):
        store.queue_push("fail", "a%d" % i, "b", 4, T)
    n.pump(T)
    store.queue_push("fail", "late", "b", 4, T + 700)
    n.pump(T + 700)
    assert ntfy.posts[4][1]["Title"] == "late"


def test_daily_cap_holds_the_rest(ntfy, store, monkeypatch):
    monkeypatch.setattr(notify, "DAILY_CAP", 3)
    n = make(store, ntfy)
    for i in range(5):
        store.queue_push("fail", "h%d" % i, "b", 4, T)
    n.pump(T)
    assert len(ntfy.posts) == 3 and statuses_of(store)[:5] == ["sent"] * 3 + ["held"] * 2
    store.queue_push("fail", "later", "b", 4, T + 2000)
    n.pump(T + 2000)
    assert statuses_of(store)[-1] == "held"
    store.queue_push("fail", "next day", "b", 4, T + 86400)
    n.pump(T + 86400)
    assert ntfy.posts[-1][1]["Title"] == "next day"


def test_the_days_first_held_push_says_that_alerts_now_wait_on_the_page(ntfy, store, monkeypatch):
    monkeypatch.setattr(notify, "DAILY_CAP", 3)
    n = make(store, ntfy)
    for i in range(3):
        store.queue_push("fail", "web1: demo.service failed", "b", 4, T)
    store.queue_push("fail", "nas: / is full", "b", 4, T + 1)
    store.queue_push("fail", "vps: down", "b", 4, T + 1)
    n.pump(T + 1)
    assert len(ntfy.posts) == 3 and statuses_of(store) == ["sent"] * 3 + ["held"] * 2 + ["queued"]
    n.pump(T + 2)
    path, headers, body = ntfy.posts[3]
    assert headers["Title"] == "housekeepd: 3 pushes today, so alerts now wait on the page" and headers["Priority"] == "4"
    assert body.splitlines()[-1] == "The first one that waits: nas: / is full" and headers["Click"] == PAGE
    store.queue_push("fail", "more", "b", 4, T + 700)    # one line a day, whatever is held after it
    n.pump(T + 700)
    n.pump(T + 701)
    assert len(ntfy.posts) == 4
    for i in range(4):
        store.queue_push("fail", "tomorrow %d" % i, "b", 4, T + 86400 + i * 700)
        n.pump(T + 86400 + i * 700)
    n.pump(T + 86400 + 2101)
    assert [p[1]["Title"] for p in ntfy.posts[4:]] == [
        "tomorrow 0", "tomorrow 1", "tomorrow 2", "housekeepd: 3 pushes today, so alerts now wait on the page"]


def test_the_held_line_is_not_sent_once_its_midnight_has_passed(ntfy, store, monkeypatch):
    monkeypatch.setattr(notify, "DAILY_CAP", 1)
    n = make(store, ntfy)
    store.queue_push("fail", "a", "b", 4, T)
    store.queue_push("fail", "b", "b", 4, T)
    n.pump(T)    # `a` goes, `b` is held, and the line is queued
    n.config.ntfy_url = "http://%s/t" % closed()
    n.pump(T + 1)    # the line can't get out today
    n.config.ntfy_url = ntfy.url
    n.pump(T + 16 * 3600)    # T is 08:00: midnight
    assert [p[1]["Title"] for p in ntfy.posts] == ["a"] and statuses_of(store) == ["sent", "held", "cancelled"]


def test_a_resolved_in_a_summary_counts_as_told_and_its_newer_fail_in_one_drops_it(ntfy, store):
    """A fail that went out in a summary overtakes the older "Resolved" as one that went out alone does; a "Resolved" of
    something else, or of a fail that never got out, still goes."""
    n = make(store, ntfy)

    def case(unit, host="web1"):
        return store.add_case(host=host, source="finding", kind="rule", ident="host/unit:" + unit, title=unit, opened=T)

    for unit in "abcd":
        store.update_push(store.queue_push("resolved", "Resolved: web1: " + unit, "b", 3, T, case_id=case(unit)), attempts=1,
                          next_try=T + 960, error="x")
    for unit, status, host in (("a", "merged", "web1"), ("c", "cancelled", "web1"), ("d", "sent", "web2")):    # c cleared unsent
        store.update_push(store.queue_push("fail", "%s: %s" % (host, unit), "b", 4, T + 1, case_id=case(unit, host)),
                          status=status, sent=T + 1)
    n.pump(T + 960)
    assert [p[1]["Title"] for p in ntfy.posts] == ["Resolved: web1: b", "Resolved: web1: c", "Resolved: web1: d"]
    assert statuses_of(store)[:4] == ["cancelled", "sent", "sent", "sent"]


def test_a_resolved_from_before_pushes_named_their_case_still_goes(ntfy, store):
    n = make(store, ntfy)
    store.queue_push("resolved", "Resolved: web1: a", "b", 3, T)
    n.pump(T)
    assert statuses_of(store) == ["sent"]


def test_refused_is_not_retried_and_errors_are(ntfy, store):
    n = make(store, ntfy)
    ntfy.statuses = [403]
    pid = store.queue_push("fail", "a", "b", 4, T)
    n.pump(T)
    n.pump(T + 5000)
    assert len(ntfy.posts) == 1 and statuses_of(store) == ["refused"]
    ntfy.statuses = [500, 500, 200]
    store.queue_push("fail", "b", "b", 4, T + 6000)
    n.pump(T + 6000)
    assert statuses_of(store)[-1] == "queued" and len(ntfy.posts) == 2
    n.pump(T + 6059)
    assert len(ntfy.posts) == 2
    n.pump(T + 6060)
    assert len(ntfy.posts) == 3
    n.pump(T + 6060 + 119)
    assert len(ntfy.posts) == 3
    n.pump(T + 6060 + 120)
    assert len(ntfy.posts) == 4 and statuses_of(store)[-1] == "sent"
    assert store._dicts("SELECT attempts FROM pushes ORDER BY id")[-1]["attempts"] == 2


def test_a_429_is_retried_not_refused(ntfy, store):    # ntfy.sh's burst bucket refills within seconds
    n = make(store, ntfy)
    ntfy.statuses = [429]
    store.queue_push("fail", "a", "b", 4, T)
    n.pump(T)
    assert statuses_of(store) == ["queued"] and "429" in store._dicts("SELECT error FROM pushes")[0]["error"]
    n.pump(T + RETRY_DELAYS[0])
    assert statuses_of(store) == ["sent"] and len(ntfy.posts) == 2
    ntfy.statuses = [401]
    store.queue_push("fail", "c", "b", 4, T + 100)
    n.pump(T + 100)
    assert statuses_of(store)[-1] == "refused"


@pytest.mark.parametrize("status", [500, 429, 302])
def test_a_push_is_tried_until_it_goes_out(ntfy, store, status):
    """An outage of three hours, and one push: tried at the delays, then every 16 minutes, and sent once ntfy is back."""
    n = make(store, ntfy)
    ntfy.statuses = [status] * 15
    store.queue_push("fail", "a", "b", 4, T)
    t, tried = T, 0
    n.pump(t)
    for d in [*RETRY_DELAYS, *[RETRY_DELAYS[-1]] * 9]:
        tried += 1
        assert statuses_of(store) == ["queued"] and len(ntfy.posts) == tried
        n.pump(t + d - 1)
        assert len(ntfy.posts) == tried
        t += d
        n.pump(t)
    n.pump(t + RETRY_DELAYS[-1])
    assert statuses_of(store) == ["sent"] and t - T > 10000


def test_a_push_waiting_out_an_outage_goes_when_its_finding_clears(ntfy, store):
    n = make(store, ntfy)
    ntfy.stop()
    pid = store.queue_push("fail", "a", "b", 4, T)
    t = T
    for d in [0, *RETRY_DELAYS, RETRY_DELAYS[-1]]:
        t += d
        n.pump(t)
    assert store._dicts("SELECT attempts FROM pushes")[0]["attempts"] == len(RETRY_DELAYS) + 2
    assert n.withdraw(pid) == "cancelled" and store.due_pushes(t + 10000) == []
    assert notify.failing(store) is None    # nothing waits any more


def test_a_push_ntfy_keeps_refusing_is_given_up(ntfy, store):    # a 4xx is ntfy's word on this push: no outage
    n = make(store, ntfy)
    ntfy.statuses = [400] * 10
    store.queue_push("fail", "a", "b", 4, T)
    t = T
    n.pump(t)
    for d in RETRY_DELAYS:
        assert statuses_of(store) == ["queued"]
        t += d
        n.pump(t)
    assert statuses_of(store) == ["failed"] and len(ntfy.posts) == 1 + len(RETRY_DELAYS)
    n.pump(t + 10000)
    assert len(ntfy.posts) == 1 + len(RETRY_DELAYS)


def test_failing_says_since_when_no_push_goes_out(ntfy, store, tmp_path):
    n = make(store, ntfy)
    assert notify.failing(store) is None
    store.queue_push("fail", "first", "b", 4, T)
    n.pump(T)
    assert notify.failing(store) is None    # it went out
    ntfy.statuses = [500, 503]
    store.queue_push("fail", "a", "b", 4, T + 100)
    n.pump(T + 100)
    store.queue_push("fail", "b", "b", 4, T + 130)
    n.pump(T + 130)
    assert notify.failing(store) == (T + 100, "ntfy answered 503")
    assert notify.failing(Store(tmp_path / "h.sqlite")) == (T + 100, "ntfy answered 503")    # after a restart too
    n.pump(T + 160)    # `a` goes out at its retry; `b` waits for its own, and ntfy works
    assert statuses_of(store) == ["sent", "sent", "queued"] and notify.failing(store) is None
    ntfy.statuses = [500]
    n.pump(T + 190)    # b's retry fails: since the last push that went out
    assert notify.failing(store) == (T + 160, "ntfy answered 500")
    n.pump(T + 310)
    assert statuses_of(store) == ["sent"] * 3 and notify.failing(store) is None


@pytest.mark.parametrize("status", [401, 403])
def test_a_refused_push_is_pushes_failing_until_one_goes_out(ntfy, store, status):
    n = make(store, ntfy)
    ntfy.statuses = [status]
    store.queue_push("fail", "a", "b", 4, T)
    n.pump(T)
    assert statuses_of(store) == ["refused"] and notify.failing(store) == (T, "ntfy answered %d" % status)
    store.queue_push("fail", "b", "b", 4, T + 50)
    n.pump(T + 50)
    assert notify.failing(store) is None


@pytest.mark.parametrize("status", [403, 503])
def test_a_push_that_fails_in_the_pass_another_goes_out_in_is_failing(ntfy, store, status):
    n = make(store, ntfy)
    ntfy.statuses = [200, status]
    store.queue_push("fail", "a", "b", 4, T)
    store.queue_push("fail", "b", "b", 4, T)
    n.pump(T)
    assert notify.failing(store) == (T, "ntfy answered %d" % status)


def test_a_push_the_window_holds_is_not_failing(ntfy, store):
    n = make(store, ntfy)
    ntfy.statuses = [200, 200, 200, 200, 500]
    for i in range(4):
        store.queue_push("fail", "h%d" % i, "b", 4, T)
    n.pump(T)
    store.queue_push("prompt", "p", "b", 4, T + 5)    # outside the window: it fails once
    n.pump(T + 5)
    assert notify.failing(store) == (T + 5, "ntfy answered 500")
    store.update_push(5, kind="fail")    # as one the window holds at its retry
    n.pump(T + 65)
    assert store._dicts("SELECT error FROM pushes WHERE id=5")[0]["error"] == notify.RATE_LIMITED
    assert notify.failing(store) is None


def test_unreachable_ntfy_retries(ntfy, store):
    n = make(store, ntfy)
    ntfy.stop()
    store.queue_push("fail", "a", "b", 4, T)
    store.queue_push("fail", "b", "b", 4, T)
    n.pump(T)
    rows = store._dicts("SELECT status, attempts FROM pushes ORDER BY id")
    assert rows[0] == {"status": "queued", "attempts": 1}


def test_priorities_live_in_one_place():
    assert engine.PRIORITY is PRIORITY
    assert {k: PRIORITY[k] for k in ("fail", "resolved", "digest")} == {"fail": 4, "resolved": 3, "digest": 3}
    assert DAILY_CAP == 100 and engine.DAILY_CAP == 100


# -- the digest ------------------------------------------------------------------------------------------

def test_digest_once_per_day_and_catch_up(ntfy, store):
    n = make(store, ntfy, tz="America/Los_Angeles")
    assert n.maybe_digest(ts("2026-11-01T07:59:00-08:00"), GOOD) is False
    assert n.maybe_digest(ts("2026-11-01T08:00:00-08:00"), STATUS) is True
    assert len(ntfy.posts) == 1
    _, headers, _ = ntfy.posts[0]
    assert decoded(headers["Title"]) == "housekeepd: 1 thing needs you · 2 notes"
    assert headers["Priority"] == "3" and headers["Click"] == PAGE
    assert n.maybe_digest(ts("2026-11-01T08:30:00-08:00"), STATUS) is False
    assert n.maybe_digest(ts("2026-11-02T10:00:00-08:00"), STATUS) is True    # daemon was down at 08:00
    assert len(ntfy.posts) == 2


def test_digest_not_sent_twice_across_restart(ntfy, tmp_path):
    path = tmp_path / "restart.sqlite"
    store = Store(path)
    make(store, ntfy, tz="America/Los_Angeles").maybe_digest(ts("2026-11-01T08:00:00-08:00"), GOOD)
    store.close()
    store = Store(path)
    n2 = make(store, ntfy, tz="America/Los_Angeles")
    assert n2.maybe_digest(ts("2026-11-01T09:00:00-08:00"), GOOD) is False
    assert len(ntfy.posts) == 1
    store.close()


def test_digest_on_dst_days_once(ntfy, store):
    n = make(store, ntfy, tz="America/Los_Angeles")
    for day, t in (("2026-11-01", "08:00:00-08:00"), ("2026-03-08", "08:00:00-07:00")):
        assert n.maybe_digest(ts(day + "T07:59:00" + t[8:]), GOOD) is False
        assert n.maybe_digest(ts(day + "T" + t), GOOD) is True
        assert n.maybe_digest(ts(day + "T12:00:00" + t[8:]), GOOD) is False


def test_digest_sent_when_all_good(ntfy, store):
    n = make(store, ntfy)
    n.maybe_digest(T, GOOD)
    _, headers, body = ntfy.posts[0]
    assert headers["Title"] == "housekeepd: All good"
    assert body.splitlines() == ["Pushed in the last 24 h: 0 (0 resolved), held 0, failed 0",
                                 "Events in the last 24 h: 0", PAGE]


def test_digest_bypasses_window(ntfy, store):
    n = make(store, ntfy)
    for i in range(4):
        store.queue_push("fail", "a%d" % i, "b", 4, T)
    n.pump(T)
    assert n.maybe_digest(T + 1, GOOD) is True and len(ntfy.posts) == 5


def test_the_daily_cap_never_holds_the_digest(ntfy, store, monkeypatch):    # it says how many pushes the cap held
    monkeypatch.setattr(notify, "DAILY_CAP", 1)
    n = make(store, ntfy)
    store.queue_push("fail", "a", "b", 4, T)
    n.pump(T)
    ntfy.statuses = [500]
    assert n.maybe_digest(T + 1, GOOD) is True and statuses_of(store) == ["sent", "queued"]
    n.pump(T + 1 + RETRY_DELAYS[0])    # nor at its retry
    assert statuses_of(store) == ["sent", "sent"] and ntfy.posts[-1][1]["Title"] == "housekeepd: All good"


def test_digest_counts_agree_with_the_store(ntfy, store):
    n = make(store, ntfy)
    a = store.queue_push("resolved", "r", "b", 3, T)
    store.queue_push("fail", "f", "b", 4, T)
    store.queue_push("fail", "g", "b", 4, T)
    n.pump(T)
    store.update_push(store.queue_push("fail", "h", "b", 4, T), status="held")
    store.update_push(store.queue_push("fail", "i", "b", 4, T), status="failed")
    store.add_event(T - 10, "c", "s", "gpu1", "t", "b", False, None)
    n.maybe_digest(T + 100, GOOD)
    body = ntfy.posts[-1][2]
    assert "Pushed in the last 24 h: 3 (1 resolved), held 1, failed 1" in body
    assert "Events in the last 24 h: 1" in body


def test_digest_numbers_do_not_count_yesterdays_digest(ntfy, store):
    n = make(store, ntfy)
    n.maybe_digest(T + 5, GOOD)
    n.maybe_digest(T + 86400 + 1, GOOD)    # timer jitter: yesterday's digest is still inside 24 h
    assert len(ntfy.posts) == 2
    assert "Pushed in the last 24 h: 0 (0 resolved)" in ntfy.posts[1][2]


def test_digest_text_lists_warns_then_notes_and_cuts(ntfy):
    title, body = digest_text(STATUS, {"sent": 2, "resolved": 1}, 3, "https://page/")
    assert title == "housekeepd: 1 thing needs you · 2 notes"
    lines = body.splitlines()
    assert lines[0] == "warn gpu1: daily update failed at agent-runner (ops)"
    assert lines[1] == "note hub: reboot pending (kernel 7.0)" and lines[2] == "note vps: something else"
    assert lines[3:] == ["Pushed in the last 24 h: 2 (1 resolved), held 0, failed 0", "Events in the last 24 h: 3",
                         "https://page/"]
    many = dict(STATUS, findings=[{"tool": "t", "host": "h%d" % i, "key": "k%d" % i, "level": "note",
                                   "text": "x" * 200} for i in range(100)])
    _, body = digest_text(many, {}, 0, PAGE)
    assert len(body.encode()) <= BODY_MAX and body.endswith(PAGE)
    lines = body.splitlines()
    shown = sum(l.startswith("note ") for l in lines)
    assert lines[shown] == "... and %d more notes on the page" % (100 - shown) and 0 < shown < 100


def cleared_row(store, host, text, opened, closed, level="warn", tool="host"):
    fid = store.upsert_finding(tool, host, text, key=text, level=level, text=text, now=opened, seen_streak=1,
                               missing_streak=0, expires=None)
    store.close_finding(fid, closed)
    return fid


def test_digest_lists_what_cleared_since_the_last_digest_across_dst(ntfy, store):
    n = make(store, ntfy, tz="America/Los_Angeles")
    assert n.maybe_digest(ts("2026-10-31T08:00:00-07:00"), GOOD) is True
    cleared_row(store, "hub", "before the last digest", ts("2026-10-31T06:00:00-07:00"), ts("2026-10-31T07:59:00-07:00"))
    cleared_row(store, "hub", "listener on 0.0.0.0:8123 (python3)", ts("2026-10-31T09:10:00-07:00"),
                ts("2026-10-31T11:10:00-07:00"), tool="security")
    # opened before the clocks went back, cleared after: 3.5 real hours
    cleared_row(store, "vps", "logrotate.service failed", ts("2026-10-31T23:00:00-07:00"),
                ts("2026-11-01T01:30:00-08:00"))
    cleared_row(store, "router", "frps.service failed", ts("2026-11-01T03:00:00-08:00"), ts("2026-11-01T03:20:00-08:00"),
                level="fail")
    cleared_row(store, "hub", "reboot pending", ts("2026-11-01T01:00:00-08:00"), ts("2026-11-01T02:00:00-08:00"),
                level="note")    # notes are not listed
    assert n.maybe_digest(ts("2026-11-01T08:00:00-08:00"), STATUS) is True    # a 25-hour day later
    lines = ntfy.posts[-1][2].splitlines()
    at = lines.index("Cleared since the last digest:")
    assert lines[:at] == ["warn gpu1: daily update failed at agent-runner (ops)", "note hub: reboot pending (kernel 7.0)",
                          "note vps: something else"]
    assert lines[at + 1:at + 4] == [
        "warn hub: listener on 0.0.0.0:8123 (python3) (first seen Sat 09:10, lasted 2 h)",
        "warn vps: logrotate.service failed (first seen Sat 23:00, lasted 3 h 30 min)",
        "fail router: frps.service failed (first seen Sun 03:00, lasted 20 min)"]
    assert lines[at + 4].startswith("Pushed in the last 24 h: ")
    assert n.maybe_digest(ts("2026-11-02T08:00:00-08:00"), GOOD) is True
    assert "Cleared since the last digest:" not in ntfy.posts[-1][2]    # each is listed once


def test_cleared_across_the_spring_forward_hour(ntfy, store):
    n = make(store, ntfy, tz="America/Los_Angeles")
    assert n.maybe_digest(ts("2026-03-07T08:00:00-08:00"), GOOD) is True
    cleared_row(store, "hub", "spring", ts("2026-03-08T01:30:00-08:00"), ts("2026-03-08T03:30:00-07:00"))
    assert n.maybe_digest(ts("2026-03-08T08:00:00-07:00"), GOOD) is True    # a 23-hour day later
    assert "warn hub: spring (first seen Sun 01:30, lasted 1 h)" in ntfy.posts[-1][2].splitlines()


def test_the_first_digest_lists_what_cleared_in_the_last_day(ntfy, store):
    n = make(store, ntfy)
    cleared_row(store, "vps", "two days ago", T - 2 * 86400, T - 2 * 86400 + 60)
    cleared_row(store, "vps", "this morning", T - 3600, T - 600)
    n.maybe_digest(T, GOOD)
    body = ntfy.posts[-1][2]
    assert "warn vps: this morning (first seen Sun 07:00, lasted 50 min)" in body and "two days ago" not in body


def test_cleared_lines_are_capped_and_fit_the_body(ntfy):
    def rows(n, size):
        return [{"level": "warn", "host": "h%d" % i, "text": "x" * size, "first_seen": T - 7200, "closed": T - 3600}
                for i in range(n)]
    _, body = digest_text(GOOD, {}, 0, PAGE, cleared=rows(22, 100))
    lines = body.splitlines()
    assert lines[0] == "Cleared since the last digest:" and lines[21] == "… 2 more" and len(lines) == 25
    assert lines[1] == "warn h0: %s (first seen Sun 06:00, lasted 1 h)" % ("x" * 100)
    _, body = digest_text(STATUS, {}, 0, PAGE, cleared=rows(100, 250))
    assert len(body.encode()) <= BODY_MAX and body.endswith(PAGE)
    lines = body.splitlines()
    assert lines[0].startswith("warn gpu1:") and lines[3] == "Cleared since the last digest:"    # open ones stay
    shown = sum(l.startswith("warn h") and "first seen" in l for l in lines)
    assert 0 < shown < 20 and "… %d more" % (100 - shown) in lines


def test_pushes_and_the_digest_show_colour_spans_as_plain_text():
    status = {"verdict": {"text": "1 thing needs you"}, "findings": [
        {"level": "warn", "host": "hub", "text": "pack at {{warn:9.5 V}} over the cutoff"}]}
    title, body = digest_text(status, {}, 0, "")
    assert "pack at 9.5 V over the cutoff" in body and "{{" not in body
    assert notify._oneline("{{fail:down}} since {{dim:2 min}}") == "down since 2 min"


# -- click links, buttons, the security-first summary ----------------------------------------------------

CASE_KINDS = ("fail", "security", "hog", "capture", "note", "fixresult", "resolved", "digest")


def test_every_push_kind_has_a_priority():
    for kind in CASE_KINDS:
        assert PRIORITY[kind] in (1, 2, 3, 4, 5), kind
    assert PRIORITY["security"] == PRIORITY["capture"] == PRIORITY["note"] == PRIORITY["hog"] == 4
    assert PRIORITY["fixresult"] == 3


def test_push_click_is_its_case_link(ntfy, store):
    n = make(store, ntfy, clock=lambda: T)
    n.queue("rule", "vps: frps failed", "b", 4, click=PAGE + "#case/7", case_id=7)
    n.queue("fail", "vps: other", "b", 4)
    n.pump(T)
    assert [p[1]["Click"] for p in ntfy.posts] == [PAGE + "#case/7", PAGE]
    assert "Actions" not in ntfy.posts[0][1]
    assert store._dicts("SELECT case_id FROM pushes ORDER BY id") == [{"case_id": 7}, {"case_id": None}]


def test_actions_header_simple_format_and_label_cleaned(ntfy, store):
    n = make(store, ntfy, clock=lambda: T)
    label = "Run: unit-restart a,b;c=d " + "x" * 60
    n.queue("rule", "vps: frps failed", "b", 4, click=PAGE + "#case/3",
            actions=[{"label": label, "url": PAGE + "api/fix/abc123", "method": "POST"}])
    assert store._dicts("SELECT actions FROM pushes")[0]["actions"].startswith("[{")    # stored as JSON
    n.pump(T)
    header = ntfy.posts[0][1]["Actions"]
    kind, shown, url, *rest = [x.strip() for x in header.split(",")]
    assert kind == "http" and url == PAGE + "api/fix/abc123"
    assert shown == ("Run: unit-restart a b c d " + "x" * 60)[:LABEL_MAX] and len(shown) == LABEL_MAX
    assert rest == ["method=POST", "headers.Content-Type=application/json", "body={}", "clear=true"]
    assert ";" not in header


def test_view_actions_for_fix_buttons_view(ntfy):
    send_ntfy(ntfy.url, "t", "b", 4, PAGE, actions=[
        {"label": "Open case", "url": PAGE + "#case/4", "method": "view"},
        {"label": "Fix", "url": PAGE + "api/fix/abc", "method": "POST"}])
    header = ntfy.posts[0][1]["Actions"]
    first, second = header.split("; ")
    assert first == "view, Open case, %s#case/4, clear=true" % PAGE
    assert second.startswith("http, Fix, %sapi/fix/abc, method=POST" % PAGE)


def test_non_ascii_label_is_rfc2047_encoded(ntfy):
    send_ntfy(ntfy.url, "t", "b", 4, PAGE, actions=[{"label": "Neustart · sshd", "url": PAGE, "method": "VIEW"}])
    header = ntfy.posts[0][1]["Actions"]
    assert header.startswith("=?UTF-8?B?") and decoded(header) == "view, Neustart · sshd, %s, clear=true" % PAGE


def test_broken_actions_column_still_pushes(ntfy, store):
    store.queue_push("rule", "vps: x", "b", 4, T, actions="{not json")
    make(store, ntfy).pump(T)
    assert len(ntfy.posts) == 1 and "Actions" not in ntfy.posts[0][1]


def test_title_and_body_go_through_the_scrub(ntfy, store, monkeypatch):    # scrub.py plugs in here
    monkeypatch.setattr(notify, "scrub_push", lambda text, known=(): text.replace("hunter2", "[REDACTED]"))
    n = make(store, ntfy, clock=lambda: T)
    n.queue("rule", "vps: pw hunter2", "body hunter2", 4)
    n.pump(T)
    _, headers, body = ntfy.posts[0]
    assert headers["Title"] == "vps: pw [REDACTED]" and body == "body [REDACTED]"


def test_summary_lists_every_security_title_first(ntfy, store):
    n = make(store, ntfy, clock=lambda: T)
    sec = ["hub: new listener %02d " % i + "s" * 129 for i in range(20)]
    plain = ["vps: plain thing %02d " % i + "p" * 130 for i in range(10)]
    assert all(len(t) == 150 for t in sec + plain)
    for i in range(10):    # interleaved, so the first WINDOW_MAX out on their own are a mix
        n.queue("security", sec[2 * i], "b", 4, click=PAGE + "#case/%d" % i, security=True,
                actions=[{"label": "Expected", "url": PAGE + "api/fix/x", "method": "POST"}])
        n.queue("rule", plain[i], "b", 4)
        n.queue("security", sec[2 * i + 1], "b", 4, security=True)
    n.pump(T)
    assert len(ntfy.posts) == WINDOW_MAX
    n.pump(T + WINDOW_S + 1)
    assert len(ntfy.posts) == WINDOW_MAX + 1
    _, headers, body = ntfy.posts[-1]
    assert headers["Title"] == "housekeepd: %d more alerts" % (30 - WINDOW_MAX)
    assert "Actions" not in headers and headers["Click"] == PAGE
    assert len(body.encode()) < 4000
    alone = [decoded(p[1]["Title"]) for p in ntfy.posts[:WINDOW_MAX]]
    lines = body.splitlines()
    for t in sec:
        assert t in alone or t in lines
    first_plain = min(i for i, line in enumerate(lines) if line.startswith("vps: "))
    assert all(line.startswith("hub: ") for line in lines[:first_plain])
    assert all(line.startswith("vps: ") for line in lines[first_plain:])


def test_summary_drops_plain_lines_before_security_lines(ntfy):
    sec = [{"title": "hub: security %03d " % i + "s" * 200, "security": 1} for i in range(10)]
    plain = [{"title": "vps: plain %03d " % i + "p" * 200, "security": 0} for i in range(30)]
    body = notify.summary_text(plain + sec)
    lines = body.splitlines()
    assert len(body.encode()) <= BODY_MAX
    assert all(len(line) <= notify.LINE_MAX for line in lines)
    assert lines[:10] == [s["title"][:notify.LINE_MAX - 1] + "…" for s in sec]    # cut, and it says so
    kept = len(lines) - 11
    assert 0 < kept < 30 and lines[-1] == "… %d more on the page" % (30 - kept)

    many = [{"title": "hub: security %03d " % i + "s" * 200, "security": True} for i in range(40)]
    body = notify.summary_text(plain + many)
    lines = body.splitlines()
    assert len(body.encode()) <= BODY_MAX
    assert not any(line.startswith("vps: ") for line in lines)
    kept = sum(line.startswith("hub: ") for line in lines)
    assert lines[-2:] == ["… 30 more on the page", "… %d more security alerts on the page" % (40 - kept)]


def _cpu(act):
    start = time.process_time()
    act()
    return time.process_time() - start


def _digest_of(n, store):
    findings = [{"level": "fail", "host": "web1", "text": "unit %d failed" % i} for i in range(n)]
    cleared = [{"id": i, "level": "fail", "host": "web1", "text": "t%d" % i, "first_seen": T, "closed": T + 60}
               for i in range(n)]
    return lambda: notify.digest_text({"findings": findings, "verdict": {"text": "x"}}, {}, 0, PAGE, cleared=cleared)


def _summary_of(n, store):
    pushes = [{"title": "web1: unit %d failed" % i, "security": i % 2} for i in range(n)]
    return lambda: notify.summary_text(pushes)


def _pump_of(n, store):
    """n pushes held by the window, which the next pump merges into one summary."""
    with store._lock, store._db:
        store._db.execute("DELETE FROM pushes")
        store._db.executemany("INSERT INTO pushes (created, kind, title, body, priority, status, next_try, error) "
                              "VALUES (?, 'fail', ?, 'b', 4, 'queued', ?, ?)",
                              [(T, "web1: unit %d failed" % i, T, notify.RATE_LIMITED) for i in range(n)])
    note = Notifier(store, Config(ntfy_url="https://ntfy/hk", timezone="UTC"), send=lambda *a, **k: None)
    return lambda: note.pump(T)


@pytest.mark.parametrize("make_act, more", [(_digest_of, 20000), (_summary_of, 20000), (_pump_of, 40000)])
def test_the_digest_the_summary_and_the_pump_cost_their_lines(make_act, more, store):
    """Past what a body can hold, more lines add only their own reading: `more` cost under eight times the CPU time of 5,000
    (four times as many lines are about 4 of those times when the cost grows with them, and about 16 when it grows with their
    square). The pump's own reading hides a search through what it merged at 20,000: at 40,000 it costs 5 times as much
    without one and 13 with it."""
    small = _cpu(make_act(5000, store))    # over BODY_MAX lines
    act = make_act(more, store)
    assert _cpu(act) <= 8 * max(small, 0.02)    # 0.02 s: under it a reading is the clock's blur (test_hk_one_pass.py)


TOKEN = "ghp_" + "A" * 36    # a fake GitHub token shape


def fake_scrub(text, known=()):
    import re
    return re.sub(r"ghp_[A-Za-z0-9]{30,}", "[redacted]", text)


def test_summary_and_digest_lines_are_scrubbed_before_they_are_cut(monkeypatch):
    monkeypatch.setattr(notify, "scrub_push", fake_scrub)
    title = "hub: " + "x" * 140 + " " + TOKEN    # the token spans character 160
    assert title.index(TOKEN) < notify.LINE_MAX < title.index(TOKEN) + len(TOKEN)
    body = notify.summary_text([{"title": title, "security": 1}, {"title": "vps: " + TOKEN, "security": 0}])
    assert "ghp_" not in body and body.splitlines()[1] == "vps: [redacted]"
    status = {"verdict": {"text": "1", "need_you": 1, "notes": 0},
              "findings": [{"tool": "t", "host": "vps", "key": "k", "level": "warn", "text": "x" * 280 + TOKEN}]}
    _, digest = digest_text(status, {}, 0, PAGE)
    assert "ghp_" not in digest and "[redacted]" in digest


def test_a_waiting_summary_is_never_folded_into_another(ntfy, store):
    n = make(store, ntfy, clock=lambda: T)
    for i in range(7):
        n.queue("security", "hub: listener %d" % i, "b", 4, security=True)
    n.pump(T)    # four go alone, three wait
    ntfy.statuses = [500]
    t1 = T + WINDOW_S + 1
    n.pump(t1)    # the summary fails once; its retry is due at t1 + 60
    for i in range(4):    # these fill the next window before the retry
        store.queue_push("rule", "vps: plain %d" % i, "b", 4, t1 + 30)
    n.pump(t1 + 30)
    for i in range(2):
        store.queue_push("security", "hub: late %d" % i, "b", 4, t1 + 40, security=True)
    n.pump(t1 + 61)    # the window is full: the summary and the late two wait, rate limited
    assert store._dicts("SELECT error FROM pushes WHERE kind='summary'") == [{"error": notify.RATE_LIMITED}]
    n.pump(t1 + 30 + WINDOW_S + 1)
    summaries = store._dicts("SELECT status, body FROM pushes WHERE kind='summary' ORDER BY id")
    assert [r["status"] for r in summaries] == ["sent", "sent"]    # the first went out on its own, not merged
    assert summaries[1]["body"].splitlines() == ["hub: late 0", "hub: late 1"]
    bodies = [decoded(p[1]["Title"]) + "\n" + p[2] for p in ntfy.posts]
    for name in ["listener %d" % i for i in range(7)] + ["late 0", "late 1"]:
        assert any(name in b for b in bodies), name


def test_every_sent_push_is_scrubbed_through_spans(ntfy, store):
    n = make(store, ntfy, clock=lambda: T)
    n.queue("rule", "hub: {{fail:" + TOKEN[:8] + "}}" + TOKEN[8:], "line one\n{{warn:token=" + TOKEN + "}}", 4)
    n.pump(T)
    (_, headers, body), = ntfy.posts
    assert "ghp_" not in decoded(headers["Title"]) and "[redacted]" in decoded(headers["Title"])
    assert body == "line one\ntoken=[redacted]"


def test_the_configs_own_secrets_are_scrubbed_from_every_push(ntfy, store):    # Config.secrets() as known
    n = Notifier(store, Config(ntfy_url=ntfy.url, page_url=PAGE, timezone="UTC", triage_url="http://m:1/v1", triage_key="gk-1234567",
                               tokens={"vps-firewatcher": "tok-vps-98765"}), clock=lambda: T)
    n.queue("rule", "vps: key gk-1234567 topic hk-topic", "tok-vps-98765 and gk-1234567", 4)
    n.pump(T)
    _, headers, body = ntfy.posts[0]
    assert headers["Title"] == "vps: key [redacted] topic hk-topic" and body == "[redacted] and [redacted]"


def test_a_button_label_is_scrubbed_of_secrets(ntfy, store):    # final review
    n = Notifier(store, Config(ntfy_url=ntfy.url, page_url=PAGE, timezone="UTC", triage_url="http://m:1/v1", triage_key="gk-1234567"),
                 clock=lambda: T)
    n.queue("rule", "vps: x", "b", 4, actions=[{"label": "Run: tool gk-1234567", "url": PAGE + "api/fix/abc",
                                               "method": "POST"}])
    n.pump(T)
    header = ntfy.posts[0][1]["Actions"]
    assert "gk-1234567" not in header and "Run: tool [redacted]" in header


# -- the digest's new sections and its wait for the daily look ------------------------------------------------

from hkcore.notify import LOOK_WAIT_S    # noqa: E402

EXTRAS = {"look_lines": [], "inbox_lines": [], "needs_claude": 0, "quiet": {"capture": 0, "hog": 0},
          "look_pending": False}


def test_digest_waits_for_the_look_at_most_15_min(ntfy, store):
    assert LOOK_WAIT_S == 900
    n = make(store, ntfy, tz="America/Los_Angeles")
    pending = dict(EXTRAS, look_pending=True)
    for day, off in (("2026-11-01", "-08:00"), ("2026-03-08", "-07:00")):    # DST days: local 08:00 + 15 min
        assert n.maybe_digest(ts(day + "T08:00:00" + off), GOOD, pending) is False
        assert n.maybe_digest(ts(day + "T08:14:59" + off), GOOD, pending) is False
        assert n.maybe_digest(ts(day + "T08:15:00" + off), GOOD, pending) is True    # it goes without the rest
        assert n.maybe_digest(ts(day + "T08:16:00" + off), GOOD, EXTRAS) is False    # once a day
    assert len(ntfy.posts) == 2
    assert n.maybe_digest(ts("2026-11-02T08:03:00-08:00"), GOOD, pending) is False
    assert n.maybe_digest(ts("2026-11-02T08:04:00-08:00"), GOOD, EXTRAS) is True    # the look finished at 08:04
    assert n.maybe_digest(ts("2026-11-03T08:00:00-08:00"), GOOD) is True    # no extras: no wait


def test_digest_sections_order_and_8_line_cap(ntfy):
    extras = dict(EXTRAS, look_lines=["%s: line %d" % (h, i) for h in ("hub", "vps", "web1", "gpu1")
                                      for i in range(3)][:11],
                  inbox_lines=["confirm the prune: both repos were pruned on Sunday"], needs_claude=2,
                  quiet={"capture": 4, "hog": 1})
    _, body = digest_text(STATUS, {}, 0, PAGE, extras=extras)
    lines = body.splitlines()
    look = lines.index("Daily look:")
    assert lines[:look] == ["warn gpu1: daily update failed at agent-runner (ops)",
                            "note hub: reboot pending (kernel 7.0)", "note vps: something else"]
    assert lines[look + 1:look + 9] == extras["look_lines"][:8] and lines[look + 9] == "… 3 more on the page"
    assert lines[look + 10:look + 15] == ["Inbox:", "confirm the prune: both repos were pruned on Sunday",
                                          "Needs Claude Code: 2 notes",
                                          "the model kept 4 captures and 1 hog alert quiet: https://page/#cases",
                                          "Pushed in the last 24 h: 0 (0 resolved), held 0, failed 0"]
    _, body = digest_text(GOOD, {}, 0, PAGE, extras=dict(EXTRAS, needs_claude=1))
    assert "Needs Claude Code: 1 note" in body.splitlines() and "Daily look:" not in body and "Inbox:" not in body


def test_digest_trims_cleared_then_look_then_inbox_then_findings(ntfy):
    many = dict(STATUS, findings=[{"tool": "t", "host": "h", "key": "k%d" % i, "level": "warn", "text": "f" * 250}
                                  for i in range(8)])
    cleared = [{"level": "warn", "host": "h", "text": "c" * 190, "first_seen": T - 600, "closed": T}
               for _ in range(20)]
    extras = dict(EXTRAS, look_lines=["vps: " + "l" * 290] * 8, inbox_lines=["note: " + "i" * 190] * 4)
    _, body = digest_text(many, {}, 0, PAGE, cleared=cleared, extras=extras)
    assert len(body.encode()) <= BODY_MAX
    lines = body.splitlines()
    assert sum(l.startswith("warn h: f") for l in lines) == 8 and sum(l.startswith("note: ") for l in lines) == 4
    assert not any(l.startswith("warn h: c") for l in lines)    # the cleared lines went first
    shown = sum(l.startswith("vps: ") for l in lines)
    assert 0 < shown < 8 and "… %d more on the page" % (8 - shown) in lines


@pytest.mark.parametrize("wide", [80, 400])    # a look's line: all eight fit once some notes went; not even with none left
def test_digest_trims_plain_notes_before_what_a_person_can_act_on(wide):
    """A morning's digest held 13 plain notes and three lines of the look, with 16 more on the page."""
    warns = [{"tool": "t", "host": "web1", "key": "w%d" % i, "level": level, "text": "u%d failed" % i}
             for i, level in enumerate(("warn", "fail", "warn"))]
    plain = [{"tool": "t", "host": "hub", "key": "n%d" % i, "level": "note", "text": "%d " % i + "n" * 200}
             for i in range(13)]
    extras = dict(EXTRAS, look_lines=["vps: " + "l" * (wide - 5)] * 8, inbox_lines=["asked: " + "i" * 190] * 3,
                  suggestion_lines=["idea: " + "s" * 190] * 3)
    cleared = [{"level": "warn", "host": "h9", "text": "over", "first_seen": T - 600, "closed": T}]
    _, body = digest_text(dict(STATUS, findings=plain + warns), {}, 0, PAGE, cleared=cleared, extras=extras)
    assert len(body.encode()) <= BODY_MAX and "warn h9: over" not in body    # what is over still goes first
    lines = body.splitlines()
    assert lines[:3] == ["fail web1: u1 failed", "warn web1: u0 failed", "warn web1: u2 failed"]
    kept = sum(l.startswith("note hub: ") for l in lines)
    assert lines[3 + kept] == "... and %d more notes on the page" % (13 - kept)    # still true: each hidden one is counted
    look = sum(l.startswith("vps: ") for l in lines)
    assert (0 < kept < 13 and look == 8) if wide == 80 else (kept == 0 and 0 < look < 8), (kept, look)
    assert sum(l.startswith("asked: ") for l in lines) == sum(l.startswith("idea: ") for l in lines) == 3


@pytest.mark.parametrize("level,words", [("note", "more notes"), ("warn", "more")])
def test_digest_says_when_only_notes_were_cut(level, words):
    """Under the warnings, "14 more on the page" read as 14 more warnings when only notes were left out."""
    findings = [{"tool": "t", "host": "h", "key": "w", "level": "warn", "text": "first"}]
    findings += [{"tool": "t", "host": "h", "key": "k%d" % i, "level": level, "text": "x" * 300} for i in range(30)]
    _, body = digest_text(dict(STATUS, findings=findings), {}, 0, PAGE)
    lines = body.splitlines()
    shown = sum(l.startswith(("warn h: ", "note h: ")) for l in lines)
    assert 1 < shown < 31 and lines[shown] == "... and %d %s on the page" % (31 - shown, words)


def test_digest_counts_quiet_captures_and_hogs_with_link(ntfy, store):
    OWL = dict(GOOD, triage_name="owl")    # the name as written, never capitalised
    for quiet, want in (({"capture": 4, "hog": 1}, "owl kept 4 captures and 1 hog alert quiet: https://page/#cases"),
                        ({"capture": 1, "hog": 0}, "owl kept 1 capture quiet: https://page/#cases"),
                        ({"capture": 0, "hog": 3}, "owl kept 3 hog alerts quiet: https://page/#cases")):
        assert want in digest_text(OWL, {}, 0, PAGE, extras=dict(EXTRAS, quiet=quiet))[1].splitlines()
    assert "owl kept" not in digest_text(OWL, {}, 0, PAGE, extras=EXTRAS)[1]
    n = make(store, ntfy)
    assert n.maybe_digest(T, OWL, dict(EXTRAS, quiet={"capture": 2, "hog": 0})) is True
    assert "owl kept 2 captures quiet: https://page/#cases" in ntfy.posts[-1][2]


def test_digest_quiet_line_uses_the_triage_name():
    assert quiet_line({"capture": 2}, PAGE, "the model") == "the model kept 2 captures quiet: https://page/#cases"
    assert quiet_line({"hog": 1}, "", "owl") == "owl kept 1 hog alert quiet"
    assert quiet_line({}, PAGE, "owl") is None
    assert "the model kept 2 captures quiet" in digest_text(GOOD, {}, 0, PAGE, extras=dict(EXTRAS, quiet={"capture": 2}))[1]


def test_daily_cap_never_holds_a_security_push(ntfy, store, monkeypatch):
    monkeypatch.setattr(notify, "DAILY_CAP", 3)
    n = make(store, ntfy)
    for i in range(3):
        store.queue_push("fail", "h%d" % i, "b", 4, T + i * 700)
        n.pump(T + i * 700)
    assert len(ntfy.posts) == 3
    store.queue_push("security", "new port", "b", 4, T + 3000, security=True)
    store.queue_push("fail", "plain", "b", 4, T + 3000)
    n.pump(T + 3000)
    assert [p[1]["Title"] for p in ntfy.posts][3:] == ["new port"]
    assert statuses_of(store)[3:] == ["sent", "held", "queued"]    # and the line that says so
    assert store.sent_since(T) == 4    # the security push still counts toward the day's total


# -- the safe list's sections ----------------------------------------------------------------------------------

FIXED = "vps: Restart app.service at 07:14 (app.service failed at 07:12)"
PAUSED = "web1: Restart demo.service: paused since Oct 31 03:10 (auto-fix failed: Restart demo.service (exit 1))"


def test_digest_lists_fixed_automatically_and_leaves_them_out_of_cleared(ntfy, store):
    n = make(store, ntfy)
    fixed = cleared_row(store, "vps", "app.service failed", T - 2880, T - 2400)
    cleared_row(store, "hub", "disk at 91%", T - 7200, T - 3600)
    extras = dict(EXTRAS, inbox_lines=["confirm the prune: done"], needs_claude=1, autofix_lines=[FIXED],
                  paused_lines=[PAUSED], autofixed_findings=[fixed])
    assert n.maybe_digest(T, STATUS, extras) is True
    lines = ntfy.posts[-1][2].splitlines()
    inbox = lines.index("Inbox:")
    assert lines[inbox:inbox + 7] == ["Inbox:", "confirm the prune: done", "Fixed automatically:", FIXED,
                                      "Auto-fix paused:", PAUSED, "Needs Claude Code: 1 note"]
    at = lines.index("Cleared since the last digest:")
    assert lines[at + 1].startswith("warn hub: disk at 91%") and lines[at + 2].startswith("Pushed in the last 24 h")
    assert not any(l.startswith("warn vps: app.service failed") for l in lines)    # not counted twice
    _, body = digest_text(GOOD, {}, 0, PAGE, extras=EXTRAS)
    assert "Fixed automatically:" not in body and "Auto-fix paused:" not in body


def test_paused_lines_survive_the_size_cut():
    many = dict(STATUS, findings=[{"tool": "t", "host": "h", "key": "k%d" % i, "level": "warn", "text": "f" * 250}
                                  for i in range(12)])
    cleared = [{"level": "warn", "host": "h", "text": "c" * 190, "first_seen": T - 600, "closed": T}
               for _ in range(20)]
    paused = ["web1: Restart u%d.service: paused since Oct 31 03:10 (%s)" % (i, "p" * 150) for i in range(5)]
    extras = dict(EXTRAS, look_lines=["vps: " + "l" * 290] * 8, inbox_lines=["note: " + "i" * 190] * 4,
                  autofix_lines=["vps: " + "x" * 250] * 6, paused_lines=paused)
    _, body = digest_text(many, {}, 0, PAGE, cleared=cleared, extras=extras)
    assert len(body.encode()) <= BODY_MAX
    lines = body.splitlines()
    at = lines.index("Auto-fix paused:")
    assert lines[at + 1:at + 6] == paused    # never cut
    # the order things go: cleared, look, fixed, inbox, then the open findings
    assert not any(l.startswith("warn h: c") for l in lines) and not any(l.startswith("vps: l") for l in lines)
    assert not any(l.startswith("vps: x") for l in lines)
    assert sum(l.startswith("note: ") for l in lines) <= 4
    assert sum(l.startswith("warn h: f") for l in lines) > 0
    lighter = dict(extras, inbox_lines=["note: i"], look_lines=[])
    _, body = digest_text(STATUS, {}, 0, PAGE, cleared=cleared, extras=lighter)
    lines = body.splitlines()
    shown = sum(l.startswith("vps: x") for l in lines)
    assert shown == 6 and "note: i" in lines    # the fixed lines go only after the cleared and look lines


def test_a_cut_fixed_line_leaves_its_finding_in_cleared():
    """The size cut empties "Fixed automatically" (cleared goes first, then look, then fixed): a finding whose fixed line
    is gone stays counted in "Cleared", and one whose line is shown does not."""
    fixed = ["vps: Restart u%d.service at 07:14 (%s)" % (i, "x" * 250) for i in range(16)]
    rows = [{"id": 100 + i, "level": "warn", "host": "vps", "text": "u%d down" % i, "first_seen": T - 600,
             "closed": T} for i in range(16)]
    ids = [100 + i for i in range(16)]
    extras = dict(EXTRAS, autofix_lines=fixed, autofixed_findings=ids)
    _, body = digest_text(GOOD, {}, 0, PAGE, cleared=rows, extras=extras)
    lines = body.splitlines()
    assert len(body.encode()) <= BODY_MAX
    shown = sum(l.startswith("vps: Restart u") for l in lines)
    assert 0 < shown < 16 and "… %d more on the page" % (16 - shown) in lines    # some fixed lines were cut
    cleared = lines[lines.index("Cleared since the last digest:") + 1:]
    assert cleared[0] == "… %d more" % (16 - shown)    # exactly the cut ones, none of the shown
    # nothing is cut: every fixed line is shown, so no finding is also cleared
    _, body = digest_text(GOOD, {}, 0, PAGE, cleared=rows[:2], extras=dict(
        extras, autofix_lines=fixed[:2], autofixed_findings=[100, 101]))
    assert "Cleared since the last digest:" not in body


def test_fixed_lines_go_before_the_inbox_lines():
    st = dict(STATUS, findings=[])
    ex = dict(EXTRAS, inbox_lines=["note: " + "i" * 290] * 8, autofix_lines=["vps: " + "x" * 290] * 8)
    _, body = digest_text(st, {}, 0, PAGE, cleared=[], extras=ex)
    lines = body.splitlines()
    assert len(body.encode()) <= BODY_MAX
    assert sum(l.startswith("note: ") for l in lines) == 8
    assert 0 < sum(l.startswith("vps: x") for l in lines) < 8


def test_attempt_sends_exactly_shown_body(store):
    sent = []
    config = Config(ntfy_url="https://ntfy/hk", page_url=PAGE, tokens={"vps": "known-event-token-1"})
    known = config.secrets()

    def send(url, title, body, priority, click, actions=None):
        sent.append(body)
    raw = "\ud83d {{ok:span}} known-event-token-1 --token=" + "abcd" + "1234efgh"
    n = Notifier(store, config, send=send)
    pid = store.queue_push("fail", "t", "stored", 4, T)
    assert n._attempt(notify._row(pid, "fail", "t", raw, 4), T) is True
    assert sent == [notify.shown_body(raw, known)]
    assert notify.shown_body(raw, known) == "� span [redacted] --token=[redacted]"



def written_out(c):
    """A character of blocks.BIDI as every client writes it out (bidi_escaped)."""
    return chr(92) + ("U%08x" % ord(c) if ord(c) > 0xFFFF else "u%04x" % ord(c))


KEY_ID = "AKIA" + "QX7V2MZK4PLN8RTB"    # made up, the shape of an access key id: a pattern of the redaction finds it
LS, RLO, TAG = chr(0x2028), chr(0x202E), chr(0xE0041)


def fake_sender(store):
    sent = []
    config = Config(ntfy_url="https://ntfy/hk", page_url=PAGE, timezone="UTC")
    return Notifier(store, config, send=lambda url, title, body, priority, click, actions=None:
                    sent.append((title, body, [a["label"] for a in actions or ()]))), sent


def test_a_push_writes_out_every_bidi_character_after_the_redaction(store):
    from hkcore.blocks import _BIDI_CHARS
    members = [chr(c) for c in range(0x110000) if _BIDI_CHARS.fullmatch(chr(c))]
    n, sent = fake_sender(store)
    pid = store.queue_push("fail", "t", "b", 4, T)
    for c in members:
        actions = json.dumps([{"label": "L" + c + "z", "url": PAGE}])
        assert n._attempt(notify._row(pid, "fail", "t" + c + "x", "b" + c + "y\nz", 4, actions=actions), T) is True
        one = " " if c in (LS, chr(0x2029)) else written_out(c)    # a title and a label are one line: a separator a space
        assert sent.pop() == ("t%sx" % one, "b%sy\nz" % written_out(c), ["L%sz" % one]), hex(ord(c))
    # written out before the patterns read the text, the escape's last hex digit would join the token, which would show
    for c in (LS, TAG):
        actions = json.dumps([{"label": "x" + c + KEY_ID, "url": PAGE}])
        n._attempt(notify._row(pid, "fail", "seen" + c + KEY_ID, "seen" + c + KEY_ID, 4, actions=actions), T)
        title, body, labels = sent.pop()
        assert KEY_ID[4:12] not in title + body + labels[0] and "[redacted]" in body, (title, body, labels)


def test_a_summary_and_the_digest_write_out_bidi_characters_in_their_lines_a_separator_a_space(store):
    n, sent = fake_sender(store)
    odd = "a" + RLO + "b" + LS + "c" + TAG
    for i in range(6):
        store.queue_push("fail", "host%d: %s%s" % (i, odd, KEY_ID), "b", 4, T)
    n.pump(T)
    n.pump(T + WINDOW_S + 1)
    title, body, _ = sent[-1]
    assert title == "housekeepd: 2 more alerts"
    shown = "a%sb c%s[redacted]" % (written_out(RLO), written_out(TAG))    # one line: the separator a space
    assert body.splitlines() == ["host4: " + shown, "host5: " + shown]
    status = {"verdict": {"text": "1 thing needs you", "need_you": 1, "notes": 0},
              "findings": [{"tool": "x", "host": "hub", "key": "k", "level": "warn", "text": odd + KEY_ID}]}
    assert n.maybe_digest(T + WINDOW_S + 2, status) is True
    body = sent[-1][1]
    assert "warn hub: " + shown in body.splitlines() and KEY_ID[4:12] not in body

def test_digest_has_one_line_per_tool_off_and_never_cuts_them():
    many = dict(STATUS, findings=[{"tool": "t", "host": "h", "key": "k%d" % i, "level": "warn", "text": "f" * 250}
                                  for i in range(30)])
    off = [{"name": "tool%d" % i, "why": "because %d" % i, "since": T} for i in range(5)]
    _, body = digest_text({**many, "tools_off": off}, {}, 0, PAGE, zone=VPS)
    assert len(body.encode()) <= BODY_MAX
    lines = body.splitlines()
    for i in range(5):
        assert "Off: tool%d: because %d (since 2026-11-01)" % (i, i) in lines
    _, late = digest_text({**GOOD, "tools_off": [{"name": "a", "why": "b\nc", "since": ts("2026-11-02 03:00")}]},
                          {}, 0, PAGE)
    assert "Off: a: b c (since 2026-11-02)" in late.splitlines()
    assert "Off:" not in digest_text(GOOD, {}, 0, PAGE)[1]


def test_monday_digest_names_agent_tools_and_other_days_dont():
    line = "Only on this machine: a, b"
    _, body = digest_text(GOOD, {}, 0, PAGE, extras={"agent_tools_line": line})
    assert line in body
    assert "Only on this machine" not in digest_text(GOOD, {}, 0, PAGE, extras={"agent_tools_line": ""})[1]


# -- the digest: what the scout filed, what it looked at, what is new on the hosts ------------------------

def test_digest_order_of_new_sections():
    extras = dict(EXTRAS, inbox_lines=["asked: answered"], suggestion_lines=["an idea", "another"], suggestions_more=2,
                  host_lines=["vps: unit mailer.service", "… 1 more"], autofix_lines=["vps: fixed a thing"],
                  scout_line="Scout: read the feeds", tasks_line="Tasks: 3 waiting")
    lines = digest_text(GOOD, {}, 0, PAGE, extras=extras)[1].splitlines()
    assert lines[:13] == ["Inbox:", "asked: answered", "Suggestions:", "an idea", "another", "2 more waiting",
                          "New on hosts:", "vps: unit mailer.service", "… 1 more", "Fixed automatically:",
                          "vps: fixed a thing", "Scout: read the feeds", "Tasks: 3 waiting"]


def test_digest_with_nothing_new_has_no_new_sections():
    body = digest_text(GOOD, {}, 0, PAGE, extras=dict(EXTRAS, suggestion_lines=[], suggestions_more=0, host_lines=[],
                                                      scout_line="", tasks_line=""))[1]
    assert "Suggestions:" not in body and "New on hosts:" not in body and "Scout" not in body and "Tasks" not in body


def test_digest_with_only_older_suggestions_says_how_many_wait():
    lines = digest_text(GOOD, {}, 0, PAGE, extras=dict(EXTRAS, suggestions_more=4))[1].splitlines()
    assert lines[:2] == ["Suggestions:", "4 waiting"]


def over_budget(**extra):
    many = dict(STATUS, findings=[{"tool": "t", "host": "h", "key": "k%d" % i, "level": "warn", "text": "f" * 250}
                                  for i in range(8)])
    extras = dict(EXTRAS, inbox_lines=["note: " + "i" * 190] * 4, scout_line="Scout: read the feeds",
                  tasks_line="Tasks: 3 waiting", **extra)
    _, body = digest_text(many, {}, 0, PAGE, extras=extras)
    assert len(body.encode()) <= BODY_MAX
    return body.splitlines()


def test_a_suggestions_line_is_cut_before_a_problems():
    lines = over_budget(suggestion_lines=["idea: " + "s" * 290] * 8, suggestions_more=2)
    shown = sum(l.startswith("idea: ") for l in lines)
    assert 0 < shown < 8 and "… %d more on the page" % (8 - shown) in lines and "2 more waiting" in lines
    assert sum(l.startswith("warn h: f") for l in lines) == 8 and sum(l.startswith("note: ") for l in lines) == 4
    assert "Scout: read the feeds" in lines and "Tasks: 3 waiting" in lines


def test_host_lines_are_cut_before_suggestions_and_after_the_fixed_ones():
    lines = over_budget(suggestion_lines=["idea: " + "s" * 190] * 3, autofix_lines=["vps: " + "x" * 290] * 2,
                        host_lines=["hub: unit " + "u" * 290] * 8 + ["… 4 more"])
    assert not any(l.startswith("vps: ") for l in lines)
    assert sum(l.startswith("idea: ") for l in lines) == 3
    shown = sum(l.startswith("hub: unit ") for l in lines)
    assert shown < 8 and "… more in hk inventory --changes 1d" in lines    # its count left with the line that said it


def test_the_scout_and_tasks_lines_are_whole():
    scout, tasks = "Scout: " + "\u6f22" * 400, "Tasks: " + "\U0001f600" * 400
    body = digest_text(GOOD, {}, 0, PAGE, known=(), extras=dict(EXTRAS, scout_line=scout, tasks_line=tasks))[1]
    assert scout in body.splitlines() and tasks in body.splitlines()


def test_every_digest_line_is_whole_when_the_body_fits():
    long = "w" * 400
    status = {**GOOD, "findings": [{"tool": "t", "host": "h", "key": "k", "level": "warn", "text": long}],
              "tools_off": [{"name": "t2", "why": "o" * 400, "since": T}]}
    extras = dict(EXTRAS, autofix_lines=["vps: " + "x" * 400], paused_lines=["hub: " + "p" * 400],
                  suggestion_lines=["idea: " + "s" * 400], host_lines=["hub: unit " + "u" * 400])
    cleared = [{"level": "warn", "host": "h9", "text": "c" * 400, "first_seen": T - 7200, "closed": T - 3600}]
    _, body = digest_text(status, {}, 0, PAGE, cleared=cleared, zone=VPS, extras=extras)
    assert len(body.encode()) <= BODY_MAX
    for whole in ("warn h: " + long, "vps: " + "x" * 400, "hub: " + "p" * 400, "idea: " + "s" * 400,
                  "hub: unit " + "u" * 400, "Off: t2: %s (since 2026-11-01)" % ("o" * 400), "warn h9: " + "c" * 400):
        assert any(line.startswith(whole) for line in body.splitlines()), whole[:20]


def test_over_budget_every_line_is_whole_or_gone():
    lines = over_budget(suggestion_lines=["idea %d: " % i + "s" * 590 for i in range(6)], suggestions_more=0)
    for line in lines:
        if line.startswith("idea "):
            assert line.endswith("s" * 590)    # never cut mid-word
        if line.startswith("warn h: "):
            assert line == "warn h: " + "f" * 250
    shown = sum(l.startswith("idea ") for l in lines)
    assert shown < 6 and "… %d more on the page" % (6 - shown) in lines


def test_a_body_still_over_the_limit_ends_in_a_mark(ntfy):
    send_ntfy(ntfy.url, "digest", "line\n" * 1250, 3, "")    # 6,250 bytes of lines no digest drops
    body = ntfy.posts[0][2]
    assert len(body.encode()) <= BODY_MAX and body.endswith("…")


def test_scout_line_is_scrubbed():
    extras = dict(EXTRAS, scout_line="Scout: found hunter-pass-77 in\na file", tasks_line="Tasks: 1 waiting",
                  suggestion_lines=["left hunter-pass-77 in a unit"], host_lines=["vps: unit hunter-pass-77.service"])
    body = digest_text(GOOD, {}, 0, PAGE, known=("hunter-pass-77",), extras=extras)[1]
    assert "hunter-pass-77" not in body
    [line] = [l for l in body.splitlines() if l.startswith("Scout: ")]
    assert line.startswith("Scout: found ") and line.endswith(" in a file")    # one line, in the digest's own form


def test_cut_marked_cuts_inside_the_limit_and_says_so():
    assert notify.cut_marked("short", 10) == "short"
    cut = notify.cut_marked("é" * 100, 21)    # 2 bytes each
    assert cut.endswith("…") and len(cut.encode()) <= 21 and cut.startswith("éé")
    assert notify.cut_marked("abc", 2) == "" and notify.cut_marked("abcdef", 3) == "…"
    assert notify.cut_marked("the disk stalled again", 16) == "the disk…"    # at a word, when one ends in its second half
    assert notify.cut_marked("a " + "b" * 30, 16) == "a " + "b" * 11 + "…"


def test_digest_inbox_and_look_lines_are_not_cut_at_300():
    line = "note: " + "i" * 600
    extras = dict(EXTRAS, inbox_lines=[line], look_lines=["vps: " + "l" * 600])
    _, body = digest_text(STATUS, {}, 0, PAGE, extras=extras)
    assert line in body and "vps: " + "l" * 600 in body


def test_every_line_of_what_the_looks_say_needs_you_leads_a_full_digest():
    """Nothing a look says pushes, so the digest's cap on the looks' own lines is none for these: all of them, first,
    above what Claude waits on, however full the body."""
    first = ["host%d: needs you: item %d" % (n, n) for n in range(12)]
    waits = ["hub: Claude is waiting: Which disk should go first?"]
    status = {"verdict": {"text": "60 things need you", "need_you": 60, "notes": 0},
              "findings": [{"tool": "t", "host": "vps", "key": str(i), "level": "warn", "text": "x" * 200} for i in range(60)]}
    body = digest_text(status, {}, 0, PAGE, extras=dict(EXTRAS, look_first=first, prompt_lines=waits))[1]
    assert body.splitlines()[:14] == first + ["Claude waits for your answer:"] + waits
    assert "more on the page" in body and len(body.encode()) <= BODY_MAX


def test_what_claude_waits_on_leads_the_digest_and_is_never_cut():
    waits = ["hub: Claude is waiting: Which disk should go first?", "vps: Claude wants to run on hub: systemctl restart x"]
    status = {"verdict": {"text": "60 things need you", "need_you": 60, "notes": 0},
              "findings": [{"tool": "t", "host": "vps", "key": str(i), "level": "warn", "text": "x" * 200} for i in range(60)]}
    body = digest_text(status, {}, 0, PAGE, extras=dict(EXTRAS, prompt_lines=waits))[1]
    assert body.splitlines()[:3] == ["Claude waits for your answer:"] + waits
    assert "more on the page" in body and len(body.encode()) <= BODY_MAX
    assert "Claude waits" not in digest_text(GOOD, {}, 0, PAGE, extras=dict(EXTRAS, prompt_lines=[]))[1]

"""hkcore.llm against FakeLLM: never a real model."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import threading
import time

import pytest

from hkcore.llm import ANSWER_MAX, LLM, LLMError
from hk_testlib import FakeLLM

KEY = "k-" + "s3cr3t" * 4
OK = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"    # no length: the answer ends with the connection


def test_chat_sends_key_effort_and_returns_content(fake_llm):
    fake_llm.replies = ["hello"]
    g = LLM(fake_llm.url, KEY, "m1", timeout=5)
    assert g.chat([{"role": "user", "content": "hi"}], effort="low") == "hello"
    method, path, headers, body = fake_llm.requests[-1]
    assert (method, path) == ("POST", "/v1/chat/completions")
    assert headers["Authorization"] == "Bearer " + KEY
    assert json.loads(body) == {"model": "m1", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 32768,
                                "temperature": 0.2, "reasoning_effort": "low", "stream": False}


def test_the_operators_own_fields_go_with_every_chat_and_win_over_all_but_what_the_client_depends_on(fake_llm):
    fake_llm.replies = ["a", "b", {"choices": [{"message": {"content": "{"}, "finish_reason": "length"}]}]
    own = {"cache_persist": False, "options": {"n": 1}, "temperature": 1, "max_tokens": 100, "reasoning_effort": "high"}
    g = LLM(fake_llm.url, KEY, "m1", timeout=5, extra={**own, "stream": True, "model": "other", "messages": []})
    asked = [{"role": "user", "content": "hi"}]
    assert g.chat(asked, effort="low") == "a" and g.chat(asked, effort="low") == "b"
    assert fake_llm.bodies() == [{**own, "model": "m1", "messages": asked, "stream": False}] * 2
    with pytest.raises(LLMError, match=r"the token limit \(100 tokens\)"):    # the limit that was sent
        g.chat(asked, effort="low")


def test_model_from_models_when_unset(fake_llm):
    fake_llm.models = ["first", "second"]
    fake_llm.replies = ["a", "b"]
    g = LLM(fake_llm.url + "/", KEY, timeout=5)
    assert g.model_id() == "first"
    g.chat([], effort="medium")
    g.chat([], effort="medium")
    assert [b["model"] for b in fake_llm.bodies()] == ["first", "first"]


def test_a_model_served_under_a_new_name_is_the_one_the_next_chat_names(fake_llm):
    """The server's model was swapped while the daemon ran. The name was asked once and kept until then: every chat named
    the old model, the server refused it, and triage stood still until the daemon was restarted."""
    fake_llm.models = ["old"]
    fake_llm.replies = ["a", "b"]
    g = LLM(fake_llm.url, KEY, timeout=5)
    g.chat([], effort="low")
    fake_llm.models = ["new"]
    g.chat([], effort="low")
    assert [b["model"] for b in fake_llm.bodies()] == ["old", "new"]


def test_a_configured_model_is_never_asked_for(fake_llm):
    fake_llm.replies = ["a"]
    LLM(fake_llm.url, KEY, "m1", timeout=5).chat([], effort="low")
    assert [r[1] for r in fake_llm.requests] == ["/v1/chat/completions"]


def test_the_question_of_the_models_name_and_the_chat_share_one_limit(fake_llm, monkeypatch):
    """What the first took is gone from the second's time, so a chat ends when the triage says it must."""
    g = LLM(fake_llm.url, KEY, timeout=0.5)
    monkeypatch.setattr(g, "model_id", lambda: time.sleep(0.6) or "m")
    fake_llm.replies = ["a"]
    with pytest.raises(LLMError) as e:
        g.chat([], effort="low")
    assert e.value.reason == "timeout"


def test_alive(fake_llm):
    assert LLM(fake_llm.url, KEY, timeout=5).alive()
    fake_llm.models = ("status", 503)
    assert not LLM(fake_llm.url, KEY, timeout=5).alive()
    fake_llm.models = ["m" * 1000] * 2000    # a model list over the cap: the server answers
    assert LLM(fake_llm.url, KEY, timeout=5).alive()


def test_hung_model_times_out_per_request(fake_llm):
    fake_llm.replies = [("hang", 5)]
    g = LLM(fake_llm.url, KEY, "m", timeout=0.5)
    started = time.monotonic()
    with pytest.raises(LLMError) as e:
        g.chat([], effort="low")
    assert e.value.reason == "timeout" and time.monotonic() - started < 2


def test_http_error_and_unreachable_reasons(fake_llm):
    fake_llm.replies = [("status", 500)]
    with pytest.raises(LLMError) as e:
        LLM(fake_llm.url, KEY, "m", timeout=5).chat([], effort="low")
    assert e.value.reason == "http 500"
    with socket.socket() as s:    # bound, not listening: it refuses connects and holds the port from parallel tests
        s.bind(("127.0.0.1", 0))
        with pytest.raises(LLMError) as e:
            LLM("http://127.0.0.1:%d/v1" % s.getsockname()[1], KEY, "m", timeout=5).chat([], effort="low")
    assert e.value.reason == "unreachable"


@pytest.mark.parametrize("answer", ["not json", '{"choices": []}', '{"choices": [{"message": {"content": null}}]}'])
def test_bad_answers(fake_llm, answer):
    fake_llm.replies = [("raw", [OK, answer.encode()])]
    with pytest.raises(LLMError) as e:
        LLM(fake_llm.url, KEY, "m", timeout=5).chat([], effort="low")
    assert e.value.reason == "bad answer"


def test_redirect_is_refused_and_key_never_in_errors(fake_llm):
    other = FakeLLM().start()
    try:
        fake_llm.replies = [("redirect", other.url + "/chat/completions")]
        g = LLM(fake_llm.url, KEY, "m", timeout=5)
        with pytest.raises(LLMError) as e:
            g.chat([], effort="low")
        assert e.value.reason == "http 302"
        assert other.requests == []    # never followed
        assert KEY not in str(e.value) and KEY not in repr(e.value) and KEY not in repr(g)
        assert e.value.__cause__ is None and e.value.__context__ is None
    finally:
        other.stop()


class _Proxy(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        self.hits = []
        super().__init__(("127.0.0.1", 0), _ProxyHandler)


class _ProxyHandler(BaseHTTPRequestHandler):
    def _any(self):
        self.server.hits.append(self.path)
        self.send_response(500)
        self.end_headers()

    do_GET = do_POST = _any

    def log_message(self, *a):
        pass


def test_no_proxy_even_with_http_proxy_env(fake_llm, monkeypatch):
    proxy = _Proxy()
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    try:
        url = "http://127.0.0.1:%d" % proxy.server_port
        for name in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
            monkeypatch.setenv(name, url)
        monkeypatch.delenv("no_proxy", raising=False)
        monkeypatch.delenv("NO_PROXY", raising=False)
        fake_llm.replies = ["direct"]
        assert LLM(fake_llm.url, KEY, "m", timeout=5).chat([], effort="low") == "direct"
        assert proxy.hits == []
    finally:
        proxy.shutdown()
        proxy.server_close()


@pytest.mark.parametrize("url", ["gpu1/v1", "", "ftp//x"])
def test_a_bad_url_is_unreachable_not_a_crash(url):
    g = LLM(url, KEY, "m", timeout=1)
    assert g.alive() is False
    with pytest.raises(LLMError) as e:
        g.chat([], effort="low")
    assert e.value.reason == "unreachable"


@pytest.mark.parametrize("url", ["http:/127.0.0.1:8080/v1", "http:///v1", "https:///v1", "http://:80/v1"])
def test_a_url_with_no_host_connects_nowhere(monkeypatch, url):
    dialled = []

    def dial(address, *args, **kwargs):    # http.client's own connect: with no host it would be this machine
        dialled.append(address)
        raise OSError("not in this test")
    monkeypatch.setattr(socket, "create_connection", dial)
    with pytest.raises(LLMError) as e:
        LLM(url, KEY, "m", timeout=1).chat([], effort="low")
    assert e.value.reason == "unreachable" and dialled == []


def test_a_deeply_nested_answer_is_a_bad_answer(fake_llm):
    fake_llm.replies = [("raw", [OK, b"[" * 200000 + b"]" * 200000])]
    with pytest.raises(LLMError) as e:
        LLM(fake_llm.url, KEY, "m", timeout=5).chat([], effort="low")
    assert e.value.reason == "bad answer"


def _of_size(size):
    """A good answer of exactly `size` bytes, its content all "x"."""
    empty = len(json.dumps(_answer("")))
    return json.dumps(_answer("x" * (size - empty))).encode()


def test_an_answer_up_to_the_cap_is_read_and_one_over_it_is_refused(fake_llm):
    whole, over = _of_size(ANSWER_MAX), _of_size(ANSWER_MAX + 1)
    fake_llm.replies = [("raw", [OK, whole]), ("raw", [OK, over]), ("raw", [OK] + [b"x" * 65536] * 1024)]
    g = LLM(fake_llm.url, KEY, "m", timeout=30)
    assert g.chat([], effort="low") == json.loads(whole)["choices"][0]["message"]["content"]
    for _ in range(2):    # one byte over, then 64 MiB of it
        with pytest.raises(LLMError) as e:
            g.chat([], effort="low")
        assert e.value.reason == "answer over 1 MiB"


def _slowly(first, piece):
    """`first`, then `piece` every 0.05 s for 20 s at most: each wait is short, the answer never ends in time."""
    yield first
    for _ in range(400):
        time.sleep(0.05)
        yield piece


@pytest.mark.parametrize("first,piece", [
    (OK, b"x"), (b"HTTP/1.1 200 OK\r\nX-Pad: ", b"x"), (b"HTTP/1.1 200 OK\r\n", b"X-Pad: x\r\n"),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", b"0")],
    ids=["body", "a header", "headers", "a chunk's size"])
def test_the_limit_is_on_the_whole_request_however_slowly_the_answer_comes(fake_llm, first, piece):
    fake_llm.replies = [("raw", _slowly(first, piece))]
    started = time.monotonic()
    with pytest.raises(LLMError) as e:
        LLM(fake_llm.url, KEY, "m", timeout=0.5).chat([], effort="low")
    # the limit is 0.5 s and the server goes on for 20: 10 is far from both, whatever the load
    assert e.value.reason == "timeout" and time.monotonic() - started < 10


def test_an_answer_in_chunks_is_read_whole(fake_llm):
    body = json.dumps(_answer("hello")).encode()
    pieces = [b"%x\r\n%s\r\n" % (len(p), p) for p in (body[:7], body[7:])]
    fake_llm.replies = [("raw", [b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", *pieces, b"0\r\n\r\n"])]
    assert LLM(fake_llm.url, KEY, "m", timeout=5).chat([], effort="low") == "hello"


def test_a_requests_timer_ends_with_it_and_never_holds_a_stop_of_the_daemon(fake_llm):
    timers = []

    def seen():    # runs while the client waits for the answer
        timers.extend(t for t in threading.enumerate() if isinstance(t, threading.Timer))
        yield OK + json.dumps(_answer("hello")).encode()
    fake_llm.replies = [("raw", seen())]
    assert LLM(fake_llm.url, KEY, "m", timeout=600).chat([], effort="low") == "hello"
    assert timers and all(t.daemon for t in timers)    # Python joins every other thread at its exit
    for t in timers:
        t.join(10)    # cancelled with the answer: gone at once, not after 600 s
        assert not t.is_alive()


def _answer(content, **choice):
    return {"choices": [dict({"index": 0, "message": {"role": "assistant", "content": content}}, **choice)]}


@pytest.mark.parametrize("content", ['{"why": "x", "suggestions": [{"item": "a", "sugg', '{"why": "whole"}', "", None])
def test_a_reply_cut_at_the_limit_is_named(fake_llm, content):    # whatever the content: a reasoning cut leaves none
    fake_llm.replies = [_answer(content, finish_reason="length")]
    with pytest.raises(LLMError) as e:
        LLM(fake_llm.url, KEY, "m", timeout=5).chat([], effort="low")
    assert e.value.reason == "reply cut at the token limit (32768 tokens)"


def test_the_cut_names_the_limit_it_asked_for(fake_llm):
    fake_llm.replies = [_answer("x", finish_reason="length")]
    with pytest.raises(LLMError) as e:
        LLM(fake_llm.url, KEY, "m", timeout=5).chat([], effort="low", max_tokens=100)
    assert e.value.reason == "reply cut at the token limit (100 tokens)"


def test_a_long_reply_passes(fake_llm):
    text = "x" * 20480
    fake_llm.replies = [_answer(text, finish_reason="stop")]
    assert LLM(fake_llm.url, KEY, "m", timeout=5).chat([], effort="low") == text


def test_a_reply_with_no_finish_reason_passes(fake_llm):    # older servers
    fake_llm.replies = [_answer("hello"), _answer("hi", finish_reason=None)]
    g = LLM(fake_llm.url, KEY, "m", timeout=5)
    assert g.chat([], effort="low") == "hello" and g.chat([], effort="low") == "hi"


@pytest.mark.parametrize("answer", [{"choices": []}, {"choices": ["x"]}, {"choices": [{"finish_reason": "stop"}]},
                                    _answer(None, finish_reason="stop")])
def test_a_shapeless_answer_stays_a_bad_answer(fake_llm, answer):
    fake_llm.replies = [answer]
    with pytest.raises(LLMError) as e:
        LLM(fake_llm.url, KEY, "m", timeout=5).chat([], effort="low")
    assert e.value.reason == "bad answer"


def test_chat_asks_for_32768_by_default(fake_llm):
    fake_llm.replies = ["a", "b"]
    g = LLM(fake_llm.url, KEY, "m", timeout=5)
    g.chat([], effort="low")
    g.chat([], effort="low", max_tokens=100)
    assert [b["max_tokens"] for b in fake_llm.bodies()] == [32768, 100]

"""hkcore.llm against FakeLLM: never a real model."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import threading
import time

import pytest

from hkcore.llm import LLM, LLMError
from hk_testlib import FakeLLM

KEY = "k-" + "s3cr3t" * 4


def test_chat_sends_key_effort_and_returns_content(fake_llm):
    fake_llm.replies = ["hello"]
    g = LLM(fake_llm.url, KEY, "m1", timeout=5)
    assert g.chat([{"role": "user", "content": "hi"}], effort="low") == "hello"
    method, path, headers, body = fake_llm.requests[-1]
    assert (method, path) == ("POST", "/v1/chat/completions")
    assert headers["Authorization"] == "Bearer " + KEY
    assert json.loads(body) == {"model": "m1", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 32768,
                                "temperature": 0.2, "reasoning_effort": "low", "stream": False}


def test_model_from_models_when_unset(fake_llm):
    fake_llm.models = ["first", "second"]
    fake_llm.replies = ["a", "b"]
    g = LLM(fake_llm.url + "/", KEY, timeout=5)
    assert g.model_id() == "first"
    g.chat([], effort="medium")
    g.chat([], effort="medium")
    assert [b["model"] for b in fake_llm.bodies()] == ["first", "first"]
    assert sum(r[1] == "/v1/models" for r in fake_llm.requests) == 1    # asked once


def test_alive(fake_llm):
    assert LLM(fake_llm.url, KEY, timeout=5).alive()
    fake_llm.models = ("status", 503)
    assert not LLM(fake_llm.url, KEY, timeout=5).alive()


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
def test_bad_answers(fake_llm, answer, monkeypatch):
    g = LLM(fake_llm.url, KEY, "m", timeout=5)
    monkeypatch.setattr(g, "_opener", _Canned(answer.encode()))
    with pytest.raises(LLMError) as e:
        g.chat([], effort="low")
    assert e.value.reason == "bad answer"


class _Canned:
    def __init__(self, data):
        self.data = data

    def open(self, request, timeout):
        import io
        return _Resp(io.BytesIO(self.data))


class _Resp:
    def __init__(self, f):
        self.f = f

    def read(self, n):
        return self.f.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass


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
        assert e.value.__cause__ is None and e.value.__suppress_context__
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


def test_a_deeply_nested_answer_is_a_bad_answer(fake_llm, monkeypatch):
    g = LLM(fake_llm.url, KEY, "m", timeout=5)
    monkeypatch.setattr(g, "_opener", _Canned(b"[" * 200000 + b"]" * 200000))
    with pytest.raises(LLMError) as e:
        g.chat([], effort="low")
    assert e.value.reason == "bad answer"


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

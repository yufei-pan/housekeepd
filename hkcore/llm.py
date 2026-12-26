"""A small client for the triage model, any OpenAI-compatible chat API (docs/design.md, Triage).

http.client reads no proxy settings and follows no redirect (a 3xx is "http 302"), so the key goes to `url` and nowhere
else. The key never appears in an error: every failure is an LLMError whose text is only its reason. What the server sends
is bounded in size (ANSWER_MAX) and in time (`timeout`, for the whole request)."""
import contextlib
import http.client
import json
import socket
import threading
import time
from urllib.parse import urlsplit

ANSWER_MAX = 1 << 20    # bytes of one answer. The 32,768 tokens it may hold are about 130 KB, thinking included, so eight
#   times that is no answer to what was asked (the longest real verdict is 6,188 bytes)


class LLMError(Exception):
    """`reason` is "unreachable", "timeout", "http <code>", "bad answer", "answer over 1 MiB" or
    "reply cut at the token limit (<max_tokens> tokens)". `answered`: the server took the chat and answered it, and the
    reply is what is bad, so asking again at once is worth it."""

    def __init__(self, reason, answered=False):
        super().__init__("llm: " + reason)
        self.reason, self.answered = reason, answered


def _shut(sock):
    """Ends whatever waits on `sock`, from a timer's thread."""
    with contextlib.suppress(OSError):    # closed already
        sock.shutdown(socket.SHUT_RDWR)


class LLM:
    def __init__(self, url, key, model="", *, timeout, extra=None):
        """`extra`: fields for this one server (the config's `triage_extra`), sent with every chat. They win over the
        client's own, all but `model`, `messages` and `stream`, which what is sent and read here depends on."""
        self.url = str(url).rstrip("/")
        self._key = key
        self.model = model or ""
        self.extra = dict(extra or {})
        self.timeout = float(timeout)

    def __repr__(self):
        return "LLM(%r, model=%r)" % (self.url, self.model)    # never the key

    def _request(self, method, path, body=None, deadline=None):
        """The decoded JSON answer. `timeout` is for the whole request, not for each wait as a socket's own is: a timer
        shuts the socket when the time is up, wherever the answer is by then (its headers, its body). `deadline`: when
        that is, for a request that shares its time with the one before it (`chat`)."""
        deadline = time.monotonic() + self.timeout if deadline is None else deadline
        headers = {"Authorization": "Bearer %s" % self._key, "Accept": "application/json", "Connection": "close"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        try:
            url = urlsplit(self.url + path)
            if url.scheme not in ("http", "https") or not url.hostname:    # http.client reads no host as this machine
                raise ValueError("no http(s) url")
            kind = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
            with contextlib.closing(kind(url.netloc, timeout=self.timeout)) as connection:
                connection.connect()
                timer = threading.Timer(deadline - time.monotonic(), _shut, (connection.sock,))
                timer.daemon = True    # a stop of the daemon doesn't wait for it
                timer.start()
                try:
                    connection.request(method, url.path, data, headers)
                    with connection.getresponse() as r:
                        if not 200 <= r.status < 300:
                            raise LLMError("http %d" % r.status)
                        answer = r.read(ANSWER_MAX + 1)
                finally:
                    timer.cancel()
        except TimeoutError:
            raise LLMError("timeout") from None
        except (http.client.HTTPException, OSError, ValueError):
            raise LLMError("timeout" if time.monotonic() >= deadline else "unreachable") from None
        if len(answer) > ANSWER_MAX:
            raise LLMError("answer over 1 MiB")
        if time.monotonic() >= deadline:    # shut in the middle of the body, which reads as its end
            raise LLMError("timeout")
        try:
            return json.loads(answer)
        except (ValueError, RecursionError):
            raise LLMError("bad answer") from None

    def model_id(self):
        """The configured model, else the first id `/models` lists: asked with each chat and never kept, so another model
        served under a new name is the one the next chat names."""
        if self.model:
            return self.model
        answer = self._request("GET", "/models")
        try:
            first = answer["data"][0]["id"]
        except (KeyError, IndexError, TypeError):
            raise LLMError("bad answer") from None
        if not isinstance(first, str) or not first:
            raise LLMError("bad answer")
        return first

    def alive(self):
        """True when `GET /models` answers 200 with JSON, or with more than ANSWER_MAX: a long model list is a server that
        answers. Never raises."""
        try:
            self._request("GET", "/models")
        except LLMError as e:
            return e.reason == "answer over 1 MiB"
        return True

    def chat(self, messages, *, effort, max_tokens=32768):
        """The answer's `choices[0].message.content` (its `reasoning_content` is ignored). A `finish_reason` of
        "length" raises, whatever the content: reasoning spends the same tokens, so a cut can leave half a reply or
        none. A server that sends no `finish_reason` is taken at its word.
        `max_tokens` 32768: the user's figure for a reasoning model, enough for almost anything; the largest replayed
        xhigh call used 7,334 reasoning tokens (8,952 in all), and a server that preallocates KV cache per request can
        still run several requests at this size. `timeout` is for the chat and the question of the model's name before it
        together."""
        deadline = time.monotonic() + self.timeout
        body = {"max_tokens": int(max_tokens), "temperature": 0.2, "reasoning_effort": effort, **self.extra,
                "model": self.model_id(), "messages": messages, "stream": False}
        answer = self._request("POST", "/chat/completions", body, deadline)
        try:
            choice = answer["choices"][0]
            if isinstance(choice, dict) and choice.get("finish_reason") == "length":
                raise LLMError("reply cut at the token limit (%s tokens)" % body["max_tokens"], answered=True)
            content = choice["message"]["content"]
        except (KeyError, IndexError, TypeError):
            raise LLMError("bad answer", answered=True) from None
        if not isinstance(content, str):
            raise LLMError("bad answer", answered=True)
        return content

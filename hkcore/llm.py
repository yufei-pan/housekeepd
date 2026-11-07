"""A small client for the triage model, any OpenAI-compatible chat API (docs/design.md, Triage).

The opener ignores proxy settings and refuses redirects, so the key goes to `url` and nowhere else. The key never
appears in an error: every failure is an LLMError whose text is only its reason."""
import http.client
import json
import socket
import time
import urllib.error
import urllib.request

# No size cap on an answer: `max_tokens` bounds it at the server (the longest real verdict is 6,188 bytes), and the
# request's deadline bounds a server that sends on and on.


class LLMError(Exception):
    """`reason` is "unreachable", "timeout", "http <code>", "bad answer" or
    "reply cut at the token limit (<max_tokens> tokens)"."""

    def __init__(self, reason):
        super().__init__("llm: " + reason)
        self.reason = reason


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None    # the 3xx then surfaces as an HTTPError: "http 302"


class LLM:
    def __init__(self, url, key, model="", *, timeout):
        self.url = str(url).rstrip("/")
        self._key = key
        self.model = model or ""
        self.timeout = float(timeout)
        self._model_id = None
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def __repr__(self):
        return "LLM(%r, model=%r)" % (self.url, self.model)    # never the key

    def _request(self, method, path, body=None):
        """The decoded JSON answer. `timeout` bounds each socket wait; the body is also given up when `timeout` has
        passed in all, which is checked only between 64 KiB reads. There is no strict total deadline: a server that
        trickles bytes can stretch one request (TRIAGE_MAX_S bounds the whole triage)."""
        deadline = time.monotonic() + self.timeout
        headers = {"Authorization": "Bearer %s" % self._key, "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        try:
            request = urllib.request.Request(self.url + path, data=data, headers=headers, method=method)
            with self._opener.open(request, timeout=self.timeout) as r:
                chunks = []
                while True:
                    left = deadline - time.monotonic()
                    if left <= 0:    # checked between reads only
                        raise TimeoutError
                    chunk = r.read(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
        except LLMError:
            raise
        except urllib.error.HTTPError as e:
            e.close()
            raise LLMError("http %d" % e.code) from None
        except urllib.error.URLError as e:
            reason = "timeout" if isinstance(e.reason, (TimeoutError, socket.timeout)) else "unreachable"
            raise LLMError(reason) from None
        except (TimeoutError, socket.timeout):
            raise LLMError("timeout") from None
        except (http.client.HTTPException, OSError, ValueError):
            raise LLMError("unreachable") from None
        try:
            return json.loads(b"".join(chunks))
        except (ValueError, RecursionError):
            raise LLMError("bad answer") from None

    def model_id(self):
        """The configured model, else the first id `/models` lists (asked once, then kept)."""
        if self.model:
            return self.model
        if self._model_id is None:
            answer = self._request("GET", "/models")
            try:
                first = answer["data"][0]["id"]
            except (KeyError, IndexError, TypeError):
                raise LLMError("bad answer") from None
            if not isinstance(first, str) or not first:
                raise LLMError("bad answer")
            self._model_id = first
        return self._model_id

    def alive(self):
        """True when `GET /models` answers 200 with JSON. Never raises."""
        try:
            self._request("GET", "/models")
        except LLMError:
            return False
        return True

    def chat(self, messages, *, effort, max_tokens=32768):
        """The answer's `choices[0].message.content` (its `reasoning_content` is ignored). A `finish_reason` of
        "length" raises, whatever the content: reasoning spends the same tokens, so a cut can leave half a reply or
        none. A server that sends no `finish_reason` is taken at its word.
        `max_tokens` 32768: the user's figure for a reasoning model, enough for almost anything; the largest replayed
        xhigh call used 7,334 reasoning tokens (8,952 in all), and a server that preallocates KV cache per request can
        still run several requests at this size."""
        body = {"model": self.model_id(), "messages": messages, "max_tokens": int(max_tokens), "temperature": 0.2,
                "reasoning_effort": effort, "stream": False}
        answer = self._request("POST", "/chat/completions", body)
        try:
            choice = answer["choices"][0]
            if isinstance(choice, dict) and choice.get("finish_reason") == "length":
                raise LLMError("reply cut at the token limit (%d tokens)" % int(max_tokens))
            content = choice["message"]["content"]
        except (KeyError, IndexError, TypeError):
            raise LLMError("bad answer") from None
        if not isinstance(content, str):
            raise LLMError("bad answer")
        return content

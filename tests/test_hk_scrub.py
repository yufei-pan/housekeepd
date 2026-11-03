"""hkcore.scrub: claude-scrub's patterns, copied; push text redacted and cut."""
import importlib.util
import inspect
from pathlib import Path
import sys

import pytest

from hkcore import notify, scrub
from hkcore.scrub import push_why, redact

SOURCE = Path("/srv/work/claude-scrub/claude_scrub.py")
ANT = "sk-ant-api03-" + "a" * 30
GHP = "ghp_" + "B" * 36


def test_rules_match_claude_scrub():
    if not SOURCE.is_file():
        pytest.skip("claude-scrub is not checked out here")
    limit = sys.getrecursionlimit()    # claude_scrub raises it on import
    try:
        spec = importlib.util.spec_from_file_location("claude_scrub_source", SOURCE)
        src = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(src)
    finally:
        sys.setrecursionlimit(limit)
    assert scrub.TOKEN_RULES == src.TOKEN_RULES
    assert [(n, p) for n, p, _ in scrub.VALUE_RULES] == [(n, p) for n, p, _ in src.VALUE_RULES]
    for (_, _, mine), (_, _, theirs) in zip(scrub.VALUE_RULES, src.VALUE_RULES):
        assert inspect.getsource(mine) == inspect.getsource(theirs)
    assert scrub.PLACEHOLDERS == src.PLACEHOLDERS


def test_push_why_redacts_and_cuts():
    assert "[redacted]" in push_why(["key " + ANT]) and ANT not in push_why(["key " + ANT])
    text = push_why(["x" * 500, "y", "z", "w"])
    assert len(text) <= 300 and text.endswith("…")
    assert push_why(["a", "", "b", "c", "d"]) == "a\nb\nc…"
    assert push_why("one\ntwo") == "one\ntwo"


def test_push_why_sees_through_spans_and_control_characters():
    split = "sk-ant-api03-" + "a" * 10 + "{{fail:" + "a" * 20 + "}}"
    assert "aaaaaaaaaa" not in push_why([split])
    assert push_why(["Bearer\x07" + "Ab1" * 8]) == "Bearer [redacted]"


def test_value_rules_keep_their_context():
    assert redact("curl -H 'Authorization: Bearer Ab1Ab1Ab1Ab1Ab1Ab1'") == "curl -H 'Authorization: Bearer [redacted]'"
    assert redact("https://user:hunter2x@example.com/") == "https://user:[redacted]@example.com/"
    assert redact("password=secret") == "password=secret"    # a placeholder, not a value (the check)
    assert redact("nothing here") == "nothing here"


def test_known_values_are_redacted_first():
    topic = "hk-topic-QWERTY12"
    assert redact("posted to https://ntfy.sh/%s now" % topic, known=(topic,)) == "posted to https://ntfy.sh/[redacted] now"
    assert redact("abc abc", known=("abc", "")) == "abc abc"    # too short to be a secret
    assert redact("tok=LONGVALUE1 tok", known=("LONGVALUE1", "LONGVALUE1 tok")) == "tok=[redacted]"


def test_notify_scrubs_every_push_line_before_cutting():    # P29 and the Task 5 review
    hidden = "x" * 150 + " {{warn:" + GHP + "}}"
    body = notify.summary_text([{"title": hidden, "security": 1}, {"title": "vps:\x07" + GHP, "security": 0}])
    assert "ghp_" not in body and "[redacted]" in body
    status = {"verdict": {"text": "1", "need_you": 1, "notes": 0},
              "findings": [{"tool": "t", "host": "vps", "key": "k", "level": "warn",
                            "text": "y" * 280 + "{{fail:" + GHP[:10] + "}}" + GHP[10:]}]}
    _, digest = notify.digest_text(status, {}, 0, "")
    assert "ghp_" not in digest and "[redacted]" in digest
    assert notify.scrub_push("token " + ANT) == "token [redacted]"

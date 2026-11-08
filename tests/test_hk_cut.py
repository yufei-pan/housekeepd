"""scrub.cut and cap_output: text stored cut, before the door redacts it, never ends (or, for a kept tail, starts) in a
piece of a span the door hides. One test per place the daemon cuts such text. Every value here is made up, and each is
built by concatenation, so no line of this file is itself a secret."""
import pytest

from hkcore import scrub
from hkcore.cases import EXCERPT_MAX, LOOK_EVIDENCE_MAX
from hkcore.triage import cap_output
from hk_testlib import make_tool
from hkcore.toolspec import load_tools
from test_hk_engine import HOSTS, LABELLED_RESTART, RUN, calls, fix_case, make_engine, make_tools, result, wait_for
from test_hk_safelist import KEY, STILL, add_entry, restart_script, rule_case, settled, sight, ticks

TOKEN = "ghp" + "_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"    # a GitHub token's shape: only a pattern knows it
VALUE = "Zq9xWv7uTs5r"
PASSWORD = "pass" + "word=" + VALUE    # the value after the name is what the door hides
SECRETS = [pytest.param(TOKEN, TOKEN, id="token"), pytest.param(PASSWORD, VALUE, id="password")]


def straddle(secret, limit, into, fill="x"):
    """Text whose byte `limit` falls `into` bytes inside `secret`, with a space before it and more text after."""
    return fill * (limit - into - 1) + " " + secret + " and the rest\n" + "y" * 200


def into(secret, hidden):
    """A cut a few bytes into the hidden part of `secret`."""
    return secret.index(hidden) + 4


def no_piece(stored, hidden):
    """What the door makes of the stored text shows no piece of the hidden value (6 characters from either end of
    it), and the stored text itself neither ends nor starts in one."""
    shown = scrub.redact(stored)
    assert hidden[:6] not in shown and hidden[-6:] not in shown
    for k in range(1, len(hidden)):
        assert not stored.rstrip("\n").endswith(hidden[:k]) and not stored.lstrip("\n").startswith(hidden[-k:])


@pytest.fixture
def engine(tmp_path):
    e = make_engine(tmp_path)
    yield e
    e.close()
    e.store.close()


@pytest.fixture
def safe_engine(tmp_path):
    """test_hk_safelist's engine: unit-restart with `auto`."""
    folder = tmp_path / "tools"
    make_tools(folder)
    make_tool(folder, "unit-restart", LABELLED_RESTART, RUN)
    e = make_engine(tmp_path, tools=load_tools(folder, [h.name for h in HOSTS]))
    yield e
    e.close()
    e.store.close()


# -- the helpers ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("secret, hidden", SECRETS)
def test_cut_moves_back_to_the_start_of_a_span_it_would_split(secret, hidden):
    for k in range(len(secret) + 2):
        text = straddle(secret, 1000, k)
        out = scrub.cut(text, 1000)
        assert len(out.encode()) <= 1000
        no_piece(out, hidden)
        if 0 < k - secret.index(hidden) < len(hidden):    # inside the hidden part: cut where it starts
            assert out == text[:text.index(hidden)]


def test_cut_keeps_a_text_that_fits_and_never_cuts_mid_character():
    assert scrub.cut("short " + TOKEN, 100) == "short " + TOKEN
    assert scrub.cut("é" * 10, 5) == "éé"
    assert scrub.cut("a\ud800b", 10) == "a�b"    # a lone surrogate, as the store can hold it


def test_cut_does_not_split_a_known_value_or_a_private_key():
    known = ("plain-" + "value-of-a-key-file",)
    out = scrub.cut(straddle(known[0], 500, 9), 500, known)
    assert out.endswith("x ")
    head = "-----BEGIN " + "PRIVATE KEY-----\n"
    key = head + ("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" * 2 + "\n") * 40 + "-----END " + "PRIVATE KEY-----\n"
    out = scrub.cut("log line\n" + key + "after\n", 1000)
    assert out == "log line\n"


@pytest.mark.parametrize("secret, hidden", SECRETS)
def test_cap_output_neither_ends_its_head_nor_starts_its_tail_in_a_span(secret, hidden):
    cap, k = 4096, into(secret, hidden)
    out = cap_output(straddle(secret, cap // 4, k) + "z" * 20000, cap)    # one long line holds the head's cut
    no_piece(out.partition("[... ")[0], hidden)
    rest = " " + "e" * (cap - cap // 4 - (len(secret) - k) - 1)    # the tail (3/4 of the cap) starts k bytes into it
    whole = "z" * 20000 + " " + secret + rest
    tail = cap_output(whole, cap).split("bytes cut ...]\n", 1)[1]
    no_piece(tail, hidden)
    assert tail == rest


def test_a_cut_reads_up_to_its_reach_not_the_whole_text():
    """CUT_REACH: the cost of a cut follows its limit, not the size of what is cut."""
    calls_seen = []
    real = scrub.hidden_spans
    try:
        scrub.hidden_spans = lambda text, known=(): calls_seen.append(len(text)) or real(text, known)
        scrub.cut("w " * 32768, EXCERPT_MAX)
    finally:
        scrub.hidden_spans = real
    assert calls_seen == [EXCERPT_MAX + scrub.CUT_REACH]


# -- every place the daemon cuts text it stores -----------------------------------------------------------------------

@pytest.mark.parametrize("secret, hidden", SECRETS)
def test_a_capture_excerpt_is_cut_outside_a_span(engine, secret, hidden):    # engine.on_event, CaseBook.open_for_event
    excerpt = straddle(secret, EXCERPT_MAX, into(secret, hidden))
    engine.on_event("vps-firewatcher", {"host": "vps", "title": "disk stall", "excerpt": excerpt}, engine.clock.t)
    [case] = engine.store.cases()
    no_piece(engine.store.lines(case["id"])[0]["detail"], hidden)


@pytest.mark.parametrize("secret, hidden", SECRETS)
def test_a_capture_case_opened_with_a_long_excerpt_cuts_it_outside_a_span(engine, secret, hidden):
    excerpt = straddle(secret, EXCERPT_MAX, into(secret, hidden))
    cid = engine.cases.open_for_event(1, "vps", "disk stall", "", excerpt, False, engine.clock.t)
    no_piece(engine.store.lines(cid)[0]["detail"], hidden)


@pytest.mark.parametrize("secret, hidden", SECRETS)
def test_a_fix_output_is_cut_outside_a_span(engine, secret, hidden):    # engine._fix_work
    cid, code = fix_case(engine)
    engine.runner.script[("unit-restart", "vps")] = result("unit-restart", "vps", engine.clock.t,
                                                          straddle(secret, EXCERPT_MAX, into(secret, hidden)))
    engine.run_fix(code, engine.clock.t)
    assert wait_for(lambda: bool(calls(engine)) and calls(engine)[-1][0] == "fixresult")
    no_piece(engine.store.lines(cid)[-1]["detail"], hidden)


@pytest.mark.parametrize("secret, hidden", SECRETS)
def test_a_failed_auto_fix_output_is_cut_outside_a_span(safe_engine, secret, hidden):    # CaseBook.autofix_alert
    add_entry(safe_engine)
    restart_script(safe_engine, STILL + straddle(secret, EXCERPT_MAX - len(STILL), into(secret, hidden)))
    sight(safe_engine)
    settled(safe_engine)
    ticks(safe_engine)
    [detail] = [ln["detail"] for ln in safe_engine.store.lines(rule_case(safe_engine)["id"])
                if ln["kind"] == "auto-fix" and ln["detail"]]
    assert "failed after restart" in detail
    no_piece(detail, hidden)


@pytest.mark.parametrize("secret, hidden", SECRETS)
def test_an_auto_fix_note_is_cut_outside_a_span(safe_engine, secret, hidden):    # SafeList._note
    sight(safe_engine)
    cid = rule_case(safe_engine)["id"]
    safe_engine.safe._note(cid, safe_engine.clock.t, "auto-fix worked: the finding cleared",
                           straddle(secret, EXCERPT_MAX, into(secret, hidden)))
    no_piece(safe_engine.store.lines(cid)[-1]["detail"], hidden)


@pytest.mark.parametrize("secret, hidden", SECRETS)
def test_a_groups_evidence_is_cut_outside_a_span(engine, secret, hidden):    # CaseBook.group_changed
    cid = engine.store.add_case(host="vps", source="finding", kind="rule", title="t", ident="host/" + KEY,
                                opened=engine.clock.t, deadline=engine.clock.t)
    finding = {"level": "warn", "tool": "host", "text": "3 units failed"}
    head = "warn host: 3 units failed\n"
    member = straddle(secret, EXCERPT_MAX - len(head), into(secret, hidden))
    engine.cases.group_changed(cid, finding, [("a", member)], set(), True, engine.clock.t)
    no_piece(engine.store.case(cid)["evidence"], hidden)


@pytest.mark.parametrize("secret, hidden", SECRETS)
def test_a_reviews_evidence_is_cut_outside_a_span(engine, secret, hidden):    # CaseBook._review_evidence
    first = "Known items on vps (its first baseline; nobody has reviewed them):\n- host k: "
    text = straddle(secret, LOOK_EVIDENCE_MAX // 4 - len(first), into(secret, hidden)) + "z" * 70000
    out = engine.cases._review_evidence("vps", [{"tool": "host", "key": "k", "text": text}])
    assert "bytes cut" in out
    no_piece(out.partition("[... ")[0], hidden)


@pytest.mark.parametrize("secret, hidden", SECRETS)
def test_a_daily_looks_evidence_is_cut_outside_a_span(engine, secret, hidden):    # CaseBook.evidence_for
    first = "Open findings on vps:\n- warn host: "
    text = straddle(secret, LOOK_EVIDENCE_MAX // 4 - len(first), into(secret, hidden)) + "z" * 70000
    engine.store.upsert_finding("host", "vps", "k", key="k", level="warn", text=text, now=engine.clock.t,
                                seen_streak=1, missing_streak=0, expires=None)
    out = engine.cases.evidence_for({"kind": "look", "ident": "daily", "host": "vps", "id": 0}, engine.clock.t)
    assert "bytes cut" in out
    no_piece(out.partition("[... ")[0], hidden)

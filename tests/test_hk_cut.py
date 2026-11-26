"""scrub.cut and cap_output: text stored cut, before the door redacts it, never ends (or, for a kept tail, starts) in a
piece of a span the door hides. One test per place the daemon cuts such text. Every value here is made up, and each is
built by concatenation, so no line of this file is itself a secret."""
import json

import pytest

from hkcore import scrub
from hkcore.cases import EXCERPT_MAX, LOOK_EVIDENCE_MAX
from hkcore.triage import cap_output
from hk_testlib import make_tool
from hkcore.toolspec import load_tools
from test_hk_engine import HOSTS, LABELLED_RESTART, RUN, calls, fix_case, make_engine, make_tools, result, wait_for
from test_hk_safelist import KEY, STILL, add_entry, restart_script, rule_case, settled, sight, ticks
from test_hk_scrub import _rule_lines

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
    key = head + (("MIIEvQ" + "IBADANBgkqhkiG9w0BAQEFAASC") * 2 + "\n") * 40 + "-----END " + "PRIVATE KEY-----\n"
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


# Every rule's line in a long line of plain text, after a JSON escape, after a colour code, and in CRLF lines: many
# rules hide only part of what they match (a label before, an `@` or a closing quote after, an edge character), so a
# cut that keeps the hidden part without its context would show it.
CONTEXTS = {
    "plain": lambda s: "x" * 300 + " " + s + " and more " + "y" * 300,
    "json-escape": lambda s: "x" * 300 + " \\n" + s + "\\n and more " + "y" * 300,
    "colour": lambda s: "x" * 300 + " \x1b[32m" + s + "\x1b[0m and more " + "y" * 300,
    "crlf": lambda s: "x" * 300 + "\r\n" + s + "\r\nand more " + "y" * 300,
}
SYMBOLS = "ab,cd" + ";ef12" + "!Q"    # a quoted value with characters the unquoted rule refuses
EXTRA = ['pass' 'word: "' + SYMBOLS + '"', '{"pass' 'word": "' + SYMBOLS + '"}']


def windows(secret):
    return {secret[i:i + 8] for i in range(max(1, len(secret) - 7))}


@pytest.mark.parametrize("context", CONTEXTS)
def test_a_cut_at_any_offset_of_any_rule_keeps_what_it_keeps_hidden(context):
    """Head and tail, at every offset around each line: no 8-character window of a secret the whole text hides
    survives in what the door makes of the kept part, read alone."""
    failures = []
    for line in _rule_lines() + EXTRA:
        text = CONTEXTS[context](line)
        secrets = [text[x:y] for x, y in scrub.hidden_spans(text)]
        if not secrets:
            continue    # the known-value line: no pattern knows it
        i = text.index(line)
        for at in range(max(0, i - 4), i + len(line) + 4):
            for side, kept in (("head", text[:scrub.cut_back(text, at)]), ("tail", text[scrub.cut_forward(text, at):])):
                shown = scrub.redact(kept)
                if any(w in shown for secret in secrets for w in windows(secret)):
                    failures.append((side, line[:30], at - i))
    assert failures == []


def test_a_head_cut_just_before_a_url_passwords_at_keeps_none_of_it():
    url = "redis://alice:" + VALUE + "@db.example.com:6379/0"
    text = "x" * 500 + " " + url + " and more"
    out = scrub.cut(text, 501 + len(url) - len("@db.example.com:6379/0"))
    assert out.endswith(" redis://alice:") and VALUE[:4] not in scrub.redact(out)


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
    def finding(text):    # the row's id is part of its line: the second write updates the first's row
        return engine.store.upsert_finding("host", "vps", "k", key="k", level="warn", text=text, now=engine.clock.t,
                                           seen_streak=1, missing_streak=0, expires=None)
    first = "Open findings on vps:\n- warn host, finding %d: " % finding("x")
    text = straddle(secret, LOOK_EVIDENCE_MAX // 4 - len(first), into(secret, hidden)) + "z" * 70000
    finding(text)
    out = engine.cases.evidence_for({"kind": "look", "ident": "daily", "host": "vps", "id": 0}, engine.clock.t)
    assert "bytes cut" in out
    no_piece(out.partition("[... ")[0], hidden)


@pytest.mark.parametrize("secret, hidden", SECRETS)
def test_a_fix_reason_is_cut_outside_a_span(secret, hidden):    # engine.fix_result, _could_not_tell
    from hkcore.engine import FIX_REASON_MAX, _could_not_tell, fix_result
    line = straddle(secret, FIX_REASON_MAX, into(secret, hidden)).split("\n")[0]
    for r in (result("unit-restart", "vps", 0.0, "```status\nfail [a] " + line + "\n```\n", exit=1),
              result("unit-restart", "vps", 0.0, "", exit=1, reason=line),
              result("unit-restart", "vps", 0.0, "```status\nwarn [a] " + line + "\n```\n")):
        state, reason = fix_result(r)
        assert state in ("failed", "not confirmed") and len(reason.encode()) <= FIX_REASON_MAX
        no_piece(reason, hidden)
    no_piece(_could_not_tell(result("unit-restart", "vps", 0.0, "", exit=1, reason=line)), hidden)


@pytest.mark.parametrize("secret, hidden", SECRETS)
def test_a_fix_that_raises_keeps_its_reason_outside_a_span(engine, secret, hidden):    # engine._fix_work
    from hkcore.engine import FIX_REASON_MAX
    cid, code = fix_case(engine)
    words = straddle(secret, FIX_REASON_MAX, into(secret, hidden)).split("\n")[0]

    def raises(*a, **kw):    # the tool went away, its args no longer pass: run_now itself raises
        raise RuntimeError(words)
    engine.run_now = raises
    engine.run_fix(code, engine.clock.t)
    assert wait_for(lambda: bool(calls(engine)) and calls(engine)[-1][0] == "fixresult")
    text = [ln["text"] for ln in engine.store.lines(cid) if ln["kind"] == "fix"][-1]
    no_piece(text.split(": ", 1)[1], hidden)


@pytest.mark.parametrize("secret, hidden", SECRETS)
def test_the_sweeps_character_cuts_keep_no_piece(engine, secret, hidden):
    """triage._cut (the model's words, exception text), a note's title and sender, the event host as sent, and an
    image's alt text: each is cut by characters, outside any span."""
    from hkcore import images, triage
    line = straddle(secret, 60, into(secret, hidden)).split("\n")[0]
    no_piece(triage._cut(line, 61)[:-1], hidden)
    no_piece(images._alt(straddle(secret, 200, into(secret, hidden)).split("\n")[0]), hidden)
    from hkcore.cases import NOTE_TITLE
    cid = engine.cases.open_note(straddle(secret, NOTE_TITLE, into(secret, hidden)).split("\n")[0], now=engine.clock.t,
                                 host="vps", sender=line)
    case = engine.store.case(cid)
    no_piece(case["title"], hidden)
    engine.on_event("vps-firewatcher", {"host": straddle(secret, 200, into(secret, hidden)).split("\n")[0],
                                        "title": "odd host"}, engine.clock.t)
    [event_case] = [c for c in engine.store.cases(limit=10) if c["kind"] == "capture"]
    sent = event_case["evidence"].split("Host as sent: ", 1)[1]
    no_piece(json.loads(sent), hidden)


@pytest.mark.parametrize("form", ["plain", "json"])
def test_a_labelled_value_longer_than_the_reach_stays_hidden_either_way(form):
    """A value's match ends at a space, so a value longer than CUT_REACH is one run: a tail cut deep in it still reads
    back to its label, and a head's window ending inside it still matches."""
    value = ("Ab1x" * scrub.CUT_REACH)[:scrub.CUT_REACH + 800]
    text = "x" * 500 + " " + "pass" + "word=" + value + " and more " + "y" * 500
    if form == "json":
        text = json.dumps({"message": text})
    i = text.index(value)
    probes = [value[j:j + 8] for j in range(0, len(value) - 8, 250)]
    for k in [5, 100, 4000] + list(range(scrub.CUT_REACH - 50, len(value), 61)):
        at = i + k
        for kept in (text[scrub.cut_forward(text, at):], text[:scrub.cut_back(text, at)]):
            shown = scrub.redact(kept)
            assert not any(p in shown for p in probes), (k, shown[:80])


# A key file's values, as secretfiles reads them: a key-shaped one (it has pieces) and two human passwords, which have
# none, so only a cut that knows them keeps them whole or out (N16).
KEY_FILE_VALUES = [pytest.param("Ab3dE" + "f6Gh8" + "Jk0LmN2pQr", id="key-shaped"),
                   pytest.param("Summer" + "2024!x" + "Qz", id="human-symbol"),
                   pytest.param("correct" + "horse" + "battery", id="human-words")]


def at(limit, secret, into=9):
    """One line whose character `limit` falls `into` characters inside `secret`."""
    return "w" * (limit - into - 1) + " " + secret + " the rest of the line"


def hides(text, value):
    shown = scrub.redact(text, (value,))
    assert value[:6] not in shown and value[-6:] not in shown, shown[-40:]


@pytest.mark.parametrize("value", KEY_FILE_VALUES)
def test_every_cut_of_outside_text_knows_the_key_files_values(engine, value):
    from hkcore import images, triage
    from hkcore.cases import NOTE_TITLE, TITLE_IN_NOTE, quoted_title
    from hkcore.engine import FIX_REASON_MAX, fix_result
    from hkcore.safelist import FINDING_TEXT_MAX, rule_words
    from hkcore.toolspec import LABEL_VALUE_MAX, _label_value
    known = (value,)
    hides(quoted_title(at(TITLE_IN_NOTE - 1, value), known), value)
    hides(rule_words("vps", "host", at(FINDING_TEXT_MAX - 1, value), "Restart it", known), value)
    hides(_label_value(at(LABEL_VALUE_MAX - 1, value), True, known), value)
    hides(images._alt(at(200, value), known), value)
    hides(triage._cut(at(160, value), 161, known)[:-1], value)
    hides(scrub.cut(at(1000, value), 1000, known), value)
    hides(cap_output(at(1024, value) + "z" * 9000, 4096, known).partition("[... ")[0], value)
    hides(fix_result(result("unit-restart", "vps", 0.0, "", exit=1, reason=at(FIX_REASON_MAX, value)), known)[1],
          value)
    engine.config.secrets = lambda: known    # the config's live set, as the daemon reads it
    cid = engine.cases.open_note(at(NOTE_TITLE, value), now=engine.clock.t, host="vps")
    hides(engine.store.case(cid)["title"], value)


@pytest.mark.parametrize("form", ["plain", "json"])
def test_an_unlabelled_known_value_longer_than_the_reach_stays_hidden_either_way(form):
    """A key file's 17 KB passphrase line: no label, no pieces (it has spaces), longer than CUT_REACH. The window
    reaches as far as the longest known value can, so the value is whole in it wherever the cut falls."""
    words = ["Tr4" + "mpo", "lin9", "Qu" + "ar7z", "vex2" + "Ul"]
    value = " ".join(words[i % 4] for i in range(4000))[:scrub.CUT_REACH + 800]
    text = "x" * 500 + " " + value + " and more " + "y" * 500
    if form == "json":
        text = json.dumps({"message": text})
    i = text.index(value[:20])
    probes = [value[j:j + 12] for j in range(0, len(value) - 12, 997)]
    for k in [50, 4000, scrub.CUT_REACH + 300, len(value) - 50]:
        for kept in (text[scrub.cut_forward(text, i + k, (value,)):], text[:scrub.cut_back(text, i + k, (value,))]):
            shown = scrub.redact(kept, (value,))
            assert not any(p in shown for p in probes), (k, shown[:60])


def test_the_reach_counts_a_letter_or_digit_once_and_any_other_character_as_its_longest_form():
    letters = ("Ab3d" * 5000)[:20000]    # a base64-like key-file line: always itself in the text
    assert scrub._reach((letters,)) == 20000
    mixed = "Ab3" + "/" * 2 + "Cd4" + "é"
    assert scrub._reach((mixed + "x" * 20000,)) == 20006 + 3 * scrub.ENCODED_MAX
    assert scrub._reach(("short" + "Ab1",)) == scrub.CUT_REACH


def test_a_cut_inside_a_prefixed_key_keeps_none_of_it():
    """A 100-line key in journal lines (about 11.2 KB, an RSA-8192 key's size in that shape), 20 KB of log on each
    side, cut at 10 to 90% into the key: the kept head or tail, read alone, shows no body line. The tail's window
    reaches CUT_REACH back for the key's head: at 8192 a tail kept from 90% in showed its lines."""
    from test_hk_scrub import _runs
    prefix = lambda i: "2026-11-08T10:%02d:%02d+0000 host-01 sshd-keygen[1234]: " % (i // 60 % 60, i % 60)
    body = _runs(100, 71)
    key = "".join(prefix(i) + x + "\n" for i, x in enumerate(["-----BEGIN " "PRIVATE KEY-----"] + body +
                                                              ["-----END " "PRIVATE KEY-----"]))
    log = "".join(prefix(i) + "request %d done in 12 ms\n" % i for i in range(500))
    assert len(key) // 1000 == 11 and len(log) // 1000 >= 20    # about 11.2 KB of key, 20 KB of log each side
    text = log + key + log
    for pct in (10, 30, 50, 70, 90):
        at = len(log) + len(key) * pct // 100
        for kept in (text[:scrub.cut_back(text, at)], text[scrub.cut_forward(text, at):]):
            shown = scrub.redact(kept)
            assert not any(b[:12] in shown or b[-12:] in shown for b in body), pct

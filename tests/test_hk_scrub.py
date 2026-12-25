"""hkcore.scrub: claude-scrub's patterns, copied; push text redacted and cut."""
import json
import re

import pytest

from hkcore import notify, scrub
from hkcore.scrub import push_why, redact

ANT = "sk-ant-api03-" + "a" * 30
GHP = "ghp_" + "B" * 36


def test_push_why_redacts_and_cuts_nothing():
    assert "[redacted]" in push_why(["key " + ANT]) and ANT not in push_why(["key " + ANT])
    assert push_why(["x" * 500, "y", "z", "w"]) == "x" * 500 + "\ny\nz\nw"    # the push builder bounds the body
    assert push_why(["a", "", "b", "c", "d"]) == "a\nb\nc\nd"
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


def test_notify_scrubs_every_push_line_before_cutting():
    hidden = "x" * 150 + " {{warn:" + GHP + "}}"
    body = notify.summary_text([{"title": hidden, "security": 1}, {"title": "vps:\x07" + GHP, "security": 0}])
    assert "ghp_" not in body and "[redacted]" in body
    status = {"verdict": {"text": "1", "need_you": 1, "notes": 0},
              "findings": [{"tool": "t", "host": "vps", "key": "k", "level": "warn",
                            "text": "y" * 280 + "{{fail:" + GHP[:10] + "}}" + GHP[10:]}]}
    _, digest = notify.digest_text(status, {}, 0, "")
    assert "ghp_" not in digest and "[redacted]" in digest
    assert notify.scrub_push("token " + ANT) == "token [redacted]"


# -- the API's door: redact_tree, the short-string skip, restore -------------------------------------------------

KEY = "Qw3rTy9UiOp2AsDf"    # made up, key-shaped: a value from a secret file


def test_redact_tree_redacts_every_string_and_key_and_keeps_the_rest():
    value = {"a": ["x " + KEY, {"n": 3, "b": True, "z": None, "f": 1.5}], KEY: "kept", "plain": "short"}
    out = scrub.redact_tree(value, (KEY,))
    assert out == {"a": ["x [redacted]", {"n": 3, "b": True, "z": None, "f": 1.5}], "[redacted]": "kept",
                   "plain": "short"}
    assert scrub.redact_tree(out, (KEY,)) == out    # idempotent
    assert scrub.redact_tree(("t", 1), (KEY,)) == ["t", 1]


def test_two_keys_that_redact_alike_both_stay():
    other = "Zx8cVb7NmLk6JhGf"
    out = scrub.redact_tree({KEY: 1, other: 2, "[redacted]": 3}, (KEY, other))
    assert out == {"[redacted]": 1, "[redacted] 2": 2, "[redacted] 3": 3}


def test_a_chain_of_known_values_each_a_prefix_of_the_next_builds():
    """600 known values, each a prefix of the next ('a' * i + 'Z1q'): the trie nests one group per value. The recursive
    builder raised RecursionError at 496, and re's parser needs 2 frames per level, so the module raises the recursion
    limit as claude-scrub does (N36; made up)."""
    chain = tuple("a" * i + "Z1q" for i in range(1, 601))
    assert redact("x " + chain[2] + " y", chain) == "x [redacted] y"
    assert redact("plain text", chain) == "plain text"


def test_shortest_is_known_min_because_no_rule_matches_less():
    """SHORTEST is a constant, so the daemon needs no private `re` internals at import; this computes every rule's
    shortest match from the regex parser (private, so only here, and skipped where it is missing)."""
    sre = pytest.importorskip("re._parser")
    widths = {name: sre.parse(p).getwidth()[0] for name, p in scrub.TOKEN_RULES}
    widths.update({"%s %s" % (name, i): sre.parse(p).getwidth()[0] for i, (name, p, _) in enumerate(scrub.VALUE_RULES)})
    assert min(widths.values()) == 9    # url-password: `a://:xxx@`
    assert scrub.SHORTEST == scrub.KNOWN_MIN == 6 and scrub.SHORTEST <= min(widths.values())


def test_short_strings_come_back_as_they_are():
    short = KEY[:5]
    assert redact(short, (short, KEY)) == short    # under KNOWN_MIN, never a known value
    assert redact(KEY[:6], (KEY[:6],)) == "[redacted]"    # exactly KNOWN_MIN is one


def test_the_short_string_skip_is_exact_under_every_rule():
    """Every string shorter than SHORTEST cut from text the rules do match (the corpus's log lines and files, and a
    line for each rule), and random ones: running every rule on it changes nothing, so returning it early is exact."""
    import random
    import hk_secret_corpus as corpus
    texts = list(corpus.LOGS) + [t for t in corpus.FILES.values() if isinstance(t, str)] + list(corpus.SECRETS.values())
    texts += ["https://u:abc@example.com", "password=Ab1Ab1Ab1", "sshpass -p abcd", "curl -u a:bcde x", "--token=Ab1Ab1Ab1",
              "mysql -u x -pabcd", "Bearer " + "Ab1" * 6, "abcde-ABCDE-12345-abcde-ABCDE"]
    rnd = random.Random(5)
    samples = {t[i:i + n] for t in texts for n in range(1, scrub.SHORTEST) for i in range(len(t) - n + 1)}
    samples |= {"".join(rnd.choice("aA0:/@=-_.' \"\t\n$") for _ in range(rnd.randrange(scrub.SHORTEST)))
                for _ in range(2000)}
    for s in samples:
        full = s
        for rx in scrub._TOKENS:
            full = rx.sub("[redacted]", full)
        for rx, check in scrub._VALUES:
            full = rx.sub(lambda m: m.group(0) if check and not check(m.group(1)) else "[redacted]", full)
        assert full == s == redact(s, ()), repr(s)


OTHER = "Zx8cVb7NmLk6JhGf"    # made up, key-shaped
M = scrub.REDACTED
# A made-up key's body: its first line starts as a real one does (an RSA-512 PKCS#8 key's DER header, built from pieces:
# the private-key rule starts a chain after a head at a first line's start), the others are made-up base64 with both
# cases, 56 wide
PEM_BODY = ["MIIBVA" + "IBADAN" + "BgkqhkiG9w0BAQEFAASCAT4wggE6AgEAAkEA" + "0" * 8] + [
    ("Zx8cVb7NmLk6JhGf" * 4)[i:i + 48] + str(i) * 8 for i in range(1, 4)]
PEM = "-----BEGIN PRIVATE KEY-----\n" + "\n".join(PEM_BODY) + "\n-----END PRIVATE KEY-----"
TOK = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


def view(stored, known=()):
    return scrub.notes_view(stored, known, None)[0]


# The view's tag, as a test writes it out (not scrub's constants, so a change to them shows here).
_TAGGED = re.compile(r"\[redacted ([1-9][0-9]{0,3}) ([0-9bcdfghjklmnpqrstvwxz]{5})\]")


def untag(v):
    """The view with ` <tag>` dropped from each marker: the form views had before tags."""
    return _TAGGED.sub(r"[redacted \1]", v)


def tag_of(v):
    """A view's one tag."""
    tags = {m.group(2) for m in _TAGGED.finditer(v)}
    assert len(tags) == 1, v
    return tags.pop()


def mark(v, n):
    """Marker n as the view `v` shows it."""
    return "[redacted %d %s]" % (n, tag_of(v))


def save(stored, edit, known=(), known_now=None):
    """A whole save as the page makes one: it reads the notes view, the user edits that text, and the save carries
    both; `known_now` is the secret set at the save (another than at the read: a key file changed between)."""
    read = view(stored, known)
    return scrub.restore(edit(read), read, stored, known if known_now is None else known_now, None)


def test_the_notes_view_numbers_each_hidden_value_in_order():
    stored = "first %s\nsecond %s\nagain %s\nthird line" % (KEY, OTHER, KEY)
    v, raws = scrub.notes_view(stored, (KEY, OTHER), None)
    assert untag(v) == "first [redacted 1]\nsecond [redacted 2]\nagain [redacted 3]\nthird line"    # equal values, own numbers
    assert raws == [KEY, OTHER, KEY]
    assert scrub.MARK.sub(M, v) == redact(stored, (KEY, OTHER))    # redact()'s text, numbered
    assert scrub.notes_view("", (KEY,), None) == ("", []) and scrub.notes_view("plain", (), None) == ("plain", [])
    assert untag(scrub.notes_view(KEY + OTHER, (KEY, OTHER), None)[0]) == "[redacted 1]"    # side by side: hits that touch are one


def test_the_view_tag_numbers_have_their_reasons():
    """A tag is shorter than any text a rule hides, so no tag alone is ever a hit; 30 symbols, none a vowel or `y`, so
    no tag spells a word."""
    assert scrub.TAG_LEN < scrub.KNOWN_MIN <= scrub.PIECE_MIN
    assert len(set(scrub.TAG_ALPHABET)) == len(scrub.TAG_ALPHABET) == 30
    assert not set("aeiouy") & set(scrub.TAG_ALPHABET)
    assert all(c.isdigit() or c.islower() for c in scrub.TAG_ALPHABET) and scrub.TAG_ALPHABET.isascii()


def test_the_notes_view_names_every_marker_by_its_view():
    stored = "first %s\nsecond %s\nagain %s\nthird line" % (KEY, OTHER, KEY)
    v = view(stored, (KEY, OTHER))
    marks = scrub.MARK.findall(v)
    assert len(marks) == 3 and all(_TAGGED.fullmatch(m) for m in marks)
    assert len({_TAGGED.fullmatch(m).group(2) for m in marks}) == 1    # one tag a view
    assert untag(v) == "first [redacted 1]\nsecond [redacted 2]\nagain [redacted 3]\nthird line"
    assert tag_of(v) == scrub.view_tag(untag(v), None)
    assert view("no hidden value here", (KEY,)) == "no hidden value here"


def test_a_view_tag_names_the_view_and_its_write_and_no_value():
    import os
    import subprocess
    import sys
    known = (KEY, OTHER)
    nv = lambda text, k=known, u=1762600000.25: scrub.notes_view(text, k, u)[0]
    a, b = nv("db pass %s\nend" % KEY), nv("db pass %s\nend" % OTHER)
    assert a == b and tag_of(a) == tag_of(b)    # a hidden value is not in the tag
    assert tag_of(nv("db pass %s\nend." % KEY)) != tag_of(a)    # one visible character: another tag
    assert tag_of(nv("db pass %s\nend" % KEY, u=1762600000.5)) != tag_of(a)    # another write: another tag
    both = "a %s b %s" % (KEY, OTHER)
    assert tag_of(nv(both)) != tag_of(nv(both, (OTHER,)))    # KEY left the set and the view changed
    assert tag_of(a) == scrub.view_tag(untag(a), 1762600000.25)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    code = ("import sys; sys.path.insert(0, sys.argv[1]); from hkcore import scrub; "
            "print(scrub.view_tag(sys.argv[2], float(sys.argv[3])))")
    env = dict(os.environ, PYTHONHASHSEED="random")
    out = subprocess.run([sys.executable, "-c", code, root, untag(a), repr(1762600000.25)], env=env,
                         capture_output=True, text=True, check=True)
    assert out.stdout.strip() == tag_of(a)    # no process state: the same after a restart


NEW = "Mn7bVc6XzAs5DfGh"    # made up, key-shaped


def test_restore_refuses_a_copy_from_an_older_view_pasted_after_a_reload():
    """The deferred entry: a save refused as stale, the draft copied, the page reloaded and the draft pasted back. The
    reload made `read` the new view, and a value added above shifted every number: each value took another line."""
    known = (KEY, OTHER, NEW)
    s1 = "db pass %s\napi token %s\nend" % (KEY, OTHER)
    draft = view(s1, known).replace("end", "end, edited")
    s2 = "new key %s\n" % NEW + s1
    with pytest.raises(scrub.OtherView):
        scrub.restore(draft, view(s2, known), s2, known, None)
    with pytest.raises(scrub.Stale):    # `read` is checked first
        scrub.restore(draft, view(s1, known), s2, known, None)
    v2 = view(s2, known)
    assert scrub.restore(v2.replace("end", "end, edited"), v2, s2, known, None) == s2.replace("end", "end, edited")


def test_restore_refuses_a_copy_pasted_back_after_the_views_own_save():
    known = (KEY, OTHER)
    s1 = "db pass %s\napi token %s\nend" % (KEY, OTHER)
    copy = v1 = view(s1, known)
    saved = scrub.restore(v1.split("\n", 1)[1], v1, s1, known, None)    # the first value's line deleted
    assert saved == "api token %s\nend" % OTHER
    v2 = view(saved, known)
    assert untag(v2) == "api token [redacted 1]\nend" and tag_of(v2) != tag_of(v1)    # renumbered
    with pytest.raises(scrub.OtherView):
        scrub.restore(copy, v2, saved, known, None)


def test_restore_refuses_another_hosts_markers_even_when_its_notes_read_alike():
    known = (KEY, OTHER)
    hub, vps = "db pass %s\nend" % KEY, "db pass %s\nother\nend" % OTHER
    with pytest.raises(scrub.OtherView):
        scrub.restore(view(hub, known), view(vps, known), vps, known, None)
    vps = "db pass %s\nend" % OTHER    # reads exactly as hub does, written at another time
    with pytest.raises(scrub.OtherView):
        scrub.restore(scrub.notes_view(hub, known, 100.0)[0] + "\nmore", scrub.notes_view(vps, known, 200.0)[0], vps,
                      known, 200.0)


def test_restore_refuses_an_older_copy_after_a_save_that_only_reordered_values():
    """The review's F1 (R16's rotation notes): a save that swaps two alike lines leaves the view's text as it was, while
    each number now stands for the other value. The tag names the write too, so an older copy can't delete the wrong
    one: with its own `read` it is stale, sent against the view as it reads now it is another view."""
    known = (KEY, OTHER)
    old, new = KEY, OTHER
    s1, u1 = "api token: %s\napi token: %s\nend" % (old, new), 100.0
    v1 = scrub.notes_view(s1, known, u1)[0]
    a, b, end = v1.split("\n")
    s2, u2 = scrub.restore("\n".join([b, a, end]), v1, s1, known, u1), 101.0    # device A: new token first
    assert s2 == "api token: %s\napi token: %s\nend" % (new, old)
    v2 = scrub.notes_view(s2, known, u2)[0]
    assert untag(v2) == untag(v1) and v2 != v1    # the same text shown, another write: another tag
    b_delete = "\n".join([a, end])    # device B, still on v1, deletes its first line: the old token
    with pytest.raises(scrub.Stale):
        scrub.restore(b_delete, v1, s2, known, u2)
    with pytest.raises(scrub.OtherView):    # `hk notes --set` from an older print, without --read
        scrub.restore(b_delete, v2, s2, known, u2)
    assert scrub.restore("\n".join(v2.split("\n")[1:]), v2, s2, known, u2) == "api token: %s\nend" % old
    assert scrub.notes_view(s2, known, u2) == scrub.notes_view(s2, known, u2)    # the same write reads alike


def test_an_untagged_marker_keeps_its_meaning_by_read():
    known = (KEY, OTHER)
    stored = "db pass %s\napi token %s\nend" % (KEY, OTHER)
    v = view(stored, known)
    want = "api token %s\ndb pass %s" % (OTHER, KEY)
    assert scrub.restore("api token [redacted 2]\ndb pass [redacted 1]", v, stored, known, None) == want
    assert scrub.restore("api token %s\ndb pass [redacted 1]" % mark(v, 2), v, stored, known, None) == want    # mixed
    assert scrub.restore(untag(v) + "\nmore", untag(v), stored, known, None) == stored + "\nmore"    # a page from before tags
    assert scrub.restore(v, untag(v), stored, known, None) == stored
    with pytest.raises(scrub.Stale):
        scrub.restore(untag(v), untag(v), stored + "\nappended", known, None)


def test_a_damaged_tag_is_a_damaged_marker():
    known = (KEY,)
    stored = "db pass %s\nend" % KEY
    v = view(stored, known)
    t = tag_of(v)
    for bad in ("[redacted 1 %s]" % t[:4], "[redacted 1 %s0]" % t, "[redacted 1 %sB]" % t[:4],
                "[redacted 1 %sa]" % t[:4], "[redacted 1  %s]" % t, "[redacted 1 %s" % t, "[redacted 1 %s ]" % t,
                "[Redacted 1 %s]" % t):
        assert scrub.restore("db pass %s\nend" % bad, v, stored, known, None) is None, bad


def test_redact_sets_aside_only_the_number_of_a_tagged_marker():
    assert redact("[redacted 12 bcdfg]", ("redacted",)) == "[redacted 12 bcdfg]"
    assert redact("[redacted 12 bcdfg]", ("redacted 12",)) == "[redacted 12 bcdfg]"
    pin, word = "482139", "bcdfgh"    # made up: a 6-digit PIN and 6 consonants, both known
    tok = "gh" "p_" + "Ab1" * 12
    for secret in (KEY, pin, tok, word):
        for text in ("[redacted 3 %s]" % secret, "[redacted 3 %s" % secret, "x [redacted 3 %s] y" % secret):
            known = (KEY, pin, word)
            assert secret not in redact(text, known), text
            v = view(text, known)
            assert secret not in v and redact(v, known) == v, text
    assert redact("[redacted 3 bcdfg]", ("3 bcdfg",)) == "[redacted]]"    # a value into the tag: hidden, never shown


def test_restore_puts_each_value_back_by_its_number():
    stored = "first %s\nsecond %s\nthird line" % (KEY, OTHER)
    read = view(stored, (KEY, OTHER))
    assert scrub.restore(read, read, stored, (KEY, OTHER), None) == stored    # unchanged
    edited = read.replace("third line", "third line, edited") + "\nnew"
    assert scrub.restore(edited, read, stored, (KEY, OTHER), None) == stored.replace("third line", "third line, edited") + "\nnew"
    assert save(KEY + OTHER, lambda s: s, (KEY, OTHER)) == KEY + OTHER


def test_restore_a_move_or_a_swap_takes_each_value_with_its_marker():
    stored = "db pass %s\napi token %s\nend" % (KEY, OTHER)
    assert save(stored, lambda s: "api token [redacted 2]\ndb pass [redacted 1]\nend", (KEY, OTHER)) == \
        "api token %s\ndb pass %s\nend" % (OTHER, KEY)
    assert save(stored, lambda s: "end\ndb pass [redacted 1]\napi token [redacted 2]", (KEY, OTHER)) == \
        "end\ndb pass %s\napi token %s" % (KEY, OTHER)
    # a marker moved out of its keyword, or into other text: its value goes with it, exactly
    assert save(stored, lambda s: "db [redacted 1] pass\nend", (KEY, OTHER)) == "db %s pass\nend" % KEY


def test_restore_a_delete_among_alike_lines_keeps_each_value_whichever_line_goes():
    """R16's rotation case (R15 could only refuse it): two `api token:` lines, the old token above the new one. They
    no longer read alike, so deleting either one keeps exactly the other's value."""
    stored = "api token: %s\napi token: %s\nend" % (KEY, OTHER)    # KEY the old one, OTHER the new
    assert untag(view(stored, (KEY, OTHER))) == "api token: [redacted 1]\napi token: [redacted 2]\nend"
    assert save(stored, lambda s: s.replace("api token: %s\n" % mark(s, 1), ""), (KEY, OTHER)) == "api token: %s\nend" % OTHER
    assert save(stored, lambda s: s.replace("api token: %s\n" % mark(s, 2), ""), (KEY, OTHER)) == "api token: %s\nend" % KEY
    values = (KEY, OTHER, "Mn7bVc6XzAs5DfGh", "Hj2kLq9WeRt4YuIo")
    four = "\n".join(["key:"] + ["data %s" % v for v in values] + ["end"])
    for n in range(4):    # any one of four deleted: the other three keep theirs
        out = save(four, lambda s: s.replace("data %s\n" % mark(s, n + 1), ""), values)
        assert out == four.replace("data %s\n" % values[n], "")


def test_restore_sections_with_alike_lines_swapped_keep_each_its_own_value():
    pw1, pw2 = "Pw1" + "aB9cD8eF", "Pw2" + "zY7xW6vU"    # made up: pattern-only secrets, hidden by their keyword
    stored = "mysql\n  password: %s\npostgres\n  password: %s" % (pw1, pw2)
    assert untag(view(stored)) == "mysql\n  password: [redacted 1]\npostgres\n  password: [redacted 2]"
    swap = lambda s: "\n".join(s.split("\n")[2:] + s.split("\n")[:2])
    assert save(stored, swap) == "postgres\n  password: %s\nmysql\n  password: %s" % (pw2, pw1)
    values = (KEY, OTHER, "Mn7bVc6XzAs5DfGh", "Hj2kLq9WeRt4YuIo")
    two = "a %s\nb %s\na %s\nb %s" % values    # interleaved, a line moved past its look-alike: exact too
    assert save(two, lambda s: "b [redacted 4]\na [redacted 1]\na [redacted 3]\nb [redacted 2]", values) == \
        "b %s\na %s\na %s\nb %s" % (values[3], values[0], values[2], values[1])


def test_restore_a_copied_marker_copies_its_value():
    stored = "db pass %s\nend" % KEY
    assert save(stored, lambda s: s + "\nalso [redacted 1]", (KEY,)) == stored + "\nalso " + KEY


def test_restore_takes_text_without_a_marker_as_typed():
    stored = "db pass %s\nend" % KEY
    typed = lambda s: "db pass [redacted 1]\nnew line\nrotated: %s" % OTHER    # a new line, and a secret typed in
    assert save(stored, typed, (KEY,)) == "db pass %s\nnew line\nrotated: %s" % (KEY, OTHER)
    assert save(stored, lambda s: "all typed again " + KEY, (KEY,)) == "all typed again " + KEY
    assert save(stored, lambda s: "", (KEY,)) == ""
    assert save("", lambda s: "nothing secret", (KEY,)) == "nothing secret"


def test_restore_refuses_a_marker_that_names_no_value():
    stored = "db pass %s\nend" % KEY
    for edit in ("db pass [redacted]", "db pass [redacted 2]", "db pass [redacted 0]", "db pass [redacted 01]",
                 "db pass [redacted 1x]", "db pass [redacted one]",    # bare, unknown, edited
                 "db pass [redacted 1", "db pass [Redacted 1]", "db pass [ redacted 1]", "db pass [REDACTED]",
                 "db pass [redacted 1]] [redacted"):    # damaged (R20): refused, never dropped as typed text
        assert save(stored, lambda s: edit + "\nend", (KEY,)) is None, edit


def test_restore_a_marker_shaped_text_in_the_stored_notes_round_trips():
    """Marker text someone typed or appended into the raw notes is numbered like a hidden value whose raw text is
    itself: it reads as a number, goes back as itself, and never takes another value's number."""
    stored = ("see [redacted] and [redacted 2] or [redacted note]\nkey %s\n[redacted [redacted 1] end\n"
              "[ Redacted x] and [REDACTED" % KEY)    # damaged ones too, by the same loose pattern a save refuses (R20)
    v, raws = scrub.notes_view(stored, (KEY,), None)
    assert untag(v) == ("see [redacted 1] and [redacted 2] or [redacted 3]\nkey [redacted 4]\n[redacted 5] [redacted 6] end\n"
                        "[redacted 7] and [redacted 8]")
    assert raws == ["[redacted]", "[redacted 2]", "[redacted note]", KEY, "[redacted", "[redacted 1]", "[ Redacted x]",
                    "[REDACTED"]
    assert redact(stored, (KEY,)) == stored.replace(KEY, M)    # redact() leaves marker text as it was
    assert save(stored, lambda s: s, (KEY,)) == stored
    assert save(stored, lambda s: s.split("\n", 1)[1], (KEY,)) == stored.split("\n", 1)[1]
    assert save(stored, lambda s: s.replace(mark(s, 4), mark(s, 2)), (KEY,)) == \
        stored.replace("key " + KEY, "key [redacted 2]")    # the literal's number: the literal, as stored


def test_redact_hides_a_secret_inside_marker_shaped_text_and_the_view_hides_such_text_whole():
    """redact() scans every character: marker-shaped text is no hiding place for a secret on any door (the API, pushes,
    the triage model, the stream). Only the notes view sets such text aside, hidden whole and numbered, so it may hide
    more than redact() there, never less, and the door leaves that view as it is."""
    tok = "gh" "p_" + "Ab1" * 12
    for front, back in (("[redacted ", "]"), ("[Redacted ", ""), ("[ redacted ", "]"), ("x [redacted ", "] y")):
        for secret in (KEY, tok):
            text = front + secret + back
            shown = redact(text, (KEY,))
            assert secret not in shown and M in shown, text
            v, raws = scrub.notes_view(text, (KEY,), None)
            assert secret not in v and redact(v, (KEY,)) == v and secret in "".join(raws), text
            assert save(text, lambda s: s, (KEY,)) == text and save(text, lambda s: s + "\nmore", (KEY,)) == text + "\nmore"
    assert redact("[redacted] and [redacted 12]", ("redacted",)) == "[redacted] and [redacted 12]"    # exact markers kept


def test_restore_a_value_moved_away_from_its_label_is_refused_so_it_never_shows():
    stored = "db password: Hunter2pass9\nother line"    # a pattern-only secret: the door hides it by its keyword
    shown = view(stored)
    assert untag(shown) == "db password: [redacted 1]\nother line"
    with pytest.raises(scrub.Shown):    # a pattern-only secret moved away from its label would show (R19)
        scrub.restore(shown.replace("db password: ", "db: "), shown, stored, (), None)
    with pytest.raises(scrub.Shown):
        scrub.restore(shown + "\nsee [redacted 1]", shown, stored, (), None)    # a copy with no label
    assert scrub.restore(shown.replace("other line", "db pass" "word: [redacted 1]"), shown, stored, (), None) == \
        stored.replace("other line", stored.split("\n")[0])    # a copy after its label stays hidden: saved
    assert scrub.restore(shown, shown, stored, (), None) == stored


def test_restore_under_another_secret_set_or_after_a_change_is_stale_so_no_value_is_lost():
    stored = "a %s b %s" % (KEY, OTHER)
    page_read = view(stored, (KEY, OTHER))    # the page read the notes while both were known
    assert untag(page_read) == "a [redacted 1] b [redacted 2]"
    with pytest.raises(scrub.Stale):    # KEY left the set: the notes read otherwise now
        scrub.restore(page_read, page_read, stored, (OTHER, "Mn7bVc6XzAs5DfGh"), None)
    assert scrub.restore(page_read, page_read, stored, (KEY, OTHER), None) == stored
    with pytest.raises(scrub.Stale):    # a rotation: OLD left, NEW came
        save("api key: %s\napi key: %s" % (KEY, OTHER), lambda s: s, (KEY,), (OTHER,))
    with pytest.raises(scrub.Stale):    # a key added: the numbers would shift
        save("a %s b %s" % (KEY, OTHER), lambda s: s, (KEY,), (KEY, OTHER))
    with pytest.raises(scrub.Stale):    # the notes changed since the read (an append): the save would drop the new line
        scrub.restore(page_read + "\nmore", page_read, stored + "\nappended", (KEY, OTHER), None)
    with pytest.raises(scrub.Stale):    # the plain door's form is not the view
        scrub.restore(redact(stored, (KEY, OTHER)), redact(stored, (KEY, OTHER)), stored, (KEY, OTHER), None)


def test_restore_a_private_key_block_a_pattern_finds_is_one_hidden_value():
    stored = "x\n" + PEM + "\n" + TOK + "\ny"
    assert untag(view(stored)) == "x\n[redacted 1]\n[redacted 2]\ny"
    assert scrub.notes_view(stored, (), None)[1] == [PEM, TOK]
    assert save(stored, lambda s: s) == stored
    assert save(stored, lambda s: s.replace("\n" + mark(s, 2), "\nrotate this! (2026)\n" + mark(s, 2))) == \
        "x\n" + PEM + "\nrotate this! (2026)\n" + TOK + "\ny"
    assert save(stored, lambda s: "x\n[redacted 1]\ny") == "x\n" + PEM + "\ny"    # the token's line deleted
    assert save(stored, lambda s: "x\n[redacted 2]\ny") == "x\n" + TOK + "\ny"    # the key's line deleted


def test_restore_a_key_file_block_is_one_hidden_value():
    """The user's own key, its body lines known values: the private-key rule takes the block whole first (R17), so it
    is one hidden value (each body line was one before), and a known value moves freely (R19)."""
    known = tuple(PEM_BODY)
    stored = "key:\n" + PEM + "\nend"
    v = view(stored, known)
    assert untag(v) == "key:\n[redacted 1]\nend" and scrub.notes_view(stored, known, None)[1] == [PEM]
    assert save(stored, lambda s: s, known) == stored
    assert save(stored, lambda s: s + "\nmore", known) == stored + "\nmore"
    assert save(stored + "\nlast", lambda s: "key:\nend\nlast", known) == "key:\nend\nlast"    # the pasted key deleted whole
    assert save(stored, lambda s: "key:\nend\n[redacted 1]", known) == "key:\nend\n" + PEM    # moved below "end"
    alone = "body: " + PEM_BODY[2] + " (moved)"    # a known value moved anywhere stays hidden
    assert save(alone, lambda s: "elsewhere [redacted 1]", known) == "elsewhere " + PEM_BODY[2]


# An unencrypted OpenSSH key's first body line is the same in every key of its type: the format's public prefix. Every
# line after it here is made up (no real key anywhere).
SSH_FIRST = "b3BlbnNzaC1r" + "ZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW"
SSH_HEAD, SSH_TAIL = "-----BEGIN OPENSSH " "PRIVATE KEY-----", "-----END OPENSSH " "PRIVATE KEY-----"


def _ssh_key(seed):
    import random
    rnd = random.Random(seed)
    chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ" + "abcdefghijklmnopqrstuvwxyz" + "0123456789+/"
    return [SSH_FIRST] + ["".join(rnd.choice(chars) for _ in range(70)) for _ in range(4)]


def test_a_known_line_shared_by_every_key_of_a_type_does_not_unhide_another_key():
    """R17: the user's own key in secret_paths makes its generic first line a known value. Taken before the private-key
    rules, it put a marker inside every other key of that type, and both rules missed: four of five body lines showed.
    The blocks are taken first now, in redact(), the stream and the notes view."""
    from hkcore import secretfiles, web
    mine, other = _ssh_key(1), _ssh_key(2)
    block = lambda body, nl="\n": SSH_HEAD + nl + nl.join(body) + nl + SSH_TAIL
    known = tuple(secretfiles.values_of(block(mine) + "\n"))
    assert SSH_FIRST in known
    for text in ("x\n" + block(other) + "\ny", "x\n" + block(mine) + "\ny", "x " + block(mine, "\\n") + " y",
                 "x " + block(other, "\\n") + " y", "  k: |\n" + "\n".join("    " + l for l in block(other).split("\n"))):
        shown = redact(text, known)
        assert not any(line in shown for line in mine[1:] + other[1:]), text
        v = scrub.notes_view(text, known, None)[0]
        assert not any(line in v for line in mine[1:] + other[1:]) and redact(v, known) == v
        door, out = web._LineDoor(lambda: known), []
        for line in text.splitlines(True):
            out += door.feed(line)
        streamed = "".join(out + door.end())
        assert not any(line in streamed for line in mine[1:] + other[1:]) and streamed == shown, text


def test_redact_and_the_notes_view_are_one_pipeline_over_a_random_corpus():
    """The reviewer's fuzz as a test (a fixed seed): over random notes from the corpus (logs, key files, secrets, marker
    text, PEM blocks, cut pieces), the view with its numbers rendered back (marker text the notes held as itself, a
    hidden value as [redacted]) is redact() exactly; the door leaves the view as it is; the view saved as it is
    round-trips; and any reshuffle of its lines (moves, copies, deletes) saves each value with its marker."""
    import random
    import hk_secret_corpus as corpus
    from hkcore import secretfiles
    known = tuple(dict.fromkeys(v for t in corpus.FILES.values() if isinstance(t, str) for v in secretfiles.values_of(t)))
    pieces = list(corpus.LOGS) + [t for t in corpus.FILES.values() if isinstance(t, str)] + list(corpus.SECRETS.values())
    pieces += ["[redacted]", "[redacted 3]", "[redacted 2 bcdfg]", "[redacted 4 zzzz]", "[redacted x]", "[Redacted",
               "plain words", corpus.PEM, "\n".join(_ssh_key(3)),
               SSH_HEAD + "\n" + "\n".join(_ssh_key(4)) + "\n" + SSH_TAIL, "curl -u u:ab" + known[0],
               "https://u:x" + known[0] + "y@example.com", "key " + known[0][:10], "token: " + KEY]
    known += (SSH_FIRST, KEY)
    numbered = re.compile(r"\[redacted (\d+)(?: [0-9bcdfghjklmnpqrstvwxz]{5})?\]")
    rnd = random.Random(7)
    for _ in range(1500):
        stored = "\n".join(rnd.choice(pieces) for _ in range(rnd.randrange(1, 6)))
        s, marks = scrub._hidden(stored, known, scrub.MARK)    # the view's marks: which are marker text
        v, raws = scrub.notes_view(stored, known, None)
        lit = [literal for _, _, literal in marks]
        assert numbered.sub(lambda m: raws[int(m.group(1)) - 1] if lit[int(m.group(1)) - 1] else M, v) == \
            redact(stored, known)
        assert redact(v, known) == v
        assert scrub.restore(v, v, stored, known, None) == stored
        lines = v.split("\n")
        order = [rnd.randrange(len(lines)) for _ in range(rnd.randrange(len(lines) + 2))]
        sent = "\n".join(lines[i] for i in order)
        expect = "\n".join(numbered.sub(lambda m: raws[int(m.group(1)) - 1], lines[i]) for i in order)
        try:
            assert scrub.restore(sent, v, stored, known, None) == expect
        except scrub.Shown:    # a pattern-only value cut off from its label by the reshuffle (R19): it would show
            assert any(raw in redact(expect, known) for raw, l in zip(raws, lit) if not l and raw not in known)


def test_the_door_for_polls_answers_as_redact_tree_and_keeps_only_its_last_answer():
    door = scrub.Door()
    first = {"a": "x " + KEY, KEY: ["fine text here", 3], "short": "ok"}
    assert door.tree(first, (KEY,)) == scrub.redact_tree(first, (KEY,))
    assert door._memo[1] == {"x " + KEY: "x [redacted]", KEY: "[redacted]", "fine text here": "fine text here"}
    # "a", "short" and "ok" are under SHORTEST: never kept
    second = {"b": "other text now"}
    assert door.tree(second, (KEY,)) == second and set(door._memo[1]) == {"other text now"}    # bounded by one answer
    door._memo[1]["other text now"] = "stale"
    assert door.tree(second, ("Zx8cVb7NmLk6JhGf",)) == second    # a new known set starts empty


def test_the_door_keeps_one_memo_and_two_threads_over_a_change_of_the_set_stay_exact():
    import threading
    door = scrub.Door()
    answer = {"line one": "plain text about myapp", "key": "token " + KEY + " here", "other": "x " + OTHER + " y"}
    sets = [(KEY,), (KEY, OTHER), (OTHER,)]
    want = {k: scrub.redact_tree(answer, k) for k in sets}
    assert isinstance(door._memo, tuple) and len(door._memo) == 2    # one attribute, read once and replaced whole
    bad = []

    def hammer(k):
        for _ in range(3000):
            if door.tree(answer, k) != want[k]:
                bad.append(k)

    threads = [threading.Thread(target=hammer, args=(k,)) for k in sets]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert bad == []
    for k in sets:    # whatever call came last, the next one under any set is exact
        assert door.tree(answer, k) == want[k]


def _rule_lines():
    """A line for each of scrub's rules, every value made up and built from pieces (no literal is a key format)."""
    b = "Ab1" * 14
    return [
        "sk-" "ant-api03-" + b, "sk-" "or-v1-" + "a1" * 20, "sk-" "proj-" + b, "gh" "p_" + b, "gl" "pat-" + b,
        "AI" "za" + ("A1b" * 12)[:35], "AQ." + b, "ya" "29." + b, "AK" "IA" + "ABCDEFGH12345678", "xo" "xb-" + "1234567890ab",
        "hf" "_" + b, "jina" "_" + b, "gs" "k_" + b, "xa" "i-" + b, "r8" "_" + b, "tskey-" "auth-" + "Ab1Cd2-" + b,
        "np" "m_" + b[:36], "pypi-" "AgE" + b + b, "dckr" "_pat_" + b, "sk" "_live_" + b, "123456789:" "AA" + b[:33],
        "AA" "AA" + "Ab1Cd2E" + ":APA" "91b" + (b * 4)[:134], "Ab1" "7Q~" + b[:31],
        "SG." + b[:22] + "." + (b * 2)[:43], "ey" "J" + b[:9] + ".ey" "J" + b[:9] + "." + b[:9],
        "$2b$12$" + (b * 2)[:53], "A" * 21 + "M" + ("b1%2B" * 19)[:94],
        "https://alice:" + "Pw1" "x9q" + "@example.com/", "Authorization: token " + b[:18], "Bearer " + b[:18],
        "sshpass -p " + "Pw1" "x9q", "mysql -u alice -p" + "Pw1" "x9q", "curl -u alice:" + "Pw1" "x9q" + " https://example.com",
        "--to" "ken=" + b[:12], 'pass' 'word: "' + b[:12] + '"', "pass" "word: '" + b[:12] + "'", "tok" "en=" + b[:12],
        "pass" "word " + b[:12], "Ab1cd-Ef2gh-Ij3kl-Mn4op-Qr5st", "known " + KEY + " value",
        # the private-key rule with a prefix on every line (the old third rule's case)
        "".join("u[1]: " + x + "\n" for x in ["-----BEGIN " "PRIVATE KEY-----"] + _runs(2, 5)) + "u[1]: -----END " "PRIVATE KEY-----",
    ]


def _runs(n, seed, width=64):
    """n made-up base64 body lines of `width`, each holding both cases (the private-key rule's runs)."""
    import random
    rnd = random.Random(seed)
    chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ" + "abcdefghijklmnopqrstuvwxyz" + "0123456789+/"
    out = []
    while len(out) < n:
        line = "".join(rnd.choice(chars) for _ in range(width))
        if re.search("[a-z]", line) and re.search("[A-Z]", line):
            out.append(line)
    return out


RULE_NOTES = ["intro\n  %s\nmiddle: plain\n%s again\nend" % (line, line) for line in _rule_lines()] + [
    "a\n" + PEM + "\nb", "key: |\n" + "\n".join("    " + x for x in PEM.split("\n")) + "\nb",    # indented (YAML)
    "a\n" + PEM.replace("-----END PRIVATE KEY-----", "-----END PRIVATE KEY----------BEGIN PRIVATE KEY-----\n" +
                        PEM_BODY[0] + "\n-----END PRIVATE KEY-----") + "\nb",    # two blocks run together
    "a\n" + PEM.rsplit("\n", 1)[0] + "\nb",    # a head with no tail: the rule takes the rest
    "a\n" + PEM + "\n" + TOK + "\n" + PEM + "\nz"]


def test_every_rule_has_a_line_in_the_view_proof():
    lines = _rule_lines()
    for rx in scrub._TOKENS + [rx for rx, _ in scrub._VALUES]:
        assert any(rx.search(line) for line in lines + RULE_NOTES), rx.pattern[:40]


def test_the_view_passes_the_door_unchanged_under_every_rule():
    """The door redacts every answer again, the notes view too: redact(view) == view must hold, or a page would read
    another text than the save checks `read` against. A numbered marker starts with `[`, which no rule takes as a value
    (VAL and the quoted key-value rules refuse it as a first character, the others' checks call it a placeholder), and
    its number is too short for any token rule. Each rule's line, and each keyword and separator form in front of a
    marker, and the view reads as redact()'s text with the markers numbered."""
    fronts = ["token: ", "token=", "token = ", 'token="', "token='", "pass" "word ", "--to" "ken ", "--to" "ken=",
              "Bearer ", "Authorization: token ", "https://alice:", "sshpass -p ", "mysql -u alice -p", "curl -u alice:",
              "secret_key: ", "api" "key=", "", "-----BEGIN " "PRIVATE KEY-----\n", "x "]
    texts = list(RULE_NOTES) + [f + KEY + tail for f in fronts for tail in ("", "@example.com/", " end", "'", '"')]
    for stored in texts:
        v, raws = scrub.notes_view(stored, (KEY,), None)
        assert redact(v, (KEY,)) == v, stored
        assert scrub.MARK.sub(M, v) == redact(stored, (KEY,)), stored
        assert save(stored, lambda s: s, (KEY,)) == stored
        # (a head then KEY is no key cut short: KEY does not start as a key's first line does, so text added after it
        # changes nothing)
        assert save(stored, lambda s: s + "\nadded", (KEY,)) == stored + "\nadded"
    for n in (1, 9, 99, 999):
        for f in fronts:
            line = f + "[redacted %d]" % n
            assert redact(line, (KEY,)) == line, line
    # a named marker: no rule can start inside its tag, and the tag is under KNOWN_MIN, so no tag is ever a hit
    import random
    rnd = random.Random(11)
    alphabet = "0123456789bcdfghjklmnpqrstvwxz"
    tags = ["00000", "zzzzz", "pwddd", "pw000", "48213"] + ["".join(rnd.choice(alphabet) for _ in range(5))
                                                            for _ in range(300)]
    for n in (1, 9, 99, 999, 9999):
        for tag in tags:
            for f in fronts:
                line = f + "[redacted %d %s]" % (n, tag)
                assert redact(line, (KEY,)) == line, line


def _blocks_without_end():
    """Key fragments with no END line (what `head -4` or a read with a limit gives): a head and 1 to 3 body lines, in
    plain, escaped and double-escaped (JSON in JSON) form. Made up past the OpenSSH format's public prefix."""
    heads = ["-----BEGIN " "PRIVATE KEY-----", SSH_HEAD, "-----BEGIN RSA " "PRIVATE KEY-----"]
    out = []
    for h in heads:
        for body in (PEM_BODY, _ssh_key(9)):
            for n in (1, 2, 3):
                for nl in ("\n", "\\n", "\\\\n"):
                    out.append(h + nl + nl.join(body[:n]) + nl)
    return out


def test_a_block_with_no_end_does_not_hide_a_secret_on_the_next_line_from_its_rule():
    """R25: the first lines of a key, then a token on the next line. The no-END rule's class ran into the token's
    letters up to `_`, and with the rules taking turns no later rule could match the rest, so it showed. Every rule now
    looks at the same text and the hits are one union: a dozen token kinds, a known value, `password:`, `token=` and a
    URL password after such a block are hidden."""
    b = "Ab1" * 14
    tokens = ["gh" "p_" + b, "gl" "pat-" + b, "hf" "_" + b, "jina" "_" + b, "gs" "k_" + b, "xa" "i-" + b, "r8" "_" + b,
              "sk-" "ant-api03-" + b, "sk-" "proj-" + b, "np" "m_" + b[:36], "dckr" "_pat_" + b, "sk" "_live_" + b,
              "xo" "xb-" + "1234567890ab", "AI" "za" + ("A1b" * 12)[:35], KEY]
    four = "-----BEGIN " "PRIVATE KEY-----\n" + "\n".join(PEM_BODY[:3]) + "\n"
    for secret in tokens:
        for text in (four + secret, four + secret + "\nmore", four + "\n" + secret):
            assert secret[4:] not in redact(text, (KEY,)), secret[:6]
            assert secret[4:] not in scrub.notes_view(text, (KEY,), None)[0]
    for line, value in (("password: ", "Hunter2" "pass9x"), ("token=", "Ab1" * 5), ("https://alice:", "Pw1" "x9q")):
        text = four + line + value + ("@example.com/" if line.startswith("https") else "")
        assert value not in redact(text), line
    # a known value that is the URL's user no longer stops the URL-password rule seeing the password after it
    assert "Pw1" "x9q" not in redact("https://%s:%s@example.com/" % (KEY, "Pw1" "x9q"), (KEY,))


def test_whatever_a_sample_hides_alone_it_hides_after_a_key_fragment():
    """The rules' order no longer matters: each rule's sample, after any key fragment with no END (plain, escaped,
    double-escaped) and a line break, a space or an escaped break, hides at least what it hides after plain text."""
    samples = _rule_lines() + ["password: " + "Hunter2" "pass9x", "token=" + "Ab1" * 5,
                               "https://alice:" + "Pw1" "x9q" + "@example.com/"]
    for frag in _blocks_without_end():
        for sep in ("\n", " ", "\\n"):
            for sample in samples:
                alone = "x" + sep + sample
                hidden = [sample[x - 1 - len(sep):y - 1 - len(sep)] for x, y in scrub.hidden_spans(alone, (KEY,))
                          if x >= 1 + len(sep)]
                after = frag + sep + sample
                shown = redact(after, (KEY,))
                for piece in hidden:
                    assert len(piece) < 6 or piece not in shown, (sample[:12], sep)


def test_a_double_escaped_private_key_is_hidden():
    """R30: a key inside JSON inside JSON has `\\\\n` for its line breaks; the private-key rules take one or more
    backslashes before n or r."""
    for nl in ("\\n", "\\\\n", "\\\\\\\\n", "\\r\\n"):
        text = '{"k": "' + "-----BEGIN " "PRIVATE KEY-----" + nl + nl.join(PEM_BODY) + nl + "-----END " "PRIVATE KEY-----" + '"}'
        assert not any(line in redact(text) for line in PEM_BODY), nl
        open_ = '{"k": "' + "-----BEGIN " "PRIVATE KEY-----" + nl + nl.join(PEM_BODY[:2])
        assert not any(line in redact(open_) for line in PEM_BODY[:2]), nl


def test_marker_numbers_have_at_most_four_digits_and_scrub_labels_are_text():
    """R28: `[redacted N]` takes 1 to 4 digits, so a digits-only password of 6 or more inside `[redacted ...]` is never
    taken for a marker; R29: claude-scrub's `[REDACTED:label]` (from a turn's tool output) is text, not a marker."""
    pin = "48213907"    # made up: a digits-only password, known from a secret file
    assert pin not in redact("seen [redacted %s] here" % pin, (pin,))
    v, raws = scrub.notes_view("seen [redacted %s] here" % pin, (pin,), None)
    assert pin not in v and redact(v, (pin,)) == v
    stored = "db pass %s\nend" % KEY
    assert save(stored, lambda s: s + "\n[redacted 12345]", (KEY,)) is None    # five digits: no marker, refused
    label = "[REDACTED" ":key-value]"
    assert save(stored, lambda s: s + "\ncopied " + label, (KEY,)) == stored + "\ncopied " + label    # as typed
    assert label in view("copied " + label + " here")


def test_a_literal_marker_text_left_unchanged_saves():
    """R26: R19 checks a value put back against where redact() hides; marker text the notes held is no value, so an
    unchanged save with a literal `[redacted` beside a pattern-only secret is saved (it was a 409)."""
    stored = "pw: " + "Hunter2" "pass9x" + "\nnote [redacted\nend"
    assert save(stored, lambda s: s) == stored
    assert save(stored, lambda s: s + "\nmore") == stored + "\nmore"


def test_the_extra_hit_rounds_are_capped_so_planted_text_costs_linear_time(monkeypatch):
    """R32: a chain of glued telegram-shaped tokens, each ending in a digit, needs the one before blanked for its
    `(?<![0-9])`: one more round a token. Capped at EXTRA_ROUNDS (the measured reason is beside it), 800 of them (37
    KB) take a handful of rounds, not 801 (8.9 s uncapped)."""
    import time
    calls = []
    real = scrub._hits_once
    monkeypatch.setattr(scrub, "_hits_once", lambda t, k: calls.append(1) or real(t, k))
    tok = "1234567890:AA" + "b" * 32 + "7"    # made up
    text = "x " + tok * 800 + " end"
    start = time.process_time()
    out = redact(text)
    assert len(calls) <= 1 + scrub.EXTRA_ROUNDS and time.process_time() - start < 1
    assert out.startswith("x [redacted]")


def test_a_json_escape_before_a_token_counts_as_its_edge():
    """R33: a rule that refuses a letter or digit before its match also takes a JSON escape there (`\\n`, `\\r`,
    `\\t`), as text a tool prints as JSON has: each token kind, a netrc password, a Nextcloud app password and a
    `mysql -p` command right after `\\n`."""
    b = "Ab1" * 14
    for secret in ("hf" "_" + b, "xa" "i-" + b, "r8" "_" + b, "AQ." + b, "sk" "_live_" + b, "sk" "_test_" + b,
                   "rk" "_live_" + b, "sk-" + "A1b2" * 9, "1//0" + b, "Ab1cd-Ef2gh-Ij3kl-Mn4op-Qr5st"):
        for esc in ("\\n", "\\r", "\\t"):
            text = '{"log": "first line' + esc + secret + ' rest"}'
            assert secret[3:] not in redact(text), (secret[:5], esc)
    netrc = '{"file": "machine example.com\\nlogin alice\\npassword ' + "Hunter2" "pass9x" + '\\n"}'
    assert "Hunter2" "pass9x" not in redact(netrc)
    assert "Pw1" "x9q" not in redact('{"cmd": "cd /tmp\\nmysql -u alice -p' + "Pw1" "x9q" + ' myapp"}')
    assert "pw" in redact("the \\npw is plain text") and "plain" in redact("the \\npw is plain text")    # no value


def test_repeated_heads_with_no_end_cost_linear_time():
    """R35: the END-seeking private-key rule stops at the next `-----BEGIN ` (claude-scrub's S9), so 256 KiB of heads
    with no END (grep output, or planted log text) is not quadratic (6.4 s before; about 0.35 s measured here)."""
    import time
    text = ("-----BEGIN " "PRIVATE KEY-----\n" + PEM_BODY[0] + "\n") * (256 * 1024 // 84)
    start = time.process_time()
    out = redact(text)
    assert time.process_time() - start < 3 and PEM_BODY[0] not in out
    two = "x\n" + PEM.replace("-----END", "-----BEGIN " "PRIVATE KEY-----\n" + PEM_BODY[1] + "\n-----END") + "\ny"
    assert not any(line in redact(two) for line in PEM_BODY)    # a head inside a block still ends hidden


def test_a_bounded_gap_counts_each_hit_as_one_character():
    """R39: `curl-user` looks 300 characters ahead and `short-flag` 200, measured on the text as the old rewriting
    left it, a hit as `[redacted]`. Each hit counts as one character in the extra rounds, so a long token or known value
    in that gap no longer pushes the password out of reach."""
    jwt = "ey" "J" + "A" * 120 + ".ey" "J" + "B" * 120 + "." + "C" * 124    # made up, 370 characters
    pw = "Pw1" "x9qZ"
    long_known = "K" + "a1" * 124 + "Z"    # made up, 250 characters
    for text, known in (('curl https://example.com -H "Authorization: Bearer %s" -u alice:%s' % (jwt, pw), ()),
                        ('mysql --init-command="%s" -u root -p%s' % (long_known, pw), (long_known,)),
                        ('redis-cli -h example.com "%s" -a %s' % (long_known, pw), (long_known,))):
        assert len(text) > 250 and pw not in redact(text, known), text[:20]


def test_mysql_p_as_the_first_argument_is_hidden():
    """claude-scrub's change of 2026-12-07 to `short-flag`, copied: mysql's `-p` as the command's first argument is
    hidden; a later `-p` on the line whose value starts `$ { < * [` no longer hides a first value, nor (its change of
    the same day, PLACEHOLDER_VALUE) one whose value is a placeholder word or a run of `x` and `*`; find's print and
    prune primaries after a path or name ending in mysql are no value. The flag is split in this file's text, so no rule
    reads it as one."""
    import time
    p = "-" "p"
    pw, short = "Zq7" "Kx2mW9aP", "hunt" "erx"    # made up; the second under 8 characters, letters only
    first = ("mysql " + p + "{} db", "mysqldump " + p + "{} db > d.sql", "mariadb " + p + "{}",
             "mysqladmin " + p + "{} status", "mysql\t" + p + "{} db", "/usr/bin/mysql " + p + "{} -h db",
             "mysql " + p + "'{}' db", "mysql " + p + '"{}" db', "x\\nmysql " + p + "{} db",
             '{{"command": "mysql ' + p + '{} -e \\"show tables\\""}}', "cd x && mysqldump " + p + "{} db",
             # a later `-p$X` or `-p<x>` on the line, whose match not_placeholder dropped, hid the first value
             "mysql " + p + "{} app   # or mysql " + p + "$MYSQL_PWD app",
             "Run `mysqldump " + p + "{} app > a.sql` then `mysql -u app " + p + "<password> app < a.sql`.",
             "mysql " + p + "{} -u root " + p + '"$MYSQL_PWD" db',
             # nor a later word placeholder or run of `x` and `*`, in any case, quoted or not
             "mysql " + p + "{} app   # or mysql " + p + "PASSWORD app", "mysql " + p + "{} db; mysql " + p + "xxxx db",
             "mysql " + p + "{} -u root " + p + "'****' db", "mysqldump " + p + "{} db && mysql " + p + "Secret db",
             "mysql " + p + "{} db  # mysql " + p + "pass123")
    for shape in first:
        for value in (pw, short):
            out = redact(shape.format(value))
            assert value not in out and "[redacted]" in out, shape
    # Left as before: `-p` alone or before a blank (mysql then asks); a placeholder; under 4 characters; a longer word
    # holding the command's name; `-P` (the port). And find's primaries after a path or name ending in mysql.
    for text in ("mysql " + p, "mysql " + p + " db", "mysqldump " + p + " -u root db", "mysql " + p + "\t-h db",
                 "mysql " + p + "$PW db", "mysql " + p + '"$PW" db', "mysql " + p + "${PW}",
                 "mysql " + p + "$(cat pw) db", "mysql " + p + "xxxx", "mysql " + p + "<password>",
                 "mysql " + p + "PASSWORD", "mysql " + p + "********", "mysql " + p + "…", "mysql " + p + "\n" + pw,
                 "mysql " + p + "ab1 db", "mysql-shell " + p + pw, "x.mysql " + p + pw,
                 "mysql -P3306 -h db", "find /var/lib/mysql " + p + "rint", "find / -name mysql " + p + "rint0",
                 "find /var/lib/mysql " + p + "rune", "find / -name mysql " + p + "rintf '%p\\n'",
                 "find /var/lib/mysql " + p + "rune -o -name x " + p + "rint"):
        assert redact(text) == text, text
    # A value that only starts as a placeholder word or an `x` run is a value (the word must end the value)
    for value in ("Secret" "Q7z", "pass" "word9x", "xxxx" "Zq7K"):
        out = redact("mysql " + p + value + " db")
        assert value not in out and "[redacted]" in out, value
    # A value that starts as a find primary does but goes on with a letter, a digit or `_` is a value.
    for text, value in (("mysql " + p + "rint" "Abc12", "rint" "Abc12"),
                        ("mysqldump " + p + "rune" "_x7 db", "rune" "_x7")):
        assert value not in redact(text), text
    # Linear time: the options part is tried first, then the flag right after the command word, one more try per
    # command word. claude-scrub measured 0.19 to 1.16 s of CPU for this rule alone on such 100k-unit lines (in Docker,
    # 2026-12-07, at load ~10 with 24 copies at once); 10 s is 8.6x the slowest, and a gap with no bound is minutes.
    rx = next(re.compile(pattern) for name, pattern, _ in scrub.VALUE_RULES if name == "short-flag")
    for unit in ("mysql ", "mysql " + p + " ", "mysql " + p + "ab1 ", "mariadb mysql mysqladmin ",
                 "mysql -u r " + p + "$PASS ", "find /var/lib/mysql " + p + "rune "):
        start = time.process_time()
        assert not any(True for _ in rx.finditer(unit * 100_000)), unit
        assert time.process_time() - start < 10, unit


def test_a_token_right_after_a_colour_code_is_hidden_in_redact_the_view_and_the_stream():
    """R44 (claude-scrub's S19): a colour code's last letter (`m`, `K`) glued to a token failed the token's
    `(?<![A-Za-z0-9])`. Each ANSI CSI sequence, raw or JSON-escaped, is one space to the rules, positions mapped back,
    so the codes stay and the token goes."""
    from hkcore import web
    b = "Ab1" * 12
    shapes = [("\x1b[32m", "hf" "_" + b, "\x1b[0m"),    # a coloured token
              ("x \x1b[01;31m\x1b[K", "gh" "p_" + b, "\x1b[m\x1b[K y"),    # grep --color=always's match
              ("\x1b[1m", "sk-" + "A1b2" * 9, ""),
              ('{"log": "\\u001b[32m', "hf" "_" + b, '\\u001b[0m"}')]    # as JSON escapes it
    for before, token, after in shapes:
        text = before + token + after + "\n"
        shown = redact(text)
        assert token[3:] not in shown and shown == before + "[redacted]" + after + "\n", repr(before)
        assert token[3:] not in scrub.notes_view(text, (), None)[0]
        door = web._LineDoor(lambda: ())
        assert "".join(door.feed(text) + door.end()) == shown
    assert "Hunter2" "pass9x" not in redact("password: \x1b[1m" + "Hunter2" "pass9x" + "\x1b[0m")    # after a label
    # A token glued after a letter by a code: with the code out the letter is its edge, so only the view with each
    # code one space sees it (the reason those windows stay beside the strip pass).
    for code in ("\x1b[0m", "\\u001b[0m", "\x1b]8;;\x1b\\"):
        text = "TOKEN" + code + "hf" "_" + b + " end\n"
        assert b not in redact(text) and b not in _streamed(text, 3), repr(code)


def test_a_bare_escape_bracket_never_eats_the_first_letter_of_a_token_or_a_known_value():
    """R47 (claude-scrub's S24): there a bare `ESC[` and a token's first letter read as one code and the token showed.
    Here the hits on the text as it is still find the token and the known value, and the collapse (any final byte)
    is what finds a value after a label behind a bare `ESC[`; `[mK]` alone would show that one."""
    from hkcore import web
    token, known = "hf" "_" + "Ab1" * 12, "Zq8wXy7vUt6sRp5oN4m"
    for esc in ("\x1b[", "\\u001b["):
        for value, keys in ((token, ()), (known, (known,))):
            text = "x " + esc + value + " y\n"
            shown = redact(text, keys)
            assert value[1:] not in shown and shown == "x " + esc + "[redacted] y\n", (esc, value)
            assert value[1:] not in scrub.notes_view(text, keys, None)[0]
            door = web._LineDoor(lambda keys=keys: keys)
            assert "".join(door.feed(text) + door.end()) == shown
        for label in ("password: ", "token=", "api_key = "):
            text = label + esc + "Hunter2" "pass9x y\n"
            assert "unter2" "pass9x" not in redact(text) and "unter2" "pass9x" not in scrub.notes_view(text, (), None)[0], label


def test_a_big_text_with_one_hit_costs_little_memory_in_the_extra_rounds():
    """The extra rounds and the colour-code view rescan only the lines that hold a hit or a code, mapped back by a
    bisect over the collapsed groups, never a list of positions as long as the text (claude-scrub's per-character
    lists cost about 76 bytes a character: +3 GB for 40 MB). 1 MiB with one line of hits and one colour code peaks at a
    few MB (3.9 measured)."""
    import tracemalloc
    lines = ["plain log line %06d with nothing secret in it at all\n" % i for i in range(20000)]
    lines[10000] = "token=" + "Ab1" * 5 + " and gh" "p_" + "Ab1" * 12 + "\n"
    lines[15000] = "\x1b[32mhf" "_" + "Ab1" * 12 + "\x1b[0m\n"
    text = "".join(lines)
    assert len(text) > 1 << 20
    tracemalloc.start()
    try:
        out = redact(text)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert "Ab1" * 5 not in out and peak < 32 << 20


# -- a known value as text may hold it escaped (N13) ---------------------------------------------------------------

ESCAPED = 'Tq7"mz' + "\\" + "k4/w'" + "p$9é" + "Lr2x"    # made up: every character JSON, a repr or a shell escapes


@pytest.mark.parametrize("form", ["raw", "json", "json-twice", "json-utf8", "repr", "shell"])
def test_a_known_value_with_punctuation_is_hidden_however_it_is_escaped(form):
    shown = {"raw": ESCAPED, "json": json.dumps(ESCAPED), "json-twice": json.dumps(json.dumps(ESCAPED)),
             "json-utf8": json.dumps(ESCAPED, ensure_ascii=False), "repr": repr(ESCAPED),
             "shell": "".join("\\" + c if c in "\"$'\\" else c for c in ESCAPED)}[form]
    out = scrub.redact("login with " + shown + " ok", (ESCAPED,))
    assert "[redacted]" in out and "Tq7" not in out and "Lr2x" not in out and "k4" not in out
    assert out.startswith("login with ") and out.endswith(" ok")


def test_an_astral_character_matches_its_surrogate_pair_escape():
    value = "Ab3" + "\U0001F600" + "zq8Wx"
    assert scrub.redact("x " + json.dumps(value) + " y", (value,)) == 'x "[redacted]" y'


def test_a_known_value_without_punctuation_is_matched_as_before():
    plain = "Gx5" + "Hk2Qm9Rt"
    assert scrub._trie_rx([plain]) == plain    # letters and digits are themselves: a literal, as fast as a find
    assert scrub.redact("a " + plain + " b", (plain,)) == "a [redacted] b"
    assert scrub.redact("a \\" + plain + " b", (plain,)) == "a \\[redacted] b"


def test_a_cut_piece_of_a_known_value_is_hidden_with_its_slash_escaped():
    value = "Ab1Cd2Ef3Gh4Ij5/" + "Kl6+Mn7Op8Qr9St0"
    head = json.dumps(value[:20]).replace("/", "\\/")
    tail = value[-20:].replace("/", "\\\\/")
    assert scrub.redact("cut " + head + "...", (value,)) == 'cut "[redacted]"...'
    assert scrub.redact("cut " + tail + " x", (value,)) == "cut [redacted] x"


@pytest.mark.parametrize("form", ["raw", "json", "json-twice", "json-u00"])
def test_a_known_value_holding_a_tab_is_hidden_however_it_is_escaped(form):
    value = "Hx4" + "\t" + "mq9Zt2"    # a TSV key-file line's value, made up
    shown = {"raw": value, "json": json.dumps(value), "json-twice": json.dumps(json.dumps(value)),
             "json-u00": json.dumps(value).replace("\\t", "\\u0009")}[form]
    out = scrub.redact("key " + shown + " end", (value,))
    assert "Hx4" not in out and "mq9Zt2" not in out and out.startswith("key ") and out.endswith(" end")


def test_a_long_run_of_backslashes_costs_one_scan():
    import time
    start = time.process_time()    # this process's CPU time: a loaded host stretches the wall clock, not the work
    scrub.redact("\\" * 200000, ('"ab' + "\\" + "cdefg",))
    assert time.process_time() - start < 2    # linear is ~0.1 s here; a scan per position would take minutes


# Every encoding a writer gives a character that is no ASCII letter or digit (claude-scrub's encoder block, copied):
# a value holding each kind of character, bare and inside {"msg": ...}. Secrets are built by concatenation.
import html as _html    # noqa: E402
import shlex as _shlex    # noqa: E402
import string as _string    # noqa: E402
import urllib.parse as _urlparse    # noqa: E402

ENC_VALUES = {"punct": "Pu" + _string.punctuation + "nctZq1", "space": "sp ac" + "e" + " two" + "Zw2",
              "control": "co\x00\x01\x07\x08\t\n\x0b\x0c\r\x1b\x1f\x7f" + "ntZe3",
              "latin": "Lx" + "é ÿ" + "tinZr4", "bmp": "bm" + "中€é" + "pZs5",
              "astral": "as" + "\U0001F600\U0001F511" + "tralZt6", "surrogate": "su" + "\udc00" + "r" + "\ud800" + "gtZu7"}


def _each(v, fn):
    return "".join(c if (c.isascii() and c.isalnum()) else fn(c) for c in v)


def _utf8(c):
    return c.encode("utf-8", "surrogatepass")


def _u_esc(c, fmt="\\u%04x"):
    u = c.encode("utf-16-be", "surrogatepass")
    return "".join(fmt % int.from_bytes(u[i:i + 2], "big") for i in range(0, len(u), 2))


def _py_esc(c):
    return "\\x%02x" % ord(c) if ord(c) < 256 else "\\u%04x" % ord(c) if ord(c) < 65536 else "\\U%08x" % ord(c)


def _html_named(v):
    return v.replace("&", "&amp;").replace('"', "&quot;").replace("'", "&apos;").replace("<", "&lt;").replace(">", "&gt;")


ENCODERS = {
    "json": lambda v: json.dumps(v)[1:-1],
    "json-noascii": lambda v: json.dumps(v, ensure_ascii=False)[1:-1],
    "json-twice": lambda v: json.dumps(json.dumps(v)[1:-1])[1:-1],
    "json-slash": lambda v: json.dumps(v)[1:-1].replace("/", "\\/"),
    "json-upper-hex": lambda v: _each(v, lambda c: _u_esc(c, "\\u%04X")),
    "json-every-punct-u": lambda v: _each(v, lambda c: _u_esc(c) if c not in '\\"' else json.dumps(c)[1:-1]),
    "json-html-safe": lambda v: "".join(("\\u%04x" % ord(c)) if c in "<>&='" else json.dumps(c)[1:-1] for c in v),
    "u-all": lambda v: _each(v, _u_esc),
    "u-all-twice": lambda v: json.dumps(_each(v, _u_esc))[1:-1],
    "repr-of-json": lambda v: repr(json.dumps(v))[1:-1],
    "ascii": lambda v: ascii(v)[1:-1],
    "py-all": lambda v: _each(v, _py_esc),
    "py-all-in-json": lambda v: json.dumps(_each(v, _py_esc))[1:-1],
    "x-bytes": lambda v: _each(v, lambda c: "".join("\\x%02x" % b for b in _utf8(c))),
    "octal-code": lambda v: _each(v, lambda c: "\\%03o" % ord(c) if ord(c) < 256 else _py_esc(c)),
    "octal-bytes": lambda v: _each(v, lambda c: "".join("\\%03o" % b for b in _utf8(c))),
    "octal-bytes-in-json": lambda v: json.dumps(_each(v, lambda c: "".join("\\%03o" % b for b in _utf8(c))))[1:-1],
    "percent": lambda v: _each(v, lambda c: "".join("%%%02X" % b for b in _utf8(c))),
    "percent-lower": lambda v: _each(v, lambda c: "".join("%%%02x" % b for b in _utf8(c))),
    "quote-plus": lambda v: _urlparse.quote_plus(v, errors="surrogatepass"),
    "html-dec": lambda v: _each(v, lambda c: "&#%d;" % ord(c)),
    "html-dec-zeros": lambda v: _each(v, lambda c: "&#%05d;" % ord(c)),
    "html-hex": lambda v: _each(v, lambda c: "&#x%X;" % ord(c)),
    "html-named": _html_named,
    "html-escape": _html.escape,
    "shlex-quote": _shlex.quote,
    "shell-posix": lambda v: "'" + v.replace("'", "'\\''") + "'",
    "shell-posix-in-json": lambda v: json.dumps("'" + v.replace("'", "'\\''") + "'")[1:-1],
    "sql": lambda v: v.replace("'", "''"),
    "csv": lambda v: v.replace('"', '""'),
    "csv-in-json": lambda v: json.dumps(v.replace('"', '""'))[1:-1],
}


@pytest.mark.parametrize("name", ENC_VALUES)
def test_a_known_value_is_hidden_in_every_encoding_a_writer_gives_it(name):
    value, known = ENC_VALUES[name], tuple(ENC_VALUES.values())
    failed = []
    for ename, enc in ENCODERS.items():
        try:
            shown = enc(value)
        except UnicodeError:    # a library that cannot write a lone surrogate
            continue
        for ctx in ("login with {} ok", '{{"msg": "{}"}}'):
            out = scrub.redact(ctx.format(shown), known)
            if value[-3:] in out or out.count("[redacted]") != 1:
                failed.append((ename, ctx, out))
    assert failed == []


@pytest.mark.parametrize("enc", ["json-slash", "percent", "html-hex", "u-all"])
def test_a_cut_piece_of_a_known_value_is_hidden_in_any_encoding(enc):
    value = "Ab1Cd2Ef3Gh4Ij5/" + "Kl6+Mn7Op8Qr9St0"
    shown = ENCODERS[enc]
    assert scrub.redact("cut " + shown(value[:20]) + "...", (value,)) == "cut [redacted]..."
    assert scrub.redact("cut " + shown(value[-20:]) + " x", (value,)) == "cut [redacted] x"


# -- an escape's backslash, encoded (P4, R5): `\"` put in a URL reads `%5C%22` --------------------------------------
# A value holding `\` and one holding `"`, made up; each escape's backslash written as URL, decimal or hex HTML write
# it. The probe's (p2b_bs_run.py) eight cases first.
P4_VALUES = {"backslash": "Ab" + "x7Kq2w" + "\\" + "Lm4Rt9Zp", "quote": "Cd" + "y8Jr3v" + '"' + "Nb5Su0Xo"}


def _p4_forms(value):
    """(what goes before the value, the value written) for each of the probe's four shapes."""
    j = json.dumps(value)[1:-1]
    return {"JSON then URL": ("https://x/?q=", _urlparse.quote(j, safe="")),
            "JSON twice then URL": ("https://x/?q=", _urlparse.quote(json.dumps(j)[1:-1], safe="")),
            "JSON then HTML": ("", j.replace("\\", "&#92;")), "URL": ("", _urlparse.quote(value, safe=""))}


@pytest.mark.parametrize("name", P4_VALUES)
def test_an_escaped_then_encoded_value_is_hidden(name):
    for form, (before, written) in _p4_forms(P4_VALUES[name]).items():
        out = scrub.redact("x " + before + written + " y", tuple(P4_VALUES.values()))
        assert out == "x " + before + "[redacted] y", form


def test_an_escape_written_with_every_punctuation_encoded_is_hidden():
    # Every character that is no letter or digit as a hex or decimal entity (OWASP's HTML encoder writes them so), or
    # %XX, after JSON's escape: an escape's encoded backslash right after another character's entity, after a value's
    # own `;`, `C` or backslash (where ENCODED_RUN_START checks a run's start), and a value's own backslash after
    # another layer (n or more)
    values = ("Ef" + "w2Hk7q" + '!"' + "Tg3" + "\\" + "Yp8Zr", "Qx" + "w2Hk7q" + ';"' + "Tg3C" + '"' + "Yp8Zr" + "\\" + '"' + "Lm2")
    for value in values:
        j = json.dumps(value)[1:-1]
        for written in (_each(j, lambda c: "&#x%x;" % ord(c)), _each(j, lambda c: "&#%d;" % ord(c)),
                        _each(json.dumps(j)[1:-1], lambda c: "&#x%X;" % ord(c)), _urlparse.quote(json.dumps(j)[1:-1], safe=""),
                        _urlparse.quote(j, safe="")):
            assert scrub.redact("x " + written + " y", values) == "x [redacted] y", written


def _u_every(v):    # every character that is no ASCII letter or digit as \uXXXX (.NET's and Go's JSON write some so)
    return "".join(c if c.isascii() and c.isalnum() else _u_esc(c) for c in v)


# R233: an escape written with letters (`\u0022`, `\n`, `\xc3`) whose backslash is then encoded: .NET's
# System.Text.Json (`"` and `+` as `\u0022`, `\u002B`), Go's encoding/json (`&` as `\u0026`), Python's json.dumps
# (`é` as `\u00e9`, an emoji as a surrogate pair, a line break as `\n`), a bytes repr; a value led by one (a root); a
# backslash written `\u005c`
P4_LETTER_VALUES = {
    "quote": ("Ab" + "x7Kq2w" + '"' + "Lm4Rt9Zp", _u_every), "plus": ("Cd" + "y8Jr3v" + "+" + "Nb5Su0Xo", _u_every),
    "ampersand": ("Ef" + "w2Hk7q" + "&" + "Tg3Yp8Zr", _u_every),
    "e-acute": ("Gh" + "u3Fd6s" + "\u00e9" + "Wb2Mn7Qa", lambda v: json.dumps(v)[1:-1]),
    "emoji": ("Op" + "q4Ws8d" + "\U0001F600" + "Qr7St3Uv", lambda v: json.dumps(v)[1:-1]),
    "line break": ("Ij" + "e5Qa1z" + "\n" + "Vc4Lp9Rt", lambda v: json.dumps(v)[1:-1]),
    "bytes": ("Kl" + "o2Xt8b" + "\u00e9" + "Rd6Hy3Ns", lambda v: _each(v, lambda c: "".join("\\x%02x" % b for b in _utf8(c)))),
    "led by a quote": ('"' + "Gx5Hk2Qm9Rt", _u_every), "backslash": ("Wx" + "j6Rv1n" + "\\" + "Yz3Ab6Cd", _u_every),
}


@pytest.mark.parametrize("name", P4_LETTER_VALUES)
def test_an_escape_written_with_letters_behind_an_encoded_backslash_is_hidden(name):
    value, escape = P4_LETTER_VALUES[name]
    e = escape(value)
    for written in (e, _urlparse.quote(e, safe=""), e.replace("\\", "&#92;"), e.replace("\\", "&#x5C;"),
                    _urlparse.quote(json.dumps(e)[1:-1], safe=""), json.dumps(e)[1:-1].replace("\\", "&#92;")):
        assert scrub.redact("x " + written + " y", tuple(v for v, _ in P4_LETTER_VALUES.values())) == "x [redacted] y", written


def test_a_value_holding_an_encoded_backslash_as_written_is_still_hidden():
    # A value's own `%5C` or `&#92;` (a URL-encoded password stored as written): the run before its `%` or `&` is tried
    # with none, so the value as written still matches, and so does it escaped and encoded.
    values = ("Gh" + "u3Fd6s" + "%5C" + "Wb2Mn7", "Ij" + "e5Qa1z" + "&#92;" + "Vc4Lp9", "Kl" + "o2Xt8b" + "%5C%22" + "Rd6Hy3",
              "Mn" + "i9Pw4c" + "\\" + "%5C" + "Sg0Ke5")
    for value in values:
        for written in (value, _urlparse.quote(json.dumps(value)[1:-1], safe=""), json.dumps(value)[1:-1]):
            assert scrub.redact("x " + written + " y", values) == "x [redacted] y", (value[:2], written)


def test_a_long_run_of_encoded_backslashes_costs_linear_time():
    # Values whose start can end an encoded backslash (the `C` of `%5C`, the `;` of `&#92;`, a backslash itself) then
    # punctuation, and values led by punctuation, before 100,000 characters of each encoded form (zero-padded too) and a mixture: each
    # run read once. 2 s: about 15 times the linear cost (0.08 to 0.12 s of CPU for a whole redact at 100,000, A5's probe
    # linear.py), and under a fifth of a run read once from each place inside it (17 to 37 s at 100,000 with the
    # prototype's run before every token, A5's probe explore.py; 10 to 11.6 s for a guard blind to zero-padded entities).
    import random
    import time
    known = ("C" + '"' + "ab3Kq7", "c" + "-" + "ab3Kq7", ";" + '"' + "ab3Kq7", "2;" + "!" + "ab3Kq7", "\\" + '"' + "ab3Kq7",
             '"' + "ab3Kq7Lm", "\\" + "ab3Kq7Lm", "Ab" + '"' + "3Kq7Lm", "Ab" + "\\" + "3Kq7Lm")
    rng = random.Random(5)
    for unit in ("%5C", "%5c", "&#92;", "&#x5c;", "&#X5C;", "&#092;", "&#x0005c;", "&#0000000092;", "%5Cu0022", None):
        run = (unit * (100_000 // len(unit)) if unit else
               "".join(rng.choice(("%5C", "%5c", "&#92;", "&#x5C;")) for _ in range(25_000)))
        for after in ("", "Ab", "C", ";", "\\"):
            start = time.process_time()
            scrub.redact(after + run + "z", known)
            assert time.process_time() - start < 2, (unit, after)

# -- A5's fix round (R236, R238) -------------------------------------------------------------------------------------
# A value holding a backslash and an escape's own letters, its backslash encoded; a value whose last character is
# written longer; a cut piece after another character's escape letters; values led by `c\`, `C\`, `4\` or `;\` before a
# long run of a backslash's escapes. Made-up values.
F1_VALUES = ["Ab3x7Kq2" + "\\" * k + letters + "Lm4Rt9Zp" for letters in ("134", "x5c", "x5C", "u005c", "u005C")
             for k in (1, 2)]


@pytest.mark.parametrize("value", F1_VALUES)
def test_a_value_holding_a_backslash_then_its_escape_letters_is_hidden_with_the_backslash_encoded(value):
    # Opus's F1: `%5Cx5c` is one backslash written `\x5c` and then encoded, or one encoded backslash and the value's
    # own `x5c`; a possessive run read the first and could not give it back.
    for src in (value, json.dumps(value)[1:-1]):
        for bs in ("%5C", "%5c", "&#92;", "&#x5c;", "&#X5C;", "&#092;"):
            for before, after in (("x ", " y"), ('{"m": "', '"}')):
                out = scrub.redact(before + src.replace("\\", bs) + after, tuple(F1_VALUES))
                assert out == before + "[redacted]" + after, (bs, out)


R244_VALUES = ["Ab3x7K" + p + "\\" + "Lm4Rt9Zp" for p in ("c134", "Cu005c", ";x5c", '"134', ",134", "<x5c", "q134")]


@pytest.mark.parametrize("value", R244_VALUES)
def test_a_values_own_escape_letters_after_another_character_are_hidden_before_its_encoded_backslash(value):
    # R244: BACKSLASH_RUN_START reads the text, so its first form (a class before the letters) also refused a value's
    # own `134`, `u005c` or `x5c` after its `c`, `C`, `;` or after another character's entity or %XX (`&#34;134`,
    # `%2C134`): 2 to 7 of these 9 forms showed. Each lookbehind now reads a backslash's escape whole. `q134` is the
    # control.
    j = json.dumps(value)[1:-1]
    for written in (value, j, _urlparse.quote(value, safe=""), _urlparse.quote(j, safe=""), value.replace("\\", "%5C"),
                    value.replace("\\", "&#92;"), j.replace("\\", "&#92;"), _each(value, lambda c: "&#%d;" % ord(c)),
                    _each(j, lambda c: "&#x%x;" % ord(c))):
        assert scrub.redact("x " + written + " y", tuple(R244_VALUES)) == "x [redacted] y", written

R238_TAILS = {"&": ("&#38;", "&amp;", "&#x26;", "&#0038;", "%26"), "%": ("%25", "&#37;"),
              "'": ("''", "&#39;", "&apos;", "'\\''"), '"': ("&quot;", "&#34;", "%22", '\\"'),
              "\\": ("\\u005c", "\\x5c", "\\134", "%5C", "&#92;", "\\\\")}


@pytest.mark.parametrize("last", R238_TAILS)
def test_a_value_ending_in_a_character_written_longer_is_hidden_whole(last):
    # Haiku's R238: at a value's end the first form that matches is taken, so `&#38;` read as `&` left `#38;`. `""` for
    # a last `"` is not read first: it would take the closing quote of a JSON string the value ends.
    value = "Cd8y" + "Jr3vNb5S" + last
    for f in R238_TAILS[last]:
        assert scrub.redact("x " + value[:-1] + f + " y", (value,)) == "x [redacted] y", f
    if last == '"':
        assert scrub.redact('{"k": "' + json.dumps(value)[1:-1] + '"}', (value,)) == '{"k": "[redacted]"}'


def test_a_cut_tail_after_another_characters_escape_letters_is_hidden():
    # Opus's M2: grown back over `x2d` after a `;` (past a value's first token a `;`, `C` or `c` lets an escape's
    # letters through), the piece reached the whole value and was dropped as the known rule's, whose first `-` takes
    # them behind a backslash only. A value's first token now grows as the rule's root reads it.
    value = "-" + "Ab3x7Kq2Lm4Rt9Zp5Wq"
    for t in ("x foo;x2d" + value[1:] + " y", "x foo;\\x2d" + value[1:] + " y"):
        assert scrub.redact(t, (value,)) == "x foo;[redacted] y", t
    assert scrub.redact("x " + value + " y", (value,)) == "x [redacted] y"


def test_a_long_run_of_a_backslashs_escapes_costs_linear_time():
    # Haiku's shapes (R236): a value led by `c`, `C`, `4` or `;` then a backslash, before a long run of a backslash's
    # escapes, each of which ends in one of those (`\x5c`, `%5Cu005C`, `\134`, `&#92;`): the value's root matched at
    # each and its encoded run read the rest from there, 38 to 99 s of CPU at 400,000 characters. Each run is timed at
    # 100,000 and 400,000 characters in CPU time (process_time), best of 3, the two taken in turn so a load that comes
    # and goes falls on both: at most 8 times (R246: 4x the text: linear measured 3.5-4.7 under load; quadratic gives
    # 16; 8 sits between). Over 2 s at 100,000 fails at once (about 15 times the linear cost, as above).
    import time
    known = tuple(c + "\\" + "Cd9Qw7Xz" for c in ("c", "C", "4", ";"))

    def cpu(t):
        start = time.process_time()
        scrub.redact(t, known)
        return time.process_time() - start
    for unit in ("\\x5c", "\\134", "\\u005C", "%5Cx5c", "%5Cu005C", "&#92;u005c", "%5C%5Cu005c", "&#x5c;134", "&#92;",
                 "%5C"):
        small, large = unit * (100_000 // len(unit)), unit * (400_000 // len(unit))
        times = [cpu(small)]
        assert times[0] < 2, (unit, times[0])
        times += [cpu(large), cpu(small), cpu(large), cpu(small), cpu(large)]
        assert min(times[1::2]) <= 8 * min(times[::2]), (unit, times)


def test_the_live_sets_patterns_survive_a_redact_with_no_known_values():
    live = ("Pq7" + "\"Rs8Tu9Vw0",)
    scrub.redact("a " + live[0] + " b", live)
    built = scrub._known(live)
    scrub.redact("nothing known here", ())
    assert scrub._known(live) is built    # the same compiled patterns: no build again


@pytest.mark.parametrize("form", ["percent", "dotnet-u", "bytes-x"])
def test_a_tail_after_another_programs_cut_inside_an_encoded_character_is_hidden(form):
    value = "Ab3dEf6Gh8Jk" + "+" + "Lm0Np2Qr4St6" + "/" + "Uv8Wx0Yz2Bc4"    # key-shaped, made up
    written = {"percent": _urlparse.quote(value, safe=""),
               "dotnet-u": value.replace("+", "\\u002B").replace("/", "\\u002F"),
               "bytes-x": value.replace("+", "\\x2b").replace("/", "\\x2f")}[form]
    j = written.index("Lm0")
    lead = written.rfind("%" if form == "percent" else "\\", 0, j)
    for k in range(lead + 1, j + 1):    # someone else's cut inside the encoded `+`, then the rest of the value
        shown = scrub.redact("log " + written[k:] + " end", (value,))
        assert "Lm0Np2Qr" not in shown and "Uv8Wx0" not in shown, (k, shown)


def test_a_cut_piece_is_found_when_another_keys_anchor_overlaps_it():
    """Two key-shaped known values that share a run: one's last 8 characters sit inside the other's, so a search
    that skipped overlapping anchors missed the second (made-up values, the r3 probe's shape)."""
    one, two = "Qz9Kw4mR7bT2nP8sLxYc", "Qz9+Kw4/mR7bT2nP8sLx"
    for kept in ("z9Kw4mR7bT2nP8sLxYc then retry", "Kw4mR7bT2nP8sLxYc then retry", "mR7bT2nP8sLxYc then retry"):
        shown = scrub.redact(kept, (one, two))
        assert "nP8sLx" not in shown and shown.endswith(" then retry"), shown


def test_remnant_max_is_the_longest_remnant_of_a_key_character():
    """The walk back from a tail candidate stops one past REMNANT_MAX: right only while no remnant is longer. A
    cuttable value is ASCII (_KEY_SHAPE and the token rules' formats), and every ASCII character's longest form is
    `\\u00XX` (5): the token rules add `:` (Telegram, FCM), `$` and `,` (password hashes) and `%` (X's bearer token)
    to _KEY_SHAPE's; its characters and two of those are checked here, the rest have the same forms. No longer string of a form's own characters is a way the known rule writes one, and no longer family of
    forms writers use either (claude-scrub's S81 test)."""
    import itertools
    # _KEY_SHAPE's characters and the two the token rules' formats add (the dot of dotted keys, Telegram's colon)
    chars = [chr(i) for i in range(128) if scrub._KEY_SHAPE.fullmatch(chr(i) * 16)] + [".", ":"]
    assert set("+/_=.:~-") <= set(chars) and all(c.isalnum() or c in "+/_=.:~-" for c in chars), chars
    assert max(len(x) for c in chars for x in scrub._remnants(c)) == scrub.REMNANT_MAX
    for c in "+/_=.:~-":
        o = ord(c)
        forms = ["%02x" % o, "u%04x" % o, "x%02x" % o, "%03o" % o]
        written = scrub._char_at(c)[0]
        assert all(written.fullmatch(i + f) for i, f in zip("%\\\\\\", forms)), c    # the forms are real ones
        alphabet = sorted(set("".join(forms)) | set("".join(forms).upper()))
        n = scrub.REMNANT_MAX + 1
        assert not [t for t in itertools.product(alphabet, repeat=n)
                    if written.fullmatch("%" + "".join(t)) or written.fullmatch("\\" + "".join(t))], c
        longer = ["U%08x" % o, "u{%x}" % o, "x{%x}" % o, "u%04x%04x" % (o, o), "u%08x" % o, "0%o" % o, "00%o" % o,
                  "x%04x" % o, "u00%02x" % o]
        for f in longer:
            for intro in ("%", "\\"):
                if written.fullmatch(intro + f) or written.fullmatch(intro + f.upper()):
                    assert len(f) <= scrub.REMNANT_MAX, (c, intro + f)


def test_a_tail_is_found_across_a_character_written_through_four_json_layers():
    """PHP-style `\\/`: each layer doubles the backslashes and adds one, so four layers are 15 and the slash.
    _grow_back looks BACK_WINDOW back for the encoded character before the piece (made up)."""
    value = "Ab3dEf6Gh8Jk" + "/" + "Lm0Np2Qr4St6" + "Uv8Wx0Yz2Bc4"
    for layers in range(0, 5):
        written = value
        for _ in range(layers):
            written = written.replace("\\", "\\\\").replace("/", "\\/")
        cut = written[written.index("Jk") + 2 - 10:]    # the text starts 10 characters before the encoded slash
        assert redact("log " + cut + " end", (value,)) == "log [redacted] end", (layers, cut)
    assert scrub.BACK_WINDOW >= 16    # four layers


def test_many_tail_candidates_in_one_token_run_cost_linear_time():
    """A key's last 12 characters 4,000 times inside one run of token characters, each after a letter that stops the
    grow-back (made up; the r4 review's shape). Each candidate walked back over the whole run before: 12 s here, and
    56 s at 8,000. Bounded, it is about 0.05 s, so 2 s CPU leaves room for a loaded host and fails a quadratic walk."""
    import time
    key = "Ab3dEf6Gh8Jk" + "Lm0Np2Qr4St6" + "Uv8Wx0Yz2Bc4"
    text = "x " + ("Q" + key[-12:]) * 4000 + " y"
    start = time.process_time()
    scrub.redact(text, (key,))
    assert time.process_time() - start < 2


# ---- a private key with a prefix, a quote mark or a colour code on every line (the third rule's, now the one rule's) ----
# Every key here is made up from pieces: base64 lines of 64 or 70 characters with both cases (the rule's runs).
PK_HEAD, PK_TAIL = "-----BEGIN " "PRIVATE KEY-----", "-----END " "PRIVATE KEY-----"


def _made_key(kind, end=True, seed=1):
    """(text, body lines): an OpenSSH-shaped key (its public first line, 70-wide lines, a short last line) or a
    PKCS#8-shaped one (its first line starting with an RSA-2048 key's DER header, 64-wide, a short last line), with or
    without its END line."""
    if kind == "openssh":
        head, tail, body = SSH_HEAD, SSH_TAIL, [SSH_FIRST] + _runs(5, seed, 70) + [_runs(1, seed + 50, 70)[0][:23]]
    else:
        first = "MIIEvQ" + "IBADAN" + "BgkqhkiG9w0BAQEFAASC" + _runs(1, seed + 100, 32)[0]
        head, tail, body = PK_HEAD, PK_TAIL, [first] + _runs(5, seed, 64) + [_runs(1, seed + 50, 64)[0][:30] + "=="]
    return head + "\n" + "\n".join(body) + "\n" + (tail + "\n" if end else ""), body


def _per_line(prefix=lambda i: "", suffix=""):
    def shape(text):
        lines = text.split("\n")[:-1]
        return "".join(prefix(i) + line + suffix + "\n" for i, line in enumerate(lines))
    return shape


HOST64 = "host-01" + "x" * 57    # a host name of 64 characters, the longest a Linux host name can be
PREFIXED_SHAPES = {
    "journal": _per_line(lambda i: "2026-11-08T10:00:%02d+0000 host-01 sshd-keygen[1234]: " % (i % 60)),
    "journal-host64": _per_line(lambda i: "2026-11-08T10:00:%02d+0000 %s systemd-tmpfile[4194304]: " % (i % 60, HOST64)),
    "quote": _per_line(lambda i: "> "),
    "quote2": _per_line(lambda i: ">> "),
    "repr-list": lambda t: repr(t.splitlines()),
    "repr-readlines": lambda t: repr(t.splitlines(True)),
    "json-list": lambda t: json.dumps(t.splitlines()),
    "json-list-pretty": lambda t: json.dumps(t.splitlines(), indent=2),
    "diff-colour": _per_line(lambda i: "\x1b[32m+", "\x1b[m"),
    "diff-del": _per_line(lambda i: "\x1b[31m-", "\x1b[m"),    # a removed block: the END line starts with six dashes
    "bat-gutter": _per_line(lambda i: "\x1b[38;5;246m%4d\x1b[0m \x1b[38;5;246m│\x1b[0m " % (i + 1)),
    "compose": _per_line(lambda i: "\x1b[36mweb-1  |\x1b[0m "),
    "kubectl": _per_line(lambda i: "[pod/web-7d9f8b6c5d-x2x9z/app] "),
    "cat-A": _per_line(suffix="$"),
}
PREFIXED_VARIANTS = {"as-is": lambda t: t, "crlf": lambda t: t.replace("\n", "\r\n"), "json": json.dumps,
                     "json2": lambda t: json.dumps(json.dumps(t))}


def _shows(body, out):
    """Whether any 12 characters of a body line are in `out`."""
    return [line for line in body if any(line[i:i + 12] in out for i in range(len(line) - 11))]


def _streamed(text, size, known=()):
    from hkcore import web
    door, out = web._LineDoor(lambda: known), []
    for i in range(0, len(text), size):
        out += door.feed(text[i:i + size])
    return "".join(out + door.end())


@pytest.mark.parametrize("variant", PREFIXED_VARIANTS)
@pytest.mark.parametrize("shape", PREFIXED_SHAPES)
def test_a_private_key_with_a_prefix_or_colour_code_on_every_line_is_hidden(shape, variant):
    for kind in ("openssh", "pkcs8"):
        for end in (True, False):
            key, body = _made_key(kind, end)
            shaped = PREFIXED_VARIANTS[variant](PREFIXED_SHAPES[shape](key))
            text = "before line\n" + shaped + ("" if shaped.endswith("\n") else "\n") + "after line\n"
            out = redact(text)
            assert _shows(body, out) == [], (kind, end)
            assert _shows(body, view(text)) == [], (kind, end)
            for size in (1, 7, 4096):
                assert _streamed(text, size) == out, (kind, end, size)
            assert out.startswith("before line\n"), (kind, end)
            if end:    # with no END line, the text after it within PEM_REACH goes too (the end of the text is its end)
                assert out.endswith("after line\n"), (kind, end)


def _delta_like(text):
    """Lines as delta prints a diff with line numbers: 24-bit colour codes, two numbered gutters, then the line."""
    grey = "\x1b[38;2;68;68;68m"
    return "".join("%s%4d\x1b[0m %s\u22ee\x1b[0m%s%4d\x1b[0m %s\u2502\x1b[0m\x1b[38;2;248;248;242m%s\x1b[0m\n" % (
        grey, i + 1, grey, grey, i + 1, grey, line) for i, line in enumerate(text.split("\n")[:-1]))


def test_an_encrypted_traditional_key_and_a_pgp_block_with_a_prefix_are_hidden():
    """Armour headers and the blank line before the body are gap. Under delta's codes and gutter, JSON-escaped twice, the
    head is far from the first body line (743 characters measured on real delta output): this pins PEM_REACH >= 743."""
    body = _runs(5, 21) + [_runs(1, 22)[0][:40] + "=="]
    rsa = ("-----BEGIN RSA " "PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC," + "0A1B2C3D" * 4 + "\n\n"
           + "\n".join(body) + "\n-----END RSA " "PRIVATE KEY-----\n")
    pgp = ("-----BEGIN PGP " "PRIVATE KEY BLOCK-----\nComment: made up\n\n" + "\n".join(body) + "\n=" + "Ab1C" +
           "\n-----END PGP " "PRIVATE KEY BLOCK-----\n")
    widest = 0
    for key in (rsa, pgp):
        for shape in (PREFIXED_SHAPES["journal"], _delta_like):
            text = "before\n" + json.dumps(json.dumps(shape(key))) + "\nafter\n"
            first = re.search(scrub.PEM_RUN, text)
            widest = max(widest, first.start() - text.index("-----", text.index("BEGIN") + 6) - 5)
            out = redact(text)
            assert _shows(body, out) == [] and out.endswith("\nafter\n"), shape
    assert 743 <= widest <= scrub.PEM_REACH, widest


def test_a_prefixed_key_with_no_end_line_hides_to_the_end_of_the_text():
    key, body = _made_key("pkcs8", end=False)
    text = "2026-11-08 host-01 boot\n" + PREFIXED_SHAPES["journal"](key)
    assert _shows(body, redact(text)) == []
    second = text.index(body[2]) + 30    # cut in the middle of the third body line, after the second full one
    cut = text[:second]
    out = redact(cut)
    assert _shows(body, out) == [] and body[2][:30][-12:] not in out
    assert out.startswith("2026-11-08 host-01 boot\n")


def test_hex_ids_paths_and_one_case_runs_after_a_lone_head_stay():
    """Container ids, sha256 sums and overlay2 paths are runs of 64 with one case: no body run, so a lone head's text
    stays as it is (the rule needs both cases)."""
    import random
    rnd = random.Random(4)
    hexes = lambda n: "".join(rnd.choice("0123456789abcdef") for _ in range(n))
    lines = ["2026-11-08T10:00:00+0000 host-01 app[1]: grep found " + PK_HEAD]
    for i in range(30):
        tail = [hexes(64), "sha256:" + hexes(64), "/var/lib/docker/overlay2/%s/merged" % hexes(64),
                "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(70)),
                "iv " + hexes(64).upper()][i % 5]
        lines.append("2026-11-08T10:00:%02d+0000 host-01 dockerd[812]: layer %s ok" % (i, tail))
    text = "\n".join(lines) + "\n"
    assert redact(text) == text


def test_the_key_rule_stops_at_armour_at_its_reach_and_at_a_marker():
    journal = PREFIXED_SHAPES["journal"]
    key, body = _made_key("pkcs8", end=False)
    cert = _runs(4, 31)
    text = journal(key) + journal("-----BEGIN CERTIFICATE-----\n" + "\n".join(cert) + "\n-----END CERTIFICATE-----\n")
    out = redact(text)
    # a certificate's head ends the key: its body stays (and so does the key's short last line, K1)
    assert _shows(body[:-1], out) == [] and _shows(cert, out) == cert
    far = _runs(1, 32)[0]
    filler = "".join("2026-11-08T10:01:%02d+0000 host-01 app[7]: request done in 12 ms, all fine\n" % i for i in range(16))
    assert len(filler) > scrub.PEM_REACH
    text = journal(key) + filler + journal(far + "\n")
    out = redact(text)
    assert _shows(body[:-1], out) == [] and far in out    # past the reach: not the key's
    one, b1 = _made_key("pkcs8", seed=3)
    two, b2 = _made_key("openssh", seed=4)
    text = journal(one) + journal(two)
    assert len(scrub.hidden_spans(text)) == 2 and _shows(b1 + b2, redact(text)) == []
    marked = PK_HEAD + "\n[redacted 1]\nu[1]: " + _runs(1, 33)[0] + "\n"
    assert redact(marked) == marked    # our own marker ends the gap: a view's marker brings no run into reach


def test_the_view_passes_the_door_when_a_long_hidden_value_sits_between_a_head_and_body_lines():
    """A head, a known line longer than the reach (with spaces, so no run), then prefixed runs: in the stored notes the
    runs are out of the head's reach. The view swaps the line for a short marker; without the gap's refusal of
    `[redacted` the runs would come into reach and redact(view) != view, and every save would fail as stale."""
    long_line = " ".join(["Tr4mp" + "olin9", "Qu4r7z" + "Vex2"] * 120)[:1435]
    runs = _runs(3, 41)
    stored = "u[1]: " + PK_HEAD + "\n" + long_line + "\n" + "".join("u[1]: " + r + "\n" for r in runs) + "end\n"
    v = view(stored, (long_line,))
    assert "[redacted 1 " in v and redact(v, (long_line,)) == v


def test_a_prefixed_key_is_one_hidden_value_in_the_notes_view():
    key, body = _made_key("openssh", seed=6)
    shaped = PREFIXED_SHAPES["journal"](key)
    stored = "x\n" + shaped + "y"
    v = view(stored)
    assert untag(v) == "x\n2026-11-08T10:00:00+0000 host-01 sshd-keygen[1234]: [redacted 1]\ny"
    assert save(stored, lambda s: s) == stored
    moved = save(stored, lambda s: s.replace(mark(s, 1), "").replace("\ny", "\ny " + mark(s, 1)))
    prefix = "2026-11-08T10:00:00+0000 host-01 sshd-keygen[1234]: "
    assert moved == "x\n" + prefix + "\ny " + shaped[len(prefix):].rstrip("\n")    # the key whole, moved
    assert _shows(body, redact(moved)) == []


def test_the_key_rule_and_its_mirror_cost_linear_time_and_flat_memory():
    """Each bound is about ten times or more what a linear scan took and far under what a quadratic one would. Measured
    on this build's rule (revision 7; Docker as nobody, process_time, best of 3, load 30 to 100, 2026-11-10): the chain
    0.037 s, the mirror on it 0.048 s, the heads 0.21 s."""
    import time
    import tracemalloc
    rule = re.compile(scrub.PRIVATE_KEY)
    run = _runs(1, 51)[0]
    chain = PK_HEAD + (" " * 1000 + run) * ((1 << 20) // 1064)    # 1 MiB, each run just within reach of the last
    start = time.process_time()
    assert len(list(rule.finditer(chain))) == 1
    assert time.process_time() - start < 1    # 0.037 s measured; a re-scan per run would be ~1,000 times that
    ended = (run + " " * 1000) * ((1 << 20) // 1064) + PK_TAIL    # the mirror on the same chain, from an END line
    start = time.process_time()
    assert scrub.MIRROR_RX.search(ended[::-1]).end() == len(ended)
    assert time.process_time() - start < 1    # 0.048 s measured
    short = _runs(16, 52, 63)    # one short of a run: every line is gap, each head looks ahead its whole reach
    heads = (PK_HEAD + "\n" + "\n".join(short) + "\n") * ((256 << 10) // 1100)
    start = time.process_time()
    redact(heads)
    assert time.process_time() - start < 2    # 0.21 s measured
    lines = ("\n" + run) * ((4 << 20) // 65)    # a 4 MiB chain of body lines, after a head, and before an END line
    for rx, text in ((rule, PK_HEAD + lines), (scrub.MIRROR_RX, (lines + "\n" + PK_TAIL)[::-1])):    # the mirror reversed
        tracemalloc.start()
        try:
            assert rx.search(text).end() >= len(text) - 1    # all of it (the mirror ends at the first run, not its newline)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        assert peak < 8 << 20    # 0 measured with the possessive loop; 125 MB with a plain `+` (a frame per line)


def test_one_case_runs_end_lines_and_narrow_blocks_cost_linear_time():
    """1 MiB each, the rule and its mirror alone (the mirror on the text reversed, as _hits_once runs it): a one-case run
    (hex, digits, upper case) after a command line and before a key's tail; END lines each after a 1,000-character
    one-case run; a block of 40-column lines under a head. The rule's revision 6 took 11.4 to 12.0 s, 5.2 s and 2.5 s
    on these: its mirror ended in "a base64 run that starts the text", with no edge, retried at each of up to 1,024
    places in a one-case run, and its STEP tried the lazy gap before PLAIN at every place of a narrow block. This build
    (revision 7; Docker as nobody, process_time, best of 3, load 30 to 100, 2026-11-10): 0.072 to 0.076 s, 0.138 s and
    0.007 s. 1 s is about 7 times the slowest of these, under half of revision 6's fastest."""
    import time
    rule = re.compile(scrub.PRIVATE_KEY)

    def cpu(text):    # the best of 3 CPU times of the rule and its mirror on text
        times = []
        for _ in range(3):
            start = time.process_time()
            list(rule.finditer(text))
            list(scrub.MIRROR_RX.finditer(text[::-1]))
            times.append(time.process_time() - start)
        return min(times)
    runs = _runs(10, 46)
    tail = "".join(x + "\n" for x in runs[:8]) + runs[8][:42] + "==\n" + PK_TAIL + "\n"
    for name, run in (("hex", "0123456789abcdef"), ("digits", "0123456789"), ("upper case", "ABCDEFGHIJKLMNOPQRSTUVWXYZ")):
        took = cpu("$ cmd\n" + (run * (1 << 20))[:1 << 20] + "\n" + tail)
        assert took < 1, (name, took)
    took = cpu(("x" * 1000 + "\n" + runs[9] + "\n" + PK_TAIL + "\n") * ((1 << 20) // 1092))
    assert took < 1, ("END lines after one-case runs", took)
    lines = _runs((1 << 20) // 41, 47, 40)
    took = cpu(PK_HEAD + "\n" + "MIIEvQ" + "IBADAN" + "BgkqhkiG9w0B" + "\n" + "".join(x + "\n" for x in lines))
    assert took < 1, ("a block of 40-column lines", took)
    # A line of backslashes glued to a word, directly above an END line: PLAIN_R repeats the mirror's line break (LB_R),
    # and while LB_R's backslash runs gave characters back, a run was split between the two at every place, quadratic
    # in the run. 32,000 backslashes: 13.8 to 15.6 s before they were possessive, 0.003 s now (measured as above, load
    # 15 to 25). 32,000 and not 1 MiB: a quadratic rule fails the bound in seconds, not in hours.
    for word in ("abc", _runs(1, 49, 21)[0]):
        took = cpu("\\" * 32000 + word + "\n" + PK_TAIL + "\n")
        assert took < 1, ("backslashes glued to a word above an END line", len(word), took)


def test_a_window_that_ends_before_the_text_is_not_its_end():
    """The extra rounds rescan the lines that hold a colour code or a hit with each one collapsed. Such a window ends at
    its line's end, which is not the text's. A head and a base64 piece that does not start as a key's first line does
    are no key, coloured or not, whether the text ends after them or not; a piece that does is a key cut short either
    way, coloured or not."""
    piece = "AbCdef0123456789abcdef"    # both cases, but no first line's start
    first = "MC4C" + "AQAw" + "BQYDK2VwBCIEI" + "Ab3dEf"    # an Ed25519 PKCS#8 key's DER header and 6 made-up characters
    for before, after in (("\x1b[1m", "\x1b[0m"), ("", "")):
        text = "x " + before + PK_HEAD + after + " " + piece + "\nnext line\n"
        assert redact(text) == text, repr(before)
        assert redact(text[:-len("\nnext line\n")]) == text[:-len("\nnext line\n")], repr(before)
        for tail in ("", "\nnext line\n"):
            out = redact("x " + before + PK_HEAD + after + " " + first + tail)
            assert first[-12:] not in out and out.startswith("x "), (repr(before), tail)
    known = "x " + KEY + " " + PK_HEAD + " " + piece + "\nnext line\n"
    assert redact(known, (KEY,)) == known.replace(KEY, M)


def test_a_prefixed_key_cut_inside_its_first_body_line_hides_the_piece():
    """Another tool's byte cut inside a one- or two-line key's first body line (Ed25519 PKCS#8: it holds the seed): a
    piece that starts as a first line does, 8 characters or more, goes with the head, whether the text ends there or
    not. Under 8 it holds no private bits (PKCS#8's header fills 21), so it stays, and so does the head then."""
    line = "MC4C" + "AQAw" + "BQYDK2VwBCIEI" + _runs(1, 81)[0][:43]    # the DER header (built from pieces), 43 made up
    head = "2026-11-08T10:00:00+0000 host-01 app[1]: " + PK_HEAD + "\n2026-11-08T10:00:00+0000 host-01 app[1]: "
    for n in (8, 16, 40, 63):
        for after in ("", "\n", " \r\n"):
            shown = redact(head + line[:n] + after)
            assert line[:n][-8:] not in shown and shown.startswith("2026-11-08T10:00:00+0000 host-01 app[1]: "), n
            assert _streamed(head + line[:n] + after, 7) == shown
    assert redact(head + line[:7]) == head + line[:7]


def _shows8(body, out):
    """The body lines with any 8 characters of them in `out` (a stricter count than _shows: a piece of 8 to 11 shows)."""
    return [line for line in body if any(line[i:i + 8] in out for i in range(len(line) - 7))]


@pytest.mark.parametrize("shape", list(PREFIXED_SHAPES) + ["plain", "indent"])
def test_a_text_cut_inside_the_end_line_of_a_key_shows_no_body_line(shape):
    """Cut at every position from the END line's first dash to the end of the text, with nothing after the cut, a
    newline, or a short echo: the last body line (short, in no run) went with the END line before, but for a text that
    ended inside the armour (PEM_GAP refuses its dashes, so `\\Z` was out of reach): 3,425 of 130,476 cuts showed it
    in 12 real keys under the prefixed shapes. The unprefixed shapes were hidden by the old first two rules, and are by
    the one rule now."""
    shapes = dict(PREFIXED_SHAPES, plain=lambda t: t, indent=_per_line(lambda i: "    "))
    for kind in ("openssh", "pkcs8"):
        for variant in ("as-is", "json"):
            key, body = _made_key(kind)
            shaped = PREFIXED_VARIANTS[variant](shapes[shape](key))
            at = shaped.index("-----END")
            for n in range(at, len(shaped) + 1):
                for after in ("", "\n", "\necho done\n"):
                    text = "before line\n" + shaped[:n] + after
                    out = redact(text)
                    assert _shows8(body, out) == [], (kind, variant, n - at, after)
                    if n - at in (3, 5, 9, 22) and after != "\n":
                        assert _streamed(text, 5) == out and _streamed(text, 4096) == out, (kind, variant, n - at)


def test_a_cut_end_line_takes_the_text_after_it_within_reach_and_the_stream_holds_for_it():
    """The cut END line is covered up to PEM_REACH of text after it, like a key with no END line: the stream holds
    that long past it (a text of ours that grows past the reach sends what came before)."""
    key, body = _made_key("pkcs8")
    journal = PREFIXED_SHAPES["journal"](key)
    cut = journal[:journal.index("-----END") + 12] + "\n"
    line = "2026-11-08T10:01:00+0000 host-01 app[7]: request done in 12 ms, all fine\n"
    for lines in (1, 12, 14, 15, 16, 30):    # 73 characters a line: 14 lines and the cut's newline fit in the reach, 15 do not
        text = "before line\n" + cut + line * lines
        out = redact(text)
        past = 1 + len(line) * lines > scrub.PEM_REACH
        assert _shows8(body[:-1] if past else body, out) == [], lines    # past the reach: as a key with no END line (K1)
        assert out.endswith(line * lines) == past, lines
        for size in (1, 7, 80, 4096):
            assert _streamed(text, size) == out, (lines, size)


@pytest.mark.parametrize("prefix", ["-", "--", "> -", "\x1b[31m-", "x[1]: "])
def test_the_stream_holds_as_far_as_the_door_takes_after_a_cut_end_line_of_five_or_more_dashes(prefix):
    """A key printed with a dash before every line (a removed block in a diff) has an END line of six or more dashes. Cut
    inside it, the rule may start its cut END line at the last five dashes (the gap passes the first), so it reaches up to
    PEM_REACH past the line's end, not the name's: with 960 to 1,060 characters after the line the stream released at the
    wrong place in 1,741 to 3,231 of 5,850 to 8,100 texts per key, hiding more than the door in most and showing more in
    some. The fills here step through the whole window."""
    for kind in ("openssh", "pkcs8"):
        key, body = _made_key(kind)
        shaped = _per_line(lambda i: prefix)(key)
        at = shaped.index("-----END")
        for cut in range(at, len(shaped), 3):
            head = "before line\n" + shaped[:cut] + "\n"
            for n in range(960, 1062, 5):
                for tail in ("", "ok\n"):
                    text = head + ("x[1]: ok\n" * 200)[:n] + "\n" + tail
                    out = redact(text)
                    for size in (7, 4096):
                        assert _streamed(text, size) == out, (kind, cut - at, n, tail, size)


def test_a_window_that_ends_before_the_text_is_not_a_cut_end_line_either():
    """The extra rounds hand a rule one line with a colour code in it, followed by armour so that the line's end is not
    the text's. A cut END line takes the text to its end, so one armour line there would hide what follows the run on
    that line: two armour lines in a row cannot reach the end of the text."""
    run = _runs(1, 61)[0]
    key = "\x1b[1m" + PK_HEAD + "\x1b[0m " + run
    text = key + " (words after the run)\n" + "later line of plain words\n" * 60
    assert redact(text) == text.replace(key[4:], M, 1)    # the key's span ends at its run (the old no-END rule ran on
    # into the space after it and stopped at the bracket)


# The first 16 characters of every key type's first body line (the DER or openssh-key-v1 header), from 200 keys of each
# type generated with ssh-keygen and openssl on 2026-11-08 (one header each for a fixed one; the variants of a length byte
# for the RSA ones). They are structure, no secret. SEC1 EC keys end theirs in the first scalar characters (made up here).
KEY_HEADERS = {
    "openssh (every type)": "b3BlbnNzaC1rZXkt",
    "pkcs8 ec p256": "MIGHAg" + "EAMBMGByqG", "pkcs8 ec p384": "MIG2Ag" + "EAMBAGByqG",
    "pkcs8 ed25519": "MC4CAQ" + "AwBQYDK2Vw", "pkcs8 ed448": "MEcCAQ" + "AwBQYDK2Vx",
    "pkcs8 rsa 2048": "MIIEvQ" + "IBADANBgkq", "pkcs8 rsa 2048 b": "MIIEvg" + "IBADANBgkq",
    "pkcs8 rsa 3072": "MIIG/Q" + "IBADANBgkq", "pkcs8 rsa 3072 b": "MIIG/g" + "IBADANBgkq",
    "pkcs8 rsa 4096": "MIIJQg" + "IBADANBgkq", "pkcs8 rsa 4096 b": "MIIJQw" + "IBADANBgkq",
    "pkcs8 encrypted rsa": "MIIFNT" + "BfBgkqhkiG",
    "pkcs1 rsa 2048": "MIIEow" + "IBAAKCAQEA", "pkcs1 rsa 2048 b": "MIIEpA" + "IBAAKCAQEA",
    "pkcs1 rsa 3072": "MIIG4w" + "IBAAKCAYEA", "pkcs1 rsa 3072 b": "MIIG4g" + "IBAAKCAYEA",
    "pkcs1 rsa 4096": "MIIJKA" + "IBAAKCAgEA", "pkcs1 rsa 4096 b": "MIIJKQ" + "IBAAKCAgEA",
    "sec1 ec p256": "MHcCAQ" + "EEI" + "Ab3dEfG",    # 7 characters of the scalar
    "sec1 ec p384": "MIGkAg" + "EBBDB" + "Ab3dE",
}
# The one exception: a traditional 3072-bit RSA key with a length byte that leaves the header with no lowercase letter
# (73 of 200 keys). It is the DER header and the public modulus's start, no private bit.
HEADER_WITHOUT_LOWERCASE = ("MIIG5A" + "IBAAKCAYEA", "MIIG4Q" + "IBAAKCAYEA")


def test_a_cut_piece_holds_both_cases_and_every_key_types_first_16_characters_do():
    head = "2026-11-08T10:00:00+0000 host-01 app[1]: " + PK_HEAD + "\n2026-11-08T10:00:00+0000 host-01 app[1]: "
    for name, header in KEY_HEADERS.items():
        assert len(header) == 16 and re.search("[a-z]", header) and re.search("[A-Z]", header), name
        for after in ("", "\n"):
            shown = redact(head + header + after)
            assert header[-12:] not in shown and shown.startswith("2026-11-08T10:00:00+0000 host-01 app[1]: "), name
            assert _streamed(head + header + after, 7) == shown, name
    for header in HEADER_WITHOUT_LOWERCASE:    # no private bit in it: it stays, with the head, until a lowercase letter comes
        assert redact(head + header) == head + header
        assert PK_HEAD not in redact(head + header + "b")


def test_a_note_that_names_a_head_and_ends_in_a_hash_or_a_word_keeps_its_text_and_saves():
    """Host notes naming a head, then ending in a commit hash (one case) or a lowercase word, hold no key: the view shows
    them as typed and a save with a line added goes through. They lost everything after the head before, and the save was
    refused as `Shown`."""
    for last in ("last deploy: 3e79b19fb11d9bf272d063182ef39cdb7162cc20", "image id 3E79B19FB11D9BF272D063182EF39CDB",
                 "the word internationalization", "sha256:" + "0123456789abcdef" * 4):
        notes = ("db-02\nbackup key: a file starting " + PK_HEAD + " in the backup folder\n"
                 "rotate it in March. ask Sam before a reboot.\n" + last)
        assert redact(notes) == notes and view(notes) == notes, last
        assert save(notes, lambda s: s + "\nnew line") == notes + "\nnew line", last
        assert _streamed(notes, 9) == notes, last


# ---- a private key's own lines that start AAAA are body runs (an SSH public-key blob starts so too) ----
def test_private_key_lines_that_start_with_aaaa_are_still_hidden():
    """20 of 86,200 OpenSSH private body lines start with AAAA (19 in ecdsa-256 keys), and an SSH public-key blob starts
    that way too, so no rule may leave a run out for it: made-up keys with such a line in the middle and as the last full
    run, in three shapes, with and without END. With 1.1 KB after a no-END key the AAAA run is the last of its chain:
    left out, it would show."""
    journal = PREFIXED_SHAPES["journal"]
    shapes = {"journal": journal, "quote": PREFIXED_SHAPES["quote"], "diff": PREFIXED_SHAPES["diff-colour"]}
    filler = "".join("2026-11-08T10:01:%02d+0000 host-01 app[7]: request done in 12 ms, all fine\n" % i for i in range(15))
    assert len(filler) > scrub.PEM_REACH
    for kind in ("openssh", "pkcs8"):
        for end in (True, False):
            _, body = _made_key(kind, end=end, seed=7)
            body = list(body)
            for at in (2, len(body) - 2):    # in the middle; the last full run (the short line follows)
                body[at] = "AAAA" + _runs(1, 90 + at, len(body[at]) - 4)[0]
                assert re.match(scrub.PEM_RUN, body[at])
            head, tail = (SSH_HEAD, SSH_TAIL) if kind == "openssh" else (PK_HEAD, PK_TAIL)
            key = head + "\n" + "\n".join(body) + "\n" + (tail + "\n" if end else "")
            for name, shape in shapes.items():
                text = "before line\n" + shape(key)
                out = redact(text + "after line\n")
                assert _shows8(body, out) == [], (kind, end, name)
                far = redact(text + filler)
                assert _shows8(body[:-1], far) == [], (kind, end, name)    # the short last line of a no-END key shows (K1)
                assert _streamed(text + filler, 7) == far, (kind, end, name)


# ---- JSON inside JSON before a password's quote (claude-scrub's S78) ----
def test_a_password_in_json_inside_json_is_hidden():
    """grep and cat over a transcript, jq -c, journalctl -o json and kubectl print JSON that holds JSON as raw text:
    `\\\\\\"password\\\\\\": \\\\\\"...\\\\\\"`. The password patterns took one backslash before a quote, so two or more
    levels of escaping showed the value. Each shape at JSON levels 0 to 5, all made up."""
    v = "Zq7" + "mR4tW9xP" + "k4"
    shapes = ['{"user": "u", "password": "%s"}', '{"passwd": "%s", "user": "u"}', "{'token': '%s'}",
              'sshpass -p "%s" ssh host', 'docker login -u u -p "%s" reg.example', 'curl -u "user:%s" https://h.example',
              'redis-cli -a "%s" ping', 'tool --password "%s" --x', 'mysql password "%s"',
              'tool --token "%s" --x']    # --token is the cli-flag rule's alone: password-word does not take it
    for shape in shapes:
        t = shape % v
        for level in range(6):
            out = redact(t)
            assert v not in out and "[redacted]" in out, (shape, level)
            t = json.dumps(t)[1:-1]
    plain = 'the password: \\\\\\ is set; token: \\"short\\"'    # backslashes after a keyword, no value: as it is
    assert redact(plain) == plain


def test_a_backslash_run_after_a_password_keyword_costs_linear_time():
    """1M backslashes in five runs after a keyword: claude-scrub measured 0.8 s of CPU; a scan per position would be
    quadratic (hours). 5 s leaves room for a loaded host."""
    import time
    start = time.process_time()
    redact(("password: " + "\\" * 200000 + " ") * 5)
    assert time.process_time() - start < 5


# ---- a vendor key's public header is no cut piece (claude-scrub's S75, S95) ----
import random as _random    # noqa: E402

_ALNUM = _string.ascii_letters + _string.digits


def _r(n, chars=_ALNUM, rng=_random.Random(7)):
    return "".join(rng.choice(chars) for _ in range(n))


def test_a_vendor_keys_public_prefix_is_no_cut_piece():
    """Every key of a format starts with its header, so a stored key made `sk-or-v1-[` in scrub's own rule and test
    lines read as a cut key. A head piece must reach PIECE_MIN past the header (made-up keys)."""
    keys = {"anthropic": ("sk-ant-api03-", "Zq7" + _r(40)), "openai": ("sk-proj-", "Zq7" + _r(40)),
            "openrouter": ("sk-or-v1-", _r(40, "0123456789abcdef") + "Z9"), "github": ("github_pat_", "Zq7" + _r(40)),
            "stripe": ("sk_live_", "Zq7" + _r(24)), "anthropic refresh token": ("sk-ant-ort01-", "Zq7" + _r(40))}
    for name, (pre, body) in keys.items():
        key = (pre + body,)
        for t in (f"startswith('{pre}')", f'"{pre}"', f"{pre}...", f"`{pre}`", f"x = '{pre}' + y", f"{pre} .", f"{pre}\n",
                  f"r'{pre}['"):
            assert redact(t, key) == t, (name, t)
        assert redact("k " + key[0] + " z", key) == "k [redacted] z", name    # the whole key still goes
        n = len(pre) + scrub.PIECE_MIN
        assert redact("cut " + key[0][:n] + "...", key) == "cut [redacted]...", (name, "header + 8 hidden")
        assert redact("cut " + key[0][:n - 1] + "...", key) == "cut " + key[0][:n - 1] + "...", (name, "header + 7 shows")
        assert redact("cut " + key[0][:n + 5] + "\n", key) == "cut [redacted]\n", name
        assert redact("..." + key[0][-20:] + " end", key) == "...[redacted] end", (name, "a tail is as before")


def test_the_public_header_list_is_closed_and_each_header_belongs_to_a_token_rule():
    """A closed list: each header is 8 or more, its rule knows a key that starts with it, none is a prefix of another;
    random tokens, a token of a lower-case alphabet and Slack's ids get no public header, so a cut of 8 or more
    characters is hidden (a pattern over lower-case words showed up to 39 of 40)."""
    rules = dict(scrub.TOKEN_RULES)
    for rule, headers in scrub.PUBLIC_HEADERS.items():
        for h in headers:
            assert len(h) >= scrub.PIECE_MIN, (rule, h)
            body = _r(8) + "-" + _r(40) if rule == "tailscale-key" else "Zq7" + _r(57)
            m = re.search(rules[rule], h + body)
            assert m and m.start() == 0, (rule, h)
            assert scrub.public_len(h + body) == len(h), (rule, h)
        assert not [a for a in headers for b in headers if a != b and b.startswith(a)], rule
    slack = "xoxb-" + _r(12, _string.digits) + "-" + _r(12, _string.digits) + "-" + _r(24)
    lower = tuple(_r(40, "abcdefghijklmnopqrstuvwxyz0123456789-_") for _ in range(60))
    tokens = tuple(_r(40, _ALNUM + "-_") for _ in range(300))
    for known in (lower, tokens, (slack,)):
        for t in known:
            if not scrub.key_shaped(t):
                continue
            assert scrub.public_len(t) == 0, t
            for n in range(8, len(t)):
                out = redact("cut " + t[:n] + "...", known)
                assert out == "cut [redacted]...", (n, out[:4])


def test_a_key_that_names_its_vendor_after_sk_shows_that_start_alone():
    """The start every key of a product has (`sk-`, a lower-case word, a dash), which its docs print, was hidden as a cut
    piece of the stored key. It shows, whole or cut, as any writer encodes it; one character more of the key hides all
    of it (made-up keys, claude-scrub's 373cb23)."""
    rng, hexd = _random.Random(34), "0123456789abcdef"    # its own draws
    for pre, body in (("sk-madeup-", "Zq7" + _r(40, rng=rng)), ("sk-acme-", _r(47, hexd, rng) + "7"),
                      ("sk-madeup-", "q" + _r(40, _ALNUM + "-_", rng) + "7")):
        key = pre + body
        assert scrub.key_shaped(key) and scrub.public_len(key) == 0 and scrub.vendor_len(key) == len(pre)
        for shown in {pre, pre[:-1], pre[:8]}:
            for t in (f"a key starts with `{shown}`", f"startswith('{shown}')", f"{shown}...", f"{shown}\nnext", shown,
                      f"{shown}<your key>", '"key": "%s"' % shown.replace("-", chr(92) + "u002d"),
                      shown.replace("-", "%2D") + "&x=1"):
                assert redact(t, (key,)) == t, (pre, t)
        for n in range(len(pre) + 1, len(key)):
            assert redact("cut " + key[:n] + "...", (key,)) == "cut [redacted]...", (pre, n)
        assert redact("k " + key + " z", (key,)) == "k [redacted] z", pre
        for n in (8, 20, len(key) - 4):    # a tail cut is as before, one that starts inside the word too
            assert redact("..." + key[-n:] + " end", (key,)) == "...[redacted] end", (pre, n)
    # with a second word, hidden from one character past the first; hidden from 8 characters as before: words with no
    # `sk-` first (a password made of them), upper case, a digit in the word, `_`, a word with no dash after it; and a
    # key of a listed format from 8 past its header, as before
    rest = "Zq7" + _r(30, rng=rng)
    for pre, start, first in (("sk-madeup-live-", 10, 11), ("correct-horse-battery-", 0, 8), ("mk-madeup-", 0, 8),
                              ("sk-Madeup-", 0, 8), ("sk-made4up-", 0, 8), ("sk_madeup_", 0, 8),
                              ("sk-madeuplive", 0, 8), ("xsk-madeup-", 0, 8), ("sk-proj-", 8, 16)):
        key = pre + rest
        assert scrub.vendor_len(key) == start, pre
        for n in range(first, len(key)):
            assert redact("cut " + key[:n] + "...", (key,)) == "cut [redacted]...", (pre, n)


# ---- dotted keys and short token-rule keys have pieces (claude-scrub's S96, S97) ----
def _shows_any(values, out, width):
    """Whether any `width` characters of a value are in `out`."""
    return [v for v in values if any(v[i:i + width] in out for i in range(len(v) - width + 1))]


def test_a_dotted_vendor_key_is_cut_to_no_piece():
    """SendGrid, JWTs, Google's ya29. and AQ. keys hold dots: they have pieces through the token rules (key_shaped),
    and without them a cut of a stored one showed up to 69 of its characters. Dotted formats no token rule knows have
    them through _KEY_SHAPE's dot: without it a cut of a stored Discord, Vault, Doppler, kubeadm or Mapbox token showed
    its body (816 of 816 Discord cuts, claude-scrub's S118). A last part of letters only longer than _NAME_END's 18 (the
    longest letters-only top-level domain) is no name's end (S129). An Azure Entra client secret holds `~` and may end
    in a dot and letters, an FCM server key `:`: their token rules give them pieces (S125, S130)."""
    b64u = _ALNUM + "-_"
    hexd = "0123456789abcdef"
    keys = {"sendgrid": "SG." + _r(22, b64u) + "." + _r(43, b64u),
            "jwt": "eyJ" + _r(20, b64u) + ".eyJ" + _r(20, b64u) + "." + _r(20, b64u),
            "ya29": "ya29." + "Zq7" + _r(40, b64u), "aq": "AQ." + "Zq7" + _r(50, b64u),
            "discord": "MTA" + _r(21) + "." + _r(6) + "." + _r(26, b64u) + "7", "vault": "hvs." + _r(89, b64u) + "7",
            "vault legacy": "s." + _r(23) + "7", "doppler": "dp.st" ".dev." + _r(39) + "7",
            "kubeadm": _r(6, "abcdefghijklmnopqrstuvwxyz0123456789") + "." + _r(15, hexd) + "7",
            "mapbox": "sk.eyJ" + _r(40, b64u) + "." + _r(21, b64u) + "7",
            "cloudflare origin ca": "v1.0-" + _r(24, hexd) + "-" + _r(145, hexd) + "7",
            "discord, letters last": "MTA" + _r(21) + "." + _r(6) + "." + _r(27, _string.ascii_letters),
            "mapbox, letters last": "sk.eyJ" + _r(40, b64u) + "." + _r(22, _string.ascii_letters),
            "azure secret": _r(3) + "8Q~" + _r(30, _ALNUM + "_~-") + ".Abc",
            "fcm": "AA" "AA" + _r(7, b64u) + ":APA" "91b" + _r(134, b64u)}
    known = tuple(keys.values())
    for name, key in keys.items():
        assert scrub.key_shaped(key), name
        assert redact("k " + key + " z", known) == "k [redacted] z", name
        for n in range(scrub.PIECE_MIN, len(key)):
            for shown in ("cut " + key[:n] + "...", "..." + key[-n:] + " end", "cut " + key[:n] + "\n"):
                out = redact(shown, known)
                assert not _shows_any([key], out, scrub.PIECE_MIN), (name, n, shown[:8])
    # an FCM server key nobody stored is the token rule's
    assert redact("key=" + keys["fcm"] + " x") == "key=[redacted] x"
    assert redact('"' + keys["fcm"] + '"') == '"[redacted]"'
    assert redact("from the portal: " + keys["azure secret"] + " x") == "from the portal: [redacted] x"
    # the azure rule's left boundary and its cap (claude-scrub's S142): a token character right before it is no start,
    # and glued onto more token characters only its 40 (Entra's length: 3, a digit, Q~, 34) go
    sec = keys["azure secret"]
    assert len(sec) == 40 and redact("see x" + sec + " x") == "see x" + sec + " x"
    assert redact("from: " + sec + "Tail99 x") == "from: [redacted]Tail99 x"


def test_a_name_value_line_has_no_pieces_and_a_token_with_an_equals_sign_has():
    """An env file's NAME=value line is known whole: its head is the name, so it has no pieces and text naming the
    variable keeps it. An Atlassian API token holds `=` too (ATATT3, base64url, `=`, 8 hex), with a run of letters and
    digits before it: with any `=` refused, 7 of 7 head cuts of a stored one showed (claude-scrub's S121; made up)."""
    line = "DB_PASSWORD=" + "Zq7" + _r(20)
    atl = "ATATT3" + _r(180, _ALNUM + "-_") + "=" + _r(8, "0123456789ABCDEF")
    known = (line, atl)
    for n in range(scrub.PIECE_MIN, len(atl), 7):
        for shown in ("cut " + atl[:n] + "...", "..." + atl[-n:] + " end"):
            assert not _shows_any([atl], redact(shown, known), scrub.PIECE_MIN), (n, shown[:8])
    assert not scrub.key_shaped(line) and scrub.key_shaped(atl)
    assert scrub.key_shaped("Zq7" + _r(30) + "==")    # padding is no `=`
    for t in ("set DB_PASSWORD in the env", "export DB_PASSWORD=$(cat f)", "DB_PASSWORD="):
        assert redact(t, known) == t, t


def test_a_value_a_token_rule_matches_is_key_shaped_whatever_its_runs():
    """AIza, glpat- and dckr_pat_ keys are short and may have `_` or `-` every few characters, so no 12-character run
    of letters and digits holds both: a token rule's own match is enough. A human password with the same look (16
    characters, separators) still has none (made-up values)."""
    keys = {"aiza": "AIza" + "Ab3d_Ef6G_Hj8K_Mn0P_Qr2S_Tu4V_Wx6Y9", "glpat": "glpat-" + "abcde_fghij_klmno_pqrst-uvwxy",
            "dckr": "dckr_pat_" + "abcdefg_hijklmn_opqrstu_vwxyz"}
    known = tuple(keys.values())
    for name, key in keys.items():
        assert not any(scrub.mixed(run) for run in scrub._KEY_RUN.findall(key)), name    # no run holds both
        assert scrub.key_shaped(key), name
        # every cut: a head piece exists from public_len(key) + PIECE_MIN characters (the header, 0 for AIza and glpat-
        # whose headers are under 8, is public and no piece), a tail piece from PIECE_MIN; nothing of the key past its
        # header may show in a run of PIECE_MIN
        hdr = scrub.public_len(key)
        for n in range(1, len(key)):
            for shown, ok in (("cut " + key[:n] + "...", n >= hdr + scrub.PIECE_MIN),
                              ("..." + key[-n:] + " end", n >= scrub.PIECE_MIN)):
                if ok:
                    out = redact(shown, known)
                    assert not _shows_any([key[hdr:]], out, scrub.PIECE_MIN), (name, n, shown[:8])
    human = "Correct-Horse-Battery-Staple-1"
    assert scrub._KEY_SHAPE.fullmatch(human) and not scrub.key_shaped(human)


def test_a_telegram_token_has_pieces_and_a_hostname_has_none():
    """key_shaped asks the token rules first: a Telegram bot token holds a colon _KEY_SHAPE refuses, so it had no pieces
    and a `tail -c 36` printed its 35 secret characters. And a hostname or a file name stored as a line of a key file is
    no key: it holds a name's end (_NAME_END: a dot and 1 to 18 letters, then the end, a trailing dot or a `/`), and a
    text naming its domain keeps it (a stored host hid its domain in 35 to 39 of 1,899 files when any dotted value
    counted, and a host before a path in 24 of 2,422; claude-scrub's S110, S118, S129; made-up values)."""
    tok = "7123456789:AA" + _r(33, _ALNUM + "_-")
    assert scrub.key_shaped(tok)
    # its `<digits>:` is the bot's public id (every chat sees it): its header, so the id alone is no piece (S119)
    assert scrub.public_len(tok) == 11, scrub.public_len(tok)
    for t in ('getMe: {"ok":true,"result":{"id":7123456789,"is_bot":true}}', "from.id 7123456789 in every update",
              "bot 7123456789: started"):
        assert redact(t, (tok,)) == t, t
    assert redact("cut " + tok[:11 + scrub.PIECE_MIN] + "...", (tok,)) == "cut [redacted]..."
    for n in range(scrub.PIECE_MIN, len(tok)):
        for shown in ("cut " + tok[:n] + "...", "..." + tok[-n:] + " end"):
            assert not _shows_any([tok[11:]], redact(shown, (tok,)), 8), (n, shown[:12])
    # hosted endpoints' shapes, under example names (the leak gate allows those)
    hosts = {"rds": "mydb.c9akciq32abc.us-east-1.rds.example.com", "cdn": "d1a2b3c4d5e6f7.cdn.example.net",
             "storage": "mystorageacct2024.blob.core.example.net",
             "tunnel": "6ff42ae2-765d-4adf-8112-31c55c1551ef.tunnel.example.com",
             "ngrok": "a1b2c3d4e5f6.free.example.app", "mail": "mx7k2p9q4r1s.mail.example.com",
             "nlb": "Prod-NLB-0123456789abcdef.elb.us-west-2.example.com",
             "windows": "SRV-DB-0123456789AB.corp.example.com",
             # and names that end in a dot and letters (_NAME_END, claude-scrub's S118): a k8s service, a provider's
             # internal name, a vault, an app host, an onion, a backup archive, a public key file
             "k8s": "my-svc2024abcdef.my-namespace.svc.cluster.local", "internal": "ip-10-0-12-34.us-west-2.compute.internal",
             "keyvault": "kv-prod2024abcdef.vault.example.net", "apphost": "my-project-123456abc.app.example.com",
             "paas": "shielded-mesa-12345abc.paas.example.com", "onion": "abcdefgh2345ijklmnop67qrstuv.onion",
             "archive": "backup-2024-11-08T0300abc.tar.gz", "pubkey": "id_ed25519_github2024abc.pub",
             "host, path": "git.example.com/myorg/service-2024abcdef12", "fqdn": "mydb.c9akciq32abc.us-east-1.rds.example.com.",
             # an internationalised suffix ends a name too (S141)
             "idn": "shop2024abcdef12.xn--" "p1ai", "idn, path": "api2024abcdef12.example.xn--" "fiqs8s/v1/items"}
    texts = {"rds": 'host: "*.rds.example.com" (any database)', "cdn": 'served from "cdn.example.net"',
             "storage": 'see "blob.core.example.net"', "tunnel": "CNAME to tunnel.example.com",
             "ngrok": 'open "free.example.app"', "mail": "write to ops@mail.example.com or bob@mail.example.com",
             "nlb": 'see "elb.us-west-2.example.com"', "windows": 'ask corp.example.com or "example.com"',
             "k8s": "curl my-namespace.svc.cluster.local", "internal": 'any "us-west-2.compute.internal" host',
             "keyvault": 'see "vault.example.net"', "apphost": 'on "app.example.com"', "paas": 'deployed to "paas.example.com"',
             "onion": 'reach it as ".onion"', "archive": 'restore "backup-2024-11-08"',
             "pubkey": 'copy id_ed25519_github2024 and "github2024abc.pub"',
             "host, path": 'clone it from git.example.com or "git.example.com/myorg"',
             "fqdn": "connect to mydb.c9akciq32abc.us-east-1.rds.example.com (port 5432)",
             "idn": "open shop2024abcdef12 in a browser", "idn, path": "call api2024abcdef12.example.xn--" "fiqs8s (v1)"}
    for name, host in hosts.items():
        assert not scrub.key_shaped(host), name
        assert redact(texts[name], (host,)) == texts[name], name


def test_a_stored_one_line_pem_has_pieces_past_its_public_armour():
    """An `.env` file stores a key as one line, `\\n`-joined (Firebase, GCP service accounts, Apple .p8). A cut of it is
    no private-key rule's: their body runs need a non-base64 character before the body, and here the `n` of `\\n` is
    one. So it has pieces (4 of 15 head cuts and 9 of 12 tail cuts showed body when it had none), and its armour is
    public (public_len, public_tail): the armour alone was hidden wherever a text names a key, scrub's own PEM_HEAD too
    (claude-scrub's S116, S127; made up). Door and stream; the stream only for the one-line forms, the ones
    secretfiles makes (each line of a key file is a value of its own, so no known value holds a real newline)."""
    forms = {    # how a key is stored on one line, or whole
        "literal \\n, trailing": lambda h, b, t: h + "\\n" + "\\n".join(b) + "\\n" + t + "\\n",
        "literal \\n, no trailing": lambda h, b, t: h + "\\n" + "\\n".join(b) + "\\n" + t,
        "literal \\r\\n": lambda h, b, t: h + "\\r\\n" + "\\r\\n".join(b) + "\\r\\n" + t + "\\r\\n",
        "real newlines": lambda h, b, t: h + "\n" + "\n".join(b) + "\n" + t + "\n"}
    n_min = scrub.PIECE_MIN
    for head, tail in ((PK_HEAD, PK_TAIL), ("-----BEGIN " "EC PRIVATE KEY-----", "-----END " "EC PRIVATE KEY-----")):
        for padded in (False, True):    # a last line with `=` padding: the `=` filter once kept such a value from pieces
            body = ["aB" + _r(62), "aB" + _r(54) + ("==" if padded else "")]
            for form, make in forms.items():
                v = make(head, body, tail)
                what = (head, padded, form)
                known = (v,)
                assert scrub.key_shaped(v), what
                lead, trail = scrub.public_len(v), scrub.public_tail(v)
                for t in ("a file starting " + head + " in the backup folder", 'grep -l "' + head + '" -r .',
                          "PEM_HEAD = r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----'",
                          "ends with " + tail + " and a newline", "the file ends " + tail + "\\n", head + "\\n"):
                    assert redact(t, known) == t, (what, t)
                assert v[:lead].startswith(head) and v[lead:].startswith(body[0]), what    # the armour and its break
                assert v[-trail:].lstrip("\\rn\r\n").startswith(tail) and v[:-trail].endswith(body[-1]), what
                # every cut from PIECE_MIN past the public armour, to the value's end less one (the whole value is the
                # known rule's): nothing of the body shows in a run of PIECE_MIN. The cut is set off by dots, which the
                # value lacks: a space would read as the value's own (`PRIVATE KEY`) and carry the piece into the word.
                for k in range(lead + n_min, len(v), 5):
                    text = "cut " + v[:k] + "..."
                    out = redact(text, known)
                    assert not _shows_any(body, out, n_min), (what, "head", k)
                    if "\n" not in v:
                        assert _streamed(text + "\n", 7, known) == redact(text + "\n", known), (what, "head", k)
                for k in range(trail + n_min, len(v), 5):
                    text = "..." + v[-k:] + " end"
                    out = redact(text, known)
                    assert not _shows_any(body, out, n_min), (what, "tail", k)
                    if "\n" not in v:
                        assert _streamed(text + "\n", 7, known) == redact(text + "\n", known), (what, "tail", k)
                assert redact('APPLE_KEY="' + v + '"', known) == 'APPLE_KEY="[redacted]"', what


def _both_cases(n):
    return "aB" + _r(n - 2, _ALNUM + "+/")


def test_a_piece_grows_over_a_run_of_backslashes_in_the_stored_value():
    """A key stored with `\\\\n` between its lines (a .env written from a JSON-escaped string, Terraform's jsonencode),
    or any run of backslashes: the piece grew one character at a time, and the value's first backslash took the text's
    whole run (a run is one token, as _trie_rx reads a value), so it stopped at the first break and cuts showed
    (claude-scrub's S137). Runs of 2 and 3 backslashes; door and stream (made up)."""
    n_min = scrub.PIECE_MIN
    for run in ("\\\\", "\\\\\\"):
        body = [_both_cases(64), _both_cases(64), _both_cases(40)]
        v = PK_HEAD + run + "n" + (run + "n").join(body) + run + "n" + PK_TAIL + run + "n"
        lead, trail = scrub.public_len(v), scrub.public_tail(v)
        assert v[lead:].startswith(body[0]) and v[:-trail].endswith(body[-1]), len(run)
        for k in range(lead + n_min, len(v), 5):
            text = "cut " + v[:k] + "..."
            assert not _shows_any(body, redact(text, (v,)), n_min), (len(run), "head", k)
            assert _streamed(text + "\n", 7, (v,)) == redact(text + "\n", (v,)), (len(run), "head", k)
        for k in range(trail + n_min, len(v), 5):
            text = "..." + v[-k:] + " end"
            assert not _shows_any(body, redact(text, (v,)), n_min), (len(run), "tail", k)
            assert _streamed(text + "\n", 7, (v,)) == redact(text + "\n", (v,)), (len(run), "tail", k)


def test_a_one_line_value_with_a_key_beside_another_pem_block_has_pieces():
    """`openssl ecparam -genkey` writes EC PARAMETERS before the key; an mTLS variable holds a certificate and its key,
    in either order. Stored on one line no private-key rule matched it whole, so it had no pieces, and every tail cut
    into the key's body showed. Everything outside the key's body is public: the parameters and the certificate are
    (claude-scrub's S136; made up)."""
    ecp = "-----BEGIN EC PARAMETERS-----\\nBggqhkjOPQMBBw==\\n-----END EC PARAMETERS-----"
    cert = "-----BEGIN CERTIFICATE-----\\n" + "\\n".join(_both_cases(64) for _ in range(3)) + "\\n-----END CERTIFICATE-----"
    n_min = scrub.PIECE_MIN
    for kind, before, after in (("ec params + key", ecp + "\\n", ""), ("cert + key", cert + "\\n", ""),
                                ("key + cert", "", "\\n" + cert)):
        head, tail = (("-----BEGIN " "EC PRIVATE KEY-----", "-----END " "EC PRIVATE KEY-----") if "ec" in kind
                      else (PK_HEAD, PK_TAIL))
        body = [_both_cases(64), _both_cases(56)]
        v = before + head + "\\n" + "\\n".join(body) + "\\n" + tail + after + "\\n"
        known = (v,)
        assert scrub.key_shaped(v), kind
        lead, trail = scrub.public_len(v), scrub.public_tail(v)
        for t in (before or cert, "see " + head + " here", "ends with " + tail + " and more"):
            assert redact(t, known) == t, (kind, t[:40])
        assert v[lead:].startswith(body[0]) and v[:-trail].endswith(body[-1]), kind    # all but the body is public
        for k in range(lead + n_min, len(v), 7):    # set off by dots, which the value lacks
            assert not _shows_any(body, redact("cut " + v[:k] + "...", known), n_min), (kind, "head", k)
        for k in range(trail + n_min, len(v), 7):
            assert not _shows_any(body, redact("..." + v[-k:] + " end", known), n_min), (kind, "tail", k)


def test_a_tail_cut_of_a_second_stored_key_is_hidden():
    """A stored value holding two private keys (two blocks of one key file, as a one-line `.env` value) counted
    everything from the FIRST END line as public, so a tail cut of the second key (`tail -c 126`: its END line, a break
    and 100 body characters) showed its body. The public tail starts at the last END line (claude-scrub's W50). Door
    and stream for the one-line form; the door also with real newlines (made up)."""
    def pem(brk):
        body = [_both_cases(64) for _ in range(12)]    # 64-wide lines (RFC 7468), 12 of them: a key's size
        return PK_HEAD + brk + brk.join(body) + brk + PK_TAIL, body
    for brk in ("\\n", "\n"):
        ka, _ = pem(brk)
        kb, body_b = pem(brk)
        two = ka + brk + kb
        assert scrub.public_tail(two) == len(brk) + len(PK_TAIL), repr(brk)
        text = "tail: " + two[-(len(PK_TAIL) + len(brk) + 100):] + " end"
        out = redact(text, (two,))
        assert body_b[-1][-30:] not in out and body_b[-2][-30:] not in out, (repr(brk), out)
        if "\n" not in two:
            assert _streamed(text + "\n", 7, (two,)) == redact(text + "\n", (two,))


def test_a_tail_piece_after_an_escaped_line_break_or_tab_is_hidden():
    """A cut that starts a line inside a JSON string or a repr (a CLI's --json, jq, a .jsonl log): the character before
    the piece is the `n` of `\\n`, a token character, so the piece's run seemed to go on and it showed (3,020 of 3,053
    tail cuts of made-up stored tokens; claude-scrub's S135). A real newline was always a boundary. Door and stream."""
    keys = {"gh": "gh" "p_" + _r(36), "b64": "Zq7" + _r(37, _ALNUM + "+/")}
    known = tuple(keys.values())
    for name, key in keys.items():
        for k in range(scrub.PIECE_MIN, len(key), 3):
            cut = key[-k:]
            for before in ("==> f <==\\n", "a\\tb\\t", "line\\r\\n", "==> f <==\n"):
                text = '{"out": "' + before + cut + '"}'
                out = redact(text, known)
                assert not _shows_any([key], out, scrub.PIECE_MIN) and out.startswith('{"out": "' + before[:-2]), (name, k, before)
                assert _streamed(text + "\n", 7, known) == redact(text + "\n", known), (name, k, before)
            out = redact(json.dumps({"out": "==> f <==\n" + cut}), known)
            assert not _shows_any([key], out, scrub.PIECE_MIN), (name, k, "json.dumps")


def test_a_password_hashs_parameter_head_is_no_piece_and_its_salt_is():
    """A stored argon2, bcrypt, sha-crypt or yescrypt hash has pieces (its token rule matches it whole), and its head is
    the same in every hash a system writes: a doc quoting `$argon2id$v=19$m=65536,t=3,p=4$` or `$6$rounds=656000$` lost
    it. The head is public (public_len), so a head piece needs PIECE_MIN characters of the salt past it (claude-scrub's
    S126, S131; made up)."""
    b64 = _ALNUM + "+/"
    hashes = {"argon2id": ("$argon2id$v=19$m=65536,t=3,p=4$", _r(22, b64) + "$" + _r(43, b64)),    # a 16-byte salt, 32-byte hash
              "bcrypt": ("$2b$12$", _r(53, _ALNUM + "./")),    # bcrypt's 22 salt and 31 hash characters
              # sha512-crypt with explicit rounds (mkpasswd -R, Ansible's password_hash): a 16-character salt, 86 of hash
              "sha-crypt": ("$6$rounds=656000$", _r(16, _ALNUM + "./") + "$" + _r(86, _ALNUM + "./")),
              "yescrypt": ("$y$j9T$", _r(22, _ALNUM + "./") + "$" + _r(43, _ALNUM + "./"))}    # what mkpasswd writes
    for name, (head, rest) in hashes.items():
        h = head + rest
        assert scrub.key_shaped(h) and scrub.public_len(h) == len(head), name
        for t in ("the format is " + head + " then salt and hash", 'grep -c "' + head + '" /etc/shadow', head):
            assert redact(t, (h,)) == t, (name, t)
        n = len(head) + scrub.PIECE_MIN    # the shortest head cut that is a piece: PIECE_MIN past the public head
        assert redact("cut " + h[:n] + " end", (h,)) == "cut [redacted] end", name
        assert redact("cut " + h[:n + 10] + " end", (h,)) == "cut [redacted] end", name
        assert redact("k " + h + " z", (h,)) == "k [redacted] z", name


# ---- the password-hash rule's forms, X's app bearer token and the bearer rule's `%` (claude-scrub's P3) ----
import base64 as _base64    # noqa: E402

def _hash_forms(rng):
    """Each form the password-hash rule knows: name -> (its public head, the rest), made up at the lengths the tools
    write (libxcrypt's crypt, openssl passwd, Django, Nextcloud), as in claude-scrub's tests/test_keys.py. Before its P3
    the rule knew bcrypt `$2b$`, argon2 with `v=`, sha-crypt and yescrypt only."""
    def s(n, chars=_ALNUM):
        return "".join(rng.choice(chars) for _ in range(n))

    def b64(n):    # n random bytes in padded base64, as Django writes a PBKDF2 hash
        return _base64.b64encode(bytes(rng.randrange(256) for _ in range(n))).decode()
    c, b = _ALNUM + "./", _ALNUM + "+/"    # crypt(3)'s base64 alphabet, and base64's
    return {"bcrypt": ("$2b$12$", s(53, c)),    # 22 of salt, 31 of hash
            "argon2id": ("$argon2id$v=19$m=65536,t=3,p=4$", s(22, _ALNUM + "+/") + "$" + s(43, _ALNUM + "+/")),
            "argon2id without v=": ("$argon2id$m=65536,t=3,p=4$", s(22, _ALNUM + "+/") + "$" + s(43, _ALNUM + "+/")),
            "sha256-crypt": ("$5$", s(16, c) + "$" + s(43, c)),
            "sha256-crypt with rounds": ("$5$rounds=535000$", s(16, c) + "$" + s(43, c)),    # passlib's rounds
            "sha512-crypt": ("$6$", s(16, c) + "$" + s(86, c)),
            "sha512-crypt with rounds": ("$6$rounds=656000$", s(16, c) + "$" + s(86, c)),    # passlib's rounds
            "yescrypt": ("$y$j9T$", s(22, c) + "$" + s(43, c)),    # j9T: mkpasswd's default costs
            "gost-yescrypt": ("$gy$j9T$", s(22, c) + "$" + s(43, c)),
            "md5crypt": ("$1$", s(8, c) + "$" + s(22, c)),
            "apr1": ("$apr1$", s(8, c) + "$" + s(22, c)),    # htpasswd's default
            "scrypt": ("$7$" + s(11, c), s(22, c) + "$" + s(43, c)),    # N, r and p in 11 characters
            "django pbkdf2_sha256": ("pbkdf2_sha256$600000$", s(22) + "$" + b64(32)),    # Django 4.2's iterations
            "django pbkdf2_sha1": ("pbkdf2_sha1$600000$", s(22) + "$" + b64(20)),
            # crypt(5)'s other forms and salts: an empty salt and a punctuated one, as libxcrypt and openssl write them
            "bcrypt $2x$": ("$2x$10$", s(53, c)),
            "md5crypt with no salt": ("$1$", "$" + s(22, c)),    # openssl passwd -1 -salt ''
            "md5crypt web-01": ("$1$", "web-01$" + s(22, c)),
            "sha256-crypt with no salt": ("$5$", "$" + s(43, c)),
            "sha512-crypt with no salt": ("$6$", "$" + s(86, c)),
            "sha512-crypt my_salt": ("$6$", "my_salt$" + s(86, c)),
            "sha1crypt": ("$sha1$480000$", s(20, c) + "$" + s(28, c)),    # what libxcrypt writes
            "SunMD5": ("$md5,rounds=5000$", s(8, c) + "$$" + s(22, c)),
            "SunMD5 with one $": ("$md5$", s(8, c) + "$" + s(22, c)),
            # argon2's shortest salt and tag (8 and 4 bytes); the labels Django and Nextcloud write before argon2 and
            # bcrypt, and Django's scrypt (its hashers.py: n, the salt, r and p, then 64 bytes)
            "argon2id shortest": ("$argon2id$v=19$m=65536,t=3,p=4$", s(11, b) + "$" + s(6, b)),
            "django argon2": ("argon2$argon2id$v=19$m=102400,t=2,p=8$", s(22, b) + "$" + s(43, b)),
            "django bcrypt_sha256": ("bcrypt_sha256$$2b$12$", s(53, c)),
            "django bcrypt": ("bcrypt$$2b$12$", s(53, c)),
            "django scrypt": ("scrypt$16384$", s(22) + "$8$5$" + b64(64)),
            "nextcloud argon2id": ("3|$argon2id$v=19$m=65536,t=4,p=1$", s(22, b) + "$" + s(43, b)),
            "nextcloud bcrypt": ("1|$2y$10$", s(53, c))}


def _x_tail(rng, n=95):
    """An X app bearer token's tail: letters and digits with URL-encoded `+`, `/` and `=` (`%2B`, `%2F`, `%3D`), as in
    X's documented example, which has 95. Its first character is no `A`, so the token's run of `A`s is as made."""
    out = rng.choice(_ALNUM.replace("A", ""))
    while len(out) < n:
        # 0.05: about 4 escapes in 95 characters (X's example has 3)
        out += rng.choice(("%2B", "%2F", "%3D")) if rng.random() < 0.05 else rng.choice(_ALNUM)
    return out[:n]


def test_every_password_hash_form_is_hidden_whole():
    """30 made-up hashes of each form, each hidden whole inside a sentence and on a shadow line (claude-scrub's Q-b,
    R217, R219, R220)."""
    rng, missed = _random.Random(163), []
    for _ in range(30):    # 30 of each form, as design §3 measured them
        for form, (head, rest) in _hash_forms(rng).items():
            h = head + rest
            for text in ("alice set " + h + " as the hash", "alice:" + h + ":20000:0:99999:7:::"):
                if redact(text) != text.replace(h, "[redacted]"):
                    missed.append((form, text))
    assert not missed, (len(missed), missed[:3])


def test_a_stored_hash_s_pieces_start_at_its_salt():
    """A stored hash of each form has pieces (its token rule matches it whole, a label too: claude-scrub's R219), and
    its parameter head is public: public_len reads it from the form's named group, so a text naming the head keeps it
    and a cut is a piece from PIECE_MIN characters past it, a cut dropping the last 30 characters too (made up)."""
    for form, (head, rest) in _hash_forms(_random.Random(164)).items():
        h = head + rest
        assert scrub.key_shaped(h) and scrub.public_len(h) == len(head), form
        for t in ("the format is " + head + " then salt and hash", 'grep -c "' + head + '" /etc/shadow'):
            assert redact(t, (h,)) == t, (form, t)
        n = len(head) + scrub.PIECE_MIN    # the shortest head cut that is a piece
        assert redact("cut " + h[:n - 1] + " end", (h,)) == "cut " + h[:n - 1] + " end", form
        assert redact("cut " + h[:n] + " end", (h,)) == "cut [redacted] end", form
        if len(h) - 30 >= n:
            assert redact("cut " + h[:-30] + " end", (h,)) == "cut [redacted] end", form


def test_a_stored_x_bearer_token_s_pieces_start_past_its_run_of_as():
    """An X app bearer token starts with a run of `A`s (21 in X's documented example), and a stored value's leading
    run of 20 or more `A`s is public, whatever follows (claude-scrub's R218, replacing R163's group): values_of stores
    the token and its first run of letters and digits, so a run of `A`s in other text (base64 of zero bytes in a key, a
    blob or a dump) is no piece of either, and a cut needs PIECE_MIN past the run. Through values_of, as the door
    stores a secret file (made up)."""
    from hkcore.secretfiles import values_of
    v = "A" * 21 + _x_tail(_random.Random(165))
    assert "%" in v and scrub.key_shaped(v) and scrub.public_len(v) == 21
    assert scrub.public_len("A" * 24 + "B3NzaC1yc2E" + _r(40, _ALNUM + "+/")) == 24    # zero bytes, then more
    for text in (v + "\n", "X_BEARER_TOKEN=" + v + "\n"):
        values = tuple(values_of(text))
        assert v in values and len(values) > 1, values    # the token and its first run at least
        for t in ("zeros: " + "A" * 24 + " end", "AAAAB3NzaC1yc2EAAAADAQABAAABgQ " + "A" * 64 + "\n",
                  "zeros: " + "A" * 21 + " end", "A" * 21):
            assert redact(t, values) == t, (text[:20], t)
        assert redact("cut " + v[:28] + " end", values) == "cut " + v[:28] + " end"
        assert redact("cut " + v[:29] + " end", values) == "cut [redacted] end"
        assert redact("cut " + v[:60] + "\n", values) == "cut [redacted]\n"


def test_the_x_bearer_token_is_hidden():
    """A run of 20 or more `A`s, then 60 or more of [A-Za-z0-9%]: 21 `A`s and 95 characters (X's documented example's
    shape) are hidden whole; 19 `A`s are not this rule's (made up)."""
    rng = _random.Random(166)
    x_rule = re.compile(dict(scrub.TOKEN_RULES)["x-bearer-token"])
    for i in range(30):    # 30 tokens, as the hash test makes of each form
        tail = _x_tail(rng) if i % 2 else rng.choice(_ALNUM.replace("A", "")) + _r(94, _ALNUM + "%", rng)
        for text in ("curl with " + "A" * 21 + tail + " as the app key", "X_BEARER=" + "A" * 21 + tail + "\n"):
            assert redact(text) == text.replace("A" * 21 + tail, "[redacted]"), text
        text = "curl with " + "A" * 19 + tail + " as the app key"
        assert not x_rule.search(text) and redact(text) == text, text


def test_a_bearer_token_with_percent_escapes_is_hidden():
    """A URL-encoded bearer token holds `%`, which ended the bearer rule's value before claude-scrub's P3 (R19): 24
    random characters holding `%2B` and `%3D` are hidden whole (made up)."""
    rng = _random.Random(167)
    for _ in range(30):    # 30 tokens, as the hash test makes of each form
        k, m = sorted((rng.randrange(0, 19), rng.randrange(0, 19)))    # where the two escapes go among 18 others
        v = _r(k, _ALNUM, rng) + "%2B" + _r(m - k, _ALNUM, rng) + "%3D" + _r(18 - m, _ALNUM, rng)
        text = 'curl -H "Authorization: Bearer ' + v + '" https://api.example/'
        assert len(v) == 24 and redact(text) == text.replace(v, "[redacted]"), text


def test_crypt5_s_longest_and_empty_salts_are_hidden_whole():
    """crypt(5)'s formats (claude-scrub's R213): scrypt's `$7$` then 11 to 97 characters (N, r and p, then a salt of up
    to 86), and yescrypt's and gost-yescrypt's salt of 0 to 86. The longest scrypt salt and an empty or longest
    yescrypt salt are hidden whole, in a sentence and on a shadow line (made up)."""
    rng, c = _random.Random(168), _ALNUM + "./"
    for _ in range(30):    # 30 of each, as the hash test makes of each form
        for h in ("$7$" + _r(11, c, rng) + _r(86, c, rng) + "$" + _r(43, c, rng), "$y$j9T$$" + _r(43, c, rng),
                  "$gy$j9T$$" + _r(43, c, rng), "$y$j9T$" + _r(86, c, rng) + "$" + _r(43, c, rng)):
            for text in ("alice set " + h + " as the hash", "alice:" + h + ":20000:0:99999:7:::"):
                assert redact(text) == text.replace(h, "[redacted]"), text


def test_one_line_base64url_of_binary_data_is_no_x_token():
    """Base64url of binary data on one line (a JSON field, a JWE) has runs of `A`s (zero bytes) after its own `-` or
    `_`; the X rule takes no start inside a base64url run, so none of them is a token (claude-scrub's R212). Blocks of
    30 random bytes, 18 zero bytes (24 `A`s, past the rule's 20) and 60 random bytes: a `-` or `_` comes before the run
    in 1 block of 32 and 60 characters with neither follow it in about 1 of 7, so the lookbehind without them takes
    about 9 of these 2,000 blocks (asserted: the text holds the case)."""
    rng = _random.Random(169)
    data = b"".join(bytes(rng.randrange(256) for _ in range(30)) + bytes(18)
                    + bytes(rng.randrange(256) for _ in range(60)) for _ in range(2000))
    text = '{"data": "' + _base64.urlsafe_b64encode(data).decode().rstrip("=") + '"}'
    x_rule = re.compile(dict(scrub.TOKEN_RULES)["x-bearer-token"])
    before = re.compile(r"(?<![A-Za-z0-9+/%])(?P<xbearer>A{20,}+)[A-Za-z0-9%]{60,}")    # design §4's rule
    assert before.search(text)
    assert not x_rule.search(text)


def test_the_x_bearer_token_after_bearer_a_quote_or_equals_is_hidden():
    """Where an X token stands in text (after `Bearer `, a quote, `=`) is outside the rule's lookbehind, so the rule
    takes it there whole (claude-scrub's R212; made up)."""
    rng = _random.Random(170)
    x_rule = re.compile(dict(scrub.TOKEN_RULES)["x-bearer-token"])
    for _ in range(30):    # 30 tokens, as the hash test makes of each form
        tok = "A" * 21 + _x_tail(rng)
        for text in ('curl -H "Authorization: Bearer ' + tok + '" https://api.example/',
                     '{"app_bearer": "' + tok + '"}',
                     "app = '" + tok + "'", "X_BEARER=" + tok + "\n"):
            at = text.index(tok)
            assert [m.span() for m in x_rule.finditer(text)] == [(at, at + len(tok))], text
            assert redact(text) == text.replace(tok, "[redacted]"), text


def test_an_x_token_and_a_django_hash_after_a_json_escape_are_hidden_whole():
    """A token on the next line of a JSON string or a repr follows `\\n` or `\\t` as written, whose letter the other
    token rules let a match start after: the X rule and Django's form do too (claude-scrub's R216; made up)."""
    rng = _random.Random(171)
    for _ in range(30):    # 30 of each, as the hash test makes of each form
        x = "A" * 21 + _x_tail(rng)
        head, rest = _hash_forms(rng)["django pbkdf2_sha256"]
        dj = head + rest
        for secret, text in ((x, '{"stdout": "token file:\\n' + x + '\\n"}'), (x, "name\\t" + x + "\\tok"),
                             (dj, '{"out": "users:\\n' + dj + '\\n"}'), (dj, "a\\t" + dj + "\\tb")):
            assert redact(text) == text.replace(secret, "[redacted]"), text


def test_an_x_or_bearer_token_after_a_url_encoded_delimiter_is_hidden():
    """A token in a query string or a header written into a URL follows `%3D`, `%20`, `%22`... whose last character
    is a letter or digit: the X rule starts after those (either case), and the bearer rule's value follows
    `Bearer%20` (claude-scrub's R221). Haiku's control: URL-encoded base64 of binary data gives no X hit (`%2B` and
    `%2F` stay out; a rule that took a start after them finds some there; made up)."""
    import urllib.parse
    rng = _random.Random(172)
    for _ in range(30):    # 30 tokens, as the hash test makes of each form
        x = "A" * 21 + _x_tail(rng)
        k, m = sorted((rng.randrange(0, 19), rng.randrange(0, 19)))    # where the two escapes go among 18 others
        b = _r(k, _ALNUM, rng) + "%2B" + _r(m - k, _ALNUM, rng) + "%3D" + _r(18 - m, _ALNUM, rng)
        for secret, text in ((x, "https://a.example/login?next=%2Fx%3Ftoken%3D" + x + "&x=1"),
                             (x, "GET /cb?state=%22" + x + "%22"), (x, "q=a%2cb%3d" + x + "%26z"),
                             (x, "h=Authorization%3A%20Bearer%20" + x), (b, "h=Authorization%3A%20Bearer%20" + b)):
            # hidden from its first character; in URL-encoded text the X rule's tail, URL-encoded itself, also takes
            # the escapes after it (`%22`, `%26z`): more hidden, never less
            out = redact(text)
            assert out.startswith(text[:text.index(secret)] + "[redacted]") and secret[-8:] not in out, text
    # as in the base64url test: zero runs among random bytes
    data = b"".join(bytes(rng.randrange(256) for _ in range(30)) + bytes(18)
                    + bytes(rng.randrange(256) for _ in range(60)) for _ in range(2000))
    blob = urllib.parse.quote(_base64.b64encode(data).decode(), safe="")
    x_rule = re.compile(dict(scrub.TOKEN_RULES)["x-bearer-token"])
    assert re.search(r"(?<=%2[BF])A{20,}+[A-Za-z0-9%]{60,}", blob) and not x_rule.search("d=" + blob + "&e=1")


def _bearer_value(rng):
    """A made-up URL-encoded bearer value: 18 random letters and digits with three of `%2B`, `%2F` and `%3D` among
    them, 27 characters (and a digit, so the rule's mixed check holds)."""
    v = _r(6, _ALNUM, rng)
    for _ in range(3):
        v += rng.choice(("%2B", "%2F", "%3D")) + _r(4, _ALNUM, rng)
    return v


def test_a_bearer_value_after_a_form_encoded_plus_is_hidden():
    """Form encoding (urlencode, quote_plus) writes a space as `+`, so a header in a form or a query reads
    `Authorization%3A+Bearer+<token>`; the bearer rule's separator takes `+` too (claude-scrub's R226). Before, these
    showed whole (made up)."""
    import urllib.parse
    rng = _random.Random(173)
    for _ in range(30):    # 30 tokens, as the hash test makes of each form
        v = _bearer_value(rng)
        raw = _r(8, _ALNUM, rng) + "+" + _r(7, _ALNUM, rng) + "/" + _r(7, _ALNUM, rng) + "="    # as a header holds it
        enc = urllib.parse.quote_plus(raw)
        for secret, text in ((v, "h=Authorization%3A+Bearer+" + v + "&x=1"), (v, "Authorization=Bearer+" + v),
                             (v, "auth=Basic+" + v + "&y=2"),
                             (enc, urllib.parse.urlencode({"h": "Authorization: Bearer " + raw}))):
            assert redact(text) == text.replace(secret, "[redacted]"), text


def test_a_long_run_after_bearer_costs_no_memory():
    """A greedy repeat of a group keeps a frame per repeat: the separator `(?:[ \\t]|%20)+` took 123 MB for a million
    spaces after `bearer` (1.43 GB for claude-scrub's R226's 10 million). Both of the rule's groups repeat
    possessively, so 10 million spaces, `%20`s, `+`s or value characters after `bearer` cost under 1 MB (0.0
    measured)."""
    import tracemalloc
    rx = re.compile(dict((n, p) for n, p, _ in scrub.VALUE_RULES)["bearer-token"])
    n = 10_000_000    # R226's run
    for text in ("bearer" + " " * n, "Bearer" + "%20" * (n // 3), "Basic" + "+" * n, "bearer " + "a1" * (n // 2),
                 "bearer " + "a%2B" * (n // 4)):
        tracemalloc.start()
        try:
            rx.search(text)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        assert peak < 1 << 20, (text[:12], peak)


def test_an_encoded_space_ends_a_bearer_value():
    """A bearer or basic value never holds an encoded space (RFC 6750's b64token has none; its `+`, `/` and `=` encode
    as %2B, %2F and %3D), so `%20` ends the value (claude-scrub's R227): a documentation link to OpenZFS's
    `Basic%20Concepts/dRAID%20Howto.html` (whose second `%20` made the value mixed) is no token, and a value with
    %2B, %2F and %3D is hidden whole, up to a `%20` after it (made up)."""
    rng = _random.Random(174)
    link = "https://openzfs.github.io/openzfs-docs/Basic%20Concepts/dRAID%20Howto.html"
    for text in (link, '<a href="' + link + '">dRAID</a>', "see " + link.replace("Basic", "basic")):
        assert redact(text) == text, text
    for _ in range(30):    # 30 tokens, as the hash test makes of each form
        v = _bearer_value(rng)
        for text in ("h=Authorization%3A%20Bearer%20" + v + "%20x", 'curl -H "Authorization: Bearer ' + v + '"',
                     "q=Basic+" + v + "%20and%20more"):
            assert redact(text) == text.replace(v, "[redacted]"), text


# ---- colour codes inside a value: the rules also read the text with its codes out (claude-scrub's S48) ----
# The terminal codes a reader's terminal drops, by the standard's own shape and not scrub's ANSI, so codes left inside
# a leaking value can't hide the leak from a test (claude-scrub's S82).
_TERMINAL_CODES = re.compile(r"(?:\x1b\[|\^\[\[|\x9b|\\+(?:u001[bB]|e|033|x1[bB])\[)[0-?]*[ -/]*[@-~]"
                             r"|(?:\x1b|\\+(?:u001[bB]|e|033|x1[bB])|\^\[)[()][0-9A-Za-z]"
                             r"|(?:\x1b|\\+(?:u001[bB]|e|033|x1[bB])|\^\[)\][^\x07\x1b]*?"
                             r"(?:\x07|\^G|\\+(?:u0007|x07|a|007)|(?:\x1b|\^\[|\\+(?:u001[bB]|e|033|x1[bB]))\\+)")


def _shown(values, out, width=12):
    """The values with any `width` characters of them in `out`, read as a terminal shows it (its codes out)."""
    out = _TERMINAL_CODES.sub("", out)
    return [v for v in values if any(v[i:i + width] in out for i in range(len(v) - width + 1))]


def test_shown_reads_the_output_without_its_colour_codes():
    v = "Ab3dEf6Gh8Jk" + "Lm0Np2Qr"
    assert _shown([v], v[:6] + "\x1b[01;31m\x1b[K" + v[6] + "\x1b[m\x1b[K" + v[7:]) == [v]
    assert _shown([v], v[:10] + "[redacted]" + v[10:]) == []    # a marker is no code: 10 and 10 characters


def _grep_colour(pattern, path, *flags):    # the real grep's own codes; GREP_COLORS left out so its defaults apply
    import os
    import subprocess
    env = {k: v for k, v in os.environ.items() if not k.startswith("GREP_COLOR")}
    return subprocess.run(["grep", "--color=always", *flags, pattern, str(path)], capture_output=True, text=True,
                          env=env).stdout


def _ugrep_colour(pattern, text):    # ugrep --color=always's codes (ugrep need not be installed): ESC[1;31m, ESC[m
    return re.sub(pattern, lambda m: "\x1b[1;31m" + m.group() + "\x1b[m", text)


def _bat_split(text, seed=3):    # a highlighter that colours every 6 to 12 characters, with bat's gutter
    rng = _random.Random(seed)
    out = []
    for i, line in enumerate(text.split("\n")[:-1]):
        pieces, p = [], 0
        while p < len(line):
            q = min(len(line), p + rng.randint(6, 12))
            pieces.append("\x1b[38;5;%dm%s\x1b[0m" % (rng.randint(100, 250), line[p:q]))
            p = q
        out.append("\x1b[38;5;244m%4d │\x1b[0m " % (i + 1) + "".join(pieces) + "\n")
    return "".join(out)


def _colour_shapes(path):
    """A key file printed by every colouring tool S48 names: grep --color on a common letter, a digit and a class,
    ugrep's codes, bat's highlighter split (made up), and the real batcat or bat -l py when it is installed."""
    import shutil
    import subprocess
    plain = path.read_text()
    shapes = {"grep -i a": _grep_colour("a", path, "-i"), "grep 0": _grep_colour("0", path),
              "grep [A-Z]": _grep_colour("[A-Z]", path), "ugrep a": _ugrep_colour("a", plain),
              "ugrep 7": _ugrep_colour("7", plain), "bat split": _bat_split(plain)}
    bat = shutil.which("batcat") or shutil.which("bat")
    if bat:    # bat itself splits a value at its + and / operators
        shapes["bat -l py"] = subprocess.run([bat, "--color=always", "--paging=never", "-l", "py", str(path)],
                                             capture_output=True, text=True).stdout
    return shapes


def test_a_key_folder_value_split_by_colour_codes_shows_nothing_in_the_door_or_the_stream(tmp_path):
    """S48: a `secret_paths` value printed split by colour codes at every match of a common letter or digit showed
    120-362 of 596 lines. The rules also run on the text with its codes out, spans mapped back; the stream sends what
    the door does. Made-up key, token and password; the values are what secretfiles reads from the files."""
    from hkcore import secretfiles
    _, body = _made_key("openssh", seed=11)
    token = "tok" + _r(29) + "7"
    password = "Zq7" + "a" + _r(9) + "0" + "a"    # holds the letter and the digit grep highlights
    key_file, tok_file = tmp_path / "id_c", tmp_path / "tokens"
    key_file.write_text(SSH_HEAD + "\n" + "\n".join(body) + "\n" + SSH_TAIL + "\n")
    tok_file.write_text(token + "\n" + password + "\n")
    known = tuple(secretfiles.values_of(key_file.read_text()) + secretfiles.values_of(tok_file.read_text()))
    assert set(body[1:]) | {token, password} <= set(known)
    shapes = {}
    for path in (key_file, tok_file):
        for name, t in _colour_shapes(path).items():
            shapes[name] = shapes.get(name, "") + t
    for name, t in shapes.items():
        assert "\x1b[" in t, name    # the tool did colour it
        for vname, v in PREFIXED_VARIANTS.items():
            text = v(t)
            out = redact(text, known)
            assert _shown(body[1:] + [token, password], out) == [], (name, vname)
            for size in (1, 7, 4096):
                assert _streamed(text, size, known) == out, (name, vname, size)


def test_a_private_key_whose_begin_line_a_code_splits_is_hidden_in_the_door_and_the_stream(tmp_path):
    """Not a key-folder key: only the private-key rules see it, and they need its BEGIN line whole: grep --color on a
    word of it, a word diff, delta (made-up key)."""
    _, body = _made_key("pkcs8", seed=12)
    path = tmp_path / "plain-key.pem"
    plain = "notes\n" + PK_HEAD + "\n" + "\n".join(body) + "\n" + PK_TAIL + "\nafter\n"
    path.write_text(plain)
    shapes = {"grep --color -A 9 BEGIN": _grep_colour("BEGIN", path, "-A", "9"),
              "grep --color -A 9 PRIVATE": _grep_colour("PRIVATE", path, "-A", "9"),
              "grep --color -A 9 E": _grep_colour("E", path, "-A", "9"),
              "word diff": plain.replace("-----BEGIN PRIVATE", "-----BEGIN \x1b[32mPRIVATE\x1b[m"),
              "delta": plain.replace("BEGIN PRIVATE KEY", "\x1b[1;32mBEGIN\x1b[0m PRIVATE KEY")}
    for name, t in shapes.items():
        assert "\x1b[" in t, name
        for vname, v in PREFIXED_VARIANTS.items():
            text = v(t)
            out = redact(text)
            assert _shown(body[:-1], out) == [] and "[redacted]" in out, (name, vname)
            for size in (1, 7, 4096):
                assert _streamed(text, size) == out, (name, vname, size)


def test_a_strip_pass_hit_maps_back_to_the_text():
    """The codes inside the value go with it; those outside stay where they were."""
    value = "Zq7" + _r(10) + "9"
    for codes in (("\x1b[1;31m", "\x1b[m"), ("\x1b[01;31m\x1b[K", "\x1b[m\x1b[K"), ("\\u001b[32m", "\\u001b[0m")):
        split = value[:5] + codes[0] + value[5] + codes[1] + value[6:]
        text = "a " + codes[0] + "x" + codes[1] + " " + split + " " + codes[0] + "b" + codes[1]
        assert redact(text, (value,)) == "a " + codes[0] + "x" + codes[1] + " [redacted] " + codes[0] + "b" + codes[1]


def test_caret_charset_colon_and_8bit_codes_split_nothing():
    """`cat -v` prints ESC as ^[; `tput sgr0` prints ESC ( B; tmux and kitty write colon-form parameters; 8-bit CSI
    is U+009B (claude-scrub's S79, S90). A value or a token any of them splits is whole once the codes are out; a
    literal `^[[` in plain text with no secret near it changes nothing."""
    value = "Zq7" + _r(10) + "9"
    gh = "gh" "p_" + _r(36)
    pairs = [("^[[1;31m", "^[[m"), ("\x1b(B", "\x1b[m"), ("\x1b)0", "\x1b(B"), ("\x1b[38:2::255:0:0m", "\x1b[0m"),
             ("\x1b[4:3m", "\x1b[24m"), ("\x9b1;31m", "\x9b0m"), ("\\u001b(B", "\\u001b[m"), ("\\\\u001b(B", "\\u001b[0m"),
             ("^[[01;31m^[[K", "^[[m^[[K"), ("^[[31m", "^[(B^[[m")]
    for a, b in pairs:
        text = "x " + value[:5] + a + value[5] + b + value[6:] + " y"
        assert redact(text, (value,)) == "x [redacted] y", (a, b)
        assert _streamed(text + "\n", 3, (value,)) == "x [redacted] y\n", (a, b)
        assert redact("x " + gh[:9] + a + gh[9] + b + gh[10:] + " y") == "x [redacted] y", (a, b)
    for plain in ('grep -o "[^[[:space:]]*" f', "cat -v shows ^[[1;31m for a colour", "a regex ^[[:alpha:]]+ here",
                  "use ^[[ as the escape", "the 8-bit \x9b is a C1 control"):
        assert redact(plain) == plain, plain


def test_osc_sequences_and_spelled_out_escapes_split_nothing():
    """OSC 8 hyperlinks (and window titles) and an ESC spelled out in text (`\\e[`, `\\033[`, `\\x1b[`, as a script
    echoes them or a log quotes them) split a stored value or a token (claude-scrub's S98). Text that is no code stays,
    and an unended OSC costs linear time."""
    import time
    value = "Zq7" + _r(10) + "9"
    gh = "gh" "p_" + _r(36)
    E = "\x1b"
    pairs = [(E + "]8;;http://example.com/a" + E + "\\", E + "]8;;" + E + "\\"), (E + "]8;;http://example.com/a\x07", E + "]8;;\x07"),
             (E + "]0;a window title\x07", ""), ("^[]8;;http://example.com/a^[\\", "^[]8;;^[\\"),
             ("^[]8;;http://example.com/a^G", "^[]8;;^G"),
             ("\\u001b]8;;http://example.com/a\\u001b\\\\", "\\u001b]8;;\\u001b\\\\"),
             ("\\\\u001b]8;;http://example.com/a\\\\u001b\\\\\\\\", "\\\\u001b]8;;\\\\u001b\\\\\\\\"),
             ("\\u001b]8;;http://example.com/a\\u0007", "\\u001b]8;;\\u0007"),
             ("\\e[1;31m", "\\e[0m"), ("\\033[1;31m", "\\033[0m"), ("\\x1b[1;31m", "\\x1b[0m"),
             ("\\\\x1B[1;31m", "\\\\x1B[0m"), ("\\e(B", "\\e[m"),
             # strace's write() of grep --color, bash's set -x / printf %q / declare -p, Rust's and Swift's debug strings
             ("\\33[01;31m\\33[K", "\\33[m\\33[K"), ("\\E[01;31m\\E[K", "\\E[m\\E[K"), ("\\u{1b}[1;31m", "\\u{1b}[0m"),
             ("\\u{1B}[1;31m", "\\u{1B}[0m")]
    for a, b in pairs:
        text = "x " + value[:5] + a + value[5:9] + b + value[9:] + " y"
        assert redact(text, (value,)) == "x [redacted] y", (a, b)
        assert _streamed(text + "\n", 5, (value,)) == "x [redacted] y\n", (a, b)
        assert redact("x " + gh[:9] + a + gh[9:14] + b + gh[14:] + " y") == "x [redacted] y", (a, b)
    for plain in ("a " + E + "]0;a title and no end", "x ^[]foo and ^[]bar", "tab \\end of line \\escape", "C:\\etc\\hosts",
                  "a regex ^[a-z]+ and \\e", 'echo "\\e" then nothing'):
        assert redact(plain) == plain, plain
    # no length cap (claude-scrub's S107): a long OSC (a 5,000-character title or URL) is a code like a short one
    long = E + "]8;;http://example.com/" + "u" * 5000
    assert redact("x " + value[:5] + long + E + "\\" + value[5:9] + E + "]8;;" + E + "\\" + value[9:] + " y",
                  (value,)) == "x [redacted] y"
    # linear: 300,000 `^[]` with no end (each stops at the next `^`); an unended OSC behind a run of 1,000 backslashes
    # (each backslash of the run started a scan of the 1 MB body: 46 s of CPU before a backslash-led opener started once
    # per run, claude-scrub's S114); and a long run of backslashes with a colour code after it (each backslash started an
    # opener that took the rest of the run: 80,000 took 14 s of CPU before, its S122)
    start = time.process_time()
    redact("^[]" * 300000)
    redact("\\" * 1000 + "e]8;;" + "a" * 1000000)
    redact("\\" * 100000 + "z\\u001b[0m")
    # claude-scrub measured 1.6 s of CPU for the three (2026-11-08, load ~320); before, the OSC case alone took 39 s and
    # the run 18 s: 10 s is 6x the one and a quarter of the other
    assert time.process_time() - start < 10, "an unended OSC is not linear"


def test_every_spelling_of_an_osc_start_and_end_splits_nothing():
    """One table of spellings (ESC_FORMS, BEL_FORMS) serves ANSI's starts, its OSC ends and has_ansi: a form that opens
    an OSC also ends it, with an ST or a BEL in any of its forms (claude-scrub's S104). Each start x each end, a value
    and a token split, door and stream; and an ST followed at once by the next code ends one code where the next
    starts (claude-scrub's S114, S115, S120)."""
    esc_spellings = {"raw": ("\x1b", "\\"), "caret": ("^[", "\\"), "json": ("\\u001b", "\\\\"),
                     "json twice": ("\\\\u001b", "\\\\\\\\"), "json upper": ("\\u001B", "\\\\"),
                     "spelled e": ("\\e", "\\\\"), "spelled 033": ("\\033", "\\\\"), "spelled x1b": ("\\x1b", "\\\\"),
                     "spelled x1b, escaped": ("\\\\x1b", "\\\\\\\\"),
                     "caret, JSON": ("^[", "\\\\"), "caret, JSON twice": ("^[", "\\\\\\\\"),    # `cat -v` output in JSON
                     "strace 33": ("\\33", "\\\\"), "strace 33, in JSON": ("\\\\33", "\\\\\\\\"), "bash E": ("\\E", "\\\\"),
                     "Rust u{1b}": ("\\u{1b}", "\\\\"), "Swift u{1B}": ("\\u{1B}", "\\\\")}
    bel_spellings = {"raw": "\x07", "caret": "^G", "json": "\\u0007", "json twice": "\\\\u0007", "spelled x07": "\\x07",
                     "spelled a": "\\a", "spelled 007": "\\007", "strace 7": "\\7", "Rust u{7}": "\\u{7}"}
    value = "Zq7" + _r(10) + "9"
    gh = "gh" "p_" + _r(36)
    ends = {"ST " + n: esc + bs for n, (esc, bs) in esc_spellings.items()}
    ends.update({"BEL " + n: bel for n, bel in bel_spellings.items()})
    for oname, (opener, _) in esc_spellings.items():
        for ename, end in ends.items():
            a, b = opener + "]8;;http://example.com/a" + end, opener + "]8;;" + end
            for secret, known in ((value, (value,)), (gh, ())):
                text = "x " + secret[:5] + a + secret[5:9] + b + secret[9:] + " y"
                assert redact(text, known) == "x [redacted] y", (oname, ename)
                assert _streamed(text + "\n", 5, known) == "x [redacted] y\n", (oname, ename)
    for oname, (opener, bs) in esc_spellings.items():
        close, openr = opener + "]8;;" + opener + bs, opener + "]8;;http://example.com/a" + opener + bs
        # a backslash-led code starts where its run of backslashes starts, so an ST's 2b backslashes before the next
        # backslash-led code are that code's and the ST ends after its ESC; raw and caret codes split where the text does
        text = close + openr
        spans = [m.span() for m in scrub.ANSI.finditer(text)]
        assert len(spans) == 2 and spans[0][0] == 0 and spans[0][1] == spans[1][0] and spans[1][1] == len(text), (oname, spans)
        assert opener[0] == "\\" or spans[0][1] == len(close), (oname, spans)
        assert redact("x " + value[:5] + close + openr + value[5:] + " y", (value,)) == "x [redacted] y", oname
        assert scrub.has_ansi("a " + opener + "]8;;u" + opener + "\\ b"), oname


def test_the_other_colour_shapes_are_hidden():
    """jq -C's code before the quote, bat's code between a key and its `=`, and a token a grep highlight splits
    (made up)."""
    pw = "Zq7" + _r(10) + "4"
    gh = "gh" "p_" + _r(36)
    shapes = {"jq -C": ('{\x1b[1;34m"password"\x1b[0m: \x1b[0;32m"%s"\x1b[0m}' % pw, pw),
              "bat =": ("\x1b[38;5;231mpassword\x1b[0m\x1b[38;5;203m=\x1b[0m\x1b[38;5;186m%s\x1b[0m" % pw, pw),
              "grep token": ("see %s\x1b[01;31m\x1b[K%s\x1b[m\x1b[K%s ok" % (gh[:10], gh[10], gh[11:]), gh)}
    for name, (t, secret) in shapes.items():
        for vname, v in PREFIXED_VARIANTS.items():
            out = redact(v(t))
            assert secret[4:12] not in out and secret[-8:] not in out, (name, vname)


@pytest.mark.parametrize("shape", ["diff-colour", "bat-gutter", "one coloured line"])
def test_a_coloured_key_cut_inside_its_first_body_line_hides_the_piece_in_the_door_and_the_stream(shape):
    """K15 (review F3, failure 1): a key cut 16 to 42 characters into its first body line, at the end of a text, as a
    diff, bat or one coloured line prints it, then the print's newline. The colour code after the piece stood between
    it and the end of the text; the strip pass reads codes that only spaces and codes follow to the end as gone, so
    the cut branch sees the end. A text that goes on shows the piece (the deferred K19 entry). Made-up key."""
    _, body = _made_key("pkcs8", seed=13)
    shapes = {"diff-colour": lambda h, p: "\x1b[32m+" + h + "\x1b[m\n\x1b[32m+" + p + "\x1b[m\n",
              "bat-gutter": lambda h, p: "".join("\x1b[38;5;246m%4d\x1b[0m \x1b[38;5;246m│\x1b[0m " % (i + 1) + x
                                                 + "\x1b[0m\n" for i, x in enumerate((h, p))),
              "one coloured line": lambda h, p: "\x1b[31m" + h + " " + p + "\x1b[0m\n"}
    for n in (16, 30, 42):
        piece = body[0][:n]
        for tail in ("", "\n", "\x1b[m\n", "  \n\n"):
            text = "log before\n" + shapes[shape](PK_HEAD, piece) + tail
            out = redact(text)
            assert piece[-12:] not in out and out.startswith("log before\n"), (n, repr(tail))
            for size in (1, 7, 4096):
                assert _streamed(text, size) == out, (n, repr(tail), size)


def test_the_streams_hold_reads_stripped_lines():
    """K15 (review F3, failure 2): a journal-prefixed key with grep highlighting a common letter: on the raw lines the
    hold released before the third rule's chain on the stripped text ended, and with `A` or `E` highlighted the head
    itself is split, so the hold never started. The hold now reads each line with its codes out too, gaps in stripped
    characters (made-up key)."""
    _, body = _made_key("pkcs8", seed=14)
    key = PK_HEAD + "\n" + "\n".join(body) + "\n"    # no END line: the chain runs to its reach
    for letters in ("qQ", "A", "E", "aA0"):
        def hl(x, letters=letters):
            return re.sub("[%s]" % letters, lambda m: "\x1b[01;31m\x1b[K" + m.group() + "\x1b[m\x1b[K", x)
        lines = key.split("\n")[:-1]
        text = "".join("2026-11-08T10:00:%02d+0000 host-01 app[1]: %s\n" % (i % 60, hl(x)) for i, x in enumerate(lines))
        filler = "".join("2026-11-08T10:01:%02d+0000 host-01 app[1]: request done in 12 ms, ok\n" % i for i in range(20))
        for after in ("done\n", filler):
            whole = "before\n" + text + after
            out = redact(whole)
            assert _shown(body[:-1], out) == [], letters
            for size in (1, 64, 4096):
                assert _streamed(whole, size) == out, (letters, size)


def test_the_stream_releases_a_hold_only_where_its_end_read_as_the_texts_end_also_reaches_no_further():
    """The strip pass reads a code that only spaces and codes follow to the end of the text as gone, and a held
    text goes out as the door's redaction of it alone, whose end is its own. So a hold that ends on a line whose only
    other character than a key body's is its closing code (`word ESC[m`) must count what the no-END rule takes when
    that code is gone: without it the stream hid the code and the newline, and the door kept them (made up)."""
    first = "Ab3dEf6Gh8Jk" * 4
    filler = "".join("words and more words here %d\n" % i for i in range(45))
    assert len(filler) > scrub.PEM_REACH
    text = "x\n" + PK_HEAD + "\n" + first + "\n" + filler + "word\x1b[m\n" + "x;y\n"
    out = redact(text)
    assert out.endswith("\x1b[m\nx;y\n")
    for size in (1, 7, 4096):
        assert _streamed(text, size) == out, size


# ---- K18 pinned (claude-scrub's S109): public-key blobs stay body runs ----
def test_a_key_cut_or_left_open_before_a_public_key_line_shows_nothing():
    """K17 left SSH public-key blobs out of the body runs, and K18 took that back: a key cut inside its first body
    line then a public-key line showed the piece, and a key with no END line then a public key and over 1 KB of log
    showed its short last line. Every public-key type: an exclusion of one type's blob start (ssh-rsa's alone, the
    commonest line of an authorized_keys) passed with an ed25519 line only (claude-scrub's S117). Each blob is its
    type's real fixed start (the length and name the wire format begins with) and made-up bytes, about a real key's
    length. Made-up key, three shapes, door and stream."""
    import base64
    import struct
    _, body = _made_key("pkcs8", seed=15)
    rng = _random.Random(15)
    pubs = {t: t + " " + base64.b64encode(struct.pack(">I", len(t)) + t.encode() + bytes(rng.randrange(256) for _ in range(n)))
            .decode() + " root@host" for t, n in (("ssh-ed25519", 36), ("ssh-rsa", 270), ("ecdsa-sha2-nistp256", 104),
                                                  ("sk-ssh-ed25519@openssh" ".com", 60))}
    shapes = {"journal": _per_line(lambda i: "2026-11-08T10:00:%02d+0000 host-01 app[7]: " % i),
              "quote": _per_line(lambda i: "> "),
              "bat": _per_line(lambda i: "\x1b[38;5;246m%4d\x1b[0m \x1b[38;5;246m│\x1b[0m " % (i + 1))}
    filler = "".join("line %d of ordinary log text, nothing in it\n" % i for i in range(30))
    assert len(filler) > scrub.PEM_REACH
    for kind, pub in pubs.items():
        for name, f in shapes.items():
            for k in range(16, 64, 5):    # cut inside the first body line, then a public-key line and more text
                text = "x\n" + f(PK_HEAD + "\n" + body[0][:k] + "\n") + f(pub + "\nafter the keys\n")
                out = redact(text)
                assert _shown([body[0][:k]], out) == [], (kind, name, k)
                assert _streamed(text, 7) == out, (kind, name, k)
            text = "x\n" + f(PK_HEAD + "\n" + "\n".join(body) + "\n") + f(pub + "\n") + f(filler)    # no END line
            out = redact(text)
            assert _shown(body, out, 8) == [], (kind, name)
            assert _streamed(text, 7) == out, (kind, name)


def test_redacting_many_distinct_texts_grows_no_cache_past_the_known_values():
    """A daemon redacts and reads secret files for months: a cache keyed by text runs grew without bound (N50,
    _pem_value's). After 3,000 distinct texts and secret files, every per-value cache holds the known values only."""
    import random
    import string
    from hkcore import secretfiles
    rng = random.Random(50)
    alnum = string.ascii_letters + string.digits

    def r(n):
        return "".join(rng.choice(alnum) for _ in range(n))
    known = tuple("Zq7" + r(30) for _ in range(5))
    scrub.public_len.cache_clear()
    scrub.public_tail.cache_clear()
    assert not hasattr(scrub._pem_value, "cache_info")
    for _ in range(3000):
        scrub.redact("run %s then %s... and %s" % (r(40), known[0][:20], r(64)), known)
        secretfiles.values_of("TOKEN=%s\nKEY=%s\n" % (r(40), r(64)))
    assert scrub.public_len.cache_info().currsize <= len(known)
    assert scrub.public_tail.cache_info().currsize <= len(known)


# ---- one private-key rule and its mirror (claude-scrub's P1, its design section 1); the colour window's guard ----
import functools as _functools    # noqa: E402
import shutil as _shutil    # noqa: E402
import tempfile as _tempfile    # noqa: E402

import hk_keygen    # noqa: E402

# The 23 key types claude-scrub's design measures (RSA-512 and RSA-768 are the public-material tests'); the DER types
# (no OpenSSH, PGP or DEK-encrypted key); the types with a DER or OpenSSH start (STRICT)
P1_TYPES = [t for t in hk_keygen.TYPES if t not in ("trad_rsa512", "trad_rsa768")]
DER_TYPES = [t for t in P1_TYPES if not t.startswith(("ssh_", "pgp")) and t != "trad_rsa2048_enc"]
STRICT_TYPES = [t for t in P1_TYPES if t not in ("pgp", "trad_rsa2048_enc")]
# How many characters of a type's first body line are public, the same in every key of the type (the prefix 95% of
# 200 keys share): EC and Ed keys' DER headers, an encrypted key's algorithm header; RSA's and OpenSSH's first lines
# are public whole (the modulus, the public key), so 70; the DEK-encrypted and PGP bodies are private from the start.
P1_PUB = {"p8_ec256": 48, "p8_ec384": 46, "p8_ed25519": 21, "p8_ed448": 21, "trad_ec256": 9, "trad_ec384": 10,
          "p8_enc_rsa2048": 48, "trad_rsa2048_enc": 0, "pgp": 0, "ssh_ed25519_enc": 62}
# The prefix of a one-line DER key that 95% of 200 keys of the type share: RSA's is short only because its length
# bytes vary, and its next 20 or so characters are DER header and the public modulus
DER_PREFIX = {"p8_ec256": 48, "p8_ec384": 46, "p8_ed25519": 21, "p8_ed448": 21, "p8_enc_rsa2048": 48, "p8_rsa2048": 5,
              "p8_rsa3072": 5, "p8_rsa4096": 4, "trad_ec256": 9, "trad_ec384": 10, "trad_rsa2048": 4, "trad_rsa3072": 4,
              "trad_rsa4096": 4}
_CODES = re.compile(r"(?:\x1b|\\+u001[bB])\[[0-?]*[ -/]*[@-~]")    # terminal codes, raw or JSON-escaped


def _ready():
    if not all([hk_keygen.have(t) for t in sorted(hk_keygen.TOOLS)]):
        pytest.skip("NOT CHECKED: no openssl or ssh-keygen on PATH")


@_functools.lru_cache(maxsize=None)
def _p1_keys(t):
    """3 throwaway keys of type t, made in a temp folder that goes at once: their texts."""
    d = _tempfile.mkdtemp(prefix="hk-p1-")
    try:
        return tuple(p.read_text() for p in hk_keygen.keys([t], 3, d)[t])
    finally:
        _shutil.rmtree(d, True)


def _failed(missed):
    """A failing fresh-key test's message: how many cases failed, the first five, and the first one's key in full. Each
    case ends with its key's text, a throwaway made for this run whose temp folder went at once, so the message is the
    only way to run the case again."""
    return "%d failed, the first %s\nthe first one's key, a throwaway made for this run:\n%s" % (
        len(missed), [m[:-1] for m in missed[:5]], missed[0][-1])


def _shown_lines(out, lines, w=12):
    """The lines of which some w-character window is in out, its terminal codes removed (the design's count)."""
    out = _CODES.sub("", out)
    return [x for x in lines if any(x[i:i + w] in out for i in range(len(x) - w + 1))]


def _shown_run(spans, a, b):
    """The longest run of [a, b) that no span covers: what shows of a piece there. Read from the spans, so a few
    characters of the piece found elsewhere in the text by chance (a journal entry's hex ids) don't count."""
    covered = [False] * (b - a)
    for x, y in spans:
        covered[max(x, a) - a:max(min(y, b) - a, 0)] = [True] * max(min(y, b) - max(x, a), 0)
    return max((len(r) for r in "".join("x" if c else "." for c in covered).split("x")), default=0)


def _shown_chars(out, secret, w=8):
    """How many characters of secret some w-character window of it in out covers."""
    cov = [False] * len(secret)
    for i in range(len(secret) - w + 1):
        if secret[i:i + w] in out:
            cov[i:i + w] = [True] * w
    return sum(cov)


def _body(pem):    # a PEM's body lines: neither armour nor blank nor a `Name: value` header
    return [x for x in hk_keygen.split_lines(pem) if x and not x.startswith("----") and not re.match(r"[A-Za-z0-9-]+:", x)]


@pytest.mark.parametrize("t", P1_TYPES)
def test_a_whole_key_is_hidden_in_every_shape(t):
    """3 keys of type t in the 17 shapes, each as is, with CRLF, and inside one and two JSON layers: no body line
    shows."""
    _ready()
    shapes, missed = hk_keygen.shapes(), []
    for i, key in enumerate(_p1_keys(t)):
        lines = hk_keygen.body_lines(key)
        for sn, sf in shapes.items():
            shaped = sf(key)
            missed += [(i, sn, vn, key) for vn, vf in hk_keygen.VARIANTS.items()
                       if _shown_lines(redact(vf(shaped)), lines)]
    assert not missed, _failed(missed)


@pytest.mark.parametrize("t", P1_TYPES)
def test_a_whole_key_streamed_a_line_at_a_time_is_the_stored_copy(t):
    """The live stream of a key with its BEGIN line, a line per call as the runner feeds it, is redact() of the whole
    text in every shape of hk_keygen.shapes() (journalctl's four forms at the sizes its draw gives) and in the four
    forms at their largest real entries (hk_keygen.LARGEST_JSON), as is and with CRLF: every shape at real entry sizes,
    nothing larger (the test below takes a key with a second gap). With the hold at PEM_REACH a key logged as
    `journalctl -o json` entries showed most of its body live (78 of 90 lines)."""
    _ready()
    shapes, missed = dict(hk_keygen.shapes(), **{n + " (largest)": f for n, f in hk_keygen.JOURNAL_LARGEST.items()}), []
    for i, key in enumerate(_p1_keys(t)[:2]):
        for sn, sf in shapes.items():
            for vn in ("as-is", "crlf"):
                text = "before line\n" + hk_keygen.VARIANTS[vn](sf(key)) + "after line\n"
                if _streamed_lines(text) != redact(text):
                    missed.append((i, sn, vn, key))
    assert not missed, _failed(missed)


def test_an_encrypted_traditional_key_in_large_journal_entries_is_hidden_in_the_stream():
    """A passphrase-encrypted traditional key (`Proc-Type`, `DEK-Info`) in journalctl's four forms, one entry per key
    line and every entry 4,500 characters as `-o json` (the largest real one is 1,606), a line per call: the stream is
    redact() of the whole text and shows no body line. The stored rule's start reads such a key's head to its DEK-Info
    header and the header to the ciphertext as two gaps, each up to JOURNAL_REACH, about two entries apiece; a hold
    that measured one span from the head to the ciphertext (about four entries) sent the key live from entries of
    about 3.5 KB. 4,500 is above that and below where each half passes the reach (about 6 KB), so the test fails
    without web._PEM_RUN's DEK-Info alternative and holds with it."""
    _ready()
    missed = []
    for i, key in enumerate(_p1_keys("trad_rsa2048_enc")):
        lines = hk_keygen.body_lines(key)
        for sn in hk_keygen.JOURNAL_LARGEST:
            text = "before line\n" + hk_keygen.SHAPES[sn](key, 4500) + "after line\n"
            out = _streamed_lines(text)
            if out != redact(text) or _shown_lines(out, lines):
                missed.append((i, sn, key))
    assert not missed, _failed(missed)


def _streamed_lines(text):
    from hkcore import web
    door, out = web._LineDoor(lambda: ()), []
    for line in text.splitlines(keepends=True):
        out += door.feed(line)
    return "".join(out + door.end())


@pytest.mark.parametrize("t", P1_TYPES)
def test_a_key_cut_or_without_its_end_line_shows_nothing_private(t):
    """No END line and 2 KB of text after it, in every shape (with CRLF and JSON layers for every other key); the first
    body line cut 8, 12, 15, 24, 40 and 56 characters in, then text, in every shape: at most 3 private characters (a cut
    of 4 shows up to 4, public header or ciphertext); every line cut narrower by another tool; `tail -n 10` and
    `tail -c 300`."""
    _ready()
    shapes, rnd, missed = hk_keygen.shapes(), _random.Random(P1_TYPES.index(t)), []
    for i, key in enumerate(_p1_keys(t)):
        lines, ne = hk_keygen.body_lines(key), hk_keygen.no_end(key)
        for sn, sf in shapes.items():
            for vn, vf in hk_keygen.VARIANTS.items():
                if vn != "as-is" and (sn.startswith("journal-") or i % 2):
                    continue
                if _shown_lines(redact(vf(sf(ne) + hk_keygen.journal_text(rnd, 2048))), lines):
                    missed.append(("no END, then 2 KB", i, sn, vn, key))
            for k in (8, 12, 15, 24, 40, 56):
                cut = hk_keygen.cuts(key, k)["first-line"]
                line, pub = hk_keygen.split_lines(cut)[-1], P1_PUB.get(t, 70)
                if k - pub >= 4:    # 4 or more private characters in the piece
                    text = sf(cut + "\n" + hk_keygen.journal_text(rnd, 300))
                    at = text.index(line)
                    most = _shown_run(scrub.hidden_spans(text), at + pub, at + k)
                    if most > 3:
                        missed.append(("cut %d, then text" % k, i, sn, most, key))
        for nn, nf in hk_keygen.NARROW.items():
            if _shown_lines(redact(nf(key)), lines):
                missed.append(("narrower", i, nn, key))
        kl = hk_keygen.split_lines(key, True)
        for what, text in (("tail -n 10", "".join(kl[-10:])), ("tail -c 300", key[-300:])):
            if _shown_lines(redact(text), lines):
                missed.append((what, i, key))
    assert not missed, _failed(missed)


def test_a_dek_info_keys_first_cut_is_found_past_a_line_prefix():
    """An encrypted traditional key's headers, then a cut of 8 characters of its first body line, then journal text:
    the start after DEK-Info took the first 8-character run after the header, which could be the next line's prefix
    (a journal-max host name, `NetworkManager[812]:`), and a single-case cut then showed (claude-scrub measured 35 of
    3,000 cuts in its journal-max shape, 300 of 600 behind `NetworkManager[812]:`). Random 8-character pieces stand in
    for keys: the cut keeps nothing else of the key."""
    _ready()
    kl = hk_keygen.split_lines(_p1_keys("trad_rsa2048_enc")[0], True)
    i = 0
    while kl[i].startswith("-----") or ":" in kl[i] or not kl[i].strip():
        i += 1
    head, dek = kl[:i], [j for j, x in enumerate(kl[:i]) if x.startswith("DEK-Info")][0]
    b64c = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    g, jr, missed = _random.Random(1), _random.Random(2), []
    shapes = dict(hk_keygen.shapes(), **{"NetworkManager prefix": hk_keygen.per_line(
        lambda j: "2026-11-08T10:00:%02d+0000 host-01 NetworkManager[812]: " % (j % 60))})
    for trial in range(300):
        piece = "".join(g.choice(b64c) for _ in range(8))
        h = list(head)
        h[dek] = h[dek].split(",")[0] + "," + "".join(g.choice("0123456789ABCDEF") for _ in range(32)) + "\n"
        for sn in ("journal-max", "NetworkManager prefix"):
            text = shapes[sn]("".join(h) + piece + "\n" + hk_keygen.journal_text(jr, 2048))
            at = text.index(piece)
            if _shown_run(scrub.hidden_spans(text), at, at + 8) > 3:
                missed.append((sn, trial))
    assert not missed, missed[:5]


def test_strict_alone_and_small_encrypted_keys_are_taken(tmp_path):
    """With no head, a DER or OpenSSH key's body lines (STRICT: its first line and one more), and a one-line DER or
    OpenSSH key alone (ALONE), each among text; and the small encrypted PKCS#8 keys (claude-scrub's R35) both ways:
    nothing shows."""
    _ready()
    small = hk_keygen.small_encrypted(tmp_path / "small")
    assert len(small) == 9, sorted(small)
    missed = []
    for t, key in [(t, k) for t in STRICT_TYPES for k in _p1_keys(t)] + list(small.items()):
        lines = hk_keygen.body_lines(key)
        for what, text in (("headless", "$ sed 1d key\n" + "\n".join(_body(key)) + "\n$ done\n"),
                           ("crlf", "$ sed 1d key\r\n" + "\r\n".join(_body(key)) + "\r\n$ done\r\n"),
                           ("json", json.dumps({"output": "\n".join(_body(key)) + "\n"}))):
            if _shown_lines(redact(text), lines):
                missed.append((what, t, key))
        one = hk_keygen.one_line(key)    # every type: the rule takes an OpenSSH body on one line too
        missed += [("one line alone", t, x[:2], key) for x in ("KEY=" + one + "\n", "x " + one + " y", one)
                   if _shown_lines(redact(x), [one])]
    assert not missed, _failed(missed)


def _private_key_hits(text):    # the private-key rule's spans and its mirror's in text
    spans = [m.span() for m in re.finditer(scrub.PRIVATE_KEY, text)]
    n = len(text)
    return spans + [(n - m.end(), n - m.start()) for m in scrub.MIRROR_RX.finditer(text[::-1])]


def test_public_material_is_never_hidden(tmp_path):
    """Public material (SPKI of RSA, EC, Ed25519, Ed448, X25519, X448; a PKCS#1 public key; certificates, a CSR, CRLs,
    PKCS#7; an ssh public line and its RFC 4716 form) as a first line with no head, as one line and alone, and as it is:
    no private-key hit, and the door hides nothing. 20,000 random 80-character base64 runs alone: none taken."""
    _ready()
    hit = []
    for name, text in hk_keygen.public_material(tmp_path / "public").items():
        lines = [text.split()[1]] if name == "ssh-public" else _body(text)
        one = "".join(lines)
        for what, x in (("as is", text), ("first line", "x\n" + "\n".join(lines) + "\ny\n"), ("one line", "x " + one + " y"),
                        ("alone", one)):
            if _private_key_hits(x) or scrub.hidden_spans(x):
                hit.append((name, what))
    g = _random.Random(34)
    runs = ["".join(g.choice(_string.ascii_letters + _string.digits + "+/") for _ in range(80)) for _ in range(20_000)]
    assert not hit and not [x for x in runs if _private_key_hits(x)], hit


@pytest.mark.parametrize("t", DER_TYPES)
def test_a_headless_glued_cut_shows_no_private_character(t):
    """Nothing stored, a one-line DER key cut from its type's public prefix + 8 to 77 characters, between a command and
    the next output: no private character shows, but for RSA, whose 95%-shared prefix is short only because its length
    bytes vary (13 characters at most: DER header and the public modulus)."""
    _ready()
    missed = []
    for key in _p1_keys(t):
        src = hk_keygen.one_line(key)
        most = 0
        for n in range(DER_PREFIX[t] + 8, 78):
            for after in ("\n---", "---\nok\n"):
                out = redact("$ cmd\n" + hk_keygen.cuts(key, n)["headless"] + after)
                most = max(most, _shown_chars(out, src[DER_PREFIX[t]:n]))
        if most > (13 if "rsa" in t and "enc" not in t else 0):
            missed.append((most, key))
    assert not missed, _failed(missed)


def _guard_texts(key, rnd, code=True):
    """claude-scrub's R99 case (Haiku's tail-c300), and its one-line form: a key's tail (its last body lines, the first
    cut 50 characters from its end, so the mirror's run reaches it) after a cut line of journal text, with a colour code
    in a later line, or on the key's own line in the one-line form (none with code=False). [(text, where the key starts,
    where its END line ends)]."""
    lines = hk_keygen.split_lines(key, True)
    k = max([i for i, x in enumerate(lines) if x.strip() and not x.startswith("-----")][1], len(lines) - 5)
    tail = lines[k][-51:] + "".join(lines[k + 1:])    # 50 characters of a body line and its newline, then the rest
    end = tail.index("-----END") + len(hk_keygen.split_lines(tail)[-1])
    before = hk_keygen.journal_text(rnd, 6000)
    before = before[:before.rindex(" ", 0, len(before) - 20) + 1]    # cut inside its last line, after a space
    after = hk_keygen.journal_text(rnd, 9000)
    lead = "\x1b[1mlog\x1b[m " if code else "log "
    if code:
        after = after.replace(" done ", " \x1b[33mdone\x1b[m ", 1)
    one = json.dumps(tail)[1:-1]
    at = len(before) + len(lead)
    return [(before + tail + after, len(before), len(before) + end),
            (before + lead + one + "\n" + after, at, at + one.index("-----END") + len(hk_keygen.split_lines(tail)[-1]))]


def test_the_window_guard_reads_no_window_start_as_the_text_start():
    """R99: the windows the door rescans (the lines that hold a colour code; the lines around each hit) had the armour
    pair after them but not before, and the mirror read a window's start as the text's (a first line cut by
    `tail -c`): a key's tail after a cut line of journal text, on a line with a colour code, was hidden from that
    line's start. Now from the key's first byte, as with no colour code."""
    _ready()
    for t in ("p8_rsa2048", "ssh_ed25519", "trad_ec256"):
        for code in (True, False):
            for text, a, b in _guard_texts(_p1_keys(t)[0], _random.Random(99), code):
                spans = [(x, y) for x, y in scrub.hidden_spans(text) if y > a - 200 and x < b + 200]
                assert spans == [(a, b)], _failed([(t, code, spans, (a, b), _p1_keys(t)[0])])


# ---- the private-key rule's revision 7 (claude-scrub's R252): the shapes its B1 reviews found, closed ----
SSH_TYPES = [t for t in P1_TYPES if t.startswith("ssh_")]
_PER_LINE = ("journal", "quote", "kubectl", "cat-A")    # shapes with something on every line, cut by `tail -c`
# The shapes whose `tail -n 10` is read per line: every shape but the lists and journalctl's four forms
_LISTS_AND_FORMS = ("repr-list", "json-list", "json-list-pretty", "journal-json", "journal-json-pretty",
                    "journal-verbose", "journal-export")


def _shown_piece(text, piece, spans=None):
    """The longest run of piece's characters that no span covers where piece stands in text; where it stands more than
    once, the place with the least showing counts. By position: a chance match elsewhere is no leak."""
    spans = scrub.hidden_spans(text) if spans is None else spans
    best, at = None, text.find(piece)
    while at >= 0:
        most = _shown_run(spans, at, at + len(piece))
        best = most if best is None else min(best, most)
        at = text.find(piece, at + 1)
    return len(piece) if best is None else best


def _shown_whole(text, lines, spans=None):
    """The lines of which a 12-character window shows where the line stands in text (the design's count, by
    position)."""
    spans = scrub.hidden_spans(text) if spans is None else spans
    return [x for x in lines if _shown_piece(text, x, spans) >= 12]


def _kept(text, part):
    """Whether part (ordinary text) is left whole where it first stands in text."""
    at = text.index(part)
    return not any(x < at + len(part) and y > at for x, y in scrub.hidden_spans(text))


def _is_b64(s):
    return bool(s) and all(c in _string.ascii_letters + _string.digits + "+/=" for c in s)


def _tail_cut(text, n, lines):
    """`tail -c n` of text: the cut, the piece of a body line its top line holds (or None), and the body lines in it
    whole."""
    cut = text[-n:]
    top, _, rest = cut.partition("\n")
    piece = top if _is_b64(top) and any(x.endswith(top) and x != top for x in lines) else None
    return cut, piece, [x for x in lines if x in rest.split("\n")]


def _short_key(i):
    """A made-up key of a short format (the review's example): a head, 32 random bytes as one 44-character line, the END
    line. The label is made up: no real format's banner was checked."""
    label = "NEBULA X25519 " "PRIVATE KEY"
    line = _base64.b64encode(_random.Random(300 + i).randbytes(32)).decode()
    return "-----BEGIN " + label + "-----\n" + line + "\n-----END " + label + "-----\n"


def test_a_short_closed_block_is_hidden():
    """A head, one 44-character line and its END line (the rule's CLOSED start), in every shape and variant, alone and
    with text before and after it: the line shows in none. Stored on one line it is a key with its armour (_pem_value),
    so its armour is no piece. A head and an END line named in one sentence stay, and so do a head line, a note line
    and an END line (a head and a piece that starts like no first line: test_a_window_that_ends_before_the_text_is_not_
    its_end)."""
    _ready()
    shapes, rnd, missed = hk_keygen.shapes(), _random.Random(3), []
    for i in range(3):
        key = _short_key(i)
        lines = hk_keygen.body_lines(key)
        for sn, sf in shapes.items():
            shaped = sf(key)
            for vn, vf in hk_keygen.VARIANTS.items():
                around = hk_keygen.journal_text(rnd, 600) + shaped + hk_keygen.journal_text(rnd, 600)
                missed += [(i, sn, vn, what, key) for what, text in (("alone", vf(shaped)),
                                                                     ("with text around", vf(around)))
                           if _shown_lines(redact(text), lines)]
        missed += [("not a PEM value", i, one) for one in (key.replace("\n", ""), key.replace("\n", " ").strip(),
                                                           key.replace("\n", "\\n")) if not scrub._pem_value(one)]
    assert not missed, _failed(missed)
    for text, part in (("A key file starts with " + PK_HEAD + " and ends with " + PK_TAIL + ".\n", " and ends with "),
                       (PK_HEAD + "\n(the key body goes here: base64, 64 columns)\n" + PK_TAIL + "\n",
                        "(the key body goes here: base64, 64 columns)")):
        assert _kept(text, part), part


@pytest.mark.parametrize("t", SSH_TYPES)
def test_an_openssh_body_on_one_line_is_hidden(t):
    """An OpenSSH key's body joined on one line with no BEGIN or END line (`sed '1d;$d' key | tr -d '\\n'`; ALONE takes
    OpenSSH's magic in a run of 71 or more), whole and cut to 71, 100, 131, 140 and 200; alone, after a command line,
    with 2 KB after it and in one JSON layer: nothing past its public start shows. A wrapped key's first line alone (70
    characters, public) stays; with its second line it is hidden."""
    _ready()
    rnd, missed = _random.Random(71), []
    for key in _p1_keys(t):
        one = hk_keygen.one_line(key)
        for k in (71, 100, 131, 140, 200, len(one)):
            cut = one[:k]
            for what, text in (("alone", cut + "\n"),
                               ("after a command line", "$ sed '1d;$d' key | tr -d '\\n'\n" + cut + "\n---\n"),
                               ("then 2 KB", "$ x\n" + cut + "\n" + hk_keygen.journal_text(rnd, 2048)),
                               ("one JSON layer", json.dumps({"output": cut + "\n"}))):
                most = _shown_piece(text, cut[P1_PUB.get(t, 70):])
                if most > 3:
                    missed.append((k, what, most, key))
        if not _kept("$ sed -n 2p key\n" + one[:70] + "\nnext line\n", one[:70]):
            missed.append(("a first line alone is hidden", key))
        if _shown_piece("$ x\n" + one[:70] + "\n" + one[70:140] + "\nnext line\n", one[70:140]) > 3:
            missed.append(("a first and a second line show", key))
    assert not missed, _failed(missed)


@pytest.mark.parametrize("t", P1_TYPES)
def test_a_tail_c_cut_after_other_text_shows_no_private_line(t):
    """`tail -c N` of a key (the mirror's cut top line, TOP_R, is the line directly above its top run), N from 150 to
    600 and one per key, after nothing, `---`, a command line or 2 KB of log lines; after a command line with CRLF and
    in one and two JSON layers; in a repr; and of the journal, quote, kubectl and cat -A shapes: no whole line shows,
    and the cut top line at most 3 characters. `tail -c` of 60, 80, 100 and 130 after a command line: a cut line, the
    short last line, the END line."""
    _ready()
    rnd, missed = _random.Random(1), []
    for i, key in enumerate(_p1_keys(t)):
        lines = hk_keygen.body_lines(key)
        cases = []
        for c in (150, 220, 300, 430, 600, 100 + (i * 37 + len(key)) % 500):
            cut, piece, whole = _tail_cut(key, c, lines)
            if piece is not None:
                cmd = "$ tail -c %d key\n" % c
                cases += [(c, what, text, piece, whole) for what, text in (
                    ("alone", cut), ("after ---", "---\n" + cut), ("after a command line", cmd + cut),
                    ("after 2 KB of log lines", hk_keygen.journal_text(rnd, 2048) + cut),
                    ("CRLF", hk_keygen.VARIANTS["crlf"](cmd + cut)),
                    ("one JSON layer", hk_keygen.VARIANTS["json"](cmd + cut)),
                    ("two JSON layers", hk_keygen.VARIANTS["json2"](cmd + cut)), ("repr", repr("$ x\n" + cut)))]
            for sn in _PER_LINE:
                cut = hk_keygen.SHAPES[sn](key)[-(c + 300):]
                top, _, rest = cut.partition("\n")
                top = top[:-1] if sn == "cat-A" else top
                if _is_b64(top) and any(x.endswith(top) and x != top for x in lines):
                    cases.append((c, sn, "$ cmd\n" + cut, top, [x for x in lines if x in rest]))
        last = [x for x in hk_keygen.split_lines(key) if x and not x.startswith("-----")][-1]
        for c in (60, 80, 100, 130):
            cut, piece, whole = _tail_cut(key, c, lines)
            piece = piece or (last if len(last) >= 4 and last in hk_keygen.split_lines(cut) else None)
            cases.append((c, "a short tail", "$ tail -c %d key\n" % c + cut, piece, whole))
        for c, what, text, piece, whole in cases:
            spans = scrub.hidden_spans(text)
            most = _shown_piece(text, piece, spans) if piece else 0
            if most > 3 or _shown_whole(text, whole, spans):
                missed.append((c, what, most, key))
    assert not missed, _failed(missed)


@pytest.mark.parametrize("t", P1_TYPES)
def test_the_tail_of_a_key_wrapped_at_40_or_56_columns_and_its_last_lines_are_hidden(t):
    """`tail -n 10` of a key wrapped again at 40 and 56 columns (the mirror reads plain lines backwards, PLAIN_R),
    alone, after a command line or 2 KB of log lines, as is, CRLF and in one and two JSON layers: no line shows (an
    OpenPGP block's tail holds its checksum line above the END line). And `tail -n 2` and `tail -n 3` (the short last
    line, LAST_R) alone, after a command line and in one JSON layer."""
    _ready()
    rnd, missed = _random.Random(6), []
    for key in _p1_keys(t):
        for w in (40, 56):
            folded = hk_keygen.split_lines(hk_keygen.NARROW["plain-fold%d" % w](key), True)
            if len(folded) < 12:
                continue
            tl = "".join(folded[-10:])
            lines = [x for x in hk_keygen.split_lines(tl) if not x.startswith("-----") and len(x) > 12]
            for what, front in (("alone", ""), ("after a command line", "$ fold -w %d key | tail\n" % w),
                                ("after 2 KB of log lines", hk_keygen.journal_text(rnd, 2048))):
                missed += [(w, what, vn, key) for vn, vf in hk_keygen.VARIANTS.items()
                           if _shown_whole(vf(front + tl), lines)]
        kl = hk_keygen.split_lines(key, True)
        for k in (2, 3):
            tl = "".join(kl[-k:])
            lines = [x for x in hk_keygen.split_lines(tl) if not x.startswith("-----") and ":" not in x and len(x) > 12]
            for what, text in (("alone", tl), ("after a command line", "$ tail -n %d key\n" % k + tl),
                               ("one JSON layer", json.dumps({"output": "$ tail -n %d key\n" % k + tl}))):
                if lines and _shown_whole(text, lines):
                    missed.append(("tail -n %d" % k, what, key))
    assert not missed, _failed(missed)


@pytest.mark.parametrize("t", P1_TYPES)
def test_the_mirror_leaves_the_text_before_a_tail_and_reads_every_shape(t):
    """Before a key with no BEGIN line, a prose line, 970 characters of log lines and a 64-digit hash on the line above
    stay. An END line ends a key whatever follows it on its line: blanks, a tag or a prompt glued to it, a blank and a
    word, a tab and text (`paste`), `diff -y`'s columns. `tail -n 10` in every per-line shape and variant, and in
    journalctl's four forms with entries as large as the largest real one, as is and in two JSON layers: no line
    shows."""
    _ready()
    import subprocess
    shapes, rnd, missed = hk_keygen.shapes(), _random.Random(5), []
    for i, key in enumerate(_p1_keys(t)):
        kl = hk_keygen.split_lines(key, True)
        if len(kl) < 12:
            continue
        tail = "".join(kl[-10:])
        lines = [x for x in hk_keygen.body_lines(key) if x in hk_keygen.split_lines(tail)]
        hexline = "".join(rnd.choice("0123456789abcdef") for _ in range(64))
        log = hk_keygen.journal_text(rnd, 970)
        for front, part in (("Here are the last lines of the file:\n", "Here are the last lines of the file:"),
                            (log, log[:-1]), ("$ sha256sum key; tail key\n" + hexline + "\n", hexline)):
            if not _kept(front + tail, part):
                missed.append(("hidden before a tail", part[:24], key))
        ended = tail.rstrip("\r\n")
        for what, text in (("blanks", ended + "   \n"), ("a tag glued to it", ended + "</pre>\n"),
                           ("a prompt glued to it", ended + "root@host:~# "), ("a blank and a word", ended + " done\n"),
                           ("a tab and text", ended + "\tnotes for the next step\n")):
            if _shown_whole("$ cmd\n" + text, lines):
                missed.append(("the END line, then " + what, key))
        diff = hk_keygen.split_lines(subprocess.run(["diff", "-y", "-", "/dev/null"], input=key, capture_output=True,
                                                    text=True).stdout, True)
        text = "$ diff -y key /dev/null | tail\n" + "".join(diff[-10:])
        if _shown_lines(redact(text), [x for x in hk_keygen.body_lines(key) if _shown_lines(text, [x])]):
            missed.append(("diff -y, the key on the left", key))
        for sn, sf in shapes.items():
            if sn in _LISTS_AND_FORMS or (sn in hk_keygen.SHAPE_TOOLS and i):    # the tools' shapes on one key
                continue
            tl = "".join(hk_keygen.split_lines(sf(key), True)[-10:])
            shown = [x for x in hk_keygen.body_lines(key) if _shown_lines(tl, [x])]
            missed += [("tail -n 10", sn, vn, key) for vn, vf in hk_keygen.VARIANTS.items()
                       if _shown_lines(redact(vf("$ cmd | tail\n" + tl)), shown)]
        last = hk_keygen.split_lines(key)[-10:]
        for sn in _LISTS_AND_FORMS[:3]:
            tl = repr(last) if sn == "repr-list" else json.dumps(last, indent=2 if sn.endswith("pretty") else None)
            if _shown_lines(redact(tl), [x for x in lines if x in last]):
                missed.append(("tail -n 10", sn, key))
        if i == 0:    # journalctl's forms on one key: each text is 16 to 60 KB
            missed += [("tail -n 10", sn, vn, key) for sn, sf in hk_keygen.JOURNAL_LARGEST.items()
                       for vn in ("as-is", "json2") if _shown_lines(redact(hk_keygen.VARIANTS[vn](sf(tail))), lines)]
    assert not missed, _failed(missed)


@pytest.mark.parametrize("t", P1_TYPES)
def test_a_head_c_cut_inside_a_later_line_shows_no_piece(t):
    """`head -c N` of a key cut 4, 8, 20, 40 or 47 characters into a body line after the first (its second, its middle
    and its last but one; the rule's NEXT end), then `---` or ` ok` glued on or a line break, then 1.5 KB of output,
    plain and in one JSON layer: the piece shows at most 3 characters. After a key with no END line the next line keeps
    all but its first word, and a 64-digit hash on that line stays."""
    _ready()
    rnd, missed = _random.Random(2), []
    for key in _p1_keys(t):
        kl = hk_keygen.split_lines(key, True)
        at = [j for j, x in enumerate(kl) if x.strip() and not x.startswith("-----") and ":" not in x]
        for j in sorted({at[1], at[len(at) // 2], at[-2]}) if len(at) >= 3 else ():
            for k in (4, 8, 20, 40, 47):
                if len(kl[j].rstrip("\r\n")) <= k:
                    continue
                piece = kl[j][:k]
                head = "".join(kl[:j]) + piece
                more = hk_keygen.journal_text(rnd, 1500)
                for what, text in (("`---`", head + "---\n" + more), ("` ok`", head + " ok\n" + more),
                                   ("a line break", head + "\n" + more),
                                   ("`---`, one JSON layer", json.dumps({"output": head + "---\n" + more}))):
                    most = _shown_piece(text, piece)
                    if most > 3:
                        missed.append((j, k, what, most, key))
        ne, more = hk_keygen.no_end(key), hk_keygen.journal_text(rnd, 1500)
        hexline = "".join(rnd.choice("0123456789abcdef") for _ in range(64))
        if not _kept(ne + "total 24 files\n" + more, " 24 files\n" + more[:40]):
            missed.append(("the line after a key with no END line", key))
        if not _kept(ne + hexline + "  key.pem\n" + more, hexline):
            missed.append(("a hash on the line after a key with no END line", key))
    assert not missed, _failed(missed)


def _entry(message, pad):
    """One journal entry as `journalctl -o json` prints it, `pad` characters longer than its message: made-up fields,
    one sized to fill."""
    base = json.dumps({"__CURSOR": "s=0", "MESSAGE": message, "_COMM": ""}, separators=(",", ":")) + "\n"
    fill = pad - (len(base) - len(message))
    return json.dumps({"__CURSOR": "s=0", "MESSAGE": message, "_COMM": "x" * fill}, separators=(",", ":")) + "\n"


@pytest.mark.parametrize("t", P1_TYPES)
def test_a_key_in_journal_entries_is_hidden_within_the_journal_reach(t):
    """A key in journalctl's four forms with every entry as large as the largest real one, as is, with CRLF and in one
    and two JSON layers: no body line shows (JOURNAL_REACH, 12,288; at 4,096 DEK-encrypted keys showed in two layers).
    For a DEK-encrypted key the number is pinned, with entries `pad` characters longer than their message: with no END
    line, its head two entries from its first body line, it is hidden in entries of 4,800 and 6,000 characters and
    shows in entries of 6,200 (gaps of about 9,600, 12,000 and 12,400); its body lines and END line with no head, one
    entry between two lines (the mirror's journal step), are hidden in entries of 12,000 and show in entries of
    12,400."""
    _ready()
    keys, missed = _p1_keys(t), []
    lines = hk_keygen.body_lines(keys[0])
    missed += [(sn, vn, keys[0]) for sn, sf in hk_keygen.JOURNAL_LARGEST.items()
               for vn, vf in hk_keygen.VARIANTS.items() if _shown_lines(redact(vf(sf(keys[0]))), lines)]
    for key in keys if t == "trad_rsa2048_enc" else ():
        lines = hk_keygen.body_lines(key)
        head = hk_keygen.split_lines(hk_keygen.no_end(key))
        tail = [x for x in lines if len(x) >= 48] + [hk_keygen.split_lines(key)[-1]]
        for pad, parts, want in ((4800, head, True), (6000, head, True), (6200, head, False), (12000, tail, True),
                                 (12400, tail, False)):
            if (not _shown_whole("".join(_entry(x, pad) for x in parts), lines)) != want:
                missed.append(("entries of %d characters" % pad, "hidden" if want else "out of reach", key))
    assert not missed, _failed(missed)

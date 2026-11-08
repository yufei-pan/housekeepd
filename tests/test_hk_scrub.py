"""hkcore.scrub: claude-scrub's patterns, copied; push text redacted and cut."""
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
PEM_BODY = ["MIIBVAIBADANBgkqhkiG9w0BAQEFAASCAT4wggE6AgEAAkEA" + str(i) * 8 for i in range(4)]
PEM = "-----BEGIN PRIVATE KEY-----\n" + "\n".join(PEM_BODY) + "\n-----END PRIVATE KEY-----"
TOK = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


def test_restore_puts_each_value_back_by_line():
    stored = "first %s\nsecond %s\nthird line" % (KEY, OTHER)
    shown = redact(stored, (KEY, OTHER))
    assert shown == "first [redacted]\nsecond [redacted]\nthird line"
    assert scrub.restore(shown, stored, (KEY, OTHER)) == stored    # unchanged
    edited = shown.replace("third line", "third line, edited") + "\nnew"
    assert scrub.restore(edited, stored, (KEY, OTHER)) == stored.replace("third line", "third line, edited") + "\nnew"
    assert scrub.restore("[redacted][redacted]", KEY + OTHER, (KEY, OTHER)) == KEY + OTHER    # side by side, one line


def test_restore_follows_a_line_that_moves_and_never_swaps_values():
    stored = "db pass %s\napi token %s\nend" % (KEY, OTHER)
    moved = "api token [redacted]\ndb pass [redacted]\nend"    # the reviewer's swap: positions would exchange the values
    assert scrub.restore(moved, stored, (KEY, OTHER)) == "api token %s\ndb pass %s\nend" % (OTHER, KEY)
    assert scrub.restore("end\ndb pass [redacted]\napi token [redacted]", stored, (KEY, OTHER)) == \
        "end\ndb pass %s\napi token %s" % (KEY, OTHER)


def test_restore_lines_that_read_alike_map_in_order():
    stored = "token: %s\ntoken: %s" % (KEY, OTHER)
    assert scrub.restore("token: [redacted]\nmiddle\ntoken: [redacted]", stored, (KEY, OTHER)) == \
        "token: %s\nmiddle\ntoken: %s" % (KEY, OTHER)
    assert scrub.restore("token: [redacted]\ntoken: [redacted]\ntoken: [redacted]", stored, (KEY, OTHER)) is None    # one too many


def test_restore_a_line_deleted_whole_is_gone_and_the_rest_stays():
    stored = "db pass %s\napi token %s\nend" % (KEY, OTHER)
    assert scrub.restore("api token [redacted]\nend", stored, (KEY, OTHER)) == "api token %s\nend" % OTHER
    assert scrub.restore("end", stored, (KEY, OTHER)) == "end"    # no marker at all: as typed
    assert scrub.restore("", stored, (KEY, OTHER)) == ""


def test_restore_takes_lines_without_a_marker_as_typed():
    stored = "db pass %s\nend" % KEY
    typed = "db pass [redacted]\nnew line\nrotated: %s" % OTHER    # a new line, and a secret typed in
    assert scrub.restore(typed, stored, (KEY,)) == "db pass %s\nnew line\nrotated: %s" % (KEY, OTHER)
    assert scrub.restore("all typed again " + KEY, stored, (KEY,)) == "all typed again " + KEY
    assert scrub.restore("nothing secret", "", (KEY,)) == "nothing secret"


def test_restore_refuses_a_marker_line_that_was_changed():
    stored = "db pass %s\nend" % KEY
    for edit in ("db pass [redacted] extra", "db: [redacted]", "[redacted]", "db [redacted] pass", "db pass [redacted]\n[redacted]"):
        assert scrub.restore(edit + "\nend", stored, (KEY,)) is None, edit
    stored = "keys " + KEY + OTHER + " end"    # adjacent values: text between them is an edit of the line
    assert scrub.restore("keys [redacted] and [redacted] end", stored, (KEY, OTHER)) is None
    assert scrub.restore("a [redacted] b", "a %s b %s" % (KEY, KEY), (KEY,)) is None    # one of a line's two values dropped


def test_restore_a_value_moved_out_of_its_keyword_is_refused():
    stored = "db password: Hunter2pass9\nother line"    # a pattern-only secret: the door hides it by its keyword
    shown = redact(stored)
    assert shown == "db password: [redacted]\nother line"
    assert scrub.restore(shown.replace("db password: ", "db: "), stored) is None
    assert scrub.restore(shown, stored) == stored


def test_restore_under_another_secret_set_is_refused_so_no_value_is_lost():
    stored = "a %s b %s" % (KEY, OTHER)
    page_read = redact(stored, (KEY, OTHER))    # the page read the notes while both were known
    assert page_read == "a [redacted] b [redacted]"
    assert scrub.restore(page_read, stored, (OTHER, "Mn7bVc6XzAs5DfGh")) is None    # KEY left the set: that line reads as typed
    assert scrub.restore(page_read, stored, (KEY, OTHER)) == stored


def test_restore_a_private_key_block_a_pattern_finds_is_one_line_unit():
    stored = "x\n" + PEM + "\n" + TOK + "\ny"
    shown = redact(stored)
    assert shown == "x\n[redacted]\n[redacted]\ny"
    assert scrub.restore(shown, stored) == stored
    assert scrub.restore(shown.replace(M + "\n" + M, M + "\nrotate this! (2026)\n" + M), stored) == \
        "x\n" + PEM + "\nrotate this! (2026)\n" + TOK + "\ny"    # the reviewer's split: both values intact, the line between
    assert scrub.restore("x\n[redacted] and more\n[redacted]\ny", stored) is None


def test_restore_a_key_file_block_is_a_redacted_line_for_each_body_line():
    known = tuple(PEM_BODY)    # the user's own key: every body line is a known value, the armour lines are not
    stored = "key:\n" + PEM + "\nend"
    shown = redact(stored, known)
    assert shown == "key:\n-----BEGIN PRIVATE KEY-----\n" + "\n".join([M] * 4) + "\n-----END PRIVATE KEY-----\nend"
    assert scrub.restore(shown, stored, known) == stored
    assert scrub.restore(shown + "\nmore", stored, known) == stored + "\nmore"
    assert scrub.restore(shown.replace(M + "\n" + M, M + "\nrotate this! (2026)\n" + M, 1), stored, known) == \
        stored.replace(PEM_BODY[0] + "\n" + PEM_BODY[1], PEM_BODY[0] + "\nrotate this! (2026)\n" + PEM_BODY[1])
    assert scrub.restore(shown.replace(M, M + "\n" + M, 1), stored, known) is None    # a body line split in two
    with pytest.raises(scrub.Ambiguous):    # one body line removed: four bare markers, which was it? never guessed
        scrub.restore(shown.replace(M + "\n", "", 1), stored, known)
    with pytest.raises(scrub.Ambiguous):
        scrub.restore(shown.replace("\n" + M + "\n-----END", "\n-----END"), stored, known)    # the last one, too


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


def test_restore_refuses_to_guess_among_lines_that_read_alike_but_hold_different_values():
    stored = "\n".join(["key:"] + ["data %s" % v for v in (KEY, OTHER, "Mn7bVc6XzAs5DfGh", "Hj2kLq9WeRt4YuIo")] + ["end"])
    values = (KEY, OTHER, "Mn7bVc6XzAs5DfGh", "Hj2kLq9WeRt4YuIo")
    shown = redact(stored, values)
    assert shown.count("data [redacted]") == 4
    assert scrub.restore(shown, stored, values) == stored    # unchanged
    assert scrub.restore(shown.replace("end", "edited end"), stored, values) == stored.replace("end", "edited end")
    assert scrub.restore(shown.replace("key:", "key:\nnew line"), stored, values) == stored.replace("key:", "key:\nnew line")
    for edit in (shown.replace("data [redacted]\n", "", 1), shown.replace("\ndata [redacted]\nend", "\nend")):
        with pytest.raises(scrub.Ambiguous):    # one of four deleted: which?
            scrub.restore(edit, stored, values)
    assert scrub.restore(shown + "\ndata [redacted]", stored, values) is None    # one more than stored: no line left for it
    # two groups that read alike inside, interleaved: their order against each other must stay
    two = "a %s\nb %s\na %s\nb %s" % (KEY, OTHER, "Mn7bVc6XzAs5DfGh", "Hj2kLq9WeRt4YuIo")
    shown2 = redact(two, values)
    assert scrub.restore(shown2, two, values) == two
    with pytest.raises(scrub.Ambiguous):
        scrub.restore("b [redacted]\na [redacted]\na [redacted]\nb [redacted]", two, values)


def test_restore_lets_a_unique_marker_line_go_or_move_and_lines_holding_one_value_be_deleted():
    stored = "uniq %s\ntoken %s\ntoken %s\nend" % (KEY, OTHER, "Mn7bVc6XzAs5DfGh")    # one unique, two that read alike
    values = (KEY, OTHER, "Mn7bVc6XzAs5DfGh")
    shown = redact(stored, values)
    assert scrub.restore(shown.replace("uniq [redacted]\n", ""), stored, values) == stored.replace("uniq %s\n" % KEY, "")
    moved = "end\n" + shown.replace("\nend", "")    # "uniq" moved down with the pair: the pair keeps its order
    assert scrub.restore(moved, stored, values) == "end\n" + stored.replace("\nend", "")
    up = "token [redacted]\ntoken [redacted]\nuniq [redacted]\nend"    # a unique line moved past the pair
    assert scrub.restore(up, stored, values) == "token %s\ntoken %s\nuniq %s\nend" % (OTHER, "Mn7bVc6XzAs5DfGh", KEY)
    same = "token %s\nx\ntoken %s" % (KEY, KEY)    # two lines that read alike and hold the same value: nothing to guess
    assert scrub.restore("token [redacted]\nx", same, (KEY,)) == "token %s\nx" % KEY

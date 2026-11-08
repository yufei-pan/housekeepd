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


def save(stored, edit, known=(), known_now=None):
    """A whole save as the page makes one: it reads the notes through the door, the user edits that text, and the save
    carries both; `known_now` is the secret set at the save (another than at the read: a key file changed between)."""
    read = redact(stored, known)
    return scrub.restore(edit(read), read, stored, known if known_now is None else known_now)


def test_restore_puts_each_value_back_by_line():
    stored = "first %s\nsecond %s\nthird line" % (KEY, OTHER)
    shown = redact(stored, (KEY, OTHER))
    assert shown == "first [redacted]\nsecond [redacted]\nthird line"
    assert scrub.restore(shown, shown, stored, (KEY, OTHER)) == stored    # unchanged
    edited = shown.replace("third line", "third line, edited") + "\nnew"
    assert scrub.restore(edited, shown, stored, (KEY, OTHER)) == stored.replace("third line", "third line, edited") + "\nnew"
    assert save(KEY + OTHER, lambda s: s, (KEY, OTHER)) == KEY + OTHER    # side by side, one line


def test_restore_follows_a_line_that_moves_and_never_swaps_values():
    stored = "db pass %s\napi token %s\nend" % (KEY, OTHER)
    moved = lambda s: "api token [redacted]\ndb pass [redacted]\nend"    # a swap: positions would exchange the values
    assert save(stored, moved, (KEY, OTHER)) == "api token %s\ndb pass %s\nend" % (OTHER, KEY)
    assert save(stored, lambda s: "end\ndb pass [redacted]\napi token [redacted]", (KEY, OTHER)) == \
        "end\ndb pass %s\napi token %s" % (KEY, OTHER)


def test_restore_lines_that_read_alike_stay_where_the_diff_keeps_them():
    stored = "token: %s\ntoken: %s" % (KEY, OTHER)
    assert save(stored, lambda s: s.replace("\n", "\nmiddle\n"), (KEY, OTHER)) == "token: %s\nmiddle\ntoken: %s" % (KEY, OTHER)
    assert save(stored, lambda s: s + "\ntoken: [redacted]", (KEY, OTHER)) is None    # a copy: no line was deleted for it


def test_restore_a_line_deleted_whole_is_gone_and_the_rest_stays():
    stored = "db pass %s\napi token %s\nend" % (KEY, OTHER)
    assert save(stored, lambda s: "api token [redacted]\nend", (KEY, OTHER)) == "api token %s\nend" % OTHER
    assert save(stored, lambda s: "end", (KEY, OTHER)) == "end"    # no marker at all: as typed
    assert save(stored, lambda s: "", (KEY, OTHER)) == ""


def test_restore_takes_lines_without_a_marker_as_typed():
    stored = "db pass %s\nend" % KEY
    typed = lambda s: "db pass [redacted]\nnew line\nrotated: %s" % OTHER    # a new line, and a secret typed in
    assert save(stored, typed, (KEY,)) == "db pass %s\nnew line\nrotated: %s" % (KEY, OTHER)
    assert save(stored, lambda s: "all typed again " + KEY, (KEY,)) == "all typed again " + KEY
    assert save("", lambda s: "nothing secret", (KEY,)) == "nothing secret"


def test_restore_refuses_a_marker_line_that_was_changed():
    stored = "db pass %s\nend" % KEY
    for edit in ("db pass [redacted] extra", "db: [redacted]", "[redacted]", "db [redacted] pass", "db pass [redacted]\n[redacted]"):
        assert save(stored, lambda s: edit + "\nend", (KEY,)) is None, edit
    stored = "keys " + KEY + OTHER + " end"    # adjacent values: text between them is an edit of the line
    assert save(stored, lambda s: "keys [redacted] and [redacted] end", (KEY, OTHER)) is None
    assert save("a %s b %s" % (KEY, KEY), lambda s: "a [redacted] b", (KEY,)) is None    # one of a line's two values dropped
    assert save(stored, lambda s: s + "\nnew [redacted]", (KEY, OTHER)) is None    # a marker typed in: it stands for nothing


def test_restore_a_value_moved_out_of_its_keyword_is_refused():
    stored = "db password: Hunter2pass9\nother line"    # a pattern-only secret: the door hides it by its keyword
    shown = redact(stored)
    assert shown == "db password: [redacted]\nother line"
    assert scrub.restore(shown.replace("db password: ", "db: "), shown, stored) is None
    assert scrub.restore(shown, shown, stored) == stored


def test_restore_under_another_secret_set_is_stale_so_no_value_is_lost():
    stored = "a %s b %s" % (KEY, OTHER)
    page_read = redact(stored, (KEY, OTHER))    # the page read the notes while both were known
    assert page_read == "a [redacted] b [redacted]"
    with pytest.raises(scrub.Stale):    # KEY left the set: the notes read otherwise now
        scrub.restore(page_read, page_read, stored, (OTHER, "Mn7bVc6XzAs5DfGh"))
    assert scrub.restore(page_read, page_read, stored, (KEY, OTHER)) == stored
    with pytest.raises(scrub.Stale):    # the reviewer's rotation: OLD left, NEW came; the save would have lost OLD
        save("api key: %s\napi key: %s" % (KEY, OTHER), lambda s: s, (KEY,), (OTHER,))
    with pytest.raises(scrub.Stale):    # a key added: the line that read as typed would now be a marker
        save("a %s b %s" % (KEY, OTHER), lambda s: s, (KEY,), (KEY, OTHER))
    with pytest.raises(scrub.Stale):    # the notes changed since the read (an append): the save would drop the new line
        scrub.restore(page_read + "\nmore", page_read, stored + "\nappended", (KEY, OTHER))


def test_restore_a_private_key_block_a_pattern_finds_is_one_line_unit():
    stored = "x\n" + PEM + "\n" + TOK + "\ny"
    shown = redact(stored)
    assert shown == "x\n[redacted]\n[redacted]\ny"
    assert save(stored, lambda s: s) == stored
    assert save(stored, lambda s: s.replace(M + "\n" + M, M + "\nrotate this! (2026)\n" + M)) == \
        "x\n" + PEM + "\nrotate this! (2026)\n" + TOK + "\ny"    # the reviewer's split: both values intact, the line between
    assert save(stored, lambda s: "x\n[redacted] and more\n[redacted]\ny") is None
    assert save(stored, lambda s: s.replace("x\n", "")) == stored.replace("x\n", "")
    with pytest.raises(scrub.Unsure):    # one of the two adjacent markers deleted: the key's or the token's? (R15)
        save(stored, lambda s: "x\n" + M + "\ny")


def test_restore_a_key_file_block_is_a_redacted_line_for_each_body_line():
    known = tuple(PEM_BODY)    # the user's own key: every body line is a known value, the armour lines are not
    stored = "key:\n" + PEM + "\nend"
    shown = redact(stored, known)
    assert shown == "key:\n-----BEGIN PRIVATE KEY-----\n" + "\n".join([M] * 4) + "\n-----END PRIVATE KEY-----\nend"
    assert save(stored, lambda s: s, known) == stored
    assert save(stored, lambda s: s + "\nmore", known) == stored + "\nmore"
    assert save(stored, lambda s: s.replace(M + "\n" + M, M + "\nrotate this! (2026)\n" + M, 1), known) == \
        stored.replace(PEM_BODY[0] + "\n" + PEM_BODY[1], PEM_BODY[0] + "\nrotate this! (2026)\n" + PEM_BODY[1])
    assert save(stored, lambda s: s.replace(M, M + "\n" + M, 1), known) is None    # a body line split in two
    # one body line removed: the text says only that one of four alike lines went, and the two ends of the diff put
    # back different lines, so it is refused rather than drop the wrong one (R15)
    for edit in (lambda s: s.replace(M + "\n", "", 1), lambda s: s.replace("\n" + M + "\n-----END", "\n-----END")):
        with pytest.raises(scrub.Unsure):
            save(stored, edit, known)
    # the reviewer's case: the pasted key deleted whole, armour and body, is saved
    assert save(stored + "\nlast", lambda s: "key:\nend\nlast", known) == "key:\nend\nlast"
    block = PEM.split("\n")    # the block moved below "end": the diff keeps it whole, as one equal run
    assert save(stored, lambda s: "key:\nend\n" + "\n".join([block[0]] + [M] * 4 + [block[-1]]), known) == \
        "key:\nend\n" + PEM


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


def test_restore_keeps_lines_that_read_alike_by_position_and_never_guesses_a_move():
    values = (KEY, OTHER, "Mn7bVc6XzAs5DfGh", "Hj2kLq9WeRt4YuIo")
    stored = "\n".join(["key:"] + ["data %s" % v for v in values] + ["end"])
    shown = redact(stored, values)
    assert shown.count("data [redacted]") == 4
    assert save(stored, lambda s: s, values) == stored    # unchanged
    assert save(stored, lambda s: s.replace("end", "edited end"), values) == stored.replace("end", "edited end")
    assert save(stored, lambda s: s.replace("key:", "key:\nnew line"), values) == stored.replace("key:", "key:\nnew line")
    # one of four deleted: the same text whichever went, and they hold different values, so it is refused (R15)
    for edit in (lambda s: s.replace("data [redacted]\n", "", 1), lambda s: s.replace("\ndata [redacted]\nend", "\nend")):
        with pytest.raises(scrub.Unsure):
            save(stored, edit, values)
    assert save(stored, lambda s: s + "\ndata [redacted]", values) is None    # one more than read: no line left for it
    # two that read alike moved together: which went where can't be told, so it is refused
    assert save(stored, lambda s: "\n".join(s.split("\n")[3:5] + s.split("\n")[:3] + s.split("\n")[5:]), values) is None


def test_restore_sections_with_alike_lines_swapped_keep_each_its_own_value():
    """The reviewer's case: two sections whose hidden lines read the same, the sections swapped. Content matching gave
    the first section's value to the second; the diff follows each section with its own."""
    pw1, pw2 = "Pw1" + "aB9cD8eF", "Pw2" + "zY7xW6vU"    # made up: pattern-only secrets, hidden by their keyword
    stored = "mysql\n  password: %s\npostgres\n  password: %s" % (pw1, pw2)
    assert redact(stored) == "mysql\n  password: [redacted]\npostgres\n  password: [redacted]"
    swap = lambda s: "\n".join(s.split("\n")[2:] + s.split("\n")[:2])
    assert save(stored, swap) == "postgres\n  password: %s\nmysql\n  password: %s" % (pw2, pw1)
    assert save(stored, lambda s: "\n".join(s.split("\n")[2:])) == "postgres\n  password: %s" % pw2    # one deleted
    values = (KEY, OTHER, "Mn7bVc6XzAs5DfGh", "Hj2kLq9WeRt4YuIo")
    two = "a %s\nb %s\na %s\nb %s" % values    # interleaved, a line moved past its look-alike: two readings, refused
    with pytest.raises(scrub.Unsure):
        save(two, lambda s: "b [redacted]\na [redacted]\na [redacted]\nb [redacted]", values)


def test_restore_a_delete_among_alike_lines_with_different_values_is_refused_and_with_one_value_saved():
    """R15, the rotation case: the notes hold `api token: [redacted]` twice, the old token above the new one. Deleting
    the old (top) one reads exactly like deleting the new one; the forward diff alone kept the top raw line, so the new
    token was lost, silently. The diff from the other end disagrees, so it is a 409; where the alike lines hold one
    value both readings agree and the save goes through."""
    stored = "api token: %s\napi token: %s\nend" % (KEY, OTHER)    # KEY the old one, OTHER the new
    shown = redact(stored, (KEY, OTHER))
    assert shown == "api token: [redacted]\napi token: [redacted]\nend"
    for edit in (lambda s: s.replace("api token: [redacted]\n", "", 1),    # the top one deleted
                 lambda s: s.replace("\napi token: [redacted]\nend", "\nend")):    # the bottom one deleted
        assert edit(shown) == "api token: [redacted]\nend"
        with pytest.raises(scrub.Unsure):
            save(stored, edit, (KEY, OTHER))
    same = "api token: %s\napi token: %s\nend" % (KEY, KEY)    # the raw lines are equal: either reading is the same
    assert save(same, lambda s: s.replace("api token: [redacted]\n", "", 1), (KEY,)) == "api token: %s\nend" % KEY
    assert save(same, lambda s: s.replace("\napi token: [redacted]\nend", "\nend"), (KEY,)) == "api token: %s\nend" % KEY
    assert save(stored, lambda s: s.replace("end", "end, edited"), (KEY, OTHER)) == stored.replace("end", "end, edited")


def test_restore_lets_a_unique_marker_line_go_or_move():
    values = (KEY, OTHER, "Mn7bVc6XzAs5DfGh")
    stored = "uniq %s\ntoken %s\ntoken %s\nend" % values    # one unique, two that read alike
    assert save(stored, lambda s: s.replace("uniq [redacted]\n", ""), values) == stored.replace("uniq %s\n" % KEY, "")
    moved = lambda s: "end\n" + s.replace("\nend", "")
    assert save(stored, moved, values) == "end\n" + stored.replace("\nend", "")
    up = lambda s: "token [redacted]\ntoken [redacted]\nuniq [redacted]\nend"    # a unique line moved past the pair
    assert save(stored, up, values) == "token %s\ntoken %s\nuniq %s\nend" % (OTHER, "Mn7bVc6XzAs5DfGh", KEY)
    same = "token %s\nx\ntoken %s" % (KEY, KEY)
    assert save(same, lambda s: "token [redacted]\nx", (KEY,)) == "token %s\nx" % KEY


def _rule_lines():
    """A line for each of scrub's rules, every value made up and built from pieces (no literal is a key format)."""
    b = "Ab1" * 14
    return [
        "sk-" "ant-api03-" + b, "sk-" "or-v1-" + "a1" * 20, "sk-" "proj-" + b, "gh" "p_" + b, "gl" "pat-" + b,
        "AI" "za" + ("A1b" * 12)[:35], "AQ." + b, "ya" "29." + b, "AK" "IA" + "ABCDEFGH12345678", "xo" "xb-" + "1234567890ab",
        "hf" "_" + b, "jina" "_" + b, "gs" "k_" + b, "xa" "i-" + b, "r8" "_" + b, "tskey-" "auth-" + "Ab1Cd2-" + b,
        "np" "m_" + b[:36], "pypi-" "AgE" + b + b, "dckr" "_pat_" + b, "sk" "_live_" + b, "123456789:" "AA" + b[:33],
        "SG." + b[:22] + "." + (b * 2)[:43], "ey" "J" + b[:9] + ".ey" "J" + b[:9] + "." + b[:9],
        "$2b$12$" + (b * 2)[:53],
        "https://alice:" + "Pw1" "x9q" + "@example.com/", "Authorization: token " + b[:18], "Bearer " + b[:18],
        "sshpass -p " + "Pw1" "x9q", "mysql -u alice -p" + "Pw1" "x9q", "curl -u alice:" + "Pw1" "x9q" + " https://example.com",
        "--to" "ken=" + b[:12], 'pass' 'word: "' + b[:12] + '"', "pass" "word: '" + b[:12] + "'", "tok" "en=" + b[:12],
        "pass" "word " + b[:12], "Ab1cd-Ef2gh-Ij3kl-Mn4op-Qr5st", "known " + KEY + " value",
    ]


RULE_NOTES = ["intro\n  %s\nmiddle: plain\n%s again\nend" % (line, line) for line in _rule_lines()] + [
    "a\n" + PEM + "\nb", "key: |\n" + "\n".join("    " + x for x in PEM.split("\n")) + "\nb",    # indented (YAML)
    "a\n" + PEM.replace("-----END PRIVATE KEY-----", "-----END PRIVATE KEY----------BEGIN PRIVATE KEY-----\n" +
                        PEM_BODY[0] + "\n-----END PRIVATE KEY-----") + "\nb",    # two blocks run together
    "a\n" + PEM.rsplit("\n", 1)[0] + "\nb",    # a head with no tail: the second rule takes the rest
    "a\n" + PEM + "\n" + TOK + "\n" + PEM + "\nz"]


def test_every_rule_has_a_line_in_the_restore_proof():
    lines = _rule_lines()
    for rx in scrub._TOKENS + [rx for rx, _ in scrub._VALUES]:
        assert any(rx.search(line) for line in lines + RULE_NOTES), rx.pattern[:40]


def test_the_units_read_as_the_whole_redacted_text_under_every_rule():
    """The proof that a save can always be read back: restore() checks `read` against redact(stored), the very text the
    door gives (test_hk_web checks the GET), and the units it diffs read, joined, as that same text. For each rule's
    line the units are the lines, and a private-key block one unit, so the merge in _units never has to step in."""
    for stored in RULE_NOTES:
        whole = redact(stored, (KEY,))
        assert whole != stored, stored    # each one hides something
        units = scrub._units(stored, (KEY,), whole)
        assert "\n".join(s for _, s in units) == whole and "\n".join(r for r, _ in units) == stored
        spans = sum(r.count("\n") for r, _ in units)    # lines a unit joins: only inside private-key blocks
        assert spans == 0 or "PRIVATE KEY" in stored, stored
        assert save(stored, lambda s: s, (KEY,)) == stored
        assert save(stored, lambda s: s + "\nadded", (KEY,)) == stored + "\nadded"
        assert save(stored, lambda s: s.split("\n", 1)[1], (KEY,)) == stored.split("\n", 1)[1]    # the first line deleted


def test_the_units_merge_when_a_rule_spans_lines_the_split_does_not_foresee(monkeypatch):
    monkeypatch.setattr(scrub, "_pem_spans", lambda text: [])    # as if the split knew nothing of private-key blocks
    stored = "x\n" + PEM + "\ny"
    units = scrub._units(stored, (), redact(stored))
    assert [s for _, s in units] == ["x", M + "\ny"]    # merged until each unit reads as its part of the whole
    assert save(stored, lambda s: s + "\nmore") == stored + "\nmore"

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
    assert redact("password=secret") == "password=secret"    # under 8 characters: no value
    assert redact("nothing here") == "nothing here"


def test_a_call_is_no_value():
    call = "ab12" + "cd34ef"
    for text in ("token = %s(x)" % call, "--token %s(x)" % call, "password %s(x)" % call):
        assert redact(text) == text
        assert redact(text.replace("(x)", " x")) == text.replace(call + "(x)", "[redacted] x")


def test_the_value_rules_cost_linear_time():
    """A quarter MiB of a name and what stands by it, over and over: under 1 s of CPU each here, so 5 s leaves room for a
    loaded host and fails a rule that reads the text again from each place."""
    import time
    for unit in ("pw:", "token=", "--token ", "password ", "bearer ", "a://b:"):
        start = time.process_time()
        redact(unit * ((1 << 18) // len(unit)) + "(")
        assert time.process_time() - start < 5, unit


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


# -- the API's door: redact_tree and the short-string skip ---------------------------------------------------------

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
# A made-up key's body: its first line starts as a real one does (an RSA-512 PKCS#8 key's DER header, built from pieces),
# the others are made-up base64 with both cases, 56 wide
PEM_BODY = ["MIIBVA" + "IBADAN" + "BgkqhkiG9w0BAQEFAASCAT4wggE6AgEAAkEA" + "0" * 8] + [
    ("Zx8cVb7NmLk6JhGf" * 4)[i:i + 48] + str(i) * 8 for i in range(1, 4)]
PEM = "-----BEGIN PRIVATE KEY-----\n" + "\n".join(PEM_BODY) + "\n-----END PRIVATE KEY-----"
TOK = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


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
    Every rule reads the same text now, in redact() and the stream."""
    from hkcore import secretfiles, web
    mine, other = _ssh_key(1), _ssh_key(2)
    block = lambda body, nl="\n": SSH_HEAD + nl + nl.join(body) + nl + SSH_TAIL
    known = tuple(secretfiles.values_of(block(mine) + "\n"))
    assert SSH_FIRST in known
    for text in ("x\n" + block(other) + "\ny", "x\n" + block(mine) + "\ny", "x " + block(mine, "\\n") + " y",
                 "x " + block(other, "\\n") + " y", "  k: |\n" + "\n".join("    " + l for l in block(other).split("\n"))):
        shown = redact(text, known)
        assert not any(line in shown for line in mine[1:] + other[1:]), text
        door, out = web._LineDoor(lambda: known), []
        for line in text.splitlines(True):
            out += door.feed(line)
        streamed = "".join(out + door.end())
        assert not any(line in streamed for line in mine[1:] + other[1:]) and streamed == shown, text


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
    """(line, secret) for each format of a token and each name that marks a value: what the door must hide of the line,
    all of it and nothing else, whatever rules there are (it names the shapes, not the rules). The secrets come from a
    seeded generator, each of its format's own alphabet and length, the alphabet's `_ - . ~ + /` among its first
    characters."""
    import random
    rng = random.Random(40)
    digits, upper = "0123456789", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    an = upper + upper.lower() + digits
    url = an + "_-"

    def s(n, chars=an, must=""):
        out = [rng.choice(chars) for _ in range(n)]
        for i, c in enumerate(must):
            out[2 + 2 * i] = c
        return "".join(out)

    def v(n, must=""):    # a value the value rules take: it holds a letter and a digit
        return "q7" + s(n - 2, an, must)

    tokens = [
        "sk-" "ant-api03-" + s(95, url, "_-"), "sk-" "or-v1-" + s(64, "0123456789abcdef"), "sk-" "proj-" + s(156, url, "_-"),
        "sk-" "svcacct-" + s(156, url, "_-"), "sk-" "admin-" + s(120, url, "_-"), "sk-" + s(48),
        *("gh" + kind + "_" + s(36) for kind in "pousr"), "github" "_pat_" + s(82, an, "_"), "gl" "pat-" + s(20, url, "_-"),
        "AI" "za" + s(35, url, "_-"), "AQ." + s(50, url, "_-"), "ya" "29." + s(120, url, "_-"), "1//0" + s(60, url, "_-"),
        "AK" "IA" + s(16, upper + "234567"), "AS" "IA" + s(16, upper + "234567"),
        *("xo" "x" + kind + "-" + s(11, digits) + "-" + s(13, digits) + "-" + s(24) for kind in "abposr"),
        "hf" "_" + s(34), "jina" "_" + s(60, url, "_-"), "gs" "k_" + s(52), "xa" "i-" + s(80), "r8" "_" + s(37),
        "tskey-" "auth-k" + s(10) + "CNTRL-" + s(32), "np" "m_" + s(36), "pypi-" "AgEIcHlwaS5vcmc" + s(140, url, "_-"),
        "dckr" "_pat_" + s(27, url, "_-"),
        *(kind + s(24) for kind in ("sk" "_live_", "sk" "_test_", "rk" "_live_", "rk" "_test_")),
        "7" + s(9, digits) + ":AA" + s(33, url, "_-"), "AA" "AA" + s(7, url) + ":APA" "91b" + s(134, url, "_-"),
        s(3) + "8Q~" + s(33, url + "~.", "_-~.") + "z", "SG." + s(22, url, "_-") + "." + s(43, url, "_-"),
        "ey" "J" + s(33, url, "_-") + ".ey" "J" + s(60, url, "_-") + "." + s(43, url, "_-"),
        "A" * 21 + "M" + s(40) + "%2B" + s(40) + "%3D", "$2b$12$" + s(53, an + "./", "./"),
        "$6$" + s(16, an + "./") + "$" + s(86, an + "./"),
        "$argon2id$v=19$m=65536,t=3,p=4$" + s(22, an + "+/") + "$" + s(43, an + "+/"),
        "q7Z" + s(2) + "".join("-" + s(5) for _ in range(4)),    # a Nextcloud app password: both cases and a digit
    ]
    rows = [("x %s y", t) for t in tokens]
    # the Authorization header's forms, 16 characters the shortest token
    rows += [("Authorization: token %s", v(16, "_-.~+/")), ("authorization: Bot %s", v(16)), ('{"Authorization": "token %s"}', v(40)),
             ("Authorization=token %s", v(40)), ("authorization: bearer %s", v(16, "_-.~+/")), ("BEARER %s", v(16)),
             ("Authorization: Basic %s", v(22, "+/") + "==")]
    # a value in quotes holds what an unquoted one stops at; 8 characters the shortest, 200 the longest
    rows += [(line, v(16, ",;(){}")) for line in (
        '{"pass' 'word": "%s"}', "pass" "word: '%s'", "'pass" "word' => '%s',", "pass" 'word := "%s"', 'export PASS' 'WORD="%s"',
        "to" 'ken=>"%s"')]
    rows += [('{"sec' 'ret": "%s"}', v(8, ",;")), ('{"to' 'ken": "%s"}', v(200, ",;")), ("pass" "word=%s", v(8)),
             ("pass" "word => %s", v(12)), ("to" "ken := %s", v(12)), ("pass" "word=%s", "q7!@#%^+=?~*./-_x")]
    # every name that marks a value, in the cases and joins it is written in, and behind a JSON escape
    rows += [(name + "%s", v(12)) for name in (
        "DB_PASS=", "pwd: ", "pw=", "passwd=", "PASSPHRASE=", "client_sec" "ret: ", "to" "ken=", "API_KEY=", "api-key: ",
        "apikey=", "ACCESS_KEY=", "sec" "ret_key: ", "private-key=", "auth_key=", "authkey: ", "cred" "ential=", "cookie: ",
        "to" "kens=", "sec" "rets: ", "Password=")]
    rows += [('{"out": "x\\n' + name + '%s"}', v(12)) for name in ("pass=", "pwd: ")]
    rows += [("tool --" + flag + " %s x", v(12)) for flag in (
        "password", "passwd", "passphrase", "pass", "to" "ken", "sec" "ret", "api-key", "apikey", "auth-key", "authkey",
        "access-key", "accesskey", "db-to" "ken", "TO" "KEN", "client-sec" "ret")]
    rows += [("machine db.example.com login alice Pass" "word %s", v(12)), ("ALTER USER alice PASS" "WORD '%s';", v(12)),
             ("https://alice:%s@example.com/", "q7z"), ("redis://:%s@db.example.com:6379/0", v(12))]
    # the commands; docker's and redis-cli's flag far behind them (200 characters is the rules' reach)
    rows += [(line, v(10)) for line in (
        "curl -u alice@example.com:%s https://example.com", "podman login -u alice -p %s registry.example",
        "docker login --config /srv/" + "d" * 150 + " -u alice -p %s registry.example",
        "redis-cli -h db.example.com --user " + "u" * 150 + " -a %s ping", "sshpass -p%s ssh host", "sshpass -p %s ssh host",
        "mysql -u alice -p%s db", "mariadb -h db -p%s", "mysqldump -u alice -p%s db", "mysqladmin -u alice -p%s status")]
    return [(line.replace("%s", secret), secret) for line, secret in rows]


# Lines no table row stands for: a value only a key file knows, and a private key with a prefix on every line
_OTHER_LINES = ["known " + KEY + " value"]


def _prefixed_key():
    return "".join("u[1]: " + x + "\n" for x in ["-----BEGIN " "PRIVATE KEY-----"] + _runs(2, 5)) + "u[1]: -----END " "PRIVATE KEY-----"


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


RULE_NOTES = ["intro\n  %s\nmiddle: plain\n%s again\nend" % (line, line)
              for line in [line for line, _ in _rule_lines()] + _OTHER_LINES + [_prefixed_key()]] + [
    "a\n" + PEM + "\nb", "key: |\n" + "\n".join("    " + x for x in PEM.split("\n")) + "\nb",    # indented (YAML)
    "a\n" + PEM.replace("-----END PRIVATE KEY-----", "-----END PRIVATE KEY----------BEGIN PRIVATE KEY-----\n" +
                        PEM_BODY[0] + "\n-----END PRIVATE KEY-----") + "\nb",    # two blocks run together
    "a\n" + PEM.rsplit("\n", 1)[0] + "\nb",    # a head with no tail: the rule takes the rest
    "a\n" + PEM + "\n" + TOK + "\n" + PEM + "\nz"]


def test_redacting_twice_is_redacting_once():
    """What the door made of a text passes it unchanged, for a line of every rule and a key in each shape: host notes are
    stored as the door shows them, and stored lines go through it again."""
    import hk_secret_corpus as corpus
    from hkcore import secretfiles
    known = (KEY, *dict.fromkeys(v for t in corpus.FILES.values() for v in secretfiles.values_of(t)))
    texts = RULE_NOTES + list(corpus.FILES.values()) + list(corpus.LOGS) + [json.dumps(t) for t in RULE_NOTES]
    texts += [front + KEY + tail for front in ("password=", "--token ", "Bearer ", "https://a:", "x") for tail in ("", " end", "@example.com/", '"')]
    for text in texts + ["note [redacted] and [redacted 3], [Redacted", M + M]:
        once = redact(text, known)
        assert redact(once, known) == once, once


def test_each_format_and_each_name_is_hidden_whole():
    missed = [(line, redact(line)) for line, secret in _rule_lines() if redact(line) != line.replace(secret, scrub.REDACTED)]
    assert missed == []


def test_ordinary_text_beside_the_names_stays():
    """An address and a path after a name, `go test`'s line, a word that ends in a name, a command after `&&`, and
    placeholders."""
    for text in ("to" "ken: https://auth.example.com/oauth/v2", "sec" "ret: /run/secrets/db1_pw", "--- PASS: TestParse2 (0.00s)",
                 "compass=north-bearing42", "docker login registry.example && docker run -p 8080:80 web",
                 "pass" "word: $DB_PASS_2", "sshpass -p $PASSWORD ssh host", "pass" "word: *default_pw1"):
        assert redact(text) == text, text


def test_a_stored_line_that_holds_a_labelled_password_goes_whole():
    """A connection string kept in a key file is one value, and the rules find the password inside it too: the two hits are
    one span, the longer."""
    line = "Server=db-02;User=alice;Pass" "word=q7Zr9Xc4Vb2Nm6Kp;Database=main;Encrypt=true"
    assert redact("using " + line + " now", (line,)) == "using [redacted] now"


def test_every_rule_has_a_line_in_the_proof():
    lines = [line for line, _ in _rule_lines()] + _OTHER_LINES + [_prefixed_key()]
    for rx in scrub._TOKENS + [rx for rx, _ in scrub._VALUES]:
        assert any(rx.search(line) for line in lines + RULE_NOTES), rx.pattern[:40]


def test_a_double_escaped_private_key_is_hidden():
    """R30: a key inside JSON inside JSON has `\\\\n` for its line breaks; the private-key rules take one or more
    backslashes before n or r."""
    for nl in ("\\n", "\\\\n", "\\\\\\\\n", "\\r\\n"):
        text = '{"k": "' + "-----BEGIN " "PRIVATE KEY-----" + nl + nl.join(PEM_BODY) + nl + "-----END " "PRIVATE KEY-----" + '"}'
        assert not any(line in redact(text) for line in PEM_BODY), nl
        open_ = '{"k": "' + "-----BEGIN " "PRIVATE KEY-----" + nl + nl.join(PEM_BODY[:2])
        assert not any(line in redact(open_) for line in PEM_BODY[:2]), nl


def test_a_json_escape_before_a_token_counts_as_its_edge():
    """R33: a rule that refuses a letter or digit before its match also takes a JSON escape there (`\\n`, `\\r`,
    `\\t`), as text a tool prints as JSON has: every token format and password hash, a netrc password and a `mysql -p`
    command right after `\\n`."""
    secrets = [secret for line, secret in _rule_lines() if line == "x %s y" % secret]
    assert len(secrets) > 40    # each token format
    secrets += [head + rest for head, rest in _hash_forms(_random.Random(7)).values()]
    for esc in ("\\n", "\\r", "\\t"):
        line = '{"log": "first line' + esc + '%s rest"}'
        assert [secret for secret in secrets if redact(line % secret) != line % M] == [], esc
    netrc = '{"file": "machine example.com\\nlogin alice\\npassword ' + "Hunter2" "pass9x" + '\\n"}'
    assert "Hunter2" "pass9x" not in redact(netrc)
    assert "Pw1" "x9q" not in redact('{"cmd": "cd /tmp\\nmysql -u alice -p' + "Pw1" "x9q" + ' myapp"}')
    assert "pw" in redact("the \\npw is plain text") and "plain" in redact("the \\npw is plain text")    # no value


def test_repeated_heads_with_no_end_cost_linear_time():
    """256 KiB of BEGIN lines and body lines with no END line is read once and hidden, and a BEGIN line inside a block ends
    nothing."""
    import time
    text = ("-----BEGIN " "PRIVATE KEY-----\n" + PEM_BODY[0] + "\n") * (256 * 1024 // 84)
    start = time.process_time()
    out = redact(text)
    assert time.process_time() - start < 3 and PEM_BODY[0] not in out
    two = "x\n" + PEM.replace("-----END", "-----BEGIN " "PRIVATE KEY-----\n" + PEM_BODY[1] + "\n-----END") + "\ny"
    assert not any(line in redact(two) for line in PEM_BODY)    # a head inside a block still ends hidden


def test_a_password_shows_only_far_behind_its_command():
    """The distances of docs/limitations.md, "A secret in a rare shape can show": 300 characters for curl, 200 for mysql."""
    pw = "Zq7" "Kx2mW9aP"
    for command, flag, near, far in (("curl", "-u name:", 290, 310), ("curl", "--user name:", 290, 310), ("mysql", "-" "p", 190, 210)):
        for between in ("a" * 400, "-h db.example " * 40):
            text = lambda n: "%s %s %s%s x" % (command, between[:n], flag, pw)
            assert pw not in redact(text(near)) and pw in redact(text(far)), (command, flag, between[:9])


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
             "mysql " + p + "{} db  # mysql " + p + "pass123",
             # a later `-p` with a value, another command's in one JSON string, stands beside a first one
             '{{"script": "mysql ' + p + '{} app\\nssh ' + p + '2222 web-01"}}',
             "mysqldump " + p + "{} app > a.sql\\ndocker run " + p + "8080:80 web",
             "mariadb " + p + "{} -h db " + p + "9999x")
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
    # The look before a match's own value is within that match, so text full of them is linear too: 200 KB of each
    for unit in ("mysql " + p + "abcd " + p + "efgh ", "mysql " * 30 + p + "abcd ", "mysql " + "a " * 90 + p + "abcd\n",
                 "mysql " + p + "\\" * 190 + '"abcd ' + p + "efgh\n"):
        start = time.process_time()
        redact(unit * (200_000 // len(unit)))
        assert time.process_time() - start < 10, unit[:30]


# -- a known value as text holds it, and the pieces a cut leaves ----------------------------------------------------
import csv as _csv    # noqa: E402
import html as _html    # noqa: E402
import io as _io    # noqa: E402
import random as _random    # noqa: E402
import shlex as _shlex    # noqa: E402
import subprocess as _subprocess    # noqa: E402
import string as _string    # noqa: E402
import urllib.parse as _urlparse    # noqa: E402

# A value's marks, `{}` where the generator's runs stand (_filled): no run is 12 long, so it is looked for whole
TOLD = "{}\"{}é{}'{}中{}+{}&<{}\U0001F600{}\\{}${}=~{}`>{}/{}"


def _filled(template, seed=43):
    rng = _random.Random(seed)
    chars = _string.ascii_letters + _string.digits
    return template.format(*["".join(rng.choice(chars) for _ in range(3)) for _ in range(template.count("{}"))])


# Made up, holding every character a writer changes; the second a TSV key file's line
WRITTEN_VALUES = ("Tq7" + '"mz&' + "\\" + "k4/w'" + "p$9é<" + "\U0001F600" + "+ L=r2x!", "Hx4" + "\t" + "mq9Zt2",
                  "Jd4" + "`;*(a)[b]{c}|^,?#:~" + "u8Wm2", "Qr5" + " *x~" + "9Zt2!",    # a space and a star
                  _filled(TOLD))


def _bash(script, value):
    """What a real bash prints for `value`, the script's $1."""
    return _subprocess.run(["bash", "-c", script, "bash", value], capture_output=True, text=True, check=True,
                           env={"LC_ALL": "C.UTF-8"}).stdout


def _declared(script, value):
    """The value inside the quotes of what `declare -p` or `export -p` prints (`declare -x v="..."`, or `v=$'...'` for one
    that holds a control character)."""
    out = _bash(script, value).rstrip("\n")
    body = out[out.index("=") + 1:]
    return body[2:-1] if body.startswith("$'") else body[1:-1]


def _printf_q(value):
    out = _bash('printf %q "$1"', value)
    return out[2:-1] if out.startswith("$'") else out


def _csv_field(value):
    out = _io.StringIO()
    _csv.writer(out).writerow([value])
    field = out.getvalue()[:-2]    # its `\r\n`
    return field[1:-1] if field.startswith('"') else field


def _browser_form(value):    # as the URL standard has it: letters, digits and `*-._` stay, a space is `+`
    return "".join(chr(b) if b in _FORM_STAYS else "+" if b == 32 else "%%%02X" % b for b in value.encode())


_FORM_STAYS = (_string.ascii_letters + _string.digits + "*-._").encode()
WRITERS = {
    "as it is": lambda v: v, "JSON": lambda v: json.dumps(v)[1:-1],
    "JSON as JavaScript writes it": lambda v: json.dumps(v, ensure_ascii=False)[1:-1],
    "JSON in JSON": lambda v: json.dumps(json.dumps(v))[3:-3], "PHP's JSON": lambda v: json.dumps(v)[1:-1].replace("/", "\\/"),
    "Go's JSON": lambda v: json.dumps(v, ensure_ascii=False)[1:-1].replace("&", "\\u0026").replace("<", "\\u003c")
    .replace(">", "\\u003e"),
    "a URL's query": lambda v: _urlparse.quote(v, safe=""), "a URL's path": lambda v: _urlparse.quote(v),
    "a form": lambda v: _urlparse.quote_plus(v), "encodeURIComponent": lambda v: _urlparse.quote(v, safe="!'()*"),
    "a browser's form (URLSearchParams)": _browser_form,
    "a URL in lower-case hex": lambda v: re.sub("%..", lambda m: m.group().lower(), _urlparse.quote(v, safe="")),
    "HTML": _html.escape, "HTML with a decimal quote": lambda v: _html.escape(v).replace("&#x27;", "&#39;"),
    "PHP's htmlspecialchars": lambda v: _html.escape(v).replace("&#x27;", "&#039;"),
    "shlex.quote": lambda v: _shlex.quote(v)[1:-1], "a shell's single quotes, as typed": lambda v: v.replace("'", "'\\''"),
    "repr": lambda v: repr(v)[1:-1], "Python's ascii()": lambda v: ascii(v)[1:-1], "a CSV file": _csv_field,
    "bash's declare -p": lambda v: _declared('v=$1; declare -p v', v),
    "bash's export -p": lambda v: _declared('export v=$1; export -p | grep "^declare -x v="', v),
    "bash's printf %q": _printf_q,
    "SQL's doubled quote": lambda v: v.replace("'", "''"),
}


@pytest.mark.parametrize("writer", WRITERS)
def test_a_known_value_is_hidden_as_each_writer_writes_it(writer):
    for value in WRITTEN_VALUES:
        for before, after in (("login with ", " ok"), ('{"msg": "', '"}')):
            out = redact(before + WRITERS[writer](value) + after, WRITTEN_VALUES)
            assert out == before + "[redacted]" + after, value[:3]


def test_a_known_value_is_hidden_as_tools_outside_the_image_wrote_it():
    """What each of these printed for TOLD filled with the generator's runs, recorded, as the image the tests run in has
    none of them (`{}` stands where a run does): jq 1.7 (`jq -cn --arg v VALUE '[$v]'`), PyYAML 6.0.2 (`safe_dump`: its
    default, and its single-quoted style with `allow_unicode`), .NET 9 (`System.Text.Json`'s serializer and
    `SecurityElement.Escape`), Go 1.27 (`html.EscapeString`, and `html/template`, the same in a text and an attribute)."""
    value = _filled(TOLD)
    for before, written, after in (
            ('["', '{}\\"{}é{}\'{}中{}+{}&<{}\U0001F600{}\\\\{}${}=~{}`>{}/{}', '"]\n'),
            ('"', '{}\\"{}\\xE9{}\'{}\\u4E2D{}+{}&<{}\\U0001F600{}\\\\{}${}=~{}`>{}/{}', '"\n'),
            ("'", '{}"{}é{}\'\'{}中{}+{}&<{}\U0001F600{}\\{}${}=~{}`>{}/{}', "'\n"),
            ('"', '{}\\u0022{}\\u00E9{}\\u0027{}\\u4E2D{}\\u002B{}\\u0026\\u003C{}\\uD83D\\uDE00{}\\\\{}${}=~{}\\u0060\\u003E{}/{}', '"'),
            ('<k v="', '{}&quot;{}é{}&apos;{}中{}+{}&amp;&lt;{}\U0001F600{}\\{}${}=~{}`&gt;{}/{}', '"/>'),
            ('<p>', '{}&#34;{}é{}&#39;{}中{}+{}&amp;&lt;{}\U0001F600{}\\{}${}=~{}`&gt;{}/{}', '</p>'),
            ('<p title="', '{}&#34;{}é{}&#39;{}中{}&#43;{}&amp;&lt;{}\U0001F600{}\\{}${}=~{}`&gt;{}/{}', '">')):
        assert redact(before + _filled(written) + after, (value,)) == before + "[redacted]" + after, written


def test_a_value_of_letters_and_digits_is_looked_for_once():
    plain = "Gx5" + "Hk2Qm9Rt"
    assert scrub._forms(plain) == {plain}
    assert redact("a " + plain + " b \\" + plain, (plain,)) == "a [redacted] b \\[redacted]"


def test_known_values_and_pieces_cost_linear_time():
    """1 MiB of what a value or a piece starts with, over and over: 0.1 s at most here, so 5 s of CPU leaves room for a
    loaded host and fails a search that starts again at each place."""
    import time
    known = ('"ab' + "\\" + "cdefg", "aaaaaaaa", "Zq7" + "a" * 40, "a" * 40 + "Zq7Zq7Zq7Zq7", "a" * 16 + "Zq7" + "b1" * 8)
    for unit in ("\\", "a", "a" * 15 + " ", "Zq7" + "a" * 13, "\\n", "%5C", "Zq7" + "a" * 40, "a" * 16 + "b", "Zq7Zq7Zq7Zq7"):
        start = time.process_time()
        scrub._known_spans(unit * ((1 << 20) // len(unit)), known)
        assert time.process_time() - start < 5, unit


def test_the_live_sets_patterns_survive_a_redact_with_no_known_values():
    live = ("Pq7" + "\"Rs8Tu9Vw0",)
    scrub.redact("a " + live[0] + " b", live)
    built = scrub._known(live)
    scrub.redact("nothing known here", ())
    assert scrub._known(live) is built    # the same compiled patterns: no build again


# ---- private keys: a walk over the runs of base64 near armour lines (key_spans) ----
# Every key here is made up from pieces: base64 lines of 64 or 70 characters with both cases.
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
            for size in (1, 7, 4096):
                assert _streamed(text, size) == out, (kind, end, size)
            assert out.startswith("before line\n") and out.endswith("after line\n"), (kind, end)


def test_hex_ids_paths_and_one_case_runs_after_a_lone_head_stay():
    """Container ids, sha256 sums and overlay2 paths are runs of 64 with one case: no key's line, so the text behind a
    line that names a BEGIN line stays as it is."""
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


def _woven(key, other):
    """The key's lines with a line of `other` after each."""
    return "".join(a + "\n" + b + "\n" for a, b in zip(key.splitlines(), other))


def test_only_the_runs_of_a_key_are_hidden_and_the_text_between_them_stays():
    """A key logged line by line while another service logs in between: each run goes, and every other line, the armour
    and each line's prefix stay as they are."""
    other = ["2026-11-08T10:00:%02d+0000 host-01 sshd[%d]: Accepted publickey for root from 192.0.2.%d port 51234" % (i, 900 + i, i)
             for i in range(40)]
    for kind in ("openssh", "pkcs8"):
        key, body = _made_key(kind)
        for shape in ("journal", "quote", "compose"):
            text = _woven(PREFIXED_SHAPES[shape](key), other)
            want = text
            for line in body:
                want = want.replace(line, M)
            assert redact(text) == want and all(line in want for line in other[:len(body)]), (kind, shape)
    # one run that starts as a key does, and one long run later, in a log: the lines between them stay
    text = "login: unknown user " + "MIIEvQ" + "IBADAN" + "x9\n" + "\n".join(other) + "\ntoken file " + _runs(1, 5)[0] + "\n"
    assert all(line in redact(text) for line in other)


def test_a_key_is_followed_from_its_begin_line_from_its_first_line_and_back_from_its_end_line():
    """What a cut of a printed key leaves: no END line, no BEGIN line, only the last lines, a cut inside a line with more
    output glued on. No run of 12 characters shows, and the text around the key stays."""
    for kind in ("openssh", "pkcs8"):
        key, body = _made_key(kind)
        lines = key.splitlines()
        cuts = {"no END line": "\n".join(lines[:-1]), "no BEGIN line": "\n".join(lines[1:]), "head -4": "\n".join(lines[:4]),
                "tail -4": "\n".join(lines[-4:]), "no armour": "\n".join(lines[1:-1]), "one line": "KEY=" + "".join(lines[1:-1]),
                "head -c": key[:len(key) // 2] + "--- done", "tail -c": "sum: " + key[len(key) // 2:],
                "cut inside the END line": "\n".join(lines)[:-20]}
        for name, cut in cuts.items():
            for shape in (lambda t: t, PREFIXED_SHAPES["journal"], lambda t: json.dumps({"output": t})):
                text = "before the key\n" + shape(cut + "\n") + "\nafter the key\n"
                out = redact(text)
                assert _shows(body, out) == [], (kind, name)
                assert out.startswith("before the key\n") and out.endswith("\nafter the key\n"), (kind, name)


def test_each_armour_line_alone_carries_the_walk_over_a_long_key_and_no_fingerprint_does():
    """An RSA-8192 key folded at 48 columns in journal lines, past the reach from either armour line: with no BEGIN line
    and no first line of a key the END line's walk goes back over all of it, as the BEGIN line's goes on. Behind an END
    line, a run shorter than KEY_LINE (a fingerprint's 43) carries it no further than the reach."""
    body = _runs(136, 81, 48)
    for lines in ([*body, PK_TAIL], [PK_HEAD, *body]):
        assert _shows(body, redact(PREFIXED_SHAPES["journal-host64"]("\n".join(lines) + "\n"))) == [], lines[0][:11]
    filler = "".join("2026-11-08T10:00:00+0000 host-01 sshd[7]: Accepted publickey for root: ED25519 SHA256:%s\n" % run
                     for run in _runs(2 * scrub.KEY_REACH // 110 + 1, 33, 43))
    assert redact(filler + PK_TAIL).startswith(filler[:-(scrub.KEY_REACH + 200)])    # 200: past a line cut by the reach


def test_a_keys_first_line_starts_the_walk_whatever_its_width():
    """No BEGIN line and no END line, folded at 40 columns: the first line marks the key, and its reach holds the rest."""
    body = ["MIIEvQ" + "IBADANBgkqhkiG9w0BAQEFAASC" + _runs(1, 37, 8)[0]] + _runs(20, 38, 40)
    assert _shows(body, redact("\n".join(body))) == []


def test_a_key_ends_at_its_end_line_at_any_other_armour_and_past_its_reach():
    journal = PREFIXED_SHAPES["journal"]
    cert = _runs(4, 31)
    block = "-----BEGIN CERTIFICATE-----\n" + "\n".join(cert) + "\n-----END CERTIFICATE-----\n"
    for end in (True, False):
        key, body = _made_key("pkcs8", end)
        for text in (journal(key) + journal(block), block + key):
            out = redact(text)
            assert _shows(body, out) == [] and _shows(cert, out) == cert, end
    key, body = _made_key("pkcs8", end=False)
    far = _runs(1, 32)[0]
    filler = "2026-11-08T10:01:00+0000 host-01 app[7]: request done in 12 ms, all fine\n" * (scrub.KEY_REACH // 74 + 1)
    out = redact(journal(key) + filler + far)
    assert _shows(body, out) == [] and out.endswith(filler + far)
    assert far not in redact(journal(key) + filler[:scrub.KEY_REACH - 200] + far)
    one, b1 = _made_key("pkcs8", seed=3)    # two keys, the second's BEGIN line right after the first's END line
    two, b2 = _made_key("openssh", seed=4)
    assert _shows(b1 + b2, redact(one.rstrip("\n") + two)) == []


def test_a_key_fingerprint_carries_the_walk_no_further_and_a_short_word_before_a_value_is_no_run():
    """An ssh server's log names a fingerprint (43 characters of base64) at each login: behind a line that names a BEGIN
    line, none of them is a key's line, so the walk ends at its reach. And `Name=Word` is two words, not one run of 12."""
    filler = "".join("2026-11-08T10:00:00+0000 host-01 sshd[7]: Accepted publickey for root: ED25519 SHA256:%s\n" % run
                     for run in _runs(2 * scrub.KEY_REACH // 110 + 1, 33, 43))
    text = "2026-11-08T10:00:00+0000 host-01 app[1]: grep found " + PK_HEAD + "\n" + filler + "NetworkManager is up\n"
    out = redact(text)
    assert out.endswith(filler[scrub.KEY_REACH + 200:] + "NetworkManager is up\n")    # 200: past a line cut by the reach
    words = PK_HEAD + "\nGroup=Daemon Version=OpenSSL-3.0 UsePAM=yesPlease\n"
    assert redact(words) == words and redact("x " + words.replace("\n", "\\n")) == "x " + words.replace("\n", "\\n")
    padded = _runs(1, 34, 10)[0] + "=="    # 12 with its padding: a last line
    assert redact(PK_HEAD + "\n" + padded) == PK_HEAD + "\n" + scrub.REDACTED


def test_an_encrypted_keys_dek_info_line_carries_the_walk_to_its_first_line():
    """A traditional encrypted key printed one journal entry a line, each entry long: its first line stands four entries
    behind its BEGIN line, past the reach, and its DEK-Info line carries the walk on. A DEK-Info line with no open key
    opens none."""
    body = _runs(3, 36)
    entry = lambda line: '{"_CMDLINE": "%s", "MESSAGE": "%s"}\n' % ("x" * (scrub.KEY_REACH // 3), line)
    head = ["-----BEGIN RSA " "PRIVATE KEY-----", "Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-256-CBC," + "0A1B" * 8, ""]
    text = "".join(map(entry, head + body + ["-----END RSA " "PRIVATE KEY-----"]))
    out = redact(text)
    assert _shows(body, out) == [] and _streamed_lines(text) == out
    alone = "".join(map(entry, head[2:] + body))
    assert redact(alone) == alone and _streamed_lines(alone) == alone


def test_a_cut_key_glued_to_the_next_keys_begin_line_shows_neither_live():
    """`head -c` of one key and `cat` of another: the second BEGIN line stands on the first key's cut line."""
    (one, b1), (two, b2) = _made_key("pkcs8", seed=5), _made_key("pkcs8", seed=6)
    text = one[:one.index(b1[2]) + 40] + two + "done\n"
    out = redact(text)
    assert _shows(b1[:2] + [b1[2][:40]] + b2, out) == [] and out.count(PK_HEAD) == 2
    assert _streamed_lines(text) == out


def test_a_long_text_with_a_few_hits_costs_little_memory():
    """1 MiB of log lines with a stored key's cut start and a labelled value in it: the peak is the text read backwards,
    the pieces of the result and the result, 3 MiB and a little; 8 MiB leaves room."""
    import tracemalloc
    key = "Zq7" + _r(40)
    line = "2026-11-08T10:00:00+0000 host-01 app[7]: request done in 12 ms, all fine\n"
    text = line * ((1 << 20) // len(line)) + "cut " + key[:20] + " token=Zq7" + _r(20) + "\n"
    redact("warm up", (key,))    # the known value's forms are built once
    tracemalloc.start()
    try:
        out = redact(text, (key,))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert out.count(M) == 2 and peak < 8 << 20, peak


def test_a_key_with_no_begin_line_is_hidden_as_diff_lines_and_after_a_line_in_a_json_string():
    """Its first line marks it, behind a diff's `+` and behind the `\\n` that ends the line before it in a JSON string."""
    _, body = _made_key("pkcs8", seed=8)
    for text in ("".join("+" + line + "\n" for line in body), json.dumps({"out": "key follows\n" + "\n".join(body)})):
        assert _shows(body, redact(text)) == [], text[:20]


def test_a_key_encrypted_the_older_way_is_hidden_without_its_begin_line():
    """PKCS#8 under a PKCS#12 scheme, of a key as long as an RSA one: its first line holds that scheme's OID. The keys
    hk_keygen makes of this kind are all short, and start another way."""
    rng = _random.Random(9)
    der = bytes.fromhex("30820510" "301c" "060a2a864886f70d010c0103" "300e0408") + bytes(rng.randrange(256) for _ in range(1200))
    text = _base64.b64encode(der).decode()
    lines = [text[i:i + 64] for i in range(0, len(text), 64)]
    shown = redact("\n".join(lines))
    assert not [line for line in lines[:-1] if line in shown]


def test_a_key_folded_at_48_columns_behind_a_journals_prefix_is_hidden_whole():
    """An RSA-8192 key (about 6,500 characters of base64) in journal lines at KEY_LINE's width: more than twice the reach
    from either armour line, so each line carries the walk on."""
    body = _runs(136, 81, 48)
    text = PREFIXED_SHAPES["journal-host64"]("\n".join([PK_HEAD, *body, PK_TAIL]) + "\n")
    assert _shows(body, redact(text)) == []


def test_text_that_names_a_begin_line_keeps_its_words():
    for last in ("last deploy: 3e79b19fb11d9bf272d063182ef39cdb7162cc20", "image id 3E79B19FB11D9BF272D063182EF39CDB",
                 "the word internationalization", "sha256:" + "0123456789abcdef" * 4):
        notes = ("db-02\nbackup key: a file starting " + PK_HEAD + " in the backup folder\n"
                 "rotate it in March. ask Sam before a reboot.\n" + last)
        assert redact(notes) == notes and _streamed(notes, 9) == notes, last


def test_the_key_walk_costs_linear_time():
    """1 MiB of each: about 0.1 s of CPU here, so 3 s leaves room for a loaded host and fails a walk that reads on from
    each run or each armour line."""
    import time
    runs = _runs(16, 52, 63)
    for name, unit in (("runs", runs[0] + "\n"), ("BEGIN lines", PK_HEAD + "\n" + runs[1] + "\n"), ("END lines", runs[2] + PK_TAIL + "\n"),
                       ("cut armour", "-----BEGIN "), ("dashes", "-"), ("key starts", "MIIEvQ" + "IBADAN "), ("one case", "ABCDEF0123456789"),
                       ("words", "networkManager "), ("escapes", "\\n")):
        for text in (unit * ((1 << 20) // len(unit)), PK_HEAD + unit * ((1 << 20) // len(unit)) + PK_TAIL):
            start = time.process_time()
            scrub.key_spans(text)
            assert time.process_time() - start < 3, name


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


# ---- the pieces of a known value a cut leaves ----
_ALNUM = _string.ascii_letters + _string.digits


def _r(n, chars=_ALNUM, rng=_random.Random(7)):
    return "".join(rng.choice(chars) for _ in range(n))


def _shows_any(values, out, width):
    """Whether any `width` characters of a value are in `out`."""
    return [v for v in values if any(v[i:i + width] in out for i in range(len(v) - width + 1))]


def test_the_start_or_end_of_a_key_is_hidden_from_16_characters_on():
    """A whole run of a key's characters that starts or ends a known value (made up); a shorter one shows, and so does
    one with more output glued on, or one from the middle."""
    b64u = _ALNUM + "-_"
    keys = {"plain": "Zq7" + _r(40), "base64": "Zq7" + _r(39, _ALNUM + "+/") + "==", "anthropic": "sk-ant-" "api03-" + "Zq7" + _r(40, b64u),
            "openrouter": "sk-or-" "v1-" + _r(63, "0123456789abcdef") + "7", "google": "AI" "za" + "Ab3d_Ef6G_Hj8K_Mn0P_Qr2S_Tu4V_Wx6Y9",
            "uuid": "3f2b9c1e-7a4d-4e8b-9c1a-5d6e7f8a9b0c"}
    known = tuple(keys.values())
    for name, key in keys.items():
        assert scrub.key_shaped(key), name
        for n in range(16, len(key)):
            for before, after in ((" ", "..."), ("(", ")"), ('"', '"'), ("\n", "\n"), (" ", "…"), ("=", "\x1b[0m")):
                assert redact("cut" + before + key[:n].rstrip("=") + after + " end", known) == "cut" + before + "[redacted]" + after + " end", (name, n)
                assert redact("cut" + before + key[-n:] + after + " end", known) == "cut" + before + "[redacted]" + after + " end", (name, n)
        for text in ("cut " + key[:15] + "...", "..." + key[-15:].strip("="), key[:20] + "---", key[3:23] + " mid"):
            assert redact(text, known) == text, (name, text)


def test_names_and_what_every_key_of_a_vendor_shares_are_no_pieces():
    """What text says of a key without holding it stays readable (made-up values): a vendor's start, a variable's name, a
    host, a path, the word a password starts with, a hash's parameters, the armour of a key stored on one line."""
    rest = "Zq7" + _r(30)
    head = "-----BEGIN " "PRIVATE KEY-----"
    known = ("sk-ant-" "api03-" + rest, "sk-proj-" + rest, "github" "_pat_" + rest, "sk-madeup-" + rest, "OPENROUTER_API_KEY=" + rest,
             "nextcloud-admin-" + rest, "mydb.c9akciq32abc.us-east-1.rds.example.com", "git.example.com/myorg/service-2024abcdef12",
             "$argon2id$v=19$m=65536,t=3,p=4$" + _r(22) + "$" + _r(43), "7123456789:AA" + _r(33),
             head + "\\n" + rest + "\\n-----END " "PRIVATE KEY-----\\n")
    for text in ("startswith('sk-ant-" "api03-')", "`sk-proj-`", '"github" "_pat_"', "a key starts sk-madeup-, then 33 characters",
                 "error: OPENROUTER_API_KEY is not set", "nextcloud-admin logged in", "connect to rds.example.com",
                 "clone git.example.com/myorg", "the form is $argon2id$v=19$m=65536,t=3,p=4$",
                 "bot 7123456789: started", "grep -l '%s' -r ." % head):
        assert redact(text, known) == text


def _punctuated_keys():
    """Made-up keys that hold a `.`, `:`, `~` or `$`, at their vendors' lengths, the same in every run."""
    b64u, hexd, rng = _ALNUM + "-_", "0123456789abcdef", _random.Random(91)

    def r(n, chars=_ALNUM):
        return _r(n, chars, rng)
    return {"telegram": "7123456789:AA" + r(33, b64u), "sendgrid": "SG." + r(22, b64u) + "." + r(43, b64u),
            "fcm": "AA" "AA" + r(7, b64u) + ":APA" "91b" + r(134, b64u), "bcrypt": "$2b$12$" + r(53, _ALNUM + "./"),
            "sha512-crypt": "$6$rounds=656000$" + r(16) + "$" + r(86), "aq": "AQ." + "Zq7" + r(50, b64u),
            "jwt": "eyJ" + r(20, b64u) + ".eyJ" + r(20, b64u) + "." + r(20, b64u),
            "azure": r(3) + "8Q~" + r(30, _ALNUM + "_~-") + ".Abc",
            "discord": "MTA4" + r(20) + "." + r(6) + "." + r(26, b64u) + "7", "vault": "hvs." + r(89, b64u) + "7",
            "kubeadm": r(6, "abcdefghijklmnopqrstuvwxyz0123456789") + "." + r(14, hexd) + "a7",
            "atlassian-shaped": "Zq7" + r(60, b64u) + "~" + r(20)}


def test_a_cut_of_a_stored_key_is_hidden_whatever_its_characters():
    """A start or an end of 16 characters and more of each punctuated key, with text glued before a start and behind an end
    (the side that is not cut): no 16 of its characters show. A password hash's parameters are public, so its start
    counts from 16 characters past them."""
    keys = _punctuated_keys()
    known = tuple(keys.values())
    for name, key in keys.items():
        assert scrub.key_shaped(key), name
        public = {"bcrypt": len("$2b$12$"), "sha512-crypt": len("$6$rounds=656000$")}.get(name, 0)
        for n in range(scrub.PIECE_MIN, len(key)):
            texts = ["cut %s/start" % key[-n:], "(%s.log)" % key[-n:]]
            if n >= public + scrub.PIECE_MIN:
                texts += ["GET /bot%s HTTP" % key[:n], "x-id_%s..." % key[:n], "a%%3D%s\n" % key[:n], 'msg="%s"' % key[:n]]
            for text in texts:
                assert not _shows_any([key[public:]], redact(text, known), scrub.PIECE_MIN), (name, n, text[:8])
    # under 16, from the middle, and a cut side with more of a key's characters glued on: as they are
    tok = keys["telegram"]
    for text in ("cut " + tok[:15] + "...", "cut " + tok[3:40] + " x", "cut " + tok[:30] + "zzzz", "zzzz" + tok[-30:] + " x"):
        assert redact(text, known) == text, text


def test_a_cut_of_a_written_form_of_a_stored_key_is_hidden():
    """A cut of a key percent-encoded, or as PHP writes its `/`, is a cut of that form (made up). Door and stream."""
    rng = _random.Random(92)    # each key has a run of 14 letters and digits that holds both
    keys = tuple("Zq7" + _r(2, rng=rng) + "/+" + _r(12, rng=rng) + "4k" + _r(17, _ALNUM + "+/", rng) + "==" for _ in range(20))
    for key in keys:
        for form in (_urlparse.quote(key, safe=""), key.replace("/", "\\/")):
            for n in range(scrub.PIECE_MIN + 4, len(form), 5):
                for text in ("u=%s end" % form[:n], "u %s end" % form[-n:]):
                    out = redact(text, keys)
                    assert not _shows_any([form], out, scrub.PIECE_MIN + 4), (key[:5], n, text)
                    assert _streamed(text + "\n", 7, keys) == out + "\n"


def test_a_tail_piece_after_an_escaped_line_break_or_tab_is_hidden():
    """A cut that starts a line inside a JSON string or a repr (a CLI's --json, jq, a .jsonl log): the character before
    the piece is the `n` of `\\n`, a token character, so the piece's run seemed to go on and it showed (3,020 of 3,053
    tail cuts of made-up stored tokens). A real newline was always a boundary. Door and stream."""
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


# ---- the password-hash rule's forms, X's app bearer token and the bearer rule's `%` ----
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
            "nextcloud bcrypt": ("1|$2y$10$", s(53, c)),
            "argon2i": ("$argon2i$v=19$m=65536,t=3,p=4$", s(22, b) + "$" + s(43, b)),    # the argon2 command's default
            "argon2d": ("$argon2d$v=19$m=65536,t=3,p=4$", s(22, b) + "$" + s(43, b))}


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


def test_a_basic_login_whose_base64_holds_no_digit_is_hidden():
    """`curl -v` prints `Authorization: Basic` and the base64 of `user:password`; about 1 login in 30 has no digit there, which
    alone reads as a word. A text with a colon in it is a login; what stands after "basic" in prose is none, whether it is no
    base64 at all, or is and holds a colon's byte among bytes that are no text."""
    g = _random.Random(16)
    logins = [_base64.b64encode(("demo:" + "".join(g.choice(_string.ascii_letters) for _ in range(g.randrange(8, 16)))).encode())
              .decode() for _ in range(2000)]
    logins = [t for t in logins if not re.search("[0-9]", t)]
    assert len(logins) > 20 and {t[-2:].count("=") for t in logins} == {0, 1, 2}
    for t in logins:
        assert redact("> Authorization: Basic %s\r\n> Accept: */*" % t, ()) == "> Authorization: Basic [redacted]\r\n> Accept: */*"
    for prose in ("Basic understanding-of-things", "basic authentication/authorization", "basic configuration/PreToolUse"):
        assert redact(prose, ()) == prose
    assert b":" in scrub.strict_b64("configuration/PreToolUse")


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


# ---- terminal codes: the rules read the text with its codes out ----
def test_a_colour_splits_no_value_and_hides_no_start_of_one():
    """A known value, a token, a labelled value and a key with grep's highlight inside, or a colour or a character set's
    name right before (what `tput sgr0` ends with), the ESC raw or as JSON writes it: each is hidden from its first
    character to its last, the codes inside it too, and every other code stays. In the door and the stream."""
    pw, gh, hf = "Zq7" + _r(14), "gh" "p_" + _r(36), "hf" "_" + _r(34)
    for esc in ("\x1b", "\\u001b", "\\\\u001B"):
        on, off, reset = esc + "[01;31m" + esc + "[K", esc + "[m" + esc + "[K", esc + "(B" + esc + "[m"

        def lit(v):    # as `grep --color` prints it when it matches a letter or two of the value
            return v[:5] + on + v[5] + off + v[6:9] + on + v[9:11] + off + v[11:]
        for text in ("x {} y", "x " + reset + "{}" + reset + " y", "x " + on + "{}" + off + ": more"):
            for value in (KEY, gh, hf):
                for shown in (value, lit(value)):
                    t = text.format(shown) + "\n"
                    assert redact(t, (KEY,)) == text.format(M) + "\n" == _streamed(t, 7, (KEY,)), (value[:3], t)
        for label in ("password" + off + ": " + on, '{"password' + off + '": ' + on + '"', "--token " + on, "DB_PASS" + off + "=" + on):
            for shown in (pw, lit(pw)):
                assert redact(label + shown + reset + " end") == label + M + reset + " end", (label, shown == pw)
        key, body = _made_key("pkcs8")
        text = "".join(lit(line) + "\n" for line in key.splitlines())
        out = redact(text)
        assert out.count(M) == len(body) and _shows(body, scrub._without_codes(out)[0]) == [] and out == _streamed(text, 7)


# Codes of every kind the views take out: colour, cursor move, `tput sgr0`, save-cursor, reverse index, keypad mode,
# JSON's, a title, a link, the 8-bit CSI, and a colour spelled out
_EVERY_CODE = ("\x1b[0m", "\x1b[20G", "\x1b(B\x1b[m", "\x1b7", "\x1b8", "\x1bM", "\x1b[?1h\x1b=", "\\u001b[0m", "\x1b]0;title\x07",
               "\\u001b]0;title\\u0007", "\x1b]8;;https://h.example\x1b\\",
               "\x9b0m", "^[[0m", "\\x1b[33m", "\\e[31m", "\\033[1;33m")


def test_a_code_that_is_all_that_stands_between_a_word_and_a_key_glues_neither():
    """A token or a password whose rule refuses a letter before it, right behind a word with only a terminal code between;
    a cursor move where a space would be; and a key line of no armour after a coloured word. Door and stream."""
    toks = ["hf" "_" + _r(34), "xa" "i-" + _r(48), "r8" "_" + _r(36), "AQ." + _r(48), "sk" "_live_" + _r(28), "sk" "-" + _r(40),
            "AK" "IA" + _r(16, _string.ascii_uppercase + _string.digits), "Aa1" + _r(2) + "".join("-" + _r(5) for _ in range(4))]
    der = "MIIEvQ" + "IBADANBgkqhkiG9w0BAQEFAASC" + _runs(1, 35, 32)[0]
    for code in _EVERY_CODE:
        for secret in toks + [der]:
            text = "host01word" + code + secret + " end\n"
            out = redact(text)
            assert secret not in out and M in out and out == _streamed(text, 7), (code, secret[:4])
        pw = "Zq7" + _r(14)
        for text in ("password" + code + pw, "x password" + code + pw + " y"):
            assert pw not in redact(text), (code, text)
    pw, tok = "Zq7" + _r(14), "sk" "_live_" + _r(28)
    for text, secret in (("mysql -u x\x1b[10G-p" + pw + " db", pw), ("host\x1b[10Gpassword " + pw, pw), ("key\x1b[3C" + tok, tok),
                         ("token\x1b[20G" + "hf" "_" + _r(34), "hf_")):
        assert secret not in redact(text), text
    # a code after a key, and one before the word of the next: the edge is kept on both sides
    key = "AK" "IA" + _r(16, _string.ascii_uppercase + _string.digits)
    assert redact("x " + key + "\x1b[0mOK") == "x " + M + "\x1b[0mOK"


def test_a_code_inside_a_stored_value_or_a_link_hides_no_part_of_it():
    """A stored value with a title, a link, the 8-bit CSI or a spelled-out colour inside it, and a key in a link's address
    (made up)."""
    st = "Zq7" + _r(30)
    for code in _EVERY_CODE:
        for k in range(12, len(st) - 11, 3):
            out = redact("x " + st[:k] + code + st[k:] + " y", (st,))
            assert not _shows_any([st], out, 8) and out.startswith("x ") and out.endswith(" y"), (code, k)
    tok = "gh" "p_" + _r(36)
    link = "see \x1b]8;;https://h.example/?token=" + tok + "\x1b\\the log\x1b]8;;\x1b\\ now"
    out = redact(link)
    assert tok not in out and out.endswith("the log\x1b]8;;\x1b\\ now")
    assert tok not in redact(json.dumps(link))    # as a program's JSON writes the link


def test_terminal_codes_cost_linear_time():
    import time
    for unit in ("\x1b[0m", "\x1b[", "\x1b[0;", "\\", "\\u001b[", "\\u001b[0m", "\x1b[0mx", "\x1b]", "\x1b]8;;a", "\x1b]0;a\x07", "\\u001b]",
                 "^[[", "\\x1b[0;", "\x9b0;"):
        start = time.process_time()
        scrub._without_codes(unit * ((1 << 20) // len(unit)))
        assert time.process_time() - start < 3, unit    # 0.3 s at most here


# ---- real private keys, made for the test ----
import functools as _functools    # noqa: E402
import shutil as _shutil    # noqa: E402
import tempfile as _tempfile    # noqa: E402

import hk_keygen    # noqa: E402

# The types of throwaway keys these tests make (hk_keygen)
P1_TYPES = [t for t in hk_keygen.TYPES if t not in ("trad_rsa512", "trad_rsa768")]
STRICT_TYPES = [t for t in P1_TYPES if t not in ("pgp", "trad_rsa2048_enc")]    # those whose first line marks a key's start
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
    """The lines of which some w-character window is in out, its terminal codes removed."""
    out = _CODES.sub("", out)
    return [x for x in lines if any(x[i:i + w] in out for i in range(len(x) - w + 1))]


def _body(pem):    # a PEM's body lines: neither armour nor blank nor a `Name: value` header
    return [x for x in hk_keygen.split_lines(pem) if x and not x.startswith("----") and not re.match(r"[A-Za-z0-9-]+:", x)]


def _runs_of(key, width=80):
    """What of a key's lines, folded at `width`, the walk reads as runs: 12 characters or more with both cases. A key's short
    last line has one case once in some hundred keys, and then shows."""
    parts = [x[i:i + width] for x in hk_keygen.body_lines(key) for i in range(0, len(x), width)]
    return [x for x in parts if len(x) >= 12 and re.search("[a-z]", x) and re.search("[A-Z]", x)]


@pytest.mark.parametrize("t", P1_TYPES)
def test_a_whole_key_is_hidden_in_every_shape(t):
    """3 keys of type t in the 17 shapes, each as is, with CRLF, and inside one and two JSON layers: no body line
    shows."""
    _ready()
    shapes, missed = hk_keygen.shapes(), []
    for i, key in enumerate(_p1_keys(t)):
        lines = _runs_of(key)
        for sn, sf in shapes.items():
            shaped = sf(key)
            missed += [(i, sn, vn, key) for vn, vf in hk_keygen.VARIANTS.items()
                       if _shown_lines(redact(vf(shaped)), lines)]
    assert not missed, _failed(missed)


@pytest.mark.parametrize("t", P1_TYPES)
def test_a_key_cut_short_or_folded_narrower_shows_no_line(t):
    """In a log: with no END line, with no BEGIN line, its last four lines alone, and every line cut or folded by another
    tool (hk_keygen.NARROW)."""
    _ready()
    rnd, missed = _random.Random(P1_TYPES.index(t)), []
    for i, key in enumerate(_p1_keys(t)):
        ends = hk_keygen.split_lines(key, True)
        for what, text in (("no END line", hk_keygen.no_end(key)), ("no BEGIN line", "".join(ends[1:])), ("tail -4", "".join(ends[-4:]))):
            before, after = hk_keygen.journal_text(rnd, 1500), hk_keygen.journal_text(rnd, 1500)
            out = redact(before + text + after)
            if _shown_lines(out, _runs_of(key)) or not (out.startswith(before) and out.endswith(after)):
                missed.append((what, i, key))
        for name, narrow in hk_keygen.NARROW.items():    # each run whole: a fold can leave a one-case end that another run holds too
            out = redact(narrow(key))
            missed += [(name, i, key)] * any(x in out for x in _runs_of(key, 40 if name == "plain-fold40" else 56 if "fold" in name else 80))
    assert not missed, _failed(missed)


@pytest.mark.parametrize("t", P1_TYPES)
def test_a_whole_key_streamed_a_line_at_a_time_is_the_stored_copy(t):
    """The live stream of a key with its BEGIN line, a line per call as the runner feeds it, is redact() of the whole
    text in every shape of hk_keygen.shapes() and in journalctl's four forms at their largest real entries
    (hk_keygen.LARGEST_JSON), as is and with CRLF. The traditional encrypted key too: its headers put the first body line
    four entries behind the BEGIN line, and its DEK-Info line carries the reach there."""
    _ready()
    shapes, missed = dict(hk_keygen.shapes(), **{n + " (largest)": f for n, f in hk_keygen.JOURNAL_LARGEST.items()}), []
    for i, key in enumerate(_p1_keys(t)[:2]):
        for sn, sf in shapes.items():
            for vn in ("as-is", "crlf"):
                text = "before line\n" + hk_keygen.VARIANTS[vn](sf(key)) + "after line\n"
                if _streamed_lines(text) != redact(text):
                    missed.append((i, sn, vn, key))
    assert not missed, _failed(missed)


def _streamed_lines(text):
    from hkcore import web
    door, out = web._LineDoor(lambda: ()), []
    for line in text.splitlines(keepends=True):
        out += door.feed(line)
    return "".join(out + door.end())


def test_a_key_with_no_armour_and_the_small_encrypted_ones_are_hidden(tmp_path):
    """With no armour, a DER or OpenSSH key's body lines and its body on one line, each among text, and the small encrypted
    PKCS#8 keys both ways: nothing shows."""
    _ready()
    small = hk_keygen.small_encrypted(tmp_path / "small")
    assert len(small) == 9, sorted(small)
    missed = []
    for t, key in [(t, k) for t in STRICT_TYPES for k in _p1_keys(t)] + list(small.items()):
        lines = _runs_of(key)
        for what, text in (("headless", "$ sed 1d key\n" + "\n".join(_body(key)) + "\n$ done\n"),
                           ("crlf", "$ sed 1d key\r\n" + "\r\n".join(_body(key)) + "\r\n$ done\r\n"),
                           ("json", json.dumps({"output": "\n".join(_body(key)) + "\n"}))):
            if _shown_lines(redact(text), lines):
                missed.append((what, t, key))
        one = hk_keygen.one_line(key)
        missed += [("one line alone", t, x[:2], key) for x in ("KEY=" + one + "\n", "x " + one + " y", one)
                   if _shown_lines(redact(x), [one])]
        missed += [("one line, cut", t, n, key) for n in (len(one) // 3, len(one) - 5)    # `base64 -w0 key | head -c`
                   if _shown_lines(redact("KEY=" + one[:n] + " done"), [one[:n]])]
    assert not missed, _failed(missed)


def test_public_material_is_never_hidden(tmp_path):
    """Public material (SPKI of RSA, EC, Ed25519, Ed448, X25519, X448; a PKCS#1 public key; certificates, a CSR, CRLs,
    PKCS#7; an ssh public line and its RFC 4716 form) as it is, with no armour, as one line and alone: the door hides
    nothing. 20,000 random 80-character base64 runs alone: none starts as a key does."""
    _ready()
    hit = []
    for name, text in hk_keygen.public_material(tmp_path / "public").items():
        lines = [text.split()[1]] if name == "ssh-public" else _body(text)
        one = "".join(lines)
        for what, x in (("as is", text), ("first line", "x\n" + "\n".join(lines) + "\ny\n"), ("one line", "x " + one + " y"),
                        ("alone", one)):
            if scrub._spans(x, ())[0]:
                hit.append((name, what))
    g = _random.Random(34)
    runs = ["".join(g.choice(_string.ascii_letters + _string.digits + "+/") for _ in range(80)) for _ in range(20_000)]
    assert not hit and not [x for x in runs if scrub.key_spans(x)[0]], hit


def test_the_stderr_door_hides_what_a_flush_sends():
    import io
    out = io.StringIO()
    door = scrub.StderrDoor(out, lambda: (KEY,))
    door.write("no line feed yet: " + KEY)
    assert out.getvalue() == ""
    door.flush()
    assert out.getvalue() == "no line feed yet: [redacted]"


def test_the_stderr_door_keeps_the_last_known_set_when_it_cant_be_read():
    import io
    sets = [(KEY,)]
    out = io.StringIO()
    door = scrub.StderrDoor(out, lambda: sets.pop())
    door.write("first " + KEY + "\n")
    door.write("then " + KEY + "\n")    # the set raises IndexError now
    door.write("and " + KEY)
    door.flush()
    assert out.getvalue() == "first [redacted]\nthen [redacted]\nand [redacted]"


def test_the_stderr_door_asks_for_the_known_values_at_every_line_and_sends_nothing_twice():
    """A thread that has logged once would show every key file added or changed after that, until a restart."""
    import io
    known, out = [KEY], io.StringIO()
    door = scrub.StderrDoor(out, lambda: tuple(known))
    door.write("first " + KEY + "\n")
    known.append(OTHER)
    door.write("then " + OTHER + "\npart")
    door.flush()
    door.write(" of a line\n")
    assert out.getvalue() == "first [redacted]\nthen [redacted]\npart of a line\n"

"""secret_paths: the exact values in the operator's key files join Config.secrets(), so every redaction point (pushes,
the digest, stored lines, everything the triage model is sent) takes them out, and nothing read is ever logged."""
import json
import os
import random
import re
import string
import time
import urllib.parse

import pytest

import hk_keygen
from hk_testlib import FakeEngine, FakeNtfy, FakeRun
from hkcore import scrub, secretfiles
from hkcore.cases import CaseBook
from hkcore.config import Config, Host, load_config
from hkcore.llm import LLM
from hkcore.notify import Notifier
from hkcore.secretfiles import MIN_CHARS, SecretFiles, values_of
from hkcore.store import Store
from hkcore.triage import Triage
from hk_secret_corpus import FILES, LOGS, SECRETS
from test_hk_triage import TOOLS, W_HOSTS

NOW = 1793520000.0
TOKEN = "hk-test-token-9f3K2mQ7xLpZ"
PEM_LINES = ["b3BlbnNzaC1r" + "ZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW",
             "QyNTUxOQAAACBt3nX0Vf1q2wErTyUiOpAsDfGhJkLzXcVbNm0987654321AbCdEfGhIjKl"]
PEM = "-----BEGIN OPENSSH " "PRIVATE KEY-----\n%s\n-----END OPENSSH " "PRIVATE KEY-----\n" % "\n".join(PEM_LINES)
OPEN_MISSES = {"docker auth base64 user:pass (8)", "yaml secrets: / db: hunterhunter (section only)",
               "toml [passwords] forgejo = Summer2024! (section only)", "plain name, human pw (known limitation)"}
KV_SECRET = "Plain7Words-Here"
JSON_ID = "client-0042abcdef99"
JSON_KEY_LINE = "MIIEvQ" + "IBADANBgkqhkiG9w0BAQEFAASC"
OUTSIDE = "OUTSIDE-VALUE-123456"
VALUES = [TOKEN, *PEM_LINES, KV_SECRET, JSON_ID, JSON_KEY_LINE]


@pytest.fixture
def keys(tmp_path):
    d = tmp_path / "keys"
    (d / "sub").mkdir(parents=True)
    (d / "token").write_text(TOKEN + "\n")
    (d / "sub" / "id_ed25519").write_text(PEM)
    (d / "app.env").write_text("username = alice\napi_secret = '%s'\nport: 8443\nlabel = default\n" % KV_SECRET)
    (d / "sa.json").write_text(json.dumps({"client": {"id": JSON_ID, "private_key": "-----BEGIN " "PRIVATE KEY-----\n%s\n"
                                                       "-----END " "PRIVATE KEY-----\n" % JSON_KEY_LINE}, "n": 3}))
    (tmp_path / "outside.txt").write_text(OUTSIDE + "\n")
    os.symlink(tmp_path / "outside.txt", d / "link")    # out of the tree: followed, it is the operator's link
    os.symlink(tmp_path, d / "sub" / "up")    # up to the folder that holds this one: a loop, walked once
    (d / "blob.bin").write_bytes(b"\xff\xfe\x00\x81" + TOKEN.encode())    # not text: named, never quoted
    return d


def config_for(keys, **kw):
    return Config(page_url="https://page/", timezone="UTC", triage_url="http://m:1/v1", triage_key="gk-1",
                  secret_paths=(str(keys),), **kw)


def assert_none_in(text, values=VALUES):
    for v in values:
        assert v not in text, v


def test_values_of_takes_keys_by_shape_in_any_format_and_lines_whole():
    assert values_of("  %s  \n\n" % TOKEN) == [TOKEN]    # a one-line file counts whole, whatever it is
    found = values_of("export API_TOKEN=\"%s\"\n" % KV_SECRET)
    assert KV_SECRET in found and 'export API_TOKEN="%s"' % KV_SECRET in found    # the value after a name, and the line
    assert KV_SECRET in values_of("api_secret: '%s'," % KV_SECRET)
    found = values_of(json.dumps({"a": [{"b": "x\n" + JSON_KEY_LINE + "\n"}], "id": JSON_ID, "n": 12345678}))
    assert JSON_KEY_LINE in found and JSON_ID in found    # key-shaped runs, even with an escaped \n around them
    assert "12345678" not in found    # a number under a plain name
    assert values_of("default\ntrue\nalice\nport: 8443") == ["port: 8443"]    # labels under MIN_CHARS are left alone
    assert values_of("{not json") == ["{not json"]
    assert values_of("# a comment of some length\n; another one here\n// and a third one\n[a-section-name]\n"
                     "[[a.table]]\nsome_name:\n") == []    # comments and headers are no values (and the file has >1 line)
    assert KEY32[:24] in values_of("x = https://h.example/services/T0AAAA/B0BBBB/%s\nmore\n" % KEY32[:24])    # a part of a run


def test_the_values_join_secrets_and_a_symlink_is_followed(keys, capsys):
    c = config_for(keys)
    found = c.secrets()
    assert found[0] == "gk-1" and all(v in found for v in VALUES)
    assert OUTSIDE in found    # through `link`; `sub/up` loops back up to a folder already walked, and ends
    assert all(len(v) >= MIN_CHARS for v in found[1:]) and "default" not in found and "alice" not in found
    err = capsys.readouterr().err
    assert err == "housekeepd: secret_paths: %s: not text (1 file)\n" % keys    # named once, never quoted
    assert c.secrets() == found and capsys.readouterr().err == ""    # said once, not on every call


def test_a_key_file_added_or_changed_after_start_counts_without_a_restart(keys, capsys):
    c = config_for(keys)
    later = "added-later-Zk81vQ4w"
    assert later not in c.secrets()
    (keys / "sub" / "new.key").write_text(later + "\n")
    assert later in c.secrets() and scrub.redact("x %s y" % later, c.secrets()) == "x [redacted] y"
    (keys / "token").write_text("rotated-Token-77aa11\n")
    assert "rotated-Token-77aa11" in c.secrets() and TOKEN not in c.secrets()
    assert_none_in(capsys.readouterr().err, VALUES + [later])


def test_a_key_file_that_could_not_be_read_once_is_read_at_the_next_call(keys, monkeypatch):
    """A read that fails for a moment (the daemon out of file descriptors) is one stderr line, and the file is asked again
    at the next call; the others are read once."""
    real, asked, full = secretfiles._read, [], [str(keys / "token")]

    def read(path):
        asked.append(path)
        if path in full:
            raise OSError(24, "Too many open files")
        return real(path)
    monkeypatch.setattr(secretfiles, "_read", read)
    said = []
    files = SecretFiles([str(keys)], log=said.append)
    first = files.values()
    assert TOKEN not in first and KV_SECRET in first
    assert (str(keys / "token"), "Too many open files") in files.problems and len(said) == 2    # and the binary file's
    seen = files.files
    full.clear()
    del asked[:]
    assert TOKEN in files.values() and asked == [str(keys / "token")] and files.files == seen + 1
    del asked[:]
    assert TOKEN in files.values() and asked == [] and len(said) == 2


def test_a_short_common_word_is_left_alone(keys):
    known = config_for(keys).secrets()
    assert scrub.redact("label default for alice on port 8443", known) == "label default for alice on port 8443"


KEY32 = "q7Zr2mXv9LpT4wNc8YbH3sKd6FgJ1aUe"    # made up


def test_a_cut_piece_of_a_key_file_value_is_redacted_too(keys):
    known = config_for(keys).secrets()
    line = PEM_LINES[0]
    assert scrub.redact("head %s" % line[:20], known) == "head [redacted]"    # cut at the end
    assert scrub.redact("%s… more" % TOKEN[:16], known) == "[redacted]… more"
    assert scrub.redact("%s tail" % line[-30:], known) == "[redacted] tail"    # cut at the start
    assert scrub.redact('"%s"' % JSON_ID[:16], known) == '"[redacted]"'
    assert scrub.redact(TOKEN[:15], known) == TOKEN[:15]    # under PIECE_MIN


# -- what a mixed folder of key files must not wipe from the logs --------------------------------------------------

MIXED = {
    "db.env": "# database for the app\nDB_HOST=localhost\nDB_USER=postgres\nDB_PASSWORD=Pw7xKq2LmZ9vTb4n\nDB_NAME=appdata\n"
              "BIND=127.0.0.1\n",
    "aws": "[default]\naws_access_key_id = AKIA" "EXAMPLE0000FAKE\naws_secret_access_key = wJalrFAKEXutnFEMI7K7MDENGbPxRfiCY\n",
    "frpc.toml": 'serverAddr = "relay.example.net"\nserverPort = 7000\nauth.token = "tkn-Hq83LmvZ0pRx"\n\n[[proxies]]\n'
                 'name = "webapp-web"\ntype = "tcp"\nlocalIP = "127.0.0.1"\nlocalPort = 8080\n',
    "sa.json": '{\n  "type": "service_account",\n  "project_id": "my-project-123",\n'
               '  "private_key_id": "0123456789abcdef0123456789abcdef01234567",\n'
               '  "client_email": "bot@my-project-123.iam.example.com",\n'
               '  "token_uri": "https://oauth2.api.example.com/token",\n  "universe_domain": "api.example.com"\n}\n',
    "openrouter.env": "OPENROUTER_API_KEY=orkey-Zx81QwErTy55\n",
    "myapp.toml": '[server]\nlisten = "0.0.0.0:9001"\nmodel = "gemini-2.5-flash"\nbase_url = "https://router.example.com/api/v1"\n'
                  'api_key = "mgkey-Lp90UiOkJh33"\n',
    "netrc": "machine example.org login alice password hunter2hunter\n",
}
MIXED_SECRETS = ["Pw7xKq2LmZ9vTb4n", "AKIA" "EXAMPLE0000FAKE", "wJalrFAKEXutnFEMI7K7MDENGbPxRfiCY", "tkn-Hq83LmvZ0pRx",
                 "0123456789abcdef0123456789abcdef01234567", "orkey-Zx81QwErTy55", "mgkey-Lp90UiOkJh33",
                 "hunter2hunter"]
MIXED_LOGS = [
    "postgresql.service: Main process exited, code=exited, status=1/FAILURE",
    'connection to server at "localhost" (127.0.0.1), port 5432 failed: Connection refused',
    "nginx: upstream 127.0.0.1:8080 timed out",
    "google.auth: refresh failed for storage.api.example.com: 503",
    "frpc: login to server failed: dial tcp relay.example.net:7001: i/o timeout",
    "error: OPENROUTER_API_KEY is not set",
    "warning: key OPENROUTER_API_KEY expired",
    "myapp: router.example.com returned 429 for model flash, listening on 0.0.0.0",
    "proxy [webapp-web] start error: port already used",
    "Unit appdata-sync.service failed; user postgres, host localhost",
]


def test_a_mixed_folder_redacts_every_secret_and_keeps_the_words_a_log_needs(tmp_path):
    for name, text in MIXED.items():
        (tmp_path / name).write_text(text)
    known = SecretFiles([str(tmp_path)], log=lambda line: None).values()
    for secret in MIXED_SECRETS:
        assert scrub.redact("login with %s now" % secret, known) == "login with [redacted] now", secret
        assert secret in known
    # Not pinned: a value that holds a digit (`gemini-2.5-flash`, a URL ending /v1, `us-east-1`) passes the token test.
    for line in MIXED_LOGS:
        assert scrub.redact(line, known) == line, line
    # the lines of the files themselves are still known whole
    assert "DB_PASSWORD=Pw7xKq2LmZ9vTb4n" in known and "DB_HOST=localhost" in known


def test_known_limitation_what_the_rule_still_misses(tmp_path):
    """A known limitation, approved 2026-11-07 (docs/limitations.md). The rule judges a value by its shape
    and by the name right before it, so these pass as bare values (only the exact line is known): a password marked
    only by its section or its parent (`[passwords]` then `forgejo = ...`, YAML `secrets:` then `  db: ...`, JSON
    `{"passwords": {"db": ...}}`), and a value that is not key-shaped under a plain name (`note = P@ssw0rd-2024`).
    Keeping this test makes the misses visible: a change to the rule that catches one flips it."""
    files = {"api.toml": '[passwords]\nforgejo = "Summer2024!"\n', "app.yaml": "secrets:\n  db: hunterhunter\n",
             "app.json": '{"passwords": {"db": "hunterhunter2"}}\n', "misc.conf": "note = P@ssw0rd-2024\nother = 1\n"}
    for name, text in files.items():
        (tmp_path / name).write_text(text)
    known = SecretFiles([str(tmp_path)], log=lambda line: None).values()
    for bare in ("Summer2024!", "hunterhunter", "hunterhunter2", "P@ssw0rd-2024"):
        assert scrub.redact("connect %s failed" % bare, known) == "connect %s failed" % bare, bare
    assert scrub.redact("saw note = P@ssw0rd-2024", known) == "saw [redacted]"    # the exact line is still known


def test_key_shaped_is_one_rule_with_names_and_keys_on_each_side():
    for key in (KEY32, "3f2b9c1e-7a4d-4e8b-9c1a-5d6e7f8a9b0c", "AKIA" "IOSFODNN7EXAMPL2", "sk-or-" "v1-0000fakefakefakefake3333",
                "dGhpcyBpcyBhIG1hZGUgdXAgdmFsdWUgMTIz==", "0123456789abcdef0123456789abcdef"):
        assert scrub.key_shaped(key), key
    for name in ("claude-sonnet-4-5-20250929", "Qwen3-Coder-30B-A3B-Instruct-GGUF", "us-east-1", "my-gcp-project-123456",
                 "/var/lib/postgresql/16/main", "/srv/backups1", "gemini-2.5-flash", "https://router.example.com/api/v1",
                 "hunterhunter", "Summer2024", "P@ssw0rd-2024", "gpt-4.1-mini-2025-04-14", "projects/my-proj-42/locations/us-central1",
                 "mydb.c9akciq32abc.us-east-1.rds.example.com", "git.example.com/myorg/service-2024abcdef12",
                 "backup-2024-11-08T0300abc.tar.gz", "shop2024abcdef12.xn--" "p1ai", "mystorageacct2024.blob.core.example.net."):
        assert not scrub.key_shaped(name), name
    assert scrub.key_shaped("postgresql16-server")    # the one measured name that has such a run


def test_names_and_paths_stay_readable_and_a_key_under_a_plain_name_is_still_redacted(tmp_path):
    (tmp_path / "models.toml").write_text(
        'model = "claude-sonnet-4-5-20250929"\nlocal = "Qwen3-Coder-30B-A3B-Instruct-GGUF"\n'
        'region = "us-east-1"\nproject = "my-gcp-project-123456"\ndata_dir = "/var/lib/postgresql/16/main"\n'
        'backups = "/srv/backups1"\nopenrouter = "sk-or-' 'v1-0000fakefakefakefake3333"\n')
    known = SecretFiles([str(tmp_path)], log=lambda line: None).values()
    for log in ("model claude-sonnet-4-5-20250929 returned 429", "loaded Qwen3-Coder-30B-A3B-Instruct-GGUF",
                "region us-east-1", "project my-gcp-project-123456", "/var/lib/postgresql/16/main is full",
                "/srv/backups1", "using claude-sonnet for the look", "loaded Qwen3-Coder in 4 s"):
        assert scrub.redact(log, known) == log, log
    assert scrub.redact("auth sk-or-" "v1-0000fakefakefakefake3333 refused", known) == "auth [redacted] refused"
    assert scrub.redact("cut sk-or-" "v1-0000fakefake...", known) == "cut [redacted]..."


def test_a_name_that_marks_a_secret_gives_its_value_and_not_an_address_a_path_a_placeholder_or_a_time():
    text = ("smtp_password = Mail-Pass-2024!\nPGPASSWORD=Pg-Pass-2024!\nclient_secret = Summer2024!xyz\n"
            "auth.token = correcthorsebattery\nkey_passphrase = \"correct horse battery staple\"\n"
            'flow: {port: 5432, password: "plain flow pass"}\n{"port": 5432, "password": "plainjsonvalue"}\n')
    found = values_of(text)
    for v in ("Mail-Pass-2024!", "Pg-Pass-2024!", "Summer2024!xyz", "correcthorsebattery", "correct horse battery staple",
              "plain flow pass", "plainjsonvalue"):
        assert v in found, v
    nots = values_of("token_expiry: 1793520000\nauth_method = password\napi_key = https://example.org/v1/thing\n"
                     "token_file = /etc/app/token.file\nsecret = ${SECRET_FROM_ENV}\npassword = <your password>\n"
                     "password = xxxxxxxxxxxx\ndatabase: timeout\nsecret = ~/keys/thing\n")
    for v in ("1793520000", "password", "https://example.org/v1/thing", "/etc/app/token.file", "${SECRET_FROM_ENV}",
              "<your password>", "xxxxxxxxxxxx", "timeout", "~/keys/thing"):
        assert v not in nots, v
    ports = values_of("token_url = https://auth.example.com:8443/oauth/token\nvault_token_addr = http://127.0.0.1:8200\n")
    assert "https://auth.example.com:8443/oauth/token" not in ports and "http://127.0.0.1:8200" not in ports
    for line in ("POST https://auth.example.com:8443/oauth/token 401", "vault: dial http://127.0.0.1:8200 refused"):
        assert scrub.redact(line, tuple(ports)) == line    # a URL with a port is an address, not a secret
    assert "https://alice:Summer2024!@host.example:8443" in values_of("token_url = https://alice:Summer2024!@host.example:8443\n")
    assert "1793520000" in values_of("pin_code: 1793520000\n")    # a digits-only value counts under a password name
    assert "/Summer2024!x" in values_of("password = /Summer2024!x\n")    # a password that merely starts with `/` counts


WORDS = "correct" + "horse"    # of plain words: no key's shape, which another rule finds anywhere


@pytest.mark.parametrize("line, value", [
    ("db: {user: app, pass" "word: %s}", WORDS), ("db: {pass" "word: %s, user: app}", WORDS),    # flow YAML: up to a `,` or `}`
    ("pass" "word: %s", "horse, battery}staple"),    # and the rest of the line, for a password that holds one
    ("'dbpass" "word' => '%s',", WORDS), ("pass" "word => %s", WORDS), ("pass" "word := %s", WORDS),    # PHP; Go and make
    ("1pass" "word_token = %s", WORDS), ("tool --pass" "word=%s", WORDS),    # a name after a digit or a dash
    ('pass' 'word = "%s"', "correct" + '\\"' + "horse")])
def test_the_value_after_a_name_is_known_alone_in_each_way_a_file_writes_it(line, value):
    """Known only with its line, it shows in `login failed for %s`."""
    assert value in values_of("[db]\n" + line % value + "\nother = x\n")


@pytest.mark.parametrize("name", ["pass", "db_pwd", "db.pw", "dbPass", "card-pin", "PGPASSWORD", "passwd", "passphrase", "passcode"])
def test_digits_alone_are_a_value_under_every_name_of_the_password_family(name):
    """Under any other name a number is a time or a size."""
    digits = "17935" + "20000"
    assert digits in values_of("[a]\n%s = %s\n" % (name, digits)) and digits not in values_of("[a]\ntoken_ttl = %s\n" % digits)


def test_a_password_of_the_shortest_length_is_known_and_the_word_password_is_none():
    """A sample file's `password = password` would wipe that word from every log."""
    shortest = "hunter" + "2!"
    assert len(shortest) == MIN_CHARS and shortest in values_of("[a]\npass" "word = %s\n" % shortest)
    assert values_of(shortest + "\n") == [shortest]
    assert "password" not in values_of("[a]\npass" "word = password\n")


@pytest.mark.parametrize("line", ["#" + WORDS, "[" + WORDS + "]", "//" + WORDS])
def test_the_one_line_of_a_file_is_its_value_even_when_it_reads_as_a_header(line):
    """A file that holds a passphrase and nothing else."""
    assert values_of(line + "\n") == [line] and values_of(line + "\nother = x\n") == ["other = x"]


def test_netrc_words_count_only_on_a_line_made_of_netrcs_own_words_and_pgpass_counts_its_last_field():
    found = values_of("the backup zip is password protected\nmachine example.org login alice password netrcsecret1\n"
                      "default login anon password anonsecret1\n")
    assert "protected" not in found and {"netrcsecret1", "anonsecret1"} <= set(found)
    found = values_of("host.example:5432:appdb:alice:pgpassword99\n*:*:*:alice:wildcardpw1\n")
    assert {"pgpassword99", "wildcardpw1"} <= set(found)
    for more in ("login a account b", "port 21 login a"):    # netrc's other words are no end of its line
        assert WORDS in values_of("machine h.example %s pass" "word %s\ndefault login c\n" % (more, WORDS))


def test_a_pgpass_password_with_escapes_is_stored_as_the_client_sends_it():
    """A .pgpass field writes `:` and `\\` behind a backslash, and libpq reads `\\x` as `x`. The password is stored as
    the file writes it and as libpq reads it, so `PGPASSWORD=...` and a connection string hide it whole (stored only
    escaped, the part from its first escape on showed). Made up, built from pieces."""
    pw = "Hunter2" + ":" + "Sail" + "\\" + "boat9"
    escaped = pw.replace("\\", "\\\\").replace(":", "\\:")
    values = values_of("db.example:5432:app:alice:" + escaped + "\n")
    assert escaped in values and pw in values
    for text in ("PGPASSWORD=" + pw, "export PGPASSWORD='" + pw + "'",
                 "postgresql://alice:" + urllib.parse.quote(pw, safe="") + "@db.example:5432/app"):
        shown = scrub.redact(text, values)
        assert not any(part in shown for part in ("Hunter2", "Sail", "boat9")), shown


def test_the_corpus_logs_stay_readable_and_every_corpus_secret_is_redacted_whole_and_cut(monkeypatch):
    """31 made-up files, 39 made-up secrets, 38 made-up log lines (hk_secret_corpus.py), judged on the real code."""
    known = tuple(dict.fromkeys(v for text in FILES.values() for v in values_of(text)))
    patterns = scrub._TOKENS, scrub._VALUES

    def known_only(text):    # the real pipeline with the known values and their cut pieces alone, no patterns
        monkeypatch.setattr(scrub, "_TOKENS", [])
        monkeypatch.setattr(scrub, "_VALUES", [])
        try:
            return scrub.redact(text, known)
        finally:
            scrub._TOKENS, scrub._VALUES = patterns
    wiped = [line for line in LOGS if scrub.redact(line, known) != scrub.redact(line, ())]
    assert wiped == ["PGHOST=db.internal not reachable"]    # the exact line of a file the operator keeps, the one cost
    missed = {label for label, secret in SECRETS.items() if secret in known_only("value %s seen" % secret)}
    assert missed == OPEN_MISSES    # the known limitation: see test_known_limitation_what_the_rule_still_misses
    for label, secret in SECRETS.items():
        head = secret[:max(16, len(secret) * 2 // 3)]
        if scrub.key_shaped(secret) and len(secret) > 16 and label not in missed:
            assert head not in known_only("cut %s..." % head), label    # a cut piece goes too
    assert [v for v in known if len(v) < MIN_CHARS] == []


def test_a_pass_store_of_binary_files_gives_one_note_with_a_count_and_one_stderr_line(tmp_path):
    d = tmp_path / "store"
    (d / ".git").mkdir(parents=True)
    for n in range(40):
        (d / ".git" / ("obj%d" % n)).write_bytes(b"\x00\x01binary%d" % n)
    (d / "key.txt").write_text("a-normal-key-value-1\n")
    said = []
    files = SecretFiles([str(d)], log=said.append)
    assert files.values() == ("a-normal-key-value-1",)
    assert files.problems == [(str(d), "not text (40 files)")] and said == ["secret_paths: %s: not text (40 files)" % d]
    assert files.files == 1
    files.values()
    assert len(said) == 1    # said once until it changes


def test_the_start_line_counts_the_files_and_never_names_a_value(keys):
    import importlib.machinery, importlib.util
    from hk_testlib import HK
    loader = importlib.machinery.SourceFileLoader("hk_bin_housekeepd", str(HK / "bin" / "housekeepd"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    line = module.secrets_line(config_for(keys))
    assert line.startswith("secret paths: %s (" % keys) and line.endswith(" files, %d known secrets in all)" % len(config_for(keys).secrets()))
    assert "(6 files," in line    # token, id_ed25519, app.env, sa.json, and outside.txt twice (by `link` and by `sub/up`)
    assert_none_in(line)
    assert module.secrets_line(Config()) == "secret paths: none"


def test_a_symlinked_file_and_a_symlinked_folder_in_the_folder_are_read_and_a_loop_ends(tmp_path):
    outside = tmp_path / "outside"
    (outside / "deep").mkdir(parents=True)
    (outside / "deep" / "k.txt").write_text("deep-folder-secret-1\n")
    (outside / "f.txt").write_text("linked-file-secret-2\n")
    d = tmp_path / "keys"
    d.mkdir()
    os.symlink(outside / "f.txt", d / "file-link")
    os.symlink(outside, d / "folder-link")
    os.symlink(d, outside / "deep" / "back")    # keys -> outside -> deep -> keys: a loop
    os.symlink(d / "nowhere", d / "dangling")
    files = SecretFiles([str(d)], log=lambda line: None)
    assert set(files.values()) == {"deep-folder-secret-1", "linked-file-secret-2"}
    assert files.problems == [(str(d / "dangling"), "No such file or directory")]
    assert SecretFiles([str(d / "folder-link")], log=lambda line: None).values()    # a named link is followed too


def test_encoding_a_latin1_line_and_a_bom_file_still_give_their_values_and_a_nul_byte_is_not_text(tmp_path):
    d = tmp_path / "k"
    d.mkdir()
    (d / "latin1").write_bytes(b"first-good-value-11\ncaf\xe9-bad-line-22\nsecond-good-value-33\n")
    (d / "bom.env").write_bytes(b"\xef\xbb\xbfAPI_TOKEN=bom-token-value-44\n")
    (d / "wide").write_bytes("utf16-value-55".encode("utf-16"))    # NUL bytes
    said = []
    files = SecretFiles([str(d)], log=said.append)
    found = files.values()
    assert {"first-good-value-11", "second-good-value-33", "bom-token-value-44"} <= set(found)
    assert "API_TOKEN=bom-token-value-44" in found    # the BOM is not part of the first key
    assert files.problems == [(str(d), "not text (1 file)")]
    assert said == ["secret_paths: %s: not text (1 file)" % d]


def test_load_config_reads_secret_paths_tolerantly_and_a_missing_one_does_not_stop_the_start(keys, tmp_path, monkeypatch):
    f = tmp_path / "housekeepd.toml"
    f.write_text('secret_paths = ["%s/"]\n' % keys)
    assert load_config(f).secret_paths == (str(keys),)
    f.write_text('Secret-Paths = "%s, %s"\nsecret_files = ["%s"]\n' % (keys, keys / "token", keys))
    assert load_config(f).secret_paths == (str(keys), str(keys / "token"))
    monkeypatch.setenv("HOME", str(tmp_path))
    f.write_text('secret_paths = "~/keys"\n')
    assert load_config(f).secret_paths == (str(keys),)
    assert load_config(None).secret_paths == () and Config().secrets() == ()
    for value, words in (('"keys"', "expected an absolute path"), ('"%s/*"' % keys, "no wildcard"),
                         ("3", "expected a list of strings")):
        f.write_text("secret_paths = %s\n" % value)
        with pytest.raises(ValueError, match="secret_paths: .*%s" % words.replace("*", r"\*")):
            load_config(f)
    f.write_text('secret_paths = ["%s/nope"]\n' % keys)    # missing: the daemon starts, and the card says so
    c = load_config(f)
    assert c.secret_paths == (str(keys / "nope"),) and c.secrets() == ()
    assert c.secret_problems() == [{"path": str(keys / "nope"), "reason": "No such file or directory"}]
    (keys / "nope").write_text(KEY32 + "\n")    # and it counts as soon as it is there
    assert KEY32 in c.secrets() and c.secret_problems() == []
    assert Config().secret_problems() == []


def test_the_card_warns_of_a_missing_path_and_notes_a_file_that_is_not_text(keys, tmp_path):
    from hk_testlib import load_run
    hd = load_run("housekeepd")
    c = config_for(keys)
    c.secret_paths += (str(tmp_path / "gone"),)
    problems = c.secret_problems()
    assert {"path": str(keys), "reason": "not text (1 file)"} in problems
    assert {"path": str(tmp_path / "gone"), "reason": "No such file or directory"} in problems
    from test_hk_tool_housekeepd import self_with
    found = {f.key: f for f in hd.judge_self(self_with(secret_paths=problems))}
    gone, blob = found["secret-path:%s" % (tmp_path / "gone")], found["secret-path:%s" % keys]
    assert gone.level == "warn" and gone.text == (
        "secret_paths: %s: No such file or directory, so nothing in it is redacted until it is back" % (tmp_path / "gone"))
    assert blob.level == "note" and blob.text == "secret_paths: %s: not text (1 file), so it is skipped" % keys
    many, = hd.judge_self(self_with(secret_paths=[{"path": "/k", "reason": "not text (40 files)"}]))
    assert many.level == "note" and many.text == "secret_paths: /k: not text (40 files), so they are skipped"
    assert not any(v in f.text for f in found.values() for v in VALUES)
    assert hd.judge_self(self_with()) == [] and hd.judge_self(self_with(secret_paths=[])) == []


def test_a_file_under_a_path_that_cannot_be_read_is_named_not_quoted(tmp_path):
    said = []
    d = tmp_path / "k"
    d.mkdir()
    (d / "ok").write_text(TOKEN)
    os.mkfifo(d / "fifo")    # skipped by the walk: never opened, so never a hang
    files = SecretFiles([str(d), str(tmp_path / "gone")], log=said.append)
    assert files.values() == (TOKEN,) and said == ["secret_paths: %s: No such file or directory" % (tmp_path / "gone")]
    (tmp_path / "gone").write_text(KV_SECRET)
    assert files.values() == (TOKEN, KV_SECRET) and len(said) == 1


def test_a_named_path_that_is_no_file_is_said_and_no_file_stays_open(tmp_path):
    """A pipe in the config's own list is a mistake the operator hears of."""
    pipe, said = tmp_path / "pipe", []
    os.mkfifo(pipe)
    for name in "abc":
        (tmp_path / name).write_text(WORDS + name + "\n")
    files, before = SecretFiles([str(tmp_path / name) for name in "abc"] + [str(pipe)], said.append), len(os.listdir("/proc/self/fd"))
    assert files.values() == tuple(WORDS + name for name in "abc") and len(os.listdir("/proc/self/fd")) == before
    assert files.problems == [(str(pipe), "not a file or folder")] and said == ["secret_paths: %s: not a file or folder" % pipe]


# -- every way out: a push, the digest, a stored line, and what the triage model is sent ---------------------------

@pytest.fixture
def ntfy():
    server = FakeNtfy().start()
    yield server
    server.stop()


def test_each_value_is_redacted_from_a_push_and_the_digest(keys, tmp_path, ntfy, capsys):
    store = Store(tmp_path / "h.sqlite")
    c = config_for(keys, ntfy_url=ntfy.url)
    n = Notifier(store, c, clock=lambda: NOW)
    n.queue("rule", "hub: %s" % TOKEN, "\n".join(VALUES), 4)
    n.pump(NOW)
    status = {"verdict": {"text": "1 thing", "need_you": 1, "notes": 0},
              "findings": [{"tool": "host", "host": "hub", "key": "k", "level": "fail", "text": "leak " + " ".join(VALUES)}]}
    assert n.maybe_digest(NOW, status, {"look_lines": ["look " + KV_SECRET]})
    assert len(ntfy.posts) == 2
    for _, headers, body in ntfy.posts:
        assert "[redacted]" in body + headers["Title"]
        assert_none_in(headers["Title"] + body)
    assert_none_in(capsys.readouterr().err)
    store.close()


@pytest.fixture
def world(tmp_path, keys, fake_llm):
    store = Store(tmp_path / "h.sqlite")
    pushes = []

    class _Notifier:
        def queue(self, kind, title, body, priority, **kw):
            pushes.append((title, body))
            return len(pushes)
    book = CaseBook(store, config_for(keys), W_HOSTS, notifier=_Notifier(), clock=lambda: NOW)
    engine = FakeEngine()
    engine.tools, engine.hosts, engine.cases = TOOLS, W_HOSTS, book
    yield store, book, engine, fake_llm, pushes
    store.close()


def test_the_triage_model_never_receives_a_key(world, capsys):
    store, book, engine, fake_llm, pushes = world
    engine.runs = {"journal": FakeRun(lines=["smbd: read %s\n" % TOKEN, PEM, "api_secret=%s\n" % KV_SECRET,
                                             "cut by the tool: %s…\n" % PEM_LINES[1][:30],
                                             '{"id": "%s", "k": "%s"}\n' % (JSON_ID, JSON_KEY_LINE)])}
    store.set_host_note("hub", "the note names %s" % JSON_ID, NOW)
    fid = store.upsert_finding("host", "hub", "u", key="u", level="fail", text="smbd failed with " + TOKEN, now=NOW,
                               seen_streak=2, missing_streak=0, expires=None)
    cid = book.open_for_finding(store.finding(fid), "rule", NOW, card="hub")
    fake_llm.replies = ['{"run": {"tool": "journal"}}', '{"why": ["it read %s"]}' % TOKEN]
    Triage(book, engine, LLM(fake_llm.url, "gk-1", "m", timeout=5), clock=lambda: NOW).run_one(book.next_triage())
    bodies = fake_llm.bodies()
    assert len(bodies) == 2
    sent = json.dumps(bodies, ensure_ascii=False)
    assert "smbd: read [redacted]" in sent and "cut by the tool: [redacted]…" in sent
    assert_none_in(sent)
    assert_none_in(sent, [PEM_LINES[1][:30], PEM_LINES[1][:8]])    # not even the piece the tool's own cut left
    tool_line = [ln for ln in store.lines(cid) if ln["kind"] == "tool"][0]    # the stored timeline line
    assert_none_in(tool_line["detail"]) and "[redacted]" in tool_line["detail"]
    assert "it read [redacted]" in pushes[0][1]    # the why; the title is scrubbed at the send, like every push's
    assert_none_in(capsys.readouterr().err)


def test_a_stored_line_is_redacted(world):
    store, book, engine, fake_llm, pushes = world
    fid = store.upsert_finding("host", "hub", "u", key="u", level="fail", text="x", now=NOW, seen_streak=2,
                               missing_streak=0, expires=None)
    cid = book.open_for_finding(store.finding(fid), "rule", NOW, card="hub")
    book.add_agent_line(cid, NOW, "claude", "I found %s and %s" % (TOKEN, KV_SECRET), detail="\n".join(VALUES))
    line = store.lines(cid)[-1]
    assert line["text"] == "I found [redacted] and [redacted]"
    assert_none_in(line["text"] + line["detail"])


def test_secretfiles_never_writes_a_value_anywhere(keys, capsys):
    said = []
    files = SecretFiles([str(keys)], log=said.append)
    files.values()
    assert said and all(str(keys) in line for line in said)
    assert_none_in("\n".join(said) + repr(files) + capsys.readouterr().err + capsys.readouterr().out)
    assert repr(config_for(keys)).count("hk-test-token") == 0


OTHER_KEY_LINES = ["AAAAC3NzaC1lZDI1NTE5AAAAIOtherOtherOtherOtherOtherOtherOtherOtherOther1",
                   "ZWQyNTUxOQAAACBvdGhlcm90aGVyb3RoZXJvdGhlcm90aGVyb3RoZXJvdGhlcm90aGVy2"]
OTHER_KEY = "-----BEGIN OPENSSH " "PRIVATE KEY-----\n%s\n-----END OPENSSH " "PRIVATE KEY-----\n" % "\n".join(OTHER_KEY_LINES)


def test_pem_armour_lines_are_headers_not_values_so_another_key_of_the_type_is_still_hidden():
    """A key file's armour lines are no known values, its body lines are; another key of the type (a host key a tool
    printed) is hidden by the private-key walk."""
    known = tuple(values_of(PEM))
    assert "-----BEGIN OPENSSH " "PRIVATE KEY-----" not in known and "-----END OPENSSH " "PRIVATE KEY-----" not in known
    assert PEM_LINES[0] in known and PEM_LINES[1] in known    # the body lines are values
    out = scrub.redact(OTHER_KEY, known)
    assert not any(line in out for line in OTHER_KEY_LINES)    # the other key: whole block hidden by the rule
    assert not any(line in scrub.redact(PEM, known) for line in PEM_LINES)    # the user's own key: each body line


def test_pem_armour_lines_are_headers_through_the_run_stream_too():
    from hkcore import web
    known = tuple(values_of(PEM))
    door, out = web._LineDoor(lambda: known), []
    for line in OTHER_KEY.splitlines(keepends=True):
        out += door.feed(line)
    out += door.end()
    armour = OTHER_KEY.splitlines(keepends=True)
    assert out == [armour[0], "[redacted]\n", "[redacted]\n", armour[-1]]


def test_a_tab_separated_key_files_armour_is_no_value_alone():
    """claude-scrub's W62: its line reader keeps a TSV line's last field, so `name<TAB>-----BEGIN PRIVATE KEY-----`
    stored the armour alone. housekeepd's keeps the line whole (N48): the armour is never a value by itself, so another
    key of the type, in the same TSV form or as plain PEM, is still hidden by the rule, and a doc quoting the armour
    keeps it. The body lines are values (made-up file)."""
    import random
    rng = random.Random(48)
    b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    head, tail = "-----BEGIN " "PRIVATE KEY-----", "-----END " "PRIVATE KEY-----"

    def tsv(lines, sep):
        return "".join("deploy" + sep + line + "\n" for line in [head] + lines + [tail])
    body = ["aB" + "".join(rng.choice(b64) for _ in range(62)) for _ in range(3)]
    other = ["Qq" + "".join(rng.choice(b64) for _ in range(62)) for _ in range(3)]
    for sep in ("\t", "\t\t", " \t"):
        values = tuple(values_of(tsv(body, sep)))
        assert head not in values and tail not in values, repr(sep)
        assert all(any(line in v for v in values) for line in body), repr(sep)
        for text in (tsv(other, sep), head + "\n" + "\n".join(other) + "\n" + tail + "\n"):
            assert not any(line in scrub.redact(text, values) for line in other), repr(sep)
        for text in ('PEM_HEAD = "%s"' % head, "grep -l '%s' -r ." % head):
            assert scrub.redact(text, values) == text, repr(sep)


def test_a_new_problem_logged_through_the_stderr_door_does_not_deadlock(keys, monkeypatch):
    # the re-review's reproduction: the door asks Config.secrets for the set; a newly added binary file makes values()
    # log a new problem, and that log is a stderr write that comes back to the door, which asks for the set again
    import io
    import threading
    out = io.StringIO()
    c = config_for(keys)
    c.secrets()    # read once: the folder's first problem is said before the door goes in
    door = scrub.StderrDoor(out, c.secrets)
    monkeypatch.setattr("sys.stderr", door)
    (keys / "sub" / "more.bin").write_bytes(b"\x00\x01binary\xff")
    found = []
    t = threading.Thread(target=lambda: found.append(c.secrets()), daemon=True)
    t.start()
    t.join(timeout=10)    # well past a walk of this small folder; a deadlock never ends
    assert not t.is_alive(), "Config.secrets() deadlocked on its own log line"
    assert found and TOKEN in found[0]
    assert out.getvalue() == "housekeepd: secret_paths: %s: not text (2 files)\n" % keys
    door.write("after: %s\n" % TOKEN)    # the door still writes, and redacts with the set
    door.writelines(["one %s " % KV_SECRET, "two\n"])
    assert out.getvalue().endswith("after: [redacted]\none [redacted] two\n")


def test_no_value_of_any_reader_holds_a_line_feed():
    """web._LineDoor sends at line feeds, so it equals the door only while no known value holds one (N37). Every reader
    of values_of (shape runs, name-value pairs in every quoting, lines, netrc, pgpass) on files that hold a key or a
    token across lines, in the formats that write one so: none of their values holds a line feed, or a carriage return
    (limitations.md, progress output written with carriage returns alone: the readers end a value at a CR as at a line
    feed; made-up values)."""
    import random
    rng = random.Random(37)
    b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    body = ["aB" + "".join(rng.choice(b64) for _ in range(62)) for _ in range(5)] + ["aB" + "".join(rng.choice(b64) for _ in range(22)) + "=="]
    key = "-----BEGIN " "PRIVATE KEY-----\n" + "\n".join(body) + "\n-----END " "PRIVATE KEY-----\n"
    tok = "Zx9" * 10 + "Qq7"
    pw = "Pw-" + "8k2Lm9xQ4r"
    files = {
        "json, pretty": json.dumps({"type": "service_account", "private_key": key, "client_email": "a@b.example"}, indent=2),
        "json, compact": json.dumps({"private_key": key}),
        "json, array of lines": json.dumps({"key_lines": key.splitlines()}),
        "dotenv, escaped": 'PRIVATE_KEY="%s"\n' % key.replace("\n", "\\n"),
        "dotenv, multi-line double-quoted": 'PRIVATE_KEY="%s"\nOTHER=1\n' % key,
        "dotenv, multi-line single-quoted": "PRIVATE_KEY='%s'\n" % key,
        "yaml, literal block": "tls:\n  key: |\n" + "".join("    " + x + "\n" for x in key.splitlines()),
        "yaml, quoted multi-line": 'key: "%s"\n' % key.replace("\n", "\n  "),
        "toml, multi-line basic": 'key = """\n%s"""\ntoken = "%s"\n' % (key, tok),
        "toml, multi-line literal": "key = '''\n%s'''\n" % key,
        "ini, continuation": "[a]\nsecret = %s\n  line2abcdefgh\n" % pw,
        "crlf": "TOKEN=%s\r\nPASSWORD=%s\r\n" % (tok, pw),
        "cr only": "TOKEN=%s\rPASSWORD=%s\r" % (tok, pw),
        "vt, ff, nel": "TOKEN=%s\x0bPASSWORD=%s\x0c x y\x85z\n" % (tok, pw),
        "quoted cr": 'TOKEN="ab\rcdefghij%s"\n' % tok,
        "netrc": "machine x.example\n login a\n password %s\n" % pw,
        "pgpass": "db.example:5432:db:user:%s\n" % pw,
        "bare key": key,
    }
    for name, text in files.items():
        values = values_of(text)
        assert values, name
        assert not [v for v in values if "\n" in v or "\r" in v], name
    values = values_of(files["vt, ff, nel"])    # each part its own line, as before P2a (R191)
    assert "TOKEN=%s" % tok in values and "PASSWORD=%s" % pw in values, "vt, ff, nel"


def test_a_name_value_pair_ends_at_every_line_end_form():
    """A value ends at its line's end, whichever line-end form the file writes (LF, CRLF or CR only). In a file with
    CR-only line ends the value used to run on past its line, so the password alone was never a known value (made-up
    values: a password with spaces and no digit is not key-shaped, so only the name-value reader can find it alone)."""
    pw = "correct horse battery staple"
    for end in ("\n", "\r\n", "\r"):
        for text in ("PASSWORD=%s%sUSER=alice%s" % (pw, end, end), "password: %s%sother: 1%s" % (pw, end, end),
                     "PASSWORD=%s%sUSER=alice" % (pw, end)):
            values = values_of(text)
            assert pw in values, (end, text, values)
            assert not [v for v in values if "\r" in v or "\n" in v], (end, text, values)


def test_a_multi_line_dotenv_keys_quoted_armour_is_no_value():
    """python-dotenv and node's dotenv take a key across lines in quotes: the BEGIN line then holds the name and the
    opening quote, the END line the closing one. Kept as values, those lines hid their own text wherever code or a doc
    quotes the armour (`PEM_HEAD = "-----BEGIN PRIVATE KEY-----"`, `grep -l`) on every door (N44). Every body line is
    still a value (made-up files)."""
    import random
    rng = random.Random(44)
    b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    body = ["aB" + "".join(rng.choice(b64) for _ in range(62)) for _ in range(4)]
    for head, tail in (("-----BEGIN " "PRIVATE KEY-----", "-----END " "PRIVATE KEY-----"),
                       ("-----BEGIN " "EC PRIVATE KEY-----", "-----END " "EC PRIVATE KEY-----"),
                       ("-----BEGIN " "OPENSSH PRIVATE KEY-----", "-----END " "OPENSSH PRIVATE KEY-----")):
        key = head + "\n" + "\n".join(body) + "\n" + tail
        files = {"double-quoted": 'PRIVATE_KEY="%s"\nDEBUG=0\n' % key, "single-quoted": "PRIVATE_KEY='%s'\n" % key,
                 "export": 'export APPLE_KEY="%s"\n' % key, "spaced": 'SIGNING_KEY = "%s"\n' % key,
                 "yaml": 'tls:\n  key: "%s"\n' % key.replace("\n", "\n    ")}
        for name, text in files.items():
            values = values_of(text)
            assert not [v for v in values if "-----" in v], (head, name)
            assert all(line in values for line in body), (head, name)
            for t in ('PEM_HEAD = "%s"' % head, 'grep -l "%s" -r .' % head, "ends with " + tail + '"'):
                assert scrub.redact(t, tuple(values)) == t, (head, name, t)



# The keys are throwaways made at test time (hk_keygen); every other secret here is made up.
_RND = random.Random(96)
_ALNUM = string.ascii_letters + string.digits


def _r(n, chars=_ALNUM):
    return "".join(_RND.choice(chars) for _ in range(n))


def _body(pem):    # a PEM's body lines: neither armour (either style) nor blank nor a `Name: value` header
    return [x for x in pem.splitlines() if x and not x.startswith("----") and not re.match(r"[A-Za-z0-9-]+:", x)]


def test_public_material_is_no_value_and_a_secret_beside_it_is(tmp_path):
    """A certificate, a request, a CRL, a public key and an SSH public key's line give no value, in a file of their own,
    in a JSON string and beside a private key; a key typed on such a line does, and so does each private line."""
    if not all([hk_keygen.have(t) for t in sorted(hk_keygen.TOOLS)]):
        pytest.skip("no openssl or ssh-keygen on PATH")
    material = hk_keygen.public_material(tmp_path / "public")
    private = hk_keygen.keys(["p8_rsa2048"], 1, tmp_path / "keys")["p8_rsa2048"][0].read_text()
    pem = [n for n in material if n not in ("ssh-public", "ssh2-public", "pkcs7")]    # these three have forms of their own
    assert len(pem) == 12
    for name in pem:
        assert values_of(material[name]) == [], name
        assert values_of(json.dumps({"cert": material[name], "port": 5432})) == [], name
        both = values_of(private + material[name])
        assert both == values_of(private) and all(x in both for x in _body(private) if len(x) >= MIN_CHARS), name
    line = material["ssh-public"].strip()
    host = "git.example.org "
    for text in (line, line + "\n" + line + "\n", host + " ".join(line.split()[:2]), "restrict,pty " + line):
        assert values_of(text) == [], text[:20]
    typed = "Zx81Qw" + "ErTy55Lm90Ui"
    assert values_of('environment="API=%s" %s' % (typed, line)) == [typed]
    known = values_of(line + "\nPASSWORD=%s\n" % typed)
    assert scrub.redact("alice@laptop: %s on %s" % (typed, host), known) == "alice@laptop: [redacted] on %s" % host
    # a FIDO key's type starts `sk-ssh-` or `sk-ecdsa-`: its line is public; an API key that starts `sk-` before a word of
    # `AAAA...` is no type name, and both are values
    blob = "AAAA" + typed + typed
    for kind in ("sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"):
        assert values_of("%s %s alice@laptop\n" % (kind, blob)) == [], kind
    api = "sk-" + typed + typed
    assert {api, blob} <= set(values_of(api + " " + blob + "\n"))


def test_a_key_folder_hides_nothing_of_another_keys_public_line(tmp_path, monkeypatch):
    """Two keys of a type share their public header, and a private key's file holds its own public half: stored, one
    key's lines leave the .pub, authorized_keys and known_hosts lines of another as they are, for every SSH type."""
    if not all([hk_keygen.have(t) for t in sorted(hk_keygen.TOOLS)]):
        pytest.skip("no openssl or ssh-keygen on PATH")
    mine, other = hk_keygen.key_sets(2, tmp_path / "sets")
    known = tuple(dict.fromkeys(v for text in mine.values() for v in values_of(text)))
    monkeypatch.setattr(scrub, "_TOKENS", [])    # the known values and their pieces alone
    monkeypatch.setattr(scrub, "_VALUES", [])
    for kind in hk_keygen.SSH_KINDS:
        assert all(x in known for x in _body(mine[kind]) if len(x) >= MIN_CHARS), kind
        pub = other[kind + ".pub"]
        for text in (pub, 'from="192.0.2.0/24",no-agent-forwarding ' + pub, "host.example " + " ".join(pub.split()[:2])):
            assert scrub.redact(text, known) == text, kind


def test_a_long_key_file_line_is_stored():
    """A key file's line of any length is a value (100,000 characters: claude-scrub's middle compile figure), read in
    bounded time: _NAME_VALUE and _PGPASS start a match only where its run starts. The line is one run of name
    characters with no separator, the shape both were slow on. values_of's bound catches a slow _NAME_VALUE; a slow
    _PGPASS alone stays under it, so it has a bound of its own."""
    line = "Zq" + _r(100_000 - 3) + "7"
    t0 = time.process_time()
    values = values_of(line + "\n")
    # 30 s of CPU, as claude-scrub's: values_of took 124 s on such a line while those patterns tried every character as
    # a start, and takes about 0.01 s now, so a regression fails here and load doesn't
    assert time.process_time() - t0 < 30
    t0 = time.process_time()
    secretfiles._PGPASS.findall(line)
    # 5 s of CPU: with only _PGPASS trying every character as a start, values_of took 17.5 s on this line (under the
    # bound above), and it takes about 0.001 s now, so its regression fails here and load doesn't
    assert time.process_time() - t0 < 5
    assert line in values and line not in scrub.redact("echo %s done" % line, values)



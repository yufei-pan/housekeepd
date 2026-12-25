"""secret_paths: the exact values in the operator's key files join Config.secrets(), so every redaction point (pushes,
the digest, stored lines, everything the triage model is sent) takes them out, and nothing read is ever logged."""
import base64
import json
import os
import random
import re
import string
import struct
import sys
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
from hkcore.triage import Triage, cap_output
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


def test_a_short_common_word_is_left_alone(keys):
    known = config_for(keys).secrets()
    assert scrub.redact("label default for alice on port 8443", known) == "label default for alice on port 8443"


KEY32 = "q7Zr2mXv9LpT4wNc8YbH3sKd6FgJ1aUe"    # made up


def test_a_cut_piece_of_a_key_is_redacted_before_any_character_that_is_not_part_of_a_token():
    known = (KEY32, "OPENROUTER_API_KEY=" + KEY32[:12], "https://router.example.com/api/v1", "localhost:5432")
    head, tail = KEY32[:20], KEY32[-12:]
    for after in ("...", ")", "]", ",", "|", "\x1b[0m", "…", "\n", ""):
        assert scrub.redact("cmd %s%s" % (head, after), known) == "cmd [redacted]%s" % after, repr(after)
    assert scrub.redact("cmd %s" % tail, known) == "cmd [redacted]"
    assert scrub.redact("x %s|" % tail, known) == "x [redacted]|"
    for before in ("(", '"', "\n", "…", " "):
        assert scrub.redact("see%s%s end" % (before, tail), known) == "see%s[redacted] end" % before, repr(before)
    for ordinary in ("error: OPENROUTER_API_KEY is not set", "connect localhost failed", "GET https:// x",
                     "see https://router.example.com/ now", "abc%sxyz" % KEY32[:10], "%s-more" % head, "%s9" % head):
        assert scrub.redact(ordinary, known) == ordinary, ordinary    # no piece of a name or a path; a longer token run is not a cut
    assert scrub.redact(KEY32[:7], known) == KEY32[:7]    # under PIECE_MIN


def test_a_cut_piece_of_a_key_file_value_is_redacted_too(keys):
    known = config_for(keys).secrets()
    line = PEM_LINES[0]
    assert scrub.redact("head %s" % line[:20], known) == "head [redacted]"    # cut at the end
    assert scrub.redact("%s… more" % TOKEN[:12], known) == "[redacted]… more"
    assert scrub.redact("%s tail" % line[-30:], known) == "[redacted] tail"    # cut at the start
    assert scrub.redact('"%s"' % JSON_ID[:10], known) == '"[redacted]"'
    assert scrub.redact(TOKEN[:7], known) == TOKEN[:7]    # under PIECE_MIN
    out = cap_output("x" * 4080 + TOKEN + "y" * 50000)    # cut mid-line, inside the token
    assert TOKEN not in out and TOKEN[:10] in out
    assert TOKEN[:8] not in scrub.redact(out, known)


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
                 "hunterhunter", "Summer2024", "P@ssw0rd-2024", "gpt-4.1-mini-2025-04-14", "projects/my-proj-42/locations/us-central1"):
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
    assert scrub.redact("cut sk-or-" "v1-0000fakefa...", known) == "cut [redacted]..."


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


def test_netrc_words_count_only_on_a_line_made_of_netrcs_own_words_and_pgpass_counts_its_last_field():
    found = values_of("the backup zip is password protected\nmachine example.org login alice password netrcsecret1\n"
                      "default login anon password anonsecret1\n")
    assert "protected" not in found and {"netrcsecret1", "anonsecret1"} <= set(found)
    found = values_of("host.example:5432:appdb:alice:pgpassword99\n*:*:*:alice:wildcardpw1\n")
    assert {"pgpassword99", "wildcardpw1"} <= set(found)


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
        head = secret[:max(8, len(secret) * 2 // 3)]
        if scrub.key_shaped(secret) and label not in missed:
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
    # the JSON line last: its stored DER line, standing alone, starts a key (the one private-key rule), and a key with no
    # END line runs on to the text's end within 1 KB, so it would take the cut line's words with it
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
    assert secretfiles.MIN_CHARS == scrub.PIECE_MIN    # one floor, one reason
    assert repr(config_for(keys)).count("hk-test-token") == 0


OTHER_KEY_LINES = ["AAAAC3NzaC1lZDI1NTE5AAAAIOtherOtherOtherOtherOtherOtherOtherOtherOther1",
                   "ZWQyNTUxOQAAACBvdGhlcm90aGVyb3RoZXJvdGhlcm90aGVyb3RoZXJvdGhlcm90aGVy2"]
OTHER_KEY = "-----BEGIN OPENSSH " "PRIVATE KEY-----\n%s\n-----END OPENSSH " "PRIVATE KEY-----\n" % "\n".join(OTHER_KEY_LINES)


def test_pem_armour_lines_are_headers_not_values_so_another_key_of_the_type_is_still_hidden():
    """The reviewer's probe: the head line of a key file was a known value, replaced before any rule ran, so no
    private-key rule could match a different key of the same type (a host key a tool printed), in any door."""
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
    assert out == ["[redacted]\n"] and not any(line in "".join(out) for line in OTHER_KEY_LINES)
    assert values_of("-----BEGIN CERTIFICATE-----\n" + PEM_LINES[0] + "\n-----END CERTIFICATE-----\n") == [PEM_LINES[0]]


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



# P2a: public material in a key folder is no stored value. values_of runs scrub.public_removed first (claude-scrub's
# harvests do too). The keys are throwaways made at test time (hk_keygen); every other secret here is made up.
_P2A = random.Random(96)
_ALNUM = string.ascii_letters + string.digits
_B64 = _ALNUM + "+/"
_LINE_END = re.compile(r"\r\n|\r|\n")    # R45's line ends
_ZWSP, _BAD_BYTE = chr(0x200b), chr(0xfffd)    # a zero-width space; a byte that isn't UTF-8, as values_of reads it
# Every label public material was first dropped by; a body now goes only by a positive test of its own label's structure
_LABELS = ("CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE", "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST",
           "X509 CRL", "PUBLIC KEY", "RSA PUBLIC KEY", "EC PUBLIC KEY", "DSA PUBLIC KEY", "EC PARAMETERS", "DH PARAMETERS",
           "DSA PARAMETERS", "PKCS7", "CMS", "PGP PUBLIC KEY BLOCK", "PGP SIGNATURE", "SSH2 PUBLIC KEY", "SSH SIGNATURE")


def _r(n, chars=_ALNUM):
    return "".join(_P2A.choice(chars) for _ in range(n))


def _tok():    # a made-up token: key-shaped (a letter and a digit), so values_of stores it alone
    return "Zq" + _r(29) + "7"


def _body(pem):    # a PEM's body lines: neither armour (either style) nor blank nor a `Name: value` header
    return [x for x in pem.splitlines() if x and not x.startswith("----") and not re.match(r"[A-Za-z0-9-]+:", x)]


def _armoured(label, lines):    # a block with this label around these lines, in its label's armour style
    d, e = ("---- ", " ----") if label == "SSH2 PUBLIC KEY" else ("-----", "-----")
    return d + "BEGIN " + label + e + "\n" + "".join(x + "\n" for x in lines) + d + "END " + label + e + "\n"


def _ppk(public, private, comment="made-up-key"):
    """A made-up .ppk (PuTTY's format 3, unencrypted) with these public and private lines."""
    return "".join(["PuTTY-User-" "Key-File-3: ssh-ed25519\n", "Encryption: none\n", "Comment: %s\n" % comment,
                    "Public-Lines: %d\n" % len(public), *[x + "\n" for x in public],
                    "Private-" "Lines: %d\n" % len(private), *[x + "\n" for x in private],
                    "Private-MAC: %s\n" % _r(64, "0123456789abcdef")])


def _ppk_encrypted(public, private, comment="made-up-key"):
    """The same .ppk encrypted, as PuTTY's format 3 writes it: aes256-cbc, then the Argon2id costs and salt before
    Private-Lines (8192 KiB and parallelism 1 are puttygen's defaults; the format takes any count)."""
    text = _ppk(public, private, comment).replace("Encryption: none\n", "Encryption: aes256-cbc\n")
    return text.replace("Private-" "Lines:", "Key-Derivation: Argon2id\nArgon2-Memory: 8192\nArgon2-Passes: 13\n"
                        "Argon2-Parallelism: 1\nArgon2-Salt: %s\nPrivate-" "Lines:" % _r(32, "0123456789abcdef"), 1)


# A .ppk's structure lines: what scrub.PPK_STRUCTURE drops, by name
_PPK_STRUCTURE_NAMES = ("PuTTY-User-", "Encryption:", "Key-Derivation:", "Argon2-Memory:", "Argon2-Passes:",
                        "Argon2-Parallelism:", "Public-Lines:", "Private-" "Lines:")


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    """3 throwaway keys of each of the 25 types, and fresh public material of each kind."""
    if not all([hk_keygen.have(t) for t in sorted(hk_keygen.TOOLS)]):
        pytest.skip("no openssl or ssh-keygen on PATH")
    d = tmp_path_factory.mktemp("p2a")
    return hk_keygen.keys(list(hk_keygen.TYPES), 3, d / "keys"), hk_keygen.public_material(d / "public")


def _kept_shapes(made, i):
    """Shapes whose secrets values_of must still store, with key i of each type used: name -> (text, secrets). The
    design's Kept shapes (its section 2.4), then the reviews' (a quoted or coded armour line, a .ppk's later lines and
    Comment, private bodies no positive test reads as public)."""
    keys, material = made
    pub = material["ssh-public"].strip()
    blob = pub.split()[1]
    priv = keys["ssh_ed25519"][i].read_text()
    rsa = keys["trad_rsa2048"][i].read_text().splitlines()
    p8 = keys["p8_rsa2048"][i].read_text().splitlines()
    rsa_body, p8_body, ssh_body = _body("\n".join(rsa)), _body("\n".join(p8)), _body(priv)
    cert = material["certificate"]
    cert_body = _body(cert)
    bc, ec = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
    cb, key = "\n".join(cert_body), "\n".join(rsa_body)
    t = [_tok() for _ in range(20)]
    pw = "Hx" + _r(10) + "!" + _r(6)
    # Haiku's two, made key-shaped (R188): a typed token, and a 32-byte value's base64 (44 characters) with a run of
    # letters and digits holding both; a random one is key-shaped 1,983 times in 2,000
    word, b64v = _tok(), "Zq" + _r(17) + "7/" + _r(22, _B64) + "="
    shapes = {
        'Opus F6: an authorized_keys line with environment="TOKEN=..."': (
            'environment="DEPLOY_TOKEN=%s",restrict %s\n' % (t[0], pub), [t[0]]),
        "Opus F6: a one-line JSON holding a public key, a token and a password": (
            '{"public_key":"%s","token":"%s","password":"%s"}\n' % (pub, t[1], pw), [t[1], pw]),
        "Opus F6: a YAML flow line holding a public key and a password": (
            'deploy: {user: ci, key: "%s", password: "%s"}\n' % (pub, t[2]), [t[2]]),
        "Opus F6: a PGP clearsigned note holding a token": (
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nAPI_TOKEN=%s\n-----BEGIN PGP SIGNATURE-----\n\n%s\n"
            "=abcd\n-----END PGP SIGNATURE-----\n" % (t[3], _r(64, _B64)), [t[3]]),
        "Opus F6: a certificate cut before its END, then a token": (
            "-----BEGIN CERTIFICATE-----\nMIIB" + _r(60, _B64) + "\n\napi_token = %s\n" % t[4], [t[4]]),
        'Opus F6: a private key cut before its END, then "Name: value"': (
            priv.rsplit("-----END", 1)[0] + "api-key: %s\n" % t[5], [t[5]]),
        "Opus F6 (control): a token on its own line after a .pub line": (pub + "\ntoken: %s\n" % t[6], [t[6]]),
        "Haiku F1: a certificate with no END, then a private key": (
            "-----BEGIN CERTIFICATE-----\n" + "\n".join(rsa_body[:4]) + "\n" + "\n".join(rsa) + "\n", rsa_body),
        "a certificate with no END, then a private key, then a whole certificate": (
            cert.split("-----END")[0] + "\n".join(rsa) + "\n" + cert, rsa_body),
        "Haiku F2: an ACCESS TOKEN block": (
            "-----BEGIN ACCESS TOKEN-----\n%s\n-----END ACCESS TOKEN-----\n" % (t[7] + t[7]), [t[7] + t[7]]),
        "Haiku F3: a blob after an environment= option": ('environment="API_TOKEN=%s" %s\n' % (t[8], pub), [t[8]]),
        'Haiku F11: "Note: <secret>" right after a private BEGIN': (
            "\n".join(rsa[:1] + ["Note: " + t[9]] + rsa[1:]) + "\n", [t[9]]),
        'Haiku F12: "Comment: ... C:\\" in a private block, then the body': (
            "\n".join(rsa[:1] + ["Comment: note C:\\"] + rsa[1:]) + "\n", rsa_body),
        "Opus F1: .env, a quoted END, a token, a quoted key, then a quoted certificate": (
            bc + "\n" + cb + "\n" + ec + '"\nAPI_TOKEN=' + t[10] + '\nKEY="' + rsa[0] + "\n" + key + "\n" + rsa[-1]
            + '"\nCA="' + bc + "\n" + cb + "\n" + ec + '\n"\n', [t[10]] + rsa_body),
        "Opus F1: TOML triple quotes around a certificate, a key and a CA": (
            'cert = """\n' + bc + "\n" + cb + "\n" + ec + '"""\ntoken = "' + t[11] + '"\nkey = """' + rsa[0] + "\n" + key
            + "\n" + rsa[-1] + '"""\nca = """' + bc + "\n" + cb + "\n" + ec + '\n"""\n', [t[11]] + rsa_body),
        "Opus F1: Python ''' strings, a comment after the END": (
            "CERT = '''\n" + bc + "\n" + cb + "\n" + ec + "'''  # the leaf\nTOKEN = '" + t[12] + "'\nKEY = '''" + rsa[0]
            + "\n" + key + "\n" + rsa[-1] + "'''\nCA = '''" + bc + "\n" + cb + "\n" + ec + "\n'''\n", [t[12]] + rsa_body),
        "Opus F1: a comment after an END, then secrets, then a certificate": (
            bc + "\n" + cb + "\n" + ec + " # leaf\npassword: " + pw + "\napi_key = " + t[13] + "\nCA: " + bc + "\n" + cb
            + "\n" + ec + "\n", [pw, t[13]]),
        "Opus F1: colour codes on an END line, a token and a prefixed key, then an END": (
            bc + "\n" + cb + "\n\x1b[32m" + ec + "\x1b[0m\ntoken = " + t[14] + "\nKEY=" + rsa[0] + "\n" + key + "\n"
            + rsa[-1] + " (the key)\n" + ec + "\n", [t[14]] + rsa_body),
        "a cut certificate, secrets, then a stray END": (
            bc + "\n" + "\n".join(cert_body[:2]) + "\npassword: " + pw + "\napi_token = " + t[15] + "\n" + ec + "\n",
            [pw, t[15]]),
        ".ppk, then a passphrase line": (_ppk([blob], [_r(64, _B64)]) + "passphrase: " + pw + "\n", [pw]),
        ".ppk, then the same key in OpenSSH form": (_ppk([blob], [_r(64, _B64)]) + priv, ssh_body),
        ".ppk: its Comment line": (_ppk([blob], [_r(64, _B64)], comment="deploy " + t[16]), ["Comment: deploy " + t[16]]),
        "Haiku: a traditional RSA key relabelled CERTIFICATE, a zero-width space in a line": (
            _armoured("CERTIFICATE", rsa_body[:2] + [rsa_body[2][:30] + _ZWSP + rsa_body[2][30:]] + rsa_body[3:]),
            rsa_body[:2] + [rsa_body[2][:30] + _ZWSP + rsa_body[2][30:]] + rsa_body[3:]),
        "Haiku: a traditional RSA key relabelled CERTIFICATE, a stray byte in a line": (
            _armoured("CERTIFICATE", rsa_body[:3] + [rsa_body[3][:9] + _BAD_BYTE + rsa_body[3][9:]] + rsa_body[4:]),
            rsa_body[:3] + [rsa_body[3][:9] + _BAD_BYTE + rsa_body[3][9:]] + rsa_body[4:]),
        "Haiku: a relabelled key, a space inside its first line": (
            _armoured("CERTIFICATE", [rsa_body[0][:20] + " " + rsa_body[0][20:]] + rsa_body[1:]),
            [rsa_body[0][:20] + " " + rsa_body[0][20:]] + rsa_body[1:]),
        "Haiku: a relabelled key, a space before its first line": (
            _armoured("CERTIFICATE", [" " + rsa_body[0]] + rsa_body[1:]), rsa_body),
        "Haiku: an api_token: line before a relabelled body": (
            _armoured("CERTIFICATE", ["api_token: " + t[17]] + rsa_body), [t[17]] + rsa_body),
        "Haiku: a Key ID: line before a relabelled body": (
            _armoured("PUBLIC KEY", ["Key ID: " + t[18]] + rsa_body), [t[18]] + rsa_body),
        "Haiku: a token line inside a real certificate": (
            _armoured("CERTIFICATE", cert_body[:3] + ["token: " + t[19]] + cert_body[3:]), [t[19]]),
        "Haiku: a key cut into two CERTIFICATE blocks": (
            _armoured("CERTIFICATE", p8_body[:12]) + _armoured("CERTIFICATE", p8_body[12:]), p8_body),
        # R181, R188 (Haiku): a token-shaped value typed after a blob on a key-file line is a value alone, as its
        # line was before P2a
        "R188: a blob, then a typed token": ("%s %s %s\n" % (pub.split()[0], blob, word), [word]),
        "R188: a blob, then a base64 private value": ("%s %s %s\n" % (pub.split()[0], blob, b64v), [b64v]),
    }
    for header in ("x-api-token: ", "Comment: ", "Subject: token ", "Version: ", "Hash: ", "Charset: ", "MessageID: "):
        secret = _tok()
        shapes['R96: "%s<token>" right after a private BEGIN' % header.strip()] = (
            "\n".join(p8[:1] + [header + secret] + p8[1:]) + "\n", [secret])
    dek = keys["trad_rsa2048_enc"][i].read_text()
    dek_lines = [x for x in dek.splitlines() if x and not x.startswith("-----")]
    shapes["R96: a DEK-encrypted key: its Proc-Type and DEK-Info lines, and its body"] = (dek, dek_lines)
    shapes["Haiku: a DEK-encrypted key under CERTIFICATE, with its headers"] = (_armoured("CERTIFICATE", [
        x for x in dek.splitlines() if not x.startswith("-----")]), dek_lines)
    shapes["Haiku: a DEK-encrypted body under CERTIFICATE, its headers gone"] = (
        _armoured("CERTIFICATE", _body(dek)), _body(dek))
    pgp = keys["pgp"][i].read_text()
    shapes["Haiku: the GnuPG stand-in under PGP PUBLIC KEY BLOCK"] = (
        _armoured("PGP PUBLIC KEY BLOCK", [x for x in pgp.splitlines() if not x.startswith("-----")]),
        [x for x in _body(pgp) if len(x) >= 8])
    shapes["R97 (Haiku F3): a PKCS#8 key's body under BEGIN and END CERTIFICATE"] = (_armoured("CERTIFICATE", p8_body), p8_body)
    shapes["R97: a traditional RSA body under BEGIN and END PUBLIC KEY"] = (_armoured("PUBLIC KEY", rsa_body), rsa_body)
    shapes["R97: an OpenSSH key's body under BEGIN and END CERTIFICATE"] = (_armoured("CERTIFICATE", ssh_body), ssh_body)
    return shapes


def _dropped_shapes(made):
    """What is positively public: name -> (text, what values_of stores none of, what it still stores)."""
    keys, material = made
    pub = material["ssh-public"].strip()
    blob = pub.split()[1]
    public = [blob[i:i + 64] for i in range(0, len(blob), 64)]
    private = [_r(64, _B64) for _ in range(3)]
    key = keys["trad_rsa2048"][0].read_text()
    cert = material["certificate"]
    key_type = pub.split()[0]    # it goes with its blob (blob_spans): alone it would hide that type in every key line
    shapes = {
        "a .pub line's blob": (pub + "\n", [blob, key_type], []),
        "an authorized_keys line's blob, after its options": (
            'from="10.0.0.0/8",no-agent-forwarding ' + pub + "\n", [blob, key_type], []),
        "a known_hosts line's blob": ("host1.example " + " ".join(pub.split()[:2]) + "\n", [blob, key_type], []),
        # R188: a side of a blob that isn't key-shaped is a comment or a host list, hidden wherever it shows if stored
        "a known_hosts line: github.com before the blob": (
            "github.com " + " ".join(pub.split()[:2]) + "\n", [blob, key_type, "github.com"], []),
        "a .pub line: alice@laptop after the blob": (
            " ".join(pub.split()[:2]) + " alice@laptop\n", [blob, key_type, "alice@laptop"], []),
        "a JSON config's public key": (json.dumps({"public_key": pub}) + "\n", [blob, key_type], []),
        "two certificates in one file": (cert + cert, _body(cert), []),
        "a certificate, then a private key": (cert + key, _body(cert), _body(key)),
    }
    # a .ppk: its Public-Lines and structure lines go (the key type with them, which would hide that type in every
    # other key's public line); its Comment, salt, Private-Lines and Private-MAC stay
    for name, make in ((".ppk", _ppk), ("an encrypted .ppk", _ppk_encrypted)):
        text = make(public, private, comment="made-up-key-1")
        lines = text.splitlines()
        shapes[name + ": its Public-Lines and structure lines go; the rest stays"] = (
            text, [x for x in public if len(x) >= 8] + [x for x in lines if x.startswith(_PPK_STRUCTURE_NAMES)] + ["ssh-ed25519"],
            private + [x for x in lines if x.startswith(("Comment:", "Argon2-Salt:", "Private-MAC:"))])
    for name, text in material.items():
        if name not in ("ssh-public", "pkcs7"):    # pkcs7: no positive test, so it stays stored
            shapes[name + ": its body"] = (text, [x for x in _body(text) if len(x) >= 8],
                                           [x for x in text.splitlines() if x.startswith("Comment:")])
    return shapes


def test_public_removed_keeps_every_secret_beside_public_material(made):
    """The reviewers' shapes stay stored, each value exactly: a secret beside public material, a private body under a
    public label in any form a positive test can't read as public, header lines (free text), anything after a .ppk."""
    for i in range(3):
        for name, (text, secrets) in _kept_shapes(made, i).items():
            values = values_of(text)
            assert all(s.strip() in values for s in secrets), (name, sum(s.strip() not in values for s in secrets))
            shown = scrub.redact(text, values)    # and hidden in the text it came from (R181: by redact's output)
            assert all(s.strip() not in shown for s in secrets), name
    # and a key file alone keeps every line of 8 or more characters but its armour, in all 25 types: no private line
    # reads as public material (an OpenSSH body line starting `AAAA` is no blob), and a DEK key's headers stay
    keys, _material = made
    for t, paths in keys.items():
        for p in paths:
            text = p.read_text()
            values = values_of(text)
            assert all(x in values for x in text.splitlines() if len(x) >= 8 and not x.startswith("-----")), (t, p.name)


def test_a_key_file_splits_into_values_as_before_p2a(made):
    """R191: a key file's values are its lines as before P2a (splitlines, then strip), so passwords joined by a form
    feed, U+2028 or NEL, or one with a pasted NBSP or U+3000, are each a value alone: hidden in an outside line too.
    A text with no public material gives exactly the lines values_of took before P2a (daa3a46)."""
    texts = []
    for name, sep in (("form feed", chr(0x0c)), ("U+2028", chr(0x2028)), ("NEL", chr(0x85))):
        pw1, pw2 = "Hx" + _r(10) + "!" + _r(6), "Hy" + _r(10) + "!" + _r(6)
        texts.append(pw1 + sep + pw2 + "\n")
        values = values_of(texts[-1])
        for pw in (pw1, pw2):
            assert pw in values and pw not in scrub.redact("echo %s done" % pw, values), name
    for name, pad in (("NBSP", chr(0xa0)), ("U+3000", chr(0x3000))):
        pw = "Hx" + _r(10) + "!" + _r(6)
        texts.append(pw + pad + "\n")
        values = values_of(texts[-1])
        assert pw in values and pw + pad not in values and pw not in scrub.redact("echo %s done" % pw, values), name
    keys, _material = made
    texts += [text for i in range(3) for text, _ in _kept_shapes(made, i).values()]
    texts += [p.read_text() for ps in keys.values() for p in ps] + list(FILES.values())
    plain = [t for t in texts if all(spans == [] for _, spans in scrub.public_cuts(t))]
    assert len(plain) > len(keys), len(plain)
    for t in plain:
        assert scrub.public_pieces(t) == [line.strip() for line in t.splitlines() if line.strip()], t[:40]


def test_every_key_type_under_any_public_label_stays_stored(made):
    """All 25 types (DEK-encrypted, the PGP stand-in and RSA-512/768 included) under each label public material was
    first dropped by: every body line stays stored, since no private body passes a label's positive test."""
    keys, _material = made
    for t, paths in keys.items():
        for p in paths:
            lines = [x for x in p.read_text().splitlines() if not x.startswith("-----")]
            for label in _LABELS:
                text = _armoured(label, lines)
                assert scrub.public_removed(text) == text, (t, p.name, label)
            values = values_of(_armoured("CERTIFICATE", lines))
            assert all(x.strip() in values for x in lines if len(x) >= 8), (t, p.name)
    assert len(keys) == 25, sorted(keys)


def test_public_removed_drops_public_material(made, monkeypatch):
    _keys, material = made
    shapes = _dropped_shapes(made)
    for name, (text, gone, kept) in shapes.items():
        values = values_of(text)
        assert not any(x in v for x in gone for v in values), name
        assert all(x in values for x in kept), name
    with monkeypatch.context() as m:    # and no shape is an empty case: before P2a some of it was stored
        m.setattr(scrub, "public_cuts", lambda text: [(x, []) for x in re.split(r"(?<=\n)|(?<=\r)(?!\n)", text)])
        for name, (text, gone, _kept) in shapes.items():
            assert any(x in v for x in gone for v in values_of(text)), name
    assert scrub.public_removed(material["pkcs7"]) == material["pkcs7"]    # no positive test: stored
    # R183: a Public-Lines count longer than the text has lines is no count, so the line after it stays (a count one
    # digit past int()'s limit would raise); the count line itself is a .ppk structure line, and goes
    huge = "Public-Lines: " + "9" * (sys.int_info.default_max_str_digits + 1) + "\nx\n"
    assert scrub.public_removed(huge) == "\nx\n" and scrub.public_pieces(huge) == ["x"]
    # each positive test: the public material made here passes its own, and no label without a test takes it
    for name, label in (("certificate", "CERTIFICATE"), ("csr", "CERTIFICATE REQUEST"), ("crl-rsa", "X509 CRL"),
                        ("crl-ec", "X509 CRL"), ("crl-ed25519", "X509 CRL"), ("spki-rsa", "PUBLIC KEY"),
                        ("spki-x448", "PUBLIC KEY"), ("pkcs1-public", "RSA PUBLIC KEY"), ("ssh2-public", "SSH2 PUBLIC KEY")):
        lines = _body(material[name])
        assert scrub.public_body(label, lines), name
        assert not scrub.public_body("PKCS7", lines) and not scrub.public_body("EC PARAMETERS", lines), name
    assert not scrub.public_body("CERTIFICATE", _body(material["pkcs1-public"]))    # two INTEGERs end in no BIT STRING
    assert not scrub.public_body("RSA PUBLIC KEY", _body(material["spki-rsa"]))


def test_public_removed_keeps_line_numbers(made):
    """Every line end stays, so no line moves: in each of R45's line-end forms, with a last line end and without, the
    same lines go, and the line ends are the text's own."""
    _keys, material = made
    texts = [text for i in range(3) for text, _ in _kept_shapes(made, i).values()]
    texts += [text for text, _, _ in _dropped_shapes(made).values()] + list(material.values())
    for text in texts:
        for cut in (text, text.rstrip("\n")):
            lf = scrub.public_removed(cut)
            for end in ("\n", "\r\n", "\r"):
                t = cut.replace("\n", end)
                out = scrub.public_removed(t)
                assert len(_LINE_END.split(out)) == len(_LINE_END.split(t)), t[:40]
                assert _LINE_END.findall(out) == _LINE_END.findall(t), t[:40]
                assert out == lf.replace("\n", end), t[:40]


# SSH key-type headers are public in the piece test (claude-scrub's R63), and a key folder's values hide nothing of
# other keys' public material but an SSH2 key's comment (its design, section 2.4).
@pytest.fixture(scope="module")
def key_sets(tmp_path_factory):
    """(putty, sets): 5 key sets (hk_keygen.key_sets), two key folders and three other keys' sets, with puttygen's part
    when it is on PATH."""
    if not all([hk_keygen.have(t) for t in sorted(hk_keygen.TOOLS)]):
        pytest.skip("no openssl or ssh-keygen on PATH")
    putty = hk_keygen.have("puttygen", so="test_other_keys_public_material_loses_only_the_ssh2_comment did not run")
    return putty, hk_keygen.key_sets(5, tmp_path_factory.mktemp("sets"), putty)


def _hidden_by(monkeypatch, values, text):
    """Where redact() hides something in text with these stored values and no pattern: the known values and their cut
    pieces alone."""
    with monkeypatch.context() as m:
        m.setattr(scrub, "_TOKENS", [])
        m.setattr(scrub, "_VALUES", [])
        return scrub.hidden_spans(text, tuple(values))


def test_an_rsa_3072_private_line_hides_nothing_of_other_public_keys(key_sets, monkeypatch):
    """ssh-keygen's default RSA key (3072 bits) has a 9th body line that ends in its private section's `ssh-rsa` header.
    Stored line by line, its tail piece hid those 14 characters in every other RSA-3072 public key. A key type's header
    is the same in every key of the type, so it is public in the piece test."""
    _putty, sets = key_sets
    name = b"ssh-" b"rsa"
    head = struct.pack(">I", len(name)) + name
    header = base64.b64encode(head).decode()[:len(head) * 8 // 6]    # the characters its own bytes decide, 6 bits each
    key = sets[0]["rsa3072"]
    lines = _body(key)
    values = values_of(key)
    assert lines[8].endswith(header) and lines[8] in values
    for s in sets[1:4]:
        pub = s["rsa3072.pub"]
        for text in (pub, 'from="10.0.0.0/8",no-agent-forwarding ' + pub, "host.example " + " ".join(pub.split()[:2])):
            assert header in text and _hidden_by(monkeypatch, values, text) == [], text[:40]


def test_a_p256_private_line_hides_nothing_of_other_p256_public_keys(key_sets, monkeypatch):
    """An OpenSSH P-256 private key's private section copies its public blob from byte 159, on the base64 alignment
    of a `.pub` line: its 4th body line holds, from its 3rd character, the blob's 53 fixed characters (the name's and
    the curve's strings, the point's length and the 0x04 form byte), then a character with 4 bits of the point (1 of
    16). When the blob's 55th character is `/` (1 in 64), values_of stores the part before it, and its tail piece hid
    the first 54 characters of every other P-256 public key with that 54th character (R101: the flaky folder test).
    When the line's 2nd character is `/`, the part starts with the fixed prefix, and its head piece hid another key's
    blob cut there; with another `/` 1 to 7 characters past the prefix, the part hid another key's start whole. All
    three are forced here, on real keys: the fixed prefix is public in the piece test, at a piece's own start too, and
    a `/`-part of it and under 8 characters more is no value."""
    _putty, sets = key_sets
    s = struct.Struct(">I")
    head = s.pack(19) + b"ecdsa-sha2-" b"nistp256" + s.pack(8) + b"nistp256" + s.pack(65) + b"\x04"
    fixed = base64.b64encode(head).decode()[:len(head) * 8 // 6]    # the characters its own bytes decide, 6 bits each
    key = sets[0]["ecdsa256"]
    lines = key.split("\n")
    k = next(i for i, x in enumerate(lines) if fixed in x)
    assert (k, lines[k].index(fixed)) == (4, 2)    # the 4th body line (after BEGIN), from its 3rd character
    for other in sets[1:4]:
        pub = other["ecdsa256.pub"]
        blob = pub.split()[1]
        texts = (pub, 'from="10.0.0.0/8",no-agent-forwarding ' + pub, "host.example " + " ".join(pub.split()[:2]))
        assert blob.startswith(fixed)
        # the point's first character as the other key's, and no `/` in the two checkint characters before the copy
        line = lines[k][:2].replace("/", "Q") + lines[k][2:55] + blob[53] + lines[k][56:]
        end = "\n".join(lines[:k] + [line[:56] + "/" + line[57:]] + lines[k + 1:])    # the blob's 55th is `/`
        values = values_of(end)
        assert line[:56] in values and line[:56].endswith(blob[:54]), line[:56]
        for text in texts:
            assert _hidden_by(monkeypatch, values, text) == [], text[:40]
        # its 2nd character is `/`, and no other within 8 characters past the fixed prefix
        start = line[:1] + "/" + line[2:55] + line[55:63].replace("/", "Q") + line[63:]
        values = values_of("\n".join(lines[:k] + [start] + lines[k + 1:]))
        assert start[2:].split("/")[0] in values and start[2:].startswith(blob[:54])
        for text in texts + (blob[:54] + "...", blob[:40] + "..."):
            assert _hidden_by(monkeypatch, values, text) == [], text[:40]
        # and another `/` 1 to 7 characters past it, the characters before it the other key's (with no `/` among them,
        # in both): the part is the fixed prefix and under 8 characters, public, so it is no value (at 8, those would be
        # the key's own point)
        ob = blob[:54] + blob[54:61].replace("/", "Q") + blob[61:]
        for past in range(1, 9):
            part = ob[:53 + past]
            values = values_of("\n".join(lines[:k] + [line[:1] + "/" + part + "/" + line[56 + past:]] + lines[k + 1:]))
            assert (part in values) is (past == 8), past
            if past < 8:
                for text in (t.replace(blob, ob) for t in texts):
                    assert ob in text and _hidden_by(monkeypatch, values, text) == [], (past, text[:40])
    # a tail piece that starts with the fixed prefix counts from PIECE_MIN characters past it, as a head piece does
    for past, hidden in (("Ab3dEfGh", True), ("Ab3dEfG", False)):
        assert bool(_hidden_by(monkeypatch, ["Zq9" + fixed + past], "cut: " + fixed + past)) is hidden, past


def test_each_ssh_key_types_fixed_start_is_its_header_on_real_keys(key_sets):
    """SSH_HEADER_REST's bytes for each key type ssh-keygen makes, against real `.pub` blobs, with each header built
    here from the formats (RFC 5656 3.1, RFC 8709 4), not from scrub: a wrong byte gives a header no real key starts
    with, and a key of that type then counts none of its start as public, so its stored lines hide other keys' public
    starts again (R63, R101). A `.pub` line's alignment leaves out the last byte's low bits (a wrong Ed25519 length
    of 33 passed there), so the header is also looked for in SSH_HEADER_B64 at all three alignments: in one, its last
    byte is whole."""
    _putty, sets = key_sets
    s = struct.Struct(">I")
    heads = {kind: s.pack(19) + b"ecdsa-sha2-" + curve + s.pack(8) + curve + s.pack(length) + b"\x04"
             for kind, curve, length in (("ecdsa256", b"nistp256", 65), ("ecdsa384", b"nistp384", 97),
                                         ("ecdsa521", b"nistp521", 133))}
    heads["ed25519"] = s.pack(11) + b"ssh-" b"ed25519" + s.pack(32)
    heads["rsa3072"] = s.pack(7) + b"ssh-" b"rsa"    # name only: the exponent comes next
    for kind, head in heads.items():
        fixed = base64.b64encode(head).decode()[:len(head) * 8 // 6]    # the characters its own bytes decide
        for keys in sets:
            blob = keys[kind + ".pub"].split()[1]
            assert blob.startswith(fixed) and scrub.ssh_head(blob) == len(fixed), (kind, scrub.ssh_head(blob))
        for k in range(3):    # after k bytes, its whole characters, 6 bits each
            e = base64.b64encode(bytes(k) + head).decode()
            assert e[-(-8 * k // 6):(8 * k + 8 * len(head)) // 6] in scrub.SSH_HEADER_B64, (kind, k)


def test_ssh_header_parts_count_from_eight_characters():
    """A start or end of a value that is part of a key-type header's base64 counts from PIECE_MIN (8): a shorter part
    can't make a piece alone, and counted, a chance match would let a cut show up to 6 more characters."""
    assert len(scrub.SSH_HEADER_B64) == 3 * len(scrub.SSH_HEADER_NAMES)    # each name at its three byte alignments
    for h in scrub.SSH_HEADER_B64:
        assert (scrub.ssh_head(h[-7:] + "x" * 20), scrub.ssh_head(h[-8:] + "x" * 20)) == (0, 8), h
        assert (scrub.ssh_tail("x" * 20 + h[:7]), scrub.ssh_tail("x" * 20 + h[:8])) == (0, 8), h
        assert scrub.public_len(h[-8:] + "x" * 20) == 8 and scrub.public_tail("x" * 20 + h[:8]) == 8, h
        assert scrub.public_len(h + "x" * 20) == len(h) and scrub.public_tail("x" * 20 + h) == len(h), h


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


def test_public_tail_reads_a_long_run_of_breaks_back_once():
    """public_tail searched _PEM_BREAKS + PEM_TAIL at each place of a run of breaks inside a one-line key, reading the
    run to its end each time: 37 s for 65,536 spaces, 41 s for `\\n` escapes (claude-scrub's R203). It finds the last
    END line once and reads the breaks back from it, with the search's answers."""
    head, end = "-----BEGIN " "PRIVATE KEY-----", "-----END " "PRIVATE KEY-----"
    # a value is a key's only with a start after its head (the one private-key rule), so each shape has a first line's
    # start (made up, built from pieces) after the BEGIN line
    key = head + "\n" + "MIIEvQ" + "IBADAN" + "BgkqhkiG9w0BAQEFAASC"
    for run in (" " * 65_536, "\\n" * 32_768):
        for v, want in ((key + run + "x" + end, len(end)), (key + "x" + run + end, len(run) + len(end))):
            t0 = time.process_time()
            assert scrub.public_tail(v) == want
            # 5 s of CPU: the search took 37 s here and the walk back takes a few milliseconds, so a regression fails
            # and load doesn't
            assert time.process_time() - t0 < 5
    # and the search's answers on random shapes after a BEGIN: spaces, line ends, `\n` and `\r` behind backslash runs,
    # bare backslashes, n and r, END lines alone and glued
    search = re.compile(scrub._PEM_BREAKS + scrub.PEM_TAIL)
    toks = [" ", "\t", "\n", "\r\n", "\\n", "\\\\n", "\\r", "\\", "n", "r", "x", chr(0xa0), chr(0x2028), end,
            "-----END EC " "PRIVATE KEY-----", "-----END " "PRIVATE KEY", "-----", head]
    for _ in range(5000):
        v = key + "".join(_P2A.choice(toks) for _ in range(_P2A.randrange(14)))
        if scrub._pem_value(v):
            m = None
            for m in search.finditer(v, re.search(scrub.PEM_HEAD, v).end()):
                pass
            assert scrub.public_tail(v) == max(len(v) - m.start() if m else 0, scrub.ssh_tail(v)), v


def _folder(s, i):
    """Key set s as a key folder (claude-scrub's design, section 2.4): file name -> text. i names its known_hosts
    line's host."""
    files = {}
    for kind in hk_keygen.SSH_KINDS:
        pub = s[kind + ".pub"].strip()
        files.update({kind: s[kind], kind + ".pub": pub + "\n",
                      "authorized_keys-" + kind: 'from="10.0.0.0/8",no-agent-forwarding ' + pub + "\n",
                      "known_hosts-" + kind: "host%d.example " % i + " ".join(pub.split()[:2]) + "\n"})
    for kind in hk_keygen.PUTTY_KINDS:
        files["ppk-" + kind], files["ppkpub-" + kind] = s["ppk-" + kind], s["ppkpub-" + kind]
    files.update({"sshcom": s["sshcom"], "sshcompub": s["sshcompub"], "combined": s["rsa.key"] + s["rsa.crt"],
                  "ec.crt": s["ec.crt"]})
    return files


def _private_lines(s):
    """Key set s's private lines: its OpenSSH keys' and RSA key's body lines, the SSH2 key's, and the .ppk keys'
    Private-Lines."""
    out = [x for kind in hk_keygen.SSH_KINDS for x in _body(s[kind])] + _body(s["rsa.key"]) + _body(s["sshcom"])
    for kind in hk_keygen.PUTTY_KINDS:
        lines = s["ppk-" + kind].splitlines()
        k = next(i for i, x in enumerate(lines) if x.startswith("Private-" "Lines:"))
        out += lines[k + 1:k + 1 + int(lines[k].split(":")[1])]
    return out


def _others(s):
    """Key set s's public material as other text shows it, 27 texts: each .pub line alone, with an option and as a
    known_hosts line; the .ppk keys' OpenSSH public keys; the SSH2 public block; both certificates."""
    out = []
    for kind in hk_keygen.SSH_KINDS:
        pub = s[kind + ".pub"]
        out += [pub, 'from="x" ' + pub, "h " + " ".join(pub.split()[:2]) + "\n"]
    return out + [s["ppkpub-" + kind] for kind in hk_keygen.PUTTY_KINDS] + [s["sshcompub"], s["ec.crt"], s["rsa.crt"]]


def test_other_keys_public_material_loses_only_the_ssh2_comment(key_sets, monkeypatch, capsys):
    """Two key folders stored, then three other key sets' public material of the same kinds read. Every private line is
    a value, and what the folders' values hide of the other keys' public text lies in an SSH2 public block's
    `Comment: "rsa-key-<date>"` line alone: puttygen gives every RSA key made on one day that comment, and the folder's
    SSH2 private key stores it as a header line (header lines are free text, so they stay stored: the accepted cost)."""
    putty, sets = key_sets
    if not putty:
        pytest.skip("no puttygen on PATH")
    kept = private = hit = texts = chars = total = 0
    outside = []    # hidden spans that lie in no such Comment line
    for i, s in enumerate(sets[:2]):
        values = list(dict.fromkeys(v for text in _folder(s, i).values() for v in values_of(text)))
        lines = [x for x in _private_lines(s) if len(x) >= MIN_CHARS]    # a shorter one is no value
        kept, private = kept + sum(x in values for x in lines), private + len(lines)
        for text in (t for other in sets[2:] for t in _others(other)):
            spans = _hidden_by(monkeypatch, values, text)
            for a, b in spans:
                start, end = text.rfind("\n", 0, a) + 1, text.find("\n", a)
                end = len(text) if end < 0 else end
                if not (text[start:end].startswith('Comment: "rsa-key-') and b <= end):
                    outside.append((text[:24], text[a:b]))
            texts, total, hit = texts + 1, total + len(text), hit + bool(spans)
            chars += sum(b - a for a, b in spans)
    with capsys.disabled():    # the figure, for the stage's acceptance (shown when the test runs without -n)
        print("\n   private lines stored %d of %d; other keys' public texts hit %d of %d, characters hidden %d of %d "
              "(%d spans outside a Comment line)" % (kept, private, hit, texts, chars, total, len(outside)))
    assert kept == private and not outside, outside[:3]

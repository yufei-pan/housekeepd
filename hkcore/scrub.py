r"""Secret patterns out of text that leaves this machine or housekeepd: every push, the triage model's why, and every
answer of the API (web.py's door, `redact_tree`).

It is built against accidental leaks, with simple rules; the shapes it doesn't cover are in docs/limitations.md. Every
rule looks at the same text, never at another rule's result, and what redact() hides is the union of their hits:
- a known value (`known`: the config's secrets and what secretfiles reads) in each form a writer gives it, and the start or
  end of one that a cut left (_known_spans);
- a private key (key_spans);
- a token of a format the rules know (TOKEN_RULES), and the value after a name that marks a secret (VALUE_RULES).

TOKEN_RULES, VALUE_RULES and PLACEHOLDERS, with the names they use, are copied from claude-scrub (its claude_scrub.py, first
at commit 3e79b19fb11d9bf272d063182ef39cdb7162cc20, 2026-11-07); a change there is copied again. An R or S number beside a
rule is one of its design notes'.

Terminal codes (ANSI: CSI, charset
designators, OSC, raw, JSON-escaped, spelled out or in caret form) are read two ways besides the text as it is, as in
claude-scrub: each code one space on the lines that hold one (S19, R44), and the text with its codes out (S48, S79,
S90, S98, S104, S107: the strip pass). How the rules are applied is housekeepd's own: the union of every rule's hits (_hidden),
not rewriting in turn, each code one space (claude-scrub collapses it to a private-use character), and the strip
pass reading codes that only spaces and codes follow to the end of the text as gone (strip_codes). When
claude-scrub's patterns change, copy them
again and name the change here."""
import array
import bisect
import functools
import hashlib
import html
import json
import re
import threading
from urllib.parse import quote, quote_plus

from hkcore.blocks import one_line, strip_spans

REDACTED = "[redacted]"
KNOWN_MIN = 6        # a `known` value shorter than this is skipped: it would wipe ordinary words
# A cut that isn't scrub.cut (cut_bytes, a [:n], `head -c`) can leave the start or the end of a known value: as a whole
# run of a key's characters, this long or longer, it is hidden too. 16: the shortest value that looks like a key (below),
# and longer than the start every key of a vendor shares (`sk-ant-api03-` is 13; only PyPI's, 20, is longer). The letter
# of a JSON escape before the run (`\n`) is no part of it.
PIECE_MIN = 16
_PIECE = re.compile(r"(?:\\[nrt]|(?<![A-Za-z0-9+/_-]))((?=[A-Za-z0-9+/_=-]{%d})[A-Za-z0-9+/_-]++=*)" % PIECE_MIN)
# What a key looks like (key_shaped): 16 or more of a key's characters, its padding counted (a docker `auth` of 14 and
# `==`), with a run of 12 or more letters and digits that holds both. 16: under the shortest key format the rules know (an
# AWS key id is 20). 12 keeps a uuid4's last group and most random tokens, and of the model ids, regions, project ids and
# paths measured only `postgresql16` has such a run.
_KEY_SHAPE = re.compile(r"(?=.{16})[A-Za-z0-9+/_-]+=*")
_KEY_RUN = re.compile(r"[A-Za-z0-9]{12,}")

# ---------------------------------------------------------------- copied from claude_scrub.py -------------------
SCHEME = r'[a-z][a-z0-9+.\-]{0,31}://'
VC = r'''[^\s"'\\`,;()\[\]{}<>|&\x00]'''                  # a value char: stops at quotes, escapes and code punctuation
VAL = rf'''(?!{SCHEME})(?![$<*%./~=:]){VC}{{8,}}+(?!\()'''  # possessive, so a name before "(" (a call) is no value
SEP = r'''(?:\\*["'])?[ \t]*(?:=>|:=|[:=])[ \t]*(?:\\*["'])?'''
KEYWORD = (r'''(?:(?:(?<![A-Za-z])|(?<=\\[nrt]))(?<!--- )(?i:pass|pwd|pw)|(?i:password|passwd|passphrase|secret|token|api[_\-]?key|'''
           r'''apikey|access[_\-]?key|secret[_\-]?key|private[_\-]?key|auth[_\-]?key|authkey|credential|cookie))s?''')
QUOTED_KEY = KEYWORD + r'''["']?[ \t]*(?:=>|:=|[:=])[ \t]*'''  # then a value in quotes, taken whole
PLACEHOLDERS = {'pass', 'password', 'passwd', 'pw', 'pwd', 'secret', 'token', 'pass123'}


def mixed(v):  # letters and digits: a value, not a word or a number
    return re.search(r'[A-Za-z]', v) is not None and re.search(r'[0-9]', v) is not None


def not_placeholder(v):
    return v[:1] not in '${<*[' and v.lower() not in PLACEHOLDERS and set(v) - set('x*')


# A short-flag value that not_placeholder drops, refused inside the rule too (claude-scrub's change of 2026-12-07): a
# word of PLACEHOLDERS in any case, or a run of `x` and `*`, then the value's end (no character of the value's class
# follows). Built from PLACEHOLDERS, so the two can't drift; sorted, so the pattern's text is the same in every process
# (a set's order is not).
PLACEHOLDER_VALUE = ('(?i:' + '|'.join(re.escape(w) for w in sorted(PLACEHOLDERS)) + r''')(?![^\s"'\\`…])'''
                     r'''|[x*]+(?![^\s"'\\`…])''')


def nc_app_password(v):
    return all(re.search(c, v) for c in ('[a-z]', '[A-Z]', '[0-9]'))


TOKEN_RULES = [  # (name, pattern); the whole match is the secret
    ('anthropic-key', r'sk-ant-[A-Za-z0-9]{2,8}-[A-Za-z0-9_\-]{20,}'),
    ('openrouter-key', r'sk-or-v1-[A-Za-z0-9]{32,}'),
    ('openai-key', r'sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}|(?:(?<![A-Za-z0-9_\-])|(?<=\\[nrt]))sk-[A-Za-z0-9]{32,}'),
    ('github-token', r'gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}'),
    ('gitlab-token', r'glpat-[A-Za-z0-9_\-]{20,}'),
    ('google-api-key', r'AIza[0-9A-Za-z_\-]{35}'),
    ('google-aq-key', r'(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))AQ\.[A-Za-z0-9_\-]{40,}'),
    ('google-oauth', r'ya29\.[0-9A-Za-z_\-]{20,}|(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))1//0[0-9A-Za-z_\-]{40,}'),
    ('aws-key-id', r'(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])'),
    ('slack-token', r'xox[abposr]-[0-9A-Za-z\-]{10,}'),
    ('huggingface-token', r'(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))hf_[A-Za-z0-9]{30,}'),
    ('jina-key', r'jina_[A-Za-z0-9_\-]{30,}'),
    ('groq-key', r'gsk_[A-Za-z0-9]{40,}'),
    ('xai-key', r'(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))xai-[A-Za-z0-9]{40,}'),
    ('replicate-token', r'(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))r8_[A-Za-z0-9]{30,}'),
    ('tailscale-key', r'tskey-[a-z]+-[A-Za-z0-9]{6,}-[A-Za-z0-9]{10,}'),
    ('npm-token', r'npm_[A-Za-z0-9]{36}'),
    ('pypi-token', r'pypi-AgE[A-Za-z0-9_\-]{50,}'),
    ('docker-pat', r'dckr_pat_[A-Za-z0-9_\-]{20,}'),
    ('stripe-key', r'(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))[sr]k_(?:live|test)_[A-Za-z0-9]{20,}'),
    ('telegram-bot-token', r'(?<![0-9])[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}'),
    # Firebase's legacy FCM server key: `AAAA`, 7 characters, `:APA91b`, then 134 (152 in all).
    ('fcm-server-key', r'(?:(?<![A-Za-z0-9+/_\-])|(?<=\\[nrt]))AAAA[A-Za-z0-9_\-]{7}:APA91b[A-Za-z0-9_\-]{134,}'),
    # An Azure Entra (AD) client secret: 3 characters, a digit, `Q~`, then 31 to 34 (gitleaks' azure-ad-client-secret;
    # Entra writes 40 characters, 3 + a digit + `Q~` + 34, and 31 is gitleaks' floor for older ones).
    # It holds dots and tildes, so without a rule 15% of stored ones had no pieces (no 12-run, or a name's end).
    ('azure-client-secret', r'(?:(?<![A-Za-z0-9_~.\-])|(?<=\\[nrt]))[A-Za-z0-9_~.]{3}[0-9]Q~[A-Za-z0-9_~.\-]{31,34}'),
    ('sendgrid-key', r'SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}'),
    # A header that holds a second `eyJ` with 8 characters or more after it is read from that one, so a text is read in
    # one pass: what shows of such a header is its public start, never the payload or the signature. The `+` after the
    # header's count is possessive (Python 3.11 on; this runs on the hub alone): the `\.` after it is no character of the
    # header's, so there is nothing to go back to, and nothing is kept for it.
    ('jwt', r'eyJ(?:(?!eyJ[A-Za-z0-9_\-]{8})[A-Za-z0-9_\-]){8,}+\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}'),
    # Each form's parameter head is a named group, as in claude-scrub. The lengths and classes are each format's own (claude-scrub's R213, R215, R217, R219,
    # R220):
    # - crypt(5)'s format: bcrypt's `$2a$`, `$2b$`, `$2x$` and `$2y$` (and the first, `$2$`) with a 2-digit cost, then
    #   53 (22 of salt, 31 of hash); sha-crypt's salt of 0 to 16 and md5crypt's and apr1's of 0 to 8, any character but
    #   `$`, `:` and a line end, whitespace left out so prose is no salt (libxcrypt and openssl write an empty one, and
    #   take `web-01` or `my_salt`), then 43 (SHA-256) or 86 (SHA-512) and 22 of hash; yescrypt's and gost-yescrypt's
    #   salt, and scrypt's after its N, r and p in 11 characters, of 0 to 86, then 43 of hash; sha1crypt's `$sha1$` and
    #   rounds, a salt of 1 to 64, then 28 of hash (what libxcrypt writes: crypt(5)'s own pattern asks for 40 or more,
    #   which none of its hashes has); SunMD5's `$md5` and its rounds, 8 of salt, `$` or `$$`, then 22 of hash;
    # - argon2's salt and hash in base64, with `v=` or without (argon2 1.0), of any length;
    # - Django's (its django/contrib/auth/hashers.py): PBKDF2's `pbkdf2_sha256$` or `pbkdf2_sha1$`, the iterations, a
    #   salt of letters and digits of any length (Django sets no limit), then the hash in padded base64: 27 or more
    #   before the `=`, SHA-1's 20 bytes (SHA-256's 32 are 43); scrypt's `scrypt$`, n, the salt, r and p, then 86
    #   before `==` (its dklen, 64 bytes); and the labels it writes before argon2's and bcrypt's own forms (`argon2`,
    #   `bcrypt$`, `bcrypt_sha256$`: `argon2$argon2id$...`, `bcrypt$$2b$...`), as Nextcloud writes its hash version
    #   (`<digits>|`).
    # The first character every form starts with (a `$`, a label's digit, the `a`, `b`, `p` or `s` of argon2, bcrypt,
    # pbkdf2 or scrypt) is checked first, so a place no form starts at costs one test: on the host-text corpus the
    # rule took 0.27 s per MB without it and 0.065 with it (0.072 without the forms of claude-scrub's R217-R220).
    # A word's start has the edge the other token rules have, a JSON escape too (claude-scrub's R216), and a label's
    # digits start only where their run starts, so a long run of digits is read once.
    ('password-hash', r'(?=[$0-9abps])'
                      r'(?:(?P<bcrypt>(?:bcrypt(?:_sha256)?\$|(?<![0-9])[0-9]++\|)?\$2[abxy]?\$[0-9]{2}\$)'
                      r'[./A-Za-z0-9]{53}'
                      r'|(?P<argon2>(?:argon2|(?<![0-9])[0-9]++\|)?\$argon2(?:id|i|d)\$(?:v=[0-9]+\$)?'
                      r'm=[0-9]+,t=[0-9]+,p=[0-9]+\$)[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+'
                      r'|(?P<shacrypt>\$[56]\$(?:rounds=[0-9]+\$)?)[^\s$:]{0,16}\$[./A-Za-z0-9]{43,86}'
                      r'|(?P<yescrypt>\$g?y\$[./A-Za-z0-9]+\$)[./A-Za-z0-9]{0,86}\$[./A-Za-z0-9]{43}'
                      r'|(?P<md5crypt>\$(?:1|apr1)\$)[^\s$:]{0,8}\$[./A-Za-z0-9]{22}'
                      r'|(?P<scrypt>\$7\$[./A-Za-z0-9]{11})[./A-Za-z0-9]{0,86}\$[./A-Za-z0-9]{43}'
                      r'|(?P<sha1crypt>\$sha1\$[1-9][0-9]+\$)[./A-Za-z0-9]{1,64}\$[./A-Za-z0-9]{28}'
                      r'|(?P<sunmd5>\$md5(?:,rounds=[1-9][0-9]+)?\$)[./A-Za-z0-9]{8}\$\$?[./A-Za-z0-9]{22}'
                      r'|(?P<django>(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))pbkdf2_sha(?:1|256)\$[0-9]+\$)'
                      r'[A-Za-z0-9]+\$[A-Za-z0-9+/]{27,}={0,2}'
                      r'|(?P<djangoscrypt>(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))scrypt\$[0-9]+\$)'
                      r'[A-Za-z0-9]+\$[0-9]+\$[0-9]+\$[A-Za-z0-9+/]{86}={0,2})'),
    # X's app-only bearer token: a run of `A`s, then URL-encoded base64 (`%2B`, `%2F`, `%3D`). 20 and 60: X's one
    # documented example, 21 `A`s then 95 characters (claude-scrub's R14, R46). The run is possessive: it takes every
    # `A`, so a run of `A`s alone (base64 of zero bytes) is no token. No match starts inside a run of base64 or base64url (`_`, `-`): one-line base64url of binary data
    # had runs of `A`s after its `-` and `_` (314 hits on 211 MB of encoded binaries, claude-scrub's R212). A match
    # starts after a JSON escape, as the other rules' do (R216), and after a URL-encoded delimiter, `%20 %22 %26 %27
    # %2C %3A %3D %3F` in either case (a token in a query string or an encoded header, R221); `%2B` and `%2F` stay
    # out, being base64's own, and so do `%0A`, `%0D` and `%09` for now: URL-encoded base64 wrapped in lines puts a
    # line of zero bytes' `A`s after `%0A` (a known limitation, docs/limitations.md; claude-scrub's R228).
    # The `A` is checked before the edges: 0.037 s per MB of host text without that, 0.006 with it.
    ('x-bearer-token', r'(?=A)(?:(?:(?<![A-Za-z0-9+/%_\-])|(?<=\\[nrt]))|(?<=%(?:2[0267Cc]|3[AaDdFf])))'
                       r'A{20,}+[A-Za-z0-9%]{60,}'),
]
VALUE_RULES = [  # (name, pattern, check); group 1 is the secret
    ('url-password', SCHEME + r'''[^\s/:@"'<>\\]*:([^\s/@"'<>\\`…]{3,})@''', not_placeholder),
    ('authorization-token', r'''(?i:authorization)["']?[ \t]*[:=][ \t]*["']?(?i:token|bot)[ \t]+'''
                            r'''([A-Za-z0-9_\-.~+/]{16,}=*)''', mixed),
    # `%`: a URL-encoded token (`%2B`, `%2F`, `%3D`) is one value, not cut at its first escape (claude-scrub's
    # R19); but no `%20`, as a b64token holds no space (RFC 6750): a link's `Basic%20Concepts/dRAID%20Howto.html` is
    # no value (claude-scrub's R227). The value also after `Bearer%20` and form encoding's `Bearer+`: a header written
    # into a URL or a form (`Authorization%3A%20Bearer%20...`, `Authorization%3A+Bearer+...`; claude-scrub's R221,
    # R226). Both groups repeat possessively: a greedy group keeps a frame per repeat, 1.43 GB for 10 million spaces
    # after `bearer` (R226).
    ('bearer-token', r'''(?i:bearer|basic)(?:[ \t+]|%20)++((?:[A-Za-z0-9_\-.~+/]|%(?!20)[0-9A-Fa-f]{2}){16,}+=*)''',
     mixed),
    ('sshpass', r'''sshpass[ \t]+-p[ \t]*(?:\\*["'])?([^\s"'\\`…]{4,})''', not_placeholder),
    # The command as a word (not "*/mysql'" in a find), and the flag before any | ; & that ends it. mysql's `-p` may be
    # the first argument (claude-scrub's change of 2026-12-07): the options before it are optional and tried first, so
    # a command the rule took before is taken the same way; only when no later `-p` on the line matches is the first one
    # tried. A value not_placeholder drops is refused in the regex too: one whose first character is a placeholder's
    # (`$ { < * [`), one of its words or a run of `x` and `*` (PLACEHOLDER_VALUE). not_placeholder still decides, but a
    # match it drops has used up its text, so a later `-p$PW`, `-pPASSWORD` or `-pxxxx` on the line hid a first `-p`
    # value; refused in the regex, the first one is tried.
    # `-p` before find's print and prune primaries as whole words (`rint`, `rint0`, `rintf`, `rune`) is no value, so
    # a find after a path or name ending in mysql is no false hit, and a password of those letters is shown; one going
    # on with a letter, a digit or `_` is a value.
    ('short-flag', r'''(?:(?<![\w.\-])|(?<=\\[nrt]))(?:(?:mysql|mariadb|mysqldump|mysqladmin)[ \t]'''
                   r'''(?:[^\n|;&]{0,200}?[ \t])?-p(?=[^\s-])(?!(?:rint[f0]?|rune)\b)|'''
                   r'''(?:docker|podman)[ \t]+login[ \t][^\n|;&]{0,200}?(?<=[ \t])-p[ \t]+|'''
                   r'''redis-cli[ \t][^\n|;&]{0,200}?(?<=[ \t])-a[ \t]+)(?:\\*["'])?(?![${<*\[]|''' + PLACEHOLDER_VALUE
                   + r''')([^\s"'\\`…]{4,})''',
     not_placeholder),
    ('curl-user', r'''curl[^\n]{0,300}?(?:[ \t]-u|--user)[ \t]+(?:\\*["'])?[^\s:"'\\/]+:([^\s"'\\@]{4,})''',
     not_placeholder),
    ('cli-flag', r'''(?i:--(?:[a-z0-9]+-)*(?:password|passwd|passphrase|pass|token|secret|api-?key|auth-?key|'''
                 r'''authkey|access-?key))(?:=|[ \t]+)(?:\\*["'])?(''' + VAL + ')', mixed),
    ('key-value', QUOTED_KEY + r'''"((?![$<{*%\[])[^\s"\\]{8,200})"''', mixed),
    ('key-value', QUOTED_KEY + r"""'((?![$<{*%\[])[^\s'\\]{8,200})'""", mixed),
    ('key-value', KEYWORD + SEP + '(' + VAL + ')', mixed),
    ('password-word', r'''(?:(?<![A-Za-z])|(?<=\\[nrt]))(?i:password)[ \t]+(?:\\*["'])?(''' + VAL + ')', mixed),  # .netrc, SQL
    ('nextcloud-app-password', r'(?:(?<![A-Za-z0-9\-])|(?<=\\[nrt]))([A-Za-z0-9]{5}(?:-[A-Za-z0-9]{5}){4})(?![A-Za-z0-9\-])',
     nc_app_password),
]


# ---------------------------------------------------------------- end of the copy -------------------------------


# A private key in text is runs of base64 near its armour lines, whatever stands between the runs: a journal's prefix or a
# quote mark on every line, a colour, JSON's escapes. So a key is found by a walk over the runs, and only the runs are
# hidden, never the text between them: a line of a log keeps its time and its words. A run counts when it is within
# KEY_REACH after a BEGIN line, after a run that starts as every DER or OpenSSH private key does (a key with no BEGIN line)
# or after another such run that is as long as a key's line; and the same way back from an END line.
#
# The base64 every DER private key starts with (derived and checked on 200 keys of each type): a SEQUENCE, then the version
# INTEGER 0 or 1 in each length form (PKCS#1, PKCS#8, SEC1); or a SEQUENCE then the PKCS#5 (1.2.840.113549.1.5) or
# PKCS#12-PBE (1.2.840.113549.1.12.1) OID to the end of its arc, for encrypted PKCS#8, its short forms for keys under 256
# and under 128 bytes too. And OpenSSH's magic, `openssh-key-v1` and its NUL. A diff's `+` may stand before either.
_KEY_START = re.compile(
    r"\+?(?:b3BlbnNzaC1r" "ZXktdjEA"
    "|M[A-P][AEIMQUYcgkosw048]CAQ[A-H]|MI[E-H].AgE[AB]|MI[I-L]..[AQgw]IBA[A-f]"
    "|MI[I-L]..[DTjz][A-D].Bg[ko]qhkiG9w0B(?:BQ|DAE)|MI[GH].M..GC(?:SqGSIb3DQEF|iqGSIb3DQEM)|M[A-H].w.AYKKoZIhvcNAQwB)")
# An armour line (BEGIN or END, and its label), or a run of base64: 12 characters or more, padding counted, with both cases,
# as nearly every key line has and hex ids, sha256 sums and most words have not. What is left of a line under 12 shows.
_KEY_PARTS = re.compile(
    r"-----(BEGIN|END) ([A-Z0-9 ]+)-----"
    r"|(?:\\[nrt]|(?<![A-Za-z0-9+/]))((?=[A-Za-z0-9+/=]{12})(?=[A-Za-z0-9+/]*[a-z])(?=[A-Za-z0-9+/]*[A-Z])[A-Za-z0-9+/]++={0,2})")
KEY_LINE = 40    # a run this long is a key's line and no word, so the walk goes on from it: the narrowest wrap tested
# How far from an armour line or a key's line the next run may start. 4,096: of the reaches measured from 1,024 to 12,288 the
# smallest at which no line of 23 types of throwaway keys shows in the tests' 17 shapes, nor in journalctl's JSON at the
# size of the largest real entries (1,606 characters each; that JSON inside another JSON string shows a few). A longer one
# hides more single words behind a key with no END line.
KEY_REACH = 4096


def key_spans(text, left=0):
    """Where `text` holds the base64 of a private key, and how far past its end a key still open there reaches (0 when
    none is). `left` is that answer for the text before this one, so a run's output is read on as it comes
    (web._LineDoor); only what stands before an END line needs the text as a whole."""
    parts, spans, reach = list(_KEY_PARTS.finditer(text)), [], left
    for m in parts:
        if m.group(1):    # any other armour line ends a key's reach: a certificate after a key stays readable
            reach = m.end() + KEY_REACH if m.group(1) == "BEGIN" and "PRIVATE KEY" in m.group(2) else 0
            continue
        x, y = m.span(3)
        starts = _KEY_START.match(text, x)
        if starts or x < reach:
            spans.append((x, y))
            if starts or y - x >= KEY_LINE:
                reach = y + KEY_REACH
    floor = len(text)
    for m in reversed(parts):
        if m.group(1):
            floor = m.start() - KEY_REACH if m.group(1) == "END" and "PRIVATE KEY" in m.group(2) else len(text)
            continue
        x, y = m.span(3)
        if y > floor:
            spans.append((x, y))
            if y - x >= KEY_LINE:
                floor = x - KEY_REACH
    return spans, max(0, reach - len(text))


def key_shaped(v):
    """Whether a value looks like a key: a token rule matches it whole (a vendor's key may have a `-` or `_` every few
    characters), or it has a key's shape (_KEY_SHAPE, _KEY_RUN)."""
    return any(rx.fullmatch(v) for rx in _TOKENS) or (
        _KEY_SHAPE.fullmatch(v) is not None and any(mixed(run) for run in _KEY_RUN.findall(v)))


_TOKENS = [re.compile(p) for _, p in TOKEN_RULES]
_VALUES = [(re.compile(p), check) for _, p, check in VALUE_RULES]
# The shortest text any rule can change: a known value of KNOWN_MIN characters. Every pattern needs more (its shortest
# match is 9, `url-password`'s `a://:xxx@`); a test computes that from the rules, so adding a shorter rule fails there.
# A string shorter than this comes back from redact() as it is, which is exact and spares the door every rule on the
# short strings an answer is mostly made of (1,790 of the status's 2,781 on 2026-11-07).
SHORTEST = KNOWN_MIN


def _forms(v):
    """A known value as text holds it: as it is, and as one writer writes it: JSON (its non-ASCII letters escaped or not,
    `/` as PHP escapes it, `&<>` as Go does, JSON inside JSON), a URL (what each program leaves as it is differs: a `/`,
    a space as `+`, JavaScript's `!'()*`; either case of the hex), HTML, and a quote inside a shell's single quotes. A
    value of letters and digits has one form."""
    js, raw = json.dumps(v)[1:-1], json.dumps(v, ensure_ascii=False)[1:-1]
    urls = [quote_plus(v, errors="replace"), *(quote(v, safe, errors="replace") for safe in ("", "/", "!'()*"))]
    page = html.escape(v)
    return {v, js, raw, json.dumps(js)[1:-1], js.replace("/", "\\/"), page, page.replace("&#x27;", "&#39;"),
            re.sub("[&<>]", lambda m: "\\u%04x" % ord(m.group()), raw), v.replace("'", "'\\''"),
            *urls, *(re.sub("%..", lambda m: m.group().lower(), u) for u in urls)}


# Two sets: the daemon asks only for the live one (Config.secrets(), one equal tuple until a secret file changes) and
# for none (a redact with no known values).
@functools.lru_cache(maxsize=2)
def _known(known):
    """`known` (a tuple) as (every form of every value, the key-shaped values by their first and by their last PIECE_MIN
    characters). Only a value that looks like a key has pieces: the start of a `NAME=value` line is the name."""
    values = {str(k) for k in known if k and len(str(k)) >= KNOWN_MIN}
    ends = {}
    for v in filter(key_shaped, values):
        for end in {v[:PIECE_MIN], v[-PIECE_MIN:]}:
            ends.setdefault(end, []).append(v)
    return tuple(set().union(*map(_forms, values))), ends


def _known_spans(text, known):
    """Where `text` holds a known value in one of its forms, or a piece of one that a cut left."""
    forms, ends = _known(tuple(known))
    spans = []
    for form in forms:
        at = text.find(form)
        while at >= 0:
            spans.append((at, at + len(form)))
            at = text.find(form, at + len(form))
    for m in _PIECE.finditer(text) if ends else ():
        run = m.group(1)
        if any(v.startswith(run) or v.endswith(run) for end in (run[:PIECE_MIN], run[-PIECE_MIN:]) for v in ends.get(end, ())):
            spans.append(m.span(1))
    return spans


def redact(text, known=()):
    """`text` with every secret replaced by [redacted]: the union of every rule's hits on the text (_hidden, _hits: the
    private-key blocks, the `known` values, any piece of one a cut left, claude-scrub's token patterns and its value
    patterns), hits that overlap or touch one [redacted]. Every rule scans all of it, marker-shaped text too, so
    nothing inside brackets escapes; only an exact marker
    (`[redacted]`, `[redacted 12]`: nothing but digits, so it holds no secret) is set aside, and of a named marker
    (`[redacted 12 7lwg7]`) only its `[redacted 12`: the tag is scanned like any text, so a secret typed where a tag goes
    is hidden like anywhere. So a known value such as `redacted` can't cut into one and the door leaves the notes view
    as it is. The notes view is the same pipeline, numbered and named (notes_view)."""
    s = str(text)
    if len(s) < SHORTEST:
        return s
    s, marks, _ = _hidden(s, known, _PLAIN_MARK)
    return _render(s, marks, lambda k, raw, literal: raw if literal else REDACTED)


def redact_next(text, known, left):
    """redact() for the next whole lines of an output that comes in pieces: what it makes of them, and the `left` to give
    with the lines after them (0 with the first)."""
    s, marks, left = _hidden(text, known, _PLAIN_MARK, left)
    return _render(s, marks, lambda k, raw, literal: raw if literal else REDACTED), left


def redact_tree(value, known=()):
    """`value` as json.loads could give it (dicts, lists, strings, numbers, bools, None) with every string redacted,
    dict keys included; anything else as it is. Two keys that redact alike stay two entries: the second is `[redacted]
    2`, the next `[redacted] 3`, so no answer loses one."""
    known = tuple(known)
    return _tree(value, lambda s: redact(s, known))


def _tree(value, one):
    if isinstance(value, str):
        return one(value)
    if isinstance(value, (list, tuple)):
        return [_tree(v, one) for v in value]
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if isinstance(k, str):
                k = new = one(k)
                n = 1
                while new in out:
                    n += 1
                    new = "%s %d" % (k, n)
                k = new
            out[k] = _tree(v, one)
        return out
    return value


class Door:
    """redact_tree for an answer that is polled (the status every 2 s under `hk dashboard --watch`), with a memo of the
    strings of its last answer: a poll's answer is mostly the strings of the one before, and a string redacts alike
    under the same known set. Exact, and bounded by one answer: each call keeps only the strings it saw, and a new known
    set starts it empty. The memo is one tuple, (known set, strings), read once and replaced whole, so a call never
    pairs a set with another call's strings. Measured 2026-11-07 on a copy of the store (142 made-up secrets): a status
    poll took 35.6 ms of the daemon's CPU with redact_tree, 5.1 ms with this (4.9 with no door), so two 2 s watches
    cost 18 CPU s an hour, not 128 against the housekeepd card's 120 warn."""

    def __init__(self):
        self._memo = (None, {})

    def tree(self, value, known=()):
        known = tuple(known)
        memo_known, memo = self._memo
        last = memo if known == memo_known else {}
        seen = {}

        def one(s):
            if len(s) < SHORTEST:
                return s
            r = last.get(s)
            if r is None:
                r = redact(s, known)
            seen[s] = r
            return r

        out = _tree(value, one)
        self._memo = (known, seen)    # two answers at once: either one's strings will do for the next
        return out


# Text shaped like a marker, however damaged: `[redacted]`, a numbered one, one garbled inside its brackets, any case
# and space after the `[`, closed or not (then only `[redacted` itself). The notes view sets it aside before the rules
# run and hides it whole, numbered, its raw text itself, so marker text already in the notes round-trips; a save refuses
# any that is left once the numbered markers are put back. Only the view: redact() scans it like any text. Not
# claude-scrub's `[REDACTED:label]` (a `:` after the word): a line a turn copied from its tool output is text as typed,
# not a damaged marker refused in words it can't act on. A numbered marker has 1 to 4 digits: an 8,192-byte note holds
# at most ~1,365 hidden values (6 or more characters each, KNOWN_MIN), and no known value fits in 4 digits, so a
# digits-only password of 6 or more inside `[redacted ...]` is never taken for a marker.
# A named marker `[redacted 3 7lwg7]` matches it too: the view names each marker by its view (view_tag).
MARK = re.compile(r"(?i)\[\s*redacted(?!:)(?:[^\[\]\n]*\])?")
# A view's tag: the digits and the 20 lowercase consonants other than `y`, so no tag spells a word in text people read
# (no vowel, no `y`); lowercase only, since nobody types a tag, people copy it.
TAG_ALPHABET = "0123456789bcdfghjklmnpqrstvwxz"
# 5 symbols: under KNOWN_MIN (6), the shortest text any rule hides (pieces need PIECE_MIN, 16; every pattern 9 or more),
# so a tag alone is never a hit and the door leaves every view as it is, for any tag. 30^5 = 24.3 million tags: a save
# holding another view's markers (every write gives a new tag: view_tag) slips through 1 in 24.3 million times, and
# only does harm when the numbers moved.
TAG_LEN = 5
# A numbered marker, its view's tag optional: `[redacted N]` with no tag means value N of the view `read` names.
_NUMBERED = re.compile(r"\[redacted ([1-9][0-9]{0,3})(?: ([%s]{%d}))?\]" % (TAG_ALPHABET, TAG_LEN))
UNTAGGED = re.compile(r"\[redacted [1-9][0-9]{0,3}\]")    # a numbered marker with no tag (hk's stderr line)
# What redact() sets aside: a marker that holds no secret, `[redacted]` or `[redacted 12]`; of a named marker only its
# `[redacted 12` (digits), so the tag after it is scanned like any text and a secret typed where a tag goes is hidden.
_PLAIN_MARK = re.compile(r"\[redacted(?: [0-9]{1,4})?\]|\[redacted [0-9]{1,4}(?= [%s]{%d}\])" % (TAG_ALPHABET, TAG_LEN))


def view_tag(untagged, updated):
    """The tag that names a notes view: SHA-256 of the notes' stored `updated` (the write the view shows: repr of the
    float, empty for notes never written) and the view with its markers unnamed (`untagged`, UTF-8 with lone surrogates
    passed, since stored notes can hold one), its first 8 bytes as a big-endian number, written as TAG_LEN symbols of
    TAG_ALPHABET. The view alone is not enough: a save that only reorders hidden values (two alike lines swapped) leaves
    the view byte for byte as it was while each number now stands for another value, and every write changes
    `updated` (Store.set_host_note). No key and no process state, so the same after a restart; it says nothing secret
    (the view a reader was shown, and when the notes were written). Part of the format: changing it makes every copy
    held then a 409 `other_view` once. `updated` is required here, in notes_view and in restore (None for notes never
    written): a caller that left it out would name a view by its text alone, and an older copy of a reorder would
    pass again."""
    head = "" if updated is None else repr(float(updated))    # a float's repr has no newline: the two parts can't blur
    data = (head + "\n" + str(untagged)).encode("utf-8", "surrogatepass")
    # 8 bytes: 64 bits against the 24.5 a tag keeps, so every tag is equally likely (bias under 2^-39)
    n = int.from_bytes(hashlib.sha256(data).digest()[:8], "big")
    out = []
    for _ in range(TAG_LEN):
        n, r = divmod(n, len(TAG_ALPHABET))
        out.append(TAG_ALPHABET[r])
    return "".join(out)


# At most this many rounds after the first. In 30,000 texts of a corpus of glued secrets (key fragments right before
# every rule's sample, and the reviewer's) no redact needed more than 2 extra rounds that found something (597 needed
# 1, 4 needed 2), and the real-shaped corpus files and log lines needed none. Without a cap, planted log text (glued
# tokens, each needing the one before blanked) costs a full scan per token: 800 tokens, 37 KB, 801 rounds, 8.9 s.
EXTRA_ROUNDS = 3


def _merged(spans):
    """`spans` sorted, those that overlap or touch made one."""
    out = []
    for x, y in sorted(spans):
        if out and x <= out[-1][1]:
            out[-1] = (out[-1][0], max(y, out[-1][1]))
        else:
            out.append((x, y))
    return out


def _hits(text, known):
    """Every rule's hits on `text`, merged (_merged). Each rule looks at `text` itself, never at another rule's result,
    so no match can hide another's from its rule. Then again on `text` with each hit so far collapsed to one NUL, its
    positions mapped back: a hit can make the edge another rule needs (a known value right before a token is the edge
    the token's `(?<![A-Za-z0-9])` asks for), and a rule with a bounded gap (`curl-user`'s 300, `short-flag`'s 200)
    measures its gap with each hit as one character, as rewriting each to `[redacted]` in turn did. Until a round
    finds nothing new, at most EXTRA_ROUNDS more: what a rule finds on the text or on it with the hits found so far
    collapsed is hidden (not every order rules could have run in: a hit that eats the word another rule anchors on,
    glued with no separator, still hides that one). Most texts take one or two rounds."""
    spans = _merged(_hits_once(text, known))
    for _ in range(EXTRA_ROUNDS):
        if not spans:
            break
        found = _merged(spans + _window_hits(text, spans, "\x00", lambda t: _hits_once(t, known)))
        if found == spans:
            return spans
        spans = found
    return spans


def _window_hits(text, groups, char, hits):
    """hits() on the lines of `text` that hold one of `groups` (sorted, apart), each group collapsed to `char`, the
    spans mapped back to `text`: a span that starts or ends on a collapsed character covers its group whole. Only
    those lines, and every other line reads as it did: an edge before a token, a bounded gap and a value after its
    label all lie on one line. A window that ends before the text gets its newline and armour after it, so no rule
    takes the window's end for the text's (the private-key rule's `\\Z`, a key cut short, or cut inside its END line):
    key_gap stops at five dashes, so of two armour lines in a row the first can be a cut END line but the second blocks
    the way to `\\Z`, and no other rule's match crosses a newline into `-----`. A window that starts after the text's
    start gets the same pair before it (R99, R105), so no rule takes the window's start for the text's (revision 6's
    mirror read the text's start as a first line cut by `tail -c`; revision 7's reads a line start, which a window's
    start is, with the pair or without, and the pair stays by R105's lesson). Its hits move back by the pair's length;
    none starts inside the pair: no rule starts a match on its dashes or line breaks (the head's armour needs `BEGIN`,
    the mirror's top line is base64, a value rule's value follows its label) but a known value, and one of 6 characters
    or more with no line break doesn't fit in five dashes. The map is a bisect over the groups, so the cost is the
    lines rescanned, not a list as long as the text (a 1 MiB run with one hit rescans one line)."""
    windows = []    # [start, end) of the lines that hold a group, merged
    for x, y in groups:
        ws, we = text.rfind("\n", 0, x) + 1, text.find("\n", y)
        we = len(text) if we < 0 else we
        if windows and ws <= windows[-1][1]:
            windows[-1][1] = max(windows[-1][1], we)
        else:
            windows.append([ws, we])
    found, g = [], 0
    for ws, we in windows:
        parts, marks, spans, at, length = [], [], [], ws, 0    # marks: where each collapsed group sits, in the window
        while g < len(groups) and groups[g][0] < we:
            x, y = groups[g]
            parts += [text[at:x], char]
            length += x - at
            marks.append(length)
            spans.append((x, y))
            length += 1
            at, g = y, g + 1
        parts.append(text[at:we])
        if we < len(text):
            parts.append("\n-----\n-----")    # the text goes on: not its end to the rules (a span over the newline maps back)
        lead = "-----\n-----\n" if ws > 0 else ""    # the text started before: not its start to the rules (R99)

        def back(p, end, ws=ws, marks=marks, spans=spans):    # the place in `text` of the window's character p
            i = bisect.bisect_right(marks, p) - 1
            if i >= 0 and marks[i] == p:
                return spans[i][1] if end else spans[i][0]
            o = ws + p if i < 0 else spans[i][1] + p - marks[i] - 1
            return o + 1 if end else o
        found += [(back(x - len(lead), False), back(y - len(lead) - 1, True)) for x, y in hits(lead + "".join(parts))
                  if y > x]
    return found


# ---------------------------------------------------------------- copied from claude_scrub.py -------------------
# How an ESC and a BEL are written in text, in one table: ANSI's three starts (CSI, charset, OSC), the OSC ends and
# has_ansi all read it, so a form that starts a code also ends one and is looked for. Per ESC form: its pattern, the
# pattern of an ST (ESC then a backslash) in that form, and the strings that show it may be in a text.
# - raw;
# - behind a run of backslashes: as JSON writes it, `\\u001b` (JSON inside JSON doubles the backslashes: b of them
#   before the `u`), or spelled out in text: `\e`, `\033`, `\x1b` (a script's echo, a log, a Python repr), `\33`
#   (strace), `\E` (bash's `set -x`, `printf %q`, `declare -p`), `\u{1b}` (Rust's and Swift's debug strings);
# - as `cat -v` prints it, `^[`.
# An ST's backslash is the text's own backslash escaped as the ESC's were: raw writes it once, the backslash-led forms as
# 2b backslashes after the ESC's b (`\u001b\\` in JSON, `\x1b\\` in a repr; the count is exact, a back-reference).
# A caret ST takes any run: `cat -v` writes `^[\`, and JSON then doubles its backslash (`^[\\` in a transcript or `jq`
# output) but not its `^[`; a run after it can't be the next code's, which starts with `^` or an ESC.
# A backslash-led ESC starts only where its run of backslashes starts (the lookbehind): otherwise every backslash of a
# run starts a scan of its own, and a run of K before an unended OSC body or a run with no code after it cost K times
# the scan (1,000 backslashes and 1 MB of body took 46 s of CPU, claude-scrub's S114 measure). So an ST
# followed at once by another backslash-led code leaves its own 2b backslashes to that code, whose run starts there
# (the lookahead branch): the two codes still meet.
_BS_ESC = r'(?:u001[bB]|e|E|033|33|x1[bB]|u\{1[bB]\})'  # what follows the backslashes of a JSON or spelled-out ESC
ESC_FORMS = (
    (r'\x1b', r'\x1b\\', ('\x1b',)),
    (r'(?<!\\)\\++' + _BS_ESC,
     r'(?P<b>\\++)' + _BS_ESC + r'(?:(?=(?P=b)(?P=b)\\++' + _BS_ESC + r'[\[\]()])|(?P=b)(?P=b))',
     ('\\u001', '\\e[', '\\e]', '\\e(', '\\e)', '\\E[', '\\E]', '\\E(', '\\E)', '\\033', '\\33[', '\\33]', '\\33(', '\\33)',
      '\\x1b', '\\x1B', '\\u{1b}', '\\u{1B}')),
    (r'\^\[', r'\^\[\\++', ('^[[', '^[(', '^[)', '^[]')),
)
BEL_FORMS = (r'\x07', r'\^G', r'\\++(?:u0007|x07|a|007|7|u\{7\})')  # raw, cat -v, JSON, spelled (\x07 \a \007, strace \7, Rust \u{7})
_ESC = '(?:' + '|'.join(esc for esc, _, _ in ESC_FORMS) + ')'
_OSC_END = '(?:' + '|'.join(BEL_FORMS + tuple(st for _, st, _ in ESC_FORMS)) + ')'
# ANSI: a terminal code, once or more. Three shapes:
# - CSI: ESC [ then ECMA-48's parameter bytes (0x30-0x3F: digits, `;`, and `:` of `38:2::255:0:0m`), intermediate
#   bytes and a final byte; also 8-bit CSI (U+009B);
# - a charset designator: ESC ( or ESC ) then one character (`tput sgr0` prints ESC ( B before its ESC [ m; `cat -v`
#   prints that as `^[(B^[[m`);
# - OSC: ESC ] then a string and BEL or ST, as OSC 8 hyperlinks (`ESC]8;;URL ESC\ text ESC]8;; ESC\`) and window titles
#   are. The string stops at a backslash, `^`, ESC, BEL or newline, so an OSC with no end is no code and each scan ends at
#   the next opener; with each backslash-led opener starting once per run (above), the whole pass is linear in the text:
#   no cap on an OSC's length.
ANSI = re.compile(r'(?:' + _ESC + r'\[|\x9b)[0-?]*[ -/]*[@-~]|' + _ESC + r'[()][0-9A-Za-z]'
                  r'|' + _ESC + r'\][^\x07\x1b\\^\n]*?' + _OSC_END)
ANSI_TRIGGERS = ('\x9b',) + tuple(t for _, _, triggers in ESC_FORMS for t in triggers)


def has_ansi(text):
    return any(t in text for t in ANSI_TRIGGERS)


ANSI_RUN = re.compile('(?:' + ANSI.pattern + ')+')  # codes one after another, as one


def _at_line_edge(text, a, b):
    """Whether text[a:b] touches a line's start or end (a newline, raw or JSON-escaped, or the text's edge)."""
    return (a == 0 or text[a - 1] in '\r\n' or text[a - 2:a] in ('\\n', '\\r')
            or b == len(text) or text[b] in '\r\n' or text[b:b + 2] in ('\\n', '\\r'))
# ---------------------------------------------------------------- end of the copy -------------------------------


# What a run of codes at a line's start or end leaves in the stripped text: one character no rule takes into a match
# (no rule's class holds a NUL, and a text with one is no text to secretfiles), so a key with no END line doesn't run
# on into the coloured line after it, as the code itself stops it in the text as it is.
_EDGE = "\x00"


def strip_codes(text, ends=True):
    """`text` with its terminal codes out, as the strip pass reads it, and a map from a place in that back to one in
    `text`: (stripped, back), back(p) the place of stripped character p. A run of codes inside a line goes; one at a
    line's start or end (_at_line_edge) stays one _EDGE. With `ends`, the text ends where it ends: a run with nothing
    but spaces, tabs, newlines and codes after it goes too, edge or not, since no rule can run on past it, and the
    third private-key rule's cut branch needs the end of the text right after its piece (a coloured line cut inside a
    key's first body line: `ESC[32m+MC4CAQ...ESC[m` then a newline). Without `ends` the text is read as a line that
    more text follows (the stream's hold, web._LineDoor). Memory: the stripped copy and two integers per run."""
    xs, ys = array.array('q'), array.array('q')
    for m in ANSI_RUN.finditer(text):
        xs.append(m.start())
        ys.append(m.end())
    zone, k = len(text), len(xs)    # zone: where the codes and spaces that end the text start
    while ends:
        while zone and text[zone - 1] in ' \t\r\n':
            zone -= 1
        if not k or ys[k - 1] != zone:
            break
        k -= 1
        zone = xs[k]
    parts, starts, shifts, last, removed = [], array.array('q'), array.array('q'), 0, 0
    for x, y in zip(xs, ys):
        kept = '' if x >= zone or not _at_line_edge(text, x, y) else _EDGE
        parts += [text[last:x], kept]
        starts.append(x - removed + len(kept))    # the first stripped place after the run
        removed += y - x - len(kept)
        shifts.append(removed)    # how much was removed up to there
        last = y
    parts.append(text[last:])

    def back(p):
        i = bisect.bisect_right(starts, p) - 1
        return p + (shifts[i] if i >= 0 else 0)
    return ''.join(parts), back


def _hits_seen(text, known, left=0):
    """(spans, left): _hits on `text`, then where it holds a terminal code (has_ansi) on the views of it the rules should see, the
    hits mapped back: the lines that hold a code with each code one space (_window_hits), so a token right after a
    code's `m` has the edge its rule asks for and a value after a coloured label is still after its label; and the
    text with its codes out (strip_codes), so a value or a key the codes split is whole: grep or ugrep --color
    highlighting a letter or digit in it, a highlighter colouring it in pieces (bat), a BEGIN line split by a code
    (claude-scrub's strip pass, S48). Each code is one space in the first view even where a code is none (a bare `ESC[`
    then eats the next character there, but the hits on the text as it is still find a token or known value there),
    and only codes inside a line go in the second (a code at a line's start or end stays a boundary). A private key is
    looked for in the text with its codes out alone (key_spans, which takes and gives `left`)."""
    spans = _hits(text, known)
    codes = [m.span() for m in ANSI.finditer(text)] if has_ansi(text) else []
    if not codes:
        keys, left = key_spans(text, left)
        return _merged(spans + keys), left
    spans += _window_hits(text, codes, " ", lambda t: _hits(t, known))
    stripped, back = strip_codes(text)
    keys, left = key_spans(stripped, left)
    spans += [(back(x), back(y - 1) + 1) for x, y in _hits(stripped, known) + keys if y > x]
    return _merged(spans), left


def _hits_once(text, known):
    """One round of every rule's hits on `text` but the private keys': the token patterns (the whole match), the known values and the pieces of one a cut left, and the value patterns (group 1, when the check agrees)."""
    spans = [m.span() for rx in _TOKENS for m in rx.finditer(text)]
    spans += _known_spans(text, known)
    for rx, check in _VALUES:
        spans += [m.span(1) for m in rx.finditer(text) if not check or check(m.group(1))]
    return spans


def _hidden(text, known, literal, left=0):
    """The one pipeline behind redact() and notes_view(): `text` with each secret replaced by [redacted], and the marks
    [(where, raw, literal)] that say what each [redacted] stands for, in order; and key_spans' `left`. The secrets are the union of every
    rule's hits on `text` (_hits), hits that overlap or touch one span, so order does not matter: a known value inside a
    key no longer breaks the key's rule, and the no-END key rule eating the start of a token on the next line no longer
    leaves the rest for no rule to see. Text that `literal` matches is set aside as a literal mark: redact() sets aside
    only exact markers and a named marker's `[redacted N` (_PLAIN_MARK), which hold no secret; the notes view any
    marker-shaped text (MARK), hidden whole,
    so it may hide more than redact(), never less. A hit inside one literal is no text of a secret (a known value
    `redacted`); a hit that overlaps one takes it into its span. Linear in hits and literals."""
    lits = [m.span() for m in literal.finditer(text)]
    lit_ends = [y for _, y in lits]
    spans = []
    hits, left = _hits_seen(text, known, left)
    for x, y in hits:
        k = bisect.bisect_right(lit_ends, x)    # the first literal that ends after x
        if k < len(lits) and lits[k][0] <= x and y <= lits[k][1]:
            continue    # inside one literal
        while k < len(lits) and lits[k][0] < y:    # literals it overlaps: into the span
            x, y = min(x, lits[k][0]), max(y, lits[k][1])
            k += 1
        if spans and x <= spans[-1][1]:    # overlapping or touching: one span
            px, py = spans[-1]
            x, y = min(x, px), max(y, py)
            spans.pop()
        spans.append((x, y))
    regions = [(x, y, False) for x, y in spans]
    k = 0
    for x, y in lits:    # literals no span took
        while k < len(spans) and spans[k][1] <= x:
            k += 1
        if k == len(spans) or not (spans[k][0] <= x and y <= spans[k][1]):
            regions.append((x, y, True))
    regions.sort()
    out, marks, at, length = [], [], 0, 0
    for x, y, lit in regions:
        out.append(text[at:x])
        length += x - at
        marks.append((length, text[x:y], lit))
        out.append(REDACTED)
        length += len(REDACTED)
        at = y
    return "".join(out) + text[at:], marks, left


def _render(s, marks, mark):
    """`s` with its k-th [redacted] (from 1) replaced by mark(k, raw, literal)."""
    out, at = [], 0
    for k, (p, raw, literal) in enumerate(marks):
        out += [s[at:p], mark(k + 1, raw, literal)]
        at = p + len(REDACTED)
    return "".join(out) + s[at:]


def clean_text(text):
    """`text` as str with lone surrogates (which cannot be encoded) turned into U+FFFD."""
    return "".join("\ufffd" if "\ud800" <= c <= "\udfff" else c for c in str(text))


# How far past a cut cut() reads to find the hidden spans the cut would split, in characters: a cut text's spans are
# looked for in the text up to this far beyond the cut (or before it, for the start of a kept tail), so the cost
# follows the cut, not the input (a tool's output can be 1 MiB: a whole scan took 0.6 to 0.8 s there, measured 2026-11-08, under a lock). It
# is over the largest private key block in common use printed with a prefix on every line (an RSA 8192 key: 6.4 KB as
# plain PEM, 11.2 KB in journal short-iso lines, about 12.9 KB at the longest host name), so a key that straddles the
# cut is seen with its head (at 8192 a tail kept from 90% into such a key showed 10 body lines; each cut costs 5 to
# 11 ms more, measured 2026-11-08); every other rule's match that straddles it is found in far less (the longest
# bounded match is a quoted `key-value` of at most 200 characters, and an unbounded one still matches when the window
# ends inside it). Colour-heavy JSON-escaped shapes of that key reach 24 KB; housekeepd cuts none of those.
CUT_REACH = 16384


def cut(text, limit, known=()):
    """`text` cut to at most `limit` UTF-8 bytes, never mid-character (a lone surrogate becomes U+FFFD, which the store
    can hold) and never inside a span redact() would hide with these `known` values: a cut that would split one moves
    back to that span's start. A cut half of a token only a pattern knows no longer matches its rule, so text cut
    before the door must be cut here, or the half shows."""
    s = clean_text(text)
    data = s.encode()
    if len(data) <= limit:
        return s
    return s[:cut_back(s, len(data[:limit].decode(errors="ignore")), known)]


def _reach(known):
    """How far around a cut its spans are looked for: CUT_REACH, or the longest form of a known value when that is more
    (an unlabelled passphrase line of 20 KB), so such a value is whole in the window."""
    return max([CUT_REACH, *map(len, _known(tuple(known))[0])])


def _covered(span, spans):
    return any(x <= span[0] and span[1] <= y for x, y in spans)


def cut_back(text, at, known=()):
    """Where to end a head of `text` cut at character `at`: `at`, moved back so the head, read alone, still hides every
    span the text hides inside it. Out of a span the cut would split, to its start; then past any span the head alone
    shows, since many rules hide only part of what they match and need the rest (the `@` after a URL's password, a
    closing quote) to see it. The cut only moves back, so it ends; the check holds for any rule."""
    spans = hidden_spans(text[:at + _reach(known)], known)
    end = at
    while True:
        end = next((x for x, y in spans if x < end < y), end)
        inside = [sp for sp in spans if sp[1] <= end]
        if not inside:
            return end
        mine = hidden_spans(text[:end], known)
        shown = [sp for sp in inside if not _covered(sp, mine)]
        if not shown:
            return end
        end = shown[-1][0]


def cut_forward(text, at, known=()):
    """Where to start a tail of `text` cut at character `at`: `at`, moved forward so the tail, read alone, still hides
    every span the text hides inside it. Out of a span the cut would split, to its end; then past any span the tail
    alone shows (its label, the gap before it, or the escape or colour code at its edge was cut away). It reads from
    CUT_REACH before the run of non-space characters holding the cut (a value longer than the reach is seen with its
    label) to the end of the text, so a span's end is its whole end: a kept tail is the bounded part of a cut."""
    run = at    # the start of the run of non-space characters holding the cut: a value rule's match ends at a space,
    while run > 0 and not text[run - 1].isspace():    # so a value longer than the reach is one run, label and all
        run -= 1
    low = max(0, run - _reach(known))
    spans = [(x + low, y + low) for x, y in hidden_spans(text[low:], known)]
    start = at
    while True:
        start = next((y for x, y in spans if x < start < y), start)
        inside = [sp for sp in spans if sp[0] >= start]
        if not inside:
            return start
        mine = [(x + start, y + start) for x, y in hidden_spans(text[start:], known)]
        shown = [sp for sp in inside if not _covered(sp, mine)]
        if not shown:
            return start
        start = shown[0][1]


def hidden_spans(text, known=()):
    """Where redact() hides something in `text`: the (start, end) of each span it replaces by [redacted], in order."""
    marks = _hidden(str(text), known, _PLAIN_MARK)[1]
    return [span for span, (_, _, literal) in zip(_raw_spans(marks), marks) if not literal]


def _raw_spans(marks):
    """Where each mark's raw text lies in the input: (start, end), in order."""
    spans, shift = [], 0
    for p, raw, _ in marks:
        spans.append((p + shift, p + shift + len(raw)))
        shift += len(raw) - len(REDACTED)
    return spans


def notes_view(stored, known, updated):
    """Host notes as a client is shown them, and the raw text behind each hidden value: (view, raws). The view is
    redact(stored, known), the same pipeline (_hidden), with each [redacted] numbered and named by its view,
    `[redacted 1 7lwg7]`, `[redacted 2 7lwg7]`, ... in order, one number an occurrence (equal values don't read as
    equal), so a save can say which value each marker stands for and which view the numbers come from (the tag,
    view_tag of the view with its markers unnamed and of `updated`, the notes' stored write time, the same on every
    marker of one view); marker text the notes already
    held is numbered too, its raw text itself, so it round-trips and never collides. The door leaves the view as it is
    (redact(view) == view, a test over every rule): redact() sets aside each marker's `[redacted N`, and a tag is
    shorter than any text a rule hides. Marker-shaped text the notes held is hidden whole, so the view may hide more
    than redact() there, never less."""
    view, _, raws, _, _ = _view(stored, known, updated)
    return view, raws


def _view(stored, known, updated):
    """(view, untagged, raws, literal, tag): notes_view's view, the same view with its markers unnamed (`[redacted N]`,
    what views were before tags, and what the tag is the hash of), the raw text behind each number, whether each is
    marker text the notes held (no value), and the view's tag."""
    s, marks, _ = _hidden(str(stored), known, MARK)
    untagged = _render(s, marks, lambda k, raw, literal: "[redacted %d]" % k)
    tag = view_tag(untagged, updated)
    view = _render(s, marks, lambda k, raw, literal: "[redacted %d %s]" % (k, tag))
    return view, untagged, [raw for _, raw, _ in marks], [literal for _, _, literal in marks], tag


class Stale(ValueError):
    """restore(): the client read the notes as another text than they read as now."""


class Shown(ValueError):
    """restore(): a value put back would no longer be hidden where the save put it (moved away from its label)."""


class OtherView(ValueError):
    """restore(): a marker names another view than the notes as they read now (an older copy, or another host's)."""


def restore(sent, read, stored, known, updated):
    """`sent`, a client's whole save of host notes it was shown as `read`, with each numbered marker put back as the raw
    text of the hidden value it names (notes_view). `updated` is the stored notes' write time (Store.host_note_row),
    which the view's tag names. Stale unless `read` is the view as it reads now, named or with its markers unnamed (a
    page or print from before tags): the notes, their write or the secret set changed since. OtherView when a marker's
    tag is not the view's as it reads now: its numbers are another view's (a copy pasted back after a reload or a
    save, an older print, another host's notes), and `read`, the client's own record, can't tell. A marker with no
    tag, `[redacted N]`, means value N of the view `read` names. None when a marker in `sent` isn't a number of the
    view, or marker text is left once the numbered ones are put back (a bare [redacted], an unknown number, a marker
    edited or damaged): nobody can tell what it stands for. Shown when a value put back would show in the saved notes
    as redact() reads them (a pattern-only secret moved away from its label); a known value is hidden anywhere, so it
    moves freely. Everything else is as typed, so moves, swaps, deletes and copies of markers are exact."""
    view, untagged, raws, literal, tag = _view(stored, known, updated)
    secret = [not lit for lit in literal]    # marker text the notes held is no value to keep hidden
    if read != view and read != untagged:
        raise Stale("the notes changed since they were read")
    if any(m.group(2) not in (None, tag) for m in _NUMBERED.finditer(sent)):    # before the numbers: the real cause
        raise OtherView("a marker is from another view of the notes")
    out, put, at, length = [], [], 0, 0
    for m in _NUMBERED.finditer(sent):
        typed = sent[at:m.start()]
        if MARK.search(typed) or int(m.group(1)) > len(raws):
            return None
        raw = raws[int(m.group(1)) - 1]
        out += [typed, raw]
        length += len(typed)
        if secret[int(m.group(1)) - 1]:
            put.append((length, length + len(raw)))
        length += len(raw)
        at = m.end()
    if MARK.search(sent[at:]):
        return None
    whole = "".join(out) + sent[at:]
    if put:
        hidden = hidden_spans(whole, known)    # where redact() hides: the triage model and pushes read it so
        k = 0
        for x, y in put:    # both in order: each put-back value inside one hidden span
            while k < len(hidden) and hidden[k][1] <= x:
                k += 1
            if x == y:
                continue
            if k == len(hidden) or not (hidden[k][0] <= x and y <= hidden[k][1]):
                raise Shown("a hidden value would show")
    return whole


class StderrDoor:
    """The daemon's one stderr writer: every line it writes (request lines, the unexpected-exception handler, every
    `_log` helper, a thread's traceback, a library's warning) goes out as redact(line, known()), whole lines at a time
    so a secret split across two writes is still seen. `known` is Config.secrets, asked before the door takes its own
    lock, never while holding it: it is foreign code that takes its own locks and may log (a secret file's new
    problem), and that log comes back here. A write made from inside `known` uses the set from before."""

    def __init__(self, stream, known):
        self.stream, self.known, self.buf, self.last = stream, known, "", ()
        self.lock, self.inside = threading.Lock(), threading.local()

    def _known_now(self):
        if getattr(self.inside, "on", False):    # a write from inside known(): the set from before
            return self.last
        self.inside.on = True
        try:
            self.last = tuple(self.known())
        except Exception:    # a set that can't be read now: the last one, and the patterns
            pass
        finally:
            self.inside.on = False
        return self.last

    def write(self, text):
        text = str(text)
        known = self._known_now() if "\n" in text else None    # only a newline completes a line to send
        with self.lock:
            self.buf += text
            cut = self.buf.rfind("\n") + 1
            if cut and known is not None:
                lines, self.buf = self.buf[:cut], self.buf[cut:]
                self.stream.write(redact(lines, known))
        return len(text)

    def writelines(self, lines):
        for line in lines:
            self.write(line)

    def flush(self):
        known = self._known_now()
        with self.lock:
            if self.buf:
                self.stream.write(redact(self.buf, known))
                self.buf = ""
            self.stream.flush()

    def __getattr__(self, name):    # fileno, isatty, encoding: the stream's own
        return getattr(self.stream, name)


def _plain(line):
    """One line of plain text: colour spans become their text, control characters spaces, runs of space one."""
    return one_line(strip_spans(line))


def push_why(lines, known=()):
    """The triage model's why as a push carries it: plain (spans and control characters out first, so a secret split by
    them is whole again), redacted, every line. Nothing is cut here: the body's bound is BODY_MAX, and the push that
    builds the body cuts the why to fit and marks it (`notify.cut_marked`)."""
    if isinstance(lines, str):
        lines = [lines]
    plain = [p for p in (redact(_plain(x), known) for x in "\n".join(map(str, lines)).splitlines()) if p]
    return "\n".join(plain)

r"""Secret patterns out of text that leaves this machine or housekeepd: every push, the triage model's why, and every
answer of the API (web.py's door, `redact_tree`).

It is built against accidental leaks, with simple rules; the shapes it doesn't cover are in docs/limitations.md. Every
rule looks at the text, never at another rule's result, and what redact() hides is the union of their hits (_spans):
- a known value (`known`: the config's secrets and what secretfiles reads) in each form a writer gives it, and the start or
  end of one that a cut left (_known_spans);
- a private key (key_spans);
- a token of a format the rules know (TOKEN_RULES), and the value after a name that marks a secret (VALUE_RULES).

TOKEN_RULES, VALUE_RULES and PLACEHOLDERS, with the names they use, are copied from claude-scrub (its claude_scrub.py, first
at commit 3e79b19fb11d9bf272d063182ef39cdb7162cc20, 2026-11-07); a change there is copied again. An R or S number beside a
rule is one of its design notes'."""
import binascii
import bisect
import functools
import html
import json
import re
import threading
from urllib.parse import quote, quote_plus

from hkcore.blocks import one_line, strip_spans

REDACTED = "[redacted]"
KNOWN_MIN = 6        # a `known` value shorter than this is skipped: it would wipe ordinary words
# A cut (cut_bytes, a [:n], `head -c`) can leave a known value's start or end: of a key-shaped one, this many characters or
# more, with no key's character on the cut side (_cut_spans; backwards, a JSON escape's `\n` is none). 16: the shortest
# key-shaped value, over what a vendor's keys share (`sk-ant-api03-` is 13; only PyPI's, 20, is longer).
PIECE_MIN = 16
_HEAD_END = re.compile(r"(?![A-Za-z0-9+/_-])")
_TAIL_END = re.compile(r"[nrt]\\|(?![A-Za-z0-9+/_-])")
# What a key looks like (key_shaped): 16 or more of a key's characters, its padding counted (a docker `auth` of 14 and
# `==`), with a run of 12 or more letters and digits that holds both. 16: under the shortest key format the rules know (an
# AWS key id is 20). 12 keeps a uuid4's last group and most random tokens, and of the model ids, regions, project ids and
# paths measured only `postgresql16` has such a run. A dot and `~` are a key's too (Discord, Vault, Azure), unless the value
# holds a name's end (a host or a file name; 18: the longest letters-only top-level domain; `xn--`: punycode).
_KEY_SHAPE = re.compile(r"(?=.{16})[A-Za-z0-9+/_.~-]+=*")
_NAME_END = re.compile(r"\.(?:[A-Za-z]{1,18}|xn--[A-Za-z0-9-]{1,59})(?:/|\.?\Z)")
_KEY_RUN = re.compile(r"[A-Za-z0-9]{12,}")

# ---------------------------------------------------------------- copied from claude_scrub.py -------------------
SCHEME = r'[a-z][a-z0-9+.\-]{0,31}://'
VC = r'''[^\s"'\\`,;()\[\]{}<>|&\x00]'''                  # a value char: stops at quotes, escapes and code punctuation
VAL = rf'''(?!{SCHEME})(?![$<*%./~=:]){VC}{{8,}}+'''
# Right after VAL's group: a name before `(` is a call and no value, so a match that has this group is dropped (_spans),
# and many names in one run are read once.
CALL = r'(\()?'
SEP = r'''(?:\\*["'])?[ \t]*(?:=>|:=|[:=])[ \t]*(?:\\*["'])?'''
# The letters that one of the words can start with, looked at first (the long s is an `s` to a case-blind pattern): a place
# that none can start at then costs one test.
KEYWORD = (r'''(?=[aAcCpPsS\u017ftT])(?:(?:(?<![A-Za-z])|(?<=\\[nrt]))(?<!--- )(?i:pass|pwd|pw)|(?i:password|passwd|passphrase|secret|token|api[_\-]?key|'''
           r'''apikey|access[_\-]?key|secret[_\-]?key|private[_\-]?key|auth[_\-]?key|authkey|credential|cookie))s?''')
QUOTED_KEY = KEYWORD + r'''["']?[ \t]*(?:=>|:=|[:=])[ \t]*'''  # then a value in quotes, taken whole
PLACEHOLDERS = {'pass', 'password', 'passwd', 'pw', 'pwd', 'secret', 'token', 'pass123'}


def mixed(v):  # letters and digits: a value, not a word or a number
    return re.search(r'[A-Za-z]', v) is not None and re.search(r'[0-9]', v) is not None


def strict_b64(text):
    """The bytes of strict base64 (its alphabet only, padding only at its end), or None."""
    try:
        return binascii.a2b_base64(text, strict_mode=True)
    except ValueError:
        return None


def mixed_or_login(v):  # a token, or `Authorization: Basic`'s login: base64 of a text with a colon (`user:password`)
    login = strict_b64(v) or b''  # 1 login in 30 has no digit in its base64; prose decodes to no text
    return mixed(v) or b':' in login and login.decode('utf-8', 'surrogateescape').isprintable()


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
VALUE_RULES = [  # (name, pattern, check); group 1 is the secret, a match with a group 2 (CALL) none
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
     mixed_or_login),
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
                 r'''authkey|access-?key))(?:=|[ \t]+)(?:\\*["'])?(''' + VAL + ')' + CALL, mixed),
    ('key-value', QUOTED_KEY + r'''"((?![$<{*%\[])[^\s"\\]{8,200})"''', mixed),
    ('key-value', QUOTED_KEY + r"""'((?![$<{*%\[])[^\s'\\]{8,200})'""", mixed),
    ('key-value', KEYWORD + SEP + '(' + VAL + ')' + CALL, mixed),
    ('password-word', r'''(?:(?<![A-Za-z])|(?<=\\[nrt]))(?i:password)[ \t]+(?:\\*["'])?(''' + VAL + ')' + CALL, mixed),  # .netrc, SQL
    # Its first dash is looked for first, so a place that has none costs one test.
    ('nextcloud-app-password',
     r'(?=[A-Za-z0-9]{5}-)(?:(?<![A-Za-z0-9\-])|(?<=\\[nrt]))([A-Za-z0-9]{5}(?:-[A-Za-z0-9]{5}){4})(?![A-Za-z0-9\-])',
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
# An `=` that more base64 follows is no padding: `Version=OpenSSL` is two short words.
_KEY_PARTS = re.compile(
    r"-----(BEGIN|END) ([A-Z0-9 ]+)-----"
    r"|(?:\\[nrt]|(?<![A-Za-z0-9+/]))((?=[A-Za-z0-9+/=]{12})(?![A-Za-z0-9+/]{1,11}+=[A-Za-z0-9+/])"
    r"(?=[A-Za-z0-9+/]*[a-z])(?=[A-Za-z0-9+/]*[A-Z])[A-Za-z0-9+/]++={0,2})"
    r"|DEK-Info:")    # an encrypted traditional key's header, between its BEGIN line and its first line
# A run this long is a key's line, so the walk goes on from it. 48: over a key fingerprint's 43 (an ssh server's log is
# full of them), under a key's own lines (PEM's 64, OpenSSH's 70).
KEY_LINE = 48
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
        if not m.group(3):    # DEK-Info: an open key's reach goes on from it (in a journal each header is an entry)
            reach = m.end() + KEY_REACH if m.start() < reach else reach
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
        if m.group(3) and y > floor:
            spans.append((x, y))
            if y - x >= KEY_LINE:
                floor = x - KEY_REACH
    return spans, max(0, reach - len(text))


def key_shaped(v):
    """Whether a value looks like a key: a token rule matches it whole (a vendor's key may have a `-` or `_` every few
    characters), or it has a key's shape (_KEY_SHAPE, _KEY_RUN) and no name's end (_NAME_END)."""
    return any(rx.fullmatch(v) for rx in _TOKENS) or (_KEY_SHAPE.fullmatch(v) is not None and not _NAME_END.search(v)
                                                      and any(mixed(run) for run in _KEY_RUN.findall(v)))


_TOKENS = [re.compile(p) for _, p in TOKEN_RULES]
_HASH = re.compile(dict(TOKEN_RULES)["password-hash"])
_VALUES = [(re.compile(p), check) for _, p, check in VALUE_RULES]
# Its options are optional and tried first, so its match can end at a later `-p` (another command's, in one string):
# _spans looks again before that value
_SHORT_FLAG = _VALUES[[name for name, _, _ in VALUE_RULES].index("short-flag")][0]
# The shortest text any rule can change: a known value of KNOWN_MIN characters. Every pattern needs more (its shortest
# match is 9, `url-password`'s `a://:xxx@`); a test computes that from the rules, so adding a shorter rule fails there.
# A string shorter than this comes back from redact() as it is, which is exact and spares the door every rule on the
# short strings an answer is mostly made of (1,790 of the status's 2,781 on 2026-11-07).
SHORTEST = KNOWN_MIN


def _yaml_escape(m):    # a character PyYAML doesn't print as it is, as `safe_dump` writes it: the hex in upper case
    n = ord(m[0])
    return ("\\x%02X" if n < 0x100 else "\\u%04X" if n < 0x10000 else "\\U%08X") % n


def _dotnet_escape(m):    # a piece of json.dumps' text as .NET's JSON writes it: `\"` and a symbol as \uXXXX, hex upper
    t = m[0]
    if t == "\\\\":
        return t
    return "\\u" + t[2:].upper() if t.startswith("\\u") else "\\u%04X" % ord(t[-1])


def _forms(v):
    """A known value as text holds it: as it is, and as one writer writes it: JSON (its non-ASCII letters escaped or not,
    `/` as PHP escapes it, `&<>` as Go does, as .NET does, JSON inside JSON), PyYAML's escapes of non-ASCII letters, a
    URL (what each program leaves as it is differs: a `/`, a space as `+`, JavaScript's `!'()*`, a browser's form `*` and
    never `~`; either case of the hex), HTML (its quotes as Python, Go, PHP or XML writes them, `+` as Go's templates do),
    Python's repr and ascii(), a shell (a quote inside its single quotes, as typed or as shlex writes it; its double
    quotes, as `declare -p` and `export -p` print; `printf %q`), and a quote doubled, as SQL, YAML and CSV do. A value of
    letters and digits has one form."""
    js, raw = json.dumps(v)[1:-1], json.dumps(v, ensure_ascii=False)[1:-1]
    urls = [quote_plus(v, errors="replace"), quote_plus(v, "*", errors="replace").replace("~", "%7E"),
            *(quote(v, safe, errors="replace") for safe in ("", "/", "!'()*"))]
    page = html.escape(v)
    go = page.replace("&#x27;", "&#39;").replace("&quot;", "&#34;")
    return {v, js, raw, json.dumps(js)[1:-1], js.replace("/", "\\/"), page, page.replace("&#x27;", "&#39;"),
            page.replace("&#x27;", "&apos;"), page.replace("&#x27;", "&#039;"), go, go.replace("+", "&#43;"),
            re.sub("[&<>]", lambda m: "\\u%04x" % ord(m.group()), raw),
            re.sub(r"""\\\\|\\"|\\u....|[&'+<>`]""", _dotnet_escape, js),
            re.sub(r"[^\x00-\x7e]", _yaml_escape, raw), repr(v)[1:-1], ascii(v)[1:-1],
            v.replace("'", "'\\''"), v.replace("'", "'\"'\"'"), v.replace("'", "''"), v.replace('"', '""'),
            re.sub(r'([$`"\\])', r"\\\1", v),
            re.sub(r"""[ !"$&'()*,;<>?\[\\\]^`{|}]|^[#~]|(?<=[:=])~""", r"\\\g<0>", v),
            *urls, *(re.sub("%..", lambda m: m.group().lower(), u) for u in urls)}


# Two sets: the daemon asks only for the live one (Config.secrets(), one equal tuple until a secret file changes) and
# for none (a redact with no known values).
@functools.lru_cache(maxsize=2)
def _known(known):
    """`known` (a tuple) as every form of every value, each as (the form, the start a cut must leave, the end one must or
    None): the whole form, but for a value that looks like a key (the start of a `NAME=value` line is the name)."""
    forms = {}
    for v in {str(k) for k in known if k and len(str(k)) >= KNOWN_MIN}:
        keyed, m = key_shaped(v), _HASH.fullmatch(v)
        public = _forms(v[:m.end(m.lastgroup)]) if m else {""}    # a password hash's parameters are no piece of it
        for f in _forms(v):
            least = PIECE_MIN + max((len(p) for p in public if f.startswith(p)), default=0) if keyed else len(f)
            forms[f] = min(least, forms.get(f, len(f)))
    return tuple((f, f[:least], f[-PIECE_MIN:] if least < len(f) else None) for f, least in forms.items())


def _cut_spans(text, form, start, end):
    """Where `text` holds `form`, or its start `start` and as much more as agrees, with `end` right after that (a cut)."""
    at = text.find(start)
    while at >= 0:
        n = len(start)
        while n < len(form) and text[at + n:at + n + 1] == form[n]:
            n += 1
        if n == len(form) or end.match(text, at + n):
            yield at, at + n
        # on: past a whole form; else where a start would reach past this hit
        at = text.find(start, at + (n if n == len(form) else n - len(start) + 1))


def _known_spans(text, known):
    """Where `text` holds a known value in one of its forms, or a piece of one that a cut left."""
    back, spans = None, []
    for form, head, tail in _known(tuple(known)):
        if head in text:    # asked first: most texts hold none of the forms
            spans += _cut_spans(text, form, head, _HEAD_END)
        if tail and tail in text:    # a key's: its end too, the text and the form read backwards
            back = back or text[::-1]
            spans += [(len(text) - y, len(text) - x) for x, y in _cut_spans(back, form[::-1], tail[::-1], _TAIL_END)]
    return spans


def _shown(text, spans):
    """`text` with each of `spans` (in order, apart) replaced by [redacted]."""
    out, at = [], 0
    for x, y in spans:
        out += [text[at:x], REDACTED]
        at = y
    return "".join(out) + text[at:]


def redact(text, known=()):
    """`text` with every secret in it replaced by [redacted] (_spans says which)."""
    s = str(text)
    return s if len(s) < SHORTEST else _shown(s, _spans(s, known)[0])


def redact_next(text, known, left):
    """redact() for the next whole lines of an output that comes in pieces: what it makes of them, and the `left` to give
    with the lines after them (0 with the first)."""
    spans, left = _spans(text, known, left)
    return _shown(text, spans), left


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


# Terminal codes: CSI sequences (colours, cursor moves; ESC raw or as JSON writes it, or the 8-bit CSI), a character set's
# name (`tput sgr0`), the two-byte cursor and keypad codes (`tput sc`), a window title or a link (OSC), and a colour
# spelled out (`^[[33m`, `\x1b[33m`, `\e[33m`, `\033[33m`).
_ESC = r"(?:\x1b|(?<!\\)\\++u001[bB])"
_CODES = re.compile(
    r"(?=[\x1b\x9b\\^])(?:" + _ESC + r"(?:\[[0-?]*[ -/]*[@-~]|[()][0-9A-Za-z]|[78=>DEHMc]"
    r"|\][^\x07\x1b\\\n]*+(?:\x07|\\++u0007|" + _ESC + r"\\+))"
    r"|\x9b[0-?]*[ -/]*[@-~]|(?:\^\[|(?<!\\)\\++(?:x1[bB]|033|e))\[[0-9;]*m)")


def _without_codes(text, edge=""):
    """`text` with each terminal code replaced by `edge`, and a function from a place in that to its place in `text`."""
    parts, starts, moved, at, n = [], [0], [0], 0, 0
    for m in _CODES.finditer(text):
        parts.append(text[at:m.start()])
        n += m.start() - at + len(edge)
        at = m.end()
        starts.append(n)
        moved.append(at - n)
    return edge.join(parts + [text[at:]]), lambda p: p + moved[bisect.bisect_right(starts, p) - 1]


def _spans(text, known, left=0):
    """Where `text` holds a secret: every rule's hits, those that overlap or touch made one span, in order; and how far a
    private key still open at its end reaches (key_spans, which takes `left` too). The rules read the text with its
    terminal codes out, so a value a code splits is whole; where it holds one, again with each as a space, so a code glues
    no word to a key; and where it holds a title or a link, as it came too, for a secret in a link's address."""
    views = [_without_codes(text)]
    if views[0][0] != text:
        views.append(_without_codes(text, " "))
        if re.search(r"(?:\x1b|u001[bB])\]", text):    # an OSC code, whose own text is out of both
            views.append((text, lambda p: p))
    hits, reach = [], 0
    for view, place in views:
        found, still = key_spans(view, left)
        found += [m.span() for rx in _TOKENS for m in rx.finditer(view)] + _known_spans(view, known)
        for rx, check in _VALUES:
            for m in rx.finditer(view):
                while m:
                    if m.lastindex == 1 and check(m.group(1)):
                        found.append(m.span(1))
                    m = rx is _SHORT_FLAG and rx.search(view, m.start(), m.start(1))
        hits += [(place(x), place(y - 1) + 1) for x, y in found]
        reach = max(reach, still)
    spans = []
    for x, y in sorted(hits):
        if spans and x <= spans[-1][1]:
            spans[-1] = (spans[-1][0], max(y, spans[-1][1]))
        else:
            spans.append((x, y))
    return spans, reach


def clean_text(text):
    """`text` as str with lone surrogates (which cannot be encoded) turned into U+FFFD."""
    return "".join("\ufffd" if "\ud800" <= c <= "\udfff" else c for c in str(text))


# How far on each side of a cut the text is read, in characters, so the cost follows the cut and not the text (a tool's
# output can be 1 MiB). 16,384 is over the largest private key in common use printed with a prefix on every line (an RSA
# 8192 key in journal lines: 11.2 KB, about 12.9 KB at the longest host name), so a key the cut falls into is seen from its
# BEGIN line.
CUT_REACH = 16384


def part(text, a, b, known=()):
    """text[a:b] as redact(text) shows it, read with CUT_REACH characters on each side. Text that is cut before the door is
    cut by this one: half of a token no longer matches its rule, and a value without its label none."""
    low = max(0, a - CUT_REACH)
    spans, _ = _spans(text[low:b + CUT_REACH], known)
    return _shown(text[a:b], [(max(x + low, a) - a, min(y + low, b) - a) for x, y in spans if x + low < b and y + low > a])


def head(text, n, known=()):
    """`text` when it has at most `n` characters, as it is; else its first `n` as redact() shows them."""
    return text if len(text) <= n else part(text, 0, n, known)[:n]


def cut(text, limit, known=()):
    """`text` when it fits in `limit` UTF-8 bytes, as it is; else its start as redact() shows it, in as many. Never cut
    mid-character (a lone surrogate becomes U+FFFD, which the store can hold)."""
    s = clean_text(text)
    data = s.encode()
    if len(data) <= limit:
        return s
    return part(s, 0, len(data[:limit].decode(errors="ignore")), known).encode()[:limit].decode(errors="ignore")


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

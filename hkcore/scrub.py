"""Secret patterns out of text that leaves this machine or housekeepd: every push, the triage model's why, and every
answer of the API (web.py's door, `redact_tree`).

The rules below are copied from claude-scrub (its claude_scrub.py) at commit
de97cf4b602149ac63260e4805e87820c0924708 (2026-11-01), copied on 2026-11-03. Copied verbatim: TOKEN_RULES,
VALUE_RULES and the names, helpers and checks they use. When claude-scrub's patterns change, copy them again
with the new commit here."""
import functools
import re

from hkcore.blocks import one_line, strip_spans

REDACTED = "[redacted]"
KNOWN_MIN = 6        # a `known` value shorter than this is skipped: it would wipe ordinary words
# A piece of a `known` value left by a cut (cap_output, cut_bytes, a [:n]) is redacted when it is at least this long:
# the floor secretfiles.MIN_CHARS sets for a whole value read from a key file (the shortest password services accept,
# NIST SP 800-63B-4's floor with a second factor), since a shorter piece gives away less than a whole value we already
# let through.
PIECE_MIN = 8
# These decide whether a value looks like a key (key_shaped), for the pieces below and for secretfiles' values
# under a name that doesn't mark a secret. 16 characters: under the shortest key format scrub knows (an AWS key id is
# 20); on the reviewer's 56 ordinary names (model ids, regions, project ids, paths; tests pin the main ones) the length
# floor changed nothing anywhere from 8 to 16, the run rule below decides. 12 for the longest run of letters and digits:
# it keeps a uuid4's last group (12) and 97-100% of random tokens (base62-20 97%, hex-32 100%, urlsafe-43 99%), and no
# tested model id, region, project id or path has such a run except `postgresql16`.
_KEY_SHAPE = re.compile(r"[A-Za-z0-9+/_=-]{16,}")
_KEY_RUN = re.compile(r"[A-Za-z0-9]{12,}")
# What a cut piece's run of token characters ends at: any character outside these.
_TOKEN_CHAR = re.compile(r"[A-Za-z0-9+/_\-]")

# ---------------------------------------------------------------- copied from claude_scrub.py -------------------
SCHEME = r'[a-z][a-z0-9+.\-]{0,31}://'
VC = r'''[^\s"'\\`,;()\[\]{}<>|&\x00]'''                  # a value char: stops at quotes, escapes and code punctuation
VAL = rf'''(?!{SCHEME})(?![$<*%./~=:]){VC}{{8,}}+(?!\()'''  # possessive, so a name before "(" (a call) is no value
SEP = r'''(?:\\?["'])?[ \t]*(?:=>|:=|[:=])[ \t]*(?:\\?["'])?'''
KEYWORD = (r'''(?:(?<![A-Za-z])(?<!--- )(?i:pass|pwd|pw)|(?i:password|passwd|passphrase|secret|token|api[_\-]?key|'''
           r'''apikey|access[_\-]?key|secret[_\-]?key|private[_\-]?key|auth[_\-]?key|authkey|credential|cookie))s?''')
QUOTED_KEY = KEYWORD + r'''["']?[ \t]*(?:=>|:=|[:=])[ \t]*'''  # then a value in quotes, taken whole
PEM_HEAD = r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----'
PEM_TAIL = r'-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----'
PLACEHOLDERS = {'pass', 'password', 'passwd', 'pw', 'pwd', 'secret', 'token', 'pass123'}


def mixed(v):  # letters and digits: a value, not a word or a number
    return re.search(r'[A-Za-z]', v) is not None and re.search(r'[0-9]', v) is not None


def not_placeholder(v):
    return v[:1] not in '${<*[' and v.lower() not in PLACEHOLDERS and set(v) - set('x*')


def nc_app_password(v):
    return all(re.search(c, v) for c in ('[a-z]', '[A-Z]', '[0-9]'))


TOKEN_RULES = [  # (name, pattern); the whole match is the secret
    ('anthropic-key', r'sk-ant-[A-Za-z0-9]{2,8}-[A-Za-z0-9_\-]{20,}'),
    ('openrouter-key', r'sk-or-v1-[A-Za-z0-9]{32,}'),
    ('openai-key', r'sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}|(?<![A-Za-z0-9_\-])sk-[A-Za-z0-9]{32,}'),
    ('github-token', r'gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}'),
    ('gitlab-token', r'glpat-[A-Za-z0-9_\-]{20,}'),
    ('google-api-key', r'AIza[0-9A-Za-z_\-]{35}'),
    ('google-aq-key', r'(?<![A-Za-z0-9])AQ\.[A-Za-z0-9_\-]{40,}'),
    ('google-oauth', r'ya29\.[0-9A-Za-z_\-]{20,}|(?<![A-Za-z0-9])1//0[0-9A-Za-z_\-]{40,}'),
    ('aws-key-id', r'(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])'),
    ('slack-token', r'xox[abposr]-[0-9A-Za-z\-]{10,}'),
    ('huggingface-token', r'(?<![A-Za-z0-9])hf_[A-Za-z0-9]{30,}'),
    ('jina-key', r'jina_[A-Za-z0-9_\-]{30,}'),
    ('groq-key', r'gsk_[A-Za-z0-9]{40,}'),
    ('xai-key', r'(?<![A-Za-z0-9])xai-[A-Za-z0-9]{40,}'),
    ('replicate-token', r'(?<![A-Za-z0-9])r8_[A-Za-z0-9]{30,}'),
    ('tailscale-key', r'tskey-[a-z]+-[A-Za-z0-9]{6,}-[A-Za-z0-9]{10,}'),
    ('npm-token', r'npm_[A-Za-z0-9]{36}'),
    ('pypi-token', r'pypi-AgE[A-Za-z0-9_\-]{50,}'),
    ('docker-pat', r'dckr_pat_[A-Za-z0-9_\-]{20,}'),
    ('stripe-key', r'(?<![A-Za-z0-9])[sr]k_(?:live|test)_[A-Za-z0-9]{20,}'),
    ('telegram-bot-token', r'(?<![0-9])[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}'),
    ('sendgrid-key', r'SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}'),
    ('jwt', r'eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}'),
    ('private-key', PEM_HEAD + r'''(?:\\[nr]|[\sA-Za-z0-9+/=:\-.,()])*?''' + PEM_TAIL),
    ('private-key', PEM_HEAD + r'''(?:\\[nr]|\s)+(?=[A-Za-z0-9+/]{40})(?:\\[nr]|[\sA-Za-z0-9+/=])+'''),
    ('password-hash', r'\$2[aby]?\$[0-9]{2}\$[./A-Za-z0-9]{53}|\$argon2(?:id|i|d)\$v=[0-9]+\$m=[0-9]+,t=[0-9]+,p=[0-9]+'
                      r'\$[A-Za-z0-9+/]{8,}\$[A-Za-z0-9+/]{16,}|\$[56]\$(?:rounds=[0-9]+\$)?[./A-Za-z0-9]{1,16}\$'
                      r'[./A-Za-z0-9]{43,86}|\$y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+\$[./A-Za-z0-9]{43}'),
]
VALUE_RULES = [  # (name, pattern, check); group 1 is the secret
    ('url-password', SCHEME + r'''[^\s/:@"'<>\\]*:([^\s/@"'<>\\`…]{3,})@''', not_placeholder),
    ('authorization-token', r'''(?i:authorization)["']?[ \t]*[:=][ \t]*["']?(?i:token|bot)[ \t]+'''
                            r'''([A-Za-z0-9_\-.~+/]{16,}=*)''', mixed),
    ('bearer-token', r'''(?i:bearer|basic)[ \t]+([A-Za-z0-9_\-.~+/]{16,}=*)''', mixed),
    ('sshpass', r'''sshpass[ \t]+-p[ \t]*(?:\\?["'])?([^\s"'\\`…]{4,})''', not_placeholder),
    # The command as a word (not "*/mysql'" in a find), and the flag before any | ; & that ends it.
    ('short-flag', r'''(?<![\w.\-])(?:(?:mysql|mariadb|mysqldump|mysqladmin)[ \t][^\n|;&]{0,200}?[ \t]-p(?=[^\s-])|'''
                   r'''(?:docker|podman)[ \t]+login[ \t][^\n|;&]{0,200}?(?<=[ \t])-p[ \t]+|'''
                   r'''redis-cli[ \t][^\n|;&]{0,200}?(?<=[ \t])-a[ \t]+)(?:\\?["'])?([^\s"'\\`…]{4,})''',
     not_placeholder),
    ('curl-user', r'''curl[^\n]{0,300}?(?:[ \t]-u|--user)[ \t]+(?:\\?["'])?[^\s:"'\\/]+:([^\s"'\\@]{4,})''',
     not_placeholder),
    ('cli-flag', r'''(?i:--(?:[a-z0-9]+-)*(?:password|passwd|passphrase|pass|token|secret|api-?key|auth-?key|'''
                 r'''authkey|access-?key))(?:=|[ \t]+)(?:\\?["'])?(''' + VAL + ')', mixed),
    ('key-value', QUOTED_KEY + r'''"((?![$<{*%\[])[^\s"\\]{8,200})"''', mixed),
    ('key-value', QUOTED_KEY + r"""'((?![$<{*%\[])[^\s'\\]{8,200})'""", mixed),
    ('key-value', KEYWORD + SEP + '(' + VAL + ')', mixed),
    ('password-word', r'''(?<![A-Za-z])(?i:password)[ \t]+(?:\\?["'])?(''' + VAL + ')', mixed),  # .netrc, SQL
    ('nextcloud-app-password', r'(?<![A-Za-z0-9\-])([A-Za-z0-9]{5}(?:-[A-Za-z0-9]{5}){4})(?![A-Za-z0-9\-])',
     nc_app_password),
]
# ---------------------------------------------------------------- end of the copy -------------------------------


def key_shaped(v):
    """The one question 'does this value look like a key': 16 or more characters of `A-Za-z0-9+/_=-`, with a run of 12
    or more letters and digits that holds both a letter and a digit (the numbers and their reasons are above)."""
    return _KEY_SHAPE.fullmatch(v) is not None and any(mixed(r) for r in _KEY_RUN.findall(v))


_TOKENS = [re.compile(p) for _, p in TOKEN_RULES]
_VALUES = [(re.compile(p), check) for _, p, check in VALUE_RULES]
# The shortest text any rule can change: a known value of KNOWN_MIN characters. Every pattern needs more (its shortest
# match is 9, `url-password`'s `a://:xxx@`); a test computes that from the rules, so adding a shorter rule fails there.
# A string shorter than this comes back from redact() as it is, which is exact and spares the door every rule on the
# short strings an answer is mostly made of (1,790 of the status's 2,781 on 2026-11-07).
SHORTEST = KNOWN_MIN


@functools.lru_cache(maxsize=1)    # only the live set is ever asked for: Config.secrets() gives one tuple until a file changes
def _known(known):
    """`known` (a tuple) as (the values redact() takes, longest first; those of them that have pieces), cached, since
    Config.secrets() gives the same tuple on every call until a secret file changes. No `=` inside a value that has
    pieces (padding at the end is fine): a whole `NAME=value` line from an env file is known whole, and its head must
    not make the variable name a piece."""
    values = tuple(sorted({str(k) for k in known if k and len(str(k)) >= KNOWN_MIN}, key=len, reverse=True))
    return values, tuple(v for v in values if key_shaped(v) and "=" not in v.rstrip("="))


def _pieces(s, values):
    """Spans of `s` that are a cut piece of a value: its first PIECE_MIN or more characters, or its last, where the run
    of token characters in `s` ends (so before any character that isn't one: `...`, `)`, a space, an escape, the end of
    the text). Whole values are gone already."""
    spans = []
    for v in values:
        head, tail = v[:PIECE_MIN], v[-PIECE_MIN:]
        i = s.find(head)
        while i >= 0:
            n = PIECE_MIN
            while n < len(v) and i + n < len(s) and s[i + n] == v[n]:
                n += 1
            if n < len(v) and (i + n == len(s) or not _TOKEN_CHAR.match(s[i + n])):
                spans.append((i, i + n))
            i = s.find(head, i + 1)
        j = s.find(tail)
        while j >= 0:
            end, n = j + PIECE_MIN, PIECE_MIN
            while n < len(v) and end - n > 0 and s[end - n - 1] == v[-n - 1]:
                n += 1
            if n < len(v) and (end - n == 0 or not _TOKEN_CHAR.match(s[end - n - 1])):
                spans.append((end - n, end))
            j = s.find(tail, j + 1)
    if not spans:
        return s
    out, at = [], 0
    for a, b in sorted(spans):
        if a >= at:    # an overlapping span widens the redaction before it
            out += [s[at:a], REDACTED]
        at = max(at, b)
    return "".join(out) + s[at:]


def redact(text, known=()):
    """`text` with every secret replaced by [redacted]: the `known` values first (longest first), then any piece of one
    a cut left (_pieces), then claude-scrub's token patterns (the whole match), then its value patterns (group 1, when
    its check agrees)."""
    s = str(text)
    if len(s) < SHORTEST:
        return s
    values, cuttable = _known(tuple(known))
    for value in values:
        s = s.replace(value, REDACTED)
    s = _pieces(s, cuttable)
    for rx in _TOKENS:
        s = rx.sub(REDACTED, s)
    for rx, check in _VALUES:
        def rep(m):
            if check and not check(m.group(1)):
                return m.group(0)
            return m.group(0)[:m.start(1) - m.start()] + REDACTED + m.group(0)[m.end(1) - m.start():]
        s = rx.sub(rep, s)
    return s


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


def _pem_spans(text):
    """The (first line, last line) of every private-key block the two private-key rules take whole from `text`: the one
    redaction that spans lines."""
    spans = []
    for rx in _TOKENS:
        if rx.pattern.startswith(PEM_HEAD):
            for m in rx.finditer(text):
                spans.append((text.count("\n", 0, m.start()), text.count("\n", 0, m.end())))
    return spans


def _units(stored, known):
    """`stored` as [(raw, shown)] in order, one unit a line, except that the lines of a private-key block that redaction
    takes whole are one unit: `shown` is redact(raw, known), and "\n".join(shown) is redact(stored, known). None when
    it is not (never seen; the caller then refuses the save rather than guess)."""
    lines = stored.split("\n")
    values, _ = _known(tuple(known))
    replaced = stored
    for value in values:    # the rules see known values already replaced, as redact() does
        replaced = replaced.replace(value, REDACTED)
    merged = {}    # first line of a block -> its last line
    for first, last in _pem_spans(replaced):
        merged[first] = max(last, merged.get(first, first))
    units, i = [], 0
    while i < len(lines):
        j, k = i, i
        while k <= j:    # a block that starts inside this one carries it on
            j = max(j, merged.get(k, k))
            k += 1
        raw = "\n".join(lines[i:j + 1])
        units.append((raw, redact(raw, known)))
        i = j + 1
    if "\n".join(shown for _, shown in units) != redact(stored, known):
        return None
    return units


class Ambiguous(ValueError):
    """restore() can't tell which of several hidden lines that read alike a change is about."""


def restore(sent, stored, known=()):
    """`sent`, a client's whole save of a text it read through the door, with each line that holds a [redacted] put back
    from `stored`, the raw text: that line must be, character for character, the redacted form of a line of `stored`
    (as redacted with `known` now), and that line's raw text goes back; lines that are the same once redacted are taken
    in order. A line with no marker is as typed: a free edit, a new line, a secret typed in. A line deleted whole is
    gone. None when a line with a marker is no line of `stored` as it reads now (it was edited, a marker moved into
    other text, or the text was read under another secret set): nobody can tell what its marker stands for. Ambiguous
    when `stored` has several lines that read alike but hold different values (four bare markers of a key block) and the
    save keeps fewer of them or puts them in another order against each other: which one was deleted or moved can't be
    told, and a guess would drop or swap the wrong value. A line whose redacted form is unique may be deleted or moved
    freely, and so may lines that read alike and hold one value."""
    if REDACTED not in sent:
        return sent
    units = _units(stored, known)
    if units is None:
        return None
    free = {}    # a shown text with a marker -> its raw texts, in order
    firsts = {}    # the first line of such a text -> the texts that start with it
    for raw, shown in units:
        if REDACTED in shown:
            if shown not in free:
                firsts.setdefault(shown.split("\n", 1)[0], []).append(shown)
            free.setdefault(shown, []).append(raw)
    like = {shown for shown, raws in free.items() if len(set(raws)) > 1}    # read alike, hold different values
    stored_like = [shown for _, shown in units if shown in like]
    sent_like = []
    lines, out, i = sent.split("\n"), [], 0
    while i < len(lines):
        if REDACTED not in lines[i]:
            out.append(lines[i])
            i += 1
            continue
        for shown in firsts.get(lines[i], ()):    # a block taken whole may read as several lines
            n = shown.count("\n") + 1
            if free[shown] and "\n".join(lines[i:i + n]) == shown:
                out.append(free[shown].pop(0))
                if shown in like:
                    sent_like.append(shown)
                i += n
                break
        else:
            return None
    if sent_like != stored_like:
        raise Ambiguous("several hidden lines read the same")
    return "\n".join(out)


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

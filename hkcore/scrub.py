"""Secret patterns out of text that leaves this machine or housekeepd: every push, the triage model's why, and every
answer of the API (web.py's door, `redact_tree`).

The rules below are copied from claude-scrub (its claude_scrub.py) at commit
de97cf4b602149ac63260e4805e87820c0924708 (2026-11-01), copied on 2026-11-03. Copied verbatim: TOKEN_RULES,
VALUE_RULES and the names, helpers and checks they use, except that the first private-key rule's body is the named
PEM_BODY (the same text), so web.py's stream hold uses the very class the rule does. When claude-scrub's patterns
change, copy them again with the new commit here."""
import bisect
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
PEM_BODY = r'''(?:\\[nr]|[\sA-Za-z0-9+/=:\-.,()])'''    # one character of a block's body (the stream's hold uses it too)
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
    ('private-key', PEM_HEAD + PEM_BODY + '*?' + PEM_TAIL),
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


def _piece_spans(s, values):
    """Spans of `s` that are a cut piece of a value: its first PIECE_MIN or more characters, or its last, where the run
    of token characters in `s` ends (so before any character that isn't one: `...`, `)`, a space, an escape, the end of
    the text). Whole values are gone already. Sorted, and spans that overlap are one (it widens the one before)."""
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
    merged = []
    for x, y in sorted(spans):
        if merged and x < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(y, merged[-1][1]))
        else:
            merged.append((x, y))
    return merged


def _pieces(s, values):
    """`s` with every cut piece of a value (_piece_spans) replaced by [redacted]."""
    out, at = [], 0
    for x, y in _piece_spans(s, values):
        out += [s[at:x], REDACTED]
        at = y
    return "".join(out) + s[at:] if out else s


def redact(text, known=()):
    """`text` with every secret replaced by [redacted] (_hidden: the private-key blocks, then the `known` values longest
    first, then any piece of one a cut left, then claude-scrub's token patterns, then its value patterns); text that
    every rule scans all of it, marker-shaped text too, so nothing inside brackets escapes; only an exact marker
    (`[redacted]`, `[redacted 12]`: nothing but digits, so it holds no secret) is set aside, so a known value such as
    `redacted` can't cut into one and the door leaves the notes view as it is. The notes view is the same pipeline,
    numbered (notes_view)."""
    s = str(text)
    if len(s) < SHORTEST:
        return s
    s, marks = _hidden(s, known, _PLAIN_MARK)
    return _render(s, marks, lambda k, raw, literal: raw if literal else REDACTED)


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
# any that is left once the numbered markers are put back. Only the view: redact() scans it like any text.
MARK = re.compile(r"(?i)\[\s*redacted(?:[^\[\]\n]*\])?")
_NUMBERED = re.compile(r"\[redacted ([1-9][0-9]{0,8})\]")
_PLAIN_MARK = re.compile(r"\[redacted(?: [0-9]{1,9})?\]")    # what redact() sets aside: a marker that holds no secret
_PEM_RULES = [rx for rx in _TOKENS if rx.pattern.startswith(PEM_HEAD)]
_OTHER_TOKENS = [rx for rx in _TOKENS if not rx.pattern.startswith(PEM_HEAD)]


def _hide(s, marks, spans):
    """`s` with each of `spans` (sorted) replaced by [redacted]. `marks` is [(where, raw, literal)], sorted, one for every
    [redacted] in `s`: the raw text it stands for, and whether that is marker text the input already held (MARK). The
    result's marks give each new one the raw text it covers, the raws of the marks inside it put back. A span that
    cuts into a mark takes the whole mark; a span that overlaps the one before is one with it. Linear in spans and marks
    (a run's output can hold thousands)."""
    if not spans:
        return s, marks
    n = len(REDACTED)
    ends = [p + n for p, _, _ in marks]
    wide = []
    for x, y in spans:
        k = bisect.bisect_right(ends, x)    # the first mark that ends after x
        if k < len(marks) and marks[k][0] < x:
            x = marks[k][0]
        while k < len(marks) and marks[k][0] < y:
            y = max(y, ends[k])
            k += 1
        if wide and x < wide[-1][1]:
            wide[-1] = (wide[-1][0], max(y, wide[-1][1]))
        else:
            wide.append((x, y))
    out, kept, at, length, i = [], [], 0, 0, 0
    for x, y in wide:
        while i < len(marks) and marks[i][0] < x:    # the marks before this span stay, moved
            kept.append((marks[i][0] - at + length, marks[i][1], marks[i][2]))
            i += 1
        out.append(s[at:x])
        length += x - at
        raw, cur = [], x
        while i < len(marks) and marks[i][0] < y:    # the marks inside it: their raw text goes into its own
            raw += [s[cur:marks[i][0]], marks[i][1]]
            cur = marks[i][0] + n
            i += 1
        kept.append((length, "".join(raw) + s[cur:y], False))
        out.append(REDACTED)
        length += n
        at = y
    kept += [(p - at + length, raw, lit) for p, raw, lit in marks[i:]]
    return "".join(out) + s[at:], kept


def _outside(spans, marks):
    """`spans` without those that lie inside one mark's own `[redacted]`: a known value or a piece found in the stand-in
    text (a value `redacted`, say) is no text of the input."""
    n = len(REDACTED)
    starts = [p for p, _, _ in marks]
    keep = []
    for x, y in spans:
        k = bisect.bisect_right(starts, x) - 1
        if k >= 0 and starts[k] <= x and y <= starts[k] + n:
            continue
        keep.append((x, y))
    return keep


def _hidden(text, known, literal):
    """The one pipeline behind redact() and notes_view(): `text` with each secret replaced by [redacted], and the marks
    [(where, raw, literal)] that say what each [redacted] stands for. Text that `literal` matches is set aside first,
    as a literal mark: redact() sets aside only exact markers (_PLAIN_MARK), which hold no secret; the notes view any
    marker-shaped text (MARK), hidden whole, so it may hide more than redact(), never less. Then the private-key blocks, before the known values: a known value inside a key (the
    first body line of an unencrypted OpenSSH key is the same in every key of its type) would put a marker in the
    block and the rules would no longer see it. Then the known values (longest first), the pieces a cut left, the other
    token patterns, and the value patterns (group 1, when the check agrees)."""
    out, marks, at, cut = [], [], 0, 0
    for m in literal.finditer(text):
        out.append(text[at:m.start()])
        cut += m.start() - at
        marks.append((cut, m.group(0), True))
        out.append(REDACTED)
        cut += len(REDACTED)
        at = m.end()
    s = "".join(out) + text[at:]
    for rx in _PEM_RULES:
        s, marks = _hide(s, marks, [m.span() for m in rx.finditer(s)])
    values, cuttable = _known(tuple(known))
    for value in values:
        spans, i = [], s.find(value)
        while i >= 0:
            spans.append((i, i + len(value)))
            i = s.find(value, i + len(value))
        s, marks = _hide(s, marks, _outside(spans, marks))
    s, marks = _hide(s, marks, _outside(_piece_spans(s, cuttable), marks))
    for rx in _OTHER_TOKENS:
        s, marks = _hide(s, marks, [m.span() for m in rx.finditer(s)])
    for rx, check in _VALUES:
        s, marks = _hide(s, marks, [m.span(1) for m in rx.finditer(s) if not check or check(m.group(1))])
    return s, marks


def _render(s, marks, mark):
    """`s` with its k-th [redacted] (from 1) replaced by mark(k, raw, literal)."""
    out, at = [], 0
    for k, (p, raw, literal) in enumerate(marks):
        out += [s[at:p], mark(k + 1, raw, literal)]
        at = p + len(REDACTED)
    return "".join(out) + s[at:]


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


def notes_view(stored, known=()):
    """Host notes as a client is shown them, and the raw text behind each hidden value: (view, raws). The view is
    redact(stored, known), the same pipeline (_hidden), with each [redacted] numbered, `[redacted 1]`, `[redacted 2]`,
    ... in order, one number an occurrence (equal values don't read as equal), so a save can say which value each
    marker stands for; marker text the notes already held is numbered too, its raw text itself, so it round-trips and
    never collides. The door leaves the view as it is (redact(view) == view, a test over every rule): its markers are
    exact markers, which redact() sets aside. Marker-shaped text the notes held is hidden whole, so the view may hide
    more than redact() there, never less."""
    s, marks = _hidden(str(stored), known, MARK)
    return _render(s, marks, lambda k, raw, literal: "[redacted %d]" % k), [raw for _, raw, _ in marks]


class Stale(ValueError):
    """restore(): the client read the notes as another text than they read as now."""


class Shown(ValueError):
    """restore(): a value put back would no longer be hidden where the save put it (moved away from its label)."""


def restore(sent, read, stored, known=()):
    """`sent`, a client's whole save of host notes it was shown as `read`, with each numbered marker put back as the raw
    text of the hidden value it names (notes_view). Stale unless `read` is the view as it reads now (the notes or the
    secret set changed since). None when a marker in `sent` isn't a number of the view, or marker text is left once the
    numbered ones are put back (a bare [redacted], an unknown number, a marker edited or damaged): nobody can tell what
    it stands for. Shown when a value put back would show in the saved notes (a pattern-only secret moved away from its
    label); a known value is hidden anywhere, so it moves freely. Everything else is as typed, so moves, swaps, deletes
    and copies of markers are exact."""
    view, raws = notes_view(stored, known)
    if read != view:
        raise Stale("the notes changed since they were read")
    out, put, at, length = [], [], 0, 0
    for m in _NUMBERED.finditer(sent):
        typed = sent[at:m.start()]
        if MARK.search(typed) or int(m.group(1)) > len(raws):
            return None
        raw = raws[int(m.group(1)) - 1]
        out += [typed, raw]
        length += len(typed)
        put.append((length, length + len(raw)))
        length += len(raw)
        at = m.end()
    if MARK.search(sent[at:]):
        return None
    whole = "".join(out) + sent[at:]
    if put:
        hidden = _raw_spans(_hidden(whole, known, MARK)[1])
        k = 0
        for x, y in put:    # both in order: each put-back value inside one hidden span
            while k < len(hidden) and hidden[k][1] <= x:
                k += 1
            if x == y:
                continue
            if k == len(hidden) or not (hidden[k][0] <= x and y <= hidden[k][1]):
                raise Shown("a hidden value would show")
    return whole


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

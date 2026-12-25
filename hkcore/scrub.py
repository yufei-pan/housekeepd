r"""Secret patterns out of text that leaves this machine or housekeepd: every push, the triage model's why, and every
answer of the API (web.py's door, `redact_tree`).

The rules below are copied from claude-scrub (its claude_scrub.py): first at commit
3e79b19fb11d9bf272d063182ef39cdb7162cc20 (2026-11-07, its pem-first branch), then again on 2026-11-08 from its
prefixed-keys branch for the private-key rules, and on 2026-11-09 from its scrub-next-b branch at 190818c: TOKEN_RULES,
VALUE_RULES, PLACEHOLDERS, PUBLIC_HEADERS, the terminal-code pattern ANSI and the cut-piece rule's shape and public
heads and tails (key_shaped, public_len, public_tail), with the names, helpers and checks they use. Its rn-a branch
(2026-11-09, P2a) added public_removed and public_pieces, copied with what they read (the raw-key starts RAW_H to
RAW_KEY_START and raw_bytes; X509_LABELS, PEM_ARMOUR_ANY, PEM_HEADER_LINE, BASE64_LINE, SSH_BLOB, SSH_KEY_TYPE,
PPK_PUBLIC, PPK_STRUCTURE; strict_b64, holds_key_start, der_tags, ssh_blob, public_body, public_block, blob_spans,
public_cuts): secretfiles.values_of reads a file's text through them, so a key folder's positively public material (an
SSH public key's blob, a certificate, a public key, a .ppk's public and structure lines) is no stored value, and
anything that doesn't parse cleanly stays stored. The same branch made an SSH key-type header's base64 public in
public_len and public_tail (R63: SSH_HEADER_NAMES, SSH_HEADER_B64, ssh_head, ssh_tail), so a stored key line that ends
or starts in one hides nothing of other keys' public lines, and public_tail reads the breaks before a key's END line
back from it (pem_breaks_before, R203) in place of a search that was quadratic in a long run of them. That branch's P3
gave the password-hash rule more forms: argon2 without `v=`, gost-yescrypt `$gy$`, md5crypt `$1$` and apr1, scrypt
`$7$`, sha1crypt `$sha1$`, SunMD5 `$md5`, bcrypt's `$2x$`, Django's `pbkdf2_sha256$`, `pbkdf2_sha1$` and `scrypt$`,
and the labels Django and Nextcloud write before argon2 and bcrypt (`argon2$`, `bcrypt_sha256$`, `3|`), with crypt(5)'s
salt bounds (empty salts too) and any length where a format sets none (R213, R215, R217, R219, R220). It added X's app
bearer token (x-bearer-token, R14), which starts at no place inside a base64url run (R212), after a JSON escape (R216)
and after a URL-encoded delimiter (R221); public_len reads a stored value's leading run of 20 or more `A`s as public
(A_RUN, R218), and the edge before Django's forms takes a JSON escape (R216). The bearer rule's value takes `%XX`
escapes but `%20` (R19, R227) and follows `Bearer%20` and `Bearer+` too (R221, R226). The branch's P4 (R5) let an
escape's backslash be encoded: past a value's first character, every form of a character that is no letter, digit or
backslash may follow a run of encoded backslashes (`%5C`, `&#92;`, `&#x5c;`: ENCODED_BACKSLASH, starting where
ENCODED_RUN_START allows), and a backslash run's encoded form takes n or more, as its raw form does (_token_rx); an
escape's letters may follow an encoded backslash too (`%5Cu0022`: ESCAPE_AFTER, R233). Its fix round (R236) let that
encoded form give items back (`%5Cx5c` is one backslash, or one and a value's own `x5c`), from where
BACKSLASH_RUN_START allows; a value's first token reads an escape's letters behind a raw backslash only, in the cut
pieces' backward growth too; and a character's longer forms come before itself (R238). Its rn-b branch (2026-11-09, P1,
K19) replaced the three private-key rules by one, PRIVATE_KEY, and its mirror, MIRROR, which _hits_once runs on the
text reversed when it holds an END line (MIRROR_TRIGGERS), so a key with no BEGIN line is hidden from its END line up.
A key is a start (a head and its first body line's start: FIRST, FIRST_PGP, or ciphertext after DEK_INFO; a head, a
base64 run and its END line, CLOSED; with no head, a DER or OpenSSH start, STRICT, or a key alone on its line, ALONE),
body lines each within a gap of the one before (PLAIN; PEM_GAP; JOURNAL_GAP, to the next journal entry's MESSAGE
field), and an optional end (the END line, the text's end or a cut END line, a MESSAGE run, the key's short last line,
LAST_LINE, or a piece that starts the next line, NEXT); the mirror reads the same chain backwards, up to the line
above a key's top line (TOP_R). Revision 7 of the rule (2026-11-10) added CLOSED, NEXT, ALONE's OpenSSH run and the
mirror's full chain, and took JOURNAL_REACH to 12,288. _pem_value asks for a head as well, and the colour round's
window is guarded at both ends (_window_hits, R99). PEM_BODY and PEM_CUT, the old rules'
body class and cut branch, stay for web.py's stream hold only (the stream's rewrite, which would have removed them,
was dropped). The copies match but for
one difference, on purpose: claude-scrub's key gap (key_gap) also crosses its own `[REDACTED:label]` whole, so its
hourly scrub can repair a block an older version of it split; housekeepd never writes that marker (its own markers are
set aside instead, _hidden), so this copy leaves that alternative out. Changes both repos made together, so they are
not differences: a JSON escape (`\n`, `\r`, `\t`) taken as the edge for every rule that refuses a letter or digit before
its match (S13, R33), any run of backslashes before a password value's quote (S78: JSON inside JSON), a head piece
counted past a vendor's public header (S75, S95, S111), a token rule's whole match as key-shaped, asked first (S96,
S97, S110), and each SSH key-type header as its blob's whole fixed start (SSH_HEADER_REST), public at a tail piece's
own start too (_piece_spans, R101). Terminal codes (ANSI: CSI, charset
designators, OSC, raw, JSON-escaped, spelled out or in caret form) are read two ways besides the text as it is, as in
claude-scrub: each code one space on the lines that hold one (S19, R44), and the text with its codes out (S48, S79,
S90, S98, S104, S107: the strip pass). How the rules are applied is housekeepd's own: the union of every rule's hits (_hidden),
not rewriting in turn, each code one space (claude-scrub collapses it to a private-use character), and the strip
pass reading codes that only spaces and codes follow to the end of the text as gone (strip_codes). When
claude-scrub's patterns change, copy them
again and name the change here."""
import array
import binascii
import bisect
import functools
import hashlib
import re
import sys
import threading

from hkcore.blocks import one_line, strip_spans

# re's parser takes 2 frames per level of a prefix chain in the known values' trie (500 values, each a prefix of the
# next, need about 1,010: the default 1,000 fails). 20000, as claude-scrub sets it: about 20x the tests' deepest case
# (600 values), sized by that and not by real data, where nothing nests near it. Only raised, never lowered, so a caller
# that set more keeps it.
sys.setrecursionlimit(max(sys.getrecursionlimit(), 20000))

REDACTED = "[redacted]"
KNOWN_MIN = 6        # a `known` value shorter than this is skipped: it would wipe ordinary words
# A piece of a `known` value left by a cut that isn't scrub.cut (cut_bytes, a [:n]) is redacted when at least this long:
# the floor secretfiles.MIN_CHARS sets for a whole value read from a key file (the shortest password services accept,
# NIST SP 800-63B-4's floor with a second factor), since a shorter piece gives away less than a whole value we already
# let through.
PIECE_MIN = 8
# These decide whether a value looks like a key (key_shaped), for the pieces below and for secretfiles' values
# under a name that doesn't mark a secret: a value a token rule matches whole (the formats scrub knows, dotted ones
# included, SendGrid `SG.`, JWTs `eyJ`, Google `ya29.` and `AQ.`, Telegram's and FCM's `:`, Azure's `~`, and a private
# key stored on one line; whatever their runs, so a short AIza or glpat- key with a separator every few characters has
# pieces: claude-scrub's S97, S110, S127), or 16 or more characters of `A-Za-z0-9+/_=.~-` with a run of 12 or more
# letters and digits holding both. 16: under the shortest key format scrub knows (an AWS key id is 20); on the
# reviewer's 56 ordinary names (model ids, regions, project ids, paths; tests pin the main ones) the length floor
# changed nothing anywhere from 8 to 16, the run rule decides. claude-scrub measured the trade on 2026-11-09 (its S139):
# a floor of 12 also gives pieces to 88-92% of 12-15-character random passwords, but makes `postgresql16` key-shaped and
# 884 of 44,648 corpus tokens against 516; a floor of 20 drops the 95% of 16-19-character random tokens that have
# pieces at 16. A cut of a 12-15-character stored value is rare, so 16 stays. 12 for the run: it keeps a uuid4's last group (12) and
# most random tokens (a `-`, `_`, `+` or `/` breaks a run: of random base64url tokens 18% have no pieces at 20
# characters, 10% at 24, 3% at 32, 1% at 40, 0.05% at 64; of base62 3% at 20, those with no digit; of hex none;
# claude-scrub's S124 measure), and no tested model id, region, project id or path has such a run except
# `postgresql16`. The dot is a key character (Discord bot tokens, HashiCorp Vault `hvs.` and `s.`, Doppler `dp.st.`,
# kubeadm, Mapbox `sk.`, Cloudflare `v1.0-` tokens hold dots and no token rule knows them: without it a cut of a stored
# one showed its body), unless the value holds a name's end (_NAME_END): a dot and 1 to 18 letters, then the end, a
# trailing dot (an FQDN as `dig` writes it) or a `/` (a host and then a path, `github.com/org/repo...`). Every hostname
# and letters-only file extension has one (`.com`, `.internal`, `.onion`, `.gz`, `.pub`), and a stored host with pieces
# hid its domain wherever text named it (35-39 of 1,899 files; before a path, 24 of 2,422). 18: the longest
# letters-only top-level domain in the IANA root zone (`travelersinsurance`, `northwesternmutual`), so a token whose
# last part is letters only and longer (Discord's 27, Mapbox's and a JWE's 22) keeps its pieces. An internationalised
# label ends a name too: `xn--` and 1 to 59 letters, digits and dashes (punycode labels start `xn--`, and a DNS label is
# at most 63 characters), so `.xn--p1ai` and `.xn--fiqs8s` are names (S141). A host under a private suffix of 19 or more
# letters that holds a 12-character run gets pieces and can hide its start: accepted (Q21, docs/limitations.md). Of 20,000 made-up
# tokens each, those with no pieces: Discord 0.16%, Mapbox 0.10%, a JWE none, Vault `s.` 1.5% and kubeadm 0.5% (all for
# want of a 12-character run; claude-scrub's S118, S129). The tilde is a key character too (Azure Entra client secrets
# hold it; their token rule gives every one pieces, S125, S130).
_KEY_SHAPE = re.compile(r"[A-Za-z0-9+/_=.~-]{16,}")
_NAME_END = re.compile(r"\.(?:[A-Za-z]{1,18}|xn--[A-Za-z0-9-]{1,59})(?:/|\.?\Z)")
_KEY_RUN = re.compile(r"[A-Za-z0-9]{12,}")
# What a cut piece's run of token characters ends at: any character outside these.
_TOKEN_CHAR = re.compile(r"[A-Za-z0-9+/_\-]")
# ...and a line break or tab as JSON or a repr writes it (`\n`, `\r`, `\t`), before a tail piece: its letter is a token
# character, so a cut that starts a line inside a JSON string (a CLI's `--json`, `jq`, a `.jsonl` log,
# `print(repr(out))`) showed (3,020 of 3,053 tail cuts of 301 stored tokens; claude-scrub's S135). A head piece already
# ends at the backslash.
_JSON_BREAK = re.compile(r"\\[nrt]")

# ---------------------------------------------------------------- copied from claude_scrub.py -------------------
SCHEME = r'[a-z][a-z0-9+.\-]{0,31}://'
VC = r'''[^\s"'\\`,;()\[\]{}<>|&\x00]'''                  # a value char: stops at quotes, escapes and code punctuation
VAL = rf'''(?!{SCHEME})(?![$<*%./~=:]){VC}{{8,}}+(?!\()'''  # possessive, so a name before "(" (a call) is no value
SEP = r'''(?:\\*["'])?[ \t]*(?:=>|:=|[:=])[ \t]*(?:\\*["'])?'''
KEYWORD = (r'''(?:(?:(?<![A-Za-z])|(?<=\\[nrt]))(?<!--- )(?i:pass|pwd|pw)|(?i:password|passwd|passphrase|secret|token|api[_\-]?key|'''
           r'''apikey|access[_\-]?key|secret[_\-]?key|private[_\-]?key|auth[_\-]?key|authkey|credential|cookie))s?''')
QUOTED_KEY = KEYWORD + r'''["']?[ \t]*(?:=>|:=|[:=])[ \t]*'''  # then a value in quotes, taken whole
PEM_HEAD = r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----'
PEM_TAIL = r'-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----'
# ---- the private-key rule (P1, K19; revision 7, R252): one rule, and its mirror on the reversed text ----
# A key is a chain: a start, then body lines (steps), each within a gap of the one before, then an end. In words:
# - a start: a head (BEGIN line) and the first body line's start; a head with its END line within a gap and a base64
#   run with both cases between them (CLOSED); or, with no head, the bytes every DER or OpenSSH private key starts with
#   (STRICT, which needs one more body line: OpenSSH's first line alone is public), or a key alone on its line (ALONE:
#   a DER start, or OpenSSH's magic in a run longer than its first line; `base64 -w0` of a key, an env value, a one-line
#   key cut short);
# - steps: a whole plain line of base64 right after one or two line breaks (PLAIN), or a run of PEM_RUN within a gap;
# - an end, optional: the END line, the end of the text or a cut END line within a gap; a journal entry's MESSAGE run;
#   the key's short last line (LAST_LINE); or the piece that starts the next line (NEXT: a line cut by `head -c`).
# The mirror (MIRROR) is the same chain read backwards from an END line, on the text reversed, so a key with no BEGIN
# line (`tail -n 10`, `tail -c 300` of a key file) is hidden from its END line up. Every loop is possessive, so a long
# chain keeps no backtracking frame per line. Copied from claude-scrub (its rn-b branch, P1 and its revision 7).
B64C = r'[A-Za-z0-9+/]'  # a base64 character
BOTH = r'(?=[A-Za-z0-9+/]*?[a-z])(?=[A-Za-z0-9+/]*?[A-Z])'  # the run ahead holds both cases, as every key line does
# Where a start may begin: no base64 character before it, or a JSON escape's letter (a key in a JSON string)
EDGE = r'(?:(?<![A-Za-z0-9+/])|(?<=\\[nrt]))'
PGP_HEAD = r'-----BEGIN PGP PRIVATE KEY BLOCK-----'
TAIL_R = r'-----(?:KCOLB )?YEK ETAVIRP(?: [A-Z0-9]+)* DNE-----'  # PEM_TAIL reversed, for the mirror
DEK_INFO = r'DEK-Info:[ \t]*[A-Za-z0-9-]+,[0-9A-Fa-f]+'  # an encrypted traditional PEM's cipher and IV header
# A first body line's start after a head: OpenSSH's `b3Bl` or DER's SEQUENCE `M[A-P]`, then base64 with both cases. 8
# characters in all: PIECE_MIN, the shortest piece the scrubbers count anywhere; a cut under 8 shows at most 7
# characters, public header or at most 4 characters of ciphertext.
FIRST = EDGE + r'\+?(?:b3Bl|M[A-P])' + BOTH + B64C + '{6,}+'
FIRST_PGP = EDGE + r'\+?[lx]' + BOTH + B64C + '{7,}+'  # GnuPG's first line after its head: `l` or `x`, 8 in all
# The base64 every DER private key starts with, at alignment 0 (derived and checked on 200 keys of each type): a
# SEQUENCE, then the version INTEGER 0 or 1 in each length form (PKCS#1, PKCS#8, SEC1); or a SEQUENCE then the PKCS#5
# (1.2.840.113549.1.5) or PKCS#12-PBE (1.2.840.113549.1.12.1) OID to the end of its arc, for encrypted PKCS#8 (R1); and
# R35's short forms for encrypted keys under 256 bytes: PBES with a one-byte length (`30 81 xx`), PKCS#12-PBE in the
# same form, and PKCS#12-PBE under 128 bytes (`30 LL`)
DER = ('M[A-P][AEIMQUYcgkosw048]CAQ[A-H]|MI[E-H]' + B64C + 'AgE[AB]|MI[I-L]' + B64C + B64C + '[AQgw]IBA[A-f]|MI[I-L]'
       + B64C + B64C + '[DTjz][A-D]' + B64C + 'Bg[ko]qhkiG9w0B(?:BQ|DAE)'
       + '|MI[GH]' + B64C + 'M' + B64C + B64C + 'GC(?:SqGSIb3DQEF|iqGSIb3DQEM)|M[A-H]' + B64C + 'w' + B64C
       + 'AYKKoZIhvcNAQwB')
MAGIC = 'b3BlbnNzaC1r' + 'ZXktdjEA'  # OpenSSH's magic, `openssh-key-v1` and its NUL: every OpenSSH key's body starts so
# A headless start: OpenSSH's magic or a DER start, then the rest of its run
STRICT = EDGE + r'\+?' + '(?:' + MAGIC + '|' + DER + ')' + B64C + '*+'
# A key standing alone on its line, with no second line:
# - a DER start and 8 more characters (R2, R34; PIECE_MIN, as FIRST's 8). Measured against floors of 64, 48, 32, 24
#   and 16: it takes every one-line DER key (2,684 of 2,684), no public material, no random run (200,000 of 80
#   characters), and in headless cuts it leaves only RSA's DER header and public modulus (13 characters at most) where
#   a floor of 24 left up to 14 private characters of EC and Ed keys;
# - OpenSSH's magic at the start of a run of 71 or more (Haiku F1): one more than the 70 columns OpenSSH wraps a key's
#   body at. A wrapped key's first line alone is public (the format's name, cipher, KDF and the public key's start) and
#   stays; a run of 71 or more is no wrapped first line but the body joined (`sed '1d;$d' key | tr -d '\n'`).
ALONE = (EDGE + r'\+?(?:(?:' + DER + ')' + B64C + '{8,}+|(?=' + B64C + '{71})(?:' + MAGIC + ')' + B64C
         + '++)={0,2}+')
# journalctl -o json, json-pretty, json-seq, json-sse, verbose and export: a key's next line is the next entry's
# MESSAGE, a whole entry of other fields away
MESSAGE = r'MESSAGE(?:\\*"[ \t]*:[ \t]*\\*"|=)'
LINE_BREAK = r'(?:\r?\n|\\+r\\+n|\\+[rn])'  # a line break, raw or escaped (JSON, JSON in JSON)


def body_run(floor):
    """A key's body line: a run of `floor` or more base64 characters holding both cases, not the tail of a longer run.
    Both cases: hex ids, sha256 sums and overlay2 paths are one case; every key line has both."""
    return r'(?<![A-Za-z0-9+/])' + BOTH + B64C + '{%d,}' % floor


# 48: the shortest body line after the first (it was 64), the narrowest width a common tool leaves of a key line behind
# a prefix: `diff -y` 61, a journal's `cut -c1-100` 51 to 56, a fold or a quote 56. A floor of 40 chained runs through
# a busy host's journal and hid 36 KB of ordinary text.
PEM_RUN = body_run(48)
# A cut piece of a body line, or a key's short last line: 1 to 47 base64 characters, PEM_RUN's 48 less one. A longer
# line with both cases is a step by itself, and a longer one with one case (a 64-digit hash, a hex dump's line) is no
# key line: without the bound NEXT would take such a line after a key with no END line, and the mirror one above a
# key's tail.
PIECE = B64C + '{1,%d}+' % (48 - 1)
# The furthest apart two body lines can be, and the furthest the END line can be from the last one. It covers the
# short journal and log formats: the widest gap measured in them is 743 characters (a head to its first line in an
# encrypted traditional PEM, its two headers and blank line, under delta's line numbers and 24-bit colour,
# JSON-escaped twice), and journal prefixes measured on a busy host reach 64 (300,000 lines). 1024 leaves a third over
# that. A longer reach hides more ordinary text: at 8192 a key with no END line hid the rest of its text in 138 of 150
# samples.
PEM_REACH = 1024
# The journal gap's reach (journalctl's JSON, verbose and export forms). A key's next line is up to three entries away:
# after a head come header lines (`Proc-Type`, `DEK-Info`, a blank line; OpenPGP's blank line), each its own entry, so
# the gap is the tail of one entry, a whole entry and the head of the next; and each JSON layer lengthens every entry
# (a transcript stores a tool result in one). The longest such gap measured on a busy host is 9,616 characters (a
# DEK-encrypted key's head over three `-o json-pretty` entries inside two JSON layers, the worst of every placement in
# the last 100,000 journal entries; 7,728 in a 2,984-entry sample: the worst grew 24% from the one to the other).
# 12,288 is 28% above it, and the smallest of the reaches measured (4,096, 5,120, 6,144, 7,168, 8,192, 10,240, 12,288,
# 16,384, 32,768) that leaves that much; 10,240 is 6% above. It counts only when it ends at a MESSAGE field. (4,096,
# before revision 7, counted one entry as printed: up to 23 of 200 DEK-encrypted keys showed a body line in two JSON
# layers.)
JOURNAL_REACH = 12288


def key_gap(reach, refused=r'\[redacted'):
    """What can sit between a key's lines, up to `reach` characters: anything but PEM armour and `refused`. Armour is
    five dashes and no sixth: a key deleted in a diff reads `------END`, whose first dash is gap; _window_hits' guards
    ('-----\\n-----' around a window) rely on five dashes stopping it twice. `[redacted` is our own marker (the notes
    view swaps a hidden value for `[redacted N]`, which must not bring a body line into reach: redact(view) would then
    differ from the view). claude-scrub's copy also crosses its own `[REDACTED:...]` marker whole; housekeepd never
    sees that marker, so this copy leaves the alternative out (the drift test takes it out of claude-scrub's to
    compare)."""
    return r'(?:(?!-----(?!-)|' + refused + r')[\s\S]){0,%d}?' % reach


PEM_GAP = key_gap(PEM_REACH)
JOURNAL_GAP = key_gap(JOURNAL_REACH) + MESSAGE  # a journal gap: up to JOURNAL_REACH, ending at a MESSAGE field
GAP = '(?:' + PEM_GAP + '|' + JOURNAL_GAP + ')'
# A key cut inside its END line: the armour's five dashes, then what the name holds (capitals, digits, spaces) and at
# most four dashes of the five that close it. PEM_GAP refuses the armour, so without this a text that ends inside the
# END line never reaches `\Z` and the key's short last line shows (cut at every point after the fifth dash).
PEM_ARMOUR_CUT = r'-----[A-Z0-9 ]*+-{0,4}+'
# A whole line of base64 with both cases right after one or two line breaks: a block wrapped narrower than PEM_RUN.
# 16: KEY_SHAPE's floor (R16); leaks and false hides were the same without the step, which keeps a list of short
# lines splittable for housekeepd's stream. One line break, or two: a blank line between two lines, as a key shows up
# when a tool turns a CRLF file's CR into a line break or mail or a web page doubles the breaks. Measured (revision 7):
# with one break allowed, 1,881 of 3,680 double-spaced whole keys at 40 columns show, against 80 with two; at 64
# columns neither shows any.
PLAIN = ('(?:' + LINE_BREAK + '){1,2}' + BOTH + B64C + '{16,}+={0,2}+' + r'(?=\\+[rn]|[\r\n]|\Z|[\'"])')
# PLAIN first: it is anchored at the line break, so it fails at once where it doesn't apply, while the lazy gap was
# tried at every position of a block of narrow lines before PLAIN got its turn (a 1 MB block of 40-column lines under
# a head: 5.0 s for the rule alone, now 0.007 s; the same texts are hidden).
STEP = '(?:' + PLAIN + '|' + GAP + PEM_RUN + ')'
# A head, base64 and its END line are a key whatever the first line starts with (Opus 3: a short format's one 44-
# character line): the END line stands within a gap of the head, and between them is a base64 run with both cases of
# PLAIN's 16 or more, which asks what PLAIN asks of a body line. Its price: a head, a both-case word of 16 or more and
# an END line within 1 KB of each other, with no armour or marker between, are hidden as a key.
CLOSED = '(?=' + GAP + PEM_TAIL + ')' + GAP + EDGE + BOTH + B64C + '{16,}+'
# A start after a head: the first body line's start; a DEK-Info header, then 8 or more characters of ciphertext
# (it starts anywhere; 8 as FIRST's); a whole line of 64 that is no public-key blob (`AAAA`), for a format whose
# first line we don't know (64: RFC 7468's line width, an uncut first line; the start is what turns a head into a key,
# so it must be a whole line); or a closed block (CLOSED).
# The ciphertext after DEK-Info is, first, a run that ends its line (the body's first line, or what a cut left of it);
# then a journal MESSAGE field's value (journalctl's JSON forms); then any run. The first run after the header could
# be the next line's prefix (a journal's host name, `NetworkManager[812]:`): the chain then started there and lost a
# single-case cut of the first line (B7's reviews, R268: 8 characters of ciphertext shown in 1 of the key test's 4,758
# texts; 35 of 3,000 cuts in journal-max, 300 of 600 behind `NetworkManager[812]:`; now 0 of 3,000 and 0 of 600).
# A cut with more text or a quote after it on its line starts the chain at a later line's last run instead, so the
# hit hides the text between: 79 to 106 characters past the cut on average, at most PEM_REACH's 1,024. That fails
# closed, and only after an encrypted key's head (R269).
DEK_END = r'(?=(?:\$|(?:\x1b|\\+u001[bB])\[[0-9;]*m)*(?:\\+[rn]|[\r\n]|\Z))'  # LINE_END without a quote: the line's end
START = ('(?:' + PGP_HEAD + GAP + FIRST_PGP + '|' + PEM_HEAD + '(?:' + GAP + '(?:' + FIRST + '|' + DEK_INFO + '(?:' + GAP
         + EDGE + B64C + '{8,}+' + DEK_END + '|' + JOURNAL_GAP + EDGE + B64C + '{8,}+|' + GAP + EDGE + B64C + '{8,}+)'
         + '|(?!AAAA)' + body_run(64) + ')|' + CLOSED + '))')
# The key's short last line, when no END line comes: the rest of the last run's line (LREST: no armour, line break or
# list separator), a line break (LBREAK: raw, escaped, or a repr or JSON list's `', '`), and that line up to a base64
# run at its end with both cases or `=` padding (an ordinary line's last word has one case), maybe then `$` (cat -A)
# or a colour reset (LINE_END).
LREST = r'(?:(?!-----|\\+[rn]|[\r\n]|\\*[\'"],)[\s\S])'
LBREAK = r'(?:\r?\n|\\+r\\+n|\\+[rn]|\\*[\'"],[ \t]*(?:(?:\r?\n|\\+n)[ \t]*)?\\*[\'"])'
LINE_END = r'(?=(?:\$|(?:\x1b|\\+u001[bB])\[[0-9;]*m)*(?:\\+[rn]|[\r\n]|\Z|\\*[\'"]))'
LAST_LINE = (LREST + '{0,%d}+' % PEM_REACH + LBREAK + LREST + '{0,%d}?' % PEM_REACH + EDGE
             + '(?:' + BOTH + B64C + r'++={0,2}|' + B64C + r'++={1,2})' + LINE_END)
# A body line cut by `head -c` with more output glued to the cut (`head -c N key; echo ---`, Opus 2) has no line end
# after its piece for LAST_LINE: what marks it is where it stands, at the start of the line right after the last run.
# Tried last, when no END line, text end or last line is in reach.
NEXT = LBREAK + PIECE + r'(?![A-Za-z0-9+/])'
END = ('(?:' + GAP + '(?:' + PEM_TAIL + r'|\Z|' + PEM_ARMOUR_CUT + GAP + r'\Z)'
       + '|' + JOURNAL_GAP + B64C + '++={0,2}+' + '|' + LAST_LINE + '|' + NEXT + ')?')
PRIVATE_KEY = '(?:' + START + STEP + '*+|' + STRICT + STEP + '++|' + ALONE + STEP + '*+)' + END
# The mirror: the forward chain read backwards from an END line, on the text reversed, each part its forward part
# written backwards (revision 7: Opus 1, 4, 5 and 6, Haiku F4). From the END line, the key's short last line (LAST_R) or
# a body run within a gap; then steps, any number (STEP_R: PLAIN_R, or RUN_R, a run within a gap or a MESSAGE field's
# run within a journal gap); then, optional, the cut top line (TOP_R): the line directly above the top line when all
# of it is base64 and under 48 (a line cut by `tail -c`). It reads no text's start: revision 6's "a base64 run that
# starts the text" hid everything before a key's tail when the text started with a word, and had no edge (a 128 KB hex
# run before a tail cost 2.64 s). On the reversed text the gap refuses our marker reversed. It runs only when the text
# holds one of MIRROR_TRIGGERS (_hits_once).
# A line break read backwards: `\n` then a CR, or an escaped break's letter and backslashes (`n\`, `n\\r\\`). The letter
# may be missing: the base64 run before it (read backwards) has taken it, `n` and `r` being base64 characters. Its
# backslash runs are possessive, as every loop here: PLAIN_R repeats LB_R, and a run that could split between the
# two was tried at every split, quadratic in a backslash run glued to a word above an END line (B1r1 Haiku 1: 32,000
# backslashes took 13 to 16 s, now 0.003 s); the texts matched are the same.
LB_R = r'(?:\n\r?|[rn]?\\++(?:r\\++)?)'
# Where a line starts, read backwards: a line break (an escaped one's backslash when the run took its letter, or its
# letter and backslash), a quote, the text's start
LS_R = r'(?=[\r\n\\\'"]|[rn]\\|\Z)'
LISTSEP_R = r'[\'"]\\*(?:[ \t]*(?:\n\r?|n\\+))?[ \t]*,[\'"]\\*'  # LBREAK's list separator, read backwards
LREST_R = r'(?:(?!-----|[\r\n]|[rn]\\|[\'"])[\s\S])'  # one character of the top line's prefix, read backwards
SUFFIX_R = r'(?:\$|m[0-9;]*\[(?:\x1b|[bB]100u\\+))*+'  # LINE_END's `$` and colour codes, read backwards
MESSAGE_R = r'(?:"\\*[ \t]*:[ \t]*"\\*|=)EGASSEM'  # MESSAGE read backwards (the run is the field's value)
MIRROR_GAP = key_gap(PEM_REACH, r'detcader\[')
MIRROR_JOURNAL_GAP = key_gap(JOURNAL_REACH, r'detcader\[')  # the journal gap read backwards: JOURNAL_REACH's reach
PLAIN_R = '(?:' + LB_R + '){1,2}={0,2}+' + BOTH + B64C + '{16,}+' + LS_R  # PLAIN read backwards
RUN_R = ('(?:' + MIRROR_GAP + PEM_RUN + '|' + MIRROR_JOURNAL_GAP + PEM_RUN + '(?=' + MESSAGE_R + '))')
STEP_R = '(?:' + PLAIN_R + '|' + RUN_R + ')'  # STEP read backwards
# The key's short last line directly above the END line: any all-base64 line under 48, with OpenPGP's checksum line
# between them or not (`=` and 4 characters: its 24-bit CRC, RFC 4880 6.1)
LAST_R = '(?:' + LB_R + B64C + '{4}=' + LS_R + ')?' + LB_R + '={0,2}+' + PIECE + LS_R
# The cut top line: the line directly above the top line, all base64 and under 48 (LAST_LINE read backwards: the top
# run's own line prefix within PEM_REACH, as LAST_LINE's, a line break, `$` or colour codes, the piece)
TOP_R = ('(?:' + r'\\+(?:r\\+)?|' + LREST_R + '{0,%d}?' % PEM_REACH + r'(?:\n\r?|n\\+r\\+|[rn]\\+|' + LISTSEP_R + '))'
         + SUFFIX_R + PIECE + LS_R)
MIRROR = TAIL_R + '(?:' + LAST_R + '|' + RUN_R + ')' + STEP_R + '*+(?:' + TOP_R + ')?'
MIRROR_TRIGGERS = ('-----END ',)
MIRROR_RX = re.compile(MIRROR)
# web.py's stream only (its hold reads them); the stream's one split rule, which would have removed them, was
# dropped (the maintainer's call, 2026-11-13). PEM_BODY: one character of the old first private-key rule's body.
# PEM_CUT: a key cut inside its first body line, a base64 piece of 16 or more characters with both cases that ends the
# text.
PEM_BODY = r'''(?:\\+[nr]|[\sA-Za-z0-9+/=:\-.,()_])'''
PEM_CUT = (r'(?<![A-Za-z0-9+/=])(?=[A-Za-z0-9+/=]*?[a-z])(?=[A-Za-z0-9+/=]*?[A-Z])'
           r'[A-Za-z0-9+/=]{16,}[ \t\r\n]*\Z')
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


# The fixed headers of the formats the token rules below know, by rule name: only those of PIECE_MIN (8) or more
# characters. A shorter header (ghp_, glpat-, xoxb-, hf_, AIza, SG., eyJ) can't be a head piece by itself, so listing it
# would only raise the length a cut must reach and show more of the key. No header is a prefix of another. A test
# checks that each rule matches a key that starts with each of its headers. Copied from claude-scrub with the rules, and
# compared with its dict like them: keep the name and the shape (rule name -> tuple). public_len uses it.
PUBLIC_HEADERS = {
    'anthropic-key': ('sk-ant-api03-', 'sk-ant-admin01-', 'sk-ant-oat01-', 'sk-ant-ort01-', 'sk-ant-sid01-'),  # ort01: refresh tokens
    'openrouter-key': ('sk-or-v1-',),
    'openai-key': ('sk-proj-', 'sk-svcacct-', 'sk-admin-'),
    'github-token': ('github_pat_',),
    'tailscale-key': ('tskey-auth-', 'tskey-client-', 'tskey-api-'),
    'pypi-token': ('pypi-AgEIcHlwaS5vcmc',),  # the package index's host as a macaroon's location: the same in every token
    'docker-pat': ('dckr_pat_',),
    'stripe-key': ('sk_live_', 'sk_test_', 'rk_live_', 'rk_test_'),
}
PUBLIC_HEADER_LIST = tuple(h for headers in PUBLIC_HEADERS.values() for h in headers)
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
    # One rule for a private key in any shape (P1, K19): a block, plain or with a prefix, a quote mark or a colour code on
    # every line (a journal, `> `, a repr, git diff, bat, grep -n), in journalctl's JSON, verbose and export forms, wrapped
    # at 48 or more, cut short, or with no head (PRIVATE_KEY says how). _hits_once adds its mirror's hits, a key with no
    # BEGIN line.
    ('private-key', PRIVATE_KEY),
    # Each form's parameter head is a named group: public_len reads a stored hash's public head from it, a label
    # before the form included. The lengths and classes are each format's own (claude-scrub's R213, R215, R217, R219,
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
    # `A`, so a run of `A`s alone (base64 of zero bytes) is no token; a stored value's leading run of `A`s is public
    # (public_len). No match starts inside a run of base64 or base64url (`_`, `-`): one-line base64url of binary data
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


# ---------------------------------------------------------------- public material ------------------------------
# Public material in a key folder is no stored value (P2a; R7, R36, R62, R96, R174): stored, a certificate's body, an
# SSH public key's blob or a .ppk's Public-Lines would hide the same public text wherever it shows, and their shared
# headers would be pieces of other keys' public material. It goes only when it is positively public: a format is read
# only to drop what is positively public, and anything that doesn't parse cleanly stays stored, so a parsing mistake
# over-hides and never leaks (R174, R175). Both harvests, bare and structured, run public_removed on a file's text
# first. housekeepd copies this block into hkcore/scrub.py (its values_of runs it first too); its site's drift test
# compares the copies.
#
# A raw private key's first bytes, as a scrubber gets them: a byte from 0x80 up arrives as U+FFFD (Claude Code,
# opencode, pi and housekeepd's runner decode UTF-8 with replacement) or as a surrogate escape (a decoding with
# surrogateescape, as holds_key_start makes); a byte under 0x80 arrives as itself, NUL and the other control bytes too
# (R71, R87). holds_key_start reads a decoded body's bytes with RAW_KEY_START.
RAW_H = r'[\ufffd\udc80-\udcff]'  # one byte from 0x80 up, as each form shows it
RAW_X = r'[\s\S]'  # a length byte: any one character
RAW_HV = r'[^\x00-\x7f]'  # a key byte from 0x80 up: with the bytes after it, it may decode to one character of any
                          # kind (C3 A9 is U+00E9)


def raw_bytes(*bs):
    """A byte string's pattern: printable ASCII as itself, the space and control bytes as \\xNN, a byte from 0x80 up
    as RAW_H."""
    return ''.join(RAW_H if x >= 0x80 else re.escape(chr(x)) if 0x20 < x < 0x7f else '\\x%02x' % x for x in bs)


RAW_LEN = '(?:[\\x00-\\x7f]|' + RAW_H + RAW_X + '{1,2})'  # a DER length: the short form, or 81 LL, or 82 LL LL
RAW_SEQ = '0' + RAW_LEN  # a SEQUENCE (0x30 is '0')
# PKCS#8's private-key algorithms, pinned whole: rsaEncryption and RSASSA-PSS (1.2.840.113549.1.1.1 and .10),
# dhKeyAgreement (1.2.840.113549.1.3.1); id-ecPublicKey (1.2.840.10045.2.1) and DSA (1.2.840.10040.4.1); X25519, X448,
# Ed25519 and Ed448 (1.3.101.110 to .113, `n` to `q`).
RAW_OID_KEY = ('(?:' + raw_bytes(0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01) + r'(?:\x01[\x01\x0a]|\x03\x01)'
               + '|' + raw_bytes(0x06, 0x07, 0x2a, 0x86, 0x48, 0xce) + r'(?:=\x02\x01|8\x04\x01)'
               + '|' + raw_bytes(0x06, 0x03, 0x2b, 0x65) + '[n-q])')
# Encrypted PKCS#8 (R35's forms): PBES2 (1.2.840.113549.1.5.13), or one of the six PKCS#12 PBE schemes
# (1.2.840.113549.1.12.1.1 to .6, `[\x01-\x06]`)
RAW_OID_PBE = ('(?:' + raw_bytes(0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d)
               + '|' + raw_bytes(0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01) + r'[\x01-\x06])')
# A DER or OpenSSH private key's start:
# - PKCS#1 RSA and DSA: version 0, then the modulus (p) as an INTEGER of the long form, a 0 byte and a byte from 0x80
#   up. The INTEGER is the condition: the bare version-0 INTEGER start hit 12 of 9,350 system files, 10 of them
#   machine code;
# - SEC1 EC: version 1, then the private scalar's OCTET STRING of 24 to 66 bytes (`[\x18-\x42]`: P-192 to P-521's
#   scalar);
# - PKCS#8 version 0: a SEQUENCE with a short length, then RAW_OID_KEY;
# - PKCS#8 version 1 (with the public key): an Ed or X curve, then the key's OCTET STRING. A CRL's TBS is version 1,
#   then its signature's OID, then the issuer: an Ed25519- or RSA-PSS-signed CRL names a key OID there, so version 1
#   takes only the Ed and X curves, followed by an OCTET STRING, not a CRL's issuer;
# - encrypted PKCS#8: RAW_OID_PBE;
# - OpenSSH's binary key (base64 -d of its body): the magic, then its cipher's name, whose length is 4 (`none`) to 32
#   (`[\x04-\x20]`: the longest in use, chacha20-poly1305@openssh.com, is 29; the magic alone hit 7 system binaries).
RAW_KEY_START = ('(?:' + RAW_SEQ + r'(?:\x02\x01\x00\x02' + RAW_H + RAW_X + r'{1,2}\x00' + RAW_HV
                 + r'|\x02\x01\x01\x04[\x18-\x42]'
                 + r'|\x02\x01\x000[\x00-\x7f]' + RAW_OID_KEY
                 + r'|\x02\x01\x010\x05' + raw_bytes(0x06, 0x03, 0x2b, 0x65) + r'[n-q]\x04'
                 + '|0' + RAW_LEN + RAW_OID_PBE + ')'
                 + r'|openssh-key-v1\x00\x00\x00\x00[\x04-\x20][a-z0-9-])')
# The labels whose body has a positive test (R174). The X.509 family: its DER is one complete SEQUENCE whose last
# element is a BIT STRING (a signature, or a SubjectPublicKeyInfo's key; a private structure ends in an INTEGER, an
# OCTET STRING or a context tag). RSA PUBLIC KEY: one SEQUENCE of exactly two INTEGERs, n and e (RSAPrivateKey has
# nine). SSH2 PUBLIC KEY (RFC 4716): an SSH public-key blob (ssh_blob). Any other label (PKCS7, CMS, parameters,
# OpenPGP's, SSH signatures, EC or DSA PUBLIC KEY) has no positive test, so its block stays stored.
X509_LABELS = ('CERTIFICATE', 'X509 CERTIFICATE', 'TRUSTED CERTIFICATE', 'CERTIFICATE REQUEST',
               'NEW CERTIFICATE REQUEST', 'X509 CRL', 'PUBLIC KEY')
# An armour line in either style: RFC 7468's five dashes, or RFC 4716's four and a space (SSH2). Groups: the dashes,
# BEGIN or END, the label.
PEM_ARMOUR_ANY = re.compile(r'(-{4,5}) ?(BEGIN|END) ([A-Za-z0-9 ]+?) ?-{4,5}')
PEM_HEADER_LINE = re.compile(r'[A-Za-z0-9-]+:.*')  # a header after BEGIN: `Name: value` (RFC 1421, RFC 4716, OpenPGP)
BASE64_LINE = re.compile(r'[A-Za-z0-9+/]+=*')  # a body line: base64 alone; the strict decode checks its padding
# An SSH public-key blob's field: base64 starting `AAAA` (a uint32 length under 256, its first three bytes 0), with
# the field's padding as written; ssh_blob's decode refuses more than base64's two, so a malformed field stays stored
# (R166).
SSH_BLOB = re.compile(r'(?<![A-Za-z0-9+/=])AAAA[A-Za-z0-9+/]+=*')
SSH_KEY_TYPE = re.compile(rb'(?:ssh-|ecdsa-sha2-|sk-|rsa-sha2-)[a-z0-9@.-]+')  # a key-type name's bytes
PPK_PUBLIC = re.compile(r'Public-Lines:[ \t]*([0-9]+)')  # a .ppk's header naming how many public lines follow
# A .ppk line that is the format's own structure, whole: its key-type line, Encryption, Key-Derivation and the Argon2
# cost lines, the Public-Lines and Private-Lines counts. No free text fits one, so it goes (R170); the Comment,
# Argon2-Salt and Private-MAC lines, and any other line, stay (R171, R174). Stored, the key-type line would hide that
# key type in every other key's public line (the folder test, A2's fix round 1: 882 of 60,810 characters of other
# keys' public text hidden, against 162 without it).
PPK_STRUCTURE = re.compile(r'PuTTY-User-Key-File-[0-9]+:[ \t]*' + SSH_KEY_TYPE.pattern.decode() + '|'
                           r'Encryption:[ \t]*(?:none|aes256-cbc)|Key-Derivation:[ \t]*Argon2(?:id|i|d)|'
                           r'(?:Argon2-(?:Memory|Passes|Parallelism)|Public-Lines|Private-Lines):[ \t]*[0-9]+')


def strict_b64(text):
    """The bytes of strict base64 (its alphabet only, padding only at its end), or None."""
    try:
        return binascii.a2b_base64(text, strict_mode=True)
    except ValueError:
        return None


def holds_key_start(data):
    """Whether bytes hold a DER or OpenSSH private-key start: RAW_KEY_START, on them decoded with surrogateescape."""
    return re.search(RAW_KEY_START, data.decode('utf-8', 'surrogateescape')) is not None


def der_tags(der):
    """The tags of a DER SEQUENCE's elements, when der is exactly one complete SEQUENCE that its elements fill; else
    None."""
    def element(at):  # (tag, where its content starts, where it ends), or None when it runs past der
        if at + 2 > len(der):
            return None
        start, n = at + 2, der[at + 1]
        if n & 0x80:  # the long form: the low 7 bits count the length's bytes (0x80 alone is BER's indefinite form)
            k = n & 0x7f
            if not k or start + k > len(der):
                return None
            n, start = int.from_bytes(der[start:start + k], 'big'), start + k
        return (der[at], start, start + n) if start + n <= len(der) else None
    top = element(0)
    if not top or top[0] != 0x30 or top[2] != len(der):
        return None
    tags, at = [], top[1]
    while at < len(der):
        e = element(at)
        if not e:
            return None
        tags.append(e[0])
        at = e[2]
    return tags


def ssh_blob(field):
    """The key-type name (bytes) of an SSH public-key blob in base64, whole: strings (each a 4-byte length, then that
    many bytes) that fill it exactly, the first a key-type name (SSH_KEY_TYPE), and no private-key start in it; else
    None."""
    raw = strict_b64(field + '=' * (-len(field) % 4))
    if not raw or holds_key_start(raw):
        return None
    parts, at = [], 0
    while at + 4 <= len(raw):
        n = int.from_bytes(raw[at:at + 4], 'big')
        parts.append(raw[at + 4:at + 4 + n])
        at += 4 + n
    return parts[0] if at == len(raw) and SSH_KEY_TYPE.fullmatch(parts[0]) else None


def public_body(label, lines):
    """Whether a whole block's body (its base64 lines) is positively public by its label (R174): strict base64 whose
    bytes hold no private-key start and pass the label's test (X509_LABELS' comment)."""
    text = ''.join(lines)
    if label == 'SSH2 PUBLIC KEY':
        return ssh_blob(text) is not None
    der = strict_b64(text)
    if not der or holds_key_start(der):
        return False
    tags = der_tags(der)
    if label == 'RSA PUBLIC KEY':
        return tags == [0x02, 0x02]
    return label in X509_LABELS and bool(tags) and tags[-1] == 0x03


def public_block(bare, i):
    """The lines to blank of the block whose BEGIN line is bare[i] (lines without their spaces, tabs and line ends):
    its BEGIN, body and END lines, when it is whole and its body positively public (public_body); else none (R174).
    Whole: header lines (`Name: value`, continued on the next line after a `\\`, RFC 4716) and one blank line may
    follow BEGIN, then base64 lines only, then its own END line. Any other line first means the text is not one block
    (a quote or code on an armour line, a cut block, a token among the lines), and nothing of it goes. Header lines
    stay, as free text where a secret may be typed (R96, R171); a Proc-Type or DEK-Info header marks a private block."""
    label, k, private = PEM_ARMOUR_ANY.fullmatch(bare[i]).group(3), i + 1, False
    while k < len(bare) and PEM_HEADER_LINE.fullmatch(bare[k]):
        private = private or bare[k].startswith(('Proc-Type:', 'DEK-Info:'))
        while bare[k].endswith('\\') and k + 1 < len(bare):
            k += 1
        k += 1
    if k < len(bare) and not bare[k]:
        k += 1
    start = k
    while k < len(bare) and BASE64_LINE.fullmatch(bare[k]):
        k += 1
    end = PEM_ARMOUR_ANY.fullmatch(bare[k]) if k < len(bare) else None
    if private or not end or end.group(2, 3) != ('END', label) or not public_body(label, bare[start:k]):
        return []
    return [i, *range(start, k), k]


def blob_spans(line):
    """The (start, end) of each SSH public-key blob field in a line (ssh_blob), taking in the key-type name right before
    it when that is the blob's own: stored alone, the name would hide that type in every public key line (R178's
    reason)."""
    spans = []
    for f in SSH_BLOB.finditer(line):
        name = ssh_blob(f.group())
        if name:  # the name as its own word, then spaces or tabs, then the blob
            word = re.search(r'(?<![a-z0-9@.-])' + re.escape(name.decode()) + r'[ \t]+\Z', line[:f.start()])
            spans.append((word.start() if word else f.start(), f.end()))
    return spans


def public_cuts(text):
    """Each line of text with its own line end (\n, \r\n or \r: R45), and what of it is positively public (P2a,
    R174): None when the whole line is (a whole block's BEGIN, body or END line whose body passes its label's test,
    public_block; a .ppk's Public-Lines when together they are an SSH blob; a .ppk structure line, PPK_STRUCTURE), else
    its blob fields' spans (blob_spans). Everything else is kept, so a block or line in doubt is stored: over-hiding is
    the only cost."""
    lines = re.split(r'(?<=\n)|(?<=\r)(?!\n)', text)
    bare = [x.strip(' \t\r\n') for x in lines]
    drop = set()
    for i, s in enumerate(bare):
        a = PEM_ARMOUR_ANY.fullmatch(s)
        if a and a.group(2) == 'BEGIN':
            drop.update(public_block(bare, i))
        if PPK_STRUCTURE.fullmatch(s):
            drop.add(i)
        n = PPK_PUBLIC.fullmatch(s)
        # a count can't exceed the file's lines, so a longer digit string is no count (and int() refuses one of over
        # 4,300 digits, R183); with none, k is 0 and the empty text is no blob
        k = int(n.group(1)) if n and len(n.group(1)) <= len(str(len(bare))) else 0
        if i + k < len(bare) and ssh_blob(''.join(bare[i + 1:i + 1 + k])):
            drop.update(range(i + 1, i + 1 + k))
    return [(x, None if i in drop else blob_spans(x)) for i, x in enumerate(lines)]


def public_removed(text):
    """text with what is positively public blanked (public_cuts), for a harvest to read: a public line becomes its
    line end, and a blob field (with its key-type name) spaces of its length, so the rest of its line is still read (an
    authorized_keys option's token, a JSON or YAML line's other fields). Every line end stays, so no line moves."""
    out = []
    for x, spans in public_cuts(text):
        if spans is None:
            x = x[len(x.rstrip('\r\n')):]
        for a, b in spans or ():
            x = x[:a] + ' ' * (b - a) + x[b:]
        out.append(x)
    return ''.join(out)


def public_pieces(text):
    """The text a harvest stores whole as a line once public material is out (R181, R188, R191): its lines as before
    P2a (splitlines, then strip: a form feed, NEL or U+2028 ends a value too, and a pasted NBSP is no part of one; R45's
    line ends only place public_cuts' lines), a public line giving none, and of a line a blob was cut from, each part
    of each side of the blob that key_shaped accepts. A public key's other text is by convention a comment or a host
    list, which stored would hide wherever it shows (`github.com` in every git remote, `user@host` in every prompt); a
    token-shaped side is plausibly a secret typed there, and is stored alone, not with the blob's spaces inside it,
    which no text shows."""
    pieces = []
    for x, spans in public_cuts(text):
        ends = [0, *(e for span in spans for e in span), len(x)] if spans is not None else []
        sides = [s.strip() for a, b in zip(ends[::2], ends[1::2]) for s in x[a:b].splitlines()]
        pieces += [p for p in sides if p and (not spans or key_shaped(p))]
    return pieces


# ---------------------------------------------------------------- end of the copy -------------------------------


# A vendor key's public header (`sk-ant-api03-`, `sk-proj-`, `github_pat_`...): a closed list, PUBLIC_HEADERS, each
# header named under the token rule it belongs to. Every key of the format starts with it, so it is no secret: a head
# piece must hold PIECE_MIN characters past it, or scrub's own rule and test lines (`'sk-or-v1-['`) read as a cut key.
# A list and not a pattern: a pattern over lower-case words took the first characters of random base64url tokens (an
# 8-character cut showed 8 characters of 1.7% of them) and all of a token over [a-z0-9_-] (a cut showed up to 39 of
# 40), and Slack's team and user ids (claude-scrub's S95); a header that is not listed is not public (SK_VENDOR's start
# apart), so its cut is hidden from 8 characters, the safe side. One header is not fixed: a Telegram bot token's
# `<digits>:` is the bot's id, which every chat sees (`from.id`, getMe's `"id":7123456789`), so it is public too
# (claude-scrub's S119, S133).
# A password hash's parameter head is public too: the algorithm, version and costs, the same in every hash a system
# writes (`$argon2id$v=19$m=65536,t=3,p=4$`, bcrypt's `$2b$12$`, sha-crypt's `$6$rounds=656000$`, yescrypt's `$y$j9T$`),
# so a doc quoting the parameters is no cut piece and a stored hash's pieces start at its salt. Each form of the
# password-hash rule names its head as a group, so the head is read from the rule's own match (claude-scrub's S126,
# S131, S140).
# A private key's armour is public too, the same in every key of its kind. For a value that holds a private key (one
# stored as an `.env` line, `\n`-joined, or beside another PEM block, see _pem_value), everything before its body (the
# BEGIN line and the break after it) is its head and everything after it (the END line, the breaks around it, and any
# block that follows) its tail (public_tail), so a head or tail piece must reach PIECE_MIN characters into the body, and
# a text naming the armour alone (`grep -l "-----BEGIN PRIVATE KEY-----"`, scrub's own PEM_HEAD) keeps it. Breaks: a
# newline, `\r\n` or a space, or one written as `\n` or `\r\n` behind any backslashes (claude-scrub's S127, S136).
_PEM_BREAKS = r"(?:\\+[rn]|\s)*"


def _pem_value(v):
    """Whether v holds a private key with its armour: a BEGIN line and a private-key rule's match. A key alone, or one
    stored on one line with another PEM block (`openssl ecparam -genkey`'s EC PARAMETERS before it, a certificate before
    or after it): everything outside the key's body is public (public_len, public_tail). The BEGIN line is asked for
    because a headless match (STRICT, ALONE) has none for public_len to measure from. Not cached (claude-scrub's is):
    key_shaped asks it of every key-shaped run of every secret file, so a cache grew with what the files ever held, in
    a daemon that runs for months (N50), and a run is read once a file change anyway (0.06 s for 40,000 runs, measured
    2026-11-09); public_len and public_tail, which ask it of known values only, are cached."""
    return re.search(PEM_HEAD, v) is not None and any(re.search(p, v) for n, p in TOKEN_RULES if n == "private-key")


# An SSH key's blob starts with its key type: a 4-byte length, then the name (RFC 4251's string), then for most types
# bytes that every key of the type has (SSH_HEADER_REST). That header's base64 is the same in every key of the type, so
# it is public too (claude-scrub's R63): a head piece must run PIECE_MIN past the longest start of the value that ends
# one (ssh_head), and a tail piece PIECE_MIN before the longest end that starts one (ssh_tail) and past the longest
# start of its own that ends one (R101, _piece_spans). Without it, ssh-keygen's default RSA key (3072 bits), stored line
# by line, hid 14 characters of every other RSA-3072 public key: its 9th body line ends `...AAAAB3NzaC1yc2`, the start
# of its private section's `ssh-rsa`. And an OpenSSH P-256 key's 4th body line holds, from its 3rd character, its
# private section's copy of the blob on a `.pub` line's alignment: stored up to a `/` at the blob's 55th character
# (1 key in 64), its tail piece hid the first 54 characters of 1 in 16 other P-256 public keys while a header was its
# name alone and a tail piece's own start was not counted (R101). Such a start or end counts from PIECE_MIN (8)
# characters: a shorter header part can't make a piece alone, so it never hides other keys' public material, and
# counted, a chance match would let a cut show up to 6 more characters: a line starts with 1, 2 or 3 characters that end
# a header's base64 by chance on 22%, 1.1% and 0.01% of lines, and with more only where a P-256 key's 6th body line
# starts with its point's last 4 bits and its scalar's length, 6 characters on 10 of 200 keys: 2 of the 16 values of
# those bits, with a 32-byte scalar, 1 key in 16 (over every body line of 200 keys of each of 23 types, R63's probe run
# again for R101 on 2026-12-04; the 2-character figure over 25 types, 2.5-4.3% of OpenSSH RSA lines, 1.4% of RSA-512's
# and 0-0.6% of the rest). A real header split by the wrap is 12 to 47 characters at the end of an OpenSSH line, or 4
# to 6 at the end of an RSA-3072 or P-521 key's line, and 12 to 40 at its start, or 6 at the start of a P-521 key's 6th
# body line (its point's length and form byte); one under PIECE_MIN is not counted.
SSH_HEADER_NAMES = (b"ssh-rsa", b"ssh-dss", b"ssh-ed25519", b"ssh-ed448", b"ecdsa-sha2-nistp256", b"ecdsa-sha2-nistp384",
                    b"ecdsa-sha2-nistp521", b"sk-ssh-ed25519@openssh.com", b"sk-ecdsa-sha2-nistp256@openssh.com")
# What every key of the type has right after its name (R101): for ECDSA the curve's string, then the point's length and
# form byte, uncompressed: 0x04 then x and y of 32, 48 or 66 bytes, 65, 97 or 133 in all (RFC 5656 3.1 allows a
# compressed point too, but OpenSSH reads no other form: get_ec in its sshbuf-getput-crypto.c; a compressed key from
# another program counts no header where a value or a piece starts, the safe side); for EdDSA the key's length (RFC
# 8709 4: 32 bytes for Ed25519, 57 for Ed448); the -sk types' blobs start the same (PROTOCOL.u2f). RSA's exponent and
# DSA's p come next and can differ, so those names stand alone.
SSH_HEADER_REST = {
    b"ssh-ed25519": b"\0\0\0\x20", b"sk-ssh-ed25519@openssh.com": b"\0\0\0\x20", b"ssh-ed448": b"\0\0\0\x39",
    b"ecdsa-sha2-nistp256": b"\0\0\0\x08nistp256\0\0\0\x41\x04",
    b"sk-ecdsa-sha2-nistp256@openssh.com": b"\0\0\0\x08nistp256\0\0\0\x41\x04",
    b"ecdsa-sha2-nistp384": b"\0\0\0\x08nistp384\0\0\0\x61\x04",
    b"ecdsa-sha2-nistp521": b"\0\0\0\x08nistp521\0\0\0\x85\x04"}
# Each header at the three byte alignments base64 can put it at (3 bytes are 4 characters), kept to the characters its
# own bytes decide: a character holds 6 bits, so after k bytes the header's whole characters run from index ceil(8k / 6)
# to floor((8k + 8 * its length) / 6).
SSH_HEADER_B64 = tuple(sorted({
    binascii.b2a_base64(bytes(k) + h, newline=False).decode()[-(-8 * k // 6):(8 * k + 8 * len(h)) // 6]
    for h in (len(n).to_bytes(4, "big") + n + SSH_HEADER_REST.get(n, b"") for n in SSH_HEADER_NAMES)
    for k in range(3)}))


def ssh_head(v):
    """The length of v's longest start that ends a key-type header's base64 (SSH_HEADER_B64), from PIECE_MIN; else 0.
    Only a header that holds v's first PIECE_MIN characters can end such a start, so only those are tried: asked of
    every tail piece a text holds and of every `/`-part of a secret file (R101), trying each header at every length
    made a `cat` of 308 throwaway key files take 1.8 s, not 1.0 s, and their values_of 0.39 s, not 0.14 s."""
    return max((n for h in SSH_HEADER_B64 if v[:PIECE_MIN] in h for n in range(PIECE_MIN, min(len(h), len(v)) + 1)
                if h.endswith(v[:n])), default=0)


def ssh_tail(v):
    """The length of v's longest end that starts a key-type header's base64 (SSH_HEADER_B64), from PIECE_MIN; else 0."""
    return max((n for h in SSH_HEADER_B64 for n in range(PIECE_MIN, min(len(h), len(v)) + 1) if h.startswith(v[-n:])),
               default=0)


# A stored value's leading run of 20 or more `A`s is public too, whatever follows (claude-scrub's R218): base64 of 15
# or more zero bytes, and the head of every X app bearer token (21 in X's documented example), as the harvests store
# one: whole, decoded (`%2B` as `+`), or its first run of letters and digits. Without it, each of those hid any run of
# 21 `A`s in other text (an SSH key's base64, a dump of zero bytes). 20: the X rule's run, 15 zero bytes.
A_RUN = re.compile(r"A{20,}+")


@functools.lru_cache(maxsize=None)    # one per known value
def public_len(v):
    """How many of v's first characters are public: a Telegram bot's id, a password hash's parameters (a label before
    them too), a private key's armour before its body, a vendor's header (PUBLIC_HEADER_LIST), an SSH key-type header's
    base64 (ssh_head), or a run of 20 or more `A`s (A_RUN), whichever is longest. A head piece must hold PIECE_MIN
    characters past it."""
    if re.fullmatch(dict(TOKEN_RULES)["telegram-bot-token"], v):
        n = v.index(":") + 1
    elif hashed := re.fullmatch(dict(TOKEN_RULES)["password-hash"], v):
        n = hashed.end(hashed.lastgroup)
    elif _pem_value(v):
        n = re.search(PEM_HEAD + _PEM_BREAKS, v).end()
    else:
        n = next((len(h) for h in PUBLIC_HEADER_LIST if v.startswith(h)), 0)
    a_run = A_RUN.match(v)
    return max(n, ssh_head(v), a_run.end() if a_run else 0)


# A key that starts `sk-`, a lower-case word and a dash names its vendor or product there, as servers with an
# OpenAI-style API write theirs: every key of the product starts so and its docs print it, so that start alone is no
# cut piece (claude-scrub's 373cb23). One character more is, whole: counted as a header of PUBLIC_HEADERS is, a cut
# would show up to 7 random characters more. Only the first word, and only after `sk-`: a wider pattern takes the first
# characters of random keys for words (PUBLIC_HEADERS' comment), and a password made of words has them all. What it can
# get wrong: a key that is `sk-` and then random base64url starts with 4 or more lower-case letters and a dash once in
# 1,400 (26 of 64 characters each, then 1 of 64), and a cut of 8 or more characters that ends at that dash or before it
# shows them.
SK_VENDOR = re.compile(r"sk-[a-z]+-")


def vendor_len(v):
    """The length of v's start that names its vendor (SK_VENDOR); else 0."""
    m = SK_VENDOR.match(v)
    return m.end() if m else 0


def pem_breaks_before(v, at, floor):
    """Where the run of _PEM_BREAKS that ends at `at` in v starts, not before floor: read back a break at a time (a
    space or line break, or `n` or `r` behind backslashes). A search for _PEM_BREAKS + PEM_TAIL tried each place in a
    long run of breaks and read it to its end: 37 s for a one-line key with 65,536 spaces in it, 41 s with `\\n`
    escapes (claude-scrub's R203); read back, a few milliseconds. The same start as that search on 1,000,000 random
    texts after a BEGIN (441,473 with an END)."""
    while at > floor:
        if v[at - 1].isspace():    # \s: the same characters (every code point checked)
            at -= 1
        elif v[at - 1] in "nr" and at - 2 >= floor and v[at - 2] == "\\":
            at -= 2
            while at > floor and v[at - 1] == "\\":
                at -= 1
        else:
            break
    return at


@functools.lru_cache(maxsize=None)    # one per known value
def public_tail(v):
    """How many of v's last characters are public: from a private key's last END line, with the breaks before it, to
    the end of v (a certificate stored after the key too), or an SSH key-type header's base64 (ssh_tail), whichever is
    longer; 0 for any other value. A tail piece must hold PIECE_MIN characters before it. The last END, not the first
    (claude-scrub's W50): a value holding two keys keeps the second key's body private, so a tail cut of it is hidden.
    The breaks before it are those after the END line before it, or after the BEGIN line."""
    head = re.search(PEM_HEAD, v) if _pem_value(v) else None
    floor, last = (head.end(), None) if head else (0, None)
    for m in re.compile(PEM_TAIL).finditer(v, floor) if head else ():
        floor, last = last.end() if last else floor, m
    return max(len(v) - pem_breaks_before(v, last.start(), floor) if last else 0, ssh_tail(v))


def key_shaped(v):
    """The one question 'does this value look like a key': a token rule matches it whole (asked first: it may hold
    characters _KEY_SHAPE refuses, the `:` of Telegram and FCM keys, the `$` of a password hash, the `%` of X's bearer
    token, the line breaks of a one-line private key), or it
    holds a private key (_pem_value: one stored beside another PEM block), or it is of key shape, holds no name's end (a hostname, a file name, a host and a path), is no NAME=value line (_named),
    and has a run of 12 or more letters and digits holding both a letter and a digit (the numbers and their reasons
    are above)."""
    return any(rx.fullmatch(v) for rx in _TOKENS) or _pem_value(v) or (
        _KEY_SHAPE.fullmatch(v) is not None and not _NAME_END.search(v) and not _named(v)
        and any(mixed(r) for r in _KEY_RUN.findall(v)))


def _named(v):
    """Whether a value is a NAME=value line, as an env file's line is known whole: `=` inside (padding at the end is
    none), and the part before the first is a name, with no run of letters and digits holding both (`DB_PASSWORD`,
    `api-key`). Its head piece would be the name, hidden wherever text names it. A token with `=` inside has such a run
    before it (Atlassian's `ATATT3...=<8 hex>`: all 7 of 7 head cuts of a stored one showed when any `=` counted,
    claude-scrub's S121)."""
    body = v.rstrip("=")
    return "=" in body and not any(mixed(r) for r in _KEY_RUN.findall(body[:body.index("=")]))


_TOKENS = [re.compile(p) for _, p in TOKEN_RULES]
_VALUES = [(re.compile(p), check) for _, p, check in VALUE_RULES]
# The shortest text any rule can change: a known value of KNOWN_MIN characters. Every pattern needs more (its shortest
# match is 9, `url-password`'s `a://:xxx@`); a test computes that from the rules, so adding a shorter rule fails there.
# A string shorter than this comes back from redact() as it is, which is exact and spares the door every rule on the
# short strings an answer is mostly made of (1,790 of the status's 2,781 on 2026-11-07).
SHORTEST = KNOWN_MIN


# Two sets: the daemon asks only for the live one (Config.secrets(), one equal tuple until a secret file changes) and
# for none (a redact with no known values); with one, each switch between them built the live set's patterns again:
# 13.5 ms per switch at 500 values (a third punctuated), 0.6 ms with two (measured 2026-11-08).
@functools.lru_cache(maxsize=2)
def _known(known):
    """`known` (a tuple) as (the values, longest first; one pattern for all of them; the cut-piece patterns, or None;
    how long the longest value's text can be in any encoding: _reach), cached: Config.secrets() builds a new tuple each call, but an equal one until a
    secret file changes, and the cache matches by value, so each set's patterns compile once. Only values that look
    like a key have pieces (key_shaped: a whole `NAME=value` line from an env file is known whole, and has none, so its
    head does not make the variable name a piece)."""
    values = tuple(sorted({str(k) for k in known if k and len(str(k)) >= KNOWN_MIN}, key=len, reverse=True))
    cuttable = tuple(v for v in values if key_shaped(v))
    pieces = None
    if cuttable:    # a cut leaves a head or a tail: found by its first or last PIECE_MIN characters, then grown
        by_head, by_tail = {}, {}    # a raw match (the common case) finds its values in one lookup
        for v in cuttable:
            by_head.setdefault(v[:PIECE_MIN], []).append(v)
            by_tail.setdefault(v[-PIECE_MIN:], []).append(v)
        pieces = (re.compile(_trie_rx(by_head)), re.compile(_trie_rx(by_tail)), cuttable, by_head, by_tail)
    longest = max((sum(1 if c.isascii() and c.isalnum() else ENCODED_MAX for c in v) for v in values), default=0)
    return values, re.compile(_trie_rx(values)) if values else None, pieces, longest    # a letter or digit is itself


# claude-scrub's known-value matcher (its claude_scrub.py `token_regex`, `encodings` and `trie_regex`, the
# known-escapes branch), copied: every known value in one trie pattern, each character as every writer encodes it.
SHORT_ESCAPE = {"\t": "t", "\n": "n", "\r": "r", "\b": "b", "\f": "f", "\a": "a", "\v": "v", "\x1b": "[eE]"}    # JSON, C, bash
HTML_NAMED = {'"': "quot", "&": "amp", "<": "lt", ">": "gt", "'": "apos"}

# An encoded backslash, as URL, decimal and hex HTML write one (P4, R5): an escape's backslash put in a URL or a page,
# so `\"` reads `%5C%22` and `\\` reads `%5C%5C`. A run of them may stand before a value's character past its first
# (_token_rx): any length, since each layer of escaping doubles a run and adds one; possessive, so a run is read
# once; all of it or none, so a value's own `%` or `&` (`p%5Cw` stored as written) is tried with none.
ENCODED_BACKSLASH = r"(?:%5[cC]|&#0*92;|&#[xX]0*5[cC];)"
# Where a run may start when the value's token before it can end an encoded backslash (`C`, `c`, `;`, a backslash run):
# not right after one, or a value led by such a token (`C"...`) would read a long run once from each place inside it,
# in time quadratic in its length. No other token's text can end one, so no other run needs this. A lookbehind has one
# width, so each entity is spelled out with up to five leading zeros (decimal) or three (hex); six zeros before `92;`,
# or four before `5c;`, are read alone: no other character's entity ends so (its code would be 100,000,092 or 0x100005C
# at least, past U+10FFFF, Unicode's last).
ENCODED_RUN_START = ("(?<!%5[cC])" + "".join("(?<!&#%s92;)" % ("0" * k) for k in range(6)) + "(?<!0{6}92;)"
                     + "".join("(?<!&#[xX]%s5[cC];)" % ("0" * k) for k in range(4)) + "(?<!0{4}5[cC];)")
# Where an escape's letters may stand (`u0022` of `\u0022`, `n` of `\n`): right after a backslash, raw or encoded
# (R233: .NET's `\u0022`, Go's `\u0026`, Python's `\u00e9` put in a URL or a page read `%5Cu0022`, `&#92;u0022`), read
# by the last character an encoded one ends with. Any other `C`, `c` or `;` lets the letters through too: that needs
# the value's own characters around them, and only hides more. One class compiles about as fast as the raw backslash
# alone; four lookbehinds reading each encoded form whole took 20 to 45% more compile at 2,000 values (A5's cost3.py).
# A value's first token takes only a raw backslash's (its own run is in _encodings), as the cut pieces' _grow_back does.
ESCAPE_AFTER = r"(?<=[\\cC;])"
# Where a backslash run's encoded form may start when the value's token before it is `C`, `c`, `;` or `4` (R236): as
# ENCODED_RUN_START, and not where the text right before is a backslash's escape (`\x5c`, `%5Cu005c`, `&#92;134`),
# which ends in those. Else a value led by `c\` would read a long run of them once from each one, in time quadratic in
# its length. Each lookbehind reads the escape whole, its backslash raw, `%5C`, or an entity's `92;` or `5c;` (R244),
# so a value's own letters after another character (`c134\`, `,134\` as `%2C134%5C`) still match. The condition is
# on the text: a value holding a backslash and then those letters right before its own backslash (`\x5c\`, `\134\134`),
# that backslash encoded, shows.
BACKSLASH_RUN_START = (ENCODED_RUN_START + r"(?<!\\(?:x5[cC]|134))(?<!(?:%5[cC]|92;|5[cC];)(?:x5[cC]|134))"
                       + r"(?<!\\u005[cC])(?<!(?:%5[cC]|92;|5[cC];)u005[cC])")


def _token_rx(tok, root, after=None):
    r"""One token of a known value (a character, or a run of backslashes) as it can look in text. An ASCII letter
    or digit is itself. Any other character matches every way a writer encodes a character in text:
    - itself behind any run of backslashes (the layers of JSON, repr, shell or Markdown quoting: \" \\\" \/ \' \$);
    - behind a run of backslashes, an escape: the short forms \t \n \r \b \f \a \v \e (JSON, C, bash); \uXXXX for
      every such character, two for one beyond the BMP, a lone surrogate included (HTML-safe JSON writes ASCII
      punctuation so, Python writes DEL so); \xXX and a 3-digit octal below 256 (repr, C); \UXXXXXXXX beyond the BMP
      (ascii()); \xXX and octal for each UTF-8 byte (bytes repr, bash $'...'). Hex is read in either case;
    - %XX for each UTF-8 byte, and + for a space (URL, form);
    - an HTML entity: decimal or hex with any leading zeros, and the named ones;
    - ' also as '' (SQL), '\'' and '"'"' (shell); " also as "" (CSV);
    - past the value's first token, any of these behind a run of encoded backslashes (ENCODED_BACKSLASH, from where
      ENCODED_RUN_START lets one start), and an escape's letters behind one (ESCAPE_AFTER; a root's own run in
      _encodings).
    A run of backslashes in the value needs a run at least as long, raw or encoded. A raw run is possessive, and a root
    token starts only at the start of one, so a long run of backslashes costs one scan, not one per position; an
    encoded run is read once from each place ENCODED_RUN_START or BACKSLASH_RUN_START lets it start.
    `after` is the value's token before this one, None when not known (an encoded run then takes those starts)."""
    lead = r"(?<!\\)" if root else ""
    start = ENCODED_RUN_START if after is None or after in ("C", "c", ";") or after[0] == "\\" else ""
    if tok[0] == "\\":    # a run of backslashes: each backslash encoded, or as itself; the longer form first (R238)
        n, encoded = len(tok), _encodings("\\", lead)
        if root:    # exactly n encoded, as before: a root takes no run before its forms (below)
            return "(?:%s{%d}|" % (encoded, n) + lead + r"\\{%d,}+)" % n
        # n or more: a layer doubles a run. Not possessive (R236): `%5Cx5c` is one backslash written `\x5c` and then
        # encoded, or one encoded backslash and the value's own `x5c`, and only the value's next tokens tell which.
        run_start = BACKSLASH_RUN_START if after is None or after in ("C", "c", ";", "4") else ""
        return "(?:" + run_start + "%s{%d,}|" % (encoded, n) + r"\\{%d,}+)" % n
    if tok.isascii() and tok.isalnum():
        return re.escape(tok)
    if root:
        # No run before a root's forms: the escape before a value is no part of it. An escape's letters need theirs
        # (`%5Cu0022` is all of `"`), so _encodings gives a root that alternative, behind ENCODED_RUN_START.
        return _encodings(tok, lead)
    return "(?:" + start + ENCODED_BACKSLASH + "++)?" + _encodings(tok, lead)


# How much longer than its value a known value's text can be, for one encoding layer: the longest form any character
# takes in _encodings is 12 characters (a 4-byte UTF-8 character as `%F0%9F%98%80`; `&#x1F600;` and `\U0001f600` are
# 10). Layers on top (JSON of JSON of an emoji's `\ud83d\ude00`) are not counted: no writer we run nests a key file's
# value deep enough to outgrow the reach that way.
ENCODED_MAX = 12


def _hexre(h):    # hex digits in either case: a letter as a class, which is cheaper to compile than (?i:...)
    return "".join("[%s%s]" % (c, c.upper()) if c.isalpha() else c for c in h)


def _encodings(tok, lead):
    """A character that is no ASCII letter or digit, as every writer encodes it (see _token_rx); a backslash here is
    the encodings of one, not the backslash itself."""
    code, bs = ord(tok), r"(?:\\++|" + ENCODED_BACKSLASH + "++)"    # what joins the parts of one escape: raw or encoded
    utf8 = tok.encode("utf-8", "surrogatepass")
    utf16 = tok.encode("utf-16-be", "surrogatepass")
    escapes = [bs.join("u" + _hexre(utf16[i:i + 2].hex()) for i in range(0, len(utf16), 2))]
    if code < 256:
        escapes += ["x" + _hexre("%02x" % code), "%03o" % code]
    if code > 0xFFFF:
        escapes.append("U" + _hexre("%08x" % code))
    if len(utf8) > 1:
        escapes += [bs.join("x" + _hexre("%02x" % b) for b in utf8), bs.join("%03o" % b for b in utf8)]
    if tok in SHORT_ESCAPE:
        escapes.append(SHORT_ESCAPE[tok])
    # The longer forms before the character itself (R238): at a value's end the first form that matches is taken, so
    # `&#38;` read as `&` left `#38;` showing. One that starts with a literal is skipped at a glance by the regex
    # engine.
    # `""` stays after `"`: first, it would take the closing quote of a JSON string the value ends (`"...\""`).
    alts = []
    if tok == "\\":    # one encoded backslash before its escape, not a run: each is one item of a run's {n}
        alts.append(lead + r"(?:\\++|" + ENCODED_BACKSLASH + ")(?:" + "|".join(escapes) + ")")
    alts += ["".join("%" + _hexre("%02x" % b) for b in utf8), "&#0*%d;" % code, "&#[xX]0*%s;" % _hexre("%x" % code)]
    if tok in HTML_NAMED:
        alts.append("&%s;" % HTML_NAMED[tok])
    if tok == "'":
        alts += ["''", r"'\\++''", r"""'\\*+"'\\*+"'"""]
    if tok != "\\":    # one lookbehind guards all the escapes: a position with no backslash before it fails them
        alts.append(lead + r"\\*+(?:" + re.escape(tok) + "|" + (r"(?<=\\)" if lead else ESCAPE_AFTER) + "(?:"
                    + "|".join(escapes) + "))")
    if tok == " ":
        alts.append(r"\+")
    if tok == '"':
        alts.append(lead + r'\\*+"\\*+"')
    if lead and tok != "\\":    # a root's escape behind encoded backslashes: no run before its other forms (_token_rx)
        alts.append(ENCODED_RUN_START + ENCODED_BACKSLASH + "++(?:" + "|".join(escapes) + ")")
    return "(?:" + "|".join(alts) + ")"


def _trie_rx(words):
    """One pattern for all words: a trie, each token as _token_rx has it. Built without recursion, by a stack of pieces
    still to write, so a value of any length (a 64 KB line) or a chain of values each a prefix of the next builds, and
    each piece is written once (no string is copied into its parent's). claude-scrub's trie_regex."""
    trie = {}
    for w in words:
        node = trie
        for tok in re.findall(r"\\+|[^\\]", w):
            node = node.setdefault(tok, {})
        node[""] = True
    if not trie:
        return r"(?!x)x"

    def plain(t):
        return t.isascii() and t.isalnum()

    def joined(alts):    # the pieces of the alternatives, `|` between them
        out = []
        for i, alt in enumerate(alts):
            out += (["|"] if i else []) + alt
        return out

    def pieces(node, root, after):
        """A node's pattern as pieces: strings, and (child, False, token) for a child's pattern still to write; `after`
        is the token that leads to the node."""
        toks = sorted(k for k in node if k)
        if not toks:
            return []
        alts = [[_token_rx(t, root, after), (node[t], False, t)] for t in toks]
        if root and any(not plain(t) for t in toks):
            # A root whose pattern starts with a lookbehind or a group is tried at every position, which costs ten
            # times the scan of a literal root. So the letter and digit roots stay literal alternatives, and each
            # other root sits behind a lookahead of the characters it can start with: a backslash (a run before the
            # character, or an escape), % and & (URL, HTML), + (a space) and the character itself. One lookahead of
            # all of them guards the lot, so the roots are tried only where one can match.
            def first(t):
                return {"\\", "%", "&"} | ({t[0]} if t[0] != "\\" else set()) | ({"+"} if t == " " else set())

            def look(cs):
                return "(?=[" + "".join(re.escape(c) for c in sorted(cs)) + "])"
            other = [[look(first(t))] + a for t, a in zip(toks, alts) if not plain(t)]
            allfirst = set().union(*(first(t) for t in toks if not plain(t)))
            alts = [a for t, a in zip(toks, alts) if plain(t)] + [[look(allfirst), "(?:"] + joined(other) + [")"]]
        body = alts[0] if len(alts) == 1 else ["(?:"] + joined(alts) + [")"]
        return ["(?:"] + body + [")?"] if "" in node else body

    out, todo = [], [(trie, True, None)]
    while todo:
        item = todo.pop()
        if isinstance(item, str):
            out.append(item)
        else:
            todo += reversed(pieces(*item))
    return "".join(out)


@functools.lru_cache(maxsize=None)    # one per character of a known value: a set changes only with a secret file
def _char_at(c, first=False):
    """Token `c` of a known value (a character, or a run of backslashes) in any encoding (_token_rx): a pattern to match
    at a place, and one that ends where a search's end is, for growing a piece backward. first: the value's first
    token, read as the known rule's root reads it, so a piece grown back over all of a value is one the known rule
    finds (R236: a piece after `;x2d` is no `-` the rule would hide)."""
    tok = _token_rx(c, first)
    return re.compile(tok), re.compile("(?:%s)\\Z" % tok)


@functools.lru_cache(maxsize=None)
def _anchor(word):
    return re.compile(_trie_rx([word]))


_BS_RUN = re.compile(r"\\+")


def _grow(s, at, v, n):
    """Where the piece of `v` whose first n characters end at `at` ends, and its length: one token at a time, a
    character or a run of backslashes, as _trie_rx reads a value (a run's pattern takes the text's whole run, so a run
    read one backslash at a time stopped at its second: a key stored with `\\\\n` breaks showed under a cut;
    claude-scrub's S137)."""
    while n < len(v):
        tok = _BS_RUN.match(v, n).group() if v[n] == "\\" else v[n]
        m = _char_at(tok)[0].match(s, at)
        if not m:
            break
        at, n = m.end(), n + len(tok)
    return at, n


# How far back _grow_back looks for the encoded character before a piece: its form behind the backslashes of JSON
# layers. PHP-style `\/` at four layers is 15 backslashes and the slash (a layer doubles them and adds one): 16
# characters; `\u002b` behind 8 is 13. Four layers is the deepest any tool prints (a fifth is not found); 24 is half as
# much again. One layer alone is at most 6 for the characters a cuttable value holds (`\u002b`, `&#x2b;`).
BACK_WINDOW = 24


def _grow_back(s, at, v, n):
    """Where the piece of `v` whose last n characters start at `at` starts, and its length: one token at a time."""
    while n < len(v):
        e = i = len(v) - n
        i -= 1
        while i > 0 and v[i] == v[i - 1] == "\\":
            i -= 1
        tok = v[i:e]
        m = _char_at(tok, i == 0)[1].search(s, max(0, at - BACK_WINDOW), at)
        if not m:
            break
        at, n = m.start(), n + len(tok)
    return at, n


@functools.lru_cache(maxsize=None)
def _remnants(c):
    r"""The letters and digits another program's cut can leave of the encoded forms of `c` (an ASCII character: a
    cuttable value is, by key_shaped): %XX, \uXXXX, \xXX and octal, each one's suffixes after its % or backslash, in
    lower case."""
    o = ord(c)
    forms = ["%02x" % o, "u%04x" % o, "x%02x" % o, "%03o" % o]
    return frozenset(f[i:] for f in forms for i in range(len(f)))


# The longest remnant a cut can leave of one encoded character: the letters and digits after its `%` or backslash. A
# cuttable value is ASCII (_KEY_SHAPE, and the token rules' formats), and the longest form of its characters is `\u002b` (`u002b`, 5; `%2B`, `\x2b`
# and octal are shorter; an entity holds `&#` and `;`, which end a run of token characters). The walk back from a tail
# candidate stops one past it, so each candidate costs REMNANT_MAX + 1 steps, not the whole run of token characters
# before it (a key's last 12 characters 8,000 times in one 101 KB run took 56 s; the answer is the same).
# test_remnant_max_is_the_longest_remnant_of_a_key_character computes it from the encodings.
REMNANT_MAX = 5


def _after_remnant(s, start, c):
    r"""`start`, or where the run of token characters before it starts when that run is what a cut left of character
    `c` encoded (`2B` of `%2B`, `u002B` of `\u002B`): a tail cut inside the character before it is still a tail."""
    run, floor = start, max(0, start - REMNANT_MAX - 1)    # a run longer than any remnant is none: no need to walk it
    while run > floor and _TOKEN_CHAR.match(s[run - 1]):
        run -= 1
    return run if run < start and s[run:start].lower() in _remnants(c) else start


def _overlapping(rx, s):
    """Every match of `rx` in `s`, overlapping ones too: one value's first or last PIECE_MIN characters can sit inside
    another's (two keys that share a run), and finditer would skip the second."""
    m = rx.search(s)
    while m:
        yield m
        m = rx.search(s, m.start() + 1)


def _piece_spans(s, pieces):
    """Spans of `s` that are a cut piece of a value: its first PIECE_MIN or more characters where the run of token
    characters in `s` ends after them, or its last where that run starts before them (a cut leaves one at `...`,
    `)`, a space, an escape, the text's edge), as any writer encodes them (_token_rx). Each value's first or last
    PIECE_MIN characters are found with one pattern, then the piece grows as far as the value goes on: a whole value
    is the known rule's."""
    heads, tails, values, by_head, by_tail = pieces
    spans = []
    for m in _overlapping(heads, s):
        for v in by_head.get(m.group()) or [v for v in values if _anchor(v[:PIECE_MIN]).fullmatch(m.group())]:
            end, n = _grow(s, m.end(), v, PIECE_MIN)
            if (public_len(v) + PIECE_MIN <= n < len(v) and n > vendor_len(v)
                    and (end == len(s) or not _TOKEN_CHAR.match(s[end]))):
                spans.append((m.start(), end))
    for m in _overlapping(tails, s):
        for v in by_tail.get(m.group()) or [v for v in values if _anchor(v[-PIECE_MIN:]).fullmatch(m.group())]:
            start, n = _grow_back(s, m.start(), v, PIECE_MIN)
            # a tail piece's own start is public as a value's start is when it ends an SSH key-type header (R101)
            if public_tail(v) + ssh_head(v[-n:]) + PIECE_MIN <= n < len(v):
                start = _after_remnant(s, start, v[-n - 1])
                if start == 0 or not _TOKEN_CHAR.match(s[start - 1]) or _JSON_BREAK.fullmatch(s, max(0, start - 2), start):
                    spans.append((start, m.end()))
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
# 5 symbols: under KNOWN_MIN (6), the shortest text any rule hides (pieces need PIECE_MIN, 8; every pattern 9 or more),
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


def _hits_seen(text, known):
    """_hits on `text`, then where it holds a terminal code (has_ansi) on the views of it the rules should see, the
    hits mapped back: the lines that hold a code with each code one space (_window_hits), so a token right after a
    code's `m` has the edge its rule asks for and a value after a coloured label is still after its label; and the
    text with its codes out (strip_codes), so a value or a key the codes split is whole: grep or ugrep --color
    highlighting a letter or digit in it, a highlighter colouring it in pieces (bat), a BEGIN line split by a code
    (claude-scrub's strip pass, S48). Each code is one space in the first view even where a code is none (a bare `ESC[`
    then eats the next character there, but the hits on the text as it is still find a token or known value there),
    and only codes inside a line go in the second (a code at a line's start or end stays a boundary)."""
    spans = _hits(text, known)
    if not has_ansi(text):
        return spans
    codes = [m.span() for m in ANSI.finditer(text)]
    if not codes:
        return spans
    spans += _window_hits(text, codes, " ", lambda t: _hits(t, known))
    stripped, back = strip_codes(text)
    spans += [(back(x), back(y - 1) + 1) for x, y in _hits(stripped, known) if y > x]
    return _merged(spans)


def _hits_once(text, known):
    """One round of every rule's hits on `text`: the token patterns (the whole match), the private-key rule's mirror,
    the known values, the pieces a cut left, and the value patterns (group 1, when the check agrees)."""
    spans = [m.span() for rx in _TOKENS for m in rx.finditer(text)]
    if any(t in text for t in MIRROR_TRIGGERS):    # the private-key rule's mirror, on the text reversed: a key with no
        n = len(text)                                # BEGIN line (claude-scrub's raw_hits)
        spans += [(n - m.end(), n - m.start()) for m in MIRROR_RX.finditer(text[::-1])]
    _, values, pieces, _ = _known(tuple(known))
    if values is not None:
        spans += [m.span() for m in values.finditer(text)]
    if pieces is not None:
        spans += _piece_spans(text, pieces)
    for rx, check in _VALUES:
        spans += [m.span(1) for m in rx.finditer(text) if not check or check(m.group(1))]
    return spans


def _hidden(text, known, literal):
    """The one pipeline behind redact() and notes_view(): `text` with each secret replaced by [redacted], and the marks
    [(where, raw, literal)] that say what each [redacted] stands for, in order. The secrets are the union of every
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
    for x, y in _hits_seen(text, known):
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
    return "".join(out) + text[at:], marks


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
    """How far around a cut its spans are looked for: CUT_REACH, or as far as the longest known value can reach in
    any encoding (each ASCII letter or digit 1, it is always itself; every other character ENCODED_MAX), so an
    unlabelled value longer than CUT_REACH (a passphrase line of 9 KB) is whole in the window, and a long base64 line
    costs no more than its own length."""
    return max(CUT_REACH, _known(tuple(known))[3])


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
    s, marks = _hidden(str(stored), known, MARK)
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

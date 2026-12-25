"""The exact values in the operator's secret files (housekeepd.toml `secret_paths`), for scrub.redact's `known`.

Every regular file under each path is read, recursively; a symlink to a file or a folder is followed (the operator put
it there; following one can only add values to redact), and a folder met twice, by a loop, is walked once.

A file's values come from its text with no regard to its format (values_of): every key-shaped run of characters
anywhere, every line whole, the value after a name that marks a secret, a netrc or pgpass password. Values shorter than
MIN_CHARS are left out, and so is public material (_PUBLIC): stored, it would hide the same public text wherever it
shows.

Nothing read is ever logged, printed, stored or put in an error: a path that can't be read is one stderr line naming
the path and the reason (an OS error's own words, or a fixed word), said once until it changes."""
import os
import re
import stat
import sys
import threading

from hkcore import scrub

# Values read from a secret file shorter than this are left out. 8 characters is the shortest password services accept
# and NIST SP 800-63B-4 (2025, Password Verifiers section) sets it as the floor for a password used only with a second factor (15 for a
# password alone). A real password or key in a key file is at least this long; what is shorter is a label ("default",
# "true", a user name), and redacting it from every log and push would wipe ordinary words.
MIN_CHARS = 8
# 1. A key's characters; `=` only as base64 padding, so NAME=value is two runs. A JSON string's escaped line break
# (a PEM in JSON) ends a run too.
_RUN = re.compile(r"[A-Za-z0-9+/_-]+=*")
_ESCAPED_BREAK = re.compile(r"\\[nrt]")
# 2. A name, its separator, then the value as a quoted string, as the rest of the line, or as the part before the first
# `,` or `}` (flow YAML, a one-line JSON). A lookahead, so the next pair on the same line is seen too. A match starts
# only where its run of name characters starts (or at a quote before it), the name at the run's first letter or `_`:
# with a start at every character, each read to the run's end, one long line cost time quadratic in its length (7.9 s
# for this pattern on a made-up 30,000-character line, and values_of 124 s on a 100,000-character one; 2026-11-09).
# The groups and match ends are the same, since a leftmost match already took its run's first name start (none
# differed on 710,707 texts, 285,606 with a match: both repos' text, random texts and random name-value texts). Many
# pairs on one line still cost more per pair, as each value's lookahead reads on to the line's end (100,000
# characters of `k: ` take 2.6 s). A value ends at a line end in any of R45's forms (`\n`, `\r\n`, `\r`): in a file
# with CR-only line ends it used to run on past its line, and the value alone was never known.
_NAME_VALUE = re.compile(r"""(?<![\w.\-])["']?(?:[^\W_A-Za-z]|[.\-])*+([A-Za-z_][\w.\-]*+)["']?[ \t]*"""
                         r"""(?:=>|:=|=|:)[ \t]*"""
                         r"""(?=(?:"((?:[^"\\\r\n]|\\[^\r\n])*)"|'([^'\r\n]*)'|(([^\r\n,}]*)[^\r\n]*)))""")
_NAMED = re.compile(scrub.KEYWORD)
_PASSWORD_PARTS = frozenset(("pass", "pwd", "pw", "pin"))
_PART_BREAKS = re.compile(r"[_\-.\s]+|(?<=[a-z0-9])(?=[A-Z])")
# An address, a path or a placeholder, judged by its whole shape (a password that merely starts with `/` or `$` still
# counts). A URL is an address when it has no `@`, whatever its port; `scheme://user:pass@host` is not one.
_NOT_A_SECRET = re.compile(r"[a-z][a-z0-9+.\-]*://[^\s@]*|~?\.{0,2}/[\w.\-/@+]*|\$\{?\w+\}?|<[^>]*>|[x*]+")
# 3. A line that is a header, not a value: [section], [[table]], a YAML `name:` with no value, a comment, or a PEM
# armour line (_ARMOUR_LINE).
_HEADER = re.compile(r"\[[^\]]*\]\]?|[A-Za-z_][\w.\-]*:|[#;].*|//.*")
# A PEM armour line (`-----BEGIN OPENSSH PRIVATE KEY-----`) is no value: a label every key of its type carries, so as a
# known value it would stop scrub's private-key rules matching any other key of that type, in every door, and hide its
# own text in code and docs. Also as a multi-line value writes it: a name and the opening quote on the BEGIN line
# (`PRIVATE_KEY="-----BEGIN PRIVATE KEY-----`, `export K='-----BEGIN ...`, YAML `key: "-----BEGIN ...`) and the
# closing quote on the END line (N44; claude-scrub's ARMOUR_LINE, with the separators _NAME_VALUE takes). Neither the
# line reader nor the name-value reader keeps one.
_ARMOUR_LINE = re.compile(r"""(?:(?:export\s+)?[A-Za-z_][\w.\-]*\s*(?:=>|:=|=|:)\s*)?["']?-----(?:BEGIN|END) [A-Z0-9 ]+-----["']?""")
_NETRC_LINE = re.compile(r"(?i)(?:default\s*|(?:machine|login|account|port|password)\s+\S+\s*)+")    # only netrc's words
_NETRC_PASSWORD = re.compile(r"(?i)\bpassword\s+(\S+)")
# host:port:db:user:password, from a field's start: with a start at every character, a long line with no `:` cost time
# quadratic in its length (1.2 s at 30,000 characters); the same matches on 1,000,000 pgpass-shaped lines (17,866 with
# a match) and 890,932 other lines.
_PGPASS = re.compile(r"(?<![^:\s])[^:\s]++:(?:\d+|\*):[^:\s]+:[^:\s]+:(.+)")
# A .pgpass field writes `:` and `\` behind a backslash, and libpq reads each `\x` as `x` (passwordFromFile). The
# password is stored as the file writes it and as the client sends it: stored only escaped, `PGPASSWORD=` with the real
# one showed it from its first escape on.
_PGPASS_ESCAPE = re.compile(r"\\(.)")


# Public material: a certificate, a certificate request, a CRL or a public key in its PEM armour, and an SSH public key
# after the name of its type (a .pub, an authorized_keys or a known_hosts line). In any other form it is stored like the
# rest of the file. It gives way to a NUL, which no text file holds: the rest of its line is still read for keys and
# named values, but the line is no value whole (a key's comment, `alice@laptop`, or a known host's name would be hidden
# wherever it shows).
_PUBLIC = re.compile(r"-----BEGIN ((?:[A-Z0-9]+ )*(?:CERTIFICATE|CERTIFICATE REQUEST|CRL|PUBLIC KEY))-----[^-]+-----END \1-----"
                     r"|(?<![\w@.-])(?:ssh-|ecdsa-|sk-)[\w@.-]+[ \t]+AAAA[A-Za-z0-9+/]+=*")


class NotText(Exception):
    pass


def _password_name(name):
    """The password family: password, passwd, passphrase, passcode anywhere in the name (PGPASSWORD), or a whole part
    (split on `_ - .` and case) that is pass, pwd, pw or pin."""
    return re.search(r"(?i)passw(?:or)?d|passphrase|passcode", name) is not None or any(
        p.lower() in _PASSWORD_PARTS for p in _PART_BREAKS.split(name))


def _named_value(name, v):
    """A value after a name that marks a secret (scrub.KEYWORD or the password family): MIN_CHARS or more, not an
    address, a path or a placeholder, and a digits-only value only under a password-family name (`token_expiry:
    1793520000` is a time)."""
    return (len(v) >= MIN_CHARS and not _NOT_A_SECRET.fullmatch(v) and v.lower() not in scrub.PLACEHOLDERS
            and not _ARMOUR_LINE.fullmatch(v)
            and (_password_name(name) or (_NAMED.search(name) is not None and not v.isdigit())))


def values_of(text):
    """The values to redact from one file's text, in order, each once. No format is parsed for secrets: a file in any
    format (env, toml, yaml, json, ini, netrc, a bare key) gives them by their shape and by a few names."""
    text = _PUBLIC.sub("\0", text)
    lines = [line for line in map(str.strip, text.splitlines()) if line]
    found = []
    for run in _RUN.findall(_ESCAPED_BREAK.sub("\n", text)):    # 1. anything key-shaped, anywhere
        if scrub.key_shaped(run):
            # and its `/`-parts, but not one that is an SSH key-type header's base64 and under PIECE_MIN characters
            # more: a header starts a key's public blob, so such a part is public (in a key file, of the file header's
            # copy of the blob or the private section's), and stored, it hid other keys' public lines whole (R101: an
            # OpenSSH P-256 private key has a `/` right before its private section's copy of the blob 1 time in 64, and
            # another 1 to 7 characters past the blob's fixed start 1 time in 10, so about 1 key in 600; that part hid
            # the first 54 characters of 1 in 16 other P-256 public keys, and 64 times fewer for each character more)
            found += [run] + [part for part in run.split("/")
                              if scrub.key_shaped(part) and scrub.ssh_head(part) + scrub.PIECE_MIN <= len(part)]
    for m in _NAME_VALUE.finditer(text):    # 2. what a name that marks a secret gives
        for v in (m.group(2), m.group(3), m.group(4), m.group(5)):
            if v is not None and _named_value(m.group(1), v.strip()):
                found.append(v.strip())
    for line in lines:    # 3. every line whole (exact), and a netrc's or pgpass's password
        if _NETRC_LINE.fullmatch(line):
            found += _NETRC_PASSWORD.findall(line)
        for password in _PGPASS.findall(line):
            found += [password, _PGPASS_ESCAPE.sub(r"\1", password)]
        if "\0" not in line and (len(lines) == 1 or not (_HEADER.fullmatch(line) or _ARMOUR_LINE.fullmatch(line))):
            found.append(line)
    return list(dict.fromkeys(v for v in found if len(v) >= MIN_CHARS))


def _read(path):
    """The file's text, or an OSError or NotText. O_NONBLOCK: a FIFO never hangs the reader. Decoded as UTF-8 without
    a BOM, a byte that isn't UTF-8 becoming U+FFFD, so one odd line costs only itself; a NUL byte means not text."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(0, "not a regular file")
        chunks = []
        while True:
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if b"\0" in data:
        raise NotText()
    return data.decode("utf-8-sig", errors="replace")


class SecretFiles:
    """The values under `paths`, re-read whenever a file under them is added, removed or changed (checked at each
    values() call: one walk and an lstat per file, the contents read only when that changed)."""

    def __init__(self, paths, log=None):
        self.paths = tuple(paths)
        self._log = log or (lambda line: sys.stderr.write("housekeepd: %s\n" % line))
        self._lock = threading.Lock()
        self._seen = None    # the walk's (path, device, inode, mtime, ctime, size) of every file: ctime sees a chmod
        self._values = ()
        self._unread = []    # (path, reason) of the files the last read could not take values from
        self._told = set()    # (path, reason) said, so each is said once until it goes away and comes back
        self.files = 0    # how many files the last read took values from
        self.problems = []    # (path, reason) of every path the last values() call could not read, sorted

    def _walk(self, problems):
        """(path, stat, the named path it is under) of every regular file under the paths, links followed. A folder is
        walked once, by (device, inode), so a link back up the tree ends there."""
        files, folders = [], set()
        stack = [(top, top) for top in reversed(self.paths)]
        while stack:
            top, path = stack.pop()
            try:
                st = os.stat(path)
                if stat.S_ISDIR(st.st_mode):
                    if (st.st_dev, st.st_ino) in folders:
                        continue
                    folders.add((st.st_dev, st.st_ino))
                    stack.extend((top, os.path.join(path, n)) for n in sorted(os.listdir(path), reverse=True))
                elif stat.S_ISREG(st.st_mode):
                    files.append((path, st, top))
                elif path in self.paths:    # a FIFO or socket met inside a folder is just not a key
                    problems.append((path, "not a file or folder"))
            except OSError as e:
                problems.append((path, e.strerror or "cannot read"))
        return files

    def values(self):
        with self._lock:
            problems = []
            files = self._walk(problems)
            seen = tuple((p, st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size) for p, st, _t in files)
            if seen != self._seen:
                found, self._unread, not_text = [], [], {}
                for path, _st, top in files:
                    try:
                        found += values_of(_read(path))
                    except NotText:
                        not_text[top] = not_text.get(top, 0) + 1
                    except OSError as e:
                        self._unread.append((path, e.strerror or "cannot read"))
                # one problem per named path, with a count: a pass store or .git under the folder holds hundreds
                self._unread += [(top, "not text (%d file%s)" % (n, "" if n == 1 else "s")) for top, n in not_text.items()]
                self._values, self._seen = tuple(dict.fromkeys(found)), seen
                self.files = len(files) - len(self._unread) - sum(not_text.values()) + len(not_text)
            now = set(problems + self._unread)
            tell = ["secret_paths: %s: %s" % (path, reason) for path, reason in sorted(now - self._told)]
            self._told = now
            self.problems = sorted(now)
            found = self._values
        # logged once the lock is let go: the log can be a door that asks for these values again (scrub.StderrDoor)
        for line in tell:
            self._log(line)
        return found

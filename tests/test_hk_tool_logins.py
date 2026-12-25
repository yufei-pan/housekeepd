"""The logins detector (housekeepd/tools/logins/run), with a fake journalctl. No real journal is read."""
import datetime
import io

from hk_testlib import load_run
from hkcore import blocks

mod = load_run("logins")
NOW = 1793600000.0


class Fake:
    def __init__(self, lines=(), rc=0, err=""):
        self.lines, self.rc, self.err, self.calls = list(lines), rc, err, []

    def __call__(self, argv, timeout=10):
        self.calls.append((list(argv), timeout))
        return self.rc, "".join(l + "\n" for l in self.lines), self.err


def line(ts, msg, ident="sshd-session", pid=4242):
    return "%.6f vps %s[%d]: %s" % (ts, ident, pid, msg)


def go(fake, argv=()):
    out = io.StringIO()
    rc = mod.main(list(argv), run=fake, out=out, now=NOW)
    return rc, out.getvalue(), blocks.parse(out.getvalue())


def local(ts):
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")


def test_logins_one_item_per_user_and_address_newest_wins():
    fake = Fake([
        line(NOW - 7200, "Accepted password for root from 100.64.0.5 port 50000 ssh2"),
        line(NOW - 600, "Accepted publickey for root from 100.64.0.5 port 50001 ssh2: ED25519 SHA256:abc", ident="sshd"),
        line(NOW - 3600, "Accepted publickey for ops from 100.64.0.5 port 50002 ssh2"),
        line(NOW - 60, "Accepted publickey for root from fd7a:115c:a1e0::5 port 50003 ssh2"),
    ])
    rc, text, p = go(fake, ["--detail"])
    assert rc == 0
    argv, timeout = fake.calls[0]
    assert argv == ["journalctl", "--no-pager", "-r", "-o", "short-unix", "--since", "@%d" % (NOW - 86400),
                    "SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session", "_UID=0"]
    assert timeout <= 60
    by_key = {f.key: f for f in p.findings}
    assert set(by_key) == {"login:root@100.64.0.5", "login:ops@100.64.0.5", "login:root@fd7a:115c:a1e0::5"}
    root = by_key["login:root@100.64.0.5"]
    assert (root.level, root.kind, root.known) == ("warn", "security", "hide")
    assert root.again == "hide"    # a login address seen once must not turn amber on every return
    assert root.text == "root logged in from 100.64.0.5 (publickey, %s)" % local(NOW - 600)
    assert "| root | 100.64.0.5 | publickey | 2 |" in text
    assert text.startswith("4 ssh logins in the last 24 h, from 3 user and address pairs")


def test_logins_ignore_failed_and_invalid_user_lines():
    fake = Fake([
        line(NOW - 50, "Failed password for invalid user admin from 203.0.113.9 port 1 ssh2"),
        line(NOW - 40, "Failed password for root from 203.0.113.9 port 2 ssh2"),
        line(NOW - 30, "Invalid user Accepted publickey for root from 203.0.113.9 port 3"),
        line(NOW - 20, "Connection closed by invalid user Accepted password for x from 203.0.113.9 port 4"),
        line(NOW - 10, "Accepted publickey for root from 203.0.113.9 port 5 ssh2", ident="sudo"),
        "-- No entries --",
    ])
    rc, text, p = go(fake)
    assert rc == 0 and p.findings == [] and text.startswith("0 ssh logins")


class Journal:
    """A journalctl stand-in that applies a _UID= match, as journald does: lines are (uid, text)."""

    def __init__(self, entries):
        self.entries = entries

    def __call__(self, argv, timeout=10):
        uids = {a.split("=", 1)[1] for a in argv if a.startswith("_UID=")}
        return 0, "".join(t + "\n" for uid, t in self.entries if not uids or str(uid) in uids), ""


def test_logins_forged_line_from_a_non_root_uid_is_ignored():
    """`logger -t sshd-session "Accepted ..."` run by a user carries that user's _UID, which journald sets itself."""
    forged = line(NOW - 30, "Accepted publickey for root from 203.0.113.66 port 1 ssh2")
    real = line(NOW - 20, "Accepted publickey for root from 100.64.0.5 port 2 ssh2")
    rc, _, p = go(Journal([(1000, forged), (0, real)]))
    assert rc == 0 and [f.key for f in p.findings] == ["login:root@100.64.0.5"]


def test_logins_a_cut_read_loses_the_oldest_and_keeps_the_newest():
    """journalctl prints newest first (`-r`): what it printed before its time ran out holds the newest login."""
    every = [line(NOW - n, "Accepted publickey for root from 203.0.113.%d port 5 ssh2" % n) for n in range(1, 9)]

    class Cut(Fake):
        def __call__(self, argv, timeout=10):
            shown = every if "-r" in argv else every[::-1]
            return 124, "\n".join(shown[:2]) + "\n" + shown[2][:60], ""
    rc, text, p = go(Cut())
    assert rc == 3 and {f.key for f in p.findings} == {"login:root@203.0.113.1", "login:root@203.0.113.2"}


def test_logins_journalctl_timeout_is_incomplete_and_failure_fails():
    fake = Fake([line(NOW - 10, "Accepted publickey for root from 100.64.0.5 port 5 ssh2")], rc=124)
    rc, text, p = go(fake)
    assert rc == 3 and [f.key for f in p.findings] == ["login:root@100.64.0.5"] and "timed out" in text
    assert go(Fake([], rc=1, err="No journal files were found."))[0] == 1

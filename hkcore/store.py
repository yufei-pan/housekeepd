"""The history store: one SQLite file with metric history (raw samples, then 5-minute rollups), tool runs,
the latest output per card, findings, events, the push queue, cases with their timelines, host notes, baseline
items, one-tap fix codes, what Claude Code is waiting to be answered on, what is on each host and when that changed
(`inventory`), and a small key-value meta table.

One connection behind one lock; every public method takes the lock, so the engine and the notifier can
share a Store between threads. The engine and the notifier own the rules (what a finding's level means,
when a push is due); this module only keeps the rows. A database an older housekeepd made gains the newer columns
in place when it is opened."""
import itertools
import json
import os
from pathlib import Path
import re
import sqlite3
import threading

from hkcore.inventory import FIELD_MAX as INVENTORY_FIELD_MAX
from hkcore.runner import RunResult

RAW_KEEP_S = 14 * 86400
#   the user: "Full detail for 2 weeks, then 5-minute averages (min, average, max) for a year"
ROLLUP_KEEP_S = 365 * 86400
#   the same words of the user's
BUCKET_S = 300
#   the same words of the user's
RUNS_KEEP_S = 7 * 86400
#   a week of runs feeds the housekeepd card's hour and a person's look back; the store grew 14 MB a day with it
KEEP_30D = 30 * 86400
CASES_KEEP_S = 365 * 86400
#   a year, like the history the user asked for
IDEA_PREFIX = "idea:"    # a suggestion's ident: its row outlives CASES_KEEP_S, since a key's memory has no end
SAFE_RUNS_KEEP_S = 365 * 86400    # a safe-list entry's runs (safelist.py), kept a year like cases
BINARY_GONE_S = 7 * 86400    # a sample misses what wasn't running at that moment, so a `binary` row waits this long
INVENTORY_KEEP_S = 365 * 86400    # gone rows; a key back within this reopens its row
INVENTORY_BASE = "inventory_base:"    # meta key + host: the time of the host's first whole inventory run
INVENTORY_READ = "inventory_read:"    # meta key + host: the time of its latest whole inventory run
INVENTORY_COLUMNS = "host, kind, source, name, version, flags, first_seen, last_seen"    # what a row of the API holds

# A run's findings open, stay and close one at a time, and each asks for its case (by ident, or by finding_id), for its
# case's fix code and, a group's, for its members: every such lookup has an index (cases_by_ident, cases_by_finding,
# fix_codes_by_case, items_by_group; set_group and group_items name the last, as SQLite would not take it by itself), so a
# run with many findings costs their number.
SCHEMA = """
CREATE TABLE IF NOT EXISTS samples (metric TEXT, host TEXT, ts INTEGER, value REAL, PRIMARY KEY (metric, host, ts)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS rollup (metric TEXT, host TEXT, ts INTEGER, vmin REAL, vavg REAL, vmax REAL, n INTEGER, PRIMARY KEY (metric, host, ts)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY, tool TEXT, host TEXT, scheduled INTEGER, started REAL, ended REAL, exit INTEGER, timed_out INTEGER, unreachable INTEGER, wall_s REAL, cpu_s REAL, maxrss_kb INTEGER, reason TEXT, case_id INTEGER);
CREATE INDEX IF NOT EXISTS runs_by_time ON runs (started);
CREATE TABLE IF NOT EXISTS latest (tool TEXT, host TEXT, run_id INTEGER, output TEXT, updated REAL, grey_since REAL, grey_reason TEXT, detail INTEGER, exit INTEGER, PRIMARY KEY (tool, host));
CREATE TABLE IF NOT EXISTS findings (id INTEGER PRIMARY KEY, tool TEXT, host TEXT, ident TEXT, key TEXT, level TEXT, text TEXT, first_seen REAL, last_seen REAL, seen_streak INTEGER, missing_streak INTEGER, pushed INTEGER DEFAULT 0, closed REAL, expires REAL, push_id INTEGER, kind TEXT DEFAULT '', hold REAL, case_id INTEGER, closed_off TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS findings_open ON findings (tool, host, ident) WHERE closed IS NULL;
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, ts REAL, client TEXT, source TEXT, host TEXT, title TEXT, body TEXT, push INTEGER, payload TEXT);
CREATE TABLE IF NOT EXISTS pushes (id INTEGER PRIMARY KEY, created REAL, kind TEXT, title TEXT, body TEXT, priority INTEGER, status TEXT, attempts INTEGER DEFAULT 0, next_try REAL, sent REAL, error TEXT, click TEXT, actions TEXT, security INTEGER DEFAULT 0, case_id INTEGER);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS cases (id INTEGER PRIMARY KEY, host TEXT, source TEXT, kind TEXT, title TEXT, ident TEXT, finding_id INTEGER, event_id INTEGER, evidence TEXT, opened REAL, closed REAL, close_reason TEXT, priority INTEGER, deadline REAL, triage TEXT, tries INTEGER DEFAULT 0, verdict TEXT, decided TEXT, decided_at REAL, push_id INTEGER, always_notify INTEGER DEFAULT 0, urgent INTEGER DEFAULT 0, security INTEGER DEFAULT 0, after TEXT, sender TEXT, needs_claude INTEGER DEFAULT 0, card TEXT, actions TEXT, autofix TEXT, agent_session TEXT DEFAULT '', agent_state TEXT DEFAULT '', agent_continued INTEGER DEFAULT 0, agent_held TEXT, agent_why TEXT DEFAULT '', agent_last TEXT DEFAULT '', agent_resume_at REAL, agent_push_result INTEGER DEFAULT 0, idea TEXT DEFAULT '', agent_reply INTEGER DEFAULT 0, listed TEXT, agent_asked_at REAL);
CREATE INDEX IF NOT EXISTS cases_by_closed ON cases (closed);
CREATE INDEX IF NOT EXISTS cases_by_ident ON cases (ident, host, closed);
CREATE INDEX IF NOT EXISTS cases_by_finding ON cases (finding_id);
CREATE TABLE IF NOT EXISTS timeline (id INTEGER PRIMARY KEY, case_id INTEGER, ts REAL, kind TEXT, text TEXT, detail TEXT, run_id INTEGER);
CREATE INDEX IF NOT EXISTS timeline_by_case ON timeline (case_id);
CREATE TABLE IF NOT EXISTS host_notes (host TEXT PRIMARY KEY, text TEXT, updated REAL);
CREATE TABLE IF NOT EXISTS items (tool TEXT, host TEXT, key TEXT, state TEXT, first_seen REAL, text TEXT, changed REAL, grp TEXT DEFAULT '', PRIMARY KEY (tool, host, key)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS fix_codes (code TEXT PRIMARY KEY, case_id INTEGER, tool TEXT, host TEXT, args TEXT, label TEXT, created REAL, expires REAL, used REAL, id INTEGER, kind TEXT DEFAULT 'fix', source TEXT DEFAULT '', finding_tool TEXT, finding_key TEXT, finding_text TEXT, card TEXT, run_id INTEGER, entry_id INTEGER, void TEXT);
CREATE INDEX IF NOT EXISTS fix_codes_by_case ON fix_codes (case_id);
CREATE TABLE IF NOT EXISTS safe_entries (id INTEGER PRIMARY KEY, host TEXT, tool TEXT, key TEXT, fix_tool TEXT, fix_args TEXT, card TEXT, finding_text TEXT, label TEXT, proposed_case INTEGER, proposed_run INTEGER, proposed_at REAL, approved_at REAL, approved_via TEXT, approved_device TEXT, state TEXT, paused_at REAL, pause_reason TEXT, resumed_at REAL, resumed_via TEXT, resumed_device TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS safe_entries_rule ON safe_entries (host, tool, key, fix_tool, fix_args);
CREATE TABLE IF NOT EXISTS safe_runs (id INTEGER PRIMARY KEY, entry_id INTEGER, host TEXT, key TEXT, finding_id INTEGER, finding_first_seen REAL, case_id INTEGER, run_id INTEGER, started REAL, ended REAL, deadline REAL, result TEXT, reason TEXT, judged REAL);
CREATE INDEX IF NOT EXISTS safe_runs_by_entry ON safe_runs (entry_id);
CREATE INDEX IF NOT EXISTS safe_runs_by_problem ON safe_runs (host, key);
CREATE TABLE IF NOT EXISTS agent_prompts (id INTEGER PRIMARY KEY, case_id INTEGER, kind TEXT, tool TEXT, shown TEXT, differs INTEGER, description TEXT, subagent TEXT, questions TEXT, code TEXT UNIQUE, opened REAL, state TEXT DEFAULT 'open', answer TEXT, who TEXT, answered REAL, push_id INTEGER, why TEXT);
CREATE INDEX IF NOT EXISTS agent_prompts_by_case ON agent_prompts (case_id);
CREATE TABLE IF NOT EXISTS agent_tools (name TEXT PRIMARY KEY, digest TEXT, who TEXT, at REAL, case_id INTEGER, proposal_id INTEGER);
CREATE TABLE IF NOT EXISTS tool_states (name TEXT PRIMARY KEY, off INTEGER, why TEXT, replaced_by TEXT, who TEXT, at REAL);
CREATE TABLE IF NOT EXISTS proposals (id INTEGER PRIMARY KEY, name TEXT, digest TEXT, state TEXT, case_id INTEGER, parent_case INTEGER, replaces TEXT, created REAL, decided REAL, who TEXT, reason TEXT, notes TEXT);
CREATE TABLE IF NOT EXISTS inventory (id INTEGER PRIMARY KEY, host TEXT, kind TEXT, source TEXT, name TEXT, version TEXT, flags TEXT, first_seen REAL, last_seen REAL, gone REAL);
CREATE UNIQUE INDEX IF NOT EXISTS inventory_open ON inventory (host, kind, source, name) WHERE gone IS NULL;
CREATE INDEX IF NOT EXISTS inventory_by_key ON inventory (host, kind, source, name);
"""

# Columns added after the first schema; CREATE TABLE IF NOT EXISTS leaves an existing table as it is, so Store adds the
# ones a table lacks. A new column goes in both places: here and in the table's CREATE above.
ADDED_COLUMNS = {
    "runs": (("case_id", "INTEGER"),),
    "latest": (("detail", "INTEGER"), ("exit", "INTEGER")),
    "findings": (("kind", "TEXT DEFAULT ''"), ("hold", "REAL"), ("case_id", "INTEGER"), ("closed_off", "TEXT")),
    "pushes": (("click", "TEXT"), ("actions", "TEXT"), ("security", "INTEGER DEFAULT 0"), ("case_id", "INTEGER")),
    "cases": (("card", "TEXT"), ("actions", "TEXT"), ("autofix", "TEXT"), ("agent_session", "TEXT DEFAULT ''"),
              ("agent_state", "TEXT DEFAULT ''"), ("agent_continued", "INTEGER DEFAULT 0"), ("agent_held", "TEXT"),
              ("agent_why", "TEXT DEFAULT ''"), ("agent_last", "TEXT DEFAULT ''"), ("agent_resume_at", "REAL"),
              ("agent_push_result", "INTEGER DEFAULT 0"), ("idea", "TEXT DEFAULT ''"), ("agent_reply", "INTEGER DEFAULT 0"),
              ("listed", "TEXT"), ("agent_asked_at", "REAL")),
    "proposals": (("notes", "TEXT"),),
    # NULL in a row from before it, whose open prompt the start voids; '' is a request that gave no reason
    "agent_prompts": (("why", "TEXT"),),
    "timeline": (("run_id", "INTEGER"),),
    "items": (("changed", "REAL"), ("grp", "TEXT DEFAULT ''")),
    "fix_codes": (("id", "INTEGER"), ("kind", "TEXT DEFAULT 'fix'"), ("source", "TEXT DEFAULT ''"),
                  ("finding_tool", "TEXT"), ("finding_key", "TEXT"), ("finding_text", "TEXT"), ("card", "TEXT"),
                  ("run_id", "INTEGER"), ("entry_id", "INTEGER"), ("void", "TEXT")),
}
FIX_CODE_SEQ = "fix_code_seq"    # meta key: the last fix code id given out, so an id is never reused

MODEL = "{model}"    # stands for the triage model's name in stored text; CaseBook.detail() puts in triage_name

# The strings older code wrote with the model's name in them, and what each is now (_neutral_text). Each is found
# by where the code wrote it, never by the words alone: the name is also a program's, and outside text (captures,
# evidence, verdicts, tool output, host notes) may mention it.
OLD_QUIET_SUFFIX = " (kept quiet by gufo)"
OLD_CLOSE = (    # (the case's close_reason, its new form, the condition on the case it was written for)
    ("kept quiet by gufo", "kept quiet by " + MODEL, "decided = 'quiet'"),
    ("settled by gufo", "settled by " + MODEL, "kind = 'note'"),
    ("gufo off", "triage off", "triage = 'off'"),
)
OLD_LINES = (    # (timeline kind, exact old text, new text); the exact "gufo off…" rows before the prefix rule
    ("kept quiet", "kept quiet by gufo", "kept quiet by " + MODEL),
    ("needs Claude Code", "gufo could not settle it: it waits for Claude Code",
     MODEL + " could not settle it: it waits for Claude Code"),
    ("triage", "gufo answers again: triage requeued", MODEL + " answers again: triage requeued"),
    ("no verdict", "gufo off: no gufo_key", "triage off: no triage_url or triage_key"),
    ("no verdict", "gufo off", "triage off"),
)
OLD_PREFIX = ("no verdict", "gufo ", MODEL + " ")    # `gufo <reason>`, as in "gufo unreachable"

PUSH_FIELDS = frozenset(("kind", "title", "body", "priority", "status", "attempts", "next_try", "sent", "error"))
FINDING_FIELDS = frozenset(("level", "text", "last_seen", "seen_streak", "missing_streak", "expires", "pushed"))
CASE_FIELDS = frozenset(("host", "source", "kind", "title", "ident", "finding_id", "event_id", "evidence", "opened",
                         "closed", "close_reason", "priority", "deadline", "triage", "tries", "verdict", "decided",
                         "decided_at", "push_id", "always_notify", "urgent", "security", "after", "sender",
                         "needs_claude", "card", "actions", "autofix", "agent_session", "agent_state",
                         "agent_continued", "agent_held", "agent_why", "agent_last", "agent_resume_at",
                         "agent_push_result", "idea", "agent_reply", "listed", "agent_asked_at"))
PROMPT_FIELDS = frozenset(("case_id", "kind", "tool", "shown", "differs", "description", "subagent", "questions", "code",
                           "opened", "state", "answer", "who", "answered", "push_id", "why"))
PROPOSAL_FIELDS = frozenset(("name", "digest", "state", "case_id", "parent_case", "replaces", "created", "decided", "who",
                             "reason", "notes"))
ENTRY_FIELDS = frozenset(("host", "tool", "key", "fix_tool", "fix_args", "card", "finding_text", "label",
                          "proposed_case", "proposed_run", "proposed_at", "approved_at", "approved_via",
                          "approved_device", "state", "paused_at", "pause_reason", "resumed_at", "resumed_via",
                          "resumed_device"))
SAFE_RUN_FIELDS = frozenset(("entry_id", "host", "key", "finding_id", "finding_first_seen", "case_id", "run_id",
                             "started", "ended", "deadline", "result", "reason", "judged"))
HOLDING = ("running", "checking")    # safe-run results still open: judged by the tool's run, then by the finding
HOLDS = HOLDING + ("worked",)    # results that hold their host and key's fail case (safe_hold): a worked one until
                                 # its grace deadline, so a slower card's finding gets its next run to clear


class Store:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(self.path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.executescript(SCHEMA)
        self._migrate()
        self._neutral_text()

    def close(self):
        with self._lock:
            self._db.close()

    def _migrate(self):
        """Adds the ADDED_COLUMNS a table lacks, in one transaction. BEGIN IMMEDIATE makes a second process
        opening the same file wait, then see the columns already there."""
        db = self._db
        db.execute("BEGIN IMMEDIATE")
        try:
            for table, columns in ADDED_COLUMNS.items():
                have = {row[1] for row in db.execute("PRAGMA table_info(%s)" % table)}
                for name, decl in columns:
                    if name not in have:
                        db.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, name, decl))
            # Here, not in SCHEMA: a database from before the column has none to index when SCHEMA runs.
            db.execute("CREATE INDEX IF NOT EXISTS runs_by_case ON runs (case_id, tool) WHERE case_id IS NOT NULL")
            db.execute("CREATE INDEX IF NOT EXISTS items_by_group ON items (tool, host, grp)")
            db.commit()
        except BaseException:
            db.rollback()
            raise

    def _neutral_text(self):
        """Rewrites the text older code stored with the model's name in it to today's (MODEL where the name goes),
        in one transaction, at every open. It matches only the exact strings that code wrote, in the fields and
        timeline kinds it wrote them to, so it leaves outside text alone, and a second run changes nothing:
        - an event's note finding, on a case decided quiet: its title plus OLD_QUIET_SUFFIX is the title alone (the
          suffix is added where the text is shown, Engine.status);
        - a case's close_reason in OLD_CLOSE, on a case it was written for, and the `closed` line saying the same;
        - the timeline lines in OLD_LINES, then a `no verdict` line starting with OLD_PREFIX."""
        db = self._db
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute(
                "UPDATE findings SET text = substr(text, 1, length(text) - ?) WHERE EXISTS (SELECT 1 FROM cases c "
                "WHERE (c.finding_id = findings.id OR c.id = findings.case_id) AND c.source = 'event' "
                "AND c.decided = 'quiet' AND findings.text = c.title || ?)",
                (len(OLD_QUIET_SUFFIX), OLD_QUIET_SUFFIX))
            for old, new, where in OLD_CLOSE:
                db.execute("UPDATE cases SET close_reason = ? WHERE close_reason = ? AND %s" % where, (new, old))
                db.execute("UPDATE timeline SET text = ? WHERE kind = 'closed' AND text = ? AND case_id IN "
                           "(SELECT id FROM cases WHERE close_reason = ? AND %s)" % where, (new, old, new))
            for kind, old, new in OLD_LINES:
                db.execute("UPDATE timeline SET text = ? WHERE kind = ? AND text = ?", (new, kind, old))
            kind, old, new = OLD_PREFIX
            db.execute("UPDATE timeline SET text = ? || substr(text, ?) WHERE kind = ? AND substr(text, 1, ?) = ?",
                       (new, len(old) + 1, kind, len(old), old))
            db.commit()
        except BaseException:
            db.rollback()
            raise

    # -- helpers (callers hold no lock) ---------------------------------------------------------

    def _query(self, sql, args=()):
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    def _dicts(self, sql, args=()):
        return [dict(r) for r in self._query(sql, args)]

    def _write(self, sql, args=()):
        """One statement in its own transaction; returns the new row id."""
        with self._lock, self._db:
            return self._db.execute(sql, args).lastrowid

    # -- metric history --------------------------------------------------------------------------

    def add_samples(self, tool: str, host: str, metrics: dict, ts: float) -> None:
        t = int(round(ts))
        rows = [("%s.%s" % (tool, name), host, t, float(value)) for name, value in metrics.items()]
        with self._lock, self._db:
            self._db.executemany("INSERT OR REPLACE INTO samples (metric, host, ts, value) VALUES (?, ?, ?, ?)", rows)

    def history(self, metric: str, host: str, since: float, until: float) -> list:
        """[(ts, min, avg, max)] sorted by ts: rollup buckets where raw was thinned, then raw samples."""
        with self._lock:
            rolled = self._db.execute(
                "SELECT ts, vmin, vavg, vmax FROM rollup WHERE metric=? AND host=? AND ts BETWEEN ? AND ?",
                (metric, host, since, until)).fetchall()
            raw = self._db.execute(
                "SELECT ts, value, value, value FROM samples WHERE metric=? AND host=? AND ts BETWEEN ? AND ?",
                (metric, host, since, until)).fetchall()
        return sorted(tuple(r) for r in rolled + raw)

    def metric_hosts(self, metric: str) -> list:
        rows = self._query("SELECT host FROM samples WHERE metric=? UNION SELECT host FROM rollup WHERE metric=? "
                           "ORDER BY host", (metric, metric))
        return [r[0] for r in rows]

    def metric_names(self, host: str | None, prefix: str = "", since: float = None) -> dict:
        """{metric: the hosts that have it}, both sorted: the metrics of `host` (None: of every host) whose names start with
        `prefix`, taken literally (no wildcards). With `since`, only those with a sample (raw, or a rollup bucket) at or
        after it: the same `ts` that history() reads, so every name listed has a point there."""
        # a prefix is a range on the primary key's leading column, not LIKE (case-blind for ASCII, needs escaping) and
        # not substr (a full scan): text compares as UTF-8 bytes, which order like code points. With none, both tables
        # are read whole
        where, args = [], []
        if host is not None:
            where.append("host=?")
            args.append(host)
        if prefix:
            where.append("metric >= ?")
            args.append(prefix)
            upper = _next_prefix(prefix)
            if upper is not None:
                where.append("metric < ?")
                args.append(upper)
        if since is not None:
            where.append("ts >= ?")
            args.append(since)
        where = " WHERE " + " AND ".join(where) if where else ""
        out = {}
        for metric, at in self._query("SELECT metric, host FROM samples%s UNION SELECT metric, host FROM rollup%s ORDER BY 1, 2"
                                      % (where, where), (*args, *args)):
            out.setdefault(metric, []).append(at)
        return out

    def thin(self, now: float) -> None:
        """Fold raw samples older than RAW_KEEP_S into 5-minute buckets (whole buckets only) and drop what
        has outlived its keep time."""
        raw_cut = int(now - RAW_KEEP_S) // BUCKET_S * BUCKET_S
        with self._lock, self._db:
            db = self._db
            db.execute(
                "INSERT INTO rollup (metric, host, ts, vmin, vavg, vmax, n) "
                "SELECT metric, host, (ts / ?) * ?, min(value), avg(value), max(value), count(*) "
                "FROM samples WHERE ts < ? GROUP BY 1, 2, 3 "
                "ON CONFLICT (metric, host, ts) DO UPDATE SET "
                "vavg = (vavg * n + excluded.vavg * excluded.n) / (n + excluded.n), "
                "vmin = min(vmin, excluded.vmin), vmax = max(vmax, excluded.vmax), n = n + excluded.n",
                (BUCKET_S, BUCKET_S, raw_cut))
            db.execute("DELETE FROM samples WHERE ts < ?", (raw_cut,))
            db.execute("DELETE FROM rollup WHERE ts < ?", (now - ROLLUP_KEEP_S,))
            # the newest row stays, so ids are never reused (a run id names its out/<id>/ folder)
            db.execute("DELETE FROM runs WHERE started < ? AND id < (SELECT max(id) FROM runs)", (now - RUNS_KEEP_S,))
            old = now - KEEP_30D
            # a row an open case still reads stays, and goes with that case (a security case whose tool went off); the IS NOT
            # NULL matters as it does below
            db.execute("DELETE FROM findings WHERE closed IS NOT NULL AND closed < ? AND id NOT IN "
                       "(SELECT finding_id FROM cases WHERE closed IS NULL AND finding_id IS NOT NULL)", (old,))
            db.execute("DELETE FROM events WHERE ts < ?", (old,))
            # the alert of a finding still open stays: "Resolved" follows only one that reached the phone, and asks its row
            db.execute("DELETE FROM pushes WHERE created < ? AND id NOT IN "
                       "(SELECT push_id FROM findings WHERE closed IS NULL AND push_id IS NOT NULL)", (old,))
            db.execute("UPDATE timeline SET detail=NULL WHERE ts < ? AND detail IS NOT NULL", (old,))
            gone = now - CASES_KEEP_S
            # a case an open finding still points at stays (a dismissed or quiet case whose finding goes on);
            # the IS NOT NULL matters: one NULL inside NOT IN makes it match nothing
            old_cases = ("SELECT id FROM cases WHERE closed IS NOT NULL AND closed < ? AND id NOT IN "
                         "(SELECT case_id FROM findings WHERE closed IS NULL AND case_id IS NOT NULL)")
            db.execute("DELETE FROM timeline WHERE case_id IN (%s)" % old_cases, (gone,))
            db.execute("DELETE FROM cases WHERE id IN (%s) AND substr(COALESCE(ident, ''), 1, ?) != ?" % old_cases,
                       (gone, len(IDEA_PREFIX), IDEA_PREFIX))
            db.execute("DELETE FROM fix_codes WHERE expires < ?", (old,))
            db.execute("DELETE FROM safe_runs WHERE started < ?", (now - SAFE_RUNS_KEEP_S,))
            db.execute("DELETE FROM agent_prompts WHERE state != 'open' AND answered < ?", (old,))
            db.execute("DELETE FROM inventory WHERE gone < ?", (now - INVENTORY_KEEP_S,))

    # -- runs and latest output ----------------------------------------------------------------

    def start_run(self, tool: str, host: str, scheduled: bool, started: float, case_id=None) -> int:
        return self._write("INSERT INTO runs (tool, host, scheduled, started, case_id) VALUES (?, ?, ?, ?, ?)",
                           (tool, host, int(bool(scheduled)), started, case_id))

    def finish_run(self, run_id: int, r: RunResult) -> None:
        self._write("UPDATE runs SET ended=?, exit=?, timed_out=?, unreachable=?, wall_s=?, cpu_s=?, maxrss_kb=?, "
                    "reason=? WHERE id=?",
                    (r.ended, r.exit, int(r.timed_out), int(r.unreachable), r.wall_s, r.cpu_s, r.maxrss_kb,
                     r.reason, run_id))

    def run_stats(self, since: float) -> list:
        """Per tool and host, over finished runs started at or after `since`. `failures` counts timeouts and
        non-zero exits (not unreachable runs, which have their own count), except exit 2 of a run someone asked for
        (`scheduled` false): that is a refused argument, typed wrong and answered where it was typed. A scheduled run's
        exit 2 counts, since nobody was there to read it. `cpu_s` is the total."""
        return self._dicts(
            "SELECT tool, host, count(*) AS runs, "
            "coalesce(sum(NOT unreachable AND (timed_out OR exit IS NULL "
            "OR (exit != 0 AND (exit != 2 OR scheduled)))), 0) AS failures, "
            "coalesce(sum(timed_out), 0) AS timeouts, coalesce(sum(unreachable), 0) AS unreachable, "
            "avg(wall_s) AS mean_wall_s, max(wall_s) AS max_wall_s, coalesce(sum(cpu_s), 0) AS cpu_s, "
            "max(maxrss_kb) AS max_rss_kb, "
            "(SELECT reason FROM runs r2 WHERE r2.tool = runs.tool AND r2.host = runs.host AND r2.started >= ? "
            " AND r2.ended IS NOT NULL AND r2.reason IS NOT NULL ORDER BY r2.started DESC, r2.id DESC LIMIT 1) "
            "AS last_reason "
            "FROM runs WHERE started >= ? AND ended IS NOT NULL GROUP BY tool, host ORDER BY tool, host",
            (since, since))

    def set_latest(self, tool: str, host: str, run_id, output, updated, grey_since, grey_reason, detail=False,
                   exit=None) -> None:
        """`detail`: the output is a whole --detail run's (a tool that keeps its detail); 0 on every other row, and NULL
        on a row an older housekeepd wrote. `exit`: the exit code of the run that printed `output`, kept here since its
        run's row goes after RUNS_KEEP_S."""
        self._write("INSERT OR REPLACE INTO latest (tool, host, run_id, output, updated, grey_since, grey_reason, detail, "
                    "exit) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (tool, host, run_id, output, updated, grey_since, grey_reason, int(bool(detail)), exit))

    def clear_grey(self, tool: str) -> None:
        """No instance of `tool` counts as stale any more: its next failed run is its first."""
        self._write("UPDATE latest SET grey_since=NULL, grey_reason=NULL WHERE tool=?", (tool,))

    def latest(self, tool: str, host: str):
        rows = self._dicts("SELECT * FROM latest WHERE tool=? AND host=?", (tool, host))
        return rows[0] if rows else None

    def all_latest(self) -> list:
        return self._dicts("SELECT * FROM latest ORDER BY tool, host")

    # -- findings --------------------------------------------------------------------------------

    def open_findings(self) -> list:
        return self._dicts("SELECT * FROM findings WHERE closed IS NULL ORDER BY id")

    def upsert_finding(self, tool: str, host: str, ident: str, *, key: str, level: str, text: str, now: float,
                       seen_streak: int, missing_streak: int, expires, kind: str = "", hold=None) -> int:
        """Opens the finding, or updates the open one with the same (tool, host, ident); returns its id.
        Every state field is required, so a caller cannot reset one by leaving it out. first_seen and the
        pushed flag are set once and kept; kind and hold are stored on every sighting; update_finding changes
        single fields."""
        with self._lock, self._db:
            row = self._db.execute("SELECT id FROM findings WHERE tool=? AND host=? AND ident=? AND closed IS NULL",
                                   (tool, host, ident)).fetchone()
            if row:
                self._db.execute(
                    "UPDATE findings SET key=?, level=?, text=?, last_seen=?, seen_streak=?, missing_streak=?, "
                    "expires=?, kind=?, hold=? WHERE id=?",
                    (key, level, text, now, seen_streak, missing_streak, expires, kind, hold, row[0]))
                return row[0]
            return self._db.execute(
                "INSERT INTO findings (tool, host, ident, key, level, text, first_seen, last_seen, seen_streak, "
                "missing_streak, expires, kind, hold) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (tool, host, ident, key, level, text, now, now, seen_streak, missing_streak, expires, kind,
                 hold)).lastrowid

    def open_finding(self, tool: str, host: str, ident: str):
        """The open finding (tool, host, ident), or None."""
        rows = self._dicts("SELECT * FROM findings WHERE tool=? AND host=? AND ident=? AND closed IS NULL",
                           (tool, host, ident))
        return rows[0] if rows else None

    def finding(self, finding_id: int):
        rows = self._dicts("SELECT * FROM findings WHERE id=?", (finding_id,))
        return rows[0] if rows else None

    def set_finding_case(self, finding_id: int, case_id) -> None:
        """The case this finding opened (None clears it)."""
        self._write("UPDATE findings SET case_id=? WHERE id=?", (case_id, finding_id))

    def update_finding(self, finding_id: int, **fields) -> None:
        _check_fields("update_finding", fields, FINDING_FIELDS)
        if fields:
            sets = ", ".join("%s=?" % name for name in fields)
            self._write("UPDATE findings SET %s WHERE id=?" % sets, (*fields.values(), finding_id))

    def closed_findings(self, since: float, levels=("warn", "fail")) -> list:
        """Findings at one of `levels` that closed at or after `since`, oldest close first. One closed because its
        tool was turned off (`closed_off`) cleared nothing, so it is not here."""
        marks = ",".join("?" * len(levels))
        return self._dicts("SELECT * FROM findings WHERE closed IS NOT NULL AND closed >= ? AND closed_off IS NULL "
                           "AND level IN (%s) ORDER BY closed, id" % marks, (since, *levels))

    def close_finding(self, finding_id: int, now: float, off: str = "") -> None:
        """Closes it. `off` (the reason) marks the close as "its tool was turned off": nothing got better."""
        self._write("UPDATE findings SET closed=?, closed_off=? WHERE id=? AND closed IS NULL",
                    (now, off or None, finding_id))

    def set_pushed(self, finding_id: int, value: int, push_id=None) -> None:
        """The pushed flag, and the id of the fail push that set it (None when it clears)."""
        self._write("UPDATE findings SET pushed=?, push_id=? WHERE id=?", (int(value), push_id, finding_id))

    # -- events ----------------------------------------------------------------------------------

    def add_event(self, ts, client, source, host, title, body, push, payload) -> int:
        """`payload` is stored as JSON text unless it already is a string (or None)."""
        if payload is not None and not isinstance(payload, str):
            payload = json.dumps(payload)
        return self._write("INSERT INTO events (ts, client, source, host, title, body, push, payload) "
                           "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                           (ts, client, source, host, title, body, int(bool(push)), payload))

    def event(self, event_id: int):
        rows = self._dicts("SELECT * FROM events WHERE id=?", (event_id,))
        return rows[0] if rows else None

    def client_captures(self, client: str) -> list:
        """(case id, payload) of every case that an event of this client's opened, the oldest first."""
        return self._query("SELECT cases.id, events.payload FROM cases JOIN events ON events.id = cases.event_id "
                           "WHERE events.client=? ORDER BY cases.id", (client,))

    def events_of(self, client: str, since: float) -> int:
        """How many events the client has sent since then."""
        return self._query("SELECT count(*) FROM events WHERE client=? AND ts >= ?", (client, since))[0][0]

    def events(self, since: float) -> list:
        return self._dicts("SELECT * FROM events WHERE ts >= ? ORDER BY ts, id", (since,))

    # -- the push queue ----------------------------------------------------------------------------

    def queue_push(self, kind, title, body, priority, now, *, click=None, actions=None, security=False,
                   case_id=None) -> int:
        """`click` is the link the push opens; `actions` is ntfy's actions as JSON text (or None)."""
        return self._write("INSERT INTO pushes (created, kind, title, body, priority, status, next_try, click, "
                           "actions, security, case_id) VALUES (?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?)",
                           (now, kind, title, body, priority, now, click, actions, int(bool(security)), case_id))

    def queue_push_once(self, kind, title, body, priority, now, since) -> None:
        """Queues a push unless some push still waits, or one of this kind was made at or after `since`. One statement, so
        two that ask at once queue one."""
        self._write("INSERT INTO pushes (created, kind, title, body, priority, status, next_try) "
                    "SELECT ?, ?, ?, ?, ?, 'queued', ? WHERE NOT EXISTS "
                    "(SELECT 1 FROM pushes WHERE status='queued' OR (kind=? AND created >= ?))",
                    (now, kind, title, body, priority, now, kind, since))

    def due_pushes(self, now: float) -> list:
        return self._dicts("SELECT * FROM pushes WHERE status='queued' AND next_try <= ? ORDER BY id", (now,))

    def cancel_push(self, push_id: int) -> bool:
        """Marks a push that is still queued `cancelled`; True when it was."""
        with self._lock, self._db:
            return self._db.execute("UPDATE pushes SET status='cancelled' WHERE id=? AND status='queued'",
                                    (push_id,)).rowcount > 0

    def push_status(self, push_id: int):
        rows = self._query("SELECT status FROM pushes WHERE id=?", (push_id,))
        return rows[0][0] if rows else None

    def cancel_case_pushes(self, case_id: int, kind: str) -> None:
        """Marks each push of this kind that the case queued and that still waits `cancelled`."""
        self._write("UPDATE pushes SET status='cancelled' WHERE case_id=? AND kind=? AND status='queued'", (case_id, kind))

    def overtaken(self, push_id: int, case_id) -> bool:
        """Whether an alert queued after push `push_id` about the finding of case `case_id` has gone out, alone or in a
        summary. A finding that comes back has a case of its own with the same ident, so the ident ties them, never a
        title: it may hold a number that moves ("resets in 5d0h")."""
        return bool(self._query(
            "SELECT 1 FROM cases was JOIN cases c ON c.ident = was.ident AND c.host = was.host AND c.source = was.source "
            "JOIN pushes p ON p.case_id = c.id WHERE was.id = ? AND was.source = 'finding' AND p.id > ? "
            "AND p.kind IN ('fail', 'security') AND p.status IN ('sent', 'merged') LIMIT 1", (case_id, push_id)))

    def update_push(self, push_id: int, **fields) -> None:
        _check_fields("update_push", fields, PUSH_FIELDS)
        if not fields:
            return
        sets = ", ".join("%s=?" % name for name in fields)
        self._write("UPDATE pushes SET %s WHERE id=?" % sets, (*fields.values(), push_id))

    def last_sent(self):
        """When a push last went out, or None."""
        return self._query("SELECT max(sent) FROM pushes WHERE status='sent'")[0][0]

    def unsent_pushes(self) -> list:
        """The pushes ntfy didn't take, oldest first: queued ones tried at least once, and those given up."""
        return self._dicts("SELECT * FROM pushes WHERE (status='queued' AND attempts > 0) "
                           "OR status IN ('refused', 'failed') ORDER BY id")

    def last_created(self, kind: str):
        """When the newest push of this kind was made (whatever became of it), or None."""
        return self._query("SELECT max(created) FROM pushes WHERE kind=?", (kind,))[0][0]

    def push_counts(self, since: float) -> dict:
        rows = self._query("SELECT status, count(*) FROM pushes WHERE created >= ? GROUP BY status", (since,))
        return {r[0]: r[1] for r in rows}

    def push_kinds(self, since: float) -> dict:
        """Sent pushes created at or after `since`, counted by kind."""
        rows = self._query("SELECT kind, count(*) FROM pushes WHERE status='sent' AND created >= ? GROUP BY kind",
                           (since,))
        return {r[0]: r[1] for r in rows}

    def sent_since(self, ts: float, exclude_kinds=()) -> int:
        """Pushes sent at or after `ts`, not counting the given kinds."""
        marks = ",".join("?" * len(exclude_kinds))
        sql = "SELECT count(*) FROM pushes WHERE status='sent' AND sent >= ?"
        if marks:
            sql += " AND kind NOT IN (%s)" % marks
        return self._query(sql, (ts, *exclude_kinds))[0][0]

    # -- cases and their timelines ------------------------------------------------------------------

    def add_case(self, **fields) -> int:
        _check_fields("add_case", fields, CASE_FIELDS)
        names = ", ".join(fields)
        marks = ", ".join("?" * len(fields))
        return self._write("INSERT INTO cases (%s) VALUES (%s)" % (names, marks), tuple(fields.values()))

    def update_case(self, case_id: int, **fields) -> None:
        _check_fields("update_case", fields, CASE_FIELDS)
        if fields:
            sets = ", ".join("%s=?" % name for name in fields)
            self._write("UPDATE cases SET %s WHERE id=?" % sets, (*fields.values(), case_id))

    def case(self, case_id: int):
        rows = self._dicts("SELECT * FROM cases WHERE id=?", (case_id,))
        return rows[0] if rows else None

    def cases(self, open_only=False, since=None, limit=200, kind=None) -> list:
        """Newest first. `since` keeps open cases opened at or after it and closed cases closed at or after it; `kind`
        keeps that kind only."""
        where, args = [], []
        if kind is not None:
            where.append("kind = ?")
            args.append(kind)
        if open_only:
            where.append("closed IS NULL")
        if since is not None:
            where.append("((closed IS NULL AND opened >= ?) OR closed >= ?)")
            args += [since, since]
        sql = "SELECT * FROM cases"
        if where:
            sql += " WHERE " + " AND ".join(where)
        return self._dicts(sql + " ORDER BY opened DESC, id DESC LIMIT ?", (*args, limit))

    def open_case_for(self, source: str, host: str, ident: str):
        rows = self._dicts("SELECT * FROM cases WHERE source=? AND host=? AND ident=? AND closed IS NULL "
                           "ORDER BY id DESC LIMIT 1", (source, host, ident))
        return rows[0] if rows else None

    def safe_cases(self, finding_id: int) -> list:
        """The open cases of source `safe` (the safe list's own) about this finding."""
        return self._dicts("SELECT * FROM cases WHERE finding_id=? AND source='safe' AND closed IS NULL", (finding_id,))

    def last_closed_case(self, host: str, kind: str, ident: str, reason: str = None):
        """The case of this host, kind and ident that closed last (with this close reason, when one is given), or None."""
        rows = self._dicts("SELECT * FROM cases WHERE host=? AND kind=? AND ident=? AND closed IS NOT NULL%s "
                           "ORDER BY closed DESC, id DESC LIMIT 1" % (" AND close_reason=?" if reason else ""),
                           (host, kind, ident, *([reason] if reason else [])))
        return rows[0] if rows else None

    def suggestion_by_key(self, key: str):
        """The newest case filed under this key, on any host, open or closed, or None."""
        rows = self._dicts("SELECT * FROM cases WHERE ident=? ORDER BY id DESC LIMIT 1", (IDEA_PREFIX + key,))
        return rows[0] if rows else None

    def suggestions(self, since=None) -> list:
        """Every row filed under a key, security ones too, newest first. `since` keeps the open ones and those closed at
        or after it (any row opened at or after it is one of these): the status reads this, and the closed rows only grow."""
        where, args = "substr(ident, 1, ?) = ?", [len(IDEA_PREFIX), IDEA_PREFIX]
        if since is not None:
            where += " AND (closed IS NULL OR closed >= ?)"    # an OR of two indexed tests: no scan of the table
            args.append(since)
        return self._dicts("SELECT * FROM cases WHERE %s ORDER BY opened DESC, id DESC" % where, tuple(args))

    def triage_rows(self, states: tuple) -> list:
        """Open cases whose triage is in `states`, in queue order: a case that has not pushed yet first (a burst of
        pushed cases never holds a fresh one back; one in the digest still waits for a late verdict in its turn), then priority, then the oldest first."""
        marks = ",".join("?" * len(states))
        return self._dicts("SELECT * FROM cases WHERE closed IS NULL AND triage IN (%s) ORDER BY IFNULL(decided, '') = 'push', priority, id"
                           % marks, tuple(states))

    def add_line(self, case_id: int, ts: float, kind: str, text: str, detail=None, run_id=None) -> int:
        """`run_id` names the run whose output `detail` is (its images are in out/<run_id>/)."""
        return self._write("INSERT INTO timeline (case_id, ts, kind, text, detail, run_id) VALUES (?, ?, ?, ?, ?, ?)",
                           (case_id, ts, kind, text, detail, run_id))

    def lines(self, case_id: int, after=None) -> list:
        """The case's lines in time order. With `after` (a line id), only the lines added since, in id order: a poll
        takes the last one's id as its next `after`, so a clock stepping back can't make it fetch a line twice."""
        if after is None:
            return self._dicts("SELECT * FROM timeline WHERE case_id=? ORDER BY ts, id", (case_id,))
        return self._dicts("SELECT * FROM timeline WHERE case_id=? AND id > ? ORDER BY id", (case_id, after))

    def last_line_ts(self, case_id: int):
        """The time of the case's latest line, or None when it has none."""
        return self._query("SELECT max(ts) FROM timeline WHERE case_id=?", (case_id,))[0][0]

    def came_back(self, case_id: int):
        """(how often, first time, last time) of the case's `again` lines; (0, None, None) with none."""
        return tuple(self._query("SELECT count(*), min(ts), max(ts) FROM timeline WHERE case_id=? AND kind='again'",
                                 (case_id,))[0])

    def agent_cases(self, states: tuple) -> list:
        """The cases whose agent_state is in `states`, open or closed, oldest first."""
        marks = ",".join("?" * len(states))
        return self._dicts("SELECT * FROM cases WHERE agent_state IN (%s) ORDER BY id" % marks, tuple(states))

    def pickup_notes(self) -> list:
        """The open notes waiting for Claude Code that nothing has happened to (no session, an empty agent_state): urgent
        and security ones first, then oldest first. One try: a note that failed or was stopped has an agent_state."""
        return self._dicts("SELECT * FROM cases WHERE closed IS NULL AND needs_claude = 1 AND agent_session = '' "
                           "AND COALESCE(agent_state, '') = '' ORDER BY (COALESCE(urgent, 0) + COALESCE(security, 0) > 0) "
                           "DESC, id")

    # -- host notes ------------------------------------------------------------------------------

    def host_note(self, host: str) -> str:
        rows = self._query("SELECT text FROM host_notes WHERE host=?", (host,))
        return (rows[0][0] or "") if rows else ""

    def set_host_note(self, host: str, text: str, now: float) -> None:
        self._write("INSERT OR REPLACE INTO host_notes (host, text, updated) VALUES (?, ?, ?)", (host, text, now))

    def all_host_notes(self) -> dict:
        """{host: text} for every host whose notes were written."""
        return {r[0]: r[1] or "" for r in self._query("SELECT host, text FROM host_notes ORDER BY host")}

    # -- baseline items (state: known, seen or expected) -------------------------------------------

    def item(self, tool: str, host: str, key: str):
        rows = self._dicts("SELECT * FROM items WHERE tool=? AND host=? AND key=?", (tool, host, key))
        return rows[0] if rows else None

    def set_item(self, tool: str, host: str, key: str, state: str, text: str, now: float) -> None:
        """Adds the item or changes its state and text; first_seen stays from the first time, `changed` is now."""
        self._write("INSERT INTO items (tool, host, key, state, first_seen, text, changed) VALUES (?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT (tool, host, key) DO UPDATE SET state=excluded.state, text=excluded.text, "
                    "changed=excluded.changed", (tool, host, key, state, now, text, now))

    def delete_item(self, tool: str, host: str, key: str, state=None) -> bool:
        """Deletes the item (only when it is in `state`, when given); True when it did."""
        sql, args = "DELETE FROM items WHERE tool=? AND host=? AND key=?", [tool, host, key]
        if state is not None:
            sql += " AND state=?"
            args.append(state)
        with self._lock, self._db:
            return self._db.execute(sql, args).rowcount > 0

    def set_group(self, tool: str, host: str, group: str, keys, whole: bool) -> None:
        """`keys` are the group's members, in one transaction. A whole run also says who no longer is: a `seen` member
        it didn't name leaves. An expected member stays for Undo, and a member's memory is the item's own."""
        with self._lock, self._db:
            if whole:
                self._db.execute("UPDATE items INDEXED BY items_by_group SET grp='' WHERE tool=? AND host=? AND grp=? "
                                 "AND state='seen'", (tool, host, group))
            self._db.executemany("UPDATE items SET grp=? WHERE tool=? AND host=? AND key=?",
                                 [(group, tool, host, key) for key in keys])

    def group_items(self, tool: str, host: str, group: str) -> list:
        """The items of `group`, by key; [] for the empty word, which is no group."""
        if not group:
            return []
        # the index is named: left to choose, SQLite takes the primary key, which knows the tool and host alone
        return self._dicts("SELECT * FROM items INDEXED BY items_by_group WHERE tool=? AND host=? AND grp=? ORDER BY key",
                           (tool, host, group))

    def items(self, host=None, state=None) -> list:
        where, args = [], []
        if host is not None:
            where.append("host=?")
            args.append(host)
        if state is not None:
            where.append("state=?")
            args.append(state)
        sql = "SELECT * FROM items"
        if where:
            sql += " WHERE " + " AND ".join(where)
        return self._dicts(sql + " ORDER BY tool, host, key", tuple(args))

    # -- one-tap fix codes -----------------------------------------------------------------------

    def add_fix_code(self, code: str, case_id: int, tool: str, host: str, args: dict, label: str, now: float,
                     expires: float, *, kind="fix", source="", finding_tool=None, finding_key=None, finding_text=None,
                     card=None, run_id=None, entry_id=None) -> int:
        """Stores a one-time code: `kind` fix (a case's fix button), offer (a safe-list offer) or ask (a push's Ask
        Claude); `source` is where the fix came from (card or model). Returns its id, which is not secret and never reused."""
        with self._lock, self._db:
            row = self._db.execute("SELECT value FROM meta WHERE key=?", (FIX_CODE_SEQ,)).fetchone()
            new_id = (int(row[0]) if row else 0) + 1
            self._db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (FIX_CODE_SEQ, str(new_id)))
            self._db.execute(
                "INSERT INTO fix_codes (code, case_id, tool, host, args, label, created, expires, id, kind, source, "
                "finding_tool, finding_key, finding_text, card, run_id, entry_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (code, case_id, tool, host, json.dumps(args), label, now, expires, new_id, kind, source, finding_tool,
                 finding_key, finding_text, card, run_id, entry_id))
            return new_id

    def fix_code(self, code: str):
        """The code's row, of any kind, used, expired or void; None when there is none."""
        rows = self._dicts("SELECT * FROM fix_codes WHERE code=?", (code,))
        return rows[0] if rows else None

    def use_fix_code(self, code: str, now: float, kind="fix"):
        """Marks the code used if it is of `kind`, unused, not void and unexpired; the row when this call used it,
        else None."""
        with self._lock, self._db:
            if self._db.execute("UPDATE fix_codes SET used=? WHERE code=? AND kind=? AND used IS NULL AND void IS NULL "
                                "AND expires > ?", (now, code, kind, now)).rowcount != 1:
                return None
            return dict(self._db.execute("SELECT * FROM fix_codes WHERE code=?", (code,)).fetchone())

    def case_fix_code(self, case_id: int, now: float):
        """The case's newest fix code (never an offer) that is unused, not void and unexpired, or None."""
        rows = self._dicts("SELECT * FROM fix_codes WHERE case_id=? AND kind='fix' AND used IS NULL AND void IS NULL "
                           "AND expires > ? ORDER BY created DESC, rowid DESC LIMIT 1", (case_id, now))
        return rows[0] if rows else None

    def cases_whose_fix_ran_out(self, now: float) -> list:
        """The open cases whose newest fix code was never used nor voided and has run out. Never a capture's: an open one
        may have come back weeks after its verdict, and its fix was for what happened then."""
        return self._dicts("SELECT cases.* FROM fix_codes JOIN cases ON cases.id = case_id WHERE closed IS NULL AND "
                           "cases.kind != 'capture' AND fix_codes.kind='fix' AND used IS NULL AND void IS NULL AND "
                           "expires <= ? AND fix_codes.rowid = "
                           "(SELECT max(rowid) FROM fix_codes f WHERE f.case_id = cases.id AND f.kind='fix')", (now,))

    def expire_fix_codes(self, case_id: int, now: float) -> None:
        """The case's unused fix codes stop working now (its case closed); its offers keep their own expiry."""
        self._write("UPDATE fix_codes SET expires=? WHERE case_id=? AND kind='fix' AND used IS NULL AND expires > ?",
                    (now, case_id, now))

    def void_fix_code(self, code: str, reason: str, now: float) -> None:
        """An unused code stops working now, early, for `reason` (`changed`: its fix is no longer the case's)."""
        self._write("UPDATE fix_codes SET void=?, expires=min(expires, ?) WHERE code=? AND used IS NULL "
                    "AND void IS NULL", (reason, now, code))

    def offer(self, offer_id):
        """The offer (a `kind='offer'` fix code) with this id, used, expired or void; None when there is none."""
        rows = self._dicts("SELECT * FROM fix_codes WHERE id=? AND kind='offer'", (offer_id,))
        return rows[0] if rows else None

    def offers(self, now: float) -> list:
        """The offers still open (unused, not void, unexpired), oldest first."""
        return self._dicts("SELECT * FROM fix_codes WHERE kind='offer' AND used IS NULL AND void IS NULL "
                           "AND expires > ? ORDER BY created, id", (now,))

    def void_entry_offers(self, entry_id: int, reason: str, now: float) -> None:
        """The open offers that would resume this entry stop working now (it was removed)."""
        self._write("UPDATE fix_codes SET void=?, expires=min(expires, ?) WHERE kind='offer' AND entry_id=? "
                    "AND used IS NULL AND void IS NULL", (reason, now, entry_id))

    # -- the safe list: entries and their runs ---------------------------------------------------

    def add_entry(self, **fields) -> int:
        """A new entry; sqlite3.IntegrityError when one with the same rule (host, tool, key, fix_tool, fix_args)
        exists."""
        _check_fields("add_entry", fields, ENTRY_FIELDS)
        return self._write("INSERT INTO safe_entries (%s) VALUES (%s)"
                           % (", ".join(fields), ", ".join("?" * len(fields))), tuple(fields.values()))

    def entry(self, entry_id):
        rows = self._dicts("SELECT * FROM safe_entries WHERE id=?", (entry_id,))
        return rows[0] if rows else None

    def entries(self) -> list:
        return self._dicts("SELECT * FROM safe_entries ORDER BY id")

    def entry_for(self, host, tool, key, fix_tool, fix_args):
        """The entry with exactly this rule, in any state, or None."""
        rows = self._dicts("SELECT * FROM safe_entries WHERE host=? AND tool=? AND key=? AND fix_tool=? "
                           "AND fix_args=?", (host, tool, key, fix_tool, fix_args))
        return rows[0] if rows else None

    def update_entry(self, entry_id: int, **fields) -> None:
        _check_fields("update_entry", fields, ENTRY_FIELDS)
        if fields:
            sets = ", ".join("%s=?" % name for name in fields)
            self._write("UPDATE safe_entries SET %s WHERE id=?" % sets, (*fields.values(), entry_id))

    def delete_entry(self, entry_id: int) -> bool:
        """Deletes the entry and its runs; True when there was one."""
        with self._lock, self._db:
            self._db.execute("DELETE FROM safe_runs WHERE entry_id=?", (entry_id,))
            return self._db.execute("DELETE FROM safe_entries WHERE id=?", (entry_id,)).rowcount > 0

    def add_safe_run(self, **fields) -> int:
        _check_fields("add_safe_run", fields, SAFE_RUN_FIELDS)
        return self._write("INSERT INTO safe_runs (%s) VALUES (%s)"
                           % (", ".join(fields), ", ".join("?" * len(fields))), tuple(fields.values()))

    def safe_run(self, safe_run_id):
        rows = self._dicts("SELECT * FROM safe_runs WHERE id=?", (safe_run_id,))
        return rows[0] if rows else None

    def update_safe_run(self, safe_run_id: int, **fields) -> None:
        """Changes the safe run's fields (`run_id` among them is the tool run's row in `runs`)."""
        _check_fields("update_safe_run", fields, SAFE_RUN_FIELDS)
        if fields:
            sets = ", ".join("%s=?" % name for name in fields)
            self._write("UPDATE safe_runs SET %s WHERE id=?" % sets, (*fields.values(), safe_run_id))

    def safe_runs(self, entry_id=None, open_only=False, since=None, host=None, key=None) -> list:
        """Oldest first. `open_only`: still running or being checked; `since`: started at or after it; `host` and
        `key`: the runs for that problem, from any entry."""
        where, args = [], []
        for name, value in (("entry_id", entry_id), ("host", host), ("key", key)):
            if value is not None:
                where.append("%s=?" % name)
                args.append(value)
        if open_only:
            where.append("result IN (%s)" % ",".join("?" * len(HOLDING)))
            args += HOLDING
        if since is not None:
            where.append("started >= ?")
            args.append(since)
        sql = "SELECT * FROM safe_runs" + (" WHERE " + " AND ".join(where) if where else "")
        return self._dicts(sql + " ORDER BY started, id", tuple(args))

    def safe_fixed(self, since: float, now: float) -> list:
        """The runs that worked and were judged (`judged`, the time the verdict was made) within [since, now]."""
        return self._dicts("SELECT * FROM safe_runs WHERE result = 'worked' AND judged BETWEEN ? AND ? "
                           "ORDER BY started, id", (since, now))

    def safe_hold(self, host: str, key: str, now: float):
        """The latest deadline among the host and key's runs still running, being checked, or worked and within their
        grace, whose deadline is after `now`, or None: a fail case for that host and key waits until then."""
        return self._query("SELECT max(deadline) FROM safe_runs WHERE host=? AND key=? AND result IN (%s) "
                           "AND deadline > ?" % ",".join("?" * len(HOLDS)), (host, key, *HOLDS, now))[0][0]

    def safe_busy(self, host: str, key: str, now: float):
        """The latest deadline among the host and key's runs still running or being checked (a worked one's grace
        does not count) whose deadline is after `now`, or None: an auto-fix is at work, so a tapped fix is refused."""
        return self._query("SELECT max(deadline) FROM safe_runs WHERE host=? AND key=? AND result IN (%s) "
                           "AND deadline > ?" % ",".join("?" * len(HOLDING)), (host, key, *HOLDING, now))[0][0]

    # -- the agent tools the user approved ---------------------------------------------------------

    def set_agent_tool(self, name, digest, who, at, case_id, proposal_id) -> None:
        self._write("INSERT OR REPLACE INTO agent_tools (name, digest, who, at, case_id, proposal_id) "
                    "VALUES (?, ?, ?, ?, ?, ?)", (name, digest, who, at, case_id, proposal_id))

    def agent_tool(self, name):
        rows = self._dicts("SELECT * FROM agent_tools WHERE name=?", (name,))
        return rows[0] if rows else None

    def agent_tools(self) -> list:
        return self._dicts("SELECT * FROM agent_tools ORDER BY name")

    def delete_agent_tool(self, name) -> bool:
        """True when there was such a row."""
        with self._lock, self._db:
            return self._db.execute("DELETE FROM agent_tools WHERE name=?", (name,)).rowcount > 0

    # -- the tools turned off: a tool with no row is on ----------------------------------------------

    def set_tool_off(self, name, why, replaced_by, who, at) -> None:
        self._write("INSERT OR REPLACE INTO tool_states (name, off, why, replaced_by, who, at) VALUES (?, 1, ?, ?, ?, ?)",
                    (name, why, replaced_by, who, at))

    def set_tool_why(self, name, why) -> None:
        self._write("UPDATE tool_states SET why=? WHERE name=?", (why, name))

    def tool_state(self, name):
        rows = self._dicts("SELECT * FROM tool_states WHERE name=?", (name,))
        return rows[0] if rows else None

    def tool_states(self) -> list:
        return self._dicts("SELECT * FROM tool_states ORDER BY name")

    def clear_tool_off(self, name) -> bool:
        """True when there was such a row."""
        with self._lock, self._db:
            return self._db.execute("DELETE FROM tool_states WHERE name=?", (name,)).rowcount > 0

    def clear_replaced_by(self, name) -> list[str]:
        """Turns back on what the tool `name` replaced: the names whose rows went, in order."""
        with self._lock, self._db:
            return sorted(row[0] for row in self._db.execute("DELETE FROM tool_states WHERE replaced_by=? RETURNING name",
                                                             (name,)).fetchall())

    # -- the tools Claude Code proposed -------------------------------------------------------------

    def add_proposal(self, **fields) -> int:
        _check_fields("add_proposal", fields, PROPOSAL_FIELDS)
        return self._write("INSERT INTO proposals (%s) VALUES (%s)"
                           % (", ".join(fields), ", ".join("?" * len(fields))), tuple(fields.values()))

    def proposal(self, proposal_id):
        rows = self._dicts("SELECT * FROM proposals WHERE id=?", (proposal_id,))
        return rows[0] if rows else None

    def proposals(self, name=None, state=None) -> list:
        """Oldest first, of this name and in this state when given."""
        wanted = {key: value for key, value in (("name", name), ("state", state)) if value is not None}
        where = " WHERE " + " AND ".join("%s=?" % key for key in wanted) if wanted else ""
        return self._dicts("SELECT * FROM proposals%s ORDER BY id" % where, tuple(wanted.values()))

    def update_proposal(self, proposal_id: int, **fields) -> None:
        _check_fields("update_proposal", fields, PROPOSAL_FIELDS)
        if fields:
            sets = ", ".join("%s=?" % name for name in fields)
            self._write("UPDATE proposals SET %s WHERE id=?" % sets, (*fields.values(), proposal_id))

    # -- what Claude Code waits on: tool prompts, questions and plans -----------------------------

    def add_prompt(self, **fields) -> int:
        """A new prompt, `open` unless `state` says otherwise; sqlite3.IntegrityError when its code is taken."""
        _check_fields("add_prompt", fields, PROMPT_FIELDS)
        return self._write("INSERT INTO agent_prompts (%s) VALUES (%s)"
                           % (", ".join(fields), ", ".join("?" * len(fields))), tuple(fields.values()))

    def prompt(self, prompt_id):
        rows = self._dicts("SELECT * FROM agent_prompts WHERE id=?", (prompt_id,))
        return rows[0] if rows else None

    def prompt_by_code(self, code):
        rows = self._dicts("SELECT * FROM agent_prompts WHERE code=?", (code,))
        return rows[0] if rows else None

    def update_prompt(self, prompt_id: int, **fields) -> None:
        _check_fields("update_prompt", fields, PROMPT_FIELDS)
        if fields:
            sets = ", ".join("%s=?" % name for name in fields)
            self._write("UPDATE agent_prompts SET %s WHERE id=?" % sets, (*fields.values(), prompt_id))

    def open_prompts(self, case_id=None) -> list:
        """The prompts still waiting, the whole store's or one case's, oldest first."""
        where, args = ("", ()) if case_id is None else (" AND case_id=?", (case_id,))
        return self._dicts("SELECT * FROM agent_prompts WHERE state='open'%s ORDER BY opened, id" % where, args)

    def answer_prompt(self, *, id=None, code=None, state, answer, who, now):
        """Answers the open prompt with this id (or else this code). The row goes only to the call that answered it;
        every other call, a second tap or a stale push's, gets None."""
        column, value = ("id", id) if id is not None else ("code", code)
        with self._lock, self._db:
            rows = self._db.execute("UPDATE agent_prompts SET state=?, answer=?, who=?, answered=? "
                                    "WHERE %s=? AND state='open' RETURNING *" % column,
                                    (state, answer, who, now, value)).fetchall()
        return dict(rows[0]) if rows else None

    def void_prompts(self, case_id: int, now: float) -> list:
        """The case's open prompts can no longer be answered; the ids of those this call voided."""
        with self._lock, self._db:
            rows = self._db.execute("UPDATE agent_prompts SET state='void', answered=? "
                                    "WHERE case_id=? AND state='open' RETURNING id", (now, case_id)).fetchall()
        return [r[0] for r in rows]

    def rang_unanswered(self, case_id: int, since: float) -> bool:
        """A prompt of the case rang and ended with no answer at `since` or later (a voided one's `answered` is when it was
        voided), and the case has had no answer since it was asked: a restart voided it, say, and Claude asks again. It
        rang when its push was sent: a push row that says anything else never reached the phone; a pruned one counts."""
        return bool(self._query(
            "SELECT 1 FROM agent_prompts AS p WHERE case_id=? AND state='void' AND push_id IS NOT NULL AND answered >= ? "
            "AND opened >= (SELECT COALESCE(MAX(answered), 0) FROM agent_prompts WHERE case_id=? AND state IN ('allowed', "
            "'denied')) AND NOT EXISTS (SELECT 1 FROM pushes WHERE pushes.id=p.push_id AND status!='sent') LIMIT 1",
            (case_id, since, case_id)))

    # -- what is on each host: one open row per (host, kind, source, name), the gone rows its history -------

    def inventory_apply(self, host: str, rows: list, whole: bool, now: float) -> None:
        """One run's rows (kind, source, name, version, flags), in one transaction. The same version updates last_seen
        and flags, with no history; another version closes the open row and opens a new one; a key with no open row
        reopens the key's newest gone row if that has the same version and went within INVENTORY_KEEP_S, first_seen
        kept, or opens a new one. With `whole`, an open row this run doesn't have goes, a `binary` only once unseen for
        BINARY_GONE_S (until then it loses `running` and `exposed:*`, since it wasn't running at this run, and last_seen
        stays), and the host's first such run takes its baseline, and each such run is the host's latest read (inventory_reads). Without
        it nothing goes and nothing is read, and a row seen again, replaced by another version or reopened takes the
        union of the flags it had and the run's, so new exposure shows at once, nothing is dropped and the stale
        words clear on the next whole run; a new row takes what the run gave. A key twice in a run (several versions
        of one package) keeps its highest version, numbers compared as numbers, whatever the order, so it can't churn from run to run."""
        wanted = {row[:3]: row for row in sorted(rows, key=lambda r: (r[:3], _natural(r[3]), r[3], r[4]))}
        with self._lock, self._db:
            db = self._db
            current = {tuple(r[1:4]): r for r in db.execute(
                "SELECT id, kind, source, name, version, flags, last_seen FROM inventory WHERE host=? AND gone IS NULL", (host,))}
            for key, (kind, source, name, version, flags) in wanted.items():
                row = current.get(key)
                if row is not None and row["version"] == version:
                    if whole:
                        db.execute("UPDATE inventory SET last_seen=?, flags=? WHERE id=?", (now, flags, row["id"]))
                    else:    # a source that was silent brought no flags, and that is not "none"
                        db.execute("UPDATE inventory SET last_seen=?, flags=? WHERE id=?",
                                   (now, _flag_union(row["flags"], flags), row["id"]))
                    continue
                back = None
                if row is not None:
                    db.execute("UPDATE inventory SET gone=? WHERE id=?", (now, row["id"]))
                    if not whole:
                        flags = _flag_union(row["flags"], flags)
                else:    # only the key's newest gone row can come back, so its rows stay in true order
                    back = db.execute("SELECT id, flags FROM (SELECT id, version, gone, flags FROM inventory WHERE host=? AND kind=? "
                                      "AND source=? AND name=? AND gone IS NOT NULL ORDER BY gone DESC, id DESC LIMIT 1) "
                                      "WHERE version=? AND gone > ?", (host, *key, version, now - INVENTORY_KEEP_S)).fetchone()
                if back is not None:
                    if not whole:
                        flags = _flag_union(back[1], flags)
                    db.execute("UPDATE inventory SET gone=NULL, last_seen=?, flags=? WHERE id=?", (now, flags, back[0]))
                else:
                    db.execute("INSERT INTO inventory (host, kind, source, name, version, flags, first_seen, last_seen) "
                               "VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (host, kind, source, name, version, flags, now, now))
            if whole:
                for key, row in current.items():
                    if key in wanted:
                        continue
                    if key[0] != "binary" or now - row["last_seen"] >= BINARY_GONE_S:
                        db.execute("UPDATE inventory SET gone=? WHERE id=?", (now, row["id"]))
                        continue
                    flags = _not_running(row["flags"])    # a program waiting out BINARY_GONE_S: not running now
                    if flags != row["flags"]:
                        db.execute("UPDATE inventory SET flags=? WHERE id=?", (flags, row["id"]))
                db.execute("INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)", (INVENTORY_BASE + host, str(now)))
                db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (INVENTORY_READ + host, str(now)))

    def inventory_rows(self, host=None, kinds=(), words=(), limit=None, hosts=None) -> dict:
        """The open rows by host, kind, source and name, all of them, or at most `limit` when a reader asks for fewer:
        `total` is how many matched and `capped` says some were left out. No default cap: the old 2,000 already cut one
        host's rows (a real host has more, 2026-11-07), and a row is under 400 bytes. Each of `words` must be in the name or the source, in any case. `hosts`, when
        given, are the only hosts read, rows and `counts` alike (`host` narrows the rows alone): a host no longer in the fleet keeps its rows, unread.
        `counts` is {host: {kind: n}} of every open row of those hosts, whatever the other filters."""
        where, args = ["gone IS NULL"], []
        if hosts is not None:
            where.append("host IN (%s)" % ",".join("?" * len(hosts)))
            args += hosts
        counted = " AND ".join(where)
        counted_args = tuple(args)
        if host is not None:
            where.append("host=?")
            args.append(host)
        if kinds:
            where.append("kind IN (%s)" % ",".join("?" * len(kinds)))
            args += kinds
        rows = self._dicts("SELECT %s FROM inventory WHERE %s ORDER BY host, kind, source, name"
                           % (INVENTORY_COLUMNS, " AND ".join(where)), tuple(args))
        words = _folded(words)
        rows = [r for r in rows if _has_words(r, words)]
        counts = {}
        for h, kind, n in self._query("SELECT host, kind, count(*) FROM inventory WHERE %s GROUP BY 1, 2" % counted,
                                      counted_args):
            counts.setdefault(h, {})[kind] = n
        capped = limit is not None and len(rows) > limit
        return {"rows": rows[:limit] if capped else rows, "total": len(rows), "capped": capped, "counts": counts}

    def inventory_reads(self, hosts) -> dict:
        """{host: (read, base)}: the time of the host's latest whole run and of its first, None for both when it has had none.
        A run that isn't whole is no read of the host: it can't say what is gone."""
        def times(prefix):
            return dict(self._query("SELECT substr(key, ?), value FROM meta WHERE substr(key, 1, ?) = ?",
                                    (len(prefix) + 1, len(prefix), prefix)))

        read, base = times(INVENTORY_READ), times(INVENTORY_BASE)
        return {h: (float(read[h]) if h in read else None, float(base[h]) if h in base else None) for h in hosts}

    def inventory_changes(self, host, since: float, kinds=(), words=(), hosts=None) -> list:
        """What changed after `since`, oldest first; `host` None means every host (or `hosts`, when given, as in
        inventory_rows), and `kinds` and `words` narrow it as they do inventory_rows. Each is {"host", "kind", "source",
        "name", "change", "version", "was", "flags", "at"}, and `was` is None but for `changed`:
        - `new`: the key's first row opened after `since` and after its host's baseline. No baseline, nothing is new;
        - `changed`: a row opened after `since` with an earlier row of its key, `was` being the version it replaced;
        - `gone`: its newest row went at or after `since` and no row of its key is open.

        What is flagged `throwaway` (the inventory tool's word for a container that no unit runs and that is not
        started again once it stops, one started with `--rm` among them) is no change: its row is still listed."""
        if host is not None:
            hosts = [host]
        one_host, args = ("AND host IN (%s)" % ",".join("?" * len(hosts)), tuple(hosts)) if hosts is not None else ("", ())
        rows = self._dicts("SELECT * FROM inventory JOIN (SELECT DISTINCT host, kind, source, name FROM inventory "
                           "WHERE (first_seen > ? OR gone >= ?) %s) USING (host, kind, source, name) "
                           "ORDER BY host, kind, source, name, first_seen, id" % one_host, (since, since, *args))
        bases = {key[len(INVENTORY_BASE):]: float(value) for key, value in self._query(
            "SELECT key, value FROM meta WHERE substr(key, 1, ?) = ?", (len(INVENTORY_BASE), INVENTORY_BASE))}
        out = []
        for key, group in itertools.groupby(rows, lambda r: (r["host"], r["kind"], r["source"], r["name"])):
            group, base = list(group), bases.get(key[0])
            for n, row in enumerate(group):
                if n == 0:
                    if base is not None and row["first_seen"] > max(since, base):
                        out.append(_inventory_change(row, "new", row["first_seen"]))
                elif row["first_seen"] > since:
                    out.append(_inventory_change(row, "changed", row["first_seen"], group[n - 1]["version"]))
            if all(r["gone"] is not None for r in group):
                row = max(group, key=lambda r: r["gone"])
                if row["gone"] >= since:
                    out.append(_inventory_change(row, "gone", row["gone"]))
        words = _folded(words)
        out = [c for c in out if (not kinds or c["kind"] in kinds) and _has_words(c, words)
               and "throwaway" not in c["flags"].split()]
        return sorted(out, key=lambda c: (c["at"], c["host"], c["kind"], c["source"], c["name"]))

    # -- meta and size -----------------------------------------------------------------------------

    def meta_get(self, key: str):
        rows = self._query("SELECT value FROM meta WHERE key=?", (key,))
        return rows[0][0] if rows else None

    def meta_set(self, key: str, value: str) -> None:
        self._write("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, value))

    def size_bytes(self) -> int:
        total = 0
        for suffix in ("", "-wal"):
            try:
                total += os.stat(str(self.path) + suffix).st_size
            except OSError:
                pass
        return total


def _natural(text):
    """A sort key that reads digit runs as numbers and the rest as text: 611.13.1 is above 611.5.1. `isdecimal`, not
    `isdigit`: `\\d` matches only the decimal digits, and `int` raises on a character like `²` that `isdigit` allows.
    Versions that differ only in leading zeros tie here, so the caller breaks the tie with the version text."""
    return [(0, int(part), "") if part.isdecimal() else (1, 0, part) for part in re.split(r"(\d+)", text) if part]


def _folded(words):
    return [w.casefold() for w in words]


def _has_words(row, words):
    """Each of `words`, folded by _folded, is in the row's name or source, in any case: here, not in SQL, whose lower()
    and LIKE know only ASCII."""
    name, source = row["name"].casefold(), row["source"].casefold()
    return all(w in name or w in source for w in words)


def _not_running(flags):
    """The flags without the words a run saw of a live process (the inventory tool's `running` and `exposed:*`), for a
    row the latest whole run didn't see: the rest (`service`) says what the row is, and stays."""
    return " ".join(w for w in flags.split() if w != "running" and not w.startswith("exposed:"))


def _flag_union(had, gave):
    """The words of both, the first's first, each once, as many as fit in a field."""
    words = had.split()
    for word in gave.split():
        if word not in words and len(" ".join(words + [word])) <= INVENTORY_FIELD_MAX:
            words.append(word)
    return " ".join(words)


def _inventory_change(row, change, at, was=None):
    return {"host": row["host"], "kind": row["kind"], "source": row["source"], "name": row["name"], "change": change,
            "version": row["version"], "was": was, "flags": row["flags"], "at": at}


def _next_prefix(prefix: str):
    """The smallest string above every string that starts with `prefix` (its last character raised by one),
    or None when there is none (every character is U+10FFFF)."""
    while prefix:
        last = ord(prefix[-1])
        if last < 0x10FFFF:
            return prefix[:-1] + chr(0xE000 if last == 0xD7FF else last + 1)    # skip the surrogates
        prefix = prefix[:-1]
    return None


def _check_fields(method: str, fields: dict, allowed: frozenset) -> None:
    bad = set(fields) - allowed
    if bad:
        raise ValueError("%s: unknown field(s) %s" % (method, ", ".join(sorted(bad))))

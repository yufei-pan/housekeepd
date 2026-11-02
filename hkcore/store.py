"""The history store: one SQLite file with metric history (raw samples, then 5-minute rollups), tool runs,
the latest output per card, findings, events, the push queue and a small key-value meta table.

One connection behind one lock; every public method takes the lock, so the engine and the notifier can
share a Store between threads. The engine and the notifier own the rules (what a finding's level means,
when a push is due); this module only keeps the rows."""
import json
import os
from pathlib import Path
import sqlite3
import threading

from hkcore.runner import RunResult

RAW_KEEP_S = 14 * 86400
ROLLUP_KEEP_S = 365 * 86400
BUCKET_S = 300
RUNS_KEEP_S = 7 * 86400
KEEP_30D = 30 * 86400

SCHEMA = """
CREATE TABLE IF NOT EXISTS samples (metric TEXT, host TEXT, ts INTEGER, value REAL, PRIMARY KEY (metric, host, ts)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS rollup (metric TEXT, host TEXT, ts INTEGER, vmin REAL, vavg REAL, vmax REAL, n INTEGER, PRIMARY KEY (metric, host, ts)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY, tool TEXT, host TEXT, scheduled INTEGER, started REAL, ended REAL, exit INTEGER, timed_out INTEGER, unreachable INTEGER, wall_s REAL, cpu_s REAL, maxrss_kb INTEGER, reason TEXT);
CREATE INDEX IF NOT EXISTS runs_by_time ON runs (started);
CREATE TABLE IF NOT EXISTS latest (tool TEXT, host TEXT, run_id INTEGER, output TEXT, updated REAL, grey_since REAL, grey_reason TEXT, PRIMARY KEY (tool, host));
CREATE TABLE IF NOT EXISTS findings (id INTEGER PRIMARY KEY, tool TEXT, host TEXT, ident TEXT, key TEXT, level TEXT, text TEXT, first_seen REAL, last_seen REAL, seen_streak INTEGER, missing_streak INTEGER, pushed INTEGER DEFAULT 0, closed REAL, expires REAL, push_id INTEGER);
CREATE UNIQUE INDEX IF NOT EXISTS findings_open ON findings (tool, host, ident) WHERE closed IS NULL;
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, ts REAL, client TEXT, source TEXT, host TEXT, title TEXT, body TEXT, push INTEGER, payload TEXT);
CREATE TABLE IF NOT EXISTS pushes (id INTEGER PRIMARY KEY, created REAL, kind TEXT, title TEXT, body TEXT, priority INTEGER, status TEXT, attempts INTEGER DEFAULT 0, next_try REAL, sent REAL, error TEXT);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""

PUSH_FIELDS = frozenset(("kind", "title", "body", "priority", "status", "attempts", "next_try", "sent", "error"))
FINDING_FIELDS = frozenset(("level", "text", "last_seen", "seen_streak", "missing_streak", "expires", "pushed"))


class Store:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(self.path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.executescript(SCHEMA)

    def close(self):
        with self._lock:
            self._db.close()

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
            db.execute("DELETE FROM findings WHERE closed IS NOT NULL AND closed < ?", (old,))
            db.execute("DELETE FROM events WHERE ts < ?", (old,))
            db.execute("DELETE FROM pushes WHERE created < ?", (old,))

    # -- runs and latest output ----------------------------------------------------------------

    def start_run(self, tool: str, host: str, scheduled: bool, started: float) -> int:
        return self._write("INSERT INTO runs (tool, host, scheduled, started) VALUES (?, ?, ?, ?)",
                           (tool, host, int(bool(scheduled)), started))

    def finish_run(self, run_id: int, r: RunResult) -> None:
        self._write("UPDATE runs SET ended=?, exit=?, timed_out=?, unreachable=?, wall_s=?, cpu_s=?, maxrss_kb=?, "
                    "reason=? WHERE id=?",
                    (r.ended, r.exit, int(r.timed_out), int(r.unreachable), r.wall_s, r.cpu_s, r.maxrss_kb,
                     r.reason, run_id))

    def run_stats(self, since: float) -> list:
        """Per tool and host, over finished runs started at or after `since`. `failures` counts timeouts and
        non-zero exits (not unreachable runs, which have their own count); `cpu_s` is the total."""
        return self._dicts(
            "SELECT tool, host, count(*) AS runs, "
            "coalesce(sum(NOT unreachable AND (timed_out OR exit IS NULL OR exit != 0)), 0) AS failures, "
            "coalesce(sum(timed_out), 0) AS timeouts, coalesce(sum(unreachable), 0) AS unreachable, "
            "avg(wall_s) AS mean_wall_s, max(wall_s) AS max_wall_s, coalesce(sum(cpu_s), 0) AS cpu_s, "
            "max(maxrss_kb) AS max_rss_kb, "
            "(SELECT reason FROM runs r2 WHERE r2.tool = runs.tool AND r2.host = runs.host AND r2.started >= ? "
            " AND r2.ended IS NOT NULL AND r2.reason IS NOT NULL ORDER BY r2.started DESC, r2.id DESC LIMIT 1) "
            "AS last_reason "
            "FROM runs WHERE started >= ? AND ended IS NOT NULL GROUP BY tool, host ORDER BY tool, host",
            (since, since))

    def set_latest(self, tool: str, host: str, run_id, output, updated, grey_since, grey_reason) -> None:
        self._write("INSERT OR REPLACE INTO latest (tool, host, run_id, output, updated, grey_since, grey_reason) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)", (tool, host, run_id, output, updated, grey_since, grey_reason))

    def latest(self, tool: str, host: str):
        rows = self._dicts("SELECT * FROM latest WHERE tool=? AND host=?", (tool, host))
        return rows[0] if rows else None

    def all_latest(self) -> list:
        return self._dicts("SELECT * FROM latest ORDER BY tool, host")

    # -- findings --------------------------------------------------------------------------------

    def open_findings(self) -> list:
        return self._dicts("SELECT * FROM findings WHERE closed IS NULL ORDER BY id")

    def upsert_finding(self, tool: str, host: str, ident: str, *, key: str, level: str, text: str, now: float,
                       seen_streak: int, missing_streak: int, expires) -> int:
        """Opens the finding, or updates the open one with the same (tool, host, ident); returns its id.
        Every state field is required, so a caller cannot reset one by leaving it out. first_seen and the
        pushed flag are set once and kept; update_finding changes single fields."""
        with self._lock, self._db:
            row = self._db.execute("SELECT id FROM findings WHERE tool=? AND host=? AND ident=? AND closed IS NULL",
                                   (tool, host, ident)).fetchone()
            if row:
                self._db.execute(
                    "UPDATE findings SET key=?, level=?, text=?, last_seen=?, seen_streak=?, missing_streak=?, "
                    "expires=? WHERE id=?", (key, level, text, now, seen_streak, missing_streak, expires, row[0]))
                return row[0]
            return self._db.execute(
                "INSERT INTO findings (tool, host, ident, key, level, text, first_seen, last_seen, seen_streak, "
                "missing_streak, expires) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (tool, host, ident, key, level, text, now, now, seen_streak, missing_streak, expires)).lastrowid

    def update_finding(self, finding_id: int, **fields) -> None:
        bad = set(fields) - FINDING_FIELDS
        if bad:
            raise ValueError("update_finding: unknown field(s) %s" % ", ".join(sorted(bad)))
        if fields:
            sets = ", ".join("%s=?" % name for name in fields)
            self._write("UPDATE findings SET %s WHERE id=?" % sets, (*fields.values(), finding_id))

    def closed_findings(self, since: float, levels=("warn", "fail")) -> list:
        """Findings at one of `levels` that closed at or after `since`, oldest close first."""
        marks = ",".join("?" * len(levels))
        return self._dicts("SELECT * FROM findings WHERE closed IS NOT NULL AND closed >= ? AND level IN (%s) "
                           "ORDER BY closed, id" % marks, (since, *levels))

    def close_finding(self, finding_id: int, now: float) -> None:
        self._write("UPDATE findings SET closed=? WHERE id=? AND closed IS NULL", (now, finding_id))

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

    def events(self, since: float) -> list:
        return self._dicts("SELECT * FROM events WHERE ts >= ? ORDER BY ts, id", (since,))

    # -- the push queue ----------------------------------------------------------------------------

    def queue_push(self, kind, title, body, priority, now) -> int:
        return self._write("INSERT INTO pushes (created, kind, title, body, priority, status, next_try) "
                           "VALUES (?, ?, ?, ?, ?, 'queued', ?)", (now, kind, title, body, priority, now))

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

    def update_push(self, push_id: int, **fields) -> None:
        bad = set(fields) - PUSH_FIELDS
        if bad:
            raise ValueError("update_push: unknown field(s) %s" % ", ".join(sorted(bad)))
        if not fields:
            return
        sets = ", ".join("%s=?" % name for name in fields)
        self._write("UPDATE pushes SET %s WHERE id=?" % sets, (*fields.values(), push_id))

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

    # -- test-only count -------------------------------------------------------------------------

    def history_raw_count(self) -> int:
        return self._query("SELECT count(*) FROM samples")[0][0]

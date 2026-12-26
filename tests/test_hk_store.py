import sqlite3
import threading

import pytest

from hkcore.runner import RunResult
from hkcore.store import BINARY_GONE_S, BUCKET_S, INVENTORY_KEEP_S, KEEP_30D, RAW_KEEP_S, ROLLUP_KEEP_S, RUNS_KEEP_S, Store

NOW = 100 * 86400 * 10     # a multiple of 300


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "history.sqlite")
    yield s
    s.close()


def finding(store, ident, now, tool="disk", host="hub", level="warn", text="90 %", seen_streak=1,
            missing_streak=0, expires=None):
    return store.upsert_finding(tool, host, ident, key="disk", level=level, text=text, now=now,
                                seen_streak=seen_streak, missing_streak=missing_streak, expires=expires)


def count(store, table):
    return store._query("SELECT count(*) FROM %s" % table)[0][0]


def result(tool="restic", host="hub", started=1000.0, wall=2.0, exit=0, timed_out=False, unreachable=False,
           cpu_s=0.5, maxrss_kb=1000, reason=None):
    return RunResult(tool, host, started, started + wall, exit, timed_out, unreachable, "out", False, "",
                     cpu_s, maxrss_kb, reason)


def test_samples_roundtrip_with_host_column(store):
    store.add_samples("host", "router", {"cpu_pct": 5}, 1000)
    store.add_samples("host", "vps", {"cpu_pct": 9}, 1000)
    assert store.history("host.cpu_pct", "router", 0, 2000) == [(1000, 5, 5, 5)]
    assert store.metric_hosts("host.cpu_pct") == ["router", "vps"]


def test_sample_ts_is_rounded_and_a_repeat_replaces(store):
    store.add_samples("host", "router", {"x": 1}, 1000.4)
    store.add_samples("host", "router", {"x": 2}, 1000.2)
    assert store.history("host.x", "router", 0, 2000) == [(1000, 2, 2, 2)]


def test_history_range_is_inclusive_and_per_host(store):
    for t in (100, 200, 300):
        store.add_samples("t", "a", {"m": t}, t)
    store.add_samples("t", "b", {"m": 7}, 200)
    assert [r[0] for r in store.history("t.m", "a", 200, 300)] == [200, 300]


def old_samples(store, now, days=15):
    base = (now - days * 86400) // BUCKET_S * BUCKET_S
    for i in range(10):
        store.add_samples("power", "hub", {"pack_v": i + 1}, base + i * 60)
    return base


def raw_count(store):
    return store._query("SELECT count(*) FROM samples")[0][0]


def test_thin_folds_old_raw_into_5_minute_buckets(store):
    old_samples(store, NOW)
    store.thin(NOW)
    rows = store.history("power.pack_v", "hub", 0, NOW)
    assert len(rows) == 2
    assert rows[0][1:] == (1, 3.0, 5)          # bucket 0: values 1..5
    assert rows[1][1:] == (6, 8.0, 10)
    assert rows[1][0] - rows[0][0] == BUCKET_S
    assert raw_count(store) == 0


def test_thin_keeps_recent_raw(store):
    store.add_samples("power", "hub", {"pack_v": 3}, NOW - 86400)
    store.thin(NOW)
    assert raw_count(store) == 1
    assert store.history("power.pack_v", "hub", 0, NOW) == [(NOW - 86400, 3, 3, 3)]


def test_thin_merges_into_an_existing_rollup_bucket_by_weighted_average(store):
    base = old_samples(store, NOW)
    store.thin(NOW)
    store.add_samples("power", "hub", {"pack_v": 16}, base + 280)      # late sample for bucket 0
    store.thin(NOW)
    first = store.history("power.pack_v", "hub", 0, NOW)[0]
    assert first[1] == 1 and first[3] == 16 and first[2] == pytest.approx((15 + 16) / 6)


def test_rollup_older_than_a_year_is_deleted(store):
    base = old_samples(store, NOW, days=15)
    store.thin(NOW)
    assert store.history("power.pack_v", "hub", 0, NOW)
    store.thin(base + ROLLUP_KEEP_S + 2 * BUCKET_S + 600)
    assert store.history("power.pack_v", "hub", 0, NOW) == []
    assert store.metric_hosts("power.pack_v") == []


def test_history_mixes_rollup_and_raw_in_order(store):
    base = old_samples(store, NOW)
    store.thin(NOW)
    store.add_samples("power", "hub", {"pack_v": 12}, NOW - 3600)
    store.add_samples("power", "hub", {"pack_v": 13}, NOW - 60)
    rows = store.history("power.pack_v", "hub", base, NOW)
    assert [r[0] for r in rows] == [base, base + 300, NOW - 3600, NOW - 60]
    assert rows[0][1:] == (1, 3.0, 5) and rows[3][1:] == (13, 13, 13)
    assert store.history("power.pack_v", "hub", base + 300, base + 300)[0][1:] == (6, 8.0, 10)


def test_history_never_double_counts_a_bucket_across_the_cutoff(store):
    # one raw sample inside the 14-day line's bucket, one just outside: thin() works on whole buckets
    edge = (NOW - RAW_KEEP_S) // BUCKET_S * BUCKET_S
    store.add_samples("t", "a", {"m": 1}, edge - 10)
    store.add_samples("t", "a", {"m": 3}, edge + 10)
    store.thin(NOW)
    rows = store.history("t.m", "a", 0, NOW)
    assert rows == [(edge - BUCKET_S, 1, 1, 1), (edge + 10, 3, 3, 3)]


def test_thin_keeps_the_push_of_a_finding_still_open(store):
    """"Resolved" follows only an alert that reached the phone, and asks its row: a disk that failed five weeks ago and
    is replaced today would clear without a word. It goes with its finding."""
    old = NOW - KEEP_30D - 10
    fid = finding(store, "a", old)
    pid = store.queue_push("fail", "a", "", 4, old)
    store.update_push(pid, status="sent", sent=old)
    store.set_pushed(fid, 1, pid)
    finding(store, "never-pushed", old)    # its push_id is NULL, which must not keep every push
    other = store.queue_push("fail", "b", "", 4, old)
    store.thin(NOW)
    assert store.push_status(pid) == "sent" and store.push_status(other) is None
    store.close_finding(fid, NOW)
    store.thin(NOW + 1)
    assert store.push_status(pid) is None


def test_thin_prunes_runs_events_pushes_findings(store):
    old = NOW - KEEP_30D - 10
    r_old = store.start_run("t", "h", True, NOW - RUNS_KEEP_S - 10)
    r_new = store.start_run("t", "h", True, NOW - 10)
    store.add_event(old, "c", "s", "h", "old", "", False, None)
    store.add_event(NOW - 10, "c", "s", "h", "new", "", False, None)
    store.queue_push("fail", "old", "", 4, old)
    store.queue_push("fail", "new", "", 4, NOW - 10)
    f_old = finding(store, "a", old)
    store.close_finding(f_old, old + 5)
    f_closed_new = finding(store, "b", NOW - 100)
    store.close_finding(f_closed_new, NOW - 50)
    finding(store, "c", old)
    store.thin(NOW)
    assert [e["title"] for e in store.events(0)] == ["new"]
    assert [p["title"] for p in store.due_pushes(NOW)] == ["new"]
    assert sorted(f["ident"] for f in store.open_findings()) == ["c"]
    assert count(store, 'runs') == 1 and r_new > r_old
    assert count(store, 'findings') == 2        # the open old one and the recently closed one stay


def result_stats_runs(store):
    for i, kw in enumerate([dict(), dict(exit=124, timed_out=True, reason="timeout"), dict(exit=1, reason="exit 1")]):
        rid = store.start_run("restic", "hub", True, 1000.0 + i * 10)
        store.finish_run(rid, result(started=1000.0 + i * 10, wall=1.0 + i, **kw))


def test_run_stats(store):
    result_stats_runs(store)
    s = store.run_stats(0)[0]
    assert (s["runs"], s["failures"], s["timeouts"]) == (3, 2, 1)
    assert s["tool"] == "restic" and s["host"] == "hub" and s["unreachable"] == 0
    assert s["mean_wall_s"] == pytest.approx(2.0) and s["max_wall_s"] == pytest.approx(3.0)
    assert s["cpu_s"] == pytest.approx(1.5) and s["max_rss_kb"] == 1000
    assert s["last_reason"] == "exit 1"


def test_run_stats_unreachable_is_not_a_failure_and_unfinished_runs_do_not_count(store):
    rid = store.start_run("t", "vm1", True, 1000.0)
    store.finish_run(rid, result("t", "vm1", 1000.0, exit=None, unreachable=True, cpu_s=None, maxrss_kb=None,
                                 reason="ssh: connection refused"))
    store.start_run("t", "vm1", True, 1100.0)          # still running
    rid = store.start_run("t", "vm1", False, 50.0)
    store.finish_run(rid, result("t", "vm1", 50.0))
    s = store.run_stats(500)[0]
    assert (s["runs"], s["failures"], s["timeouts"], s["unreachable"]) == (1, 0, 0, 1)
    assert s["cpu_s"] == 0 and s["max_rss_kb"] is None and s["last_reason"] == "ssh: connection refused"
    assert store.run_stats(0)[0]["runs"] == 2


def test_run_stats_a_refused_argument_asked_for_is_no_failure_but_a_scheduled_one_is(store):
    for i, (scheduled, code) in enumerate([(False, 2), (False, 2), (True, 2), (False, 1), (False, 0)]):
        rid = store.start_run("t", "hub", scheduled, 1000.0 + i)
        store.finish_run(rid, result("t", "hub", 1000.0 + i, exit=code))
    rid = store.start_run("t", "hub", False, 1010.0)
    store.finish_run(rid, result("t", "hub", 1010.0, exit=2, timed_out=True))    # a timeout counts whatever its code
    s = store.run_stats(0)[0]
    assert (s["runs"], s["failures"], s["timeouts"]) == (6, 3, 1)


def test_latest_roundtrip(store):
    assert store.latest("restic", "hub") is None
    store.set_latest("restic", "hub", 7, "out1", 10.0, None, None)
    store.set_latest("restic", "hub", 8, None, 20.0, 15.0, "timed out")
    store.set_latest("disk", "vps", None, "x", None, None, None)
    d = store.latest("restic", "hub")
    assert (d["run_id"], d["output"], d["updated"], d["grey_since"], d["grey_reason"]) == (8, None, 20.0, 15.0, "timed out")
    assert [(r["tool"], r["host"]) for r in store.all_latest()] == [("disk", "vps"), ("restic", "hub")]


def test_open_findings_unique_per_ident(store):
    a = finding(store, "/", 100.0)
    b = finding(store, "/", 160.0, level="fail", text="96 %", seen_streak=2)
    assert a == b
    [f] = store.open_findings()
    assert (f["level"], f["text"], f["first_seen"], f["last_seen"], f["seen_streak"]) == ("fail", "96 %", 100.0, 160.0, 2)
    assert f["pushed"] == 0 and f["closed"] is None
    store.set_pushed(a, 1)
    finding(store, "/", 220.0, level="fail", text="97 %", seen_streak=3)
    assert store.open_findings()[0]["pushed"] == 1          # the engine's push flag survives an update


def test_closed_finding_lets_the_same_ident_open_again(store):
    a = finding(store, "/", 100.0)
    store.close_finding(a, 200.0)
    assert store.open_findings() == []
    b = finding(store, "/", 300.0, text="91 %")
    assert b != a and [f["id"] for f in store.open_findings()] == [b]


def test_due_pushes_respects_next_try(store):
    p1 = store.queue_push("fail", "one", "b", 4, 100.0)
    p2 = store.queue_push("fail", "two", "b", 4, 100.0)
    assert [p["id"] for p in store.due_pushes(100.0)] == [p1, p2]
    store.update_push(p1, attempts=1, next_try=160.0, error="503")
    assert [p["id"] for p in store.due_pushes(100.0)] == [p2]
    assert [p["id"] for p in store.due_pushes(160.0)] == [p1, p2]
    store.update_push(p2, status="sent", sent=105.0)
    assert [p["id"] for p in store.due_pushes(200.0)] == [p1]
    store.update_push(p1, status="failed")
    assert store.due_pushes(500.0) == []
    assert store.push_counts(0) == {"sent": 1, "failed": 1}
    assert store.push_counts(101.0) == {}
    assert store.sent_since(100.0) == 1 and store.sent_since(106.0) == 0
    d = store.queue_push("digest", "d", "b", 3, 100.0)
    store.update_push(d, status="sent", sent=105.0)
    assert store.sent_since(100.0) == 2
    assert store.sent_since(100.0, exclude_kinds=("digest",)) == 1
    assert store.sent_since(100.0, exclude_kinds=("digest", "fail")) == 0


def test_update_push_rejects_unknown_columns(store):
    p = store.queue_push("fail", "one", "b", 4, 100.0)
    with pytest.raises(ValueError):
        store.update_push(p, nope=1)
    with pytest.raises(ValueError):
        store.update_push(p, **{"status = 'x', title": "y"})


def test_events_roundtrip(store):
    e = store.add_event(100.0, "claude", "agent", "hub", "Done", "body", True, '{"a": 1}')
    store.add_event(50.0, "c2", "s", None, "Early", "", False, None)
    evs = store.events(0)
    assert [x["title"] for x in evs] == ["Early", "Done"]
    assert evs[1]["id"] == e and evs[1]["push"] == 1 and evs[1]["payload"] == '{"a": 1}'
    assert [x["title"] for x in store.events(60.0)] == ["Done"]


def test_meta_and_reopen_keeps_everything(tmp_path):
    path = tmp_path / "h.sqlite"
    s = Store(path)
    assert s.meta_get("digest_day") is None
    s.meta_set("digest_day", "2026-11-01")
    s.meta_set("digest_day", "2026-11-02")
    s.add_samples("host", "router", {"cpu_pct": 5}, 1000)
    rid = s.start_run("t", "h", False, 5.0)
    s.queue_push("fail", "t", "b", 4, 1.0)
    assert s.size_bytes() > 0
    s.close()
    s = Store(path)
    assert s.meta_get("digest_day") == "2026-11-02"
    assert s.history("host.cpu_pct", "router", 0, 2000) == [(1000, 5, 5, 5)]
    assert count(s, 'runs') == 1 and rid == 1
    assert len(s.due_pushes(10.0)) == 1
    s.close()


def test_wal_mode(store):
    assert store._query("PRAGMA journal_mode")[0][0] == "wal"


def test_concurrent_writers_from_threads(store):
    errors = []

    def work(n):
        try:
            for i in range(200):
                store.add_samples("t", "h%d" % n, {"m": i}, 1000 + i)
                if i % 50 == 0:
                    store.history("t.m", "h%d" % n, 0, 5000)
        except Exception as e:      # noqa: BLE001 - collected for the assertion
            errors.append(e)

    threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert raw_count(store) == 1600


def test_upsert_finding_requires_every_state_field(store):
    with pytest.raises(TypeError):
        store.upsert_finding("disk", "hub", "/", key="disk", level="warn", text="x", now=1.0)


def test_update_finding_changes_only_the_named_columns(store):
    a = finding(store, "/", 100.0, level="fail", seen_streak=2, expires=500.0)
    store.set_pushed(a, 1)
    store.update_finding(a, missing_streak=1)
    [f] = store.open_findings()
    assert (f["missing_streak"], f["seen_streak"], f["last_seen"], f["expires"], f["level"], f["text"], f["pushed"]) \
        == (1, 2, 100.0, 500.0, "fail", "90 %", 1)
    store.update_finding(a, level="warn", text="new", last_seen=150.0, seen_streak=3, expires=None, pushed=0)
    [f] = store.open_findings()
    assert (f["level"], f["text"], f["last_seen"], f["seen_streak"], f["expires"], f["pushed"]) \
        == ("warn", "new", 150.0, 3, None, 0)


def test_update_finding_rejects_other_columns(store):
    a = finding(store, "/", 100.0)
    for bad in ({"ident": "x"}, {"closed": 1.0}, {"first_seen": 1.0}, {"text = 'x', level": "y"}):
        with pytest.raises(ValueError):
            store.update_finding(a, **bad)
    assert store.open_findings()[0]["ident"] == "/"


def test_run_ids_are_not_reused_after_everything_is_pruned(store):
    ids = [store.start_run("t", "h", True, 100.0 + i) for i in range(3)]
    store.thin(NOW)
    assert count(store, "runs") == 1
    assert store.start_run("t", "h", True, NOW) > max(ids)


def test_add_event_stores_a_dict_payload_as_json(store):
    store.add_event(1.0, "c", "s", "h", "a", "", False, {"k": [1, "x"]})
    store.add_event(2.0, "c", "s", "h", "b", "", False, '{"raw": true}')
    store.add_event(3.0, "c", "s", "h", "c", "", False, None)
    assert [e["payload"] for e in store.events(0)] == ['{"k": [1, "x"]}', '{"raw": true}', None]


def test_queued_push_is_due_and_counted_as_queued(store):
    p = store.queue_push("fail", "one", "b", 4, 100.0)
    assert [x["id"] for x in store.due_pushes(100.0)] == [p] and store.due_pushes(100.0)[0]["status"] == "queued"
    assert store.push_counts(0) == {"queued": 1}


def test_push_kinds_counts_sent_pushes_by_kind(store):
    for kind, status, t in [("fail", "sent", 100.0), ("resolved", "sent", 110.0), ("resolved", "sent", 120.0),
                            ("digest", "failed", 130.0), ("fail", "sent", 10.0), ("event", "queued", 140.0)]:
        p = store.queue_push(kind, "t", "b", 4, t)
        if status != "queued":
            store.update_push(p, status=status, sent=t if status == "sent" else None)
    assert store.push_kinds(50.0) == {"fail": 1, "resolved": 2}
    assert store.push_kinds(0) == {"fail": 2, "resolved": 2}


def test_rollup_just_inside_a_year_is_kept(store):
    keep_edge = (NOW - ROLLUP_KEEP_S) // BUCKET_S * BUCKET_S
    for ts in (keep_edge - BUCKET_S, keep_edge + BUCKET_S):
        store._write("INSERT INTO rollup (metric, host, ts, vmin, vavg, vmax, n) VALUES ('m.x', 'h', ?, 1, 2, 3, 4)",
                     (ts,))
    store.thin(NOW)
    assert [r[0] for r in store.history("m.x", "h", 0, NOW)] == [keep_edge + BUCKET_S]


# the first schema as it shipped, so the migration is tested against a real older database's layout
PHASE1_SCHEMA = """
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


def test_phase1_database_gains_the_new_columns_and_keeps_rows(tmp_path):
    db = tmp_path / "history.sqlite"
    old = sqlite3.connect(str(db))
    old.executescript(PHASE1_SCHEMA)
    old.execute("INSERT INTO findings (tool, host, ident, key, level, text, first_seen, last_seen, seen_streak, "
                "missing_streak, expires) VALUES ('disk', 'hub', 'disk:/', 'disk', 'warn', '90 %', 1, 2, 1, 0, NULL)")
    old.execute("INSERT INTO pushes (created, kind, title, body, priority, status, next_try) "
                "VALUES (?, 'fail', 't', 'b', 4, 'queued', ?)", (NOW, NOW))
    old.execute("INSERT INTO meta (key, value) VALUES ('baseline', 'x')")
    old.commit()
    old.close()
    s = Store(db)
    f = s.open_findings()[0]
    assert (f["kind"], f["hold"], f["case_id"], f["text"]) == ("", None, None, "90 %")
    p = s.due_pushes(NOW)[0]
    assert (p["click"], p["actions"], p["security"], p["case_id"], p["title"]) == (None, None, 0, None, "t")
    assert s.meta_get("baseline") == "x"
    s.set_finding_case(f["id"], 7)
    assert s.finding(f["id"])["case_id"] == 7 and s.add_case(host="hub", kind="rule") == 1
    s.close()
    s = Store(db)    # opening again changes nothing
    assert s.finding(f["id"])["case_id"] == 7 and s.case(1)["kind"] == "rule"
    s.close()


def test_new_and_migrated_databases_have_the_same_columns(tmp_path):
    def columns(path):
        db = sqlite3.connect(str(path))
        out = {t: [r[1:] for r in db.execute("PRAGMA table_info(%s)" % t)] for t in ("findings", "pushes")}
        db.close()
        return out
    old = sqlite3.connect(str(tmp_path / "old.sqlite"))
    old.executescript(PHASE1_SCHEMA)
    old.close()
    Store(tmp_path / "old.sqlite").close()
    Store(tmp_path / "new.sqlite").close()
    assert columns(tmp_path / "old.sqlite") == columns(tmp_path / "new.sqlite")


def test_upsert_finding_stores_kind_and_hold_on_every_sighting(store):
    fid = store.upsert_finding("host", "hub", "hog:1", key="hog", level="note", text="x", now=1, seen_streak=1,
                               missing_streak=0, expires=None, kind="hog", hold=1800)
    assert (store.finding(fid)["kind"], store.finding(fid)["hold"]) == ("hog", 1800)
    store.upsert_finding("host", "hub", "hog:1", key="hog", level="note", text="x", now=2, seen_streak=2,
                         missing_streak=0, expires=None, kind="hog", hold=600)
    assert store.finding(fid)["hold"] == 600 and store.finding(999) is None
    assert finding(store, "plain", 3) and store.finding(finding(store, "plain", 4))["kind"] == ""


def test_case_round_trip_and_unknown_field_refused(store):
    cid = store.add_case(host="hub", source="finding", kind="rule", title="hub: disk 95 %", ident="disk:/",
                         finding_id=3, opened=NOW, priority=0, deadline=NOW + 180, triage="queued")
    c = store.case(cid)
    assert (c["title"], c["tries"], c["decided"], c["always_notify"], c["security"]) == ("hub: disk 95 %", 0,
                                                                                          None, 0, 0)
    store.update_case(cid, triage="done", verdict='{"noise": false}', decided="push", decided_at=NOW + 5)
    c = store.case(cid)
    assert (c["triage"], c["verdict"], c["decided"]) == ("done", '{"noise": false}', "push")
    with pytest.raises(ValueError, match="look_day"):
        store.add_case(host="hub", look_day="2026-11-03")
    with pytest.raises(ValueError, match="bogus"):
        store.update_case(cid, bogus=1)
    with pytest.raises(ValueError):
        store.update_case(cid, id=5)
    assert store.case(cid + 1) is None
    store.update_case(cid)    # nothing to change


def test_cases_newest_first_and_open_only(store):
    a = store.add_case(host="hub", source="finding", kind="rule", ident="a", opened=NOW, triage="queued",
                       priority=3)
    b = store.add_case(host="hub", source="event", kind="capture", ident="b", opened=NOW + 10, triage="queued",
                       priority=2)
    c = store.add_case(host="vps", source="finding", kind="rule", ident="a", opened=NOW + 20, triage="running",
                       priority=0)
    store.update_case(a, closed=NOW + 30, close_reason="cleared", triage="done")
    assert [x["id"] for x in store.cases()] == [c, b, a]
    assert [x["id"] for x in store.cases(open_only=True)] == [c, b]
    assert [x["id"] for x in store.cases(limit=1)] == [c]
    # an open case counts from its opening, a closed one from its closing
    assert [x["id"] for x in store.cases(since=NOW + 15)] == [c, a]
    assert [x["id"] for x in store.cases(open_only=True, since=NOW + 15)] == [c]
    assert store.open_case_for("finding", "hub", "a") is None
    assert store.open_case_for("event", "hub", "b")["id"] == b
    assert store.last_closed_case("hub", "rule", "a")["id"] == a and store.last_closed_case("vps", "rule", "a") is None
    assert [x["id"] for x in store.triage_rows(("queued", "running"))] == [c, b]
    store.update_case(a, triage="queued")    # a closed case never comes back to the queue
    assert [x["id"] for x in store.triage_rows(("queued",))] == [b]
    assert store.triage_rows(()) == []


def test_timeline_lines_oldest_first(store):
    cid = store.add_case(host="hub", kind="rule")
    store.add_line(cid, NOW + 5, "tool", "ran journal", detail="out")
    store.add_line(cid, NOW, "opened", "opened")
    store.add_line(cid + 1, NOW, "opened", "other case")
    assert [(x["kind"], x["detail"]) for x in store.lines(cid)] == [("opened", None), ("tool", "out")]


def test_host_notes(store):
    assert store.host_note("hub") == "" and store.all_host_notes() == {}
    store.set_host_note("hub", "the pool sleeps at night", NOW)
    store.set_host_note("vps", "busy sshd", NOW)
    store.set_host_note("hub", "the pool sleeps", NOW + 1)
    assert store.host_note("hub") == "the pool sleeps"
    assert store.all_host_notes() == {"hub": "the pool sleeps", "vps": "busy sshd"}


def test_use_fix_code_once_and_never_after_expiry(store):
    s = store
    s.add_fix_code("c1", 1, "unit-restart", "hub", {"unit": "smbd"}, "Restart smbd", NOW, NOW + 60)
    assert s.use_fix_code("c1", NOW + 1)["args"] == '{"unit": "smbd"}' and s.use_fix_code("c1", NOW + 2) is None
    assert s.fix_code("c1")["used"] == NOW + 1 and s.fix_code("nope") is None
    s.add_fix_code("c2", 1, "unit-restart", "hub", {}, "x", NOW, NOW + 60)
    assert s.use_fix_code("c2", NOW + 61) is None and s.use_fix_code("nope", NOW) is None


def test_expire_fix_codes_ends_a_case_s_unused_codes(store):
    store.add_fix_code("a", 1, "unit-restart", "hub", {}, "x", NOW, NOW + 60)
    store.add_fix_code("b", 2, "unit-restart", "hub", {}, "x", NOW, NOW + 60)
    store.add_fix_code("u", 1, "unit-restart", "hub", {}, "x", NOW, NOW + 60)
    store.use_fix_code("u", NOW + 1)
    store.expire_fix_codes(1, NOW + 10)
    assert store.use_fix_code("a", NOW + 11) is None and store.use_fix_code("b", NOW + 11)["code"] == "b"
    assert store.fix_code("u")["expires"] == NOW + 60


def test_use_fix_code_is_atomic_across_threads(tmp_path):
    db = tmp_path / "h.sqlite"
    first = Store(db)
    first.add_fix_code("c", 1, "unit-restart", "hub", {}, "x", NOW, NOW + 60)
    stores = [first] + [Store(db) for _ in range(3)]    # one shared connection and three others
    start = threading.Barrier(8)
    got = []

    def tap(s):
        start.wait()
        got.append(s.use_fix_code("c", NOW + 1))

    threads = [threading.Thread(target=tap, args=(stores[i % 4],)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for s in stores:
        s.close()
    assert len(got) == 8 and len([g for g in got if g]) == 1


def test_items_keep_first_seen_and_delete(store):
    assert store.item("security", "hub", "tcp:22") is None
    store.set_item("security", "hub", "tcp:22", "known", "sshd", NOW)
    store.set_item("security", "hub", "tcp:22", "expected", "sshd (tapped)", NOW + 100)
    store.set_item("setuid", "vps", "/usr/bin/su", "seen", "su", NOW + 5)
    it = store.item("security", "hub", "tcp:22")
    assert (it["state"], it["first_seen"], it["text"]) == ("expected", NOW, "sshd (tapped)")
    assert [x["key"] for x in store.items()] == ["tcp:22", "/usr/bin/su"]
    assert [x["key"] for x in store.items(host="vps")] == ["/usr/bin/su"]
    assert [x["key"] for x in store.items(state="expected")] == ["tcp:22"]
    assert store.items(host="vps", state="expected") == []
    assert store.delete_item("setuid", "vps", "/usr/bin/su", state="expected") is False    # it is seen: kept
    assert store.item("setuid", "vps", "/usr/bin/su")["state"] == "seen"
    assert store.item("security", "hub", "tcp:22")["changed"] == NOW + 100
    assert store.delete_item("security", "hub", "tcp:22") is True
    assert store.delete_item("security", "hub", "tcp:22") is False and store.item("security", "hub", "tcp:22") is None


def test_metric_names_by_prefix_is_literal(store):
    store.add_samples("host", "hub", {"disk_pct.root": 50, "disk_pct.mnt_a": 60, "disk_pctX": 1, "Disk_pct.z": 2,
                                       "diskApct.q": 3}, NOW)
    store.add_samples("host", "vps", {"disk_pct.other": 1}, NOW)
    store._write("INSERT INTO rollup (metric, host, ts, vmin, vavg, vmax, n) "
                 "VALUES ('host.disk_pct.old', 'hub', 0, 1, 1, 1, 1), ('host.disk_pct.root', 'hub', 0, 1, 1, 1, 1)")
    assert list(store.metric_names("hub", "host.disk_pct.")) == ["host.disk_pct.mnt_a", "host.disk_pct.old",
                                                           "host.disk_pct.root"]
    assert list(store.metric_names("hub", "host.disk_")) == ["host.disk_pct.mnt_a", "host.disk_pct.old",
                                                       "host.disk_pct.root", "host.disk_pctX"]
    assert list(store.metric_names("hub", "host.%")) == [] and list(store.metric_names("nohost", "")) == []
    assert list(store.metric_names("vps", "")) == ["host.disk_pct.other"]
    store.add_samples("odd", "hub", {"\U0010ffff": 1, "\U0010ffffz": 2, "\ud7ffa": 3}, NOW)
    store.add_samples("odd\ud7fe", "hub", {"b": 4}, NOW)
    assert list(store.metric_names("hub", "odd.\U0010ffff")) == ["odd.\U0010ffff", "odd.\U0010ffffz"]
    assert list(store.metric_names("hub", "odd.\ud7ff")) == ["odd.\ud7ffa"]


def test_metric_names_of_every_host_say_who_has_each(store):
    store.add_samples("host", "vps", {"cpu_pct": 1}, NOW)
    store.add_samples("host", "hub", {"cpu_pct": 1, "disk_pct.root": 1}, NOW)
    store.add_samples("host", "hub", {"disk_pct.gone": 1}, NOW - 86400)
    store._write("INSERT INTO rollup (metric, host, ts, vmin, vavg, vmax, n) VALUES ('host.cpu_pct', 'old', 0, 1, 1, 1, 1)")
    assert store.metric_names(None) == {"host.cpu_pct": ["hub", "old", "vps"], "host.disk_pct.gone": ["hub"],
                                        "host.disk_pct.root": ["hub"]}
    assert list(store.metric_names(None)) == ["host.cpu_pct", "host.disk_pct.gone", "host.disk_pct.root"]    # sorted
    assert store.metric_names(None, since=NOW - 3600) == {"host.cpu_pct": ["hub", "vps"], "host.disk_pct.root": ["hub"]}
    assert store.metric_names(None, "host.disk_") == {"host.disk_pct.gone": ["hub"], "host.disk_pct.root": ["hub"]}
    assert store.metric_names("hub") == {"host.cpu_pct": ["hub"], "host.disk_pct.gone": ["hub"], "host.disk_pct.root": ["hub"]}


def test_metric_names_since_leaves_out_names_with_no_recent_sample(store):
    since = NOW - 6 * 3600
    store.add_samples("host", "hub", {"disk_pct.live": 1, "cpu_pct": 1}, NOW)
    store.add_samples("host", "hub", {"disk_pct.gone": 1, "disk_pct.mixed": 1}, NOW - 86400)    # one old sample each
    store.add_samples("host", "hub", {"disk_pct.mixed": 2}, NOW - 600)    # and a recent one
    store.add_samples("host", "hub", {"disk_pct.edge": 1}, since)    # exactly at `since`: in
    store.add_samples("host", "hub", {"disk_pct.just_out": 1}, since - 1)
    store.add_samples("host", "vps", {"disk_pct.other": 1}, NOW)    # another host's
    store._write("INSERT INTO rollup (metric, host, ts, vmin, vavg, vmax, n) VALUES "
                 "('host.disk_pct.rolled', 'hub', ?, 1, 1, 1, 1), ('host.disk_pct.rolled_old', 'hub', ?, 1, 1, 1, 1), "
                 "('host.disk_pct.live', 'hub', ?, 1, 1, 1, 1)", (since + 300, since - 300, NOW - 3 * 86400))
    everything = ["host.disk_pct.edge", "host.disk_pct.gone", "host.disk_pct.just_out", "host.disk_pct.live",
                  "host.disk_pct.mixed", "host.disk_pct.rolled", "host.disk_pct.rolled_old"]
    assert list(store.metric_names("hub", "host.disk_pct.")) == everything    # no `since`: every name ever kept
    assert list(store.metric_names("hub", "host.disk_pct.", None)) == everything
    # only a name with a sample, or a rollup bucket, in the window; the prefix and the host still bound it
    recent = ["host.disk_pct.edge", "host.disk_pct.live", "host.disk_pct.mixed", "host.disk_pct.rolled"]
    assert list(store.metric_names("hub", "host.disk_pct.", since)) == recent
    assert list(store.metric_names("hub", "host.", since)) == ["host.cpu_pct"] + recent
    assert list(store.metric_names("hub", "host.disk_pct.l", since)) == ["host.disk_pct.live"]
    assert list(store.metric_names("vps", "host.disk_pct.", since)) == ["host.disk_pct.other"]
    assert list(store.metric_names("nohost", "host.disk_pct.", since)) == []
    assert list(store.metric_names("hub", "host.disk_pct.", NOW + 1)) == []    # nothing newer than the newest sample
    # what it lists is what history() has points for in the same window
    for name in everything:
        assert bool(store.history(name, "hub", since, NOW)) == (name in recent), name


def test_metric_names_since_stays_on_the_primary_key(store):
    """The query with `since` is still a range on the leading column of (metric, host, ts), in both tables: a plan
    that scans a whole table would read every sample of every host on each call."""
    seen = []
    store._db.set_trace_callback(seen.append)
    store.metric_names("hub", "host.disk_pct.", NOW - 6 * 3600)
    store._db.set_trace_callback(None)
    [sql] = [q for q in seen if q.startswith("SELECT metric, host FROM samples")]
    assert "ts >= " in sql
    plan = [r[3] for r in store._query("EXPLAIN QUERY PLAN " + sql)]
    assert [p for p in plan if p.startswith(("SEARCH", "SCAN"))] == [
        "SEARCH samples USING PRIMARY KEY (metric>? AND metric<?)",
        "SEARCH rollup USING PRIMARY KEY (metric>? AND metric<?)"]


def test_thin_drops_details_after_30_days_and_cases_after_a_year(store):
    old = store.add_case(host="hub", kind="rule", opened=NOW - 400 * 86400, closed=NOW - 366 * 86400)
    kept = store.add_case(host="hub", kind="rule", opened=NOW - 400 * 86400, closed=NOW - 364 * 86400)
    still_open = store.add_case(host="hub", kind="rule", opened=NOW - 400 * 86400)
    for cid in (old, kept, still_open):
        store.add_line(cid, NOW - 400 * 86400, "tool", "ran", detail="old output")
    store.add_line(kept, NOW - 29 * 86400, "tool", "ran", detail="recent output")
    store.add_fix_code("gone", kept, "unit-restart", "hub", {}, "x", NOW - 40 * 86400, NOW - 31 * 86400)
    store.add_fix_code("stays", kept, "unit-restart", "hub", {}, "x", NOW - 40 * 86400, NOW - 29 * 86400)
    store.thin(NOW)
    assert store.case(old) is None and store.lines(old) == []
    assert [x["detail"] for x in store.lines(kept)] == [None, "recent output"]
    assert [x["text"] for x in store.lines(still_open)] == ["ran"] and store.case(still_open)
    assert store.fix_code("gone") is None and store.fix_code("stays")


def test_queue_push_keeps_click_actions_security_and_case(store):
    actions = '[{"action": "http", "label": "Restart smbd", "url": "https://x/api/fix/c"}]'
    p = store.queue_push("security", "hub: new listener", "b", 4, NOW, click="https://x/#case/3", actions=actions,
                         security=True, case_id=3)
    q = store.queue_push("fail", "t", "b", 4, NOW)
    rows = {r["id"]: r for r in store.due_pushes(NOW)}
    assert (rows[p]["click"], rows[p]["actions"], rows[p]["security"], rows[p]["case_id"]) == (
        "https://x/#case/3", actions, 1, 3)
    assert (rows[q]["click"], rows[q]["actions"], rows[q]["security"], rows[q]["case_id"]) == (None, None, 0, None)


def test_thin_keeps_an_old_case_while_its_finding_is_open(store):
    year = NOW - 366 * 86400
    held = store.add_case(host="hub", kind="hog", opened=year, closed=year)
    free = store.add_case(host="hub", kind="hog", opened=year, closed=year)
    for cid in (held, free):
        store.add_line(cid, year, "opened", "opened")
    fid = finding(store, "hog:1", NOW)
    store.set_finding_case(fid, held)
    finding(store, "no-case", NOW)    # an open finding with no case (NULL case_id) must not stop the delete
    store.thin(NOW)
    assert store.case(held) and [x["text"] for x in store.lines(held)] == ["opened"]
    assert store.case(free) is None and store.lines(free) == []
    store.close_finding(fid, NOW)
    store.thin(NOW)
    assert store.case(held) is None and store.lines(held) == []


def test_case_fix_code_is_the_newest_live_one(store):
    assert store.case_fix_code(1, NOW) is None
    store.add_fix_code("older", 1, "unit-restart", "hub", {}, "x", NOW, NOW + 60)
    store.add_fix_code("newer", 1, "unit-restart", "hub", {}, "x", NOW + 1, NOW + 60)
    store.add_fix_code("other", 2, "unit-restart", "hub", {}, "x", NOW + 2, NOW + 60)
    assert store.case_fix_code(1, NOW + 5)["code"] == "newer"
    store.use_fix_code("newer", NOW + 6)
    assert store.case_fix_code(1, NOW + 7)["code"] == "older"
    assert store.case_fix_code(1, NOW + 60) is None


def test_fix_code_ids_are_never_reused(tmp_path):
    db = tmp_path / "h.sqlite"
    s = Store(db)
    first = s.add_fix_code("a", 1, "unit-restart", "hub", {}, "x", NOW - 40 * 86400, NOW - 31 * 86400)
    second = s.add_fix_code("b", 1, "unit-restart", "hub", {}, "x", NOW, NOW + 60)
    assert second > first and s.fix_code("a")["id"] == first and s.fix_code("b")["id"] == second
    s.thin(NOW)    # the old row goes
    assert s.fix_code("a") is None
    s.close()
    s = Store(db)    # and a restart remembers the last id
    third = s.add_fix_code("c", 2, "unit-restart", "hub", {}, "x", NOW, NOW + 60)
    assert third > second
    s._write("DELETE FROM fix_codes")
    assert s.add_fix_code("d", 2, "unit-restart", "hub", {}, "x", NOW, NOW + 60) > third
    s.close()


def test_fix_code_keeps_its_source_and_finding(store):
    store.add_fix_code("c", 7, "unit-restart", "hub", {"unit": "app.service"}, "Restart app.service", NOW, NOW + 60,
                       source="card", finding_tool="host", finding_key="unit:app.service",
                       finding_text="app.service failed", card="hub")
    row = store.fix_code("c")
    assert (row["kind"], row["source"], row["finding_tool"], row["finding_key"], row["finding_text"], row["card"],
            row["run_id"], row["entry_id"], row["void"]) == ("fix", "card", "host", "unit:app.service",
                                                            "app.service failed", "hub", None, None, None)


def test_offer_codes_are_not_fix_codes(store):
    store.add_fix_code("offer", 1, "unit-restart", "hub", {}, "x", NOW, NOW + 60, kind="offer", run_id=3)
    assert store.case_fix_code(1, NOW) is None
    assert store.use_fix_code("offer", NOW) is None
    store.expire_fix_codes(1, NOW + 1)
    assert store.fix_code("offer")["expires"] == NOW + 60 and store.fix_code("offer")["kind"] == "offer"
    assert store.use_fix_code("offer", NOW + 2, kind="offer")["code"] == "offer"
    store.add_fix_code("fix", 1, "unit-restart", "hub", {}, "x", NOW, NOW + 60)
    assert store.use_fix_code("fix", NOW, kind="offer") is None and store.use_fix_code("fix", NOW)["code"] == "fix"


def test_void_fix_code_stops_an_unused_code_and_says_why(store):
    store.add_fix_code("a", 1, "unit-restart", "hub", {}, "x", NOW, NOW + 60)
    store.add_fix_code("used", 1, "unit-restart", "hub", {}, "x", NOW, NOW + 60)
    store.use_fix_code("used", NOW + 1)
    store.void_fix_code("a", "changed", NOW + 5)
    store.void_fix_code("used", "changed", NOW + 5)
    assert store.use_fix_code("a", NOW + 6) is None and store.case_fix_code(1, NOW + 6) is None
    assert (store.fix_code("a")["void"], store.fix_code("a")["expires"]) == ("changed", NOW + 5)
    assert store.fix_code("used")["void"] is None    # a used code keeps its story


OLD_FIX_CODES = ("CREATE TABLE fix_codes (code TEXT PRIMARY KEY, case_id INTEGER, tool TEXT, host TEXT, args TEXT, "
                 "label TEXT, created REAL, expires REAL, used REAL)")


def test_old_fix_codes_table_gains_columns(tmp_path):
    db = tmp_path / "h.sqlite"
    old = sqlite3.connect(str(db))
    old.execute(OLD_FIX_CODES)
    old.execute("INSERT INTO fix_codes VALUES ('old', 1, 'unit-restart', 'hub', '{}', 'Run: unit-restart', ?, ?, NULL)",
                (NOW, NOW + 60))
    old.commit()
    old.close()
    s = Store(db)
    row = s.fix_code("old")
    assert (row["kind"], row["source"], row["void"]) == ("fix", "", None)
    assert s.use_fix_code("old", NOW + 1)["code"] == "old"
    s.close()
    fresh = tmp_path / "new.sqlite"
    Store(fresh).close()

    def columns(path):
        c = sqlite3.connect(str(path))
        out = [r[1:] for r in c.execute("PRAGMA table_info(fix_codes)")]
        c.close()
        return out
    assert columns(db) == columns(fresh)


# -- the stored-text migration (_neutral_text): rows as the old code wrote them, by raw SQL ---------------------

def old_db(path, rows):
    """A store file holding `rows` [(table, {column: value})], written by raw SQL after the schema exists."""
    Store(path).close()
    db = sqlite3.connect(str(path))
    for table, fields in rows:
        db.execute("INSERT INTO %s (%s) VALUES (%s)" % (table, ", ".join(fields), ", ".join("?" * len(fields))),
                   tuple(fields.values()))
    db.commit()
    db.close()


def dump(path):
    db = sqlite3.connect(str(path))
    try:
        return {t: db.execute("SELECT * FROM %s ORDER BY 1" % t).fetchall()
                for t in ("findings", "cases", "timeline", "events", "host_notes", "pushes")}
    finally:
        db.close()


def case(cid, **kw):
    return ("cases", {"id": cid, "host": "vps", "opened": 1.0, **kw})


def line(case_id, kind, text, **kw):
    return ("timeline", {"case_id": case_id, "ts": 2.0, "kind": kind, "text": text, **kw})


OLD = [
    case(1, source="event", kind="capture", title="coturn crashed", decided="quiet", finding_id=10,
         close_reason="settled", triage="done"),
    ("findings", {"id": 10, "tool": "firewatcher", "host": "vps", "ident": "event:1", "level": "note",
                  "text": "coturn crashed (kept quiet by gufo)", "case_id": 1}),
    line(1, "kept quiet", "kept quiet by gufo"),
    case(2, source="finding", kind="hog", title="sd-cli at 100% CPU", decided="quiet",
         close_reason="kept quiet by gufo", triage="done"),
    line(2, "closed", "kept quiet by gufo"),
    case(3, source="inbox", kind="note", title="check the prune", decided="digest", close_reason="settled by gufo",
         triage="done"),
    line(3, "closed", "settled by gufo"),
    line(3, "needs Claude Code", "gufo could not settle it: it waits for Claude Code"),
    case(4, source="look", kind="look", title="Daily look: vps", close_reason="gufo off", triage="off"),
    line(4, "closed", "gufo off"),
    line(4, "triage", "gufo answers again: triage requeued"),
    line(4, "no verdict", "gufo off: no gufo_key"),
    line(4, "no verdict", "gufo off"),
    line(4, "no verdict", "gufo unreachable"),
    line(4, "no verdict", "gufo http 503"),
]
NEW = {
    10: "coturn crashed",
    "close": {1: "settled", 2: "kept quiet by {model}", 3: "settled by {model}", 4: "triage off"},
    "lines": ["kept quiet by {model}", "kept quiet by {model}", "settled by {model}",
              "{model} could not settle it: it waits for Claude Code", "triage off",
              "{model} answers again: triage requeued", "triage off: no triage_url or triage_key", "triage off",
              "{model} unreachable", "{model} http 503"],
}


def test_neutral_text_rewrites_the_code_written_strings(tmp_path):
    path = tmp_path / "old.sqlite"
    old_db(path, OLD)
    s = Store(path)
    try:
        assert s.finding(10)["text"] == NEW[10]
        assert {cid: s.case(cid)["close_reason"] for cid in (1, 2, 3, 4)} == NEW["close"]
        assert [r[0] for r in s._query("SELECT text FROM timeline ORDER BY id")] == NEW["lines"]
    finally:
        s.close()


OUTSIDE = [
    ("events", {"id": 1, "ts": 1.0, "client": "vps-firewatcher", "source": "firewatcher", "host": "gpu1",
                "title": "gufo.service failed", "body": "gufo off; kept quiet by gufo"}),
    case(20, source="event", kind="capture", title="gufo.service failed", decided="push", finding_id=21,
         evidence="gufo.service failed\ngufo off", verdict='{"why": ["gufo restarted"]}', triage="done",
         close_reason="settled"),
    ("findings", {"id": 21, "tool": "firewatcher", "host": "gpu1", "ident": "event:1", "level": "note",
                  "text": "gufo.service failed (kept quiet by gufo)", "case_id": 20}),    # decided push, not quiet
    ("findings", {"id": 22, "tool": "gpus", "host": "gpu1", "ident": "llm", "level": "note",
                  "text": "gufo on gpu1: 3 slots busy"}),
    case(23, source="finding", kind="hog", title="x", decided="quiet", finding_id=24, triage="done",
         close_reason="kept quiet by gufo"),
    ("findings", {"id": 24, "tool": "host", "host": "gpu1", "ident": "hog:cpu:x", "level": "note",
                  "text": "x (kept quiet by gufo)", "case_id": 23}),    # a hog: source finding, not event
    line(23, "tool", "kept quiet by gufo"),
    line(23, "verdict", "gufo off"),
    line(23, "opened", "gufo unreachable"),
    line(20, "verdict", "gufo restarted"),
    case(25, source="finding", kind="rule", title="gufo off", decided="push", close_reason="kept quiet by gufo",
         triage="done"),    # not decided quiet: not the code's close reason
    line(25, "closed", "kept quiet by gufo"),
    case(26, source="inbox", kind="note", title="n", decided="digest", close_reason="gufo off", triage="done"),
    line(26, "closed", "gufo off"),
    line(26, "no verdict", "Gufo unreachable"),    # not the code's case
    line(26, "no verdict", "gufoish"),
    ("host_notes", {"host": "gpu1", "text": "gufo off at night; kept quiet by gufo is fine", "updated": 1.0}),
    ("pushes", {"id": 1, "created": 1.0, "kind": "digest", "title": "t", "body": "gufo kept 2 captures quiet",
                "status": "sent"}),    # sent pushes stay as sent
]


def test_neutral_text_leaves_outside_gufo_text_alone(tmp_path):
    path = tmp_path / "outside.sqlite"
    old_db(path, OUTSIDE)
    before = dump(path)
    Store(path).close()
    Store(path).close()
    after = dump(path)
    changed = {t: [r for r in after[t] if r not in before[t]] for t in before}
    # only the hog's close reason (decided quiet) is the code's; its `closed` line was never written, so none moves
    assert changed == {"findings": [], "cases": [tuple(r) for r in after["cases"] if r[0] == 23], "timeline": [],
                       "events": [], "host_notes": [], "pushes": []}
    assert after["findings"] == before["findings"]
    assert dict((r[0], r[11]) for r in after["cases"])[23] == "kept quiet by {model}"


def test_neutral_text_is_idempotent(tmp_path):
    path = tmp_path / "both.sqlite"
    old_db(path, OLD + OUTSIDE)
    Store(path).close()
    once = dump(path)
    Store(path).close()
    assert dump(path) == once


# the cases table as it shipped before the agent columns
PRE_AGENT_CASES = """
CREATE TABLE cases (id INTEGER PRIMARY KEY, host TEXT, source TEXT, kind TEXT, title TEXT, ident TEXT, finding_id INTEGER, event_id INTEGER, evidence TEXT, opened REAL, closed REAL, close_reason TEXT, priority INTEGER, deadline REAL, triage TEXT, tries INTEGER DEFAULT 0, verdict TEXT, decided TEXT, decided_at REAL, push_id INTEGER, always_notify INTEGER DEFAULT 0, urgent INTEGER DEFAULT 0, security INTEGER DEFAULT 0, after TEXT, sender TEXT, needs_claude INTEGER DEFAULT 0, card TEXT, actions TEXT, autofix TEXT);
"""


def test_old_cases_table_gains_agent_push_result(tmp_path):
    db = tmp_path / "old.sqlite"
    old = sqlite3.connect(str(db))
    old.executescript(PRE_AGENT_CASES)
    old.execute("INSERT INTO cases (host, kind, title) VALUES ('hub', 'note', 'kept')")
    old.commit()
    old.close()
    s = Store(db)
    assert s.case(1)["agent_push_result"] == 0
    s.update_case(1, agent_push_result=1)
    assert s.case(1)["agent_push_result"] == 1
    s.close()


def test_old_cases_table_gains_the_agent_columns(tmp_path):
    db = tmp_path / "old.sqlite"
    old = sqlite3.connect(str(db))
    old.executescript(PRE_AGENT_CASES)
    old.execute("INSERT INTO cases (host, kind, title) VALUES ('hub', 'note', 'kept')")
    old.commit()
    old.close()
    s = Store(db)
    c = s.case(1)
    assert c["title"] == "kept"
    assert (c["agent_session"], c["agent_state"], c["agent_continued"], c["agent_held"], c["agent_why"], c["agent_last"],
            c["agent_resume_at"]) == ("", "", 0, None, "", "", None)
    s.update_case(1, agent_session="u", agent_state="running", agent_continued=1, agent_held='{"text":"x"}', agent_why="w",
                  agent_last="ok", agent_resume_at=5.0)
    assert s.case(1)["agent_state"] == "running" and s.case(1)["agent_resume_at"] == 5.0
    s.close()
    Store(tmp_path / "new.sqlite").close()

    def columns(path):
        conn = sqlite3.connect(str(path))
        out = {t: [r[1:] for r in conn.execute("PRAGMA table_info(%s)" % t)] for t in ("cases", "agent_prompts")}
        conn.close()
        return out
    assert columns(db) == columns(tmp_path / "new.sqlite")


def test_lines_after_returns_only_newer(store):
    cid = store.add_case(host="hub", kind="note")
    first = store.add_line(cid, 10, "you", "one")
    second = store.add_line(cid, 20, "claude", "two")
    other = store.add_line(store.add_case(host="hub", kind="note"), 30, "you", "other case")
    third = store.add_line(cid, 40, "you", "three")
    assert other and [ln["text"] for ln in store.lines(cid)] == ["one", "two", "three"]
    assert [ln["text"] for ln in store.lines(cid, after=first)] == ["two", "three"]
    assert [ln["id"] for ln in store.lines(cid, after=second)] == [third]
    assert store.lines(cid, after=third) == []
    assert len(store.lines(cid, after=0)) == 3


def test_lines_after_stays_in_id_order_when_the_clock_stepped_back(store):
    # a poll takes the last line's id as its next `after`, so that id must be the highest it was given
    cid = store.add_case(host="hub", kind="note")
    first = store.add_line(cid, 100, "you", "one")
    store.add_line(cid, 200, "you", "two")
    stepped = store.add_line(cid, 150, "you", "three, the clock stepped back")
    assert [ln["id"] for ln in store.lines(cid, after=first)][-1] == stepped
    assert store.lines(cid, after=stepped) == []
    assert [ln["text"] for ln in store.lines(cid)][-1] == "two"    # the whole list stays in time order


def test_last_line_ts(store):
    cid = store.add_case(host="hub", kind="note")
    assert store.last_line_ts(cid) is None
    store.add_line(cid, 200, "you", "two")
    store.add_line(cid, 150, "you", "one")
    assert store.last_line_ts(cid) == 200


def prompt(store, case_id=1, code="c1", **fields):
    return store.add_prompt(case_id=case_id, kind="tool", tool="Bash", shown="ls", differs=0, code=code, opened=NOW, **fields)


def test_add_prompt_reads_back_open(store):
    pid = prompt(store, description="list", subagent="sub", questions="[]", push_id=7)
    p = store.prompt(pid)
    assert (p["state"], p["case_id"], p["kind"], p["tool"], p["shown"], p["differs"], p["description"], p["subagent"],
            p["questions"], p["code"], p["opened"], p["push_id"]) == (
        "open", 1, "tool", "Bash", "ls", 0, "list", "sub", "[]", "c1", NOW, 7)
    assert (p["answer"], p["who"], p["answered"]) == (None, None, None)
    assert store.prompt_by_code("c1")["id"] == pid
    assert store.prompt(999) is None and store.prompt_by_code("nope") is None
    store.update_prompt(pid, push_id=8, shown="ls -l")
    assert (store.prompt(pid)["push_id"], store.prompt(pid)["shown"]) == (8, "ls -l")
    with pytest.raises(ValueError, match="bogus"):
        store.update_prompt(pid, bogus=1)
    with pytest.raises(ValueError, match="bogus"):
        store.add_prompt(bogus=1)
    with pytest.raises(sqlite3.IntegrityError):
        prompt(store, code="c1")


def test_an_older_database_gains_the_prompts_why_column_and_keeps_its_rows(tmp_path):
    path = tmp_path / "h.sqlite"
    Store(path).close()
    db = sqlite3.connect(str(path))
    db.execute("ALTER TABLE agent_prompts DROP COLUMN why")
    db.execute("INSERT INTO agent_prompts (case_id, kind, tool, shown, differs, description, subagent, code, opened) "
               "VALUES (1, 'tool', 'Bash', 'ls', 0, 'list', '', 'old', 1.0)")
    db.commit()
    db.close()
    s = Store(path)
    old = s.prompt_by_code("old")
    assert (old["shown"], old["description"], old["state"], old["why"]) == ("ls", "list", "open", None)    # not recorded
    new = prompt(s, code="new", why="")    # recorded: Claude Code gave none
    assert s.prompt(new)["why"] == ""
    s.update_prompt(new, why="Path is outside allowed working directories")
    assert s.prompt(new)["why"] == "Path is outside allowed working directories"
    s.close()
    Store(tmp_path / "new.sqlite").close()

    def columns(at):
        conn = sqlite3.connect(str(at))
        out = [r[1:] for r in conn.execute("PRAGMA table_info(agent_prompts)")]
        conn.close()
        return out
    assert columns(path) == columns(tmp_path / "new.sqlite")


def test_open_prompts_lists_the_open_ones(store):
    a = prompt(store, case_id=1, code="a")
    b = prompt(store, case_id=2, code="b")
    c = prompt(store, case_id=1, code="c")
    store.answer_prompt(id=c, state="denied", answer="no", who="page", now=NOW)
    assert [p["id"] for p in store.open_prompts()] == [a, b]
    assert [p["id"] for p in store.open_prompts(1)] == [a]
    assert store.open_prompts(case_id=3) == []


def test_answer_prompt_answers_once(store):
    by_id = prompt(store, code="a")
    row = store.answer_prompt(id=by_id, state="allowed", answer="yes", who="page", now=NOW + 1)
    assert (row["id"], row["state"], row["answer"], row["who"], row["answered"]) == (by_id, "allowed", "yes", "page", NOW + 1)
    assert store.answer_prompt(id=by_id, state="denied", answer="no", who="push", now=NOW + 2) is None
    assert store.answer_prompt(code="a", state="denied", answer="no", who="push", now=NOW + 2) is None
    assert store.prompt(by_id)["state"] == "allowed" and store.prompt(by_id)["answered"] == NOW + 1
    by_code = prompt(store, code="b")
    assert store.answer_prompt(code="b", state="denied", answer="no", who="push", now=NOW + 3)["id"] == by_code
    assert store.answer_prompt(code="b", state="allowed", answer="yes", who="page", now=NOW + 4) is None
    assert store.prompt(by_code)["state"] == "denied"
    assert store.answer_prompt(id=999, state="allowed", answer="", who="page", now=NOW) is None
    assert store.answer_prompt(code="nope", state="allowed", answer="", who="page", now=NOW) is None
    assert store.answer_prompt(state="allowed", answer="", who="page", now=NOW) is None


def test_answer_prompt_has_one_winner_between_threads(store):
    pid = prompt(store)
    wins, start = [], threading.Barrier(8)

    def tap(i):
        start.wait()
        row = store.answer_prompt(id=pid, state="allowed", answer=str(i), who="page", now=NOW)
        if row:
            wins.append(row)
    threads = [threading.Thread(target=tap, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(wins) == 1 and store.prompt(pid)["answer"] == wins[0]["answer"]


def test_void_prompts_leaves_answered_ones(store):
    answered = prompt(store, case_id=1, code="a")
    store.answer_prompt(id=answered, state="allowed", answer="yes", who="page", now=NOW)
    waiting = prompt(store, case_id=1, code="b")
    waiting2 = prompt(store, case_id=1, code="c")
    elsewhere = prompt(store, case_id=2, code="d")
    assert sorted(store.void_prompts(1, NOW + 5)) == [waiting, waiting2]
    assert store.prompt(answered)["state"] == "allowed" and store.prompt(answered)["answered"] == NOW
    assert (store.prompt(waiting)["state"], store.prompt(waiting)["answered"]) == ("void", NOW + 5)
    assert store.prompt(elsewhere)["state"] == "open"
    assert store.void_prompts(1, NOW + 6) == []
    assert store.answer_prompt(id=waiting, state="allowed", answer="late", who="page", now=NOW + 7) is None


def test_agent_cases_includes_closed(store):
    running = store.add_case(host="hub", kind="note", agent_state="running")
    closed = store.add_case(host="hub", kind="note", agent_state="running", closed=NOW)
    limited = store.add_case(host="hub", kind="note", agent_state="limited")
    store.add_case(host="hub", kind="note", agent_state="idle")
    store.add_case(host="hub", kind="note")
    assert [c["id"] for c in store.agent_cases(("running", "limited"))] == [running, closed, limited]
    assert store.agent_cases(()) == []


def test_thin_keeps_open_prompts(store):
    old = NOW - KEEP_30D - 10
    still_open = prompt(store, code="open")
    store.update_prompt(still_open, opened=old)
    old_answer = prompt(store, code="old-answer")
    store.answer_prompt(id=old_answer, state="allowed", answer="yes", who="page", now=old)
    old_void = prompt(store, case_id=2, code="old-void")
    store.void_prompts(2, old)
    fresh = prompt(store, code="fresh")
    store.answer_prompt(id=fresh, state="denied", answer="no", who="page", now=NOW - 10)
    store.thin(NOW)
    assert store.prompt(still_open)["state"] == "open"
    assert store.prompt(fresh)["state"] == "denied"
    assert store.prompt(old_answer) is None and store.prompt(old_void) is None


def test_an_answer_and_a_void_survive_a_reopen(tmp_path):
    s = Store(tmp_path / "h.sqlite")
    answered = prompt(s, case_id=1, code="a")
    voided = prompt(s, case_id=2, code="b")
    assert s.answer_prompt(id=answered, state="allowed", answer="yes", who="page", now=NOW)
    assert s.void_prompts(2, NOW) == [voided]
    s.close()
    s = Store(tmp_path / "h.sqlite")
    assert (s.prompt(answered)["state"], s.prompt(voided)["state"]) == ("allowed", "void")
    s.close()


def test_agent_tools_keep_who_approved_what(tmp_path):
    store = Store(tmp_path / "h.sqlite")
    assert store.agent_tools() == [] and store.agent_tool("b") is None and store.delete_agent_tool("b") is False
    store.set_agent_tool("b", "sha256:1", "page", 100.0, 7, 3)
    store.set_agent_tool("a", "sha256:2", "hk", 90.0, None, None)
    assert store.agent_tool("b") == {"name": "b", "digest": "sha256:1", "who": "page", "at": 100.0, "case_id": 7,
                                     "proposal_id": 3}
    assert [r["name"] for r in store.agent_tools()] == ["a", "b"]
    store.set_agent_tool("b", "sha256:9", "hk", 200.0, 8, 4)    # a new version takes the row's place
    assert store.agent_tool("b")["digest"] == "sha256:9" and len(store.agent_tools()) == 2
    assert store.delete_agent_tool("b") is True and store.agent_tool("b") is None
    store.close()


def test_tool_states(tmp_path):
    store = Store(tmp_path / "h.sqlite")
    assert store.tool_state("b") is None and store.tool_states() == [] and store.clear_tool_off("b") is False
    store.set_tool_off("b", "why", "", "cli", 5.0)
    store.set_tool_off("a", "replaced by c", "c", "page", 6.0)
    store.set_tool_off("d", "replaced by c", "c", "page", 7.0)
    assert store.tool_state("b") == {"name": "b", "off": 1, "why": "why", "replaced_by": "", "who": "cli", "at": 5.0}
    assert [r["name"] for r in store.tool_states()] == ["a", "b", "d"]
    assert store.clear_replaced_by("c") == ["a", "d"] and store.clear_replaced_by("c") == []
    assert store.clear_tool_off("b") is True and store.tool_states() == []
    store.close()


def test_proposals(tmp_path):
    store = Store(tmp_path / "h.sqlite")
    try:
        one = store.add_proposal(name="a", digest="d", state="open", replaces="[]", created=1.0, who="cli", reason="")
        two = store.add_proposal(name="b", digest="e", state="open", replaces="[]", created=2.0, who="cli", reason="")
        assert store.proposal(one)["name"] == "a" and store.proposal(99) is None
        store.update_proposal(one, state="approved", decided=3.0)
        assert [p["id"] for p in store.proposals()] == [one, two]
        assert [p["id"] for p in store.proposals(name="a")] == [one]
        assert [p["id"] for p in store.proposals(state="open")] == [two]
        assert store.proposals(name="a", state="open") == []
        with pytest.raises(ValueError):
            store.update_proposal(one, nope=1)
    finally:
        store.close()


def case_runs(store, tool, case_id):
    return store._query("SELECT count(*) FROM runs WHERE tool=? AND case_id=?", (tool, case_id))[0][0]


def test_a_run_row_names_its_case(store):
    for tool, case in (("web", 7), ("web", 7), ("web", 8), ("web", None), ("other", 7)):
        store.start_run(tool, "hub", False, NOW, case_id=case)
    assert case_runs(store, "web", 7) == 2 and case_runs(store, "web", 8) == 1
    assert case_runs(store, "web", 9) == 0 and case_runs(store, "other", 7) == 1
    run = store.start_run("web", "hub", False, NOW)    # no case: the row says so
    assert store._query("SELECT case_id FROM runs WHERE id=?", (run,))[0][0] is None


def test_old_runs_table_gains_the_case_column(tmp_path):
    db = tmp_path / "history.sqlite"
    old = sqlite3.connect(str(db))
    old.execute("CREATE TABLE runs (id INTEGER PRIMARY KEY, tool TEXT, host TEXT, scheduled INTEGER, started REAL, ended REAL, "
                "exit INTEGER, timed_out INTEGER, unreachable INTEGER, wall_s REAL, cpu_s REAL, maxrss_kb INTEGER, reason TEXT)")
    old.execute("INSERT INTO runs (tool, host, scheduled, started) VALUES ('web', 'hub', 0, 1)")
    old.commit()
    old.close()
    s = Store(db)
    assert case_runs(s, "web", 1) == 0
    s.start_run("web", "hub", False, 2, case_id=1)
    assert case_runs(s, "web", 1) == 1
    s.close()


def _case_runs_plan(store):
    return " ".join(r[3] for r in store._query("EXPLAIN QUERY PLAN SELECT count(*) FROM runs WHERE tool=? AND case_id=?", ("web", 1)))


def test_case_runs_uses_an_index_and_a_database_from_before_it_gains_it(tmp_path):
    db = tmp_path / "history.sqlite"
    s = Store(db)
    s.start_run("web", "hub", False, NOW, case_id=7)
    assert "runs_by_case" in _case_runs_plan(s)
    s._db.execute("DROP INDEX runs_by_case")    # what today's schema left on disk
    s._db.commit()
    s.close()
    s = Store(db)
    assert "runs_by_case" in _case_runs_plan(s) and case_runs(s, "web", 7) == 1
    s.close()


# -- the inventory -----------------------------------------------------------------------------------

DAY = 86400
SSL = ("package", "dpkg", "openssl", "3.5.1", "")
ZLIB = ("package", "dpkg", "zlib", "1.3", "")
TUNNEL = ("binary", "proc", "/usr/local/bin/tunneld", "sha256:aaaaaaaaaaaa", "running")


def test_inventory_changes_take_the_rows_filter(store):
    store.inventory_apply("hub", [SSL, TUNNEL], True, NOW)
    store.inventory_apply("hub", [SSL[:3] + ("3.5.2", ""), TUNNEL[:3] + ("sha256:bbbbbbbbbbbb", "running")], True, NOW + 60)
    assert len(store.inventory_changes("hub", NOW)) == 2
    assert [c["name"] for c in store.inventory_changes("hub", NOW, kinds=("package",))] == ["openssl"]
    assert [c["name"] for c in store.inventory_changes("hub", NOW, words=("TUNNEL", "proc"))] == ["/usr/local/bin/tunneld"]
    assert store.inventory_changes("hub", NOW, kinds=("binary",), words=("openssl",)) == []


def test_a_throwaway_container_is_no_change_and_keeps_its_row(store):
    """One that no unit runs and that doesn't come back once it stops (`--rm`): a new name each time, so its coming and
    going is no news. Its row is still listed."""
    scratch = ("container", "docker", "brave_run", "sha256:aa", "running throwaway")
    wiki = ("container", "docker", "wiki", "sha256:bb", "running")
    store.inventory_apply("hub", [SSL], True, NOW - 60)    # the baseline
    store.inventory_apply("hub", [SSL, scratch, wiki], True, NOW)
    assert changes(store, NOW - 1) == [("new", "wiki", "sha256:bb", None)]
    assert [r["name"] for r in store.inventory_rows("hub", kinds=("container",))["rows"]] == ["brave_run", "wiki"]
    other = scratch[:3] + ("sha256:cc", "running throwaway")
    store.inventory_apply("hub", [SSL, other, wiki], True, NOW + 60)
    assert changes(store, NOW + 1) == []    # nor is a new image of it
    store.inventory_apply("hub", [SSL, wiki], True, NOW + 120)
    assert changes(store, NOW + 61) == []    # nor its going


def inv(store, host="hub"):
    """Every row of the host, open or gone, as the table holds them, oldest first."""
    return store._dicts("SELECT * FROM inventory WHERE host=? ORDER BY id", (host,))


def changes(store, since=0, host="hub"):
    return [(c["change"], c["name"], c["version"], c["was"]) for c in store.inventory_changes(host, since)]


def test_new_row_then_same_row_updates_last_seen(store):
    store.inventory_apply("hub", [SSL], True, NOW)
    store.inventory_apply("hub", [SSL], True, NOW + 60)
    (row,) = inv(store)
    assert (row["kind"], row["source"], row["name"], row["version"]) == SSL[:4]
    assert (row["first_seen"], row["last_seen"], row["gone"]) == (NOW, NOW + 60, None)


def test_version_change_closes_and_opens(store):
    store.inventory_apply("hub", [SSL], True, NOW)
    store.inventory_apply("hub", [SSL[:3] + ("3.5.2", "")], True, NOW + 60)
    old, new = inv(store)
    assert old["gone"] == NOW + 60 and old["version"] == "3.5.1"
    assert new["first_seen"] == NOW + 60 and new["gone"] is None and new["version"] == "3.5.2"
    assert store.inventory_changes("hub", NOW) == [
        {"host": "hub", "kind": "package", "source": "dpkg", "name": "openssl", "change": "changed", "version": "3.5.2",
         "was": "3.5.1", "flags": "", "at": NOW + 60}]


def test_a_version_going_back_opens_a_new_row_while_its_key_is_open(store):
    other = SSL[:3] + ("3.5.2", "")
    for n, row in enumerate((SSL, other, SSL)):
        store.inventory_apply("hub", [row], True, NOW + n)
    assert [(r["version"], r["first_seen"], r["gone"]) for r in inv(store)] == [
        ("3.5.1", NOW, NOW + 1), ("3.5.2", NOW + 1, NOW + 2), ("3.5.1", NOW + 2, None)]
    assert changes(store, NOW) == [("changed", "openssl", "3.5.2", "3.5.1"), ("changed", "openssl", "3.5.1", "3.5.2")]


def test_flags_change_in_place_with_no_history(store):
    store.inventory_apply("hub", [SSL], True, NOW)
    store.inventory_apply("hub", [SSL[:4] + ("running exposed:tcp/443",)], True, NOW + 60)
    (row,) = inv(store)
    assert row["flags"] == "running exposed:tcp/443" and row["first_seen"] == NOW
    assert changes(store, NOW) == []


def test_a_version_back_after_a_gap_is_a_change_from_the_one_it_replaced(store):
    v1, v2 = ("container", "docker", "web", "v1", ""), ("container", "docker", "web", "v2", "")
    for n, rows in enumerate(([v1], [v2], [], [v1])):    # v2 stopped across one sample, then v1 back
        store.inventory_apply("hub", rows, True, NOW + 10 * (n + 1))
    assert changes(store, NOW) == [("changed", "web", "v2", "v1"), ("changed", "web", "v1", "v2")]
    assert [(r["version"], r["gone"]) for r in inv(store)] == [("v1", NOW + 20), ("v2", NOW + 30), ("v1", None)]


def test_a_version_back_after_three_and_a_removal_is_a_change_from_the_last(store):
    v = [("container", "docker", "web", "v%d" % n, "") for n in (1, 2, 3)]
    for n, rows in enumerate(([v[0]], [v[1]], [v[2]], [], [v[0]])):
        store.inventory_apply("hub", rows, True, NOW + 10 * (n + 1))
    assert changes(store, NOW) == [("changed", "web", "v2", "v1"), ("changed", "web", "v3", "v2"),
                                   ("changed", "web", "v1", "v3")]


def test_the_same_version_back_after_a_gap_reopens_its_row(store):
    for n, rows in enumerate(([SSL], [], [SSL])):
        store.inventory_apply("hub", rows, True, NOW + 10 * (n + 1))
    (row,) = inv(store)
    assert row["first_seen"] == NOW + 10 and row["gone"] is None
    assert changes(store, NOW) == []


def test_a_key_twice_in_a_run_keeps_the_highest_version_by_number(store):
    old, new = ("package", "rpm", "kernel-core", "5.14.0-611.5.1.el9_7", ""), ("package", "rpm", "kernel-core",
                                                                              "5.14.0-611.13.1.el9_7", "")
    for rows in ([old, new], [new, old]):
        store.inventory_apply("hub", rows, True, NOW)
    (row,) = inv(store)
    assert row["version"] == "5.14.0-611.13.1.el9_7" and row["gone"] is None


def test_a_doubled_key_whose_versions_tie_by_number_settles_on_the_same_row_in_either_order(store):
    a, b = ("package", "rpm", "x", "1.05", ""), ("package", "rpm", "x", "1.5", "")    # equal as numbers
    seen = []
    for n, rows in enumerate(([a, b], [b, a])):
        store.inventory_apply("hub", rows, True, NOW + 60 * n)
        seen.append([r["version"] for r in inv(store) if r["gone"] is None])
    assert seen[0] == seen[1] and len(inv(store)) == 1    # one row, never closed and reopened


def test_row_missing_from_a_whole_run_goes_gone(store):
    store.inventory_apply("hub", [SSL, ZLIB], True, NOW)
    store.inventory_apply("hub", [SSL], True, NOW + 60)
    assert [(r["name"], r["gone"]) for r in inv(store)] == [("openssl", None), ("zlib", NOW + 60)]
    assert changes(store, NOW) == [("gone", "zlib", "1.3", None)]


def test_a_run_that_is_not_whole_adds_and_updates_and_closes_nothing(store):
    store.inventory_apply("hub", [SSL, ZLIB], True, NOW)
    store.inventory_apply("hub", [SSL[:3] + ("3.5.2", ""), TUNNEL], False, NOW + 60)
    assert {(r["name"], r["version"]) for r in inv(store) if r["gone"] is None} == {
        ("openssl", "3.5.2"), ("zlib", "1.3"), (TUNNEL[2], TUNNEL[3])}


def test_a_run_that_is_not_whole_unites_the_flags_of_a_row_seen_again(store):
    """New exposure shows at once and nothing is dropped; the stale words clear on the next whole run."""
    store.inventory_apply("hub", [TUNNEL[:4] + ("running exposed:tcp/41100",)], True, NOW)
    store.inventory_apply("hub", [TUNNEL[:4] + ("running exposed:tcp/41101",)], False, NOW + 60)
    assert [r["flags"] for r in inv(store)] == ["running exposed:tcp/41100 exposed:tcp/41101"]
    store.inventory_apply("hub", [TUNNEL[:4] + ("",)], False, NOW + 120)    # a silent source brought none: nothing lost
    assert [r["flags"] for r in inv(store)] == ["running exposed:tcp/41100 exposed:tcp/41101"]
    store.inventory_apply("hub", [TUNNEL[:4] + ("running exposed:tcp/41101",)], True, NOW + 180)
    assert [r["flags"] for r in inv(store)] == ["running exposed:tcp/41101"]    # a whole run replaces them


def test_a_run_that_is_not_whole_unites_the_flags_across_a_new_version(store):
    store.inventory_apply("hub", [TUNNEL[:4] + ("running exposed:tcp/41100",)], True, NOW)
    store.inventory_apply("hub", [TUNNEL[:3] + ("sha256:bbbbbbbbbbbb", "running")], False, NOW + 60)
    old, new = inv(store)
    assert old["gone"] == NOW + 60 and new["flags"] == "running exposed:tcp/41100"    # the upgrade did not drop the exposure


def test_a_new_row_in_a_run_that_is_not_whole_takes_what_the_run_gave(store):
    store.inventory_apply("hub", [SSL], True, NOW)
    store.inventory_apply("hub", [SSL, TUNNEL[:4] + ("running exposed:tcp/41100",)], False, NOW + 60)
    assert [r["flags"] for r in inv(store)] == ["", "running exposed:tcp/41100"]


def test_united_flags_stay_within_the_field_limit(store):
    from hkcore.inventory import FIELD_MAX
    first = " ".join("exposed:tcp/%d" % n for n in range(41000, 41022))
    second = " ".join("exposed:tcp/%d" % n for n in range(42000, 42022))
    store.inventory_apply("hub", [TUNNEL[:4] + (first,)], True, NOW)
    store.inventory_apply("hub", [TUNNEL[:4] + (second,)], False, NOW + 60)
    flags = inv(store)[0]["flags"]
    assert len(flags) <= FIELD_MAX and flags.startswith(first) and all(w.startswith("exposed:tcp/4") for w in flags.split())


def test_an_api_row_has_the_named_columns_only(store):
    store.inventory_apply("hub", [SSL], True, NOW)
    (row,) = store.inventory_rows()["rows"]
    assert set(row) == {"host", "kind", "source", "name", "version", "flags", "first_seen", "last_seen"}


def test_each_word_is_folded_once_however_many_rows(store):
    class Counting(str):
        folded = 0

        def casefold(self):
            Counting.folded += 1
            return str.casefold(self)

    store.inventory_apply("hub", [("package", "dpkg", "lib%d" % n, "1", "") for n in range(30)], True, NOW)
    got = store.inventory_rows(words=(Counting("LIB1"),))
    assert got["total"] == 11 and Counting.folded == 1
    Counting.folded = 0
    store.inventory_apply("hub", [("package", "dpkg", "lib%d" % n, "2", "") for n in range(30)], True, NOW + 60)
    assert len(store.inventory_changes("hub", NOW, words=(Counting("LIB1"),))) == 11 and Counting.folded == 1


def test_reads_are_the_last_whole_run_and_the_first(store):
    assert store.inventory_reads(["hub", "vps"]) == {"hub": (None, None), "vps": (None, None)}
    store.inventory_apply("hub", [SSL], False, NOW)    # a run that isn't whole is no read of the host
    assert store.inventory_reads(["hub"]) == {"hub": (None, None)}
    store.inventory_apply("hub", [SSL], True, NOW + 30)
    store.inventory_apply("hub", [], False, NOW + 60)
    assert store.inventory_reads(["hub", "vps"]) == {"hub": (NOW + 30, NOW + 30), "vps": (None, None)}
    store.inventory_apply("hub", [SSL], True, NOW + 90)
    assert store.inventory_reads(["hub"]) == {"hub": (NOW + 90, NOW + 30)}    # the first whole read stays the base


def test_a_reopened_row_on_a_run_that_isnt_whole_keeps_the_flags_it_had(store):
    store.inventory_apply("hub", [SSL[:4] + ("exposed:tcp/443",)], True, NOW)
    store.inventory_apply("hub", [], True, NOW + 60)    # gone
    assert inv(store)[0]["gone"] == NOW + 60
    store.inventory_apply("hub", [SSL[:4] + ("running",)], False, NOW + 120)    # back, from a source that was silent
    (row,) = inv(store)
    assert row["gone"] is None and row["flags"] == "exposed:tcp/443 running"
    store.inventory_apply("hub", [], True, NOW + 180)
    store.inventory_apply("hub", [SSL[:4] + ("running",)], True, NOW + 240)    # a whole run takes the run's own
    assert inv(store)[0]["flags"] == "running"


def test_the_fleet_filter_leaves_a_retired_hosts_rows_alone(store):
    store.inventory_apply("hub", [SSL], True, NOW)
    store.inventory_apply("oldbox", [SSL], True, NOW)
    got = store.inventory_rows(hosts=["hub"])
    assert [r["host"] for r in got["rows"]] == ["hub"] and got["counts"] == {"hub": {"package": 1}} and got["total"] == 1
    assert store.inventory_rows()["total"] == 2    # no filter, no change for a caller that gives none
    store.inventory_apply("hub", [SSL[:3] + ("3.5.2", "")], True, NOW + 60)
    store.inventory_apply("oldbox", [SSL[:3] + ("3.5.2", "")], True, NOW + 60)
    assert [c["host"] for c in store.inventory_changes(None, NOW, hosts=["hub"])] == ["hub"]
    assert len(store.inventory_changes(None, NOW)) == 2


def test_a_key_twice_in_one_run_settles_on_one_version(store):    # several versions of one package, in any order
    two = SSL[:3] + ("3.5.2", "")
    store.inventory_apply("hub", [SSL, two], True, NOW)
    store.inventory_apply("hub", [two, SSL], True, NOW + 60)
    (row,) = inv(store)
    assert row["version"] == "3.5.2" and row["last_seen"] == NOW + 60


def test_binary_is_kept_seven_days_then_goes_and_reopens_within_the_year(store):
    store.inventory_apply("hub", [SSL, TUNNEL], True, NOW)
    store.inventory_apply("hub", [SSL], True, NOW + BINARY_GONE_S - 1)
    assert all(r["gone"] is None for r in inv(store))
    gone_at = NOW + BINARY_GONE_S
    store.inventory_apply("hub", [SSL], True, gone_at)
    assert [r["name"] for r in inv(store) if r["gone"] == gone_at] == [TUNNEL[2]]
    back = gone_at + 300 * DAY
    store.inventory_apply("hub", [SSL, TUNNEL], True, back)
    (row,) = [r for r in inv(store) if r["name"] == TUNNEL[2]]
    assert (row["first_seen"], row["last_seen"], row["gone"]) == (NOW, back, None)
    assert changes(store, gone_at + 1) == []    # not "new" again


def test_a_binary_not_seen_waits_without_its_running_and_exposed_words(store):
    """A stopped program kept for BINARY_GONE_S never reads as running or open on a port (it did: a stopped service read
    "running exposed:tcp/8888" for 7 days)."""
    unit = ("binary", "proc", "studio.service", "sha256:bbbbbbbbbbbb", "running service exposed:tcp/8888 exposed:+2")
    store.inventory_apply("hub", [SSL, TUNNEL, unit], True, NOW)
    store.inventory_apply("hub", [SSL], False, NOW + 60)    # a run that isn't whole says nothing of what stopped
    assert {r["name"]: r["flags"] for r in inv(store)} == {SSL[2]: "", TUNNEL[2]: "running", unit[2]: unit[4]}
    store.inventory_apply("hub", [SSL], True, NOW + 120)
    rows = {r["name"]: r for r in inv(store)}
    assert (rows[TUNNEL[2]]["flags"], rows[unit[2]]["flags"]) == ("", "service")    # what the row is stays
    assert all(rows[n]["gone"] is None and rows[n]["last_seen"] == NOW for n in (TUNNEL[2], unit[2]))
    assert changes(store, NOW) == []    # no history: the row is still there
    store.inventory_apply("hub", [SSL, unit], True, NOW + 180)    # seen again: the run's words come back
    assert {r["name"]: r["flags"] for r in inv(store)}[unit[2]] == unit[4]
    store.inventory_apply("hub", [SSL, unit], True, NOW + BINARY_GONE_S)    # the other one still goes at its time
    assert [(r["name"], r["flags"]) for r in inv(store) if r["gone"] == NOW + BINARY_GONE_S] == [(TUNNEL[2], "")]
    assert [c[:2] for c in changes(store, NOW)] == [("gone", TUNNEL[2])]


def test_a_binary_back_after_a_year_is_a_row_of_its_own(store):
    store.inventory_apply("hub", [SSL, TUNNEL], True, NOW)
    store.inventory_apply("hub", [SSL], True, NOW + BINARY_GONE_S)
    store.inventory_apply("hub", [SSL, TUNNEL], True, NOW + BINARY_GONE_S + INVENTORY_KEEP_S)
    rows = [r for r in inv(store) if r["name"] == TUNNEL[2]]
    assert len(rows) == 2 and rows[1]["first_seen"] == NOW + BINARY_GONE_S + INVENTORY_KEEP_S


def test_a_package_going_and_coming_back_reopens_its_row_and_only_the_same_version(store):
    store.inventory_apply("hub", [SSL, ZLIB], True, NOW)
    store.inventory_apply("hub", [SSL], True, NOW + 60)
    store.inventory_apply("hub", [SSL, ZLIB], True, NOW + 120)
    assert len(inv(store)) == 2 and inv(store)[1]["gone"] is None
    store.inventory_apply("hub", [SSL], True, NOW + 180)
    store.inventory_apply("hub", [SSL, ZLIB[:3] + ("1.4", "")], True, NOW + 240)
    assert [(r["version"], r["gone"]) for r in inv(store)] == [("3.5.1", None), ("1.3", NOW + 180), ("1.4", None)]


def test_first_whole_run_makes_no_new_rows(store):
    store.inventory_apply("hub", [SSL, ZLIB], True, NOW)
    assert store.meta_get("inventory_base:hub") == str(NOW)
    assert changes(store, NOW - DAY) == []
    store.inventory_apply("hub", [SSL, ZLIB], True, NOW + 60)
    assert store.meta_get("inventory_base:hub") == str(NOW)    # the first one stays


def test_rows_from_incomplete_first_runs_are_never_new(store):
    store.inventory_apply("hub", [SSL], False, NOW)
    assert store.meta_get("inventory_base:hub") is None
    assert changes(store, NOW - DAY) == []    # no baseline yet: nothing is new
    store.inventory_apply("hub", [SSL, ZLIB], False, NOW + 60)
    store.inventory_apply("hub", [SSL, ZLIB, TUNNEL], True, NOW + 120)
    assert changes(store, NOW - DAY) == []


def test_a_row_after_the_baseline_is_new(store):
    store.inventory_apply("hub", [SSL], True, NOW)
    store.inventory_apply("hub", [SSL, ZLIB], False, NOW + 60)
    assert store.inventory_changes("hub", NOW) == [
        {"host": "hub", "kind": "package", "source": "dpkg", "name": "zlib", "change": "new", "version": "1.3",
         "was": None, "flags": "", "at": NOW + 60}]
    assert changes(store, NOW + 60) == []    # only what came after `since`


def test_a_key_that_changed_and_then_went_is_gone_once(store):
    store.inventory_apply("hub", [SSL, ZLIB], True, NOW)
    store.inventory_apply("hub", [SSL, ZLIB[:3] + ("1.4", "")], True, NOW + 60)
    store.inventory_apply("hub", [SSL], True, NOW + 120)
    assert changes(store, NOW) == [("changed", "zlib", "1.4", "1.3"), ("gone", "zlib", "1.4", None)]


def test_changes_of_all_hosts_read_each_hosts_own_baseline(store):
    store.inventory_apply("hub", [SSL], True, NOW)
    store.inventory_apply("vps", [SSL], False, NOW)
    store.inventory_apply("hub", [SSL, ZLIB], True, NOW + 60)
    store.inventory_apply("vps", [SSL, ZLIB], False, NOW + 60)
    assert [(c["host"], c["change"], c["name"]) for c in store.inventory_changes(None, NOW)] == [("hub", "new", "zlib")]


def test_hosts_do_not_share_rows(store):
    store.inventory_apply("hub", [SSL], True, NOW)
    store.inventory_apply("vps", [ZLIB], True, NOW)
    assert [r["name"] for r in inv(store, "hub")] == ["openssl"] and inv(store, "hub")[0]["gone"] is None


def test_a_failing_apply_changes_nothing(store):    # R8: one transaction
    store.inventory_apply("hub", [SSL], True, NOW)
    with pytest.raises(UnicodeEncodeError):
        store.inventory_apply("hub", [SSL[:3] + ("3.5.2", ""), ("package", "dpkg", "zz", "\ud800", "")], True, NOW + 60)
    (row,) = inv(store)
    assert row["gone"] is None and row["last_seen"] == NOW


def test_gone_rows_stay_a_year(store):
    store.inventory_apply("hub", [SSL, ZLIB], True, NOW)
    store.inventory_apply("hub", [SSL], True, NOW + 60)
    store.thin(NOW + 60 + 364 * DAY)
    assert len(inv(store)) == 2
    store.thin(NOW + 60 + 366 * DAY)
    assert [r["name"] for r in inv(store)] == ["openssl"]    # an open row stays, however old


def test_a_run_that_is_not_whole_keeps_the_flags_a_row_had(store):
    """A run whose `ss` was silent brings no exposed:* words; the table must not read that as "not exposed"."""
    exposed = SSL[:4] + ("running exposed:tcp/443",)
    store.inventory_apply("hub", [exposed], True, NOW)
    store.inventory_apply("hub", [SSL[:4] + ("running",), ZLIB], False, NOW + 60)
    rows = {r["name"]: r for r in store.inventory_rows(host="hub")["rows"]}
    assert rows[SSL[2]]["flags"] == "running exposed:tcp/443" and rows[SSL[2]]["last_seen"] == NOW + 60
    assert rows[ZLIB[2]]["flags"] == ZLIB[4]    # a new row takes what the run gave
    store.inventory_apply("hub", [SSL[:4] + ("running",)], True, NOW + 120)    # a whole run is believed
    assert {r["name"]: r for r in store.inventory_rows(host="hub")["rows"]}[SSL[2]]["flags"] == "running"


def test_inventory_rows_filters_and_says_when_capped(store):
    store.inventory_apply("hub", [SSL, ZLIB, TUNNEL, ("container", "docker", "web", "sha256:1", "")], True, NOW)
    store.inventory_apply("vps", [SSL, ("unit", "systemd", "OpenSSL-Check.service", "", "active")], True, NOW)
    store.inventory_apply("vps", [SSL], True, NOW + 60)
    counts = {"hub": {"package": 2, "binary": 1, "container": 1}, "vps": {"package": 1}}

    every = store.inventory_rows()
    assert every["total"] == 5 and not every["capped"] and every["counts"] == counts
    assert set(every["rows"][0]) >= {"host", "kind", "source", "name", "version", "flags", "first_seen", "last_seen"}

    assert [r["host"] for r in store.inventory_rows(host="vps")["rows"]] == ["vps"]
    assert store.inventory_rows(host="vps")["counts"] == counts

    kinds = store.inventory_rows(kinds=("binary", "container"))
    assert {r["name"] for r in kinds["rows"]} == {TUNNEL[2], "web"} and kinds["counts"] == counts

    assert [r["host"] for r in store.inventory_rows(words=("OPENSSL",))["rows"]] == ["hub", "vps"]
    assert [r["name"] for r in store.inventory_rows(words=("DOCKER", "we"))["rows"]] == ["web"]    # source, then name
    found = store.inventory_rows(words=("openssl", "nothing"))
    assert found["rows"] == [] and found["total"] == 0 and found["counts"] == counts

    cut = store.inventory_rows(limit=2)
    assert len(cut["rows"]) == 2 and cut["total"] == 5 and cut["capped"]
    assert not store.inventory_rows(limit=5)["capped"]


def idea_row(store, key, host="hub", opened=NOW, closed=None, kind="suggestion"):
    return store.add_case(host=host, source="scout", kind=kind, title=key, ident="idea:" + key, opened=opened, closed=closed,
                          close_reason="dismissed" if closed else None)


def test_a_suggestion_is_found_by_its_key_on_any_host_the_newest_first(store):
    first = idea_row(store, "a", host="vps", closed=NOW)
    second = idea_row(store, "a", host="web1")
    assert store.suggestion_by_key("a")["id"] == second
    assert store.case(first)["idea"] == ""
    assert store.suggestion_by_key("b") is None


def test_suggestions_are_every_idea_row_and_only_those(store):
    a = idea_row(store, "a", closed=NOW)
    b = idea_row(store, "b", opened=NOW + 1, kind="security")
    store.add_case(host="hub", source="ask", kind="ask", title="t", ident="ask:idea:a", opened=NOW)
    store.add_case(host="hub", source="inbox", kind="note", title="t", ident="IDEA:x", opened=NOW)
    assert [c["id"] for c in store.suggestions()] == [b, a]


def test_suggestions_since_keeps_the_open_ones_and_what_opened_since(store):
    idea_row(store, "gone", opened=NOW - 100, closed=NOW - 50)
    waiting = idea_row(store, "waiting", opened=NOW - 100)
    today = idea_row(store, "today", opened=NOW, closed=NOW + 1)
    ended = idea_row(store, "ended", opened=NOW - 100, closed=NOW + 2)    # closed since: the status's day sees it too
    assert sorted(c["id"] for c in store.suggestions(since=NOW)) == [waiting, today, ended]


def test_the_status_poll_never_scans_the_cases_table(store):
    seen = []
    store._db.set_trace_callback(seen.append)
    store.suggestions(since=NOW)
    store._db.set_trace_callback(None)
    [sql] = [q for q in seen if q.lstrip().upper().startswith("SELECT")]
    plan = " ".join(r[3] for r in store._db.execute("EXPLAIN QUERY PLAN " + sql))
    assert "SCAN" not in plan and "cases_by_closed" in plan


def test_thin_keeps_an_idea_row_and_deletes_its_timeline(store):
    old = NOW - 400 * 86400
    kept = idea_row(store, "a", opened=old, closed=old)
    store.add_line(kept, old, "closed", "dismissed")
    other = store.add_case(host="hub", source="ask", kind="ask", title="t", ident=None, opened=old, closed=old)
    store.thin(NOW)
    assert store.case(kept)["close_reason"] == "dismissed" and store.lines(kept) == []
    assert store.case(other) is None    # a row with no ident goes as ever


def test_an_older_database_gains_the_idea_column(tmp_path):
    path = tmp_path / "h.sqlite"
    Store(path).close()
    db = sqlite3.connect(str(path))
    db.execute("ALTER TABLE cases DROP COLUMN idea")
    db.execute("INSERT INTO cases (id, kind) VALUES (1, 'ask')")
    db.commit()
    db.close()
    s = Store(path)
    assert s.case(1)["idea"] == ""
    s.close()


def test_an_older_database_gains_the_agent_reply_column(tmp_path):
    path = tmp_path / "h.sqlite"
    Store(path).close()
    db = sqlite3.connect(str(path))
    db.execute("ALTER TABLE cases DROP COLUMN agent_reply")
    db.execute("INSERT INTO cases (id, kind) VALUES (1, 'scout')")
    db.commit()
    db.close()
    s = Store(path)
    assert s.case(1)["agent_reply"] == 0
    s.update_case(1, agent_reply=1)
    assert s.case(1)["agent_reply"] == 1
    s.close()


def test_an_older_database_gains_the_listed_column(tmp_path):
    path = tmp_path / "h.sqlite"
    Store(path).close()
    db = sqlite3.connect(str(path))
    db.execute("ALTER TABLE cases DROP COLUMN listed")
    db.execute("INSERT INTO cases (id, kind) VALUES (1, 'security')")
    db.commit()
    db.close()
    s = Store(path)
    assert s.case(1)["listed"] is None    # not known, apart from the empty list
    s.update_case(1, listed='["k"]')
    assert s.case(1)["listed"] == '["k"]'
    s.close()


def test_an_older_housekeepd_reads_and_writes_a_case_past_the_listed_column(tmp_path):
    """The way back: an older build names its columns and doesn't know this one, so its writes leave it as it was."""
    path = tmp_path / "h.sqlite"
    s = Store(path)
    cid = s.add_case(host="hub", source="finding", kind="security", title="2 CVEs", evidence="old", listed='["k"]')
    s.close()
    db = sqlite3.connect(str(path))
    db.row_factory = sqlite3.Row
    db.execute("UPDATE cases SET title='3 CVEs', evidence='new' WHERE id=?", (cid,))
    db.execute("INSERT INTO cases (host, source, kind, title) VALUES ('hub', 'finding', 'security', 'its own')")
    db.commit()
    assert dict(db.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone())["evidence"] == "new"
    db.close()
    s = Store(path)
    assert s.case(cid)["listed"] == '["k"]' and s.case(cid)["title"] == "3 CVEs" and s.case(cid + 1)["listed"] is None
    s.close()


def test_an_older_database_gains_the_agent_asked_at_column(tmp_path):
    path = tmp_path / "h.sqlite"
    Store(path).close()
    db = sqlite3.connect(str(path))
    db.execute("ALTER TABLE cases DROP COLUMN agent_asked_at")
    db.execute("INSERT INTO cases (id, kind, agent_state) VALUES (1, 'ask', 'running')")
    db.commit()
    db.close()
    s = Store(path)
    assert s.case(1)["agent_asked_at"] is None    # a turn from before it is nobody's, as it was after a restart then
    s.update_case(1, agent_asked_at=NOW)
    assert s.case(1)["agent_asked_at"] == NOW
    s.close()


def test_an_older_housekeepd_reads_and_writes_a_case_past_the_agent_asked_at_column(tmp_path):
    """The way back: an older build names its columns and doesn't know this one, so it opens the store and ends the turn."""
    path = tmp_path / "h.sqlite"
    s = Store(path)
    cid = s.add_case(host="hub", source="ask", kind="ask", title="t", agent_state="running", agent_asked_at=NOW)
    s.close()
    db = sqlite3.connect(str(path))
    db.row_factory = sqlite3.Row
    db.execute("UPDATE cases SET agent_state='idle', agent_last='ok', agent_push_result=0 WHERE id=?", (cid,))
    db.execute("INSERT INTO cases (host, source, kind, title) VALUES ('hub', 'ask', 'ask', 'its own')")
    db.commit()
    assert dict(db.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone())["agent_state"] == "idle"
    db.close()
    s = Store(path)
    assert s.case(cid)["agent_state"] == "idle" and s.case(cid + 1)["agent_asked_at"] is None
    s.close()


def test_a_question_that_rang_unanswered(store):
    cid = store.add_case(host="hub", source="ask", kind="ask", title="t")

    def prompt(opened, state="void", push="sent", case_id=cid):
        """One open from `opened` to 5 s later, its push row saying `push`; None: never pushed; "pruned": the row is gone."""
        push_id = 999_999 if push == "pruned" else None
        if push not in (None, "pruned"):
            push_id = store.queue_push("prompt", "t", "b", 4, opened, case_id=case_id)
            store.update_push(push_id, status=push)
        store.add_prompt(case_id=case_id, kind="question", tool="AskUserQuestion", shown="", code=str(opened), opened=opened,
                         state=state, push_id=push_id, answered=None if state == "open" else opened + 5)
    prompt(NOW + 1, push=None)    # cut before it rang
    prompt(NOW + 2, state="open")    # it waits
    prompt(NOW + 3, case_id=cid + 1)    # another case's
    for n, status in enumerate(("queued", "cancelled", "refused", "failed", "disabled")):    # none of these rang
        prompt(NOW + 4 + n / 10, push=status)
    assert store.rang_unanswered(cid, 0) is False
    prompt(NOW + 10)
    prompt(NOW + 11, state="allowed", case_id=cid + 1)    # an answer on another case says nothing of this one
    assert store.rang_unanswered(cid, 0) is True
    assert store.rang_unanswered(cid, NOW + 12) is True    # it ended in this turn, however long before it was asked
    assert store.rang_unanswered(cid, NOW + 15) is True
    assert store.rang_unanswered(cid, NOW + 16) is False    # it ended before: an earlier turn's
    prompt(NOW + 20, state="denied")
    assert store.rang_unanswered(cid, 0) is False    # they have answered since
    prompt(NOW + 30, push="pruned")
    assert store.rang_unanswered(cid, 0) is True


# -- a group's members -----------------------------------------------------------------------------------------------

def test_set_group_takes_and_clears_members(store):
    for key, state in (("a", "seen"), ("b", "seen"), ("c", "expected"), ("d", "seen")):
        store.set_item("cve", "hub", key, state, key, NOW)
    store.set_group("cve", "hub", "g", ["b", "a", "c", "d"], True)
    assert [i["key"] for i in store.group_items("cve", "hub", "g")] == ["a", "b", "c", "d"]
    store.set_group("cve", "hub", "g", ["a"], False)    # not whole: nobody leaves
    assert len(store.group_items("cve", "hub", "g")) == 4
    store.set_group("cve", "hub", "g", ["a"], True)    # whole: a seen member not named leaves, an expected one stays
    assert [i["key"] for i in store.group_items("cve", "hub", "g")] == ["a", "c"]
    assert store.item("cve", "hub", "b")["grp"] == "" and store.group_items("cve", "hub", "") == []


def test_grp_is_added_to_an_old_database(tmp_path):
    path = tmp_path / "old.sqlite"
    db = sqlite3.connect(str(path))
    db.execute("CREATE TABLE items (tool TEXT, host TEXT, key TEXT, state TEXT, first_seen REAL, text TEXT, changed REAL, "
               "PRIMARY KEY (tool, host, key)) WITHOUT ROWID")
    db.execute("INSERT INTO items VALUES ('cve', 'hub', 'a', 'seen', 1, 'text', 1)")
    db.commit()
    db.close()
    s = Store(path)
    assert s.item("cve", "hub", "a")["grp"] == ""
    s.close()


def test_an_older_database_gains_the_indexes_the_per_finding_lookups_use(tmp_path):
    names = {"cases_by_ident", "cases_by_finding", "fix_codes_by_case", "items_by_group"}
    db = tmp_path / "history.sqlite"
    s = Store(db)
    for name in names:
        s._db.execute("DROP INDEX %s" % name)    # what the schema before them left on disk
    s._db.commit()
    s.close()
    s = Store(db)
    assert names <= {r[0] for r in s._query("SELECT name FROM sqlite_master WHERE type='index'")}
    s.close()


def test_set_item_keeps_grp(store):
    store.set_item("cve", "hub", "a", "seen", "text", NOW)
    store.set_group("cve", "hub", "g", ["a"], True)
    store.set_item("cve", "hub", "a", "expected", "text", NOW + 1)
    assert store.item("cve", "hub", "a")["grp"] == "g"


def test_thin_keeps_a_closed_finding_an_open_case_reads(store):
    old = NOW - KEEP_30D - 10
    kept = finding(store, "a", old)
    store.close_finding(kept, old + 5, off="noisy")
    case = store.add_case(host="hub", source="finding", kind="security", ident="t/a", finding_id=kept, opened=old)
    gone = finding(store, "b", old)
    store.close_finding(gone, old + 5)
    store.add_case(host="hub", source="finding", kind="security", ident="t/b", finding_id=gone, opened=old, closed=old + 6)
    store.add_case(host="hub", source="note", kind="note", ident="t/c", opened=old)    # open, with no finding at all
    store.thin(NOW)
    assert store.finding(kept) is not None and store.finding(gone) is None
    store.update_case(case, closed=NOW)
    store.thin(NOW + 1)
    assert store.finding(kept) is None    # it goes with the case it stayed for


def test_an_inventory_read_gives_every_row_by_default(store):
    """No default cap (2026-11-07): the old 2,000 already cut a real host's rows. 3,000 rows come back
    whole and uncut; a reader that wants fewer still asks, and is told it was cut."""
    rows = [("package", "dpkg", "pkg-%04d" % n, "1.%d" % n, "") for n in range(3000)]
    store.inventory_apply("hub", rows, True, NOW)
    got = store.inventory_rows()
    assert (len(got["rows"]), got["total"], got["capped"]) == (3000, 3000, False)
    cut = store.inventory_rows(limit=2000)
    assert (len(cut["rows"]), cut["total"], cut["capped"]) == (2000, 3000, True)

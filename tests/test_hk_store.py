import sqlite3
import threading

import pytest

from hkcore.runner import RunResult
from hkcore.store import BUCKET_S, KEEP_30D, RAW_KEEP_S, ROLLUP_KEEP_S, RUNS_KEEP_S, Store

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
    assert store.metric_names("hub", "host.disk_pct.") == ["host.disk_pct.mnt_a", "host.disk_pct.old",
                                                           "host.disk_pct.root"]
    assert store.metric_names("hub", "host.disk_") == ["host.disk_pct.mnt_a", "host.disk_pct.old",
                                                       "host.disk_pct.root", "host.disk_pctX"]
    assert store.metric_names("hub", "host.%") == [] and store.metric_names("nohost", "") == []
    assert store.metric_names("vps", "") == ["host.disk_pct.other"]
    store.add_samples("odd", "hub", {"\U0010ffff": 1, "\U0010ffffz": 2, "\ud7ffa": 3}, NOW)
    store.add_samples("odd\ud7fe", "hub", {"b": 4}, NOW)
    assert store.metric_names("hub", "odd.\U0010ffff") == ["odd.\U0010ffff", "odd.\U0010ffffz"]
    assert store.metric_names("hub", "odd.\ud7ff") == ["odd.\ud7ffa"]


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

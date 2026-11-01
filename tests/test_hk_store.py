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


def result(tool="restic", host="hub", started=1000.0, wall=2.0, exit=0, timed_out=False, unreachable=False,
           cpu_s=0.5, maxrss_kb=1000, reason=None):
    return RunResult(tool, host, started, started + wall, exit, timed_out, unreachable, "out", False, "",
                     cpu_s, maxrss_kb, reason)


def test_samples_roundtrip_with_host_column(store):
    store.add_samples("host", "router", {"cpu_pct": 5}, 1000)
    store.add_samples("host", "vps", {"cpu_pct": 9}, 1000)
    assert store.history("host.cpu_pct", "router", 0, 2000) == [(1000, 5, 5, 5)]
    assert store.metric_hosts("host.cpu_pct") == ["vps", "router"]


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


def test_thin_folds_old_raw_into_5_minute_buckets(store):
    old_samples(store, NOW)
    store.thin(NOW)
    rows = store.history("power.pack_v", "hub", 0, NOW)
    assert len(rows) == 2
    assert rows[0][1:] == (1, 3.0, 5)          # bucket 0: values 1..5
    assert rows[1][1:] == (6, 8.0, 10)
    assert rows[1][0] - rows[0][0] == BUCKET_S
    assert store.history_raw_count() == 0


def test_thin_keeps_recent_raw(store):
    store.add_samples("power", "hub", {"pack_v": 3}, NOW - 86400)
    store.thin(NOW)
    assert store.history_raw_count() == 1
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
    f_old = store.upsert_finding("t", "h", "a", key="k", level="warn", text="x", now=old)
    store.close_finding(f_old, old + 5)
    f_closed_new = store.upsert_finding("t", "h", "b", key="k", level="warn", text="x", now=NOW - 100)
    store.close_finding(f_closed_new, NOW - 50)
    f_open_old = store.upsert_finding("t", "h", "c", key="k", level="warn", text="x", now=old)
    store.thin(NOW)
    assert [e["title"] for e in store.events(0)] == ["new"]
    assert [p["title"] for p in store.due_pushes(NOW)] == ["new"]
    assert sorted(f["ident"] for f in store.open_findings()) == ["c"]
    assert store.run_count() == 1 and r_new > r_old
    assert store.finding_count() == 2        # the open old one and the recently closed one stay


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
    a = store.upsert_finding("disk", "hub", "/", key="disk", level="warn", text="90 %", now=100.0)
    b = store.upsert_finding("disk", "hub", "/", key="disk", level="fail", text="96 %", now=160.0,
                             seen_streak=2)
    assert a == b
    [f] = store.open_findings()
    assert (f["level"], f["text"], f["first_seen"], f["last_seen"], f["seen_streak"]) == ("fail", "96 %", 100.0, 160.0, 2)
    assert f["pushed"] == 0 and f["closed"] is None
    store.set_pushed(a, 1)
    store.upsert_finding("disk", "hub", "/", key="disk", level="fail", text="97 %", now=220.0)
    assert store.open_findings()[0]["pushed"] == 1          # the engine's push flag survives an update


def test_closed_finding_lets_the_same_ident_open_again(store):
    a = store.upsert_finding("disk", "hub", "/", key="disk", level="warn", text="90 %", now=100.0)
    store.close_finding(a, 200.0)
    assert store.open_findings() == []
    b = store.upsert_finding("disk", "hub", "/", key="disk", level="warn", text="91 %", now=300.0)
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
    assert s.run_count() == 1 and rid == 1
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
    assert store.history_raw_count() == 1600

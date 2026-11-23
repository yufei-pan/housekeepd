"""The disk-trend detector (housekeepd/tools/disk-trend/run), against a fake API and a real one."""
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit

import pytest

from hk_testlib import HK, FakeEngine, load_run
from hkcore import blocks, web
from hkcore.config import Config
from hkcore.toolspec import parse_duration

mod = load_run("disk-trend")
NOW = 1793600000.0


def series(start_pct, per_h, hours=6.0, step_min=10, newest_age=60):
    """(ts, min, avg, max) points from `hours` ago until newest_age seconds ago, rising per_h points an hour."""
    pts, t = [], NOW - newest_age - hours * 3600
    while t <= NOW - newest_age + 1e-6:
        v = start_pct + per_h * (t - (NOW - newest_age - hours * 3600)) / 3600.0
        pts.append([t, v, v, v])
        t += step_min * 60
    return pts


class Api:
    def __init__(self, metrics, down=False, card_age=60):
        """`card_age`: seconds since the host card's `host.cpu_pct` last sample; None for no sample at all."""
        self.metrics, self.down, self.paths, self.failing, self.card_age = metrics, down, [], (), card_age

    def __call__(self, path):
        self.paths.append(path)
        if self.down:
            return 0, None
        if any(bad in path for bad in self.failing):
            return 0, None
        u = urlsplit(path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/api/metrics":
            assert q["host"] == "hub" and q["prefix"] == "host.disk_pct."
            # `since` as the daemon reads it: only the names with a sample in the last that long
            since = NOW - parse_duration(q["since"])
            return 200, {"host": "hub", "metrics": sorted(m for m, pts in self.metrics.items()
                                                          if any(p[0] >= since for p in pts))}
        assert u.path == "/api/history" and q["host"] == "hub"
        if q["metric"] == "host.cpu_pct":    # the host card's own heartbeat
            assert q["since"] == "1h"
            return 200, {"metric": q["metric"], "host": "hub",
                         "points": [] if self.card_age is None else [[NOW - self.card_age, 5, 5, 5]]}
        assert q["since"] == "6h"
        return 200, {"metric": q["metric"], "host": "hub", "points": self.metrics[q["metric"]]}


def go(api, argv=()):
    out = io.StringIO()
    rc = mod.main(list(argv), get=api, out=out, now=NOW, host="hub")
    return rc, out.getvalue(), blocks.parse(out.getvalue())


def test_disk_trend_fail_under_3h_warn_under_24h_quiet_otherwise():
    api = Api({"host.disk_pct.root": series(80, 2.0),             # 92% now, +2/h: 4 h left -> warn
               "host.disk_pct.srv_fast": series(85, 2.0),       # 97%, 1.5 h -> fail
               "host.disk_pct.srv_bulk": series(70, 0.5),        # 73%: under 80, quiet
               "host.disk_pct.mnt_big": series(85, 0.2),          # 86.2%, 69 h: quiet
               "host.disk_pct.mnt_fall": series(95, -1.0)})       # shrinking: quiet
    rc, text, p = go(api, ["--detail"])
    assert rc == 0, text
    by_key = {f.key: f for f in p.findings}
    assert set(by_key) == {"disk-fast:root", "disk-fast:srv_fast"}
    root, opt = by_key["disk-fast:root"], by_key["disk-fast:srv_fast"]
    assert (root.level, root.kind) == ("warn", "detector")
    assert root.text == "/ fills in about 4.0 h (92% now, +2.0 points/h over 6 h)"
    assert (opt.level, opt.kind) == ("fail", "")
    assert opt.text.startswith("srv_fast fills in about 1.5 h (97% now, +2.0 points/h")
    assert "```status detector" in text and "| srv_bulk | 73% |" in text
    assert text.startswith("5 filesystems, 2 filling fast")
    # the 3 h and 24 h edges: 3.0 h is a warn, 24 h is a warn, just over 24 h is quiet
    edge = lambda start, per_h: {f.key: f.level for f in go(Api({"host.disk_pct.root": series(start, per_h)}))[2].findings}
    assert edge(82 - 2 * 6, 2.0) == {"disk-fast:root": "warn"}    # 82% now, 18/2 = 9 h
    assert edge(94 - 6 * 2, 2.0) == {"disk-fast:root": "warn"}        # 94%, 3.0 h
    assert edge(80 - 6 * (20 / 24.0), 20 / 24.0) == {"disk-fast:root": "warn"}    # 80%, 24 h
    assert edge(80 - 6 * 0.8, 0.8) == {}                             # 80%, 25 h


def test_disk_trend_the_level_is_judged_on_the_hours_the_text_shows():
    """2.97 h reads "about 3.0 h": it must not be a fail beside a text that says 3.0, and just over 24.0 h that rounds
    to it is a warn like the text; the same slope noise (Python before 3.12 sums floats without compensation) decides
    nothing."""
    def one(hours, end=94.0):
        per_h = (100.0 - end) / hours
        f = go(Api({"host.disk_pct.root": series(end - 6 * per_h, per_h)}))[2].findings
        return [(x.level, x.text.split(" (")[0]) for x in f]
    assert one(2.97) == [("warn", "/ fills in about 3.0 h")]
    assert one(2.94) == [("fail", "/ fills in about 2.9 h")]
    assert one(24.03) == [("warn", "/ fills in about 24.0 h")]
    assert one(24.06) == []


def test_disk_trend_stale_or_short_history_is_incomplete():
    # the API does not answer
    rc, text, p = go(Api({}, down=True))
    assert rc == 3 and p.findings == []
    # the host card is silent for 16 min: no findings, even for a disk about to fill
    rc, text, p = go(Api({"host.disk_pct.root": series(85, 2.0, newest_age=16 * 60)}, card_age=16 * 60))
    assert rc == 3 and p.findings == [] and "15 min" in text
    # the card could not be read: the API did not answer for it
    api = Api({"host.disk_pct.root": series(85, 2.0)})
    api.failing = ("metric=host.cpu_pct",)
    rc, text, p = go(api)
    assert rc == 3 and p.findings == [] and "did not answer" in text
    # a live disk with under 4 h of samples cannot be judged; the others still are
    rc, text, p = go(Api({"host.disk_pct.root": series(85, 2.0, hours=3.5),
                          "host.disk_pct.mnt_a": series(85, 2.0)}))
    assert rc == 3 and [f.key for f in p.findings] == ["disk-fast:mnt_a"]
    # a filesystem under 80% whose samples stopped while the host reports others is gone: skipped, the run is whole
    rc, text, p = go(Api({"host.disk_pct.root": series(50, 0.0), "host.disk_pct.mnt_old": series(50, 2.0, newest_age=3 * 3600, hours=2)}))
    assert rc == 0 and p.findings == []
    # no disk metrics at all: nothing to judge, whole
    assert go(Api({}))[0] == 0


def test_disk_trend_a_young_mount_under_80_percent_does_not_make_the_run_incomplete():
    # a throwaway mount 2 h old at 40% could make no finding at any slope: the run is whole
    rc, text, p = go(Api({"host.disk_pct.root": series(50, 0.1), "host.disk_pct.mnt_tmp": series(40, 5.0, hours=2.0)}))
    assert rc == 0 and p.findings == [] and "history yet" not in text
    # one at 80% or more cannot be judged yet, so the run is incomplete and says why
    rc, text, p = go(Api({"host.disk_pct.root": series(50, 0.1), "host.disk_pct.mnt_tmp": series(85, 0.0, hours=2.0)}))
    assert rc == 3 and p.findings == [] and "80% full or more has under 4 h" in text


def test_disk_trend_a_host_whose_card_stopped_is_unknown_not_clear():
    # the card stopped 7 h ago (say the root disk filled and the host tool could not run): nothing in the 6 h window,
    # which is no proof that no disk is filling, so the run is incomplete and nothing closes
    rc, text, p = go(Api({"host.disk_pct.root": []}, card_age=7 * 3600))
    assert rc == 3 and p.findings == [] and "no host card sample" in text
    rc, text, p = go(Api({"host.disk_pct.root": []}, card_age=None))
    assert rc == 3 and p.findings == []


def test_disk_trend_a_reporting_card_with_no_disk_sample_has_nothing_to_trend():
    # a read-only root is never sampled, or once a day: with the card reporting there is nothing to trend
    for age_h in (0.1, 3, 5.9):
        noon = [[NOW - age_h * 3600, 46.7, 46.7, 46.7]]
        rc, text, p = go(Api({"host.disk_pct.root": noon, "host.disk_pct.boot": noon}))
        assert rc == 0 and p.findings == [], age_h
    assert go(Api({"host.disk_pct.root": []}))[0] == 0    # a lingering metric name with no sample in 6 h
    # a filesystem under 80% whose samples stopped 20 min ago while the card reports is gone, not a silent host
    assert go(Api({"host.disk_pct.root": series(60, 1.0, newest_age=20 * 60)}))[0] == 0


def test_disk_trend_a_full_filesystem_that_drops_off_a_reporting_card_is_unknown_not_resolved():
    """The host tool leaves a mount out of the card when it is read-only with no stop in the mount table, or when
    statvfs fails, so a filesystem that filled can go silent while the card reports: nothing may close for it."""
    filling = {"host.disk_pct.root": series(50, 0.1), "host.disk_pct.srv_data": series(78, 3.0)}
    rc, text, p = go(Api(filling))
    assert rc == 0 and [(f.level, f.key) for f in p.findings] == [("fail", "disk-fast:srv_data")]
    # its samples stop 20 min ago at 96%: no finding to keep open, but the run is incomplete, so nothing closes
    gone = dict(filling, **{"host.disk_pct.srv_data": series(78, 3.0, newest_age=20 * 60)})
    rc, text, p = go(Api(gone))
    assert rc == 3 and p.findings == []
    assert "srv_data stopped reporting at 96% full, so its trend is unknown" in text and "history yet" not in text
    # as the only filesystem too
    rc, text, p = go(Api({"host.disk_pct.srv_data": series(78, 3.0, newest_age=20 * 60)}))
    assert rc == 3 and "stopped reporting at 96% full" in text
    # silent at exactly 80% is unknown; silent just under is gone
    assert go(Api({"host.disk_pct.root": series(80, 0.0, newest_age=20 * 60)}))[0] == 3
    assert go(Api({"host.disk_pct.root": series(79.9, 0.0, newest_age=20 * 60)}))[0] == 0
    # a read-only root sampled once a day at 46% (and a boot partition) stays whole
    noon = [[NOW - 3 * 3600, 46.7, 46.7, 46.7]]
    assert go(Api({"host.disk_pct.root": noon, "host.disk_pct.boot": noon}))[0] == 0
    # its samples leave the 6 h window: nothing left to judge
    assert go(Api({"host.disk_pct.srv_data": []}))[0] == 0


def test_disk_trend_names_the_slug_as_the_host_card_stores_it():
    p = go(Api({"host.disk_pct.srv_store_data_d1": series(85, 2.0), "host.disk_pct.root": series(85, 2.0)}))[2]
    texts = sorted(f.text for f in p.findings)
    assert texts[0].startswith("/ fills in about") and texts[1].startswith("srv_store_data_d1 fills in about")


def test_disk_trend_one_unreadable_history_still_judges_the_others():
    api = Api({"host.disk_pct.root": series(85, 2.0), "host.disk_pct.mnt_a": series(85, 2.0)})
    api.failing = ("metric=host.disk_pct.mnt_a",)
    rc, text, p = go(api)
    assert rc == 3 and [f.key for f in p.findings] == ["disk-fast:root"] and "mnt_a could not be read" in text
    api.failing = ("/api/history",)    # no history read at all: as if the API did not answer
    rc, text, p = go(api)
    assert rc == 3 and p.findings == [] and "did not answer" in text


def test_disk_trend_asks_for_the_history_of_the_names_in_its_window_only():
    """A host with many throwaway mounts keeps a metric name for each for a year: one history request each was about
    9,300 an hour."""
    gone = {"host.disk_pct.tmp_%d" % i: [[NOW - 86400 - i, 40, 40, 40]] for i in range(1000)}    # one sample, a day ago
    api = Api({**gone, "host.disk_pct.root": series(80, 2.0), "host.disk_pct.srv": series(50, 0.1)})
    rc, text, p = go(api)
    assert rc == 0 and [(f.level, f.key) for f in p.findings] == [("warn", "disk-fast:root")]
    assert text.startswith("2 filesystems, 1 filling fast")
    asked = [urlsplit(path) for path in api.paths]
    assert [u.path for u in asked].count("/api/metrics") == 1
    assert parse_qs([u for u in asked if u.path == "/api/metrics"][0].query)["since"] == ["21600s"]    # WINDOW_S
    history = sorted(parse_qs(u.query)["metric"][0] for u in asked if u.path == "/api/history")
    assert history == ["host.cpu_pct", "host.disk_pct.root", "host.disk_pct.srv"]    # the card check and the 2 live ones


# -- against a real API ---------------------------------------------------------------------------------------

@pytest.fixture
def base():
    d = Path(tempfile.mkdtemp(prefix="hkd-", dir="/tmp"))    # unix socket paths are limited to 108 bytes
    try:
        yield d
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_disk_trend_against_a_real_api(base):
    engine = FakeEngine()
    now = time.time()
    pts = [[now - 6 * 3600 + i * 600, 0, 80 + i * 2 / 6.0, 0] for i in range(37)]    # up to 92%, +2 points/h
    engine.metric_names_result = {"hub": ["host.disk_pct.root", "host.cpu_pct"]}
    engine.history_result = {("host.disk_pct.root", "hub"): pts, ("host.cpu_pct", "hub"): [[now - 30, 4, 5, 6]]}
    c = Config(socket=base / "run" / "web.sock", cli_token=base / "cli.token", web_dir=base / "web", out_dir=base / "out",
               tools_dirs=(HK / "tools",), events_listen=None, timezone="UTC", ntfy_url="https://ntfy/hk")
    c.cli_token.write_text("tok")
    servers = web.make_servers(engine, c)
    for s in servers:
        threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    try:
        env = dict(os.environ, HK_SOCKET=str(c.socket), HK_TOKEN_FILE=str(c.cli_token), HK_HOST="hub",
                   PYTHONPATH=str(HK / "tools" / "_lib"))
        r = subprocess.run([str(HK / "tools" / "disk-trend" / "run")], capture_output=True, text=True, env=env, timeout=30)
        assert r.returncode == 0, r.stderr + r.stdout
        assert [(f.level, f.key, f.kind) for f in blocks.parse(r.stdout).findings] == [("warn", "disk-fast:root", "detector")]
        env["HK_SOCKET"] = str(base / "nothing.sock")
        r = subprocess.run([str(HK / "tools" / "disk-trend" / "run")], capture_output=True, text=True, env=env, timeout=30)
        assert r.returncode == 3 and blocks.parse(r.stdout).findings == []
    finally:
        for s in servers:
            s.shutdown()
            s.server_close()


def test_disk_trend_against_a_real_api_asks_only_for_recent_names(base):
    engine = FakeEngine()
    now = time.time()
    pts = [[now - 6 * 3600 + i * 600, 0, 80 + i * 2 / 6.0, 0] for i in range(37)]
    engine.metric_names_result = {"hub": {"host.disk_pct.root": now - 30, "host.disk_pct.tmp_old": now - 86400,
                                          "host.cpu_pct": now - 30}}
    engine.history_result = {("host.disk_pct.root", "hub"): pts, ("host.cpu_pct", "hub"): [[now - 30, 4, 5, 6]]}
    c = Config(socket=base / "run" / "web.sock", cli_token=base / "cli.token", web_dir=base / "web", out_dir=base / "out",
               tools_dirs=(HK / "tools",), events_listen=None, timezone="UTC", ntfy_url="https://ntfy/hk")
    c.cli_token.write_text("tok")
    servers = web.make_servers(engine, c)
    for s in servers:
        threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    try:
        env = dict(os.environ, HK_SOCKET=str(c.socket), HK_TOKEN_FILE=str(c.cli_token), HK_HOST="hub",
                   PYTHONPATH=str(HK / "tools" / "_lib"))
        r = subprocess.run([str(HK / "tools" / "disk-trend" / "run")], capture_output=True, text=True, env=env, timeout=30)
        assert r.returncode == 0, r.stderr + r.stdout
        assert [(f.level, f.key) for f in blocks.parse(r.stdout).findings] == [("warn", "disk-fast:root")]
        assert [call[1] for call in engine.calls if call[0] == "history"] == ["host.disk_pct.root", "host.cpu_pct"]
        [names] = [call for call in engine.calls if call[0] == "metric_names"]
        assert names[1:3] == ("hub", "host.disk_pct.") and abs(names[3] - (now - 6 * 3600)) < 60
    finally:
        for s in servers:
            s.shutdown()
            s.server_close()

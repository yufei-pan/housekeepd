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
    def __init__(self, metrics, down=False):
        self.metrics, self.down, self.paths, self.failing = metrics, down, [], ()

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
            return 200, {"host": "hub", "metrics": sorted(self.metrics)}
        assert u.path == "/api/history" and q["since"] == "6h" and q["host"] == "hub"
        return 200, {"metric": q["metric"], "host": "hub", "points": self.metrics[q["metric"]]}


def go(api, argv=()):
    out = io.StringIO()
    rc = mod.main(list(argv), get=api, out=out, now=NOW, host="hub")
    return rc, out.getvalue(), blocks.parse(out.getvalue())


def test_disk_trend_fail_under_3h_warn_under_24h_quiet_otherwise():
    api = Api({"host.disk_pct.root": series(80, 2.0),             # 92% now, +2/h: 4 h left -> warn
               "host.disk_pct.mnt_fast": series(85, 2.0),       # 97%, 1.5 h -> fail
               "host.disk_pct.mnt_bulk": series(70, 0.5),        # 73%: under 80, quiet
               "host.disk_pct.mnt_big": series(85, 0.2),          # 86.2%, 69 h: quiet
               "host.disk_pct.mnt_fall": series(95, -1.0)})       # shrinking: quiet
    rc, text, p = go(api, ["--detail"])
    assert rc == 0, text
    by_key = {f.key: f for f in p.findings}
    assert set(by_key) == {"disk-fast:root", "disk-fast:mnt_fast"}
    root, opt = by_key["disk-fast:root"], by_key["disk-fast:mnt_fast"]
    assert (root.level, root.kind) == ("warn", "detector")
    assert root.text == "/ fills in about 4.0 h (92% now, +2.0 points/h over 6 h)"
    assert (opt.level, opt.kind) == ("fail", "")
    assert opt.text.startswith("mnt_fast fills in about 1.5 h (97% now, +2.0 points/h")
    assert "```status detector" in text and "| mnt_bulk | 73% |" in text
    assert text.startswith("5 filesystems, 2 filling fast")
    # the 3 h and 24 h edges: 3.0 h is a warn, 24 h is a warn, just over 24 h is quiet
    edge = lambda start, per_h: {f.key: f.level for f in go(Api({"host.disk_pct.root": series(start, per_h)}))[2].findings}
    assert edge(82 - 2 * 6, 2.0) == {"disk-fast:root": "warn"}    # 82% now, 18/2 = 9 h
    assert edge(94 - 6 * 2, 2.0) == {"disk-fast:root": "warn"}        # 94%, 3.0 h
    assert edge(80 - 6 * (20 / 24.0), 20 / 24.0) == {"disk-fast:root": "warn"}    # 80%, 24 h
    assert edge(80 - 6 * 0.8, 0.8) == {}                             # 80%, 25 h


def test_disk_trend_stale_or_short_history_is_incomplete():
    # the API does not answer
    rc, text, p = go(Api({}, down=True))
    assert rc == 3 and p.findings == []
    # the host's newest sample is older than 15 min: no findings, even for a disk about to fill
    rc, text, p = go(Api({"host.disk_pct.root": series(85, 2.0, newest_age=16 * 60)}))
    assert rc == 3 and p.findings == [] and "15 min" in text
    # a live disk with under 4 h of samples cannot be judged; the others still are
    rc, text, p = go(Api({"host.disk_pct.root": series(85, 2.0, hours=3.5),
                          "host.disk_pct.mnt_a": series(85, 2.0)}))
    assert rc == 3 and [f.key for f in p.findings] == ["disk-fast:mnt_a"]
    # a filesystem whose samples stopped while the host reports others is gone: skipped, the run is whole
    rc, text, p = go(Api({"host.disk_pct.root": series(50, 0.0), "host.disk_pct.mnt_old": series(85, 2.0, newest_age=3 * 3600, hours=2)}))
    assert rc == 0 and p.findings == []
    # no disk metrics at all: nothing to judge, whole
    assert go(Api({}))[0] == 0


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
    engine.history_result = {("host.disk_pct.root", "hub"): pts}
    c = Config(socket=base / "run" / "web.sock", cli_token=base / "cli.token", web_dir=base / "web", out_dir=base / "out",
               lib_dir=HK / "tools" / "_lib", events_listen=None, timezone="UTC", ntfy_url="https://ntfy/hk")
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

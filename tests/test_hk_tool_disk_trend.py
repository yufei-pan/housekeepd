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
from hkcore.config import Config, Host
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


def gap(newest_age=60, minutes=30):
    """The host card's `host.disk_gap.<name>` points (a 1 a minute) for a mount it could not read for `minutes`, until
    newest_age seconds ago."""
    return [[NOW - newest_age - 60 * i, 1, 1, 1] for i in range(minutes)][::-1]


class Api:
    def __init__(self, metrics, down=False, card_age=60, lists=("host.disk_pct.", "host.disk_gap.")):
        """`card_age`: seconds since the host card's `host.cpu_pct` last sample; None for no sample at all, "never" for a
        metric that no host has, which the daemon refuses. `lists`:
        the metric lists the tool may ask for (/api/metrics' `prefix`)."""
        self.metrics, self.down, self.paths, self.failing, self.card_age = metrics, down, [], (), card_age
        self.lists = lists

    def __call__(self, path):
        self.paths.append(path)
        if self.down:
            return 0, None
        if any(bad in path for bad in self.failing):
            return 0, None
        u = urlsplit(path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/api/metrics":
            # `prefix` and `since` as the daemon reads them: the names that start with it, taken literally, with a
            # sample in the last that long
            assert q["host"] == "hub" and q["prefix"] in self.lists
            since = NOW - parse_duration(q["since"])
            return 200, {"host": "hub", "metrics": sorted(m for m, pts in self.metrics.items()
                                                          if m.startswith(q["prefix"]) and any(p[0] >= since for p in pts))}
        assert u.path == "/api/history" and q["host"] == "hub"
        if q["metric"] == "host.cpu_pct":    # the host card's own heartbeat
            assert q["since"] == "1h"
            if self.card_age == "never":
                return 404, {"error": "no history for host.cpu_pct: hk history lists the names"}
            return 200, {"metric": q["metric"], "host": "hub",
                         "points": [] if self.card_age is None else [[NOW - self.card_age, 5, 5, 5]]}
        assert q["since"] == "6h" and q["metric"].startswith("host.disk_pct.")    # a gap's history is never read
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


def test_disk_trend_a_silent_api_or_card_is_incomplete():
    # the API does not answer
    rc, text, p = go(Api({}, down=True))
    assert rc == 3 and p.findings == []
    # the host card is silent for 16 min: no findings, even for a disk about to fill
    rc, text, p = go(Api({"host.disk_pct.root": series(85, 2.0, newest_age=16 * 60)}, card_age=16 * 60))
    assert rc == 3 and p.findings == [] and "15 min" in text
    # no host has the card's metric yet (a new install): the API answered, and the card has said nothing
    rc, text, p = go(Api({}, card_age="never"))
    assert rc == 3 and p.findings == [] and "no host card sample" in text and "did not answer" not in text
    # the card could not be read: the API did not answer for it
    api = Api({"host.disk_pct.root": series(85, 2.0)})
    api.failing = ("metric=host.cpu_pct",)
    rc, text, p = go(api)
    assert rc == 3 and p.findings == [] and "did not answer" in text
    # a filesystem under 80% whose samples stopped while the host reports others is gone: skipped, the run is whole
    rc, text, p = go(Api({"host.disk_pct.root": series(50, 0.0), "host.disk_pct.mnt_old": series(50, 2.0, newest_age=3 * 3600, hours=2)}))
    assert rc == 0 and p.findings == [] and p.unknown == {}
    # no disk metrics at all: nothing to judge, whole
    assert go(Api({}))[0] == 0


def test_disk_trend_a_live_disk_at_80_percent_with_under_4h_of_samples_is_unknown_and_the_others_are_judged():
    """Not known yet, for up to 4 h, and its key is known: an `unknown` line for it (hktool's rule), not exit 3."""
    rc, text, p = go(Api({"host.disk_pct.root": series(85, 2.0, hours=3.5),
                          "host.disk_pct.mnt_a": series(85, 2.0)}))
    assert rc == 0 and [f.key for f in p.findings] == ["disk-fast:mnt_a"]
    assert p.unknown == {"disk-fast:root": "/ is 92% full with under 4 h of history, so its trend is not known yet"}
    assert "a filesystem 80% full or more has under 4 h of history yet" in text


def test_disk_trend_a_young_mount_under_80_percent_says_nothing_and_one_at_80_is_unknown():
    # a throwaway mount 2 h old at 40% could make no finding at any slope: no line, the run is whole
    rc, text, p = go(Api({"host.disk_pct.root": series(50, 0.1), "host.disk_pct.mnt_tmp": series(40, 5.0, hours=2.0)}))
    assert rc == 0 and p.findings == [] and "history yet" not in text and p.unknown == {}
    # one at 80% or more cannot be judged yet: its trend is unknown, the run is whole, and the card says why
    rc, text, p = go(Api({"host.disk_pct.root": series(50, 0.1), "host.disk_pct.mnt_tmp": series(85, 0.0, hours=2.0)}))
    assert rc == 0 and p.findings == [] and "80% full or more has under 4 h" in text
    assert p.unknown == {"disk-fast:mnt_tmp": "mnt_tmp is 85% full with under 4 h of history, so its trend is not known yet"}
    # just under 80%: no line
    rc, text, p = go(Api({"host.disk_pct.root": series(50, 0.1), "host.disk_pct.mnt_tmp": series(79.9, 0.0, hours=2.0)}))
    assert rc == 0 and p.unknown == {} and "history yet" not in text


def test_disk_trend_the_edges_are_exactly_80_percent_exactly_4_h_and_exactly_15_min():
    """Each line is drawn where its word says: "80% or more" (FULL_PCT), samples "spanning at least 4 h"
    (MIN_SPAN_S), a last sample "over 15 min old" (FRESH_S)."""
    # exactly 80.0% with under 4 h of samples is not known yet
    rc, text, p = go(Api({"host.disk_pct.root": series(80, 0.0, hours=2.0)}))
    assert rc == 0 and p.findings == []
    assert p.unknown == {"disk-fast:root": "/ is 80% full with under 4 h of history, so its trend is not known yet"}
    # a span of exactly 4 h is long enough to judge: 88% now, +2 points/h, 6 h to full
    rc, text, p = go(Api({"host.disk_pct.root": series(80, 2.0, hours=4.0)}))
    assert rc == 0 and [(f.level, f.key) for f in p.findings] == [("warn", "disk-fast:root")] and p.unknown == {}
    # a last sample exactly 15 min old is still live, judged and not gone
    rc, text, p = go(Api({"host.disk_pct.root": series(80, 2.0, newest_age=15 * 60)}))
    assert rc == 0 and [(f.level, f.key) for f in p.findings] == [("warn", "disk-fast:root")] and p.unknown == {}
    # the other side of each: a span of 3 h 59 min (1-min steps) is too short; a last sample 15 min 1 s old is gone
    rc, text, p = go(Api({"host.disk_pct.root": series(80, 2.0, hours=239 / 60, step_min=1)}))
    assert rc == 0 and p.findings == []
    assert p.unknown == {"disk-fast:root": "/ is 87% full with under 4 h of history, so its trend is not known yet"}
    rc, text, p = go(Api({"host.disk_pct.root": series(78, 2.0, newest_age=15 * 60 + 1)}))
    assert rc == 0 and p.findings == []
    assert p.unknown == {"disk-fast:root": "/ stopped reporting at 90% full, so its trend is unknown"}


def test_disk_trend_a_host_whose_card_stopped_is_unknown_not_clear():
    # the card stopped 7 h ago (say the root disk filled and the host tool could not run): nothing in the 6 h window,
    # which is no proof that no disk is filling, so the run is incomplete and nothing closes
    rc, text, p = go(Api({"host.disk_pct.root": []}, card_age=7 * 3600))
    assert rc == 3 and p.findings == [] and "no host card sample" in text
    rc, text, p = go(Api({"host.disk_pct.root": []}, card_age=None))
    assert rc == 3 and p.findings == []


def test_disk_trend_a_filesystem_under_80_percent_or_with_no_sample_has_nothing_to_trend():
    # under 80% with its only sample minutes to hours old: with the card reporting there is nothing to trend
    for age_h in (0.1, 3, 5.9):
        noon = [[NOW - age_h * 3600, 46.7, 46.7, 46.7]]
        rc, text, p = go(Api({"host.disk_pct.root": noon, "host.disk_pct.boot": noon}))
        assert rc == 0 and p.findings == [], age_h
    assert go(Api({"host.disk_pct.root": []}))[0] == 0    # a lingering metric name with no sample in 6 h
    # a filesystem under 80% whose samples stopped 20 min ago while the card reports is gone, not a silent host
    assert go(Api({"host.disk_pct.root": series(60, 1.0, newest_age=20 * 60)}))[0] == 0


def test_disk_trend_a_full_filesystem_that_drops_off_a_reporting_card_is_unknown_until_its_last_sample_leaves_the_window():
    """A filesystem can leave the card while the card reports (unmounted, made read-only, off-limits): one that went at
    80% or more may still be filling, so its trend is unknown, said for its own key, and the run is whole, while its
    last sample is in the 6 h window; after that nothing is said for it."""
    filling = {"host.disk_pct.root": series(50, 0.1), "host.disk_pct.srv_data": series(78, 3.0)}
    rc, text, p = go(Api(filling))
    assert rc == 0 and [(f.level, f.key) for f in p.findings] == [("fail", "disk-fast:srv_data")]
    # its samples stop 20 min ago at 96%: no finding, an unknown line for its key, so its open finding holds
    gone = dict(filling, **{"host.disk_pct.srv_data": series(78, 3.0, newest_age=20 * 60)})
    rc, text, p = go(Api(gone))
    assert rc == 0 and p.findings == []
    assert p.unknown == {"disk-fast:srv_data": "srv_data stopped reporting at 96% full, so its trend is unknown"}
    assert "srv_data stopped reporting at 96% full, so its trend is unknown" in text and "history yet" not in text
    # as the only filesystem too
    rc, text, p = go(Api({"host.disk_pct.srv_data": series(78, 3.0, newest_age=20 * 60)}))
    assert rc == 0 and "stopped reporting at 96% full" in text and list(p.unknown) == ["disk-fast:srv_data"]
    # silent at exactly 80% is unknown; silent just under is gone, quietly
    rc, text, p = go(Api({"host.disk_pct.root": series(80, 0.0, newest_age=20 * 60)}))
    assert rc == 0 and p.unknown == {"disk-fast:root": "/ stopped reporting at 80% full, so its trend is unknown"}
    rc, text, p = go(Api({"host.disk_pct.root": series(79.9, 0.0, newest_age=20 * 60)}))
    assert rc == 0 and p.unknown == {} and "stopped reporting" not in text
    # a root and a boot partition at 46% whose last sample is 3 h old stay whole
    noon = [[NOW - 3 * 3600, 46.7, 46.7, 46.7]]
    assert go(Api({"host.disk_pct.root": noon, "host.disk_pct.boot": noon}))[0] == 0
    # its last sample, at 96%, leaves the 6 h window: nothing left to judge, nothing said
    rc, text, p = go(Api({"host.disk_pct.srv_data": [[NOW - 6 * 3600 - 600, 96, 96, 96]]}))
    assert rc == 0 and p.unknown == {}


def test_disk_trend_a_filesystem_the_host_card_could_not_read_lately_is_unknown_whatever_its_samples():
    """A name with a `host.disk_gap.` sample in the last 15 min (FRESH_S) is not judged: it gets an `unknown` line for
    its `disk-fast:` key, whatever its last fill and whether or not its `disk_pct` samples are in the 6 h window, gives
    no row and no finding, and its history is not asked; the others are judged and the run is whole."""
    cases = {
        "no disk_pct name at all": None,
        "its samples all older than 6 h": [[NOW - 7 * 3600, 96, 96, 96]],
        "last at 86% and 20 min old": series(80, 1.0, newest_age=20 * 60),
        "live and filling (a warn if read)": series(80, 2.0),
        "last under 80%": series(40, 0.1),
    }
    for why, pts in cases.items():
        metrics = {"host.disk_pct.root": series(85, 2.0), "host.disk_gap.srv_fuse": gap()}
        if pts is not None:
            metrics["host.disk_pct.srv_fuse"] = pts
        api = Api(metrics)
        rc, text, p = go(api, ["--detail"])
        assert rc == 0, why
        assert [f.key for f in p.findings] == ["disk-fast:root"], why
        assert p.unknown == {"disk-fast:srv_fuse": "srv_fuse could not be read by the host card, so its trend is unknown"}, why
        assert "| srv_fuse |" not in text and "| / |" in text, why
        assert text.startswith("1 filesystems, 1 filling fast; srv_fuse could not be read by the host card\n"), why
        assert not any("host.disk_pct.srv_fuse" in path for path in api.paths), why


def test_disk_trend_a_root_the_host_card_could_not_read_is_unknown_under_its_name_and_named_by_its_path():
    """The key of root's open finding is `disk-fast:root` (its name); only the words say `/`."""
    api = Api({"host.disk_pct.root": series(85, 2.0), "host.disk_gap.root": gap(), "host.disk_pct.srv": series(85, 2.0)})
    rc, text, p = go(api)
    assert rc == 0 and [f.key for f in p.findings] == ["disk-fast:srv"]
    assert p.unknown == {"disk-fast:root": "/ could not be read by the host card, so its trend is unknown"}
    assert text.startswith("1 filesystems, 1 filling fast; / could not be read by the host card\n")


def test_disk_trend_a_gap_over_15_min_old_is_a_spell_that_ended():
    """The gap list is read over FRESH_S, not the 6 h window: a mount whose newest gap sample is over 15 min old (the
    spell ended) is judged as any other."""
    for age, unknown in ((14 * 60, True), (16 * 60, False), (3 * 3600, False)):
        api = Api({"host.disk_pct.srv_fuse": series(80, 2.0), "host.disk_gap.srv_fuse": gap(newest_age=age)})
        rc, text, p = go(api)
        assert rc == 0, age
        if unknown:
            assert p.findings == [] and list(p.unknown) == ["disk-fast:srv_fuse"], age
        else:
            assert [(f.level, f.key) for f in p.findings] == [("warn", "disk-fast:srv_fuse")] and p.unknown == {}, age
        [ask] = [parse_qs(urlsplit(path).query) for path in api.paths if "prefix=host.disk_gap." in path]
        assert ask["since"] == ["900s"]    # FRESH_S


def test_disk_trend_with_no_answer_for_the_gap_list_is_incomplete():
    api = Api({"host.disk_pct.root": series(85, 2.0), "host.disk_gap.mnt_a": gap()})
    api.failing = ("prefix=host.disk_gap.",)
    rc, text, p = go(api)
    assert rc == 3 and p.findings == [] and p.unknown == {} and "did not answer" in text


def test_disk_trend_names_a_mount_as_the_host_card_stores_it():
    """The host card's name, kept or hashed, taken as it is and never turned back into a path; root's is /."""
    p = go(Api({"host.disk_pct.srv_store_data_d1": series(85, 2.0), "host.disk_pct.root": series(85, 2.0),
                "host.disk_pct.srv_store_data-24827813": series(85, 2.0),
                "host.disk_pct.root-94a6b447": series(85, 2.0)}))[2]    # the last is /root's: not the root
    assert sorted((f.key, f.text.split(" fills")[0]) for f in p.findings) == [
        ("disk-fast:root", "/"), ("disk-fast:root-94a6b447", "root-94a6b447"),
        ("disk-fast:srv_store_data-24827813", "srv_store_data-24827813"),
        ("disk-fast:srv_store_data_d1", "srv_store_data_d1")]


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
    lists = {parse_qs(u.query)["prefix"][0]: parse_qs(u.query)["since"][0] for u in asked if u.path == "/api/metrics"}
    assert [u.path for u in asked].count("/api/metrics") == 2
    assert lists == {"host.disk_pct.": "21600s", "host.disk_gap.": "900s"}    # WINDOW_S and FRESH_S
    history = sorted(parse_qs(u.query)["metric"][0] for u in asked if u.path == "/api/history")
    assert history == ["host.cpu_pct", "host.disk_pct.root", "host.disk_pct.srv"]    # the card check and the 2 live ones


# -- through the engine ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("filling, level, kind", [(series(80, 2.0), "warn", "detector"), (series(85, 2.0), "fail", "")])
def test_an_open_disk_fast_finding_holds_while_its_mount_cant_be_read_and_closes_once_it_is_gone(tmp_path, filling,
                                                                                                level, kind):
    """The tool's real output, applied by the engine as housekeepd applies a run: an open `disk-fast:` detector warn
    (its own case, never pushed) or rule fail (pushed) stays open, no miss counted and no "Resolved", over more than
    DEBOUNCE_RUNS runs while the host card can't read the mount (its samples 21 min old, then all past the 6 h window),
    and closes as on master after DEBOUNCE_RUNS runs that print neither the finding nor the line (the mount is gone)."""
    from hk_testlib import make_tool
    from test_hk_engine import DEBOUNCE_RUNS, RUN, feed, kinds, make_engine, make_tools, wait
    make_tool(tmp_path / "tools", "disk-trend", (HK / "tools" / "disk-trend" / "tool.toml").read_text(), RUN)
    engine = make_engine(tmp_path, tools=make_tools(tmp_path / "tools"))
    row = lambda: engine.store.open_finding("disk-trend", "hub", "disk-fast:srv_fuse")
    root = {"host.disk_pct.root": series(50, 0.1)}

    def run(metrics):
        """One run applied; (its exit, its unknown keys)."""
        rc, text, p = go(Api(dict(root, **metrics)))
        feed(engine, "disk-trend", "hub", [], extra=text, exit=rc, step=600)    # every = "10m"
        return rc, list(p.unknown)

    try:
        for _ in range(2):
            assert run({"host.disk_pct.srv_fuse": filling}) == (0, [])
        assert (row()["level"], row()["kind"]) == (level, kind) and row()["case_id"] is not None
        wait(engine)
        pushed = ["fail"] if level == "fail" else []
        assert kinds(engine) == pushed
        unread = [{"host.disk_pct.srv_fuse": filling[:-2], "host.disk_gap.srv_fuse": gap()}] * 2 + [
            {"host.disk_pct.srv_fuse": [[NOW - 7 * 3600, 99, 99, 99]], "host.disk_gap.srv_fuse": gap()}] * 2
        assert len(unread) > DEBOUNCE_RUNS
        answers = []
        for metrics in unread:    # master: exit 3 twice (held), then two whole runs that leave it out (closed)
            answers.append(run(metrics))
            assert row() is not None and row()["missing_streak"] == 0 and row()["closed"] is None, answers
        assert answers == [(0, ["disk-fast:srv_fuse"])] * len(unread)
        assert kinds(engine) == pushed and engine.store.case(row()["case_id"])["closed"] is None
        for n in range(DEBOUNCE_RUNS):    # unmounted: no gap, no sample in the 6 h
            assert row() is not None
            assert run({"host.disk_pct.srv_fuse": []}) == (0, [])
        assert row() is None
        assert kinds(engine) == pushed + (["resolved"] if pushed else [])
    finally:
        engine.close()
        engine.store.close()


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
    engine.hosts = [Host("hub", True, "hub", [], False, [])]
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
    engine.hosts = [Host("hub", True, "hub", [], False, [])]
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
        gaps, names = [call for call in engine.calls if call[0] == "metric_names"]
        assert names[1:3] == ("hub", "host.disk_pct.") and abs(names[3] - (now - 6 * 3600)) < 60
        assert gaps[1:3] == ("hub", "host.disk_gap.") and abs(gaps[3] - (now - 15 * 60)) < 60
    finally:
        for s in servers:
            s.shutdown()
            s.server_close()

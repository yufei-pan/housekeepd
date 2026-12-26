"""hkcore.charts: what GET /api/history says of a window (its slices, its holes, its extremes, its scale and unit), and the words
the terminal writes it in, which the page's copy (web/chart.js) writes alike."""
import datetime
import json
import random
import shutil
import subprocess
import time

import pytest

from hk_testlib import HK
from hkcore import charts

DAY = 86400
T0 = 1793520000


def rows(values, step=60, start=T0):
    return [(start + i * step, v, v, v, 1) for i, v in enumerate(values) if v is not None]


@pytest.fixture
def pacific(monkeypatch):
    monkeypatch.setenv("TZ", "America/Los_Angeles")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def test_without_points_every_row_is_there_and_an_empty_window_has_none():
    r = [(T0, 1, 2, 3, 5), (T0 + 300, 2, 2.5, 4, 5)]
    a = charts.answer(r, T0, T0 + 600)
    assert a == {"from": T0, "to": T0 + 600, "last": [T0 + 300, 2.5], "low": [T0, 1], "high": [T0 + 300, 4],
                 "points": [[T0, 1, 2, 3], [T0 + 300, 2, 2.5, 4]]}
    for points in (None, 10):
        assert charts.answer([], T0, T0 + DAY, points) == {"from": T0, "to": T0 + DAY, "last": None, "low": None, "high": None,
                                                           "points": []}


def test_a_slice_is_an_equal_part_of_the_window_with_its_lowest_average_and_highest():
    a = charts.answer(rows(range(1440)), T0, T0 + DAY, 24)
    assert len(a["points"]) == 24 and a["points"][1] == [T0 + 3600 + 1770, 60, 89.5, 119]
    # a window that isn't over: its slices stand where they are, and none is there for the time to come
    a = charts.answer(rows(range(720)), T0, T0 + DAY, 24)
    assert len(a["points"]) == 12 and a["to"] == T0 + DAY and a["points"][-1][0] < T0 + DAY / 2
    assert a["last"] == [T0 + 719 * 60, 719]
    # the end of the window belongs to the last slice, not to one more
    assert len(charts.answer(rows(range(1441)), T0, T0 + DAY, 24)["points"]) == 24


def test_a_rolled_up_row_weighs_as_its_samples_do_and_counts_with_its_own_extremes():
    """Half the slice is five-minute rows of five samples, half is samples of a minute: the average is the hour's."""
    old = [(T0 + i * 300, 8, 10.0, 99, 5) for i in range(6)]
    new = rows([20.0] * 30, start=T0 + 1800)
    a = charts.answer(old + new, T0, T0 + 3600, 1)
    assert a["points"] == [[round(sum([T0 + i * 300 for i in range(6) for _ in range(5)] + [r[0] for r in new]) / 60), 8, 15, 99]]
    assert a["low"] == [T0 + 1500, 8] and a["high"] == [T0 + 1500, 99]    # of equal ones the latest


def test_a_hole_is_said_where_samples_were_due_and_none_came():
    holes = lambda a: [p for p in a["points"] if p[1] is None]
    day = [None if 600 <= i < 720 else 50 for i in range(1440)]    # two hours without a sample
    a = charts.answer(rows(day), T0, T0 + DAY, 173)
    assert holes(a) == [[(T0 + 599 * 60 + T0 + 720 * 60) // 2, None, None, None]]
    ts = [p[0] for p in a["points"]]
    assert ts == sorted(ts)
    assert holes(charts.answer(rows(day), T0, T0 + DAY)) == []    # every row as it is: a reader of those sees the times
    # one that falls within a slice and a half draws nothing of its own; five minutes missed is none in a day's chart
    assert holes(charts.answer(rows(day), T0 - 29 * DAY, T0 + DAY, 173)) == []
    assert holes(charts.answer(rows([None if 600 <= i < 606 else 5 for i in range(1440)]), T0, T0 + DAY, 173)) == []
    # a metric that comes every six hours has none, nor when someone ran its tool four times in a row
    assert holes(charts.answer(rows([1, 2, 3, 4], step=6 * 3600), T0, T0 + DAY, 173)) == []
    ran = sorted([T0 + h * 3600 for h in (0, 6, 12, 18, 24)] + [T0 + 7 * 3600 + m * 60 for m in (0, 9, 14, 30)])
    assert holes(charts.answer([(t, 1, 1, 1, 1) for t in ran], T0, T0 + DAY, 173)) == []
    assert holes(charts.answer(rows([1, 2], step=20 * 3600), T0, T0 + DAY, 173)) == []    # two samples tell no usual time


def test_as_many_slices_as_samples_or_more_keep_every_sample():
    r = rows([3, 1, 4, 1, 5])
    for n in (5, 1000, 999999999):
        assert charts.answer(r, T0, T0 + 300, n)["points"] == [[t, v, v, v] for t, v, _, _, _ in r], n
    assert charts.answer(rows([7]), T0, T0, 10)["points"] == [[T0, 7, 7, 7]]    # a window of no length


def test_a_years_rows_are_cut_in_one_pass():
    """A year is 100,000 five-minute rows and 20,000 raw ones: about 50 ms, in a request that holds nothing else up."""
    r = [(T0 + i * 300, 1.0, 2.0, 3.0, 5) for i in range(100800)] + rows([2.0] * 20160, start=T0 + 100800 * 300)
    start = time.process_time()
    a = charts.answer(r, T0, T0 + 365 * DAY, 180)
    assert time.process_time() - start < 2 and len(a["points"]) <= 180 and len(json.dumps(a)) < 10000


def test_the_unit_is_the_names_own_ending():
    for name, unit in {"power.soc_pct": "%", "host.cpu_pressure": "%", "power.pack_v": "V", "power.v12_current_a": "A", "host.cpu_w": "W",
                       "host.cpu_temp_c": "°C", "backups.last_age_s": "s", "host.mem_used_bytes": "B", "housekeepd.db_mb": "MB",
                       "host.net_rx_bps": "B/s", "host.cpu_mhz": "MHz", "gpus.gen_tps": "tokens/s", "ai.month_usd": "$",
                       "guests.cpu_pct.100": "%", "host.disk_pct.srv_v": "%", "host.nvme_written_bytes.X-1": "B",    # which one it is
                       "host.load1": "", "cve.known": "", "logins.logins_24h": "", "pct": "", "a_v.count": "", "x_w": "W"}.items():
        assert charts.unit_of(name) == unit, name


@pytest.mark.parametrize("lo, hi, unit, want", [
    (31, 80, "%", [0, 50, 100]), (0, 0, "%", [0, 50, 100]), (74, 76, "%", [0, 50, 100]),    # a day of 74 to 76 % is flat
    (2, 470, "%", [0, 250, 500]), (3, 101, "%", [0, 50, 100, 150]),
    (161.3, 186.5, "V", [160, 170, 180, 190]), (13.1, 14.6, "V", [13, 14, 15]),
    (51.2, 51.26, "V", [48, 50, 52, 54]),    # volts that hardly move: not blown up to fill the drawing
    (37, 76, "°C", [20, 40, 60, 80]), (-12, 4, "°C", [-20, -10, 0, 10]), (0, 0, "°C", [0, 0.5, 1]),
    (30, 2230, "W", [0, 1000, 2000, 3000]), (0, 0, "W", [0, 0.5, 1]), (2210, 2480, "", [0, 1000, 2000, 3000]),
    (-130, 45, "A", [-200, -100, 0, 100]), (-9, -3, "A", [-10, -5, 0]),    # below zero has its room, and zero its line
    (8.6e9, 20 * 2 ** 30, "B", [0, 10 * 2 ** 30, 20 * 2 ** 30]), (100, 9e6, "B/s", [0, 5 * 2 ** 20, 10 * 2 ** 20]),
    (0, 5400, "s", [0, 1800, 3600, 5400]), (10, 3 * DAY, "s", [0, DAY, 2 * DAY, 3 * DAY]),
])
def test_the_scale_is_round_numbers_around_what_there_was(lo, hi, unit, want):
    got = charts.scale(lo, hi, unit)
    assert got == pytest.approx(want), got


def test_any_two_values_have_a_scale_of_three_or_four_lines_that_holds_them():
    rnd = random.Random(1)
    for _ in range(20000):
        a, b = (rnd.uniform(-1, 1) * 10 ** rnd.uniform(-9, 14) for _ in range(2))
        lo, hi = min(a, b), max(a, b)
        unit = rnd.choice(sorted(set(charts.UNITS.values())) + [""])
        s = charts.scale(lo, hi, unit)
        slack = (s[-1] - s[0]) * 1e-6
        assert 3 <= len(s) <= 4 and s == sorted(set(s)) and s[0] <= lo + slack and s[-1] >= hi - slack, (lo, hi, unit, s)
    assert charts.scale(-1e308, 1e308, "") == [-1e308, 1e308]    # past what a float can say


AMOUNTS = [(72, "%", "72 %"), (97.31, "%", "97.3 %"), (100, "%", "100 %"), (470.25, "%", "470.3 %"), (0, "%", "0 %"), (187.62, "V", "187.6 V"),
           (160.98, "V", "161 V"), (13.27, "V", "13.27 V"), (3.3125, "V", "3.313 V"), (2230.4, "W", "2230 W"), (-2.7, "A", "-2.7 A"),
           (-0.0001, "A", "0 A"), (41.26, "°C", "41.3 °C"), (0.0421, "", "0.042"), (15321, "tokens/s", "15321 tokens/s"),
           (512, "B", "512 B"), (1536, "B", "1.5 KiB"), (20 * 2 ** 30, "B", "20 GiB"), (3e18, "B", "2664.5 PiB"), (43000, "B/s", "42 KiB/s"),
           (0, "s", "0 s"), (59.4, "s", "59 s"), (300, "s", "5 min"), (3 * 3600 + 1800, "s", "3.5 h"), (DAY * 6.4, "s", "6.4 d"),
           (12.5, "$", "$12.50"), (-4.131, "$", "-$4.13"), (0.125, "$", "$0.13"), (187.25, "V", "187.3 V"), (1e300, "", "1.000e+300"), (1e300, "$", "$1.000e+300")]
SPREADS = [(31, 80, "%", "31 to 80 %"), (40, 90.5, "", "40 to 90.5"), (900, 2048, "B", "900 B to 2 KiB"), (1100, 2048, "B", "1.1 to 2 KiB"), (1, 2, "$", "$1.00 to $2.00"),
           (-130.2, 45.55, "A", "-130.2 to 45.55 A"), (20, 90, "s", "20 s to 1.5 min"), (40.6, 1480, "tokens/s", "40.6 to 1480 tokens/s")]


def test_the_words(pacific):
    for v, unit, want in AMOUNTS:
        assert charts.amount(v, unit) == want
    for lo, hi, unit, want in SPREADS:
        assert charts.spread(lo, hi, unit) == want
    now = datetime.datetime(2026, 12, 26, 14, 40).timestamp()
    at = lambda *t: charts.when(datetime.datetime(*t).timestamp(), now)
    assert at(2026, 12, 26, 0, 4) == "00:04" and at(2026, 12, 25, 23, 59) == "yesterday 23:59" and at(2026, 12, 21, 12, 59) == "Mon, Dec 21, 12:59"
    assert at(2025, 12, 31, 8, 0) == "Wed, Dec 31, 08:00"
    now = datetime.datetime(2026, 11, 1, 23, 50).timestamp()    # the day of 25 hours: 24 hours ago is still today
    assert charts.when(now - DAY, now) == "00:50" and at(2026, 10, 31, 23, 0) == "yesterday 23:00"


def test_the_page_writes_the_same_words(pacific):
    """web/chart.js writes what a finger reads, and the head over a chart, by its own copy of these rules: over the table above
    and many values more, both copies say the same."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    rnd = random.Random(3)
    units = sorted(set(charts.UNITS.values())) + [""]
    values = [[v, u] for v, u, _ in AMOUNTS] + [[rnd.choice((1, -1)) * rnd.choice((round(rnd.random() * 10 ** rnd.randint(0, 6), rnd.randint(0, 4)),
                                                 rnd.randint(0, 4000) / 8)), rnd.choice(units)] for _ in range(4000)]
    pairs = [[lo, hi, u] for lo, hi, u, _ in SPREADS] + [[a, b, u] for (a, u), (b, _) in zip(values, values[7:])]
    now = datetime.datetime(2026, 12, 26, 14, 40).timestamp()
    times = [now - rnd.random() * rnd.choice((1, 2, 30, 365)) * DAY for _ in range(1000)]
    script = """
import { amount, setZone, spread, when } from "%s";
let input = "";
process.stdin.setEncoding("utf8");
for await (const chunk of process.stdin) input += chunk;
const { values, pairs, times, now } = JSON.parse(input);
setZone("America/Los_Angeles");
process.stdout.write(JSON.stringify([values.map((v) => amount(...v)), pairs.map((p) => spread(...p)), times.map((t) => when(t, now))]));
""" % (HK / "web" / "chart.js").as_uri()
    r = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True, timeout=60,
                       input=json.dumps({"values": values, "pairs": pairs, "times": times, "now": now}))
    assert r.returncode == 0, r.stderr
    for theirs, ours, asked in zip(json.loads(r.stdout), ([charts.amount(*v) for v in values], [charts.spread(*p) for p in pairs],
                                                          [charts.when(t, now) for t in times]), (values, pairs, times)):
        assert len(theirs) == len(ours)
        for a, b, what in zip(theirs, ours, asked):
            assert a == b, what

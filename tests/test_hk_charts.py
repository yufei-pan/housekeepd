"""hkcore.charts: what GET /api/history says of a window (its slices, its holes, its extremes, its scale and unit), and the words
the terminal writes it in, which the page's copy (web/chart.js) writes alike."""
import datetime
import json
import random
import re
import shutil
import subprocess
import time

import pytest

from hk_testlib import HK
from hkcore import charts, term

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
    assert a == {"from": T0, "to": T0 + 600, "last": [T0 + 300, 2.5], "low": [T0, 1], "high": [T0 + 300, 4], "avg": 2.25,
                 "count": 10, "old": False, "points": [[T0, 1, 2, 3], [T0 + 300, 2, 2.5, 4]]}
    for points in (None, 10):
        assert charts.answer([], T0, T0 + DAY, points) == {"from": T0, "to": T0 + DAY, "last": None, "low": None, "high": None,
                                                           "avg": None, "count": 0, "old": False, "points": []}


def test_the_average_is_of_every_sample_and_their_count_is_said():
    """A rolled-up row weighs as its samples do, however many slices the answer is cut into."""
    r = [(T0, 8, 10.0, 12, 5), (T0 + 300, 40, 40, 40, 1)]
    for points in (None, 1, 2, 60):
        a = charts.answer(r, T0, T0 + 600, points)
        assert (a["avg"], a["count"]) == (15, 6), points


def test_the_last_value_is_old_when_the_window_ends_in_a_hole():
    r = rows([1, 2, 3])
    old = lambda until, now=None, every=60: charts.answer(r, T0, until, every=every, now=now)["old"]
    last = T0 + 120
    assert not old(last + 600) and old(last + 601)    # as a hole between two samples: two buckets for a metric a minute
    assert not old(last + 3000, every=600) and old(last + 3001, every=600)
    assert not old(T0 + DAY, now=last + 60)    # a day that isn't over ends now
    assert old(T0 + DAY, now=last + 601)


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


def holes(times, every=60, points=173, span=DAY):
    """How many holes a day's chart marks in samples taken at `times` seconds into it, of a metric a tool stores every
    `every` seconds (None: no tool says)."""
    r = [(T0 + t, 1, 1, 1, 1) for t in times]
    return sum(p[1] is None for p in charts.answer(r, T0, T0 + span, points, every)["points"])


def minutes(*spans):
    """A sample each 62 seconds, as a card a minute stores them, within each (from, to) of minutes."""
    return [t for a, b in spans for t in range(a * 60, b * 60, 62)]


def test_a_hole_is_said_where_samples_were_due_and_none_came():
    day = [None if 600 <= i < 720 else 50 for i in range(1440)]    # two hours without a sample
    a = charts.answer(rows(day), T0, T0 + DAY, 173, 60)
    assert [p for p in a["points"] if p[1] is None] == [[(T0 + 599 * 60 + T0 + 720 * 60) // 2, None, None, None]]
    ts = [p[0] for p in a["points"]]
    assert ts == sorted(ts)
    assert not [p for p in charts.answer(rows(day), T0, T0 + DAY, every=60)["points"] if p[1] is None]    # every row as it is
    assert holes([i * 60 for i in range(1440) if not 600 <= i < 720], span=30 * DAY) == 0    # it falls within one slice


def test_a_machine_that_was_off_is_a_hole_however_often_it_was():
    """A guest's CPU: off for hours, then on and off within the day; and one up for five minutes of each hour, whose silences
    are a fifth of all the times between its samples."""
    off = minutes((0, 100), (321, 400), (530, 560), (673, 700), (739, 900), (917, 1000), (1008, 1100), (1103, 1440))
    assert holes(off) == 5    # 221, 130, 113, 39 and 17 minutes: eight and three are within two buckets
    assert holes(minutes(*((h * 60, h * 60 + 5) for h in range(24)))) == 23
    two = minutes((0, 5), (600, 605))    # two short runs ten hours apart, and nothing else
    assert holes(two) == holes(two, every=None) == 1


def test_where_the_five_minute_rows_meet_the_samples_as_they_were_taken_is_no_hole():
    """A bucket is stamped at its start: the step from the last one to the first sample kept as it was is more than five
    minutes, whatever the metric."""
    old = [i * 300 for i in range(144)]
    new = [old[-1] + 362 + i * 62 for i in range(690)]
    assert holes(old + new, points=443) == holes(old + new, points=443, every=None) == 0


def test_a_metric_that_comes_every_few_hours_has_no_false_hole():
    """A tool that runs every six hours, run by hand now and then: the next run is six hours and the rest of the day's
    restarts later."""
    at = [round(h * 3600) for h in (0, 6, 7, 7.15, 7.23, 7.5, 12, 22.4, 24)]
    assert holes(at, every=6 * 3600) == 0
    assert holes([h * 3600 for h in (0, 6, 12, 18, 24)], every=None) == 0    # its tool is gone: the usual time is its own


def test_a_metric_that_its_tool_stores_less_often_than_it_runs_has_no_false_hole():
    """A tool that runs every minute and stores one of its metrics once a night."""
    nightly = [d * DAY + 4 * 3600 for d in range(30)]
    assert holes(nightly, every=60, span=30 * DAY) == 0
    assert holes(nightly[:10] + nightly[20:], every=60, span=30 * DAY) == 1    # ten nights without one


def test_a_hole_is_longer_than_five_times_how_often_it_comes_two_buckets_and_a_slice_and_a_half():
    assert holes([0, 600, 1200, 4200], every=600) == 0 and holes([0, 600, 1200, 4201], every=600) == 1
    assert holes([0, 60, 120, 720], points=443) == 0 and holes([0, 60, 120, 721], points=443) == 1
    day = lambda gap: [i * 60 for i in range(1440) if not 600 < i < 600 + gap]
    assert holes(day(80), points=24) == 0 and holes(day(100), points=24) == 1    # a slice is an hour
    # no tool says how often: the median of the times between the samples, which one long silence does not move
    assert holes([0, 1000, 2000, 7000], every=None) == 0 and holes([0, 1000, 2000, 7001], every=None) == 1
    assert holes([0], every=None) == holes([], every=None) == 0


def test_a_slices_lowest_and_highest_are_its_rows_and_its_average_has_six_digits():
    a = charts.answer([(T0, 5, 5, 5, 1), (T0 + 60, 1, 5, 9, 5)], T0, T0 + 3600, 1)
    assert a["points"][0][1:] == [1, 5, 9]
    assert charts.answer(rows([187.6, 187.7]), T0, T0 + 3600, 1)["points"][0][2] == 187.65


def test_as_many_slices_as_samples_or_more_keep_every_sample():
    r = rows([3, 1, 4, 1, 5])
    for n in (5, 1000, 999999999):
        assert charts.answer(r, T0, T0 + 300, n)["points"] == [[t, v, v, v] for t, v, _, _, _ in r], n
    assert charts.answer(rows([7]), T0, T0, 10)["points"] == [[T0, 7, 7, 7]]    # a window of no length


# -- a line's state: a second metric stored as 1 or 0 -------------------------------------------------------------------------

def held(values, states, points=None, *, every=60, state_every=60, **how):
    """(the state of each point, the answer's own) for a sample a minute of a value and of its state; None: no sample."""
    a = charts.answer(rows(values), T0, T0 + 60 * len(values), points, every, state=rows(states), state_every=state_every, **how)
    assert all(len(p) == 5 and (p[1] is not None or p == [p[0]] + [None] * 4) for p in a["points"])
    return [p[4] for p in a["points"] if p[1] is not None], a["state"]


def test_a_point_says_the_state_that_held_for_most_of_its_slice_and_the_answer_the_one_at_the_last_value():
    values = list(range(60))
    assert held(values, [0] * 30 + [1] * 30, 6) == ([0, 0, 0, 1, 1, 1], 1)
    # a slice that saw both has what held for most of it, and half of it counts as on
    assert held(values, [0] * 36 + [1] * 24, 6) == ([0, 0, 0, 0, 1, 1], 1)
    assert held(values, [0] * 35 + [1] * 25, 6) == ([0, 0, 0, 1, 1, 1], 1)
    assert held(values, [1] * 59 + [0], 6) == ([1] * 6, 0)    # the last value's own is its sample's, not its slice's
    assert held(values, [0] * 58 + [1] * 2) == ([0] * 58 + [1] * 2, 1)    # every row as it is
    # a bucket of old samples counts with its average, at the last value too
    old = [(T0, 0, 0, 0, 5), (T0 + 300, 0, 0.4, 1, 5), (T0 + 600, 1, 1, 1, 5)]
    a = charts.answer([(t, 5, 5, 5, 5) for t, *_ in old], T0, T0 + 900, state=old)
    assert [p[4] for p in a["points"]] == [0, 0, 1] and a["state"] == 1
    assert charts.answer([(T0 + 300, 5, 5, 5, 5)], T0, T0 + 300, state=old)["state"] == 0
    # and by the samples it holds: of one slice's two buckets, 5 on and 15 off, it was off
    two = [(T0 + 300 * i, v, v, v, n) for i, (v, n) in enumerate([(1, 5), (0, 15), (1, 5), (1, 5), (1, 5), (1, 5)])]
    a = charts.answer([(t, 5, 5, 5, 5) for t, *_ in two], T0, T0 + 1800, 3, state=two)
    assert [p[4] for p in a["points"]] == [0, 1, 1]


def test_where_more_slices_saw_both_states_than_one_none_is_said():
    """Something on from 01:00 to 15:00 each day. In slices of four hours a day has two that saw both and four that saw one, of
    eight hours two and one: there no colour says when, and one long day's would make all others look unknown."""
    day = [int(1 <= h < 15) for h in range(24)]

    def month(hours, states=day * 30):
        a = charts.answer(rows([5] * 720, 3600), T0, T0 + 30 * DAY, 720 // hours, 3600, state=rows(states, 3600), state_every=3600)
        return [p[4] for p in a["points"]], a["state"]

    assert month(4) == ([1, 1, 1, 1, 0, 0] * 30, 0)    # two of six saw both
    assert month(8) == ([None] * 90, 0)    # what holds now is known all the same
    assert month(24, day * 29 + [1] * 24) == ([None] * 30, 1)    # a day that it was never off
    assert held(list(range(4)), [0, 1, 1, 1], 2) == ([1, 1], 1)    # as many saw both as one: it is told
    # one that isn't known counts on neither side: a state measured since the last hour of a day
    young = charts.answer(rows([5] * 1440), T0, T0 + DAY, 24, 60, state=rows([None] * 1380 + [1] * 60), state_every=60)
    assert [p[4] for p in young["points"]] == [None] * 23 + [1]
    mixed = charts.answer(rows([5] * 1440), T0, T0 + DAY, 24, 60, state=rows([None] * 1320 + [0, 1] * 60), state_every=60)
    assert [p[4] for p in mixed["points"]] == [None] * 24 and mixed["state"] == 1    # two are known, and both saw both


def test_a_state_that_was_not_measured_is_not_known():
    values = list(range(60))
    assert held(values, [], 6) == ([None] * 6, None)    # never
    assert held(values, [None] * 30 + [1] * 30, 6) == ([None] * 3 + [1] * 3, 1)    # from the middle on: not before, however near
    assert held(values, [None] * 29 + [1] * 31) == ([None] * 29 + [1] * 31, 1)
    # a hole in the state alone: the last sample holds as long as a silence that is no hole (ten minutes), and no longer
    gap = [0] * 20 + [None] * 25 + [1] * 15
    assert held(values, gap) == ([0] * 30 + [None] * 15 + [1] * 15, 1)
    assert held(values, gap, 12) == ([0] * 6 + [None] * 3 + [1] * 3, 1)
    assert held(values, [1] * 49 + [None] * 11)[1] is None and held(values, [1] * 50 + [None] * 10)[1] == 1
    # one that comes less often than the value holds in between, by its own tool's time or the usual one between its samples
    hourly = [i // 60 % 2 if i % 60 == 0 else None for i in range(300)]
    for state_every in (3600, None):
        assert held(list(range(300)), hourly, 10, state_every=state_every) == ([0, 0, 1, 1, 0, 0, 1, 1, 0, 0], 0)


def test_a_last_value_that_is_old_has_no_state():
    a = charts.answer(rows([5] * 60), T0, T0 + DAY, 24, 60, now=T0 + 2 * 3600, state=rows([1] * 120), state_every=60)
    assert a["old"] and a["state"] is None and [p[4] for p in a["points"]] == [1]    # what held then, and none now


def test_an_answer_with_no_state_asked_says_nothing_of_one():
    r = rows([5] * 60 + [None] * 60 + [5] * 60)
    for points in (None, 24):
        a = charts.answer(r, T0, T0 + 3 * 3600, points, 60)
        assert "state" not in a and {len(p) for p in a["points"]} == {4}
        with_ = charts.answer(r, T0, T0 + 3 * 3600, points, 60, state=[], state_every=60)
        assert [p[:4] for p in with_["points"]] == a["points"] and {**with_, "points": 0} == {**a, "points": 0, "state": None}


def test_a_years_rows_are_cut_in_one_pass():
    """A year is 100,000 five-minute rows and 20,000 raw ones: about 50 ms, in a request that holds nothing else up."""
    r = [(T0 + i * 300, 1.0, 2.0, 3.0, 5) for i in range(100800)] + rows([2.0] * 20160, start=T0 + 100800 * 300)
    start = time.process_time()
    a = charts.answer(r, T0, T0 + 365 * DAY, 180, state=[(t, 1, 1, 1, n) for t, *_, n in r])
    assert time.process_time() - start < 2 and len(a["points"]) <= 180 and len(json.dumps(a)) < 10000


def test_the_unit_is_the_names_own_ending():
    for name, unit in {"power.soc_pct": "%", "host.cpu_pressure": "%", "power.pack_v": "V", "power.v12_current_a": "A", "host.cpu_w": "W",
                       "host.cpu_temp_c": "°C", "backups.last_age_s": "s", "host.mem_used_bytes": "B", "housekeepd.db_mb": "MB",
                       "host.net_rx_bps": "B/s", "power.pack_charge_ah": "Ah", "power.plug_1_wh": "Wh", "room.some_ppm": "ppm", "host.cpu_mhz": "MHz", "host.gen_tps": "tokens/s", "host.gpu_busy_pct.rx_6600m": "%", "host.gpu_power_w.780m": "W", "ai.month_usd": "$",
                       "guests.cpu_pct.100": "%", "host.disk_pct.srv_v": "%", "host.nvme_written_bytes.X-1": "B",    # which one it is
                       "host.load1": "", "cve.known": "", "logins.logins_24h": "", "pct": "", "a_v.count": "", "x_w": "W"}.items():
        assert charts.unit_of(name) == unit, name


SCALES = [
    (31, 80, "%", [0, 50, 100]), (0, 0, "%", [0, 50, 100]), (74, 76, "%", [0, 50, 100]),    # a day of 74 to 76 % is flat
    (2, 470, "%", [0, 250, 500]), (3, 101, "%", [0, 50, 100, 150]),
    (161.3, 186.5, "V", [160, 170, 180, 190]), (13.1, 14.6, "V", [13, 14, 15]),
    (51.2, 51.26, "V", [48, 50, 52, 54]),    # volts that hardly move: not blown up to fill the drawing
    (37, 76, "°C", [20, 40, 60, 80]), (-12, 4, "°C", [-20, -10, 0, 10]), (0, 0, "°C", [0, 0.5, 1]),
    (30, 2230, "W", [0, 1000, 2000, 3000]), (0, 0, "W", [0, 0.5, 1]), (2210, 2480, "", [0, 1000, 2000, 3000]),
    (-130, 45, "A", [-200, -100, 0, 100]), (-9, -3, "A", [-10, -5, 0]),    # below zero has its room, and zero its line
    (8.6e9, 20 * 2 ** 30, "B", [0, 10 * 2 ** 30, 20 * 2 ** 30]), (100, 9e6, "B/s", [0, 5 * 2 ** 20, 10 * 2 ** 20]),
    (1600, 5600, "Wh", [0, 2000, 4000, 6000]), (1001, 1020, "Wh", [0, 500, 1000, 1500]), (40, 730, "Wh", [0, 250, 500, 750]),
    (0, 5400, "s", [0, 1800, 3600, 5400]), (10, 3 * DAY, "s", [0, DAY, 2 * DAY, 3 * DAY]),
]


@pytest.mark.parametrize("lo, hi, unit, want", SCALES)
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
           (940, "Wh", "940 Wh"), (6930, "Wh", "6.9 kWh"), (-1210, "Wh", "-1.2 kWh"), (3.2e9, "Wh", "3200 MWh"),
           (0, "s", "0 s"), (59.4, "s", "59 s"), (300, "s", "5 min"), (3 * 3600 + 1800, "s", "3.5 h"), (DAY * 6.4, "s", "6.4 d"),
           (12.5, "$", "$12.50"), (-4.131, "$", "-$4.13"), (0.125, "$", "$0.13"), (187.25, "V", "187.3 V"), (1e300, "", "1.000e+300"), (1e300, "$", "$1.000e+300")]
SPREADS = [(31, 80, "%", "31 to 80 %"), (40, 90.5, "", "40 to 90.5"), (900, 2048, "B", "900 B to 2 KiB"), (1100, 2048, "B", "1.1 to 2 KiB"), (1, 2, "$", "$1.00 to $2.00"),
           (-130.2, 45.55, "A", "-130.2 to 45.55 A"), (20, 90, "s", "20 s to 1.5 min"), (40.6, 1480, "tokens/s", "40.6 to 1480 tokens/s")]


# [lowest, highest, unit, what follows the highest]: only where the two print alike and are not
BEYOND = [(7.5 * 2 ** 40, 7.5 * 2 ** 40 + 15.9 * 2 ** 30, "B", " (+15.9 GiB)"), (13.231, 13.234, "V", " (+0.003 V)"),
          (187.62, 187.64, "V", " (+0.02 V)"), (12.01, 12.04, "%", ""), (12, 12, "%", ""), (12, 13, "%", ""), (2000.1, 2000.4, "", " (+0.3)")]


def test_two_numbers_that_print_alike_say_by_how_much_they_differ():
    for lo, hi, unit, want in BEYOND:
        assert charts.beyond(lo, hi, unit) == want, (lo, hi, unit)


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
    pairs = ([[lo, hi, u] for lo, hi, u, _ in SPREADS] + [[lo, hi, u] for lo, hi, u, _ in BEYOND]
             + [[a, b, u] for (a, u), (b, _) in zip(values, values[7:])] + [[a, a * 1.0001, u] for a, u in values])
    now = datetime.datetime(2026, 12, 26, 14, 40).timestamp()
    times = [now - rnd.random() * rnd.choice((1, 2, 30, 365)) * DAY for _ in range(1000)]
    script = """
import { amount, beyond, RANGES, setZone, spread, when } from "%s";
let input = "";
process.stdin.setEncoding("utf8");
for await (const chunk of process.stdin) input += chunk;
const { values, pairs, times, now } = JSON.parse(input);
setZone("America/Los_Angeles");
process.stdout.write(JSON.stringify([values.map((v) => amount(...v)), pairs.map((p) => spread(...p)), times.map((t) => when(t, now)),
  pairs.map((p) => beyond(...p)), RANGES]));
""" % (HK / "web" / "chart.js").as_uri()
    r = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True, timeout=60,
                       input=json.dumps({"values": values, "pairs": pairs, "times": times, "now": now}))
    assert r.returncode == 0, r.stderr
    *both, ranges = json.loads(r.stdout)
    assert dict(ranges) == term.SPANS    # a block's window, as the page's row says it
    for theirs, ours, asked in zip(both, ([charts.amount(*v) for v in values], [charts.spread(*p) for p in pairs],
                                          [charts.when(t, now) for t in times], [charts.beyond(*p) for p in pairs]),
                                   (values, pairs, times, pairs)):
        assert len(theirs) == len(ours)
        for a, b, what in zip(theirs, ours, asked):
            assert a == b, what


def test_the_page_knows_the_same_units():
    """web/chart.js says a metric's unit by its own copy of UNITS: the same endings, in the same order."""
    page = (HK / "web" / "chart.js").read_text()
    table = json.loads(re.search(r"^const UNITS = (\[\[.*?\]\]);", page, re.M | re.S).group(1))
    assert [tuple(row) for row in table] == list(charts.UNITS.items())
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    names = ["host.cpu_pct", "host.mem_pressure", "host.load1", "host.disk_pct.srv_v", "guests.cpu_pct.100", "a_v.count", "x_w", "pct", "host.gen_tps", "_c", "a.b.c_w"]
    names += ["t.some%s%s" % (ending, more) for ending in charts.UNITS for more in ("", ".one", "x")]
    script = 'import { unitOf } from "%s"; process.stdout.write(JSON.stringify(%s.map(unitOf)));' % ((HK / "web" / "chart.js").as_uri(), json.dumps(names))
    r = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == [charts.unit_of(name) for name in names]


def test_the_page_finds_the_same_scale():
    """web/chart.js scales the lines of one unit together by its own copy of scale(): over every unit and many ranges, small, large,
    negative and flat, both find the same lines."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    rnd = random.Random(5)
    units = sorted(set(charts.UNITS.values())) + [""]
    asked = [[0, 0, u] for u in units] + [[lo, hi, u] for lo, hi, u, *_ in SCALES]
    for _ in range(6000):
        a = rnd.choice((0, 1, -1)) * round(rnd.random() * 10 ** rnd.randint(-3, 13), rnd.randint(0, 5))
        b = a + rnd.choice((0, 1)) * round(rnd.random() * 10 ** rnd.randint(-3, 13), rnd.randint(0, 5))
        asked.append([a, b, rnd.choice(units)])
    script = """
import { scale } from "%s";
let input = "";
process.stdin.setEncoding("utf8");
for await (const chunk of process.stdin) input += chunk;
process.stdout.write(JSON.stringify(JSON.parse(input).map((a) => scale(...a))));
""" % (HK / "web" / "chart.js").as_uri()
    r = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True, timeout=60, input=json.dumps(asked))
    assert r.returncode == 0, r.stderr
    for said, what in zip(json.loads(r.stdout), asked):
        assert said == pytest.approx(charts.scale(*what), rel=1e-11, abs=1e-300), what


# -- the days of a result ------------------------------------------------------------------------------------------------

def said_of(samples, days=4):
    """charts.days over days of 24 h that begin at T0: `samples` are (hours since T0, value)."""
    return charts.days([(T0 + int(h * 3600), v, v, v, 1) for h, v in samples], [T0 + DAY * k for k in range(days)])


def test_a_day_says_how_its_result_ended():
    """A result is stored for its own day alone (the tools' side), so a day's square is its own samples'."""
    nightly = [(h, 1) for h in range(96) if h % 24 >= 4]    # from each night's run at 04:00 to midnight
    with_ = lambda zeros: said_of([(h, 0 if h in zeros else v) for h, v in nightly])
    assert said_of(nightly) == ["good"] * 4
    assert with_(range(28, 48)) == ["good", "failed", "good", "good"]    # failed all day, and the next night's run is good
    assert with_(range(28, 34)) == ["good", "mended", "good", "good"]    # tried again that morning, and it worked
    assert with_(range(92, 96)) == ["good", "good", "good", "failed"]    # today, not mended yet
    # an hourly backup failing from 22:00 on the first day to 10:00 on the second: every sample of both days counts
    assert said_of([(h, 0 if 22 <= h < 34 else 1) for h in range(96)])[:3] == ["failed", "mended", "good"]


def test_a_day_with_no_sample_says_so_and_old_samples_count_as_their_bucket_does():
    assert said_of([]) == ["none"] * 4
    assert said_of([(30, 1), (80, 1)]) == ["none", "good", "none", "good"]
    assert said_of([(30, 0), (31, 1)]) == ["none", "mended", "none", "none"]
    # samples older than a while are kept as 5-minute buckets [time, lowest, average, highest, samples]: one that held a 0
    # counts as one
    bucket = lambda h, lo, hi: (T0 + h * 3600, lo, (lo + hi) / 2, hi, 5)
    starts = [T0 + DAY * k for k in range(4)]
    rows = [bucket(4, 1, 1), bucket(28, 0, 1), bucket(29, 1, 1), bucket(52, 0, 0), bucket(76, 1, 1), bucket(95, 0, 1)]
    assert charts.days(rows, starts) == ["good", "mended", "failed", "failed"]
    assert set(charts.DAY_WORDS) == {"good", "failed", "mended", "none"}


def test_a_night_with_no_value_is_a_hole_in_a_results_history():
    """A result is stored only for its own day, so its history has a gap each night, from midnight to the run: no line is
    drawn across it (`hk history updates.ok`, the card runs every 10 minutes)."""
    rows = [(T0 + day * DAY + 600 * i, 1, 1, 1, 1) for day in (0, 1) for i in range(24, 144)]    # 04:00 to midnight
    now = T0 + 2 * DAY
    said = charts.answer(rows, T0 + 12 * 3600, now, 60, every=600, now=now)
    [hole] = [p for p in said["points"] if p[1] is None]
    assert T0 + DAY <= hole[0] <= T0 + DAY + 4 * 3600
    bars = term.over_time({**said, "scale": charts.scale(1, 1, "")}, 36)    # a column an hour, from 12:00 on
    assert bars[:12].strip() and bars[13:15] == "  " and bars[17:].strip()

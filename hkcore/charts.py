"""What a chart of a metric says (docs/design.md, "A metric's history"): GET /api/history's answer, computed once here for
the page and the terminal (its unit, its last, lowest and highest value, the scale its lines stand on, its slices), and the
words a terminal writes them in. web/chart.js has its own copy of the words (`amount`, `spread`, `when`), held to these by a
test: it needs them for what a finger reads."""
import bisect
import datetime
from decimal import ROUND_HALF_UP, Decimal
import math
import statistics

from hkcore.store import BUCKET_S

# The metrics one chart draws, a history chart and a chart of days: web/chart.js's number, and its reason. Each is a read of
# the store, a day chart's for each host that has it, and GET /api/days, which reads them all in one request, takes no more.
MAX_METRICS = 12

# A metric's unit, by how its name ends. `<tool>.<name>`, and after another dot which one of several (`disk_pct.root`):
# that part says nothing of the unit. A name with none of these endings has no unit.
UNITS = {"_pct": "%", "_pressure": "%", "_v": "V", "_a": "A", "_w": "W", "_c": "°C", "_s": "s", "_bytes": "B",
         "_mb": "MB", "_bps": "B/s", "_mhz": "MHz", "_tps": "tokens/s", "_usd": "$", "_ah": "Ah", "_wh": "Wh", "_ppm": "ppm"}
AROUND = ("V", "°C")    # units whose zero says nothing: the scale stands around the values, and not from 0
FLAT = 0.05    # and is at least this part of the value high, so that a line that hardly moves looks as it is: a battery's volts
#   move about 13 % on an ordinary day, and under 1 % on one it stands still
HOLE = 5    # times how often the metric comes (_due): a longer silence is a hole, and a slow or a failed run or two is none
SIZES = {"B": (1024, ("B", "KiB", "MiB", "GiB", "TiB", "PiB")), "B/s": (1024, ("B/s", "KiB/s", "MiB/s", "GiB/s", "TiB/s", "PiB/s")),
         "Wh": (1000, ("Wh", "kWh", "MWh"))}    # what one size has of the one below it, and their names
TIMES = ((86400, "d"), (3600, "h"), (60, "min"), (1, "s"))


def unit_of(metric):
    parts = metric.split(".")
    name = parts[1] if len(parts) > 1 else metric
    return next((unit for ending, unit in UNITS.items() if name.endswith(ending)), "")


def answer(rows, since, until, points=None, every=None, now=None, state=None, state_every=None):
    """What `rows` ([(time, min, average, max, samples), ...] in time order) say of the window from `since` to `until`:
    `last` ([time, value]), `low` and `high` over every sample (of equal ones the latest; a rolled-up row counts with its
    own min and max), `avg` and `count`, the average and the number of every sample, `old`, whether the window ends (now,
    where it isn't over) in a hole after the last value, and `points`: every row as [time, min, average, max], or with
    `points` at most that many, each an equal slice of the window. A slice nothing was measured in has no row; where samples were due and none came stands one
    [time, null, null, null], since only here is it known how often the metric comes: `every` seconds, its tool's, or None
    where no tool says.
    With `state`, the rows of a second metric that is stored as 1 (on) or 0 (off), each of `points` has a fifth element, what
    held for most of it (_most): 1, 0, or None where it isn't known (_held); None in all of them where more saw both states than
    one, as in a year of something that changes twice a day: what is left says nothing of when. And `state` is what holds at
    the last value, None at one that is `old`."""
    low = high = None
    count, total = 0, 0.0
    for t, lo, avg, hi, n in rows:
        if low is None or lo <= low[1]:
            low = [t, lo]
        if high is None or hi >= high[1]:
            high = [t, hi]
        count += n
        total += avg * n
    due = _due(rows, every)
    old = bool(rows) and (until if now is None else min(until, now)) - rows[-1][0] > due
    held = (lambda first, last: []) if state is None else _held(state, state_every)
    points = [list(r[:4]) + held(r[0], r[0]) for r in rows] if points is None else _slices(rows, since, until, points, due, held)
    said = {"from": round(since), "to": round(until), "last": [rows[-1][0], rows[-1][2]] if rows else None, "low": low,
            "high": high, "avg": total / count if count else None, "count": count, "old": old, "points": points}
    if state is not None:
        known = [p[4] for p in points if p[4] is not None]
        told = 2 * sum(0 < share < 1 for share in known) <= len(known)    # no more of them saw both states than one
        for p in points:
            p[4] = _most(p[4]) if told else None
        said["state"] = _most(held(rows[-1][0], rows[-1][0])[0]) if rows and not old else None
    return said


def _due(rows, every):
    """The longest silence that is no hole. How often the metric comes is its tool's `every`, or the median time between
    the samples where that is longer or no tool says: a tool may store a metric less often than it runs, and a long silence
    now and then does not move a median."""
    every = max(every or 0, statistics.median([b[0] - a[0] for a, b in zip(rows, rows[1:])] or [0]))
    # and two of the buckets that old samples are kept as: the last of those is stamped at its start, more than a bucket
    # before the first sample kept as it was taken
    return max(HOLE * every, 2 * BUCKET_S)


def _most(share):
    """What held for most of a time of which the state was on for `share`: 1 from half on, 0 below, None where it isn't known."""
    return None if share is None else int(share >= 0.5)


def _held(rows, every):
    """For what share of the time from one moment to another a state was on, by its samples there: [1.0] where all of them say
    1, [0.0] where all say 0, and between where both did (a bucket of old samples counts with its average). Where there is
    none, what the last one before them says, unless a hole has begun since (_due): then, and before the first, it isn't
    known, [None]."""
    times, due = [r[0] for r in rows], _due(rows, every)

    def held(first, last):
        i, j = bisect.bisect_left(times, first), bisect.bisect_right(times, last)
        if i == j and i and first - times[i - 1] <= due:
            i -= 1
        seen = rows[i:j]
        return [sum(r[2] * r[4] for r in seen) / sum(r[4] for r in seen) if seen else None]
    return held


def _slices(rows, since, until, n, due, held):
    width = max(1.0, until - since) / n
    due = max(due, 1.5 * width)    # a shorter silence falls between two slices that both have samples
    out, at, before, cur = [], None, None, None
    for t, lo, avg, hi, count in rows:
        k = min(n - 1, int((t - since) / width))
        if k != at:
            if cur:
                out.append(_slice(*cur) + held(first, before))
            if before is not None and t - before > due:
                out.append([(before + t) // 2, None, None, None] + [None] * len(held(t, t)))
            at, first, cur = k, t, [0, 0, lo, 0.0, hi]
        cur[0] += count
        cur[1] += t * count
        cur[2] = min(cur[2], lo)
        cur[3] += avg * count
        cur[4] = max(cur[4], hi)
        before = t
    return out + [_slice(*cur) + held(first, before)] if cur else out


def _slice(count, times, lo, total, hi):
    # six digits are more than any chart shows, and keep a slice at about 40 bytes
    return [round(times / count), lo, lo if lo == hi else float("%.6g" % (total / count)), hi]


def scale(lo, hi, unit):
    """The round values a chart's lines stand at, lowest first: its axis runs from the first to the last. Percents have 0 to
    100 (more when a value is over it), amounts start at 0, volts and degrees stand around the values; a value below zero
    has its room. Three or four lines: the closest fit of the steps 1, 2, 2.5 and 5 that gives so many."""
    if unit in AROUND:
        lack = FLAT * max(abs(lo), abs(hi)) - (hi - lo)
        lo, hi = (lo - lack / 2, hi + lack / 2) if lack > 0 else (lo, hi)
    else:
        lo, hi = min(lo, 0), max(hi, 100 if unit == "%" else 0)
    if lo == hi:
        hi = lo + 1
    if not math.isfinite(hi - lo):
        return [lo, hi]
    size, most = 1, max(abs(lo), abs(hi))    # a round number of what the words say it in: GiB, hours
    if unit in SIZES:
        by, names = SIZES[unit]
        while most >= by * size and size < by ** (len(names) - 1):
            size *= by
    elif unit == "s":
        size = next((s for s, _ in TIMES if most >= s), 1)
    lo, hi = lo / size, hi / size
    best = None
    power = math.floor(math.log10(hi - lo)) - 1
    for step in (m * 10.0 ** (power + i) for i in range(3) for m in (1, 2, 2.5, 5)):
        first, last = math.floor(round(lo / step, 9)), math.ceil(round(hi / step, 9))
        if 2 <= last - first <= 3 and (best is None or (last - first) * step < (best[1] - best[0]) * best[2]):
            best = first, last, step
    first, last, step = best    # a step of half to all of the range gives two or three parts, and one of these always is
    return [float("%.12g" % (k * step * size)) for k in range(first, last + 1)]


# What a day says of a result that is stored as 1 (good) or 0 (failed), in the words both clients show.
DAY_WORDS = {"good": "good", "failed": "failed", "mended": "mended the same day", "none": "not measured"}


def days(rows, starts):
    """One of DAY_WORDS for each of the calendar days that begin at `starts`: `failed` when its last value is 0, `mended` when
    it ends at 1 after a 0, `good`, or `none` with no sample. A day is its own samples' alone: what stores such a result
    stores it for today only. `rows` are answer()'s; a bucket of old samples counts as 0 when one of them was."""
    last, zero = [None] * len(starts), [False] * len(starts)
    for t, lo, *_ in rows:
        k = bisect.bisect_right(starts, t) - 1
        if k >= 0:
            last[k] = lo > 0
            zero[k] = zero[k] or lo <= 0
    return ["none" if end is None else "failed" if not end else "mended" if failed else "good" for end, failed in zip(last, zero)]


# -- the words ------------------------------------------------------------------------------------------------------------

def _fixed(v, places):
    """`v` (not below 0) with `places` decimals, half up, as the page's toFixed rounds; past 15 digits as a power of ten."""
    return "%.3e" % v if v >= 1e15 else format(Decimal(v).quantize(Decimal(1).scaleb(-places), ROUND_HALF_UP), "f")


def _digits(v, places):
    text = _fixed(v, places)
    return text.rstrip("0").rstrip(".") if "." in text and "e" not in text else text


def amount(v, unit):
    """`v` as a person reads it: about four digits, percents and degrees at most one decimal, bytes, watt-hours and seconds in the
    size that fits."""
    a = abs(v)
    if unit in SIZES:
        by, names = SIZES[unit]
        k = 0
        while a >= by and k < len(names) - 1:
            a, k = a / by, k + 1
        number, unit = _digits(a, 1), names[k]
    elif unit == "s":
        size, unit = next((x for x in TIMES if a >= x[0]), TIMES[-1])
        number = _digits(a / size, 1 if size > 1 else 0)
    elif unit == "$":
        number, unit = "$" + _fixed(a, 2), ""
    else:
        number = _digits(a, 0 if a >= 1000 else 1 if a >= 100 or unit in ("%", "°C") else 2 if a >= 10 else 3)
    minus = "-" if v < 0 and number.strip("$0.") else ""
    return minus + number + (" " + unit if unit else "")


def spread(lo, hi, unit):
    """`31 to 80 %`: the unit once, where both have the same."""
    a, b = amount(lo, unit), amount(hi, unit)
    if a.partition(" ")[2] == b.partition(" ")[2]:
        a = a.partition(" ")[0]
    return "%s to %s" % (a, b)


def beyond(lo, hi, unit):
    """` (+15.9 GiB)`: what the highest is over the lowest, said behind it where the two print alike and are not (a counter
    in the TiB that grew by a day's writes); else nothing."""
    by = amount(hi - lo, unit)
    return " (+%s)" % by if amount(lo, unit) == amount(hi, unit) and by != amount(0, unit) else ""


def when(t, now):
    """`14:38` today, `yesterday 14:38`, else `Mon, Dec 21, 12:59`; on the hub's clock, where `hk` runs."""
    at, today = datetime.datetime.fromtimestamp(t), datetime.datetime.fromtimestamp(now)
    days = (today.date() - at.date()).days
    day = "" if days == 0 else "yesterday " if days == 1 else at.strftime("%a, %b ") + "%d, " % at.day
    return day + at.strftime("%H:%M")

// Chart blocks (docs/design.md, The markdown stream). Three forms (hkcore/term.py _chart):
//   {"title", "metric", "name" | "metrics": [...], "names": [...], "host", "since", "to" | "from", "to"}: history from
//     /api/history (hkcore/charts.py): what it was last, lowest and highest and the scale come with it, never worked out
//     here again. A name is what a person reads for its metric. With "state": {"metric", "on", "off"} ("states": [...], null
//     for none, beside "metrics") a line is coloured by what that metric, stored as 1 or 0, was, and says the word for it;
//     With "kinds": ["cpu", "memory", "gpu"] beside "metrics", the words a bar takes, those in percent are the lines of one
//     drawing, each in its kind's colour. With "colors": ["blue", "pink"] beside "metrics", a host's colours, those of each
//     unit are the lines of one drawing, on one scale, and a key over it says which is which. With "scales": [[0, 60], [100,
//     300]] beside those, all are the lines of one, each on its own scale, whose words have its colour;
//   {"title", "days": 14, "metric", "name" | "metrics", "names", "host", "to"}: what each day says of results stored as 1 or
//     0, a row of squares for each host that has them, from /api/days;
//   {"title", "series": {"name": [numbers, ...]}}: numbers the tool computed itself, drawn as given, with no times.
// Any other series gets its own small drawing (its own scale), one under the other: pack volts, percent and load share no axis.
// The words are the page's own text and only the lines are a picture, drawn at the width of its place in real pixels, so
// no text is ever scaled. Every name and label goes through esc().
import { esc, hueClass, kindClass } from "./md.js";

const HEIGHT = 132;    // px of one drawing, its time labels included: three or four lines, and four of these on a phone's screen
const LINES_HEIGHT = 104;    // of the one with several lines: it stands over the rows that say the numbers, as high as five of them
const TOP = 8;    // half a label's height, and the last value's dot at the top line
const BOTTOM = 20;    // the time labels
const RIGHT = 16;    // half of "00:00", so that a day's last midnight has its label
const LINES_RIGHT = 30;    // "100" and the gap before it: the lines begin at the card's edge, over the names of their rows
const DASHES = ["", "5 4", "1 5"];    // px, a line of a kind that another line has too: the first, the second, any further one
const BAND_PX = 12;    // a slice's lowest and highest this far apart are drawn, a tenth of the plot: less is the line's own slope
const CHAR = 6.7;    // px of a digit at the labels' 12 px, in the widest of the page's fonts
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const DAY_S = 86400;
const MAX_ROWS = 600;    // drawn of a tool's own numbers: more than a laptop's panel has pixels for, at two a value
export const MAX_METRICS = 12;    // per chart, each a history request of about 5 ms: what a battery, its packs, its chargers and
//   its loads have is eleven, in one block, as a card's detail has its row of ranges once a block. A chart of days asks for
//   them in one request, and the server takes no more (hkcore/charts.py)
// The row over the charts of a card's detail: how far back they go, as /api/history takes it, and its button.
export const RANGES = [["24h", "24 h"], ["7d", "7 days"], ["30d", "30 days"], ["365d", "1 year"]];

const finite = (v) => typeof v === "number" && Number.isFinite(v);
export const ofDays = (spec) => Number.isInteger(spec.days) && spec.days > 0;
export const ownNumbers = (spec) => Boolean(spec.series) && typeof spec.series === "object" && !Array.isArray(spec.series);

const text = (v) => typeof v === "string" && v.trim() !== "";

// The metrics a chart block asks for, the name it gives each ("" for none), and what else it gives the metric at a place.
function namedMetrics(spec) {
  const many = Array.isArray(spec.metrics);
  const metrics = (many ? spec.metrics : [spec.metric]).filter((n) => (typeof n === "string" && n) || finite(n)).map(String);
  const given = (all, one) => (i) => (many ? (Array.isArray(all) ? all[i] : undefined) : one);
  const name = given(spec.names, spec.name);
  return [metrics, (i) => (typeof name(i) === "string" ? name(i) : ""), given(spec.states, spec.state)];
}

// The metrics a history chart asks for, at most MAX_METRICS, with the name of each, its state ({metric, words}, the words for
// 0 and for 1; null for none), how many more were left out, and whether the block names them itself (`own`).
export function chartMetrics(spec) {
  const [metrics, name, state] = namedMetrics(spec);
  const drawn = metrics.slice(0, MAX_METRICS);
  const states = drawn.map((_, i) => state(i)).map((s) => (s && text(s.metric)
    ? { metric: s.metric, words: [text(s.off) ? s.off : "off", text(s.on) ? s.on : "on"] } : null));
  return { metrics: drawn, names: drawn.map((m, i) => name(i) || m), states, more: Math.max(0, metrics.length - MAX_METRICS),
    own: metrics.some((_, i) => name(i)) };
}

// The chart a `chart` fence in Claude's words asks for, or null: a history chart whose every key is known and says a text
// (or a list of them). Anything else stays the plain code it is, so nothing in Claude's words goes unseen: numbers of its
// own, a key we don't draw, a name with no metric.
const TEXTS = ["title", "metric", "name", "host", "since", "from", "to"];
export function saidChart(seg) {
  let spec;
  try {
    spec = JSON.parse(seg.body);
  } catch {
    return null;
  }
  if (seg.info.toLowerCase() !== "chart" || !spec || typeof spec !== "object" || Array.isArray(spec)) return null;
  const known = ([k, v]) => (k === "metrics" || k === "names" ? Array.isArray(v) && v.length > 0 && v.every(text)
    : TEXTS.includes(k) && text(v));
  if (!Object.entries(spec).every(known)) return null;
  const { metric, metrics, name, names } = spec;
  const whole = metrics ? !metric && !name && metrics.length <= MAX_METRICS && (names || []).length <= metrics.length
    : metric && !names;
  return whole && !(spec.since && spec.from) ? spec : null;
}

// What a chart of days asks for, in one request: its first MAX_METRICS metrics.
export function daysUrl(spec) {
  const q = new URLSearchParams({ days: String(spec.days) });
  const [metrics, name] = namedMetrics(spec);
  metrics.slice(0, MAX_METRICS).forEach((metric, i) => {
    q.append("metric", metric);
    q.append("name", name(i));
  });
  for (const key of ["host", "to"]) if (spec[key]) q.set(key, String(spec[key]));
  return `/api/days?${q}`;
}

// limit(fn) runs fn() with at most `n` of them in flight at once (page-wide, for history fetches).
export function makeLimiter(n) {
  let active = 0;
  const waiting = [];
  const next = () => {
    if (active >= n || !waiting.length) return;
    active += 1;
    const { fn, resolve, reject } = waiting.shift();
    Promise.resolve().then(fn).then(resolve, reject).finally(() => {
      active -= 1;
      next();
    });
  };
  return (fn) => new Promise((resolve, reject) => {
    waiting.push({ fn, resolve, reject });
    next();
  });
}

// -- the hub's clock ------------------------------------------------------------------------------------------

// The hub's wall clock. Every time the page draws is read here, in the zone the server's own words are in ("since 14:05"),
// wherever the phone is; the server names it (`zone`, in the status and in a case's detail).
const clockIn = (timeZone) => new Intl.DateTimeFormat("en-US", { timeZone, hourCycle: "h23", year: "numeric", month: "numeric",
  day: "numeric", hour: "numeric", minute: "numeric" });
let clock = clockIn();

export function setZone(name) {
  try {
    clock = clockIn(name || undefined);
  } catch {
    // a name this browser doesn't know: the clock stays as it was
  }
}

// {year, month, day, hour, minute} at `t` (seconds).
export function wall(t) {
  return Object.fromEntries(clock.formatToParts(t * 1000).map((p) => [p.type, Number(p.value)]));
}

const pad = (n) => String(n).padStart(2, "0");
export const hourLabel = (d) => `${pad(d.hour)}:${pad(d.minute)}`;
const dateLabel = (d) => `${MONTHS[d.month - 1]} ${d.day}`;
const dayNumber = (d) => Date.UTC(d.year, d.month - 1, d.day) / (DAY_S * 1000);    // 1970-01-01, a Thursday, is 0
const weekday = (d) => DAYS[(((dayNumber(d) + 4) % 7) + 7) % 7];

// hkcore/charts.py beyond(): ` (+15.9 GiB)` behind the highest, where it prints as the lowest does and is not that.
export function beyond(lo, hi, unit) {
  const by = amount(hi - lo, unit);
  return amount(lo, unit) === amount(hi, unit) && by !== amount(0, unit) ? ` (+${by})` : "";
}

// hkcore/charts.py when(): `14:38` today, `yesterday 14:38`, else `Mon, Dec 21, 12:59`. `clocked` false: the day alone.
export function when(t, now, clocked = true) {
  const d = wall(t);
  const days = dayNumber(wall(now)) - dayNumber(d);
  const day = days === 0 ? "" : days === 1 ? "yesterday" : `${weekday(d)}, ${dateLabel(d)}`;
  if (!clocked) return day || "today";
  return `${day}${day ? (days === 1 ? " " : ", ") : ""}${hourLabel(d)}`;
}

// Tick times (seconds) and labels on the wall clock's own boundaries, as many as fit `width` pixels: hours up to two days,
// then days (by their names while no name comes twice), then months. `day`: a day, a week or a month begins there.
export function timeTicks(t0, t1, width) {
  const span = t1 - t0;
  if (!(span > 0) || span > 800 * DAY_S) return [];    // a year is stored: past two, an axis has nothing to mark
  const step = (steps, unit, px) => steps.find((n) => (span / unit / n) * px <= width) || steps[steps.length - 1];
  const ticks = [];
  if (span <= 2 * DAY_S) {
    const every = step([5, 10, 15, 30, 60, 120, 180, 360, 720], 60, 50);    // "18:00" is 34 px
    const inc = every < 60 ? 60 : 900;    // check every minute, or every quarter hour (half-hour zones too)
    for (let t = Math.ceil(t0 / inc) * inc; t <= t1; t += inc) {
      const d = wall(t);
      if (every < 60 ? d.minute % every === 0 : d.minute === 0 && d.hour % (every / 60) === 0) {
        const midnight = d.hour === 0 && d.minute === 0;
        ticks.push({ t, label: midnight && span > DAY_S + 7200 ? dateLabel(d) : hourLabel(d), day: midnight });
      }
    }
    return ticks;
  }
  const named = span <= 8 * DAY_S;
  // past 100 days a date every few weeks says less than a month's name
  const months = span > 100 * DAY_S ? step([1, 2, 3, 6, 12], 30.5 * DAY_S, 34) : 0;
  const days = months ? 1 : step([1, 2, 3, 7, 14, 28], DAY_S, named ? 36 : 52);    // "Wed" is 26 px, "Dec 21" 40
  let t = Math.ceil(t0 / 900) * 900;
  for (let k = 0; ; k += 1) {
    while (wall(t).day === wall(t - 900).day) t += 900;    // to the first quarter hour of a day
    if (t > t1) return ticks;
    const d = wall(t);
    if (months ? d.day === 1 && (d.month - 1) % months === 0 : k % days === 0) {
      ticks.push({ t, label: months ? MONTHS[d.month - 1] : named ? weekday(d) : dateLabel(d), day: true });
    }
    t += 23 * 3600;    // the shortest day there is, where a clock goes forward
  }
}

// -- the words ------------------------------------------------------------------------------------------------

// hkcore/charts.py amount(), spread() and beyond(), held to them by a test: the terminal writes the same.
const SIZES = { B: [1024, ["B", "KiB", "MiB", "GiB", "TiB", "PiB"]], "B/s": [1024, ["B/s", "KiB/s", "MiB/s", "GiB/s", "TiB/s", "PiB/s"]],
  Wh: [1000, ["Wh", "kWh", "MWh"]] };
const TIMES = [[DAY_S, "d"], [3600, "h"], [60, "min"], [1, "s"]];
const fixed = (v, places) => (v >= 1e15 ? v.toExponential(3) : v.toFixed(places));
const digits = (v, places) => {
  const s = fixed(v, places);
  return s.includes(".") && !s.includes("e") ? s.replace(/0+$/, "").replace(/\.$/, "") : s;
};

export function amount(v, unit) {
  let a = Math.abs(v);
  let number;
  let of = unit;
  if (SIZES[unit]) {
    const [by, names] = SIZES[unit];
    let k = 0;
    for (; a >= by && k < names.length - 1; k += 1) a /= by;
    [number, of] = [digits(a, 1), names[k]];
  } else if (unit === "s") {
    const [size, name] = TIMES.find(([s]) => a >= s) || TIMES[TIMES.length - 1];
    [number, of] = [digits(a / size, size > 1 ? 1 : 0), name];
  } else if (unit === "$") {
    [number, of] = [`$${fixed(a, 2)}`, ""];
  } else {
    number = digits(a, a >= 1000 ? 0 : a >= 100 || unit === "%" || unit === "°C" ? 1 : a >= 10 ? 2 : 3);
  }
  return `${v < 0 && /[1-9]/.test(number) ? "-" : ""}${number}${of ? ` ${of}` : ""}`;
}

export function spread(lo, hi, unit) {
  const [a, b] = [amount(lo, unit), amount(hi, unit)];
  const of = (s) => s.split(" ").slice(1).join(" ");
  return `${of(a) === of(b) ? a.split(" ")[0] : a} to ${b}`;
}

// hkcore/charts.py UNITS and unit_of(), held to them by a test: the page asks before a history is there, how many drawings a block will
// have and which numbers meet in one.
const UNITS = [["_pct", "%"], ["_pressure", "%"], ["_v", "V"], ["_a", "A"], ["_w", "W"], ["_c", "°C"], ["_s", "s"], ["_bytes", "B"], ["_mb", "MB"],
  ["_bps", "B/s"], ["_mhz", "MHz"], ["_tps", "tokens/s"], ["_usd", "$"], ["_ah", "Ah"], ["_wh", "Wh"], ["_ppm", "ppm"]];

export function unitOf(metric) {
  const parts = metric.split(".");
  const name = parts.length > 1 ? parts[1] : metric;
  return (UNITS.find(([ending]) => name.endsWith(ending)) || ["", ""])[1];
}

// How many drawings those of a block with `colors` will be: one for each unit, and one for each metric that has none.
export const unitsIn = (metrics) => new Set(metrics.map((m) => unitOf(m) || `none: ${m}`)).size;

// hkcore/charts.py scale(), held to it by a test: the server says each metric's own, and lines that share a drawing need one that
// holds them all, which only their block knows.
const AROUND = ["V", "°C"];
const FLAT = 0.05;

export function scale(lo, hi, unit) {
  let [a, b] = [lo, hi];
  if (AROUND.includes(unit)) {
    const lack = FLAT * Math.max(Math.abs(a), Math.abs(b)) - (b - a);
    if (lack > 0) [a, b] = [a - lack / 2, b + lack / 2];
  } else {
    [a, b] = [Math.min(a, 0), Math.max(b, unit === "%" ? 100 : 0)];
  }
  if (a === b) b = a + 1;
  if (!Number.isFinite(b - a)) return [a, b];
  let size = 1;
  const most = Math.max(Math.abs(a), Math.abs(b));
  if (SIZES[unit]) {
    const [by, names] = SIZES[unit];
    while (most >= by * size && size < by ** (names.length - 1)) size *= by;
  } else if (unit === "s") [size] = TIMES.find(([s]) => most >= s) || [1];
  [a, b] = [a / size, b / size];
  const power = Math.floor(Math.log10(b - a)) - 1;
  const near = (v) => Number(v.toFixed(9));
  let best = null;
  for (let i = 0; i < 3; i += 1) {
    for (const m of [1, 2, 2.5, 5]) {
      const step = m * 10 ** (power + i);
      const [first, last] = [Math.floor(near(a / step)), Math.ceil(near(b / step))];
      if (last - first >= 2 && last - first <= 3 && (!best || (last - first) * step < (best[1] - best[0]) * best[2])) best = [first, last, step];
    }
  }
  const [first, last, step] = best;
  return Array.from({ length: last - first + 1 }, (_, k) => Number(((first + k) * step * size).toPrecision(12)));
}

// -- the drawing ----------------------------------------------------------------------------------------------

// At most `n` rows of a tool's own numbers: equal parts of the list, each its lowest, its average and its highest.
export function downsample(values, n = MAX_ROWS) {
  const out = [];
  const count = Math.min(n, values.length);
  for (let i = 0; i < count; i += 1) {
    const first = Math.floor((i * values.length) / count);
    const part = values.slice(first, Math.floor(((i + 1) * values.length) / count));
    out.push({ x: first + (part.length - 1) / 2, lo: Math.min(...part), avg: part.reduce((s, v) => s + v, 0) / part.length,
      hi: Math.max(...part) });
  }
  return out;
}

// What each drawing of a block shows: a name, and its rows ({x, lo, avg, hi, tone}, a hole's avg null), last, low, high, scale
// and window; none of those when it has no data (`error` says why). `data`: /api/history's answers, or {error}, in the metrics'
// order. A line with a state has a `tone` for each row, the class its part is drawn in: "" where the state is off, as any other
// line, " on", or " unknown", and all "" where no slice has one (not `coloured`), as in a year's days. `tone` and
// `word` of the item are the last value's, `words` those for 0 and for 1.
function chartItems(spec, data) {
  if (ownNumbers(spec)) {
    return Object.entries(spec.series).slice(0, MAX_METRICS).map(([name, values]) => {
      const nums = Array.isArray(values) ? values.filter(finite) : [];
      if (!nums.length) return { name };
      let [low, high] = [nums[0], nums[0]];
      for (const v of nums) {    // a loop, not Math.min(...nums): spreading 100k+ arguments throws
        if (v < low) low = v;
        if (v > high) high = v;
      }
      return { name, unit: "", rows: downsample(nums), count: nums.length, from: 0, to: Math.max(1, nums.length - 1), low: [0, low],
        high: [0, high], last: [nums.length - 1, nums[nums.length - 1]],
        scale: high > low ? [low, high] : [low - 1, high + 1] };
    });
  }
  const { metrics, names, states } = chartMetrics(spec);
  return metrics.map((metric, i) => {
    const d = (Array.isArray(data) && data[i]) || {};
    const source = `${d.metric || metric}${d.host ? ` on ${d.host}` : ""}`;
    if (!d.last) return { name: names[i], error: d.error, source, unit: d.unit };
    const words = states[i] ? states[i].words : [];
    const coloured = words.length > 0 && d.points.some((p) => finite(p[4]));
    const said = (state) => ({ tone: !coloured || state === 0 ? "" : state === 1 ? " on" : " unknown", word: words[state] || "" });
    const rows = d.points.map(([x, lo, avg, hi, state]) => ({ x, lo, avg, hi, ...said(state) }));
    const [at, v] = d.last;    // the line ends at the last sample itself, where its dot is, not at its slice's middle
    if (at > rows[rows.length - 1].x) rows.push({ x: at, lo: v, avg: v, hi: v, ...said(d.state) });
    return { ...d, name: names[i], source, rows, timed: true, ...said(d.state), coloured, words };
  });
}

const shares = (spec) => !ownNumbers(spec) && (Array.isArray(spec.kinds) || Array.isArray(spec.colors));
// Whether an item has a drawing of its own, or the words in its place: in a block with `kinds` one that is no percentage, in one with
// `colors` one that has nothing to draw.
const apart = (spec, item) => !shares(spec) || (Array.isArray(spec.kinds) ? Boolean(item.rows) && item.unit !== "%" : !item.rows);

// The lowest and the highest that these lines are drawn at. A month's slices are averages of hours: one short peak in them would press
// every line into the lowest part of a scale that held it, so it is said, in the key and under a finger, and not drawn.
function rangeOf(lines) {
  let [low, high] = [Infinity, -Infinity];
  for (const { rows } of lines) {
    for (const { avg } of rows) if (avg !== null) [low, high] = [Math.min(low, avg), Math.max(high, avg)];
  }
  return [low, high];
}

// The drawings of several lines that a block has, over one window, the longest of all its lines': with `kinds` one, its metrics in percent, each with
// its kind and the class of its colour; with `colors` one for each unit, in the order the units come in, on the scale that holds its
// lines; one with no unit stands alone, as nothing says that it can be compared. Those are `keyed`: the colours are the block's own, so a key says them, and a line with a state is drawn in its tones; and
// they begin at one `left`, so that a moment stands at one place in all of them. A metric with no history has no line. Lines of one drawing and one
// colour (a word that names none is drawn blue, as the CPU's is) are `alike`: told apart by dashes and named in a key, both by each
// metric's place in the block, so that a line that is missing this time leaves the others theirs. With `scales` there is one drawing
// for all units: each line has its `ends`, the lowest, the middle and the highest of its own scale, and stands where it is between them.
function drawnTogether(spec, items) {
  if (!shares(spec)) return [];
  const keyed = !Array.isArray(spec.kinds);
  const scales = keyed && Array.isArray(spec.scales) ? spec.scales : null;
  const coloured = items.map((item, i) => (keyed ? { ...item, hue: hueClass(spec.colors[i]) }
    : { ...item, kind: String(spec.kinds[i] ?? "").toLowerCase(), hue: kindClass(spec.kinds[i]), coloured: false }));
  const alike = (a, b) => (a.hue || " h-blue") === (b.hue || " h-blue") && (Boolean(scales) || (keyed ? Boolean(a.unit) && a.unit === b.unit
    : !a.unit || !b.unit || a.unit === b.unit));
  const lines = coloured.map((line, i) => {
    const before = coloured.slice(0, i).filter((other) => alike(other, line)).length;
    return { ...line, alike: coloured.some((other, k) => k !== i && alike(other, line)), dash: DASHES[Math.min(before, DASHES.length - 1)],
      ends: scales && line.rows ? endsOf(line, scales[i]) : null };
  }).filter((line) => line.rows);
  const together = scales ? [lines].filter((there) => there.length)
    : keyed ? [...new Set(lines.map((line) => line.unit || line))].map((one) => lines.filter((line) => (line.unit || line) === one))
    : [lines.filter((line) => line.unit === "%")].filter((there) => there.length);
  const all = together.flat();    // a metric's window begins with its first sample, where that is inside the asked one
  const [from, to] = [Math.min(...all.map((l) => l.from)), Math.max(...all.map((l) => l.to))];
  const drawn = together.map((there) => ({ keyed, own: Boolean(scales), lines: there, unit: there[0].unit, timed: true, from, to,
    scale: keyed && !scales ? scale(...rangeOf(there), there[0].unit) : [0, 50, 100] }));
  if (scales) return drawn;
  const left = Math.max(...drawn.map((one) => leftOf(labelsOf(one))));
  return drawn.map((one) => ({ ...one, left }));
}

// The ends of a line's own scale and its middle: those the block names, two numbers of which the second is higher, or those of the
// round one of its values. The scale of a line that goes over the named highest ends at the highest it is drawn at, so that it doesn't
// lie flat when it matters most.
function endsOf(line, named) {
  const [least, most] = rangeOf([line]);
  const round = scale(least, most, line.unit);
  const [low, high] = Array.isArray(named) && named.length === 2 && named.every(finite) && named[0] < named[1]
    ? [named[0], Math.max(named[1], most)] : [round[0], round[round.length - 1]];
  return [low, (low + high) / 2, high];
}

// The words of a drawing's scale, and how much room they take before it.
const labelsOf = ({ scale: at, unit }) => at.map((v) => amount(v, SIZES[unit] || unit === "s" || unit === "$" ? unit : ""));
const leftOf = (labels) => Math.ceil(Math.max(...labels.map((s) => s.length)) * CHAR) + 8;

// Where an item's values stand in a drawing `width` px wide.
function placed(item, width) {
  const labels = labelsOf(item);
  const left = item.left || leftOf(labels);
  const place = placedIn(item, item.scale[0], item.scale[item.scale.length - 1], left, width - RIGHT, HEIGHT);
  return { ...place, width, scale: item.scale, labels, labelX: left - 6, anchor: ' text-anchor="end"' };
}

// Where those of several lines do, in one: with no key they stand over their rows, and the scale's words at the right.
function placedLines(one, width) {
  if (one.own) return placedOwn(one, width);
  if (one.keyed) return placed(one, width);
  const place = placedIn(one, 0, 100, 1, width - LINES_RIGHT, LINES_HEIGHT);
  return { ...place, width, scale: one.scale, labels: labelsOf(one), labelX: width - LINES_RIGHT + 8, anchor: "" };
}

// Where those with a scale each do: its words are in its line's colour, the first line's before the drawing and the others' behind it. A
// unit of one or two letters stands with them; the key says every one.
function placedOwn(one, width) {
  const axes = one.lines.map(({ hue, unit, ends }) => ({ hue, labels: ends.map((v) => amount(v, SIZES[unit] || unit.length < 3 ? unit : "")) }));
  const [left, ...after] = axes.map(({ labels }) => leftOf(labels));
  const right = width - after.reduce((sum, wide) => sum + wide, after.length ? 0 : RIGHT);
  axes.forEach((axis, i) => {
    axis.x = i ? right + after.slice(0, i).reduce((sum, wide) => sum + wide, 0) : left - 6;
  });
  return { ...placedIn(one, 0, 100, left, right, HEIGHT), width, scale: one.scale, axes };
}

// How high `v` of a line stands: on its own scale, or on the drawing's.
const heightOf = ({ Y }, { ends }) => (v) => Y(ends ? (100 * (v - ends[0])) / (ends[2] - ends[0]) : v);

function placedIn({ from, to, timed }, bottom, top, left, right, height) {
  const wide = Math.max(1, right - left);
  return { from, to, timed, left, right, height, wide, X: (x) => left + ((x - from) / Math.max(1, to - from)) * wide,
    Y: (v) => TOP + ((top - Math.min(top, Math.max(bottom, v))) / (top - bottom)) * (height - TOP - BOTTOM) };
}

const n1 = (v) => v.toFixed(1);

// A drawing's markup: what every one has (its words for a screen reader, the scale's lines, the time), and in it `inner`.
function svg({ width, height, left, right, wide, from, to, timed, scale, labels, labelX, anchor, axes, X, Y }, words, inner) {
  const parts = [`<svg class="plot-svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" ` +
    `aria-label="${esc(words)}">`];
  scale.forEach((v, i) => {
    const y = n1(Y(v));
    parts.push(`<line class="grid" x1="${left}" y1="${y}" x2="${right}" y2="${y}"></line>`,
      ...(axes || [{ x: labelX, labels }]).map((axis) => `<text class="ylabel${axes ? ` own ch-l${axis.hue}` : ""}" x="${axis.x}" y="${n1(Y(v) + 4)}"` +
        `${axes ? ' text-anchor="end"' : anchor}>${esc(axis.labels[i])}</text>`));
  });
  for (const { t, label, day } of timed ? timeTicks(from, to, wide) : []) {
    const x = X(t);
    if (day) parts.push(`<line class="grid" x1="${n1(x)}" y1="${TOP}" x2="${n1(x)}" y2="${height - BOTTOM}"></line>`);
    const half = (label.length * CHAR) / 2;    // a label the edge would cut is left out
    if (x - half >= 0 && x + half <= width + 1) {
      parts.push(`<text class="tlabel" x="${n1(x)}" y="${height - 4}" text-anchor="middle">${esc(label)}</text>`);
    }
  }
  return `${parts.join("")}${inner}</svg>`;
}

// A line's parts, {tone, rows}: a new one after a hole, and where its tone changes, there from the point the last one goes on to.
function piecesOf(rows) {
  const pieces = [];
  let piece = null;
  for (const r of rows) {
    if (piece && r.avg !== null) piece.rows.push(r);
    if (r.avg === null) piece = null;
    else if (!piece || piece.tone !== (r.tone || "")) pieces.push(piece = { tone: r.tone || "", rows: [r] });
  }
  return pieces;
}

const pathAt = ({ X, Y }) => (r, v) => `${n1(X(r.x))} ${n1(Y(v))}`;
const along = (at, rows) => `M${rows.map((r) => at(r, r.avg)).join("L")}${rows.length > 1 ? "" : "h0.1"}`;    // one alone shows as a dot
// what lies between a part of a line and the height `zero`
const under = (at, X, rows, zero) => `M${rows.map((r) => at(r, r.avg)).join("L")}L${n1(X(rows[rows.length - 1].x))} ${n1(zero)}L${n1(X(rows[0].x))} ${n1(zero)}Z`;

function plot(item, width, words) {
  const place = placed(item, width);
  const { X, Y, scale } = place;
  const at = pathAt(place);
  const zero = Y(0);    // or the nearest there is to it
  const parts = [];
  // a light wash between the line and zero, and around the line what each slice's values range over, where that shows
  const banded = item.rows.some((r) => r.avg !== null && Y(r.lo) - Y(r.hi) > BAND_PX);
  const lines = {};    // by their tone
  for (const { tone, rows: g } of piecesOf(item.rows)) {
    lines[tone] = (lines[tone] || "") + along(at, g);
    if (g.length < 2) continue;
    parts.push(`<path class="wash${tone}" d="${under(at, X, g, zero)}"></path>`);
    if (banded) {
      const around = g.map((r) => at(r, r.hi)).concat(g.map((r) => at(r, r.lo)).reverse());
      parts.push(`<path class="band${tone}" d="M${around.join("L")}Z"></path>`);
    }
  }
  parts.push(...Object.entries(lines).map(([tone, line]) => `<path class="avg${tone}" d="${line}"></path>`),
    `<circle class="last${item.tone || ""}" cx="${n1(X(item.last[0]))}" cy="${n1(Y(item.last[1]))}" r="5"></circle>`);
  return svg(place, words, parts.join(""));
}

const dashed = (line) => (line.dash ? ` stroke-dasharray="${line.dash}"` : "");

// Several lines in one drawing. Memory moves slowly: it has a light wash under it and stands behind the others.
function plotLines(one, width, words) {
  const place = placedLines(one, width);
  const ground = (line) => line.kind === "memory";
  return svg(place, words, [...one.lines.filter(ground), ...one.lines.filter((line) => !ground(line))].map((line) => {
    const at = pathAt({ X: place.X, Y: heightOf(place, line) });
    const pieces = piecesOf(line.rows);
    const wash = ground(line) ? pieces.filter((g) => g.rows.length > 1).map((g) => under(at, place.X, g.rows, place.Y(0))).join("") : "";
    const tones = line.coloured ? [...new Set(pieces.map((g) => g.tone))] : [""];
    return `<g class="ch-l${line.hue}">${wash ? `<path class="wash" d="${wash}"></path>` : ""}` +
      tones.map((tone) => `<path class="avg${tone}" d="${pieces.filter((g) => !line.coloured || g.tone === tone).map((g) =>
        along(at, g.rows)).join("")}"${dashed(line)}></path>`).join("") + "</g>";
  }).join(""));
}

// A drawing of several lines and which is which: those of a block with `kinds` stand over the rows that say the same in numbers, in the
// same colours, so that only two of one colour are named, under it; those of one with `colors` have all their words over it.
function linesHtml(one, k, width, now) {
  const mark = (cls, dash) => `<svg class="ch-d ch-l${cls}" width="20" height="8" aria-hidden="true"><path class="avg" d="M1 4H19"${dash}></path></svg>`;
  const named = (line) => `<span class="nowrap">${mark(line.hue, dashed(line))}${esc(line.name)}</span>`;
  const said = (line) => {
    const [low, high] = [line.low[1], line.high[1]];
    const range = `${esc(line.name)} <b>${esc(amount(low, line.unit) === amount(high, line.unit) ? amount(low, line.unit) : spread(low, high, line.unit))}</b>`;
    const tones = tonesOf(line).map(([tone, word]) => `<span class="nowrap">${mark(tone || line.hue, dashed(line))}${esc(word)}</span>`);
    return tones.length ? `<span class="ch-e">${range}</span> ${tones.join(" ")}` : `<span class="ch-e">${mark(line.hue, dashed(line))}${range}</span>`;
  };
  const key = one.lines.filter((line) => one.keyed || line.alike).map(one.keyed ? said : named).join(" ");
  const words = one.lines.map((line) => `${line.name}: ${wordsOf(line, now).join(", ")}`).join("; ");
  const parts = [`<div class="ch-p">${plotLines(one, width, words)}</div>`, key ? `<p class="ch-s ch-k">${key}</p>` : ""];
  return `<div class="ch" data-i="lines${k}">${(one.keyed ? parts.reverse() : parts).join("")}</div>`;
}

// The tones that a line with a state has in the drawing (a hole is not drawn), each with its word.
const tonesOf = ({ coloured, rows, words }) => (coloured ? [[" on", words[1]], ["", words[0]], [" unknown", "not known"]]
  .filter(([tone]) => rows.some((r) => r.avg !== null && r.tone === tone)) : []);

// Which colour is which, of those: a square and its word.
function keyHtml(item) {
  const there = tonesOf(item);
  return there.length ? `<p class="ch-s ch-k">${there.map(([tone, word]) =>
    `<span class="nowrap"><span class="ch-c${tone}"></span>${esc(word)}</span>`).join(" ")}</p>` : "";
}

const noData = (name, why) => `<p class="nodata">${name ? `${esc(name)}: ` : ""}no data${why ? ` (${esc(why)})` : ""}</p>`;

// The value a line ends at, with the word of its state and, where it is from before the window's end, its time.
const lastOf = (item, now) => [amount(item.last[1], item.unit), item.word || "", item.old ? `(${when(item.last[0], now)})` : ""];

// What a line says in words: that, since when there is a history, its lowest and its highest.
function wordsOf(item, now) {
  const at = (what) => (item.timed ? ` (${when(what[0], now)})` : "");
  // one sample: no change could be seen, and its lowest is its highest
  const words = item.count < 2 ? [] : item.low[1] === item.high[1] ? ["no change"]
    : [`lowest ${amount(item.low[1], item.unit)}${at(item.low)}`,
      `highest ${amount(item.high[1], item.unit)}${beyond(item.low[1], item.high[1], item.unit)}${at(item.high)}`];
  if (item.first) words.unshift(`since ${when(item.first, now)}`);
  return [lastOf(item, now).filter(Boolean).join(" "), ...words];
}

function itemHtml(item, i, width, now, said) {
  const source = said ? `<p class="ch-src">${esc(item.source)}</p>` : "";    // the name is Claude's: what was measured is ours
  if (!item.rows) return noData(item.name, item.error) + source;
  const [last, word, then] = lastOf(item, now);
  const words = wordsOf(item, now);
  return `<div class="ch" data-i="${i}">` +
    `<div class="ch-h"><span class="ch-n">${esc(item.name)}</span> <span class="ch-v">${esc(last)}</span>` +
    `${word ? ` <span class="ch-w${item.coloured ? item.tone : " plain"}">${esc(word)}</span>` : ""}` +
    `${then ? ` <span class="ch-at">${esc(then)}</span>` : ""}</div>` +
    (words.length > 1 ? `<p class="ch-s">${words.slice(1).map((w) => `<span class="nowrap">${esc(w)}</span>`).join("&nbsp;· ")}</p>` : "") + keyHtml(item) +
    `<div class="ch-p">${plot(item, width, `${item.name}: ${words.join(", ")}`)}</div>${source}</div>`;
}

// The line under a chart that says how many of its block's lines it does not draw, when any.
const leftOut = (n) => (n ? `<p class="nodata">… ${n} more not shown</p>` : "");

const DAY_SIGNS = { failed: "✕", mended: "!" };    // beside the colour
const square = (day) => `<i class="d-${esc(day)}">${DAY_SIGNS[day] || ""}</i>`;

// A chart of days as markup, from GET /api/days: a row for each result, a square for each day with a sign in one that failed,
// and under them what the squares that ask for a word mean. `days` holds each day's start. A row named by its host alone has the
// host's own look (`hue`).
function daysHtml(spec, { rows = [], days = [], words = {}, error } = {}, now, hue) {
  const title = typeof spec.title === "string" && spec.title ? `<p class="ch-t">${esc(spec.title)}</p>` : "";
  const more = leftOut(chartMetrics(spec).more);
  if (!rows.length) return title + noData("", error) + more;
  const bad = (row) => row.days.map((d, k) => (d === "good" ? "" : `${when(days[k], now, false)} ${words[d]}`)).filter(Boolean);
  const named = (row) => (row.name === row.host ? `<span class="fname${esc(hue(row.name))}">${esc(row.name)}</span>` : esc(row.name));
  const there = ["failed", "mended", "none"].filter((d) => rows.some((row) => row.days.includes(d)));
  return `${title}<div class="days">${rows.map((row, i) => `<div class="day-r" data-i="${i}"><span class="day-n">${named(row)}</span>` +
    `<span class="ch-p day-s" role="img" aria-label="${esc(`${row.name}: ${bad(row).join(", ") || words.good}`)}">` +
    `${row.days.map(square).join("")}</span></div>`).join("")}</div>` +
    (there.length ? `<p class="ch-s day-w">${there.map((d) => `<span class="nowrap">${square(d)} ${esc(words[d])}</span>`).join(" ")}</p>` : "") +
    more;
}

// What stands under a finger or the mouse in row `i` of a chart of days, on its square `k`.
export function readDay([said], i, k, now) {
  const day = said.rows[i].days[k];
  return { value: when(said.days[k], now, false), range: said.words[day] };
}

// A block's drawings: its lines together (drawnTogether), and every other item under them by itself. With `kinds` a metric that has no
// history yet has no line, and one whose request failed is named under the drawing with why; where none has a line, that is said once.
function drawings(spec, items, width, now, said) {
  const together = drawnTogether(spec, items);
  // a 404 is the server's answer for a metric it has no history of (yet), and says nothing; any other error is a line lost
  const lost = shares(spec) && Array.isArray(spec.kinds) ? items.filter((item) => !item.rows && item.error && !item.error.startsWith("404 ")) : [];
  const alone = items.map((item, i) => (apart(spec, item) ? itemHtml(item, i, width, now, said) : "")).join("");
  if (!together.length && !alone) return noData("", (lost[0] || items.find((item) => item.error) || {}).error);
  return together.map((drawing, k) => linesHtml(drawing, k, width, now)).join("") + lost.map((item) => noData(item.name, item.error)).join("") + alone;
}

// A block's charts as markup. `width`: of their place, in px; `now`: the hub's time; `range`: the window the detail's row
// has chosen ("": no row); `said`: the block is Claude's; `hue`: the classes a host's name has beside its own (app.js hueOf).
export function renderChart(spec, data, { width = 346, now = Date.now() / 1000, range = "", said = false, hue = () => "" } = {}) {
  if (ofDays(spec)) return daysHtml(spec, (data || [])[0], now, hue);
  const items = chartItems(spec, data);
  const own = ownNumbers(spec);
  const { own: named, more: left } = own ? {} : chartMetrics(spec);
  const title = typeof spec.title === "string" ? spec.title : "";
  // one chart that isn't named goes by the block's title
  const alone = Boolean(title) && items.length === 1 && !named;
  if (alone) items[0].name = title;
  // its heading says so, or its key; a line of the one drawing of `kinds` has neither, so the title stands over it
  const headed = alone && (!Array.isArray(spec.kinds) || apart(spec, items[0]));
  const more = own ? Math.max(0, Object.keys(spec.series).length - MAX_METRICS) : left;
  return (title && !headed ? `<p class="ch-t">${esc(title)}</p>` : "") +
    (range ? `<div class="ranges" role="group" aria-label="How far back">${RANGES.map(([since, label]) =>
      `<button type="button" class="range" data-since="${since}" aria-pressed="${since === range}">${label}</button>`).join("")}</div>` : "") +
    drawings(spec, items, width, now, said) + leftOut(more);
}

// What a slice ranges over, "" where that says the same as its value.
function within({ lo, avg, hi }, unit) {
  const range = spread(lo, hi, unit);
  return range === spread(avg, avg, unit) ? "" : range;
}

// What stands under a finger or the mouse `px` from the left of drawing `i`: {x, y} of the nearest row there, its value, the
// word and the tone of its state ("" for none), what it ranges over within its slice ("" when that says the same) and its time.
// null where nothing is drawn. Of a drawing of several lines (`i` is "lines" and which of them): {x, time, lines}, each line that was
// measured then with its name, its value, its y, the class of its colour, the word of its state and, where the lines have a key, what
// it ranges over within its slice.
export function readChart(spec, data, i, px, { width, now }) {
  const items = chartItems(spec, data);
  const together = String(i).startsWith("lines") ? drawnTogether(spec, items)[Number(String(i).slice(5))] : null;
  const several = together ? together.lines : [];
  const item = several[0] || items[i];
  if (!item || !item.rows) return null;
  const place = together ? placedLines(together, width) : placed(item, width);
  const { X, Y } = place;
  const slice = (place.to - place.from) / Math.round(width / 2);
  const nearest = (rows, x) => rows.reduce((best, r) => (r.avg !== null && (!best || Math.abs(X(r.x) - x) < Math.abs(X(best.x) - x)) ? r : best), null);
  const best = nearest((several.length ? several : [item]).flatMap((one) => one.rows), px);
  // a slice of days has no time of day; how long one is comes from the slices asked for, not from those that have data
  const time = item.timed ? when(best.x, now, slice < DAY_S) : "";
  if (several.length) {
    // a line says nothing in its hole; two lines' slices need not begin alike, so one that ends a slice before still counts
    const there = (line) => piecesOf(line.rows).find(({ rows: g }) => best.x >= g[0].x - slice && best.x <= g[g.length - 1].x + slice);
    return { x: X(best.x), time, lines: several.filter(there).map((line) => {
      const r = nearest(there(line).rows, X(best.x));
      return { name: line.name, value: amount(r.avg, line.unit), y: heightOf(place, line)(r.avg), hue: (line.coloured && r.tone) || line.hue,
        word: (line.coloured && r.word) || "", range: together.keyed ? within(r, line.unit) : "" };
    }) };
  }
  return { x: X(best.x), y: Y(best.avg), value: amount(best.avg, item.unit), word: best.word || "", tone: best.tone || "",
    range: within(best, item.unit), time };
}

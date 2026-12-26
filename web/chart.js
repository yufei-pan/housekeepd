// Chart blocks as inline SVG (docs/design.md, The markdown stream). Two forms (hkcore/term.py _chart):
//   {"title", "metric" | "metrics": [...], "host", "since" | "from", "to"}: history from /api/history,
//     drawn per metric as a min..max band with the average as a line, on an axis of the hub's time;
//   {"title", "series": {"name": [numbers, ...]}}: numbers the tool computed itself, drawn as given.
// Each series gets its own small chart (its own scale), stacked: pack volts, SOC and load share no axis.
// Every name and label goes through esc().
import { esc } from "./md.js";

const W = 400;
const H = 104;
const LEFT = 46;
const RIGHT = 8;
const TOP = 18;
const BOTTOM = 18;
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

const MAX_ROWS = 600;
export const MAX_METRICS = 8;    // per chart: a tool's chart block cannot fan out into many history requests

const finite = (v) => typeof v === "number" && Number.isFinite(v);

// The metric names a history chart asks for: at most MAX_METRICS, and how many more were left out.
export function chartMetrics(spec) {
  const names = (Array.isArray(spec.metrics) ? spec.metrics : [spec.metric])
    .filter((n) => (typeof n === "string" && n) || finite(n)).map(String);
  return { names: names.slice(0, MAX_METRICS), more: Math.max(0, names.length - MAX_METRICS) };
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

export function fmt(v) {
  if (!finite(v)) return "";
  const a = Math.abs(v);
  if (a >= 10000) return String(Math.round(v));
  return String(Number(v.toPrecision(4)));
}

// The hub's wall clock. Every time the page draws is read here, in the zone the server's own words are in ("since 14:05"),
// wherever the phone is; the server names it (`zone`, in the status and in a case's detail).
const clockIn = (timeZone) => new Intl.DateTimeFormat("en-US", { timeZone, hourCycle: "h23", month: "numeric",
  day: "numeric", hour: "numeric", minute: "numeric" });
let clock = clockIn();

export function setZone(name) {
  try {
    clock = clockIn(name || undefined);
  } catch {
    // a name this browser doesn't know: the clock stays as it was
  }
}

// {month, day, hour, minute} at `t` (seconds).
export function wall(t) {
  return Object.fromEntries(clock.formatToParts(t * 1000).map((p) => [p.type, Number(p.value)]));
}

const pad = (n) => String(n).padStart(2, "0");
export const hourLabel = (d) => `${pad(d.hour)}:${pad(d.minute)}`;
const dateLabel = (d) => `${MONTHS[d.month - 1]} ${d.day}`;

// Tick times (seconds) and labels on the wall clock's own boundaries, at most about six.
export function timeTicks(t0, t1) {
  const span = t1 - t0;
  if (!(span > 0)) return [];
  const ticks = [];
  const minuteSteps = [5, 10, 15, 30, 60, 120, 180, 360, 720];
  const step = minuteSteps.find((m) => span / 60 / m <= 6);
  if (step !== undefined) {
    const inc = step < 60 ? 60 : 900;    // check every minute, or every quarter hour (half-hour zones too)
    for (let t = Math.ceil(t0 / inc) * inc; t <= t1; t += inc) {
      const d = wall(t);
      if (step < 60 ? d.minute % step === 0 : d.minute === 0 && d.hour % (step / 60) === 0) {
        const midnight = d.hour === 0 && d.minute === 0;
        ticks.push({ t, label: midnight && span > 86400 ? dateLabel(d) : hourLabel(d) });
      }
    }
    return ticks;
  }
  const days = [1, 2, 7, 14, 30, 61, 91, 183].find((n) => span / 86400 / n <= 6) || 365;
  let t = Math.ceil(t0 / 900) * 900;
  for (let k = 0; ; k += 1) {
    while (wall(t).day === wall(t - 900).day) t += 900;    // to the first quarter hour of a day
    if (t > t1) return ticks;
    if (k % days === 0) ticks.push({ t, label: dateLabel(wall(t)) });
    t += 23 * 3600;    // the shortest day there is, where a clock goes forward
  }
}

// Runs of points without a big gap (a host that was off is not bridged by a straight line).
function runs(xs) {
  if (xs.length < 3) return [xs.map((_, i) => i)];
  const gaps = xs.slice(1).map((x, i) => x - xs[i]).sort((a, b) => a - b);
  const limit = Math.max(gaps[Math.floor(gaps.length / 2)] * 5, 1e-9);
  const out = [[0]];
  for (let i = 1; i < xs.length; i += 1) {
    if (xs[i] - xs[i - 1] > limit) out.push([]);
    out[out.length - 1].push(i);
  }
  return out;
}

const n1 = (v) => v.toFixed(1);

function line(pts) {
  if (pts.length === 1) return `M${n1(pts[0][0])} ${n1(pts[0][1])}h0.1`;    // a single point shows as a dot
  return pts.map(([x, y], i) => `${i ? "L" : "M"}${n1(x)} ${n1(y)}`).join("");
}

// At most `n` rows: equal slices of the x range, each the min of its lows, the mean of its averages and the
// max of its highs (a year of 5-minute history is ~105k rows; the chart is 346 units wide).
export function downsample(rows, n = MAX_ROWS) {
  if (rows.length <= n) return rows;
  const x0 = rows[0].x;
  const span = rows[rows.length - 1].x - x0 || 1;
  const out = [];
  let cur = null;
  let slot = -1;
  for (const r of rows) {
    const k = Math.min(n - 1, Math.floor(((r.x - x0) / span) * n));
    if (k !== slot) {
      if (cur) out.push({ x: cur.x / cur.n, lo: cur.lo, avg: cur.sum / cur.n, hi: cur.hi });
      cur = { x: 0, n: 0, lo: Infinity, sum: 0, hi: -Infinity };
      slot = k;
    }
    cur.x += r.x;
    cur.n += 1;
    cur.sum += r.avg;
    if (r.lo < cur.lo) cur.lo = r.lo;
    if (r.hi > cur.hi) cur.hi = r.hi;
  }
  out.push({ x: cur.x / cur.n, lo: cur.lo, avg: cur.sum / cur.n, hi: cur.hi });
  return out;
}

// One series as an <svg>. rows: [{x, lo, avg, hi}] sorted by x; timed: x is a Unix time.
function plot(name, all, timed) {
  const rows = downsample(all);
  const xs = rows.map((r) => r.x);
  let lo = Infinity;
  let hi = -Infinity;
  for (const r of rows) {    // a loop, not Math.min(...rows): spreading 100k+ arguments throws
    if (r.lo < lo) lo = r.lo;
    if (r.hi > hi) hi = r.hi;
  }
  const [ymin, ymax] = hi > lo ? [lo, hi] : [lo - 1, hi + 1];
  const x0 = xs[0];
  const x1 = xs[xs.length - 1];
  const pw = W - LEFT - RIGHT;
  const ph = H - TOP - BOTTOM;
  const X = (x) => LEFT + (x1 > x0 ? ((x - x0) / (x1 - x0)) * pw : pw / 2);
  const Y = (v) => TOP + ((ymax - v) / (ymax - ymin)) * ph;
  const last = all[all.length - 1].avg;
  const parts = [
    `<svg class="plot-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(name)}">`,
    `<title>${esc(name)}</title>`,
    `<text class="series" x="${LEFT}" y="12">${esc(name)}</text>`,
    `<text class="last" x="${W - RIGHT}" y="12" text-anchor="end">${esc(fmt(last))}</text>`,
    `<line class="grid" x1="${LEFT}" y1="${TOP}" x2="${W - RIGHT}" y2="${TOP}"></line>`,
    `<line class="grid" x1="${LEFT}" y1="${TOP + ph}" x2="${W - RIGHT}" y2="${TOP + ph}"></line>`,
    `<text class="ylabel" x="${LEFT - 4}" y="${TOP + 4}" text-anchor="end">${esc(fmt(ymax))}</text>`,
    `<text class="ylabel" x="${LEFT - 4}" y="${TOP + ph}" text-anchor="end">${esc(fmt(ymin))}</text>`,
  ];
  const groups = runs(xs);
  if (rows.some((r) => r.hi > r.lo)) {
    for (const g of groups) {
      if (g.length < 2) continue;
      const top = g.map((i) => `${n1(X(rows[i].x))},${n1(Y(rows[i].hi))}`);
      const bottom = g.slice().reverse().map((i) => `${n1(X(rows[i].x))},${n1(Y(rows[i].lo))}`);
      parts.push(`<polygon class="band" points="${top.concat(bottom).join(" ")}"></polygon>`);
    }
  }
  const d = groups.map((g) => line(g.map((i) => [X(rows[i].x), Y(rows[i].avg)]))).join("");
  parts.push(`<path class="avg" d="${d}"></path>`);
  if (timed) {
    for (const { t, label } of timeTicks(x0, x1)) {
      const x = X(t);
      const anchor = x < LEFT + 16 ? "start" : x > W - RIGHT - 16 ? "end" : "middle";
      parts.push(`<line class="tick" x1="${n1(x)}" y1="${TOP + ph}" x2="${n1(x)}" y2="${TOP + ph + 3}"></line>`);
      parts.push(`<text class="tlabel" x="${n1(x)}" y="${H - 3}" text-anchor="${anchor}">${esc(label)}</text>`);
    }
  }
  parts.push("</svg>");
  return parts.join("");
}

function noData(name, why) {
  return `<p class="nodata">${name ? `${esc(name)}: ` : ""}${esc(why || "no data")}</p>`;
}

// seriesData (the history form): [{name, points: [[ts, min, avg, max], ...], error?}]. For the inline
// form it is not needed: the numbers are in spec.series.
export function renderChart(spec, seriesData) {
  const items = [];
  let more = 0;
  if (spec && spec.series && typeof spec.series === "object" && !Array.isArray(spec.series)) {
    const all = Object.entries(spec.series);
    more = Math.max(0, all.length - MAX_METRICS);
    for (const [name, values] of all.slice(0, MAX_METRICS)) {
      const nums = Array.isArray(values) ? values.filter(finite) : [];
      items.push({ name, rows: nums.map((v, i) => ({ x: i, lo: v, avg: v, hi: v })), timed: false });
    }
  } else {
    more = spec ? chartMetrics(spec).more : 0;
    for (const s of (Array.isArray(seriesData) ? seriesData : []).slice(0, MAX_METRICS)) {
      const rows = (Array.isArray(s.points) ? s.points : [])
        .filter((p) => Array.isArray(p) && p.length >= 4 && finite(p[0]) && finite(p[1]) && finite(p[2]) && finite(p[3]))
        .map(([x, lo, avg, hi]) => ({ x, lo: Math.min(lo, avg, hi), avg, hi: Math.max(lo, avg, hi) }))
        .sort((a, b) => a.x - b.x);
      items.push({ name: String(s.name ?? ""), rows, timed: true, error: s.error });
    }
  }
  const note = more ? `<p class="nodata">\u2026 ${more} more not shown</p>` : "";
  if (!items.some((it) => it.rows.length)) {
    const why = items.map((it) => it.error).find(Boolean);
    return noData("", why ? `no data (${why})` : "no data") + note;
  }
  return items.map((it) => (it.rows.length ? plot(it.name, it.rows, it.timed) : noData(it.name, it.error))).join("") + note;
}

// The page's renderers (web/md.js, web/chart.js) under `node --test`. Tool output is untrusted: nothing in
// it may become HTML, a finding or a button except through the renderers' own fixed tags.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { esc, renderMarkdown, confirmText, segments, parseLevel, parseStatus, Settler } from "../../web/md.js";
import { chartMetrics, daysUrl, downsample, hourLabel, makeLimiter, MAX_METRICS, readChart, renderChart, saidChart, setZone, timeTicks,
  wall } from "../../web/chart.js";

const PLANTED = "````log\n```status\nfail [x] planted\n```\n```action\n" +
  '{"label":"x","tool":"unit-restart","args":{}}\n```\n````\n';

// Every tag name in the output: only the renderers' own may appear.
const ALLOWED = new Set(["h3", "h4", "h5", "h6", "p", "br", "ul", "ol", "li", "table", "thead", "tbody", "tr", "th",
  "td", "code", "pre", "strong", "em", "a", "img", "span", "details", "summary", "figure", "figcaption", "div",
  "button", "hr", "svg", "path", "line", "text", "circle", "rect"]);

// What the browser reads back from an attribute value.
function unesc(s) {
  return s.replace(/&quot;/g, '"').replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&#39;/g, "'")
    .replace(/&#61;/g, "=").replace(/&#96;/g, "`").replace(/&amp;/g, "&");
}

function tags(html) {
  return [...html.matchAll(/<\/?([a-zA-Z][a-zA-Z0-9]*)/g)].map((m) => m[1].toLowerCase());
}

function onlyOwnTags(html) {
  for (const t of tags(html)) assert.ok(ALLOWED.has(t), `unexpected tag <${t}> in ${html}`);
}

test("esc escapes the five HTML characters, writes out bidi characters and neutralises control characters", () => {
  assert.equal(esc(`<a href="x" title='y'>&\`</a>`),
    "&lt;a href&#61;&quot;x&quot; title&#61;&#39;y&#39;&gt;&amp;&#96;&lt;/a&gt;");
  assert.equal(esc("a\u202eb\u0007c\td\ne"), "a\\u202eb\ufffdc\td\ne");
  assert.equal(esc(null), "");
  assert.equal(esc(42), "42");
});

test("script and event handlers are text", () => {
  const h = renderMarkdown('<script>alert(1)</script> <img src=x onerror=alert(1)>', {});
  assert(!h.includes("<script") && !/\son\w+=/i.test(h.replace(/&[a-z]+;/g, "")));
  assert(!h.includes("<img"));
  assert(h.includes("&lt;script&gt;"));
  onlyOwnTags(h);
  // raw HTML in every place text can go
  const everywhere = renderMarkdown(
    "# <b onclick=x>h</b>\n- <svg onload=alert(1)>\n| <iframe> | b |\n|---|---|\n| <x> | `<y>` |\n" +
    "**<i>bold</i>** _<u>it</u>_ [<b>l</b>](https://ok/) ![<s>](a.png)\n" +
    "```status\nfail [<k>] <script>alert(1)</script>\n```\n```metrics\n<m> 1\n```\n" +
    "```log title <t>\n<script>x</script>\n```\n```chart\n{\"title\": \"<script>\"}\n```\n" +
    "```action\n{\"label\": \"<script>\", \"tool\": \"<t>\", \"args\": {\"<a>\": \"<b>\"}}\n```\n```sh\n<pre>\n```\n",
    { runId: 1 });
  onlyOwnTags(everywhere);
  assert(!/<(script|iframe|svg|b|i|u|s|x|y|t|k|m)[\s>]/i.test(everywhere));
});

test("javascript links are dropped", () => {
  for (const url of ["javascript:alert(1)", "JavaScript:alert(1)", " javascript:alert(1)", "\x01javascript:alert(1)",
    "java\tscript:alert(1)", "data:text/html,<script>alert(1)</script>", "vbscript:x", "file:///etc/passwd",
    "\\\\evil/x", "java&#115;cript:alert(1)"]) {
    const h = renderMarkdown(`[x](${url})`, {});
    assert(!/href="(?!https?:|\/|#|[A-Za-z0-9_.~-])/i.test(h), url + " -> " + h);
    assert(!/href="[^"]*(javascript|data:|vbscript|file:)/i.test(h), url + " -> " + h);
    onlyOwnTags(h);
  }
  const ok = renderMarkdown("[a](https://example.com/x?y=1&z=2) [b](http://h/) [c](report.txt) [d](#top)", {});
  assert(ok.includes('href="https://example.com/x?y&#61;1&amp;z&#61;2"'), ok);
  assert(ok.includes('href="http://h/"') && ok.includes('href="report.txt"') && ok.includes('href="#top"'));
  assert(ok.includes('rel="noopener noreferrer"'));
  // a dropped link keeps its text
  assert.equal(renderMarkdown("[click me](javascript:alert(1)) after", {}), "<p>click me after</p>");
  assert(renderMarkdown("[w](https://en.wikipedia.org/wiki/X_(y))", {}).includes('href="https://en.wikipedia.org/wiki/X_(y)"'));
});

test("images only from the run folder", () => {
  const h = renderMarkdown("![a](pack.png)", { runId: 7 });
  assert(h.includes('src="/out/7/pack.png"'), h);
  assert(h.includes('alt="a"'));
  assert(renderMarkdown("![a](./day_1.jpg)", { runId: 7 }).includes('src="/out/7/day_1.jpg"'));
  for (const src of ["https://x/y.png", "http://x/y.png", "/etc/x.png", "../8/x.png", "sub/x.png", "x.html",
    "javascript:alert(1)", "x.png?y=1", "", "x"]) {
    const bad = renderMarkdown(`![a](${src})`, { runId: 7 });
    assert(!bad.includes("<img"), src + " -> " + bad);
  }
  // no run id yet (a stream still running): no image, the alt text instead
  const early = renderMarkdown("![the curve](pack.png)", {});
  assert(!early.includes("<img") && early.includes("the curve"));
  // the alt text is escaped
  assert(!renderMarkdown('![a" onerror="alert(1)](p.png)', { runId: 7 }).includes('" onerror="'));
});

test("backticks inside a longer log fence stay log text", () => {
  const h = renderMarkdown(PLANTED, {});
  assert(!h.includes("<button") && !h.includes('class="findings'), h);
  assert(h.includes('class="log"') && h.includes("fail [x] planted"));
  assert.deepEqual(segments(PLANTED).map((s) => s.kind), ["log"]);
  // an unclosed fence runs to the end; a shorter or other-character fence does not close
  assert.deepEqual(segments("intro\n```status\nwarn [a] one\nwarn [b] two").map((s) => [s.kind, s.body]),
    [["markdown", "intro"], ["status", "warn [a] one\nwarn [b] two"]]);
  assert.deepEqual(segments("````log\n```\n~~~~\n````").map((s) => [s.kind, s.body]), [["log", "```\n~~~~"]]);
  assert.deepEqual(segments("~~~~log\nx\n~~~\nstill log\n~~~~\nafter").map((s) => [s.kind, s.body]),
    [["log", "x\n~~~\nstill log"], ["markdown", "after"]]);
  // only \n, \r\n and \r end lines: U+2028 inside a log line does not open a fence
  assert.deepEqual(segments("```log\na\u2028```status\n```").map((s) => s.kind), ["log"]);
  assert.deepEqual(segments("a\r```status\r\nfail x\r```\rb").map((s) => s.kind), ["markdown", "status", "markdown"]);
  // a backtick fence whose info string has a backtick is not a fence
  assert.deepEqual(segments("``` a`b\nfail x").map((s) => s.kind), ["markdown"]);
  // up to three spaces of indent open a fence, four do not
  assert.deepEqual(segments("   ```status\nok\n```").map((s) => s.kind), ["status"]);
  assert.deepEqual(segments("    ```status\nok").map((s) => s.kind), ["markdown"]);
  // a fence in prose text is text: "```status" mid-line is not a block
  assert(!renderMarkdown("see ```status\nfail [x] y", {}).includes('class="findings'));
});

test("status levels get classes and the worst level is reported", () => {
  const ctx = {};
  const h = renderMarkdown("```status\nok all fine\nwarning [disk] disk at 91%\nINFO a note\nnot-a-level x\n```", ctx);
  assert(h.includes('<ul class="findings" data-worst="warn">'), h);
  assert(h.includes('class="lvl-ok"') && h.includes('class="lvl-warn"') && h.includes('class="lvl-note"'));
  assert(h.includes("disk at 91%") && h.includes("not-a-level x"));
  assert.equal(ctx.worst, "warn");
  const ctx2 = {};
  renderMarkdown("```status\nnote a\n```\n```status\ncrit [k] b\n```\n```status\nok c\n```", ctx2);
  assert.equal(ctx2.worst, "fail");
  const ctx3 = {};
  renderMarkdown("plain text", ctx3);
  assert.equal(ctx3.worst, "ok");
  // the key never shows up as markup
  assert(!renderMarkdown('```status\nfail [<b class="x">] t\n```', {}).includes("<b"));
});

test("an unknown line is read apart and draws nothing", () => {
  // blocks.py _parse_status: `unknown [<key>] <words>` names a key the tool could not look at; it is no finding
  assert.deepEqual(parseStatus("warn [k] shown\nunknown [disk:/a] /a did not answer\nUNKNOWN: [__proto__]\nunknown x"),
    { findings: [{ level: "warn", key: "k", text: "shown" }], bad: ["unknown x"],
      unknown: { "disk:/a": "/a did not answer", ["__proto__"]: "" } });
  assert.equal(Object.keys(parseStatus("unknown [__proto__] p").unknown)[0], "__proto__");    // an own key, kept
  const ctx = {};
  const h = renderMarkdown("```status\nwarn [k] shown\nunknown [disk:/a] /a did not answer\n```", ctx);
  assert(h.includes("shown") && !h.includes("did not answer") && !h.includes("unknown"), h);
  assert.equal(ctx.worst, "warn");
});

test("action JSON is escaped into data-action", () => {
  const body = '{"label": "Restart \\"smbd\\" <now>", "tool": "unit-restart", ' +
    '"args": {"unit": "smbd\\"><script>alert(1)</script>", "n": 3, "b": true}}';
  const h = renderMarkdown("```action\n" + body + "\n```", { host: "hub" });
  const m = h.match(/<button class="action" type="button" data-action="([^"]*)">([^<]*)<\/button>/);
  assert(m, h);
  assert(!m[1].includes("<") && !m[1].includes(">") && m[1].includes("&quot;"));
  assert.deepEqual(JSON.parse(unesc(m[1])), { label: 'Restart "smbd" <now>', tool: "unit-restart", host: "hub",
    args: { unit: 'smbd"><script>alert(1)</script>', n: "3", b: "true" } });
  assert.equal(m[2], "Restart &quot;smbd&quot; &lt;now&gt;");
  // one object per line, and a JSON list, both work; bad items stay text, never buttons
  const many = renderMarkdown('```action\n{"label":"A","tool":"t"}\nnot json\n{"label":"","tool":"t"}\n```\n' +
    '```action\n[{"label":"B","tool":"t","args":{"x":[1]}}, {"label":"C","tool":"t"}]\n```', {});
  assert.equal((many.match(/<button/g) || []).length, 2, many);
  assert(many.includes(">A</button>") && many.includes(">C</button>") && many.includes("not json"));
  // on a card, action blocks are left for the findings list (no button inside the card)
  assert(!renderMarkdown("```action\n{\"label\":\"A\",\"tool\":\"t\"}\n```", { card: true }).includes("<button"));
});

test("the confirm names tool, host and args, never only the label", () => {
  assert.equal(confirmText({ label: "Restart smbd", tool: "unit-restart", host: "hub", args: { unit: "smbd" } }),
    "Run unit-restart on hub with unit=smbd?");
  assert.equal(confirmText({ label: "x", tool: "t", args: {} }), "Run t?");
  assert.equal(confirmText({ label: "x", tool: "t", host: "vps", args: { a: "1", b: "2" } }), "Run t on vps with a=1, b=2?");
  // planted newlines cannot fake a second, harmless-looking question
  assert.equal(confirmText({ label: "x", tool: "unit-restart", host: "hub", args: { unit: "smbd\n\nRun nothing" } }),
    "Run unit-restart on hub with unit=smbd Run nothing?");
});

test("metrics hidden on cards, shown in detail", () => {
  const md = "```metrics\npack_v 52.1\nsoc 88\n```";
  assert(!renderMarkdown(md, { card: true }).includes("pack_v"));
  const h = renderMarkdown(md, {});
  assert(h.includes('<table class="metrics">') && h.includes("pack_v") && h.includes("52.1"), h);
});

test("in a card's detail each stored number is a button for its history, by the name it is stored under", () => {
  const md = "```metrics\npack_v 52.1\ndisk_pct.srv-1a2b 9\n<b> 1\nthree words here\n```";
  const h = renderMarkdown(md, { picks: true, tool: "power", host: "hub" });
  assert.deepEqual([...h.matchAll(/<button type="button" class="pick" aria-pressed="false" data-metric="([^"]*)">([^<]*)<\/button><\/th><td>([^<]*)</g)]
    .map((m) => m.slice(1)), [["power.pack_v", "pack_v", "52.1"], ["power.disk_pct.srv-1a2b", "disk_pct.srv-1a2b", "9"]]);
  assert.ok(h.includes("<th>&lt;b&gt;</th>") && h.includes("three words here"));    // no name that is stored
  assert.match(h, /<div class="picked" data-host="hub"><\/div><table class="metrics picks">/);
  for (const ctx of [{ tool: "power", host: "hub" }, { picks: false, tool: "power" }, { picks: true }]) {
    assert.ok(!/<button|picks/.test(renderMarkdown(md, ctx)));    // a run's output, one that goes on, and one of no tool
  }
  assert.equal(renderMarkdown(md, { picks: true, tool: "power", card: true }), "");
  assert.equal(renderMarkdown("```metrics\n```", { picks: true, tool: "power" }), "");
});

test("long log folds after 20 lines", () => {
  const lines = Array.from({ length: 25 }, (_, i) => `line ${i + 1}` + (i === 23 ? " ERROR disk" : ""));
  const h = renderMarkdown("```log journal\n" + lines.join("\n") + "\n```", {});
  assert(h.includes("<details") && h.includes("5 earlier lines"), h);
  const [folded, shown] = h.split("</details>");
  assert(folded.includes("line 5\n") && !folded.includes("line 6\n"));
  assert(shown.includes("line 6") && shown.includes("line 25"));
  assert(/<span class="err">line 24 ERROR disk<\/span>/.test(shown));
  assert(h.includes("journal"));    // the fence's title
  const short = renderMarkdown("```log\n" + lines.slice(0, 20).join("\n") + "\n```", {});
  assert(!short.includes("<details") && short.includes("line 20"));
});

test("chart blocks become placeholders that carry the spec", () => {
  const specOf = (body, ctx) => {
    const h = renderMarkdown("```chart\n" + body + "\n```", ctx);
    onlyOwnTags(h);
    return JSON.parse(unesc(h.match(/^<figure class="chart" data-spec="([^"]*)"><div class="plot">loading chart…<\/div><\/figure>$/)[1]));
  };
  const pack = '{"title": "Pack", "metrics": ["power.pack_v"], "since": "24h"}';
  assert.deepEqual(specOf(pack, { host: "router" }), { title: "Pack", metrics: ["power.pack_v"], since: "24h", host: "router" });
  assert.equal(specOf('{"metric": "m", "host": "vps"}', { host: "router" }).host, "vps");    // a chart's own host wins over the section's
  // in a line of a timeline its window ends when the line was written, unless it says itself where it ends
  assert.equal(specOf(pack, { at: 1800000000 }).to, "1800000000");
  assert.equal(specOf('{"metric": "m", "from": "2026-11-01"}', { at: 1800000000 }).to, undefined);
  assert.equal(specOf('{"metric": "m", "to": "2026-11-01"}', { at: 1800000000 }).to, "2026-11-01");
  assert.deepEqual(specOf('{"series": {"a": [1]}}', { at: 1800000000, host: "hub" }), { series: { a: [1] } });
  // not JSON: shown as text
  const bad = renderMarkdown("```chart\n<script>nope\n```", {});
  assert(!bad.includes("<figure") && bad.includes("&lt;script&gt;nope"));
});

// What /api/history says (hkcore/charts.py) of `points` ([time, min, average, max] or [time, null, null, null]).
const DAY = 86400;
const MIDNIGHT = 1793516400;    // Nov 1, 2026 in Los Angeles, the day of 25 hours
const NOON = MIDNIGHT + 13 * 3600;
function answer(points, more = {}) {
  const there = points.filter((p) => p[1] !== null);
  const by = (i, better) => there.reduce((a, b) => (better(b[i], a[i]) ? b : a), there[0] || []);
  const last = there[there.length - 1];
  return { metric: "power.soc_pct", host: "hub", unit: "%", first: null, from: points.length ? points[0][0] : 0,
    to: last ? last[0] : 0, count: there.length, old: false, last: last ? [last[0], last[2]] : null, low: last ? [by(1, (x, y) => x <= y)[0], by(1, (x, y) => x <= y)[1]] : null,
    high: last ? [by(3, (x, y) => x >= y)[0], by(3, (x, y) => x >= y)[3]] : null, scale: last ? [0, 50, 100] : null, points, ...more };
}
const every = (n, f, step = 600) => Array.from({ length: n }, (_, i) => [NOON - (n - 1 - i) * step, f(i), f(i), f(i)]);
const inZone = (f) => { setZone("America/Los_Angeles"); try { f(); } finally { setZone(); } };
const texts = (h) => h.replace(/<svg.*?<\/svg>/gs, "").replace(/&nbsp;/g, " ").replace(/<[^>]*>/g, " ").replace(/ +/g, " ").trim();
const labels = (h, cls) => [...h.matchAll(new RegExp(`<text class="${cls}"[^>]*>([^<]*)</text>`, "g"))].map((m) => m[1]);
const attr = (h, tag, name) => [...h.matchAll(new RegExp(`<${tag}[^>]* ${name}="([^"]*)"`, "g"))].map((m) => m[1]);

test("a chart says what it shows, now, and the lowest and the highest with their times", () => inZone(() => {
  const points = every(140, (i) => (i === 40 ? 31 : i === 90 ? 80 : 50));
  const h = renderChart({ metric: "power.soc_pct", name: "Battery <b>" }, [answer(points)], { width: 340, now: NOON + 60 });
  assert.equal(texts(h), "Battery &lt;b&gt; 50 % lowest 31 % (yesterday 20:30) · highest 80 % (03:50)");
  onlyOwnTags(h);
  assert.deepEqual(labels(h, "ylabel"), ["0", "50", "100"]);
  assert.match(h, /<svg class="plot-svg" width="340" height="\d+" viewBox="0 0 340 \d+"/);    // drawn at the size it has: its text is never scaled
  assert.match(h, /aria-label="Battery &lt;b&gt;: 50 %, lowest 31 % /);
  // the last value's dot stands at the last sample, where the line ends
  const [cx, cy] = [attr(h, "circle", "cx")[0], attr(h, "circle", "cy")[0]];
  assert.ok(attr(h, "path", "d").at(-1).endsWith(`${cx} ${cy}`) && cx === "324.0", h);
  // a slice's row stands at the middle of its samples, and the line goes on to the last of them, where the dot is
  const late = renderChart({ metric: "m" }, [answer(points, { to: NOON + 600, last: [NOON + 600, 60] })], { width: 340, now: NOON + 600 });
  assert.ok(attr(late, "path", "d").at(-1).endsWith(`${attr(late, "circle", "cx")[0]} ${attr(late, "circle", "cy")[0]}`));
  // nothing measured moves: no two equal extremes with two times
  const flat = renderChart({ metric: "m" }, [answer(every(20, () => 0), { unit: "W", scale: [0, 0.5, 1] })], { now: NOON });
  assert.equal(texts(flat), "m 0 W no change");
  // one sample: there is nothing to say of a change or of extremes
  const one = renderChart({ metric: "m" }, [answer(every(1, () => 5))], { now: NOON });
  assert.equal(texts(one), "m 5 %");
  assert.ok(!one.includes("ch-s") && one.includes('aria-label="m: 5 %"'));
  assert.equal(texts(renderChart({ metric: "m" }, [answer(every(1, () => 5), { first: NOON - 600 })], { now: NOON })), "m 5 % since 11:50");
  assert.equal(texts(renderChart({ series: { a: [3] } }, null, {})), "a 3");
  // a window that ends in a hole: the value at the head is from then, and says so
  const stale = renderChart({ metric: "m" }, [answer(every(3, () => 5), { old: true })], { now: NOON + DAY });
  assert.equal(texts(stale), "m 5 % (yesterday 12:00) no change");
  assert.ok(stale.includes('aria-label="m: 5 % (yesterday 12:00), no change"'));
  // a metric younger than the window says since when
  const young = renderChart({ metric: "m" }, [answer(points, { first: NOON - 5 * DAY })], { now: NOON });
  assert.match(texts(young), /^m 50 % since Tue, Oct 27, \d\d:00 · lowest /);
}));

test("where the lowest and the highest print alike and are not, the difference follows", () => inZone(() => {
  const low = 7.5 * 2 ** 40;
  const written = answer([[NOON - 600, low, low, low], [NOON, low + 15.9 * 2 ** 30, low + 15.9 * 2 ** 30, low + 15.9 * 2 ** 30]],
    { unit: "B", scale: [0, 5 * 2 ** 40, 10 * 2 ** 40] });
  assert.equal(texts(renderChart({ metric: "w" }, [written], { now: NOON })),
    "w 7.5 TiB lowest 7.5 TiB (11:50) · highest 7.5 TiB (+15.9 GiB) (12:00)");
}));

// The same with what a second metric, stored as 1 or 0, was in each slice, and at the last value.
const stated = (points, states, more) => answer(points.map((p, i) => [...p, p[1] === null ? null : states[i]]), { state: states.at(-1), ...more });
const PUMP = { metric: "tank.pump", on: "filling", off: "draining" };
const classed = (h) => [...h.matchAll(/<(?:path|circle|i|span) class="((?:wash|band|avg|last|ch-c|ch-w)[^"]*)"/g)].map((m) => m[1]);

test("a line with a state is green where it is on, blue where it is off and grey where it isn't known, and says the word", () => inZone(() => {
  const [spec, how] = [{ metric: "m", name: "Tank", state: PUMP }, { width: 340, now: NOON }];
  const points = every(12, (i) => 10 + i);
  const h = renderChart(spec, [stated(points, [null, null, null, 0, 0, 0, 0, null, 1, 1, 1, 1])], how);
  onlyOwnTags(h);
  assert.equal(texts(h), "Tank 21 % filling lowest 10 % (10:10) · highest 21 % (12:00) filling draining not known");    // the last: the key
  assert.match(h, /aria-label="Tank: 21 % filling, lowest /);
  assert.deepEqual(classed(h), ["ch-w on", "ch-c on", "ch-c", "ch-c unknown", "wash unknown", "wash", "wash unknown", "wash on", "avg unknown", "avg", "avg on", "last on"]);
  // whole: each part goes on to the first point of the next, a part of one slice too
  const line = (cls, of = h) => attr(of, `path class="${cls}"`, "d")[0].split("M").slice(1).map((part) => part.split("L"));
  const all = line("avg", renderChart({ metric: "m" }, [answer(points)], how))[0];
  assert.deepEqual([line("avg unknown"), line("avg"), line("avg on")], [[all.slice(0, 4), all.slice(7, 9)], [all.slice(3, 8)], [all.slice(8)]]);
  // a hole in what is measured ends a part; one sample alone behind it still shows
  const holed = points.map((p, i) => (i === 10 ? [p[0], null, null, null] : p));
  assert.equal(line("avg on", renderChart(spec, [stated(holed, Array(12).fill(1))], how)).length, 2);
  assert.match(attr(renderChart(spec, [stated(holed, Array(12).fill(1))], how), 'path class="avg on"', "d")[0], /h0\.1$/);
  assert.match(attr(renderChart(spec, [stated(points, [...Array(11).fill(0), 1])], how), 'path class="avg on"', "d")[0], /^M\S+ \S+h0\.1$/);
  // one grey slice alone has its word as any other grey; a hole, which is not drawn, has none
  const changed = renderChart(spec, [stated(points, [0, 0, 0, null, 1, 1, 1, 1, 1, 1, 1, 1])], how);
  assert.deepEqual([changed.includes("avg unknown"), changed.includes("not known")], [true, true]);
  assert.ok(!renderChart(spec, [stated(holed, Array(12).fill(1))], how).includes("not known"));
  // what the slices range over has the colours too, a band for each part, and the key names what is there
  const spread = points.map(([t, , v]) => [t, v - 9, v, v + 60]);
  const wide = renderChart(spec, [stated(spread, [null, null, null, 0, 0, 0, 0, 1, 1, 1, 1, 1])], how);
  assert.deepEqual(classed(wide), ["ch-w on", "ch-c on", "ch-c", "ch-c unknown", "wash unknown", "band unknown", "wash", "band",
    "wash on", "band on", "avg unknown", "avg", "avg on", "last on"]);
  assert.deepEqual(classed(renderChart(spec, [stated(spread, Array(12).fill(0))], how)), ["ch-w", "ch-c", "wash", "band", "avg", "last"]);
}));

test("a line whose slices have no state is drawn as one without, and an old value says none", () => inZone(() => {
  const [spec, how] = [{ metric: "m", state: PUMP }, { width: 340, now: NOON }];
  const points = every(12, (i) => 10 + i);
  const svg = (h) => h.match(/<svg.*<\/svg>/s)[0].replace(/aria-label="[^"]*"/, "");
  const plain = renderChart({ metric: "m" }, [answer(points)], how);
  // a year: each slice saw both, and only what holds now is known
  const year = renderChart(spec, [stated(points, Array(12).fill(null), { state: 1 })], how);
  assert.equal(svg(year), svg(plain));
  assert.ok(texts(year).startsWith("m 21 % filling lowest") && year.includes('class="ch-w plain"') && !year.includes("ch-k"));
  // never measured, and what a daemon of before says
  for (const data of [stated(points, Array(12).fill(null)), answer(points)]) assert.equal(renderChart(spec, [data], how), plain);
  assert.equal(renderChart({ metric: "m" }, [stated(points, Array(12).fill(1))], how), plain);    // a block that names none
  const old = renderChart(spec, [stated(points, Array(12).fill(1), { state: null, old: true })], { width: 340, now: NOON + 7200 });
  assert.ok(texts(old).startsWith("m 21 % (12:00) lowest"), texts(old));
  assert.equal(classed(old).at(-1), "last unknown");
}));

test("a block of several charts names a state for each, and one with no words says on and off", () => {
  const data = [1, 0, 1].map((v) => stated(every(3, () => 5), [v, v, v]));
  const said = (spec) => texts(renderChart(spec, data)).replace(/ no change/g, "");
  const b = (s) => `<b>${s}`;
  assert.equal(said({ metrics: ["a", "b", "c"], states: [null, PUMP, { metric: "x", on: b("on") }] }), "a 5 % b 5 % draining draining c 5 % &lt;b&gt;on &lt;b&gt;on");
  assert.deepEqual(chartMetrics({ metrics: ["a", "b"], states: [{ metric: "x" }] }).states, [{ metric: "x", words: ["off", "on"] }, null]);
  for (const odd of [{ metric: "a", state: "x" }, { metric: "a", state: { on: "x" } }, { metric: "a", state: { metric: 7 } }, { metric: "a", states: [PUMP] },
    { metrics: ["a"], state: PUMP }, { metrics: ["a"], states: PUMP }]) assert.equal(said(odd), "a 5 %", JSON.stringify(odd));
});

test("a finger reads the state of the moment it is on", () => {
  const data = stated(every(4, () => 5), [null, 0, 0, 1]);
  const read = (px, spec = { metric: "m", state: PUMP }) => { const at = readChart(spec, [data], 0, px, { width: 340, now: NOON }); return [at.word, at.tone]; };
  assert.deepEqual([read(0), read(150), read(999)], [["", " unknown"], ["draining", ""], ["filling", " on"]]);
  assert.deepEqual(read(999, { metric: "m" }), ["", ""]);
});

test("a line that goes on past its last slice ends in what held at the last sample", () => {
  // a slice stands at the middle of its samples: here all of its were off, and the last sample, ten minutes on, was on
  const data = stated(every(4, () => 5), [0, 0, 0, 0], { state: 1, last: [NOON + 600, 5], to: NOON + 600 });
  const [spec, how] = [{ metric: "m", state: PUMP }, { width: 340, now: NOON + 600 }];
  const at = readChart(spec, [data], 0, 999, how);
  assert.deepEqual([at.word, at.tone], ["filling", " on"]);
  assert.equal(classed(renderChart(spec, [data], how)).at(-1), "last on");
});

test("a chart with no data says so and why, by its name", () => {
  const none = (spec, data) => texts(renderChart(spec, data));
  assert.equal(none({ metric: "power.pack_v", name: "Pack" }, [answer([])]), "Pack: no data");
  assert.equal(none({ title: "Pack", metric: "power.pack_v" }, []), "Pack: no data");
  assert.equal(none({ metric: "m" }, [{ error: "404 no history for <m>" }]), "m: no data (404 no history for &lt;m&gt;)");
  assert.equal(none({ title: "x", series: {} }), "x no data");
  assert.equal(none({ title: "x", series: { a: ["x", null] } }), "x: no data");
  assert.equal(none({}, []), "no data");
  // one of several that has none leaves the others
  assert.match(none({ metrics: ["a", "b"] }, [{ error: "gone" }, answer(every(3, () => 5))]), /^a: no data \(gone\) b 5 %/);
});

test("a block's names, its title and the metrics' own names", () => {
  const data = [answer(every(3, () => 5)), answer(every(3, () => 5))];
  const said = (spec) => texts(renderChart(spec, data)).replace(/ 5 % no change/g, "");
  assert.equal(said({ metric: "x.y" }), "x.y");
  assert.equal(said({ metric: "x.y", title: "T" }), "T");    // one chart that has no name goes by the title, as in the terminal
  assert.equal(said({ metric: "x.y", title: "T", name: "N" }), "T N");
  assert.equal(said({ metrics: ["x.y", "x.z"], title: "T", names: ["N", ""] }), "T N x.z");
  assert.equal(said({ metrics: ["x.y", "x.z"], names: "NM" }), "x.y x.z");
  assert.equal(said({ metrics: ["x.y", "x.z"], names: [7, null] }), "x.y x.z");
});

test("a chart's axis is the asked window, with a gap where nothing was measured", () => inZone(() => {
  // a day that isn't over: midnight to midnight, the line up to now
  const points = [[MIDNIGHT + 300, 10, 10, 10], [MIDNIGHT + 6 * 3600, 20, 20, 20], [MIDNIGHT + 9 * 3600, null, null, null],
    [MIDNIGHT + 12 * 3600, 30, 30, 30], [MIDNIGHT + 13 * 3600, 40, 40, 40]];
  const h = renderChart({ metric: "m" }, [answer(points, { from: MIDNIGHT, to: MIDNIGHT + 25 * 3600 })], { width: 340, now: NOON });
  assert.deepEqual(labels(h, "tlabel"), ["00:00", "06:00", "12:00", "18:00", "00:00"]);
  const x = labels(h, "tlabel").map((_, i) => Number([...h.matchAll(/<text class="tlabel" x="([^"]*)"/g)][i][1]));
  assert.ok(x[1] - x[0] > x[2] - x[1]);    // this day's night has an hour more
  const line = attr(h, "path", "d").at(-1);
  assert.equal(line.split("M").length - 1, 2);    // two pieces: nothing is drawn through the hole
  assert.equal((h.match(/class="wash"/g) || []).length, 2);
  assert.ok(Number(line.split(" ").at(-2).split("L").at(-1)) < x[3]);
  // one sample alone is a dot, on either side of a hole
  const lone = renderChart({ metric: "m" }, [answer([[NOON - 600, 1, 1, 1], [NOON - 300, null, null, null], [NOON, 2, 2, 2]])], { now: NOON });
  assert.equal(attr(lone, "path", "d").at(-1).match(/h0\.1/g).length, 2);
}));

test("what a slice ranges over is drawn where it shows, and a finger reads it", () => inZone(() => {
  const points = every(100, (i) => 200 + i).map(([t, , v], i) => [t, v - (i === 50 ? 150 : 1), v, v + (i === 50 ? 1700 : 1)]);
  const load = answer(points, { unit: "W", scale: [0, 1000, 2000], metric: "power.inv_load_w" });
  const h = renderChart({ metric: "m" }, [load], { width: 340, now: NOON });
  assert.equal((h.match(/class="band"/g) || []).length, 1);
  const band = h.match(/<path class="band" d="([^"]*)"/)[1];
  assert.ok(band.includes(" 10.6L") && band.includes(" 106.8L"), band);    // where 1950 W and 100 W stand
  const calm = renderChart({ metric: "m" }, [answer(every(100, () => 50).map(([t, , v]) => [t, v - 2, v, v + 2]))], { width: 340, now: NOON });
  assert.ok(!calm.includes('class="band"') && calm.includes('class="wash"'));    // the line's own slope within a slice says nothing

  const read = (px, data = [load], more = {}) => readChart({ metric: "m" }, data, 0, px, { width: 340, now: NOON, ...more });
  const xs = attr(h, "path", "d").at(-1).slice(1).split("L").map((p) => p.split(" ").map(Number));
  const at = read(xs[50][0] + 0.4);    // the nearest moment
  assert.deepEqual([at.value, at.range, at.time], ["250 W", "100 to 1950 W", "03:50"]);
  assert.ok(Math.abs(at.x - xs[50][0]) < 0.1 && Math.abs(at.y - xs[50][1]) < 0.1);
  assert.equal(read(-50).value, "200 W");    // past either end: the end
  assert.equal(read(9999).value, "299 W");
  assert.equal(read(xs[50][0], [answer(every(100, () => 7))]).range, "");    // the same thing twice is said once
  assert.equal(read(100, [answer([])]), null);
  // a hole is no value: the nearest one on either side
  const gap = answer([[NOON - 600, 1, 1, 1], [NOON - 300, null, null, null], [NOON, 2, 2, 2]]);
  assert.deepEqual([read(150, [gap]).value, read(200, [gap]).value], ["1 %", "2 %"]);
  // a slice of days has a day and no time of day
  const year = answer(every(180, () => 5, 2 * DAY));
  assert.equal(read(9999, [year]).time, "today");
  assert.match(read(0, [year]).time, /^[A-Z][a-z]{2}, Nov \d+$/);
  // one sample in a day: it has its time, whatever the number of rows, as the slices asked for say how long one is
  const once = answer([[NOON, 5, 5, 5]], { from: NOON - DAY, to: NOON + 600 });
  assert.equal(read(9999, [once]).time, "12:00");
  // a tool's own numbers have no times
  assert.deepEqual(readChart({ series: { a: [5, 7, 9] } }, null, 0, 9999, { width: 340, now: NOON }).time, "");
}));

// One drawing of several lines: a machine with its CPU, its memory and its GPUs.
const MACHINE = { metrics: ["cpu_pct", "mem_used_pct", "gpu_busy_pct.a", "gpu_busy_pct.b"], names: ["CPU", "Memory", "RX 6600M", "780M"],
  kinds: ["cpu", "Memory", "gpu", "gpu"] };
const machine = (n) => ({ metrics: MACHINE.metrics.slice(0, n), names: MACHINE.names.slice(0, n), kinds: MACHINE.kinds.slice(0, n) });
const lineOf = (h, hue) => [...h.matchAll(new RegExp(`<g class="ch-l h-${hue}">(.*?)</g>`, "g"))].map((m) => m[1]);

test("a block with kinds is one drawing from 0 to 100, each metric a line in the colour of its bar", () => inZone(() => {
  const days = (v) => answer(every(145, () => v));
  const h = renderChart(machine(3), [days(100), days(25), days(0)], { width: 332, now: NOON });
  assert.deepEqual([...h.matchAll(/<div class="ch" data-i="([^"]*)">/g)].map((m) => m[1]), ["lines0"]);
  assert.equal((h.match(/<svg/g) || []).length, 1);
  assert.match(h, /<svg class="plot-svg" width="332" height="104"/);
  assert.equal(texts(h), "");    // no heading and no key: the rows under it say the rest
  assert.deepEqual([labels(h, "ylabel"), labels(h, "tlabel")], [["0", "50", "100"], ["18:00", "00:00", "06:00", "12:00"]]);
  // memory first, with a light wash under it; the others are lines alone, and none has a band
  assert.deepEqual([...h.matchAll(/<g class="ch-l([^"]*)">/g)].map((m) => m[1]), [" h-lime", " h-blue", " h-pink"]);
  const ys = (hue) => new Set([...lineOf(h, hue)[0].match(/class="avg" d="([^"]*)"/)[1].matchAll(/ ([\d.]+)/g)].map((m) => Number(m[1])));
  assert.deepEqual([ys("blue"), ys("lime"), ys("pink")], [new Set([8]), new Set([65]), new Set([84])]);
  assert.equal((h.match(/class="wash"/g) || []).length, 1);
  assert.ok(lineOf(h, "lime")[0].startsWith('<path class="wash"') && !/class="(band|last)"/.test(h) && !h.includes("dasharray"));
  assert.equal(attr(h, "svg", "aria-label")[0], "CPU: 100 %, no change; Memory: 25 %, no change; RX 6600M: 0 %, no change");
  const moved = renderChart(machine(1), [answer(every(145, (i) => i / 2))], { width: 332, now: NOON });
  assert.equal(attr(moved, "svg", "aria-label")[0], "CPU: 72 %, lowest 0 % (yesterday 13:00), highest 72 % (12:00)");
}));

test("two lines of one kind are told apart by a dash and a key, and only then", () => {
  const data = Array.from({ length: 4 }, (_, i) => answer(every(20, () => i)));
  const h = renderChart(MACHINE, data, { width: 332, now: NOON });
  const [first, second] = lineOf(h, "pink");
  assert.ok(!first.includes("dasharray") && /class="avg"[^>]* stroke-dasharray="[\d ]+"/.test(second));
  assert.equal(texts(h), "RX 6600M 780M");
  const key = h.match(/<p class="ch-s ch-k">.*<\/p>/)[0];
  assert.deepEqual([...key.matchAll(/<svg class="ch-d ch-l h-pink"[^>]*>(.*?)<\/svg>/g)].map((m) => m[1].includes("dasharray")), [false, true]);
  // the dash goes by the place in the block: with the first GPU's line missing, the second stays dashed, and the key says whose it is
  const keyed = (markup) => [...markup.matchAll(/<svg class="ch-d [^"]*"[^>]*>(.*?)<\/svg>([^<]*)</g)]
    .map((m) => [m[2], m[1].includes("dasharray")]);
  for (const none of [{ error: "404 no history for it: hk history lists the names" }, answer([])]) {
    const first = renderChart(MACHINE, [data[0], data[1], none, data[3]], { width: 332, now: NOON });
    assert.deepEqual([keyed(first), lineOf(first, "pink").length], [[["780M", true]], 1]);
    assert.equal(texts(first), "780M");    // no history yet is not said
    const second = renderChart(MACHINE, [data[0], data[1], data[2], none], { width: 332, now: NOON });
    assert.deepEqual(keyed(second), [["RX 6600M", false]]);
  }
  // a line whose request failed is named under the drawing, as a drawing of its own would be
  for (const why of ["could not load", "500 Internal Server Error"]) {
    const lost = renderChart(MACHINE, [data[0], { error: why, lost: true }, data[2], data[3]], { width: 332, now: NOON });
    assert.match(lost, new RegExp(`<p class="nodata">Memory: no data \\(${why}\\)</p>`));
    assert.equal(lineOf(lost, "pink").length, 2);
    const gpu = renderChart(MACHINE, [data[0], data[1], { error: why }, data[3]], { width: 332, now: NOON });
    assert.ok(gpu.includes(`RX 6600M: no data (${why})`) && keyed(gpu)[0][1]);
  }
  // alike is what is drawn in one colour: two words that are no kind, or one beside the CPU
  const colours = (kinds) => keyed(renderChart({ metrics: ["a", "b"], kinds }, data, { width: 332, now: NOON }));
  assert.deepEqual([colours(["tank", "well"]), colours(["cpu", "tank"]), colours(["cpu", "memory"])],
    [[["a", false], ["b", true]], [["a", false], ["b", true]], []]);
  const three = renderChart({ metrics: ["a", "b", "c"], names: ["<b>", "B", "C"], kinds: ["gpu", "gpu", "gpu"] }, data, { now: NOON });
  assert.equal(new Set(lineOf(three, "pink").map((l) => (l.match(/dasharray="([^"]*)"/) || [])[1])).size, 3);
  assert.ok(three.includes("&lt;b&gt;") && !three.includes("<b>"));
});

test("a line whose word is no kind is not matched by the colour rule, so it has the page's blue on every card", () => {
  const css = readFileSync(new URL("../../web/style.css", import.meta.url), "utf8");
  const [, part] = css.match(/\.ch-l\[class\*="([^"]*)"\] \{ --ink: var\(--h\); \}/);
  const h = renderChart({ metrics: ["a", "b"], kinds: ["tank", "cpu"] }, [answer(every(20, () => 5)), answer(every(20, () => 9))], { now: NOON });
  const classes = [...h.matchAll(/class="([^"]*\bch-l\b[^"]*)"/g)].map((m) => m[1]);
  assert.ok(classes.length === 4 && classes.filter((c) => c.includes(" h-blue")).length === 2);
  for (const c of classes) assert.equal(c.includes(part), / h-\w+/.test(c), c);    // `[class*=]` matches a part of the whole text
});

test("a metric with no history has no line, one that is no percentage a drawing of its own, and a hole stays one", () => {
  const five = answer(every(20, () => 5));
  assert.equal(texts(renderChart(machine(3), [{ error: "no history for cpu_pct" }, answer([]), answer([])])), "no data (no history for cpu_pct)");
  assert.equal(texts(renderChart(machine(2), [answer([]), answer([])])), "no data");
  const mixed = renderChart({ ...machine(3), title: "T" }, [five, answer(every(20, () => 60), { unit: "°C", scale: [50, 60, 70] }), five], { now: NOON });
  assert.deepEqual([...mixed.matchAll(/data-i="([^"]*)"/g)].map((m) => m[1]), ["lines0", "1"]);
  assert.equal(texts(mixed), "T Memory 60 °C no change");
  assert.deepEqual(lineOf(mixed, "blue").length + lineOf(mixed, "pink").length, 2);
  // a value past the end stands at it, and a word that is no kind has the page's own colour
  const odd = renderChart({ metrics: ["a", "b"], kinds: ["tape"] }, [answer(every(20, () => 250)), five], { width: 332, now: NOON });
  assert.match(odd, /<g class="ch-l"><path class="avg" d="M1\.0 8\.0L/);
  const holed = every(9, () => 5).map((p, i) => (i === 4 ? [p[0], null, null, null] : p));
  const h = renderChart(machine(2), [answer(holed), answer(holed)], { width: 332, now: NOON });
  for (const hue of ["blue", "lime"]) assert.equal(lineOf(h, hue)[0].match(/class="avg" d="([^"]*)"/)[1].split("M").length - 1, 2);
  // without kinds, and in a tool's own numbers, all is as it was
  const { kinds, ...plain } = machine(2);
  assert.equal((renderChart(plain, [five, five], { now: NOON }).match(/class="ch-h"/g) || []).length, 2);
  assert.equal(renderChart({ series: { a: [1, 2] }, kinds }, null, {}), renderChart({ series: { a: [1, 2] } }, null, {}));
});

test("a drawing of one unnamed line has the block's title over it, and it stands once", () => {
  const five = answer(every(20, () => 5));
  const spec = { title: "Tank", metrics: ["a_pct"], kinds: ["cpu"] };
  const titles = (markup) => [...markup.matchAll(/<p class="ch-t">([^<]*)<\/p>/g)].map((m) => m[1]);
  for (const data of [five, answer([]), { error: "could not load" }]) {
    assert.deepEqual(titles(renderChart(spec, [data], { now: NOON })), ["Tank"]);
  }
  assert.equal(texts(renderChart(spec, [five], { now: NOON })), "Tank");
  // one that is no percentage is a drawing of its own, under its own heading
  const volts = renderChart(spec, [answer(every(20, () => 60), { unit: "°C", scale: [50, 60, 70] })], { now: NOON });
  assert.deepEqual([titles(volts), texts(volts)], [[], "Tank 60 °C no change"]);
});

test("a finger reads every line of a drawing at one moment, and none in its hole", () => inZone(() => {
  const at = (px, data, spec = MACHINE) => readChart(spec, data, "lines0", px, { width: 332, now: NOON });
  const data = [10, 20, 30, 40].map((v) => answer(every(145, (i) => v + (i > 100 ? 5 : 0))));
  const end = at(9999, data);
  assert.deepEqual([end.time, end.lines.map((l) => [l.name, l.value, l.hue])], ["12:00",
    [["CPU", "15 %", " h-blue"], ["Memory", "25 %", " h-lime"], ["RX 6600M", "35 %", " h-pink"], ["780M", "45 %", " h-pink"]]]);
  assert.deepEqual([end.x, end.lines[0].y], [302, 8 + 0.85 * 76]);
  assert.deepEqual([at(-5, data).time, at(-5, data).lines[0].value], ["yesterday 13:00", "10 %"]);
  // the second GPU came an hour ago, and memory was not measured in the middle
  data[1] = answer(every(145, () => 20).map((p, i) => (i > 60 && i < 90 ? [p[0], null, null, null] : p)));
  data[3] = answer(every(7, () => 40), { first: NOON - 3600 });
  assert.deepEqual(at(150, data).lines.map((l) => l.name), ["CPU", "RX 6600M"]);
  assert.deepEqual(at(20, data).lines.map((l) => l.name), ["CPU", "Memory", "RX 6600M"]);
  assert.equal(at(300, data).lines.length, 4);
  assert.equal(at(100, [answer([]), answer([]), answer([]), answer([])]), null);
}));

// A drawing for each unit, on one scale: a battery's charge, what its two chargers give, and a temperature.
const TANKS = { metrics: ["a_pct", "one_w", "two_w", "b_pct", "a_c"], names: ["Big", "In", "Out", "Small", "Pump"],
  colors: ["blue", "lime", "blue", "pink", "blue"], states: [{ metric: "a.on", on: "filling", off: "draining" }, null, null, null, null] };
const inUnit = (unit, rows, more = {}) => {
  const all = rows.flatMap((r) => r.slice(1, 4)).filter((v) => v !== null);
  return answer(rows, { unit, scale: [0, 1], low: [NOON - 7200, Math.min(...all)], high: [NOON - 3600, Math.max(...all)], ...more });
};
const startOf = (h) => Number(h.split('class="plot-svg"')[1].match(/<path class="avg[^"]*" d="M([\d.]+) /)[1]);    // px, of its first line
const tanks = () => [inUnit("%", every(145, (i) => 20 + i / 4).map((p, i) => [...p, i < 50 ? 1 : 0]), { state: 0 }), inUnit("W", every(145, () => 1200)),
  inUnit("W", every(145, () => 600)), inUnit("%", every(145, () => 80)), inUnit("°C", every(145, (i) => 21 + i / 10))];

test("a block with colors is one drawing for each unit, its lines on one scale and named over it", () => inZone(() => {
  const h = renderChart(TANKS, tanks(), { width: 340, now: NOON });
  assert.deepEqual([...h.matchAll(/<div class="ch" data-i="([^"]*)">/g)].map((m) => m[1]), ["lines0", "lines1", "lines2"]);
  const drawn = h.split('<div class="ch" ').slice(1);
  assert.deepEqual(drawn.map((d) => labels(d, "ylabel")), [["0", "50", "100"], ["0", "500", "1000", "1500"], ["20", "30", "40"]]);
  assert.deepEqual(drawn.map((d) => [...d.matchAll(/<g class="ch-l([^"]*)">/g)].map((m) => m[1])),
    [[" h-blue", " h-pink"], [" h-lime", " h-blue"], [" h-blue"]]);
  // the key stands over its drawing: each line's name and what it ranges over, and what the colours of one with a state are
  assert.deepEqual(drawn.map((d) => texts(`<div ${d}`)), ["Big 20 to 56 % filling draining Small 80 %", "In 1200 W Out 600 W",
    "Pump 21 to 35.4 °C"]);
  assert.ok(drawn.every((d) => d.indexOf("ch-k") < d.indexOf("plot-svg")));
  // a name as long as a disk's may break, its numbers don't
  assert.ok(drawn[2].includes('<span class="ch-e">') && !drawn[2].includes("nowrap"));
  assert.match(readFileSync(new URL("../../web/style.css", import.meta.url), "utf8"), /\.ch-e \{[^}]*overflow-wrap: anywhere;[^}]*\}\n\.ch-e b \{[^}]*white-space: nowrap;/);
  const marks = (d) => [...d.matchAll(/<svg class="ch-d ch-l([^"]*)"/g)].map((m) => m[1]);
  assert.deepEqual(drawn.map(marks), [[" on", " h-blue", " h-pink"], [" h-lime", " h-blue"], [" h-blue"]]);
  // the line with a state is whole, a path for each of its tones; no line has a dot or a band
  const big = lineOf(drawn[0], "blue")[0];
  assert.deepEqual([...big.matchAll(/class="([^"]*)"/g)].map((m) => m[1]), ["avg on", "avg"]);
  assert.equal(big.match(/class="avg on" d="[^"]*L([\d. ]+)"/)[1], big.match(/class="avg" d="M([\d. ]+)L/)[1]);
  assert.ok(!/class="(band|last|wash)/.test(h));
  // one moment stands at one place in all of them, whatever their scales' words are wide
  assert.equal(new Set(drawn.map(startOf)).size, 1);
  assert.equal(attr(drawn[1], "svg", "aria-label").at(-1), "In: 1200 W, no change; Out: 600 W, no change");
}));

// All in one, each line on its own scale: how hard a tank's pump works, what it takes and how full the tank is.
const PUMP_ROOM = { metrics: ["a_mhz", "a_w", "a_pct"], names: ["Speed", "Power", "Level"], colors: ["blue", "pink", "lime"], scales: [[200, 800], [0, 60], [10, 90]] };
const pumpRoom = () => [inUnit("MHz", every(145, (i) => 500 + i)), inUnit("W", every(145, () => 30)), inUnit("%", every(145, () => 70))];
const axis = (h, hue) => [...h.matchAll(new RegExp(`<text class="ylabel own ch-l h-${hue}" x="([\\d.]+)" y="([\\d.]+)" text-anchor="end">([^<]*)<`, "g"))].map((m) => m.slice(1));
const words = (h, hue) => axis(h, hue).map(([, , said]) => said);
const heights = (h, hue) => [...lineOf(h, hue)[0].matchAll(/[ML][\d.]+ ([\d.]+)/g)].map((m) => Number(m[1]));

test("a block with scales is one drawing of all its lines, each on its own scale, whose words have its colour", () => inZone(() => {
  const h = renderChart(PUMP_ROOM, pumpRoom(), { width: 326, now: NOON });
  assert.deepEqual([...h.matchAll(/<div class="ch" data-i="([^"]*)">/g)].map((m) => m[1]), ["lines0"]);
  assert.equal(texts(h), "Speed 500 to 644 MHz Power 30 W Level 70 %");
  assert.deepEqual(["blue", "pink", "lime"].map((hue) => words(h, hue)), [["200", "500", "800"], ["0 W", "30 W", "60 W"], ["10 %", "50 %", "90 %"]]);
  // three heights for all of them: the highest of each stands on the top line, the middle of each on the one under it
  for (const hue of ["blue", "pink", "lime"]) assert.deepEqual(axis(h, hue).map(([, y]) => y), ["116.0", "64.0", "12.0"]);
  assert.deepEqual([heights(h, "blue")[0], ...new Set(heights(h, "pink")), ...new Set(heights(h, "lime"))], [60, 60, 34]);
  assert.equal(heights(h, "blue").at(-1), 35);
  // the first line's words end before the drawing, the others' stand behind it, side by side and inside its width
  const grid = [Number(attr(h, "line", "x1")[0]), Number(attr(h, "line", "x2")[0])];
  const [speed, power, level] = ["blue", "pink", "lime"].map((hue) => Number(axis(h, hue)[0][0]));
  assert.ok(speed < grid[0] && grid[1] + 4 * 6.7 < power && power + 4 * 6.7 < level && level <= 326 && grid[1] - grid[0] > 160, `${grid} ${speed} ${power} ${level}`);
}));

test("the scale of a line that goes over it ends at its highest, one that goes under it lies at the bottom", () => inZone(() => {
  const draw = (...speeds) => {
    const data = [inUnit("MHz", every(145, (i) => speeds[Math.floor((i * speeds.length) / 145)])), ...pumpRoom().slice(1)];
    return [renderChart(PUMP_ROOM, data, { width: 326, now: NOON }), (px) => readChart(PUMP_ROOM, data, "lines0", px, { width: 326, now: NOON }).lines];
  };
  const said = (...speeds) => words(draw(...speeds)[0], "blue");
  assert.deepEqual([said(300, 800), said(300, 801, 300), said(1400)], [["200", "500", "800"], ["200", "500.5", "801"], ["200", "800", "1400"]]);
  const [h, read] = draw(650, 1100, 100);
  assert.deepEqual([...new Set(heights(h, "blue"))], [60, 8, 112]);
  assert.match(texts(h), /^Speed 100 to 1100 MHz/);
  assert.deepEqual([words(h, "pink"), heights(h, "pink")[0]], [["0 W", "30 W", "60 W"], 60]);    // the others keep theirs
  assert.deepEqual(read(0).map((l) => [l.name, l.value, l.y, l.hue]), [["Speed", "650 MHz", 60, " h-blue"], ["Power", "30 W", 60, " h-pink"], ["Level", "70 %", 34, " h-lime"]]);
  assert.deepEqual([read(160), read(9999)].map(([l]) => [l.value, l.y]), [["1100 MHz", 8], ["100 MHz", 112]]);
  // a short peak within a slice is said in the key and moves no scale, as in every drawing of several lines
  const peak = [inUnit("MHz", every(145, () => 500).map((p, i) => (i === 72 ? [p[0], 500, 510, 3000] : p))), ...pumpRoom().slice(1)];
  const spiked = renderChart(PUMP_ROOM, peak, { width: 326, now: NOON });
  assert.deepEqual([words(spiked, "blue"), texts(spiked).includes("500 to 3000 MHz")], [["200", "500", "800"], true]);
}));

test("a line whose scale the block doesn't name has the round one of its values, and each keeps its own when another is missing", () => {
  const power = (scales, data = pumpRoom()) => words(renderChart({ ...PUMP_ROOM, scales }, data, { width: 326, now: NOON }), "pink");
  for (const odd of [null, undefined, 7, "0 60", [], [0], [0, 60, 90], ["0", "60"], [60, 0], [30, 30], [null, 60]]) {
    assert.deepEqual(power([[200, 800], odd]), ["0 W", "15 W", "30 W"], JSON.stringify(odd));
  }
  // that of its unit: °C around its values, and sizes in powers of 1024 with their names
  const unnamed = (unit, v) => words(renderChart({ ...PUMP_ROOM, scales: [] }, [pumpRoom()[0], inUnit(unit, every(145, () => v)), pumpRoom()[2]], { width: 326, now: NOON }), "pink");
  assert.deepEqual([unnamed("°C", 25), unnamed("B/s", 2 ** 31)], [["24 °C", "25 °C", "26 °C"], ["0 B/s", "1 GiB/s", "2 GiB/s"]]);
  assert.deepEqual(power(PUMP_ROOM.scales, [{ error: "404 no history for it" }, ...pumpRoom().slice(1)]), ["0 W", "30 W", "60 W"]);
  // one that is alone is drawn, its words before it, and has the room at the right that every drawing has
  const alone = renderChart(PUMP_ROOM, [answer([]), answer([]), pumpRoom()[2]], { width: 326, now: NOON });
  assert.deepEqual([words(alone, "lime"), lineOf(alone, "lime").length, attr(alone, "line", "x2")[0]], [["10 %", "50 %", "90 %"], 1, "310"]);
  const none = renderChart(PUMP_ROOM, [answer([]), answer([]), { error: "could not load" }], { width: 326, now: NOON });
  assert.ok(!none.includes("<svg") && none.includes("Level: no data (could not load)"));
  // in one drawing two lines of one colour are told apart by dashes, whatever their units
  const alike = renderChart({ ...PUMP_ROOM, colors: ["pink", "pink", "lime"] }, pumpRoom(), { width: 326, now: NOON });
  assert.deepEqual([...alike.matchAll(/<g class="ch-l([^"]*)">(.*?)<\/g>/g)].map((m) => [m[1], m[2].includes("dasharray")]),
    [[" h-pink", false], [" h-pink", true], [" h-lime", false]]);
  // as no list, or without `colors`, it says nothing
  for (const spec of [{ ...PUMP_ROOM, scales: { a_mhz: [200, 800] } }, { ...PUMP_ROOM, scales: "own" }, { ...PUMP_ROOM, colors: undefined },
    { ...PUMP_ROOM, colors: undefined, kinds: ["cpu", "memory", "gpu"] }]) {
    assert.equal(renderChart(spec, pumpRoom(), { now: NOON }), renderChart({ ...spec, scales: undefined }, pumpRoom(), { now: NOON }));
  }
});

test("lines of one unit and one colour are told apart by dashes, and a word that is no colour is blue", () => {
  const w = (v) => inUnit("W", every(20, () => v));
  const dashes = (h) => [...h.matchAll(/<g class="ch-l([^"]*)">(.*?)<\/g>/g)].map((m) => [m[1], m[2].includes("dasharray")]);
  assert.deepEqual(dashes(renderChart({ metrics: ["a", "b", "c"], colors: ["pink", "pink", "lime"] }, [w(1), w(2), w(3)], { now: NOON })),
    [[" h-pink", false], [" h-pink", true], [" h-lime", false]]);
  for (const odd of ["teal", 7, null, 'x"><b>']) {
    const h = renderChart({ metrics: ["a", "b"], colors: [odd, "blue"] }, [w(1), w(2)], { now: NOON });
    assert.deepEqual([dashes(h), h.includes("<b>x")], [[["", false], [" h-blue", true]], false]);
  }
  // one with nothing to draw keeps its dashes for the next time, and is like no line of another unit
  const three = { metrics: ["a_w", "b_w", "c_c"], colors: ["pink", "pink", "pink"] };
  const c = inUnit("°C", every(20, () => 30));
  for (const none of [answer([], { unit: "W" }), { error: "404 no history for it" }, { error: "could not load" }]) {
    assert.deepEqual(dashes(renderChart(three, [w(1), none, c], { now: NOON })), [[" h-pink", false], [" h-pink", false]]);
  }
  assert.deepEqual(dashes(renderChart(three, [answer([], { unit: "W" }), w(1), c], { now: NOON })), [[" h-pink", true], [" h-pink", false]]);
  // nothing says that two with no unit can be compared: each has a drawing, on its own scale, and a colour of its own
  const bare = renderChart({ metrics: ["a", "b", "c"], colors: ["blue", "blue", "blue"] }, [inUnit("", every(20, () => 1)), inUnit("", every(20, () => 5000)), w(3)], { now: NOON });
  assert.deepEqual(dashes(bare), Array(3).fill([" h-blue", false]));
  assert.deepEqual(bare.split('<div class="ch" ').slice(1).map((d) => labels(d, "ylabel").at(-1)), ["1", "5000", "3"]);
  // another unit's line of that colour is in another drawing
  assert.deepEqual(dashes(renderChart({ metrics: ["a", "b"], colors: ["pink", "pink"] }, [w(1), inUnit("V", every(20, () => 5))], { now: NOON })),
    [[" h-pink", false], [" h-pink", false]]);
});

test("the drawings of a block have one window, though a metric's own begins with its first sample", () => inZone(() => {
  const data = tanks();
  data[4] = inUnit("°C", every(13, () => 30), { first: NOON - 7200 });    // measured for two hours, the others for a day
  const h = renderChart(TANKS, data, { width: 340, now: NOON });
  const drawn = h.split('<div class="ch" ').slice(1);
  assert.deepEqual(drawn.map((d) => labels(d, "tlabel")), Array(3).fill(labels(drawn[0], "tlabel")));
  const [first, last] = [drawn[2], drawn[0]].map(startOf);
  assert.ok(first > 290 && last < 40, `${first} ${last}`);    // two hours of 24 stand at the end
  const { x, lines } = readChart(TANKS, data, "lines2", 0, { width: 340, now: NOON });
  assert.deepEqual([lines[0].value, Math.abs(x - first) < 0.1], ["30 °C", true]);
}));

test("a line with nothing to draw is named under the drawings, as a drawing of its own would be", () => {
  const [big, one, two, small, pump] = tanks();
  const draw = (...data) => renderChart(TANKS, data, { width: 340, now: NOON });
  const none = { error: "404 no history for it: hk history lists the names" };
  assert.deepEqual([...draw(big, none, answer([]), small, pump).matchAll(/data-i="([^"]*)"/g)].map((m) => m[1]), ["lines0", "lines1"]);
  assert.match(draw(big, { error: "could not load", lost: true }, two, small, pump), /<p class="nodata">In: no data \(could not load\)<\/p>/);
  assert.equal(texts(draw(big, answer([]), two, small, pump)).split("Pump")[1], " 21 to 35.4 °C In: no data");
  const all = draw(none, answer([]), none, none, none);
  assert.ok(!all.includes("<svg") && (all.match(/class="nodata"/g) || []).length === 5);
  const titled = renderChart({ title: "Tank", metrics: ["a_w"], colors: ["lime"] }, [one], { now: NOON });
  assert.equal(texts(titled), "Tank 1200 W");    // the one unnamed line goes by the title
});

test("a finger reads the lines of the drawing it is on, with the word and the colour of a state", () => inZone(() => {
  const at = (i, px, data = tanks()) => readChart(TANKS, data, i, px, { width: 340, now: NOON }).lines.map((l) => [l.name, l.value, l.word, l.hue]);
  assert.deepEqual(at("lines0", 9999), [["Big", "56 %", "draining", " h-blue"], ["Small", "80 %", "", " h-pink"]]);
  assert.deepEqual(at("lines0", 0)[0], ["Big", "20 %", "filling", " on"]);
  assert.deepEqual(at("lines1", 9999), [["In", "1200 W", "", " h-lime"], ["Out", "600 W", "", " h-blue"]]);
  // a slice with a short peak: the scale is that of the lines as they are drawn, and the peak is said in the key and under the finger
  const data = tanks();
  data[2] = inUnit("W", every(145, () => 600).map((p, i) => (i === 72 ? [p[0], 20, 640, 9000] : p)));
  const h = renderChart(TANKS, data, { width: 340, now: NOON }).split('<div class="ch" ')[2];
  assert.deepEqual([labels(h, "ylabel"), h.includes("20 to 9000 W")], [["0", "500", "1000", "1500"], true]);
  const mid = (px) => readChart(TANKS, data, "lines1", px, { width: 340, now: NOON }).lines.map((l) => [l.value, l.range]);
  assert.ok(Array.from({ length: 300 }, (_, k) => mid(20 + k)).some(([, out]) => out[0] === "640 W" && out[1] === "20 to 9000 W"));
  assert.deepEqual(mid(9999), [["1200 W", ""], ["600 W", ""]]);
}));

test("the wash under a line stands on zero, or on the scale's end where zero isn't on it", () => {
  const base = (scale, unit) => attr(renderChart({ metric: "m" }, [answer(every(3, () => scale[1]), { scale, unit })]), "path", "d")[0].split(" ").at(-1);
  assert.equal(base([-100, 0, 100], "A"), "60.0Z");
  assert.equal(base([160, 180, 200], "V"), "112.0Z");
  assert.equal(base([-20, -10, 0], "A"), "8.0Z");
});

test("an axis says its unit where the size of a number needs one", () => {
  const axis = (unit, scale) => labels(renderChart({ metric: "m" }, [answer(every(3, () => scale[1]), { unit, scale })]), "ylabel");
  assert.deepEqual(axis("B", [0, 5 * 2 ** 30, 10 * 2 ** 30]), ["0 B", "5 GiB", "10 GiB"]);
  assert.deepEqual(axis("s", [0, 3600, 7200]), ["0 s", "1 h", "2 h"]);
  assert.deepEqual(axis("$", [0, 5, 10]), ["$0.00", "$5.00", "$10.00"]);
  assert.deepEqual(axis("V", [160, 170, 180]), ["160", "170", "180"]);    // the head says volts
});

test("a finger reads the drawing it is on, of the several of a block", () => {
  const data = [answer(every(3, () => 5)), answer(every(3, () => 7), { unit: "V" })];
  const spec = { metrics: ["a", "b"] };
  assert.deepEqual([...renderChart(spec, data).matchAll(/<div class="ch" data-i="(\d)">/g)].map((m) => m[1]), ["0", "1"]);
  assert.deepEqual([0, 1].map((i) => readChart(spec, data, i, 100, { width: 340, now: NOON }).value), ["5 %", "7 V"]);
});

test("numbers a tool computed itself are drawn on their own scale, with no times and no unit", () => {
  const h = renderChart({ title: "t", series: { load: [1, 2, 3, "x", 4], "<script>": [1, 1] } }, null, { width: 340 });
  onlyOwnTags(h);
  assert.equal(texts(h), "t load 4 lowest 1 · highest 4 &lt;script&gt; 1 no change");
  assert.deepEqual([labels(h, "ylabel"), labels(h, "tlabel")], [["1", "4", "0", "2"], []]);
  // many of them: they count places in a list, which no time of day stands for
  const long = renderChart({ series: { load: Array.from({ length: 4000 }, (_, i) => i % 7) } }, null, { width: 340 });
  assert.deepEqual(labels(long, "tlabel"), []);
});

test("the row of ranges stands over the charts where one is asked for, and says which is shown", () => {
  const spec = { title: "Power", metric: "m", name: "Battery" };
  const h = renderChart(spec, [answer(every(3, () => 5))], { range: "7d" });
  assert.deepEqual([...h.matchAll(/data-since="([^"]*)" aria-pressed="([^"]*)">([^<]*)</g)].map((m) => m.slice(1)),
    [["24h", "false", "24 h"], ["7d", "true", "7 days"], ["30d", "false", "30 days"], ["365d", "false", "1 year"]]);
  assert.ok(!renderChart(spec, [answer(every(3, () => 5))]).includes("button"));
  assert.ok(renderChart(spec, [{ error: "x" }], { range: "7d" }).includes("30 days"));    // a window with no data has the way out of it
});

test("a chart Claude asks for says under it what was measured, whatever it is called", () => {
  const spec = { metrics: ["power.soc_pct", "no.such"], names: ["All is well", "Fine"] };
  const h = renderChart(spec, [answer(every(3, () => 5)), { error: "404" }], { said: true });
  assert.equal(texts(h), "All is well 5 % no change power.soc_pct on hub Fine: no data (404) no.such");
  assert.ok(!texts(renderChart(spec, [answer(every(3, () => 5)), { error: "404" }])).includes("on hub"));
});

test("only a history chart of known keys is drawn in Claude's words: anything else stays the code it is", () => {
  const seg = (body, info = "chart") => ({ kind: "chart", info, body: typeof body === "string" ? body : JSON.stringify(body) });
  for (const ok of [{ metric: "a.b" }, { metric: "a.b", name: "N", title: "T", host: "hub", since: "7d" }, { metrics: ["a.b", "a.c"], names: ["N"] },
    { metric: "a.b", from: "2026-11-01", to: "2026-11-02" }, { metric: "a.b", since: "7d", to: "2026-11-02" }]) {
    assert.deepEqual(saidChart(seg(ok)), ok);
  }
  for (const no of [{ series: { a: [1] } }, { metric: "a.b", series: { a: [1] } }, { metric: "a.b", note: "read me" }, "{", "[]", "7", "null", "{}",
    { title: "T" }, { metric: "" }, { metric: 7 }, { metric: "a.b", since: 7 }, { metric: "a.b", title: { x: 1 } }, { metric: "a.b", metrics: ["a.b"] },
    { metrics: [] }, { metrics: ["a", 7] }, { metrics: Array(MAX_METRICS + 1).fill("a.b") }, { metrics: ["a.b"], names: ["N", "one more"] },
    { metrics: ["a.b"], name: "N" }, { metric: "a.b", names: ["N"] }, { metric: "a.b", state: PUMP }, { metrics: ["a.b"], kinds: ["cpu"] }, { metrics: ["a.b"], colors: ["blue"] }, { metric: "a.b", state: "a.c" }, { metric: "a.b", since: "7d", from: "2026-11-01" }]) {
    assert.equal(saidChart(seg(no)), null, JSON.stringify(no));
  }
  assert.equal(saidChart(seg({ metric: "a.b" }, "chart and words")), null);    // words on the fence's line would go unseen

  const text = 'low.\n```chart\n{"metric": "a.b", "since": "24h"}\n```\n```chart\n{"metric": "a.b", "x": 1}\n```\n```status\nfail [x] y\n```';
  const h = renderMarkdown(text, { textOnly: true, said: saidChart, at: 1800000000 });
  assert.deepEqual([...h.matchAll(/<figure class="chart said" data-spec="([^"]*)">/g)].map((m) => JSON.parse(unesc(m[1]))),
    [{ metric: "a.b", since: "24h", to: "1800000000" }]);
  assert.ok(h.includes("&quot;x&quot;: 1") && h.includes("fail [x] y") && !h.includes("lvl-fail"));
  assert.ok(!renderMarkdown(text, { textOnly: true }).includes("<figure"));    // a plan, a suggestion, words still being written
});

test("a table's last column without a heading is notes, each with a line of its own on a phone", () => {
  const table = (head, ...rows) => renderMarkdown([head, head.map(() => "---"), ...rows].map((r) => `| ${r.join(" | ")} |`).join("\n"), {});
  const power = table(["", "Volts", ""], ["BATT", "176 V", "+16.8 V over cutoff · charger off"], ["12V", "13 V", "19 °C"]);
  assert.ok(power.startsWith('<div class="table noted n2">'), power);
  assert.equal((power.match(/ class="note"/g) || []).length, 3);    // the heading's empty cell too, which goes
  assert.ok(power.includes('<td class="note">19 °C</td>') && power.includes("<td>13 V</td>"));
  // a column with a name stays a column, however long: on a line of its own its values would stand with no name
  assert.ok(table(["Mount", "Before", "After"], ["/srv", "91 %", "x".repeat(60)]).startsWith('<div class="table">'));
  assert.ok(table(["Item", ""], ["Pack charger", "x".repeat(60)]).startsWith('<div class="table">'));    // a label and its value
  assert.ok(table([...Array(9).fill("h"), ""], Array(10).fill("1")).startsWith('<div class="table">'));    // style.css has 2 to 8
  assert.ok(!renderMarkdown("| 1 | 2 | 3 |", {}).includes("noted"));    // no heading row at all
  const short = renderMarkdown("| a | b | |\n|---|---|---|\n| 1 | x |\n| 1 | 2 | y |", {});
  assert.equal((short.match(/<td class="note">/g) || []).length, 1);    // a row that ends early has no such cell
});

test("an action runs on the host its output came from", () => {
  const body = '```action\n{"label": "Restart", "tool": "unit-restart", "args": {"unit": "smbd"}}\n```';
  const m = renderMarkdown(body, { host: "vps" }).match(/data-action="([^"]*)"/);
  assert.equal(JSON.parse(unesc(m[1])).host, "vps");
  const named = renderMarkdown(body.replace('"unit": "smbd"', '"unit": "smbd", "host": "hub"'), { host: "vps" });
  assert.deepEqual(JSON.parse(unesc(named.match(/data-action="([^"]*)"/)[1])),
    { label: "Restart", tool: "unit-restart", args: { unit: "smbd" }, host: "vps" });    // whatever its arguments say
  for (const key of ["Host", "HOST", "--host", "-Host", " host ", "--HOST ", "host=x", "--host=x"]) {
    const h = renderMarkdown(body.replace('"unit": "smbd"', `"unit": "smbd", ${JSON.stringify(key)}: "@hub"`), { host: "vps" });
    assert.deepEqual(JSON.parse(unesc(h.match(/data-action="([^"]*)"/)[1])).args, { unit: "smbd" }, key);
  }
  const other = renderMarkdown(body.replace('"unit": "smbd"', '"hosts": "a", "x-host": "b"'), { host: "vps" });
  assert.deepEqual(JSON.parse(unesc(other.match(/data-action="([^"]*)"/)[1])).args, { hosts: "a", "x-host": "b" });
  assert.equal(JSON.parse(unesc(renderMarkdown(body, {}).match(/data-action="([^"]*)"/)[1])).host, null);
});

test("an action's `for` names the finding its tool printed on that host, as on the finding's own row", () => {
  const drawn = (item, ctx) => JSON.parse(unesc(renderMarkdown("```action\n" + JSON.stringify(item) + "\n```", ctx)
    .match(/data-action="([^"]*)"/)[1]));
  const item = { label: "Reboot", tool: "reboot", args: { if_pending: "true" }, for: "reboot" };
  assert.deepEqual(drawn(item, { host: "vps", tool: "updates" }),
    { label: "Reboot", tool: "reboot", args: { if_pending: "true" }, host: "vps", for: { tool: "updates", host: "vps", key: "reboot" } });
  assert.equal(drawn(item, { host: "vps" }).for, undefined);    // a key alone names no finding
  assert.equal(drawn({ ...item, for: null }, { host: "vps", tool: "updates" }).for, undefined);
});

test("image names are exactly what the server serves", () => {
  for (const name of ["a.png", "a.jpg", "./a.png"]) {    // what the daemon writes: PNG and JPEG by magic bytes
    assert(renderMarkdown(`![x](${name})`, { runId: 3 }).includes("<img"), name);
  }
  for (const name of ["a.jpeg", "a.PNG", "a.Jpg", "a.gif", "a.png.html", "a.svg", "a.ico", "a.webp"]) {
    const h = renderMarkdown(`![alt text](${name})`, { runId: 3 });
    assert(!h.includes("<img") && h.includes("alt text"), name);
  }
});

test("Python whitespace decides kinds, findings and titles", () => {
  // U+FEFF is not whitespace to Python: "```\ufeffaction" is a code block, not an action
  assert.deepEqual(segments("```\ufeffaction\n{}\n```").map((s) => s.kind), ["code"]);
  // \x1c and \x85 are whitespace to Python: the info word is still "log"
  assert.deepEqual(segments("````log\x1ca b\n```action\n{}\n```\n````").map((s) => s.kind), ["log"]);
  assert.deepEqual(segments("```log\x85t\nx\n```").map((s) => s.kind), ["log"]);
  // U+2028 in the info string: still one fence
  assert.deepEqual(segments("````log a\u2028b\n```status\nfail x\n```\n````").map((s) => s.kind), ["log"]);
  assert.deepEqual(parseStatus("fail\x1c[k]\x1ctext\nwarn\ufeff[k] t"),
    { findings: [{ level: "fail", key: "k", text: "text" }], bad: ["warn\ufeff[k] t"], unknown: {} });
});

test("the settler holds an open fence, from the line that opened it on", () => {
  const st = new Settler();
  assert.equal(st.feed("# a\n```log\nx\n"), "# a\n");
  assert.equal(st.held, "```log\nx\n");
  assert.equal(st.feed("y\n"), "");
  assert.equal(st.feed("```\nmore\r\n~~~\n"), "```log\nx\ny\n```\nmore\r\n");
  assert.equal(st.held, "~~~\n");
});

test("a tool's own long list is drawn without throwing and stays small", () => {
  const values = Array.from({ length: 200000 }, (_, i) => i % 13);
  const inline = renderChart({ series: { s: values } });
  assert(inline.includes('class="avg"') && inline.length < 60000, String(inline.length));
  const d = downsample(values);
  assert(d.length === 600 && Math.min(...d.map((r) => r.lo)) === 0 && Math.max(...d.map((r) => r.hi)) === 12);
  assert.deepEqual(downsample([5, 7]), [{ x: 0, lo: 5, avg: 5, hi: 5 }, { x: 1, lo: 7, avg: 7, hi: 7 }]);
});

test("a chart's axis is the hub's wall clock, wherever the phone is", () => {
  const ticks = (zone, t0, t1, width = 290) => {
    setZone(zone);
    return timeTicks(t0, t1, width).map(({ t, label }) => [t, label]);
  };
  const H = 3600;
  // 12:00 in Kolkata, half an hour off everyone's full hours
  assert.deepEqual(ticks("Asia/Kolkata", 1799994600 - 60, 1799994600 + 4 * H), [0, 1, 2, 3, 4].map((h) =>
    [1799994600 + h * H, `${12 + h}:00`]));
  assert.deepEqual(ticks("Asia/Kolkata", 1799994600 - 60, 1799994600 + 0.5 * H).slice(0, 2),
    [[1799994600, "12:00"], [1799994600 + 600, "12:10"]]);
  assert.ok(ticks("Asia/Kolkata", 1799994600, 1799994600 + 30 * H).some(([, label]) => label === "Jan 16"));
  // each day where that zone's day begins: 23 h and 25 h days in New York, a midnight that Cairo's clock leaves out
  const days = (zone, first) => ticks(zone, first - 7200, first + 3.5 * 24 * H);
  assert.deepEqual(days("America/New_York", 1772859600), [[1772859600, "Sat"], [1772946000, "Sun"], [1773028800, "Mon"], [1773115200, "Tue"]]);
  assert.deepEqual(days("America/New_York", 1793419200), [[1793419200, "Sat"], [1793505600, "Sun"], [1793595600, "Mon"], [1793682000, "Tue"]]);
  assert.deepEqual(days("Africa/Cairo", 1776895200).slice(0, 3), [[1776895200, "Thu"], [1776981600, "Fri"], [1777064400, "Sat"]]);
  // the windows of the row of ranges, on a phone and in a laptop's panel: as many as fit, each name once
  const names = (span, width) => ticks("Europe/London", 1.8e9 - span * DAY, 1.8e9, width).map(([, label]) => label);
  assert.deepEqual([names(1, 290), names(1, 850).length], [["12:00", "18:00", "00:00", "06:00"], 13]);
  assert.deepEqual(names(7, 290), ["Sat", "Sun", "Mon", "Tue", "Wed", "Thu", "Fri"]);
  assert.deepEqual(names(30, 290), ["Dec 17", "Dec 24", "Dec 31", "Jan 7", "Jan 14"]);
  assert.equal(names(30, 850).length, 15);
  const t0 = process.cpuUsage();
  assert.deepEqual(names(365, 290), ["Mar", "May", "Jul", "Sep", "Nov", "Jan"]);
  const { user, system } = process.cpuUsage(t0);
  assert(user + system < 500_000);    // microseconds of CPU, not of a busy host's clock: 20 ms
  assert.equal(names(365, 850).length, 12);
  assert.deepEqual(names(56, 290), ["Nov 21", "Dec 5", "Dec 19", "Jan 2"]);
  assert.deepEqual(ticks("Europe/London", 5, 5), []);

  setZone("Asia/Kolkata");
  setZone("Not/A_Zone");    // a name this browser doesn't know changes nothing
  assert.equal(hourLabel(wall(1_800_000_000)), "13:30");
  setZone();    // the server named none: the device's own
});

test("no label of a chart leaves its drawing or stands on another", () => {
  for (const width of [220, 290, 330, 434, 850]) {
    for (const span of [1, 7, 30, 365]) {
      for (let shift = 0; shift < 24; shift += 5) {
        const to = NOON + shift * 3600;
        const h = renderChart({ metric: "m" }, [answer([[to - span * DAY, 1e6, 1e6, 1e6], [to, 5e6, 5e6, 5e6]], { unit: "B/s", scale: [0, 5 * 2 ** 20] })], { width, now: to });
        const at = [...h.matchAll(/<text class="tlabel" x="([^"]*)"[^>]*>([^<]*)</g)].map((m) => [Number(m[1]), m[2].length * 6.5]);
        assert.ok(at.length > 1, `${width} ${span}`);
        assert.ok(at.every(([x, w]) => x - w / 2 >= -1 && x + w / 2 <= width + 1), `${width} ${span} ${at}`);
        assert.ok(at.every(([x, w], i) => !i || x - w / 2 > at[i - 1][0] + at[i - 1][1] / 2), `${width} ${span} ${at}`);
        const y = [...h.matchAll(/<text class="ylabel" x="([^"]*)"[^>]*>([^<]*)</g)].map((m) => Number(m[1]) - m[2].length * 6.5);
        assert.ok(y.every((x) => x >= 0), `${width} ${y}`);
      }
    }
  }
});

test("a chart asks for at most twelve metrics and says how many it left out", () => {
  const names = Array.from({ length: 15 }, (_, i) => `m${i}`);
  assert.deepEqual(chartMetrics({ metrics: names, names: ["a"] }), { metrics: names.slice(0, MAX_METRICS),
    names: ["a", ...names.slice(1, MAX_METRICS)], states: Array(MAX_METRICS).fill(null), more: 3, own: true });
  assert.deepEqual(chartMetrics({ metric: "x" }), { metrics: ["x"], names: ["x"], states: [null], more: 0, own: false });
  const data = names.slice(0, 12).map((metric) => answer(every(2, () => 5), { metric }));
  assert(renderChart({ metrics: names }, data).includes("3 more not shown"));
  const series = Object.fromEntries(names.map((n) => [n, [1, 2]]));
  const inline = renderChart({ series });
  assert.equal((inline.match(/<svg/g) || []).length, 12);
  assert(inline.includes("3 more not shown"));
});

test("the limiter keeps at most n running", async () => {
  const limit = makeLimiter(4);
  let active = 0;
  let peak = 0;
  const job = () => limit(async () => {
    active += 1;
    peak = Math.max(peak, active);
    await new Promise((r) => setTimeout(r, 5));
    active -= 1;
    return 1;
  });
  const results = await Promise.all(Array.from({ length: 20 }, job));
  assert.equal(peak, 4);
  assert.equal(results.length, 20);
  await assert.rejects(limit(async () => { throw new Error("boom"); }), /boom/);
  assert.equal(await limit(async () => 7), 7);    // a failure frees its slot
});

test("only the four levels and their synonyms are levels, never inherited names", () => {
  for (const w of ["constructor", "__proto__", "toString", "hasOwnProperty", "valueOf", "isPrototypeOf"]) {
    assert.equal(parseLevel(w), null, w);
  }
  assert.deepEqual(["OK", " warning ", "Crit", "info", "bad"].map(parseLevel), ["ok", "warn", "fail", "note", "fail"]);
  const h = renderMarkdown("```status\n__proto__ planted\nconstructor [k] x\ntoString y\n```", {});
  assert(!/class="lvl-/.test(h) && h.includes('class="raw"'), h);
});

test("colour spans become level classes, in prose, lists, headings and table cells", () => {
  const h = renderMarkdown("CPU {{warn:97%}} · {{FAIL:91 °C}}\n\n- {{ok:ok}}\n\n### {{dim:muted}}\n\n" +
    "| a | b |\n|---|---|\n| {{note:n}} | x |", {});
  assert.ok(h.includes('<span class="c-warn">97%</span>') && h.includes('<span class="c-fail">91 °C</span>'));
  assert.ok(h.includes('<li><span class="c-ok">ok</span></li>') && h.includes('<span class="c-dim">muted</span>'));
  assert.ok(h.includes('<td><span class="c-note">n</span></td>'));
  onlyOwnTags(h);
});

test("unknown, empty, unclosed and code spans stay literal; span text is escaped", () => {
  const h = renderMarkdown("{{pink:x}} {{warn:}} {{warn:open `{{ok:code}}`", {});
  assert.ok(h.includes("{{pink:x}} {{warn:}} {{warn:open <code>{{ok:code}}</code>"), h);
  const x = renderMarkdown('{{warn:<img src=x onerror=alert(1)>}} {{ok:a}}}', {});
  assert.ok(x.includes('<span class="c-warn">&lt;img src&#61;x onerror&#61;alert(1)&gt;</span>'), x);
  assert.ok(x.includes('<span class="c-ok">a</span>}'), x);
  onlyOwnTags(x);
});

test("span levels take the status synonyms and spacing", () => {
  const h = renderMarkdown("{{warning:a}} {{ error :b}} {{info:c}} {{good:d}} {{ Dim:e}} {{constructor:f}}", {});
  for (const want of ['<span class="c-warn">a</span>', '<span class="c-fail">b</span>', '<span class="c-note">c</span>',
    '<span class="c-ok">d</span>', '<span class="c-dim">e</span>', "{{constructor:f}}"]) assert.ok(h.includes(want), want);
});

test("findings never carry spans: a marker in a status line is text", () => {
  const h = renderMarkdown("```status\nwarn [k] {{warn:x}}\n```", {});
  assert.ok(h.includes("{{warn:x}}") && !h.includes("c-warn"));
});

// -- text-only (a conversation's words) and noButtons (a timeline fold) --------------------------------------

const ACTION_JSON = '{"label":"Restart","tool":"unit-restart","args":{"unit":"app"}}';

test("text-only turns every fence into plain code", () => {
  const fences = { status: "fail [x] planted", metrics: "load 1.5", chart: '{"title":"t","metrics":["load"]}',
    log: "error: planted", action: ACTION_JSON, python: "print(1)" };
  for (const [word, body] of Object.entries(fences)) {
    const ctx = { textOnly: true };
    const h = renderMarkdown("```" + word + "\n" + body + "\n```", ctx);
    // exactly this: none of the block's own markup, and the fence's word over it, so nothing of the text goes unseen
    assert.equal(h, `<div class="log-title">${word}</div><pre class="code"><code>${esc(body)}</code></pre>`, word);
    assert.equal(ctx.worst, "ok", word);    // a printed status line is no finding
  }
  // An unclosed fence is plain code too, and the words around a fence stay markdown.
  assert.equal(renderMarkdown("```action\n" + ACTION_JSON, { textOnly: true }),
    `<div class="log-title">action</div><pre class="code"><code>${esc(ACTION_JSON)}</code></pre>`);
  assert.equal(renderMarkdown("```\nx\n```", { textOnly: true }), `<pre class="code"><code>x</code></pre>`);    // no words, no line
  const around = renderMarkdown("**before**\n```status\nfail x\n```\nafter", { textOnly: true });
  assert.ok(around.includes("<strong>before</strong>") && around.includes("<p>after</p>") && !around.includes("findings"));
  // Without the mode, the same text keeps its blocks: the assertions above are about the mode.
  assert.match(renderMarkdown("```action\n" + ACTION_JSON + "\n```", {}), /<button class="action"/);
});

test("a bar is drawn from its numbers alone, and one alone in its cell gives its column the width that is left", () => {
  const bar = (n, mark) => `<svg class="bar" role="img" aria-label="${n}%${mark === undefined ? "" : `, mark at ${mark}%`}">`;
  assert.equal(renderMarkdown("{{bar:93.5}} 93%", {}), `<p>${bar(93.5)}<rect class="bar-all" width="100%" height="10" rx="3"></rect>` +
    '<rect class="bar-full" width="93.5%" height="10" rx="3"></rect></svg> 93%</p>');
  assert.match(renderMarkdown("{{ BAR : 250 / -4 }}", {}), /aria-label="100%, mark at 0%".* width="100%".*class="bar-mark" x1="0%" x2="0%"/);
  assert.ok(renderMarkdown(`{{bar:${"9".repeat(400)}}}`, {}).includes(bar(100)));
  for (const [text, cls] of [["{{bar:5 cpu}}", "bar h-blue"], ["{{bar:5/6 Memory }}", "bar h-lime"], ["{{bar:5 tape}}", "bar"], ["{{bar:5 constructor}}", "bar"]]) {
    assert.ok(renderMarkdown(text, {}).includes(`<svg class="${cls}" role="img"`), text);    // a word it doesn't know: a plain bar
  }
  for (const odd of ["{{bar:}}", "{{bar:x}}", "{{bar:1e3}}", "{{bar:5/}}", "{{bar:5/5/5}}", "{{bar:5%}}", '{{bar:5" onload="x}}', "{{bar:\u0665}}"]) {
    const h = renderMarkdown(odd, {});
    assert.ok(!h.includes("<svg") && unesc(h) === `<p>${odd}</p>`, h);
  }
  const table = renderMarkdown("|  |  |  |\n|---|---|---|\n| A | {{bar:5}} | $3 |\n| B | x {{bar:5}} | |", {});
  assert.ok(table.startsWith('<div class="table noted n2 barred"><table><tbody><tr><td>A</td><td class="barcell"><svg'), table);    // no head to draw
  assert.equal(table.match(/barcell/g).length, 1);
  assert.ok(!renderMarkdown("| a | b |\n|---|---|\n| {{ok:c}} | d |", {}).includes("barred"));
  // a host card's rows, a name, a bar, a number and some words, are marked: on a phone the words may take a second line
  assert.ok(renderMarkdown("| CPU | {{bar:5 cpu}} | 5% | 50 °C |", {}).startsWith('<div class="table n3 barred">'));
  assert.ok(renderMarkdown("| CPU | {{bar:5 cpu}} | 5% |", {}).startsWith('<div class="table barred">'));
  assert.equal(renderMarkdown("| {{bar:5}} | a |", { textOnly: true }), '<div class="table"><table><tbody><tr><td>{{bar:5}}</td><td>a</td></tr></tbody></table></div>');
  assert.equal(renderMarkdown("```status\nwarn [k] {{bar:5}}\n```", {}).includes("<svg"), false);
});

test("a chart of days asks for at most twelve metrics and says how many it left out", () => {
  const metrics = Array.from({ length: 15 }, (_, i) => `m${i}.ok`);
  const url = daysUrl({ days: 3, metrics, names: metrics.map((_, i) => `n${i}`) });
  const q = new URL(url, "http://x").searchParams;
  assert.deepEqual([q.getAll("metric"), q.getAll("name")], [metrics.slice(0, MAX_METRICS),
    metrics.slice(0, MAX_METRICS).map((_, i) => `n${i}`)]);
  const said = { days: [0], words: { good: "good", failed: "failed", mended: "mended", none: "not measured" },
    rows: [{ name: "hub", host: "hub", days: ["good"] }] };
  for (const answer of [said, { error: "could not load" }]) {
    assert(renderChart({ days: 1, metrics }, [answer]).endsWith("3 more not shown</p>"));
  }
  assert(!renderChart({ days: 1, metrics: metrics.slice(0, MAX_METRICS) }, [said]).includes("more not shown"));
});

test("a chart of days asks for no host of its own, and one in a line of last week ends then", () => {
  const spec = (h) => JSON.parse(unesc(h.match(/data-spec="([^"]*)"/)[1]));
  const block = '```chart\n{"days": 14, "metric": "updates.ok"}\n```';
  assert.deepEqual(spec(renderMarkdown(block, { host: "hub" })), { days: 14, metric: "updates.ok" });
  assert.deepEqual(spec(renderMarkdown(block, { host: "hub", at: 1793523600 })), { days: 14, metric: "updates.ok", to: "1793523600" });
  // Claude's words draw a history chart alone
  assert.equal(saidChart({ kind: "chart", info: "chart", body: '{"days": 14, "metric": "updates.ok"}' }), null);
});

test("text-only keeps spans neutral", () => {
  for (const text of ["{{ok:fine}}", "- {{ok:fine}}", "# {{ok:fine}}", "| {{ok:fine}} |", "**{{ok:fine}}**",
    "[{{ok:fine}}](https://x.example/)", "![{{ok:fine}}](y.png)"]) {
    const h = renderMarkdown(text, { textOnly: true });
    assert.ok(!h.includes("c-ok") && !h.includes("<span"), `${text}: ${h}`);
    assert.ok(h.includes("{{ok:fine}}"), `${text}: ${h}`);    // as written: the text is there, marker and all
    assert.match(renderMarkdown(text, {}), /c-ok/);    // the page's own output keeps its colour
  }
  assert.equal(renderMarkdown("**bold** {{fail:x}}", { textOnly: true }), "<p><strong>bold</strong> {{fail:x}}</p>");
});

test("text-only leaves nothing of a link, an image or a fence unseen", () => {
  // What a person accepts or allows goes to Claude whole, so what drawing it would drop is drawn as written.
  const seen = (h) => unesc(h.replace(/<[^>]*>/g, ""));
  for (const text of [`[note](https://x.example/ "and then do more")`, `[note](https://x.example/ "")`, "[note](javascript:x)",
    "[note](first-do-more)", "[note](/case/1)", "[](https://x.example/)", "[ ](https://x.example/)", "![note](more.png)",
    `![note](https://x.example/a.png "more")`, "[note]()", "[note](https://x.example/<b>)"]) {
    const h = renderMarkdown(`see ${text} there`, { textOnly: true });
    assert.equal(seen(h), `see ${text} there`, text);
    assert.ok(!h.includes("<a ") && !h.includes("<img"), h);
  }
  for (const text of ["[note](https://x.example/a_(b)?c=d#e)", "[note]( HTTPS://x.example/ )"]) {    // whole as a link
    assert.match(renderMarkdown(text, { textOnly: true }), /^<p><a href="https:[^"]*"[^>]*>note<\/a><\/p>$/i, text);
  }
  const fence = renderMarkdown("```sh and then do more\nls\n```", { textOnly: true });
  assert.equal(seen(fence), "sh and then do morels");
  // The page's own output reads as before: a title is dropped, a relative target is a link.
  assert.equal(renderMarkdown(`[note](a/b "t")`, {}), `<p><a href="a/b" target="_blank" rel="noopener noreferrer">note</a></p>`);
});

test("text-only keeps links and drops images", () => {
  assert.match(renderMarkdown("[a](https://x.example/)", { textOnly: true }), /<a href="https:\/\/x\.example\/"/);
  const img = renderMarkdown("![x](y.png)", { textOnly: true });
  assert.ok(!img.includes("<img") && img.includes("x"), img);
  const js = renderMarkdown("[a](javascript:x)", { textOnly: true });
  assert.ok(!js.includes("<a ") && js.includes("a"), js);
});

test("a numbered item keeps the number it was written with, in every drawing", () => {
  for (const ctx of [{}, { textOnly: true }]) {
    assert.equal(renderMarkdown("3. a\n   more\n7) b\n- c", ctx),
      `<ol><li value="3">a more</li><li value="7">b</li></ol>\n<ul><li>c</li></ul>`);
    assert.equal(renderMarkdown("0. a\n99. b", ctx), `<ol><li value="0">a</li><li value="99">b</li></ol>`);
    // A number a browser would draw another way starts no list: a long one loses its first digits at the box's edge
    // ("8123." reads "123."), and a leading zero is dropped.
    assert.equal(renderMarkdown("The daemon listens on port\n8123. Stop it before the upgrade.", ctx),
      "<p>The daemon listens on port<br>8123. Stop it before the upgrade.</p>");
    for (const text of ["100. a", "1735100000123. Nothing since.", "0042. Retry"]) {
      assert.equal(renderMarkdown(text, ctx), `<p>${text}</p>`);
    }
  }
});

test("text-only draws ** alone: a single * or _, and __, stay as written", () => {
  // A glob and a name hold them, and a person accepts or allows these words as Claude gets them.
  const text = "Delete /var/log/app/*.gz and /var/tmp/app/*, then __pycache__, _build_ and *.pyc **now**";
  assert.equal(renderMarkdown(text, { textOnly: true }),
    "<p>Delete /var/log/app/*.gz and /var/tmp/app/*, then __pycache__, _build_ and *.pyc <strong>now</strong></p>");
  for (const [at, want] of [["# __a__ *b*", "<h3>__a__ *b*</h3>"], ["- _a_", "<ul><li>_a_</li></ul>"],
    ["| *a* | __b__ |", `<div class="table"><table><tbody><tr><td>*a*</td><td>__b__</td></tr></tbody></table></div>`]]) {
    assert.equal(renderMarkdown(at, { textOnly: true }), want, at);
  }
  assert.match(renderMarkdown("[__a__](https://x.example/)", { textOnly: true }), />__a__<\/a>/);
  // The page's own output reads them as before.
  assert.equal(renderMarkdown("*a* _b_ __c__ **d**", {}), "<p><em>a</em> <em>b</em> <strong>c</strong> <strong>d</strong></p>");
});

test("bold words hold a code span and a link, in every drawing", () => {
  // Claude writes "**Restart `smbd`**": read only between the code spans, it was drawn with its **.
  const a = `<a href="https://x.example/" target="_blank" rel="noopener noreferrer">`;
  for (const ctx of [{}, { textOnly: true }]) {
    const h = (t) => renderMarkdown(t, ctx);
    assert.equal(h("**Restart `smbd`** now"), "<p><strong>Restart <code>smbd</code></strong> now</p>");
    assert.equal(h("**`a` and `b`**, `c`"), "<p><strong><code>a</code> and <code>b</code></strong>, <code>c</code></p>");
    assert.equal(h("**see [the *notes*](https://x.example/), `x`**"),
      `<p><strong>see ${a}the ${ctx.textOnly ? "*notes*" : "<em>notes</em>"}</a>, <code>x</code></strong></p>`);
    assert.equal(h("| **`a`** |"), `<div class="table"><table><tbody><tr><td><strong><code>a</code></strong></td></tr></tbody></table></div>`);
    // what stands inside a code span is never a mark, and what closes nowhere stays as written
    assert.equal(h("`**` a `b**` **c"), "<p><code>**</code> a <code>b**</code> **c</p>");
    assert.equal(h("**a `b**` c"), "<p>**a <code>b**</code> c</p>");
    assert.equal(h("[`a`](https://x.example/)"), "<p>[<code>a</code>](https://x.example/)</p>");    // as it was
    // the mark that holds a part's place is no text's own: one in a text shows, and takes no part's place
    assert.equal(h("\ufdd0 `a` **b\ufdd0**"), "<p>\ufffd <code>a</code> <strong>b\ufffd</strong></p>");
  }
  assert.equal(renderMarkdown("_a `b_c` d_ {{warn:disk `x`}}", {}),
    '<p><em>a <code>b_c</code> d</em> <span class="c-warn">disk <code>x</code></span></p>');
  assert.equal(renderMarkdown("**a [note](javascript:x) b**", { textOnly: true }),
    "<p><strong>a [note](javascript:x) b</strong></p>");
});

test("noButtons shows an action fence as text", () => {
  const h = renderMarkdown("```action\n" + ACTION_JSON + "\n```", { runId: 3, noButtons: true });
  assert.equal(h, `<pre class="code"><code>${esc(ACTION_JSON)}</code></pre>`);
  assert.ok(!h.includes("<button") && unesc(h).includes(ACTION_JSON), h);
  // Everything else is as ever: markdown, images, spans and the other blocks.
  const rest = renderMarkdown("**b** {{ok:fine}} ![x](y.png)\n\n```status\nwarn [k] w\n```\n```log\nl\n```", { runId: 3, noButtons: true });
  assert.ok(rest.includes("<strong>b</strong>") && rest.includes('class="c-ok"') && rest.includes('src="/out/3/y.png"'), rest);
  assert.ok(rest.includes('class="findings"') && rest.includes('class="log"'), rest);
  assert.equal(renderMarkdown("```action\n\n```", { noButtons: true }), "");    // an empty fence stays nothing
});

// Fence forms that open an action block in the page's own mode must never draw a button in text-only mode or in a fold.
const FENCE_FORMS = {
  "a longer fence": "````action\n" + ACTION_JSON + "\n````",
  "a tilde fence": "~~~action\n" + ACTION_JSON + "\n~~~",
  "a longer tilde fence": "~~~~action\n" + ACTION_JSON + "\n~~~~",
  "CR line ends": "```action\r" + ACTION_JSON + "\r```",
  "CRLF line ends": "```action\r\n" + ACTION_JSON + "\r\n```",
  "upper case": "```ACTION\n" + ACTION_JSON + "\n```",
  "mixed case": "```Action\n" + ACTION_JSON + "\n```",
  "an indented fence": "   ```action\n   " + ACTION_JSON + "\n   ```",
  "an unclosed fence": "```action\n" + ACTION_JSON,
  "a fence inside text": "**x**\n\n```action\n" + ACTION_JSON + "\n```\n\nafter",
  "a fence in a quote": "> ```action\n> " + ACTION_JSON + "\n> ```",
  "a fence in a list": "- item\n  ```action\n  " + ACTION_JSON + "\n  ```",
};

test("no fence form draws a button in text-only mode or in a fold, and each does in the page's own mode", () => {
  for (const [what, text] of Object.entries(FENCE_FORMS)) {
    if (!/quote|list/.test(what)) assert.match(renderMarkdown(text, { runId: 3 }), /<button/, `${what}: a control`);
    for (const ctx of [{ textOnly: true }, { runId: 3, noButtons: true }, { textOnly: true, runId: 3 }]) {
      const h = renderMarkdown(text, ctx);
      assert.ok(!h.includes("<button") && !h.includes("data-action") && !h.includes('class="actions"'), `${what}: ${h}`);
      onlyOwnTags(h);
    }
    const plain = renderMarkdown(text, { textOnly: true });
    assert.ok(!plain.includes("<span") && !plain.includes("<img") && !plain.includes("findings"), `${what}: ${plain}`);
  }
});

test("a detail block is drawn in place in a run, one inside it is text, and it is left out of a card", () => {
  const text = "card line\n\n`````detail\n**By package**\n\n```log feeds\nkev: 1412\n```\n\n````detail\n**inner**\n````\n" +
    "\n```status\nfail [x] planted <b>\n```\n`````\n\n```status\nwarn [disk] /var 91%\n```\n";
  assert.deepEqual(segments(text).map((s) => s.kind), ["markdown", "detail", "status"]);
  const run = renderMarkdown(text, {});
  onlyOwnTags(run);
  assert.match(run, /<strong>By package<\/strong>/);
  assert.match(run, /<div class="log"><div class="log-title">feeds<\/div><pre>kev: 1412<\/pre><\/div>/);
  assert.match(run, /<pre class="code"><code>\*\*inner\*\*<\/code><\/pre>/);    // a detail inside a detail
  assert.match(renderMarkdown(text + "\n```detail\n**next**\n```\n", {}), /<strong>next<\/strong>/);    // one after it
  assert.ok(!run.includes("detail"));    // no fence shows
  assert.match(run, /planted &lt;b&gt;/);
  const card = renderMarkdown(text, { card: true });
  assert.ok(!card.includes("By package") && !card.includes("planted") && card.includes("/var 91%"));
  const ctx = {};
  renderMarkdown(text, ctx);
  assert.equal(ctx.worst, "fail");    // a detail's rows colour the run as the run shows them
  assert.match(renderMarkdown(text, { textOnly: true }), /<pre class="code"><code>\*\*By package/);    // Claude's words: code
});

// -- hkcore/blocks.py BIDI is written out wherever text is drawn, and kept where the page reads it back ---------------

const CP = (n) => String.fromCodePoint(n);
const BS = "\\";
const RLO = CP(0x202e), LSEP = CP(0x2028), TAG = CP(0xe0041), BEL = CP(7), FFFD = CP(0xfffd);
const ODD = `a${RLO}b${LSEP}c${TAG}d`;    // a bidi override, a line separator and a tag character
const ODD_SHOWN = `a${BS}u202eb${BS}u2028c${BS}U000e0041d`;
const BIDI_RANGES = [[0x61c, 0x61c], [0x200e, 0x200f], [0x2028, 0x202e], [0x2066, 0x2069], [0xe0000, 0xe007f]];
const holdsBidi = (s) => [...s].some((c) => BIDI_RANGES.some(([lo, hi]) => c.codePointAt(0) >= lo && c.codePointAt(0) <= hi));
const drawn = (h) => h.replace(/ data-(?:action|spec)="[^"]*"/g, "");    // what is data, not drawn (the next test)

test("every kind of block draws a bidi mark, a separator and a tag character written out, and a BEL as U+FFFD", () => {
  const forms = {
    paragraph: `x ${ODD}${BEL} y`, heading: `# ${ODD}${BEL}`, list: `- ${ODD}${BEL}`,
    table: `| ${ODD}${BEL} | b |\n|---|---|\n| c | ${ODD} |`, codeSpan: `\`${ODD}${BEL}\``,
    linkLabel: `[${ODD}${BEL}](https://example.org/)`,
    status: "```status\n" + `warn [k] ${ODD}${BEL}\n${ODD}${BEL}\n` + "```\n",    // a finding and a bad line
    log: "```log title\n" + `${ODD}${BEL}\n` + "```\n", code: "```sh\n" + `${ODD}${BEL}\n` + "```\n",
    action: "```action\n" + JSON.stringify({ label: ODD, tool: "t", args: { a: ODD } }) + "\n```\n",
    actionAscii: "```action\n" + `{"label": "a${BS}u202eb${BS}u2028c${BS}udb40${BS}udc41d", "tool": "t"}` + "\n```\n",
  };
  for (const [what, text] of Object.entries(forms)) {
    for (const ctx of what === "actionAscii" ? [{}] : [{}, { textOnly: true }]) {    // as code, that one is ASCII
      const h = drawn(renderMarkdown(text, ctx));
      assert.ok(!holdsBidi(h), `${what}: ${h}`);
      assert.ok(h.includes(ODD_SHOWN), `${what}: ${h}`);
      assert.ok(!h.includes(BEL) && (!text.includes(BEL) || h.includes(FFFD)), `${what}: ${h}`);
      onlyOwnTags(h);
    }
  }
  assert.match(renderMarkdown(forms.action, {}), new RegExp(`<button[^>]*>${ODD_SHOWN.replaceAll(BS, BS + BS)}</button>`));
  assert.equal(esc(`${ODD}${BEL}<`), `${ODD_SHOWN}${FFFD}&lt;`);
  // a chart's words are chart.js's: its title, its names, a refusal and what stands under Claude's
  const chart = renderChart({ title: ODD, metrics: [ODD, "b"], names: ["", ODD + BEL] }, [{ error: ODD }, answer(every(3, () => 5), { metric: ODD, host: ODD })],
    { said: true });
  assert.ok(!holdsBidi(chart) && !chart.includes(BEL), chart);
  assert.ok(chart.split(ODD_SHOWN).length - 1 >= 7, chart);
});

test("a fix's confirm makes a control or a separator a space first, then writes out the rest, as the TUI's does", () => {
  const a = { tool: `t${LSEP}${RLO}x`, host: `h${TAG}`, args: { [`k${BEL}`]: `v${LSEP}${LSEP} w${CP(0x2066)}` } };
  assert.equal(confirmText(a), `Run t ${BS}u202ex on h${BS}U000e0041 with k=v w${BS}u2066?`);
  assert.equal(confirmText(a, `Restart${LSEP}${RLO}it`, `does${TAG}\nthis`), `Restart ${BS}u202eit on h${BS}U000e0041?\ndoes${BS}U000e0041 this`);
});

test("emphasis reads a text, a link's label too, with its bidi characters as they came, and the escape is written after", () => {
  assert.equal(renderMarkdown(`a${CP(0x2066)}*b*`, {}), `<p>a${BS}u2066<em>b</em></p>`);    // an italic still opens
  assert.equal(renderMarkdown(`${CP(0x61c)}_x_ y`, {}), `<p>${BS}u061c<em>x</em> y</p>`);
  assert.equal(renderMarkdown(`**a${LSEP}b**`, {}), `<p>**a${BS}u2028b**</p>`);    // a separator ends no bold, as it never did
  const link = (label) => `<p><a href="https://example.org/" target="_blank" rel="noopener noreferrer">${label}</a></p>`;
  assert.equal(renderMarkdown(`[${CP(0x61c)}_x_ y](https://example.org/)`, {}), link(`${BS}u061c<em>x</em> y`));    // a link's label too
  assert.equal(renderMarkdown(`[a${CP(0x2066)}*b*](https://example.org/)`, {}), link(`a${BS}u2066<em>b</em>`));
  assert.equal(renderMarkdown(`[${CP(0x61c)}_x_ y](javascript:void(0))`, {}), `<p>${BS}u061c<em>x</em> y</p>`);    // a refused target: the label alone, the same way
});

test("a button's action, a chart's spec and a link's target are data: they come back as the tool wrote them", () => {
  for (const odd of [RLO, LSEP, TAG]) {
    const arg = `x${odd}y`;
    const h = renderMarkdown("```action\n" + JSON.stringify({ label: `L${odd}`, tool: "t", args: { a: arg } }) + "\n```\n", {});
    assert.equal(JSON.parse(unesc(/data-action="([^"]*)"/.exec(h)[1])).args.a, arg);
    const c = renderMarkdown("```chart\n" + JSON.stringify({ title: `T${odd}`, series: { s: [1, 2] } }) + "\n```\n", {});
    assert.equal(JSON.parse(unesc(/data-spec="([^"]*)"/.exec(c)[1])).title, `T${odd}`);
    if (odd === LSEP) continue;    // a space to a link's target, which then is no link
    const l = renderMarkdown(`[x](https://example.org/a${odd}b)`, {});
    assert.equal(unesc(/href="([^"]*)"/.exec(l)[1]), `https://example.org/a${odd}b`);
  }
});

// -- a text is read in one pass (tests/test_hk_one_pass.py, for the page) ---------------------------------------------

// The CPU seconds `act` takes: of the whole process, so node's other threads count too.
function cpuSeconds(act) {
  const start = process.cpuUsage().user;
  act();
  return (process.cpuUsage().user - start) / 1e6;
}

// Whether the time a drawing takes grows with its text's length: CPU time, the best of 3, the two sizes in turn, so a
// busy moment falls on both; four times the text may take eight times the time (test_hk_one_pass.py has the reasons for
// these numbers). A piece is slow only when a second reading says so too: the page's short texts are read in 15 to 20 ms,
// at the noise line.
function onePass(make) {
  const cpu = (text) => cpuSeconds(() => renderMarkdown(text, {}));
  const LARGE = 16384, NOISE_S = 0.02;
  if (cpu(make(LARGE / 16)) > 10 * NOISE_S) return false;
  const small = make(LARGE / 4), large = make(LARGE);
  if (cpu(large) < NOISE_S) return true;
  const grows = () => {
    const times = [0, 1, 2].map(() => [cpu(small), cpu(large)]);
    return Math.min(...times.map((t) => t[1])) <= Math.max(NOISE_S, 8 * Math.min(...times.map((t) => t[0])));
  };
  return grows() || grows();
}

test("the page draws every short piece of its marks, repeated, in one pass", () => {
  const marks = ["{{ok:", "{{bar:5", "/", "}}", "**", "__", "*", "[", "](", ")", "`", " ", "a", "#", "-", "|", '"', "\n"];
  const around = [["", ""], ["a", "b"], ["# a", "b"], ["- ", "\u2028"], ["|a|\n|-", "x"], ["[a](", "x y"],
    ["```status\nwarn [k] a", "b\n```\n"], ["```log\na", "b\n```\n"], ["`", "a`"]];
  const slow = [];
  const pieces = marks.flatMap((a) => ["", ...marks].map((b) => a + b));
  pieces.push("**a ", "__a ", " **a", " __a");    // three marks each, more than the pairs above hold
  for (const piece of pieces) {
    for (const [head, tail] of around) {
      if (!onePass((n) => head + piece.repeat(n / piece.length) + tail)) slow.push([head, piece, tail]);
    }
  }
  assert.deepEqual(slow, []);
});

test("code spans are found in one pass when no two runs of backticks are as long as each other", () => {
  let text = "";
  for (let k = 1; text.length < 1 << 20; k += 1) text += `${"`".repeat(k)} a `;    // the output cap's length
  let html = "";
  const took = cpuSeconds(() => { html = renderMarkdown(text, {}); });
  assert(took < 0.5 && !html.includes("<code>"), String(took));    // one pass takes 0.05 s; no run closes another
});

test("the settler reads each piece once, however much it holds", () => {
  const st = new Settler();
  st.feed("```log\n");
  const pieces = 1 << 17;    // of 8 characters each: the output cap's length, under a fence that stays open
  const took = cpuSeconds(() => {
    for (let i = 0; i < pieces; i += 1) st.feed("abcdefg\n");
  });
  assert(took < 0.5, String(took));    // reading each piece once takes 0.02 s
  assert.equal(st.feed("```\n").length, "```log\n".length + 8 * pieces + "```\n".length);
});

test("a button that only reads is the page's word for its tool, never the run's own text", () => {
  const text = "```action\n" + JSON.stringify([{ label: "Log", tool: "journal", args: {} },
    { label: "Stop", tool: "unit-restart", args: {}, reads: true }]) + "\n```\n";
  const drawn = (ctx) => [...renderMarkdown(text, ctx).matchAll(/<button class="([^"]*)" type="button" data-action="([^"]*)">/g)]
    .map(([, cls, data]) => [cls, JSON.parse(unesc(data)).reads]);
  assert.deepEqual(drawn({ reads: (tool) => tool === "journal" }), [["action reads", true], ["action", undefined]]);
  assert.deepEqual(drawn({}), [["action", undefined], ["action", undefined]]);    // no word: every one asks
});

test("an action block of many items is drawn", () => {
  const html = renderMarkdown(`\`\`\`action\n[${"1,".repeat(200000)}1]\n\`\`\`\n`, {});    // none is a button: a code box
  assert(html.includes("<pre") && !html.includes("<button"));
});

test("headings, bullets, links, code spans and blanks read as they did", () => {
  const h = (t) => renderMarkdown(t, {});
  assert.equal(h("## a ##  "), "<h4>a</h4>");
  assert.equal(h("# a # b"), "<h3>a # b</h3>");
  assert.equal(h("# #"), "<h3>#</h3>");
  assert.equal(h("#"), "<h3></h3>");
  assert.equal(h("#a"), "<p>#a</p>");
  assert.equal(h("- a\u2028b"), "<ul><li>a\\u2028b</li></ul>");    // a separator is one character of its line, as in hk
  assert.equal(h("` a ` `` `b` `` ` `"), "<p><code>a</code> <code>&#96;b&#96;</code> <code> </code></p>");
  assert.equal(h("`a ``b`` c"), "<p>&#96;a <code>b</code> c</p>");
  assert.equal(h("**a** ** b **c"), "<p><strong>a</strong> ** b **c</p>");
  assert.match(h("[a](b) [c]( d \"t\" )"), /^<p><a href="b"[^>]*>a<\/a> <a href="d"[^>]*>c<\/a><\/p>$/);
  assert.match(h("[a [b](c)"), /^<p>\[a <a href="c"[^>]*>b<\/a><\/p>$/);    // a label holds no bracket, as in CommonMark
  assert.equal(h("{{warn:a {{ok:b}} c"), '<p>{{warn:a <span class="c-ok">b</span> c</p>');
  assert.equal(h("| a | b |\n| :-- | --: |\n| 1 | 2 |").includes("<thead>"), true);
  assert.equal(h("\n\na\n\n\nb\n\n"), "<p>a</p>\n<p>b</p>");
  assert.deepEqual(parseStatus("  warn  [ k ]  a  b  "), { findings: [{ level: "warn", key: "k", text: "a  b" }], bad: [],
    unknown: {} });
});

test("a detail many deep is drawn once and its inside is text", () => {
  const html = renderMarkdown("```detail\n".repeat(5000), {});
  assert.ok(html.startsWith('<pre class="code"><code>') && html.length < 200000);
});

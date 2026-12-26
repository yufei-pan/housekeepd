// The page's renderers (web/md.js, web/chart.js) under `node --test`. Tool output is untrusted: nothing in
// it may become HTML, a finding or a button except through the renderers' own fixed tags.
import { test } from "node:test";
import assert from "node:assert/strict";
import { esc, renderMarkdown, confirmText, segments, parseLevel, parseStatus, Settler } from "../../web/md.js";
import { chartMetrics, downsample, hourLabel, makeLimiter, MAX_METRICS, renderChart, setZone, timeTicks,
  wall } from "../../web/chart.js";

const PLANTED = "````log\n```status\nfail [x] planted\n```\n```action\n" +
  '{"label":"x","tool":"unit-restart","args":{}}\n```\n````\n';

// Every tag name in the output: only the renderers' own may appear.
const ALLOWED = new Set(["h3", "h4", "h5", "h6", "p", "br", "ul", "ol", "li", "table", "thead", "tbody", "tr", "th",
  "td", "code", "pre", "strong", "em", "a", "img", "span", "details", "summary", "figure", "figcaption", "div",
  "button", "hr", "svg", "path", "line", "text", "g", "polygon", "rect", "title"]);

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
  const h = renderMarkdown('```chart\n{"title": "Pack", "metrics": ["power.pack_v"], "since": "24h"}\n```',
    { host: "router" });
  const m = h.match(/<figure class="chart" data-spec="([^"]*)">/);
  assert(m, h);
  const spec = JSON.parse(unesc(m[1]));
  assert.deepEqual(spec, { title: "Pack", metrics: ["power.pack_v"], since: "24h", host: "router" });
  // a chart's own host wins over the section's
  assert(renderMarkdown('```chart\n{"metric": "m", "host": "vps"}\n```', { host: "router" }).includes("&quot;vps&quot;"));
  // not JSON: shown as text
  const bad = renderMarkdown("```chart\n<script>nope\n```", {});
  assert(!bad.includes("<figure") && bad.includes("&lt;script&gt;nope"));
});

test("chart renders no data", () => {
  assert(renderChart({ title: "Pack", metric: "power.pack_v" }, []).includes("no data"));
  assert(renderChart({ title: "Pack", metric: "power.pack_v" }, [{ name: "power.pack_v", points: [] }]).includes("no data"));
  assert(renderChart({ title: "x", series: {} }).includes("no data"));
  assert(renderChart({ title: "x", series: { a: ["x", null] } }).includes("no data"));
});

test("chart draws the band, the average and a local time axis", () => {
  const t0 = new Date(2026, 10, 1, 0, 0, 0).getTime() / 1000;    // local midnight
  const points = Array.from({ length: 49 }, (_, i) => [t0 + i * 1800, 50 + (i % 5), 51 + (i % 5), 52 + (i % 5)]);
  const svg = renderChart({ title: "Pack", metric: "power.pack_v" }, [{ name: "pack <V>", points }]);
  assert(svg.includes("<svg") && svg.includes('class="band"') && svg.includes('class="avg"'), svg);
  assert(svg.includes(">06:00<") && svg.includes(">12:00<"), svg);    // ticks on local wall-clock hours
  assert(!svg.includes("<V>") && svg.includes("pack &lt;V&gt;"));
  onlyOwnTags(svg);
  // the inline form: numbers the tool computed, drawn as given
  const inline = renderChart({ title: "t", series: { load: [1, 2, 3, "x", 4] } });
  assert(inline.includes('class="avg"') && !inline.includes("no data"));
  // a metric that failed to load says why
  assert(renderChart({ metric: "m" }, [{ name: "m", points: [], error: "404 no history for m" }])
    .includes("no data (404 no history for m)"));
  // a series name is text
  assert(!renderChart({ series: { "<script>": [1, 2] } }).includes("<script"));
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

test("long histories are drawn without throwing and stay small", () => {
  const t0 = 1.7e9;
  const points = Array.from({ length: 200000 }, (_, i) => [t0 + i * 60, i % 7, (i % 7) + 1, (i % 7) + 2]);
  const svg = renderChart({ metric: "m" }, [{ name: "m", points }]);
  assert(svg.includes('class="avg"') && svg.length < 100000, String(svg.length));
  const inline = renderChart({ series: { s: Array.from({ length: 200000 }, (_, i) => i % 13) } });
  assert(inline.includes('class="avg"') && inline.length < 100000);
  const d = downsample(points.map(([x, lo, avg, hi]) => ({ x, lo, avg, hi })));
  assert(d.length <= 600 && Math.min(...d.map((r) => r.lo)) === 0 && Math.max(...d.map((r) => r.hi)) === 8);
});

test("a chart's axis is the hub's wall clock, wherever the phone is", () => {
  const ticks = (zone, t0, t1) => {
    setZone(zone);
    return timeTicks(t0, t1).map(({ t, label }) => [t, label]);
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
  assert.deepEqual(days("America/New_York", 1772859600), [[1772859600, "Mar 7"], [1772946000, "Mar 8"],
    [1773028800, "Mar 9"], [1773115200, "Mar 10"]]);
  assert.deepEqual(days("America/New_York", 1793419200), [[1793419200, "Oct 31"], [1793505600, "Nov 1"],
    [1793595600, "Nov 2"], [1793682000, "Nov 3"]]);
  assert.deepEqual(days("Africa/Cairo", 1776895200).slice(0, 3), [[1776895200, "Apr 23"], [1776981600, "Apr 24"],
    [1777064400, "Apr 25"]]);
  const t0 = performance.now();
  assert.equal(ticks("Europe/London", 1.7e9, 1.7e9 + 365 * 86400).length, 6);    // a year, the longest chart there is
  assert(performance.now() - t0 < 500);    // 20 ms

  setZone("Asia/Kolkata");
  setZone("Not/A_Zone");    // a name this browser doesn't know changes nothing
  assert.equal(hourLabel(wall(1_800_000_000)), "13:30");
  setZone();    // the server named none: the device's own
});

test("a chart asks for at most eight metrics and says how many it left out", () => {
  const names = Array.from({ length: 11 }, (_, i) => `m${i}`);
  assert.deepEqual(chartMetrics({ metrics: names }), { names: names.slice(0, MAX_METRICS), more: 3 });
  assert.deepEqual(chartMetrics({ metric: "x" }), { names: ["x"], more: 0 });
  const data = names.slice(0, 8).map((name) => ({ name, points: [[1, 1, 1, 1], [2, 2, 2, 2]] }));
  assert(renderChart({ metrics: names }, data).includes("3 more not shown"));
  const series = Object.fromEntries(names.map((n) => [n, [1, 2]]));
  const inline = renderChart({ series });
  assert.equal((inline.match(/<svg/g) || []).length, 8);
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
    chart: "```chart\n" + JSON.stringify({ title: ODD, series: { s: [1, 2] } }) + "\n```\n",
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
  const marks = ["{{ok:", "}}", "**", "__", "*", "[", "](", ")", "`", " ", "a", "#", "-", "|", '"', "\n"];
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

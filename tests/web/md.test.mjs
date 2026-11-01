// The page's renderers (web/md.js, web/chart.js) under `node --test`. Tool output is untrusted: nothing in
// it may become HTML, a finding or a button except through the renderers' own fixed tags.
import { test } from "node:test";
import assert from "node:assert/strict";
import { esc, renderMarkdown, confirmText, segments } from "../../web/md.js";
import { renderChart } from "../../web/chart.js";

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

test("esc escapes the five HTML characters and neutralises bidi and control characters", () => {
  assert.equal(esc(`<a href="x" title='y'>&\`</a>`),
    "&lt;a href&#61;&quot;x&quot; title&#61;&#39;y&#39;&gt;&amp;&#96;&lt;/a&gt;");
  assert.equal(esc("a\u202eb\u0007c\td\ne"), "a\ufffdb\ufffdc\td\ne");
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
  assert(renderMarkdown("![a](./day_1.webp)", { runId: 7 }).includes('src="/out/7/day_1.webp"'));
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

test("action JSON is escaped into data-action", () => {
  const body = '{"label": "Restart \\"smbd\\" <now>", "tool": "unit-restart", ' +
    '"args": {"host": "hub", "unit": "smbd\\"><script>alert(1)</script>", "n": 3, "b": true}}';
  const h = renderMarkdown("```action\n" + body + "\n```", {});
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

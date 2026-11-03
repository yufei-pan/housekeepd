// The page: the verdict, the findings with their fix buttons, the notes, one card per watched thing, the
// tools with a form each (design section 5). Data comes from the same-origin JSON API (hkcore/web.py).
//
// The page's own markup is built with DOM calls and textContent; innerHTML is only ever given the output of
// renderMarkdown or renderChart, which escape every piece of tool text. Fix buttons exist only where those
// renderers or this file made them, and each one confirms with the tool, host and arguments it will run.
import { confirmText, renderMarkdown, safeHref, Settler } from "./md.js";
import { chartMetrics, makeLimiter, renderChart } from "./chart.js";

const POLL_MS = 15000;
const CHART_CACHE_MS = 60000;
const TOOLS_EVERY_MS = 600000;    // the tool list is fetched again at most this often (and when the tab shows)
const DRAW_EVERY_MS = 250;    // a streaming run is redrawn at most this often
const $ = (id) => document.getElementById(id);

let lastStatus = null;    // the last good /api/status and when it arrived (local ms)
let lastAt = 0;
let runCode = "";    // from every /api/status: a page run that changes something must carry it (hkcore/web.py)
let toolsAt = 0;    // when /api/tools last answered (local ms)
const toolCache = new Map();    // tool name -> {sig, el}: an unchanged tool keeps its form and what was typed
const toolsRunning = new Set();    // names of tools whose form has a run streaming: never rebuilt under it
const toolsStale = new Set();    // of those, the ones whose inventory changed meanwhile (rebuilt when it ends)
const historyLimit = makeLimiter(4);    // history fetches in flight, page-wide
let polling = false;
const cardCache = new Map();    // card id -> {sig, el}
const findingCache = new Map();    // tool|host|key -> {sig, el}: an unchanged finding keeps its DOM (focus, a tap)
const chartCache = new Map();    // data-spec -> {at, data}
let panelAbort = null;

// -- small helpers ------------------------------------------------------------------------------------------

function el(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") e.className = v;
    else e.setAttribute(k, v === true ? "" : String(v));
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    e.append(kid instanceof Node ? kid : String(kid));
  }
  return e;
}

export function ago(seconds) {
  const s = Math.max(0, Math.round(seconds));
  if (s < 45) return "just now";
  if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

// The server's "now": its last `generated` plus the time since it arrived (so ages keep moving between polls
// and a skewed phone clock does not matter).
function serverNow() {
  if (!lastStatus) return Date.now() / 1000;
  return (lastStatus.generated || Date.now() / 1000) + (Date.now() - lastAt) / 1000;
}

async function errorText(res) {
  let msg = res.statusText || "error";
  try {
    const body = await res.json();
    if (body && typeof body.error === "string") msg = body.error;
  } catch {
    // not JSON: keep the status text
  }
  return `${res.status} ${msg}`;
}

const TONE = { fail: "red", warn: "amber", note: "blue", ok: "green" };

// Makes `parent`'s children exactly `els`, moving only what changed, so an element that stays keeps its place
// and whoever has focus in it keeps focus and caret (a phone's keyboard stays open).
function syncChildren(parent, els) {
  const kids = parent.children;
  if (kids.length === els.length && els.every((e, i) => kids[i] === e)) return;
  const focused = document.activeElement;
  let caret = null;
  try {
    if (focused && typeof focused.selectionStart === "number") caret = [focused.selectionStart, focused.selectionEnd];
  } catch {
    // inputs without a caret (date, number, checkbox) throw on selectionStart in some browsers
  }
  const keep = new Set(els);
  for (const k of [...kids]) if (!keep.has(k)) k.remove();    // first, so what stays in order never moves
  els.forEach((e, i) => {
    if (kids[i] !== e) parent.insertBefore(e, kids[i] || null);
  });
  if (focused && focused !== document.activeElement && focused.isConnected && parent.contains(focused)) {
    focused.focus({ preventScroll: true });
    try {
      if (caret) focused.setSelectionRange(caret[0], caret[1]);
    } catch {
      // as above
    }
  }
}

// -- the verdict and the findings ------------------------------------------------------------------------------

function actionButton(a) {
  const action = { label: a.label, tool: a.tool, host: a.host || null, args: a.args || {} };
  return el("button", { class: "action", type: "button", "data-action": JSON.stringify(action) }, a.label);
}

function sinceText(since, now) {
  return ` · ${ago(now - since).replace(" ago", "")}`;
}

// One line: the dot, the host and text (wrapping only when the text itself is too long), its fix buttons, then the
// tool and how long it has been open, muted at the right.
function findingEl(f, now) {
  const actions = (f.actions || []).filter((a) => a && a.label && a.tool);
  return el("li", { class: `finding lvl-${f.level}` },
    el("span", { class: "dot" }),
    el("span", { class: "ftext" }, f.host ? el("span", { class: "fhost" }, f.host) : null, f.text),
    actions.length ? el("span", { class: "actions" }, actions.map(actionButton)) : null,
    el("span", { class: "fmeta" }, f.tool,
      f.since ? el("span", { class: "since", "data-since": f.since }, sinceText(f.since, now)) : null));
}

// The findings as elements: one whose JSON is unchanged since the last poll is the same element, so a button the
// user is pressing or has focused stays put; its "since" age is kept fresh by updateAges.
function findingEls(list, now, seen) {
  return list.map((f) => {
    const id = `${f.tool}|${f.host}|${f.key}`;
    seen.add(id);
    const sig = JSON.stringify(f);
    const hit = findingCache.get(id);
    if (hit && hit.sig === sig) return hit.el;
    const e = findingEl(f, now);
    findingCache.set(id, { sig, el: e });
    return e;
  });
}

function renderSummary(s, now) {
  const findings = s.findings || [];
  const need = findings.filter((f) => f.level === "warn" || f.level === "fail");
  const notes = findings.filter((f) => f.level === "note");
  const tone = need.some((f) => f.level === "fail") ? "red" : need.length ? "amber" : notes.length ? "blue" : "green";
  $("verdict").className = `verdict t-${tone}`;
  $("verdict-text").textContent = (s.verdict && s.verdict.text) || "All good";
  const seen = new Set();
  syncChildren($("need"), findingEls(need, now, seen));
  syncChildren($("notes"), findingEls(notes, now, seen));
  for (const id of [...findingCache.keys()]) if (!seen.has(id)) findingCache.delete(id);
  document.title = (s.verdict && s.verdict.text ? s.verdict.text + " · " : "") + "Housekeeping";
}

// -- cards ----------------------------------------------------------------------------------------------------

function ageSpan(updated) {
  return el("span", { class: "age", "data-updated": updated || "" }, updated ? "" : "no data");
}

function cardEl(card) {
  const sections = card.sections || [];
  const many = sections.length > 1;
  const color = card.color || "grey";
  const head = el("header", { class: "chead" },
    el("span", { class: `dot c-${color}` }),
    el("h3", {}, card.title || card.id),
    !many && sections[0] ? ageSpan(sections[0].updated) : null);
  const art = el("article", { class: `card c-${color}`, tabindex: "0", role: "button", "data-id": card.id,
    "aria-label": `${card.title || card.id}: show details` }, head);
  for (const sec of sections) {
    const box = el("div", { class: "section", "data-host": sec.host || "" });
    if (many) {
      box.append(el("div", { class: "shead" }, el("span", { class: `dot c-${sec.color || "grey"}` }),
        el("span", { class: "shost" }, sec.host), ageSpan(sec.updated)));
    }
    if (sec.grey) box.append(el("p", { class: "grey" }, sec.grey));
    if (sec.markdown) {
      const body = el("div", { class: "md" });
      body.innerHTML = renderMarkdown(sec.markdown, { runId: sec.run_id, card: true, host: sec.host });
      fillCharts(body);
      box.append(body);
    } else if (!sec.grey) {
      box.append(el("p", { class: "dim" }, "no data yet"));
    }
    art.append(box);
  }
  return art;
}

function renderCards(s) {
  const cards = (s.cards || []).slice().sort((a, b) => (a.order ?? 0) - (b.order ?? 0));
  const seen = new Set();
  const els = cards.map((card) => {
    seen.add(card.id);
    const sig = JSON.stringify(card);
    const hit = cardCache.get(card.id);
    if (hit && hit.sig === sig) return hit.el;    // unchanged: keep its DOM (open folds stay open)
    let e;
    try {
      e = cardEl(card);
    } catch (err) {
      console.error("housekeepd card:", err);
      e = el("article", { class: "card c-grey", "data-id": card.id }, el("header", { class: "chead" },
        el("span", { class: "dot c-grey" }), el("h3", {}, card.title || card.id)),
        el("p", { class: "error" }, `This card could not be drawn: ${err.message}`));
    }
    cardCache.set(card.id, { sig, el: e, card });
    return e;
  });
  for (const [id, hit] of [...cardCache]) {
    if (!seen.has(id)) {
      cardCache.delete(id);
      packObserver?.unobserve(hit.el);
    }
  }
  syncChildren($("cards"), els);
  for (const e of els) packObserver?.observe(e);    // a no-op for a card already observed
}

// Packs the cards (style.css, .cards.packed): each card spans rows to its height, so a short card leaves no
// hole under it. Runs only when a card's size changes; one column (a phone) stays a plain grid.
const PACK_ROW = 2;    // px, grid-auto-rows of .cards.packed
const PACK_GAP = 12;    // px, the gap between cards
function packCards() {
  const grid = $("cards");
  const cards = [...grid.children];
  const packed = getComputedStyle(grid).gridTemplateColumns.split(" ").length > 1;
  const spans = cards.map((c) => (packed ? Math.ceil((c.getBoundingClientRect().height + PACK_GAP) / PACK_ROW) : 0));
  grid.classList.toggle("packed", packed);
  cards.forEach((c, i) => { c.style.gridRowEnd = packed ? `span ${spans[i]}` : ""; });
}
const packObserver = typeof ResizeObserver === "function" ? new ResizeObserver(packCards) : null;

function updateAges() {
  const now = serverNow();
  for (const span of document.querySelectorAll(".age[data-updated]")) {
    const t = Number(span.dataset.updated);
    if (t) span.textContent = ago(now - t);
  }
  for (const span of document.querySelectorAll(".since[data-since]")) {
    const t = Number(span.dataset.since);
    if (t) span.textContent = sinceText(t, now);
  }
  if (lastStatus) {
    const late = Date.now() - lastAt > 2 * POLL_MS + 5000;
    $("fresh").textContent = late ? `last update ${ago((Date.now() - lastAt) / 1000)}` : "";
  }
}

// -- charts ---------------------------------------------------------------------------------------------------

function historyUrl(metric, spec) {
  const q = new URLSearchParams({ metric: String(metric) });
  if (spec.host) q.set("host", String(spec.host));
  if (spec.from || spec.to) {
    if (spec.from) q.set("from", String(spec.from));
    if (spec.to) q.set("to", String(spec.to));
  } else {
    q.set("since", String(spec.since || "24h"));
  }
  return "/api/history?" + q.toString();
}

async function chartData(spec, key) {
  const hit = chartCache.get(key);
  if (hit && Date.now() - hit.at < CHART_CACHE_MS) return hit.data;
  const { names } = chartMetrics(spec);
  const data = await Promise.all(names.map(async (name) => {
    try {
      const res = await historyLimit(() => fetch(historyUrl(name, spec), { credentials: "same-origin" }));
      if (!res.ok) return { name: String(name), points: [], error: await errorText(res) };
      const body = await res.json();
      return { name: String(name), points: Array.isArray(body.points) ? body.points : [] };
    } catch (e) {
      return { name: String(name), points: [], error: "could not load" };
    }
  }));
  chartCache.set(key, { at: Date.now(), data });
  return data;
}

function chartFailed(plot, err) {
  console.error("housekeepd chart:", err);
  plot.textContent = `chart unavailable: ${err && err.message ? err.message : err}`;    // text, never markup
}

// Draws every chart placeholder under `root` (a card, or a finished run: a run's charts wait for its end).
function fillCharts(root) {
  for (const fig of root.querySelectorAll("figure.chart[data-spec]")) {
    const plot = fig.querySelector(".plot");
    let spec;
    try {
      spec = JSON.parse(fig.dataset.spec);
    } catch {
      continue;
    }
    try {
      if (spec.series && typeof spec.series === "object") {
        plot.innerHTML = renderChart(spec);
        continue;
      }
    } catch (err) {
      chartFailed(plot, err);
      continue;
    }
    chartData(spec, fig.dataset.spec).then((data) => {
      plot.innerHTML = renderChart(spec, data);
    }).catch((err) => chartFailed(plot, err));
  }
}

// -- streamed runs --------------------------------------------------------------------------------------------

function doneText(done) {
  if (!done) return { text: "The run ended without a result (connection lost?).", bad: true };
  const secs = typeof done.wall_s === "number" ? `${done.wall_s.toFixed(1)} s` : "";
  if (done.unreachable) return { text: `Host unreachable${done.reason ? ": " + done.reason : ""}.`, bad: true };
  if (done.timed_out) return { text: `Timed out after ${secs}${done.reason ? ": " + done.reason : ""}.`, bad: true };
  if (done.exit !== 0) return { text: `Failed (exit ${done.exit})${done.reason ? ": " + done.reason : ""}.`, bad: true };
  return { text: `Done in ${secs}.`, bad: false };
}

// A fresh run code, for a run refused with a stale one (housekeepd restarted since the last poll).
async function refreshRunCode() {
  try {
    const res = await fetch("/api/status", { credentials: "same-origin", cache: "no-store" });
    if (res.ok) {
      const s = await res.json();
      if (s && typeof s.run_code === "string") runCode = s.run_code;
    }
  } catch {
    // the retry is refused again and says so
  }
}

// POSTs `req` to /api/run and draws the output into `box` as it arrives. Resolves to the `done` object, or null.
async function streamRun(box, req, signal) {
  const out = el("div", { class: "md" });
  const tail = el("div", { class: "md" });
  const foot = el("p", { class: "run-foot" }, "Running…");
  box.replaceChildren(out, tail, foot);
  // While it runs: the settled output (whole lines outside any fence, which render the same alone) is drawn
  // once, piece by piece; only the open tail (a fence still open) is redrawn, at most every DRAW_EVERY_MS. At
  // the end the whole output is drawn once more as one, so lists and tables split between pieces join up.
  const settler = new Settler();
  let text = "";
  let fresh = "";    // settled, not drawn yet
  let runId = null;
  let finished = false;
  let timer = null;
  let lastDraw = 0;
  const ctx = () => ({ runId, host: req.host || null });
  const drawLive = () => {
    timer = null;
    if (finished) return;
    lastDraw = Date.now();
    // Open folds follow their text: settled text starts where the last tail started, so the tail's folds are
    // the first folds of a new settled part; with nothing settled they are the tail's again.
    const open = [...tail.querySelectorAll("details")].map((d) => d.open);
    let target = tail;
    if (fresh) {
      const part = el("div");
      part.innerHTML = renderMarkdown(fresh, ctx());
      out.append(part);
      fresh = "";
      target = part;
    }
    const held = settler.held.slice(0, settler.held.lastIndexOf("\n") + 1);    // whole lines only
    tail.innerHTML = renderMarkdown(held, ctx());
    target.querySelectorAll("details").forEach((d, i) => { if (open[i]) d.open = true; });
  };
  const schedule = () => {
    if (timer === null) timer = setTimeout(drawLive, Math.max(0, DRAW_EVERY_MS - (Date.now() - lastDraw)));
  };
  const drawFinal = () => {
    finished = true;
    if (timer !== null) clearTimeout(timer);
    const open = [...box.querySelectorAll("details")].map((d) => d.open);    // by order: the same folds
    tail.replaceChildren();
    out.innerHTML = renderMarkdown(text, ctx());
    out.querySelectorAll("details").forEach((d, i) => { if (open[i]) d.open = true; });
    fillCharts(out);
  };
  let res;
  for (let attempt = 0; ; attempt++) {
    try {
      res = await fetch("/api/run", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...req, code: runCode }), signal, credentials: "same-origin" });
    } catch (e) {
      if (signal && signal.aborted) return null;
      foot.textContent = "Could not reach housekeepd.";
      foot.className = "run-foot bad";
      return null;
    }
    if (res.ok) break;
    const msg = await errorText(res);
    if (res.status === 403 && msg.includes("run code") && attempt === 0) {    // a stale code: once more
      await refreshRunCode();
      if (signal && signal.aborted) return null;
      continue;
    }
    foot.textContent = msg;
    foot.className = "run-foot bad";
    return null;
  }
  let done = null;
  try {
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = "";
    for (;;) {
      const { value, done: end } = await reader.read();
      if (end) break;
      buf += dec.decode(value, { stream: true });
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        if (!line.trim()) continue;
        let msg;
        try {
          msg = JSON.parse(line);
        } catch {
          continue;
        }
        if (msg && typeof msg.out === "string") {
          text += msg.out;
          fresh += settler.feed(msg.out);
          schedule();
        } else if (msg && msg.done && typeof msg.done === "object") {
          done = msg.done;
        }
      }
    }
  } catch (e) {
    if (signal && signal.aborted) {
      finished = true;
      if (timer !== null) clearTimeout(timer);
      return null;
    }
  }
  runId = done && done.run_id !== undefined ? done.run_id : null;
  drawFinal();
  const d = doneText(done);
  foot.textContent = d.text;
  foot.className = d.bad ? "run-foot bad" : "run-foot";
  return done;
}

// -- the detail panel -----------------------------------------------------------------------------------------

function openPanel(title) {
  if (panelAbort) panelAbort.abort();
  panelAbort = new AbortController();
  $("panel-title").textContent = title;
  const body = $("panel-body");
  body.replaceChildren();
  const dlg = $("panel");
  if (!dlg.open) dlg.showModal();
  body.scrollTop = 0;
  return { body, signal: panelAbort.signal };
}

function closePanel() {
  if (panelAbort) panelAbort.abort();
  panelAbort = null;
  const dlg = $("panel");
  if (dlg.open) dlg.close();
}

function openDetail(card, hosts) {
  const title = card.title || card.id;
  const one = hosts.length === 1 && (card.sections || []).length > 1;
  const { body, signal } = openPanel(one ? `${title} · ${hosts[0]}` : title);
  for (const host of hosts) {
    const box = el("div", { class: "run" });
    body.append(hosts.length > 1 ? el("section", { class: "prun" }, el("h3", {}, host), box) : box);
    streamRun(box, { tool: card.tool, host, detail: true }, signal);
  }
}

async function runAction(a) {
  if (!window.confirm(confirmText(a))) return;
  const { body, signal } = openPanel(a.label);
  const box = el("div", { class: "run" });
  body.append(el("p", { class: "dim" }, confirmText(a).replace(/\?$/, "")), box);
  const req = { tool: a.tool, args: a.args || {}, confirm: true };
  if (a.host) req.host = a.host;
  const done = await streamRun(box, req, signal);
  if (done) poll();    // the engine re-runs that host's cards after a fix
}

// -- tools ----------------------------------------------------------------------------------------------------

function select(name, choices, value) {
  const s = el("select", { name, "data-param": name });
  if (!value) s.append(el("option", { value: "" }, "choose…"));
  for (const c of choices) {
    s.append(el("option", { value: c, selected: value && c.toLowerCase() === String(value).toLowerCase() }, c));
  }
  return s;
}

function paramInput(name, p) {
  const def = p.default ?? "";
  switch (p.type) {
    case "date":    // left empty: the server fills in its default (its own "today", on the day it runs)
      return el("input", { type: "date", name, "data-param": name });
    case "int":
      return el("input", { type: "number", step: "1", inputmode: "numeric", name, "data-param": name, value: def });
    case "number":
      return el("input", { type: "number", step: "any", inputmode: "decimal", name, "data-param": name, value: def });
    case "bool":
      return el("input", { type: "checkbox", name, "data-param": name, "data-bool": "1",
        checked: String(def).toLowerCase() === "true" });
    case "choice":
    case "host":
      return select(name, p.choices || [], def);
    default:
      return el("input", { type: "text", name, "data-param": name, value: def, autocomplete: "off" });
  }
}

function field(id, labelText, input, hint) {
  input.id = id;
  const bool = input.type === "checkbox";
  return el("div", { class: bool ? "field check" : "field" },
    bool ? input : null,
    el("label", { for: id }, labelText),
    bool ? null : input,
    hint ? el("small", {}, hint) : null);
}

let fieldIds = 0;

function toolEl(t) {
  const d = el("details", { class: "tool" },
    el("summary", {}, el("span", { class: "tname" }, t.title || t.name),
      t.title && t.title !== t.name ? el("code", {}, t.name) : null,
      t.changes ? el("span", { class: "badge" }, "changes") : null));
  if (t.description) d.append(el("p", { class: "tdesc" }, t.description));
  if (t.error) {
    d.append(el("p", { class: "error" }, `Broken: ${t.error}`));
    return d;
  }
  const hosts = t.hosts || [];
  if (!hosts.length) {
    d.append(el("p", { class: "dim" }, "Runs on no host."));
    return d;
  }
  const form = el("form", { class: "tform" });
  let hostSelect = null;
  if (hosts.length > 1) {
    hostSelect = select("host", hosts, "");
    hostSelect.removeAttribute("data-param");
    hostSelect.required = true;
    form.append(field(`f${fieldIds++}`, "host", hostSelect));
  } else {
    form.append(el("p", { class: "dim" }, `on ${hosts[0]}`));
  }
  for (const [name, p] of Object.entries(t.params || {})) {
    form.append(field(`f${fieldIds++}`, name, paramInput(name, p), [p.description, p.default ? `default ${p.default}` : ""]
      .filter(Boolean).join(" · ")));
  }
  const button = el("button", { type: "submit", class: "run-button" }, "Run");
  form.append(el("div", { class: "tbuttons" }, button));
  const out = el("div", { class: "run tout" });
  let abort = null;
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const args = {};
    for (const input of form.querySelectorAll("[data-param]")) {
      const v = input.dataset.bool ? (input.checked ? "true" : "false") : input.value.trim();
      if (v !== "") args[input.dataset.param] = v;    // empty: the tool's default applies
    }
    const host = hostSelect ? hostSelect.value : hosts[0];
    const req = { tool: t.name, host, args, detail: true };
    if (t.changes) {
      if (!window.confirm(confirmText({ tool: t.name, host, args }))) return;
      req.confirm = true;
    }
    if (abort) abort.abort();
    abort = new AbortController();
    button.disabled = true;
    toolsRunning.add(t.name);
    try {
      const done = await streamRun(out, req, abort.signal);
      if (done && t.changes) poll();
    } finally {
      button.disabled = false;
      toolsRunning.delete(t.name);
      if (toolsStale.delete(t.name)) loadTools();    // its inventory changed during the run: fetch and rebuild it now
    }
  });
  d.append(form, out);
  return d;
}

let toolsBusy = false;

async function loadTools() {
  if (toolsBusy) return;
  toolsBusy = true;
  try {
    const res = await fetch("/api/tools", { credentials: "same-origin" });
    if (!res.ok) throw new Error(await errorText(res));
    const tools = await res.json();
    const list = (Array.isArray(tools) ? tools : []).slice().sort((a, b) => (a.order ?? 0) - (b.order ?? 0) ||
      String(a.name).localeCompare(String(b.name)));
    toolsAt = Date.now();
    const seen = new Set();
    const els = list.map((t) => {
      seen.add(t.name);
      const sig = JSON.stringify(t);
      const hit = toolCache.get(t.name);
      if (hit && hit.sig === sig) return hit.el;    // unchanged: keep the form, what was typed and any run
      if (hit && toolsRunning.has(t.name)) {    // changed, but its run is still streaming: after the run
        toolsStale.add(t.name);
        return hit.el;
      }
      const e = toolEl(t);
      if (hit) {    // a rebuilt tool keeps its fold state and the output of its last run
        e.open = hit.el.open;
        const old = hit.el.querySelector(".tout");
        if (old) e.querySelector(".tout")?.replaceChildren(...old.childNodes);
      }
      toolCache.set(t.name, { sig, el: e });
      return e;
    });
    for (const name of [...toolCache.keys()]) if (!seen.has(name)) toolCache.delete(name);
    syncChildren($("tools"), els.length ? els : [el("p", { class: "dim" }, "No tools.")]);
  } catch (e) {
    if (!toolsAt) $("tools").replaceChildren(el("p", { class: "error" }, `Could not load the tools: ${e.message}`));
  } finally {
    toolsBusy = false;
  }
}

// -- polling --------------------------------------------------------------------------------------------------

function banner(text) {
  const b = $("banner");
  b.textContent = text || "";
  b.hidden = !text;
}

async function poll() {
  if (polling) return;
  polling = true;
  try {
    const res = await fetch("/api/status", { credentials: "same-origin", cache: "no-store" });
    if (!res.ok) throw new Error(await errorText(res));
    const s = await res.json();
    lastStatus = s;
    lastAt = Date.now();
    if (s && typeof s.run_code === "string") runCode = s.run_code;
    banner("");
    const now = serverNow();
    renderSummary(s, now);
    renderCards(s);
    const shell = $("shell");
    const href = s.links && safeHref(s.links.zellij);
    if (href && /^https?:/i.test(href)) {
      shell.href = href;
      shell.hidden = false;
    } else {
      shell.hidden = true;
    }
  } catch (e) {
    const age = lastStatus ? ` Showing what it said ${ago((Date.now() - lastAt) / 1000)}.` : "";
    banner(`Status unavailable (${e.message}).${age}`);
    if (!lastStatus) $("verdict-text").textContent = "No status";
  } finally {
    polling = false;
    updateAges();
  }
  if (Date.now() - toolsAt > TOOLS_EVERY_MS) loadTools();
}

// -- events ---------------------------------------------------------------------------------------------------

function cardFor(target) {
  const art = target.closest("article.card");
  if (!art) return null;
  const hit = cardCache.get(art.dataset.id);
  if (!hit) return null;
  const sec = target.closest(".section[data-host]");
  const hosts = (hit.card.sections || []).map((s) => s.host).filter(Boolean);
  const host = sec && sec.dataset.host && hosts.length > 1 ? [sec.dataset.host] : hosts;
  return { card: hit.card, hosts: host };
}

document.addEventListener("click", (e) => {
  const button = e.target.closest("button.action");
  if (button) {
    e.preventDefault();
    let a;
    try {
      a = JSON.parse(button.dataset.action);
    } catch {
      return;
    }
    runAction(a);
    return;
  }
  if (e.target.closest("a, summary, button, input, select, label")) return;    // its own job
  const hit = cardFor(e.target);
  if (hit && hit.hosts.length) openDetail(hit.card, hit.hosts);
});

document.addEventListener("keydown", (e) => {
  if ((e.key === "Enter" || e.key === " ") && e.target.matches && e.target.matches("article.card")) {
    e.preventDefault();
    const hit = cardFor(e.target);
    if (hit && hit.hosts.length) openDetail(hit.card, hit.hosts);
  }
});

$("panel-close").addEventListener("click", closePanel);
$("panel").addEventListener("close", () => {
  if (panelAbort) panelAbort.abort();
  panelAbort = null;
});
$("panel").addEventListener("click", (e) => {
  if (e.target === $("panel")) closePanel();    // a tap on the backdrop
});
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") {
    poll();
    loadTools();
  }
});

poll();
setInterval(poll, POLL_MS);
setInterval(updateAges, 30000);

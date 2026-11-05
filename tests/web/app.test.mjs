// The page's app.js under `node --test`, with a small stand-in for the DOM: a poll that brings the same findings
// keeps their elements (a focused or half-tapped fix button survives the 15 s poll), and their ages still move;
// the cases, the case view and its taps, and the notes and expected items under a host.
import { test } from "node:test";
import assert from "node:assert/strict";

class FakeNode {}

class FakeEl extends FakeNode {
  constructor(tag) {
    super();
    this.tagName = tag.toUpperCase();
    this.children = [];    // element children only, kept live like an HTMLCollection
    this.parent = null;
    this.attrs = {};
    this.dataset = {};
    this.className = "";
    this.hidden = false;
    this.text = "";
    this.root = false;
  }

  setAttribute(k, v) {
    this.attrs[k] = v;
    if (k.startsWith("data-")) this.dataset[k.slice(5).replace(/-(\w)/g, (_, c) => c.toUpperCase())] = v;
  }

  removeAttribute(k) { delete this.attrs[k]; }

  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }

  get parentNode() { return this.parent; }

  replaceWith(e) {
    const p = this.parent;
    p.insertBefore(e, this);
    this.remove();
  }

  append(...kids) {
    for (const k of kids) {
      if (k instanceof FakeEl) this.insertBefore(k, null);
      else this.text += String(k);
    }
  }

  insertBefore(e, ref) {
    e.remove();
    const i = ref ? this.children.indexOf(ref) : -1;
    this.children.splice(i < 0 ? this.children.length : i, 0, e);
    e.parent = this;
  }

  remove() {
    if (!this.parent) return;
    this.parent.children.splice(this.parent.children.indexOf(this), 1);
    this.parent = null;
  }

  replaceChildren(...kids) {
    for (const k of [...this.children]) k.remove();
    this.text = "";
    this.append(...kids);
  }

  contains(x) {
    for (let n = x; n; n = n.parent) if (n === this) return true;
    return false;
  }

  get isConnected() {
    let n = this;
    while (n.parent) n = n.parent;
    return n.root;
  }

  get textContent() { return this.text + this.children.map((c) => c.textContent).join(""); }

  set textContent(v) { this.replaceChildren(String(v)); }

  set innerHTML(v) {
    this.text = String(v);
    this.html = String(v);    // what the page handed the browser as markup
  }

  descendants() { return this.children.flatMap((c) => [c, ...c.descendants()]); }

  querySelectorAll(sel) {
    const m = /^\.([\w-]+)\[data-([\w-]+)\]$/.exec(sel);
    if (!m) return [];
    return this.descendants().filter((e) => e.className.split(" ").includes(m[1]) && `data-${m[2]}` in e.attrs);
  }

  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }

  addEventListener(type, fn) { (this.on ||= {})[type] = fn; }

  click() { return this.on && this.on.click && this.on.click({ target: this, preventDefault() {} }); }

  closest() { return null; }

  showModal() { this.open = true; }

  close() { this.open = false; }

  focus() { globalThis.document.activeElement = this; }
}

const byId = new Map();
const statuses = [];    // what /api/status answers next
const intervals = [];
const runs = [];    // what each POST /api/run answers next: {status, body} (an error) or {lines} (a stream)
const posts = [];    // the bodies POSTed to /api/run
const listeners = {};    // document event type -> handler

globalThis.Node = FakeNode;
globalThis.document = {
  activeElement: null,
  title: "",
  getElementById(id) {
    if (!byId.has(id)) {
      const e = new FakeEl("div");
      e.root = true;
      byId.set(id, e);
    }
    return byId.get(id);
  },
  createElement: (tag) => new FakeEl(tag),
  addEventListener(type, fn) { listeners[type] = fn; },
  querySelectorAll: (sel) => [...byId.values()].flatMap((e) => e.querySelectorAll(sel)),
};
globalThis.setInterval = (fn, ms) => intervals.push({ fn, ms });
const confirms = [];    // what each window.confirm asked
const winListeners = {};
globalThis.window = {
  confirm: (msg) => (confirms.push(msg), true),
  location: { hash: "", pathname: "/", search: "" },
  history: { replaceState(_, __, url) { window.location.hash = ""; window.replaced = url; } },
  addEventListener(type, fn) { winListeners[type] = fn; },
};
const gets = {};    // GET url -> body (or {status, body} with `fail`), for everything but /api/status
const sent = [];    // [url, body] of every POST but /api/run
let safeGets = 0;    // how many times /api/safe was fetched
let closedList = [];    // what /api/cases?since= answers
const answers = [];    // what each of those POSTs answers next: {status, body}; default 200 {ok: true}
globalThis.fetch = async (url, opts = {}) => {
  if (opts.method === "POST" && url !== "/api/run") {
    sent.push([url, JSON.parse(opts.body)]);
    const a = answers.shift() || { status: 200, body: { ok: true } };
    return { ok: a.status < 400, status: a.status, statusText: "x", json: async () => a.body };
  }
  if (url === "/api/safe") safeGets++;
  if (url.startsWith("/api/cases?")) return { ok: true, status: 200, json: async () => ({ cases: closedList }) };
  if (url in gets) {
    const g = gets[url];
    if (g && g.fail) return { ok: false, status: g.fail, statusText: "Not Found", json: async () => g.body };
    return { ok: true, status: 200, json: async () => g };
  }
  if (url === "/api/run") {
    posts.push(JSON.parse(opts.body));
    const r = runs.shift();
    if (r.status) return { ok: false, status: r.status, statusText: "Forbidden", json: async () => r.body };
    const data = new TextEncoder().encode(r.lines.map((x) => JSON.stringify(x) + "\n").join(""));
    let sent = false;
    const reader = { read: async () => (sent ? { done: true } : ((sent = true), { value: data, done: false })) };
    return { ok: true, status: 200, body: { getReader: () => reader } };
  }
  const body = url.startsWith("/api/status") ? statuses.shift() : [];
  return { ok: true, status: 200, json: async () => body };
};

const settle = () => new Promise((r) => setTimeout(r, 5));
const T = 1_800_000_000;

function status(generated, findings) {
  return { verdict: { text: "1 thing needs you" }, generated, findings, cards: [], links: {}, triage_name: "owl" };
}

const SMBD = { tool: "host", host: "hub", key: "unit:smbd.service", level: "fail", text: "smbd.service failed",
  since: T - 300, actions: [{ label: "Restart smbd", tool: "unit-restart", host: "hub", args: { unit: "smbd" } }] };
const NOTE = { tool: "updates", host: "vps", key: "reboot", level: "note", text: "reboot pending", since: T - 60 };

function button(li) {
  return li.descendants().find((e) => e.tagName === "BUTTON");
}

test("a poll with the same findings keeps their elements and the focus on a fix button", async () => {
  statuses.push(status(T, [SMBD, NOTE]));
  await import("../../web/app.js");    // its first poll
  await settle();
  const poll = intervals.find((i) => i.ms === 15000).fn;
  const need = document.getElementById("need");
  const notes = document.getElementById("notes");
  assert.equal(need.children.length, 1);
  assert.equal(notes.children.length, 1);
  const li = need.children[0];
  const fix = button(li);
  assert.ok(fix && fix.textContent === "Restart smbd");
  assert.match(li.querySelector(".since[data-since]").textContent, /· 5 min/);
  fix.focus();

  statuses.push(status(T + 600, [SMBD, NOTE]));    // ten minutes later, nothing changed
  poll();
  await settle();
  assert.equal(need.children[0], li);    // the same element: a tap in progress lands
  assert.equal(document.activeElement, fix);
  assert.match(li.querySelector(".since[data-since]").textContent, /· 15 min/);    // its age still moves

  statuses.push(status(T + 615, [{ ...SMBD, text: "smbd.service failed again" }, NOTE]));
  poll();
  await settle();
  assert.notEqual(need.children[0], li);    // changed: drawn anew
  assert.match(need.children[0].textContent, /failed again/);
  const note = notes.children[0];

  statuses.push(status(T + 630, [NOTE]));
  poll();
  await settle();
  assert.equal(need.children.length, 0);
  assert.equal(notes.children[0], note);
});

const DONE = { done: { exit: 0, timed_out: false, unreachable: false, reason: null, wall_s: 0.1, run_id: 7 } };
const STALE = { status: 403, body: { error: "this run changes something and needs the page's run code: reload the page" } };

function tapFix() {
  const fix = button(document.getElementById("need").children[0]);
  listeners.click({ target: { closest: (sel) => (sel === "button.action" ? fix : null) }, preventDefault() {} });
}

test("a fix button sends the run code from the last poll", async () => {
  const poll = intervals.find((i) => i.ms === 15000).fn;
  statuses.push({ ...status(T + 700, [SMBD]), run_code: "code-1" });
  poll();
  await settle();
  posts.length = 0;
  runs.push({ lines: [{ out: "restarted\n" }, DONE] });
  statuses.push({ ...status(T + 710, [SMBD]), run_code: "code-1" });    // the poll after a fix
  tapFix();
  await settle();
  await settle();
  assert.equal(posts.length, 1);
  assert.deepEqual(posts[0], { tool: "unit-restart", args: { unit: "smbd" }, confirm: true, host: "hub", code: "code-1",
    for: { tool: "host", host: "hub", key: "unit:smbd.service" } });
  assert.equal(document.getElementById("panel").open, true);
});

test("a stale run code refetches status and retries once", async () => {
  posts.length = 0;
  runs.push(STALE, { lines: [{ out: "restarted\n" }, DONE] });
  statuses.push({ ...status(T + 720, [SMBD]), run_code: "code-2" },    // the refetch after the refusal
    { ...status(T + 721, [SMBD]), run_code: "code-2" });    // the poll after the fix
  tapFix();
  await settle();
  await settle();
  assert.deepEqual(posts.map((p) => p.code), ["code-1", "code-2"]);

  posts.length = 0;    // refused twice: shown, no third POST
  runs.push(STALE, STALE, STALE);
  statuses.push({ ...status(T + 730, [SMBD]), run_code: "code-3" });
  tapFix();
  await settle();
  await settle();
  assert.deepEqual(posts.map((p) => p.code), ["code-2", "code-3"]);
  runs.length = 0;
  const foot = document.getElementById("panel-body").descendants().find((e) => e.className.startsWith("run-foot"));
  assert.equal(foot.className, "run-foot bad");
  assert.match(foot.textContent, /403 .*run code/);
});

test("a fix tapped during an auto-fix shows the server's words in the run panel", async () => {
  runs.push({ status: 409, body: { error: "an auto-fix is running for this problem" } });
  tapFix();
  await settle();
  await settle();
  const foot = document.getElementById("panel-body").descendants().find((e) => e.className.startsWith("run-foot"));
  assert.equal(foot.className, "run-foot bad");
  assert.equal(foot.textContent, "409 an auto-fix is running for this problem");
});

test("another 403 is shown at once, with no retry", async () => {
  posts.length = 0;
  runs.push({ status: 403, body: { error: "this device (100.64.0.7) is not in page_devices" } }, STALE);
  tapFix();
  await settle();
  await settle();
  assert.equal(posts.length, 1);
  runs.length = 0;
  const foot = document.getElementById("panel-body").descendants().find((e) => e.className.startsWith("run-foot"));
  assert.match(foot.textContent, /page_devices/);
});

// -- cases, the case view, notes under each host ---------------------------------------------------------------

const poll = () => intervals.find((i) => i.ms === 15000).fn();
const all = () => [...byId.values()].flatMap((e) => [e, ...e.descendants()]);
const panelBody = () => document.getElementById("panel-body");
const byClass = (root, cls) => root.descendants().filter((e) => e.className.split(" ").includes(cls));
const buttons = (root) => root.descendants().filter((e) => e.tagName === "BUTTON");
const named = (root, label) => buttons(root).find((b) => b.textContent === label);

const CASE = {
  id: 12, host: "hub", kind: "rule", source: "finding", title: "restic backup failed", opened: T - 720,
  closed: null, decided: "push", quiet: false, needs_claude: false, why: "restic could not lock the repo:",
  triage: "done", urgent: 0, security: 0, level: "fail", evidence: "fail hub restic: backup failed (exit 1)",
  verdict: { why: ["restic could not lock the repo:", "a stale lock from the 03:00 run that was killed by the OOM at 03:41."] },
  no_verdict: null, triage_name: "owl",
  fix: { label: "Run: unit-restart restic", tool: "unit-restart", host: "hub", args: { unit: "restic" }, code: "fix-1" },
  lines: [
    { ts: T - 720, kind: "opened", text: "fail restic 3 h old", detail: null, run_id: null },
    { ts: T - 600, kind: "tool", text: "journal on hub", detail: "earlyoom killed restic", run_id: 7 },
    { ts: T - 599, kind: "tool", text: "host on hub", detail: "![load](load.png)", run_id: 8 },
    { ts: T - 598, kind: "verdict", text: "restic could not lock the repo:", detail: null, run_id: null },
    { ts: T - 598, kind: "pushed", text: "pushed", detail: null, run_id: null },
  ],
};

async function showCase(c) {
  gets[`/api/cases/${c.id}`] = c;
  window.location.hash = `#case/${c.id}`;
  winListeners.hashchange();
  await settle();
}

test("case link opens the case panel", async () => {
  const own = { ...CASE, id: 21, kind: "review", source: "look", title: "Security review: gpu1", host: "gpu1",
    needs_you: true };
  statuses.push({ ...status(T, [{ ...SMBD, case: 12 }]), run_code: "code-3", open_cases: [{ ...CASE, needs_you: false }, own] });
  poll();
  await settle();
  const need = document.getElementById("need");
  assert.equal(need.children.length, 2);    // the finding, then the open case without one
  const link = need.children[0].descendants().find((e) => e.tagName === "A");
  assert.equal(link.attrs.href, "#case/12");
  assert.equal(need.children[1].descendants().find((e) => e.tagName === "A").attrs.href, "#case/21");
  assert.match(need.children[0].textContent, /restic could not lock the repo…/);    // the case's why, under it
  assert.equal(document.getElementById("cases-open").children.length, 0);    // each open case is listed once
  assert.equal(document.getElementById("cases-open").hidden, true);

  document.getElementById("panel").open = false;
  await showCase(CASE);
  assert.equal(document.getElementById("panel").open, true);
  const title = document.getElementById("panel-title");
  assert.equal(title.textContent, "hub · restic backup failed");
  assert.equal(title.children[0].className, "dot c-red");
  assert.equal(byClass(panelBody(), "case-meta")[0].textContent, "rule · open · 12 min");
});

test("case view orders evidence, why, fix, timeline", async () => {
  await showCase({ ...CASE, id: 13, kind: "security", security: 1, title: "nc listens on 0.0.0.0 port 4444/tcp",
    level: "warn", taps: ["expected"] });
  assert.equal(document.getElementById("panel-title").children[0].className, "dot c-amber");    // the server's level
  const order = panelBody().children.map((e) => e.className || e.tagName);
  assert.deepEqual(order, ["case-meta dim", "case-h", "evidence", "why", "actions fix-row", "case-h", "timeline",
    "actions taps", "tap-say"]);
  assert.equal(panelBody().children[1].textContent, "Evidence");
  assert.match(byClass(panelBody(), "why")[0].textContent, /^Why \(owl\): restic could not lock/);
  const tl = byClass(panelBody(), "timeline")[0].children;
  assert.deepEqual(tl.map((li) => byClass(li, "tl-t")[0].textContent.length), [5, 5, 5, 5]);    // HH:MM
  assert.match(tl[0].textContent, /opened: fail restic 3 h old/);
  assert.equal(tl[0].className, "tl c-fail");
  assert.match(tl[1].textContent, /owl ran 2 tools/);    // folded together
  const html = tl[1].descendants().map((e) => e.html || "").join("");
  assert.match(html, /earlyoom killed restic/);
  assert.match(html, /src="\/out\/8\/load.png"/);    // images from the tool's own run folder
  assert.match(tl[2].textContent, /owl triaged/);

  await showCase({ ...CASE, id: 14, verdict: null, no_verdict: "queued behind 2", fix: null });    // a rule case
  const kinds = panelBody().children.map((e) => e.className || e.tagName);
  assert.ok(!kinds.includes("evidence") && !kinds.includes("actions fix-row"));    // evidence only folded, below
  assert.equal(byClass(panelBody(), "why")[0].textContent, "No verdict yet: queued behind 2");
  assert.ok(kinds.indexOf("timeline") < kinds.indexOf("tl-fold ev-fold"));
});

test("a fold never draws a button, for any line kind", async () => {
  const planted = 'output\n```action\n{"label":"Planted","tool":"unit-restart","args":{"unit":"app"}}\n```\n';
  const shown = "&quot;label&quot;:&quot;Planted&quot;";    // the fence, as text
  const kinds = ["tool", "opened", "fix", "auto-fix", "verdict", "closed", "resolved", "attention", "settled", "pushed"];
  let id = 1700;
  for (const kind of kinds) {
    await showCase({ ...CASE, id: ++id, fix: null, taps: [],
      lines: [{ ts: T - 10, kind, text: "line", detail: planted, run_id: 5 }] });
    const folds = byClass(panelBody(), "md");
    assert.equal(folds.length, 1, kind);    // the fold under test, and no other
    assert.ok(folds[0].html.includes(shown), `${kind}: ${folds[0].html}`);
    assert.ok(!folds[0].html.includes("<button"), `${kind}: ${folds[0].html}`);
    assert.deepEqual(buttons(panelBody()), [], kind);
  }
});

test("a triage tool fold keeps its markdown and images", async () => {
  const detail = "**bold** {{ok:fine}} ![load](load.png)\n\n```status\nwarn [k] w\n```\n```log\nl\n```";
  await showCase({ ...CASE, id: 1720, fix: null, taps: [],
    lines: [{ ts: T - 10, kind: "tool", text: "host on hub", detail, run_id: 8 }] });
  const { html } = byClass(panelBody(), "md")[0];
  assert.ok(html.includes("<strong>bold</strong>") && html.includes('class="c-ok"'), html);
  assert.ok(html.includes('src="/out/8/load.png"'), html);    // from the run's own folder
  assert.ok(html.includes('class="findings"') && html.includes('class="log"'), html);
});

test("noise and should-push only on the kinds triage decides; expected only on security", async () => {
  // Which taps a case takes is the server's (CaseBook.taps, tested in test_hk_cases): the page shows exactly those.
  const labels = () => buttons(panelBody()).map((b) => b.textContent);
  const shown = async (c) => {
    await showCase({ ...CASE, fix: null, ...c });
    return labels();
  };
  assert.deepEqual(await shown({ id: 30, kind: "rule", taps: [] }), []);
  assert.deepEqual(await shown({ id: 31, kind: "capture", taps: ["noise", "should-push", "dismiss"] }),
    ["Noise", "Should have pushed", "Dismiss"]);
  assert.deepEqual(await shown({ id: 33, kind: "security", taps: ["expected"] }), ["Expected"]);
  assert.deepEqual(await shown({ id: 34, kind: "hog", taps: ["noise", "should-push", "rm -rf"] }),
    ["Noise", "Should have pushed"]);    // an unknown verb is no button
  assert.deepEqual(await shown({ id: 35, kind: "rule" }), []);    // an older server: none

  sent.length = 0;
  await showCase({ ...CASE, id: 39, kind: "capture", source: "event", fix: null, taps: ["noise", "dismiss"] });
  answers.push({ status: 403, body: { error: "this run changes something and needs the page's run code: reload the page" } },
    { status: 200, body: { ok: true, note: 'noise: "x" (2026-11-03)' } });
  statuses.push({ ...status(T, []), run_code: "code-4" });    // the refetch after the refusal
  named(panelBody(), "Noise").click();
  await settle();
  await settle();
  assert.deepEqual(sent.slice(0, 2).map(([u, b]) => [u, b.code]), [["/api/cases/39/noise", "code-3"],
    ["/api/cases/39/noise", "code-4"]]);
  await settle();
  assert.equal(byClass(panelBody(), "tap-say")[0].textContent, 'Added to the notes for hub: noise: "x" (2026-11-03)');
});

test("fix button confirms once and posts the code", async () => {
  await showCase({ ...CASE, id: 40 });
  confirms.length = 0;
  sent.length = 0;
  answers.push({ status: 202, body: { case: 40 } });
  const fix = named(panelBody(), "Run: unit-restart restic");
  fix.click();
  await settle();
  assert.deepEqual(confirms, ["Run unit-restart on hub with unit=restic?"]);
  assert.equal(sent[0][0], "/api/fix/fix-1");
  assert.equal(sent[0][1].code, "code-4");    // the fresh one, from the retry in the test before
  assert.equal(fix.disabled, true);    // one tap, once
  assert.match(byClass(panelBody(), "tap-say")[0].textContent, /Started/);
});

test("notes save posts the text", async () => {
  gets["/api/notes"] = { notes: { hub: "sshd restarts at 04:00 are the update" },
    expected: { hub: [{ tool: "security", key: "listen:tcp/4444", text: "nc on 4444", since: T - 60 }] },
    known: { hub: [{ tool: "security", key: "listen:tcp/9090", text: "cockpit on 9090", since: T - 999 }] } };
  const card = { id: "host@hub", tool: "host", title: "hub", order: 100, color: "green",
    sections: [{ host: "hub", run_id: 1, markdown: "ok", updated: T, grey: null, color: "green" }] };
  statuses.push({ ...status(T, []), run_code: "code-4", cards: [card] });
  poll();
  await settle();
  const art = document.getElementById("cards").children[0];
  runs.push({ lines: [{ out: "host detail\n" }, DONE] });
  listeners.click({ target: { closest: (sel) => (sel === "article.card" ? art : null) }, preventDefault() {} });
  await settle();
  await settle();
  const box = byClass(panelBody(), "hostnotes")[0];
  assert.ok(box, "a host card's panel has the notes");
  assert.match(box.textContent, /Notes for owl.*Known here, not reviewed.*security listen:tcp\/9090.*Marked expected here.*listen:tcp\/4444/);
  const area = box.descendants().find((e) => e.tagName === "TEXTAREA");
  assert.equal(area.value, "sshd restarts at 04:00 are the update");
  area.value = "restic runs at 03:00";
  sent.length = 0;
  named(box, "Save").click();
  await settle();
  assert.deepEqual(sent[0], ["/api/notes/hub", { text: "restic runs at 03:00", code: "code-4" }]);

  sent.length = 0;
  area.value = "half-typed, not saved";
  named(box, "Undo").click();
  await settle();
  assert.deepEqual(sent[0], ["/api/expected", { tool: "security", host: "hub", key: "listen:tcp/4444",
    expected: false, code: "code-4" }]);
  const again = byClass(panelBody(), "hostnotes")[0].descendants().find((e) => e.tagName === "TEXTAREA");
  assert.notEqual(again, area);    // the lists were drawn again...
  assert.equal(again.value, "half-typed, not saved");    // ...and the unsaved text is kept
  confirms.length = 0;
  named(byClass(panelBody(), "hostnotes")[0], "Expected").click();
  await settle();
  assert.equal(confirms.length, 1);
  assert.deepEqual(sent[sent.length - 1][1], { tool: "security", host: "hub", key: "listen:tcp/9090", expected: true,
    code: "code-4" });
});

test("quiet findings are dim", async () => {
  const hog = { tool: "host", host: "gpu1", key: "hog:cpu:sd-cli", level: "note",
    text: "sd-cli at 100% CPU for 30 min (kept quiet by owl)", since: T - 2000, kind: "hog", case: 50, quiet: true };
  const cap = { tool: "firewatcher", host: "vps", key: "event:3", level: "note", since: T - 100, kind: "", case: 51,
    quiet: true, text: "backup loop test (kept quiet by owl)" };
  const quietCase = { ...CASE, id: 52, kind: "capture", source: "event", decided: "quiet", quiet: true,
    quiet_text: "kept quiet by owl", closed: T - 50, needs_you: false, level: "note" };
  statuses.push({ ...status(T, []), run_code: "code-4", open_cases: [{ ...quietCase, closed: null }] });
  poll();
  await settle();
  closedList = [quietCase];
  statuses.push({ ...status(T, [hog, cap]), run_code: "code-4", open_cases: [] });    // it closed: fetched at once
  poll();
  await settle();
  const closed = document.getElementById("cases-closed").children;
  assert.equal(closed.length, 1);
  assert.match(closed[0].className, /case-row lvl-note quiet/);
  assert.match(closed[0].textContent, /restic backup failed.*capture.*restic could not lock/);
  const dot = closed[0].children[0].className;
  assert.equal(dot, "dot c-blue quiet");
  await showCase(quietCase);    // the case view draws the same dot
  assert.equal(document.getElementById("panel-title").children[0].className, dot);
  assert.equal(document.getElementById("notes").children[0].children[0].className, "dot c-blue quiet");
  const notes = document.getElementById("notes").children;
  assert.ok(notes.every((li) => li.className.includes("quiet")));
  assert.match(notes[0].textContent, /sd-cli at 100% CPU for 30 min \(kept quiet by owl\)/);
  assert.equal(notes[1].textContent.match(/kept quiet by owl/g).length, 1);    // not said twice
});

test("a quiet finding shows the text as the status sends it", async () => {
  const f = { tool: "host", host: "gpu1", key: "hog:cpu:x", level: "note", text: "x", since: T - 20, kind: "hog",
    case: 70, quiet: true };
  statuses.push({ ...status(T, [f]), run_code: "code-4", open_cases: [] });
  poll();
  await settle();
  const li = document.getElementById("notes").children[0];
  assert.match(li.className, /quiet/);    // still dim
  assert.ok(!li.textContent.includes("kept quiet"), li.textContent);    // no suffix of the page's own
});

test("model labels come from status.triage_name", async () => {
  await showCase({ ...CASE, id: 71, triage_name: "the model", verdict: null, no_verdict: null,
    lines: [{ ts: T - 10, kind: "verdict", text: "x", detail: null, run_id: null }] });
  assert.equal(byClass(panelBody(), "why")[0].textContent, "No verdict yet: no why from the model");
  assert.match(byClass(panelBody(), "timeline")[0].textContent, /the model triaged/);
  await showCase({ ...CASE, id: 72 });
  assert.match(byClass(panelBody(), "why")[0].textContent, /^Why \(owl\): /);
  const quiet = { ...CASE, id: 73, decided: "quiet", quiet: true, quiet_text: "kept quiet by owl", why: "",
    needs_you: true, level: "note" };
  statuses.push({ ...status(T, []), run_code: "code-4", open_cases: [quiet] });
  poll();
  await settle();
  assert.ok(document.getElementById("need").textContent.includes("kept quiet by owl"));
});

test("a settled note names Claude, not the triage model, and shows the whole answer", async () => {
  const answer = "line one\nline two\nline three\nline four\nline five";
  await showCase({ ...CASE, id: 74, kind: "note", verdict: { why: ["line one", "line two", "line three"], settled: true, by: "Claude" },
    lines: [{ ts: T - 10, kind: "settled", text: answer, detail: null, run_id: null },
      { ts: T - 9, kind: "closed", text: "settled by Claude", detail: null, run_id: null }] });
  assert.match(byClass(panelBody(), "why")[0].textContent, /^Why \(Claude\): line one/);
  const tl = byClass(panelBody(), "timeline")[0];
  assert.ok(tl.textContent.includes("settled: " + answer), tl.textContent);    // lines four and five too
  assert.ok(!tl.textContent.includes("owl triaged"), tl.textContent);
});

test("untrusted case text is never HTML", async () => {
  const evil = '<img src=x onerror="alert(1)">';
  await showCase({ ...CASE, id: 60, kind: "security", security: 1, title: evil, evidence: evil,
    verdict: { why: [evil], suggestions: [{ item: evil, suggestion: evil }] },
    lines: [{ ts: T, kind: "opened", text: evil, detail: null, run_id: null },
      { ts: T, kind: "tool", text: evil, detail: evil, run_id: 3 }] });
  assert.ok(document.getElementById("panel-title").textContent.includes(evil));    // shown as text
  assert.ok(byClass(panelBody(), "evidence")[0].textContent === evil);
  assert.ok(!all().some((e) => e.tagName === "IMG"));
  for (const e of all()) assert.ok(!(e.html || "").includes("<img src=x"), e.html);    // markup only from the renderer
});

test("an image whose file is gone becomes a dim line", () => {
  const box = document.createElement("div");
  const img = document.createElement("img");
  img.setAttribute("alt", "load");
  box.append(img);
  listeners.error({ target: img });
  assert.equal(box.children.length, 1);
  assert.equal(box.children[0].className, "img-gone dim");
  assert.equal(box.children[0].textContent, "image not available: load");
});

// -- the safe list: its view, offers on the case page and after a home-page run, Resume and Remove ----------------

const WORDS = "From now on, on hub: when the host card finds `smbd.service failed`, Restart smbd.service, at most once a day.";
const ENTRY = { id: 3, host: "hub", tool: "host", card: "host", key: "unit:smbd.service", fix_tool: "unit-restart",
  fix_args: { unit: "smbd.service" }, label: "Restart smbd.service", finding_text: "smbd.service failed", words: WORDS,
  state: "active", paused_at: null, pause_reason: null, approved: { via: "case", device: "100.64.0.2", at: T - 7200 },
  resumed: null, proposed: { case: 12, run: null, at: T - 7300 },
  last_run: { started: T - 3600, ended: T - 3590, result: "worked", reason: null, case: 12 }, runs: 2, cant_run: null };
const PAUSED = { ...ENTRY, id: 4, host: "vps", words: "From now on, on vps: when the host card finds `app.service failed`, " +
  "Restart app.service, at most once a day.", label: "Restart app.service", state: "paused", paused_at: T - 600,
  pause_reason: "auto-fix failed: Restart app.service (exit 1)", approved: { via: "hk", device: "", at: T - 90000 },
  last_run: { started: T - 700, ended: T - 650, result: "failed", reason: "exit 1", case: 30 }, runs: 1,
  cant_run: "the tool unit-restart is not installed" };
const OFFER = { id: 9, host: "web1", words: "From now on, on web1: when the host card finds `demo.service failed`, " +
  "Restart demo.service, at most once a day.", label: "Restart demo.service", button: "Do this automatically next time",
  resume: false, entry: null, case: 5, run: null, expires: T + 80000, code: "offer-9" };
const rowsOf = (cls) => byClass(panelBody(), cls);

async function showSafe(data) {
  gets["/api/safe"] = data;
  document.getElementById("panel").open = false;
  window.location.hash = "#safe";
  winListeners.hashchange();
  await settle();
}

test("safe view lists entries and offers and remove confirms once", async () => {
  statuses.push({ ...status(T, []), run_code: "code-5" });
  poll();
  await settle();
  await showSafe({ entries: [ENTRY, PAUSED], offers: [OFFER] });
  assert.equal(document.getElementById("panel").open, true);
  assert.equal(document.getElementById("panel-title").textContent, "Safe list");
  const rows = rowsOf("safe-entry");
  assert.equal(rows.length, 2);
  assert.equal(byClass(rows[0], "fhost")[0].textContent, "hub");
  assert.ok(rows[0].textContent.includes(WORDS));
  assert.match(rows[0].textContent, /active · approved on the case page 2 h ago · last run 1 h ago: worked · 2 runs/);
  assert.match(rows[1].textContent, /paused 10 min ago: auto-fix failed: Restart app.service \(exit 1\)/);
  assert.match(rows[1].textContent, /approved with hk 1 d ago · last run 12 min ago: failed \(exit 1\) · 1 run(?!s)/);
  assert.match(rows[1].textContent, /can't run: the tool unit-restart is not installed/);
  assert.ok(!rows[0].textContent.includes("can't run"));
  assert.deepEqual(buttons(rows[0]).map((b) => b.textContent), ["Pause", "Remove"]);
  assert.deepEqual(buttons(rows[1]).map((b) => b.textContent), ["Resume", "Remove"]);
  assert.ok(panelBody().textContent.includes("Open offers"));
  const offer = rowsOf("safe-offer");
  assert.equal(offer.length, 1);
  assert.ok(offer[0].textContent.includes(OFFER.words));

  confirms.length = 0;
  sent.length = 0;
  named(rows[0], "Pause").click();
  await settle();
  assert.deepEqual(sent[0], ["/api/safe/entry/3/pause", { code: "code-5" }]);
  assert.equal(confirms.length, 0);    // pause and resume never ask

  sent.length = 0;
  gets["/api/safe"] = { entries: [ENTRY, PAUSED], offers: [OFFER] };
  named(rowsOf("safe-entry")[1], "Resume").click();
  await settle();
  assert.deepEqual(sent[0], ["/api/safe/entry/4/resume", { code: "code-5" }]);
  assert.equal(confirms.length, 0);

  sent.length = 0;
  answers.push({ status: 200, body: { removed: 3 } });
  named(rowsOf("safe-entry")[0], "Remove").click();
  await settle();
  assert.deepEqual(confirms, [`Remove this auto-fix? It will not run by itself again.\n${WORDS}`]);
  assert.deepEqual(sent[0], ["/api/safe/entry/3/remove", { code: "code-5" }]);

  sent.length = 0;
  answers.push({ status: 201, body: { entry: { ...ENTRY, id: 5 } } });
  named(rowsOf("safe-offer")[0], "Approve").click();
  await settle();
  assert.deepEqual(sent[0], ["/api/safe/offer-9", { via: "list", code: "code-5" }]);
  assert.equal(confirms.length, 1);    // one tap approves: no second confirm

  await showSafe({ entries: [], offers: [] });
  assert.match(panelBody().textContent, /No auto-fixes yet/);
});

test("safe view shows a paused entry's Resume once, not also its resume offer", async () => {
  const resumeOffer = { ...OFFER, id: 11, host: "vps", words: PAUSED.words, resume: true, entry: 4, code: "offer-11" };
  await showSafe({ entries: [ENTRY, PAUSED], offers: [resumeOffer, OFFER] });
  assert.deepEqual(buttons(rowsOf("safe-entry")[1]).map((b) => b.textContent), ["Resume", "Remove"]);
  const offers = rowsOf("safe-offer");
  assert.equal(offers.length, 1);    // only the other rule's offer
  assert.ok(offers[0].textContent.includes(OFFER.words));
  await showSafe({ entries: [ENTRY], offers: [resumeOffer] });    // no paused entry shown for it: the offer stays
  assert.equal(rowsOf("safe-offer").length, 1);
});

test("safe view keeps its ages moving and redraws on a poll while open", async () => {
  statuses.push({ ...status(T, []), run_code: "code-5" });
  poll();
  await settle();
  await showSafe({ entries: [ENTRY, PAUSED], offers: [] });
  assert.match(rowsOf("safe-entry")[0].textContent, /approved on the case page 2 h ago · last run 1 h ago: worked/);
  assert.match(rowsOf("safe-entry")[1].textContent, /paused 10 min ago: auto-fix failed/);

  statuses.push({ ...status(T + 7200, []), run_code: "code-5" });    // two hours later, nothing changed
  poll();
  await settle();
  assert.match(rowsOf("safe-entry")[0].textContent, /approved on the case page 4 h ago · last run 3 h ago: worked/);
  assert.match(rowsOf("safe-entry")[1].textContent, /paused 2 h ago: auto-fix failed/);

  gets["/api/safe"] = { entries: [{ ...ENTRY, state: "paused", paused_at: T + 7000, pause_reason: "came back" }],
    offers: [] };
  statuses.push({ ...status(T + 7300, []), run_code: "code-5" });
  poll();
  await settle();
  assert.equal(rowsOf("safe-entry").length, 1);
  assert.match(rowsOf("safe-entry")[0].textContent, /paused 5 min ago: came back/);
  assert.deepEqual(buttons(rowsOf("safe-entry")[0]).map((b) => b.textContent), ["Resume", "Remove"]);

  document.getElementById("panel").open = false;    // a closed panel is not fetched again
  const before = safeGets;
  statuses.push({ ...status(T + 7400, []), run_code: "code-5" });
  poll();
  await settle();
  assert.equal(safeGets, before);
});

test("safe list shows an unknown via as the server sent it", async () => {
  await showSafe({ entries: [{ ...ENTRY, approved: { via: "carrier-pigeon", device: "", at: T - 7200 } }], offers: [] });
  assert.match(rowsOf("safe-entry")[0].textContent, /approved carrier-pigeon /);
  assert.ok(!rowsOf("safe-entry")[0].textContent.includes("from a push"));
});

test("case page shows the offer and approves with via case", async () => {
  const lines = [...CASE.lines,
    { ts: T - 100, kind: "fix", text: "fix started: Run: unit-restart demo", detail: null, run_id: null },
    { ts: T - 90, kind: "fix", text: "Run: unit-restart demo worked", detail: "ok demo is active", run_id: 9 },
    { ts: T - 80, kind: "closed", text: "the problem cleared", detail: null, run_id: null }];
  await showCase({ ...CASE, id: 80, closed: T - 80, fix: null, lines, offer: { ...OFFER, host: "hub", case: 80 },
    safe: null, autofix_running: false });
  const tl = byClass(panelBody(), "timeline")[0].children;
  const at = tl.findIndex((li) => li.className.includes("tl-offer"));
  assert.ok(at > 0, "the offer is in the timeline");
  assert.match(tl[at - 1].textContent, /worked/);    // right under the fix's line
  assert.match(tl[at + 1].textContent, /closed: the problem cleared/);
  assert.ok(tl[at].textContent.includes(OFFER.words));
  confirms.length = 0;
  sent.length = 0;
  answers.push({ status: 201, body: { entry: ENTRY } });
  named(tl[at], "Do this automatically next time").click();
  await settle();
  assert.deepEqual(sent[0], ["/api/safe/offer-9", { via: "case", code: "code-5" }]);
  assert.equal(confirms.length, 0);
  assert.match(byClass(panelBody(), "tap-say").at(-1).textContent, /^Approved: housekeepd does this by itself/);

  await showCase({ ...CASE, id: 81, offer: { ...OFFER, button: "Resume auto-fix", resume: true, entry: 4 },
    lines: CASE.lines });
  const last = byClass(panelBody(), "timeline")[0].children.at(-1);    // no fix line: at the end
  assert.ok(named(last, "Resume auto-fix"));
});

test("case page resumes and removes a paused auto-fix", async () => {
  const safe = { entry: 4, state: "paused", pause_reason: "auto-fix failed: Restart app.service (exit 1)",
    words: PAUSED.words };
  await showCase({ ...CASE, id: 82, kind: "autofix", safe, offer: null });
  const box = byClass(panelBody(), "safe-paused")[0];
  assert.match(box.textContent, /Auto-fix paused: auto-fix failed: Restart app.service \(exit 1\)/);
  assert.deepEqual(buttons(box).map((b) => b.textContent), ["Resume", "Remove"]);
  confirms.length = 0;
  sent.length = 0;
  named(box, "Resume").click();
  await settle();
  assert.deepEqual(sent[0], ["/api/safe/entry/4/resume", { via: "case", code: "code-5" }]);
  assert.equal(confirms.length, 0);
  await showCase({ ...CASE, id: 82, kind: "autofix", safe, offer: null });
  sent.length = 0;
  named(byClass(panelBody(), "safe-paused")[0], "Remove").click();
  await settle();
  assert.equal(confirms.length, 1);
  assert.equal(confirms[0], `Remove this auto-fix? It will not run by itself again.\n${PAUSED.words}`);
  assert.deepEqual(sent[0], ["/api/safe/entry/4/remove", { via: "case", code: "code-5" }]);
  const offered = { ...OFFER, button: "Resume auto-fix", resume: true, entry: 4, host: "hub", case: 82 };
  await showCase({ ...CASE, id: 82, kind: "autofix", safe, offer: offered });    // the timeline has the Resume
  assert.deepEqual(buttons(byClass(panelBody(), "safe-paused")[0]).map((b) => b.textContent), ["Remove"]);
  assert.equal(buttons(panelBody()).filter((b) => b.textContent === "Resume auto-fix").length, 1);
  await showCase({ ...CASE, id: 82, kind: "autofix", safe, offer: { ...offered, entry: 5 } });    // another entry's
  assert.deepEqual(buttons(byClass(panelBody(), "safe-paused")[0]).map((b) => b.textContent), ["Resume", "Remove"]);
  await showCase({ ...CASE, id: 83, safe: { ...safe, state: "active" } });
  assert.equal(byClass(panelBody(), "safe-paused").length, 0);    // an active entry needs no tap here
});

test("case page hides the fix while an auto-fix runs", async () => {
  await showCase({ ...CASE, id: 84, autofix_running: true });
  assert.equal(named(panelBody(), CASE.fix.label), undefined);
  assert.equal(byClass(panelBody(), "autofix-running")[0].textContent, "An auto-fix is running for this problem.");
  await showCase({ ...CASE, id: 85, autofix_running: false });
  assert.ok(named(panelBody(), CASE.fix.label));
  assert.equal(byClass(panelBody(), "autofix-running").length, 0);
});

test("finding button run sends for and shows the offer from done", async () => {
  const warn = { ...SMBD, level: "warn" };
  statuses.push({ ...status(T, [warn]), run_code: "code-5" });
  poll();
  await settle();
  posts.length = 0;
  const offer = { ...OFFER, host: "hub", words: WORDS, code: "offer-10", run: 9, case: null };
  runs.push({ lines: [{ out: "ok smbd.service is active\n" }, { done: { ...DONE.done, offer } }] });
  statuses.push({ ...status(T + 5, [warn]), run_code: "code-5" });
  tapFix();
  await settle();
  await settle();
  assert.deepEqual(posts[0].for, { tool: "host", host: "hub", key: "unit:smbd.service" });
  assert.equal(posts[0].confirm, true);    // `for` never stands in for the confirm
  const box = byClass(panelBody(), "safe-offer")[0];
  assert.ok(box, "the offer is under the run's output");
  const kids = panelBody().children;
  assert.ok(kids.indexOf(box) > kids.findIndex((e) => e.className === "run"));
  assert.ok(box.textContent.includes(WORDS));
  sent.length = 0;
  answers.push({ status: 201, body: { entry: ENTRY } });
  named(box, "Do this automatically next time").click();
  await settle();
  assert.deepEqual(sent[0], ["/api/safe/offer-10", { via: "home", code: "code-5" }]);

  runs.push({ lines: [{ out: "x\n" }, { done: { ...DONE.done, offer: null } }] });
  statuses.push({ ...status(T + 6, [warn]), run_code: "code-5" });
  tapFix();
  await settle();
  await settle();
  assert.equal(byClass(panelBody(), "safe-offer").length, 0);
});

test("confirm text uses the tool label and description", async () => {
  const { confirmText } = await import("../../web/md.js");
  assert.equal(confirmText({ tool: "t", host: "vps", args: { a: "1" } }, "Restart a", "Restarts it.\nThen checks."),
    "Restart a on vps?\nRestarts it. Then checks.");
  assert.equal(confirmText({ tool: "t", args: { a: "1" } }, "Restart a"), "Restart a?");
  assert.equal(confirmText({ tool: "t", host: "vps", args: { a: "1" } }, ""), "Run t on vps with a=1?");

  statuses.length = 0;
  gets["/api/tools"] = [
    { name: "unit-restart", title: "Restart a unit", description: "Restarts a unit, then checks it is active.",
      label: "Restart {unit}", changes: true, auto: true, hosts: ["hub"], params: { unit: { type: "text", default: null } } },
    { name: "plain", title: "Plain", description: "Does a thing.", label: "", changes: true, hosts: ["hub"], params: {} },
  ];
  const labelled = { ...SMBD, actions: [{ ...SMBD.actions[0], fix_label: "Restart smbd" }] };    // the server's words
  const two = { ...status(T, [labelled, { ...SMBD, key: "k2", text: "other", actions: [{ label: "Card says anything",
    tool: "plain", host: "hub", args: { x: "1" } }] }]), run_code: "code-5" };
  statuses.push(two);
  document.visibilityState = "visible";
  listeners.visibilitychange();
  await settle();
  await settle();
  confirms.length = 0;
  runs.push({ lines: [DONE] }, { lines: [DONE] });
  statuses.push(two, two);
  tapFix();
  await settle();
  const fix2 = button(document.getElementById("need").children[1]);
  listeners.click({ target: { closest: (sel) => (sel === "button.action" ? fix2 : null) }, preventDefault() {} });
  await settle();
  assert.deepEqual(confirms, ["Restart smbd on hub?\nRestarts a unit, then checks it is active.",
    "Run plain on hub with x=1?"]);
  assert.equal(posts.at(-2).fix_label, undefined);    // the words are for the confirm only, never sent

  await showCase({ ...CASE, id: 86, fix: { ...CASE.fix, label: "Restart the unit" } });    // the server's own label
  confirms.length = 0;
  answers.push({ status: 202, body: { case: 86 } });
  named(panelBody(), "Restart the unit").click();
  await settle();
  assert.deepEqual(confirms, ["Restart the unit on hub?\nRestarts a unit, then checks it is active."]);

  const tree = "/srv/" + "d".repeat(150);    // the server's uncut words reach the confirm whole
  const cut = "Restart /srv/ddd\u2026";
  await showCase({ ...CASE, id: 87, fix: { ...CASE.fix, label: cut, confirm_label: `Restart ${tree}` } });
  confirms.length = 0;
  answers.push({ status: 202, body: { case: 87 } });
  named(panelBody(), cut).click();
  await settle();
  assert.deepEqual(confirms, [`Restart ${tree} on hub?\nRestarts a unit, then checks it is active.`]);
});

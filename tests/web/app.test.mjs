// The page's app.js under `node --test`, with a small stand-in for the DOM: a poll that brings the same findings
// keeps their elements (a focused or half-tapped fix button survives the 15 s poll), and their ages still move.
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

  set innerHTML(v) { this.text = String(v); }

  descendants() { return this.children.flatMap((c) => [c, ...c.descendants()]); }

  querySelectorAll(sel) {
    const m = /^\.([\w-]+)\[data-([\w-]+)\]$/.exec(sel);
    if (!m) return [];
    return this.descendants().filter((e) => e.className.split(" ").includes(m[1]) && `data-${m[2]}` in e.attrs);
  }

  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }

  addEventListener() {}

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
globalThis.window = { confirm: () => true };
globalThis.fetch = async (url, opts = {}) => {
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
  return { verdict: { text: "1 thing needs you" }, generated, findings, cards: [], links: {} };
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
  assert.deepEqual(posts[0], { tool: "unit-restart", args: { unit: "smbd" }, confirm: true, host: "hub", code: "code-1" });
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

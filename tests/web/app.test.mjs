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

  focus() { globalThis.document.activeElement = this; }
}

const byId = new Map();
const statuses = [];    // what /api/status answers next
const intervals = [];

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
  addEventListener() {},
  querySelectorAll: (sel) => [...byId.values()].flatMap((e) => e.querySelectorAll(sel)),
};
globalThis.setInterval = (fn, ms) => intervals.push({ fn, ms });
globalThis.fetch = async (url) => {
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
  assert.match(li.querySelector(".since[data-since]").textContent, /since 5 min/);
  fix.focus();

  statuses.push(status(T + 600, [SMBD, NOTE]));    // ten minutes later, nothing changed
  poll();
  await settle();
  assert.equal(need.children[0], li);    // the same element: a tap in progress lands
  assert.equal(document.activeElement, fix);
  assert.match(li.querySelector(".since[data-since]").textContent, /since 15 min/);    // its age still moves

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

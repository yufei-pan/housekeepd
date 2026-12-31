// The page: the verdict, the open Claude Code sessions, the ask box, the findings with their fix buttons, the notes, the
// scout's suggestions and tasks, one card per watched thing, the cases, the tools with a form each (docs/design.md, The
// page and the API). `#case/<id>` opens a case in the panel, short verdict on top; `#card/<id>` and `#card/<id>/<host>` a
// card's detail; `#tool/<name>` runs a tool that only reads, at a tap; `#cases` goes to the cases list; `#safe` opens the safe
// list (the fixes housekeepd runs by itself, and the open offers) in the panel. Data comes from the same-origin JSON API
// (hkcore/web.py); every POST that changes something, and a run that only the page may start, carries the run code from /api/status.
//
// The page's own markup is built with DOM calls, and every text it writes itself goes through el(), setText() or
// ask() (the tab's title through bidiEscaped), which write out hkcore/blocks.py BIDI as escapes (md.js bidiEscaped),
// as every client draws outside text; innerHTML is only ever given the output of renderMarkdown or renderChart, which
// escape every piece of tool text (and write BIDI out the same way). Edit boxes (`.value`) and data the page sends back
// keep the text as served. Fix buttons exist only where those renderers or this file made them, and each one confirms
// with the tool, host and arguments it will run (or, for a tool with a `label`, the server's filled-in label, the host
// and the tool's description).
import { bidiEscaped, confirmText, HUES, renderMarkdown, safeHref, Settler } from "./md.js";
import { chartMetrics, daysUrl, hourLabel, makeLimiter, ofDays, ownNumbers, RANGES, readChart, readDay, renderChart, saidChart,
  setZone, unitOf, unitsIn, wall } from "./chart.js";

const POLL_MS = 15000;
const CHART_CACHE_MS = 60000;
const TOOLS_EVERY_MS = 600000;    // the tool list is fetched again at most this often (and when the tab shows)
const DRAW_EVERY_MS = 250;    // a streaming run is redrawn at most this often
const CLOSED_EVERY_MS = 60000;    // the last 24 h of closed cases is fetched again at most this often
const CASE_POLL_MS = 1500;    // a case with a turn going, or a fix just tapped, is asked for what is new this often
const CASE_IDLE_MS = POLL_MS;    // and any other case on the page as often as the home page: a verdict, a fix, a close lands
const DAY_S = 86400;
const $ = (id) => document.getElementById(id);

let lastStatus = null;    // the last good /api/status and when it arrived (local ms)
let lastAt = 0;
let runCode = "";    // from every /api/status: a page run that changes something, or is the page's alone, must carry it (hkcore/web.py)
let toolsAt = 0;    // when /api/tools last answered (local ms)
const toolCache = new Map();    // tool name -> {sig, el}: an unchanged tool keeps its form and what was typed
const toolInfo = new Map();    // tool name -> its /api/tools entry (a fix's confirm reads its label and description)
const toolsRunning = new Set();    // names of tools whose form has a run streaming: never rebuilt under it
const toolsStale = new Set();    // of those, the ones whose inventory changed meanwhile (rebuilt when it ends)
const historyLimit = makeLimiter(4);    // history fetches in flight, page-wide
let polling = false;
let pollAgain = false;    // a poll asked for while one was in flight (a tap's): it runs as soon as that one ends
let drawn = false;    // the home page's first draw is done: it holds nothing, as no thumb was aimed at what it replaced
const cardCache = new Map();    // card id -> {sig, el}
const findingCache = new Map();    // tool|host|key -> {sig, el}: an unchanged finding keeps its DOM (focus, a tap)
const chartCache = new Map();    // since and data-spec -> {at, data, asked}: a chart's history, and when it was asked for
let panelAbort = null;
let detailShown = false;    // the panel shows a card's detail: a button in it runs in place (runAction)
let closedCases = [];    // the cases closed in the last 24 h, from /api/cases
let closedAt = 0;
let openIds = new Set();    // the open case ids of the last poll: one gone means a case just closed
const caseRowCache = new Map();    // "need:<id>" or "row:<id>" -> {sig, el}
const promptCache = new Map();    // prompt id -> {el, linger}: Needs you's rows, so a reason being typed survives the poll

// -- small helpers ------------------------------------------------------------------------------------------

// The page's own elements. A string child and a `title` (a tooltip) are drawn, so hkcore/blocks.py BIDI is written out
// in them as escapes (bidiEscaped), as every client draws outside text; every other attribute is kept as it came:
// data-*, value and href are data the page or the browser reads back; a `placeholder` is drawn, and holds the page's
// own words today (a caller that passes server text as one escapes it first, with bidiEscaped); an `aria-label` is
// spoken, not drawn, and some carry server text: a question's `shown` (the server wrote it out already), a card's title
// and a host's name.
function el(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") e.className = v;
    else e.setAttribute(k, v === true ? "" : k === "title" ? bidiEscaped(v) : String(v));
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    e.append(kid instanceof Node ? kid : bidiEscaped(kid));
  }
  return e;
}

// Every text the page writes into a node itself goes through here, written out as el() writes a string child (a test
// holds app.js to it); null and undefined reach the node as they are.
function setText(node, text) {
  node.textContent = text === null || text === undefined ? text : bidiEscaped(text);
}

// Every confirm the page asks goes through here, its words written out as el() writes them (a test holds app.js to it).
function ask(words) {
  return window.confirm(bidiEscaped(words));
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

// -- what a draw brings under a thumb --------------------------------------------------------------------------

// The one rule for every redraw: a tap (a button, a link, a card) that is new, or has moved on the screen, takes no tap
// for INERT_MS, since the thumb was aimed at what stood there (a note's Dismiss can't be taken back, an offer's button
// approves a standing auto-fix). A tap is told by its words and those of the row or prompt it stands in, and has stayed
// while its top and left differ by less than SAME_PLACE_PX, so one that a draw builds anew where it stood stays a tap.
// Places are read just before the draw and just after it: a reader's scroll is no move. The tap is held, not its row: a
// field in the row keeps the focus, and a phone its keyboard. `opened`: the draw of a panel just opened holds all it
// brings into the panel's body, as none of it stood there before (the second half of the double tap that opened it
// lands nowhere); Close was there, and stays a tap.
const INERT_MS = 600;    // a double tap's second half comes well inside it, and a look and a tap take longer
const SAME_PLACE_PX = 1;    // a panel scrolled to its new end leaves what stands still up to 0.75 px off, the most measured
const tappable = () => [...document.querySelectorAll("button, a, article")];
const wordsAt = (e) => JSON.stringify([e.textContent, (e.closest("li, .prompt") || e).textContent]);

function drawHeld(draw, opened = false) {
  const stood = new Map();    // a tap's words -> where each tap that says them stood
  for (const e of opened ? [] : tappable()) {
    if (e.inert) continue;    // one still held is held again
    const words = wordsAt(e);
    if (!stood.has(words)) stood.set(words, []);
    stood.get(words).push(e.getBoundingClientRect());
  }
  draw();
  const stayed = (e) => {
    const at = e.getBoundingClientRect();
    return (stood.get(wordsAt(e)) || []).some((was) =>
      Math.abs(was.top - at.top) < SAME_PLACE_PX && Math.abs(was.left - at.left) < SAME_PLACE_PX);
  };
  const drawn = opened ? tappable().filter((e) => $("panel-body").contains(e)) : tappable();
  for (const e of drawn.filter((t) => !stayed(t))) {    // all read, then all written: one layout
    clearTimeout(e.holding);    // two moves within the time: the last one counts
    e.inert = true;
    e.holding = setTimeout(() => { e.inert = false; }, INERT_MS);
  }
}

// -- the Claude Code sessions ----------------------------------------------------------------------------------

const claudeCache = new Map();    // a strip item's key -> {sig, el}: an unchanged chip keeps its element (a tap, focus)

// A link out of the page, opened in its own tab; a link the server sent that isn't plainly http(s) is no link, nor a path of
// this page where none is expected (`paths`). A place on this very page ("/#tool/NAME") opens here, by its hash alone.
function outLink(url, cls, text, paths = false) {
  const href = safeHref(url);
  if (paths && href && href.startsWith("/#")) return el("a", { class: cls, href: href.slice(1) }, text);
  return href && (/^https?:\/\//i.test(href) || (paths && /^\/(?!\/)/.test(href)))
    ? el("a", { class: cls, href, target: "_blank", rel: "noopener noreferrer" }, text) : null;
}

let linksDrawn = "[]";    // what the header's own links say: drawn anew only when that changes (a tap, focus)

// The operator's own pages in the header, after Shell, in the config's order: elsewhere, or a path of this page ("/wall/").
function renderLinks(links) {
  const sig = JSON.stringify(links);
  if (sig === linksDrawn) return;
  linksDrawn = sig;
  $("links").replaceChildren(...links.map((l) => outLink(l.url, "toplink", String(l.label ?? ""), true)).filter(Boolean));
}

// One open session: its name (its Remote Control page when it has one), its state in the server's words (amber when it
// waits for you), the subagents it has working in the server's words (never amber: they wait on no one), `shell` into
// the zellij session it runs in, and its folder's last part, the whole path its tooltip.
function sessionEl(c) {
  const name = String(c.name ?? "");
  const folder = String(c.folder ?? "");
  const short = folder.replace(/\/+$/, "").split("/").pop();
  const waiting = c.state === "waiting";
  return el("li", { class: `sess${waiting ? " sess-wait" : ""}`, title: folder || null },
    outLink(c.link, "sess-name", name) || el("span", { class: "sess-name" }, name),
    el("span", { class: waiting ? "sess-state c-warn" : "sess-state dim" }, String(c.words ?? "")),
    c.agents_words ? el("span", { class: "sess-agents dim" }, `· ${String(c.agents_words)}`) : null,
    outLink(c.shell, "sess-shell", "shell"),
    short && short !== name ? el("span", { class: "sess-folder dim" }, short) : null);
}

// One turn of housekeepd's own agent, which only this page reaches: a link to its case, with the case's number, its
// title on one line (cut, the whole title its tooltip), its state in the server's words, amber when it waits, and the
// subagents it has working, as a session's.
function turnEl(t) {
  const title = String(t.title ?? "");
  const waiting = t.state === "waiting";
  return el("li", { class: `sess sess-agent${waiting ? " sess-wait" : ""}`, title: title || null },
    el("a", { class: "sess-turn", href: `#case/${t.case}` },
      el("span", { class: "sess-case" }, `#${t.case}`),
      title ? el("span", { class: "sess-title" }, title) : null,
      el("span", { class: waiting ? "sess-state c-warn" : "sess-state dim" }, String(t.words ?? "")),
      t.agents_words ? el("span", { class: "sess-agents dim" }, `· ${String(t.agents_words)}`) : null));
}

// The strip's item for `key`: the element drawn last time when `value` is unchanged, so a chip whose session didn't
// change keeps its element through a poll, and with it a tap in progress and the focus (syncChildren).
function claudeItem(key, value, make, seen) {
  seen.add(key);
  const sig = JSON.stringify(value);
  const hit = claudeCache.get(key);
  if (hit && hit.sig === sig) return hit.el;
  const e = make(value);
  claudeCache.set(key, { sig, el: e });
  return e;
}

const noteEl = (text) => el("li", { class: "sess-note dim" }, text);
const labelEl = (text) => el("li", { class: "sess-label dim" }, text);    // a line of its own: the chips go under it

// The strip under the verdict: the sessions oldest first, so a chip never moves under a finger; then what could not be
// read, and the server's words when subagents aren't tracked (no chip's count is then a "none"); then, under their own
// label, housekeepd's agent's turns as sent, oldest first too, one chip each. A folder that could not be read says
// why, never "no session".
function claudeEls(cl, seen) {
  const list = Array.isArray(cl.sessions) ? cl.sessions.filter((c) => c && typeof c === "object") : [];
  const n = Number.isInteger(cl.unreadable) && cl.unreadable > 0 ? cl.unreadable : 0;
  const items = [];
  if (cl.error) items.push(claudeItem("error", `Claude Code sessions: ${String(cl.error)}`, noteEl, seen));
  else if (!list.length && !n) items.push(claudeItem("none", "No Claude Code session is open.", noteEl, seen));
  list.forEach((c, i) => {
    const key = seen.has(`s:${c.id}`) ? `s:${c.id}:${i}` : `s:${c.id}`;    // two processes on one session: two chips
    items.push(claudeItem(key, c, sessionEl, seen));
  });
  if (n) {    // each may be a session that is open: never "none open" then
    const text = `${n}${list.length ? " more" : ""} session record${n === 1 ? "" : "s"} could not be read`;
    items.push(claudeItem("unreadable", text, noteEl, seen));
  }
  if (cl.agents_note) items.push(claudeItem("agents-note", String(cl.agents_note), noteEl, seen));
  const turns = cl.agent && Array.isArray(cl.agent.turns) ? cl.agent.turns.filter((t) => t && caseId(t.case)) : [];
  if (turns.length) items.push(claudeItem("agent", "housekeepd's agent", labelEl, seen));
  for (const t of turns) items.push(claudeItem(`t:${t.case}`, t, turnEl, seen));
  return items;
}

function renderClaude(s) {
  const box = $("claude");
  const cl = s.claude && typeof s.claude === "object" ? s.claude : null;
  box.hidden = !cl;    // a daemon that sends none
  if (!cl) return;
  const seen = new Set();
  syncChildren(box, claudeEls(cl, seen));
  for (const key of [...claudeCache.keys()]) if (!seen.has(key)) claudeCache.delete(key);
}

// -- the verdict and the findings ------------------------------------------------------------------------------

// A fix button. On a finding's line it names that finding (`of`), so the run can lead to a safe-list offer.
function actionButton(a, of) {
  const action = { label: a.label, tool: a.tool, host: a.host || null, args: a.args || {} };
  if (typeof a.fix_label === "string" && a.fix_label) action.fix_label = a.fix_label;    // the server's words
  if (a.reads === true) action.reads = true;
  if (of) action.for = { tool: String(of.tool ?? ""), host: String(of.host ?? ""), key: String(of.key ?? "") };
  const cls = action.reads ? "action reads" : "action";
  return el("button", { class: cls, type: "button", "data-action": JSON.stringify(action) }, a.label);
}

function sinceText(since, now) {
  return ` · ${ago(now - since).replace(" ago", "")}`;
}

// What the page calls the triage model: `triage_name` from the server (the status, or a case's detail).
function modelName(from) {
  const name = from && typeof from.triage_name === "string" ? from.triage_name : "";
  return name || (lastStatus && lastStatus.triage_name) || "the model";
}

function caseId(v) {
  return Number.isInteger(v) && v > 0 ? v : null;
}

// The dot of a finding or case: its level's colour, hollow and grey when it was kept quiet. One function, so a
// quiet case looks the same on the home page and in its own view.
function dotEl(level, quiet) {
  return el("span", { class: `dot c-${TONE[level] || "grey"}${quiet ? " quiet" : ""}` });
}

// Look into it on a finding the server says can have it (`look`): the server opens or finds the case and starts the
// turn, and the page goes there. Only what it says goes wrong stays on the row.
function lookTap(f) {
  const say = el("span", { class: "tap-say", role: "status" });
  return [tapButton("Look into it", "tap tap-go small", say, async () => {
    const r = await postJSON("/api/ask", { finding: f.id });
    if (r.ok) {
      setText(say, "");
      window.location.hash = `#case/${r.body.case}`;    // route() opens it
    }
    return r;
  }), say];
}

function openCaseTap(cid) {
  const tap = el("button", { type: "button", class: "tap small" }, `Open case ${cid}`);
  tap.addEventListener("click", () => { window.location.hash = `#case/${cid}`; });    // route() opens it
  return tap;
}

// Dismiss on a note the server says takes it (`dismiss`): one tap, no confirm: the event, its case and its evidence
// stay under Closed. It is a Dismiss of the note's case, or of every case of a fold (`cases`, the server's) in one request
// (the server closes each note with its case), so the case page, hk and this row share one path; a tool's note with no
// case is a Dismiss of the finding itself, which the server records on a case of its own. A second tap, or an event
// note whose day is over, is answered as already (a fold's as closed_already), and the poll that follows at once takes
// the row away. A tool's note with no
// case whose row has closed meanwhile (its tool stopped reporting it) is a 404 that says it has closed: that stays on the
// row, with the other things that go wrong, until the next poll takes the row away.
function dismissTap(f) {
  const say = el("span", { class: "tap-say", role: "status" });
  const ids = (Array.isArray(f.cases) ? f.cases : [f.case]).map(caseId).filter(Boolean);
  const path = ids.length ? `/api/cases/${ids.join(",")}/dismiss` : `/api/findings/${caseId(f.id)}/dismiss`;
  return [tapButton("Dismiss", "tap small", say, async () => {
    const r = await postJSON(path);
    if (r.ok) {
      setText(say, "");
      poll();
      loadClosed(true);
    }
    return r;
  }), say];
}

// The address of the detail of the card that shows a finding, or null when no card does (a host that is down, say).
function cardHref(f) {
  const card = ((lastStatus && lastStatus.cards) || []).find((c) => c && c.tool === f.tool
    && (c.sections || []).some((sec) => sec && sec.host === f.host));
  return card ? `#card/${encodeURIComponent(card.id)}/${encodeURIComponent(f.host)}` : null;
}

// The muted words at the right end of a row's first line ("updates · 2 d"): first in the text's own element, floated
// right, so a long text runs on under them at the row's whole width.
function rowMeta(words, since, now) {
  return el("span", { class: "fmeta" }, words,
    since ? el("span", { class: "since", "data-since": since }, sinceText(since, now)) : null);
}

// One line: the dot, the tool and how long it has been open, muted at the right, the host and text (wrapping only when
// the text itself is too long), then its buttons. The text is shown as the status sends it: a quiet one already says so.
// `f.why` (set by renderSummary from the finding's open case) is the first why line, under it. The text leads to where the
// thing itself is: its case, else the detail of the card that shows it, on its host (a question waiting for the person
// has its own buttons there); with neither (a detector's tool has no card) it is text. The case of a person's own look
// (`f.looked`, renderSummary's too) is a conversation about the thing: the text still leads to the card, and Open case
// stands where Look into it did.
function findingEl(f, now) {
  const actions = (f.actions || []).filter((a) => a && a.label && a.tool);
  const cid = caseId(f.case);
  const card = cardHref(f);
  const beside = cid && f.looked === true && card !== null;
  const to = cid && !beside ? `#case/${cid}` : card;
  const taps = actions.map((a) => actionButton(a, f));
  if (f.look === true) taps.push(...lookTap(f));
  if (beside) taps.push(openCaseTap(cid));
  if (f.dismiss === true && (cid || caseId(f.id))) taps.push(...dismissTap(f));
  return el("li", { class: `finding lvl-${f.level}${f.quiet ? " quiet" : ""}` },
    dotEl(f.level, f.quiet),
    el("span", { class: "ftext" }, rowMeta(f.tool, f.since, now), f.host ? hostsEl(f.host) : null,
      to ? el("a", { href: to, class: "caselink" }, f.text) : f.text),
    f.why ? el("span", { class: "fwhy" }, withDates(shortWhy(f.why))) : null,
    taps.length ? el("span", { class: "actions" }, taps) : null);
}

// The findings as elements: one whose JSON is unchanged since the last poll is the same element, so a button the
// user is pressing or has focused stays put; its "since" age is kept fresh by updateAges.
function findingEls(list, now, seen) {
  return list.map((f) => {
    const id = `${f.tool}|${f.host}|${f.key}`;
    seen.add(id);
    const sig = JSON.stringify(f);
    const hit = findingCache.get(id);
    const e = hit && hit.sig === sig ? hit.el : findingEl(f, now);
    findingCache.set(id, { sig, el: e });
    return e;
  });
}

// The logo's light in the tab and the header says what the verdict says, and grey when this page can't tell.
let brandFailed = false;    // the logo's image failed to load (the server went): the next call sets its src again
function setIcon(tone) {
  const href = `/static/icon-${tone}.svg`;
  if ($("icon").getAttribute("href") !== href) $("icon").setAttribute("href", href);
  if ($("brand-icon").getAttribute("src") !== href || brandFailed) {
    brandFailed = false;
    $("brand-icon").setAttribute("src", href);    // setting a src loads it again, the same one included
  }
}

// The page can't tell how things are (a poll failed, or the last answer is old): the tab, the logo and the verdict say so,
// not only the banner, so an old "All good" is never read as today's. The next good poll sets all three again.
function noStatus() {
  setIcon("grey");
  $("verdict").className = "verdict";    // no tone: a grey dot and muted words
  if (!lastStatus) setText($("verdict-text"), "No status");
  document.title = bidiEscaped("No status · Housekeeping");
}

// The server's words, each count whole on its line: on a phone they take two ("14 notes" never breaks in the middle).
function drawVerdict(text) {
  if ($("verdict-text").textContent === bidiEscaped(text)) return;    // unchanged: a screen reader says it once
  $("verdict-text").replaceChildren(...text.split(" · ").flatMap((part, i) =>
    [...(i ? [el("span", {}, " · ")] : []), el("span", { class: "nowrap" }, part)]));
}

function renderSummary(s, now) {
  const findings = s.findings || [];
  const need = findings.filter((f) => f.level === "warn" || f.level === "fail");
  const notes = findings.filter((f) => f.level === "note");
  const open = (s.open_cases || []).filter((c) => c && caseId(c.id));
  const own = open.filter((c) => c.needs_you === true);    // the server counts these in the verdict
  const caseOf = new Map(open.map((c) => [c.id, c]));
  const withCase = (list) => list.map((f) => {    // its open case's why, and whether a person's own look opened it
    const c = caseOf.get(f.case);
    return c && (c.why || c.kind === "finding") ? { ...f, why: c.why || "", looked: c.kind === "finding" } : f;
  });
  const prompts = s.agent.prompts;    // a closed case's too
  const tone = need.some((f) => f.level === "fail") || own.some((c) => caseLevel(c) === "fail") ? "red"
    : need.length || own.length || prompts.length ? "amber" : notes.length ? "blue" : "green";
  $("verdict").className = `verdict t-${tone}`;
  setIcon(tone);
  drawVerdict((s.verdict && s.verdict.text) || "All good");
  setText($("tools-off"), String(s.tools_off_line ?? ""));    // the server's line: tools that are off are never quiet
  $("tools-off").hidden = !s.tools_off_line;
  const seen = new Set();
  const caseSeen = new Set();
  const asking = new Set(prompts.map((p) => p.case));    // its prompt row names the case and links to it: one row, not two
  syncChildren($("need"), [...promptRows(prompts), ...findingEls(withCase(need), now, seen),
    ...own.filter((c) => !asking.has(c.id)).map((c) => cachedCase("need", c, now, caseSeen))]);
  syncChildren($("notes"), findingEls(withCase(notes), now, seen));
  for (const id of [...findingCache.keys()]) if (!seen.has(id)) findingCache.delete(id);
  const ofIdea = (idea) => open.filter((c) => c.kind === "suggestion" && c.idea === idea);    // an accepted one is a case
  const ideas = ofIdea("new");
  const tasks = ofIdea("task");
  // One with a prompt waiting is that prompt's row, as any case is, and one that needs you is a row there: not in its
  // list as well.
  const listed = (c) => !asking.has(c.id) && !c.needs_you;
  renderSuggestions(s, ideas.filter(listed), tasks.filter(listed), now, caseSeen);
  // a fold's row stands for every case in its `cases`: none of them is listed again under Cases
  const rowCases = findings.flatMap((f) => (Array.isArray(f.cases) && f.cases.length ? f.cases : [f.case]));
  const shown = new Set([...rowCases, ...own.map((c) => c.id), ...ideas.map((c) => c.id), ...tasks.map((c) => c.id)]);
  renderCases(open.filter((c) => !shown.has(c.id)), now, caseSeen);    // each open case is listed once
  for (const id of [...caseRowCache.keys()]) if (!caseSeen.has(id)) caseRowCache.delete(id);
  document.title = bidiEscaped((s.verdict && s.verdict.text ? s.verdict.text + " · " : "") + "Housekeeping");
}

// -- cases ----------------------------------------------------------------------------------------------------

const KIND_LABEL = { rule: "rule", security: "security", capture: "capture", hog: "hog", detector: "detector",
  finding: "finding", note: "note", look: "daily look", review: "review", autofix: "auto-fix", ask: "conversation", tool: "new tool",
  scout: "scout", suggestion: "suggestion" };

// A case's colour as a finding level: the server's (cases.level_of: its finding's level, so a case, its finding
// and its card agree). The page and the API ship together, so there is no fallback.
function caseLevel(c) {
  return c.level;
}

// The first why line for a one-line summary: a line that ends in a colon goes on, so it ends in "…" instead.
function shortWhy(text) {
  const t = String(text || "").trim();
  return t.endsWith(":") ? t.slice(0, -1).trimEnd() + "…" : t;
}

// Text with each ISO date kept on one line (a date never breaks at its hyphen).
function withDates(text) {
  return String(text ?? "").split(/(\d{4}-\d{2}-\d{2})/).map((part, i) =>
    (i % 2 ? el("span", { class: "nowrap" }, part) : part)).filter((p) => p !== "");
}

// Where a case is about: a suggestion may name several hosts.
function hostsOf(c) {
  return Array.isArray(c.hosts) && c.hosts.length ? c.hosts : c.host ? [c.host] : [];
}

// A host's name in its own colour (hosts.toml `color`), the same wherever it stands, so the eye finds a machine whose row or
// card has moved. A host with none has its name alone, and so has every host before the first status.
function hueOf(name) {
  const host = ((lastStatus && lastStatus.hosts) || []).find((h) => h && h.name === name);
  return host && HUES.has(host.color) ? ` hue h-${host.color}` : "";
}

function nameEl(name) {
  return el("span", { class: `fname${hueOf(name)}` }, name);
}

const nameEls = (names) => names.flatMap((n, i) => [i ? ", " : "", nameEl(n)]);

function hostsEl(...names) {
  return names.length ? el("span", { class: "fhost" }, nameEls(names)) : null;
}

function caseMeta(c) {
  if (c.kind === "suggestion" && c.idea === "task") return "task";    // not "suggestion": the heading says what it is, and a task has stopped being one
  if (c.kind === "suggestion" && c.idea === "new") return "idea";
  if (c.claude_label) return c.claude_label;    // the server's: "for Claude Code", or "Claude looked"
  return KIND_LABEL[c.kind] || String(c.kind || "case");
}

// One case as a line: the dot, the host and the title (a link to the case), its kind and age at the right, and
// the first why line under it (dim), or for a quiet case its `quiet_text`. `where` is "need" (the home page's Needs you),
// "row" (the cases list) or "idea" (the suggestions and the tasks).
function caseRowEl(c, now, where) {
  const quiet = c.quiet ? " quiet" : "";
  const when = c.closed ? c.closed : c.opened;
  const why = where === "row" && c.why ? shortWhy(c.why) : c.quiet ? String(c.quiet_text || "") : "";
  return el("li", { class: `finding case-row lvl-${caseLevel(c)}${quiet}`, "data-case": c.id },
    dotEl(caseLevel(c), c.quiet),
    el("span", { class: "ftext" }, rowMeta(caseMeta(c), when, now),
      hostsEl(...hostsOf(c)),
      el("a", { href: `#case/${c.id}`, class: "caselink" }, c.title || `case ${c.id}`)),
    why ? el("span", { class: "fwhy" }, withDates(why)) : null);
}

function cachedCase(where, c, now, seen) {
  const id = `${where}:${c.id}`;
  seen.add(id);
  const sig = JSON.stringify(c);
  const hit = caseRowCache.get(id);
  if (hit && hit.sig === sig) return hit.el;
  const e = caseRowEl(c, now, where);
  caseRowCache.set(id, { sig, el: e });
  return e;
}

// The cases section below the cards: the open cases not already listed above (a note still in triage, say),
// then the ones closed in the last 24 h, folded: they are the day's record, and nothing to do.
function renderCases(rows, now, seen) {
  syncChildren($("cases-open"), rows.map((c) => cachedCase("row", c, now, seen)));
  $("cases-open").hidden = !rows.length;
  const ids = new Set(rows.map((c) => c.id));
  const closed = closedCases.filter((c) => c && caseId(c.id) && c.closed && !ids.has(c.id) && c.closed >= now - DAY_S);
  setText($("closed-title"), `Closed in the last 24 h (${closed.length})`);
  if (!closed.length && !$("cases-closed").querySelector(".empty")) {
    $("cases-closed").replaceChildren(el("li", { class: "dim empty" }, "None."));
  } else if (closed.length) {
    syncChildren($("cases-closed"), closed.map((c) => cachedCase("row", c, now, seen)));
  }
}

let lookTapEl = null;    // Look now and what it said: made once, so a poll never wipes a refusal
let scoutDrawn = "";    // the scout's line as last drawn: a poll redraws only when it changed

// What the scout does, in one line of parts: the look open (running, queued or limited alike), why the daily look can't
// run, when it runs, and how the last one ended, all as the server says. No `at` means no daily look to speak of.
function scoutLine(sc, now) {
  const parts = [];
  if (sc.running) {
    parts.push([el("a", { href: `#case/${sc.running}`, class: "caselink" }, `A look is open: case ${sc.running}`)]);
  }
  if (sc.enabled) parts.push([`Looks every day at ${sc.at}`]);
  else if (sc.at && sc.why) parts.push([String(sc.why)]);
  if (sc.last_at) parts.push(["Last look ", ageEl(sc.last_at, now), `: ${sc.last_line}`]);
  return metaEls(parts);
}

// The Suggestions section under the notes: what waits, the folded tasks, the scout's line and Look now, which needs the
// agent and the scout's own files (`hk scout` works with no `at`). With none of these there is nothing to show.
function renderSuggestions(s, ideas, tasks, now, seen) {
  const sc = s.scout;
  // "None waiting" only when the verdict counts none: one at a prompt is that prompt's row and is still counted, and one
  // that needs you is a row there and is not.
  $("suggestion-list").className = s.verdict && s.verdict.suggestions ? "flist" : "flist none";
  syncChildren($("suggestion-list"), ideas.map((c) => cachedCase("idea", c, now, seen)));
  syncChildren($("task-list"), tasks.map((c) => cachedCase("idea", c, now, seen)));
  $("tasks").hidden = !tasks.length;
  setText($("tasks-title"), `Tasks (${tasks.length})`);
  const drawn = JSON.stringify([sc.running, sc.enabled, sc.at, sc.why, sc.last_at, sc.last_line]);
  if (drawn !== scoutDrawn) {
    scoutDrawn = drawn;
    $("scout-line").replaceChildren(...scoutLine(sc, now));
    if (lookTapEl) {    // a refusal was about the look that was open: it goes when the look does
      lookTapEl[1].className = "tap-say";
      setText(lookTapEl[1], "");
    }
  }
  if (!lookTapEl) {
    const say = el("p", { class: "tap-say", role: "status" });
    const tap = tapButton("Look now", "tap", say, async () => {
      const r = await postJSON("/api/scout");
      if (r.ok) {
        tap.disabled = false;
        setText(say, "");
        window.location.hash = `#case/${r.body.case}`;    // route() opens it
        poll();
      }
      return r;
    });
    lookTapEl = [tap, say];
    $("scout-look").replaceChildren(...lookTapEl);
  }
  $("scout-look").hidden = !s.agent.enabled;
  $("suggestions").hidden = !(ideas.length || tasks.length || s.agent.enabled || sc.at || sc.running || sc.last_at);
}

async function loadClosed(force = false) {
  if (!force && Date.now() - closedAt < CLOSED_EVERY_MS) return;
  closedAt = Date.now();
  try {
    const since = Math.floor(serverNow() - DAY_S);
    const res = await fetch(`/api/cases?since=${since}`, { credentials: "same-origin", cache: "no-store" });
    if (!res.ok) return;
    const body = await res.json();
    closedCases = Array.isArray(body && body.cases) ? body.cases.filter((c) => c && c.closed) : [];
  } catch {
    // the list keeps what it had; the next poll tries again
  }
}

// -- cards ----------------------------------------------------------------------------------------------------

function ageSpan(updated) {
  return el("span", { class: "age", "data-updated": updated || "" }, updated ? "" : "no data");
}

// A card's sections in the order it draws them: those drawn whole, and those of the hosts with nothing to read (the
// server's `folded`), which share its last line. The status keeps every section whole: the detail, a finding's link and a
// tap on a name take theirs from there.
function cardParts(card) {
  const sections = card.sections || [];
  const folded = card.folded || [];
  return { whole: sections.filter((s) => !folded.includes(s.host)), folded: sections.filter((s) => folded.includes(s.host)) };
}

// The times a card shows, in the order of its ages: each whole section's own, then that of the oldest on the shared line.
function cardTimes(card) {
  const { whole, folded } = cardParts(card);
  return [...whole.map((s) => s.updated), ...(folded.length ? [Math.min(...folded.map((s) => s.updated))] : [])];
}

// The line of the hosts with nothing to read: "web1, vps: ok" and the age of the oldest. Each name is that host's own tap, as
// its section is (cardFor).
function foldedEl(card, folded) {
  const names = folded.flatMap((s, i) => [i ? ", " : "", el("span", { class: "fold-host", "data-host": s.host }, nameEl(s.host))]);
  return el("div", { class: "section" }, el("div", { class: "shead" }, el("span", { class: "dot c-green" }),
    el("span", { class: "fold-hosts" }, ...names, ":\u00a0ok"), ageSpan(cardTimes(card).at(-1))));
}

function cardEl(card) {
  const sections = card.sections || [];
  const { whole, folded } = cardParts(card);
  const many = sections.length > 1;
  const color = card.color || "grey";
  const head = el("header", { class: "chead" },
    el("span", { class: `dot c-${color}` }),
    el("h3", {}, card.title || card.id),
    !many && sections[0] ? ageSpan(sections[0].updated) : null);
  const art = el("article", { class: `card c-${color}${hueOf(card.title)}`, tabindex: "0", role: "button", "data-id": card.id,
    "aria-label": `${card.title || card.id}: show details` }, head);
  for (const sec of whole) {
    const box = el("div", { class: "section", "data-host": sec.host || "" });
    if (many) {
      box.append(el("div", { class: "shead" }, el("span", { class: `dot c-${sec.color || "grey"}` }),
        el("span", { class: "shost" }, nameEl(sec.host)), ageSpan(sec.updated)));
    }
    if (sec.grey) box.append(el("p", { class: "grey" }, sec.grey));
    if (sec.markdown) {
      const body = el("div", { class: "md" });
      body.innerHTML = renderMarkdown(sec.markdown, { runId: sec.run_id, card: true, host: sec.host });
      box.append(body);
    } else if (!sec.grey) {
      box.append(el("p", { class: "dim" }, "no data yet"));
    }
    art.append(box);
  }
  if (folded.length) art.append(foldedEl(card, folded));
  return art;
}

// What a card draws, as a signature: a host on the shared line draws its name alone. Not when its tool last ran (`updated`:
// the ages move by themselves), nor which run it was, but for an image, whose address names the run: a tool runs every
// minute and mostly says the same.
function cardSig(card) {
  return JSON.stringify({ ...card, sections: cardParts(card).whole }, function (key, value) {
    return key === "updated" || (key === "run_id" && !String(this.markdown).includes("![")) ? undefined : value;
  });
}

function renderCards(s) {
  const cards = (s.cards || []).slice().sort((a, b) => (a.order ?? 0) - (b.order ?? 0));
  const seen = new Set();
  const els = cards.map((card) => {
    seen.add(card.id);
    const sig = cardSig(card);
    const hit = cardCache.get(card.id);
    if (hit && hit.sig === sig) {    // unchanged: keep its DOM (open folds, a selection, the focus)
      hit.card = card;
      const times = cardTimes(card);
      hit.el.querySelectorAll(".age[data-updated]").forEach((span, i) => {
        span.dataset.updated = times[i] || "";
      });
      return hit.el;
    }
    let e;
    try {
      e = cardEl(card);
      if (hit) keepCharts(hit.el, e);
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
  for (const e of els) fillCharts(e);    // in their place, so before the cards are packed; a chart's history grows with each run
  for (const e of els) packObserver?.observe(e);    // a no-op for a card already observed
  // at once, not at the observer's turn: the tap rule measures right after this draw, and a card just built has one
  // row until it is packed, which moves every card below it for that moment
  if (packObserver) packCards();
}

// Packs the cards (style.css, .cards.packed): each card spans rows to its height, so a short card leaves no
// hole under it. Runs when a card's size changes and after each draw of the cards; one column (a phone) stays a plain grid.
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
    if (t) setText(span, ago(now - t));
  }
  for (const span of document.querySelectorAll(".since[data-since]")) {
    const t = Number(span.dataset.since);
    if (t) setText(span, sinceText(t, now));
  }
  for (const span of document.querySelectorAll(".run-age[data-started]")) {
    const t = Number(span.dataset.started);
    if (t) setText(span, runAge(t, now));
  }
  if (lastStatus) {
    const late = Date.now() - lastAt > 2 * POLL_MS + 5000;
    const says = late ? `last update ${ago((Date.now() - lastAt) / 1000)}` : "";
    const draw = () => setText($("fresh"), says);
    if (!says === !$("fresh").textContent) draw();
    else drawHeld(draw);    // in a full header they are a row of their own: the page under them moves
    if (late) noStatus();
  }
}

// -- charts ---------------------------------------------------------------------------------------------------

const charts = new WeakMap();    // a figure's .plot -> what it is and shows (fillCharts)
let reading = null;    // {c, els}: the chart a finger or the mouse is on, and what it drew over it
const chartSizes = typeof ResizeObserver === "function" ? new ResizeObserver((seen) => requestAnimationFrame(() => {
  const there = [];    // their places got a width (a fold opened), or another one: drawn for it
  for (const { target } of seen) {
    if (!target.isConnected) chartSizes.unobserve(target);
    else there.push(charts.get(target));
  }
  measure(there);
  const unasked = there.filter((c) => !c.data && !ownNumbers(c.spec));
  recall(unasked);
  drawCharts(there);
  for (const c of unasked) loadChart(c);
})) : null;
const CHART_PX = 186;    // a drawing with its words, the most common height: the text under a chart that loads doesn't jump
const KEY_PX = 20;    // the line that says which colour is which, of a chart with a state
const LINES_PX = 114;    // a drawing of several lines, which has no words over it
const KEYED_PX = 160;    // one that has: its key is one line on a laptop and two on a phone. With `scales` three, as high as CHART_PX
const RANGES_PX = 56;    // the row of ranges over a detail's charts, on a phone
const DAY_PX = 21;    // and a row of days

function historyUrl(metric, state, spec, since, points) {
  const q = new URLSearchParams({ metric, points: String(points) });
  if (state) q.set("state", state.metric);
  if (spec.host) q.set("host", String(spec.host));
  if (spec.from) q.set("from", String(spec.from));
  else q.set("since", since);
  if (spec.to) q.set("to", String(spec.to));
  return "/api/history?" + q.toString();
}

// /api/history's answer for each metric of a chart, in their order (a chart of days: the one of /api/days): {error} for a
// refusal, and {error, lost: true} where nothing answered at all. As many slices as its place shows, one every two pixels.
function askHistory(c, since) {
  const points = Math.round((c.width || 346) / 2);
  const { metrics, states } = chartMetrics(c.spec);
  const urls = ofDays(c.spec) ? [daysUrl(c.spec)] : metrics.map((metric, i) => historyUrl(metric, states[i], c.spec, since, points));
  return Promise.all(urls.map(async (url) => {
    try {
      const res = await historyLimit(() => fetch(url, { credentials: "same-origin" }));
      return res.ok ? await res.json() : { error: await errorText(res) };
    } catch {
      return { error: "could not load", lost: true };
    }
  }));
}

// A card is drawn anew when its text changes, which a card with readings does each minute: its charts move over as they are, with
// their drawing and what the mouse reads in it.
function keepCharts(from, to) {
  const old = [...from.querySelectorAll("figure.chart[data-spec]")];
  for (const fig of to.querySelectorAll("figure.chart[data-spec]")) {
    const i = old.findIndex((f) => f.dataset.spec === fig.dataset.spec);
    if (i >= 0) fig.replaceWith(...old.splice(i, 1));
  }
}

// Shows a chart what its window has, asked for once a minute at most: where a figure is new and its history was asked for
// before (a case drawn again, a card opened again), that is drawn at once (recall) and the new answer in its place. A daemon that
// doesn't answer (it restarts) takes no drawing away: the last answer stays, a card's chart is asked for again at the next
// poll, and so is one in a case that has none yet. A figure with no width yet (a closed fold has none in some browsers)
// asks when it gets one (chartSizes).
async function loadChart(c) {
  if (chartSizes && !c.width) return;
  const { since } = c;
  const key = `${since} ${c.key}`;
  let hit = chartCache.get(key);
  if (hit && hit.data) showChart(c, hit.data);
  if (!hit || Date.now() - hit.at >= CHART_CACHE_MS) {
    const before = hit && hit.data;
    hit = { at: Date.now(), data: before };
    chartCache.set(key, hit);
    hit.asked = askHistory(c, since).then((data) => {
      const lost = data.some((d) => d.lost);
      if (lost) hit.at = 0;    // asked again at the next look, however many answers are lost
      hit.data = lost && before ? before : data;
      return hit.data;
    });
  }
  const data = await hit.asked;
  if (c.since === since) showChart(c, data);
}

function showChart(c, data) {
  c.data = data;
  if (reading && reading.c === c) return;    // not under a finger: drawn when it goes (unread)
  drawCharts([c]);
}

// The width of each chart's place. Every one is read before any chart is written, as in drawHeld (all read, then all written:
// one layout): a width read after a chart was drawn has the browser lay the page out again, once for each chart. Drawing and
// asking use what was read here, and read nothing.
function measure(list) {
  for (const c of list) c.width = c.plot.clientWidth;
}

// Gives each chart that has a place what its window was last answered with, so that they are drawn together; loadChart,
// which shows the same, then has nothing to draw.
function recall(list) {
  for (const c of list) if (c.width && !ownNumbers(c.spec)) c.data = chartCache.get(`${c.since} ${c.key}`)?.data || c.data;
}

// Draws those of `list` that have something new to show. A reader who follows the panel's end stays there, as a drawn chart
// is taller than the place held for it: asked once, before the first is written.
function drawCharts(list) {
  const panel = $("panel-body");
  const moves = (c) => panel.contains(c.plot) && !c.plot.closest(".picked");    // a graph of picked numbers keeps its row
  const stay = list.some(moves) && following(panel, ...(caseView && caseView.agent ? [caseView.agent] : []));
  let grew = false;
  for (const c of list) if (drawChart(c) && moves(c)) grew = true;
  if (stay && grew) panel.scrollTop = panel.scrollHeight;
}

// Draws a chart for the width last read of its place (measure), once for the same data and width; true when it drew.
function drawChart(c) {
  const width = c.width || (chartSizes ? 0 : 346);
  const range = c.ranged ? c.since : "";
  const shows = [c.data, width, range];
  if (!width || (!c.data && !ownNumbers(c.spec)) || (c.drawn && c.drawn.every((x, i) => x === shows[i]))) return false;
  if (reading && reading.c === c) reading = null;    // its marks go with the old drawing
  c.drawn = shows;
  const chosen = c.plot.contains(document.activeElement);    // a range's button, tapped with the keyboard
  const place = c.plot.closest(".picked");
  const draw = () => {
    try {
      c.plot.innerHTML = renderChart(c.spec, c.data, { width, now: serverNow(), range, said: c.said, hue: hueOf });
      c.plot.style.minHeight = "";
    } catch (err) {
      chartBroke(c.plot, err);
    }
  };
  if (place) keepingRow(place, draw);
  else draw();
  if (chosen) c.plot.querySelector('[aria-pressed="true"]')?.focus({ preventScroll: true });
  return true;
}

// Draws every chart placeholder under `root`, which is on the page by then (a card, a finished run, new lines of a case), so
// that what was asked for before is there with no moment of "loading". `ranged`: a card's detail, whose charts have the row of
// ranges over them where the block counts back one of those; the chosen one stays while this figure does.
// What one chart throws stays that chart's: it never takes the page's draw or a case's poll with it.
function fillCharts(root, ranged = false) {
  const due = [];    // the new ones, and those that ask again
  for (const fig of root.querySelectorAll("figure.chart[data-spec]")) {
    const plot = fig.querySelector(".plot");
    try {
      const c = fillChart(fig, plot, ranged);
      if (c) due.push(c);
    } catch (err) {
      chartBroke(plot, err);
    }
  }
  measure(due);    // after all that is set on any of them
  recall(due);
  drawCharts(due.filter((c) => !reading || reading.c !== c));    // one under a finger is drawn when it goes (unread)
  for (const c of due) if (!ownNumbers(c.spec)) loadChart(c);
}

function chartBroke(plot, err) {
  console.error("housekeepd chart:", err);
  setText(plot, `chart unavailable: ${err && err.message ? err.message : err}`);    // text, never markup
}

// A figure's chart, set up when it is new; null where there is nothing to draw or to ask for now.
function fillChart(fig, plot, ranged) {
  let c = charts.get(plot);
  if (c) {    // a card's follows its metric (loadChart asks once a minute at most); any other stands as it was opened
    return !ownNumbers(c.spec) && (c.card || (c.data && c.data.some((d) => d.lost))) ? c : null;
  }
  const spec = JSON.parse(fig.dataset.spec);
  const since = typeof spec.since === "string" && spec.since ? spec.since : "24h";    // one that is no text is none
  c = { spec, key: fig.dataset.spec, plot, since, data: null, drawn: null, card: Boolean(fig.closest(".card")),
    said: fig.classList.contains("said"),
    ranged: ranged && !ofDays(spec) && !ownNumbers(spec) && !spec.from && !spec.to && RANGES.some(([r]) => r === since) };
  charts.set(plot, c);
  chartSizes?.observe(plot);
  for (const type of ["pointerdown", "pointermove"]) plot.addEventListener(type, (e) => readUnder(c, e));
  plot.addEventListener("pointercancel", unread);    // the finger scrolls after all
  // beside the page's own listener below: a mouse that leaves the window from a chart, or a page scrolled from under it,
  // moves over nothing else
  plot.addEventListener("pointerleave", (e) => { if (e.pointerType === "mouse") unread(); });
  if (ownNumbers(spec)) return c;
  const hosts = lastStatus && lastStatus.hosts ? lastStatus.hosts.length : 1;    // one result of days is every host's, most often
  const { metrics, states } = chartMetrics(spec);
  const drawings = ofDays(spec) ? (hosts + metrics.length) * DAY_PX : Array.isArray(spec.kinds) ? LINES_PX
    : Array.isArray(spec.colors) ? (Array.isArray(spec.scales) ? CHART_PX : unitsIn(metrics) * KEYED_PX) : metrics.length * CHART_PX + states.filter(Boolean).length * KEY_PX;
  plot.style.minHeight = `${drawings + (c.ranged ? RANGES_PX : 0)}px`;
  if (c.ranged) {
    // one window for the panel: a tap on any row sets every chart in it that has one, so that no row says another one
    plot.addEventListener("click", (e) => {
      const b = e.target.closest(".range");
      if (!b) return;
      const set = [...$("panel-body").querySelectorAll("figure.chart[data-spec]")].map((other) => charts.get(other.querySelector(".plot")))
        .filter((o) => o && o.ranged && o.since !== b.dataset.since);
      for (const o of set) o.since = b.dataset.since;
      measure(set);
      recall(set);
      drawCharts(set);    // the row says it at once; the old drawing stays until the new one is there
      for (const o of set) loadChart(o);
    });
  }
  return c;
}

// The colours of the picked numbers' lines, in the order they are given out: those that are apart for every eye first.
const PICK_HUES = ["blue", "lime", "pink", "violet", "clay", "cyan", "plum", "slate"];
const picked = new WeakMap();    // a detail's place for the graph of its picked numbers -> [{metric, name, hue}], in the order they were picked
const tapped = new WeakMap();    // that place -> the button tapped last, {b, show}: `show`, its drawing is still to be brought into view

// Draws in `place`, over the table, and keeps the row that was tapped last where it stands under the finger, or right under the graph where
// that has grown over it: a graph gets its height when its histories come, and Safari holds nothing in its place by itself. A row
// that the reader has scrolled under the graph is left there. The graph's own scroll box shows the drawing of a number just picked.
function keepingRow(place, draw) {
  const panel = $("panel-body");
  const { b, show } = tapped.get(place);
  const y = () => b.getBoundingClientRect().top;
  const under = () => place.getBoundingClientRect().bottom;
  const top = y();
  const seen = top >= under();
  draw();
  panel.scrollTop += y() - top;
  if (seen && y() < under()) panel.scrollTop -= under() - y();
  const drawing = show && [...place.querySelectorAll(".ch-e")].find((e) => e.textContent.startsWith(`${b.textContent} `))?.closest(".ch");
  if (!drawing) return;
  tapped.set(place, { b, show: false });
  const [box, ch] = [place.getBoundingClientRect(), drawing.getBoundingClientRect()];
  if (ch.bottom > box.bottom) place.scrollTop += ch.bottom - box.bottom;
  else if (ch.top < box.top) place.scrollTop -= box.top - ch.top;
}

// A tap on a stored number in a card's detail (md.js metricsBlock) draws its history over the table, one on more puts those of a unit
// in one graph, and a second tap takes a number out. A line keeps its colour, which its row shows too, while others come and go.
function pickNumber(row) {
  const b = row.querySelector(".pick");
  const table = row.closest("table.picks");
  const place = table.previousElementSibling;
  const { metric } = b.dataset;
  const before = picked.get(place) || [];
  const taken = before.filter((p) => unitOf(metric) && unitOf(p.metric) === unitOf(metric)).map((p) => p.hue);
  const now = before.some((p) => p.metric === metric) ? before.filter((p) => p.metric !== metric)
    : [...before, { metric, name: b.textContent, hue: PICK_HUES.find((h) => !taken.includes(h)) || PICK_HUES[0] }];
  picked.set(place, now);
  const mine = now.find((p) => p.metric === metric);
  b.className = mine ? `pick ch-l h-${mine.hue}` : "pick";
  b.setAttribute("aria-pressed", String(Boolean(mine)));
  // the window that the panel's other charts show, if it has any
  const shown = [...$("panel-body").querySelectorAll("figure.chart[data-spec]")].map((f) => charts.get(f.querySelector(".plot"))).find((c) => c && c.ranged);
  const spec = { metrics: now.map((p) => p.metric), names: now.map((p) => p.name), colors: now.map((p) => p.hue), since: shown ? shown.since : "24h" };
  tapped.set(place, { b, show: Boolean(mine) });
  keepingRow(place, () => {
    if (now.length) place.innerHTML = renderMarkdown(`\`\`\`chart\n${JSON.stringify(spec)}\n\`\`\`\n`, { host: place.dataset.host || null });
    else place.innerHTML = "";
    fillCharts(place, true);
  });
}

// The value under a finger or the mouse: a line at the nearest moment, a dot on the value and a box with both, inside the
// drawing; in one of several lines, a dot on each and all of their values. On a card only a mouse reads: a finger's tap opens the card.
function readUnder(c, e) {
  const box = e.target.closest(".ch-p");
  if (!box) unread();
  if (!box || (c.card && e.pointerType !== "mouse")) return;
  const [data, width] = c.drawn;
  if (ofDays(c.spec)) {
    showDay(c, data, box, e.clientX);
    return;
  }
  const at = readChart(c.spec, data, box.parentNode.dataset.i, e.clientX - box.getBoundingClientRect().left,
    { width, now: serverNow() });
  if (!at) return;
  const line = el("div", { class: "ch-x" });
  const dots = (at.lines || [at]).map(({ y, tone, hue }) => {
    const dot = el("div", { class: `ch-dot${hue === undefined ? tone : ` ch-l${hue}`}` });
    dot.style.left = `${at.x}px`;
    dot.style.top = `${y}px`;
    return dot;
  });
  const tip = at.lines ? el("div", { class: "ch-tip" }, el("span", {}, at.time),
    ...at.lines.map((l) => el("div", {}, el("span", { class: `ch-c ch-l${l.hue}` }), l.name, " ", el("b", {}, l.value), l.word ? ` ${l.word}` : "",
      l.range ? ` ${l.range}` : "")))
    : el("div", { class: "ch-tip" }, el("b", {}, at.value),
      ...[at.word, at.time].filter(Boolean).map((s) => el("span", {}, ` ${s}`)), at.range ? el("div", {}, at.range) : null);
  if (reading && reading.c !== c) unread();
  for (const old of reading ? reading.els : []) old.remove();
  reading = { c, els: [line, ...dots, tip] };
  box.append(line, ...dots, tip);
  line.style.left = `${at.x}px`;
  tip.style.top = `${Math.min(0, box.clientHeight - tip.offsetHeight)}px`;    // one of many lines goes up over the key, not out below
  const room = tip.offsetWidth + 10;    // beside the line, on the side that has the room
  tip.style.left = `${Math.max(0, Math.min(at.x + room <= width ? at.x + 10 : at.x - room, width - room + 10))}px`;
}

// The day of the square under `x`, or the nearest, with its word, under its row; a ring says which it is.
function showDay(c, data, box, x) {
  const squares = [...box.children].filter((s) => s.tagName === "I");
  const k = Math.max(0, squares.findLastIndex((s) => s.getBoundingClientRect().left <= x));
  const day = readDay(data, Number(box.parentNode.dataset.i), k, serverNow());
  const ring = el("div", { class: "day-at" });
  const tip = el("div", { class: "ch-tip" }, el("b", {}, day.value), el("span", {}, ` ${day.range}`));
  if (reading && reading.c !== c) unread();
  for (const old of reading ? reading.els : []) old.remove();
  reading = { c, els: [ring, tip] };
  squares[k].append(ring);
  box.append(tip);
  tip.style.left = `${Math.max(0, Math.min(squares[k].offsetLeft, box.clientWidth - tip.offsetWidth))}px`;
}

function unread() {
  if (!reading) return;
  const { c, els } = reading;
  reading = null;
  for (const e of els) e.remove();
  drawCharts([c]);    // what came in the meantime
}

document.addEventListener("pointerdown", (e) => { if (reading && !reading.c.plot.contains(e.target)) unread(); });
// The mouse's reading ends when it moves off the chart, a finger's stays when it lifts. Heard on the page: a chart that a
// card's redraw moved sends no pointerleave in some browsers.
document.addEventListener("pointermove", (e) => {
  if (e.pointerType === "mouse" && reading && !reading.c.plot.contains(e.target)) unread();
});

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
async function streamRun(box, req, signal, { quietDone = false, ranged = false } = {}) {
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
  // its stored numbers can be picked once it is whole
  const ctx = () => ({ runId, host: req.host || null, tool: req.tool, reads: readsTool, picks: ranged && finished });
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
    tail.innerHTML = renderMarkdown(settler.held, ctx());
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
    fillCharts(out, ranged);
  };
  let res;
  for (let attempt = 0; ; attempt++) {
    try {
      res = await fetch("/api/run", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...req, code: runCode }), signal, credentials: "same-origin" });
    } catch (e) {
      if (signal && signal.aborted) return null;
      setText(foot, "Could not reach housekeepd.");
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
    setText(foot, msg);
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
  setText(foot, d.text);
  foot.className = d.bad ? "run-foot bad" : "run-foot";
  if (quietDone && !d.bad) foot.remove();    // a card's detail: only a failure needs saying
  return done;
}

// -- the detail panel -----------------------------------------------------------------------------------------

function openPanel(title) {
  if (panelAbort) panelAbort.abort();
  panelAbort = new AbortController();
  caseShown = null;    // whoever opens a case says so after this
  caseView = null;
  detailShown = false;    // and a card's detail
  safeShown = false;    // and the safe list, whose polls would draw it over another panel
  setText($("panel-title"), title);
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
  const { body, signal } = openPanel(title);
  $("panel-title").replaceChildren(one ? el("span", {}, `${title} · `, nameEl(hosts[0])) : nameEl(title));
  detailShown = true;
  for (const host of hosts) {
    const box = el("div", { class: "run" });
    body.append(hosts.length > 1 ? el("section", { class: "prun" }, el("h3", {}, nameEl(host)), box) : box);
    const sec = (card.sections || []).find((s) => s && s.host === host);
    if (sec && sec.detail_kept === true) showKept(box, card.tool, host, signal);
    else runDetail(box, card.tool, host, signal);
  }
  if (card.tool === "host" && hosts.length === 1) {
    const notes = el("section", { class: "hostnotes" });
    body.append(notes);
    drawHostNotes(notes, hosts[0], signal);
  }
}

// The tool whose own panel was opened last: {name, box, say, signal}. A button in its box can only be tapped while it is shown.
let toolShown = null;

// A run of the panel's own tool. The first is drawn as it comes; the next one (a tap on a button in its output, runAction)
// takes the place of what is shown once it is whole and its pictures are there, so nothing stacks up and nothing jumps.
// Until then what is shown stays, dimmed, and takes no tap. A run that brought nothing (refused, cut off, out of time) leaves it
// as it was and says why.
async function runShown(req, tapped) {
  const { box, say, signal } = toolShown;
  if (!box.children.length) return streamRun(box, req, signal, { quietDone: true });
  const buttons = [...box.querySelectorAll("button")];
  for (const b of buttons) b.disabled = true;
  box.classList.toggle("waits", true);
  setText(say, "");
  const next = el("div", { class: "run" });
  const done = await streamRun(next, req, signal, { quietDone: true });
  const pictures = done ? [...next.querySelectorAll("img")] : [];
  await Promise.all(pictures.map((img) => {
    img.loading = "eager";    // a lazy one waits to be in view, which it can't be yet
    return img.decode().catch(() => { img.src = img.src; });    // asked for once more, on the page: there it says that it is gone
  }));
  box.classList.toggle("waits", false);
  if (done && next.children[0].innerHTML) {
    box.replaceChildren(...next.children);
    const same = [...box.querySelectorAll("button")].find((b) => b.dataset.action === tapped.dataset.action);
    if (same) same.focus({ preventScroll: true });    // the next Enter turns once more
  } else {
    for (const b of buttons) b.disabled = false;
    setText(say, next.children[next.children.length - 1].textContent || "The run printed nothing.");    // its foot says why
  }
  return done;
}

// A card's detail run, live, as the panel always ran one: resolves to its `done`, or null.
function runDetail(box, tool, host, signal) {
  return streamRun(box, { tool, host, detail: true }, signal, { quietDone: true, ranged: true });
}

// The detail housekeepd kept from the last run of a tool that keeps it (the section's `detail_kept`, GET
// /api/detail): drawn at once, under the server's words for when its run was (`said`), its age (moving, as a card's
// does) and, while the card is grey, why no run since replaced it (`why`), with Run now, which runs it live in its
// place (housekeepd keeps that run's in turn, and its card follows). Anything else (no answer, an older housekeepd, nothing kept after all) runs it live, as a tool that keeps
// none does.
async function showKept(box, tool, host, signal) {
  box.replaceChildren(el("p", { class: "run-foot" }, "Loading…"));
  let kept = null;
  try {
    const q = new URLSearchParams({ tool: String(tool), host: String(host) });
    const res = await fetch(`/api/detail?${q}`, { credentials: "same-origin", cache: "no-store", signal });
    if (res.ok) kept = await res.json();
  } catch {
    kept = null;
  }
  if (signal.aborted) return;
  if (!kept || !kept.kept) {
    runDetail(box, tool, host, signal);
    return;
  }
  const when = el("p", { class: "kept-when" }, kept.said, ", ",
    el("span", { class: "age", "data-updated": kept.at }, ago(serverNow() - kept.at)),
    kept.why ? el("span", {}, `; ${kept.why}`) : null);
  const again = el("button", { type: "button", class: "tap-go kept-run" }, "Run now");
  again.addEventListener("click", async () => {
    const done = await runDetail(box, tool, host, signal);
    if (done) poll();    // that run is the card's now too
  });
  const out = el("div", { class: "md" });
  out.innerHTML = renderMarkdown(kept.output, { runId: kept.run_id, host, tool, reads: readsTool, picks: true });
  box.replaceChildren(el("div", { class: "kept-head" }, when, again), out);
  fillCharts(out, true);
}

// What a fix's confirm says: the server's filled-in label (a finding button's `fix_label`, or `label` when the
// tool has one in /api/tools: a case's fix), the host and the tool's description; else the tool, host and
// arguments. The page never builds the words itself.
function confirmFor(a, label) {
  const t = toolInfo.get(a.tool);
  const words = (typeof a.fix_label === "string" && a.fix_label) || (t && t.label ? label : "");
  return words ? confirmText(a, words, t && t.description) : confirmText(a);
}

// Whether a tool only reads, as the tool list says (the server's `reads`).
function readsTool(name) {
  return Boolean(toolInfo.get(name)?.reads);
}

// A button that only reads (a unit's Log) is a look: no confirm, and no fix of the finding it stands on. A finding's row
// has the server's word on it; a detail's button, drawn from the run's own text, takes the tool list's, when it is drawn
// and, for one drawn before the list came, at the tap.
function onlyReads(a) {
  return a.reads === true || readsTool(a.tool);
}

// A button's run, after its one confirm (onlyReads: none). In a card's detail it runs in place: its line and output in a
// box right under the button's row (the action fence's own element, md.js actionBlock), which a new tap in that row replaces;
// the panel, its title and the rest of the detail stay, so the next button is a tap away, and the box says what
// happened. Once the detail's own run has ended nothing draws it again; a tap before then (milliseconds for the
// shipped cards, whose tools print their whole detail as they exit) can lose its box when that run's stream draws
// what it shows once more: drawLive's redraw of the tail replaces a button in an action fence still open, at the next
// chunk, and drawFinal's redraw of the whole output replaces all of them at the end; the run itself happens. A button
// in an in-place run's output, with the detail still shown, runs in place too, nested, with the same window: until
// that first run's own stream has ended. It streams under the panel's signal, so closing the panel ends its stream,
// as it ends the detail's own (the run goes on to its end on the server). In a tool's own panel a look by that same tool takes
// the old one's place (runShown). Any other button (a finding's on the home page) opens the panel for its run.
async function runAction(a, button) {
  const question = confirmFor(a);
  const look = onlyReads(a);
  if (!look && !ask(question)) return;
  if (look && toolShown && toolShown.name === a.tool && toolShown.box.contains(button)) {
    await runShown({ tool: a.tool, args: a.args || {}, host: a.host, detail: true }, button);
    return;
  }
  const row = button.parentNode;
  let body;
  let signal;
  if (detailShown && $("panel-body").contains(row)) {
    body = el("div", { class: "run-in-place" });
    const old = row.nextElementSibling;
    if (old && old.classList.contains("run-in-place")) old.replaceWith(body);
    else row.after(body);
    signal = panelAbort.signal;
  } else {
    ({ body, signal } = openPanel(a.label));
  }
  const box = el("div", { class: "run" });
  body.append(el("p", { class: "dim" }, question.split("\n")[0].replace(/\?$/, "")), box);
  const req = { tool: a.tool, args: a.args || {} };
  if (!look) req.confirm = true;    // `for` never stands in for the confirm
  if (a.host) req.host = a.host;
  if (!look && a.for && typeof a.for === "object") req.for = a.for;
  const done = await streamRun(box, req, signal);
  if (done && done.offer && typeof done.offer === "object" && !signal.aborted) {
    drawHeld(() => body.append(offerEl(done.offer, "home", () => poll())));    // under the output
  }
  if (done && !look) poll();    // the engine re-runs that host's cards after a fix
}

// -- POSTs that change something -------------------------------------------------------------------------------

// POSTs `body` with the run code to `url`. A refusal for a stale code (housekeepd restarted since the last poll)
// fetches a fresh one and tries once more. Resolves to {ok, status, body} or {ok: false, error}.
async function postJSON(url, body = {}) {
  for (let attempt = 0; ; attempt++) {
    let res;
    try {
      res = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...body, code: runCode }), credentials: "same-origin" });
    } catch {
      return { ok: false, error: "Could not reach housekeepd." };
    }
    if (res.ok) {
      let answer = {};
      try {
        answer = await res.json();
      } catch {
        // an empty answer is fine
      }
      return { ok: true, status: res.status, body: answer || {} };
    }
    const msg = await errorText(res);
    if (res.status === 403 && msg.includes("run code") && attempt === 0) {
      await refreshRunCode();
      continue;
    }
    return { ok: false, status: res.status, error: msg };
  }
}

// A button that POSTs once when tapped (after `question`, when given, is confirmed) and says how it went in `say`.
function tapButton(label, cls, say, work, question) {
  const b = el("button", { type: "button", class: cls }, label);
  b.addEventListener("click", async () => {
    if (question && !ask(question)) return;
    b.disabled = true;
    say.className = "tap-say";
    setText(say, "…");
    const r = await work();
    if (!r.ok) {
      b.disabled = false;
      say.className = "tap-say bad";
      setText(say, r.error);
    }
  });
  return b;
}

// -- the safe list ---------------------------------------------------------------------------------------------

// An offer (O from hkcore/safelist.py): its words, built by the server, and its one button, which approves exactly
// that rule with one tap (no second confirm: the fix before it had its one). `via` says where the tap was: "case",
// "home" or "list"; `after` runs when it was approved. Without its code (never on a page) there is no button.
function offerEl(o, via, after) {
  const say = el("p", { class: "tap-say", role: "status" });
  const words = String(o.words ?? "");
  const button = typeof o.code === "string" && o.code
    ? tapButton(String(o.button ?? ""), "tap offer-run", say, async () => {
        safeBusy++;
        let r;
        try {
          r = await postJSON(`/api/safe/${encodeURIComponent(o.code)}`, { via });
        } finally {
          safeBusy--;
        }
        if (r.ok) {
          setText(say, o.resume ? RESUMED : "Approved: housekeepd does this by itself from the next time it appears.");
          if (after) after(say.textContent);
        }
        return r;
      })
    : null;
  return el("div", { class: "safe-offer" }, el("p", { class: "offer-words" }, withDates(words)),
    button ? el("div", { class: "actions" }, button) : null, say);
}

// A finding that is open already is not the rule's (safelist.py _open_before): its own button fixes it.
const RESUMED = "Resumed: housekeepd does this by itself again, from the next time it appears.";

// Pause, Resume and Remove for one entry (`id`, its rule's `words`); Remove asks once, as a destructive tap does.
// `after(text)` runs when the server took it. `via` says where the tap was ("case"); without it the server reads the
// safe list.
function entryTap(id, verb, words, say, after, via) {
  const [label, done] = { pause: ["Pause", "Paused."], resume: ["Resume", RESUMED], remove: ["Remove", "Removed."] }[verb];
  const question = `Remove this auto-fix? It will not run by itself again.${words ? "\n" + words : ""}`;
  return tapButton(label, "tap", say, async () => {
    safeBusy++;
    let r;
    try {
      r = await postJSON(`/api/safe/entry/${encodeURIComponent(id)}/${verb}`, via ? { via } : {});
    } finally {
      safeBusy--;
    }
    if (r.ok) {
      setText(say, done);
      after(done);
    }
    return r;
  }, verb === "remove" ? question : null);
}

const VIA = { push: "from a push", case: "on the case page", home: "on the home page", list: "on the safe list",
  hk: "with hk" };

// An age the page keeps moving (updateAges), as a node of its own.
function ageEl(t, now) {
  return el("span", { class: "age", "data-updated": t }, ago(now - t));
}

// Text pieces and age nodes as nodes, joined by " · " (each text in a span of its own, so its place holds).
function metaEls(parts) {
  const out = [];
  for (const part of parts) {
    if (!part.length) continue;
    if (out.length) out.push(el("span", {}, " · "));
    for (const p of part) out.push(typeof p === "string" ? el("span", {}, withDates(p)) : p);
  }
  return out;
}

function whoWhen(verb, w, now) {
  if (!w || typeof w !== "object") return [];
  const where = VIA[w.via] ?? String(w.via ?? "");    // any other as it is: a turn's is "by Claude Code, working on case 12"
  const text = `${verb} ${where}`.trimEnd();
  return typeof w.at === "number" ? [text + " ", ageEl(w.at, now)] : [text];
}

// One entry (E from hkcore/safelist.py): the host and the rule's words, then its state, who approved it and
// when, its last run and how many runs (the ages move with updateAges); why it can't run, when it can't; its taps.
function safeEntryEl(e, now, say, after) {
  const paused = e.state === "paused";
  const reason = e.pause_reason ? `: ${e.pause_reason}` : "";
  const state = !paused ? [String(e.state || "")]
    : typeof e.paused_at === "number" ? ["paused ", ageEl(e.paused_at, now), reason] : ["paused" + reason];
  const lr = e.last_run && typeof e.last_run === "object" ? e.last_run : null;
  const result = lr ? `: ${lr.result || "?"}${lr.reason ? ` (${lr.reason})` : ""}` : "";
  const last = !lr ? ["not run yet"]
    : typeof lr.started === "number" ? ["last run ", ageEl(lr.started, now), result] : ["last run " + result];
  const runs = Number.isInteger(e.runs) ? [`${e.runs} run${e.runs === 1 ? "" : "s"}`] : [];
  const meta = metaEls([state.filter((p) => p !== ""), whoWhen("approved", e.approved, now),
    e.resumed ? whoWhen("resumed", e.resumed, now) : [], last, runs]);
  const words = String(e.words ?? "");
  return el("li", { class: `safe-entry${paused ? " paused" : ""}`, "data-entry": e.id },
    el("span", { class: "ftext" }, e.host ? hostsEl(e.host) : null, withDates(words)),
    el("span", { class: "safe-meta dim" }, meta),
    e.cant_run ? el("span", { class: "safe-cant error" }, `can't run: ${e.cant_run}`) : null,
    el("span", { class: "actions" }, entryTap(e.id, paused ? "resume" : "pause", words, say, after),
      entryTap(e.id, "remove", words, say, after)));
}

let safeShown = false;    // the panel shows the safe list
let safeDrawn = "";    // the /api/safe answer last drawn: a poll redraws only when it changed
let safeSay = null;    // the safe list's status line, whose text a poll's redraw keeps
let safeBusy = 0;    // safe-list taps in flight: a poll never redraws under them

export async function openSafe() {
  const { body, signal } = openPanel("Safe list");
  caseShown = null;
  safeShown = true;
  body.append(el("p", { class: "dim" }, "Loading…"));
  await drawSafe(signal);
}

// Draws the safe list. `fromPoll`: the 15 s poll's redraw, which keeps the status line and skips an unchanged list
// (its ages move with updateAges) and a tap in flight.
async function drawSafe(signal, message = "", fromPoll = false) {
  let data;
  try {
    const res = await fetch("/api/safe", { credentials: "same-origin", cache: "no-store", signal });
    if (!res.ok) throw new Error(await errorText(res));
    data = await res.json();
  } catch (e) {
    if ((signal && signal.aborted) || fromPoll) return;    // a poll that missed keeps what is shown
    $("panel-body").replaceChildren(el("p", { class: "error" }, `Could not load the safe list: ${e.message}`));
    return;
  }
  if ((signal && signal.aborted) || !safeShown) return;
  const drawn = JSON.stringify(data);
  if (fromPoll && (drawn === safeDrawn || safeBusy)) return;
  safeDrawn = drawn;
  const now = serverNow();
  const entries = Array.isArray(data && data.entries) ? data.entries.filter((e) => e && typeof e === "object") : [];
  const paused = new Set(entries.filter((e) => e.state === "paused").map((e) => e.id));
  // a paused entry's Resume and its resume offer do the same: the entry's row keeps the one button
  const offers = (Array.isArray(data && data.offers) ? data.offers : [])
    .filter((o) => o && typeof o === "object" && !(o.resume && paused.has(o.entry)));
  const say = el("p", { class: "tap-say", role: "status" }, message);
  safeSay = say;
  const redraw = (text) => {
    if (safeShown && $("panel").open && panelAbort) drawSafe(panelAbort.signal, text);
    poll();    // the findings' "(auto-fix on)" changes with it
  };
  drawHeld(() => $("panel-body").replaceChildren(
    el("p", { class: "dim hint" }, "Fixes housekeepd runs by itself, at most once a day, when the problem they fixed " +
      "comes back. A failure pushes and pauses the fix."),
    entries.length ? el("ul", { class: "safe-list" }, entries.map((e) => safeEntryEl(e, now, say, redraw)))
      : el("p", { class: "dim" }, "No auto-fixes yet. One is offered after a fix button works."),
    el("h3", { class: "case-h" }, "Open offers"),
    offers.length ? el("ul", { class: "safe-list" }, offers.map((o) => el("li", { class: "safe-offer-row" },
      o.host ? hostsEl(o.host) : null,
      offerEl({ ...o, button: "Approve" }, "list", redraw)))) : el("p", { class: "dim" }, "None."),
    say));
}

// -- the case view --------------------------------------------------------------------------------------------

function hhmm(ts, now) {
  const d = wall(ts);
  const pad = (n) => String(n).padStart(2, "0");
  return now - ts > DAY_S * 0.9 ? `${pad(d.month)}-${pad(d.day)} ${hourLabel(d)}` : hourLabel(d);
}

const LINE_PREFIX = new Set(["opened", "closed", "resolved", "attention", "opened case", "no verdict", "fix dropped", "settled", "suggestions", "joined", "again", "withdrew"]);

function lineText(ln, name) {
  if (ln.kind === "verdict") return `${name} triaged`;
  const text = String(ln.text ?? "");
  return LINE_PREFIX.has(ln.kind) ? `${ln.kind}: ${text}` : text;
}

// Lines our own code writes about another case (cases.py). In these kinds its number is the first in the line: a repeat
// counted here or there, a suggestion withdrawn, a case opened from this one. The other kinds hold anyone's words too, so
// there the line must start with our own up to the number: the look or scout that raised this case or the look that resolved
// it, what a look says of another, and whose tap it was when a Claude turn's. That number is a link to it.
const NAMES_CASE = new Set(["again", "repeats", "withdrew", "opened case"]);
const OUR_WORDS = new RegExp("^(?:opened: from (?:the scout, )?|resolved: by the daily look, |attention: (?:still open as |resolved |not resolved: )|"
  + "(?:resolved: |accepted |(?:its note )?dismissed |kept as a task |closed: withdrawn )by Claude Code, working on )(?=case \\d)");
function lineWords(ln, text) {
  const ours = NAMES_CASE.has(ln.kind) ? "" : OUR_WORDS.exec(text)?.[0];
  const m = ours === undefined ? null : /\bcase (\d{1,12})/.exec(text.slice(ours.length));
  if (!m) return withDates(text);
  const at = ours.length + m.index;
  return [el("span", {}, withDates(text.slice(0, at))), el("a", { href: `#case/${m[1]}`, class: "caselink" }, m[0]),
    el("span", {}, withDates(text.slice(at + m[0].length)))];
}

// A folded output: its summary is the line, its body the output through the renderer (images from the run's
// folder; one cleaned away since shows as a dim line, see the error listener below). Never a button, for any line
// kind: what a fold holds is a record, and a planted action fence in it is text.
function foldEl(summary, ln) {
  const d = el("details", { class: "tl-fold", "data-fold": ln.id }, el("summary", {}, summary));
  if (ln.detail) {
    const body = el("div", { class: "md" });
    body.innerHTML = renderMarkdown(String(ln.detail), { runId: ln.run_id, noButtons: true, at: ln.ts });
    d.append(body);
  } else {
    d.append(el("p", { class: "dim" }, String(ln.gone ?? "no output")));
  }
  return d;
}

// A fold whose body is raw text: a <pre> by el(), so nothing is markup and every character is as it came but
// hkcore/blocks.py BIDI, written out as escapes.
function plainFold(ln, text) {
  return el("details", { class: "tl-fold", "data-fold": ln.id }, el("summary", {}, text),
    el("pre", { class: "tool-out" }, String(ln.detail)));
}

// One timeline line. What Claude says, and what a person or the daemon said to it, never goes near the data blocks:
// `you`, `asked` and `agent` are plain text, `claude` is text-only markdown, a `claude-tool` is a plain <pre>. So is
// the excerpt of a capture (an `opened` or `joined` line with a detail): log lines from outside, which no tool shaped. A
// triage tool's output keeps its markdown and colours.
// How they read: Claude's words are the main text, the whole width, under a "Claude · HH:MM" header when the speaker
// changes; a person's words are a box under "You · HH:MM"; everything else is a log line (time, then smaller, muted
// text), and Claude's tool calls are compact rows (callEl). `spoke`: Claude has spoken since the last line that was
// neither Claude's words nor one of its tool calls, so its words need no header again; any other line, a person's
// words above all, ends the turn, and Claude's next words name it again.
const SAID = { claude: "Claude", you: "You" };
function lineEl(ln, now, name, spoke = false) {
  if (ln.kind === "claude-tool") return callRow([ln], now);
  const text = lineText(ln, name);
  if (ln.kind in SAID) {
    const head = ln.kind === "you" || !spoke
      ? el("div", { class: "tl-who" }, el("span", { class: "who" }, SAID[ln.kind]), el("span", { class: "tl-t" }, hhmm(ln.ts, now)))
      : null;
    let body;
    if (ln.kind === "claude") {
      body = el("div", { class: "md tl-claude" });
      body.innerHTML = renderMarkdown(text, { textOnly: true, at: ln.ts, said: saidChart });
    } else {
      body = el("div", { class: "tl-x tl-you" }, text);
    }
    return el("li", { class: `tl tl-said tl-said-${ln.kind}`, "data-kind": ln.kind }, head, body);
  }
  const tone = ln.kind === "opened" && /^fail\b/.test(String(ln.text)) ? " c-fail" : "";
  let body;
  if (ln.kind === "asked" || ln.kind === "agent") {
    body = el("span", { class: `tl-x tl-${ln.kind}` }, text);
  } else if ((ln.kind === "opened" || ln.kind === "joined") && ln.detail) {
    body = plainFold(ln, text);
  } else {
    body = ln.detail ? foldEl(text, ln) : el("span", { class: "tl-x" }, lineWords(ln, text));
  }
  return el("li", { class: `tl tl-log${tone}`, "data-kind": ln.kind }, el("span", { class: "tl-t" }, hhmm(ln.ts, now)), body);
}

// A tool call's line as AgentRunner._tool_label writes it: `Bash: <command>`, `<Tool>: <what it works on>`, or the bare
// name. The name is ours to find, by this rule; anything else is all argument.
const CALL_NAME = /^([A-Za-z_][\w.-]*)(?:: ([\s\S]*))?$/;
function callParts(text) {
  const m = CALL_NAME.exec(text);
  return m ? { name: m[1], arg: m[2] ?? "" } : { name: "", arg: text };
}

// The name and argument of a call: the name stands out, the argument is one clipped line until its fold opens (CSS).
function callHead(ln) {
  const { name, arg } = callParts(String(ln.text ?? ""));
  return [name ? el("span", { class: "call-name" }, name) : null, arg ? el("span", { class: "call-arg" }, arg) : null];
}

// One tool call: a compact row, and one tap shows the whole argument (it wraps in the open summary) and the output.
function callEl(ln) {
  return el("details", { class: "tl-fold tl-call", "data-fold": ln.id }, el("summary", {}, callHead(ln)),
    ln.gone ? el("p", { class: "dim" }, String(ln.gone))    // the server's words for one dropped since (cases.py)
      : el("pre", { class: "tool-out" }, String(ln.detail ?? "")));
}

// Claude's tool calls with no words between them: one call is its own row; a run of them is one fold, whose summary
// says how many and names the newest, so a turn's progress shows without opening it, and the words around it stay
// close (see docs/design.md, A conversation on the page). The li keeps its lines, so a poll can add to the run.
function callRow(calls, now) {
  const first = calls[0];
  const body = calls.length === 1 ? callEl(first)
    : el("details", { class: "tl-fold tl-run", "data-fold": first.id === undefined ? null : `run-${first.id}` },
      el("summary", {}, el("span", { class: "run-count" }, `${calls.length} tool calls ·`), callHead(calls[calls.length - 1])),
      el("div", { class: "tl-calls" }, calls.map(callEl)));
  const li = el("li", { class: "tl tl-log tl-call-row", "data-kind": "claude-tool" }, el("span", { class: "tl-t" }, hhmm(first.ts, now)), body);
  li.calls = calls;
  return li;
}

// The timeline's lines; `offer`, when given, goes right under the last fix line (at the end when there is none).
// `spoke` is the state after the line before the first of these (a poll's lines follow what is drawn); each li carries
// the state after it in data-spoke.
function timelineEls(lines, now, name, offer = null, spoke = false) {
  const out = [];
  let fixAt = -1;
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i];
    if (ln.kind === "tool" || ln.kind === "claude-tool") {    // a run of the model's or of Claude's tool calls
      const group = [];
      while (i < lines.length && lines[i].kind === ln.kind) group.push(lines[i++]);
      i--;
      if (ln.kind === "claude-tool") {
        out.push(callRow(group, now));
        out[out.length - 1].dataset.spoke = spoke ? "1" : "";
        continue;
      }
      spoke = false;
      const fold = el("details", { class: "tl-fold", "data-fold": ln.id === undefined ? null : `tools-${ln.id}` },
        el("summary", {}, `${name} ran ${group.length} tool${group.length === 1 ? "" : "s"}`),
        el("div", { class: "tl-tools" }, group.map((g) => foldEl(String(g.text ?? ""), g))));
      out.push(el("li", { class: "tl tl-log", "data-kind": "tool" }, el("span", { class: "tl-t" }, hhmm(ln.ts, now)), fold));
      out[out.length - 1].dataset.spoke = "";
      continue;
    }
    out.push(lineEl(ln, now, name, spoke));
    spoke = ln.kind === "claude";
    out[out.length - 1].dataset.spoke = spoke ? "1" : "";
    if (ln.kind === "fix") fixAt = out.length;
  }
  if (offer) out.splice(fixAt < 0 ? out.length : fixAt, 0, el("li", { class: "tl tl-offer" }, offer));
  return out;
}

// A poll's new lines, after what the timeline has: calls that continue the run it ends with join that run (its count and
// newest call move, and its open folds stay open), the rest follow it.
function appendLines(list, lines, now, name) {
  const last = list.children[list.children.length - 1];
  let rest = lines;
  if (last && last.calls && lines.length && lines[0].kind === "claude-tool") {
    let k = 0;
    while (k < lines.length && lines[k].kind === "claude-tool") k++;
    const open = new Set([...last.querySelectorAll(".tl-fold[data-fold]")].filter((d) => d.open).map((d) => d.dataset.fold));
    const merged = callRow([...last.calls, ...lines.slice(0, k)], now);
    const folds = merged.querySelectorAll(".tl-fold[data-fold]");
    for (const d of folds) if (open.has(d.dataset.fold)) d.open = true;
    if (open.size && folds[0].className.split(" ").includes("tl-run")) folds[0].open = true;    // a call being read stays in sight
    merged.dataset.spoke = last.dataset.spoke;    // calls leave the speaker as it was
    last.replaceWith(merged);
    rest = lines.slice(k);
  }
  const drawn = [...list.children].reverse().find((li) => li.dataset.spoke !== undefined);    // the offer li has none
  list.append(...timelineEls(rest, now, name, null, !!(drawn && drawn.dataset.spoke)));
  fillCharts(list);
}

let caseShown = null;    // the id of the case the panel shows
let caseView = null;    // its view, once it is drawn
let drawSeq = 0;    // only the latest draw asked for lands
const caseViews = new Map();    // case id -> what outlives a redraw: the reply box's draft, the live and prompt regions

// The reader is at the bottom of the panel (a little short of it counts). One who has scrolled up is reading something:
// the scroll stays where it is.
function atBottom(panel) {
  return panel.scrollHeight - panel.scrollTop - panel.clientHeight <= 40;
}

// Whether what comes next is followed to the panel's end: only for a reader at the end who had scrolled there, or while a
// turn runs (of the agent before or after it). A page that fits its panel is at its end without anyone going there: a
// verdict that lands on it must not scroll the why away.
function following(panel, ...agents) {
  return atBottom(panel) && (panel.scrollTop > 0 || agents.some((a) => turnOn(a.state)));
}

export async function openCase(id) {
  const cid = Number(id);
  if (!Number.isInteger(cid) || cid <= 0) return;
  const { body, signal } = openPanel(`case ${cid}`);
  caseShown = cid;
  body.append(el("p", { class: "dim" }, "Loading…"));
  await drawCase(cid, signal);
}

function viewOf(cid) {
  let v = caseViews.get(cid);
  if (!v) {
    v = { cid, live: el("div", { class: "agent-live" }), prompts: el("div", { class: "agent-prompts" }), reply: null,
      whole: new Map(), review: null, timeline: null, say: null, after: 0, key: "", agent: null, liveSig: "", run: 0,
      fix: null, checking: false };
    caseViews.set(cid, v);
  }
  return v;
}

function foldsOpen() {
  return new Set([...$("panel-body").querySelectorAll(".tl-fold[data-fold]")].filter((d) => d.open).map((d) => d.dataset.fold));
}

// Draws the case. A redraw keeps what the eye and the thumb are on: elements that stay aren't touched (the reply box,
// so its draft, focus and caret), and the open folds and the scroll position come back. True when it drew. A redraw
// that can't load leaves the page as it is: only a first draw has nothing to lose.
async function drawCase(cid, signal, message = "") {
  const seq = ++drawSeq;
  let c;
  try {
    const res = await fetch(`/api/cases/${cid}`, { credentials: "same-origin", cache: "no-store", signal });
    if (!res.ok) throw new Error(await errorText(res));
    c = await res.json();
  } catch (e) {
    if ((signal && signal.aborted) || (caseView && caseView.cid === cid)) return false;
    $("panel-body").replaceChildren(el("p", { class: "error" }, `Could not load case ${cid}: ${e.message}`));
    return false;
  }
  if ((signal && signal.aborted) || caseShown !== cid || seq !== drawSeq) return false;
  setZone(c.zone);    // here too: a case opened from a push can be drawn before the first status
  const now = serverNow();
  const view = viewOf(cid);
  const body = $("panel-body");
  const top = body.scrollTop;
  if (caseView !== view) view.fix = null;    // opened again: a fix tapped back then has long told how it went
  const follow = caseView === view && following(body, view.agent, c.agent);
  const open = caseView === view ? foldsOpen() : new Set();
  const busy = turnOn(c.agent.state) || c.agent.prompts.length > 0;
  const opened = caseView !== view;
  const counts = c.lines.some((ln) => ln.kind === "again");    // its title ends with the count, where a cut would fall
  drawHeld(() => {
    $("panel-title").replaceChildren(
      dotEl(caseLevel(c), c.quiet),
      el("span", { class: counts ? "case-title counts" : "case-title" }, el("span", {},    // one element: a phone's clamp makes a row of each
        nameEls(hostsOf(c)), el("span", {}, `${hostsOf(c).length ? "" : "?"} · ${c.title || "case " + cid}`))));
    syncChildren(body, caseEls(c, now, message, view));
    for (const d of body.querySelectorAll(".tl-fold[data-fold]")) if (open.has(d.dataset.fold)) d.open = true;
    fillCharts(body);
    const toBottom = follow || (caseView !== view && busy);
    caseView = view;
    view.after = highestLine(c.lines, 0);
    view.key = pollKey(c);
    drawLive(view, c.agent, now);
    takePrompts(view, c.agent);
    // A case opened with a turn going or a prompt waiting starts at the bottom, where the reply and the answer are, so
    // that following new text works; any other case opens at the top. Set once all is drawn: on a first open the prompt
    // and the live line fill in only now, and set before them the panel landed a prompt's height short of its end.
    body.scrollTop = toBottom ? body.scrollHeight : top;
  }, opened);
  pollCase(cid, signal);
  return true;
}

// -- the conversation ---------------------------------------------------------------------------------------------

const TURN_STATES = new Set(["queued", "running", "waiting", "closing"]);

// A turn on the case: at work, or waiting out a limit.
function turnOn(state) {
  return TURN_STATES.has(state) || state === "limited";
}

function pollEvery(view) {
  return TURN_STATES.has(view.agent.state) || (view.fix && !view.fix.words) ? CASE_POLL_MS : CASE_IDLE_MS;
}

const STARTED = "Started: the result lands here and in a push.";    // said until the fix's own line is in

// How the fix tapped on this open page went, once one of `lines` says it: its own line, in the server's words, which the
// bar over the taps then shows. A line that only tells of a start, an offer or a changed button is no end. True when
// this call found it.
function hearFix(view, lines) {
  if (!view.fix || view.fix.words) return false;
  const end = lines.find((ln) => ln.kind === "fix" && ln.id > view.fix.after && !/^fix (started|offered|changed): /.test(ln.text));
  if (end) view.fix.words = end.text;
  return Boolean(end);
}

// What a poll can't just append: when it changes, the case is drawn again. Of the conversation, its state's kind; of the
// case itself every field (the verdict, the fix, an offer, the taps, how it closed), but its lines, what a turn writes as
// it goes (`why`, `agent_*`) and what a poll leaves out. hk tui reads a case whole again by the same rule.
const POLLED_APART = /^(lines|why|agent.*|evidence|proposal)$/;
function pollKey(c) {
  const { state, enabled, session, limit_text } = c.agent;
  return JSON.stringify([TURN_STATES.has(state) ? "turn" : state, enabled, session, limit_text,
    Object.entries(c).filter(([k]) => !POLLED_APART.test(k))]);
}

// `after` is the highest id seen, never the last line's: a clock stepping back reorders a whole case's lines.
function highestLine(lines, from) {
  return Math.max(from, ...(Array.isArray(lines) ? lines : []).map((ln) => Number(ln.id) || 0));
}

// How long the running tool has been at it, moved by updateAges.
function runAge(started, now) {
  const age = ago(now - started);
  return age === "just now" ? "(just started)" : `(${age.replace(" ago", "")})`;
}

// What is happening right now: the block Claude is writing, the tool it is running, and its subagents at work (`helpers`,
// which run on when the main turn has said its words). The texts come from the server; Claude's are shown as Claude's
// words, never as the page's own.
function liveEl(agent, now) {
  const live = agent.live || {};
  const box = el("div", { class: "live" });
  // a turn with nothing to show yet: the server says so in its own words, so a silence isn't only a Stop button
  if (agent.working) box.append(el("p", { class: "running working" }, String(agent.working)));
  if (live.text) {
    const words = el("div", { class: "md tl-claude" });
    words.innerHTML = renderMarkdown(String(live.text), { textOnly: true });
    box.append(words);
  }
  if (live.tool) {
    const t = Number(live.tool.started);
    box.append(el("p", { class: "running" }, "Running: ", el("code", {}, String(live.tool.text ?? "")), " ",
      el("span", { class: "run-age", "data-started": t }, runAge(t, now))));
  }
  if (agent.helpers) box.append(el("p", { class: "running helpers" }, String(agent.helpers)));
  return box.children.length ? box : null;
}

// Replaces the live region, only when what it says changed (true then). `lost`: why the last poll got no answer.
function drawLive(view, agent, now, lost = "") {
  view.agent = agent;
  const sig = JSON.stringify([agent && agent.live, agent && agent.working, agent && agent.helpers, lost]);
  if (sig === view.liveSig) return false;
  view.liveSig = sig;
  const box = liveEl(agent, now);
  view.live.replaceChildren(...(box ? [box] : []),
    ...(lost ? [el("p", { class: "dim" }, `Not updating (${lost}): trying again.`)] : []));
  return true;
}

// A question's form: each question's options as buttons, with an Other box beside them. A typed text and a chosen option
// are exclusive for that question. A lone single choice answers on its tap; otherwise Send waits for every question.
// What is drawn is the server's `shown` of a question and of an option (a bidi mark written out as an escape); what is
// sent is its `question` and `label`, the words the server matches an answer by.
// `send(answers)` posts; `changed()` says the form may have become ready; `warn(text)` says what is missing when Send is
// tapped too early. Returns the elements, `ready()` and `submit()`.
function questionsForm(p, send, changed, warn) {
  const asked = p.questions;
  const lone = asked.length === 1 && !asked[0].multiSelect;
  const rows = asked.map((q) => ({ q, picks: new Set(), buttons: [], box: null }));
  const answerOf = ({ q, picks, buttons, box }) => {
    if (box.value.trim()) return { text: box.value };
    if (!picks.size) return null;
    const chosen = buttons.map(([label]) => label).filter((label) => picks.has(label));    // the options' order, not the taps'
    return q.multiSelect ? chosen : chosen[0];
  };
  const answers = () => {
    const out = {};
    for (const row of rows) {
      const answer = answerOf(row);
      if (answer === null) return null;
      out[row.q.question] = answer;
    }
    return out;
  };
  const ready = () => answers() !== null;
  const submit = () => {
    if (ready()) {
      send(answers());
      return;
    }
    const left = rows.find((row) => answerOf(row) === null);
    warn(`Still to answer: ${left.q.shown} Pick an option, or type your own.`);
    left.box.focus();
  };
  const draw = (row) => {
    for (const [label, b] of row.buttons) b.setAttribute("aria-pressed", String(row.picks.has(label)));
    changed();
  };
  const els = rows.map((row) => {
    const { q } = row;
    row.box = el("input", { type: "text", class: "q-other", placeholder: "Other", "aria-label": `Other: ${q.shown}`,
      autocomplete: "off", enterkeyhint: "send" });
    row.box.addEventListener("input", () => {
      if (row.box.value.trim()) row.picks.clear();
      draw(row);
    });
    row.box.addEventListener("keydown", (e) => {
      if (e.key !== "Enter" || e.isComposing) return;    // an Enter that ends a composition picks the words, no more
      e.preventDefault();
      submit();
    });
    for (const o of q.options) {
      const label = String(o.label ?? "");
      const b = el("button", { type: "button", class: "q-opt", "aria-pressed": "false" },
        el("span", { class: "q-label" }, String(o.shown ?? "")),
        o.description ? el("span", { class: "q-desc" }, String(o.description)) : null);
      b.addEventListener("click", () => {
        row.box.value = "";
        if (q.multiSelect && row.picks.has(label)) row.picks.delete(label);
        else {
          if (!q.multiSelect) row.picks.clear();
          row.picks.add(label);
        }
        draw(row);
        if (lone) submit();
      });
      row.buttons.push([label, b]);
    }
    return el("div", { class: "q" }, q.header ? el("p", { class: "q-header dim" }, String(q.header)) : null,
      el("p", { class: "q-text" }, String(q.shown ?? "")),
      el("div", { class: "q-opts" }, row.buttons.map(([, b]) => b)), row.box);
  });
  return { els, ready, submit, buttons: rows.flatMap((row) => row.buttons.map(([, b]) => b)) };
}

// One open prompt. `where` is "case", where `p` is the whole one, or "need", where `p` is the status's cut copy: there
// what the eye reads is what runs only when it is not cut, so only then does it get Allow; otherwise, and for a
// question or a plan, it is a link to the case page. A prompt that `differs` (the server's door changed what would run)
// never gets Allow: it says the server's `allow_why` and offers Deny. What is drawn is the server's text and its
// `mark`, as sent: a character the eye can't read as it runs is already an escape in it. Under Claude's description
// is the server's line on why Claude Code asked (`why`), on the case page and in Needs you alike.
// The tap on Allow is the approval, so it has no confirm. Everything here is text; only a plan goes through the
// text-only renderer.
function promptEl(p, where) {
  const onCase = where === "case";
  const toCase = !onCase && (p.kind !== "tool" || p.cut || p.differs);
  const box = el("div", { class: "prompt" });
  if (!onCase) {    // a half-awake reader needs to know which conversation this is about before they tap
    box.append(el("p", { class: "prompt-title" }, p.host ? hostsEl(p.host) : null,
      el("a", { href: `#case/${p.case}`, class: "caselink" }, p.title || `case ${p.case}`)));
  }
  box.append(el("p", { class: "prompt-say" }, String(p.say ?? "")));
  if (p.subagent) box.append(el("p", { class: "prompt-sub dim" }, `subagent ${p.subagent}`));
  if (p.kind === "plan") {
    if (onCase) {
      const plan = el("div", { class: "md prompt-plan" });
      plan.innerHTML = renderMarkdown(String(p.shown ?? ""), { textOnly: true });
      box.append(plan);
    }
  } else if (p.kind !== "question") {
    const code = `${p.shown ?? ""}${p.cut ? "…" : ""}`;
    // several lines get their numbers, as in the review: a wrap and a newline must not draw alike
    box.append(code.includes("\n") ? codeEl(code) : el("pre", { class: "tool-out" }, code));
  } else if (!onCase) {
    for (const q of p.questions) box.append(el("p", { class: "q-text" }, String(q.shown ?? "")));
  }
  if (p.mark) box.append(el("p", { class: "prompt-mark" }, String(p.mark)));
  if (p.allow_why) box.append(el("p", { class: "prompt-differs" }, String(p.allow_why)));
  if (p.description) box.append(el("p", { class: "prompt-desc dim" }, `Claude's description: ${p.description}`));
  if (p.why) box.append(el("p", { class: "prompt-why" }, String(p.why)));    // why Claude Code asked, as the server says it
  if (!onCase) {    // every row leads to its case, a plain one too, so there is always a way to why
    const words = p.kind === "question" ? "Answer on the case page" : p.kind === "plan" ? "Read the plan on the case page"
      : p.allow_why ? "Deny it on the case page" : toCase ? "Read the whole command on the case page" : "Open the case";
    box.append(el("p", {}, el("a", { href: `#case/${p.case}`, class: "caselink" }, words)));
  }
  if (toCase) return box;
  const say = el("p", { class: "tap-say", role: "status" });
  const taps = [];
  let busy = false;
  let form = null;
  let sendTap = null;
  const draw = () => {
    for (const b of taps) b.disabled = busy;
    if (form) for (const b of form.buttons) b.disabled = busy;
    if (sendTap) sendTap.disabled = busy;
  };
  const parts = el("div", { class: "prompt-taps" });
  const answer = async (body, done) => {
    if (busy) return;
    busy = true;
    draw();
    say.className = "tap-say";
    setText(say, "…");
    const r = await postJSON(`/api/prompts/${p.id}`, body);
    if (!r.ok && r.status !== 410) {
      busy = false;
      draw();
      say.className = "tap-say bad";
      setText(say, r.error);
      return;
    }
    const text = r.ok ? done : "already answered";
    drawHeld(() => {    // what stood under this row slides up
      setText(say, text);
      parts.remove();    // nothing is left to tap; on Needs you the row stays for one poll, so this can be read
    });
    const row = onCase ? null : promptCache.get(p.id);
    if (row) row.linger = 1;
    refreshCase(p.case, text);
    poll();
  };
  const tap = (label, cls, work) => {
    const b = el("button", { type: "button", class: `tap ${cls}` }, label);
    b.addEventListener("click", work);
    taps.push(b);
    return b;
  };
  if (p.kind === "question") {
    form = questionsForm(p, (answers) => answer({ allow: true, answers }, "Sent."), draw, (text) => {
      say.className = "tap-say bad";
      setText(say, text);
    });
    sendTap = el("button", { type: "button", class: "tap prompt-send" }, "Send answers");
    sendTap.addEventListener("click", form.submit);
    parts.append(...form.els, el("div", { class: "actions" }, sendTap));
  }
  const asks = p.kind === "question";    // its button says "Don't answer": so does the box over it
  const ifNot = asks ? "if you don't answer" : "if you deny";
  const reason = el("input", { type: "text", class: "prompt-reason", placeholder: `Reason, ${ifNot} (optional)`,
    "aria-label": `Reason, ${ifNot} (optional)`, autocomplete: "off" });
  const deny = () => {
    const message = reason.value.trim();
    answer({ allow: false, ...(message ? { message } : {}) }, "Denied.");
  };
  parts.append(reason, el("div", { class: "actions" },
    p.kind === "question" || p.allow_why ? null : tap("Allow", "prompt-allow", () => answer({ allow: true }, "Allowed.")),
    tap(p.kind === "question" ? "Don't answer" : "Deny", "prompt-deny", deny)));
  box.append(parts, say);
  draw();
  return box;
}

// Needs you's rows: one element per prompt id, whatever each poll brings, so what is typed in it stays. One just answered
// stays for one more poll, with what became of it and no taps.
function promptRows(list) {
  const seen = new Set(list.map((p) => p.id));
  const out = list.map((p) => {
    let hit = promptCache.get(p.id);
    if (!hit) {
      const box = promptEl(p, "need");
      hit = { el: el("li", { class: "prompt-row" }, box), linger: 0 };
      promptCache.set(p.id, hit);
    }
    return hit;
  });
  for (const [id, hit] of [...promptCache]) {
    if (seen.has(id)) continue;
    if (hit.linger-- > 0) out.push(hit);
    else promptCache.delete(id);
  }
  return out.map((hit) => hit.el);
}

function drawPrompts(view) {
  const els = [...view.whole.values()].map((w) => (w.el ||= promptEl(w.p, "case")));
  syncChildren(view.prompts, els);
}

// A whole detail's prompts are what the page shows: new ones are kept by id, and an element that stays stays.
function takePrompts(view, agent, wanted = null) {
  const prompts = agent && Array.isArray(agent.prompts) ? agent.prompts : [];
  const ids = wanted || new Set(prompts.map((p) => p.id));
  for (const id of [...view.whole.keys()]) if (!ids.has(id)) view.whole.delete(id);
  for (const p of prompts) if (ids.has(p.id) && !view.whole.has(p.id)) view.whole.set(p.id, { p });
  drawPrompts(view);
}

// A poll's prompts are cut and never what the page draws as a command. Each new id, cut or not, is shown from one
// fetch of the whole case; one that fails is asked for again at the next poll, and nothing is drawn for it till then.
// Resolves to that fetch's `agent`, or null when nothing was new or it didn't answer.
async function wholePrompts(view, listed, signal) {
  if (!listed.some((p) => !view.whole.has(p.id))) return null;
  try {
    const res = await fetch(`/api/cases/${view.cid}`, { credentials: "same-origin", cache: "no-store", signal });
    return res.ok ? (await res.json()).agent : null;
  } catch {
    return null;    // the next poll asks again
  }
}

// While the case is on the page: asks for what is new after the highest line seen, appends the lines and replaces the live
// and prompt regions, nothing else. When what else it shows changes (pollKey: its verdict is in, it closed, a turn began
// or ended) the case is drawn once, which starts the next poll. Ends when the panel's signal aborts, or a newer draw has
// started its own.
function pollCase(cid, signal) {
  const view = viewOf(cid);
  const run = ++view.run;
  const alive = () => !signal.aborted && view.run === run && caseView === view;
  const tick = async () => {
    if (!alive()) return;
    const every = pollEvery(view);    // before the answer: a fix's offer may come a moment after its result
    let c = null;
    let lost = "";
    try {
      const res = await fetch(`/api/cases/${cid}?after=${view.after}`, { credentials: "same-origin", cache: "no-store", signal });
      if (res.ok) c = await res.json();
      else lost = await errorText(res);
    } catch {
      lost = "can't reach housekeepd";
    }
    if (!alive()) return;
    if (c) {
      const whole = await wholePrompts(view, c.agent.prompts, signal);    // before the draw: what it moves moves at once
      if (!alive()) return;
      const panel = $("panel-body");
      drawHeld(() => {
        const now = serverNow();
        const follow = following(panel, view.agent, c.agent);
        appendLines(view.timeline, c.lines, now, modelName(c));
        view.after = highestLine(c.lines, view.after);
        if (hearFix(view, c.lines)) setText(view.say, view.fix.words);
        const live = drawLive(view, c.agent, now);
        const known = new Set(view.whole.keys());
        takePrompts(view, whole, new Set(c.agent.prompts.map((p) => p.id)));
        // an empty poll moves nothing
        if (follow && (c.lines.length || live || [...view.whole.keys()].some((id) => !known.has(id)))) {
          panel.scrollTop = panel.scrollHeight;
          // a new prompt whose head is then above the panel's top is read from its head, not from Allow; measured,
          // since a command's length in characters says nothing of its height (blank lines, a heredoc)
          const top = panel.getBoundingClientRect().top;
          const cut = [...view.whole].find(([id, w]) => !known.has(id) && w.el.getBoundingClientRect().top < top);
          if (cut) cut[1].el.scrollIntoView?.({ block: "start" });
        }
      });
      if (pollKey(c) !== view.key && await drawCase(cid, signal)) return;
    } else {
      drawHeld(() => drawLive(view, view.agent, serverNow(), lost));
    }
    if (alive()) setTimeout(tick, every);
  };
  setTimeout(tick, pollEvery(view));
}

// A draft is kept per box in sessionStorage (this tab only), and goes when its words are sent. Storage can be missing
// or refuse (a private window): the box then just works without it.
function draftGet(key) {
  try {
    return sessionStorage.getItem(key) || "";
  } catch {
    return "";
  }
}

function draftSet(key, text) {
  try {
    if (text) sessionStorage.setItem(key, text);
    else sessionStorage.removeItem(key);
  } catch {
    // no draft kept
  }
}

// A box for words and its Send. `send(text)` posts them; what was sent leaves the box, what was typed meanwhile stays,
// and a refusal keeps it all and says why.
function wordsBox(label, send, key) {
  const area = el("textarea", { class: "words-text", rows: "2", "aria-label": label, placeholder: label });
  area.value = draftGet(key);    // a reloaded page comes back with what was being typed
  area.addEventListener("input", () => draftSet(key, area.value));
  const say = el("p", { class: "tap-say", role: "status" });
  const tap = tapButton("Send", "tap tap-go words-send", say, async () => {
    const text = area.value;
    if (!text.trim()) {
      tap.disabled = false;
      say.className = "tap-say bad";
      setText(say, "Type your words first.");
      area.focus();
      return { ok: true };
    }
    const r = await send(text);
    if (r.ok) {
      if (area.value.startsWith(text)) area.value = area.value.slice(text.length);
      draftSet(key, area.value);
      tap.disabled = false;
      setText(say, "");
    }
    return r;
  });
  const box = el("div", { class: "words" }, area, el("div", { class: "actions" }, tap), say);
  box.send = tap;
  return box;
}

let askBox = null;    // made once: a poll never touches the draft
let askFoot = null;

// The home page's ask box. With the agent off it is only the reason why; the draft waits for it to come back.
function renderAsk(s) {
  const box = $("ask");
  box.hidden = false;
  const agent = s.agent;
  if (!agent.enabled) {
    syncChildren(box, [el("p", { class: "dim" }, String(agent.why ?? ""))]);
    return;
  }
  if (!askBox) {
    askBox = wordsBox("Ask Claude", async (text) => {
      const r = await postJSON("/api/ask", { text });
      if (r.ok) window.location.hash = `#case/${r.body.case}`;    // route() opens it
      return r;
    }, "hk-draft:ask");
    askFoot = el("p", { class: "ask-foot dim" });
  }
  setText(askFoot, String(agent.limit_text ?? ""));
  syncChildren(box, [askBox, askFoot]);
}

// The conversation's part of a case page, from the detail's own `agent` view, so a case opened from a push link draws
// right before the first status. `view` holds the regions and the reply box, which stay through a redraw.
function agentEls(c, now, say, view) {
  const a = c.agent;
  const idea = c.kind === "suggestion";
  // A suggestion's `say` is up under its body with the taps: Stop's words have their own, right under Stop. They
  // come back through the redraw in `view.agentMsg`.
  // Only a redraw of the page that is open has them: a page opened again (or whose draw never landed) starts clean.
  const agentSay = idea ? el("p", { class: "tap-say", role: "status" }, caseView === view ? view.agentMsg || "" : "") : say;
  view.agentMsg = "";
  const redraw = (text) => {
    if (idea) view.agentMsg = text;
    refreshCase(c.id, idea ? "" : text);
  };
  const going = turnOn(a.state);
  const started = Boolean(a.session) || going;
  // With the agent off nothing new starts (no reply box, no Look), but a turn still going can be watched and stopped.
  if (!a.enabled && !going) return [el("p", { class: "dim agent-off" }, String(a.why ?? ""))];
  const out = [view.live, view.prompts];
  if (a.enabled) {
    // A reply box from the start: the words may say what to do, and start a conversation. Look
    // into it, with no words, is beside it until there is one.
    view.reply ||= wordsBox("Reply to Claude", async (text) => {
      const r = await postJSON("/api/ask", { text, case: c.id });
      if (r.ok) refreshCase(c.id, "");
      return r;
    }, `hk-draft:case:${c.id}`);
    out.push(view.reply);
  } else {
    out.push(el("p", { class: "dim agent-off" }, String(a.why ?? "")));
  }
  const taps = [];
  if (a.enabled && !started && !idea) {    // on a suggestion it would be a second way to start Claude, and not Accept
    taps.push(tapButton("Look into it", "tap tap-go", agentSay, async () => {
      const r = await postJSON("/api/ask", { case: c.id, look: true });
      if (r.ok) {
        setText(agentSay, "Claude is looking into it.");
        redraw(agentSay.textContent);
      }
      return r;
    }));
  }
  if (going) {
    taps.push(tapButton("Stop", "tap", agentSay, async () => {
      const r = await postJSON(`/api/ask/${c.id}/stop`);
      if (r.ok) {
        setText(agentSay, "Stopping.");
        redraw(agentSay.textContent);
      }
      return r;
    }));
  }
  if (taps.length) out.push(el("div", { class: "actions agent-taps" }, taps));
  if (idea) out.push(agentSay);
  if (a.limit_text) out.push(el("p", { class: "agent-limit" }, String(a.limit_text)));
  if (a.resume_cmd) out.push(el("p", { class: "agent-resume dim" }, "In a terminal: ", el("code", {}, String(a.resume_cmd))));
  return out;
}

// The case's parts top to bottom; `message` is what the last tap said (kept across the redraw after it).
function caseEls(c, now, message, view) {
  const out = [];
  const closed = c.closed !== null && c.closed !== undefined;
  const security = c.kind === "security" || !!c.security;
  const meta = [KIND_LABEL[c.kind] || c.kind, closed ? `closed: ${c.close_reason || "closed"}` : "open",
    closed ? ago(now - c.closed) : ago(now - c.opened).replace(" ago", "")];
  if (c.claude_label && !closed) meta.push(c.claude_label);
  out.push(el("p", { class: "case-meta dim" }, meta.join(" · ")));
  // A suggestion's body is words a model wrote after reading outside pages: text-only, and its taps stand right under it.
  const idea = c.kind === "suggestion";
  if (idea && c.evidence) {
    const words = el("div", { class: "md tl-claude idea-body" });
    words.innerHTML = renderMarkdown(String(c.evidence), { textOnly: true });
    out.push(words);
  }
  const ideaAt = out.length;
  const evidence = el("pre", { class: "evidence" }, String(c.evidence || ""));
  if (security && c.evidence) {    // the raw item first: Expected rests on the facts, not on a summary
    out.push(el("h3", { class: "case-h" }, "Evidence"), evidence);
  }
  const why = c.verdict && Array.isArray(c.verdict.why) ? c.verdict.why.map(String).filter(Boolean) : [];
  if (why.length) {
    out.push(el("div", { class: "why" }, el("span", { class: "why-h" }, `Why (${(c.verdict && c.verdict.by) || modelName(c)}): `),
      why.map((w) => el("span", { class: "why-l" }, withDates(w)))));
  } else if (c.no_verdict) {    // the server's reason; none means this case has no verdict to wait for
    out.push(el("p", { class: "why dim" }, withDates(`No verdict yet: ${c.no_verdict}`)));
  }
  hearFix(view, c.lines);
  const words = message || (view.fix ? view.fix.words || STARTED : "");
  const say = el("p", { class: `tap-say${message && view.sayTone ? " " + view.sayTone : ""}`, role: "status" }, words);
  view.sayTone = "";
  view.say = say;
  out.push(...reviewEls(c, view));
  const suggestions = c.verdict && Array.isArray(c.verdict.suggestions) ? c.verdict.suggestions : [];
  if (suggestions.length) out.push(suggestionsEl(suggestions, say));
  if (c.autofix_running && !closed) {    // a tap now would start a second fix for the same problem
    out.push(el("p", { class: "autofix-running" }, "An auto-fix is running for this problem."));
  } else if (c.fix && c.fix.code) {    // on a closed case too: the server sends one only while its code works
    const a = { tool: c.fix.tool, host: c.fix.host, args: c.fix.args || {}, fix_label: c.fix.confirm_label };
    const fix = tapButton(c.fix.label || "Run the fix", "fix-run", say,
      async () => {
        const after = view.after;    // the fix's own lines come after what is drawn now
        const r = await postJSON(`/api/fix/${encodeURIComponent(c.fix.code)}`);
        if (r.ok) {
          setText(say, STARTED);
          view.fix = { after, words: "" };
          refreshCase(c.id, "");
          poll();
        }
        return r;
      }, confirmFor(a, c.fix.label));
    out.push(el("div", { class: "actions fix-row" }, fix));
  }
  const safe = c.safe && typeof c.safe === "object" ? c.safe : null;
  if (safe && safe.state === "paused") {    // only a Resume tap (or Remove) ends a pause
    const after = (text) => {
      refreshCase(c.id, text);
      poll();
    };
    // the timeline already offers this entry's Resume: one button for it, not two
    const offeredResume = Boolean(c.offer && c.offer.resume && c.offer.entry === safe.entry);
    out.push(el("div", { class: "safe-paused" },
      el("p", {}, `Auto-fix paused${safe.pause_reason ? ": " + safe.pause_reason : ""}`),
      safe.words ? el("p", { class: "dim" }, withDates(String(safe.words))) : null,
      el("div", { class: "actions" },
        offeredResume ? null : entryTap(safe.entry, "resume", "", say, after, "case"),
        entryTap(safe.entry, "remove", String(safe.words ?? ""), say, after, "case"))));
  }
  const offer = c.offer && typeof c.offer === "object"
    ? offerEl(c.offer, "case", (text) => { refreshCase(c.id, text); poll(); }) : null;
  view.timeline = el("ul", { class: "timeline" }, timelineEls(Array.isArray(c.lines) ? c.lines : [], now, modelName(c), offer));
  out.push(el("h3", { class: "case-h" }, "Timeline"), view.timeline, ...agentEls(c, now, say, view));
  if (!security && !idea && c.evidence) {
    out.push(el("details", { class: "tl-fold ev-fold", "data-fold": "evidence" }, el("summary", {}, "Evidence"), evidence));
  }
  const taps = [];
  const tap = (label, verb, question) => tapButton(label, "tap", say, async () => {
    const r = await postJSON(`/api/cases/${c.id}/${verb}`);
    if (r.ok) {
      setText(say, r.body && r.body.note ? `Added to the notes for ${c.host}: ${r.body.note}` : tapWords(r.body, "Done."));
      refreshCase(c.id, say.textContent);
      loadClosed(true).then(poll);
    }
    return r;
  }, question);
  // Accept's turn is further down: the panel goes there, and new text is followed from then on.
  const accept = () => tapButton("Accept", "tap tap-main tap-accept", say, async () => {
    const r = await postJSON(`/api/cases/${c.id}/accept`);
    if (r.ok) {
      setText(say, tapWords(r.body, "Accepted: Claude is working on it."));
      await refreshCase(c.id, say.textContent);
      const panel = $("panel-body");
      drawHeld(() => { panel.scrollTop = panel.scrollHeight; });    // the page's own scroll moves what is under the thumb
      poll();
    }
    return r;
  });
  const verbs = Array.isArray(c.taps) ? c.taps : [];    // the server says which taps this case takes
  // A reason is how the scout learns: it reads what it filed (a suggestion, a security case), not its own look's case.
  const reasoned = c.source === "scout" && c.kind !== "scout" && verbs.includes("dismiss");
  // Each tap has a role, and its group says it: feedback about the push (closes nothing), what closes the case without a
  // fix, and the main action (Resolve, or a suggestion's Accept), drawn filled and last.
  const feedback = [];
  const closing = [];
  const main = [];
  for (const verb of verbs) {
    let b = null;
    let group = closing;
    if (verb === "noise") [b, group] = [tap("Noise", verb), feedback];
    else if (verb === "should-push") [b, group] = [tap("Should have pushed", verb), feedback];
    else if (verb === "expected") b = tap("Expected", verb, c.expected_words);
    else if (verb === "accept") [b, group] = [accept(), main];
    else if (verb === "task") b = tap("Make it a task", verb);
    else if (verb === "dismiss") b = reasoned ? dismissOpener(c, view) : tap("Dismiss", verb);
    else if (verb === "resolve") [b, group] = [resolveTap(c, say, view), main];
    if (b) group.push(b);
  }
  for (const b of feedback) b.className += " tap-feedback";
  taps.push(...feedback, ...closing, ...main);
  // Resolve (a case's main action; a suggestion's Accept stays with its taps under its body) is in a bar of its own
  // after the other taps, with the line the taps' words go to (a reply's go under its own box): on a phone the bar
  // sticks to the panel's bottom edge, so Resolve and what a tap said are on screen at every scroll position
  // (style.css). A tap that closes the case (Resolve does) draws it again with no Resolve, and its answer must not
  // drop to the case's end, out of view: while a closed case's draw carries a message the bar stays, with just the
  // words. A case with no Resolve has no bar, and its taps' words (Look into it, Stop, a fix's Started) are the
  // case's last line, as before the bar; on an open case with Resolve the words of any tap go in the bar, above Resolve
  // (the user's pick, "Sticky bar above Resolve").
  const bar = !idea && (main.length || (closed && words))
    ? el("div", { class: "taps-bar" }, say, main.length ? el("div", { class: "actions" }, main) : null) : null;
  const row = bar ? [] : main;
  const tapRow = !feedback.length && !closing.length && !row.length ? null : el("div", { class: "actions taps" },
    feedback.length ? el("div", { class: "tap-group tap-feedback-group" },
      el("span", { class: "tap-label" }, `Tell ${modelName(c)}:`), feedback) : null,
    closing.length || row.length ? el("div", { class: "tap-group tap-close-group" }, closing, row) : null);
  // A case with no Resolve says why in a dim line where it would be, so its absence is not a gap (a login case).
  const noResolve = !verbs.includes("resolve") && typeof c.resolve_why === "string" && c.resolve_why
    ? el("p", { class: "dim resolve-why" }, c.resolve_why) : null;
  const end = [tapRow, noResolve, reasoned ? view.dismiss.el : null, bar || say].filter(Boolean);
  out.splice(idea ? ideaAt : out.length, 0, ...end);
  return out;
}

// Resolve: the user's "I fixed it". With a check behind the case (the server's `resolve_check`) it runs that check now,
// which takes the tool's time, so the button says it is checking; the answer's words are the server's. Without one it
// closes the case as resolved by the user. A check that finds it still there, or can't tell, says so in amber: it keeps
// the case open, or closes it by their word all the same (`closed` in the answer: their own look, or a finding the
// check could not look at).
// The check can take about a minute and a redraw (a poll, coming back to the page) builds the button again, so the
// case's view says it is at work (`view.checking`) and the new button draws as working, not as a tap to make twice.
function resolveTap(c, say, view) {
  const check = c.resolve_check && typeof c.resolve_check === "object" ? c.resolve_check : null;
  const label = check ? "Resolve: check now" : "Resolve";
  const b = el("button", { type: "button", class: "tap tap-main tap-resolve" }, label);
  const working = () => {
    b.disabled = true;
    setText(b, check ? "Checking…" : "Resolving…");
    say.className = "tap-say";
    setText(say, check ? `Running ${check.tool} on ${check.host}…` : "…");
  };
  if (view.checking) working();
  b.addEventListener("click", async () => {
    if (view.checking) return;
    view.checking = true;
    working();
    const r = await postJSON(`/api/cases/${c.id}/resolve`);
    view.checking = false;
    if (!r.ok) {
      if (!b.isConnected) {    // the panel was drawn again meanwhile: its button is another one
        view.sayTone = "bad";
        refreshCase(c.id, r.error);
        return;
      }
      b.disabled = false;
      setText(b, label);
      say.className = "tap-say bad";
      setText(say, r.error);
      return;
    }
    const a = r.body || {};
    let words = "Resolved.";
    if (a.already) words = tapWords(a, words);
    else if (a.check) {
      words = `${String(a.words ?? "")}.`;
      if (a.closed) words += ` Closed: ${a.closed}.`;    // hk prints it for every check too
      if (a.check !== "fixed") view.sayTone = "warn";
    }
    setText(say, words);
    refreshCase(c.id, words);
    loadClosed(true).then(poll);
  });
  return b;
}

// What a tap's answer says: a tap that found the work done already reads so, never as its own success.
function tapWords(answer, done) {
  if (!answer || !answer.already) return done;
  return answer.closed ? `Closed already: ${answer.closed}` : "Accepted already.";
}

// Dismiss on what the scout filed: the tap opens a box for the reason, which is optional, and Dismiss it sends. The box
// lives in the case's view, so what is typed in it survives a redraw.
function dismissOpener(c, view) {
  // An accepted idea is wanted: its Dismiss closes it done, and the words say so.
  const done = c.idea === "accepted";
  if (!view.dismiss) {
    const reason = el("input", { type: "text", class: "dismiss-reason", placeholder: "Reason (optional)",
      "aria-label": "Reason (optional)", autocomplete: "off" });
    const say = el("p", { class: "tap-say", role: "status" });
    const send = tapButton("Dismiss it", "tap", say, async () => {
      const why = reason.value.trim();
      const r = await postJSON(`/api/cases/${c.id}/dismiss`, why ? { reason: why } : {});
      if (r.ok) {
        const words = view.dismiss.done ? "Done." : "Dismissed.";
        view.dismiss = null;
        refreshCase(c.id, tapWords(r.body, words));
        loadClosed(true).then(poll);
      }
      return r;
    });
    const box = el("div", { class: "dismiss-box" }, reason, el("div", { class: "actions" }, send), say);
    box.hidden = true;
    view.dismiss = { el: box, reason, send, done };
  }
  view.dismiss.done = done;    // the idea may have been accepted since the box was made
  setText(view.dismiss.send, done ? "Done" : "Dismiss it");
  const opener = el("button", { type: "button", class: "tap" }, done ? "Done" : "Dismiss");
  opener.addEventListener("click", () => {
    view.dismiss.el.hidden = false;
    view.dismiss.reason.focus();
  });
  return opener;
}

// A diff's added and removed lines keep their colour on every row they wrap to; a file's `---`/`+++` header pair, which
// is followed by a hunk's `@@` (a content line never starts so), has none. A line that only starts `+++` or `---` is
// code: `++os.system(...)` added is `+++os.system(...)`.
const diffKinds = (lines) => lines.map((line, i) => {
  const next = lines[i + 1] ?? "";
  const header = (line.startsWith("---") && next.startsWith("+++") && (lines[i + 2] ?? "").startsWith("@@"))
    || (line.startsWith("+++") && (lines[i - 1] ?? "").startsWith("---") && next.startsWith("@@"));
  return header ? "" : line.startsWith("+") ? " add" : line.startsWith("-") ? " del" : "";
});

// A pre that wraps, so code never runs past a phone's edge (pre.tool-out), a line at a time with its number in the
// margin (style.css), so a wrap and a newline never draw alike. Set by text: nothing here is markup, and the pre's text
// is `text` exactly.
function codeEl(text, diff = false) {
  const lines = String(text).split("\n");
  if (lines.length > 1 && lines[lines.length - 1] === "") lines.pop();    // the text ended with its newline
  const kinds = diff ? diffKinds(lines) : [];
  return el("pre", { class: "tool-out review-pre" }, lines.map((line, i) =>
    el("span", { class: `ln${kinds[i] ?? ""}`, "data-n": String(i + 1) },
      i < lines.length - 1 || String(text).endsWith("\n") ? `${line}\n` : line)));
}

// A `tool` case's review, from the server's `proposal`: its words on top, the notes, the facts, what follows, the diffs,
// every file whole and folded by file, then Approve and Reject while it is open. The element stays while the proposal is
// the same, so a reason being typed and an open fold survive a redraw.
function reviewEls(c, view) {
  const p = c.proposal;
  if (!p) return [];
  const sig = JSON.stringify(p);
  if (view.review && view.review.sig === sig) return [view.review.el];
  const words = p.words.map(String);
  const say = el("p", { class: "tap-say", role: "status" });
  const decided = (text) => {
    refreshCase(c.id, text);
    loadTools();
    loadClosed(true).then(poll);
  };
  const post = (verb, body, done) => async () => {
    const r = await postJSON(`/api/proposals/${p.id}/${verb}`, body());
    if (r.ok || r.status === 410) decided(r.ok ? done(r.body) : r.error);    // decided elsewhere: the redraw shows how
    return r;
  };
  const facts = p.facts_words;
  const box = el("section", { class: "review" },
    words.map((w) => el("p", { class: "review-word" }, w)),
    p.notes.map((n) => el("p", { class: "review-note" }, `Note: ${n}`)),
    p.undiffed.length
      ? el("p", { class: "review-undiffed" }, `Too large to diff, shown whole below: ${p.undiffed.join(", ")}`) : null,
    facts.length ? el("ul", { class: "review-facts" },
      facts.map((f) => el("li", { class: f.warn ? "review-warn" : "" }, String(f.text)))) : null,
    p.follows.length ? el("ul", { class: "review-follows" }, p.follows.map((f) => el("li", {}, String(f)))) : null,
    p.diff ? [el("h3", { class: "case-h" }, "Diff from the last approved version"), codeEl(p.diff, true)] : null,
    p.replaces.filter((x) => x.diff).flatMap((x) => [el("h3", { class: "case-h" }, `Diff against ${x.name}`),
      codeEl(x.diff, true)]),
    p.files.length ? el("h3", { class: "case-h" }, "Files") : null,
    p.files.map((f) => el("details", { class: "review-file tl-fold", "data-fold": `file:${f.path}` },
      el("summary", {}, `${f.path} (${f.mode}, ${f.lines} line${f.lines === 1 ? "" : "s"})`), codeEl(f.text))));
  if (p.state === "open") {
    const reason = el("input", { type: "text", class: "review-reason", placeholder: "Reason, if you reject (optional)",
      "aria-label": "Reason, if you reject (optional)", autocomplete: "off" });
    const reasonBody = () => {
      const why = reason.value.trim();
      return why ? { reason: why } : {};
    };
    box.append(reason, el("div", { class: "actions" },
      tapButton("Approve", "tap review-approve", say,
        post("approve", () => ({}), (b) => (b.loaded === false ? `Approved, but ${b.note}` : "Approved.")),
        [`Approve the tool ${p.name}?`, ...words].join("\n")),
      tapButton("Reject", "tap", say, post("reject", reasonBody, () => "Rejected."))), say);
  } else {
    box.append(el("p", { class: "review-state dim" }, `This proposal is ${p.state}${p.reason ? `: ${p.reason}` : ""}`));
  }
  view.review = { sig, el: box };
  return [box];
}

// A Security review's suggestions, each item with its Expected tap when it is a baseline item (cases.py).
function suggestionsEl(list, say) {
  const ul = el("ul", { class: "suggestions" });
  for (const s of list) {
    if (!s || typeof s !== "object") continue;
    const ex = s.expected && typeof s.expected === "object" ? s.expected : null;
    ul.append(el("li", {}, el("span", { class: "item-text" }, el("code", {}, String(s.item ?? "")), " ",
      withDates(String(s.suggestion ?? ""))),
      ex ? tapButton("Expected", "tap small", say, async () => {
        const r = await postJSON("/api/expected", { tool: ex.tool, host: ex.host, key: ex.key, expected: true });
        if (r.ok) setText(say, `Marked expected: ${ex.key}`);
        return r;
      }, `Mark ${ex.key} as expected on ${ex.host}?`) : null));
  }
  return el("div", {}, el("h3", { class: "case-h" }, "Suggestions"), ul);
}

function refreshCase(cid, message) {
  return caseShown === cid && $("panel").open && panelAbort ? drawCase(cid, panelAbort.signal, message) : undefined;
}

// -- notes and expected items under a host --------------------------------------------------------------------

// `draft`: the textarea's text to keep across a redraw (after Expected or Undo), saved or not, and what was read of the
// notes ({ text, read }). A save sends `read`, so that housekeepd can refuse one made after the notes changed: the text
// this page read, and each text it has sent since that may be stored with no `notes` back. A save's answer `notes` is
// the notes as they are stored (a secret in them as [redacted]): it starts `read` anew, and replaces the text unless the
// person typed on meanwhile.
async function drawHostNotes(box, host, signal, draft) {
  let data;
  try {
    const res = await fetch("/api/notes", { credentials: "same-origin", cache: "no-store", signal });
    if (!res.ok) throw new Error(await errorText(res));
    data = await res.json();
  } catch (e) {
    if (signal && signal.aborted) return;
    box.replaceChildren(el("p", { class: "error" }, `Could not load the notes: ${e.message}`));
    return;
  }
  if (signal && signal.aborted) return;
  const say = el("p", { class: "tap-say", role: "status" });
  const area = el("textarea", { class: "notes-text", rows: "5", "aria-label": `Notes for ${modelName()} about ${host}`,
    spellcheck: "false" });
  const read = draft ? draft.read : [(data.notes && typeof data.notes[host] === "string") ? data.notes[host] : ""];
  area.value = draft ? draft.text : read[0];
  const save = tapButton("Save", "tap", say, async () => {
    const text = area.value;
    const r = await postJSON(`/api/notes/${encodeURIComponent(host)}`, { text, read });
    if (r.ok && typeof r.body.notes === "string") {
      read.splice(0, read.length, r.body.notes);    // in place: a redraw meanwhile holds this list
      if (area.value === text) area.value = r.body.notes;
    } else if ((r.ok || !r.status || r.status >= 500) && !read.includes(text)) {
      read.push(text);    // it may be stored, with only its answer lost; a refusal stored nothing
    }
    if (r.ok) {
      save.disabled = false;
      setText(say, "Saved.");
    }
    return r;
  });
  const redraw = () => drawHostNotes(box, host, signal, { text: area.value, read });
  const item = (i, label, expected, question) => el("li", {},
    el("span", { class: "item-text" }, el("code", {}, `${i.tool} ${i.key}`), i.text ? ` ${i.text}` : ""),
    tapButton(label, "tap small", say, async () => {
      const r = await postJSON("/api/expected", { tool: i.tool, host, key: i.key, expected });
      if (r.ok || r.status === 404) {    // gone already (undone elsewhere): the lists drawn again show it
        redraw();
        poll();
      }
      return r;
    }, question));
  const known = (data.known && Array.isArray(data.known[host])) ? data.known[host] : [];
  const expected = (data.expected && Array.isArray(data.expected[host])) ? data.expected[host] : [];
  drawHeld(() => box.replaceChildren(...[    // an Undo's redraw slides the next item's tap into its place
    el("h3", { class: "case-h" }, `Notes for ${modelName()}`),
    el("p", { class: "dim hint" }, `${modelName()} reads these in every triage and in the daily look.`),
    area, el("div", { class: "actions" }, save),
    known.length ? el("h3", { class: "case-h" }, "Known here, not reviewed") : null,
    known.length ? el("ul", { class: "items" }, known.map((i) => item(i, "Expected", true,
      `Mark ${i.key} as expected on ${host}? It turns green and stops counting.`))) : null,
    el("h3", { class: "case-h" }, "Marked expected here"),
    expected.length ? el("ul", { class: "items" }, expected.map((i) => item(i, "Undo", false)))
      : el("p", { class: "dim" }, "Nothing marked expected."),
    say].filter(Boolean)));    // replaceChildren writes a null out as the word
}

// -- routes ---------------------------------------------------------------------------------------------------

let routeWaits = false;    // a card's address waits for the first status (poll), a tool's for the first list of tools (loadTools)

// `#card/<id>` opens the card's detail on all its hosts, `#card/<id>/<host>` on that one.
function openCard(address) {
  let id = "";
  let host = "";
  try {
    [id, host] = address.split("/").map(decodeURIComponent);
  } catch {
    // an address nobody wrote: no such card
  }
  const card = (lastStatus.cards || []).find((c) => c && c.id === id);
  const hosts = card ? (card.sections || []).map((s) => s.host).filter((h) => h && (!host || h === host)) : [];
  if (hosts.length) openDetail(card, hosts);
  else openPanel("No such card").body.append(el("p", {}, "It was turned off or removed, or the address is wrong."));
}

function dropAddress() {
  if (window.history && window.history.replaceState) window.history.replaceState(null, "", window.location.pathname + window.location.search);
}

// `#tool/<name>` opens the panel on a tool that only reads, on the one host it runs on, and runs it at once. Any other tool is
// run from the list, where its form and its confirm are. A page that loads there drops the address (below): a reload, or a phone
// that brings a tab back, is nobody's tap.
function openTool(address) {
  let name = "";
  try {
    name = decodeURIComponent(address);
  } catch {
    // an address nobody wrote: no such tool
  }
  const t = toolInfo.get(name);
  const { body, signal } = openPanel(t ? t.title || t.name : "No such tool");
  if (!t) {
    body.append(el("p", {}, "It was removed, or the address is wrong."));
  } else if (!t.reads || (t.hosts || []).length !== 1) {
    body.append(el("p", {}, "Run it from the Tools list, at the end of the page."));
  } else {
    const box = el("div", { class: "run" });
    const say = el("p", { class: "run-foot bad", role: "status" });
    body.append(box, say);
    toolShown = { name: t.name, box, say, signal };
    runShown({ tool: t.name, args: {}, host: t.hosts[0], detail: true });
  }
}

export function route() {
  const hash = String(window.location.hash || "");
  routeWaits = false;
  const m = /^#case\/(\d{1,12})$/.exec(hash);
  if (m) {
    openCase(m[1]);
  } else if (hash === "#safe") {
    openSafe();
  } else if (hash.startsWith("#card/")) {
    if (lastStatus) openCard(hash.slice("#card/".length));
    else routeWaits = true;    // a page opened at this address knows its cards with its first status, which routes again
  } else if (hash.startsWith("#tool/")) {
    if (toolsAt) openTool(hash.slice("#tool/".length));
    else routeWaits = true;
  } else {    // the address left the panel behind (a phone's Back, say): so does the screen
    closePanel();
    if (hash === "#cases") {    // the digest's link, for what was kept quiet: closed by then
      $("closed").open = true;
      $("cases").scrollIntoView?.({ block: "start" });
    }
  }
}

// -- tools ----------------------------------------------------------------------------------------------------

function select(name, choices, value) {
  const s = el("select", { name, "data-param": name });
  if (!value) s.append(el("option", { value: "" }, "choose…"));
  for (const c of choices) {
    // a Boolean: el() writes any other falsy value as an attribute, and `selected=""` on every option picks the last one
    s.append(el("option", { value: c, selected: Boolean(value) && c.toLowerCase() === String(value).toLowerCase() }, c));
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

// The row's switches: Turn off (one confirm), Turn on, and Remove (one confirm) for a tool the agent layer holds; why it
// is off, in the server's words. The list comes again after a tap, so the row shows what the server now says.
function toolSwitches(t) {
  const say = el("p", { class: "tap-say", role: "status" });
  const tap = (label, verb, question) => tapButton(label, "tap", say, async () => {
    const r = await postJSON(`/api/tools/${encodeURIComponent(t.name)}/${verb}`);
    if (r.ok) {
      if (r.body.loaded === false) setText(say, `Done, but ${r.body.note}`);    // not loaded: the server says why
      loadTools();
      poll();
    }
    return r;
  }, question);
  const back = () => (t.replaces.length ? `, and ${t.replaces.join(", ")} turns on again` : "");
  return el("div", { class: "tool-switches" },
    t.off ? el("p", { class: "tool-off" }, `Off: ${t.off}`) : null,
    el("div", { class: "actions" },
      t.off ? tap("Turn on", "enable")
        : tap("Turn off", "disable",
          `Turn off ${t.name}? It stops running, and its card and findings go, until it is turned on.`),
      t.layer === "agent"
        ? tap("Remove", "remove", `Remove the tool ${t.name}? Its folder goes${back()}.`)
        : null),
    say);
}

function toolEl(t) {
  const d = el("details", { class: "tool" },
    el("summary", {}, el("span", { class: "tname" }, t.title || t.name),
      t.title && t.title !== t.name ? el("code", {}, t.name) : null,
      t.changes ? el("span", { class: "badge" }, "changes") : null,
      t.off ? el("span", { class: "badge" }, "off") : null));
  if (t.description) d.append(el("p", { class: "tdesc" }, t.description));
  d.append(toolSwitches(t));
  if (t.error) {
    d.append(el("p", { class: "error" }, `Broken: ${t.error}`));
    return d;
  }
  if (t.off) return d;    // it can't run: a Run here would only be refused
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
    const req = { tool: t.name, host, args, detail: true, by_hand: true };    // the form: the user's own word
    if (t.changes || t.needs_confirm) {
      if (!ask(confirmFor({ tool: t.name, host, args }))) return;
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
let toolsAgain = false;    // asked for while a load was going: that answer may be older than what was asked about

async function loadTools() {
  if (toolsBusy) {
    toolsAgain = true;
    return;
  }
  toolsBusy = true;
  try {
    const res = await fetch("/api/tools", { credentials: "same-origin" });
    if (!res.ok) throw new Error(await errorText(res));
    const tools = await res.json();
    const list = (Array.isArray(tools) ? tools : []).slice().sort((a, b) => (a.order ?? 0) - (b.order ?? 0) ||
      String(a.name).localeCompare(String(b.name)));
    toolsAt = Date.now();
    toolInfo.clear();
    for (const t of list) if (t && typeof t.name === "string") toolInfo.set(t.name, t);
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
    syncChildren($("tool-list"), els.length ? els : [el("p", { class: "dim" }, "No tools.")]);
    if (routeWaits) route();
  } catch (e) {
    if (!toolsAt) $("tool-list").replaceChildren(el("p", { class: "error" }, `Could not load the tools: ${e.message}`));
  } finally {
    toolsBusy = false;
    if (toolsAgain) {
      toolsAgain = false;
      loadTools();
    }
  }
}

// -- a new version ----------------------------------------------------------------------------------------------

// An open page goes on with the script it was loaded with, which can't draw all that a newer housekeepd sends. So it loads
// itself anew, at one moment only: the first status answered since it came back into view names another start of housekeepd
// than the one this page is of (another start is another version), nobody has touched the page since, and nothing on it
// would be lost. Otherwise it waits for the next time it comes back.
let started;    // the start of housekeepd this page is of: the one its first status names
let cameBack = false;    // into view, with no status answered and no touch since
for (const touch of ["pointerdown", "keydown", "wheel"]) window.addEventListener(touch, () => { cameBack = false; });

// What a load would take from the reader: the panel with all in it; a tap or a run at work; an open fold (a tool's form and
// its run's output stand in one), but the page's own two, which are opened again (putBack), and one that a closed fold hides
// (a run's earlier lines), which nobody would think to close; words typed into a reason or an Other box, and an option
// picked, left in a closed panel too. The ask box keeps its draft, and a confirm that is up holds every script.
const IN_HAND = "dialog[open], main button:disabled, main details[open]:not([id]):not(details:not([open]) *), "
  + 'input[placeholder]:not(:placeholder-shown), .q-opt[aria-pressed="true"]';
const OWN_FOLDS = ["tasks", "closed"];
const PLACE = "hk-place";    // sessionStorage, as a draft: where the reader was, over the page's own load

async function loadsAnew(s) {
  started ??= s.started;
  if (!cameBack || pollAgain) return false;    // pollAgain: this answer may be from before it came back, and one more comes
  if (s.started && s.started !== started) {
    // asked for first: a load that failed would leave the browser's own error page
    const ok = await fetch("/", { credentials: "same-origin", cache: "no-store" }).then((r) => r.ok, () => false);
    if (ok && cameBack && !document.querySelector(IN_HAND)) {    // looked at last: `/` can take its time to answer
      draftSet(PLACE, JSON.stringify([window.scrollY, ...OWN_FOLDS.filter((id) => $(id).open)]));
      window.location.reload();
      return true;
    }
  }
  cameBack = false;
  return false;
}

// After its own load the page puts the reader back where they were: a browser puts back the scroll of a page that has its
// height as it loads, and this one gets it with its first draw (WebKit and Chromium both left it at the top, 2026-12-26).
function putBack(place) {
  draftSet(PLACE, "");
  const [y, ...open] = JSON.parse(place);
  for (const id of OWN_FOLDS) $(id).open = open.includes(id);
  window.scrollTo(0, y);
}

// -- polling --------------------------------------------------------------------------------------------------

function banner(text) {
  const b = $("banner");
  setText(b, text || "");
  b.hidden = !text;
}

async function poll() {
  if (polling) {
    pollAgain = true;    // what it reads may be from before the tap: one more, right after it
    return;
  }
  polling = true;
  try {
    const res = await fetch("/api/status", { credentials: "same-origin", cache: "no-store" });
    if (!res.ok) throw new Error(await errorText(res));
    const s = await res.json();
    lastStatus = s;
    lastAt = Date.now();
    setZone(s.zone);
    if (s && typeof s.run_code === "string") runCode = s.run_code;
    if (await loadsAnew(s)) return;
    const ids = new Set((s.open_cases || []).map((c) => c && c.id));
    await loadClosed([...openIds].some((id) => !ids.has(id)));    // a case closed since: list it at once
    openIds = ids;
    const place = drawn ? "" : draftGet(PLACE);    // the first draw after the page's own load: held as any later one is
    if (place) await loadTools();    // their list is the end of the page's height
    const draw = () => {
      banner("");
      const now = serverNow();
      renderClaude(s);
      renderAsk(s);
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
      renderLinks((s.links && s.links.more) || []);
      if (place) putBack(place);
    };
    if (drawn || place) drawHeld(draw);
    else draw();
    drawn = true;
    if (routeWaits) route();
    if (safeShown && $("panel").open && panelAbort) drawSafe(panelAbort.signal, safeSay ? safeSay.textContent : "", true);
  } catch (e) {
    const age = lastStatus ? ` Showing what it said ${ago((Date.now() - lastAt) / 1000)}.` : "";
    drawHeld(() => {    // the banner pushes the page down
      banner(`Status unavailable (${e.message}).${age}`);
      noStatus();
    });
  } finally {
    polling = false;
    updateAges();
  }
  if (pollAgain) {
    pollAgain = false;
    poll();
  }
  if (Date.now() - toolsAt > TOOLS_EVERY_MS) loadTools();
}

// -- events ---------------------------------------------------------------------------------------------------

// A drag that selected text ends in a click too, on what holds both its ends: that is no tap on the card, or on the panel's
// backdrop, under it.
function selecting() {
  const sel = window.getSelection?.();
  return Boolean(sel && !sel.isCollapsed);
}

function cardFor(target) {
  const art = target.closest("article.card");
  if (!art) return null;
  const hit = cardCache.get(art.dataset.id);
  if (!hit) return null;
  const sec = target.closest("[data-host]");    // its section, or its name on the shared line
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
    runAction(a, button);
    return;
  }
  const number = e.target.closest("table.picks tr");
  if (number && number.querySelector(".pick") && (e.target.closest(".pick") || !selecting())) {    // a click on a button ends no selection
    pickNumber(number);
    return;
  }
  if (e.target.closest("a, summary, button, input, select, label") || selecting()) return;    // its own job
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
  caseShown = null;
  caseView = null;
  detailShown = false;
  if (/^#(case\/|card\/|tool\/|safe$)/.test(String(window.location.hash || ""))) dropAddress();    // a link opens it again
});
$("panel").addEventListener("click", (e) => {
  if (e.target === $("panel") && !selecting()) closePanel();    // a tap on the backdrop
});
document.addEventListener("visibilitychange", () => {
  cameBack = document.visibilityState === "visible";
  if (cameBack) {
    poll();    // after a new version it loads the page anew (loadsAnew)
    loadTools();
    if (caseView) refreshCase(caseView.cid);    // a turn may have run and ended while the page was away
  }
});

// An image that does not load (its run folder cleaned after 7 days, say) becomes a dim line, never a broken image.
// Error events do not bubble, so this listens in the capture phase.
document.addEventListener("error", (e) => {
  const img = e.target;
  if (!img || img.tagName !== "IMG" || !img.parentNode) return;
  if (img === $("brand-icon")) {    // the logo stays, whatever the server does: setIcon loads it again
    brandFailed = true;
    return;
  }
  const alt = img.getAttribute("alt");
  img.replaceWith(el("span", { class: "img-gone dim" }, `image not available${alt ? ": " + alt : ""}`));
}, true);
window.addEventListener("hashchange", route);

poll();
if (String(window.location.hash || "").startsWith("#tool/")) dropAddress();
route();
setInterval(poll, POLL_MS);
setInterval(updateAges, 30000);

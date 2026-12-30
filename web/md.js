// The markdown stream for the page (docs/design.md): plain markdown plus fenced typed blocks.
//
// Tool output is untrusted (journal lines, process names, firewatcher bodies). Every piece of it that is drawn goes
// through esc() before it is placed between the fixed tags this file writes, so raw HTML, event handlers and planted
// script never become markup, and hkcore/blocks.py BIDI is written out as escapes (bidiEscaped), as every client
// draws outside text. The rest takes the markup escape alone (escMarkup) and stays as it came: what the page reads
// back as data (a button's data-action, a chart's data-spec) and a link's or an image's target (href, src). Links
// keep only http(s) and relative targets, images only files of the run's own folder. Fences follow hkcore/blocks.py
// (CommonMark): a fence closes only on the same character with at least the opening length, an unclosed fence runs
// to the end, and only \n, \r\n and \r end lines, so text inside a `log` fence can never become a finding or a button.

export const LEVELS = { ok: 0, note: 1, warn: 2, fail: 3 };
const SYNONYMS = { good: "ok", info: "note", warning: "warn", error: "fail", crit: "fail", critical: "fail",
  bad: "fail" };
const KINDS = ["status", "metrics", "chart", "log", "action", "detail"];
const LOG_FOLD = 20;

// "=" and "`" too: no attribute-shaped text (` onerror=`) survives even as plain characters
const HTML_CHARS = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;", "=": "&#61;", "`": "&#96;" };
// C0/C1 controls other than tab and newline: U+FFFD where text is drawn (the fix confirm's one line makes them a space)
const CONTROL = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g;
// hkcore/blocks.py BIDI, exactly (a test holds the two to each other over every member): the bidi marks and overrides
// that can make text read backwards, the line and paragraph separators, and the tag block, which draws nothing
const BIDI = /[\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\u{e0000}-\u{e007f}]/gu;

// Each character of BIDI written out as hkcore/blocks.py bidi_escaped() writes it (Python's unicode_escape: a
// backslash, u and four hex digits, or U and eight for a tag character, lower-case), so the page draws outside text as
// hk, the TUI and a push do. Display only: what the page parses, matches or sends back keeps the characters.
export function bidiEscaped(s) {
  return String(s).replace(BIDI, (c) => {
    const n = c.codePointAt(0);
    return n > 0xffff ? `\\U${n.toString(16).padStart(8, "0")}` : `\\u${n.toString(16).padStart(4, "0")}`;
  });
}

// The markup escape alone, for what is not drawn: data the page reads back and a link's or an image's target.
function escMarkup(s) {
  return String(s).replace(/[&<>"'=`]/g, (c) => HTML_CHARS[c]);
}

// C0/C1 controls U+FFFD, then the markup escape: text as the page draws it, but for BIDI, still as it came.
function markupText(s) {
  return escMarkup(String(s).replace(CONTROL, "\ufffd"));
}

// Text that is drawn: C0/C1 controls U+FFFD, the markup escape, BIDI written out.
export function esc(s) {
  if (s === null || s === undefined) return "";
  return bidiEscaped(markupText(s));
}

// Python's whitespace (str.isspace, re's \s): what blocks.py's strip(), split() and \s mean. JS's own \s and
// trim() differ (they take U+FEFF, and leave \x1c-\x1f and \x85), so every rule that decides a block's kind
// or a finding uses these instead -- the page must read tool output exactly as the core does.
const WS = "\\t-\\r\\u001c-\\u0020\\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";
const WS_RUN = new RegExp(`[${WS}]+`);
// Here and below, a run of blanks (or of line ends) that must end the text is looked for from its first character only,
// so a text is read in one pass.
const WS_EDGES = new RegExp(`^[${WS}]+|(?<![${WS}])[${WS}]+$`, "g");

export function pyStrip(s) {
  return String(s).replace(WS_EDGES, "");
}

export function pySplit(s) {
  const t = pyStrip(s);
  return t ? t.split(WS_RUN) : [];
}

export function parseLevel(word) {
  const w = pyStrip(word).toLowerCase();
  if (Object.hasOwn(LEVELS, w)) return w;    // own names only: never "constructor" or "__proto__"
  return Object.hasOwn(SYNONYMS, w) ? SYNONYMS[w] : null;
}

// -- segments (hkcore/blocks.py segments()) ---------------------------------------------------------------

const LINES = /\r\n|\r|\n/;
const OPEN = /^ {0,3}(`{3,}|~{3,})(.*)$/s;    // s: "." takes U+2028/U+2029 too, as Python's does
const CLOSE = /^ {0,3}(`{3,}|~{3,})[ \t]*$/;

export function segments(text) {
  const out = [];
  const md = [];
  const flush = () => {
    const body = md.join("\n");
    if (pyStrip(body)) out.push({ kind: "markdown", info: "", body: body.replace(/^\n+|(?<!\n)\n+$/g, "") });
    md.length = 0;
  };
  const lines = String(text).split(LINES);
  if (lines.length && lines[lines.length - 1] === "") lines.pop();
  let i = 0;
  while (i < lines.length) {
    const m = OPEN.exec(lines[i]);
    if (m && !(m[1][0] === "`" && m[2].includes("`"))) {
      const fence = m[1];
      const info = pyStrip(m[2]);
      const body = [];
      i += 1;
      while (i < lines.length) {
        const c = CLOSE.exec(lines[i]);
        if (c && c[1][0] === fence[0] && c[1].length >= fence.length) {
          i += 1;
          break;
        }
        body.push(lines[i]);
        i += 1;
      }
      flush();
      const word = info ? pySplit(info)[0].toLowerCase() : "";
      out.push({ kind: KINDS.includes(word) ? word : "code", info, body: body.join("\n") });
    } else {
      md.push(lines[i]);
      i += 1;
    }
  }
  flush();
  return out;
}

// blocks.py Settler: fed the output as the server streams it, whole lines at a time, feed() returns what stands outside
// any fence (it renders the same alone as within the whole), and `held` is the rest, from the line that opened a fence on.
export class Settler {
  constructor() {
    this.held = "";
    this.fence = null;
  }

  feed(piece) {
    let start = 0;    // of the line being read
    let end = 0;    // of what is settled
    for (const m of piece.matchAll(/\r\n|\r|\n/g)) {
      const line = piece.slice(start, m.index);
      start = m.index + m[0].length;
      if (this.fence === null) {
        const o = OPEN.exec(line);
        if (o && !(o[1][0] === "`" && o[2].includes("`"))) this.fence = o[1];
        else end = start;
      } else {
        const c = CLOSE.exec(line);
        if (c && c[1][0] === this.fence[0] && c[1].length >= this.fence.length) {
          this.fence = null;
          end = start;
        }
      }
    }
    if (!end) {
      this.held += piece;
      return "";
    }
    const out = this.held + piece.slice(0, end);
    this.held = piece.slice(end);
    return out;
  }
}

// -- inline markdown --------------------------------------------------------------------------------------

const IMAGE_NAME = /^(?:\.\/)?([A-Za-z0-9_.-]+\.(?:png|jpg))$/;    // exactly web.py's _OUT_NAME

// A link target: http(s), or relative (no scheme). Anything a browser could read differently (spaces,
// controls, backslashes, an entity) is dropped rather than guessed at.
export function safeHref(url) {
  const u = String(url || "");
  if (!u || /[\u0000-\u0020\u007f-\u009f\\<>"'`]/.test(u)) return null;
  if (/^https?:\/\/[^/]/i.test(u)) return u;
  const head = u.split(/[/?#]/)[0];
  return head.includes(":") ? null : u;
}

function imageSrc(src, ctx) {
  const m = IMAGE_NAME.exec(String(src || ""));
  if (!m || ctx.runId === undefined || ctx.runId === null || !/^\d+$/.test(String(ctx.runId))) return null;
  return `/out/${ctx.runId}/${m[1]}`;
}

// A colour span, {{level:text}} (hkcore/blocks.py SPAN): one line, no "{{" or "}}" inside. The level is read as a status
// level (any case, the synonyms, spaces around it) or dim. Another level, or a marker that does not close on its
// line, stays as it is written.
const SPAN = /\{\{([ \tA-Za-z]+):((?:(?!\{\{)[^\n\r])+?)\}\}/g;
// A bar, {{bar:93}}, with a mark {{bar:93/50}}, with what it is of {{bar:93 cpu}} (hkcore/blocks.py BAR), beside the number it
// stands for: how full something is, 0 to 100, a number outside that as the nearer end. What holds no plain number stays as
// it is written.
const BAR = /\{\{[ \t]*bar[ \t]*:[ \t]*(-?[0-9]+(?:\.[0-9]+)?)[ \t]*(?:\/[ \t]*(-?[0-9]+(?:\.[0-9]+)?)[ \t]*)?(?:([a-z]+)[ \t]*)?\}\}/gi;
// The colours that tell things apart (hkcore/config.py HUES; style.css .h-*), and each kind of bar's of them, as the terminal
// has it (blocks.py BAR_HUES). Another word's bar, or a bare one's, is the page's blue.
export const HUES = new Set(["blue", "violet", "pink", "cyan", "lime", "clay", "plum", "slate"]);
const BAR_HUES = new Map([["cpu", "blue"], ["memory", "lime"], ["gpu", "pink"], ["disk", "cyan"], ["plan", "violet"]]);
// The class of a kind's colour, "" for a word that is none.
export function kindClass(kind) {
  const hue = BAR_HUES.get(String(kind ?? "").toLowerCase());
  return hue ? ` h-${hue}` : "";
}
// The class of a colour by its name, "" for a word that is none.
export const hueClass = (name) => (HUES.has(name) ? ` h-${name}` : "");
const ONE_BAR = new RegExp(`^${BAR.source}$`, "i");

// Lengths in percent, so it is as wide as style.css makes it. Under the mark a wider line in the card's own colour keeps it
// apart from the bar.
function bar(value, mark, kind) {
  const end = (n) => `${Math.min(100, Math.max(0, Number(n)))}%`;
  const line = (cls) => `<line class="${cls}" x1="${end(mark)}" x2="${end(mark)}" y1="-3" y2="13"></line>`;
  return `<svg class="bar${kindClass(kind)}" role="img" aria-label="${end(value)}${mark === undefined ? "" : `, mark at ${end(mark)}`}">` +
    `<rect class="bar-all" width="100%" height="10" rx="3"></rect><rect class="bar-full" width="${end(value)}" height="10" rx="3"></rect>` +
    `${mark === undefined ? "" : line("bar-gap") + line("bar-mark")}</svg>`;
}

export function spanLevel(word) {
  return pyStrip(word).toLowerCase() === "dim" ? "dim" : parseLevel(word);
}

export function spans(h) {
  return h.replace(BAR, (m, value, mark, kind) => bar(value, mark, kind)).replace(SPAN, (m, level, text) => {
    const l = spanLevel(level);
    return l ? `<span class="c-${l}">${text}</span>` : m;
  });
}

// Colour spans, bars and emphasis on text that is already markup-escaped: the only tags added are these, around escaped text.
// Text-only draws ** alone. A span's or a bar's marker stays as it is written (both are the page's own voice, not a
// conversation's), and so do a single * or _ and __, which a glob or a name holds. A ** or __ that nothing closes takes
// the rest of its line, as no later one on it can close either (hkcore/term.py _STRONG).
function strong(h) {
  return h.replace(/\*\*(?=\S)(?:(.+?)(?<=\S)\*\*|.*)/g, (m, t) => t === undefined ? m : `<strong>${t}</strong>`);
}

function emphasis(h, ctx) {
  if (ctx.textOnly) return strong(h);
  return strong(spans(h))
    .replace(/(^|[^\w])__(?=\S)(?:(.+?)(?<=\S)__(?!\w)|.*)/g, (m, a, t) => t === undefined ? m : `${a}<strong>${t}</strong>`)
    .replace(/(^|[^\w*])\*(?=[^\s*])([^*]*?[^\s*])?\*(?![\w*])/g, (m, a, b) => b === undefined ? m : `${a}<em>${b}</em>`)
    .replace(/(^|[^\w])_(?=[^\s_])([^_]*?[^\s_])?_(?!\w)/g, (m, a, b) => b === undefined ? m : `${a}<em>${b}</em>`);
}

// The target may hold one level of balanced parentheses, as in CommonMark: [x](javascript:alert(1)) is one link. A label
// holds no bracket: in "[a [b](c)" the link is "b", as in CommonMark.
const LINK = /(!?)\[([^[\]]*)\]\(\s*(?!\s)((?:[^\s()]|\([^\s()]*\))*)(?:\s+"[^"]*")?\s*\)/g;

// A text between code spans and links, drawn: the emphasis and the spans read it with its BIDI characters as they
// came (none is a word character, as the U+FFFD that some of them were before), since an escape written first would
// end in a digit and move where an emphasis can open or close. The escape comes last, and the tags added hold no
// BIDI character, so it reaches only the text.
function inlineText(s, ctx) {
  return bidiEscaped(emphasis(markupText(s), ctx));
}

// A link text-only may draw as one: words to press, no title, and an http(s) target, which stays behind the words (a
// hover shows it, and on a phone a long press).
function showsWhole(written, bang, label, target) {
  return !bang && pyStrip(label) !== "" && /^https?:/i.test(target) && safeHref(target) !== null &&
    written.slice(written.indexOf("](") + 2).replace(/\s+/g, "") === `${target})`;
}

// A link or an image, drawn.
function linkHtml(written, bang, label, target, ctx) {
  // text-only: Claude gets all of it, so the person reads all of it
  if (ctx.textOnly && !showsWhole(written, bang, label, target)) return esc(written);
  if (bang) {
    const src = imageSrc(target, ctx);
    return src ? `<img src="${escMarkup(src)}" alt="${esc(label)}" loading="lazy">` : inlineText(label, ctx);
  }
  const href = safeHref(target);
  return href ? `<a href="${escMarkup(href)}" target="_blank" rel="noopener noreferrer">${inlineText(label, ctx)}</a>`
    : inlineText(label, ctx);
}

// Where the code spans of `s` are, as [start, text start, text end, end]: a run of backticks closes on the next run as
// long as it, and one that has none stays text (hkcore/term.py _code_spans).
function codeSpans(s) {
  const runs = [...s.matchAll(/`+/g)].map((m) => ({ at: m.index, end: m.index + m[0].length }));
  const later = new Map();    // from the end: the next run of each length
  for (const run of [...runs].reverse()) {
    run.close = later.get(run.end - run.at);
    later.set(run.end - run.at, run);
  }
  const out = [];
  let past = 0;
  for (const { at, end, close } of runs) {
    if (at < past || !close) continue;
    out.push([at, end, close.at, close.end]);
    past = close.end;
  }
  return out;
}

const HELD = "\ufdd0";    // stands for a part drawn already: a noncharacter, no text's own

// Code spans first (their text is never parsed further), then the links and images between them. Each is drawn and held
// aside while the emphasis is read, so bold words may hold one ("**Restart `smbd`**"), as agent._plain_line reads them.
export function inline(s, ctx = {}) {
  const held = [];
  const hold = (html) => {
    held.push(html);
    return HELD;
  };
  const links = (t) => t.replace(LINK, (m, bang, label, target) => hold(linkHtml(m, bang, label, target, ctx)));
  const text = s.replaceAll(HELD, "\ufffd");
  let out = "";
  let last = 0;
  for (const [start, from, to, end] of codeSpans(text)) {
    let code = text.slice(from, to);
    if (code.startsWith(" ") && code.endsWith(" ") && /[^ ]/.test(code)) code = code.slice(1, -1);
    out += links(text.slice(last, start)) + hold(`<code>${esc(code)}</code>`);
    last = end;
  }
  let n = 0;
  return inlineText(out + links(text.slice(last)), ctx).replaceAll(HELD, () => held[n++]);
}

// -- block markdown ---------------------------------------------------------------------------------------

const HEADING = /^ {0,3}(#{1,6})(?:[ \t]+(.*))?$/s;    // s: "." takes every character, as in OPEN
const HEADING_END = /(?<![ \t])[ \t]+(?:#+[ \t]*)?$/;    // the closing #s, and blanks
// A list item's marker. A number is one a browser draws whole and as it is written: at most two digits, the most that
// surely fit beside a list (style.css, `.md ol`; a fourth was cut off, on a phone and on a desktop), and no leading
// zero. Any other stays text.
const BULLET = /^\s*([-*+]|(?:0|[1-9]\d?)[.)])\s+(.*)$/s;
const RULE = /^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*$/;
const TABLE_SEP = /^\s*(?:\|\s*)?:?-+:?(?:\s*\|\s*:?-+:?)*\s*(?:\|\s*)?$/;    // hkcore/term.py _TABLE_SEP

function cells(line) {
  let s = line.trim();
  if (s.startsWith("|")) s = s.slice(1);
  if (s.endsWith("|") && !s.endsWith("\\|")) s = s.slice(0, -1);
  return s.split(/(?<!\\)\|/).map((c) => c.trim().replace(/\\\|/g, "|"));
}

// A last column without a heading, beside two columns or more, is a column of notes and is marked: in a narrow place each
// of its cells gets a line of its own under its row, over the whole width (style.css .noted), where it would break into
// three or four lines at the edge. `n4`: how many columns stand beside it. A column with a name stays a column.
function table(rows, ctx) {
  let head = null;
  let body = rows;
  if (rows.length > 1 && TABLE_SEP.test(rows[1]) && rows[1].includes("-")) {
    head = cells(rows[0]);
    body = rows.slice(2);
  }
  body = body.map(cells);
  const last = (head || body[0] || []).length - 1;
  const noted = Boolean(head) && last >= 2 && last <= 8 && !head[last];
  const note = (i) => (noted && i === last ? ' class="note"' : "");
  const isBar = (c) => !ctx.textOnly && ONE_BAR.test(c);    // alone in its cell: its column takes what the others leave (.barred)
  let h = "<table>";
  if (head && head.some(Boolean)) h += "<thead><tr>" + head.map((c, i) => `<th${note(i)}>${inline(c, ctx)}</th>`).join("") + "</tr></thead>";
  h += "<tbody>" + body.map((r) => "<tr>" + r.map((c, i) => `<td${isBar(c) ? ' class="barcell"' : note(i)}>${inline(c, ctx)}</td>`).join("") + "</tr>")
    .join("") + "</tbody></table>";
  const barred = body.some((r) => r.some(isBar));
  return `<div class="table${noted ? " noted" : ""}${noted || (barred && last === 3) ? ` n${last}` : ""}${barred ? " barred" : ""}">${h}</div>`;
}

function markdown(body, ctx) {
  const lines = body.split("\n");
  const out = [];
  let para = [];
  let list = null;    // {tag, items}
  let rows = [];
  const flushPara = () => {
    if (para.length) out.push("<p>" + para.map((l) => inline(l.trim(), ctx)).join("<br>") + "</p>");
    para = [];
  };
  const flushList = () => {
    if (list) out.push(`<${list.tag}>` + list.items.map(([n, x]) => `<li${n}>${inline(x, ctx)}</li>`).join("") +
      `</${list.tag}>`);
    list = null;
  };
  const flushRows = () => {
    if (rows.length) out.push(table(rows, ctx));
    rows = [];
  };
  const flushAll = () => { flushPara(); flushList(); flushRows(); };
  for (const line of lines) {
    if (!line.trim()) { flushAll(); continue; }
    const h = HEADING.exec(line);
    if (h) {
      flushAll();
      const level = Math.min(6, h[1].length + 2);    // the page's own h1/h2 come first
      out.push(`<h${level}>${inline((h[2] || "").replace(HEADING_END, ""), ctx)}</h${level}>`);
      continue;
    }
    if (line.trimStart().startsWith("|")) { flushPara(); flushList(); rows.push(line); continue; }
    flushRows();
    if (RULE.test(line)) { flushAll(); out.push("<hr>"); continue; }
    const b = BULLET.exec(line);
    if (b) {
      flushPara();
      const tag = /\d/.test(b[1]) ? "ol" : "ul";
      if (list && list.tag !== tag) flushList();
      if (!list) list = { tag, items: [] };    // items: [the li's attribute, its text]
      list.items.push([tag === "ol" ? ` value="${b[1].slice(0, -1)}"` : "", b[2]]);    // the number as written
      continue;
    }
    if (list && /^\s+\S/.test(line)) { list.items[list.items.length - 1][1] += " " + line.trim(); continue; }
    flushList();
    para.push(line);
  }
  flushAll();
  return out.join("\n");
}

// -- typed blocks -----------------------------------------------------------------------------------------

const STATUS = new RegExp(`^([^${WS}]+?):?(?:[${WS}]+\\[([^\\]]+)\\])?(?:[${WS}]+([^${WS}].*))?$`, "s");    // blocks.py _STATUS

// blocks.py _parse_status: [{level, key, text}] for the finding lines, the lines that are not findings, and
// {key: words} for the `unknown [<key>] <words>` lines (the keys the tool could not look at), which draw nothing.
export function parseStatus(body) {
  const findings = [];
  const bad = [];
  const unknown = new Map();    // made an object by fromEntries: a key such as "__proto__" stays an own key
  for (const raw of String(body).split(LINES)) {
    const line = pyStrip(raw);
    if (!line) continue;
    const m = STATUS.exec(line);
    const key = m && m[2] ? pyStrip(m[2]) : null;
    if (m && key && m[1].toLowerCase() === "unknown") {
      unknown.set(key, m[3] ? pyStrip(m[3]) : "");
      continue;
    }
    const level = m ? parseLevel(m[1]) : null;
    const text = m && m[3] ? pyStrip(m[3]) : key;
    if (!level || !text) bad.push(line);
    else findings.push({ level, key: key || null, text });
  }
  return { findings, bad, unknown: Object.fromEntries(unknown) };
}

function statusBlock(body, ctx) {
  const items = [];
  let worst = "ok";
  const { findings, bad } = parseStatus(body);
  for (const f of findings) {
    if (LEVELS[f.level] > LEVELS[worst]) worst = f.level;
    items.push(`<li class="lvl-${f.level}">${esc(f.text)}</li>`);
  }
  for (const line of bad) items.push(`<li class="raw">${esc(line)}</li>`);
  if (LEVELS[worst] > LEVELS[ctx.worst || "ok"]) ctx.worst = worst;
  return `<ul class="findings" data-worst="${worst}">${items.join("")}</ul>`;
}

const METRIC_NAME = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$/;    // hkcore/blocks.py _METRIC_NAME: another is not stored
// Its numbers are what housekeepd stores of the run. In a card's detail (`ctx.picks`) the name of each is a button for its history
// (app.js pickNumber), by the name it is stored under: the tool's, a dot, its own.
function metricsBlock(body, ctx) {
  if (ctx.card) return "";
  const rows = [];
  const picks = Boolean(ctx.picks && ctx.tool);
  const name = (n) => (picks && METRIC_NAME.test(n) ? `<button type="button" class="pick" aria-pressed="false" data-metric="${esc(`${ctx.tool}.${n}`)}">${esc(n)}</button>`
    : esc(n));
  for (const raw of body.split(LINES)) {
    const line = pyStrip(raw);
    if (!line) continue;
    const parts = pySplit(line);
    rows.push(parts.length === 2 ? `<tr><th>${name(parts[0])}</th><td>${esc(parts[1])}</td></tr>`
      : `<tr><td colspan="2">${esc(line)}</td></tr>`);
  }
  if (!rows.length) return "";
  const table = `<table class="metrics${picks ? " picks" : ""}"><tbody>${rows.join("")}</tbody></table>`;
  return picks ? `<h5>Stored numbers</h5><p class="picks-how">Tap one for its history, and more to compare.</p><div class="picked" data-host="${esc(ctx.host || "")}"></div>${table}` : table;
}

const ERROR = /error|fail|fatal|panic/i;

function logBlock(seg) {
  const title = pySplit(seg.info).slice(1).join(" ");
  const body = seg.body.replace(/(?<!\n)\n+$/, "");
  const lines = body.trim() ? body.split("\n") : [];
  const show = (ls) => ls.map((l) => (ERROR.test(l) ? `<span class="err">${esc(l)}</span>` : esc(l))).join("\n");
  let h = `<div class="log">` + (title ? `<div class="log-title">${esc(title)}</div>` : "");
  if (lines.length > LOG_FOLD) {
    const earlier = lines.slice(0, lines.length - LOG_FOLD);
    const n = earlier.length;
    h += `<details><summary>${n} earlier line${n === 1 ? "" : "s"}</summary><pre>${show(earlier)}\n</pre></details>`;
  }
  return h + `<pre>${show(lines.slice(-LOG_FOLD))}</pre></div>`;
}

function loads(text) {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function codeBlock(body) {
  return `<pre class="code"><code>${esc(body)}</code></pre>`;
}

// A place for a chart: chart.js draws in it, once app.js has the history it asks for. `said`: the block is Claude's.
function chartBlock(spec, ctx, said = false) {
  if (spec.series === undefined) {
    if (ctx.host && spec.host === undefined && spec.days === undefined) spec.host = ctx.host;    // days are every host's
    if (ctx.at && spec.from === undefined && spec.to === undefined) spec.to = String(ctx.at);
  }
  return `<figure class="chart${said ? " said" : ""}" data-spec="${escMarkup(JSON.stringify(spec))}">` +
    `<div class="plot">loading chart…</div></figure>`;
}

function argText(v) {
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "string") return v;
  if (typeof v === "number" && Number.isFinite(v)) return String(v);
  return null;
}

// hkcore/blocks.py _make_action: label and tool required, args flat text, `for` the key of the finding it is for. A `host`
// in args is dropped, in every spelling that hk reads as one: a button runs on the host whose run printed it (actionBlock,
// ctx.host).
export function makeAction(item) {
  if (!item || typeof item !== "object" || Array.isArray(item)) return null;
  const { label, tool } = item;
  const args = item.args === undefined ? {} : item.args;
  if (typeof label !== "string" || !pyStrip(label) || typeof tool !== "string" || !pyStrip(tool)) return null;
  if (!args || typeof args !== "object" || Array.isArray(args)) return null;
  if (!(item.for === undefined || item.for === null || typeof item.for === "string")) return null;
  const clean = {};
  for (const [k, v] of Object.entries(args)) {
    const s = argText(v);
    if (s === null) return null;
    if (pyStrip(k.split("=")[0]).replace(/^-+/, "").toLowerCase() !== "host") clean[k] = s;
  }
  return { label: pyStrip(label), tool: pyStrip(tool), args: clean, ...(item.for ? { for: item.for } : {}) };
}

export function actionButton(a) {
  return `<button class="action${a.reads ? " reads" : ""}" type="button" data-action="${escMarkup(JSON.stringify(a))}">` +
    `${esc(a.label)}</button>`;
}

function actionBlock(body, ctx) {
  if (ctx.card || !pyStrip(body)) return "";
  if (ctx.noButtons) return codeBlock(body);
  const whole = loads(body);
  const items = [];
  const bad = [];
  if (whole !== undefined) {
    for (const item of Array.isArray(whole) ? whole : [whole]) items.push(item);    // no spread: 100k+ arguments throw
  } else {
    for (const line of body.split(LINES)) {
      if (!pyStrip(line)) continue;
      const item = loads(line);
      if (item === undefined) bad.push(pyStrip(line));
      else items.push(item);
    }
  }
  const buttons = [];
  for (const item of items) {
    const a = makeAction(item);
    if (!a) {
      bad.push(JSON.stringify(item));
      continue;
    }
    // the host the output came from, and the finding its tool printed there: the same button as on the finding's own row.
    // Whether it only reads is the page's word for its tool (ctx.reads), never the run's: makeAction keeps no such key.
    const { for: key, ...rest } = a;
    const of = key && ctx.tool && ctx.host ? { for: { tool: ctx.tool, host: ctx.host, key } } : {};
    const reads = ctx.reads && ctx.reads(a.tool) ? { reads: true } : {};
    buttons.push(actionButton({ ...rest, host: ctx.host || null, ...of, ...reads }));
  }
  return (buttons.length ? `<div class="actions">${buttons.join("")}</div>` : "") +
    (bad.length ? codeBlock(bad.join("\n")) : "");
}

// -- the whole stream -------------------------------------------------------------------------------------

// ctx: {runId, card, host, tool, textOnly, noButtons, reads, at, said}: `host` and `tool` are the run's that printed the
// text, `reads(tool)` whether a button of that tool only reads, `at` when the text was written, where a chart in it that
// counts back from now ends: what an old line says of its day stands over that day. ctx.worst is set to the worst status
// level seen ("ok" when there is none). textOnly is for a conversation's words, which a person answers, allows or accepts: nothing in them goes unseen.
// Every fence is plain code, under its first line's words when it has any; spans, a single * or _ and __ stay as written,
// and so does an image, or a link with a title, no label or a target that isn't http(s). `said(segment)` (chart.js saidChart)
// makes one exception, for a line Claude wrote: the chart it asks for, or null for a fence that stays code. noButtons is for output kept
// in a timeline fold: an action fence is plain code.
export function renderMarkdown(text, ctx = {}) {
  if (!ctx.worst) ctx.worst = "ok";
  const out = [];
  for (const seg of segments(text || "")) {
    if (ctx.textOnly && seg.kind !== "markdown") {
      const chart = ctx.said && seg.kind === "chart" ? ctx.said(seg) : null;
      out.push(chart ? chartBlock(chart, ctx, true)
        : (seg.info ? `<div class="log-title">${esc(seg.info)}</div>` : "") + codeBlock(seg.body));
      continue;
    }
    switch (seg.kind) {
      case "markdown": out.push(markdown(seg.body, ctx)); break;
      case "status": out.push(statusBlock(seg.body, ctx)); break;
      case "metrics": out.push(metricsBlock(seg.body, ctx)); break;
      case "log": out.push(logBlock(seg)); break;
      case "chart": {
        const spec = loads(seg.body);
        if (spec && typeof spec === "object" && !Array.isArray(spec)) out.push(chartBlock(spec, ctx));
        else if (pyStrip(seg.body)) out.push(codeBlock(seg.body));
        break;
      }
      case "action": out.push(actionBlock(seg.body, ctx)); break;
      case "detail":    // the detail view's alone; one inside another is text
        if (ctx.card) break;
        if (ctx.inDetail) { out.push(codeBlock(seg.body)); break; }
        ctx.inDetail = true;
        out.push(renderMarkdown(seg.body, ctx));
        ctx.inDetail = false;
        break;
      default: out.push(codeBlock(seg.body));
    }
  }
  return out.filter(Boolean).join("\n");
}

// What a fix button's confirm says. With `label` (the server's words for a tool that has a `label`: a finding
// button's `fix_label`, a case fix's label): that label and the host, then the tool's description on its own line.
// Otherwise the tool, the host and every argument, on one line.
export function confirmText(a, label, description) {
  // one line: first a control character or a separator a space and each run of spaces one, then BIDI written out
  const flat = (s) => bidiEscaped(String(s).replace(CONTROL, " ").replace(/\s+/g, " ").trim());
  if (label && flat(label)) {
    const d = description ? flat(description) : "";
    return flat(label) + (a.host ? ` on ${flat(a.host)}` : "") + "?" + (d ? `\n${d}` : "");
  }
  const args = Object.entries(a.args || {}).map(([k, v]) => `${flat(k)}=${flat(v)}`);
  return `Run ${flat(a.tool)}` + (a.host ? ` on ${flat(a.host)}` : "") + (args.length ? ` with ${args.join(", ")}` : "") +
    "?";
}

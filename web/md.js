// The markdown stream for the page (design section 4): plain markdown plus fenced typed blocks.
//
// Tool output is untrusted (journal lines, process names, firewatcher bodies). Every piece of it goes through
// esc() before it is placed between the fixed tags this file writes, so raw HTML, event handlers and planted
// script never become markup; links keep only http(s) and relative targets, images only files of the run's
// own folder. Fences follow hkcore/blocks.py (CommonMark): a fence closes only on the same character with at
// least the opening length, an unclosed fence runs to the end, and only \n, \r\n and \r end lines -- so text
// inside a `log` fence can never become a finding or a button.

export const LEVELS = { ok: 0, note: 1, warn: 2, fail: 3 };
const SYNONYMS = { good: "ok", info: "note", warning: "warn", error: "fail", crit: "fail", critical: "fail",
  bad: "fail" };
const KINDS = ["status", "metrics", "chart", "log", "action"];
const LOG_FOLD = 20;

// "=" and "`" too: no attribute-shaped text (` onerror=`) survives even as plain characters
const HTML_CHARS = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;", "=": "&#61;", "`": "&#96;" };
// C0/C1 controls other than tab and newline, and the bidi marks and overrides that can make text read backwards
const UNSAFE = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;

export function esc(s) {
  if (s === null || s === undefined) return "";
  return String(s).replace(UNSAFE, "\ufffd").replace(/[&<>"'=`]/g, (c) => HTML_CHARS[c]);
}

export function parseLevel(word) {
  const w = String(word).trim().toLowerCase();
  if (w in LEVELS) return w;
  return SYNONYMS[w] || null;
}

// -- segments (hkcore/blocks.py segments()) ---------------------------------------------------------------

const LINES = /\r\n|\r|\n/;
const OPEN = /^ {0,3}(`{3,}|~{3,})(.*)$/;
const CLOSE = /^ {0,3}(`{3,}|~{3,})[ \t]*$/;

export function segments(text) {
  const out = [];
  const md = [];
  const flush = () => {
    const body = md.join("\n");
    if (body.trim()) out.push({ kind: "markdown", info: "", body: body.replace(/^\n+|\n+$/g, "") });
    md.length = 0;
  };
  const lines = String(text).split(LINES);
  if (lines.length && lines[lines.length - 1] === "") lines.pop();
  let i = 0;
  while (i < lines.length) {
    const m = OPEN.exec(lines[i]);
    if (m && !(m[1][0] === "`" && m[2].includes("`"))) {
      const fence = m[1];
      const info = m[2].trim();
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
      const word = info ? info.split(/\s+/)[0].toLowerCase() : "";
      out.push({ kind: KINDS.includes(word) ? word : "code", info, body: body.join("\n") });
    } else {
      md.push(lines[i]);
      i += 1;
    }
  }
  flush();
  return out;
}

// -- inline markdown --------------------------------------------------------------------------------------

const IMAGE_NAME = /^(?:\.\/)?([A-Za-z0-9_.-]+\.(?:png|jpe?g|webp|svg|ico))$/i;    // what /out/<run>/ serves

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

// Emphasis on text that is already escaped: the only tags added are these, around escaped text.
function emphasis(h) {
  return h
    .replace(/\*\*(?=\S)(.+?)(?<=\S)\*\*/g, "<strong>$1</strong>")
    .replace(/(^|[^\w])__(?=\S)(.+?)(?<=\S)__(?!\w)/g, "$1<strong>$2</strong>")
    .replace(/(^|[^\w*])\*(?=[^\s*])([^*]*?[^\s*])?\*(?![\w*])/g, (m, a, b) => b === undefined ? m : `${a}<em>${b}</em>`)
    .replace(/(^|[^\w])_(?=[^\s_])([^_]*?[^\s_])?_(?!\w)/g, (m, a, b) => b === undefined ? m : `${a}<em>${b}</em>`);
}

// The target may hold one level of balanced parentheses, as in CommonMark: [x](javascript:alert(1)) is one link.
const LINK = /(!?)\[([^\]]*)\]\(\s*((?:[^\s()]|\([^\s()]*\))*)(?:\s+"[^"]*")?\s*\)/g;

function linksAndText(s, ctx) {
  let out = "";
  let last = 0;
  for (const m of s.matchAll(LINK)) {
    out += emphasis(esc(s.slice(last, m.index)));
    last = m.index + m[0].length;
    const [, bang, label, target] = m;
    if (bang) {
      const src = imageSrc(target, ctx);
      out += src ? `<img src="${esc(src)}" alt="${esc(label)}" loading="lazy">` : emphasis(esc(label));
    } else {
      const href = safeHref(target);
      out += href ? `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer">${emphasis(esc(label))}</a>`
        : emphasis(esc(label));
    }
  }
  return out + emphasis(esc(s.slice(last)));
}

// Code spans first (their text is never parsed further), then links, images and emphasis around them.
export function inline(s, ctx = {}) {
  let out = "";
  let i = 0;
  let text = "";
  while (i < s.length) {
    if (s[i] === "`") {
      let n = 1;
      while (s[i + n] === "`") n += 1;
      const fence = "`".repeat(n);
      let j = s.indexOf(fence, i + n);
      while (j !== -1 && s[j + n] === "`") {    // a longer run is not the closer
        let k = j;
        while (s[k] === "`") k += 1;
        j = s.indexOf(fence, k);
      }
      if (j !== -1) {
        out += linksAndText(text, ctx);
        text = "";
        let code = s.slice(i + n, j);
        if (/^ .*[^ ].* $/.test(code)) code = code.slice(1, -1);
        out += `<code>${esc(code)}</code>`;
        i = j + n;
        continue;
      }
      text += fence;
      i += n;
      continue;
    }
    text += s[i];
    i += 1;
  }
  return out + linksAndText(text, ctx);
}

// -- block markdown ---------------------------------------------------------------------------------------

const HEADING = /^ {0,3}(#{1,6})(?:[ \t]+(.*?))?(?:[ \t]+#+)?[ \t]*$/;
const BULLET = /^\s*([-*+]|\d+[.)])\s+(.*)$/;
const RULE = /^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*$/;
const TABLE_SEP = /^\s*\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)*\|?\s*$/;

function cells(line) {
  let s = line.trim();
  if (s.startsWith("|")) s = s.slice(1);
  if (s.endsWith("|") && !s.endsWith("\\|")) s = s.slice(0, -1);
  return s.split(/(?<!\\)\|/).map((c) => c.trim().replace(/\\\|/g, "|"));
}

function table(rows, ctx) {
  let head = null;
  let body = rows;
  if (rows.length > 1 && TABLE_SEP.test(rows[1]) && rows[1].includes("-")) {
    head = cells(rows[0]);
    body = rows.slice(2);
  }
  let h = "<table>";
  if (head) h += "<thead><tr>" + head.map((c) => `<th>${inline(c, ctx)}</th>`).join("") + "</tr></thead>";
  h += "<tbody>" + body.map((r) => "<tr>" + cells(r).map((c) => `<td>${inline(c, ctx)}</td>`).join("") + "</tr>")
    .join("") + "</tbody></table>";
  return `<div class="table">${h}</div>`;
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
    if (list) out.push(`<${list.tag}>` + list.items.map((x) => `<li>${inline(x, ctx)}</li>`).join("") + `</${list.tag}>`);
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
      out.push(`<h${level}>${inline(h[2] || "", ctx)}</h${level}>`);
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
      if (!list) list = { tag, items: [] };
      list.items.push(b[2]);
      continue;
    }
    if (list && /^\s+\S/.test(line)) { list.items[list.items.length - 1] += " " + line.trim(); continue; }
    flushList();
    para.push(line);
  }
  flushAll();
  return out.join("\n");
}

// -- typed blocks -----------------------------------------------------------------------------------------

const STATUS = /^(\S+?):?(?:\s+\[([^\]]+)\])?(?:\s+(\S.*))?$/;

function statusBlock(body, ctx) {
  const items = [];
  let worst = "ok";
  for (const raw of body.split(LINES)) {
    const line = raw.trim();
    if (!line) continue;
    const m = STATUS.exec(line);
    const level = m ? parseLevel(m[1]) : null;
    const key = m && m[2] ? m[2].trim() : null;
    const text = m && m[3] ? m[3].trim() : key;
    if (!level || !text) {
      items.push(`<li class="raw">${esc(line)}</li>`);
      continue;
    }
    if (LEVELS[level] > LEVELS[worst]) worst = level;
    items.push(`<li class="lvl-${level}">${esc(text)}</li>`);
  }
  if (LEVELS[worst] > LEVELS[ctx.worst || "ok"]) ctx.worst = worst;
  return `<ul class="findings" data-worst="${worst}">${items.join("")}</ul>`;
}

function metricsBlock(body, ctx) {
  if (ctx.card) return "";
  const rows = [];
  for (const raw of body.split(LINES)) {
    const line = raw.trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    rows.push(parts.length === 2 ? `<tr><th>${esc(parts[0])}</th><td>${esc(parts[1])}</td></tr>`
      : `<tr><td colspan="2">${esc(line)}</td></tr>`);
  }
  return rows.length ? `<table class="metrics"><tbody>${rows.join("")}</tbody></table>` : "";
}

const ERROR = /error|fail|fatal|panic/i;

function logBlock(seg) {
  const title = seg.info.split(/\s+/).slice(1).join(" ");
  const lines = seg.body.replace(/\n+$/, "").trim() ? seg.body.replace(/\n+$/, "").split("\n") : [];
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

function chartBlock(seg, ctx) {
  const spec = loads(seg.body);
  if (!spec || typeof spec !== "object" || Array.isArray(spec)) return seg.body.trim() ? codeBlock(seg.body) : "";
  if (ctx.host && spec.host === undefined && spec.series === undefined) spec.host = ctx.host;
  const title = typeof spec.title === "string" ? spec.title : "";
  return `<figure class="chart" data-spec="${esc(JSON.stringify(spec))}">` +
    (title ? `<figcaption>${esc(title)}</figcaption>` : "") + `<div class="plot">loading chart…</div></figure>`;
}

function argText(v) {
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "string") return v;
  if (typeof v === "number" && Number.isFinite(v)) return String(v);
  return null;
}

// hkcore/blocks.py _make_action: label and tool required, args flat text, host taken out of args.
export function makeAction(item) {
  if (!item || typeof item !== "object" || Array.isArray(item)) return null;
  const { label, tool } = item;
  const args = item.args === undefined ? {} : item.args;
  if (typeof label !== "string" || !label.trim() || typeof tool !== "string" || !tool.trim()) return null;
  if (!args || typeof args !== "object" || Array.isArray(args)) return null;
  if (!(item.for === undefined || item.for === null || typeof item.for === "string")) return null;
  const clean = {};
  for (const [k, v] of Object.entries(args)) {
    const s = argText(v);
    if (s === null) return null;
    clean[k] = s;
  }
  const host = clean.host === undefined ? null : clean.host;
  delete clean.host;
  return { label: label.trim(), tool: tool.trim(), host, args: clean };
}

export function actionButton(a) {
  return `<button class="action" type="button" data-action="${esc(JSON.stringify(a))}">${esc(a.label)}</button>`;
}

function actionBlock(body, ctx) {
  if (ctx.card || !body.trim()) return "";
  const whole = loads(body);
  const items = [];
  const bad = [];
  if (whole !== undefined) {
    items.push(...(Array.isArray(whole) ? whole : [whole]));
  } else {
    for (const line of body.split(LINES)) {
      if (!line.trim()) continue;
      const item = loads(line);
      if (item === undefined) bad.push(line.trim());
      else items.push(item);
    }
  }
  const buttons = [];
  for (const item of items) {
    const a = makeAction(item);
    if (a) buttons.push(actionButton(a));
    else bad.push(JSON.stringify(item));
  }
  return (buttons.length ? `<div class="actions">${buttons.join("")}</div>` : "") +
    (bad.length ? codeBlock(bad.join("\n")) : "");
}

// -- the whole stream -------------------------------------------------------------------------------------

// ctx: {runId, card, host}. ctx.worst is set to the worst status level seen ("ok" when there is none).
export function renderMarkdown(text, ctx = {}) {
  if (!ctx.worst) ctx.worst = "ok";
  const out = [];
  for (const seg of segments(text || "")) {
    switch (seg.kind) {
      case "markdown": out.push(markdown(seg.body, ctx)); break;
      case "status": out.push(statusBlock(seg.body, ctx)); break;
      case "metrics": out.push(metricsBlock(seg.body, ctx)); break;
      case "log": out.push(logBlock(seg)); break;
      case "chart": out.push(chartBlock(seg, ctx)); break;
      case "action": out.push(actionBlock(seg.body, ctx)); break;
      default: out.push(codeBlock(seg.body));
    }
  }
  return out.filter(Boolean).join("\n");
}

// What a fix button's confirm says: the tool, the host and every argument, on one line.
export function confirmText(a) {
  const flat = (s) => String(s).replace(UNSAFE, " ").replace(/\s+/g, " ").trim();
  const args = Object.entries(a.args || {}).map(([k, v]) => `${flat(k)}=${flat(v)}`);
  return `Run ${flat(a.tool)}` + (a.host ? ` on ${flat(a.host)}` : "") + (args.length ? ` with ${args.join(", ")}` : "") +
    "?";
}

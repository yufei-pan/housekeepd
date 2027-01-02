"""The web page (housekeepd/web): its renderer tests under node, its CSP-clean markup, and the page served
through make_servers with a FakeEngine on a temp socket. No real daemon, no real hosts."""
import http.client
from html.parser import HTMLParser
import itertools
import json
import math
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading

import pytest

from hk_testlib import HK, FakeEngine, as_streamed, history_answer, unix_request, wait_until
from hkcore import charts, cli, term, web
from hkcore.blocks import KINDS, Parsed, Settler, _parse_status, segments
from hkcore.config import Config

WEB = HK / "web"
FILES = ("index.html", "app.js", "md.js", "chart.js", "style.css")
CSP = ("default-src 'self'; img-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'")


def _without_comments(name, text):
    if name.endswith(".html"):
        return re.sub(r"<!--.*?-->", "", text, flags=re.S)
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    if name.endswith(".js"):
        text = re.sub(r"(?m)^\s*//.*$", "", text)
    return text


def test_the_page_puts_claudes_description_behind_the_lead_the_push_and_hk_use():
    from hkcore.blocks import DESCRIPTION_LEAD
    assert "`%s${p.description}`" % DESCRIPTION_LEAD in _without_comments("app.js", (WEB / "app.js").read_text())


def test_node_renderer_tests_pass():
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    # The limit is there to end a node that hangs: the tests take 8 s of CPU and 20 s alone, but on a host at a load of 300 they
    # were still running after 120 s, twice (2026-12-31). So five times that.
    r = subprocess.run([node, "--test", str(HK / "tests" / "web" / "md.test.mjs"), str(HK / "tests" / "web" / "app.test.mjs")],
                       capture_output=True, text=True, timeout=600, cwd=HK)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "# fail 0" in r.stdout or "ℹ fail 0" in r.stdout, r.stdout


def test_page_has_no_inline_script_or_style():
    html = (WEB / "index.html").read_text()
    assert re.search(r"<script(?![^>]*\bsrc=)", html) is None and " style=" not in html and "<style" not in html
    assert re.search(r"\son[a-z]+\s*=", html, re.I) is None    # no inline event handlers either
    for name in FILES:
        text = (WEB / name).read_text()
        assert "javascript:" not in _without_comments(name, text).lower(), name
    for name in ("app.js", "md.js", "chart.js"):
        code = _without_comments(name, (WEB / name).read_text())
        # A few CSSOM writes are allowed (properties, which CSP's style-src does not block, unlike a style attribute in
        # markup): the card packing's `.style.gridRowEnd`, a loading chart's height and where a chart's box stands.
        assert re.search(r"\beval\s*\(|new Function|setAttribute\(\s*['\"]style|\.style\.(?!(?:gridRowEnd|minHeight|left|top)\b)|"
                         r"insertAdjacentHTML|document\.write|outerHTML", code) is None, name


def test_innerhtml_only_takes_renderer_output():
    """Every innerHTML assignment in app.js is the result of renderMarkdown or renderChart (or empties it)."""
    code = _without_comments("app.js", (WEB / "app.js").read_text())
    sets = re.findall(r"\.innerHTML\s*=\s*([^;]+);", code)
    assert sets, "app.js renders through innerHTML somewhere"
    for rhs in sets:
        assert re.fullmatch(r"\s*(renderMarkdown|renderChart)\(.*\)\s*|\s*\"\"\s*", rhs, re.S), rhs


def test_suggestions_sit_under_the_notes_and_above_the_cards():
    html = (WEB / "index.html").read_text()
    order = [html.index(part) for part in ('id="notes"', '<section id="suggestions"', 'id="cards"')]
    assert order == sorted(order)
    for part in ('<ul id="suggestion-list"', '<details id="tasks"'):
        assert order[1] < html.index(part) < order[2], part


def test_the_verdict_comes_first_then_the_sessions_the_ask_box_and_what_needs_you():
    """The one line that says whether anything is wrong is the first thing read, on a phone too; only the banner, which
    says that the page can't tell, stands over it. The strip and the ask box are hidden until the first status."""
    html = (WEB / "index.html").read_text()
    parts = ["</header>", "<main>", 'id="banner"', '<h1 id="verdict"', 'id="tools-off"',
             '<ul id="claude" class="sessions" aria-label="Claude Code sessions" hidden></ul>',
             '<section id="ask" class="ask" hidden>', '<ul id="need"', '<ul id="notes"']
    order = [html.index(part) for part in parts]
    assert order == sorted(order), parts


def test_the_header_links_to_the_tools_far_down_the_page():
    html = (WEB / "index.html").read_text()
    head = html[html.index("<header"):html.index("</header>")]
    assert '<a class="toplink" href="#tools">Tools</a>' in head and '<section id="tools" class="tools">' in html


def test_page_references_only_local_files():
    for name in FILES:
        text = _without_comments(name, (WEB / name).read_text())
        assert "http://" not in text and "https://" not in text, name
        assert "//cdn" not in text and "@import" not in text, name
    html = (WEB / "index.html").read_text()
    refs = re.findall(r"(?:src|href)=\"([^\"]+)\"", html)
    assert "#safe" in refs    # the home page links to the safe list
    for ref in refs:
        if re.fullmatch(r"#[a-z]+", ref):    # a view of this page, not a file
            continue
        assert ref.startswith("/static/"), ref
        assert (WEB / ref[len("/static/"):]).is_file(), ref


@pytest.fixture
def srv():
    base = Path(tempfile.mkdtemp(prefix="hkp-", dir="/tmp"))    # unix socket paths are limited to 108 bytes
    try:
        config = Config(user_login="owner@example.com", socket=base / "run" / "web.sock",
                        cli_token=base / "cli.token", web_dir=WEB, out_dir=base / "out",
                        page_url="https://hub.example.ts.net:8443/", page_devices=("100.64.0.9",),
                        events_listen=None)    # never the live daemon's 127.0.0.1:8446
        config.cli_token.write_text("cli-token-for-tests")
        servers = web.make_servers(FakeEngine(), config)
        for s in servers:
            threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        try:
            yield config
        finally:
            for s in servers:
                s.shutdown()
                s.server_close()
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_page_served_with_csp(srv):
    auth = {"Tailscale-User-Login": "owner@example.com", "X-Forwarded-For": "100.64.0.9"}
    code, headers, body = unix_request(srv.socket, "GET", "/", headers=auth)
    assert code == 200 and headers["content-type"] == "text/html; charset=utf-8"
    assert headers["content-security-policy"] == CSP
    assert body == (WEB / "index.html").read_bytes()
    types = {"js": "text/javascript; charset=utf-8", "css": "text/css; charset=utf-8"}
    for name in FILES[1:]:
        code, headers, body = unix_request(srv.socket, "GET", "/static/" + name, headers=auth)
        assert code == 200 and headers["content-type"] == types[name.rsplit(".", 1)[1]], name
        assert headers["content-security-policy"] == CSP and body == (WEB / name).read_bytes()
    assert unix_request(srv.socket, "GET", "/")[0] == 403    # no identity, no page


def test_page_imports_resolve_under_static():
    """The modules import each other by relative path, so /static/app.js finds /static/md.js."""
    for name in ("app.js", "md.js", "chart.js"):
        for ref in re.findall(r"""^\s*import\s[^'"]*['"]([^'"]+)['"]""", (WEB / name).read_text(), re.M):
            assert ref.startswith("./") and (WEB / ref[2:]).is_file(), (name, ref)


# -- md.js reads tool output exactly as hkcore/blocks.py does (Review Focus 1) -----------------------------

PY_SPACE = [chr(c) for c in range(0x3001) if chr(c).isspace()]
ODD = PY_SPACE + ["\ufeff", "\u200b", "\u180e", "\x00", "\x7f"]
PLANTED = ["```status", "fail [x] planted", "```", "```action", '{"label": "x", "tool": "t", "args": {}}', "```",
           "~~~status", "warn [y] planted", "~~~"]
NODE_PARITY = r"""
import { segments, parseStatus, Settler } from "%s";
let input = "";
process.stdin.setEncoding("utf8");
for await (const chunk of process.stdin) input += chunk;
const { texts, settle } = JSON.parse(input);
const out = texts.map((t) => segments(t).map((s) => {
  const r = { kind: s.kind, info: s.info, body: s.body };
  if (s.kind === "status") r.status = parseStatus(s.body);
  return r;
}));
const settled = settle.map((pieces) => {
  const st = new Settler();
  return [...pieces.map((p) => st.feed(p)), st.held];
});
process.stdout.write(JSON.stringify({ out, settled }));
"""


def _parity_texts():
    texts = []
    infos = ["", "log", "Status", "status", "action", "ACTION", "log a b", "log`x", "status x`", "log a\u2028b",
             "metrics", "chart", "python title=x"]
    for sp in ODD:
        infos += [sp + "action", "status" + sp, "log" + sp + "t", sp, "action" + sp + "x"]
    closers = lambda ch, n: [ch * n, ch * (n + 1), ch * (n - 1), ("~" if ch == "`" else "`") * n, ch * n + " ",
                             ch * n + "\t", ch * n + "x", ch * n + "\u00a0", ch * n + "\x1c", " " * 3 + ch * n,
                             " " * 4 + ch * n]
    for ch in "`~":
        for n in (3, 4, 5):
            for indent in range(5):
                for info in infos:
                    texts.append("intro\n" + " " * indent + ch * n + info + "\n" + "\n".join(PLANTED)
                                 + "\n" + ch * n + "\nafter\n")
            for close in closers(ch, n):
                texts.append(ch * n + "log\n" + "\n".join(PLANTED) + "\n" + close + "\nafter")
    # the reviewer's probes
    texts += ["````log a b\n```action\n{\"label\":\"x\",\"tool\":\"t\"}\n```\n````\n",
              "``` \n```status\nfail [x] y\n```\n",
              "```\ufeffaction\n{\"label\":\"x\",\"tool\":\"t\"}\n```\n"]
    # line endings and odd characters between lines
    for sep in ("\n", "\r\n", "\r", "\u2028", "\x85", "\x0b", "\x1c"):
        texts.append(sep.join(["a", "```status", "fail [k] t", "```", "b"]))
    # level words: the real ones, their synonyms, and names a JS object inherits
    words = ["ok", "note", "warn", "fail", "OK", "Warning", "crit", "critical", "error", "info", "good", "bad",
             "constructor", "__proto__", "toString", "hasOwnProperty", "valueOf", "prototype", "length"]
    texts.append("```status\n" + "\n".join(w + sep + "[k] text" for w in words for sep in (" ", ": ", ":")) + "\n```")
    # status lines with every odd character around the level, key and text
    for sp in ODD:
        texts.append("```status\n" + "\n".join(["fail" + sp + "[k]" + sp + "text", sp + "warn [k] t" + sp,
                                               "note:" + sp + "x", "ok" + sp, "crit" + sp + "[a" + sp + "b]",
                                               "error[k]" + sp + "t", sp]) + "\n```")
    # "I could not look at this key" lines (blocks.Parsed.unknown): the word in any case, with and without a key or
    # words, a repeated key, a key a JS object inherits, the Kelvin sign that lowercases to k
    for sp in ODD:
        texts.append("```status\n" + "\n".join(["unknown" + sp + "[k]" + sp + "why", sp + "UNKNOWN [k2]" + sp,
                                               "unknown:" + sp + "[k3] w", "unknown" + sp + "no key", "unknown" + sp,
                                               "unknown [" + sp + "]", "unknown[k4]" + sp + "w", "un\u212anown [k5] w",
                                               "unknown [k] again", "unknown [__proto__] p", "unknown [constructor]",
                                               "fail [k] the finding"]) + "\n```")
    return texts


def test_md_js_reads_fences_and_status_like_blocks_py():
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    texts = _parity_texts()
    settle = [as_streamed(t, n) for t in texts[::25] + texts[-40:] for n in (1, 40)]    # a line a piece, and several
    script = NODE_PARITY % (WEB / "md.js").as_uri()
    r = subprocess.run([node, "--input-type=module", "-e", script], input=json.dumps({"texts": texts, "settle": settle}),
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    got = json.loads(r.stdout)
    assert len(texts) > 2000 and len(got["out"]) == len(texts) and len(got["settled"]) == len(settle)
    for text, js in zip(texts, got["out"]):
        want = []
        for seg in segments(text):
            item = {"kind": seg.kind, "info": seg.info, "body": seg.body}
            if seg.kind == "status":
                p = Parsed()
                _parse_status(seg.body, p)
                item["status"] = {"findings": [{"level": f.level, "key": f.key, "text": f.text} for f in p.findings],
                                  "bad": p.bad_lines, "unknown": p.unknown}
            want.append(item)
        assert js == want, repr(text)
    for pieces, js in zip(settle, got["settled"]):
        st = Settler()
        assert js == [st.feed(piece) for piece in pieces] + [st.rest()], pieces


def test_date_fields_are_not_prefilled_from_the_browser_clock():
    """An empty date field gets the server's own default ("today" on the day the run happens)."""
    code = _without_comments("app.js", (WEB / "app.js").read_text())
    assert "localDate" not in code and "new Date()" not in code
    case = re.search(r'case "date":(.*?)case "int"', code, re.S).group(1)
    assert "value" not in case


def test_new_tabs_never_get_the_opener():
    for name in ("index.html", "app.js", "md.js"):
        text = (WEB / name).read_text()
        for m in re.finditer(r"target=\"_blank\"|target: \"_blank\"", text):
            near = text[m.start():m.start() + 80]
            assert "noopener noreferrer" in near, (name, near)
    html = (WEB / "index.html").read_text()
    assert re.search(r'<a id="shell"[^>]*target="_blank" rel="noopener noreferrer"', html)


def test_the_operators_own_links_stand_in_the_header_after_shell():
    html = (WEB / "index.html").read_text()
    assert re.search(r'hidden>Shell</a>\s*<span id="links" class="links"></span>\s*</header>', html)


NODE_SPANS = r"""
import { inline } from "%s";
let input = "";
process.stdin.setEncoding("utf8");
for await (const chunk of process.stdin) input += chunk;
const unesc = (s) => s.replace(/&quot;/g, '"').replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&#39;/g, "'")
  .replace(/&#61;/g, "=").replace(/&#96;/g, "`").replace(/&amp;/g, "&");
process.stdout.write(JSON.stringify(JSON.parse(input).map((t) =>
  [...inline(t).matchAll(/<span class="c-(\w+)">(.*?)<\/span>/g)].map((m) => [m[1], unesc(m[2])]))));
"""


def _term_spans(text):
    """The (level, text) colour spans the terminal draws for one line of card prose."""
    from hkcore.blocks import SPAN_LEVELS
    from hkcore.term import _mark, safe
    marked = _mark(safe(text))
    return [[SPAN_LEVELS[ord(m.group(1)) - 0xFDD0], m.group(2)]
            for m in re.finditer("([\ufdd0-\ufddf])([^\ufdd0-\ufdef]*)[\ufde0-\ufdef]", marked)]


def test_md_js_and_the_terminal_colour_the_same_spans():
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    texts = ["CPU {{warn:97%}} · {{fail:91 °C}} and {{ok:fine}}", "{{dim:a}}{{note:b}}", "{{Warn:case}} {{OK:x}}",
             "{{pink:x}} {{warn:}} {{warn:open", "{{warn:a}}}", "{{warn:a}b}}", "{{{warn:x}}}", "{{warn:{{ok:x}}}}",
             "`{{ok:code}}` {{ok:out}}", "``{{ok:two}}`` `x", "` {{warn:unclosed code", "a ``` {{ok:y}} ``` b",
             "`a``b` {{ok:z}}", "{{warn:<b>&amp;</b>}}", "{{warn:a = b}}", "{ {warn:x} }", "{{ warn:x}}", "{{warn :x}}",
             "{{fail:x}} {{fail:y}} {{nope:z}} {{dim:w}}", "{{warn:\u00b0C}} {{ok:\u2191 3}}",
             "{{warning:a}} {{ error :b}} {{Info:c}} {{good:d}} {{ DIM :e}} {{crit:f}} {{bad:g}}",
             "{{constructor:x}} {{__proto__:y}} {{toString:z}} {{\tok\t:t}} {{w arn:s}}"]
    r = subprocess.run([node, "--input-type=module", "-e", NODE_SPANS % (WEB / "md.js").as_uri()],
                       input=json.dumps(texts), capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    for text, js in zip(texts, json.loads(r.stdout)):
        assert js == _term_spans(text), text


NODE_BIDI = r"""
import { bidiEscaped } from "%s";
let input = "";
process.stdin.setEncoding("utf8");
for await (const chunk of process.stdin) input += chunk;
process.stdout.write(JSON.stringify(JSON.parse(input).map((t) => bidiEscaped(t))));
"""


def test_md_js_writes_out_every_bidi_character_exactly_as_blocks_py_does():
    """The page's copy of blocks.BIDI and of bidi_escaped (web/md.js bidiEscaped) against the core's, over every member
    and the neighbours on each side of every range, and over every other code point (one text of all of them, the
    surrogates left out): the same escape (lower-case hex, a backslash and U with eight digits for a tag character, never
    JavaScript's braces), and nothing else touched."""
    from hkcore.blocks import _BIDI_CHARS, bidi_escaped
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    members = [chr(c) for c in range(0x110000) if _BIDI_CHARS.fullmatch(chr(c))]
    assert len(members) == 142
    neighbours = [chr(c) for c in (0x061B, 0x061D, 0x200B, 0x200D, 0x2027, 0x202F, 0x2065, 0x206A, 0xDFFFF, 0xE0080,
                                   0x1F44D, 0xE9, 0xFFFD, 0x85, 0x0A)] + [chr(92), chr(92) + "u202e", chr(92) + "U000e0041"]
    texts = members + neighbours + ["a%sb" % c for c in members] + ["".join(members + neighbours)]
    everything = "".join(chr(c) for c in range(0x110000) if not 0xD800 <= c <= 0xDFFF)    # one text, every code point
    r = subprocess.run([node, "--input-type=module", "-e", NODE_BIDI % (WEB / "md.js").as_uri()],
                       input=json.dumps(texts + [everything]), capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    got = json.loads(r.stdout)
    whole = got.pop()
    assert len(got) == len(texts)
    want = bidi_escaped(everything)
    if whole != want:    # the first place the page's class and the core's list part
        at = next((i for i, (a, b) in enumerate(zip(whole, want)) if a != b), min(len(whole), len(want)))
        pytest.fail("every code point: the page and the core part at %d: %r against %r"
                    % (at, whole[max(0, at - 12):at + 12].encode("unicode_escape"),
                       want[max(0, at - 12):at + 12].encode("unicode_escape")))
    for text, js in zip(texts, got):
        assert js == bidi_escaped(text), (text.encode("unicode_escape"), js)
    for c, js in zip(members, got):
        assert js.isascii() and js != c, c.encode("unicode_escape")
    for c, js in zip(neighbours, got[len(members):]):
        assert js == c, c.encode("unicode_escape")


# -- the page and the terminal draw the same of a tool's output -------------------------------------------------------

LOG_40 = ["Nov 02 03:%02d:07 hub app[%d]:\t%s" % (i, 900 + i, "retry \x1b[31mfailed\x1b[0m" if i % 9 == 4 else "ok | `x` ** {{ok:y}}")
          for i in range(40)]
BUTTONS = ('{"label": "Restart smbd", "tool": "unit-restart", "args": {"unit": "smbd.service", "host": "gpu1"}, "for": "k"}\n'
           '\n{"label": "Retry, with a note", "tool": "update-retry", "args": {"steps": "[\\"a b\\"]", "n": 2, "dry": true}}\n'
           'not json {\n')
# one sample of each block kind of a tool's output, as messy as the real thing: (name, text)
BLOCKS = [
    ("markdown", "Kernel 6.8.12 · up 12 d\n**Pack** 51.2 V, {{warn:4 °C under the cutoff}} \u202eabc\n\n## Filesystems\n"
                 "- `/srv/data` 91 % {{fail:fills in about 3 h}}\n- `{{ok:as written}}` {{pink:too}}\n3. third\n\n"
                 "| Mount | Used | |\n|---|---:|---|\n| /srv/a\\|b | **91 %** | {{warn:+1.4 %/h}} |\n| / |\n|\n| | |\n\nafter\n"),
    ("markdown, bars", "used {{bar:93/50}} 93% {{bar:x}} `{{bar:7}}` {{ Bar : 250 }}\n\n|  |  |  |  |\n|---|---|---|---|\n"
                       "| Plan \u202eA | {{bar:48.6/76}} | {{warn:49%}} | $3 |\n| B | {{dim:no data}} | | |\n| C | {{bar:0/100}} | 0% | |\n\n"
                       "| /srv | {{bar:97}} | {{fail:97%}} | 2 GiB free |\n"),
    ("status", "```status security hold=5m again=notify\nfail [disk:/srv] /srv 99 % full \x1b[2J\nWARNING [k2] seen \u2066twice\u2069\n"
               "crit: no key\nunknown [k3] could not look\nnot a finding at all\n\nok [k4]\ninfo a note\n```\n"),
    ("status, nothing to read", "```status quiet\n```\n"),
    ("metrics", "```metrics\ncpu.load1 3.25\ndisk_pct.srv-1a2b3c4d 91\n\nthree words here\nmem.pct\t45\n```\n"),
    ("chart, history", '```chart\n{"title": "Pack", "metrics": ["power.pack_v", "power.soc"], "since": "24h"}\n```\n'),
    ("chart, names of its own", '```chart\n{"title": "Power", "metrics": ["power.pack_v", "power.soc_pct", "no.samples"], "names": '
                                '["Pack voltage", "", "Nothing \u202ehere"], "since": "7d"}\n```\n'),
    ("chart, one with a name", '```chart\n{"title": "Today", "metric": "power.soc_pct", "name": "Battery", "from": "2026-11-01"}\n```\n'),
    ("chart, more than there is room for", '```chart\n%s\n```\n' % json.dumps({"metrics": ["m%d" % i for i in range(11)]})),
    ("chart, another host's", '```chart\n{"title": "Load", "metric": "cpu.load1", "host": "gpu1"}\n```\n'),
    ("chart, a line with a state", '```chart\n{"title": "Tank", "metrics": ["tank.level_pct", "tank.l_w", "tank.temp_c"], "names": ["Level"], '
                                   '"states": [{"metric": "tank.pump", "on": "filling \u202e", "off": "draining"}, null, {"metric": "tank.heat"}]}\n```\n'),
    ("chart, several lines in one", '```chart\n{"title": "T", "metrics": ["power.soc_pct", "tank.level_pct", "power.pack_v", "no.samples"], "names": '
                                    '["CPU", "Memory", "Volts", "Nothing"], "kinds": ["cpu", "memory", "x", "gpu"], "since": "24h"}\n```\n'),
    ("chart, several lines and no data", '```chart\n{"metrics": ["no.samples", "none.either"], "names": ["CPU"], "kinds": ["cpu", "gpu"]}\n```\n'),
    ("chart, a drawing for each unit", '```chart\n{"metrics": ["tank.level_pct", "power.soc_pct", "power.pack_v", "no.samples"], "names": ["Tank", "Battery", '
                                       '"Pack"], "colors": ["blue", "pink", "lime"], "states": [{"metric": "tank.pump", "on": "filling"}]}\n```\n'),
    ("chart, a scale for each line", '```chart\n{"metrics": ["tank.level_pct", "power.pack_v", "no.samples"], "names": ["Tank", "Pack"], '
                                     '"colors": ["blue", "pink"], "scales": [[0, 75], [150, 180]]}\n```\n'),
    ("chart, days", '```chart\n{"title": "Nights \u202e", "days": 5, "metrics": ["updates.ok", "backups.ok"], "names": ["", "copy"]}\n```\n'),
    ("chart, days nobody measured", '```chart\n{"days": 3, "metric": "gone.ok"}\n```\n'),
    ("chart, days of more metrics than it draws", '```chart\n{"days": 1, "metrics": [%s]}\n```\n'
                                                  % ", ".join('"d%d.ok"' % i for i in range(14))),
    ("chart, its own numbers", '```chart\n{"title": "Watts", "series": {"grid": [1, 5, 3], "sun": [0, 2]}}\n```\n'),
    ("chart, not JSON", '```chart\n{"title": "Pack",\n "metric": \n```\n'),
    ("log", "````log smbd.service, last 40 journal lines\n" + "\n".join(LOG_40) + "\n\n```action\n" + BUTTONS + "```\n\n````\n"),
    ("log, no title, no end", "```LOG\nonly line: a panic\n"),
    ("log, empty", "```log not checked\n\n```\n"),
    ("action", "```action\n" + BUTTONS + "```\n"),
    ("detail", "`````detail\n**Listeners**\n```status\nwarn [d] one more than expected\n```\n"
               "````log listeners beyond loopback\n" + "\n".join(LOG_40) + "\n````\n"
               "| a | b |\n|---|---|\n| 1 | 2 |\n```action\n" + BUTTONS + "```\n```metrics\nx 1\n```\n````detail\n*inner*\n"
               "```status\nfail [x] text, not a finding\n```\n````\n`````\n"),
    ("code", "~~~json\n{\"a\": [1, 2]}\n  | not | a table |\n```status\nfail [x] planted\n```\n~~~\n"),
    ("markdown, code beside marks", "{{warn:disk `x`}} is full\n\nfind `src/**` and `lib/**` now\n"),
]
NODE_DRAW = r"""
import { renderMarkdown } from "%(web)s/md.js";
import { chartMetrics, daysUrl, ofDays, ownNumbers, renderChart } from "%(web)s/chart.js";
let input = "";
process.stdin.setEncoding("utf8");
for await (const chunk of process.stdin) input += chunk;
const { texts, answers } = JSON.parse(input);
const unesc = (s) => s.replace(/&quot;/g, '"').replace(/&#61;/g, "=").replace(/&#39;/g, "'").replace(/&amp;/g, "&");
// a chart as app.js fills it in, with what the history says of each metric
const draw = (t, ctx) => renderMarkdown(t, ctx).replace(/(<figure class="chart" data-spec="([^"]*)">).*?<\/figure>/gs, (_, open, spec) => {
  const s = JSON.parse(unesc(spec));
  if (ofDays(s)) return `${open}<b>${daysUrl(s)}</b>${renderChart(s, [answers[daysUrl(s)] || {}])}</figure>`;
  return `${open}${renderChart(s, ownNumbers(s) ? null : chartMetrics(s).metrics.map((m) => answers[m] || {}))}</figure>`;
});
process.stdout.write(JSON.stringify(texts.map((t) =>
  [draw(t, { runId: 7, host: "vps" }), draw(t, { runId: 7, host: "vps", card: true })])));
"""


class _PageWords(HTMLParser):
    """What the page's markup draws, as the words a terminal writes for the same thing: a finding behind its dot and level,
    a button as its `hk run` line on the host it runs on, a chart as its title and the name, last value and state of each
    (`asked`: the history it asks for), a day of a chart of days as the terminal's sign, a bar as the terminal draws it, code
    in its backticks. Each client has its own words for what a chart ranges over, as it has its own picture. Two things are the page's alone: the fold over a log's earlier lines, and a run's metrics
    table (a terminal shows what was printed last, and a hundred names there push the report off the screen)."""

    def __init__(self, html):
        super().__init__(convert_charrefs=True)
        self.text, self.asked, self.skip, self.red = [], [], 0, []
        html = re.sub(r'<svg class="bar".*?aria-label="([0-9.]+)%(?:, mark at ([0-9.]+)%)?">.*?</svg>', self._bar, html)
        # a drawing of several lines names them to a screen reader, and on a card in the rows under it
        # a drawing of several lines says each one's name, and with a key its last value too, which the terminal prints
        html = re.sub(r'data-i="lines\d">(<p class="ch-s ch-k">.*?</p>)?<div class="ch-p"><svg[^>]* aria-label="([^"]*)".*?</svg>', lambda m: "> " + " ".join(
            line.partition(",")[0].replace(":", "", 1) if m.group(1) else line.partition(":")[0] for line in m.group(2).split("; ")) + " ", html, flags=re.S)
        html = re.sub(r'<table class="metrics">.*?</table>|<svg.*?</svg>|<p class="ch-s(?: ch-k)?">.*?</p>', "", html, flags=re.S)
        self.asked += [("days", url) for url in re.findall(r"<b>(.*?)</b>", html)]
        html = re.sub(r'<b>.*?</b>', "", html)
        html = re.sub(r'<i class="d-(\w+)">[^<]*</i>', lambda m: term.DAY_SIGNS[m.group(1)][0], html)
        self.feed(html)
        self.close()

    @staticmethod
    def _bar(m):
        """The bar as the terminal draws it, once its lengths say what its label does."""
        value, mark = (None if n is None else float(n) for n in m.groups())
        assert re.findall(r'class="bar-full" width="([0-9.]+)%"', m.group()) == [m.group(1)]
        assert re.findall(r'class="bar-mark" x1="([0-9.]+)%" x2="([0-9.]+)%"', m.group()) == [(m.group(2),) * 2] * (mark is not None)
        return term.unmark(term.bar(value, mark))

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        put = self.text.append
        if tag in ("button", "summary"):
            self.skip += 1
        if tag == "li" and (a.get("class") or "").startswith("lvl-"):
            put("\n● %s: " % a["class"][len("lvl-"):])
        elif tag == "li":
            put("\n" if "class" in a else "\n%s " % (a["value"] + "." if "value" in a else "-"))
        elif tag == "button":
            b = json.loads(a["data-action"])
            put("\n[%s] %s" % (b["label"], term.run_command(b["tool"], b["host"], b["args"])))
        elif tag == "figure":
            spec = json.loads(a["data-spec"])
            if "series" not in spec and "days" not in spec:
                states = [s and s["metric"] for s in spec.get("states") or ()] + [None] * term.MAX_METRICS
                self.asked += [(name, spec["host"], state) for name, state in
                               zip((spec.get("metrics") or [spec["metric"]])[:term.MAX_METRICS], states)]
        elif re.fullmatch(r"h\d", tag):
            put("\n#")
        elif tag == "code" and "code" not in self._open:
            put("`")
        elif tag == "span" and a.get("class") == "err":
            self.red.append("")
        elif tag == "span" and "day-s" in (a.get("class") or ""):
            put(" ")
        if tag in ("td", "th", "p", "tr", "pre", "div", "br", "h3", "h4"):
            put(" ")
        self._open = a.get("class") or ""

    _open = ""    # the class of the tag opened last: the <code> of a code block follows its <pre class="code">

    def handle_endtag(self, tag):
        self.skip -= tag in ("button", "summary")

    def handle_data(self, data):
        if not self.skip:
            self.text.append(data)
            if self.red and self.red[-1] == "":
                self.red[-1] = data


def _words(text):
    """The words of a drawing: a table row's and a line's layout are each client's own, and so are the backticks and
    hashes of its markdown."""
    return re.sub(r"[`#]", " ", text).split()


def test_the_page_and_the_terminal_draw_the_same_of_every_block_kind():
    """One sample of each block kind through both renderers' own entry points (md.js renderMarkdown; term.render_stream for
    a run's output, term.section_lines for a card's section): the same words in the same order, the same lines of a log
    red, the same history asked for the same host. What one draws and the other doesn't is a person who reads less."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    answers = {"power.pack_v": history_answer([51.2, 50.5, 51.96], "power.pack_v"), "power.soc": history_answer([3, 2], "power.soc"),
               "power.soc_pct": history_answer([12, 74, 71.25], "power.soc_pct"), "cpu.load1": history_answer([0.5], "cpu.load1"),
               "m3": history_answer([3 * 2 ** 30, 0], "m.x_bytes"),
               "tank.level_pct": history_answer([40, 50], "tank.level_pct", state=[0, 1]), "tank.l_w": history_answer([4, 5]),
               "tank.temp_c": history_answer([20, 21], "tank.temp_c", state=[1, 0]),
               "/api/days?days=5&metric=updates.ok&name=&metric=backups.ok&name=copy": {
                   "days": [1.7e9 + 86400 * k for k in range(5)], "words": charts.DAY_WORDS, "rows": [
                       {"name": "gpu\u202e1", "days": ["none", "good", "failed", "mended", "good"]}, {"name": "copy", "days": ["good"] * 5}]},
               "/api/days?days=1" + "".join("&metric=d%d.ok&name=" % i for i in range(12)): {
                   "days": [1.7e9], "words": charts.DAY_WORDS, "rows": [{"name": "hub", "days": ["good"]}]}}
    urls = {}    # the page's address of a chart of days, by the terminal's own request

    class Client:
        def get_json(self, path):
            urls["asked"] = path
            return answers[path]
    r = subprocess.run([node, "--input-type=module", "-e", NODE_DRAW % {"web": WEB.as_uri()}], capture_output=True, text=True,
                       input=json.dumps({"texts": [text for _, text in BLOCKS], "answers": answers}), timeout=60)
    assert r.returncode == 0, r.stderr
    kinds = {seg.kind for _, text in BLOCKS for seg in segments(text)}
    assert kinds == {"markdown", "code", *KINDS}    # a new kind needs its sample here
    pages = json.loads(r.stdout)
    for card in (False, True):
        for (name, text), html in zip(BLOCKS, (page[card] for page in pages)):
            page, asked = _PageWords(html), []

            def history(metric, spec):
                if metric is None:    # through hk's own request
                    try:
                        return cli.history_values(Client())(metric, spec)
                    finally:
                        asked.append(("days", urls["asked"]))
                asked.append((metric, spec.get("host"), spec["state"] and spec["state"]["metric"]))
                return answers.get(metric)
            if card:
                drawn = term.section_lines({"host": "vps", "markdown": text}, 200, history, False)
                drawn = "".join(term.unmark(line) + "\n" for line, _ in drawn)
            else:
                drawn = term.render_stream(text, 200, False, history, host="vps")
            # the bars are the terminal's own picture, behind a chart's name and last value, and what they range over; the
            # window over several charts is what the page's time axes show
            bare = drawn if name == "markdown, bars" else re.sub(r"  [▁▂▃▄▅▆▇█ ]*[▁▂▃▄▅▆▇█][▁▂▃▄▅▆▇█ ]*(  .*)?$", "", drawn, flags=re.M)
            bare = re.sub(r"^last (?:%s)\n" % "|".join(term.SPANS.values()), "", bare, flags=re.M)
            words = _words(bare.replace("(no data)", "no data"))
            assert words == _words("".join(page.text)), (name, card)
            assert asked == page.asked, (name, card)
            nothing = name in ("metrics", "status, nothing to read") or card and name in ("action", "detail")    # only there
            assert bool(words) != nothing, (name, card)
            if name.startswith("log"):
                red = re.findall(r"\x1b\[31m(.*?)\x1b\[0m", term.render_stream(text, 200, True, host="vps"))
                assert red == [line.replace("\t", "    ") for line in page.red], name


def test_every_text_the_page_writes_itself_goes_through_set_text_and_every_confirm_through_ask():
    """app.js writes a text into a node only in setText(), asks a confirm only in ask() and sets the tab's title only
    through bidiEscaped, as el() writes a string child (the fake-DOM tests show what each draws): a bare write anywhere
    else would draw outside text as it came, and pinning every write here means no review has to find them. A text node
    made by hand is no way of the page's at all."""
    code = _without_comments("app.js", (WEB / "app.js").read_text())
    for sink, own in ((r"\.(?:textContent|innerText|outerText|nodeValue)\s*\+?=(?!=)", "setText"),
                      (r"(?<![\w$])confirm\s*\(", "ask")):
        body = re.search(r"\nfunction %s\([^)]*\) \{\n.*?\n\}\n" % own, code, re.S)
        assert body, own
        stray = [code[max(0, m.start() - 60):m.end() + 20] for m in re.finditer(sink, code)
                 if not body.start() <= m.start() < body.end()]
        assert not stray, (own, stray)
        assert re.search(sink, body.group()) and "bidiEscaped(" in body.group(), own
    titles = re.findall(r"\bdocument\.title\s*\+?=(?!=)([^;]*);", code)
    assert titles and all("bidiEscaped(" in t for t in titles), titles
    assert not re.search(r"\bcreateTextNode\s*\(", code)


def test_the_page_and_the_terminal_know_the_same_colours():
    """Each colour a host or a kind of bar can have is one on the page, in light and in dark, and one in the terminal; and a
    kind of bar has the same on both."""
    from hkcore.blocks import BAR_HUES
    from hkcore.config import HUES
    css = _without_comments("style.css", (WEB / "style.css").read_text())
    light, dark = (re.findall(r"--h-(\w+): (#[0-9a-f]{6});", part) for part in css.split("prefers-color-scheme: dark", 1))
    assert [n for n, _ in light] == [n for n, _ in dark] == list(HUES) and len({c for _, c in light + dark}) == 2 * len(HUES)
    assert re.findall(r"^\.h-(\w+) \{ --h: var\(--h-(\w+)\); \}$", css, re.M) == [(h, h) for h in HUES]
    code = (WEB / "md.js").read_text()
    assert json.loads(re.search(r"const HUES = new Set\((\[.*?\])\);", code).group(1)) == list(HUES)
    assert dict(json.loads(re.search(r"const BAR_HUES = new Map\((\[.*?\])\);", code).group(1))) == BAR_HUES
    assert set(BAR_HUES.values()) <= set(HUES) and list(term.HUE_CODES) == list(HUES) and len(term.MARKED) <= 16


def test_the_lines_of_one_graph_are_apart_for_every_eye():
    """CPU, memory and GPU are lines of one drawing: any two are at least 15 apart (OKLab, times 100), and 8 for an eye that takes
    red for green, of either kind (Machado and others, 2009, the whole defect)."""
    from hkcore.blocks import BAR_HUES
    eyes = {15: [[[1, 0, 0], [0, 1, 0], [0, 0, 1]]],
            8: [[[0.367322, 0.860646, -0.227968], [0.280085, 0.672501, 0.047413], [-0.011820, 0.042940, 0.968881]],
                [[0.152286, 1.052583, -0.204868], [0.114503, 0.786281, 0.099216], [-0.003882, -0.048116, 1.051998]]]}

    def oklab(color, eye):
        rgb = [(c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4) for c in (int(color[i:i + 2], 16) / 255 for i in (1, 3, 5))]
        r, g, b = (max(0, sum(k * c for k, c in zip(row, rgb))) for row in eye)
        l, m, s = ((x * r + y * g + z * b) ** (1 / 3) for x, y, z in (
            (0.4122214708, 0.5363325363, 0.0514459929), (0.2119034982, 0.6806995451, 0.1073969566), (0.0883024619, 0.2817188376, 0.6299787005)))
        return (0.2104542553 * l + 0.7936177850 * m - 0.0040720468 * s, 1.9779984951 * l - 2.4285922050 * m + 0.4505937099 * s,
                0.0259040371 * l + 0.7827717662 * m - 0.8086757660 * s)

    css = _without_comments("style.css", (WEB / "style.css").read_text())
    for part in css.split("prefers-color-scheme: dark", 1):
        ink = dict(re.findall(r"--h-(\w+): (#[0-9a-f]{6});", part))
        for a, b in itertools.combinations([ink[BAR_HUES[k]] for k in ("cpu", "memory", "gpu")], 2):
            for least, kinds in eyes.items():
                assert all(100 * math.dist(oklab(a, eye), oklab(b, eye)) >= least for eye in kinds), (a, b)


def test_a_hosts_name_reads_on_its_tint_in_every_colour_on_every_ground():
    """4.5:1, what WCAG asks of text this small, in light and in dark: the name says its own colour, so a muted line around it
    (a quiet row, a prompt's title) does not count."""
    css = _without_comments("style.css", (WEB / "style.css").read_text())
    rule = re.search(r"^\.fname\.hue \{ color: var\(--(\w+)\); background: color-mix\(in srgb, var\(--h\) (\d+)%, transparent\);", css, re.M)
    ink, part = rule[1], int(rule[2]) / 100
    light, dark = (dict(re.findall(r"--([\w-]+): (#[0-9a-f]{6});", p)) for p in css.split("prefers-color-scheme: dark", 1))
    rgb = lambda color: [int(color[i:i + 2], 16) / 255 for i in (1, 3, 5)]

    def luminance(color):    # WCAG 2.2, "relative luminance"
        r, g, b = (c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in color)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b
    for colors in (light, {**light, **dark}):
        for ground in ("bg", "surface", "code-bg", "amber-bg", "red-bg", "blue-bg"):
            for hue in (name for name in colors if name.startswith("h-")):
                tint = [h * part + g * (1 - part) for h, g in zip(rgb(colors[hue]), rgb(colors[ground]))]
                lo, hi = sorted((luminance(rgb(colors[ink])), luminance(tint)))
                assert (hi + 0.05) / (lo + 0.05) >= 4.5, (hue, ground, colors is light)
    # so are the words of a scale that is one line's alone, on a card and in a panel
    part = int(re.search(r"^\.plot-svg \.own \{ fill: color-mix\(in srgb, var\(--ink\) (\d+)%, var\(--text\)\); \}$", css, re.M)[1]) / 100
    for colors in (light, {**light, **dark}):
        for ground in ("bg", "surface"):
            for hue in (name for name in colors if name.startswith("h-")):
                ink = [h * part + t * (1 - part) for h, t in zip(rgb(colors[hue]), rgb(colors["text"]))]
                lo, hi = sorted((luminance(ink), luminance(rgb(colors[ground]))))
                assert (hi + 0.05) / (lo + 0.05) >= 4.5, ("own", hue, ground, colors is light)


def test_the_page_has_the_cases_section_and_no_text_under_13px():
    html = (WEB / "index.html").read_text()
    assert '<details id="closed" class="fold">' in html    # the longest part of the page after the cards, and nothing to do
    for ident in ("cases", "cases-open", "cases-closed"):
        assert 'id="%s"' % ident in html, ident    # #cases lands on the list, even before app.js runs
    css = _without_comments("style.css", (WEB / "style.css").read_text())
    for selector, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
        if selector.strip().startswith(".plot-svg"):
            continue    # chart labels in SVG user units: the chart scales them with its width
        for size in re.findall(r"font(?:-size)?:\s*([^;]+)", body):
            px = re.search(r"(?<![\w.(])(\d+(?:\.\d+)?)px", size)
            assert not px or float(px.group(1)) >= 13, (selector.strip(), size)


# -- the fixture the browser check runs against (tests/page_fixture.py) ----------------------------------------

def _fixture_call(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, path, None if body is None else json.dumps(body),
                     {**({"Content-Type": "application/json"} if body is not None else {}), **(headers or {})})
        answer = conn.getresponse()
        return answer.status, answer.read()
    finally:
        conn.close()


def test_page_fixture_starts_and_serves_its_cases():
    page = "http://browser.example:8000/"
    proc = subprocess.Popen([sys.executable, str(HK / "tests" / "page_fixture.py"), "--port", "0", "--page-url", page],
                            stdout=subprocess.PIPE, text=True)
    try:
        url = proc.stdout.readline().strip()    # printed once everything is seeded
        port = int(re.fullmatch(r"http://127\.0\.0\.1:(\d+)/", url).group(1))
        assert _fixture_call(port, "GET", "/")[0] == 200
        code, body = _fixture_call(port, "GET", "/api/status")
        status = json.loads(body)
        assert code == 200

        prompts = status["agent"]["prompts"]
        assert sorted(p["kind"] for p in prompts) == ["plan", "question", "tool", "tool", "tool", "tool", "tool", "tool"]
        assert all("raw" not in p for p in prompts)
        assert [p["differs"] for p in prompts if p["kind"] == "tool"].count(True) == 1
        assert [bool(p["allow_why"]) for p in prompts if p["kind"] == "tool"].count(True) == 1    # the server's why
        long = [p for p in prompts if p["cut"] and p["kind"] == "tool"]
        assert len(long) == 1 and len(long[0]["shown"]) < 2000
        code, body = _fixture_call(port, "GET", "/api/cases/%d" % long[0]["case"])
        whole = json.loads(body)["agent"]["prompts"][0]
        assert code == 200 and len(whole["shown"]) == 2000 and " " not in whole["shown"] and "raw" not in whole

        claude = status["claude"]    # the strip under the header: made-up sessions, and the seeded turns as the agent's
        assert [s["name"] for s in claude["sessions"]] == ["web-app", "docs", "unbroken" * 6, "infra",
                                                           "a <b>planted</b> name"]
        assert [bool(s["link"]) for s in claude["sessions"]] == [True, True, False, False, False]
        assert [s["shell"] for s in claude["sessions"]][:2] == ["https://zellij.example/work"] * 2
        assert [s["agents_words"] for s in claude["sessions"]] == ["2 agents", "", "4 agents", "", ""]
        turns = claude["agent"]["turns"]
        assert claude["agent"]["state"] == "waiting" and len(turns) > 1 and all(t["title"] for t in turns)
        assert {t["state"] for t in turns} == {"working", "waiting"}
        assert [t["agents_words"] for t in turns][0] == "3 agents" and claude["agents_note"] == ""
        assert {t["agents_words"] for t in turns[1:]} <= {""}    # every turn's record found: none says "not tracked"

        kinds = {c["kind"] for c in status["open_cases"]}
        assert {"ask", "tool"} <= kinds and any(c["kind"] not in ("ask", "tool") for c in status["open_cases"])
        details = {c["id"]: json.loads(_fixture_call(port, "GET", "/api/cases/%d" % c["id"])[1])
                   for c in status["open_cases"]}
        planted = [d for d in details.values() if d["title"] == "A conversation with every kind of line"]
        assert len(planted) == 1
        for kind in ("you", "claude", "claude-tool", "asked", "agent"):
            line = next(ln for ln in planted[0]["lines"] if ln["kind"] == kind)
            assert "```action" in line["text"] and "{{ok:" in line["text"], kind
        finding = next(d for d in details.values() if d.get("source") == "finding" and "app" in d["title"])
        assert any(ln["kind"] == "tool" and "```action" in ln["detail"] for ln in finding["lines"])
        # what the case page's screenshots need: a long turn, notes, and a finding a Resolve tap finds fixed or not
        turn = next(d for d in details.values() if d["kind"] == "ask" and d["title"].startswith("app.service went down"))
        kinds_in_turn = [ln["kind"] for ln in turn["lines"]]
        assert kinds_in_turn.count("claude-tool") >= 10 and kinds_in_turn.count("you") == 2
        assert finding["taps"][0] == "resolve" and finding["resolve_check"] == {"tool": "app-check", "host": "hub"}
        disk = next(d for d in details.values() if d.get("source") == "finding" and "/var" in d["title"])
        assert disk["resolve_check"] == {"tool": "disk", "host": "hub"}
        login = next(d for d in details.values() if d.get("source") == "finding" and "logged in" in d["title"])
        assert "resolve" not in login["taps"] and "expected" in login["taps"] and login["resolve_check"] is None
        assert "no fix clears" in login["resolve_why"] and "Expected" in login["resolve_why"]
        notes = [d for d in details.values() if d["kind"] == "note"]
        assert {tuple(d["taps"]) for d in notes} == {("resolve", "noise", "should-push", "dismiss"), ("resolve", "dismiss")}
        assert all(d["resolve_check"] is None for d in notes)
        code, body = _fixture_call(port, "POST", "/api/cases/%d/resolve" % disk["id"], {"code": status["run_code"]})
        assert code == 200 and json.loads(body)["check"] == "fixed"
        code, body = _fixture_call(port, "POST", "/api/cases/%d/resolve" % finding["id"], {"code": status["run_code"]})
        assert code == 200 and json.loads(body)["check"] == "still"
        running = [d for d in details.values() if d["agent"] and d["agent"]["live"]]
        assert len(running) == 1 and "```action" in running[0]["agent"]["live"]["text"]
        assert running[0]["agent"]["live"]["tool"]
        review = next(d for d in details.values() if d["kind"] == "tool")["proposal"]
        assert [x["name"] for x in review["replaces"]]
        assert status["tools_off"]

        edit = next(p for p in prompts if p["tool"] == "Edit")
        whole = json.loads(_fixture_call(port, "GET", "/api/cases/%d" % edit["case"])[1])["agent"]["prompts"][0]
        assert "old_string:\n    workers = 4\n    log_level = info\nnew_string:\n    workers = 8" in whole["shown"]
        assert any(p["tool"] == "Write" for p in prompts)
        assert {"opened", "closed", "pushed"} <= {ln["kind"] for d in details.values() for ln in d["lines"]}

        ideas = {c["title"]: c for c in status["open_cases"] if c["kind"] == "suggestion"}
        waiting = [c for c in ideas.values() if c["idea"] == "new"]
        assert len(waiting) == 3 and status["verdict"]["suggestions"] == 3
        assert "3 suggestions" in status["verdict"]["text"]
        assert any(len(c["title"]) == 120 and " " not in c["title"] for c in waiting)
        planted_idea = next(details[c["id"]] for c in waiting if "planted" in c["title"])
        assert "```action" in planted_idea["evidence"] and "{{ok:" in planted_idea["evidence"]
        assert ["hub", "web1"] in [c["hosts"] for c in waiting]
        assert sorted(c["idea"] for c in ideas.values()) == ["accepted", "new", "new", "new", "task"]
        accepted = next(c for c in ideas.values() if c["idea"] == "accepted")
        assert accepted["id"] in {p["case"] for p in prompts}
        security = next(d for d in details.values() if d["source"] == "scout" and d["kind"] == "security")
        assert "```action" in security["evidence"]

        scout = status["scout"]
        assert scout["enabled"] and scout["at"] == "06:00" and scout["running"] is None
        assert scout["last_line"] == "Looked at the release notes and the new units; filed three ideas."
        closed = json.loads(_fixture_call(port, "GET", "/api/cases?since=0")[1])["cases"]
        turn = next(c for c in closed if c["kind"] == "scout")
        lines = json.loads(_fixture_call(port, "GET", "/api/cases/%d" % turn["id"])[1])["lines"]
        assert any(ln["kind"] == "claude-tool" and "```action" in ln["detail"] for ln in lines)
        assert any(ln["kind"] == "claude" and ln["text"].startswith("Looked at") for ln in lines)

        cards = {c["title"]: c["sections"][0]["markdown"] for c in status["cards"]}
        assert cards["CVE watch"].strip() == ("Asked 386 of 412; 1 more not asked; 1 known exploited, no service runs any; "
                                              "14 known CVEs; 3 advisories name no CVE")
        assert cards["Questions"].strip() == "3 waiting for you"    # the fixture serves the card; only its text is checked here

        origin = {"Origin": page.rstrip("/")}
        code_of = {"code": status["run_code"]}
        task, gone, taken = waiting
        assert _fixture_call(port, "POST", "/api/cases/%d/task" % task["id"], code_of, origin)[0] == 200
        said = {**code_of, "reason": "a duplicate"}
        assert _fixture_call(port, "POST", "/api/cases/%d/dismiss" % gone["id"], said, origin)[0] == 200
        assert _fixture_call(port, "POST", "/api/cases/%d/accept" % taken["id"], code_of, origin)[0] == 200
        wait_until(lambda: taken["id"] in {p["case"] for p in json.loads(_fixture_call(port, "GET", "/api/status")[1])[
            "agent"]["prompts"]}, timeout=30)    # the turn the browser's Accept starts asks too
        after = json.loads(_fixture_call(port, "GET", "/api/status")[1])
        assert [c["idea"] for c in after["open_cases"] if c["id"] == task["id"]] == ["task"]
        gone = json.loads(_fixture_call(port, "GET", "/api/cases/%d" % gone["id"])[1])
        assert gone["close_reason"] == "dismissed: a duplicate"
        code, body = _fixture_call(port, "POST", "/api/scout", code_of, origin)
        assert code == 202 and json.loads(body)["case"]

        proposal = {"name": "mine", "files": {"run": "#!/bin/sh\nid -u\n", "tool.toml": 'title = "x"\n'},
                    "code": status["run_code"]}
        code, body = _fixture_call(port, "POST", "/api/tools/propose", proposal, {"Origin": page.rstrip("/")})
        assert code == 403 and b"no propose" in body    # a caller that reaches the port can't plant a tool

        ask = {"text": "hello", "code": status["run_code"]}
        assert _fixture_call(port, "POST", "/api/ask", ask, {"Origin": page.rstrip("/")})[0] == 202
        assert _fixture_call(port, "POST", "/api/ask", ask, {"Origin": "http://elsewhere.example"})[0] == 403

        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=20) == 0
    finally:
        proc.terminate()    # a failed test still lets it stop its fakes
        try:
            proc.wait(timeout=20)
        finally:
            proc.kill()
            proc.wait()
            proc.stdout.close()


def test_every_logo_the_page_can_ask_for_is_there_and_can_run_nothing():
    """A missing icon is a broken image in the header and a blank tab; an SVG is served as is, so it stays plain."""
    html = (WEB / "index.html").read_text()
    assert 'id="icon"' in html and 'href="/static/icon-grey.svg"' in html    # no claim before the first status
    assert 'src="/static/icon-grey.svg"' in html and 'href="/static/apple-touch-icon.png"' in html
    for tone in ("green", "amber", "red", "blue", "grey"):
        svg = (WEB / f"icon-{tone}.svg").read_text()
        assert svg.startswith("<svg ") and re.search(r"<script|<foreignObject|\son[a-z]+\s*=|href=", svg, re.I) is None
    png = (WEB / "apple-touch-icon.png").read_bytes()
    assert png[:8] == b"\x89PNG\r\n\x1a\n" and int.from_bytes(png[16:20], "big") == 180

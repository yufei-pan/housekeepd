"""The web page (housekeepd/web): its renderer tests under node, its CSP-clean markup, and the page served
through make_servers with a FakeEngine on a temp socket. No real daemon, no real hosts."""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading

import pytest

from hk_testlib import HK, FakeEngine, unix_request
from hkcore import web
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


def test_node_renderer_tests_pass():
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    r = subprocess.run([node, "--test", str(HK / "tests" / "web" / "md.test.mjs")], capture_output=True, text=True,
                       timeout=120, cwd=HK)
    assert r.returncode == 0, r.stdout + r.stderr


def test_page_has_no_inline_script_or_style():
    html = (WEB / "index.html").read_text()
    assert re.search(r"<script(?![^>]*\bsrc=)", html) is None and " style=" not in html and "<style" not in html
    assert re.search(r"\son[a-z]+\s*=", html, re.I) is None    # no inline event handlers either
    for name in FILES:
        text = (WEB / name).read_text()
        assert "javascript:" not in _without_comments(name, text).lower(), name
    for name in ("app.js", "md.js", "chart.js"):
        code = _without_comments(name, (WEB / name).read_text())
        assert re.search(r"\beval\s*\(|new Function|setAttribute\(\s*['\"]style|\.style\.|insertAdjacentHTML|"
                         r"document\.write|outerHTML", code) is None, name


def test_innerhtml_only_takes_renderer_output():
    """Every innerHTML assignment in app.js is the result of renderMarkdown or renderChart (or empties it)."""
    code = _without_comments("app.js", (WEB / "app.js").read_text())
    sets = re.findall(r"\.innerHTML\s*=\s*([^;]+);", code)
    assert sets, "app.js renders through innerHTML somewhere"
    for rhs in sets:
        assert re.fullmatch(r"\s*(renderMarkdown|renderChart)\(.*\)\s*|\s*\"\"\s*", rhs, re.S), rhs


def test_page_references_only_local_files():
    for name in FILES:
        text = _without_comments(name, (WEB / name).read_text())
        assert "http://" not in text and "https://" not in text, name
        assert "//cdn" not in text and "@import" not in text, name
    html = (WEB / "index.html").read_text()
    for ref in re.findall(r"(?:src|href)=\"([^\"]+)\"", html):
        assert ref.startswith("/static/"), ref
        assert (WEB / ref[len("/static/"):]).is_file(), ref


@pytest.fixture
def srv():
    base = Path(tempfile.mkdtemp(prefix="hkp-", dir="/tmp"))    # unix socket paths are limited to 108 bytes
    try:
        config = Config(user_login="owner@example.com", socket=base / "run" / "web.sock",
                        cli_token=base / "cli.token", web_dir=WEB, out_dir=base / "out",
                        page_url="https://hub.example.ts.net:8443/")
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
    auth = {"Tailscale-User-Login": "owner@example.com"}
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

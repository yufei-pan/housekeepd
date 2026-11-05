"""bin/hk and hkcore.cli: `bin/hk` runs as a subprocess against make_servers + FakeEngine on a temp socket."""
import dataclasses
import json
import os
from pathlib import Path
import pty
import re
import select
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace

import pytest

from hk_testlib import HK, HOSTS_TOML, FakeEngine, FakeRun
from hkcore import cli, web
from hkcore.config import Config
from hkcore.toolspec import ArgError
from test_hk_term import NOW, host_status

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
TOKEN = "cli-test-token"


@pytest.fixture
def srv():
    base = Path(tempfile.mkdtemp(prefix="hkc-", dir="/tmp"))
    try:
        (base / "web").mkdir()
        (base / "out").mkdir()
        config = Config(user_login="owner@example.com", socket=base / "run" / "web.sock", cli_token=base / "cli.token",
                        web_dir=base / "web", out_dir=base / "out", events_listen=None, timezone="UTC",
                        page_url="https://hub.example.ts.net:8443/")
        config.cli_token.write_text(TOKEN + "\n")
        engine = FakeEngine()
        engine.status_result = host_status()
        servers = web.make_servers(engine, config)
        for s in servers:
            threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        try:
            yield SimpleNamespace(engine=engine, sock=str(config.socket), token_file=str(config.cli_token), base=base,
                                  config=config)
        finally:
            for s in servers:
                s.shutdown()
                s.server_close()
    finally:
        shutil.rmtree(base, ignore_errors=True)


def base_env(extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HK_", "HWSTAT_", "COLUMNS", "NO_COLOR"))}
    env.update(extra or {})
    return env


def run_hk(argv, srv=None, *, prog="hk", env=None, sock=None, token_file=None, stdin=subprocess.DEVNULL, timeout=30,
           input=None, head=True):
    """(exit code, stdout, stderr) of bin/hk (symlinked as `prog`), with --socket/--token-file put first unless
    `head` is False."""
    base = Path(tempfile.mkdtemp(prefix="hkp-", dir="/tmp"))
    try:
        exe = base / prog
        exe.symlink_to(HK / "bin" / "hk")
        first = ["--socket", sock or srv.sock, "--token-file", token_file or srv.token_file] if head else []
        r = subprocess.run([sys.executable, str(exe), *first, *argv], capture_output=True, text=True, env=base_env(env),
                           timeout=timeout, **({"input": input} if input is not None else {"stdin": stdin}))
        return r.returncode, r.stdout, r.stderr
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_hwstat_old_options_still_parse():
    for argv in (["--watch"], ["-n", "2"], ["--no-gpu", "--no-ai", "--no-bak"], ["ops@gpu1"], ["--color=never"],
                 ["--no-color"], ["-h"], ["--color"], ["--interval", "0.5"], ["--", "gpu1"], ["-n2"],
                 ["--interval=3"], ["--color=ALWAYS"], ["--watch", "-n", "5", "--no-ai", "gpu1"]):
        assert cli.parse_dashboard(argv, prog="hwstat") is not None, argv
    o = cli.parse_dashboard(["--no-gpu", "--no-ai", "--no-bak", "-n", "3", "ops@gpu1", "--no-color"], prog="hwstat")
    assert (o.hide, o.interval, o.host, o.color) == ({"gpus", "ai", "backups"}, 3.0, "ops@gpu1", "never")
    assert cli.parse_dashboard(["--watch"], prog="hwstat").interval == 2.0
    assert cli.parse_dashboard([], prog="hwstat").interval is None
    assert cli.parse_dashboard(["--color"], prog="hwstat").color == "always"
    assert cli.parse_dashboard(["-h"], prog="hwstat").help


@pytest.mark.parametrize("argv,message", [
    (["--bogus"], "hwstat: unknown option: --bogus"),
    (["-n", "0"], "hwstat: interval must be a positive number of seconds (got: 0)"),
    (["-n", "abc"], "hwstat: interval must be a positive number of seconds (got: abc)"),
    (["--interval", "-3"], "hwstat: interval must be a positive number of seconds (got: -3)"),
    (["-n", "nan"], "hwstat: interval must be a positive number of seconds (got: nan)"),
    (["-n"], "hwstat: -n needs a seconds value"),
    (["--color=blue"], "hwstat: --color must be auto, always, or never (got: blue)"),
    (["gpu1", "vm1"], None),
])
def test_hwstat_errors_keep_their_wording(srv, argv, message):
    code, out, err = run_hk(argv, srv, prog="hwstat")
    lines = err.splitlines()
    assert code == 2 and out == ""
    assert lines[-1] == ("Usage: hwstat [--watch] [-n SEC] [--no-gpu] [--no-ai] [--no-bak] "
                         "[--color=auto|always|never] [[user@]host]")
    assert (lines[0] == message) if message else len(lines) == 1
    assert srv.engine.calls == []    # nothing was asked of the daemon


def test_hwstat_help_prints_usage_and_exits_0(srv):
    code, out, err = run_hk(["-h"], srv, prog="hwstat")
    assert code == 0 and "Usage: hwstat" in out and "--no-bak" in out and "--watch" in out and err == ""
    code, out, _ = run_hk(["dashboard", "--help"], srv)
    assert code == 0 and "Usage: hk dashboard" in out


def test_dashboard_shows_verdict_findings_cards(srv):
    code, out, err = run_hk([], srv, env={"COLUMNS": "120"})
    assert code == 0 and err == ""
    assert out.splitlines()[0].startswith("2 things need you · 1 note")
    assert "gpu1: daily update failed" in out and "╭" in out and "\x1b" not in out    # a pipe: no colour
    assert "→ hk run unit-restart --host hub unit=smbd" in out
    assert run_hk(["dashboard"], srv, env={"COLUMNS": "120"})[1] == out == run_hk([], srv, prog="hwstat",
                                                                                   env={"COLUMNS": "120"})[1]


def test_dashboard_host_filter_and_hide_flags(srv):
    env = {"COLUMNS": "100"}
    code, out, _ = run_hk(["ops@gpu1", "--no-ai"], srv, prog="hwstat", env=env)
    assert code == 0 and "gpu1: daily update failed" in out and "hub" not in out.replace("Host · hub", "X").split("Host")[0]
    assert "smbd" not in out and "AI accounts" not in out and "Host · gpu1" in out and "Host · hub" not in out
    out = run_hk(["--no-gpu", "--no-ai", "--no-bak"], srv, prog="hwstat", env=env)[1]
    assert "GPUs and models" not in out and "AI accounts" not in out and "Backups" not in out and "Power" in out
    assert "AI accounts" in run_hk([], srv, env=env)[1]
    code, out, err = run_hk(["nosuchhost"], srv, env=env)
    assert code == 2 and err.startswith("hk: unknown host: nosuchhost (known: hub, gpu1, vm1)")


def test_dashboard_narrow_is_one_column_and_fits(srv):
    code, out, _ = run_hk([], srv, env={"COLUMNS": "60"})
    lines = out.splitlines()
    assert code == 0 and max(len(l) for l in lines) <= 60
    assert not any(l.count("╭") > 1 for l in lines) and sum(l.startswith("╭") for l in lines) == 6
    wide = run_hk([], srv, env={"COLUMNS": "140"})[1].splitlines()
    assert max(len(l) for l in wide) <= 140 and any(l.count("╭") == 2 for l in wide)
    assert max(len(l) for l in run_hk([], srv, env={"COLUMNS": "garbage"})[1].splitlines()) <= 80    # default 80


def test_dashboard_colour_rules(srv):
    env = {"COLUMNS": "100"}
    assert "\x1b[" in run_hk(["--color=always"], srv, env=env)[1] and "\x1b[" in run_hk(["--color"], srv, env=env)[1]
    assert "\x1b" not in run_hk(["--color=never"], srv, env=env)[1]
    assert "\x1b" not in run_hk(["--no-color", "--color=auto"], srv, env=env)[1]
    assert "\x1b" not in run_hk([], srv, env=env)[1]
    assert "\x1b" not in run_hk(["--color=auto"], srv, env={**env, "NO_COLOR": "1"})[1]
    assert "\x1b[" in run_hk(["--color=always"], srv, env={**env, "NO_COLOR": "1"})[1]    # explicit beats ambient
    assert "\x1b" not in run_hk([], srv, env={**env, "HWSTAT_COLOR": "always"})[1]    # old HWSTAT_* are ignored


def test_dashboard_colour_on_a_tty_and_under_watch(srv, tmp_path):
    out = tty_run(["--socket", srv.sock, "--token-file", srv.token_file], {"COLUMNS": "100", "TERM": "xterm"})
    assert "\x1b[" in out and "2 things need you" in ANSI.sub("", out)
    out = tty_run(["--socket", srv.sock, "--token-file", srv.token_file], {"COLUMNS": "100", "TERM": "dumb"})
    assert "\x1b[" not in out
    # parent is watch(1): colour on although stdout is a pipe
    if shutil.which("watch"):
        outfile = tmp_path / "w.out"
        cmd = "%s %s --socket %s --token-file %s > %s" % (sys.executable, HK / "bin" / "hk", srv.sock,
                                                         srv.token_file, outfile)
        tty_run_cmd(["watch", "-t", "-n", "100", "sh", "-c", cmd], {"TERM": "xterm", "COLUMNS": "100"},
                    wait_for=outfile)
        assert "\x1b[" in outfile.read_text()


def tty_run(args, env, *, stdin_input=None, timeout=20):
    return tty_run_cmd([sys.executable, str(HK / "bin" / "hk"), *args], env, timeout=timeout)


def tty_run_cmd(cmd, env, *, timeout=20, wait_for=None):
    """Runs cmd with a pty as stdout/stdin; returns what it printed (kills it if wait_for appears)."""
    master, slave = pty.openpty()
    p = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, env=base_env(env), close_fds=True)
    os.close(slave)
    data = b""
    end = time.time() + timeout
    try:
        while time.time() < end:
            if wait_for is not None and Path(wait_for).exists() and Path(wait_for).stat().st_size:
                break
            r, _, _ = select.select([master], [], [], 0.1)
            if r:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                data += chunk
            elif p.poll() is not None:
                break
    finally:
        p.kill()
        p.wait()
        os.close(master)
    return data.decode(errors="replace")


def test_watch_redraws_and_hides_the_cursor_on_a_tty(srv):
    out = tty_run(["--socket", srv.sock, "--token-file", srv.token_file, "-n", "0.2"], {"COLUMNS": "100"}, timeout=2)
    assert out.count("\x1b[H\x1b[2J") >= 3 and "\x1b[?25l" in out and out.count("2 things need you") >= 3


def test_watch_survives_a_daemon_blip_once_it_has_drawn(srv, tmp_path):
    cmd = [sys.executable, str(HK / "bin" / "hk"), "--socket", srv.sock, "--token-file", srv.token_file, "-n", "0.1"]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=base_env({"COLUMNS": "100"}), text=True)
    token = Path(srv.token_file)
    try:
        time.sleep(0.8)
        token.unlink()    # the daemon "goes away": hk cannot authenticate
        time.sleep(0.8)
        assert p.poll() is None                        # still running, still trying
        token.write_text(TOKEN)
        time.sleep(0.8)
        assert p.poll() is None
    finally:
        p.terminate()
        out, err = p.communicate(timeout=10)
    frames = out.split("\x1b[H\x1b[2J")[1:]
    kinds = ["blip" if f.startswith("hk: housekeepd is not answering") else "ok" if "2 things need you" in f else "?"
             for f in frames]
    assert p.returncode == 0 and "?" not in kinds
    assert kinds[0] == "ok" and kinds[-1] == "ok" and "blip" in kinds    # drew, lost it, drew again
    # first frame cannot be drawn: exit 3 at once
    code, _, err = run_hk(["--watch"], sock=str(tmp_path / "none.sock"), token_file=str(tmp_path / "t"), timeout=10)
    assert code == 3 and err.startswith("hk: housekeepd is not answering on ")


def test_status_exit_codes(srv):
    code, out, _ = run_hk(["status"], srv, env={"COLUMNS": "100"})
    assert code == 1 and out.splitlines()[0] == "2 things need you · 1 note" and "╭" not in out
    assert "● gpu1: daily update failed" in out
    st = host_status()
    st["findings"] = [f for f in st["findings"] if f["level"] == "note"]
    st["verdict"] = {"text": "All good · 1 note", "need_you": 0, "notes": 1}
    srv.engine.status_result = st
    assert run_hk(["status"], srv)[0] == 0
    code, out, _ = run_hk(["status", "--json"], srv)
    assert code == 0 and json.loads(out)["verdict"]["notes"] == 1
    srv.engine.status_result = host_status()
    code, out, _ = run_hk(["status", "--json"], srv)
    assert code == 1 and json.loads(out)["verdict"]["need_you"] == 2    # raw JSON, same exit rule


def test_list_one_line_per_tool(srv):
    srv.engine.inventory_result = [
        {"name": "power-day", "title": "Power on a day", "description": "d", "card": False, "order": 100, "every": None,
         "timeout": 10, "changes": False, "hosts": ["hub"], "user": "root",
         "params": {"day": {"type": "date", "default": "today", "choices": None, "description": ""}}, "error": None},
        {"name": "unit-restart", "title": "Restart a unit", "description": "d", "card": False, "order": 100,
         "every": None, "timeout": 30, "changes": True, "hosts": ["hub", "vps"], "user": "root",
         "params": {"unit": {"type": "text", "default": None, "choices": None, "description": ""},
                    "mode": {"type": "choice", "default": "restart", "choices": ["restart", "start"],
                             "description": ""}}, "error": None},
        {"name": "broken", "title": "Broken", "description": "", "card": False, "order": 100, "every": None,
         "timeout": 30, "changes": False, "hosts": [], "user": "root", "params": {}, "error": "tool.toml: bad"}]
    for cmd in ("list", "ls", "LIST"):
        code, out, _ = run_hk([cmd], srv)
        assert code == 0
    lines = out.splitlines()
    assert len(lines) == 3
    day = next(l for l in lines if l.startswith("power-day"))
    assert day.split()[1] == "reads" and "hub" in day and "day:date=today" in day and day.rstrip().endswith("Power on a day")
    restart = next(l for l in lines if l.startswith("unit-restart"))
    assert restart.split()[1] == "changes" and "hub,vps" in restart and "unit:text" in restart
    assert "mode:restart|start=restart" in restart
    broken = next(l for l in lines if l.startswith("broken"))
    assert "broken: tool.toml: bad" in broken
    assert json.loads(run_hk(["list", "--json"], srv)[1])[1]["name"] == "unit-restart"


def test_run_streams_and_returns_tool_exit(srv):
    srv.engine.runs["demo"] = FakeRun(lines=["## Demo\n", "line two\n"], exit=3)
    code, out, err = run_hk(["run", "demo", "--host", "hub", "--detail", "unit=smbd", "--mode", "fast", "--dry"],
                            srv)
    assert code == 3 and out == "## Demo\nline two\n"
    assert srv.engine.calls[-1] == ("run_now", "demo", "hub", {"unit": "smbd", "mode": "fast", "dry": "true"},
                                    True, True)
    run_hk(["run", "demo", "--host=gpu1", "host=vm1", "k=a=b", "--n=5"], srv)
    # host=... is the host as well (the last one wins); everything else is a parameter
    assert srv.engine.calls[-1][1:4] == ("demo", "vm1", {"k": "a=b", "n": "5"})
    srv.engine.runs["slow"] = FakeRun(lines=["a\n"], exit=None, timed_out=True, reason="timed out after 30 s")
    code, out, err = run_hk(["run", "slow"], srv)
    assert code == 124 and out == "a\n" and "timed out after 30 s" in err
    srv.engine.runs["off"] = FakeRun(lines=[], exit=None, unreachable=True, reason="ssh: connection refused")
    code, _, err = run_hk(["run", "off", "--host", "vps"], srv)
    assert code == 255 and "ssh: connection refused" in err
    srv.engine.runs["ok"] = FakeRun(lines=["fine\n"], exit=0)
    assert run_hk(["run", "ok"], srv)[0] == 0


def test_run_argument_errors_use_the_servers_message(srv):
    srv.engine.runs["need"] = FakeRun(error=ArgError("unit: required (expected text)"))
    code, out, err = run_hk(["run", "need"], srv)
    assert code == 2 and out == "" and err == "hk: unit: required (expected text)\n"
    code, _, err = run_hk(["run", "nosuch"], srv)
    assert code == 2 and "unknown tool 'nosuch'" in err
    code, _, err = run_hk(["run"], srv)
    assert code == 2 and "Usage: hk run <tool>" in err and srv.engine.calls == [("run_now", "need", None, {}, False, True),
                                                                                  ("run_now", "nosuch", None, {}, False, True)]


def test_run_changes_tool_sends_confirm(srv):
    srv.engine.runs["unit-restart"] = FakeRun(lines=["restarted\n"], changes=True)
    code, out, _ = run_hk(["run", "unit-restart", "--host", "hub", "unit=smbd"], srv)
    assert code == 0 and out == "restarted\n"
    assert srv.engine.calls[-1] == ("run_now", "unit-restart", "hub", {"unit": "smbd"}, False, True)


def test_run_raw_when_not_a_tty(srv):
    md = "## Pack\n\n```status\nwarn [p] pack low\n```\n```metrics\nv 1\n```\n"
    srv.engine.runs["pack"] = FakeRun(lines=[md[:9], md[9:]], exit=0)
    code, out, _ = run_hk(["run", "pack"], srv)
    assert code == 0 and out == md
    assert run_hk(["run", "pack", "--raw"], srv)[1] == md


def test_run_renders_on_a_tty_unless_raw(srv):
    md = "## Pack\n```status\nwarn [p] pack low\n```\n```metrics\nv 1\n```\n"
    srv.engine.runs["pack"] = FakeRun(lines=[md[:20], md[20:]], exit=0)
    base = ["--socket", srv.sock, "--token-file", srv.token_file]
    out = tty_run(base + ["run", "pack"], {"COLUMNS": "80", "TERM": "xterm"}).replace("\r\n", "\n")
    assert "\x1b[1m## Pack\x1b[0m" in out and "● pack low" in out and "metrics" not in out and "```" not in out
    out = tty_run(base + ["run", "pack", "--raw"], {"COLUMNS": "80", "TERM": "xterm"}).replace("\r\n", "\n")
    assert out == md


def test_run_chart_fetches_history_from_the_daemon(srv):
    srv.engine.metric_hosts_result = {"power.pack_v": ["hub"]}
    srv.engine.history_result = {("power.pack_v", "hub"): [(NOW + i, i, i, i) for i in range(8)]}
    chart = '```chart\n{"title": "Pack", "metric": "power.pack_v", "since": "6h"}\n```\n'
    srv.engine.runs["c"] = FakeRun(lines=[chart])
    base = ["--socket", srv.sock, "--token-file", srv.token_file]
    out = tty_run(base + ["run", "c"], {"COLUMNS": "80", "TERM": "dumb"})
    assert "Pack: ▁▂▃▄▅▆▇█" in out
    call = next(c for c in srv.engine.calls if c[0] == "history")
    assert call[1:3] == ("power.pack_v", "hub") and abs((call[4] - call[3]) - 6 * 3600) < 60


def test_history_sparkline_and_json(srv):
    srv.engine.metric_hosts_result = {"power.pack_v": ["hub"]}
    pts = [(NOW + 60 * i, 50.0 + i, 51.0 + i, 52.0 + i) for i in range(8)]
    srv.engine.history_result = {("power.pack_v", "hub"): pts}
    code, out, _ = run_hk(["history", "power.pack_v", "--since", "2h"], srv, env={"COLUMNS": "60"})
    lines = out.splitlines()
    assert code == 0 and "power.pack_v" in lines[0] and "hub" in lines[0] and "8 points" in lines[0]
    assert "▁" in out and "█" in out and "min 50" in out and "avg 54.5" in out and "max 59" in out
    call = srv.engine.calls[-1]
    assert call[0] == "history" and abs((call[4] - call[3]) - 7200) < 60
    code, out, _ = run_hk(["hist", "power.pack_v", "--host", "HUB", "--json"], srv)
    data = json.loads(out)
    assert code == 0 and data["metric"] == "power.pack_v" and data["points"][0][1:] == [50.0, 51.0, 52.0]
    code, out, _ = run_hk(["history", "power.pack_v", "--from", "2026-11-01T00:00", "--to", "2026-11-01T06:00"], srv)
    assert code == 0 and srv.engine.calls[-1][4] - srv.engine.calls[-1][3] == 6 * 3600
    code, out, err = run_hk(["history", "nosuch.metric"], srv)
    assert code == 2 and err.strip() == "hk: no history for nosuch.metric"
    srv.engine.metric_hosts_result["m"] = ["hub"]
    code, out, _ = run_hk(["history", "m"], srv)
    assert code == 0 and "no data" in out
    code, _, err = run_hk(["history", "power.pack_v", "--since", "forever"], srv)
    assert code == 2 and err.startswith("hk: since:")
    assert run_hk(["history"], srv)[0] == 2


def test_not_answering_is_exit_3(tmp_path):
    tok = tmp_path / "tok"
    tok.write_text("x")
    for argv in ([], ["status"], ["list"], ["run", "x"], ["history", "m"]):
        code, out, err = run_hk(argv, sock=str(tmp_path / "none.sock"), token_file=str(tok))
        assert code == 3 and out == ""
        assert err == "hk: housekeepd is not answering on %s (systemctl status housekeepd)\n" % (tmp_path / "none.sock")
    # a socket file nobody listens on
    import socket
    dead = tmp_path / "dead.sock"
    s = socket.socket(socket.AF_UNIX)
    s.bind(str(dead))
    s.close()
    assert run_hk(["status"], sock=str(dead), token_file=str(tok))[0] == 3
    # no token file at all: housekeepd is not running (it writes the file at start)
    assert run_hk(["status"], sock=str(dead), token_file=str(tmp_path / "gone"))[0] == 3


def test_permission_error_is_run_as_root(srv, tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root can read everything, so an unreadable token file needs a non-root run")
    os.chmod(srv.token_file, 0)    # as the real token file is to anyone but root
    code, out, err = run_hk(["status"], srv)
    assert code == 3 and err == "hk: run as root\n"


def test_wrong_token_is_refused_with_exit_3(srv, tmp_path):
    bad = tmp_path / "bad"
    bad.write_text("not-the-token")
    code, out, err = run_hk(["status"], srv, token_file=str(bad))
    assert code == 3 and "refused the token" in err and str(bad) in err


def test_env_defaults_for_socket_and_token(srv):
    exe = HK / "bin" / "hk"
    env = base_env({"HK_SOCKET": srv.sock, "HK_TOKEN_FILE": srv.token_file})
    r = subprocess.run([sys.executable, str(exe), "status", "--json"], capture_output=True, text=True, env=env,
                       stdin=subprocess.DEVNULL, timeout=30)
    assert r.returncode == 1 and json.loads(r.stdout)["verdict"]["need_you"] == 2


def test_hk_help_and_unknown_command(srv):
    code, out, _ = run_hk(["-h"], srv)
    assert code == 0 and all(w in out for w in ("dashboard", "status", "list", "run", "history"))
    assert run_hk(["help"], srv)[0] == 0
    code, out, err = run_hk(["status", "--bogus"], srv)
    assert code == 2 and err.splitlines()[0] == "hk: unknown option: --bogus"
    code, out, err = run_hk(["--bogus"], srv)
    assert code == 2 and err.splitlines()[0] == "hk: unknown option: --bogus"


def test_bin_hk_finds_hkcore_beside_it_and_names_itself_from_argv0():
    text = (HK / "bin" / "hk").read_text()
    assert "/usr/local/lib/housekeepd" in text and "basename" in text
    assert os.access(HK / "bin" / "hk", os.X_OK)


class FakeTTY:
    def __init__(self):
        self.text = ""

    def isatty(self):
        return True

    def write(self, text):
        self.text += text

    def flush(self):
        pass


def test_raw_on_a_tty_defuses_controls_but_a_pipe_gets_every_byte(srv):
    planted = "ok\x1b]52;c;ZXZpbA==\x07 \x1b[2J \x9b31m tab\there\nsecond \u202e line\n"
    srv.engine.runs["evil"] = FakeRun(lines=[planted[:11], planted[11:]], exit=0)
    code, out, _ = run_hk(["run", "evil"], srv)
    assert code == 0 and out == planted                  # not a tty: byte for byte
    base = ["--socket", srv.sock, "--token-file", srv.token_file]
    out = tty_run(base + ["run", "evil", "--raw"], {"COLUMNS": "80", "TERM": "xterm"}).replace("\r\n", "\n")
    assert out == "ok\ufffd]52;c;ZXZpbA==\ufffd \ufffd[2J \ufffd31m tab\there\nsecond \ufffd line\n"


def test_a_failing_tool_says_why_on_stderr(srv):
    srv.engine.runs["bad"] = FakeRun(lines=["partial\n"], exit=3, reason="exit 3: Traceback boom \x1b[2J")
    code, out, err = run_hk(["run", "bad"], srv)
    assert code == 3 and out == "partial\n" and err == "hk: exit 3: Traceback boom \ufffd[2J\n"
    srv.engine.runs["bad"] = FakeRun(exit=2, reason=None)
    assert run_hk(["run", "bad"], srv)[1:] == ("", "hk: exit 2\n")
    srv.engine.runs["slow"] = FakeRun(exit=None, timed_out=True, reason="timed out after 30 s\x07")
    assert run_hk(["run", "slow"], srv)[1:] == ("", "hk: timed out after 30 s\ufffd\n")
    assert run_hk(["run", "ok-tool"], srv)[2].startswith("hk: unknown tool")
    srv.engine.runs["fine"] = FakeRun(lines=["x\n"], exit=0, reason="ignored on success")
    assert run_hk(["run", "fine"], srv)[1:] == ("x\n", "")


def test_server_error_text_is_defused(srv):
    srv.engine.runs["need"] = FakeRun(error=ArgError("unit: bad \x1b[2J value"))
    assert run_hk(["run", "need"], srv)[2] == "hk: unit: bad \ufffd[2J value\n"


def test_live_tty_render_keeps_the_paragraph_spacing(srv):
    from hkcore.term import render_stream
    md = "## Pack\n\nFirst paragraph.\n\n\nSecond paragraph.\n\n```status\nwarn [p] low\n```\n\nAfter.\n"
    pieces = md.splitlines(keepends=True)
    srv.engine.runs["pack"] = FakeRun(lines=pieces, exit=0)
    base = ["--socket", srv.sock, "--token-file", srv.token_file]
    out = tty_run(base + ["run", "pack"], {"COLUMNS": "80", "TERM": "xterm"}).replace("\r\n", "\n")
    assert out == render_stream(md, 80, True) and "Pack\x1b[0m\n\nFirst paragraph.\n\n\nSecond" in out


def test_a_cut_stream_still_draws_what_arrived(monkeypatch):
    class Cut:
        def stream_run(self, payload):
            yield {"out": "## Half\n```status\nwarn [x] still open"}
            raise cli.Fail(3, "housekeepd stopped answering on /x before the run finished")

    tty = FakeTTY()
    monkeypatch.setattr(sys, "stdout", tty)
    monkeypatch.setenv("TERM", "dumb")
    with pytest.raises(cli.Fail):
        cli.cmd_run(Cut(), ["t"])
    assert tty.text == "## Half\n● still open\n"    # the line that was settled, then the unfinished block


def test_list_widths_ignore_a_broken_tools_error(srv):
    srv.engine.inventory_result = [
        {"name": "power-day", "title": "Power on a day", "changes": False, "hosts": ["hub"],
         "params": {"day": {"type": "date", "default": "today"}}, "error": None},
        {"name": "broken", "title": "", "changes": False, "hosts": [], "params": {}, "error": "x" * 200}]
    lines = run_hk(["list"], srv)[1].splitlines()
    assert lines[0] == "power-day  reads  hub  day:date=today  Power on a day"
    assert lines[1].startswith("broken     broken: xxx")


def test_status_colour_options_read_like_the_dashboards(srv):
    env = {"COLUMNS": "100"}
    assert "\x1b" not in run_hk(["status", "--color=never"], srv, env=env)[1]
    assert "\x1b" not in run_hk(["status", "--color=auto"], srv, env=env)[1]    # a pipe
    assert "\x1b" not in run_hk(["status", "--no-color"], srv, env=env)[1]
    assert "\x1b[" in run_hk(["status", "--color=always"], srv, env=env)[1]
    assert "\x1b[" in run_hk(["status", "--color"], srv, env=env)[1]
    code, _, err = run_hk(["status", "--color=blue"], srv)
    assert code == 2 and err.splitlines()[0] == "hk: --color must be auto, always, or never (got: blue)"


def test_history_header_fits_a_narrow_terminal(srv):
    metric = "power." + "a_very_long_metric_name_" * 3
    srv.engine.metric_hosts_result = {metric: ["hub"]}
    srv.engine.history_result = {(metric, "hub"): [(NOW + i, i, i, i) for i in range(5)]}
    out = run_hk(["history", metric, "--since", "2h"], srv, env={"COLUMNS": "40"})[1]
    assert all(len(l) <= 40 for l in out.splitlines()) and out.splitlines()[0].endswith("…")
    srv.engine.history_result = {}
    assert all(len(l) <= 40 for l in run_hk(["history", metric], srv, env={"COLUMNS": "40"})[1].splitlines())


def test_run_arguments_are_read_tolerantly():
    assert cli.parse_run(["unit=smbd", "unit-restart"]) == ("unit-restart", None, {"unit": "smbd"}, False, False)
    assert cli.parse_run(["host=vps", "unit=a=b", "t", "x=1"]) == ("t", "vps", {"unit": "a=b", "x": "1"}, False, False)
    for yes in ("yes", "true", "1", "ON", "True"):
        assert cli.parse_run(["t", "--detail=" + yes, "--raw=" + yes]) == ("t", None, {}, True, True)
    for no in ("no", "false", "0", "off"):
        assert cli.parse_run(["t", "--detail=" + no, "--raw=" + no]) == ("t", None, {}, False, False)
    assert cli.parse_run(["--Detail", "t"]) == ("t", None, {}, True, False)
    assert cli.parse_run(["--dry", "unit-restart"]) == ("unit-restart", None, {"dry": "true"}, False, False)
    assert cli.parse_run(["--dry", "--mode=fast", "unit-restart", "--unit", "smbd", "--flag"]) == (
        "unit-restart", None, {"dry": "true", "mode": "fast", "unit": "smbd", "flag": "true"}, False, False)
    assert cli.parse_run(["--host", "hub", "--dry", "unit-restart"])[:3] == ("unit-restart", "hub", {"dry": "true"})
    with pytest.raises(cli.UsageError) as e:
        cli.parse_run(["t", "--detail=maybe"])
    assert e.value.message.startswith("--detail: expected true or false")


def test_run_sends_those_tolerant_forms(srv):
    srv.engine.runs["unit-restart"] = FakeRun(lines=["ok\n"], changes=True)
    assert run_hk(["run", "unit=smbd", "unit-restart", "--host", "hub", "--detail=yes"], srv)[0] == 0
    assert srv.engine.calls[-1] == ("run_now", "unit-restart", "hub", {"unit": "smbd"}, True, True)


# -- hk cases, hk case, hk tell, hk notes --------------------------------------------------------------------

@pytest.fixture
def book(srv):
    from hkcore.cases import CaseBook
    from hkcore.config import load_hosts
    from hkcore.store import Store
    store = Store(srv.base / "cases.sqlite")
    try:
        config = dataclasses.replace(srv.config, triage_url="http://m:1/v1", triage_key="gk-test-key-1",
                                     triage_name="owl")    # triage on; the off case builds its own
        srv.engine.cases = CaseBook(store, config, load_hosts(HOSTS_TOML))
        yield store
    finally:
        store.close()


def test_hk_tell_posts_and_prints_when(srv, book):
    code, out, err = run_hk(["tell", "--after", "2026-11-09", "--host", "HUB", "--from", "nightly-backup",
                             "confirm", "both", "restic", "repos", "were", "pruned"], srv)
    assert (code, err) == (0, "")
    cid = int(re.fullmatch(r"case (\d+): waits for the daily look on or after 2026-11-09\n", out).group(1))
    case = book.case(cid)
    assert (case["evidence"], case["host"], case["sender"], case["urgent"]) == (
        "confirm both restic repos were pruned", "hub", "nightly-backup", 0)
    # options after the words, any case, the --sender synonym; urgent wins over --after and says so
    code, out, err = run_hk(["tell", "smbd", "is", "down", "--URGENT", "--after=tomorrow", "--sender", "agent"], srv)
    assert code == 0 and err == ""
    first, second = out.splitlines()
    cid = int(re.fullmatch(r"case (\d+): triaged now", first).group(1))
    assert second == "--after ignored for an urgent note"
    assert (book.case(cid)["evidence"], book.case(cid)["urgent"], book.case(cid)["sender"]) == ("smbd is down", 1,
                                                                                                "agent")
    code, out, _ = run_hk(["tell", "--security", "odd", "ssh", "key"], srv)
    assert code == 0 and out.endswith(": triaged now\n")
    assert book.case(int(out.split()[1].rstrip(":")))["security"] == 1
    code, out, _ = run_hk(["tell", "--urgent=no", "--", "-5", "degrees", "in", "the", "rack"], srv)
    assert code == 0 and "waits for the daily look" in out
    assert book.case(int(out.split()[1].rstrip(":")))["evidence"] == "-5 degrees in the rack"
    code, out, _ = run_hk(["tell", "later", "--json"], srv)
    assert code == 0 and set(json.loads(out)) == {"case", "when"}


def test_hk_tell_says_what_happens_with_triage_off(srv):    # final review
    from hkcore.cases import CaseBook
    from hkcore.config import load_hosts
    from hkcore.store import Store
    store = Store(srv.base / "cases.sqlite")
    try:
        assert not srv.config.triage_on
        srv.engine.cases = CaseBook(store, srv.config, load_hosts(HOSTS_TOML))
        for flag in ("--urgent", "--security"):
            code, out, _ = run_hk(["tell", flag, "smbd", "is", "down"], srv)
            assert code == 0 and re.fullmatch(r"case \d+: pushes in 3 min without a why \(triage off\)\n", out), out
        code, out, _ = run_hk(["tell", "look", "at", "it", "later"], srv)
        assert code == 0 and re.fullmatch(r"case \d+: waits for Claude Code \(triage off\)\n", out), out
        code, out, _ = run_hk(["tell", "--urgent", "x", "--json"], srv)
        answer = json.loads(out)
        assert answer["triage"] == answer["gufo"] == "off"
    finally:
        store.close()


@pytest.mark.parametrize("answer", [{"case": 7, "when": "now", "triage": "off"},
                                    {"case": 7, "when": "now", "gufo": "off"}])
def test_hk_tell_reads_triage_or_gufo(answer, capsys):    # "gufo": what an older daemon answers
    client = SimpleNamespace(post_json=lambda path, body: answer)
    assert cli.cmd_tell(client, ["--urgent", "x"]) == 0
    assert capsys.readouterr().out == "case 7: pushes in 3 min without a why (triage off)\n"


def test_hk_tell_reads_stdin_dash(srv, book):
    code, out, err = run_hk(["tell", "--from", "agent", "-"], srv, input="line one\nline two `x` $(no)\n")
    assert code == 0 and err == ""
    cid = int(re.match(r"case (\d+):", out).group(1))
    assert book.case(cid)["evidence"] == "line one\nline two `x` $(no)"


def test_hk_tell_400_exits_2_with_reason(srv, book):
    for argv, why in ((["tell", "--after", "soon", "x"], "after:"),
                      (["tell", "--host", "nowhere", "x"], "unknown host")):
        code, out, err = run_hk(argv, srv)
        assert code == 2 and out == "" and why in err and err.startswith("hk: "), argv
    code, out, err = run_hk(["tell", "-"], srv, input="é" * 2049)
    assert (code, out, err) == (2, "", "hk: a note is at most 4 KB (this one is 4098 bytes)\n")
    for size in (100 << 10, 2 << 20):    # over the 64 KiB body cap and over 1 MiB: still the note's own limit
        code, out, err = run_hk(["tell", "-"], srv, input="z" * size)
        assert (code, out, err) == (2, "", "hk: a note is at most 4 KB (this one is %d bytes)\n" % size)
    code, out, err = run_hk(["tell", "-"], srv, input="  " + "z" * 4096 + "\n\n")    # stripped, as the server does
    assert code == 0, err
    before = len(book.cases(limit=100))
    for argv, inp in ((["tell"], None), (["tell", "-"], "  \n"), (["tell", "--urgent=maybe", "x"], None),
                      (["tell", "--bogus", "x"], None)):
        code, out, err = run_hk(argv, srv, input=inp)
        assert code == 2 and out == "" and err.splitlines()[-1].startswith("Usage: hk tell"), argv
    assert len(book.cases(limit=100)) == before    # nothing was told


def _rule_case(book, **kw):
    fields = dict(host="hub", source="finding", kind="rule", title="restic backup failed", ident="k1",
                  evidence="fail Backups: restic backup failed", opened=time.time() - 720, priority=0, triage="done",
                  verdict=json.dumps({"why": ["restic could not lock the repo:", "a stale lock from the 03:00 run"],
                                      "suggestions": ["unlock it"]}))
    fields.update(kw)
    return book.add_case(**fields)


def test_hk_cases_lines_and_json(srv, book):
    rule = _rule_case(book)
    note = srv.engine.cases.open_note("check the prune\nsecond line", host="hub", sender="a", now=time.time() - 60)
    gone = _rule_case(book, title="old one", closed=time.time() - 10, close_reason="the finding cleared",
                      verdict=None)
    book.update_case(note, needs_claude=1)
    code, out, err = run_hk(["cases"], srv)
    assert code == 0 and err == ""
    lines = out.splitlines()
    assert "%d open hub rule 12m ago restic backup failed — restic could not lock the repo:" % rule in lines
    assert "%d needs-claude hub note 1m ago check the prune" % note in lines
    assert "%d closed hub rule 12m ago old one" % gone in lines
    code, out, _ = run_hk(["case", "--open"], srv)    # the singular lists too; --open drops the closed one
    assert code == 0 and not any(l.startswith("%d " % gone) for l in out.splitlines()) and len(out.splitlines()) == 2
    code, out, _ = run_hk(["cases", "--json"], srv)
    assert code == 0 and {c["id"] for c in json.loads(out)["cases"]} == {rule, note, gone}
    assert len(json.loads(run_hk(["cases", "--open", "--json"], srv)[1])["cases"]) == 2


def test_hk_case_folds_tool_output(srv, book):
    cid = _rule_case(book)
    t = time.time()
    book.add_line(cid, t - 700, "opened", "fail restic backup failed")
    book.add_line(cid, t - 600, "tool", "journal unit=restic.service", detail="l1\nl2\x1b[31m\nl3")
    book.add_line(cid, t - 590, "verdict", "restic could not lock the repo:\na stale lock from the 03:00 run")
    book.add_fix_code("SECRETFIXCODE123", cid, "unit-restart", "hub", {"unit": "restic"}, "Run: unit-restart restic",
                      t - 580, t + 3600)
    code, out, err = run_hk(["case", str(cid)], srv)
    assert code == 0 and err == ""
    assert out.splitlines()[0].startswith("case %d · hub · rule · open · opened " % cid)
    assert "restic backup failed" in out.splitlines()[1]
    for text in ("fail Backups: restic backup failed", "Why (owl):", "  restic could not lock the repo:",
                 "  a stale lock from the 03:00 run", "  - unlock it", "Fix: Run: unit-restart restic",
                 "journal unit=restic.service", "▸ 3 lines of output folded (--detail shows them)"):
        assert text in out, text
    assert "l2" not in out and "SECRETFIXCODE123" not in out and "\x1b" not in out
    code, out, _ = run_hk(["cases", "#%d" % cid, "--detail"], srv)    # the plural, a #id and --detail unfold it
    assert code == 0 and "l1" in out and "l2�[31m" in out and "folded" not in out and "SECRETFIXCODE123" not in out
    code, out, _ = run_hk(["case", str(cid), "--json"], srv)
    detail = json.loads(out)
    assert detail["id"] == cid and detail["fix"] == {"label": "Run: unit-restart restic", "tool": "unit-restart",
                                                "host": "hub", "args": {"unit": "restic"}, "confirm_label": None}
    code, out, err = run_hk(["case", "99999"], srv)
    assert code == 2 and "no case" in err.lower()
    code, out, err = run_hk(["case", "abc"], srv)
    assert code == 2 and err.splitlines()[-1].startswith("Usage: hk case")


def test_hk_case_says_why_there_is_no_why_and_lists_its_taps(srv, book):
    cid = _rule_case(book)
    book.update_case(cid, kind="capture", source="event", verdict=None, triage="queued")
    code, out, _ = run_hk(["case", str(cid)], srv)
    assert code == 0 and "No verdict yet: still queued" in out
    assert ("Taps: hk case %d noise | should-push | dismiss" % cid) in out


def test_hk_notes_append_from_stdin(srv):
    srv.engine.notes_result = {"notes": {"hub": "noise: \"x\" (2026-11-02)", "gpu1": ""}, "expected": {}}
    code, out, err = run_hk(["notes", "hub", "--append", "-"], srv, input="check y\n")
    assert (code, err) == (0, "") and "hub" in out
    assert srv.engine.notes_result["notes"]["hub"] == "noise: \"x\" (2026-11-02)\ncheck y"
    code, out, _ = run_hk(["note", "HUB", "--set", "fresh start"], srv)    # the singular, any case
    assert code == 0 and srv.engine.notes_result["notes"]["hub"] == "fresh start"
    code, out, _ = run_hk(["notes", "--append=then this", "hub"], srv)    # the option before the host
    assert code == 0 and srv.engine.notes_result["notes"]["hub"] == "fresh start\nthen this"
    code, out, _ = run_hk(["notes", "hub"], srv)
    assert (code, out) == (0, "fresh start\nthen this\n")
    code, out, _ = run_hk(["notes"], srv)
    assert code == 0 and out == "hub:\n  fresh start\n  then this\ngpu1: (none)\n"
    code, out, _ = run_hk(["notes", "--json"], srv)
    assert code == 0 and json.loads(out) == srv.engine.notes_result
    code, out, err = run_hk(["notes", "nowhere"], srv)
    assert code == 2 and "unknown host" in err
    code, out, err = run_hk(["notes", "hub", "--set", "a", "--append", "b"], srv)
    assert code == 2 and err.splitlines()[-1].startswith("Usage: hk notes")
    code, out, err = run_hk(["notes", "hub", "--set", "x" * 9000], srv)
    assert (code, out, err) == (2, "", "hk: host notes are at most 8192 bytes\n")
    code, out, err = run_hk(["notes", "hub", "--append", "-"], srv, input="y" * (2 << 20))    # 2 MiB on stdin
    assert (code, out, err) == (2, "", "hk: host notes are at most 8192 bytes\n")
    assert not any(c[0] == "set_notes" and len(c[2]) > 8192 for c in srv.engine.calls)    # refused before sending


def test_hk_help_lists_the_case_commands(srv):
    code, out, _ = run_hk(["--help"], srv)
    assert code == 0 and all(w in out for w in ("cases", "case <id>", "tell", "notes"))
    code, out, err = run_hk(["tell", "--help"], srv)
    assert code == 0 and err == ""
    for text in ("Usage: hk tell", "--urgent", "--security", "--after", "today", "tomorrow", "YYYY-MM-DD", "--host",
                 "--from", "stdin", "4 KB", "triaged now", "waits for the daily look", "triage off", "Exit:"):
        assert text in out, text
    assert run_hk(["notes", "-h"], srv)[0] == 0 and run_hk(["cases", "-h"], srv)[0] == 0
    assert srv.engine.calls == []    # help asks nothing of the daemon


def test_help_texts_name_no_model(srv):    # static help is printed without the daemon: it says "the triage model"
    texts = [cli.HELP, cli.DASH_HELP, cli.TELL_HELP, cli.CASES_HELP, cli.NOTES_HELP]
    for argv in (["--help"], ["tell", "--help"], ["cases", "-h"], ["notes", "-h"], ["expected", "-h"],
                 ["dashboard", "-h"]):
        code, out, _ = run_hk(argv, srv)
        assert code == 0, argv
        texts.append(out)
    assert not [t for t in texts if "gufo" in t.lower()]


def test_hk_case_labels_the_why_with_the_triage_name(srv, book):
    cid = _rule_case(book)
    assert "\nWhy (owl):\n" in run_hk(["case", str(cid)], srv)[1]
    srv.engine.cases.triage_name = "the model"
    assert "\nWhy (the model):\n" in run_hk(["case", str(cid)], srv)[1]


def test_hk_cases_falls_back_to_the_quiet_text(srv, book):
    cid = _rule_case(book, kind="hog", verdict=None, decided="quiet", closed=time.time() - 5,
                     close_reason="kept quiet by {model}")
    book.add_line(cid, time.time() - 5, "closed", "kept quiet by {model}")
    assert "%d closed hub hog 12m ago restic backup failed — kept quiet by owl" % cid in \
        run_hk(["cases"], srv)[1].splitlines()
    out = run_hk(["case", str(cid)], srv)[1]
    assert ": kept quiet by owl\n" in out and "closed: kept quiet by owl\n" in out and "{model}" not in out


def test_hk_case_taps(srv, book):
    from hkcore.cases import CaseBook
    cid = _rule_case(book)
    code, out, err = run_hk(["case", str(cid), "dismiss"], srv)    # a finding's case: the server's reason, exit 2
    assert code == 2 and out == "" and "cannot be dismissed" in err and "Usage" not in err
    look = _rule_case(book, source="look", kind="look", title="nginx restarts every hour", ident="attention:x")
    code, out, err = run_hk(["case", "#%d" % look, "DISMISS"], srv)
    assert (code, out, err) == (0, "case %d: dismissed\n" % look, "")
    assert book.case(look)["close_reason"] == "dismissed"
    hog = _rule_case(book, kind="hog", title="python eats 95% CPU")
    code, out, err = run_hk(["case", "should", "have", "pushed", str(hog)], srv)    # the verb first, several words
    assert code == 0 and err == "" and out.startswith("case %d: added to the host's notes: should have pushed: " % hog)
    code, out, _ = run_hk(["cases", str(hog), "quiet", "--json"], srv)
    assert code == 0 and json.loads(out)["note"].startswith("noise: ")
    code, out, err = run_hk(["case", str(cid), "noise"], srv)    # a rule case cannot be taught: the server's reason
    assert code == 2 and out == "" and err.startswith("hk: ") and "Usage" not in err
    srv.engine.expectable.add(hog)
    assert run_hk(["case", str(hog), "Expect"], srv)[:2] == (0, "case %d: marked expected\n" % hog)
    code, _, err = run_hk(["case", str(cid), "expected"], srv)
    assert code == 2 and "no baseline item" in err
    code, _, err = run_hk(["case", "99999", "dismiss"], srv)
    assert code == 2 and "no case" in err
    before = len(srv.engine.calls)
    for argv in (["case", str(cid), "explode"], ["case", "1", "2"], ["case", "dismiss", "now"]):
        code, out, err = run_hk(argv, srv)
        assert code == 2 and out == "" and err.splitlines()[-1].startswith("Usage: hk case"), argv
    assert len(srv.engine.calls) == before    # nothing was sent
    assert isinstance(srv.engine.cases, CaseBook)


def test_hk_expected_and_undo(srv):
    srv.engine.items.add(("security", "hub", "listen:tcp/9090:cockpit.socket"))
    code, out, err = run_hk(["expected", "hub", "security", "listen:tcp/9090:cockpit.socket"], srv)
    assert (code, out, err) == (0, "hub security listen:tcp/9090:cockpit.socket: expected\n", "")
    assert ("security", "hub", "listen:tcp/9090:cockpit.socket") in srv.engine.expected
    code, out, _ = run_hk(["expect", "hub", "security", "listen:tcp/9090:cockpit.socket", "--UNDO", "--json"], srv)
    assert code == 0 and json.loads(out) == {"ok": True, "changed": True} and not srv.engine.expected
    code, out, _ = run_hk(["expected", "--undo", "hub", "security", "listen:tcp/9090:cockpit.socket"], srv)
    assert code == 0 and "nothing to undo" in out
    # the old port-only form: housekeepd names the one item on that port, and hk prints its full key
    code, out, err = run_hk(["expected", "hub", "security", "listen:tcp/9090"], srv)
    assert (code, out, err) == (0, "hub security listen:tcp/9090:cockpit.socket: expected\n", "")
    code, out, err = run_hk(["expected", "hub", "security", "listen:tcp/1"], srv)
    assert code == 2 and out == "" and "no baseline item" in err
    code, out, err = run_hk(["expected", "hub", "security"], srv)
    assert code == 2 and err.splitlines()[-1].startswith("Usage: hk expected")
    code, out, _ = run_hk(["expected", "-h"], srv)
    assert code == 0 and all(w in out for w in ("listen:tcp/9090:cockpit.socket", "setuid:/usr/bin/sudo", "login:root@"))
    code, out, _ = run_hk(["--help"], srv)
    assert all(w in out for w in ("dismiss", "should-push", "hk expected HOST TOOL KEY [--undo]"))


# -- hk safe --------------------------------------------------------------------------------------------------

from test_hk_web import safe_srv  # noqa: E402,F401  (the fixture: a real engine with unit-restart auto)


def hk_safe(srv, argv):
    return run_hk(argv, sock=str(srv.sock), token_file=str(srv.config.cli_token))


def _offer(srv):
    """A worked card fix on vps: its offer as the page sees it (with the code)."""
    from test_hk_web import offered
    return offered(srv)


def _second_offer(srv):
    """An open offer for another unit while an entry exists: its row (with the code)."""
    from test_hk_safelist import clear, new_case, tap
    clear(srv.engine)
    cid, code = new_case(srv.engine, unit="b.service")
    tap(srv.engine, code)
    [o] = srv.engine.safe.offers(time.time(), with_code=True)
    return o


def _entry(srv):
    """An approved entry (by the offer's id, as hk does): its id."""
    o = _offer(srv)
    return srv.engine.safe.approve(offer_id=o["id"], via="hk", device="", now=time.time())["id"]


def test_hk_safe_lists_entries_then_offers(safe_srv):
    code, out, err = hk_safe(safe_srv, ["safe"])
    assert (code, out, err) == (0, "no safe-list entries\n", "")
    eid = _entry(safe_srv)
    store, now = safe_srv.store, time.time()
    store.add_safe_run(entry_id=eid, host="vps", key="unit:app.service", started=now - 7200, ended=now - 7190,
                       result="worked", reason="")
    store.update_entry(eid, state="paused", paused_at=now - 3600, pause_reason="paused with hk")
    from test_hk_safelist import clear, new_case, tap
    clear(safe_srv.engine)
    new_case(safe_srv.engine, unit="b.service")
    tap(safe_srv.engine, safe_srv.store.case_fix_code(
        [c for c in store.cases(open_only=True, limit=10) if c["kind"] == "rule"][0]["id"], now)["code"])
    [o] = safe_srv.engine.safe.offers(time.time())
    code, out, err = hk_safe(safe_srv, ["safe"])
    assert code == 0 and err == ""
    lines = out.splitlines()
    assert len(lines) == 3 and lines[1] == "offers:"
    assert re.fullmatch(r"#%d paused · From now on, on vps: .*Restart app\.service, at most once a day\. · approved "
                        r"\d{4}-\d\d-\d\d \d\d:\d\d via hk · last worked 2h ago · 1 run · paused since "
                        r"\d{4}-\d\d-\d\d \d\d:\d\d: paused with hk" % eid, lines[0]), lines[0]
    assert re.fullmatch(r"#%d vps: From now on, on vps: .*Restart b\.service, at most once a day\. "
                        r"\(expires in (23h|1d)\)" % o["id"], lines[2]), lines[2]


def test_hk_safe_says_why_an_entry_cant_run_and_when_it_never_ran(safe_srv):
    eid = _entry(safe_srv)
    safe_srv.engine.tools.pop("unit-restart")
    code, out, _ = hk_safe(safe_srv, ["safe"])
    assert code == 0
    assert out.startswith("#%d active · From now on, on vps: " % eid)
    assert out.rstrip("\n").endswith(" via hk · not run yet · can't run: the tool unit-restart is not installed")


def test_hk_safe_json_is_the_api_answer(safe_srv):
    eid = _entry(safe_srv)
    code, out, _ = hk_safe(safe_srv, ["safe", "--json"])
    answer = json.loads(out)
    assert code == 0 and [e["id"] for e in answer["entries"]] == [eid] and answer["offers"] == []
    assert answer["entries"][0] == safe_srv.engine.safe.entries()[0] | {"cant_run": None}
    code, out, _ = hk_safe(safe_srv, ["safe", "PAUSE", "#%d" % eid, "--json"])
    assert code == 0 and json.loads(out)["entry"]["state"] == "paused"
    code, out, _ = hk_safe(safe_srv, ["safe", "rm", str(eid), "--json=yes"])
    assert code == 0 and json.loads(out) == {"removed": eid}


def test_hk_safe_verbs_take_either_order_and_synonyms(safe_srv):
    eid = _entry(safe_srv)
    code, out, err = hk_safe(safe_srv, ["safe", "pause", "entry", str(eid)])
    assert code == 0 and err == "" and out.startswith("#%d paused · " % eid)
    assert "paused since" in out and safe_srv.store.entry(eid)["pause_reason"] == "paused with hk"
    code, out, _ = hk_safe(safe_srv, ["safe", str(eid), "UNPAUSE"])
    assert code == 0 and out.startswith("#%d active · " % eid)
    assert safe_srv.store.entry(eid)["resumed_via"] == "hk"
    code, out, _ = hk_safe(safe_srv, ["safe", "#%d" % eid, "Resume"])
    assert code == 0 and out.startswith("#%d active · " % eid)
    e = str(eid)    # the malformed lines name the live entry, so a line that slipped through would change it
    for argv in (["safe", "frobnicate", e], ["safe", e], ["safe", "pause"], ["safe", "pause", e, e],
                 ["safe", "pause", "resume", e], ["safe", "-"], ["safe", "pause", "x" + e],
                 ["safe", "remove", "offer", e], ["safe", "pause", "offer#" + e], ["safe", "approve", "entry", e],
                 ["safe", "accept", "entry/" + e], ["safe", "pause", "entry", "offer", e]):
        code, out, err = hk_safe(safe_srv, argv)
        assert code == 2 and out == "" and err.splitlines()[-1].startswith("Usage: hk safe"), argv
    assert [(x["id"], x["state"]) for x in safe_srv.store.entries()] == [(eid, "active")]
    code, out, err = hk_safe(safe_srv, ["safe", "remove", "offer", e])
    assert err.splitlines()[0] == ("hk: an offer is only approved (`approve N`); pause, resume and remove take an "
                                   "entry's id")
    code, out, err = hk_safe(safe_srv, ["safe-list", "rm", "#%d" % eid])
    assert (code, out, err) == (0, "#%d removed\n" % eid, "")
    code, out, err = hk_safe(safe_srv, ["safe", "delete", "entry/%d" % eid])
    assert code == 2 and out == "" and err == "hk: no safe-list entry %d\n" % eid
    code, out, err = hk_safe(safe_srv, ["safe", "approve", "entry", "3"])
    assert err.splitlines()[0] == "hk: approve takes an offer's id; `resume ENTRY` resumes an entry"
    code, out, err = hk_safe(safe_srv, ["safe", "pause"])    # what an unquoted `pause #12` becomes
    assert "unquoted #12 is a shell comment" in err.splitlines()[0]


def test_hk_safe_keeps_the_noun_so_an_offer_id_never_hits_an_entry(safe_srv):
    eid = _entry(safe_srv)    # entry 1, and an offer with the same low number is easy to have
    for argv in (["safe", "remove", "offer", str(eid)], ["safe", "pause", "offer/%d" % eid],
                 ["safe", "resume", "offer %d" % eid]):
        code, out, err = hk_safe(safe_srv, argv)
        assert code == 2 and out == "" and "an offer is only approved" in err, argv
    assert safe_srv.store.entry(eid)["state"] == "active"
    o = _second_offer(safe_srv)
    code, out, err = hk_safe(safe_srv, ["safe", "approve", "entry", str(o["id"])])
    assert code == 2 and "approve takes an offer's id" in err
    assert [x["id"] for x in safe_srv.engine.safe.offers(time.time())] == [o["id"]]    # still open
    assert len(safe_srv.store.entries()) == 1


def test_hk_safe_list_ls_accept_and_whitespace_arguments(safe_srv):
    eid = _entry(safe_srv)
    for argv in (["safe", "list"], ["safe", "ls"], ["safe", "LS", "--json"]):
        code, out, err = hk_safe(safe_srv, argv)
        assert code == 0 and err == "" and ("#%d active" % eid in out or '"entries"' in out), argv
    code, out, _ = hk_safe(safe_srv, ["safe", "pause", "entry %d" % eid])
    assert code == 0 and out.startswith("#%d paused · " % eid)
    code, out, _ = hk_safe(safe_srv, ["safe", " resume #%d " % eid])
    assert code == 0 and out.startswith("#%d active · " % eid)
    o = _second_offer(safe_srv)
    code, out, _ = hk_safe(safe_srv, ["safe", "accept", "offer", str(o["id"])])    # a synonym for approve
    assert code == 0 and " via hk " in out


def test_hk_safe_resume_offer_line_and_approving_it_resumes_the_entry(safe_srv):
    from test_hk_safelist import clear, new_case, tap
    eid = _entry(safe_srv)
    safe_srv.engine.safe.pause(eid, "paused with hk", time.time())
    clear(safe_srv.engine)
    cid, code = new_case(safe_srv.engine)
    tap(safe_srv.engine, code)
    [o] = safe_srv.engine.safe.offers(time.time())
    assert o["resume"] is True and o["entry"] == eid
    code, out, _ = hk_safe(safe_srv, ["safe"])
    assert code == 0
    assert re.search(r"^#%d vps: .*\(resumes entry #%d; expires in (23h|1d)\)$" % (o["id"], eid), out, re.M), out
    code, out, err = hk_safe(safe_srv, ["safe", "approve", str(o["id"])])
    assert code == 0 and out.startswith("#%d active · " % eid), (out, err)
    assert safe_srv.store.entry(eid)["state"] == "active" and safe_srv.store.entry(eid)["resumed_via"] == "hk"


def test_hk_safe_approve_takes_an_offer_id(safe_srv):
    o = _offer(safe_srv)
    code, out, err = hk_safe(safe_srv, ["safe", "offer", "#%d" % o["id"], "Approve"])
    assert code == 0 and err == "" and out.startswith("#1 active · From now on, on vps: ")
    assert " via hk " in out and safe_srv.store.entry(1)["approved_via"] == "hk"
    code, out, err = hk_safe(safe_srv, ["safe", "approve", str(o["id"])])    # the second time: used
    assert (code, out, err) == (2, "", "hk: this offer was already used or has expired\n")


def test_hk_safe_approve_unknown_offer_exits_2(safe_srv):
    code, out, err = hk_safe(safe_srv, ["safe", "approve", "999"])
    assert (code, out, err) == (2, "", "hk: no such offer\n")
    assert safe_srv.store.entries() == []


def test_hk_safe_never_prints_a_code(safe_srv):
    o = _offer(safe_srv)
    for argv in (["safe"], ["safe", "--json"]):
        code, out, _ = hk_safe(safe_srv, argv)
        assert code == 0 and o["code"] not in out and str(o["id"]) in out
    code, out, _ = hk_safe(safe_srv, ["safe", "approve", str(o["id"]), "--json"])
    assert code == 0 and o["code"] not in out


def test_hk_safe_help(safe_srv):
    code, out, _ = hk_safe(safe_srv, ["safe", "-h"])
    assert code == 0 and out.startswith("Usage: hk safe") and "approve" in out and "unpause" in out
    usage = out.splitlines()[0]
    assert "list" in usage and "accept" in usage    # the synonyms the parser takes are named
    assert "list ENTRY" not in usage and "ls" in out and "also: accept" in out
    code, out, _ = hk_safe(safe_srv, ["--help"])
    assert code == 0 and "hk safe pause|resume|remove ENTRY" in out


def test_case_state_reads_claude_looked():
    assert cli._case_state({"closed": None, "needs_claude": True, "claude_label": "Claude looked"}) == "claude-looked"
    assert cli._case_state({"closed": None, "needs_claude": True, "claude_label": "for Claude Code"}) == "needs-claude"
    assert cli._case_state({"closed": 1.0, "needs_claude": True, "claude_label": "Claude looked"}) == "closed"
    assert cli._case_state({"closed": None}) == "open"


# -- show, read, settle, and what an agent's hk refuses -----------------------------------------------

def test_show_lists_and_shows_one_and_never_taps(srv, book):
    cid = _rule_case(book)
    code, out, _ = run_hk(["show"], srv)
    assert code == 0 and out.startswith("%d open hub rule " % cid)
    assert run_hk(["show", "--open", "--json"], srv)[1] == run_hk(["cases", "--open", "--json"], srv)[1]
    code, out, _ = run_hk(["show", "#%d" % cid, "--detail"], srv)
    assert code == 0 and out == run_hk(["case", str(cid), "--detail"], srv)[1] and out.startswith("case %d " % cid)
    assert json.loads(run_hk(["show", str(cid), "--json"], srv)[1])["id"] == cid
    for argv in (["show", str(cid), "dismiss"], ["show", "dismiss", str(cid)], ["show", "7", "expected"],
                 ["show", "--", str(cid), "dismiss"]):
        code, _, err = run_hk(argv, srv)
        assert code == 2 and "Usage: hk show" in err, argv
    assert book.case(cid)["closed"] is None and not [ln for ln in book.lines(cid) if ln["kind"] == "closed"]
    code, _, err = run_hk(["show", "abc"], srv)
    assert code == 2 and "a case id is a number" in err
    code, out, _ = run_hk(["show", "-h"], srv)
    assert code == 0 and out.startswith("Usage: hk show")


def test_read_runs_a_reading_tool_with_a_host_word(srv):
    srv.engine.runs["disk"] = FakeRun(lines=["fine\n"])
    code, out, _ = run_hk(["read", "disk", "hub", "path=/x", "--detail"], srv)
    assert code == 0 and out == "fine\n"
    assert srv.engine.calls[-1] == ("run_now", "disk", "hub", {"path": "/x"}, True, False)    # no confirm
    assert run_hk(["read", "disk", "--host", "router"], srv)[0] == 0
    assert srv.engine.calls[-1] == ("run_now", "disk", "router", {}, False, False)
    assert run_hk(["read", "disk"], srv)[0] == 0
    assert srv.engine.calls[-1] == ("run_now", "disk", None, {}, False, False)
    code, _, err = run_hk(["read", "disk", "hub", "extra"], srv)
    assert code == 2 and "unexpected argument: extra" in err and "Usage: hk read" in err
    code, _, err = run_hk(["read"], srv)
    assert code == 2 and "Usage: hk read" in err
    code, out, _ = run_hk(["read", "-h"], srv)
    assert code == 0 and out.startswith("Usage: hk read")


def test_read_never_sends_confirm_however_it_is_asked(srv):
    srv.engine.runs["x"] = FakeRun(lines=["no\n"], changes=True)
    for argv in (["read", "x", "--confirm"], ["read", "x", "confirm=true"], ["read", "x", "--confirm=yes"]):
        code, _, err = run_hk(argv, srv)
        assert code == 2 and "x changes things: use hk run" in err, argv
        assert srv.engine.calls[-1][5] is False


def test_read_of_a_changes_tool_is_reworded(srv):
    srv.engine.runs["x"] = FakeRun(lines=["never\n"], changes=True)
    code, out, err = run_hk(["read", "x", "hub"], srv)
    assert (code, out) == (2, "") and err == "hk: x changes things: use hk run\n"
    assert srv.engine.calls[-1] == ("run_now", "x", "hub", {}, False, False)
    code, _, err = run_hk(["read", "nosuch"], srv)    # any other refusal keeps the server's words
    assert code == 2 and "unknown tool 'nosuch'" in err


def test_run_takes_no_host_word(srv):
    srv.engine.runs["disk"] = FakeRun(lines=["fine\n"])
    code, _, err = run_hk(["run", "disk", "hub"], srv)
    assert code == 2 and "unexpected argument: hub (parameters are key=value)" in err and "Usage: hk run" in err
    assert srv.engine.calls == []
    assert cli.parse_run(["disk", "hub"], cli.READ_USAGE, host_word=True) == ("disk", "hub", {}, False, False)


def test_settle_needs_hk_case(srv, book):
    cid = srv.engine.cases.open_note("is it fine?", now=time.time())
    book.update_case(cid, agent_state="running")
    code, _, err = run_hk(["settle", "all", "fine"], srv)
    assert code == 2 and "HK_CASE" in err and book.case(cid)["closed"] is None
    code, _, err = run_hk(["settle", "fine"], srv, env={"HK_CASE": "not-a-number"})
    assert code == 2 and "HK_CASE" in err and book.case(cid)["closed"] is None
    code, _, err = run_hk(["settle"], srv, env={"HK_CASE": str(cid)})
    assert code == 2 and "Usage: hk settle" in err and book.case(cid)["closed"] is None
    code, out, _ = run_hk(["settle", "all", "fine"], srv, env={"HK_CASE": str(cid)})
    assert (code, out) == (0, "case %d: settled\n" % cid)
    assert book.case(cid)["close_reason"] == "settled by Claude"
    assert json.loads(book.case(cid)["verdict"]) == {"why": ["all fine"], "settled": True}
    code, _, err = run_hk(["settle", "again"], srv, env={"HK_CASE": str(cid)})    # the server's reason, exit 2
    assert code == 2 and "closed" in err


def _as_agent(srv, extra=None):
    return {"HK_AGENT": "1", "HK_SOCKET": srv.sock, "HK_TOKEN_FILE": srv.token_file, **(extra or {})}


@pytest.mark.parametrize("argv", [["ask", "x"], ["prompt", "1", "allow"], ["prompts"], ["tool", "approve", "1"],
                                  ["tool", "reject", "1"], ["tool", "APPROVE", "1"], ["tool", "1", "approve"],
                                  ["tool", "--json", "approve", "1"], ["tool", "--socket=/x", "disable", "y"],
                                  ["tool", "DISABLE", "y"], ["RUN", "x"], ["Case", "1", "dismiss"], ["ASK", "x"],
                                  ["--socket=/x", "run", "y"], ["--socket", "/x", "run", "y"],
                                  ["--token-file=/x", "status"]])
def test_refused_under_hk_agent(srv, argv):
    srv.engine.runs["x"] = FakeRun(lines=["never\n"])
    code, out, err = run_hk(argv, head=False, env=_as_agent(srv))
    assert (code, out) == (2, "") and err.startswith("hk: ") and len(err.splitlines()) == 1
    assert srv.engine.calls == []


@pytest.mark.parametrize("argv", [["ask", "x"], ["prompt", "1", "allow"], ["prompts"], ["tool", "approve", "1"],
                                  ["tool", "reject", "1"], ["RUN", "x"], ["--socket=/x", "run", "y"]])
def test_the_same_verbs_pass_without_hk_agent(argv):
    assert cli.agent_refusal(argv, {}) is None
    assert cli.agent_refusal(argv, {"HK_AGENT": "1"})


def test_what_an_agent_needs_is_not_refused():
    env = {"HK_AGENT": "1"}
    for argv in ([], ["status"], ["show", "7"], ["read", "x", "hub"], ["settle", "ASK", "the", "user"], ["run", "x"],
                 ["case", "1", "dismiss"], ["tool", "propose", "./folder"], ["tool", "disable", "x"],
                 ["tell", "ask", "--socket=/x"], ["run", "x", "--socket=/y"], ["Gpu1"], ["--no-gpu"], ["-h"]):
        assert cli.agent_refusal(argv, env) is None, argv


def test_refusals_say_why_and_what_to_do():
    env = {"HK_AGENT": "1"}
    assert "as the user" in cli.agent_refusal(["ask", "x"], env)
    assert "answers no prompt" in cli.agent_refusal(["prompt", "1", "allow"], env)
    assert "approves no tool" in cli.agent_refusal(["tool", "reject", "1"], env)
    assert "hk run" in cli.agent_refusal(["RUN", "x"], env)
    assert "after the verb" in cli.agent_refusal(["--socket=/x", "run", "y"], env)


def test_hwstat_is_not_refused_under_hk_agent(srv):    # its own options: there is no verb to spell
    code, out, _ = run_hk(["--socket=%s" % srv.sock, "--token-file=%s" % srv.token_file], prog="hwstat", head=False,
                          env={"HK_AGENT": "1"})
    assert code == 0 and out


def test_run_under_hk_agent_is_not_refused(srv):    # the tap is Claude Code's rule, not hk's
    srv.engine.runs["unit-restart"] = FakeRun(lines=["restarted\n"], changes=True)
    code, out, _ = run_hk(["run", "unit-restart", "--host", "hub", "unit=smbd"], head=False, env=_as_agent(srv))
    assert (code, out) == (0, "restarted\n")
    assert srv.engine.calls[-1] == ("run_now", "unit-restart", "hub", {"unit": "smbd"}, False, True)

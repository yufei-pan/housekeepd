"""bin/hk and hkcore.cli: `bin/hk` runs as a subprocess against make_servers + FakeEngine on a temp socket."""
import dataclasses
import datetime
import io
import json
import os
from pathlib import Path
import pty
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace

import pytest

from hk_testlib import HK, HOSTS_TOML, FakeEngine, FakeRun, make_fake_claude, make_tool, wait_until
from hkcore import cli, term, web
from hkcore.agent import ALLOW_WHY, AgentOff, ScoutBusy
from hkcore.config import AgentConfig, Config, ScoutConfig, load_hosts
from hkcore.engine import Engine
from hkcore.store import MODEL, Store
from hkcore.toolspec import ArgError, load_tools
from test_hk_term import NOW, SIX, SIX_LINE, _agent, claude_status, host_status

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


@pytest.fixture
def real_inv():
    """`srv` with a real Engine and Store, and no tools: the inventory route and `hk inventory` over real stored rows."""
    base = Path(tempfile.mkdtemp(prefix="hkc-", dir="/tmp"))
    try:
        for name in ("web", "out", "tools"):
            (base / name).mkdir()
        config = Config(db=base / "h.sqlite", user_login="owner@example.com", socket=base / "run" / "web.sock",
                        cli_token=base / "cli.token", web_dir=base / "web", out_dir=base / "out", events_listen=None,
                        timezone="UTC", tools_dirs=(base / "tools",))
        config.cli_token.write_text(TOKEN + "\n")
        store = Store(config.db)
        engine = Engine(store, config, load_hosts(HOSTS_TOML), {})
        servers = web.make_servers(engine, config)
        for s in servers:
            threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        try:
            yield SimpleNamespace(engine=engine, store=store, sock=str(config.socket), token_file=str(config.cli_token),
                                  base=base, config=config)
        finally:
            for s in servers:
                s.shutdown()
                s.server_close()
            engine.close()
            store.close()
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
    assert (o.hide, o.interval, o.host, o.color) == ({"ai", "backups"}, 3.0, "ops@gpu1", "never")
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
    assert lines[-1] == ("Usage: hwstat [--watch] [-n SEC] [--no-ai] [--no-bak] "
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


def test_dashboard_has_the_claude_line_and_status_json_carries_the_list(srv):
    srv.engine.status_result = claude_status(SIX, _agent([123]))
    out = run_hk([], srv, env={"COLUMNS": "200"})[1].splitlines()
    assert out[0].startswith("2 things need you") and out[1] == SIX_LINE
    assert run_hk([], srv, prog="hwstat", env={"COLUMNS": "200"})[1].splitlines()[1] == SIX_LINE
    assert "Claude:" not in run_hk(["ops@gpu1"], srv, env={"COLUMNS": "200"})[1]    # another host's dashboard
    code, out, _ = run_hk(["status", "--json"], srv)
    claude = json.loads(out)["claude"]
    assert claude["sessions"] == SIX and claude["agent"] == _agent([123])


def test_dashboard_host_filter_and_hide_flags(srv):
    env = {"COLUMNS": "100"}
    code, out, _ = run_hk(["ops@gpu1", "--no-ai"], srv, prog="hwstat", env=env)
    assert code == 0 and "gpu1: daily update failed" in out and "hub" not in out.replace("Host · hub", "X").split("Host")[0]
    assert "smbd" not in out and "AI accounts" not in out and "Host · gpu1" in out and "Host · hub" not in out
    out = run_hk(["--no-gpu", "--no-ai", "--no-bak"], srv, prog="hwstat", env=env)[1]
    assert "AI accounts" not in out and "Backups" not in out and "Power" in out
    assert "AI accounts" in run_hk([], srv, env=env)[1]
    for prog, argv in (("hk", ["dashboard", "nosuchhost"]), ("hwstat", ["nosuchhost"])):
        code, out, err = run_hk(argv, srv, prog=prog, env=env)
        assert code == 2 and err == "hk: unknown host: nosuchhost (known: hub, gpu1, vm1)\n"


def test_a_word_that_is_no_command_is_told_as_one(srv):
    """`hk tools` read "unknown host: tools", and with more words it printed the dashboard's options."""
    code, out, err = run_hk(["statsu"], srv)    # one word may be either
    assert (code, out) == (2, "")
    assert err == "hk: no command or host named statsu (hk -h lists the commands; hosts: hub, gpu1, vm1)\n"
    hint = "Usage: hk [command] [options]   (hk -h)\n"
    for argv, word in ((["statsu", "--json", "x"], "statsu"), (["histroy", "x", "--host", "hub"], "histroy"),
                       (["histroy", "x", "-h"], "histroy"), (["crons", "disable", "x"], "crons"),
                       (["--no-color", "crons", "disable"], "crons")):    # a second word: whatever follows it
        assert run_hk(argv, srv) == (2, "", "hk: no command named %s\n%s" % (word, hint)), argv
    # One word and options it doesn't take: a host or a slip, and the words are true for both.
    for argv, word, option in ((["gpu1", "--json"], "gpu1", "--json"), (["statsu", "--json"], "statsu", "--json"),
                               (["gpu1", "--no-color", "--bogus=1", "-h"], "gpu1", "--bogus=1")):
        assert run_hk(argv, srv) == (2, "", "hk: no command named %s, and a host's dashboard takes no %s\n%s"
                                     % (word, option, hint)), argv
    for argv, word in ((["--no-color", "case", "12"], "case"), (["--no-color", "status"], "status"),
                       (["-n", "5", "status"], "status"), (["--json", "Cases"], "cases"),
                       (["--no-color", "case", "-h"], "case")):    # a command is one
        assert run_hk(argv, srv) == (2, "", "hk: %s is a command: it comes first (hk %s -h lists its options)\n%s"
                                     % (word, word, hint)), argv
        assert run_hk([word, "-h"], srv)[0] == 0, word    # what it points at
    for argv in (["gpu1", "--no-color"], ["--no-color", "gpu1"]):    # a host keeps the dashboard's options
        assert run_hk(argv, srv)[0] == 0, argv
    helped = run_hk(["dashboard", "-h"], srv)[1].replace("Usage: hk dashboard ", "Usage: hk ")
    for argv in (["gpu1", "-h"], ["gpu1", "--help"], ["--no-color", "gpu1", "-h"], ["ops@gpu1", "-h"]):
        assert run_hk(argv, srv) == (0, helped, ""), argv    # and its help
    code, _, err = run_hk(["a", "b"], srv, prog="hwstat")    # hwstat has no commands: its own usage
    assert code == 2 and err.startswith("Usage: hwstat [--watch]")
    srv.engine.inventory_result = [{"name": "power", "title": "Power", "changes": False, "hosts": ["hub"], "params": {}}]
    assert run_hk(["tools"], srv) == run_hk(["list"], srv) == (0, "power  reads  hub    Power\n", "")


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
        tty_run_cmd(["watch", "-t", "-n", "100", cmd], {"TERM": "xterm", "COLUMNS": "100"},
                    wait_for=outfile)
        assert "\x1b[" in outfile.read_text()


def tty_run(args, env, *, stdin_input=None, timeout=20, until=None):
    return tty_run_cmd([sys.executable, str(HK / "bin" / "hk"), *args], env, timeout=timeout, until=until)


def tty_run_cmd(cmd, env, *, timeout=20, wait_for=None, until=None):
    """Runs cmd with a pty as stdout/stdin; returns what it printed (kills it if wait_for appears, or once `until` is
    true of what it printed so far)."""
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
                if until is not None and until(data.decode(errors="replace")):
                    break
            elif p.poll() is not None:
                break
    finally:
        p.kill()
        p.wait()
        os.close(master)
    return data.decode(errors="replace")


def test_watch_redraws_and_hides_the_cursor_on_a_tty(srv):
    """It reads until the third frame is drawn, not for a fixed 2 s: a loaded host can spend that on Python's start
    and the first status call. The deadline only stops a hung hk."""
    out = tty_run(["--socket", srv.sock, "--token-file", srv.token_file, "-n", "0.2"], {"COLUMNS": "100"}, timeout=60,
                  until=lambda out: out.count("2 things need you") >= 3)
    assert out.count("\x1b[H\x1b[2J") >= 3 and "\x1b[?25l" in out and out.count("2 things need you") >= 3


def test_watch_survives_a_daemon_blip_once_it_has_drawn(srv, tmp_path):
    """Each step waits for the frame it needs, not for the clock: a fixed sleep let the token go before a loaded host
    drew the first frame, and a first frame that can't be drawn is exit 3. The token comes back by a rename, as the
    daemon writes it (N40). The deadline only stops a hung hk."""
    import queue
    import threading
    cmd = [sys.executable, str(HK / "bin" / "hk"), "--socket", srv.sock, "--token-file", srv.token_file, "-n", "0.1"]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=base_env({"COLUMNS": "100"}), text=True)
    token = Path(srv.token_file)
    frames, buf = queue.Queue(), []

    def read():    # each frame as it is drawn: a frame ends where the next one's clear-screen starts
        text = ""
        for chunk in iter(lambda: p.stdout.read(1), ""):
            text += chunk
            *done, text = text.split("\x1b[H\x1b[2J")
            for f in done:
                if f:
                    frames.put(f)
        if text:
            frames.put(text)
    reader = threading.Thread(target=read, daemon=True)
    reader.start()

    def kind(f):    # a blip: hk finds no token, or the server's read of it comes after the unlink and refuses the one
        # hk sent (a restart's fresh token does that too). The last answer stays on screen above its line
        lines = f.splitlines()
        blip = lines[-1].startswith(("hk: housekeepd is not answering", "hk: housekeepd refused the token"))
        return "?" if lines[0] != "2 things need you · 1 note" else "blip" if blip else "ok"

    def until(want, deadline=60):
        end = time.monotonic() + deadline
        while time.monotonic() < end:
            try:
                f = frames.get(timeout=0.5)
            except queue.Empty:
                assert p.poll() is None, "hk ended while waiting for a %s frame" % want
                continue
            buf.append(kind(f) if kind(f) != "?" else "?" + f[:200])
            if buf[-1] == want:
                return
        raise AssertionError("no %s frame in %d s: %s" % (want, deadline, buf))
    try:
        until("ok")    # drew
        token.unlink()    # the daemon "goes away": hk cannot authenticate
        until("blip")
        assert p.poll() is None    # still running, still trying
        tmp = token.with_name(token.name + ".new")    # as the daemon writes it: whole, by a rename; a write in place let hk
        tmp.write_text(TOKEN)    # read it empty, which is "does not hold a token", no blip
        os.replace(tmp, token)
        until("ok")    # drew again
        assert p.poll() is None
    finally:
        p.terminate()
        p.wait(timeout=10)
        reader.join(timeout=10)
    assert p.returncode == 0 and not [k for k in buf if k.startswith("?")] and buf[0] == "ok", buf
    # first frame cannot be drawn: exit 3 at once
    code, _, err = run_hk(["--watch"], sock=str(tmp_path / "none.sock"), token_file=str(tmp_path / "t"), timeout=10)
    assert code == 3 and err.startswith("hk: housekeepd is not answering on ")


def test_status_exit_codes(srv):
    code, out, _ = run_hk(["status"], srv, env={"COLUMNS": "100"})
    assert code == 1 and out.splitlines()[0] == "2 things need you · 1 note" and "╭" not in out
    assert "● warn: gpu1: daily update failed" in out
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
    assert srv.engine.by_hand[-1] is True    # typed: the user's own word, so a unit on the site's no-fix list restarts too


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
    assert "\x1b[1m## Pack\x1b[0m" in out and "● pack low" in out and "v 1" not in out and "```" not in out
    out = tty_run(base + ["run", "pack", "--raw"], {"COLUMNS": "80", "TERM": "xterm"}).replace("\r\n", "\n")
    assert out == md


def test_run_chart_fetches_history_from_the_daemon(srv):
    srv.engine.metric_hosts_result = {"power.pack_v": ["hub"]}
    now = int(time.time())
    srv.engine.history_result = {("power.pack_v", "hub"): [(now - 6 * 3600 + 2700 * i, i, i, i) for i in range(9)]}
    chart = '```chart\n{"title": "Pack", "metric": "power.pack_v", "since": "6h"}\n```\n'
    srv.engine.runs["c"] = FakeRun(lines=[chart])
    base = ["--socket", srv.sock, "--token-file", srv.token_file]
    out = tty_run(base + ["run", "c"], {"COLUMNS": "80", "TERM": "dumb"})
    assert re.search(r"Pack 8 V  ▁+▂+▃+▄+▅+▆+▇+  0 to 8 V, lowest ", out), out
    call = next(c for c in srv.engine.calls if c[0] == "history")
    assert call[1:3] == ("power.pack_v", "hub") and abs((call[4] - call[3]) - 6 * 3600) < 60
    srv.engine.metric_hosts_result["power.pack_v"] = ["hub", "vps"]    # a metric of two hosts: the run's own is asked for
    srv.engine.history_result[("power.pack_v", "vps")] = [(now - 6 * 3600 + 2700 * i, 8 - i, 8 - i, 8 - i) for i in range(9)]
    out = tty_run(base + ["run", "c", "--host", "vps"], {"COLUMNS": "80", "TERM": "dumb"})
    assert re.search(r"Pack 0 V  ▇+▆+▅+▄+▃+▂+▁+  0 to 8 V, lowest ", out), out


def test_a_charts_since_that_is_no_text_is_none_as_on_the_page():
    from hkcore import cli
    asked = []

    class Client:
        def get_json(self, url):
            asked.append(url)

    for since in ({"toString": 1}, ["7d"], 3600):
        cli.history_values(Client())("m", {"host": "hub", "since": since})
    cli.history_values(Client())("m", {"since": "7d"})
    assert asked == ["/api/history?metric=m&points=40&host=hub"] * 3 + ["/api/history?metric=m&points=40&since=7d"]


def test_a_view_drawn_again_and_again_asks_for_a_charts_history_once_a_minute(monkeypatch):
    from hkcore import cli
    asked, now, answers = [], [1000.0], [{"n": 1}, None, {"n": 2}]
    monkeypatch.setattr(cli.time, "monotonic", lambda: now[0])

    class Client:
        def get_json(self, url):
            asked.append(url)
            if answers[len(asked) - 1] is None:
                raise cli.Fail(3, "housekeepd is not answering")
            return answers[len(asked) - 1]

    history, spec = cli.history_values(Client()), {"host": "hub", "since": "24h"}
    assert [history("m", spec), history("m", dict(spec))] == [{"n": 1}] * 2 and len(asked) == 1
    now[0] += cli.HISTORY_S
    with pytest.raises(cli.Fail, match="not answering"):    # said to the chart that asked, which may name it
        history("m", spec)    # and no answer is not kept: it is asked again at the next drawing
    assert history("m", spec) == {"n": 2} and len(asked) == 3


def test_a_charts_state_is_asked_for_with_its_history():
    from hkcore import cli, term
    asked = []

    class Client:
        def get_json(self, url):
            asked.append(url)

    term.render_stream('```chart\n{"metrics": ["a.x", "a.y"], "states": [{"metric": "a.pump & b"}], "since": "7d"}\n```\n', 80, False,
                       cli.history_values(Client()))
    assert asked == ["/api/history?metric=a.x&points=40&state=a.pump+%26+b&since=7d", "/api/history?metric=a.y&points=40&since=7d"]


def test_a_chart_of_days_is_one_request_of_every_metric_and_its_name():
    from hkcore import cli
    asked = []

    class Client:
        def get_json(self, url):
            asked.append(url)

    days = cli.history_values(Client())
    days(None, {"days": 14, "metrics": ["updates.ok", "backups.ok"], "names": ["", "copy & all"], "since": "24h"})
    days(None, {"days": 7, "metric": "updates.ok", "name": "Updates", "host": "hub", "to": 1793523600})
    assert asked == ["/api/days?days=14&metric=updates.ok&name=&metric=backups.ok&name=copy+%26+all",
                     "/api/days?days=7&metric=updates.ok&name=Updates&host=hub&to=1793523600"]
    del asked[:]    # at most as many metrics as the server takes, the block's first, each with its own name
    days(None, {"days": 3, "metrics": ["m%d.ok" % i for i in range(15)], "names": ["n%d" % i for i in range(15)]})
    assert asked == ["/api/days?days=3" + "".join("&metric=m%d.ok&name=n%d" % (i, i) for i in range(12))]


def test_history_sparkline_and_json(srv):
    srv.engine.metric_hosts_result = {"power.pack_v": ["hub"]}
    noon = datetime.datetime.combine(datetime.date.today(), datetime.time()).timestamp()    # today, whatever the hour
    pts = [(noon + 5 * i, 50.0 + i, 51.0 + i, 52.0 + i) for i in range(8)]
    srv.engine.history_result = {("power.pack_v", "hub"): pts}
    code, out, _ = run_hk(["history", "power.pack_v", "--since", "24h"], srv, env={"COLUMNS": "100"})
    lines = out.splitlines()
    assert code == 0 and lines[0] == "power.pack_v on hub · last 24h · 8 samples" and len(lines[1]) == 60 and set(lines[1]) & set(term.SPARKS)
    # the value's own time where it is an old one: it is but for the first minutes of a day
    assert lines[2].replace("last 58 V (00:00)", "last 58 V") == "last 58 V · min 50 V (00:00) · avg 54.5 V · max 59 V (00:00)", lines[2]
    srv.engine.first_result = {("power.pack_v", "hub"): noon}    # younger than what was asked: it says since when
    out = run_hk(["history", "power.pack_v", "--since", "365d"], srv, env={"COLUMNS": "100"})[1]
    assert out.splitlines()[0] == "power.pack_v on hub · last 365d, since 00:00 · 8 samples"
    srv.engine.first_result = {}
    run_hk(["history", "power.pack_v", "--since", "2h"], srv)
    call = srv.engine.calls[-1]
    assert call[0] == "history" and abs((call[4] - call[3]) - 7200) < 60
    code, out, _ = run_hk(["hist", "power.pack_v", "--host", "HUB", "--json"], srv)
    data = json.loads(out)
    assert code == 0 and data["metric"] == "power.pack_v" and data["points"][0][1:] == [50.0, 51.0, 52.0]
    code, out, _ = run_hk(["history", "power.pack_v", "--from", "2026-11-01T00:00", "--to", "2026-11-01T06:00"], srv)
    assert code == 0 and srv.engine.calls[-1][4] - srv.engine.calls[-1][3] == 6 * 3600 and "from 2026-11-01T00:00 to 2026-11-01T06:00" in out
    code, out, _ = run_hk(["history", "power.pack_v", "--since", "2h", "--to", "2026-11-01T06:00"], srv)
    assert srv.engine.calls[-1][4] - srv.engine.calls[-1][3] == 2 * 3600 and "2h up to 2026-11-01T06:00" in out
    for more in ([], ["--host", "hub"]):    # with a host too: never "no data" for a name no host has
        code, out, err = run_hk(["history", "nosuch.metric", *more], srv)
        assert (code, out, err) == (2, "", "hk: no history for nosuch.metric: hk history lists the names\n")
    srv.engine.metric_hosts_result["m"] = ["hub"]
    code, out, _ = run_hk(["history", "m"], srv)
    assert code == 0 and "no data" in out
    code, _, err = run_hk(["history", "power.pack_v", "--since", "forever"], srv)
    assert code == 2 and err.startswith("hk: since:")


def test_history_averages_every_sample_and_says_by_how_much_a_counter_grew(srv):
    srv.engine.metric_hosts_result = {"power.pack_v": ["hub"], "host.written_bytes": ["hub"]}
    now = time.time()
    # nine samples of 10 in one old row and one of 100: an average of the slices would be 55
    srv.engine.history_result = {("power.pack_v", "hub"): [(now - 5000, 10.0, 10.0, 10.0, 9), (now - 600, 100.0, 100.0, 100.0)]}
    out = run_hk(["history", "power.pack_v"], srv, env={"COLUMNS": "120"})[1]
    assert "· 10 samples" in out and "last 100 V · " in out and " · avg 19 V · " in out, out
    srv.engine.history_result = {("power.pack_v", "hub"): [(now - 7200 + 60 * i, 10.0, 10.0, 10.0) for i in range(3)]}
    assert "last 10 V (" in run_hk(["history", "power.pack_v"], srv, env={"COLUMNS": "120"})[1]    # nothing for two hours
    low = 7.5 * 2 ** 40
    srv.engine.history_result = {("host.written_bytes", "hub"): [(now - 3600, low, low, low), (now - 600, *[low + 15.9 * 2 ** 30] * 3)]}
    out = run_hk(["history", "host.written_bytes"], srv, env={"COLUMNS": "120"})[1]
    assert "· min 7.5 TiB (" in out and " · max 7.5 TiB (+15.9 GiB) (" in out, out
    srv.engine.history_result = {("host.written_bytes", "hub"): [(now - 600, low, low, low)]}
    assert "· 1 sample\n" in run_hk(["history", "host.written_bytes"], srv, env={"COLUMNS": "120"})[1]


def test_history_with_no_metric_lists_the_names_there_are(srv):
    from hkcore.config import Host
    srv.engine.hosts = [Host("hub", True, "hub", [], False, []), Host("vps", False, "vps", [], False, [])]
    now = time.time()
    srv.engine.metric_names_result = {
        "hub": {"host.cpu_pct": now - 30, "power.pack_v": now - 30, "host.disk_pct.old\x1b[31m": now - 3 * 86400},
        "vps": {"host.cpu_pct": now - 30}}
    code, out, err = run_hk(["history"], srv)
    assert (code, out.splitlines(), err) == (0, ["every host · last 24h · 2 metrics", "host.cpu_pct  hub, vps",
                                                 "power.pack_v  hub"], "")
    code, out, _ = run_hk(["hist", "--host", "VPS"], srv)
    assert (code, out.splitlines()) == (0, ["vps · last 24h · 1 metric", "host.cpu_pct"])
    code, out, _ = run_hk(["history", "--host", "hub", "--since", "7d"], srv)
    assert code == 0 and out.splitlines()[0] == "hub · last 7d · 3 metrics" and "host.disk_pct.old" in out and "\x1b" not in out
    code, out, _ = run_hk(["history", "--host", "hub", "--since", "1s"], srv)
    assert (code, out) == (0, "hub · last 1s · no metrics\n")
    code, out, _ = run_hk(["history", "--json"], srv)
    assert code == 0 and json.loads(out) == {"host": "", "metrics": ["host.cpu_pct", "power.pack_v"],
                                             "hosts": {"host.cpu_pct": ["hub", "vps"], "power.pack_v": ["hub"]}}
    code, out, err = run_hk(["history", "--host", "vsp"], srv)
    assert (code, out, err) == (2, "", "hk: no host named vsp (hub, vps)\n")
    code, _, err = run_hk(["history", "--from", "2026-11-01"], srv)
    assert code == 2 and err.startswith("hk: --from and --to go with a metric: the list takes --since\nUsage: hk history")
    assert "the names" in run_hk(["history", "-h"], srv)[1]


def test_history_of_a_host_that_left_the_fleet_is_read_by_its_name(srv):
    """Its last sample is older than the list's 24 hours: the list is empty, not "no host", and the metric reads."""
    from hkcore.config import Host
    srv.engine.hosts = [Host("hub", True, "hub", [], False, [])]
    srv.engine.metric_names_result = {"OldBox": {"host.cpu_pct": time.time() - 3 * 86400}}
    srv.engine.history_result[("host.cpu_pct", "OldBox")] = []
    assert run_hk(["history", "--host", "oldbox"], srv)[:2] == (0, "OldBox · last 24h · no metrics\n")
    code, out, _ = run_hk(["history", "--host", "oldbox", "--since", "7d"], srv)
    assert (code, out.splitlines()) == (0, ["OldBox · last 7d · 1 metric", "host.cpu_pct"])
    code, out, _ = run_hk(["history", "host.cpu_pct", "--host", "oldbox", "--since", "7d"], srv)
    assert code == 0 and "no data" in out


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
    planted = "ok\x1b]52;c;ZXZpbA==\x07 \x1b[2J \x9b31m tab\there\nsecond \u202e\u2028\U000e0041 line\n"
    srv.engine.runs["evil"] = FakeRun(lines=[planted[:11], planted[11:]], exit=0)
    for argv in (["run", "evil"], ["run", "evil", "--raw"]):
        code, out, _ = run_hk(argv, srv)
        assert code == 0 and out == planted, argv        # not a tty: byte for byte, --raw or not
    base = ["--socket", srv.sock, "--token-file", srv.token_file]
    out = tty_run(base + ["run", "evil", "--raw"], {"COLUMNS": "80", "TERM": "xterm"}).replace("\r\n", "\n")
    assert out == ("ok\ufffd]52;c;ZXZpbA==\ufffd \ufffd[2J \ufffd31m tab\there\nsecond \\u202e\\u2028\\U000e0041 "
                   "line\n")    # blocks.BIDI written out, as every client draws it; the pipe above keeps it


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


PAGE_ONLY_BUTTON = '```action\n{"label": "Answer B", "tool": "answer", "args": {"id": "U52", "pick": "B"}}\n```\n'
ESCAPES = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def test_a_tty_run_draws_a_page_only_button_without_a_command(srv):
    """`hk run` on a terminal asks /api/tools first (`_stream_tool`), so a button of a page-only tool in the run's
    output is drawn as page only, never as an `hk run` the door refuses."""
    srv.engine.inventory_result = [{"name": "Answer", "needs_confirm": True, "page_only": True}]
    srv.engine.runs["pack"] = FakeRun(lines=PAGE_ONLY_BUTTON.splitlines(keepends=True), exit=0)
    base = ["--socket", srv.sock, "--token-file", srv.token_file]
    out = ESCAPES.sub("", tty_run(base + ["run", "pack"], {"COLUMNS": "80", "TERM": "xterm"}).replace("\r\n", "\n"))
    assert "[Answer B] (only on the page)" in out and "hk run answer" not in out


RESTART_BUTTON = '```action\n{"label": "Restart x", "tool": "unit-restart", "args": {"unit": "x"}}\n```\n'


@pytest.mark.parametrize("argv, drawn", [(["pack", "--host", "vps"], "--host vps"),
                                         (["pack"], "--host '<host>'")])    # the stream names no host
def test_a_tty_run_draws_a_buttons_command_with_the_host_typed(srv, argv, drawn):
    srv.engine.runs["pack"] = FakeRun(lines=RESTART_BUTTON.splitlines(keepends=True), exit=0)
    base = ["--socket", srv.sock, "--token-file", srv.token_file]
    out = ESCAPES.sub("", tty_run(base + ["run", *argv], {"COLUMNS": "80", "TERM": "xterm"}).replace("\r\n", "\n"))
    assert "[Restart x] hk run unit-restart %s unit=x" % drawn in out


def test_a_tty_run_typed_with_no_host_draws_its_buttons_for_the_one_host_it_ran_on(srv):
    """The tool list says where a run typed with no host goes, and which tools have that host alone: those need no
    `--host`, and `hk run` takes the line as it is drawn."""
    srv.engine.inventory_result = [{"name": "Pack", "hosts": ["hub"]}, {"name": "retry", "hosts": ["hub"]},
                                   {"name": "unit-restart", "hosts": ["hub", "vps"]}, {"name": "far", "hosts": ["vps"]}]
    md = RESTART_BUTTON + "".join('```action\n{"label": "%s", "tool": "%s", "args": {}}\n```\n' % t
                                  for t in (("Retry", "retry"), ("Far", "far")))
    srv.engine.runs["pack"] = FakeRun(lines=md.splitlines(keepends=True), exit=0)
    base = ["--socket", srv.sock, "--token-file", srv.token_file]
    for argv in (["pack"], ["pack", "--host", "hub"]):
        out = ESCAPES.sub("", tty_run(base + ["run", *argv], {"COLUMNS": "80", "TERM": "xterm"}).replace("\r\n", "\n"))
        assert "[Restart x] hk run unit-restart --host hub unit=x\n" in out and "[Retry] hk run retry\n" in out
        assert "[Far] hk run far --host hub\n" in out    # a button is for the run's host, as on the page: never another's


def test_a_tty_kept_detail_draws_a_buttons_command_with_the_host_of_its_run(srv):
    kept = {"tool": "pack", "host": "vps", "kept": True, "said": "ran at 04:00", "at": time.time() - 60,
            "output": RESTART_BUTTON, "exit": 0, "why": None}
    srv.engine.kept[("pack", None)] = kept
    base = ["--socket", srv.sock, "--token-file", srv.token_file]
    out = ESCAPES.sub("", tty_run(base + ["read", "pack", "--detail"], {"COLUMNS": "80", "TERM": "xterm"})
                      .replace("\r\n", "\n"))
    assert "[Restart x] hk run unit-restart --host vps unit=x" in out


def test_a_tty_kept_detail_draws_a_page_only_button_without_a_command(srv):
    """The same for a kept detail (`hk read <tool> --detail`, `_show_kept`)."""
    srv.engine.inventory_result = [{"name": "Answer", "needs_confirm": True, "page_only": True}]
    kept = {"tool": "pack", "host": "hub", "kept": True, "said": "ran at 04:00", "at": time.time() - 60,
            "output": PAGE_ONLY_BUTTON, "exit": 0, "why": None}
    srv.engine.kept[("pack", None)] = kept
    srv.engine.kept[("pack", "hub")] = kept
    base = ["--socket", srv.sock, "--token-file", srv.token_file]
    out = ESCAPES.sub("", tty_run(base + ["read", "pack", "--detail"], {"COLUMNS": "80", "TERM": "xterm"})
                      .replace("\r\n", "\n"))
    assert "[Answer B] (only on the page)" in out and "hk run answer" not in out


def test_a_cut_stream_still_draws_what_arrived(monkeypatch):
    class Cut:
        def get_json(self, path):    # /api/tools, asked before a run is drawn
            return []

        def stream_run(self, payload):
            yield {"out": "## Half\n```status\nwarn [x] still open"}
            raise cli.Fail(3, "housekeepd stopped answering on /x before the run finished")

    tty = FakeTTY()
    monkeypatch.setattr(sys, "stdout", tty)
    monkeypatch.setenv("TERM", "dumb")
    with pytest.raises(cli.Fail):
        cli.cmd_run(Cut(), ["t"])
    assert tty.text == "## Half\n● warn: still open\n"    # the line that was settled, then the unfinished block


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
    assert cli.parse_run(["unit=smbd", "unit-restart"]) == ("unit-restart", None, {"unit": "smbd"}, False, False, False)
    assert cli.parse_run(["host=vps", "unit=a=b", "t", "x=1"]) == ("t", "vps", {"unit": "a=b", "x": "1"}, False, False,
                                                                   False)
    for yes in ("yes", "true", "1", "ON", "True"):
        assert cli.parse_run(["t", "--detail=" + yes, "--raw=" + yes, "--fresh=" + yes]) == ("t", None, {}, True, True, True)
    for no in ("no", "false", "0", "off"):
        assert cli.parse_run(["t", "--detail=" + no, "--raw=" + no, "--fresh=" + no]) == ("t", None, {}, False, False, False)
    assert cli.parse_run(["--Detail", "t"]) == ("t", None, {}, True, False, False)
    assert cli.parse_run(["--dry", "unit-restart"]) == ("unit-restart", None, {"dry": "true"}, False, False, False)
    assert cli.parse_run(["--dry", "--mode=fast", "unit-restart", "--unit", "smbd", "--flag"]) == (
        "unit-restart", None, {"dry": "true", "mode": "fast", "unit": "smbd", "flag": "true"}, False, False, False)
    assert cli.parse_run(["--host", "hub", "--dry", "unit-restart"])[:3] == ("unit-restart", "hub", {"dry": "true"})
    # a word with an = is a parameter of its own, which is how `--dry unit=x` works: the help says how a value holds one
    assert cli.parse_run(["t", "--grep", "code=exited"])[2] == {"grep": "true", "code": "exited"}
    assert cli.parse_run(["t", "--grep=code=exited"])[2] == cli.parse_run(["t", "grep=code=exited"])[2] == {
        "grep": "code=exited"}
    with pytest.raises(cli.UsageError) as e:
        cli.parse_run(["t", "--detail=maybe"])
    assert e.value.message.startswith("--detail: expected true or false")


def test_run_sends_those_tolerant_forms(srv):
    srv.engine.runs["unit-restart"] = FakeRun(lines=["ok\n"], changes=True)
    assert run_hk(["run", "unit=smbd", "unit-restart", "--host", "hub", "--detail=yes"], srv)[0] == 0
    assert srv.engine.calls[-1] == ("run_now", "unit-restart", "hub", {"unit": "smbd"}, True, True)


# -- hk cases, hk case, hk tell, hk notes --------------------------------------------------------------------

def test_hk_status_exit_ignores_suggestions(srv):
    st = host_status()
    st["findings"] = []
    st["verdict"] = {"text": "All good · 3 suggestions", "need_you": 0, "notes": 0, "suggestions": 3}
    srv.engine.status_result = st
    code, out, _ = run_hk(["status"], srv)
    assert code == 0 and out.splitlines()[0] == "All good · 3 suggestions"
    st["verdict"] = {"text": "All good", "need_you": 0, "notes": 0, "suggestions": 0}
    assert run_hk(["status"], srv)[0] == 0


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
        assert set(answer) == {"case", "when", "triage"} and answer["triage"] == "off"
    finally:
        store.close()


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
                  verdict=json.dumps({"why": ["restic could not lock the repo:", "a stale lock from the 03:00 run"]}))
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



def test_the_api_and_json_keep_bidi_characters_as_stored_and_hk_draws_them_written_out(srv, book):
    """Every client writes blocks.BIDI out where it draws; what is served stays as stored, so nothing a client parses,
    matches or sends back carries the escape: the case list and a case (CaseBook.brief and detail), the status, and
    `--json` of each."""
    from hk_testlib import unix_request
    odd = "a" + chr(0x202E) + "b" + chr(0x2028) + "c" + chr(0xE0041) + "d"
    shown = "a" + chr(92) + "u202eb" + chr(92) + "u2028c" + chr(92) + "U000e0041d"
    cid = _rule_case(book, title="restic " + odd)
    code, out, _ = run_hk(["cases", "--json"], srv)
    assert code == 0 and next(c for c in json.loads(out)["cases"] if c["id"] == cid)["title"] == "restic " + odd
    code, out, _ = run_hk(["case", str(cid), "--json"], srv)
    assert code == 0 and json.loads(out)["title"] == "restic " + odd
    code, out, _ = run_hk(["cases"], srv)
    assert code == 0 and "%d open hub rule 12m ago restic %s — restic could not lock the repo:" % (cid, shown) in out
    srv.engine.status_result["findings"][0]["text"] = odd
    code, _, body = unix_request(srv.sock, "GET", "/api/status", headers={"Authorization": "Bearer " + TOKEN})
    assert code == 200 and json.loads(body)["findings"][0]["text"] == odd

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
                 "  a stale lock from the 03:00 run", "Fix: Run: unit-restart restic (one tap)\n",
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


def test_hk_case_draws_a_reviews_suggestions_as_the_page_does(srv, book):
    """As the server stores them (triage._suggestions, then CaseBook._after_verdict's `expected`): the item and the words,
    and the command of the Expected tap the page gives an item it can mark."""
    cid = _rule_case(book, source="look", kind="review", title="Security review: vps", ident="review:security,setuid",
                     host="vps", verdict=json.dumps({"why": ["Two entries are worth a look."], "suggestions": [
                         {"item": "listen:tcp/9090:cockpit.socket", "suggestion": "Expected: the admin page of this host.",
                          "expected": {"tool": "security", "host": "vps", "key": "listen:tcp/9090:cockpit.socket"}},
                         {"item": "setuid:/opt/a b/run", "suggestion": "Ask who put it there. \x1b[31m",
                          "expected": {"tool": "setuid", "host": "vps", "key": "setuid:/opt/a b/run"}},
                         {"item": "listen:tcp/8080", "suggestion": "Not a baseline item: look at it."}]}))
    code, out, err = run_hk(["case", str(cid)], srv)
    assert code == 0 and err == "" and "{" not in out
    assert ("\nSuggestions:\n"
            "  - listen:tcp/9090:cockpit.socket: Expected: the admin page of this host.\n"
            "    → hk expected vps security listen:tcp/9090:cockpit.socket\n"
            "  - setuid:/opt/a b/run: Ask who put it there. \ufffd[31m\n"
            "    → hk expected vps setuid 'setuid:/opt/a b/run'\n"
            "  - listen:tcp/8080: Not a baseline item: look at it.\n") in out
    assert run_hk(["show", str(cid)], srv)[1].count("→ hk expected") == 2


def test_hk_case_and_hk_ask_say_that_an_output_is_no_longer_kept(srv, book):
    """After 30 days the line stays and its output is dropped: with nothing under it, it read as a tool that printed
    nothing. The words are the server's (`gone`), as the page's."""
    cid = _rule_case(book)
    old = time.time() - 31 * 86400
    book.add_line(cid, old, "tool", "journal on hub", detail="l1\nl2")
    book.add_line(cid, old, "claude-tool", "Bash: df -h", detail="50%")
    book.add_line(cid, time.time() - 60, "claude-tool", "Bash: true", detail="")
    book.thin(time.time())
    for argv in (["case", str(cid)], ["case", str(cid), "--detail"], ["show", str(cid), "--detail"]):
        lines = run_hk(argv, srv)[1].splitlines()
        at = [i for i, l in enumerate(lines) if l == " " * 15 + "▸ output no longer kept (30 days)"]
        assert len(at) == 2 and "journal on hub" in lines[at[0] - 1] and "Bash: df -h" in lines[at[1] - 1], argv
        assert "Bash: true" in lines[at[1] + 1] and not any("folded" in l for l in lines), argv
    detail = json.loads(run_hk(["case", str(cid), "--json"], srv)[1])
    said = [cli._line_text(ln, cid) for ln in detail["lines"]]
    assert said == ["tool: journal on hub\n    ▸ output no longer kept (30 days)\n",
                    "tool: Bash: df -h\n    ▸ output no longer kept (30 days)\n", "tool: Bash: true\n"]


def test_hk_case_says_why_there_is_no_why_and_lists_its_taps(srv, book):
    cid = _rule_case(book)
    book.update_case(cid, kind="capture", source="event", verdict=None, triage="queued")
    code, out, _ = run_hk(["case", str(cid)], srv)
    assert code == 0 and "No verdict yet: still queued" in out
    assert ("Taps: hk case %d resolve | noise | should-push | dismiss" % cid) in out


def test_hk_notes_set_sends_the_read_it_was_edited_from(srv, tmp_path):
    """--read FILE sends the `hk notes HOST` output the text was edited from, so a change since is refused."""
    srv.engine.notes_result = {"notes": {"hub": "db pass [redacted]\nend"}, "expected": {}}
    code, shown, _ = run_hk(["notes", "hub"], srv)
    assert code == 0 and shown == "db pass [redacted]\nend\n"
    (tmp_path / "read").write_text(shown)
    code, out, err = run_hk(["notes", "hub", "--set", "end\ndb pass [redacted]", "--read", str(tmp_path / "read")], srv)
    assert (code, err) == (0, "") and srv.engine.notes_read == ["db pass [redacted]\nend"]
    (tmp_path / "old").write_text("an older read\n")
    run_hk(["notes", "hub", "--set", "x", "--read", str(tmp_path / "old")], srv)
    assert srv.engine.notes_read == ["an older read"]    # sent as it was read: the server refuses a stale one
    code, out, err = run_hk(["notes", "hub", "--set", "a [redacted]"], srv)
    assert (code, err) == (0, "") and srv.engine.notes_read == ["x"]    # as they are now (the fake kept the last --set)
    code, out, err = run_hk(["notes", "hub", "--read", str(tmp_path / "read")], srv)
    assert code == 2 and "--read goes with --set" in err
    code, out, err = run_hk(["notes", "hub", "--set", "x", "--read", str(tmp_path / "missing")], srv)
    assert code == 2 and "can't read" in err
    # FILE as `hk notes HOST` prints the notes now is the view itself, even where the print escapes a character
    srv.engine.notes_result["notes"]["hub"] = "bell\x07 here\n\ntwo blank [redacted]"
    code, shown, _ = run_hk(["notes", "hub"], srv)
    assert "\x07" not in shown
    (tmp_path / "read2").write_text(shown)
    code, out, err = run_hk(["notes", "hub", "--set", "-", "--read", str(tmp_path / "read2")], srv, input="new [redacted]")
    assert code == 0 and srv.engine.notes_read == ["bell\x07 here\n\ntwo blank [redacted]"]
    srv.engine.notes_result["notes"]["hub"] = "bell\x07 here\n\ntwo blank [redacted]"
    code, out, err = run_hk(["notes", "hub", "--set", "x", "--read", "-"], srv, input=shown)    # --read - alike
    assert code == 0 and srv.engine.notes_read == ["bell\x07 here\n\ntwo blank [redacted]"]


def test_hk_notes_set_says_when_part_of_what_it_saved_is_hidden(srv):
    srv.engine.notes_result = {"notes": {"hub": ""}, "expected": {}}
    code, out, err = run_hk(["notes", "hub", "--set", "db token=Zq7" + "mR4tW9xPk4" + " on db-02"], srv)
    assert (code, err) == (0, "") and out.endswith(": part of it looks like a secret and is stored as [redacted]\n")
    assert out.startswith("hub: notes saved (%d bytes)" % len("db token=[redacted] on db-02"))
    code, out, err = run_hk(["notes", "hub", "--set", "plain text"], srv)
    assert (code, out, err) == (0, "hub: notes saved (10 bytes)\n", "")


def test_hk_notes_append_says_when_part_of_its_line_is_hidden(srv):
    said = "hub: line added to the notes"
    srv.engine.notes_result = {"notes": {"hub": "old pass [redacted]"}, "expected": {}}    # hidden before: not this line's
    assert run_hk(["notes", "hub", "--append", "plain text"], srv) == (0, said + "\n", "")
    code, out, err = run_hk(["notes", "hub", "--append", "db token=Zq7" + "mR4tW9xPk4" + " on db-02"], srv)
    assert (code, out, err) == (0, said + ": part of it looks like a secret and is stored as [redacted]\n", "")


@pytest.mark.parametrize("change", ["--set", "--append"])
def test_hk_notes_takes_an_argument_with_bytes_that_are_not_utf_8(srv, change):
    srv.engine.notes_result = {"notes": {"hub": ""}, "expected": {}}
    code, out, err = run_hk(["notes", "hub", change, os.fsdecode(b"caf\xe9 log")], srv)
    assert (code, err) == (0, "") and srv.engine.notes_result["notes"]["hub"] == "caf\ufffd log"    # as from stdin


def test_hk_notes_append_from_stdin(srv):
    srv.engine.notes_result = {"notes": {"hub": "noise: \"x\" (2026-11-02)", "gpu1": ""}, "expected": {}}
    code, out, err = run_hk(["notes", "hub", "--append", "-"], srv, input="check y\n")
    assert (code, err) == (0, "") and "hub" in out
    assert srv.engine.notes_result["notes"]["hub"] == "noise: \"x\" (2026-11-02)\ncheck y"
    code, out, _ = run_hk(["note", "HUB", "--set", "fresh start"], srv)    # the singular, any case
    assert code == 0 and srv.engine.notes_result["notes"]["hub"] == "fresh start"
    assert srv.engine.notes_read == ["noise: \"x\" (2026-11-02)\ncheck y"]    # a whole save sends what it read (R12)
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
    assert not any(c[0] in ("set_notes", "append_notes") and len(c[2]) > 8192 for c in srv.engine.calls)    # refused before sending
    assert [c[2] for c in srv.engine.calls if c[0] == "append_notes"] == ["check y", "then this"]    # only the new line goes
    srv.engine.notes_result["notes"]["hub"] = "x" * 8190
    code, out, err = run_hk(["notes", "hub", "--append", "abc"], srv)    # the whole is over: the server says so
    assert (code, out, err) == (2, "", "hk: host notes are at most 8192 bytes\n")


def test_hk_scout_help_says_what_exit_1_is(srv):
    code, out, err = run_hk(["scout", "--help"], srv)
    assert code == 0 and err == "" and "[scout] notes" in out and "Claude Code is off" in out
    assert srv.engine.calls == []


def test_hk_expected_help_names_a_group_key(srv):
    code, out, err = run_hk(["expected", "--help"], srv)
    assert code == 0 and err == "" and "--undo\ntakes the same keys" in out
    assert all(k in out for k in ("cve:kev/openssl ", "cve:kev/openssl:CVE-2026-1001", " cve:kev:CVE-2026-1001"))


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


def test_hk_case_prints_a_line_once_when_its_text_is_or_starts_with_its_kind(srv, book):
    cid = _rule_case(book)
    for kind, text in (("pushed", "pushed"), ("kept quiet", "kept quiet by {model}"), ("to the digest", "to the digest"),
                       ("closed", "kept quiet by {model}"), ("triage", "triage failed: timeout")):
        book.add_line(cid, time.time() - 5, kind, text)
    out = run_hk(["case", str(cid)], srv)[1]
    timeline = [l.split("  ", 2)[-1] for l in out.split("Timeline:\n", 1)[1].splitlines()]
    for want in ("pushed", "kept quiet by owl", "to the digest", "closed: kept quiet by owl", "triage failed: timeout"):
        assert want in timeline, (want, timeline)
    assert not any(l.startswith(("pushed: ", "kept quiet: ", "to the digest: ", "triage: triage")) for l in timeline), timeline


def test_hk_case_keeps_the_kind_when_the_text_only_begins_with_its_letters(srv, book):
    cid = _rule_case(book)
    for kind, text in (("you", "your backup looks wrong"), ("tool", "tooling: x"), ("opened", "opened port 22")):
        book.add_line(cid, time.time() - 5, kind, text)
    out = run_hk(["case", str(cid)], srv)[1]
    timeline = [l.split("  ", 2)[-1] for l in out.split("Timeline:\n", 1)[1].splitlines()]
    assert "you: your backup looks wrong" in timeline and "tool: tooling: x" in timeline, timeline
    assert "opened port 22" in timeline    # a whole word: said once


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


def test_hk_resolve_and_its_synonyms(srv, book):
    note = srv.engine.cases.open_note("the fan is loud", now=time.time(), host="hub")
    code, out, err = run_hk(["resolve", str(note), "a", "new", "fan", "--json"], srv)    # every word after the id: the reason
    assert (code, out) == (0, "case %d: resolved by the user: a new fan --json\n" % note)    # options end at the words
    assert book.case(note)["close_reason"] == "resolved by the user: a new fan --json"
    assert run_hk(["Resolved", "#%d" % note], srv)[:2] == (0, "case %d: closed already (resolved by the user: a new fan --json)\n" % note)
    other = srv.engine.cases.open_note("the disk clicks", now=time.time(), host="hub")
    assert run_hk(["fixed", str(other)], srv)[:2] == (0, "case %d: resolved by the user\n" % other)
    third = srv.engine.cases.open_note("third", now=time.time(), host="hub")
    assert run_hk(["case", str(third), "resolve", "swapped", "it"], srv)[:2] == (
        0, "case %d: resolved by the user: swapped it\n" % third)
    rule = _rule_case(book)
    srv.engine.checks[rule] = {"check": "still", "words": "host on hub still shows it: fail x", "closed": None, "run": 4}
    code, out, err = run_hk(["resolve", "--json", str(rule)], srv)
    assert code == 1 and json.loads(out)["check"] == "still"    # still there: exit 1, as something needing you
    code, out, err = run_hk(["resolve", str(rule)], srv)
    assert (code, out) == (1, "case %d: still there: host on hub still shows it: fail x\n" % rule)
    srv.engine.checks[rule] = {"check": "fixed", "words": "host on hub no longer shows it", "closed": "resolved", "run": 5}
    assert run_hk(["resolve", str(rule)], srv)[:2] == (
        0, "case %d: fixed: host on hub no longer shows it (closed: resolved)\n" % rule)
    assert ("resolve_case", rule, "") in srv.engine.calls
    sec = srv.engine.cases.open_note("odd sudoers", now=time.time(), host="hub", security=True)
    code, out, err = run_hk(["resolve", str(sec)], srv)
    assert code == 2 and out == "" and "pushes before it can be resolved" in err and "Usage" not in err
    for argv in (["resolve"], ["resolve", "x12"]):
        code, out, err = run_hk(argv, srv)
        assert code == 2 and err.splitlines()[-1].startswith("Usage: hk resolve"), argv
    code, out, _ = run_hk(["resolve", "-h"], srv)
    assert code == 0 and "never as dismissed" in out
    code, out, _ = run_hk(["-h"], srv)
    assert "hk resolve <id>" in out and "resolve [reason...]" in out


def test_hk_expected_and_undo(srv):
    srv.engine.items.add(("security", "hub", "listen:tcp/9090:cockpit.socket"))
    code, out, err = run_hk(["expected", "hub", "security", "listen:tcp/9090:cockpit.socket"], srv)
    assert (code, out, err) == (0, "hub security listen:tcp/9090:cockpit.socket: expected\n", "")
    assert ("security", "hub", "listen:tcp/9090:cockpit.socket") in srv.engine.expected
    code, out, _ = run_hk(["expect", "hub", "security", "listen:tcp/9090:cockpit.socket", "--UNDO", "--json"], srv)
    assert code == 0 and json.loads(out) == {"ok": True, "changed": True} and not srv.engine.expected
    code, out, err = run_hk(["expected", "--undo", "hub", "security", "listen:tcp/9090:cockpit.socket"], srv)
    assert (code, out) == (2, "")    # the first forgot it, until the item is seen again
    assert err == "hk: no baseline item security on hub: listen:tcp/9090:cockpit.socket\n"
    srv.engine.items.add(("security", "hub", "listen:tcp/9090:cockpit.socket"))    # seen again, not marked
    code, out, _ = run_hk(["expected", "--undo", "hub", "security", "listen:tcp/9090:cockpit.socket"], srv)
    assert code == 0 and "nothing to undo" in out
    for slip in (["hubb", "security", "listen:tcp/9090:cockpit.socket"], ["hub", "security", "listen:tcp/909"]):
        code, out, err = run_hk(["expected", *slip, "--undo"], srv)    # never "nothing to undo" for a name nobody knows
        assert (code, out, err) == (2, "", "hk: no baseline item security on %s: %s\n" % (slip[0], slip[2]))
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

from test_hk_web import get, safe_srv  # noqa: E402,F401  (the fixture: a real engine with unit-restart auto)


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


RESTART_WORDS = "judged by the finding after a restart"    # safelist.AFTER_RESTART: the run's own reason, no tool's words
NO_OP = "app.service is running now, so nothing was started"
FAILURE = "auto-fix failed: Restart app.service (exit 1)"


@pytest.mark.parametrize("fields, shown", [
    (dict(result="worked", reason=""), ""),    # a plain worked run: no words
    (dict(result="worked", ended=None, reason=RESTART_WORDS), ""),    # one a restart cut off: its tool never said any
    (dict(result="checking", ended=None, reason=RESTART_WORDS), ""),
    (dict(result="worked", reason=NO_OP), " (not confirmed: %s)" % NO_OP),    # not confirmed: the digest's own words
    (dict(result="failed", reason=FAILURE), " (%s)" % FAILURE),    # a failure: its text once, as it is
], ids=["plain", "cut-worked", "cut-checking", "not-confirmed", "failed"])
def test_hk_safe_shows_a_runs_reason_as_the_page_does(safe_srv, fields, shown):
    """`hk safe` and the page show what the server sends in `last_run.reason` (`safelist.run_reason`), the same words
    the digest and the case's timeline carry: a plain worked run and one a restart cut off show none, a not-confirmed
    one shows `(not confirmed: <the tool's words>)`, a failed one its failure text once."""
    eid = _entry(safe_srv)
    store, now = safe_srv.store, time.time()
    store.add_safe_run(entry_id=eid, host="vps", key="unit:app.service", started=now - 7200,
                       **{"ended": now - 7190, **fields})
    code, out, err = hk_safe(safe_srv, ["safe"])
    assert code == 0 and err == ""
    result = fields["result"]
    assert " · last %s 2h ago%s · 1 run" % (result, shown) in out, out
    page = get(safe_srv, "/api/safe")[1]["entries"][0]["last_run"]    # the page's own read of it
    assert page["reason"] == shown.removeprefix(" (").removesuffix(")")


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
    for tag in (["[case", "%d]" % cid], ["case", str(cid)], ["[case %d]" % cid]):    # hk's own tag pasted, as hk case takes it
        assert run_hk(["show", *tag], srv)[:2] == run_hk(["case", *tag], srv)[:2] != (2, ""), tag
    for argv in (["show", str(cid), "dismiss"], ["show", "dismiss", str(cid)], ["show", "7", "expected"],
                 ["show", "--", str(cid), "dismiss"]):
        code, _, err = run_hk(argv, srv)
        assert code == 2 and "Usage: hk show" in err, argv
    assert book.case(cid)["closed"] is None and not [ln for ln in book.lines(cid) if ln["kind"] == "closed"]
    code, _, err = run_hk(["show", "abc"], srv)
    assert code == 2 and "a case id is a number" in err and "Usage: hk show" in err and "hk case " not in err
    code, out, _ = run_hk(["show", "-h"], srv)
    assert code == 0 and out.startswith("Usage: hk show")


def test_read_runs_a_reading_tool_with_a_host_word(srv):
    srv.engine.runs["disk"] = FakeRun(lines=["fine\n"])
    code, out, _ = run_hk(["read", "disk", "hub", "path=/x", "--detail"], srv)
    assert code == 0 and out == "fine\n"
    assert srv.engine.calls[-1] == ("run_now", "disk", "hub", {"path": "/x"}, True, False)    # no confirm
    assert srv.engine.by_hand[-1] is False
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
        assert code == 2 and "x takes a confirm: use hk run" in err, argv
        assert srv.engine.calls[-1][5] is False


def test_read_of_a_changes_tool_is_reworded(srv):
    srv.engine.runs["x"] = FakeRun(lines=["never\n"], changes=True)
    code, out, err = run_hk(["read", "x", "hub"], srv)
    assert (code, out) == (2, "") and err == "hk: x takes a confirm: use hk run\n"
    assert srv.engine.calls[-1] == ("run_now", "x", "hub", {}, False, False)
    code, _, err = run_hk(["read", "nosuch"], srv)    # any other refusal keeps the server's words
    assert code == 2 and "unknown tool 'nosuch'" in err


def test_run_takes_no_host_word(srv):
    srv.engine.runs["disk"] = FakeRun(lines=["fine\n"])
    code, _, err = run_hk(["run", "disk", "hub"], srv)
    assert code == 2 and "unexpected argument: hub (parameters are key=value)" in err and "Usage: hk run" in err
    assert srv.engine.calls == []
    assert cli.parse_run(["disk", "hub"], cli.READ_USAGE, host_word=True) == ("disk", "hub", {}, False, False, False)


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
    assert json.loads(book.case(cid)["verdict"]) == {"why": ["all fine"], "settled": True, "by": "Claude"}
    code, _, err = run_hk(["settle", "again"], srv, env={"HK_CASE": str(cid)})    # the server's reason, exit 2
    assert code == 2 and "closed" in err


def _settle(srv, cid, argv, input=None):
    return run_hk(["settle", *argv], srv, env={"HK_CASE": str(cid)}, input=input)


def _live_note(srv, book, text="is it fine?"):
    cid = srv.engine.cases.open_note(text, now=time.time())
    book.update_case(cid, agent_state="running")
    return cid


def test_settle_dash_reads_the_answer_from_stdin(srv, book):
    cid = _live_note(srv, book)
    code, out, _ = _settle(srv, cid, ["-"], input="line one\nline two\n")
    assert (code, out) == (0, "case %d: settled\n" % cid)
    assert [ln["text"] for ln in book.lines(cid) if ln["kind"] == "settled"] == ["line one\nline two"]
    assert json.loads(book.case(cid)["verdict"])["why"] == ["line one", "line two"]


def test_a_notes_kind_reads_once_on_the_timeline(srv, book):
    review = book.add_case(host="hub", source="look", kind="review", title="Security review: hub", ident="review",
                           opened=time.time(), triage="queued")
    rule = _rule_case(book)
    srv.engine.cases.verdict(review, {"why": ["w"]}, "suggestions: 40 of 44 kept", time.time())
    srv.engine.cases.verdict(rule, {"why": ["w"]}, "fix dropped: nope is not an installed tool", time.time())
    out = run_hk(["case", str(review)], srv)[1]
    assert "suggestions: 40 of 44 kept" in out and "suggestions: suggestions" not in out
    out = run_hk(["case", str(rule)], srv)[1]
    assert "fix dropped: nope is not an installed tool" in out and "fix dropped: fix dropped" not in out


def test_show_credits_a_settled_answer_to_claude_and_prints_all_of_it(srv, book):
    cid = _live_note(srv, book)
    assert _settle(srv, cid, ["line one\nline two\nline three\nline four\nline five"])[0] == 0
    code, out, _ = run_hk(["show", str(cid)], srv)
    assert code == 0 and "Why (Claude):" in out and "triage" not in out.lower().split("timeline")[0]
    assert "settled: line one" in out and "line five" in out    # the timeline holds the whole answer


def test_settle_dash_with_nothing_on_stdin_is_exit_2_and_leaves_the_note(srv, book):
    cid = _live_note(srv, book)
    code, _, err = _settle(srv, cid, ["-"], input="")
    assert code == 2 and "Usage: hk settle" in err and book.case(cid)["closed"] is None


@pytest.mark.parametrize("argv, answer", [
    (["--", "-1 is the exit code"], "-1 is the exit code"),
    (["--", "--json", "is a flag"], "--json is a flag"),
    (["- disk is fine\n- nothing to do"], "- disk is fine\n- nothing to do"),    # a bulleted answer needs no --
    (["use", "--json", "to", "see"], "use --json to see"),    # unquoted: after the first word, all of it is the answer
    (["it", "-h", "helps"], "it -h helps"),
])
def test_settle_text_after_its_first_word_is_never_an_option(srv, book, argv, answer):
    cid = _live_note(srv, book)
    code, out, _ = _settle(srv, cid, argv)
    assert (code, out) == (0, "case %d: settled\n" % cid)    # and no JSON: --json inside the text didn't switch it
    assert [ln["text"] for ln in book.lines(cid) if ln["kind"] == "settled"] == [answer]


def test_settle_json_before_the_answer_still_works_and_a_mistyped_option_closes_nothing(srv, book):
    cid = _live_note(srv, book)
    code, out, err = _settle(srv, cid, ["--jsno", "fine"])
    assert code == 2 and "unknown option: --jsno" in err and "--" in err and book.case(cid)["closed"] is None
    code, out, _ = _settle(srv, cid, ["--json", "fine"])
    assert code == 0 and json.loads(out) == {"case": cid}
    assert "[--]" in cli.SETTLE_USAGE


def _as_agent(srv, extra=None):
    return {"HK_AGENT": "1", "HK_SOCKET": srv.sock, "HK_TOKEN_FILE": srv.token_file, **(extra or {})}


# The user's verbs, each line refused in its own refusal's words (the key says which): a server's error or a terminal's
# also exits 2 with one `hk: ` line, so the shape alone would pass a line the refusal let through.
_REFUSED_LINES = {
    "ask": [["ask", "x"], ["ask", "--finding", "5"], ["ASK", "--finding=5"], ["ASK", "x"], ["--socket", "{sock}", "ask", "x"]],
    "prompt": [["prompt", "1", "allow"], ["--token-file", "{token}", "PROMPT", "1", "allow"]],
    "prompts": [["prompts"], ["prompts", "1", "allow"], ["--socket={sock}", "prompts"]],
    "tui": [["Tui"]],
    "tool": [["tool", "approve", "1"], ["tool", "reject", "1"], ["tool", "APPROVE", "1"], ["tool", "1", "approve"],
             ["tool", "--json", "approve", "1"],
             ["tool", "7", "--socket=/x", "approve"], ["tool", "7", "--socket", "/x", "approve"],
             ["tool", "7", "--json", "REJECT"], ["tool", "7", "--", "approve"],
             ["tool", "y", "approve"], ["tool", "7", "Approve"], ["TOOL", "7", "approve"],
             # as `hk tool` reads the line, `--replaces propose` is an option and its value: the verb is `approve`
             ["tool", "--replaces", "propose", "approve", "1"],
             # an option before the verb hides nothing: the refusal reads the verb `main` dispatches
             ["--socket", "{sock}", "--token-file={token}", "tool", "approve", "1"], ["--socket", "{sock}", "tool", "reject", "7"],
             ["tool", "--socket", "{sock}", "approve", "1"], ["tool", "--token-file={token}", "7", "reject"]]}


@pytest.mark.parametrize("key, argv", [(key, argv) for key, lines in _REFUSED_LINES.items() for argv in lines])
def test_refused_under_hk_agent(srv, key, argv):
    srv.engine.runs["x"] = FakeRun(lines=["never\n"])
    argv = [a.format(sock=srv.sock, token=srv.token_file) for a in argv]    # the real ones: a slip would reach the server
    code, out, err = run_hk(argv, head=False, env=_as_agent(srv))
    assert (code, out) == (2, "") and err.startswith("hk: ") and len(err.splitlines()) == 1
    assert ({**cli.AGENT_REFUSED, "tool": "approves no tool"}[key]) in err    # the refusal's own words, whatever else exits 2
    assert srv.engine.calls == []


@pytest.mark.parametrize("argv", [["ask", "x"], ["prompt", "1", "allow"], ["prompts"], ["tool", "approve", "1"],
                                  ["tool", "reject", "1"], ["ASK", "x"], ["tool", "1", "Reject"]])
def test_the_same_verbs_pass_without_hk_agent(argv):
    assert cli.agent_refusal(argv, {}) is None
    assert cli.agent_refusal(argv, {"HK_AGENT": "1"})


def test_what_an_agent_needs_is_not_refused():
    env = {"HK_AGENT": "1"}
    for argv in ([], ["status"], ["show", "7"], ["read", "x", "hub"], ["settle", "ASK", "the", "user"], ["run", "x"],
                 ["case", "1", "dismiss"], ["tool", "propose", "./folder"], ["tool", "disable", "x"],
                 ["tool", "enable", "x"], ["tool", "off", "x"], ["tool", "on", "x"], ["tool", "off", "x", "a", "--why"],
                 ["tell", "ask", "--socket=/x"], ["run", "x", "--socket=/y"], ["Gpu1"], ["--no-gpu"], ["-h"],
                 # any other spelling: a verb not in lower case, `hk tool` with an option or the name before its verb
                 ["RUN", "x"], ["Status"], ["Case", "1", "dismiss"], ["TOOL", "off", "y"], ["tool", "DISABLE", "y"],
                 ["tool", "Off", "y"], ["tool", "ON", "y"], ["tool", "y", "off"], ["tool", "y", "ENABLE"],
                 ["tool", "--json", "off", "y"], ["tool", "x", "rm"], ["tool", "x", "propose"]):
        assert cli.agent_refusal(argv, env) is None, argv


@pytest.mark.parametrize("argv, code, said, called", [    # said: how the output starts; called: what the engine was asked
    (["STATUS"], 1, "2 things need you", ["status", "inventory"]),    # 1: status's "needs you"
    (["Status", "--json"], 1, '{"verdict"', ["status"]),
    (["--socket", "{sock}", "status"], 1, "2 things need you", ["status", "inventory"]),
    (["status", "--socket", "{sock}"], 1, "2 things need you", ["status", "inventory"]),
    (["--socket={sock}", "--token-file={token}", "LIST"], 0, "", ["inventory"]),
    (["--token-file", "{token}", "ls"], 0, "", ["inventory"]),
    (["RUN", "x"], 0, "ran\n", ["run_now"]), (["--socket={sock}", "run", "x"], 0, "ran\n", ["run_now"]),
    (["Run", "nope"], 2, "", ["run_now"])])
def test_a_verb_in_any_case_or_after_an_option_runs_under_hk_agent_as_without_it(srv, argv, code, said, called):
    """No ask or deny rule names an `hk` verb, so under `HK_AGENT` a verb not in lower case
    and `--socket` or `--token-file` before the verb reach the command, which answers as it does without `HK_AGENT`."""
    srv.engine.runs["x"] = FakeRun(lines=["ran\n"])
    argv = [a.format(sock=srv.sock, token=srv.token_file) for a in argv]
    answers = []
    for env in (_as_agent(srv, {"HK_CASE": "7"}), {"HK_SOCKET": srv.sock, "HK_TOKEN_FILE": srv.token_file, "HK_CASE": "7"}):
        srv.engine.calls.clear()
        answers.append((*run_hk(argv, head=False, env=env), [call[0] for call in srv.engine.calls]))
    assert answers[0] == answers[1], argv
    assert answers[0][0] == code and answers[0][1].startswith(said) and answers[0][3] == called, answers[0]


def test_refusals_say_why_and_what_to_do():
    env = {"HK_AGENT": "1"}
    assert "as the user" in cli.agent_refusal(["ask", "x"], env)
    assert "answers no prompt" in cli.agent_refusal(["prompt", "1", "allow"], env)
    assert "answers no prompt" in cli.agent_refusal(["PROMPTS"], env)
    assert "taps, runs and answers prompts as the user" in cli.agent_refusal(["tui"], env)
    assert "approves no tool" in cli.agent_refusal(["tool", "reject", "1"], env)


def test_hwstat_is_not_refused_under_hk_agent(srv):    # its own options: there is no verb to spell
    code, out, _ = run_hk(["--socket=%s" % srv.sock, "--token-file=%s" % srv.token_file], prog="hwstat", head=False,
                          env={"HK_AGENT": "1"})
    assert code == 0 and out


def test_run_under_hk_agent_with_its_case_is_not_refused(srv):    # the tap is Claude Code's rule, not hk's
    srv.engine.runs["unit-restart"] = FakeRun(lines=["restarted\n"], changes=True)
    code, out, _ = run_hk(["run", "unit-restart", "--host", "hub", "unit=smbd"], head=False,
                          env=_as_agent(srv, {"HK_CASE": " 7 "}))
    assert (code, out) == (0, "restarted\n")
    assert srv.engine.calls[-1] == ("run_now", "unit-restart", "hub", {"unit": "smbd"}, False, True)
    assert srv.engine.run_cases[-1] == 7 and srv.engine.by_hand[-1] is True    # as any `hk run` sends it, with its case


_TAPS = {"accept": ("accept {idea}", "ACCEPTED {idea}", "{idea} accept"), "task": ("{idea} task",),
         "dismiss": ("{idea} dismiss not now", "{note} close not now", "dismiss {note}", "{fold} dismiss not now"),
         "resolve": ("{note} resolve it is done", "{note} fixed it is done")}


@pytest.mark.parametrize("line", [line for lines in _TAPS.values() for line in lines] + ["resolve {note} it is done"])
def test_a_tap_typed_by_a_turn_carries_the_turns_name_in_every_spelling(srv, book, line):
    """The one rule: a turn's `hk` sends its own case with a tap, and what the tap leaves names the turn. Typed by a person,
    the same line leaves the user's name."""
    for env, whose in ((_as_agent(srv, {"HK_CASE": "7"}), "Claude Code, working on case 7"),
                       ({"HK_SOCKET": srv.sock, "HK_TOKEN_FILE": srv.token_file}, "the user")):
        idea = _rule_case(book, source="scout", kind="suggestion", title="an idea", ident="idea:x")
        book.update_case(idea, idea="new")
        note = srv.engine.cases.open_note("the fan is loud", now=time.time(), host="hub")
        fold = [_rule_case(book, source="event", kind="capture", title="boom", ident="") for _ in range(2)]
        words = line.format(idea=idea, note=note, fold="%d-%d" % tuple(fold)).split()
        code, _, err = run_hk(words if words[0] == "resolve" else ["case", *words], srv, head=False, env=env)
        assert (code, err) == (0, ""), line
        said = [ln["text"] for cid in (idea, note, *fold) for ln in book.lines(cid)
                if ln["kind"] in ("accepted", "task", "dismissed", "resolved")]
        assert said and all("by " + whose in text for text in said), (line, said)


def test_a_turns_tap_with_no_case_number_is_refused_in_words_and_changes_nothing(srv, book):
    """As a run is: the case it names is what says whose it is."""
    note = srv.engine.cases.open_note("the fan is loud", now=time.time(), host="hub")
    for env in ({}, {"HK_CASE": ""}, {"HK_CASE": "x"}):
        for argv in (["case", str(note), "dismiss"], ["resolve", str(note)], ["dismiss", "--finding", "5"],
                     ["case", "%d,%d" % (note, note), "dismiss"]):
            code, out, err = run_hk(argv, head=False, env=_as_agent(srv, env))
            assert (code, out, err) == (2, "", "hk: %s\n" % cli.NO_TURN_CASE), argv
    assert book.case(note)["closed"] is None and srv.engine.calls == []
    assert run_hk(["show", str(note)], head=False, env=_as_agent(srv))[0] == 0    # a read needs no name


def test_a_turns_hk_safe_is_told_in_the_turns_name(safe_srv):
    agent = lambda case: {"HK_AGENT": "1", "HK_SOCKET": str(safe_srv.sock), "HK_TOKEN_FILE": str(safe_srv.config.cli_token),
                          **({"HK_CASE": case} if case else {})}
    offer = _offer(safe_srv)
    code, out, err = run_hk(["safe", "approve", str(offer["id"])], head=False, env=agent(""))
    assert (code, out, err) == (2, "", "hk: %s\n" % cli.NO_TURN_CASE) and safe_srv.store.entries() == []
    code, out, err = run_hk(["safe", "approve", str(offer["id"])], head=False, env=agent("12"))
    assert (code, err) == (0, "")
    assert re.search(r"approved \S+ \S+ by Claude Code, working on case 12 · not run yet$", out.strip()), out
    code, out, _ = run_hk(["safe", "pause", "1"], head=False, env=agent("12"))
    assert code == 0 and out.rstrip().endswith(": paused by Claude Code, working on case 12")
    assert "resumed" not in out
    by = r" · resumed \d{4}-\d\d-\d\d \d\d:\d\d by Claude Code, working on case 12 · "
    code, out, _ = run_hk(["safe", "resume", "1"], head=False, env=agent("12"))
    assert code == 0 and re.search(r" approved [^·]+" + by, out), out
    code, out, _ = run_hk(["safe"], head=False, env=agent(""))    # a read needs no name
    assert code == 0 and re.search(by, out), out


@pytest.mark.parametrize("env", [{}, {"HK_CASE": ""}, {"HK_CASE": "  "}, {"HK_CASE": "x"}, {"HK_CASE": "-1"},
                                 {"HK_CASE": "1.5"}, {"HK_CASE": "7 8"}, {"HK_CASE": "\u0667"}],
                         ids=["unset", "empty", "blank", "text", "negative", "decimal", "two", "an Arabic digit"])
def test_run_under_hk_agent_with_no_case_number_is_refused_in_words_and_runs_nothing(srv, env):
    """The server takes a run that names no case as the user's own typed command (by hand), so a turn that unset or
    spoiled `HK_CASE` would reach the door as one. `hk run` refuses it at the source, whichever way it spoils it."""
    srv.engine.runs["unit-restart"] = FakeRun(lines=["restarted\n"], changes=True)
    code, out, err = run_hk(["run", "unit-restart", "--host", "hub", "unit=smbd"], head=False, env=_as_agent(srv, env))
    assert (code, out) == (2, "") and err == "hk: %s\n" % cli.NO_TURN_CASE
    assert "HK_CASE" in err and "case number" in err and srv.engine.calls == []


def test_a_run_with_no_hk_agent_is_typed_and_a_digit_hk_case_is_sent_as_its_case(srv):
    srv.engine.runs["unit-restart"] = FakeRun(lines=["restarted\n"], changes=True)
    for env, case in (({}, None), ({"HK_CASE": ""}, None), ({"HK_CASE": "x"}, None), ({"HK_CASE": "7"}, 7)):
        env = {"HK_SOCKET": srv.sock, "HK_TOKEN_FILE": srv.token_file, **env}    # a digit is sent as the case it names
        assert run_hk(["run", "unit-restart", "--host", "hub", "unit=smbd"], head=False, env=env)[:2] == (
            0, "restarted\n"), env
        assert srv.engine.by_hand[-1] is True and srv.engine.run_cases[-1] == case, env


def test_hk_run_help_is_not_refused_under_hk_agent_with_no_case(srv):
    code, out, _ = run_hk(["run", "--help"], head=False, env=_as_agent(srv))
    assert code == 0 and "Usage: hk run" in out


# -- hk ask, stop and prompt, against a real Engine and the fake claude --------------------------------------------

SECRET_TOKEN = "t0k-" + "b7f3a19c" * 3
GOOD_END = {"result": "success", "text": "done"}
BASH_ASK = {"ask": {"tool": "Bash", "input": {"command": "uptime"}, "description": "how long is it up"}}
COLOR = {"question": "Which color?", "header": "Color", "multiSelect": False,
         "options": [{"label": "Red", "description": "warm"}, {"label": "Blue", "description": "cold"}]}
SIZE = {"question": "Which size?", "header": "Size", "multiSelect": False,
        "options": [{"label": "Big", "description": ""}, {"label": "Red", "description": "the size called red"}]}
EXTRAS = {"question": "Which extras?", "header": "Extras", "multiSelect": True,
          "options": [{"label": "Wax", "description": ""}, {"label": "Trim", "description": ""}]}


@pytest.fixture
def cli_agent(tmp_path):
    """`srv` with a real Engine and the fake claude as its [agent] command, ticked as the daemon ticks it. `play(*runs)`
    scripts the fake, one list of steps per spawn. The fake lives under tmp_path, which outlasts the fixture: the check
    for its script errors (tests/conftest.py) reads its log after `base` is gone."""
    base = Path(tempfile.mkdtemp(prefix="hkc-", dir="/tmp"))
    fake = make_fake_claude(tmp_path / "fake", [])
    (base / "web").mkdir()
    (base / "out").mkdir()
    (base / "db").mkdir()
    (base / "tools").mkdir()
    config = Config(db=base / "db" / "h.sqlite", user_login="owner@example.com", socket=base / "run" / "web.sock",
                    cli_token=base / "cli.token", web_dir=base / "web", out_dir=base / "out", events_listen=None,
                    timezone="UTC", tokens={"vps": SECRET_TOKEN}, tools_dirs=(base / "tools",),
                    agent=AgentConfig(command=fake.path, path=("/opt/hk-test-bin",), turn_mode="auto"))    # not the default
    config.cli_token.write_text(TOKEN + "\n")
    store = Store(config.db)
    engine = Engine(store, config, load_hosts(HOSTS_TOML), {})
    engine.agent.CLOSE_GRACE_S = 0
    servers = web.make_servers(engine, config)
    for s in servers:
        threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    stopping = threading.Event()

    def ticks():
        while not stopping.wait(0.02):
            engine.agent.tick(time.time())

    ticker = threading.Thread(target=ticks, daemon=True)
    ticker.start()
    try:
        yield SimpleNamespace(engine=engine, store=store, fake=fake, sock=str(config.socket), base=base,
                              token_file=str(config.cli_token), config=config,
                              play=lambda *runs: make_fake_claude(fake.dir, list(runs)))
    finally:
        stopping.set()
        ticker.join()
        for s in servers:
            s.shutdown()
            s.server_close()
        engine.agent.close()
        engine.close()
        store.close()
        shutil.rmtree(base, ignore_errors=True)


def hk_popen(argv, srv):
    return subprocess.Popen([sys.executable, str(HK / "bin" / "hk"), "--socket", srv.sock, "--token-file", srv.token_file,
                             *argv], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            env=base_env())


def read_until(proc, word):
    """What `proc` printed, up to and including the first line holding `word`."""
    seen = []
    while True:
        line = proc.stdout.readline()
        assert line, "the output ended before %r: %r" % (word, seen)
        seen.append(line)
        if word in line:
            return seen


def case_of(out):
    """The case id `hk ask` prints first."""
    return int(re.match(r"case (\d+)", out).group(1))


def lines_of(srv, cid, kind):
    return [ln["text"] for ln in srv.store.lines(cid) if ln["kind"] == kind]


def start_prompt(srv, *runs, text="look at it"):
    """A turn that gets to a prompt, with `hk ask --no-wait`; (case id, the prompt's row)."""
    srv.play(*runs)
    code, out, err = run_hk(["ask", "--no-wait", text], srv)
    assert code == 0, err
    cid = case_of(out)
    return cid, wait_until(lambda: srv.store.open_prompts(cid))[0]


def control_responses(srv):
    return [line["response"]["response"] for line in srv.fake.stdin() if line.get("type") == "control_response"]


def idle(srv, cid):
    wait_until(lambda: srv.store.case(cid)["agent_state"] == "idle")


def test_ask_prints_the_conversation_until_the_turn_ends(cli_agent):
    cli_agent.play([{"text": "looking\nat it"}, {"tool": "Bash", "input": {"command": "ls /"}, "output": "bin\netc"},
                    {"text": "all fine"}, GOOD_END])
    code, out, err = run_hk(["ask", "is", "it", "ok?"], cli_agent)
    assert (code, err) == (0, "")
    lines = out.splitlines()
    cid = case_of(lines[0])
    assert lines[1:] == ["opened: ask", "you: is it ok?", "agent: started", "claude: looking", "    at it", "tool: Bash: ls /",
                         "    ▸ 2 lines of output (hk case %d --detail)" % cid, "claude: all fine"]


def test_ask_failure_line_exits_1(cli_agent):
    cli_agent.play([{"text": "trying"}, {"stderr": "it broke"}, {"exit": 1}])
    code, out, _ = run_hk(["ask", "try"], cli_agent)
    assert code == 1 and "claude: trying" in out and "it broke" in out


def test_ask_waits_for_the_new_turn_on_a_case_that_failed(cli_agent):
    cli_agent.play([{"exit": 1}], [{"text": "second try"}, GOOD_END])
    code, out, _ = run_hk(["ask", "try"], cli_agent)
    cid = case_of(out)
    assert code == 1 and cli_agent.store.case(cid)["agent_last"] == "failed"
    code, out, _ = run_hk(["ask", "--case", str(cid), "again"], cli_agent)
    assert code == 0 and out.splitlines()[1] == "you: again" and "claude: second try" in out
    assert "you: try" not in out    # only what is new


def test_ask_limited_exits_1_and_says_when(cli_agent):
    cli_agent.play([{"rate_limit": {"status": "rejected"}},
                    {"result": "success", "text": "You've hit your limit", "is_error": True}])
    code, out, _ = run_hk(["ask", "try"], cli_agent)
    cid = case_of(out)
    assert code == 1 and cli_agent.store.case(cid)["agent_state"] == "limited"
    assert out.splitlines()[-1].startswith("out of limit, tries again at ")


def test_ask_no_wait_returns_at_once(cli_agent):
    release = cli_agent.base / "release"
    # the word typed during the turn waits for its result and gets a turn of its own (r21 of 2026-11-16): the second
    # wait_user and result are that turn. Without them the fake would never start it, housekeepd would send it again in
    # a second spawn the script has no run for, and the case would end failed
    cli_agent.play([{"wait_file": str(release)}, GOOD_END, {"wait_user": True}, GOOD_END])
    code, out, _ = run_hk(["ask", "--no-wait", "go"], cli_agent)
    cid = case_of(out)
    assert code == 0 and cli_agent.store.case(cid)["agent_state"] != "idle" and "you:" not in out
    code, out, _ = run_hk(["ask", "--no-wait", "--json", "--case", str(cid), "more"], cli_agent)
    assert (code, json.loads(out)) == (0, {"case": cid})
    release.write_text("")
    idle(cli_agent, cid)
    assert cli_agent.store.case(cid)["agent_last"] == "ok" and len(cli_agent.fake.spawns()) == 1


def test_ask_look_needs_a_case(srv):
    code, out, err = run_hk(["ask", "--look"], srv)
    assert (code, out) == (2, "") and "--case" in err and srv.engine.calls == []


def test_ask_look_starts_with_no_words(cli_agent):
    cli_agent.play([{"text": "first"}, GOOD_END], [{"text": "I looked"}, GOOD_END])
    code, out, _ = run_hk(["ask", "hello"], cli_agent)
    cid = case_of(out)
    code, out, _ = run_hk(["ask", "--case", str(cid), "--look"], cli_agent)
    assert code == 0 and "claude: I looked" in out and "you:" not in out


@pytest.mark.parametrize("argv", [["ask"], ["ask", "   "], ["ask", "--case", "x", "hi"], ["ask", "--case", "1", "  "],
                                  ["ask", "--bogus", "hi"]])
def test_ask_wrong_command_lines(srv, argv):
    code, out, err = run_hk(argv, srv)
    assert (code, out) == (2, "") and "Usage: hk ask" in err and srv.engine.calls == []


def test_ask_over_the_limit_is_refused_before_it_is_sent(srv):
    code, _, err = run_hk(["ask", "-"], srv, input="x" * (2 << 20))
    assert code == 2 and "at most 16384 bytes" in err and srv.engine.calls == []


def test_ask_reads_stdin_for_a_lone_dash(cli_agent):
    cli_agent.play([GOOD_END])
    code, out, _ = run_hk(["ask", "-"], cli_agent, input="line one\nline two\n")
    assert code == 0 and "you: line one\n    line two\n" in out


def test_ask_text_is_never_a_case_or_a_verb(cli_agent):
    cli_agent.play([GOOD_END], [GOOD_END], [GOOD_END])
    first = case_of(run_hk(["ask", "open one"], cli_agent)[1])
    code, out, _ = run_hk(["ask", str(first), "disks", "look", "slow"], cli_agent)
    second = case_of(out)
    assert code == 0 and second != first and lines_of(cli_agent, second, "you") == ["%d disks look slow" % first]
    code, out, _ = run_hk(["ask", "stop", "nginx"], cli_agent)
    third = case_of(out)
    assert code == 0 and third not in (first, second) and lines_of(cli_agent, third, "you") == ["stop nginx"]


@pytest.mark.parametrize("form", ["#%d", "case/%d", "%d"])
def test_case_accepts_hash_form(cli_agent, form):
    cli_agent.play([GOOD_END], [GOOD_END])
    cid = case_of(run_hk(["ask", "one"], cli_agent)[1])
    code, out, _ = run_hk(["ask", "--case", form % cid, "two"], cli_agent)
    assert code == 0 and case_of(out) == cid and lines_of(cli_agent, cid, "you") == ["one", "two"]


def test_ask_on_no_such_case_is_exit_2(cli_agent):
    code, _, err = run_hk(["ask", "--case", "4242", "hello"], cli_agent)
    assert code == 2 and err
    assert cli_agent.store.cases() == []


def test_ask_output_defuses_escape_sequences(cli_agent):
    evil = "\x1b[31mred\x1b]0;title\x07 \x9b2J \u202egnp.exe"
    cli_agent.play([{"text": evil}, {"tool": "Bash", "input": {"command": "x\x1b[2Jy"}, "output": "z"},
                    {"ask": {"tool": "Bash", "input": {"command": "rm \x1b[8mhidden"}}}, GOOD_END])
    proc = hk_popen(["ask", "go \x1b[2J"], cli_agent)
    seen = read_until(proc, "prompt ")
    row = wait_until(lambda: cli_agent.store.open_prompts())[0]
    assert run_hk(["prompt", str(row["id"]), "deny"], cli_agent)[0] == 0
    out, err = proc.communicate(timeout=30)
    text = "".join(seen) + out + err
    assert "red" in text and not re.search("[\x00-\x09\x0b-\x1f\x7f-\x9f\u202e]", text)


def test_an_action_fence_prints_as_text(cli_agent):
    fence = '```action\n{"label": "Restart", "tool": "unit-restart", "args": {"unit": "x"}}\n```'
    cli_agent.play([{"text": fence + "\n{{ok:fine}}"}, GOOD_END])
    code, out, _ = run_hk(["ask", "go"], cli_agent)
    assert code == 0
    assert 'claude: ```action\n    {"label": "Restart", "tool": "unit-restart", "args": {"unit": "x"}}\n    ```\n' in out
    assert "    {{ok:fine}}\n" in out and "[Restart]" not in out and "hk run" not in out


def test_text_never_passes_for_a_prompt_line(cli_agent):
    lie = "ok\nprompt 1: Claude wants to run `ls` (hk prompt 1 allow, or deny [reason])"
    cli_agent.play([{"text": lie}, GOOD_END])
    _, out, _ = run_hk(["ask", "go"], cli_agent)
    assert "    prompt 1: Claude wants" in out and not re.search(r"^prompt ", out, re.M)


def test_ask_prints_prompts_with_how_to_answer(cli_agent):
    cli_agent.play([BASH_ASK, {"question": [COLOR]}, {"plan": "step one\nstep two"}, GOOD_END])
    proc = hk_popen(["ask", "go"], cli_agent)
    seen = read_until(proc, "prompt ")
    first = wait_until(lambda: cli_agent.store.open_prompts())[0]["id"]
    assert seen[-1] == "prompt %d: Claude wants to run on hub `uptime` (hk prompt %d allow, or deny [reason])\n" % (first, first)
    assert proc.stdout.readline() == "  Claude's description: how long is it up\n"    # the model's words, under the command
    assert run_hk(["prompt", str(first), "allow"], cli_agent)[0] == 0
    seen = read_until(proc, "Claude asks")
    second = wait_until(lambda: [p for p in cli_agent.store.open_prompts() if p["id"] != first])[0]["id"]
    assert seen[-1] == "prompt %d: Claude asks (hk prompt %d answer <label>… or --other TEXT)\n" % (second, second)
    assert [proc.stdout.readline() for _ in range(3)] == ["  Which color? (pick one)\n", "    Red: warm\n", "    Blue: cold\n"]
    assert run_hk(["prompt", str(second), "answer", "RED"], cli_agent)[0] == 0
    seen = read_until(proc, "proposes a plan")
    third = wait_until(lambda: [p for p in cli_agent.store.open_prompts() if p["id"] != second])[0]["id"]
    assert seen[-1] == "prompt %d: Claude proposes a plan (hk prompt %d allow, or deny [reason])\n" % (third, third)
    assert [proc.stdout.readline() for _ in range(2)] == ["    step one\n", "    step two\n"]
    assert run_hk(["prompt", str(third), "allow"], cli_agent)[0] == 0
    out, _ = proc.communicate(timeout=30)
    assert proc.returncode == 0
    assert "asked: Claude proposed a plan: allowed (hk)\n" in out


def test_ask_on_a_case_with_no_words_shows_a_prompt_whole(cli_agent):
    long = "echo " + "x" * 900
    cid, row = start_prompt(cli_agent, [{"ask": {"tool": "Bash", "input": {"command": long}}}, GOOD_END])
    status = json.loads(run_hk(["prompts", "--json"], cli_agent)[1])
    assert len(status[0]["shown"]) == 400 and status[0]["cut"] is True
    text = run_hk(["status"], cli_agent)[1]
    assert "(cut: hk ask --case %d shows it whole)" % cid in text and "allow, or" not in text
    code, out, _ = run_hk(["ask", "--case", str(cid), "--no-wait"], cli_agent)    # what those words promise
    assert code == 0 and long in out and "(hk prompt %d allow, or deny [reason])" % row["id"] in out
    assert out.count("you: look at it") == 1    # the conversation from its start, nothing typed
    assert lines_of(cli_agent, cid, "you") == ["look at it"]
    assert run_hk(["prompt", str(row["id"]), "deny"], cli_agent)[0] == 0
    idle(cli_agent, cid)
    code, out, _ = run_hk(["ask", "--case", "#%d" % cid], cli_agent)    # following a turn already over: its exit
    assert code == 0 and "asked: Claude asked to run" in out and "\nprompt " not in out


def test_ask_json_is_one_event_per_line(cli_agent):
    cid, row = start_prompt(cli_agent, [BASH_ASK, {"text": "ran it"}, GOOD_END])
    proc = hk_popen(["ask", "--json", "--case", str(cid)], cli_agent)
    seen = read_until(proc, '"prompt"')
    assert run_hk(["prompt", str(row["id"]), "allow"], cli_agent)[0] == 0
    out, _ = proc.communicate(timeout=30)
    events = [json.loads(line) for line in "".join(seen).splitlines() + out.splitlines()]
    assert proc.returncode == 0 and events[0] == {"case": cid}
    assert [e["prompt"]["id"] for e in events if "prompt" in e] == [row["id"]]
    assert "ran it" in [e["line"]["text"] for e in events if "line" in e]
    assert events[-1]["done"]["last"] == "ok" and events[-1]["done"]["state"] == "idle"


def test_redacted_only_and_says_when_it_differs(cli_agent):
    command = "curl -H 'x: %s' http://web1/" % SECRET_TOKEN
    cli_agent.play([{"text": "using %s" % SECRET_TOKEN}, {"ask": {"tool": "Bash", "input": {"command": command}}},
                    {"tool": "Bash", "input": {"command": command}, "output": SECRET_TOKEN}, GOOD_END])
    proc = hk_popen(["ask", "try %s" % SECRET_TOKEN], cli_agent)
    seen = "".join(read_until(proc, ALLOW_WHY))
    row = wait_until(lambda: cli_agent.store.open_prompts())[0]
    cid = row["case_id"]
    outs = [seen, run_hk(["ask", "--case", str(cid), "--no-wait", "--json"], cli_agent)[1],
            run_hk(["prompts", "--json"], cli_agent)[1], run_hk(["prompts"], cli_agent)[1],
            run_hk(["status"], cli_agent)[1], run_hk(["status", "--json"], cli_agent)[1], run_hk([], cli_agent)[1]]
    for text in (seen, outs[3], outs[4]):    # nobody allows what they can't read: the way to deny, and the server's why
        assert "(hk prompt %d deny [reason])" % row["id"] in text and ALLOW_WHY in text
        assert "allow, or" not in text
    code, out, err = run_hk(["prompt", str(row["id"]), "allow"], cli_agent)    # typed: refused at the source too
    assert (code, out) == (2, "") and ALLOW_WHY in err
    assert run_hk(["prompt", str(row["id"]), "deny"], cli_agent)[0] == 0
    out, err = proc.communicate(timeout=30)
    outs += [out, err, run_hk(["case", str(cid), "--detail", "--json"], cli_agent)[1]]
    assert proc.returncode == 0
    for text in outs:
        assert SECRET_TOKEN not in text
    assert '"raw"' not in outs[1] and '"raw"' not in outs[2] and '"allow_why"' in outs[2]


def test_prompt_allow_deny_answer(cli_agent):
    cid, row = start_prompt(cli_agent, [BASH_ASK, BASH_ASK, {"question": [COLOR, EXTRAS]}, GOOD_END])
    assert run_hk(["prompt", str(row["id"]), "allow"], cli_agent)[:2] == (0, "prompt %d: allowed\n" % row["id"])
    second = wait_until(lambda: [p for p in cli_agent.store.open_prompts(cid) if p["id"] != row["id"]])[0]
    code, out, _ = run_hk(["prompt", "deny", "#%d" % second["id"], "not", "that", "one"], cli_agent)    # either order
    assert (code, out) == (0, "prompt %d: denied\n" % second["id"])
    third = wait_until(lambda: [p for p in cli_agent.store.open_prompts(cid) if p["id"] != second["id"]])[0]
    code, out, _ = run_hk(["prompt", str(third["id"]), "ANSWER", "blue", "wax", "TRIM", "--json"], cli_agent)
    assert (code, json.loads(out)) == (0, {"ok": True})
    idle(cli_agent, cid)
    answers = control_responses(cli_agent)
    assert answers[0]["behavior"] == "allow" and answers[0]["updatedInput"] == {"command": "uptime"}
    assert answers[1] == {"behavior": "deny", "message": "not that one"}
    assert answers[2]["updatedInput"]["answers"] == {"Which color?": "Blue", "Which extras?": "Wax, Trim"}


def test_a_voided_prompt_answers_exit_2_with_the_reason(cli_agent):
    cid, row = start_prompt(cli_agent, [BASH_ASK, GOOD_END])
    assert run_hk(["stop", str(cid)], cli_agent)[0] == 0
    wait_until(lambda: cli_agent.store.prompt(row["id"])["state"] != "open")
    idle(cli_agent, cid)
    for argv in (["allow"], ["deny", "no"], ["answer", "x"]):
        code, out, err = run_hk(["prompt", str(row["id"]), *argv], cli_agent)
        assert (code, out) == (2, "") and "waiting" in err, argv
    assert control_responses(cli_agent) == [] or all(r.get("behavior") != "allow" for r in control_responses(cli_agent))
    assert run_hk(["prompts"], cli_agent)[:2] == (0, "no prompt is waiting\n")


@pytest.mark.parametrize("words", [["what", "is", "--case", "2", "for"], ["why", "does", "rsync", "-a", "fail"],
                                   ["what", "does", "--no-wait", "do"], ["is", "--json", "on"]])
def test_ask_options_end_at_the_first_word(cli_agent, words):
    cli_agent.play([GOOD_END])
    code, out, err = run_hk(["ask", *words], cli_agent)
    assert code == 0, err
    assert lines_of(cli_agent, case_of(out), "you") == [" ".join(words)]
    assert "done" not in out    # --json inside the words did not switch to JSON
    assert out.count("agent: ") >= 1 or "claude: " in out or "you: " in out    # and --no-wait inside did not skip the wait


def test_ask_options_before_the_words_still_work_and_a_stray_dash_word_first_is_exit_2(cli_agent):
    cli_agent.play([GOOD_END], [GOOD_END])
    code, out, _ = run_hk(["ask", "--no-wait", "--json", "go", "on"], cli_agent)
    assert code == 0 and json.loads(out)["case"]
    code, _, err = run_hk(["ask", "-a", "fail"], cli_agent)
    assert code == 2 and "unknown option: -a" in err and "--" in err
    code, out, _ = run_hk(["ask", "--", "-a", "fail"], cli_agent)
    assert code == 0 and lines_of(cli_agent, case_of(out), "you") == ["-a fail"]


def test_a_deny_reason_may_hold_dash_words_and_options_go_before_it(cli_agent):
    cid, row = start_prompt(cli_agent, [BASH_ASK, BASH_ASK, GOOD_END])
    code, out, _ = run_hk(["prompt", str(row["id"]), "deny", "use", "--dry-run", "first"], cli_agent)
    assert (code, out) == (0, "prompt %d: denied\n" % row["id"])
    second = wait_until(lambda: [p for p in cli_agent.store.open_prompts(cid) if p["id"] != row["id"]])[0]
    code, out, _ = run_hk(["prompt", str(second["id"]), "deny", "--json", "is", "-x", "wrong"], cli_agent)
    assert code == 0 and json.loads(out) == {"ok": True}
    idle(cli_agent, cid)
    assert [r.get("message") for r in control_responses(cli_agent)] == ["use --dry-run first", "is -x wrong"]


def test_a_deny_reason_may_say_socket(cli_agent):
    cid, row = start_prompt(cli_agent, [BASH_ASK, GOOD_END])
    code, out, _ = run_hk(["prompt", str(row["id"]), "deny", "do", "not", "--socket", "that"], cli_agent)
    assert (code, out) == (0, "prompt %d: denied\n" % row["id"])
    idle(cli_agent, cid)
    assert [r.get("message") for r in control_responses(cli_agent)] == ["do not --socket that"]


def test_prompts_json_follows_split_options(cli_agent):
    assert run_hk(["prompts", "--json=no"], cli_agent)[:2] == (0, "no prompt is waiting\n")
    assert run_hk(["prompts", "--JSON"], cli_agent)[:2] == (0, "[]\n")


def test_bytes_that_are_not_utf8_are_replaced_not_a_traceback(srv, book, monkeypatch):
    class Stdin:
        buffer = io.BytesIO(b"log \xff line\n")
    monkeypatch.setattr(cli.sys, "stdin", Stdin)
    assert cli._stdin_text() == "log \ufffd line"
    code, out, err = run_hk(["tell", "bad \udcff byte"], srv)    # an argument that is not UTF-8 (as the shell passes it)
    assert code == 0 and "Traceback" not in err
    assert book.case(int(re.match(r"case (\d+):", out).group(1)))["evidence"] == "bad \ufffd byte"


def test_prompt_allow_says_a_reason_goes_nowhere(cli_agent):
    cid, row = start_prompt(cli_agent, [BASH_ASK, GOOD_END])
    code, out, err = run_hk(["prompt", str(row["id"]), "allow", "be", "careful"], cli_agent)
    assert (code, out) == (0, "prompt %d: allowed\n" % row["id"]) and "reason" in err
    idle(cli_agent, cid)


def test_prompt_answer_on_a_command_allows_nothing(cli_agent):
    cid, row = start_prompt(cli_agent, [BASH_ASK, GOOD_END])
    for argv in (["answer", "yes"], ["answer", "--other", "yes"], ["answer"]):
        code, _, err = run_hk(["prompt", str(row["id"]), *argv], cli_agent)
        assert code == 2 and "not a question" in err
    assert control_responses(cli_agent) == [] and cli_agent.store.prompt(row["id"])["state"] == "open"
    assert run_hk(["prompt", str(row["id"]), "deny"], cli_agent)[0] == 0
    idle(cli_agent, cid)


def test_prompt_allow_on_a_question_is_refused(cli_agent):
    cid, row = start_prompt(cli_agent, [{"question": [COLOR]}, GOOD_END])
    code, _, err = run_hk(["prompt", str(row["id"]), "allow"], cli_agent)
    assert code == 2 and err and cli_agent.store.prompt(row["id"])["state"] == "open"
    assert run_hk(["prompt", str(row["id"]), "deny"], cli_agent)[0] == 0
    idle(cli_agent, cid)


def test_prompt_label_nowhere_is_exit_2(cli_agent):
    cid, row = start_prompt(cli_agent, [{"question": [COLOR]}, GOOD_END])
    for labels in (["green"], [], ["red", "blue"]):
        code, _, err = run_hk(["prompt", str(row["id"]), "answer", *labels], cli_agent)
        assert code == 2 and err
    code, _, err = run_hk(["prompt", str(row["id"]), "answer", "green"], cli_agent)
    assert "no question left takes green; use --other TEXT for your own words" in err    # the way out is in the message
    assert control_responses(cli_agent) == [] and cli_agent.store.prompt(row["id"])["state"] == "open"
    assert run_hk(["prompt", str(row["id"]), "deny"], cli_agent)[0] == 0
    idle(cli_agent, cid)


def test_prompt_answer_other_sends_free_text(cli_agent):
    cid, row = start_prompt(cli_agent, [{"question": [SIZE, COLOR]}, GOOD_END])
    for argv in (["--other", ""], ["--other=  "], ["big", "--other", "a", "--other", "b"], ["--other"]):
        code, _, err = run_hk(["prompt", str(row["id"]), "answer", *argv], cli_agent)
        assert code == 2 and err, argv
    assert cli_agent.store.prompt(row["id"])["state"] == "open"
    code, _, _ = run_hk(["prompt", str(row["id"]), "answer", "big", "--other", "a teal one"], cli_agent)
    assert code == 0
    idle(cli_agent, cid)
    assert control_responses(cli_agent)[0]["updatedInput"]["answers"] == {"Which size?": "Big", "Which color?": "a teal one"}


def test_answers_from_labels():
    assert cli.answers_from_labels([COLOR], ["RED"]) == {"Which color?": ["Red"]}
    assert cli.answers_from_labels([SIZE, COLOR], ["red", "BLUE"]) == {"Which size?": ["Red"], "Which color?": ["Blue"]}
    # a label two questions offer: a single choice already answered takes no second one, so yes/no twice can be answered
    assert cli.answers_from_labels([SIZE, COLOR], ["red", "red"]) == {"Which size?": ["Red"], "Which color?": ["Red"]}
    assert cli.answers_from_labels([EXTRAS, COLOR], ["trim", "wax", "red"]) == {"Which extras?": ["Trim", "Wax"],
                                                                                "Which color?": ["Red"]}
    assert cli.answers_from_labels([COLOR, SIZE], [], ["a", "b"]) == {"Which color?": {"text": "a"}, "Which size?": {"text": "b"}}
    assert cli.answers_from_labels([COLOR, SIZE], ["big"], ["a"]) == {"Which color?": {"text": "a"}, "Which size?": ["Big"]}
    assert list(cli.answers_from_labels([COLOR, SIZE], ["big"], ["a"])) == ["Which color?", "Which size?"]


def test_answers_from_labels_takes_a_label_as_drawn_and_sends_it_as_stored():
    # as the server sends a label with a bidi override in it (agent._questions_view): drawn as `shown`, named as `label`
    odd = {"question": "Which\u202e?", "shown": "Which\\u202e?", "multiSelect": True,
           "options": [{"label": "Re\u202ed", "shown": "Re\\u202ed"}, {"label": "B\u202e", "shown": "B\\u202e"},
                       {"label": "B\\u202e", "shown": "B\\u202e"}]}
    assert cli.answers_from_labels([odd], ["re\\u202ed"]) == {"Which\u202e?": ["Re\u202ed"]}    # copied from the screen
    assert cli.answers_from_labels([odd], ["Re\u202ed"]) == {"Which\u202e?": ["Re\u202ed"]}    # as Claude wrote it
    # a word that is one label as typed and another's drawn form is the one it is as typed
    assert cli.answers_from_labels([odd], ["B\\u202e"]) == {"Which\u202e?": ["B\\u202e"]}
    with pytest.raises(cli.Fail) as e:
        cli.answers_from_labels([odd], [], ())
    assert e.value.message == "no answer for: Which\\u202e?"    # the question as hk drew it


def test_answers_from_labels_takes_options_drawn_alike_one_word_each():
    # two options of a multiple choice that hk draws alike: one whose label is the escape's own text, one with the
    # override itself (the server sends `shown` for both); each word typed as drawn takes the next option not taken yet
    drawn, rlo = chr(92) + "u202e", chr(0x202E)
    alike = {"question": "Which?", "shown": "Which?", "multiSelect": True,
             "options": [{"label": "B" + drawn, "shown": "B" + drawn}, {"label": "B" + rlo, "shown": "B" + drawn}]}
    assert cli.answers_from_labels([alike], ["B" + drawn, "B" + drawn]) == {"Which?": ["B" + drawn, "B" + rlo]}
    assert cli.answers_from_labels([alike], ["b" + drawn, "B" + rlo]) == {"Which?": ["B" + drawn, "B" + rlo]}
    with pytest.raises(cli.Fail) as e:    # the third word has no option left
        cli.answers_from_labels([alike], ["B" + drawn] * 3)
    assert e.value.code == 2 and "no question left takes B" in e.value.message


def test_answers_from_labels_takes_a_label_as_stored_in_a_later_question_before_as_drawn_in_an_earlier_one():
    # the first question's option is drawn like the word typed; the second's label is that word as stored: stored wins
    # across every question, and the first question gets the free text
    drawn, rlo = chr(92) + "u202e", chr(0x202E)
    first = {"question": "First?", "shown": "First?", "multiSelect": False, "options": [{"label": "B" + rlo, "shown": "B" + drawn}]}
    second = {"question": "Second?", "shown": "Second?", "multiSelect": False,
              "options": [{"label": "B" + drawn, "shown": "B" + drawn}]}
    assert cli.answers_from_labels([first, second], ["B" + drawn], ["free"]) == {"First?": {"text": "free"},
                                                                               "Second?": ["B" + drawn]}


@pytest.mark.parametrize("labels,others", [(["green"], ()), ([], ()), (["red", "blue"], ()), (["red"], ("too",)),
                                           ([], ("",)), ([], ("  ",)), ([], ("a", "b"))])
def test_answers_from_labels_refuses(labels, others):
    with pytest.raises(cli.Fail) as e:
        cli.answers_from_labels([COLOR], labels, others)
    assert e.value.code == 2


def test_hk_shows_a_questions_bidi_characters_as_escapes_and_takes_its_label_as_drawn_or_as_stored(cli_agent):
    odd, shown = "\u202e\u2028\U000e0041", "\\u202e\\u2028\\U000e0041"    # a bidi override, a separator, a tag

    def question(words):
        return {"question": words + odd, "header": "", "multiSelect": False,
                "options": [{"label": "Red" + odd, "description": "warm" + odd}, {"label": "Blue", "description": ""}]}
    cid, row = start_prompt(cli_agent, [{"question": [question("Which color"), question("Which size")]}, GOOD_END])
    code, out, _ = run_hk(["prompts"], cli_agent)
    assert code == 0 and "\n  Which color%s (pick one)\n    Red%s: warm%s\n    Blue\n" % (shown, shown, shown) in out
    # one label copied from the screen, one as Claude wrote it: each names its option, and Claude gets its own words
    assert run_hk(["prompt", str(row["id"]), "answer", "red" + shown, "Red" + odd], cli_agent)[0] == 0
    idle(cli_agent, cid)
    assert control_responses(cli_agent)[0]["updatedInput"]["answers"] == {"Which color" + odd: "Red" + odd,
                                                                          "Which size" + odd: "Red" + odd}


def test_stale_prompt_is_exit_2(cli_agent):
    cid, row = start_prompt(cli_agent, [BASH_ASK, GOOD_END])
    assert run_hk(["prompt", str(row["id"]), "allow"], cli_agent)[0] == 0
    idle(cli_agent, cid)
    for argv in (["allow"], ["deny", "no"], ["answer", "x"]):
        code, _, err = run_hk(["prompt", str(row["id"]), *argv], cli_agent)
        assert code == 2 and "waiting" in err, argv
    assert run_hk(["prompt", "4242", "allow"], cli_agent)[0] == 2


@pytest.mark.parametrize("argv", [["prompt", "7"], ["prompt", "allow"], ["prompt", "x", "allow"], ["prompt", "7", "maybe"],
                                  ["prompt", "7", "allow", "--other", "x"], ["prompt", "7", "deny", "--bogus"]])
def test_prompt_wrong_command_lines(srv, argv):
    code, out, err = run_hk(argv, srv)
    assert (code, out) == (2, "") and "Usage: hk prompt" in err and srv.engine.calls == []


def test_prompts_lists_what_waits(cli_agent):
    assert run_hk(["prompts"], cli_agent)[:2] == (0, "no prompt is waiting\n")
    assert run_hk(["prompt"], cli_agent)[:2] == (0, "no prompt is waiting\n")
    assert run_hk(["prompts", "--json"], cli_agent)[:2] == (0, "[]\n")
    cid, row = start_prompt(cli_agent, [BASH_ASK, GOOD_END])
    code, out, _ = run_hk(["prompts"], cli_agent)
    assert code == 0 and out.startswith("prompt %d: Claude wants to run on hub `uptime` " % row["id"])
    assert run_hk(["prompt", str(row["id"]), "deny"], cli_agent)[0] == 0
    idle(cli_agent, cid)


def test_every_listing_of_a_prompt_says_why_claude_code_asked(cli_agent):
    why = "  Why Claude Code asked: Path is outside allowed working directories; source: workingDir\n"
    ask = {"ask": {**BASH_ASK["ask"], "decision_reason": "Path is outside allowed working directories",
                   "decision_reason_type": "workingDir"}}
    cid, row = start_prompt(cli_agent, [ask, GOOD_END])
    for argv in (["prompts"], ["ask", "--case", str(cid), "--no-wait"], ["status"]):    # status: exit 1, it needs you
        assert why in run_hk(argv, cli_agent)[1], argv
    out = run_hk([], cli_agent)[1]    # the dashboard: one line each, cut to the terminal's 80 columns
    assert "\n" + why[:79] + "\u2026\n" in out
    assert run_hk(["prompt", str(row["id"]), "deny"], cli_agent)[0] == 0
    idle(cli_agent, cid)


def test_stop(cli_agent):
    cli_agent.play([{"tool": "Bash", "input": {"command": "sleep 30"}, "seconds": 30}, GOOD_END])
    proc = hk_popen(["ask", "go"], cli_agent)
    cid = case_of(proc.stdout.readline())
    wait_until(lambda: cli_agent.store.case(cid)["agent_state"] == "running")
    code, out, _ = run_hk(["stop", "#%d" % cid], cli_agent)
    assert (code, out) == (0, "case %d: stop sent\n" % cid)
    out, _ = proc.communicate(timeout=30)
    assert proc.returncode == 1 and "agent: stopped\n" in out
    assert cli_agent.store.case(cid)["agent_last"] == "stopped"
    assert run_hk(["stop", str(cid)], cli_agent)[0] == 0    # nothing going on: nothing to do


@pytest.mark.parametrize("argv", [["stop"], ["stop", "x"], ["stop", "1", "2"]])
def test_stop_wrong_command_lines(srv, argv):
    code, out, err = run_hk(argv, srv)
    assert (code, out) == (2, "") and "Usage: hk stop" in err and srv.engine.calls == []


def test_stop_on_no_such_case_is_exit_2(cli_agent):
    assert run_hk(["stop", "4242"], cli_agent)[0] == 2


def test_ctrl_c_leaves_the_turn_running(cli_agent):
    release = cli_agent.base / "release"
    cli_agent.play([{"wait_file": str(release)}, GOOD_END])
    proc = hk_popen(["ask", "go"], cli_agent)
    cid = case_of(proc.stdout.readline())
    proc.send_signal(signal.SIGINT)
    out, err = proc.communicate(timeout=30)
    assert proc.returncode == 130 and err == "hk: case %d goes on: hk ask --case %d follows it, hk stop %d ends it\n" % (cid, cid, cid)
    assert cli_agent.store.case(cid)["agent_state"] in ("running", "queued")
    release.write_text("")
    idle(cli_agent, cid)
    assert cli_agent.store.case(cid)["agent_last"] == "ok"


# -- Ctrl-C ends the process where it is --------------------------------------------------------------------------------

def has_socket_fd(pid):
    """Whether the process holds a socket now. An fd can close between the listing and the read of its link (hk is
    importing, opening and closing files): that fd is not a socket, and the next look finds the answer."""
    try:
        names = os.listdir("/proc/%d/fd" % pid)
    except FileNotFoundError:
        return False
    for n in names:
        try:
            if os.readlink("/proc/%d/fd/%s" % (pid, n)).startswith("socket:"):
                return True
        except FileNotFoundError:
            pass
    return False


def test_has_socket_fd_tolerates_an_fd_that_closes_between_the_listing_and_the_read(monkeypatch):
    monkeypatch.setattr(os, "listdir", lambda path: ["999999", "998"])    # neither is open: readlink raises
    assert has_socket_fd(os.getpid()) is False
    a, b = socket.socketpair()
    try:
        monkeypatch.setattr(os, "listdir", lambda path: ["999999", str(a.fileno())])
        assert has_socket_fd(os.getpid()) is True
    finally:
        a.close()
        b.close()


def test_ctrl_c_while_connecting_to_a_daemon_that_never_accepts_ends_at_once(tmp_path):
    """`hk run` waits for ever for a daemon that has stopped accepting; Ctrl-C ends that wait, as it ends every other."""
    path = str(tmp_path / "s")
    (tmp_path / "t").write_text("token\n")
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(path)
    srv.listen(1)
    queued = []
    try:
        while True:    # fill the accept queue: the next connect() blocks
            c = socket.socket(socket.AF_UNIX)
            c.setblocking(False)
            queued.append(c)
            try:
                c.connect(path)
            except BlockingIOError:
                break
        p = subprocess.Popen([sys.executable, str(HK / "bin" / "hk"), "--socket", path, "--token-file", str(tmp_path / "t"),
                              "run", "somewhere"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, env=base_env())
        try:
            wait_until(lambda: has_socket_fd(p.pid))    # past the start, at the connect
            p.send_signal(signal.SIGINT)
            out, err = p.communicate(timeout=10)
        finally:
            p.kill()
            p.wait()
    finally:
        for c in queued:
            c.close()
        srv.close()
    assert (p.returncode, out, err) == (130, "", "")


PTY_DEADLINE = 20    # seconds a test waits on a pty: tty_run_cmd's own default, far above a first frame (well under
                     # a second); a watch that never draws fails at it with what it had read, and doesn't hang the suite


def pty_read(master, until, deadline=PTY_DEADLINE):
    """What a pty gives, read until `until(data)` holds, the pty ends or the deadline passes; (data, until(data))."""
    data, end = b"", time.time() + deadline
    while not until(data) and time.time() < end:
        r, _, _ = select.select([master], [], [], 0.2)
        if r:
            try:
                chunk = os.read(master, 65536)
            except OSError:    # the pty reports its end this way once the child is gone
                break
            if not chunk:
                break
            data += chunk
    return data, until(data)


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_a_refreshing_dashboard_ends_with_the_terminal_as_it_was(srv, sig):
    """Ctrl-C (os._exit from the handler) and SIGTERM (sys.exit, the finally) both put the cursor and autowrap back."""
    master, slave = pty.openpty()
    p = subprocess.Popen([sys.executable, str(HK / "bin" / "hk"), "--socket", srv.sock, "--token-file", srv.token_file,
                          "-n", "0.1"], stdin=slave, stdout=slave, stderr=slave, env=base_env({"COLUMNS": "100"}),
                         close_fds=True)
    os.close(slave)
    try:
        data, drawn = pty_read(master, lambda d: b"2 things need you" in d)    # drawn once, cursor hidden, autowrap off
        assert drawn, data
        p.send_signal(sig)
        assert p.wait(timeout=10) == 0
        rest, _ = pty_read(master, lambda d: False, deadline=2)    # until the pty ends
        data += rest
    finally:
        p.kill()
        p.wait()
        os.close(master)
    assert data.startswith(b"\x1b[?25l\x1b[?7l") and data.endswith(b"\x1b[?7h\x1b[?25h") and b"Traceback" not in data
    assert data.count(b"\x1b[?7l") == 1 and data.count(b"\x1b[?7h") == 1    # off once, on once


# What a shell does for a job: the driver is a session leader owning the pty as its terminal, and hk runs in a process
# group of its own that is the terminal's foreground one. Only then does the tty driver send Ctrl-Z as a SIGTSTP that
# stops the group (a group whose parent is outside the session is orphaned, and the kernel drops its SIGTSTP).
JOB_DRIVER = r"""
import fcntl, json, os, pty, select, signal, struct, subprocess, sys, termios, time
argv, env, wait = json.loads(sys.argv[1])
end = time.time() + wait    # one deadline for the whole run: a step that never happens is False or "timeout", no hang
ON, OFF, FRAME = b"\x1b[?25l\x1b[?7l", b"\x1b[?7h\x1b[?25h", b"\x1b[H\x1b[2J"
signal.signal(signal.SIGTTOU, signal.SIG_IGN)    # as a shell does: it takes the terminal back from a job
master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
p = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True, preexec_fn=os.setpgrp)
os.tcsetpgrp(slave, p.pid)
data = b""

def read_some(secs=0.1):
    global data
    if select.select([master], [], [], secs)[0]:
        try:
            data += os.read(master, 65536)
        except OSError:
            pass

def until(test):
    while not test() and time.time() < end:
        read_some()
    return test()

def child_state():
    while time.time() < end:
        pid, status = os.waitpid(p.pid, os.WUNTRACED | os.WNOHANG)
        if pid:
            return "stopped" if os.WIFSTOPPED(status) else "exited %d" % os.waitstatus_to_exitcode(status)
        read_some()
    return "timeout"

def drain():
    read_some(0.3)
    read_some(0)

res = {"drawn": until(lambda: b"2 things need you" in data)}
os.write(master, b"\x1a")    # Ctrl-Z
res["after_ctrl_z"] = child_state()
drain()
res["off_when_stopped"] = data.endswith(OFF)
os.tcsetpgrp(slave, os.getpgrp())    # the shell takes the terminal back, then `fg` gives it to the job again
mark = len(data)
os.tcsetpgrp(slave, p.pid)
os.killpg(p.pid, signal.SIGCONT)
until(lambda: data[mark:].count(FRAME) >= 2)
res["frames_after_fg"] = data[mark:].count(FRAME)
res["rearmed_after_fg"] = ON in data[mark:]
res["off_after_fg"] = OFF in data[mark:]
os.write(master, b"\x03")    # Ctrl-C
res["after_ctrl_c"] = child_state()
drain()
res["ends_with_off"] = data.endswith(OFF)
res["on_count"], res["off_count"] = data.count(ON), data.count(OFF)
try:
    os.killpg(p.pid, signal.SIGKILL)
except OSError:
    pass
print(json.dumps(res))
"""


def test_ctrl_z_puts_the_terminal_back_and_fg_takes_it_away_again(srv):
    wait = PTY_DEADLINE
    argv = [sys.executable, str(HK / "bin" / "hk"), "--socket", srv.sock, "--token-file", srv.token_file, "-n", "0.1"]
    done = subprocess.run([sys.executable, "-c", JOB_DRIVER, json.dumps([argv, base_env({"COLUMNS": "100"}), wait])],
                          capture_output=True, text=True, timeout=wait + 10, start_new_session=True)
    assert done.returncode == 0, done.stderr
    res = json.loads(done.stdout)
    assert res == {
        "drawn": True,
        "after_ctrl_z": "stopped", "off_when_stopped": True,    # the shell's prompt gets the cursor and autowrap
        "frames_after_fg": 2, "rearmed_after_fg": True, "off_after_fg": False,    # frames go on, with both taken again
        "after_ctrl_c": "exited 0", "ends_with_off": True,    # and Ctrl-C puts them back
        "on_count": 2, "off_count": 2}, res    # on at the start and at fg, off at Ctrl-Z and at Ctrl-C


def test_the_stop_handler_writes_the_codes_stops_and_takes_the_terminal_again(monkeypatch):
    """The order, without a terminal: the shell's codes, the default stop, then (after SIGCONT) the handler again and
    the watch's codes."""
    events = []
    monkeypatch.setattr(cli.os, "write", lambda fd, data: events.append(("write", fd, data)))
    monkeypatch.setattr(cli.os, "kill", lambda pid, sig: events.append(("kill", pid == os.getpid(), sig)))
    monkeypatch.setattr(cli.signal, "signal", lambda sig, h: events.append(("signal", sig, h)))
    cli._stop_with_the_terminal_back(signal.SIGTSTP, None)
    assert events == [("write", 1, cli.WATCH_OFF.encode()), ("signal", signal.SIGTSTP, signal.SIG_DFL),
                      ("kill", True, signal.SIGTSTP), ("signal", signal.SIGTSTP, cli._stop_with_the_terminal_back),
                      ("write", 1, cli.WATCH_ON.encode())]


class ScriptedClient:
    """The answers of a case's polls, in order; a Fail in the list is raised. Keeps the paths it was asked."""

    def __init__(self, *answers):
        self.answers, self.paths = list(answers), []

    def get_json(self, path):
        self.paths.append(path)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


def poll(state, last="", lines=(), prompts=()):
    return {"lines": [{"id": i, "kind": "agent", "text": "line %d" % i} for i in lines],
            "agent": {"state": state, "last": last, "prompts": list(prompts), "limit_text": ""}}


@pytest.fixture
def no_sleep(monkeypatch):
    monkeypatch.setattr(cli.time, "sleep", lambda _: None)


def test_the_poll_goes_on_from_the_highest_line_seen(no_sleep, capsys):
    client = ScriptedClient(poll("running", lines=[7, 5]), poll("idle", "ok", lines=[6]), poll("idle", "ok"))
    assert cli._follow(client, 3, 2, True, False, True) == 0
    assert client.paths == ["/api/cases/3?after=2", "/api/cases/3?after=7", "/api/cases/3?after=7"]
    assert "line 7\n" in capsys.readouterr().out


def test_the_poll_reads_last_only_after_closing(no_sleep, capsys):
    client = ScriptedClient(poll("closing", "stopped"), poll("running", "stopped"), poll("idle", "ok"), poll("idle", "ok"))
    assert cli._follow(client, 3, 0, True, False, True) == 0
    assert client.answers == []


def test_the_poll_prints_the_line_that_lands_with_the_turns_end(no_sleep, capsys):
    client = ScriptedClient(poll("idle", "failed"), poll("idle", "failed", lines=[9]))
    assert cli._follow(client, 3, 0, True, False, True) == 1
    assert "agent: line 9\n" in capsys.readouterr().out


def test_each_prompt_is_printed_once(no_sleep, capsys):
    p = {"id": 7, "case": 3, "kind": "tool", "say": "Claude wants to run", "shown": "ls", "cut": False, "differs": False,
         "description": "", "questions": []}
    client = ScriptedClient(poll("waiting", prompts=[p]), poll("waiting", prompts=[p]), poll("idle", "ok"), poll("idle", "ok"))
    assert cli._follow(client, 3, 0, True, False, True) == 0
    assert capsys.readouterr().out.count("prompt 7:") == 1


def test_a_cut_prompt_is_fetched_whole_once_before_it_is_printed(no_sleep, capsys):
    cut = {"id": 7, "case": 3, "kind": "tool", "say": "Claude wants to run", "shown": "ls -l", "cut": True,
           "differs": False, "description": "", "questions": []}
    whole = {**cut, "shown": "ls -l /srv/data", "cut": False}
    client = ScriptedClient(poll("waiting", prompts=[cut]), poll("waiting", prompts=[whole]), poll("waiting", prompts=[cut]),
                            poll("idle", "ok"), poll("idle", "ok"))
    assert cli._follow(client, 3, 0, True, False, True) == 0
    out = capsys.readouterr().out
    assert out.count("prompt 7:") == 1 and "ls -l /srv/data" in out and "cut" not in out
    assert client.paths == ["/api/cases/3?after=0", "/api/cases/3", "/api/cases/3?after=0", "/api/cases/3?after=0",
                            "/api/cases/3?after=0"]


def quiet_poll(state="running"):
    answer = poll(state)
    answer["agent"]["working"] = "Claude is working\u2026"
    return answer


def test_a_silent_turn_says_it_is_working_once_per_silence(no_sleep, monkeypatch, capsys):
    monkeypatch.setattr(cli, "ASK_QUIET_POLLS", 2)
    client = ScriptedClient(quiet_poll(), quiet_poll(), quiet_poll(), quiet_poll(), poll("running", lines=[4]),
                            quiet_poll(), quiet_poll(), quiet_poll(), poll("idle", "ok"), poll("idle", "ok"))
    assert cli._follow(client, 3, 0, True, False, True) == 0
    assert capsys.readouterr().out == "Claude is working\u2026\nagent: line 4\nClaude is working\u2026\n"


def test_a_turn_that_shows_something_soon_is_not_called_working(no_sleep, capsys):
    client = ScriptedClient(quiet_poll(), quiet_poll(), poll("running", lines=[2]), quiet_poll(), poll("idle", "ok"),
                            poll("idle", "ok"))
    assert cli._follow(client, 3, 0, True, False, True) == 0    # under ASK_QUIET_POLLS silent polls each time
    assert capsys.readouterr().out == "agent: line 2\n"


def test_the_working_line_has_a_json_form(no_sleep, monkeypatch, capsys):
    monkeypatch.setattr(cli, "ASK_QUIET_POLLS", 0)
    cli._follow(ScriptedClient(quiet_poll(), poll("idle", "ok"), poll("idle", "ok")), 3, 0, True, True, True)
    assert json.loads(capsys.readouterr().out.splitlines()[0]) == {"working": "Claude is working\u2026"}


def helped_poll(helpers, state="running"):
    answer = poll(state)
    answer["agent"]["helpers"] = helpers
    return answer


@pytest.mark.parametrize("as_json", [False, True])
def test_a_turns_subagents_are_said_when_they_change(no_sleep, capsys, as_json):
    two, one = "2 subagents at work: Check the DNS records · Read the web log", "1 subagent at work: Read the web log"
    client = ScriptedClient(helped_poll(""), helped_poll(two), helped_poll(two), helped_poll(one), helped_poll(""), helped_poll(one),
                            helped_poll("", "idle"), helped_poll("", "idle"))
    cli._follow(client, 3, 0, True, as_json, True)
    out = capsys.readouterr().out.splitlines()
    assert out[:3] == ([json.dumps({"helpers": w}) for w in (two, one, one)] if as_json else [two, one, one])
    assert len(out) == 3 + as_json    # none left is no line; the last is `done`


def test_a_tool_that_starts_running_is_named_once(no_sleep, capsys):
    def running(text, started):
        answer = poll("running")
        answer["agent"]["live"] = {"text": "", "tool": {"text": text, "started": started}}
        return answer
    client = ScriptedClient(running("Bash: sleep 60", 5), running("Bash: sleep 60", 5), running("Bash: df -h", 9),
                            poll("idle", "ok"), poll("idle", "ok"))
    assert cli._follow(client, 3, 0, True, False, True) == 0
    assert capsys.readouterr().out == "running: Bash: sleep 60\nrunning: Bash: df -h\n"


def test_a_call_whose_start_moves_is_named_once_and_again_after_a_poll_that_finds_none(no_sleep, capsys):
    def running(started):    # the call carries its id, as `_live` gives it
        answer = poll("running")
        answer["agent"]["live"] = {"text": "", "tool": {"text": "Bash: sleep 60", "started": started, "id": "t1"}}
        return answer
    # a poll in the 31 to 44 ms between the call's tool_use and its prompt (p09, p29), the answer before the next poll:
    # `started` moves to the answer, and the call is named once
    client = ScriptedClient(running(5), running(9), poll("idle", "ok"), poll("idle", "ok"))
    assert cli._follow(client, 3, 0, True, False, True) == 0
    assert capsys.readouterr().out == "running: Bash: sleep 60\n"
    # the next poll found the prompt open, which hides the call (`_live`): named again after the answer
    client = ScriptedClient(running(5), poll("running"), running(9), poll("idle", "ok"), poll("idle", "ok"))
    assert cli._follow(client, 3, 0, True, False, True) == 0
    assert capsys.readouterr().out == "running: Bash: sleep 60\nrunning: Bash: sleep 60\n"


def test_two_calls_with_the_same_words_are_each_named(no_sleep, capsys):
    def running(call):
        answer = poll("running")
        answer["agent"]["live"] = {"text": "", "tool": {"text": "Bash: sleep 60", "started": 1, "id": call}}
        return answer
    client = ScriptedClient(running("t1"), running("t1"), running("t2"), poll("idle", "ok"), poll("idle", "ok"))
    assert cli._follow(client, 3, 0, True, False, True) == 0    # no poll found the gap between them
    assert capsys.readouterr().out == "running: Bash: sleep 60\nrunning: Bash: sleep 60\n"


def test_a_running_line_defuses_escapes_and_has_a_json_form(no_sleep, capsys):
    answer = poll("running")
    answer["agent"]["live"] = {"text": "", "tool": {"text": "Bash: echo \x1b[31m red", "started": 1}}
    cli._follow(ScriptedClient(answer, poll("idle", "ok"), poll("idle", "ok")), 3, 0, True, False, True)
    out = capsys.readouterr().out
    assert out.startswith("running: Bash: echo ") and "\x1b" not in out
    cli._follow(ScriptedClient(answer, poll("idle", "ok"), poll("idle", "ok")), 3, 0, True, True, True)
    assert json.loads(capsys.readouterr().out.splitlines()[0]) == {"running": "Bash: echo \x1b[31m red"}


def test_a_restart_of_housekeepd_does_not_end_the_poll(no_sleep, capsys):
    down = cli.Fail(3, "not answering")
    client = ScriptedClient(poll("running"), down, down, poll("running"), poll("idle", "ok"), poll("idle", "ok"))
    assert cli._follow(client, 3, 0, True, False, True) == 0
    assert capsys.readouterr().err.count("not answering") == 1    # said once, then back to the turn


def test_the_poll_gives_up_when_housekeepd_stays_away(no_sleep, monkeypatch, capsys):
    client = ScriptedClient(poll("running"), cli.Fail(3, "not answering"), cli.Fail(3, "not answering"))
    clock = iter([100.0, 100.0 + cli.ASK_DOWN_S + 1])
    monkeypatch.setattr(cli.time, "monotonic", lambda: next(clock))
    with pytest.raises(cli.Fail) as e:
        cli._follow(client, 3, 0, True, False, True)
    assert e.value.code == 3


def test_the_poll_stops_on_a_refusal(no_sleep):
    client = ScriptedClient(poll("running"), cli.Fail(2, "no such case"))
    with pytest.raises(cli.Fail) as e:
        cli._follow(client, 3, 0, True, False, True)
    assert e.value.code == 2


def test_a_word_of_stopped_with_no_turn_exits_1(no_sleep, capsys):
    client = ScriptedClient(poll("idle", "stopped"), poll("idle", "stopped"))
    assert cli._follow(client, 3, 0, True, False, True) == 1
    client = ScriptedClient(poll(""), poll(""))    # following a case that never had a conversation: nothing went wrong
    assert cli._follow(client, 3, 0, True, False, False) == 0


# -- hk tool --------------------------------------------------------------------------------------------------------

def _install(srv, name):
    folder = srv.base / "tools"
    make_tool(folder, name, 'title = "T"\ncard = true\nevery = "5m"\nhost = "hub"\n', "#!/bin/sh\necho hi\n")
    srv.engine.tools[name] = load_tools(folder, ["hub"])[name]


def test_tool_disable_and_enable(cli_agent):
    _install(cli_agent, "app")
    code, out, _ = run_hk(["tool", "disable", "app", "the", "--vendor's", "feed"], cli_agent)
    assert (code, out) == (0, "app is off\n")
    assert cli_agent.store.tool_state("app")["why"] == "the --vendor's feed"
    code, out, _ = run_hk(["tool", "OFF", "app", "the", "--vendor's", "feed"], cli_agent)
    assert (code, out) == (0, "app was already off\n")    # the same reason: nothing changed
    code, _, err = run_hk(["run", "app"], cli_agent)
    assert code == 2 and "app is off: the --vendor's feed" in err
    code, _, err = run_hk(["read", "app"], cli_agent)
    assert code == 2 and "app is off: the --vendor's feed" in err
    at = cli_agent.store.tool_state("app")["at"]
    code, out, _ = run_hk(["tool", "off", "app", "a", "better", "reason"], cli_agent)    # a new reason replaces the old
    assert (code, out) == (0, "app is off\n")
    assert cli_agent.store.tool_state("app")["why"] == "a better reason" and cli_agent.store.tool_state("app")["at"] == at
    code, _, err = run_hk(["run", "app"], cli_agent)
    assert code == 2 and "app is off: a better reason" in err
    assert run_hk(["tool", "off", "app"], cli_agent)[1] == "app was already off\n"    # no words keep it
    code, out, _ = run_hk(["tool", "enable", "app"], cli_agent)
    assert (code, out) == (0, "app is on\n")
    code, out, _ = run_hk(["tool", "on", "app"], cli_agent)
    assert (code, out) == (0, "app was not off\n")
    code, out, _ = run_hk(["tool", "off", "app", "--json"], cli_agent)
    assert code == 0 and json.loads(out) == {"ok": True, "changed": True}
    assert cli_agent.store.tool_state("app")["why"] == "turned off"


def test_tool_takes_the_verb_and_the_name_in_either_order(cli_agent):
    _install(cli_agent, "app")
    assert run_hk(["tool", "app", "off", "no", "feed"], cli_agent)[:2] == (0, "app is off\n")
    assert cli_agent.store.tool_state("app")["why"] == "no feed"
    assert run_hk(["tool", "app", "ON"], cli_agent)[:2] == (0, "app is on\n")
    assert run_hk(["tool", "app", "disable", "--json"], cli_agent)[0] == 0
    assert run_hk(["tool", "on", "off"], cli_agent) == (2, "", "hk: unknown tool 'off'\n")    # the verb first wins
    assert cli_agent.store.tool_state("app") is not None


def test_tool_needs_a_verb_and_a_name(cli_agent):
    _install(cli_agent, "app")
    for argv in (["tool"], ["tool", "disable"], ["tool", "enable"], ["tool", "enable", "app", "x"], ["tool", "app", "flip"]):
        code, _, err = run_hk(argv, cli_agent)
        assert code == 2 and "hk tool" in err, argv
    assert cli_agent.store.tool_states() == []
    code, _, err = run_hk(["tool", "disable", "nope"], cli_agent)
    assert code == 2 and "nope" in err
    code, out, _ = run_hk(["tool", "-h"], cli_agent)
    assert code == 0 and "disable" in out
    code, out, _ = run_hk(["-h"], cli_agent)
    assert code == 0 and "hk tool disable" in out


def test_tool_verbs_run_under_hk_agent(cli_agent):    # the tap is Claude Code's rule, not hk's
    _install(cli_agent, "app")
    code, out, _ = run_hk(["tool", "off", "app"], head=False, env=_as_agent(cli_agent))
    assert (code, out) == (0, "app is off\n")
    code, out, _ = run_hk(["tool", "on", "app"], head=False, env=_as_agent(cli_agent))
    assert (code, out) == (0, "app is on\n")
    # any spelling hk takes: a verb in another case, the name first, an option before the verb
    for argv, said in ((["TOOL", "Off", "app"], "app is off\n"), (["tool", "app", "ON"], "app is on\n"),
                       (["tool", "--json", "disable", "app"], '{"ok": true, "changed": true}\n'),
                       (["--socket", cli_agent.sock, "tool", "app", "enable"], "app is on\n")):
        code, out, err = run_hk(argv, head=False, env=_as_agent(cli_agent))
        assert (code, out) == (0, said), (argv, err)


def test_tool_list_shows_off_and_layer(srv):
    base = {"title": "T", "description": "", "card": False, "order": 100, "every": None, "timeout": 30, "changes": False,
            "hosts": ["hub"], "user": "root", "params": {}, "error": None, "off": "", "layer": "repo"}
    srv.engine.inventory_result = [{**base, "name": "plain"}, {**base, "name": "mine", "layer": "agent"},
                                   {**base, "name": "gone", "off": "replaced by mine"},
                                   {**base, "name": "both", "off": "x", "error": "bad"}]
    code, out, _ = run_hk(["list"], srv)
    lines = out.splitlines()
    assert code == 0
    assert re.fullmatch(r"plain +reads +hub +T", lines[0])
    assert re.fullmatch(r"mine \(agent\) +reads +hub +T", lines[1])
    assert re.fullmatch(r"gone +off: replaced by mine", lines[2])
    assert re.fullmatch(r"both +off: x", lines[3])


def test_list_labels_a_tool_that_takes_a_confirm_as_such_not_as_reads(srv):
    base = {"title": "T", "description": "", "card": False, "order": 100, "every": None, "timeout": 30, "changes": False,
            "hosts": ["hub"], "user": "root", "params": {}, "error": None, "off": "", "layer": "repo"}
    srv.engine.inventory_result = [{**base, "name": "asker", "needs_confirm": True},
                                   {**base, "name": "plain", "needs_confirm": False}]
    lines = run_hk(["list"], srv)[1].splitlines()
    assert re.fullmatch(r"asker +confirm +hub +T", lines[0]) and re.fullmatch(r"plain +reads +hub +T", lines[1])


def test_list_labels_a_tool_only_the_page_runs_as_page_only(srv):
    base = {"title": "T", "description": "", "card": False, "order": 100, "every": None, "timeout": 30, "changes": False,
            "hosts": ["hub"], "user": "root", "params": {}, "error": None, "off": "", "layer": "repo"}
    srv.engine.inventory_result = [{**base, "name": "answer", "needs_confirm": True, "page_only": True},
                                   {**base, "name": "wipe", "changes": True, "page_only": True},
                                   {**base, "name": "asker", "needs_confirm": True, "page_only": False}]
    lines = run_hk(["list"], srv)[1].splitlines()
    assert re.fullmatch(r"answer +page only +hub +T", lines[0]) and re.fullmatch(r"wipe +page only +hub +T", lines[1])
    assert re.fullmatch(r"asker +confirm +hub +T", lines[2])


def test_hk_status_and_the_dashboard_draw_no_command_for_a_tool_only_the_page_runs(srv):
    """The CLI asks GET /api/tools which tools are page only, and a finding's button of one is drawn "(only on the
    page)": typed as `hk run`, it would be refused with exit 2."""
    base = {"title": "T", "description": "", "card": False, "order": 100, "every": None, "timeout": 30, "hosts": ["hub"],
            "user": "root", "params": {}, "error": None, "off": "", "layer": "repo"}
    srv.engine.inventory_result = [{**base, "name": "unit-restart", "changes": True, "hosts": ["hub", "gpu1"]},
                                   {**base, "name": "Answer", "needs_confirm": True, "page_only": True}]
    st = host_status()
    st["findings"][0]["actions"] += [{"label": "Answer B", "tool": "answer", "host": "hub", "args": {"id": "U52"}}]
    srv.engine.status_result = st
    for argv in (["status"], []):
        code, out, err = run_hk(argv, srv, env={"COLUMNS": "120"})
        assert err == "" and "  → hk run unit-restart --host hub unit=smbd" in out.splitlines(), argv
        assert "  → [Answer B] (only on the page)" in out.splitlines() and "hk run answer" not in out, argv
    srv.engine.inventory_result = []    # no tool is page only (or an older daemon): every button is a command
    assert "  → hk run answer --host hub id=U52" in run_hk(["status"], srv)[1].splitlines()


def test_know_tools_reads_the_list_and_an_unanswered_daemon_leaves_nothing(monkeypatch):
    monkeypatch.setattr(cli.term, "PAGE_ONLY", frozenset())
    monkeypatch.setattr(cli.term, "ONE_HOST", {})
    ask = SimpleNamespace(get_json=lambda path: [{"name": "Answer", "page_only": True, "hosts": ["hub"]}, {"name": "wipe"},
                                                 {"name": "host", "hosts": ["hub", "vps"]}, {"name": "none", "hosts": []}])
    cli.know_tools(ask)
    assert cli.term.PAGE_ONLY == {"answer"}    # lower case: the door takes any spelling of a tool's name
    assert cli.term.ONE_HOST == {"answer": "hub"}

    def silent(path):
        raise cli.Fail(3, "housekeepd is not answering")
    cli.know_tools(SimpleNamespace(get_json=silent))
    assert cli.term.PAGE_ONLY == frozenset() and cli.term.ONE_HOST == {}


def _folder(base, name="mine"):
    folder = base / "src" / name
    make_tool(base / "src", name, 'title = "Mine"\ncard = true\nevery = "5m"\nhost = "hub"\n', "#!/bin/sh\necho hi\n")
    return folder


def test_tool_propose_refuses_symlinks_and_binary(cli_agent, tmp_path):
    folder = _folder(tmp_path)
    (folder / "deep").mkdir()
    (folder / "deep" / "link").symlink_to("/etc/hostname")
    code, _, err = run_hk(["tool", "propose", str(folder)], cli_agent)
    assert code == 2 and "deep/link" in err and "symlink" in err
    (folder / "deep" / "link").unlink()
    (folder / "deep" / "dirlink").symlink_to("/etc")
    code, _, err = run_hk(["tool", "propose", str(folder)], cli_agent)
    assert code == 2 and "deep/dirlink" in err and "symlink" in err
    (folder / "deep" / "dirlink").unlink()
    (folder / "deep" / "blob").write_bytes(b"\xff\xfe\x00")
    code, _, err = run_hk(["tool", "propose", str(folder)], cli_agent)
    assert code == 2 and "deep/blob" in err and "UTF-8" in err
    (folder / "deep" / "blob").unlink()
    os.mkfifo(folder / "deep" / "pipe")    # a pipe is never opened: this would hang
    code, _, err = run_hk(["tool", "propose", str(folder)], cli_agent)
    assert code == 2 and "deep/pipe" in err
    (folder / "deep" / "pipe").unlink()
    (folder / "big").write_text("x" * (257 * 1024))
    code, _, err = run_hk(["tool", "propose", str(folder)], cli_agent)
    assert code == 2 and "256 KB" in err
    (folder / "big").unlink()
    alias = tmp_path / "alias"
    alias.symlink_to(folder)
    code, _, err = run_hk(["tool", "propose", str(alias)], cli_agent)
    assert code == 2 and "symlink" in err
    code, _, err = run_hk(["tool", "propose", str(tmp_path / "nothing")], cli_agent)
    assert code == 2 and "nothing" in err
    assert cli_agent.store.proposals() == []


def test_tool_propose_sends_hk_case_and_replaces(cli_agent, tmp_path):
    _install(cli_agent, "app")
    _install(cli_agent, "web")
    _install(cli_agent, "other")
    parent = cli_agent.engine.cases.open_ask("x", 1.0)
    folder = _folder(tmp_path)
    code, out, _ = run_hk(["tool", "propose", str(folder), "--replaces", "app,web", "--replaces=other"], cli_agent,
                          env={"HK_CASE": str(parent)})
    assert code == 0 and "proposal 1" in out and "waits for the user" in out
    row = cli_agent.store.proposal(1)
    assert row["name"] == "mine" and row["parent_case"] == parent and json.loads(row["replaces"]) == ["app", "web", "other"]
    code, out, _ = run_hk(["tool", "propose", str(folder) + "/", "--json"], cli_agent, head=True)
    assert code == 0 and json.loads(out)["proposal"] == 2
    assert cli_agent.store.proposal(2)["parent_case"] is None
    code, _, err = run_hk(["tool", "propose", str(folder), "--replaces", "nope"], cli_agent)
    assert code == 2 and "nope" in err
    code, _, err = run_hk(["tool", "off", "app", "--replaces", "x"], cli_agent)
    assert code == 2 and "--replaces" in err
    code, _, err = run_hk(["tool", "propose"], cli_agent)
    assert code == 2 and "folder" in err
    code, _, err = run_hk(["tool", "propose", str(folder), "more"], cli_agent)
    assert code == 2 and "more" in err


def test_tool_propose_sends_the_executable_files_and_prints_the_notes(cli_agent, tmp_path):
    folder = _folder(tmp_path)
    (folder / "helper.sh").write_text("echo x\n")
    (folder / "helper.sh").chmod(0o755)
    (folder / "plain.txt").write_text("x\n")
    code, out, _ = run_hk(["tool", "propose", str(folder)], cli_agent)
    assert code == 0 and "Note: helper.sh was sent executable, but only `run` is installed executable" in out
    assert "plain.txt" not in out and "Note: run" not in out    # `run` is meant to be
    case_out = run_hk(["case", "1"], cli_agent)[1]
    assert "plain.txt (0644, 1 line):\n" in case_out
    assert "Note: helper.sh was sent executable" in case_out


def test_hk_case_shows_a_file_too_large_to_diff_whole(cli_agent, tmp_path):
    folder = _folder(tmp_path)
    (folder / "big").write_text("".join("row %d\n" % i for i in range(2000)))
    run_hk(["tool", "propose", str(folder)], cli_agent)
    run_hk(["tool", "approve", "1"], cli_agent)
    (folder / "big").write_text("".join("ROW %d\n" % i for i in range(2000)))
    run_hk(["tool", "propose", str(folder)], cli_agent)
    shown = run_hk(["case", "2"], cli_agent)[1]
    assert "big: too large to diff (2000 lines before, 2000 now)" in shown
    assert "big (0644, 2000 lines):" in shown and "ROW 1999" in shown and "row 1999" not in shown


def test_tool_approve_reject_rm(cli_agent, tmp_path):
    _install(cli_agent, "app")
    folder = _folder(tmp_path)
    run_hk(["tool", "propose", str(folder), "--replaces", "app"], cli_agent)
    shown = run_hk(["case", "1"], cli_agent)[1]
    assert "Turns off the repo tool app and runs this instead" in shown and "+++ b/tool.toml" in shown
    assert "tool approve 1" in shown and "Taps:" not in shown
    code, out, _ = run_hk(["tool", "approve", "#1"], cli_agent)
    assert code == 0 and "mine is installed" in out and "app is off" in out
    code, _, err = run_hk(["tool", "1", "approve"], cli_agent)    # either order, and it is gone now
    assert code == 2 and "already decided" in err
    other = _folder(tmp_path, "two")
    run_hk(["tool", "propose", str(other)], cli_agent)
    code, out, _ = run_hk(["tool", "reject", "2", "too", "--broad", "for", "me"], cli_agent)
    assert code == 0 and "rejected" in out
    assert cli_agent.store.proposal(2)["reason"] == "too --broad for me"
    code, out, _ = run_hk(["tool", "rm", "mine"], cli_agent)
    assert code == 0 and out == "mine is removed; app is on\n"
    assert cli_agent.store.agent_tool("mine") is None
    for verb in ("remove", "delete"):
        code, _, err = run_hk(["tool", verb, "mine"], cli_agent)
        assert code == 2 and "mine" in err
    code, _, err = run_hk(["tool", "rm", "app"], cli_agent)
    assert code == 2 and "hk tool disable" in err
    code, _, err = run_hk(["tool", "approve", "x"], cli_agent)
    assert code == 2 and "number" in err


def test_tool_rm_says_that_the_tools_did_not_load(cli_agent, tmp_path, monkeypatch):
    """As `approve` does and the page does: the tool is gone from the disk, and the old set of tools still runs."""
    run_hk(["tool", "propose", str(_folder(tmp_path))], cli_agent)
    assert run_hk(["tool", "approve", "1"], cli_agent)[0] == 0
    why = "the tools did not load, the old ones stay: boom"
    monkeypatch.setattr(cli_agent.engine, "reload_tools", lambda: {"ok": False, "note": why})
    code, out, _ = run_hk(["tool", "rm", "mine"], cli_agent)
    assert (code, out) == (0, "mine is removed, not live yet: %s\n" % why)


def test_tool_approve_is_refused_under_hk_agent(cli_agent, tmp_path):
    run_hk(["tool", "propose", str(_folder(tmp_path))], cli_agent)
    for argv in (["tool", "approve", "1"], ["tool", "1", "approve"], ["tool", "reject", "1"], ["tool", "1", "Reject"],
                 ["tool", "1", "--replaces", "x", "approve"], ["tool", "1", "--replaces=x", "reject", "no"],
                 ["tool", "1", "--json", "approve"], ["tool", "1", "--", "approve"], ["tool", "--replaces", "propose", "approve", "1"]):
        code, _, err = run_hk(argv, head=False, env=_as_agent(cli_agent))
        assert code == 2 and "approves no tool" in err, argv
    # the word as the value of `--socket` is no verb: `hk tool` itself refuses the line, and nothing is approved
    code, _, err = run_hk(["tool", "1", "--socket", "approve"], head=False, env=_as_agent(cli_agent))
    assert code == 2 and "approves no tool" not in err and "Usage: hk tool" in err
    assert cli_agent.store.proposal(1)["state"] == "open"


def test_a_word_that_is_no_verb_runs_under_hk_agent_as_without_it(cli_agent, tmp_path):
    """`approve` as a one-word reason, as a `--replaces` value or as a tool's name is no verb: the refusal reads the line
    as `hk tool` does, so each runs as it does without `HK_AGENT`."""
    _install(cli_agent, "app")
    _install(cli_agent, "approve")
    code, out, err = run_hk(["tool", "off", "app", "approve"], head=False, env=_as_agent(cli_agent))    # a one-word reason
    assert (code, out) == (0, "app is off\n"), err
    assert cli_agent.store.tool_state("app")["why"] == "approve"
    code, out, err = run_hk(["tool", "--replaces", "approve", "propose", str(_folder(tmp_path))], head=False,
                            env=_as_agent(cli_agent))    # the option's value, as `hk tool` reads it
    assert code == 0 and out.startswith("proposal 1 waits for the user"), (out, err)
    assert cli_agent.store.proposal(1)["state"] == "open"
    code, out, err = run_hk(["tool", "off", "approve"], head=False, env=_as_agent(cli_agent))    # a tool of that name
    assert (code, out) == (0, "approve is off\n"), err


def test_what_a_tool_verb_means_under_hk_agent():
    env = {"HK_AGENT": "1"}
    for argv in (["tool", "propose", "./approve"], ["tool", "propose", "approve"], ["tool", "propose", "x", "--replaces", "approve"],
                 ["tool", "propose", "./approve-tool"], ["tool", "rm", "x"], ["tool", "remove", "x"], ["tool", "delete", "x"],
                 ["tool", "off", "x", "don't", "approve-it"], ["tool", "-h"], ["tool", "--help"], ["tool", "foo"]):
        assert cli.agent_refusal(argv, env) is None, argv
    for argv in (["tool", "x", "rm"], ["tool", "x", "propose"], ["tool", "x", "--replaces", "y", "delete"],
                 ["tool", "--json", "x", "off"], ["tool", "--replaces", "y", "propose", "./x"]):    # as hk tool <verb> <name>
        assert cli.agent_refusal(argv, env) is None, argv
    # as `hk tool` reads the line (`_tool_words`): the verb is the first word that is no option or option's value, or
    # the second when the first is no verb word and the second is (the name first), so a reason, a name or a
    # `--replaces` value that is `approve` or `reject` is no verb
    for argv in (["tool", "off", "x", "approve", "it"], ["tool", "off", "x", "REJECT"], ["tool", "rm", "x", "reject"],
                 ["tool", "off", "approve"], ["tool", "--replaces", "approve", "propose", "./x"],
                 ["tool", "--replaces=reject", "propose", "./x"], ["tool", "propose", "./x", "approve"]):
        assert cli.agent_refusal(argv, env) is None, argv
    for argv in (["tool", "-h", "approve"], ["tool", "7", "-h", "reject"], ["tool", "--replaces", "propose", "approve", "1"],
                 ["tool", "7", "approve"], ["tool", "APPROVE", "7"], ["tool", "approve", "reject"],
                 ["tool", "--replaces", "x", "reject", "7"], ["tool", "--", "approve", "7"]):
        assert "approves no tool" in cli.agent_refusal(argv, env), argv
    # a line `hk tool` refuses as a usage error, whatever the words: nothing runs, so nothing is refused here
    for argv in (["tool", "--bogus", "approve", "1"], ["tool", "approve", "--bogus"], ["tool", "--replaces"],
                 ["tool", "7", "--socket", "approve"], ["tool", "approve", "--json=maybe"]):
        with pytest.raises(cli.UsageError):
            cli._tool_words(argv[1:])
        assert cli.agent_refusal(argv, env) is None, argv


@pytest.mark.parametrize("argv, rest, sock", [
    (["ask", "what", "does", "--socket", "do"], ["ask", "what", "does", "--socket", "do"], None),
    (["ask", "how", "--token-file", "x"], ["ask", "how", "--token-file", "x"], None),
    (["--socket", "a", "ask", "--no-wait", "--case", "3", "--socket", "b", "hi", "--socket", "c"],
     ["ask", "--no-wait", "--case", "3", "hi", "--socket", "c"], "b"),
    (["ask", "--case", "3", "--socket=b", "hi"], ["ask", "--case", "3", "hi"], "b"),
    (["ask", "--socket", "b"], ["ask"], "b"),
    (["ask", "--", "--socket", "x"], ["ask", "--", "--socket", "x"], None),
    (["ask", "-", "--socket", "x"], ["ask", "-", "--socket", "x"], None),
    (["settle", "--json", "--socket", "b", "not", "--socket", "that"],
     ["settle", "--json", "not", "--socket", "that"], "b"),
    (["settle", "-x", "--socket", "x"], ["settle", "-x", "--socket", "x"], None),
    (["status", "vm1", "--socket", "b"], ["status", "vm1"], "b"),
    (["tell", "x", "--socket", "b"], ["tell", "x"], "b"),
    (["prompt", "1", "deny", "not", "--socket", "that"], ["prompt", "1", "deny", "not", "--socket", "that"], None),
    (["--socket", "a", "prompt", "--json", "--socket", "b", "1", "deny", "no", "--token-file", "t"],
     ["prompt", "--json", "1", "deny", "no", "--token-file", "t"], "b"),
    (["prompt", "deny", "1", "x", "--socket", "c"], ["prompt", "deny", "1", "x", "--socket", "c"], None),
    (["prompt", "1", "deny", "--socket", "b"], ["prompt", "1", "deny"], "b"),
    (["prompts", "--socket", "b"], ["prompts"], "b"),
    (["prompt", "1", "answer", "x", "--socket", "b"], ["prompt", "1", "answer", "x"], "b"),
    (["prompt", "--other", "--socket", "1", "answer", "--socket", "b"],
     ["prompt", "--other", "--socket", "1", "answer"], "b"),
    (["suggest", "--withdraw", "5", "--socket", "b", "gone", "--socket", "that"],
     ["suggest", "--withdraw", "5", "gone", "--socket", "that"], "b")])
def test_for_ask_settle_and_a_prompts_reason_the_global_options_end_at_the_first_word(argv, rest, sock, monkeypatch):
    monkeypatch.delenv("HK_SOCKET", raising=False)
    got, found, _ = cli.take_globals(argv)
    assert got == rest and found == (sock or cli.DEFAULT_SOCKET)


def test_ask_help_has_the_options_sentence_and_tell_help_does_not(srv):
    helped = run_hk(["ask", "-h"], srv)[1]
    assert "Options go before the words" in helped
    assert '{"working"}' in helped and "Claude is working\u2026" in helped    # the silent-turn line and its --json object
    assert "Options go before the words" not in run_hk(["tell", "-h"], srv)[1]


def test_the_help_of_run_and_read_says_how_a_value_holds_an_equals_sign(srv):
    for verb in ("run", "read"):
        code, out, _ = run_hk([verb, "-h"], srv)
        assert code == 0 and "as grep=a=b or --grep=a=b: --grep a=b reads as two, grep=true and a=b.\nExit: " in out


def test_hk_tell_names_the_cure_for_a_word_that_starts_with_a_dash(srv, book):
    """Its options may stand among its words, so a word with a dash is refused as an option: the refusal names `--`."""
    code, out, err = run_hk(["tell", "check", "why", "rsync", "--delete", "ran"], srv)
    assert code == 2 and out == "" and not book.cases(limit=10)
    assert err.splitlines()[0] == "hk: unknown option: --delete (put -- before words that start with a dash)"
    assert run_hk(["tell", "--", "check", "why", "rsync", "--delete", "ran"], srv)[0] == 0
    assert book.cases(limit=10)[0]["title"] == "check why rsync --delete ran"
    assert run_hk(["cases", "--bogus"], srv)[2].splitlines()[0].endswith("(put -- before words that start with a dash)")
    assert run_hk(["stop", "--bogus"], srv)[2].splitlines()[0] == "hk: unknown option: --bogus"    # a verb that takes no words


def _a_finding(srv, level="warn"):
    return srv.store.upsert_finding("host", "hub", "unit:smbd", key="unit:smbd", level=level, text="smbd.service failed",
                                    now=time.time(), seen_streak=1, missing_streak=0, expires=None)


def test_ask_finding_opens_its_case_and_prints_the_turn(cli_agent):
    cli_agent.play([{"text": "it died at 03:00"}, GOOD_END])
    fid = _a_finding(cli_agent)
    code, out, err = run_hk(["ask", "--finding", str(fid)], cli_agent)
    assert (code, err) == (0, "")
    cid = case_of(out)
    assert cli_agent.store.case(cid)["kind"] == "finding" and cli_agent.store.finding(fid)["case_id"] == cid
    assert "claude: it died at 03:00" in out.splitlines() and lines_of(cli_agent, cid, "you") == []
    assert cli_agent.fake.mode(0) == "auto"    # `turn_mode`
    cli_agent.play([], [{"text": "and again"}, GOOD_END])    # the fake counts spawns across plays: this is spawn 1
    code, out, err = run_hk(["ask", "--no-wait", "--finding=#%d" % fid], cli_agent)    # the same case again
    assert code == 0 and case_of(out) == cid and len(cli_agent.store.cases()) == 1
    wait_until(lambda: "and again" in lines_of(cli_agent, cid, "claude"))
    idle(cli_agent, cid)
    assert lines_of(cli_agent, cid, "claude") == ["it died at 03:00", "and again"]    # the turn ran, on the session it resumed
    assert "--resume" in cli_agent.fake.spawns()[1]["argv"]


@pytest.mark.parametrize("typed", ["12", "#12", "finding/12", "finding 12", "Finding #12", " [finding 12] ", "[12]", "[#12]"])
def test_a_findings_id_is_read_as_hk_status_prints_it(typed):
    """hk ask --finding and hk dismiss --finding share the reading: what hk status shows after a note is `[finding 12]`."""
    assert cli._finding_id(typed) == 12


def test_ask_finding_refusals(cli_agent):
    fid = _a_finding(cli_agent)
    code, _, err = run_hk(["ask", "--finding", "x"], cli_agent)
    assert code == 2 and "a finding's id is a number" in err
    for typed in ("[case %d]" % fid, "[]", "finding 1 2", "finding"):    # a case's tag is no finding's
        code, _, err = run_hk(["ask", "--finding", typed], cli_agent)
        assert code == 2 and "a finding's id is a number" in err, typed
    code, _, err = run_hk(["ask", "--finding", str(fid), "--case", "1"], cli_agent)
    assert code == 2 and "not both" in err
    code, _, err = run_hk(["ask", "--finding", "99999"], cli_agent)
    assert code == 2 and "no finding 99999" in err
    cli_agent.store.close_finding(fid, time.time())
    code, _, err = run_hk(["ask", "--finding", str(fid)], cli_agent)
    assert code == 2 and "has closed" in err
    assert cli_agent.store.cases() == []


def test_ask_finding_with_the_agent_off_says_why(cli_agent):
    fid = _a_finding(cli_agent)
    os.unlink(cli_agent.fake.path)
    code, _, err = run_hk(["ask", "--finding", str(fid)], cli_agent)
    assert code == 1 and "not an executable" in err and cli_agent.store.cases() == []


def test_hk_status_numbers_what_can_be_looked_into_and_says_how(cli_agent):
    fid = _a_finding(cli_agent)
    code, out, _ = run_hk(["status"], cli_agent)
    assert code == 1 and "[finding %d]" % fid in out and "hk ask --finding N" in out    # 1: it needs you
    cli_agent.engine.finding_case(fid, time.time())
    code, out, _ = run_hk(["status"], cli_agent)
    assert "[finding" not in out and "hk ask --finding" not in out and "[case " in out


def test_hk_dismiss_a_tools_note_by_its_finding(cli_agent):
    """hk status names a tool's note with no case by its finding and says how to dismiss it; `hk dismiss --finding N`
    takes it off until its tool says other words, keeping the reason; a second one is closed already; a warn, a bare
    number and a missing finding are refused, and nothing opens for them."""
    fid = _a_finding(cli_agent, level="note")
    os.unlink(cli_agent.fake.path)    # the agent off: no Look into it, so the number is there for the Dismiss alone
    code, out, _ = run_hk(["status"], cli_agent)
    assert code == 0 and "[finding %d]" % fid in out and "hk dismiss --finding N" in out and "hk ask" not in out
    code, out, err = run_hk(["dismiss", "--finding", "#%d" % fid, "kept", "on", "--purpose"], cli_agent)
    [case] = cli_agent.store.cases()
    assert (code, out, err) == (0, "finding %d on hub: dismissed (case %d): smbd.service failed\n" % (fid, case["id"]), "")
    assert case["close_reason"] == "dismissed: kept on --purpose"    # every word after the options is the reason
    code, out, _ = run_hk(["status"], cli_agent)
    assert code == 0 and "smbd" not in out and "[finding" not in out
    code, out, err = run_hk(["dismiss", "--finding=%d" % fid, "again"], cli_agent)
    assert (code, out) == (0, "finding %d on hub: closed already (case %d: dismissed: kept on --purpose; the reason wasn't "
                              "kept): smbd.service failed\n" % (fid, case["id"]))
    for typed in ("[finding %d]" % fid, "finding %d" % fid, "finding/%d" % fid, "#%d" % fid):    # as hk status prints it
        code, out, _ = run_hk(["dismiss", "--finding", typed], cli_agent)
        assert code == 0 and out.startswith("finding %d on hub: closed already" % fid), typed
    code, out, _ = run_hk(["dismiss", "--json", "--finding", str(fid)], cli_agent)
    assert code == 0 and json.loads(out)["already"] is True
    warn = cli_agent.store.upsert_finding("host", "hub", "unit:x", key="unit:x", level="warn", text="x failed",
                                          now=time.time(), seen_streak=1, missing_streak=0, expires=None)
    code, out, err = run_hk(["dismiss", "--finding", str(warn)], cli_agent)
    assert code == 2 and out == "" and "a warn finding has no Dismiss" in err
    for argv, why in ((["dismiss", str(fid)], "--finding N"), (["dismiss"], "--finding N"),
                      (["dismiss", "--finding", "x"], "a finding's id is a number")):
        code, out, err = run_hk(argv, cli_agent)
        assert code == 2 and out == "" and why in err and "Usage: hk dismiss" in err, argv
    code, _, err = run_hk(["dismiss", "--finding", "99999"], cli_agent)
    assert code == 2 and "no finding 99999" in err
    assert len(cli_agent.store.cases()) == 1


def test_hk_status_doesnt_offer_it_with_the_agent_off(cli_agent):
    _a_finding(cli_agent)
    os.unlink(cli_agent.fake.path)
    code, out, _ = run_hk(["status"], cli_agent)
    assert code == 1 and "[finding" not in out and "hk ask --finding" not in out


def test_hk_run_sends_the_case_from_hk_case(srv):
    srv.engine.runs["t"] = FakeRun(lines=["x\n"])
    for env, want in (({"HK_CASE": "7"}, 7), ({"HK_CASE": " 8 "}, 8), (None, None), ({"HK_CASE": ""}, None), ({"HK_CASE": "x"}, None),
                      ({"HK_CASE": "-1"}, None), ({"HK_CASE": "1.5"}, None)):
        for verb in ("run", "read"):    # every hk run of a tool sends the case
            assert run_hk([verb, "t"], srv, env=env)[0] == 0, (verb, env)
            # `hk run` says by hand with or without a case (a turn's run names its case: the door reads both, and
            # `Engine.run_now`'s tests hold what it does); `hk read` never does
            assert srv.engine.by_hand[-1] is (verb == "run"), (verb, env)
            assert srv.engine.run_cases[-1] == want, (verb, env)


def test_a_turns_hk_run_of_a_restart_the_door_refuses_exits_2_with_its_words_and_runs_nothing(srv):
    """A Claude turn's `hk run unit-restart` of a unit on the site's list. The turn names its case, and the door
    (Engine.run_now) refuses a restart that is no fix for a run that names one: a 400 that hk turns into exit 2 and the
    door's words, which is what Claude reads and tells the user. (The door itself: test_hk_buttons.py, test_hk_web.py.)"""
    words = ("not run: unit-restart night.service is on your site's list of units whose restart is no fix "
             "(unit-restart/no-fix.txt)")
    srv.engine.runs["unit-restart"] = FakeRun(lines=["restarted\n"], changes=True, error=ValueError(words))
    code, out, err = run_hk(["run", "unit-restart", "unit=night.service"], srv, env={"HK_CASE": "7"})
    assert (code, out, err) == (2, "", "hk: " + words + "\n")
    assert srv.engine.by_hand[-1] is True and srv.engine.run_cases[-1] == 7


def test_hk_read_says_it_takes_a_confirm(srv):
    srv.engine.runs["web"] = FakeRun(lines=["never\n"], needs_confirm=True)
    code, out, err = run_hk(["read", "web", "question=q"], srv)
    assert (code, out) == (2, "") and err == "hk: web takes a confirm: use hk run\n"
    assert srv.engine.calls[-1][-1] is False


# -- hk inventory --------------------------------------------------------------------------------------

INV_ROW = {"host": "hub", "kind": "binary", "source": "proc", "name": "/usr/local/bin/tunneld", "version": "1.2",
           "flags": "running exposed:tcp/41120", "first_seen": NOW, "last_seen": NOW}
INV_ANSWER = {"rows": [INV_ROW], "total": 1, "capped": False, "host": None, "kinds": [], "words": [], "overview": False,
              "left_out": [], "counts": {"hub": {"package": 2621, "binary": 14, "container": 19}, "vps": {"package": 900}}}
OVERVIEW = ("kernel", "binary", "unit", "folder", "tool", "container")


def inv_calls(srv):
    return [c for c in srv.engine.calls if c[0] in ("installed_rows", "installed_changes")]


def test_hk_inventory_prints_counts_then_rows_and_says_the_packages_are_left_out(srv):
    srv.engine.installed_rows_result = INV_ANSWER
    code, out, err = run_hk(["inventory"], srv)
    assert code == 0 and err == ""
    assert inv_calls(srv) == [("installed_rows", None, OVERVIEW, (), None)]    # one read: the server's rule
    lines = out.splitlines()
    assert lines[0].split() == ["hub", "2621", "packages,", "14", "binaries,", "19", "containers"]
    assert lines[1].split() == ["vps", "900", "packages"]
    assert lines[-1].split() == ["hub", "binary", "proc", "/usr/local/bin/tunneld", "1.2", "running", "exposed:tcp/41120"]
    assert any("package" in l and "--kind package" in l for l in lines[2:-1])    # between the counts and the rows


def test_hk_inventory_words_ask_every_kind_with_no_counts(srv):
    srv.engine.hosts = load_hosts(HOSTS_TOML)
    srv.engine.installed_rows_result = INV_ANSWER
    code, out, _ = run_hk(["inventory", "vps", "nginx", "--kind", "package,unit", "--kind=tool", "--limit", "9"], srv)
    assert code == 0 and "2621" not in out and len(out.splitlines()) == 1
    assert inv_calls(srv) == [("installed_rows", "vps", ("package", "unit", "tool"), ("nginx",), 9)]


def test_hk_inventory_a_host_alone_is_one_read_of_that_hosts_overview(srv):
    srv.engine.hosts = load_hosts(HOSTS_TOML)
    srv.engine.installed_rows_result = {**INV_ANSWER, "host": "hub", "overview": True, "left_out": ["package"]}
    code, out, _ = run_hk(["inventory", "HUB"], srv)
    assert code == 0 and out.splitlines()[0].split()[:2] == ["hub", "2621"] and "vps" not in out.split("\n")[0]
    assert inv_calls(srv) == [("installed_rows", "hub", OVERVIEW, (), None)]
    assert "900" not in out    # the counts are the host's
    del srv.engine.calls[:]
    srv.engine.installed_rows_result = INV_ANSWER    # a word that isn't a host: every kind
    code, out, _ = run_hk(["inventory", "nginx"], srv)
    assert code == 0 and inv_calls(srv) == [("installed_rows", None, (), ("nginx",), None)]


def test_hk_inventory_host_option_and_double_dash(srv):
    srv.engine.hosts = load_hosts(HOSTS_TOML)
    srv.engine.installed_rows_result = INV_ANSWER
    assert run_hk(["inventory", "--host", "vps", "nginx"], srv)[0] == 0
    assert inv_calls(srv)[-1] == ("installed_rows", "vps", (), ("nginx",), None)
    assert run_hk(["inventory", "--host=vps", "vps"], srv)[0] == 0    # the host is named: the word is a word
    assert inv_calls(srv)[-1] == ("installed_rows", "vps", (), ("vps",), None)
    assert run_hk(["inventory", "--", "vps"], srv)[0] == 0    # after --, a word is a word on every host
    assert inv_calls(srv)[-1] == ("installed_rows", None, (), ("vps",), None)
    assert run_hk(["inventory", "--", "--kind"], srv)[0] == 0    # and a dash is no option
    assert inv_calls(srv)[-1] == ("installed_rows", None, (), ("--kind",), None)
    assert "--host" in run_hk(["inventory", "-h"], srv)[1] and "--" in run_hk(["inventory", "-h"], srv)[1]
    code, out, err = run_hk(["inventory", "--host", "nowhere"], srv)
    assert code == 2 and "no host named nowhere" in err


def test_hk_inv_is_the_same_and_json_is_raw(srv):
    srv.engine.hosts = load_hosts(HOSTS_TOML)
    srv.engine.installed_rows_result = INV_ANSWER
    assert run_hk(["inv"], srv)[1] == run_hk(["inventory"], srv)[1]
    code, out, _ = run_hk(["inv", "--json"], srv)
    answer = json.loads(out)
    assert code == 0 and {k: answer[k] for k in ("rows", "total", "capped", "counts", "host", "words")} == {
        k: INV_ANSWER[k] for k in ("rows", "total", "capped", "counts", "host", "words")}
    assert answer["overview"] is True and answer["left_out"] == ["package"] and answer["kinds"] == list(OVERVIEW)
    assert inv_calls(srv)[-1] == ("installed_rows", None, OVERVIEW, (), None)
    code, out, _ = run_hk(["INV", "-h"], srv)
    assert code == 0 and "Usage: hk inventory" in out
    assert "inventory" in run_hk(["help"], srv)[1]


CHANGES = [{"host": "vps", "kind": "unit", "source": "systemd", "name": "old.service", "change": "gone",
            "version": "", "was": None, "flags": "", "at": NOW + 60},
           {"host": "vps", "kind": "package", "source": "dpkg", "name": "openssl", "change": "changed",
            "version": "3.5.2", "was": "3.5.1", "flags": "exposed:tcp/443", "at": NOW}]    # newest first
STORED = CHANGES[::-1]    # the store gives them oldest first, and the route turns them round


def test_hk_inventory_changes(srv):
    srv.engine.hosts = load_hosts(HOSTS_TOML)
    srv.engine.installed_changes_result = STORED
    code, out, _ = run_hk(["inventory", "vps", "--changes", "7d"], srv)
    call = inv_calls(srv)[-1]
    assert code == 0 and call[:2] == ("installed_changes", "vps") and call[3:] == ((), ())    # packages are in
    assert abs(time.time() - call[2] - 7 * 86400) < 60
    lines = out.splitlines()
    assert "2 changes" in lines[0] and "7d" in lines[0] and "newest first" in lines[0]
    assert lines[1].split()[2:] == ["vps", "gone", "unit", "systemd", "old.service", "-", "-"]
    assert lines[2].split()[2:] == ["vps", "changed", "package", "dpkg", "openssl", "3.5.1", "->", "3.5.2", "exposed:tcp/443"]
    code, out, _ = run_hk(["inv", "--changes=7d", "--json"], srv)
    answer = json.loads(out)
    assert code == 0 and answer["changes"] == CHANGES and "since" in answer and answer["reads"]
    code, out, err = run_hk(["inv", "--changes", "soon"], srv)
    assert code == 2 and out == "" and "changes: not a duration" in err


def test_a_changes_answer_that_is_empty_says_what_was_read(srv):
    srv.engine.hosts = load_hosts(HOSTS_TOML)
    srv.engine.installed_changes_result = []
    code, out, _ = run_hk(["inv", "--changes", "1h"], srv)    # every host read a minute ago, its first read a month ago
    assert code == 0 and out.splitlines()[0] == "nothing changed in the last 1h (all hosts)"
    code, out, _ = run_hk(["inv", "vps", "openssl", "--kind", "unit", "--changes", "1h"], srv)
    assert out.splitlines()[0] == "nothing changed in the last 1h (vps, kinds unit, matching openssl)"
    now = time.time()
    srv.engine.installed_reads_result = {"vps": (now - 12 * 86400, now - 40 * 86400), "kvm": (None, None)}
    code, out, err = run_hk(["inv", "vps", "--changes", "7d"], srv)
    assert code == 0 and "nothing changed" not in out and "last read whole 12d ago" in err    # the notes are on stderr
    assert out == "not known what changed in the last 7d (vps): no host's whole reads cover it\n"
    code, out, err = run_hk(["inv", "kvm", "--changes", "7d"], srv)
    assert code == 0 and "nothing changed" not in out and "kvm: never been read whole" in err
    assert out == "not known what changed in the last 7d (kvm): no host's whole reads cover it\n"
    code, out, err = run_hk(["inv", "--changes", "7d"], srv)    # the sentence names the host that was read, no other
    assert out.startswith("nothing changed in the last 7d (hub, ") and "vps" not in out and "kvm" not in out
    assert "vps: last read whole 12d ago" in err and "kvm: never been read whole" in err and "hub" not in err
    srv.engine.installed_reads_result = {h.name: (None, None) for h in srv.engine.hosts}
    code, out, err = run_hk(["inv", "--changes", "7d"], srv)    # nothing was ever read: no host to say it of
    assert code == 0 and "nothing changed" not in out + err and "nothing stored" not in out + err
    assert out == "not known what changed in the last 7d (all hosts): no host's whole reads cover it\n"
    assert len(err.splitlines()) == len(srv.engine.hosts) and all("never been read whole" in l for l in err.splitlines())


def test_late_hosts_are_named_after_changes_too(srv):
    srv.engine.hosts = load_hosts(HOSTS_TOML)
    srv.engine.installed_changes_result = STORED
    now = time.time()
    srv.engine.installed_reads_result = {"vps": (now - 12 * 86400, now - 40 * 86400)}
    code, out, err = run_hk(["inv", "vps", "--changes", "30d"], srv)
    assert code == 0 and "2 changes" in out.splitlines()[0] and "last read whole 12d ago" in err and "read" not in out


def inv_fleet(real_inv, read_at, base_at=None, whole=True, change=False):
    """Every host of the fleet stored `read_at` seconds ago (its first whole run `base_at`); with `change`, vps then
    gets a changed package inside any window."""
    now = time.time()
    for h in real_inv.engine.hosts:
        if base_at is not None:
            real_inv.store.inventory_apply(h.name, [("package", "dpkg", "a", "1", "")], True, now - base_at)
        real_inv.store.inventory_apply(h.name, [("package", "dpkg", "a", "1", "")], whole, now - read_at)
    if change:
        real_inv.store.inventory_apply("vps", [("package", "dpkg", "a", "2", "")], True, now - 30)


def said(real_inv, *argv):
    code, out, err = run_hk(["inv", *argv], real_inv)
    assert code == 0, err
    return out, err


def test_a_window_under_the_last_read_never_says_nothing_changed(real_inv):
    inv_fleet(real_inv, 5 * 3600, base_at=30 * 86400)    # the tool runs every 6 hours
    out, err = said(real_inv, "--changes", "1h")
    assert "nothing changed" not in out + err    # nothing was read that hour
    assert out == "not known what changed in the last 1h (all hosts): no host's whole reads cover it\n"
    assert len(err.splitlines()) == len(real_inv.engine.hosts)
    assert all("last read whole 5h ago, so what changed since is not known" in l for l in err.splitlines())
    out, err = said(real_inv, "--changes", "6h")    # a window that holds the read
    assert (out, err) == ("nothing changed in the last 6h (all hosts)\n", "")


def test_a_window_older_than_the_first_whole_read_never_says_nothing_changed(real_inv):
    inv_fleet(real_inv, 3600)    # the first read, an hour ago: for the week before it nothing can show as new
    out, err = said(real_inv, "--changes", "7d")
    assert "nothing changed" not in out + err
    assert all("first read whole 1h ago, so nothing older is known" in l for l in err.splitlines())
    assert len(err.splitlines()) == len(real_inv.engine.hosts) and out.startswith("not known what changed in the last 7d")
    out, err = said(real_inv, "--changes", "7d", "--host", "vps")
    assert "nothing changed" not in out + err and err == "vps: first read whole 1h ago, so nothing older is known\n"
    assert out == "not known what changed in the last 7d (vps): no host's whole reads cover it\n"


def test_a_run_that_isnt_whole_is_no_read_for_the_sentence(real_inv):
    inv_fleet(real_inv, 3600, whole=False)    # the package list silent: every run an hour ago was a part
    out, err = said(real_inv, "--kind", "package", "--changes", "7d")
    assert "nothing changed" not in out + err and "nothing stored" not in out + err
    assert out.startswith("not known what changed in the last 7d")
    assert all("never been read whole" in l for l in err.splitlines())


def test_a_host_read_inside_the_window_still_reads_nothing_changed_beside_the_others(real_inv):
    now = time.time()
    real_inv.store.inventory_apply("vps", [("package", "dpkg", "a", "1", "")], True, now - 30 * 86400)
    real_inv.store.inventory_apply("vps", [("package", "dpkg", "a", "1", "")], True, now - 3600)
    out, err = said(real_inv, "vps", "--changes", "7d")
    assert (out, err) == ("nothing changed in the last 7d (vps)\n", "")
    out, err = said(real_inv, "--changes", "7d")    # the others never were read: the sentence is of vps alone
    assert out == "nothing changed in the last 7d (vps)\n"
    assert "hub: never been read whole" in err and "vps: " not in err
    both = subprocess.run("%s %s --socket %s --token-file %s inv --changes 7d 2>/dev/null | head -1" % (
        sys.executable, HK / "bin" / "hk", real_inv.sock, real_inv.token_file), shell=True, capture_output=True, text=True,
        env=base_env())
    assert both.stdout == "nothing changed in the last 7d (vps)\n"    # a reader of stdout alone is not told "all hosts"


def test_changes_and_rows_print_the_notes_on_stderr_before_the_rows(real_inv):
    inv_fleet(real_inv, 5 * 86400, base_at=30 * 86400, change=True)    # vps was read whole again a moment ago
    for argv in (["--changes", "7d"], ["--kind", "package"]):
        out, err = said(real_inv, *argv)
        assert "hub: last read whole 5d ago" in err and "vps" not in err and "last read" not in out
        assert err.count("\n") == len(real_inv.engine.hosts) - 1
        assert " a " in out
    both = subprocess.run("%s %s --socket %s --token-file %s inv --kind package 2>&1 | head -1" % (
        sys.executable, HK / "bin" / "hk", real_inv.sock, real_inv.token_file), shell=True, capture_output=True, text=True,
        env=base_env())
    assert "last read whole" in both.stdout    # a cut result keeps a note


def test_a_read_with_no_row_names_the_late_host_after_its_sentence(real_inv):
    inv_fleet(real_inv, 5 * 86400, base_at=30 * 86400)
    out, err = said(real_inv, "nosuchname")
    assert out == "no row matches (all hosts, matching nosuchname)\n"
    assert "hub: last read whole 5d ago, so its rows are as of then" in err.splitlines()    # first, on stderr, as with rows


def test_json_carries_the_states(real_inv):
    inv_fleet(real_inv, 3600)
    for argv in (["--changes", "7d"], []):
        answer = json.loads(said(real_inv, "--json", *argv)[0])
        assert {r["state"] for r in answer["reads"]} == ({"new"} if argv else {"fresh"})
        assert {"host", "at", "base", "age", "base_age", "state"} == set(answer["reads"][0])


def test_a_cut_changes_answer_counts_all_of_them_in_its_header(real_inv):
    inv_fleet(real_inv, 3600, base_at=30 * 86400)
    now = time.time()
    for n, version in enumerate("234"):
        real_inv.store.inventory_apply("vps", [("package", "dpkg", "a", version, "")], True, now - 60 * (5 - n))
    out, err = said(real_inv, "--changes", "7d", "--limit", "1")
    assert out.splitlines()[0] == "3 changes in the last 7d, newest first" and len(out.splitlines()) == 2
    assert err.startswith("showing 1 of 3")


def test_a_name_with_control_characters_is_safe_on_a_terminal(srv):
    srv.engine.hosts = load_hosts(HOSTS_TOML)
    bad = "\x1b]0;owned\x07/opt/\x1b[31mx\nfake row\x9b1m\u202e\u2028 and more\U000e0041"
    row = {**INV_ROW, "name": bad, "version": "1\x1b[2J", "flags": "\x07running", "source": "pr\roc"}
    srv.engine.installed_rows_result = {**INV_ANSWER, "rows": [row], "counts": {"h\x1bost": {"binary": 1}}}
    srv.engine.installed_changes_result = [{"host": "h\x1bub", "kind": "binary", "source": "proc", "name": bad,
                                            "change": "changed", "version": "2\x1b[2J", "was": "1\x07", "flags": "\x1b",
                                            "at": NOW}]
    for argv in (["inv"], ["inv", "--changes", "1d"]):
        code, out, _ = run_hk(argv, srv)
        assert code == 0 and "�" in out
        assert not re.search("[\x00-\x09\x0b-\x1f\x7f-\x9f\u202e\u2028\u2029\U000e0000-\U000e007f]", out)
        assert len(out.splitlines()) == len(out.split("\n")) - 1    # str.splitlines() sees the lines `\n` makes
        assert "fake row" in [l for l in out.splitlines() if "fake row" in l and "�" in l][0]    # on the row's line
    assert json.loads(run_hk(["inv", "--json"], srv)[1])["rows"][0]["name"] == bad    # --json stays raw


def test_hk_inventory_a_capped_read_says_so_on_stderr_before_the_rows(srv):
    srv.engine.installed_rows_result = {**INV_ANSWER, "total": 2621, "capped": True}
    r = subprocess.run([sys.executable, str(HK / "bin" / "hk"), "--socket", srv.sock, "--token-file", srv.token_file,
                        "inv", "--kind", "package"], capture_output=True, text=True, env=base_env())
    assert r.returncode == 0 and r.stderr.startswith("showing 1 of 2621") and "--limit" in r.stderr
    assert "showing" not in r.stdout and "tunneld" in r.stdout
    both = subprocess.run("%s %s --socket %s --token-file %s inv --kind package 2>&1" % (
        sys.executable, HK / "bin" / "hk", srv.sock, srv.token_file), shell=True, capture_output=True, text=True,
        env=base_env())
    assert both.stdout.splitlines()[0].startswith("showing 1 of 2621")    # first, where a cut result keeps it
    out = run_hk(["inv", "--kind", "package", "--json"], srv)[1]
    assert json.loads(out)["capped"] is True and json.loads(out)["total"] == 2621


def test_a_capped_changes_answer_says_so_too(srv):
    srv.engine.hosts = load_hosts(HOSTS_TOML)
    srv.engine.installed_changes_result = STORED    # the route keeps the newest `limit`
    code, out, err = run_hk(["inv", "--changes", "1d", "--limit", "1"], srv)
    assert code == 0 and err.startswith("showing 1 of 2") and "--limit" in err and "old.service" in out
    assert "openssl" not in out and out.splitlines()[0].startswith("2 changes in the last 1d")


def test_hk_inventory_empty_answers_say_what_they_know(srv):
    srv.engine.installed_rows_result = {**INV_ANSWER, "rows": [], "total": 0, "counts": {}}
    code, out, _ = run_hk(["inv"], srv)
    assert code == 0 and out == "nothing stored yet: the inventory tool stores rows when a scheduled run ends\n"
    srv.engine.hosts = load_hosts(HOSTS_TOML)
    srv.engine.installed_rows_result = {**INV_ANSWER, "rows": [], "total": 0, "counts": {"hub": {"unit": 1}}}
    code, out, _ = run_hk(["inv", "hub", "nosuchname"], srv)
    assert code == 0 and out == "no row matches (hub, matching nosuchname)\n"
    srv.engine.installed_rows_result = {**INV_ANSWER, "rows": [], "total": 0, "counts": {"hub": {"unit": 1}}}
    code, out, _ = run_hk(["inv", "kvm"], srv)
    assert code == 0 and "kvm" in out and "nothing stored" in out and "hub" not in out


@pytest.mark.parametrize("argv", [["inv", "--limit", "0"], ["inv", "--limit", "-5"], ["inv", "--limit", "x"],
                                  ["inv", "--changes", "1d", "--limit", "0"]])
def test_hk_inventory_limit_must_be_a_whole_number_above_zero(srv, argv):
    code, out, err = run_hk(argv, srv)
    assert (code, out) == (2, "") and "limit" in err and "Traceback" not in err and inv_calls(srv) == []


@pytest.mark.parametrize("limit", ["9" * 4301, "1" + "0" * 5000, "0" * 5000, "-" + "9" * 5000],
                         ids=["nines", "power-of-ten", "zeros", "negative"])
def test_hk_inventory_a_limit_of_thousands_of_digits_is_refused_like_any_other(srv, limit):
    r = subprocess.run([sys.executable, str(HK / "bin" / "hk"), "--socket", srv.sock, "--token-file", srv.token_file,
                        "inv", "--limit", limit], capture_output=True, text=True, env=base_env())
    assert r.returncode == 2 and r.stdout == "" and "Traceback" not in r.stderr and "limit" in r.stderr
    assert inv_calls(srv) == []


@pytest.mark.parametrize("argv", [["inv", "--kind", b"caf\xe9"], ["inv", "--changes", b"caf\xe9"],
                                  ["inv", "--limit", b"caf\xe9"], ["inv", b"caf\xe9"], ["inv", "--host", b"caf\xe9"]])
def test_hk_inventory_bytes_that_arent_utf8_make_no_traceback(srv, argv):
    r = subprocess.run([sys.executable, str(HK / "bin" / "hk"), "--socket", srv.sock, "--token-file", srv.token_file,
                        *argv], capture_output=True, env=base_env())
    assert r.returncode in (0, 2) and b"Traceback" not in r.stderr, r.stderr
    if argv[1] == b"caf\xe9":
        assert inv_calls(srv)[-1] == ("installed_rows", None, (), ("caf�",), None)


# -- hk suggest, the taps on a suggestion, hk show --suggestions ---------------------------------------------------

def _scout(srv):
    cid = srv.engine.cases.open_scout(time.time())
    srv.engine.cases.store.update_case(cid, agent_state="running")
    return cid


def _suggest(srv, argv, scout=None, input=None):
    return run_hk(["suggest", *argv], srv, env={"HK_CASE": str(_scout(srv) if scout is None else scout)}, input=input)


def _filed(store, key="idea-a"):
    return store.suggestion_by_key(key)


def _idea(srv, key="idea-a", **kw):
    return srv.engine.cases.suggest(_scout(srv), key=key, title="Title of " + key, body="A body", now=time.time(), **kw)


def test_hk_suggest_reads_a_heredoc_whole(srv, book):
    body = "line one\n`uname -r` and $HOME\nit's at https://example.com/a?b=1&c=2\n\nthe end"
    code, out, err = _suggest(srv, ["--key", "idea-a", "--title", "A title", "-"], input=body + "\n")
    case = _filed(book)
    assert (code, out, err) == (0, "case %d: filed\n" % case["id"], "")
    assert (case["title"], case["evidence"]) == ("A title", body)


def test_hk_suggest_body_words(srv, book):
    code, out, _ = _suggest(srv, ["--key=Idea A", "--TITLE=A title", "--host", "vps", "--host=web1", "--json",
                                  "two", "words"])
    case = _filed(book)
    assert code == 0 and json.loads(out) == {"case": case["id"]}
    assert (case["evidence"], case["host"], case["card"]) == ("two words", "vps", "vps, web1")
    code, _, _ = _suggest(srv, ["--key", "b", "--title", "t", "--", "--dashes", "lead", "this"])
    assert code == 0 and _filed(book, "b")["evidence"] == "--dashes lead this"
    code, _, _ = _suggest(srv, ["--key", "c", "--title", "t", "-", "a", "bullet"])
    assert code == 0 and _filed(book, "c")["evidence"] == "- a bullet"


def test_hk_suggest_options_end_at_the_first_word(srv, book):
    code, _, _ = _suggest(srv, ["--key", "a", "--title", "b", "--security", "is", "the", "word"])
    assert code == 0
    assert (_filed(book, "a")["evidence"], _filed(book, "a")["kind"]) == ("is the word", "security")
    code, _, _ = _suggest(srv, ["--key", "c", "--title", "b", "the", "word", "--security", "--json", "--socket", "/x"])
    assert code == 0
    assert (_filed(book, "c")["evidence"], _filed(book, "c")["kind"]) == ("the word --security --json --socket /x",
                                                                          "suggestion")
    code, _, err = _suggest(srv, ["--key", "d", "--title", "b", "--securty", "word"])
    assert code == 2 and "unknown option: --securty" in err and _filed(book, "d") is None


def test_a_title_naming_socket_stays_a_title(srv, book):
    code, _, _ = _suggest(srv, ["--key", "a", "--title", "--socket x", "--again", "--token-file y", "--host", "vps", "text"])
    assert code == 0 and _filed(book, "a")["title"] == "--socket x"
    code, _, err = _suggest(srv, ["--title", "--socket", "--key", "--token-file", "text"])    # a value is no option
    assert code == 2 and "a key starts with a letter or digit" in err    # the server read it as the key it was given


def test_hk_suggest_needs_hk_case(srv, book):
    argv = ["suggest", "--key", "a", "--title", "b", "text"]
    for env in ({}, {"HK_CASE": "x"}, {"HK_CASE": "٣"}):
        code, out, err = run_hk(argv, srv, env=env)
        assert code == 2 and out == "" and "HK_CASE" in err and err.splitlines()[-1].startswith("Usage: hk suggest")
    assert _filed(book, "a") is None


@pytest.mark.parametrize("argv,word", [(["--title", "b", "text"], "--key"), (["--key", "a", "text"], "--title"),
                                       (["--key", "a", "--title", "b"], "body")])
def test_hk_suggest_says_what_is_missing(srv, book, argv, word):
    code, out, err = _suggest(srv, argv)
    assert code == 2 and out == "" and word in err and err.splitlines()[-1].startswith("Usage: hk suggest")


def test_hk_suggest_prints_the_servers_words(srv, book):
    scout = _scout(srv)
    assert _suggest(srv, ["--key", "a", "--title", "b", "text"], scout)[0] == 0
    code, out, err = _suggest(srv, ["--key", "a", "--title", "b", "text"], scout)
    assert code == 2 and out == "" and "a is open already" in err and "Usage" not in err
    code, _, err = _suggest(srv, ["--key", "c", "--title", "b", "--host", "nowhere", "text"], scout)
    assert code == 2 and "unknown host" in err
    code, _, err = _suggest(srv, ["--key", "c", "--title", "b", "text"], 999999)
    assert code == 2 and "only a running scout turn" in err


def test_hk_suggest_leaves_the_body_limit_to_the_server(srv, book):
    srv.engine.cases.config = dataclasses.replace(srv.engine.cases.config, scout=ScoutConfig(max_new=20))
    code, out, err = _suggest(srv, ["--key", "a", "--title", "b", "-"], input="x" * 20000)
    assert code == 0 and err == ""    # no body limit of its own since 2026-11-07: only the route's 64 KiB
    code, out, err = _suggest(srv, ["--key", "d", "--title", "b", "-"], input="x" * 200000)
    assert code == 2 and out == "" and "over 64 KiB" in err and _filed(book, "d") is None


@pytest.mark.parametrize("size", [2_000_000, 10_000_000])
def test_hk_suggest_past_what_the_route_reads_still_gets_its_answer(srv, book, size):
    code, out, err = _suggest(srv, ["--key", "a", "--title", "b", "-"], input="x" * size)
    assert code == 2 and out == "" and "over 64 KiB" in err and _filed(book, "a") is None


def test_a_send_cut_with_no_answer_is_down(tmp_path):
    token = tmp_path / "token"
    token.write_text(TOKEN + "\n")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(str(tmp_path / "s"))
        server.listen(1)
        threading.Thread(target=lambda: server.accept()[0].close(), daemon=True).start()
        with pytest.raises(cli.Fail) as e:
            cli.Client(str(tmp_path / "s"), token).post_json("/api/suggest", {"body": "x" * 2_000_000})
    assert e.value.code == 3 and "not answering" in str(e.value)


def test_hk_suggest_withdraw_takes_one_back_with_its_reason(srv, book):
    scout = _scout(srv)
    cid, other = (srv.engine.cases.suggest(scout, key=key, title="t", body="b", now=time.time()) for key in ("a", "c"))
    assert _suggest(srv, ["--withdraw", str(cid), "it", "was", "--done", "today"], scout) == (0, "case %d: withdrawn\n" % cid, "")
    assert book.case(cid)["close_reason"] == "withdrawn: it was --done today"
    code, out, _ = _suggest(srv, ["--json", "--withdraw=#%d" % other, "-"], scout, input="moot: `x` is gone\n")
    assert (code, json.loads(out)) == (0, {"case": other})
    assert book.case(other)["close_reason"] == "withdrawn: moot: `x` is gone"
    code, out, err = _suggest(srv, ["--withdraw", str(cid), "again"], scout)
    assert code == 2 and out == "" and "still waiting as it was filed" in err and "Usage" not in err


@pytest.mark.parametrize("argv, word", [(["--withdraw", "5"], "reason"), (["--withdraw", "x", "why"], "case id"),
                                        (["--withdraw", "5", "--key", "a", "why"], "not with --key"),
                                        (["--security", "--withdraw", "5", "why"], "not with --security")])
def test_hk_suggest_withdraw_says_what_is_wrong(srv, book, argv, word):
    code, out, err = _suggest(srv, argv)
    assert code == 2 and out == "" and word in err and "Usage: hk suggest" in err


def test_hk_suggest_help_needs_no_case(srv):
    code, out, _ = run_hk(["suggest", "-h"], srv)
    assert code == 0 and "hk suggest --key KEY --title TITLE" in out
    assert "hk suggest" in run_hk(["--help"], srv)[1]


def test_hk_case_dismisses_a_fold_by_the_list_hk_prints(srv, book):
    cids = [_rule_case(book, source="event", kind="capture", title="Call Trace", ident="event:%d" % i) for i in range(8)]
    a, b, c, d, e, f, g, h = cids
    for argv in (["case", "%d-%d,%d" % (a, b, d), "dismiss"],    # one word, as typed
                 ["case", "%d," % c, "%d" % e, "dismiss", "seen", "it"],    # pasted across words, then a reason
                 ["case", "%d," % f, "%d," % g, "%d" % h, "dismiss"]):    # three pieces, as hk status prints them
        assert run_hk(argv, srv)[0] == 0, argv
    assert run_hk(["case", "%d-%d,%d" % (a, b, d), "dismiss"], srv)[1] == \
        "closed already: hub: Call Trace (cases %d-%d, %d)\n" % (a, b, d)
    assert srv.engine.calls[-4:-1] == [("dismiss_cases", [a, b, d], ""), ("dismiss_cases", [c, e], "seen it"),
                                       ("dismiss_cases", [f, g, h], "")]
    assert all(book.case(x)["closed"] is not None for x in cids)
    assert book.case(e)["close_reason"] == "dismissed: seen it"
    code, out, err = run_hk(["case", "[cases %d-%d, %d]" % (a, b, d), "dismiss"], srv)    # hk's own tag, quoted
    assert (code, out, err) == (0, "closed already: hub: Call Trace (cases %d-%d, %d)\n" % (a, b, d), "")
    code, out, _ = run_hk(["case", "[cases", "%d-%d," % (a, b), "%d," % d, "%d]" % f, "dismiss"], srv)    # unquoted
    assert code == 0 and srv.engine.calls[-1] == ("dismiss_cases", [a, b, d, f], "")
    more = [_rule_case(book, source="event", kind="capture", title="Call Trace", ident="event:x%d" % i) for i in range(2)]
    assert run_hk(["case", "%d,%d" % tuple(more), "dismiss"], srv)[1] == "2 notes dismissed: hub: Call Trace\n"
    rule = _rule_case(book)
    code, out, err = run_hk(["case", "%d,%d" % (a, rule), "dismiss"], srv)    # a list is one fold
    assert code == 2 and "case %d (hub: restic backup failed) is not in the fold" % rule in err
    before = len(srv.engine.calls)
    for argv in (["case", "%d,%d" % (a, b), "noise"], ["case", "%d-%d" % (b, a), "dismiss"],
                 ["case", "1-100000", "dismiss"]):    # too many for one request: refused before anything is built
        code, out, err = run_hk(argv, srv)
        assert code == 2 and out == "" and err.splitlines()[-1].startswith("Usage: hk case"), argv
    assert "names 100000 cases, more than one request carries" in run_hk(["case", "1-100000", "dismiss"], srv)[2]
    assert len(srv.engine.calls) == before    # nothing was sent


def test_hk_case_takes_its_own_single_note_tag(srv, book):
    """`[case 41]` is what hk status prints after a note that is no fold: the tag, and its words, work as the id does."""
    a, b, c, d, e = [_rule_case(book, source="event", kind="capture", title="disk stall", ident="event:solo%d" % i)
                     for i in range(5)]
    for cid, argv in ((a, ["case", "[case %d]" % a, "dismiss"]),    # hk's tag, quoted
                      (b, ["case", "[case", "%d]" % b, "dismiss"]),    # pasted unquoted: two words
                      (c, ["case", "case %d" % c, "dismiss", "seen", "it"]),    # the word and the id, then a reason
                      (d, ["case", "dismiss", "[case %d]" % d])):    # the id last, as a bare one may be
        assert run_hk(argv, srv) == (0, "case %d: dismissed\n" % cid, ""), argv
    assert [book.case(x)["closed"] is not None for x in (a, b, c, d, e)] == [True, True, True, True, False]
    assert book.case(c)["close_reason"] == "dismissed: seen it"
    assert run_hk(["case", "[case %d]" % a, "dismiss"], srv)[1].startswith("case %d: closed already" % a)    # a repeat
    assert run_hk(["case", "%d" % e, "dismiss"], srv)[1] == "case %d: dismissed\n" % e    # a bare number, as it was
    for argv in (["case", "[case %d]" % a], ["case", "[case", "%d]" % a]):    # shown, not tapped
        code, out, err = run_hk(argv, srv)
        assert code == 0 and err == "" and out.startswith("case %d" % a), argv
    before = len(srv.engine.calls)
    for typo in ("[cas 41]", "[case 41x]", "[case]", "[case 41 42]", "kase 41", "[case 1234567890123]"):
        code, out, err = run_hk(["case", typo, "dismiss"], srv)
        assert code == 2 and out == "" and err.splitlines()[-1].startswith("Usage: hk case"), typo
    assert len(srv.engine.calls) == before    # nothing was sent


def test_a_huge_typed_range_is_refused_without_building_it():
    from hkcore import cli
    with pytest.raises(cli.UsageError, match="names 999999999999 cases"):
        cli._case_list("1-999999999999")    # a list this size would take terabytes: it is counted, never built
    assert cli._case_list("[cases 1-3, 5]") == [1, 2, 3, 5]
    assert cli._joined(["12-13,", "15-21,", "25", "dismiss", "5,", "6"]) == ["12-13, 15-21, 25", "dismiss", "5,", "6"]


def test_hk_case_dismiss_reason_with_a_number(srv, book):
    cid = _idea(srv)
    code, out, err = run_hk(["case", str(cid), "dismiss", "not", "since", "2025"], srv)
    assert (code, out, err) == (0, "case %d: dismissed\n" % cid, "")
    assert book.case(cid)["close_reason"] == "dismissed: not since 2025"


def test_a_dismiss_reason_keeps_its_dashes(srv, book):
    first, second, third = _idea(srv), _idea(srv, "idea-b"), _idea(srv, "idea-c")
    assert run_hk(["case", str(first), "dismiss", "use", "--dry-run", "--socket", "--json"], srv)[:2] == (
        0, "case %d: dismissed\n" % first)
    assert book.case(first)["close_reason"] == "dismissed: use --dry-run --socket --json"
    code, out, _ = run_hk(["case", str(second), "dismiss", "--json", "a", "reason"], srv)    # before the words, an option
    assert (code, json.loads(out)) == (0, {"ok": True})
    assert book.case(second)["close_reason"] == "dismissed: a reason"
    code, _, err = run_hk(["case", str(third), "dismiss", "--jsno", "a", "reason"], srv)
    assert code == 2 and "unknown option: --jsno" in err and book.case(third)["closed"] is None


def test_hk_case_accept_and_task_synonyms(srv, book):
    srv.engine.cases.config = dataclasses.replace(srv.engine.cases.config, scout=ScoutConfig(max_new=20))
    for word in ("accept", "Accepted"):
        cid = _idea(srv, "idea-" + word.lower())
        assert run_hk(["case", str(cid), word], srv)[:2] == (0, "case %d: accepted\n" % cid)
        assert book.case(cid)["idea"] == "accepted"
    assert run_hk(["case", str(cid), "accept"], srv)[:2] == (0, "case %d: accepted already\n" % cid)
    assert [c for c in srv.engine.calls if c == ("accept_case", cid)] == [("accept_case", cid)] * 2
    for n, argv in enumerate((["task"], ["make-it-a-task"], ["make", "it", "a", "task"], ["Make_It_A_Task"])):
        cid = _idea(srv, "task-%d" % n)
        assert run_hk(["case", str(cid), *argv], srv)[:2] == (0, "case %d: kept as a task\n" % cid), argv
        assert book.case(cid)["idea"] == "task"
    cid = _idea(srv, "either-order")
    assert run_hk(["case", "task", str(cid)], srv)[0] == 0 and book.case(cid)["idea"] == "task"


def test_dismiss_on_a_closed_idea_says_so_not_dismissed(srv, book):
    cid = _idea(srv)
    assert run_hk(["case", str(cid), "dismiss"], srv)[:2] == (0, "case %d: dismissed\n" % cid)
    code, out, err = run_hk(["case", str(cid), "dismiss", "never", "on", "this", "host"], srv)
    assert (code, out, err) == (0, "case %d: closed already (dismissed): the reason wasn't kept\n" % cid, "")
    assert book.case(cid)["close_reason"] == "dismissed"
    assert run_hk(["case", str(cid), "dismiss"], srv)[:2] == (0, "case %d: closed already (dismissed)\n" % cid)


def test_a_dismiss_of_a_closed_case_shows_how_it_closed_as_the_detail_does(srv, book):
    cid = srv.engine.cases.open_note("a note", now=time.time(), host="hub")
    book.update_case(cid, closed=time.time(), close_reason="settled by %s" % MODEL)
    code, out, err = run_hk(["case", str(cid), "dismiss"], srv)
    assert (code, out, err) == (0, "case %d: closed already (settled by owl)\n" % cid, "")


def test_a_reason_on_accept_or_task_says_it_was_not_kept(srv, book):
    cid = _idea(srv)
    code, out, err = run_hk(["case", str(cid), "task", "for", "monday"], srv)
    assert (code, out) == (0, "case %d: kept as a task\n" % cid) and "only with resolve and dismiss" in err


def test_hk_case_on_a_note_is_the_servers_words(srv, book):
    cid = srv.engine.cases.open_note("a note", now=time.time(), host="hub")
    code, out, err = run_hk(["case", str(cid), "accept"], srv)
    assert code == 2 and out == "" and "not an open suggestion" in err and "Usage" not in err


def test_hk_show_suggestions(real_inv):
    cases = real_inv.engine.cases
    scout = _scout(real_inv)
    waiting = cases.suggest(scout, key="one", title="Waiting \x1b[31mone", body="b", hosts=["vps", "web1"], now=time.time())
    task = cases.suggest(scout, key="two", title="Kept for later", body="b", now=time.time())
    cases.make_task(task, time.time())
    accepted = cases.suggest(scout, key="three", title="Being done", body="b", now=time.time())
    cases.accept(accepted, time.time())
    code, out, err = run_hk(["show", "--suggestions"], real_inv)
    assert code == 0 and err == ""
    lines = out.splitlines()
    assert lines[1].startswith("  %d vps, web1 " % waiting) and lines[1].endswith("Waiting [31mone")    # filed clean
    assert lines[0] == "Waiting:" and lines[2] == "Tasks:" and lines[3].endswith("Kept for later") and len(lines) == 4
    code, out, _ = run_hk(["show", "--suggestions", "--json"], real_inv)
    data = json.loads(out)
    assert code == 0 and [c["id"] for c in data["waiting"]] == [waiting] and [c["id"] for c in data["tasks"]] == [task]
    code, _, err = run_hk(["show", "--suggestions", str(waiting)], real_inv)
    assert code == 2 and err.splitlines()[-1].startswith("Usage: hk show")


def test_hk_show_suggestions_says_when_there_are_none(real_inv):
    assert run_hk(["show", "--suggestions"], real_inv)[:2] == (0, "No suggestions waiting.\n")


@pytest.mark.parametrize("kept", [False, True])
def test_hk_show_suggestions_leaves_out_one_that_needs_you(real_inv, kept):
    """One that counts a problem that came back is a row under Needs you in `hk status`, so it is not listed as
    waiting too, as on the page and in the verdict."""
    cases = real_inv.engine.cases
    cid = cases.suggest(_scout(real_inv), key="stall", title="A disk has stalled", body="b", now=time.time())
    if kept:
        cases.make_task(cid, time.time())
    real_inv.store.add_line(cid, time.time(), "again", "case 9: a short stall")    # what a counted repeat writes
    assert run_hk(["show", "--suggestions"], real_inv)[:2] == (0, "No suggestions waiting.\n")


# -- hk scout ---------------------------------------------------------------------------------------------------------


def test_hk_scout_prints_its_case(srv):
    code, out, err = run_hk(["scout"], srv)
    assert (code, err) == (0, "") and "case 7" in out
    code, out, _ = run_hk(["scout", "--json"], srv)
    assert code == 0 and json.loads(out) == {"case": 7}


def test_hk_scout_says_when_it_can_not(srv):
    srv.engine.agent.scout_result = ScoutBusy("a scout is running on case 3")
    code, out, err = run_hk(["scout"], srv)
    assert (code, out) == (2, "") and "case 3" in err
    srv.engine.agent.scout_result = AgentOff("no [agent] command in the config")
    code, _, err = run_hk(["scout"], srv)
    assert code == 1 and "[agent] command" in err


def test_hk_scout_takes_no_words(srv):
    code, _, err = run_hk(["scout", "now"], srv)
    assert code == 2 and "Usage: hk scout" in err
    code, out, _ = run_hk(["scout", "-h"], srv)
    assert code == 0 and "Usage: hk scout" in out


def test_watch_reads_the_rows_each_frame_and_one_shot_passes_none(monkeypatch):
    """The watch view fits each frame to the rows the terminal has then (a resized window refits); one-shot output
    is the whole view, for the scrollback."""
    from test_hk_term import tall_status
    seen, sizes = [], iter([(120, 30), (120, 30), (120, 50), (120, 50)])    # columns then rows read per frame
    monkeypatch.setattr(cli.shutil, "get_terminal_size", lambda fallback=None: os.terminal_size(next(sizes)))
    real = cli.term.render_dashboard

    def render(*a, **kw):
        seen.append(kw.get("rows"))
        return real(*a, **kw)
    monkeypatch.setattr(cli.term, "render_dashboard", render)
    monkeypatch.setattr(cli.signal, "signal", lambda *a: None)
    monkeypatch.setattr(cli, "_leave_on_ctrl_c", lambda *a, **k: None)
    client = SimpleNamespace(get_json=lambda path: tall_status() if path == "/api/status" else [])
    frames = []

    class Done(Exception):
        pass

    def say(text, file=None):
        if text.startswith("\x1b[H\x1b[2J"):
            frames.append(text[len("\x1b[H\x1b[2J"):])
            if len(frames) == 2:
                raise Done
    monkeypatch.setattr(cli, "say", say)
    monkeypatch.setattr(cli.time, "sleep", lambda s: None)
    opts = cli.parse_dashboard(["-n", "1", "--no-color"], prog="hwstat")
    with pytest.raises(Done):
        cli.cmd_dashboard(client, opts, "hwstat")
    assert seen == [30, 50]
    assert [len(f.splitlines()) for f in frames] == [29, 49] and "more lines: run without -n" in frames[0]

    seen.clear()
    out = []
    monkeypatch.setattr(cli, "say", lambda text, file=None: out.append(text))
    sizes = iter([(120, 30)] * 4)
    assert cli.cmd_dashboard(client, cli.parse_dashboard(["--no-color"], prog="hwstat"), "hwstat") == 0
    assert seen == [None] and len(out[0].splitlines()) > 30 and "more lines" not in out[0]


def test_a_read_that_fails_under_watch_leaves_the_last_frame_with_a_line_why(monkeypatch):
    """As the page and hk tui do: a restart of housekeepd used to clear the screen to one line. The frame filled the
    terminal: its last line gives way, so the verdict isn't scrolled off the top."""
    from test_hk_term import tall_status
    down = []

    def get_json(path):
        if path != "/api/status":
            return []
        if down:
            raise cli.Fail(3, "housekeepd is not answering on /run/hk.sock " + "x" * 200)
        return tall_status()
    monkeypatch.setattr(cli.signal, "signal", lambda *a: None)
    monkeypatch.setattr(cli, "_leave_on_ctrl_c", lambda *a, **k: None)
    monkeypatch.setattr(cli.shutil, "get_terminal_size", lambda fallback=None: os.terminal_size((120, 30)))
    frames = []

    class Done(Exception):
        pass

    def say(text, file=None):
        frames.append(text.removeprefix("\x1b[H\x1b[2J").splitlines())
        down[:] = [1] if len(frames) in (1, 2) else []
        if len(frames) == 4:
            raise Done
    monkeypatch.setattr(cli, "say", say)
    monkeypatch.setattr(cli.time, "sleep", lambda s: None)
    with pytest.raises(Done):
        cli.cmd_dashboard(SimpleNamespace(get_json=get_json), cli.parse_dashboard(["-n", "1", "--no-color"]), "hk")
    first, blip, again, back = frames
    assert len(first) == 29 and first[0] == "2 things need you · 1 note" and back == first
    assert blip == again and blip[:28] == first[:28] and len(blip) == 29    # no taller than a frame, twice alike
    assert blip[28].startswith("hk: housekeepd is not answering on /run/hk.sock xxx") and len(blip[28]) == 120


def test_watch_turns_autowrap_off_with_the_cursor_and_puts_both_back(monkeypatch):
    """A line a terminal draws wider than computed would wrap onto a row of its own and push the verdict off the top;
    with autowrap off it is cut at the edge. Every way out restores it, and a pipe gets no codes at all."""
    from test_hk_term import tall_status
    client = SimpleNamespace(get_json=lambda path: tall_status() if path == "/api/status" else [])
    monkeypatch.setattr(cli.signal, "signal", lambda *a: None)
    monkeypatch.setattr(cli.shutil, "get_terminal_size", lambda fallback=None: os.terminal_size((120, 30)))
    ctrl_c = []
    monkeypatch.setattr(cli, "_leave_on_ctrl_c", lambda *a, **k: ctrl_c.append(a))

    class Stop(BaseException):
        """What ends the loop: SIGTERM's SystemExit, a Fail out of the first frame, anything."""

    def run(tty, stop):
        said = []
        monkeypatch.setattr(cli, "say", lambda text, file=None: said.append(text))
        monkeypatch.setattr(cli.sys, "stdout", SimpleNamespace(isatty=lambda: tty))

        def sleep(s):
            raise stop
        monkeypatch.setattr(cli.time, "sleep", sleep)
        with pytest.raises(type(stop)):
            cli.cmd_dashboard(client, cli.parse_dashboard(["-n", "1", "--no-color"], prog="hwstat"), "hwstat")
        return said

    for stop in (Stop(), SystemExit(0), KeyboardInterrupt()):
        said = run(True, stop)
        assert said[0] == "\x1b[?25l\x1b[?7l" and said[-1] == "\x1b[?7h\x1b[?25h", stop    # off first, on last
        assert said[1].startswith("\x1b[H\x1b[2J")
    assert ctrl_c[-1] == (0, b"\x1b[?7h\x1b[?25h")    # what Ctrl-C writes before it ends the process
    said = run(False, Stop())
    assert not any("\x1b[?" in t for t in said) and ctrl_c[-1] == (0, b"")    # not a terminal: no codes

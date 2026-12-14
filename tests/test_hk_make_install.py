"""`make install` (the public Makefile), staged into a DESTDIR. These tests aim never to touch the live system: _make
checks the dry run before every real run (each absolute path `make -n` prints is under DESTDIR), and a systemctl that
always fails is first on PATH, so a call that slipped through could not reload or restart anything. The check reads
only the printed absolute paths: a relative write, a path built at run time with its slash inside the quotes
(`"$$P/y"`) or `DESTDIR/../x` is beyond it. The complete guard is a read-only root; until then run this suite in a
container, as nobody."""
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess

from hk_testlib import HK

SHIPPED = ("hkcore", "tools", "web", "bin")


def _env(tmp_path, **extra):
    stub = tmp_path / "stub-bin"
    stub.mkdir(exist_ok=True)
    log = tmp_path / "systemctl.log"
    (stub / "systemctl").write_text('#!/bin/sh\necho "$@" >> %s\nexit 1\n' % shlex.quote(str(log)))
    (stub / "systemctl").chmod(0o755)
    # GIT_OPTIONAL_LOCKS=0: without it the Makefile's `git status` refreshes (rewrites) the checkout's .git/index,
    # which as root on the host changes the live checkout
    path = "%s:%s" % (stub, os.environ.get("PATH", "/usr/bin:/bin"))
    env = dict(os.environ, PATH=path, GIT_OPTIONAL_LOCKS="0", **extra)
    return env, log


def _make(dest, env, *args):
    """`make [args] install DESTDIR=dest`. Every real run (no -n) is made only after a dry run with the same args has
    shown that each absolute path `make -n` prints is under dest, so no test can skip the check: a recipe line that lost
    its $(DESTDIR) would otherwise write the live install when the suite runs as root."""
    if "-n" not in args:
        _dry_run_stays_under(dest, env, *args)
    return subprocess.run(["make", "--no-print-directory", "-C", str(HK), *args, "install", "DESTDIR=%s" % dest],
                          env=env, capture_output=True, text=True, timeout=120)


def _dry_run_stays_under(dest, env, *args):
    """`make -n install` prints only absolute paths under DESTDIR (and /dev/null for silenced git errors)."""
    r = _make(dest, env, "-n", *args)
    assert r.returncode == 0, r.stderr
    words = re.split(r"[\s;|&<>(){}\"'=]+", r.stdout)
    outside = [w for w in words if w.startswith("/") and w not in ("/dev/null", str(dest))
               and not w.startswith(str(dest) + "/")]
    assert outside == [], outside
    assert "systemctl" in r.stdout    # the reload is in the recipe, behind the DESTDIR check


def _mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def test_make_install_stages_the_layout(tmp_path):
    dest = tmp_path / "root"
    env, log = _env(tmp_path)
    r = _make(dest, env)
    assert r.returncode == 0, r.stdout + r.stderr
    lib = dest / "usr/local/lib/housekeepd"
    assert sorted(p.name for p in lib.iterdir()) == sorted(SHIPPED + ("VERSION",))
    assert not list(lib.rglob("__pycache__")) and not list(lib.rglob("tests"))
    assert (lib / "hkcore" / "engine.py").read_bytes() == (HK / "hkcore" / "engine.py").read_bytes()
    assert (lib / "tools" / "_lib" / "hktool.py").is_file() and os.access(lib / "bin" / "housekeepd", os.X_OK)
    version = (lib / "VERSION").read_text()
    assert re.fullmatch(r"([0-9a-f]{40}( dirty)?|unknown)\n", version), version
    unit = dest / "etc/systemd/system/housekeepd.service"
    assert unit.read_bytes() == (HK / "systemd" / "housekeepd.service").read_bytes() and _mode(unit) == 0o644
    for name in ("hk", "hwstat"):    # hwstat is hk under another name: the dashboard with hwstat's options
        cli = dest / "usr/local/bin" / name
        assert cli.read_bytes() == (HK / "bin" / "hk").read_bytes() and _mode(cli) == 0o755
    etc = dest / "etc/housekeepd"
    assert _mode(etc) == 0o700
    assert (etc / "housekeepd.toml").read_bytes() == (HK / "housekeepd.toml.example").read_bytes()
    assert (etc / "hosts.toml").read_bytes() == (HK / "hosts.toml.example").read_bytes()
    assert _mode(etc / "housekeepd.toml") == 0o600 and _mode(etc / "hosts.toml") == 0o644
    assert not log.exists()    # DESTDIR set: no reload, no restart


def test_the_system_prompt_file_ships(tmp_path):
    dest = tmp_path / "root"
    env, _ = _env(tmp_path)
    r = _make(dest, env)
    assert r.returncode == 0, r.stdout + r.stderr
    core = dest / "usr/local/lib/housekeepd/hkcore"
    assert (core / "agentrules.py").is_file()
    assert (core / "agent-system.md").read_bytes() == (HK / "hkcore" / "agent-system.md").read_bytes()
    assert (core / "agent-scout.md").read_bytes() == (HK / "hkcore" / "agent-scout.md").read_bytes()


def test_make_install_keeps_existing_config_and_drops_removed_files(tmp_path):
    dest = tmp_path / "root"
    env, log = _env(tmp_path)
    etc, lib = dest / "etc/housekeepd", dest / "usr/local/lib/housekeepd"
    etc.mkdir(parents=True)
    (etc / "housekeepd.toml").write_text('user_login = "me@example.com"\n')
    (etc / "hosts.toml").write_text("[mine]\nlocal = true\n")
    (lib / "tools" / "gone").mkdir(parents=True)
    (lib / "tools" / "gone" / "run").write_text("#!/bin/sh\n")
    (lib / "hkcore").mkdir()
    (lib / "hkcore" / "old.py").write_text("")
    r = _make(dest, env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (etc / "housekeepd.toml").read_text() == 'user_login = "me@example.com"\n'
    assert (etc / "hosts.toml").read_text() == "[mine]\nlocal = true\n"
    assert not (lib / "tools" / "gone").exists() and not (lib / "hkcore" / "old.py").exists()
    assert (lib / "tools" / "host" / "run").is_file()
    assert not [p for p in dest.rglob("*") if p.name.endswith((".new", ".old"))]    # no swap folder left behind
    assert not log.exists()


def test_make_install_without_git_says_unknown(tmp_path):
    dest = tmp_path / "root"
    env, _ = _env(tmp_path, GIT_DIR=str(tmp_path / "no-repo"))
    r = _make(dest, env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (dest / "usr/local/lib/housekeepd/VERSION").read_text() == "unknown\n"

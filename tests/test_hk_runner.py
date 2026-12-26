import io
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import subprocess
import tarfile
import threading
import time

import pytest

from hk_testlib import HK, HOSTS_TOML, make_fake_ssh, make_tool, wait_until
from hkcore.config import Host, load_hosts
from hkcore import runner
from hkcore.runner import OUTPUT_CAP, bundle, run_tool, ssh_argv, wrapper_argv
from hkcore.toolspec import load_tools, overlay_files, tool_files

LIB = HK / "tools" / "_lib"
HUB = Host("hub", True, "hub", [], False, [])
VPS = Host("vps", False, "vps", [], False, [])
DOWN = Host("router", False, "down.invalid", [], False, [])

ECHO = """#!/usr/bin/env python3
import os, sys
print("argv=" + " ".join(sys.argv[1:]))
print("HK_HOST=" + os.environ.get("HK_HOST", ""))
print("HK_TOOL=" + os.environ.get("HK_TOOL", ""))
print("HK_OUT=" + os.environ.get("HK_OUT", "-"))    # nothing sets it: a tool's images go through its output
print("cwd=" + os.getcwd())
print("Python " + sys.version.split()[0])
"""


def tool_of(tmp_path, run, toml="", name="t"):
    make_tool(tmp_path / "tools", name, toml, run)
    t = load_tools(tmp_path / "tools", ["hub", "vps", "router"], local="hub")[name]
    assert t.error is None, t.error
    return t


def run_on(host, t, tmp_path, args=None, detail=False, **kw):
    kw.setdefault("env", {})
    kw.setdefault("lib_dirs", (LIB,))
    if not host.local:
        kw.setdefault("ssh", str(make_fake_ssh(tmp_path / "ssh")))
    return run_tool(t, host, args or {}, detail, **kw)


def procs(match):
    """PIDs of running processes whose argv makes match(argv) true."""
    found = []
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open("/proc/%s/cmdline" % d, "rb") as f:
                argv = f.read().split(b"\0")
        except OSError:
            continue
        if match(argv):
            found.append(int(d))
    return found


def uniq(slot):
    """A `sleep` duration no other process on the host has: other gates and agents run these tests at the same time,
    and a fixed 607 let one run see (and kill) another's sleepers."""
    return 100000 + os.getpid() * 10 + slot


# An upper bound on a run's wall time. What it must catch is a run that waited out a sleeper (uniq() gives 100000 s and more)
# or never returned; that the kill happened is shown by `sleepers(n) == []`. A tight bound only measures the host's load.
FAR_UNDER_THE_SLEEPERS = 600


def sleepers(seconds):
    """PIDs of running `sleep <seconds>` processes."""
    return procs(lambda a: len(a) >= 2 and os.path.basename(a[0]) == b"sleep" and a[1] == str(seconds).encode())


def kill_pids(pids):
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def kill_recorded(pidfile):
    """SIGKILL each PID the test's own script wrote to pidfile (`echo $! >> pidfile`, `echo $$ >> pidfile`). Never a
    process found by its name or argv (sleepers() and procs() only look): on a shared host another session's `sleep`
    of the same length is none of ours."""
    if pidfile.exists():
        kill_pids([int(word) for word in pidfile.read_text().split()])


@pytest.fixture(params=["local", "remote"])
def host(request):
    return HUB if request.param == "local" else VPS


def test_local_tool_runs_and_reports_rusage(tmp_path):
    t = tool_of(tmp_path, '#!/bin/sh\necho hello\nprintf \'```status\\nok all fine\\n```\\n\'\n')
    r = run_on(HUB, t, tmp_path)
    assert r.ok, r
    assert "hello" in r.output and "```status" in r.output
    assert r.tool == "t" and r.host == "hub" and r.exit == 0 and r.reason is None
    assert r.cpu_s is not None and r.maxrss_kb > 0
    assert "HK-RUSAGE" not in r.stderr_tail
    assert 0 <= r.wall_s < FAR_UNDER_THE_SLEEPERS and r.ended >= r.started


def test_detail_and_args_reach_the_tool(tmp_path, host):
    t = tool_of(tmp_path, ECHO)
    r = run_on(host, t, tmp_path, {"day": "2026-11-01", "unit": "smbd"}, detail=True)
    assert r.ok, r
    assert "argv=--detail day=2026-11-01 unit=smbd" in r.output
    assert "HK_HOST=%s" % host.name in r.output and "HK_TOOL=t" in r.output


def test_no_tool_gets_hk_out(tmp_path, host):    # a file a tool wrote there would be served outside the API's door
    t = tool_of(tmp_path, ECHO)
    r = run_on(host, t, tmp_path)
    assert "HK_OUT=-\n" in r.output


def test_env_from_the_caller_reaches_a_local_tool(tmp_path):    # the engine adds HK_SOCKET and HK_TOKEN_FILE for local runs
    t = tool_of(tmp_path, "#!/bin/sh\necho \"sock=$HK_SOCKET token=$HK_TOKEN_FILE\"\n")
    r = run_on(HUB, t, tmp_path, env={"HK_SOCKET": "/run/x/w.sock", "HK_TOKEN_FILE": "/run/x/c.token"})
    assert r.ok, r
    assert "sock=/run/x/w.sock token=/run/x/c.token" in r.output


def test_tool_imports_hktool(tmp_path, host):
    run = "#!/usr/bin/env python3\nimport hktool\nr = hktool.Report()\nr.status('ok', 'from ' + hktool.host())\nr.emit()\n"
    t = tool_of(tmp_path, run)
    r = run_on(host, t, tmp_path)
    assert r.ok, r
    assert "ok from %s" % host.name in r.output


def test_remote_tool_runs_through_fake_ssh_on_python_39(tmp_path):
    t = tool_of(tmp_path, ECHO)
    r = run_on(VPS, t, tmp_path, runtime=Path("/run/hk"))    # as the engine passes it
    assert r.ok, r
    assert "Python 3.9" in r.output
    assert r.cpu_s is not None and r.maxrss_kb > 0
    log = (tmp_path / "ssh" / "ssh.log").read_text()
    assert '"-l", "root", "vps"' in log and '"BatchMode=yes"' in log and '"ControlPath=/run/hk/ssh-root@vps"' in log


def test_arguments_with_shell_characters_are_passed_literally(tmp_path, host):
    t = tool_of(tmp_path, ECHO)
    nasty = "a; touch %s/x$(id) `id` 'q' \"d\" \\ *" % tmp_path
    r = run_on(host, t, tmp_path, {"unit": nasty})
    assert r.ok, r
    assert "unit=" + nasty in r.output
    assert not list(tmp_path.glob("x*"))


def test_timeout_kills_process_group_and_is_124(tmp_path, host):
    n, pids = uniq(7), tmp_path / "pids"
    # both sleeps in the background, the tool waiting for them: only `$!` tells the script a child's PID. The tool is told
    # first (SIGTERM), so its own clean-up runs
    told = tmp_path / "told"
    t = tool_of(tmp_path, "#!/bin/sh\ntrap 'echo yes > %s; exit 0' TERM\nsleep %d &\necho $! >> %s\nsleep %d &\necho $! >> %s\n"
                "wait\n" % (told, n, pids, n, pids), 'timeout = "1s"\n')
    try:
        r = run_on(host, t, tmp_path)
        assert r.timed_out and r.exit == 124 and not r.ok
        assert r.reason == "timed out after 1 s"
        assert r.wall_s < FAR_UNDER_THE_SLEEPERS
        assert sleepers(n) == [] and told.read_text() == "yes\n"
    finally:
        kill_recorded(pids)


def test_tool_exiting_124_by_itself_is_not_a_timeout(tmp_path, host):
    t = tool_of(tmp_path, "#!/bin/sh\necho 'df: timed out after 10 s' >&2\nexit 124\n")
    r = run_on(host, t, tmp_path)
    assert not r.timed_out and r.exit == 124 and not r.ok
    assert r.reason == "exit 124: df: timed out after 10 s"


def test_leftover_ignoring_sigterm_is_killed_after_2_s(tmp_path):
    # the tool exits only once the leftover ignores TERM (the leftover opens the fifo after `trap`; the tool waits to read it), so the
    # runner's TERM can never land before the trap is set
    n, fifo, pids = uniq(0), tmp_path / "trap-set", tmp_path / "pids"
    os.mkfifo(fifo)
    t = tool_of(tmp_path, "#!/bin/sh\n( trap '' TERM; : > %s; exec sleep %d ) >/dev/null 2>&1 &\necho $! >> %s\n"
                "read _ < %s\necho started\n" % (fifo, n, pids, fifo))
    try:
        r = run_on(HUB, t, tmp_path)
        assert r.ok and "started" in r.output, r
        assert 1.8 <= r.wall_s < FAR_UNDER_THE_SLEEPERS
        assert sleepers(n) == []
    finally:
        kill_recorded(pids)


def test_straggler_outside_the_group_cannot_hold_run_tool(tmp_path, host):
    # setsid takes it out of the run's process group, so only closing the pipes stops it
    marker, pids = "hk-straggler-%d" % os.getpid(), tmp_path / "pids"
    t = tool_of(tmp_path, "#!/bin/sh\nsetsid sh -c 'echo $$ >> %s; sleep 1; while :; do echo x; done' %s &\necho started\n"
                % (pids, marker))
    mine = lambda: procs(lambda a: marker.encode() in a)
    try:
        r = run_on(host, t, tmp_path)
        assert r.ok and r.output.startswith("started\n"), r.reason
        wait_until(lambda: not mine(), timeout=60)    # its pipes were closed, so its next echo got SIGPIPE
        assert r.wall_s < FAR_UNDER_THE_SLEEPERS    # the straggler loops for ever
    finally:
        kill_recorded(pids)


def test_a_silent_process_that_holds_the_pipes_keeps_no_reader(tmp_path):
    """Each such run would leave a thread and its pipe in the daemon for good."""
    n, pids = uniq(5), tmp_path / "pids"
    # the tool ends once the leftover has written its pid: by then it has a session of its own, out of the group kill's reach
    t = tool_of(tmp_path, "#!/bin/sh\necho one\nsetsid sh -c 'echo $$ >> %s; exec sleep %d' &\n"
                "until [ -s %s ]; do sleep 0.01; done\n" % (pids, n, pids))
    before = set(threading.enumerate())
    try:
        assert run_on(HUB, t, tmp_path).output == "one\n" and sleepers(n)
        left = set(threading.enumerate()) - before
        for thread in left:
            thread.join(5)
        assert not [thread for thread in left if thread.is_alive()]
    finally:
        kill_recorded(pids)


def test_a_run_ends_as_soon_as_nothing_of_it_is_left(tmp_path):
    """The 2 s the wrapper gives what is left behind are for that alone, or every run of every tool takes them. One of 5
    runs is under 2 s on a loaded host too; with the rule gone none can be."""
    t = tool_of(tmp_path, "#!/bin/sh\necho one\n")
    assert any(run_on(HUB, t, tmp_path).wall_s < 2 for _ in range(5))


def test_core_side_timeout_kills_a_hung_wrapper(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "SSH_SETUP_S", 0.5)
    hung = tmp_path / "hung-python"
    n, pids = uniq(9), tmp_path / "pids"
    hung.write_text("#!/bin/sh\necho $$ >> %s\nexec sleep %d\n" % (pids, n))
    hung.chmod(0o755)
    t = tool_of(tmp_path, ECHO, 'timeout = "1s"\n')
    try:
        r = run_on(HUB, t, tmp_path, local_python=str(hung))
        assert r.timed_out and r.exit is None and not r.ok
        assert r.reason == "timed out after 1.5 s" and r.wall_s < FAR_UNDER_THE_SLEEPERS
        assert sleepers(n) == []
    finally:
        kill_recorded(pids)


def test_detached_child_is_killed_after_a_normal_exit(tmp_path, host):
    # the subshell exits at once, so its sleep is re-parented to init: only the process-group kill finds it
    n, pids = uniq(8), tmp_path / "pids"
    t = tool_of(tmp_path, "#!/bin/sh\n( sleep %d >/dev/null 2>&1 & echo $! >> %s )\necho started\n" % (n, pids))
    try:
        r = run_on(host, t, tmp_path)
        assert r.ok and "started" in r.output, r
        assert sleepers(n) == []
    finally:
        kill_recorded(pids)


def test_temp_dir_is_removed(tmp_path, host):
    tmp = tmp_path / "t"
    tmp.mkdir()
    t = tool_of(tmp_path, ECHO)
    r = run_on(host, t, tmp_path, env={"TMPDIR": str(tmp)})
    assert r.ok, r
    assert "cwd=%s/hk-" % tmp in r.output
    assert list(tmp.iterdir()) == []


def test_unreachable_host(tmp_path):
    t = tool_of(tmp_path, ECHO)
    r = run_on(DOWN, t, tmp_path)
    assert r.unreachable and not r.ok and r.exit == 255 and not r.timed_out
    assert r.reason == "unreachable: ssh: connect to host down.invalid port 22: Connection refused"
    assert r.cpu_s is None and r.output == ""


def test_remote_tool_exiting_255_is_not_unreachable(tmp_path):
    t = tool_of(tmp_path, "#!/bin/sh\necho gone >&2\nexit 255\n")
    r = run_on(VPS, t, tmp_path)
    assert not r.unreachable and r.exit == 255 and r.reason == "exit 255: gone"


def test_a_host_without_python_is_no_unreachable_host(tmp_path):
    """ssh got there, and says so by its exit: an unreachable host has other words, other pushes, another card."""
    ssh = tmp_path / "no-python"
    ssh.write_text("#!/bin/sh\necho 'sh: 1: python3: not found' >&2\nexit 127\n")
    ssh.chmod(0o755)
    r = run_on(VPS, tool_of(tmp_path, "#!/bin/sh\n"), tmp_path, ssh=str(ssh))
    assert (r.exit, r.unreachable, r.reason) == (127, False, "exit 127: sh: 1: python3: not found")


def test_nonzero_exit_reason_uses_last_stderr_line(tmp_path, host):
    t = tool_of(tmp_path, "#!/bin/sh\necho out\necho first >&2\necho 'the last line' >&2\nexit 2\n")
    r = run_on(host, t, tmp_path)
    assert not r.ok and not r.incomplete and r.exit == 2 and not r.timed_out and not r.unreachable
    assert r.reason == "exit 2: the last line"
    assert "first\nthe last line" in r.stderr_tail and "HK-RUSAGE" not in r.stderr_tail
    assert r.output == "out\n"


def test_exit_3_is_an_incomplete_run(tmp_path, host):    # one of the tool's sources did not answer
    t = tool_of(tmp_path, "#!/bin/sh\necho out\necho 'systemctl did not answer' >&2\nexit 3\n")
    r = run_on(host, t, tmp_path)
    assert r.incomplete and not r.ok and r.exit == 3 and r.output == "out\n"
    assert r.reason == "incomplete: systemctl did not answer"
    t = tool_of(tmp_path / "quiet", "#!/bin/sh\nexit 3\n")
    assert run_on(host, t, tmp_path).reason == "incomplete (a source did not answer)"


def test_run_killed_by_a_signal_exits_128_plus_signal(tmp_path):
    t = tool_of(tmp_path, "#!/bin/sh\nkill -9 $$\n")
    r = run_on(HUB, t, tmp_path)
    assert r.exit == 137 and r.reason == "exit 137"


def test_output_is_capped(tmp_path):
    t = tool_of(tmp_path, "#!/usr/bin/env python3\nimport sys\nsys.stdout.write(('x' * 1023 + '\\n') * 3072)\n"
                          "print('the end')\n")
    seen = []
    r = run_on(HUB, t, tmp_path, on_output=seen.append)
    assert r.ok and r.truncated, r.reason
    assert len(r.output.encode()) <= OUTPUT_CAP and len(r.output) > OUTPUT_CAP - 2048
    assert "the end" not in r.output
    assert "".join(seen) == r.output


def test_nothing_after_the_cap_is_kept_not_even_what_would_fit():
    """Else the text has a hole in it, and reads as whole."""
    seen = []
    out = runner._Output(seen.append)
    for piece in (b"a" * (OUTPUT_CAP - 10), b"b" * 20, b"c" * 5):
        out.piece(piece)
    assert out.truncated and seen == out.parts == ["a" * (OUTPUT_CAP - 10)]


def test_a_last_line_without_its_line_end_is_kept(tmp_path, host):
    """`printf` ends one so, and what goes missing may be a block's end."""
    seen = []
    r = run_on(host, tool_of(tmp_path, "#!/bin/sh\nprintf 'one\\ntwo'\n"), tmp_path, on_output=seen.append)
    assert r.output == "one\ntwo" and seen == ["one\n", "two"]


def test_invalid_utf8_is_replaced(tmp_path):
    t = tool_of(tmp_path, "#!/bin/sh\nprintf 'caf\\303\\251 \\377 ok\\n'\n")
    r = run_on(HUB, t, tmp_path)
    assert r.output == "café � ok\n" and not r.truncated


def test_on_output_streams_lines_before_the_end(tmp_path):
    t = tool_of(tmp_path, "#!/usr/bin/env python3\nimport time\nprint('first', flush=True)\ntime.sleep(2)\n"
                          "print('second')\n")
    seen = []
    r = run_on(HUB, t, tmp_path, on_output=lambda line: seen.append((time.monotonic(), line)))
    end = time.monotonic()
    assert r.ok, r
    assert [line for _, line in seen] == ["first\n", "second\n"]
    assert seen[0][0] < end - 1.5


def test_a_failing_on_output_does_not_stop_the_run(tmp_path):
    def boom(line):
        raise RuntimeError("client went away")
    t = tool_of(tmp_path, "#!/bin/sh\necho one\necho two\n")
    r = run_on(HUB, t, tmp_path, on_output=boom)
    assert r.ok and r.output == "one\ntwo\n"


def test_a_reader_that_is_behind_when_the_run_ends_still_gives_all_of_it(tmp_path):
    def slow(line):
        if line == "one\n":
            time.sleep(0.8)    # the run ends long before, and DRAIN_S long after
    r = run_on(HUB, tool_of(tmp_path, "#!/bin/sh\necho one\nsleep 0.2\necho two\n"), tmp_path, on_output=slow)
    assert r.ok and r.output == "one\ntwo\n"


def test_a_local_tool_with_a_user_is_started_as_that_user(tmp_path, monkeypatch):
    """Else it runs as root. Only the argv is looked at: runuser itself needs root, and no test runs as root."""
    asked = []

    def popen(argv, **k):
        asked.append(argv)
        raise OSError(2, "No such file or directory", argv[0])
    monkeypatch.setattr(runner.subprocess, "Popen", popen)
    r = run_on(HUB, tool_of(tmp_path / "a", "#!/bin/sh\n", 'user = "alice"\n'), tmp_path)
    run_on(HUB, tool_of(tmp_path / "b", "#!/bin/sh\n"), tmp_path)
    assert asked[0][:7] == ["runuser", "-u", "alice", "--", "/usr/bin/python3", "-I", "-c"]
    assert asked[1][:3] == ["/usr/bin/python3", "-I", "-c"]
    # and a program that isn't there is no host that is down, no timeout and no cut output
    assert r.reason == "cannot start: runuser: No such file or directory" and not (r.unreachable or r.timed_out or r.truncated)


def test_missing_python_is_a_reason_not_a_crash(tmp_path):
    t = tool_of(tmp_path, ECHO)
    r = run_on(HUB, t, tmp_path, local_python=str(tmp_path / "no-python"))
    assert not r.ok and r.exit is None and r.reason.startswith("cannot start: ")


def test_run_that_cannot_start_is_127(tmp_path):
    t = tool_of(tmp_path, "no shebang, no program\n")
    r = run_on(HUB, t, tmp_path)
    assert r.exit == 127 and r.reason.startswith("exit 127: ")


def tar_members(data):
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        return {m.name: (m, tar.extractfile(m).read() if m.isfile() else None) for m in tar.getmembers()}


def test_bundle_keeps_modes_skips_pycache_and_adds_hktool(tmp_path):
    folder = make_tool(tmp_path, "t", "", "#!/bin/sh\n")
    (folder / "data").mkdir()
    (folder / "data" / "x.txt").write_text("x")
    (folder / "__pycache__").mkdir()
    (folder / "__pycache__" / "run.pyc").write_bytes(b"pyc")
    t = load_tools(tmp_path, ["hub"], local="hub")["t"]
    members = tar_members(bundle(tool_files(t), overlay_files([LIB]), [], "hub"))
    tomli = {"tomli/" + n for n in ("__init__.py", "_parser.py", "_re.py", "_types.py", "LICENSE")}    # the parser the
    #   tunnel reader ships with, for hosts below Python 3.11
    assert set(members) == {"run", "data/x.txt", "hktool.py", "hkinv.py", "tunnel-programs.txt", "off-limits.txt"} | tomli
    assert members["run"][0].mode & 0o111 and members["run"][0].uname == "root" and members["run"][0].uid == 0
    assert members["hktool.py"][0].size == (LIB / "hktool.py").stat().st_size


def two_layers(tmp_path):
    pub, site = tmp_path / "pub", tmp_path / "site"
    make_tool(pub, "sec", 'title = "S"\n', "#!/bin/sh\necho public\n")
    (pub / "sec" / "__pycache__").mkdir()
    (pub / "sec" / "__pycache__" / "x.pyc").write_bytes(b"pyc")
    (pub / "_lib").mkdir()
    (pub / "_lib" / "hktool.py").write_text("# public hktool\n")
    (pub / "_lib" / "__pycache__").mkdir()
    (pub / "_lib" / "__pycache__" / "hktool.pyc").write_bytes(b"pyc")
    make_tool(site, "sec", 'host = "hub"\n', "#!/bin/sh\necho site\n")
    (site / "sec" / "expected").mkdir()
    (site / "sec" / "expected" / "hub.txt").write_text("a\n")
    (site / "sec" / ".git").mkdir()
    (site / "sec" / ".git" / "HEAD").write_text("x")
    (site / "_lib").mkdir()
    (site / "_lib" / "site.txt").write_text("site lib\n")
    return pub, site, load_tools([pub, site], ["hub"], local="hub")["sec"]


def test_bundle_carries_the_overlaid_files_and_the_lib_files(tmp_path):
    pub, site, t = two_layers(tmp_path)
    members = tar_members(bundle(tool_files(t), overlay_files([pub / "_lib", site / "_lib"]), [], "hub"))
    names = set(members)
    assert {"run", "expected/hub.txt", "hktool.py", "site.txt", "off-limits.txt"} <= names and "tool.toml" not in names
    assert not [n for n in names if "__pycache__" in n or n.startswith(".") or "/." in n]
    assert members["run"][1] == b"#!/bin/sh\necho site\n" and members["run"][0].mode & 0o111


def test_a_host_gets_what_the_site_wrote_down_about_itself_alone(tmp_path):
    """The expected lists and hosts.txt say what each host runs and listens on: a run carries its own host's part."""
    pub, site, _ = two_layers(tmp_path)
    (site / "sec" / "expected" / "vps.txt").write_text("vps's\n")
    (site / "sec" / "expected" / "nas.txt").write_text("nas's\n")
    (site / "sec" / "expected" / "notes.md").write_text("no host's list\n")
    (site / "sec" / "hosts.txt").write_text("# the vps is outside\nhub purpose  storage\nvps purpose web\n\n"
                                            "HUB core smbd.service\nvps core frps.service")
    t = load_tools([pub, site], ["hub", "vps", "router"], local="hub")["sec"]

    def carried(host):
        members = tar_members(runner._tool_tar(t, (pub / "_lib",), host))
        return sorted(n for n in members if n.startswith("expected/")), members["hosts.txt"][1]
    assert carried(HUB) == (["expected/hub.txt", "expected/notes.md"], b"hub purpose  storage\nHUB core smbd.service\n")
    # a name with a capital and a dot: its list is named by its first label, in lower case, as `security` opens it
    assert carried(Host("NAS.lan", False, "nas", [], False, []))[0] == ["expected/nas.txt", "expected/notes.md"]
    assert carried(VPS) == (["expected/notes.md", "expected/vps.txt"], b"vps purpose web\nvps core frps.service\n")
    assert carried(DOWN) == (["expected/notes.md"], b"")    # it has no list, and the tool says so


def test_tool_file_wins_a_name_clash_with_a_lib_file(tmp_path):
    pub, site, t = two_layers(tmp_path)
    (site / "sec" / "hktool.py").write_text("# the tool's own\n")
    members = tar_members(bundle(tool_files(t), overlay_files([pub / "_lib", site / "_lib"]), [], "hub"))
    assert members["hktool.py"][1] == b"# the tool's own\n"
    assert list(members).count("hktool.py") == 1


def test_overlaid_tool_runs_the_site_run_with_the_site_lib_file(tmp_path):
    pub, site, t = two_layers(tmp_path)
    (site / "sec" / "run").write_text("#!/bin/sh\ncat site.txt expected/hub.txt\n")
    r = run_on(HUB, t, tmp_path, lib_dirs=(pub / "_lib", site / "_lib"))
    assert r.ok and r.output == "site lib\na\n", r


def test_tools_folder_gone_at_run_time_fails_the_run(tmp_path):
    pub, site, t = two_layers(tmp_path)
    (site / "_lib" / "site.txt").unlink()
    (site / "_lib").rmdir()    # a _lib pinned at start and gone now fails the run
    r = run_on(HUB, t, tmp_path, lib_dirs=(pub / "_lib", site / "_lib"))
    assert not r.ok and r.exit is None and r.reason == "cannot start: %s: No such file or directory" % (site / "_lib")
    assert run_on(HUB, t, tmp_path, lib_dirs=(pub / "_lib",)).ok    # one that was never there is not pinned
    shutil.rmtree(site)
    r = run_on(HUB, t, tmp_path, lib_dirs=(pub / "_lib",))
    assert not r.ok and r.reason == "cannot start: %s: No such file or directory" % (site / "sec")


def test_site_folder_swapped_away_mid_run_fails_the_run(tmp_path, monkeypatch):
    """An install's swap (mv dest dest.old-install; mv new dest) whose gap opens after the tool's own files were
    walked and before the _lib walk: the site _lib must not drop out of the tar silently."""
    pub, site, t = two_layers(tmp_path)
    real = runner.tool_files

    def swapped(tool):
        files = real(tool)
        os.rename(site, tmp_path / "site.old-install")
        return files

    monkeypatch.setattr(runner, "tool_files", swapped)
    with pytest.raises(FileNotFoundError, match=re.escape(str(site / "_lib"))):
        runner._tool_tar(t, (pub / "_lib", site / "_lib"), HUB)
    os.rename(tmp_path / "site.old-install", site)
    r = run_on(HUB, t, tmp_path, lib_dirs=(pub / "_lib", site / "_lib"))
    assert not r.ok and r.reason == "cannot start: %s: No such file or directory" % (site / "_lib")


def test_tool_layer_gone_at_run_time_fails_the_run(tmp_path):
    pub, site, t = two_layers(tmp_path)
    shutil.rmtree(site / "sec")
    r = run_on(HUB, t, tmp_path, lib_dirs=(pub / "_lib", site / "_lib"))
    assert not r.ok and r.reason == "cannot start: %s: No such file or directory" % (site / "sec")


OFF = Host("hub", True, "hub", [], False, [], off_limits=["/srv/pool*", "/srv/parity"])
READ_OFF_LIMITS = """#!/usr/bin/env python3
import hktool
print(repr(hktool.off_limits()))
"""


def test_bundle_always_writes_the_hosts_off_limits_file(tmp_path):
    t = tool_of(tmp_path, "#!/bin/sh\n")
    members = tar_members(bundle(tool_files(t), overlay_files([LIB]), ["/srv/pool*", "/srv/parity"], "hub"))
    assert members["off-limits.txt"][1] == b"/srv/pool*\n/srv/parity\n"
    assert members["off-limits.txt"][0].uid == 0 and members["off-limits.txt"][0].mode == 0o644
    assert tar_members(bundle(tool_files(t), overlay_files([LIB]), [], "hub"))["off-limits.txt"][1] == b""


def test_no_lib_or_tool_file_can_replace_the_hosts_off_limits_file(tmp_path):
    """The list comes from hosts.toml alone: a stray off-limits.txt in a _lib or a tool folder never ships."""
    pub, site, t = two_layers(tmp_path)
    (site / "_lib" / "off-limits.txt").write_text("")
    (site / "sec" / "off-limits.txt").write_text("# nothing\n")
    with tarfile.open(fileobj=io.BytesIO(bundle(tool_files(t), overlay_files([pub / "_lib", site / "_lib"]),
                                                ["/srv/pool*"], "hub"))) as tar:
        names = tar.getnames()
        assert names.count("off-limits.txt") == 1
        assert tar.extractfile("off-limits.txt").read() == b"/srv/pool*\n"


@pytest.mark.parametrize("where", ["local", "remote"])
def test_a_tool_reads_its_hosts_off_limits_list(tmp_path, where):
    t = tool_of(tmp_path, READ_OFF_LIMITS)
    h = OFF if where == "local" else Host("vps", False, "vps", [], False, [], off_limits=["/srv/pool*"])
    r = run_on(h, t, tmp_path)
    assert r.ok, r
    assert r.output == ("['/srv/pool*', '/srv/parity']\n" if where == "local" else "['/srv/pool*']\n")
    r = run_on(VPS, t, tmp_path)    # a host with no off_limits key: an empty list, and the tool runs
    assert r.ok and r.output == "[]\n", r


def test_wrapper_argv_shape(tmp_path):
    reads = tool_of(tmp_path / "a", ECHO, 'timeout = "30s"\n', name="disk")
    argv = wrapper_argv("python3", reads, "vps", True, {"day": "2026-11-01"})
    assert argv[:3] == ["python3", "-I", "-c"]
    assert argv[4:] == ["30.0", "vps", "disk", "1", "0", str(1 << 30), "day=2026-11-01"]
    changes = tool_of(tmp_path / "b", ECHO, 'timeout = "5s"\nchanges = true\n')
    assert wrapper_argv("p", changes, "h", False, {}, by_hand=True)[4:] == ["5.0", "h", "t", "0", "1", "0"]


def test_a_stray_module_where_the_run_starts_is_not_imported(tmp_path, host, monkeypatch):
    """A login starts in the user's folder, and `python3 -c` would import from it before the standard library."""
    here = tmp_path / "login"
    here.mkdir()
    for name in ("json", "tarfile"):
        (here / (name + ".py")).write_text("raise SystemExit('a stray module ran')\n")
    monkeypatch.chdir(here)
    r = run_on(host, tool_of(tmp_path, "#!/usr/bin/env python3\nimport json, hktool\nprint(json.dumps(hktool.host()))\n"),
               tmp_path)
    assert r.ok and r.output == '"%s"\n' % host.name, r


@pytest.mark.parametrize("asked", [None, False, True])
def test_a_tool_can_read_whether_a_person_asked_for_the_run(tmp_path, host, asked):
    """None: the caller says nothing of it, and only one that says so runs a tool by hand (unit-restart then skips a check)."""
    t = tool_of(tmp_path, "#!/usr/bin/env python3\nimport hktool\nprint(hktool.by_hand())\n")
    said = {} if asked is None else {"by_hand": asked}
    r = run_on(host, t, tmp_path, env={"HK_BY_HAND": "1"}, **said)    # what the caller's environment says is nothing
    assert r.ok and r.output == "%s\n" % bool(asked), r


HOLDS = """#!/usr/bin/env python3
import os, resource, subprocess, sys
print("limit", resource.getrlimit(resource.RLIMIT_DATA)[0], flush=True)
subprocess.run([sys.executable, "-c", "import resource; print('child', resource.getrlimit(resource.RLIMIT_DATA)[0])"])
held = bytes(1200 << 20)    # mapped, never written to: over the limit, it is refused before it costs anything
print("held")
"""


def test_a_tool_that_only_reads_may_hold_1_gib_and_one_that_changes_things_what_it_needs(tmp_path, host):
    r = run_on(host, tool_of(tmp_path / "a", HOLDS), tmp_path)
    limit = 1 << 30
    assert r.output == "limit %d\nchild %d\n" % (limit, limit) and r.exit == 1 and not r.unreachable and not r.timed_out
    assert r.reason == "exit 1: MemoryError (a tool that only reads may hold 1 GiB)"
    r = run_on(host, tool_of(tmp_path / "b", HOLDS, "changes = true\n"), tmp_path)
    assert r.ok and r.output.endswith("held\n"), r
    r = run_on(host, tool_of(tmp_path / "c", ECHO), tmp_path)    # the next run is as before
    assert r.ok, r
    r = run_on(host, tool_of(tmp_path / "d", "#!/usr/bin/env python3\nraise MemoryError\n", "changes = true\n"), tmp_path)
    assert r.reason == "exit 1: MemoryError"    # it had no limit, so the reason claims none


def test_kvm_ssh_argv():
    kvm = {h.name: h for h in load_hosts(HOSTS_TOML)}["kvm"]
    assert ssh_argv(kvm, "root", ["true"], runtime="/run/housekeepd") == [
        "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "HostKeyAlias=kvm",
        "-o", "StrictHostKeyChecking=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "ServerAliveInterval=10",
        "-o", "ServerAliveCountMax=3", "-o", "ControlPath=/run/housekeepd/ssh-root@kvm", "-o", "ControlMaster=auto",
        "-o", "ControlPersist=5m", "-l", "root", "100.64.0.7", "true"]
    assert ssh_argv(VPS, "u", ["echo", "a b", "$x"], ssh="/f/ssh")[-1] == "echo 'a b' '$x'"


def test_output_is_read_from_a_file_number_past_1024():
    """The daemon's unit lets it hold more than 1,024 files, which select() can't watch."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if hard != resource.RLIM_INFINITY and hard < 3000:
        pytest.skip("needs a hard limit of 3,000 open files")
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, 3000), hard))
    try:
        r, w = os.pipe()
        os.dup2(r, 2500)
        os.close(r)
        os.write(w, b"one\ntwo\n")
        os.close(w)
        out = runner._Output(None)
        runner._pump(os.fdopen(2500, "rb"), out, threading.Event())
        assert "".join(out.parts) == "one\ntwo\n"
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


def test_a_run_shares_no_connection_when_its_socket_would_not_fit():
    """A socket's path ends at 107 characters, and ssh refuses a longer ControlPath, and one with a blank, whole."""
    def shared(folder, name="vps", user="u"):
        h = Host(name, False, "vps", [], False, [])
        return [o for o in ssh_argv(h, user, ["true"], runtime=folder) if o.startswith("Control")]
    longest = "n" * (90 - len("/run/hk/ssh-u@"))
    assert shared("/run/hk", longest) == ["ControlPath=/run/hk/ssh-u@%s" % longest, "ControlMaster=auto",
                                          "ControlPersist=5m"]
    assert len("/run/hk/ssh-u@" + longest) + len(".") + 16 == 107    # ssh makes it as <path>.<16> first
    for folder, name, user in (("/run/hk", longest + "n", "u"), ("/run/a b", "vps", "u"), ("/run/%h", "vps", "u"),
                               ("", "vps", "u"), (None, "vps", "u"), ("/run/hk", "my nas", "u"),
                               ("/run/hk", "a/b", "u"), ("/run/hk", "%h", "u"), ("/run/hk", "vps", "a b")):
        assert shared(folder, name, user) == ["ControlPath=none"], (folder, name, user)


def test_each_host_and_user_has_a_connection_of_its_own():
    """Two entries may reach one address in different ways, and a tool may run as another user."""
    def socket_of(name, user="root"):
        h = Host(name, False, "192.0.2.7", ["-o", "HostKeyAlias=" + name], False, [])
        return next(o for o in ssh_argv(h, user, ["true"], runtime="/run/hk") if o.startswith("ControlPath="))
    assert len({socket_of("a"), socket_of("b"), socket_of("a", "backup")}) == 3


@pytest.mark.parametrize("ends", ["1", "3", "255"])
def test_what_ssh_says_about_the_connection_is_never_why_a_run_failed(tmp_path, ends):
    """OpenSSH's own words on stderr when a shared connection could not be used, or as it keeps a new key: a run that
    failed or never reached the host says why without them."""
    ssh = tmp_path / "chatty-ssh"
    ssh.write_text("#!/bin/sh\n"
                   "printf 'ControlSocket /run/hk/ssh-u@vps already exists, disabling multiplexing\\r\\n' >&2\n"
                   "printf 'mux_client_request_session: session request failed: Session open refused by peer\\r\\n' >&2\n"
                   "printf \"Warning: Permanently added 'vps' (ED25519) to the list of known hosts.\\r\\n\" >&2\n"
                   + ("printf '\\nHK-RUSAGE {}\\n' >&2\n" if ends != "255" else "") + "exit %s\n" % ends)
    ssh.chmod(0o755)
    r = run_tool(tool_of(tmp_path, ECHO), VPS, {}, False, lib_dirs=(LIB,), env={}, ssh=str(ssh))
    assert r.reason == {"1": "exit 1", "3": "incomplete (a source did not answer)",
                        "255": "unreachable: ssh exit 255"}[ends] and r.stderr_tail == "", r


@pytest.mark.skipif(shutil.which("ssh") is None, reason="no ssh client")
def test_ssh_reads_the_hosts_own_options_first_and_ours_before_a_persons_config(tmp_path):
    """The real client says what it would do (`ssh -G` connects to nothing): it takes the first value of an option."""
    mine = tmp_path / "config"
    mine.write_text("Host *\n  StrictHostKeyChecking no\n  ControlMaster no\n  ControlPath /tmp/shared-%h\n"
                    "  ControlPersist 3600\n  ServerAliveInterval 300\n")

    def told(*options):
        h = Host("vps", False, "vps", ["-F", str(mine), *options], False, [])
        out = subprocess.run(["ssh", "-G"] + ssh_argv(h, "root", ["true"], runtime="/run/hk")[1:], capture_output=True,
                             text=True, timeout=60, check=True).stdout
        said = dict(line.split(" ", 1) for line in out.splitlines() if " " in line)
        return (said["stricthostkeychecking"], said["controlmaster"], said.get("controlpath", "none")[:12],
                said["controlpersist"], said["serveraliveinterval"])    # it leaves out a path of `none`
    assert told() == ("accept-new", "auto", "/run/hk/ssh-", "300", "10")
    assert told("-o", "StrictHostKeyChecking=yes", "-o", "ControlPath=none")[:3] == ("true", "auto", "none")


def test_a_host_whose_key_changed_is_unreachable_and_the_reason_is_sshs_own(tmp_path):
    ssh = tmp_path / "refusing-ssh"
    ssh.write_text("#!/bin/sh\necho '@  WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!  @' >&2\n"
                   "echo 'Host key verification failed.' >&2\nexit 255\n")    # what OpenSSH 10.0 prints, shortened
    ssh.chmod(0o755)
    r = run_tool(tool_of(tmp_path, ECHO), VPS, {}, False, lib_dirs=(LIB,), env={}, ssh=str(ssh))
    assert r.unreachable and r.reason == "unreachable: Host key verification failed."

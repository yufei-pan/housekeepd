"""The container-updates tool (housekeepd/tools/container-updates/run): dockcheck's output read by its strict rule, the
reads of each container it names, and whole runs with stand-ins for dockcheck.sh, docker and regctl. No real container,
registry or dockcheck is touched; the outputs are made up in the shape of dockcheck.sh v0.8.4's, docker's and regctl's."""
import io
import json
import os
import re
import subprocess
import sys
import tomllib

import pytest

from hk_testlib import HK, load_run
from hkcore import blocks as hkblocks

mod = load_run("container-updates")
FIX = HK / "tests" / "fixtures" / "container-updates"
NONE_OUT = (FIX / "dockcheck-none.txt").read_text()
UPDATES_OUT = (FIX / "dockcheck-updates.txt").read_text()
WEB_ID = "sha256:" + "1" * 64
BOT_ID = "sha256:" + "2" * 64
CONTAINERS = {
    "app-web": ["registry.example.org/web:2", WEB_ID, "app", "web", ["/srv/data", "/etc/web"]],
    "chat-bot": ["example/bot:latest", BOT_ID, "bot", "core", []],
}
IMAGES = {    # running image by id, new image by reference: created, version, revision, source
    WEB_ID: ["2026-10-01T10:00:00Z", "2.3.0", "a" * 40, "https://example.org/web"],
    BOT_ID: ["2026-11-07T10:28:00.5Z", "", "", ""],
    "registry.example.org/web:2": ["2026-11-29T09:00:00Z", "2.4.0", "b" * 40, "https://example.org/web"],
    "example/bot:latest": ["2026-11-29T18:45:00Z", "1.4.2", "c" * 40, "https://example.org/bot"],
}


class Fake:
    """dockcheck.sh, docker and regctl stand-ins, by the program's name. answers: {name: (rc, out, err)} overrides."""

    def __init__(self, dockcheck=(0, UPDATES_OUT, ""), containers=None, images=None, fail=None):
        self.calls, self.dockcheck = [], dockcheck
        self.containers = dict(CONTAINERS if containers is None else containers)
        self.images = dict(IMAGES if images is None else images)
        self.fail = dict(fail or {})    # (program, the read's last argument) -> (rc, out, err)

    def __call__(self, argv, timeout=10, env=None):
        self.calls.append((list(argv), timeout, env))
        prog = os.path.basename(argv[0])
        key = (prog, argv[-1])
        if key in self.fail:
            return self.fail[key]
        if prog == "dockcheck.sh":
            return self.dockcheck
        if prog == "docker" and argv[1:3] == ["inspect", "--type"]:
            c = self.containers.get(argv[-1])
            return (0, json.dumps(c) + "\n", "") if c else (1, "", "Error response from daemon: No such container: %s\n" % argv[-1])
        if prog == "docker" and argv[1:3] == ["image", "inspect"]:
            return (0, json.dumps(self.images[argv[-1]]) + "\n", "")
        if prog == "regctl":
            # regctl's json writes each value on a line of its own, as the real one does
            return (0, "[" + "\n,".join(json.dumps(v) for v in self.images[argv[-1]]) + "\n]", "")
        raise AssertionError("unexpected command %r" % argv)

    def programs(self):
        return [os.path.basename(a[0]) for a, _, _ in self.calls]


def bin_with(tmp_path, *names, folder="bin"):
    """A folder holding an executable file for each name, which does nothing."""
    d = tmp_path / folder
    d.mkdir(parents=True, exist_ok=True)
    for n in names:
        p = d / n
        p.write_text("#!/bin/sh\nexit 0\n")
        p.chmod(0o755)
    return d


def environ(tmp_path, *path):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    return {"PATH": os.pathsep.join(str(p) for p in path), "HOME": str(home)}


class Clock:
    def __init__(self, step=0.0):
        self.now, self.step = 1000.0, step

    def __call__(self):
        self.now += self.step
        return self.now


def go(tmp_path, fake, env=None, clock=None):
    env = env or environ(tmp_path, bin_with(tmp_path, "dockcheck.sh", "regctl"))
    out = io.StringIO()
    rc = mod.main([], run=fake, environ=env, out=out, clock=clock or Clock())
    return rc, out.getvalue()


def logs(text):
    """{title: body lines} of the log blocks in text."""
    return {s.info.split(None, 1)[1] if " " in s.info else "": s.body.split("\n")
            for s in hkblocks.segments(text) if s.kind == "log"}


def markdown(text):
    return [s.body for s in hkblocks.segments(text) if s.kind == "markdown"]


# -- dockcheck's output ------------------------------------------------------------------------------------

def test_dockcheck_with_nothing_to_update_and_an_error():
    assert mod.parse_dockcheck(NONE_OUT) == ([], [("old-bridge", "failed to request manifest head "
                                                   "registry.example.org/old-bridge:2026-01-01: unauthorized")])


def test_dockcheck_with_updates_names_them_in_its_order():
    assert mod.parse_dockcheck(UPDATES_OUT) == (["app-web", "chat-bot"], [])


@pytest.mark.parametrize("text", [
    "",
    "\nYour current user does not have permissions to the docker socket - may require root / docker group. Exiting.\n",
    "\nDependency 'regctl' missing, exiting.\n",
    # the lists without either word for "none" or the updates header: not read, never "none"
    "\nContainers on latest version:\napp-db\n\nNo updates were found.\n",
    # a line under the updates header that is no container name (a newer dockcheck's `name -> url`)
    "\nContainers with updates available:\napp-web  ->  https://example.org/notes\n\nNo updates installed.\n",
    "\nContainers with updates available:\n-rf\n",
    # a line under the error header of another shape
    "\nContainers with errors, won't get updated:\nold-bridge: unauthorized\ninfo: x\n\nNo updates available.\n",
], ids=["empty", "socket", "dependency", "other-words", "url-line", "dash-name", "error-shape"])
def test_an_output_it_does_not_read_is_none(text):
    assert mod.parse_dockcheck(text) is None


def test_an_error_line_with_no_words_is_read():
    """dockcheck prints `<name> - <regctl's words>`; a regctl its own 10 s limit stopped printed none, so the line ends
    in ` - ` and its last space is gone."""
    text = "Containers with errors, won't get updated:\nold-bridge - \napp-2- - x\ninfo: y\n\nNo updates available.\n"
    assert mod.parse_dockcheck(text) == ([], [("old-bridge", ""), ("app-2-", "x")])


def test_a_container_named_without_words_says_so(tmp_path):
    rc, text = go(tmp_path, Fake(dockcheck=(0, NONE_OUT.replace(" - failed to request manifest head "
                                                                 "registry.example.org/old-bridge:2026-01-01: unauthorized",
                                                                 " - "), "")))
    assert rc == 3 and logs(text)["not checked"] == ["old-bridge: (dockcheck gave no reason)"]


def test_a_name_twice_is_once_and_the_none_line_alone_is_an_answer():
    assert mod.parse_dockcheck("Containers with updates available:\na\nb\na\n\nNo updates installed.\n") == (["a", "b"], [])
    assert mod.parse_dockcheck("\x1b[0m\rNo updates available.\r\n") == ([], [])


# -- where it works -----------------------------------------------------------------------------------------

def test_without_dockcheck_one_line_says_there_is_no_listing(tmp_path):
    fake = Fake()
    rc, text = go(tmp_path, fake, env=environ(tmp_path, bin_with(tmp_path, "regctl", "docker")))
    assert rc == 0 and fake.calls == []
    assert text == ("No container listing here: dockcheck.sh is not installed (looked for on PATH and in "
                    "~/.local/bin).\n")


def test_dockcheck_in_local_bin_is_found_and_gets_that_path(tmp_path):
    """A service's PATH lacks ~/.local/bin, where dockcheck's README installs it: it is looked for there too, and
    dockcheck runs with the same path, so its own look for regctl finds what this tool finds."""
    system = bin_with(tmp_path, "docker")
    env = environ(tmp_path, system)
    local = bin_with(tmp_path, "dockcheck.sh", "regctl", folder="home/.local/bin")
    fake = Fake()
    rc, _ = go(tmp_path, fake, env=env)
    assert rc == 0
    argv, _, child_env = fake.calls[0]
    assert argv == [str(local / "dockcheck.sh"), "-n", "-C"]
    assert child_env["PATH"] == os.pathsep.join([str(system), str(local)]) and child_env["HOME"] == env["HOME"]
    assert all(e["PATH"] == child_env["PATH"] for _, _, e in fake.calls)
    assert [a[0] for a, _, _ in fake.calls if os.path.basename(a[0]) == "regctl"] == [str(local / "regctl")] * 2


def test_search_path_adds_local_bin_once(tmp_path, monkeypatch):
    home = str(tmp_path / "h")
    assert mod.search_path({"PATH": "/a::/b", "HOME": home}) == ["/a", "/b", home + "/.local/bin"]
    assert mod.search_path({"PATH": home + "/.local/bin:/a", "HOME": home}) == [home + "/.local/bin", "/a"]
    monkeypatch.setenv("HOME", home)    # no HOME given: the user's own, as expanduser finds it
    assert mod.search_path({"PATH": "/a"}) == ["/a", home + "/.local/bin"]


def test_regctl_is_found_as_dockcheck_finds_it(tmp_path):
    """On the path first; else beside dockcheck.sh's real file (a link to it elsewhere doesn't count); else the bare
    name, which answers as a missing program."""
    real = bin_with(tmp_path, "dockcheck.sh", "regctl", folder="opt/dockcheck")
    link_dir = tmp_path / "links"
    link_dir.mkdir()
    (link_dir / "dockcheck.sh").symlink_to(real / "dockcheck.sh")
    assert mod.find_regctl(str(link_dir), str(link_dir / "dockcheck.sh")) == str(real / "regctl")
    on_path = bin_with(tmp_path, "regctl", folder="usr/bin")
    assert mod.find_regctl(os.pathsep.join([str(on_path), str(link_dir)]), str(link_dir / "dockcheck.sh")) == \
        str(on_path / "regctl")
    (real / "regctl").unlink()
    assert mod.find_regctl(str(link_dir), str(link_dir / "dockcheck.sh")) == "regctl"


# -- a whole run ---------------------------------------------------------------------------------------------

def test_each_container_dockcheck_names_is_listed_with_both_images_and_its_mounts(tmp_path):
    fake = Fake()
    rc, text = go(tmp_path, fake)
    assert rc == 0
    assert markdown(text) == ["2 containers have a newer image than the one they run (dockcheck.sh -n)."]
    assert logs(text) == {
        "app-web": ["container app-web", "compose project app", "compose service web", "image registry.example.org/web:2",
                    "running created 2026-10-01T10:00:00Z", "running version 2.3.0", "running revision " + "a" * 40,
                    "running source https://example.org/web",
                    "new created 2026-11-29T09:00:00Z", "new version 2.4.0", "new revision " + "b" * 40,
                    "new source https://example.org/web"],
        "app-web mounts": ["mount /srv/data", "mount /etc/web"],
        "chat-bot": ["container chat-bot", "compose project bot", "compose service core", "image example/bot:latest",
                     "running created 2026-11-07T10:28:00.5Z", "running version (no label)",
                     "running revision (no label)", "running source (no label)",
                     "new created 2026-11-29T18:45:00Z", "new version 1.4.2", "new revision " + "c" * 40,
                     "new source https://example.org/bot"],
        "chat-bot mounts": ["mount (none)"]}
    parsed = hkblocks.parse(text)
    assert parsed.findings == [] and parsed.actions == [] and parsed.bad_lines == []
    assert fake.programs() == ["dockcheck.sh", "docker", "docker", "regctl", "docker", "docker", "regctl"]


def test_a_terminal_shows_each_block_whole_up_to_twenty_mounts(tmp_path):
    """A terminal shows a log block's last 20 lines: what a container is and its images stay one block of 12, and its
    mounts are a block of their own, so 20 mounts still show the container's name."""
    from hkcore import term
    mounts = ["/m%d" % i for i in range(20)]
    rc, text = go(tmp_path, Fake(containers={**CONTAINERS, "app-web": CONTAINERS["app-web"][:4] + [mounts]}))
    shown = "\n".join(line for line, _ in term.stream_lines(text, 200, {}))
    assert rc == 0 and term.LOG_TAIL == 20
    assert "container app-web" in shown and "compose project app" in shown and "mount /m0" in shown


def test_nothing_to_update_says_so(tmp_path):
    fake = Fake(dockcheck=(0, "\n\x1b[0;32mContainers on latest version:\x1b[0m\napp-db\n\nNo updates available.\n", ""))
    rc, text = go(tmp_path, fake)
    assert rc == 0 and text == "No container has a newer image (dockcheck.sh -n).\n" and fake.programs() == ["dockcheck.sh"]


def test_nothing_to_update_with_an_error_says_both_and_exits_3(tmp_path):
    rc, text = go(tmp_path, Fake(dockcheck=(0, NONE_OUT, "")))
    assert rc == 3 and markdown(text) == ["No container has a newer image (dockcheck.sh -n).\n\n"
                                          "dockcheck.sh could not check 1 container, so it says it won't update it:"]
    assert logs(text) == {"not checked": ["old-bridge: failed to request manifest head "
                                          "registry.example.org/old-bridge:2026-01-01: unauthorized"]}


def test_the_reads_ask_only_for_what_is_printed():
    """No environment value and no host path is ever asked for: the container template names the reference, the image
    id, two compose labels and each mount's destination, nothing else; the image template a time and three labels."""
    fields = re.findall(r"\.[A-Za-z.]+|\"[^\"]+\"", mod.CONTAINER_FORMAT)
    assert fields == [".Config.Image", ".Image", ".Config.Labels", '"com.docker.compose.project"', ".Config.Labels",
                      '"com.docker.compose.service"', ".Mounts", ".Destination"]
    assert re.findall(r"\.[A-Za-z.]+|\"[^\"]+\"", mod.IMAGE_FORMAT) == [
        ".Created", ".Config.Labels", '"org.opencontainers.image.version"', ".Config.Labels",
        '"org.opencontainers.image.revision"', ".Config.Labels", '"org.opencontainers.image.source"']


def test_the_commands_it_runs(tmp_path):
    """dockcheck's check, then for each container its read, its running image's and the registry's new image's
    config, each name or reference after `--`; regctl reads the platform a plain `docker pull` takes."""
    fake = Fake()
    go(tmp_path, fake)
    argvs = [a for a, _, _ in fake.calls]
    assert argvs[0][1:] == ["-n", "-C"]
    assert argvs[1][1:] == ["inspect", "--type", "container", "--format", mod.CONTAINER_FORMAT, "--", "app-web"]
    assert argvs[2][1:] == ["image", "inspect", "--format", mod.IMAGE_FORMAT, "--", WEB_ID]
    assert argvs[3][1:] == ["image", "config", "--platform", "local", "--format", mod.IMAGE_FORMAT, "--",
                            "registry.example.org/web:2"]
    assert [t for _, t, _ in fake.calls] == [mod.BUDGET_S] + [mod.READ_S] * 6


def test_a_container_dockcheck_could_not_check_is_named_and_the_rest_stand(tmp_path):
    out = UPDATES_OUT.replace("\x1b[0;33mContainers with updates available:", "\x1b[0;31mContainers with errors, won't "
                              "get updated:\x1b[0m\nold-bridge - failed to request manifest head x: unauthorized\n"
                              "\x1b[0;34minfo:\x1b[0m 'unauthorized' often means not found in a public registry.\n\n"
                              "\x1b[0;33mContainers with updates available:")
    rc, text = go(tmp_path, Fake(dockcheck=(0, out, "")))
    assert rc == 3
    assert set(logs(text)) == {"app-web", "app-web mounts", "chat-bot", "chat-bot mounts", "not checked"}
    assert logs(text)["not checked"] == ["old-bridge: failed to request manifest head x: unauthorized"]
    assert markdown(text)[-1] == "dockcheck.sh could not check 1 container, so it says it won't update it:"


def test_a_registry_that_does_not_answer_for_one_is_named_and_the_rest_stand(tmp_path):
    fake = Fake(fail={("regctl", "example/bot:latest"): (
        1, "", "time=x level=WARN msg=retrying\nfailed to get manifest registry.example.org/bot:latest: unauthorized\n")})
    rc, text = go(tmp_path, fake)
    assert rc == 3
    bot = logs(text)["chat-bot"]
    assert "new image not read: regctl image config exited 1: failed to get manifest registry.example.org/bot:latest: " \
           "unauthorized" in bot and not any(l.startswith("new created") for l in bot)
    assert "new version 2.4.0" in logs(text)["app-web"]
    assert markdown(text)[0].endswith("Some of what follows could not be read: its lines say `not read`.")


@pytest.mark.parametrize("fail, line", [
    ((1, "", "Error response from daemon: No such container: chat-bot\n"),
     "not read: docker inspect exited 1: Error response from daemon: No such container: chat-bot"),
    ((124, "", ""), "not read: docker inspect gave no answer in 10 s"),
    ((0, '["only", "three", "fields"]', ""), "not read: docker inspect answered in a shape not asked for"),
    ((0, "{not json", ""), "not read: docker inspect answered in a shape not asked for"),
], ids=["gone", "timeout", "short", "not-json"])
def test_a_container_that_does_not_read_is_named_and_the_rest_stand(tmp_path, fail, line):
    fake = Fake(fail={("docker", "chat-bot"): fail})
    rc, text = go(tmp_path, fake)
    assert rc == 3 and logs(text)["chat-bot"] == ["container chat-bot", line] and "chat-bot mounts" not in logs(text)
    assert len(logs(text)["app-web"]) == 12 and logs(text)["app-web mounts"] == ["mount /srv/data", "mount /etc/web"]
    assert len(fake.calls) == 5    # nothing more of it is asked


def test_a_running_image_that_does_not_read_is_named(tmp_path):
    fake = Fake(fail={("docker", WEB_ID): (0, '["2026-10-01T10:00:00Z", 2, null, ""]', "")})
    rc, text = go(tmp_path, fake)
    assert rc == 3
    assert "running image not read: docker image inspect answered in a shape not asked for" in logs(text)["app-web"]
    assert "new version 2.4.0" in logs(text)["app-web"]


@pytest.mark.parametrize("dockcheck, words", [
    ((1, "\r[##--] 1/2 \n\x1b[0;31m\nYour current user does not have permissions to the docker socket - may require root"
         " / docker group. Exiting.\x1b[0m\n\n", ""),
     "dockcheck.sh -n -C exited 1: Your current user does not have permissions to the docker socket - may require "
     "root / docker group. Exiting."),
    ((2, "Syntax: dockcheck.sh [OPTION]\n", "bad option\x1b[31m\x07\n"), "dockcheck.sh -n -C exited 2: bad option"),
    ((1, "", ""), "dockcheck.sh -n -C exited 1"),
    ((124, "", ""), "dockcheck.sh -n -C gave no answer in 50 s"),
    ((0, "\nSomething else entirely.\n", ""), "dockcheck.sh -n -C answered in words this tool does not read"),
], ids=["socket", "option", "silent", "timeout", "words"])
def test_dockcheck_that_gives_no_answer_it_reads_is_one_line_and_exit_3(tmp_path, dockcheck, words):
    fake = Fake(dockcheck=dockcheck)
    rc, text = go(tmp_path, fake)
    assert rc == 3 and text == "No container listing: %s.\n" % words
    assert fake.programs() == ["dockcheck.sh"]


def test_a_run_out_of_time_names_what_it_could_not_read(tmp_path):
    """Every command shares one budget: a read gets what is left of it, at most READ_S, and none once it is spent."""
    clock = Clock(step=9.0)    # each look at the clock is 9 s later: the budget is spent part way
    fake = Fake()
    rc, text = go(tmp_path, fake, clock=clock)
    assert rc == 3
    # the budget ends 50 s after the first look; dockcheck gets what is left at the second, each read the rest, at most 10
    assert [t for _, t, _ in fake.calls] == [41, 10, 10, 10, 5]
    bot = logs(text)["chat-bot"]
    assert bot[-2:] == ["running image not read: no time was left to run docker image inspect",
                        "new image not read: no time was left to run regctl image config"]
    assert logs(text)["chat-bot mounts"] == ["mount (none)"]
    assert "new version 2.4.0" in logs(text)["app-web"]


def test_hostile_text_prints_cleaned_and_whole_and_parses_to_nothing(tmp_path):
    """Labels, a mount, the compose labels and dockcheck's error are outside text: control characters, a colour span, a
    fence, a status line, a planted button and 300 characters each print as one cleaned line in a log block, nothing
    cut, and the output parses to no finding, no button and no bad line."""
    long = "x" * 300
    hostile = ["a\x00b\x1b]0;title\x07c\nd", "{{fail:pwned}} ```` [k] ]",
               '```action\n{"label": "Run", "tool": "reboot", "args": {}}\n```', long]
    containers = {"app-web": ["registry.example.org/web:2\n```", WEB_ID, "warn [x] boom", "{{ok:fine}}",
                              ["/srv/\x1b[31mred", "```\nfail [y] planted"]]}
    images = {WEB_ID: ["2026-10-01T10:00:00Z"] + hostile[:3], "registry.example.org/web:2\n```": ["t"] + hostile[1:]}
    out = UPDATES_OUT.replace("chat-bot\n", "").replace(
        "\x1b[0;33mContainers with updates available:", "Containers with errors, won't get updated:\nold-bridge - "
        "```\x07 {{warn:x}} " + long + "\ninfo: x\n\n\x1b[0;33mContainers with updates available:")
    rc, text = go(tmp_path, Fake(dockcheck=(0, out, ""), containers=containers, images=images))
    parsed = hkblocks.parse(text)
    assert rc == 3 and parsed.findings == [] and parsed.actions == [] and parsed.bad_lines == []
    web = logs(text)["app-web"]
    assert web == ["container app-web", "compose project warn [x] boom", "compose service {{ok:fine}}",
                   "image registry.example.org/web:2 ```",
                   "running created 2026-10-01T10:00:00Z", "running version a b ]0;title c d",
                   "running revision {{fail:pwned}} ```` [k] ]",
                   'running source ```action {"label": "Run", "tool": "reboot", "args": {}} ```',
                   "new created t", "new version {{fail:pwned}} ```` [k] ]",
                   'new revision ```action {"label": "Run", "tool": "reboot", "args": {}} ```', "new source " + long]
    assert logs(text)["app-web mounts"] == ["mount /srv/ [31mred", "mount ``` fail [y] planted"]
    assert logs(text)["not checked"] == ["old-bridge: ``` {{warn:x}} " + long]
    assert set(logs(text)) == {"app-web", "app-web mounts", "not checked"}    # no fence in a value closed its block


# -- the tool's own settings ----------------------------------------------------------------------------------

def test_tool_toml_is_read_only_on_demand_and_its_timeout_holds_the_budget():
    spec = tomllib.loads((HK / "tools" / "container-updates" / "tool.toml").read_text())
    assert spec.get("changes") is False and "card" not in spec and "every" not in spec and spec["host"] == "any"
    m = re.fullmatch(r"(\d+)s", spec["timeout"])
    assert m and int(m.group(1)) == mod.BUDGET_S + 5


# -- whole runs of the real file, with stand-ins on its path -------------------------------------------------

STANDIN = """#!{python}
import os, sys
name, args = os.path.basename(sys.argv[0]), sys.argv[1:]
with open({log!r}, "a") as f:
    f.write(" ".join([name] + ["[%s]" % a for a in args]) + "\\n")
if name == "dockcheck.sh":
    sys.stdout.write(open({fixture!r}).read())
elif name == "docker" and args[1] == "--type":
    print('["registry.example.org/web:2","{web_id}","app","web",["/srv/data"]]')
elif name == "docker":
    print('["2026-10-01T10:00:00Z","2.3.0","{rev_a}","https://example.org/web"]')
elif name == "regctl":
    sys.stdout.write('["2026-11-29T09:00:00Z"\\n,"2.4.0"\\n,"{rev_b}"\\n,"https://example.org/web"\\n]')
"""


def run_file(tmp_path, folder):
    """The tool's own file run as housekeepd runs it on a host (its _lib on PYTHONPATH), with the stand-ins named in
    `folder` in ~/.local/bin and a PATH of one empty folder, so no real program of these names can answer."""
    log = tmp_path / "calls.log"
    fixture = tmp_path / "dockcheck.out"
    fixture.write_text(UPDATES_OUT.replace("chat-bot\n", ""))
    home = tmp_path / "home"
    (home / ".local" / "bin").mkdir(parents=True, exist_ok=True)
    for name in folder:
        p = home / ".local" / "bin" / name
        p.write_text(STANDIN.format(python=sys.executable, log=str(log), fixture=str(fixture), web_id=WEB_ID,
                                    rev_a="a" * 40, rev_b="b" * 40))
        p.chmod(0o755)
    empty = tmp_path / "empty"
    empty.mkdir()
    env = {"PATH": str(empty), "HOME": str(home), "PYTHONPATH": str(HK / "tools" / "_lib")}
    r = subprocess.run([sys.executable, str(HK / "tools" / "container-updates" / "run")], env=env, cwd=str(tmp_path),
                       capture_output=True, text=True, timeout=60)
    return r, log.read_text().splitlines() if log.exists() else []


def test_it_never_updates_anything(tmp_path):
    """The stand-ins record every option they are given: dockcheck sees only -n (check, no update) and -C (its config,
    which can turn on pruning, backups, pushes and self-updates, unread); docker is only asked to inspect, regctl only
    to read an image's config. Nothing pulls, recreates, prunes or tags."""
    r, calls = run_file(tmp_path, ["dockcheck.sh", "docker", "regctl"])
    assert r.returncode == 0, r.stderr
    assert calls == [
        "dockcheck.sh [-n] [-C]",
        "docker [inspect] [--type] [container] [--format] [%s] [--] [app-web]" % mod.CONTAINER_FORMAT,
        "docker [image] [inspect] [--format] [%s] [--] [%s]" % (mod.IMAGE_FORMAT, WEB_ID),
        "regctl [image] [config] [--platform] [local] [--format] [%s] [--] [registry.example.org/web:2]" % mod.IMAGE_FORMAT]
    assert "new version 2.4.0" in r.stdout and "mount /srv/data" in r.stdout


def test_a_host_without_dockcheck_says_so_in_one_line(tmp_path):
    r, calls = run_file(tmp_path, ["docker", "regctl"])
    assert r.returncode == 0 and calls == []
    assert r.stdout == ("No container listing here: dockcheck.sh is not installed (looked for on PATH and in "
                        "~/.local/bin).\n")

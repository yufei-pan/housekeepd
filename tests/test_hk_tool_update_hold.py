"""The update-hold fix tool (housekeepd/tools/update-hold/run), with a fake docker and journalctl and the hold file in a
temp folder: it writes one container's line for one night, renews it keeping the first night, refuses past
HOLD_NIGHTS_MAX nights in a row, and refuses with a code what it must not hold (README "Holding a container back")."""
import contextlib
import fcntl
import io
import json
import os
import stat
import subprocess
import sys
import time

import pytest

import hktool
from hk_testlib import HK, load_run
from hkcore.toolspec import load_tools

mod = load_run("update-hold")
DAY = 86400
# A weigh at 01:00 local time on a made-up night, and the run of the check 5 minutes later
START = time.mktime((2031, 6, 10, 1, 0, 0, 0, 0, -1))
NOW = START + 300
NIGHT = hktool.night_of(START)
COMPOSE = {"bot-core": "example/bot:latest", "bot-db": "example/db:16", "web": "example/web"}
# Running containers that dockcheck does not update: one that carries the compose project label and no working_dir
# label (Nextcloud AIO's own do, its mastercontainer excepted: that one has both), and one made by `docker run`, with no
# compose label at all
PROJECT_ONLY = {"aio-db": "example/aio-db:1"}
BARE = {"scratch": "example/scratch"}


class Fake:
    """docker (ps, inspect) answering `containers` {name: image}, the compose ones (both compose labels), beside
    PROJECT_ONLY and BARE; and journalctl answering whether update.service started since --since (`started`: epoch
    seconds of its start lines). `docker ps --filter label=KEY` lists only the containers that have that label, and
    inspect's format asks for the working_dir label's value (empty when there is none), as docker does. rc 1 for a
    command told to fail."""

    def __init__(self, containers=None, started=(), fail=(), project_only=None, bare=None):
        self.containers = dict(COMPOSE if containers is None else containers)
        self.project_only = dict(PROJECT_ONLY if project_only is None else project_only)
        self.bare = dict(BARE if bare is None else bare)
        self.started, self.fail, self.calls = list(started), set(fail), []
        self.folders = {}    # a container's working_dir label, where a test gives its own

    def labels(self):
        """{name: (image, set of label keys)} of every running container."""
        every = {n: (i, {mod.COMPOSE_DIR_LABEL, "com.docker.compose.project"}) for n, i in self.containers.items()}
        every.update({n: (i, {"com.docker.compose.project"}) for n, i in self.project_only.items()})
        every.update({n: (i, set()) for n, i in self.bare.items()})
        return every

    def __call__(self, argv, timeout=10):
        self.calls.append(list(argv))
        if argv[0] in self.fail or " ".join(argv[:2]) in self.fail:
            return 1, "", "Cannot connect to the Docker daemon"
        if argv[:2] == ["docker", "ps"]:
            keys = [argv[i + 1][len("label="):] for i, a in enumerate(argv) if a == "--filter"]
            return 0, "".join("id-%s\n" % n for n, (_, have) in self.labels().items() if set(keys) <= have), ""
        if argv[:2] == ["docker", "inspect"]:
            assert mod.COMPOSE_DIR_LABEL in argv[3]    # the format reads the working_dir label's value
            every = self.labels()
            by_id = {"id-" + n: n for n in every}
            assert argv[3].count("{{json ") == 3    # each field as docker's json writes it
            return 0, "".join(json.dumps(["/" + by_id[i], every[by_id[i]][0], self.folders.get(
                by_id[i], "/srv/" + by_id[i] if mod.COMPOSE_DIR_LABEL in every[by_id[i]][1] else "")]) + "\n"
                for i in argv[4:]), ""
        if argv[0] == "journalctl":
            since = float(argv[argv.index("--since") + 1].lstrip("@"))
            return 0, "".join("Starting update.service - Daily Update Service...\n" for t in self.started
                              if t >= since), ""
        return 127, "", "not found"


def hold(tmp_path, fake, container="bot-core", reason="its settings live in the container: copy them out first",
         start=START, now=NOW, skip=None):
    out = io.StringIO()
    argv = ["container=" + container, "reason=" + reason, "weigh_start=%s" % start]
    rc = mod.main(argv + ([] if skip is None else ["skip=" + skip]), run=fake, out=out, now=now,
                  hold_file=str(tmp_path / "hold"), lock_file=str(tmp_path / "hold.lock"))
    return rc, out.getvalue()


def lines(tmp_path):
    path = tmp_path / "hold"
    return path.read_text().splitlines() if path.exists() else []


def line(name, night=NIGHT, first=None, end=None, reason="r"):
    return "%d\t%s\t%s\t%s\t%s" % (end if end is not None else START + DAY, night, first or night, name, reason)


def write(tmp_path, *rows):
    (tmp_path / "hold").write_text("".join(r + "\n" for r in rows))


def night(days):
    """The night `days` nights from this one (negative: before)."""
    return hktool.night_of(START + days * DAY)


def test_a_hold_writes_one_line_that_ends_24_hours_after_the_weigh_began(tmp_path):
    rc, out = hold(tmp_path, Fake())
    assert rc == 0, out
    assert lines(tmp_path) == ["%d\t%s\t%s\tbot-core\tits settings live in the container: copy them out first"
                               % (START + DAY, NIGHT, NIGHT)]
    assert stat.S_IMODE(os.stat(str(tmp_path / "hold")).st_mode) == 0o600
    until = time.strftime("%Y-%m-%d %H:%M %Z", time.localtime(START + DAY))
    assert "ok [hold] bot-core is held out of the update until %s (night 1 of 7)" % until in out
    assert sorted(os.listdir(str(tmp_path))) == ["hold", "hold.lock"]    # no temp file left


def test_the_questions_to_docker_and_the_journal_are_exactly_these(tmp_path):
    """The stand-in answers whatever it is asked, so only this holds the argv. Without `-q` docker prints a table and no
    id; without `-o cat` and `-q` journalctl prints "-- No entries --", which reads as a run that started: either way no
    hold would ever be written."""
    fake = Fake({"bot-core": "example/bot:latest"}, project_only={}, bare={})
    rc, out = hold(tmp_path, fake)
    assert rc == 0 and "ok [hold]" in out
    ps, inspect, journal = fake.calls
    assert ps == ["docker", "ps", "-q", "--no-trunc"]
    assert inspect[:3] == ["docker", "inspect", "--format"] and inspect[4:] == ["id-bot-core"]
    assert journal == ["journalctl", "-q", "--no-pager", "-o", "cat", "-n", "1", "--since", "@%d" % START, "_PID=1",
                       "UNIT=update.service", "MESSAGE_ID=7d4958e842da4a758f6c1cdc7b36dcc5"]


def test_the_end_is_the_weighs_start_plus_24_hours_whenever_it_is_written(tmp_path):
    hold(tmp_path, Fake(), now=START + 23 * 3600)    # a late hold ends when an early one would
    assert lines(tmp_path)[0].split("\t")[0] == str(int(START) + DAY)


def test_the_reason_is_one_field_whatever_it_holds(tmp_path):
    reason = "a\ttab, a\nline end, $(touch x) and `id`\x1b[31m"
    rc, out = hold(tmp_path, Fake(), reason=reason)
    assert rc == 0, out
    [only] = lines(tmp_path)
    assert only.split("\t")[3:] == ["bot-core", "a tab, a line end, $(touch x) and `id` [31m"]


def test_a_container_that_is_not_a_running_compose_one_is_refused_naming_those_that_are(tmp_path):
    rc, out = hold(tmp_path, Fake(), container="bot")
    assert rc == 0 and lines(tmp_path) == []
    assert out.strip().endswith("fail [hold:not_compose] no running compose container here is named bot; those that "
                                "are: bot-core, bot-db, web\n```")


def test_a_host_where_no_container_runs_says_so_and_docker_is_asked_about_none(tmp_path):
    """`docker inspect` with no id is an error, which would read as docker not answering."""
    fake = Fake({}, project_only={}, bare={})
    rc, out = hold(tmp_path, fake)
    assert rc == 0 and lines(tmp_path) == [] and fake.calls == [["docker", "ps", "-q", "--no-trunc"]]
    assert "fail [hold:not_compose] no running compose container here is named bot-core; those that are: none\n" in out


@pytest.mark.parametrize("name", ["aio-db", "scratch"])
def test_a_container_dockcheck_does_not_update_is_refused_as_no_compose_container(tmp_path, name):
    """Nextcloud AIO's own containers (its mastercontainer excepted: that one has both) carry the compose project label
    and no working_dir label: dockcheck skips them ("not checked, no compose file"), so a hold of one would hold
    nothing. A `docker run` container has neither."""
    rc, out = hold(tmp_path, Fake(), container=name)
    assert rc == 0 and lines(tmp_path) == []
    assert ("fail [hold:not_compose] no running compose container here is named %s; those that are: bot-core, bot-db, "
            "web\n" % name) in out


def test_an_images_label_is_one_field_whatever_it_holds(tmp_path):
    """A label is its image's own text: a line in it that looks like another container's is no container."""
    fake = Fake()
    fake.folders["web"] = "/srv/web\n/fake\texample/bot:latest\t/srv/x\n[\"/fake\",\"example/bot:latest\",\"/srv/x\"]"
    rc, out = hold(tmp_path, fake)
    assert rc == 0 and "ok [hold]" in out and len(lines(tmp_path)) == 1, out


@pytest.mark.parametrize("answer", ["not json\n", "{}\n", "[1,2]\n", "[1,2,3]\n", "7\n"])
def test_an_inspect_in_another_shape_is_no_answer(tmp_path, answer):
    fake = Fake()
    rc, out = hold(tmp_path, lambda argv, t=10: (0, answer, "") if argv[:2] == ["docker", "inspect"] else fake(argv, t))
    assert rc == 0 and "fail [hold:no_answer] docker did not answer" in out and lines(tmp_path) == []


def test_the_compose_rule_is_a_working_dir_label_that_is_not_empty(tmp_path):
    fake = Fake()
    rc, out = hold(tmp_path, fake)
    assert rc == 0 and len(lines(tmp_path)) == 1, out
    ask = [c for c in fake.calls if c[:2] == ["docker", "inspect"]][0]
    assert "index .Config.Labels \"com.docker.compose.project.working_dir\"" in ask[3]
    assert mod.COMPOSE_DIR_LABEL == "com.docker.compose.project.working_dir"    # dockcheck v0.8.4's own label
    ids = {a for a in ask[4:]}
    assert ids == {"id-" + n for n in list(COMPOSE) + list(PROJECT_ONLY) + list(BARE)}    # none is left to a filter


def test_the_other_containers_do_not_make_two_compose_ones_share_an_image(tmp_path):
    """A container that dockcheck never pulls can't move a tag, so it does not count as sharing the held one's image,
    though each of these has the held one's own reference (the second without its tag, which compares equal)."""
    rc, out = hold(tmp_path, Fake(project_only={"aio-db": "example/bot:latest"}, bare={"scratch": "example/bot"}))
    assert rc == 0 and len(lines(tmp_path)) == 1, out


def test_once_update_service_started_since_the_weigh_began_it_is_refused(tmp_path):
    fake = Fake(started=[START + 120])    # tonight's run started two minutes after the weigh began
    rc, out = hold(tmp_path, fake)
    assert rc == 0 and lines(tmp_path) == []
    assert "fail [hold:run_started] update.service has started since the weigh began" in out
    [ask] = [c for c in fake.calls if c[0] == "journalctl"]
    assert ask[ask.index("--since") + 1] == "@%d" % START
    assert {"_PID=1", "UNIT=update.service", "MESSAGE_ID=" + mod.UNIT_STARTING} <= set(ask)


def test_a_run_that_started_before_the_weigh_began_does_not_refuse(tmp_path):
    rc, out = hold(tmp_path, Fake(started=[START - DAY + 7200]))    # the previous night's run
    assert rc == 0 and len(lines(tmp_path)) == 1, out


def test_renewing_keeps_the_first_night(tmp_path):
    write(tmp_path, line("bot-core", night(-1), first=night(-3), end=START))    # held the 3 nights before this one
    rc, out = hold(tmp_path, Fake())
    assert rc == 0 and "(night 4 of 7)" in out
    assert lines(tmp_path) == [line("bot-core", NIGHT, first=night(-3),
                                    reason="its settings live in the container: copy them out first")]


def test_a_second_hold_the_same_night_keeps_its_first_night(tmp_path):
    write(tmp_path, line("bot-core", NIGHT, first=night(-2)))
    rc, out = hold(tmp_path, Fake(), reason="a better reason")
    assert rc == 0 and "(night 3 of 7)" in out
    assert lines(tmp_path) == [line("bot-core", NIGHT, first=night(-2), reason="a better reason")]


def test_past_seven_nights_in_a_row_it_is_refused_and_the_old_line_stays(tmp_path):
    old = line("bot-core", night(-1), first=night(-7), end=START)    # held the 7 nights before this one
    write(tmp_path, old)
    rc, out = hold(tmp_path, Fake())
    assert rc == 0 and lines(tmp_path) == [old]
    assert "fail [hold:held_too_long] bot-core was held 7 nights in a row (from %s): it updates tonight" % night(-7) \
        in out
    write(tmp_path, line("bot-core", night(-1), first=night(-6), end=START))    # 6 before this one: the 7th is allowed
    rc, out = hold(tmp_path, Fake())
    assert "(night 7 of 7)" in out


def test_a_night_with_no_hold_starts_the_count_again(tmp_path):
    write(tmp_path, line("bot-core", night(-2), first=night(-8), end=START - DAY))    # not held the night before
    rc, out = hold(tmp_path, Fake())
    assert rc == 0 and "(night 1 of 7)" in out
    assert lines(tmp_path) == [line("bot-core", reason="its settings live in the container: copy them out first")]


def test_a_line_whose_first_night_is_no_date_starts_the_count_again(tmp_path):
    """The file is one a person may edit, and the script never reads that field: the hold must still be renewed."""
    write(tmp_path, line("bot-core", first="last week"))
    rc, out = hold(tmp_path, Fake())
    assert rc == 0 and "(night 1 of 7)" in out and [l.split("\t")[2] for l in lines(tmp_path)] == [NIGHT]


def test_other_lines_stay_unless_they_ended_over_a_day_ago(tmp_path):
    kept = line("web", night(-1), end=START + 10)    # the previous night's: the next weigh may renew it
    gone = line("bot-db", night(-2), end=NOW - DAY - 1)
    odd = "a line housekeepd did not write"
    write(tmp_path, kept, gone, odd)
    rc, out = hold(tmp_path, Fake())
    assert rc == 0, out
    assert lines(tmp_path) == [kept, odd, line("bot-core", reason="its settings live in the container: copy them out "
                                                                  "first")]


@pytest.mark.parametrize("image, other", [("example/bot:latest", "example/bot"), ("example/bot", "example/bot"),
                                          ("registry.example:5000/bot@sha256:ab", "registry.example:5000/bot@sha256:ab"),
                                          ("registry.example:5000/bot", "registry.example:5000/bot:latest")])
def test_a_container_sharing_its_image_reference_is_refused(tmp_path, image, other):
    rc, out = hold(tmp_path, Fake({"bot-core": image, "bot-worker": other, "web": "example/web"}))
    assert rc == 0 and lines(tmp_path) == []
    assert "fail [hold:shared_image] bot-core shares its image %s with bot-worker" % image in out


@pytest.mark.parametrize("image, other", [("nginx:1.27", "docker.io/library/nginx:1.27"),
                                          ("nginx", "index.docker.io/library/nginx:latest"),
                                          ("library/nginx", "nginx:latest"),
                                          ("nginx:1.27", "docker.io/nginx:1.27"),
                                          ("index.docker.io/nginx", "nginx"),
                                          ("example/bot", "docker.io/example/bot:latest")])
def test_one_image_written_two_ways_is_shared(tmp_path, image, other):
    """Docker reads a reference with no registry as Docker Hub's, and a one-part name there as an official image: a
    pull for either spelling moves the other's tag, so a hold of one would be undone by compose."""
    rc, out = hold(tmp_path, Fake({"bot-core": image, "bot-worker": other, "web": "example/web"}))
    assert rc == 0 and lines(tmp_path) == []
    assert "fail [hold:shared_image] bot-core shares its image %s with bot-worker" % image in out


@pytest.mark.parametrize("image, other", [("localhost/bot", "bot"), ("registry.example:5000/bot", "bot"),
                                          ("registry.example/library/bot", "bot"),
                                          ("Registry/bot", "docker.io/Registry/bot"),
                                          ("ghcr.io/example/bot", "example/bot")])
def test_the_same_name_on_another_registry_is_not_shared(tmp_path, image, other):
    rc, out = hold(tmp_path, Fake({"bot-core": image, "bot-worker": other}))
    assert rc == 0 and len(lines(tmp_path)) == 1, out


def test_another_tag_of_the_same_image_is_not_shared(tmp_path):
    rc, out = hold(tmp_path, Fake({"bot-core": "example/bot:2", "bot-old": "example/bot:1",
                                   "bot-port": "registry.example:5000/bot"}))
    assert rc == 0 and len(lines(tmp_path)) == 1, out


@pytest.mark.parametrize("ref, other", [("registry.example:5000/bot", "registry.example:5000/bot:2"),
                                        ("registry.example:5000/bot:2", "registry.example:5000/bot")])
def test_a_registrys_port_is_no_tag(tmp_path, ref, other):
    """`host:5000/app` is an image with no tag (so `:latest`), never a tag `5000/app` of `host`: it shares no
    reference with another tag of the same image."""
    rc, out = hold(tmp_path, Fake({"bot-core": ref, "bot-old": other}))
    assert rc == 0 and len(lines(tmp_path)) == 1, out


ENDED = "a hold lasts 24 hours from its start: one from it would already have ended"


@pytest.mark.parametrize("start, words", [(NOW + 1, "is in the future"), (NOW + 0.001, "is in the future"),
                                          (NOW + 61, "is in the future"), (NOW - DAY, ENDED), (NOW - DAY + 0.5, ENDED),
                                          (1e300, "the weigh's start, 1e+300, is in the future"), (-1e300, ENDED)])
def test_a_weigh_start_out_of_its_day_is_refused(tmp_path, start, words):
    """Any start after now (a weigh takes minutes, so none is allowed ahead of the clock), and any whose hold would
    already have ended: its end, its start's whole second plus a day, is not after now. A finite number too large for a
    time is a refusal as well, never a traceback (nan and inf are argument errors)."""
    rc, out = hold(tmp_path, Fake(), start=start)
    assert rc == 0 and lines(tmp_path) == [] and "fail [hold:bad_start]" in out and words in out


@pytest.mark.parametrize("start, now", [(NOW, NOW), (NOW - 0.5, NOW), (START, NOW + 0.7), (NOW - DAY + 1, NOW)])
def test_the_line_it_writes_is_live_for_the_script_at_once_and_never_ends_over_a_day_ahead(tmp_path, start, now):
    """The lessons' sentence: the receiver ignores a line ending further off than any writer of ours would set. A start
    up to now gives an end at most 24 hours past the clock of this host, which the script's own read shares."""
    rc, out = hold(tmp_path, Fake(), start=start, now=now)
    assert rc == 0 and "ok [hold]" in out, out
    [only] = hktool.read_holds(str(tmp_path / "hold"))
    assert hktool.live_hold(only, now) and only.end <= now + DAY


@pytest.mark.parametrize("given", [[], ["weigh_start="], ["weigh_start=now"], ["weigh_start= Now "]])
def test_a_hold_with_no_start_given_begins_now(tmp_path, given):
    """A person who holds by hand types no epoch time: the hold is for now's night and ends 24 hours from now."""
    out = io.StringIO()
    rc = mod.main(["container=bot-core", "reason=r"] + given, run=Fake(), out=out, now=NOW + 0.5,
                  hold_file=str(tmp_path / "hold"), lock_file=str(tmp_path / "hold.lock"))
    assert rc == 0 and "ok [hold] bot-core is held" in out.getvalue(), out.getvalue()
    assert lines(tmp_path) == [line("bot-core", hktool.night_of(NOW), end=int(NOW) + DAY)]


@pytest.mark.parametrize("fail, words", [("docker ps", "docker did not answer"),
                                         ("docker inspect", "docker did not answer"),
                                         ("journalctl", "journalctl did not answer")])
def test_no_answer_holds_nothing(tmp_path, fail, words):
    rc, out = hold(tmp_path, Fake(fail=[fail]))
    assert rc == 0 and lines(tmp_path) == [] and "fail [hold:no_answer] " + words in out


@pytest.mark.parametrize("argv", [
    ["container=bot,core", "reason=r", "weigh_start=%d" % START],
    ["container=bot core", "reason=r", "weigh_start=%d" % START],
    ["container=-x", "reason=r", "weigh_start=%d" % START],
    ["container=bot-core", "reason= \t ", "weigh_start=%d" % START],
    ["container=bot-core", "reason=r", "weigh_start=tonight"],
    ["container=bot-core", "reason=r", "weigh_start=nan"],
])
def test_bad_arguments_exit_2_and_write_nothing(tmp_path, argv):
    fake = Fake()
    rc = mod.main(argv, run=fake, out=io.StringIO(), now=NOW, hold_file=str(tmp_path / "hold"),
                  lock_file=str(tmp_path / "hold.lock"))
    assert rc == 2 and fake.calls == [] and lines(tmp_path) == []


def test_the_program_itself_reads_its_arguments_and_the_clock(tmp_path):
    """The runner starts the file. Each of these ends before docker or the hold file is asked; PATH is an empty folder all
    the same."""
    def start(*args):
        r = subprocess.run([sys.executable, str(HK / "tools" / "update-hold" / "run"), *args], capture_output=True, text=True,
                           timeout=60, env={"PATH": str(tmp_path), "PYTHONPATH": str(HK / "tools" / "_lib"), "HK_HOST": "vps"})
        return r.returncode, r.stdout, r.stderr
    for args, words in (([], "container="), (["container=bot-core"], "reason= is required"),
                        (["container=bot-core", "reason=r", "weigh_start=tonight"], "weigh_start= must be")):
        rc, out, err = start(*args)
        assert (rc, out) == (2, "") and err.startswith("update-hold: " + words), args
    rc, out, err = start("container=bot-core", "reason=r", "weigh_start=%d" % (time.time() - 2 * DAY))
    assert rc == 0 and "would already have ended" in out, err    # a clock that reads too small calls this the future
    rc, out, err = start("container=bot-core", "reason=r", "weigh_start=%d" % (time.time() + DAY))
    assert rc == 0 and "fail [hold:bad_start]" in out and "is in the future" in out, err


def test_the_hold_files_read_and_rewrite_both_happen_under_one_hold_of_the_writers_lock(tmp_path, monkeypatch):
    """Two writers (a hold, an Upgrade now) lose each other's line unless each reads and rewrites under one lock: both
    steps run while the lock is held, and in the same hold of it (a lock taken once for the read and again for the
    rewrite lets the other writer in between)."""
    lock = str(tmp_path / "hold.lock")
    events = []

    def under_lock(real, what):
        def wrapped(*a, **kw):
            fd = os.open(lock, os.O_RDWR)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)    # taken by another open file: the lock is held
                events.append((what, False))
            except BlockingIOError:
                events.append((what, True))
            finally:
                os.close(fd)
            return real(*a, **kw)
        return wrapped

    real_lock = hktool.hold_lock

    @contextlib.contextmanager
    def marked_lock(path):
        with real_lock(path):
            events.append("lock")
            try:
                yield
            finally:
                events.append("unlock")

    monkeypatch.setattr(hktool, "hold_lock", marked_lock)
    monkeypatch.setattr(hktool, "read_holds", under_lock(hktool.read_holds, "read"))
    monkeypatch.setattr(hktool, "rewrite_holds", under_lock(hktool.rewrite_holds, "rewrite"))
    rc, out = hold(tmp_path, Fake())
    assert rc == 0 and "ok [hold]" in out
    assert events == ["lock", ("read", True), ("rewrite", True), "unlock"]


def test_a_hold_file_that_cant_be_read_is_an_honest_failure_that_writes_nothing(tmp_path):
    (tmp_path / "hold").mkdir()    # a folder where the file should be
    with pytest.raises(OSError):
        hold(tmp_path, Fake())
    assert os.listdir(str(tmp_path / "hold")) == [] and sorted(os.listdir(str(tmp_path))) == ["hold", "hold.lock"]


def test_the_tool_toml_marks_the_container_for_the_door_and_is_never_auto():
    tool = load_tools(HK / "tools", ["hub"], "hub")["update-hold"]
    assert tool.error is None and tool.changes and not tool.auto
    assert tool.holds_container == "container" and sorted(tool.params) == ["container", "reason", "skip", "weigh_start"]
    assert all(tool.params[p].default is None for p in ("container", "reason"))    # each required
    assert tool.params["weigh_start"].default == "now"    # `hk hold` gives its own (Engine.hold)
    assert tool.params["skip"].default == ""    # the core leaves none out: a site sets its own run's names


@pytest.mark.parametrize("skip", ["bot-core", "web, bot-core", "web bot-core,bot-core"])
def test_a_container_the_hosts_own_run_leaves_out_is_refused_and_nothing_is_asked(tmp_path, skip):
    """A hold of what the site's run leaves out of its container step whatever the hold says (its `-e`) would change
    nothing: the card would show a hold whose Upgrade now does nothing, or the script would ignore the line. Refused
    before docker or the journal is asked."""
    write(tmp_path, line("web"))
    fake = Fake()
    rc, out = hold(tmp_path, fake, skip=skip)
    assert rc == 0 and out == ("```status\nfail [hold:left_out] this host's own update run leaves bot-core out of its "
                               "container step whatever a hold says, so a hold would change nothing\n```\n")
    assert fake.calls == [] and lines(tmp_path) == [line("web")]


@pytest.mark.parametrize("skip", ["", "web", "bot-core-old,core", "Bot-core"])
def test_a_skip_that_doesnt_name_the_container_holds_as_before(tmp_path, skip):
    rc, out = hold(tmp_path, Fake(), skip=skip)    # names are exact, as dockcheck's -e and docker's own are
    assert rc == 0 and "\nok [hold] bot-core is held" in out, out


@pytest.mark.parametrize("skip", ["a", "bot,core;x", "-e", "bot core\tx\u00e9"])
def test_a_skip_that_is_not_container_names_is_an_argument_error(tmp_path, skip, capsys):
    rc, out = hold(tmp_path, Fake(), skip=skip)
    assert rc == 2 and out == "" and lines(tmp_path) == []
    assert "skip= takes container names" in capsys.readouterr().err


def test_skip_is_read_by_the_one_reader_container_updates_takes_too(tmp_path, monkeypatch):
    """update-hold calls hktool's `skip_names` (a spy sees the text it is given); container-updates holds that same
    function, not a copy of it. Two tools given one site list must read it alike."""
    seen, real = [], hktool.skip_names
    assert load_run("container-updates").skip_names is real

    def spy(text):
        seen.append(text)
        return real(text)
    monkeypatch.setattr(hktool, "skip_names", spy)
    rc, out = hold(tmp_path, Fake(), skip="web, bot-db")
    assert rc == 0 and seen == ["web, bot-db"], out

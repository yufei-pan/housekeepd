"""The update-hold fix tool (housekeepd/tools/update-hold/run), with a fake docker and journalctl and the hold file in a
temp folder: it writes one container's line for one night, renews it keeping the first night, refuses past
HOLD_NIGHTS_MAX nights in a row, and refuses with a code what it must not hold (README "Holding a container back")."""
import io
import os
import stat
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


class Fake:
    """docker (ps, inspect) answering `containers` {name: image}, and journalctl answering whether update.service
    started since --since (`started`: epoch seconds of its start lines). rc 1 for a command told to fail."""

    def __init__(self, containers=None, started=(), fail=()):
        self.containers = dict(COMPOSE if containers is None else containers)
        self.started, self.fail, self.calls = list(started), set(fail), []

    def __call__(self, argv, timeout=10):
        self.calls.append(list(argv))
        if argv[0] in self.fail or " ".join(argv[:2]) in self.fail:
            return 1, "", "Cannot connect to the Docker daemon"
        if argv[:2] == ["docker", "ps"]:
            assert "label=com.docker.compose.project" in argv
            return 0, "".join("id-%s\n" % n for n in self.containers), ""
        if argv[:2] == ["docker", "inspect"]:
            by_id = {"id-" + n: n for n in self.containers}
            return 0, "".join("/%s\t%s\n" % (by_id[i], self.containers[by_id[i]]) for i in argv[4:]), ""
        if argv[0] == "journalctl":
            since = float(argv[argv.index("--since") + 1].lstrip("@"))
            return 0, "".join("Starting update.service - Daily Update Service...\n" for t in self.started
                              if t >= since), ""
        return 127, "", "not found"


def hold(tmp_path, fake, container="bot-core", reason="its settings live in the container: copy them out first",
         start=START, now=NOW):
    out = io.StringIO()
    rc = mod.main(["container=" + container, "reason=" + reason, "weigh_start=%s" % start], run=fake, out=out,
                  now=now, hold_file=str(tmp_path / "hold"), lock_file=str(tmp_path / "hold.lock"))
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
    assert "ok [hold] bot-core is held out of the update until" in out and "(night 1 of 7)" in out
    assert sorted(os.listdir(str(tmp_path))) == ["hold", "hold.lock"]    # no temp file left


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
                                          ("registry.example:5000/bot@sha256:ab", "registry.example:5000/bot@sha256:ab")])
def test_a_container_sharing_its_image_reference_is_refused(tmp_path, image, other):
    rc, out = hold(tmp_path, Fake({"bot-core": image, "bot-worker": other, "web": "example/web"}))
    assert rc == 0 and lines(tmp_path) == []
    assert "fail [hold:shared_image] bot-core shares its image %s with bot-worker" % image in out


def test_another_tag_of_the_same_image_is_not_shared(tmp_path):
    rc, out = hold(tmp_path, Fake({"bot-core": "example/bot:2", "bot-old": "example/bot:1",
                                   "bot-port": "registry.example:5000/bot"}))
    assert rc == 0 and len(lines(tmp_path)) == 1, out


@pytest.mark.parametrize("start, words", [(NOW + 61, "is in the future"), (NOW - DAY, "over 24 hours ago")])
def test_a_weigh_start_out_of_its_day_is_refused(tmp_path, start, words):
    rc, out = hold(tmp_path, Fake(), start=start)
    assert rc == 0 and lines(tmp_path) == [] and "fail [hold:bad_start]" in out and words in out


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
    ["container=bot-core", "reason=r"],
])
def test_bad_arguments_exit_2_and_write_nothing(tmp_path, argv):
    fake = Fake()
    rc = mod.main(argv, run=fake, out=io.StringIO(), now=NOW, hold_file=str(tmp_path / "hold"),
                  lock_file=str(tmp_path / "hold.lock"))
    assert rc == 2 and fake.calls == [] and lines(tmp_path) == []


def test_the_tool_toml_marks_the_container_for_the_door_and_is_never_auto():
    tool = load_tools(HK / "tools", ["hub"], "hub")["update-hold"]
    assert tool.error is None and tool.changes and not tool.auto
    assert tool.holds_container == "container" and sorted(tool.params) == ["container", "reason", "weigh_start"]
    assert all(tool.params[p].default is None for p in tool.params)    # each required, the weigh's start too

"""The update-hold fix tool (housekeepd/tools/update-hold/run), with a fake docker and journalctl and the hold file in a
temp folder: it writes one container's line for one night, renews it keeping the first night, refuses past
HOLD_NIGHTS_MAX nights in a row, and refuses with a code what it must not hold (README "Holding a container back")."""
import contextlib
import fcntl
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
            return 0, "".join("/%s\t%s\t%s\n" % (by_id[i], every[by_id[i]][0],
                                                   "/srv/" + by_id[i] if mod.COMPOSE_DIR_LABEL in every[by_id[i]][1]
                                                   else "") for i in argv[4:]), ""
        if argv[0] == "journalctl":
            since = float(argv[argv.index("--since") + 1].lstrip("@"))
            return 0, "".join("Starting update.service - Daily Update Service...\n" for t in self.started
                              if t >= since), ""
        return 127, "", "not found"


def hold(tmp_path, fake, container="bot-core", reason="its settings live in the container: copy them out first",
         start=START, now=NOW, skip=None, one_a_night=None):
    """One run of the tool, as `hk hold` makes it with `one_a_night=True`; by default as a person's hold is made (the
    param left out, which is its default, false)."""
    out = io.StringIO()
    argv = ["container=" + container, "reason=" + reason, "weigh_start=%s" % start]
    argv += [] if skip is None else ["skip=" + skip]
    argv += [] if one_a_night is None else ["one_a_night=%s" % ("true" if one_a_night is True else one_a_night)]
    rc = mod.main(argv, run=fake, out=out, now=now, hold_file=str(tmp_path / "hold"),
                  lock_file=str(tmp_path / "hold.lock"))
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


@pytest.mark.parametrize("name", ["aio-db", "scratch"])
def test_a_container_dockcheck_does_not_update_is_refused_as_no_compose_container(tmp_path, name):
    """Nextcloud AIO's own containers (its mastercontainer excepted: that one has both) carry the compose project label
    and no working_dir label: dockcheck skips them ("not checked, no compose file"), so a hold of one would hold
    nothing. A `docker run` container has neither."""
    rc, out = hold(tmp_path, Fake(), container=name)
    assert rc == 0 and lines(tmp_path) == []
    assert ("fail [hold:not_compose] no running compose container here is named %s; those that are: bot-core, bot-db, "
            "web\n" % name) in out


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


def test_the_scouts_second_container_the_same_night_is_refused_naming_the_held_one(tmp_path):
    """The user's pick, 2026-11-26 (Q46): "hold one a night", its text: one container, for one night. The scout's hold
    (`one_a_night=true`, which `hk hold` sets) of another container while one has a live line is refused with its own
    code, its words name the one held and until when, nothing is written, and the first container's line stays."""
    first = line("web", NIGHT)
    write(tmp_path, first)
    rc, out = hold(tmp_path, Fake(), one_a_night=True)
    assert rc == 0 and lines(tmp_path) == [first]
    assert out == ("```status\nfail [hold:one_a_night] web is already held until %s, and at most one container is held "
                   "a night: bot-core updates tonight\n```\n" % mod.when_text(START + DAY))


def test_the_refusal_names_every_container_held_and_until_when(tmp_path):
    """Two held by hand beside each other (a person's word has no cap): the scout's third is refused, each named with
    its own end, in name order."""
    write(tmp_path, line("web", NIGHT, end=NOW + 7200), line("bot-db", NIGHT, end=NOW + 3600))
    rc, out = hold(tmp_path, Fake(), one_a_night=True)
    assert rc == 0 and len(lines(tmp_path)) == 2
    assert ("fail [hold:one_a_night] bot-db is already held until %s, web is already held until %s, and at most one "
            "container is held a night: bot-core updates tonight" % (mod.when_text(NOW + 3600),
                                                                      mod.when_text(NOW + 7200))) in out


@pytest.mark.parametrize("given", [None, False, "false", " FALSE "])
def test_a_hold_by_hand_has_no_cap_so_a_second_container_the_same_night_passes(tmp_path, given):
    """A person's typed `hk run update-hold` or the Tools form is their own word (RULES principle 6): the param is left
    out, or false, and their second and third container are held beside the first."""
    write(tmp_path, line("web", NIGHT))
    for name in ("bot-core", "bot-db"):
        rc, out = hold(tmp_path, Fake(), container=name, one_a_night=given)
        assert rc == 0 and "ok [hold] %s is held" % name in out, out
    assert sorted(l.split("\t")[3] for l in lines(tmp_path)) == ["bot-core", "bot-db", "web"]


@pytest.mark.parametrize("given", ["yes", "1", "tonight"])
def test_a_one_a_night_that_is_not_true_or_false_is_an_argument_error(tmp_path, given, capsys):
    rc, out = hold(tmp_path, Fake(), one_a_night=given)
    assert rc == 2 and out == "" and lines(tmp_path) == []
    assert "one_a_night= must be true or false" in capsys.readouterr().err


def test_a_renewal_of_the_container_held_that_night_passes_whoever_else_is_held(tmp_path):
    """A person holds web by hand at 01:30; the scout holds bot-core, then holds it again with a better reason: bot-core
    has a live line for this night, so it is the one held (the cap is for a second container), and the refusal's words,
    "bot-core updates tonight", would be false while its line stays. Both lines are kept; bot-core's takes the new
    reason and its first night."""
    write(tmp_path, line("bot-core", NIGHT, first=night(-1)), line("web", NIGHT))
    rc, out = hold(tmp_path, Fake(), reason="a better reason", one_a_night=True)
    assert rc == 0 and "ok [hold] bot-core is held" in out and "(night 2 of 7)" in out, out
    assert sorted(lines(tmp_path)) == sorted([line("web", NIGHT),
                                              line("bot-core", NIGHT, first=night(-1), reason="a better reason")])


def test_a_renewal_with_no_one_else_held_passes_too(tmp_path):
    write(tmp_path, line("bot-core", NIGHT, first=night(-1)))
    rc, out = hold(tmp_path, Fake(), reason="a better reason", one_a_night=True)
    assert rc == 0 and "(night 2 of 7)" in out
    assert lines(tmp_path) == [line("bot-core", NIGHT, first=night(-1), reason="a better reason")]


def test_a_container_with_two_live_lines_is_named_once_until_the_later_end(tmp_path):
    """A line written by hand beside the tool's own (the file may hold two for one name): the script holds the container
    until the later one ends, and so do the refusal's words."""
    write(tmp_path, line("web", NIGHT, end=NOW + 7200), line("web", night(-1), end=NOW + 3600))
    rc, out = hold(tmp_path, Fake(), one_a_night=True)
    assert rc == 0 and "fail [hold:one_a_night] web is already held until %s, and at most" % mod.when_text(NOW + 7200) in out


def test_a_live_line_counts_toward_the_one_a_night_whatever_night_it_is_labelled(tmp_path):
    """The count is what tonight's run obeys, by the update script's own rule (hktool.live_hold), not the night a line
    is labelled with: a hold a person typed yesterday evening (after the previous night's run, so labelled the day
    before) is obeyed by tonight's run, and the scout's hold of another container is refused beside it. Likewise the
    night the clocks go forward (23 hours: yesterday's line ends an hour after today's weigh begins)."""
    for label in (night(-1), night(-3), "no date at all"):
        write(tmp_path, line("web", label, end=NOW + 3600))    # live now, labelled the day before or oddly
        rc, out = hold(tmp_path, Fake(), one_a_night=True)
        assert rc == 0 and "fail [hold:one_a_night] web is already held until %s" % mod.when_text(NOW + 3600) in out, out
        assert lines(tmp_path) == [line("web", label, end=NOW + 3600)]


def test_a_line_the_script_would_ignore_counts_for_nothing(tmp_path):
    """Nor does one the script ignores (ended, or ending over a day ahead), or that does not read."""
    ended = line("bot-db", NIGHT, end=NOW)    # its end is not after now
    far = line("scratch", NIGHT, end=NOW + DAY + 1)    # ends over a day ahead
    old = line("aio-db", night(-2), end=NOW - 3600)    # ended an hour ago
    odd = "a line housekeepd did not write"
    write(tmp_path, ended, far, old, odd)
    rc, out = hold(tmp_path, Fake(), one_a_night=True)
    assert rc == 0 and "ok [hold] bot-core is held" in out, out
    assert lines(tmp_path)[:-1] == [ended, far, old, odd] and lines(tmp_path)[-1].split("\t")[3] == "bot-core"


@pytest.mark.parametrize("own", [
    line("bot-core", night(-1), first=night(-1), end=START),    # the scout's hold of the night before: ended
    line("bot-core", NIGHT, end=NOW),    # one for this night whose end is not after now
])
def test_a_containers_own_stale_line_is_no_renewal_beside_another_held(tmp_path, own):
    """The scout held bot-core last night: its line stays in the file until a day past its end. A person holds web by
    hand at 00:30, and the look at 01:05 holds bot-core again: a line the script ignores is no hold, so this is a second
    container, refused, nothing written. A renewal exempt for any line of its own (or for any ended one) holds both."""
    web = line("web", NIGHT, end=NOW + 3600)
    write(tmp_path, own, web)
    rc, out = hold(tmp_path, Fake(), one_a_night=True)
    assert rc == 0 and "fail [hold:one_a_night] web is already held until" in out and "bot-core updates tonight" in out
    assert lines(tmp_path) == [own, web]


def test_a_containers_own_stale_line_does_not_block_it_when_nothing_else_is_held(tmp_path):
    own = line("bot-core", night(-1), first=night(-1), end=START)
    write(tmp_path, own)
    rc, out = hold(tmp_path, Fake(), one_a_night=True)
    assert rc == 0 and "ok [hold] bot-core is held" in out and "(night 2 of 7)" in out, out


def test_a_renewal_whose_line_is_live_passes_whatever_night_it_is_labelled(tmp_path):
    """A person holds bot-core at 23:00 and web at 00:30; the scout's look holds bot-core again. bot-core's line is
    live (the script obeys it tonight) though labelled the day before: it is the one held, so a second container is not
    asked of tonight's run, and its words ("updates tonight") would be false for it. Its line is written again."""
    write(tmp_path, line("bot-core", night(-1), first=night(-1), end=NOW + 3600), line("web", NIGHT))
    rc, out = hold(tmp_path, Fake(), reason="a better reason", one_a_night=True)
    assert rc == 0 and "ok [hold] bot-core is held" in out, out
    assert sorted(lines(tmp_path)) == sorted([line("web", NIGHT),
                                              line("bot-core", NIGHT, first=night(-1), reason="a better reason")])


def test_the_cap_reads_the_hold_file_under_the_lock_not_before_it(tmp_path, monkeypatch):
    """Two scout holds of two containers at once: the check and the write are under the one lock, so the second sees the
    first's line. Forced, not raced: this test is the first writer, paused inside the lock; the second hold is started,
    shown to wait for the lock, and the first's line is written before it is let go. Read inside the lock the second is
    refused every time; a read before the lock (or none) has already seen an empty file and holds a second container."""
    import threading
    arrived = threading.Event()
    real_lock = hktool.hold_lock

    def watched_lock(path):
        arrived.set()    # the second writer asks for the lock: whatever it read before this, it read before the lock
        return real_lock(path)
    monkeypatch.setattr(hktool, "hold_lock", watched_lock)
    results = []
    second = threading.Thread(target=lambda: results.append(hold(tmp_path, Fake(), container="web", one_a_night=True)))
    with real_lock(str(tmp_path / "hold.lock")):
        second.start()
        assert arrived.wait(30), "the second hold never asked for the lock"
        second.join(0.5)
        assert second.is_alive(), "the second hold did not wait for the lock: %s" % results    # nothing past it ran
        write(tmp_path, line("bot-core", NIGHT))    # the first writer's line, written while it holds the lock
    second.join(30)
    assert not second.is_alive()
    [(rc, out)] = results
    assert rc == 0 and "fail [hold:one_a_night] bot-core is already held" in out, out
    assert lines(tmp_path) == [line("bot-core", NIGHT)]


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
                                          ("registry.example:5000/bot@sha256:ab", "registry.example:5000/bot@sha256:ab"),
                                          ("registry.example:5000/bot", "registry.example:5000/bot:latest")])
def test_a_container_sharing_its_image_reference_is_refused(tmp_path, image, other):
    rc, out = hold(tmp_path, Fake({"bot-core": image, "bot-worker": other, "web": "example/web"}))
    assert rc == 0 and lines(tmp_path) == []
    assert "fail [hold:shared_image] bot-core shares its image %s with bot-worker" % image in out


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
                                          (1e300, "is in the future"), (-1e300, ENDED)])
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
    assert tool.holds_container == "container" and sorted(tool.params) == ["container", "one_a_night", "reason", "skip",
                                                                           "weigh_start"]
    assert all(tool.params[p].default is None for p in ("container", "reason", "weigh_start"))    # each required
    assert tool.params["skip"].default == ""    # the core leaves none out: a site sets its own run's names
    cap = tool.params["one_a_night"]    # the scout's cap, off for a person's hold; no safe-list rule or fix may carry it
    assert (cap.type, cap.default, cap.auto) == ("bool", "false", False)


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

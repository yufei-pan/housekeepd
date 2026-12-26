"""The daily look and the findings the page lists with a fix button (CaseBook._after_verdict, Engine.fixable): by
2026-11-26 the looks had 11 cases open about pending reboots beside 6 hosts' `reboot pending` findings, each with its
Reboot button. A finding is a note at the tool's own design (tools/updates/run), so the look numbers what the page
offers a tap on at any level, and a plain item naming one opens no case. Every run here is a card's output as the tools
print it (hktool.Report) fed through the engine, and the verdict goes through the engine's own CaseBook."""
import io

import pytest

from hk_testlib import make_tool
from hkcore.cases import LOOK_SECURITY, WAIT_S
from hkcore.toolspec import load_tools
from hkcore.triage import Verdict
from hktool import Report
from test_hk_engine import HOSTS, NOW, RUN, feed, make_engine, make_tools
from test_hk_toolspec import PERSON

DAY = 86400
REBOOT = "reboot pending (kernel 1 -> 2)"


@pytest.fixture
def e(tmp_path):
    folder = tmp_path / "tools"
    make_tools(folder)
    make_tool(folder, "reboot", PERSON + '[params]\nif_pending = { type = "bool", default = false }\n', RUN)
    engine = make_engine(tmp_path, tools=load_tools(folder, [h.name for h in HOSTS]),
                         triage_url="http://127.0.0.1:9/v1", triage_key="k")
    yield engine
    engine.close()
    engine.store.close()


def card(*findings, buttons=()):
    """What a tool's run prints for these findings, (level, text, key[, kind, hold]) each, and these buttons, (label, tool,
    args, for): through the library the tools print with."""
    report = Report()
    for level, text, key, *more in findings:
        report.status(level, text, key, *more)
    for label, tool, args, key in buttons:
        report.action(label, tool, args, key)
    out = io.StringIO()
    report.emit(out)
    return out.getvalue()


def updates_card(pending=True):
    """tools/updates/run's pending reboot: a note finding, and its Reboot button (:224 and :359)."""
    return card(("note", REBOOT, "reboot"), buttons=[("Reboot", "reboot", {"if_pending": "true"}, "reboot")]
                if pending else ())


def restart_button(key, unit):
    return ("Restart it", "unit-restart", {"unit": unit}, key)


def fid(e, tool, host, key):
    return e.store.open_finding(tool, host, key)["id"]


def look_of(e, host="vps", *, new_day=False):
    """The daily look queued for `host`; `new_day`: a day later than the last one."""
    if new_day:
        e.clock.t += DAY
    assert e.cases.maybe_look(e.clock.t)
    [look] = [c for c in e.store.triage_rows(("queued",)) if c["host"] == host and c["kind"] == "look"]
    return look


def items_on(e, host="vps"):
    """The items the daily looks raised on `host`, by title."""
    return {c["title"]: c for c in e.store.cases(limit=1000) if c["host"] == host and c["ident"].startswith("attention:")}


def look_lines(e, look):
    return [ln["text"] for ln in e.store.lines(look["id"]) if ln["kind"] == "attention"]


def answer(e, look, *items, digest=()):
    e.cases.verdict(look["id"], Verdict(["x"], digest=list(digest), attention=list(items)), None, e.clock.t + 60)


def test_a_plain_item_naming_the_reboot_note_with_its_button_opens_no_case(e):
    feed(e, "updates", "vps", [], extra=updates_card())
    feed(e, "updates", "hub", [], extra=updates_card())
    feed(e, "host", "vps", [], extra=card(("warn", "/ is 91% full", "disk:/"), ("note", "a note with no button", "hint")))
    reboot = fid(e, "updates", "vps", "reboot")
    [row] = [f for f in e.status(e.clock.t)["findings"] if f["id"] == reboot]
    assert row["level"] == "note" and [a["label"] for a in row["actions"]] == ["Reboot"]    # the page's own button
    look = look_of(e)
    ev = e.cases.evidence_for(look, e.clock.t)
    assert "- note updates, finding %d: %s" % (reboot, REBOOT) in ev
    # every other line is as it was: no button, no number, whatever its level; and no other host's
    assert "- warn host: / is 91% full" in ev and "- note host: a note with no button" in ev
    assert "finding %d" % fid(e, "updates", "hub", "reboot") not in ev
    answer(e, look, {"title": "Reboot vps to load kernel 2", "why": ["w"], "finding": reboot},
           digest=["kernel 2 is waiting for a reboot"])
    assert items_on(e) == {} and e.notifier.calls == []
    # the line names the finding by its own text, so a wrong number shows as one; the look's digest line is its own
    assert look_lines(e, look) == ["still shown as finding %d (%s): Reboot vps to load kernel 2" % (reboot, REBOOT)]
    assert e.cases.digest_parts(look["opened"], e.clock.t + 120)["look_lines"] == [
        "vps: kernel 2 is waiting for a reboot"]    # no "needs you" line: there is no case of its own


def test_what_the_look_numbers_is_what_the_page_lists_with_a_fix_button(e):
    hog = ("note", "sd-cli at 100% of a core", "hog:cpu:sd-cli", "hog", "30m")
    feed(e, "updates", "vps", [], extra=updates_card())
    feed(e, "host", "vps", [], extra=card(
        ("warn", "/ is 91% full", "disk:/"), ("note", "a note with no button", "hint"),
        ("warn", "app.service is slow", "unit:app.service"), hog, ("note", "an event", "ev:1"),
        buttons=[restart_button("unit:app.service", "app.service"), restart_button("hog:cpu:sd-cli", "sd-cli.service"),
                 restart_button("ev:1", "ev.service")]))
    e.store.update_finding(fid(e, "host", "vps", "ev:1"), expires=e.clock.t - 1)    # an event note that has gone
    reboot, slow = fid(e, "updates", "vps", "reboot"), fid(e, "host", "vps", "unit:app.service")
    held, gone = fid(e, "host", "vps", "hog:cpu:sd-cli"), fid(e, "host", "vps", "ev:1")
    now = e.clock.t
    page = {f["id"]: f for f in e.status(now)["findings"] if f["host"] == "vps"}
    assert {held, gone}.isdisjoint(page)    # the page hides a hog still inside its hold, and an expired note
    assert {i for i, f in page.items() if f["actions"]} == {reboot, slow} == set(e.fixable("vps", now))
    ev = e.cases.evidence_for(look_of(e), now)
    assert "- note updates, finding %d: %s" % (reboot, REBOOT) in ev
    assert "- warn host, finding %d: app.service is slow" % slow in ev    # a warn with a button: numbered too
    assert "- warn host: / is 91% full" in ev and "- note host: a note with no button" in ev
    assert "- note host: sd-cli at 100% of a core" in ev and "- note host: an event" in ev    # shown to the look, as ever
    assert "finding %d" % held not in ev and "finding %d" % gone not in ev
    assert held in e.fixable("vps", now + 1801)    # past its hold the page lists the hog, and the look numbers it


def test_a_finding_whose_only_button_reads_has_no_fix_button_so_its_item_opens_a_case(e, tmp_path):
    # a unit with no Restart (a slice, or one the site lists as no fix) has only its Log: a look at it, nothing that fixes
    make_tool(tmp_path / "tools", "journal", 'title = "Journal"\nhost = "any"\n[params]\nunit = { type = "text" }\n', RUN)
    e.tools.update(load_tools(tmp_path / "tools", [h.name for h in HOSTS]))
    feed(e, "host", "vps", [], extra=card(("warn", "user-1000.slice failed", "unit:user-1000.slice"),
                                          buttons=[("Log", "journal", {"unit": "user-1000.slice"}, "unit:user-1000.slice")]))
    failed = fid(e, "host", "vps", "unit:user-1000.slice")
    assert e.fixable("vps", e.clock.t) == {}
    look = look_of(e)
    assert "- warn host: user-1000.slice failed" in e.cases.evidence_for(look, e.clock.t)    # and it has no number
    answer(e, look, {"title": "A slice failed on vps", "why": ["w"], "finding": failed})
    assert list(items_on(e)) == ["A slice failed on vps"] and look_lines(e, look) == []
    assert e.cases.digest_parts(look["opened"], e.clock.t + 120)["look_lines"] == ["vps: needs you: A slice failed on vps"]


def test_fixable_reads_each_tools_latest_output_once_however_many_findings_it_has(e, monkeypatch):
    feed(e, "host", "vps", [], extra=card(
        ("warn", "app.service is slow", "unit:app.service"), ("warn", "web.service is slow", "unit:web.service"),
        ("warn", "/ is 91% full", "disk:/"), ("note", "a note with no button", "hint"),
        buttons=[restart_button("unit:app.service", "app.service"), restart_button("unit:web.service", "web.service")]))
    feed(e, "updates", "vps", [], extra=updates_card())
    reads = []
    real = e.store.latest
    monkeypatch.setattr(e.store, "latest", lambda tool, host: reads.append((tool, host)) or real(tool, host))
    found = e.fixable("vps", e.clock.t)
    assert set(found) == {fid(e, "host", "vps", "unit:app.service"), fid(e, "host", "vps", "unit:web.service"),
                          fid(e, "updates", "vps", "reboot")}    # the answer: every finding with a button
    assert sorted(reads) == [("host", "vps"), ("updates", "vps")]    # the host tool's four findings: one read


def test_an_item_naming_a_finding_without_a_number_opens_its_case_as_ever(e):
    feed(e, "updates", "vps", [], extra=updates_card())
    feed(e, "updates", "hub", [], extra=updates_card())
    feed(e, "host", "vps", [], extra=card(
        ("warn", "/ is 91% full", "disk:/"), ("note", "a note with no button", "hint"), ("note", "an old note", "old"),
        ("note", "sd-cli at 100% of a core", "hog:cpu:sd-cli", "hog", "30m"), ("note", "an event", "ev:1"),
        buttons=[restart_button("old", "old.service"), restart_button("hog:cpu:sd-cli", "sd-cli.service"),
                 restart_button("ev:1", "ev.service")]))
    e.store.update_finding(fid(e, "host", "vps", "ev:1"), expires=e.clock.t - 1)
    old = fid(e, "host", "vps", "old")
    e.store.close_finding(old, e.clock.t)    # a finding closed since the evidence was written
    named = {"disk": fid(e, "host", "vps", "disk:/"), "note": fid(e, "host", "vps", "hint"),
             "hub": fid(e, "updates", "hub", "reboot"), "closed": old, "none": 999999,
             "held": fid(e, "host", "vps", "hog:cpu:sd-cli"), "gone": fid(e, "host", "vps", "ev:1")}
    look = look_of(e)
    answer(e, look, *[{"title": "about %s" % name, "finding": number} for name, number in named.items()])
    assert sorted(items_on(e)) == sorted("about %s" % name for name in named)    # each opened, as on master
    assert look_lines(e, look) == []
    assert e.cases.digest_parts(look["opened"], e.clock.t + 120)["look_lines"] == [
        "vps: needs you: about %s" % name for name in named]


def test_a_security_item_naming_a_numbered_finding_opens_a_security_case_and_pushes(e):
    feed(e, "updates", "vps", [], extra=updates_card())
    reboot = fid(e, "updates", "vps", "reboot")
    assert reboot in e.fixable("vps", e.clock.t)
    look = look_of(e)
    answer(e, look, {"title": "An unknown kernel is set to boot", "why": ["not from a package"], "security": True,
                     "finding": reboot})
    assert list(items_on(e)) == [LOOK_SECURITY + "An unknown kernel is set to boot"]    # a finding pushes nothing alone
    assert [c[0] for c in e.notifier.calls] == ["security"] and look_lines(e, look) == []


@pytest.mark.parametrize("button", [False, True], ids=["no button: no number", "a button: numbered"])
def test_a_security_item_naming_only_a_finding_whose_security_case_pushed_pushes_nothing_more(e, button):
    feed(e, "host", "vps", [], extra=card(("warn", "nc listens on 0.0.0.0 port 4444/tcp", "listen:tcp/4444"),
                                          buttons=[restart_button("listen:tcp/4444", "nc.service")] if button else ()))
    listener = fid(e, "host", "vps", "listen:tcp/4444")
    case = e.cases.open_for_finding(e.store.finding(listener), "security", e.clock.t, card="vps")    # its own, as a rule
    e.cases.tick(e.clock.t + WAIT_S)
    assert [c[0] for c in e.notifier.calls] == ["security"] and e.store.finding(listener)["case_id"] == case
    look = look_of(e)
    assert ("finding %d" % listener in e.cases.evidence_for(look, e.clock.t)) is button    # our link, number or none
    answer(e, look, {"title": "Unknown nc listens on 4444", "why": ["not in any package", "second"], "security": True,
                     "finding": listener})
    assert items_on(e) == {} and [c[0] for c in e.notifier.calls] == ["security"]    # not a second case, not a second push
    assert look_lines(e, look) == ["still open as case %d (nc listens on 0.0.0.0 port 4444/tcp): "
                                   "Unknown nc listens on 4444" % case]
    assert [ln["text"] for ln in e.store.lines(case) if ln["kind"] == "attention"] == [
        "the daily look (case %d) named this case for: Unknown nc listens on 4444: not in any package" % look["id"]]


def test_a_security_item_naming_a_plain_case_and_a_finding_whose_security_case_pushed_is_that_security_case(e):
    extra = card(("warn", "nc listens on 0.0.0.0 port 4444/tcp", "listen:tcp/4444"), ("fail", "app.service failed",
                 "unit:app.service"), buttons=[restart_button("listen:tcp/4444", "nc.service")])
    feed(e, "host", "vps", [], extra=extra)
    feed(e, "host", "vps", [], extra=extra)    # seen twice: the failed unit's rule case opens, a plain case
    listener, unit = fid(e, "host", "vps", "listen:tcp/4444"), fid(e, "host", "vps", "unit:app.service")
    plain = e.store.finding(unit)["case_id"]
    assert e.store.case(plain)["kind"] == "rule"
    secure = e.cases.open_for_finding(e.store.finding(listener), "security", e.clock.t, card="vps")
    e.cases.tick(e.clock.t + WAIT_S)
    pushed = list(e.notifier.calls)
    assert [c[0] for c in pushed].count("security") == 1 and e.store.finding(listener)["case_id"] == secure
    look = look_of(e)
    assert "finding %d" % listener in e.cases.evidence_for(look, e.clock.t)
    # the case the item names does not push, so it does not count: the named finding's own case is tried next
    answer(e, look, {"title": "Unknown nc listens on 4444", "why": ["not in any package", "second"], "security": True,
                     "case": plain, "finding": listener})
    assert items_on(e) == {} and e.notifier.calls == pushed    # not a second security case, not a second push
    assert look_lines(e, look) == ["still open as case %d (nc listens on 0.0.0.0 port 4444/tcp): "
                                   "Unknown nc listens on 4444" % secure]
    assert [ln["text"] for ln in e.store.lines(secure) if ln["kind"] == "attention"] == [
        "the daily look (case %d) named this case for: Unknown nc listens on 4444: not in any package" % look["id"]]
    assert [ln["text"] for ln in e.store.lines(plain) if ln["kind"] == "attention"] == []    # the plain case gets none


@pytest.mark.parametrize("button", [False, True], ids=["no button: no number", "a button: numbered"])
def test_a_plain_item_naming_a_finding_whose_own_case_is_open_reads_still_open_as_that_case(e, button):
    line = ("fail", "app.service failed", "unit:app.service")
    extra = card(line, buttons=[restart_button("unit:app.service", "app.service")] if button else ())
    feed(e, "host", "vps", [], extra=extra)
    feed(e, "host", "vps", [], extra=extra)    # seen twice: its rule case opens
    unit = fid(e, "host", "vps", "unit:app.service")
    [case] = e.store.cases(limit=10)
    assert case["kind"] == "rule" and e.store.finding(unit)["case_id"] == case["id"]
    e.cases.tick(e.clock.t + WAIT_S)
    pushed = list(e.notifier.calls)
    assert [c[0] for c in pushed] == ["fail"]    # the case's own push
    look = look_of(e)
    assert ("- fail host, finding %d: app.service failed" % unit in e.cases.evidence_for(look, e.clock.t)) is button
    answer(e, look, {"title": "app.service keeps failing", "finding": unit})
    assert items_on(e) == {} and e.notifier.calls == pushed    # the look adds no case and no push
    assert look_lines(e, look) == ["still open as case %d (app.service failed): app.service keeps failing" % case["id"]]


def test_an_item_naming_an_open_case_and_a_numbered_finding_is_that_case(e):
    extra = card(("fail", "app.service failed", "unit:app.service"))
    feed(e, "host", "vps", [], extra=extra)
    feed(e, "host", "vps", [], extra=extra)
    [case] = e.store.cases(limit=10)
    feed(e, "updates", "vps", [], extra=updates_card())
    reboot = fid(e, "updates", "vps", "reboot")
    look = look_of(e)
    answer(e, look, {"title": "both", "case": case["id"], "finding": reboot})
    assert items_on(e) == {}
    assert look_lines(e, look) == ["still open as case %d (app.service failed): both" % case["id"]]


def test_the_looks_line_for_a_finding_is_one_line(e):
    feed(e, "updates", "vps", [], extra=updates_card())
    reboot = fid(e, "updates", "vps", "reboot")
    e.store.update_finding(reboot, text="reboot pending\n(kernel 1 -> 2)\r\nagain")    # no tool prints one: the store's
    look = look_of(e)
    answer(e, look, {"title": "Reboot vps", "finding": reboot})
    [text] = look_lines(e, look)
    assert "\n" not in text and "\r" not in text
    assert text.startswith("still shown as finding %d (reboot pending" % reboot) and text.endswith("): Reboot vps")

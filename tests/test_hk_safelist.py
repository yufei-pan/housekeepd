"""hkcore.safelist: offers after a fix works, one-tap approval, and entries (the engine's SafeList)."""
import dataclasses
import datetime
import json
import threading

import pytest

from hk_testlib import make_tool
from hkcore.cases import WAIT_S
from hkcore.safelist import AFTER_RESTART, AGAIN_S, CHECK_MAX_S, CHECK_MIN_S, SafeList
from hkcore.store import SAFE_RUNS_KEEP_S, Store
from hkcore.toolspec import load_tools
from test_hk_engine import (APP, HOSTS, LABELLED_RESTART, PAGE, RUN, button, feed, make_engine, make_tools, result,
                            status_block, wait_for)

DAY_S = 86400
WORDS = "From now on, on vps: when the host card finds `app.service failed`, Restart app.service, at most once a day."


@pytest.fixture
def engine(tmp_path):
    """The engine with unit-restart as the real tool is: auto = true and labelled "Restart {unit}"."""
    folder = tmp_path / "tools"
    make_tools(folder)
    make_tool(folder, "unit-restart", LABELLED_RESTART, RUN)
    e = make_engine(tmp_path, tools=load_tools(folder, [h.name for h in HOSTS]))
    yield e
    e.close()
    e.store.close()


@pytest.fixture
def plain(tmp_path):
    """The engine whose unit-restart has no `auto`."""
    e = make_engine(tmp_path)
    yield e
    e.close()
    e.store.close()


def new_case(e, unit="app.service", extra=None, fix=None, line=APP):
    """A pushed rule case on vps for app.service; the card's button restarts `unit` (`extra` replaces the button),
    and the verdict proposes `fix`. Returns (case id, its fix code or None)."""
    from hkcore.triage import Verdict
    extra = (button(unit) if unit else "") if extra is None else extra
    feed(e, "host", "vps", [line], extra=extra)
    feed(e, "host", "vps", [line], extra=extra)
    case = [c for c in e.store.cases(open_only=True, limit=10) if c["kind"] == "rule"][0]
    e.cases.verdict(case["id"], Verdict(["app is stuck"], fix=fix), None, e.clock.t)
    code = e.store.case_fix_code(case["id"], e.clock.t)
    return case["id"], code and code["code"]


def clear(e):
    """The finding is gone from two runs: it closes, and so does its case."""
    feed(e, "host", "vps", [])
    feed(e, "host", "vps", [])


def fixresults(e):
    return [i for i, c in enumerate(e.notifier.calls) if c[0] == "fixresult"]


def tap(e, code):
    """Taps the fix and waits for its result push; returns (its actions, its body)."""
    n = len(fixresults(e))
    e.run_fix(code, e.clock.t)
    assert wait_for(lambda: len(fixresults(e)) > n)
    i = fixresults(e)[-1]
    return e.notifier.extras[i]["actions"], e.notifier.calls[i][2]


def restart_script(e, output="", **kw):
    e.runner.script[("unit-restart", "vps")] = result("unit-restart", "vps", e.clock.t, output, **kw)


def offers(e):
    return e.safe.offers(e.clock.t, with_code=True)


# -- offers ---------------------------------------------------------------------------------------------------

def test_worked_card_fix_offers_exactly_that_rule(engine):
    cid, code = new_case(engine)
    actions, body = tap(engine, code)
    [o] = offers(engine)
    assert actions == [{"label": "Do this automatically next time", "url": PAGE + "api/safe/" + o["code"],
                        "method": "POST"}]
    assert body.splitlines()[-1] == WORDS    # the push says what the button approves
    d = engine.cases.detail(cid, engine.clock.t)
    assert d["offer"]["words"] == WORDS and "code" not in d["offer"]
    assert engine.cases.detail(cid, engine.clock.t, with_code=True)["offer"]["code"] == o["code"]
    assert (o["host"], o["label"], o["resume"], o["entry"], o["case"], o["run"]) == (
        "vps", "Restart app.service", False, None, cid, None)
    assert o["button"] == "Do this automatically next time"
    row = engine.store.fix_code(o["code"])
    assert (row["kind"], row["source"], row["finding_tool"], row["finding_key"], row["tool"], row["host"]) == (
        "offer", "card", "host", "unit:app.service", "unit-restart", "vps")
    assert d["safe"] is None


def test_view_buttons_open_the_case_for_the_offer(engine):
    engine.config.fix_buttons = "view"
    cid, code = new_case(engine)
    actions, _ = tap(engine, code)
    assert actions == [{"label": "Do this automatically next time", "url": PAGE + "#case/%d" % cid, "method": "VIEW"}]


def test_no_page_address_means_no_offer_button(engine):
    cid, code = new_case(engine)
    engine.config.page_url = ""
    actions, _ = tap(engine, code)
    assert offers(engine) and actions is None


def test_offer_words_use_the_tool_label_and_the_findings_current_text(engine):
    # the case's card title is "vps" (the per-host card), the words say "host card"; the finding's text changed
    cid, code = new_case(engine)
    assert engine.store.case(cid)["card"] == "vps"
    feed(engine, "host", "vps", ["fail [unit:app.service] app.service failed (exit 3)"], extra=button("app.service"))
    tap(engine, code)
    [o] = offers(engine)
    assert o["words"] == ("From now on, on vps: when the host card finds `app.service failed (exit 3)`, "
                          "Restart app.service, at most once a day.")


def test_an_offer_made_after_its_finding_closed_still_says_what_was_found(engine):
    """A retry runs for minutes, and the finding may clear before it ends."""
    cid, code = new_case(engine)
    row = engine.store.fix_code(code)
    fix = engine._fix_of_code(row, engine.store.case(cid))
    clear(engine)
    assert engine.safe.offer_for_fix(fix, engine.clock.t)["words"] == WORDS


def test_words_cut_the_finding_text_to_one_line_of_120():
    from hkcore.safelist import rule_words
    words = rule_words("vps", "host", "a\nb " + "x" * 200, "Restart it")
    text = words.split("`")[1]
    assert len(text) == 120 and text.startswith("a b xx") and text.endswith("…")


def test_failed_fix_gets_no_offer(engine):
    cid, code = new_case(engine)
    restart_script(engine, "no such unit\n", exit=1, reason="exit 1")
    actions, _ = tap(engine, code)
    assert actions is None and offers(engine) == []
    assert engine.cases.detail(cid, engine.clock.t)["offer"] is None


@pytest.mark.parametrize("output, truncated", [("```status\nnote [r] app.service is still restarting\n```\n", False),
                                               ("x" * 100, True)])
def test_not_confirmed_fix_gets_no_offer(engine, output, truncated):
    cid, code = new_case(engine)
    r = result("unit-restart", "vps", engine.clock.t, output)
    engine.runner.script[("unit-restart", "vps")] = dataclasses.replace(r, truncated=truncated)
    actions, _ = tap(engine, code)
    assert actions is None and offers(engine) == []


def test_model_fix_gets_no_offer_even_with_the_same_tool_and_args(engine):
    cid, code = new_case(engine, unit=None, fix={"tool": "unit-restart", "host": "vps", "args": {"unit": "app.service"}})
    assert engine.store.fix_code(code)["source"] == "model"
    actions, _ = tap(engine, code)
    assert actions is None and offers(engine) == []


def test_capture_and_inbox_note_cases_get_no_offer(engine):
    from hkcore.triage import Verdict
    cid = engine.cases.open_note("app is down", host="vps", urgent=True, now=engine.clock.t)
    engine.cases.verdict(cid, Verdict(["restart it"], fix={"tool": "unit-restart", "host": "vps",
                                                           "args": {"unit": "app.service"}}), None, engine.clock.t)
    code = engine.store.case_fix_code(cid, engine.clock.t)["code"]
    actions, _ = tap(engine, code)
    assert actions is None and offers(engine) == []
    # a capture's case has no finding and no card button: whatever its fix, nothing qualifies
    fix = {"host": "vps", "finding_tool": None, "finding_key": None, "finding_text": None, "card": None,
           "fix_tool": "unit-restart", "fix_host": "vps", "args": {"unit": "app.service"},
           "label": "Restart app.service", "source": "model", "case_id": cid, "run_id": None}
    assert engine.safe.offer_for_fix(fix, engine.clock.t) is None
    assert engine.safe.offer_for_fix({**fix, "source": "card"}, engine.clock.t) is None


def test_tool_without_auto_gets_no_offer(plain):
    cid, code = new_case(plain)
    actions, _ = tap(plain, code)
    assert actions is None and offers(plain) == []


def test_a_button_is_its_own_hosts_and_a_fix_on_another_host_gets_no_offer(engine):
    other = ('```action\n{"label": "Restart it", "tool": "unit-restart", '
             '"args": {"unit": "app.service", "host": "web1"}, "for": "unit:app.service"}\n```\n')
    cid, code = new_case(engine, extra=other)
    row = engine.store.fix_code(code)
    assert (row["host"], row["source"], row["finding_key"]) == ("vps", "card", "unit:app.service")
    fix = engine._fix_of_code(row, engine.store.case(cid))
    assert engine.safe.offer_for_fix({**fix, "fix_host": "web1"}, engine.clock.t) is None and offers(engine) == []
    assert engine.safe.offer_for_fix(fix, engine.clock.t) is not None


def test_no_offer_while_an_active_entry_has_the_rule(engine):
    cid, code = new_case(engine)
    tap(engine, code)
    engine.safe.approve(code=offers(engine)[0]["code"], via="push", device="", now=engine.clock.t)
    fix = engine._fix_of_code(engine.store.fix_code(code), engine.store.case(cid))    # the same fix, working again
    assert engine.safe.offer_for_fix(fix, engine.clock.t) is None and offers(engine) == []
    safe = engine.cases.detail(cid, engine.clock.t)["safe"]
    assert safe == {"entry": 1, "state": "active", "pause_reason": None, "words": WORDS}


def test_paused_entry_gets_a_resume_offer(engine):
    cid, code = new_case(engine)
    tap(engine, code)
    e = engine.safe.approve(code=offers(engine)[0]["code"], via="push", device="", now=engine.clock.t)
    engine.safe.pause(e["id"], "paused on the page", engine.clock.t)
    clear(engine)
    cid2, code2 = new_case(engine)
    assert engine.cases.detail(cid2, engine.clock.t)["safe"]["state"] == "paused"
    actions, _ = tap(engine, code2)
    [o] = offers(engine)
    assert actions[0]["label"] == "Resume auto-fix" and o["resume"] is True and o["entry"] == e["id"]
    assert o["button"] == "Resume auto-fix"
    engine.clock.t += 10
    back = engine.safe.approve(code=o["code"], via="case", device="100.64.0.9", now=engine.clock.t)
    assert back["id"] == e["id"] and back["state"] == "active"
    assert back["resumed"] == {"via": "case", "device": "100.64.0.9", "at": engine.clock.t}
    assert back["approved"] == e["approved"] and back["paused_at"] is None


def test_second_fix_reuses_the_open_offer(engine):
    cid, code = new_case(engine)
    first, _ = tap(engine, code)
    clear(engine)
    cid2, code2 = new_case(engine)
    second, _ = tap(engine, code2)
    assert first == second and len(offers(engine)) == 1
    assert engine.cases.detail(cid2, engine.clock.t)["offer"]["id"] == offers(engine)[0]["id"]


def test_two_problems_have_an_offer_each_and_a_case_shows_its_own(engine):
    """The push after one fix never offers the other's rule, nor does one's case page show the other's offer."""
    lines = [APP, "fail [unit:db.service] db.service failed"]
    both = button("app.service") + button("db.service", "unit:db.service")
    feed(engine, "host", "vps", lines, extra=both)
    feed(engine, "host", "vps", lines, extra=both)
    cases = {c["ident"].partition(":")[2]: c["id"] for c in engine.store.cases(open_only=True, limit=10)}
    assert sorted(cases) == ["app.service", "db.service"]
    for n, (unit, cid) in enumerate(sorted(cases.items())):
        engine.cases._ensure_fix(engine.store.case(cid), None, engine.clock.t)
        assert engine.cases.detail(cid, engine.clock.t)["offer"] is None and len(offers(engine)) == n
        _, body = tap(engine, engine.store.case_fix_code(cid, engine.clock.t)["code"])
        assert "Restart %s, at most" % unit in body.splitlines()[-1]
    assert sorted(o["label"] for o in offers(engine)) == ["Restart app.service", "Restart db.service"]
    for cid in cases.values():
        assert engine.cases.detail(cid, engine.clock.t)["offer"]["case"] == cid


def test_approve_stores_who_when_and_the_rule(engine):
    cid, code = new_case(engine)
    tap(engine, code)
    [o] = offers(engine)
    created = engine.store.fix_code(o["code"])["created"]
    engine.clock.t += 30
    e = engine.safe.approve(code=o["code"], via="push", device="", now=engine.clock.t)
    assert e["approved"] == {"via": "push", "device": "", "at": engine.clock.t}
    assert (e["host"], e["tool"], e["key"], e["fix_tool"], e["fix_args"]) == (
        "vps", "host", "unit:app.service", "unit-restart", '{"unit":"app.service"}')
    assert e["proposed"] == {"case": cid, "run": None, "at": created}
    assert (e["state"], e["label"], e["words"], e["card"], e["finding_text"]) == (
        "active", "Restart app.service", WORDS, "host", "app.service failed")
    assert (e["resumed"], e["last_run"], e["runs"], e["cant_run"]) == (None, None, 0, None)
    assert engine.safe.entries() == [e]
    assert offers(engine) == []


def test_approve_by_offer_id(engine):
    cid, code = new_case(engine)
    tap(engine, code)
    [o] = engine.safe.offers(engine.clock.t)
    assert "code" not in o
    e = engine.safe.approve(offer_id=o["id"], via="hk", device="", now=engine.clock.t)
    assert e["approved"]["via"] == "hk"
    with pytest.raises(PermissionError):
        engine.safe.approve(offer_id=o["id"], via="hk", device="", now=engine.clock.t)
    with pytest.raises(LookupError):
        engine.safe.approve(offer_id=999, via="hk", device="", now=engine.clock.t)


def test_offer_survives_its_case_closing(engine):
    cid, code = new_case(engine)
    tap(engine, code)
    clear(engine)
    assert engine.store.case(cid)["closed"] is not None
    [o] = offers(engine)
    assert engine.safe.approve(code=o["code"], via="push", device="", now=engine.clock.t)["state"] == "active"


def test_offer_used_twice_or_expired_is_gone(engine):
    from hkcore.safelist import OFFER_GONE, OFFER_TTL_S
    cid, code = new_case(engine)
    tap(engine, code)
    [o] = offers(engine)
    engine.safe.approve(code=o["code"], via="push", device="", now=engine.clock.t)
    with pytest.raises(PermissionError) as e:
        engine.safe.approve(code=o["code"], via="push", device="", now=engine.clock.t)
    assert str(e.value) == OFFER_GONE == "this offer was already used or has expired"
    engine.safe.remove(1, engine.clock.t)
    clear(engine)
    cid2, code2 = new_case(engine)
    tap(engine, code2)
    [o2] = offers(engine)
    assert o2["expires"] == engine.store.fix_code(o2["code"])["created"] + OFFER_TTL_S
    with pytest.raises(PermissionError, match=OFFER_GONE):
        engine.safe.approve(code=o2["code"], via="push", device="", now=o2["expires"])
    with pytest.raises(LookupError):
        engine.safe.approve(code="forged", via="push", device="", now=engine.clock.t)
    with pytest.raises(LookupError):    # a fix code is not an offer
        engine.safe.approve(code=code2, via="push", device="", now=engine.clock.t)
    assert engine.safe.entries() == []


def test_pause_resume_remove(engine):
    cid, code = new_case(engine)
    tap(engine, code)
    e = engine.safe.approve(code=offers(engine)[0]["code"], via="push", device="", now=engine.clock.t)
    p = engine.safe.pause(e["id"], "paused on the page", engine.clock.t + 1)
    assert (p["state"], p["paused_at"], p["pause_reason"]) == ("paused", engine.clock.t + 1, "paused on the page")
    r = engine.safe.resume(e["id"], "hk", "", engine.clock.t + 2)
    assert r["state"] == "active" and r["resumed"] == {"via": "hk", "device": "", "at": engine.clock.t + 2}
    engine.store.add_safe_run(entry_id=e["id"], host="vps", key="unit:app.service", started=engine.clock.t,
                              result="worked")
    assert engine.safe.entries()[0]["runs"] == 1
    assert engine.safe.entries()[0]["last_run"]["result"] == "worked"
    assert engine.safe.remove(e["id"], engine.clock.t) is None
    assert engine.safe.entries() == [] and engine.store.safe_runs() == []
    for verb in (lambda i: engine.safe.pause(i, "x", engine.clock.t), lambda i: engine.safe.remove(i, engine.clock.t),
                 lambda i: engine.safe.resume(i, "hk", "", engine.clock.t)):
        with pytest.raises(LookupError):
            verb(e["id"])


def test_pausing_a_paused_entry_and_resuming_an_active_one_change_nothing(engine):
    """Why an auto-fix failed outlives a second Pause, and a Resume of an active entry would hide the problem open now from
    it: a rule starts with the next one."""
    eid = add_entry(engine)
    engine.safe.pause(eid, "auto-fix failed: x", 100)
    again = engine.safe.pause(eid, "paused with hk", 200)
    assert (again["pause_reason"], again["paused_at"]) == ("auto-fix failed: x", 100)
    first = engine.safe.resume(eid, "hk", "", 300)["resumed"]
    assert first["at"] == 300 and engine.safe.resume(eid, "case", "", 400)["resumed"] == first


def test_cant_run_says_why_the_next_run_could_not_start(engine):
    cid, code = new_case(engine)
    tap(engine, code)
    e = engine.safe.approve(code=offers(engine)[0]["code"], via="push", device="", now=engine.clock.t)
    tool = engine.tools.pop("unit-restart")
    assert "not installed" in engine.safe.entries()[0]["cant_run"]
    engine.tools["unit-restart"] = dataclasses.replace(tool, auto=False)
    assert "auto" in engine.safe.entries()[0]["cant_run"]
    engine.tools["unit-restart"] = dataclasses.replace(tool, error="bad toml")
    assert "broken" in engine.safe.entries()[0]["cant_run"]
    engine.tools["unit-restart"] = tool
    assert engine.safe.entry_json(engine.store.entry(e["id"]))["cant_run"] is None


def test_cant_run_names_a_card_that_is_off_and_a_resume_during_a_swap_shows_it(engine):
    """A typed Resume does what it says: the entry is active, and its state says why it can't run until the card is back."""
    make_tool(engine.config.tools_dirs[0], "my-host", 'title = "M"\nhost = "any"\ncard = true\n', "#!/bin/sh\necho hi\n")
    assert engine.reload_tools()["ok"] is True
    eid = add_entry(engine)
    assert engine.safe.entry_json(engine.store.entry(eid))["cant_run"] is None
    engine.set_tool_off("host", "x", "cli", engine.clock.t, replaced_by="my-host")
    assert engine.store.entry(eid)["state"] == "paused"
    after = engine.safe.resume(eid, "hk", "", engine.clock.t + 1)
    assert after["state"] == "active"
    assert after["cant_run"] == "the card host is off: replaced by my-host"
    entry = engine.store.entry(eid)    # an entry whose card isn't installed at all says nothing of it
    engine.store.update_entry(eid, tool="gone-card")
    assert engine.safe.cant_run(engine.store.entry(eid)) is None
    engine.store.update_entry(eid, tool=entry["tool"])
    engine.set_tool_on("host", engine.clock.t + 2)
    assert engine.safe.cant_run(engine.store.entry(eid)) is None


# -- the home page's run, for a finding ----------------------------------------------------------------------

WARN = "warn [unit:app.service] app.service failed"
FOR = {"tool": "host", "host": "vps", "key": "unit:app.service"}


def test_home_run_with_for_matching_the_button_offers(engine):
    feed(engine, "host", "vps", [WARN], extra=button("app.service"))
    r, o = engine.run_from_finding("unit-restart", "VPS", {"unit": "app.service"}, False, None, FOR, confirm=True)
    assert r.exit == 0 and o is not None
    assert (o["run"], o["case"], o["words"]) == (r.run_id, None, WORDS)
    assert "code" in o
    assert [c[:3] for c in engine.runner.calls if c[0] == "unit-restart"] == [("unit-restart", "vps",
                                                                               {"unit": "app.service"})]


def test_home_run_with_for_not_matching_the_button_gets_no_offer(engine):
    feed(engine, "host", "vps", [WARN], extra=button("app.service"))
    r, o = engine.run_from_finding("unit-restart", "vps", {"unit": "b.service"}, False, None, FOR, confirm=True)
    assert r.exit == 0 and o is None    # the run happens all the same
    r, o = engine.run_from_finding("unit-restart", "vps", {"unit": "app.service"}, False, None,
                                   {**FOR, "key": "unit:other.service"}, confirm=True)
    assert o is None
    r, o = engine.run_from_finding("unit-restart", "vps", {"unit": "app.service"}, False, None,
                                   {**FOR, "host": "no-such-host"}, confirm=True)
    assert o is None
    assert len([c for c in engine.runner.calls if c[0] == "unit-restart"]) == 3
    assert offers(engine) == []


@pytest.mark.parametrize("tool, host", [("no-such-tool", "vps"), ("unit-restart", "no-such-host")])
def test_a_home_run_of_what_does_not_exist_is_refused_as_any_run_is(engine, tool, host):
    feed(engine, "host", "vps", [WARN], extra=button("app.service"))
    with pytest.raises(LookupError, match="^unknown (tool|host) 'no-such-"):
        engine.run_from_finding(tool, host, {"unit": "app.service"}, False, None, FOR, confirm=True)
    assert restarts(engine) == []


def test_a_button_is_known_by_its_tool_in_any_case_and_without_its_one_host(tmp_path):
    """The finding's tool as a person may write it, and the run with no host, for a tool that has one."""
    folder = tmp_path / "tools"
    make_tools(folder)
    make_tool(folder, "fan-reset", 'title = "Reset the fan"\nchanges = true\nauto = true\nhost = "vps"\n', RUN)
    e = make_engine(tmp_path, tools=load_tools(folder, [h.name for h in HOSTS]))
    try:
        feed(e, "host", "vps", ["warn [fan] the fan stands still"],
             extra='```action\n{"label": "Reset", "tool": "fan-reset", "args": {}, "for": "fan"}\n```\n')
        r, offer = e.run_from_finding("fan-reset", None, {}, False, None, {"tool": "HOST", "host": "vps", "key": "fan"},
                                      confirm=True)
        assert r.ok and offer["host"] == "vps"
    finally:
        e.close()
        e.store.close()


def turn_run(e, cid, args=None, host="vps", tool="unit-restart"):
    return e.run_in_turn(cid, tool, host, args or {"unit": "app.service"}, False, None, by_hand=True, confirm=True)


def look_case(e, line=WARN):
    """A look the user opened at the finding, on whose case Claude's turn runs."""
    feed(e, "host", "vps", [line], extra=button("app.service"))
    return e.finding_case(e.store.open_finding("host", "vps", "unit:app.service")["id"], e.clock.t)


def test_a_turns_run_of_the_cards_own_button_makes_the_same_offer_as_a_tap(engine):
    cid = look_case(engine)
    r = turn_run(engine, cid)
    [o] = offers(engine)
    assert (o["words"], o["case"], o["run"], o["button"]) == (WORDS, cid, r.run_id, "Do this automatically next time")
    assert engine.cases.detail(cid, engine.clock.t)["offer"]["words"] == WORDS
    assert engine.store.entries() == []    # it is an offer: the user's tap makes the rule
    clear(engine)    # fixed: the finding goes and its case closes, and the offer is still on it
    assert engine.store.case(cid)["closed"] is not None
    entry = engine.safe.approve(code=o["code"], via="case", device="100.64.0.9", now=engine.clock.t)
    assert (entry["state"], entry["proposed"]["case"]) == ("active", cid)


@pytest.mark.parametrize("how", ["another unit", "another host", "failed", "not confirmed", "a case with no finding",
                                 "the finding has closed", "the card has no such button", "a rule already"])
def test_a_turns_run_that_is_not_the_open_findings_button_or_did_not_work_gets_no_offer(engine, how):
    cid = look_case(engine)
    args, host = None, "vps"
    if how == "another unit":
        args = {"unit": "b.service"}
    elif how == "another host":
        host = "web1"
    elif how == "failed":
        restart_script(engine, "no such unit\n", exit=1, reason="exit 1")
    elif how == "not confirmed":
        restart_script(engine, "x", truncated=True)
    elif how == "a case with no finding":
        cid = engine.cases.open_ask("restart app", engine.clock.t)
    elif how == "the finding has closed":
        clear(engine)
    elif how == "the card has no such button":
        feed(engine, "host", "vps", [WARN])
    elif how == "a rule already":
        add_entry(engine)
    assert turn_run(engine, cid, args, host).tool == "unit-restart"    # it runs all the same
    assert offers(engine) == []


def test_home_run_for_a_finding_is_refused_while_an_auto_fix_runs(engine):    # R27
    from hkcore.engine import BUSY
    feed(engine, "host", "vps", [WARN], extra=button("app.service"))
    sid = engine.store.add_safe_run(entry_id=1, host="vps", key="unit:app.service", started=engine.clock.t,
                                    deadline=engine.clock.t + 600, result="checking")
    with pytest.raises(RuntimeError, match=BUSY):
        engine.run_from_finding("unit-restart", "vps", {"unit": "app.service"}, False, None, FOR, confirm=True)
    assert restarts(engine) == [] and offers(engine) == []
    engine.clock.t += 601    # past its deadline it no longer holds
    r, _ = engine.run_from_finding("unit-restart", "vps", {"unit": "app.service"}, False, None, FOR, confirm=True)
    assert r.exit == 0 and len(restarts(engine)) == 1


def test_home_run_for_a_finding_marks_the_problem_fixing_while_it_runs(engine):    # R29, as run_fix does
    feed(engine, "host", "vps", [WARN], extra=button("app.service"))
    seen, run_now = [], engine.run_now

    def spy(*a, **kw):
        seen.append(set(engine._fixing))
        return run_now(*a, **kw)

    engine.run_now = spy
    engine.run_from_finding("unit-restart", "vps", {"unit": "app.service"}, False, None, FOR, confirm=True)
    assert seen == [{("vps", "unit:app.service")}] and engine._fixing == set()
    with pytest.raises(PermissionError):    # a run that is refused lets the problem go too
        engine.run_from_finding("unit-restart", "vps", {"unit": "app.service"}, False, None, FOR)
    assert engine._fixing == set()


def test_a_second_fix_for_a_problem_already_being_fixed_is_refused(engine):
    from hkcore.engine import FIXING
    assert FIXING == "a fix is already running for this problem"
    cid, code = new_case(engine)
    gate = gated(engine)
    engine.run_fix(code, engine.clock.t)    # a case tap
    assert wait_for(lambda: len(restarts(engine)) == 1)
    with pytest.raises(RuntimeError, match=FIXING):    # a home tap for the same problem
        engine.run_from_finding("unit-restart", "vps", {"unit": "app.service"}, False, None, FOR, confirm=True)
    assert len(restarts(engine)) == 1 and ("vps", KEY) in engine._fixing    # the first run still holds the mark
    gate.set()
    assert wait_for(lambda: not engine._fixing)
    r, _ = engine.run_from_finding("unit-restart", "vps", {"unit": "app.service"}, False, None, FOR, confirm=True)
    assert r.exit == 0    # once it is done, the next one goes ahead


def test_a_fix_tap_while_the_problem_is_marked_fixing_keeps_its_code(engine):
    from hkcore.engine import FIXING
    cid, code = new_case(engine)
    engine._fixing.add(("vps", KEY))    # what another tapped fix for the problem marks while it runs
    with pytest.raises(RuntimeError, match=FIXING):
        engine.run_fix(code, engine.clock.t)
    assert engine.store.fix_code(code)["used"] is None and restarts(engine) == []
    engine._fixing.clear()
    assert engine.run_fix(code, engine.clock.t) == cid


def test_home_run_for_a_finding_still_needs_confirm(engine):    # R7: `for` never implies confirm
    feed(engine, "host", "vps", [WARN], extra=button("app.service"))
    with pytest.raises(PermissionError):
        engine.run_from_finding("unit-restart", "vps", {"unit": "app.service"}, False, None, FOR)
    assert restarts(engine) == [] and offers(engine) == []


def test_resume_voids_the_entrys_open_resume_offers(engine):
    cid, code = new_case(engine)
    tap(engine, code)
    e = engine.safe.approve(code=offers(engine)[0]["code"], via="push", device="", now=engine.clock.t)
    engine.safe.pause(e["id"], "paused on the page", engine.clock.t)
    clear(engine)
    cid2, code2 = new_case(engine)
    tap(engine, code2)
    [o] = offers(engine)
    assert o["resume"] is True
    engine.safe.resume(e["id"], "list", "", engine.clock.t)
    assert offers(engine) == []
    from hkcore.safelist import OFFER_GONE
    with pytest.raises(PermissionError, match=OFFER_GONE):
        engine.safe.approve(code=o["code"], via="push", device="", now=engine.clock.t)


def test_removing_an_entry_ends_its_open_resume_offer(engine):
    """Else a tap on yesterday's push makes the removed rule again, active."""
    from hkcore.safelist import OFFER_GONE
    eid = add_entry(engine, state="paused")
    _, code = new_case(engine)
    tap(engine, code)
    [o] = offers(engine)
    assert o["entry"] == eid
    engine.safe.remove(eid, engine.clock.t)
    assert offers(engine) == []
    with pytest.raises(PermissionError, match=OFFER_GONE):
        engine.safe.approve(code=o["code"], via="push", device="", now=engine.clock.t)
    assert engine.safe.entries() == []


def test_home_run_that_did_not_work_gets_no_offer(engine):
    feed(engine, "host", "vps", [WARN], extra=button("app.service"))
    restart_script(engine, "```status\nfail [r] app.service is failed after restart\n```\n")
    r, o = engine.run_from_finding("unit-restart", "vps", {"unit": "app.service"}, False, None, FOR, confirm=True)
    assert o is None


def test_tool_gaining_an_optional_param_keeps_entries_matching(engine, tmp_path):
    cid, code = new_case(engine)
    tap(engine, code)
    e = engine.safe.approve(code=offers(engine)[0]["code"], via="push", device="", now=engine.clock.t)
    folder = tmp_path / "tools2"
    make_tool(folder, "unit-restart", LABELLED_RESTART + 'mode = { type = "text", default = "restart" }\n', RUN)
    engine.tools["unit-restart"] = load_tools(folder, [h.name for h in HOSTS])["unit-restart"]
    assert "mode" in engine.tools["unit-restart"].params
    clear(engine)
    engine.clock.t += DAY_S
    sight(engine)    # the card's button still matches the entry: it runs by itself
    settled(engine)
    assert len(restarts(engine)) == 2 and [r["entry_id"] for r in runs(engine)] == [e["id"]]
    assert engine.safe.entries()[0]["fix_args"] == e["fix_args"] == '{"unit":"app.service"}'


def test_safe_runs_kept_a_year(tmp_path):
    s = Store(tmp_path / "h.sqlite")
    s.add_safe_run(entry_id=1, host="vps", key="k", started=1000.0, result="worked")
    s.thin(1000.0 + SAFE_RUNS_KEEP_S - 86400)
    assert len(s.safe_runs()) == 1
    s.thin(1000.0 + SAFE_RUNS_KEEP_S + 86400)
    assert s.safe_runs() == []
    s.close()


def test_store_entries_and_runs(tmp_path):
    import sqlite3
    s = Store(tmp_path / "h.sqlite")
    rule = dict(host="vps", tool="host", key="unit:a", fix_tool="unit-restart", fix_args='{"unit":"a"}')
    eid = s.add_entry(**rule, state="active", approved_at=5.0)
    assert s.entry(eid)["state"] == "active" and s.entry_for(*rule.values())["id"] == eid
    with pytest.raises(sqlite3.IntegrityError):
        s.add_entry(**rule, state="active")
    with pytest.raises(ValueError):
        s.update_entry(eid, nope=1)
    s.update_entry(eid, state="paused")
    assert [e["state"] for e in s.entries()] == ["paused"]
    run = s.add_safe_run(entry_id=eid, host="vps", key="unit:a", started=10.0, deadline=50.0, result="running")
    s.add_safe_run(entry_id=eid, host="vps", key="unit:a", started=11.0, deadline=40.0, result="checking")
    s.add_safe_run(entry_id=eid, host="vps", key="unit:b", started=12.0, deadline=90.0, result="running")
    assert s.safe_hold("vps", "unit:a", 20.0) == 50.0 and s.safe_hold("vps", "unit:a", 60.0) is None
    s.update_safe_run(run, result="worked", ended=30.0, deadline=45.0)    # a worked run holds until its grace deadline
    assert s.safe_hold("vps", "unit:a", 20.0) == 45.0 and s.safe_hold("vps", "unit:a", 46.0) is None
    assert [r["id"] for r in s.safe_runs(open_only=True)] == [2, 3]
    assert [r["id"] for r in s.safe_runs(entry_id=eid, since=11.0)] == [2, 3]
    s.delete_entry(eid)
    assert s.entry(eid) is None and s.safe_runs() == [] and s.entries() == []
    s.close()


# -- auto-runs (Task 4) ---------------------------------------------------------------------------------------

KEY = "unit:app.service"
WARN_BUTTON = button("app.service")
STILL = "```status\nfail [r] app.service is failed after restart\n```\n"


def add_entry(e, *, host="vps", tool="host", key=KEY, args=None, at=None, state="active"):
    """An approved entry, written straight to the store (the approval itself is tested above)."""
    from hkcore.toolspec import canonical_args
    args = {"unit": "app.service"} if args is None else args
    return e.store.add_entry(host=host, tool=tool, key=key, fix_tool="unit-restart", fix_args=canonical_args(args),
                             card="host", finding_text="app.service failed", label="Restart app.service",
                             approved_at=e.clock.t if at is None else at, approved_via="push", approved_device="",
                             state=state)


def restarts(e):
    return [c for c in e.runner.calls if c[0] == "unit-restart"]


def settled(e):
    """Waits until no auto-run is still running (its thread called run_done). Read under the engine's lock, which
    run_done holds: its writes (the result, then the pause) are seen together, never the result without the pause."""
    def done():
        with e._lock:
            return all(r["result"] != "running" for r in e.store.safe_runs())
    assert wait_for(done)


def runs(e):
    return e.store.safe_runs()


def sight(e, line=APP, host="vps", tool="host", extra=WARN_BUTTON, times=2, step=60):
    for _ in range(times):
        feed(e, tool, host, [line] if line else [], extra=extra if line else "", step=step)


def gone(e, host="vps", tool="host"):
    feed(e, tool, host, [])
    feed(e, tool, host, [])


def fail_pushes(e):
    return [(i, c) for i, c in enumerate(e.notifier.calls) if c[0] == "fail"]


def ticks(e, seconds=0):
    """The daemon's tick (no tool is due: the fake fleet runs nothing by itself), then the cases'."""
    e.instances = lambda: []
    e.clock.t += seconds
    e.tick(e.clock.t)
    e.cases.tick(e.clock.t)


def rule_case(e, tool="host"):
    return next(c for c in e.store.cases(open_only=True, limit=100)
                if c["kind"] == "rule" and c["ident"] == "%s/%s" % (tool, KEY))


def test_approved_rule_runs_once_after_two_sightings_and_digest_counts_it(engine):
    cid, code = new_case(engine)
    tap(engine, code)
    entry = engine.safe.approve(code=offers(engine)[0]["code"], via="push", device="", now=engine.clock.t)
    clear(engine)
    pushes = len(engine.notifier.calls)
    engine.clock.t += 86400
    sight(engine, times=1)
    assert len(restarts(engine)) == 1    # only the tap so far
    sight(engine, times=1)
    settled(engine)
    assert len(restarts(engine)) == 2 and restarts(engine)[-1][2] == {"unit": "app.service"}
    [run] = runs(engine)
    assert (run["entry_id"], run["result"], run["host"], run["key"]) == (entry["id"], "checking", "vps", KEY)
    assert run["deadline"] == run["ended"] + CHECK_MIN_S    # the host card has no `every`: never sooner than 5 min
    sight(engine, times=1)    # seen again before it clears: no second run
    assert len(restarts(engine)) == 2
    gone(engine)
    ticks(engine, WAIT_S)
    [run] = runs(engine)
    assert run["result"] == "worked"
    assert engine.notifier.calls[pushes:] == []    # no fail push and no Resolved
    e = engine.safe.entries()[0]
    assert (e["state"], e["runs"], e["last_run"]["result"]) == ("active", 1, "worked")


def test_finding_open_at_approval_never_autoruns(engine):
    sight(engine, WARN, times=1)
    add_entry(engine)
    sight(engine, WARN, times=3)
    assert restarts(engine) == [] and runs(engine) == []


def test_warn_waits_for_a_second_sighting(engine):
    add_entry(engine)
    sight(engine, WARN, times=1)
    assert restarts(engine) == []
    sight(engine, WARN, times=1)
    settled(engine)
    assert len(restarts(engine)) == 1


def test_a_note_starts_no_auto_fix(engine):
    """The entry is for the warn or fail: what has dropped to a note is no problem to fix."""
    add_entry(engine)
    sight(engine, APP.replace("fail", "note", 1), times=3)
    assert restarts(engine) == [] and runs(engine) == []


def test_a_safe_list_that_fails_on_one_finding_leaves_the_card_and_the_others(engine, capsys):
    seen = []

    def consider(tool, host, row, buttons, now):
        seen.append(row["ident"])
        raise RuntimeError("the list broke")
    engine.safe.consider = consider
    feed(engine, "host", "vps", [APP, "warn [unit:smbd] smbd.service failed"])
    assert seen == [KEY, "unit:smbd"] and engine.store.latest("host", "vps")["grey_since"] is None
    assert "the list broke" in capsys.readouterr().err


def test_a_fix_runs_without_detail_by_a_tap_and_by_itself(engine):
    """`--detail` asks a tool to show more, and some then change nothing."""
    cid, code = new_case(engine)
    tap(engine, code)
    clear(engine)
    engine.clock.t += 2 * DAY_S
    add_entry(engine)
    sight(engine)
    settled(engine)
    assert [c[3] for c in restarts(engine)] == [False, False]


def test_same_unit_on_another_host_does_not_autorun(engine):
    add_entry(engine)
    sight(engine, WARN, host="web1")
    assert restarts(engine) == [] and runs(engine) == []


@pytest.mark.parametrize("entry", [{"key": "unit:other.service"}, {"tool": "updates"}], ids=["key", "card"])
def test_an_entry_never_runs_for_another_finding_with_the_same_button(engine, entry):
    """A rule is five values: the host, tool and arguments of the button are only three of them."""
    add_entry(engine, **entry)
    sight(engine, WARN, times=3)
    assert restarts(engine) == [] and runs(engine) == []
    [f] = [f for f in engine.status(engine.clock.t)["findings"] if f["key"] == KEY]
    assert (f["autofix"], f["text"]) == ("", "app.service failed")


def test_an_entry_whose_button_is_not_shown_does_not_stop_the_one_whose_is(engine):
    add_entry(engine, args={"unit": "app2.service"})
    add_entry(engine)
    sight(engine, WARN)
    settled(engine)
    assert [c[2] for c in restarts(engine)] == [{"unit": "app.service"}]


def first_run(e, line=APP):
    """An entry, then its finding twice: the auto-run happens and works (the finding clears)."""
    eid = add_entry(e)
    sight(e, line)
    settled(e)
    gone(e)
    assert [r["result"] for r in runs(e)] == ["worked"]
    return eid


def test_came_back_within_a_day_pushes_and_pauses_without_running(engine):
    eid = first_run(engine)
    started = runs(engine)[0]["started"]
    engine.clock.t = started + 3 * 3600 - 60
    sight(engine)    # first seen 3 h after the run started
    engine.cases.tick(engine.clock.t)
    assert len(restarts(engine)) == 1
    text = "app.service failed again, 3 h after Restart app.service ran automatically. Auto-fix paused."
    [(i, push)] = fail_pushes(engine)
    assert push[1] == "vps: app.service failed" and push[2].splitlines()[0] == text
    entry = engine.store.entry(eid)
    assert entry["state"] == "paused" and entry["pause_reason"]
    assert runs(engine)[-1]["result"] == "came back"
    assert engine.safe.resume(eid, "case", "", engine.clock.t)["state"] == "active"


def test_came_back_names_minutes_under_an_hour_and_hours_after(engine):
    entry = {"label": "Restart app.service", "id": 1}
    texts = []
    engine.safe._alert = lambda e, row, result, why, *a, **k: texts.append(why)
    for after in (30, 12 * 60, 3599, 3600, 3 * 3600 + 5):
        engine.safe._came_back(entry, {"text": "app.service failed", "first_seen": 10000 + after}, {"started": 10000},
                               [], 0)
    assert [t.split(" again, ")[1].split(" after")[0] for t in texts] == ["1 min", "12 min", "59 min", "1 h", "3 h"]


def test_daily_failure_on_the_next_night_pauses_even_when_later(engine):
    eid = first_run(engine)
    started = runs(engine)[0]["started"]
    engine.clock.t = started + 25 * 3600 - 60    # night 2's failure is seen an hour later in the day
    sight(engine)
    engine.cases.tick(engine.clock.t)
    assert len(restarts(engine)) == 1 and engine.store.entry(eid)["state"] == "paused"
    [(i, push)] = fail_pushes(engine)
    assert push[2].splitlines()[0] == ("app.service failed again the next night, after Restart app.service ran "
                                       "automatically. Auto-fix paused.")


def test_after_AGAIN_S_it_runs_again(engine):
    eid = first_run(engine)
    started = runs(engine)[0]["started"]
    engine.clock.t = started + AGAIN_S
    sight(engine)
    settled(engine)
    assert len(restarts(engine)) == 2 and engine.store.entry(eid)["state"] == "active"
    assert AGAIN_S == DAY_S + 7200


def test_tool_failure_pushes_once_and_pauses_with_the_cards_button_on_the_case(engine):
    eid = add_entry(engine)
    restart_script(engine, STILL)
    sight(engine)
    settled(engine)
    cid = rule_case(engine)["id"]
    ticks(engine)
    text = ("auto-fix failed: Restart app.service (app.service is failed after restart). Auto-fix paused.")
    [(i, push)] = fail_pushes(engine)
    assert push[2].splitlines()[0] == text and engine.notifier.extras[i]["case_id"] == cid
    assert engine.notifier.extras[i]["actions"][0]["label"] == "Restart app.service"
    d = engine.cases.detail(cid, engine.clock.t)
    assert d["fix"]["tool"] == "unit-restart" and d["safe"]["state"] == "paused"
    assert d["autofix"] == text and d["autofix_running"] is False
    assert any(ln["kind"] == "auto-fix" and ln["detail"] and "failed after restart" in ln["detail"]
               for ln in d["lines"])    # the case has the tool's output
    assert engine.store.entry(eid)["state"] == "paused" and runs(engine)[0]["result"] == "failed"
    # `hk safe` and the page show the failure's own words once after the result, never wrapped as "not confirmed"
    assert engine.safe.entries()[0]["last_run"]["reason"] == (
        "auto-fix failed: Restart app.service (app.service is failed after restart)")
    ticks(engine, WAIT_S)
    sight(engine, times=1)
    assert len(fail_pushes(engine)) == 1 and len(restarts(engine)) == 1


@pytest.mark.parametrize("every, window", [(None, 300), (60, 300), (300, 900), (3600, 1800)])
def test_a_fix_gets_three_runs_of_its_card_between_5_and_30_minutes(every, window):
    from hkcore.safelist import check_window
    assert check_window(every) == window


def test_the_check_deadline_goes_by_the_entrys_own_card(engine):
    """The updates card runs every 10 minutes: with the 5 minutes of a fast card its check would end before any run had
    looked."""
    add_entry(engine, tool="updates")
    sight(engine, WARN, tool="updates")
    settled(engine)
    [run] = runs(engine)
    assert run["deadline"] == run["ended"] + CHECK_MAX_S


def test_tool_ok_but_finding_stays_fails_at_the_check_deadline(engine):
    eid = add_entry(engine)
    sight(engine)
    settled(engine)
    run = runs(engine)[0]
    assert run["result"] == "checking"
    sight(engine, times=2)    # still there
    ticks(engine)
    assert fail_pushes(engine) == []    # held until the check deadline
    engine.clock.t = run["deadline"]
    ticks(engine)
    [(i, push)] = fail_pushes(engine)
    assert push[2].splitlines()[0] == ("auto-fix failed: Restart app.service reported ok, but app.service failed is "
                                       "still there. Auto-fix paused.")
    assert runs(engine)[0]["result"] == "failed" and engine.store.entry(eid)["state"] == "paused"


def no_look(e, card):
    """A run of the card after the fix that says nothing about its finding."""
    if card == "its host is away":
        feed(e, "host", "vps", [], exit=255, unreachable=True, reason="unreachable: no route")
    elif card == "it can't look there":
        feed(e, "host", "vps", ["unknown [%s] systemctl did not answer" % KEY])
    else:
        feed(e, "host", "vps", [])    # gone once: the second run that would close it is yet to come


def unseen_past_the_deadline(e, line=APP, card="its host is away"):
    """A fix whose run is past its check deadline with no run of its card having seen the finding since."""
    eid = add_entry(e)
    sight(e, line)
    settled(e)
    no_look(e, card)
    e.clock.t = runs(e)[0]["deadline"]
    ticks(e)
    return eid


@pytest.mark.parametrize("line", [APP, WARN], ids=["fail", "warn"])
@pytest.mark.parametrize("card", ["its host is away", "it can't look there", "it was gone once"])
@pytest.mark.parametrize("reported", [True, False], ids=["the tool said ok", "a restart cut the run"])
def test_a_fix_is_judged_by_the_first_run_that_looks_however_late(engine, card, reported, line):
    """The finding is still open at the check deadline only because no run of its card saw it since the fix: the host
    didn't answer, the tool says it could not look, or one run no longer had it and the second is yet to come. That is no
    "still there" yet: the rule stays on and nothing pushes a failed fix, while a fail's own push goes at its time. The
    first run that sees the finding again fails the fix, a warn's too, which has no case to push it otherwise."""
    eid = add_entry(engine)
    sight(engine, line)
    settled(engine)
    if not reported:    # as SafeList's start leaves a run that was under way
        engine.store.update_safe_run(runs(engine)[0]["id"], result="checking", ended=None, reason=AFTER_RESTART,
                                     deadline=engine.clock.t + CHECK_MAX_S)
    no_look(engine, card)
    engine.clock.t = runs(engine)[0]["deadline"]
    ticks(engine)
    ticks(engine, DAY_S)    # however long nobody looks
    [run] = runs(engine)
    assert (run["result"], run["judged"]) == ("checking", None) and engine.store.entry(eid)["state"] == "active"
    assert engine.store.safe_hold("vps", KEY, engine.clock.t) is None    # and nothing is held any more
    assert [p[1] for _, p in fail_pushes(engine)] == (["vps: app.service failed"] if line == APP else [])
    sight(engine, line, times=1)    # the first run that sees it again
    ticks(engine)
    ticks(engine, WAIT_S)
    [run] = runs(engine)
    assert run["result"] == "failed" and engine.store.entry(eid)["state"] == "paused"
    said = "reported ok, but" if reported else "ran, but"
    assert fail_pushes(engine)[-1][1][1] == (    # a case of its own: the fail's case has said its piece
        "vps: auto-fix failed: Restart app.service %s app.service failed is still there. Auto-fix paused." % said)
    assert len(fail_pushes(engine)) == (2 if line == APP else 1) and len(restarts(engine)) == 1


@pytest.mark.parametrize("line", [APP, WARN], ids=["fail", "warn"])
def test_a_finding_that_clears_before_any_run_saw_it_again_was_fixed(engine, line):
    eid = unseen_past_the_deadline(engine, line)
    ticks(engine, DAY_S)
    gone(engine)
    [run] = runs(engine)
    assert run["result"] == "worked" and engine.store.entry(eid)["state"] == "active"
    assert len(engine.safe.digest_parts(0, engine.clock.t + 1)["autofix_lines"]) == 1
    assert not [p for _, p in fail_pushes(engine) if "auto-fix" in p[2]]


def test_another_cards_finding_closing_does_not_make_the_fix_worked(engine):
    """The same host and key on another card, whose finding says nothing about this one."""
    add_entry(engine)
    sight(engine, WARN, tool="updates", extra="")
    sight(engine, WARN)
    settled(engine)
    gone(engine, tool="updates")
    assert [r["result"] for r in runs(engine)] == ["checking"]


def test_a_card_turned_off_before_any_run_saw_the_finding_again_ends_the_check(engine):
    eid = unseen_past_the_deadline(engine, WARN)
    engine.set_tool_off("host", "noisy", "cli", engine.clock.t)
    [run] = runs(engine)
    assert (run["result"], run["reason"]) == ("unchecked", "its card was turned off")
    assert engine.store.entry(eid)["state"] == "active" and fail_pushes(engine) == []


def test_a_finding_closed_on_a_persons_word_says_nothing_about_the_fix(engine):
    """No run saw it clear: the check behind Resolve could not look at the unit, so the finding closed on the person's
    word, and whatever they did, the digest must not call it fixed by the rule."""
    eid = unseen_past_the_deadline(engine, card="it can't look there")
    engine.runner.script[("host", "vps")] = status_block(["unknown [%s] systemctl did not answer" % KEY])
    answer = engine.resolve_case(rule_case(engine)["id"], engine.clock.t)
    assert answer["words"].endswith("; closed on your word")
    [run] = runs(engine)
    assert (run["result"], run["reason"]) == (
        "unchecked", "its finding was closed with no run seeing it clear")
    assert engine.store.entry(eid)["state"] == "active"
    assert engine.safe.digest_parts(0, engine.clock.t + 1)["autofix_lines"] == []


def test_a_look_made_while_the_fix_still_ran_is_no_look_after_a_restart(engine):
    """A run that a restart cut has no time it ended: it was over by the restart, so only a later run of the card says
    whether the fix worked."""
    eid = add_entry(engine)
    gate = gated(engine)
    sight(engine)
    assert wait_for(lambda: len(restarts(engine)) == 1)
    sight(engine, times=1)    # seen while the fix was still running
    SafeList(engine.store, engine.config, engine.cases, engine.tools, clock=engine.clock)    # as a start finds it
    gate.set()
    assert wait_for(lambda: not [t for t in threading.enumerate() if t.name == "hk-autofix"])
    ticks(engine, CHECK_MAX_S)
    [run] = runs(engine)
    assert run["result"] == "checking" and engine.store.entry(eid)["state"] == "active"
    sight(engine, times=1)
    ticks(engine)
    assert runs(engine)[0]["result"] == "failed" and engine.store.entry(eid)["state"] == "paused"


def test_not_confirmed_fix_that_leaves_the_finding_says_so_not_reported_ok(engine):
    """The tool answered with a note ("nothing was started"), so the fix is not confirmed: when the finding is still
    there at the check deadline, the push says it could not confirm the fix, not that it reported ok."""
    add_entry(engine)
    restart_script(engine, "```status\nnote [retry] systemctl did not answer, so nothing was started\n```\n")
    sight(engine)
    settled(engine)
    run = runs(engine)[0]
    assert run["result"] == "checking"
    sight(engine, times=2)    # still there
    engine.clock.t = run["deadline"]
    ticks(engine)
    [(i, push)] = fail_pushes(engine)
    assert push[2].splitlines()[0] == ("auto-fix failed: Restart app.service could not confirm it worked, and "
                                       "app.service failed is still there. Auto-fix paused.")
    assert runs(engine)[0]["result"] == "failed"


def gated(e):
    e.runner.ungated = set()
    e.runner.gate = threading.Event()
    return e.runner.gate


@pytest.fixture(params=[False, True], ids=["waits", "at once"])
def card(engine, request):
    """The engine, its host card's fails waiting for their why or pushing at once: an auto-fix holds the push of both."""
    engine.tools["host"].push_at_once = request.param
    return engine


def test_fail_finding_held_while_fixing_closes_quietly_when_it_works(card):
    engine = card
    add_entry(engine)
    gate = gated(engine)
    sight(engine)
    assert wait_for(lambda: len(restarts(engine)) == 1)
    cid = rule_case(engine)["id"]
    ticks(engine, WAIT_S + 60)    # past the case's own deadline: held, no push
    assert fail_pushes(engine) == [] and engine.store.case(cid)["decided"] is None
    assert engine.cases.detail(cid, engine.clock.t)["autofix_running"] is True
    gate.set()
    settled(engine)
    ticks(engine)
    assert fail_pushes(engine) == []
    gone(engine)
    ticks(engine, WAIT_S)
    case = engine.store.case(cid)
    assert case["closed"] is not None and case["decided"] == "none"
    assert [c[0] for c in engine.notifier.calls] == []    # no fail, no Resolved
    assert runs(engine)[0]["result"] == "worked"


def test_a_problem_that_flaps_while_its_fix_still_runs_is_no_comeback(engine):
    eid = add_entry(engine)
    gate = gated(engine)
    sight(engine, WARN)
    assert wait_for(lambda: len(restarts(engine)) == 1)
    gone(engine)
    sight(engine, WARN)
    assert engine.store.entry(eid)["state"] == "active" and len(runs(engine)) == 1
    gate.set()
    settled(engine)


def test_fail_finding_held_pushes_once_from_its_own_case_when_it_fails(card):
    engine = card
    add_entry(engine)
    gate = gated(engine)
    restart_script(engine, STILL)
    sight(engine)
    cid = rule_case(engine)["id"]
    ticks(engine, WAIT_S + 60)
    assert fail_pushes(engine) == []
    gate.set()
    settled(engine)
    ticks(engine)
    [(i, push)] = fail_pushes(engine)
    assert engine.notifier.extras[i]["case_id"] == cid
    assert push[2].splitlines()[0].startswith("auto-fix failed: Restart app.service (")
    ticks(engine, WAIT_S)
    assert len(fail_pushes(engine)) == 1


def test_triage_verdict_during_the_hold_does_not_push(engine):
    from hkcore.triage import Verdict
    add_entry(engine)
    gate = gated(engine)
    sight(engine)
    cid = rule_case(engine)["id"]
    engine.cases.verdict(cid, Verdict(["app is stuck"]), None, engine.clock.t)
    case = engine.store.case(cid)
    assert case["decided"] is None and "app is stuck" in case["verdict"] and fail_pushes(engine) == []
    gate.set()
    settled(engine)
    gone(engine)
    ticks(engine, WAIT_S)
    assert engine.notifier.calls == []


@pytest.mark.parametrize("works", [True, False])
def test_two_cards_one_problem_one_fix_and_the_other_case_is_held(engine, works):
    host_entry = add_entry(engine)
    add_entry(engine, tool="updates")    # the same host and key on another card, with the same button
    other = "fail [unit:app.service] app.service failed (the updates card)"
    if not works:
        restart_script(engine, STILL)
    gate = gated(engine)    # the fix ends only after the updates case opened (else the order is a race)
    sight(engine, WARN, times=1)
    sight(engine, other, tool="updates", times=1)
    sight(engine, WARN, times=1)    # the host card's second sighting: its entry runs
    sight(engine, other, tool="updates", times=1)    # the updates case opens; its entry waits for the result
    gate.set()
    settled(engine)
    assert len(restarts(engine)) == 1 and [r["entry_id"] for r in runs(engine)] == [host_entry]
    cid = rule_case(engine, "updates")["id"]
    ticks(engine, WAIT_S + 60)
    if works:
        assert fail_pushes(engine) == [] and engine.store.case(cid)["decided"] is None
        gone(engine)
        gone(engine, tool="updates")
        ticks(engine, WAIT_S)
        assert engine.notifier.calls == [] and engine.store.case(cid)["closed"] is not None
    else:
        [(i, push)] = fail_pushes(engine)    # one push, from the other card's case, with the failure in its body
        assert engine.notifier.extras[i]["case_id"] == cid
        assert push[2].splitlines()[0].startswith("auto-fix failed: Restart app.service")
        assert not [c for c in engine.store.cases(limit=100) if c["kind"] == "autofix"]
        ticks(engine, WAIT_S)
        sight(engine, other, tool="updates", times=1)
        assert len(fail_pushes(engine)) == 1 and len(restarts(engine)) == 1


def test_warn_failure_opens_an_autofix_case_that_pushes(engine):
    eid = add_entry(engine)
    restart_script(engine, STILL)
    sight(engine, WARN)
    settled(engine)
    [case] = [c for c in engine.store.cases(open_only=True, limit=100) if c["kind"] == "autofix"]
    finding = engine.store.open_finding("host", "vps", KEY)
    assert (case["source"], case["ident"], case["finding_id"]) == ("safe", "safe:%d:%d" % (eid, finding["id"]),
                                                                   finding["id"])
    assert finding["case_id"] is None    # the finding's own case link is left alone
    text = "auto-fix failed: Restart app.service (app.service is failed after restart). Auto-fix paused."
    assert case["title"] == text
    ticks(engine, WAIT_S)
    [(i, push)] = fail_pushes(engine)
    assert push[1] == "vps: " + text and engine.notifier.extras[i]["case_id"] == case["id"]
    assert engine.notifier.extras[i]["actions"][0]["label"] == "Restart app.service"
    d = engine.cases.detail(case["id"], engine.clock.t)
    assert d["safe"]["entry"] == eid and d["safe"]["state"] == "paused"
    gone(engine)
    assert engine.store.case(case["id"])["close_reason"] == "resolved"


def test_an_autofix_case_shows_its_own_entry_not_the_one_with_the_findings_number(engine):
    """Its Pause and Resume act on the entry it shows."""
    add_entry(engine, key="unit:other.service", state="paused")
    eid = add_entry(engine)
    restart_script(engine, STILL)
    sight(engine, WARN)
    settled(engine)
    [case] = [c for c in engine.store.cases(open_only=True, limit=10) if c["kind"] == "autofix"]
    assert case["finding_id"] != eid and case["card"] == "vps"
    assert engine.cases.detail(case["id"], engine.clock.t)["safe"]["entry"] == eid


def test_an_autofix_case_never_shows_a_rule_approved_after_it_under_the_same_number(engine):
    """SQLite gives a removed entry's number out again: the old case's Pause would stop another rule."""
    eid = add_entry(engine)
    restart_script(engine, STILL)
    sight(engine, WARN)
    settled(engine)
    [case] = [c for c in engine.store.cases(open_only=True, limit=10) if c["kind"] == "autofix"]
    assert engine.cases.detail(case["id"], engine.clock.t)["safe"]["entry"] == eid
    engine.safe.remove(eid, engine.clock.t)
    engine.clock.t += 60
    assert add_entry(engine, key="unit:other.service") == eid
    assert engine.cases.detail(case["id"], engine.clock.t)["safe"] is None


def test_a_case_shows_the_active_entry_before_a_newer_paused_one(engine):
    active = add_entry(engine)
    add_entry(engine, args={"unit": "app2.service"}, state="paused")
    cid, _ = new_case(engine)
    assert engine.cases.detail(cid, engine.clock.t)["safe"]["entry"] == active


def test_host_down_is_not_a_run(engine):
    eid = add_entry(engine)
    engine.runner.script[("unit-restart", "vps")] = result("unit-restart", "vps", engine.clock.t, exit=None,
                                                           unreachable=True, reason="unreachable: no route")
    sight(engine, WARN)
    settled(engine)
    assert [r["result"] for r in runs(engine)] == ["host down"]
    assert engine.store.entry(eid)["state"] == "active" and engine.notifier.calls == []
    restart_script(engine, "")
    sight(engine, WARN, times=1)    # the host is back and the finding is still there
    settled(engine)
    assert len(restarts(engine)) == 2 and [r["result"] for r in runs(engine)] == ["host down", "checking"]


def test_a_second_host_down_in_one_episode_counts_as_a_failed_run(engine):
    """R41: a fix that cuts its own ssh session reports `host down` every time. One is free; the second for the
    same entry and finding is a failed run: one push, and the entry pauses."""
    eid = add_entry(engine)
    engine.runner.script[("unit-restart", "vps")] = result("unit-restart", "vps", engine.clock.t, exit=None,
                                                           unreachable=True, reason="unreachable: no route")
    sight(engine, WARN)
    settled(engine)
    assert [r["result"] for r in runs(engine)] == ["host down"] and fail_pushes(engine) == []
    sight(engine, WARN, times=1)    # still there: the next sighting tries again
    settled(engine)
    assert [r["result"] for r in runs(engine)] == ["host down", "failed"]
    assert runs(engine)[-1]["reason"] == ("auto-fix failed: Restart app.service (the host stopped answering during "
                                          "the fix, twice)")
    assert engine.store.entry(eid)["state"] == "paused"
    ticks(engine, WAIT_S + 1)
    [(i, push)] = fail_pushes(engine)
    assert push[1] == ("vps: auto-fix failed: Restart app.service (the host stopped answering during the fix, "
                       "twice). Auto-fix paused.")
    sight(engine, WARN, times=2)
    ticks(engine, 1)
    assert len(restarts(engine)) == 2 and len(fail_pushes(engine)) == 1


def test_a_host_down_in_an_earlier_episode_is_not_the_first_of_two(engine):
    """Two unreachable moments weeks apart don't pause an entry."""
    eid = add_entry(engine)
    engine.runner.script[("unit-restart", "vps")] = result("unit-restart", "vps", engine.clock.t, exit=None,
                                                           unreachable=True, reason="unreachable: no route")
    for _ in range(2):
        sight(engine, WARN)
        settled(engine)
        gone(engine)
        engine.clock.t += 14 * DAY_S
    assert [r["result"] for r in runs(engine)] == ["host down", "host down"]
    assert engine.store.entry(eid)["state"] == "active" and fail_pushes(engine) == []


def drop_findings(e):
    """The findings are thinned away (they are kept 30 days after they close, a safe run a year)."""
    with e.store._lock, e.store._db:
        e.store._db.execute("DELETE FROM findings")


def test_tick_judges_a_run_whose_finding_is_gone_without_raising(engine):
    """A run left checking across a long outage: its finding was thinned. Judged failed, never raises."""
    eid = add_entry(engine)
    sight(engine)
    settled(engine)
    assert [r["result"] for r in runs(engine)] == ["checking"]
    drop_findings(engine)
    engine.safe.tick(engine.clock.t + CHECK_MAX_S + 1)
    [run] = runs(engine)
    assert run["result"] == "failed" and "the finding is gone" in run["reason"]
    assert engine.store.entry(eid)["state"] == "paused"
    assert engine.store.safe_runs(open_only=True) == []


def test_a_failed_run_whose_finding_is_gone_is_still_recorded(engine):
    """run_done's failure branch: no row stays `running` with `ended` set when the finding can't be found."""
    eid = add_entry(engine)
    gate = gated(engine)
    sight(engine)
    assert wait_for(lambda: len(restarts(engine)) == 1)
    drop_findings(engine)
    restart_script(engine, STILL)
    gate.set()
    settled(engine)
    [run] = runs(engine)
    assert run["result"] == "failed" and run["ended"] is not None
    assert engine.store.entry(eid)["state"] == "paused"


def test_a_worked_run_whose_finding_is_gone_worked(engine):
    add_entry(engine)
    gate = gated(engine)
    sight(engine)
    assert wait_for(lambda: len(restarts(engine)) == 1)
    drop_findings(engine)
    gate.set()
    settled(engine)
    [run] = runs(engine)
    assert run["result"] == "worked" and run["judged"] is not None


def test_one_bad_run_row_does_not_stop_the_others_verdicts(engine):
    eid = add_entry(engine)
    sight(engine)
    settled(engine)
    sight(engine, times=1)    # still there after the fix
    engine.store.add_safe_run(entry_id=9999, host="vps", key="k", finding_id=9999, started=1.0, deadline=2.0,
                              result="checking")    # an orphan row older than the real one
    with pytest.raises(Exception):
        engine.safe.tick(engine.clock.t + CHECK_MAX_S + 1)
    real = [r for r in runs(engine) if r["entry_id"] == eid]
    assert real[0]["result"] == "failed"    # the finding is still open: judged still there


def test_engine_tick_judges_auto_fixes_even_when_expiring_findings_raises(engine):
    seen = []
    engine._expire = lambda now: (_ for _ in ()).throw(RuntimeError("boom"))
    engine.safe.tick = lambda now: seen.append(now)
    engine.instances = lambda: []
    engine.tick(engine.clock.t)
    assert seen == [engine.clock.t]


@pytest.mark.parametrize("change, why", [("auto", "no longer has auto = true"), ("error", "is broken: "),
                                          ("gone", "is not installed")])
def test_tool_losing_auto_pushes_cant_run_and_pauses(engine, change, why):
    eid = add_entry(engine)
    tool = engine.tools["unit-restart"]
    if change == "gone":
        del engine.tools["unit-restart"]
    elif change == "auto":
        engine.tools["unit-restart"] = dataclasses.replace(tool, auto=False)
    else:    # as a tool breaks: its file does not parse, so its `changes` and `auto` are never read
        (engine.config.tools_dirs[0] / "unit-restart" / "tool.toml").write_text('title = "x\n')
        assert engine.reload_tools()["ok"] is True
        assert engine.tools["unit-restart"].error and not engine.tools["unit-restart"].changes
    sight(engine, WARN)
    assert restarts(engine) == []
    assert engine.store.entry(eid)["state"] == "paused"
    assert runs(engine)[0]["result"] == "could not run"
    ticks(engine, WAIT_S)
    [(i, push)] = fail_pushes(engine)
    assert push[1].startswith("vps: auto-fix can't run: Restart app.service (the tool unit-restart ")
    assert why in push[1]
    assert push[1].endswith("). Auto-fix paused.")


def test_a_tool_for_some_hosts_runs_by_itself_on_one_of_them(engine):
    eid = add_entry(engine)
    engine.tools["unit-restart"] = dataclasses.replace(engine.tools["unit-restart"], hosts=("vps",))
    sight(engine, WARN)
    settled(engine)
    assert len(restarts(engine)) == 1 and engine.store.entry(eid)["state"] == "active"


def test_removed_entry_never_runs(engine):
    eid = add_entry(engine)
    engine.safe.remove(eid, engine.clock.t)
    sight(engine, WARN)
    assert restarts(engine) == [] and runs(engine) == []


def test_restart_mid_autofix_judges_by_the_finding_and_releases_the_hold(tmp_path):
    from hkcore.engine import Engine
    from test_hk_engine import Clock, FakeNotifier, FakeRunner
    folder = tmp_path / "tools"
    make_tools(folder)
    make_tool(folder, "unit-restart", LABELLED_RESTART, RUN)
    first = make_engine(tmp_path, tools=load_tools(folder, [h.name for h in HOSTS]))
    add_entry(first)
    gate = gated(first)
    sight(first)
    assert wait_for(lambda: len(restarts(first)) == 1)
    cid = rule_case(first)["id"]
    assert runs(first)[0]["result"] == "running"
    # housekeepd restarts while the fix runs: a new engine on the same store
    clock = Clock(first.clock.t + 30)
    second = Engine(first.store, first.config, HOSTS, load_tools(folder, [h.name for h in HOSTS]),
                    runner=FakeRunner(clock), notifier=FakeNotifier(), clock=clock)
    try:
        run = runs(second)[0]
        assert (run["result"], run["deadline"], run["reason"]) == (
            "checking", clock.t + CHECK_MAX_S, "judged by the finding after a restart")
        gate.set()    # the old engine's thread ends: its result no longer counts
        assert wait_for(lambda: not [t for t in threading.enumerate() if t.name == "hk-autofix"])
        assert runs(second)[0]["result"] == "checking"
        ticks(second, WAIT_S)
        assert fail_pushes(second) == []    # still held
        sight(second, times=1)
        clock.t = run["deadline"]
        ticks(second)
        [(i, push)] = fail_pushes(second)    # the finding stayed: failed, and the held case pushes once
        assert second.notifier.extras[i]["case_id"] == cid
        assert push[2].splitlines()[0] == ("auto-fix failed: Restart app.service ran, but app.service failed is still "
                                           "there. Auto-fix paused.")    # the tool never reported: not "reported ok"
        assert runs(second)[0]["result"] == "failed"
        assert second.store.safe_hold("vps", KEY, clock.t) is None
    finally:
        second.close()
        first.close()
        first.store.close()


def test_planted_step_line_changes_the_args_so_no_autorun(tmp_path):
    folder = tmp_path / "tools"
    make_tools(folder)
    make_tool(folder, "update-retry", 'title = "Retry"\nchanges = true\nauto = true\nhost = "any"\n'
                                      '[params]\nunit = { type = "text" }\nsteps = { type = "text", default = "" }\n',
              RUN)
    e = make_engine(tmp_path, tools=load_tools(folder, [h.name for h in HOSTS]))
    try:
        from hkcore.toolspec import canonical_args
        e.store.add_entry(host="vps", tool="updates", key="update", fix_tool="update-retry",
                          fix_args=canonical_args({"unit": "update.service", "steps": '["apt"]'}), card="Updates",
                          finding_text="update failed", label="Retry", approved_at=e.clock.t, state="active")
        planted = ('```action\n{"label": "Retry", "tool": "update-retry", "args": {"unit": "update.service", '
                   '"steps": "[\\"apt\\",\\"pacman\\"]"}, "for": "update"}\n```\n')
        sight(e, "fail [update] update failed at apt", tool="updates", extra=planted)
        assert e.store.safe_runs() == [] and not [c for c in e.runner.calls if c[0] == "update-retry"]
        ticks(e, WAIT_S)
        assert len(fail_pushes(e)) == 1    # the normal path: the case pushes, with its button
        assert e.status(e.clock.t)["findings"][0]["autofix"] == ""
    finally:
        e.close()
        e.store.close()


def test_tap_fix_during_autofix_is_409_and_keeps_the_code(engine):
    from hkcore.engine import BUSY
    cid, code = new_case(engine)
    engine.store.add_safe_run(entry_id=99, host="vps", key=KEY, started=engine.clock.t,
                              deadline=engine.clock.t + 600, result="running")
    with pytest.raises(RuntimeError, match=BUSY):
        engine.run_fix(code, engine.clock.t)
    assert BUSY == "an auto-fix is running for this problem"
    assert engine.store.fix_code(code)["used"] is None and restarts(engine) == []
    engine.clock.t += 601
    assert engine.run_fix(code, engine.clock.t) == cid


def test_status_says_auto_fix_on_or_paused(engine):
    eid = add_entry(engine)
    sight(engine, WARN, times=1)

    def mine():
        return next(f for f in engine.status(engine.clock.t)["findings"] if f["key"] == KEY)
    assert mine()["autofix"] == "on" and mine()["text"] == "app.service failed (auto-fix on)"
    engine.safe.pause(eid, "paused on the page", engine.clock.t)
    assert mine()["autofix"] == "paused" and mine()["text"].endswith(" (auto-fix paused)")
    engine.safe.remove(eid, engine.clock.t)
    assert mine()["autofix"] == "" and mine()["text"] == "app.service failed"


def test_an_approval_is_kept_with_a_known_channel_or_a_turns_name(engine):
    eid = add_entry(engine)
    for via, kept in (("hk", "hk"), ("by Claude Code, working on case 12", "by Claude Code, working on case 12"),
                      ("by somebody", "push"), ("Claude Code", "push"), (None, "push")):
        engine.safe.pause(eid, "paused with hk", engine.clock.t)
        assert engine.safe.resume(eid, via, "", engine.clock.t)["resumed"]["via"] == kept


def test_status_says_auto_fix_on_only_where_the_rule_will_act(engine):
    """A finding open since before the approval or the resume is not the rule's: "(auto-fix on)" had its reader wait for a
    fix that never came."""
    def mine():
        [f] = [f for f in engine.status(engine.clock.t)["findings"] if f["key"] == KEY]
        return f["autofix"], f["text"]
    plain, on = ("", "app.service failed"), ("on", "app.service failed (auto-fix on)")
    sight(engine, WARN, times=1)
    eid = add_entry(engine)    # approved while it is open
    assert mine() == plain
    sight(engine, WARN, times=5)
    assert mine() == plain and restarts(engine) == []    # as the row says: nothing runs for it
    engine.safe.pause(eid, "paused on the page", engine.clock.t)
    assert mine()[0] == "paused"    # a paused rule is told of whenever the finding came
    engine.safe.resume(eid, "list", "", engine.clock.t)
    assert mine() == plain
    gone(engine)
    sight(engine, WARN, times=1)
    assert mine() == on    # back since: the rule's
    engine.safe.pause(eid, "paused on the page", engine.clock.t)
    engine.safe.resume(eid, "list", "", engine.clock.t)
    assert mine() == plain
    gone(engine)
    sight(engine, WARN)
    assert mine() == on
    settled(engine)
    assert len(restarts(engine)) == 1    # and it acts


def test_autorun_does_not_wait_for_triage(engine):
    engine.cases.triage_on = True
    add_entry(engine)
    sight(engine)
    settled(engine)
    assert len(restarts(engine)) == 1 and rule_case(engine)["triage"] == "queued"


def test_tap_fix_marks_the_problem_fixing_so_no_autorun_starts(engine):
    cid, code = new_case(engine)
    gate = gated(engine)
    engine.run_fix(code, engine.clock.t)
    assert wait_for(lambda: len(restarts(engine)) == 1)
    assert ("vps", KEY) in engine._fixing
    gate.set()
    assert wait_for(lambda: not engine._fixing)


# -- fix round 1 (Task 4 review) ----------------------------------------------------------------------------

OTHER = "fail [unit:app.service] app.service failed (the updates card)"


def test_cases_tick_judges_the_auto_fix_first_so_a_check_deadline_pushes_once(engine):
    """The 5 s cases loop and the 1 s engine loop race at the check deadline: the verdict still comes first."""
    add_entry(engine)
    sight(engine)
    settled(engine)
    run = runs(engine)[0]
    assert run["result"] == "checking"
    sight(engine, times=2)    # still there
    engine.instances = lambda: []
    engine.clock.t = run["deadline"] + 0.2
    engine.cases.tick(engine.clock.t)    # the cases loop first ...
    engine.tick(engine.clock.t + 0.5)    # ... the engine loop a moment later
    engine.clock.t += WAIT_S + 1
    engine.tick(engine.clock.t)
    engine.cases.tick(engine.clock.t)
    [(i, push)] = fail_pushes(engine)
    assert push[2].splitlines()[0].startswith("auto-fix failed: Restart app.service reported ok")
    assert not [c for c in engine.store.cases(limit=100) if c["kind"] == "autofix"]


def test_worked_fix_keeps_holding_until_the_slower_card_has_had_its_runs(engine):
    """The host card clears first and its run is judged worked; the updates card (every 2 m) still shows the finding
    and clears with its next run: its case closes quietly, with no push, even if the cases loop ticks between."""
    add_entry(engine)
    sight(engine, WARN, times=1)
    sight(engine, OTHER, tool="updates", times=1)
    sight(engine, WARN, times=1)
    sight(engine, OTHER, tool="updates", times=1)
    settled(engine)
    cid = rule_case(engine, "updates")["id"]
    ticks(engine, WAIT_S + 60)
    assert fail_pushes(engine) == []
    gone(engine)    # the host card's finding clears: the run worked
    [run] = runs(engine)
    every = engine.tools["updates"].every
    assert run["result"] == "worked" and run["deadline"] == engine.clock.t + min(
        CHECK_MAX_S, max(CHECK_MIN_S, 3 * every))    # the slower card's window, from the verdict
    assert engine.store.safe_hold("vps", KEY, engine.clock.t) == run["deadline"]
    engine.cases.tick(engine.clock.t)    # the 5 s cases loop runs before the updates card's next two runs
    assert fail_pushes(engine) == [] and engine.store.case(cid)["decided"] is None
    gone(engine, tool="updates")
    ticks(engine, WAIT_S)
    assert fail_pushes(engine) == [] and engine.store.case(cid)["closed"] is not None
    assert engine.store.case(cid)["decided"] == "none"


def test_worked_fix_with_no_other_card_showing_it_holds_nothing(engine):
    add_entry(engine)
    sight(engine)
    settled(engine)
    gone(engine)
    [run] = runs(engine)
    assert run["result"] == "worked" and engine.store.safe_hold("vps", KEY, engine.clock.t) is None


def test_slower_card_still_open_after_the_grace_decides_normally(engine):
    add_entry(engine)
    sight(engine, WARN, times=1)
    sight(engine, OTHER, tool="updates", times=1)
    sight(engine, WARN, times=1)
    sight(engine, OTHER, tool="updates", times=1)
    settled(engine)
    cid = rule_case(engine, "updates")["id"]
    gone(engine)
    [run] = runs(engine)
    ticks(engine)
    assert fail_pushes(engine) == []    # within the grace
    engine.clock.t = run["deadline"] + 1
    ticks(engine)
    [(i, push)] = fail_pushes(engine)    # the grace passed with the finding still open: the case decides as usual
    assert engine.notifier.extras[i]["case_id"] == cid


def test_second_entry_for_the_same_problem_does_not_run_after_the_first_failed(engine):
    add_entry(engine)
    add_entry(engine, tool="updates")
    restart_script(engine, STILL)    # the restart does not cure it
    sight(engine, WARN, times=2)    # the host card's entry runs, fails and pauses
    settled(engine)
    assert len(restarts(engine)) == 1
    sight(engine, OTHER, tool="updates", times=2)    # the updates card first sees it after that run started
    settled(engine)
    assert len(restarts(engine)) == 1 and [r["result"] for r in runs(engine)] == ["failed"]
    ticks(engine, WAIT_S)
    assert len(fail_pushes(engine)) == 2    # the failure's push, and the updates card's case on the normal path


def test_second_entry_for_the_same_problem_does_not_run_while_the_first_is_checked(engine):
    add_entry(engine)
    add_entry(engine, tool="updates")
    sight(engine, WARN, times=2)
    settled(engine)
    assert runs(engine)[0]["result"] == "checking"
    sight(engine, OTHER, tool="updates", times=2)
    settled(engine)
    assert len(restarts(engine)) == 1 and len(runs(engine)) == 1
    assert fail_pushes(engine) == []    # the check hold keeps the updates card's case from pushing meanwhile


def test_failed_warn_fix_still_pushes_when_the_finding_clears_before_the_push(engine):
    """The unit's own Restart= brings the warn back to ok at once: the auto-fix still failed, so it pushes once."""
    eid = add_entry(engine)
    restart_script(engine, STILL)
    sight(engine, WARN)
    settled(engine)
    [case] = [c for c in engine.store.cases(open_only=True, limit=100) if c["kind"] == "autofix"]
    gone(engine)    # the finding closes before the cases loop ticks
    assert engine.store.case(case["id"])["closed"] is None and engine.store.case(case["id"])["decided"] is None
    ticks(engine, WAIT_S)
    [(i, push)] = fail_pushes(engine)
    assert push[1].endswith("Auto-fix paused.") and engine.notifier.extras[i]["case_id"] == case["id"]
    assert engine.store.entry(eid)["state"] == "paused"
    assert engine.store.case(case["id"])["closed"] is not None    # pushed, and its problem is gone: it closes


def test_autofix_case_fix_earns_a_resume_offer_when_it_works(engine):
    eid = add_entry(engine)
    restart_script(engine, STILL)
    sight(engine, WARN)
    settled(engine)
    [case] = [c for c in engine.store.cases(open_only=True, limit=100) if c["kind"] == "autofix"]
    ticks(engine, WAIT_S)
    code = engine.store.case_fix_code(case["id"], engine.clock.t)["code"]
    row = engine.store.fix_code(code)
    assert (row["source"], row["finding_tool"], row["finding_key"], row["card"]) == ("card", "host", KEY, case["card"])
    restart_script(engine, "")    # the tap works this time
    tap(engine, code)
    [o] = offers(engine)
    assert o["resume"] is True and o["entry"] == eid and o["button"] == "Resume auto-fix"


def test_sighting_while_a_tapped_fix_runs_starts_no_autorun(engine):
    add_entry(engine)
    engine._fixing.add(("vps", KEY))    # what run_fix marks while a tapped fix for the problem runs
    sight(engine, WARN, times=3)
    assert restarts(engine) == [] and runs(engine) == []
    engine._fixing.clear()
    sight(engine, WARN, times=1)
    settled(engine)
    assert len(restarts(engine)) == 1 and len(runs(engine)) == 1


def test_tapped_fix_goes_ahead_during_the_worked_grace_window(engine):
    """Only a fix still running or checked is "an auto-fix is running"; a worked one holds the case, not the tap."""
    cid, code = new_case(engine)
    now = engine.clock.t
    engine.store.add_safe_run(entry_id=99, host="vps", key=KEY, started=now - 60, ended=now - 30, deadline=now + 600,
                              result="worked")
    assert engine.store.safe_hold("vps", KEY, now) == now + 600    # the case still waits ...
    assert engine.store.safe_busy("vps", KEY, now) is None
    assert engine.cases.detail(cid, now)["autofix_running"] is False    # ... but no auto-fix is at work
    assert engine.run_fix(code, now) == cid    # not BUSY
    assert wait_for(lambda: len(restarts(engine)) == 1)
    assert wait_for(lambda: not engine._fixing)


def test_rule_case_marked_by_a_failed_autofix_still_pushes_when_its_finding_clears(engine):
    eid = add_entry(engine)
    restart_script(engine, STILL)
    sight(engine)
    settled(engine)
    cid = rule_case(engine)["id"]
    assert engine.store.case(cid)["autofix"] and engine.store.case(cid)["decided"] is None
    gone(engine)    # the finding clears before the cases loop ticks
    assert engine.store.case(cid)["closed"] is None and engine.store.case(cid)["decided"] is None
    ticks(engine, WAIT_S)
    [(i, push)] = fail_pushes(engine)
    assert push[2].splitlines()[0].endswith("Auto-fix paused.") and engine.notifier.extras[i]["case_id"] == cid
    case = engine.store.case(cid)
    assert case["decided"] == "push" and case["closed"] is not None    # pushed, and its problem is gone: it closes
    assert engine.store.entry(eid)["state"] == "paused"
    ticks(engine, WAIT_S)
    assert len(fail_pushes(engine)) == 1


def test_rule_case_marked_by_a_failed_autofix_still_pushes_when_its_finding_drops_to_warn(engine):
    add_entry(engine)
    restart_script(engine, STILL)
    sight(engine)
    settled(engine)
    cid = rule_case(engine)["id"]
    sight(engine, WARN, times=1)    # the fail turns into a warn before the cases loop ticks
    assert engine.store.case(cid)["closed"] is None
    ticks(engine, WAIT_S)
    [(i, push)] = fail_pushes(engine)
    assert engine.notifier.extras[i]["case_id"] == cid and engine.store.case(cid)["decided"] == "push"


# -- fix round 2 (Task 4 re-review) -------------------------------------------------------------------------

def test_verdict_landing_just_after_the_check_deadline_judges_the_auto_fix_first(engine):
    """The triage thread's verdict arrives 0.2 s after the check deadline, before either loop judged the run."""
    from hkcore.triage import Verdict
    add_entry(engine)
    sight(engine)
    settled(engine)
    run = runs(engine)[0]
    assert run["result"] == "checking"
    sight(engine, times=2)    # still there
    cid = rule_case(engine)["id"]
    engine.store.update_case(cid, triage="running")    # its triage is late
    engine.instances = lambda: []
    engine.clock.t = run["deadline"] + 0.2
    engine.cases.verdict(cid, Verdict(["app is stuck"]), None, engine.clock.t)
    engine.tick(engine.clock.t + 0.5)
    engine.clock.t += WAIT_S + 1
    engine.tick(engine.clock.t)
    engine.cases.tick(engine.clock.t)
    [(i, push)] = fail_pushes(engine)
    assert push[2].splitlines()[0].startswith("auto-fix failed: Restart app.service reported ok")


def test_came_back_inside_the_worked_grace_pushes_once(engine):
    """Two cards show it; the fix works (grace = the updates card's window); the problem comes back on the host
    card inside the grace: one push, with the came-back text, and no second run."""
    add_entry(engine)
    sight(engine, APP, times=1)
    sight(engine, OTHER, tool="updates", times=1)
    sight(engine, APP, times=1)
    sight(engine, OTHER, tool="updates", times=1)
    settled(engine)
    gone(engine)    # worked; the grace runs from now
    gone(engine, tool="updates")
    [run] = runs(engine)
    assert run["result"] == "worked" and run["deadline"] > engine.clock.t + 600
    ticks(engine, 600)
    sight(engine, APP, times=2)    # back, 10 min after the fix, inside the grace
    ticks(engine, WAIT_S + 1)
    [(i, push)] = fail_pushes(engine)
    assert push[2].splitlines()[0] == ("app.service failed again, 16 min after Restart app.service ran automatically. "
                                       "Auto-fix paused.")
    ticks(engine, run["deadline"] - engine.clock.t + 1)
    sight(engine, APP, times=1)
    ticks(engine, WAIT_S + 1)
    assert len(fail_pushes(engine)) == 1 and len(restarts(engine)) == 1


def test_marked_case_dropped_to_warn_closes_after_its_push_so_a_later_fail_pushes(engine):
    add_entry(engine)
    restart_script(engine, STILL)
    sight(engine)
    settled(engine)
    cid = rule_case(engine)["id"]
    sight(engine, WARN, times=1)    # drops to warn before the cases loop ticks
    ticks(engine, WAIT_S)
    assert len(fail_pushes(engine)) == 1 and engine.store.case(cid)["closed"] is not None
    assert engine.store.case(cid)["close_reason"] == "pushed; no longer fail"    # the finding is still open at warn
    sight(engine, APP, times=3)    # fail again, long after
    ticks(engine, WAIT_S)
    ticks(engine, WAIT_S)
    assert len(fail_pushes(engine)) == 2


def test_push_for_a_failure_whose_problem_already_cleared_carries_no_fix_button(engine):
    add_entry(engine)
    restart_script(engine, STILL)
    sight(engine)
    settled(engine)
    cid = rule_case(engine)["id"]
    gone(engine)
    ticks(engine, WAIT_S)
    [(i, push)] = fail_pushes(engine)
    assert not engine.notifier.extras[i].get("actions")
    assert engine.store.case_fix_code(cid, engine.clock.t) is None
    assert engine.store.case(cid)["close_reason"] == "pushed; the problem cleared"


# -- fix round 3 --------------------------------------------------------------------------------------------

def test_came_back_is_checked_for_every_entry_before_the_ran_today_skip(engine):
    """B (lower id, paused then resumed) and A (the one that ran) both cover the card and key: A's came-back check
    still runs when B comes first, so the push has the came-back text and A pauses."""
    from test_hk_engine import button
    both = WARN_BUTTON + button("app2.service")
    b = add_entry(engine, args={"unit": "app2.service"}, state="paused")
    a = add_entry(engine)
    sight(engine)    # only A's button
    settled(engine)
    gone(engine)
    assert [r["result"] for r in runs(engine)] == ["worked"]
    engine.store.update_entry(b, state="active", resumed_at=engine.clock.t)
    ticks(engine, 600)
    sight(engine, APP, extra=both, times=2)    # back 10 min later, both buttons
    ticks(engine, WAIT_S + 1)
    [(i, push)] = fail_pushes(engine)
    assert push[2].splitlines()[0] == ("app.service failed again, 13 min after Restart app.service ran automatically. "
                                       "Auto-fix paused.")
    assert engine.store.entry(a)["state"] == "paused" and engine.store.entry(b)["state"] == "active"
    assert len(restarts(engine)) == 1    # B did not run either


# -- Task 5: the digest, R16, and closing ---------------------------------------------------------------------

def test_safe_digest_parts_only_counts_runs_since_the_last_digest(engine):
    before = engine.clock.t    # 08:00 UTC
    first_run(engine)    # vps: first seen 08:01, the run starts 08:02, then it clears
    add_entry(engine, host="web1")
    sight(engine, host="web1")    # web1: first seen 08:05, the run starts 08:06
    settled(engine)
    gone(engine, host="web1")
    vps, web1 = runs(engine)
    assert (vps["result"], web1["result"]) == ("worked", "worked")
    parts = engine.safe.digest_parts(before, engine.clock.t)
    assert parts == {"autofix_lines": ["web1: Restart app.service at 08:06 (app.service failed at 08:05)",
                                       "vps: Restart app.service at 08:02 (app.service failed at 08:01)"],
                     "paused_lines": [], "autofixed_findings": [web1["finding_id"], vps["finding_id"]]}
    later = engine.safe.digest_parts(engine.clock.t + 60, engine.clock.t + 86400)    # the next digest: listed once
    assert later == {"autofix_lines": [], "paused_lines": [], "autofixed_findings": []}
    restart_script(engine, STILL)    # a run that failed is never "fixed automatically"
    ticks(engine, AGAIN_S)
    since = engine.clock.t
    sight(engine)
    settled(engine)
    ticks(engine)
    assert runs(engine)[-1]["result"] == "failed"
    assert engine.safe.digest_parts(since, engine.clock.t)["autofix_lines"] == []


def test_the_digest_leaves_out_a_run_whose_finding_was_thinned(engine):
    first_run(engine)
    drop_findings(engine)
    assert engine.safe.digest_parts(engine.clock.t - DAY_S, engine.clock.t)["autofix_lines"] == []


def test_digest_lists_every_paused_entry_until_resumed(engine):
    eid = add_entry(engine)
    restart_script(engine, STILL)
    sight(engine)    # the run starts 08:02 and fails
    settled(engine)
    ticks(engine)
    assert engine.store.entry(eid)["state"] == "paused"
    line = ("vps: Restart app.service: paused since Nov 01 08:02 (auto-fix failed: Restart app.service "
            "(app.service is failed after restart))")
    for day in (0, 1, 7):    # every digest, however long ago it paused
        t = engine.clock.t + day * 86400
        assert engine.safe.digest_parts(t - 86400, t)["paused_lines"] == [line]
    engine.safe.resume(eid, "case", "", engine.clock.t)
    assert engine.safe.digest_parts(engine.clock.t - 86400, engine.clock.t)["paused_lines"] == []
    engine.safe.pause(eid, "paused from the list", engine.clock.t)
    at = datetime.datetime.fromtimestamp(engine.clock.t, datetime.timezone.utc).strftime("%b %d %H:%M")
    assert engine.safe.digest_parts(engine.clock.t - 86400, engine.clock.t)["paused_lines"] == [
        "vps: Restart app.service: paused since %s (paused from the list)" % at]
    engine.safe.remove(eid, engine.clock.t)
    assert engine.safe.digest_parts(engine.clock.t - 86400, engine.clock.t)["paused_lines"] == []


def test_a_different_button_for_the_same_finding_is_not_a_comeback(engine):
    """R40: A ran and worked; the problem is back within the day, and that run shows only B's button (a different
    fix for the same host, card and key). That is a different rule: no came-back, no push, A stays active, and the
    finding takes the normal path; B does not run on the episode either (A's fix already ran today)."""
    only_b = button("app2.service")
    b = add_entry(engine, args={"unit": "app2.service"}, state="paused")
    a = add_entry(engine)
    sight(engine)    # only A's button
    settled(engine)
    gone(engine)
    assert [r["result"] for r in runs(engine)] == ["worked"]
    engine.store.update_entry(b, state="active", resumed_at=engine.clock.t)
    ticks(engine, 600)
    sight(engine, APP, extra=only_b, times=2)    # back 10 min later, only B's button
    ticks(engine, WAIT_S + 1)
    assert not [p for _, p in fail_pushes(engine) if "Auto-fix paused" in p[2] or "automatically" in p[2]]
    assert engine.store.entry(a)["state"] == "active" and engine.store.entry(b)["state"] == "active"
    assert len(restarts(engine)) == 1 and [r["result"] for r in runs(engine)] == ["worked"]


def test_another_step_of_the_same_retry_tool_is_a_different_rule(tmp_path):
    """R40, the probe: an Updates entry approved for steps ["apt"] ran and worked; the next night a different step
    fails and the card's Retry button is for steps ["pacman"]. No push, the entry stays active, nothing runs."""
    from hkcore.toolspec import canonical_args

    def btn(steps):
        return ('```action\n{"label": "Retry", "tool": "update-retry", "args": {"unit": "update.service", '
                '"steps": %s}, "for": "update:update.service"}\n```\n' % json.dumps(steps))

    toml = ('title = "Retry"\nchanges = true\nauto = true\nhost = "any"\n'
            'label = "Retry the failed update steps ({unit})"\n'
            '[params]\nunit = { type = "text" }\nsteps = { type = "text", default = "" }\n')
    folder = tmp_path / "tools"
    make_tools(folder)
    make_tool(folder, "update-retry", toml, RUN)
    e = make_engine(tmp_path, tools=load_tools(folder, [h.name for h in HOSTS]))
    try:
        eid = e.store.add_entry(host="vps", tool="updates", key="update:update.service", fix_tool="update-retry",
                                fix_args=canonical_args({"unit": "update.service", "steps": '["apt"]'}),
                                card="Updates", finding_text="daily update failed at apt", label="Retry",
                                approved_at=e.clock.t, approved_via="push", approved_device="", state="active")
        sight(e, "warn [update:update.service] daily update failed at apt", tool="updates", extra=btn('["apt"]'))
        settled(e)
        gone(e, tool="updates")
        assert [r["result"] for r in runs(e)] == ["worked"]
        e.clock.t = runs(e)[0]["started"] + 23 * 3600    # the next night
        sight(e, "warn [update:update.service] daily update failed at pacman", tool="updates",
              extra=btn('["pacman"]'))
        ticks(e, WAIT_S + 1)
        assert fail_pushes(e) == [] and e.store.entry(eid)["state"] == "active"
        assert [r["result"] for r in runs(e)] == ["worked"]
    finally:
        e.close()
        e.store.close()


def test_close_waits_for_the_auto_fix_threads(engine):
    """Engine.close() returns only once each auto-fix thread has reported, so the store can close after it."""
    add_entry(engine)
    gate = gated(engine)
    sight(engine)
    assert wait_for(lambda: len(restarts(engine)) == 1)
    threading.Timer(0.05, gate.set).start()
    engine.close()
    assert runs(engine)[0]["result"] == "checking"
    assert not [t for t in threading.enumerate() if t.name in ("hk-autofix", "hk-fix")]


def test_came_back_with_no_buttons_in_the_run_still_pushes_and_pauses(engine):
    """R17: the comeback's run shows no button at all; it is still a comeback: one came-back push, and the entry
    pauses."""
    eid = first_run(engine)
    ticks(engine, 600)
    sight(engine, APP, extra="", times=2)    # back 10 min later, no buttons
    ticks(engine, WAIT_S + 1)
    [(i, push)] = fail_pushes(engine)
    assert push[2].splitlines()[0] == ("app.service failed again, 13 min after Restart app.service ran automatically. "
                                       "Auto-fix paused.")
    assert engine.store.entry(eid)["state"] == "paused" and runs(engine)[-1]["result"] == "came back"
    assert len(restarts(engine)) == 1


def test_a_button_that_only_reads_counts_as_none_for_the_safe_list(engine, tmp_path):
    """A unit's Log beside no Restart (the site's no-restart list took it): the comeback is still one, as with no button."""
    make_tool(tmp_path / "tools", "journal", 'title = "Journal"\nhost = "any"\n[params]\nunit = { type = "text" }\n', RUN)
    engine.tools.update(load_tools(tmp_path / "tools", [h.name for h in HOSTS]))
    log = '```action\n{"label": "Log", "tool": "journal", "args": {"unit": "app.service"}, "for": "unit:app.service"}\n```\n'
    eid = first_run(engine)
    ticks(engine, 600)
    sight(engine, APP, extra=log, times=2)
    ticks(engine, WAIT_S + 1)
    assert len(fail_pushes(engine)) == 1
    assert engine.store.entry(eid)["state"] == "paused" and runs(engine)[-1]["result"] == "came back"
    open_now = engine.store.cases(open_only=True, limit=10)
    assert open_now and all(engine.cases.detail(c["id"], engine.clock.t)["fix"] is None for c in open_now)    # the Log is none


def digest_body(e, since, now):
    """The digest text as the daemon builds it for [since, now]: the cleared findings and the safe list's parts."""
    from hkcore.notify import digest_text
    from test_hk_notify import EXTRAS, PAGE, STATUS
    parts = e.safe.digest_parts(since, now)
    return digest_text(dict(STATUS, findings=[]), {}, 0, PAGE, cleared=e.store.closed_findings(since),
                       extras=dict(EXTRAS, **parts))[1]


FIXED_LINE = "vps: Restart app.service at 08:02 (app.service failed at 08:01)"


def test_finding_closing_while_the_tool_runs_is_fixed_in_the_digest_of_its_verdict(engine):
    """A long tool: the finding clears while it still runs. A digest in between lists it as cleared (the verdict is
    not in); the run is judged worked as the tool ends, and the next digest lists it as fixed, once."""
    add_entry(engine)
    gate = gated(engine)
    before = engine.clock.t
    sight(engine)
    assert wait_for(lambda: len(restarts(engine)) == 1)
    gone(engine)    # the card stops seeing it: the finding closes while the run is 'running'
    run = runs(engine)[0]
    assert engine.store.finding(run["finding_id"])["closed"] is not None and run["result"] == "running"
    d1 = engine.clock.t
    body = digest_body(engine, before, d1)
    assert "Fixed automatically:" not in body and "Cleared since the last digest:" in body
    engine.clock.t += 30
    gate.set()
    settled(engine)
    run = runs(engine)[0]
    assert run["result"] == "worked" and run["ended"] is not None    # at once: no wait for the check deadline
    assert run["judged"] == engine.clock.t
    body = digest_body(engine, d1 + 1, engine.clock.t + 86400)    # the next digest
    assert FIXED_LINE in body.splitlines() and "Cleared since the last digest:" not in body
    t = engine.clock.t + 86401
    assert engine.safe.digest_parts(t, t + 86400)["autofix_lines"] == []    # listed once
    ticks(engine, CHECK_MAX_S + 60)
    assert runs(engine)[0]["result"] == "worked" and len(fail_pushes(engine)) == 0


def test_restart_while_the_fix_runs_after_its_finding_closed_is_fixed_in_a_later_digest(tmp_path):
    """The finding closes while the tool runs; housekeepd stops before the tool reports (the run becomes `checking`
    with no end); a digest goes out; the run is judged worked at its deadline. The digest lists the finding as
    cleared, the next one as fixed."""
    from hkcore.engine import Engine
    from test_hk_engine import Clock, FakeNotifier, FakeRunner
    folder = tmp_path / "tools"
    make_tools(folder)
    make_tool(folder, "unit-restart", LABELLED_RESTART, RUN)
    first = make_engine(tmp_path, tools=load_tools(folder, [h.name for h in HOSTS]))
    prev = first.clock.t - 3600
    add_entry(first)
    gate = gated(first)
    sight(first)
    assert wait_for(lambda: len(restarts(first)) == 1)
    gone(first)
    assert runs(first)[0]["result"] == "running"
    first.begin_stop()
    gate.set()
    assert wait_for(lambda: not [t for t in threading.enumerate() if t.name == "hk-autofix"])
    clock = Clock(first.clock.t + 60)
    second = Engine(first.store, first.config, HOSTS, load_tools(folder, [h.name for h in HOSTS]),
                    runner=FakeRunner(clock), notifier=FakeNotifier(), clock=clock)
    try:
        assert runs(second)[0]["result"] == "checking" and runs(second)[0]["ended"] is None
        clock.t += 600
        d1 = clock.t
        body = digest_body(second, prev, d1)
        assert "Fixed automatically:" not in body and "Cleared since the last digest:" in body
        ticks(second, CHECK_MAX_S)
        assert runs(second)[0]["result"] == "worked"
        body = digest_body(second, d1, clock.t + 86400)
        assert FIXED_LINE in body.splitlines()
    finally:
        second.close()
        first.close()
        first.store.close()


def test_a_run_the_restart_cut_off_is_fixed_without_words_when_its_finding_clears_after(tmp_path):
    """The tool never reported (housekeepd stopped under it): its `reason` is only "judged by the finding after a
    restart", so nothing says it was not confirmed. The finding clears after the restart: the timeline, the digest
    line, `hk safe` and the page (`last_run.reason`) carry no "not confirmed" words."""
    from hkcore.engine import Engine
    from test_hk_engine import Clock, FakeNotifier, FakeRunner
    folder = tmp_path / "tools"
    make_tools(folder)
    make_tool(folder, "unit-restart", LABELLED_RESTART, RUN)
    first = make_engine(tmp_path, tools=load_tools(folder, [h.name for h in HOSTS]))
    before = first.clock.t
    add_entry(first)
    gate = gated(first)
    sight(first)
    assert wait_for(lambda: len(restarts(first)) == 1)
    first.begin_stop()
    gate.set()
    assert wait_for(lambda: not [t for t in threading.enumerate() if t.name == "hk-autofix"])
    clock = Clock(first.clock.t + 60)
    second = Engine(first.store, first.config, HOSTS, load_tools(folder, [h.name for h in HOSTS]),
                    runner=FakeRunner(clock), notifier=FakeNotifier(), clock=clock)
    try:
        run = runs(second)[0]
        assert (run["result"], run["ended"], run["reason"]) == ("checking", None, AFTER_RESTART)
        assert second.safe.entries()[0]["last_run"]["reason"] == ""    # `hk safe` and the page: none either
        gone(second)
        run = runs(second)[0]
        assert (run["result"], run["ended"], run["reason"]) == ("worked", None, AFTER_RESTART)
        assert second.safe.entries()[0]["last_run"]["reason"] == ""
        assert timeline(second, run)[-1] == "auto-fix worked: the finding cleared"
        assert second.safe.digest_parts(before, clock.t + 60)["autofix_lines"] == [FIXED_LINE]
    finally:
        second.close()
        first.close()
        first.store.close()


def test_host_down_after_the_finding_closed_leaves_it_cleared_and_not_fixed(engine):
    """The finding clears while the tool runs, then the tool reports the host unreachable: no run, no fixed line;
    the finding is in the digest's cleared lines."""
    add_entry(engine)
    gate = gated(engine)
    before = engine.clock.t
    sight(engine)
    assert wait_for(lambda: len(restarts(engine)) == 1)
    gone(engine)
    engine.runner.script[("unit-restart", "vps")] = result("unit-restart", "vps", engine.clock.t, exit=None,
                                                           unreachable=True, reason="unreachable: no route")
    gate.set()
    settled(engine)
    assert [r["result"] for r in runs(engine)] == ["host down"]
    body = digest_body(engine, before, engine.clock.t + 60)
    assert "Fixed automatically:" not in body and "Cleared since the last digest:" in body
    assert any(l.startswith("fail vps: app.service failed") or l.startswith("warn vps: app.service failed") for l in body.splitlines())


NOT_CONFIRMED = [("```status\nnote [retry] app.service is running now, so nothing was started\n```\n",
                  "app.service is running now, so nothing was started"),
                 ("```status\nnote [restart] app.service is still restarting\n```\n",
                  "app.service is still restarting")]


def timeline(e, run):
    return [ln["text"] for ln in e.store.lines(run["case_id"]) if ln["kind"] == "auto-fix"]


@pytest.mark.parametrize("output, words", NOT_CONFIRMED)
def test_a_fix_the_tool_could_not_confirm_is_fixed_in_the_digest_with_its_words(engine, output, words):
    """R6 (b): the tool answered with a note ("nothing was started", "still restarting") and the finding cleared inside
    the check window. The run is judged worked by its finding, so the digest lists it under "Fixed automatically" and
    the case's timeline says it worked, each with the tool's own words, so a no-op reads as one (the safe list and the
    page show the same reason). Nothing else changes: no push, the entry stays active."""
    add_entry(engine)
    restart_script(engine, output)
    before = engine.clock.t
    sight(engine)
    settled(engine)
    assert runs(engine)[0]["result"] == "checking"
    assert engine.safe.entries()[0]["last_run"]["reason"] == "not confirmed: %s" % words    # `hk safe` and the page
    gone(engine)
    run = runs(engine)[0]
    assert run["result"] == "worked" and run["reason"] == words
    assert engine.safe.entries()[0]["last_run"]["reason"] == "not confirmed: %s" % words
    line = FIXED_LINE + " (not confirmed: %s)" % words
    assert engine.safe.digest_parts(before, engine.clock.t + 60)["autofix_lines"] == [line]
    body = digest_body(engine, before, engine.clock.t + 60)
    assert line in body.splitlines() and "Cleared since the last digest:" not in body
    assert timeline(engine, run)[-1] == "auto-fix worked: the finding cleared (not confirmed: %s)" % words
    assert engine.store.entry(run["entry_id"])["state"] == "active" and fail_pushes(engine) == []


@pytest.mark.parametrize("output, words", NOT_CONFIRMED)
def test_a_not_confirmed_fix_that_ends_after_its_finding_cleared_is_fixed_with_its_words(engine, output, words):
    """The same when the finding clears while the tool still runs: judged worked as the tool ends, with its words. The
    case closed with its finding, so it is opened again by hand: a timeline takes a line only while its case is open
    (a security case a clearing leaves open is one)."""
    add_entry(engine)
    gate = gated(engine)
    restart_script(engine, output)
    before = engine.clock.t
    sight(engine)
    assert wait_for(lambda: len(restarts(engine)) == 1)
    gone(engine)
    engine.store.update_case(runs(engine)[0]["case_id"], closed=None)
    gate.set()
    settled(engine)
    run = runs(engine)[0]
    assert run["result"] == "worked" and run["reason"] == words
    assert engine.safe.entries()[0]["last_run"]["reason"] == "not confirmed: %s" % words
    line = FIXED_LINE + " (not confirmed: %s)" % words
    assert engine.safe.digest_parts(before, engine.clock.t + 60)["autofix_lines"] == [line]
    assert timeline(engine, run)[-1] == "auto-fix worked: the finding cleared (not confirmed: %s)" % words


def test_a_plain_worked_fix_has_no_words_added(engine):
    """A tool that said ok has no `reason`: its digest line and its timeline are as they were. (A run the restart cut
    off never reported either: its line stays FIXED_LINE in the restart test above.)"""
    first_run(engine)
    run = runs(engine)[0]
    assert run["reason"] == "" and run["ended"] is not None
    assert engine.safe.digest_parts(0, engine.clock.t + 60)["autofix_lines"] == [FIXED_LINE]
    assert timeline(engine, run)[-1] == "auto-fix worked: the finding cleared"
    assert engine.safe.entries()[0]["last_run"]["reason"] == ""    # nor do `hk safe` and the page


def test_the_cases_timeline_says_what_ran_by_itself(engine):
    add_entry(engine)
    sight(engine)
    settled(engine)
    engine.set_tool_off("host", "noisy", "cli", engine.clock.t)
    assert timeline(engine, runs(engine)[0]) == [
        "auto-fix started: Restart app.service", "auto-fix ran: Restart app.service; the finding decides",
        "auto-fix not checked: its card was turned off"]


def test_a_run_is_fixed_in_the_digest_window_of_its_verdict_time(engine):
    """A worked run is listed by `judged`, the time its verdict was made, within [since, now]."""
    first_run(engine)
    judged = runs(engine)[0]["judged"]
    assert judged is not None
    for since, now, listed in ((judged, judged, 1), (judged + 1, judged + 100, 0), (0, judged - 1, 0)):
        assert len(engine.safe.digest_parts(since, now)["autofix_lines"]) == listed


def test_start_worker_never_shows_close_an_unstarted_thread(engine, monkeypatch):
    """start_worker starts the thread under the set's lock: close() can't join a thread that was never started
    (RuntimeError), and a thread that finished can't be left in the set."""
    seen = []
    start = threading.Thread.start

    def checked(self):
        if self.name == "hk-probe":
            seen.append(self in engine._workers or not engine._workers_lock.locked())    # visible and unlocked: bad
        start(self)

    monkeypatch.setattr(threading.Thread, "start", checked)
    done = threading.Event()
    engine.start_worker(done.set, (), "hk-probe")
    engine.close()    # waits for it, never joins it unstarted
    assert done.is_set() and seen == [False] and not engine._workers


def test_entry_whose_fix_tool_is_off_pushes_and_pauses(engine):
    eid = add_entry(engine)
    engine.set_tool_off("unit-restart", "vendor's restart is bad", "cli", engine.clock.t)
    assert engine.safe.cant_run(engine.store.entry(eid)) == "the tool unit-restart is off: vendor's restart is bad"
    sight(engine, WARN)
    assert restarts(engine) == []
    assert engine.store.entry(eid)["state"] == "paused"
    assert runs(engine)[0]["result"] == "could not run"
    ticks(engine, WAIT_S)
    [(_, push)] = fail_pushes(engine)
    assert push[1].startswith("vps: auto-fix can't run: Restart app.service (the tool unit-restart is off: ")
    assert push[1].endswith("). Auto-fix paused.")


# -- a tool turned off: no dead button, no false cure, no lost security item --------------------------------------

def test_a_card_button_for_an_off_tool_is_not_offered_and_the_models_fix_is(engine):
    make_tool(engine.config.tools_dirs[0], "my-restart",
              'title = "M"\nchanges = true\nhost = "any"\nlabel = "My restart"\n', "#!/bin/sh\necho hi\n")
    assert engine.reload_tools()["ok"] is True
    engine.set_tool_off("unit-restart", "x", "cli", engine.clock.t, replaced_by="my-restart")
    cid, code = new_case(engine, fix={"tool": "my-restart", "host": "vps", "args": {}})
    assert engine.store.fix_code(code)["tool"] == "my-restart"    # not shadowed by the card's dead button
    assert [f["actions"] for f in engine.status(engine.clock.t)["findings"]] == [[]]
    ticks(engine, WAIT_S)
    pushes = [engine.notifier.extras[i].get("actions") for i, c in enumerate(engine.notifier.calls) if c[0] == "fail"]
    assert pushes and all("Restart app.service" not in json.dumps(a) for a in pushes)
    tap(engine, code)


def test_the_safe_lists_cant_run_push_has_no_button_of_the_off_tool(engine):
    add_entry(engine)
    engine.set_tool_off("unit-restart", "bad", "cli", engine.clock.t)
    sight(engine, WARN)
    ticks(engine, WAIT_S)
    pushes = [(c, engine.notifier.extras[i].get("actions")) for i, c in enumerate(engine.notifier.calls)]
    assert any("auto-fix can't run" in c[1] for c, _ in pushes)    # it still pushes and pauses
    assert all("Restart app.service" not in json.dumps(a) for _, a in pushes)


def test_turning_a_tool_off_never_reads_as_the_problem_fixed(engine):
    cid, _ = new_case(engine)
    engine.set_tool_off("host", "noisy", "cli", engine.clock.t)
    case = engine.store.case(cid)
    assert case["closed"] is not None and case["close_reason"] == "its tool is off: noisy"
    lines = [l["text"] for l in engine.store.lines(cid, 0)]
    assert "the finding cleared" not in lines and "closed" in [l["kind"] for l in engine.store.lines(cid, 0)]
    from hkcore import notify
    _, body = notify.digest_text(engine.status(engine.clock.t), {}, 0, "https://page/",
                                 cleared=engine.store.closed_findings(0))
    assert "Cleared since" not in body and "app.service failed" not in body.replace("Off: host", "")
    assert "Off: host: noisy" in body


def test_an_auto_fix_being_checked_does_not_count_as_worked_when_its_card_goes_off(engine):
    eid = add_entry(engine)
    sight(engine, WARN)
    assert wait_for(lambda: runs(engine) and runs(engine)[0]["result"] == "checking")
    engine.set_tool_off("host", "noisy", "cli", engine.clock.t)
    assert runs(engine)[0]["result"] == "unchecked" and engine.store.entry(eid)["state"] == "active"
    assert engine.safe.digest_parts(0, engine.clock.t + 1)["autofix_lines"] == []


# -- a tool turned off ------------------------------------------------------------------------------------------------

def test_a_run_ended_unchecked_still_counts_as_run_today_when_its_card_comes_back(engine):
    eid = add_entry(engine)
    sight(engine, WARN)
    assert wait_for(lambda: runs(engine) and runs(engine)[0]["result"] == "checking")
    engine.set_tool_off("host", "noisy", "cli", engine.clock.t)
    assert runs(engine)[0]["result"] == "unchecked"
    engine.set_tool_on("host", engine.clock.t)
    engine.clock.t += 600
    sight(engine, WARN)
    ticks(engine, WAIT_S + 1)
    assert len(restarts(engine)) == 1    # at most once a day
    assert [r["result"] for r in runs(engine)] == ["unchecked", "came back"]
    assert engine.store.entry(eid)["state"] == "paused"
    assert len(fail_pushes(engine)) == 1


def test_a_swap_pauses_the_entries_of_its_own_card_alone(engine):
    mine, other = add_entry(engine, tool="updates"), add_entry(engine, tool="host")
    engine.set_tool_off("updates", "replaced by mine", "page", engine.clock.t, replaced_by="mine")
    assert [engine.store.entry(i)["state"] for i in (mine, other)] == ["paused", "active"]


def test_an_auto_fix_still_running_when_its_card_goes_off_does_not_end_worked(engine):
    from hkcore import notify
    eid = add_entry(engine)
    gate = threading.Event()
    engine.runner.gate = gate
    engine.runner.ungated = set(engine.tools) - {"unit-restart"}
    sight(engine, WARN)
    assert wait_for(lambda: runs(engine) and runs(engine)[0]["result"] == "running")
    engine.set_tool_off("host", "noisy", "cli", engine.clock.t)
    gate.set()
    assert wait_for(lambda: runs(engine)[0]["result"] != "running")
    assert runs(engine)[0]["result"] == "unchecked" and engine.store.entry(eid)["state"] == "active"
    assert engine.safe.digest_parts(0, engine.clock.t + 1)["autofix_lines"] == []
    assert runs(engine)[0]["reason"] == "its card was turned off"
    _, body = notify.digest_text(engine.status(engine.clock.t), {}, 0, "https://page/",
                                 cleared=engine.store.closed_findings(0),
                                 extras=engine.safe.digest_parts(0, engine.clock.t + 1))
    assert "Fixed automatically" not in body


def test_a_run_that_never_reported_and_whose_card_went_off_is_judged_unchecked(engine):
    add_entry(engine)
    sight(engine, WARN)
    assert wait_for(lambda: runs(engine) and runs(engine)[0]["result"] == "checking")
    run = runs(engine)[0]
    engine.store.update_safe_run(run["id"], result="running", ended=None, deadline=engine.clock.t + 1)
    row = engine.store.finding(run["finding_id"])
    engine.store.close_finding(row["id"], engine.clock.t, off="noisy")    # closed with the safe list not told
    engine.clock.t += 5
    engine.safe.tick(engine.clock.t)
    assert runs(engine)[0]["result"] == "unchecked"


def test_an_undecided_auto_fix_case_whose_card_goes_off_closes_as_off_not_cleared(engine):
    add_entry(engine)
    engine.set_tool_off("unit-restart", "bad", "cli", engine.clock.t)
    sight(engine, APP)    # can't run: the case waits out WAIT_S, undecided
    [case] = engine.store.cases(open_only=True, limit=10)
    assert case["decided"] is None
    engine.set_tool_off("host", "noisy", "cli", engine.clock.t)
    ticks(engine, WAIT_S + 1)
    case = engine.store.case(case["id"])
    assert case["closed"] is not None and case["close_reason"] == "pushed; its tool is off: noisy"
    assert len(fail_pushes(engine)) == 1    # the failure still pushes


def test_the_digest_reads_why_a_finding_closed_not_whether_its_tool_is_off_now(engine):
    from hkcore import notify

    def body():
        return notify.digest_text(engine.status(engine.clock.t), {}, 0, "https://page/",
                                  cleared=engine.store.closed_findings(0))[1]
    new_case(engine)
    engine.set_tool_off("host", "noisy", "cli", engine.clock.t)    # closes it: nothing cured
    engine.set_tool_on("host", engine.clock.t)
    engine.clock.t += 60
    sight(engine, APP)    # a new finding, open again
    text = body()
    assert "Cleared since" not in text and "fail vps: app.service failed" in text    # open, and not also Cleared
    gone(engine)    # a real cure of the new one
    engine.set_tool_off("host", "noisy again", "cli", engine.clock.t)
    text = body()
    assert "Cleared since the last digest:" in text and "lasted" in text    # the cure stays, whatever the tool is now

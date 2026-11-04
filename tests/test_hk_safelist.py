"""hkcore.safelist: offers after a fix works, one-tap approval, and entries (the engine's SafeList)."""
import dataclasses

import pytest

from hk_testlib import make_tool
from hkcore.store import SAFE_RUNS_KEEP_S, Store
from hkcore.toolspec import load_tools
from test_hk_engine import (APP, HOSTS, LABELLED_RESTART, PAGE, RUN, button, feed, make_engine, make_tools, result,
                            wait_for)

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


def test_offer_words_use_the_tool_label_and_the_findings_current_text(engine):
    # the case's card title is "vps" (the per-host card), the words say "host card"; the finding's text changed
    cid, code = new_case(engine)
    assert engine.store.case(cid)["card"] == "vps"
    feed(engine, "host", "vps", ["fail [unit:app.service] app.service failed (exit 3)"], extra=button("app.service"))
    tap(engine, code)
    [o] = offers(engine)
    assert o["words"] == ("From now on, on vps: when the host card finds `app.service failed (exit 3)`, "
                          "Restart app.service, at most once a day.")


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


def test_button_for_another_host_gets_no_offer(engine):
    other = ('```action\n{"label": "Restart it", "tool": "unit-restart", '
             '"args": {"unit": "app.service", "host": "web1"}, "for": "unit:app.service"}\n```\n')
    cid, code = new_case(engine, extra=other)
    row = engine.store.fix_code(code)
    assert (row["host"], row["source"], row["finding_key"]) == ("web1", "card", "unit:app.service")
    engine.runner.script[("unit-restart", "web1")] = ""
    n = len(fixresults(engine))
    engine.run_fix(code, engine.clock.t)
    assert wait_for(lambda: len(fixresults(engine)) > n)
    assert engine.notifier.extras[fixresults(engine)[-1]]["actions"] is None and offers(engine) == []


def test_no_offer_while_an_active_entry_has_the_rule(engine):
    cid, code = new_case(engine)
    tap(engine, code)
    engine.safe.approve(code=offers(engine)[0]["code"], via="push", device="", now=engine.clock.t)
    clear(engine)
    cid2, code2 = new_case(engine)
    actions, _ = tap(engine, code2)
    assert actions is None and offers(engine) == []
    safe = engine.cases.detail(cid2, engine.clock.t)["safe"]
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
    assert engine.safe.entries(engine.clock.t) == [e]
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
    assert engine.safe.entries(engine.clock.t) == []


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
    assert engine.safe.entries(engine.clock.t)[0]["runs"] == 1
    assert engine.safe.entries(engine.clock.t)[0]["last_run"]["result"] == "worked"
    assert engine.safe.remove(e["id"], engine.clock.t) is None
    assert engine.safe.entries(engine.clock.t) == [] and engine.store.safe_runs() == []
    for verb in (lambda i: engine.safe.pause(i, "x", engine.clock.t), lambda i: engine.safe.remove(i, engine.clock.t),
                 lambda i: engine.safe.resume(i, "hk", "", engine.clock.t)):
        with pytest.raises(LookupError):
            verb(e["id"])


def test_cant_run_says_why_the_next_run_could_not_start(engine):
    cid, code = new_case(engine)
    tap(engine, code)
    e = engine.safe.approve(code=offers(engine)[0]["code"], via="push", device="", now=engine.clock.t)
    tool = engine.tools.pop("unit-restart")
    assert "not installed" in engine.safe.entries(engine.clock.t)[0]["cant_run"]
    engine.tools["unit-restart"] = dataclasses.replace(tool, auto=False)
    assert "auto" in engine.safe.entries(engine.clock.t)[0]["cant_run"]
    engine.tools["unit-restart"] = dataclasses.replace(tool, error="bad toml")
    assert "broken" in engine.safe.entries(engine.clock.t)[0]["cant_run"]
    engine.tools["unit-restart"] = tool
    assert engine.safe.entry_json(engine.store.entry(e["id"]), engine.clock.t)["cant_run"] is None


# -- the home page's run, for a finding ----------------------------------------------------------------------

WARN = "warn [unit:app.service] app.service failed"
FOR = {"tool": "host", "host": "vps", "key": "unit:app.service"}


def test_home_run_with_for_matching_the_button_offers(engine):
    feed(engine, "host", "vps", [WARN], extra=button("app.service"))
    r, o = engine.run_from_finding("unit-restart", "VPS", {"unit": "app.service"}, False, None, FOR)
    assert r.exit == 0 and o is not None
    assert (o["run"], o["case"], o["words"]) == (r.run_id, None, WORDS)
    assert "code" in o
    assert [c[:3] for c in engine.runner.calls if c[0] == "unit-restart"] == [("unit-restart", "vps",
                                                                               {"unit": "app.service"})]


def test_home_run_with_for_not_matching_the_button_gets_no_offer(engine):
    feed(engine, "host", "vps", [WARN], extra=button("app.service"))
    r, o = engine.run_from_finding("unit-restart", "vps", {"unit": "b.service"}, False, None, FOR)
    assert r.exit == 0 and o is None    # the run happens all the same
    r, o = engine.run_from_finding("unit-restart", "vps", {"unit": "app.service"}, False, None,
                                   {**FOR, "key": "unit:other.service"})
    assert o is None
    assert len([c for c in engine.runner.calls if c[0] == "unit-restart"]) == 2
    assert offers(engine) == []


def test_home_run_that_did_not_work_gets_no_offer(engine):
    feed(engine, "host", "vps", [WARN], extra=button("app.service"))
    restart_script(engine, "```status\nfail [r] app.service is failed after restart\n```\n")
    r, o = engine.run_from_finding("unit-restart", "vps", {"unit": "app.service"}, False, None, FOR)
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
    cid2, code2 = new_case(engine)
    actions, _ = tap(engine, code2)
    assert actions is None and offers(engine) == []    # the active entry still has the rule
    assert engine.safe.entries(engine.clock.t)[0]["fix_args"] == e["fix_args"] == '{"unit":"app.service"}'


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
    s.update_safe_run(run, result="worked", ended=30.0)
    assert s.safe_hold("vps", "unit:a", 20.0) == 40.0
    assert [r["id"] for r in s.safe_runs(open_only=True)] == [2, 3]
    assert [r["id"] for r in s.safe_runs(entry_id=eid, since=11.0)] == [2, 3]
    s.delete_entry(eid)
    assert s.entry(eid) is None and s.safe_runs() == [] and s.entries() == []
    s.close()

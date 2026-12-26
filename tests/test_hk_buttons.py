"""hkcore.buttons: a card's `unit-restart` button that is no fix never leaves a run's text (ButtonFilter), so no
finding row, case, push, offer, auto-run or detail view has one (Engine._run). That is what a card shows; what runs is
decided at one door (Engine.run_now: only a by-hand run that names no case restarts a refused unit), and what a stored
button, code or offer shows is asked when it is read. The rule is triage.refused_restart, and nothing stores its
answer."""
import json

import pytest

from hk_testlib import make_tool, wait_until
from hkcore.blocks import Walker, parse
from hkcore.buttons import ButtonFilter
from hkcore.toolspec import load_tools
from test_hk_engine import (APP, HOSTS, LABELLED_RESTART, RUN, button, host_of, make_engine, make_tools, result, status_block,
                            wait)

GONE = "{{dim:gone %s}}\n"


def drop(*units):
    """A filter that refuses the buttons whose unit is in `units`."""
    def refuse(action):
        return "gone %s" % action.args["unit"] if action.args.get("unit") in units else None
    return ButtonFilter(refuse)


def run_through(f, text, size=0):
    """`text` fed in pieces of `size` characters (all at once when 0), then ended."""
    w = Walker({"action": f})
    out = ""
    for i in range(0, len(text), size or max(len(text), 1)):
        out += w.feed(text[i:i + (size or len(text))])
    return out + w.end()


def act(unit, key="unit:x", label="Restart it"):
    return '{"label": "%s", "tool": "unit-restart", "args": {"unit": "%s"}, "for": "%s"}' % (label, unit, key)


FENCED = ("```status\nfail [unit:a.service] a.service failed\n```\n\n"
          "```action\n" + act("a.service") + "\n```\n\n```action\n" + act("b.service") + "\n```\n\ntext\n")


@pytest.mark.parametrize("size", [0, 1, 3, 7])
def test_a_filter_that_refuses_nothing_passes_every_byte(size):
    for text in [FENCED, FENCED.replace("\n", "\r\n"), "", "no newline at the end", "```action\n" + act("a"),
                 "```log\n```action\n" + act("a") + "\n```\n```\n", "~~~action\n" + act("a") + "\n~~~\n",
                 "```action\n[" + act("a") + ",\n" + act("b") + "]\n```\n", "```action\nnot json\n```\n"]:
        assert run_through(drop(), text, size) == text, text


@pytest.mark.parametrize("size", [0, 1, 5])
def test_a_refused_button_goes_with_its_fence_and_leaves_one_dim_line(size):
    out = run_through(drop("a.service"), FENCED, size)
    assert out == ("```status\nfail [unit:a.service] a.service failed\n```\n\n"
                   + GONE % "a.service" + "\n```action\n" + act("b.service") + "\n```\n\ntext\n")


def test_a_fence_keeps_the_buttons_that_stay_and_a_dim_line_for_each_that_goes_follows_it():
    text = "```action\n" + act("a") + "\n" + act("b") + "\nnot json\n" + act("c") + "\n```\nafter\n"
    assert run_through(drop("a", "c"), text) == ("```action\n" + act("b") + "\nnot json\n```\n" + GONE % "a" + GONE % "c"
                                           + "after\n")


# Every opening parse() reads as an action fence: either marker, an indent of up to 3, any case of the word, words after it
OPENINGS = ["```action", "~~~action", "```ACTION", "~~~Action", "   ```action", "```action extra words", "````action",
            "~~~~ ACTION  x"]


@pytest.mark.parametrize("opening", OPENINGS)
@pytest.mark.parametrize("size", [0, 1, 4])
def test_a_refused_button_is_filtered_from_every_fence_form_parse_reads(opening, size):
    closing = opening.strip()[0] * 4
    for eol in ("\n", "\r\n"):
        text = eol.join([opening, act("a"), act("b"), closing, "after", ""])
        assert [x.args["unit"] for x in parse(text).actions] == ["a", "b"], text    # the form is one parse() reads
        out = run_through(drop("a"), text, size)
        assert [x.args["unit"] for x in parse(out).actions] == ["b"], (opening, eol, out)
        assert out == eol.join([opening, act("b"), closing, ""]) + GONE % "a" + "after" + eol, (opening, eol, size)
        assert run_through(drop("a", "b"), text, size) == GONE % "a" + GONE % "b" + "after" + eol


def test_a_closing_marker_shorter_than_the_opening_one_or_of_the_other_kind_closes_nothing():
    for opening, inner in [("````action", "```"), ("~~~~action", "~~~"), ("```action", "~~~"), ("~~~action", "```")]:
        closing = opening.strip()[0] * 4
        text = "\n".join([opening, act("a"), inner, act("b"), closing, ""])
        assert [x.args["unit"] for x in parse(text).actions] == ["a", "b"]    # parse() reads both in the one fence
        out = run_through(drop("a"), text, 3)
        assert out == "\n".join([opening, inner, act("b"), closing, ""]) + GONE % "a", opening
        assert [x.args["unit"] for x in parse(out).actions] == ["b"]


def test_a_filter_that_refuses_nothing_leaves_for_parse_what_parse_reads_of_the_input():
    for opening in OPENINGS:
        text = opening + "\n" + act("a") + "\n" + act("b") + "\n" + opening.strip()[0] * 4 + "\n"
        assert parse(run_through(drop(), text)).actions == parse(text).actions


def test_one_json_document_is_written_a_button_a_line_once_one_goes():
    items = [json.loads(act("a")), json.loads(act("b")), 5]
    text = "```action\n" + json.dumps(items, indent=1) + "\n```\n"
    assert run_through(drop("a"), text) == "```action\n" + json.dumps(items[1]) + "\n" + json.dumps(5) + "\n```\n" + GONE % "a"
    assert run_through(drop("zzz"), text) == text    # nothing refused: as written, indentation and all
    only = "```action\n" + json.dumps(json.loads(act("a")), indent=2) + "\n```\n"
    assert run_through(drop("a"), only) == GONE % "a"


def test_an_action_fence_inside_another_fence_is_text_and_a_fence_that_never_closes_reads_as_closed():
    inside = "```log\n```action\n" + act("a") + "\n```\n```\n"    # the inner marker is no fence: CommonMark
    assert run_through(drop("a"), inside) == inside
    longer = "````log\n```action\n" + act("a") + "\n```\n````\nafter\n"
    assert run_through(drop("a"), longer) == longer
    assert run_through(drop("a"), "x\n```action\n" + act("a") + "\n" + act("b")) == (
        "x\n```action\n" + act("b") + "\n" + GONE % "a")    # unclosed: filtered as segments() reads it, no closing line
    assert run_through(drop("a"), "```action\n" + act("a")) == GONE % "a"
    assert run_through(drop("a"), "```action\n" + act("a") + "\n```") == GONE % "a"    # no newline after the closer


def test_a_line_that_is_no_button_is_never_asked_about():
    asked = []

    def refuse(action):
        asked.append(action.label)

    text = "```action\n" + act("a") + '\n{"label": "x"}\n[1]\n"s"\n```\n'
    assert run_through(ButtonFilter(refuse), text) == text and asked == ["Restart it"]


# -- the engine: the one door ---------------------------------------------------------------------------------

KEY = "unit:app.service"
NIGHT = "fail [unit:night.service] night.service failed"
LIST = "# a restart of it runs a whole night\nnight.service\n"


@pytest.fixture
def site(tmp_path):
    """The engine with unit-restart as the real tool is (auto, labelled), unit-status (a tool that is no restart,
    though it takes a unit too), and a site layer whose unit-restart folder holds the list: (engine, the list's
    path)."""
    folder = tmp_path / "tools"
    make_tools(folder)
    make_tool(folder, "unit-restart", LABELLED_RESTART, RUN)
    make_tool(folder, "unit-status", 'title = "Unit status"\nhost = "any"\n[params]\nunit = { type = "text" }\n', RUN)
    layer = tmp_path / "site"
    (layer / "unit-restart").mkdir(parents=True)
    e = make_engine(tmp_path, tools=load_tools([folder, layer], [h.name for h in HOSTS]))
    yield e, layer / "unit-restart" / "no-fix.txt"
    e.close()
    e.store.close()


def scheduled(engine, lines, extra="", host="vps", step=60):
    """One scheduled run of the host card, as the daemon makes it: its output goes through Engine._run."""
    engine.clock.t += step
    engine.runner.script[("host", host)] = status_block(lines) + extra
    engine._scheduled_run(engine.tools["host"], host_of(host))


def night(unit="night.service"):
    return button(unit, key="unit:night.service")


def restarts(e):
    return [c for c in e.runner.calls if c[0] == "unit-restart"]


def decide(e, fix=None):
    """Every open rule case is decided now (the triage's verdict, with `fix` as its own, none by default):
    {ident: case id}."""
    from hkcore.triage import Verdict
    out = {}
    for case in e.store.cases(limit=10):
        if case["kind"] == "rule":
            e.cases.verdict(case["id"], Verdict(["it is stuck"], fix=fix), None, e.clock.t)
            out[case["ident"]] = case["id"]
    return out


def test_a_listed_units_button_reaches_no_row_case_push_or_code(site):
    e, listed = site
    listed.write_text(LIST)
    both = night() + button("app.service")    # the other unit's button is for another finding: it stays on its own
    scheduled(e, [NIGHT, APP], both)
    scheduled(e, [NIGHT, APP], both)
    cases = decide(e)
    night_case, app_case = cases["host/unit:night.service"], cases["host/" + KEY]
    rows = {f["key"]: f for f in e.status(e.clock.t)["findings"]}
    assert rows["unit:night.service"]["actions"] == []    # the finding row has none
    assert [a["fix_label"] for a in rows[KEY]["actions"]] == ["Restart app.service"]
    assert e.cases.detail(night_case, e.clock.t)["actions"] == []    # the case's own buttons
    assert [a["args"] for a in e.cases.detail(app_case, e.clock.t)["actions"]] == [{"unit": "app.service"}]
    assert e.store.case_fix_code(night_case, e.clock.t) is None
    assert e.cases.detail(night_case, e.clock.t, with_code=True)["fix"] is None    # the case offers Resolve only
    assert e.store.case_fix_code(app_case, e.clock.t) is not None    # the unit that is not listed keeps its fix
    pushes = [x["actions"] for x in e.notifier.extras if x["case_id"] == night_case]
    assert pushes and all(not a or all("night" not in b["label"] for b in a) for a in pushes)
    out = e.store.latest("host", "vps")["output"]
    assert out.count("```action") == 1 and "night.service" not in out.split("```action")[1]
    assert ("{{dim:button dropped: unit-restart night.service is on your site's list of units whose restart is no fix "
            "(unit-restart/no-fix.txt)}}") in out
    assert restarts(e) == []
    cards = "".join(sec["markdown"] or "" for c in e.status(e.clock.t)["cards"] for sec in c["sections"])
    assert "button dropped: unit-restart night.service is on your site's list" in cards    # the card says so, where one looks


def test_a_card_code_made_before_the_list_is_hidden_at_once_and_never_runs(site):
    e, listed = site
    scheduled(e, [NIGHT], night())
    scheduled(e, [NIGHT], night())
    [cid] = decide(e).values()
    code = e.store.case_fix_code(cid, e.clock.t)["code"]    # no list yet: the card's button is the case's fix
    assert e.store.fix_code(code)["source"] == "card"
    listed.write_text(LIST)
    assert e.cases.detail(cid, e.clock.t, with_code=True)["fix"] is None    # at once: the case page asks the list
    assert e.store.fix_code(code)["void"] is None    # and writes nothing
    scheduled(e, [NIGHT], night())    # the next host run: the list took the card's button, and that voids nothing
    assert e.store.fix_code(code)["void"] is None
    assert fix_kinds_of(e, cid) == [("fix", "fix offered: Restart night.service")]    # no line for the list, of any kind
    assert e.cases.detail(cid, e.clock.t, with_code=True)["fix"] is None
    e.run_fix(code, e.clock.t)    # a push sent before the list still has its button: the door stops the run
    wait_until(lambda: e.store.lines(cid)[-1]["text"] == "Restart night.service failed: " + CANT)
    assert restarts(e) == []


def test_only_a_run_by_hand_restarts_a_listed_unit(site):
    e, listed = site
    listed.write_text(LIST)
    scheduled(e, [NIGHT], night())
    for tool, host, args in [("unit-restart", "vps", {"unit": "night.service"}),
                             ("Unit-Restart", "VPS", {"UNIT": " NIGHT.service "})]:
        with pytest.raises(ValueError, match="^not run: unit-restart .* is on your site's list"):    # the one door
            e.run_now(tool, host, args, False, None, by_hand=False, confirm=True)
    assert restarts(e) == []
    with pytest.raises(PermissionError, match="confirm"):    # no confirm: the answer of any changes tool, before the list's
        e.run_now("unit-restart", "vps", {"unit": "night.service"}, False, None, by_hand=False)
    e.run_now("unit-restart", "vps", {"unit": "app.service"}, False, None, by_hand=False, confirm=True)    # another unit
    e.run_now("unit-restart", "vps", {"unit": "night.service"}, False, None, by_hand=True, confirm=True)    # `hk run`
    e.run_now("Unit-Restart", "VPS", {"UNIT": "night.service"}, False, None, by_hand=True, confirm=True)    # the form
    assert [c[2] for c in restarts(e)] == [{"unit": "app.service"}, {"unit": "night.service"}, {"unit": "night.service"}]
    listed.write_text("night.servise\n")    # a list that can't be read: no restart but by hand, of any unit
    with pytest.raises(ValueError, match="can't be offered while no-fix.txt line 1"):
        e.run_now("unit-restart", "vps", {"unit": "app.service"}, False, None, by_hand=False, confirm=True)
    e.run_now("unit-restart", "vps", {"unit": "app.service"}, False, None, by_hand=True, confirm=True)
    assert len(restarts(e)) == 4


def test_a_run_that_names_a_case_is_a_turns_and_a_listed_restart_is_refused_even_by_hand(site):
    """A Claude turn's `hk run` sends by_hand and its case (`hk` takes HK_CASE): the door reads both, and refuses a
    restart that is no fix for a run that names a case, in each of its three cases (a listed unit, a unit that stops the
    host, any unit while the list can't be read). The same run with no case is typed at a prompt, and runs."""
    e, listed = site
    listed.write_text(LIST)
    scheduled(e, [NIGHT], night())
    for unit in ("night.service", "poweroff.target"):
        with pytest.raises(ValueError, match="^not run: unit-restart .* (is on your site's list|is a target)"):
            e.run_now("unit-restart", "vps", {"unit": unit}, False, None, by_hand=True, confirm=True, case=7)
    listed.write_text("night.servise\n")
    with pytest.raises(ValueError, match="can't be offered while no-fix.txt line 1"):
        e.run_now("unit-restart", "vps", {"unit": "app.service"}, False, None, by_hand=True, confirm=True, case=7)
    assert restarts(e) == []
    e.run_now("unit-restart", "vps", {"unit": "app.service"}, False, None, by_hand=True, confirm=True)    # typed
    e.run_now("unit-restart", "vps", {"unit": "night.service"}, False, None, by_hand=True, confirm=True, case=None)
    assert len(restarts(e)) == 2
    listed.write_text(LIST)
    e.run_now("unit-restart", "vps", {"unit": "app.service"}, False, None, by_hand=True, confirm=True, case=7)
    assert len(restarts(e)) == 3    # another unit: a turn's restart is no different


def test_by_hand_has_no_default_so_every_caller_says_whether_a_run_is_the_users_own_word(site):
    """A safety argument is required from every caller (docs/lessons.md): a new caller of run_now can't be by hand, or
    skip the list, by forgetting it."""
    e, listed = site
    listed.write_text(LIST)
    with pytest.raises(TypeError, match="by_hand"):
        e.run_now("unit-restart", "vps", {"unit": "app.service"}, False, None, confirm=True)
    assert restarts(e) == []


FINDING = {"tool": "host", "host": "vps", "key": "unit:night.service"}
NIGHT_FIX = {"tool": "unit-restart", "host": "vps", "args": {"unit": "night.service"}}
CANT = "not run: unit-restart night.service is on your site's list of units whose restart is no fix (unit-restart/no-fix.txt)"


@pytest.mark.parametrize("listed_unit", [True, False])
def test_a_finding_rows_stored_button_is_refused_at_the_tap_once_the_list_names_it_and_earns_no_offer(site, listed_unit):
    e, listed = site
    scheduled(e, [NIGHT], night())    # the row's button is stored from this run
    assert [a["fix_label"] for a in e.status(e.clock.t)["findings"][0]["actions"]] == ["Restart night.service"]
    if listed_unit:
        listed.write_text(LIST)    # no card run since: the row asks the list when it is read, and shows none
        assert e.status(e.clock.t)["findings"][0]["actions"] == []
    args = {"unit": "night.service"}
    if listed_unit:
        with pytest.raises(ValueError) as refused:
            e.run_from_finding("unit-restart", "vps", args, False, None, FINDING, confirm=True)
        assert str(refused.value) == CANT
        assert restarts(e) == [] and e.store.offers(e.clock.t) == []
        # the tool and its argument written another way: the run reads them alike, and it is the list that stops it
        with pytest.raises(ValueError, match="^not run: unit-restart .* is on your site's list"):
            e.run_from_finding("Unit-Restart", "VPS", {"UNIT": " NIGHT.service "}, False, None, FINDING, confirm=True)
        assert restarts(e) == []
    else:    # the control: with no list the same tap runs and earns its offer, so the refusal above is what stops it
        r, offer = e.run_from_finding("unit-restart", "vps", args, False, None, FINDING, confirm=True)
        assert r.ok and offer is not None and len(restarts(e)) == 1


@pytest.mark.parametrize("listed_unit", [True, False])
def test_a_restart_the_model_proposed_before_the_list_is_hidden_and_never_runs(site, listed_unit):
    e, listed = site
    scheduled(e, [NIGHT])    # the card has no button of its own, so the model's fix is the case's only one
    scheduled(e, [NIGHT])
    [cid] = decide(e, fix=NIGHT_FIX).values()
    code = e.store.case_fix_code(cid, e.clock.t)["code"]
    assert e.store.fix_code(code)["source"] == "model"
    if not listed_unit:    # the control: the tap runs the restart
        e.run_fix(code, e.clock.t)
        wait_until(lambda: len(restarts(e)) == 1)
        return
    listed.write_text(LIST)    # the list comes after the code, and the card has not run since
    fix_lines = lambda: [ln["text"] for ln in e.store.lines(cid) if ln["kind"] == "fix"]
    assert e.cases.detail(cid, e.clock.t, with_code=True)["fix"] is None    # the case offers Resolve only, at once
    scheduled(e, [NIGHT])    # nor does the card's next run give the case the fix back
    assert e.cases.detail(cid, e.clock.t, with_code=True)["fix"] is None
    assert e.store.fix_code(code)["void"] is None and fix_lines() == ["fix offered: Restart night.service"]    # nothing written
    e.run_fix(code, e.clock.t)    # the button of a push that went out before the list: the door stops its run
    wait_until(lambda: len(fix_lines()) == 3 and any(c[0] == "fixresult" for c in e.notifier.calls))    # line, then push
    assert fix_lines()[1:] == ["fix started: Restart night.service", "Restart night.service failed: " + CANT]
    assert restarts(e) == [] and e.store.offers(e.clock.t) == []
    assert e.notifier.calls[-1][0] == "fixresult" and CANT in e.notifier.calls[-1][1]    # the phone is told why
    with pytest.raises(PermissionError, match="already used"):
        e.run_fix(code, e.clock.t)


def test_a_fix_the_list_hid_is_back_when_the_list_no_longer_refuses_it(site):
    """A unit taken off the list, and a typo fixed: the same code works again, and no line was written about it."""
    e, listed = site
    listed.write_text("other.service\n")
    scheduled(e, [NIGHT])
    scheduled(e, [NIGHT])
    [cid] = decide(e, fix=NIGHT_FIX).values()    # the model's fix for a unit the list does not name
    code = e.store.case_fix_code(cid, e.clock.t)["code"]
    shown = lambda: (e.cases.detail(cid, e.clock.t, with_code=True)["fix"] or {}).get("code")
    for broken in ("other.servise\n", "night.service\n"):    # a typo (every restart is off), then the unit itself listed
        listed.write_text(broken)
        assert shown() is None
        scheduled(e, [NIGHT])    # a card run under it changes nothing
        assert shown() is None
        listed.write_text("other.service\n")
        assert shown() == code    # at once, the same code
    assert [ln["text"] for ln in e.store.lines(cid) if ln["kind"] == "fix"] == ["fix offered: Restart night.service"]
    e.run_fix(code, e.clock.t)
    wait_until(lambda: len(restarts(e)) == 1)


# what the triage model named besides the card's button: nothing, a fix that is no restart, a restart of another unit
MODEL_FIXES = {"none": None,
               "no restart": {"tool": "unit-status", "host": "vps", "args": {"unit": "app.service"}},
               "other restart": {"tool": "unit-restart", "host": "vps", "args": {"unit": "other.service"}}}


def fix_kinds_of(e, cid):
    """Every line a fix or the list could have written, as (kind, text): the kinds "fix" and "fix dropped"."""
    return [(ln["kind"], ln["text"]) for ln in e.store.lines(cid) if ln["kind"].startswith("fix")]


def fix_lines_of(e, cid):
    return [ln["text"] for ln in e.store.lines(cid) if ln["kind"] == "fix"]


@pytest.mark.parametrize("model_fix", MODEL_FIXES.values(), ids=MODEL_FIXES)
def test_a_typo_in_the_list_voids_no_card_code_and_writes_no_line_whatever_fix_the_model_named(site, model_fix):
    e, listed = site
    scheduled(e, [APP], button("app.service"))
    scheduled(e, [APP], button("app.service"))
    [cid] = decide(e, fix=model_fix).values()    # the card's own button is the case's fix: the model's is behind it
    code = e.store.case_fix_code(cid, e.clock.t)["code"]
    assert e.store.fix_code(code)["source"] == "card"
    shown = lambda: (e.cases.detail(cid, e.clock.t, with_code=True)["fix"] or {}).get("code")
    n = len(e.store.lines(cid))
    listed.write_text("night.servise\n")
    scheduled(e, [APP], button("app.service"))    # this run's button is dropped, with the dim line
    assert [ln["kind"] for ln in e.store.lines(cid)[n:] if ln["kind"].startswith("fix")] == []    # no line for the typo
    assert shown() is None and e.status(e.clock.t)["findings"][0]["actions"] == []
    assert e.store.fix_code(code)["void"] is None    # nothing is void for the typo, and the model's fix did not take over
    listed.write_text("night.service\n")
    assert shown() == code    # at once: the same code, so the button of a push already sent works again too
    scheduled(e, [APP], button("app.service"))
    assert shown() == code and e.store.fix_code(code)["void"] is None
    assert fix_lines_of(e, cid) == ["fix offered: Restart app.service"]    # no line for the typo, either way


def test_a_case_no_card_refreshes_shows_no_refused_restart_either(site):
    from hkcore.triage import Verdict
    e, listed = site
    cid = e.cases.open_note("night.service keeps failing", host="vps", urgent=True, now=e.clock.t)    # no finding, no card
    e.cases.verdict(cid, Verdict(["restart it"], fix=NIGHT_FIX), None, e.clock.t)
    assert e.cases.detail(cid, e.clock.t, with_code=True)["fix"]["label"] == "Restart night.service"
    listed.write_text(LIST)
    for step in (2, 120, 21600):
        e.clock.t += step
        assert e.cases.detail(cid, e.clock.t, with_code=True)["fix"] is None


def test_a_late_verdict_after_the_list_sends_no_fix_and_writes_nothing(site):
    from hkcore.triage import Verdict
    e, listed = site
    scheduled(e, [NIGHT])
    scheduled(e, [NIGHT])
    [cid] = decide(e, fix=NIGHT_FIX).values()
    code = e.store.case_fix_code(cid, e.clock.t)["code"]
    listed.write_text(LIST)
    n = len(e.store.lines(cid))
    e.cases.verdict(cid, Verdict(["still stuck"], fix=NIGHT_FIX), None, e.clock.t + 5)    # a late fix is made on the case page
    assert e.cases._ensure_fix(e.store.case(cid), {"fix": NIGHT_FIX}, e.clock.t + 5) is None    # nothing to send
    assert e.store.fix_code(code)["void"] is None    # the stored code is as it was made
    assert e.store.case_fix_code(cid, e.clock.t + 5)["code"] == code    # and no second one
    assert [ln["kind"] for ln in e.store.lines(cid)[n:]] == ["verdict"]    # the verdict's own line, and none for the list


@pytest.mark.parametrize("model_fix", [MODEL_FIXES["no restart"], MODEL_FIXES["other restart"]],
                         ids=["no restart", "other restart"])
def test_a_code_the_list_hides_is_kept_hidden_even_when_the_model_named_a_fix_the_list_allows(site, model_fix):
    e, listed = site
    scheduled(e, [NIGHT], night())
    scheduled(e, [NIGHT], night())
    [cid] = decide(e, fix=model_fix).values()    # the card's button comes first, the model's fix is behind it
    code = e.store.case_fix_code(cid, e.clock.t)["code"]
    assert e.store.fix_code(code)["source"] == "card"
    shown = lambda: (e.cases.detail(cid, e.clock.t, with_code=True)["fix"] or {}).get("code")
    listed.write_text(LIST)    # the unit is listed: the card's button goes
    scheduled(e, [NIGHT], night())
    assert shown() is None    # the case offers Resolve only: the model's fix does not take the hidden code's place
    assert e.store.fix_code(code)["void"] is None and e.store.case_fix_code(cid, e.clock.t)["code"] == code
    assert fix_lines_of(e, cid) == ["fix offered: Restart night.service"]    # and nothing is written
    listed.unlink()
    assert shown() == code    # the same code, at once
    scheduled(e, [NIGHT], night())
    assert shown() == code and fix_lines_of(e, cid) == ["fix offered: Restart night.service"]


def test_a_card_code_the_model_repeats_stays_hidden_after_the_next_run_and_never_runs(site):
    e, listed = site
    scheduled(e, [NIGHT], night())
    scheduled(e, [NIGHT], night())
    [cid] = decide(e, fix=NIGHT_FIX).values()    # the verdict proposes the very restart the card's button is
    code = e.store.case_fix_code(cid, e.clock.t)["code"]
    assert e.store.fix_code(code)["source"] == "card"
    listed.write_text(LIST)
    scheduled(e, [NIGHT], night())    # the button is dropped; the verdict's fix is the same restart, so the code stands
    assert e.store.fix_code(code)["void"] is None    # (the case page hides it, and the door stops its run)
    assert fix_kinds_of(e, cid) == [("fix", "fix offered: Restart night.service")]    # no line for the list, of any kind
    assert e.cases.detail(cid, e.clock.t, with_code=True)["fix"] is None
    e.run_fix(code, e.clock.t)
    wait_until(lambda: e.store.lines(cid)[-1]["text"] == "Restart night.service failed: " + CANT)
    assert restarts(e) == []


def test_a_listed_model_fix_is_no_fix_for_the_case_but_another_unit_the_model_names_is(site):
    e, listed = site
    listed.write_text(LIST)
    scheduled(e, [NIGHT], night())    # a card button that is listed: it never reaches the case, so the verdict decides
    scheduled(e, [NIGHT], night())
    [cid] = decide(e, fix=NIGHT_FIX).values()
    assert e.cases.detail(cid, e.clock.t, with_code=True)["fix"] is None    # a verdict that arrives after the list
    assert e.store.case_fix_code(cid, e.clock.t) is None    # no code was made for it
    assert fix_kinds_of(e, cid) == []    # and no line says one was offered, or dropped
    case = e.store.case(cid)
    other = {**NIGHT_FIX, "args": {"unit": "app.service"}}
    assert e.cases._ensure_fix(case, {"fix": other}, e.clock.t)["label"] == "Restart app.service"    # another unit is a fix
    assert e.cases.offered("unit-restart", "vps", {"unit": "app.service"})
    assert not e.cases.offered("unit-restart", "vps", {"unit": "night.service"})
    assert not e.cases.offered("Unit-Restart", "VPS", {"UNIT": " NIGHT.service "})
    assert e.cases.offered("unit-status", "vps", {"unit": "systemd-suspend.service"})    # only a restart is asked about
    listed.unlink()
    assert e.cases.offered("unit-restart", "vps", {"unit": "night.service"})


def test_a_verdicts_fix_for_a_listed_unit_is_kept_not_dropped_and_gets_no_code_while_it_is_listed(site):
    """The verdict check drops what no list can allow (triage's stop-the-host rule), not what the site's list refuses:
    that is asked when the fix is shown, so the verdict keeps the fix and no "fix dropped" line says otherwise. (A case
    that got no code for it while the unit was listed gets one when something next issues a fix: a late verdict.)"""
    import datetime
    from hkcore.triage import check_verdict
    e, listed = site
    listed.write_text(LIST)
    scheduled(e, [NIGHT])
    scheduled(e, [NIGHT])
    [case] = [c for c in e.store.cases(limit=10) if c["kind"] == "rule"]
    answer = {"why": "it is stuck", "fix": {"tool": "unit-restart", "args": {"unit": "night.service"}}}
    verdict, note = check_verdict(answer, case, e.tools, e.hosts, datetime.date.today())
    assert verdict.fix is not None and note is None
    e.cases.verdict(case["id"], verdict, note, e.clock.t)
    assert e.cases.detail(case["id"], e.clock.t, with_code=True)["fix"] is None    # Resolve only while it is listed
    assert fix_kinds_of(e, case["id"]) == []    # and no line says a fix was offered, or dropped
    assert e.store.case(case["id"])["verdict"] and "night.service" in e.store.case(case["id"])["verdict"]
    listed.unlink()
    assert e.cases._ensure_fix(e.store.case(case["id"]), {"fix": verdict.fix}, e.clock.t)["label"] == (
        "Restart night.service")


def test_an_offer_made_before_the_list_is_not_shown_and_a_rule_for_a_listed_unit_says_why_it_cant_run(site):
    e, listed = site
    scheduled(e, [NIGHT], night())
    scheduled(e, [NIGHT], night())
    [cid] = decide(e).values()
    r, offer = e.run_from_finding("unit-restart", "vps", {"unit": "night.service"}, False, None, FINDING, confirm=True)
    assert r.ok and offer is not None and e.safe.case_offer(e.store.case(cid), e.clock.t, True)["id"] == offer["id"]
    listed.write_text(LIST)
    assert e.safe.offers(e.clock.t) == [] and e.safe.case_offer(e.store.case(cid), e.clock.t, True) is None
    assert e.cases.detail(cid, e.clock.t, with_code=True)["offer"] is None
    entry = e.safe.approve(offer_id=offer["id"], via="list", device="", now=e.clock.t)    # `hk safe approve`, an old push
    assert entry["cant_run"] == CANT.removeprefix("not run: ")    # the safe list says why it will not run
    listed.unlink()
    assert e.safe.entries()[0]["cant_run"] is None


@pytest.mark.parametrize("listed_unit", [True, False])
def test_an_approved_auto_restart_never_runs_for_a_listed_unit(site, listed_unit):
    from test_hk_safelist import add_entry
    e, listed = site
    if listed_unit:
        listed.write_text(LIST)
    add_entry(e, key="unit:night.service", args={"unit": "night.service"})
    scheduled(e, [NIGHT], night())
    scheduled(e, [NIGHT], night())
    scheduled(e, [NIGHT], night())
    assert wait(e) is None
    from test_hk_safelist import settled
    settled(e)
    assert len(restarts(e)) == (0 if listed_unit else 1)    # without the list the entry runs, so this test can fail


def test_an_auto_run_that_got_past_the_card_is_stopped_at_the_door_and_its_entry_pauses_saying_why(site):
    """The card's filter is the safe list's first stop (the test above); the door is the one that holds whatever
    started the run. Here the run is started as the engine would start one whose button the filter had missed."""
    from test_hk_safelist import add_entry
    e, listed = site
    scheduled(e, [NIGHT], night())
    scheduled(e, [NIGHT], night())
    eid = add_entry(e, key="unit:night.service", args={"unit": "night.service"})
    listed.write_text(LIST)
    row = e.store.open_finding("host", "vps", "unit:night.service")
    rid = e.store.add_safe_run(entry_id=eid, host="vps", key=row["ident"], finding_id=row["id"],
                               finding_first_seen=row["first_seen"], case_id=row["case_id"], started=e.clock.t,
                               deadline=e.clock.t + 600, result="running")
    e._auto_work({"run": rid, "entry": eid, "tool": "unit-restart", "host": "vps", "args": {"unit": "night.service"}})
    assert restarts(e) == []
    entry = e.store.entry(eid)
    assert entry["state"] == "paused" and CANT in entry["pause_reason"]


def test_the_live_detail_and_a_manual_run_stream_no_such_button_either(site):
    e, listed = site
    listed.write_text(LIST)
    seen = []
    e.runner.script[("host", "vps")] = status_block([NIGHT]) + night() + button("app.service")
    r = e.run_now("host", "vps", {}, True, seen.append, by_hand=False)
    streamed = "".join(seen)
    assert streamed == r.output and streamed.count("```action") == 1 and "night.service is on your site's list" in streamed
    assert [b.args["unit"] for b in parse(r.output).actions] == ["app.service"]


def test_a_unit_that_stops_the_host_gets_no_button_either(site):
    e, _ = site
    scheduled(e, ["warn [unit:systemd-suspend.service] systemd-suspend.service failed"],
              button("systemd-suspend.service", key="unit:systemd-suspend.service"))
    row = [f for f in e.status(e.clock.t)["findings"] if f["key"] == "unit:systemd-suspend.service"][0]
    assert row["actions"] == []
    assert "button dropped: unit-restart systemd-suspend.service would stop or isolate vps" in (
        e.store.latest("host", "vps")["output"])


@pytest.mark.parametrize("unit", ["housekeepd-reboot.service", "housekeepd-reboot.timer", "HOUSEKEEPD-REBOOT"])
def test_the_reboot_tools_own_unit_is_never_restarted_unless_by_hand_never_offered_and_its_button_goes(site, unit):
    """housekeepd-reboot runs `systemctl reboot`: a restart from a button, a code or a rule would reboot the host at
    once, with no tap on a Reboot button and no wait for a running update."""
    e, _ = site
    args = {"unit": unit}
    with pytest.raises(ValueError, match="^not run: unit-restart %s would stop or isolate vps$" % unit):
        e.run_now("unit-restart", "vps", args, False, None, by_hand=False, confirm=True)
    with pytest.raises(ValueError, match="would stop or isolate vps"):
        e.run_from_finding("unit-restart", "vps", args, False, None, FINDING, confirm=True)
    assert restarts(e) == []
    assert not e.cases.offered("unit-restart", "vps", args) and e.cases.offered("unit-restart", "vps", {"unit": "app.service"})
    key = "unit:housekeepd-reboot.service"
    scheduled(e, ["warn [%s] housekeepd-reboot.service failed" % key], button(unit, key=key))
    row = [f for f in e.status(e.clock.t)["findings"] if f["key"] == key][0]
    assert row["actions"] == []    # the card's button is dropped before any row, case or push can hold it
    assert "button dropped: unit-restart %s would stop or isolate vps" % unit in e.store.latest("host", "vps")["output"]


def test_a_list_with_a_bad_word_takes_every_restart_button_off_and_says_why(site):
    e, listed = site
    listed.write_text("night.servise\n")    # a typo in the type: no unit's restart is offered until it is fixed
    scheduled(e, [APP], button("app.service"))
    row = [f for f in e.status(e.clock.t)["findings"] if f["key"] == KEY][0]
    assert row["actions"] == []
    out = e.store.latest("host", "vps")["output"]
    assert ("{{dim:button dropped: unit-restart app.service can't be offered while no-fix.txt line 1: night.servise is "
            "not a unit name (a name with a dot must end in a systemd unit type: ") in out
    listed.write_text("night.service\n")    # fixed: the next run offers it again
    scheduled(e, [APP], button("app.service"))
    row = [f for f in e.status(e.clock.t)["findings"] if f["key"] == KEY][0]
    assert [a["fix_label"] for a in row["actions"]] == ["Restart app.service"]


def test_no_list_filters_nothing(site):
    e, _ = site
    scheduled(e, [NIGHT], night())
    assert [a["fix_label"] for a in e.status(e.clock.t)["findings"][0]["actions"]] == ["Restart night.service"]
    assert "button dropped" not in e.store.latest("host", "vps")["output"]


def test_the_runners_unstreamed_tail_and_an_unclosed_fence_are_filtered_too_and_a_tool_is_named_in_any_case(site):
    e, listed = site
    listed.write_text(LIST)
    mixed = ('```action\n{"label": "Restart it", "tool": "Unit-Restart", "args": {"unit": "Night.Service"}, '
             '"for": "unit:night.service"}\n```\n')
    e.clock.t += 60
    # output the runner kept but never streamed (a RunResult: the fake streams nothing), and a fence cut off by the cap
    e.runner.script[("host", "vps")] = result("host", "vps", e.clock.t, status_block([NIGHT]) + mixed
                                              + "```action\n" + json.dumps({"label": "x", "tool": "unit-restart",
                                                                           "args": {"unit": "night"}}))
    e._scheduled_run(e.tools["host"], host_of("vps"))
    out = e.store.latest("host", "vps")["output"]
    assert parse(out).actions == [] and out.count("button dropped: unit-restart") == 2
    assert e.status(e.clock.t)["findings"][0]["actions"] == []

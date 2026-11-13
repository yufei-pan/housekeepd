"""hkcore.buttons: a card's `unit-restart` button that is no fix never leaves a run's text (ButtonFilter), so no
finding row, case, push, offer, auto-run or detail view has one (Engine._run). The rule is triage.restart_refusal."""
import json

import pytest

from hk_testlib import make_tool, wait_until
from hkcore.blocks import parse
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
    out = ""
    for i in range(0, len(text), size or max(len(text), 1)):
        out += f.feed(text[i:i + (size or len(text))])
    return out + f.end()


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
    """The engine with unit-restart as the real tool is (auto, labelled), and a site layer whose unit-restart folder
    holds the list: (engine, the list's path)."""
    folder = tmp_path / "tools"
    make_tools(folder)
    make_tool(folder, "unit-restart", LABELLED_RESTART, RUN)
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


def test_a_button_stored_before_the_list_is_voided_by_the_next_run(site):
    e, listed = site
    scheduled(e, [NIGHT], night())
    scheduled(e, [NIGHT], night())
    [cid] = decide(e).values()
    code = e.store.case_fix_code(cid, e.clock.t)["code"]    # no list yet: the card's button is the case's fix
    assert e.store.fix_code(code)["source"] == "card"
    listed.write_text(LIST)
    scheduled(e, [NIGHT], night())    # the next host run
    assert e.store.fix_code(code)["void"] == "changed"
    assert e.cases.detail(cid, e.clock.t, with_code=True)["fix"] is None
    with pytest.raises(PermissionError):
        e.run_fix(code, e.clock.t)
    assert restarts(e) == []


def test_the_user_can_still_restart_a_listed_unit_by_hand(site):
    e, listed = site
    listed.write_text(LIST)
    scheduled(e, [NIGHT], night())
    e.run_now("unit-restart", "vps", {"unit": "night.service"}, False, None, confirm=True)    # `hk run`, the Tools list
    assert [c[2] for c in restarts(e)] == [{"unit": "night.service"}]
    e.run_now("Unit-Restart", "VPS", {"UNIT": "night.service"}, False, None, confirm=True)
    assert len(restarts(e)) == 2


FINDING = {"tool": "host", "host": "vps", "key": "unit:night.service"}
NIGHT_FIX = {"tool": "unit-restart", "host": "vps", "args": {"unit": "night.service"}}
CANT = "not run: unit-restart night.service is on your site's list of units whose restart is no fix (unit-restart/no-fix.txt)"


@pytest.mark.parametrize("listed_unit", [True, False])
def test_a_finding_rows_stored_button_is_refused_at_the_tap_once_the_list_names_it_and_earns_no_offer(site, listed_unit):
    e, listed = site
    scheduled(e, [NIGHT], night())    # the row's button is stored from this run
    assert [a["fix_label"] for a in e.status(e.clock.t)["findings"][0]["actions"]] == ["Restart night.service"]
    if listed_unit:
        listed.write_text(LIST)    # no card run since: the row still shows it
        assert [a["fix_label"] for a in e.status(e.clock.t)["findings"][0]["actions"]] == ["Restart night.service"]
    args = {"unit": "night.service"}
    if listed_unit:
        with pytest.raises(ValueError) as refused:
            e.run_from_finding("unit-restart", "vps", args, False, None, FINDING, confirm=True)
        assert str(refused.value) == CANT
        assert restarts(e) == [] and e.store.offers(e.clock.t) == []
        with pytest.raises(ValueError):    # the tool and its argument written another way: the run reads them alike
            e.run_from_finding("Unit-Restart", "VPS", {"UNIT": " NIGHT.service "}, False, None, FINDING, confirm=True)
        assert restarts(e) == []
    else:    # the control: with no list the same tap runs and earns its offer, so the refusal above is what stops it
        r, offer = e.run_from_finding("unit-restart", "vps", args, False, None, FINDING, confirm=True)
        assert r.ok and offer is not None and len(restarts(e)) == 1


@pytest.mark.parametrize("listed_unit", [True, False])
def test_a_restart_the_model_proposed_before_the_list_is_void_and_refused_at_the_tap(site, listed_unit):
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
    with pytest.raises(PermissionError) as refused:
        e.run_fix(code, e.clock.t)
    assert str(refused.value) == CANT
    assert restarts(e) == [] and e.store.offers(e.clock.t) == []
    assert e.store.fix_code(code)["void"] == "changed" and e.store.fix_code(code)["used"] is None
    assert e.cases.detail(cid, e.clock.t, with_code=True)["fix"] is None    # the case offers Resolve only now
    assert [ln["text"] for ln in e.store.lines(cid) if ln["kind"] == "fix"] == [
        "fix offered: Restart night.service", "fix dropped: unit-restart night.service is on " + triage_words()]
    with pytest.raises(PermissionError, match="this fix has changed"):    # the code is void: a second tap says so
        e.run_fix(code, e.clock.t)
    scheduled(e, [NIGHT])    # nor does the card's next run give the case the fix back
    assert e.cases.detail(cid, e.clock.t, with_code=True)["fix"] is None and restarts(e) == []


def test_a_late_verdict_after_the_list_voids_the_stored_code_and_makes_no_new_one(site):
    from hkcore.triage import Verdict
    e, listed = site
    scheduled(e, [NIGHT])
    scheduled(e, [NIGHT])
    [cid] = decide(e, fix=NIGHT_FIX).values()
    code = e.store.case_fix_code(cid, e.clock.t)["code"]
    listed.write_text(LIST)
    e.cases.verdict(cid, Verdict(["still stuck"], fix=NIGHT_FIX), None, e.clock.t + 5)    # a late fix is made on the case page
    assert e.store.fix_code(code)["void"] == "changed" and e.store.case_fix_code(cid, e.clock.t + 5) is None
    assert e.store.lines(cid)[-1]["text"] == "fix dropped: unit-restart night.service is on " + triage_words()


def triage_words():
    from hkcore.triage import LIST_WORDS
    return LIST_WORDS


def test_a_card_code_the_model_repeats_is_voided_by_the_next_run_with_the_reason_on_the_timeline(site):
    e, listed = site
    scheduled(e, [NIGHT], night())
    scheduled(e, [NIGHT], night())
    [cid] = decide(e, fix=NIGHT_FIX).values()    # the verdict proposes the very restart the card's button is
    code = e.store.case_fix_code(cid, e.clock.t)["code"]
    assert e.store.fix_code(code)["source"] == "card"
    listed.write_text(LIST)
    scheduled(e, [NIGHT], night())    # the button is dropped; the verdict's fix is the same restart, and is no fix either
    assert e.store.fix_code(code)["void"] == "changed"
    assert e.cases.detail(cid, e.clock.t, with_code=True)["fix"] is None and e.store.case_fix_code(cid, e.clock.t) is None
    assert e.store.lines(cid)[-1]["text"] == "fix dropped: unit-restart night.service is on " + triage_words()
    with pytest.raises(PermissionError):
        e.run_fix(code, e.clock.t)
    assert restarts(e) == []


def test_a_listed_model_fix_is_no_fix_for_the_case_but_another_unit_the_model_names_is(site):
    e, listed = site
    listed.write_text(LIST)
    scheduled(e, [NIGHT], night())    # a card button that is listed: it never reaches the case, so the verdict decides
    scheduled(e, [NIGHT], night())
    [cid] = decide(e, fix=NIGHT_FIX).values()
    assert e.cases.detail(cid, e.clock.t, with_code=True)["fix"] is None    # a verdict that arrives after the list
    case = e.store.case(cid)
    other = {**NIGHT_FIX, "args": {"unit": "app.service"}}
    both = {**case, "actions": json.dumps([{"label": "R", "tool": "unit-restart", "host": "vps",
                                            "args": {"unit": "night.service"}}])}
    assert e.cases.fix_of(case, {"fix": NIGHT_FIX}) is None
    assert e.cases.fix_of(both, {"fix": NIGHT_FIX}) is None    # the card's own, listed
    assert e.cases.fix_of(both, {"fix": other}) == ("unit-restart", "vps", {"unit": "app.service"}, "model")
    listed.unlink()
    assert e.cases.fix_of(both, {"fix": other})[3] == "card"    # no list: the card's first, as ever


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


def test_the_live_detail_and_a_manual_run_stream_no_such_button_either(site):
    e, listed = site
    listed.write_text(LIST)
    seen = []
    e.runner.script[("host", "vps")] = status_block([NIGHT]) + night() + button("app.service")
    r = e.run_now("host", "vps", {}, True, seen.append)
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

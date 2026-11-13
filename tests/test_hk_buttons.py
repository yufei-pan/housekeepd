"""hkcore.buttons: a card's `unit-restart` button that is no fix never leaves a run's text (ButtonFilter), so no
finding row, case, push, offer, auto-run or detail view has one (Engine._run). The rule is triage.restart_refusal."""
import json

import pytest

from hk_testlib import make_tool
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


def test_a_fence_keeps_the_buttons_that_stay_and_one_dim_line_follows_it():
    text = "```action\n" + act("a") + "\n" + act("b") + "\nnot json\n" + act("c") + "\n```\nafter\n"
    assert run_through(drop("a", "c"), text) == ("```action\n" + act("b") + "\nnot json\n```\n" + GONE % "a" + GONE % "c"
                                           + "after\n")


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


def decide(e):
    """Every open rule case is decided now (the triage's verdict, with no fix of its own): {ident: case id}."""
    from hkcore.triage import Verdict
    out = {}
    for case in e.store.cases(limit=10):
        if case["kind"] == "rule":
            e.cases.verdict(case["id"], Verdict(["it is stuck"], fix=None), None, e.clock.t)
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
    finding = {"tool": "host", "host": "vps", "key": "unit:night.service"}
    r, offer = e.run_from_finding("unit-restart", "vps", {"unit": "night.service"}, False, None, finding,
                                  confirm=True)    # the home page's tap, or one typed as `hk run`
    assert r.ok and offer is None and [c[2] for c in restarts(e)] == [{"unit": "night.service"}]
    e.run_now("unit-restart", "vps", {"unit": "night.service"}, False, None, confirm=True)
    assert len(restarts(e)) == 2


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

"""A `person_only` tool (the shipped `reboot`) is started by no automatic path: `hk run` and the Tools list (both
`by_hand`; a Claude turn's `hk run` too, which the permission mode judges), or a tap on its button on an open finding,
which Engine.run_now's door checks itself against the finding's current buttons. Never from triage, the safe list, a
case's fix code or a push's one-tap action (docs/design.md, Tools only a person starts)."""
import datetime

import pytest

from hk_testlib import make_tool, wait_until
from hkcore import triage
from hkcore.toolspec import load_tools
from hkcore.triage import Verdict
from test_hk_engine import HOSTS, RUN, feed, make_engine, make_tools
from test_hk_toolspec import PERSON

# the note's button as tools/updates/run draws it: if_pending=true, a bool param of the real tool (the Tools list and
# `hk run` leave it out). The door compares canonical arguments, so a tap must carry it back exactly.
TAP = {"if_pending": "true"}
BUTTON = '```action\n{"label": "Reboot", "tool": "reboot", "args": {"if_pending": "true"}, "for": "reboot"}\n```\n'
NOTE = {"tool": "host", "host": "vps", "key": "reboot"}
WORDS = "^not run: reboot is started by no automatic path"


@pytest.fixture
def e(tmp_path):
    folder = tmp_path / "tools"
    make_tools(folder)
    make_tool(folder, "reboot", PERSON + '[params]\nif_pending = { type = "bool", default = false }\n', RUN)
    engine = make_engine(tmp_path, tools=load_tools(folder, [h.name for h in HOSTS]))
    yield engine
    engine.close()
    engine.store.close()


def noted(e):
    """The host card's run with the reboot note and its button."""
    return feed(e, "host", "vps", ["note [reboot] reboot pending (kernel 1 -> 2)"], extra=BUTTON)


def runs(e):
    return [c for c in e.runner.calls if c[0] == "reboot"]


def test_it_runs_by_hand_and_from_its_own_button_and_from_nothing_else(e):
    noted(e)
    [row] = [f for f in e.status(e.clock.t)["findings"] if f["key"] == "reboot"]
    assert [a["fix_label"] for a in row["actions"]] == ["Reboot"]    # the confirm: "Reboot on vps?" + description
    with pytest.raises(ValueError, match=WORDS):
        e.run_now("reboot", "vps", {}, False, None, by_hand=False, confirm=True)
    with pytest.raises(ValueError, match=WORDS):    # Review Focus 5: any spelling is the same tool
        e.run_now("Reboot", "VPS", {}, False, None, by_hand=False, confirm=True)
    assert runs(e) == []
    e.run_now("reboot", "vps", {}, False, None, by_hand=True, confirm=True)    # hk run, the Tools list
    r, offer = e.run_from_finding("reboot", "vps", TAP, False, None, NOTE, confirm=True)    # the note's tap
    assert r.ok and offer is None and len(runs(e)) == 2    # never a safe-list offer: it can't be auto


def test_a_turns_hk_run_of_it_is_by_hand_as_any_hk_run_is(e):
    """`hk run` sends by_hand and, in a Claude turn, its case: the door tells the two apart for nothing but a restart
    that is no fix, so a turn's `hk run reboot` runs and the permission mode judges the command. Every other way a
    person-only tool can start stays refused: not by hand, a case or no case (a fix code, a rule, triage, a button
    drawn from a text)."""
    e.run_now("reboot", "vps", {}, False, None, by_hand=True, confirm=True, case=7)
    assert len(runs(e)) == 1
    for case in (7, None):
        with pytest.raises(ValueError, match=WORDS):
            e.run_now("reboot", "vps", {}, False, None, by_hand=False, confirm=True, case=case)
    assert len(runs(e)) == 1


def test_the_words_name_the_tool_and_host_as_installed(e):
    with pytest.raises(ValueError) as caught:
        e.run_now("REBOOT", "VPS", {}, False, None, by_hand=False, confirm=True)
    assert str(caught.value) == ("not run: reboot is started by no automatic path (a fix code, a rule, triage, a button "
                                 "whose finding has closed): its button on an open finding, the Tools list, or hk run "
                                 "reboot --host vps starts it")


def test_the_taps_arguments_round_trip_in_any_spelling_the_page_may_send(e):
    noted(e)
    for args in ({"if_pending": "true"}, {" IF_PENDING ": " true "}):    # canonical_args strips and lower-cases the keys
        r, _ = e.run_from_finding("reboot", "vps", args, False, None, NOTE, confirm=True)
        assert r.ok
    assert len(runs(e)) == 2 and all(c[2] == {"if_pending": "true"} for c in runs(e))


def test_a_tap_that_names_a_case_another_finding_or_host_is_refused(e):
    noted(e)
    cid = e.finding_case(e.store.open_finding("host", "vps", "reboot")["id"], e.clock.t)
    for finding, case in [(NOTE, cid), ({**NOTE, "key": "unit:x"}, None), ({**NOTE, "host": "hub"}, None)]:
        with pytest.raises(ValueError, match=WORDS):
            e.run_from_finding("reboot", "vps", TAP, False, None, finding, confirm=True, case=case)
    with pytest.raises(ValueError, match=WORDS):    # its own finding, but on another host: not this button
        e.run_from_finding("reboot", "web1", TAP, False, None, NOTE, confirm=True)
    with pytest.raises(ValueError, match=WORDS):    # the button's arguments are part of what the door proves
        e.run_from_finding("reboot", "vps", {}, False, None, NOTE, confirm=True)
    with pytest.raises(ValueError, match=WORDS):
        e.run_from_finding("reboot", "vps", {"if_pending": "false"}, False, None, NOTE, confirm=True)
    with pytest.raises(ValueError):    # arguments the button does not carry: refused even before the door asks
        e.run_from_finding("reboot", "vps", {"x": "1"}, False, None, NOTE, confirm=True)
    assert runs(e) == []


def test_a_tap_on_a_button_drawn_before_the_note_closed_is_refused(e):    # Review Focus 2
    noted(e)
    feed(e, "host", "vps", [])    # two whole runs without the note: it closes
    feed(e, "host", "vps", [])
    assert e.store.open_finding("host", "vps", "reboot") is None
    with pytest.raises(ValueError, match=WORDS):
        e.run_from_finding("reboot", "vps", TAP, False, None, NOTE, confirm=True)
    assert runs(e) == []


def test_the_door_asks_for_a_confirm_first(e):
    noted(e)
    with pytest.raises(PermissionError):
        e.run_from_finding("reboot", "vps", TAP, False, None, NOTE)
    assert runs(e) == []


def test_look_into_it_gives_the_case_no_fix_and_no_push_action(e):
    noted(e)
    cid = e.finding_case(e.store.open_finding("host", "vps", "reboot")["id"], e.clock.t)
    assert [a["tool"] for a in e.cases.detail(cid, e.clock.t)["actions"]] == ["reboot"]    # copied, as data
    assert e.cases.detail(cid, e.clock.t, with_code=True)["fix"] is None
    assert e.store.case_fix_code(cid, e.clock.t) is None
    noted(e)    # the card runs again: the case takes its buttons, and still gets no code
    assert e.store.case_fix_code(cid, e.clock.t) is None
    assert not [x for x in e.notifier.extras if x["case_id"] == cid]    # a finding case never pushes: see the next test
    assert e.cases.offered("REBOOT", "vps", {}) is False and e.cases.offered("unit-restart", "vps", {"unit": "a"})


def pushed(e, ident, card_action):
    """(case id, its push's extras) for a `rule` case, a kind that pushes, whose card's button is `card_action`: the
    triage verdict arrives and the push goes out."""
    fid = e.store.upsert_finding("host", "vps", ident, key=ident, level="fail", text=ident + " failed",
                                 now=e.clock.t - 60, seen_streak=2, missing_streak=0, expires=None)
    cid = e.cases.open_for_finding(e.store.finding(fid), "rule", e.clock.t, card="vps", actions=[card_action])
    e.cases.verdict(cid, Verdict(["why"]), None, e.clock.t + 40)
    [push] = [x for x in e.notifier.extras if x["case_id"] == cid]
    return cid, push


def test_a_case_that_pushes_carries_no_reboot_action_on_its_push(e):
    restart = {"label": "Restart", "tool": "unit-restart", "host": "vps", "args": {"unit": "app.service"}}
    cid, control = pushed(e, "unit:app.service", restart)    # the control: the same shape of case with a fix that may
    assert [b["url"] for b in control["actions"] if "/api/fix/" in b["url"]], control    # carries its one-tap button
    reboot = {"label": "Reboot", "tool": "reboot", "host": "vps", "args": {"if_pending": "true"}}
    cid, push = pushed(e, "reboot", reboot)
    assert not [b for b in push["actions"] or () if "/api/fix/" in b["url"] or "Reboot" in b["label"]], push
    assert e.cases.detail(cid, e.clock.t + 41, with_code=True)["fix"] is None    # no code for it, so no tap can run it
    assert e.store.case_fix_code(cid, e.clock.t + 41) is None
    assert runs(e) == []


def test_a_fix_code_for_it_never_runs(e):
    noted(e)
    cid = e.finding_case(e.store.open_finding("host", "vps", "reboot")["id"], e.clock.t)
    e.store.add_fix_code("planted", cid, "reboot", "vps", {}, "Reboot", e.clock.t, e.clock.t + 3600, source="card")
    e.run_fix("planted", e.clock.t)
    wait_until(lambda: e.store.lines(cid)[-1]["text"].startswith("Reboot failed: not run: reboot is started by no automatic path"))
    assert runs(e) == []


def test_the_model_is_never_offered_it_and_its_fix_is_dropped(e):
    assert "reboot" not in [t["name"] for t in triage.fix_tools(e.tools, "vps", e.hosts)]
    assert "unit-restart" in [t["name"] for t in triage.fix_tools(e.tools, "vps", e.hosts)]
    fix, why = triage._check_fix({"tool": "Reboot", "args": {}}, {"host": "vps", "title": "x"}, e.tools, e.hosts,
                                 datetime.date.today())
    assert fix is None and why == ("fix dropped: reboot is started by no automatic path (a fix code, a rule, "
                                                    "triage)")

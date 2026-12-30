"""A `page_only` tool runs only for a request the page made (the page's login on a `page_devices` device): a tap on a
finding's or a detail view's button, or the Tools list. Never from `hk run` (the CLI token), a Claude turn's run, a fix
code, the safe list or triage (docs/design.md, Tools only the page starts)."""
import datetime
import json
from pathlib import Path
import re
import shutil
import tempfile
import time

import pytest

from hk_testlib import make_tool, unix_request, wait_until
from hkcore import triage
from hkcore.toolspec import inventory, load_tools
from test_hk_engine import HOSTS, RUN, feed, make_engine, make_tools

# a tool that changes nothing but takes the page's one confirm (what a site's answer to a question is), and one that
# changes something, with a button on a finding
ANSWER = ('title = "Answer"\nneeds_confirm = true\npage_only = true\nhost = "hub"\n'
          '[params]\nid = { type = "text" }\nkind = { type = "choice", choices = ["pick", "done"] }\n'
          'words = { type = "text", default = "" }\n')
WIPE = 'title = "Wipe"\nchanges = true\npage_only = true\nlabel = "Wipe"\nhost = "any"\n'
LOOK = 'title = "Look"\npage_only = true\nhost = "hub"\n'    # one that only reads: a look at a tap, for the page alone
BUTTON = '```action\n{"label": "Wipe", "tool": "wipe", "args": {}, "for": "stale"}\n```\n'
NOTE = {"tool": "host", "host": "vps", "key": "stale"}
ARGS = {"id": "U52", "kind": "Pick"}
WORDS = "not run: %s runs only from the page (a tap or the Tools list there)"


def said(tool):
    """The door's words for `tool`, as a pattern for pytest.raises."""
    return "^%s$" % re.escape(WORDS % tool)


def tools_with_both(folder):
    make_tools(folder)
    make_tool(folder, "answer", ANSWER, RUN)
    make_tool(folder, "wipe", WIPE, RUN)
    make_tool(folder, "look", LOOK, RUN)
    return load_tools(folder, [h.name for h in HOSTS])


@pytest.fixture
def e(tmp_path):
    engine = make_engine(tmp_path, tools=tools_with_both(tmp_path / "tools"))
    yield engine
    engine.close()
    engine.store.close()


def runs(e, tool):
    return [c for c in e.runner.calls if c[0] == tool]


def noted(e):
    """The host card's run with the `stale` note and its Wipe button."""
    return feed(e, "host", "vps", ["note [stale] stale files"], extra=BUTTON)


# -- at load ---------------------------------------------------------------------------------------------------

def test_page_only_is_read_defaults_to_false_and_is_in_the_inventory(tmp_path):
    tools = tools_with_both(tmp_path)
    assert (tools["answer"].page_only, tools["answer"].error) == (True, None)
    assert (tools["wipe"].page_only, tools["wipe"].error) == (True, None)
    assert (tools["look"].page_only, tools["look"].error) == (True, None)
    assert tools["unit-restart"].page_only is False
    listed = {t["name"]: t for t in inventory(tools)}
    assert (listed["answer"]["page_only"], listed["unit-restart"]["page_only"]) == (True, False)
    assert [listed[t]["reads"] for t in ("answer", "wipe", "look")] == [False, False, True]    # the page's word for "one tap"


def test_page_only_refuses_a_schedule_and_auto(tmp_path):
    """A scheduled run is nobody's tap, and it never passes the door."""
    make_tool(tmp_path, "every", LOOK + 'every = "5m"\n', RUN)
    make_tool(tmp_path, "card", LOOK + "card = true\n", RUN)
    make_tool(tmp_path, "auto", WIPE + "auto = true\n", RUN)
    make_tool(tmp_path, "junk", 'title = "T"\nchanges = true\npage_only = "maybe"\nhost = "hub"\n', RUN)
    tools = load_tools(tmp_path, [h.name for h in HOSTS])
    assert tools["every"].error == "page_only can't have a card or every: a scheduled run is nobody's tap"
    assert tools["card"].error == "page_only can't have a card or every: a scheduled run is nobody's tap"
    assert tools["auto"].error == "page_only can't have auto: the safe list would run it with no person"
    assert "page_only" in tools["junk"].error


# -- the door --------------------------------------------------------------------------------------------------

def test_it_runs_for_the_page_and_never_for_hk_run_or_a_turn(e):
    with pytest.raises(ValueError) as caught:    # hk run: by hand, but not the page
        e.run_now("answer", None, ARGS, False, None, by_hand=True, confirm=True)
    assert str(caught.value) == WORDS % "answer"
    with pytest.raises(ValueError, match=said("answer")):    # any spelling is the same tool
        e.run_now("ANSWER", "HUB", ARGS, False, None, by_hand=True, confirm=True)
    with pytest.raises(ValueError, match=said("answer")):    # a Claude turn's run names its case
        e.run_now("answer", None, ARGS, False, None, by_hand=True, confirm=True, case=7)
    with pytest.raises(ValueError, match=said("answer")):    # the page's words come before its arguments'
        e.run_now("answer", None, {}, False, None, by_hand=True, confirm=True)
    assert runs(e, "answer") == []
    e.run_now("answer", None, ARGS, True, None, by_hand=True, confirm=True, page=True)    # the Tools list
    e.run_now("answer", None, ARGS, False, None, by_hand=False, confirm=True, page=True)    # a detail view's button
    assert [c[2] for c in runs(e, "answer")] == [{"id": "U52", "kind": "pick", "words": ""}] * 2


def test_one_that_only_a_person_starts_too_runs_for_the_page(tmp_path):
    """The page's own check stands in for the `person_only` one: a detail view's button may be for no finding."""
    folder = tmp_path / "tools"
    make_tools(folder)
    make_tool(folder, "wipe", WIPE + "person_only = true\n", RUN)
    engine = make_engine(tmp_path, tools=load_tools(folder, [h.name for h in HOSTS]))
    try:
        assert engine.run_now("wipe", "vps", {}, False, None, by_hand=False, confirm=True, page=True).ok
        with pytest.raises(ValueError, match=said("wipe")):
            engine.run_now("wipe", "vps", {}, False, None, by_hand=True, confirm=True)
    finally:
        engine.close()
        engine.store.close()


def test_the_page_still_takes_its_one_confirm(e):
    with pytest.raises(PermissionError):
        e.run_now("answer", None, ARGS, False, None, by_hand=False, page=True)
    assert runs(e, "answer") == []


def test_one_that_only_reads_runs_at_one_tap_and_for_the_page_alone(e):
    for case in (None, 7):    # hk run and hk read, then a Claude turn's
        with pytest.raises(ValueError, match=said("look")):
            e.run_now("look", None, {}, True, None, by_hand=True, confirm=True, case=case)
    assert runs(e, "look") == []
    assert e.run_now("look", None, {}, True, None, by_hand=False, page=True).ok    # no confirm: it changes nothing


def test_a_look_of_the_pages_own_is_off_triages_belt(tmp_path):
    """`journal` is on it by its name: the door's refusal would end the triage of a case whose model asked for it."""
    folder = tmp_path / "tools"
    for name, mark in (("journal", "page_only = true\n"), ("unit-status", "")):
        make_tool(folder, name, 'title = "T"\nhost = "hub"\n' + mark, RUN)
    assert [t["name"] for t in triage.belt(load_tools(folder, ["hub"]))] == ["unit-status"]


def test_a_findings_button_runs_it_for_the_page_and_never_otherwise(e):
    noted(e)
    with pytest.raises(ValueError, match=said("wipe")):    # its own button, open finding, but not the page
        e.run_from_finding("wipe", "vps", {}, False, None, NOTE, confirm=True)
    assert runs(e, "wipe") == []
    r, offer = e.run_from_finding("wipe", "vps", {}, False, None, NOTE, confirm=True, page=True)
    assert r.ok and offer is None and len(runs(e, "wipe")) == 1    # no safe-list offer: it can't be auto


def test_a_fix_code_for_it_never_runs(e):
    noted(e)
    cid = e.finding_case(e.store.open_finding("host", "vps", "stale")["id"], e.clock.t)
    e.store.add_fix_code("planted", cid, "wipe", "vps", {}, "Wipe", e.clock.t, e.clock.t + 3600, source="card")
    e.run_fix("planted", e.clock.t)
    wait_until(lambda: e.store.lines(cid)[-1]["text"] == "Wipe failed: " + WORDS % "wipe")
    assert runs(e, "wipe") == []


def test_the_safe_lists_run_of_it_meets_the_door(e):
    """None can be approved (it can't be auto); one planted anyway reaches run_now and is refused there. _auto_work
    catches the refusal, so a spy sees that it was asked and by what words (not only that nothing ran)."""
    seen = []
    run_now = e.run_now

    def spy(*a, **k):
        try:
            return run_now(*a, **k)
        except ValueError as x:
            seen.append(str(x))
            raise
    e.run_now = spy
    e._auto_work({"tool": "wipe", "host": "vps", "args": {}, "run": 1})
    assert seen == [WORDS % "wipe"] and runs(e, "wipe") == []


def test_triage_never_offers_it_never_reads_it_and_drops_a_fix_that_names_it(e):
    assert "wipe" not in [t["name"] for t in triage.fix_tools(e.tools, "vps", e.hosts)]
    assert "unit-restart" in [t["name"] for t in triage.fix_tools(e.tools, "vps", e.hosts)]
    fix, why = triage._check_fix({"tool": "Wipe", "args": {}}, {"host": "vps", "title": "x"}, e.tools, e.hosts,
                                 datetime.date.today())
    assert fix is None and why == "fix dropped: wipe runs only from the page"
    assert not {"answer", "wipe"} & {t["name"] for t in triage.belt(e.tools)}
    with pytest.raises(ValueError, match=said("answer")):    # the door, if a read tool were ever sent there (the belt
        # is the first wall: _run_tool reaches run_now only for a belt tool)
        e.run_now("answer", None, ARGS, True, None, by_hand=False, confirm=False)
    assert runs(e, "answer") == []


def test_a_fix_code_kept_from_before_the_mark_is_never_shown(e):
    noted(e)
    cid = e.finding_case(e.store.open_finding("host", "vps", "stale")["id"], e.clock.t)
    e.store.add_fix_code("legacy", cid, "wipe", "vps", {}, "Wipe", e.clock.t, e.clock.t + 3600, source="card")
    assert e.cases.detail(cid, e.clock.t)["fix"] is None    # CaseBook._shown asks `offered`
    assert e.cases.detail(cid, e.clock.t, with_code=True)["fix"] is None
    assert e.cases._ensure_fix(e.store.case(cid), None, e.clock.t) is None    # nor a push's button (`_apply`)


def test_no_case_gets_a_code_for_it(e):
    noted(e)
    cid = e.finding_case(e.store.open_finding("host", "vps", "stale")["id"], e.clock.t)
    assert [a["tool"] for a in e.cases.detail(cid, e.clock.t)["actions"]] == ["wipe"]    # copied, as data
    assert e.cases.detail(cid, e.clock.t, with_code=True)["fix"] is None
    assert e.store.case_fix_code(cid, e.clock.t) is None
    assert e.cases.offered("WIPE", "vps", {}) is False and e.cases.offered("unit-restart", "vps", {"unit": "a"})


# -- through /api/run ------------------------------------------------------------------------------------------

@pytest.fixture
def page_srv(tmp_path):
    """A web server on a real engine with both tools (as test_hk_web's person_srv is built)."""
    from test_hk_web import serve
    engine = make_engine(tmp_path, tools=tools_with_both(tmp_path / "tools"))
    engine.clock.t = time.time()
    base = Path(tempfile.mkdtemp(prefix="hkp-", dir="/tmp"))
    try:
        ns, stop = serve(engine, base)
        ns.store = engine.store
        try:
            yield ns
        finally:
            stop()
    finally:
        engine.close()
        engine.store.close()
        shutil.rmtree(base, ignore_errors=True)


def test_hk_run_and_hk_read_of_it_exit_2_with_the_doors_words_and_run_nothing(page_srv):
    """Through the real `hk` (the CLI token), whatever the tool needs: the door comes before its arguments and its
    confirm, so hk read gets these words too, not "takes a confirm: use hk run"."""
    from test_hk_cli import run_hk
    for verb in ("run", "read"):
        for tool, host in (("answer", "hub"), ("wipe", "vps"), ("ANSWER", "hub"), ("look", "hub")):    # wipe is "any": hk names one
            code, out, err = run_hk([verb, tool, "id=U52", "kind=pick", "--host", host], sock=str(page_srv.sock),
                                    token_file=str(page_srv.config.cli_token))
            assert (code, out, err) == (2, "", "hk: " + WORDS % tool.lower() + "\n"), (verb, tool)
    assert not any(runs(page_srv.engine, tool) for tool in ("answer", "wipe", "look"))


def test_a_look_of_the_pages_own_carries_the_run_code(page_srv):
    """With no confirm the code alone tells the page from another client on its device (a push's button sends none)."""
    from hkcore.web import RUN_CODE_REFUSED
    from test_hk_web import NTFY_LIKE
    ask = {"tool": "look", "host": "hub", "args": {}}

    def send(body):
        status, _, answer = unix_request(page_srv.sock, "POST", "/api/run", json.dumps(body).encode(), NTFY_LIKE)
        return status, answer
    status, answer = send(ask)
    assert status == 403 and RUN_CODE_REFUSED in answer.decode() and runs(page_srv.engine, "look") == []
    status, _ = send({**ask, "code": page_srv.servers[0].run_code})
    assert status == 200 and len(runs(page_srv.engine, "look")) == 1


def test_api_run_runs_it_for_the_page_and_refuses_the_cli_token(page_srv):
    from test_hk_web import NTFY_LIKE
    srv, engine = page_srv, page_srv.engine
    feed(engine, "host", "vps", ["note [stale] stale files"], extra=BUTTON)
    cli = {"Authorization": "Bearer " + srv.token, "Content-Type": "application/json"}

    def send(body, headers):
        status, _, answer = unix_request(srv.sock, "POST", "/api/run", json.dumps(body).encode(), headers)
        return status, answer

    form = {"tool": "answer", "args": ARGS, "detail": True, "by_hand": True, "confirm": True}    # app.js's Tools list
    tap = {"tool": "answer", "host": "hub", "args": ARGS, "confirm": True}    # a detail view's button (runAction)
    fix = {"tool": "wipe", "host": "vps", "args": {}, "confirm": True, "for": NOTE}    # a finding's button
    for body in (form, tap):    # hk run, and a Claude turn's (it names its case)
        for extra in ({}, {"case": engine.finding_case(srv.store.open_finding("host", "vps", "stale")["id"],
                                                        engine.clock.t)}):
            status, answer = send({**body, **extra}, cli)
            assert (status, json.loads(answer)) == (400, {"error": WORDS % "answer"})
    assert send({**fix, "by_hand": True}, cli)[0] == 400
    assert runs(engine, "answer") == [] and runs(engine, "wipe") == []
    code = srv.servers[0].run_code
    assert send(form, NTFY_LIKE)[0] == 403    # the page, without the run code its runs carry
    for body in (form, tap, fix):
        status, answer = send({**body, "code": code}, NTFY_LIKE)
        assert status == 200 and json.loads(answer.splitlines()[-1])["done"]["exit"] == 0, answer
    assert len(runs(engine, "answer")) == 2 and len(runs(engine, "wipe")) == 1

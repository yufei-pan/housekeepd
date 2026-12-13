"""A hold's door (docs/design.md, "Holding a container back"): every run of a tool marked `holds_container` (the shipped
update-hold) passes Engine.run_now, which refuses, with a code and before anything runs, a container the inventory
marks exposed, one it has no row for, and one with an open known-exploited or exposed CVE finding: by hand, from
`hk run` (/api/run) and from a fix code alike. A run that names a case (a Claude turn's `hk run`) is refused, `no_scout_turn`,
when it is `by_hand` or its case is no running scout turn's: a turn holds with `hk hold`, which gives the weigh's start
itself, so the scout's own `hk run update-hold` is refused too. A hold is no fix triage may propose, and Upgrade now
(update-retry's `release`) never becomes a safe-list rule."""
import datetime
import json
from pathlib import Path
import shutil
import sys
import tempfile

import pytest

from hk_testlib import HK, load_run, make_tool, unix_request, wait_until
from hkcore import engine as hkengine
from hkcore import triage
from hkcore.toolspec import load_tools
from test_hk_engine import HOSTS, RUN, feed, make_engine, make_tools, result
from test_hk_tool_inventory import World, ctr, docker
import hkinv

ARGS = {"container": "bot-core", "reason": "copy the settings out first", "weigh_start": "1900000000"}
INVENTORY = [("container", "docker", "bot-core", "sha256:1", "image:example/bot:latest running"),
             ("container", "docker", "dns", "sha256:2", "running exposed:tcp/53 exposed:udp/53"),
             ("container", "docker", "web", "sha256:3", "running exposed:tunnel/8443"),
             ("container", "docker", "crowded", "sha256:4", "running exposed:+7")]    # +7: the cut form, none left to name


def real_toml(name):
    return (HK / "tools" / name / "tool.toml").read_text()


def engine_with(tmp_path):
    folder = tmp_path / "tools"
    make_tools(folder)
    for name in ("update-hold", "update-retry"):
        make_tool(folder, name, real_toml(name), RUN)    # the shipped tool.toml, a stand-in run
    e = make_engine(tmp_path, tools=load_tools(folder, [h.name for h in HOSTS]))
    e.store.inventory_apply("vps", INVENTORY, True, e.clock.t)
    return e


@pytest.fixture
def e(tmp_path):
    engine = engine_with(tmp_path)
    yield engine
    engine.close()
    engine.store.close()


def holds(e):
    return [c for c in e.runner.calls if c[0] == "update-hold"]


def cve_finding(e, key, host="vps"):
    return e.store.upsert_finding("cve", host, key, key=key, level="fail", text="CVEs known exploited: x", now=e.clock.t,
                                  seen_streak=1, missing_streak=0, expires=None, kind="security")


def refused(e, code, host="vps", **kw):
    with pytest.raises(hkengine.HoldRefused) as caught:
        e.run_now("update-hold", host, {**ARGS, **kw}, False, None, by_hand=True, confirm=True)
    assert caught.value.code == code and str(caught.value).startswith("not run: update-hold: ")
    assert str(caught.value).endswith("[%s]" % code)
    return str(caught.value)


def test_each_refusals_code_is_pinned():
    """The code is an API (/api/run's 400 `code`, the words' last bracket): a rename must change this test."""
    assert (hkengine.HOLD_EXPOSED, hkengine.HOLD_UNKNOWN, hkengine.HOLD_CVE) == (
        "hold_exposed", "hold_not_in_inventory", "hold_cve")


def test_a_container_the_door_allows_runs(e):
    e.run_now("update-hold", "vps", ARGS, False, None, by_hand=False, confirm=True)
    assert [c[2]["container"] for c in holds(e)] == ["bot-core"]


@pytest.mark.parametrize("name, flags", [("dns", "exposed:tcp/53, exposed:udp/53"), ("web", "exposed:tunnel/8443"),
                                         ("crowded", "exposed:+7")])
def test_an_exposed_container_is_refused_by_hand_too(e, name, flags):
    words = refused(e, hkengine.HOLD_EXPOSED, container=name)
    assert "%s on vps is exposed (%s)" % (name, flags) in words
    assert holds(e) == []


def test_a_container_whose_network_has_a_vpn_is_never_held(e, tmp_path, monkeypatch):
    """The inventory tool flags it `exposed:vpn/*` (the user's pick, 2026-12-05: "count it as exposed"), so its rows
    make the door refuse a hold of it, as of any exposed container."""
    monkeypatch.setattr(hkinv.hktool, "off_limits", lambda path=None: [])    # the run's tar has the list; not here
    world = World(tmp_path / "host")
    root = world.container_root("box")
    world.proc(70, "/usr/bin/appd", root=root)
    world.interfaces(70, root, {"lo": "ether", "eth0": "ether", "tun0": "tun"})
    docker(world, [ctr("box", pid=70)])
    e.store.inventory_apply("web1", list(world.go(load_run("inventory")).rows.values()), True, e.clock.t + 60)
    words = refused(e, hkengine.HOLD_EXPOSED, host="web1", container="box")
    assert "box on web1 is exposed (exposed:vpn/*)" in words


def test_a_container_the_inventory_has_no_row_for_is_refused(e):
    assert "the inventory has no container bot on vps" in refused(e, hkengine.HOLD_UNKNOWN, container="bot")
    e.store.inventory_apply("vps", [r for r in INVENTORY if r[2] != "bot-core"], True, e.clock.t + 60)    # gone since
    refused(e, hkengine.HOLD_UNKNOWN)
    assert holds(e) == []


@pytest.mark.parametrize("tier", ["kev", "net"])
def test_an_open_cve_finding_on_the_container_is_refused(e, tier):
    fid = cve_finding(e, "cve:%s/container/bot-core" % tier)
    assert "has an open CVE finding (cve:%s/container/bot-core)" % tier in refused(e, hkengine.HOLD_CVE)
    e.store.close_finding(fid, e.clock.t)    # closed: the hold may go ahead
    e.run_now("update-hold", "vps", ARGS, False, None, by_hand=True, confirm=True)
    assert len(holds(e)) == 1


@pytest.mark.parametrize("key, host", [("cve:kev/container/bot-core-2", "vps"), ("cve:kev/bot-core", "vps"),
                                       ("cve:kev/program/bot-core", "vps"), ("cve:kev/container/bot-core", "hub")])
def test_a_cve_finding_on_anything_else_does_not_refuse(e, key, host):
    cve_finding(e, key, host)
    e.run_now("update-hold", "vps", ARGS, False, None, by_hand=True, confirm=True)
    assert len(holds(e)) == 1


def test_the_door_reads_the_named_hosts_rows_and_findings_only(e):
    """The same container name on two hosts: one's exposure and CVE finding never reach the other's hold."""
    db = ("container", "docker", "bot-db", "sha256:5", "running")
    e.store.inventory_apply("vps", INVENTORY + [db], True, e.clock.t + 1)
    e.store.inventory_apply("hub", [("container", "docker", "bot-core", "sha256:9", "running exposed:tcp/80"), db],
                            True, e.clock.t + 1)
    run = lambda host, name: e.run_now("update-hold", host, {**ARGS, "container": name}, False, None, by_hand=True,
                                       confirm=True)
    run("vps", "bot-core")    # vps's bot-core is not exposed, hub's is
    with pytest.raises(hkengine.HoldRefused) as caught:
        run("hub", "bot-core")
    assert caught.value.code == hkengine.HOLD_EXPOSED and "bot-core on hub is exposed" in str(caught.value)
    cve_finding(e, "cve:kev/container/bot-db", "hub")    # an open finding on hub's bot-db only
    run("vps", "bot-db")
    with pytest.raises(hkengine.HoldRefused) as caught:
        run("hub", "bot-db")
    assert caught.value.code == hkengine.HOLD_CVE
    assert [(c[1], c[2]["container"]) for c in holds(e)] == [("vps", "bot-core"), ("vps", "bot-db")]


def test_a_fix_code_for_it_is_refused_at_the_same_door(e):
    cid = e.finding_case(cve_finding(e, "cve:kev/container/bot-core"), e.clock.t)
    e.store.add_fix_code("kept", cid, "update-hold", "vps", ARGS, "Hold bot-core", e.clock.t, e.clock.t + 3600,
                         source="model")
    e.run_fix("kept", e.clock.t)
    wait_until(lambda: e.store.lines(cid)[-1]["text"].startswith(
        "Hold bot-core failed: not run: update-hold: bot-core on vps has an open CVE finding"))
    assert e.store.lines(cid)[-1]["text"].endswith("[hold_cve]") and holds(e) == []


def test_the_door_asks_for_the_confirm_first(e):
    with pytest.raises(PermissionError):
        e.run_now("update-hold", "vps", {**ARGS, "container": "dns"}, False, None, by_hand=True)


def scout(e, state="running"):
    """An open scout case, its turn in `state` (the engine's `scout_turn_on` reads both)."""
    cid = e.cases.open_scout(e.clock.t)
    e.store.update_case(cid, agent_state=state)
    return cid


def turn_on_a_note(e):
    """A general turn: a note's case with its turn at work, which `hk run update-hold` from it would name in HK_CASE."""
    cid = e.store.add_case(host="vps", source="note", kind="note", title="a note", opened=e.clock.t)
    e.store.update_case(cid, agent_state="running")
    return cid


def refused_for_case(e, case, by_hand):
    with pytest.raises(hkengine.HoldRefused) as caught:
        e.run_now("update-hold", "vps", ARGS, False, None, by_hand=by_hand, confirm=True, case=case)
    assert caught.value.code == hkengine.HOLD_NO_TURN
    assert str(caught.value) == ("not run: update-hold: only a running scout turn holds a container, and case %s is not "
                                 "one [no_scout_turn]" % case)


HK_HOLD_WORDS = ("not run: update-hold: a turn holds a container with `hk hold`, which gives the weigh's start itself "
                 "[no_scout_turn]")


@pytest.mark.parametrize("by_hand", [True, False])
@pytest.mark.parametrize("make", [turn_on_a_note, lambda e: scout(e, "idle"), lambda e: scout(e, "limited"),
                                  lambda e: 999999], ids=["a general turn", "a scout case with no turn at work",
                                                          "a scout case whose turn is limited", "a case nobody has"])
def test_a_hold_run_naming_a_case_that_is_no_running_scout_turn_is_refused(e, make, by_hand):
    """`hk run update-hold` from a turn names its case (hk sends HK_CASE); the door holds it to `hk hold`'s test, which
    before this was asked only on `Engine.hold`'s way in: the core's own ask on `hk run` is gone, so a turn that is no
    scout's could hold a container with only the mode to stop it."""
    refused_for_case(e, make(e), by_hand)
    assert holds(e) == []


def test_a_hold_run_naming_a_closed_scout_case_is_refused(e):
    case = scout(e)
    e.cases.close_scout(case, e.clock.t)
    refused_for_case(e, case, True)
    assert holds(e) == []


@pytest.mark.parametrize("state", ["running", "waiting"])
def test_a_hold_run_naming_the_running_scout_turns_case_is_refused_by_hand(e, state):
    """The scout's `hk run update-hold ... weigh_start=<now>` passed the case test, and wrote a hold after the night's
    run had begun with none of `Engine.hold`'s checks: `[scout] at` and the reason's redaction, and the weigh's start,
    which is the server's. A turn holds with `hk hold`."""
    case = scout(e, state)
    with pytest.raises(hkengine.HoldRefused) as caught:
        e.run_now("update-hold", "vps", {**ARGS, "weigh_start": "%d" % e.clock.t}, False, None, by_hand=True,
                  confirm=True, case=case)
    assert caught.value.code == hkengine.HOLD_NO_TURN and str(caught.value) == HK_HOLD_WORDS
    assert holds(e) == []


def test_a_hold_run_naming_the_running_scout_turns_case_runs_when_it_is_not_by_hand(e):
    """`Engine.hold`'s own run: not `by_hand`, its case the running scout turn's, its `weigh_start` the server's. The
    door only tells it from the turn's `hk run` by `by_hand`; `hk hold` itself is tested in test_hk_hold.py."""
    case = scout(e)
    e.run_now("update-hold", "vps", ARGS, False, None, by_hand=False, confirm=True, case=case)
    assert [c[2]["container"] for c in holds(e)] == ["bot-core"]
    row = e.store._db.execute("SELECT case_id FROM runs WHERE tool='update-hold' ORDER BY id DESC LIMIT 1").fetchone()
    assert row[0] == case    # the row names the case, as any turn's run does


def test_a_typed_hold_run_names_no_case_and_runs(e):
    e.run_now("update-hold", "vps", ARGS, False, None, by_hand=True, confirm=True)
    assert [c[2]["container"] for c in holds(e)] == ["bot-core"]


def test_the_case_is_asked_before_the_containers_checks(e):
    """A general turn's hold of an exposed container is refused for its case first: nothing about the host's
    inventory is told to a turn that may not hold anything."""
    with pytest.raises(hkengine.HoldRefused) as caught:
        e.run_now("update-hold", "vps", {**ARGS, "container": "dns"}, False, None, by_hand=True, confirm=True,
                  case=turn_on_a_note(e))
    assert caught.value.code == hkengine.HOLD_NO_TURN


@pytest.mark.parametrize("name", ["bot-core", "web.1", "a" * 120, "x+y@z", "über"])
def test_the_doors_cve_keys_are_the_cve_tools_own(name):
    sys.path.insert(0, str(HK / "tools" / "cve"))    # its feeds module, as test_hk_tool_cve.py loads it
    cve = load_run("cve")
    assert hkengine.hold_cve_keys(name) == [cve.member_key(tier, cve.carrier(name, cve.CONTAINER), "X").rpartition(":")[0]
                                            for tier in ("kev", "net")]
    assert hkengine.CVE_CARRIER_MAX == cve.GROUP_NAME_MAX


def test_a_hold_is_no_fix_triage_may_propose(e):
    names = [t["name"] for t in triage.fix_tools(e.tools, "vps", e.hosts)]
    assert "update-hold" not in names and "update-retry" in names
    fix, why = triage._check_fix({"tool": "update-hold", "args": ARGS}, {"host": "vps", "title": "x"}, e.tools,
                                 e.hosts, datetime.date.today())
    assert fix is None and why == "fix dropped: update-hold holds an update back, which fixes nothing"


@pytest.mark.parametrize("key", ["release", "Release", " RELEASE "])
def test_a_model_fix_that_lifts_a_hold_is_dropped_and_a_plain_retry_stays(e, key):
    """update-retry's `release` is a person's one-off (`auto = false`): under triage's plain Retry label it would lift a
    hold with one tap, against the hold's reason."""
    case = {"host": "vps", "title": "daily update failed at node (update.service ended 'exit-code')"}
    args = {"unit": "update.service", "steps": '["node"]'}
    check = lambda a: triage._check_fix({"tool": "update-retry", "args": a}, case, e.tools, e.hosts,
                                        datetime.date.today())
    assert check(args)[0] == {"tool": "update-retry", "host": "vps", "args": {
        "unit": "update.service", "steps": '["node"]', "release": ""}}
    assert check({**args, key: ""})[0] is not None    # an empty one is no value
    assert check({**args, key: "bot-core"}) == (None, "fix dropped: update-retry: a value for a parameter that only a "
                                                       "person gives")


LONG = "bot-" + "x" * 66    # 70 characters: each refusal's words pass FIX_REASON_MAX bytes (200) from this many
#   characters of name on host `vps`: 18 (not in the inventory), 34 (exposed, with the two flags below), 42 (a CVE)


@pytest.mark.parametrize("code", ["hold_not_in_inventory", "hold_exposed", "hold_cve"])
def test_a_long_names_refusal_keeps_its_code_in_a_fix_codes_reason(e, code):
    """A fix code's run that the door refuses ends its case line with the words' last bracket, the code, though the
    reason is cut to 200 bytes: the words before it give way."""
    if code != "hold_not_in_inventory":
        flags = "running exposed:tcp/7771 exposed:tunnel/7771" if code == "hold_exposed" else "running"
        e.store.inventory_apply("vps", INVENTORY + [("container", "docker", LONG, "sha256:9", flags)], True,
                                e.clock.t + 1)
    if code == "hold_cve":
        cve_finding(e, hkengine.hold_cve_keys(LONG)[0])
    words = refused(e, code, container=LONG)
    assert len(words.encode()) > hkengine.FIX_REASON_MAX    # the cut has something to take
    cid = e.finding_case(cve_finding(e, "cve:kev/container/other"), e.clock.t)
    e.store.add_fix_code("kept", cid, "update-hold", "vps", {**ARGS, "container": LONG}, "Hold it", e.clock.t,
                         e.clock.t + 3600, source="model")
    e.run_fix("kept", e.clock.t)
    wait_until(lambda: e.store.lines(cid)[-1]["text"].startswith("Hold it failed: not run: update-hold: "))
    reason = e.store.lines(cid)[-1]["text"].split(" failed: ", 1)[1]
    assert reason.endswith(" [%s]" % code) and len(reason.encode()) <= hkengine.FIX_REASON_MAX and holds(e) == []


HELD = "warn [update-held:bot-core] bot-core not updated by the last run, held (night 1 of 7): copy the settings out"
FAILED = "warn [update:update.service] daily update failed at node (update.service ended 'exit-code', Sun 04:01 PST)"


def button(label, args, key):
    return "```action\n%s\n```\n" % json.dumps({"label": label, "tool": "update-retry", "args": args, "for": key})


def test_upgrade_now_that_worked_earns_no_offer_and_a_retry_still_does(e):
    upgrade = {"unit": "update.service", "steps": '["docker containers"]', "release": "bot-core"}
    retry = {"unit": "update.service", "steps": '["node"]'}
    extra = button("Upgrade now", upgrade, "update-held:bot-core") + button("Retry", retry, "update:update.service")
    for _ in range(2):
        feed(e, "updates", "vps", [HELD, FAILED], extra=extra)
    e.runner.script[("update-retry", "vps")] = result("update-retry", "vps", e.clock.t,
                                                      "```status\nok [retry] update.service ended success\n```\n")
    r, offer = e.run_from_finding("update-retry", "vps", upgrade, False, None,
                                  {"tool": "updates", "host": "vps", "key": "update-held:bot-core"}, confirm=True)
    assert r.ok and offer is None    # an entry for it would undo every later hold of bot-core
    r, offer = e.run_from_finding("update-retry", "vps", retry, False, None,
                                  {"tool": "updates", "host": "vps", "key": "update:update.service"}, confirm=True)
    assert r.ok and offer is not None and offer["label"] == "Run the update steps again (update.service)"
    cid = e.finding_case(e.store.open_finding("updates", "vps", "update-held:bot-core")["id"], e.clock.t)
    code = e.store.case_fix_code(cid, e.clock.t)
    assert code is not None and json.loads(code["args"])["release"] == "bot-core"
    n = len(e.notifier.calls)
    e.run_fix(code["code"], e.clock.t)
    wait_until(lambda: len(e.notifier.calls) > n)
    assert e.notifier.calls[-1][0] == "fixresult" and e.notifier.extras[-1]["actions"] is None    # no offer's button
    assert [o["label"] for o in e.safe.offers(e.clock.t)] == ["Run the update steps again (update.service)"]


# -- /api/run: `hk run update-hold` -------------------------------------------------------------------------------

@pytest.fixture
def srv(tmp_path):
    from test_hk_web import serve
    engine = engine_with(tmp_path)
    base = Path(tempfile.mkdtemp(prefix="hkh-", dir="/tmp"))
    try:
        ns, stop = serve(engine, base)
        try:
            yield ns
        finally:
            stop()
    finally:
        engine.close()
        engine.store.close()
        shutil.rmtree(base, ignore_errors=True)


def hk_run(srv, args, case=None):
    """What `hk run update-hold --host vps ...` posts: the CLI token, a confirm, by hand; from a turn it also names its
    case (`hk` sends HK_CASE)."""
    body = {"tool": "update-hold", "host": "vps", "args": args, "confirm": True, "by_hand": True}
    if case is not None:
        body["case"] = str(case)
    status, _, answer = unix_request(srv.sock, "POST", "/api/run", json.dumps(body).encode(),
                                     {"Authorization": "Bearer " + srv.token, "Content-Type": "application/json"})
    return status, answer


def test_hk_run_is_refused_with_the_code_and_runs_nothing(srv):
    status, answer = hk_run(srv, {**ARGS, "container": "dns"})
    assert status == 400 and json.loads(answer)["code"] == hkengine.HOLD_EXPOSED
    assert json.loads(answer)["error"].startswith("not run: update-hold: dns on vps is exposed")
    status, answer = hk_run(srv, ARGS)
    assert status == 200 and json.loads(answer.splitlines()[-1])["done"]["exit"] == 0
    assert [c[2]["container"] for c in srv.engine.runner.calls if c[0] == "update-hold"] == ["bot-core"]


def test_hk_run_from_a_turn_is_refused_the_scouts_included_and_a_typed_one_runs(srv):
    note = turn_on_a_note(srv.engine)
    status, answer = hk_run(srv, ARGS, case=note)
    assert status == 400 and json.loads(answer)["code"] == hkengine.HOLD_NO_TURN
    assert json.loads(answer)["error"].startswith("not run: update-hold: only a running scout turn holds a container")
    status, answer = hk_run(srv, ARGS, case=999999)    # a case nobody has: the door's refusal, not a 404
    assert (status, json.loads(answer)["code"]) == (400, hkengine.HOLD_NO_TURN)
    assert not [c for c in srv.engine.runner.calls if c[0] == "update-hold"]
    status, answer = hk_run(srv, ARGS, case=scout(srv.engine))    # the scout's own turn: `hk hold` is its way
    assert (status, json.loads(answer)["code"], json.loads(answer)["error"]) == (400, hkengine.HOLD_NO_TURN, HK_HOLD_WORDS)
    assert not [c for c in srv.engine.runner.calls if c[0] == "update-hold"]
    status, answer = hk_run(srv, ARGS)    # typed: no case
    assert status == 200
    assert len([c for c in srv.engine.runner.calls if c[0] == "update-hold"]) == 1

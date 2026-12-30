"""The GPUs and the model server on a host's card (tools/host/gpus.py, run by tools/host/run): read from a fake /sys and /proc
and stubbed localhost endpoints (nothing is probed for real; only GET requests are ever made)."""
import io
import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
import threading
import time

import pytest

from hk_testlib import HK, load_run, py39
from hkcore import blocks, runner
from hkcore.toolspec import load_tools, overlay_files, tool_files

host = load_run("host")
gpus = host.gpus
GIB = 1024 ** 3
LSPCI = "03:00.0 Display controller: Advanced Micro Devices, Inc. [AMD/ATI] Navi 48 [Radeon AI PRO R9600D]"
APU = "c5:00.0 Display controller: Advanced Micro Devices, Inc. [AMD/ATI] Phoenix1 [Radeon 780M Graphics]"


def put(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(str(text))


def make_sys(tmp_path, bus="0000:03:00.0", edge=54000, hot=61000, mem=70000, power_uw=120_000_000,
             vram_used=int(21.3 * GIB), vram_total=32 * GIB, gtt_used=1 * GIB, gtt_total=16 * GIB, busy=12, extra=None, card=1):
    root = tmp_path / "sys"
    dev = root / "bus/pci/devices" / bus
    put(dev / "vendor", "0x1002\n")
    put(dev / "class", "0x030000\n")
    put(dev / "hwmon/hwmon3/name", "amdgpu\n")
    for name, value in (("temp1_input", edge), ("temp2_input", hot), ("temp3_input", mem), ("power1_average", power_uw)):
        if value is not None:
            put(dev / "hwmon/hwmon3" / name, "%s\n" % value)
    for name, value in (extra or {}).items():
        put(dev / "hwmon/hwmon3" / name, "%s\n" % value)
    for name, value in (("gpu_busy_percent", busy), ("mem_info_vram_used", vram_used), ("mem_info_vram_total", vram_total),
                        ("mem_info_gtt_used", gtt_used), ("mem_info_gtt_total", gtt_total)):
        if value is not None:
            put(dev / name, "%s\n" % value)
    drm = root / "class/drm" / ("card%d" % card)
    drm.mkdir(parents=True)
    (drm / "device").symlink_to(dev)
    return root


def make_proc(tmp_path, *procs):
    """procs: (pid, comm, argv)."""
    root = tmp_path / "proc"
    root.mkdir(exist_ok=True)
    for pid, comm, argv in procs:
        put(root / str(pid) / "comm", comm + "\n")
        (root / str(pid) / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
    (root / "meminfo").write_text("MemTotal: 1000 kB\nMemAvailable: 750 kB\n")
    return root


GUFO = ("/bin/gufo", "serve", "--host", "0.0.0.0", "--port", "8888", "--sessions", "4", "--api-key", "k-1,k-2", "llm",
        "--model", "/hub/Testmodel-9B-Uncensored-Test-Q4Mix.gguf", "--context", "131072")
METRICS = """# HELP x
llamacpp:prompt_tokens_total 80000
llamacpp:prompt_seconds_total 100
llamacpp:tokens_predicted_total 2500
llamacpp:tokens_predicted_seconds_total 100
llamacpp:spec_decode_num_draft_tokens_total 1000
llamacpp:spec_decode_num_accepted_tokens_total 700
"""
SLOTS = [{"id": i, "is_processing": i == 0, "n_prompt_tokens": 5000 if i == 0 else 0,
          "next_token": [{"n_decoded": 100}] if i == 0 else [{}]} for i in range(4)]


class Net:
    """Stub localhost endpoints; records the url of every request. A value is None (nothing answers), an int (that
    HTTP status with no body), a str (200 with that text) or anything else (200 with it as JSON)."""

    def __init__(self, props=None, slots=None, metrics=None):
        self.values = {"/props": props, "/slots": slots, "/metrics": metrics}
        self.calls = []

    def get(self, url, timeout=1.0):
        self.calls.append(url)
        v = self.values["/" + url.rsplit("/", 1)[1]]
        if v is None:
            return None, ""
        if isinstance(v, int) and not isinstance(v, bool):
            return v, ""
        return 200, v if isinstance(v, str) else json.dumps(v)


def is_gpu_child(argv):
    """The GPU read's own child (gpus.read_gpus)."""
    return argv[1:2] == [gpus.__file__]


def answering(run, get, children=None):
    """`run` with the GPU child answering in this process, from the same stand-ins: `run` for lspci, `get` for a GET. `children`: a
    list that gets each child's argv."""
    def stand_in(argv, timeout=10):
        if is_gpu_child(argv):
            if children is not None:
                children.append(argv)
            return 0, gpus.answer(argv[2:], run, get) + "\n", ""
        return run(argv, timeout)
    return stand_in


def host_card(root, run, argv=(), expected=None):
    """The host card of a machine that is `root`'s sys and proc and nothing more, its commands `run`'s; `expected`: its
    `gpus` line in hosts.txt. The exit code and what it printed."""
    (root / "hosts.txt").write_text("vm1 purpose x\n" + ("" if expected is None else "vm1 gpus %s\n" % expected))
    out = io.StringIO()
    rc = host.main(list(argv), root=root, run=run, out=out, interval=0, globs=[], hosts_path=root / "hosts.txt")
    return rc, out.getvalue()


def run_main(root, net=None, lspci_line=LSPCI, argv=(), expected=None):
    lspci = lambda argv, timeout=10: (0, lspci_line + "\n" if argv[0] == "lspci" else "", "")
    text = host_card(root, answering(lspci, (net or Net()).get), argv, expected)[1]
    return text, blocks.parse(text)


@pytest.fixture(autouse=True)
def test_the_host_is_vm1(monkeypatch):
    monkeypatch.setenv("HK_HOST", "vm1")


def finding_keys(text):
    return sorted((s.level, s.key) for s in blocks.parse(text).findings)


GRAPH = {"metrics": ["host.cpu_pct", "host.mem_used_pct"], "names": ["CPU", "Memory"], "kinds": ["cpu", "memory"], "since": "24h"}


def graph(*gpus_of):
    """The card's graph with a line for each GPU, `(the end of its metric, its name)`."""
    return {**GRAPH, "metrics": GRAPH["metrics"] + ["host.gpu_busy_pct." + m for m, _ in gpus_of],
            "names": GRAPH["names"] + [n for _, n in gpus_of], "kinds": GRAPH["kinds"] + ["gpu"] * len(gpus_of)}


def rows_of(text):
    return text.split("```")[2].strip().split("\n\n")[0].splitlines()


def test_the_card_has_a_gpus_line_and_row_under_the_memorys_and_the_model_server_last(tmp_path):
    make_sys(tmp_path)
    make_proc(tmp_path, (4242, ".gufo-wrapped", GUFO))
    disk = tmp_path / "proc/self/mountinfo"    # a disk's row comes after the GPU's
    put(disk, "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n")
    net = Net(props={"total_slots": 4, "default_generation_settings": {"n_ctx": 131072}}, slots=SLOTS, metrics=METRICS)
    text, parsed = run_main(tmp_path, net)
    assert parsed.charts == [graph(("r9600d", "R9600D"))] and text.startswith("```chart\n")
    assert rows_of(text)[1:3] == ["| Memory | {{bar:25 memory}} | 25% | {{dim:750 KiB free}} |",
                                  "| R9600D | {{bar:12 gpu}} | 12% | 54 °C · {{dim:VRAM 67%}} |"]
    words = [part.strip() for part in text.split("```")[2].strip().split("\n\n")]
    assert words[-1] == "LLM Testmodel-9B-Test Q4Mix · gufo · 1/4 slots busy · ctx 5.1k/131k · 25 t/s · pp 800 t/s · mtp 70%"
    assert finding_keys(text) == []
    m = dict(parsed.metrics)
    assert (m["gpu_busy_pct.r9600d"], m["gpu_temp_c.r9600d"], m["gpu_power_w.r9600d"]) == (12, 54, 120)
    assert round(m["gpu_mem_used_pct.r9600d"], 1) == 66.6 and (m["gen_tps"], m["prompt_tps"], m["slots_busy"]) == (25, 800, 1)
    assert net.calls == ["http://127.0.0.1:8888/props", "http://127.0.0.1:8888/slots", "http://127.0.0.1:8888/metrics"]


def test_a_card_with_no_gpu_says_nothing_of_one_and_looks_for_no_model_server(tmp_path):
    """A process with a model server's name on such a host is most likely something else (a test's stand-in, another program)."""
    make_proc(tmp_path, (9, "llama-server", ("llama-server", "--port", "8080")))
    net = Net(props={}, slots=[], metrics="")
    children = []
    rc, text = host_card(tmp_path, answering(lambda argv, timeout=10: (0, "", ""), net.get, children), argv=["--detail"])
    parsed = blocks.parse(text)
    assert rc == 0 and [c["names"] for c in parsed.charts] == [GRAPH["names"], ["Received", "Sent"]]
    assert [r.split(" | ")[0] for r in rows_of(text)] == ["| CPU", "| Memory"]
    assert not re.search("GPU|LLM|gpu_", text.replace("no GPU", "")) and finding_keys(text) == [] and net.calls == []
    assert children == []    # and runs none for one
    # a `gpus` line of 0 expects no GPU and says to look here for a model server
    text = run_main(tmp_path, net, expected=0)[0]
    assert "LLM model · llama.cpp · 0/1 slots busy" in text and len(net.calls) == 3 and finding_keys(text) == []
    assert len(rows_of(text)) == 2


def test_an_amd_device_that_a_vm_holds_is_no_gpu_of_this_host(tmp_path):
    """It has no amdgpu hwmon: nothing is read of it, no child runs for it, and it takes no name from a GPU that is."""
    vm = make_sys(tmp_path) / "bus/pci/devices/0000:03:00.0"
    shutil.rmtree(vm / "hwmon")
    make_proc(tmp_path)
    asked, children = [], []
    lspci = lambda argv, timeout=10: asked.append(argv[0]) or (0, LSPCI + "\n", "")
    rc, text = host_card(tmp_path, answering(lspci, Net().get, children))
    assert rc == 0 and blocks.parse(text).charts == [GRAPH] and finding_keys(text) == []
    assert children == [] and "lspci" not in asked
    make_sys(tmp_path, bus="0000:43:00.0", card=2)    # a GPU of the same name beside it
    text = host_card(tmp_path, answering(lspci, Net().get, children))[1]
    assert [r.split(" | ")[0] for r in rows_of(text)[2:]] == ["| R9600D"] and len(children) == 1


def unread(text):
    """The keys a run could not look at, and the findings it prints."""
    parsed = blocks.parse(text)
    return sorted(parsed.unknown), [(f.level, f.key, f.text) for f in parsed.findings]


@pytest.mark.parametrize("answer, said", [
    ((0, "nonsense\n", ""), "the read failed"), ((0, "", ""), "the read failed"), ((0, "5\n", ""), "the read failed"),
    ((0, "[[], []]\n", ""), "the read failed"), ((-9, "", ""), "the read failed"), ((124, "", ""), "no answer in 15 s"),
    ((1, "", "Traceback (most recent call last):\n  File x\nKeyError: 'x'\n"), "the read failed (KeyError: 'x')"),
    ((126, "", "[Errno 12] Cannot allocate memory"), "the read failed ([Errno 12] Cannot allocate memory)")])
def test_a_gpu_child_with_no_answer_costs_the_card_its_gpus_alone(tmp_path, answer, said):
    """No answer is no sign that the GPUs are gone: a warn says so, as of a mount that could not be read, and the keys
    their reading decides are unknown. The run is whole, so the card's other findings open and close as ever."""
    make_sys(tmp_path)
    make_proc(tmp_path, (1, "llama-server", ("llama-server",)))
    run = lambda argv, timeout=10: answer if is_gpu_child(argv) else (0, "", "")
    for argv in ((), ("--detail",)):
        rc, text = host_card(tmp_path, run, argv, expected=2)
        parsed = blocks.parse(text)
        assert rc == 0 and unread(text) == (["gpu-temp:03:00.0", "model-server", "no-gpu"],
                                           [("warn", "gpu-read", "the GPUs could not be read: " + said)]), text
        assert parsed.charts[0] == GRAPH and [r.split(" | ")[0] for r in rows_of(text)] == ["| CPU", "| Memory"]
        assert "LLM" not in text and "### GPUs" not in text and not [m for m in parsed.metrics if m.startswith("gpu_")]
    assert host_card(tmp_path, answering(lambda argv, timeout=10: (0, "", ""), Net().get))[0] == 0    # it is the child


def test_a_gpu_read_that_never_answers_ends_with_its_child(tmp_path, monkeypatch):
    """A GPU's sensor that never answers, a FIFO that nothing writes: the real child is ended after CHILD_S, and the card
    stands."""
    make_sys(tmp_path)
    make_proc(tmp_path)
    sensor = tmp_path / "sys/bus/pci/devices/0000:03:00.0/hwmon/hwmon3/temp1_input"
    sensor.unlink()
    os.mkfifo(str(sensor))    # an open for reading waits for a writer
    monkeypatch.setattr(gpus, "CHILD_S", 2)
    monkeypatch.setenv("PYTHONPATH", str(HK / "tools" / "_lib"))
    run = lambda argv, timeout=10: host.run_cmd(argv, timeout) if is_gpu_child(argv) else (0, "", "")
    started = time.monotonic()
    rc, text = host_card(tmp_path, run)
    assert time.monotonic() - started < 20
    assert rc == 0 and "| CPU |" in text
    assert unread(text)[1] == [("warn", "gpu-read", "the GPUs could not be read: no answer in 2 s")]


def test_two_gpus_have_a_line_a_row_and_metrics_each(tmp_path):
    make_sys(tmp_path, busy=40)
    make_sys(tmp_path, bus="0000:c5:00.0", busy=7, gtt_used=GIB, gtt_total=96 * GIB, vram_used=0, vram_total=GIB, card=2)
    make_proc(tmp_path)
    ids = {"03:00.0": LSPCI, "c5:00.0": APU}

    def of(**lines):
        lspci = lambda argv, timeout=10: (0, {**ids, **lines}.get(argv[-1][5:], "") + "\n", "") if argv[0] == "lspci" else (0, "", "")
        text = host_card(tmp_path, answering(lspci, Net().get), argv=["--detail"])[1]
        return text, blocks.parse(text)
    text, parsed = of()
    assert parsed.charts[0] == graph(("r9600d", "R9600D"), ("780m", "780M"))
    assert rows_of(text)[2:] == ["| R9600D | {{bar:40 gpu}} | 40% | 54 °C · {{dim:VRAM 67%}} |", "| 780M | {{bar:7 gpu}} | 7% | 54 °C · {{dim:GTT 1%}} |"]
    m = dict(parsed.metrics)
    assert (m["gpu_busy_pct.r9600d"], m["gpu_busy_pct.780m"]) == (40, 7)
    # two of one name: the bus order says which is the second, in every word and every metric
    text, parsed = of(**{"c5:00.0": LSPCI})
    assert parsed.charts[0] == graph(("r9600d", "R9600D"), ("r9600d_2", "R9600D #2"))
    assert [r.split(" | ")[0] for r in rows_of(text)[2:]] == ["| R9600D", "| R9600D #2"]
    # in the detail a line each in the graphs of the temperatures, the watts and the memory, both pink: the second is dashed there
    others = [(m.partition(".")[2], n, c) for m, n, c in zip(*(parsed.charts[1][k] for k in ("metrics", "names", "colors"))) if ".gpu_" in m]
    assert others == [("gpu_temp_c.r9600d", "R9600D", "pink"), ("gpu_temp_c.r9600d_2", "R9600D #2", "pink"),
                      ("gpu_power_w.r9600d", "R9600D", "pink"), ("gpu_power_w.r9600d_2", "R9600D #2", "pink"),
                      ("gpu_mem_used_pct.r9600d", "R9600D VRAM used", "pink"), ("gpu_mem_used_pct.r9600d_2", "R9600D #2 GTT used", "pink")]
    ends = {name.partition(".")[2] for name in parsed.metrics if name.startswith("gpu_")}
    assert ends == {"r9600d", "r9600d_2"} and "| R9600D #2 | 54 °C |" in text


def test_the_second_of_one_name_keeps_it_while_the_first_gives_no_reading(tmp_path):
    first = make_sys(tmp_path)
    make_sys(tmp_path, bus="0000:43:00.0", card=2)
    make_proc(tmp_path)
    for name in ("temp1_input", "temp2_input"):
        (first / "bus/pci/devices/0000:03:00.0/hwmon/hwmon3" / name).unlink()
    text, parsed = run_main(tmp_path, expected=2)
    assert [r.split(" | ")[0] for r in rows_of(text)[2:]] == ["| R9600D #2"]
    assert parsed.charts == [graph(("r9600d_2", "R9600D #2"))] and "gpu_temp_c.r9600d_2" in dict(parsed.metrics)
    assert finding_keys(text) == [("warn", "no-gpu")]


@pytest.mark.parametrize("expected, found, said", [(None, 0, None), (1, 1, None), (0, 0, None), ("some", 0, None),
                                                   (1, 0, "no AMD GPU with amdgpu hwmon readings found, 1 expected (hosts.txt)"),
                                                   (2, 1, "1 AMD GPU with amdgpu hwmon readings found, 2 expected (hosts.txt)")])
def test_fewer_gpus_than_hosts_txt_expects_is_a_warn(tmp_path, expected, found, said):
    if found:
        make_sys(tmp_path)
    make_proc(tmp_path)
    parsed = run_main(tmp_path, expected=expected)[1]
    assert [(f.level, f.key, f.text) for f in parsed.findings] == ([("warn", "no-gpu", said)] if said else [])


def test_gpu1_prefers_gtt_over_the_carved_vram(tmp_path):
    make_sys(tmp_path, bus="0000:c5:00.0", vram_used=int(0.5 * GIB), vram_total=int(0.5 * GIB),
             gtt_used=int(54.2 * GIB), gtt_total=96 * GIB, power_uw=40_000_000, edge=48000, hot=None)
    make_proc(tmp_path, (7, ".gufo-wrapped", GUFO))
    text, parsed = run_main(tmp_path, Net(props={}, slots=[], metrics=""), lspci_line=APU)
    assert "| 780M | {{bar:12 gpu}} | 12% | 48 °C · {{dim:GTT 56%}} |\n" in text
    assert round(dict(parsed.metrics)["gpu_mem_used_pct.780m"], 1) == 56.5
    assert "LLM Testmodel-9B-Test Q4Mix · gufo · 0/4 slots busy · ctx 0/131k" in text    # slots from --sessions, ctx from --context


def test_a_card_with_memory_chips_of_its_own_shows_those_however_much_of_the_hosts_it_may_map(tmp_path):
    """A small card in a host with much memory may map more than twice its own (8 GiB and 40): the driver names the chips'
    maker for a card that has some, and nothing, or "unknown", for an APU."""
    for vendor, kind in (("hynix", "VRAM"), ("", "GTT"), ("unknown", "GTT"), (None, "GTT")):
        sub = tmp_path / ("v" + str(vendor))
        sub.mkdir()
        sys_root = make_sys(sub, vram_used=GIB, vram_total=8 * GIB, gtt_used=0, gtt_total=40 * GIB)
        if vendor is not None:
            put(sys_root / "bus/pci/devices/0000:03:00.0/mem_info_vram_vendor", vendor + "\n")
        make_proc(sub)
        text, parsed = run_main(sub)
        assert rows_of(text)[2].endswith("{{dim:%s}} |" % {"VRAM": "VRAM 12%", "GTT": "GTT 0%"}[kind]), vendor
        assert dict(parsed.metrics)["gpu_mem_used_pct.r9600d"] == {"VRAM": 12.5, "GTT": 0}[kind]


def test_a_card_is_named_by_its_own_device_and_revision_and_by_lspci_where_the_list_has_none(tmp_path):
    """Models that share a device number share an lspci line, which names them all."""
    line = "03:00.0 VGA compatible controller: Advanced Micro Devices, Inc. [AMD/ATI] Navi 23 [Radeon RX 6600/6600 XT/6600M] (rev c3)"
    sys_root = make_sys(tmp_path)
    ids = tmp_path / "amdgpu.ids"
    ids.write_text("# device_id,\trevision_id,\tproduct_name\n1.0.0\n73FF,\tC1,\tAMD Radeon RX 6600 XT\n73FF,\tC3,\tAMD Radeon RX 6600M\n"
                   "15E7,\tC1,\tAMD Radeon Graphics\n1900,\tC4,\tAMD Radeon 780M Graphics\n")
    def name(device, revision, lspci=line):
        put(sys_root / "bus/pci/devices/0000:03:00.0/device", device + "\n")
        put(sys_root / "bus/pci/devices/0000:03:00.0/revision", revision + "\n")
        return gpus.collect_cards(sys_root, lambda argv, timeout: (0, lspci + "\n", ""), str(ids))[0]["name"]
    assert [name("0x73ff", "0xc3"), name("0x1900", "0xc4"), name("0x73ff", "0xc7")] == ["RX 6600M", "780M", "RX 6600"]
    # the longest names the list holds are 42 characters: whole, and the metric of a second one is not cut either
    ids.write_text("73FF,\tC3,\tAMD Ryzen Embedded V1807B with Radeon Vega Gfx\n")
    assert name("0x73ff", "0xc3") == "Ryzen Embedded V1807B with Radeon Vega Gfx"
    ids.write_text("73FF,\tC3,\tAMD %s\n" % ("N" * 60))
    assert name("0x73ff", "0xc3") == "N" * 44 + "…" and len("gpu_mem_used_pct." + "n" * 45 + "_2") == 64
    ids.unlink()
    assert name("0x73ff", "0xc3") == "RX 6600"
    for sku in ("Radeon PRO W7700", "Radeon Pro W7900"):
        assert name("0x73ff", "0xc3", "03:00.0 Display controller: AMD [AMD/ATI] Navi 32 [%s] (rev 00)" % sku) == sku.replace("Radeon ", "")


def test_a_card_that_says_little_has_a_row_with_no_bar_and_no_line(tmp_path):
    assert gpus.rows([{"name": "GPU", "activity": None, "vram_used": GIB, "vram_total": None}]) == [("GPU", "", "-", "")]
    make_sys(tmp_path, busy=None, power_uw=None)
    make_proc(tmp_path)
    text, parsed = run_main(tmp_path, lspci_line="03:00.0 VGA: AMD [a|b {{bar:5}}]")
    assert rows_of(text)[2] == "| a\\|b { {bar:5} } |  | - | 54 °C · {{dim:VRAM 67%}} |"    # a name is text
    assert parsed.charts == [GRAPH] and not [m for m in parsed.metrics if m.startswith(("gpu_busy", "gpu_power"))]


def test_detail_view_has_the_graph_the_other_charts_and_every_sensor(tmp_path):
    make_sys(tmp_path, extra={"fan1_input": 890, "pwm1": 38, "pwm1_min": 0, "pwm1_max": 255,
                              "freq1_input": 41_000_000, "freq2_input": 96_000_000})
    make_proc(tmp_path)
    text, parsed = run_main(tmp_path, argv=["--detail"])
    assert "| GPU | Edge | Hotspot | Memory | Busy | Power | Memory used | Fan | Core / memory clock |" in text
    assert "| R9600D | 54 °C | 61 °C | 70 °C | 12% | 120 W | 21.3 of 32.0 GiB VRAM | 890 rpm 15% | 41 / 96 MHz |" in text
    lines = [("host.gpu_temp_c.r9600d", "R9600D", "pink"), ("host.gpu_power_w.r9600d", "R9600D", "pink"),
             ("host.gpu_mem_used_pct.r9600d", "R9600D VRAM used", "pink")]
    speed = [("host.gen_tps", "Tokens a second", "pink")]
    net = [("host.net_rx_bps", "Received", "lime"), ("host.net_tx_bps", "Sent", "blue")]
    of = lambda lines: dict(zip(("metrics", "names", "colors"), map(list, zip(*lines))), since="24h")
    assert parsed.charts == [graph(("r9600d", "R9600D")), of(lines + net)]
    card = run_main(tmp_path)
    assert "### GPUs" not in card[0] and card[1].charts == parsed.charts[:1]    # the card's own view stays short
    make_proc(tmp_path, (4242, ".gufo-wrapped", GUFO))    # and a model server's speed, of what this run stores
    drawn = run_main(tmp_path, Net(props={}, slots=SLOTS, metrics=METRICS), argv=["--detail"])[1]
    assert drawn.charts[1] == of(lines + speed + net)
    assert {m.partition(".")[2] for c in drawn.charts for m in c["metrics"]} <= set(dict(drawn.metrics))


def test_detail_sensors_survive_a_card_that_reports_little(tmp_path):
    make_sys(tmp_path, hot=None, mem=None, busy=7, vram_total=None, gtt_used=None, extra={"freq1_input": 600_000_000, "fan1_input": 1200})
    make_proc(tmp_path)
    text = run_main(tmp_path, lspci_line=APU, argv=["--detail"])[0]
    assert "| 780M | 54 °C | - | - | 7% | 120 W | 21.3 GiB VRAM | 1200 rpm | 600 MHz |" in text
    make_sys(tmp_path / "idle", extra={"freq1_input": 41_000_000, "freq2_input": 45_000_000})
    make_proc(tmp_path / "idle")
    assert "| 41 / 45 MHz (idle) |" in run_main(tmp_path / "idle", argv=["--detail"])[0]


def test_model_server_not_answering_is_warn(tmp_path):
    make_sys(tmp_path)
    make_proc(tmp_path, (9, "llama-server", ("/usr/bin/llama-server", "--port", "8080", "-m", "/m/x-Q4_K_M.gguf")))
    text, parsed = run_main(tmp_path, Net())    # every endpoint answers nothing
    assert finding_keys(text) == [("warn", "model-server")]
    assert "the llama.cpp on port 8080 is running but its HTTP API does not answer" in text
    assert "LLM x Q4_K_M · llama.cpp · {{warn:not answering}}" in text
    assert not {"gen_tps", "prompt_tps", "slots_busy"} & dict(parsed.metrics).keys()


def test_http_error_statuses_are_answers_not_silence(tmp_path):
    make_proc(tmp_path, (9, "llama-server", ("/usr/bin/llama-server", "--port", "8080", "--api-key", "SECRET-KEY", "-m", "/m/x-Q4_K_M.gguf")))
    make_sys(tmp_path)
    text, parsed = run_main(tmp_path, Net(props=503, slots=503, metrics=503))    # loading a model
    assert "LLM x Q4_K_M · llama.cpp · loading" in text and finding_keys(text) == []
    text, parsed = run_main(tmp_path, Net(props=401, slots=403, metrics=401))    # a key is asked for
    assert "LLM x Q4_K_M · llama.cpp · wants an API key" in text and finding_keys(text) == []
    assert "SECRET-KEY" not in text and "gen_tps" not in dict(parsed.metrics)
    text, _ = run_main(tmp_path, Net(props=None, slots=503, metrics=503))    # mixed: still there
    assert finding_keys(text) == [] and "loading" in text
    text, _ = run_main(tmp_path, Net(props=404, slots=404, metrics=404))
    assert finding_keys(text) == [] and "unexpected HTTP answer" in text
    # M6: no usable 2xx data and any 401/403 is a key asked for, whatever else answered
    for net in (Net(props=401, slots=None, metrics=503), Net(props=401, slots=404, metrics=401),
                Net(props="<html>not json</html>", slots=401, metrics=401)):
        text, _ = run_main(tmp_path, net)
        assert finding_keys(text) == [] and "wants an API key" in text, net.values
    text, _ = run_main(tmp_path, Net(props={"model_alias": "x"}, slots=401, metrics=401))
    assert "wants an API key" not in text    # /props answered: there is something to show
    text, _ = run_main(tmp_path, Net())    # a refused port or a timeout: the real warn
    assert finding_keys(text) == [("warn", "model-server")]


def test_http_get_treats_a_status_as_an_answer_and_a_refusal_as_silence():
    import http.server

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append(self.path)
            code = {"/ok": 200, "/loading": 503, "/nokey": 401, "/long": 200, "/longest": 200, "/moved": 302}[self.path]
            body = b'{"error": "Loading model"}' if code == 503 else b"[]"
            body += b" " * {"/longest": gpus.REPLY_MAX - 2, "/long": gpus.REPLY_MAX - 1}.get(self.path, 0)
            self.send_response(code)
            if code == 302:
                self.send_header("Location", "/ok")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    asked = []
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = "http://127.0.0.1:%d" % srv.server_port
        assert gpus.http_get(base + "/moved") == (302, "") and asked == ["/moved"]    # where it points is not asked
        assert gpus.http_get(base + "/longest", timeout=10)[1].strip() == "[]"
        assert gpus.http_get(base + "/long", timeout=10) == (200, "")    # a byte over: not read as one
        assert gpus.http_get(base + "/ok") == (200, "[]")
        assert gpus.http_get(base + "/loading") == (503, "") and gpus.http_get(base + "/nokey") == (401, "")    # bodies unread
        assert gpus.json_of(*gpus.http_get(base + "/loading")) is None and gpus.json_of(*gpus.http_get(base + "/ok")) == []
    finally:
        srv.shutdown()
        srv.server_close()
    assert gpus.http_get(base + "/ok", timeout=0.5) == (None, "")    # refused


def test_a_process_that_merely_names_llama_server_is_not_a_server(tmp_path, monkeypatch):
    """And its command line isn't read: such a read can wait behind a container that is at its memory's limit."""
    proc = make_proc(tmp_path, (1, "journalctl", ("journalctl", "-fu", "llama-server")),
                     (2, "watch", ("watch", "pidof", "llama-server")), (3, "tail", ("/usr/bin/tail", "-f", "/var/log/llama-server")),
                     (4, "main", ("server", "--port", "8082")), (5, "bash", ("/opt/bin/llama-server", "--port", "8083")))
    for pid, exe in ((1, "/usr/bin/journalctl"), (4, "/opt/bin/llama-server"), (5, "/usr/bin/bash")):
        (proc / str(pid) / "exe").symlink_to(exe)    # 4 runs the server's program under another name: counts; 5 only says so
    read = []
    real = gpus.hktool.read_cmdline
    monkeypatch.setattr(gpus.hktool, "read_cmdline", lambda pid, *a: read.append(pid) or real(pid, *a))
    models = gpus.collect_models(gpus.find_servers(proc), Net(props={}, slots=[], metrics="").get)
    assert [m["port"] for m in models] == [8082] and read == ["4"]
    sub = tmp_path / "only"
    sub.mkdir()
    make_sys(sub)
    make_proc(sub, (1, "journalctl", ("journalctl", "-fu", "llama-server")))
    text, _ = run_main(sub)
    assert "LLM" not in text and finding_keys(text) == []


def test_one_endpoint_answering_is_enough(tmp_path):
    make_sys(tmp_path)
    make_proc(tmp_path, (9, "llama-server", ("llama-server", "--port", "8080", "--parallel", "2")))
    text, _ = run_main(tmp_path, Net(props=None, slots=None, metrics="llamacpp:prompt_tokens_total 1\n"))
    assert finding_keys(text) == [] and "0/2 slots busy" in text


def test_red_temperatures_are_warns_per_card(tmp_path):
    for fields, hit in (({"edge": 91000}, False), ({"edge": 92000}, True), ({"hot": 105000}, True), ({"hot": 104000}, False),
                        ({"mem": 100000}, True)):
        sub = tmp_path / ("c%s" % list(fields.items())[0][1])
        sub.mkdir()
        make_sys(sub, **{"edge": 50000, "hot": 60000, "mem": 70000, **fields})
        make_proc(sub)
        text, _ = run_main(sub)
        assert finding_keys(text) == ([("warn", "gpu-temp:03:00.0")] if hit else []), fields
    assert "GPU R9600D memory is 100 °C, at or above the 100 °C red line" in text


def test_two_servers_on_one_port_are_one(tmp_path):
    make_sys(tmp_path)
    make_proc(tmp_path, (1, "llama-server", ("llama-server", "--port=8081")),
                     (2, "llama-server", ("llama-server", "--port", "08081")))
    net = Net(props={"total_slots": 1}, slots=[], metrics="")
    text, _ = run_main(tmp_path, net)
    assert text.count("LLM ") == 1 and len(net.calls) == 3


def test_no_file_a_command_line_names_is_opened(tmp_path, monkeypatch):
    keyfile = tmp_path / "key"
    keyfile.write_text("file-key\n")
    argv = ("llama-server", "--api-key-file", str(keyfile), "-m", str(keyfile))    # no --api-key beside it
    make_sys(tmp_path)
    make_proc(tmp_path, (1, "llama-server", argv))
    opened, real = [], open
    monkeypatch.setattr("builtins.open", lambda path, *a, **k: opened.append(str(path)) or real(path, *a, **k))
    text, _ = run_main(tmp_path, Net(props=401, slots=401, metrics=401))
    assert "wants an API key" in text and finding_keys(text) == []
    assert any("cmdline" in p for p in opened) and str(keyfile) not in opened
    assert "file-key" not in text


@pytest.mark.parametrize("port", ["", "80 [x] y", "0", "65536", "123456", "-1", "\u0668\u0660", "\u00b2", "8080@example.net"])
def test_a_port_that_is_none_is_no_server(tmp_path, port):
    make_sys(tmp_path)
    make_proc(tmp_path, (1, "llama-server", ("llama-server", "--port=" + port)))
    net = Net()
    text, _ = run_main(tmp_path, net)
    assert net.calls == ([] if port else ["http://127.0.0.1:8080/" + p for p in ("props", "slots", "metrics")])    # none named
    assert finding_keys(text) == ([] if port else [("warn", "model-server")]) and ("LLM" in text) != bool(port)


ODD = [None, True, -1, 0.5, "many", "9" * 5000, [], [1], {}, {"n_ctx": "x"}, "1e999", 1 << 70, "Infinity"]


@pytest.mark.parametrize("odd", ODD, ids=[repr(o)[:12] for o in ODD])
def test_a_reply_of_odd_values_shows_what_it_can(tmp_path, odd):
    """Each field of each reply in turn is a value of another kind: the card stands, with what the rest says."""
    keys = ("total_slots", "model_path", "model_alias", "model_ftype", "default_generation_settings")
    nets = [Net(props={"model_path": "/m/x-Q4_K_M.gguf", key: odd}, slots=SLOTS, metrics=METRICS) for key in keys]
    nets += [Net(props={"default_generation_settings": {"n_ctx": odd}}, slots=[
        {"is_processing": odd, "n_prompt_tokens": odd, "next_token": odd}, {"next_token": [odd]}, {"next_token": {"n_decoded": odd}}, odd],
        metrics="llamacpp:prompt_tokens_total %s\nllamacpp:prompt_seconds_total 1e-300\nx y\n" % json.dumps(odd))]
    nets += [Net(props=odd if isinstance(odd, (list, dict)) else [odd], slots=odd if isinstance(odd, list) else {"a": odd}, metrics="")]
    make_sys(tmp_path)
    make_proc(tmp_path, (1, "llama-server", ("llama-server", "-c", str(odd))))
    for net in nets:
        text, parsed = run_main(tmp_path, net)
        assert "| R9600D |" in text and text.count("LLM ") == 1 and parsed.bad_lines == [], net.values
        assert finding_keys(text) == [], net.values


@pytest.mark.parametrize("body", ["[" * 200000, "Infinity", '{"total_slots": 1e999}', '{"total_slots": %s}' % ("9" * 5000)],
                         ids=["nested", "infinity", "too large", "too long"])
def test_json_no_reader_takes_is_an_answer_not_read(tmp_path, body):
    make_sys(tmp_path)
    make_proc(tmp_path, (1, "llama-server", ("llama-server",)))
    text, _ = run_main(tmp_path, Net(props=body, slots=body, metrics=body))
    assert "| R9600D |" in text and text.count("LLM ") == 1 and finding_keys(text) == []


def test_a_server_that_never_ends_its_reply_takes_no_other_servers_time(tmp_path, monkeypatch):
    monkeypatch.setattr(gpus, "ASK_S", 0.5)
    make_sys(tmp_path)
    make_proc(tmp_path, (1, "llama-server", ("llama-server", "--port", "9001")),
              (2, "llama-server", ("llama-server", "--port", "9002", "-m", "/m/x-Q4_K_M.gguf")))
    net, held = Net(props={"total_slots": 2}, slots=[], metrics=METRICS), threading.Event()

    def get(url, timeout=1.0):
        if ":9001/" in url:
            held.wait(30)
        return asked(url)
    net.get, asked, t0 = get, net.get, time.monotonic()
    try:
        text = run_main(tmp_path, net)[0]
        assert time.monotonic() - t0 < 20    # it left the held one behind (held for 30 s)
    finally:
        held.set()
    assert "LLM x Q4_K_M · llama.cpp · 0/2 slots busy" in text
    assert "the llama.cpp on port 9001 is running but its HTTP API does not answer" in text


def test_only_so_many_servers_are_asked_the_oldest_first(tmp_path):
    n = gpus.SERVERS_MAX
    make_sys(tmp_path)
    make_proc(tmp_path, *((pid, "llama-server", ("llama-server", "--port", str(9000 + pid))) for pid in range(1, n + 4)))
    net = Net(props={}, slots=[], metrics="")
    text, _ = run_main(tmp_path, net)
    assert {int(u.split(":")[2].split("/")[0]) for u in net.calls} == set(range(9001, 9001 + n))
    assert "LLM 3 more not asked" in text and text.count("LLM ") == n + 1


def test_how_much_a_run_takes_in(tmp_path, monkeypatch):
    """The numbers the card's time limit was measured with, and each reply's metrics read once."""
    assert (gpus.REPLY_MAX, gpus.SERVERS_MAX, gpus.ASK_S, gpus.CHILD_S) == (256 * 1024, 8, 5, 15)
    make_sys(tmp_path)
    make_proc(tmp_path, *((pid, "llama-server", ("llama-server", "--port", str(9000 + pid))) for pid in (1, 2)))
    calls, real = [], gpus.parse_metrics
    monkeypatch.setattr(gpus, "parse_metrics", lambda text: calls.append(text) or real(text))
    text, _ = run_main(tmp_path, Net(props=404, slots=404, metrics=METRICS))
    assert len(calls) == 2 and text.count("0/1 slots busy") == 2    # /metrics alone is something to show


def test_model_names_are_one_line_of_text(tmp_path):
    make_sys(tmp_path)
    make_proc(tmp_path, (1, "llama-server", ("llama-server", "--port", "8080", "--alias", "bad`\n```status\nfail [x] boom")))
    text, parsed = run_main(tmp_path, Net(props={"model_alias": "bad`\n```status\nfail [x] boom"}, slots=[], metrics=""))
    assert [s.key for s in parsed.findings] == []
    assert len([ln for ln in text.splitlines() if ln.startswith("LLM ")]) == 1


def test_only_the_start_of_a_command_line_is_read(tmp_path):
    """A process chooses how long its command line is; what every card reads of one is its first 64 KiB."""
    argv = ("llama-server", "--port", "9100", "--alias", "x" * 70000, "--port", "9200")
    net = Net(props={}, slots=[], metrics="")
    make_sys(tmp_path)
    make_proc(tmp_path, (1, "llama-server", argv))
    run_main(tmp_path, net)
    assert {u.split(":")[2].split("/")[0] for u in net.calls} == {"9100"}


def test_a_closed_or_unreadable_proc_is_an_empty_answer(tmp_path):
    assert gpus.find_servers(tmp_path / "missing") == [] and gpus.collect_models([]) == []
    assert gpus.collect_cards(tmp_path / "missing", None) == []


def test_a_card_with_a_gpu_on_python_39(tmp_path):
    """The card and its GPU child on 3.9: the child is real, with a stand-in lspci on its PATH."""
    py = py39()
    if py is None:
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    make_sys(tmp_path)
    make_proc(tmp_path, (1, "llama-server", ("llama-server", "--port", "1", "--parallel", "2")))
    lspci = tmp_path / "bin" / "lspci"
    put(lspci, "#!/bin/sh\necho '%s'\n" % LSPCI)
    lspci.chmod(0o755)
    shim = textwrap.dedent('''
        import sys
        sys.path.insert(0, %(lib)r)
        sys.path.insert(0, %(tests)r)
        from hk_testlib import load_run
        mod = load_run("host")
        run = lambda argv, timeout=10: mod.run_cmd(argv, timeout) if argv[1:2] == [mod.gpus.__file__] else (0, "", "")
        mod.main([], root=%(root)r, run=run, interval=0, globs=[])
    ''') % {"lib": str(HK / "tools" / "_lib"), "tests": str(HK / "tests"), "root": str(tmp_path)}
    env = dict(os.environ, HK_HOST="vm1", PYTHONPATH=str(HK / "tools" / "_lib"), PATH="%s:%s" % (lspci.parent, os.environ["PATH"]))
    r = subprocess.run([py, "-c", shim], capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stderr
    assert "| R9600D | {{bar:12 gpu}} | 12% | 54 °C · {{dim:VRAM 67%}} |" in r.stdout and "warn [model-server]" in r.stdout


def test_the_gpu_child_runs_from_the_shipped_tar_on_python_39(tmp_path):
    """As the runner ships and starts it: the tool's files in a temp folder, the child finding hktool beside itself. A stub
    stands for `run`, so that nothing of this machine is read: it has the child read a fixture's root."""
    py = py39()
    if py is None:
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    make_sys(tmp_path)
    make_proc(tmp_path)
    put(tmp_path / "bin" / "lspci", "#!/bin/sh\necho '%s'\n" % LSPCI)
    (tmp_path / "bin" / "lspci").chmod(0o755)
    (tmp_path / "bin" / "python3").symlink_to(py)    # what the stub's first line finds
    stub = tmp_path / "stub"
    put(stub, "#!/usr/bin/env python3\nimport gpus\nfrom hktool import run_cmd\n"
              "print(gpus.read_gpus(run_cmd, %r, False))\n" % str(tmp_path))
    stub.chmod(0o755)
    tool = load_tools(HK / "tools", ["vm1"], local="vm1")["host"]
    tar = runner.bundle({**tool_files(tool), "run": stub}, overlay_files([HK / "tools" / "_lib"]), [], "vm1")
    argv = [py, "-I", "-c", runner.WRAPPER, "30", "vm1", "host", "0", "0", str(runner.READ_DATA_MAX)]
    env = dict(os.environ, PATH="%s:%s" % (tmp_path / "bin", os.environ["PATH"]))
    env.pop("PYTHONPATH", None)
    r = subprocess.run(argv, input=tar, capture_output=True, env=env, timeout=90)
    assert r.returncode == 0 and "'name': 'R9600D'" in r.stdout.decode("utf-8", "replace"), (r.returncode, r.stdout, r.stderr)


def test_temperatures_are_amber_at_the_red_line_and_slots_stay_plain(tmp_path):
    assert gpus.temp_text(91, "edge") == "91 °C" and gpus.temp_text(92, "edge") == "{{warn:92 °C}}"
    assert gpus.temp_text(104, "hotspot") == "104 °C" and gpus.temp_text(105, "hotspot") == "{{warn:105 °C}}"
    sub = tmp_path / "hot"
    sub.mkdir()
    make_sys(sub, edge=92000, hot=100000, mem=70000)
    make_proc(sub)
    text, _ = run_main(sub, argv=["--detail"])
    assert "| R9600D | {{bar:12 gpu}} | 12% | {{warn:92 °C}} ·" in text and "| {{warn:92 °C}} | 100 °C | 70 °C |" in text
    assert "· 2/2 slots busy" in gpus.model_line({"name": "m", "engine": "e", "state": "ok", "slots_total": 2,
                                                 "slots_busy": 2})    # busy is no finding

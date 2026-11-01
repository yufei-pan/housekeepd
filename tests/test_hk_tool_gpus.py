"""The GPUs and models card (housekeepd/tools/gpus/run): hwstat's GUEST_PY probe and its GPU/LLM lines, read from a fake
/sys and /proc and stubbed localhost endpoints (nothing is probed for real; only GET requests are ever made)."""
import io
import json
import os
import subprocess
import textwrap

import pytest

from hk_testlib import HK, load_run, py39
from hkcore import blocks

gpus = load_run("gpus")
GIB = 1024 ** 3
LSPCI = "03:00.0 Display controller: Advanced Micro Devices, Inc. [AMD/ATI] Navi 48 [Radeon AI PRO R9600D]"
APU = "c5:00.0 Display controller: Advanced Micro Devices, Inc. [AMD/ATI] Phoenix1 [Radeon 780M Graphics]"


def put(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(str(text))


def make_sys(tmp_path, bus="0000:03:00.0", edge=54000, hot=61000, mem=70000, power_uw=120_000_000,
             vram_used=int(21.3 * GIB), vram_total=32 * GIB, gtt_used=1 * GIB, gtt_total=16 * GIB, busy=12):
    root = tmp_path / "sys"
    dev = root / "bus/pci/devices" / bus
    put(dev / "vendor", "0x1002\n")
    put(dev / "class", "0x030000\n")
    put(dev / "hwmon/hwmon3/name", "amdgpu\n")
    for name, value in (("temp1_input", edge), ("temp2_input", hot), ("temp3_input", mem), ("power1_average", power_uw)):
        if value is not None:
            put(dev / "hwmon/hwmon3" / name, "%s\n" % value)
    for name, value in (("gpu_busy_percent", busy), ("mem_info_vram_used", vram_used), ("mem_info_vram_total", vram_total),
                        ("mem_info_gtt_used", gtt_used), ("mem_info_gtt_total", gtt_total)):
        put(dev / name, "%s\n" % value)
    card = root / "class/drm/card1"
    card.mkdir(parents=True)
    (card / "device").symlink_to(dev)
    return root


def make_proc(tmp_path, *procs):
    """procs: (pid, comm, argv)."""
    root = tmp_path / "proc"
    root.mkdir(exist_ok=True)
    for pid, comm, argv in procs:
        put(root / str(pid) / "comm", comm + "\n")
        (root / str(pid) / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
    (root / "meminfo").write_text("MemTotal: 1 kB\n")
    return root


GUFO = ("/bin/gufo", "serve", "--host", "0.0.0.0", "--port", "8888", "--sessions", "4", "--api-key", "k-1,k-2", "llm",
        "--model", "/hub/Testmodel-9B-Uncensored-LLM-Q4Mix.gguf", "--context", "131072")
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
    """Stub localhost endpoints; records (url, key) of every request."""

    def __init__(self, props=None, slots=None, metrics=None):
        self.props, self.slots, self.metrics, self.calls = props, slots, metrics, []

    def get_text(self, url, timeout=1.0, key=None):
        self.calls.append((url, key))
        return self.metrics


def net_json(net):
    def get_json(url, timeout=1.0, key=None):
        net.calls.append((url, key))
        return net.props if url.endswith("/props") else net.slots
    return get_json


def run_main(tmp_path, sys_root, proc_root, net=None, lspci_line=LSPCI):
    net = net or Net()
    out = io.StringIO()
    assert gpus.main([], sys_root=sys_root, proc_root=proc_root, lspci=lambda bus: lspci_line,
                     get_json=net_json(net), get_text=net.get_text, out=out) == 0
    return out.getvalue(), blocks.parse(out.getvalue())


def finding_keys(text):
    return sorted((s.level, s.key) for s in blocks.parse(text).findings)


def test_vm1_card_and_model_lines_from_a_guest_fixture(tmp_path):
    sys_root = make_sys(tmp_path)
    proc = make_proc(tmp_path, (4242, ".gufo-wrapped", GUFO))
    net = Net(props={"total_slots": 4, "default_generation_settings": {"n_ctx": 131072}}, slots=SLOTS, metrics=METRICS)
    text, parsed = run_main(tmp_path, sys_root, proc, net)
    assert "GPU R9600D · 54 °C · 120 W · VRAM 21.3/32.0 GiB" in text
    assert "LLM Testmodel-9B-LLM Q4Mix · llm · 1/4 slots busy · ctx 5.1k/131k · 25 t/s · pp 800 t/s · mtp 70%" in text
    assert finding_keys(text) == []
    m = dict(parsed.metrics)
    assert m["gpu_temp_c"] == 54 and m["gpu_power_w"] == 120 and m["gen_tps"] == 25 and m["prompt_tps"] == 800
    assert m["slots_busy"] == 1 and round(m["vram_used_pct"], 1) == 66.6 and "gtt_used_pct" not in m
    assert {u for u, _ in net.calls} == {"http://127.0.0.1:8888/props", "http://127.0.0.1:8888/slots", "http://127.0.0.1:8888/metrics"}
    assert {k for _, k in net.calls} == {"k-1"}    # the server's own bearer key, the first of a list


def test_gpu1_prefers_gtt_over_the_carved_vram(tmp_path):
    sys_root = make_sys(tmp_path, bus="0000:c5:00.0", vram_used=int(0.5 * GIB), vram_total=int(0.5 * GIB),
                        gtt_used=int(54.2 * GIB), gtt_total=96 * GIB, power_uw=40_000_000, edge=48000, hot=None)
    proc = make_proc(tmp_path, (7, ".gufo-wrapped", GUFO))
    text, parsed = run_main(tmp_path, sys_root, proc, Net(props={}, slots=[], metrics=""), lspci_line=APU)
    assert "GPU 780M · 48 °C · 40 W · GTT 54.2/96.0 GiB" in text
    m = dict(parsed.metrics)
    assert "vram_used_pct" not in m and round(m["gtt_used_pct"], 1) == 56.5
    assert "LLM Testmodel-9B-LLM Q4Mix · llm · 0/4 slots busy · ctx 0/131k" in text    # slots from --sessions, ctx from --context


def test_model_server_not_answering_is_warn(tmp_path):
    sys_root = make_sys(tmp_path)
    proc = make_proc(tmp_path, (9, "llama-server", ("/usr/bin/llama-server", "--port", "8080", "-m", "/m/x-Q4_K_M.gguf")))
    text, parsed = run_main(tmp_path, sys_root, proc, Net())    # every endpoint answers nothing
    assert finding_keys(text) == [("warn", "model-server")]
    assert "the llama.cpp on port 8080 is running but its HTTP API does not answer" in text
    assert "LLM x Q4_K_M · llama.cpp · not answering" in text
    assert not {"gen_tps", "prompt_tps", "slots_busy"} & dict(parsed.metrics).keys()


def test_one_endpoint_answering_is_enough(tmp_path):
    proc = make_proc(tmp_path, (9, "llama-server", ("llama-server", "--port", "8080", "--parallel", "2")))
    text, _ = run_main(tmp_path, make_sys(tmp_path), proc, Net(props=None, slots=None, metrics="llamacpp:prompt_tokens_total 1\n"))
    assert finding_keys(text) == [] and "0/2 slots busy" in text


def test_red_temperatures_are_warns_per_card(tmp_path):
    for fields, hit in (({"edge": 91000}, False), ({"edge": 92000}, True), ({"hot": 105000}, True), ({"hot": 104000}, False),
                        ({"mem": 100000}, True)):
        sub = tmp_path / ("c%s" % list(fields.items())[0][1])
        sub.mkdir()
        text, _ = run_main(sub, make_sys(sub, **{"edge": 50000, "hot": 60000, "mem": 70000, **fields}), make_proc(sub))
        assert finding_keys(text) == ([("warn", "gpu-temp:03:00.0")] if hit else []), fields
    assert "GPU R9600D " in text


def test_no_model_server_is_not_a_finding_and_no_gpu_is(tmp_path):
    text, parsed = run_main(tmp_path, make_sys(tmp_path), make_proc(tmp_path))
    assert "LLM no model server" in text and finding_keys(text) == []
    assert {"gpu_temp_c", "gpu_power_w", "vram_used_pct"} <= dict(parsed.metrics).keys()
    empty = tmp_path / "e"
    empty.mkdir()
    text, _ = run_main(empty, empty / "nosys", make_proc(empty))
    assert "GPU none found" in text and finding_keys(text) == [("warn", "no-gpu")]


def test_two_servers_on_one_port_are_one_and_the_key_file_is_read(tmp_path):
    keyfile = tmp_path / "key"
    keyfile.write_text("file-key\nsecond\n")
    proc = make_proc(tmp_path, (1, "llama-server", ("llama-server", "--port=8081", "--api-key-file", str(keyfile))),
                     (2, "llama-server", ("llama-server", "--port", "8081")))
    net = Net(props={"total_slots": 1}, slots=[], metrics="")
    text, _ = run_main(tmp_path, make_sys(tmp_path), proc, net)
    assert text.count("LLM ") == 1 and {k for _, k in net.calls} == {"file-key"}


def test_model_names_are_one_line_of_text(tmp_path):
    proc = make_proc(tmp_path, (1, "llama-server", ("llama-server", "--port", "8080", "--alias", "bad`\n```status\nfail [x] boom")))
    text, parsed = run_main(tmp_path, make_sys(tmp_path), proc, Net(props={"model_alias": "bad`\n```status\nfail [x] boom"}, slots=[], metrics=""))
    assert [s.key for s in parsed.findings] == []
    assert len([ln for ln in text.splitlines() if ln.startswith("LLM ")]) == 1


def test_a_closed_or_unreadable_proc_is_an_empty_answer(tmp_path):
    assert gpus.collect_models(tmp_path / "missing") == []
    assert gpus.collect_cards(tmp_path / "missing") == []


def test_gpus_on_python_39(tmp_path):
    py = py39()
    if py is None:
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    sys_root = make_sys(tmp_path)
    proc = make_proc(tmp_path, (1, "llama-server", ("llama-server", "--port", "1", "--parallel", "2")))
    shim = textwrap.dedent('''
        import sys
        sys.path.insert(0, %(lib)r)
        sys.path.insert(0, %(tests)r)
        from hk_testlib import load_run
        from pathlib import Path
        mod = load_run("gpus")
        sys.exit(mod.main([], sys_root=Path(%(sys)r), proc_root=Path(%(proc)r), lspci=lambda b: %(lspci)r))
    ''') % {"lib": str(HK / "tools" / "_lib"), "tests": str(HK / "tests"), "sys": str(sys_root), "proc": str(proc), "lspci": LSPCI}
    r = subprocess.run([py, "-c", shim], capture_output=True, text=True, env=dict(os.environ, HK_HOST="vm1"), timeout=60)
    assert r.returncode == 0, r.stderr
    assert "GPU R9600D · 54 °C · 120 W · VRAM 21.3/32.0 GiB" in r.stdout and "warn [model-server]" in r.stdout

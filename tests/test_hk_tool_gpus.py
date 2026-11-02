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
             vram_used=int(21.3 * GIB), vram_total=32 * GIB, gtt_used=1 * GIB, gtt_total=16 * GIB, busy=12, extra=None):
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
    """Stub localhost endpoints; records (url, key) of every request. A value is None (nothing answers), an int (that
    HTTP status with no body), a str (200 with that text) or anything else (200 with it as JSON)."""

    def __init__(self, props=None, slots=None, metrics=None):
        self.values = {"/props": props, "/slots": slots, "/metrics": metrics}
        self.calls = []

    def get(self, url, timeout=1.0, key=None):
        self.calls.append((url, key))
        v = self.values["/" + url.rsplit("/", 1)[1]]
        if v is None:
            return None, ""
        if isinstance(v, int) and not isinstance(v, bool):
            return v, ""
        return 200, v if isinstance(v, str) else json.dumps(v)


def run_main(tmp_path, sys_root, proc_root, net=None, lspci_line=LSPCI, argv=()):
    net = net or Net()
    out = io.StringIO()
    assert gpus.main(list(argv), sys_root=sys_root, proc_root=proc_root, lspci=lambda bus: lspci_line,
                     get=net.get, out=out) == 0
    return out.getvalue(), blocks.parse(out.getvalue())


def finding_keys(text):
    return sorted((s.level, s.key) for s in blocks.parse(text).findings)


def test_vm1_card_and_model_lines_from_a_guest_fixture(tmp_path):
    sys_root = make_sys(tmp_path)
    proc = make_proc(tmp_path, (4242, ".gufo-wrapped", GUFO))
    net = Net(props={"total_slots": 4, "default_generation_settings": {"n_ctx": 131072}}, slots=SLOTS, metrics=METRICS)
    text, parsed = run_main(tmp_path, sys_root, proc, net)
    assert "GPU R9600D · 54 °C · gfx 12% · 120 W · VRAM 21.3/32.0 GiB" in text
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
    assert "GPU 780M · 48 °C · gfx 12% · 40 W · GTT 54.2/96.0 GiB" in text
    m = dict(parsed.metrics)
    assert "vram_used_pct" not in m and round(m["gtt_used_pct"], 1) == 56.5
    assert "LLM Testmodel-9B-LLM Q4Mix · llm · 0/4 slots busy · ctx 0/131k" in text    # slots from --sessions, ctx from --context


def test_detail_view_has_the_sensors_hwstat_showed(tmp_path):
    """Found in the live check: hwstat's GPU line had the hotspot and memory temperatures, the fan and the clocks."""
    sys_root = make_sys(tmp_path, extra={"fan1_input": 890, "pwm1": 38, "pwm1_min": 0, "pwm1_max": 255,
                                         "freq1_input": 41_000_000, "freq2_input": 96_000_000})
    proc = make_proc(tmp_path)
    out = io.StringIO()
    assert gpus.main(["--detail"], sys_root=sys_root, proc_root=proc, lspci=lambda bus: LSPCI, get=Net().get, out=out) == 0
    text = out.getvalue()
    assert "| GPU | Edge | Hotspot | Memory | Busy | Fan | Core / memory clock |" in text
    assert "| Radeon AI PRO R9600D | 54 °C | 61 °C | 70 °C | 12% | 890 rpm 15% | 41 / 96 MHz |" in text
    assert "GPU sensors" not in run_main(tmp_path, sys_root, proc)[0]    # the card's own view stays short


def test_detail_sensors_survive_a_card_that_reports_little(tmp_path):
    sys_root = make_sys(tmp_path, hot=None, mem=None, busy=7, extra={"freq1_input": 600_000_000, "fan1_input": 1200})
    out = io.StringIO()
    gpus.main(["--detail"], sys_root=sys_root, proc_root=make_proc(tmp_path), lspci=lambda bus: APU, get=Net().get, out=out)
    assert "| Radeon 780M | 54 °C | - | - | 7% | 1200 rpm | 600 MHz |" in out.getvalue()
    idle = make_sys(tmp_path / "idle", extra={"freq1_input": 41_000_000, "freq2_input": 45_000_000})
    out = io.StringIO()
    gpus.main(["--detail"], sys_root=idle, proc_root=make_proc(tmp_path), lspci=lambda bus: LSPCI, get=Net().get, out=out)
    assert "| 41 / 45 MHz (idle) |" in out.getvalue()


def test_model_server_not_answering_is_warn(tmp_path):
    sys_root = make_sys(tmp_path)
    proc = make_proc(tmp_path, (9, "llama-server", ("/usr/bin/llama-server", "--port", "8080", "-m", "/m/x-Q4_K_M.gguf")))
    text, parsed = run_main(tmp_path, sys_root, proc, Net())    # every endpoint answers nothing
    assert finding_keys(text) == [("warn", "model-server")]
    assert "the llama.cpp on port 8080 is running but its HTTP API does not answer" in text
    assert "LLM x Q4_K_M · llama.cpp · {{warn:not answering}}" in text
    assert not {"gen_tps", "prompt_tps", "slots_busy"} & dict(parsed.metrics).keys()


def test_http_error_statuses_are_answers_not_silence(tmp_path):
    proc = make_proc(tmp_path, (9, "llama-server", ("/usr/bin/llama-server", "--port", "8080", "--api-key", "SECRET-KEY", "-m", "/m/x-Q4_K_M.gguf")))
    sys_root = make_sys(tmp_path)
    text, parsed = run_main(tmp_path, sys_root, proc, Net(props=503, slots=503, metrics=503))    # loading a model
    assert "LLM x Q4_K_M · llama.cpp · {{note:loading}}" in text and finding_keys(text) == []
    text, parsed = run_main(tmp_path, sys_root, proc, Net(props=401, slots=403, metrics=401))    # the key was not found
    assert "LLM x Q4_K_M · llama.cpp · {{dim:API key not found}}" in text and finding_keys(text) == []
    assert "SECRET-KEY" not in text and "gen_tps" not in dict(parsed.metrics)
    text, _ = run_main(tmp_path, sys_root, proc, Net(props=None, slots=503, metrics=503))    # mixed: still there
    assert finding_keys(text) == [] and "loading" in text
    text, _ = run_main(tmp_path, sys_root, proc, Net(props=404, slots=404, metrics=404))
    assert finding_keys(text) == [] and "unexpected HTTP answer" in text
    # M6: no usable 2xx data and any 401/403 is the key, whatever else answered
    for net in (Net(props=401, slots=None, metrics=503), Net(props=401, slots=404, metrics=401),
                Net(props="<html>not json</html>", slots=401, metrics=401)):
        text, _ = run_main(tmp_path, sys_root, proc, net)
        assert finding_keys(text) == [] and "API key not found" in text, net.values
    text, _ = run_main(tmp_path, sys_root, proc, Net(props={"model_alias": "x"}, slots=401, metrics=401))
    assert "API key not found" not in text    # /props answered: there is something to show
    text, _ = run_main(tmp_path, sys_root, proc, Net())    # a refused port or a timeout: the real warn
    assert finding_keys(text) == [("warn", "model-server")]


def test_http_get_treats_a_status_as_an_answer_and_a_refusal_as_silence():
    import http.server
    import threading

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            code = {"/ok": 200, "/loading": 503, "/nokey": 401}[self.path]
            body = b'{"error": "Loading model"}' if code == 503 else b"[]"
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = "http://127.0.0.1:%d" % srv.server_port
        assert gpus.http_get(base + "/ok") == (200, "[]")
        assert gpus.http_get(base + "/loading") == (503, "") and gpus.http_get(base + "/nokey") == (401, "")    # bodies unread
        assert gpus.json_of(*gpus.http_get(base + "/loading")) is None and gpus.json_of(*gpus.http_get(base + "/ok")) == []
    finally:
        srv.shutdown()
        srv.server_close()
    assert gpus.http_get(base + "/ok", timeout=0.5) == (None, "")    # refused


def test_a_process_that_merely_names_llama_server_is_not_a_server(tmp_path):
    proc = make_proc(tmp_path, (1, "journalctl", ("journalctl", "-fu", "llama-server")),
                     (2, "watch", ("watch", "pidof", "llama-server")), (3, "tail", ("/usr/bin/tail", "-f", "/var/log/llama-server")),
                     (4, "bash", ("/opt/bin/llama-server", "--port", "8082")))    # argv[0] is the server's name: counts
    models = gpus.collect_models(proc, Net(props={}, slots=[], metrics="").get)
    assert [m["port"] for m in models] == [8082]
    sub = tmp_path / "only"
    sub.mkdir()
    text, _ = run_main(sub, make_sys(sub), make_proc(sub, (1, "journalctl", ("journalctl", "-fu", "llama-server"))))
    assert "LLM no model server" in text and finding_keys(text) == []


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
    assert "GPU R9600D · 54 °C · gfx 12% · 120 W · VRAM 21.3/32.0 GiB" in r.stdout and "warn [model-server]" in r.stdout


def test_temperatures_and_busy_slots_are_coloured_at_hwstat_limits(tmp_path):
    assert gpus.temp_text(79, "edge") == "79 °C" and gpus.temp_text(80, "edge") == "{{warn:80 °C}}"
    assert gpus.temp_text(92, "edge") == "{{fail:92 °C}}" and gpus.temp_text(104, "hotspot") == "{{warn:104 °C}}"
    sub = tmp_path / "hot"
    sub.mkdir()
    text, _ = run_main(sub, make_sys(sub, edge=85000, hot=100000, mem=70000), make_proc(sub), argv=["--detail"])
    assert "GPU R9600D · {{warn:10013 °C}}" in text and "| {{warn:10013 °C}} | {{warn:100 °C}} | 70 °C |" in text
    assert "{{fail:2/2 slots busy}}" in gpus.model_line({"name": "m", "engine": "e", "state": "ok", "slots_total": 2,
                                                         "slots_busy": 2})
    assert "· 1/2 slots busy" in gpus.model_line({"name": "m", "engine": "e", "state": "ok", "slots_total": 2, "slots_busy": 1})

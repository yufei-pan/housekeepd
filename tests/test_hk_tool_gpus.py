"""The GPUs and models card (housekeepd/tools/gpus/run): hwstat's GUEST_PY probe and its GPU/LLM lines, read from a fake
/sys and /proc and stubbed localhost endpoints (nothing is probed for real; only GET requests are ever made)."""
import io
import json
import os
import subprocess
import textwrap
import threading
import time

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
    assert text.startswith("| R9600D busy | {{bar:12 gpu}} | 12% | 54 °C · {{dim:120 W}} |\n"
                           "| VRAM | {{bar:66.6 memory}} | 67% | {{dim:21.3 of 32.0 GiB}} |\n\nLLM ")
    assert "LLM Testmodel-9B-Test Q4Mix · gufo · 1/4 slots busy · ctx 5.1k/131k · 25 t/s · pp 800 t/s · mtp 70%" in text
    assert finding_keys(text) == []
    m = dict(parsed.metrics)
    assert m["gpu_temp_c"] == 54 and m["gpu_power_w"] == 120 and m["gen_tps"] == 25 and m["prompt_tps"] == 800
    assert m["slots_busy"] == 1 and round(m["vram_used_pct"], 1) == 66.6 and "gtt_used_pct" not in m
    assert net.calls == ["http://127.0.0.1:8888/props", "http://127.0.0.1:8888/slots", "http://127.0.0.1:8888/metrics"]


def test_gpu1_prefers_gtt_over_the_carved_vram(tmp_path):
    sys_root = make_sys(tmp_path, bus="0000:c5:00.0", vram_used=int(0.5 * GIB), vram_total=int(0.5 * GIB),
                        gtt_used=int(54.2 * GIB), gtt_total=96 * GIB, power_uw=40_000_000, edge=48000, hot=None)
    proc = make_proc(tmp_path, (7, ".gufo-wrapped", GUFO))
    text, parsed = run_main(tmp_path, sys_root, proc, Net(props={}, slots=[], metrics=""), lspci_line=APU)
    assert ("| 780M busy | {{bar:12 gpu}} | 12% | 48 °C · {{dim:40 W}} |\n"
            "| GTT | {{bar:56.5 memory}} | 56% | {{dim:54.2 of 96.0 GiB}} |\n") in text
    m = dict(parsed.metrics)
    assert "vram_used_pct" not in m and round(m["gtt_used_pct"], 1) == 56.5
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
        text, parsed = run_main(sub, sys_root, make_proc(sub))
        assert text.split("\n")[1].startswith("| %s | " % kind), vendor
        assert ("vram_used_pct" if kind == "VRAM" else "gtt_used_pct") in dict(parsed.metrics)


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
        return gpus.gpu_rows(gpus.collect_cards(sys_root, lambda bus: lspci, str(ids))[0])[0][0].replace(" busy", "")
    assert [name("0x73ff", "0xc3"), name("0x1900", "0xc4"), name("0x73ff", "0xc7")] == ["RX 6600M", "780M", "RX 6600"]
    ids.unlink()
    assert name("0x73ff", "0xc3") == "RX 6600"
    for sku in ("Radeon PRO W7700", "Radeon Pro W7900"):
        assert name("0x73ff", "0xc3", "03:00.0 Display controller: AMD [AMD/ATI] Navi 32 [%s] (rev 00)" % sku) == sku.replace("Radeon ", "")


def test_a_card_that_says_little_has_rows_with_no_bar(tmp_path):
    card = {"name": "a|b {{bar:5}}", "activity": None, "vram_used": GIB, "vram_total": None}
    rows = gpus.gpu_rows(card)
    assert [r[1:] for r in rows] == [("", "-", ""), ("", "-", "{{dim:1.0 GiB}}")] and "{{" not in rows[0][0] and "|" not in rows[0][0].replace("\\|", "")
    assert len(gpus.gpu_rows({"name": None})) == 1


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
    charts = {"metrics": ["gpus.gpu_temp_c", "gpus.gpu_power_w", "gpus.vram_used_pct"], "names": ["Temperature", "Power", "VRAM used"], "since": "24h"}
    assert blocks.parse(text).charts == [charts] and "```chart" not in run_main(tmp_path, sys_root, proc)[0]
    (sys_root.parent / "served").mkdir()    # and a model server's speed, of what this run stores
    out = io.StringIO()
    gpus.main(["--detail"], sys_root=sys_root, proc_root=make_proc(sys_root.parent / "served", (4242, ".gufo-wrapped", GUFO)), lspci=lambda bus: LSPCI,
              get=Net(props={}, slots=SLOTS, metrics=METRICS).get, out=out)
    drawn = blocks.parse(out.getvalue())
    assert drawn.charts == [{**charts, "metrics": charts["metrics"] + ["gpus.gen_tps"], "names": charts["names"] + ["Tokens a second"]}]
    assert {m.partition(".")[2] for m in drawn.charts[0]["metrics"]} <= set(drawn.metrics)
    out = io.StringIO()
    gpus.main(["--detail"], sys_root=tmp_path / "none", proc_root=proc, lspci=lambda bus: LSPCI, get=Net().get, out=out)
    assert "```chart" not in out.getvalue()    # nothing measured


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
    assert "LLM x Q4_K_M · llama.cpp · loading" in text and finding_keys(text) == []
    text, parsed = run_main(tmp_path, sys_root, proc, Net(props=401, slots=403, metrics=401))    # a key is asked for
    assert "LLM x Q4_K_M · llama.cpp · wants an API key" in text and finding_keys(text) == []
    assert "SECRET-KEY" not in text and "gen_tps" not in dict(parsed.metrics)
    text, _ = run_main(tmp_path, sys_root, proc, Net(props=None, slots=503, metrics=503))    # mixed: still there
    assert finding_keys(text) == [] and "loading" in text
    text, _ = run_main(tmp_path, sys_root, proc, Net(props=404, slots=404, metrics=404))
    assert finding_keys(text) == [] and "unexpected HTTP answer" in text
    # M6: no usable 2xx data and any 401/403 is a key asked for, whatever else answered
    for net in (Net(props=401, slots=None, metrics=503), Net(props=401, slots=404, metrics=401),
                Net(props="<html>not json</html>", slots=401, metrics=401)):
        text, _ = run_main(tmp_path, sys_root, proc, net)
        assert finding_keys(text) == [] and "wants an API key" in text, net.values
    text, _ = run_main(tmp_path, sys_root, proc, Net(props={"model_alias": "x"}, slots=401, metrics=401))
    assert "wants an API key" not in text    # /props answered: there is something to show
    text, _ = run_main(tmp_path, sys_root, proc, Net())    # a refused port or a timeout: the real warn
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


def test_a_process_that_merely_names_llama_server_is_not_a_server(tmp_path):
    proc = make_proc(tmp_path, (1, "journalctl", ("journalctl", "-fu", "llama-server")),
                     (2, "watch", ("watch", "pidof", "llama-server")), (3, "tail", ("/usr/bin/tail", "-f", "/var/log/llama-server")),
                     (4, "bash", ("/opt/bin/llama-server", "--port", "8082")))    # argv[0] is the server's name: counts
    models = gpus.collect_models(gpus.find_servers(proc), Net(props={}, slots=[], metrics="").get)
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
    assert "| R9600D busy |" in text


def test_no_model_server_is_not_a_finding_and_no_gpu_is(tmp_path):
    text, parsed = run_main(tmp_path, make_sys(tmp_path), make_proc(tmp_path))
    assert "LLM no model server" in text and finding_keys(text) == []
    assert {"gpu_temp_c", "gpu_power_w", "vram_used_pct"} <= dict(parsed.metrics).keys()
    empty = tmp_path / "e"
    empty.mkdir()
    text, _ = run_main(empty, empty / "nosys", make_proc(empty))
    assert "GPU none found" in text and finding_keys(text) == [("warn", "no-gpu")]


def test_two_servers_on_one_port_are_one(tmp_path):
    proc = make_proc(tmp_path, (1, "llama-server", ("llama-server", "--port=8081")),
                     (2, "llama-server", ("llama-server", "--port", "08081")))
    net = Net(props={"total_slots": 1}, slots=[], metrics="")
    text, _ = run_main(tmp_path, make_sys(tmp_path), proc, net)
    assert text.count("LLM ") == 1 and len(net.calls) == 3


def test_no_file_a_command_line_names_is_opened(tmp_path, monkeypatch):
    keyfile = tmp_path / "key"
    keyfile.write_text("file-key\n")
    argv = ("llama-server", "--api-key-file", str(keyfile), "-m", str(keyfile))    # no --api-key beside it
    sys_root, proc = make_sys(tmp_path), make_proc(tmp_path, (1, "llama-server", argv))
    opened, real = [], open
    monkeypatch.setattr("builtins.open", lambda path, *a, **k: opened.append(str(path)) or real(path, *a, **k))
    text, _ = run_main(tmp_path, sys_root, proc, Net(props=401, slots=401, metrics=401))
    assert "wants an API key" in text and finding_keys(text) == []
    assert any("cmdline" in p for p in opened) and str(keyfile) not in opened
    assert "file-key" not in text


@pytest.mark.parametrize("port", ["", "80 [x] y", "0", "65536", "123456", "-1", "\u0668\u0660", "\u00b2", "8080@example.net"])
def test_a_port_that_is_none_is_no_server(tmp_path, port):
    proc = make_proc(tmp_path, (1, "llama-server", ("llama-server", "--port=" + port)))
    net = Net()
    text, _ = run_main(tmp_path, make_sys(tmp_path), proc, net)
    assert net.calls == ([] if port else ["http://127.0.0.1:8080/" + p for p in ("props", "slots", "metrics")])    # none named
    assert finding_keys(text) == ([] if port else [("warn", "model-server")]) and ("LLM no model server" in text) == bool(port)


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
    sys_root, proc = make_sys(tmp_path), make_proc(tmp_path, (1, "llama-server", ("llama-server", "-c", str(odd))))
    for net in nets:
        text, parsed = run_main(tmp_path, sys_root, proc, net)
        assert "| R9600D busy |" in text and text.count("LLM ") == 1 and parsed.bad_lines == [], net.values
        assert finding_keys(text) == [], net.values


@pytest.mark.parametrize("body", ["[" * 200000, "Infinity", '{"total_slots": 1e999}', '{"total_slots": %s}' % ("9" * 5000)],
                         ids=["nested", "infinity", "too large", "too long"])
def test_json_no_reader_takes_is_an_answer_not_read(tmp_path, body):
    proc = make_proc(tmp_path, (1, "llama-server", ("llama-server",)))
    text, _ = run_main(tmp_path, make_sys(tmp_path), proc, Net(props=body, slots=body, metrics=body))
    assert "| R9600D busy |" in text and text.count("LLM ") == 1 and finding_keys(text) == []


def test_a_server_that_never_ends_its_reply_takes_no_other_servers_time(tmp_path, monkeypatch):
    monkeypatch.setattr(gpus, "ASK_S", 0.5)
    proc = make_proc(tmp_path, (1, "llama-server", ("llama-server", "--port", "9001")),
                     (2, "llama-server", ("llama-server", "--port", "9002", "-m", "/m/x-Q4_K_M.gguf")))
    net, held = Net(props={"total_slots": 2}, slots=[], metrics=METRICS), threading.Event()

    def get(url, timeout=1.0):
        if ":9001/" in url:
            held.wait(30)
        return net.get(url)
    out, t0 = io.StringIO(), time.monotonic()
    try:
        assert gpus.main([], sys_root=make_sys(tmp_path), proc_root=proc, lspci=lambda bus: LSPCI, get=get, out=out) == 0
        assert time.monotonic() - t0 < 20    # it left the held one behind (held for 30 s)
    finally:
        held.set()
    assert "LLM x Q4_K_M · llama.cpp · 0/2 slots busy" in out.getvalue()
    assert "the llama.cpp on port 9001 is running but its HTTP API does not answer" in out.getvalue()


def test_only_so_many_servers_are_asked_the_oldest_first(tmp_path):
    n = gpus.SERVERS_MAX
    proc = make_proc(tmp_path, *((pid, "llama-server", ("llama-server", "--port", str(9000 + pid))) for pid in range(1, n + 4)))
    net = Net(props={}, slots=[], metrics="")
    text, _ = run_main(tmp_path, make_sys(tmp_path), proc, net)
    assert {int(u.split(":")[2].split("/")[0]) for u in net.calls} == set(range(9001, 9001 + n))
    assert "LLM 3 more not asked" in text and text.count("LLM ") == n + 1


def test_how_much_a_run_takes_in(tmp_path, monkeypatch):
    """The numbers the card's time limit was measured with, and each reply's metrics read once."""
    assert (gpus.REPLY_MAX, gpus.SERVERS_MAX, gpus.ASK_S) == (256 * 1024, 8, 5)
    proc = make_proc(tmp_path, *((pid, "llama-server", ("llama-server", "--port", str(9000 + pid))) for pid in (1, 2)))
    calls, real = [], gpus.parse_metrics
    monkeypatch.setattr(gpus, "parse_metrics", lambda text: calls.append(text) or real(text))
    text, _ = run_main(tmp_path, make_sys(tmp_path), proc, Net(props=404, slots=404, metrics=METRICS))
    assert len(calls) == 2 and text.count("0/1 slots busy") == 2    # /metrics alone is something to show


def test_model_names_are_one_line_of_text(tmp_path):
    proc = make_proc(tmp_path, (1, "llama-server", ("llama-server", "--port", "8080", "--alias", "bad`\n```status\nfail [x] boom")))
    text, parsed = run_main(tmp_path, make_sys(tmp_path), proc, Net(props={"model_alias": "bad`\n```status\nfail [x] boom"}, slots=[], metrics=""))
    assert [s.key for s in parsed.findings] == []
    assert len([ln for ln in text.splitlines() if ln.startswith("LLM ")]) == 1


def test_only_the_start_of_a_command_line_is_read(tmp_path):
    """A process chooses how long its command line is; what every card reads of one is its first 64 KiB."""
    argv = ("llama-server", "--port", "9100", "--alias", "x" * 70000, "--port", "9200")
    net = Net(props={}, slots=[], metrics="")
    run_main(tmp_path, make_sys(tmp_path), make_proc(tmp_path, (1, "llama-server", argv)), net)
    assert {u.split(":")[2].split("/")[0] for u in net.calls} == {"9100"}


def test_a_closed_or_unreadable_proc_is_an_empty_answer(tmp_path):
    assert gpus.find_servers(tmp_path / "missing") == [] and gpus.collect_models([]) == []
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
    assert "| R9600D busy | {{bar:12 gpu}} | 12% | 54 °C · {{dim:120 W}} |" in r.stdout and "warn [model-server]" in r.stdout


def test_temperatures_are_amber_at_the_red_line_and_slots_stay_plain(tmp_path):
    assert gpus.temp_text(91, "edge") == "91 °C" and gpus.temp_text(92, "edge") == "{{warn:92 °C}}"
    assert gpus.temp_text(104, "hotspot") == "104 °C" and gpus.temp_text(105, "hotspot") == "{{warn:105 °C}}"
    sub = tmp_path / "hot"
    sub.mkdir()
    text, _ = run_main(sub, make_sys(sub, edge=92000, hot=100000, mem=70000), make_proc(sub), argv=["--detail"])
    assert "| R9600D busy | {{bar:12 gpu}} | 12% | {{warn:92 °C}} ·" in text and "| {{warn:92 °C}} | 100 °C | 70 °C |" in text
    assert "· 2/2 slots busy" in gpus.model_line({"name": "m", "engine": "e", "state": "ok", "slots_total": 2,
                                                 "slots_busy": 2})    # busy is no finding

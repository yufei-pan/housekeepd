"""The GPUs of a host and its local model server, for its card (tools/host/run; Python 3.9): amdgpu hwmon readings, how busy
each GPU is and its memory, and what llama-server or gufo says of itself.

The host tool runs this file as a child of its own (`read_gpus`), which prints what it found as one line of JSON, and
imports it for the rest: the rows, the findings and the metrics. The runner ships the tool's folder, so this reads where the
files and the localhost endpoints are. Only GET requests are made, to the server's own /props, /slots and /metrics on
127.0.0.1, never where a reply points.
Any process can take a model server's name, so its command line and its replies are outside text: no file they name is
opened (a server that wants an API key shows as that), a port is digits, a reply has a size and a time, and a value of
another kind counts as not there. The readers take the roots they read (`sys_root`, and `proc_root`, a folder named
`proc`), the HTTP function and the host tool's run_cmd, so the tests feed them fixtures."""
import glob
import http.client
import json
import math
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import hktool
from hktool import bar, cell, color

# hwstat colours these red (its `graded(..., warn, crit)` crit values: edge 92, hotspot 105, memory 100)
TEMP_RED_C = (("edge", "edge", 92), ("hotspot", "hotspot", 105), ("mem", "memory", 100))
#   hwstat's red lines; measured, one host's edge reached 92 once (warns of about 3 min each): whether that is an alarm for that GPU is not settled
SERVER_NAMES = ("llama-server", "gufo", ".gufo-wrapped")
GUFO_NON_TEXT = ("tts", "asr", "image", "video")
GIB = 1024.0 ** 3
CHILD_S = 15
#   the child that reads all this: the old tool `gpus`'s own limit (p99 0.42 s; its timeouts all fell while the host's memory
#   was 96 to 99.9% used, 2026-11-07). 0.5 s of the card's sample, these, and run_cmd's 4 s to end a late one fit in its 30 s
MARK = "hk-gpu-read"    # the child's first argument: by it a later run knows one that still waits (the tool's `gpu_waits_since`)
AMDGPU_IDS = "/usr/share/libdrm/amdgpu.ids"    # comes with Mesa: what each device and revision is sold as
REPLY_MAX = 1 << 18
#   bytes of one reply: 14 times the largest real one, a model server's /metrics of 18 KB
ASK_S = 5
#   for all the servers, asked side by side: one that takes its three requests' whole 1 s each is still heard
SERVERS_MAX = 8
#   how many are asked, each on a thread of its own, the oldest processes first: a GPU host runs one or two. Eight that
#   make all the work they can (replies of just under REPLY_MAX, a byte a chunk, "100 Continue" for ever) took 9.4 s at most,
#   on Python 3.9 with the host loaded seven times over (2026-12-25), and sixteen 14.3 s: inside CHILD_S


# -- primitives (hwstat's GUEST_PY) ------------------------------------------------------------------------------

def read_text(path):
    try:
        with open(str(path)) as handle:
            return handle.read().strip()
    except (OSError, UnicodeDecodeError):
        return None


def read_int(path):
    text = read_text(path)
    if text is None:
        return None
    try:
        return int(text.split()[0])
    except (IndexError, ValueError):
        return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None    # its status is the answer


_OPENER = urllib.request.build_opener(_NoRedirect)


def http_get(url, timeout=1.0):
    """(status, body) of a GET, the body "" when it is over REPLY_MAX. Any HTTP status, an error status and a redirect
    included, is an answer: the server is there. status is None only when nothing answered (connection refused, timeout,
    a broken reply)."""
    try:
        with _OPENER.open(url, timeout=timeout) as resp:
            body = resp.read(REPLY_MAX + 1)
            return resp.status, body.decode("utf-8", "replace") if len(body) <= REPLY_MAX else ""
    except urllib.error.HTTPError as e:    # before OSError: HTTPError is one. Its body is never used: not read
        e.close()
        return e.code, ""
    except (OSError, http.client.HTTPException, ValueError):
        return None, ""


def json_of(status, text):
    """The parsed body of a 2xx answer, else None."""
    if status is None or not 200 <= status < 300:
        return None
    try:
        return json.loads(text)
    except (RecursionError, ValueError):
        return None


def parse_metrics(text):
    out = {}
    if not text:
        return out
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.rsplit(None, 1)
        if len(parts) != 2:
            continue
        key, raw = parts
        key = key.split("{", 1)[0]
        try:
            value = float(raw)
        except ValueError:
            continue
        if math.isfinite(value):
            out[key] = value
    return out


# -- the cards ---------------------------------------------------------------------------------------------------

def amd_gpus(sys_root):
    """[(PCI address, its device's folder, its amdgpu hwmon folder)] of the GPUs here, in bus order: AMD display controllers
    with amdgpu's hwmon. One that a VM holds, or with no driver, has none and is no GPU of this host. No driver is asked for
    any of this: the kernel answers it from memory, also while a GPU's own readings hang."""
    out = []
    for path in sorted(glob.glob(str(Path(sys_root) / "bus/pci/devices/*"))):
        try:
            vendor = int(read_text(path + "/vendor") or "", 16)
            base = int(read_text(path + "/class") or "", 16) >> 16 & 0xFF
        except ValueError:
            continue
        if vendor != 0x1002 or base != 0x03:
            continue
        for hwmon in sorted(glob.glob(path + "/hwmon/hwmon*")):
            if read_text(hwmon + "/name") == "amdgpu":
                out.append((os.path.basename(path), path, hwmon))
                break
    return out


def short_bus(address):
    """A PCI address without its domain, as lspci writes it and as a GPU's finding is keyed."""
    return address.split(":", 1)[1] if len(address.split(":")) == 3 else address


def drm_device(sys_root, dev_path):
    """The /sys/class/drm/cardN/device symlink for this PCI device, if any."""
    real = os.path.realpath(dev_path)
    for path in glob.glob(str(Path(sys_root) / "class/drm/card*/device")):
        if os.path.realpath(path) == real:
            return path
    return None


def lspci_line(bus, run):
    rc, out, _ = run(["lspci", "-s", bus], 5)
    return next((ln for ln in out.splitlines() if ":" in ln), "") if rc == 0 else ""


def product_name(dev_path, ids):
    """The card's own name by its device and revision, as libdrm's list has it, e.g. 'Radeon RX 6600M', or None."""
    device, revision = read_text(dev_path + "/device"), read_text(dev_path + "/revision")
    if device and revision:
        for line in (read_text(ids) or "").splitlines():    # 73FF,\tC3,\tAMD Radeon RX 6600M
            row = [x.strip() for x in line.split(",", 2)]
            if len(row) == 3 and ["0x" + x.lower() for x in row[:2]] == [device, revision]:
                return re.sub(r"^AMD | Graphics$", "", row[2])
    return None


def card_name(bus, run):
    """A short SKU from lspci, e.g. 'Radeon AI PRO R9600D' or 'Radeon 780M': one of those it lists where several share a
    device number, so it is asked only for a card that product_name doesn't know."""
    line = lspci_line(bus, run)
    desc = line.split(":", 1)[1].strip() if line else ""
    brackets = re.findall(r"\[([^\]]+)\]", desc)
    raw = (brackets[-1] if brackets else desc) or "AMD GPU"
    skus = re.findall(r"Radeon(?: AI PRO| RX| PRO| Pro)? \w+", raw)
    return skus[-1] if skus else raw


def celsius(raw):
    """hwmon temperatures are millidegrees."""
    return None if raw is None else raw / 1000.0


def fan_percent(hwmon):
    """The fan's duty as a percentage of its pwm range, or None when the card reports none."""
    pwm_min, pwm_max, pwm = read_int(hwmon + "/pwm1_min") or 0, read_int(hwmon + "/pwm1_max") or 255, read_int(hwmon + "/pwm1")
    return None if pwm is None or pwm_max <= pwm_min else round((pwm - pwm_min) * 100 / (pwm_max - pwm_min))


def collect_cards(sys_root, run, ids=AMDGPU_IDS):
    records, names = [], []
    for bus, dev_path, hwmon in amd_gpus(sys_root):
        # one short name for a GPU's row, its line, its findings and its metrics, "RX 7600" of "Radeon RX 7600"; a second of
        # that name, in the bus order, is "RX 7600 #2". Counted before one with no readings is left out, so that the second
        # doesn't take the first's name, and its history, while the first is quiet
        names.append(cell(re.sub(r"^Radeon (?:AI PRO )?", "", product_name(dev_path, ids) or card_name(bus, run)), 45) or "GPU")
        #   45: with `gpu_mem_used_pct.` (17) before it and `_2` behind it makes 64, at which Report.metric cuts a metric's
        #   name; the longest names amdgpu.ids lists, cut as here, have 42 characters
        nth = names.count(names[-1])
        name = names[-1] + (" #%d" % nth if nth > 1 else "")
        edge, hotspot = read_int(hwmon + "/temp1_input"), read_int(hwmon + "/temp2_input")
        if edge is None and hotspot is None:
            continue
        drm = drm_device(sys_root, dev_path)
        power_uw = read_int(hwmon + "/power1_average")
        sclk_hz, mclk_hz = read_int(hwmon + "/freq1_input"), read_int(hwmon + "/freq2_input")
        records.append({
            "name": name,
            "bus": short_bus(bus),
            "edge": celsius(edge),
            "hotspot": celsius(hotspot),
            "mem": celsius(read_int(hwmon + "/temp3_input")),
            "power": None if power_uw is None else power_uw // 1000000,
            "fan_rpm": read_int(hwmon + "/fan1_input"),
            "fan_pct": fan_percent(hwmon),
            "gfxclk": None if sclk_hz is None else sclk_hz // 1000000,
            "memclk": None if mclk_hz is None else mclk_hz // 1000000,
            "activity": read_int(drm + "/gpu_busy_percent") if drm else None,
            "own_vram": bool(drm) and (read_text(drm + "/mem_info_vram_vendor") or "unknown") != "unknown",
            "vram_used": read_int(drm + "/mem_info_vram_used") if drm else None,
            "vram_total": read_int(drm + "/mem_info_vram_total") if drm else None,
            "gtt_used": read_int(drm + "/mem_info_gtt_used") if drm else None,
            "gtt_total": read_int(drm + "/mem_info_gtt_total") if drm else None,
        })
    return records


# -- the model servers -------------------------------------------------------------------------------------------

def arg_value(argv, names):
    found = None
    i = 0
    while i < len(argv):
        a = argv[i]
        matched = False
        for name in names:
            if a == name and i + 1 < len(argv):
                found = argv[i + 1]
                i += 2
                matched = True
                break
            if a.startswith(name + "="):
                found = a.split("=", 1)[1]
                i += 1
                matched = True
                break
        if not matched:
            i += 1
    return found


def short_model_name(path, alias, ftype):
    base = os.path.basename(path or "") or (alias or "").rsplit("/", 1)[-1]
    base = re.sub(r"\.gguf$", "", base, flags=re.I)
    base = re.sub(r"-\d{5}-of-\d{5}$", "", base)
    base = re.sub(r"-Uncensored", "", base, flags=re.I)
    m = re.search(r"-(UD-)?Q[\w+]+$", base, re.I)
    if m:
        return "%s %s" % (base[:m.start()], base[m.start() + 1:])
    if ftype:
        return ("%s %s" % (base, ftype)).strip()
    return alias or base or "model"


def to_int(value):
    """A count from a reply or a command line, or None for anything that is none: from 0 to what a 64-bit counter holds."""
    try:
        n = int(value)
    except (OverflowError, TypeError, ValueError):
        return None
    return n if 0 <= n < 1 << 63 else None


def to_text(value):
    return value if isinstance(value, str) else ""


def ratio(a, b):
    """a / b, or None with nothing to divide by."""
    value = a / b if b > 0 else math.inf
    return value if math.isfinite(value) else None


def slot_tokens(slot):
    nxt = slot.get("next_token")
    if isinstance(nxt, list) and nxt:
        nxt = nxt[0]
    decoded = nxt.get("n_decoded") if isinstance(nxt, dict) else None
    return (to_int(slot.get("n_prompt_tokens")) or 0) + (to_int(decoded) or 0)


def server_name(proc):
    """The name of a model server's program that this process has, or runs, else None. Its command line is no part of it: that
    read waits while the process's memory is being taken back, in a container at its limit 0.7 s for one process and 3 s for
    all of a host's (measured), and these two never do."""
    comm = read_text(proc / "comm")
    if comm in SERVER_NAMES:
        return comm
    try:
        exe = os.path.basename(os.readlink(str(proc / "exe")))
    except OSError:    # a kernel thread, or one that has just ended
        return None
    return exe if exe in SERVER_NAMES else None


def server_engine(name, argv):
    """'llama.cpp' or 'gufo' for a text model server, else None. gufo answers llama-server's /props, /slots and
    /metrics; its container runs it as /bin/gufo serve, the Nix wrapper exec'ing .gufo-wrapped."""
    if name == "llama-server":
        return "llama.cpp"
    return "gufo" if "serve" in argv[1:2] and not any(a in GUFO_NON_TEXT for a in argv[2:]) else None


_PORT = re.compile(r"[0-9]{1,5}")


def port_of(argv):
    """The port a server's command line names, 8080 when it names none, or None for what is no port."""
    text = arg_value(argv, ("--port",)) or "8080"
    port = int(text) if _PORT.fullmatch(text) else 0
    return port if 0 < port <= 65535 else None


def find_servers(proc_root):
    """[(engine, port, argv)] of the model servers that run here, one a port, by pid."""
    try:
        pids = [n for n in os.listdir(str(proc_root)) if n.isdigit()]
    except OSError:
        return []
    found = {}
    for entry in sorted(pids, key=int):
        name = server_name(Path(proc_root) / entry)
        if name is None:
            continue
        argv = hktool.read_cmdline(entry, Path(proc_root).parent) or []    # its first 64 KiB: a process chooses its size
        engine = server_engine(name, argv)
        port = port_of(argv) if engine else None
        if port is not None:
            found.setdefault(port, (engine, port, argv))
    return list(found.values())


def ask(ports, get):
    """{port: [(status, body)] of its /props, /slots and /metrics} for the servers that answered within ASK_S together. Each
    is asked on a thread of its own, which is left behind when it doesn't end: a reply can come in slowly for ever, and
    none can take the others' time."""
    replies = {}

    def one(port):
        replies[port] = [get("http://127.0.0.1:%d/%s" % (port, page)) for page in ("props", "slots", "metrics")]

    threads = [threading.Thread(target=one, args=(port,), daemon=True) for port in ports]
    for t in threads:
        t.start()
    end = time.monotonic() + ASK_S
    for t in threads:
        t.join(max(0.0, end - time.monotonic()))
    return dict(replies)


def collect_models(servers, get=http_get):
    models = []
    answered = ask([port for _, port, _ in servers], get)
    for engine, port, argv in servers:
        replies = answered.get(port) or [(None, "")] * 3
        props, slots = json_of(*replies[0]), json_of(*replies[1])
        metrics = parse_metrics(replies[2][1] if replies[2][0] is not None and 200 <= replies[2][0] < 300 else None)
        statuses = [st for st, _ in replies if st is not None]
        usable = isinstance(props, dict) or isinstance(slots, list) or bool(metrics)
        if not statuses:
            state = "silent"
        elif usable:
            state = "ok"
        elif any(st in (401, 403) for st in statuses):    # nothing to show, and it asked for a key somewhere
            state = "no-key"
        elif 503 in statuses:
            state = "loading"
        else:
            state = "odd"
        props = props if isinstance(props, dict) else {}
        slots = [s for s in slots if isinstance(s, dict)] if isinstance(slots, list) else []
        path = to_text(props.get("model_path")) or arg_value(argv, ("-m", "--model")) or ""
        alias = to_text(props.get("model_alias")) or arg_value(argv, ("--alias",)) or ""
        ftype = to_text(props.get("model_ftype"))
        dgs = props.get("default_generation_settings")
        n_ctx = to_int(dgs.get("n_ctx")) if isinstance(dgs, dict) else None
        if not n_ctx:
            n_ctx = to_int(arg_value(argv, ("-c", "--ctx-size", "--context")))
        total_slots = to_int(props.get("total_slots"))
        if not total_slots:
            par = arg_value(argv, ("--sessions", "-j") if engine == "gufo" else ("--parallel", "-np"))
            total_slots = to_int(par) or len(slots) or 1
        busy = sum(1 for s in slots if s.get("is_processing"))
        prompt_s = metrics.get("llamacpp:prompt_seconds_total") or 0
        pred_s = metrics.get("llamacpp:tokens_predicted_seconds_total") or 0
        prompt_tok = metrics.get("llamacpp:prompt_tokens_total") or 0
        pred_tok = metrics.get("llamacpp:tokens_predicted_total") or 0
        draft = metrics.get("llamacpp:spec_decode_num_draft_tokens_total") or 0
        accepted = metrics.get("llamacpp:spec_decode_num_accepted_tokens_total") or 0
        models.append({
            "name": short_model_name(path, alias, ftype),
            "engine": engine,
            "port": port,
            "state": state,
            "n_ctx": n_ctx,
            "ctx_used": max([slot_tokens(s) for s in slots] or [0]),
            "slots_busy": busy,
            "slots_total": total_slots,
            "pp_tps": ratio(prompt_tok, prompt_s),
            "tg_tps": ratio(pred_tok, pred_s),
            "spec_accept": ratio(accepted, draft),
        })
    return models


# -- rendering ---------------------------------------------------------------------------------------------------

def tokens_short(n):
    """6.1k, 200k: a context length in one field."""
    v = float(n)
    if abs(v) < 1000:
        return str(int(round(v)))
    k = v / 1000.0
    return "%.0fk" % k if abs(k) >= 100 else ("%.1fk" % k).replace(".0k", "k")


def gib_text(n):
    return "%.0f" % (n / GIB) if n / GIB >= 100 else "%.1f" % (n / GIB)


def mem_kind(card):
    """('GTT'|'VRAM', used, total): an APU with unified memory works out of GTT with a tiny carved VRAM. A card with memory
    chips of its own, whose maker the driver names, works out of those, however much of the host's it may map."""
    vram_used, vram_total = card.get("vram_used"), card.get("vram_total")
    gtt_used, gtt_total = card.get("gtt_used"), card.get("gtt_total")
    prefer_gtt = gtt_used is not None and not card.get("own_vram") and (
        vram_used is None or (gtt_total or 0) > (vram_total or 0) * 2 or (gtt_used or 0) > (vram_used or 0))
    return ("GTT", gtt_used, gtt_total) if prefer_gtt else ("VRAM", vram_used, vram_total)


def used_pct(used, total):
    return None if used is None or not total else used / total * 100.0


def temp_of(card):
    return card["edge"] if card.get("edge") is not None else card.get("hotspot")


def temp_text(value, sensor):
    """`63 °C`, amber from hwstat's red line for that sensor: the gpu-temp warn's own limit."""
    text = "%d °C" % round(value)
    red = dict((s, r) for s, _, r in TEMP_RED_C)[sensor]
    return color("warn", text) if value >= red else text


def rows(cards):
    """A row of the card's table for each GPU: its name, how busy it is, its temperature and how full its memory is."""
    out = []
    for card in cards:
        temp, busy, (kind, used, total) = temp_of(card), card.get("activity"), mem_kind(card)
        pct = used_pct(used, total)
        note = [] if temp is None else [temp_text(temp, "edge" if card.get("edge") is not None else "hotspot")]
        note += [] if pct is None else [color("dim", "%s %d%%" % (kind, round(pct)))]
        out.append((card["name"], "" if busy is None else bar(busy, kind="gpu"), "-" if busy is None else "%d%%" % busy,
                    " · ".join(note)))
    return out


def sensor_table(cards):
    """The detail's table: every reading of each GPU."""
    def temp(v, sensor):
        return "-" if v is None else temp_text(v, sensor)

    lines = ["### GPUs", "", "| GPU | Edge | Hotspot | Memory | Busy | Power | Memory used | Fan | Core / memory clock |", "|" + "---|" * 9]
    for c in cards:
        rpm, pct, (kind, used, total) = c.get("fan_rpm"), c.get("fan_pct"), mem_kind(c)
        fan = " ".join(x for x in ("%d rpm" % rpm if rpm is not None else "", "%d%%" % pct if pct is not None else "") if x) or "-"
        gfx, mem = c.get("gfxclk"), c.get("memclk")
        clocks = "-" if gfx is None else ("%d / %d MHz" % (gfx, mem) if mem is not None else "%d MHz" % gfx)
        if gfx is not None and mem is not None and gfx <= 50 and mem <= 50:
            clocks += " (idle)"
        memory = "-" if used is None else "%s%s GiB %s" % (gib_text(used), " of " + gib_text(total) if total else "", kind)
        lines.append("| " + " | ".join((
            c["name"], temp(c.get("edge"), "edge"), temp(c.get("hotspot"), "hotspot"), temp(c.get("mem"), "mem"),
            "-" if c.get("activity") is None else "%d%%" % c["activity"], "-" if c.get("power") is None else "%d W" % c["power"],
            memory, fan, clocks)) + " |")
    return "\n".join(lines)


def model_line(m):
    parts = ["LLM " + cell(m.get("name") or "model", 60), m.get("engine") or "model server"]
    shown = {"silent": "not answering", "no-key": "wants an API key", "loading": "loading", "odd": "unexpected HTTP answer"}
    if m["state"] != "ok":    # not answering is a warn finding; the others are no finding
        parts.append(color("warn", shown[m["state"]]) if m["state"] == "silent" else shown[m["state"]])
        return " · ".join(parts)
    if m.get("slots_total"):
        parts.append("%d/%d slots busy" % (m.get("slots_busy") or 0, m["slots_total"]))
    if m.get("n_ctx"):
        parts.append("ctx %s/%s" % (tokens_short(m.get("ctx_used") or 0), tokens_short(m["n_ctx"])))
    if m.get("tg_tps"):
        parts.append("%.0f t/s" % m["tg_tps"])
    if m.get("pp_tps"):
        parts.append("pp %.0f t/s" % m["pp_tps"])
    if m.get("spec_accept"):
        parts.append("mtp %.0f%%" % (m["spec_accept"] * 100))
    return " · ".join(parts)


def model_lines(models, left):
    """A line for each server that was asked, and one for the `left` that were not."""
    return [model_line(m) for m in models] + (["LLM %d more not asked" % left] if left else [])


# -- judging -----------------------------------------------------------------------------------------------------

def key_of(bus):
    return re.sub(r"[^A-Za-z0-9._:-]+", "-", str(bus)) or "gpu"


def judge(cards, models, expected):
    """[(level, key, text)]: warn when fewer GPUs are there than `expected`, when hwstat colours a temperature red, or when a
    model server runs but its HTTP API does not answer."""
    out = []
    if len(cards) < expected:
        out.append(("warn", "no-gpu", "%s AMD GPU%s with amdgpu hwmon readings found, %d expected (hosts.txt)"
                    % (len(cards) or "no", "" if len(cards) < 2 else "s", expected)))
    for card in cards:
        for sensor, label, red in TEMP_RED_C:
            value = card.get(sensor)
            if value is not None and value >= red:
                out.append(("warn", "gpu-temp:" + key_of(card.get("bus")), "GPU %s %s is %d °C, at or above the %d °C red line"
                            % (card["name"], label, round(value), red)))
                break
    silent = [m for m in models if m["state"] == "silent"]
    if silent:
        out.append(("warn", "model-server", "the %s on port %s is running but its HTTP API does not answer"
                    % (silent[0]["engine"], ", ".join(str(m["port"]) for m in silent))))
    return out


def busy_metric(card):
    """`gpu_busy_pct.rx_6600m`: a GPU's metrics end in its name, so each has a history of its own."""
    return "gpu_busy_pct." + _slug(card)


def _slug(card):
    return re.sub(r"[^a-z0-9]+", "_", card["name"].lower()).strip("_") or "gpu"


def metrics(cards, models):
    """[(metric, value, the name of its chart in the detail)] of each GPU and of the first model server that answers; "" for one
    with no chart there: how busy a GPU is is a line of the card's graph."""
    out = []
    for card in cards:
        name, slug, (kind, used, total) = card["name"], _slug(card), mem_kind(card)
        out += [(busy_metric(card), card.get("activity"), ""), ("gpu_temp_c." + slug, temp_of(card), name + " temperature"),
                ("gpu_power_w." + slug, card.get("power"), name + " power"),
                ("gpu_mem_used_pct." + slug, used_pct(used, total), "%s %s used" % (name, kind))]
    live = next((m for m in models if m["state"] == "ok"), None)
    if live:
        out += [("gen_tps", live.get("tg_tps"), "Tokens a second"), ("prompt_tps", live.get("pp_tps"), ""),
                ("slots_busy", live.get("slots_busy"), "")]
    return [m for m in out if m[1] is not None]


def collect(root, run, listed=False, get=http_get):
    """(the GPUs, the model servers that were asked, how many more there are). A server is looked for only where a GPU is, or
    hosts.txt has a `gpus` line (`listed`): elsewhere a process of its name is most likely something else."""
    cards = collect_cards(Path(root) / "sys", run)
    servers = find_servers(Path(root) / "proc") if cards or listed else []
    return cards, collect_models(servers[:SERVERS_MAX], get), max(0, len(servers) - SERVERS_MAX)


def answer(argv, run=hktool.run_cmd, get=http_get):
    """What the child prints for argv (MARK, the root, "1" where hosts.txt has a `gpus` line): `collect` as one line of JSON."""
    _, root, listed = argv
    return json.dumps(collect(root, run, listed == "1", get))


class NoRead(Exception):
    """The GPUs' read gave no answer: str() says why, and `buses` are those of the GPUs it was to read."""

    def __init__(self, why, buses):
        super().__init__(why)
        self.buses = buses


def read_gpus(run, root, listed, waits_since=lambda: None):
    """`collect`'s answer for the host under `root`, from a child (this file, `answer`) that `run` ends after CHILD_S, as a
    mount's fill is read: a driver that hangs, as one that resets its GPU can, must cost the card its GPUs and no more, and
    a thread in such a read can't be ended. NoRead when no answer came: a late, killed or failed child, or one that printed
    something else; and none is started beside one of an earlier run that still waits (`waits_since()` says since when), so
    a hung driver keeps one child, not one a minute. No child where there is neither a GPU (`amd_gpus`) nor a `gpus` line."""
    here = amd_gpus(Path(root) / "sys")
    if not listed and not here:
        return [], [], 0
    buses = [short_bus(address) for address, _, _ in here]
    since = waits_since()
    if since:
        raise NoRead("no answer since " + since, buses)
    rc, out, err = run([sys.executable, __file__, MARK, str(root), "1" if listed else "0"], CHILD_S)
    if rc == 0:
        try:
            cards, models, left = json.loads(out)
            return cards, models, left
        except (TypeError, ValueError):
            pass
    if rc == 124:
        raise NoRead("no answer in %d s" % CHILD_S, buses)
    said = cell((err.strip().splitlines() or [""])[-1], 80)    # its error's last line, 80 characters as a mount's error
    raise NoRead("the read failed" + (" (%s)" % said if said else ""), buses)


if __name__ == "__main__":
    print(answer(sys.argv[1:]))

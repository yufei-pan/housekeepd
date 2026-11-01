"""Helper shipped with every housekeepd tool (Python 3.9; standard library only).

A tool builds a Report and prints it: markdown, then one status block, one metrics block and one action
block per action. Put untrusted text (journal lines, process names) in log(), never in md()."""
import json
import os
import re
import subprocess
import sys


def host():
    return os.environ.get("HK_HOST") or os.uname().nodename


def detail(argv):
    return "--detail" in argv


def args(argv):
    """The key=value pairs in argv (everything else is ignored)."""
    out = {}
    for a in argv:
        if "=" in a and not a.startswith("-"):
            k, v = a.split("=", 1)
            out[k.strip().lower()] = v
    return out


def fence_for(body):
    """A backtick fence longer than any backtick run in body, so the body cannot close it."""
    longest = max((len(m) for m in re.findall(r"`+", body)), default=0)
    return "`" * max(3, longest + 1)


def _one_line(text):
    return " ".join(str(text).split())


class Report:
    def __init__(self):
        self._parts = []      # md / log / chart text, in the order added
        self._findings = []
        self._metrics = []
        self._actions = []

    def md(self, text):
        self._parts.append(str(text).rstrip("\n"))

    def status(self, level, text, key=None):
        k = _one_line(key).replace("]", ")") if key else ""
        self._findings.append("%s%s %s" % (level, " [%s]" % k if k else "", _one_line(text)))

    def metric(self, name, value):
        self._metrics.append("%s %s" % (name, repr(float(value)) if not isinstance(value, int) else value))

    def log(self, lines, title=None):
        body = lines if isinstance(lines, str) else "\n".join(str(x) for x in lines)
        fence = fence_for(body)
        info = "log" + (" " + _one_line(title).replace("`", "'") if title else "")
        self._parts.append("%s%s\n%s\n%s" % (fence, info, body, fence))

    def chart(self, spec):
        self._parts.append("```chart\n%s\n```" % json.dumps(spec))

    def action(self, label, tool, args, for_key=None):
        item = {"label": label, "tool": tool, "args": dict(args)}
        if for_key:
            item["for"] = for_key
        self._actions.append(json.dumps(item))

    def emit(self, out=None):
        out = out or sys.stdout
        blocks = list(self._parts)
        if self._findings:
            blocks.append("```status\n%s\n```" % "\n".join(self._findings))
        if self._metrics:
            blocks.append("```metrics\n%s\n```" % "\n".join(self._metrics))
        for a in self._actions:
            blocks.append("```action\n%s\n```" % a)
        if blocks:
            out.write("\n\n".join(blocks) + "\n")
            out.flush()


def run_cmd(argv, timeout=10):
    """(returncode, stdout, stderr). 127 when the program is missing, 124 on timeout; never raises."""
    try:
        r = subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=timeout,
                           stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout, r.stderr
    except FileNotFoundError:
        return 127, "", "%s: not found" % argv[0]
    except subprocess.TimeoutExpired as e:
        return 124, _text(e.stdout), _text(e.stderr)
    except (OSError, ValueError) as e:
        return 127, "", str(e)


def _text(v):
    if v is None:
        return ""
    return v.decode("utf-8", "replace") if isinstance(v, bytes) else v


def fmt_bytes(n):
    n = float(n)
    if n < 1024:
        return "%d B" % n
    for unit in ("KiB", "MiB", "GiB", "TiB", "PiB"):
        n /= 1024.0
        if n < 1024 or unit == "PiB":
            return "%.1f %s" % (n, unit)


def fmt_age(seconds):
    s = float(seconds)
    if s < 60:
        return "%d s" % s
    if s < 3600:
        return "%d min" % (s // 60)
    if s < 86400:
        return "%.1f h" % (s / 3600.0)
    return "%d d" % (s // 86400)

"""Throwaway keys and public material for the key tests, made at test time with openssl, ssh-keygen and puttygen;
never a key from the host. A missing tool prints a `NOT CHECKED` line (have), and the tests that need it skip."""
import base64
import concurrent.futures
import json
import os
import random
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

PW = "pass:" + "throw" + "away" + "phrase"    # letters only: no rule reads it as a password
SPW = "throw" + "away" + "phrase"
# The 23 key types the scrubbers are measured on, and RSA-512 and RSA-768: "@" is the key file. A traditional key is
# made as PKCS#8, then written with `openssl pkey -traditional`.
TYPES = {}
for _b in (256, 384, 521):
    TYPES["ssh_ecdsa%d" % _b] = [["ssh-keygen", "-q", "-t", "ecdsa", "-b", str(_b), "-N", "", "-f", "@"]]
TYPES["ssh_ed25519"] = [["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "@"]]
TYPES["ssh_ed25519_enc"] = [["ssh-keygen", "-q", "-t", "ed25519", "-N", SPW, "-f", "@"]]
for _b in (2048, 3072, 4096):
    _rsa = ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:%d" % _b]
    TYPES["ssh_rsa%d" % _b] = [["ssh-keygen", "-q", "-t", "rsa", "-b", str(_b), "-N", "", "-f", "@"]]
    TYPES["p8_rsa%d" % _b] = [_rsa + ["-out", "@"]]
    TYPES["trad_rsa%d" % _b] = [_rsa + ["-out", "@.p8"], ["openssl", "pkey", "-in", "@.p8", "-traditional", "-out", "@"]]
_ec = ["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt"]
TYPES["p8_ec256"] = [_ec + ["ec_paramgen_curve:P-256", "-out", "@"]]
TYPES["p8_ec384"] = [_ec + ["ec_paramgen_curve:P-384", "-out", "@"]]
TYPES["p8_ed25519"] = [["openssl", "genpkey", "-algorithm", "ED25519", "-out", "@"]]
TYPES["p8_ed448"] = [["openssl", "genpkey", "-algorithm", "ED448", "-out", "@"]]
TYPES["p8_enc_rsa2048"] = [["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-aes256",
                            "-pass", PW, "-out", "@"]]
TYPES["trad_ec256"] = [_ec + ["ec_paramgen_curve:P-256", "-out", "@.p8"],
                       ["openssl", "pkey", "-in", "@.p8", "-traditional", "-out", "@"]]
TYPES["trad_ec384"] = [_ec + ["ec_paramgen_curve:P-384", "-out", "@.p8"],
                       ["openssl", "pkey", "-in", "@.p8", "-traditional", "-out", "@"]]
TYPES["trad_rsa2048_enc"] = [["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", "@.p8"],
                             ["openssl", "pkey", "-in", "@.p8", "-traditional", "-aes256", "-passout", PW, "-out", "@"]]
TYPES["pgp"] = None    # a GnuPG-armoured block of random bytes: a stand-in, no gpg-agent needed (pgp())
# Traditional RSA-512 and RSA-768 too, whose modulus INTEGER has a short length
for _b in (512, 768):
    TYPES["trad_rsa%d" % _b] = [["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:%d" % _b, "-out",
                                 "@.p8"], ["openssl", "pkey", "-in", "@.p8", "-traditional", "-out", "@"]]
TOOLS = {"ssh-keygen", "openssl"}    # what keys(), public_material() and key_sets() run (key_sets puttygen too, if there)
_told = set()


def have(tool, so="the tests that need it did not run"):
    """Whether tool is on PATH; when it is not, one `NOT CHECKED` line says so (once per tool)."""
    if shutil.which(tool):
        return True
    if tool not in _told:
        _told.add(tool)
        print("NOT CHECKED: no %s on PATH, so %s" % (tool, so))
    return False


def pgp(i):
    """A stand-in for a GnuPG private-key export: armour, a blank line, random bytes whose first is a secret key
    packet's tag (0x95 or 0x94, old format; 0xc5, new), a CRC line. Seeded by i."""
    rnd = random.Random(1000 + i)
    b = base64.b64encode(bytes(rnd.randrange(256) for _ in range(rnd.randrange(600, 1400)))).decode()
    body = [b[j:j + 64] for j in range(0, len(b), 64)]
    crc = "=" + base64.b64encode(bytes(rnd.randrange(256) for _ in range(3))).decode()
    first = base64.b64encode(bytes([rnd.choice([0x95, 0x94, 0xc5]), rnd.randrange(256), rnd.randrange(256)])).decode()
    body[0] = first + body[0][4:]
    armour = "PGP " + "PRIVATE KEY BLOCK-----"
    return "\n".join(["-----BEGIN " + armour, "", *body, crc, "-----END " + armour]) + "\n"


def _make(name, i, dst):
    if TYPES[name] is None:
        dst.write_text(pgp(i))
        return
    with tempfile.TemporaryDirectory(dir=dst.parent) as t:
        f = os.path.join(t, "k")
        for cmd in TYPES[name]:
            subprocess.run([x.replace("@", f) if x.startswith("@") else x for x in cmd], check=True, capture_output=True)
        os.replace(f, dst)


def keys(types, n, folder):
    """n throwaway private keys of each of types (names in TYPES), as folder/<type>/<i>.pem; type -> its key files.
    Made side by side, as many at once as the machine has CPUs."""
    folder = Path(folder)
    out = {t: [folder / t / ("%d.pem" % i) for i in range(n)] for t in types}
    for t in types:
        (folder / t).mkdir(parents=True, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        for job in [pool.submit(_make, t, i, p) for t in types for i, p in enumerate(out[t])]:
            job.result()
    return out


def _run(*cmd, cwd):
    return subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, text=True).stdout


# The folder test's key sets (claude-scrub's design, section 2.4): OpenSSH keys of every type and size, each with its
# public line, an RSA key with its certificate and an EC certificate (ssh-keygen, openssl), and with puttygen three .ppk
# keys (its default sizes) with their OpenSSH public keys, and its RSA key as an SSH2 private key with its SSH2 public
# block.
SSH_KINDS = {"ed25519": ["-t", "ed25519"], "rsa2048": ["-t", "rsa", "-b", "2048"], "rsa3072": ["-t", "rsa", "-b", "3072"],
             "rsa4096": ["-t", "rsa", "-b", "4096"], "ecdsa256": ["-t", "ecdsa", "-b", "256"],
             "ecdsa384": ["-t", "ecdsa", "-b", "384"], "ecdsa521": ["-t", "ecdsa", "-b", "521"]}
PUTTY_KINDS = ("ed25519", "rsa", "ecdsa")


def _set_jobs(putty):
    """The jobs that make one key set, each a list of commands run in order in the set's folder."""
    jobs = [[["ssh-keygen", "-q", *args, "-N", "", "-C", "made@up", "-f", kind]] for kind, args in SSH_KINDS.items()]
    for name, algo in (("rsa", ["RSA", "-pkeyopt", "rsa_keygen_bits:2048"]), ("ec", ["EC", "-pkeyopt", "ec_paramgen_curve:P-256"])):
        jobs.append([["openssl", "genpkey", "-algorithm", *algo, "-out", name + ".key"],
                     ["openssl", "req", "-new", "-x509", "-key", name + ".key", "-subj", "/CN=made.up", "-days", "1",
                      "-out", name + ".crt"]])
    for kind in PUTTY_KINDS if putty else ():
        job = [["puttygen", "-t", kind, "-O", "private", "-o", "ppk-" + kind, "--new-passphrase", "empty"],
               ["puttygen", "ppk-" + kind, "-O", "public-openssh", "-o", "ppkpub-" + kind]]
        if kind == "rsa":
            job += [["puttygen", "ppk-rsa", "-O", "private-sshcom", "-o", "sshcom"],
                    ["puttygen", "ppk-rsa", "-O", "public", "-o", "sshcompub"]]
        jobs.append(job)
    return jobs


def key_sets(n, folder, putty):
    """n key sets made fresh, side by side (as many commands at once as the machine has CPUs): for each, file name ->
    text. `<kind>` and `<kind>.pub` for each of SSH_KINDS, `rsa.key` and `rsa.crt`, `ec.key` and `ec.crt`; with putty
    also `ppk-<kind>` and `ppkpub-<kind>` for each of PUTTY_KINDS, `sshcom` and `sshcompub`."""
    dirs = [Path(folder) / str(i) for i in range(n)]
    for d in dirs:
        d.mkdir(parents=True)
        (d / "empty").write_text("")    # puttygen's new passphrase: none

    def make(d, job):
        for cmd in job:
            subprocess.run(cmd, cwd=d, check=True, capture_output=True)
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        for job in [pool.submit(make, d, job) for d in dirs for job in _set_jobs(putty)]:
            job.result()
    return [{p.name: p.read_text() for p in sorted(d.iterdir()) if p.name != "empty"} for d in dirs]


def public_material(folder):
    """Public material of each kind a key folder holds, made fresh: name -> its text. A certificate, a CSR, CRLs
    (version 2) signed with RSA, EC and Ed25519 keys, SubjectPublicKeyInfo of RSA, EC, Ed25519, Ed448, X25519 and X448
    keys, a PKCS#1 RSA public key, a PKCS#7 bundle, an ssh public line and its RFC 4716 form."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    algos = {"rsa": ["RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "ec": ["EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
             "ed25519": ["ED25519"], "ed448": ["ED448"], "x25519": ["X25519"], "x448": ["X448"]}
    out = {}
    for name, algo in algos.items():
        _run("openssl", "genpkey", "-algorithm", *algo, "-out", name + ".key", cwd=folder)
        out["spki-" + name] = _run("openssl", "pkey", "-in", name + ".key", "-pubout", cwd=folder)
    out["pkcs1-public"] = _run("openssl", "rsa", "-in", "rsa.key", "-RSAPublicKey_out", cwd=folder)
    out["csr"] = _run("openssl", "req", "-new", "-key", "rsa.key", "-subj", "/CN=made.up", cwd=folder)
    (folder / "ca.cnf").write_text("[ca]\ndefault_ca = d\n[d]\ndatabase = index.txt\ncrlnumber = crlnumber\n"
                                   "default_md = default\ndefault_crl_days = 1\n")
    for name in ("rsa", "ec", "ed25519"):
        cert = _run("openssl", "req", "-new", "-x509", "-key", name + ".key", "-subj", "/CN=made.up", "-days", "1",
                    cwd=folder)
        (folder / (name + ".crt")).write_text(cert)
        (folder / "index.txt").write_text("")
        (folder / "crlnumber").write_text("01\n")    # a CRL number makes it version 2: its TBS starts with version 1
        out["crl-" + name] = _run("openssl", "ca", "-gencrl", "-keyfile", name + ".key", "-cert", name + ".crt",
                                  "-config", "ca.cnf", cwd=folder)
        if name == "rsa":
            out["certificate"] = cert
    out["pkcs7"] = _run("openssl", "crl2pkcs7", "-nocrl", "-certfile", "rsa.crt", cwd=folder)
    _run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "made@up", "-f", "ssh", cwd=folder)
    out["ssh-public"] = (folder / "ssh.pub").read_text()
    out["ssh2-public"] = _run("ssh-keygen", "-e", "-f", "ssh.pub", cwd=folder)    # RFC 4716, with its Comment header
    return out


def small_encrypted(folder):
    """The small encrypted PKCS#8 keys of claude-scrub's R35 (outer length under 256 bytes, so a one-byte or short DER
    length), made fresh: name -> its text. Ed25519, X25519, Ed448 and P-256 under PBES2 (`-v2 aes256`) and PKCS#12-PBE
    (`-v1 PBE-SHA1-3DES`); X448 under PBES2 only, as the design measured them (its 45 keys)."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    algos = {"ed25519": ["ED25519"], "x25519": ["X25519"], "ed448": ["ED448"], "x448": ["X448"],
             "p256": ["EC", "-pkeyopt", "ec_paramgen_curve:P-256"]}
    out = {}
    for name, algo in algos.items():
        _run("openssl", "genpkey", "-algorithm", *algo, "-out", name + ".key", cwd=folder)
        for scheme, args in (("pbes2", ["-v2", "aes256"]), ("pkcs12", ["-v1", "PBE-SHA1-3DES"])):
            if (name, scheme) != ("x448", "pkcs12"):
                out[name + "-" + scheme] = _run("openssl", "pkcs8", "-topk8", "-in", name + ".key", *args,
                                                "-passout", PW, cwd=folder)
    return out


# ---- How a private key is printed (claude-scrub's design, section 1.3) --------------------------------------------
# 17 shapes, each as is, with CRLF, and inside one and two JSON layers (VARIANTS); every line cut narrower by another
# tool (NARROW); a key without its END line (no_end); and its cuts (cuts). The text around a key is made up: journal
# entries of the fields and sizes a real host's have.
def split_lines(text, ends=False):
    """text's lines at R45's line ends (`\n`, `\r\n`, `\r`; not Python's splitlines set), with their ends if ends."""
    found = re.findall(r"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+\Z", text)
    return found if ends else [x.rstrip("\r\n") for x in found]


def body_lines(text):
    """A key's secret lines: no armour, no `Name: value` header, no CRC line, 12 characters or more (the window a
    check reads)."""
    return [x for x in split_lines(text) if x and not x.startswith("-----") and ":" not in x and len(x) >= 12]


def per_line(prefix=lambda i: "", suffix=lambda i: ""):
    """Each line of a text with a prefix and a suffix (functions of the line's index)."""
    def f(text):
        lines = text.split("\n")
        end = lines.pop() == ""
        return "\n".join(prefix(i) + x + suffix(i) for i, x in enumerate(lines)) + ("\n" if end else "")
    return f


def _tool(cmd):
    def f(text):
        with tempfile.NamedTemporaryFile("w", suffix=".txt") as fh:
            fh.write(text)
            fh.flush()
            return subprocess.run([fh.name if c == "{}" else c for c in cmd], capture_output=True, text=True).stdout
    return f


# A journal entry's fields as journalctl prints them, with values of the lengths a real host's entries have (2,984
# entries: 1,137 characters as `-o json` at the median, 1,606 at most; 1,246 and 2,017 as json-pretty). SYSLOG_RAW, in
# some entries, is what makes the largest ones.
def _entry(rnd, message):
    def hexid(n=32):
        return "".join(rnd.choice("0123456789abcdef") for _ in range(n))
    e = {"__CURSOR": "s=%s;i=%s;b=%s;m=%s;t=%s;x=%s" % (hexid(), hexid(6), hexid(), hexid(9), hexid(13), hexid(16)),
         "__REALTIME_TIMESTAMP": str(1762596000000000 + rnd.randrange(10 ** 9)),
         "__MONOTONIC_TIMESTAMP": str(rnd.randrange(10 ** 10, 10 ** 11)), "__SEQNUM": str(rnd.randrange(10 ** 8, 10 ** 9)),
         "__SEQNUM_ID": hexid(), "_BOOT_ID": hexid(), "_MACHINE_ID": hexid(), "_HOSTNAME": "host-01", "PRIORITY": "6",
         "SYSLOG_FACILITY": "3", "SYSLOG_IDENTIFIER": "keytool", "_PID": str(rnd.randrange(1000, 4194304)), "_UID": "0",
         "_GID": "0", "_COMM": "keytool", "_EXE": "/usr/local/bin/keytool", "_CMDLINE": "/usr/local/bin/keytool --print"
         + " --verbose" * rnd.randrange(5), "_CAP_EFFECTIVE": "1ffffffffff", "_SELINUX_CONTEXT": "unconfined\n",
         "_SYSTEMD_CGROUP": "/system.slice/keytool.service", "_SYSTEMD_UNIT": "keytool.service",
         "_SYSTEMD_SLICE": "system.slice", "_SYSTEMD_INVOCATION_ID": hexid(), "_TRANSPORT": "stdout",
         "_STREAM_ID": hexid(), "_RUNTIME_SCOPE": "system"}
    # A fifth of entries carry a long raw line beside the message, 50 to 120 words: up to 600 characters, which makes
    # the largest entries as large as the real ones
    if rnd.random() < 0.2:
        e["SYSLOG_RAW"] = " ".join(rnd.choice(("request", "done", "in", "ms", "user", "session", "opened", "for"))
                                   for _ in range(rnd.randrange(50, 120)))
    items = list(e.items())
    items.insert(rnd.randrange(len(items) + 1), ("MESSAGE", message))    # MESSAGE anywhere, as in real entries
    return dict(items)


# The largest real entry as `-o json` (above). A test of the journal gap's reach takes every entry this large, so the
# gaps between a key's lines are the largest real ones and not what a seed's draw of sizes happens to give (with the
# fixed seed below, the whole-key test passed at a reach of 4,096 that real entries in two JSON layers exceed).
LARGEST_JSON = 1606


def _largest(e, size=LARGEST_JSON):
    """The entry with its SYSLOG_RAW sized so that its `-o json` form is `size` characters (LARGEST_JSON: the largest
    real entry; a test of a larger one asks for more), whatever its MESSAGE."""
    e = {k: v for k, v in e.items() if k != "SYSLOG_RAW"}
    n = size - len(json.dumps(e, separators=(",", ":"))) - len(',"SYSLOG_RAW":""')
    pad = "request done in ms for user session opened "
    e["SYSLOG_RAW"] = (pad * (size // len(pad) + 1))[:max(n, 0)]
    return e


def _entries(text, size=None):
    # The same entries in every run, whatever the key (any fixed seed): the gaps between a key's lines, which decide
    # what the journal gap reaches, don't change from run to run with the throwaway keys. `size`: every entry that large
    # as `-o json` (_largest), or as the draw made it
    rnd = random.Random(5)
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    return [_largest(_entry(rnd, x), size) if size else _entry(rnd, x) for x in lines]


def _jjson(text, size=None):
    return "".join(json.dumps(e, separators=(",", ":")) + "\n" for e in _entries(text, size))


def _jpretty(text, size=None):    # journalctl -o json-pretty's own layout: a tab per level, `"FIELD" : value`
    return "".join(json.dumps(e, indent="\t", separators=(",", " : ")) + "\n" for e in _entries(text, size))


def _jverbose(text, size=None):
    out = []
    for e in _entries(text, size):
        out.append("Sat 2026-11-08 10:00:00.000000 UTC [%s]" % e["__CURSOR"])
        out += ["    %s=%s" % (k, v) for k, v in e.items() if not k.startswith("__")]
    return "\n".join(out) + "\n"


def _jexport(text, size=None):
    out = []
    for e in _entries(text, size):
        out += ["%s=%s" % (k, v) for k, v in e.items()] + [""]
    return "\n".join(out) + "\n"


BAT = shutil.which("batcat") and "batcat" or "bat"    # Debian names it batcat
SHAPE_TOOLS = {"git-diff-color": "git", "bat-numbers": BAT, "grep-color-n": "grep"}
HOST64 = "h" * 20 + "-" + "x" * 43    # a 64-character host name: the widest journal prefix measured (300,000 lines)
SHAPES = {
    "plain": lambda t: t,
    "journal": per_line(lambda i: "2026-11-08T10:00:%02d+0000 host-01 sshd-keygen[1234]: " % (i % 60)),
    "journal-max": per_line(lambda i: "2026-11-08T10:00:%02d+0000 %s systemd-tmpfile[4194304]: " % (i % 60, HOST64)),
    "quote": per_line(lambda i: "> "),
    "repr-list": lambda t: repr(split_lines(t)),
    "json-list": lambda t: json.dumps(split_lines(t)),
    "json-list-pretty": lambda t: json.dumps(split_lines(t), indent=2),
    "compose": per_line(lambda i: "\x1b[36mweb-1  |\x1b[0m "),
    "kubectl": per_line(lambda i: "[pod/web-7d9f8b6c5d-x2x9z/app] "),
    "cat-A": per_line(suffix=lambda i: "$"),
    "git-diff-color": _tool(["git", "diff", "--no-index", "--color=always", "/dev/null", "{}"]),
    "bat-numbers": _tool([BAT, "--color=always", "--style=numbers", "--paging=never", "{}"]),
    "grep-color-n": _tool(["grep", "--color=always", "-n", "", "{}"]),
    "journal-json": _jjson,
    "journal-json-pretty": _jpretty,
    "journal-verbose": _jverbose,
    "journal-export": _jexport,
}
# journalctl's four forms with every entry as large as the largest real one
JOURNAL_LARGEST = {n: (lambda f: lambda t: f(t, LARGEST_JSON))(SHAPES[n])
                   for n in ("journal-json", "journal-json-pretty", "journal-verbose", "journal-export")}
# Every line cut narrower than a key line by another tool: `diff -y`'s 61 columns, a journal line cut to 100 columns
# (`cut -c1-100`), a `> ` quote cut at 56 characters of key, a fold at 56 under a journal prefix, and plain folds at 56
# and 40
NARROW = {
    "diff-y": lambda t: subprocess.run(["diff", "-y", "/dev/null", "-"], input=t, capture_output=True, text=True).stdout,
    "journal-cut100": lambda t: "".join(x[:100] + "\n" for x in split_lines(SHAPES["journal"](t))),
    "quote-cut56": lambda t: "".join(x[:58] + "\n" for x in split_lines(SHAPES["quote"](t))),
    "journal-fold56": lambda t: SHAPES["journal"]("".join(x[i:i + 56] + "\n" for x in split_lines(t)
                                                          for i in range(0, max(1, len(x)), 56))),
    "plain-fold56": lambda t: "".join(x[i:i + 56] + "\n" for x in split_lines(t) for i in range(0, max(1, len(x)), 56)),
    "plain-fold40": lambda t: "".join(x[i:i + 40] + "\n" for x in split_lines(t) for i in range(0, max(1, len(x)), 40)),
}
VARIANTS = {"as-is": lambda t: t, "crlf": lambda t: t.replace("\r\n", "\n").replace("\n", "\r\n"),
            "json": lambda t: json.dumps({"output": t}), "json2": lambda t: json.dumps({"result": json.dumps({"output": t})})}


def shapes():
    """SHAPES whose tool is on PATH: a missing one prints its `NOT CHECKED` line (have) and is left out."""
    return {n: f for n, f in SHAPES.items() if n not in SHAPE_TOOLS or have(SHAPE_TOOLS[n], "the %s shape did not run" % n)}


def no_end(text):
    """The key without its END line."""
    return "".join(x for x in split_lines(text, True) if not x.startswith("-----END"))


def one_line(text):
    """The key's body as one line, as `base64 -w0` of its DER writes it."""
    return "".join(x for x in split_lines(text) if x and not x.startswith("-----") and ":" not in x)


def cuts(key, at):
    """The key cut `at` characters into its first body line: "first-line", its BEGIN line, headers and blank line
    kept (a byte cut of the file); and "headless", its one-line body cut to `at` characters (a cut of `base64 -w0`)."""
    lines = split_lines(key, True)
    i = 0
    while i < len(lines) and (lines[i].startswith("-----") or ":" in lines[i] or not lines[i].strip()):
        i += 1
    return {"first-line": "".join(lines[:i]) + lines[i][:at], "headless": one_line(key)[:at]}


# Ordinary journal lines, made up: the text before and after a key in the leak cases
_WORDS = ("Started", "Finished", "session", "opened", "closed", "for", "user", "root", "request", "done", "in", "ms",
          "Reloading", "unit", "cache", "hit", "miss", "took", "port", "from")


def journal_text(rnd, n):
    """About n characters of made-up `journalctl -o short-iso` lines."""
    out = []
    while sum(map(len, out)) < n:
        out.append("2026-11-08T10:%02d:%02d+0000 host-01 %s[%d]: %s\n" % (
            rnd.randrange(60), rnd.randrange(60), rnd.choice(("sshd", "cron", "app", "systemd")), rnd.randrange(100, 9999),
            " ".join(rnd.choice(_WORDS) for _ in range(rnd.randrange(3, 12)))))
    return "".join(out)

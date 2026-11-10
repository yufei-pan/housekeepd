"""Throwaway keys and public material for the key tests, made at test time with openssl, ssh-keygen and puttygen;
never a key from the host. A missing tool prints a `NOT CHECKED` line (have), and the tests that need it skip."""
import base64
import concurrent.futures
import os
import random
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

"""Every frp config form that the review rounds and the checks against frpc 0.72.0 turned up, read by hkinv's tunnel
reader beside what frp 0.72.0 does with it, and a seeded random run against frp's own rule on the parsed tree. Synthetic
configs only.

A form's `truth` is what frp does with it: the targets it dials (ports on 127.0.0.1, or (address, port)), OPEN (it
publishes something with no one target: a plugin with no address, a store), or REFUSED (frp won't load it). Accept or
refuse was checked with frpc 0.72.0's own `verify` (2026-11-12: the 137 forms here). What frp dials is its rule, from the
v0.72.0 source: the file is TOML (go-toml) unless go-ini finds a `[common]` section first (pkg/config/load.go); a name
matches a field as Go's bytes.EqualFold does, the later one winning (encoding/json, pkg/util/jsonx); a service with a
plugin dials only the plugin's `localAddr` (client/proxy/proxy.go).

The reader may answer "targets not known" (its whys) for anything. Read whole, it must hold every target frp dials, and
frp must publish nothing beyond them: anything less is a silent miss, the one answer that is never right."""
from collections import namedtuple
import os
import random

import pytest

import hkinv
from hkinv import Proc

OPEN, REFUSED = "open", "refused"
L = "127.0.0.1"
HEAD = 'serverAddr = "203.0.113.5"\nserverPort = 7000\n'
TCP = '[[proxies]]\nname = "%s"\ntype = "tcp"\nremotePort = %d\n'
P22 = TCP % ("ssh", 6000) + 'localIP = "127.0.0.1"\nlocalPort = 22\n'
SMTP = {"conf.d/a.toml": TCP % ("smtp", 6001) + "localPort = 25\n"}
WHY = {"template": hkinv.SHAPE_TEMPLATE, "ini": hkinv.SHAPE_INI, "toml": hkinv.SHAPE_TOML, "name": hkinv.SHAPE_NAME,
       "twice": hkinv.SHAPE_TWICE, "proxies": hkinv.SHAPE_PROXIES, "no target": hkinv.SHAPE_NO_TARGET,
       "target": hkinv.SHAPE_TARGET, "includes": hkinv.SHAPE_INCLUDES, "empty": hkinv.SHAPE_EMPTY,
       "include": hkinv.TUNNEL_INCLUDE}
SHAPES = [phrase for name, phrase in vars(hkinv).items() if name.startswith("SHAPE_")]    # every one the reader has

Form = namedtuple("Form", "name files main truth whys reads")
FORMS = []


def form(name, text, truth=(), whys=(), main="frpc.toml", extra=None, reads=None):
    """`whys`: the reader's, by WHY's tags; `reads`: the targets it gives, when not frp's (read whole) or none (not)."""
    files = dict(extra or {}, **{main: text})
    ports = lambda ts: {(L, t) if isinstance(t, int) else t for t in ts}    # noqa: E731
    truth = truth if truth in (OPEN, REFUSED) else ports(truth)
    reads = ports(reads) if reads is not None else set() if whys or truth in (OPEN, REFUSED) else truth
    FORMS.append(Form(name, files, main, truth, set(whys), reads))


# --- the fleet's shapes, and plain variants
form("plain", HEAD + P22, [22])
form("fleet-shape", HEAD + 'includes = ["/etc/t/conf.d/*.toml"]\n[auth]\nmethod = "token"\ntoken = "x"\n[log]\nlevel = "info"\n'
     '[transport]\ntls.enable = true\n[webServer]\naddr = "127.0.0.1"\nport = 41400\nuser = "u"\npassword = "p"\n' + P22
     + '[[proxies]]\nname = "web"\ntype = "https"\ncustomDomains = ["a.example"]\n[proxies.plugin]\ntype = "https2http"\n'
       'localAddr = "127.0.0.1:8080"\ncrtPath = "/x.crt"\nkeyPath = "/x.key"\nhostHeaderRewrite = "127.0.0.1"\n'
       '[[visitors]]\nname = "v"\ntype = "stcp"\nserverName = "s"\nsecretKey = "k"\nbindAddr = "127.0.0.1"\nbindPort = 9000\n',
     [22, 8080, 25], extra=SMTP)
form("crlf", (HEAD + P22).replace("\n", "\r\n"), [22])
form("literal-ip-comment", HEAD + TCP % ("a", 6000) + "localIP = '127.0.0.1' # c\nlocalPort = 22 # c\n", [22])
form("visitors-only", HEAD + '[[visitors]]\nname = "v"\ntype = "stcp"\nserverName = "s"\nsecretKey = "k"\nbindPort = 9000\n')
form("visitors-inline", HEAD + 'visitors = [{name = "v", type = "stcp", serverName = "s", secretKey = "k", bindPort = 9000}]\n')
form("empty-lists", HEAD + 'proxies = []\nvisitors = []\n')
form("version", 'version = "v1"\n' + HEAD + P22, [22])
form("include-comment-only", HEAD + 'includes = ["/etc/t/conf.d/*.toml"]\n' + P22, [22], extra={"conf.d/a.toml": "# nothing\n"})
form("include-empty", HEAD + 'includes = ["/etc/t/conf.d/*.toml"]\n' + P22, [22], extra={"conf.d/a.toml": ""})
form("includes-match-nothing", HEAD + 'includes = ["/etc/t/conf.d/*.toml"]\n' + P22, [22], extra={"conf.d/notes.txt": "x"})
form("other-address", HEAD + TCP % ("a", 6000) + 'localIP = "192.0.2.7"\nlocalPort = 22\n', [("192.0.2.7", 22)])

# --- round 9's review: a target's name as a key elsewhere (Haiku B), one table in two cases (Opus N1)
form("B-metadatas-table", HEAD + P22 + '[proxies.metadatas]\nlocalPort = "9999"\n', [22])
form("B-metadatas-dotted", HEAD + P22 + 'metadatas.localPort = "9999"\n', [22])
form("B-metadatas-localAddr", HEAD + P22 + '[proxies.metadatas]\nlocalAddr = "127.0.0.1:9999"\n', [22])
form("B-annotations", HEAD + P22 + '[proxies.annotations]\nlocalPort = "9999"\nlocalIP = "192.0.2.9"\n', [22])
form("B-requestHeaders-set", HEAD + '[[proxies]]\nname = "w"\ntype = "http"\ncustomDomains = ["a.example"]\nlocalPort = 80\n'
     '[proxies.requestHeaders.set]\nlocalPort = "9999"\n', [80])
form("B-plugin-headers-set", HEAD + '[[proxies]]\nname = "w"\ntype = "https"\ncustomDomains = ["a.example"]\n[proxies.plugin]\n'
     'type = "https2http"\nlocalAddr = "127.0.0.1:8080"\n[proxies.plugin.requestHeaders.set]\nlocalAddr = "127.0.0.1:9999"\n', [8080])
form("B-headers-beside-an-open-plugin", HEAD + '[[proxies]]\nname = "w"\ntype = "http"\ncustomDomains = ["a.example"]\n'
     '[proxies.plugin]\ntype = "static_file"\nlocalPath = "/srv"\n[proxies.requestHeaders.set]\nlocalAddr = "127.0.0.1:9999"\n',
     OPEN, {"no target"})
form("B-top-metadatas", HEAD + P22 + '[metadatas]\nlocalPort = "9999"\n', [22])
N1 = HEAD + TCP % ("p", 6001)
form("N1-twin-plugin-tables", N1 + '[proxies.plugin]\ntype = "socks5"\n[proxies.Plugin]\ntype = "https2http"\nlocalAddr = "127.0.0.1:443"\n',
     OPEN, {"twice"}, reads=[443])
form("N1-twin-reversed", N1 + '[proxies.Plugin]\ntype = "https2http"\nlocalAddr = "127.0.0.1:443"\n[proxies.plugin]\ntype = "socks5"\n',
     OPEN, {"twice", "no target"})
form("N1-twin-dotted", N1 + 'plugin.type = "socks5"\n[proxies.Plugin]\ntype = "https2http"\nlocalAddr = "127.0.0.1:443"\n',
     OPEN, {"twice"}, reads=[443])
form("N1-twin-dotted-upper", N1 + 'Plugin.type = "https2http"\nPlugin.localAddr = "127.0.0.1:443"\n[proxies.plugin]\ntype = "socks5"\n',
     OPEN, {"twice", "no target"})

# --- earlier rounds' forms
form("R3-key-twice-cases", HEAD + TCP % ("a", 6000) + "localPort = 22\nLocalPort = 80\n", [22], {"twice"}, reads=[80])
form("R3-key-twice-cases-rev", HEAD + TCP % ("a", 6000) + "LocalPort = 80\nlocalPort = 22\n", [22], {"twice"}, reads=[22])
form("other-case", 'SERVERADDR = "203.0.113.5"\n[[Proxies]]\nNAME = "a"\nTYPE = "tcp"\nREMOTEPORT = 6000\nLOCALPORT = 22\n', [22])
form("quoted-key", HEAD + TCP % ("a", 6000) + '"localPort" = 22\n', [22])
form("quoted-header", HEAD + '[["proxies"]]\nname = "a"\ntype = "tcp"\nremotePort = 6000\nlocalPort = 22\n', [22])
form("quoted-plugin-header", HEAD + P22 + '[proxies."plugin"]\ntype = "socks5"\n', OPEN, {"no target"})
form("escaped-key-twin", HEAD + TCP % ("a", 6000) + 'localPort = 22\n"\\u004cocalPort" = 80\n', [22], {"twice"}, reads=[80])
form("quoted-includes", HEAD + '"includes" = ["/etc/t/conf.d/*.toml"]\n' + P22, [22, 25], extra=SMTP)
form("Includes-case", HEAD + 'Includes = ["/etc/t/conf.d/*.toml"]\n' + P22, [22, 25], extra=SMTP)
form("includes-twin", HEAD + 'includes = ["/etc/t/none/*.toml"]\nIncludes = ["/etc/t/conf.d/*.toml"]\n' + P22, [22], {"twice"},
     extra=dict(SMTP, **{"none/.keep": ""}), reads=[22, 25])
form("inline-proxies", HEAD + 'proxies = [{name = "a", type = "tcp", remotePort = 6000, localPort = 22}]\n', [22])
form("inline-plugin-socks", HEAD + P22 + 'plugin = { type = "socks5" }\n', OPEN, {"no target"})
form("inline-plugin-addr", HEAD + '[[proxies]]\nname = "w"\ntype = "https"\ncustomDomains = ["a.example"]\n'
     'plugin = { type = "https2http", localAddr = "127.0.0.1:8080" }\n', [8080])
form("store", HEAD + P22 + '[store]\npath = "./store.json"\n', OPEN, {"name"}, reads=[22])
form("store-dotted", HEAD + 'store.path = "./store.json"\n' + P22, OPEN, {"name"}, reads=[22])
form("store-other-case", HEAD + 'Store.Path = "./store.json"\n' + P22, OPEN, {"name"}, reads=[22])
form("store-dotted-in-a-service", HEAD + P22 + 'store.path = "./store.json"\n', REFUSED, reads=[22])    # TOML puts it in
#   the service, where frp refuses it
form("plugin-socks-leftover-port", HEAD + P22 + '[proxies.plugin]\ntype = "socks5"\n', OPEN, {"no target"})
form("plugin-dotted-socks", HEAD + P22 + 'plugin.type = "socks5"\n', OPEN, {"no target"})
form("plugin-static-file", HEAD + TCP % ("f", 6000) + '[proxies.plugin]\ntype = "static_file"\nlocalPath = "/srv"\n', OPEN, {"no target"})
form("plugin-unix", HEAD + P22 + '[proxies.plugin]\ntype = "unix_domain_socket"\nunixPath = "/run/x.sock"\n', OPEN, {"no target"})
form("plugin-other-case", HEAD + '[[Proxies]]\nname = "s"\ntype = "tcp"\nremotePort = 6000\nLocalPort = 8081\n[Proxies.Plugin]\n'
     'type = "socks5"\n', OPEN, {"no target"})
form("plugin-beside-a-service", HEAD + P22 + TCP % ("s", 6001) + '[proxies.plugin]\ntype = "socks5"\n', OPEN, {"no target"},
     reads=[22])
form("plugin-addr-leftover-port", HEAD + '[[proxies]]\nname = "w"\ntype = "https"\ncustomDomains = ["a.example"]\nlocalPort = 9999\n'
     '[proxies.plugin]\ntype = "https2http"\nlocalAddr = "127.0.0.1:8080"\n', [8080])
form("plugin-dotted-addr", HEAD + '[[proxies]]\nname = "w"\ntype = "https"\ncustomDomains = ["a.example"]\n'
     'plugin.type = "https2http"\nplugin.localAddr = "127.0.0.1:8080"\n', [8080])
form("plugin-addr-no-host", HEAD + '[[proxies]]\nname = "w"\ntype = "https"\ncustomDomains = ["a.example"]\n'
     'plugin.type = "https2http"\nplugin.localAddr = ":8080"\n', [8080])
form("block-resumed-after-table", HEAD.replace("serverPort = 7000\n", "") + P22 + '[log]\nlevel = "info"\n[proxies.plugin]\n'
     'type = "socks5"\n', OPEN, {"no target"})
form("unknown-top-name", HEAD + 'newThing = 1\n' + P22, REFUSED, {"name"}, reads=[22])
form("top-level-localPort", HEAD + 'localPort = 23\n' + P22, REFUSED, {"name"}, reads=[22])
form("localAddr-on-a-service", HEAD + TCP % ("a", 6000) + 'localAddr = "127.0.0.1:22"\n', REFUSED, {"no target"})    # a
#   plugin's key: round 9's reader took it as the service's target
form("localPort-in-another-table", HEAD + '[webServer]\nlocalPort = 8080\n' + P22, REFUSED, reads=[22])
form("wrapped-list", HEAD + '[[proxies]]\nname = "w"\ntype = "http"\ncustomDomains = [\n  "a.example",\n  "b.example",\n]\n'
     'localPort = 80\n', [80])
form("wrapped-includes", HEAD + 'includes = [\n  "/etc/t/conf.d/*.toml",\n]\n' + P22, [22, 25], extra=SMTP)
form("multiline-string-looks-like-config", HEAD + P22 + '[proxies.metadatas]\nnote = """\n[[proxies]]\nlocalPort = 9999\n"""\n', [22])
form("multiline-string-hides-block", HEAD + 'metadatas.note = """\n' + P22 + '"""\n')
form("yaml", 'serverAddr: 203.0.113.5\nproxies:\n- name: a\n  type: tcp\n  remotePort: 6000\n  localPort: 22\n', [22], {"toml"},
     main="frpc.yaml")
form("json", '{"serverAddr": "203.0.113.5", "proxies": [{"name": "a", "type": "tcp", "remotePort": 6000, "localPort": 22}]}\n',
     [22], {"toml"}, main="frpc.json")
form("yaml-includes", 'serverAddr: 203.0.113.5\nincludes:\n- /etc/t/conf.d/*.toml\n', [25], {"toml"}, main="frpc.yaml", extra=SMTP)
form("another-tools-yaml", "tunnel: 0f3a\ningress:\n  - hostname: app.example\n    service: http://app:80\n", REFUSED, {"toml"},
     main="frpc.yaml")
form("ini", '[common]\nserver_addr = 203.0.113.5\nserver_port = 7000\n[ssh]\ntype = tcp\nlocal_port = 22\nremote_port = 6000\n', [22],
     {"ini"}, main="frpc.ini")
form("ini-proxies-x", '[common]\nserver_addr = 203.0.113.5\n[proxies.x]\ntype = tcp\nlocal_port = 22\nremote_port = 6000\n', [22],
     {"ini"}, main="frpc.ini")
form("ini-named-toml", '[common]\nserver_addr = 203.0.113.5\n[ssh]\ntype = tcp\nlocal_port = 22\nremote_port = 6000\n', [22],
     {"ini"})
form("ini-inside-toml-string", 'serverAddr = "203.0.113.5"\nmetadatas.x = \'\'\'\n[common]\nserver_addr = 203.0.113.5\n[ssh]\n'
     'type = tcp\nlocal_port = 22\nremote_port = 6000\n[common]\ny = \'\'\'\n', [22], {"ini"})
form("ini-line-indented-with-comment", 'serverAddr = "203.0.113.5"\nmetadatas.x = \'\'\'\n  [common] ; c\nserver_addr = 203.0.113.5\n'
     '[ssh]\ntype = tcp\nlocal_port = 22\nremote_port = 6000\n\'\'\'\n', [22], {"ini"})
form("common-in-a-value", HEAD + 'user = "[common]"\n' + P22, [22])    # no section line to go-ini
INI_INSIDE = 'serverAddr = "203.0.113.5"\nmetadatas.x = \'\'\'\n[%s]\nserver_addr = 203.0.113.5\n[ssh]\ntype = tcp\nlocal_port = 22\n' \
    'remote_port = 6000\n[%s]\ny = \'\'\'\n'
form("ini-line-in-capitals", INI_INSIDE % ("Common", "Common") + P22, [22])    # go-ini keeps a section's case, and frp asks for
#   `common` as it is (ini.Load, GetSection("common")): checked with frpc 0.72.0, which reads this as TOML and the same text
#   with `[common]` as INI
form("ini-line-in-capitals-all", INI_INSIDE % ("COMMON", "COMMON") + P22, [22])
form("ini-line-in-lower-case", INI_INSIDE % ("common", "common") + P22, [22], {"ini"})
form("common-after-a-key", HEAD + 'user = "x" [common]\n' + P22, REFUSED, {"toml"})
form("ini-line-in-an-included-string", HEAD + 'includes = ["/etc/t/conf.d/*.toml"]\n' + P22, [22, 25],
     extra={"conf.d/a.toml": TCP % ("smtp", 6001) + "localPort = 25\n[proxies.metadatas]\nx = '''\n[common]\n'''\n"})
form("template-port", HEAD + TCP % ("a", 6000) + 'localPort = {{ .Envs.DC4_NOPE }}\n', REFUSED, {"template"})
form("template-range", HEAD + '{{- range $_, $v := parseNumberRangePair "6000-6001" "22-23" }}\n[[proxies]]\nname = "r-{{ $v.First }}"\n'
     'type = "tcp"\nlocalPort = {{ $v.Second }}\nremotePort = {{ $v.First }}\n{{- end }}\n', [22, 23], {"template"})
form("template-in-a-comment", HEAD + P22 + "# {{ .Envs.HOME }}\n", [22], {"template"})
form("template-in-an-include", HEAD + 'includes = ["/etc/t/conf.d/*.toml"]\n' + P22, [22, 25], {"template"}, reads=[22],
     extra={"conf.d/a.toml": TCP % ("smtp", 6001) + "localPort = 25\n# {{ .Envs.HOME }}\n"})
form("enabled-false", HEAD + P22 + TCP % ("b", 6001) + "localPort = 23\nenabled = false\n", [22], reads=[22, 23])    # approved
#   limitation: an over-count
form("hex-port", HEAD + TCP % ("a", 6000) + "localPort = 0x16\n", [22])
form("underscore-port", HEAD + TCP % ("a", 6000) + "localPort = 2_2\n", [22])
form("float-port", HEAD + TCP % ("a", 6000) + "localPort = 22.0\n", [22], {"target"})
form("string-port", HEAD + TCP % ("a", 6000) + 'localPort = "22"\n', REFUSED, {"target"})
form("list-port", HEAD + TCP % ("a", 6000) + 'localPort = [22]\n', REFUSED, {"target"})
form("port-out-of-range", HEAD + TCP % ("a", 6000) + 'localPort = 99999\n', REFUSED, {"target"})
form("bool-port", HEAD + TCP % ("a", 6000) + 'localPort = true\n', REFUSED, {"target"})
form("huge-int-port", HEAD + TCP % ("a", 6000) + "localPort = " + "9" * 5000 + "\n", REFUSED, {"toml"})    # past Python's
#   digit limit: tomli lets the ValueError through
form("nested-too-deep", HEAD + "start = " + "[" * 500 + "]" * 500 + "\n" + P22, REFUSED, {"toml"})
form("escaped-ip", HEAD + TCP % ("a", 6000) + 'localIP = "127.0.0.\\u0031"\nlocalPort = 22\n', [22])
form("empty-ip", HEAD + TCP % ("a", 6000) + 'localIP = ""\nlocalPort = 22\n', [22])    # frp fills an empty localIP with
#   127.0.0.1 (ProxyBaseConfig.Complete: util.EmptyOr)
form("empty-ip-beside-a-plugin", HEAD + '[[proxies]]\nname = "w"\ntype = "https"\ncustomDomains = ["a.example"]\nlocalIP = ""\n'
     '[proxies.plugin]\ntype = "https2http"\nlocalAddr = "127.0.0.1:8080"\n', [8080])
form("ip-not-a-string", HEAD + TCP % ("a", 6000) + 'localIP = 0\nlocalPort = 22\n', REFUSED, {"target"})    # EmptyOr is for text
form("localhost", HEAD + TCP % ("a", 6000) + 'localIP = "localhost"\nlocalPort = 22\n', [("localhost", 22)])    # a name: Go's
#   resolver may give it ::1 as well as 127.0.0.1, and its dialer falls back to the other
form("ipv6-any-address", HEAD + TCP % ("a", 6000) + 'localIP = "::"\nlocalPort = 22\n', [("::", 22)])    # Go dials :: and
#   then 0.0.0.0: both loopbacks (hkinv.dialled)
form("dash-ip", HEAD + TCP % ("a", 6000) + 'localIP = "-"\nlocalPort = 22\n', [("-", 22)], {"target"})    # a name to frp
#   (a hosts line can name it); no letter, no digit, no address to the reader
form("localhost-in-a-plugin-address", HEAD + '[[proxies]]\nname = "w"\ntype = "https"\ncustomDomains = ["a.example"]\n'
     'plugin.type = "https2http"\nplugin.localAddr = "localhost:8080"\n', [("localhost", 8080)])
form("twin-arrays", HEAD + P22 + '[[Proxies]]\nname = "b"\ntype = "tcp"\nremotePort = 6001\nlocalPort = 23\n', [22], {"twice"},
     reads=[23])
form("twin-proxies-key", HEAD + 'Proxies = []\n' + P22, [22], {"twice"}, reads=[22])
form("twin-proxies-key-rev", HEAD + 'proxies = []\n[[Proxies]]\nname = "b"\ntype = "tcp"\nremotePort = 6001\nlocalPort = 23\n',
     (), {"twice"}, reads=[23])
form("metadata-twin-harmless", HEAD + P22 + '[proxies.metadatas]\nowner = "a"\nOwner = "b"\n', [22], {"twice"}, reads=[22])    # both kept:
#   the reader still says so, toward a push
form("metadata-harmless", HEAD + P22 + '[proxies.metadatas]\nowner = "ops"\n', [22])
form("healthcheck-localPort", HEAD + P22 + '[proxies.healthCheck]\nlocalPort = 9999\n', REFUSED, reads=[22])
form("empty-plugin-table", HEAD + P22 + '[proxies.plugin]\n', REFUSED, {"no target"})
form("same-key-twice", HEAD + TCP % ("a", 6000) + "localPort = 22\nlocalPort = 80\n", REFUSED, {"toml"})
form("plugin-table-twice", HEAD + P22 + '[proxies.plugin]\ntype = "socks5"\n[proxies.plugin]\nusername = "u"\n', REFUSED, {"toml"})
form("dotted-then-header", HEAD + P22 + 'plugin.type = "socks5"\n[proxies.plugin]\nusername = "u"\n', REFUSED, {"toml"})
form("proxies-as-table", HEAD + '[proxies]\nname = "a"\ntype = "tcp"\nlocalPort = 22\n', REFUSED, {"proxies"})
form("proxies-as-words", HEAD + 'proxies = ["a"]\n', REFUSED, {"proxies"})
form("plugin-before-block", HEAD + '[proxies.plugin]\ntype = "socks5"\n' + P22, REFUSED, {"toml"})
form("bom", "\ufeff" + HEAD + P22, REFUSED, {"toml"})
form("vertical-tab", HEAD + TCP % ("a", 6000) + "localPort = 22\x0b[[proxies]]\nlocalPort = 9\n", REFUSED, {"toml"})
form("header-not-closed", HEAD + P22 + '[[proxies]\nname = "f"\n', REFUSED, {"toml"})
form("toml11-multiline-inline", HEAD + 'proxies = [{name = "a", type = "tcp",\n  remotePort = 6000, localPort = 22,\n}]\n', [22])
form("toml11-escape-e", HEAD + P22 + '[proxies.metadatas]\nnote = "a\\eb"\n', [22])
form("no-port-no-plugin", HEAD + TCP % ("a", 6000), (), {"no target"})    # frp publishes a port that dials nothing
form("old-style-key", HEAD + TCP % ("a", 6000) + "local_port = 22\n", REFUSED, {"no target"})
form("subtable-then-more-blocks", HEAD + P22 + '[proxies.transport]\nuseEncryption = true\n' + TCP % ("b", 6001) + "localPort = 23\n",
     [22, 23])
form("nontoml-name-toml-content", HEAD + P22, [22], main="frpc.conf")
form("includes-no-list", HEAD + 'includes = "/etc/t/conf.d/a.toml"\n' + P22, REFUSED, {"includes"}, reads=[22])
form("includes-bracket-pattern", HEAD + 'includes = ["/etc/t/conf.d/[^b]*.toml"]\n' + P22, [22, 25], {"include"}, extra=SMTP,
     reads=[22])
# --- final review 2: frp splits an `includes` entry with Go's filepath.Dir and filepath.Base, which both ignore a trailing
# slash: `/etc/t/conf.d/` loads the file named like its folder (conf.d/conf.d), and nothing else in the folder
LIKE_ITS_FOLDER = {"conf.d/conf.d": TCP % ("smtp", 6001) + "localPort = 25\n"}
form("includes-trailing-slash", HEAD + 'includes = ["/etc/t/conf.d/"]\n' + P22, [22, 25], extra=LIKE_ITS_FOLDER)
form("includes-two-trailing-slashes", HEAD + 'includes = ["/etc/t/conf.d//"]\n' + P22, [22, 25], extra=LIKE_ITS_FOLDER)
form("includes-trailing-slash-no-such-name", HEAD + 'includes = ["/etc/t/conf.d/"]\n' + P22, [22], extra=SMTP)
form("includes-trailing-dot", HEAD + 'includes = ["/etc/t/conf.d/."]\n' + P22, [22], extra=LIKE_ITS_FOLDER)
form("includes-folder-without-a-slash", HEAD + 'includes = ["/etc/t/conf.d"]\n' + P22, [22], extra=LIKE_ITS_FOLDER)
form("includes-star-after-the-slash", HEAD + 'includes = ["/etc/t/conf.d/*"]\n' + P22, [22, 25], extra=LIKE_ITS_FOLDER)
form("empty-file", "", (), {"empty"})
form("comments-only", "# nothing here\n\n# at all\n", (), {"empty"})
form("not-utf8", (HEAD + P22).replace("ssh", "s\udcffh"), REFUSED, {"toml"})

# --- frp folds names as Go's bytes.EqualFold does (the long s and the Kelvin sign), and nothing more
form("long-s-proxies-alone", HEAD + '[["proxie\\u017f"]]\nname = "a"\ntype = "tcp"\nremotePort = 6000\nlocalPort = 22\n', [22])
form("long-s-proxies-beside", HEAD + P22 + '[["proxie\\u017f"]]\nname = "b"\ntype = "tcp"\nremotePort = 6001\nlocalPort = 23\n', [23],
     {"twice"}, reads=[23])
form("long-s-store", HEAD + P22 + '["\\u017ftore"]\npath = "./s.json"\n', OPEN, {"name"}, reads=[22])
form("kelvin-name", HEAD + '"udpPac\\u212aetSize" = 1500\n' + P22, [22])
form("sharp-s-is-no-ss", HEAD + '"natHoleStunServer" = "stun.example:41478"\n"natHole\\u00dftunServer" = "x"\n' + P22, REFUSED,
     {"name"}, reads=[22])
form("ligature-is-no-st", HEAD + '"natHole\\ufb06unServer" = "x"\n' + P22, REFUSED, {"name"}, reads=[22])
form("sharp-s-in-a-map-is-no-twin", HEAD + P22 + '[proxies.metadatas]\nass = "1"\n"a\\u00df" = "2"\n', [22])
form("plugin-headers-twin", HEAD + '[[proxies]]\nname = "w"\ntype = "https"\ncustomDomains = ["a.example"]\n[proxies.plugin]\n'
     'type = "https2http"\nlocalAddr = "127.0.0.1:8080"\n[proxies.plugin.requestHeaders.set]\nx-a = "1"\nX-A = "2"\n', [8080], {"twice"}, reads=[8080])


def proc_of(argv):
    return Proc(300, "/opt/tun/frpc", "frpc", argv, "", False, (1, 2))


def read_form(f):
    """(targets, {why}) of a form, as tunnel_targets reads a program started `frpc -c /etc/t/<main>`."""
    files = {"/etc/t/" + name: text.encode("utf-8", "surrogateescape") for name, text in f.files.items()}
    folders = {}
    for path in files:
        folders.setdefault(os.path.dirname(path), []).append(os.path.basename(path))
    unknown = []
    got = hkinv.tunnel_targets([proc_of(["frpc", "-c", "/etc/t/" + f.main])], {"frpc"}, read=files.get,
                               names=lambda folder: sorted(folders[folder]) if folder in folders else None, unknown=unknown)
    return got, {why for _, why in unknown}


@pytest.mark.parametrize("f", FORMS, ids=[f.name for f in FORMS])
def test_every_named_form_is_read_as_frp_reads_it_or_is_targets_not_known(f):
    got, whys = read_form(f)
    assert whys == {WHY[w] for w in f.whys}
    if not whys and f.truth != REFUSED:    # read whole: every target frp dials, and nothing it publishes beyond them.
        #   A file frp refuses publishes nothing; what frp refuses inside a table it knows is frp's to check
        assert f.truth != OPEN and f.truth <= got
    assert got == f.reads


def test_the_forms_are_named_once_and_every_why_has_one():
    assert len({f.name for f in FORMS}) == len(FORMS)
    assert {w for f in FORMS for w in f.whys} == set(WHY)
    assert {WHY[w] for w in WHY} - {hkinv.TUNNEL_INCLUDE} == set(SHAPES)


def test_no_form_frp_loads_is_a_silent_miss():
    loaded = [f for f in FORMS if f.truth != REFUSED]
    misses = [f.name for f in loaded if not read_form(f)[1] and (f.truth == OPEN or not f.truth <= read_form(f)[0])]
    assert misses == [] and len(loaded) > 80


def test_every_shape_phrase_is_about_one_thing():
    """A phrase joins the card's whys with ", ", so it holds none."""
    assert len(set(SHAPES)) == len(SHAPES)
    assert all("," not in why and "(" not in why for why in SHAPES + [hkinv.TUNNEL_ARGS, hkinv.TUNNEL_NO_CONFIG])


# --- random configs, against frp's rule applied to the parsed tree

def go_fold(name):
    """A name as Go's bytes.EqualFold compares it, for frp's ASCII names: case aside, U+017F is s and U+212A is k."""
    return "".join("s" if c == "\u017f" else "k" if c == "\u212a" else c.lower() if c < "\x80" else c for c in name)


def field(table, name):
    """What frp's decoder puts in field `name` of a table: the value of the last key, in byte order (frp writes the parsed
    tree as JSON with sorted keys), that matches it."""
    keys = sorted((k for k in table if go_fold(k) == name), key=lambda k: k.encode())
    return table[keys[-1]] if keys else None


def spelled(host):
    """A target's host as this oracle spells it: lower case, and 0.0.0.0 as 127.0.0.1 (frp reaches the same listeners
    through both). It is its own rule, not hkinv.target_address, which is the code under test: through that one, a
    regression in the reader's spelling would move the oracle with it and the run would never see it."""
    host = host.lower()
    return L if host == "0.0.0.0" else host


def frp_dials(tree):
    """(targets, open) frp 0.72.0 would publish from a parsed tree it loads: a store opens it, each service gives its
    plugin's localAddr or its localIP:localPort, and a plugin without an address opens it."""
    targets, opened = set(), False
    if field(tree, "store") is not None:
        opened = True
    for service in field(tree, "proxies") or []:
        plugin = field(service, "plugin")
        if plugin is not None:
            addr = field(plugin, "localaddr") if isinstance(plugin, dict) else None
            if not isinstance(addr, str):
                opened = True
                continue
            host, _, port = addr.rpartition(":")
            targets.add((spelled(host or L), int(port)))
        elif field(service, "localport") is not None:
            targets.add((spelled(field(service, "localip") or L), field(service, "localport")))
    return targets, opened


def random_config(rng):
    """A synthetic frp config, hostile on purpose: names in other cases and quoted, the long s, target-named keys in
    maps and sub-tables, dotted keys, inline tables, plugins twice, a store, a table between a service and its own."""
    def spell(name, p_case=0.06, p_quote=0.04):
        if rng.random() < p_case:
            name = rng.choice([name.lower(), name.upper(), name[0].upper() + name[1:], name.swapcase(),
                               name.replace("s", "\u017f", 1)])
        return '"%s"' % name if rng.random() < p_quote or not name.isascii() else name

    lines = ['%s = "203.0.113.5"' % spell("serverAddr")]
    if rng.random() < 0.05:
        lines.append("%s = []" % spell("proxies", 0.5))
    if rng.random() < 0.15:
        lines.append('metadatas.%s = "x"' % rng.choice(["a", "localPort", "plugin"]))
    tops = []
    if rng.random() < 0.5:
        tops.append('[%s]\nlevel = "info"' % spell("log"))
    if rng.random() < 0.3:
        tops.append("[%s]\ntls.enable = true" % spell("transport"))
    if rng.random() < 0.04:
        tops.append('[%s]\npath = "./s.json"' % spell("store", 0.3))
    rng.shuffle(tops)
    first = rng.randint(0, len(tops))
    lines += tops[:first]
    for i in range(rng.randint(0, 3)):
        port, other = rng.choice([22, 80, 443, 8080]), rng.choice([25, 5432, 6379, 9999])
        block = ["[[%s]]" % spell("proxies", 0.04, 0.03), 'name = "p%d"' % i, 'type = "tcp"', "remotePort = %d" % (6000 + i)]
        own = []
        if rng.random() < 0.9:
            own.append("%s = %d" % (spell("localPort"), port))
        if rng.random() < 0.04:
            own.append("%s = %d" % (rng.choice(["LocalPort", "localport", "LOCALPORT"]), other))
        if rng.random() < 0.4:
            ips = [L, "127.0.0.2", "0.0.0.0", "localhost", "LOCALHOST", "::"]
            own.append('%s = "%s"' % (spell("localIP"), rng.choice(ips)))
        subs = []
        for table in ("metadatas", "annotations"):
            if rng.random() < 0.25:
                keys = rng.sample(["owner", "localPort", "localAddr", "localIP", "plugin", "type", "Owner"], rng.randint(1, 3))
                subs.append((table, ['%s = "%s"' % (k, rng.choice(["%s:%d" % (L, other), str(other), "x"])) for k in keys]))
        if rng.random() < 0.2:
            subs.append((spell("transport"), ["useEncryption = true"]))
        plugins = [['type = "socks5"'], ['type = "https2http"', '%s = "%s:%d"' % (spell("localAddr"), L, other)],
                   ['type = "static_file"', 'localPath = "/srv"'], ['type = "http_proxy"']]
        if rng.random() < 0.35:
            subs.append((spell("plugin", 0.08, 0.04), rng.choice(plugins)))
            if rng.random() < 0.1:
                subs.append((rng.choice(["Plugin", "PLUGIN", "plugin"]), rng.choice(plugins)))
        rng.shuffle(subs)
        dotted, tables = [], []
        for name, keys in subs:
            shape = rng.random()
            if shape < 0.25:
                dotted += ["%s.%s" % (name, k) for k in keys]
            elif shape < 0.33:
                dotted.append("%s = { %s }" % (name, ", ".join(keys)))
            else:
                if rng.random() < 0.05 and tops:
                    tables.append(rng.choice(tops))    # a top-level table between a service and its own
                tables.append("[%s.%s]\n%s" % (rng.choice(["proxies"] * 12 + ["Proxies"]), name, "\n".join(keys)))
        body = own + dotted
        rng.shuffle(body)
        lines += block + body + tables
    if rng.random() < 0.15:
        lines += ["[[visitors]]", 'name = "v"', 'type = "stcp"', 'serverName = "s"', 'secretKey = "k"', "bindPort = 9000"]
    return "\n".join(lines + tops[first:]) + "\n"


RANDOM_CONFIGS = 20000    # measured 2026-11-12: 3 to 4 s on one core, and each verdict over a thousand times (9,887 read
#   whole, 8,512 not known, 1,601 not TOML). The 20,000 of 2026-11-11 (9,811, 8,487, 1,702) through frp's own verify gave
#   0 misses; the draws changed on 2026-11-12 only by two more spellings of `localIP`, `LOCALHOST` and `::`, so the run
#   sees the reader's spelling rules (`spelled` is the oracle's own), and frp's verify accepts each (checked, 0.72.0)


def test_random_configs_are_never_a_silent_miss_against_frps_rule_on_the_parsed_tree():
    rng = random.Random(20261111)
    tally = {"whole": 0, "not known": 0, "not toml": 0}
    misses = []
    for _ in range(RANDOM_CONFIGS):
        text = random_config(rng)
        try:
            tree = hkinv.tomli.loads(text)
        except hkinv.tomli.TOMLDecodeError:
            tally["not toml"] += 1
            continue
        got, _, shapes = hkinv._config_targets(text.encode())
        if shapes:
            tally["not known"] += 1
            continue
        tally["whole"] += 1
        truth, opened = frp_dials(tree)
        if opened or not truth <= got:
            misses.append(text)
    assert misses == [], min(misses, key=len)
    assert min(tally.values()) > 1000, tally

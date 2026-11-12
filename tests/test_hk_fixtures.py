"""The public tests' own data stays made up: fixture addresses come from documentation ranges, and the tests read
the test fleet (tests/hosts.toml, tests/fixtures/), never a site's hosts.toml or captures."""
import ipaddress
import re

from hk_testlib import HK, HOSTS_TOML
from hkcore.config import load_hosts

TESTS = HK / "tests"
FIXTURES = TESTS / "fixtures"

# loopback and "any" are no one's address; the rest are the documentation ranges and the tailnet ones the test
# fleet uses (100.64.0.0/24, fd7a:115c:a1e0::/48 with a short host part), and link-local with a short host part. An
# IPv4 written in IPv6 (`::ffff:127.0.0.1`) is checked by its IPv4, which RE_V4 finds: RE_V6 doesn't take its head
V4_OK = [ipaddress.ip_network(n) for n in ("0.0.0.0/32", "127.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24",
                                           "203.0.113.0/24", "100.64.0.0/24")]
V6_OK = [ipaddress.ip_network(n) for n in ("::/128", "::1/128", "2001:db8::/32")]
V6_SHORT = [ipaddress.ip_network(n) for n in ("fd7a:115c:a1e0::/48", "fe80::/64")]
RE_V4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d])")
RE_V6 = re.compile(r"(?<![0-9A-Fa-f:])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![0-9A-Fa-f:]|\.\d)")


def fixture_files():
    files = [p for d in ("sockets", "journal", "expected") for p in sorted((FIXTURES / d).glob("*")) if p.is_file()]
    return files + [FIXTURES / "hosts.txt", FIXTURES / "tunnel-reach.json"]


def v6_ok(text):
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return True    # a time (04:00:21) or a hex run, not an address
    if any(ip in n for n in V6_OK):
        return True
    return any(ip in n for n in V6_SHORT) and int(ip) & 0xFFFFFFFFFFFFFFFF < 0x10000    # a host part below 0x10000


def test_fixture_addresses_are_documentation_ranges():
    files = fixture_files()
    assert len(files) >= 17    # 7 captures, 2 journals, 7 lists and hosts.txt
    bad = []
    for p in files:
        text = p.read_text()
        for a in RE_V4.findall(text):
            ip = ipaddress.ip_address(a) if all(int(x) < 256 for x in a.split(".")) else None
            if ip is None or not any(ip in n for n in V4_OK):
                bad.append((p.name, a))
        for a in RE_V6.findall(text):
            if a.count(":") >= 2 and not v6_ok(a):
                bad.append((p.name, a))
    assert bad == []


def test_v6_check_takes_short_host_parts_only():
    assert v6_ok("fd7a:115c:a1e0::12") and v6_ok("fe80::20") and v6_ok("::1")
    assert not v6_ok("fd7a:115c:a1e0:1:2:3:4:5") and not v6_ok("fe80::1:2:3:4")    # long host parts
    assert not v6_ok("fd00::5")
    assert RE_V6.findall("[::ffff:192.0.2.7] 2001:db8::5.") == ["2001:db8::5"]    # a mapped IPv4's head is no address


# this file names the patterns it looks for
SKIP = {"test_hk_fixtures.py"}


def test_public_tests_read_the_synthetic_hosts_file():
    hit = re.compile(r'HK\s*/\s*"hosts\.toml"|"fixtures"\s*/\s*"(ss|journals)"|fixtures/(ss|journals)/'
                     r'|HK\s*/\s*"tools"\s*/\s*"security"\s*/\s*"expected"|"host"\s*/\s*"hosts\.txt"|load_hosts\(\)')
    bad = [(p.name, n) for p in sorted(TESTS.glob("test_hk_*.py")) if p.name not in SKIP
           for n, line in enumerate(p.read_text().splitlines(), 1) if hit.search(line)]
    assert bad == []


def test_the_test_fleet_is_the_seven_made_up_hosts():
    hosts = load_hosts(HOSTS_TOML)
    assert [h.name for h in hosts] == ["hub", "router", "vm1", "gpu1", "web1", "vps", "kvm"]
    assert [h.name for h in hosts if h.local] == ["hub"]
    names = {p.stem for p in (FIXTURES / "sockets").glob("*.txt")}
    assert names == {h.name for h in hosts} == {p.stem for p in (FIXTURES / "expected").glob("*.txt")}

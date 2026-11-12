"""The public tests read the test fleet (tests/hosts.toml, tests/fixtures/), never a site's hosts.toml or captures.
What a fixture holds (made-up addresses and names only) is checked where every file is: the site's private leak gate,
before a push. These tests do not check addresses."""
import re

from hk_testlib import HK, HOSTS_TOML
from hkcore.config import load_hosts

TESTS = HK / "tests"
FIXTURES = TESTS / "fixtures"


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

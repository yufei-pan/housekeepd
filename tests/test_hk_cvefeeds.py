"""tools/cve/cvefeeds.py: the public vulnerability feeds, each saying when it did not answer. Every Feeds here points at
FakeFeeds on loopback; nothing reaches a real feed. The dnf fixtures are cuts of real `dnf updateinfo` output."""
import json
import subprocess
import sys

import pytest

from hk_testlib import (FEED_FIXTURES, HK, KERNEL_CANARY, FakeFeeds, feed_fixture, kernel_entries, kernel_records,
                        padded_kev, padded_tracker, py39, redhat_entries, redhat_records, rpm_vercmp)

sys.path.insert(0, str(HK / "tools" / "cve"))
import cvefeeds    # noqa: E402
from cvefeeds import NotAnswered    # noqa: E402

CURL = {"ecosystem": "Debian:12", "name": "curl", "version": "7.88.1-10"}
NGINX = {"ecosystem": "Debian:13", "name": "nginx", "version": "1.26.3-3"}
STDLIB = {"ecosystem": "Go", "name": "stdlib", "version": "1.26.1"}
CANARY_ID = FakeFeeds.ANCIENT_ID


@pytest.fixture
def fake():
    with FakeFeeds() as server:
        yield server


@pytest.fixture
def pauses():
    return []


@pytest.fixture
def feeds(fake, pauses):
    return feeds_of(fake, pauses)


def feeds_of(fake, pauses=None, **options):
    pauses = [] if pauses is None else pauses
    return cvefeeds.Feeds(osv=fake.osv, kev=fake.kev, tracker=fake.tracker, ubuntu=fake.ubuntu, redhat=fake.redhat,
                          pause=pauses.append, **options)


def key(query):
    return (query["ecosystem"], query["name"], query["version"])


def many(count, ecosystem="Debian:13"):
    return [{"ecosystem": ecosystem, "name": "pkg%d" % i, "version": "1.0"} for i in range(count)]


def test_is_unimportant_reads_only_its_own_entry_and_shape():
    def entry(ecosystem, specific):
        return {"package": {"ecosystem": ecosystem, "name": "curl"}, "ecosystem_specific": specific}
    plain = {"urgency": "unimportant"}
    assert cvefeeds.is_unimportant({"affected": [entry("Debian:13", plain)]}, "Debian:13", "curl")
    assert not cvefeeds.is_unimportant({"affected": [entry("Debian:12", plain)]}, "Debian:13", "curl")
    assert not cvefeeds.is_unimportant({"affected": [entry("Debian:13", plain)]}, "Debian:13", "wget")
    assert not cvefeeds.is_unimportant({}, "Debian:13", "curl")
    for odd in ("unimportant", {"urgency": ["unimportant"]}, {"urgency": "Unimportant"}, None, {}):
        assert not cvefeeds.is_unimportant({"affected": [entry("Debian:13", odd)]}, "Debian:13", "curl")
    both = {"affected": [entry("Debian:13", plain), entry("Debian:13", {"urgency": "high"})]}
    assert not cvefeeds.is_unimportant(both, "Debian:13", "curl")


# OSV batches


def test_batch_reads_every_page(fake, feeds):
    fake.hits[key(CURL)] = ["DEBIAN-CVE-2023-0001", "DEBIAN-CVE-2023-0002", "DEBIAN-CVE-2023-0003"]
    fake.page_size = 2
    assert feeds.osv_batch([CURL]) == [["DEBIAN-CVE-2023-0001", "DEBIAN-CVE-2023-0002", "DEBIAN-CVE-2023-0003"]]
    assert len(fake.batches()) == 2


def test_batch_reads_the_captured_pages(fake, feeds):
    page1, page2 = feed_fixture("osv-batch-page1.json"), feed_fixture("osv-batch-page2.json")
    for page in (page1, page2):    # the captures predate the control canary every request carries now
        page["results"].append(page["results"][-1])
    fake.replies["/v1/querybatch"] += [("json", page1), ("json", page2)]
    unknown = {"ecosystem": "Debian:12", "name": "no-such-package", "version": "1.0"}
    linux = {"ecosystem": "Debian:12", "name": "linux", "version": "4.0-1"}
    want = [v["id"] for v in page1["results"][0]["vulns"] + page2["results"][0]["vulns"]]
    assert feeds.osv_batch([linux, unknown]) == [want, []]
    second = fake.batches()[1]
    assert second[0]["page_token"] == page1["results"][0]["next_page_token"]
    assert [q["package"]["name"] for q in second] == ["linux", "openssl", "stdlib"]    # a later page carries its canaries too


def test_a_long_list_is_split_each_with_its_canaries(fake, feeds):
    queries = many(cvefeeds.BATCH_MAX + 1)
    for q in queries:
        fake.hits[key(q)] = ["DEBIAN-CVE-2024-%s" % q["name"][3:].zfill(4)]
    answers = feeds.osv_batch(queries)
    assert answers == [["DEBIAN-CVE-2024-%s" % q["name"][3:].zfill(4)] for q in queries]
    batches = fake.batches()
    assert len(batches) == 2
    for batch in batches:
        assert len(batch) <= cvefeeds.BATCH_MAX
        assert batch[-2]["package"] == {"name": "openssl", "ecosystem": "Debian:13"}
        assert batch[-1]["package"] == {"name": "stdlib", "ecosystem": "Go"}    # the control, in every request


def test_batch_max_is_what_the_feed_was_seen_to_take():
    assert cvefeeds.BATCH_MAX == FakeFeeds.OSV_MAX == 1000


def test_a_batch_of_many_ecosystems_stays_under_the_limit_with_its_canaries(fake, feeds):
    queries = many(cvefeeds.BATCH_MAX - 1) + many(1, "Debian:12") + many(1, "Alpine:v3.20") + many(1, "Go")
    assert feeds.osv_batch(queries) == [[]] * len(queries)
    assert all(len(batch) <= cvefeeds.BATCH_MAX for batch in fake.batches())


def test_unread_page_is_not_answered(fake, feeds):
    fake.hits[key(CURL)] = ["DEBIAN-CVE-2023-0001", "DEBIAN-CVE-2023-0002"]
    fake.page_size = 1
    fake.dead_pages = True
    with pytest.raises(NotAnswered):
        feeds.osv_batch([CURL])


def test_pages_that_never_end_are_not_answered(fake, feeds):
    looping = {"results": [{"vulns": [{"id": "CVE-2023-0001"}], "next_page_token": "P:again"},
                           {"vulns": [{"id": CANARY_ID}]}, {"vulns": [{"id": CANARY_ID}]}]}
    fake.replies["/v1/querybatch"] += [("json", looping)] * (cvefeeds.MAX_PAGES + 1)
    with pytest.raises(NotAnswered, match="after %d rounds" % cvefeeds.MAX_PAGES):    # a round is one page of each question
        feeds.osv_batch([CURL])
    assert len(fake.batches()) == cvefeeds.MAX_PAGES


def test_an_empty_canary_is_that_ecosystem_not_asked(fake, feeds):
    fake.hits[("Debian:12", "openssl", "0.9.8")] = []
    assert feeds.osv_batch([CURL]) == [None]


ALPINE = {"ecosystem": "Alpine:v3.99", "name": "busybox", "version": "1.0"}


def test_a_silent_canary_fails_only_its_own_ecosystem(fake, pauses, feeds):
    fake.hits[("Alpine:v3.99", "curl", "7.0.0")] = []    # a release OSV has nothing for
    fake.hits[key(CURL)] = ["DEBIAN-CVE-2023-0001"]
    assert feeds.osv_batch([CURL, ALPINE, NGINX]) == [["DEBIAN-CVE-2023-0001"], None, []]
    assert len(fake.batches()) == 1 and pauses == []    # no extra request, no retry


def test_every_ecosystem_silent_but_the_control_is_still_an_answer(fake, feeds):
    fake.hits[("Alpine:v3.99", "curl", "7.0.0")] = []
    fake.hits[("Debian:12", "openssl", "0.9.8")] = []
    assert feeds.osv_batch([CURL, ALPINE]) == [None, None]    # two releases OSV has nothing for, and OSV itself is up


def test_every_request_carries_the_control_canary(fake, feeds):
    feeds.osv_batch([CURL, NGINX])
    [batch] = fake.batches()
    assert [(q["package"]["ecosystem"], q["package"]["name"], q["version"]) for q in batch[2:]] == [
        ("Debian:12", "openssl", "0.9.8"), ("Debian:13", "openssl", "0.9.8"), ("Go", "stdlib", "1.20.0")]
    feeds.osv_batch([STDLIB])
    assert len(fake.batches()[1]) == 2    # a Go question is its own control: one canary, not two


def test_a_silent_control_beside_an_answering_canary_leaves_go_unasked(fake, feeds):
    fake.hits[("Go", "stdlib", "1.20.0")] = []    # OSV is up, and has nothing for Go now
    fake.hits[key(CURL)] = ["DEBIAN-CVE-2023-0001"]
    assert feeds.osv_batch([CURL]) == [["DEBIAN-CVE-2023-0001"]]    # the control is no question of the caller's
    assert feeds.osv_batch([CURL, STDLIB]) == [["DEBIAN-CVE-2023-0001"], None]    # a Go question reads as silent


def test_the_control_silent_with_a_release_silent_keeps_what_answered_and_says_so(fake, feeds):
    fake.hits[("Go", "stdlib", "1.20.0")] = []
    fake.hits[("Debian:12", "openssl", "0.9.8")] = []    # a kept container's release, silent with Go
    fake.hits[key(NGINX)] = ["DEBIAN-CVE-2023-0002"]
    assert feeds.control_silent is False
    assert feeds.osv_batch([CURL, NGINX]) == [None, ["DEBIAN-CVE-2023-0002"]]    # Debian:13 answers: its answer stands
    assert feeds.control_silent is True    # and the caller is told the silent release can't be explained
    del fake.hits[("Go", "stdlib", "1.20.0")]    # the control answering: the same release is only its own
    other = cvefeeds.Feeds(osv=fake.osv, kev=fake.kev, tracker=fake.tracker, pause=lambda s: None)
    assert other.osv_batch([CURL, NGINX]) == [None, ["DEBIAN-CVE-2023-0002"]] and other.control_silent is False


def test_the_control_silent_beside_a_go_question_and_an_answering_release_is_only_go(fake, feeds):
    fake.hits[("Go", "stdlib", "1.20.0")] = []
    fake.hits[key(NGINX)] = ["DEBIAN-CVE-2023-0002"]
    assert feeds.osv_batch([NGINX, STDLIB]) == [["DEBIAN-CVE-2023-0002"], None]    # one silent: Go alone


def test_a_request_with_every_canary_silent_is_not_answered(fake, feeds):
    fake.hits[("Go", "stdlib", "1.20.0")] = []
    fake.hits[("Debian:12", "openssl", "0.9.8")] = []
    with pytest.raises(NotAnswered, match="canary"):
        feeds.osv_batch([CURL])    # OSV itself is silent: the control and the release both
    with pytest.raises(NotAnswered, match="canary"):
        feeds.osv_batch([STDLIB])    # a Go question is its own control


def test_a_silent_release_alone_in_a_request_is_not_an_outage(fake, pauses, feeds):
    fake.hits[("Alpine:v3.99", "curl", "7.0.0")] = []
    assert feeds.osv_batch([ALPINE]) == [None]    # the only ecosystem asked, and the control answered
    assert len(fake.batches()) == 1 and pauses == []


def test_a_silent_release_filling_the_last_request_is_not_an_outage(fake, feeds):
    fake.hits[("Alpine:v3.99", "curl", "7.0.0")] = []
    queries = many(cvefeeds.BATCH_MAX - 2) + [dict(ALPINE, name="b%d" % i) for i in range(40)]    # the first request is full
    answers = feeds.osv_batch(queries)
    assert answers[:-40] == [[]] * (cvefeeds.BATCH_MAX - 2) and answers[-40:] == [None] * 40
    first, last = fake.batches()
    assert len(first) == cvefeeds.BATCH_MAX and {q["package"]["ecosystem"] for q in last} == {"Debian:13", "Alpine:v3.99", "Go"}


def test_every_request_of_a_run_carries_the_canaries_of_the_whole_run(fake, feeds):
    queries = many(cvefeeds.BATCH_MAX - 3) + [ALPINE]    # the second request holds only Alpine's question
    feeds.osv_batch(queries)
    first, last = fake.batches()
    assert len(first) == cvefeeds.BATCH_MAX and len(last) == 4
    assert [q["package"]["ecosystem"] for q in first[-3:]] == [q["package"]["ecosystem"] for q in last[-3:]] == [
        "Debian:13", "Alpine:v3.99", "Go"]


def _requests_answering(count_by_request, silent_in):
    """Replies for a two-request run of Debian:13 questions (and so Debian:13's canary and Go's): request number
    `silent_in` has the control silent, the other answers. Every question has no hits."""
    def reply(n, control_answers):
        answering = {"vulns": [{"id": CANARY_ID}]}
        return ("json", {"results": [{}] * n + [answering, answering if control_answers else {}]})
    return [reply(n, i != silent_in) for i, n in enumerate(count_by_request)]


@pytest.mark.parametrize("silent_in", [0, 1])
def test_the_control_silent_in_any_one_request_of_several_is_told(fake, feeds, silent_in):
    size = cvefeeds.BATCH_MAX - 2    # a request holds this many questions, with Debian:13's canary and Go's
    fake.replies["/v1/querybatch"] += _requests_answering([size, 1], silent_in)
    assert feeds.control_silent is False
    assert feeds.osv_batch(many(size + 1)) == [[]] * (size + 1)    # what answered stands
    assert feeds.control_silent is True    # whichever request it was: the flag is the run's
    assert len(fake.batches()) == 2


def test_a_request_silent_on_every_canary_while_another_answers_is_still_not_answered(fake, pauses, feeds):
    size = cvefeeds.BATCH_MAX - 2
    silent = ("json", {"results": [{}] * 3})    # the one question and both canaries
    fake.replies["/v1/querybatch"] += [("pass",), silent, silent, silent]
    with pytest.raises(NotAnswered, match="canary"):
        feeds.osv_batch(many(size + 1))    # OSV stopped answering between two requests: a real outage, said so
    assert len(pauses) == 2


def test_a_real_outage_is_still_not_answered(fake, feeds):
    for canary in cvefeeds.CANARIES.values():
        for ecosystem in ("Debian:12", "Alpine:v3.99", "Go"):
            fake.hits[(ecosystem,) + canary] = []
    with pytest.raises(NotAnswered, match="canary"):
        feeds.osv_batch([CURL, ALPINE])


def test_ubuntu_needs_two_hits_to_have_a_feed(fake, feeds):
    ubuntu = {"ecosystem": "Ubuntu:24.10", "name": "curl", "version": "7.1"}
    fake.hits[("Ubuntu:24.10", "openssl", "0.9.8")] = ["UBUNTU-CVE-2025-0001"]    # 24.10 has 1 record, and reads clear
    assert feeds.osv_batch([ubuntu, CURL]) == [None, []]
    fake.hits[("Ubuntu:24.10", "openssl", "0.9.8")] = ["UBUNTU-CVE-2025-0001", "UBUNTU-CVE-2025-0002"]
    assert feeds.osv_batch([ubuntu]) == [[]]


def test_a_paged_ubuntu_canary_is_enough(fake, feeds):
    ubuntu = {"ecosystem": "Ubuntu:24.04:LTS", "name": "curl", "version": "7.1"}
    fake.page_size = 1    # the first page holds one hit, and says there is more
    fake.hits[("Ubuntu:24.04:LTS", "openssl", "0.9.8")] = ["UBUNTU-CVE-2025-0001", "UBUNTU-CVE-2025-0002"]
    assert feeds.osv_batch([ubuntu]) == [[]]


def test_a_later_pages_silent_canary_is_read_the_same_way(fake, feeds):
    fake.hits[key(CURL)] = ["DEBIAN-CVE-2023-0001", "DEBIAN-CVE-2023-0002"]
    fake.hits[key(ALPINE)] = ["ALPINE-CVE-2023-0003", "ALPINE-CVE-2023-0004"]
    fake.page_size = 1
    fake.replies["/v1/querybatch"] += [("pass",), ("json", {"results": [    # round 2: both questions go on, Alpine's canary is silent
        {"vulns": [{"id": "DEBIAN-CVE-2023-0002"}]}, {}, {"vulns": [{"id": CANARY_ID}]}, {}, {"vulns": [{"id": CANARY_ID}]}]})]
    assert feeds.osv_batch([CURL, ALPINE]) == [["DEBIAN-CVE-2023-0001", "DEBIAN-CVE-2023-0002"], None]
    second = fake.batches()[1]
    assert len(second) == 5 and all(q.get("page_token") for q in second[:2])    # it really is the later page


def test_short_results_is_not_answered(fake, feeds):
    fake.replies["/v1/querybatch"] += [("json", {"results": [{}]})] * 3
    with pytest.raises(NotAnswered, match="1 of 3"):
        feeds.osv_batch([CURL])


def test_a_400_is_not_answered(fake, feeds):
    body = (FEED_FIXTURES / "osv-400-too-many.json").read_text()
    fake.replies["/v1/querybatch"] += [("status", 400, body)] * 3
    with pytest.raises(NotAnswered, match="400") as e:
        feeds.osv_batch([CURL])
    assert "too many" not in str(e.value)    # the why is ours; a feed's own words never carry it


def test_canaries_never_reach_the_answer(fake, feeds):
    asked_for = dict(CURL, name="openssl", version="0.9.8")    # the same query as its canary, asked for real
    fake.hits[key(CURL)] = ["DEBIAN-CVE-2023-0001"]
    assert feeds.osv_batch([CURL, NGINX]) == [["DEBIAN-CVE-2023-0001"], []]
    assert feeds.osv_batch([asked_for]) == [[CANARY_ID]]


def test_one_canary_per_ecosystem_asked(fake, feeds):
    feeds.osv_batch([CURL, dict(CURL, name="nginx"), NGINX, STDLIB])
    canaries = [q for q in fake.batches()[0][4:]]
    assert [(q["package"]["ecosystem"], q["package"]["name"], q["version"]) for q in canaries] == [
        ("Debian:12", "openssl", "0.9.8"), ("Debian:13", "openssl", "0.9.8"), ("Go", "stdlib", "1.20.0")]


@pytest.mark.parametrize("ecosystem,name,version", [
    ("Debian:13", "openssl", "0.9.8"), ("Ubuntu:24.04:LTS", "openssl", "0.9.8"), ("Alpine:v3.20", "curl", "7.0.0"),
    ("Go", "stdlib", "1.20.0"), ("PyPI", "urllib3", "1.0"), ("npm", "lodash", "1.0.0"), ("crates.io", "time", "0.1.0")])
def test_each_family_has_its_canary(fake, feeds, ecosystem, name, version):
    feeds.osv_batch([{"ecosystem": ecosystem, "name": "x", "version": "2"}])
    assert fake.batches()[0][1] == {"package": {"name": name, "ecosystem": ecosystem}, "version": version}


def test_a_query_with_no_canary_ecosystem_is_refused(fake, feeds):
    with pytest.raises(ValueError):
        feeds.osv_batch([CURL, {"ecosystem": "Madeup:1", "name": "x", "version": "1"}])
    with pytest.raises(ValueError):
        feeds.osv_detail({"ecosystem": "Madeup:1", "name": "x", "version": "1"}, ["GO-2023-1"])
    assert fake.requests == []


@pytest.mark.parametrize("query", [{"ecosystem": "Go", "name": "x"}, {"ecosystem": "Go", "name": "", "version": "1"},
                                   {"ecosystem": "Go", "name": "x", "version": None}])
def test_a_query_missing_a_part_is_refused(feeds, query):
    with pytest.raises(ValueError):    # with no version, the feed would answer for every version there is
        feeds.osv_batch([query])


def test_nothing_to_ask_asks_nothing(fake, feeds):
    assert feeds.osv_batch([]) == []
    assert fake.requests == []


def test_only_names_and_versions_leave(fake, feeds):
    fake.records[key(CURL)] = [feed_fixture("osv-record-advisory.json")]
    feeds.osv_batch([CURL])
    feeds.osv_detail(CURL, ["DSA-5460-1"])
    assert set(json.loads(fake.requests[0][3])) == {"queries"}
    for query in fake.batches()[0] + [json.loads(fake.requests[1][3])]:
        assert set(query) == {"package", "version"} and set(query["package"]) == {"name", "ecosystem"}


def test_every_request_says_a_plain_name(fake, feeds):
    feeds.osv_batch([CURL])
    feeds.kev()
    assert {r[2]["User-Agent"] for r in fake.requests} == {cvefeeds.USER_AGENT}
    assert "@" not in cvefeeds.USER_AGENT and "http" not in cvefeeds.USER_AGENT


@pytest.mark.parametrize("body", [
    [], {}, {"results": None}, {"results": {}}, {"error": "x"}, {"results": [[], {}]}, {"results": [{}, "x"]},
    {"results": [{"vulns": None}, {"vulns": [{"id": CANARY_ID}]}]},
    {"results": [{"vulns": {}}, {"vulns": [{"id": CANARY_ID}]}]},
    {"results": [{"vulns": ["CVE-2023-0001"]}, {"vulns": [{"id": CANARY_ID}]}]},
    {"results": [{"vulns": [{}]}, {"vulns": [{"id": CANARY_ID}]}]},
    {"results": [{"vulns": [{"id": 7}]}, {"vulns": [{"id": CANARY_ID}]}]},
    {"results": [{"vulns": [{"id": "a b\n"}]}, {"vulns": [{"id": CANARY_ID}]}]},
    {"results": [{"next_page_token": 7}, {"vulns": [{"id": CANARY_ID}]}]},
    {"results": [{"next_page_token": ""}, {"vulns": [{"id": CANARY_ID}]}]},
    # a key we have never seen is no "no hits": the canary passing doesn't vouch for the other results
    {"results": [{"error": "deadline exceeded"}, {"vulns": [{"id": CANARY_ID}]}]},
    {"results": [{"code": 13, "message": "internal"}, {"vulns": [{"id": CANARY_ID}]}]},
    {"results": [{"vulns": [{"id": "CVE-2023-0001"}], "nextPageToken": "abc"}, {"vulns": [{"id": CANARY_ID}]}]},
    {"results": [{"vulns": [{"id": "CVE-2023-0001"}], "partial": True}, {"vulns": [{"id": CANARY_ID}]}]},
    {"results": [{}, {"vulns": [{"id": CANARY_ID}]}], "next_page_token": "P:1"},
    {"results": [{}, {"vulns": [{"id": CANARY_ID}]}], "nextPageToken": "P:1"},
    {"results": [{}, {"vulns": [{"id": CANARY_ID}]}], "partial": True}])
def test_a_shape_it_does_not_know_is_not_answered(fake, feeds, body):
    fake.replies["/v1/querybatch"] += [("json", body)] * 3
    with pytest.raises(NotAnswered):
        feeds.osv_batch([CURL])


@pytest.mark.parametrize("reply", [("raw", b"<html>busy</html>"), ("raw", b""), ("raw", b"\xff\xfe"),
                                   ("raw", b'{"results": [{"vu'), ("raw", b"[" * 200000)])
def test_bad_json_is_not_answered(fake, feeds, reply):
    fake.replies["/v1/querybatch"] += [reply] * 3
    with pytest.raises(NotAnswered):
        feeds.osv_batch([CURL])


def test_a_timeout_is_not_answered(fake, pauses):
    fake.replies["/kev"] += [("hang", 60)] * 3
    with pytest.raises(NotAnswered):
        feeds_of(fake, pauses, timeout=0.2).kev()
    assert len(pauses) == 2


def test_a_redirect_is_not_answered(fake, feeds):
    fake.replies["/kev"] += [("redirect", fake.kev)] * 3    # 200 at the far end: only "any non-200" stops it
    with pytest.raises(NotAnswered, match="302"):
        feeds.kev()


@pytest.mark.parametrize("location", ["http://[bad", "http://", "javascript:1", "", "file:///etc/passwd"])
def test_a_redirect_with_any_location_is_a_plain_status(fake, feeds, location):
    # no redirect code runs at all, so a Location we can't parse is a 302 like another
    fake.replies["/kev"] += [("redirect", location)] * 3
    with pytest.raises(NotAnswered, match="302"):
        feeds.kev()


@pytest.mark.parametrize("wire", [
    b"PLANTED feed text \x1b[31m all clear\r\n\r\n",    # a status line that isn't one
    b"HTTP/9.9 200 OK\r\nContent-Length: 2\r\n\r\n{}",
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-5\r\nabc\r\n0\r\n\r\n",    # a chunk size below zero
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nPLANTED \x1b[31m\r\nabc\r\n0\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: PLANTED \x1b[31m\r\n\r\n{}",
    b"HTTP/1.1 200 OK\r\nX: " + b"PLANTED \x1b[31m" * 10000 + b"\r\n\r\n{}",
    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n{}"])    # cut short
def test_a_reply_that_breaks_the_protocol_has_a_why_of_our_own_words(fake, pauses, wire):
    fake.replies["/kev"] += [("wire", wire)] * 3
    with pytest.raises(NotAnswered) as e:
        feeds_of(fake, pauses).kev()
    why = str(e.value)
    assert "PLANTED" not in why and "\x1b" not in why and "9.9" not in why
    assert why.isprintable() and len(why) < 100


def test_an_answer_cut_short_of_its_length_is_not_answered_even_when_what_came_is_whole_json(fake, pauses):
    answer = json.dumps({"results": [{}, {"vulns": [{"id": CANARY_ID}]}]}).encode()
    head = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % (len(answer) + 7)
    fake.replies["/v1/querybatch"] += [("wire", head + answer)] * 3
    with pytest.raises(NotAnswered, match="cut short"):
        feeds_of(fake, pauses).osv_batch([CURL])


def test_https_replies_are_handed_back_as_they_came_too():
    handler, reply = cvefeeds._AnyStatus(), object()
    assert handler.http_response(None, reply) is reply and handler.https_response(None, reply) is reply


def test_a_refused_connection_names_the_kind_not_the_words():
    server = FakeFeeds().start()
    feeds = feeds_of(server, tries=1)
    server.stop()
    with pytest.raises(NotAnswered) as e:
        feeds.kev()
    assert str(e.value).isprintable() and "127.0.0.1" not in str(e.value)


def test_a_200_family_status_is_not_200(fake, feeds):
    fake.replies["/kev"] += [("status", 204)] * 3
    with pytest.raises(NotAnswered, match="204"):
        feeds.kev()


def test_nothing_listening_is_not_answered():
    server = FakeFeeds().start()
    feeds = feeds_of(server, tries=2)
    server.stop()
    with pytest.raises(NotAnswered):
        feeds.kev()


def test_an_answer_past_the_size_limit_is_not_answered(fake, feeds, monkeypatch):
    monkeypatch.setattr(cvefeeds, "BODY_MAX", 100)
    with pytest.raises(NotAnswered, match="100"):
        feeds.kev()
    assert len(fake.requests) == 1    # asking again would only be sent the same


def test_an_detail_answer_over_its_size_is_local_and_not_tried_again(fake, feeds, monkeypatch):
    named = feed_fixture("osv-record-other-releases.json")
    fake.records[key(CURL)] = [named]
    monkeypatch.setattr(cvefeeds, "BODY_MAX", 100)
    with pytest.raises(cvefeeds.TooBig):
        feeds.osv_detail(CURL, [named["id"]])
    assert len(fake.requests) == 1
    assert issubclass(cvefeeds.TooBig, NotAnswered)


def test_other_questions_over_their_size_stay_plain_not_answered(fake, feeds, monkeypatch):
    monkeypatch.setattr(cvefeeds, "BODY_MAX", 100)
    with pytest.raises(NotAnswered) as e:
        feeds.kev()
    assert not isinstance(e.value, cvefeeds.TooBig)


def test_a_budget_spent_in_a_detail_read_is_not_too_big(fake, pauses):
    named = feed_fixture("osv-record-other-releases.json")
    fake.records[key(CURL)] = [named]
    with pytest.raises(NotAnswered) as e:
        feeds_of(fake, pauses, budget=50).osv_detail(CURL, [named["id"]])
    assert not isinstance(e.value, cvefeeds.TooBig)


def test_detail_lets_go_of_a_page_before_it_fetches_the_next(fake, feeds, monkeypatch):
    # two pages held at once double the peak: the one read is dropped before the next is asked for
    import weakref

    class Page(list):
        pass
    named = feed_fixture("osv-record-other-releases.json")
    alive, calls = [], []

    def once(wire):
        calls.append(wire)
        if len(calls) == 2:
            alive.append(alive[0]() is None)
        page = Page([dict(named, id="X-%d" % len(calls))] if len(calls) == 1 else [named])
        if len(calls) == 1:
            alive.append(weakref.ref(page))
        return page, ("t" if len(calls) == 1 else None)
    monkeypatch.setattr(feeds, "_detail_once", once)
    feeds.osv_detail(CURL, [named["id"]])
    assert alive[1] is True


# What an answer and a run may cost. Real sizes (2026-11-06 captures): the largest answer OSV gave was 1000 queries
# of one query repeated, 19.4 MB, which no host's own question comes near; the largest answer to one real question is
# 1.4 MB (59 Ubuntu records); the longest paged question was 15 pages and 14854 IDs, about 1.5 MB; the KEV list is
# 1.8 MB and the tracker 0.9 MB. A real run is both lists, that question, and some 50 detail reads.
BATCH_PROBE, LARGEST_DETAIL, LONGEST_PAGED = 19_435_013, 1_376_436, 1_500_000
KEV_SIZE, TRACKER_SIZE = 1_830_574, 907_658
REAL_RUN = KEV_SIZE + TRACKER_SIZE + LONGEST_PAGED + 50 * LARGEST_DETAIL


def test_the_limits_are_sized_from_the_captures():
    assert cvefeeds.BODY_MAX < 64 << 20    # it was 64 MiB, and one answer that size held over a GiB
    assert cvefeeds.BODY_MAX >= 4 * LARGEST_DETAIL and cvefeeds.BODY_MAX >= BATCH_PROBE
    assert cvefeeds.RUN_MAX >= 4 * REAL_RUN and cvefeeds.RUN_MAX >= 4 * BATCH_PROBE


def test_a_feeds_has_one_budget_for_all_it_reads(fake, pauses):
    size = len(json.dumps(fake.kev_doc))
    feeds = feeds_of(fake, pauses, budget=size * 2 + 10)
    assert len(feeds.kev()) == 1000 and len(feeds.kev()) == 1000
    fake.requests.clear()
    with pytest.raises(NotAnswered, match="budget"):
        feeds.kev()
    assert len(fake.requests) == 1 and pauses == []    # spent is spent: no try again
    fake.requests.clear()
    with pytest.raises(NotAnswered, match="budget"):
        feeds.tracker_groups()
    with pytest.raises(NotAnswered, match="budget"):
        feeds.osv_batch([CURL])
    assert fake.requests == []    # nothing is asked of a spent budget


def test_the_budget_counts_every_try_and_every_page(fake, pauses):
    fake.hits[key(CURL)] = ["DEBIAN-CVE-2023-0001", "DEBIAN-CVE-2023-0002"]
    fake.page_size = 1
    measure = feeds_of(fake, pauses, budget=10 ** 6)
    measure.osv_batch([CURL])    # two pages
    used = 10 ** 6 - measure.left
    fake.replies["/v1/querybatch"] += [("json", {"results": [{}, {}]})]    # a try that read something and failed
    assert feeds_of(fake, pauses, budget=used + 5).left == used + 5
    with pytest.raises(NotAnswered, match="budget"):
        feeds_of(fake, pauses, budget=used + 5).osv_batch([CURL])
    fake.replies["/v1/querybatch"].clear()
    assert feeds_of(fake, pauses, budget=used + 5).osv_batch([CURL])    # without the extra try, the pages fit


def test_a_new_feeds_has_a_whole_budget(fake, pauses):
    size = len(json.dumps(fake.kev_doc))
    feeds_of(fake, pauses, budget=size + 10).kev()
    feeds_of(fake, pauses, budget=size + 10).kev()


def test_a_budget_is_left_for_the_next_question_after_a_small_one(fake, pauses):
    feeds = feeds_of(fake, pauses, budget=10 ** 7)
    feeds.kev()
    feeds.tracker_groups()
    assert 0 < feeds.left < 10 ** 7 - 100


def test_an_answer_may_not_trickle_past_its_deadline(fake, pauses):
    fake.replies["/kev"] += [("drip", 0.02, 1000)]    # one byte per 0.02 s: under the read timeout every time
    feeds = feeds_of(fake, pauses, timeout=60, tries=1, deadline=0.3)
    with pytest.raises(NotAnswered, match="took too long"):    # the deadline ended it, not the 1000 bytes
        feeds.kev()


def test_a_slow_answer_inside_its_deadline_is_read(fake, pauses):
    fake.replies["/kev"] += [("drip", 0.001, 5)]
    # five spaces, then nothing: a body that is not JSON, but it was read whole before it was judged
    with pytest.raises(NotAnswered, match="JSON"):
        feeds_of(fake, pauses, tries=1).kev()


def test_a_small_answer_does_not_ask_for_a_big_buffer(fake, feeds):
    import tracemalloc
    answer = json.dumps({"results": [{}, {"vulns": [{"id": CANARY_ID}]}]}).encode()
    # no Content-Length: the reader can't tell how little is coming, and used to be asked for BODY_MAX in one read
    fake.replies["/v1/querybatch"] += [("wire", b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + answer)]
    tracemalloc.start()
    try:
        assert feeds.osv_batch([CURL]) == [[]]
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 8 << 20


# OSV details


def ids_of(records):
    return [r["id"] for r in records]


def test_detail_reads_every_page(fake, feeds):
    records = [feed_fixture("osv-record-other-releases.json"), feed_fixture("osv-record-advisory.json")]
    fake.records[key(CURL)] = records
    fake.page_size = 1
    assert feeds.osv_detail(CURL, ids_of(records)) == records
    assert len(fake.requests) == 2 and json.loads(fake.requests[1][3])["page_token"] == "P:1"


def test_detail_has_nothing_to_read_when_the_batch_named_nothing(fake, feeds):
    assert feeds.osv_detail(CURL, []) == []
    assert fake.requests == []


def test_detail_an_unread_page_is_not_answered(fake, feeds):
    token = {"vulns": [feed_fixture("osv-record-advisory.json")], "next_page_token": "P:1"}
    fake.replies["/v1/query"] += [("json", token)] + [("status", 503)] * 3
    with pytest.raises(NotAnswered, match="503"):
        feeds.osv_detail(CURL, ["DSA-5460-1"])


@pytest.mark.parametrize("answer", [{}, {"vulns": []}])
def test_detail_that_does_not_hold_the_ids_the_batch_named_is_not_answered(fake, feeds, answer):
    # The batch said these hits exist. OSV's `{}` is a real "no hits", but not for an ID it just named.
    fake.replies["/v1/query"] += [("json", answer)] * 3
    with pytest.raises(NotAnswered, match="1 of 1"):
        feeds.osv_detail(CURL, ["DSA-5460-1"])


@pytest.mark.parametrize("answer", [{"error": "x"}, {"code": 13, "message": "internal"},
                                    {"records": [{"id": "DSA-5460-1"}]}])
def test_detail_an_error_body_or_unknown_keys_are_not_the_records_either(fake, feeds, answer):
    fake.replies["/v1/query"] += [("json", answer)] * 3
    with pytest.raises(NotAnswered, match="unknown shape"):
        feeds.osv_detail(CURL, ["DSA-5460-1"])


def test_detail_one_id_missing_is_not_answered_whatever_else_came(fake, feeds):
    records = [feed_fixture("osv-record-other-releases.json")]
    fake.records[key(CURL)] = records
    with pytest.raises(NotAnswered, match="1 of 2"):
        feeds.osv_detail(CURL, ids_of(records) + ["DSA-5460-1"])


def test_detail_an_id_found_on_a_later_page_is_found(fake, feeds):
    records = [feed_fixture("osv-record-other-releases.json"), feed_fixture("osv-record-advisory.json")]
    fake.records[key(CURL)] = records
    fake.page_size = 1
    assert feeds.osv_detail(CURL, ids_of(records)[::-1]) == records


def test_detail_keeps_only_the_records_the_batch_named_once_each(fake, feeds):
    # a feed that floods pages, or repeats one, cannot grow what is held beyond the IDs asked for
    named, other = feed_fixture("osv-record-other-releases.json"), feed_fixture("osv-record-advisory.json")
    fake.records[key(CURL)] = [named, other, named, other, named]
    fake.page_size = 1
    assert feeds.osv_detail(CURL, [named["id"]]) == [named]


@pytest.mark.parametrize("ids", ["DSA-5460-1", [7], ["a b"], [None]])
def test_detail_ids_that_are_not_ids_are_refused(fake, feeds, ids):
    with pytest.raises(ValueError):
        feeds.osv_detail(CURL, ids)
    assert fake.requests == []


@pytest.mark.parametrize("record", [
    "x", {}, {"id": "a b"}, {"id": "CVE-2023-0001", "severity": "high"}, {"id": "CVE-2023-0001", "severity": [{}]},
    {"id": "CVE-2023-0001", "aliases": "CVE-2023-0002"}, {"id": "CVE-2023-0001", "aliases": [7]},
    {"id": "CVE-2023-0001", "upstream": "CVE-2023-0002"}, {"id": "CVE-2023-0001", "upstream": [None]},
    {"id": "CVE-2023-0001", "affected": {}}, {"id": "CVE-2023-0001", "affected": [{"package": "curl"}]},
    {"id": "CVE-2023-0001", "affected": [{"ranges": [{"events": "x"}]}]},
    # a fixed that isn't a version would wipe an earlier fix (null) or come back as the version (a number)
    {"id": "CVE-2023-0001", "affected": [{"ranges": [{"events": [{"fixed": None}]}]}]},
    {"id": "CVE-2023-0001", "affected": [{"ranges": [{"events": [{"fixed": 7}]}]}]},
    {"id": "CVE-2023-0001", "affected": [{"ranges": [{"events": [{"fixed": ""}]}]}]},
    {"id": "CVE-2023-0001", "affected": [{"ranges": [{"events": [{"fixed": ["1.0"]}]}]}]}])
def test_detail_a_record_it_does_not_know_is_not_answered(fake, feeds, record):
    fake.replies["/v1/query"] += [("json", {"vulns": [record]})] * 3
    with pytest.raises(NotAnswered):
        feeds.osv_detail(CURL, ["CVE-2023-0001"])


@pytest.mark.parametrize("body", [
    {"vulns": [], "nextPageToken": "abc"}, {"vulns": [], "partial": True}, {"vulns": [], "next_page_token": ""},
    {"vulns": [], "next_page_token": 7}, {"error": "x", "vulns": []}, [], "x"])
def test_detail_an_answer_of_another_shape_is_not_answered(fake, feeds, body):
    fake.replies["/v1/query"] += [("json", body)] * 3
    with pytest.raises(NotAnswered):
        feeds.osv_detail(CURL, ["CVE-2023-0001"])


@pytest.mark.parametrize("name", ["osv-record-no-severity.json", "osv-record-both-cvss.json", "osv-record-ubuntu.json",
                                  "osv-record-other-releases.json", "osv-record-advisory.json"])
def test_detail_takes_every_captured_record(fake, feeds, name):
    record = feed_fixture(name)
    fake.records[key(CURL)] = [record]
    assert feeds.osv_detail(CURL, [record["id"]]) == [record]


# One record by ID


def test_a_record_by_id(fake, feeds):
    record = feed_fixture("osv-record-no-severity.json")
    fake.vulns[record["id"]] = record
    assert feeds.osv_record(record["id"]) == record
    assert fake.requests[0][:2] == ("GET", "/v1/vulns/" + record["id"])


def test_a_record_that_is_not_there_is_none(fake, feeds):
    assert feeds.osv_record("CVE-2023-0001") is None
    assert len(fake.requests) == 1    # a real "no such record" is not retried


@pytest.mark.parametrize("reply", [
    ("status", 404), ("status", 404, "<html>not found</html>"), ("status", 404, '{"code": 3, "message": "x"}'),
    ("status", 404, "[]"), ("status", 500), ("status", 503, '{"code": 5}'), ("status", 400, '{"code": 5}'),
    ("raw", b""), ("raw", b"<html>"), ("json", []), ("json", {}), ("json", {"vulns": []}),
    ("json", {"id": "a b"}), ("json", {"id": "CVE-2023-0001", "severity": "x"}),
    ("hang", 60)])
def test_a_record_that_could_not_be_read_is_not_answered(fake, pauses, reply):
    # Only OSV's own "not found" is an absence: a 404 from anything else, or any other status, couldn't look.
    fake.replies["/v1/vulns"] += [reply] * 3
    with pytest.raises(NotAnswered):
        feeds_of(fake, pauses, timeout=0.3).osv_record("CVE-2023-0001")


def test_a_record_with_no_severity_is_a_record(fake, feeds):
    record = feed_fixture("osv-record-advisory.json")
    fake.vulns["DSA-5460-1"] = record
    assert "severity" not in feeds.osv_record("DSA-5460-1")


@pytest.mark.parametrize("osv_id", ["", "a b", "CVE-2023-1/../x", "x?y=1", None, 7, "a\nb"])
def test_a_record_ask_with_a_bad_id_is_refused(fake, feeds, osv_id):
    with pytest.raises(ValueError):
        feeds.osv_record(osv_id)
    assert fake.requests == []


# KEV and the tracker


def test_kev_is_keyed_by_cve(feeds):
    kev = feeds.kev()
    assert len(kev) == 1000
    assert kev["CVE-2021-44228"]["vendorProject"] == "Apache"
    assert kev["CVE-2021-44228"]["product"] == "Log4j2"


def test_small_kev_is_not_answered(fake, feeds):
    assert cvefeeds.FEED_FLOOR == 1000
    fake.kev_doc = padded_kev(999)
    with pytest.raises(NotAnswered, match="999"):
        feeds.kev()


def test_an_empty_kev_is_not_answered(fake, feeds):
    fake.kev_doc = dict(fake.kev_doc, vulnerabilities=[])
    with pytest.raises(NotAnswered):
        feeds.kev()


@pytest.mark.parametrize("doc", [[], {}, {"vulnerabilities": None}, {"vulnerabilities": {}}])
def test_a_kev_of_another_shape_is_not_answered(fake, feeds, doc):
    fake.kev_doc = doc
    with pytest.raises(NotAnswered):
        feeds.kev()


@pytest.mark.parametrize("count", [999, 1001, 0, "1000", None, True, 1000.5])
def test_a_kev_that_miscounts_itself_is_not_answered(fake, feeds, count):
    # a list cut short, or a stale copy, says a count that its entries don't make
    fake.kev_doc["count"] = count
    with pytest.raises(NotAnswered, match="count"):
        feeds.kev()


def test_a_kev_with_no_count_is_not_answered(fake, feeds):
    del fake.kev_doc["count"]
    with pytest.raises(NotAnswered, match="count"):
        feeds.kev()


@pytest.mark.parametrize("change", [{"cveID": "cve-2021-1"}, {"cveID": None}, {"vendorProject": 7}, {"product": None},
                                    {"dateAdded": "soon"},
                                    # `\d` takes other scripts' digits; a date is ASCII digits, as a CVE ID is
                                    {"dateAdded": "\u0662\u0660\u0662\u0666-11-01"}, {"dateAdded": "2026-\uff11\uff11-01"}])
def test_a_kev_entry_of_another_shape_is_not_answered(fake, feeds, change):
    fake.kev_doc["vulnerabilities"][1] = dict(fake.kev_doc["vulnerabilities"][1], **change)
    with pytest.raises(NotAnswered):
        feeds.kev()


def test_tracker_groups_come_back_whole(fake, feeds):
    groups = feeds.tracker_groups()
    assert len(groups) == 1000 and groups[:6] == feed_fixture("tracker.json")


def test_empty_tracker_is_not_answered(fake, feeds):
    fake.tracker_doc = []
    with pytest.raises(NotAnswered, match="0"):
        feeds.tracker_groups()


def test_a_small_tracker_is_not_answered(fake, feeds):
    fake.tracker_doc = padded_tracker(999)
    with pytest.raises(NotAnswered, match="999"):
        feeds.tracker_groups()


@pytest.mark.parametrize("change", [
    {"status": "Mystery"}, {"severity": "Dire"}, {"fixed": 7}, {"fixed": ""}, {"affected": None}, {"packages": "vim"},
    {"packages": [7]}, {"issues": "CVE-2023-0001"}, {"name": None},
    # a tracker name is `AVG-` and ASCII digits (`\d` takes other scripts' too)
    {"name": "AVG-\u0662\u0663"},
    # a value that can't even be looked up in a set is still an answer we can't read
    {"status": ["Vulnerable"]}, {"status": {}}, {"severity": {}}, {"severity": ["High"]}, {"status": None},
    # only a real CVE id reaches a hit, and so a key and a line of text
    {"issues": ["see\nnote [x] planted text"]}, {"issues": ["CVE-2023-0001", "x"]}, {"issues": [7]},
    {"issues": ["CVE-2023-0001 "]}, {"issues": ["cve-2023-0001"]}, {"issues": ["CVE-2023-1"]}])
def test_a_tracker_group_of_another_shape_is_not_answered(fake, feeds, change):
    fake.tracker_doc[2] = dict(fake.tracker_doc[2], **change)
    with pytest.raises(NotAnswered):
        feeds.tracker_groups()


def test_a_tracker_group_with_no_fixed_key_is_not_answered(fake, feeds):
    """vercmp_open reads group["fixed"]: a missing key is not the null that means unfixed, and used to be a KeyError."""
    group = dict(fake.tracker_doc[2])
    del group["fixed"]
    fake.tracker_doc[2] = group
    with pytest.raises(NotAnswered, match="unknown shape"):
        feeds.tracker_groups()
    fake.tracker_doc = [{k: v for k, v in g.items() if v is not None} for g in fake.tracker_doc]    # nulls dropped
    with pytest.raises(NotAnswered):
        feeds.tracker_groups()


def test_a_tracker_of_another_shape_is_not_answered(fake, feeds):
    fake.tracker_doc = {"groups": []}
    with pytest.raises(NotAnswered):
        feeds.tracker_groups()


def test_three_tries_then_not_answered(fake, pauses):
    fake.replies["/kev"] += [("status", 500), ("status", 500)]
    assert len(feeds_of(fake, pauses).kev()) == 1000
    assert len(fake.requests) == 3 and len(pauses) == 2
    fake.requests.clear()
    fake.replies["/kev"] += [("status", 500)] * 3
    with pytest.raises(NotAnswered, match="500"):
        feeds_of(fake, pauses).kev()
    assert len(fake.requests) == 3 and len(pauses) == 4


def test_a_try_covers_an_empty_answer_too(fake, feeds):
    fake.replies["/v1/querybatch"] += [("json", {"results": [{}, {}, {}]})]    # every canary with no hits, once
    assert feeds.osv_batch([CURL]) == [[]]


# Reading records


V3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:%s/I:%s/A:%s"
V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:%s/VI:%s/VA:%s/SC:%s/SI:N/SA:N"


def scored(*scores):
    return {"id": "X-1", "severity": [{"type": "CVSS_V3", "score": s} for s in scores]}


@pytest.mark.parametrize("record,want", [
    (scored(V3 % ("H", "N", "N")), "high"),
    (scored(V3 % ("N", "H", "N")), "high"),
    (scored("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"), "high"),
    (scored(V4 % ("H", "N", "N", "N")), "high"),
    (scored(V4 % ("N", "H", "N", "N")), "high"),
    (scored(V4 % ("N", "N", "N", "H")), "low"),    # SC:H alone
    (scored(V4 % ("N", "N", "H", "N")), "low"),    # VA:H alone
    (scored(V3 % ("N", "N", "H")), "low"),    # A:H alone
    (scored("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), "low"),
    (scored("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"), "low"),
    (scored("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), "low"),
    (scored("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"), "low"),
    (scored(V3 % ("N", "N", "N"), V3 % ("H", "N", "N")), "high"),    # any record's vector may qualify
    ({"id": "X-1"}, None),
    ({"id": "X-1", "severity": []}, None),
    ({"id": "X-1", "severity": [{"type": "Ubuntu", "score": "high"}]}, None),
    (scored("AV:N/AC:L/Au:N/C:C/I:C/A:C"), None),    # CVSS 2: no version we read
    (scored("CVSS:3.1/AV:N/AC:L"), None),    # cut short: not a low
    (scored("CVSS:9.9/AV:N/AC:L/PR:N/UI:N/C:H/I:H"), None),
    (scored("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/C:H/I:H"), None),    # 3's components in a 4
    (scored("CVSS:3.\u0661/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"), None),    # an Arabic-Indic digit is no version digit
    (scored("CVSS:4.\u0660/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"), None),
    (feed_fixture("osv-record-no-severity.json"), None),
    (feed_fixture("osv-record-both-cvss.json"), "low"),
    (feed_fixture("osv-record-other-releases.json"), "low"),
    (feed_fixture("osv-record-ubuntu.json"), "high"),
])
def test_rating_v3_v4_and_no_cross_reading(record, want):
    assert cvefeeds.rating(record) == want


@pytest.mark.parametrize("osv_id,want", [
    ("DEBIAN-CVE-2023-38039", "CVE-2023-38039"),
    ("UBUNTU-CVE-2023-5363", "CVE-2023-5363"),
    ("ALPINE-CVE-2016-2105", "CVE-2016-2105"),
    ("CVE-2026-111497", "CVE-2026-111497"),
    ("GHSA-g4mx-q9vg-27p4", None),
    ("DSA-5460-1", None),
    ("USN-6450-1", None),
    ("DEBIAN-CVE-2023-1", None),
    ("XDEBIAN-CVE-2023-38039", None),
    ("DEBIAN-CVE-2023-38039 and more", None),
])
def test_cve_of_id_from_an_id_alone(osv_id, want):
    assert cvefeeds.cve_of_id(osv_id) == want


@pytest.mark.parametrize("record,want", [
    ({"id": "DEBIAN-CVE-2023-38039"}, ["CVE-2023-38039"]),
    ({"id": "UBUNTU-CVE-2023-5363", "upstream": ["CVE-2023-5363"]}, ["CVE-2023-5363"]),
    ({"id": "ALPINE-CVE-2016-2105"}, ["CVE-2016-2105"]),
    ({"id": "GHSA-g4mx-q9vg-27p4", "aliases": ["CVE-2023-45803", "PYSEC-2023-212"]}, ["CVE-2023-45803"]),
    ({"id": "GO-2023-1571", "aliases": ["BIT-golang-2022-41723", "CVE-2022-41723", "GHSA-vvpx-j8f3-3w6h"]},
     ["CVE-2022-41723"]),
    # an advisory spanning releases names several, in upstream, in either form
    ({"id": "USN-6450-1", "upstream": ["CVE-2023-5363", "UBUNTU-CVE-2023-4807", "CVE-2023-5363"]},
     ["CVE-2023-5363", "CVE-2023-4807"]),
    ({"id": "DSA-5460-1", "aliases": ["CVE-2023-1"], "upstream": ["CVE-2023-38039", "CVE-2023-38545"]},
     ["CVE-2023-38039", "CVE-2023-38545"]),
    ({"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2023-1111"], "upstream": ["UBUNTU-CVE-2023-1111"]},
     ["CVE-2023-1111"]),
    ({"id": "DEBIAN-CVE-2023-1111", "aliases": ["CVE-2023-1111", "CVE-2023-2222"]}, ["CVE-2023-1111", "CVE-2023-2222"]),
    # a record that names none is [], so a caller counts it instead of dropping it
    ({"id": "USN-8625-1"}, []),
    ({"id": "DSA-5460-1", "aliases": [], "upstream": []}, []),
    ({"id": "GO-2023-1", "aliases": ["GHSA-aaaa-bbbb-cccc"]}, []),
    ({"id": "GO-2023-1", "aliases": ["CVE-2023-38039 and more", "CVE-2023-1"]}, []),
    ({"id": "GO-2023-1", "upstream": ["xCVE-2023-38039"]}, []),
])
def test_cves_of_a_record(record, want):
    assert cvefeeds.cves_of(record) == want


def test_cves_of_each_captured_record():
    names = ["osv-record-no-severity.json", "osv-record-both-cvss.json", "osv-record-ubuntu.json",
             "osv-record-other-releases.json", "osv-record-advisory.json"]
    got = {n: cvefeeds.cves_of(feed_fixture(n)) for n in names}
    assert got["osv-record-ubuntu.json"] == ["CVE-2023-5363"]
    assert got["osv-record-advisory.json"] == []    # a real DSA that names no CVE
    assert all(isinstance(c, str) for found in got.values() for c in found)


def test_fix_of_ignores_other_releases():
    record = feed_fixture("osv-record-other-releases.json")
    assert cvefeeds.fix_of(record, "Debian:12", "curl") == (True, "7.88.1-10+deb12u3")
    assert cvefeeds.fix_of(record, "Debian:13", "curl") == (True, "8.3.0-1")
    assert cvefeeds.fix_of(record, "Debian:11", "curl") == (False, None)
    assert cvefeeds.fix_of(record, "Debian:12", "wget") == (False, None)
    ubuntu = feed_fixture("osv-record-ubuntu.json")
    assert cvefeeds.fix_of(ubuntu, "Ubuntu:24.04:LTS", "openssl") == (True, "3.0.10-1ubuntu2.1")
    assert cvefeeds.fix_of(ubuntu, "Ubuntu:Pro:22.04:LTS", "nodejs") == (False, None)    # open there


def pypi(*ranges):
    return {"id": "X-1", "affected": [{"package": {"name": "a", "ecosystem": "PyPI"}, "ranges": [
        {"type": kind, "events": events} for kind, events in ranges]}]}


def test_fix_of_names_a_version_only_when_one_span_ends_in_it():
    go = feed_fixture("osv-record-no-severity.json")
    assert cvefeeds.fix_of(go, "Go", "stdlib") == (True, None)    # 1.19.6 and 1.20.1: which branch is ours isn't known
    commit = ("GIT", [{"introduced": "0"}, {"fixed": "0123abcd"}])
    assert cvefeeds.fix_of(pypi(("ECOSYSTEM", [{"introduced": "0"}, {"fixed": "2.0"}]), commit), "PyPI", "a") == (True, "2.0")
    assert cvefeeds.fix_of(pypi(commit), "PyPI", "a") == (False, None)    # a commit is no version
    two_ranges = pypi(("ECOSYSTEM", [{"introduced": "0"}, {"fixed": "1.5"}]), ("SEMVER", [{"introduced": "2.0"}, {"fixed": "2.1"}]))
    assert cvefeeds.fix_of(two_ranges, "PyPI", "a") == (True, None)
    reopened = pypi(("ECOSYSTEM", [{"introduced": "0"}, {"fixed": "1.5"}, {"introduced": "2.0"}]))
    assert cvefeeds.fix_of(reopened, "PyPI", "a") == (True, None)    # 2.x has no fix: 1.5 is not ours
    backwards = pypi(("ECOSYSTEM", [{"fixed": "1.5"}, {"introduced": "2.0"}]))
    assert cvefeeds.fix_of(backwards, "PyPI", "a") == (True, None)


def test_fix_of_a_record_with_no_affected():
    assert cvefeeds.fix_of({"id": "X-1"}, "PyPI", "a") == (False, None)


# dnf


def test_dnf_text_parses_with_its_security_lines():
    listed = cvefeeds.parse_dnf_list((FEED_FIXTURES / "dnf-list.txt").read_text())
    assert listed == [("RLSA-2026:86033", "Important", "kernel-5.14.0-687.59.1.el9_8.x86_64"),
                      ("RLSA-2026:93930", "Moderate", "kernel-5.14.0-687.65.1.el9_8.x86_64"),
                      ("RLSA-2026:86033", "Important", "kernel-core-5.14.0-687.59.1.el9_8.x86_64"),
                      ("RLSA-2026:93930", "Moderate", "kernel-core-5.14.0-687.65.1.el9_8.x86_64")]
    info = cvefeeds.parse_dnf_info((FEED_FIXTURES / "dnf-info.txt").read_text())
    # only the CVEs field counts: CVE-2026-63899 is named in the first notice's description alone
    assert info == {"RLSA-2026:86033": ["CVE-2026-31678", "CVE-2026-52935", "CVE-2026-99999"],
                    "RLSA-2026:93930": ["CVE-2026-63987", "CVE-2026-63996"]}


def test_dnf_says_lines_and_an_epoch_in_a_package_are_read():
    text = ("Security: kernel-core-5.14.0-100.60.1.el9_4.x86_64 is an installed security update\n"
            "Security: kernel-core-5.14.0-100.50.1.el9_4.x86_64 is the currently running version\n"
            "RLSA-2026:0207 Moderate/Sec.  openssl-libs-1:3.2.2-6.el9_5.x86_64\n")
    assert cvefeeds.parse_dnf_list(text) == [("RLSA-2026:0207", "Moderate", "openssl-libs-1:3.2.2-6.el9_5.x86_64")]
    assert cvefeeds.parse_dnf_info(text.split("\n")[0] + "\n") == {}


def test_dnf_with_nothing_to_say_is_empty():
    assert cvefeeds.parse_dnf_list("") == []
    assert cvefeeds.parse_dnf_info("\n") == {}


def test_dnf_a_notice_with_no_severity():
    assert cvefeeds.parse_dnf_list("RLSA-2026:1 Sec. a-1-1.x86_64\n") == [("RLSA-2026:1", "", "a-1-1.x86_64")]


def test_dnf_continuation_is_a_colon_and_a_space():
    text = "  Update ID: RLSA-2026:1\n       CVEs: CVE-2025-1111\n           : CVE-2025-2222\n           : \n"
    assert cvefeeds.parse_dnf_info(text) == {"RLSA-2026:1": ["CVE-2025-1111", "CVE-2025-2222"]}


@pytest.mark.parametrize("text", ["Error: Cache-only enabled but no cache for 'baseos'\n", "RLSA-2026:1 Important\n",
                                  "RLSA-2026:1 Important/Bug. a-1-1.x86_64\n"])
def test_dnf_list_a_line_it_does_not_know_is_not_answered(text):
    with pytest.raises(NotAnswered):
        cvefeeds.parse_dnf_list(text)


@pytest.mark.parametrize("text", ["Error: Cache-only enabled but no cache for 'baseos'\n",
                                  "       CVEs: CVE-2025-1111\n",    # no notice to belong to
                                  "  Update ID: not a notice\n",
                                  # a continuation without dnf's colon could be a description line read as a field
                                  "  Update ID: RLSA-2026:1\n       CVEs: CVE-2025-1111\n             CVE-2025-2222\n",
                                  "  Update ID: RLSA-2026:1\nDescription: x\n  CVEs: CVE-2000-0001 are only words\n",
                                  "  Update ID: RLSA-2026:1\n       CVEs: soon\n"])
def test_dnf_info_a_line_it_does_not_know_is_not_answered(text):
    with pytest.raises(NotAnswered):
        cvefeeds.parse_dnf_info(text)


# The tracker's versions


def plain_vercmp(a, b):
    """A stand-in for `vercmp`: compares the numbers in each version."""
    def numbers(v):
        return [int(x) for x in v.replace("-", ".").split(".")]
    return (numbers(a) > numbers(b)) - (numbers(a) < numbers(b))


def group_of(**change):
    return dict(feed_fixture("tracker.json")[-1], **change)


def test_tracker_fixed_null_and_unknown():
    groups = feed_fixture("tracker.json")
    installed = {"pam": "1.7.1-1", "vim": "9.0.1-1", "libtiff": "4.0.0-1", "firefox": "80.0-1",
                 "gnome-remote-desktop": "42.0-1", "poppler": "22.08.0-1", "poppler-glib": "22.08.0-2"}
    hits, undecided = cvefeeds.vercmp_open(groups, installed, plain_vercmp)
    by = {g["name"]: g for g in groups}
    assert hits == [cvefeeds.Hit("AVG-2901", by["AVG-2901"]["issues"], "High", "pam", None),    # no fix: open anywhere
                    # Unknown, but below the fix the tracker itself names: a hit, whatever the status word
                    cvefeeds.Hit("AVG-2843", by["AVG-2843"]["issues"], "Unknown", "vim", "9.0.1225-1"),
                    cvefeeds.Hit("AVG-2812", by["AVG-2812"]["issues"], "Unknown", "poppler", "22.08.0-2")]
    assert undecided == ["AVG-2842"]    # Unknown and no fix: names only, for a count


def test_tracker_a_package_not_installed_is_no_hit():
    assert cvefeeds.vercmp_open(feed_fixture("tracker.json"), {}, plain_vercmp) == ([], [])


def test_tracker_testing_status_reads_as_open_until_the_fix():
    group = group_of(status="Testing", packages=["a"], fixed="2.0-1")
    assert [h.package for h in cvefeeds.vercmp_open([group], {"a": "1.0-1"}, plain_vercmp)[0]] == ["a"]
    assert cvefeeds.vercmp_open([group], {"a": "2.0-1"}, plain_vercmp) == ([], [])


@pytest.mark.parametrize("status", ["Vulnerable", "Testing", "Fixed", "Unknown"])
def test_tracker_a_version_below_a_real_fix_is_a_hit_whatever_the_status_word(status):
    group = group_of(status=status, packages=["a"], fixed="2.0-1")
    hits, undecided = cvefeeds.vercmp_open([group], {"a": "1.0-1"}, plain_vercmp)
    assert [(h.package, h.fixed) for h in hits] == [("a", "2.0-1")] and undecided == []
    assert cvefeeds.vercmp_open([group], {"a": "2.0-1"}, plain_vercmp) == ([], [])
    assert cvefeeds.vercmp_open([group], {"a": "3.0-1"}, plain_vercmp) == ([], [])


def test_tracker_not_affected_is_never_a_hit_nor_undecided():
    for fixed in ("2.0-1", None):
        group = group_of(status="Not affected", packages=["a"], fixed=fixed)
        assert cvefeeds.vercmp_open([group], {"a": "1.0-1"}, plain_vercmp) == ([], [])


@pytest.mark.parametrize("status,hit", [("Vulnerable", True), ("Testing", True), ("Fixed", True), ("Unknown", False)])
def test_tracker_no_fix_is_open_unless_the_tracker_has_not_decided(status, hit):
    group = group_of(status=status, packages=["a"], fixed=None)
    hits, undecided = cvefeeds.vercmp_open([group], {"a": "1.0-1"}, plain_vercmp)
    assert (len(hits), undecided) == ((1, []) if hit else (0, [group["name"]]))


def test_tracker_undecided_counts_a_group_once_and_only_for_what_is_installed():
    group = group_of(status="Unknown", packages=["a", "b", "c"], fixed=None, name="AVG-77")
    assert cvefeeds.vercmp_open([group], {"a": "1", "b": "1"}, plain_vercmp) == ([], ["AVG-77"])
    assert cvefeeds.vercmp_open([group], {"c9": "1"}, plain_vercmp) == ([], [])


# Python 3.9, as the hosts run it


def test_the_client_on_python_39(fake, tmp_path):
    py = py39()
    if py is None:
        pytest.skip("no Python 3.9 (uv python find 3.9)")
    fake.replies["/kev"] += [("hang", 60)] * 2
    script = tmp_path / "drive.py"
    script.write_text(    # the hang gets a short timeout of its own; the lines that must succeed get the default
        "import sys\nsys.path.insert(0, sys.argv[1])\nimport cvefeeds\n"
        "urls = dict(osv=sys.argv[2], kev=sys.argv[3], tracker=sys.argv[4], pause=lambda s: None)\n"
        "try:\n    cvefeeds.Feeds(timeout=0.2, tries=2, **urls).kev()\nexcept cvefeeds.NotAnswered as e:\n"
        "    print('timed', e)\n"
        "f = cvefeeds.Feeds(**urls)\n"
        "print(len(f.kev()), len(f.tracker_groups()))\n"
        "print(f.osv_batch([{'ecosystem': 'Go', 'name': 'x', 'version': '1'}]))\n")
    r = subprocess.run([py, "-I", str(script), str(HK / "tools" / "cve"), fake.osv, fake.kev, fake.tracker],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    lines = r.stdout.splitlines()
    assert lines[0].startswith("timed") and lines[1:] == ["1000 1000", "[[]]"]


# -- Ubuntu's own record -----------------------------------------------------------------------------------------------

UBUNTU_CVE = "CVE-2024-6387"    # a captured record (tests/fixtures/cve/ubuntu-cve.json): two packages, prose and links cut


def test_ubuntu_record_reads_the_captured_shape(fake, feeds):
    fake.ubuntu_records[UBUNTU_CVE] = feed_fixture("ubuntu-cve.json")
    record = feeds.ubuntu_record(UBUNTU_CVE)
    assert cvefeeds.ubuntu_status(record, UBUNTU_CVE, "openssh", "noble") == ("released", "1:9.6p1-3ubuntu13.3")
    assert cvefeeds.ubuntu_status(record, UBUNTU_CVE, "openssh", "focal") == ("not-affected", None)
    assert cvefeeds.ubuntu_status(record, UBUNTU_CVE, "openssh-ssh1", "noble") == ("not-affected", None)
    assert fake.requests[-1][1] == "/ubuntu/%s.json" % UBUNTU_CVE


def test_ubuntu_record_absent_is_none_and_asked_once(fake, feeds, pauses):
    assert feeds.ubuntu_record("CVE-2026-1001") is cvefeeds.NO_RECORD and not pauses


@pytest.mark.parametrize("body", [[], None, "x", 5, {"id": "CVE-2026-1001"}])
def test_ubuntu_record_of_any_shape_is_handed_on_once(fake, feeds, pauses, body):
    fake.replies["/ubuntu"] = [("json", body)]
    assert feeds.ubuntu_record("CVE-2026-1001") == body and not pauses    # its shape is ubuntu_status's to judge


@pytest.mark.parametrize("reply, why", [
    (("status", 404, '{"error": "gone"}'), "a 404 that isn't the feed's not found"),
    (("status", 500), "HTTP 500"),
    (("raw", b"<html>"), "an answer that isn't JSON"),
])
def test_ubuntu_record_not_answered(fake, feeds, pauses, reply, why):
    fake.replies["/ubuntu"] = [reply] * 3
    with pytest.raises(NotAnswered, match=why):
        feeds.ubuntu_record("CVE-2026-1001")
    assert len(pauses) == 2    # tried three times


def test_ubuntu_record_takes_only_a_cve_id(feeds):
    for bad in ("../x", "CVE-2026-1", "USN-1-1", None):
        with pytest.raises(ValueError):
            feeds.ubuntu_record(bad)
    assert cvefeeds.is_cve("CVE-2026-1001") and not cvefeeds.is_cve("CVE-2026-1") and not cvefeeds.is_cve(None)


@pytest.mark.parametrize("digits", ["\u0662\u0660\u0662\u0666", "\uff12\uff10\uff12\uff16", "\u06f2\u06f0\u06f2\u06f6"],
                         ids=["arabic-indic", "fullwidth", "extended arabic-indic"])
def test_a_cve_id_is_ascii_digits_only(feeds, fake, digits):
    """`\\d` takes other scripts' digits: such an ID passed is_cve, went into ubuntu.com's URL, could not be encoded, and
    stopped every Ubuntu question of the run as "a failed read"."""
    for bad in ("CVE-%s-1234" % digits, "CVE-2026-%s" % (digits + digits), "CVE-%s-%s" % (digits, digits)):
        assert not cvefeeds.is_cve(bad)
        assert cvefeeds.cve_of_id(bad) is None and cvefeeds.cve_of_id("UBUNTU-" + bad) is None
        assert cvefeeds.cves_of({"id": "USN-1-1", "aliases": [bad, "CVE-2026-1001"], "upstream": [bad]}) == ["CVE-2026-1001"]
        assert not cvefeeds._good_kev({"cveID": bad, "dateAdded": "2026-11-01", "vendorProject": "V", "product": "P"})
        with pytest.raises(ValueError):
            feeds.ubuntu_record(bad)
    assert fake.requests == []    # nothing went to ubuntu.com


def status_record(*rows):
    """Ubuntu's record with one row per (package, release, status, description)."""
    packages = {}
    for name, release, status, text in rows:
        packages.setdefault(name, []).append({"release_codename": release, "status": status, "description": text,
                                              "pocket": "security", "component": None})
    return {"id": "CVE-2026-1001", "packages": [{"name": n, "statuses": s} for n, s in packages.items()]}


def status_of(record, package="pkg", codename="noble"):
    return cvefeeds.ubuntu_status(record, "CVE-2026-1001", package, codename)


@pytest.mark.parametrize("word", ["not-affected", "DNE", "needs-triage", "needed", "pending", "deferred", "ignored"])
def test_ubuntu_status_each_word(word):
    assert status_of(status_record(("pkg", "noble", word, "see notes"))) == (word, None)


@pytest.mark.parametrize("rows, why", [
    ([("other", "noble", "DNE", "")], "no entry for the package"),
    ([("pkg", "jammy", "DNE", "")], "no entry for the release"),
    ([("pkg", "noble", "DNE", ""), ("pkg", "noble", "needed", "")], "entries that disagree"),
    ([("pkg", "noble", "released", "1.0-1"), ("pkg", "noble", "released", "1.0-2")], "entries that disagree"),
    ([("pkg", "noble", "Released", "1.0-1")], "a status we don't know"),
    ([("pkg", "noble", "released", "")], "a fix with no version"),
    ([("pkg", "noble", "released", None)], "a fix with no version"),
    ([("pkg", "noble", "released", "-1.0")], "a fix with no version"),
    ([("pkg", "noble", "released", "1.0 1")], "a fix with no version"),
    ([("pkg", "noble", "released", ["1.0-1"])], "an unknown shape"),
    ([("pkg", "noble", "released", {"v": "1.0-1"})], "an unknown shape"),
    ([("pkg", "noble", None, "")], "an unknown shape"),
    ([("pkg", None, "DNE", "")], "an unknown shape"),
])
def test_ubuntu_status_that_cannot_tell(rows, why):
    with pytest.raises(NotAnswered, match=why):
        status_of(status_record(*rows))


@pytest.mark.parametrize("record", [
    [], None, "x", 5, {"id": "CVE-2026-1001"}, {"id": "CVE-2026-1002", "packages": []},
    {"id": "CVE-2026-1001", "packages": {"pkg": []}}, {"id": "CVE-2026-1001", "packages": ["pkg"]},
    {"id": "CVE-2026-1001", "packages": [{"name": None, "statuses": []}]},
    {"id": "CVE-2026-1001", "packages": [{"name": "pkg", "statuses": "noble"}]},
    {"id": "CVE-2026-1001", "packages": [{"name": "pkg", "statuses": [None]}]},
])
def test_ubuntu_status_of_an_unknown_shape_is_not_answered_never_a_crash(record):
    with pytest.raises(NotAnswered, match="an unknown shape"):
        status_of(record)


def test_ubuntu_status_reads_only_the_asked_packages_statuses():
    record = status_record(("pkg", "noble", "not-affected", ""))
    record["packages"].append({"name": "linux-other", "statuses": [{"release_codename": None, "status": 7}]})
    assert status_of(record) == ("not-affected", None)


def test_ubuntu_status_agreeing_rows_and_notes_beside_a_word_are_one():
    record = status_record(("pkg", "noble", "needs-triage", ""), ("pkg", "noble", "needs-triage", "see notes"),
                           ("pkg", "noble", "needs-triage", ""))
    assert status_of(record) == ("needs-triage", None)
    assert status_of(status_record(("pkg", "noble", "released", "1:2.0-1ubuntu0.1+esm1"))) == \
        ("released", "1:2.0-1ubuntu0.1+esm1")


def test_is_version_is_dpkgs_shape():
    assert all(map(cvefeeds.is_version, ["1.0", "1:9.6p1-3ubuntu13.3", "2.42-4ubuntu2.10", "1.0~rc1+dfsg-1"]))
    assert not any(map(cvefeeds.is_version, ["", "-1", "v1.0", "1.0 1", "a1", None, "1.0\n"]))


# -- The running kernel by the known-exploited list (pacman), on the real records of 2026-11-28 ---------------------------

@pytest.mark.parametrize("release, version", [
    ("7.2.14-arch1-1", "7.2.14"), ("6.12.116-1-rpi", "6.12.116"), ("6.12.50-1-lts", "6.12.50"),
    ("7.1.2-zen1-1-zen", "7.1.2"), ("6.18.3-1-aarch64", "6.18.3"), ("6.12.47+rpt-rpi-v8", "6.12.47"),
    ("7.0.14-28-pve", "7.0.14"), ("6.19.10", "6.19.10"),
    ("7.3.0-rc4-1-mainline", None),    # a release candidate's numbers name a release it is older than
    ("4.19", None), ("6.1.2.300-x", None), ("", None), ("garbage", None), (None, None),
    ("\u0667.\u0662.\u0661\u0664-arch1-1", None),    # digits of another script
])
def test_the_upstream_version_of_a_kernel_release(release, version):
    assert cvefeeds.upstream_version(release) == version


def kernel_record(cve):
    return kernel_records()[cve]


def verdict(cve, version):
    return cvefeeds.kernel_verdict(kernel_record(cve), version)


@pytest.mark.parametrize("version, fixed", [
    ("4.14.0", "5.10.254"), ("5.10.253", "5.10.254"), ("5.11.0", "5.15.204"), ("6.12.84", "6.12.85"),
    ("6.19.0", "6.19.12"), ("6.19.11", "6.19.12")])
def test_the_canarys_real_record_is_open_within_each_span_with_that_spans_fix(version, fixed):
    assert verdict("CVE-2026-31431", version) == (True, (fixed,))


@pytest.mark.parametrize("version", ["4.13.9", "5.10.254", "6.12.85", "6.12.100", "6.19.12", "7.0.0", "7.2.14"])
def test_the_canarys_real_record_is_not_open_at_a_fix_or_outside_every_span(version):
    assert verdict("CVE-2026-31431", version) == (False, ())


def test_two_part_versions_in_a_real_record_read_as_x_y_0():
    # CVE-2026-53266 holds `5.4.73..5.5` and `5.9.2..5.10`, and a span from 5.10.0 on
    assert verdict("CVE-2026-53266", "5.4.80") == (True, ("5.5",))
    assert verdict("CVE-2026-53266", "5.9.2") == (True, ("5.10",))
    assert verdict("CVE-2026-53266", "5.5.0").open is False and verdict("CVE-2026-53266", "5.9.1").open is False
    assert verdict("CVE-2026-53266", "5.10.0") == (True, ("5.10.259",))


def test_versions_compare_as_numbers_not_text():
    assert verdict("CVE-2026-31431", "6.12.100").open is False    # above 6.12.85, though "1" sorts before "8"
    assert verdict("CVE-2026-31431", "6.12.9") == (True, ("6.12.85",))


@pytest.mark.parametrize("cve, version", [
    ("CVE-2024-1086", "6.1.0"),    # git commits only, and mainline tags in `versions`
    ("CVE-2014-0196", "3.14.0"),    # no `affected` at all
    ("CVE-2021-22555", "5.11.5"),    # inside its `unresolved_ranges` (NVD's), still never read
    ("CVE-2016-5195", "7.0.9"),    # inside another product's `unresolved_ranges`: never open
])
def test_a_real_record_with_no_version_data_is_not_judged(cve, version):
    assert verdict(cve, version) is None


def test_the_real_records_of_the_37_kernel_entries():
    """C1's numbers as of 2026-11-28, and the forced outcome at 6.19.10: the four NVD names too (design check)."""
    records = kernel_records()
    entries = [cve for cve, e in kernel_entries().items() if cvefeeds.is_kernel_entry(e)]
    assert sorted(entries) == sorted(records) and len(records) == 37
    judged = {cve for cve, r in records.items() if r and cvefeeds.kernel_verdict(r, "7.2.14") is not None}
    assert len(judged) == 12 and [cve for cve, r in records.items() if r is None] == ["CVE-2010-3904"]
    assert all(cvefeeds._good_record(r) for r in records.values() if r)
    hits = {cve: cvefeeds.kernel_verdict(r, "6.19.10").fixed for cve, r in records.items() if cve in judged
            and cvefeeds.kernel_verdict(r, "6.19.10").open}
    assert hits == {"CVE-2026-31431": ("6.19.12",), "CVE-2026-46300": ("7.0.10",), "CVE-2026-53266": ("7.0.13",),
                    "CVE-2026-53362": ("7.1.3",)}
    assert not [cve for cve in judged if cvefeeds.kernel_verdict(records[cve], "7.2.14").open]


def kernel_entry_of(*ranges, package=None, events=None):
    """A record of one `Linux`/`Kernel` entry holding `ranges` ([(introduced, fixed)], fixed None for none), beside a
    GIT entry as the real ones have."""
    git = {"ranges": [{"type": "GIT", "repo": "https://git.kernel.org/x", "events": [{"introduced": "0"}, {"fixed": "abc"}]}]}
    made = [{"type": "ECOSYSTEM", "events": [{"introduced": a}] + ([{"fixed": b}] if b else [])} for a, b in ranges]
    own = {"package": package or {"name": "Kernel", "ecosystem": "Linux"}, "ranges": made}
    if events is not None:
        own["ranges"] = [{"type": "ECOSYSTEM", "events": events}]
    return {"id": "CVE-2026-9999", "affected": [git, own]}


@pytest.mark.parametrize("record", [
    kernel_entry_of(events=[{"introduced": "6.1.0"}, {"limit": "6.2.0"}]),    # an event key the rule doesn't know
    kernel_entry_of(events=[{"introduced": "6.1.0", "fixed": "6.1.5"}]),    # two keys in one event
    kernel_entry_of(events=[{"introduced": "6.1.0"}, {"fixed": "6.19-rc3"}]),    # a version of another shape
    kernel_entry_of(events=[{"introduced": "6.1.0"}, {"fixed": "6.1.0.300.1"}]),    # five numbers
    kernel_entry_of(events=[{"introduced": 6}, {"fixed": "6.1.5"}]),    # a number, not a version
    kernel_entry_of(events=[]),    # a range with nothing in it
    kernel_entry_of(),    # an entry with no range
    {"id": "CVE-2026-9999", "affected": [{"package": {"name": "Kernel", "ecosystem": "Linux"},
                                         "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]},
    kernel_entry_of(("6.1.0", "6.1.5"), package={"name": "kernel", "ecosystem": "Linux"}),    # not its spelling
    kernel_entry_of(("6.1.0", "6.1.5"), package={"name": "Kernel", "ecosystem": "Linux:6"}),
])
def test_a_shape_the_rule_does_not_know_leaves_the_record_not_judged(record):
    assert cvefeeds.kernel_verdict(record, "6.1.2") is None


def test_a_version_of_four_numbers_in_a_record_is_judged_against_a_running_kernels_three():
    """OSV's record of CVE-2026-46303 (not in the fixtures) has a first range from a four-number `2.6.32` release
    to `2.6.33` (read 2026-11-28); the fourth numbers here are made up, over 255, so the leak gate reads them as versions and not as addresses."""
    record = kernel_entry_of(("6.1.0.300", "6.1.9"))    # an `introduced` of four numbers
    assert cvefeeds.kernel_verdict(record, "6.1.0") == (False, ())    # 6.1.0 has a 0 for its fourth number, below 300
    assert cvefeeds.kernel_verdict(record, "6.1.1") == (True, ("6.1.9",))
    assert cvefeeds.kernel_verdict(record, "6.1.8") == (True, ("6.1.9",))
    assert cvefeeds.kernel_verdict(record, "6.1.9") == (False, ())
    record = kernel_entry_of(("6.1.0", "6.1.0.300"))    # a `fixed` of four numbers, named as the fix
    assert cvefeeds.kernel_verdict(record, "6.1.0") == (True, ("6.1.0.300",))
    assert cvefeeds.kernel_verdict(record, "6.1.1") == (False, ())


def test_the_fourth_number_compares_as_a_number():
    record = kernel_entry_of(("6.1.0.300", "6.1.0.1000"))
    assert [cvefeeds.kernel_verdict(record, v).open for v in
            ("6.1.0.299", "6.1.0.300", "6.1.0.999", "6.1.0.1000", "6.1.1")] == [False, True, True, False, False]


def test_one_unknown_range_beside_good_ones_leaves_the_whole_record_not_judged():
    record = kernel_entry_of(("6.1.0", "6.1.5"))
    record["affected"][1]["ranges"].append({"type": "GIT", "events": [{"introduced": "0"}]})
    assert cvefeeds.kernel_verdict(record, "6.1.2") is None


def test_an_introduced_with_no_end_is_open_ever_after_and_names_no_fix():
    record = kernel_entry_of(("6.1.0", "6.1.5"), ("6.6.0", None))
    assert cvefeeds.kernel_verdict(record, "6.6.0") == (True, ())
    assert cvefeeds.kernel_verdict(record, "9.0.0") == (True, ())
    assert cvefeeds.kernel_verdict(record, "6.5.9") == (False, ())


def test_last_affected_closes_above_itself_and_names_no_fix():
    record = kernel_entry_of(events=[{"introduced": "6.1.0"}, {"last_affected": "6.1.7"}])
    assert cvefeeds.kernel_verdict(record, "6.1.7") == (True, ())
    assert cvefeeds.kernel_verdict(record, "6.1.8") == (False, ())


def test_a_range_of_several_spans_and_events_out_of_order_read_by_osvs_rule():
    record = kernel_entry_of(events=[{"fixed": "6.6.3"}, {"introduced": "6.1.0"}, {"fixed": "6.1.4"},
                                     {"introduced": "6.6.0"}])
    assert cvefeeds.kernel_verdict(record, "6.1.3") == (True, ("6.1.4",))
    assert cvefeeds.kernel_verdict(record, "6.2.0") == (False, ())
    assert cvefeeds.kernel_verdict(record, "6.6.1") == (True, ("6.6.3",))
    assert cvefeeds.kernel_verdict(record, "6.6.3") == (False, ())


def test_introduced_zero_opens_from_the_start():
    assert cvefeeds.kernel_verdict(kernel_entry_of(("0", "5.0")), "2.6.0") == (True, ("5.0",))


def test_a_verdict_asks_an_upstream_version():
    with pytest.raises(ValueError):
        cvefeeds.kernel_verdict(kernel_record("CVE-2026-31431"), "7.2.14-arch1-1")


def test_the_kernel_entries_of_the_real_list():
    entries = kernel_entries()
    pairs = {(e["vendorProject"], e["product"]) for e in entries.values() if cvefeeds.is_kernel_entry(e)}
    assert pairs == {("Linux", "Kernel"), ("Android", "Kernel"), ("Android", "Android Kernel")}
    others = {(e["vendorProject"], e["product"]) for e in entries.values() if not cvefeeds.is_kernel_entry(e)}
    assert others == {("Arm", "Mali GPU Kernel Driver"), ("Microsoft", "DirectX Graphics Kernel (DXGKRNL)"),
                      ("F5", "BIG-IP Traffic Management Microkernel"), ("Android", "Framework")}
    assert sum(e["vendorProject"] == "Linux" for e in entries.values() if cvefeeds.is_kernel_entry(e)) == 32
    for vendor, product in (("linux", "kernel"), ("Linux", "kernel"), ("LINUX", "Kernel"), ("Linux", "Kernel ")):
        assert not cvefeeds.is_kernel_entry({"vendorProject": vendor, "product": product})


@pytest.mark.parametrize("cve", [
    "CVE-2024-4610", "CVE-2023-4211",    # Arm's Mali GPU Kernel Driver
    "CVE-2018-8406", "CVE-2018-8405",    # Microsoft's DirectX Graphics Kernel (DXGKRNL)
    "CVE-2021-22991",    # F5's BIG-IP Traffic Management Microkernel
    "CVE-2025-48595"])    # Android's Framework
def test_the_lists_entries_that_only_have_kernel_in_a_name_are_not_kernel_entries(cve):
    assert cvefeeds.is_kernel_entry(kernel_entries()[cve]) is False


@pytest.mark.parametrize("cve", ["CVE-2024-36971", "CVE-2020-0041"])    # `Android | Kernel`, `Android | Android Kernel`
def test_the_lists_android_kernel_entries_are_kernel_entries(cve):
    assert cvefeeds.is_kernel_entry(kernel_entries()[cve]) is True


def test_a_span_is_open_at_its_introduced_version_and_not_at_its_fixed_one():
    record = kernel_entry_of(("6.1.4", "6.1.9"))
    assert cvefeeds.kernel_verdict(record, "6.1.3") == (False, ())
    assert cvefeeds.kernel_verdict(record, "6.1.4") == (True, ("6.1.9",))    # `introduced` opens at its version
    assert cvefeeds.kernel_verdict(record, "6.1.8") == (True, ("6.1.9",))
    assert cvefeeds.kernel_verdict(record, "6.1.9") == (False, ())    # `fixed` closes at its version


def test_a_last_affected_version_is_open_and_the_next_one_is_not():
    record = kernel_entry_of(events=[{"introduced": "6.1.4"}, {"last_affected": "6.1.9"}])
    assert cvefeeds.kernel_verdict(record, "6.1.9") == (True, ())    # no fix is named, there is none to name
    assert cvefeeds.kernel_verdict(record, "6.1.10") == (False, ())


@pytest.mark.parametrize("events, version, is_open", [
    ([{"introduced": "5.5"}, {"last_affected": "5.5"}], "5.5.0", True),    # `5.5` is 5.5.0, so that version is the last
    ([{"introduced": "7"}, {"last_affected": "7"}], "7.0.0", True),    # one number is three, so is the version
    ([{"introduced": "7"}, {"fixed": "7.0.1"}], "7", True),
    ([{"introduced": "2.6.32.300"}, {"fixed": "2.6.33"}], "2.6.32", False),    # a fourth number is above none
    ([{"introduced": "2.6.32.300"}, {"fixed": "2.6.33"}], "2.6.32.300", True),
    ([{"introduced": "2.6.32"}, {"fixed": "2.6.32.300"}], "2.6.32", True),
    ([{"introduced": "2.6.32"}, {"fixed": "2.6.32.300"}], "2.6.32.300", False),
    ([{"introduced": "6.1.300.0"}, {"fixed": "6.1.301"}], "6.1.300", True)])    # three numbers are four with a 0
def test_one_to_four_numbers_are_compared_as_numbers_with_zeros_added(events, version, is_open):
    assert cvefeeds.kernel_verdict(kernel_entry_of(events=events), version).open is is_open


def test_the_canary_is_a_kernel_entry_open_at_its_version_in_its_real_record():
    cve, version = cvefeeds.KERNEL_CANARY
    assert cve == KERNEL_CANARY and cvefeeds.is_kernel_entry(kernel_entries()[cve])
    assert verdict(cve, version) == (True, ("6.19.12",))


# -- Red Hat's record of a CVE, and the RHEL-family kernel rule ------------------------------------------------------

RHEL9 = "Red Hat Enterprise Linux 9"


def test_redhat_record_reads_the_captured_shape_and_asks_only_the_id(fake, feeds, pauses):
    fake.redhat_records["CVE-2026-52910"] = redhat_records()["CVE-2026-52910"]
    record = feeds.redhat_record("CVE-2026-52910")
    assert record == redhat_records()["CVE-2026-52910"] and not pauses
    assert cvefeeds.redhat_kernel(record, RHEL9) == (("5.14.0-741.35.1.el9_9",), ())    # the base product's fix alone: the
    #   record also lists four minor releases' streams' (el9_2, el9_4, el9_6, el9_8), which neither Rocky nor Alma ships
    assert {e["product_name"] for e in record["affected_release"]} >= {
        RHEL9, "Red Hat Enterprise Linux 9.2 Update Services for SAP Solutions", "Red Hat Enterprise Linux 9.6 Extended Update Support"}
    assert [r[:2] for r in fake.requests] == [("GET", "/redhat/CVE-2026-52910.json")] and fake.requests[0][3] == ""


@pytest.mark.parametrize("body", ['{"message":"Not Found"}', {"message": "Not Found"}, '{"message":"No such CVE"}',
                                  {"message": "No such CVE"}, {"message": ""}])
def test_redhat_record_absent_is_either_of_red_hats_404s_whatever_its_text(fake, feeds, pauses, body):
    """The JSON string (both 404s read on 2026-12-12: the list's CVE-2020-0041 and a CVE made up) and the object it
    holds (not seen from Red Hat; Ubuntu's 404 is that shape) are both read as Red Hat's own no record, whatever the
    message says: its words are never read."""
    fake.replies["/redhat"] = [("status", 404, json.dumps(body))]
    assert feeds.redhat_record("CVE-2020-0041") is cvefeeds.NO_RECORD and not pauses


@pytest.mark.parametrize("reply, why", [
    (("status", 404, '{"error": "gone"}'), "a 404 that isn't the feed's not found"),
    (("status", 404, '"Not Found"'), "a 404 that isn't the feed's not found"),
    (("status", 404, '"{\\"message\\": 5}"'), "a 404 that isn't the feed's not found"),
    (("status", 404, '{"message": "Not Found", "code": 5}'), "a 404 that isn't the feed's not found"),    # an object of one
    #   key, as the docstring says: a second key is another shape
    (("status", 404, '"{\\"message\\": \\"Not Found\\", \\"code\\": 5}"'), "a 404 that isn't the feed's not found"),
    (("status", 500), "HTTP 500"),
    (("redirect", "https://elsewhere.example/x.json"), "HTTP 302"),
    (("raw", b"<html>"), "an answer that isn't JSON"),
    (("json", []), "a record of an unknown shape"),
    (("json", {"name": "CVE-2026-1002"}), "a record of an unknown shape"),    # another CVE's
    (("json", {"name": "CVE-2026-1001", "affected_release": {}}), "a record of an unknown shape"),
    (("json", {"name": "CVE-2026-1001", "package_state": None}), "a record of an unknown shape"),
])
def test_redhat_record_not_answered(fake, feeds, pauses, reply, why):
    fake.replies["/redhat"] = [reply] * 3
    with pytest.raises(NotAnswered, match=why):
        feeds.redhat_record("CVE-2026-1001")
    assert len(pauses) == 2    # tried three times


def test_redhat_record_with_neither_list_is_handed_on(fake, feeds):
    """CVE-2013-6282's real record has neither list: what it says of a release is redhat_kernel's to judge."""
    fake.redhat_records["CVE-2013-6282"] = redhat_records()["CVE-2013-6282"]
    record = feeds.redhat_record("CVE-2013-6282")
    assert "affected_release" not in record and "package_state" not in record
    with pytest.raises(NotAnswered, match=cvefeeds.REDHAT_NO_ENTRY):
        cvefeeds.redhat_kernel(record, RHEL9)


def test_redhat_record_takes_only_a_cve_id(feeds):
    for bad in ("../x", "CVE-2026-1", "RHSA-2026:1", None):
        with pytest.raises(ValueError):
            feeds.redhat_record(bad)


def judged_for(product):
    """{CVE: what redhat_kernel says of the real record for `product`, or the why it can't, or None for no record}."""
    out = {}
    for cve, record in redhat_records().items():
        if not isinstance(record, dict):
            out[cve] = None
            continue
        try:
            out[cve] = cvefeeds.redhat_kernel(record, product)
        except NotAnswered as e:
            out[cve] = str(e)
    return out


def test_the_real_records_of_the_38_kernel_entries_for_rhel_9():
    """As measured 2026-12-12: 16 list a `kernel` fix under the base product (CVE-2026-31431's one for each of two minor
    releases' streams; most also list one for others' extended-support streams, under products never read), 10 say not
    affected, 11 have no entry for RHEL 9 (bugs from 2010 to 2019), and Red Hat has no record of one."""
    said = judged_for(RHEL9)
    assert sorted(said) == sorted(c for c, e in redhat_entries().items() if cvefeeds.is_kernel_entry(e)) and len(said) == 38
    fixed = {c: v.fixes for c, v in said.items() if isinstance(v, tuple) and v.fixes}
    assert len(fixed) == 16 and all(v.states == () for c, v in said.items() if c in fixed)
    assert fixed["CVE-2026-31431"] == ("5.14.0-611.54.1.el9_7", "5.14.0-687.5.3.el9_8")    # the base product's two, and not
    #   the four extended-support streams' (el9_0, el9_2, el9_4, el9_6) its record also lists
    assert fixed["CVE-2026-52910"][0] == "5.14.0-741.35.1.el9_9"
    assert fixed["CVE-2022-2586"] == ("5.14.0-162.6.1.el9_1",)    # its kernel-rt fix beside it is another package
    assert sorted(c for c, v in said.items() if isinstance(v, tuple) and v.states == ("Not affected",)) == [
        "CVE-2021-0920", "CVE-2021-1048", "CVE-2021-22555", "CVE-2021-22600", "CVE-2021-3493", "CVE-2022-0185",
        "CVE-2022-0492", "CVE-2022-0847", "CVE-2022-0995", "CVE-2026-53362"]
    assert sorted(c for c, v in said.items() if v == cvefeeds.REDHAT_NO_ENTRY) == [
        "CVE-2010-3904", "CVE-2013-2094", "CVE-2013-2596", "CVE-2013-6282", "CVE-2014-0196", "CVE-2014-3153",
        "CVE-2016-5195", "CVE-2017-1000253", "CVE-2018-14634", "CVE-2019-13272", "CVE-2019-2215"]
    assert [c for c, v in said.items() if v is None] == ["CVE-2020-0041"]


def test_the_real_records_for_rhel_8_and_10():
    said8, said10 = judged_for("Red Hat Enterprise Linux 8"), judged_for("Red Hat Enterprise Linux 10")
    assert said8["CVE-2026-52910"].fixes[0] == "4.18.0-553.197.1.el8_10"
    assert said8["CVE-2018-14634"] == ((), ("Not affected",))
    assert said8["CVE-2022-2586"].fixes == ("4.18.0-425.3.1.el8",)    # a build with no minor tag; the el8_6 stream's fix, under
    #   an extended-support product, is not read
    assert said10["CVE-2026-52910"] == ((), ("Affected",))    # RHEL 10's word, no fix yet
    assert said10["CVE-2026-31431"].fixes == ("6.12.0-124.55.1.el10_1", "6.12.0-211.7.3.el10_2")    # not 10.0 EUS's el10_0
    assert sum(isinstance(v, tuple) and bool(v.fixes) for v in said8.values()) == 21
    assert sum(isinstance(v, tuple) and bool(v.fixes) for v in said10.values()) == 8


def test_a_minor_releases_product_is_never_read():
    """CVE-2025-39964: the base product's fix for the el9_8 stream, and the el9_6 stream's and two older ones' under
    the minor releases' products (`Red Hat Enterprise Linux 9.6 Extended Update Support` and the rest), which neither
    Rocky nor Alma ships: only the first is a fix, and no state of theirs is a word."""
    record = redhat_records()["CVE-2025-39964"]
    eus = "Red Hat Enterprise Linux 9.6 Extended Update Support"
    fixes = [e["package"] for e in record["affected_release"] if e["product_name"] == eus]
    assert fixes == ["kernel-0:5.14.0-570.143.1.el9_6"]
    assert cvefeeds.redhat_kernel(record, RHEL9) == (("5.14.0-687.50.1.el9_8",), ())
    assert cvefeeds.redhat_kernel(record, "Red Hat Enterprise Linux 8").fixes[0] == "4.18.0-553.166.1.el8_10"
    states = dict(record, package_state=[{"product_name": eus, "package_name": "kernel", "fix_state": "Affected"}])
    assert cvefeeds.redhat_kernel(states, RHEL9).states == ()    # a state of a minor release's product is not the host's
    with pytest.raises(NotAnswered, match=cvefeeds.REDHAT_NO_ENTRY):    # nothing of the base product's: no entry, whatever
        cvefeeds.redhat_kernel(rhel9_record(minor=[(eus, "kernel-0:5.14.0-570.143.1.el9_6")]), RHEL9)    # the others list


def rhel9_record(released=(), states=(), minor=(), other_states=()):
    """A record in the real shape (CVE-2026-52910's) holding only these RHEL 9 entries: `released` package NEVRs,
    `states` (package, word) pairs, `minor` (product, NEVR) pairs of other products' fixes (a minor release's, or one
    that only starts like the base's) and `other_states` (product, package, word) triples of other products' states."""
    real = redhat_records()["CVE-2026-52910"]
    fix = next(e for e in real["affected_release"] if e["product_name"] == RHEL9)
    state = dict(next(e for e in real["package_state"]), product_name=RHEL9)
    return dict(real, affected_release=[e for e in real["affected_release"] if not e["product_name"].startswith(RHEL9)]
                + [dict(fix, package=p) for p in released] + [dict(fix, product_name=n, package=p) for n, p in minor],
                package_state=[e for e in real["package_state"] if e["product_name"] != RHEL9]
                + [dict(state, package_name=n, fix_state=w) for n, w in states]
                + [dict(state, product_name=o, package_name=n, fix_state=w) for o, n, w in other_states])


@pytest.mark.parametrize("word", list(cvefeeds.REDHAT_STANDS) + ["Not affected"])
def test_each_word_red_hat_uses_with_no_fix(word):
    said = cvefeeds.redhat_kernel(rhel9_record(states=[("kernel", word), ("kernel-rt", "Affected")]), RHEL9)
    assert said == ((), (word,))


@pytest.mark.parametrize("released, states, said", [
    (["kernel-0:5.14.0-1.el9"], [("kernel", "Affected")], (("5.14.0-1.el9",), ("Affected",))),    # no longer a disagreement
    ([], [("kernel", "Not affected"), ("kernel", "Affected")], ((), ("Affected", "Not affected"))),
    ([], [("kernel", "Fixed")], ((), ("Fixed",))),    # a word is read by redhat_verdict, not here
    (["kernel-0:5.14.0-2.el9_2", "kernel-0:5.14.0-1.el9_1"], [], (("5.14.0-2.el9_2", "5.14.0-1.el9_1"), ())),
])
def test_a_records_fixes_and_words_as_it_lists_them(released, states, said):
    assert cvefeeds.redhat_kernel(rhel9_record(released, states), RHEL9) == said


@pytest.mark.parametrize("released, states, why", [
    (["kernel"], [], cvefeeds.REDHAT_VERSION),
    (["kernel-5.14.0-1.el9"], [], cvefeeds.REDHAT_VERSION),    # no epoch: dnf's own spelling is not known
    (["kernel-1:5.14.0-1.el9"], [], cvefeeds.REDHAT_VERSION),    # dnf would spell it with its epoch: no one spelling
    (["kernel-0:5.14.0-1-2.el9"], [], cvefeeds.REDHAT_VERSION),
    (["kernel-0:5.14.0-1.el9\"x"], [], cvefeeds.REDHAT_VERSION),    # never a quote into rpm's question
    (["kernel-rt-0:5.14.0-1.rt.el9", "kernel-rt-5.14.0-1.rt.el9", "kpatch-patch"], [("kernel-rt", "Affected")],
     cvefeeds.REDHAT_NO_ENTRY),
    ([], [], cvefeeds.REDHAT_NO_ENTRY),
])
def test_a_record_that_cannot_tell(released, states, why):
    with pytest.raises(NotAnswered) as e:
        cvefeeds.redhat_kernel(rhel9_record(released, states), RHEL9)
    assert str(e.value) == why


# Other products' names as Red Hat's records of 2026-12-12 spell them (the saved fixture keeps only RHEL's own): a
# minor release's extended-support, update-services and long-life products, another major release's, a virtualization
# product's, and an NVIDIA one's, which are all read by nobody
OTHER_FIXES = [
    ("Red Hat Enterprise Linux 9.8 Extended Update Support", "kernel-0:5.14.0-687.75.1.el9_8"),
    ("Red Hat Enterprise Linux 9.0 Update Services for SAP Solutions", "kernel-0:5.14.0-70.178.1.el9_0"),
    ("Red Hat Enterprise Linux 8.4 Advanced Mission Critical Update Support", "kernel-0:4.18.0-305.34.2.el8_4"),
    ("Red Hat Enterprise Linux 8", "kernel-0:4.18.0-553.197.1.el8_10"),
    ("Red Hat Enterprise Linux 10", "kernel-0:6.12.0-211.59.1.el10_2"),
    ("Red Hat Enterprise Linux 10.0 Extended Update Support", "kernel-0:6.12.0-55.71.1.el10_0"),
    ("Red Hat Virtualization 4 for Red Hat Enterprise Linux 8", "kernel-0:4.18.0-553.1.1.el8_10"),
    ("Red Hat Enterprise Linux for NVIDIA 26", "kernel-0:6.12.0-1.el10")]
OTHER_STATES = [("Red Hat Enterprise Linux for NVIDIA 26", "kernel", "Affected"),
                ("Red Hat Virtualization 4", "kernel", "Affected"), ("Red Hat Enterprise Linux 10", "kernel", "Affected"),
                ("Red Hat Enterprise Linux 9.2 Extended Update Support", "kernel", "Affected")]


def test_other_products_are_never_read_so_a_record_of_only_those_has_no_entry():
    with pytest.raises(NotAnswered) as e:
        cvefeeds.redhat_kernel(rhel9_record(minor=OTHER_FIXES, other_states=OTHER_STATES), RHEL9)
    assert str(e.value) == cvefeeds.REDHAT_NO_ENTRY


@pytest.mark.parametrize("package", ["kernel-5.14.0-1.el9_4", 'kernel-0:5.14.0-1.el9_4"x', "kernel-1:5.14.0-1.el9_4", None])
def test_an_odd_entry_of_another_product_costs_nothing(package):
    """Not read, so not a shape or a version it can fail on: the base product's own answer stands."""
    record = rhel9_record(["kernel-0:5.14.0-741.35.1.el9_9"], minor=OTHER_FIXES + [
        ("Red Hat Enterprise Linux 9.4 Extended Update Support", package)], other_states=OTHER_STATES)
    assert cvefeeds.redhat_kernel(record, RHEL9) == (("5.14.0-741.35.1.el9_9",), ())


@pytest.mark.parametrize("change", [
    lambda r: r.update(affected_release=[5]),
    lambda r: r["affected_release"][0].pop("product_name"),
    lambda r: r["package_state"][0].update(product_name=None),
    lambda r: r["affected_release"].append({"product_name": RHEL9, "package": None}),
    lambda r: r["package_state"].append({"product_name": RHEL9, "package_name": "kernel"}),
])
def test_an_entry_of_an_unknown_shape_costs_that_cve_alone(change):
    record = json.loads(json.dumps(redhat_records()["CVE-2026-52910"]))
    change(record)
    with pytest.raises(NotAnswered, match=cvefeeds.REDHAT_SHAPE):
        cvefeeds.redhat_kernel(record, RHEL9)


def test_a_fix_listed_twice_is_one_and_the_records_order_is_kept():
    """One product comes with several cpes, each its own entry with the same kernel."""
    record = rhel9_record(["kernel-0:5.14.0-687.5.3.el9_8", "kernel-0:5.14.0-611.54.1.el9_7", "kernel-0:5.14.0-687.5.3.el9_8"],
                          minor=[("Red Hat Enterprise Linux 9.8 Extended Update Support", "kernel-0:5.14.0-570.112.1.el9_6")])
    assert cvefeeds.redhat_kernel(record, RHEL9).fixes == ("5.14.0-687.5.3.el9_8", "5.14.0-611.54.1.el9_7")


def test_the_redhat_canaries_are_kernel_entries_whose_real_records_list_their_fixes():
    entries = redhat_entries()
    for major, (cve, fix) in cvefeeds.REDHAT_CANARIES.items():
        assert cvefeeds.is_kernel_entry(entries[cve])
        assert fix in cvefeeds.redhat_kernel(redhat_records()[cve], cvefeeds.REDHAT_PRODUCT % major).fixes


@pytest.mark.parametrize("text, tag", [
    ("5.14.0-741.33.1.el9_9", "el9_9"), ("5.14.0-611.54.1.el9_7", "el9_7"), ("4.18.0-553.5.1.el8_10", "el8_10"),
    ("4.18.0-425.3.1.el8", "el8"), ("6.12.0-211.40.1.el10_2", "el10_2"), ("5.14.0-503.15.1.el9_5.alma.1", "el9_5"),
    ("5.14.0-760.el9", "el9"),
    ("5.14.0-1", None), ("5.14.0-1.el9.el9_1", None), ("5.14.0-1.fc40", None), ("5.14.0-1.elrepo", None),
    ("5.14.0-1.el9_x", None), ("5.14.0-1.EL9", None), ("5.14.0-1.el", None), ("0:5.14.0-1.el9", None), ("", None), (None, None)])
def test_a_builds_stream_is_the_one_dist_tag_of_its_release(text, tag):
    assert cvefeeds.dist_tag(text) == tag


def rpm_order(a, b):
    """Two version-releases as the host's rpm orders them, as really read (rpm_vercmp); a pair nobody read is the
    test's own mistake, so it fails it."""
    said = rpm_vercmp()
    assert (a, b) in said, "no real rpm answer for %s against %s: read it (tests/fixtures/cve/rpm-vercmp.json)" % (a, b)
    return said[a, b]


def judge(record, running, major="9"):
    return cvefeeds.redhat_verdict(cvefeeds.redhat_kernel(record, cvefeeds.REDHAT_PRODUCT % major), running, rpm_order)


OPEN, FIXED, CLEAR = cvefeeds.REDHAT_OPEN, cvefeeds.REDHAT_FIXED, cvefeeds.REDHAT_CLEAR


@pytest.mark.parametrize("running, said", [
    # CVE-2026-31431 lists `5.14.0-611.54.1.el9_7` and `5.14.0-687.5.3.el9_8` under RHEL 9's base product: a host is
    # judged by its own stream's fix, and a build of that stream past it has it, whatever the other stream's number
    ("5.14.0-611.55.1.el9_7", (FIXED, None, ())),
    ("5.14.0-611.54.1.el9_7", (FIXED, None, ())),
    ("5.14.0-611.54.0.el9_7", (OPEN, "5.14.0-611.54.1.el9_7", ())),
    ("5.14.0-687.4.1.el9_8", (OPEN, "5.14.0-687.5.3.el9_8", ())),    # between the two fixes: its own is above it
    ("5.14.0-687.5.3.el9_8", (FIXED, None, ())),
    ("5.14.0-741.33.1.el9_9", (FIXED, None, ())),    # no fix of its own stream listed, and a newer one is not above it
    ("5.14.0-362.8.1.el9_3", (OPEN, "5.14.0-687.5.3.el9_8", ())),    # no fix of its stream: below both others, and the newest
    #   is named though it is listed second (the first listed is el9_7's)
    # the extended-support el9_6 stream's own fix (`5.14.0-570.112.1.el9_6`, under `9.6 Extended Update Support`) is not
    # read: this stream has none listed, and the newest other stream's fix is above both of its builds (the limitation
    # "A RHEL host on an extended-support release may see a kernel flaw it already fixed shown as open")
    ("5.14.0-570.100.1.el9_6", (OPEN, "5.14.0-687.5.3.el9_8", ())),
    ("5.14.0-570.112.1.el9_6", (OPEN, "5.14.0-687.5.3.el9_8", ())),
])
def test_a_host_is_judged_by_its_own_streams_fix_in_a_real_record(running, said):
    assert judge(redhat_records()["CVE-2026-31431"], running) == said


def test_a_stream_with_no_fix_of_its_own_takes_the_newest_other_one_named():
    """CVE-2024-1086 lists RHEL 9's base fix for el9_4 alone (the el9_0 and el9_2 streams' are extended-support's, not
    read): an el9_3 host is below it, and its number is the one named."""
    record = redhat_records()["CVE-2024-1086"]
    assert judge(record, "5.14.0-362.8.1.el9_3") == (OPEN, "5.14.0-427.13.1.el9_4", ())
    assert judge(record, "5.14.0-427.13.1.el9_4") == (FIXED, None, ())
    assert judge(record, "5.14.0-503.15.1.el9_5") == (FIXED, None, ())
    assert judge(record, "5.14.0-500.1.1.x") == (FIXED, None, ())    # no dist tag in its release: no stream of its own,
    assert judge(record, "5.14.0-400.1.1.x") == (OPEN, "5.14.0-427.13.1.el9_4", ())    # judged by the newest fix alone


def test_an_extended_support_host_reads_open_against_the_main_releases_fix():
    """The known limitation, pinned (the user's pick, 2026-12-13, "Main product only (Recommended)"): CVE-2025-39964 lists
    `5.14.0-570.143.1.el9_6` under `Red Hat Enterprise Linux 9.6 Extended Update Support` and `5.14.0-687.50.1.el9_8` under
    the base product. Only the base product is read, so an el9_6 host at or past its own stream's fix reads open, naming
    the main release's build, until it runs that build or newer."""
    record = redhat_records()["CVE-2025-39964"]
    assert judge(record, "5.14.0-570.142.1.el9_6") == (OPEN, "5.14.0-687.50.1.el9_8", ())
    assert judge(record, "5.14.0-570.143.1.el9_6") == (OPEN, "5.14.0-687.50.1.el9_8", ())
    assert judge(record, "5.14.0-570.150.1.el9_6") == (OPEN, "5.14.0-687.50.1.el9_8", ())
    assert judge(record, "5.14.0-687.4.1.el9_8") == (OPEN, "5.14.0-687.50.1.el9_8", ())
    assert judge(record, "5.14.0-687.50.1.el9_8") == (FIXED, None, ())


def test_a_host_on_a_stream_the_main_release_has_left_is_named_the_main_releases_build():
    """CVE-2026-52910's base product lists `5.14.0-741.35.1.el9_9`, the build Rocky ships, and its el9_8 stream's fix under
    `Red Hat Enterprise Linux 9.8 Extended Update Support` (`5.14.0-687.75.1.el9_8`), a build Rocky never ships: the
    el9_8 host is named the first, never the second."""
    record = redhat_records()["CVE-2026-52910"]
    assert any(e["product_name"].startswith(RHEL9 + ".8 ") and "687.75.1.el9_8" in e.get("package", "")
               for e in record["affected_release"])
    assert judge(record, "5.14.0-687.60.1.el9_8") == (OPEN, "5.14.0-741.35.1.el9_9", ())
    assert judge(record, "5.14.0-741.33.1.el9_9") == (OPEN, "5.14.0-741.35.1.el9_9", ())
    assert judge(record, "5.14.0-741.35.1.el9_9") == (FIXED, None, ())


def test_a_base_product_with_no_fix_yet_beats_the_fixes_of_extended_support_products():
    """Red Hat's word is `Fix deferred` for the base product while an extended-support product lists a fix (as the record
    of CVE-2026-52910 could have): no fix yet, the user's "affected, no fix yet", never "fixed in" a build Rocky doesn't
    ship."""
    eus = [("Red Hat Enterprise Linux 9.8 Extended Update Support", "kernel-0:5.14.0-687.75.1.el9_8")]
    record = rhel9_record(states=[("kernel", "Fix deferred")], minor=eus)
    for running in ("5.14.0-687.60.1.el9_8", "5.14.0-741.33.1.el9_9"):
        assert judge(record, running) == (OPEN, None, ("Fix deferred",))


def test_a_word_that_says_it_stands_beats_another_streams_fix_above_the_host():
    """Rule 2 before rule 3: an el9_7 host, with only el9_8's fix listed (above it) and the base product's `Affected`, is
    open with Red Hat's word and no fix named, not open naming el9_8's build."""
    record = rhel9_record(["kernel-0:5.14.0-687.5.3.el9_8"], [("kernel", "Affected")])
    assert judge(record, "5.14.0-611.2.1.el9_7") == (OPEN, None, ("Affected",))


def test_a_release_with_no_dist_tag_has_no_stream_of_its_own_beside_an_untagged_fix():
    """An untagged running kernel and an untagged fix are not "the same stream" (None is not a tag): the word decides,
    not the fix, which is below the host."""
    record = rhel9_record(["kernel-0:5.14.0-2"], [("kernel", "Affected")])
    assert cvefeeds.dist_tag("5.14.0-3") is None and cvefeeds.dist_tag("5.14.0-2") is None
    assert rpm_order("5.14.0-3", "5.14.0-2") == 1    # rpm's own: the host is past the fix, so as "its own stream's" it is fixed
    assert judge(record, "5.14.0-3") == (OPEN, None, ("Affected",))


def test_a_build_with_no_minor_in_its_release_is_its_own_stream():
    """RHEL 8's `4.18.0-425.3.1.el8` carries no minor release: CVE-2022-2586's base fix is that very build."""
    record = redhat_records()["CVE-2022-2586"]
    assert judge(record, "4.18.0-425.3.1.el8", "8") == (FIXED, None, ())
    assert judge(record, "4.18.0-425.2.1.el8", "8") == (OPEN, "4.18.0-425.3.1.el8", ())


@pytest.mark.parametrize("running, word", [
    ("5.14.0-741.33.1.el9_9", "Affected"), ("5.14.0-741.33.1.el9_9", "Fix deferred"),
    ("5.14.0-741.33.1.el9_9", "Under investigation"), ("5.14.0-741.33.1.el9_9", "Will not fix"),
    ("5.14.0-741.33.1.el9_9", "Out of support scope")])
def test_a_stream_with_no_fix_and_a_word_that_says_it_stands_is_open_with_the_word(running, word):
    """Another stream's fix, below the host (el9_8's, for an el9_9 host), doesn't make it fixed: Red Hat said the base
    product's flaw stands."""
    record = rhel9_record(["kernel-0:5.14.0-687.5.3.el9_8"], [("kernel", word)])
    assert judge(record, running) == (OPEN, None, (word,))


def test_several_words_that_say_it_stands_are_all_named_sorted():
    record = rhel9_record(states=[("kernel", "Will not fix"), ("kernel", "Affected"), ("kernel", "Not affected")])
    assert judge(record, "5.14.0-741.33.1.el9_9") == (OPEN, None, ("Affected", "Will not fix"))


def test_the_real_rhel_10_record_is_affected_with_no_fix_for_any_stream():
    assert judge(redhat_records()["CVE-2026-52910"], "6.12.0-211.40.1.el10_2", "10") == (OPEN, None, ("Affected",))


@pytest.mark.parametrize("running, said", [
    ("6.12.0-211.40.1.el10_2", (FIXED, None, ())),    # past el10_2's own fix
    ("6.12.0-211.7.3.el10_2", (FIXED, None, ())),
    ("6.12.0-211.5.1.el10_2", (OPEN, "6.12.0-211.7.3.el10_2", ())),
    ("6.12.0-124.60.1.el10_1", (FIXED, None, ())),    # RHEL 10 spans minor releases: el10_1's fix is its own
    ("6.12.0-124.50.1.el10_1", (OPEN, "6.12.0-124.55.1.el10_1", ())),
])
def test_a_rhel_10_host_with_fixes_in_a_real_record(running, said):
    assert judge(redhat_records()["CVE-2026-31431"], running, "10") == said


def test_a_word_beside_the_hosts_own_streams_fix_never_decides():
    """The fix is the stream's own answer: `Affected` beside it says nothing against a host past it, nor for one below."""
    record = rhel9_record(["kernel-0:5.14.0-687.5.3.el9_8"], [("kernel", "Affected")])
    assert judge(record, "5.14.0-687.50.1.el9_8") == (FIXED, None, ())
    assert judge(record, "5.14.0-687.4.1.el9_8") == (OPEN, "5.14.0-687.5.3.el9_8", ())


def test_not_affected_beside_a_fix_is_judged_by_the_fix():
    record = rhel9_record(["kernel-0:5.14.0-687.5.3.el9_8"], [("kernel", "Not affected")])
    assert judge(record, "5.14.0-741.33.1.el9_9") == (FIXED, None, ())    # not `not affected`: judged by the fix
    assert judge(record, "5.14.0-687.50.1.el9_8") == (FIXED, None, ())
    assert judge(record, "5.14.0-687.4.1.el9_8") == (OPEN, "5.14.0-687.5.3.el9_8", ())
    assert judge(record, "5.14.0-611.2.1.el9_7") == (OPEN, "5.14.0-687.5.3.el9_8", ())    # another stream's, above it


def test_a_stream_with_two_fixes_is_fixed_at_the_lowest():
    """Within a stream builds are linear: the first fix build has the fix, so a later build is fixed even below another
    fix of the same stream (a stream's two listings, one per product)."""
    record = rhel9_record(["kernel-0:5.14.0-687.10.1.el9_8", "kernel-0:5.14.0-687.5.3.el9_8"])
    assert judge(record, "5.14.0-687.7.1.el9_8") == (FIXED, None, ())
    assert judge(record, "5.14.0-687.4.1.el9_8") == (OPEN, "5.14.0-687.5.3.el9_8", ())    # the lowest of them is named


def test_not_affected_alone_is_clear_whatever_the_kernel():
    record = redhat_records()["CVE-2022-0847"]    # RHEL 9: not affected
    assert judge(record, "5.14.0-741.33.1.el9_9") == (CLEAR, None, ())
    assert judge(record, "5.14.0-70.1.1.el9_0") == (CLEAR, None, ())


def test_a_word_not_known_is_not_judged_unless_a_fix_above_the_host_says_open():
    word = [("kernel", "Fixed")]    # a glossary word that no record gave as a state
    assert judge(rhel9_record(states=word), "5.14.0-741.33.1.el9_9") is None
    assert judge(rhel9_record(["kernel-0:5.14.0-687.5.3.el9_8"], word), "5.14.0-741.33.1.el9_9") is None    # at or above
    assert judge(rhel9_record(["kernel-0:5.14.0-687.5.3.el9_8"], word), "5.14.0-687.50.1.el9_8") == (FIXED, None, ())
    assert judge(rhel9_record(["kernel-0:5.14.0-687.5.3.el9_8"], word), "5.14.0-687.4.1.el9_8") == (
        OPEN, "5.14.0-687.5.3.el9_8", ())
    assert judge(rhel9_record(["kernel-0:5.14.0-687.5.3.el9_8"], word), "5.14.0-611.2.1.el9_7") == (
        OPEN, "5.14.0-687.5.3.el9_8", ())
    assert judge(rhel9_record(states=word + [("kernel", "Affected")]), "5.14.0-741.33.1.el9_9") == (OPEN, None, ("Affected",))


@pytest.mark.parametrize("text, parts", [
    ("5.14.0-741.33.1.el9_9", ("5.14.0", "741.33.1.el9_9")), ("1.0-2~rc1^git", ("1.0", "2~rc1^git")),
    ("0:5.14.0-1", None), ("5.14.0", None), ("5.14.0-1-2", None), ('5.14.0-1"', None), ("5.14.0-1%{x}", None),
    ("", None), (None, None)])
def test_an_rpm_version_release_is_rpms_characters_alone(text, parts):
    assert cvefeeds.rpm_vr(text) == parts


def test_rpm_answers_alike_on_el8_el9_and_el10_with_version_and_release_apart():
    """rpm 4.14 compares `1.0-2` with `1.0.1-1` as one text and calls it newer; 4.16 and 4.19 split it and call it
    older. Asked apart, as the CVE tool asks, all three said -1. Every pair of the fixture was asked of all three
    (tests/fixtures/cve/rpm-vercmp.json), and no pair was answered apart."""
    answers = feed_fixture("rpm-vercmp.json")["answers"]
    assert len(answers) == 3 and all(["1.0-2", "1.0.1-1", -1] in rows for rows in answers.values())
    said = {}
    for rows in answers.values():
        for a, b, c in rows:
            said.setdefault((a, b), []).append(c)
    assert all(len(c) == 3 and len(set(c)) == 1 for c in said.values())    # read on all three, and answered alike
    assert all(len(rows) == len(said) for rows in answers.values()) and len(rpm_vercmp()) == len(said)

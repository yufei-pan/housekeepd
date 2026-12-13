"""The public vulnerability feeds, for the CVE tool (Python 3.9; standard library only): OSV.dev, CISA's KEV list, the
tracker, Ubuntu's and Red Hat's own records of a CVE, and the text dnf prints; and the rules that judge a running kernel
by the list's kernel entries: from OSV's record of each and the upstream version its release starts with, or from Red
Hat's record of each for one release of Red Hat Enterprise Linux.

An absence counts only when the source was asked and answered, so every question here ends in an answer or NotAnswered:
a timeout, any status but 200, text that isn't JSON, a key or shape we don't know, a page left unread, every canary of a
request silent, a record the batch named and the detail lacks, a list under its floor or whose count isn't
its length, an answer over its size or time, a run over its budget. A feed's words are data and are never shown as the why: a why is ours.
docs/deps.md has each feed's quirks."""
from collections import namedtuple
import http.client
import json
import re
import time
import urllib.parse
import urllib.request

OSV_URL = "https://api.osv.dev"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
TRACKER_URL = "https://security.archlinux.org/issues/all.json"
UBUNTU_URL = "https://ubuntu.com/security/cves"    # + /<CVE>.json
REDHAT_URL = "https://access.redhat.com/hydra/rest/securitydata/cve"    # + /<CVE>.json: Red Hat's Security Data API.
#   The list's 38 kernel entries were answered with 29 bytes (a 404) to 75 KB, the smallest record 0.7 KB, 415 KB in all,
#   0.04 to 0.28 s each (2026-12-12): Feeds' own timeout, tries, BODY_MAX and RUN_MAX hold them many times over
USER_AGENT = "housekeepd-cve"

BATCH_MAX = 1000    # queries OSV takes in one querybatch, canaries included: 1001 is a 400 [measured 2026-11-06]
FEED_FLOOR = 1000    # entries KEV or the tracker must hold: both have well over this, and an empty list says nothing
MAX_PAGES = 100    # pages of one question; the longest seen is 15, so more is a feed going round in circles
# Sizes, from the 2026-11-06 captures: the largest answer OSV gave was 1000 queries of one query repeated, 19.4 MB;
# one real question's largest is 1.4 MB (59 Ubuntu records), the longest paged one 15 pages and about 1.5 MB, KEV is
# 1.8 MB and the tracker 0.9 MB. A real run is both lists, that paged question and some 50 detail reads: about 73 MB.
BODY_MAX = 32 << 20    # bytes of one answer: 23 times the largest real question, and over the 19.4 MB probe
RUN_MAX = 320 << 20    # bytes one Feeds reads in all, tries and pages included: over 4 times the real run
ANSWER_S = 120    # seconds for one whole answer: a 19 MB one took 21
READ_BYTES = 1 << 16    # one read: small enough that a trickle meets its deadline between reads
PAUSE_S = 5    # between tries
#   Not measured: no figures yet (2026-11-14); look again about 2026-12-14

# An ancient version that must have hits, by the part of the ecosystem before its first ":". An ecosystem with no canary
# can't be asked: OSV answers zero for a release it doesn't know, which would read as all clear. Measured 2026-11-06:
# curl 7.0.0 has hits on every Alpine release from v3.2 to v3.24 (20 to 91; openssl 0.9.8 has none on v3.9 to v3.14).
# No package has hits on all of Ubuntu's releases: 23.10 and 25.04 hold nothing in OSV for it and 24.10 one record (a
# release that reads clear for every package), so Ubuntu's canary needs CANARY_MIN hits (24.04 LTS has 59).
CANARIES = {
    "Debian": ("openssl", "0.9.8"),
    "Ubuntu": ("openssl", "0.9.8"),
    "Alpine": ("curl", "7.0.0"),
    "Go": ("stdlib", "1.20.0"),
    "PyPI": ("urllib3", "1.0"),
    "npm": ("lodash", "1.0.0"),
    "crates.io": ("time", "0.1.0"),
}

CANARY_MIN = {"Ubuntu": 2}    # hits a canary needs, by family; 1 for the rest
# Every request also carries this family's canary, whatever it is asked: its ecosystem has no releases, so only OSV being
# down or Go's data changing silences it. Every request of a run carries the canaries of all the run's ecosystems, so a
# request is not answered only when every one of them is silent: OSV itself is not answering. An answer its own canary
# vouches for always stands. The control silent, though, leaves a
# silent release unexplained (Go's data changed, or the release is gone): `Feeds.control_silent` says so, and the caller
# treats a release silent while it is set as not answered.
CONTROL = "Go"

TRACKER_STATUS = {"Vulnerable", "Testing", "Fixed", "Not affected", "Unknown"}
TRACKER_SEVERITY = {"Critical", "High", "Medium", "Low", "Unknown"}
TRACKER_NOT_OPEN = {"Not affected"}    # the tracker says so; an `Unknown` group is judged by its fix, in vercmp_open
# Ubuntu's words for a source package in one release (docs/deps.md); any other is no answer
UBUNTU_STATUSES = {"not-affected", "DNE", "needs-triage", "needed", "pending", "deferred", "released", "ignored"}
# Red Hat's words for a package in the base product its record lists no fix for (docs/deps.md, "Red Hat's CVE records"):
# `Not affected` is no hit, the rest say the flaw stands with no fix, and any other word is not judged. Of those, the
# last two rule a fix out, so the finding says "no fix", not "no fix yet"
REDHAT_NOT_AFFECTED = "Not affected"
REDHAT_RULED_OUT = ("Will not fix", "Out of support scope")
REDHAT_STANDS = ("Affected", "Fix deferred", "Under investigation") + REDHAT_RULED_OUT
REDHAT_PACKAGE = "kernel"    # the one package read: `kernel-rt`, `kpatch-patch` and the rest are other builds
REDHAT_PRODUCT = "Red Hat Enterprise Linux %s"    # a major release's base product, the one product read: Rocky and Alma
#   follow it alone, so a minor release's products (`Red Hat Enterprise Linux 9.6 Extended Update Support`, whose fixes
#   name an extended-support stream's builds, which neither ships) are never read (docs/deps.md)
# A kernel entry on the list per major release whose record must list this `kernel` fix under REDHAT_PRODUCT, read
# 2026-12-12: not so, and the list's naming or Red Hat's record shape changed, so Red Hat's kernel records were not asked.
# A major release with none is not asked.
REDHAT_CANARIES = {"8": ("CVE-2024-1086", "4.18.0-513.24.1.el8_9"), "9": ("CVE-2024-1086", "5.14.0-427.13.1.el9_4"),
                   "10": ("CVE-2026-31431", "6.12.0-211.7.3.el10_2")}
# Why Red Hat's record of an entry can't judge it, in our words (redhat_kernel raises each of them but REDHAT_WORD, which
# the caller names when redhat_verdict returns None; the CVE tool counts and shows them)
REDHAT_NO_ENTRY = "no kernel entry for this release"    # none in the base product, a fix or a state
REDHAT_WORD = "a state not known"
REDHAT_VERSION = "a fix whose version isn't read"
REDHAT_SHAPE = "an entry of an unknown shape"

_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")    # ASCII digits: `\d` takes other scripts' too, and an ID goes into a URL
_DISTRO_CVE = re.compile(r"(?:DEBIAN-|UBUNTU-|ALPINE-)?(CVE-[0-9]{4}-[0-9]{4,})")
_BATCH_KEYS = frozenset({"results"})
_PAGE_KEYS = frozenset({"vulns", "next_page_token"})    # the keys of a result and of a /v1/query answer, and no others
_OSV_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_AVG = re.compile(r"AVG-[0-9]+")    # ASCII digits, as for a CVE ID above: `\d` takes other scripts' too
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_NOTICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9:._-]*")
_DNF_SAYS = re.compile(r"Security: \S+ is (?:an installed security update|the currently running version)")
_DNF_LIST = re.compile(r"(%s)\s+(?:(\w+)/)?Sec\.\s+(\S+)" % _NOTICE.pattern)
_DNF_RULE = re.compile(r"={20,}")
_DNF_LABEL = re.compile(r"\s*(Update ID|Type|Updated|Bugs|CVEs|Description|Severity|Rights|Files|Installed): ?(.*)")
_DNF_MORE = re.compile(r"\s+: ?(.*)")    # a continuation line is dnf's colon, then its text
_DEB_VERSION = re.compile(r"(?:[0-9]+:)?[0-9][A-Za-z0-9.+~-]*")    # dpkg's: [epoch:]upstream[-revision], a digit first
_RPM_PART = r"[A-Za-z0-9._+~^]+"    # rpm's characters for a version or a release: neither holds a `-`, a quote or a `%`
_RPM_VR = re.compile(r"(%s)-(%s)" % (_RPM_PART, _RPM_PART))
_REDHAT_NAME = re.compile(r"(.+?)-[0-9]+:")    # a package's name, before `-<epoch>:`
_REDHAT_BARE = re.compile(r"(.+)-[^-]+-[^-]+")    # with no epoch, name-version-release: the name is before the last two
_DIST_TAG = re.compile(r"el[0-9]+(?:_[0-9]+)?")    # a RHEL build's stream in its release: `el9_7`; `el8` has no minor release
_REDHAT_NEVR = re.compile(r".+?-([0-9]+):(%s-%s)" % (_RPM_PART, _RPM_PART))    # name-epoch:version-release
_REDHAT_LISTS = ("affected_release", "package_state")

# The running kernel by the known-exploited list, where the distribution's own record doesn't follow the kernel as it
# runs (pacman; docs/deps.md, "CISA KEV" and "OSV.dev"): each of the list's kernel entries, judged by OSV's record of it
# against the upstream version `uname -r` starts with.
KERNEL_VENDORS = ("Linux", "Android")
KERNEL_PRODUCTS = ("Kernel", "Android Kernel")    # the list's own words for the Linux kernel, spelled exactly: its
#   `Arm Mali GPU Kernel Driver`, `Microsoft DirectX Graphics Kernel (DXGKRNL)` and `F5 BIG-IP Traffic Management
#   Microkernel` are other products (read 2026-11-20 and 2026-11-28)
KERNEL_ECOSYSTEM, KERNEL_NAME = "Linux", "Kernel"    # OSV's names for it in the kernel's own CVE authority's records
KERNEL_CANARY = ("CVE-2026-31431", "6.19.11")    # a kernel entry on the list whose record must read open at this version:
#   its spans run 6.19.0 to 6.19.12 (read 2026-11-20 and 2026-11-28), and it is the one kernel bug both the tracker and
#   the list name. Not so, and the list's naming or OSV's record shape changed: the kernel was not asked
_RELEASE = re.compile(r"([0-9]+\.[0-9]+\.[0-9]+)(?![0-9.])(?!-rc)")    # ASCII digits: `\d` takes other scripts' too
_KERNEL_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){0,3}")    # a 2.4 or 2.6 stable release has four numbers (OSV's
#   record of CVE-2026-46303 has a first range from a four-number `2.6.32` release to `2.6.33`, read 2026-11-28); a release since 3.0 has three
_KERNEL_EVENTS = ("introduced", "fixed", "last_affected")

Hit = namedtuple("Hit", "group cve_ids severity package fixed")
UbuntuStatus = namedtuple("UbuntuStatus", "status fixed")    # fixed: the version of a `released`, else None
KernelVerdict = namedtuple("KernelVerdict", "open fixed")    # fixed: the versions that end the spans holding it
RedHatKernel = namedtuple("RedHatKernel", "fixes states")    # fixes: the base product's version-releases; states: its
#   words (sorted, once each)
RedHatVerdict = namedtuple("RedHatVerdict", "kind fix words")    # kind: REDHAT_OPEN, REDHAT_FIXED or REDHAT_CLEAR; fix: the
#   version-release of the fix that decided, or None; words: Red Hat's words of an open one with no fix
REDHAT_OPEN, REDHAT_FIXED, REDHAT_CLEAR = "open", "fixed", "not affected"


class NotAnswered(Exception):
    """The feed didn't answer, so nothing may be read from it. The text is the why, in our own words."""


class _Spent(NotAnswered):
    """The answer or the run is over its size: asking again would only be sent the same, so it isn't tried again."""


class TooBig(NotAnswered):
    """One /v1/query answer was over BODY_MAX. It is that package's alone: the run's other questions are still good, so
    unlike the rest it is not a reason to stop asking this feed. It is not tried again."""


class _AnyStatus(urllib.request.HTTPErrorProcessor):
    """Hands back every reply as it came, so no redirect or error code runs: a 3xx or a 4xx is one more status for
    `_fetch` to judge, and a Location we can't parse is never read."""

    def http_response(self, request, response):
        return response

    https_response = http_response


def _kind(error):
    """What went wrong, by the name of the exception's class (and its reason's): never the exception's own text, which
    may hold words the feed wrote."""
    reason = getattr(error, "reason", None)
    return type(error).__name__ + ("/" + type(reason).__name__ if isinstance(reason, BaseException) else "")


def _is_text(value):
    return isinstance(value, str) and bool(value)


def _texts(value):
    return isinstance(value, list) and all(isinstance(x, str) for x in value)


def _dicts(value):
    return isinstance(value, list) and all(isinstance(x, dict) for x in value)


def _good_id(value):
    return isinstance(value, str) and bool(_OSV_ID.fullmatch(value))


def _wire(query):
    """A query as OSV takes it. Only names and versions leave. Raises ValueError for one that couldn't be answered
    honestly: an ecosystem with no canary, or a part missing, since with no version OSV answers for every version."""
    ecosystem, name, version = query.get("ecosystem"), query.get("name"), query.get("version")
    if not (_is_text(ecosystem) and _is_text(name) and _is_text(version)):
        raise ValueError("a query needs an ecosystem, a name and a version: %r" % (query,))
    if ecosystem.split(":")[0] not in CANARIES:
        raise ValueError("no canary for ecosystem %r, so its answer couldn't be trusted" % ecosystem)
    return {"package": {"name": name, "ecosystem": ecosystem}, "version": version}


def _canary(ecosystem):
    name, version = CANARIES[ecosystem.split(":")[0]]
    return {"package": {"name": name, "ecosystem": ecosystem}, "version": version}


def _ecosystems(wires):
    return list(dict.fromkeys(w["package"]["ecosystem"] for w in wires))


def _split(items, canaries):
    """`items`, each (index, wire query), in order, in lists that fit BATCH_MAX with `canaries` more added to each."""
    size = BATCH_MAX - canaries
    return [items[i:i + size] for i in range(0, len(items), size)]


def _only(obj, allowed, what):
    """`obj` when its keys are all among `allowed`: a key we have never seen is a shape we don't know."""
    if not set(obj) <= allowed:
        raise NotAnswered("%s of an unknown shape" % what)
    return obj


def _token(answer):
    """The answer's next page token, or None on the last page."""
    if "next_page_token" not in answer:
        return None
    token = answer["next_page_token"]
    if not _is_text(token):
        raise NotAnswered("a page token that isn't one")
    return token


def _ids(result):
    """(IDs, next page token) of one querybatch result. `{}` is a real answer: no hits."""
    if not isinstance(result, dict):
        raise NotAnswered("a result that isn't an object")
    _only(result, _PAGE_KEYS, "a result")
    vulns = result.get("vulns", [])
    if not _dicts(vulns) or not all(_good_id(v.get("id")) for v in vulns):
        raise NotAnswered("a result of an unknown shape")
    return [v["id"] for v in vulns], _token(result)


def _good_event(event):
    return "fixed" not in event or _is_text(event["fixed"])    # a null wipes an earlier fix, a number is no version


def _good_affected(entry):
    package, ranges = entry.get("package", {}), entry.get("ranges", [])
    return (isinstance(package, dict) and _dicts(ranges)
            and all(_dicts(r.get("events", [])) and all(_good_event(e) for e in r.get("events", [])) for r in ranges))


def _good_record(record):
    """A record whose fields rating, cves_of and fix_of read have the shape they expect."""
    if not (isinstance(record, dict) and _good_id(record.get("id"))):
        return False
    severity, affected = record.get("severity", []), record.get("affected", [])
    return (_dicts(severity) and all(isinstance(s.get("score"), str) for s in severity)
            and _texts(record.get("aliases", [])) and _texts(record.get("upstream", []))
            and _dicts(affected) and all(_good_affected(a) for a in affected))


def _good_kev(entry):
    return (isinstance(entry, dict) and isinstance(entry.get("cveID"), str) and bool(_CVE.fullmatch(entry["cveID"]))
            and isinstance(entry.get("vendorProject"), str) and isinstance(entry.get("product"), str)
            and isinstance(entry.get("dateAdded"), str) and bool(_DATE.fullmatch(entry["dateAdded"])))


def _good_group(group):
    if not isinstance(group, dict):
        return False
    name, fixed = group.get("name"), group.get("fixed")
    status, severity, issues = group.get("status"), group.get("severity"), group.get("issues")
    return (isinstance(name, str) and bool(_AVG.fullmatch(name))
            and isinstance(status, str) and status in TRACKER_STATUS
            and isinstance(severity, str) and severity in TRACKER_SEVERITY
            and isinstance(group.get("affected"), str) and "fixed" in group and (fixed is None or _is_text(fixed))
            and _texts(group.get("packages")) and _texts(issues) and all(_CVE.fullmatch(i) for i in issues))


def _at_floor(count):
    if count < FEED_FLOOR:
        raise NotAnswered("%d entries, under the floor of %d" % (count, FEED_FLOOR))


_ABSENT = object()    # the feed's own "no such record"
NO_RECORD = _ABSENT    # Feeds.ubuntu_record's and redhat_record's answer for the vendor's own 404: apart from any JSON,
#   `null` included


def _osv_absent(answer):
    """OSV's not found: a JSON object with `code` 5 (gRPC's NOT_FOUND, beside the 3 of its 400s)."""
    return isinstance(answer, dict) and type(answer.get("code")) is int and answer["code"] == 5


def _ubuntu_absent(answer):
    """Ubuntu's no record of that CVE: an object of one key, `message` (its words are never shown)."""
    return isinstance(answer, dict) and set(answer) == {"message"} and isinstance(answer["message"], str)


def _redhat_absent(answer):
    """Red Hat's no record of that CVE: an object of one key, `message`, or a JSON string that holds one (both seen
    2026-12-12, for a CVE the list names and for one made up). Its words are never shown."""
    if isinstance(answer, str):
        try:
            answer = json.loads(answer)
        except (ValueError, RecursionError):
            return False
    return _ubuntu_absent(answer)


class Feeds:
    """The questions a CVE run asks. `pause` is called between tries, with the seconds to wait. `timeout` bounds each
    read and `deadline` the whole answer, so a feed that trickles can't hold a run. `budget` is the bytes this object
    may read in all; `left` is what remains of it."""

    def __init__(self, osv=OSV_URL, kev=KEV_URL, tracker=TRACKER_URL,
                 timeout=30,    # seconds urllib waits on one socket step (connect, first byte, a read). `deadline` is only
                 #   checked between reads, so without it a stalled read hangs the run until the tool's 10-minute limit,
                 #   which fails the whole run. 30 s covers every Ubuntu record measured on 2026-11-11: 22 real hits, 14
                 #   under 2.5 s and the slowest 26.7 s (a second ask of the four slowest took 0.5 to 3.6 s); 45 more cold
                 #   records, median 0.8 s, p95 3.4 s, max 4.6 s. The slow tail looks like a large record on a cold cache (an
                 #   inference from the timings, not measured), and the next try is fast
                 tries=3, pause=time.sleep, budget=None, deadline=ANSWER_S, ubuntu=UBUNTU_URL, redhat=REDHAT_URL):
        self.osv_url, self.kev_url, self.tracker_url, self.ubuntu_url = osv.rstrip("/"), kev, tracker, ubuntu.rstrip("/")
        self.redhat_url = redhat.rstrip("/")
        self.timeout, self.tries, self.pause, self.deadline = timeout, tries, pause, deadline
        self.left = RUN_MAX if budget is None else budget
        self.control_silent = False    # set once a request had the control canary silent beside some that answered
        self._opener = urllib.request.build_opener(_AnyStatus)

    def _read(self, reply, big=_Spent):
        """The body of `reply`, in small reads against the answer's deadline, counted against the run's budget. An answer
        over BODY_MAX raises `big`."""
        ends = time.monotonic() + self.deadline
        body = bytearray()
        while True:
            chunk = reply.read1(READ_BYTES)    # `read(n)` waits for all n, so a trickle would never meet its deadline
            if not chunk:
                break
            body += chunk
            self.left = max(0, self.left - len(chunk))
            if len(body) > BODY_MAX:
                raise big("an answer over %d bytes" % BODY_MAX)
            if not self.left:
                raise _Spent("the run's byte budget is spent")
            if time.monotonic() > ends:
                raise NotAnswered("an answer that took too long")
        if reply.length:    # http.client's count of what a Content-Length promised and has not come
            raise NotAnswered("an answer cut short")
        return body

    def _fetch(self, url, body=None, absent=None, big=_Spent):
        """The parsed JSON at `url`, posting `body` when there is one. With `absent`, a 404 whose answer it takes for the
        feed's own "no such record" is _ABSENT."""
        if not self.left:
            raise _Spent("the run's byte budget is spent")
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=headers)
        try:
            with self._opener.open(request, timeout=self.timeout) as reply:
                status = reply.status
                if status != 200 and not (absent and status == 404):
                    raise NotAnswered("HTTP %d" % status)
                text = self._read(reply, big)
        except NotAnswered:
            raise
        except (OSError, http.client.HTTPException, ValueError) as e:
            # a timeout, a cut or refused connection, a bad certificate, a reply that breaks the protocol
            raise NotAnswered("a failed read: %s" % _kind(e))
        try:
            answer = json.loads(text)
        except (ValueError, RecursionError):    # ValueError holds a bad encoding too
            raise NotAnswered("an answer that isn't JSON")
        if status == 404:
            if not absent(answer):
                raise NotAnswered("a 404 that isn't the feed's not found")
            return _ABSENT
        return answer

    def _tried(self, ask):
        """`ask()`'s answer, trying again on NotAnswered until the tries run out. A try covers the whole reading, since
        an empty 200 is as passing as a 500. An answer over its size is not tried again."""
        for left in range(self.tries - 1, -1, -1):
            try:
                return ask()
            except (_Spent, TooBig):
                raise
            except NotAnswered:
                if not left:
                    raise
                self.pause(PAUSE_S)

    def _batch_once(self, wires, asked):
        """[(IDs, token)] for `wires`, or None for each query of an ecosystem whose canary was silent: that ecosystem
        alone is not answered. One request with a canary for each ecosystem in `asked` (all the run's, so no request
        is silent on its own while another answers) after them, taken out here. Every canary silent is no answer at all
        (OSV failing). The control silent beside any that answer only sets `control_silent`: what answered stands."""
        queries = wires + [_canary(e) for e in asked]
        answer = self._fetch(self.osv_url + "/v1/querybatch", {"queries": queries})
        if not isinstance(answer, dict):
            raise NotAnswered("an answer that isn't an object")
        _only(answer, _BATCH_KEYS, "an answer")
        results = answer.get("results")
        if not isinstance(results, list):
            raise NotAnswered("an answer with no results")
        if len(results) != len(queries):
            raise NotAnswered("%d of %d results" % (len(results), len(queries)))
        read = [_ids(r) for r in results]
        silent = {e for e, (ids, token) in zip(asked, read[len(wires):])
                  if len(ids) < CANARY_MIN.get(e.split(":")[0], 1) and not token}
        if len(silent) == len(asked):
            raise NotAnswered("no canary had enough hits")
        self.control_silent = self.control_silent or CONTROL in silent
        return [None if w["package"]["ecosystem"] in silent else r for w, r in zip(wires, read[:len(wires)])]

    def osv_batch(self, queries):
        """The IDs for each query, in order: every page read, in as many requests as it takes. A query is a dict of
        `ecosystem`, `name` and `version`. A later page carries canaries too, so no request goes unchecked. The answer for
        a query of an ecosystem whose canary had no hits (on any page) is None, never []: that ecosystem was not asked.
        NotAnswered when a request has every canary silent (OSV itself is not answering). `control_silent` is set when the
        control was silent beside canaries that answered."""
        pending = [(i, _wire(q)) for i, q in enumerate(queries)]
        ecosystems = _ecosystems([wire for _, wire in pending])
        asked = ecosystems if CONTROL in ecosystems else ecosystems + [CONTROL]    # every request carries all of them
        answers = [[] for _ in pending]
        rounds = 0    # a round reads the next page of every question still open
        while pending:
            if rounds == MAX_PAGES:
                raise NotAnswered("still more after %d rounds" % MAX_PAGES)
            rounds += 1
            following = []
            for part in _split(pending, len(asked)):
                read = self._tried(lambda: self._batch_once([wire for _, wire in part], asked))
                for (i, wire), result in zip(part, read):
                    if result is None:
                        answers[i] = None
                        continue
                    ids, token = result
                    answers[i].extend(ids)
                    if token:
                        following.append((i, dict(wire, page_token=token)))
            pending = following
        return answers

    def _detail_once(self, wire):
        answer = self._fetch(self.osv_url + "/v1/query", wire, big=TooBig)
        if not isinstance(answer, dict):
            raise NotAnswered("an answer that isn't an object")
        _only(answer, _PAGE_KEYS, "an answer")
        records = answer.get("vulns", [])
        if not isinstance(records, list) or not all(_good_record(r) for r in records):
            raise NotAnswered("a record of an unknown shape")
        return records, _token(answer)

    def osv_detail(self, query, ids):
        """The whole records for one query, every page read. `ids` are the IDs the batch named for this query, and
        every one must come back: /v1/query has no canary, and an empty 200, an error body or a record gone missing
        would otherwise read as OSV's real "no hits". With no IDs there is nothing to read, and nothing is asked."""
        wire = _wire(query)
        if not (isinstance(ids, (list, tuple, set, frozenset)) and all(_good_id(i) for i in ids)):
            raise ValueError("the IDs the batch named, as a list of OSV IDs: %r" % (ids,))
        want = set(ids)
        if not want:
            return []
        records = {}    # only the IDs the batch named, once each: a record it never named is never held
        for _ in range(MAX_PAGES):
            page, token = self._tried(lambda: self._detail_once(wire))
            for record in page:
                if record["id"] in want:
                    records.setdefault(record["id"], record)
            del page    # not held while the next is read: two pages at once double the peak
            if not token:
                if len(records) < len(want):
                    raise NotAnswered("%d of %d records the batch named are missing" % (len(want) - len(records), len(want)))
                return list(records.values())
            wire = dict(wire, page_token=token)
        raise NotAnswered("still more after %d pages" % MAX_PAGES)

    def osv_record(self, osv_id):
        """The one record with this ID (a `CVE-` alias reads the same way), or None when OSV says there is none: its
        404, in its own error shape. Anything else that couldn't be read is NotAnswered. Its `severity` may be empty."""
        if not _good_id(osv_id):
            raise ValueError("not an OSV ID: %r" % (osv_id,))
        url = "%s/v1/vulns/%s" % (self.osv_url, urllib.parse.quote(osv_id, safe=""))

        def once():
            answer = self._fetch(url, absent=_osv_absent)
            if answer is _ABSENT:
                return None
            if not _good_record(answer):
                raise NotAnswered("a record of an unknown shape")
            return answer
        return self._tried(once)

    def ubuntu_record(self, cve):
        """Ubuntu's own answer for one CVE, parsed JSON of any shape (ubuntu_status judges it, so a record of a shape we
        don't know costs that CVE alone and is never asked again), or NO_RECORD when Ubuntu says it has none: its 404,
        in its own shape. NotAnswered is ubuntu.com not answering: no reply, a timeout, any other status, text that isn't JSON."""
        if not is_cve(cve):
            raise ValueError("not a CVE ID: %r" % (cve,))
        url = "%s/%s.json" % (self.ubuntu_url, cve)

        def once():
            return self._fetch(url, absent=_ubuntu_absent)
        return self._tried(once)

    def redhat_record(self, cve):
        """Red Hat's own record of one CVE: an object whose `name` is that CVE and whose `affected_release` and
        `package_state`, where it has them, are lists (redhat_kernel reads their entries, so an entry of a shape we don't
        know costs that CVE alone), or NO_RECORD when Red Hat says it has none: its 404, in its own shape. NotAnswered is
        access.redhat.com not answering: no reply, a timeout, any other status, text that isn't JSON, an answer of
        another shape."""
        if not is_cve(cve):
            raise ValueError("not a CVE ID: %r" % (cve,))
        url = "%s/%s.json" % (self.redhat_url, cve)

        def once():
            answer = self._fetch(url, absent=_redhat_absent)
            if answer is not _ABSENT and not (isinstance(answer, dict) and answer.get("name") == cve
                                              and all(isinstance(answer.get(k, []), list) for k in _REDHAT_LISTS)):
                raise NotAnswered("a record of an unknown shape")
            return answer
        return self._tried(once)

    def _kev_once(self):
        answer = self._fetch(self.kev_url)
        entries = answer.get("vulnerabilities") if isinstance(answer, dict) else None
        if not isinstance(entries, list) or not all(_good_kev(e) for e in entries):
            raise NotAnswered("a list of an unknown shape")
        count = answer.get("count")
        if type(count) is not int or count != len(entries):    # a list cut short says another count
            raise NotAnswered("a count that isn't the list's length")
        by_cve = {e["cveID"]: e for e in entries}
        _at_floor(len(by_cve))
        return by_cve

    def kev(self):
        """The known-exploited list: CVE id to its entry as CISA wrote it."""
        return self._tried(self._kev_once)

    def _tracker_once(self):
        groups = self._fetch(self.tracker_url)
        if not isinstance(groups, list) or not all(_good_group(g) for g in groups):
            raise NotAnswered("a list of an unknown shape")
        _at_floor(len(groups))
        return groups

    def tracker_groups(self):
        """Every group on the tracker, as it wrote them. `Unknown` ones stay in the list; vercmp_open reads them."""
        return self._tried(self._tracker_once)


def _vector(score):
    """The vector's components as a dict and the impact keys of its CVSS version, or None for what isn't one we read
    (a word like `medium`, CVSS 2, one cut short): that must stay unrated, never read as low."""
    parts = score.split("/")
    version = parts[0]
    if re.fullmatch(r"CVSS:3\.[0-9]", version):    # ASCII digits, as for an ID above: `\d` takes other scripts' too
        impact = ("C", "I")
    elif re.fullmatch(r"CVSS:4\.[0-9]", version):
        impact = ("VC", "VI")
    else:
        return None
    components = dict(p.split(":", 1) for p in parts[1:] if ":" in p)
    if not all(k in components for k in ("AV", "PR", "UI") + impact):
        return None
    return components, impact


def rating(record):
    """"high" when any vector is remote, needs no login and no user, and has high impact on the thing itself; "low" when
    there are vectors and none is; None with no vector we can read. Compared by component, so `SC:H` never reads as
    `C:H`."""
    answer = None
    for severity in record.get("severity", []):
        read = _vector(severity["score"])
        if read is None:
            continue
        components, impact = read
        reachable = components["AV"] == "N" and components["PR"] == "N" and components["UI"] == "N"
        if reachable and any(components[k] == "H" for k in impact):
            return "high"
        answer = "low"
    return answer


def cve_of_id(osv_id):
    """The CVE an OSV ID stands for by its own spelling (`DEBIAN-CVE-…`, `UBUNTU-CVE-…`, `ALPINE-CVE-…`, a bare
    `CVE-…`), else None. It works from an ID alone, as `osv_batch` gives them; a `USN-…` or `DSA-…` has no spelling
    to read."""
    match = _DISTRO_CVE.fullmatch(osv_id) if isinstance(osv_id, str) else None
    return match.group(1) if match else None


def cves_of(record):
    """Every CVE a record names, in order, once each: its own ID's, then `aliases`, then `upstream` (where a `USN-…` or
    `DSA-…` keeps them), in `CVE-` and `UBUNTU-CVE-` form. A record that names none gives [], to be counted by whoever
    asked, never dropped."""
    found = []
    for name in [record.get("id")] + list(record.get("aliases", [])) + list(record.get("upstream", [])):
        cve = cve_of_id(name)
        if cve and cve not in found:
            found.append(cve)
    return found


def fix_of(record, ecosystem, name):
    """(whether a version fixes `name` in exactly `ecosystem`, that version or None): other releases' `affected` entries
    say nothing about this one, and a GIT range's fix is a commit, no version. The version is given only when the record
    leaves no doubt: its ranges hold one `introduced` and then one `fixed`, so the one span OSV found this version in
    ends there. With several (one per branch) the last listed isn't always the newest nor this host's branch, and which
    is this host's needs the ecosystem's own version order, so only "a fix exists" is certain."""
    events = []
    for entry in record.get("affected", []):
        if entry.get("package", {}).get("ecosystem") != ecosystem or entry.get("package", {}).get("name") != name:
            continue
        for rng in entry.get("ranges", []):
            if rng.get("type") in ("ECOSYSTEM", "SEMVER"):
                events += rng.get("events", [])
    fixed = [e["fixed"] for e in events if "fixed" in e]
    sure = [kind for e in events for kind in ("introduced", "fixed") if kind in e] == ["introduced", "fixed"]
    return bool(fixed), fixed[0] if sure else None


def is_kernel_entry(entry):
    """True for an entry of the known-exploited list that is the Linux kernel, by its vendor and product exactly
    (KERNEL_VENDORS, KERNEL_PRODUCTS). The one place the list is read by its product: KERNEL_CANARY watches it."""
    return entry.get("vendorProject") in KERNEL_VENDORS and entry.get("product") in KERNEL_PRODUCTS


def upstream_version(release):
    """The upstream version a kernel's release (`uname -r`) starts with, or None. Linux's Makefile builds the release as
    VERSION.PATCHLEVEL.SUBLEVEL, then EXTRAVERSION (`-rc4` on a release candidate), then the packager's own words, so
    the three numbers are upstream's for a kernel that keeps upstream's numbering (`7.1.2-zen1-1-zen`, `6.12.116-1-rpi`,
    `6.12.47+rpt-rpi-v8` do; one whose tree carries its own SUBLEVEL is misjudged: docs/limitations.md). A
    release candidate's numbers name a release it is older than, so it has none, nor has a release that doesn't start
    with three numbers, or has a fourth."""
    match = _RELEASE.match(release) if isinstance(release, str) else None
    return match.group(1) if match else None


def _kernel_number(text):
    """A kernel version of one to four plain numbers as four numbers, `.0` added; None for anything else."""
    if not (isinstance(text, str) and _KERNEL_VERSION.fullmatch(text)):
        return None
    parts = [int(p) for p in text.split(".")]
    return tuple(parts + [0] * (4 - len(parts)))


def _kernel_span(events, at):
    """(open, the fix that ends its span or None) at version `at` in one range's events, by OSV's own rule: sorted by
    version, `introduced` opens at and above, `fixed` closes at and above, `last_affected` closes above it."""
    vulnerable, fix = False, None
    for number, kind, text in sorted(events, key=lambda e: (e[0], e[1] != "introduced")):
        if not (at > number if kind == "last_affected" else at >= number):
            if vulnerable and kind == "fixed":
                fix = text
            break
        vulnerable = kind == "introduced"
    return vulnerable, fix


def kernel_verdict(record, version):
    """KernelVerdict(open, fixed) of the kernel at upstream `version` by OSV's `record`, `fixed` being the versions that
    end the spans holding it (none for a span that `last_affected` ends or that has no end); or None when the record
    can't tell: not judged, never guessed. Only `affected` entries of exactly KERNEL_ECOSYSTEM and KERNEL_NAME are read,
    and only their ECOSYSTEM ranges; versions are one to four plain numbers (a 2.4 or 2.6 stable release has four),
    compared as numbers (6.12.100 is above 6.12.85) with `.0` added to a short one. None for no such entry, one with no range, a
    range of another type there or with no events, an event that isn't one key of `introduced`, `fixed` and
    `last_affected`, a version of any other shape (`6.19-rc3`). Never read: `versions` (mainline tags), GIT ranges
    (commits, in entries that name no package), and `database_specific.unresolved_ranges` (NVD's ranges of every
    product the CVE names, another vendor's too)."""
    at = _kernel_number(version)
    if at is None:
        raise ValueError("not an upstream kernel version: %r" % (version,))
    entries = [a for a in record.get("affected", [])
               if a.get("package", {}).get("ecosystem") == KERNEL_ECOSYSTEM and a.get("package", {}).get("name") == KERNEL_NAME]
    if not entries:
        return None
    vulnerable, fixes = False, []
    for entry in entries:
        ranges = entry.get("ranges", [])
        if not ranges:
            return None
        for rng in ranges:
            if rng.get("type") != "ECOSYSTEM" or not rng.get("events"):
                return None
            events = []
            for event in rng["events"]:
                kind, text = next(iter(event.items())) if len(event) == 1 else (None, None)
                number = _kernel_number(text) if kind in _KERNEL_EVENTS else None
                if number is None:
                    return None
                events.append((number, kind, text))
            inside, fix = _kernel_span(events, at)
            vulnerable = vulnerable or inside
            if inside and fix and fix not in fixes:
                fixes.append(fix)
    return KernelVerdict(vulnerable, tuple(fixes))


def is_unimportant(record, ecosystem, name):
    """True when Debian's `urgency` says `unimportant` in every entry for `name` in exactly `ecosystem`. Any other value
    or shape reads as False, so a record stays visible."""
    found = [entry.get("ecosystem_specific") for entry in record.get("affected", [])
             if entry.get("package", {}).get("ecosystem") == ecosystem and entry.get("package", {}).get("name") == name]
    return bool(found) and all(isinstance(f, dict) and f.get("urgency") == "unimportant" for f in found)


def parse_dnf_list(text):
    """`dnf -q updateinfo list --security` as [(notice, severity, package)], the package as dnf prints it (name, version
    and architecture), a notice with no severity as "". A line we don't know is NotAnswered: dnf may be saying it
    couldn't answer. dnf's own `Security:` lines are about what's installed, not notices."""
    notices = []
    for line in text.splitlines():
        if not line.strip() or _DNF_SAYS.fullmatch(line):
            continue
        match = _DNF_LIST.fullmatch(line.rstrip())
        if not match:
            raise NotAnswered("a line dnf's list doesn't have")
        notices.append((match.group(1), match.group(2) or "", match.group(3)))
    return notices


def parse_dnf_info(text):
    """`dnf -q updateinfo info --security` as notice to its CVEs, read from the `CVEs` field alone: a bug's title or the
    description may name others, and each continuation line stays in the field above it."""
    notices = {}
    notice, label, title = None, None, False
    for line in text.splitlines():
        if _DNF_RULE.fullmatch(line):
            title = not title    # the line between two rules is the notice's title
            notice, label = None, None
            continue
        if title or not line.strip() or _DNF_SAYS.fullmatch(line):
            continue
        field = _DNF_LABEL.fullmatch(line)
        more = None if field else _DNF_MORE.fullmatch(line)
        if field:
            label, value = field.group(1), field.group(2).strip()
        elif more and label:
            value = more.group(1).strip()
        else:
            raise NotAnswered("a line dnf's info doesn't have")
        if label == "Update ID":
            if not _NOTICE.fullmatch(value):
                raise NotAnswered("a notice with no good name")
            notice = value
            notices.setdefault(notice, [])
        elif label == "CVEs" and value:
            if notice is None or not _CVE.fullmatch(value):
                raise NotAnswered("a CVE line dnf's info doesn't have")
            notices[notice].append(value)
    return notices


def ubuntu_status(record, cve, package, codename):
    """UbuntuStatus of source `package` in release `codename`, by Ubuntu's record of `cve` (Feeds.ubuntu_record, any
    shape). NotAnswered, and nothing else, when the record can't tell: a shape we don't know (anything but an object of
    its own `id` and a `packages` list of objects with a text `name`, and, for this package, `statuses` of objects with
    a text `release_codename` and `status` and a text or null `description`), no entry for the package or for the
    release, entries that disagree, a word not in UBUNTU_STATUSES, a `released` whose version isn't one. Ubuntu keeps a
    `released`'s version in `description`."""
    packages = record.get("packages") if isinstance(record, dict) else None
    if not (isinstance(record, dict) and record.get("id") == cve and _dicts(packages)
            and all(_is_text(p.get("name")) for p in packages)):
        raise NotAnswered("an unknown shape")
    entries = [p for p in packages if p["name"] == package]
    if not entries:
        raise NotAnswered("no entry for the package")
    if not all(_dicts(p.get("statuses")) for p in entries):
        raise NotAnswered("an unknown shape")
    rows = [s for p in entries for s in p["statuses"]]
    if not all(isinstance(s.get("release_codename"), str) and isinstance(s.get("status"), str)
               and (s.get("description") is None or isinstance(s.get("description"), str)) for s in rows):
        raise NotAnswered("an unknown shape")
    found = {(s["status"], s.get("description") if s["status"] == "released" else None)    # elsewhere it's only a note
             for s in rows if s["release_codename"] == codename}
    if not found:
        raise NotAnswered("no entry for the release")
    if len(found) > 1:
        raise NotAnswered("entries that disagree")
    status, description = found.pop()
    if status not in UBUNTU_STATUSES:
        raise NotAnswered("a status we don't know")
    if status != "released":
        return UbuntuStatus(status, None)
    if not is_version(description):
        raise NotAnswered("a fix with no version")
    return UbuntuStatus(status, description)


def _redhat_name(package):
    """A package NEVR's name: before `-<epoch>:`, or with no epoch before the last two `-` parts, and a text with neither
    is the name alone (`kpatch-patch`, which names no version)."""
    match = _REDHAT_NAME.match(package) or _REDHAT_BARE.fullmatch(package)
    return match.group(1) if match else package


def redhat_kernel(record, product):
    """RedHatKernel(fixes, states) of package `kernel` for `product` (the base product, `Red Hat Enterprise Linux 9`:
    REDHAT_PRODUCT), by Red Hat's record of a CVE (Feeds.redhat_record). The fixes are the version-releases its
    `affected_release` lists for `product`, in the record's order, once each, spelled as dnf spells them with epoch 0 left
    out; the states are the words its `package_state` gives package `kernel` for `product`. Only the base product is read,
    since Rocky and Alma follow it alone: a minor release's product (`Red Hat Enterprise Linux 9.6 Extended Update
    Support`) lists an extended-support stream's builds, which neither ships, so its entries are never read
    (docs/deps.md). A fix's package is the name before `-<epoch>:` (`kernel-0:5.14.0-…`), a state's is `package_name`:
    `kernel-rt`, `kpatch-patch`, every other package and every other product are never read. NotAnswered, its words one of REDHAT_NO_ENTRY and the rest,
    when the record can't tell: an entry of a shape we don't know (any but objects of a text `product_name`, and, of
    `product`'s, a text `package`, or a text `package_name` and `fix_state`), no `kernel` entry for the product, a `kernel`
    fix whose version isn't read (no version, no epoch, an epoch other than 0, or a version-release of another shape).
    A state word is not judged here: redhat_verdict reads them."""
    released, states = record.get("affected_release", []), record.get("package_state", [])
    if not (_dicts(released) and _dicts(states) and all(isinstance(e.get("product_name"), str) for e in released + states)):
        raise NotAnswered(REDHAT_SHAPE)
    fixes, words = [], set()
    for entry in (e for e in released if e["product_name"] == product):
        package = entry.get("package")
        if not isinstance(package, str):
            raise NotAnswered(REDHAT_SHAPE)
        if _redhat_name(package) != REDHAT_PACKAGE:
            continue
        nevr = _REDHAT_NEVR.fullmatch(package)
        if not nevr or int(nevr.group(1)):
            raise NotAnswered(REDHAT_VERSION)
        if nevr.group(2) not in fixes:
            fixes.append(nevr.group(2))
    for entry in (e for e in states if e["product_name"] == product):
        if not (isinstance(entry.get("package_name"), str) and isinstance(entry.get("fix_state"), str)):
            raise NotAnswered(REDHAT_SHAPE)
        if entry["package_name"] == REDHAT_PACKAGE:
            words.add(entry["fix_state"])
    if not (fixes or words):
        raise NotAnswered(REDHAT_NO_ENTRY)
    return RedHatKernel(tuple(fixes), tuple(sorted(words)))


def dist_tag(version_release):
    """The stream of a RHEL kernel build: the dot-separated part of its release that is a dist tag (`el9_7` in
    `5.14.0-611.54.1.el9_7`, `el8` for a build with no minor release), or None when the release has none or several."""
    parts = rpm_vr(version_release)
    tags = [t for t in parts[1].split(".") if _DIST_TAG.fullmatch(t)] if parts else []
    return tags[0] if len(tags) == 1 else None


def _extreme(versions, compare, sign):
    """The lowest of `versions` (sign -1) or the newest (sign 1), by `compare`."""
    found = versions[0]
    for version in versions[1:]:
        if compare(version, found) * sign > 0:
            found = version
    return found


def redhat_verdict(said, running, compare):
    """RedHatVerdict of the kernel at version-release `running`, by `said` (RedHatKernel, redhat_kernel), or None when
    the record can't tell (a state word that is neither REDHAT_NOT_AFFECTED nor one of REDHAT_STANDS, and nothing else
    deciding: REDHAT_WORD). `compare(a, b)` is below zero when a is older, by the host's own package manager. A stream's
    builds are linear and each build's release carries its stream's tag, so, in order:
    1. fixes carrying the running kernel's own tag (`dist_tag`; none when the release has none): open iff below the
       lowest of them, which is the fix named, whatever the words say;
    2. else a word of REDHAT_STANDS: open, no fix for this stream, the words kept (sorted);
    3. else fixes of other streams: open iff below any, the newest named (a newer stream has the fix, this one none
       listed; an older stream's fix is below any newer kernel); at or above all, fixed, unless a state word of another
       kind is listed (None, as 4 says);
    4. else, with a word of any other kind, None; else `Not affected` is REDHAT_CLEAR, and fixes at or above are
       REDHAT_FIXED. Words beside a fix decide only as 2 and 4 say."""
    tag = dist_tag(running)
    own = [f for f in said.fixes if tag and dist_tag(f) == tag]
    if own:
        fix = _extreme(own, compare, -1)
        return RedHatVerdict(REDHAT_OPEN, fix, ()) if compare(running, fix) < 0 else RedHatVerdict(REDHAT_FIXED, None, ())
    stands = tuple(w for w in said.states if w in REDHAT_STANDS)
    if stands:
        return RedHatVerdict(REDHAT_OPEN, None, stands)
    above = [f for f in said.fixes if compare(running, f) < 0]    # each fix against the running kernel: none among themselves
    if above:
        return RedHatVerdict(REDHAT_OPEN, _extreme(above, compare, 1), ())
    if any(w != REDHAT_NOT_AFFECTED for w in said.states):
        return None
    return RedHatVerdict(REDHAT_FIXED if said.fixes else REDHAT_CLEAR, None, ())


def rpm_vr(text):
    """(version, release) of an rpm version-release with no epoch (`5.14.0-741.33.1.el9_9`), each of rpm's own characters
    alone, so safe to hand to rpm as text; None for anything else."""
    match = _RPM_VR.fullmatch(text) if isinstance(text, str) else None
    return match.groups() if match else None


def is_cve(text):
    """True for a CVE ID, by its own pattern (an OSV ID can start `CVE-` and be none)."""
    return isinstance(text, str) and bool(_CVE.fullmatch(text))


def is_version(text):
    """True for text in the shape of a dpkg version, safe to hand to dpkg as one."""
    return isinstance(text, str) and bool(_DEB_VERSION.fullmatch(text))


def vercmp_open(groups, installed, vercmp):
    """(hits, undecided) for the tracker's groups on a host. `installed` maps a package name to its version;
    `vercmp(a, b)` compares two versions as the host's package manager does, below zero when a is older.

    A version below a group's real `fixed` is a Hit whatever the status word, `Unknown` included: the fix is the
    tracker's own answer. `fixed: null` means no fix exists, so every version is open (unless the status is `Unknown`:
    see below), and `affected` is only the version the group was filed against. `Not affected` is neither, whatever else the group says. An `Unknown` group
    with no fix is the tracker not deciding: its name goes in `undecided`, once, for a card to count."""
    hits, undecided = [], []
    for group in groups:
        if group["status"] in TRACKER_NOT_OPEN:
            continue
        fixed = group["fixed"]
        for package in group["packages"]:
            version = installed.get(package)
            if version is None:
                continue
            if fixed is not None:
                if vercmp(version, fixed) < 0:
                    hits.append(Hit(group["name"], group["issues"], group["severity"], package, fixed))
            elif group["status"] != "Unknown":
                hits.append(Hit(group["name"], group["issues"], group["severity"], package, None))
            elif group["name"] not in undecided:
                undecided.append(group["name"])
    return hits, undecided

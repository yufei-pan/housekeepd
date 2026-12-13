# Dependencies

What housekeepd relies on from outside, in the form RULES asks for: what we use, its quirks, and the pitfalls to watch
for. The core's one library from outside Python's standard one is tomli, a TOML parser the tools ship with (first
below); the rest are services. Their answers are outside text: `tools/cve/cvefeeds.py` reads each by its own strict
rule, and a shape it doesn't know is "not answered", never "no vulnerabilities". Facts below were measured on
2026-11-06 unless they say otherwise.

## tomli (vendored, `tools/_lib/tomli`)

- **What it is:** tomli 2.5.0, the pure-Python TOML parser that Python itself ships as `tomllib` from 3.11. 4 files,
  938 lines, MIT (its `LICENSE` sits beside it). It imports only `sys`, `re`, `datetime`, `functools`, `types` and
  `typing`, and does no I/O. Copied unchanged from PyPI's `tomli-2.5.0-py3-none-any.whl` (sha256 `32a7b79a…2e2b`, as
  PyPI lists it; each file's hash matches the wheel's `RECORD`), 2026-11-11.
- **What we use:** `tomli.loads(text)` in one place, `hkinv._config_targets`, to read a frp client config into TOML's
  tree before frp's own steps are applied to it (docs/design.md). Nothing else in the core parses TOML through it; the
  hub's own config uses `tomllib`.
- **Why a copy, and on every host:** the runner sends `tools/_lib` to each host on every run, and a watched host may run
  Python 3.9 (the README's floor), which has no `tomllib`. The copy is used even where `tomllib` exists, so every host
  reads a file alike: Python 3.13's `tomllib` refuses TOML 1.1 forms that frp's parser (go-toml v2) and tomli 2.5.0 take
  (checked 2026-11-11: an inline table over several lines, `\e`, `\x41`, a time without seconds). Mixed, one host would
  say "targets not known" for a file another reads. `PYTHONPATH` puts the bundle first, so an installed tomli never
  wins.
- **Quirks:**
  - It reads TOML 1.1, not only 1.0 (see above).
  - Dates and times come back as `datetime` objects, and a TOML integer as Python's `int`, which `bool` is too: the
    reader checks `type(v) is int` for a port, so `true` is no port.
  - Keys keep their spelling and their escapes are decoded (`"\u017f"` is `ſ`): folding names as frp does is ours.
- **Pitfalls:**
  - Not every failure is `TOMLDecodeError`: an integer past Python's digit limit (4300 digits, since 3.11 and the
    3.9.14 and 3.10.7 security releases) raises a plain `ValueError`, and nesting past 400 levels `RecursionError`. The
    reader catches `ValueError` (which `TOMLDecodeError` is) and `RecursionError` alike.
  - A parser does not make the reader frp's view: frp checks for INI first, renders a template, matches names without
    case and takes a plugin over `localPort`. Each stays one rule of ours on top of the tree.
  - If tomli and go-toml ever differ: tomli stricter means "targets not known"; tomli laxer means frp refuses a file the
    reader read. A check on 2026-11-11 found no such file in 55 edge documents (accept or refuse, through frpc 0.72.0's
    own `verify`) and 183,483 random ones (compared as trees with go-toml used as a library, a build just before the
    v2.4.3 that frp pins).
- **How to update:** take the `py3-none-any` wheel from PyPI, check its sha256 against PyPI's, copy the four `.py`
  files and the licence unchanged, and run `tests/test_hk_tunnel_forms.py`. The copy can go when no watched host runs
  Python below 3.11 and `tomllib` takes what frp takes.

## OSV.dev

- **What we use:** `POST /v1/querybatch` for the IDs of many packages, and `POST /v1/query` for whole records, both over
  stdlib `urllib`. A query is an ecosystem, a package name and a version; nothing else leaves. Google runs the service.
- **IDs only from `querybatch`.** Each hit is `id` and `modified`. Severity, aliases and fixes need `/v1/query`.
- **Limit.** 1000 queries in a batch take; 1001 is a 400 with `too many queries`. `BATCH_MAX` counts the canaries.
- **Paging.** A query's result carries `next_page_token` past 1000 hits. To read on, send the same query with
  `page_token`; a token works beside other queries in the same batch. `linux` at an old version in one Debian release was
  15 pages, 14854 IDs, about a minute. A result with the token and no way to read it is a cut answer, so it is not an
  answer at all. **[not measured]** `/v1/query` paging: no capture holds a paged `/v1/query` answer. We read its
  `next_page_token` as `querybatch`'s and refuse any other spelling, so a different one is a note, never a last page.
- **Keys we know.** In every capture a result holds only `vulns` and `next_page_token`, a `querybatch` answer only
  `results`, a `/v1/query` answer only `vulns` and `next_page_token`. Any other key (`error`, `nextPageToken`,
  `partial`) is not answered, since `.get("vulns", [])` would turn it into OSV's real "no hits".
- **`/v1/query` can be huge.** For Ubuntu's `linux` it answers 150 records a page at 60 to 85 MB a page, and passed 2.7 GB
  at 40 pages without ending. So it is never asked for a distribution's package unless that package is exposed, and
  `linux` is never read through it: `GET /v1/vulns/<id>` reads one record at about 160 KB. No `linux` answer has been
  read whole, so no size below describes one.
- **`/v1/query` has no canary,** so it is asked only for IDs the batch named for that same query, and every one must
  come back. `{}` is a real answer for a package with no hits, not for one the batch just gave hits.
- **No hits is `{}`,** with no `vulns` key, so a healthy answer and an empty one look alike. A name it doesn't know gets
  `{}`, and so does a release it doesn't know (`Debian:99`, `Alpine:v9.9`). That is why every batch, later pages too,
  carries one canary for each ecosystem of the run: an ancient version that must have hits. A canary with no hits fails its own
  ecosystem alone (`None` for each of its queries, no extra request). Every request also carries a control, `Go stdlib
  1.20.0` (102 hits, measured 2026-11-06), as the Go ecosystem's own canary when a Go question is in it: Go has no
  releases, so only OSV itself being down, or Go's data changing, silences it. Every request of a run carries the
  canaries of all the run's ecosystems, so a request is no answer (exit 3) only when every one of them is silent, which
  is OSV not answering, never a request that holds one silent release's questions alone. An answer its own canary vouches for always stands. The control silent beside canaries
  that answer is OSV up with Go's data changed: Go reads as silent, and `Feeds.control_silent` is set, because a release
  silent at the same time can't be told from a release gone. While it is set, a silent release is not answered, a kept
  container's too (exit 3, and the answers that did come still count; nothing closes on a silence). With a Go question
  that is the same: Go's own questions were not answered. With no Go question and no silent release the run is
  unchanged. With the control answering, a release's canary silent only fails that release. (Rules tried and dropped: judged without the control, one silent release filling a
  request would be an outage; judged by the control alone, a change in Go's data would make every host exit 3; judged by "every
  canary silent", a release silent with Go would let a kept container's hit close; and raising for the whole request
  when the control and another canary are silent would lose the host's own vouched answers.)
  **Trade-off:** a kept image's release silent with the control answering reads as "not asked" for that container, so a
  finding on it can close after two whole runs: the tool holds no state, so it can't tell a dead release from one that
  stopped. If it comes back it shows amber, with no new push (`again=warn`, see docs/design.md). With Go silent too
  nothing closes (exit 3): a host keeping an image on a release with no feed exits 3 for as long as Go's data stays
  changed, and its own answers still count and still push. Alpine's canary is `curl 7.0.0` (20 to 91 hits on every release from v3.2 to v3.24, measured
  2026-11-06; `openssl 0.9.8` has none on v3.9 to v3.14). Ubuntu has no package with hits on every release: 23.10 and
  25.04 give 0 for `openssl 0.9.8`, 24.10 gives **1** (`USN-7264-1`, and 0 for `curl`, `glibc`, `bash`, `zlib` and
  `sudo`), 24.04 LTS gives 59. One hit would read as an answer and every package there as clear, so Ubuntu's canary needs
  2 (`CANARY_MIN`); a container on one of those three is "no feed". A first page of one hit that says there is more
  counts.
- **A made-up ecosystem family is a 400 for the whole batch** (`error in query at index N`), not zero. Earlier notes said
  zero; that no longer holds. We refuse one before asking anyway, since it has no canary.
- **A 400 on a short hash:** `{"commit": "abc1234"}` answers `invalid hash`. We never send a commit.
- **Ratings.** `severity` is a list that may be absent, may hold CVSS 3 and 4 side by side, may hold the same CVSS 3
  vector twice, and may hold `{"type": "Ubuntu", "score": "medium"}`, a word and no vector. Compare by component: `SC:H`
  isn't `C:H`. Go's `stdlib` records have no `severity` at all (0 of 102): read their `CVE-` alias's record, or count
  them as unrated.
- **Not every ID carries its CVE.** `DEBIAN-CVE-…`, `UBUNTU-CVE-…` and `ALPINE-CVE-…` do. `DSA-…` and `USN-…` turn up in
  the same answers (2 of 273 Debian IDs, 11 of 59 Ubuntu) with no `aliases`. They name CVEs in `upstream`, in `CVE-…`
  or `UBUNTU-CVE-…` form, but not always: of 14 such records read, 3 name none (`DSA-5460-1`, `USN-6663-3`,
  `USN-8625-1`). Of the 65 CVEs the Ubuntu `openssl` USNs name, 22 appear only there, with no `UBUNTU-CVE-…` record
  beside. A USN spans releases, so some of those 22 may not apply to this one **[not checked]**. `cves_of(record)`
  reads the ID, `aliases` and `upstream`; a record that names none is `[]`, to be counted, never dropped. `GHSA-…`,
  `GO-…`, `PYSEC-…` and `RUSTSEC-…` need `aliases`.
- **One record by ID.** `GET /v1/vulns/<id>` is how `Feeds.osv_record` reads a `CVE-` alias. Asked on 2026-11-06, two
  calls: a made-up ID is a 404 with `{"code":5,"message":"Vulnerability not found"}`; a real `CVE-` ID is a 200 and its
  own record (the `GO-…` record it is an alias of is among its `aliases`), not that record: an alias read gives a rating,
  and a fix only if its own `affected` has one. We take a 404 as "no such record" only when its body is a JSON object
  with `code` 5 (gRPC's not-found, beside the `code` 3 of its 400s); any other 404 is not answered. Its `severity` may
  be empty, like any record's.
- **The Linux kernel's own records** (read 2026-11-20 and again 2026-11-28, all 37 of the known-exploited list's kernel
  entries, through `Feeds.osv_record`): `GET /v1/vulns/<CVE>` answers each, 0.7 to 30 KB, about 270 KB together; one
  after another from the hub they took 9.2 s on 11-20 and 20.3 s on 11-28 (the slowest 4.7 s). The kernel's own CVE
  authority's records (`database_specific.cna_assigner` `Linux`: 12 of the 37, every CVE of 2024 or later on the list
  but CVE-2024-1086) hold an `affected` entry of package `{"ecosystem": "Linux", "name": "Kernel"}` with one `ECOSYSTEM`
  range per stable branch, each exactly `[{"introduced": V}, {"fixed": V}]`, V `x.y` or `x.y.z` in plain numbers,
  or four of them for a 2.4 or 2.6 stable release (OSV's record of CVE-2026-46303, not one of the 37, has a first range
  from a four-number `2.6.32` release to `2.6.33`, read 2026-11-28; none of the 37 has one; `cvefeeds` reads one to four, compared as numbers)
  (CVE-2026-31431: `4.14.0..5.10.254` up to `6.19.0..6.19.12`; CVE-2026-53266 has two-part ones, `5.4.73..5.5`), and an
  `affected` entry with no package holding a GIT range of the stable tree's commits; a version in no range is not
  affected (a newer branch carries the fix from its start). The other 25: GIT ranges with `versions` of mainline tags
  only (`v3.15` to `v6.8-rc7`: no stable release can be looked up in them), `affected` with no ranges and only
  `database_specific.unresolved_ranges`, or no `affected`, and one 404 (CVE-2010-3904). **Never read
  `unresolved_ranges`:** they are NVD's, mixing every product the CVE names with no product name (CVE-2016-5195's hold
  `5.1..7.0.14` and `7.1.0..7.1.8`, another vendor's product, which a kernel 7.0.9 would fall into). `cvefeeds.kernel_verdict` reads only the
  `Linux`/`Kernel` entries' `ECOSYSTEM` ranges, by OSV's own rule for a range; any other shape there is not judged.
- **The version query does not match the kernel.** `POST /v1/query` for `Linux`/`Kernel` at 6.19.10 answered an empty
  page with a `next_page_token` after 20 s, four times, then `{}`: 5 pages, 87 s, no hit, though CVE-2026-31431's record
  covers 6.19.0 to 6.19.12; the batch form took 35 s and also named nothing; the same at 6.19.0, 6.12.50, 5.10.100 and
  7.0.5 (2026-11-20). So the kernel is never a batch question (it has no canary there either): each record is read by
  its ID.
- **Debian's urgency** is `affected[].ecosystem_specific.urgency`. `cvefeeds.is_unimportant` reads it strictly; any other
  shape stays visible.
- **`affected` covers other releases.** One record lists every release, and even other packages (`nodejs` in an
  `openssl` record). Read only the entry for your ecosystem and name, spelled exactly: `Ubuntu:22.04:LTS` isn't
  `Ubuntu:Pro:22.04:LTS`. A `GIT` range's `fixed` is a commit, not a version. A range may hold several `fixed` events,
  and one package may have several `affected` entries, one per branch: 4 of the 6 multi-fix `urllib3` records read the
  older branch's fix when the last listed is taken. So `fix_of` names a version only when the package's ranges hold one
  `introduced` and then one `fixed`, one span ending in it (as in the Debian and Ubuntu records captured, one entry per
  release; no Alpine record is captured yet); otherwise only "a fix exists" may reach a push.
- **What a read may cost.** An answer over `BODY_MAX` (32 MiB; `cvefeeds.TooBig` for a `/v1/query` one, which costs that package alone: the tool reads
  its IDs one by one and says `ratings of <name>`) or past `ANSWER_S` (120 s, however slowly it trickles),
  and a run past `RUN_MAX` (320 MiB, all reads of one `Feeds`), are not answered. Sizes seen on 2026-11-06: the largest
  answer was a 1000-query batch of one query repeated, 19.4 MB; the largest to one real question 1.4 MB; KEV 1.8 MB,
  the tracker 0.9 MB; a run of both lists, the longest paged question and 50 of those details about 73 MB. Peak
  memory on Python 3.9, a hostile feed sending objects of one 18-byte ID each, measured under a cap: one page just under
  `BODY_MAX` peaks at 624 MiB, batch or detail; a feed that never ends is stopped by the budget at 1.8 GiB for
  `querybatch` pages (8 s) and 5.6 GiB for `/v1/query` pages (18 s), since detail records are kept whole. That is one
  shape, not the worst: objects of one-letter IDs, or records of empty `affected` entries, held 23 to 24 bytes per byte
  and reach about 7.3 to 7.7 GiB at the budget (extrapolated from runs at 128 and 256 MiB). `osv_detail` keeps only the
  records the batch named, once each, and lets go of each page before it reads the next (two held at once measured 1.2 to
  1.6 GiB against 0.65 to 0.8), so a flood of other records stays one page's peak (about 0.65 to 0.8 GiB); a feed
  made to carry the named IDs in bloated records is not bounded by anything but the budget. Real answers hold about 5
  bytes of memory per byte of JSON.
- **What a kept container's package database may cost.** Each record with a name of its own is a subject and a query, so
  a file well under `READ_LIMIT` (32 MiB) could hold millions: 2.3 million tiny apk records (29.6 MiB) took the run to
  6.3 GiB on Python 3.9, and 500,000 to 1.4 GiB (about 2.7 KiB a package; measured 2026-11-06, under a cap). A database over
  `hkinv.MAX_RECORDS` (100,000) reads as unread, as a database that can't be read does (`no package list: <name>` on the card):
  the parsers walk the text one block at a time and stop at the count. Measured on Python 3.9 through the real `cve`
  tool, against a local fake: 100,000 distinct records (1.2 MiB) peaked at 304 MiB in 2.1 s, and 100,001, 500,000 and 2.3 million
  (29.6 MiB) all read as unread at 53, 62 and 109 MiB. The limit is above any real host or image by a wide margin (the
  hosts of the fleet it was measured on have far fewer), and a database that the limit refuses comes from nothing
  an operator keeps.
- **Pitfall:** OSV compares by the distro's record, so ask with the source package and its full version. An upstream
  version against an upstream range misses every backport.

## The Arch Linux tracker

- **What we use:** `https://security.archlinux.org/issues/all.json`, one list of about 2400 groups (900 KB) with
  `name`, `packages`, `status`, `severity`, `affected`, `fixed` and `issues`. The host's own `vercmp` compares versions.
- **`fixed` null means no fix exists.** Under any status but `Unknown` and `Not affected`, every installed
  version is open, whatever `affected` says: that is only the version the group was filed against. Under `Unknown` it
  is *undecided*, not a hit (see below).
- **`Unknown` status means the tracker hasn't decided,** and such a group may even have a `fixed` (13 of 15; 4 are High
  and 4 hold KEV CVEs). A version below a real `fixed` is a hit whatever the status word, since `fixed` is the tracker's
  own answer. An `Unknown` group with no fix is *undecided*: `vercmp_open` hands back its name, for a card to count.
- **`Not affected` wins over everything else in the group,** a `fixed` value (78 groups) or a `Critical` severity
  included.
- **Stale open groups.** Many `Vulnerable` groups with no fix are long-standing, and name a version far behind what is
  installed. They are what the tracker says, so they count; don't read one as news.
- **Pitfall:** `severity` is `Unknown` on some groups with a real fix. A new `status` or `severity` word makes the whole
  list not answered, because a word we can't read must not pass as "not open".

## CISA KEV

- **What we use:** the known-exploited list's JSON (1.8 MB, 1768 entries): `cveID`, `vendorProject`, `product` and
  `dateAdded`. It is matched by exact CVE id, nothing else. Its `count` equals the list's length (checked on the
  capture), so a list that says otherwise is cut, and is not answered.
- **Its product may not be the package.** `vendorProject` and `product` are a vendor's names (`Apache Log4j2`, `Apple
  Multiple Products`), so never match them against a package name. They are for a person to read.
- **One selection by vendor and product: the Linux kernel.** A pacman host's running kernel is judged by the list's
  kernel entries (`cvefeeds.is_kernel_entry`): `vendorProject` `Linux` or `Android` and `product` `Kernel` or `Android
  Kernel`, spelled exactly. On 2026-11-28 that is 37 entries (`Linux | Kernel` 32, every `Linux` entry's product;
  `Android | Kernel` 3, upstream kernel bugs among them, CVE-2024-36971 with version ranges; `Android | Android Kernel`
  2). Not the kernel, though the product says "Kernel": `Arm | Mali GPU Kernel Driver` (2), `Microsoft | DirectX Graphics
  Kernel (DXGKRNL)` (2), `F5 | BIG-IP Traffic Management Microkernel` (1). Since the names could change, the selection
  has a canary (`cvefeeds.KERNEL_CANARY`): CVE-2026-31431 must be a kernel entry and its OSV record open at 6.19.11
  (its spans run 6.19.0 to 6.19.12), or the kernel's records are not answered. It costs no read of its own. A
  RHEL-family host's running kernel is judged by the same entries, through Red Hat's record of each (below), with a
  canary of its own per major release. On 2026-12-12 the selection is 38 entries: CVE-2026-52910 (`Linux | Kernel`,
  added 2026-12-09) joined.
- **Pitfall:** entries gain fields over time, so read only the keys above and ignore the rest.

## Ubuntu's CVE tracker

Facts in this section were measured on 2026-11-11.

- **What we use:** `GET https://ubuntu.com/security/cves/<CVE>.json`, one record per CVE, only for the few hits a run
  would push on an Ubuntu host. Only the CVE ID leaves, from the host's own address. We read `id`, and of each entry in
  `packages` its `name` (the source package) and, for the asked package, `statuses`, each `{release_codename, status,
  description, pocket, component}`; the other top-level keys (`priority`, `notes`, `notices`, `cvss3`, ...) are left
  alone. Most records are 5 to 13 KB; a kernel CVE's lists every kernel flavour (CVE-2024-1086:
  179 packages, 980 KB), well under `BODY_MAX`. Time to read one: 22 records of real hits, 14 under 2.5 s and the slowest
  26.7 s (a second ask of the four slowest took 0.5 to 3.6 s); 45 more cold records by public ID, median 0.8 s, p95
  3.4 s, max 4.6 s, none failed (67 reads, 2026-11-11). The slow tail looks like a large record on a cold cache (an
  inference from the timings, not measured), and the next try is fast. That is why `Feeds` keeps `timeout=30` (urllib's
  wait on one socket step; `ANSWER_S` is only checked between reads) with three
  tries: one 30 s try covered all 67.
- **Why not OSV's copy.** OSV's `UBUNTU-CVE-…` records list every release as affected (`introduced 0`, no fix) until
  Ubuntu triages, and lag its tracker: a release Ubuntu had ruled `not-affected` was still listed in OSV's record a
  day later.
- **Statuses:** `not-affected`, `DNE` (the package isn't in that release), `needs-triage`, `needed`, `pending`,
  `deferred`, `released`, `ignored` (Ubuntu's set); any other word is not answered. `upstream` is a pseudo-release
  beside the real codenames. One status per package and release in every record read; more than one that disagree is
  not answered.
- **A fix's version is in `description`** for `released` (`1:9.6p1-3ubuntu13.3`), in dpkg's form; for other statuses
  `description` is a note (`see notes`, `end of life`). A fix can name an ESM pocket (`esm-infra`, `+esm1`); the
  installed version decides either way. Compare with the host's own `dpkg --compare-versions`.
- **No record is a 404** whose body is `{"message": "CVE with id '…' does not exist"}`: an object with that one key is
  read as "Ubuntu has no record", never as clear. Any other 404 is not answered.
- **Pitfall:** a package Ubuntu never looked at has no entry at all, and a release older or newer than its list has none:
  both are "can't tell", so the hit stays. A record whose shape we don't know is that CVE's alone: it is not fetched
  again, and the run asks on.

## Red Hat's CVE records

Facts in this section were measured on 2026-12-12 and 2026-12-13, from this project's build server.

- **What we use:** `GET https://access.redhat.com/hydra/rest/securitydata/cve/<CVE>.json` (Red Hat's Security Data
  API), one record per CVE, for each of the known-exploited list's kernel entries, once a run, on a host whose
  os-release names `rhel` in `ID` or `ID_LIKE` and whose `VERSION_ID` is `<major>.<minor>` (two numbers). Rocky: `ID=rocky`,
  `ID_LIKE="rhel centos fedora"`, `VERSION_ID` `9.3` on `rockylinux:9` and `8.9` on `rockylinux:8`; Alma: `ID=almalinux`,
  the same `ID_LIKE`, `10.2` on `almalinux:10` (read in the distributions' own images, 2026-12-12). RHEL: `ID=rhel`,
  `ID_LIKE=fedora`, `VERSION_ID=<major>.<minor>` (from Red Hat's documentation: its KB,
  https://access.redhat.com/solutions/6973382, shows `9.0`). CentOS Stream (`VERSION_ID="9"`), AlmaLinux Kitten (`"10"`)
  and CentOS Linux 8 (`"8"`) have no minor release, and their kernels are numbered apart from RHEL's z-stream builds
  (`5.14.0-760.el9`), so RHEL's fixes say nothing true of them: they are not judged. This one rule replaces a test of
  `ID=centos`. On every rpm host Red Hat's records don't judge (no minor release, not RHEL-family such as Fedora, a
  major release with no canary) the running kernel is named in Not asked, so the card never reads as if it had been
  checked against the known-exploited list. Only the CVE ID leaves, from the host's own address; a public list's IDs. The API is current as far as a search
  showed on 2026-12-12: of Red Hat's security data, only the OVAL v1 files are deprecated. The 38 answers were 29 bytes (a
  404) to 75 KB, the smallest record 0.7 KB, 415 KB in all, 0.04 to 0.28 s each, and the whole reading took 4.5 s in a
  live run; `Feeds`' own timeout, tries, `BODY_MAX` and `RUN_MAX` hold them many times over. The reply is plain JSON at
  its own address: no redirect was seen, and a redirect is not followed (not answered).
- **What a record holds:** an object with `name` (the CVE), `threat_severity`, `public_date`, `affected_release` and
  `package_state` (both lists, each absent from some records: CVE-2013-6282's has neither), and keys we never read
  (`details`, `bugzilla`, `cvss3`, `mitigation`, `references`, `statement`, ...). An `affected_release` entry is a fix
  Red Hat shipped: `product_name`, `cpe`, `package` (a NEVR, `kernel-0:5.14.0-741.35.1.el9_9`; `kpatch-patch` has no
  version), `advisory`, `release_date`. A `package_state` entry is a package with no fix listed: `product_name`,
  `fix_state`, `package_name`, `cpe`. `cvefeeds.redhat_record` takes an object whose `name` is the CVE and whose two
  lists, where present, are lists; anything else is not answered. An entry of another shape costs that CVE alone
  (`redhat_kernel`: not judged, its why named).
- **No record is a 404 that holds one `message`.** `cvefeeds._redhat_absent` takes any 404 whose body is an object of
  the one key `message`, or a JSON string holding such an object, whatever its text, as "Red Hat has no record" (counted
  not judged, never clear); any other 404 is not answered. Both 404s actually read on 2026-12-12 were the JSON-string
  form, `"{\"message\":\"Not Found\"}"`: one for CVE-2020-0041 (an Android bug) and one for a CVE made up. The
  object form is the tolerant reading (Ubuntu's 404 is that shape); none was seen from Red Hat.
- **Which entries are read: the base product alone, for every host.** Package `kernel` exactly (the name before
  `-<epoch>:` in `affected_release`, `package_name` in `package_state`), under the base product `Red Hat Enterprise Linux
  <major>`: the stream Rocky and Alma follow, and the only one they ship (Red Hat's base stream is the newest minor
  release's, `el9_9` today). The records also list fixes under products named `Red Hat Enterprise Linux
  <major>.<minor> <program>` (`9.6 Extended Update Support`, `8.4 Advanced Mission Critical Update Support`, `8.4
  Extended Update Support Long-Life Add-On`, `8.8 Telecommunications Update Service`, `9.2 Update Services for SAP
  Solutions`, and others), each for its minor release's own stream (tag `el9_6`): they are never read. Why (the user's
  pick, 2026-12-13, "Main product only (Recommended)"): Rocky and Alma ship no extended-support stream, so reading them
  made a Rocky 9 host still running `5.14.0-687.60.1.el9_8` (9.9's kernel installed, not booted) read "fixed in
  5.14.0-687.75.1.el9_8", the 9.8 EUS build Rocky never ships, where the base product's `5.14.0-741.35.1.el9_9` is the
  build Rocky ships and the reboot brings; and with the base product still `Fix deferred` while an extended-support fix
  was out, such a host would have read "fixed in <that build>" where "no fix yet" is Red Hat's word. The price is the
  known limitation in docs/limitations.md: a real RHEL host on extended support may see a kernel flaw it already fixed
  shown as open until it runs the main release's build. States (`package_state`) were already
  read from the base product alone: no minor release's product has one. The same product name comes with several cpes
  (`cpe:/o:redhat:enterprise_linux:9`, `cpe:/a:redhat:enterprise_linux:9`, `...:9::nfv`, `...:9::realtime`), all with the
  same kernel version, so one fix is read once. `kernel-rt`, `kpatch-patch` and every other product (Red Hat
  Virtualization, `Red Hat Enterprise Linux for NVIDIA 26`) are never read. RHEL 10's base product carries each minor
  release's fixes (cpes `...:10.0`, `...:10.1`, `...:10.2`), and `10.0 Extended Update Support` its own, not read.
- **The rule: a host is judged by its own stream's fix.** A kernel's stream is its release's dist tag (`el9_7`, or `el8`
  with no minor release on RHEL 8), read by a strict pattern (`el<major>`, an optional `_<minor>`, one of the release's
  dot-separated parts: none, or more than one, make it none). Within one stream builds are linear, so the first fix
  build of it already has the fix and any later build of it is fixed. The base product lists several streams' fixes
  (CVE-2026-31431: `5.14.0-611.54.1.el9_7` and `5.14.0-687.5.3.el9_8`), so "below any listed fix" would show a host
  patched on its own older stream as open. In order: (1) fixes carrying the running kernel's own tag: open iff below the
  lowest of them; (2) else a state word of the base product that says the flaw stands: open, no fix for this stream, in
  that word; (3) else fixes of other streams: open iff below any of them, naming the newest (a newer stream has the fix
  and this one none listed; an older stream's fix is below any newer kernel anyway); (4) else `Not affected`: not open
  (beside a fix it is judged by the fix, rules 1 and 3); (5) else not judged. The finding names the fix that decided. A
  running release with no readable dist tag skips rule 1. The fixes are spelled as dnf spells them, epoch 0 left out; a
  `kernel` fix whose version isn't read (no version, no epoch, an epoch other than 0, or a version-release of another
  shape) makes that CVE not judged, so a `Not
  affected` beside it can't read clear. An open bug is never hidden while Red Hat lists a fix for each stream that needs
  one, or a word that says the flaw stands; a stream Red Hat lists nothing for, with no newer stream's fix above it, no
  word that says the flaw stands and no state word the rule doesn't know, reads not open. The inference behind that
  half of rule 3, stated plainly: Red Hat's base-product entry names the first build of RHEL <major> that carries the
  fix, and a later build of the product carries it too, so a kernel at or above every fix listed has it. Red Hat doesn't
  say so of a stream it lists no fix for.
- **`fix_state`'s words** (`cvefeeds.REDHAT_NOT_AFFECTED`, `REDHAT_STANDS`): `Not affected` is no hit; `Affected`,
  `Fix deferred` and `Under investigation` say the flaw stands with no fix, and the finding says "no fix yet" with Red
  Hat's word; `Will not fix` and `Out of support scope` rule a fix out, so it says "no fix", not "yet" (several words
  are all named, sorted). Seen in the 38 kernel records as read on 2026-12-12 (recounted 2026-12-13 from the whole records; the test fixture keeps
  only RHEL's entries): of
  package `kernel` alone, `Not affected` (67 entries of all products), `Affected` (2) and `Out of support scope` (0); of
  all packages, `Not affected` (108), `Affected` (6) and `Out of support scope` (2). `Fix deferred` was read on
  2026-12-10 for CVE-2026-52910's RHEL 9 (that record was not saved); by 2026-12-12 it listed the fix
  `5.14.0-741.35.1.el9_9`. Sources: Red Hat's CVE page FAQ (`Under investigation`, `Affected`, `Will not fix`, `Fix deferred`, each with its meaning, read on
  https://access.redhat.com/security/cve/CVE-2008-5702) and its Security Data Changelog
  (https://access.redhat.com/node/5554431: `Affected`, `Under investigation` and `Out of support scope` as the states
  of an unfixed CVE, 2021-10-13; `Will not fix` and `Fix deferred`, 2024-08-19 and 2024-09-12). The code's `Out of
  support scope` is the changelog's word and the records' own; Red Hat's security glossary
  (https://access.redhat.com/security/glossary) calls that idea `Out of Scope` ("affected but not eligible for a fix
  due to its life cycle stage") and defines `Not affected`. `Fixed` is a glossary word for what `affected_release`
  lists, never seen as a `fix_state`; `New` is documented nowhere we found. A word of any other kind is not a word
  that stands: beside a fix of the host's own stream at or below it, the entry reads not open (rule 1 first); with a
  fix above the host it is judged by that fix; with neither it is not judged.
- **A state beside a fix is no disagreement.** Red Hat can list a fix for one stream and `Affected` for the base
  product (RHEL 10 spans minor releases); each is read by the rule above: the fix settles a host on its own stream's tag,
  and the word one with none. None of the 38 did on 2026-12-12 for RHEL 9, 8 or 10.
- **What 2026-12-12's records say for RHEL 9:** of the 38 kernel entries, 16 list a `kernel` fix (CVE-2022-2586 to
  CVE-2026-53266), 10 say `Not affected`, 11 have no RHEL 9 entry at all (bugs from 2010 to 2019; we infer they were
  fixed before RHEL 9's 5.14 base: the records only show no RHEL 9 entry), and Red Hat has no record of one
  (CVE-2020-0041). For a Rocky 9 host at 5.14.0-741.33.1.el9_9 that reads one open (CVE-2026-52910, by its own stream's
  fix 5.14.0-741.35.1.el9_9), 15 not open (a fix of another stream at or below it), 10 not affected and 12
  not judged. A Rocky 9 host still on 5.14.0-687.60.1.el9_8 (9.9's kernel installed, not booted) reads one open,
  CVE-2026-52910, naming 5.14.0-741.35.1.el9_9 (rule 3: no el9_8 fix is read), 4 fixed by their own stream's fix, 11
  fixed by other streams' fixes at or below it, 10 not affected and 12 not judged. For RHEL 8: 21 fixes, 8 `Not
  affected`, 8 with no entry, 1 with no record. For RHEL 10: 8 with fixes, 3 `Not affected`, CVE-2026-52910 `Affected`,
  25 with no entry, 1 with no record (CVE-2020-0041, in both).
  All of it was recounted against the live list and Red Hat's live records on 2026-12-13 (the same 38 entries and the
  same answers).
- **The canaries** (`cvefeeds.REDHAT_CANARIES`, one per major release): CVE-2024-1086 must be a kernel entry on the list
  and its record must list, under the base product, the `kernel` fix `4.18.0-513.24.1.el8_9` for RHEL 8 and
  `5.14.0-427.13.1.el9_4` for RHEL 9, and CVE-2026-31431 the fix `6.12.0-211.7.3.el10_2` for RHEL 10; else Red Hat's
  kernel records are not answered. A major release with no canary (7) is not asked.
- **Why not VEX.** Red Hat's CSAF VEX file of one kernel CVE is about 2 MB (CVE-2026-52910's: 2,167,941 bytes, about
  2.2 MB), so about 80 MB a run for the 38, against 415 KB for the Security Data API's records, which say the same of a
  product.
- **Comparing versions: the host's own rpm.** `rpm --eval '%{lua: …}'` with rpm's embedded `rpm.vercmp`, on EL8 (rpm
  4.14.3), EL9 (4.16.1.3) and EL10 (4.19.1.1), each tried in the `rockylinux:8`, `rockylinux:9` and `almalinux:10`
  images. Pitfall: rpm 4.14 compares a whole `version-release` as one text, where 4.16 and later split it: `1.0-2`
  against `1.0.1-1` is newer on 4.14 and older on 4.16 and 4.19. So the version and the release are compared apart (the
  release only when the versions are equal), and all three then answer alike: every pair of
  `tests/fixtures/cve/rpm-vercmp.json` was asked of all three on 2026-12-13 (4,733 ordered pairs among the kernels the
  tests name and Red Hat's fixes, none answered apart), and the 143 the tests ask are kept.
  Each part is checked against rpm's own characters (`[A-Za-z0-9._+~^]`) before it goes into the command, so no quote,
  `%` or `}` from a record can reach rpm's Lua.
- **The running kernel's version-release** is rpm's own record of the package that owns
  `/lib/modules/<release>/vmlinuz`: `kernel-core` on EL8, EL9 and EL10 (checked in the three images' real packages),
  built from source RPM `kernel`, its `%{VERSION}-%{RELEASE}` the release less its `.x86_64`. A kernel built from
  another source RPM (ELRepo's `kernel-ml`) is no version of Red Hat's `kernel`: not asked.
- **Pitfall:** dnf's notices (below) list only what the distribution has already fixed and the host hasn't installed:
  a flaw with no fix, one Red Hat fixed and Rocky hasn't shipped yet, or a fix installed and not booted, shows only
  through these records. An open entry is a hit on the running kernel's package with source `kernel`, so its key is
  the one dnf's own notice gives the same CVE (`cve:kev/kernel:<ID>`): one finding from Red Hat's fix to the reboot.

## `dnf`

- **What we use:** `dnf -C -q updateinfo list --security` and `info`, on a host that has it. The format in
  `tests/fixtures/cve/dnf-*.txt` are cuts of real output. A list line's last word is the update,
  `name-[epoch:]version-release.machine`; its version-release is the fix, read only when a machine RHEL, Rocky or Fedora
  builds for ends it. dnf leaves out an epoch of 0 (the captured `kernel` lines), which `rpm -qa`'s `%{EPOCHNUM}`
  spells `0:`, so the installed version drops that `0:` to match.
- **Which repositories have notices.** A repository's cache folder is `/var/cache/dnf/<id>-<16 hex>/repodata`; with an
  `updateinfo` file there it can have notices, without one it can't (captured on a Rocky host: appstream, baseos, crb,
  docker-ce-stable and epel have one; extras, a VPN's and a monitoring agent's repositories, and the OpenH264 one don't).
  `dnf -C -q repoquery --installed --qf '%{name}\t%{from_repo}'` (dnf 4.14) prints a name and repository a line with a
  blank line after each; `@commandline` is a package installed from a file, and the install media's repository
  (`minimal`) has no cache folder at all. By dnf's API docs `from_repo` is an empty string when its history has no record
  (a package installed with `rpm -i`, or from before the history): the line is `name<TAB>`, read as no repository, not as
  a failed read **[from docs and source, not run on a real dnf]**. `rpm -qa` also lists `gpg-pubkey` once per signing key:
  keys, not packages. `pacman -Sl` prints `repo name version [installed]` (the marker is translated, so the tool reads any
  trailing bracket); installed packages are in `core` and `extra`, and `pacman -Qm` lists the foreign ones. A repository
  holding the package at another version than the installed one prints it too, as `[installed: <version>]` (pacman 7.0.0
  `print_installed`), so a package in two repositories appears twice; a plain `[installed]` is the one holding that very
  version. Cuts of both are in `tests/fixtures/cve/`.
- **Pitfall:** `-C` reads the cache only, so its answer is as old as the cache. A line the parser doesn't know is not
  answered, since dnf may be saying it couldn't look. The cache's age is the newest file in any
  `/var/cache/dnf/<repository>/repodata`, since dnf touches one there when a repository hasn't changed **[not verified
  on a real host]**.

## dockcheck (on the host; not shipped)

- **What it is:** [dockcheck](https://github.com/mag37/dockcheck), one bash script, `dockcheck.sh`, that checks each
  running compose container's image against its registry and can pull and recreate it. A site's own update run may use
  it; the core only reads with it, in `tools/container-updates`. Read whole at v0.8.4 (824 lines), 2026-11-30.
- **What we use:** `dockcheck.sh -n -C` (with `-e <names>` when the tool is given a `skip`), and its printed lists.
  Nothing else: no option that updates, no notification and no config.
- **How it decides.** For each running container (`docker ps`) with a compose working-folder label (others are listed
  `!<name> - not checked, no compose file` unless `-r`): `regctl image digest <the container's image reference>`; a
  digest among the local image's RepoDigests is current; otherwise `regctl image inspect --platform <the running
  image's os and architecture>` compares the layers' diff ids, and equal layers are current too (v0.8.4's fix for
  false updates); else it has an update. Each of those regctl calls runs under `timeout --foreground 10` (`-t`, "10 is
  default"; busybox's `timeout`, which has no `--foreground`, gets `timeout 10`; the `-d` option's own regctl call has
  none, and this tool never passes `-d`). Only the first, the digest, can give an error: its failure or stop makes
  `<name> - <what regctl printed>`, the words empty when it was stopped silently (the line then ends in ` - `). The
  layer check (`platform_current`, dockcheck.sh:515-522) gives none: any failure of it, a stop included, returns "not
  shown current", and the container is listed under the updates header though it may be current. One container at a time
  by default (`-x`).
- **Its output** (stdout, colour codes unless `-m`, a progress bar of `\r` pieces first; with `-e`, before the bar,
  `Excluding container(s) completely:` and the names given, a line each, then a blank line): after a blank line,
  `Containers on latest version:` and a name a line; `Containers with errors, won't get updated:`, a `<name> - <words>`
  line each, then `info: 'unauthorized' often means not found in a public registry.`; `Containers with updates
  available:` and a name a line; then `No updates installed.` under `-n`. With no update, `No updates available.`
  in place of the updates list. It exits 0 in all of these, errors included. Before the lists it asks GitHub for its
  own newest version (`curl -r 0-200` of the script on GitHub, every run) and prints `New version available! ...` or
  `ERROR: Failed to curl latest Dockcheck.sh release version.`; neither is about a container.
- **Quirks:**
  - `-n` sets "no updates" and "automatic" together. It still prunes images at the end with `AutoPrune` set, removes
    backup tags older than `BackupForDays` days, sends notifications with `Notify` set, and fetches and runs a newer
    copy of itself with `AutoSelfUpdate` set: each of them may be set in `dockcheck.config`, read from
    `$XDG_CONFIG_HOME` (or `~/.config`), its `dockcheck` folder or beside the script, before the command line. `-C`
    skips the config; the test is a regex `-C` anywhere in the arguments. The config can also change the output's shape
    (`OnlyShowUpdateable` drops `No updates available.`, `PrintReleaseURL` appends `  ->  <url>` to a name).
  - Every one of those settings is read from the environment too (`AutoPrune=${AutoPrune:-false}` and the others,
    dockcheck.sh:106-131): `-C` leaves only the config files unread, so a name exported to the tool would act the same.
    The tool gives dockcheck `PATH`, `HOME`, `DOCKER_*`, the proxy variables (`HTTPS_PROXY` and `NO_PROXY`, either
    case, which regctl and curl both read; `HTTP_PROXY`, which regctl reads in either case and curl in lower case only;
    `ALL_PROXY`, either case, which curl reads and regctl does not), `REGCTL_CONFIG` and `XDG_CONFIG_HOME` (where
    regctl reads its config file, the logins, `REGCTL_CONFIG` first, then `$XDG_CONFIG_HOME/regctl/config.json`, then
    `~/.regctl/config.json`; under `-C` dockcheck reads its own config there for nothing), and `SSL_CERT_FILE` and
    `SSL_CERT_DIR` (the certificates that regctl, a Go program, and curl trust): how the programs reach the docker
    daemon, a registry (regctl) and GitHub (curl, for dockcheck's version check), none of them a dockcheck setting.
    Every name is kept exactly, the proxy ones in either case; nothing else is.
  - Its dependencies: `regctl` by `command -v`, else a file of that name beside the script's real path; `jq` the same.
    A missing one is a prompt on stdin; with no stdin (as the tool runs it) the answer is no, and it exits 1 with
    `Dependency '<name>' missing, exiting.` on stdout.
  - Its own errors go to stdout, not stderr (`Your current user does not have permissions to the docker socket ...`,
    exit 1). An unknown option is bash's `getopts` message on stderr (`<its path>: illegal option -- Z`), then its
    help on stdout, exit 2.
  - `-e` names containers to skip (`Skip <name>`, counted nowhere in the lists), comma-separated; the core passes the
    names of its `skip` param, none by default.
- **Pitfalls:**
  - Its words are the contract. A newer dockcheck that changes a header, or the shape of a line under one, reads as
    "not read" (exit 3), never as "no updates": the lines a reworded header leaves outside any section are of a
    section's shape (a name, `<name> - <words>`, `info:`), and a line of that shape there is not read; update
    `parse_dockcheck` from its new `printf` lines and the tests' fixtures.
  - `-C` exists in v0.8.3 and v0.8.4 (both read); an older dockcheck without it prints its help, exits 2, and the tool
    says so.
  - The GitHub version check has no overall time limit of its own (`--connect-timeout 5`, three retries, no
    `--max-time`); the tool's budget bounds it.

## regctl (on the host; not shipped)

- **What it is:** [regclient](https://github.com/regclient/regclient)'s command line, `regctl`, a Go binary that talks
  to container registries without a container engine. dockcheck needs it; the core calls it once a container. Read
  what we use at v0.11.2 (`cmd/regctl/image.go` `runImageInspect`, `image.go` `ImageConfig`, `types/platform`
  `Parse`), 2026-11-30.
- **What we use:** `regctl image config --platform local --format <template> -- <reference>` (`config` is an alias of
  `image inspect`): the image's config, read from the registry. It GETs the manifest (and, for a list, the matching
  platform's manifest) and the config blob, never a layer. `--platform` defaults to `local` in `ImageConfig` anyway;
  `local` is regctl's own platform (`platform.Local()`, believed from its name to be Go's running OS and architecture;
  its body was not read), the one a plain `docker pull` on that host takes.
- **The template** is Go's, over regclient's OCI image config: `.Created`, `.Config.Labels`. `index` of a label not set
  gives "". Its `json` writes a newline after each value, so `[{{json .Created}},...]` comes back as JSON spread over
  lines, still one valid array.
- **Quirks:** an error is on stderr with exit 1 (`failed to get manifest ...: unauthorized`, `invalid reference "..."`);
  warnings may come before it on stderr, so the tool names the last line. It reads registry logins from docker's own
  `~/.docker/config.json` (or `DOCKER_CONFIG`'s) and its own config file, so it needs `HOME`: `REGCTL_CONFIG` names
  that file, else `$XDG_CONFIG_HOME/regctl/config.json` when `XDG_CONFIG_HOME` is set (not empty), else
  `~/.regctl/config.json` (tried at v0.11.2 in scratch folders with a different host in each file: the file named is
  the one read, in that order; regctl's `--help` names only the last two).
- **Pitfalls:**
  - Docker Hub counts a manifest GET as a pull against its rate limit, and a HEAD (dockcheck's digest check) not
    (Docker's documentation; not measured).
    So each container listed costs about one counted pull for the tool's read, and one for dockcheck's layer check. A
    limit reached reads as that container's `not read` line on the tool's own read; on dockcheck's layer check it
    gives no error line, and the container is listed as an update (see dockcheck, "How it decides").
  - An image whose platform the list lacks is `failed to find platform in manifest list` (`not read`).

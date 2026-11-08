# Known limitations

Each entry was approved by the maintainer, with the date and the choice they picked. Reviewers read this first and
don't raise these again.

### A fail push in flight when its problem clears gets no "Resolved"
- Kind: known limitation.
- What the operator sees: in rare timing, a `fail` push is being sent at the moment its finding clears. The phone
  gets the fail and no "Resolved" after it. The next digest lists it under "Cleared since the last digest".
- Why: a fail push is withdrawn when its finding clears, and "Resolved" follows only a fail that reached the phone.
  A push already being sent cannot be withdrawn. Closing that window means locking the send against the resolve,
  for a window of one send (at most about 10 s).
- Revisit when: this is seen in practice.
- Approved: 2026-11-01, the maintainer ticked "Resolved race in flight".

### A failing SATA SSD that goes to standby loses its fail
- Kind: known limitation.
- What the operator sees: a SATA SSD whose SMART health says FAILED, and which then goes to standby, is read with
  `smartctl -n standby` (so sleeping disks are never woken). It shows as standby, and its `fail [smart:…]` closes
  after two runs, with a "Resolved" push.
- Why: a standby disk gives no health answer, and treating standby as "incomplete" would stop every finding on that
  host from closing while the disk sleeps. None of the maintainer's watched SSDs sleep.
- Revisit when: an SSD on a watched host starts sleeping.
- Approved: 2026-11-01, the maintainer ticked "Sleeping SSD loses its fail".

### The fix button's code travels through ntfy
- Kind: known limitation.
- What the operator sees: anyone who can read the ntfy topic can copy a real fix button into a fake message. A tap
  on the fake still runs only the one fix housekeepd proposed for that case, once (a second tap, real or fake,
  fails), and only from a `page_devices` device. A code works until it is used, its case closes or 24 h pass. The
  same goes for the safe list's offer button ("Do this automatically next time"): a copied one can approve only the
  one offer housekeepd made, once, from a `page_devices` device. That offer is the rule the user's own fix just
  applied, and it works until it is used or 24 h pass. A prompt's push also carries the whole command, so anyone with
  the topic can read it, and a copied Allow can answer only that one open prompt, once, from a `page_devices` device.
  A CVE push says "known-exploited X on host Y" on the topic, so anyone who can read the topic learns it.
- Why: the button must carry the code to the phone, and pushes go through the ntfy topic. Closing this would need a
  private topic or an access token.
- Revisit when: pushes move to a private topic, or to an access token.
- Approved: 2026-11-03, "Accept as a limitation (Recommended)"; 2026-11-04, the user: "Reword to include offers
  (Recommended)"; 2026-11-04, "Command on the push (Recommended)"; 2026-11-05, "Accept, write it down (Recommended)".

### An Expected tap lives in housekeepd's database
- Kind: known limitation.
- What the operator sees: **Expected** on a security case (or `hk case <id> expected`) marks the item fine in
  housekeepd's own store. The site's `security/expected/<host>.txt` lists are not edited and stay the reviewed
  source; a reinstall keeps the taps. To keep an item for good in the reviewed list, add it there by hand.
- Why: a tap on the phone cannot make a reviewed change to the site's files, and the lists are what a review reads.
- Revisit when: housekeepd can propose edits to the lists.
- Approved: 2026-11-03, "Record both (Recommended)".

### `hk tell` works only on the hub
- Kind: known limitation.
- What the operator sees: `hk tell` (a note into housekeepd's inbox) works only on the host housekeepd runs on, as
  root. Agents on other hosts can't reach `hk`, so they can't leave notes.
- Why: the maintainer chose the hub only, for now.
- Revisit when: an agent on another host needs it: a per-host token, as event clients use.
- Approved: 2026-11-03, "Record both (Recommended)".

### A listener that names itself, or its script, like a known program and script doesn't push
- Kind: known limitation.
- What the operator sees: a process that names itself or its script like a known listener's on that port gets the
  known key, and no push comes. For example, `python3 /tmp/x/http.server` on 47123 gets
  `listen:tcp/47123:python3+http.server`, because only the script's basename is used.
- Why: the Security card tells listeners apart by what the host reports: the socket unit, the process name
  (`comm`) and, for an interpreter, the script or module from its command line. A process can set all of these
  itself, and checking the binary or the script's contents would mean hashing executables on every host on every
  run.
- Revisit when: a listener is seen disguising itself, or housekeepd starts checking listening processes'
  executables and full script paths.
- Approved: 2026-11-03, "Add the script for interpreters (Recommended)", whose option said "Nothing that renames
  itself on purpose can be caught, and that gets written down as a known limitation."

### A site `[params]` replaces the public tool's whole table
- Kind: known limitation.
- What the operator sees: a site `tool.toml` merges over the public one key by key, top-level keys only. One that
  sets any `[params]` key replaces the public tool's whole `[params]` table, so every param it leaves out is gone
  from that tool. To change one param, copy the whole table.
- Why: a shallow merge is one simple rule that is easy to predict. A deep merge would need rules for removing a
  param and for merging each param's fields.
- Revisit when: a site needs to change a single param of a public tool.
- Approved: 2026-11-03, "Accept it (Recommended)".

### Every turn in auto is guarded against planted text only by the model and the classifier
- Kind: known limitation.
- What the operator sees: with `turn_mode = "auto"` no turn takes a tap for a read or for most changes, a typed one or one
  nobody typed, the daily scout's included (since 2026-11-07). A turn that reads a planted log line has only the model's
  judgment and the classifier in the way, and a
  probe saw the classifier pass `curl … | sh`. A plain `ssh host systemctl restart x` takes no tap. `hk` commands that
  change something and the site's ask list still tap.
- Turns run as root, by the user's choice. Turns load the user's own Claude Code settings (probed 2026-11-06), so the
  user's rules against reading their key folder (a Read deny and the classifier's key-folder rule, added 2026-11-07)
  hold in housekeepd's turns too. Other secret files, and routes those rules don't name, stay open: what stands between
  such a secret and what a steered turn sends is the model, its instructions (text outsiders can write is data and may
  be an attack), the redaction hook on tool results, and housekeepd's own door on everything `hk` prints.
- Why: it is what the user's terminal sessions do, and the strict mode was no check at all: 116 of 117 prompts in half an
  hour were allowed, a deploy among them, because nobody reads them all. A wall around keys was weighed: running every
  turn as a dedicated unprivileged user is a real kernel boundary, but turns would lose root work (ssh, restarts,
  deploys). On one host a root process can't be walled off from root's files, so the old deny list of secret paths
  was a spelling filter that a glob passed, and it went.
- Revisit when: a turn is seen to follow planted text, or a key is seen in what a turn sent.
- Approved: 2026-11-04, "Accept, write it down (Recommended)", for typed turns; 2026-11-07, every turn: "ask for permission
  for everything literally is just more dangerous because absolutely no one is going to read every single one of them";
  2026-11-07, "Stay root": "Turns keep every root ability, including ssh, restarts and deploys. Keys stay readable,
  guarded only by the model, its instructions and the redaction hook; the deny rules for secrets go, since they never
  stopped a glob."

### The agent runs as root, and its rules narrow it without walling it in
- Kind: known limitation.
- What the operator sees: the permission patterns cover what Claude usually writes, not `sh -c`, an interpreter or
  `env -u HK_AGENT`. A determined agent could edit installed tools, read the token or any key on the host, or send forged
  page headers to the socket.
- Why: an unprivileged agent would lose `claude --resume` from the user's root terminal and most of its reach.
- Revisit when: an unprivileged agent would still be useful.
- Approved: 2026-11-04, "Accept, write it down (Recommended)".

### Turns taken in a terminal aren't on the page
- Kind: known limitation.
- What the operator sees: a turn run with `claude --resume` in a terminal is in Claude's session, so a later page turn
  sees it, but the case's timeline doesn't show it.
- Why: the page shows what housekeepd's runner saw. Reading the session file back would be a second source of truth.
- Revisit when: terminal turns need to show on the page.
- Approved: 2026-11-04, "Accept, write it down (Recommended)".

### Resuming in a terminal during a page turn gives the session two writers
- Kind: known limitation.
- What the operator sees: two processes write one session, and one branch may be missed on a later resume. The page
  shows when a turn is running.
- Why: housekeepd cannot stop a person resuming a session by hand.
- Revisit when: this is seen to lose an exchange.
- Approved: 2026-11-04, "Accept, write it down (Recommended)".

### A reply can be lost if a restart lands the moment a turn starts or ends around it
- Kind: known limitation.
- What the operator sees: their reply is on the case, and Claude never acts on it. Saying it again works. Otherwise a
  restart sends unconfirmed words again, so a reply can also reach Claude twice.
- Why: Claude Code never says which words it took, so housekeepd can't always tell in that moment. In randomized
  restart tests, none of 3153 words were lost.
- Revisit when: this happens in practice, or Claude Code confirms the messages it took.
- Approved: 2026-11-05, "Accept, write it down (Recommended)".

### A lost answer to Send, then Send again, sends the words twice
- Kind: known limitation.
- What the operator sees: on a bad network, the page doesn't hear the answer to a Send, and a second tap sends the same
  words again. From the home box that makes two cases. A double tap alone doesn't do this.
- Why: stopping it needs an id with each message and a memory of recent ones, for a rare case that's easy to see and close.
- Revisit when: it gets annoying in practice.
- Approved: 2026-11-05, "Accept, write it down (Recommended)".

### A triage tool's folded output keeps its colours and status rows
- Kind: known limitation.
- What the operator sees: inside a case's fold of a triage tool's output, or of a Resolve check's run, a planted line
  could draw a coloured span or a status row, such as a green row inside a failing case. It can never draw a button.
  Claude's conversation lines, and a capture's excerpt, are plain text.
- Why: those colours, charts and images are what makes tool output readable, and nothing there can be tapped.
- Revisit when: a planted row misleads someone.
- Approved: 2026-11-05, "Accept, write it down (Recommended)"; widened to a Resolve check's fold 2026-11-07, "Widen it
  (Recommended)".

### A hand-run script has no row of its own
- Kind: known limitation.
- What the operator sees: a script started by hand on the distro's own interpreter, with no unit, has no inventory row.
  A port it opens shows on the interpreter's package row, flagged `exposed:*` there. A hand-written unit does get a row.
- Why: a row would need an owner lookup per script, and would add rows for short-lived scripts.
- Revisit when: a real one goes unseen.
- Approved: 2026-11-06, "Accept, write it down (Recommended)".

### A skill starts with no tap
- Kind: known limitation.
- What the operator sees: the agent's Claude can load a skill without a prompt.
- Why: a skill adds instructions, and whatever it then does goes through the same rules and taps.
- Revisit when: a skill does something a rule didn't stop.
- Approved: 2026-11-06, "Leave it, write it down (Recommended)".

### What the CVE watch can't match
- Kind: known limitation.
- What the operator sees: the CVE card's "Not asked" line names what no feed answers for: packages from repositories
  the feeds don't cover (a hypervisor vendor's kernel and packages, Docker Engine, a VPN's own repository, a browser
  vendor's, snaps, third-party multimedia repositories), your own apps, a hand-installed Node, vendor toolkits under
  `/opt`, source builds not running at a 6-hourly sample, an application's own code in a container, language packages
  inside containers, a Go binary's dependencies (only its main module and standard library are asked), and the main
  module of a Go build with no version, whose own CVEs go unasked ("Go builds with no release"). A record with no rating is counted on the card ("frontd: 3 unrated"), never read as clear. No automatic match can push for
  these; only the scout's daily reading covers them.
- Why: no feed has most of them, and the known-exploited list has rarely named them. Language packages in images give
  many unreachable hits, and the only fix for them is a new image.
- Revisit when: a real miss on one of these that the scout's reading didn't catch.
- Approved: 2026-11-05, "Accept, write it down (Recommended)"; a Go build with no version, 2026-11-06, the same pick.

### A CVE push can be off target, stale or repeated per host
- Kind: known limitation.
- What the operator sees: a push can be about a CVE whose list entry names another product, though the package does
  run, one a vendor already patched without moving the version, or one whose record needs conditions this host doesn't
  meet. A program run by hand with no terminal (what an agent's shell starts, `setsid`, `nohup` after its session closes)
  counts as running, so it can push too. One CVE on three hosts is three pushes. One Expected tap per program and tier per
  host ends each.
- Why: telling whether a CVE truly reaches this use takes reading the code, and Ask Claude is one tap on the push.
  This trades a rare false push for not missing a real one.
- Revisit when: more than one false push a month. The first day had two, one of which the entry below stops.
- Approved: 2026-11-05, "Accept, write it down (Recommended)"; a record's conditions, 2026-11-06, the pick below, which
  said such pushes stay possible; a program with no terminal, 2026-11-06, "Accept, write it down (Recommended)".

### A known-exploited CVE in a program run from a terminal doesn't push
- Kind: known limitation.
- What the operator sees: a program started from a terminal that listens on no TCP or UDP port doesn't count as running,
  so a known-exploited CVE only it uses stays on the card under "no service runs it", with no push. A server left running
  in a terminal counts once it listens on one. One behind a Unix socket, or one that only calls out, doesn't. Nor does a
  browser started from a terminal, though the same browser from a menu should count (not tested).
- Why: the first day's pushes showed what the wider rule costs: an editor's language server loaded a listed library and
  the phone buzzed about a program that serves nothing.
- Revisit when: a real attack path through such a program.
- Approved: 2026-11-06, "Count services only (Recommended)"; browsers, 2026-11-06, and a Unix socket, 2026-11-07, each
  "Accept, write it down (Recommended)".

### A push spent on one program silences a later one on the same CVE
- Kind: deferred.
- What the operator sees: a CVE's item names the CVE and no program. Once it has pushed for one program and cleared, a
  real service on the same CVE comes back amber with no push.
- Why: the item's key was chosen so one CVE is one memory per host. Telling programs apart needs a change to the key and
  to how a group's item returns, which older items must survive.
- Revisit when: the next change to the CVE watch's items.

### The scout can't watch a video
- Kind: known limitation.
- What the operator sees: a suggestion can come from a video's title and description, or from what people wrote about
  it, never from what's said in it.
- Why: the fetched page has no transcript, and a transcript fetcher is a new part that its site keeps breaking. (Written
  of the scout's web reader; since 2026-11-07 the scout fetches with Claude Code's own WebFetch, which reads the page the
  same way.)
- Revisit when: the scout visibly misses what you see in videos.
- Approved: 2026-11-05, "Accept, write it down (Recommended)".

### The same idea can come back in other words
- Kind: known limitation.
- What the operator sees: the scout can't re-file a dismissed key without saying what changed, and it's given every
  dismissal, but it could raise the same idea under a new key. You dismiss it with "duplicate", and it reads that.
- Why: comparing meaning needs an embedding store, or a second model call that would only repeat what the scout does
  reading its list.
- Revisit when: you see it more than once a month.
- Approved: 2026-11-05, "Accept, write it down (Recommended)".

### What a steered scout can still send out
- Kind: known limitation.
- What the operator sees: nothing, unless someone plants text. The scout is now a turn like every other: it runs in
  `[agent] turn_mode` with Claude Code's own WebSearch and WebFetch, so planted text in a log, an event or a page could
  steer it to send what it read out in a search or an address, as it could any turn in `auto`. That is the entry
  "Every turn in auto is guarded against planted text only by the model and the classifier": the same exposure, the
  same guard. What keeps a secret out of what any turn sends is the source: the redaction of what a turn reads, and
  instructions that treat text outsiders can write as hostile (turns run as root and can read keys: see that entry).
- Why: the sealed web reader with its question caps (200 characters, 30 a run, no address, words of 24) prevented
  nothing: a key can leave in 20-character pieces in fewer than 30 questions, an address can be spelled out, and the caps
  are in the open code for anyone who can plant text to read. It cost a second Claude session for every lookup (about
  50 to 70K tokens of harness context, the user's figure), time, and what the scout could read.
- Revisit when: a turn is seen to follow planted text.
- Approved: 2026-11-05, "Accept, write it down (Recommended)", for the reader's caps; rewritten 2026-11-07, the user's
  pick "Built-in web for the scout (Recommended)": "The scout gets WebSearch and WebFetch like every other turn. The
  separate web reader and its four caps are removed, and the limitation is rewritten to match."

### Program names go to OSV
- Kind: known limitation.
- What the operator sees: the CVE watch sends package names and versions to OSV, and for the programs that aren't
  packages it sends a name too: a Go program's module path, and a local Rust crate's name. A module path can name a
  private code host.
- Why: that name is how those programs are matched to a record; without it they can't be asked about at all.
- Revisit when: OSV can be asked by hash.
- Approved: 2026-11-06, "Accept, write it down (Recommended)".

### A kept container's silent release closes its findings
- Kind: known limitation.
- What the operator sees: when the feed goes silent on the release a kept container runs, a finding on that container
  closes after two whole runs, with the control still answering. If the release comes back it shows amber, with no new
  push (`again=warn`). The same goes for a kept container whose package database is removed or over `MAX_RECORDS`: the
  card names the container under `Not asked: no package list`, the run exits 0, and an open known-exploited finding on it
  closes after two runs.
- Why: the tool holds no state, so it can't tell a dead release from one that stopped (docs/deps.md, Trade-off), or a
  database taken away from an image that never had one, and a distroless image would hold its host incomplete for good.
- Revisit when: the tool holds state, or a feed goes silent on a release we keep.
- Approved: 2026-11-06, "Accept, write it down (Recommended)"; widened the same day, "Accept, write it down (Recommended)".

### A look can push the same matter as a held filing
- Kind: known limitation.
- What the operator sees: when the morning's daily look finds by itself what the scout filed with `--security` earlier,
  held for digest time, two pushes come about half an hour apart with different titles, and two cases to close. The next
  day's look says `still open` and pushes nothing, so the worst case is one extra push per matter.
- Why: the titles differ, so stopping it needs a comparison of meaning, as in "The same idea can come back in other
  words". Showing the held case to the look would let it push early.
- Revisit when: it happens more than once a month.
- Approved: 2026-11-06, "Accept, write it down (Recommended)".

### A known item that goes and comes back stays silent
- Kind: known limitation.
- What the operator sees: a known-exploited CVE there at a host's first whole run is `known` and hidden. It goes, then a
  restore or a downgrade brings the same package back: `All good`, no amber, no push, and the card's count says it again.
  A `seen` item in the same place comes back amber.
- Why: dropping `known` after an absence has its own cost: a known-exploited item needs something running, so stopping a
  service for half a day would make it fire on its return.
- Revisit when: a real one is missed.
- Approved: 2026-11-06, "Accept, write it down (Recommended)".

### A word typed as a turn ends, then a crash in that moment, leaves no trace
- Kind: known limitation.
- What the operator sees: a word typed just as a turn ends, with a crash in that same moment, is gone: no reply, and no
  line saying it was lost. So is a word sent just as Claude Code hits the usage limit, if it crashes before its result.
  Saying it again works.
- Why: Claude Code doesn't confirm what it read, so housekeepd can't tell a word taken from one that wasn't. After a
  limit the retry resumes the session, so holding the word would repeat one it had read.
- Revisit when: the CLI acknowledges its input, or a word is seen lost at a limit.
- Approved: 2026-11-06, "Accept, write it down (Recommended)"; the limit, 2026-11-06, the same pick.

### A word after a crash can reach Claude twice
- Kind: known limitation.
- What the operator sees: Claude Code dies with no result after words were sent to it. The case says they go with the
  next message, and that message carries them behind a note to check what was done first. Claude may already have read
  them, so the same instruction can reach it twice, however long after.
- Why: Claude Code never says which words it took, so the choice is a possible repeat or a possible loss, and a repeat
  beats a loss. The note asks it to check before repeating anything that changes something.
- Revisit when: Claude Code confirms the messages it took.
- Approved: 2026-11-06, "Keep and resend, write it down (Recommended)".

### An agent turn can message your other live Claude sessions
- Kind: known limitation.
- What the operator sees: an agent turn can send a message to the user's other live Claude sessions with no tap, because
  that tool never asks. The receiving session treats it as information, not orders. A scout turn can't.
- Why: the maintainer wants turns to have `SendMessage` and `ListAgents`.
- Revisit when: a message is seen to mislead a session.
- Approved: 2026-11-06, "I want to explicitly allow this".

### `test_a_long_outage_pushes_once_and_spends_one_note_an_hour` fails now and then under load
- Kind: deferred.
- What the operator sees: nothing in the daemon. In the test run, on a loaded host, the test fails now and then at its
  `settle` (3 of 120 runs on this branch, 2 of 120 on the code before it, side by side), and passes when run again alone.
- Why: a test timing, not a daemon fault. Not verified: the first note's process may fail before `_pick_up` reaches the
  third note, so `_failing` is already true and the third never starts.
- Revisit when: the next change to the outage tests, or a gate fails on it twice in a row.

### A mount that turns read-only vanishes from the host card without a word
- Kind: deferred.
- What the operator sees: a writable mount that turns read-only (a full btrfs forcing itself read-only, ext4 with
  `errors=remount-ro`) or whose statvfs fails is left out of the host card, so the card's own fill finding for it
  resolves too, and nothing says "a writable mount went read-only". `disk-trend` keeps its own finding open: a
  filesystem that went silent at 80% or more makes its run incomplete until its samples leave the 6 h window.
- Why: reporting it needs remembered state in the host tool (which mounts it saw writable last run), and the tool keeps none.
- Revisit when: the next change to the host tool.

### A secret marked only by its section or parent, or not key-shaped under a plain name, is known only as its line
- Kind: known limitation.
- What the operator sees: in a file under `secret_paths`, a password whose only secret marker is its section or
  parent name (`[passwords]` then `forgejo = <pw>`; YAML `secrets:` then `  db: <pw>`; JSON `{"passwords": {"db":
  "<pw>"}}`), a value that doesn't look like a key under a plain name (`note = <a password with a symbol>`), or a
  base64 docker `auth` of 8 characters is redacted only where its whole line appears. The value alone, in a log or a
  push, is not.
- Why: the rule judges a value by its shape across all text and by the name right before it, never by parsing each
  format. Three review rounds of a format parser each found another format it read wrong (13 of 38 made-up log lines
  wiped); the format-free rule wipes 1 and misses these shapes. Tracking sections and YAML parents is the part that
  kept needing patches. Keep such a secret under a password, token or secret name, or one value per file.
- Revisit when: a real secret file needs a section or parent to mark its values.
- Approved: 2026-11-07, the maintainer picked "Known limitation (Recommended)".

### An alert can wait past its 180 s push behind a long triage
- Kind: deferred.
- What the operator sees: with every triage at `xhigh`, an alert queued behind a running review or daily look can reach
  its 180 s wait with no verdict. A capture or hog then goes to the digest (a later push verdict still pushes within
  30 min); an always-notify alert, rule, security case or urgent note pushes at 180 s without its why. A replay of 97
  real alerts estimated 0 misses on an idle server and 2 to 10 with it shared.
- Why: triage runs one case at a time, and a second worker on the same queue doesn't help (two looks at 07:30 take
  both); the fix is a second lane for cases with a push deadline, with a per-request timeout.
- Revisit when: the next version.

### A private key printed with a prefix on every line shows, unless its file is in `secret_paths`
- Kind: deferred.
- What the operator sees: a private key that is not in `secret_paths`, printed with something before every line (the
  journal's `short-iso` lines with their `unit[pid]:`, `> ` quoting, a Python repr of a list of lines) or with a
  colour code on every line (`git diff --color`, `bat`), shows in the page, `hk`, pushes and the triage model's
  input. A key whose file is in `secret_paths` is hidden in every shape, since its values are known.
- Why: the private-key rules take a block whose lines are body characters only. What breaks the block is the `[` `]`
  of `unit[pid]:`, a quote's `>` and a repr's `'` (not the timestamp: `T`, `-`, `:`, `+` and digits are body
  characters), and no other rule takes base64 lines alone. A colour code is one space to the rules only on the lines
  that hold one, one line at a time, so codes on every line still break the block.
- Revisit when: the next version: a rule for key body lines after a head across a repeated per-line prefix or
  colour code.

### A token cut where text is stored can stop matching
- Kind: deferred.
- What the operator sees: text cut when it is stored (a capture's excerpt, a fix's or resolve's output, a look's
  evidence) can split a token that only a pattern knows (not one from `secret_paths`), so its cut half no longer
  matches its rule and shows. Known values are safe: their cut pieces are redacted.
- Why: those call sites cut by bytes before the door, and the door sees only the cut text.
- Revisit when: the next version: one scrub cut helper that moves a cut back to the start of a hidden span it would
  split, used at those call sites.

### A notes draft pasted back after a reload can put values on the wrong lines
- Kind: deferred.
- What the operator sees: a save refused as stale, the draft copied out, the page reloaded, the draft pasted back and
  saved, when the reload shifted the numbering (a value added or removed above): each `[redacted N]` of the old draft
  takes the new view's value N, so a value can land on another line.
- Why: a marker names a number in a view, not the view; the reload made the pasted draft's `read` the new view, so
  the stale check can't see that the text came from the old one.
- Revisit when: the next version: markers that name their view (an API change), so such a paste is a 409.

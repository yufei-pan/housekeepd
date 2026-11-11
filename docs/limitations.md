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

### An alert can push without its why when its verdict takes over 180 s
- Kind: known limitation.
- What the operator sees: an alert push waits up to 180 s (`WAIT_S`) for the local model's why, then pushes without
  it. A capture or hog that reaches 180 s with no verdict goes to the digest instead, and a later push verdict still
  pushes within 30 min (`LATE_PUSH_S`); a rule, security alert, urgent note or always-notify alert pushes at 180 s
  without its why, which the case page shows once it lands.
- Why: a miss comes from a burst of alerts, or from an alert that arrives while a capture is mid-triage: rule,
  security and urgent cases already go first in the queue (`P_ALERT`, `P_URGENT`). A second triage lane doesn't help:
  the model server's throughput is fixed (two requests decode at about half speed each), so an alert run beside a
  look finishes about when it would have after waiting. At xhigh, a simulation of the 110 real alerts of 2026-11-03 to
  11-07 missed 0.2 to 0.9 per 110 on an idle server (verdicts p50 48 s, p99 132 s), and 11 to 25 with the server
  shared the whole time; sampled every 10 s for 6,465 samples (2026-11-07 18:44 to 11-08 14:33), the server was busy
  1.8% of the time and never held two requests at once.
- Revisit when: a security or rule push goes without its why more than once a month.
- Approved: 2026-11-08, the maintainer picked "Keep 180 s (Recommended)".

### No anchor: a private key with no BEGIN line, first line or END line
- Kind: known limitation.
- What the operator sees: a plain `diff` of two OpenSSH, PGP or passphrase-encrypted keys that are not in `secret_paths`
  shows the lines that differ (2,135 of 5,517 diff lines in the measurement). The same goes for a pasted middle of a
  key, or a PuTTY key with every header line removed. Keys in `secret_paths` are stored line by line, so they are hidden
  in every shape measured. (Revision 4.1's entry said so too, but base64 of a key file wrapped in a JSON string, as
  GitHub's contents API returns it, showed up to 55 of 130 key lines. Revision 5 hides it: claude-scrub's R90, §5.3.)
  A cut copy of a key that is not in `secret_paths` shows too (R86, R120: Haiku F9): base64 of a DER key with its first
  1 to 3 lines dropped showed 100%, and a cut OpenPGP export likewise, since the cut removes the start the rules read.
- Why: such text has nothing that marks it as a key. A rule taking any two long base64 lines would hide every
  certificate and base64 output.
- Revisit when: such a diff or paste of a real key shows.
- Approved: 2026-11-09, the maintainer picked "Accept as a known limitation (Recommended)".

### Key lines cut under 48 characters behind a prefix
- Kind: known limitation.
- What the operator sees: a key outside `secret_paths` whose lines are all cut narrow shows. Journal lines cut to 90 or
  80 columns (41 or 31 characters of key) show 2,319 and 2,565 of 2,763 key lines, and a `> ` quote cut at 40 shows
  1,659.
- Why: a floor of 40 joined unrelated journal lines into one hidden span of 36 KB.
- Revisit when: a tool or habit that cuts that narrow shows up.
- Approved: 2026-11-09, the maintainer picked "Accept as a known limitation (Recommended)".

### A key's journal lines with other services' records between them (Q-A)
- Kind: known limitation.
- What the operator sees: a key outside `secret_paths`, printed to the journal line by line while other services log
  in between, shows its lines when the journal is read back with enough records between them. Of 3,054 key lines (40
  keys of 4 types; the rule's revision 7): in journalctl's JSON form, with one or two records between key lines none
  shows, with four 21, with eight 854, with sixteen 3,014; in short-iso, four other lines between key lines (about 700
  characters) show 915 and eight show 3,013.
- Why: the gap between two key lines reaches 1,024 characters in plain journal lines and 12,288 in journalctl's JSON,
  verbose and export forms (to the next MESSAGE field). A longer reach makes a key with no END line take more of the
  journal after it (at 12,288 a mean of 694 characters and at most 10,971 in a busy host's journal; at 16,384, 763 and
  14,353) and costs more on worst-case text (a DER key start and a word on every line: 13 to 16 s/MB at 4,096, 47 to 51
  at 12,288). The old why ("a journal gap of 8,192 hid ordinary text in 14 of 25 chunks") did not reproduce on the built
  rule: 0 of 800 chunks at every reach to 32,768.
- Revisit when: a key is seen logged that way on a busy host.
- Approved: 2026-11-09, the maintainer picked "Accept as a known limitation (Recommended)". Its figures and why
  updated 2026-11-10, the maintainer picked "Update it (Recommended)".

### A `head -c` cut inside a later line of a key behind a prefix, glued to more output, shows the cut piece
- Kind: known limitation.
- What the operator sees: a private key outside `secret_paths` printed line by line behind a prefix (journal lines),
  cut by bytes inside a line after the first, with more output glued to the cut and more than 1 KB after it
  (`journalctl ... | head -c N; echo ---; ...`): the cut piece of that one line shows, up to 47 characters; every whole
  line is hidden. 56,313 of 56,661 cut points in the measurement. With no prefix, with a line break after the cut, or
  with under 1 KB after it, nothing shows. A key in `secret_paths`: its lines are known values, and a cut of one glued
  to output is the glued-cut entry below.
- Why: the piece stands behind the next line's prefix, and nothing marks where that prefix ends: a rule taking "the
  first base64 run somewhere in the next line" would hide a word in the line after every key that has no END line
  (reasoned, not measured). The key's last line is taken when the piece ends its line; that line end is the evidence,
  and a glued cut has none.
- Revisit when: such a cut of a real key is seen, or cutting journal output by bytes becomes a habit.
- Approved: 2026-11-10, the maintainer picked "Accept both (Recommended)".

### A short-format private key with no END line shows its line
- Kind: known limitation.
- What the operator sees: a private key outside `secret_paths` of a format whose first body line starts like none the
  rule knows (OpenSSH's, DER's, GnuPG's) and is under 64 characters, such as one 44-character line of 32 random bytes,
  shows that line when its END line is missing or the line itself is cut: 35,064 of 35,400 texts of a made-up key so
  (no END line, at the text's end or before 2 KB of text; the line cut 24 characters in). With its END line it is
  hidden.
- Why: with no END line and no known start, "a head and then a both-case word" is all there is, and a sentence naming
  a head looks the same. Taking it only at the text's end was built: it fails two of this repo's tests
  (test_the_view_passes_the_door_unchanged_under_every_rule, test_a_window_that_ends_before_the_text_is_not_its_end),
  which pin that the notes view hides the same text whatever is added after it.
- Revisit when: a key of such a format is used on a host we run; its first line's start, read from a real key of the
  format, then goes into the rule's FIRST. None was at hand (the review's example was from memory).
- Approved: 2026-11-10, the maintainer picked "Accept both (Recommended)".

### A double-spaced key block under 48 columns shows
- Kind: known limitation.
- What the operator sees: a private key outside `secret_paths` wrapped again at 40 columns and printed with a blank
  line between its lines: its `tail -n 10` shows in 3,400 of 4,600 texts (17 of 23 types, every line), and the whole
  block shows for the passphrase-encrypted traditional type (201 of 4,600, as is and with CRLF). Double-spaced at 64
  columns, or at 40 columns single-spaced, nothing shows.
- Why: no tool or habit that does both at once was found. The mirror's short last line stands directly above the END
  line, so a double-spaced tail has no first step, and after a `DEK-Info` line the doubled blank line is four line
  breaks, more than a plain line's two. Letting the short last line cross a blank line as a plain line does would
  close the tail; it was not built or measured.
- Revisit when: such a block is seen.
- Approved: 2026-11-10, the maintainer picked "Accept both (Recommended)".

### A `tail -c` cut glued to output on its own line shows the cut line
- Kind: known limitation.
- What the operator sees: `printf "sum: "; tail -c N key` of a private key outside `secret_paths`: the cut top line
  stands behind a word on its line and shows, up to 47 characters (11,155 of 20,100 cut points). Every whole line is
  hidden, and after a line end of any kind nothing shows. A key in `secret_paths`: at most 7 characters showed in the
  reviews' shapes (14 in one, probably public header); the glued-cut entry below covers the rest.
- Why: the mirror takes the line above a key's top line only when all of that line is base64. Taking "the base64 run
  that ends the line above" instead would hide the last word of the line above every key's tail ("... the last lines of
  the file"; reasoned, not measured).
- Revisit when: such a cut of a real key is seen.
- Approved: 2026-11-10, the maintainer picked "Accept both (Recommended)".

### Text between a long base64 run and a key's END line named after it is hidden
- Kind: known limitation.
- What the operator sees: text that holds a 48-character base64 run with both cases (a URL with a long path) and,
  within 1 KB after it, names a private key's END line in a sentence: everything from the run to the END line is
  hidden as a key, 112 to 123 characters in the measured plants (800 of 800). No key shows; text is lost.
- Why: of the tests measured that tell a mention from a key's end, two made a printed END line show a key's tail (one
  followed by a blank and a word, or by a tab and text). The narrowest, "an END line between two words on its line is
  a mention", showed no key in the rows measured and hid the plants in 0 and 2 of 400 chunks, but it is one more part
  in the mirror, a headless key whose END line stands between two words would show (not measured), and no test
  covers a mention in backticks or quotes.
- Revisit when: this hides text someone needed.
- Approved: 2026-11-10, the maintainer picked "Accept (Recommended)".

### A PKCS#7 certificate bundle in `secret_paths` is hidden wherever it shows
- Kind: known limitation.
- What the operator sees: a certificate bundle (`.p7b`, `.p7s`, PKCS#7) under `secret_paths` stays a known value,
  even when it holds only public certificates, so its body lines are hidden wherever they show (as before this
  version: over-hiding only).
- Why: a PKCS#7 (CMS) SignedData can carry signed content, which may be secret, and telling a contentless one apart
  needs a nested DER parse, in this copy and in claude-scrub's.
- Revisit when: a hidden bundle gets in the operator's way.
- Approved: 2026-11-10, the maintainer picked "Keep hiding (Recommended)".

### A `secret_paths` value cut by `head -c` or `tail -c` with more output glued on shows the cut piece
- Kind: deferred.
- What the operator sees (claude-scrub's S84): a key-shaped `secret_paths` value cut by `head -c N` or `tail -c N`,
  with more output glued straight on, shows the cut piece on every door (the page, `hk`, pushes, the triage model's
  input): with a made-up 40-character token in a file, `head -c 20 f; echo ---`, `head -c 20 f && echo ok` and
  `head -c 20 f; echo _end` show its first 20 characters, and `echo -n x; tail -c 20 f` its last 20; plain
  `head -c 20 f; echo` is hidden.
- Why: a cut piece counts only where the run of token characters ends (or starts) with it, and glued output continues
  the run. The rest of this entry (private keys under prefixes, cut, without a BEGIN line or in journalctl's JSON forms)
  was closed by the one private-key rule and its mirror and the rule's revision 7; what they leave of those keys is in
  the entries above: no anchor, lines cut under 48 behind a prefix, journal records between key lines, a `head -c` cut
  behind a prefix glued to output, a short format with no END line, a double-spaced block under 48 columns and a
  `tail -c` cut glued to output.
- Revisit when: not planned. The cut pieces' change that was to close it (every glued piece counting once it runs 8
  characters past the value's shared header) was dropped from this version by the maintainer on 2026-11-10; a known
  limitation's entry replaces this one.

### A whole-value base64 or hex copy of a known value shows
- Kind: deferred.
- What the operator sees: a known value encoded whole, as base64 or hex, shows where no other rule takes it: docker
  `config.json`'s `auths` (`"auth": "<base64 of user:password>"`), `kubectl get secret -o yaml`'s `data:` under a
  name that marks no secret, a hex dump. Each character's own encodings (`\uXXXX`, `%XX`, HTML entities, quote
  doubling) are matched, and so is a `curl -v` `Authorization: Basic` line (the bearer and basic rule).
- Why: real tools print these, so it is a leak to fix, not a limitation; matching them needs each known value's
  encoded forms, which the encoding table doesn't make.
- Revisit when: the next version: an encoded-variant matcher, base64 at its three alignments plus hex per known value,
  with the edge characters each alignment leaves dropped; in claude-scrub too.

### A known value written through a mix of character-level encodings can show
- Kind: deferred.
- What the operator sees: a stored value is hidden in each character-level encoding (backslashes, `\uXXXX`, `%XX`,
  HTML entities, doubled quotes) and in an escape whose backslash a URL or a page then encodes (`%5C%22`,
  `&#92;u0022`), but some other mixes of these layers show it, whole or in part: a raw backslash before an encoded
  character (`\&quot;`, `\&#34;`, `\\\&#34;`, `\&#39;`, `\%22`); a run of backslashes written part raw, part encoded
  (`Ab\%5CCd...`); HTML and then URL encoding (`&#92;` written `%26%2392%3B`); and a value led by such a character
  keeps its own escape's backslash outside the marker (the `%5C` of `%5C%22...`). So does a value holding a backslash
  and then an escape's letters right before its own backslash, that backslash encoded (`\x5c\` or `\134\134`
  stored, `%5Cx5c%5C` written): the guard that keeps a long run of a backslash's escapes linear reads the text there
  as one more escape. Likewise a value holding a character whose HTML reference ends in `92;` or `5c;` (`À` as
  `&#192;`, `Ŝ` as `&#x15c;`) right before those letters and its own backslash, written by an encoder that writes
  the character and the backslash as references and leaves the letters raw: the guard reads that reference's end
  as an escape's (R248).
- Why: the per-character pattern meets a new combination with each review round, and each alternative added to it
  costs compile time and needs its own check that a long run still costs linear time. Design note: decoded views of
  the URL, HTML and JSON layers with position maps, as this version's decode view does for base64 (P5): decode each
  layer once, match the known values in the decoded text, and map each hit back to the text as written. That also
  ends the backtracking of a stored value with 16 or more `"` in a row against runs of `\"`, exponential today (no
  real stored value has such a run, and a scan's deadline, P9, bounds it).
- Revisit when: the next redactors version, its first design item, in both repos together.

### A word-led key-shaped stored value hides that word
- Kind: known limitation.
- What the operator sees: a value in a `secret_paths` file that looks like a key and starts or ends with a word of 8
  or more characters (a password beginning `Password` or `nextcloud`, then random characters) hides that word wherever
  other text has it with no token character after it (a start) or before it (an end): `Password: hunter` reads
  `[redacted]: hunter`. The value itself is hidden either way.
- Why: a cut piece is the value's first or last 8 or more characters where the text's run of token characters ends,
  and a word-led value's first 8 are the word. Letter-only pieces needing 16 characters would end it, but then a cut
  could show up to 15 characters of about one random key in five.
- Revisit when: a real stored value's word is hidden somewhere it matters.
- Approved: 2026-11-08, the maintainer picked "Accept (Recommended)".

### A piece from the middle of a stored value shows
- Kind: known limitation.
- What the operator sees: a command that slices the middle of a `secret_paths` value shows that slice: `cut -c3-30`
  of a key file shows 28 characters, `fold -w 16` its middle rows, and a character-level word diff (`git diff
  --word-diff-regex=.`) of a rotated token shows most of it. A head or a tail of 8 or more characters is hidden.
- Why: a middle piece has neither of the value's ends, so no rule can tell it from other text; matching every
  substring of every value would hide ordinary text.
- Revisit when: a middle piece of a stored value shows in practice.
- Approved: 2026-11-08, the maintainer picked "Accept (Recommended)".

### A cut of a random stored token with no 12-character letter and digit run shows
- Kind: known limitation.
- What the operator sees: a random token stored in a `secret_paths` file with no vendor prefix a token rule knows,
  and no run of 12 letters and digits holding both (its `-`, `_`, `+` or `/` break the runs), has no cut pieces, so a
  byte or width cut of it shows the piece. By length, of random base64url tokens 18% have no pieces at 20 characters,
  10% at 24, 3% at 32, 1% at 40, about none from 64; of base62 3% at 20 (those with no digit); of hex none. The whole
  value is always hidden, and vendor tokens have pieces through their token rule.
- Why: the run rule is what keeps labels, model ids, paths and hostnames in a key file from having pieces; seven
  other key-shape tests were measured and none kept 99% of 20-character tokens on every alphabet without new false
  hides (the best, an 8-character run of any two classes, went from 9 to 69 files with false hides).
- Revisit when: a cut key piece ever shows in practice.
- Approved: 2026-11-08, the maintainer picked "Accept (Recommended)".

### A stored dotted or tilde label with a hash-like run hides text naming its start
- Kind: known limitation.
- What the operator sees: a value in a `secret_paths` file that is no secret but looks like a dotted key, with a dot
  or a tilde and a 12-character run of letters and digits holding both (a build label such as
  `myapp-release.2024.g3a9f8c2d1e7b`), has cut pieces, so a text naming its first or last 8 or more characters with no
  token character after them (`deploy myapp-release.2024 to staging`) reads `deploy [redacted] to staging`. Hosts,
  hosts before a path and letters-only file names are not affected: they hold a name's end, a dot and 1 to 18 letters
  at the end, before a trailing dot or before a `/`.
- Why: the dot and the tilde are key characters so that dotted keys no token rule knows (Discord, Vault, Doppler,
  kubeadm, Mapbox) keep their cut protection; telling a label from such a key by its shape would give some of them
  up.
- Revisit when: a real over-hide shows.
- Approved: 2026-11-08, the maintainer picked "Accept (Recommended)".

### A stored host under a long private suffix hides text naming its start
- Kind: known limitation.
- What the operator sees: a host stored in a `secret_paths` file whose last label is 19 or more letters (a private
  suffix such as `.internalcorporatenet`) and that holds a 12-character run of letters and digits holding both
  (`build7a3f9c2e1b4d.hq.internalcorporatenet`) has cut pieces, so a text naming its first 8 or more characters with no
  token character after them (`see build7a3f9c2e1b4d.hq for the logs`) reads `see [redacted] for the logs`. Hosts under
  a public suffix (every one is 18 letters or fewer) are not affected.
- Why: a name's end is a dot and 1 to 18 letters, 18 being the longest letters-only top-level domain, so that dotted
  tokens whose last part is longer letters (Discord's 27, Mapbox's and a JWE's 22) keep their cut protection; a longer
  bound would give that up for a suffix no public name has.
- Revisit when: a real over-hide shows.
- Approved: 2026-11-09, the maintainer picked "Accept (Recommended)".

### Progress output written with carriage returns alone is held until the run ends
- Kind: deferred.
- What the operator sees: a live run whose output rewrites one line with carriage returns and no line feed (a progress
  bar, `curl`'s meter, `pv`) shows nothing on the page or in `hk run` until the run ends or a line feed comes; then it
  shows as the stored copy reads. Nothing is hidden or shown wrongly, only late.
- Why: the stream sends at line feeds (web.py's `_LineDoor`), and a carriage return is no line end to it.
- Revisit when: the next version: release at a carriage return as at a line feed. Then `_LineDoor`'s invariant (no known
  value holds a line feed) must cover `\r` too, with its test, or `values_of` must split at `\r`: values can hold one
  (a CR-only key file, a quoted CR).

### Stored tokens with `%`, `:`, `$` or `@` and no token rule can show under a cut
- Kind: deferred.
- What the operator sees: a stored token holding a character outside the key shape (a URL-encoded token of a format no
  rule knows holds `%2B` and `%3D`) and no token rule of its own is hidden whole, and its key-shaped runs are values of
  their own with pieces, but a cut near a `%` can still show a short run.
- Why: pieces need the key shape or a token rule's whole match; those characters stay out of the shape because labels,
  paths and URLs hold them.
- Revisit when: the next version: a value with punctuation gets pieces when it holds a symbol and two of lower case,
  upper case and digit, in claude-scrub too.

### A token right after a URL-encoded delimiter is hidden only by the X and bearer rules
- Kind: deferred.
- What the operator sees: a token written right after a URL-encoded delimiter (`%3D`, `%20`, `%22`, `%26`, `%3A`...)
  shows when its rule refuses a start after a letter or digit, as an escape ends in one: in a query string
  (`?next=%2Fx%3Ftoken%3D<token>`) or a header written into a URL (`Authorization%3A%20token%20<token>`), Hugging
  Face, Stripe, xAI, Replicate, AWS key id and OpenAI `sk-` tokens show, and a Telegram bot token after `%20` (a
  made-up token of each). X's app bearer token is hidden after exactly eight delimiters, `%20`, `%22`, `%26`, `%27`,
  `%2C`, `%3A`, `%3D` and `%3F`, in either case; after an encoded line break or tab (`%0A`, `%0D`, `%09`) it shows
  unless it is stored. A `Bearer%20` or `Bearer+` value is hidden; tokens whose rule has no such edge (GitHub's,
  Google's `AIza`) and the same text unencoded are hidden too.
- Why: each rule's edge reads only the character before the match; only the X rule and the bearer rule read the
  escapes so far (claude-scrub's R221). The X rule leaves `%0A`, `%0D` and `%09` out: URL-encoded base64 wrapped in
  lines puts a line of zero bytes' `A`s right after `%0A`, which would read as an X token, so those need a boundary
  of their own (claude-scrub's R228).
- Revisit when: the next redactors version: every rule with an edge takes the same URL-encoded delimiters, with the
  X rule's base64 control.

### A watch frame that cuts cards can leave a few rows empty
- Kind: deferred.
- What the operator sees: in `hwstat -n`, when the cards are cut to fit the rows, the frame can end a few rows short of
  the terminal's height (6 empty rows of 59 in a made-up 80-column case of 7 cut boxes in one column), though the cut
  boxes could have shown a line more each. Each cut box still says how many lines it hides.
- Why: all the tall boxes are cut to one common height, which steps down by one line for every box above it, so the
  last step can free more rows than the frame needed (in one column, up to one fewer than the boxes cut). Handing the
  spare rows back, a line each to the tallest boxes, adds a second pass to `_fit_cap` for a few rows.
- Revisit when: the next change to the watch view's fit, or an operator sees it often.

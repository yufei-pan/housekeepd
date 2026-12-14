# Known limitations

A known limitation is here only after the maintainer approved it: its Approved line gives the date and the choice they
picked. A deferred entry is planned work, not a limitation: it has no Approved line, and says in its Revisit line which
change takes it. Reviewers read this first and don't raise these again.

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
  host from closing while the disk sleeps. No SSD on a watched host sleeps.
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

### Two unreachable moments in one finding pause the auto-fix
- Kind: known limitation.
- What the operator sees: an approved auto-fix whose host stops answering when its fix runs, at two sightings of the
  same open finding, pauses with one push: "the host stopped answering during the fix, twice". On a flapping link the
  fix may never have run at all. Tapping Resume makes it active again.
- Why: housekeepd can't tell a fix that cuts its own ssh session from a link that dropped, and a fix that cuts its
  session would otherwise be run again at every card run, all night. Counting the second time as a failed run is
  built that way on purpose. Checked in the code; not seen on the fleet yet.
- Revisit when: a flaky host pauses an entry more than once.
- Approved: 2026-11-14, "Accept, write it down (Recommended)".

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

### A new UDP port in the ephemeral range of a program already seen there doesn't push
- Kind: known limitation.
- What the operator sees: once a program's UDP ports in the host's ephemeral range are Expected
  (`listen:udp/ephemeral:<program>`), any other UDP port it opens in that range is quiet: no finding and no push. Before
  any tap, once that key has pushed (or the program was listening there at the host's first baseline), its later ports
  in the range bring the finding back amber on the card with no push, as any security item seen before. A process that
  names itself like that program (the entry above) gets the same, quiet or amber. A fixed UDP port inside the range
  that no list line names is keyed with the program's random ones: only a list line keeps such a port apart.
- Why: a program that asks the kernel for any free port gets a new number from that range on each start, so a key per
  port pushed on every start, and an Expected tap never settled it. Only the program stays the same. Names that hold
  ports for many services (no process, `systemd`, `docker-proxy`, `frps`, rootless podman's and Docker's port holders)
  keep a key per port.
- Revisit when: an expected program is seen opening a port in the range that it shouldn't, or housekeepd can tell a
  port the kernel picked from one the program chose.
- Approved: 2026-11-26, by accepting the suggestion that proposed this keying, whose risk part said: "once a program is
  expected, a new UDP port it opens in that range goes quiet. A program disguised as an expected one is already quiet
  today (an approved limitation), so this widens that a little: UDP only, inside the ephemeral range, and only for
  programs you've already approved." Built at the user's pick of 2026-12-12, "Build the general form" ("One finding and one
  tap per program that uses random ports, on any host"). Widened to the amber before a tap and to the unlisted fixed
  ports in the range: chief's decision, 2026-12-12, in the direction of the 2026-11-26 suggestion's own words ("A game
  session would then raise at most one case per program").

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
- What the operator sees: with `turn_mode = "auto"` no turn takes a tap for a read or for most changes, a typed one or
  one nobody typed, the daily scout's included (since 2026-11-07). A turn that reads a planted log line has only the
  model's judgment and the classifier in the way, and a probe saw the classifier pass `curl … | sh`. A plain `ssh host
  systemctl restart x` takes no tap, and since 2026-12-13 neither does an `hk` command that changes something: the
  classifier judges it (but for `hk settle`, which closes the turn's own note, and the scout's `hk suggest` and `hk
  hold`, which the server checks: Claude Code's allow rules run those), given housekeepd's own `autoMode` entry, which
  tells it to block these unless the user's message asked for them: approving, pausing, resuming or removing an
  auto-fix on the safe list; writing the host notes housekeepd trusts (`hk notes --set` or `--append`); marking a
  security item Expected; turning off or removing a tool (`hk tool disable|rm` and their synonyms); approving or
  rejecting a proposed tool, its own or another's; closing or stopping a case other than the turn's own; accepting a
  suggestion (`hk case <id> accept`); teaching triage from a case (`hk case <id> noise|quiet|should-push|missed|
  should-have-pushed`), which writes the host notes triage trusts; turning back on a tool the user turned off (`hk tool
  enable|on`); setting the turn's case number (`HK_CASE`) to another case's; unsetting or changing `HK_AGENT`; and
  running a reboot (`hk run reboot`), or any tool later marked person-only. A user's own
  `autoMode.allow` entry for such a run overrides it. Whether the server-side classifier applies that entry is not
  verified. It applies to the scout's nightly look too, which reads web pages with no words of the user's. A site's own
  ask rules still tap; a turn's run of the reboot tool is judged by the classifier like any other command, told to block
  it unless the user's message asked for it.
- Turns run as root, by the user's choice. Turns load the user's own Claude Code settings (probed 2026-11-06), so the
  user's rules against reading their key folder (a Read deny and the classifier's key-folder rule, added 2026-11-07)
  hold in housekeepd's turns too. Other secret files, and routes those rules don't name, stay open: what stands between
  such a secret and what a steered turn sends is the model, its instructions (text outsiders can write is data and may
  be an attack), the redaction hook on tool results, and housekeepd's own door on everything `hk` prints.
- Why: it is what the user's terminal sessions do, and the strict mode was no check at all: 99% of the prompts in half an
  hour were allowed, a deploy among them, because nobody reads them all. A wall around keys was weighed: running every
  turn as a dedicated unprivileged user is a real kernel boundary, but turns would lose root work (ssh, restarts,
  deploys). On one host a root process can't be walled off from root's files, so the old deny list of secret paths
  was a spelling filter that a glob passed, and it went.
- Revisit when: a turn is seen to follow planted text, or a key is seen in what a turn sent.
- Approved: 2026-11-04, "Accept, write it down (Recommended)", for typed turns; 2026-11-07, every turn: "ask for permission
  for everything literally is just more dangerous because absolutely no one is going to read every single one of them";
  2026-11-07, "Stay root": "Turns keep every root ability, including ssh, restarts and deploys. Keys stay readable,
  guarded only by the model, its instructions and the redaction hook; the deny rules for secrets go, since they never
  stopped a glob."; 2026-12-13, the user (through chief), for `hk` writes: "Accept (Recommended)", the option's text:
  "The limitation entry says the classifier judges hk writes; no taps."; and for a turn's reboot: "The classifier
  (Recommended)": "The classifier decides, told to stop a reboot your message did not ask for. Your Node Reboot rule
  then works for turns: a remote node with a pending security reboot reboots with no tap. You give up the certain
  tap: a turn nobody typed (the nightly scout, a case housekeepd opened) could reboot such a node at an hour chief
  would not pick." (The earlier approvals are of the earlier wording.) The three listed after closing a case
  (accepting a suggestion, teaching triage from a case, turning a tool back on) were added on 2026-12-13, after the final
  review, by the main session and not by the user: the question the user answered named none of them, and they sit
  inside the classes it approved (approving what was proposed; the notes housekeepd trusts; a tool the user turned off).

### The agent runs as root, and its rules narrow it without walling it in
- Kind: known limitation.
- What the operator sees: the permission patterns cover what Claude usually writes, not `sh -c`, an interpreter,
  `env -u HK_AGENT`, or an `hk` verb that is quoted or escaped (`hk "run" ...`, which a live check found also goes
  through in auto mode). A determined agent could edit installed tools, read the token or any key on the host, or send
  forged page headers to the socket. A turn that clears the whole environment (`env -i`, `sudo`), or posts with the CLI
  token it can read to any route that token reaches (`/api/run`, the answer to a prompt, the approval or rejection of a
  proposed tool), reaches housekeepd as if the user had typed it, beside the `env -u HK_AGENT` it already names. Of the
  walks that reach an off-limits path without naming it, `find /`, a star right after a root slash (`/*`, `/**`, `/*/x`)
  and a command that names the path's parent folder whole, or with a star glued to it or right after its slash, are
  refused as written (a quoted `"/srv"` or a `//srv` is not), and the refusals match words, so a command that only names
  the folder (a message such as `hk tell "the disks under /srv are fine"`) is refused too: the turn rewords it, and no
  prompt can allow it (the star forms assume that `\*` is a literal star in Claude Code's rule syntax, which is not yet
  probed; if it is not, they refuse nothing); one that names the root with a bare ` /` (`du /`, `grep -r x /`) is stopped by no rule of ours since
  2026-12-13, so the turn's mode decides: in auto mode it can wait for the classifier's review (Claude Code's
  permissions page, "Read-only commands": its read-only set runs without a prompt on paths in the working directories
  and, in auto mode, "can also wait for the classifier's review"; the page doesn't say when it doesn't; for default
  (Manual mode) it says most of these commands prompt on paths outside the working directories, and doesn't say which
  (`du` is in the set); neither is seen on a real walk); the agent's instructions tell the turn
  not to (a helper agent gets them only through its brief); such a walk may wake the disks behind an off-limits path,
  and probing sleeping disks has been seen to reset their disk controller, stalling the other disks on it for some
  seconds.
  A glob that is not a star at that place (`/dis*`, `/disk?/`), a glob that only expands to an off-limits path
  (`ls -d /srv/p*`) and `find` with an option before the `/` (`find -L /`) are no refusals either; an off-limits entry in the root itself has no parent folder to refuse.
- Why: an unprivileged agent would lose `claude --resume` from the user's root terminal and most of its reach.
- Revisit when: an unprivileged agent would still be useful.
- Approved: 2026-11-04, "Accept, write it down (Recommended)"; 2026-12-13, the user (through chief), of this text,
  told the stall: "Accept stands (Recommended)": "The three ask rules go; a du / or grep -r / by a turn is stopped only
  by the turn's notes, and may wake those disks with a possible short stall of the pool SSDs. In 30 days the rules
  caught 27 commands, none such a walk." (Their first "Accept (Recommended)" that day was on wording since withdrawn,
  so it is no approval of this text; the 2026-11-04 approval is of the earlier wording. The routes the CLI token
  reaches follow that 2026-11-04 approval, whose text says a turn could "read the token".) The sentence on a glob that
  only expands to an off-limits path (`ls -d /srv/p*`) was added on 2026-12-13, after "Accept stands", by the main
  session and not by the user: the question the user answered named none, and it sits inside the class it approved (a
  command no rule of ours stops, left to the mode and the notes).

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

### A reply can be lost if Claude Code is killed outright the moment it starts on it
- Kind: known limitation.
- What the operator sees: their reply is on the case, and Claude never acts on it. Saying it again works. It takes
  Claude Code being killed outright (SIGKILL, an out-of-memory kill, a power loss) in the fraction of a second between
  starting on the reply and saving it. A restart of housekeepd ends Claude Code with SIGTERM (and SIGKILL 2 s later if
  it is still running); in six checks of a SIGTERM to its process group none was lost: Claude Code had saved the reply,
  or housekeepd still held it and sent it again. A restart also sends again a reply Claude Code had taken into a running
  tool call, or had started on in the instant before its turn began, so such a reply can reach Claude twice. With a
  Claude Code that sends no `command_lifecycle` frames, housekeepd goes by where its turns start and end, as before: a
  reply typed as a turn ends (or as the usage limit is hit), with a restart or a crash in that moment, can also be lost,
  and after a crash in a turn every word still held goes behind the note.
- Why: Claude Code says which words it started, not when it saved them: a reply that begins its own turn reaches its
  transcript 95 to 384 ms after it starts (80 to 95 ms when it is folded into a turn under way). Holding a reply past
  the start of its turn would send it again at every restart that cuts the turn, though Claude did read it. A resend
  under the reply's own id, which Claude Code drops when it has it (seen once; not documented as far as we found), could
  close the window; holding the reply until its first model output could too, at the cost of a repeat at a restart in
  that second or two.
- Revisit when: this happens in practice, or Claude Code documents that it drops a message id it already has.
- Approved: 2026-11-05, "Accept, write it down (Recommended)". Narrowed 2026-11-17 (R31), chief's decision C82 (not the
  user's words; the user may reverse it): Q22's option A, "replace the entry with this narrower one".

### A lost answer to Send, then Send again, sends the words twice
- Kind: known limitation.
- What the operator sees: on a bad network, the page doesn't hear the answer to a Send, and a second tap sends the same
  words again. From the home box that makes two cases. A double tap alone doesn't do this.
- Why: stopping it needs an id with each message and a memory of recent ones, for a rare case that's easy to see and close.
- Revisit when: it gets annoying in practice.
- Approved: 2026-11-05, "Accept, write it down (Recommended)".

### A direction control in saved text acts inside the box that edits it
- Kind: known limitation.
- What the operator sees: every client writes a bidi control, a line or paragraph separator and a tag character out
  as a visible escape (such as `\u202e` written as text) wherever it draws outside text: the page, `hk`, `hk tui` and
  the push. A box on the page that holds saved text for the operator to edit shows it as stored: the host notes box, a
  tool form's default values, and a draft the page brings back into "Ask Claude" or a case's "Reply to Claude" after a
  reload. A direction control in such text, put into a host's notes by `hk notes --set` or `--append` (a Claude turn can
  run them) or by the operator's own paste, acts inside that box, so the words around it may read reordered there.
  `hk notes` and every other view show it as the escape.
- Why: an edit box must hold exactly what a save writes back. Escaping it there would rewrite the notes for good at
  the next save.
- Revisit when: such a character is seen in real notes. None was in 40 days: 0 of about 53,000 stored texts held one,
  counted 2026-12-13.
- Approved: 2026-12-13, chief's decision: "accept it (the core's docs/limitations.md and a README line)".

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
- Why: a skill adds instructions, and whatever it then does goes through the same rules as any other call.
- Revisit when: a skill does something a rule didn't stop.
- Approved: 2026-11-06, "Leave it, write it down (Recommended)".

### What the CVE watch can't match
- Kind: known limitation.
- What the operator sees: the "Not asked" section of the CVE card's detail names what no feed answers for, and the
  card's summary counts it (the packages in `Asked N of M`, the rest in `N more not asked`, but language packages inside
  containers and a Go binary's dependencies, which it only names): packages from repositories
  the feeds don't cover (a hypervisor vendor's kernel and packages, Docker Engine, a VPN's own repository, a browser
  vendor's, snaps, third-party multimedia repositories), your own apps, a hand-installed Node, vendor toolkits under
  `/opt`, source builds not running at a 6-hourly sample, an application's own code in a container, language packages
  inside containers, a Go binary's dependencies (only its main module and standard library are asked), and the main
  module of a Go build with no version, whose own CVEs go unasked ("Go builds with no release"). A record with no rating is counted on the card ("3 unrated") and named in its detail ("frontd: 3 unrated"), never read as clear. No automatic match can push for
  these; only the scout's daily reading covers them.
- Why: no feed has most of them, and the known-exploited list has rarely named them. Language packages in images give
  many unreachable hits, and the only fix for them is a new image.
- Revisit when: a real miss on one of these that the scout's reading didn't catch.
- Approved: 2026-11-05, "Accept, write it down (Recommended)"; a Go build with no version, 2026-11-06, the same pick.

### A CVE push can be off target, stale or repeated per host
- Kind: known limitation.
- What the operator sees: a push can be about a CVE whose list entry names another product, though the package does
  run, one a vendor already patched without moving the version, or one whose record needs conditions this host doesn't
  meet. On an Ubuntu host each hit that would push in a package of the host's own release (a kept container on that
  release shares it) is first asked of Ubuntu's own record; a container on another release, or any container on a host
  that isn't Ubuntu, is judged by the feeds alone. One Ubuntu says this release doesn't have (`not-affected`), or fixed
  at or below the installed version, doesn't push; an exposed one Ubuntu hasn't triaged yet (`needs-triage`) waits
  with no push until Ubuntu decides, counted on the card and named in its detail, while a known-exploited one still
  pushes. A fix above the installed version (`released`) pushes as before: the network push says a fix exists, the
  known-exploited push names the fixed version, and `--detail` gives the version.
  When ubuntu.com doesn't answer (after its tries), the hits it was to be asked about wait, as when OSV doesn't answer:
  they print nothing that run, the card says "Not answered: ubuntu.com did not answer" and its summary counts them as
  Ubuntu statuses not read, nothing pushes or closes, and
  the run is exit 3. A real new hit first seen during an outage waits for the next run that gets an answer (runs are 6
  hours apart), a known-exploited one too. When Ubuntu answered but its record doesn't settle the hit, or the hit can't be
  asked about at all, the hit pushes and the card's detail says why (its summary counts each as an Ubuntu status not
  read; a status that says the flaw stands is an answer, and isn't counted): Ubuntu has no record of the CVE, its record has a shape not
  read, Ubuntu has no such package in this release, its status says the flaw stands (`needed`, `pending`, `deferred` or
  `ignored`), dpkg couldn't compare the versions, the ID names no CVE (not sent to ubuntu.com), or the release's name
  isn't known (not sent either). A hit Debian
  rates `unimportant` (OSV's
  record carries Debian's urgency) doesn't push for being exposed; a known-exploited one still pushes, and the card
  says "Known exploited, Debian rates it unimportant". A
  program run by hand with no terminal (what an agent's shell starts, `setsid`, `nohup` after its session closes) counts
  as running, so it can push too. One CVE on three hosts is three pushes, and one CVE on N things to fix on a host (a
  host package, a program no package owns, a kept container) is N pushes, each its own case. One Expected tap per
  package, program or container and tier per host ends each.
- Why: telling whether a CVE truly reaches this use takes reading the code, and Ask Claude is one tap on the push.
  This trades a rare false push for not missing a real one. The distribution's own triage is what the feeds lag, so it
  is asked for the few hits that would push, not for every hit. One CVE on several things is a case each, so each case
  closes only when its own thing is fixed and a new thing with an old CVE pushes (the pick of 2026-11-14 below). The
  upgrade to these keys has one-time effects of its own: "Upgrading to per-thing CVE keys" below.
- Revisit when: more than one false push a month. The first day had two, one of which the entry below stops. By
  2026-11-11 the line was passed: several pushes in a week for CVEs the distribution had already ruled on or not yet
  triaged, which asking the distribution's own status stops, and others for a listed library on an image's disk that no
  process loaded, which "A known-exploited CVE in a container's library pushes only while it is live" stops. The count
  starts again on 2026-11-11.
- Approved: 2026-11-05, "Accept, write it down (Recommended)"; a record's conditions, 2026-11-06, the pick below, which
  said such pushes stay possible; a program with no terminal, 2026-11-06, "Accept, write it down (Recommended)".
  One CVE on N things is N pushes, 2026-11-14: asked how CVE cases should be cut, the user picked "Per thing to fix
  (Recommended)".
  Ubuntu's own status, 2026-11-11: asked "Cause: OSV lists a CVE Ubuntu hasn't evaluated as hitting every version, and
  lags Ubuntu's verdicts (…). Change the CVE watch?", the user picked "Ask Ubuntu's status (Recommended)": "For the few
  hits that would push, read ubuntu.com's CVE record. 'not-affected' clears the hit. 'needs-triage' stays on the card
  without a network-tier push until Ubuntu decides." Debian's `unimportant` on the known-exploited tier, 2026-11-11:
  asked "Should I change the cve tool in the housekeepd core so that tier honours 'unimportant' too, keeping it as a
  --detail line for the scout but with no finding or push?", picked "Yes, fix the tool (Recommended)"; superseded the
  same day: asked "The reviewer read Debian's definition: 'unimportant' also covers packages outside Debian's security
  support, which can be affected and never fixed, so a real exploited CVE could go quiet. (…) Keep it as you picked, or
  push them anyway?", picked "Push, with a note (Recommended)": "A known-exploited CVE still pushes even when Debian
  rates it unimportant. The card adds 'Debian rates it unimportant', so one Expected tap ends it." ubuntu.com silent,
  2026-11-11: asked "The CVE watch now asks ubuntu.com before a hit pushes. When ubuntu.com doesn't answer for a run, the
  branch pushes the hit 'as before'. The final review showed what that means: a hit Ubuntu was holding back
  ('needs-triage', which lasts months) or had cleared pushes once, on the first run ubuntu.com fails. So those false
  pushes come later instead of never. None would push today; it starts with the next new hit Ubuntu holds. I never asked
  you about this case: 'no answer pushes' was my call in the first brief. What should a hit do when ubuntu.com doesn't
  answer?", the user picked "Wait for the answer (Recommended)": "The hit prints nothing that run, the card says 'Not
  answered: ubuntu.com did not answer', and nothing pushes or closes: the same as when OSV doesn't answer. The cost: a
  real new hit first seen during an outage waits for the next run that gets an answer (runs are 6 hours apart), a
  known-exploited one too." That pick replaced our own call that a hit pushes when ubuntu.com is silent. (Ours: the list
  of other statuses that push and the reasons the card gives were not in any of the questions; they are how the picks
  were built.)

### Upgrading to per-thing CVE keys
- Kind: known limitation.
- What the operator sees: once, in the runs from the upgrade to each host's first whole CVE run (one 6-hour gap when
  the first run is whole):
  - a CVE that shows at the upgrade, in an open case or amber, under a key that changed shape (a container's, a
    program's, a package now named by its source, a network-tier package once named by its program) pushes once more:
    the old case closes as resolved with no push, and the renamed group opens a new case and pushes. A CVE in a group
    whose key is kept joins its open case with one more push;
  - a thing first printed in those runs takes its CVE's old known or expected state for good, so a new thing with an
    old CVE stays quiet then;
  - a CVE that doesn't print in those runs (Ubuntu holding it in triage, say, or a tapped network-tier CVE that is also
    known exploited and untapped while Ubuntu hasn't triaged it) loses its old state, and pushes once when it prints;
  - after an incomplete or cut-off first run, an Undo on a CVE Expected entry is redone by the next run (Undo on the
    old-form entry removes both);
  - the first run's card shows a tapped CVE as exposed without its "expected" count, with no push.

  Deploying with no CVE finding open, and not tapping Undo on a CVE Expected entry until each host's first whole CVE
  run, leaves only the CVEs held in triage.
- Why: each fix is permanent code for an event that happens once per install: matching old keys when a group is
  compared, copying old `seen` items with exceptions of their own, taking old taps into Ubuntu's triage hold.
- Revisit when: another change renames CVE keys, so the upgrade would happen again, or an operator loses a tap to it.
- Approved: 2026-11-14, asked how to handle the one-time effects of the new CVE keys at the deploy, the user picked
  "Accept, write it down (Recommended)".

### Two things of one name on a host share a CVE case
- Kind: known limitation.
- What the operator sees: a Docker container and a Podman container with the same name on one host, or two copies of a
  program no package owns at two paths (two `gh` binaries, say), are one thing to the CVE watch: their CVEs share one
  case, which closes only when neither has the CVE, and the second one gaining a CVE the first already has doesn't
  push. A package and a program of one name are two things.
- Why: the key carries the name the operator knows. The engine in a container's key and the path in a program's would
  split them, but a program reinstalled at another path would then push again as new, and both shapes are rare.
- Revisit when: an operator runs both container engines with one container name, or keeps two copies of a program at
  different versions.
- Approved: 2026-11-14, asked what should happen when two things with the same name on one host share one CVE case,
  the user picked "Accept, write it down (Recommended)".

### A container on another release is judged by the feeds alone
- Kind: known limitation.
- What the operator sees: a kept container on another release than the host's, or any container on a host that isn't
  Ubuntu, is judged by the feeds (OSV) alone: its distribution's own verdict isn't asked, so one of its CVEs can push
  even when that distribution says this release isn't affected or already fixed it. Containers on the host's own
  Ubuntu release are asked, as the host is. One Expected tap on the CVE ends it.
- Why: each image would need its own release asked (its codename read from the image) and, for Ubuntu's fixed
  version, a version compare on hosts without dpkg.
- Revisit when: a false push comes from a container's distribution package.
- Approved: 2026-11-11: asked "CVE watch: a container on another release, or on a host that isn't Ubuntu, is judged by
  the feeds alone. Its distro's own per-release verdict isn't asked, so its CVE can push even when that distro says
  not-affected. (…) Accept as a known limitation, or build it?", the user picked "Accept (Recommended)": "Written down as
  a known limitation. Revisit when a false push actually comes from a container's distro package."

### A CVE is matched by source package, not by the part that holds the flaw
- Kind: known limitation.
- What the operator sees: a kept container is flagged for a CVE when any binary package of the affected source is live
  in it (one of its processes runs, maps or holds open a file of it, or a file of it is setuid or setgid; or always,
  when its processes can't be read), and on a host any running part of that source counts as running it. A container that runs only the `ssh` client from Alpine's `openssh` is flagged
  for a known-exploited flaw in `sshd`. One Expected tap on the CVE ends it.
- Why: the feeds (OSV, Debian, Alpine) name the source package and the version that fixes it, not which of its binary
  packages holds the flaw, so nothing automatic can tell the parts apart.
- Revisit when: the feeds name binary packages.
- Approved: 2026-11-11: asked "[A] container was flagged because the watch matches by source package. Its image has
  openssh-keygen and openssh-client from Alpine's 'openssh' source, so it counts, even though the flaw is in sshd. The
  feeds don't say which binary package holds a flaw, so I see no clean fix. Should I write this down (…) as a known
  limitation (revisit if the feeds ever name binary packages)?", the user picked "Yes, record it (Recommended)".

### An open tunnel finding closes when the tunnel's targets stop being readable
- Kind: known limitation.
- What the operator sees: when a tunnel program's targets stop being readable (a config or an include the reader
  doesn't fully read, or can't read at all, or the program started with no config, with more than the one config flag
  (`-c <file>`, `-c=<file>`, `--config <file>` or `--config=<file>`) or moved into a container), the Security card
  raises one `tunnel:unknown:<program>` finding, the CVE watch counts every listener on the host as exposed through the
  tunnel for as long as the state lasts (each high-rated remote CVE in a loopback-only program there pushes as exposed),
  and both cards' runs stay whole, as does the inventory's (it says "Exposure not known: <program>" and flags every
  listener on the host as exposed through the tunnel, as the CVE watch counts them). A config the reader doesn't fully
  read is any file frp would not read as the TOML it parses, or whose parsed tree frp 0.72.0's own steps don't fully
  give: a store, YAML, JSON or INI (a `[common]` line anywhere in a main config, a TOML string included), a template, a
  key from a newer frp, one name written in two spellings (in two cases, or with the long s), an empty main config,
  `proxies` that is not a list of tables, a service with a plugin and no plugin `localAddr`, a port that is no TOML
  integer (`22.0`) or an address that is neither a name nor an address (a number, or text with a space in it), and an
  `includes` pattern with `[` or `\` in it. The finding's why names the shape ("a name in two spellings"), never a line
  of the file. A file read whole that names no service publishes nothing, and that is known (a visitors-only frpc). A
  harmless config the reader doesn't take costs one push until the reader learns it. A `tunnel:<address>/<port>` finding
  still open when that starts, one not yet tapped Expected or put on the list, closes about 10 minutes (two runs) later,
  saying it cleared, while frp may still be publishing it.
  When the config reads again it comes back amber, with no push. A publication first made during the state pushes then.
  Expected taps and list lines are untouched: they are stored, not findings. The tunnel-programs list
  (`_lib/tunnel-programs.txt`) missing or unreadable is a cause too: no program is looked at, so the Security card
  raises one `tunnel:no-list` finding (it pushes, once) in place of any `tunnel:unknown:<program>` one, the CVE watch
  counts every listener as exposed through a tunnel, as above, the inventory prints its no-list line (not "Exposure not
  known") and flags every listener the same way, and a `tunnel:<address>/<port>` finding still open closes after two
  runs, as above.
- Why: the engine's only "not answered" is the whole run (exit 3), which closes nothing but also takes no baseline,
  so a state that lasts would have held every finding on the card, and a new host's first baseline, for as long as it
  lasted. One finding for the state and whole runs keep every other answer working.
- Revisit when: the engine gets a per-key "not answered" for another reason, or a per-finding "couldn't look" (for the
  closing findings, the missing list's too).
- Approved: 2026-11-11: asked "If you pick 'One finding, whole runs': a tunnel finding that is still open (a new
  publication you haven't tapped yet) when the tunnel's config stops reading closes about 10 minutes later as cleared.
  When the config reads again it comes back amber, without a push. It needs both rare things at once. (…) Revisit if the
  engine gets a per-key 'not answered' for another reason. Accept as a known limitation?", the user picked "Accept
  (Recommended)", beside "One finding, whole runs (Recommended)" for the state itself. The causes were widened the same
  day by the user's pick "Only what it fully reads (Recommended)" for how the watch decides what a tunnel publishes: a
  config counts as read only if every line is a form the reader knows (plain frp TOML, one key per line, frp 0.72.0's own
  top-level names); anything else is "targets not known", one push that says why, and the CVE watch counts every listener
  on that host as exposed until the config reads cleanly again. It is the "Treat as published" direction again. The
  causes narrowed the same evening with the user's pick "A real TOML parser (Recommended)": a wrapped list, a quoted key
  or an inline table is now read as frp reads it, and "one key a line" went. With "Every listener exposed
  (Recommended)" the inventory's rows say what the CVE watch counts while the state lasts. An earlier pick the same day,
  "Accept (Recommended)" for a gap of the exit-3 design on a new host, was given on a question that understated that
  design; the design it was about is gone, so it is not written here.
  Added 2026-11-12, the missing tunnel-programs list among the causes ("Accept both (Recommended)"): asked "housekeepd
  tunnel cards: the reviews found two states where the Security card closes an open tunnel finding (a publication you
  haven't tapped Expected yet) about 10 minutes later, while frp may still be publishing it. (a) The tunnel-programs
  list goes missing: your T1 pick made that 'targets not known', the state whose closing you approved on 11-11 for an
  unreadable config. The CVE watch still counts every listener as exposed then. (b) An include file is removed without
  restarting frpc: your T3 pick accepted 'no config-changed line', but the question didn't say its findings close. Both
  are warn findings, so closing sends no push. Keeping them open needs a per-finding 'couldn't look' in the engine,
  which doesn't exist: its only one is a whole incomplete run, which also blocks a new host's first baseline. What
  should happen?", where that option read "Written as known limitations with today's date: (a) added to the 11-11
  entry's causes, (b) added to the T3 entry. Revisit when the engine gets a per-finding 'couldn't look'.".

### A different program on a published port doesn't push by its tunnel key
- Kind: known limitation.
- What the operator sees: a service behind an approved tunnel target is replaced by another program on the same
  loopback port. What doesn't push is the Security card's tunnel finding: it is keyed by its address and port, not by
  what listens there, so the new program raises no new one (the words of the finding change if it is still open). What
  still pushes: a socket bound beyond loopback, by its own `listen:` key; and on the CVE watch the other program counts as
  exposed through the tunnel (`exposed:tunnel/<port>`), so its high-rated remote CVEs push as `cve:net` as for any exposed
  program. A container's port shows as `docker-proxy` whatever runs behind it either way.
- Why: putting the program in the key brings back the matching of targets to listeners, and with it a published target
  that shows nowhere when no listener matches (a service not running, one on another machine).
- Revisit when: a program change behind a published port goes unnoticed and mattered.
- Approved: 2026-11-11, "Accept (Recommended)": asked "With one finding per published address and port, the finding no
  longer names the program in its key. If another program later listens on an approved published loopback port, nothing
  pushes for that (a port bound beyond loopback still pushes by its own key, and container ports show as docker-proxy
  either way). Fixing it would bring back the matching that hides services with no listener. Revisit if a program change
  behind a published port ever goes unnoticed and mattered. Accept as a known limitation?", beside "Each named service
  (Recommended)" for what the card reviews. Words corrected 2026-11-11 after review: the CVE watch still pushes; only the
  Security card's tunnel key stays quiet.

### A service switched off in a frp config still counts as published
- Kind: known limitation.
- What the operator sees: frp skips a service marked `enabled = false`, or one left out of a `start` list. The reader
  doesn't read those two keys, so such a service shows on the Security card as published (a `tunnel:<address>/<port>`
  finding to tap), and the CVE watch counts whatever listens on that port as exposed through the tunnel. It fails toward a
  push, and so did the tool before this change. No config seen so far uses either key.
- Why: reading `enabled` is a few lines, but `start` means matching each service's name against a list, and the reader
  keeps no names (those files hold tokens).
- Revisit when: one of your configs uses `enabled` or `start`.
- Approved: 2026-11-11, "Accept (Recommended)": asked "CVE stack: frp skips a service marked `enabled = false`, or one
  left out of a `start` list. The watch doesn't read those two keys, so it shows such a service as published: a finding
  to tap, and the CVE watch counts whatever listens on that port as exposed. It fails toward a push, and master does the
  same today. None of the (…) services on the fleet uses either key. Reading `start` means matching each service's name
  against a list. I'd revisit if one of your configs uses `enabled` or `start`. Accept as a known limitation?", beside
  "Read enabled = false now" as the other option.

### A tunnel target written as a host name is never resolved
- Kind: known limitation.
- What the operator sees: frp resolves a target's host name through /etc/hosts or DNS; the watch resolves neither.
  `localhost` counts as 127.0.0.1 and ::1. On a host whose /etc/hosts gives `localhost` only 127.0.0.1, another program
  that listens only on `[::1]` (or on `[::]` alone) on that port counts as exposed through the tunnel though frp can't
  reach it, so a high-rated remote CVE in it pushes: toward a push. A hosts file that maps `localhost` elsewhere
  (127.0.1.1, a tailnet address) is missed: frp reaches the listener there and the CVE watch doesn't count it for the
  tunnel (measured with the host's LAN address, where the listener is exposed on the LAN anyway; by the rule a tailnet
  address is missed the same way, and there it matters). Any other name counts every listener on its port on that host,
  the same way. A target written as an address is not affected.
- Why: placing a name means reading /etc/hosts the way frp's resolver does, on every host (a file read and a second
  parser of outside text on every run), and a DNS name can't be placed without asking DNS. Name targets were never asked
  for.
- Revisit when: a config names a target by host name.
- Approved: 2026-11-12, "Accept (Recommended)": asked "CVE stack (only if you pick 'One rule on addresses'): a tunnel
  target written as a name is never resolved. localhost counts as 127.0.0.1 and ::1. On [a host], whose /etc/hosts gives
  localhost only 127.0.0.1, another program listening only on [::1] on that port counts as exposed (toward a push). A
  hosts file mapping localhost elsewhere (127.0.1.1, a tailnet address) is missed. Any other name counts every listener
  on its port. None of your (…) targets is a name. Accept as a known limitation? I'd revisit when a config names a target
  by host name.", beside "One rule on addresses (Recommended)" for the match itself. The host's name in the question is
  left out here: the public core names no host.

### The tunnel match doesn't read whether a frp service is tcp or udp
- Kind: known limitation.
- What the operator sees: frp keeps a tcp service and a udp one apart (measured with real tunnels: a tcp service never
  reaches a udp listener, nor the reverse). The watch doesn't read a service's `type`, so a tcp service on a port also
  counts a udp listener on that port at the same address as exposed through the tunnel, and a udp service counts a tcp
  one: the CVE watch counts that program as exposed (`exposed:tunnel`, so a high-rated remote CVE in it pushes), the
  inventory flags it, and the Security card's words name it as listening at the target. It errs toward a push, and so did
  the tool before this change.
- Why: fixing it means reading each service's `type` and carrying it through three tools and the tests, for a mix (two
  different programs on one port's tcp and udp, behind a tunnel) that no watched host has so far.
- Revisit when: a host has two different programs on one port's tcp and udp behind a tunnel.
- Approved: 2026-11-12, "Accept (Recommended)": asked "CVE stack: the watch doesn't read whether a frp service is tcp or
  udp. A tcp service on a port also counts a udp listener on that port at the same address as exposed through the tunnel,
  and the reverse; frp never crosses them (measured with real tunnels). It errs toward a push and was so before this
  branch. On your (…) hosts no port on loopback or the tailnet has different programs on its tcp and udp. Fixing it means
  reading each service's type and carrying it through three tools. Accept as a known limitation? I'd revisit when a host
  has two different programs on one port's tcp and udp behind a tunnel."

### An Ubuntu host that never reaches ubuntu.com keeps its CVE runs incomplete
- Kind: known limitation.
- What the operator sees: while an Ubuntu host has a hit to ask ubuntu.com about and can reach the other feeds but never
  ubuntu.com (an egress rule that leaves it out), every CVE run there says "Not answered: ubuntu.com did not answer".
  Nothing closes there, the metrics stop, and a brand-new host takes no baseline, so it pushes nothing. No host is in this
  state.
- Why: the tool holds no state, so it can't tell an outage from a block; the same already holds for OSV, the
  known-exploited list and the Debian tracker.
- Revisit when: a host is in that state for more than a day, or the engine learns to say a tool has been incomplete for
  long.
- Approved: 2026-11-11, "Accept (Recommended)": asked "If an Ubuntu host can reach the other feeds but never ubuntu.com (an
  egress rule that leaves it out), then while that host has a hit to ask about, every CVE run there is incomplete: the
  card says why each run, nothing closes, and a brand-new host takes no baseline and pushes nothing. The same is already
  true for OSV, the known-exploited list and the Debian tracker. No host is in this state. Revisit if one is for more than
  a day. Accept as a known limitation?", beside "Wait for the answer (Recommended)" for the silent case itself.

### After a hot reload of a tunnel's config, the card still says it changed since the tunnel started
- Kind: known limitation.
- What the operator sees: the cards read frp's config files, not what frpc runs. When a file a tunnel program's config
  reading took in changed after the program started, the Security and inventory cards and the CVE card's detail say
  "Tunnel config changed since the tunnel started, so what runs may differ (a restart clears this line, a reload
  doesn't)" (no finding, no push; the CVE card's summary counts it). frp can also reload a config without a restart, through its admin API (`frpc reload`, which a unit's
  `ExecReload` may run, so `systemctl reload` is such a reload); after one the line stays until frpc next restarts,
  though what runs then matches the file.
- Why: only frp's admin API knows what runs, and using it means holding a login that can stop frpc and rewrite its
  config. The start time from /proc is the cheap sign, and it can't see a reload.
- Revisit when: an operator is bothered by the line staying after a reload (not after a permission change or a touch: the
  next entry), or frp gets a way to read what it runs without a login that can change it.
- Approved: 2026-11-11, "Say so on the card (Recommended)": asked "The watch reads frp's config files, not what frpc is
  running. (…) Only frp's admin API knows what runs. What should the watch do?", where that option read "When a config
  file is newer than its frpc, the card says the config changed since the tunnel started and what runs may differ. No
  push. Built as its own small change after this merge. Its flaw: after a hot reload through frp's API the line stays
  until the next restart (the frpc logs on [the host] show no reload since 2026-11-08)." The host's name is left out
  here: the public core names no host. The card's words "(a restart clears this line, a reload doesn't)" came with the
  user's pick of 2026-11-12 below ("ctime, touch shows (Recommended)").

### A chmod, chown, touch or new hard link of a tunnel's config shows the "changed" line
- Kind: known limitation.
- What the operator sees: a tunnel program's config file, or an included one, had its change time (ctime) moved after
  the program started with no change to what it holds: a `chmod`, `chown`, `setfacl`, `touch`, a new hard link, or a
  symlink on the way to it re-pointed at identical content (a link has a ctime of its own, and it counts). The Security
  and inventory cards and the CVE card's detail say "Tunnel config changed since the tunnel started, so what runs may
  differ (a restart clears this line, a reload doesn't)" (no finding, no push; the CVE card's summary counts it), until
  the program next restarts.
- Why: the line compares the file's ctime with the program's start. ctime is the one time that also catches a config
  restored with `cp -p` or `rsync -t` (they set the mtime back, and nothing sets the ctime back); mtime would miss those,
  and can't tell a chmod from such a restore. Telling a change of content needs the bytes frp read when it started, and
  nothing keeps them.
- Revisit when: an operator is bothered by the line after a permission change or a touch, or what frp read at its start
  is kept.
- Approved: 2026-11-12, "ctime, touch shows (Recommended)": asked "housekeepd, tunnel cards, the 'config changed since
  the tunnel started' line you picked: it compares a config file's change time with when frpc started. It uses the
  file's ctime, which also moves on chmod, chown, touch or a new hard link with no content change; mtime would avoid
  those but miss a config restored with 'cp -p' or 'rsync -t' (they set mtime back). Either way the line is words only,
  no push. Also new: (…) frpc units reload with 'frpc reload', and 'systemctl reload' is exactly the hot reload the
  line can't see, so the card will say a restart (not a reload) clears it. Which time?", where that option read "Keep
  ctime: a cp -p or rsync -t restore is caught; a chmod or touch with no change shows the line until the next restart.
  Written as a known limitation with your words and today's date." The host's name and the site's counts are left out
  here (…): the public core names no host.

### An include file removed after a tunnel started gives no "changed" line
- Kind: known limitation.
- What the operator sees: a tunnel program's config names include files (`includes`), one is deleted after the program
  started, and the program isn't restarted. frp keeps publishing the services that file held, the Security card stops
  showing their targets, and no "Tunnel config changed since the tunnel started" line appears. Editing an included
  file, or adding one the pattern now takes, is seen. A `tunnel:<address>/<port>` finding for one of those services,
  still open (not yet tapped Expected or put on the list), closes about 10 minutes (two runs) later, saying it cleared,
  while frp may still be publishing it (a warn: no push). The CVE watch drops the same services from what a tunnel
  exposes, so a high-rated remote CVE in one stops counting as exposed: its open `cve:net` finding closes 6 to 12 hours
  later, silently (the CVE watch runs every 6 hours and a finding closes at its second missing run; a `cve:net` finding
  is a warning, so no push, and Resolved follows only a pushed failure), while the service stays reachable until the
  program restarts, when it is really gone. The inventory's rows drop their `exposed:tunnel/<port>` flag for those
  services at its next run (also every 6 hours).
- Why: the line is read off the files the reading took in, and a removed file isn't read, so it has no time to compare.
  The includes folder's own time would show a removal, but it moves whenever an entry in the folder is created, removed
  or renamed: measured, most of its lines were false (the pattern takes a few of the folder's many files), so it was
  taken out. Keeping the findings open needs a per-finding "couldn't look" in the engine, whose only one is a
  whole incomplete run.
- Revisit when: a removal without a restart ever matters, or the engine gets a per-finding "couldn't look" (for the
  closing findings).
- Approved: 2026-11-12, "Accept (Recommended)": asked "housekeepd, tunnel cards: an include file deleted from frpc's
  config folder after frpc started gives no 'config changed' line, while frp keeps publishing the services it held. (…)
  Watching the folder's own time would catch it, but measured on [the host] it made (…) false lines (…), so it was
  taken out. Accept the miss as a known limitation? I'd revisit if a removal without a restart ever matters.",
  where that option read "Written in docs/limitations.md with your words and today's date, and a README line." The
  host's name and its counts are left out here (…): the public core names no host.
  Added 2026-11-12, what the removal does to the open findings ("Accept both (Recommended)"): asked "housekeepd tunnel
  cards: the reviews found two states where the Security card closes an open tunnel finding (a publication you haven't
  tapped Expected yet) about 10 minutes later, while frp may still be publishing it. (a) The tunnel-programs list goes
  missing: your T1 pick made that 'targets not known', the state whose closing you approved on 11-11 for an unreadable
  config. The CVE watch still counts every listener as exposed then. (b) An include file is removed without restarting
  frpc: your T3 pick accepted 'no config-changed line', but the question didn't say its findings close. Both are warn
  findings, so closing sends no push. Keeping them open needs a per-finding 'couldn't look' in the engine, which doesn't
  exist: its only one is a whole incomplete run, which also blocks a new host's first baseline. What should happen?",
  where that option read "Written as known limitations with today's date: (a) added to the 11-11 entry's causes, (b)
  added to the T3 entry. Revisit when the engine gets a per-finding 'couldn't look'.".
  Added 2026-11-12, the CVE side ("Accept it too (Recommended)"): asked "housekeepd tunnel cards, the CVE side of your
  'Accept both' case (b), which my question left out: when an include file is deleted but frpc isn't restarted, frp
  keeps publishing that include's services, yet the CVE watch also stops counting them as reachable through the tunnel.
  So a high-rated remote CVE in such a service stops counting as exposed: its open cve:net finding closes about 10
  minutes later (a Resolved push if it had pushed), while the service is still reachable until frpc restarts. After the
  restart the service is really gone, so the window is from the delete to the restart. Case (a), the missing list,
  doesn't have this problem: there every listener counts. What should happen?", where that option read "Written into the
  same known limitation with today's date. The window only lasts until frpc restarts, and someone removing an include
  usually restarts it. Revisit with the per-finding 'couldn't look'.".
  Added 2026-11-12, the facts of the line above corrected ("Stands (Recommended)"): asked "housekeepd tunnel cards: a
  correction to the facts in my last tunnel question (your T5 'Accept it too'). I said a removed include's open cve:net
  finding closes about 10 minutes later with a Resolved push if it had pushed. Checked in the code, that's wrong on both
  counts. The CVE watch runs every 6 hours and a finding closes at its second missing run, so it closes 6 to 12 hours
  after the include is deleted. cve:net findings are warnings, so the close is silent: Resolved only follows a pushed
  failure. The inventory's rows also drop their 'exposed through the tunnel' flag at its next run (also every 6 hours),
  which my question didn't mention. Either way the service is still reachable until frpc restarts, and if frpc restarts
  first nothing closes wrongly. Does your pick stand with these facts?", where that option read "Written into the same
  known limitation with these facts (6 to 12 hours, a silent close, the inventory flag too), today's date and both
  questions quoted. Revisit with the per-finding 'couldn't look'.".

### A sandbox, an unasked container or a chroot tree is judged by nothing for the CVE watch
- Kind: known limitation.
- What the operator sees: three shapes.
  - A process in a root and a mount namespace of its own that no kept container claims, that is in no throwaway
    container and is not chrooted into a folder of the host's own tree (below): a sandbox built with bwrap (a game
    launcher's runtime container and the games in it, a Flatpak app, a coding agent's command sandbox), a snap app, a
    container of an engine the watch doesn't ask (LXC, systemd-nspawn, containerd alone), a unit with `RootDirectory=`
    or `RootImage=`. It is judged by nothing: a known-exploited CVE in a host package only it loads stays in the card's
    detail under "Known exploited, no service runs it", with no push (unless that package counts as live another way: a
    setuid or setgid file, scripts or architecture-independent files, or a file list not read whole), a package database
    in its root is never read, and an exposed listener of it in the host's network namespace is named under "Exposure
    not known"; one in a network namespace of its own (an LXC or nspawn container with its own address) is not seen at
    all. (A throwaway container is left out by design.)
  - A program a kept container runs in a sandbox of its own under that container (off the container's root) is not
    one of the container's processes: a known-exploited CVE in a package of the container's own that only it loads
    stays in the card's detail under "Known exploited, no service runs it" (naming the container's package), with no
    push, as "A known-exploited CVE in a container's library pushes only while it is live" says. On a container's host network
    an exposed listener of the child reads "Exposure not known"; on a bridge the child's listener isn't read at all:
    the container's ways in (its published ports, tunnel targets and a VPN interface in its network) count as exposure
    of its own programs that listen where a way in leads, never of the child. Where the child's is the only listener a
    way in leads to on the network of a container that a published port, a tunnel or a VPN reaches, the container reads
    "Exposure not known"; beside another listener found where a way in leads, nothing says so.
  - A program chrooted into a folder of the host's tree that holds a system of its own (a debootstrap-style tree)
    counts as the host's: its programs are named under "Not asked" by path (a Go binary is asked by its build
    info), but the tree's own package database and libraries are never judged.

  A process in the host's mount namespace is the host's whatever its root: a packaged browser's sandboxed children,
  a chroot whose folder is gone. A process chrooted into a folder of the host's own tree is the host's in any mount
  namespace while that folder stands (a daemon that chroots itself, as avahi does): its root link names the folder
  and the folder has its root's device and inode; once the folder is gone, in a mount namespace of its own, nothing
  judges it. A root that its mount namespace was switched to (a container's, a `RootDirectory=` unit's, a bwrap
  sandbox's with a root of its own: `pivot_root`, or a mount moved onto `/`) reads `/` here and is not that.
- Why: measured 2026-11-14 on a fleet of seven hosts and about 870 processes: 25 processes of the first shape, all
  one desktop's game launcher and a game, which alone held files of three host packages (graphics libraries any
  desktop program loads); none in a container of an unknown engine, a `RootDirectory=` unit, a container's own
  sandbox or a chroot tree. The sandboxes' roots hold other files at the host's paths, so judging them takes a
  second test of what runs, by device and inode through the kernel's per-mapping links, beside the path test; the
  other two shapes would each be built for no process.
- Revisit when: a host runs a service in such a root (an LXC or nspawn container, whose listeners are not seen at all
  when it has an address of its own, a `RootDirectory=` or `RootImage=` unit, a chroot tree, a sandbox inside a kept
  container), or a known-exploited CVE in a package only such a process had loaded is missed.
- Approved: 2026-11-14. Asked "housekeepd CVE watch: with the small rule (or none), these stay judged by nothing: a
  process in a sandbox with its own mount namespace (Steam's bwrap, Flatpak, a coding agent's sandbox), a container
  of an engine the watch doesn't ask, and a systemd RootDirectory/RootImage unit. A known-exploited CVE only one of
  them loads stays on the card with no push, and its listener reads 'Exposure not known'. Today that is 25
  processes on one desktop and 3 packages; none of the other shapes exist anywhere. Revisit when a host runs a
  service in such a root, or such a CVE is missed. Accept it?", the user picked "Accept, write it down
  (Recommended)". Asked "A program inside a kept container that runs in its own sandbox under that container is
  judged by nothing, so a known-exploited CVE in a package only it loads, from the container's own packages, is
  missed. None runs on the fleet today. What should happen?", the user picked "Add it to the limitation
  (Recommended)". Asked "since the cve-groups change, a program chrooted into a folder of the host's own tree (a
  debootstrap-style tree) counts as the host's. Its programs show under 'Not asked' by path, but the tree's own
  package database and libraries are never judged, and no limitation says so. None is on the fleet today. What
  should happen?", the user picked "Add it to the limitation (Recommended)". Asked 2026-11-14 "the limitation says a
  process the watch can't judge shows its listeners under 'Exposure not known'; true only when it shares the host's
  network; an LXC or nspawn container with its own address is not seen at all; no fleet host has one.", the user
  picked "Add it to the limitation (Recommended)": "Correct the entry and its README line: a listener in a network
  namespace of its own (an LXC or nspawn container with its own address) is not seen at all. Revisit when a fleet
  host first runs such a container." The entry's VPN words (a VPN interface in a container's network among its ways in):
  the user's answer of 2026-12-05, "count it as exposed.", on the option "count every listener beyond loopback in a
  container whose network has a VPN interface (tun or wg) as exposed, named `vpn` (a few lines; a false label wherever
  no port is forwarded)." OpenVPN's in-tree `ovpn` device and an interface whose kind can't be read counting as a VPN,
  and the tailnet's `tailscale0` left out by its name: chief's decision, 2026-12-05 (not the user's words; the user
  may reverse it).

### A program reached only through a listener doesn't count as exposed
- Kind: known limitation.
- What the operator sees: the CVE watch counts a program as exposed only where something outside reaches the place it
  listens itself, or may (through a tunnel whose targets aren't known, or a VPN interface in its container's network),
  on the host and in a container alike. A program that a listener hands requests to without listening itself, such as an
  app server behind a Unix socket (php-fpm, gunicorn or puma behind a web server, on the host or in the same container)
  or a CGI helper, is not counted as exposed, nor is one that listens only where no way in leads, such as a TCP backend
  behind a reverse proxy in its container or another (on the host: on loopback alone, and no tunnel's target leads to
  its port; in a container: on loopback alone, or, with no VPN interface in its network, on a port (of its protocol)
  that no published port or tunnel target leads to; both only while a tunnel's targets are known): a high-rated remote
  CVE in its package raises no `cve:net` finding and no push for it (one does when another program of the same source
  package listens itself: CVEs are matched by source package). A known-exploited CVE in it still pushes when it runs as
  a service as the watch runs (every 6 hours); a CGI helper runs only while it serves a request, so a run seldom sees it
  (not measured), and one started from a terminal that listens on no TCP or UDP port doesn't count (see "A
  known-exploited CVE in a program run from a terminal doesn't push").
- Why: which program a listener hands its requests to is written in the listener's config (its upstreams, its handlers),
  which the watch doesn't read. The watch's ways in are the published ports, the tunnel targets and a VPN interface in
  the container's network, so a container's port that neither publishes nor tunnels to is reached only through such a
  program, as far as the watch can tell, unless a VPN interface is there: a VPN client's forwarded port is a way in
  whose port the watch doesn't read, so in such a network every listener beyond loopback counts (`vpn/*`, the user's
  answer of 2026-12-05). A way in it doesn't read (IPsec with no interface of its own, say) is not counted, nor is a VPN
  on a tap device (its `tun_flags` read as a tap; the option says tun or wg). Counting every program that listens on a
  Unix socket would bring back part of the over-count that the listener rule removed, such as a
  supervisor's control socket.
- Revisit when: such a program's remote CVE is seen unpushed.
- Approved: 2026-12-04, chief's decision (not the user's words; the user may reverse it), on the user's pick of
  2026-12-02, "Count only listeners (Recommended)", whose text said: "A program reached only through the listener (a CGI
  helper, say) would stop counting as exposed, the same as on the host." Widened the same day to a program that listens
  only where no way in leads (a TCP backend behind a reverse proxy): chief's decision (not the user's words; the user
  may reverse it, "count proxied backends as exposed"), recording the shape of that pick's "the same as on the host".
  The entry's VPN words: the user's answer of 2026-12-05, "count it as exposed.", on the option "count every listener
  beyond loopback in a container whose network has a VPN interface (tun or wg) as exposed, named `vpn` (a few lines; a
  false label wherever no port is forwarded)." A VPN interface became one of the watch's ways in, which counts more
  programs as exposed, never fewer. OpenVPN's in-tree `ovpn` device and an interface whose kind can't be read counting
  as a VPN, and the tailnet's `tailscale0` left out by its name: chief's decision, 2026-12-05 (not the user's words; the
  user may reverse it).

### A container whose interfaces' kind can't be read counts as behind a VPN
- Kind: known limitation.
- What the operator sees: a running container on a network of its own with an interface whose kind can't be read
  (neither its `tun_flags` nor its `uevent` reads in what the container's `/sys` shows) counts as having a VPN
  interface: the inventory flags it, and the containers on its network, `exposed:vpn/*`, its hold is refused
  (`hold_exposed`), and the CVE watch counts its listeners beyond loopback as exposed through the VPN, so a high-rated
  remote CVE in one of them raises a `cve:net` finding, which can push. With no VPN in it, the label is false, and the
  refusal and those findings rest on it. It happens where the container has no sysfs at its `/sys` (its `lo` reads
  neither way), or where the host's `/sys` is bound over its own (a monitoring container that binds `/sys:/sys`, say)
  and the host has no interface of one of its names (a bridge container's `eth0`, on a host whose network card has
  another name).
- Why: no `/proc` file gives an interface's kind, and the host's own `/sys` shows only its own namespace's devices;
  asking the container's namespace itself in every case takes netlink after entering it, or a program run there, a much
  larger part. Read as no VPN instead, such an interface would hide a real VPN without a word; counted, it errs toward
  exposure, the direction of the user's answer, which accepted a false label on a VPN container that forwards no port (a
  container with no VPN in it is outside that answer). None on the fleet this was built for (read 2026-12-05: every
  running container's interfaces read).
- Revisit when: such a container is seen (`exposed:vpn/*` or a refused hold on a container with no VPN in it).
- Approved: 2026-12-05, chief's decision (not the user's words; the user may reverse it), with the user's answer of
  2026-12-05 on a VPN container's listeners, "count it as exposed.", on the option "count every listener beyond loopback
  in a container whose network has a VPN interface (tun or wg) as exposed, named `vpn` (a few lines; a false label
  wherever no port is forwarded)."

### Some interpreter command lines credit the wrong script as exposed, or none
- Kind: known limitation.
- What the operator sees: when an exposed process is an interpreter running a script, the CVE watch counts the
  script's package as exposed beside the interpreter's, on the host and in a container alike. It reads the script from
  the command line by one rule for every interpreter: the first argument that is not a flag, where only `-W`, `-X`,
  `-cp`, `-classpath`, `--class-path`, `-r` and `--require` take the next word as their value. So:
  - another flag that takes a value as its own word (`perl -I /dir`, `java --add-opens x`, `bash -o pipefail`, `php -d
    k=v`) makes that value the script. The real script's package is not counted as exposed, so a high-rated remote CVE
    in it raises no `cve:net` finding. Where the value is a folder that packages list, the first package the host's
    package manager names for it is counted as exposed instead (in a Debian or Ubuntu container, the first its own dpkg
    lists name; in an Alpine container no folder is credited, as the watch reads only apk's file lines): a false label,
    which can push.
  - a module (`python3 -m appd`) or a script named by a relative path counts no script.
- Why: reading these right takes a table of value flags per interpreter (python and node can run a folder, perl and
  ruby can't), a module looked up through the interpreter's module path, and a relative script through the process's
  working folder, on the host and in containers. Measured on one host on 2026-12-04, counted by hand from the processes'
  command lines: 7 of its 28 listening interpreter processes name no script the watch can credit (5 modules run with
  `-m`, `php -S <address> <script>`, and a server whose command line is rewritten as its title; three more run inline
  code with `-c`, which names no script). Each runs the interpreter's own code (`-m http.server`) or code that no OS
  package holds (a virtual environment, an app's own folder), so no package's exposure was missed there.
- Revisit when: a listener in one of these shapes runs a script or module that a package lists, or a script's remote CVE
  goes unpushed, or a folder's package is labelled exposed.
- Approved: 2026-12-04, chief's decision (not the user's words; the user may reverse it).

### Two readers of a container's package database
- Kind: deferred.
- What the operator sees: nothing. `hkinv.container_file_owners` (which package lists a deleted file) and
  `hkinv.container_package_files` (every file a hit's packages list) each read a container's database and its `.list`
  files, in two shapes, so a fix to the reading has to be made in both.
- Why: they were built one after the other for two questions; one reader that answers both is its own change, and
  neither has a fault today.
- Revisit when: the next change to either, or a fault in one that the other didn't have.

### A case's fix lags an edit of the no-restart list
- Kind: known limitation.
- What the operator sees: both need an edit of `unit-restart/no-fix.txt` while a case is open. (1) A case that
  already held a `Restart <unit>` code when the list came to name the unit offers Resolve only while the unit is
  listed, and no other fix, even when the triage model named one the list allows. That lasts until the unit leaves
  the list (the same Restart is back), the case closes or the code expires (24 hours); after it expires the model's
  fix still waits for a later verdict. (2) A restart that only the triage model named (the card prints no button
  for it), in a verdict that came while the list refused it (the unit listed, or a typo in the list), gets no code
  then and is not offered after the list lets it again, until a later verdict. `hk run unit-restart` does it by
  hand. A restart the card offers is back at the card's next run.
- Why: the list is asked each time and its answer is written into no code: an earlier version wrote a void into
  each refused code, and a typo in the list then cost valid codes for good. A case holds one fix code, so a hidden
  one keeps the place; and the list is a file read at each ask, so nothing runs when it changes and no code is
  issued at a delist. Closing (1) needs that void back or a second code beside the hidden one; closing (2) needs a
  write on the case page's read path or a new tick.
- Revisit when: an operator meets either one, or a site edits its list often while cases are open.
- Approved: 2026-11-13, the user picked "Accept (Recommended)" (the alternative was a separate fix: a second code or
  a tick that watches the list).

### A known-exploited CVE in a program run from a terminal doesn't push
- Kind: known limitation.
- What the operator sees: a program started from a terminal that listens on no TCP or UDP port doesn't count as running,
  so a known-exploited CVE only it uses stays in the card's detail under "Known exploited, no service runs it", with no
  push, unless its package counts as live another way (a setuid or setgid file, scripts or architecture-independent
  files, or a file list not read whole). A server left running in a terminal counts once it listens on one, and so does
  one holding an unconnected UDP socket, which `ss -l` lists. One behind a Unix socket, or one that only calls out over
  TCP or connected UDP, doesn't. Nor does a browser started from a terminal, though the same browser from a menu should
  count (not tested).
- Why: the first day's pushes showed what the wider rule costs: an editor's language server loaded a listed library and
  the phone buzzed about a program that serves nothing.
- Revisit when: a real attack path through such a program.
- Approved: 2026-11-06, "Count services only (Recommended)"; browsers, 2026-11-06, and a Unix socket, 2026-11-07, each
  "Accept, write it down (Recommended)".

### A known-exploited CVE in a container's library pushes only while it is live
- Kind: known limitation.
- What the operator sees: a known-exploited CVE in a kept running container's OS package pushes only when one of that
  container's processes runs, maps, has open, or has a setuid or setgid file of the package as the tool runs (every 6
  hours), and names only the containers where it is live; host packages are judged by the same test. A library a
  container loads per job or on demand (a converter it starts per request, an extension loaded by one query) doesn't
  push unless it happens to be loaded then; it sits in the card's detail under "Known exploited, no service runs it",
  which names the containers that hold it. A source whose packages there are all architecture-independent (pure Python, Perl or PHP,
  jars), or one of whose installed packages ships Python, Perl, PHP or Ruby code (by its suffix, or an executable
  whose first line starts one of those interpreters), pushes wherever it is installed, used or not, and the card calls
  it "held as interpreted code": so unused bindings beside a library push too. Docs and data don't count, nor (ours)
  the hooks for the crash reporter, the debugger and the packaging checker under `/usr/share/apport`, `/usr/share/gdb`,
  `/usr/share/gcc*` and `/usr/share/lintian`, which no service runs and which Ubuntu ships for most sources. A
  container counts as having everything it holds live, as before, when that can't be told: its main process unknown (or
  on the host's root), a name both docker and podman use, none of its counted processes' maps read, or its hit
  packages' file lists not read whole (the card's summary counts such a container in `N file lists not read whole`, and its detail names it). Two more ways it can push for a package
  nothing uses have entries of their own: "A file held open when the watch runs counts its package as in use" and "A
  replaced library in a container makes its known-exploited hits push".
- Why: every package on an image's disk counted as running, so any listed CVE in a library nothing loads pushed: on
  2026-11-11, two pushes for a database image's XSLT library, which only an optional extension uses and no process had
  mapped. Open files count because a JVM reads its `.jar` files through them and maps none. Interpreted code is read and
  closed, so no reading of a process can see it run; the user picked pushing for it wherever it is installed.
- Revisit when: a real attack path through a container library loaded only per job, or a missed push for one.
- Approved: 2026-11-11: asked "The CVE watch treats every OS package in a running container as 'running', even when no
  process loads it (design, 2026-11-05). Tonight that sent two pushes for a library nothing loads (…). Should I draft a
  change to the cve tool? With it, a container's package counts only when one of the container's processes has a file of
  it loaded, as host packages already work; anything else would go on the card's 'no service runs it' list and not
  push.", the user picked "Draft it for review (Recommended)": "(…) The cost: a library that a container loads only per
  job (a converter it starts per request) would stop pushing unless it happens to be loaded when the tool runs. Host
  packages already work this way." Open files, 2026-11-11: asked "Java reads its .jar files through open files, not
  mapped memory. (…) How should the test treat files a process has open?", picked "Count open files too (Recommended)":
  "A package counts as running when a counted process has one of its files open, as well as running or mapping it.
  Applies to host and containers alike. Cost: a program that happens to be reading a package's file when the tool runs
  (a backup going through /usr) makes that package count as running, which can cause a rare false push." Interpreted
  code, 2026-11-11 at 11:45: asked "a pure-Python, Perl or PHP OS package that a service imports and then closes is
  neither mapped nor open. So a known-exploited CVE in such a package would not push. (…) Accept it and write it down, or
  keep containers pushing for these packages?", picked "Accept, write it down (Recommended)". Superseded at about 14:20
  the same day: asked "At 11:45 (…) you picked 'Accept, write it down': such a package doesn't push. Two facts weren't in
  that question. (1) My CVE stack has a rule, added at 03:23 without asking you, that pushes for these anyway; it
  contradicts your pick. (2) CISA's known-exploited list does name such packages: WordPress and Roundcube (PHP) are in
  it. (…) Which?", picked "Push whenever installed (Recommended)": "Any installed pure-script package with a
  known-exploited CVE pushes, used or not. No misses. The cost is a push for one installed but unused: rare, since the
  list seldom names script packages, and you'd want to remove it anyway." Script code in a mixed source, 2026-11-11:
  asked "(…) a gap in 'Push whenever installed': it covers a source package that ships only script packages. A
  pure-Python, Perl or PHP package built from a source that also ships compiled code (e.g. Python bindings shipped with
  a C library) is still judged by its files, so if a service imports it and closes it, it doesn't push. I had told you
  'No misses'. Which?", the user picked "Push for script files too (Recommended)": "An installed package of the hit's
  source that ships Python, Perl, PHP or Ruby files counts as held and pushes, used or not, matching your 'no misses'
  pick. Data-only packages (docs, locales) don't count. The cost is the occasional push for installed but unused
  bindings."

### A file held open when the watch runs counts its package as in use
- Kind: known limitation.
- What the operator sees: any process holding a package's file open when the watch runs (every 6 hours), a backup or an
  indexer going through `/usr` for example, makes that package count as in use, on the host or in a container. So a
  known-exploited package nothing uses can push. The push names the program holding the file. A folder held open counts
  like a file when its package lists it with nothing under it (an empty `conf.d`, or `/etc` for a package whose files all
  sit deeper): a dpkg or rpm list can't tell such a folder from a file. A folder with anything of the package under it
  doesn't count.
- Why: a JVM reads its `.jar` files through open files and maps none, so open files must count, and a reader can't be
  told from a user by its open files alone.
- Revisit when: it pushes falsely.
- Approved: 2026-11-11, first with "Count open files too (Recommended)", whose text named this cost (the entry above);
  then, asked "CVE watch: since 'Count open files too' (…), any process holding a package's file open when the watch
  runs (every 6 h) counts that package as in use. So a backup or indexer reading a known-exploited package's files at
  that moment makes it push, even if nothing uses it. That cost was never put to you. The push names the program holding
  the file, so it's easy to tell. Accept as a known limitation?", the user picked "Accept (Recommended)": "Written down
  as a known limitation. It needs a known-exploited package and a reader on its files at the same moment. Revisit if it
  ever pushes falsely." (Ours: that question's "never put to you" was wrong; the earlier pick's text did name it.)

### A replaced library in a container makes its known-exploited hits push
- Kind: known limitation.
- What the operator sees: when a process in a kept container still maps a library file that an upgrade inside the
  container replaced, the watch can't tell which package that code came from, so every known-exploited hit in that
  container pushes, marked "counted live, not read", used or not. Restarting the container clears it. Hosts don't work
  this way.
- Why: the replaced file is no longer in any package's list, and ignoring it could miss a hit whose code is exactly
  that file. Containers are rarely upgraded in place, and this fails toward a push.
- Revisit when: it pushes falsely.
- Approved: 2026-11-11: asked "CVE watch: if a process inside a container still maps a library file that an upgrade
  inside the container replaced, the tool can't tell which package that code came from. Then every known-exploited hit
  in that container pushes, marked 'counted live, not read', used or not. Hosts don't do this, and Docker containers are
  rarely upgraded in place, so it's rare. It fails toward a push. Accept as a known limitation?", the user picked "Accept
  (Recommended)": "Written down as a known limitation. Restarting the container clears it. Revisit if it pushes falsely."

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
  card's detail names the container under Not asked (`no package list: <name>`), its summary counts it in `N more not
  asked`, the run exits 0, and an open known-exploited finding on it
  closes after two runs.
- Why: the tool holds no state, so it can't tell a dead release from one that stopped (docs/deps.md, Trade-off), or a
  database taken away from an image that never had one, and a distroless image would hold its host incomplete for good.
- Revisit when: the tool holds state, or a feed goes silent on a release we keep.
- Approved: 2026-11-06, "Accept, write it down (Recommended)"; widened the same day, "Accept, write it down (Recommended)".

### A look can push the same matter as a held filing
- Kind: known limitation.
- What the operator sees: when the morning's daily look finds by itself what the scout filed with `--security` earlier,
  held for digest time, two pushes come about half an hour apart with different titles, and two cases to close. The next
  day's look says `still open` and pushes nothing, so the worst case is one extra push per matter. The same comes by
  timing: a look reads its evidence once, then runs its tools for a minute or two; a security case a finding opens in
  that window (a new root login, say) isn't in what the look read, so a look that raises the same matter can't name
  that case, and a second security case and push follow.
- Why: the titles differ, so stopping it needs a comparison of meaning, as in "The same idea can come back in other
  words". Showing the held case to the look would let it push early.
- Revisit when: it happens more than once a month.
- Approved: 2026-11-06, "Accept, write it down (Recommended)". Widened 2026-11-16 to the timing case below, chief's
  decision C74 (not the user's words; the user may reverse it): "Accept, and widen the held-filing limitation
  (Recommended)".

### A look's security item that names an open security case doesn't push
- Kind: known limitation.
- What the operator sees: while a host has an open security case (or a note flagged security), a daily look that
  raises a new, different security problem there but names that open case as the one it is about opens nothing and
  pushes nothing: the item's title and first why line become a line on the named case, and the morning's look shows
  its title beside that case's own title. A tool's own security finding (a new login, listener or CVE) still opens its
  own case and pushes by code; only what the look alone found can be missed this way.
- Why: naming the open case is how a look stops pushing one matter twice. On the real local model it named the open
  case it was about every time, and a different problem beside an open security case got its own case and push every
  time (the same kind of problem too). Opening and pushing every security item brings the double push back, and
  repeated pushes wear the alert down.
- Revisit when: a look's line on a security case turns out to be about another matter, or a run shows the model naming
  the wrong case.
- Approved: 2026-11-16, chief's decision C73 (not the user's words; the user may reverse it): "Accept, write it down
  (Recommended)".

### A known item that goes and comes back stays silent
- Kind: known limitation.
- What the operator sees: a known-exploited CVE there at a host's first whole run is `known` and hidden. It goes, then a
  restore or a downgrade brings the same package back: `All good`, no amber, no push, and the card's count says it again.
  A `seen` item in the same place comes back amber.
- Why: dropping `known` after an absence has its own cost: a known-exploited item needs something running, so stopping a
  service for half a day would make it fire on its return.
- Revisit when: a real one is missed.
- Approved: 2026-11-06, "Accept, write it down (Recommended)".

### A word Claude Code had started on can reach it twice after a crash
- Kind: known limitation.
- What the operator sees: Claude Code dies with no result after it had started on words sent during a turn (taken into a
  running tool call, or started just before their own turn began). The case says they go with the next message, and that
  message carries them behind a note to check what was done first. Claude may already have read them, so the same
  instruction can reach it twice, however long after. Words it never started go with the next message as they were
  typed; when both kinds wait, they follow the noted ones in the same message.
- Why: Claude Code says it started a word, not whether its turn got to it before the end, so the choice is a possible
  repeat or a possible loss, and a repeat beats a loss. The note asks it to check before repeating anything that
  changes something.
- Revisit when: this happens in practice, or Claude Code documents that it drops a message id it already has.
- Approved: 2026-11-06, "Keep and resend, write it down (Recommended)". Narrowed 2026-11-17 (R31), chief's decision C82
  (not the user's words; the user may reverse it): Q24's option A, "replace the entry with the narrower one".

### A crash of housekeepd just after a turn ends carries the turn on once more
- Kind: known limitation.
- What the operator sees: after housekeepd is killed outright (SIGKILL, an out-of-memory kill, a power loss) in the
  second or two between a turn's good end and Claude Code's exit (about 1.3 to 2.7 s: the 1 s grace, up to a second
  more until `tick`'s next run closes Claude Code's input, and Claude Code's 0.26 to 0.72 s exit), the case gets
  `restarted: housekeepd restarted` and one more Claude turn with nothing to carry on; a result push asked for comes
  after it. A normal restart does the same only where housekeepd can't tell at the stop that the turn had ended;
  design.md's *Restart* names these cases, such as a stop that begins in the milliseconds before the good result is
  read, a store write that fails at the process's end, or a background task that ends after the turn's good result
  with no turn of its own (no probe has shown one) followed by a restart before the exit.
- Why: nothing runs at a hard kill, so the row can only say what was written while the process lived, and a row that
  calls a live process's turn over drops the turn whenever the process starts another; a repeat is better than a loss.
- Revisit when: it is seen in practice.
- Approved: 2026-11-22, chief's decision C181 (not the user's words; the user may reverse it): Q42's option A,
  "approve it as written".

### A Stop that gets no answer to its cancel names none of the words it sent
- Kind: known limitation.
- What the operator sees: Stop asks Claude Code to cancel the words waiting in its own queue, and the line names the
  words its answer lists. With no answer after a follow-up was sent (an older Claude Code that can't cancel, an answer later than 1 s, or its input
  already closed) the line says `Claude Code didn't confirm the cancel: what it was already sent may still run`, and
  names none of the words it sent, though Claude Code may have cancelled some: a word it did cancel isn't named. The same sentence can show
  in the second after a good turn closes, when nothing waits and nothing will run. The words are on the case already,
  each as a line, and whatever Claude Code does run shows there as its own lines.
- Why: with no answer housekeepd has no source for which sent words still wait. Three reviews each found a wrong list
  there (names of words long done, of the turn just stopped, or a false all-clear), because the lists were guesses from
  state built for other questions. The sentence says what is known and no more; an exact list would need more of Claude
  Code's `command_lifecycle` messages than the `started` housekeepd reads (since R31, for its held words). On the
  2.1.325 probes the answer came in 2 to 9 ms after its init, during a running tool and during model output.
- Revisit when: the cancel's answer is measured over 1 s during a tool, a Claude Code without the cancel is in use, or
  the sentence is seen after a good turn closes. Since R31 one clause could drop it when every written line was started
  and the interrupt was written (not when stdin was already closed), with a test: its own change, not built (chief's
  decision C83, 2026-11-17).
- Approved: 2026-11-15, chief's decision C31 (the main session's, not the user's words; the user may reverse it): "On the
  no-answer path the Stop line says the cancel wasn't confirmed and names nothing there; the normal case stays as built.
  The known limitation that comes with it is approved as "chief's decision": on that path a word Claude Code did cancel
  isn't named, and a tap in the second after a good turn closes can show the sentence when nothing will run; revisit when
  the cancel answer is measured over 1 s during a tool, or a Claude Code without the cancel is in use." Kept as it is
  2026-11-17 after R31, chief's decision C83 (not the user's words; the user may reverse it): option A, the clause not
  built.

### An agent turn can message your other live Claude sessions
- Kind: known limitation.
- What the operator sees: an agent turn can send a message to the user's other live Claude sessions with no tap, because
  that tool never asks. The receiving session treats it as information, not orders. A scout turn can't.
- Why: the maintainer wants turns to have `SendMessage` and `ListAgents`.
- Revisit when: a message is seen to mislead a session.
- Approved: 2026-11-06, "I want to explicitly allow this".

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
  look finishes about when it would have after waiting. At xhigh, a simulation of the real alerts of 2026-11-03 to
  11-07 missed 0.2% to 0.8% on an idle server (verdicts p50 48 s, p99 132 s), and 10% to 23% with the server
  shared the whole time; sampled every 10 s for 6,465 samples (2026-11-07 18:44 to 11-08 14:33), the server was busy
  1.8% of the time and never held two requests at once.
- Revisit when: a security or rule push goes without its why more than once a month.
- Approved: 2026-11-08, the maintainer picked "Keep 180 s (Recommended)".

### No anchor: a private key with no BEGIN line, first line or END line
- Kind: known limitation.
- What the operator sees: a plain `diff` of two OpenSSH keys without a passphrase, of two OpenPGP exports, or of two
  passphrase-encrypted traditional-PEM (`Proc-Type: 4,ENCRYPTED`) keys that are not in `secret_paths` shows the lines
  that differ (throwaway keys, 2026-11-15: OpenSSH Ed25519 16 of 16 differing lines and RSA-3072 140 of 140, traditional
  encrypted RSA-2048 100 of 100, and a stand-in for a GnuPG export, random bytes in OpenPGP armour with no passphrase,
  90 of 90). A diff of two passphrase-encrypted OpenSSH keys, of two PKCS#8 keys or of two unencrypted traditional ones
  comes out as one `[redacted]` line instead (lines shown: 0 of 24 for the OpenSSH keys, 0 of 104 for PKCS#8, 0 of 112
  for passphrase-encrypted PKCS#8 and 0 of 100 for unencrypted traditional). A pasted middle of a key shows too (96 of
  96 lines, 8 whole lines of each of 12 RSA keys), and so does a PuTTY key with every header line removed. Keys in
  `secret_paths` are known line by line, so a plain diff, paste or copy of one is hidden (that pasted middle: 0 of 96
  lines shown, 2026-11-15), but not in every shape: a copy encoded whole shows (base64 of the key file, as GitHub's
  contents API returns it in a JSON string, included: the measurement is in "A base64, hex or dump copy of a known value
  or a key is not read"), and so does a cut of one with more output glued on (its entry below). A slice from the middle
  of its lines shows about half the time: a 40-character slice of a middle line showed in 216 of 405 lines of 21
  throwaway keys, the rest hidden by the `/`-separated parts of a line that `secretfiles.values_of` stores as values of
  their own (outside `secret_paths` all 405 showed, 2026-11-15; other slices of a key file's lines are in "A piece from
  the middle of a stored value shows"). A cut copy of a key that is not in `secret_paths` shows too: base64 of a DER key
  with its first 1 to 3 lines dropped showed 100%, and so does an OpenPGP export's body without its armour, since the
  cut removes the start the rules read. With its END line kept a key (an armoured OpenPGP export too) is hidden without
  its BEGIN line, in the stored copy (15 throwaway keys, 2026-11-15: with its BEGIN line and 1, 2 or 3 body lines cut
  and its END line kept, 0 of 267, 252 and 237 body lines showed; with the END line cut too, every one did); the live
  stream is the exception ("A private key whose BEGIN line is not in the output shows in a live run").
- Why: such text has nothing that marks it as a key. A rule taking any two long base64 lines would hide every
  certificate and base64 output.
- Revisit when: such a diff or paste of a real key shows.
- Approved: 2026-11-09, the maintainer picked "Accept as a known limitation (Recommended)". Corrected 2026-11-14 to what
  this core hides, as claude-scrub's copy was corrected (the maintainer's pick of 2026-11-12, "Keep, corrected
  (Recommended)"): it said keys in `secret_paths` were hidden in every shape measured. Changed 2026-11-15 to what the
  code does, the rest as approved: the diff sentence (passphrase-encrypted OpenSSH and PKCS#8 keys collapse to one
  marker, and so do unencrypted PKCS#8 and traditional ones, so "they show" was false; its figure, from the design's own
  2026-11-09 set, replaced by figures measured on this core), the share of a key file's slices that show, the cut copy
  that keeps its END line (it is hidden), the base64-in-JSON measurement (now a pointer to its own entry), and one
  sentence added, a key with its BEGIN line cut and its END line kept (an addition, not a correction); the ledger labels
  of the cut-copy sentence dropped; and the same day, a cut OpenPGP export with its END line kept is hidden, only its
  bare body shows.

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

### A private key whose BEGIN line is not in the output shows in a live run
- Kind: known limitation.
- What the operator sees: while a run is live, the page and `hk run` show the lines of a private key outside
  `secret_paths` whose BEGIN line is not in the output: a `tail`, a journal window or a grep that starts inside the key,
  or a key's body with no armour. Every line of a `tail -n 6` shows (90 of 90 body lines of 40 or more characters, 20
  throwaway keys, 2026-11-15, and behind journal prefixes too), and every line after the first when the first body line
  is there (660 of 675, as `grep -v BEGIN` leaves a key or as the base64 of its DER; the 15 lines hidden are the first
  body lines of the 15 PKCS#8 and traditional keys, and an OpenSSH key's first line shows). The stored copy, pushes and
  the local model's input hide these when the key's END line is in the output, or the first body line of a PEM or
  OpenSSH key (an OpenPGP export's first body line marks no start); a stretch from inside the key that holds neither
  shows there too ("No anchor"; a window of 6 lines showed 120 of 120 body lines in the stored copy and in the stream).
  A key with its BEGIN line is hidden in the stream wherever the stored copy hides it, plain, in journal lines or logged
  as journalctl's JSON, verbose or export entries of the sizes real hosts write (the hold waits as long as the journal
  rule reaches, since 2026-11-15); with other output between its lines, or in larger entries, the rest may show in the
  stream, as for a key whose BEGIN line is not in the output. A key in `secret_paths` is hidden in the stream: a `tail -n 6` of one showed no key line (0 of 20). The stream and the stored copy differ in two other places,
  harmlessly: for such a tail fed a line at a time the stream shows the END armour line, which the stored copy hides
  inside its one marker (no body text shows; the END line showed in the stream for 20 of 20 keys, in the stored copy for
  0 of 20), and the text that "Text between a long base64 run and a key's END line named after it is hidden" loses is
  lost in the stream only when the sentence naming the END line follows on the run's line: with the sentence on the next
  line the stored copy hid 110 to 179 characters and the stream none, and with it on the run's line both hid the same (4
  plants each: a run of 48 or 60 characters and a sentence of 22 or 79).
- Why: the stream sends each line as it comes and holds only from a BEGIN line (`_LineDoor`'s hold starts at a head),
  and the runner hands it one line per call whatever the read held (5,980 pieces for 5,980 lines in the measurement),
  so this is not a matter of timing. The rule that hides a key with no BEGIN line reads back from its END line (the
  mirror), and its two forward branches that start at a first body line span lines too, so by the time the END line
  arrives the earlier lines are out. Hiding them live means holding every line with a long base64 run until a reach of
  1,024 characters (12,288 in journalctl's JSON) passes with no END line: a third reach tracker, and a delay on
  certificates and other base64 output. That is the stream's one split rule, which the maintainer dropped 2026-11-13.
  Joining the queued pieces before the door reads them is a few lines, but it would help only when the whole tail is
  already queued, a matter of timing (an estimate, not measured).
- Revisit when: a key is seen in a live run that its stored copy hides.
- Approved: 2026-11-14, the maintainer picked "Known limitation (Recommended)": "Write the limitation entry and a README
  line, and correct the two code comments that wrongly say the live stream shows exactly what the saved copy does.
  Revisit if a key is ever seen in a live run that its saved copy hides."; and by the maintainer's rule of 2026-11-13:
  "we build to prevent accidental key leak. We do not cover every possible way to leak it. if it is geeting complicated,
  drop it." Corrected 2026-11-15: an OpenPGP export's first body line is no start, and a key logged as journalctl's JSON,
  verbose or export entries showed in the stream (it was said to be hidden); the same day the stream's hold took the
  journal rule's reach, so it is hidden there now, in consecutive entries of the sizes real hosts write.

### A PKCS#7 certificate bundle in `secret_paths` is hidden wherever it shows
- Kind: known limitation.
- What the operator sees: a certificate bundle (`.p7b`, `.p7s`, PKCS#7) under `secret_paths` stays a known value,
  even when it holds only public certificates, so its body lines are hidden wherever they show (as before this
  version: over-hiding only).
- Why: a PKCS#7 (CMS) SignedData can carry signed content, which may be secret, and telling a contentless one apart
  needs a nested DER parse, in this copy and in claude-scrub's.
- Revisit when: a hidden bundle gets in the operator's way.
- Approved: 2026-11-10, the maintainer picked "Keep hiding (Recommended)".

### A cut of a known value with more output glued on shows its piece
- Kind: known limitation.
- What the operator sees (claude-scrub's S84): a key-shaped `secret_paths` value cut by `head -c N` or `tail -c N`,
  with more output glued straight on, shows the cut piece on every door (the page, `hk`, pushes, the triage model's
  input) and in the live stream: with a made-up 40-character token in a file, `head -c 20 f; echo ---`, `head -c 20 f
  && echo ok` and `head -c 20 f; echo _end` show its first 20 characters (20 of 20 tokens each, 2026-11-14), and `echo
  -n x; tail -c 20 f` its last 20 (19 of 20); plain `head -c 20 f; echo` is hidden (20 of 20). A middle line of a key file
  in `secret_paths` is such a value (390 of 405 glued 20-character heads showed, 21 throwaway keys, 2026-11-15). Its
  first body line is not, for a PEM or DER key: the private-key rule takes it as the key's start and hides it with the
  text glued after it (0 of 15 keys showed it, in or out of `secret_paths`), while an OpenSSH key's first line shows
  like the others (6 of 6).
- Why: dropped to build and maintain less. A piece counts only where the text's run of token characters ends after it
  (a tail piece, where it starts before it), and glued output continues the run; that guard keeps a shared header
  (every RSA-2048 key's first line starts alike, a vendor token its public prefix) from hiding other text, and counting
  every glued piece needs each format's shared header. What this entry once also held (private keys under prefixes,
  cut, without a BEGIN line or in journalctl's JSON forms) was closed by the one private-key rule and its mirror and the
  rule's revision 7; what they leave of those keys is in the entries above: no anchor, lines cut under 48 behind a
  prefix, journal records between key lines, a `head -c` cut behind a prefix glued to output, a short format with no
  END line, a double-spaced block under 48 columns and a `tail -c` cut glued to output.
- Revisit when: a glued cut of a known value is seen in a run's output, a push or a turn.
- Approved: 2026-11-10, the maintainer picked "Drop both (Recommended)" for the change that was to close it (every
  glued piece counting once it runs 8 characters past the value's shared header); 2026-11-14, "Write all six
  (Recommended)": the deferred redaction entries whose next version the maintainer's rule of 2026-11-13 ended ("we
  build to prevent accidental key leak. We do not cover every possible way to leak it. if it is geeting complicated,
  drop it.") are known limitations.

### A base64, hex or dump copy of a known value or a key is not read
- Kind: known limitation.
- What the operator sees: a `secret_paths` value encoded whole shows where no other rule takes it, on every door (the
  page, `hk`, pushes, the triage model's input) and in the live stream: as base64 or base64url (`base64` of a file
  holding it, docker `config.json`'s `auths` with `"auth": "<base64 of user:password>"`, `kubectl get secret -o yaml`'s
  `data:` under a name that marks no secret), as hex (a hex string, `.hex()`, `xxd -p`), or in a file printed by `xxd`,
  `hexdump` or `od` in any form (custom `hexdump -e` formats and `od -td4` included): a dump's hex digits show whole,
  and a dump with a text column (`xxd`, `hexdump -C`, `od -tx1z`) also shows the value in 16-character slices, of which
  only a head or tail piece is hidden; a dump with none (`od -c`, `od -a`, `od -An -tx1`, `od -td4`, `hexdump` without
  `-C`) shows it whole. Measured 2026-11-15 on made-up 40-character tokens, with the real `base64`, `xxd`, `hexdump` and
  `od`: a hex string, `xxd -p`, `od -An -tx1`, `od -c`, `od -td4`, `od -a`, `od -tc`, `hexdump` without `-C`, `base64`,
  the docker shape and the kubectl shape under a name that marks no secret (`blob1:`; under `password:` it was hidden,
  20 of 20) came out unchanged in 20 of 20 trials each, and `xxd`, `hexdump -C` and `od -tx1z` showed a 16-character
  slice of the token in 20 of 20. A key file in `secret_paths` printed so shows too (15 throwaway keys, 2026-11-15): as
  base64 (GitHub's contents API's JSON string included) and as `od -c` it came out unchanged for 15 of 15; `xxd`,
  `hexdump -C` and `od -tx1z` showed the key as hex (the hex digits held the whole file in 15 of 15 for each) and, in
  the text column, the middle slices of its lines (716 of the 1,171 rows inside the key's body lines came out unchanged
  for each of the three; half or more of them in every key). A character that is no letter or digit, written as one of
  its own encodings (`\uXXXX`, `%XX`, HTML entities, quote doubling), is matched (a letter or digit written so is not:
  see "A known value written through a mix of character-level encodings can show"), and so is a `curl -v`
  `Authorization: Basic` line (the bearer and basic rule; 20 of 20 hidden).
- Why: reading them needs a decoded view of the text with a map back to it: for base64 a region finder over wrapped, cut
  and decorated blocks (claude-scrub's decode view), for hex and the dumps a row grammar of their own (one grammar over
  57 dump forms, both byte orders). Hex and the dumps were dropped from both repos, and the copy of claude-scrub's
  base64 view into this core was stopped with the rest of that plan, to build and maintain less. Base64 is the copy
  tools print of a secret on their own (`kubectl get secret -o yaml`, Docker's `auths`), so it is the likeliest of these
  to show.
- Revisit when: a known value or a key is seen as base64, hex or a dump in a run's output, a push or a turn.
- Approved: 2026-11-10, the maintainer picked "Base64 only (Recommended)" for hex and the dumps; 2026-11-13, "Keep it,
  it's built" for claude-scrub's base64 view, with the plan stopped before its copy into this core; 2026-11-14, "Write
  all six (Recommended)": the deferred redaction entries whose next version the maintainer's rule of 2026-11-13 ended
  ("we build to prevent accidental key leak. We do not cover every possible way to leak it. if it is geeting
  complicated, drop it.") are known limitations. Corrected 2026-11-15: the measurements re-run on one date with the real
  tools, and a ledger label dropped.

### A Python bytes literal is read only as the text it is
- Kind: known limitation.
- What the operator sees: a `secret_paths` value written plainly inside a bytes literal is hidden as any text (8 of 8
  made-up values, 2026-11-15), but one with its letters and digits written as `\x` escapes shows (8 of 8; with only its
  other characters written so it was hidden, 8 of 8), and one split across three or more adjacent literals (implicit
  concatenation, `pprint`'s continued lines, pytest's diff of them) shows its middle parts, on every door (the page,
  `hk`, pushes, the triage model's input) and in the live stream: 8 or more of its characters in 8 of 8 values of 60
  characters cut by hand into three or four literals, in 8 of 8 of 60 characters at `pprint`'s width 40 as a dict member
  (three or four literals), and in 8 of 8 of 200 characters at width 80 (three literals, as a dict member or bare). A
  split into two literals is hidden (0 of 8 each: 60 characters cut in two by hand, 120 characters at `pprint`'s width
  80 and 40 at width 40 as a dict member or bare, and 60 at width 40 bare). A private key's DER printed as bytes shows
  too (`print(der)`, `repr` of its DER bytes): 8 of 8 throwaway keys in `secret_paths` came out unchanged, 2026-11-15;
  the `repr` of the PEM text's bytes is hidden (232 of 232 body lines of 8 keys).
- Why: the decoding work was cut to base64 to build and maintain less, and then stopped for this core (the entry
  above); a literal is a region of its own (escapes, adjacent literals joined over lines).
- Revisit when: a known value or a key is seen inside a bytes literal in a run's output, a push or a turn.
- Approved: 2026-11-10, the maintainer picked "Base64 only (Recommended)" (R257). Corrected 2026-11-15: the splits that
  show are those of a dict member (a bare value at width 40 is two literals), and 8 keys, not 9.

### A private key printed raw, as binary, shows
- Kind: known limitation.
- What the operator sees: a private key printed as its raw bytes passes every door (the page, `hk`, pushes, the triage
  model's input) and the live stream with about half its private bytes as they are (the runner decodes the rest to
  U+FFFD): `cat key.der`, `head -c` of a DER or OpenSSH binary key, `base64 -d` of a key's body, a binary OpenPGP
  export, and GnuPG's private-key files (their parameters as hex text). The design measured on throwaway keys 50% of an
  RSA key's private bytes shown, 52-58% of an EC key's and 54% of an Ed25519 key's; for RSA that is reasoned to be
  enough to rebuild the key (a known-bits argument, not tried). The doors change nothing of it: 8 of 8 throwaway keys'
  DER, decoded as the runner does, came out unchanged in `secret_paths` (2026-11-15). Such a key inside base64 of other
  binary data, or inside a dump, shows too. A key in a `secret_paths` file kept as PEM is known by its base64 lines,
  which its raw bytes don't hold, so its raw form shows as well; a binary key file there is read as not text (DER holds
  a NUL byte) and gives no known value.
- Why: dropped to build and maintain less. The shared rule would have hidden from a key's first byte to the end of the
  text, and the stream would have held every output from its first control byte to its end; with it, any readable text
  after binary output that held a key-packet start by chance (270 of 400 sampled system binaries) would have been
  hidden.
- Revisit when: a raw private key is seen in a run's output, a push or a turn.
- Approved: 2026-11-10, the maintainer picked "Drop (Recommended)" (R257). Corrected 2026-11-15: the DER count is 8 of
  8, not 9 of 9.

### A private key printed as its numbers shows
- Kind: known limitation.
- What the operator sees: a private key printed as its numbers shows every secret digit on every door (the page, `hk`,
  pushes, the triage model's input) and in the live stream, keys in `secret_paths` files included, except the JWK below:
  `openssl pkey|rsa|ec -text` and `openssl asn1parse` (its private INTEGERs and OCTET STRINGs), both unchanged for 8 of
  8 throwaway keys in `secret_paths` (2026-11-15, `openssl pkey -text`; their known PEM lines don't occur in these
  shapes); `certtool -k` and `puttygen -O text` (every secret digit, in the design's measure); a decimal private
  exponent (`key.private_numbers().d`; unchanged for 6 of 6 RSA keys); and a JWK's private members (`d`, `p`, `q`, `dp`,
  `dq`, `qi`) as JSON, a Python dict, Node's `console.log` or inside a JSON string (a made-up JWK's `d` showed in 20 of
  20 in each form, 2026-11-15). A JWK made from a key in `secret_paths` is base64 of bytes that the key's PEM lines hold
  too, so the stretches of it that fall on those lines are hidden and the rest shows (60 throwaway keys of each kind,
  2026-11-15): no key of the 60 PKCS#8 RSA-2048 keys or of the 60 traditional RSA-2048 ones had all six members come out
  whole (PKCS#8, members whole of 60: `d` 6, `p` 56, `q` 58, `dp` 58, `dq` 37, `qi` 40; traditional: `d` 57, `p` 10, `q`
  5, `dp` 35, `dq` 52, `qi` 50); a PKCS#8 RSA-2048 key's 342-character `d` lost 42 to 286 of its characters in 54 of 54
  (its 340-character `d`, 6 of the 60, came out whole), a P-256 key's `d` 8 to 36 of its 43 in 43 of 60, and a P-384
  key's `d` came out whole in 60 of 60.
- Why: dropped to build and maintain less: reading these shapes needs a rule of four parts (the `-text` labels,
  puttygen's fields, JWK members, asn1parse's long hex), shared with claude-scrub, and stream anchors for it.
- Revisit when: a key printed this way is seen in a run's output, a push or a turn.
- Approved: 2026-11-10, the maintainer picked "Drop (Recommended)" (R257); the decimal private exponent, 2026-11-10,
  "Not planned (Recommended)" (it was a line of the `cat -v` entry below). Corrected 2026-11-15: the DER and
  decimal-exponent counts (8 of 8 and 6 of 6, not 9 of 9) and the RSA members' figures (re-measured on 60 keys:
  all six whole in none, and per member).

### `cat -v` and the other lossless forms of a key's bytes are not read
- Kind: known limitation.
- What the operator sees: a raw private key, or a file holding a known value, printed in one of these forms shows whole
  on every door (the page, `hk`, pushes, the triage model's input) and in the live stream:
  - `cat -v` or `cat -A` of a binary key file (each byte from 0x80 up as `M-x`, each control byte as `^x`);
  - a key's bytes as decimal numbers (`print(list(der))`);
  - `basenc --base32` and `basenc --base2msbf` of a key file or of a file holding a known value.
  Each came out unchanged for 8 of 8 throwaway keys' DER in `secret_paths` (2026-11-15). Base64, hex and every dump,
  Python bytes literals and a key's numbers have entries of their own.
- Why: lossless forms nothing here reads; each needs a decoder of its own, for forms nobody here uses.
- Revisit when: one of these forms is seen in a run's output, a push or a turn.
- Approved: 2026-11-10, the maintainer picked "Not planned (Recommended)". Corrected 2026-11-15: the count is 8 of 8 DER
  files, not 9 of 9 keys.

### A PuTTY or SSH2 private key outside `secret_paths` shows
- Kind: known limitation.
- What the operator sees: a PuTTY `.ppk` private key, or an SSH2 private key (four-dash armour, as `puttygen -O
  private-sshcom` writes it), that is not in a `secret_paths` file shows its private lines on every door (the page,
  `hk`, pushes, the triage model's input) and in the live stream: as printed (both formats), and behind journal
  prefixes and cut by `tail` (the `.ppk`): 10 of 10 made-up keys in each of these shapes, built in the two formats from
  random bytes (2026-11-14). A `.ppk` in a `secret_paths` file has its private lines hidden (140 of 140 lines of 10
  made-up keys, printed and behind journal prefixes, and the tail's cut top line, 10 of 10) and its public lines shown
  (0 of 60 hidden, 2026-11-15).
- Why: dropped to build and maintain less: their armour (`Private-Lines:`, `Private-MAC:`, the four-dash SSH2 lines)
  needs starts, mirror tails and stream anchors of its own, shared with claude-scrub.
- Revisit when: a PuTTY or SSH2 private key is seen in a run's output, a push or a turn.
- Approved: 2026-11-10, the maintainer picked "Drop (Recommended)" (R257).

### A known value written through a mix of character-level encodings can show
- Kind: known limitation.
- What the operator sees: a stored value is hidden in each character-level encoding (backslashes, `\uXXXX`, `%XX`, HTML
  entities, doubled quotes) of a character that is no ASCII letter or digit, and in an escape whose backslash a URL or a
  page then encodes (`%5C%22`, `&#92;u0022`); a letter or digit written as an escape is not read (made-up base64url
  tokens, 20 each, 2026-11-15: with only their `-` and `_` written as `\uXXXX`, `%XX`, `&#N;` or `\xHH` all 20 were
  hidden, with only their letters and digits written as `\uXXXX` or `%XX` all 20 showed). Some other mixes of these
  layers show it, whole or in part: a raw backslash before an encoded character (`\&quot;`, `\&#34;`, `\\\&#34;`,
  `\&#39;`, `\%22`); a run of backslashes written part raw, part encoded (`Ab\%5CCd...`); HTML and then URL encoding
  (`&#92;` written `%26%2392%3B`); and a value led by such a character keeps its own escape's backslash outside the
  marker (the `%5C` of `%5C%22...`). So does a value holding a backslash and then an escape's letters right before its
  own backslash, that backslash encoded (`\x5c\` or `\134\134` stored, `%5Cx5c%5C` written): the guard that keeps a long
  run of a backslash's escapes linear reads the text there as one more escape. Likewise a value holding a character
  whose HTML reference ends in `92;` or `5c;` (`À` as `&#192;`, `Ŝ` as `&#x15c;`) right before those letters and its own
  backslash, written by an encoder that writes the character and the backslash as references and leaves the letters raw:
  the guard reads that reference's end as an escape's. Checked on made-up values held whole, as the config's triage key
  and event tokens are, with two parts of 20 characters each: in each of the twelve mixes above that have a part before
  the escape (the five quote forms; two backslashes written `\%5C`; `&#92;` written `%26%2392%3B`; `\x5c\`, `\134\` and
  `\134\134` written `%5Cx5c%5C`, `%5C134%5C` and `%5C134%5C134`; the two reference forms `&#192;x5c&#92;` and
  `&#x15c;x5c&#92;`) the part before the escape and the part after it both showed, 20 of 20 each (2026-11-15; the
  `&#92;` form with a value that holds a backslash). A value led by an encoded character, written `%5C%22` and then its
  20 characters, showed its `%5C` and none of its characters (20 of 20), and `&quot;` alone, or `%5C` for a backslash,
  was hidden whole (20 of 20 each). A value read from a `secret_paths` file also has each of its key-shaped runs stored
  as a value of its own (a run of 16 or more characters of letters, digits and `+/_-` that holds 12 or more letters and
  digits in a row with a letter and a digit among them, split at any other character: a quote, a backslash, an `&`, a
  `!`), so such a part
  is hidden wherever it shows: through a file, none of 20 values of two 20-character parts showed a part in any of the
  twelve mixes, while a 10-character part showed in each (20 of 20), as did a part of 12, 14 or 15 characters in the
  `\&quot;` form (20 of 20 each; at 16 or 20 characters, 0 of 20).
- Why: the per-character pattern meets a new combination with each review round, and each alternative added to it
  costs compile time and needs its own check that a long run still costs linear time. Reading the layers whole would
  take decoded views of the URL, HTML and JSON layers with position maps (this core has no decoded view of any layer,
  base64 included: see "A base64, hex or dump copy of a known value or a key is not read"): decode each layer once,
  match the known values in the decoded text, and map each hit back to the text as written. That would also end the
  backtracking of a stored value with 16 or more `"` in a row against runs of `\"`, exponential today (no real stored
  value has such a run, and a scan's deadline, P9, bounds it). No such version is planned.
- Revisit when: one of these mixes is seen in a run's output, a push or a turn.
- Approved: 2026-11-14, the maintainer picked "Write all six (Recommended)": the deferred redaction entries whose next
  version the maintainer's rule of 2026-11-13 ended ("we build to prevent accidental key leak. We do not cover every
  possible way to leak it. if it is geeting complicated, drop it.") are known limitations. Corrected 2026-11-15: the
  key-shape floor (16 characters, not a run of 12), the mixes the check ran named, and a ledger label dropped.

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
- What the operator sees: a command that slices the middle of a `secret_paths` value shows that slice: `cut -c3-30` of a
  key file shows the 28 characters of a line (in 242 of 405 lines of 21 throwaway keys, 2026-11-15; the rest are hidden
  by the `/`-separated parts of a line, which are stored as values of their own), `fold -w 16` its middle rows (251 of
  921 rows), and a character-level word diff (`git diff --word-diff-regex=.`) of a rotated token shows most of it. A
  head or a tail of 8 or more characters of a key-shaped value (a token rule's whole match, or 16 or more characters of
  `A-Za-z0-9+/_=.~-` with a run of 12 or more letters and digits holding a letter and a digit) is hidden, not counting
  an SSH key-type header's base64 (public: the same in every key of the type) at the value's start or end or a tail's
  own start; of any other value (a password with a symbol, a value under 16 characters) it may show.
- Why: a middle piece has neither of the value's ends, so no rule can tell it from other text; matching every
  substring of every value would hide ordinary text.
- Revisit when: a middle piece of a stored value shows in practice.
- Approved: 2026-11-08, the maintainer picked "Accept (Recommended)". The key-file examples corrected 2026-11-15 to what
  the code does: some of a key file's slices are hidden by the `/`-separated parts of its lines; and the same day, a
  head or a tail is hidden only of a key-shaped value. The SSH key-type header added 2026-12-04, to what the code does
  (claude-scrub's R63 for a value's ends, R101 for a tail's own start).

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

### Progress output written with carriage returns alone is held until the run ends or a line feed comes
- Kind: known limitation.
- What the operator sees: a live run whose output rewrites one line with carriage returns and no line feed (a progress
  bar, `curl`'s meter, `pv`) shows nothing on the page or in `hk run` until the run ends or a line feed comes; then it
  shows as the stored copy reads. Nothing is hidden or shown wrongly, only late.
- Why: the stream sends at line feeds (web.py's `_LineDoor`), and a carriage return is no line end to it. Releasing at
  a carriage return as at a line feed needs `_LineDoor`'s invariant (no known value holds a line feed) to cover `\r`
  too, with its test. No value read from a secret file holds one (a carriage return ends a name-value pair and a line
  as a line feed does, and `test_no_value_of_any_reader_holds_a_line_feed` pins it), but a config token can:
  `config._one_line` (a triage key) and `load_config`'s inline check (an event token) refuse a line feed only, so both
  would also have to refuse a `\r`. That change is not planned.
- Revisit when: an operator misses what a run's progress output says while it runs.
- Approved: 2026-11-14, the maintainer picked "Write all six (Recommended)": the deferred redaction entries whose next
  version the maintainer's rule of 2026-11-13 ended ("we build to prevent accidental key leak. We do not cover every
  possible way to leak it. if it is geeting complicated, drop it.") are known limitations.

### A stored value with punctuation in it and no token rule can show under a cut
- Kind: known limitation.
- What the operator sees: a stored token holding a character outside the key shape (a URL-encoded token of a format no
  rule knows holds `%2B` and `%3D`; a password with punctuation, `Tr0ub4dor&3!horse`) and no token rule of its own is
  hidden whole, but a cut of it (its head or its tail) may show. Of a value read from a `secret_paths` file, each run of
  16 or more letters, digits and `+/_-` that holds 12 or more letters and digits in a row with a letter and a digit
  among them is a stored value of its own, with pieces, so a cut that falls inside such a run is hidden; a shorter run
  is not. The config's own secrets (the
  triage key, the event tokens) are held whole, with no runs of their own, so any cut of a punctuated one may show.
  Checked on throwaway values, 2026-11-15.
- Why: pieces need the key shape or a token rule's whole match; those characters stay out of the shape because labels,
  paths and URLs hold them. The planned branch (pieces for a value with a symbol and two of lower case, upper case and
  digit) was dropped to build and maintain less; it would also have hidden such a password's first word in ordinary
  text.
- Revisit when: a cut of a punctuated known value is seen in a run's output, a push or a turn.
- Approved: 2026-11-10, the maintainer picked "Drop both (Recommended)" (R257) for the planned branch; 2026-11-14,
  "Write all six (Recommended)": the deferred redaction entries whose next version the maintainer's rule of 2026-11-13
  ended ("we build to prevent accidental key leak. We do not cover every possible way to leak it. if it is geeting
  complicated, drop it.") are known limitations. Corrected 2026-11-15: the key-shape floor is 16 characters, not a run
  of 12, and the 200-password split is re-sorted at it; then, the same day, the run rule holds only for a value read
  from a `secret_paths` file, and the figures are left out (the maintainer's rule of 2026-11-15: an entry names the
  shapes and which way they go, and its measurements stay with the build).

### A token right after a URL-encoded delimiter shows when its rule refuses a start after a letter or digit
- Kind: known limitation.
- What the operator sees: a token written right after a URL-encoded delimiter (`%3D`, `%20`, `%22`, `%26`, `%3A`...)
  shows when its rule refuses a start after a letter or digit, as an escape ends in one: in a query string
  (`?next=%2Fx%3Ftoken%3D<token>`) or a header written into a URL (`Authorization%3A%20token%20<token>`), Hugging Face,
  Stripe, xAI, Replicate, AWS key id and the legacy OpenAI `sk-` form (`sk-` and 32 or more letters and digits) show,
  and a Telegram bot token after a delimiter that ends in a digit (`%20`, `%22`, `%26`, `%27`, `%09`: its rule refuses
  a start after a digit only); checked on made-up tokens, 2026-11-15. X's app bearer token is hidden after exactly
  eight delimiters, `%20`, `%22`, `%26`, `%27`, `%2C`, `%3A`, `%3D` and `%3F`, in either case; after an encoded line
  break or tab (`%0A`, `%0D`, `%09`) it shows unless it is stored (10 of 10 each, 2026-11-15). A `Bearer%20` or
  `Bearer+` value is hidden; tokens whose rule has no such edge (for example GitHub's, Anthropic's, GitLab's, Slack's,
  Groq's, npm's and Google's `AIza`, and OpenAI's `sk-proj-`, `sk-svcacct-` and `sk-admin-` forms: 0 of 10 shown after
  each of those four delimiters) and the same text unencoded are hidden too.
- Why: each rule's edge reads only the character before the match; only the X rule and the bearer rule read the
  escapes so far (claude-scrub's R221). The X rule leaves `%0A`, `%0D` and `%09` out: URL-encoded base64 wrapped in
  lines puts a line of zero bytes' `A`s right after `%0A`, which would read as an X token, so those need a boundary
  of their own (claude-scrub's R228). Every rule with an edge taking the same delimiters, with the X rule's base64
  control, was the plan; it is not planned.
- Revisit when: a token after a URL-encoded delimiter is seen in a run's output, a push or a turn.
- Approved: 2026-11-14, the maintainer picked "Write all six (Recommended)": the deferred redaction entries whose next
  version the maintainer's rule of 2026-11-13 ended ("we build to prevent accidental key leak. We do not cover every
  possible way to leak it. if it is geeting complicated, drop it.") are known limitations. Corrected 2026-11-15: a
  Telegram token shows after a delimiter that ends in a digit, the no-edge list gives examples, and a duplicate check
  is dropped.

### A watch frame that cuts cards can leave a few rows empty
- Kind: deferred.
- What the operator sees: in `hwstat -n`, when the cards are cut to fit the rows, the frame can end a few rows short of
  the terminal's height (6 empty rows of 59 in a made-up 80-column case of 7 cut boxes in one column), though the cut
  boxes could have shown a line more each. Each cut box still says how many lines it hides.
- Why: all the tall boxes are cut to one common height, which steps down by one line for every box above it, so the
  last step can free more rows than the frame needed (in one column, up to one fewer than the boxes cut). Handing the
  spare rows back, a line each to the tallest boxes, adds a second pass to `_fit_cap` for a few rows.
- Revisit when: the next change to the watch view's fit, or an operator sees it often.

### A session's `shell` link opens its zellij session, not its tab
- Kind: known limitation.
- What the operator sees: the `shell` link on a session's chip (the strip under the page's header) opens the zellij
  session that session's Claude runs in, on whatever tab zellij last showed, not the tab the session is in. When
  several Claude Code sessions run as tabs of one zellij session, every one of their chips has the same `shell` link.
- Why: zellij's docs describe its web client opening a session by URL path, and nothing that opens a given tab; a
  tab address was not found there, and none was tried. The name on the chip opens the session itself on claude.ai
  when Remote Control is on.
- Revisit when: zellij's web client can open a given tab or pane.
- Approved: 2026-11-10, the maintainer picked "Both" (the name opens Remote Control, a small link opens zellij) after
  a question that said zellij web might not jump to one tab, so every click could land on the same page.

### The public tests don't check a fixture for real addresses
- Kind: known limitation.
- What the operator sees: no test in this repo checks that a test fixture holds only made-up addresses. The
  maintainer's private leak gate does, over every file and all history, on every push from the maintainer's machine and
  as the acceptance step of each build. Someone working on the public repo where that gate isn't installed (another
  machine, an outside contributor) could commit a real capture and no test would go red. A push from the maintainer's
  machine would still be blocked while the hook is installed and executable there (each checked push prints a
  `pre-push: the leak gate passed` line).
- Why: the check was a second address finder, in the tests: it took a review finding in each of two rounds, and it can't
  share code with the gate (the gate must judge the tree it scans by its own copy). Nobody asked for it; the plan that
  split the public repo out added it.
- Revisit when: the public repo is worked on anywhere the gate isn't installed.
- Approved: 2026-11-12, "Accept (Recommended)": asked "Leak checks (follows your pick 'rule in the gate, drop the test
  check'): with the address check gone from the public tests, nothing in the public repo itself checks that a test
  fixture holds only made-up addresses. The private gate still does, on every push from this machine and as each build's
  acceptance step, for every file. So someone working on the public repo where the gate isn't installed (another
  machine, an outside contributor) could commit a real capture and no test would go red; a push from here would still be
  blocked. You didn't ask for the public check; the split's plan added it. Accept as a known limitation? I'd revisit
  when the public repo is worked on anywhere the gate isn't installed.", beside "Rule in the gate, drop test check
  (Recommended)" for the check itself.

### A hung daily update holds a waiting reboot
- Kind: known limitation.
- What the operator sees: a Reboot tapped while a daily update runs waits for the update to end, with no limit. If the
  update hangs, the reboot waits with it: it runs when the update ends, or never. The run said it waits for the update
  ("reboot once update.service ends"); the page shows nothing more until the host answers. `systemctl stop
  housekeepd-reboot.timer housekeepd-reboot.service` on the host drops the reboot.
- Why: systemd refuses `JobTimeoutSec` on a transient unit, and the update units have no start timeout of their own
  (probed on systemd 257, 2026-11-13). A second timer to give up the wait would add parts to the tool for a rare hang.
- Revisit when: a hung update is seen holding a reboot.
- Approved: 2026-11-13, "Accept it (Recommended)".

### A package update started by hand is not waited for
- Kind: known limitation.
- What the operator sees: a Reboot tapped while a package update that someone started in a shell (pacman, apt, dnf) runs
  reboots the host in 10 s, and the update is cut. Only the daily update units (`update.service`,
  `apt-daily-upgrade.service`, `dnf-automatic.service`) are waited for.
- Why: the person starts both: it is the same as typing `reboot` in another shell, and the tool can't tell a person's
  package manager from the system's own.
- Revisit when: it happens once.
- Approved: 2026-11-13, "Known limitation (Recommended)".

### `hk tui` is checked only in zellij's web client
- Kind: known limitation.
- What the operator sees: `hk tui` is made for, and checked only in, zellij's web client. Another terminal works if it
  reads the same things: the keys in cbreak mode, the usual arrow-key sequences, the alternate screen, autowrap off. A key
  or a screen that comes out wrong in another terminal stays wrong until someone reports it. `hk tui -h` says so.
- Why: the TUI has one use, in zellij's web client, and supporting more terminals means checking each of them.
- Revisit when: someone reports a terminal where it goes wrong.
- Approved: 2026-11-16, the user: "it is for use in zellij web client […]. This is the only use case that you need to
  verify. however if we can support more terminal types that's better however should be in a
  not-going-to-fix-unless-someone-complain state."

### An updater that reboots its host reads "ok" after any reboot
- Kind: known limitation.
- What the operator sees: on a host whose update program reboots it (the updater `hktool.REBOOT_UPDATER` names) and
  whose journal and unit state live in RAM, the Updates card reads the update as ok after any reboot, at the boot time
  (or at its timer's last start, where the timer keeps that across a reboot). So a failed update followed by another
  reboot (a Reboot tap, a power cut) shows "update ok", and the failure's warn closes, until the next scheduled run
  says again.
- Why: the reboot erased the only record of the run: the unit's own result reads "success" after a boot, and the
  journal that held systemd's closing line for the run is gone. Keeping it would need new stored state on that host.
  The rebooting updater this was written for does not reboot after a failed step: it stops on the error (read
  2026-11-16), so it takes another reboot to hide a failure.
- Revisit when: such a close is seen, or such a host gets a journal that survives reboots.
- Approved: 2026-11-16, chief's decision C74 (not the user's words; the user may reverse it): "Accept, write it down
  (Recommended)".

### A dnf host without dnf-plugins-core shows its Updates card as one line
- Kind: known limitation.
- What the operator sees: on a dnf host without the `needs-restarting` command (it comes with dnf-plugins-core), the
  Updates card is one line on every run, `update status not read: the pending-reboot check (dnf -q needs-restarting -r)
  gave no answer`, with exit 3: no failure finding and no Retry, so a failed daily update there is not shown until the
  plugin is installed.
- Why: without the command dnf exits 1 with nothing on stdout, and exit 1 is also its "a reboot is needed"; reading it
  as "no answer" is the honest reading (until 2026-11-17 it showed a false reboot note whose button rebooted the host).
  Making the missing command a finding of its own would give the reboot check a third answer, for a state no watched
  host was in on 2026-11-17.
- Revisit when: a host is seen in that state.
- Approved: 2026-11-17, chief's decision C84 (not the user's words; the user may reverse it): Q21's option A, a known
  limitation with a README line.

### A newer kernel of another kind gets no reboot note
- Kind: known limitation.
- What the operator sees: on a pacman host with kernel packages of two kinds installed (linux and linux-lts, say),
  running one of them, the Updates card compares only the running kind while the running kernel's folder is there:
  if the other kind was upgraded, there is no reboot note and no Reboot button, though the next reboot boots it when it
  is the boot loader's default. The mirror: a self-built kernel running beside a newer Arch Linux ARM generic kernel
  (neither has a `pkgbase`, so they are one kind) gets a note naming the generic one on every run, false when the boot
  loader boots the self-built one.
- Why: which kernel boots next is the boot loader's default, which the card can't read without a parser of each boot
  loader's config; comparing every kind instead would put a note with a Reboot button on a host whose default is the
  running kind, on every run.
- Revisit when: a watched host has two kernel kinds.
- Approved: 2026-11-17, chief's decision C88 (not the user's words; the user may reverse it): Q27's option A, a known
  limitation with a README line.

### A kernel downgraded by hand gets no reboot note
- Kind: known limitation.
- What the operator sees: on a pacman host with kernel-modules-hook, a kernel downgraded by hand (`pacman -U` of an
  older version) gets no reboot note before the reboot: the hook keeps the running, newer kernel's folder, and it is
  still the newest of its kind, though the next reboot boots the older one. Where `linux-modules-cleanup.service` is not
  enabled, after that reboot the newer folder stays, so the card shows a "reboot pending" note with a Reboot button on
  every run (a tap reboots and the note is still there) until the host runs the newest kernel of its kind or the newer
  folders are removed.
- Why: the check compares kernel folders and asks no command (so a kernel package's name or version never needs
  guessing); telling a hand downgrade from an upgrade needs pacman's record of which folder a package owns, a read this
  design removed on purpose.
- Revisit when: it is seen on a watched host.
- Approved: 2026-11-17, chief's decision C88 (not the user's words; the user may reverse it): Q28's option A, a known
  limitation with a README line.

### A container with a kernel package installed reads a reboot as pending
- Kind: known limitation.
- What the operator sees: a container (an LXC, say) with a kernel package installed runs on its host's kernel, so
  `uname -r` there names the host's release, which none of the container's own kernels match. In a pacman container
  (read from its kernel folders) and an apt one (read from its `/boot`) the Updates card then shows a "reboot pending"
  note naming the host's release and the package's kernel, with a Reboot button, on every run: a tap reboots the
  container and the note comes back. The other way round, on pacman: a host whose kernel folders are all gone (every
  kernel package removed while it runs) reads no reboot pending, as a container with no kernel does.
- Why: the folders and `/boot` can't tell a container from a host; telling them apart needs one more read (systemd's
  `/run/systemd/container`), not tried on a real container, for a shape no host has been seen in.
- Revisit when: a watched host is a container with a kernel package installed.
- Approved: 2026-11-17, chief's decision C97 (not the user's words; the user may reverse it): Q26's option A, a known
  limitation with a README line.

### On a pacman host the tracker's kernel groups are matched to the installed kernel package, not the running kernel
- Kind: known limitation.
- What the operator sees: on a pacman host the tracker's groups for a kernel package (`linux`, `linux-lts` and the
  like) are compared with the installed package's version, not with the kernel that runs: from an upgrade to the
  reboot, a bug the upgrade fixed reads as fixed to the tracker while the old kernel still runs. They count on the
  card ("N known CVEs"; one for a known-exploited CVE as "known exploited, no service runs any", with its `--detail`
  row), and one for a known-exploited CVE makes no finding for being the kernel: it is judged as any package is (a
  finding only where a service is seen running, mapping or holding open a file of the package, or its file list
  doesn't read). The running kernel's known-exploited bugs push through the list's own kernel entries, judged against
  the kernel as it runs (the two entries below say what that leaves out).
- Why: the tracker names a kernel only by its package and version, which an upgrade replaces before the reboot;
  matching its groups to the running kernel needed a translation of the release back into a package version (R54's
  `hkinv.replaced_kernel`, which needed kernel-modules-hook's folder), and the tracker has filed one kernel group since
  early 2023 (CVE-2026-31431, which the list's records judge too). One question, one answer: the source that names the
  kernel as it runs answers it.
- Revisit when: the tracker files a kernel group for a known-exploited CVE that the list's kernel records can't judge.
- Approved: 2026-11-26, the user (through chief): Q34 with Q35's L3, "The second source alone (Recommended)". It
  replaces "A pacman host without kernel-modules-hook has its running kernel Not asked until the reboot" (chief's
  decision C98, 2026-11-17), which no longer holds: no hook or folder is read.

### A known-exploited kernel bug with no version data is not judged
- Kind: known limitation.
- What the operator sees: on a pacman host the card counts the known-exploited list's kernel entries whose OSV record
  has no version data the rule reads, or no record at all ("25 kernel CVEs not judged" in its summary, and in its detail the kernel line's
  "25 more have none and are not judged": 25 of the 37 on 2026-11-28), `--detail` names them by reason (no version
  data the rule reads; OSV has no record), and none of them
  can push. A record that loses its ranges moves to not judged, and an open finding on it closes.
- Why: their records carry git commits of mainline or nothing; all were assigned before the kernel's own CVE authority
  began (February 2024), and NVD's data says none of the 25 reaches a kernel at 6.8.0 or
  later (asked 2026-11-20). Judging them needs a second feed (NVD's CPE match, which the design check measured and left
  out: a new feed with its own parsing, and a CVE it has not analysed is silently absent).
- Revisit when: a watched pacman host runs a kernel below 6.8, or an entry joins the not-judged count that NVD says
  reaches a current kernel.
- Approved: 2026-11-22, chief's decision C186 (not the user's words; the user may reverse it).

### A pacman host's kernel is judged by its upstream version alone
- Kind: known limitation.
- What the operator sees: a bug the distribution patched before upstream's release still shows (and pushes) until the
  kernel reaches upstream's fixed version: a fixed bug shown, never an open one hidden. A kernel that names an upstream
  version without following upstream's stable releases is misjudged. A pacman container is judged by its host's kernel,
  whose release it reports. A release candidate (`-rc`) is Not asked ("the running kernel").
- Why: the upstream version is the one name the kernel's own CVE records and `uname -r` share; anything else needs a
  rule per packager. A release candidate's numbers name the release it comes before, so a fix in that release would
  read as present.
- Revisit when: a false push from it.
- Approved: 2026-11-22, chief's decision C186 (not the user's words; the user may reverse it).

### On a RHEL-family host a known-exploited kernel bug Red Hat's records don't judge for its release is not judged
- Kind: known limitation.
- What the operator sees: on a host built from Red Hat Enterprise Linux (RHEL, Rocky, Alma, whose os-release `VERSION_ID`
  is a major and a minor release; a host with no minor release, such as CentOS Stream, whose kernels are numbered apart;
  one that isn't RHEL-family, such as Fedora; or a RHEL-family one whose major release has no canary, such as RHEL 7
  (`VERSION_ID` `7.9`), has its running kernel named in Not asked) the card counts the known-exploited list's kernel
  entries that Red Hat's record can't judge for the host's major release ("12 kernel CVEs not judged" in its summary on
  a Rocky 9 host with the records of 2026-12-12, and in its detail the kernel line's "12 more are not judged"),
  `--detail` names them by why (Red Hat has no record; no kernel entry for this release; and, for an answer the rule
  can't read: a state not known, a fix whose version isn't read, an entry of an unknown shape), and none of them can
  push. A record that stops judging an entry moves it to not judged, and an open finding on it closes.
- Why: on 2026-12-12 all 12 were from before RHEL 9 or had no Red Hat record: 11 bugs from 2010 to 2019 for which Red
  Hat lists no RHEL 9 entry (we infer they were fixed before RHEL 9's 5.14 base; the records only show no entry), and
  CVE-2020-0041, an Android bug Red Hat has no record of. None of the 38 records was an answer the rule can't read.
  Guessing a verdict Red Hat didn't give would be a second rule beside Red Hat's; judging them needs another feed.
- Revisit when: an entry joins the not-judged count for a watched host's release whose bug reaches a current RHEL
  kernel, or a real run names a why of an answer the rule can't read (a state not known, a fix whose version isn't
  read, an entry of an unknown shape).
- Approved: 2026-12-12, the user's Accept of the suggestion whose step 1 reads: Where Red Hat gives no answer, say "not
  judged", as the Arch hosts do. And 2026-12-13, the user's pick, "Yes, count them not judged
  (Recommended)", on the question whether "Where Red Hat gives no answer, say 'not judged', as the Arch hosts do" covers
  an answer the rule can't read (a state word it doesn't know, a fix version it can't parse, an entry of an unknown
  shape).

### A RHEL host on an extended-support release may see a kernel flaw it already fixed shown as open
- Kind: known limitation.
- What the operator sees: on a RHEL host that stays on an older minor release under Red Hat's Extended Update Support
  (or AUS, E4S, TUS), a known-exploited kernel CVE whose fix for that release Red Hat lists only under the
  extended-support product reads open, with a push. When the main product has a word that says the flaw stands (`Fix
  deferred`, say), the push names no build and reads "no fix yet" with Red Hat's word ("no fix" for `Will not fix` and
  `Out of support scope`); else it names the main release's newer build above the host. It stays open until the host
  runs the main release's fix, once Red Hat lists one there.
- Why: Rocky and Alma follow only the main product; reading the extended-support products made a Rocky host on an
  older minor kernel name a build Rocky never ships; the watch can't see a RHEL host's subscription.
- Revisit when: a RHEL host on an extended-support release joins the watched hosts.
- Approved: 2026-12-13, the user's pick, "Main product only (Recommended)".

### After a Retry, the notes of the steps it didn't rerun are gone until the next nightly run
- Kind: known limitation.
- What the operator sees: the Updates card reads `update.service`'s last run, and a Retry reruns only the failed
  steps, so the notes the night's run printed for its other steps (firmware available, a new major version left alone)
  close about 20 minutes after the Retry (two of the card's 10-minute runs) and come back with the next nightly run.
- Why: the card reads one run, the last; keeping a whole run's notes across a later partial run would be state kept
  between runs. The scripts could print their read-only checks (firmware, a version check) outside the step gate so
  they show after every run, but notes from steps that upgrade would still be gated. Retries are rare: 5 causes of a
  failed run in about 190 runs on the fleet this was built for, 2026-11-01 to 11-22.
- Revisit when: a Retry hides a note the operator needed.
- Approved: 2026-11-22, chief's decision C196 (not the user's words; the user may reverse it): Q49's option A, a known
  limitation with a README line.

### A note's Dismiss can't be taken back
- Kind: known limitation.
- What the operator sees: there is no Undo. A tool's note dismissed by mistake (one tap, no confirm) stays off the
  page, its card and its host's colour, the count, `hk`, the TUI and the digest (its case stays under Closed), and its
  buttons go with it (a pending-reboot note's Reboot; the Tools list and `hk run reboot --host H` still reboot), until
  its tool reports it in other words or at another level, or stops reporting it for two runs and then reports it again.
- Why: no Dismiss in housekeepd has an Undo; one would be a tap and a state of its own.
- Revisit when: a note dismissed by mistake is needed back.
- Approved: 2026-12-02, chief's decision C393 (not the user's words; the user may reverse it).

### A hog's note has no Dismiss
- Kind: known limitation.
- What the operator sees: a note about a process using a lot of CPU or memory (a hog, such as a process at 174% of a
  core) has no Dismiss, on its row or on its hog case. Its row links to that case, whose page has Look into it while
  the agent is on and Claude hasn't started on it. It goes by itself once the process calms down.
- Why: a hog's words carry the sample's share and the process id, so a Dismiss kept while its words stay the same
  would last one run; and a hog's case can push (the local model may push it), so the reason a note's Dismiss is safe,
  that a tool's note never pushes, doesn't hold for it.
- Revisit when: a hog the operator knows about stays on the card for days.
- Approved: 2026-12-02, the user (through chief): Q78, "Accept it (Recommended)".

### A look opened at a detector's warn has no Dismiss, and Resolve does not close it while the warn shows
- Kind: known limitation.
- What the operator sees: a look opened with Look into it at a warn or a fail is the operator's own and closes on their
  Dismiss or Resolve, except at a finding of kind `detector` (of the shipped tools, only disk-trend's warn "fills in
  about N h", at 3 to 24 hours to full). There the look becomes the detector's own case once the warn has shown in two
  runs in a row, and closes as a detector's case does (when its finding clears, for one) or when a Resolve check finds
  the finding gone: it has no Dismiss, and Resolve does not close it while the warn shows. disk-trend judges a 6-hour
  slope, so after a clean-up its check may still find the warn for hours (not measured).
- Why: a detector's case opens by itself and never pushes. Keeping it closed while the same warn shows would need the
  detector's rule to remember that a person closed it (state per finding, as a dismissed note keeps), and closing only
  the look would bring a new detector case at the next sighting, again with no Dismiss.
- Revisit when: such a case is seen to bother the operator.
- Approved: 2026-12-08, chief's decision (not the user's words; the user may reverse it).

### A Claude turn's restart that is no fix is refused
- Kind: known limitation.
- What the operator sees: a Claude turn's `hk run` of a restart that is no fix (a unit that stops or isolates the
  host, a unit on the site's no-restart list, or any unit while that list can't be read; README, "Units whose restart is
  no fix") is refused with the refusal's words, and gets no prompt of housekeepd's own. If a prompt of Claude Code's own
  comes up for that command (none seen: the only prompts seen for such a restart came from an ask rule the core no
  longer has) and the operator allows it, it is refused all the same: the operator runs it by
  hand (`hk run`, or the page's Tools list). Written so the environment is cleared (`env -i hk run unit-restart ...`,
  `sudo hk run ...`), or posted with the CLI token a root turn can read to any route that token reaches (`/api/run`
  among them), such a restart reaches housekeepd as if the operator had typed it, and runs with no prompt from housekeepd's rules (the classifier still
  judges the command in `auto`; the old rule asked on it); an honest turn has no reason to write that, and a root turn
  can restart a unit with `systemctl` anyway (the approved "The agent runs as root" entry). A turn's `hk run` of a
  `person_only` tool (the shipped `reboot`) is no part of this: it runs as any `hk run` does, and the classifier judges
  it (the "Every turn in auto" entry).
- Why: an Allow is a person's yes to a command's text, and housekeepd cannot tie it to a run that command makes without
  reading the text as a shell would; two reviews found every such reading wrong in some spelling (design.md, "A turn's
  run of a tool only a person starts"). The operator's own run, by hand (`hk run`, or the page's Tools list), is the one way
  housekeepd lets a restart that is no fix run (a turn that clears its marks, or posts the endpoint itself, reaches the
  door as typed, as the entry says), and
  the site's notes tell turns never to restart those units.
- Revisit when: such a refusal is seen, or a turn is seen to clear its environment to restart one.
- Approved: 2026-12-08, the user (through chief): "Known limitation (Recommended)"; 2026-12-13, the user (through
  chief), of this text: "Accept (Recommended)", the option's text: "Accept as a known limitation naming both: the
  plain refusal and the two routes around housekeepd's own rules." (The 2026-12-08 approval is of the earlier
  wording. The list of routes the CLI token reaches is no new approval: it follows the approved "The agent runs as root"
  entry's 2026-11-04 approval, whose text says a turn could "read the token".)

### Only the compose containers of a host whose update script reads holds are weighed and can be held
- Kind: known limitation.
- What the operator sees: the scout weighs before the update run, and can hold, only the compose containers of a host
  whose update script reads the hold file (see README "Holding a container back"). Every other update (every
  distribution's packages, other hosts' containers and tools, npm and uv tools, AUR builds, release downloads, an
  appliance's own updater) runs as it would without the weigh, and the scout reads it only after the fact.
- Why: on the fleet this was built for, nothing measured there was harm a hold would have stopped: 1,556 distribution
  package changes in 16 nights broke nothing known, no failed run in 22 days was a bad package, and the other harms
  measured (a model server that changed its options, the update script's own steps) are answered by that step's test
  and roll-back and by fixes in the script; each other update script would need a hold reader of its own.
- Revisit when: a harmful upgrade of one of them is found that a reading before the run would have caught.
- Approved: 2026-12-01, the user (through chief): Q70, "Approve all eight (Recommended)", this entry named in the
  question.

### An exposed container is never held
- Kind: known limitation.
- What the operator sees: a release of an exposed container that needs work before it starts is installed that night
  like any other: its hold is refused (`hold_exposed`). Exposed is as the inventory counts it: a listener beyond
  loopback and the tailnet, a tunnel to it, or a VPN interface in its network (`exposed:vpn/*`, whether or not the VPN
  forwards a port or anything in it listens), as of the inventory's last whole read. A container with no VPN interface
  in its network that only a reverse proxy on its host reaches (the proxy listens beyond loopback and the tailnet, the
  container itself doesn't) is not counted exposed while the inventory knows where every tunnel leads, so it can be held
  (while it doesn't, for example a tunnel's config unread or no tunnel-programs list, every container with an address of
  its own counts exposed).
- Why: an exposed service's security fixes must not wait. The user, 2026-10-22: "in this day and age, cve is popping
  out left and right, I want all of my stuff updated asap. if something broke because of that then I will need to ask
  agents for help then".
- Revisit when: such a release breaks one, or a container reached only through a proxy is held.
- Approved: 2026-12-01, the user (through chief): Q70, "Approve all eight (Recommended)", this entry named in the
  question; the sentence on a container behind a proxy: 2026-12-02, chief's decision C392 (not the user's words; the
  user may reverse it); a VPN interface in its network counting as exposed, whether or not the VPN forwards a port or
  anything in it listens: chief's decision, 2026-12-05 (not the user's words on holds; the user may reverse it), reading
  the 2026-12-01 approval with the user's answer of 2026-12-05 on a VPN container's listeners, "count it as exposed.",
  on the option "count every listener beyond loopback in a container whose network has a VPN interface (tun or wg) as
  exposed, named `vpn` (a few lines; a false label wherever no port is forwarded)."

### A hold delays the held container's security fixes too
- Kind: known limitation.
- What the operator sees: a held container keeps its old image for the nights it is held (at most 7 in a row), and so
  waits for every security fix the new image carries: a fix for a CVE that no feed knows of, and a fix for a CVE a
  feed lists that is not known to be exploited. Of its CVE findings, only an open known-exploited or exposed one
  refuses its hold (`hold_cve`).
- Why: a hold is for a release that would lose data or leave the container down tonight; the user's pick of
  2026-11-26 refuses a hold on a container with an open known-exploited or exposed CVE finding, and on an exposed
  container.
- Revisit when: a held container is found open to a CVE whose fix it waited for.
- Approved: 2026-12-01, the user (through chief): Q70, "Approve all eight (Recommended)", for the fixes no CVE feed
  knows of; the fixes for listed CVEs not known to be exploited: 2026-12-02, chief's decision C390 (not the user's
  words; the user may reverse it).

### A CVE finding or an exposure that appears after the weigh doesn't end that night's hold
- Kind: known limitation.
- What the operator sees: a hold's door (`hold_exposed`, `hold_cve`) is asked only when the hold is written. If, after
  that and before that night's update run, the CVE watch opens a known-exploited or exposed finding for the held
  container, or the inventory starts counting it exposed (a new tunnel, published port or VPN interface), the hold
  stands: nothing releases it by itself (the Updates card's Upgrade now does, by hand). That night's run leaves the
  container on its old image, and while that finding or exposure stands the next night's look can't hold it again, so it
  updates a night late. On the fleet this was built for, that is the two hours between the 01:00 look and the 03:00 run.
- Why: a hold is checked once, when it is written, and covers one night; ending it early needs a part that watches
  every finding and inventory read for held containers.
- Revisit when: a held container is seen to wait a night for a fix this way.
- Approved: 2026-12-02, the user (through chief): Q80, "Accept it (Recommended)". A VPN interface among the exposures
  that can appear: chief's decision, 2026-12-05, the same reading as for "An exposed container is never held" (not the
  user's words on holds; the user may reverse it), reading that approval with the user's answer of 2026-12-05 on a VPN
  container's listeners, "count it as exposed."

### A release published after the weigh is installed that night unweighed
- Kind: known limitation.
- What the operator sees: a release published between the scout's look (`[scout] at`) and that night's update run is
  installed that night without being weighed; the next night's look reads it only against the release after it. On
  the fleet this was built for (the look at 01:00, the run at 03:00), one container's release was published about half
  an hour before the run.
- Why: the look's holds have to be written before the run starts, with room for a look that starts late.
- Revisit when: a release published in that gap is seen to break a container.
- Approved: 2026-12-01, the user (through chief): Q70, "Approve all eight (Recommended)", this entry named in the
  question.

### The weigh checks only a container's mount points against upstream's install file
- Kind: known limitation.
- What the operator sees: the weigh sets a container's mount points beside upstream's install file at the new
  revision. Any other change upstream makes (to the environment, to the ports) is noticed only if the scout reads it in
  upstream's notes or in what changed in the install file. If the container then won't start, the update step fails
  only where the update script checks its containers after it, as on a night without the weigh.
- Why: `container-updates` reads the mount points inside a container, never an environment value or a host path, so
  no secret is read.
- Revisit when: a container is found down after such a change its notes didn't name.
- Approved: 2026-12-01, the user (through chief): Q70, "Approve all eight (Recommended)", this entry named in the
  question.

### The weigh is a model's judgment and misses things
- Kind: known limitation.
- What the operator sees: a change that neither upstream's notes nor its install file show (a renamed setting) passes
  the weigh and installs that night. When the scout can't tell what the new version is (no labels, no notes), it
  doesn't hold it.
- Why: the weigh reads what upstream publishes; it doesn't run the new version.
- Revisit when: a miss is found that a reading of what upstream publishes would have caught.
- Approved: 2026-12-01, the user (through chief): Q70, "Approve all eight (Recommended)", this entry named in the
  question.

### A night whose scout look could not run, or held too late, goes unweighed
- Kind: known limitation.
- What the operator sees: when the scout's look opened but could not run or failed (a usage limit, a failed turn, an
  open prompt; 3 of 16 looks measured from 2026-11-07 failed or came late), or its holds came after that night's update
  run had started (refused, `run_started`), the containers it had not held install as they did before the weigh, and
  only the scout's case shows it. Holds it wrote before then still stand. A night with no look at all (the agent off,
  or the scout's notes file unreadable, from `[scout] at` to the end of that day) opens no case: the page's scout
  line says why it isn't looking, but nothing says that night went unweighed.
- Why: the update run doesn't wait for the look, so a failed or late look delays nothing.
- Revisit when: a night goes unweighed and its updates break something the weigh would have held.
- Approved: 2026-12-01, the user (through chief): Q70, "Approve all eight (Recommended)", this entry named in the
  question; the night with no look: 2026-12-02, chief's decision C391 (not the user's words; the user may reverse it).

### Two running compose containers on one image reference can't be held
- Kind: known limitation.
- What the operator sees: a hold of a container that another running compose container shares its image reference
  with is refused (`shared_image`): the other's pull would move the held one's tag too, and compose would recreate the
  held one with its stack. Both update as tonight.
- Why: holding both needs a hold that names several containers.
- Revisit when: a stack on a host whose update script reads holds shares an image reference.
- Approved: 2026-12-01, the user (through chief): Q70, "Approve all eight (Recommended)", this entry named in the
  question.

### Some stops read as read-only on purpose, and some read-only set-ups read as a stop
- Kind: known limitation.
- What the operator sees: the host card reads a stop from a filesystem's own options in the mount table, and for the
  types in `RO_ON_ERROR` that sign can be only a plain `ro` while the filesystem's mounts say `rw` (the comment above
  `RO_ON_ERROR` in `tools/host/run` gives each type's kernels and sources). Three cases fall outside what that reads
  right:
  - A stop missed: a stopped filesystem whose own options say `ro`, with one of its mounts already read-only on its
    own (an operator's read-only bind, a read-only btrfs subvolume such as a backup snapshot), reads as read-only on
    purpose; so does a vfat mounted `nfs=nostale_ro`, remounted writable by hand, then stopped. It gets no finding and
    is not measured.
  - A fail on a set-up made on purpose: `readonly:<mount>`, "is read-only though mounted read-write, so its writes
    fail", true but no fault, until the filesystem is unmounted or remounted `ro`. It comes with an ext4 or ext3 with
    the read-only feature, or an ext2, ext3 or ext4 of a revision above its driver's, mounted without `ro`; with `mount
    -o ro=fs` or `remount,ro=fs` (util-linux 2.41); with a `umount` of a process's own root, which the kernel turns
    into a read-only remount; and with an emergency remount (the system-request key `u`).
  - Other types: ocfs2 (by default), gfs2, hfs, hfsplus, ufs and affs also set `ro` on an error and are not in the list
    (hfs, hfsplus, ufs and gfs2 force `ro` at mount with no error too). A stop of one gets no finding, and the
    filesystem is not measured, as one read-only by its nature is not.
- Why: the mount table shows a stop and a deliberate read-only state as the same `ro`. Telling the first case from a
  deliberate `mount -o remount,ro` needs what was writable on the last run, which is state the host tool keeps none of,
  and would still miss a stop during the mount itself. Dropping the plain `ro` sign would end all three cases, but then
  every stop it shows (a vfat boot partition's, an older kernel's ext4) would leave the card without a word.
- Revisit when: one of the three is seen on a real host.
- Approved: 2026-11-23, chief's decision C222 (not the user's words; the user may reverse it): Q57's option A, the
  three cases as known limitations with a README line.

### An ext4 stopped on a kernel that prints neither `emergency_ro` nor `shutdown` is not shown as stopped
- Kind: known limitation.
- What the operator sees: no `readonly:` finding, and the filesystem stays on the host card as a disk, with its fill.
  This is an ext4 on a kernel that prints neither word, stopped by an error (where the kernel no longer sets `ro` after
  one) or shut down (by hand, or by the kernel when its disk goes away); the comment above `RO_ON_ERROR` in
  `tools/host/run` gives the kernels. One an error stopped has its `fserrors:<mount>` warn, "has recorded N errors since
  its last check (fsck)", which says it has errors, not that it stopped (on a writable block device: the kernel records
  no error on a read-only one); one shut down shows no stop, only its `fserrors:` warn if it had recorded errors.
- Why: on those kernels the stop itself leaves nothing a reader can ask without writing (kernel source: a shutdown
  sets a flag and no `ro`); the error that caused it leaves the count (on a writable block device). ext4's count of recorded errors,
  `/sys/fs/ext4/<name>/errors_count` (`<name>` the kernel's name for the device), is a finding of its own (`fserrors:`),
  but a count above 0 means the filesystem has had errors and needs a fsck, not that it stopped: probed on a 7.0
  kernel, it rises under `errors=continue` while the filesystem stays writable, stays until a full fsck, and stays 0
  after a shutdown by hand.
- Revisit when: a watched host with an ext4 moves to a kernel that prints the words (6.15 or later, or a distribution
  kernel that took them), or such a stop is seen on a real host.
- Approved: 2026-11-23, chief's decision C219 (not the user's words; the user may reverse it): Q59's limitation, a
  known limitation with a README line. The error count as a finding of its own was decided after it: the user's pick
  of 2026-11-26, "Build it (Recommended)" (Q59's option A, `fserrors:`).

### A filesystem that gives no readable sign of a stop looks healthy after one
- Kind: known limitation.
- What the operator sees: no `readonly:` finding; the filesystem stays on the host card as a healthy disk, with its
  fill, after:
  - an exFAT shut down;
  - a btrfs shut down (a shutdown btrfs has from 6.19);
  - a stop of an f2fs on a kernel without `/sys/fs/f2fs/<name>/stat/cp_status` (in 6.1's source, not in 5.15's);
  - a stop of an f2fs whose disk the kernel then removed, where it was mounted from `/dev/root` (a root the kernel
    mounted itself) or from a `/dev/disk/by-*` link.
- Why: for the first three the kernel gives nothing to read (exFAT's and btrfs's shutdowns set a flag and no `ro`, and
  nothing the tool reads shows that flag; the older f2fs has no such file). For the last, the flag file sits
  under the device's kernel name, which the tool finds from the device's link or the mount's source, and neither gives
  it once the disk and its link are gone. The comment above `RO_ON_ERROR` in `tools/host/run` gives the sources.
- Revisit when: one is mounted on a watched host.
- Approved: 2026-11-23, chief's decision C220 (not the user's words; the user may reverse it): Q60's option A, as
  written, with a README line; the card does not mark an f2fs whose flag file it can't find as not looked at.

### A shut-down XFS at an off-limits path is not seen
- Kind: known limitation.
- What the operator sees: an XFS mounted at a path in the host's `off_limits` list (in `hosts.toml`) that shuts down
  gets no `readonly:` finding.
- Why: an XFS shows a shutdown only by a `stat()` of its mount point answering EIO, and the tools never touch an
  off-limits path: the list exists for paths whose reads can wake every sleeping disk behind them. A probe on a 7.0
  kernel showed that a `stat()` of a healthy XFS mount point reads no disk, so the tool could ask off-limits XFS mount
  points too, but that would bend what the list promises.
- Revisit when: the operator wants these stops seen, or a sign of an XFS shutdown appears outside the mount.
- Approved: 2026-11-23, chief's decision C221 (not the user's words; the user may reverse it): Q61's option A, as
  written, with a README line; off-limits paths stay untouched.

### While a FUSE daemon holds a request it took and never answers, one host-card process per such filesystem stays stuck
- Kind: known limitation.
- What the operator sees: the mount reads `unread:<mount>` ("no answer") and the rest of the host card goes on, but one
  process of the host tool's interpreter (run as `-I -S -c …` with the mount's path) stays per stuck filesystem, in
  uninterruptible sleep (it adds 1 to the load average), about 8 MB, until the daemon answers or dies, or the kernel
  cuts the connection off; then it is gone at once (probed: 0.02 s). A run begun within `DISK_READ_S` (20 s) of the
  stuck ask (a hand run, a Resolve check) leaves one more, and so does the first run after an upgrade of the
  interpreter's file, or after a restart that gives the tool another mount namespace (housekeepd's own unit sets
  none). On the hub the process sits in housekeepd's control group, so a restart of housekeepd during such a hang is
  expected to wait for systemd's stop timeout, possibly more than once (not measured).
- Why: the kernel doesn't let a caller leave a request the daemon has taken: the caller stays in the kernel past
  SIGKILL (v7.0.14 `fs/fuse/dev.c`, and probed on a 7.0 kernel). Only the daemon's answer or death, or the kernel's
  own cut-off, ends it. The kernel's FUSE request timeout (none by default) would cut it off too, but it ends the whole
  mount once a request passes it, so it needs a number from that filesystem's real request times, and the core sets
  none. Earlier versions left one 25 MB stuck process every minute instead, and the whole host card stopped updating.
- Revisit when: such a process is seen on a real host, or the operator wants the kernel's timeout.
- Approved: 2026-11-23, chief's decision C218 (not the user's words; the user may reverse it): Q64's option A, as
  written, with a README line; no kernel timeout set.

### The upgrade that gives each mount a metric name of its own renames some mounts' disk metrics once
- Kind: known limitation.
- What the operator sees, once, at that upgrade: a mount's disk metrics (`disk_pct.`, `inode_pct.`, `disk_gap.`) get
  new names if its path (as mountinfo gives it, with no empty part) holds a character other than ASCII letters, digits
  and `/` (an `_`, a `-`, a space), if its slug is over 54 characters, or if it is `/root`. Its old series stops and a
  new one starts (the store keeps the old one, and `hk history` reads either). `disk-trend` judges it after 4 h of
  samples, and until then prints `unknown [disk-fast:<new name>]` for it where it is at 80% or more. An open "fills in
  about N h" under an old name no other mount keeps is held by `unknown` lines while its last sample is in the 6 h
  window (if that was at 80% or more), then closes. Where two mounts shared a name before and one keeps it, for up to
  6 h `disk-trend` can print a false "fills in about N h" for the keeper where it is at 80% or more. `docs/design.md`,
  "The disks' metrics and `disk-trend`", has the whole rule.
- Why: an alias from each old name to its new one would be code and state kept for good, for a few hours once.
  Deployed with no `disk-fast:` finding open and no two mounts on a host whose old names match, the upgrade costs only
  the 4 h.
- Revisit when: the names change again.
- Approved: 2026-11-23, chief's decision C217 (not the user's words; the user may reverse it): Q66's option A, as
  written, with a README line.

### A refusal with no kind of Claude Code's own is labelled "blocked by a rule"
- Kind: deferred.
- What the operator sees: a tool call that Claude Code refused gets one `agent` line, from the `permission_denied`
  event it sent (a call a deny rule or the classifier stopped) or, at the turn's end, from an entry of the result's
  `permission_denials` list (a Read a rule stopped shows only there). Its label comes from the event's or the entry's
  `decision_reason_type` alone (`blocked by the classifier`, `stopped by a hook`, `blocked by the permission mode`; any
  other type, or none, reads `blocked by a rule`), and its tail is Claude Code's own reason, from whichever reason
  fields it carries (`decision_reason`, `decision_reason_type`, `decision_reason_code`, `hook_asked`, `blocked_path`);
  one with none has no tail. So an event or an entry that carries no type reads `blocked by a rule: ...` whatever kind
  of refusal it was: a call auto mode could not check, one its classifier stopped or one a hook stopped is worded the
  same. The line of a `permission_denials` entry is written only while stdin is open: once it has closed, a call that
  failed because no prompt could be sent is no block.
- Why: which field says what kind of refusal an event or a `permission_denials` entry was, when its
  `decision_reason_type` is missing, is not yet known (an entry's fields are known only from Claude Code's text), so the
  label for one with none would be a guess. The journal has a line with each entry's keys and their types
  (`key_names`), so the real list is read from the first turns that have entries.
- Revisit when: the change that logs those key lines is live and a week of them is in the journal: read the
  `permission_denials` key lines, then label each refusal from the real fields.

### `agent_refusal`'s spelling checks guard no rule now
- Kind: deferred.
- What the operator sees: under `HK_AGENT` (every Claude Code turn's `hk`), `hk` refuses a verb not in lower case, an
  option before the verb (`--socket`, `--token-file`) and an `hk tool` line with its verb after the name, each with a
  reason and exit 2. They were written so that the `hk <verb>` ask rules could not be dodged by respelling; those rules
  are gone and no deny names an `hk` word. A verb that is quoted or escaped reaches the CLI as the same verb, so it
  only misses an allow rule and goes to the mode (the classifier in `auto`); the three that the CLI checks are refused
  with exit 2: a turn that writes `hk STATUS` is refused for nothing a rule needs.
- Why: taking the three checks out changes what the CLI does under `HK_AGENT` and touches their tests, the first two
  sentences of the agent prompt's line on spellings, the README's and the design's descriptions of them and a lessons
  entry: a change of its own, which this branch (the removal of the ask rules) leaves for the next one.
- Revisit when: right after this branch merges: the next change removes the lower-case verb, option-before-verb and
  verb-first checks of `agent_refusal` (`hkcore/cli.py`) with their tests and those sentences, and adds the lessons line
  for a CLI behaviour under `HK_AGENT`.

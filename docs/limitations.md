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
- Why: the button must carry the code to the phone, and pushes go through the ntfy topic. Closing this would need a
  private topic or an access token.
- Revisit when: pushes move to a private topic, or to an access token.
- Approved: 2026-11-03, "Accept as a limitation (Recommended)"; 2026-11-04, the user: "Reword to include offers
  (Recommended)"; 2026-11-04, "Command on the push (Recommended)".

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

### A typed conversation in auto isn't guarded against planted text beyond the model's own judgment
- Kind: known limitation.
- What the operator sees: a typed turn that reads a planted log line has only the model's judgment and the classifier
  in the way, and a probe saw the classifier pass `curl … | sh`. A plain `ssh host systemctl restart x` takes no tap
  there either.
- Why: it is what the user's terminal sessions do. Making any conversation with outside evidence strict would mean
  many more taps.
- Revisit when: a typed turn is seen to follow planted text.
- Approved: 2026-11-04, "Accept, write it down (Recommended)".

### The agent runs as root, and its rules narrow it without walling it in
- Kind: known limitation.
- What the operator sees: the permission patterns cover what Claude usually writes, not `sh -c`, an interpreter or
  `env -u HK_AGENT`. A determined agent could edit installed tools, read the token, or send forged page headers to the
  socket.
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
- What the operator sees: inside a case's fold of a triage tool's output, a planted line could draw a coloured span or a
  status row, such as a green row inside a failing case. It can never draw a button. Claude's conversation lines, and a
  capture's excerpt, are plain text.
- Why: those colours, charts and images are what makes tool output readable, and nothing there can be tapped.
- Revisit when: a planted row misleads someone.
- Approved: 2026-11-05, "Accept, write it down (Recommended)".

### What becomes of a process's end is decided in three functions
- Kind: deferred.
- What the operator sees: nothing. `_finish`, `_hold_words` and `_abandon` each work out what happens to the words left when a Claude Code process ends, and the rule about typed words lives in five places, so a change to it has to be made in each.
- Why: this code has just passed its hardest tests, among them 0 of 4496 words lost in randomized restarts; reworking it now risks more than the 40 or so lines it would save.
- Revisit when: this code next needs a change.
- Approved: 2026-11-05, "Later, write it down (Recommended)".

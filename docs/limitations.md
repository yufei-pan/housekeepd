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
  applied, and it works until it is used or 24 h pass.
- Why: the button must carry the code to the phone, and pushes go through the ntfy topic. Closing this would need a
  private topic or an access token.
- Revisit when: pushes move to a private topic, or to an access token.
- Approved: 2026-11-03, "Accept as a limitation (Recommended)"; 2026-11-04, the user: "Reword to include offers
  (Recommended)".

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

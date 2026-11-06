# How housekeepd works

This is the inside view, for someone changing the code. The README covers installing and using it.

## The pieces

    bin/housekeepd     the daemon: loads the config, the hosts and the tools, starts the threads below
    hkcore/config.py   housekeepd.toml and hosts.toml
    hkcore/toolspec.py tool folders, the overlay, tool.toml, params
    hkcore/runner.py   runs one tool on one host (locally or over ssh)
    hkcore/blocks.py   reads the markdown a tool prints
    hkcore/engine.py   the schedule, findings, the security baseline, Expected, status JSON
    hkcore/cases.py    the CaseBook: cases, push decisions, fixes, notes, the inbox and the daily look
    hkcore/triage.py   the triage protocol and its worker; hkcore/llm.py is the HTTP client
    hkcore/notify.py   ntfy pushes, the rate limit, the daily cap, the digest
    hkcore/scrub.py    secret patterns out of anything that leaves the machine
    hkcore/store.py    the SQLite history
    hkcore/web.py      the HTTP API on a unix socket, and the page's files
    hkcore/cli.py      hk and hwstat; hkcore/term.py draws for the terminal
    hkcore/agent.py    AgentRunner: drives the Claude Code CLI, one conversation per case
    hkcore/agentrules.py  what Claude Code may do and is told: its settings, its system prompt
                       (hkcore/agent-system.md) and the daemon's messages to it
    web/               the page (plain JavaScript, no build step)
    tools/             the public tools; tools/_lib/hktool.py is their helper
    watchdog/          hk-watchdog, which runs on another host

The core needs Python 3.13 and only the standard library. Everything that runs on a watched host (the tools,
`hktool.py`, the runner's wrapper and the watchdog) stays Python 3.9, so older hosts work.

The daemon runs these threads: the tick (every second), the cases (5 s), the notifier's pump (15 s), the daily
look and the digest checks (60 s), store thinning and output cleaning (hourly), one triage worker, the web servers
and a pool for tool runs. The agent's tick runs every second too, and each live Claude Code process has a reader
thread and a stderr thread.

## Tools

A tool is a folder: `tool.toml`, an executable `run`, and any data files. `toolspec.load_tools()` reads every
folder at start. A tool with a bad `tool.toml` is kept as a broken tool with its error, so the page can show it.
`hk list` and `/api/tools` give each tool's `layer`: `repo` (from `paths.tools`) or `agent`, and `replaces`: the names of
the tools it turned off, which removing it turns on again.

The keys: `title`, `description`, `card` (false, true or `"per-host"`), `order`, `every`, `timeout`, `changes`,
`host`, `user`, `run_on`, `auto`, `label` and `[params]`.
- `auto = true` (needs `changes = true`) lets an approved safe-list entry run the tool on its own; `label` is the
  words for its fix button, such as `"Restart {unit}"`, with each `{param}` filled from the button's arguments.
- `host` is a name, a list, `"all"` or `"any"` (the caller picks). With no `host`, the tool runs on the host marked
  `local = true`. With no local host that is an error on the tool.
- A tool with `changes = true` is never scheduled. It runs only from a tap, `hk run`, or a checked fix.
- `run_on = "local"` runs every host's instance on the hub, for tools that read housekeepd's own history.
- Durations are tolerant: `60s`, `5 min`, `1h30m`, `2 days`.
- Params are typed (`date`, `int`, `number`, `text`, `bool`, `choice`, `host`). `toolspec.resolve_args()` checks
  every argument before a run, from any caller. A param named `expected` is filled by the engine on every run.

**Running a tool** (`runner.run_tool`). The core builds a tar in memory: `off-limits.txt` (the host's list from
`hosts.toml`, written even when empty, and a tool fails closed without it), the `_lib` files, then the tool's own
files. A tool file wins a name clash with a `_lib` file; neither can replace `off-limits.txt`. `tool.toml` itself is never in the tar. The tar goes on stdin to `runner.WRAPPER`, a small Python 3.9
program passed with `python3 -c`, locally or through `ssh -o BatchMode=yes`. The wrapper unpacks it in a temp
folder, runs `run` in its own session with the arguments as `key=value`, kills the whole process group at the
timeout, and reports the run's rusage on stderr. Output is capped at 1 MiB.

Exit codes: 0 is a whole run; 3 means one of the tool's sources did not answer (findings it printed count, but
none closes for being missing); 124 is a timeout; 255 from ssh is an unreachable host. Anything else fails the run.

**Retrying a failed update** (`update-retry`, README "Retrying a failed update"). The Updates card's `update:<unit>`
finding carries a Retry button with the unit and the raw failed steps as a canonical JSON array
(`hktool.steps_arg`): at most 10 names of 1–120 characters, no control characters, or no button at all. So a
safe-list entry approved for one set of failed steps matches only a run that failed at exactly those, and a planted
`!! x failed` journal line changes the arguments, so nothing auto-runs. `hktool.retry_refusal` withholds the
button (and `update-retry` refuses) on a host with the rebooting updater, for what the site's `update-retry.txt`
skips, and for `update.service` with no named step unless a `whole` rule allows it. The tool hands the steps to
the update script through `/run/housekeepd-update-only`, which it writes just before `systemctl start` and removes
after it in any case. The script deletes it on reading and trusts it only for its own unit within 120 s, so no
state outlives the one run.

## The markdown stream

A tool prints markdown. Fenced blocks with these info words are data (`blocks.py`, `web/md.js`, `term.py`):

- `status`: one finding per line, `<level> [<key>] <text>`. Levels are ok, note, warn and fail (and tolerant
  synonyms). The info string may add a kind (`security`, `hog`, `detector`), `hold=` and `known=`.
- `metrics`: `<name> <number>` lines, stored as history.
- `chart`: JSON, either a history chart (metrics from the store) or data the tool computed.
- `log`: lines shown as they are, in a box.
- `action`: a button, `{"label", "tool", "args", "for"}`. `for` ties it to a finding's key, which makes it that
  finding's fix.
- `image`: a PNG or JPEG in base64. `images.py` decodes it into the run's output folder and puts a markdown image
  in its place, so the base64 never reaches the store or the API.

Fences follow CommonMark, so a block inside a `log` fence is text. Inline `{{level:text}}` spans colour card text
on the page and in the terminal; pushes and the digest get the bare text.

`renderMarkdown` has two narrower readings, for text that must not look like the page's own:

- `{textOnly: true}`, for what Claude says in a conversation: every fence is plain code (`status`, `metrics`, `chart`,
  `log` and `action` alike), `{{level:text}}` stays as written, and with no `runId` there are no images. Links stay,
  through `safeHref`.
- `{runId, noButtons: true}`, for a timeline fold, whatever the line's kind: an `action` fence is plain code and
  draws no button, even when a planted one sits in triage's tool output. Markdown, images and the other blocks stay, and a
  `chart` fence is drawn (`foldEl` fills it, as a card's is). A button comes only from a tool run's own output and from
  the fields the server sends. One fold is raw text instead: a capture's excerpt (an `opened` line with a detail) is log
  lines from outside that no tool shaped, so it is a `<pre>` set as text, like a `claude-tool`'s.

## The agent layer

Tools Claude Code wrote and the user approved live in `paths.agent_tools` (by default `agent-tools` beside the
database). That folder is not in `paths.tools`, so nothing merges: `toolspec.load_agent_tools()` loads each subfolder as
a whole tool with `layer = "agent"`, and `_lib` stays shared from `paths.tools`. Dot and `_` folders are skipped. A
folder with a repo tool's name is skipped with a log line, and the repo tool wins. An approved tool is loaded from its
row as well as from the folder listing, so one whose folder was deleted by hand, or whose whole `agent-tools` folder is
gone, is a broken tool, never a quiet departure; deleting its row (`hk tool rm`) is what removes it. A folder that
can't be listed is logged, and the start goes on: each approved tool loads from its own folder as usual, and is broken
only if that can't be read either.

**The digest.** `toolspec.folder_digest()` is `sha256:<hex>` over every entry below the folder, sorted by relative path,
dot names and `__pycache__` included: a file by its path, `mode & 0o777` and bytes, a symlink by its path and target,
a subfolder by its path. `tool_files` drops `tool.toml`, so it is not used here. The `agent_tools` table keeps each
approved tool's digest, who approved it, when, its case and its proposal.

**The tamper check.** At each load and before each run (`Engine._verify_agent_tool`, first in `_run`) an agent tool is
hashed against its row. A different digest, a folder that is gone or one that can't be read makes it a broken tool,
"changed since you approved it", and a folder with no row at all one that was "never approved"; the housekeepd card
shows either through `broken_tools`. It isn't scheduled and
`hk run` is refused. A broken tool keeps its findings, as any broken tool does. Only the folder matching its row again
brings it back, at the next load.

**Reload.** `Engine.reload_tools()` loads outside the engine lock, then updates the one dict the engine, the CaseBook and
the safe list share, in place under the lock: update first, delete what left after, never `clear()`, or `_auto_work`
hitting an empty window would push and pause a safe-list entry. A new card has no due time, so it is due at once, and a
tool that left loses its due times. `_close_departed` then closes a removed card's findings. A failed load keeps the
old dict and says why in the answer; the change is live from the next start. Readers that walk the dict in Python
(`_tool_named`, `triage.find_tool`) walk a `list(...)` of it.

**Proposals (`hkcore/proposals.py`).** `hk tool propose <folder>` reads the folder and refuses, by path, a symlink at
any depth, anything but a plain file, and what isn't UTF-8. It POSTs a file map to `/api/tools/propose`, the one route
with a 512 KiB body limit. The server checks the name (`[a-z0-9][a-z0-9-]{0,40}`, and never a repo tool's), at most 32
files and 256 KB, files of printable ASCII and newline only (anything else is refused naming the file and line,
and a tool that needs other text writes an escape: this closes a tab, which prints as four spaces and which Python
reads to column 8, a carriage return, a bidi mark, an invisible or look-alike letter in one rule), no line ending
in a space (a shell's backslash and space reads differently from a backslash), no line over 500 characters, no run of
over 20 blank lines (padding that pushes code out of sight), a coding cookie (PEP 263: line one or two) that is utf-8
or ascii (`# coding: utf-7` makes a plain-ASCII comment read as code), relative paths of printable ASCII (no space),
at most 15 folders deep, with no `..`, dot names, backslashes or empty parts, that `replaces` names installed repo
tools, and that a `run` and a `tool.toml` load through `load_folder`. A bad proposal is a 400 with the reason and
leaves nothing behind. A good one is frozen in `paths.proposals/<id>` (0700, `run` 0755, the rest 0644), its digest
goes in the `proposals` row, and a `tool` case opens and pushes. An open proposal of the same name goes to `replaced`
and its case closes. The name `hosts` is refused: it is the core's own findings key for a whole host, so a tool's findings under it could never be
closed. `hk tool propose` also sends which files were executable where they were; the answer, and the review, note
each file other than `run` that was, or starts with `#!`, because only `run` is installed executable and a helper
called directly from it exits 126 after the approval, and each top-level file that Python runs by name: a
`sitecustomize.py`, or one named like a standard-library module (`json.py`, a `string/` package), since `run` has the
folder first on its path.

**The review** is `CaseBook.detail`'s `proposal` (a poll leaves it out), read from the frozen copy each time: plain
words at the top, the facts from the parsed tool (`facts`, and `facts_words`, the same as sentences, built once for the
page and `hk`, with `warn` on what acts on the hosts: `changes = false` is the tool's own word and nothing checks it,
so the sentence is `Says it only reads; housekeepd can't check that`, followed by `Claude can run it with no tap
through `hk read``, which any strict turn can; a tool that is scheduled gets `Runs by itself every <every> as <user> on
<hosts>`, and one on triage's belt `On triage's belt: the triage model can run it with no tap`, since each runs with no
tap once approved; an unscheduled one says `Has no schedule`; `hosts` follows `run_on = "local"`, and `any` says so), every file (with its `lines`, which the
fold's summary shows, so padding is seen before it is opened), the diff against the frozen copy of the last approved
proposal (never the installed folder, so a hand edit can't hide in it), for a swap the diff against the replaced
tool's overlaid files, and what follows. A file that changed with no hunk (an added empty file, a dropped final
newline, line endings only) has a line saying what changed. What the two versions share at the head and the tail is
taken off first (three lines of context stay), so one changed line in a long file still shows. When more than 1500
lines still differ the file is not diffed (difflib is quadratic): its line says so and `undiffed` lists it, so `hk
case <case>` prints it whole; a swap's files too large to diff against the replaced tool are listed too. A swap of a
tool that is already off (not by this tool's own swap) says that removing the new tool turns it on all the same, and
one of `housekeepd` says that broken and tampered tools then stop raising findings. What else a swap sets off is named
by `_follows`, from what already happens: findings are kept per tool, so the new tool's are new (a fix tool has none:
its card buttons disappear instead); a tool with stored items takes a fresh baseline, and whatever the new tool sees on
its first run, new or not, goes into it; each open security finding of the old tool is named by its text, its case
staying open under Needs you; a tool on triage's belt leaves it, and the new one joins only with a card and
`changes = false`; a safe-list entry for the old tool's card pauses at the swap, and one that names it as its fix hits
"can't run", which pushes and pauses. `hk case <case>` prints it.

**Approve** holds the engine lock throughout. The state must be `open` (410 otherwise) and the frozen digest must
match (409). A temp folder `.new-<name>` under `paths.agent_tools` is copied and chmodded and its digest checked
again; the old folder is renamed to `.old-<name>`, the new one renamed in, and the old removed. The row, one
`set_tool_off(x, "replaced by <name>")` per replaced tool, the case's close and `reload_tools()` follow, and the tool
is due at once. A failed reload says so in the answer, and the tool is live from the next start. A repo tool that took
the name since is a 409. Before the first rename a marker `.approving-<id>` (who, when) goes in the proposals folder,
and it goes after the case's close. `Proposals.recover()` at start finishes an Approve whose marker it finds and whose
installed folder is the proposal's (the row, the swap, the state and the close; each step repeats safely, so a crash
at any point ends the same, and the daemon tells the parent conversation once the agent has started, as a live Approve
does; a crash after the marker went but before the telling loses only that telling), renames back a `.old-<name>` that
has no `<name>` (a crash before the install: the old version is in place and the proposal open), and drops every other
`.new-*` and `.old-*`; it reloads if it changed anything. An open proposal that merely has the installed content, with
no marker, is never approved by a restart. `thin()`, hourly, removes frozen copies of proposals decided over 30 days
ago, except each tool's current approved one.

**Reject** closes the case with the reason. Dismiss on a `tool` case means Reject; `taps` leaves it out, since a tool case is
decided by Approve and Reject. After either decision the parent conversation (`HK_CASE`, sent as `case`) gets a strict turn through
`AgentRunner.tell`, once the engine's and the CaseBook's locks are let go, so a full stdin pipe or a slow spawn can't stall
`tick` or `status`. A parent case the user closed gets no turn (closing means done; the verdict shows on the tool's own
case); an open one does. A decision stands whatever becomes of that turn.

**Remove** is decided by the `agent_tools` row, never by the live tool, so a tool folded into the repo can still be removed:
its folder and row go and the repo tool stays. `clear_replaced_by` turns on what it replaced, and they are due at once. A
tool that was off loses its own row, unless a repo tool of that name owns the row now. A tool turned off by hand stays off.
A new version proposed without `--replaces` leaves what the earlier one replaced off, and its review says so. A folder
nobody approved (a crash, a hand) is removed too. With no row and no such folder: a repo tool is a 400 pointing at
`hk tool disable`, anything else a 404. On a local Monday the digest names the agent tools, `Only on this machine: a, b`.

**Off is a state, not a file.** A row in `tool_states` (name, why, `replaced_by`, who, when) turns a tool off, a repo or an
agent one; the folder stays, and `make install` leaves the row alone. `Engine._apply_tool_states()` sets each `Tool.off`
from the rows at every load, to `replaced by Y` or the why. A tool that's off isn't scheduled, has no card, isn't on
triage's belt or among its fixes, and `broken_tools` skips it; a run that ends after it went off opens nothing;
`_close_departed` closes its findings silently, before the rule that lets a broken tool keep them. A tool that was
removed (`hk tool rm`) is marked as off with the reason `removed`: it cured nothing either. Nothing got better, so their
cases close as "its tool is off: <why>" (an undecided auto-fix case too, never "the problem cleared"), except a security
case: nobody has reviewed it, so it stays open under Needs you with a line saying so (one not pushed yet pushes now,
saying its tool went off), and a tap ends it: Dismiss, or Expected while its item is known. An open security item is new
again when the tool comes back (its `seen` mark goes), and its finding then joins that case again with no second push. The close is marked on the finding's
row (`closed_off`, holding the reason), and everything reads that mark, not whether the tool is off now: the digest
leaves such a finding out of "Cleared" however the tool has changed since, and an auto-fix running or being checked
for one ends "unchecked" instead of worked (it counts as having run, for "at most once a day"). A card's fix button for
an off tool is dropped from the findings, the cases and the safe list's alert (`Engine._actions`), so it can't shadow
the model's fix; a run's own output still draws it, and a tap there gets `/api/run`'s 409 with the reason. `run_now`
raises `ToolOff`, a `LookupError` that `/api/run` answers with 409, so a tapped fix fails with those words; a
safe-list entry naming it as its fix hits "can't run", which pushes and pauses. A swap (not a plain off) also pauses the
entries of the tool's card, with "the card <name> is off: replaced by <new>": the new tool's findings are its own, so the
rule would otherwise sit active and dead. Undoing the swap turns the card back on; the entries stay paused until resumed. `hk tool disable <name> [reason...]` turns it off
(`off` too, any case; `hk` takes the verb and the name in either order, an agent's rules want the verb first), and so
does `POST /api/tools/<name>/disable` (the name is in the path). One reason is kept: disabling it again with new words
replaces the reason (the date stays), with none changes nothing, and a replacement takes over. `enable` or `on`
deletes the row, installed or not, and makes the tool due at once.

**It is never quiet.** `status` builds `tools_off` (name, why, since) and `tools_off_line`, `Off: a (replaced by b), c
(why)`, from the rows and never from a tool, so turning off the `housekeepd` card can't hide it. `hk` shows that line
under the verdict, only with no host filter, and the digest has one line per tool, never cut: `Off: <name>: <why> (since
YYYY-MM-DD)`.

**The start order.** The store opens before the tools load, since the digests are in it. A repo tools folder that
is missing therefore still fails the start, only after the database has been opened. `paths.agent_tools` and
`paths.proposals` are made at start, 0700; one that can't be made is logged and isn't fatal, and there are then no agent
tools. Neither is touched by `make install`.

## The site layer

`paths.tools` is a list of folders, public first. A tool is the same-named subfolder of each.

- `toolspec.overlay_files()` maps each relative path to the last folder that has it. That is the file-by-file rule
  for `run`, data files and `_lib`. `__pycache__` and dot names are skipped at every level.
- `tool.toml` merges top-level keys, later folders winning. A later `[params]` replaces the whole table.
- Readers of a tool's data files (the host tool's `hosts.txt`, the case review's read of an expected list) go
  through `overlay_file()`, so they see the same winning file the run gets.
- At start every listed folder must be a readable directory, or the start fails naming it. The `_lib` folders that
  exist at start are pinned, and a run walks them strictly: a folder that vanished fails the run rather than being
  skipped. A site folder half-way through an install therefore fails loudly, never quietly falls back.
- The start log has one `site layer:` line (overrides by name, additions counted) and one `off-limits:` line per
  host with a list.

## The engine

`Engine.tick()` starts every due (tool, host) instance that is not already running, on a thread pool. A run's
markdown goes through `blocks.parse()`, and its findings are matched against the open ones by (tool, host, key).

- **The debounce.** A `fail` counts after two runs in a row. A security finding from a tool that runs an hour
  apart or slower counts at once.
- **Opening.** A counted `fail`, a new security item, a hog past its hold and a detector finding each open a case.
  The engine never pushes these itself.
- **Closing.** A finding missing from two whole runs in a row closes. An incomplete run (exit 3) closes nothing. A closing
  `fail` gets "Resolved" only if its push reached the phone; a push still waiting is withdrawn instead.
- **Unreachable hosts.** A host that has not answered for 3 minutes gets one host finding (a `fail`, or a `warn`
  when `may_be_off`), and its cards' grey warnings go. A tool that fails while its host answers greys its card and
  keeps the last good output; after 10 minutes it warns.
- **Status.** `Engine.status()` builds the JSON that the page, `hk` and the digest share: the verdict, what needs
  you, every card with its sections, findings and buttons. Display text is built here once (the "kept quiet by
  <name>" suffix, for example), so the page and the CLI never disagree.

Findings' state lives in the store: a restart never pushes an open fail again, and never reports something
resolved because the daemon was away.

**The security baseline.** The first complete run of each security tool on a host is its baseline. Its items are
known: listeners stay amber, setuid files and login addresses are hidden (`known=` in the status block). Later
items push. A listener's key is its port and its program (`listen:tcp/9090:cockpit.socket`), so a different
program on a known port is new.

**Expected.** A tap on a security case stores its item as expected in the `items` table. The engine passes the
host's expected keys to the tool in its `expected` param on every run, and the tool counts them like a line of its
list. Undo removes the item.

**Hogs.** The host tool reports a process at 90 % of a core for 30 minutes, or at 30 % of memory for 10 minutes,
as a hog with a hold. It stays hidden until the hold passes, then opens at most one case per process name per day.
The model decides whether it pushes.

## Cases

`cases.CaseBook` holds every case in the store, with its deadline and a timeline. A case has a source (a finding,
an event, a note, the daily look, an ask, the agent) and a kind (rule, security, capture, hog, detector, finding, note,
look, review, ask, tool).

**A tap on a finding.** `Engine.finding_case` is where Look into it on a finding goes: under the engine's lock, the case the
finding has (open or closed), else a new one of kind `finding` (`open_for_finding`), so two taps reach one case. A `finding`
case has source `finding`, so it closes when its finding does and can't be dismissed. It is decided (`none`) from the start
with triage off, so `tick` never decides it, it never pushes, and it says no verdict is missing. Its colour is its
finding's, and it is linked to the finding, so `Engine.status` counts the finding once. `finding_changed` leaves it alone. It
holds no other case off: `open_for_finding` closes it (`a rule case follows`) when a rule, security or hog case is due, and
that case opens and pushes as it would have; `_hog_due` doesn't count it; a detector case wouldn't push, so it stays
instead. A turn still running goes on, as on any case that closes. The status's `look` on a finding (the agent is on and the
finding has no case) is the one answer the page and `hk` show.

**Conversations.** An `ask` case is a conversation with Claude Code that started from the user's words, on the local
host (else the first). It is decided (`none`) from the start, so it never pushes and closes by Dismiss, or by itself
after 7 days idle with no prompt open. A `tool` case is a tool Claude wrote: no triage, due at once, and it pushes as
`proposal`. Neither says a verdict is missing, and each is `note` level unless a prompt waits (`warn`). Any case can
hold a conversation, in the timeline kinds `you`, `claude`, `claude-tool`, `asked` and `agent`. `CaseBook.add_agent_line`
redacts each before it is stored and cuts `detail` to 16 KB, head and tail. `brief.why` is then the first line of
Claude's last text, not the model's why. A waiting prompt counts under Needs you once: not again when its case's warn
or fail finding is already counted, and whatever the case's triage state. A note keeps `needs_claude` until it closes,
and reads `Claude looked` instead of `for Claude Code` once it has a session.

**What a conversation is allowed and told** (`agentrules`). Each spawn's settings are built fresh: `ask` from `hk`'s own
command table, every word and synonym whose command isn't a read (a new verb asks without being listed), plus the
`hk tool` verbs that take a tap, from `cli.TOOL_VERBS`, the one table `cmd_tool` dispatches from; two more asks, in every
mode: a command that names a whole tree as an argument, since it walks everything under it and no deny sees it. The
trees are the parent folder of each host's `off_limits` entry (`/srv` for `/srv/pool*`, cut back to its leading folders
with no wildcard, de-duplicated; an entry in the root adds none), each with or without its slash, last or followed by
more words, and with a literal star after the slash (`\*` is a literal star in the rule syntax): `ls -d /srv/`,
`ls -l /srv/*`. They protect the disks behind an `off_limits` entry, which a walk wakes, not secrets. The root has
narrower rules, since a bare ` / ` is also division in `awk` and in a note's words: `/` or `/*` as the last word or
followed by more, and `find`, `grep` and `rg` by name with a `/` after them. Not caught, and left to the approved limit
on patterns: `/srv/foo`, quoted spellings, `//srv`, `/srv/.`, a command that reaches the tree from its working
folder; and `hk settle "see /srv for it"` takes a tap, which is rare and shows the words. The other ask is any command
that says `HK_CASE`, since the server takes the case from the client's environment and
`HK_CASE=<another note> hk settle x` would close someone else's note. `allow` for the read verbs and `Read` of
`/var/log`, `/etc`, `/proc`, `/sys` and `/usr` (not the home folder); `deny` for
housekeepd's config and token (the folders they default to, and the files too when the config moves them, the config
file itself included) and each host's `off_limits`, in both the Bash form (`cat`, `ls` and `cd`; a folder has no
slash after it, so `ls /etc/housekeepd` matches) and the Read form (an `off_limits` entry as the path and as
everything under it); an `off_limits` entry with nothing but slashes and stars makes no rule, since it would deny
every command. A deny only matches the spelling it names: with `/etc` readable, a glob such as `cat /etc/hou*/x`
passes it. That is accepted, because what keeps a secret out of the model's view is the redaction of tool results
(a hook in Claude Code's own settings), not these rules; the denies stop the plain spelling and the asks protect the
disks. The generic secret paths (`/etc/shadow*`, SSH host keys,
`/etc/ssl/private`, `/proc/*/environ` and `mem`; all under an allowed system path) get the Read form only: a Bash form is a deny with no tap, and
would refuse harmless text such as `hk tell --security "/etc/shadow changed"`. The site's `settings`
file is joined to these: its rule lists are added, and its other keys are kept. A settings file that can't be read,
or whose shape could lose the core's rules, raises `RulesError` rather than running without them. The
system prompt is `agent-system.md`, then the site's `notes` file, then each host's `off_limits`. A new session's first
message has a header of ours and quotes everything else (title, evidence, verdict, timeline) under one fresh marker,
each redacted of the config's secrets and the token patterns first, then evidence and timeline cut to 16 KB (it goes
to Anthropic). The message says itself that the quotes are data, because a session resumed in a
terminal has no system prompt from us.

**Running Claude Code** (`agent.py`). `AgentRunner` runs the CLI by its absolute path, with stream-json both ways,
in `Config.agent_cwd` (made at the first spawn: by default an empty folder `agent` beside the database, because Claude Code
reads its working folder with no tap in a strict turn, and what is outside it takes a tap there; a typed turn reaches other
paths by their full names) and in its own process group. A case has at most one process. Typed words
run in `typed_mode`; a look (also one on a finding) or a `tell` runs in `default`. The mode, the settings and the system
prompt go on every spawn. A new session's first line is `first_message`; a resume sends the words alone.
- *The lock* is a leaf: under it only memory and the store. Upcalls to the CaseBook, pipe writes and `Popen` come after
  its release, since `status` and `detail` read through it. A spawn marks the case `running` and registers the process
  under the lock first, so a message that arrives during `Popen` waits in that process's outbox. Each process has its
  own write lock, held across the first line, so nothing overtakes it. A line leaves the outbox only once written.
- *Delivery* goes by whether a process exists, not by the row, which can outlive one: `running` or `waiting` goes to
  stdin; `closing` goes to `agent_held` in the store, and starts `--resume` at exit, so two processes never share a
  session. A `tell` on a `queued` or `limited` case is held too. A spawn that gets going takes what the case holds
  along (`agent_held` plus the new words): a typed reply on a `queued` case starts now, and a queued verdict's words
  go with it. A person's `look` on a `queued` case starts it now with what it holds; on a `limited` one it is a no-op.
  A case id may come as digit text: `ask`, `tell` and `look` all turn it into the row's id before anything looks at
  the process table.
- *Slots.* `max_running` counts live processes that no words started; that never changes for a process, so a typed
  reply to a strict one neither frees its slot nor loosens its mode. Typed words never wait and take no slot, and
  neither does a person's `look` (a tap on Look into it or Ask Claude: claimed at once, strict, `no_words` false), so
  prompts waiting on strict turns can't starve the user. Only the starts nobody asked for at that moment take a slot:
  a pick-up (`look(pickup=True)`), a carry-on, a tool's verdict. Such a start over the limit, or while anyone is
  queued, goes `queued` with `agent_held`, and so do words held for a process's exit when no slot is free. `tick`
  starts the oldest by `held.at`. A queued case that closed meanwhile still starts: a turn on a closed case goes on.
- *Stop* (`stop_turn`, called under no lock). `queued` or `limited`: `idle`, `stopped`, what it held is dropped, and the
  line names it. A live process: `stop_at` is set and the state goes `closing` in the same lock block that drops the
  held words, so a message landing meanwhile is held for the resume, not sent and then voided; `stop_at` makes the
  interrupt's error `result` no failure; prompts are voided through the one path that also forgets their raw input and
  their tool, so a `control_cancel_request` and a cut `tool_result` add no line; unwritten words are dropped;
  `interrupt` goes in, and stdin closes when the interrupt's `result` comes, or at once when no turn is running
  (SIGTERM is the backstop). `tick` sends SIGTERM to the group 10 s after `stop_at`, SIGKILL 5 s after that. A stop
  beats a missing session and a limit, also one that lands while the exit's lines are being written (`_finish` looks
  again under its last lock). A message after a Stop is new intent: it is held, and starts `--resume` at exit. A Stop
  during the `Popen` sends no first message. A process past 6 hours takes the same path, with a line and a push, except
  that words held for it survive, since nobody asked for them to go.
- *Out of limit.* Each `rate_limit_event` goes to meta `agent_limit` as `{status, resets_at, kind, at}`, so a restart keeps
  it. Only `rate_limit_info.status == "rejected"` plus a failed turn makes a case `limited`, with one exception, the
  CLI's own: a `rejected` event with `isUsingOverage` true is a turn running on bought credits, and is kept as `allowed`
  (as `allowed_warning` when `overageStatus` says so), so nothing says out of limit while Claude works. A `limited` case
  tries again at its reset or an hour on (`LIMIT_RETRY_S`), whichever is first; the reset can be days off, and the
  hourly try is how credits bought mid-window take effect with nothing typed. A reset missing, past or unreadable
  leaves the hour. Words held for the exit go first, and the resume finds out for itself. One `started` line and one
  limit line per episode, and one push (meta `agent_limit_pushed`: typed words, a Stop, a spawn that can't start or a
  turn that ends otherwise end it); a retry that goes `limited` again adds nothing. At `agent_resume_at`, `tick` makes
  the case `queued` with `limit_message()` (it says the limit "may have lifted") then any held `tell`, so a carry-on
  goes through the slots in strict mode. A typed reply starts at once and takes a held `tell` along. `limit_reached`
  holds until the reset, or an hour from the event when there is none; a retry's `allowed` event lifts it earlier.
  `limit_words` builds the sentence for `view` and `status_part`: `carries on at T` when the reset is the next try,
  `tries again at T, carries on by R` when a retry comes first, `tries again at T` when there is no reset to name. A
  limit whose time has passed shows as none, and a `limited` case always says so, whatever a later event said, naming
  its try and never calling it a reset. The status names the earliest next try of the `limited` cases, so it reads as
  theirs do. A time is `HH:MM`, with the weekday from a day ahead.
- *Restart.* `start(stop)` runs after the sockets listen and before anything is served, so it runs alone, and a
  continued turn's `hk` waits in the backlog for a moment. While the stop event is set, or after `close()`, the runner
  spawns nothing, writes no line and reads no event, and a process's end leaves the row as it is. Every exit asks this
  first, before the held words: the unit's SIGTERM can reach the child just before the daemon sees it, so a process that
  didn't end by itself (no `result`, or a code other than the 0 or 1 of stdin's end) first waits up to `STOP_WAIT_S` for
  the event. The words are still written: a message during a stop goes to `agent_held`, and so does what a dead
  process's outbox holds, and what it was given that it may not have taken (`proc.unseen`: the oldest leaves at each
  `init`, all at a `result`; each with whether it was typed, which a reply to a strict process never is), because the
  CLI has no ack and the stop may have killed it before it took them. The next start sends them again: a repeat is
  better than a loss. A tool the stop cut gets its `claude-tool` line if its `tool_result` arrives,
  unless the store is closed by then. An Allow or Deny during a stop is a `PromptGone`: the prompt is voided, with its
  line, at the next start. A spawn the stop catches, before or just after its `Popen`, never ran, so it goes `queued`
  with its words. At the next start every open prompt row is void, whatever its case's state: only the old daemon's
  memory could have answered it, and a stale row keeps the next turn's stdin from closing. Each `running`, `waiting` or
  `closing` case then goes one of three ways. If `agent_continued` is 0, it is set to 1 before the spawn, and a strict
  `--resume` goes through the slots with `restart_message(held)`, in typed mode only when the words it carries were
  typed to a process that was not strict. If it is 1, the case goes `idle`/`failed` with a line and a push, and any
  held words stay for the next message. A
  `closing` case whose `agent_last` is already `stopped` or `ok` is a turn that was over: a user's Stop that the exit
  never got to write (`stop_turn` writes that word early for this), or a good `result` (`tick` writes `ok` when it
  closes stdin). It is never continued and never told it was cut off, and it goes `idle`, or `queued` when words came
  after it; this comes before the no-command check, so a Stop is never reported as a failure. A good `result` resets
  `agent_continued`, and so do typed words; an error `result` doesn't, so a failed `--resume` that starts a new session
  keeps its count. A `queued` case starts its own text from `tick`, and a `limited` one keeps its `agent_resume_at`.
  With no usable `command`, `running`, `waiting`, `closing` and `queued` cases go `idle`/`failed` with a line saying
  why, and keep their words; a turn that was cut off also pushes. A `limited` one finds out at its next try.
- *A spawn that can't start* (`Popen` fails, or no thread for the reader) is a failure line, `idle`/`failed`, and the
  words it was given and never answered (its own, and what reached its outbox, each with whether someone typed it) wait
  in `agent_held` for the next message; nothing retries. A new session that never began isn't kept. The same ending
  serves a process whose end raised, with its prompts voided. The line comes first, with the process still in the
  table so a message meanwhile reaches its outbox; then one lock block takes the process out, reads the words and
  writes the row. A store write is made before the process is registered. If the store fails, the table is still
  freed, so the next message starts a process; the row may read `running` until then.
- *The reader* reads bytes up to 8 MiB a line; a longer one is dropped to its newline with one `agent` line. A line that
  isn't JSON or isn't an object is skipped, and events are read by `.get`; an error in a handler, or in a store write
  for one line, is logged and the next line is read. `close()` also ends a process whose spawn was in flight, and its
  reader never starts. An event with `parent_tool_use_id` is a subagent's: not
  stored and not in `live`. `live` is the text block being written and the last tool with no result, begun at its
  `tool_use` block (a short foreground command gets no `task_started`), scrubbed when `view` builds it. While a prompt
  waits for one of the main turn's tools, no tool is shown as running: the turn is blocked on the answer. A tool with no
  result by the turn's end gets its line, with `(no output: the turn ended)`.
- *A turn's end.* A `result` with no background task and no open prompt starts a 1 s grace, timed by the clock and acted
  on by `tick`. A `system/init`, an `assistant` event or a message written in it cancels the close; this covers a message
  crossing `result`, which the CLI starts on at once. When the background list empties after a `result`, the grace starts
  again, and the task's own turn cancels it. Otherwise the state is `closing` and stdin closes, after a last flush.
  A CLI that is still there `STOP_TERM_S` (10 s) after that gets SIGTERM, and `STOP_KILL_S` (5 s) later SIGKILL (a hook
  or a plugin's server can hold it); a line says so. That is no Stop: the good result stands, and held words start
  `--resume` at the exit. A turn that crosses the close starts the wait again at its own `result`.
- *After the exit*, in order: a session the CLI can't find starts a new one, unless the process was stopped (the phrase
  counts only on a `--resume` before any init, where nothing but the CLI can have written it), carrying every word that
  process was given and anything held; then held words and undelivered lines start `--resume`, typed mode if any were
  typed, through the slots if not; then a stop is `idle`/`stopped`, and a good last result `idle`/`ok`; then a turn the
  limit refused is `limited`; then a failure line (the result's words, else stderr's last line, else how it ended) and
  `idle`/`failed`; the failure line comes even when words are waiting. A new `init` forgets the last result, so a crash in
  a later turn isn't taken for the earlier good one, and a failed result it forgets gets its failure line first (not one a
  stop caused). A background task flagged `ambient` (a watcher the CLI starts itself) never keeps stdin open.
- *A prompt.* A `can_use_tool` is a row in `agent_prompts` with the redacted command, plan or input (`shown`, and
  `differs` when that isn't what would run), a one-time code, and the case `waiting` until none is open. The raw input is
  in the runner's memory only: `raw_of`, the page's `raw`, and what an Allow sends back as `updatedInput`, whatever was
  shown. An Allow on a question needs an answer to each one, or it is refused with the words that say what is missing
  and the prompt stays open. An answer is labels from the question's options (exactly one for a single choice, at
  least one for a multiple choice) or free text, as the tool's own "Other" takes: `answers` is `{question: "label"}`,
  `{question: ["label", …]}` or `{question: {"text": "…"}}`, with a text that isn't empty after trimming, and the CLI
  gets `{question: "label, label"}` or `{question: "the text"}` as typed. Rule suggestions are ignored, so an Allow
  covers that one call. One `UPDATE … WHERE state='open'` decides who answered; everyone after gets
  `PromptGone`. Questions are redacted one string at a time, and an answer is checked against the options in their
  raw or their shown words (clients have only those), and sent in the raw ones. `say`, the lead-in every client shows,
  is built here. A subagent's prompt names the `description` of the task its `agent_id` is.
- *How a prompt ends.* An answer; a `control_cancel_request`, which voids it with no answer sent; the process's end,
  which voids it; or 4 hours with no answer, which denies it. Each writes one `asked` line. A `result` while one is open
  keeps stdin open, and the grace starts when it ends (a subagent's prompt is the case: the main turn's tools are
  never waiting across a `result`). Stdin closed, a prompt can't be answered: a line, and the process
  is stopped (SIGTERM after 10 s, SIGKILL 5 s later), `agent_last` `stopped`, unless words are held, which still start
  `--resume`: nobody asked for this stop, and only a user's Stop drops them. Another `control_request` subtype gets an
  error answer and an `agent` line, so the turn goes on.
- *Blocks.* What a rule or the classifier stops never reaches the host as a prompt. A `system/permission_denied` writes
  one `agent` line per `tool_use_id` (`blocked by a rule: …`, `blocked by the classifier: …`, `stopped by a hook: …`),
  and the tool has no `claude-tool` line. A subagent's call is named from the event's own message. A Read a rule stops
  has no such event: at `result`, an entry of `permission_denials` that wasn't seen and had no prompt gets the same
  line. Since that comes after its `tool_result`, a result that starts
  `<tool_use_error>` and says it was denied by a permission setting keeps its line back until then, and it is written
  at the turn's end if no denial names it. Any other failure shows at once.
- *Off.* `off_reason()` is empty, or names what's wrong (no command, relative, not executable, a `RulesError`); `ask`,
  `look` and `tell` raise `AgentOff` with it. `view` and `status_part` carry it, and `view` builds `resume_cmd`.

**The wait.** A case waits up to 3 minutes (`WAIT_S`) from opening for the model's verdict, then decides. A restart
keeps the deadline and puts a running triage back in the queue.

**Push rules** (`CaseBook.decide`). Each case ends in one of push, quiet, digest or none:

- rule fails and security items push, with or without a why; a rule fail that cleared during the wait does not;
- captures, hogs and urgent notes push when the model says so; a capture with `always_notify` always pushes;
- detector, finding, look, review and ask cases never push on their own; a security matter a look finds opens a security case;
- a tool case always pushes;
- with triage off, urgent notes push after the wait, captures push only with `always_notify`, hogs go to the digest;
- a late "push" verdict on a capture or hog that went to the digest still pushes once, within 30 minutes.

**One-tap fixes.** A case's fix is its finding's own `action`, or one the model proposed. A model fix must name an
installed `changes = true` tool, the case's own host, and arguments the tool's params accept; anything else is
dropped. Each fix gets a one-time code, kept in `fix_codes` with where it came from (`card` or `model`). `POST
/api/fix/<code>` from a page device runs it once. The code dies when its case closes or after 24 hours. An open case
follows its card's current button: when the button changes, the old code is void and a tap on it is 410 "this fix has
changed". The result is a second push: worked (exit 0 and every status line `ok`), failed (a bad exit, a timeout or a
`fail` line), or not confirmed (a `note` or `warn` line, or its output was cut off).

**The safe list** (`hkcore/safelist.py`). A fix that worked can become a rule housekeepd applies by itself:
- **What qualifies.** The fix was the card's own button for its finding (source `card`, never the model's), on the
  finding's own host, with a tool that says `auto = true`, and its result was `worked` (not `not confirmed`). It came
  from a case's fix button, or from the home page's run of a finding's button (`/api/run` with `for: {tool, host,
  key}`, checked against the finding's current buttons; the run itself goes ahead either way).
- **The rule** is five values compared exactly: the host, the card tool, the finding's key, the fix tool and the
  button's own arguments in canonical form (`toolspec.canonical_args`, not `resolve_args`, so a tool that gains an
  optional param keeps its entries matching). It is never a pattern, and there is no way to write one by hand.
- **The offer** is a one-time code in `fix_codes` with kind `offer` (a fix code is 404 on `/api/safe/`, an offer
  code 404 on `/api/fix/`). It carries the rule, the finding's text, the label and the case or run it came from, and
  it outlives its case: it works once, for 24 hours (`OFFER_TTL_S`). The result push carries its button ("Do this
  automatically next time", or "Resume auto-fix" for a paused entry's rule) and its words, built once in
  `safelist.rule_words`: "From now on, on vps: when the host card finds `app.service failed`, Restart
  app.service, at most once a day." The case page and the run's `done` line show the same offer. No offer is made
  while an active entry has the rule, and an open one for the rule is shown again instead of a new one.
- **Approving** makes an entry in `safe_entries` (its runs go in `safe_runs`, kept a year). It records the
  rule, its words, who proposed it (the case or run, and when) and who approved it: the channel (`push`, `case`,
  `home`, `list` or `hk`, a label only), the device's tailnet address and the time. An entry is active or paused;
  a paused one records when and why, and a resume records who and when.
- **The endpoints.** `POST /api/safe/<code>` approves (201 `{"entry"}`; 404 unknown, 410 used or expired; a page
  may say `{"via": "case" | "home" | "list"}`). `GET /api/safe` lists the entries and the open offers (codes only to
  page callers). `POST /api/safe/entry/<id>/<verb>` pauses, resumes (`unpause`) or removes (`rm`, `delete`) an
  entry, and `POST /api/safe/offer/<id>/approve` approves an offer by id; both take the run code from a page
  caller and record the channel `hk` for the CLI token. For a page caller, the entry route records the `via` its
  body says when it is one of the page channels above (the case page's paused box sends `case`), else `list`; the
  offer-by-id route always records `list`. `/api/run`'s `for` never implies `confirm`: a
  `changes` tool needs it either way; with `for`, a run answers 409 "an auto-fix is running for this problem" while
  the safe list fixes that finding, as a tapped fix code does.
- **Runs.** After each card run, the engine hands the safe list every open `warn` or `fail` that run shows with its
  own buttons (`SafeList.consider`, under the engine lock). An active entry runs when one of those buttons is exactly
  its fix and the finding is a new episode: first seen after the approval (or the resume), seen twice in a row, and
  no run for its host and key (from any entry, a `host down` one aside) started since it was first seen. That one
  rule gives once per finding, one problem one fix, and the others wait for its result. Before it runs:
  - when the entry's last run that started its tool did so within `AGAIN_S` (26 h) of the finding's first sighting,
    the problem **came back** and this run shows that entry's own button for it, or no button at all: it pushes
    "… again, N min after …" (under an hour) or "… N h after … ran automatically" (or "again the next night" from
    18 h), pauses the entry and runs nothing. A run that shows only a *different* button for the same host, card and
    key (the Updates card's Retry for other steps, say) is a different rule: no came-back, the entry stays active,
    and the finding takes its normal path;
  - when its tool is missing, broken, no longer `auto`, not on that host, or its arguments no longer pass, it
    **could not run**: it pushes "auto-fix can't run: …" and pauses;
  - while a tapped fix for the same host and key is running, it waits.
  The run (`safe_runs`, result `running`) goes on a thread of its own (`hk-autofix`) as a confirmed `run_now`; it
  never waits for triage. Its tool's result (`engine.fix_result`) decides the first step: `failed` pushes "auto-fix
  failed: <label> (<reason>)" at once and pauses; `worked` or `not confirmed` becomes `checking` until the check
  deadline, the tool's end plus three card runs, clamped to 5–30 minutes. The finding closing by then makes it
  `worked` (no push); still open then, it is `failed` ("… reported ok, but … is still there" when the tool said
  `worked`, "… could not confirm it worked, and … is still there" when it said `not confirmed`), pushed and
  paused. An unreachable host is `host down`: no run, no pause, and the next sighting tries again; a second
  `host down` for the same entry in the same episode (the same finding) counts as a run that `failed` ("the host
  stopped answering during the fix, twice"), pushed and paused, so a fix that cuts its own ssh session is not
  retried all night. A restart turns a `running` run into `checking` with a fresh 30-minute deadline (`judged by
  the finding after a restart`), so the finding decides it.
- **The held push.** A `running` or `checking` run holds its host and key until its deadline (`Store.safe_hold`; a
  `running` run's deadline is its start plus the tool's timeout plus 30 minutes). A run that **worked** keeps holding
  them until a grace deadline: the verdict time plus the largest check window (`min(30 min, max(5 min, 3 × every))`)
  among the cards that still have an open finding for that host and key (none: no hold). The slower card's next
  run then clears its case quietly; one still open after the grace decides as it always did. An undecided `rule` case
  for them, on any card, waits: `CaseBook.tick` skips it, and a triage verdict is stored but decides nothing.
  `CaseBook.tick` and `CaseBook.verdict` run `SafeList.tick` first, inside their own locked block, so a verdict always
  comes before a held case is decided (the 5 s, 1 s and triage threads can't push twice at the check deadline). While
  a run is `running` or `checking`, `consider` starts nothing for the host and key. During a worked grace it still
  checks every matching entry's own **came back** rule first (a problem back inside the grace pushes once, with that
  text: the alert ends the grace, so the marked case pushes at once), and only then starts nothing when any entry's
  run that started its tool began within `AGAIN_S`: that problem had its fix for the day, and its case takes the
  normal path. When the fix works, the finding closes and the case with it, with no push and no "Resolved". On a
  failure, `CaseBook.autofix_alert` puts the failure in the finding's own undecided `rule` case (or another card's for the
  same host and key) as `cases.autofix`, the first line of its push body, and its deadline moves to now, so the next
  tick pushes it once; that case pushes even if its finding clears or drops to `warn` first, and closes after the push
  once the finding is gone or no longer `fail` (it lets go of the finding, so a later fail opens a case of its own).
  Such a push carries no fix button when its case closes right after it. A `warn`, which has no case, gets a case of
  kind `autofix` (source `safe`, ident `safe:<entry>:<finding>`, pushed as `fail` after the wait). It pushes even
  when its finding closes first (the auto-fix failed whatever became of the finding), and closes with the finding
  once pushed. Its fix button earns the same "Resume auto-fix" offer when it works. A tap on the problem's fix button
  while a run is `running` or `checking` (`Store.safe_busy`; a worked run's grace does not count) is 409 `an auto-fix
  is running for this problem`, and the code stays unused; the case page reads `autofix_running` the same way. A run
  the tool never reported on (found past its deadline after a restart) is worded "… ran, but … is still there", not
  "reported ok".
- **Status.** Each finding in `/api/status` has `autofix`: `on` (an active entry covers it: its host, card, key and
  one of its current buttons), `paused`, or `""`, and its text ends in " (auto-fix on)" or " (auto-fix paused)", built
  once there for the page, `hk` and hwstat. Each of a finding's buttons has `fix_label`: its fix tool's `label`
  filled in by `toolspec.fix_label(..., cut=False)` (each value one-lined but not cut to 80 characters, so the
  confirm shows the whole argument; pushes and offers use the cut label), or null when the tool has none; the page's
  confirm reads it. A case's fix likewise ships `confirm_label` (uncut) beside its `label` (cut, the push's
  button); the case page's fix confirm reads it.

**Host notes.** Each host has notes, at most 8 KB, that only the user writes: on the page, with `hk notes`, or by a
Noise or Should-have-pushed tap, which appends one line quoting the case title. The model reads them as trusted text
in every triage.

**The inbox.** `POST /api/tell` (`hk tell`) stores a note of at most 4 KB as a case. An urgent note is triaged
now; a deferred one waits for the first daily look on or after its date. A security note always pushes.
The triage model marks a note `settled` only when what it asks was answered or checked with its read-only tools; a request
they can't carry out (a shell command, a file read) is `settled: false`, and the note goes to `needs_claude`. A fix it
proposes with a `unit` argument is kept only when that unit's name, with or without `.service`, appears in the case's
title or evidence or in what this triage's tools returned (`fix dropped: ... not named`): the check only narrows, so
text from outside can't add a button, and a unit the model made up has none.

**Settling a note.** `POST /api/settle` `{case, answer}` (`hk settle`, CLI token only: a page caller gets 403) is
`CaseBook.settle_note`: an open note, not security, with `agent_state` `running` or `waiting`; anything else is a 400
with the reason, so a Stop (`closing`, at once) ends what the turn may settle. The answer, at most 4 KB and redacted,
becomes the verdict `{"why": its first 3 lines, "settled": true, "by": "Claude"}` and a `settled` line holding all of
it; `decided` becomes `digest` when it was None, and the case closes as `settled by Claude`. The page and `hk show` head
the why with `by` (the triage model's own verdicts have none) and print the `settled` line whole. `digest_parts`' Inbox
counts a `settled` line as it does a `verdict` one, so it shows through the code it has, and nothing pushes. A triage
verdict landing after that adds its line and leaves the answer.

**Picking up notes** (`AgentRunner._pick_up`, last in each `tick`). A note the model couldn't settle
(`Store.pickup_notes`: open, `needs_claude`, no session, an empty `agent_state`) starts a strict no-words turn by
itself, urgent and security notes first and then oldest first. There is no daily cap: `max_running` is the only limit,
and each free slot takes one note. The rest wait unmarked, so the queue never fills with notes, and whatever is queued
goes first. None starts while the agent is off, `limit_reached`, or failing (below). The empty `agent_state` means one
try: a spawn that fails clears a session that never began, but leaves `idle`, so nothing retries, and a Stop likewise.
A failed note stays under Needs you, and a tap or typed words can start it again. It changes nothing without a tap. It
ends one of three ways: `hk settle`, one Inbox line and no push; a prompt, which pushes as any prompt does; or open,
under Needs you, labelled `Claude looked` (`claude_label`: a session, and a last turn that didn't fail or hit the
limit; a failed one reads `for Claude Code`, and the digest's "Needs Claude Code" counts the notes that label says, a
failed pick-up's included). A failed turn nobody typed (`_note_failure`, in `_finish` and `_abandon`) stores its time
in the `agent_failing` meta row, and no note is picked up for `LIMIT_RETRY_S` from it (checked again before each note,
since a spawn that can't start fails at once), so one outage can't spend every waiting note's only try; then they go
one at a time, none while one runs, so a long outage spends a note an hour. The row stays until a turn ends well: the
first failure pushes "Claude Code is failing" once for the whole outage, and a person's tap is never held. An out-of-
limit push for a turn nobody typed is sent only if no other case's episode named the same reset: one push per limit.
`look(pickup=True)` sets `agent_push_result` to 2 on an urgent or security note, so only that note's open end pushes
its result (see Pushes and the digest). Memory holds nothing of this, so a restart keeps it.

## Triage

`triage.Triage` runs one triage at a time on its own thread, rule fails and security first. Each triage is a short
conversation with the model over an OpenAI-compatible chat API (`llm.LLM`):

- The system message fixes the protocol: answer with exactly one JSON object. `{"run": {...}}` asks for one tool
  run; an object with a `why` is the verdict.
- The model may run the card tools with `--detail`, `journal` and `unit-status`. All are read-only. At most 8 calls
  and 6 minutes per case; tool output is capped at 16 KB.
- Everything it reads (logs, captures, tool output) may be written by an attacker. It is quoted between random
  markers, and the system message says never to follow it. Only the case header and the host's notes are trusted.
- The verdict is checked strictly: the fields each case kind allows, a fix as above, and nothing that stops the
  host. A reply that is not exactly one object is no answer.
- `llm.py` ignores proxy settings and refuses redirects, so the key goes only to `triage_url`. Errors never quote
  the key.

Stored text never holds the model's name: the code writes the token `{model}` and `CaseBook.detail()` puts in
`triage_name` when it shows the text. At every start, `store.py` rewrites text an older version stored with the
model's old fixed name, matching on structure (the field, the timeline kind, the case's state), never on text alone.

**The daily look.** At `look_at` each reachable host gets a look case: processes, services, the last day's findings
and cases, and the inbox notes that are due. Its lines go into the digest, which waits up to 15 minutes for them.
The first look also reviews each host's security baseline once.

## Pushes and the digest

`notify.Notifier.queue()` only writes a row; `pump()` sends on its own thread. Rows survive a restart.

- At most 4 pushes per 10 minutes. The rest merge into one summary push, which names every security alert by
  title and has no buttons.
- At most 100 pushes a day. The rest are held and counted in the digest. A security push is never held.
- A failed send is retried after 1, 2, 4, 8 and 16 minutes. A 401 or 403 is never retried; a 429 is.
- Every title and body goes through `scrub.redact()`, with the config's own secrets as known values, and is cut
  to ntfy's limits. `notify.shown_body()` is the one transform of a body, for the send and for the check below.
- **A prompt's push** (`agent.prompt_push`, kind `prompt`) is queued by the runner's tick once a prompt has been open
  `PROMPT_PUSH_S`, so someone at the page isn't pinged. Its `push_id` goes on the prompt's row. It is `security` for the
  notifier's purposes: never held by the cap, and named first in a summary, where its buttons are lost and Needs you
  answers. Allow and Deny (`POST api/prompt/<code>/allow|deny`) need all of: kind `tool`, tool `Bash`, no
  `requires_user_interaction`, a page URL, a command of at most 240 characters with no run of three spaces (a
  collapsed notification could hide a tail), a tool input holding only `command`, `description`, `timeout` and
  `run_in_background` (Allow answers with the whole input), a command that is ASCII and printable (a look-alike letter,
  a blank character or a bidi mark would have the eye read what doesn't run; a non-ASCII filename gets the link
  instead), and `shown_body(body) == body` for the whole body (so a private key with its head in the command and its
  tail in the description counts). Then the title is `<host>:
  Claude wants to run on <here>` (`<here>` is the host the daemon is on, where the command runs) and the body the
  command, a blank line, and the description (one line, 200 characters).
  Otherwise the title is `<host>: Claude is waiting` and the body the first question of an `AskUserQuestion` or the first
  line of a plan (cut at a word, 200 characters), else the description or the tool's name, with no command. A
  command is never in a title. The end of a prompt, by an answer, a cancel, a stop, its 4 h or a restart, withdraws a
  push still queued; a tap on one already sent is a 410. The tick queues under the lock that takes the prompt out of
  memory, so an answer either stops the push or finds its `push_id`.
- **Ask Claude** (`CaseBook._ask_action`) goes on every case's push when there is room under `ACTIONS_MAX`, a tool case's
  included, and on a fix's result push that isn't `worked`, when the agent is on and the page has a URL. Its `kind="ask"`
  code is minted per push and is no fix code: `case_fix_code` and `expire_fix_codes` don't see it, so it never reaches
  `detail` and outlives its case, for `ASK_CODE_TTL_S`.
- **A turn's result** pushes (kind `agent`, body `agent_why` or "open the case", title `Claude finished` or `Claude
  failed`, `security` for a security note) at the turn's end when the case's `agent_push_result` says to. A failed
  turn's body is always "open the case", since `agent_why` may still hold an older turn's. The column is 1 when someone
  asked (`look(push_result=True)`, also on a turn already running or waiting; the tick sets it for a process whose
  typed words are `TYPED_PUSH_S` old) and 2 for a pick-up of an urgent or security note, which pushes only while the
  note is still open: Claude settling it is "no push". It lives only in the row, so a restart keeps it and the
  continued turn's end pushes; a good turn a restart finds in `closing` pushes (and clears the column and the episode)
  at that start instead. It clears when it pushes. A `limited`, resuming or restarting case keeps it, since its turn
  isn't over. A Stop or a second restart clears it with no result push: the first was asked for, and the second has a
  push of its own. There is no digest line per turn.
- With `fix_buttons = "view"` every button, Allow, Deny and Ask Claude included, is a VIEW link to `#case/<id>`.
- The digest goes once a day at `digest_at`: open warnings, what cleared since the last digest, the daily look,
  inbox answers, the notes waiting for a person, and the counts of what the model kept quiet. From the safe list
  (`SafeList.digest_parts`): "Fixed automatically", one line per run judged worked since the last digest
  (`safe_runs.judged`, the verdict time: the finding closing while the tool is still running is judged when the
  tool ends; a restarted run, at its deadline), and a finding leaves the cleared lines only while its fixed line is
  shown in that digest. A fix still pending at a digest shows as cleared there, and as fixed in the next.
  "Auto-fix paused" is one line per paused entry in every digest. Over the size limit, cleared lines go first, then
  the look's, the fixed ones, the inbox's, then the open findings; a paused line is never cut.

## The page and the API

`web.py` serves HTTP/1.1 on a unix socket that only root can reach (folder 0700, socket 0600). `tailscale serve`
proxies to it. An optional loopback TCP listener serves only `/api/health` and `/api/events`.

**Who may act as the user:**

- a request with the CLI token, a file only root can read, which `hk` sends; or
- one whose `Tailscale-User-Login` is `user_login` and whose last `X-Forwarded-For` entry (the device serve saw) is
  in `page_devices`.

serve stamps every untagged device with its owner's login, so on a tailnet of untagged servers any process on any
of them would carry the user's login. The device list is what keeps them out. A refused device gets a 403 that
names its address.

**POSTs.** Every POST must be `application/json` and must not come from another web origin (`Origin`,
`Sec-Fetch-Site`). That stops browsers. Other clients send no such headers, so a page run of a tool that changes
something must also carry the **run code**: a secret made at each start that only `/api/status` hands out, to page
callers. `hk` needs no code. The push button's `/api/fix/<code>` runs exactly one fix, once (409 while an auto-fix
holds its problem, and the code is kept), and an offer's `/api/safe/<code>` approves exactly one offer, once.

**Talking to Claude Code** (`_agent_routes`). What needs the run code from a page: `POST /api/ask` (`{text, case?}`,
`{case, look: true}`, or `{finding}` with or without `text`: a finding's `id` from the status, its case found or opened by
`Engine.finding_case`, and the no-words start unless there are words; 202 `{case}`; `case` and `finding` an int or digit
text; words win over `look`; 400 for both `case` and `finding`, 404 for a finding unknown or closed, 503 with the reason and
no case opened with the agent off),
`POST /api/ask/<case>/stop`, and
`POST /api/prompts/<id>` (`{allow, message?, answers?}`). That last one is what a fake ntfy button would aim at, a small
integer and a body of its choosing, so it needs the code, and `allow` must be a JSON bool: `{"allow": "false"}` is a 400,
never an Allow by its truth. `answers` goes to `AgentRunner.answer` untouched, and its `ValueError` is the 400's words. A
push's buttons carry a one-time code instead, and read and ignore their body: `POST /api/ask/<code>` (a code of kind `ask`
in `fix_codes`, issued only in pushes and never in `detail`, one look at its case; with the agent off it answers 503 and
the code is kept) and `POST /api/prompt/<code>/allow|deny`, whose word in the path is the whole answer. Refusals: 400 for
what can't be read, 404 unknown, 410 used, expired or no longer waiting, 413 over `TEXT_MAX` (16 KB, in bytes), 503 with
the reason when the agent is off. Never 401 or 403 beyond the run code and the device checks that every route has,
because `hk` reads those as a bad token.

Raw commands go to page callers alone, and only in a case's detail: `GET /api/cases/<id>` adds `raw` to each prompt for
them, and a CLI-token caller gets the redacted `shown`, since `hk --json` lands in transcripts. What would run is drawn
by one function, `agent.visible`, for `shown` and `raw` alike (a Bash or other tool's, not a plan or a question's words):
printable ASCII and newline as they are, anything else, a tab too, as a Python escape (`\t`, `\x1b`, `\u202e`), and a
space that ends a line as `\x20` (after a backslash it escapes the newline's way out, so `echo \ ` and a next line
read as one command and run as two), so a bidi mark, an invisible character, a look-alike letter or a trailing space
can't make a command read differently from what runs. `mark`
carries the server's sentence saying so, and is empty when nothing was escaped. The page and `hk` show both as sent; Allow
stays, since the eye now reads what runs. A Bash input with a key beyond `command`, `description`, `timeout` and
`run_in_background` (`dangerouslyDisableSandbox`) is read as its JSON whole, since Allow answers with all of it. Another
tool's input is `key: value` lines, a value of several lines indented under its key (a blank line stays empty) with
real line breaks (an Edit's old and new text, a Write's content). `say` names where a Bash command runs: `Claude wants
to run on <here>`, and `Claude wants to use Edit on <here>` for another tool: the host the daemon is on, never the
case's host. `/api/status` is polled
by every client, so its prompts carry `shown` cut to 400 characters with `cut` true, and no `raw`; a cut prompt is a
link to the case, never an Allow. There is no `plan` field: a plan prompt's `shown` is the plan. `need_you` adds one for each
closed case with an open prompt (an open one is counted by `needs_you`), whatever number of prompts it has.
`?after=<line id>` on a case returns only newer lines and no `evidence`, and its prompts are cut like the status's
(`shown` at 400 characters, `cut`, no `raw`), since a poll is not where a command is read: whoever shows a prompt on
the page fetches the case without `after`, once per new prompt id, cut or not, for the whole of it (`hk` never gets
`raw`, so it needs the fetch only for a cut one). A blank `after` means none, and anything but a line id is a
400. `QUIET` matches on the
path, not the whole request line, and a case's poll is in it: only a successful GET stays out of the journal.

`Engine.dismiss_case` is what the Dismiss tap calls: `cases.dismiss`, then `agent.stop_turn` out of the case's locks. So a
Dismiss during a turn interrupts it and voids its prompts, and one on a `queued` or `limited` case cancels it, so a closed
case can't spawn later. A finding's case refuses Dismiss and its turn goes on, and a finding that clears closes the
case and leaves its turn running.

**Events.** `POST /api/events` takes a bearer token from `[tokens]`; the token's key names the client. The event is
stored and opens a capture case. If it cannot be stored the sender gets an error and can push on its own. A `host`
the payload itself sends must be a configured host or a plain name (letters, digits, `.`, `_`, `-`, up to 64);
anything else is stored under the host `unknown` with the sent text in the case's evidence, so no header ever prints
free text. The client's own name, a key in the config's `[tokens]`, is trusted, and is the default host.

**Prompts on the page.** `promptEl(p, where)` draws the server's `say` and never rebuilds it. On a case page `p` is the
whole one from the detail, and a `<pre>` set as text holds `raw` (the command, or a non-Bash tool's whole input), never
cut, with the server's `mark` when it holds escapes and `differs`' mark; `description` goes under it, labelled as
Claude's. Needs you draws the status's copy, which has no `raw`: what it shows is what runs only when it is neither
`cut` nor `differs`, so only then is there an Allow, and a cut or differing prompt, a question and a plan are a link to the case, and so is every other row (Open the case). There each row
leads with the case's host and title (`title`, the server's), so the reader knows which conversation Allow is for, and a
waiting case with prompts has no case row of its own beside them. Its
rows are kept by prompt id, so a reason being typed survives the poll, and one just answered stays for one more poll to
say what became of it. A prompt that is new, or has moved (the one above it went and it slid up under the thumb that
answered it), takes no tap for 600 ms, on both pages: a double tap can't answer the next prompt unread. The answer is
`POST /api/prompts/<id>` with `allow` a JSON bool and `message` when a reason was typed; a 410 says `already answered` and
redraws. A question sends `answers` of `{question: label | [labels] | {"text": text}}`, one per question: a typed text and
a chosen option are exclusive. A plan is text-only markdown, and a fenced block in it (or in Claude's words) wraps like a command, so no line's tail is
off the screen above Allow. Deny is on a question too, so one can be declined; the box over it then says "if you don't
answer".

**The review on the page.** `reviewEls` draws a `tool` case's `proposal` above the rest: `words`, `notes`, `undiffed`,
`facts_words` (amber where `warn`), `follows`, the diffs (added and removed lines coloured, on every wrapped row; a
line that only starts `+++` or `---` is code, and only a header pair followed by a hunk's `@@` is not), every file
folded by file with its line count, each `<pre>` by `textContent` and wrapping (`pre.tool-out`), so nothing in a
proposal is markup and no line runs past a phone's edge. The element stays while the proposal is the same.
Every `<pre>` of code is drawn a line at a time with its number in the margin, so a wrap and a newline never look alike.
Approve confirms once, with the server's words, and says the server's `note` when the tools did not load (`loaded`
false); Reject sends an optional `reason`. The other taps are the server's `taps`
and the page has no check by kind, which is why a tool case shows no Dismiss. `toolEl` has the switches, `POST
/api/tools/<name>/disable|enable|remove`: Turn off and Remove confirm once, Remove only with `layer == "agent"` (its
confirm names what it turns on again, from the tool's `replaces`, and says so only when there is one; a remove that
did not load says the server's `note`), and a tool
that's off shows `off` and has no Run form. `tools_off_line` is one line under the verdict, as the server wrote it.

**The logo** is an h that is also a house, with a light at its top right (`web/icon-*.svg`). `setIcon` gives the tab and the header the light the verdict's tone has, and grey before the first status, after a failed poll and when status is late. A home screen icon can't change, so `web/apple-touch-icon.png` is fixed at green.

**The page** (`web/`) is static files under a strict CSP: no inline script or style. It polls `/api/status`, draws
cards from the markdown with `md.js` and charts with `chart.js`, and streams a tool run's output from `/api/run`.
`#case/<id>` opens a case and `#cases` lists them. A finding the status marks `look` has Look into it on its row, which
posts `/api/ask {finding}` and sets `#case/<id>`. `#safe` opens the safe list (`GET /api/safe`): each entry with
Pause or Resume and Remove (Remove asks once), then the open offers with Approve (`via: "list"`). A finding's fix
button sends `for` (the finding's tool, host and key) with `confirm`, and a `done.offer` is shown under the run's
output with its button (`via: "home"`). The case page shows its `offer` under the fix's timeline line (`via:
"case"`), Resume and Remove for a paused `safe` entry, and no fix button while `autofix_running`. A fix's confirm
reads `<label> on <host>?` and the tool's description when the server sent a label (a finding button's `fix_label`,
a case fix's label for a tool with one), else the tool, host and arguments. The page never fills a label itself.

**A conversation on the page.** `#ask` above the summary is `hidden` only before the first status. `renderAsk` draws it
from `status.agent`: with the agent off, only `why`; otherwise one box, made once so a poll never touches the draft, and
`limit_text` as its footer. Send posts `/api/ask {text}` and sets `#case/<id>`. A case page works from the detail's own
`agent` view (`agentEls`), so a case opened from a push link draws right before the first status: off, only `why`.
Otherwise a reply box from the start (typed words may say what to do, and start a conversation in `typed_mode`), with
`Look into it` (`{case, look: true}`) beside it while there is no session and no turn; Stop in
`queued`, `running`, `waiting`, `closing` and `limited`; `limit_text`; and `resume_cmd`, shown as the server built it.

`lineEl` keeps a conversation's lines away from the data blocks: `you`, `asked` and `agent` are text, `claude` is
`{textOnly: true}`, and a `claude-tool` (and a capture's excerpt) is a fold with a `<pre>` set as text, never
`foldEl`. `liveEl` draws `live.text` text-only and `Running: <tool text> (age)`, the age moved by `updateAges`; with
neither, a turn that is running with no prompt waiting shows `agent.working` (`Claude is working…`), so a silent stretch
is more than a Stop button. A case
with no `no_verdict` from the server draws no "No verdict yet", and `claude_label` is the only source of `for Claude
Code` and `Claude looked`.

`pollCase` runs by `setTimeout` every 1.5 s in `queued`, `running`, `waiting` and `closing`, and every 15 s in
`limited`, with `after` set to the highest line id seen; a detail with `after` carries no `evidence` (up to 64 KB,
read by nobody polling) and cut prompts. It appends new lines and replaces the live and prompt regions only. Each new
prompt id, cut or not, is shown from one fetch of the case without `after`, kept by id until the poll stops listing
it: a poll's own copy is never drawn as a command, and a fetch that fails is tried at the next poll with nothing drawn
till then. When the state's kind, the session, `enabled` or `limit_text` changes, it draws the case once, which starts
the next poll if one is due, and a draw that fails leaves the page as it is and the poll goes on. A status poll that
finds a turn on the shown case with no case poll running (a push's tap, `hk ask`) draws it too, so the poll starts:
the case is in `open_cases` with a turn state, or, for a closed case, listed in `agent.running`. Coming back to the
page (`visibilitychange`) draws the shown case again, since a turn may have run and ended while it was away. With the
agent off in the middle of a turn the case page keeps Stop, the live text and the prompts (`stop_turn` doesn't need
the agent on) and offers no reply box or Look. A case opens at the bottom when a turn is going or a prompt waits. Each
box keeps its draft in `sessionStorage` (`hk-draft:ask`, `hk-draft:case:<id>`; every access in a try/catch), so a
reload brings it back, and a successful send clears it. The reply box and the live and prompt regions belong to a
per-case view (`caseViews`) and stay in the panel through a draw (`syncChildren`), so the draft, focus and caret are
never touched; the scroll position and open folds (`data-fold`, by line id) are put back. New text is followed only
while the reader is at the bottom of the panel (within 40 px): one who scrolled up to read keeps the scroll. A newer
draw, another panel or a close ends the running poll: the panel's signal aborts, or `view.run` moved on.

## hk and hwstat

`hk` (`bin/hk`, `hkcore/cli.py`) talks to the socket with root's CLI token. It opens a new connection per request.
Its exit codes are part of its interface: 0 ok, 1 something needs you or an error answer, 2 a wrong command line,
3 housekeepd not answering, and for `hk run` the tool's own exit. Started as `hwstat`, it is `hk dashboard` with
that name's options. `term.py` draws the dashboard; it replaces every control character in tool output before
drawing, so planted escape sequences never reach the terminal.

Three verbs exist so a permission rule can let them through with no tap: two only read, and the third only answers the
agent's own note. `hk show` prints what `hk cases` and `hk case <id>` print, and more than one positional is exit 2: `hk
case`'s two-word form taps, which is what made its prefix unsafe. `hk read` is `hk run`'s POST without `confirm`, with a
second bare word as the host; `run_now` refuses a `changes` tool with a 409 whose message is
`toolspec.CONFIRM_REQUIRED`, and `hk read` rewords exactly that ("<tool> changes things: use hk run"). `hk settle` needs
`HK_CASE`; the server decides the rest.

`hk ask` posts to `/api/ask` (`--finding N` as `{finding, look: true}`, or with the words; `hk status` shows ` [finding N]`
and one line saying how, for a finding marked `look`), then polls `GET /api/cases/<id>?after=<line id>` every second, each
line through `term.safe`
and never `LiveStream`, which would draw an `action` fence as a button. `after` is the highest line id seen, not the last
in the list, since a clock stepping back reorders them. Only a line's first line starts at the left edge, so nothing
Claude writes can pass for a prompt. The poll ends when `agent.state` is none of `queued`, `running`, `waiting` and
`closing`, with one more poll for a line that landed between that answer's lines and its state. Only then does it read
`agent.last`, since a Stop writes `stopped` at once: `ok` is exit 0, anything else 1. Housekeepd not answering is waited out
for 60 s, since a restart carries the turn on. With `--case N` and no words nothing is posted: it prints the case from its
start, which is how a prompt `hk status` cut is read whole. A prompt the poll brings cut is printed from one fetch of the
case without `after`, once per prompt id. While a command runs, one `running: <tool line>` line names it (`agent.live`,
already redacted), once per run. A turn that has shown nothing for 3 polls (`ASK_QUIET_POLLS`: Claude is thinking, before its first
text and between events) gets one `Claude is working…` line (`agent.working`, the server's words, said once per silence).
`--json` is one object per line: `{"case"}`, `{"line"}`, `{"prompt"}`, `{"running"}`, `{"working"}`, `{"done"}`.

`term.prompt_block` draws one prompt (`_head` puts them under the verdict; there, and in `hk prompts`, an indented line
names its case, `named`, and a case with a prompt is not listed again below; the dashboard puts the same words, clipped, under each
prompt line); `say`, `title` and `limit_text` are the
server's words. A prompt is never wrapped, because `wrap()` folds a run of spaces and this is what would run. No way to allow a
prompt shows unless all of it, as it would run, does: the status's `shown` is cut at 400 characters (`cut`), so that line
ends by naming `hk ask --case N`, and the dashboard does the same for one the width clips; and a prompt whose `shown`
differs from the raw command (`differs`: the redactor changed it, so `hk` may show `true [redacted]` where Allow would run
something else) offers only `deny [reason]` and says to read it on the page. Typing `hk prompt <id> allow` still works.
The reason belongs to deny, so only deny's form invites one. `hk prompt <id> answer` reads the question from the status
and refuses any other kind of prompt, because the server would drop the answers and run the command. A label goes to the
first question that offers it and can still take it, so two yes-or-no questions can be answered by label.

Options end at the first word: in `hk ask`, and in the reason after `deny`, everything from the first word on is the text,
so `hk ask why does rsync -a fail` and `hk prompt 7 deny use --dry-run first` keep their dashes (`split_options`'
`words_from`); a leading unknown option is exit 2 and the message names `--`. `hk ask -`, `hk tell -` and `hk settle -`
read stdin as bytes and replace what isn't UTF-8, as they do for an argument's bytes, so a piped log never makes a traceback.

Under `HK_AGENT`, `agent_refusal` runs before anything else and exits 2 with the reason. It refuses what is the user's
(`ask`, `prompt`, `prompts`, `tool approve`, `tool reject`: either word as a whole argument anywhere after `tool`, so a reason
that is that one word is refused too, except after `tool propose`, whose folder may have any name) and what Claude Code's rules, which match the words as
written, would miss: a verb not in lower case and an option before the verb (`--socket` or `--token-file` first, or
any option between `tool` and its verb). `hk run` and the other verbs that take a tap are not refused: the tap is Claude
Code's rule, not `hk`'s. `env -u HK_AGENT` gets past this; docs/limitations.md says so.

## The store

One SQLite file (`paths.db`), one connection behind one lock. Tables: `samples` (raw metrics, 14 days) and
`rollup` (5-minute buckets, a year), `runs`, `latest` (each card's last output), `findings`, `events`, `pushes`,
`cases` and `timeline`, `host_notes`, `items` (baseline and Expected), `fix_codes`, `agent_prompts` (what Claude Code
waits on; an answered one is kept 30 days, an open one until it is answered), `agent_tools` (the approved digests),
`tool_states` (the tools turned off), `proposals` (every tool proposed and what became of it; the rows stay) and `meta`. A database from an
older version gains its new columns in place when opened. Lock order is the engine, then the CaseBook, then the
store; the AgentRunner sits between the CaseBook and the store. The CaseBook never calls the engine.

## The watchdog

`watchdog/hk-watchdog` runs on another host from a one-minute timer. It reads `/etc/hk-watchdog.site.conf`, then
`/etc/hk-watchdog.conf`, with configparser; a later file wins key by key. Each run it checks `health_url`. When that
fails `fail_after` times in a row it probes `internet` and `host` to tell the cases apart, and pushes one of:
housekeepd is stuck (it answers, but its checks stopped), the host's network is offline, the host is down, or
housekeepd is not answering. When the watchdog's own host has no network, the check is not counted. It pushes
again when housekeepd is back. A missing required key, or a file it cannot parse, exits 2 so the unit fails where
it can be seen; errors never quote the file, which holds the topic. Its state is one JSON file.

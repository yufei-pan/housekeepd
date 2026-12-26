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
    hkcore/secretfiles.py  the exact values in the operator's key files (`secret_paths`), for scrub's known values
    hkcore/store.py    the SQLite history
    hkcore/web.py      the HTTP API on a unix socket, and the page's files
    hkcore/cli.py      hk and hwstat; hkcore/term.py draws for the terminal
    hkcore/agent.py    AgentRunner: drives the Claude Code CLI, one conversation per case
    hkcore/agentrules.py  what Claude Code may do and is told: its settings, its system prompt
                       (hkcore/agent-system.md; agent-scout.md for the scout) and the daemon's messages to it
    web/               the page (plain JavaScript, no build step)
    tools/             the public tools; tools/_lib/hktool.py is their helper, hkinv.py their shared readers
    watchdog/          hk-watchdog, which runs on another host

The core needs Python 3.13 and only the standard library. Everything that runs on a watched host (the tools,
`hktool.py`, `hkinv.py`, the runner's wrapper and the watchdog) stays Python 3.9, so older hosts work; the tunnel reader
parses TOML with tomli, shipped in `tools/_lib/tomli`, since Python's own `tomllib` starts at 3.11 (docs/deps.md).

The daemon runs these threads: the tick (every second), the cases (5 s), the notifier's pump (every second: `PUMP_S`), the daily
look and the digest checks (60 s), store thinning (daily: `THIN_S`), output cleaning (hourly), one triage worker, the web servers
and a pool for tool runs. The agent's tick runs every second too, and each live Claude Code process has a reader
thread and a stderr thread.

## Tools

A tool is a folder: `tool.toml`, an executable `run`, and any data files. `toolspec.load_tools()` reads every
folder at start. A tool with a bad `tool.toml` is kept as a broken tool with its error, so the page can show it.
`hk list` and `/api/tools` give each tool's `layer`: `repo` (from `paths.tools`) or `agent`, and `replaces`: the names of
the tools it turned off, which removing it turns on again. A tool's `hosts` there is always a list of host names:
`host = "all"` and `host = "any"` both reach the clients as the fleet's names (`Engine.inventory`), so the page's Run
form and `hk list` read one answer and no client maps the word itself.

The keys: `title`, `description`, `card` (false, true or `"per-host"`), `order`, `every`, `timeout`, `changes`,
`host`, `user`, `run_on`, `auto`, `person_only`, `page_only`, `holds_container`, `label`, `triage`, `look`, `needs_confirm`, `events`, `keep_detail` and `[params]`. `runs_per_case` is read as
nothing since 2026-11-07: its one user, the scout's web reader, is gone.
- `auto = true` (needs `changes = true`) lets an approved safe-list entry run the tool on its own; `label` is the
  words for its fix button, such as `"Restart {unit}"`, with each `{param}` filled from the button's arguments.
- `person_only = true` (needs `changes = true`, and never with `auto`): no automatic path starts it (a fix code, a rule,
  triage); `hk run` does, a Claude turn's included, judged by the permission mode: see Tools only a person starts,
  under Cases.
- `page_only = true` (needs `changes = true` or `needs_confirm = true`, and never with `auto`): only the page starts it,
  never `hk run`: see Tools only the page starts, under Cases. `/api/tools` and `hk list --json` give it as `page_only`,
  and `hk list` says `page only` in place of changes or confirm.
- `holds_container = "<param>"` (needs `changes = true`, and never with `auto`; a name that is no param of the tool makes
  it broken): the tool holds back from its update the container that param names, so every run of it passes the hold's
  door in `run_now` (Holding a container back, below), and triage never offers it as a fix.
- A param's `auto = false` (default true): a run that gives it a value is a person's one-off, which the safe list never
  offers as a rule and triage never proposes as a fix (`toolspec.one_off`), so an `auto` tool's other runs still earn
  offers. update-retry's `release` is the one: an entry for it would undo every later hold of that container, and
  a proposed one would lift a hold under a plain Retry's label.
- `host` is a name, a list, `"all"` or `"any"` (the caller picks). With no `host`, the tool runs on the host marked
  `local = true`. With no local host that is an error on the tool.
- A tool with `changes = true` is never scheduled. It runs only from a tap, `hk run`, or a checked fix.
- `triage = false` (default true) takes a tool off triage's belt, and `maybe_look` queues no Security review for its
  known items. Nothing else reads it.
- `look = false` (default true): the daily look's evidence (`evidence_for`) leaves out the tool's open findings and the
  cases opened on them by a tap (source `finding`, ident `<tool>/...`): it is for a card whose findings aren't the local
  model's to raise again, since what a look raises stands under Needs you and leads the digest. A finding that
  pushes by itself (a fail, a security item, a failed auto-fix) pushes whatever the key says. `look` is read before
  every other key, so a tool a later key breaks keeps it. Nothing else reads it, so such a tool is `triage = false` too:
  triage's verdict on another case it ran the tool for carries its words.
- `needs_confirm = true` makes `run_now` refuse a run without `confirm`, with the 409 a `changes` tool gets, and a page
  run takes its one confirm and the run code (`Engine.tool_needs_code`). It isn't `changes`: `_mark_due` and `fix_tools`
  read `changes` alone, so a run refreshes no card and the tool is never offered as a fix.
- `hk run` and `hk read` send `case` from `HK_CASE`, `/api/run` passes it on, and `_run` keeps it in `runs.case_id`, so
  a run's row names the case it was for. Nothing counts by it, except that a run which names a case is a model's (a
  Claude turn's, or a read of triage's): its arguments are redacted before they reach the host it reads, a restart that
  is no fix is refused for it, by hand or not (see Units whose restart is no fix), a hold's run is refused for it unless
  it is `hk hold`'s own (see Holding a container back), and it is never a person's tap (see Tools only a person starts).
- `events = true` (default false) says what the tool finds happened and stays in its window (`logins`: a login in the last
  24 h), so no fix clears it: its findings' cases get no Resolve check (`CaseBook.check_of`). Nothing else reads it.
- `keep_detail = true` (default false): its scheduled runs pass `--detail`, so the output the store keeps is the whole
  detail and a card's detail view shows it at once (The page and the API). The tool prints what only `--detail` adds
  as a `detail` block (`Report.detail`), which the card leaves out, so one run gives the card, its findings and the
  detail. It needs a schedule (`every`, or a card's default). A run of it applied as a scheduled run (the Resolve check,
  and the scheduled run's twin below) passes `--detail` too. On: `cve` (8 to 79 s a run, nearly all of it the feeds),
  whose `--detail` was measured to cost nothing more (2026-11-11, every host). Off: `setuid` (1 to 64 s, the walk): it
  has no card, so only `hk read` and Claude would read a kept copy, and for a security list a fresh walk matters more
  than the wait; `inventory`, whose `--detail` prints a table instead of its `inventory` block (a scheduled detail run
  would stop its rows), and whose live detail takes 0.4 to 7 s; and the 60 s to 10 min cards, whose live detail takes
  under 2 s.
- A bad value in any of the five (`triage`, `look`, `needs_confirm`, `events`, `keep_detail`) makes a broken tool naming the key, and so does `needs_confirm` with a card or an
  `every`: a confirm can't be scheduled, and a card tool goes on triage's belt, which can't give one.
- A tool on the local host gets `HK_AGENT_COMMAND` (the `[agent] command`) and `HK_AGENT_PATH` (the `[agent] path` folders joined by `:`) when they are set; a remote host never does.
- `/api/self` gives `tools_loaded`, every tool the engine holds (broken and off ones included: the start log's `started:
  N tools`), `tools_off`, and `tools_ran`, how many of the held tools ran in the hour (counted at the daemon, since a
  tool since removed has runs in the hour but is not held, and "16 of 15" would read as a fault). The housekeepd card's
  headline says what each count counts: "<n> of <m> tools ran in the last hour (<k> off) · <r> runs/h · …", or "<n> tools
  ran in the last hour" from an older daemon with no `tools_loaded` (2026-11-07: the triage model read the smaller
  count against the log's tool count as a broken deploy and pushed).
- `/api/self` says of each tool whether it's `scheduled`. The housekeepd card's slow and heavy lines are about what runs
  by itself, so they judge only a scheduled tool (an older daemon's answer, with no such field, judges all); its failing
  line judges every tool, and fires at 3 failures in the hour that are also half its runs or more (2026-11-07: at "3"
  alone many warns in a week, the ones at 5 to 10% load blips). Heavy is memory only: its CPU line's warns were a daily
  scan's, heavy by design. `failures` counts timeouts and non-zero exits, but not exit 2 of a run someone
  asked for (a refused argument, answered where it was typed); a scheduled run's exit 2 counts.
- `run_on = "local"` runs every host's instance on the hub, for tools that read housekeepd's own history.
- Durations are tolerant: `60s`, `5 min`, `1h30m`, `2 days`.
- Params are typed (`date`, `int`, `number`, `text`, `bool`, `choice`, `host`). `toolspec.resolve_args()` checks
  every argument before a run, from any caller. A param named `expected` is filled by the engine on every run.

**Running a tool** (`runner.run_tool`). The core builds a tar in memory: `off-limits.txt` (the host's list from
`hosts.toml`, written even when empty, and a tool fails closed without it), the `_lib` files, then the tool's own
files. A tool file wins a name clash with a `_lib` file; neither can replace `off-limits.txt`. `tool.toml` itself is never in the tar, and
what the site wrote down about another host isn't either: of the `expected/<host>.txt` lists only the run's own host's
goes (`<host>` is its name up to the first dot, in lower case, `toolspec.expected_list`), and of `hosts.txt` only its own
lines. The tar goes on stdin to `runner.WRAPPER`, a small Python 3.9
program passed with `python3 -I -c` (so nothing in the folder a login starts in is imported), locally or through ssh.
The wrapper unpacks it in a temp folder, runs `run` in its own session with the arguments as `key=value`, kills the whole
process group at the timeout, and reports the run's rusage on stderr. Output is capped at 1 MiB (the card of a run cut
there says so in its first line: "Closing", under The engine), and a line of it at 4,096 characters
(`blocks.LINE_MAX`, "The markdown stream"). `run` learns the host
(`HK_HOST`), its name (`HK_TOOL`) and whether a person asked for this run itself (`HK_BY_HAND`, `hktool.by_hand()`:
`run_now`'s `by_hand` with no case named).

A tool without `changes` runs under `RLIMIT_DATA` of 1 GiB (`READ_DATA_MAX`), set by the wrapper on itself, so on every
process of the run: a source that sends without end (a stream read whole, a container's answer) then fails that run alone,
`exit 1: MemoryError (a tool that only reads may hold 1 GiB)`, and takes no memory from the host's other work. The limit
counts what a process maps to write to, 8 MiB of stack for each thread by default; the host card, with a thread for each
mount and drive, asks for 2 MiB. A `changes` tool has no limit: it may start something big.

**The connection to a host** (`runner.ssh_argv`). ssh takes the first value it reads of an option: `BatchMode` and
`ConnectTimeout`, the host's own `ssh_options`, housekeepd's, then the person's ssh config. So a host can ask for more
(`StrictHostKeyChecking=yes`) and no config of a person's changes the rest. `StrictHostKeyChecking=accept-new` keeps a
new host's key and refuses one that changed: ssh exits 255, so the host is unreachable, with ssh's own reason. The runs on
a host share one connection per user, whose socket is housekeepd's own, `ssh-<user>@<the host's name in hosts.toml>` in
the folder of its API socket (ssh's `%C` is the same for two entries that reach one address in different ways): a
connection some other program opened checked the key by that program's options, and one housekeepd opened for others
ended when it stopped. The key is checked when a connection opens. A dead one ends after three unanswered questions 10 s
apart (`ALIVE_S`), so a host that went away reads as unreachable within the host card's own run, before the core would
have to kill it (which says nothing of the host: "Unreachable hosts", under The engine).
A path over 90 characters (ssh first makes it 17 longer, and a socket's path ends
at 107), or a folder, user or name with a character a `ControlPath` can't hold, shares none (`ControlPath=none`): ssh
refuses to start with a path that doesn't fit. What ssh says on stderr about a shared connection it could not use, or a key
it has just kept, is taken out of a run's stderr (`runner.SSH_REMARKS`), so it is never the reason a run gives.

Exit codes: 0 is a whole run; 3 means one of the tool's sources did not answer (findings it printed count, but
none closes for being missing); 124 is a timeout; 255 from ssh is an unreachable host. Anything else fails the run.
A run can also say, per key or for a whole kind of keys, that it could not look (`unknown [<key>] <why>`, "The
markdown stream"): that key's open finding holds, and the rest of the run counts as whole.

**The host card's disks** (`tools/host/run`, `collect_disks`). Each measured mount's fill is read by a child process
of its own (`ask_fill`: the tool's own interpreter, `sys.executable`, `-I -S -c <ASK> <mount point> <major:minor>`,
through `hktool.run_cmd` with `DISK_READ_S`, 20 s), never in the tool's own process, all mounts side by side. The child
prints `ok <frsize> <blocks> <bfree> <bavail> <files> <ffree>` or `errno <n>`, read by a strict rule; no answer in time
is "no answer", and anything else (no child started, other text) is a source that failed for the run: exit 3, with no
`unread:` finding and no `unknown` line for the mount (a stop its mount table line shows is a finding, as for any
mount). A mount that did not answer, answered ENOTCONN or ECONNABORTED (its connection gone), answered another error or
answered 0 bytes used and 0 available is one finding, `unread:<mount>` (a fail, a fail, a warn, a warn), with `unknown`
lines for its `disk:` and `inodes:` keys. When none of a mergerfs pool's branches answers, the pool answers 0 and 0 as a
success (2.42.0, probed: every branch folder gone, every branch a dead FUSE mount, or a mix; its statfs skips a branch
that fails, and with any left it answers theirs). The card can't tell that from a filesystem that counts nothing as used
or available: one with no size of its own (a FUSE one with no statfs of its own gets every count 0 from libfuse), or one
with a size, nothing used and nothing available (an empty pool with `statfs-ignore=nc` and every branch tagged NC:
probed, 15360 blocks, all free, `bavail` 0). So it is a warn, for every type. A pseudo filesystem that `SKIP_FS` doesn't
list may answer 0 used and 0 available too (`nfsd` did, before it was listed), or an error (ENOSYS, when it has no
statfs), and then shows the warn on its host, where earlier versions dropped a 0 used and 0 available one without a
word. The fix for one is its type in `SKIP_FS`, as `nfsd` got, or its mount's path in the host's `off_limits` list in
`hosts.toml` (housekeepd sends that list with every tool run, as `off-limits.txt`), which needs no change to the core;
until then, or until it is unmounted, the warn stays. A FUSE mount (`fuse`, `fuseblk`,
`fuse.<subtype>`) made without `allow_other` whose filesystem's options name a `user_id` or `group_id` other than the
card's own (its real and effective ids) is another user's (or group's) own, so it is not measured or asked, as
`SKIP_FS`'s types are not. With the fuse module's `allow_sys_admin_access` off, its default, the kernel lets no other
caller into it, root included, and would answer the card's statvfs of it with every count 0 (v7.0.14 `fs/fuse/inode.c`
`fuse_statfs`, `fs/fuse/dir.c` `fuse_allow_current_process`; the kernel prints both ids on every fuse and fuseblk
mount); with it set the kernel would let root in, and the card still leaves the mount out, as it does not read the
parameter. virtiofs, a type of its own that the kernel checks as `allow_other`, is measured. An
XFS mount point is `stat()`ed (the shut-down check, `readonly:`) only when its own fill read answered, an error
included: a stat of a mount that hangs would hang the tool. One that got no answer is not, and its `readonly:` key is
`unknown` too; one the tool could not ask is not either, and needs no line, as its run is exit 3. A hang that begins
between the read and the stat() is not guarded. Why a child: a statvfs on a FUSE mount whose daemon has taken the
request and never answers can't be ended. The caller stays in the kernel, past SIGKILL, until the daemon answers or
dies, or the kernel cuts the connection off (probed on a 7.0 kernel, 2026-11-23; the cut-off, `fuse_abort_conn` in
`fs/fuse/dev.c`, from the source); in a thread of the tool it kept the tool from exiting, so every run timed out and
left one unkillable process. A child stuck that way is left behind by `run_cmd`: about 8 MB (a probe read 7.9 MB),
uninterruptible (it adds 1 to the load average), and on the hub in housekeepd's control group, so a restart of
housekeepd while it is stuck is expected to wait for systemd's stop timeout (the unit sets none, so systemd's default
applies; not measured, and systemd may wait more than one timeout). It goes as soon as the daemon answers or dies, or
the kernel cuts the connection off. Each run reads the process table first (`waiting_asks`): a process of the tool's
uid, begun at least `DISK_READ_S` before the run, in the tool's mount namespace, running the tool's own interpreter
file, whose arguments are exactly an ask's, is an ask still waiting on that mount's path and major:minor, so that mount
is not asked again and reads "no answer" at once, and the stuck filesystem keeps one child. The uid, the file and the
namespace are what the kernel says (the owner of `/proc/<pid>` and the links `exe` and `ns/mnt`), and each stops one
kind of process: another user's has another uid; a setuid program has the uid (when it is root's) and runs its own file;
a container's root has the uid and may run a file of the same path, but has a mount namespace of its own. None is enough
alone: an ordinary user can point their own process's `exe` at the interpreter (`prctl_set_mm_map` in a user namespace
of their own: from the source, not probed) and shares the host's mount namespace, so for them it is the uid that stops
it. The links are read and never followed: a stat() through `exe` is the getattr of the filesystem the binary is on,
which may be the hung one (`ns/mnt` points into nsfs), while readlink() calls no filesystem (v7.0.14 `fs/proc/base.c`).
A program's name and its arguments are text any user can write, and a setuid program started through a symlink named
like the interpreter has both, so they decide nothing alone. The age test keeps a run beside this one from reading its
own healthy child (it lives milliseconds) as a stuck one; so a run begun within `DISK_READ_S` of a stuck ask (a manual
run, a Resolve check) asks again and leaves one more child. After a restart that gives the tool another mount namespace
(housekeepd's own unit sets none), or an upgrade of the interpreter's file (its link then reads "... (deleted)"), a
stuck ask is not recognized once, and one more child is left; nor is one of another interpreter file (a run whose PATH
finds another python3). Nothing is stored: the kernel keeps the stuck child, and the next run reads it. A new mount at
the same path of another device is another filesystem, with another major:minor, and is asked; a block device mounted
there again keeps its major:minor, so while a child of the old mount still waits, the new one reads "no answer" too.

**An ext4's recorded errors** (`fs_errors`). For each ext4 or ext3 in the mount table (the ext4 driver serves ext3 on
every kernel whose source was read, 5.14 to 7.2, with the same folder; ext2 is not read, even where the ext4 driver
serves it with a count: a kernel with `CONFIG_EXT4_USE_FOR_EXT2` and no ext2 driver of its own; elsewhere its own driver
keeps none), one per filesystem, one sysfs file is read, never the mount, so an off-limits or read-only one's is read
too (the count is the filesystem's own record, not its mount's): `/sys/fs/ext4/<name>/errors_count`, `<name>` the
kernel's name for the device, found as the f2fs flag's is (`block_name`). It is named as its disk is (`filesystems`);
one the card doesn't list (read-only) by the same rule over its mounts. Each one with errors is its own `fserrors:`
warn, and the disks line names it in amber when it ranks among its worst three, as it names the other disk items, a
read-only one too; so the card never says `disks ok` beside one. The count is the superblock's count of errors since the
last full check, the kernel's own "error count since last fsck", which it logs daily while it is over 0. Over 0 is
`fserrors:<mount>`, a warn: the filesystem has recorded errors and needs a fsck, but it need not be stopped (under
`errors=continue` it stays writable), so it is no fail. The count stays across mounts until a full fsck, so the finding
closes when a fsck clears it, with nothing stored; it closes too when the filesystem is unmounted (its key is the
mount's, as `disk:`'s and `readonly:`'s are) and opens again at the next mount while the count stands. A shutdown
records no error by itself, and while the block device is itself read-only the kernel records none at all, so no count
rises then. A stopped filesystem with recorded errors gets both findings, neither closing the other: `readonly:` says it
stopped, this one that it has errors. A count that can't be read (no file under that name, an unreadable one, text that
is not a decimal number) is `unknown [fserrors:<mount>]`, which holds an open finding and opens none.

**The disks' metrics and `disk-trend`.** The host card writes `disk_pct.<name>` for each mount whose fill read answers
some bytes used or available, `inode_pct.<name>` where that filesystem has an inode table (btrfs and vfat have none),
and `disk_gap.<name>` (1) for each mount it measures but could not read or could not ask this run: an `unread:` one at
any level (0 bytes used and 0 available included), or one it could not ask (that one makes the run exit 3, an unread
one doesn't; an exit-3 run's metrics are stored all the same).
A mount's name (`metric_name`) is one per path, the same on every run, with nothing stored: `root` for `/`; the path's
slug (each run of characters other than ASCII letters and digits one `_`, the ends trimmed) where the slug is not
`root`, `/` and the slug with each `_` read as a `/` give the path back, and it has at most 54 characters; else the slug
cut to at most 45 characters, a `-`, and 8 hex digits of the SHA-256 of the path. 54 is where `Report.metric` cuts a
name (64) less the 10 of `inode_pct.`, the longest family, so no family's metric is cut and a mount's three carry one
name, the key of its `disk-fast:` finding. A slug holds no `-`, so a kept name never meets a hashed one, and two paths
share a name only through a hash collision. Two names meet where a reader puts them together: `disk-trend`, over the
names with a sample in its 6 h window (a false trend), and the store, which keeps a name's series for a year (`hk
history` reads any span). Two of n hashed names share a hash with odds about n² / 2³³. For scale, one host's own
`disk_pct` names in the store (by an older rule, so a guide, not a bound): about 1,090 in its busiest 6 h (nearly all
throwaway mounts of tests), about 1 in 7,000 at that n; 1,533 in all, about 1 in 3,650. So `/srv/a_b`, `/srv/a-b` and `/root` are
hashed, and never `/srv/a/b`'s `srv_a_b` or the root's `root`.
`disk-trend` judges each filesystem from 6 h of its `disk_pct` samples and reads the `disk_gap` names with a sample in
the last 15 min (`FRESH_S`, the window in which it takes the card to be reporting): such a filesystem is not judged,
whatever its samples, and gets `unknown [disk-fast:<name>]`, so its open "fills in about N h" holds for as long as the
card can't read it. Once its gap sample is older the spell has ended, and it is judged as any other. A filesystem at 80%
or more whose samples stopped while the card reports (unmounted, made read-only, made off-limits: gone is no proof that
it stopped filling) gets the line too, while its last sample is in the 6 h window; after that nothing is printed for it,
and its finding closes as one the tool stops printing. So does a live one at 80% or more with under 4 h of samples (not
known yet); below 80% they could make no finding and are skipped. `disk-trend` exits 3 only when the API does not
answer, the card is not reporting, or a history can't be read. It takes a name as it is, and its words say `/` for
`root` and the name for any other: none is turned back into a path, as a hashed one can't be and one an older card
wrote (a slug) may hold an `_` that was not a `/`.

**An SSD that can't be read.** SMART health is read with `smartctl -n standby,3`, so a disk that sleeps is never woken
for it: it answers with exit status 3 (`SSD_ASLEEP`), as does one whose question about the power mode fails, which
smartctl takes for asleep. It gives no health then, and neither does a disk that can't be opened, fails the command,
or has no smartctl to ask it: for every SSD that reads neither ok nor fail the run says `unknown [smart:<disk>]`, so a
`smart:` fail that is open holds until the disk reads ok, and nothing is drawn for a healthy one. A disk that was pulled
gets no line, so its fail closes.

**A watched container.** The host card asks docker about all of a host's watched containers in one `docker inspect
--type container`, so a docker that hangs costs it one 10 s timeout and not one a name. A container is up only where its
`.State.Status` is `running`: one in a restart loop reads `restarting`, though its `.State.Running` is true. A name
docker has no container of is not running; no answer (a dead daemon, a timeout) is unknown, and the run exits 3.
While `update.service` runs, a container that is not up is not judged: the run says `unknown [container:<name>]`, so a
fail from before the update holds through it and none opens for one the update is recreating.
A container that is down has a Log button, as a failed unit has: `journal unit=docker:<name>`. Docker's default keeps a
container's log in a file of its own, not in the journal, so `journal` reads it with `docker logs --timestamps --since
--tail` (`container_lines`): both streams as one log by docker's time for each line, shown in the host's own time, colour
codes taken out as journalctl takes them out, with the journal's own search, counts and cuts, through the one door every
tool's output passes. The name is checked by `hktool.container_name`. `--tail` counts Docker's entries, and a line over
16 KB is several, so a read is cut when docker's times in both raw streams reach the number asked for; a cut one says that
only a search (`grep`) reaches further back, since a shorter `since` keeps the same newest lines. An update makes a
container anew with an empty log, and `max-size`, where set, drops the oldest lines, so an answer that was not cut says
that neither is in it.

**An NVMe drive's lifetime writes.** The host card writes `nvme_written_bytes.<name>` for each NVMe controller whose
SMART log (`nvme smart-log`, read every run for the health columns) holds a Data Units Written count that reads as a
whole number of 0 or more (a JSON number, or a string of ASCII digits), times 512,000 (one data unit is 1,000 units of
512 bytes). It is the drive's own counter, kept across boots, so a reader takes the bytes written in any span as the
difference of two samples. The name (`written_name`) follows the drive, never the controller's number, which a boot may
give another drive: the model's slug (as a mount's, cut so the whole name fits in 64), a `-`, and 8 hex digits of the
SHA-256 of the model and the serial (sysfs `serial`). One series is so one drive's counter, and the slug tells a reader
which model's rating applies. A controller whose serial reads empty has no name and no metric; the core reads nothing
from these. Two of one host's names share a hash with odds about n² / 2³³ (about 1 in 134 million at 8 drives).

**The inventory** (`tools/inventory`, its readers in `hkinv.py`). Rows of `inventory.KINDS`, read without running anything
it doesn't know:
- A host process is one whose `/proc/<pid>/root` is pid 1's by `(st_dev, st_ino)`. A mount namespace of its own doesn't
  make a container (a hardened unit has one), and pid 1's makes the host's: so is one off pid 1's root whose `ns/mnt`
  link reads as pid 1's (`hkinv.chrooted`, which answers both rules here). In pid 1's mount namespace a root of its own
  can only come from `chroot`, since a container or a bwrap sandbox always has a mount namespace of its own, and while
  that root sits on a mount of the host's tree the kernel prints the process's files by the host's paths, whatever its
  root link names: a packaged browser's sandboxed children (rooted in an exited helper's `/proc/<pid>/fdinfo`), a chroot
  whose folder is gone. A root on a mount the host's root doesn't reach prints by that tree's paths: rare, and not
  guarded. So is one chrooted into a folder of the host's tree, in any mount namespace (avahi into `/etc/avahi`,
  postfix's pickup into its queue, rtkit into `/proc`, each in a hardened unit's): its root link, read from the host,
  names that folder, and the folder has the process's root's device and inode. A container's root link names `/`
  (another device and inode: the root of a mount in its own namespace), and a removed folder's `<folder> (deleted)`
  names nothing, so neither is the host's by its folder. A root link that names an off-limits path is never looked at,
  and its process stays off the host's root. Neither rule needs a container listing, and a throwaway
  container's or a sandbox's process whose root its mount namespace was switched to (a container's, a bwrap or Flatpak
  root: `pivot_root`, or a mount moved onto `/`) never becomes the host's (a sandbox bound to the host's root,
  `bwrap --ro-bind / /`, has the host's root and is the host's by the first rule).
  The kernel draws such a process's exe, maps and open files from the reader's root, so they read as the host's paths.
  The tunnel reading keeps pid 1's root alone: a chrooted tunnel program names its config by the chroot's paths.
  Owners are asked in one call (`hkinv.owners`: `dpkg-query -S`, `pacman -Qo`, `rpm -qf`). pacman's `-q`
  isn't used, since bare names don't say which path each answers. `ok` False means no `binary` row at all, because nobody
  can then say a process has no owner.
- A walk of the host itself (`hkinv._open_contained` with the off-limits list) never enters `/proc` or `/sys`
  (`KERNEL_TREES`), by name or through a link: opening or reading one of the kernel's own files can act, and a home's
  owner can put such a link where a tool reads. `/dev` is no such tree: the walk opens regular files only, never a
  device, and a program can run from `/dev/shm`.
- An owned process flags its package's row with `running` and `exposed:*`, in place, so `--changes` stays quiet. An
  unowned one is a `binary` row (`hkinv.row_name`): its `system.slice` unit, flagged `service`, unless the unit was made
  at run time (`systemd-run`: its file is in `/run/systemd/transient`, and its name is that run's alone); an
  interpreter as `python+poller.py`; else its path with version-shaped parts as `*`, the version column keeping what was
  cut. A version is what was cut, a hand-installed Node's header, a Go binary's build info with a real module version,
  or `sha256:<12>`.
  A unit has a row when a program in it is unowned. It has the flags of every unowned program in it, and of a package's
  own too once the program that started first is unowned, so a service that a launcher starts (`uv run`, a wrapper that
  stays, over a venv on the distro's Python) says itself what it exposes. Its version is that of the program that started
  first, by `/proc/<pid>/stat` start time (field 22, read after the last `)`, since comm can hold one; the pid breaks a
  tie; pids wrap, so the lowest isn't the oldest), and it has none when a package owns that one: the package's row says
  it, and a passing child can't change it. Every other unowned program in the unit has a row of its own as well, by its
  path or script, with its own version and flags: a new program inside a known service is a new row. The card's count of
  programs running from no package leaves out a unit's row that stands for no program of its own (the first one
  owned). A key met with several versions is printed once for each, and the store keeps the highest.
- Named places are one level of `/usr/local/{bin,sbin,lib}`, `/opt` and root's `bin`, each by its own name (a
  version-shaped name is not cut). A folder is `folder`, with its version file; in a bin folder everything else, a symlink
  too, is `binary` with source `fs`; in the others a symlink is a `folder`. A symlink or an off-limits entry is its name
  alone, and an entry is judged from the folder the walker opened, by the path the walk really took.
- Tools: npm, snap and flatpak are asked; uv's receipts and each home's `.cargo/.crates2.json` are read through the walker
  (cargo is never run: it is not on a service's PATH, and it would be a program out of a home run as root). A cargo file
  that doesn't parse costs its own home alone, and `lang_tools` names that home. The inventory's run is then not whole
  (`Not answered: cargo (<home>)`), since the rows it lacks would read as gone; the CVE watch goes on (below). A crate
  whose key there starts with `path+` was built from a folder (`hkinv.LOCAL_CRATE`): its row is like any other, and the
  CVE watch doesn't ask about it. One from a git repository or another registry is asked by its name.
- `exposed:<proto>/<port>` is the Security card's `beyond`. `exposed:vpn/*` is that of a running container, not on the
  host's network, whose network has a VPN interface, and of those on its network (below, "A container's `exposed:*`").
  `exposed:tunnel/<port>` is a listener
  at a target named by a running tunnel's config, when the target's address is this host's: the site names the programs
  in `_lib/tunnel-programs.txt`, and `hkinv._config_targets` reads a config by frp 0.72.0's own steps, keeping only each
  service's target and `includes`, since those files hold tokens. What it does not understand is unknown, never
  harmless: an earlier design looked for the forms it knew and took every other line as harmless, and each review found
  another form (a store, `includes` in YAML, a quoted `"includes"`, other-case names) that hid a published service
  beside a real one. The user's pick of 2026-11-11, "Only what it fully reads (Recommended)", turned the rule round. A
  second design read the file itself, one key a line, and kept its own notes on which table a key belonged to; three
  review rounds each found a place where those notes and TOML's tree differed (a key twice in two cases, one table
  written in two cases, a target's name used as a key in a service's metadata). The user's pick of 2026-11-11, "A real
  TOML parser (Recommended)", came after those three rounds and a check that measured four readers against frp's own
  program. It took that part out: the reader parses the file into TOML's tree and applies frp's steps to the tree.
  1. A template (any `{{`) is a shape: frp fills it from its environment before it reads the text. In a main config, so
     is a line go-ini takes as a `[common]` section (`_ini_section`: after leading space, `[` up to the line's last
     `]`), wherever it stands, a TOML string included: frp asks go-ini first and reads such a file as INI
     (`DetectLegacyINIFormat`, `pkg/config/load.go`). Neither file is read on.
  2. The rest goes to tomli 2.5.0, the parser Python ships as `tomllib`, shipped in `tools/_lib/tomli` and used on every
     host (docs/deps.md): a file it refuses, or one that is not UTF-8, is "not TOML we can parse". frp's parser
     (go-toml) and tomli agreed on all 55 edge documents, which went through frpc 0.72.0's own `verify` (it accepts or
     refuses and prints no tree), and gave the same tree on 183,483 random ones, compared with go-toml used as a library
     (a build just before the v2.4.3 that frp pins); both were measured on 2026-11-11. The 137 forms of
     tests/test_hk_tunnel_forms.py went through `verify` too (below).
  3. Every table's names are folded as frp's JSON decoding matches them, Go's `bytes.EqualFold`: case aside, the long s
     (U+017F) is `s` and the Kelvin sign `k`, and nothing else meets a letter of frp's names (checked over every rune;
     Python's `casefold` would be wrong, since it takes `ß` to `ss`). Two names of one table that fold to one are a
     shape, at any depth and however the file spelled them (a header, a dotted key, a quoted key): frp takes one of
     them, and which is not ours to guess.
  4. Every top-level name is one of frp 0.72.0's (`FRP_TOP_NAMES`: the json tags of `ClientConfig` and
     `ClientCommonConfig` in `pkg/config/v1/client.go`, and `version`, the tag of `APIMetadata` in `api.go`, which
     `ClientCommonConfig` embeds; `store` left out on purpose: frp takes services from it through its admin API, and we
     don't read it). `includes` is a list of strings; `proxies` a list of tables, and `proxies = []` names none.
  5. A target is read at its two fixed places only: a service's own `localIP` (127.0.0.1 unless set, and an empty one is
     not set: frp fills it, `ProxyBaseConfig.Complete`) and `localPort`, or, when the service has a plugin, the plugin's
     `localAddr` alone: frp hands every connection to the plugin and never dials the service's `localPort`
     (`client/proxy/proxy.go`, read in the source, not run), so a plugin with no `localAddr` (socks5, static_file) is a
     service with no target whatever `localPort` says. The same names anywhere else (a metadata map, a header table) are
     no target. A port is a TOML integer from 0 to 65535; anything else, and an address that is neither a name nor an
     address, is "a target we can't read", and a port beside such an address is not guessed onto loopback.
  6. A main config that holds nothing (empty, or comments only) is a shape: the program may not be frp. An included file
     with nothing in it publishes nothing.

  What was measured and what was read. frpc 0.72.0's own `verify` was run on the 137 forms of
  tests/test_hk_tunnel_forms.py (checked 2026-11-12): it accepts or refuses each as the forms say, 0 disagreeing, and
  the INI test of step 1 and the trailing-slash `includes` rule below were measured through it with a marker. What frp
  then does with a config is read in the v0.72.0 source and was not run against a live frps: that a plugin dials only
  its `localAddr` (step 5), that an included file's own `includes` is not followed, and that `--config-dir` ignores
  `-c`. Each is pinned as the source reads it: the first by the forms, the other two in
  tests/test_hk_tool_inventory.py (`test_an_included_file_is_not_followed_for_its_own_includes`, and the command-line
  tests of `_config_file`). A wrong reading of the first two would leave a port unread, a silent miss; a wrong one of
  the third only widens "targets not known".
  A file read whole that names no service publishes nothing, with no rule of its own: a visitors-only frpc, `proxies =
  []`, or an `includes` that matches no file. Where a file has a shape but parses, the targets it does give are still
  reviewed. Each entry of `includes` is a literal folder and a file pattern matched on the base name, split as frp
  splits it, with Go's `filepath.Dir` and `filepath.Base`, which ignore a trailing slash (`conf.d/` is the file `conf.d`
  of the folder `conf.d`: frp loads a file named like its folder), a relative one against `/proc/<pid>/cwd`. The folder
  goes through the walker and the off-limits list before it is listed, a wildcard in the folder is unread and never
  expanded, a pattern is `*` and `?` only (frp matches with Go's `filepath.Match`, whose `[^a]` classes and `\` escapes
  differ from Python's `fnmatch`, so a pattern with `[` or `\` is an include not read), and each match is read by the
  steps a config is, step 1's INI line and step 6 aside. It goes one level: an included file's own `includes` is not
  followed, because frp doesn't (it reads `includes` from the main config only, and takes only proxies from an included
  file: `pkg/config/load.go`, v0.72.0, read in the source, not run). A config and its includes go through one loop and
  one reader, so an included file that isn't whole counts as a config that isn't. A file is read once as each role it
  has (a main config, an include), so one that is both (a main config its own `includes` match, or another program's
  include) is read twice; what is kept is its result, never its bytes (a folder of files of a megabyte each, written by
  whoever can write a tunnel config, would otherwise all be held at once by a root process). All the tunnel files of a
  run share one limit, `TUNNEL_CONFIG_LIMIT` (1 MiB; a config is a few KB): a file that no longer fits is not read. One
  that can't be read leaves the program's targets not known, and a pattern that matches nothing adds nothing; a match that is a folder is
  passed over. The command line goes through the same rule: a program counts as read only when it was started with one
  config file and nothing else (`-c x`, `-c=x`, `--config x` or `--config=x`; `_config_file`), since a second flag, a
  subcommand or `--config-dir` may change what frp runs (`--config-dir d` runs the files of `d` and ignores `-c`:
  `cmd/frpc/sub/root.go`); anything else is "started with options the reader doesn't read".
- A container's `exposed:*` are a running one's published ports and a VPN interface in its network (`exposed:vpn/*`,
  below), or on the host's network the listeners of the processes sharing its root. On a network of its own (a bridge) a
  tunnel target at one of its own addresses (`docker inspect`'s `NetworkSettings.Networks.*.IPAddress` and
  `GlobalIPv6Address`, and the same pair at the top of `NetworkSettings`, which podman and an older docker give, read
  for every engine; `Ctr.addresses`) is `exposed:tunnel/<port>` too, for the whole container, as a published port is:
  frp on the host reaches it with no port published, and what listens inside is in the container's own namespace, which
  isn't read for these words (`hkinv.container_flags`). A target written as a name is never placed at a container, nor is an address this host holds (the Security
  card says "nothing listens there now" for it, so no two cards name two owners). While a
  tunnel's targets aren't known (for any reason, below, or no tunnel-programs list) every listener counts as exposed,
  and so does every running container with an address (its own, or its owner's when it shares that network):
  `exposed:tunnel/*`, whatever it listens on and publishes. A container on another's network (`NetworkMode`
  `container:<id or name>`: `--network container:<x>`, compose's `network_mode: service:<x>`, a podman pod's members,
  which name the pod's infra container by its full id, an app behind a VPN container) has no port or address of its own:
  `hkinv.containers` gives it the network, ports and addresses of the running container of the same engine that owns it
  (a chain followed to its end), and `Ctr.shares` names that one, so the readers that work from `Ctr` see its owner's (a
  loop, or an owner gone or stopped, leaves it with none). `container_at` over the whole list names the owner, not one
  on its network, so the Security card's words name the owner; asked of the sharer alone (`container_flags` works one
  container at a time) it holds the address too, and counts it, as it should. For these words what listens inside isn't
  read, so it counts as exposed on all of its owner's ports, as any bridge container does. A running container on a network of
  its own that has a VPN interface (a tun, a WireGuard device, or OpenVPN's in-tree data-channel offload device, `ovpn`)
  is `exposed:vpn/*` whatever listens there, and so are the containers on its network: a VPN client's forwarded port
  reaches its network from the internet, and which port it forwards, if any, isn't read, so it counts as reaching every
  listener there beyond loopback (the user's answer of 2026-12-05, "count it as exposed.", on the option "count every
  listener beyond loopback in a container whose network has a VPN interface (tun or wg) as exposed, named `vpn` (a few
  lines; a false label wherever no port is forwarded)."). So the label is false wherever no port is forwarded, as the
  option says. The word built is `vpn/*`, one for the whole network, as `tunnel/*` is, not one per port.
  The option says tun or wg. Counting the `ovpn` device and an interface whose kind can't be read, and leaving out the
  tailnet's `tailscale0`, go beyond the option's words (approved 2026-12-05, `docs/limitations.md`); the user may
  reverse them.
  `hkinv.has_vpn` reads the namespace's interfaces from the kernel's list, `/proc/<pid>/net/dev` (the way
  `listens` reads its sockets), and tells each one's kind by what the kernel says of it in what the container's `/sys`
  shows in that namespace (the sysfs its engine mounts there, normally; the mount isn't checked), read through the
  walker, which crosses whatever mount is there (`read_contained` doesn't enter one): only the tun driver's devices have
  `tun_flags`, which alone decide for them: a tun has IFF_TUN set (a tap, IFF_TAP, a VM's usually, is not counted: the
  option says tun or wg); a WireGuard device's `uevent` says `DEVTYPE=wireguard` (`drivers/net/wireguard/device.c`), and
  that of the `ovpn` device, which has no `tun_flags`, `DEVTYPE=ovpn` (`drivers/net/ovpn/main.c`). A listed interface
  with neither `tun_flags` nor a `uevent` that reads counts as a VPN: can't tell, so it counts. A name the sysfs shows and the kernel's list doesn't is not read. A host's
  `/sys` bound over a container's own (a monitoring container's, say) shows the host's devices, so a listed interface
  the host has no entry for (a bridge container's `eth0`, on a host whose NIC has another name) has neither to read and
  counts, as above: that labels a container with no VPN in it. So does one with no sysfs at its `/sys` at all: its `lo`
  reads neither way (both a known limitation, `docs/limitations.md`). A list that can't be read (the process gone) is no
  VPN: every other read of the container fails
  then too. The tailnet's interface is left out by its name, `tailscale0`: it leads from the tailnet alone. A running VPN container is therefore never held (`hold_exposed`, below). On the host's
  network the host's rule decides, as before. A socket the kernel holds (an NFS server's, a WireGuard tunnel's: `ss`
  names no process) is on the kernel's own row, so whoever reads the rows for what is exposed finds it. An exposed
  listener of a process that has no row (one in a root and a mount namespace of its own that is neither a folder of the
  host's tree nor a kept container's, such as a bwrap sandbox's, or one whose root can't be read) is a card line,
  `Exposed, by no program listed here: <name>:<port>` (`hkinv.unclaimed`). The card says `Exposure not known: <names>`
  only for what is not known: a container on the host's network whose processes can't be matched, and a tunnel program
  whose targets aren't known, whatever the reason (by program name): it names no config or more than the one config
  flag, it runs off the host's root, root doesn't run it, or a config the reader doesn't fully read (a store, YAML, JSON
  or INI, a template, a key from a newer frp, a plugin with no `localAddr`).
  While that lasts, every listener on the host is flagged `exposed:tunnel/<port>`
  (`hkinv.read_exposure` gives it `EVERY_LISTENER`; the user's pick of 2026-11-11, "Every listener exposed
  (Recommended)"), and the real flags come back when the config reads again; nothing is stored for it. The run stays
  whole: a state that can last is a finding, not exit 3 (the core's 2026-11-01 lesson). The card's count leaves out
  throwaway containers. They have rows like any other, flagged `throwaway`: no unit runs them (no
  `PODMAN_SYSTEMD_UNIT` label), and they are removed (`--rm`) or not started again once they stop.
  `Store.inventory_changes` leaves out what is flagged so, since it is no change (2026-12-25: half of a week's changes
  were a test suite's containers, each with a new name, which the scout read every night). When the package list didn't
  answer, the processes it would have given rows to aren't named: the card already says `Not
  answered: packages`.
- `_lib/tunnel-programs.txt`: the core ships it with one line, `frpc` (the one program the reader understands; the user's
  pick of 2026-11-12, "Core ships frpc; missing = unknown (Recommended)"), and a site may replace it with its own list. A
  list with no name in it (comments only, or empty) is the site saying no tunnel runs. A list that is missing or can't be
  read is not that: `hkinv.tunnel_programs` gives None, no tunnel is looked for, and `read_tunnels` says so
  (`Tunnels.listed` false). It counts as "targets not known", the state the user approved: `read_exposure` gives
  the inventory `EVERY_LISTENER`, as for a config it can't read, so a service frpc publishes on loopback is
  never counted "not exposed" because a deploy lost a file. Both cards say "The tunnel-programs list
  (_lib/tunnel-programs.txt) is missing or unreadable, so no tunnel here is looked at and a tunnel may publish any
  listener (an empty list says none runs)" (`hkinv.TUNNEL_NO_LIST`), so nothing reads as "this host runs no tunnel" when
  no one has said. Like a tunnel whose targets aren't known, it is a state that lasts until someone changes a file, so
  it is a finding (on the Security card) and a line, and every run stays whole (the 2026-11-01 lesson as amended
  2026-11-11). The list is read once a run, and the one answer decides everything the run does with it.
- What a tunnel target reaches is one rule, measured with frp 0.72.0 itself (2026-11-12: real tunnels in a throwaway
  namespace: 1,853 tcp pairs of a `localIP` spelling and a listener under five /etc/hosts files, and a udp probe, where
  tcp and udp never cross; the rule itself doesn't read a service's type: docs/limitations.md, "The tunnel match doesn't
  read whether a frp service is tcp or udp"). The table pins the 1,853 (tests/fixtures/tunnel-reach.json,
  tests/test_hk_tunnel_reach.py): `localhost` as 127.0.0.1 only (A), as 127.0.0.1 and ::1 (B), as the host's LAN address
  (C), with no `localhost` line (D), and a file that names `-`, `_`, `127.1` and `my_box` as 127.0.0.1 (E, run on 13 odd
  spellings). The udp probe is measured and not pinned. A target is the addresses frp dials for it (`hkinv.dialled`): an
  address is itself (`0.0.0.0` dials 127.0.0.1, as the reader spells it); `localhost` and `::` are 127.0.0.1 and ::1
  (frp dials `localhost` as /etc/hosts gives it, so the pair is exact under B, one address too many under A, both too
  many under D, which has no `localhost` line, and under C both too many and one short: the hosts file gives the LAN
  address; the reach set of `::` is measured, that Go dials `::` and then 0.0.0.0 is read in Go's 1.27.4 source, not
  observed); any other name can't be placed. frp resolves a name through /etc/hosts, then DNS, as Go's resolver reads it
  in the source (only /etc/hosts was seen to answer: the measurement's nameserver refused every query), and the reader
  resolves neither, so it counts every listener on its port here (failing toward a push: docs/limitations.md, "A tunnel
  target written as a host name is never resolved"), and the Security card reviews it by the name. A connection to an
  address is taken by the listener at that address or at any address of the same IP version (`hkinv.listening`, the one
  reading of a listener's address, which `beyond` shares): `0.0.0.0` takes IPv4 only, `[::]` IPv6 only (`ss` prints the
  IPv6 socket that takes both as `*`), and an IPv4 written in IPv6 (`[::ffff:127.0.0.1]`, `[::ffff:0.0.0.0]`) is that
  IPv4. So `localhost` reaches neither 127.0.0.2 nor, under A, B and D, the host's LAN or tailnet address. Under C,
  frp's `localhost` reaches the listener on the LAN address and the rule doesn't name it for the tunnel: 4 pairs of 408,
  words only, since a LAN listener is exposed whatever the tunnel does; and the rule counts the loopback listeners frp
  doesn't reach there: 10 pairs, toward a push. The test pins both counts (a hosts file that maps `localhost` to a
  tailnet address was not measured; both are in the names entry). Under A, B, D and E no listener frp reached is missed.
  The rule before this one was reasoned from frp's and Go's source, and the measurement found it wrong for `::` (it
  missed 127.0.0.1), for a name /etc/hosts puts at 127.0.1.1 (missed), for `[::]` (taken as IPv4 too), for
  `[::ffff:0.0.0.0]` (not taken as any address) and for `localhost` (all of 127.0.0.0/8). A target is this host's when
  an address frp dials is one of its addresses or on loopback, or it is a name; an address of another machine is that
  machine's to judge, for the inventory. A value may be quoted either way.
- The Security card's listeners are `ss -HltnupS` (TCP, UDP and SCTP; an expected list's line starts with `tcp`, `udp`
  or `sctp`) and, for a socket systemd holds, its unit's name from `systemctl
  list-sockets` (the key's `cockpit.socket`), whoever holds it beside systemd: the unit's service does while it runs,
  and so for a moment does a child systemd has just forked. Another program's own socket on that port, which pid 1
  doesn't hold (SO_REUSEADDR lets a second one bind a UDP port), is judged apart, under its own name. Either failing
  fails the run (exit 1, the reason on stderr): what a failed `ss` printed may end on a cut line, which reads as a listener the kernel holds, and a failed list leaves a socket
  unit's listener keyed `systemd`, so either would push a false new listener. A failed run opens and closes nothing,
  and the card greys, warns after 10 minutes and pushes after an hour ("A silent watch", under The engine). Where systemd isn't the init (`/run/systemd/system` isn't a folder:
  sd_booted(3)'s own test, which also holds for a host with no `systemctl`) there are no socket units and `list-sockets`
  isn't run: it would exit 1, saying it can't operate, and grey the card of a host that never had a socket unit.
  `ss -p` reads every process's open files before it lists the sockets, so a socket opened in between has no process
  and reads as the kernel's: short-lived sockets on ephemeral ports did, 38 on UDP on four hosts and 2 on TCP on one
  in 11 days, each gone by the next run. So when a socket (either protocol) has no process, `ss` runs once more in the
  same run, and each such socket is taken from that read: with its process if it names one now, left out if it is
  gone. The Security card and the inventory share this read (`hkinv.read_sockets`), so both say the same of one socket. A
  listener the kernel holds is still there; nothing is stored between runs, and a second read that fails fails the
  Security run as the first would (and leaves the inventory's sockets unanswered, as a failing first read does). A
  listener on a container network only is no finding, so it has no item, no case and no push; the card names it (at most 14, `ALONE_SHOWN`: the most seen at once was 14, on
  2026-12-21), and `--detail` lists them in a block of
  their own (`split`; the user's pick of 2026-12-24, "Yes, show them on the card only (Recommended)": of 24 listener pushes in
  eight weeks 11 were test servers bound so, and none of the 24 was a threat). It is bound to a private address (RFC 1918, RFC
  4193, link-local) that no interface holds but bridges whose every port is a container's: a veth with its other end in
  another network namespace. `ip -d -j addr` says so on the host itself (`container_bridges`), asked only when a socket is
  bound to a private address. A bridge with no port counts too: Docker's have none while no container is up, and so does a
  VM's bridge while the VM is off, until it starts. What is checked is the interfaces, not who can send there: a machine
  that routes to such an address through the host, by hand, may still reach it. A bridge with a network card, a bond, a
  VLAN, a tunnel or a VM's tap on it, one whose public
  address may be routed to the host, a wildcard bind, and a host where `ip` doesn't answer or says something else are judged by
  the list as ever. When the same program later listens where something outside reaches it, that is its first sighting, and
  it pushes. A tunnel's target at such an address is reviewed as any target is, and the inventory's `exposed:*` flags don't
  read the rule. An SCTP socket can hold several addresses and `ss` prints one of them
  (iproute2 6.15, tried 2026-12-24: one open to all read as the address of its latest client), so `parse_ss` gives it
  the address `*`: it counts as beyond loopback unless it is bound to a device that isn't, and no text names an address
  of it. A container's published SCTP port is not read from `ss` and keeps the address docker names. No named tunnel
  target reaches an SCTP listener (`hkinv.tunneled`): frp's services are TCP or UDP. On a kernel without a
  protocol `ss` prints the others and exits 0 (tried with DCCP). UDP-Lite is not read: `ss` has no option for it, and
  Linux 7.1 drops it. The lines are put together in one pass (`_ss_lines`), and the card reads and masks a process's
  command line once, however many ports it holds.
- The Security card reads tunnels through the same `hkinv.read_tunnels`, so a config is parsed by one rule for both. It
  reads the processes only when the site names a tunnel program. It reviews **each target the config names**, one
  finding per address and port whether or not something listens there, on this machine or another (the user's pick,
  2026-11-11, "Each named service (Recommended)"): key `tunnel:<address>/<port>`, the address as `hkinv.target_address`
  spells it (a name stays a name, in lower case; `::1` is `tunnel:::1/22`, `::` is `tunnel:::/22`, `localhost` is
  `tunnel:localhost/22`, a name's `_` stays), with the one change the status line makes to any key: `]` is written `)`
  (`hktool.Report.status`). That is one-to-one: no address holds a `)` or a `/`, so a key reads back to its one
  address and port, two targets never share a key, and none is `tunnel:unknown:<program>` (a program's part has no `/`, and a target's key has one before the
  port). The first design made every odd character a `_`, and the second escaped them as `@u`, `@l` and `@r`: both
  answered what `Report.status` already answers, with parts a reader had to decode. Text `a tunnel publishes
  <address>:<port> (<what listens there>),
  not on the expected list`, list line `tunnel <address>:<port>` (or `tunnel <port>` for any address, which no line can
  spell otherwise: it is `None` in the list's entry; an address counts only when the reader would take it as a target's,
  `hkinv.is_target_host`: an address, or a name with a letter or a digit, and is read as a target's is, so `0.0.0.0`
  is 127.0.0.1 and `localhost` a name that only a `localhost` line covers; a `tunnel` line in any other form, the first
  design's `tunnel <port> <process>`, `tunnel :22` (a colon, no address), `tunnel -:22` and `tunnel *:22` (an address no
  target has) too, is no entry: it would cover every address or nothing, so a note names it and says the two forms; `-`
  was the in-band word for any address once, and a config's `localIP = "-"` is a target the reader can't read, as
  frp may resolve it through /etc/hosts).
  The key holds the address or name whole, never cut, so two long names on one port have two keys. A target is a fact of the config; "is something listening
  here, and what" is another question, so listeners never decide whether a target is reviewed: they only fill the words in
  the brackets (a program's name, `nothing listens there now`, `the address of container <name>` for a running
  container's address (`hkinv.container_at`; the engines are asked only when a target is at an address this host
  doesn't hold, and for the words alone, so each question has a short timeout of its own, `ENGINE_WORDS_S` in
  tools/security/run, with its measurement beside it: an engine that hangs or doesn't answer leaves the next words, and
  never the run), `at an address this host
  doesn't hold` (not "another machine's": this host's own public address behind NAT is on none of its interfaces
  either), or, for a host name other than `localhost`, `a name, not resolved`). The first design keyed
  each listener a tunnel reached, `listen:tunnel/<port>:<program>`, which hid every target with no listener here (a
  service not running, one on another machine) and made one question answer two; the tunnel path left `classify`, `judge`
  and `entry_matches`, which are sockets only again. The inventory keeps `hkinv.tunneled`: it flags
  programs, which needs a listener. The cost: a different program taking over an approved published port doesn't push
  through the Security card's tunnel key (docs/limitations.md; a socket bound beyond loopback still pushes by its own
  key). A line or an
  Expected tap for a LAN or wildcard bind doesn't cover the tunnel's publication to the internet, so a listener both
  beyond and published needs both. `hkinv.read_tunnels` is the one place that decides a tunnel
  program's targets aren't known, and why: started with no config named or with more than the one config flag, or in a
  root of its own (its config and address space aren't the host's), or not run by root (`Proc.by_root`: all four user
  ids of `/proc/<pid>/status` are 0; anyone may give their own program a tunnel program's name, so the files it names
  are never opened), or a config not read (missing, refused or past the limit), or an include not read, or a file the
  reader doesn't fully read, whose why is the shape it found, a fixed phrase and never a word of the file
  (`hkinv.SHAPE_*`). It also decides that a program is no tunnel: one whose network has no interface but loopback
  (`hkinv.interfaces`, the kernel's list), a test's in a container started with `--network none`. That one reaches no
  server outside and nothing here, and nobody gets it wrong by accident: a tunnel meant to work has to be given a
  network, and is then `tunnel:unknown:<program>` in whatever container it runs. (On 2026-12-25 load tests with a real
  frpc in such containers had made one host's every listener read as exposed, and a container's hold was refused for
  it.) An interface list that can't be read, or one with another interface in it, counts as a tunnel's.
  Nothing stands in for the targets on this card. By the user's pick (2026-11-11, "One finding, whole runs (Recommended)"), what such a program publishes isn't reviewed, so the
  card raises one security warn of its own per program, `tunnel:unknown:<program>`, naming the program and why, with no
  listener list: the tool can't say which listener is published, so one finding says what one per listener would, and its
  words don't change from run to run. One finding, one push. An Expected tap on it covers that program's state for any
  reason (a different why later is the same key), never a real target's key, so a later real publication still pushes.
  The run stays whole: a new host takes its baseline as usual, and it says `unknown [tunnel:*/*]` ("Closing"), so a
  `tunnel:<address>/<port>` finding still open when the state starts (its config stops reading) holds for as long as it
  lasts, since frp may still publish it, and closes in the usual way once the targets are read again without it. The
  tool can't name the old targets, so it names them all by the form `tunnel:*/*`; its `/` leaves out the states' own
  keys (`tunnel:unknown:<program>`, `tunnel:no-list`), which have none and are known on every run, so each of those
  closes when its state ends, whatever another program's is. While the state lasts a Resolve on a target's finding
  answers that the check could not tell and closes it on the person's word ("A check"), and an Expected tap closes it
  too. The process list or the addresses not read is exit 3 with `note [tunnels]`.
  With no tunnel-programs list (missing or unreadable) the card raises one security warn, `tunnel:no-list` ("the
  tunnel-programs list (_lib/tunnel-programs.txt) is missing or unreadable, so what a tunnel publishes here isn't
  reviewed"; no `/`, so no target's key, and no `unknown:`, so no program's), beside the line both cards give it. It
  pushes once when it is new after the host's baseline; on a new host it is in the baseline (amber, no push). An
  Expected tap covers it, and so does a list with no name in it. The run stays whole, and no target is read: it says
  `unknown [tunnel:*/*]` too, so a `tunnel:<address>/<port>` finding open when the list goes holds until the list is
  back, as for a config that stops reading. `tunnel:unknown` doesn't push then, since no program is looked at;
  `tunnel:no-list` pushes, once.
- The watch reads the config files, not what frpc runs: only frp's admin API knows that, and its login can stop frpc. A
  service added and not loaded shows as published, and one taken out without a restart or a reload reads as gone while
  frp still publishes it (docs/limitations.md). A line that said "changed since the tunnel started", by the file's change
  time against the program's start, went on 2026-12-24 (the user's pick, "Yes, take it out (Recommended)"): it couldn't
  see a reload, and its one showing in six weeks was wrong.
- A process name is anyone's text: `parse_ss` reads a pid only from `",pid=N,fd=N)` followed by `,(` or `)`, joins a line
  to the one before when that one's `users:(` list is not finished (it doesn't end in `)`) or when it doesn't look like a
  socket, and a crafted name can add a pid, never take the real one away.
  A path with a control character is never passed to a package manager, and nor is an off-limits one, or, for dpkg, one
  with a character of a pattern (`*`, `?`, `[`, `\`), which `dpkg-query -S` would match against other paths: it stays
  unowned and gets a `binary` row, or none.
- `mapped_files` keeps, of what a process maps, only the files it is asked about (those a package hit by the list holds)
  and the replaced code; a path longer than `PATH_MAX`, which no package lists, is passed over. It
  leaves out `/dev/`, `/memfd:`, `/SYSV` and `/anon`: they have inodes and `(deleted)` but are not files.
  A file counts as deleted only when a segment of it mapped executable is: replaced code, which a library upgraded in
  place leaves. A deleted data mapping (a database's file, a native AIO ring, `ld.so.cache` after an update) is not.
  `open_files` leaves out the same. A folder held open is listed as a path (a plain open of one, Go's `os.Open`, carries
  no `O_DIRECTORY` in its fdinfo), and the package lists leave their folders out where each is read (`files_only`) when
  they can say so: in a dpkg or rpm list a folder with anything of the package under it is the parent of another line,
  and apk lists files only, so those match nothing. A folder a dpkg or rpm list
  names with nothing under it (an empty `conf.d`, or `/etc` for a package whose files all sit deeper) can't be told from
  a file, so it counts like one when held open (some survive on a real host's dpkg lists).
- Flags stay within the 400-character field, the rest counted as `exposed:+N`.
- A source that didn't answer goes on the card as `Not answered: <names>`, and the run exits 3, so nothing it would have
  listed goes gone. Its metric (`packages`, `containers`, `running_unowned`) isn't printed, rather than printed as 0.

**The CVE watch** (`tools/cve`, its feeds in `cvefeeds.py`). No state and no cache: each run asks again, on the host,
with its own Python. `gather` asks, `judge` is pure, `main` prints.
- What is asked, each by its own source: Debian and Ubuntu packages through OSV by source name and source version, since
  a backport keeps its old upstream version; a host with `dnf` through `dnf -C updateinfo`, its cache alone, and, when it
  is RHEL-family with a minor release (`rhel` in os-release's `ID` or `ID_LIKE`, a `VERSION_ID` of `<major>.<minor>`), its
  running kernel also through Red Hat's record of each of the known-exploited list's kernel entries (below); a pacman
  host's running kernel through the same entries, by OSV's records (below); a kept running container's OS packages through OSV, read by
  `hkinv.container_packages` from each one's own database (one patched in place differs from its image); running Go binaries with no package, their main module and
  `stdlib`; uv, npm and cargo tools. Each OSV question is asked once however many places hold it: the host's
  own first, in one `osv_batch`, then each container's in its own (below).
- **No feed covers a pacman host's packages**, so none is asked: they count under Not asked by the system's name, as
  those of a Debian or Ubuntu release OSV has no records for do, and the summary says so in words (`Asked 0 of 812; no
  feed covers Arch Linux, so its packages are not asked`; `Facts.uncovered`), never "none known exploited" of packages
  nobody asked about. Its running kernel is judged (below), and so are its Go programs that no package owns, its tools
  and its containers. Until 2026-12-24 Arch Linux's own security tracker was asked of them, and its silence read as an
  all-clear (the user's pick that day, "Yes, and the card says "not asked" there (Recommended)": it named 9 of the 814
  flaws CISA had listed as exploited since January 2024; lesson 2026-12-24).
- Packages by origin: `apt-cache policy`'s `o=` value `Debian` or `Ubuntu` is covered; any other value is "Not asked",
  labelled by it; a package with no repository is asked under the host's ecosystem and is its own line in `--detail`; one the
  host said nothing of is `origin not known`. On `rpm` hosts `dnf -C -q repoquery --installed` says each package's
  repository (`from_repo`), and the cache's `repodata` folders say which repositories hold an `updateinfo` file: a cache
  in which none does is not answered (dnf's canary), a package from a repository whose cache holds none is Not asked,
  labelled by the repository, one from a repository with no cache folder (install media, a removed repository) is the
  distribution's, and `@commandline` is no repository, nor is an empty `from_repo` (dnf's history has no record of where
  a package came from: one `rpm -i` is not a failed read). `gpg-pubkey` is a key rpm lists, not a package: it is neither
  asked nor counted. A failing `repoquery` is not answered, but dnf's notices stand and every package is taken as asked,
  with no split.
- A canary that has no hits fails its own ecosystem and no other (`osv_batch` answers `None` for each of its queries).
  Every request also carries a control, `Go stdlib 1.20.0`, so "OSV is down" and "this release has nothing" are told
  apart, and every request of one question carries the canaries of all its ecosystems. A request is no answer only when
  every canary in it is silent, and an answer its own canary vouches for always stands. An ecosystem of the host's own
  silent is not answered: exit 3, nothing closes, and what was answered still counts and pushes (so a host with an
  unpackaged Go binary exits 3 while Go is silent). Ubuntu's canary needs 2 hits (24.10 has 1).
- **A container costs only itself** (`ask_osv`, `ask_containers`). What an image's package list holds is outside text, so
  it shares no request with the host: the host's packages, programs and tools are asked first; then each kept container's
  packages, less those the host or another container holds at the same version, go in a question of their own, with their
  own bytes (`Feeds.part`: `BODY_MAX`, as much as one answer may be, and one more, so that an answer over it is said as
  that) and 4 minutes for all of them together (`CONTAINERS_S`), the shortest list first. Its release silent beside a
  control that answers is `no feed for the OS of: <name>`; anything else that fails there (its answer too big, the time
  up, OSV not answering, both canaries silent) is `OSV did not answer about <name> (<why>)`, unless other containers'
  questions told all of it. Both are Not asked, and so is a container whose package list isn't there or can't be read
  (`no package list: <name>`), or one that stopped under the watch (`stopped while the watch ran: <name>`;
  `Run.passing`): its main process, as the listing named it, is gone when its packages are read or when it is judged, so
  nothing is judged of it (its `unknown` line says `was not judged: it stopped while the watch ran`). What it ran isn't
  known, and counting all it holds as live raised a false finding for each listed flaw in it; a listed CVE that only it
  might run counts as `not judged` on the summary (`3 known exploited, 1 of them live, 1 not judged`) and is not under
  `--detail`'s "no service runs it". The processes are read when a container is judged, not at the run's start, so one
  that the listing holds is judged though it started after the run did, as after a reboot, when the watch starts while
  the containers do. In each case the run goes on and stays whole, with an `unknown` line for the container's group key
  (**Groups**, below) on every run, so an open finding on it holds: a CVE that was not asked about is not one that went.
  When the batch of the host's own question wasn't answered no container is asked: the run is incomplete already. A
  record of the host's that didn't read costs the containers nothing. A home whose list of crates doesn't parse is Not
  asked in the same way (`no list of crates: <home>`; one person's broken file ended every run of that host as incomplete
  before, so nothing on it could close): the `unknown` line is for each program that serves from its `.cargo/bin`, where
  cargo puts what it installs (a copy of one put elsewhere is not held). An os-release's version goes into every
  question, so `hkinv.ecosystem` takes a short one alone.
- Not asked is `--detail`'s section, labels first, with every
  label and name, none cut; the card's capped line went with the card's info lines (2026-12-08). The summary counts
  it: `Asked N of M` the packages it leaves out, and `N more not asked` beside it every other thing it names (a label
  with a number counts that number, any other label one for each thing it names, a path one; `not_asked_lines` keeps
  the number as it makes the rows), but the kinds of thing never asked (Go dependencies; what no package holds inside
  containers (an image's own programs), and language packages).
- On dpkg and rpm the kernel is the running one: the package owning its file (`hkinv.kernel_package`). On dpkg it alone
  is asked, at its binary version under its unsigned source name, since a signed image's source and version are only a
  wrapper's. Every other kernel package is `other kernel packages`. On dpkg and rpm the distribution's own record covers
  its kernel, which carries fixes without moving its upstream version, where the running kernel is the distribution's: one
  from a repository no feed covers (a hypervisor vendor's) is judged by nothing, so Not asked names `the running kernel`
  beside its package's repository, as it does wherever no rule judges it. On a RHEL-family host with a minor release Red
  Hat's records of the list's kernel entries judge it too (below). `linux` inside an image isn't asked: a container
  runs on the host's kernel.
- **On pacman the running kernel is judged by the known-exploited list** (`kernel_subject`; the user's picks of
  2026-11-17, "Add a second source for the kernel (Recommended)", and 2026-11-26,
  "The second source alone (Recommended)"). The list holds 37 kernel entries (2026-11-28). Each run, before the OSV batch
  (so a budget the batch spends can't take them), OSV's record of each kernel entry is
  read (`Feeds.osv_record`, one GET each, 20 s in all from the hub on 2026-11-28; no cache), the canary's first,
  and judged against the upstream version the release starts with (`cvefeeds.upstream_version`: Linux's Makefile
  builds the release as `VERSION.PATCHLEVEL.SUBLEVEL`, then `-rcN` on a release candidate, then the packager's own
  words, so `7.1.2-zen1-1-zen`, `6.12.50-1-lts` and `6.12.116-1-rpi` all read, with no rule per packager; a release
  candidate, a release that doesn't start with three numbers, or one with a fourth (only a 2.4 or 2.6 kernel has
  one) has none and the kernel is Not asked as `the running kernel`). That is the one name both sides carry: the
  kernel's own CVE records speak upstream versions, and `uname -r` starts with one, so nothing reads a package, a folder
  or a hook, and a kernel an upgrade replaced before the reboot is judged as it runs. A kernel entry is
  `vendorProject` `Linux` or `Android` and `product` `Kernel` or `Android Kernel`, exactly (`cvefeeds.is_kernel_entry`;
  the one place the list is read by its product). A record's verdict (`cvefeeds.kernel_verdict`) reads only `affected`
  entries of ecosystem `Linux`, name `Kernel`, and only their `ECOSYSTEM` ranges, by OSV's own rule for a range
  (`introduced` opens at and above, `fixed` closes at and above, `last_affected` closes above), versions of one to four
  plain numbers (a 2.4 or 2.6 stable release has four) compared as numbers, `.0` added to a short one; anything else (no such
  entry, no range, another range type there, an event or a version of another shape) is not judged, never guessed, and
  `versions`, GIT ranges and `database_specific.unresolved_ranges` (NVD's, of every product the CVE names) are never
  read. The canary,
  CVE-2026-31431, must be a kernel entry on the list and its record open at 6.19.11, or `the kernel's known-exploited
  records` are not answered (exit 3, no verdict printed): a renamed product or a reshaped record would otherwise read as
  nothing open. An open entry is a known-exploited hit on one subject, `linux` at the upstream version, which runs (the
  running kernel always does): `cve:kev/linux:<CVE>`, `linux 6.19.10; fixed in 6.19.12`. The carrier is `linux` whatever
  package the kernel came from, so the key does not move when an upgrade replaces the package (lesson 2026-11-14). A
  record with no version data, or OSV's own 404, is not judged: the card's summary counts it (`25 kernel CVEs not
  judged`) and `--detail` names it. The kernel's line, first in `--detail`, printed once every record was read:
  `Running kernel 7.2.14: none of the 12 known-exploited kernel CVEs with version data is open; 25 more have none and
  are not judged`; `--detail`'s section `The running kernel, by the
  known-exploited list` gives the version, the open entries with their fixes, the others, and the not judged by reason.
  A record read that fails is `Not answered: the kernel's known-exploited records`: the reading stops (`Run.ask`), what it
  judged before stands, and the card prints no count of the kernel's. It is the kernel's alone: OSV is still asked about
  the host's programs and tools and the containers. The list not answering reads no record. Only the list's own CVE IDs leave the host
  for it. This replaced the earlier translation (`hkinv.replaced_kernel`, 2026-11-17), which turned the running release
  back into a package version where kernel-modules-hook kept its folder (lesson 2026-11-28).
- **On a RHEL-family host the running kernel is also judged by Red Hat's record of each of the list's kernel entries**
  (`redhat_kernel_subject`; the user's Accept of 2026-12-12 of a suggestion whose step 1 reads "look up each kernel
  entry on the known-exploited list in Red Hat's public record for that flaw (38 entries today). Show "affected, no fix
  yet" as a finding. Where Red Hat gives no answer, say "not judged", as the Arch hosts do", and the user's two picks of
  2026-12-13, "Main product only (Recommended)" and "Yes, count them not judged (Recommended)"). dnf's notices list only
  what the distribution has already fixed and the host hasn't installed, so a flaw with no fix yet, one Red Hat fixed
  and Rocky hasn't shipped, or a fix installed and not booted shows only through Red Hat's records. **Which hosts:**
  os-release names `rhel` in `ID` (RHEL's own) or `ID_LIKE` (Rocky's, Alma's) and its `VERSION_ID` is `<major>.<minor>`
  (`redhat_family`). CentOS Stream (`"9"`), AlmaLinux Kitten (`"10"`) and CentOS Linux 8 (`"8"`) have no minor release
  and their kernels are numbered apart from RHEL's z-stream builds (`5.14.0-760.el9`), so RHEL's fixes say nothing true
  of them. Every other rpm host (no minor release, not RHEL-family such as Fedora, a major release with no canary) has
  its running kernel named in Not asked, so its card never reads as if the kernel had been checked against the list.
  **What is read:** each run, after dnf's notices and before the OSV batch (so a budget the batch spends can't take
  them), Red Hat's record of each kernel entry (`Feeds.redhat_record`, one GET each of Red Hat's Security Data API, 4.5
  s in all in a live run on 2026-12-12; no cache), the canary's first, and only the list's CVE IDs leave the host. The
  canary, `CVE-2024-1086` for RHEL 8 and 9 and `CVE-2026-31431` for RHEL 10 (`REDHAT_CANARIES`), must be a kernel entry
  on the list and its record must list its known fix for the main product, or `Red Hat's kernel records` are not answered
  (exit 3, no verdict printed); a major release with no canary (RHEL 7) is Not asked. A record read that fails is `Not
  answered: Red Hat (<why>)`, a why that names the record's CVE when its shape is unknown, and the reading stops as the
  pacman host's does. The kernel's version-release is rpm's own record
  of the package owning `/lib/modules/<release>/vmlinuz` (`kernel-core`, source RPM `kernel`; one built from another
  source RPM, ELRepo's `kernel-ml`, is no version of Red Hat's `kernel`: Not asked), compared with Red Hat's fixes by
  the host's own rpm (`rpm_compare`: the version, then the release, since rpm 4.14 compares a whole version-release as
  one text where 4.16 and later split it). **The main product alone** (the user's pick of 2026-12-13): Red Hat's records
  list kernel fixes under the main product, `Red Hat Enterprise Linux <major>`, and under products of minor releases
  (`9.6 Extended Update Support` and the like), each for its minor release's own stream. Only the main product is read,
  for every host: Rocky and Alma follow it alone and ship no extended-support stream, and reading those products made a
  Rocky 9 host still running `5.14.0-687.60.1.el9_8` (9.9's kernel installed, not booted) read "fixed in
  `5.14.0-687.75.1.el9_8`", the 9.8 extended-support build Rocky never ships, where the main product's
  `5.14.0-741.35.1.el9_9` is the build Rocky ships and the reboot brings. The price is a known limitation (a real RHEL
  host on extended support may see a kernel flaw it already fixed shown as open until it runs the main release's fix:
  docs/limitations.md). **The rule, per stream** (`cvefeeds.redhat_verdict`): a kernel's stream is the dist tag of its
  release (`el9_7`; a tag with no minor, `el8`, is a stream of its own). The main product lists several streams' fixes
  (CVE-2026-31431 lists `5.14.0-611.54.1.el9_7` and `5.14.0-687.5.3.el9_8`), so "below any listed fix" would show a host
  patched on its own older stream as open. In order: the fixes of the host's own stream, open iff below the lowest of
  them; else a word of the main product that says the flaw stands, open and naming the word (`no fix yet (Red Hat: fix
  deferred)`, and `no fix` for `Will not fix` and `Out of support scope`, which rule a fix out); else the fixes of other
  streams, open iff below any, naming the newest (at or above all of them, not open, unless a state word the rule
  doesn't know stands beside them: then not judged); else `Not affected` alone, not open; else not judged, counted on the
  card and named by why in `--detail` (Red Hat has no record, no kernel entry for the release, a state not known, a fix whose
  version isn't read, an entry of an unknown shape: an answer the rule can't read counts as not judged, the user's
  pick). **The key:** an open entry is a hit on the running kernel's package at its version-release (source `kernel`),
  keyed `cve:kev/kernel:<CVE>`, the key dnf's own notice of the same CVE gives it, so the two sources are one finding
  from Red Hat's fix through Rocky's shipping it and the install, until the reboot onto it; dnf's subject of the
  package, with no version when several kernels sit side by side, takes the running version
  (`name_the_running_version`), so the text reads `kernel-core 5.14.0-741.33.1.el9_9; fixed in 5.14.0-741.35.1.el9_9`.
  That is not the case of the 2026-11-28 lesson (two sources whose hits must share a key through a translation onto a
  carrier that moves): both sources name the same carrier, the source RPM `kernel`, in the same spelling, with no
  translation, and it doesn't move when the kernel is replaced; the union is what keeps an item open from Red Hat's fix
  to Rocky's, and from the install to the reboot. On 2026-12-12's records a Rocky 9 host at `5.14.0-741.33.1.el9_9` read
  one open (CVE-2026-52910), 15 not open, 10 not affected and 12 not judged (docs/deps.md, "Red Hat's CVE records").
- `querybatch` gives IDs. `osv_detail`, with every ID the batch named, is only for a Go, PyPI, npm or crates.io package
  with a hit (its IDs spell no CVE), since for a distribution's package it can be gigabytes:
  `linux` on Ubuntu never ended. There, an ID that spells no CVE (`USN-`, `DSA-`) is read alone with `osv_record`, once a
  run whatever package named it, and a hit on the list is read the same way from its own ID, for its fix. One `Feeds`
  serves a run, with KEV and a host's kernel records (OSV's on pacman, Red Hat's on a RHEL-family host) asked first, so a spent budget can't take the small answers. `cves_of` keys
  the records, `upstream` counted, so `GHSA-` and `GO-` of one CVE are one item. An ID naming no CVE keys by itself and is
  counted on the card. A Go, PyPI, npm or crates.io record also counts for a CVE it holds in `related` alone when that one
  is on the list (`cvefeeds.related_to`; deps.md has what that brings). `fix_of` says whether a fix exists, and its version only when the record has one span for the package
  (deps.md); dnf's update line names its own.
- `cve:kev/<carrier>:<CVE>`, `warn`, `security`, `known=hide again=warn` (the carrier: **Groups**, below): on the list
  and something of it runs (`runs`: a file of
  its packages among the exes, the scripts, and the mapped and open files (`hkinv.open_files`, read only when the list
  hits a host package) of host processes, or a setuid or setgid one; or every package of it is architecture-independent
  (`hkinv.machines`: dpkg's `all`, rpm's and apk's `noarch`), which counts held at all, since
  interpreters read such code (PHP, Python, Perl, jars) and never map it; or one of its files is Python, Perl, PHP or
  Ruby code (`hkinv.holds_script`: by suffix, or an executable whose first line starts one of those interpreters;
  docs and the crash reporter's, debugger's and packaging checker's hooks, `SCRIPT_TOOLING`, left out), which counts
  held the same way, so bindings beside a library push installed and unused (the user's pick, 2026-11-11, "Push for
  script files too"). Maps are read whole, a line at a time: the
  libraries sit at their end. A process with a controlling terminal and no TCP or UDP listener (`hkinv.listens`, from
  the process's own `/proc` entries: the watch never runs `ss`) doesn't count: it is nearly always a person's or their
  editor's, and it serves no one. Only an interpreter (the exe's name is python, perl, ruby, node, php, lua, tclsh, sh,
  bash, dash, zsh or java, with any version suffix; a JVM started with `-jar` holds its jar in an open file, not a
  mapping, so the jar is its script) has a script: its
  first argument that is no option (`-W ignore` and `-X utf8` take their value), when that is an absolute path
  (`python3 -u /usr/bin/x` is `/usr/bin/x`, `python3 -m foo` has none), without a closing slash, which the package
  managers don't spell. A daemon that is a script runs as its interpreter, and its script counts as run beside it. A file another program was handed is no script: `less README` or `find /usr` runs
  nothing, and `nginx -c nginx.conf` doesn't credit `nginx-common`. The running kernel always counts; a Go binary or a
  tool by its process), or a kept running container runs it by the same `runs` test: one of its processes (those sharing
  the main process's root, read when the container is judged; one on a terminal other than the main process's, a person's
  `docker exec -it`, with no TCP or UDP listener in its own network namespace, `hkinv.listens`, doesn't count; a
  container started with `-t` has its console on all its own processes; one with no terminal, such as what `docker exec
  -i` or a plain `docker exec` runs, counts, as a host program with no terminal does) runs, maps or has open a file of
  it, or a file of it in the container is setuid or setgid, or all its packages there are architecture-independent or one
  of its files there is script code, as on the host. Paths are as the container sees them, and the
  package's files and machines come from one read of the container's own database (`hkinv.container_package_files`). Each kept container's packages are read from its own database, since one patched in
  place differs from its image; containers at the same version share a subject, so OSV is asked once. Read only for a
  container package hit by the list (`judge_loaded`). A container counts as running all it holds when that can't be
  told: its main process on the host's root, its name used by two containers (docker's and podman's), none of
  its counted processes' maps read, a deleted exe or code mapping under `/usr` that no package of it lists (a library
  upgraded in place; packages keep theirs there, while a library that a program carries itself, unpacks to `/tmp`, loads
  and deletes says nothing of the packages),
  or the hit packages' file lists not read whole (the card's summary counts it and `--detail` names it: "File lists not read whole, so all
  they hold counts as live"). On the list with no service running it and no container running it is
  a card count, and `--detail` names the containers that hold it. Its text
  names each package with its version, where it is, how that is known (below) and its fix, `·` between them, the host's
  first: `openssl 3.0-1 (seen in webd); fixed in 3.0-2` for one the host runs, which the host's own update fixes (a
  program no package owns gives its module, then the program: `stdlib 1.22.1 in server`); for one kept containers run,
  which only a new image fixes, `libfoo 1.2-r3 in container db (seen in server); fixed in 1.2-r4, needs a rebuilt image`
  (only the containers that run it are named). With no one version named, `a fix exists` stands in; with no fix, no words.
  Those alike in all but where they are print once, and past 8 the rest are counted. A dnf host's package shows the version rpm lists, none when several
  sit side by side (kernels), but the running kernel's package on a host Red Hat's records judge, which names the running
  version.
- **Only a flaw known to be exploited pushes** (the user's pick, 2026-12-24, "End it (Recommended)"). From 2026-11-05 a
  second tier, `cve:net/<carrier>:<CVE>`, pushed a flaw rated high (remote, no login, no user, high impact) in a program
  exposed beyond loopback and the tailnet, by a tunnel or through a VPN. In seven weeks it pushed eight times, and none
  needed more than that night's update, while the code that told which program was exposed through what was the watch's
  largest part. Such a flaw comes with the nightly update; the scout's nightly reading (`agent-scout.md`) looks for one
  that can't wait. The watch reads no tunnel and no port beyond which processes listen (a program started from a terminal
  counts as a service when it does). What is exposed is the inventory's and the Security card's to say (above).
- **Debian's `unimportant`** (`cvefeeds.is_unimportant`, the urgency OSV's record carries from Debian's tracker). Debian
  uses it for code not built into the binary package, for non-issues in practice, and for
  packages outside security support, so it is not "not affected": it is Debian's rating. Such a hit
  pushes all the same, by the user's pick (2026-11-11, "Push, with a note (Recommended)", which reversed that
  morning's "a `--detail` line for the scout, no finding or push"): the card adds "Known exploited, Debian rates it
  unimportant: <CVE> (<package>)" and `--detail` lists them under "Known exploited, Debian rates it unimportant", each
  only for a package a push names (a host program that runs it, a container that loads it) and never for an Expected
  CVE, so the line never invites a tap that would quiet another package's push. One Expected tap ends each. A release
  Debian marks `<not-affected>` has no entry in OSV, so no hit at all.
- **The finding says how the watch knows** (`Subject.why`, one per place; the words are `how`'s). In brackets after the
  package and its place, and after the group's words, so the push of one CVE and that of several both say it:
  - `(seen in rsync, sshd and 2 more)`: the programs that run, map or hold open a file of it, a script by its own name;
    three of them (`SEEN_MAX`), so that the fix after them still shows in a push's title. A name is outside text, so
    anything past the tool's own set is `_` and it is cut at 20 characters (`PROG_MAX`). The watch's own process and its
    wrapper's, which map libraries as any program does, are `the CVE watch itself`, named last;
  - `(setuid or setgid: <files>)`;
  - `(scripts: their use can't be seen)`: an architecture-independent package or script code, which counts installed;
  - `(what runs it couldn't be read)`: what counts for want of an answer (a kept container's processes or file lists, a
    host package's file list).

  The running kernel and a program no package owns have none: what is judged there is what runs. Each pushes the same,
  and these words alone tell a service from a backup that was reading the files, or from a script nobody uses: the user
  accepted the push that a backup can cause on "The push names the program holding the file, so it's easy to tell"
  (2026-11-11). The card's summary counts them together: `3 known exploited, 1 of them live`. `judge_running` tries the
  file test first, on whatever part of the list came back (`dpkg-query -L` prints what it read before failing on another
  package), then architecture-independence or script code, and only then counts an unread file list as live: a package
  that never needs its list is never counted live for want of it, and a host package whose list doesn't read is counted
  live with the line (in `--detail`, counted in the summary) "File lists not read whole, so all they hold counts as
  live: host packages <names>", as a kept container's is.
- **No distribution's own verdict is asked** but dnf's and Red Hat's on the kernel: a hit is judged by the feed that
  names it. From 2026-11-11 to 2026-12-24 Ubuntu's own record was asked of each hit that would push on an Ubuntu host,
  since OSV's Ubuntu records list every release as affected until Ubuntu triages; nearly all of what it held back was on
  the exposed tier, it never cleared a hit on the known-exploited list, and it went with that tier (the user's pick,
  2026-12-24, "End it (Recommended)", whose question named it). An Expected tap ends a false push.
- **Groups: one per thing to fix** (the user's pick, 2026-11-14, "Per thing to fix (Recommended)"). Each CVE prints once
  per carrier, what you fix: a host package by its source name (`openssh`, which fixes sshd and its other programs at
  once; on a dnf host the source RPM's name, from `rpm -qa`'s SOURCERPM, since dnf lists a notice once per binary, kernel
  and kernel-core alike), a host program no package
  owns as `program/<name>` (a Go binary, a uv, npm or cargo tool: a distro package and a download of one name are two
  carriers), or a kept container as `container/<name>`. The carriers are, when the host runs it, each program it is known by,
  else its package, and each kept container that loads it. One block prints
  per carrier: `status security known=hide again=warn group`, the head `warn [cve:kev/<carrier>] CVEs
  known exploited: <where> (<how that is known>)`, then a line per CVE under `cve:kev/<carrier>:<CVE>`. A member's key starts
  with its group's (`group_of` cuts it at the first `:` after `cve:kev/`, which ends the carrier whatever the ID
  holds), so a member never changes group, a carrier's case closes as Resolved only when that carrier no longer has it,
  and a new carrier of an old CVE is a new item: one more case and push (one CVE on three things is three pushes). A
  carrier's name is outside text: anything past `[A-Za-z0-9._+@-]` is `_`, so it holds no `/` or `:`, and it is cut at
  103 characters, the group key's own 121 (`GROUP_KEY`) less the longest head, `cve:kev/container/` (18). A member's words
  and its group's head come from its carrier's places alone (each subject cut down to that carrier), so another carrier
  changes neither. The card's counts, the metrics and `--detail` stay per CVE; `N expected` counts members.
- A member in the `expected` param prints no finding and counts: one carrier's tap leaves the others.
- Anything that didn't answer goes on `not_answered`: exit 3 and `note [cve:not-asked]`, so nothing closes and no baseline
  is taken. The card's line and the note are the same words, each source once with its why: `Not answered: CISA's
  known-exploited list (HTTP 500); docker`. Only a source whose silence could hide something or wrongly close it: snap and
  flatpak failing is a label
  (`snaps not counted`), a container or host package whose file lists didn't read whole counts as live, counted in
  the summary, with the line in `--detail` "File lists not read whole, so all they hold counts as live: container
  <name>; host packages <names>" (the
  fallback pushes, so nothing closes on it), and the image dates are never asked for. An `osv_detail` answer over its
  size is that package's alone: its IDs are read one by one, so nothing is lost; a spent budget stays not
  answered. A source that failed isn't asked again in that run. A `dnf` cache whose newest `repodata` file is over 3 days
  old is one of these, not "not asked", or the first run would take an empty baseline. The metrics aren't printed, and
  the card's counts read `So far:`.
- The card says `N known CVEs`, and not in how many a fix was seen: OSV gives a fix only in a whole record, and the run
  reads only the records its findings need (about one in twelve on a host with many), so such a count says what the run
  read and nothing of the rest. `no package asked` stands in for `none known
  exploited` whenever `Asked` is 0 and nothing is on the list (OSV failing, or every package Not asked with a container
  or a Go binary left), unless the summary has said that no feed covers the system: never "none" about nothing. On a host
  with dnf it reads `no pending security update names a known-exploited CVE` (`Facts.by_updates`): dnf's notices list only
  what the distribution has fixed and the host hasn't installed, so a listed flaw with no fix yet isn't among them
  (docs/limitations.md). A hit on the list outranks it, since a container may have been asked.
  When the split of packages by repository failed, every package went to the question and `--detail`'s Not asked says
  `package origins not read`. A running kernel with no IDs (dpkg or rpm), the running kernel of an rpm host Red
  Hat's records don't judge (no minor release in its `VERSION_ID`, not RHEL-family such as Fedora, a major release with no
  canary, a kernel not built from Red Hat's `kernel`, or one rpm's record names no version of), or a pacman kernel's
  release that names no upstream version, is Not asked as `the running kernel`, not clear.
- **The card** is the summary, `Not answered: ...` before it when a source didn't answer, `Known exploited, Debian rates it
  unimportant: ...` after it (an approved entry has the card say so beside the push), and the findings, each group one
  line (`blocks.drop_status_lines`), by the user's pick of 2026-12-08, "One line per finding (Recommended)": "one summary
  line and one line per finding (its CVEs listed in the detail and on its case); the info lines move to the detail; the
  summary keeps a count wherever the watch could not tell. [One host] 3 lines, every other host 1." (Those line counts
  were `hk read`'s; the page's card leaves out the known findings.) The question's fuller text
  of the option: "The info lines move to the detail; the summary keeps a count wherever the watch could not tell
  (packages not asked, unrated records, exposure not known)." (Ratings and exposure went with the exposed tier.)
  Every other line the card had is first in `--detail`, under `About this run`, in its words and order (`about_lines`),
  or whole in a section of its own: what runs replaced files (the card's count is its title) and Not asked (its capped
  card line is gone). The summary counts each thing the watch could not tell, a clause each only where there is one,
  joined as its other words are: beside `Asked N of M`, `N more not asked` (what Not asked names beyond host packages,
  but the kinds of thing never asked);
  then (`could_not_tell`) kernel CVEs not judged, advisories that name no CVE, and file lists not read whole. What the
  watch did tell (packages no repository has, replaced files) has no count in the summary. Each count is made
  from the fact its detail line reads. The tool keeps its detail, so a tap on the card shows it at once, and
  `hk read cve` and the stored output keep the whole run.
- `--detail` is About this run, the known-exploited CVEs (the live ones, each with how that is known, then those no
  service runs, without one that only a stopped container might run), Expected, the running kernel by the list, the
  known-exploited hits Debian rates unimportant, the list's last 14 days, what runs replaced files, Not asked, then a
  line per package with its count; `rows=all` prints the IDs there. Only names and versions leave for OSV:
  `cvefeeds._wire` builds every question.
- Cards are per host; metrics are `kev` and `known`.

**Retrying a failed update** (`update-retry`, README "Retrying a failed update"). The Updates card's `update:<unit>`
finding carries a Retry button with the unit and the raw failed steps as a canonical JSON array
(`hktool.steps_arg`): at most 10 names of 1–120 characters, no control characters, or no button at all. So a
safe-list entry approved for one set of failed steps matches only a run that failed at exactly those, and a planted
`!! x failed` journal line changes the arguments, so nothing auto-runs. `hktool.retry_refusal` withholds the
button (and `update-retry` refuses) on a host with the rebooting updater, for what the site's `update-retry.txt`
skips, and for `update.service` with no named step unless a `whole` rule allows it. The tool hands the steps to
the update script through `/run/housekeepd-update-only`, which it writes just before `systemctl start` and removes
after it in any case. The script deletes it on reading and trusts it only for its own unit within 120 s, so no
state outlives the one run. The steps come from the failed run's own journal (its processes' lines, and systemd's own
lines about the run: `journalctl _SYSTEMD_INVOCATION_ID=<id> + INVOCATION_ID=<id> _PID=1`), or from the unit's last 400
lines only when systemd gave no run id; an id whose journal holds systemd's own lines alone, or no line at all, names no
step (the run failed before it logged, and the last 400 lines would be an older run's). When journalctl gives no answer,
`hktool.read_journal` raises `hktool.NoAnswer`: the card's `main` catches it once, prints one line naming the read and
exits 3, with no finding and no button, so the open finding, a case on it and the case's Retry code stay as they were
("Closing" below: a case's buttons follow what a run printed, so a finding printed without its button would void the
code). The card's other reads raise it the same way: `show()` (the timer, the apps unit's `LoadState`, the failed
run's id) and `journal_last_run` (systemd's closing line, which answers rc 0 with no output when nothing matches). There
are three exceptions. The unit's own `Result`: with none (no answer, or none in it) nothing more is read and the run
exits 1, greying the card. It is the first thing systemd is asked, so a systemd that answers nothing greys the card
rather than leaving it at one line. The reads made only for a run's notes (below): no button follows them, so `card()`
catches their `NoAnswer` itself, prints what it has read and exits 3. And a pending-reboot check that gives None: it
decides one finding, so the package row carries what gave no answer (`Row.unread`), and `card()` prints everything else,
the line `pending reboot not read: <what> gave no answer` and `unknown [reboot]`, and exits 0. An open reboot note then
stays as it is (without its button for that run), and every other finding opens and closes as on any whole run. Exit 3
would keep them all from closing for as long as the check gives none, which on a dnf host without dnf-plugins-core is
every run: a daily update that failed once would read as failed until the plugin is installed.
After its start, `update-retry` gives a read with no answer (`systemctl show`, the new run's journal) one answer: the
reading ends and the start's own exit decides (124 still running, 0 a note, anything else a fail with systemctl's
words), with no step named.

**The run's notes** (README "The update run's notes"). On every run the card also reads `update.service`'s last run
(`NOTES_UNIT`: the site's own script; the distribution's own units are not read for notes), by the same `read_journal`
and the same run id as a failed run, whatever the run's result, and prints each note in it as a plain `note` finding
keyed `update-note:<text>`: no case, no push of its own (the digest lists it among its notes), not counted in the
verdict's need, listed under Notes, and closed after two runs of the card in a row that no longer print it (the
engine's debounce: a run that exits 3 can't tell, so it neither counts nor ends the row). A note is one fixed shape,
`NOTE`: with `hktool.ANSI` taken out, two spaces, `note`, one or more spaces and the text; nothing else in the journal
is read for notes. Its text is cleaned as a step name is (`clean_step`, never cut), in order of first appearance, each
once. The card never matches a note's words to say what kind it is: what it shows on its own (a pending reboot) the
scripts print in another word (`  reboot   ...`), so the writer, not the reader, says what kind a line is. (The card's one match
of a note's words is `Engine._card_text`'s, which drops the line of a note the user dismissed, as it drops a
baseline-ruled security line: "Dismiss on a tool's note", under Cases.) Every note the update run prints takes Dismiss. The read keeps a run's newest 2000 lines,
so a note is read only if it is among them: a script that prints its notes in a summary at the end of its run is always
read, one that prints a note among its items is read while fewer than 2000 of its run's lines come after the note. With
no run id the read is the unit's last 400 lines instead, which can hold an earlier run's summary too, and its notes then
show until its lines leave the 400. A read made only for the notes that gives no answer, or not one line for the run's id
(systemd logs some about every run, so the journal lost them or wasn't found, and journalctl exits 0 all the same),
makes the card print what it has read as usual, say so on stderr and exit 3, so no note closes for being missing; a read that a failed run's steps (and
so its Retry) or a stale run's `--detail` log needs, and that gives no answer, still makes the card one line, as above.
For `update.service`'s own run, one that answers there with not one line of it prints the run's warn, with no step and no
Retry, and exits 3 too: what the run noted and held (`update-held:`) is not known gone. `--detail` logs a failed or stale
run's journal (its last 40 lines) only, as before.

**Holding a container back** (`update-hold`, README "Holding a container back"; the design of 2026-11-22, the
user's picks of 2026-11-26: "Tell always, hold one a night (Recommended)", "7 nights (Recommended)"). A hold
is one line per container in `hktool.HOLD_FILE` on the host, which the site's update script reads on every run that
gets as far as its container step's place, just before the step, and passes to dockcheck's `-e`; it ends 24 hours after
the weigh that wrote it began (`HOLD_S`), when the next daily weigh is due to begin. Only `update-hold` and
update-retry's `release` write the file, through `hktool.rewrite_holds` under `hold_lock` (a flock in /run) and a temp
file and a rename; `parse_hold` is the one reader, with the script's own rule (at least five tab-separated fields, an
end of 1 to 12 digits, Docker's rule for a name), and a line it can't read is kept as it is on a rewrite (the script
reports it in its journal) and is no hold anywhere.
- `update-hold` refuses, each with a code in its status line's key (`fail [hold:<code>]`), in the order it checks: a
  weigh's start in the future or whose hold would already have ended (`bad_start`: a start after now is refused
  outright, so no line ends over `HOLD_S` ahead, which the script ignores; a hold would already have ended when its end,
  the start's whole second plus `HOLD_S`, is not after now); a name its `skip` param holds (`left_out`: what the
  host's own run leaves out of its container step whatever a hold says, the same names a site gives container-updates'
  `skip`, read by the one reader `hktool.skip_names`; empty in the core, where a hold of such a container would be
  answered `ok` and change nothing: the script ignores the line of one its own step updates, and one its `-e` always
  leaves out shows a hold whose Upgrade now changes nothing); docker not answering (`no_answer`); a name that is no
  running compose container's (`not_compose`, naming those that are: dockcheck's own rule, a non-empty
  `com.docker.compose.project.working_dir` label, so Nextcloud AIO's containers that carry only the project label, which
  AIO updates itself, are none; its mastercontainer carries the working_dir label as well, so it is a site's `skip`);
  an image reference another
  running compose container shares (`shared_image`: measured with dockcheck v0.8.4, the other's pull moves the tag and
  compose recreates the held one with its stack, while a container on its own reference keeps its id, restarted only
  when it depends on a recreated one); journalctl not answering (`no_answer` again, asked after the checks above);
  `update.service` started since the weigh began, read from systemd's own start line (`_PID=1`,
  `SD_MESSAGE_UNIT_STARTING`) in the journal (`run_started`); and the 8th night in a row (`held_too_long`). docker's
  answer is read as JSON, a label being whatever its image says; another shape is no answer. A hold of a
  container whose line is for the same night or the night before keeps its first night; anything else starts it again.
  No check reads another container's line: each hold is one container for one night (the user's pick of 2026-11-26,
  to hold one container for one night when installing it would lose data or leave it down), and how many one
  night's look holds is not counted, since no limit goes in before something real needs one. A look misled by a
  page can at worst hold the non-exposed containers that pass the door, each for one night, each in full view with its
  reason and Upgrade now, up to 7 nights in a row.
- The door (`Engine._hold_door`, from `run_now`, for every caller and `by_hand` too, after the confirm): the inventory's
  open container row by that exact name on the host must exist (`hold_not_in_inventory`) and carry no `exposed:*` flag
  (`hold_exposed`; one whose network has a VPN interface carries `exposed:vpn/*`, so it is never held), and no open
  finding of the CVE watch may have the container's group key (`hold_cve`;
  `hold_cve_key` builds `cve:kev/container/<name>` with tools/cve/run's carrier rule, a test holds the two equal).
  A run that names a case is a model's (a Claude turn's `hk run update-hold` sends HK_CASE), and is asked first: it is
  `no_scout_turn`, with no word of the inventory, unless it is `Engine.hold`'s own (`run_now`'s `via_hold`, which only
  `Engine.hold` sets and no request carries; it asks `scout_turn_on` itself, `hk suggest`'s test). A turn holds with `hk
  hold`, which gives the weigh's start itself (`Engine.hold`: never an argument, with its `[scout] at` check and the
  reason's redaction), so a `hk run update-hold ... weigh_start=<now>` from the scout's own turn is refused, and so is a
  post to `/api/run` that names the scout's case, whatever its `by_hand` or `for`: no field of a request reaches
  `via_hold`. A typed run names no case and is as before.
  `HoldRefused` is a ValueError with the code: `/api/run` answers 400 with it as `code`, a fix code's run fails with the
  words (they end `[<code>]`, which the 200-byte cut of a fix's reason never reaches: the words before it give way). A
  CVE the first run's baseline hid (`known=hide`) opens no finding, so it doesn't refuse; none is printed for a kept
  container on the fleet housekeepd was built for (as read on 2026-11-30).
- On the Updates card each `== held: <name> (<step>)` line of `update.service`'s last run (`hktool.held`, read with the
  notes' read) is a `warn` keyed `update-held:<name>`, words from the hold file (`held_text`: the reason, `night n of
  7`), read only when the run held something; an unreadable file or a missing line still shows the finding, saying so.
  Its Upgrade now is `update-retry` for that step with `release=<name>`, withheld as Retry is (retry rules, a step that
  can't be carried exactly). update-retry removes the line (`release_hold`) after its own checks and the unit's state,
  just before the hand-off and the start, so a running unit releases nothing; the run then obeys every other line.
  `release` goes only with `unit=update.service`, the one run that obeys the hold file (any other unit exits 2).
- Who holds: the scout, through `hk hold` (`Engine.hold`, below), with the weigh's start the server's: when the
  scout's daily look was due (`cases.weigh_due`: that day's `[scout] at`, or the day before's when the case opened before
  it), never the turn's own start. So a hold covers the first update run after the look was due and ends when the next
  look is due, and a look that began after that night's run had started (housekeepd down past it, a slot or a usage
  limit that long, a person's `hk scout` after the run) has its holds refused `run_started`: none of them outlives the
  next look. A look that began late but before the run holds as usual. A person's `hk scout` begun just before `at` and
  still on at `at` is that day's look (`maybe_scout` opens none), and its holds take the day before's time: refused, or
  reaching no run, so that night goes unweighed (not an issue: it fails to tonight's behaviour, every container updates). Or a
  person, by hand (`hk run update-hold`, the Tools list): `weigh_start` is `now` unless they type an epoch time, their
  own word (from `now`, `run_started` can't refuse, so a hold made while the run is going may miss it). The script prints
  its `== held:` lines on every run that gets as far as its container step's place, a Retry of other steps included (its
  read of the file sits just before that step, which the card's read of a run's last lines still reaches), so the warn
  stays while the hold stands; a run that stops before that place prints none.

On a pacman host the pending-reboot check compares `uname -r` with the kernels installed, read from their folders in
`/usr/lib/modules`; it asks no command. A kernel is a direct child folder there that holds `modules.order`: a file of
every kernel package (the mark pacman's own depmod hook tests to tell an installed kernel's folder from one being
removed) and of a self-built kernel's `make modules_install`. A folder an upgrade left behind (DKMS output in it) and
plain files hold none, nor do `.old` and `backup`: kernel-modules-hook's cleanup moves old kernels' folders into `.old`
(one folder down, `.old/<release>`, removed after four weeks), and the hook keeps a copy of the running kernel's folder
in `backup/<release>` while pacman replaces it. Neither is read, so a copy there is never a second kernel. The folder's
name is the kernel's release, what `uname -r` prints when it runs. Its kind is the text of its `pkgbase` (`linux`,
`linux-lts`, `linux-rpi`: the file mkinitcpio's pacman hook finds kernels by), or "" where there is none: Arch Linux
ARM's generic `linux-aarch64` and `linux-armv7` write none, nor does a self-built kernel, so kind "" is shared by those.
A host with `linux` and `linux-lts` compares each kind with its own. The kind only decides which folders are compared;
it is never shown.

- The running kernel's folder is there: the note is `kernel <running> -> <newest of its kind>` when that newest
  (`sort -V` order but for a release candidate, which is older than its final release; `hktool.version_key`, as apt's
  `/boot` rule) is another release, else "". Not "any other folder of its kind": kernel-modules-hook keeps the running
  kernel's folder through an upgrade until a cleanup at boot moves it (for good where that cleanup is not enabled), so
  the note would outlive the reboot. A newer kernel of another kind is not noted: which kind boots is the boot loader's
  choice, and the check does not read it.
- The running kernel's folder is gone (an upgrade without the hook removed it) and another kernel is installed: the
  note names the newest of each kind installed, joined by " or ", since which one boots is the boot loader's.
- No modules folder, or no kernel in it: "", an answer, as apt's missing `/boot`. That is a container on its host's
  kernel, but also a host whose last kernel package was removed.
- The modules folder, a kernel folder's `modules.order` or its `pkgbase` there and unreadable: None, and the card prints
  the rest with `pending reboot not read: the host's kernel files gave no answer` (no command was asked, so none is
  named).

pacman is not asked: no package name to guess (Provides, a kernel by another name) and no package version to turn into a
release (the tag a version leaves out, an x.y.0 release), each a rule per packager; the folder names are release strings
already. (The CVE watch reads the upstream version a release starts with, which needs no rule per packager, for the
known-exploited list's kernel records: the pacman kernel bullet of the CVE part above.) A pacman that can't
answer (a locked or damaged database) does not touch the note. What an operator reads from it, as the behaviour is
today:

- The note names a release as `uname -r` prints it, never a package version.
- A running self-built kernel beside kernels that have a `pkgbase` reads "". Kind "" is one kind, shared with Arch Linux
  ARM's generic kernels, so beside another self-built kernel or a generic one a newer one gives a note while the older
  runs.
- A kernel downgraded by hand on a host with the hook gets no note before the reboot, since the hook keeps the newer
  folder and it is the newest of its kind. After that reboot, where the hook's cleanup (`linux-modules-cleanup.service`)
  is not enabled, the newer folder stays: the card shows a note naming it, with a Reboot button, on every run (a tap
  reboots the host and the note is still there) until the host runs the newest kernel of its kind or the newer folders
  are removed; an upgrade that installs a newer kernel changes the release the note names, and does not end it. On a
  host without the hook a downgrade is noted.
- A container with a kernel package installed (pacman or apt) gets a note naming the host's release and the package's
  kernel, with a Reboot button, on every run, though no reboot is pending (a tap reboots the container and the note
  comes back; docs/limitations.md): its running release is no folder there.

**Container updates** (`tools/container-updates`, README "Container updates"). A tool that only reads, on demand, with
no card: the compose containers that have a newer image than the one they run, for a person or the scout to weigh before
a nightly run takes them. It is dockcheck's own check, never one of ours: `dockcheck.sh -n -C` decides which containers
have a newer image (its digest and platform-layer comparison), so the list is what a dockcheck run would update, less
the containers named in the param `skip`: what the site's own run leaves out with its `-e`, which the core can't know
and so is told (empty in the core; a site sets its value as the tool's default, from where its update script keeps the
same names or pinned to it by a test). The output's head, whichever it is, says how many names `skip` holds
(`(dockcheck.sh -n; 2 names in skip left out)`; each name once, and a name no container has counts too, as the tool asks
docker for none), since a container left out was never checked and "no container has a newer image" would answer for it.
Without `skip`, a container no registry knows (an image built locally, or gone from its registry) is named under `not
checked` on every run and makes every run exit 3, which then says nothing about tonight: exit 3 is for a check or a read
that failed tonight. `-C` keeps `dockcheck.config` unread, because its options act on every run, `-n`'s included
(pruning, backup removal, pushes, a self-update) and change the output's shape; the cost is that options set only there
(an exclude list, a minimum age) are not followed, which `skip` gives back for the exclude list. dockcheck also reads
its settings from the environment, so it gets only `PATH`, `HOME`, `DOCKER_*`, the proxy variables (either case),
`REGCTL_CONFIG`, `XDG_CONFIG_HOME` (regctl's logins file when `REGCTL_CONFIG` is not set; dockcheck's own config is read
there too, which `-C` leaves unread), `SSL_CERT_FILE` and `SSL_CERT_DIR` of the tool's (`child_env`): how the programs
reach the docker daemon, a registry (regctl) and GitHub (curl), none of them a dockcheck setting. Both programs are
found on PATH, then in `~/.local/bin`, regctl also beside dockcheck's real file, and dockcheck runs with that path as
its PATH (`search_path`, `find_regctl`): dockcheck's own rule for regctl, on the same path, so the two always agree.

dockcheck's output is read by a strict rule (`parse_dockcheck`): its four headers, a container name a line under the
updates header (docker's name rule), `<name> - <words>` under the error header until its `info:` line, a blank line
ending a section, colour codes and the progress bar's `\r` pieces taken out; the section of the names `-e` was given
(`Excluding container(s) completely:`) is read and not listed. The output is an answer only when it has the updates
header or `No updates available.`; anything else, a line under the updates, error or excluded header that is not of its
shape, or a line outside any section that has a name's, an error line's or `info:`'s shape (what a header whose words
changed leaves behind), is "not read" (exit 3, one line), never "none". The lines under the latest-version header are
not read: they cannot change the answer. A container under the error header is named under `not checked` and the
run exits 3, the rest standing.

Each container listed is then read by three commands, each with a Go template that names only what is printed, so the
container's environment, its mounts' host folders and compose's folder labels never reach the tool: `docker inspect`
(the image reference, the running image's id, the compose project and service labels, each mount's destination), `docker
image inspect` of that id and `regctl image config --platform local` of the reference (each: the created time and the
OCI version, revision and source labels; an image config with no `created`, which the OCI spec allows, is `(no time)`).
regctl reads the manifest and the config blob, no layer. A read with no answer, or one whose JSON is not the array asked
for, is that container's `not read` line with why, and exit 3; the other containers stand. Every command shares one
budget, `BUDGET_S` (50 s), 5 s under the tool's timeout (55 s, twice the slowest measured run: six containers to
update), so a hung registry leaves `not read` lines for the reads rather than a run that times out with nothing printed;
dockcheck's check, the first command, gets all 50 s, and one that takes them gives its own one line (`No container
listing: ... gave no answer in 50 s`) and no read; a read gets what is left, at most `READ_S` (10 s, dockcheck's own
per-registry limit). The values go into two log blocks per container (what it is with its two images, then its mounts,
so that the page, which folds all but a block's last 20 lines, folds none of the first; a container whose own read
failed has the first block only, with its `not read` line), each line a fixed word or two of ours and one value cleaned
by `hktool.clean_step` uncut: what can't print becomes a space, runs of spaces one, so no value can make a line, close a
fence or open a block, and markdown carries only our own words and counts: when dockcheck exits with an error, its last
line is a log block under our own one-line reason (`No container listing: dockcheck.sh -n -C exited 1.`); after a
timeout, or words the tool does not read, there is none.

## The markdown stream

A tool prints markdown. Fenced blocks with these info words are data (`blocks.py`, `web/md.js`, `term.py`):

- `status`: one finding per line, `<level> [<key>] <text>`. Levels are ok, note, warn and fail (and tolerant
  synonyms). The info string may add a kind (`security`, `hog`, `detector`), `hold=`, `known=`, `again=` and the bare word
  `group`, for `security` only: the block's first line is then its head, `<level> [<group key>] <words>`, and the rest
  are its members. A line `unknown [<key>] <why>` (`Report.unknown`; the word in any case, the words optional) is no
  finding: the tool says it could not look at that key, or, for the form `<prefix>:*/*` (`tunnel:*/*`), at any key of
  that prefix with a `/` after it. `parse()` puts it in `Parsed.unknown`, never in the findings or the bad lines, and
  nothing draws it (`md.js` reads it the same way); see "Closing" for what the engine does with it. Without a key it is
  a bad line.
- `metrics`: `<name> <number>` lines, stored as history: a run's first 500 (`engine.METRICS_MAX`; the most a real run
  stored is 101). When a run brings more, a line on top of its card says so (`metrics: 1200 in this run, the first 500
  kept`). A card draws none. A run's output has them as a table on the page and draws none in a terminal: the report
  says the readings in words, and the names under it (101 for the largest real run) push it off the screen. A pipe,
  `--raw` and `hk history` have the numbers.
- `chart`: JSON, either a history chart (metrics from the store; of the host the output came from, unless it names one)
  or data the tool computed.
- `log`: lines shown as they are, in a box, under the title that may follow the word (`log <title>`). The page folds all
  but the last 20 (`md.js` `LOG_FOLD`). A terminal draws every line of a run's output; only a box of `hk dashboard` cuts a
  block, to its last 20 (`term.LOG_TAIL`), under a line that says how many it leaves out and the `hk read` that prints
  them.
- `action`: a button, `{"label", "tool", "args", "for"}`. `for` ties it to a finding's key, which makes it that
  finding's fix (of a tool that only reads, a look on it: `only_reads`, which is no fix button anywhere one is asked
  for: `fix_of`, `SafeList.consider`, `Engine.fixable`). It runs on the host whose run printed it: it has no host of its own, and a `host` among its arguments is
  dropped, in every spelling `hk run` reads as the host (`blocks._make_action`, `md.js` `makeAction`), so a finding's words
  and its button are always about one host. Each client is told that host and names it (the page's confirm, the terminal's
  `hk run ... --host` line). The terminal reads each tool's hosts from `/api/tools`, as the page does (`cli.know_tools`,
  `term.ONE_HOST`): a run typed with no host is on its tool's one host, and a button of a tool that has one host, the
  run's, is drawn with no `--host`, which `hk run` doesn't need there. (`--host '<host>'` stands only where the server
  gives no list.) A `unit-restart` button for a unit whose restart is no fix never leaves the run's text: `buttons.py`
  takes it out on the way through and leaves one dim line, `button dropped: unit-restart <unit> <why>`, where it stood
  (see Units whose restart is no fix, under Cases). A card draws none: its findings' rows have them.
- `image`: a PNG or JPEG in base64. `images.py` decodes it into the run's output folder and puts a markdown image
  in its place, so the base64 never reaches the store or the API.
- `detail`: markdown for the detail view alone (`Report.detail`). A card leaves it out (`blocks.drop_detail`, in
  `Engine._card_text`; `md.js` drops it from a card too); a run, the stored detail, `hk read` and a timeline fold draw its
  body in place, as they draw the rest of the output. Findings, metrics and card buttons never come from it: to
  `parse()` it is one fence, as a `log` is. An `action` inside one draws as it does in a live detail view (a button on
  the page, its `hk run` line in a terminal). A `detail` inside one is text, as code is: no tool nests them. Its fence is
  longer than any backtick run in it, so a `log` or a table inside stays inside. A report prints its detail blocks last
  (`Report.emit`), after the findings, the metrics and the buttons: the detail is the part that grows with what a host
  holds, so a cut at the output cap takes it first.
- `inventory`: what is on the host, one row a line, five tab-separated fields: `<kind>`, `<source>`, `<name>`,
  `<version>`, `<flags>` (`hktool`'s `Report.block`). `inventory.py` takes the rows out on the way through, on every
  run, so no row reaches `latest`, `parse`, a stream or `/api/status`. A row has a kind
  of `inventory.KINDS`, a name, and no field over 400 characters; bad rows become one dim line at the end of the text. An
  unclosed block's text is dropped too, and its rows are kept, but the block isn't whole. Only a run of the tool named
  `inventory` (`toolspec.INVENTORY_TOOL`) writes the rows; another tool's block leaves the text and does nothing else.
  `Report.block` cuts each field at 400 characters, so a long version can't make a bad row.

The page and the terminal draw the same of every kind, in a run's output and in a card, but for a run's `metrics`, which
only the page draws: `web/md.js` and `term.py` are two renderers of one stream, and one test
(`tests/test_hk_web_page.py`, `BLOCKS`) puts a sample of each kind, as messy as real output, through both and compares
the words and their order, a log's red lines and the history a chart asks for. A new kind, or a new part of one, goes
into that sample. Each has its own form of a thing: a chart is a sparkline in a terminal, a button its `hk run` line, a
picture the markdown line that names it.

Fences follow CommonMark, so a block inside a `log` fence is text. Inline `{{level:text}}` spans colour card text
on the page and in the terminal; pushes and the digest get the bare text. A span's text holds no `{{` and no `}}`
(`hktool.color` breaks both up), so of a marker inside another every reader takes the inner one and leaves the outer
one's characters as written: `{{warn:a {{fail:b}} c}}` reads `{{warn:a b c}}`, its `b` red on the page and in the terminal,
plain in a push, the digest and a title quoted into the notes.

Text from outside is read in one pass, so that reading it costs its length: every pattern that a tool's output, a
finding's words or the model's reply meets (`blocks.py`, `term.py`, `triage.py`, `engine.py`, `web/md.js`), and the one
that escapes a turn's command for the eye (`agent.visible`), has one way to read each character.
`tests/test_hk_one_pass.py` and `tests/web/md.test.mjs` hold them to it with every short piece of their own marks,
repeated; a new pattern goes into their lists.

What a run does once a finding (it asks for its case, its case's fix code and, a group's, its members) is asked by an
index (`hkcore/store.py`, above the schema), so the findings of one host cost their number as they open, stay and close;
`tests/test_hk_one_pass.py` counts the database's work at 1,000 and 4,000 of them. A database that lacks an index gets it
when the daemon starts.

A run's output is read once on the way through, by one reader (`blocks.Walker`, in `Engine._run`): it finds the fences
and hands each `action`, `image` and `inventory` fence to that kind's block (`buttons.ButtonFilter`,
`images.ImageFilter`, `inventory.InventoryFilter`), which says what stands in its place; any other text passes as it
came. The same reader cuts a line over 4,096 characters (`blocks.LINE_MAX`, about twice the longest real one, 2,091 in
a unit's journal) and ends it in `… (line cut: over 4096 characters)`, so the stream, the store and every reader after it
see the same line. The cut is here and not in the runner, since only here is it known what the line
is in: the lines of an `action`, an `image` or an `inventory` fence are the block's own, and the JSON of a `chart` is one
line, so those pass whole (a chart inside a `detail` does not), and so does a line that starts as a fence does (three or
more backticks or tildes), since a fence cut short would no longer close. What is left is as the door shows it
(`Engine._cut_line`, `scrub.head`): no half of a key is left that no rule knows. The words carry no count, since a finding
without a key is known by its text. A block's fence inside another
fence, a `log` or another block, is text, as `segments()` reads it. A stream that
ends inside a fence (a killed or timed-out tool, or one cut off at the output cap) ends each block as it stands: an
open inventory block keeps the rows read so far and is not whole, an open action fence passes less its refused
buttons, an open image is dropped. The bad-rows line comes last, on a line of its own. The fence rule is written once
for Python, in `blocks._opens` and `blocks._closes`, which `segments()`, `Settler` (what a live view may draw of a run that
goes on: the stream brings whole lines, `web._LineDoor`, so only an open fence is held) and the walker call; the page has
its own copy in `web/md.js`, held to Python's by the parity test (`tests/test_hk_web_page.py`).

`renderMarkdown` has two narrower readings, for text that must not look like the page's own:

- `{textOnly: true}`, for what Claude says in a conversation, a plan and a suggestion's body: every fence is plain code
  (`status`, `metrics`, `chart`, `log` and `action` alike), and `{{level:text}}` stays as written. A person answers,
  allows or accepts these words and Claude gets all of them, so none goes unseen: the words on a fence's first line stand
  over its code, an image, or a link with a title, no label or a target that isn't http(s), is drawn as it is written,
  and `**` is the only emphasis drawn, since a glob or a name holds a single `*` or `_`, or `__`. (In every reading the
  bold words may hold a code span or a link: `inline()` draws those first and holds them aside.) An http(s) link stays a
  link (`safeHref`), whose address shows on a hover, and on a phone only on a long press. In every reading a numbered
  item keeps the number it was written with (`<li value>`); a number a browser would not draw as written, over two digits
  (the box's edge cuts a long one) or with a leading zero, starts no list.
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
over 20 blank lines (padding that pushes code out of sight), no text the API's door would redact (a key, a token or a
value from `secret_paths`: the review shows every file through the door, so Approve would install what nobody read;
refused naming the file and the line where the first change starts, never the value), a coding cookie (PEP 263: line one or two) that is utf-8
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
words at the top (first `It doesn't load any more: <why>` when it did as it was proposed and no longer does, a host its
`tool.toml` names gone from the fleet, say; the facts are then left out, as what is unread would stand as its default), the
facts from the parsed tool (`facts`, and `facts_words`, the same as sentences, built once for the
page and `hk`, with `warn` on what acts on the hosts: `changes = false` is the tool's own word and nothing checks it,
so the sentence is `Says it only reads; housekeepd can't check that`, followed by `Claude can run it with no tap
through `hk read``, which any turn can; a tool that is scheduled gets `Runs by itself every <every> as <user> on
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
one of `housekeepd` says that broken and tampered tools then stop raising findings. What else an Approve sets off is named
by `_follows`, from what already happens. First, for any version, each active safe-list entry whose fix is this tool: an
entry names a tool, not a version of it, so the approved version runs there by itself, with no tap, unless the safe list
could not start it. The review asks the frozen copy what the safe list asks before a run (`SafeList._cant_start`: the
tool off, broken or no longer `auto`, the host, the entry's arguments); where that fails it says the entry hits "can't
run", which pushes and pauses, and why. With the frozen copy gone it says only that the entry is active. Then, for a
swap: findings are kept per tool, so the new tool's are new (a fix tool has none: its card buttons disappear instead); a
tool with stored items takes a fresh baseline, and whatever the new tool sees on
its first run, new or not, goes into it; each open security finding of the old tool is named by its text, its case
staying open under Needs you; a tool on triage's belt leaves it, and the new one joins only with a card and
`changes = false`; a safe-list entry for the old tool's card pauses at the swap, and one that names it as its fix hits
"can't run", which pushes and pauses. `hk case <case>` prints it.

**Approve** holds the engine lock throughout. The state must be `open` (410 otherwise), the frozen digest must
match and the copy must still load (409; the proposal stays open).
A temp folder `.new-<name>` under `paths.agent_tools` is copied and chmodded and its digest checked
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
no marker, is never approved by a restart. `thin()`, hourly, removes frozen copies of proposals decided over
`CASES_KEEP_S` (365 days) ago, except each tool's current approved one: a copy stays as long as its case, whose page
reads it (the user's pick, 2026-11-14).

**Reject** closes the case with the reason. Dismiss on a `tool` case means Reject; `taps` leaves it out, since a tool case is
decided by Approve and Reject. After either decision the parent conversation (`HK_CASE`, sent as `case`) gets a turn through
`AgentRunner.tell` (untyped, unless a typed reply held for the case goes along), once the engine's and the CaseBook's locks are let go, so a full stdin pipe or a slow spawn can't stall
`tick` or `status`. A parent case the user closed gets no turn (closing means done; the verdict shows on the tool's own
case); an open one does. A decision stands whatever becomes of that turn. A Claude turn that dismisses a `tool` case takes
the tool back ("A turn's own tap", under "hk and hwstat"): the proposal is `rejected` with its reason, the case closes
`withdrawn by Claude Code, working on case <n>[: <reason>]`, and the parent is told that, in the turn's name and with
nothing against proposing it again, unless the turn that took it back is the parent case's own.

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
(`off` too, any case; `hk` takes the verb and the name in either order, an agent's `hk` too), and so
does `POST /api/tools/<name>/disable` (the name is in the path). One reason is kept: disabling it again with new words
replaces the reason (the date stays), with none changes nothing, and a replacement takes over. `enable` or `on`
deletes the row, installed or not, and makes the tool due at once; a name that is no tool's, here or off, is a 404 on
either, so a slip never reads as "not off".

**It is never quiet.** `status` builds `tools_off` (name, why, since) and `tools_off_line`, `Off: a (replaced by b), c
(why)`, from the rows and never from a tool, so turning off the `housekeepd` card can't hide it. `hk` shows that line
under the verdict, only with no host filter, and the digest has one line per tool, never cut: `Off: <name>: <why> (since
YYYY-MM-DD)`.

**The start order.** The store opens before the tools load, since the digests are in it. A repo tools folder that
is missing therefore still fails the start, only after the database has been opened. `paths.agent_tools` and
`paths.proposals` are made at start, 0700; one that can't be made is logged and isn't fatal, and there are then no agent
tools. Neither is touched by `make install`.

**Each file has a path of its own.** A start writes a fresh token over `paths.cli_token`, in a temp file beside it
(`<cli_token>.new`) that it unlinks first, and unlinks what sits at `paths.socket`, so a store named at any of them was
lost: a 43-byte token where `paths.cli_token` named it (2026-11-14), an empty store where `<cli_token>.new` did.
`load_config` therefore refuses a config where two of the file keys (`paths.socket`, `paths.cli_token`, `paths.db`,
`paths.hosts`), or one of them and the config file itself, or the token's temp file and any of them, resolve to one real
path, naming the keys and the path, such as `<config path>: paths.cli_token and paths.db name the same file /x/h.sqlite:
give each a file of its own`. The folder keys aren't compared: housekeepd makes nothing in `paths.out` but run folders,
which are all `clean_out` takes from it (digit-named ones), and `recover` takes from the agent tools and proposals
folders only the `.new-*`, `.old-*` and `.approving-<id>` leftovers of a propose or an Approve it made there (and puts an
`.old-<name>` back where the new copy never landed). The default layout has `paths.out` beside the database
(`/var/lib/housekeepd/out`, `/var/lib/housekeepd/history.sqlite`), not on it.

`clean_out` (at start, then hourly) removes a run's output folder after 7 days, or the oldest ones when the run folders
together pass 1 GiB, never one a card's latest output names. A run's folder is named by its id, digits only
(`Engine._run`); every other entry of `paths.out` is left alone and doesn't count toward the cap (round 1 of a review: a
`paths.out` set to the state folder had removed `agent-tools` and `proposals` at the next hourly clean).

## The site layer

`paths.tools` is a list of folders, public first. A tool is the same-named subfolder of each.

- `toolspec.overlay_files()` maps each relative path to the last folder that has it. That is the file-by-file rule
  for `run`, data files and `_lib`. `__pycache__` and dot names are skipped at every level.
- `tool.toml` merges top-level keys, later folders winning; `[params]` merges one param at a time (`_load_one`): a later
  param replaces the earlier one of that name whole, and the others stay, so a later folder can't take a param away.
- Readers of a tool's data files (the host tool's `hosts.txt`, the scout's read of an expected list, `seeded_entries`,
  `unit-restart/no-fix.txt`) go through `overlay_file()`: the winning copy across the layers. The daemon alone reads
  `no-fix.txt`; it ships in the tool's tar and nothing on a host reads it.
- At start every listed folder must be a readable directory, or the start fails naming it. The `_lib` folders that
  exist at start are pinned, and a run walks them strictly: a folder that vanished fails the run rather than being
  skipped. A site folder half-way through an install therefore fails loudly, never quietly falls back.
- The start log has one `site layer:` line (overrides by name, additions counted) and one `off-limits:` line per
  host with a list.

## The engine

`Engine.tick()` starts every due (tool, host) instance that is not already running, on a thread pool. An instance is due
its `every` after its last run ended, with four exceptions (`next_due`). A run that never reached its host is due again
in a minute (`RETRY_S`): a reboot cuts the daily and six-hourly runs that start beside it, and those cards would show what
they read before it for a whole pace more. Not while the host has its unreachable finding, since its cards are all due
once it answers. Nor once that instance's runs alone have missed a host that answers its other runs for 3 minutes
(`_alone`): that is no cut, and it keeps its pace. One of the watches whose run failed is due again in an hour
at the latest (`SILENT_S`, "A silent watch" below), a daily one too. A run of a `changes` tool makes every card of its host due. And an Expected tap or its Undo makes the
item's card due `EXPECT_SETTLE_S` (10 s) later, counted from the last of several, so many taps in a row are one run; the
card's text leaves an expected line out at the tap itself. A tool an hour
apart or slower goes on a pool of its own (`slow_pool_size`, the core count by default: its runs wait on ssh), since its run may take minutes on every host at
once and every 60 s card would wait behind it. `close()` tells both pools first, then waits for both, then for the
workers: every thread that runs a tool outside the pools (a fix, an auto-fix a run's `apply` starts, an `/api/run`
run, a Resolve check) starts through `start_worker`, so a stop finishes each run's row (`stopped by housekeepd shutdown`)
before the store closes. A worker started while `close()` waits is waited for too; once it has returned none starts
(`Stopping`, which the API answers 503 `stopping`; a fix tap and a Resolve's check start their worker first, so the
refusal comes before anything is written). The one exception is triage's reads (`run_now` on the triage thread): the
daemon gives that thread 2 s and exits without closing the store if it is still alive, and systemd's default
`KillMode=control-group` ends any tool it left. A run's
markdown goes through `blocks.parse()`, and its findings are matched against the open ones by (tool, host, key).

**Is it doing its work?** `Engine.health(now)` is the one answer, "" while it is: no check started for `HEALTH_STALE_S`
(120 s; then it says only that), no scheduled run reached any host for `GREY_WARN_S` (10 minutes: a run that ended
"cannot start", or on an unreachable host, or that the core had to kill, reached none; judged only while some tool
asks a host that is not
`may_be_off` at least twice in that time, and either way round, so a clock set back is said too), or pushes have failed
for `GREY_WARN_S` (`notify.failing`, under Pushes: a shorter outage is over at a retry), which it then says until one goes
out. Each reads
`<what> since <day> <time>` and names no host and no error, since anyone who reaches `/api/health` may read it. The
housekeepd card, in `/api/self`'s `pushes.failing`, says that pushes fail from the first failed try, with the last
error.

- **The debounce.** A `fail` counts after two runs in a row. A security finding from a tool that runs an hour
  apart or slower counts at once.
- **Opening.** A counted `fail`, a new security item, a hog past its hold and a detector finding each open a case.
  The engine never pushes these itself.
- **Closing.** A finding missing from two whole runs in a row closes. An incomplete run (exit 3) closes nothing, and
  neither does a run cut off at the output cap: what was past the cut is not known to be gone. Either one counts what it
  printed and moves no miss streak. An incomplete run's own text names its silent source; the card of a cut one starts
  with a line of the engine's (`CUT_NOTE`, stored before the output, so no fence the cut left open can hold it). A tool
  has at most 1000 findings open on one host (`FINDINGS_MAX`), and as many
  security findings; the most a real run of one tool on one host printed is 172 (2026-12-25), so the bound is nearly six
  times that. It is on what a run would open, after the baseline and the fold: what is open already, a group's members
  and a line the baseline rules no finding take no room, and plain findings never take a security finding's. Those with
  no room open in the order printed once there is some; until then they are on the card alone, with no case and no push,
  and a line on top of the card counts them (`findings: 400 of this run not opened: at most 1000 plain and 1000 security
  findings are open at once`). The bound leaves a whole run whole, so what such a run does not print closes as ever. The
  findings already open count toward the bound: a cut-off run closes none, so a bound on each run alone would add up.
  `_could_not_tell` is the one answer every place that acts on an absence asks:
  `_apply_ok` asks it once for the three places of a scheduled run (the close of a missing finding, the `seen` members a
  group drops, and the inventory's rows), and a Resolve check asks it for its own run
  (see "A check" below). Three of the four act on one finding's absence, `_apply_ok`'s close of a missing finding, the
  `seen` members a group drops and the Resolve check, and they ask it through `_could_not_tell_about`, which adds the
  run's `unknown [<key>]` lines (the one run-wide reader, the inventory's rows, asks the run's answer alone): a key the
  tool says it could not look at (a mount the host card could not read) holds its
  open finding as an incomplete run would, for that finding alone (no miss, no close, a check answers `unknown` with the
  tool's words, or "it could not look at <key>" when the line has none), and the rest of the run counts as whole. The
  line's key names one finding, itself; the one other form, `<prefix>:*/*`, stands for every finding of that prefix
  with a `/` after it, for a tool that can't name the keys it could not look at: the Security card prints
  `unknown [tunnel:*/*]` while a tunnel's targets aren't known. A `*` or a `?` in any other key (a mount's path) is
  only itself. The
  key is a finding's own: a group's key holds the group's row and its members, those the run did not print among them,
  also when it prints some (the CVE watch prints a CVE of a container it could not ask about when another question told
  of it); the group then shows what was printed. The key of one member of a group holds nothing, as no shipped tool
  prints `unknown` for one. A finding the run prints
  under that key is that finding; a key with no open row opens nothing. A group's level and a case's fix buttons don't
  ask it: they follow what a run printed, even a run that can't tell. For a group's level that holds because no shipped
  tool prints a fail-level member in a group; a tool that did would need that settled first. A case takes new buttons
  only from a run that prints its finding (`refresh_actions`), so a finding that a run that can't tell leaves out keeps
  its case's buttons, which the case view shows, and its fix code. Its finding row on the card shows no button until a
  run prints it again, as the card reads a row's buttons from the latest output. On the host card an exit-3 run leaves
  out a finding with a button only when systemctl does not answer: it decides the failed-unit and tailscaled findings,
  the card's only findings with buttons (Restart), and a restart would wait on systemctl too. The Updates card's one
  line for a read that gave no answer leaves out its Retry the same way. A
  closing `fail` gets "Resolved" only if its push reached the phone; a push still waiting is withdrawn instead.
- **Unreachable hosts.** A host that has not answered for 3 minutes gets one host finding (a `fail`, or a `warn`
  when `may_be_off`), and its cards' grey warnings go. A tool that fails while its host answers greys its card and
  keeps the last good output; after 10 minutes it warns. Any exit is an answer of the host's, the wrapper's own timeout
  (124) too; a run that the core had to kill, since nothing came back in the tool's time and 25 s more, is none: it neither
  closes the host finding nor puts it off.
- **A silent watch.** `security`, `logins` and `setuid` (`WATCHES`) look for what somebody may want to hide. So their
  warning becomes a `fail` after an hour of failed runs (`SILENT_S`) on a host that answers: a rule case, one push, and
  "Resolved" with the next good run (the user's pick of 2026-12-24, "Yes, one push and its "Resolved" (Recommended)",
  asked for these three). An hour is twelve failed runs of a 5-minute watch. The daily one runs again an hour after a
  failed run, or after a failed Resolve check, in place of a day, so two failures an hour apart tell of it; a run a reboot
  cut never reached its host, and comes back in a minute as any card's does. A failed run says it, never the clock: in the
  week to 2026-12-25 a clock alone would have pushed four times, each for one daily run that a reboot had cut, and this
  rule not once (no 5-minute watch was silent for more than 11 minutes). A run that did not reach its host makes no `fail`,
  as the host may just have gone, before its own finding says so. A watch whose own runs alone keep missing a host that
  answers is not that: after 3 minutes of it (`_alone`) they count as failed runs on a host that answers, and come at the
  watch's own pace, a daily one's in an hour. The hour starts again when the host's unreachable finding closes, so a first failed run after a night off says nothing, and when a tool
  that was off is on again. A push already sent keeps its finding through an outage, for its "Resolved". An incomplete
  run (exit 3) is fresh data: its card says what it could not read. `setuid` has none, so its walk, cut short, prints a
  `warn` line. A tool whose own `tool.toml` is broken never runs, and its card says so with no push.
- **Status.** `Engine.status()` builds the JSON that the page, `hk` and the digest share: the verdict, what needs
  you, every card with its sections, findings and buttons. Display text is built here once (the "kept quiet by
  <name>" suffix, for example), so the page and the CLI never disagree.

Findings' state lives in the store: a restart never pushes an open fail again, and never reports something
resolved because the daemon was away.

**The security baseline.** The first complete run of each security tool on a host is its baseline. Its items are
known: listeners stay amber, setuid files and login addresses are hidden (`known=` in the status block). Later
items push. An item that pushed and then closed (it went missing from two whole runs) is `seen`. When it is back with
no open security finding, `again=<level|hide>` says what it shows as: `hide` drops it, a level keeps it
a plain finding at that level, `kind=""`: amber, no case and no push, closing when it clears. With no `again` word it
shows as `known=` says, so `security` (`known=warn`) keeps its listeners amber on their return, and `logins` and `setuid`
(`known=hide`) drop a returning address or file: a login address seen once must not turn amber on every return. A tool whose
returning item is still a problem (`cve`: a stopped container's finding closes, and its CVE is there again when it starts)
has `known=hide` and prints `again=warn`. A `known` item shows at its `known` level and an expected
one not at all, whatever `again` says. The card's markdown (`status`' `sections[].markdown`, which the page and `hk` both draw) leaves
out the line of an item the baseline rules that way (`_ruling`, shared with the findings), so no row is amber that the verdict does not count; the count in the
tool's own prose stays, and `hk read`, `hk run` and the stored output keep the whole. A line with no item yet (still on
its debounce) is drawn. A listener's key is its port and its program (`listen:tcp/9090:cockpit.socket`; an
interpreter's with its script, `listen:tcp/8080:node+serve.mjs`), so a different program on a known port is new. The
name `ss` gives is whatever the process last called its main thread (`node-MainThread` for Node 26, `MainThread` for
Node 24), which is no interpreter's, so such a listener had no script. Where it is no interpreter's, the process's exe
decides (`hkinv.program_name`, read as the inventory reads it): an interpreter whose argv still names a script that the
name isn't goes by the interpreter, its version left out. So a script run by its `#!` line keeps its own name, as does a
program that wrote a title over its argv (Proxmox's `pveproxy` is a Perl program), and an exe that can't be read leaves
`ss`'s name. A list line may give either name.
A UDP listener on a port in the host's ephemeral range (`ip_local_port_range`, read on every run) is keyed by its program alone, `listen:udp/ephemeral:<program>`: a port the kernel picked for a program that
asked for any is a new number on every start, so the program's ports there are one finding, one push and one Expected
tap (docs/limitations.md). Names that hold ports for many services (no process, `systemd`, `docker-proxy`, `frps`,
rootless podman's and Docker's port holders), and so any socket one of them holds, keep the port in their key, as every port does when the range can't be read, and a list line matches by port either
way. The card counts listening ports, so one such warn can stand for several.

**Groups.** A `security` block with the word `group` is one thing. Its first line gives the group's key (our own rule,
`GROUP_KEY`; a bad head is a bad word and every line reads as usual) and words. `_baseline` rules each member by the group's
open row. `_fold` then makes what is left one finding: worst level, `security` if any member is, `<n> <head>`, or one
member's own text. So the row, the case, the verdict, `hk status`, the card and the digest all count one. Each member
stays an item, its group in `items.grp`. A run that brings a new member gives one push: a new case, or one more on the open
one. A member that leaves lowers the count. The group closes as any finding does. What a case has told is `cases.listed`, its
members' keys, for good: words that change don't move it, and a tool going off forgets the items, never the case's list. A
member waiting on the debounce isn't on it, so the run that passes the debounce is the one that tells it. The list is only
the server's: a case's page and `hk` don't carry it.

**Expected.** A tap on a security case stores its item as expected in the `items` table. The engine passes the
host's expected keys to the tool in its `expected` param on every run, and the tool counts them like a line of its
list. Undo removes the item; of a name that is no item's it is a 404 as Expected is (`hk`: exit 2), and "nothing to undo"
is said only of an item nobody marked. The case's alerts that still wait to go out (ntfy away, the window full) are cancelled
(`CaseBook.expected`); what else the case pushed (Claude's question, a fix's result) still goes. On a group it marks every
current member and closes the row and case quietly. A later new
member is a new item: a new case and a push. Undo by the group's key forgets all its expected members. `hk expected`
takes either key. On a closed group case the tap marks only what that case listed, and it isn't offered while another case
owns the group's open row. A member undone on its open case rejoins with no second push: that case told it.
`cve:kev:<CVE>`, a CVE watch's key with no carrier in it, names that CVE on everything that carries it now: `hk expected` and
its Undo by it take every carrier's member that has an item (`Engine._item_keys`), not
a carrier that brings the CVE later, which is new and pushes. (It was the item's own key until 2026-11-14, and an accepted
form stays accepted.)

**Hogs.** The host tool reports a process at 90 % of a core for 30 minutes, or at 30 % of memory for 10 minutes,
as a hog with a hold. It stays hidden until the hold passes, then opens at most one case per process name per day.
The model decides whether it pushes. Its note shows, on the page and its card, while it is being judged, after it pushed, and
with triage off. One judged harmless goes from both (`CaseBook.hog_quiet`), and from what the daily look reads, which
raised one such process twice more; its case stays under Closed and in the digest's count, and a day later the hog is
judged afresh. The finding's key is the process's name alone, so it stays away only while its line names the command that
case judged, read after the pid in any order of the line's parts: another program under the name (a second VM's `kvm`
stood hidden behind the first's verdict for 3 hours in the week before) was never judged, and shows. Until 2026-12-24 its note stood there until the process calmed down: some hog did 46% of the time from 12-02
on, and 182 of 190 had been kept quiet (the user's pick, "Both quieter (Recommended)").
A CPU hog's note also says how long ago the process started and how much CPU it
has used since, so a process that has spun at a core for days reads apart from a short build. Both come from the
sample's own read of `/proc/<pid>/stat`, and the age from the kernel's boot clock, which lxcfs can't rewrite as it
does `/proc/uptime`. The note holds the first 160 characters of the command (`HOG_COMMAND_MAX`). A Noise or
Should-have-pushed tap writes the job into the host's notes, not the run (`cases.taught_words`): `noise: "python3 busy on the
CPU: python3 /srv/backup/verify.py --all"`, or `using much memory`, without the pid, the share and the ages, which are
another's at the job's next run. The model judges each later run by those notes, and is told what a Noise line covers:
the same job when only a pid, a port, a date, a temporary folder or a session's id differs, and not another test file,
project, subcommand or input of the program (two commands alike through all 160 characters are one job to it), and for
the CPU or the memory the line names, not for both. Of several processes of one name at 90 % or more, the note describes the one that has used the most CPU since its start,
with that one's share: a fresh burst reading higher for the half-second sample would else hide an old spin. A hog's
triage is told (`triage.TASKS`) to push a test, a script or a one-shot job that a CPU note shows busy at a core for
days, which never ends by itself and which nothing else reports, unless the user's notes call it noise; how long "days"
is, is the model's judgement. Beyond the notes' word it is told nothing about what not to push (a sentence saying that a
shorter one, or a service at its work, is not stuck kept a hung service run quiet), and nothing about memory hogs (with
a task not limited to CPU notes it pushed render jobs holding memory). A VM's QEMU is no memory hog: its RAM is what the
VM's config gives it. It is told by its binary (`/proc/<pid>/exe` a QEMU in `/usr/bin` or `/usr/libexec`), never by its
name, and its CPU still counts.

## Cases

`cases.CaseBook` holds every case in the store, with its deadline and a timeline. A case has a source (a finding,
an event, a note, the daily look, an ask, the agent, the scout, the safe list) and a kind (rule, security, capture, hog,
detector, finding, note, look, review, ask, tool, scout, suggestion, autofix).

**A tap on a finding.** `Engine.finding_case` is where Look into it on a finding goes: under the engine's lock, the case
the finding has (open or closed), else a new one of kind `finding` (`open_for_finding`), so two taps reach one case. A
`finding` case has source `finding`, so it closes when its finding does; while its finding is a warn or a fail
it is the person's own look, which their Dismiss or Resolve also closes (below, "A person's own look
closes on their word"), and while it is a tool's note that `cases.note_refused` takes, Dismiss sets the note aside
(Dismiss on a tool's note, below). It is decided (`none`) from the start with triage off, so `tick` never decides it, it
never pushes, and it says no verdict is missing. Its colour is its finding's, and it is linked to the finding, so
`Engine.status` counts the finding once. `finding_changed` leaves it alone. It holds no other case off:
`open_for_finding` closes it (`a rule case follows`) when a rule, security or hog case is due, and that case opens and
pushes as it would have; `_hog_due` doesn't count it; a detector case wouldn't push, so it stays instead. A turn still
running goes on, as on any case that closes. The status's `look` on a finding (the agent is on and the finding has no
case) is the one answer the page and `hk` show.

**Resolve** is the user's "I fixed it" (`resolve`, also `resolved` and `fixed`: `cases.RESOLVE_WORDS`, the route's and
`hk`'s one list). `CaseBook.resolve_refused` is the one rule, and `taps` lists `resolve` first where it allows it;
`check_of` says how. A case whose finding is open and whose finding's tool can run now (installed, working, on,
scheduled, changing nothing, on that host, not `events`) is checked; `detail` names the check in `resolve_check`
(`{tool, host}`, or None). Without a check Resolve closes by the user's word wherever Dismiss may close the case
(`_dismiss_refused`, asked with the verb `resolved` and with no `note`, so a tool's note's finding case is the
exception: its word would close a case whose note goes on): a person's own look or a detector's case at a warn or a fail
(`own`, below),
`capture`, `note`, `ask`, a look's attention item, `review` and `autofix` once its finding is closed; a security note, a
security case of the scout's, and a security case whose tool is off (Dismiss's orphan), once they have pushed,
so a fixed security matter reads `resolved by the user` and not `dismissed`, which the daily look and the scout read as
"not a problem". The daily look closes an attention item too (below). Kinds: `rule`,
`detector`, `hog`, `finding` and `security` from a finding are checked while their finding is open and its tool can run.
What the word never closes: a finding's case, which closes when its finding clears (so for `events`, such as logins, and
a tool that can't run now, it has no Resolve), unless it is a person's own look, a detector's case or a check could not
look at its finding
("A check", below); and a security case before it has
pushed (it pushes first, as for Dismiss). `tool` (Approve or Reject), `scout`, `suggestion` (Accept, task, Dismiss:
their own words, which the scout reads) and the daily look itself (`look`, ident `daily`) have none. A case with no
Resolve that might be expected to have one says why: `detail`'s `resolve_why` is the refusal's own words and the page
draws them dim where Resolve would be (not for the kinds that have their own words to end).

By word (`CaseBook.resolve`): a `resolved` line `by the user[: <reason>]`, the case decided `none` if it wasn't, and the
close reason `resolved by the user` or `resolved by the user: <reason>`, never `dismissed` (`RESOLVED_BY` and whose word it
was: a Claude turn's names the turn, "A turn's own tap", under "hk and hwstat"). The
reason is redacted and cut as Dismiss's (`_reason`, 500 characters, a cut ending in `…`). `Engine.resolve_case` then stops the case's turn,
as `dismiss_case` does, so a closed case can't spawn later.

**A person's own look closes on their word** (the user, 2026-12-06, on a look they had opened by Look into it at a warn
that stays up for a day after its last flag: "cannot resolve.."; their pick "Ask housekeepd to fix it (Recommended)").
`CaseBook.own_look(case)` is the one rule: an open `finding` case (only a tap opens one) or a `detector` case (neither
ever pushes: `OWN_KINDS`), linked to its open finding (`findings.case_id` is the case's id) at `warn` or `fail`. A
detector's case was left out until 2026-12-24, and the user tapped Resolve twice on one that stayed open.
`_dismiss_refused` takes an own look as `own`, so `taps`, `dismiss_refused` and `resolve_refused` agree, and with them
the case page, `hk case <id>`, `hk tui` and the API. Dismiss closes it `dismissed` (with the reason, as any Dismiss),
and Resolve with no check closes it by the word. Resolve with a check runs it exactly as for any case; when the case is
still open after it (`still`, or `unknown`), it closes by the word as well (`CaseBook.resolve`, after the `check` line,
which keeps the reason; the close reason `resolved by the user[: <reason>]`), its turn stops out of the locks as with no
check, and the answer's words end `; the finding stays on its card until <tool> stops reporting it` (the answer keeps
`check`; `closed` says it closed: the page shows the words in amber, then `Closed: resolved by the user.`; `hk` prints
`(closed: resolved by the user)` and exits 1, since the check found the finding still there or could not tell). Where
only the finding's `unknown` line was in the way, the finding closes with it ("A check"); otherwise closing it hides
nothing: the finding is no note, so `note_dismissed` never reads it, and it stays on its card and in the count,
with no Dismiss on its row (`Engine._dismisses`; `dismiss_finding` refuses a warn's or a fail's row first, by
`note_refused`, whatever its case takes). `Engine._observe` opens a rule case for a `fail` that has passed the debounce
whatever case the row links, and `open_for_finding` looks only at open cases, so a rule or security case opens and
pushes as it would have (a hog's finding is a note). At the close the finding lets go
of the case (`CaseBook._let_go`: `case_id` to NULL): a later Look into it opens a new case, and a note the finding later
drops to shows and counts, where a link kept to a case closed `dismissed` would read as a dismissed note. A detector's
finding keeps the link: by it `Engine._observe` knows the user closed the case (`CaseBook.closed_by_user`) and opens no
other for the same warn, whose words may change at every run; it lets go when the level changes, so a note it drops to
shows, and Look into it goes on in the closed case until then. The closed
case keeps its timeline and conversation under Closed, where a reply still reaches Claude (the page's reply box and `hk
ask --case N` take a closed case); a second Dismiss answers `already` (`dismiss_refused` answers so for every closed
`finding` case, which no open finding names but a dismissed note's). A note's case keeps its own rules (Dismiss sets the
note aside, and Resolve's word stays refused while the note goes on), and so do a hog's, a security item's and an
event's notes, which take no Dismiss.

**The daily look closes what it found gone.** An attention item closes by a person's tap or by a later daily look. The
look's evidence opens with each open attention item on its host, with its id (`- look, open, id <n>: <title>`; the other
open cases carry their ids too, for an attention item's `case`, but only these may be named under `resolved`), and then the items the looks closed (`- look, closed
(resolved by the daily look: <why>): <title>`); both lists stand outside the evidence's cap, so a cut never reaches an
item it may name under `resolved` or a close the next look must see. The other open cases, which an attention item may
name as its `case`, sit inside the cap (`LOOK_EVIDENCE_MAX`): the model is shown no id for one the cap cut from the middle,
so its item opens as it would without an id. Open cases a scout raised are left out of the evidence besides (its security ones
stay in), so the model is shown no id to name them by. The other closed cases are those of the last 24 h or since the
last look that read the host began, whichever reaches further back, so a close made after a look began is read by the
next look however late that starts. That last look is the last one closed `looked` (`last_closed_case` with that reason): one that
gave up or was dismissed read nothing and closed nothing, and does not move the window. The verdict may name, under
`resolved`, the ones whose
cause its read-only check found gone, each `{"id", "why"}`; the task's words and the field's say to name one only after
checking with the tools, and to leave it open when unsure. `triage._resolved` keeps an id written as a JSON integer or a
string of 1 to 18 ASCII digits, spaces around them allowed (SQLite ids are 64-bit), with a why (a string or lines,
joined into one line); an id named twice is kept once, with its first why. Anything
else is counted, and the first three are quoted, in an `attention` line on the look's case (`not resolved: <n> without a
case id and a why: …`; `CaseBook.verdict` gives a look's note that kind). Then `CaseBook._look_resolved`, which runs
before the look's attention items, accepts only the id of an attention case open on the look's host when the verdict
comes in. Those are the ids the evidence listed, since that list stands outside the cap and one look per host is open
at a time, so an id the look was not shown never closes. It refuses three kinds the user's Resolve takes. One that counts a problem that comes
back (below) waits for the user's word: nothing wrong this morning is not the end of it. An item with a turn at
work or a prompt open (`agent_state` not idle) closes by it too, which stops the turn. So does one that holds the user's
words for Claude Code (`agent_held`: the turn ended before it took them): a look's close would end the case with the
words unanswered. For the rest the look asks the user's own rule (`resolve_refused`). A closing item gets a `resolved` line (`by the daily look, case <look>: <why>`) and
closes `resolved by the daily look: <why>` (`RESOLVED_BY_LOOK`; the why is kept as a Resolve's reason is, `_reason`),
with no push. Each id gets a line on the look's case: `resolved case <id>: <title>`, or `not resolved: case <id>: <why
not>`; the ids that are no open attention case there share one line, however many the model names (`not resolved: case 7,
case 9, case 12, … (5 in all): not an open item a daily look raised on <host>`). A wrong close can come back: the next
look's evidence says how the item closed, and the look may raise it again,
as a new case, if its check finds the cause still there; nothing forces it. A verdict that closes an item and raises it
again leaves it open, as a new case, since the closes come first. The digest names the closes in one line (Pushes and the digest).

A check (`Engine.resolve_case`): the finding's tool runs now through `_run` with its scheduled arguments, as the user's
run (`runs.scheduled` 0, its normal timeout and output cap, no `runs_per_case` count: a person's action), out of the
engine's lock, and is applied as a scheduled run (`apply`), so the card and the findings follow as if the run came
early. A scheduled run that started before it and ends after (a slow one that read the host before the fix) is older
than the run last applied for that tool and host (`latest.run_id`), so `apply` only finishes its row: an older read of
the host never undoes a newer one, whether a check's or the next scheduled run's. Under the lock it then reads what the run printed (`_printed`, folded as `_apply_ok` folds groups): a run that
failed, timed out or didn't reach the host, or one that was incomplete (exit 3) or cut off at the output cap and didn't print
the finding, is `unknown` and changes nothing (while housekeepd stops, every check is `unknown`, "housekeepd is
stopping": `apply` applied nothing), and so is one that says it could not look at the finding's key and doesn't print
it (`unknown [<key>] <why>`: "<tool> on <host> could not tell: <why>"; a superseded check reads the line from the newer
run's stored output). Where only that line is in the way (the run could tell as a whole), no run will ever say the
finding is gone, so the person's word ends it: the words end `; closed on your word`, and after the `check` line the
case closes by word (`CaseBook.resolve`, `resolved by the user`, its turn stopped) and then its finding, with no
Resolved push, since nothing saw it clear. A security case still to push stays open, as for any close by word. A later
run that sees the thing raises it again, a security item as one seen before (`again`); a finding
the run printed, for which an open finding exists for (tool, host, ident), is `still` with that row's level and text now,
whatever became of its case or of the case's own row (a flap can close it and open another) (a `finding` case
closes `a rule case follows` when the check is the fail's second sighting, a rule case `no longer fail` when it drops to
warn: `closed` says how the case closed, `words` what the finding is). When a scheduled run was applied while the check ran
(`latest.run_id` newer than the check's), it started after the tap and so read the host after the fix: it is judged as
the check would be, its output is what is read (the answer `_apply_ok` kept for it, `Engine._unsure`, says whether it was
incomplete or cut off; it is process state, since the check and that run live in one process, and no kept answer reads as
"could not tell"), and the words, and the
`check` line, name it ("a run of <tool> on <host> that read the host after the check …"; the line's fold still holds the
check's own output). One clean read is enough, as for the check: a finding it doesn't print closes the usual way, and an
incomplete or cut-off one that doesn't print it is `unknown`. A finding the apply closed, or one the run didn't
print and a case that closed, is `fixed`; one it didn't print and that is still open closes now through `Engine._close`, the usual way (its Resolved push when it pushed, and
its case closes as when its finding clears, `cleared before the push` or `resolved`). The debounce's second missing run is
waived there: it keeps automatic watching from a flap, and here a person says it is fixed and asked for this run. Each
check adds a `check` line, `the user's check: <words>`, with the run's whole output (a run's own output cap bounds it) and its run id,
before any close line it causes; a reason goes on that line and after the close reason (`resolved: <reason>`). The
answer is `{check, words, closed, run}`. A person's own look or a detector's case that the check left open closes by their
word then (above, "A person's own look closes on their word"). The daily look's evidence says how each closed case closed
(`closed (<reason>)`), so a fixed case never reads like a dismissed one; `hk case` and the page show `close_reason` already.

**One storm, one question.** Something that goes wrong in a loop is reported again every few seconds. In one evening a
test run made 138 captures, each a case and a question of about a minute: 116 of the verdicts came after the 180 s a push
waits, and 11 after the half hour in which a push still goes out. So a report that says again what a waiting capture said
joins its case (`Engine.on_event`, `CaseBook.join_event`): a `joined` line there with its excerpt whole, and no case and no
note of its own (its event is stored and counted as ever).
- **What makes two alike:** the same host, the same pattern, and the same kernel trace at the line the capture matched,
  function by function in order (`triage.kernel_trace`). The trace must be whole: it ends with the kernel's `</TASK>`, and
  the excerpt was not cut inside it. A frame the kernel marks `?` doesn't count (it may be a leftover on the stack). With no
  such trace nothing joins, so an I/O error or a failed unit always has its own question, and so does a trace from a kernel
  that prints no `</TASK>`. A pattern alone would put a real stall inside a harmless storm.
- **When:** while the first case waits unasked and undecided (triage `queued`, `decided` empty), so within `WAIT_S`. No
  report is put off: the verdict comes when the first one's does, and the push at the first one's deadline at the latest.
- **Never one sent with `always_notify`,** as the first or as a later one: that is the operator's word that it pushes.
- **What the model is shown** (`triage.full_evidence`, Claude Code too): the first excerpt whole, and of each other report its
  time and those of its lines whose wording no report before it had (`joined_reports`). `_wording` leaves out what changes
  each time (times, addresses, hashes, pids, sizes) and keeps what says which thing: a number under four digits inside a name
  or a path (`nvme1n1`, `flush-8:208`, `/lxc/101`, `postgresql@14`) and a container's 64-digit id, so another disk or another
  container shows. A bare number after a space goes, a SCSI address (`sd 2:0:0:0`) and a device number (`dev 8:16`) too. One
  sentence outside the quotes asks for one verdict on them all, a push when any one needs the user, and the name of one that
  is a different problem. The push of such a case ends `and N more reports, on the case`: the log path above that line is
  the first report's.
- **Measured** on the 421 captures the local store held (52 days), through this code with a model that takes 60 s a
  question: 65 joined, all on that evening, whose 138 questions became 73. The median wait for a verdict fell from 1,021 s to 148
  and none passed half an hour (39 did). None of the 65 had been worth a push. No disk stall, no I/O error and no
  `always_notify` capture joined or was joined, and no verdict came later than without it. On the real model a joined storm of 15 was
  kept quiet in one question of 45 s, and one with a database's kill put among a test's 11 was pushed, naming it.
- **What it can hide:** two stalls with one trace inside three minutes share a question, and the model may miss what tells
  them apart. And what it is shown of the later reports is capped as a tool's output is (`TOOL_OUTPUT_CAP`, 16 KB): past
  that the middle is cut, so among very many reports that each say something new, one can be left out. Every report stands
  whole on the case.

A report that joins and one that repeats (next) are two things, and neither takes the other's: joining is decided by the
trace, before any verdict, on a case nobody has judged; counting is decided by a verdict, on a case that was decided `push`.
A storm that repeats an earlier problem is therefore counted there once.

**A capture the user knows of already.** firewatcher 1.84 posts a line of its `always_notify` list as it reads it, and the
finished capture minutes later with `always_notify` false (1.81 posted the finished one alone). Each event has its own case,
so no line loses its push to what became of another's. Every event names its capture's file in `path`, and an event that tells
lines of several captures can list them in `paths` (`cases.captures_of`: text from outside, only compared with what the same
client sent). `CaseBook._same_capture` finds the other cases of a capture from the stored events, at each ask, so nothing more
is stored. `CaseBook.alerts_of` are those of them that tell the user by themselves (they always push) or have pushed; for a
finished capture that has one:
- the model is told so in one line of ours, with those cases' numbers and times, then what each of their events said, quoted
  (`CaseBook.told`), and asked to say push only for a different problem (`triage.TOLD`). Told only that there had been an
  alert, the real model guessed what of the capture the user knew, and pushed the rest of it again;
- kept quiet, its note goes from the page and the digest's list (`CaseBook._suffix`), and the alert's own note stands. One
  that pushed keeps its note, and so does one that nobody judged (`(no verdict)`, with triage off too): its note is all
  that says so.

A finished capture that another report has joined is not told: what joined it may be a capture the user never heard of,
and the two share one question and one note, so it is asked about and keeps its note as any other.

No event of a capture is a repeat of another of the same one, and a case that one of them counts on is not offered to the
next (`_repeatable`, below). While its push limit holds, firewatcher 1.84 tells the lines of several captures in one event
that names the first one's file alone: the other captures' own events are then judged as if nobody had been told.

**A problem that comes back is counted on one case.** An event's case settles within minutes, so a disk that stalled nine
times had nine closed cases, and the suggestion the user had answered "Watch only for now" had closed itself as idle. The
triage model is shown the host's earlier cases with a capture's evidence (`CaseBook.earlier_cases`: a line each with the
id, the kind, the day and the title, and a capture's first why line), and its verdict may name the one this is a repeat
of, `"repeats": <id>`, the number alone. The field's words tell the model to take an id from that list only, whatever the
host's notes name, and of several that fit the one that already came back, else the oldest, so one problem keeps one
count. `CaseBook._repeatable` is the one rule for what it is shown and what counts: on the same host, a suggestion that
names it (the newest filing of its key; one about several hosts counts on each), a plain item a daily look raised, or a
capture that pushed and was not itself counted on another case; open, or closed in the last 30 days (`REPEAT_S`) by
anything but a word of the user's or of a Claude turn, or the scout's withdrawal (`_ended_by_word`), and never a capture
whose note was dismissed after it had settled (its `dismissed` line; its close reason stays `settled`), nor one of the
same capture's own events, or a case that such an event counts on already. `CaseBook._count` runs before the
push, and only for a verdict that says push: the named case gets an `again` line at the capture's time (`case <n>: <first
why line>`) and, if it had closed by itself, opens again; the capture gets a `repeats` line with that case's id, title and
count, so a wrong id shows as one, or with why it was not counted. There is no column for the count: `CaseBook.came_back`
reads the `again` lines (`Store.came_back`) and gives the one wording every client shows, which `brief` puts after the
case's name (as `Engine.status` does with a finding's suffixes) and `_push` leads the capture's body with after that name
(`CaseBook._name`: the title, but for a capture the first sentence of its why, since its title is only the log pattern
that matched); the push's click opens the case that counts. Such a case is `yours` (`CaseBook._yours`): under Needs you at
level `warn`, counted there alone (a suggestion that counts is in no list or count of waiting suggestions and tasks), and
never closed by itself: not by idleness, nor with its event's note, nor by a daily look's `resolved` (a disk that is well
this morning has still stalled). Dismiss, Resolve, or Done on an accepted suggestion ends it, and a repeat after that
starts a case of its own. Two captures of one occurrence count as two when the model names the case for both.

**Scouts and suggestions.** A `scout` case is one turn of the daily scout (`[scout]`, off until `at` is set), and a
`suggestion` is an idea it filed. Both have source `scout`, open decided (`none`) with triage off, as a `finding` case does,
and are in `CONVERSATION_KINDS`, so neither ever reaches `_push`, says a verdict is missing, or is in `NEEDS_YOU_KINDS`.
A `--security` filing is a third case: kind `security`, so it pushes once and counts as needing you.
`evidence_for` leaves the first two out, or a look would raise them as attention items. The third it lists with its id, which is
how a look that finds the same hole by itself names it (the look's own case has another title and source, so it would be a
second case and a second push). A scout's good turn ends in `close_scout`:
the last `claude` line before its `closed` line is its summary (`scout_summaries`), and it closes `looked`.

`CaseBook.suggest` files for a scout case with a turn at work (running, or waiting on a prompt: `scout_turn_on`), and
each refusal is a `SuggestRefused` with a status and a `code`. A suggestion's ident is `idea:<key>`, read tolerantly, and `sender` holds the scout case's id. `case.host` is the
first host named, or the home host, and `card` holds them all when there are several (`brief.hosts`). The store is the
memory: `Store.suggestion_by_key` looks by ident alone, so a key is global, and `thin` keeps `idea:` rows past the year,
dropping only their timelines. An open key is refused, naming its case; a closed one is refused with its date and reason,
unless `again` says what changed, which goes on top of the body. A closed row's `close_reason` is `dismissed`, `dismissed:
<reason>`, `expired`, `done`, `done: <reason>` (Dismiss on an accepted one), `done: idle for 7 days` or `withdrawn: <why>` (the scout's own). One a Claude turn dismissed names the turn before the reason, and the scout reads it among the closed ones, not among what the user dismissed or finished (`_turned_down`). `[scout] max_new`, when set, counts what was filed on the local day, however it ended
and `again` included; `max_waiting`, when set, counts the waiting ones: open, with `idea` `new`, and counting no problem
that comes back (below, `CaseBook._idea_waiting`). Neither is set by default, and nothing caps a filing (2026-11-07, the user: "no cap"): the push window folds a flood of pushes. A title is
one line, and a body has no size of its own beyond the route's 64 KiB: a push cuts what is long.

`idea` is `new`, `task` or `accepted`, and `taps` follow it: Accept, Make it a task and Dismiss; Accept and Dismiss; Dismiss.
`CaseBook.accept` returns False on a repeat, so the engine starts a turn only on True. `Engine.accept_case` checks the agent is on first (`AgentOff`, a 503, nothing changed), then `accept`, then `look` with `cases.ACCEPT_WORDS`: a person's look, with no slot, the words where `NO_WORDS` would be, the title and body quoted as all evidence is. Where `look` starts no turn it returns False, and the words go as typed words go, with no `you` line (`ask(..., you=False)`), so they take no slot: a live process takes them on stdin, a process closing holds them for its `--resume`, and a limited case starts now. An Accept a Claude turn typed is told in that turn's name (`agentrules.accept_message`) through `AgentRunner.tell`: housekeepd's own message, and a start nobody asked for at that moment, so it goes through the slots. Its turns run in `turn_mode`, as every turn does. An accepted idea whose last turn failed (`agent_last` is `failed`, no turn at work) offers Accept again, which starts the turn again; nothing is stored for it, and `CaseBook.accept` clears `agent_last` in the same step so a double tap is a repeat. A repeat answers 200 with `already`, so a double tap starts nothing. `Engine.dismiss_case(case_id, now, reason="")` hands the reason to `dismiss`, or to a tool case's Reject, and returns False for a case closed already (the route answers `already`, with how it closed). `tick` closes a `new` one `expired` 30 days after its last line (its filing, when it has no other) and an `accepted` one after 7 days idle, as an ask (`done: idle for 7 days`), but leaves one
with a turn at work, and never touches a `task`. An accepted one whose last turn failed (`_cut_off`, the read that offers
Accept again; it reads the last turn only, not Accept's own) is what the user approved and nobody did: it never closes by
itself and counts as needing them (`CaseBook._yours`, the brief's `yours`, level `warn`) until Accept or Done, as does any
that counts a problem that comes back (above). Until
2026-12-24 it closed `expired` after the 7 days, and four accepted fixes that a restart had cut off went that way, one of
them built and tested. `verdict.suggestions` counts the waiting ones and joins `verdict.text`; `need_you` and `hk
status`'s exit never see any other suggestion. A suggestion is counted as one or the other: one that needs you is in
`need_you` and out of every count of waiting suggestions and tasks (the verdict's, `hk show --suggestions`, the digest's
lines, `max_waiting`).

`CaseBook.withdraw` is the scout taking one back that is done, moot or replaced (`hk suggest --withdraw`): for a scout case
with a turn at work, and only a suggestion as it was filed (`idea` `new`, nothing at work on it or ever said there, no repeat
counted), so nothing the user touched and no security matter. It closes `withdrawn: <why>`, `hk suggest`'s key memory
tells the next runs of it under `closed_recent`, and a `withdrew` line on the scout's case and the digest's `Scout:` line say
so. Before, three nights' summaries asked the user not to accept a suggestion that still offered Accept.

`open_scout_security` is `suggest`'s security branch: a `security` case under the same key memory, with no count per
turn and outside both limits: the push window folds a flood of them into one summary. It has no verdict and its `deadline` is
now, so the next `tick` pushes it once (across a restart too), and Dismiss waits for that push as on any security case. The
push's body is the filing's first paragraph (`_first_paragraph`; with the `Again:` line of one filed again). Until 2026-12-24 it
was held to `digest_at` with no words but "Open the case to review it.": the scout runs at night, so a public exploit
found at one waited seven hours, and the user had asked to be pinged when something about security is found.

**Conversations.** An `ask` case is a conversation with Claude Code that started from the user's words, on the local
host (else the first). It is decided (`none`) from the start, so it never pushes and closes by Dismiss or Resolve, or by itself
after 7 days idle with no prompt open. A `tool` case is a tool Claude wrote: no triage, due at once, and it pushes as
`proposal`. Neither says a verdict is missing, and each is `note` level unless a prompt waits (`warn`). Any case can
hold a conversation, in the timeline kinds `you`, `claude`, `claude-tool`, `asked` and `agent`. `CaseBook.add_agent_line`
redacts each before it is stored and cuts `detail` to 16 KB, head and tail. `brief.why` is then the first line of
Claude's last text, not the model's why. A waiting prompt counts under Needs you once: not again when its case's warn
or fail finding is already counted, and whatever the case's triage state. A note keeps `needs_claude` until it closes,
and reads `Claude looked` instead of `for Claude Code` once it has a session.

**What a conversation is allowed and told** (`agentrules`). Each spawn's settings are built fresh. One rule, from the
user's words of 2026-12-12 ("only ask me permission for stuff the classifier finds potentially dangerous"): no ask of
the core's, a deny for what is never right, and the rest to the mode, the classifier in `auto`, which is given
housekeepd's standing changes. An ask rule prompts on every text that matches it, in `auto` too, and keeps that call
from the classifier: in the 30 days to 2026-12-13 about 71 of the 87 command prompts of housekeepd's turns came from the
core's own asks (one per `hk` word that wasn't a read, the root rules catching a `cd /` or " / " inside a search
pattern), 4 came from a site's own ask rules, and 12 matched no rule of ours (their source is not known yet); 80 of
the 87 were allowed, 6 void and 1 denied (the 137 prompts held 50 questions to the user besides). So the core has no
ask rule at all: a run of a tool only a person starts (`hk run reboot`) goes to
the mode like any command, and the classifier judges it in `auto` ("A turn's run of a tool only a person starts",
below); a site's own `permissions.ask` is joined as it gives it, and is the only ask there is. `deny`, in every mode,
refused with no prompt: each host's `off_limits`, in both the Bash form (`cat`, `ls` and `cd`) and the Read form (the
path and everything under it), which protect the disks behind them (an `off_limits` entry with nothing but slashes and
stars makes no rule, since it would deny every command). A deny matches words, so text that only holds such a path is
refused too, and the turn rewords it. A walk that reaches the path without naming it (`find /`, `du /`, `ls /*`, `ls /srv`
or `ls /srv/*` for `/srv/pool*`) is refused by no rule of ours: the mode judges it, and the prompt tells the turn not to.
Rules on the words of a walk stood from 2026-12-13 to 12-24 and refused three commands, each an `echo` of such words (the
user's pick, "Both go (Recommended)"). No deny is a spelling filter on a word of
ours: what is the user's (`hk ask`, `hk prompt`, `hk prompts`, `hk tui`, `hk tool approve|reject`) is refused by the CLI
itself under `HK_AGENT` (`agent_refusal`), however the command writes it, and so is a `hk run` with `HK_AGENT` set and
no case number in `HK_CASE` (the server takes a run that names no case as the user's typed command, by hand; a command
that unsets both is the approved root class). `allow` for the read verbs, `hk settle` (a
write: it closes the note `HK_CASE` names, which is the turn's own as housekeepd sets it; `/api/settle` takes the case
from the request and the CLI token says which turn sent it nowhere, so setting `HK_CASE` to another case's number is
among the standing changes below, left to the classifier) and `Read` of `/var/log`, `/etc`, `/proc`, `/sys` and `/usr`
(not the home folder). `autoMode` gives the classifier its own rules (`$defaults`) and one `soft_deny` entry,
`STANDING_CHANGES`, in the defaults' own tag form: the quiet writes the 2026-11-04 design kept taps for ("an agent can't
quietly approve an auto-fix, write trusted notes, or mark a security item Expected") and their kin (turning off,
removing or back on a tool, approving or rejecting a proposed one, closing or stopping another case, accepting a
suggestion (`hk case <id> accept`: it starts a turn that carries it out), teaching triage from a case
(`hk case <id> noise|quiet|should-push|missed|should-have-pushed`: it writes the host notes triage trusts), setting `HK_CASE` to another case's number, `HK_AGENT`, and running a reboot (`hk run reboot`, named first, since the classifier reads the command and
not tool.toml) or any tool later marked person-only), each by the words a turn types, unless the user's own message
asked for it; a user's words that ask for the change clear it (its auto mode page: "Explicit user intent overrides the
remaining soft blocks"), and so does an `autoMode.allow` entry of the user's
own for it (the auto mode configuration page: allow rules "override matching soft_deny rules as exceptions", so a
reboot that the user's own rule allows runs with no word of theirs).
`--settings`' `autoMode` is a documented read scope (the auto mode page's table of where the classifier reads
`autoMode`); whether the server-side classifier applies our entries is not verified: that page says its rules "can
differ" from what `claude auto-mode config` shows.
No deny keeps a secret out (2026-11-07, the user's pick "Stay root"): a turn runs as root, and on one host a root
process can't be walled off from root's files, so the old denies of housekeepd's config and token and of the generic
secret paths were a spelling filter a glob passed. What keeps a secret out of the model's view is the model, its
instructions and the redaction of tool results (a hook in Claude Code's own settings). The site's `settings`
file is joined to these: its rule lists are added after the core's, each `autoMode` list after the core's with
`$defaults` once at its front (also a list only the site sets, which without it would replace Claude Code's own list),
and its other keys are kept. A settings file that
can't be read, or whose shape could lose the core's rules (`permissions` or `autoMode` not an object, a list of
theirs not a list of strings), raises `RulesError` rather than running without them. The
system prompt is `agent-system.md`, then the site's `notes` file, then each host's `off_limits`. A new session's first
message has a header of ours and quotes everything else (title, evidence, verdict, timeline) under one fresh marker,
each redacted of the config's secrets and the token patterns first, then title, evidence and timeline cut to 16 KB each
(it goes to Anthropic). The message says itself that the quotes are data, because a session resumed in a
terminal has no system prompt from us.

**The scout's rules.** `settings_for(config, hosts, kind)` and `system_prompt(config, hosts, kind)` take `"scout"`; any
other kind is a general turn. Its mode is `[agent] turn_mode`, as every turn's is, so in `auto` the same
classifier guards it (it ran in `dontAsk` until 2026-11-07, beside a sealed web reader; see docs/lessons.md). Its `allow`
is only `SCOUT_ALLOW` and each `[scout] reads` as `Read(//<path>)` and `Read(//<path>/**)`: no system paths, since
`hk read` reaches every host, and none of the site's allow. `SCOUT_ALLOW` holds `hk status`, `show`, `read`, `list`,
`history` and `inventory` (with their short names) and its two writes, `hk suggest` and `hk hold`, whose every check is
the server's; not the general allow's `hk settle`, which would close a note, and `hk dashboard` is no scout's. Its
`ask` (the site's alone), `deny` and `autoMode` are every turn's and the site's, so a run of a tool only a person starts
is the mode's to judge, as anywhere, and a standing change is one the classifier is given; the site's other keys stay.
A command that matches a deny is refused, in every mode; one that matches an ask (the site's alone) prompts, in `auto`
too; one outside `SCOUT_ALLOW` that matches neither goes to the mode (`hk tell` and `hk run` among them): the classifier
in `auto`, a prompt in `default`. Rules are not the scout's
reach, since some tools never ask (`ListAgents` and `SendMessage` ran in `dontAsk` with no denial and no prompt): its
spawn passes `--tools Bash,Read,WebSearch,WebFetch` (`SCOUT_TOOLS`), not a deny list of names, which new tools would
outrun (its MCP tools go as every turn's do: *Running Claude Code*). It reads the
web with Claude Code's own WebSearch and WebFetch, as every other turn can. `agent-scout.md` replaces `agent-system.md`,
whose words are written for a turn on one case, and `[scout] notes` replaces `[agent] notes`; each host's `off_limits`
follows as ever. `agent-scout.md` makes the weigh its first task (the hold design, the user's pick of 2026-11-26,
"Tell always, hold one a night (Recommended)"): for each host its notes name as one whose run obeys holds,
`hk read container-updates <host>`, each container set against upstream's notes and install file at the new revision,
the container's mounts, the inventory and the CVE watch; go (nothing said), go and tell (a suggestion), or hold
(`hk hold`) only where installing it that night would lose data or leave it down, never for a version number alone,
never past a fix of something exposed, never when it can't tell what the new version is, and with a hold the work to do
first filed as a suggestion. The rules a hold must pass are the server's (`Engine.hold`, the door, update-hold), not the
prompt's. The prompt says what never goes into a search or an address (a host's name or address, a path, an account, a
secret, log text from the fleet) and what may, to be looked up: public names of software and hardware, versions, CVE ids
and a public image's `source` and `revision` labels, which also name the public repository a fetch reads.

`CaseBook.scout_brief(now)` computes what the scout is told, and `scout_message` only words it: a pure function, with a
header of ours and everything else quoted under one marker, redacted line by line. What it may not repeat is never cut,
since it is no use in part; what changed is, host by host (`cap_output`, 16 KB each, which says how many bytes it left
out, and the header names the command that lists them), so the message stays short enough for a look at every host
however much one of them changed. It ends with the look's bounds (`SCOUT_TASK`), in the words agent-scout.md has them:
the classifier's documentation names messages among what it reads and no appended system prompt. The message is marked
as not the user's, and what the classifier makes of a limit in one is not known. `may_file` is what both limits leave,
so the header can't promise a filing the server would refuse; `held_by` says which limit stopped it. Ideas come in three
lists from `Store.suggestions`: `dismissed` (with `done: <words>`, a person's reason too; `done: idle for 7 days` is
not, and stays with the rest), `current`, and `closed_recent`, the last 90 days, with `closed_older` counting what that
leaves out. A dismissal is listed whatever its age. `first_run` means no scout has closed `looked`, and `changes` start
from the last one that did, a failed turn having vouched for nothing; a first run goes back one day. So a row in the
baseline is never in the message: finding it is the scout's work. `listeners` holds each host with no key
`listeners:<host>`, through `seeded_entries`. The scout owns that list: the Security review of a first baseline reads
only the known items. A host with no seeded entry left has nothing to report and isn't held; one whose list can't be
read is held, saying so, and filing that key is how the scout tells the user.

**The scout's turn** (`agent.py`). `maybe_scout`, on the daemon's 60 s loop beside `maybe_look`, does nothing with no
`[scout] at` or the agent off, so a look the agent missed comes when it is back that day. At or after `at` it writes meta
`scout_day` first, so a restart never looks twice in a day. An open scout with no turn going (`idle`, or never started)
closes `failed`, with no push of its own. One whose look is still on (`look_on`), in any state, is today's look when it
was opened today (a look started now before `at`): the day is written and nothing opens. One from an earlier day is replaced
(`_take_over`): a prompt it holds is denied with `TAKEN_OVER` ("a newer run of this scheduled look took over"), its turn
stops as a Stop does, and it closes `replaced by the next day's look`. That is the one way a look nobody watches ends,
since no turn ends by its age or a prompt by time. A reply running on one, or a look a person stopped that is still
exiting, is no look: a new one opens, and the old case waits for the following `at`. Then
`open_scout`, and `_admit`, so it takes a slot and queues like any start nobody asked for at that moment. `scout_now`
(`hk scout`, `POST /api/scout`) starts a look when asked, by a person's tap or a turn's `hk scout` (no rule allows that
one: the mode decides): AgentOff with the agent or the scout's own files off, `ScoutBusy` with one
on, but a scout `queued` for a slot is started now (`look`), and one `limited` stays busy, saying it waits for the limit;
else `open_scout` and `look`, with no slot, and `scout_day` stays as it is, and it needs no `at`. Both hold one start lock from the check to the
claim, so two at once start one; a reply running on a scout, closed or not, is no scout on.
- *What differs.* A scout's own turn (`_scouts`) is an open scout's case that has had no reply (`cases.agent_reply`, below) with
  no typed words, or with typed words that find it waiting (`queued` for a slot or `limited`) holding none typed: they join
  the look, decided at the door. `_claim` sets `proc.scout` from the same test, and that alone picks `settings_for` and `system_prompt`'s kind,
  `--tools`, `--model` and `--effort` from `[scout]` when set, and `BASH_DEFAULT_TIMEOUT_MS=600000` in the environment, for
  a prompt that forgets its `timeout`. So a restart's continuation, a limit's retry and a `queued` start of a look are the
  scout's turn unless a typed word that didn't join the look goes along. A reply typed once the look has ended is a
  general turn, and so is every turn on a closed case, typed words or not: words that wait at a good look's end (a
  verdict's `tell`, held while the look closes or across a daemon stop) and a `look` with no words on a closed look, which asks Claude to find
  out what happened, never start the look again. Words that join a look
  waiting for a limit start it at once; with the limit still on it goes back to `limited`, the words kept for its retry.
  *The row says whose turn it was.* `cases.agent_reply` (0 or 1) is written by `_claim` with every turn: 1 when the case is a
  scout's and the turn is not the look. Once a case has had a reply no later turn on it is the look, so a reply that a
  restart or a limit cuts off after `init` (when nothing held or typed is left to tell) carries on as a general turn
  (the general tools and notes), and is never a look's summary: `_after_restart` and `_finish` close `looked`
  only a look. The one exception is a session gone at a `--resume`, which starts a look over as the look, as before (`_claim`'s
  `scout=`). An older store gains the column, 0. Typed words held while the daemon stops are the look's too (`_hold_words`), so a
  word typed during its `Popen` leaves it the look.
  A word typed while the look runs is the look's once the look's process takes it: written after its first `init`, or
  held for the restart when the daemon stops or is killed (`_typed_to`, see *The typed mark*). Before that, the look's
  end decides (`_finish`): a Stop drops it (*Stop*); a session gone at a `--resume` starts the look over with it; any
  other end starts a general typed turn with it. A word told while the look is `closing`, typed or a verdict's `tell`, is not told to it: it is
  held as it was told and, unless a Stop drops it first, starts a turn at the exit (`_finish`). If the look ended well
  with no Stop, the exit closes it first and that turn is a general one; a failed or stopped look stays open (*How it
  ends*), so a typed word starts a general turn and an untyped one (a verdict's `tell`) carries the look on. A look that couldn't start (a failed launch: `_abandon`, `ran` False) leaves a typed word that had
  joined it held typed, until the next word for the case (the person's message, or a verdict's `tell`) or a tap starts
  a general turn with it. `off_reason` checks only what every turn needs; a
  scout notes file that can't be read stops the scout alone, through `scout_off_reason` (`maybe_scout`, `scout_now`,
  `status.scout.why`), saying `[scout] notes`.
- *The first message* is `scout_message` on a new session, the session-gone restart's included, with any words after it; a
  resume sends the words alone.
- *How it ends.* `_finish` calls `close_scout` when a `proc.scout` turn ended well and no Stop came, whatever words wait: what
  follows isn't its turn, and it runs on a closed case, where `_scouts` is False, so words that wait, typed or not, start
  a general reply and `_claim` marks the row a reply. This comes before the runner's lock block, so no row says `idle`
  with a good look still open (`maybe_scout` would close it `failed`), and before any spawn, so a reply can't become the
  summary. No lock is held there, so the lock stays a leaf. `_after_restart`'s `closing`/`ok` branch does the same for an exit a
  restart lost, by the case's kind and `agent_reply`, since no process is left; words held with it start a reply at the tick the same way. A failed or stopped turn stays open until the next `at`, or with no `at` for 7 days idle, as an `ask` does.
  A scout whose first turn was a typed one ran as a general turn, so it isn't `looked`, and closes `failed` there too.
- *`status.scout`* is `scout_status`: `enabled` and `why` for the daily look (the agent off first, then no `at`), `at` (its
  time as `HH:MM`, `""` with none, so a client tells a look stopped by a fault from no look asked for without reading `why`),
  `running` (the case whose look is on, or null: by `look_on`, a reply, or a look a person stopped that is still exiting, is none), and `last_at` and `last_line` of the one that closed last: its closing text's first line,
  or how it closed (the digest's `Scout:` words, from the same function). A closed look's words are read up to its `closed`
  line, as `_closing_text` does, so a reply after it never moves them; a person's Dismiss is `dismissed: <reason>` however
  the last turn ended (`stop_turn` leaves an idle row as it was).

**Running Claude Code** (`agent.py`). `AgentRunner` runs the CLI by its absolute path, with stream-json both ways,
in `Config.agent_cwd` (made at the first spawn: by default an empty folder `agent` beside the database, because Claude Code
reads its working folder with no tap in any turn, and what is outside it goes to the mode (a tap in `default`); a typed turn
reaches other paths by their full names) and in its own process group. A case has at most one process. Every turn runs
in `[agent] turn_mode`, whatever started it: typed words, a look (also one on a finding), a `tell`, a pick-up, a
carry-on, the scout's own turn. What started it decides no mode. It decides whether the turn takes a slot, and whose it is
(*Whose turn it is*, below). `typed_mode`,
which set the mode of typed turns until 2026-12-13, is read as nothing. The mode, the settings, the system prompt and
`--tools` go on every spawn. `--tools` is the built-in tools a turn has, whatever its rules (it names no MCP tool): `AGENT_TOOLS`, a list of what is wanted, or `SCOUT_TOOLS` for a scout's own turn.
Every spawn also passes `DECLARED`, so a turn starts from what housekeepd hands it and the user's own `~/.claude` alone:
`--strict-mcp-config`, because `--tools` doesn't touch MCP tools (measured on the real CLI: with `--tools Bash,Read` alone
`init.tools` still held 160 of them; with both it is `Bash` and `Read`, and no MCP server), and the servers come from the
user's files, a plugin or the signed-in account, none of them chosen for these turns (general turns had made 10 MCP calls
in about 10,000 when every turn was given none; no `--mcp-config` goes with it, and a site gives a server back in the
script its `[agent] command` names); `--setting-sources user`, because all turns share one working
folder, and a CLAUDE.md, settings, a skill or a hook that a cloned repository brings there is no instruction of the user's (their own CLAUDE.md, settings and hooks stay; whether an AGENTS.md there follows the flag, the CLI reference doesn't say);
and `--system-prompt-snapshot off`, because Claude Code records a conversation's system prompt at its first request and
answers a `--resume` with that until it compacts, so a rule added to the notes would not reach a conversation already open.
Auto memory is no matter for a flag: it loads whatever `--setting-sources` says, from one folder for the working folder
all turns share, so `settings_for` sets `autoMemoryEnabled` false, under the site's own keys.
A built-in tool the CLI adds stays out until someone puts it there, so a turn can't
leave a cron or read routines. `SendMessage` and `ListAgents` are on `AGENT_TOOLS` by the user's explicit allow (2026-11-06: "I want to
explicitly allow this"; in `auto` the classifier reviews a message before it goes, and the session that gets it takes it
as information, not orders), and never on `SCOUT_TOOLS`.
- *Whose words* (`_user_line`, `_first_texts`; since 2026-12-24). Most of what housekeepd sends the user never typed, so
  every line says what it is, in the fields the Agent SDK reference documents for a message (`SDKUserMessage`).
  A line is either a person's (`origin: {"kind": "human"}`): what they typed, and what their tap says
  (Accept's words, a verdict on a tool, and `NO_WORDS` for a tap with no words of its own: Look into it, Ask Claude,
  `hk ask --look`); or housekeepd's (`isSynthetic: true`): the quoted case (`first_message`), the scout's brief,
  `NO_WORDS` where nobody asked (a pick-up), the notes after a restart or a limit and before words that may have been
  read, and what a Claude turn decided by a tap of its own. A new session, or a resume with a note, that also carries a
  person's words is two lines: housekeepd's first, with `shouldQuery: false`, which starts no turn and is merged into the
  next, then theirs. The two are one place in `unseen`, the words'. Claude gets the two as one message, with a line of
  Claude Code's over ours that it is no user
  input (`[MESSAGE FROM NON-USER SOURCE - NOT USER INPUT]`) and none where that ends: a turn took what the person had
  typed for part of ours and asked for a yes before it did it. So ours then ends with `agentrules.OURS_END`, and
  `agent-system.md` says that the mark covers our part alone. What others wrote can't end our part for us: it stands
  between DATA markers, and `OURS_END` comes after the last of them. One with no words of a person's is one line, which
  starts the turn. The notes only ever stand at the start of what a process is given, so `without_notes` tells them from
  the words; a turn's decision may wait among a person's words, so `turns_part` tells it by its form, a paragraph of one
  line, the turn's name and one of the two sentences housekeepd writes for one (an Accept, a tool taken back); a person's
  paragraph that only starts with the name is theirs, and nothing is stored for either. Not probed on the real CLI when
  built: that the merged line has no `init` or `result` of its own (one with `num_turns` 0 would be read as a
  `--resume`'s empty turn is).
  `client_composed` delivers
  a text as written, with no `@path` in it expanded and no leading `/` run as a command. By Claude Code's own text (read in
  its binary, not probed) it also leaves out what Claude Code adds at a turn's start, the lists of skills and tools, which
  then come with the first tool result: so on a turn that starts on a line of ours alone, such as a pick-up's, the scout's,
  or one that a Claude turn's Accept or withdrawal starts. It is on every line of housekeepd's, and on a person's only
  where their words hold one of the two (a pasted log line, `_ACTED_ON`): Claude Code's own description of the field calls
  such a message content the user did not type, which contradicts `origin` human beside it.
- *The lock* is a leaf: under it only memory and the store. Upcalls to the CaseBook, pipe writes and `Popen` come after
  its release, since `status` and `detail` read through it. A spawn marks the case `running` and registers the process
  under the lock first, so a message that arrives during `Popen` waits in that process's outbox. Each process has its
  own write lock, held across the first line, so nothing overtakes it. A line leaves the outbox only once written, and
  none is written before the process's first `init`, which flushes it (`_on_system`): until then Claude Code holds only
  the first message, so a Stop has no follow-up in its queue to cancel and names the words told meanwhile as never
  written. A process that ends with no `init` hands its whole outbox to its end (`_left`; the words' marks: *The typed mark*); a word told to one before its
  `init` doesn't cancel a close that waits (`_deliver`), since it starts no turn whose result would close again.
  Every user line carries a `uuid` of its own (`_stamp`), and the process keeps which uuid carried which words
  (`stamps`), so an interrupt's answer can name what Claude Code cancelled (*Stop*). Once a Stop has dropped a
  process's words, `_flush` writes none: a line after the interrupt would be a turn of its own.
- *Delivery* goes by whether a process exists, not by the row, which can outlive one: `running` or `waiting` goes to
  stdin; `closing` goes to `agent_held` in the store, with the mark it was typed with (it is not told to the process: *The
  typed mark*), and starts `--resume` at exit, so two processes never share a
  session. A `tell` on a `queued` or `limited` case is held too. A spawn that gets going takes what the case holds
  along (`agent_held` plus the new words): a typed reply on a `queued` case starts now, and a queued verdict's words
  go with it. A person's `look` on a `queued` case starts it now with what it holds; on a `limited` one it is a no-op.
  A case id may come as digit text: `ask`, `tell` and `look` all turn it into the row's id before anything looks at
  the process table.
- *The typed mark.* A word a person typed keeps that mark until a turn takes it or a Stop drops it, with two
  exceptions: a word a scout's look takes is the look's (`_typed_to`; *What differs*, above), and words that a process
  may have read after its first `init`, when it ends with neither a good result nor a limit, go back untyped, behind a
  caution (`_unproved`). A turn a typed word starts begins at once and takes no
  slot (`no_words`). `_Process.typed` says that one started the process or was written to it.
  A look carried on by a restart or a limit's retry starts as the look's own, untyped, so it
  takes a slot; a session gone at a `--resume` is the exception: the look it starts over keeps a person's mark.
- *Whose turn it is* stands in the row: `cases.agent_asked_at`, when a person's first word or tap reached the turn, NULL
  for a turn that is nobody's. `_reached` writes it once, at the moment they ask, at the three doors that words and taps
  come through: `look` (Look into it, Accept, a push's Ask Claude, a look started now), `_deliver` (typed words, an
  Approve or a Reject) and `answer` (to its prompt). So it holds whether the turn runs, closes, or waits for the limit or a
  slot. Nobody's are a pick-up, the daily look and what a Claude turn's decision starts, with two exceptions that count as a
  person's: a decision that takes along typed words which a start that failed left held (`_deliver`; the time is then the
  decision's), and the look that a turn starts with `hk scout`, since the route doesn't say who called. The first one
  counts, and it stays until the turn's end or a Stop (`OVER`): nothing is written where a turn is cut, so a restart, the
  limit and a daemon killed outright leave it as it was for what carries the turn on. Four rules read it. A person's turn pushes its end
  when that comes `TYPED_PUSH_S` or more after they asked (`_wants_result`: a quicker one they see where they asked, and
  one a push's button asked for always pushes). Its prompt pushes at night too, but not again when a restart has it asked
  once more (*A prompt's push*, in *Pushes and the digest*). Its failure is no outage (`_note_failure`). It says that it
  waits for the limit even when another case's push has named that reset (`_claim_push`). A row from before the column has
  NULL, so a turn that an upgrade cuts is nobody's, as it was then.
- *Slots.* `max_running` is not set by default, and then nothing waits for a slot (2026-11-07, the user: "No cap").
  When a config sets it, it counts live processes that neither a typed word nor a person's `look` started; that never
  changes for a process, so a typed reply to one doesn't free its slot. Typed words never wait and take no slot, and neither does a person's `look` (a tap
  on Look into it or Ask Claude: claimed at once, `no_words` false, typed only when a typed reply held for the case goes
  along), so prompts waiting on turns nobody typed can't starve the user. Only the starts nobody asked for at that
  moment take a slot: the daily look, a pick-up (`look(pickup=True)`), a carry-on (a restart's or a limit's), a tool's
  verdict, each unless a typed word goes along (then it starts at once). Such a start over the limit, or
  while anyone is queued, goes `queued` with `agent_held`, and so do untyped words held for a process's exit when no
  slot is free. `tick` starts the oldest by `held.at`. A queued case that closed meanwhile still starts: a turn on a closed
  case goes on.
- *Stop* (`stop_turn`, called under no lock). `queued` or `limited`: `idle`, `stopped`, what it held is dropped, and the
  line names it. The line names every word a Stop drops, live process or not (the user's pick 2026-11-14, "Name them"):
  `stopped: <why>; dropped what was waiting: <words>`, in the order told, then the row's own held words (a `closing`
  row's; a live row's copy reads as nothing, so nothing is named twice). A word written to Claude Code waits
  in its own queue, where forgetting it drops nothing: a plain interrupt ends the turn and the CLI then runs what was
  queued, even with stdin closed at once (probed on 2.1.325, 2026-11-14). So when this process's `init` listed
  `interrupt_cancel_queued_v1` (`CANCELS`: in the Agent SDK's docs, 2.1.219 on), the interrupt says `cancel_queued:
  true`; the CLI then drops what waits and answers `{"still_queued": [], "cancelled": [<uuids>]}`, and no queued turn runs (the user's
  pick 2026-11-14, "Cancel queued words"). Nothing but the first message is written before the first `init`
  (`_flush`), so before it nothing has listed the capability and the interrupt goes plain: it aborts the first
  message's turn before any model call (probed, 2.1.325), which is the stopped turn's, and the CLI ends with its
  stdin. Words told meanwhile wait in the outbox and are dropped unwritten. `_stop_process` sorts the process's words
  under its write lock, where no flush is half-way, so each is in one place: never written (the outbox, and a first
  message the Stop beat) or listed as `cancelled` is dropped and named. A listed word is found by its uuid in `stamps`,
  the words in the order written, not in `unseen`: from a CLI that says nothing of what it started, a turn's `result`
  clears that, and a word the turn did not fold in is still queued in the CLI then. A written word the answer doesn't list was taken by a turn that has ended or by the stopped one (a
  word the CLI folded into it, or the first message just started), so it isn't named. With no answer read (no cancel asked, as with
  an older CLI, or none within `CANCEL_WAIT_S`) and a follow-up line ever written, nothing says which of the sent words
  still wait, and any list would be a guess (three reviews each found a wrong one): the line names none of the sent words, and adds
  `Claude Code didn't confirm the cancel: what it was already sent may still run`. The condition is not narrowed by
  whether the interrupt could be written: stdin shut says nothing of what waits. `stop_turn` waits up to `CANCEL_WAIT_S`
  (1 s; 2.1.325 answered 6 of 6 probes within 9 ms, five during a running Bash tool and one during model output) for
  the answer, when the process's `init` listed the capability, the interrupt went out and a follow-up line was ever
  written to it. The first Stop, or one with no live process, with nothing waiting says `stopped: <why>` alone; a
  repeat Stop writes a line only for what was held since the first, so with nothing new it writes none. The sentence's
  known limitation is in `docs/limitations.md` (decided on the user's behalf, 2026-11-15). The words are the
  person's and the agent's own: `agentrules.without_notes` takes housekeepd's own notes off the start of each
  (the carry-on's, the restart's, the caution's `_unproved` adds), as `_finish` keeps the carry-on out of what it
  holds, so a Stop during a carry-on's start-up or a retry's names the words behind the note, or none (round 1 of a
  review).
  A live process: `stop_at` is set and the state goes `closing` in the same lock block that drops the
  held words, so a message landing meanwhile is held for the resume, not sent and then voided; `stop_at` makes the
  interrupt's error `result` no failure; prompts are voided through the one path that also forgets their raw input and
  their tool, so a `control_cancel_request` and a cut `tool_result` add no line; unwritten words are dropped;
  `interrupt` goes in, and stdin closes when the interrupt's `result` comes, or at once when no turn is running
  (SIGTERM is the backstop). Only the answer to that interrupt is read of the `control_response`s; of the
  `command_lifecycle` frames uuid-stamped lines bring, only the states the held words' rules name are read (*Restart*). `tick` sends SIGTERM to the group 10 s after `stop_at`, SIGKILL 5 s after that. A stop
  beats a missing session and a limit, also one that lands while the exit's lines are being written (`_finish` looks
  again under its last lock). A message after a Stop is new intent: it is held, and starts `--resume` at exit. A Stop
  during the `Popen` sends no first message. No process is stopped for its age (the 6-hour stop went on 2026-11-07:
  the longest real turn took 1.75 h and none hung; Claude Code bounds its own tool calls, a person can Stop any turn,
  and the scout's, which nobody watches, is replaced by the next day's).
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
  goes through the slots. A typed reply starts at once and takes a held `tell` along. `limit_reached`
  holds until the reset, or an hour from the event when there is none; a retry's `allowed` event lifts it earlier.
  `limit_words` builds the sentence for `view` and `status_part`: `carries on at T` when the reset is the next try,
  `tries again at T, carries on by R` when a retry comes first, `tries again at T` when there is no reset to name. A
  limit whose time has passed shows as none, and a `limited` case always says so, whatever a later event said, naming
  its try and never calling it a reset. Any other status but `allowed` reads `near the limit; the 5-hour window resets at
  T` (`the weekly window` for a `seven_day` kind, `it` for a kind we don't know), or `near the limit` alone with no reset
  ahead: on bought credits the window named is the one used up, so the words don't say which of the two runs low. The status names the earliest next try of the `limited` cases, so it reads as
  theirs do. A time is `HH:MM`, with the weekday from a day ahead.
- *Restart.* `start(stop)` runs after the sockets listen and before anything is served, so it runs alone, and a
  continued turn's `hk` waits in the backlog for a moment. While the stop event is set, or after `close()`, the runner
  spawns nothing, and a process's end leaves the row for the next start. What the next start reads is still written, by
  the process's events, its end and a call during the stop: the words (the next sentences, with the frames that say
  which of them a process took); the process's end saying its last turn had ended well (below); and the line of a tool
  the stop cut, from its `tool_result`. A call from outside that lands in a stop (an `ask`, a Stop) writes its own lines
  as at any time, and an `ask`'s words are held for the next start. Every exit asks whether the daemon is stopping
  first, before the held words: the unit's SIGTERM can reach the child just before the daemon sees it, so a process that
  didn't end by itself (no `result`, or a code other than the 0 or 1 of stdin's end) first waits up to `STOP_WAIT_S` for
  the event. The words are still written: a message during a stop goes to `agent_held`, and so does what a dead
  process's outbox holds, and what it was given that it may not have taken (`proc.unseen`, each with its mark, which a
  word told to a scout's look never has). Once the process has said it started one of its lines (a
  `command_lifecycle` frame, state `started`, for a uuid in `stamps`: probed on 2.1.326, 2026-11-16; undocumented as far
  as we found), only the lines it started leave `unseen`, at the first `init` or `result` after their `started`: the
  `init` of the turn a line begins, or the `result` of the turn it was folded into at a tool result. So a word queued at
  a `result` stays (the CLI starts it next, as a turn of its own), and a background task's own `init` takes none unless
  one of our started lines is still waiting for its own `init` or its turn's `result` (no run showed that). Until it
  says it started one, the reader keeps a guess, the oldest at each `init` and all at a `result`, except where
  the stream shows that no line of ours began. A `result` that ran no model turn (`num_turns` 0) takes none. Nor does an
  `init` once the process has said `queued` for one of our lines (it has that line waiting): such a CLI says a line's
  `started` before the `init` of the turn the line begins (the started-frame probe, 33 of 33 runs, and the
  stop-and-resume probe's 25 below), so an `init` before any `started` begins a turn of the CLI's own, as the
  empty turn a `--resume` can begin with (below) does. A process that sends no frame for our lines keeps that
  guess at each `init`: the oldest leaves at every one, so a `--resume`'s empty turn (below) takes the note's entry
  at its `init`, and the words told at start-up leave one per `init`, the oldest at the note's own; a `result`
  that ran no model turn takes none from it either. From one that said `queued` and never `started`, each turn's
  `result` takes the words, so a typed word runs once. No capability decides which rule: the first line's `queued`
  comes before the process's first `init`, which is where `msg_lifecycle_v1` is listed, its `started` before the
  `init` of the turn it begins (25 to 275 ms before it; 8 to 35 ms where a `--resume`'s empty turn came first),
  and the listing doesn't promise a frame for every line (none was seen missing for a fresh uuid; a reused one
  got a lone `completed` and no turn; a line it took with no `started`, in a process that has said `started`
  for another line of ours, is not taken out by an `init` or a `result`, and goes again at the process's end
  or the next restart: a repeat, never a loss). The first message has its place too, even with no words, so its `init`
  takes that and not the next word; the spawn that replaces a `--resume` with no session carries every word the old
  process was given in its one first line, so they are one entry. They are held because the
  stop may have killed the CLI before it took them, and `started` says it took a line, not that it saved it: a line that
  begins its own turn reaches the transcript 95 to 384 ms later (32 lines, in the runs with no kill or signal; 15, 17
  and 60 ms in the three runs where a SIGTERM came at the line's `started` or `init`), one folded into a turn under way
  80 to 95 ms later (9 of 10 lines; the tenth, 7 ms, had a SIGTERM at its `started`, and one of the nine had stdin
  closed at its `started`; a line that began its own turn with stdin closed at its `started` took 100 ms), and a process
  killed outright in that window loses it (docs/limitations.md). A graceful stop (SIGTERM to the group, as systemd sends
  it) saved every line it reached at or after its `started` (4 runs, 2026-11-17), but a new session's first line before
  its `init` (1 run), which is still held then; a line still queued is never saved, and goes again with the held words.
  The same holds when a process dies on its own after a good or limited result and before its next `init`: words written
  in between are held again, as a result older than they are proves nothing of them. The next start sends them again: a
  repeat is better than a loss. A daemon killed outright (SIGKILL or an OOM kill) runs no exit, so the row has them
  already: the same `_hold_words` writes what a stop would hold when a process is launched (the words that start it,
  before its first line is written), each time a word is told to a `running` or `waiting` process (one store write per
  message, before it is written to stdin) and each time an `init` or a `result` takes some of it. Such a row's
  `agent_held` is only that copy, never words of its own (a message during a stop waits unwritten in the outbox), so the
  process's end reads it as nothing held, and the close and a Stop take it away: a `closing` row holds only words for
  after the close. A tool the stop cut gets its `claude-tool` line if its `tool_result` arrives, unless the store is
  closed by then. An Allow or Deny during a stop is a `PromptGone`: the prompt is voided, with its line, at the next
  start. A spawn the stop catches, before or just after its `Popen`, never ran, so it goes `queued` with its words. At
  the next start every open prompt row is void, whatever its case's state: only the old daemon's memory could have
  answered it, and a stale row keeps the next turn's stdin from closing. Each `running`, `waiting` or `closing` case
  then goes one of three ways. If `agent_continued` is 0, it is set to 1 before the spawn, and a `--resume` goes
  through `_admit` with `restart_message(held)`: through the slots, unless a typed word is among the words it carries
  (their marks: *The typed mark*), which take no slot. If it is 1, the case goes `idle`/`failed` with a line and a push, and any
  held words stay for the next message; but a `waiting` case, cut while it waited for an answer and not at its work, is
  carried on whatever the count, which starts again at 0, so its question comes back after every restart (each costs
  one more `--resume` and, outside the night, one more push while nobody answers). A `closing` case whose `agent_last` is already `stopped` or `ok` is a turn that was over: a Stop that
  the exit never got to write (`stop_turn` writes that word early for this), or a good `result`, which the
  process's end writes at a daemon's stop. It is never continued and never told it was cut off, and it goes `idle`, or
  `queued` when words came after it; this comes before the no-command check, so a Stop is never reported as a failure.
  Nothing writes `ok` while the process lives, `tick`'s close included: a live CLI can start another turn by itself (a
  word queued at the result, a background task's own turn), and a row that called its turn over would drop that turn at
  a restart. The reader keeps its last word on the turn in memory (`proc.over`): set at each `result` the reader handles
  that ran a model turn (true only for a good one that left no background task running and saw none end since the turn's
  `init`), and cleared at every `init`, ahead of the stop check where the `init`'s words are taken, so an `init` read
  during the stop counts. A turn in which a background task ended doesn't have the last word either: the end comes
  mid-turn (a `background_tasks_changed` list without the task, the frame that empties `proc.tasks`; a foreground call's
  task, whose `task_notification` comes too, never entered that list in the probes), and unless a tool result of the
  turn takes it in (a Bash call's, the only fold logged), Claude Code tells the model in a turn of its own 8 to 21 ms
  after the turn's `result` (20 runs of the task-end probe, 2.1.330). A SIGTERM in the first ~1 ms of that gap ended
  Claude Code with no `init`, and the task's turn never ran, not at a `--resume` either: that resume tells Claude the
  task "didn't finish before the previous session ended" (the CLI's own `stopped` notice, ahead of the restart note a
  carry-on sends), and the task's completion is never delivered (the session's launching call names the task's output
  file). So the reader notes the end (`task_ended`, cleared at the next `init`, whichever turn that begins: it is one
  turn's worth, not a count), and such a turn's `result` doesn't set `over`. At a daemon's stop the process's end, which
  has read the pipe to its end, writes `closing`/`ok` after the held words when `over` is set and no Stop came
  (`stop_at`, read under the runner's lock: `stop_turn` sets it where it writes `stopped`, and so does `_open_prompt`,
  for a prompt that comes after the input closed, with no `stopped`). A `result` read during the stop doesn't count: the
  text of its turn read during the stop never reached the case (only a tool the stop cut gets its line), so that turn is
  carried on: the carry-on sends the restart note, and the case gets Claude's reply to it. A daemon killed outright
  (SIGKILL, an OOM kill, a power loss) runs no end: one killed between a good `result` and its process's exit (about 1.3
  to 2.7 s: the 1 s grace, which `tick` acts on once a second, so the close comes 1 to 2 s after the `result`, then 0.26
  to 0.72 s to the exit after stdin's end in 47 runs of the event-order probe; up to `STOP_TERM_S` + `STOP_KILL_S` for
  a CLI a hook holds open) leaves a row that says nothing of the turn, and the next start carries the finished turn on
  once: a "restarted" line and one more `--resume` turn, never a lost one. An end whose write fails does the same, and
  so does a good `result` that left a background task running, when the task then ends with no turn of its own (no probe
  showed that: Claude Code started one in both runs of each of the five event-order probe shapes that ended a task:
  p11, p24, p30, p31, p34): `over` stays unset, so a daemon's stop before the process's exit leaves a row that says
  nothing of the turn. So does a turn in which a task ended during a foreground call: Claude Code folds that end
  into the turn at the call's result and starts no turn of its own for it (both runs of p01 of the task-end probe),
  but its end came mid-turn all the same. The logs do tell such an end from one with a turn still to come (an
  end read before the turn's last tool result was folded in, 2 of 2; one read after that tool result got a turn
  of its own in every run that let such a turn begin, 31: 20 of the task-end probe, with the end mid-turn, and
  11 with the end between turns (p08 39 of the task-end probe and 10 of the event-order probe's); in the other 8
  of the task-end probe, p05 and p07's termd_0 and termd_1, a SIGTERM ended Claude Code first), but the fold was
  logged only at a Bash call's result, and a wrong guess there loses a turn, where the rule as written repeats
  one, so the reader doesn't try. `agent_continued` counts for the turn under way alone. A good `result` the
  reader handles (not one read during a daemon's stop) resets it, and so do typed words and every other end of the turn outside a daemon's stop (a failure, a Stop, the limit, a second
  restart's own stop), so a later turn that a restart cuts, a tap's or the limit's retry, is never called cut twice. An
  error `result` doesn't reset it, so a failed `--resume` that starts a new session keeps its count: that is still the turn
  the restart cut. A `result` that ran no model turn (`num_turns` 0) does neither: every good one in the probes'
  logs (27: the stop-and-resume probe's 25 and two of the task-end probe's) was the empty turn Claude Code runs
  for the `stopped` notice below, which answers no word of ours, so the reader sets no `over` and resets no
  `agent_continued` at it, and until the process has said `started` for a line of ours takes no word at it (after
  that, any result takes the lines it started). When Claude Code dies by itself right after it, outside a daemon's
  stop, the process's end still reads it as a good end, and the held words then start as a turn of their own (a
  result without the key counts as a turn; the six error results with 0 were failed `--resume`s, which change
  nothing either way). Every `--resume` after a stop that left a background task with no end in its transcript
  begins with such a turn: the CLI's `stopped` notice for the task, the restart note's `queued`, an `init` and
  that empty good result, then the note's own `started` 0 to 3 ms after that result and its `init` 9 to 38 ms
  after it (the stop-and-resume probe, 25 of 25); no result of a turn that ran had 0 (185 such results in the
  event-order, task-end and stop-and-resume probes' logs, besides the 33 with 0 above). Read as a turn's end, it
  would reset the count before the note's own turn ran, so a second restart in that turn would carry on again,
  and a second restart just before the note's `init` would read the turn as over and drop the note's turn with no
  word. As it is, both are a second restart before the carried-on turn finished: the case stays stopped, with the line
  and the push, unless words sent to the case since the carry-on began reset the count. From a process that says
  `queued` for our lines, as the one probed does, the empty turn takes none of the words either, those the note carries
  or a word told while the CLI started up (written at that `init` and queued behind the note): by the reader's rules
  above, the note's own `init` takes the note's line, and a cut before Claude Code starts a word holds it for the next
  start or message. A process that sends no frame keeps its guess at each `init`: the empty turn's `init` takes the
  note's entry, so a cut after it holds none of the note's words, and the words told at start-up, written at that
  `init`, leave one per `init` from the note's own on, so a cut holds only those still waiting; what was taken goes
  with neither the next carry-on nor the next message. No such process is logged: the empty turn was seen only on
  2.1.330 (the task-end and stop-and-resume probes), which sends the frames. Several orders above cost something only
  when a daemon's stop lands within a few milliseconds after one frame (a SIGTERM in the first ~1 ms after a result
  that a task's own turn follows is one): only a deploy or a restart landing in that window brings one, and each costs
  what the text above says for it. A `queued` case starts its own text from `tick`, and a `limited` one keeps its
  `agent_resume_at`. With no usable `command`, `running`, `waiting`, `closing` and `queued` cases go `idle`/`failed`
  with a line saying why, and keep their words; a turn that was cut off also pushes. A `limited` one finds out at its
  next try.
- *A spawn that can't start* (`Popen` fails, or no thread for the reader) is a failure line, `idle`/`failed`, and the
  words it was given and never answered (its own, and what reached its outbox, each with whether someone typed it) wait
  in `agent_held` for the next message; nothing retries. A new session that never began isn't kept. The same ending
  serves a process whose end raised, with its prompts voided. The line comes first, with the process still in the
  table so a message meanwhile reaches its outbox; then one lock block takes the process out, reads the words and
  writes the row. A store write is made before the process is registered. If the store fails, the table is still
  freed, so the next message starts a process; the row may read `running` until then.
- *The reader* reads each line whole, however long: every line is a message, and none was near the old 8 MiB cap. A line that
  isn't JSON or isn't an object is skipped, and events are read by `.get`; an error in a handler, or in a store write
  for one line, is logged and the next line is read. `close()` also ends a process whose spawn was in flight, and its
  reader never starts. An event with `parent_tool_use_id` is a subagent's: not
  stored and not in `live`. `live` is the text block being written and the last tool with no result, scrubbed when
  `view` builds it. While a prompt waits for one of the main turn's tools, no tool is shown as running: the turn is
  blocked on the answer. A tool's `started`, from which the page counts its age, is when it began to run: its
  `tool_use` block, or the end of the prompt that held it (the answer, or Claude Code withdrawing it). A `task_started`
  doesn't move it, as Claude Code sends a foreground Bash call's 3 s into its run (the event-order probe, 2026-11-21);
  it only records the task's description, where a subagent's prompt finds its name. A tool with no result by the turn's
  end gets its line, with `(no output: the turn ended)`.
- *A turn's end.* A `result` with no background task and no open prompt starts a 1 s grace, timed by the clock and acted
  on by `tick`. A `system/init`, an `assistant` event or a message written in it cancels the close; this covers a message
  crossing `result`, which the CLI starts on at once. When the background list empties after a `result`, the grace starts
  again, and the task's own turn cancels it. Otherwise the state is `closing` and stdin closes, after a last flush.
  A CLI that is still there `STOP_TERM_S` (10 s) after that gets SIGTERM, and `STOP_KILL_S` (5 s) later SIGKILL (a hook
  or a plugin's server can hold it); a line says so. That is no Stop: the good result stands, and held words start
  `--resume` at the exit. A turn that crosses the close starts the wait again at its own `result`.
- *After the exit*, in order: a session the CLI can't find starts a new one, unless the process was stopped (the phrase
  counts only on a `--resume` before any init, where nothing but the CLI can have written it), carrying every word that
  process was given and anything held; then held words and undelivered lines start `--resume`, typed if any were
  typed, through the slots if not; then a stop is `idle`/`stopped`, and a good last result `idle`/`ok`; then a turn the
  limit refused is `limited`; then a failure line (the result's words, else stderr's last line, else how it ended) and
  `idle`/`failed`; the failure line comes even when words are waiting. Words written to the process and not proved taken
  (`_left` lists them) start a turn of their own after a turn that closed. On a failed end they go with whatever does
  start, or wait in `agent_held` for the next message: nothing retries for them, and a word the CLI did read can be sent
  again. After an `init` such a word may have been read, so it is held as one untyped message that says so and asks
  Claude to check what was done first (`agentrules.unproved_message`, `_unproved`): a look or a `tell` that carries it
  stays untyped, a person's next word is typed as ever (a typed word held with a look's carry makes that turn typed, and
  so a general turn, never the look), and a line on the case says the words are kept, naming the note
  when one goes with them. A process that never reached `init` saved nothing (a line killed between its `started` and
  the first `init` is not on disk), so its words stay bare and keep their mark, and so does a word that a process which
  says what it started never started (`_started`): only the words it started go behind the caution. A limit retry's
  carry-on note is not a word: a failed end holds what was told with it and never the note, and a daemon stop keeps it,
  since the next start is the retry. A Stop drops them. A limit's end is the exception for what was written to the
  process: the refusal is the CLI's own answer (not probed: no run reached a refusal), so the session its retry resumes
  has the words it took, and only what never reached the process (its outbox) or what it says it never started goes with
  whatever does start, which starts at once and finds out. When the limit closed a turn (a `result` after an `init`), a
  line the process started after that `result` and before any `init` goes the same way, bare: the session may not have
  it, and a repeat beats a loss. A word the process had started and lost there, killed outright before it saved it, is a
  known limitation (docs/limitations.md, "A reply can be lost if Claude Code is killed outright the moment it starts on
  it", whose last part covers a CLI that says nothing of what it started). A new `init` forgets the last result, so a
  crash in a later turn isn't taken for the earlier good one, and a failed result it forgets gets its failure line first
  (not one a stop caused). A background task flagged `ambient` (a watcher the CLI starts itself) never keeps stdin open.
- *A prompt.* A `can_use_tool` is a row in `agent_prompts` with the redacted command, plan or input (`shown`, and
  `differs` when that isn't what would run), a one-time code, and the case `waiting` until none is open. The raw input is
  in the runner's memory only, for what an Allow sends back as `updatedInput` and the refusal's own check. No client
  gets it:
  every view's `differs` is the row's answer or the door's (`scrub.redact` of `shown` with today's secrets, so a key
  added later counts), and `answer(allow=True)` on a command or a plan that differs is refused at the source with
  `AllowRefused(ALLOW_WHY)`, a 400 `allow_refused`, from the page, an old cached page, the API, a typed `hk prompt N allow` and a copied push
  button alike: whoever allows it read only the redacted text (docs/lessons.md, 2026-11-05). Deny always works. An Allow
  on a question needs an answer to each one, or it is refused with the words that say what is missing
  and the prompt stays open. An answer is labels from the question's options (exactly one for a single choice, at
  least one for a multiple choice) or free text, as the tool's own "Other" takes: `answers` is `{question: "label"}`,
  `{question: ["label", …]}` or `{question: {"text": "…"}}`, with a text that isn't empty after trimming, and the CLI
  gets `{question: "label, label"}` or `{question: "the text"}` as typed. Rule suggestions are ignored, so an Allow
  covers that one call. One `UPDATE … WHERE state='open'` decides who answered; everyone after gets
  `PromptGone`. Questions are redacted one string at a time, and an answer is checked against the options in their
  raw or their redacted words (the row's, which clients send back), and sent in the raw ones. `say`, the lead-in every
  client shows, is built here. A subagent's prompt names the `description` of the task its `agent_id` is.
- *Outside text: stored, served, drawn.* One table for every outside text; the paragraphs after it give the reasons.
  Served is after the door's redaction, which every answer gets. `blocks.BIDI` is the bidi controls, the line and
  paragraph separators and the tag characters; "written out" is `blocks.bidi_escaped`, which writes each as Python's
  `unicode_escape` does (a backslash, `u` and four hex digits, or `U` and eight for a tag character, lower-case). The
  README, the door paragraph (Secrets) and the lessons point here.

  | Outside text | Stored | Served (the API, `--json`) | Drawn |
  |---|---|---|---|
  | A prompt's tool name, subagent label, reason line (`why`) and description | written out, after the redaction (the name and the description as one line) | as stored (the reason behind the server's lead-in) | as served (a subagent label: the page only) |
  | A plan's words (`shown`) | as it came, redacted | written out | as served |
  | A question prompt's `shown` (its input as JSON) | as it came, redacted | written out | not drawn: each client draws each question's own `shown` (the question-words row) |
  | A tool prompt's words (`shown`: a command, or the tool's input as lines) | as it came, redacted | every character outside printable ASCII and the newline, accents included, and a space at a line's end, as an escape (`visible`), and `mark` says so | as served |
  | A question's words and an option's label | as it came, redacted | as stored, with `shown` beside each, written out | `shown`; an answer sends the words as stored |
  | A question's `header` and an option's `description` | as it came, redacted | written out | as served (the header: the page only) |
  | The prompt's case title | the case's title, as it came | redacted, written out, one line | as served |
  | The `asked` line on the case | after the redaction: a command or a tool's value through `visible`, the rest (a question's words, the answers, a typed deny reason, the tool's name in it) written out | as stored | as served |
  | A case title, or a hog's job, quoted into the notes (Noise, Should have pushed) | one line, no colour spans, no double quotes, each `blocks.BIDI` character a space; a long one cut as the door shows it | as stored: the notes are stored as the door shows them | as served (it holds none) |
  | Everything else: a case's title and why, a finding's text, Claude's words, a tool's output and name, a suggestion, a session's name, a refusal's words, the host notes | as it came (the host notes as the door shows them) | as it came, `--json` and a piped `hk run` or `hk read` (with or without `--raw`) too | each client writes `blocks.BIDI` out where it draws it; an edit box, a button's data and a link's target keep the text |

- *A prompt's other outside text, drawn alike.* Besides the reason line and the description (below), every text of a
  prompt that came from outside has its bidi controls, line and paragraph separators and tag characters
  (`blocks.BIDI`) written out as escapes such as `\u202e` (`bidi_escaped`) once, on the server, so each client that
  draws one (the page, its markdown, the push, `hk` and the TUI; a subagent's label only the page) draws the same
  words and none reads one reversed or hidden: the tool's name and a subagent's label where the row is stored (the
  name is made one line after its escapes are written, so a newline in it is a space and a separator an escape, as in
  the description); a plan's and a question's `shown`, and the prompt's case `title`, where every view is built
  (`_prompts`), since a plan's `shown` in the row is what an Allow is checked against; and a question's or a
  plan's first line on a push, after its redaction and before its cut (a plan's lines end at `\n`, `\r\n` and `\r`
  alone, as the page's renderer ends them, so a separator in its first line is written out, not a line end). A
  question is answered by its words, so they can't carry the escape: each question and option in a view keeps
  `question` and `label` as the row has them (what an answer names, matched as before) and carries beside them `shown`,
  the escaped form every client draws (`_questions_view`); a `header` and an option's `description`, which no answer
  names, come escaped in place. The `asked` line on the case quotes a question's words, the answers and a typed deny
  reason in that form too, and the tool's name in it is escaped where it is stored. Escapes come after the
  redaction, never before.
- *Outside text everywhere else, drawn alike.* Every other outside text (a case's title and why, a finding's text,
  Claude's words, a tool's output and name, a suggestion, a session's name, a refusal's words) is served as stored, and
  each client writes `blocks.BIDI` out as escapes where it draws it, with one function per language from that one list:
  `blocks.bidi_escaped`, and on the page `md.js` `bidiEscaped`, from a class equal to `blocks.BIDI`, held to it by a
  test over every code point but the surrogates (`tests/test_hk_web_page.py`: every member, the neighbours of each
  range, and one text of all the rest). The server can't do it for every text: the markdown stream is parsed by each
  client (a separator is a space to the status rule, and an action fence's JSON is read by the page), and a text that is
  matched, parsed or sent back (a finding's key, the notes, an answer) must stay as stored; so the API, `--json` and a
  piped `hk run` or `hk read` (with or without `--raw`) keep the characters. The page writes them out in `el()`'s string
  children and its `title` (a tooltip; a `placeholder` is drawn too, and holds the page's own words today; an
  `aria-label` is spoken, not drawn, and keeps the text; no other attribute: `data-*`, `value` and `href` are data), in
  `setText()` and `ask()`, through which app.js makes every other text write and every confirm, and on the tab's title
  through `bidiEscaped` (a test reads app.js for a write to `textContent`, `innerText`, `outerText` or `nodeValue`
  outside `setText()`, a `confirm(` outside `ask()`, a `document.title` write without `bidiEscaped`, and a
  `createTextNode`; it does not read `innerHTML`, which takes only the renderers' output), and in `md.js` `esc()` and
  `inlineText()` (a paragraph's, a cell's and a link label's text: the emphasis and the colour spans read the text as it
  came, and the escape is written last, as an escape's last hex digit would otherwise move where an emphasis can open or
  close); a button's `data-action`, a chart's `data-spec` and a link's or an image's target get the markup escape alone,
  and an edit box (`.value`: the notes, typed words) holds the text as stored, since a save writes it back.
  `term.safe()` and `defuse()` write them out first, then make every other control character U+FFFD (`defuse()` keeps
  `\n` and `\t`); `hk` and the TUI end a multi-line part's lines, and the server a proposed tool's diff's, at `\n`,
  `\r\n` and `\r` only (`blocks.lines`, named `term.lines` in the terminal code), so a separator shows on its line.
  Where the server or the TUI takes a line or a few out of a longer text (a case's title or why, a settled note's why, a
  run's reason, a failure's last line, a verdict's lines), the cut still ends at any line break `str.splitlines()`
  knows: only where the part ends moves, and its characters are written out where it is drawn. A one-line form makes a
  control character or a separator a space first and each run of spaces one, then writes out the rest: a push's title
  and button labels, the summary's and the digest's lines, and the fix confirm on the page (`confirmText`) and in the
  TUI (`confirm_words`). The push sender writes them out after the redaction (`Notifier._attempt`, `shown_body`). A case
  title quoted into the notes (`taught_words`: the line a Noise or Should have pushed tap writes into the notes and the
  timeline) is not written out: each `blocks.BIDI` character becomes a space, as a control character does (`one_line`), the
  line is made one line and its colour spans are stripped in one pass, and the notes are then redacted as they are stored.
  Written out as an escape there, the last hex digit of the escape could join a token that its pattern then misses.
- *Why a prompt asks.* The request's own reason fields become one line, `why`, once, where the request is read
  (`prompt_why`, in `_open_prompt`): `decision_reason` as Claude Code forwards it (its own sentence, or a PreToolUse
  hook's words when the hook asked); then `decision_reason_type` ("source: classifier", "source: rule", "source:
  mode", ...) and `decision_reason_code` ("code: ...", a code from Claude Code's own set, such as
  `classifier_transcript_too_long`; new values are additive); then `hook_asked` ("a hook asked: ...", what a PreToolUse
  hook that asked says, when a hook and a rule or a check both asked); and last `blocked_path` ("the path that
  triggered it: ..."). The path is outside text, so it is written as a JSON string (`json.dumps`: its quotes and
  backslashes escaped, a control character as `\u001b`): one that holds "; source: classifier" can't read as a clause
  of ours. The prompt's own input holds the path too (the case page and `hk ask --case N` show that input
  whole, Needs you and `hk status` cut it; on a push only a Bash command with buttons carries it), so a cut, which takes
  from the end, takes it first. Each counts only as a non-blank text; any other type is ignored. A prompt on a rule (a
  site's: the core has none) carries type `rule` and no text (the 2026-11-04 probe's ask-rule requests), so it shows
  `source: rule` and nothing of ours. Terminal codes are not taken out of any of them: with the line made one line a raw ESC is a space, so a reason that carries `\x1b[1m`
  around a path shows `[1m/home [22m`, which is what Claude Code or the hook wrote and the same in every client, and a
  code written out as text (`\x1b[2J` as six characters, `^[(feat|fix)/`) shows as sent. `title` is left out: it is the
  prompt's sentence ("Claude wants to read foo.txt"), what is asked and not why. The line is outside text: it is
  redacted (`_seen`) before its cut to `PROMPT_WHY_MAX` characters at a word (the stored line; the shown one adds its
  lead-in), made one line (a control character in any other field becomes a space), its bidi
  controls, line and paragraph separators and tag characters (`blocks.BIDI`, which `term.safe` writes out the same
  way) written out as escapes such as `\u202e`, as `visible` writes a command's, and only ever shown; nothing reads it
  for meaning but the push's check that its body shows whole (below), which reads it as text. The text read is cut to
  at most `4 * PROMPT_WHY_MAX` bytes before the redaction (`scrub.cut`: never mid-character, and a cut one as the door
  shows it; a character is at most 4 bytes, so they hold the `PROMPT_WHY_MAX` characters the cut can
  keep), and a redaction changes a text's length either way (a secret longer than `[redacted]`, 10 characters, shortens
  it; a known value of 6 to 9 characters lengthens it): a reason longer than the bytes read, with secrets early in it
  that shrink the rest below `PROMPT_WHY_MAX` characters, shows a shorter line, its end gone, with no ellipsis (rare).
  The description gets the same escape where it is stored, and is made one line after its escapes are written (as the
  tool's name is), so no line of it can read as the line that says why Claude Code asked; the page, the push and the
  terminal show the same words (a push cuts them at 200 characters), each behind the lead `Claude's description: `
  (`blocks.DESCRIPTION_LEAD`: the server's push and `hk` use it, the page's `app.js` keeps its own copy of the words,
  which a test holds to it). Not `visible` on the whole line, which would escape every accent and dash in Claude
  Code's own sentences, and not inside `_seen`,
  whose result is what an Allow compares. The row keeps the why in `agent_prompts.why`: `''` when
  Claude Code gave nothing. Every view's `why` is `why_line`'s, built here and nowhere else: "Why Claude Code asked: "
  and the row's line, or "Claude Code gave no reason" for a tool's call with none, so the absence shows; a question or a
  plan, which asks the person by its nature, has `""` there unless Claude Code gave a reason. The
  page shows it under the description (the case page and Needs you); `hk prompts`, `hk ask` and `hk status` print it
  under the description; the dashboard, which has no description, has it under the case's own line; `hk tui` has it in
  a case's view and on its dashboard, not in a Needs-you list row, which points at the opened prompt; a push ends with
  it, redacted with today's secrets before its cut to `PUSH_WHY_MAX`; the check that decides a push's Allow and Deny
  buttons reads its whole body, this line too, so a colour span in a reason takes them away. `decision_reason`,
  `decision_reason_type` and `blocked_path` were on the prompt requests of 2.1.318 in our probes (2026-11-04); `title`
  is in Claude Code's SDK docs, and `decision_reason_code` and `hook_asked` are only in 2.1.346's own text, so a real
  request settles whether they arrive: until one does, a tool's prompt may say "Claude Code gave no reason" for every call. The journal says
  which fields do arrive: for each `can_use_tool` request and each `permission_denials` entry, one line with its
  top-level keys (`key_names`: each as `name:type`, the type `str`, `num`, `bool`, `null`, `list` or `obj`, never a
  value; sorted, each name cut at `KEY_NAME_MAX` characters with any character outside `[A-Za-z0-9_]` shown as `?`, at
  most `KEYS_MAX` of them), so the field list and each field's type come from real requests and not from Claude Code's
  text: a `hook_asked` that arrives as `bool` is skipped by the reason line (a tool's prompt with nothing else says
  "Claude Code gave no reason") and shows in the key line as `hook_asked:bool`. A line that cannot be written (a full
  or closed stderr) is dropped: no request or turn waits on one. The flag Claude Code sends for a call that auto
  mode's safety check did not run on (`auto_mode_unchecked`) is not read: it sends it only to a host that
  declared it at initialize, housekeepd declares nothing, and declaring it would turn calls auto mode could not check
  into prompts for the person (more asking, not less). A refusal is no prompt: its one line says who refused the call
  as Claude Code says it, its type or else, for an entry, its call's result's own words, and claims no kind when neither
  does (*Blocks*).
- *How a prompt ends.* An answer; a `control_cancel_request`, which voids it with no answer sent; the process's end or a
  Stop, which void it (a Dismiss stops the turn too, and a Resolve that closes the case by the person's word; one whose
  check settles it, or leaves the case open, lets the turn go on); a restart, which voids it, and the turn it carries on
  asks again (*Restart*, above); or, on a scout, the next day's look, which denies it with `TAKEN_OVER`. Nothing denies a prompt by
  time: on a note, a Look into it or a typed ask it waits for the user, a day or a week. An answer after an hour costs a
  cold re-read of the conversation, since Claude's prompt cache keeps it an hour: a cost, never a reason to deny. Each
  writes one `asked` line. A `result` while one is open
  keeps stdin open, and the grace starts when it ends (a subagent's prompt is the case: the main turn's tools are
  never waiting across a `result`). Stdin closed, a prompt can't be answered: a line, and the process
  is stopped (SIGTERM after 10 s, SIGKILL 5 s later), `agent_last` `stopped`, unless words are held, which still start
  `--resume`: nobody asked for this stop, and only a user's Stop drops them. Another `control_request` subtype gets an
  error answer and an `agent` line, so the turn goes on.
- *Blocks.* What Claude Code refuses by itself (a deny rule, the classifier, a PreToolUse hook, the permission mode)
  never reaches the host as a prompt. Each refused call gets one `agent` line per `tool_use_id`. The tool has no
  `claude-tool` line when an event named the call, or when its result was kept back for the entry that names it (below).
  The label is who refused the call, as Claude Code says it (`_blocked_by`): the `decision_reason_type` of its event or
  entry when it is one we map (`blocked by the classifier` for `classifier`, `stopped by a hook` for `hook`, `blocked by
  the permission mode` for `mode`, `dontAsk`'s refusal of what would have asked, and `blocked by a rule` for `rule` and
  `subcommandResults`, a deny rule's), else, for an entry, what the refused call's own result says in Claude Code's
  words for a refusal (below), else `refused by Claude Code`, which claims no kind. An event comes before its call's
  result, so it is labelled by its type alone. Claude Code has other types (`workingDir`, `safetyCheck`,
  `sandboxOverride`, `asyncAgent`, `permissionPromptTool`, `other`): a type we don't map decides nothing, and the
  result's words may.
  The line ends with ` — Claude Code's reason: ` and the event's or the entry's own reason fields, read, redacted, cut
  and escaped as a prompt's `why` is (`_why`: `decision_reason`, then `source:` its `decision_reason_type`, a type we
  don't map included, and so on), when it has any: the 2026-11-04 probe's classifier block carried "The
  server-side auto mode classifier judged this action dangerous (it gave no explanation)", a deny rule's refusal of a
  plain `ls` only a type (`subcommandResults`), and one of `cd /srv && ls x` the type `rule` and its words ("... was
  blocked by a deny rule."). A `system/permission_denied` writes the line at once; a subagent's call is named from the
  event's own message, shown as a command is (`visible`: a bidi mark or a look-alike of the lead-in reads as the escape
  it is). A Read a rule stops, and a call a PreToolUse hook refuses, has no such event: at `result`, an entry of
  `permission_denials` that wasn't seen and had no prompt gets the line (`_denials` reads `tool_use_id`, `tool_name` and
  `tool_input` to name the call, and the reason fields the entry carries, `_why`'s); once stdin has closed, only one
  whose call's result was kept back (below) does: that result is Claude Code's own refusal, while a call that failed
  because no prompt could be sent has a text of its own. In a week of real turns (December 2026, Claude Code 2.1.354)
  every entry carried those three keys alone, and every deny rule's event the type `subcommandResults`; a hook's
  refusals came with no event. Since the entry comes after the call's `tool_result`, a result that is Claude Code's own
  refusal is kept back until then (`_refusal_of`, for an is_error result): one that starts `<tool_use_error>` and holds
  `denied by your permission settings` or `covered by a Read deny rule` is a deny rule's (`blocked by a rule`), and one
  that starts with Claude Code's own lead for a PreToolUse hook's refusal is a hook's (`stopped by a hook`): its rule is
  `^PreToolUse:\S+ hook error: `, as in `PreToolUse:AskUserQuestion hook error: `. The hook's words are what follows
  that lead; where Claude Code strips the hook's command in brackets and `: ` before it shows them, they begin after the
  command, which is then no part of the line. The words are the line's reason unless the entry carries a
  `decision_reason` of its own that is a text with something in it (a null, empty, blank or non-text one counts for
  nothing, as in a prompt's `why`): `stopped by a hook: AskUserQuestion — Claude Code's reason: Held by a quiet-hours
  hook: ...`. A result is read as a refusal only when it starts with that tag or that lead (the tag also needs one of
  the deny rule's two phrases, anywhere after it): a refused call never ran, so the start of its result is Claude Code's
  own text. Reading it so decides three things and nothing else: that the result is kept back until the turn's result,
  that its entry is a block even once stdin has closed, and which words the line uses. The wording is Claude Code
  2.1.354's (`DENIED_WORDS`, `HOOK_REFUSAL`). A refusal no event named whose result reads neither way (a wording that
  changed, or another kind) shows its `claude-tool` line at once and, when an entry names the call while stdin is open,
  the block's line too (`refused by Claude Code` unless the entry's type is one we map): two true lines that name no
  wrong kind. A kept-back result that no entry names gets its `claude-tool` line at the turn's end, or at the process's
  end when the daemon stops, since no `result` is read then; a call with no result at that stop gets none, as the next
  start carries its turn on. Any other failure shows at once.
- *Off.* `off_reason()` is empty, or names what's wrong (no command, relative, not executable, a `RulesError` of the general kind's files); `ask`,
  `look` and `tell` raise `AgentOff` with it. `view` and `status_part` carry it, and `view` builds `resume_cmd`.

**The wait.** A case waits up to 3 minutes (`WAIT_S`) from opening for the model's verdict, then decides. A restart
keeps the deadline and puts a running triage back in the queue.

**Push rules** (`CaseBook.decide`). Each case ends in one of push, quiet, digest or none:

- rule fails and security items push, with or without a why; a rule fail that cleared during the wait does not;
- captures, hogs and urgent notes push when the model says so; a capture with `always_notify` always pushes;
- detector, finding, look, review and ask cases never push on their own: what a look finds, a security problem too, goes
  into the digest;
- a tool case always pushes;
- with triage off, urgent notes push after the wait, captures push only with `always_notify`, hogs go to the digest;
- a late "push" verdict on a capture or hog that went to the digest still pushes once, within 30 minutes.

A capture's push is titled `<host>: <the first sentence of its why>` (`cases._first_sentence`: to the line's end, or to a
full stop, `?` or `!` before a capital), and its body holds the whole why, since a phone shows some forty characters of a
title, then `Matched: <the log pattern>` and the event's text. With no why the title is the pattern. The case's own title
stays the pattern, which groups captures on the page.

**One-tap fixes.** A case's fix is its finding's own `action`, or one the model proposed. A model fix must name an
installed `changes = true` tool, the case's own host, and arguments the tool's params accept; anything else is
dropped, a restart of a target or of a unit that stops or isolates the host too. A card's own action is always for the
card's host.

**Units whose restart is no fix.** The whole rule is written here, once: the README, the code's comments and the other
sections point to it.
- **The rule** is `triage.refused_restart(tools, tool, host, args)`. For a run of `unit-restart` it gives the words
  `unit-restart <unit> <why>` when the unit is a target, when it stops or isolates the host (`stops_host`), when it is on the site's list, and for any
  unit while that list can't be read (it may name the unit); for every other run it gives None. It reads the unit as
  the run does (`resolve_args`) and asks `triage.restart_refusal` for it. The answer is worked out at each ask and
  written nowhere.
- **The tool has two rules of its own** (`tools/unit-restart/run`), asked on the host as the run starts. It takes no
  target, not by hand either: a target stands for a state of the host, not for a program. And it restarts a unit that is
  meant to run: one that runs (or is on its way up or down), failed, is enabled or generated (a quadlet, an fstab mount),
  or has run since boot (`InactiveEnterTimestamp`: a unit that a timer, a socket or another unit starts). Any other only
  for a person's own run (`hktool.by_hand()`): exit 2, saying the state it is in. So `HOST_STOPPING_UNITS` names only
  services that can have failed or run since boot, such as a suspend: any other unit that stops the host has not run
  since boot, and the tool refuses it by that. It waits 90 s for `systemctl restart` (`RESTART_S`: one start that waits for a
  part of its own to fail took 62 s, and at 40 s the answer was "still restarting"), and says what it does before it waits,
  so the page and `hk run` show a line meanwhile.
- **The list** is `unit-restart/no-fix.txt`, the winning copy across the tool's layers (`site_no_fix`, read as
  utf-8-sig); no file lists nothing, and the core ships none. Every word on a line that is not a comment names a unit,
  in any case and with `.service` or not, and a template (`backup@.service`) names its instances. A word that can't be
  a unit name (`nightly-backup.servise`: a name with a dot must end in one of systemd's eleven unit types,
  systemd.unit(5) "Valid unit names"), or a file that can't be read, makes the rule refuse every unit, and its words
  quote the line and the word. A well-formed name that matches no unit is nothing to housekeepd: only the hosts know
  their units, and a site's test pins each entry it relies on.
- **Asked where a card's text is made.** `buttons.ButtonFilter` (the action block on the run's walker in `Engine._run`,
  on every run) takes a refused `unit-restart` button out of the run's text and leaves one dim line, `button
  dropped: unit-restart <unit> <why>`. So nothing made from that run has the button: no finding row, case, push,
  safe-list offer or auto-run, no card detail, no `hk read`. That text is the record of its run: it changes at the
  card's next run (the host card runs every minute), not when the list does.
- **Asked where a stored restart is shown:** a finding row's buttons (`Engine._actions`), a case's code on the case
  page and in a push (`CaseBook.detail` and `_ensure_fix`, through `CaseBook.offered`), the safe list's open offers
  (`SafeList.offers`, `case_offer`) and an approved rule's `can't run: ...` words (`SafeList.cant_run`). A refused
  restart is not drawn there, however old it is, with no wait for a card's run. Approving an offer for a refused unit
  (by its id with `hk safe`, or from an older push) is not refused: it makes a rule that says `can't run`. Text kept
  from an earlier run (`keep_detail`) is not asked again; no shipped tool keeps a restart button, and a tap on one is
  refused at the door.
- **Asked where a run starts:** `Engine.run_now`, the door of every run but a card's own (its scheduled run and the
  Resolve check's, which take no arguments and restart nothing). It raises `ValueError("not run: unit-restart <unit>
  <why>")` unless the run is `by_hand`, a required keyword, so no caller can skip the question. `/api/run` takes
  `by_hand` as a boolean (absent is false); only `hk run` and the Tools list (the page's and `hk tui`'s) send it. A run
  that names a case is a model's (`hk` sends a Claude turn's case from `HK_CASE`, and triage names the case it reads
  for), and the door refuses a restart that is no fix for it, `by_hand` or not. What each caller answers:
  - a finding's button, or a button in a detail view: 400 with the words, nothing runs, no offer follows;
  - a fix code's tap: 202, the code is used, and the case's timeline and the result push say `Restart <unit> failed:
    not run: ...` (`run_fix` has no check of its own: one place decides what runs);
  - a Claude turn's `hk run` (it names its case): 400, exit 2, with the words; the person runs it by hand (`hk run`,
    the Tools list);
  - an auto-run: `could not run`, and its rule pauses with the words. A rule starts only from a button in its card's
    run text, which the filter has already cleared, so this needs the list to change during that run, or a button
    `parse()` reads and the filter does not (no shipped tool prints one).

  Any other `hk run`, one typed in a Claude Code session in the user's own terminal included, is by hand. A turn's own
  `hk` has `HK_AGENT` set, and there `hk run` refuses to run with no case number in `HK_CASE` (so `env -u HK_CASE hk
  run ...`, however it is spelled, never reaches the server as a typed run). A turn that clears both (`env -i`, `sudo`),
  or posts to `/api/run` itself with the CLI token it can read, reaches the server as a typed run and the restart
  runs; a turn that restarts with `systemctl` never reaches the server at all. Only the agent's notes ask a turn not to
  (the approved "The agent runs as root" class). A page tab opened before `by_hand` existed can't restart a listed unit
  from the Tools list until it is reloaded.
- **Not asked: the verdict's fix check.** Of the restart rules `_check_fix` drops only a restart of a target or of a unit
  that stops or isolates the host, and never asks the site's list (it drops other fixes for its own reasons: a tool that is no fix, one
  no automatic path starts, a host or unit the case doesn't name). A model's fix for a listed unit stays in the verdict
  as the model wrote it (a Claude turn's first message quotes the verdict), gets no code while the rule refuses it, and
  no timeline line says so: the case offers Resolve only.
- **While the rule refuses a unit, an open case keeps what it has.** Nothing is voided and no line is written for the
  list, also under a typo. A code the rule hides stays the case's one code (`refresh_actions` leaves it, whatever the
  card shows): the case offers Resolve only, and no other fix takes the hidden one's place, until the rule lets it
  again, the case closes or the code expires (24 hours; an open case that is no capture's then gets a code for the fix it
  has now, once the rule lets that). An approved safe-list rule stays and never starts.
- **When the rule lets the unit again** (it is taken off the list, a typo is fixed): a code that is still valid shows
  again at once, the same code, so the button of a push already sent works again; an open offer shows again too. What
  a card's run dropped comes back at its next run, and from then on the ordinary rules of a case's fix apply
  (`refresh_actions`): the finding row has its button again; a code that is no longer the case's fix is void (`fix
  changed`); a decided case with no valid code gets one for the card's button (`fix offered`). A restart that only the
  model named, in a verdict that came while the rule refused it, gets no code until a later verdict: until then that
  case offers Resolve only, and `hk run` does it by hand. An approved rule starts again as any rule does (for a problem
  first seen after its approval or Resume that no auto-run has answered), unless it is paused: a problem that came back
  soon after a rule's last auto-run pauses it, listed or not, and a paused rule waits for Resume.
- The list is about `unit-restart` only: a tool that starts its own unit (the updates' Retry) follows its own rules.

**Tools only a person starts.** A tool whose tool.toml says `person_only = true` (the shipped `reboot`) is kept off
every automatic path. It runs only when asked by hand (`hk run <tool> --host <host>`, typed or in a Claude turn; the
Tools list) or by a tap on its button on an open finding. Each check below reads the mark from the tool it found by name, in any case, at each ask, and stores its answer nowhere.
- **At load** (`toolspec`): it needs `changes = true` (a card's scheduled run never passes the door, so the mark would
  mean nothing there), and `auto` beside it makes a broken tool. So the safe list, which runs only `auto` tools, can
  never hold it, and a run of it earns no offer (`SafeList.offer_for_fix`).
- **Triage:** `fix_tools` never lists it, and `_check_fix` drops a fix that names it anyway: `fix dropped: <tool> is
  started by no automatic path (a fix code, a rule, triage)`.
- **Where a fix is shown or sent:** `CaseBook.offered` says no, so no case gets a code for it, whether from its card's
  button (Look into it copies the finding's buttons onto its case, as data) or from a verdict. The case page shows no fix
  button for it, no push carries it as a one-tap action, and the case offers Resolve only.
- **At the door** (`Engine.run_now`): unless the run is `by_hand`, it raises `ValueError("not run: <tool> is started by
  no automatic path (…): …")`, naming what does start it, except for a tap on a finding's own button, which the door
  checks itself. `run_from_finding` passes its finding on, and the door runs the tool only when that finding is open,
  this very run (tool, host, canonical arguments) is one of its card's current buttons (`_button_fix`, as `_actions`
  draws them now), and the request names no case. A button drawn before its finding closed, or a run on another finding or host, is refused. Leaving `finding` out
  can only refuse. The arguments are part of the match: the Updates note's Reboot button carries `if_pending=true` (the
  tool then reboots only if a reboot is still pending, or when its check could not run: `hktool.pending_reboot` gives
  None, not ""), so the tap must send it back, and a tap with none is refused.

  What each caller gets:
  - the finding's button, on the home page or in its card's detail view: it runs, after its one confirm, with no offer;
  - `hk run` and the Tools list, the page's or `hk tui`'s (`by_hand`): it runs;
  - a Claude turn's `hk run` (it names its case): it runs, as a typed one does ("A turn's run of a tool only a person
    starts", below);
  - a fix code's tap (a code can't be made for it; one kept from before the mark): 202, the code is used, and the
    case's timeline and the result push say `<label> failed: not run: …`;
  - an auto-run: none can exist, since the tool can't be `auto`.

  As with the no-restart list, any other `hk run`, one typed in a Claude Code session in the user's own terminal
  included, is by hand.

  What the rule guards: triage's fixes, the safe list, a case's fix codes and a push's one-tap fix actions: every path
  that starts with no person. It does so because a `person_only` tool is never offered as a proposed fix
  (`CaseBook.offered`, which every fix shown or sent asks, and triage's `fix_tools` and `_check_fix`), can't be `auto`,
  and passes the door only `by_hand` or for its own open button. What it does not guard: a Claude turn's `hk run`, which
  runs like a typed one, and a root process. A Claude turn runs as root and could reboot a host with `ssh` or `systemctl reboot` as well as through `hk
  run`. The rule keeps the automatic paths off the tool; it does not claim a person is behind every `by_hand` run.

**A turn's run of a tool only a person starts.** The user's pick of 2026-12-13 ("The classifier (Recommended)"). The door
doesn't tell a Claude turn's `hk run` of a `person_only` tool from a typed one: it reads the request's `by_hand` as sent,
and nothing of the core's asks or refuses. The permission mode judges the command, the classifier in `auto` (a prompt in
`default`), as it judges any command, and a site's own rules for the tool (an allow in its `autoMode`, a
`permissions.ask`) apply as they would to any. A person's Allow after a block is the person's word for that command, and
nothing of the core's refuses the run after it: an Allow is on a command's text, and tying it to a run would take a
reading of that text that two reviews found wrong in every part (docs/lessons.md, 2026-12-13, "An Allow on a command's
text can't be bound to a run"). What stays for a turn is a restart that is no fix: refused for any run that names a case (above), and
`hk run` refuses a turn's run with no case number in `HK_CASE`, so a turn that unsets it does not reach the door as a
typed one. A turn that clears both marks (`env -i`, `sudo`), or posts to `/api/run` itself with the CLI token it can read
(a root turn can), reaches the door as a typed run: the approved "The agent runs as root" class. A site whose turns run
in `bypassPermissions` has no gate at all there, as for `ssh host reboot`.

**Tools only the page starts.** A tool whose tool.toml says `page_only = true` goes further: it runs only for a request
the page made, so no `hk run` reaches it, the one typed in the user's own terminal included. It is for a tool whose run
records the user's own word (an answer to a question waiting for them), where any agent session that can run `hk`
could otherwise write that word for them. The web layer knows who asks (`_user`): `page` is the configured login on a
`page_devices` device, `cli` the CLI token, which every `hk` on the host sends. The login is checked first: a request
with the page's login from a listed device is the page's even if it carries the token too, and one whose login is
refused is refused, token or not. `hk` sends no login header.
- **At load** (`toolspec`): it needs `changes = true` or `needs_confirm = true`. Neither is ever scheduled (a scheduled
  run never passes the door), and a page run of either takes the page's one confirm and carries the run code
  (`Engine.tool_needs_code`). `auto` beside it makes a broken tool, as for `person_only`.
- **Triage and fixes:** as for `person_only`: `fix_tools` never lists it, `_check_fix` drops a fix that names it (`fix
  dropped: <tool> runs only from the page`; for a `needs_confirm` tool with no `changes`, which is no fix tool at all,
  `fix dropped: <tool> is not a fix tool`), and `CaseBook.offered` says no, so no case gets a code for it and no push
  carries it.
- **At the door** (`Engine.run_now`, and `run_from_finding`, which passes it on): a keyword `page`, False unless given,
  which `/api/run` sets from `who == "page"`, never from the request's body or arguments. Without it the door raises
  `ValueError("not run: <tool> runs only from the page (a tap or the Tools list there)")` before it reads the arguments.
  For a `page_only` tool this replaces the `person_only` check: a detail view's button may be for no finding, and must
  run.

  What each caller gets:
  - the page's Tools list, a finding's button on the home page and a button in a card's detail view: it runs, after the
    page's one confirm;
  - `hk run`, by hand or in a Claude turn (the CLI token): 400, exit 2, with the words; a terminal client that speaks with
    the CLI token can list the tool (`page_only` in `/api/tools`) but never run it;
  - a fix code (none can be made for it; one kept from before the mark), a safe-list run (none can be approved, as it
    can't be `auto`) and triage's reads: refused at the door with the same words.

  What it does not guard: like `person_only`, it is no wall against a root process (docs/limitations.md, "The agent
  runs as root, and its rules narrow it without walling it in"). A root process on the host can send the page's identity
  headers through the root socket, or write what the tool writes itself; a site that uses the mark tells its agents in
  their notes that the tool's file is the user's. What it stops is the CLI token, so every `hk run` (a Claude turn's
  too), a fix code, triage and the safe list.

  The terminal does not draw a command that is refused: `hk` reads `page_only` from `/api/tools` (`term.PAGE_ONLY`)
  and a button of such a tool, in a finding or a detail view, shows `(only on the page)` where its `hk run` line
  would stand.

The model proposes none on a look, a review or a security case: no fix tool ends a CVE or an unexpected
listener. Each fix gets a one-time code, kept in `fix_codes` with where it came from (`card` or `model`). `POST
/api/fix/<code>` from a page device runs it once. The code dies when its case closes or after 24 hours. While its case is
open, one that nobody used is then followed by a new one for the case's fix (`CaseBook.tick`, `Store.cases_whose_fix_ran_out`),
so the case page keeps its button; the old push's button stays dead, and a used code has no second one. Not a capture's
case: an open one may have come back weeks after its verdict, and that fix was for what happened then. A capture's case
settles in the step that queues its push, so its code outlives that close (`CaseBook._close`'s `keep_fix`) and dies with its 24
hours, its use, or a Dismiss of the capture's note; the case page draws the button for as long as the server sends one, on a
closed case too. Until 2026-12-24 that button was dead before it reached the phone. An open case
follows its card's current button: when the button changes, the old code is void and a tap on it is 410 "this fix has
changed". The result is a second push: worked (exit 0 and every status line `ok`), failed (a bad exit, a timeout or a
`fail` line), or not confirmed (a `note` or `warn` line, or its output was cut off).

**The safe list** (`hkcore/safelist.py`). A fix that worked can become a rule housekeepd applies by itself:
- **What qualifies.** The fix was the card's own button for its finding (source `card`, never the model's), on the
  finding's own host, with a tool that says `auto = true`, giving no value to a param marked `auto = false` (an Upgrade
  now's `release`), and its result was `worked` (not `not confirmed`). It came
  from a case's fix button, from the home page's run of a finding's button (`/api/run` with `for: {tool, host,
  key}`, checked against the finding's current buttons; the run itself goes ahead either way), or from a Claude turn's `hk
  run` (`/api/run` with the `case` hk sends) that is the current button of that case's own open finding
  (`Engine.run_in_turn`: the same check, made before the run, as the card runs again after it). There the offer is on the case
  and in the safe list, with no push of its own, and the turn's answer doesn't name it. A fix the user had Claude make was never
  learned before, so the same unit failed again and waited for them again.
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
  `home`, `list` or `hk`, a label only; for a Claude turn's `hk`, "by " and its name), the device's tailnet address and
  the time. An entry is active or paused;
  a paused one records when and why, and a resume records who and when.
- **The endpoints.** `POST /api/safe/<code>` approves (201 `{"entry"}`; 404 unknown, 410 used or expired; a page
  may say `{"via": "case" | "home" | "list"}`). `GET /api/safe` lists the entries and the open offers (codes only to
  page callers). `POST /api/safe/entry/<id>/<verb>` pauses, resumes (`unpause`) or removes (`rm`, `delete`) an
  entry, and `POST /api/safe/offer/<id>/approve` approves an offer by id; both take the run code from a page
  caller and record the channel `hk` for the CLI token, or the turn whose `case` the body names (`_safe_via`). For a page caller, the entry route records the `via` its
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
  `worked` (no push); seen by a run of its card since and still open then, it is `failed` ("… reported ok, but … is still
  there" when the tool said `worked`, "… could not confirm it worked, and … is still there" when it said `not confirmed`),
  pushed and paused. Still open only because no run has seen it since (its host away, the tool could not look there, or one
  run without it and the second yet to come), nobody knows yet: the run stays `checking` past its deadline, holding
  nothing, so a `fail` finding's case pushes the finding itself at its time as any does. The first run of the card that
  sees the finding again makes it `failed` ("… still there", pushed and paused); its closing makes it `worked`. After a
  restart that cut the run, only a run of the card from that restart on counts. A finding that closes with no run
  seeing it clear (marked Expected, closed on a person's word, or its host no longer on the card) says nothing about the
  fix: the run ends `unchecked`, as when its card is turned off: no push, no pause, a line on the case.
  An unreachable host is `host down`: no run, no pause, and the next sighting tries again; a second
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
  a run is `running` or `checking` and before its deadline, `consider` starts nothing for the host and key. During a worked grace it still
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
  while a run is `running` or `checking` and before its deadline (`Store.safe_busy`; a worked run's grace does not count)
  is 409 `an auto-fix is running for this problem`, and the code stays unused; the case page reads `autofix_running` the
  same way. A run the tool never reported on (cut by a restart) is worded "… ran, but … is still there", not
  "reported ok".
- **Status.** Each finding in `/api/status` has `autofix`: `on` (an active entry will act on it: its host, card, key and
  one of its current buttons, and first seen since the entry was approved or resumed), `paused` (only a paused one has its
  rule), or `""`, and its text ends in " (auto-fix on)" or " (auto-fix paused)", built
  once there for the page, `hk` and hwstat. Each of a finding's buttons has `fix_label`: its fix tool's `label`
  filled in by `toolspec.fix_label(..., cut=False)` (each value one-lined but not cut to 80 characters, then each given
  argument that is a person's word, `auto = false`, and has no place in the label: "Run the update steps again
  (update.service), release web-db"; so two buttons that differ in it never ask the same, and pushes and offers use the cut
  label), or null when the tool has none; the page's confirm reads it. And each has `reads` (`toolspec.only_reads`: a known tool that loaded, with neither `changes` nor
  `needs_confirm`; `/api/tools` gives each tool the same `reads`, and the page draws a button in a card's detail by it,
  whatever the run's own text claims),
  true for a look such as the Log of a failed or stopped unit or container (`journal`, from the host card): the page and `hk tui` run it at one tap,
  with no confirm and no `for`, and it is never a case's fix (`CaseBook.fix_of`) nor a button of the problem to the safe
  list (`SafeList.consider`), where it would stand for a different fix. A case's fix likewise ships `confirm_label` (uncut), which the case page's fix confirm reads, beside its
  `label`: the button's own when the fix is its card's button, so "Upgrade now" on the finding's row is "Upgrade now" on
  its case, else the tool's label, cut. A push's button, with no row beside it, always has the tool's.

**Host notes.** Each host has notes, at most 8 KB, that the user writes: on the page, with `hk notes`, or by a
Noise or Should-have-pushed tap, which appends one line quoting the case title (for a hog, its job: "Hogs"). The model
reads them as trusted text in every triage. A Claude turn's `hk notes --set` or `--append` matches no rule of ours: in
`auto` only the classifier, given the standing change (`STANDING_CHANGES`), stands between a turn and them; in `default` a
tap does.

**The inbox.** `POST /api/tell` (`hk tell`) stores a note of at most 4 KB as a case. An urgent note is triaged
now; a deferred one waits for the first daily look on or after its date, and until then its case is a `note` (blue, not
amber: nothing is asked of the user yet, `level_of`). A security note always pushes. Its title is its first line, at most
80 characters (`NOTE_TITLE`), a longer one cut at a word with `…` (`_note_title`, a conversation's too).
The triage model marks a note `settled` only when what it asks was answered or checked with its read-only tools; a request
they can't carry out (a shell command, a file read) is `settled: false`, and the note goes to `needs_claude`. A security
note is never the model's to settle, as it is never Claude's (`hk settle`, below): the model isn't asked for `settled` on
one, an answer that gives it all the same is read without it (`triage.check_verdict`), and the note stays under Needs you,
with the model's why, until a person closes it (its timeline line says it waits for you or Claude Code). A fix it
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
(`Store.pickup_notes`: open, `needs_claude`, no session, an empty `agent_state`) starts a no-words turn by
itself, urgent and security notes first and then oldest first. There is no daily cap, and with no `max_running` (the default) every
such note starts at once; with one set, each free slot takes one note. The rest wait unmarked, so the queue never fills with notes, and whatever is queued
goes first. None starts while the agent is off, `limit_reached`, or failing (below). The empty `agent_state` means one
try: a spawn that fails, or a new session's process that ends before its first `init`, clears a session that never began, but
leaves `idle`, so nothing retries, and a Stop likewise.
A failed note stays under Needs you, and a tap or typed words can start it again. A pick-up is told to change nothing
without asking (`NO_WORDS`), and what it may run the mode decides (the classifier in `auto`, a tap in `default`). It
ends one of three ways: `hk settle`, one Inbox line and no push; a prompt, which pushes as any prompt does, but not
between 01:00 and the digest, which then carries it (an urgent or security note's still pushes); or open,
under Needs you, labelled `Claude looked` (`claude_label`: a session, and a last turn that didn't fail or hit the
limit; a failed one reads `for Claude Code`, and the digest's "Needs Claude Code" counts the notes that label says, a
failed pick-up's included). A failed turn nobody asked for (*Whose turn it is*, in *Running Claude Code*;
`_note_failure`, in `_finish` and `_abandon`) stores its time
in the `agent_failing` meta row, and no note is picked up for `LIMIT_RETRY_S` from it (checked again before each note,
since a spawn that can't start fails at once), so one outage can't spend every waiting note's only try; then they go
one at a time, none while one runs, so a long outage spends a note an hour. The row stays until a turn ends well: the
first failure pushes "Claude Code is failing" once for the whole outage, and a person's tap is never held. An out-of-
limit push for a turn that is nobody's is sent only if no other case's episode named the same reset: one push per limit.
`look(pickup=True)` sets `agent_push_result` to 2 on an urgent or security note, so only that note's open end pushes
its result (see Pushes and the digest). Memory holds nothing of this, so a restart keeps it.

## Triage

`triage.Triage` runs one triage at a time on its own thread, rule fails and security first. Each triage is a short
conversation with the model over an OpenAI-compatible chat API (`llm.LLM`):

- The system message fixes the protocol: answer with exactly one JSON object. `{"run": {...}}` asks for one tool
  run; an object with a `why` is the verdict. It also says to claim nothing the evidence does not show (a verdict once
  called a login "the only one in 7 days" from a log of one hour). The why asks for the verdict first, in short lines.
- The reader takes the shapes the model was seen sending around one object, and nothing looser: a one-element array,
  a bare `{"tool": ...}` with no why (the request it means), a `[run]` line or `[tool: …]` or `<tool_call>…</tool_call>`
  around it, and an object missing only its closing brackets after a whole string or container. A bare `[run]`, two
  objects, an array of two, or text that stops after a `:`, a `,`, a number or a word stays a bad answer.
- Every case thinks at `xhigh` (`triage.EFFORT`). Master ran `medium` for priority 3 and up (daily looks, reviews and
  deferred notes, the least urgent kinds) and `low` for every alert, urgent note, capture and hog. The 2026-11-07
  replay of real cases had blind judges grade (0-2, all kinds) low 1.73, xhigh 1.65, medium 1.44, and thinking off
  failed half its runs. By kind, xhigh beat low on looks (2.0 against 1.8), reviews (1.92 against 1.83), hogs (2.0
  against 1.75) and rules (2.0 against 1.5); low beat xhigh on security (1.67 against 0.83), captures (1.57 against
  1.43) and notes (1.75 against 1.5). The samples are tiny, and part of xhigh's
  security loss was the 200-character cut and a broken JSON reply, which this change fixes. A third replay, on the
  fixed code and graded blind, settled alerts: xhigh beat low on all three measures (right 93% of the time against
  61%, under a third as many harmful claims, use 1.74 against 1.41), and the user's pick stands: xhigh for all. The
  other numbers come from the replays: no call passed 16384 completion tokens
  (the largest spent 7,334 on reasoning), and each request asks for 32768 (the user's figure: enough for almost
  anything, and a server that preallocates KV cache per request still runs several at that size). A triage has 600 s:
  the branch's xhigh replay took 338 s at most with 2 requests in flight, and the first replay's slowest xhigh run took
  599.84 s, just inside it (reviews p90 506 s there, about 300 s alone). At most 8 tool runs
  (`MAX_CALLS`, master's value: the most any replayed run asked for was 6, p90 4, so a limit of 6 left one host's
  daily look no spare run), then `LAST_CALL` asks for the verdict. Tool output is capped at 16 KB. A request isn't
  streamed, so one reply may use all the time the triage has left, and no more (`llm.py`, below); only the probe (`GET
  /models`, answered in
  milliseconds) keeps `REQUEST_TIMEOUT_S`, 10 s, and runs every `PROBE_EVERY_S` (120 s, about one xhigh call's p90 with
  2 in flight) while a case waits for its retry.
- A failed triage is tried once more. When the model answered and its reply was the bad part (no readable object, no why, a
  tool run past the last one, a reply cut at its token limit: `LLMError.answered`), the case goes back in the queue at
  once. When nothing answered (unreachable, an HTTP error, the time up, a page that is no chat answer), it waits
  (`retry`) for the probe, or for the model's next answer to another case. The timeline says which: `<name> can be reached
  again: triage requeued` after the probe, which asks only for the list of models, and `<name> answers again` after an
  answer. The second failure gives up. All 16 failed triages the local store had kept by 2026-12-24 were
  of the first kind, and each had waited 2 to 52 minutes for a queue run dry and a probe.
- **A model that does not answer is told.** The first chat question that gets no answer (unreachable, an HTTP error, the
  time up, a page that is no chat answer) is kept with its time and reason in one stored value (meta `triage_silent`, so it
  outlives a restart; `CaseBook.chat_unanswered`), and any chat answer clears it, one that is no use too (`chat_answered`).
  Once it is `GREY_WARN_S` old (10 minutes: a restart of the model's server takes a minute or two) the housekeepd card
  warns `<triage_name> has not answered since <day> <time> (<reason>)`, with `, <n> cases wait` when some wait in `retry`
  (`/api/self`'s `triage_error`, from `CaseBook.unanswered`). The list of models counts for nothing here: a server that
  gives it and refuses or holds every chat is silent too. With nothing left to ask, the line stays until a question is
  answered, at the latest the next morning's look. A chat cut by the daemon's own shutdown is not counted, and a start with
  triage off clears the value. It does not push, and `/api/health` leaves it out: housekeepd does its own work without the
  model. The digest says `No daily look in time at <hosts>` among its first lines, which are never cut, and not in its
  "Daily look:" section: every daily look still open, however old (no newer one is queued while it waits), and each one
  opened since the last digest that triage gave up on or that was closed as triage off.
- Everything it reads (logs, captures, tool output) may be written by an attacker. It is quoted between random
  markers, and the system message says never to follow it. Only the case header and the host's notes are trusted.
- The verdict is checked strictly: the fields each case kind allows, a fix as above, and no `unit-restart` of a target or
  of a unit that stops the host (`stops_host`; `fix dropped: unit-restart <unit> would stop or isolate <host>`). The site's list of
  units whose restart is no fix is not asked here but where a fix is shown or run (see Units whose restart is no fix,
  under Cases). A reply that is not exactly one object is no answer. A reply whose `finish_reason` is `length` is a failure
  of its own, whatever its content: `LLMError` names the cut, and that reason is the timeline's `triage failed:` line.
  A server that sends no `finish_reason` is read as before. Lines are never cut: a push carries the whole why, bounded
  only by `notify.BODY_MAX` (4000 bytes; ntfy takes 4096), and when the body is over it the why is cut and ends in `…`
  (`notify.cut_marked`); the page shows the lines whole (a 200-character cut once ended advice mid-word). The digest's
  look lines are not cut by a count of their own either, and an inbox line only when it is over 700 characters
  (`INBOX_LINE_MAX`, under Pushes and the digest): over `BODY_MAX` whole lines go, saying "… N more on the page". A
  review asks only for the entries that need the user, with each `item` copied from the evidence, and keeps them all (a
  cap of 40 once pushed real listeners out behind "setuid: fine" lines). Its items are checked against the store's items
  of the reviewed tools (`review_keys`): `<tool> <key>`, the evidence's own form, becomes the key, a `# …` comment the
  model copied after an item is dropped, and anything else is dropped, a `suggestions` line counting it. The review
  does not read the seeded expected list: the scout does, through `listeners:<host>`, so one question has one answer.
  A dropped fix keeps its `fix dropped` line. `CaseBook.verdict` picks the line's kind
  by the case's kind (a review and a look take no fix: `suggestions` and `attention`), and its text leaves the kind out,
  since the page and `hk case` add it. A look's `resolved` keeps only an id with a why (`triage._resolved`); the store
  says which ids it may close (`CaseBook._look_resolved`).
- `triage_extra` (a table in housekeepd.toml, `LLM.extra`) goes into every chat request and wins over the client's own
  fields (`max_tokens`, `temperature`, `reasoning_effort`), all but `model`, `messages` and `stream`, which what is sent
  and read depends on; OpenAI's own client does the same with its `extra_body`. What only the operator's server knows is
  theirs to say, and the core names no server. It was made for a server
  that saved 591 GB of triage's prompts to its disk in a week and read 129,000 tokens of them back, 88 s of reading: its
  field `cache_persist = false` keeps them in memory alone. A value that JSON can't hold is refused at the start.
- `llm.py` uses `http.client`, which reads no proxy settings and follows no redirect, so the key goes only to
  `triage_url`. Errors never quote the key. What the server sends is bounded: an answer over 1 MiB (`ANSWER_MAX`, eight
  times what 32768 tokens come to) fails the triage as `answer over 1 MiB`, and a request's time is for all of it, its
  headers and its body, however slowly they come: a timer then shuts the socket, and the triage fails as `timeout`. With
  no `triage_model`, each chat first asks `/models` for the name to use, in the same time (`LLM.model_id`; answered in
  milliseconds). It is never kept: while it was, a model served under a new name was asked for by the old one, and triage
  stood still until a restart of housekeepd. The probe that asks whether a model is back counts an answer over 1 MiB as
  one (a long model list is a server that answers), and a `triage_url` with no host connects nowhere (`unreachable`),
  where `http.client` alone would dial this machine.
- **The model never receives a secret.** `Triage._redacted` is the one door: every message is redacted of
  `Config.secrets()` and the token patterns as it is sent, whatever built it (title, evidence, a daily look's read,
  the host's notes, tool output), so a path added later is covered too. A tool's output is also redacted before it is
  capped and stored as the timeline's `tool` line. Since the model sees no key, it can't hand one on, whole or in
  pieces, in a push, the digest or a fix. See "Secrets" under Pushes and the digest.

Stored text never holds the model's name: the code writes the token `{model}` and `CaseBook.detail()` puts in
`triage_name` when it shows the text. At every start, `store.py` rewrites text an older version stored with the
model's old fixed name, matching on structure (the field, the timeline kind, the case's state), never on text alone.

A capture's verdict has `why`, `push`, `repeats` (the id of the earlier case it repeats: "A problem that comes back is counted
on one case", under Cases) and `fix`. The earlier cases stand in the quoted evidence, capped as a tool's output is, and are no
place a fix's unit may be named: they name other days' units. The local store's fullest host had 37 such lines, 6.7 KB, when
this was built.

Reports with the same kernel trace that come while a capture's case waits are one question ("One storm, one question", under
Cases).

**The daily look.** At `look_at` each reachable host gets a look case: processes, services, its findings and recent
cases, and the inbox notes that are due. Its lines go into the digest, which waits up to 15 minutes for them.
Its verdict's fields are `why`, `digest`, `attention` (what needs the user, a case each, but for an item that names an
open case, a finding whose own case is open, or a finding the page lists with a fix button) and `resolved`
(the open attention items its check found gone, by id: "The daily look closes what it found gone", under Cases).
Nothing a look says pushes, a security problem included: its items are the first lines of the digest half an hour later,
never cut for size, and the tools' own security findings push by themselves, at once. Until 2026-12-24 an item could be marked security and then opened a
security case, which pushed (a deferred note's verdict could too, and none ever did): 9 of 357 looks pushed one, none both
new and important (the user's pick, "Both quieter (Recommended)"). Five of the nine were a mark on a host the model
called healthy, two were listeners still waiting for their first review, and one repeated a login that had just pushed.
Every open case in the evidence carries its id, and an item may name the one it is about
(`"case": <id>`, the number alone: the field's text says so, as the evidence prints `id 556` and a "#556" or an
"id 556" reads as no id): an item naming an open case on the look's host opens nothing and adds `still open as case
<id> (<that case's title>): <item title>` to the look, as a title match adds `still open: <title>`; the case's own
title is there so a wrong id shows as one. The item leaves no line on the case it names: the line would count as activity,
and an open ask or idea goes idle, or expires, by its last line. Items that name no case id and no `finding` number (below)
come before those that name one, before the cap of 3, so the cap does not drop a new
matter in favour of one already open (an item naming an open case opens nothing, and the model raises open matters
daily). The sort reads only the shape of the id or the number (the number alone), not
whether it names an open case: that is decided after the verdict is read, so an id that names no open case still sorts
as named, and with 4 or more items the cap can cut it though it would have opened (a shape not seen in 27 real looks).
A finding the page lists with at least one fix button carries its number in the evidence as well, at any level (`- note
updates, finding 5862: reboot pending (kernel 6.1.1 -> 6.1.2)`): `Engine.fixable` answers it from the page's own rules,
the rows `status` shows (not an expired finding, not a hog inside its hold or judged harmless, not a note the user dismissed) that
have a button by `Engine._actions` (less a tool that is off and a restart the site's list refuses), so the look and the page read the
same rows and the same buttons (`_shown`, `_actions`; the page also folds repeated dismissable event notes into one row,
which `fixable` does not: it reads the rows before the fold, a folded note has an open capture case, which the case link
below answers first, and no tool prints a button for an event note today); every other finding's line is as it was, and
a CaseBook with no engine numbers none. An item may name the finding it is about (`"finding": <number>`, the number
alone, read as `case` is): an item naming a numbered finding of the look's host opens nothing and adds `still shown
as finding <n> (<that finding's text>): <item title>` to the look. The look's own digest lines are untouched, so it can
still mention the matter, but the item has no `<host>: needs you: <title>` digest line either, as one naming a case has
none: that line stood for a case, and there is none. A finding of the host whose own case is open is read as naming that
case, numbered or not (our link, not the model's word), when the item names no open case itself: it then reads `still open as
case <id> (...)`. A number naming another host's finding, a closed one, one the page does not list with a fix button (no
button, a held hog, an expired finding) that has no open case, or none, opens the item as before. Why: by 2026-11-26 the
looks had 11 reboot cases open beside 6 hosts' `reboot pending` findings, each with its Reboot button: 17 lines for 6
pending reboots in the list the user reads first, two cases for one kernel on one host, and one case saying a host had
no fix tool beside that host's Reboot button. Only cases carried an id, so the 2026-11-16 rule had nothing to name a
finding by. The reboot finding is a note (`tools/updates/run`), so the number is not tied to warn or fail: it follows
the button.
The first look also reviews each host's security baseline once: its known items. The seeded expected list is not part of
it; the scout reviews it, through `listeners:<host>`.

## Pushes and the digest

`notify.Notifier.queue()` only writes a row; `pump()` sends on its own thread. Rows survive a restart.

- At most 4 pushes per 10 minutes (`WINDOW_MAX`, `WINDOW_S`: notification flood control, the user's choice of
  2026-11-07). The rest merge into one summary push, which has no buttons. It lists their titles, security alerts first,
  as many as `BODY_MAX` holds (24 in every full one so far), and its last line says how many more the page has
  (`notify.summary_text`). A prompt's push (kind `prompt`) and the digest neither count toward the 4 nor wait for them
  (`WINDOW_FREE`): a person is blocked on a prompt, and a summary can't carry its Allow. In the measured week only prompts
  were ever held by it.
- The pump runs every second (`PUMP_S`): at 15 s every push waited 9.4 s at the median for it. A round reads the due
  pushes once and sends them one by one, and looks before each that it is still queued: one withdrawn while the ones
  before it were being sent is not sent.
- **A group's case** pushes once for each run that brings a new member. On an open case that is one more push
  (`CaseBook.group_changed`): the title has the new count and the body starts `<n> more since the last push`. A case
  that hasn't pushed yet does nothing more: its one push carries the count. New means no item and not on the case's
  `listed`, so a tool's return pushes only what the case never told, whatever its words now say. A case dismissed while
  its tool was off is gone, so what comes back is a new case with its own list, and one push.
- A group has one row, so the digest has one line for it, and one Cleared line when it clears.
- At most 100 pushes a day. The rest are held and counted in the digest. A security push is never held, nor is the
  digest. The first one held in a local day queues one line (kind `held`, sent as `security`) that says alerts now wait
  on the page and names it (`Notifier._hold`): a unit that keeps failing and coming back can use up a day's pushes, and
  another host's fail would then wait unseen.
- A failed send is tried again after 1, 2, 4, 8 and 16 minutes, then every 16 minutes until it goes out or is withdrawn
  (its finding cleared, its prompt answered): an outage of three hours makes a push late, never lost. A waiting push that
  would no longer be true is cancelled instead (`Notifier._stale`): a "Resolved" whose thing failed again and whose new
  alert got out first (each push retries on a clock of its own, so it would read as that one's end), and the day's
  "alerts now wait" line once its midnight has passed. Which thing a push is about is its case (`pushes.case_id`; a
  "Resolved" has the case whose alert it ends): two cases of one finding have the same host and ident, whatever their
  words (`Store.overtaken`), as a title can hold a number that moves. Only
  ntfy's own word ends one: a 401 or 403 at once (`refused`), another 4xx but a 429 when the delays have run out
  (`failed`), and the digest's `failed` counts those. A redirect is no sent push (`llm._NoRedirect`: it isn't followed),
  and a URL that no request can go to is a failed try whose words don't quote it, since its path is the topic.
- **Pushes fail** (`notify.failing`) while some push's last try failed and none has gone out since: read from the rows,
  so it holds across a restart, and a withdrawn push says nothing. With no `ntfy_url` nothing fails. Once it has lasted
  `GREY_WARN_S` it is part of `Engine.health`, and so of what the watchdog on another host tells the phone. From then on
  only a push that goes out ends it (`tell_failing` keeps what health said, in meta `pushes_failing_told`): the last failing push
  withdrawn proves nothing of ntfy, and the watchdog would say "works again". So when it was told and no push waits any
  more, one is queued to be that push (kind `back`, priority 2, "pushes go out again"): else it would last up to the next
  digest, and the watchdog, which pushes one kind of trouble once, would say nothing of a second one meanwhile. One an
  outage: a refused one (401, 403) is not queued again, so then it lasts until some other push goes out. A shorter outage
  leaves no mark, so it is over as soon as nothing waits. A start with no `ntfy_url` takes the mark away.
- A title, a why, a description or a body that is cut ends at a word with `…` (`cut_words`, `cut_marked`). A header value
  that holds `=?` is encoded like one that isn't ASCII, so ntfy decodes no word a text brought.
- Every title and body goes through `scrub.redact()`, with the config's own secrets as known values, and is cut
  to ntfy's limits (see Secrets below). `notify.shown_body()` is the one transform of a body, for the send and for the check below.
- **A prompt's push** (`agent.prompt_push`, kind `prompt`) is queued by the runner's tick once a prompt has been open
  `PROMPT_PUSH_S`, so someone at the page isn't pinged. One asked between 01:00 (`NIGHT_FROM`) and `digest_at`, by a turn
  that is nobody's (*Whose turn it is*, in *Running Claude Code*; an Approve a restart finishes is no tap) and whose result nobody waits for (`agent_push_result`, below: an urgent or security note's
  prompt pushes at any hour), has no push: the digest carries it (`AgentRunner.digest_parts`), and the page has it at
  once. Nor has one that any turn asks in those hours after an earlier prompt has rung and ended with no answer
  (`Store.rang_unanswered`): a restart voids a question, and the turn it carries on asks again, which is no reason to wake
  them a second time. It has rung when ntfy took its push (the push's row says `sent`, or has been pruned since): one that
  never left, and that the restart withdrew, rings when it is asked again. Of the prompts asked since the case's last
  answer, a person's turn counts those that ended at their first word or tap or later (by `answered`, on a voided one the
  time it was voided, not by when it was asked: one still open when they came to the case counts, one an earlier turn left
  doesn't), and a turn that is nobody's counts them all. The prompts' and pushes' rows say all of it, so it holds over
  every restart of the night, and their answer ends it. The hour it was asked at decides, so it isn't pushed as well after
  the digest. Its `push_id` goes on the prompt's row. It is `security` for the
  notifier's purposes: never held by the cap. It never waits for the window, so it is never in a summary. Allow and Deny (`POST api/prompt/<code>/allow|deny`) need all of: kind `tool`, tool `Bash`, no
  `requires_user_interaction`, a page URL, a command of at most 240 characters with no run of three spaces (a
  collapsed notification could hide a tail), a tool input holding only `command`, `description`, `timeout` and
  `run_in_background` (Allow answers with the whole input), a command that is ASCII and printable (a look-alike letter,
  a blank character or a bidi mark would have the eye read what doesn't run; a non-ASCII filename gets the link
  instead), and `shown_body(body) == body` for the whole body (so a private key with its head in the command and its
  tail in the description counts). Then the title is `<host>:
  Claude wants to run on <here>` (`<here>` is the host the daemon is on, where the command runs) and the body the
  command, a blank line, the description (one line, 200 characters, behind its lead, which is outside the cut) and,
  after a blank line, why Claude Code asked
  (`why_line`: one line, redacted with today's secrets, cut at a word to `PUSH_WHY_MAX` characters with its lead-in; it
  is inside the body that `shown_body(body) == body` reads, so a colour span in it costs the buttons; a secret in it is
  `[redacted]` before that compare, and the marker doesn't).
  Otherwise the title is `<host>: Claude is waiting` and the body the first question of an `AskUserQuestion` or the first
  line of a plan (cut at a word, 200 characters), else the description (behind its lead) or the tool's name, with no
  command, and that same why line after a blank line. A command is never in a title. The end of a prompt, by an
  answer, a cancel, a stop, the next day's look replacing a scout's, or a restart, withdraws a push still queued; a tap on one already sent
  is a 410. The tick queues under the lock that takes the prompt out of memory, so an answer either stops the push or
  finds its `push_id`.
- **Ask Claude** (`CaseBook._ask_action`) goes on every case's push when there is room under `ACTIONS_MAX`, a tool case's
  included, and on a fix's result push that isn't `worked`, when the agent is on and the page has a URL. Its `kind="ask"`
  code is minted per push and is no fix code: `case_fix_code` and `expire_fix_codes` don't see it, so it never reaches
  `detail` and outlives its case, for `ASK_CODE_TTL_S`.
- **A turn's result** pushes (kind `agent`, body `agent_why` or "open the case", title `Claude finished: <the case's
  title>` or `Claude failed: <...>`, `security` for a security note; `agent_why` is the first line of Claude's last words, as
  plain text: no marks of bold or code, what stands between backticks as written, cut at a word, `_why_of`) at the turn's end when a person asked for the turn `TYPED_PUSH_S` or more before it
  (`agent_asked_at`: *Whose turn it is*, in *Running Claude Code*), or when `agent_push_result` says to (`_wants_result`).
  A failed turn's body is always "open the case", since `agent_why` may still hold an older turn's. `agent_push_result` is 1
  when a tap on a push asked for the result (`look(push_result=True)`, also on a turn already running or waiting) and 2
  for a pick-up of an urgent or security note, which pushes only while the
  note is still open: Claude settling it is "no push". Both columns live only in the row, so a restart keeps them and the
  continued turn's end pushes; a good turn a restart finds in `closing` pushes (and clears the columns and the episode)
  at that start instead. They clear at the turn's end. A `limited`, resuming or restarting case keeps them, since its turn
  isn't over. A Stop or a second restart clears them with no result push: the first was asked for, and the second has a
  push of its own. There is no digest line per turn.
- With `fix_buttons = "view"` every button, Allow, Deny and Ask Claude included, is a VIEW link to `#case/<id>`.
- The digest goes once a day at `digest_at`. Its first lines had no push, so no size cut drops them: what the daily looks
  raised (`look_first`), `<host>: needs you: <title>` for each attention item opened since the last digest and still open
  (host order), then the hosts with no daily look (Triage, "A model that does not answer is told"), then one line for the
  items the looks closed since then (their close reason starts `resolved by the daily
  look: `), `Closed by the daily look: <n> (<host>: <title>; ...)`, the items joined by `; ` when that fits `LINE_MAX` and
  `see the page` when not; then `Claude waits for your answer:`, one line per prompt that had no push (above). Then open
  warnings, the daily look's own digest lines (`Daily look:`, host order, at most 8, then `… N more on the page`), inbox
  answers, the notes waiting for a person, the counts of what the local model kept quiet, and what cleared since the last
  digest. Until 2026-12-24 a look's `needs you` lines stood in the `Daily look:` section, which the size cut then took before
  any open finding: with two dozen findings open, none of its lines was left (the digests of 12-22 to 12-25 showed none). From
  the safe list
  (`SafeList.digest_parts`): "Fixed automatically", one line per run judged worked since the last digest
  (`safe_runs.judged`, the verdict time: the finding closing while the tool is still running is judged when the
  tool ends; a restarted run, at its deadline), and a finding leaves the cleared lines only while its fixed line is
  shown in that digest. A run whose tool ended `not confirmed` (an update retry that found its unit running, so it
  started nothing; a restart still going; output cut at the cap) keeps its line, with the tool's own words after it:
  `(not confirmed: <the words>)`, so a no-op reads as one. Most not-confirmed ends did start their work (a restart
  still going, a retry still running, output cut at the cap), so a digest that skipped them would drop real fixes; the
  words say which it was. The case's timeline ("auto-fix worked: the finding cleared") says the same, from the one
  `not_confirmed()` in `safelist.py`, and `hk safe` and the page show the same words: `entry_json` builds the last
  run's `reason` once (`run_reason()`), as `not confirmed: <the words>` for a run whose tool ran and said so, and
  nothing for a plain run. A run cut off by a restart has a stored reason too (it never reported), and shows no such
  words anywhere. A failed run's `reason` is its failure text, shown once after its result. A fix still pending at a
  digest shows as cleared there, and as fixed in the next.
  "Auto-fix paused" is one line per paused entry in every digest. From the scout (`CaseBook.digest_parts`), after the
  inbox: `Suggestions:`, each idea filed since the last digest by its title, security ones too, leaving out one
  that has closed since (done, dismissed or expired: it no longer waits), then `n more waiting`, the rest of what
  `suggestion_counts` calls waiting. `New on hosts:` is `Store.inventory_changes`' `new` of kinds `unit`, `container`
  and `binary` flagged `service`, on hosts in the fleet, at most 8 and `… n more`. A binary
  with a unit of its name new beside it is that unit: a service names its row by its unit, so it would read twice.
  Never packages, and a host's first run has no `new`. `Scout:` reads the newest scout case opened since the last
  digest, one still on from before it (no other opens while one is), or a look that closed `looked` since it, so a look
  that ends after a digest is said once in the next: its closing text's first line, `waiting for the usage limit`,
  `still running`, `failed: <reason>` (the reason being its last `agent` line but `started`), or the person's own
  words for a Stop or Dismiss (`stopped`, `dismissed: <reason>`), which is no failure. `status.scout.last_line` is the
  same answer, computed once (`_scout_said`). With
  `max_waiting` set and reached it starts `it has stopped filing: n are waiting`, whether or not there was a look; then
`withdrew n suggestions`, those closed `withdrawn` since the last digest. On a local
  Monday, `Tasks: n waiting`. A CVE has no line of its own here: it shows as an open finding. Over the size limit,
  cleared lines go first, then the open notes, then the look's, the fixed ones, the host lines, the suggestions, the
  inbox's, and last the open warn and fail lines: what a person can act on stays longer than what they can only know (a
  digest once kept 13 notes and cut the look to three lines); a paused line, the `Off:` lines and the `Scout:` and
  `Tasks:` lines are never dropped. No line is cut by a count of its own: each is whole or gone, with the count of what went.
  One kind of line has a length of its own: an inbox line over 700 characters (`INBOX_LINE_MAX`) is cut at a word and
  followed by `(case <id>)`, so that one long answer does not fill the digest; the case holds the whole of it. A host line's
  cut says no
  number (`… more in hk inventory --changes 1d`), since the list may end in a count of its own. `send_ntfy` makes the
  last cut of every push with `cut_marked` at `BODY_MAX`, so a digest whose never-dropped lines pass it alone ends in `…`.

### Secrets

`Config.secrets()` is the one known set: the triage key, every event token, the CLI token this start wrote
(`Config.cli_secret`), and every value in the files under `secret_paths`. Every redaction point takes it as `scrub.redact`'s `known` (pushes and the digest, stored case and
conversation lines, the triage model's door and its tool arguments, the first message of a Claude Code session and
the scout's, and the API's door), so a value added there needs no new call site. The redaction is built against
accidental leaks, with simple rules (the user, 2026-11-13: "We do not cover every possible way to leak it. if it is
getting complicated, drop it. Only build the simple stuff."); what it doesn't cover is in `docs/limitations.md`. Every
rule (the known values and the pieces of them a cut left, the private keys, the token rules, the value rules) looks at
the same text, never at another rule's result, and what `scrub.redact` hides is the union of their hits, hits that
overlap or touch one span (`scrub._spans`). So the rules have no order, and one pass is enough. That text is read with
its terminal codes out (`scrub._without_codes`: colours, cursor moves and the other CSI sequences, their ESC raw, as
JSON writes it or as the 8-bit CSI, the character set's name `tput sgr0` prints, the two-byte cursor and keypad codes
(`ESC 7`, `ESC M`, `ESC =`), window titles and links, and a colour
spelled out as `^[[33m`, `\x1b[33m`, `\e[33m` or `\033[33m`), so a value a code splits is whole there (grep `--color` on a
common letter, bat colouring a value in pieces). A text that holds a code is read once more with each code as a space,
so a code that is all that stands between a word and a key glues neither to the
other (a token right after a coloured word, a cursor move where a space would be); one that holds a window title or a
link is read as it came as well, for a secret in a link's address. Each hit is mapped back to the text.
A code inside a hidden value goes with it; every other one stays.

A **private key** in text is runs of base64 near its armour lines, whatever stands between the runs: a journal's prefix
or a quote mark on every line, a colour, JSON's escapes, another service's lines. So a key is found by a walk over the
runs (`scrub.key_spans`), and only the runs are hidden, never the text between them: each line of a log keeps its time
and its words, and the armour stays, so a reader sees that a key was there. A run is 12 or more characters of base64,
padding counted, with both cases (hex ids, sha256 sums and overlay2 paths are one case). It is a key's when it is within
`KEY_REACH` (4,096 characters) after a BEGIN line (an encrypted traditional key's `DEK-Info:` header met within it
carries the reach on: in `journalctl -o json` its first line stands four entries behind the BEGIN line); after a run that starts as every DER or OpenSSH private key does,
which is a key's too, so a key with no BEGIN line is found from its first line; or after a key's run of 48 or more, a
whole line (`KEY_LINE`; a key fingerprint in an ssh server's log is 43, and no key's line). An `=` that more base64
follows is no padding, so `Version=OpenSSL` is two short words. And the same way back from an END line, so the last lines of a key are found with no BEGIN
line. Any other armour line ends the reach, so a certificate after a key stays readable. The walk reads the text once
each way. What it costs: a word of 12 or more letters with both cases (`NetworkManager`) behind a line that names a
BEGIN line, or behind a key cut short, is hidden, and a path of 48 or more there carries the reach on from itself. Measured on throwaway keys of 23 types in every shape the tests print
them in (17 shapes, 6 narrower wraps, CRLF, JSON, JSON in JSON), 3 keys of each type: none of 104,350 lines showed 12 or
more characters.

Every rule that refuses a letter or digit before its match (`hf_`, `xai-`, `r8_`, `AQ.`, `sk_live`, the Nextcloud app
password, `pass`/`password` words, the `mysql -p` command) also takes a JSON escape there (`\n`, `\r`, `\t`), and the
password rules any run of backslashes before a value's quote (JSON inside JSON: `jq -c`, `journalctl -o json`, a grep over
a transcript), as claude-scrub does.

- **The door.** Every answer of the API is redacted where it leaves (`web._Handler._json` and the run stream: The page
  and the API), so the page, `hk`, `hk --json` and a Claude Code turn that runs `hk` all read `[redacted]` where a key
  sat in a log. The store keeps text as it came (a few texts are stored in another form: the table of every outside text's
  stored, served and drawn form, in Cases; and host notes, a person's own text, which are stored as the door shows them), for
  four reasons: the known set changes (a file added to `secret_paths` or a
  rotated key counts at once, also for text stored before it was known); one door, not every writer (dozens of writers
  reach the store, and a rule each writer keeps is one each new writer can lose); over-redaction can be undone (the
  exact line of a key file is redacted wherever it appears: take the line out of the file and the text is back); and
  storage redaction would not close the other path, since the same text sits in the host's own logs, which a turn can
  read directly. The cost: the store (root-only, folder 0700) and its backups hold a key that leaked into a log, as
  before. `scrub.redact` returns a string shorter than `scrub.SHORTEST` as it is, before any rule runs: the shortest
  text any rule can change, a constant, `KNOWN_MIN` (6), since every pattern needs more (its shortest match is 9; a test
  computes each rule's from the regex parser, which is private, so the daemon never imports it), which is
  exact (a test runs every rule on every short piece of the corpus) and spares the door the short strings an answer is
  mostly made of. The polled answers (`/api/status`, `/api/self`) go through a `scrub.Door`, which keeps the strings of
  its last answer and their redaction: exact, bounded by one answer, emptied when the known set changes, and held as one
  tuple `(set, strings)` read once per call, so a call never pairs a set with another call's strings. Measured
  2026-11-07 on a copy of the store with 142 made-up secrets, the daemon's CPU for one status poll: 4.9 ms with no door,
  35.6 ms with the door string by string (one 2 s `hk dashboard --watch` 64 CPU s an hour, two 128, over the housekeepd
  card's 120 warn), 5.1 ms with the memo (one watch 9 CPU s an hour, two 18; 12 and 25 when every card changes once a
  minute). The first poll after a start, or after a key file changes, costs the full 35 ms once. A pending prompt's
  `differs` (the door applied to its text again with today's secrets, so a key added later counts) is kept per prompt and
  per known set, and recomputed only when either changes: a pending 200 KB Write cost 70 to 97 ms of CPU on every status
  poll and every case view before (measured 2026-11-07 with 40 made-up secrets, five runs), 2 to 3 ms after.
- **The local model.** It is sent only what the triage door redacts (`Triage._redacted`: every message as sent, title,
  evidence, notes and tool output). Of what it chooses, only a belt tool's arguments leave the host (audited
  2026-11-07, every core tool): the belt is the read-only card tools whose `triage` isn't false (`gpus`, `guests`,
  `host`, `housekeepd`, `security`, `updates`) plus `journal` and `unit-status`. Their arguments (`journal`'s `unit`,
  `since`, `grep`, `lines`; `unit-status`'s `unit`; the host, a configured one) go on an ssh command line to a watched
  host, never to the internet. `gpus` asks only the model servers on the host's own loopback, with no argument, no key
  (one that wants a key shows as `wants an API key`) and no redirect followed. `cve`,
  the one core tool that goes online (OSV), is off the belt (`triage = false`) and takes no model argument; `inventory`
  is off it too. A fix the model proposes runs only on a person's tap, on the case's own host. The model's run arguments
  still go through `scrub.redact_tree` before the run (`Engine.run_now`, for every run that names a case: triage's reads
  and a Claude turn's `hk read` and `hk run` alike), so even a value a model wrote out can't leave; a test pins it. A
  person's own run, which names no case, goes as typed. A site tool added to the belt is the site's to audit the same way.

- **Reading.** `secretfiles.SecretFiles` reads every regular file under each path, as root. A symlink to a file or a
  folder is followed (the operator put it there, and a followed link can only add values to redact); a folder met
  twice, by a loop, is walked once, by (device, inode). Text is UTF-8 (a BOM is dropped, a byte that isn't UTF-8 costs
  only its own line); a file with a NUL byte is "not text".
- **Which values (`secretfiles.values_of`): no format is parsed for secrets.** Format parsers were tried first and
  every review found another format they got wrong (YAML `name:` headers, URLs, paths and the word `password` under
  secret names, JSON numbers under `token_*`). The rule is the same for env, toml, yaml, json, ini, netrc and a bare
  key:
  0. *Public material out first* (`secretfiles._PUBLIC`, one pattern): a certificate, a certificate request, a CRL or a
     public key in its PEM armour, and an SSH public key after its type's name (a `.pub`, an `authorized_keys` or a
     `known_hosts` line). Stored, it would hide the same public text wherever it shows. The rest of its line is still
     read for keys and named values (steps 1 and 2: a token typed as an option is a value), but the line is no value
     whole, so a key's comment (`alice@laptop`) or a known host's name stays readable. Public material in another form
     (a `.ppk`'s public lines, a PKCS#7 bundle, RFC 4716) is stored like the rest of its file: hidden, never a leak.
  1. *Shape, anywhere.* Every run of `[A-Za-z0-9+/_-]+=*` that passes `scrub.key_shaped` is a value (runs split at `=`
     but keep trailing padding; `\n`, `\r` and `\t` escapes become line breaks first, so a PEM in JSON works), and so
     is each key-shaped `/`-part of a run, so a webhook token cut out of its URL is still caught.
  2. *A name.* The value after a name that matches `scrub.KEYWORD` or the password family (`password`, `passwd`,
     `passphrase`, `passcode` anywhere in the name; `pass`, `pwd`, `pw`, `pin` as whole parts) counts at 8 characters or
     more: the quoted string, the rest of the line, or the part before the first `,` or `}`. Each pair is found by a
     lookahead, so a later pair on a line (`{"port": 5432, "password": "..."}`, flow YAML) is seen. An address, a path or
     a placeholder, judged by its whole shape (`_NOT_A_SECRET`), is not a value, and a digits-only value counts only
     under a password-family name (`token_expiry: 1793520000` is a time).
  3. *Lines.* Every line is a value whole (exact), except a line public material was taken from (step 0), a comment, a
     `[header]`/`[[header]]` line and a YAML `name:` header; a one-line file counts whole whatever it is. The password
     after `password` on a line made entirely of netrc's words counts, and so does the last field of a `.pgpass` line,
     as written and as libpq reads it (each `\x` as `x`: `\:` is `:`, `\\` is `\`).
  **Key-shaped** is one function, `scrub.key_shaped`: a value one of scrub's token rules matches whole (a short `AIza`,
  `glpat-` or `dckr_pat_` key may have a `_` or `-` every few characters, and so no long run), or 16 or more characters
  of `A-Za-z0-9+/_.~-`, padding counted, with a run of 12 or more letters and digits that has both a letter and a digit,
  and no name's end (a dot and 1 to 18 letters or a punycode label, then the end, a dot or a `/`: a host name, a file
  name, a host and a path). The reasons for the numbers are beside them in `scrub.py`. A key with dots (a JWT, a Discord bot token) is known whole
  and by each of its parts that is key-shaped.
  *Measured* on a made-up corpus of 31 files, 39 secrets and 38 log lines (`tests/hk_secret_corpus.py`), against the
  parser it replaced (`hkcore/secretfiles.py` at 58b2bb6):

  | rule | code lines | logs wiped (of 38) | secrets missed (of 39) | cut pieces left |
  |---|---|---|---|---|
  | parse each format (58b2bb6) | 78 | 13 | 4 | 1 |
  | format-free | 32 | 1 | 4 | 0 |

  The one log it wipes is the exact line of a file (`PGHOST=db.internal not reachable`). It also catches 100% of
  password-manager passwords in every form tried (bare, `password =`, one-line JSON).
  **Known limitation** (approved 2026-11-07, `docs/limitations.md`): a password marked only by its section or parent
  (`[passwords]` then `forgejo = Summer2024!`; YAML `secrets:` then `  db: hunterhunter`; JSON
  `{"passwords": {"db": "..."}}`), a value that is not key-shaped under a plain name (`note = P@ssw0rd-2024`), and an
  8-character base64 `auth` in a docker config. The exact line is still known. `test_known_limitation_what_the_rule_still_misses`
  pins them.
- **The floor.** A value under 8 characters is left out (`MIN_CHARS`): 8 is the shortest password services accept and
  the floor NIST SP 800-63B-4 (2025, Password Verifiers section) sets for a password used only with a second factor (15 for one alone);
  what is shorter in a key file is a label (`default`, `true`, a user name) that redacting would wipe from every log. The triage key and tokens keep scrub's own `KNOWN_MIN` of 6.
- **Cut pieces.** A cut (`cut_bytes`, a `[:n]`, `head -c`) can leave part of a value that no longer matches it whole. So
  each form of a key-shaped known value (below) is looked for by its first 16 characters and, the text read backwards, by
  its last 16, and what agrees from there on goes with them (`scrub._cut_spans`). It is hidden when the side that was cut
  ends there: no key's character (`A-Za-z0-9+/_-`) right after a start, or right before an end (the letter of a JSON
  escape, the `n` of `\n`, is none). The other side is not asked, so a start behind a URL's path and an end before `/x`
  are hidden, and so is a cut of a form (percent-encoded, PHP's `\/`). 16 is the shortest key-shaped value, and longer
  than what every key of a vendor starts with (`sk-ant-api03-`), so a doc or a rule's own line that names that start
  stays readable. A password hash's parameters are public: its start counts from 16 characters past them. A `NAME=value`
  line is a value too, but is not key-shaped, so the variable's name is no piece; nor is a phrase or a host name.
- **Known values as writers write them.** A known value is looked for in each form one writer gives it (`scrub._forms`):
  as it is; in JSON, its non-ASCII letters escaped or not, `/` as PHP escapes it, `&<>` as Go does, as .NET does (`+` as
  `\u002B`), and JSON inside JSON; with non-ASCII letters as PyYAML escapes them (`\xE9`); in a URL, a path, a form or
  `encodeURIComponent`, or a browser's form (`~` as `%7E`), the hex in either case; in HTML, its quotes as Python, Go
  (`&#34;`), PHP (`&#039;`) or XML (`&apos;`) writes them and `+` as Go's templates do; in Python's repr and `ascii()`;
  as a shell writes it (a quote inside single quotes, typed or as `shlex` does; in double quotes, as `declare -p` and
  `export -p` print; `printf %q`); and with a quote doubled, as SQL, YAML and CSV write it. Each is a plain string search,
  so the cost follows the text's length whatever it holds. A value of letters and digits has one form.
- **Cuts where text is stored.** A cut half of a token no longer matches its rule, and a value whose label was cut away has
  none. So text that is cut before the door (a capture's excerpt, a fix's or an auto-fix's output and its reason, a group's
  evidence, a look's or a review's evidence, a note's title, a teach line's quoted title, a rule's words, a fix label's
  value, an image's alt text, a tool line over 4,096 characters, the triage's own short cuts) is cut as the door shows it,
  with the config's known values: `scrub.part` reads the text with `CUT_REACH` characters on each side of the part that is
  kept, and hides in it all that is hidden there, a secret the cut falls into too (`scrub.head`, `scrub.cut` and the
  triage's `cap_output` are made of it). A text that fits is stored as it came. 16,384 characters are over an RSA-8192 key
  printed in journal lines (11.2 KB, about 12.9 KB at the longest host name), so such a key is seen from its BEGIN line; the
  cost follows the limit, not the text.
  `test_a_cut_at_any_offset_of_any_rule_keeps_what_it_keeps_hidden` pins it for every rule, at every offset, both ways,
  plain, JSON-escaped, colour-coded and CRLF.
  One cut comes before all of these, on the host that is read, where no value is known: the `journal` tool cuts a line
  over 1,000 characters at its last space or tab when that lies in the second half, so a key across the cut goes whole.
  A line with neither there is cut where it is.
- **Changes.** Each `secrets()` call walks the paths and stats each file (about 0.15 ms for 30 files). A file is read again
  only when its path, inode, mtime, ctime or size changed, so a key added later counts at once, without a restart; and one
  that could not be read is asked again at each call, so a moment out of file descriptors costs its key no longer.
- **Nothing read is ever written anywhere.** A path that can't be read is one stderr line naming the path and the
  reason (the OS's words, or `not text (N files)` for the files with a NUL byte under that named path: one line and one
  note per named path, not per file, so a pass store or `.git` under the folder adds one), said once until it changes.
  The start log has `secret paths: <paths> (<n> files, <n> known secrets in all)`; the file count makes a huge linked
  tree visible.
- **A missing path warns, and doesn't stop the start.** `load_config` refuses a relative path or one with a
  wildcard (`~` is root's home), but keeps one that doesn't exist: refusing would leave the fleet unwatched, and a
  missing folder has no values on disk to leak. `Config.secret_problems()` lists every path that can't be read now (a
  missing path, a folder that can't be listed, a file that isn't text), `self_stats` gives them as `secret_paths`
  (`path`, `reason`: never a value), and the housekeepd tool's `judge_self` warns `secret-path:<path>`: "nothing in it is
  redacted until it is back". A "not text" file is a note, so a binary key file doesn't keep the card amber. The key is
  read in any case and spelling (`secret_paths`, `Secret-Paths`, `secret_files`, `secret_folders`), all of them
  joined, so a misspelt key never drops the list.

## The page and the API

`web.py` serves HTTP/1.1 on a unix socket that only root can reach (folder 0700, socket 0600). At the socket's own path
only a socket is ever removed (a dead one of an earlier run, replaced at start): anything else there stops the start
with its path named, and is kept. `tailscale serve` proxies to it. A connection silent for `IDLE_S` (120 s) is closed:
longer than the proxy's 90 s idle keep-alive, so the proxy, not this server, closes the connections it keeps spare. An
optional loopback TCP listener serves only `/api/health` and `/api/events`. When its address can't be had (another
program holds the port), the daemon runs without it, logs that, tries again every minute (`EVENTS_RETRY_S`), and the
housekeepd card warns (`events`, from `/api/self`'s `events_error`). Meanwhile a post fails, and what happens to the
event is its sender's rule: firewatcher pushes an `always_notify` capture itself and keeps the others in its folder and
journal.

Each listener holds at most 128 connections (`CONNECTIONS_MAX`); one more is answered 503 at once. The unit's
`LimitNOFILE` covers both and every run (its reason is beside it), so callers never take the files a run needs. A caller
who isn't let in is answered before its body is read, and its connection ends within a second (`LINGER_S`: time for a
body already on its way, so it reads the answer and no broken pipe); only a known one's body is waited for (`_let_in`).
After a chunked body the connection closes whatever the answer. A refused request's journal line holds at most 200
characters of its request line (`LOG_LINE_MAX`, cut after a whole piece: the redaction reads it after the cut), and
`send_error` answers the status's phrase alone.

`/api/health` answers 200 `{"ok": true}` while `Engine.health` is "", else 503 `{"ok": false, "why": "<its words>"}`.

**Who may act as the user:**

- a request with the CLI token, a file only root can read, which `hk` sends, on the socket itself: one that carries
  `Tailscale-User-Login` or `X-Forwarded-For` came through the proxy, where the token counts for nothing; or
- one whose `Tailscale-User-Login` is `user_login` and whose last `X-Forwarded-For` entry (the device serve saw) is
  in `page_devices`.

serve stamps every untagged device with its owner's login, so on a tailnet of untagged servers any process on any
of them would carry the user's login. The device list is what keeps them out. A refused device gets a 403 that
names its address.

**POSTs.** Every POST must be `application/json` and must not come from another web origin (`Origin`,
`Sec-Fetch-Site`). That stops browsers. Other clients send no such headers, so a page run of a tool that takes a confirm
(`changes` or `needs_confirm`) must also carry the **run code**: a secret made at each start that only `/api/status` hands out, to page
callers. `hk` needs no code. The push button's `/api/fix/<code>` runs exactly one fix, once (409 while an auto-fix
holds its problem or another tapped fix runs for it, and the code is kept), and an offer's `/api/safe/<code>` approves exactly one offer, once.

**A metric's history.** `GET /api/history?metric=&host=&since=<duration>` (or `from=&to=`; 24 h when neither is given)
answers `{metric, host, points}`. A metric no host has is a 404, whether or not a host is asked, and so is a host
nobody knows (neither configured nor with any history stored; a name is read in any case): `points: []`, "no data" in
`hk`, is said only of a metric that is there and has no sample in that time. `GET /api/metrics?host=&prefix=&since=`
lists the names, each of the three optional: `{host, metrics, hosts}`, `hosts` saying who has each. `hk history` with
no metric prints that list for the last 24 hours, the time a read of one shows when it names none: the throwaway
mounts of a year would bury the names in use (1,981 names against 189, measured 2026-12-26). Both prompts name it,
since a turn that guessed a name took "no data" for an answer.

**The inventory.** `GET /api/inventory?host=&kind=&q=&literal=&changes=<duration>&limit=` takes no tap and no code. It
answers `{"rows", "total", "capped", "counts", "overview", "left_out", ...}`: the open rows (named columns: `host`,
`kind`, `source`, `name`, `version`, `flags`, `first_seen`, `last_seen`), all of them, or at most `limit` when the reader asks for
fewer (a whole number above 0; no default since 2026-11-07, when the old 2000 already cut a real host), how many matched, whether some were left out, and every host's counts by kind whatever the other filters. A
read that asks for no words and no kind is the overview, and says so: `overview` is true, `kinds` are `OVERVIEW_KINDS`
(every kind but `package`, whose thousands would flood a bare read) and `left_out` names what was left out. With
`changes` it answers `{"changes", "total", "capped", "since", "reads"}` instead: `Store.inventory_changes` over that
window, newest first, cut to `limit` like the rows. Both answers carry `reads`: for each host asked (the one named, or the whole fleet),
`{"host", "at", "base", "age", "base_age", "state"}`: when the inventory tool last stored a whole run of it and its first
(`Store.inventory_reads`; a run that isn't whole is no read, since it can't say what is gone), and `state`, which the
server settles from the window (`_read_state`, so no client compares times): `never` (no whole read), `late` (older than
`READ_LATE_S`, a day, the tool running every 6 hours, or older than the window's start: nothing was read inside it), `new`
(the window starts before the host's first whole read, and before that nothing can show as new) or `fresh`. The rows
answer has no window, so for it only `never`, `late` by `READ_LATE_S` and `fresh` apply. A client says "nothing changed"
only of a host that is `fresh`. Both answers carry the `host`, `kinds` and
`words` the read settled on. `kind` is a comma list, in any case, singular or plural. With `host` empty, the first word of
`q` that `find_host` knows becomes the host and leaves the words, in both answers, so no client decides what names a host
(`literal` on: no word does; `host` set: it is that host and every word is a word); each word left must be in a row's
name or source, at most `WORDS_MAX` (64) of them. Only the hosts in `hosts.toml` are read: a host that was taken out keeps
its rows in the store, unread, is not in `counts` or `rows`, and `host=` naming it is `bad_host`. Refusals are 400 with a
`code`: `bad_host`, `bad_kind`, `bad_limit`, `bad_duration` (a number too long to be finite included), `bad_words`, `bad_literal`.

**Talking to Claude Code** (`_agent_routes`). What needs the run code from a page: `POST /api/ask` (`{text, case?}`,
`{case, look: true}`, or `{finding}` with or without `text`: a finding's `id` from the status, its case found or opened by
`Engine.finding_case`, and the no-words start unless there are words; 202 `{case}`; `case` and `finding` an int or digit
text; words win over `look`; 400 for both `case` and `finding`, 404 for a finding unknown or closed, 503 with the reason and
no case opened with the agent off),
`POST /api/ask/<case>/stop`, `POST /api/scout` (a look now, `AgentRunner.scout_now`: 202 `{case}`, 409 code `running` with
one on, 503 code `agent_off`), and
`POST /api/prompts/<id>` (`{allow, message?, answers?}`). That last one is what a fake ntfy button would aim at, a small
integer and a body of its choosing, so it needs the code, and `allow` must be a JSON bool: `{"allow": "false"}` is a 400,
never an Allow by its truth. `answers` goes to `AgentRunner.answer` untouched, and its `ValueError` is the 400's words. A
push's buttons carry a one-time code instead, and read and ignore their body: `POST /api/ask/<code>` (a code of kind `ask`
in `fix_codes`, issued only in pushes and never in `detail`, one look at its case; with the agent off it answers 503 and
the code is kept) and `POST /api/prompt/<code>/allow|deny`, whose word in the path is the whole answer. Refusals: 400 for
what can't be read, 404 unknown, 410 used, expired or no longer waiting, 413 over `TEXT_MAX` (16 KB, in bytes), 503 with
the reason when the agent is off. Never 401 or 403 beyond the run code and the device checks that every route has,
because `hk` reads those as a bad token.

**The door.** Every JSON answer leaves through `_Handler._json`, which sends `scrub.redact_tree(value,
config.secrets())`: every string, dict keys included, redacted (two keys that redact alike stay two, `[redacted]` and
`[redacted] 2`). That covers success answers, `_Reply` errors (which can quote a request) and the loopback listener's
two routes. A run's stream (`_run`) is redacted as it streams (`_LineDoor`), with the current known set asked for each
piece of output (`Config.secrets()` re-reads the key files only when one changed, but each call walks the folders and
stats every file: 0.38 ms for 300 files), so a key that joins a secret file mid-run counts from the next piece; whole
lines go out as they come, and nothing is held back but a line's unfinished end. The sent pieces, joined, are
`scrub.redact` of the whole output, but for what only a private key's END line says: scrub's one rule that spans lines
is the walk over a key's runs, and `scrub.redact_next` takes how far a key still open reaches past the lines before
(`left`) and gives it for the next ones, so a key is followed from its BEGIN line or from a first line that marks it (a
DER or an OpenSSH key's; not a PGP or an encrypted traditional key's); the lines before an END line are out by then, so
a key that shows neither may show live (`docs/limitations.md`). The `done` line goes
through `redact_tree`. Nothing else reaches a reader: `hk` and its `--json`, the dashboard, the page and the housekeepd
card read only the API, so the page, `hk` and a Claude Code turn get one answer. The store keeps its text raw (see
Secrets, The door). `send_error` (http.server's own, for a bad request line) quotes no stored text, and
`/out/<run>/<image>` serves only PNG and JPEG, the two kinds `images.ImageFilter` writes by their magic bytes. No run
has a folder of its own to write into (the runner sets no `HK_OUT`), so no tool's file is served outside the door.

**Round trips through the door.** A client sends back three kinds of text it read. Host notes are stored as the door
shows them (`CaseBook._store_notes`: a save, an append and a Noise or Should have pushed line alike), so what is read is
what is stored, and a text that was read and edited is saved as it is; a secret typed into notes is not kept, only its
`[redacted]` (the user, 2026-12-24, "Yes, part by part (Recommended)", to a question that said so). A whole save (`POST
/api/notes/<host>`, the page's Save and `hk notes HOST --set`) carries `read`, the notes the client was shown, next to
`text`: one text, or a list of texts. The save is taken when the notes read as one of them, each as the door shows it;
otherwise the answer is a 409 `stale`, "the notes or a secret changed since you read them: reload the notes", so a line
appended between the read and the save is never lost. The page sends the text it read and, each once, every text it has
sent since that may be stored with no `notes` back (no answer, a server's error of 500 or up, a 200 without them), so
after a save whose answer was lost the next one is taken, whatever was typed since. A refusal (400, 409, 413) is an
answer that stored nothing and adds nothing: a list of refused texts soon passes what the route reads. The 200 answer
carries `notes`, the notes as stored: the page starts that list anew with it, and replaces its text by it when the
person didn't type on meanwhile. A save with no `read` is taken as it is. `hk notes HOST --set TEXT --read FILE` sends
the notes as `read` when FILE (`-` stdin) is what `hk notes HOST` prints for them now, and FILE itself otherwise (so a
change since is a 409); without `--read` it sends the notes as they are now. `hk notes HOST --append` posts only the new
line to `POST /api/notes/<host>/append`, added at the server, whose answer carries `notes` as a save's does. Both say so
when what was stored is not what they sent (part of it hidden). (Until 2026-12-25 the store kept a secret typed into
notes, the GET showed it as a numbered marker, and a save put it back: docs/lessons-full.md, "Notes are stored as they
are shown".) Expected's item key and a run's `for.key` are tool-chosen and hold no secret.

**What a person approves is what runs.** No client gets a prompt's raw command any more: the door would redact it into
`shown`. A prompt the door changes carries `differs` and `allow_why`, the server's sentence (`agent.ALLOW_WHY`, the
same on every client; `""` for a question or a prompt that doesn't differ), and the runner refuses its Allow at the
source (above). A tool proposal whose files, file paths or name hold what the door would redact is refused at `propose`
(a 400 naming the file and the line where the first change starts, or saying the path or the name does, never the
value), since the review shows all of it through the door and Approve would install the key. Approve checks again
against today's secrets (a 409, the proposal stays open), since a key may have joined `secret_paths` since the propose. A fix button needs no such check: a button whose label the door changes shows
`[redacted]` before it is tapped, and no tool writes a key into a unit or step name. What would run is drawn
by one function, `agent.visible`, for `shown` (a Bash or other tool's, not a plan or a question's words):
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
by every client, so its prompts carry `shown` cut to 400 characters with `cut` true; a cut prompt is a
link to the case, never an Allow. There is no `plan` field: a plan prompt's `shown` is the plan. `need_you` adds one for each
closed case with an open prompt (an open one is counted by `needs_you`), whatever number of prompts it has.
`?after=<line id>` on a case returns only newer lines and no `evidence`, and its prompts are cut like the status's
(`shown` at 400 characters, `cut`), since a poll is not where a command is read: whoever shows a prompt on
the page fetches the case without `after`, once per new prompt id, cut or not, for the whole of it (`hk` needs the fetch
only for a cut one). A blank `after` means none, and anything but a line id is a
400. The journal gets a request's line only when its status is 400 or more (`_Handler.log_request`), so no poll is
logged, whatever its path or query.

`Engine.dismiss_cases` is what the Dismiss tap calls (`dismiss_case` for one id): `cases.dismiss`, then `agent.stop_turn`
out of the case's locks, for each case this tap closed while it was open. So a Dismiss that closes a case during a turn
interrupts it and voids its prompts, and one that closes a `queued` or `limited` case cancels it, so a case a Dismiss
closes can't spawn later. A Dismiss on a case that had closed already (the note of a settled capture) leaves its turn,
or an Ask held or queued there, alone: an Ask on a closed capture is a look the user asked for, and dismissing the note
says "I've seen it", not "cancel my question". A finding's case refuses Dismiss (but a tool's note's, below, and a
person's own look, whose Dismiss closes it and stops its turn) and its turn goes on, and a finding that clears closes the
case and leaves its turn running.

An event's note (its finding, kept `EVENT_KEEP_S`) and its capture case end apart: the case settles by itself once triage
has decided, minutes in, while the note stays for the day. A person's end of the case takes the note too: `dismiss_case`
and `resolve_case` (the word, a capture has no check) call `Engine._close_note` under the engine's lock, which closes the
open note as an expired one closes (`_close(..., resolve=False)`: no push). `CaseBook.event_note` is the note while it is
open, and a capture that has closed keeps taking Dismiss while it has one (`taps`; `dismiss` adds a `dismissed` line
`its note dismissed by the user[: <reason>]`, keeps the close reason and returns True). The status's `dismiss` on a
finding with a case is `CaseBook.dismisses_note` (a caseless tool note's is `cases.note_refused`, below): the page's Dismiss
on the note posts `/api/cases/<case>/dismiss`, and `hk status` names the case (`hk case <id> dismiss`), so the note, the
case page and `hk` take one path. Two taps: the second finds
case and note closed (`already`); a note that expired meanwhile closed its case with it, so it is `already` too. Noise and
Should have pushed close nothing, and the case closing by itself (settled, no verdict coming) leaves the note: the note is
the day's record of what happened (a finished capture kept quiet whose alert was told leaves none, above).

**Dismiss on a tool's note** (the user's pick of 2026-12-01, "Until it goes", which reverses the known limitation that a
note from the update run can't be dismissed): an open `note` of a card or a detector (`cases.note_refused`, the one rule)
takes Dismiss, and it holds for as long as the tool reports the note in the same words and at the same level. The state is
the link the store already has: Dismiss closes the note's case `dismissed` and leaves `findings.case_id` pointing at it, and
`CaseBook.note_dismissed(f)` reads "an open note whose linked `finding`-source case closed with a reason starting
`dismissed`". `Engine._shown` leaves such a note out, so the status (its findings, the verdict's note count, each card's
and section's colour, and so `hk`, the TUI and the digest) and `fixable` (the look's numbered findings) don't see it;
`_card_text` drops its line from the card's markdown (matched on its ident and words, as a baseline-ruled security line is
dropped: `drop_status_lines` now asks about every status block, the finding carrying its block's kind); and the daily
look's evidence leaves it out of the host's open findings, while its closed case, among the host's recent cases, tells the
next look it was dismissed. `Store.thin` keeps a case an open finding points at, so the record lasts as long as the note.
`Engine._observe` lets go of the case (`case_id` to NULL) when a run reports the row in other words or at another level,
so a newer kernel, a new count or a note turned warn is counted and coloured again, in the digest and on the page (its age
runs from its first sighting: the row is the same); and a detector's note opens no new case while it is dismissed
(`_observe` asks `closed_by_user` after that let-go, so other words open one). A row that closes (two runs without it)
keeps its link, which nothing reads for a note once the row is closed; a later report is a new row with no case. No new column, and
nothing pushes: a `finding` case is decided `none` when it closes, and a detector's is decided `digest` at its deadline,
or `none` by a Dismiss that comes first. Not a warn or a fail (no Dismiss, as the pick says), a security finding (it pushes, and Expected or its clearing ends
it), a hog (the model decides whether its case pushes, and its words name a percentage and a pid that change with the
sample), or an event's note (its capture's Dismiss closes it, as above).

A note's case, when it has one open (a Look into it, a detector's), takes Dismiss on the case page, in `hk case <id>
dismiss` and on its row (`CaseBook.tool_note`, which `_dismiss_refused`'s `note` lets through; Resolve passes no `note`:
its word would close a case whose finding goes on). Only a case of a kind that never pushes counts as a note's: a rule case
that holds an auto-fix failure's push stays at a fail's rules after its finding dropped to note, and no Dismiss may close
it before the push. A second Dismiss of a note's case answers `already`. A note with no case has a Dismiss on its row too,
which names the finding: `Engine.dismiss_finding` (`POST /api/findings/<id>/dismiss`, `hk dismiss --finding N`, the
page's and the TUI's row; its answer names the note's host and words, which `hk dismiss` prints). A warn's or a fail's
row is refused first (`note_refused`), whatever its case takes, as the status's `dismiss` says: a person's own look at it
is dismissed on the case, and the finding stays. It goes through the finding's case when that is open (`dismiss_cases` asks the case's own rule, and its refusal comes back) or is a closed one
that still stands for the note (a second Dismiss answers `already`); with no case, or any other closed one, it asks
`note_refused` and then opens the `finding` case a Look into it would (`open_for_finding`: decided, no triage, never
pushes) and dismisses it at once, so every Dismiss of a note is on record under Closed. The status's `dismiss` on a row
is `Engine._dismisses`: `note_refused` for a row with no case, `CaseBook.dismisses_note` for one with a case; the page
posts the case route when the row has `cases`, else the finding route, and `hk status` prints ` [finding N]` and one line
naming `hk dismiss --finding N` for a note with no case. A dismissed note can't be shown again before it changes or goes:
Dismiss has no Undo, here as for a capture's note.

**One clock.** Every time the page draws is on the hub's clock, since the server's own words are ("since 14:05", a
verdict's "the 03:00 run"), and the phone may be in another zone: a time in the timeline and a chart's axis are read by
one function (`wall`, web/chart.js, `Intl` in the zone the server names), and nothing asks the device's own zone. The
status and a case's detail both carry `zone`, as a case opened from a push can be drawn before the first status. An age
("2 h ago") needs no zone. `hk` runs on the hub.

A fold: `engine.fold_notes` makes the event notes that take Dismiss and read the same (tool, host and the text as shown, which
holds what became of each push) one row at the first one's place, its text ending ` ×N since 14:05` (the first note's
local time, `yesterday` before it when that was the day before today and its date (`2026-03-07 23:30`) for any other day,
since a night the clocks go forward holds two dates in a note's 24 h: words that never go stale between polls), its `since` the
newest note's (so a repeat a minute ago reads as now) and its `cases` listing every note's case; every finding carries
`cases` (`[case]`, or `[]` with none). The verdict's `notes`, and so its words on the page, in `hk` and in the digest's
title, counts the rows after the fold, a fold as one note: it is the count of what the reader finds listed, and a fold's
own `×N` says how many it stands for (a terminal view of one host counts that host's rows the same way). The page's
Dismiss posts `/api/cases/<id>,<id>,.../dismiss`, and `hk status` prints each fold's own `hk case 12-13,15-21
dismiss` under its row (hk folds nothing itself: it shows the server's rows). hk expands the list it prints (joined
from every piece when pasted unquoted, and a single note's tag, `[case 41]`, is the id as it is, for every command that takes one, and refused before anything is built when it names more ids than one request
line carries, http.server's 65,536 bytes). That route is `Engine.dismiss_cases`, which checks every case
first under the engine's lock (it exists; `CaseBook.dismiss_refused`; and in a list of several, it is a note of the first
one's fold, `_fold_of`: a capture with the same source, host and title, so a range typed across a fold's gaps can't take
another note, or the push it waits for; the refusal names the stray case), then closes each case and note under the
lock, once: a note that expired meanwhile, or a second
tap, lands in `closed_already`. `dismiss_case` is the same for one id. A turn stops only on a case the tap closed: a
Dismiss of a note whose capture had settled leaves a Claude turn on it running, and an Ask held or queued there (Ask
Claude on a closed capture is what the button is for), and so does a Dismiss of any case closed already.

**Events.** `POST /api/events` takes a bearer token from `[tokens]`; the token's key names the client. The event is
stored and opens a capture case. If it cannot be stored the sender gets an error and can push on its own. Past
`EVENTS_DAY_MAX` (5000) events of one client in 24 hours the next are refused (429), so a sender gone wrong doesn't fill
the store, and the housekeepd card names the client for a day after the last one (`events-refused`, from `/api/self`'s
`events_refused`), since firewatcher pushes only an `always_notify` capture itself. The event's
host is the one the client stands for (`Engine._client_host`): the watched host its name names, whole or before its last
`-` (`vps-firewatcher`), else the client's own name, a key in the root-only config. The `host` in the payload decides
nothing, so no event speaks for another host and no header ever prints a sender's free text. The case's first line says
who sent it before any word of the sender's, and quotes the host as sent when that is another: `opened: capture from
vps-firewatcher (host as sent: "web1"): <title>`.

**Prompts on the page.** `promptEl(p, where)` draws the server's `say` and never rebuilds it. On a case page `p` is the
whole one from the detail, and a `<pre>` set as text holds `shown` (the command, or a non-Bash tool's whole input), never
cut, with the server's `mark` when it holds escapes and its `allow_why` when it differs, in which case it has Deny and
its reason box and no Allow; `description` goes under it, labelled as Claude's, and under that the server's `why`
(why Claude Code asked, drawn as a text node: `prompt-why`). Needs you draws the status's copy:
what it shows is what runs only when it is neither `cut` nor `differs`, so only then is there an Allow, and a cut or
differing prompt (`Deny it on the case page`), a question and a plan are a link to the case, and so is every other row (Open the case). There each row
leads with the case's host and title (`title`, the server's), so the reader knows which conversation Allow is for, and a
waiting case with prompts has no case row of its own beside them. Its
rows are kept by prompt id, so a reason being typed survives the poll, and one just answered stays for one more poll to
say what became of it. A prompt's taps are held like any other's (A tap lands only where it was meant), on both pages,
so a double tap can't answer the next prompt unread. The answer is
`POST /api/prompts/<id>` with `allow` a JSON bool and `message` when a reason was typed; a 410 says `already answered` and
redraws. A question sends `answers` of `{question: label | [labels] | {"text": text}}`, one per question: a typed text and
a chosen option are exclusive. A question and an option are drawn in the server's `shown` and sent in their `question`
and `label`, the words the server matches. A plan is text-only markdown, and a fenced block in it (or in Claude's words) wraps like a command, so no line's tail is
off the screen above Allow. Deny is on a question too, so one can be declined; the box over it then says "if you don't
answer".

**The review on the page.** `reviewEls` draws a `tool` case's `proposal` above the rest: `words`, `notes`, `undiffed`,
`facts_words` (amber where `warn`), `follows`, the diffs (added and removed lines coloured, on every wrapped row; a
line that only starts `+++` or `---` is code, and only a header pair followed by a hunk's `@@` is not), every file
folded by file with its line count, each `<pre>` as text (`el()`) and wrapping (`pre.tool-out`), so nothing in a
proposal is markup and no line runs past a phone's edge. The element stays while the proposal is the same.
Every `<pre>` of code is drawn a line at a time with its number in the margin, so a wrap and a newline never look alike.
Approve confirms once, with the server's words, and says the server's `note` when the tools did not load (`loaded`
false); Reject sends an optional `reason`. The other taps are the server's `taps`
and the page has no check by kind, which is why a tool case shows no Dismiss. `toolEl` has the switches, `POST
/api/tools/<name>/disable|enable|remove`: Turn off and Remove confirm once, Remove only with `layer == "agent"` (its
confirm names what it turns on again, from the tool's `replaces`, and says so only when there is one; a remove that
did not load says the server's `note`), and a tool
that's off shows `off` and has no Run form. `tools_off_line` is one line under the verdict, as the server wrote it.

**The logo** is an h that is also a house, with a light at its top right (`web/icon-*.svg`). `setIcon` gives the tab and the header the light the verdict's tone has, and grey before the first status, after a failed poll and when status is late (`noStatus`): then the tab's title reads `No status · Housekeeping` and the verdict's words are muted under a grey dot too, so an old "All good" is never read as today's. A home screen icon can't change, so `web/apple-touch-icon.png` is fixed at green.

**The home page, read at a glance.** Top to bottom: the header (the logo with its light; Tools, Safe list, Shell), the
banner when the page can't tell, the verdict, the off tools' line, the Claude Code sessions, the ask box, what needs you,
the notes, the suggestions, the cards, the cases, the tools. The verdict is the first line read because it answers the
question the page is opened with; it stood under the sessions and the ask box, two thirds down a phone's screen (551 of
844 px with twelve sessions). Its counts break between them, never inside one (`drawVerdict`). On a phone the header's name
gives way to its links, and the sessions are two a row, each chip 44 px high, one tap on its name's link where it has
one and one on `shell`, so twelve take about 300 px (`style.css`, the phone block).

**The home page's rows.** A row is its dot, its text with the muted tool and age at the right end of the first line
(`rowMeta`, a float, so a long text runs on under it: a column of its own left a phone's text 194 of 390 px all the way
down), the why, and its buttons: under the text, and from 900 px at the row's right end, where they take no line of their
own. On a phone the whole row but its buttons is the tap that opens its
case or card, where it has one (the link's `::after` covers it), and a `›` after the age says so in place of underlines, as every control
there is at least 44 px (the calls inside an open run of a turn's timeline aside); on a wide page the link is the text,
underlined, so a mouse can still select the row. A card keeps its element while it says the same, whichever
run said it (`cardSig`: only its age moves), so a selection, the focus or a table scrolled sideways outlives the tool's
next run. In a card a finding is one line, cut with an ellipsis, as in the terminal's box
(`.card ul.findings li`): the same text stands whole in the list above, or in the card's detail. The cases closed in the last 24 h are one folded line with their count (`#closed`; 37 of them took 6.6 phone screens
between the cards and the Tools); `#cases`, the digest's link for what was kept quiet, opens it. A drag that
selects text in a card ends in a click as well, which opens nothing and closes no panel (`selecting`).

**A tap lands only where it was meant.** One rule for every draw the page makes by itself or after an answer (`drawHeld`):
a tap (a button, a link, a card) that is new, or has moved on the screen by a pixel or more, takes no tap for 600 ms
(`INERT_MS`: the second half of a double tap comes well inside it, a look and a tap take longer), since the thumb was
aimed at what stood there before. A note's Dismiss can't be taken back, and an offer's button approves a standing
auto-fix. It is judged on the screen, not by a row's number: each tap's words, those of the row or prompt it stands in,
and its top and left are read just before the draw and just after it, so whatever slides it counts (a row above its list,
a session chip beside it, the banner, a row that grew by its why, an answered prompt's taps going), one that a draw
builds anew where it stood stays a tap, and a scroll of the reader's own is no move. Under 1 px it has stayed
(`SAME_PLACE_PX`): a panel scrolled to its new end leaves what stands still up to 0.75 px off, and comparing places
exactly held Send and Stop for two fifths of the time a turn worked (both measured in a browser, 2026-12-25). Two moves
within the time count from the last. The tap is made `inert`, not its row or block, so a field beside it keeps the focus
and a phone its keyboard: the reply box's words stay, only Send waits. It covers the home page's draws but the page's
own first, a case page's, the safe list's and a host's notes, a run's offer as it lands, an answered prompt's, and the
page's own scroll after Accept; the first draw of a case just opened holds all it brings into the panel's body, for the
double tap that opened it, and leaves Close, which stood there before, a tap. The desktop's grid packs its cards within
the draw (`renderCards`), so a card just built does not stand in one row of 2 px when the places are read. What a tap of
the reader's own opens in place (the reason box, a fold, a run's box) is no such draw and is a tap at once. One thing it
does not see: a card moved later, by a chart that fills in, is not held, a tap on a card only opening it.

**The page** (`web/`) is static files under a strict CSP: no inline script or style. It polls `/api/status`, draws
cards from the markdown with `md.js` and charts with `chart.js`, and streams a tool run's output from `/api/run`.
A tap on a card opens its detail: per host, a live `--detail` run, except where the status's section says
`detail_kept` (the tool keeps its detail, and the stored output is a whole `--detail` run's). There the panel shows
`GET /api/detail?tool=&host=` at once: `{tool, host, kept}`, and with `kept` the stored output whole, its `run_id`,
its `exit` (kept on the `latest` row, so it outlives the run's row), `at`, `said`, the server's words for when the run
was ("From the run at 14:00", with the date when that isn't today), and while the card is grey `why`, why no run since
has replaced it, in the card's own grey terms ("the host is unreachable now", or "runs since then failed: <reason>").
The page draws `said`, the age from `at` (`ago`, moving as a card's does), `why`, and Run now, which runs it live in the
same place and polls when it ends. That run (`--detail`, no arguments, of a tool that keeps its detail) is the
scheduled run's twin, so `run_now` applies it as one: the card, its findings and the stored detail all follow it, and
its run row stays `scheduled = 0`. It holds the instance's run slot as the scheduled run does (`_running`), so no
scheduled run starts beside it, and frees it the same way (`_slot_free`): the next run is a whole `every` on, or at
once when something marked it due meanwhile (`_rerun`). A Run now that finds the slot taken (the scheduled run is
running) is a plain manual run: shown, applied to nothing. Any other manual run is applied to nothing, as before. An answer that isn't `kept`, a refusal, or
no answer runs it live, so an older housekeepd, or a store not yet holding a detail run, still works. The route takes
what a run takes for its tool and host (`Engine._instance`): 404 for one a run couldn't name (a tool on several hosts
needs `host`), 409 for a tool that's off; it leaves through the door like every answer. The largest stored detail
seen is 24 KB (the CVE watch on a big host), well under the runner's 1 MiB output cap; the poll carries only
`detail_kept`, never the output.

A button in a card's detail (a `button.action` an action fence drew, `md.js` `actionBlock`) runs in place
(`runAction`, while `detailShown`): after its one confirm, what ran and its streamed output go in a box
(`div.run-in-place`) right after the button's row, the fence's own `div.actions`, so a card of several items puts each
result under its item. A new tap in that row replaces that row's box, offer and all; a tap in another row gets a box of
its own. An item that was answered keeps its buttons until the panel closes, and a second tap on one runs it again,
behind its confirm. The panel, its title and the rest of the detail stay, and once the detail's own run has ended
nothing draws it again (the poll after the run draws the cards; a kept detail's Run now draws it afresh), so the box
says what happened. A tap before the detail's run has ended can lose its box, because that run's stream draws what it
shows once more: `drawLive` redraws its tail at the next chunk, which replaces a button in an action fence that is still
open (its JSON lines whole so far), and `drawFinal` redraws the whole output at the end, which replaces all of them; the
run itself happens. For the shipped cards that is milliseconds, since each tool prints its whole detail as it exits,
with its buttons last, and a tool that printed its buttons and then kept running would widen it. A button in an
in-place run's output, with the detail still shown, runs in place too, in a box nested under its own row, with the same
window: until that first run's own stream has ended. A safe-list offer goes under the output, in the box (`via:
"home"`, as after a finding's run). The run streams under the panel's signal, so closing the panel, or opening anything
else in it, ends the stream, as it ends the detail's own; the run itself goes on to its end on its engine worker, as any
`/api/run` does when its client goes away. Every other button opens the panel for its run, as before: a finding's on
the home page. Why: each tap used to replace the detail with its run, so a card with a button per item (a list of
questions, each with its options) had to be opened again for every next tap.

On a phone the panel's title, which stays while a case scrolls, takes four lines at most (`.case-title`,
`-webkit-line-clamp`; not one that counts repeats, whose count stands at its end): 28% of one fleet's cases have titles over 150 characters, and one of 270 left 531 of 844 px to read
in. The whole text is the timeline's first line (`opened: warn <text>`); a suggestion's has none, and its 120 characters
fit.

On a phone a two-column table's names wrap (elsewhere they keep their line: a 55-character answer to a question pushed the
question off the screen), and so do a log's lines.

The panel's body is its scroll box (`flex: 1 1 auto; min-height: 0`), and a scroll past its end stops there
(`overscroll-behavior: contain`, Safari 16 on), so a drag inside a body with something to scroll stays in it. While
the panel is open the page under it is locked (`html:has(dialog.panel[open]) { overflow: hidden }`), which covers a drag
on the panel's head and one in a body with nothing to scroll; the page is where it was when the panel closes (Safari
on a phone moved it, 2026-11-11). Checked in Playwright's WebKit (an iPhone 13 profile; wheel and touch events, not
a real touch drag), Chromium and Firefox, at phone and desktop sizes: the page didn't move there. Playwright's WebKit
is not iOS Safari, and whether iOS honours the root lock depends on its version: WebKit bug 240859 (a `<body>` lock,
resolved; a comment there points to Safari 26.4's release notes) is fixed in recent iOS 26, while 236561 (the root
element) and 317941 (a leak under one touch sequence) are still open. So the user's iPhone decides; on an older iOS,
with the page scrolled down, a drag on the head or on a short body may still move it. The page keeps its scrollbar's room (`html { scrollbar-gutter: stable }`), so a
desktop page with classic scrollbars doesn't shift sideways when the panel hides its scrollbar.
`#case/<id>` opens a case and `#cases` lists them. `#card/<id>` opens a card's detail on all its hosts and
`#card/<id>/<host>` on that one (`<id>` as the status sends it: a tool's name, `host@web1` for a card a host; a page opened
there waits for its first status). A finding's text leads to its case, and with no case to its card's detail on its host
(`cardHref`), where the thing itself is: a question for the person has its buttons there, and nowhere in the row. After a
Look into it the case is the person's own look, a conversation about the thing (kind `finding`): the text goes on leading
to the card, and Open case N stands on the row where Look into it did (`openCaseTap`); a row no card shows leads to that
case. One with neither (its tool has no card, as a detector's, or no card shows its host) is text alone, with no `›`. A
finding the status marks `look` has Look into it on its row, which
posts `/api/ask {finding}` and sets `#case/<id>`. `#safe` opens the safe list (`GET /api/safe`): each entry with
Pause or Resume and Remove (Remove asks once), then the open offers with Approve (`via: "list"`). A finding's fix
button sends `for` (the finding's tool, host and key) with `confirm`, and a `done.offer` is shown under the run's
output with its button (`via: "home"`). The same button in the card's detail sends the same `for`: `md.js` makes it from
the key the tool printed and the tool and host of that run (`ctx`), so a detail's Reboot runs and a fix there earns its
offer; a button for no finding sends none. The case page shows its `offer` under the fix's timeline line (`via:
"case"`), Resume and Remove for a paused `safe` entry, and no fix button while `autofix_running`. A fix's confirm
reads `<label> on <host>?` and the tool's description when the server sent a label (a finding button's `fix_label`,
a case fix's label for a tool with one), else the tool, host and arguments. The page never fills a label itself.

**A conversation on the page.** `#ask` above what needs you is `hidden` only before the first status. `renderAsk` draws it
from `status.agent`: with the agent off, only `why`; otherwise one box, made once so a poll never touches the draft, and
`limit_text` as its footer. Send posts `/api/ask {text}` and sets `#case/<id>`. A case page works from the detail's own
`agent` view (`agentEls`), so a case opened from a push link draws right before the first status: off, only `why`.
Otherwise a reply box from the start (typed words may say what to do, and start a conversation), with
`Look into it` (`{case, look: true}`) beside it while there is no session and no turn (not on a suggestion, where it would
be a second way to start Claude that doesn't accept the idea; the reply box covers asking first); Stop in
`queued`, `running`, `waiting`, `closing` and `limited`; `limit_text`; and `resume_cmd`, shown as the server built it (empty with
no session, and while a turn's process has it, `running`, `waiting` or `closing`: a second Claude Code beside it would write
the same transcript).

**The Claude Code sessions.** `Engine.status` adds `claude` from `sessions.status_part`, read on every call: one source
for the page's strip (`renderClaude`, which keeps each unchanged chip's element through `syncChildren`, so a tap that
spans a poll lands) and `hk`'s line (`term.claude_line`), as fresh as the poll, so there is no interval and no memo
(measured in `hkcore/sessions.py`: 0.4 ms for 6 real sessions, 8 ms for 100). The folder is the daemon's user's,
`$CLAUDE_CONFIG_DIR` or `~/.claude`, fixed when the engine is made. A record is `<pid>.json`, and nothing else in that
folder is opened (the `.key` files beside them hold peer tokens). A record whose pid is gone, or exited and not yet
reaped (state Z or X), is skipped unread. One whose `procStart` isn't the process's start time (field 22 of
`/proc/<pid>/stat`) belongs to an earlier process and is skipped. One that doesn't parse counts in `unreadable` when it
was last written after the live process started (btime from `/proc/stat` plus the start time in clock ticks; btime is
rounded down, so a process's own record never reads as older); an older one is a dead session's whose pid was reused,
and is skipped. Only `kind: interactive` is listed, and not `entrypoint: sdk-cli`, which Claude Code sets for a
non-interactive run (`claude -p`, the SDK's CLI) unless an entrypoint is inherited: an interactive claude started under
a print run inherits `sdk-cli` and is left out, and a print run started with another preset entrypoint (`sdk-ts`,
`sdk-py`) shows. The `shell` status (Claude idle, a shell command running) reads as working, as Claude Code's own list
words it. housekeepd's own turns are told apart by Claude session id first: `AgentRunner.turn_sessions` is read after
the `agent` part, so a turn that starts in between is still left out of the user's list (`--resume` keeps the id: only
`--fork-session` makes a new one). The agent's item is built from its turns, not from records: `turns` has one entry per
running turn in the order the runner claimed them, oldest first like the user's sessions, so a new turn is added at the
end and no chip moves down under a finger (the page reaches them nowhere else, so each is a chip of its own, keyed by
case id in `claudeItem`), each with its case's title (`open_cases`'s, or the store's for a turn whose case closed under
it), its state (`waiting` with a prompt open on its case) and its `words`; `parts` is `hk`'s one line, the count then
the waiting cases named, that part marked `waiting` for amber. `hk` shows it after the folder's error too, as the page
does. A client from before `turns` joins `parts` into one item, amber by the item's `state`, and so shows this line. A
Remote Control link is made only from an id of the shape `session_` and letters and digits. `shell` walks the parents up
to a `zellij --server <socket dir>/<name>` and joins `<name>`, URL-encoded, onto `zellij_url` relatively, so a prefix
before zellij's last path part stays; zellij's docs describe opening a session, not a tab, so it opens the session
(docs/limitations.md). The words a client shows (`words`, a turn's `words`, `parts`, `error`) are built by the server;
the page and `hk` show names, folders and words as text.

**A session's subagents.** Claude Code's session record doesn't name them, and a transcript can't tell a finished agent
from a running one, so a hook keeps them: `bin/hk-subagents` (hkcore/subagents.py) keeps an empty file
`<pid>.<start time>.<agent id>` per agent running a turn, and `<pid>.<start time>.<agent id>.<task id>` per background
task an agent started (`.<deadline>` after it for a Monitor that isn't persistent), in `/run/housekeepd-subagents`
(root's: the daemon runs as root and lists root's sessions). An agent counts while it has either. `SubagentStart`
creates the agent's; an agent's Bash or Monitor PostToolUse that names a background task (`backgroundTaskId`, `taskId`)
creates the task's, which is how a task is known to be that agent's (the session's list says only that it runs), and a
Monitor's also says when Claude Code ends it at the latest (`timeoutMs`, unless `persistent`): one that ends with no
output wakes no one and fires nothing, so `counts` stops counting its task then. TaskStop's PostToolUse and an
agent's `StopFailure` (an API error) remove what they name. Every `Stop` and `SubagentStop` carries `background_tasks`:
the session's background work, running or pending, and never a foreground agent (in `claude -p` the agents the main
agent waits on are in no list). So the main agent's `Stop`, which can't come while it waits on one, settles the
process's records: an agent's stays while the list names it, a task's while the list names its task, each it keeps is
marked as named (its time set to 0), and the rest go, all but those no list has named that were written in the last
10 s (the list may predate them). A `SubagentStop` with a usable agent id settles only that agent's records: its own
goes, its turn having ended, and its tasks' stay while the list names them, so it counts while it waits on its test
run; one with no usable id decides nothing. One that ended unseen goes at the main agent's next Stop (a task-list kill
brings one at once), and one a list once named goes at the first list that misses it, while a resume's touch makes it
new again. The hook finds the session's process as the nearest of its parents with a session record of its own (its
`procStart` that process's start time, as the status checks: a dead session's record on a pid a shell has now is passed
over), so a record names the process, not the session id: `/clear` changes the id and keeps the process and its
agents. A file per record needs no lock, and tmpfs empties at a reboot, when every session ends. The hook makes the
folder at the first event it records, under a session it has found above it (an event it has no use for, or a test
run as root outside a session, makes none), so no folder means it has recorded nothing since the boot, not that no
hook has run: `subagents.counts` is then None, each count null and `claude.agents_note` the server's words for
it, never a count of 0. `Engine.status` reads the folder once and `status_part` gives each live session the count of
its own pid and start time, and each of housekeepd's turns the count of the process whose `claude -p` record
(`entrypoint` `sdk-cli`) has its session id (`-p` writes one, and `--resume` keeps the id; with none found, null, and
the words `agents not tracked`; a terminal's `claude --resume` of it, `cli`, is the user's session), with
`agents_words`, the sessions' total (`claude.agents`, `claude.agents_words`) and the turns' in `parts` built by the
server; a count of a process no longer running is never read. hk shows the server's total; the page shows each chip's
words, dim, which stay whole on one line in a turn's chip (its title gives way). What Claude Code does at each event
was measured on 2.1.322 and is in the module's docstring.

**Suggestions on the page.** `renderSummary` picks them from `open_cases`, and `hk` does the same: `idea` `new` goes in
`#suggestion-list` under the notes, `task` in the folded `#tasks`, and neither reaches `renderCases`; an `accepted` one is a
normal case row. `#suggestions` shows while either holds one, or the agent is on (`Look now`), or the scout has an `at`, a look
open or a last look. `Look now` follows `status.agent.enabled`, posts `/api/scout` and goes to its case; a 409 or 503 stays
beside it in the server's words, and on a `queued` look the tap starts it. The line beside it comes from `status.scout`: the
open look, by a link whatever its state; `Looks every day at` while `enabled`; `why` when `at` is set and the look can't run,
which is the only place a broken `[scout] notes` shows on the page; and the last look's age and line.

A suggestion's page draws its evidence once, at the top, by `renderMarkdown(body, {textOnly: true})`: every fence plain code,
no images, spans as written, links through `safeHref`. The title is the panel's, as text. Its taps stand right under the
body, from `c.taps`, held as every tap is. Accept's turn is further down, so the panel goes there. Stop's words on a suggestion's page have their own line
under Stop. On a case of source `scout` that the scout reads back (a suggestion or its `--security` case, not its own look)
Dismiss opens a reason box on one row with its send button, kept in the case's view through a redraw, and
the send sends `{reason}` when there is one; on an accepted idea, which closes `done`, both read `Done`. A scout's
`--security` case keeps a security case's plain Evidence. A suggestion with a prompt waiting is that prompt's row, listed
once like any case. Rows say `idea` and `task`, and an empty list says `None waiting`. An
answer with `already` reads as that (`Closed already: <how>`, `Accepted already.`), never as the tap's success.

**How a turn reads.** Claude's words (`claude`) are the main text: the body size and colour, the panel's whole width, under
a `Claude · HH:MM` header when Claude hasn't spoken since the last line that wasn't Claude's words or a tool call (the
`spoke` flag, carried on each `li` as `data-spoke`, which a poll's lines continue from), so a turn's later words carry
none, and Claude's answer after a person's reply or a daemon line names it again. A person's words (`you`) are a box with a blue edge under `You · HH:MM`. Every other line is a log
line (`li.tl-log`): the time first, 14 px, muted, with `opened: fail` still red. A tool call (`claude-tool`) is a compact
13 px row: the name before `: ` (`CALL_NAME`, letters, digits, `_`, `.`, `-`: `_tool_label`'s `Bash: <command>`,
`<Tool>: <what>` or the bare name; anything else is all argument) semibold in the text colour, the argument in mono on one
clipped line, wrapping whole once its fold opens over the output. Calls with no words between them are one run: one call
is its own row, and two or more fold into one (`callRow`), whose summary says `N tool calls ·` and the newest call. A poll
whose calls continue the run the timeline ends with joins that run (`appendLines`): its count and newest call move, and
open folds stay open (a run whose call is being read opens with it). Why a run folds: at the phone's 44 px a row, 20 calls
are more than an 844 px screen, so Claude's words before and after them never share one; folded they are a row apart, and
the count, the newest call and the live `Running:` line keep a turn's progress in sight. A run of one would be the same
row plus a tap, which is the only boundary.

**The case's taps** are the server's `taps`, grouped by role: Noise and Should have pushed (feedback about the push; they
close nothing) under `Tell <triage name>:`; then what closes the case without a fix (Expected, Dismiss or Done, Make it a
task); then the main action, filled and last (Resolve green, Accept blue). A desktop row has the feedback on the left and
the rest at the right edge, the main action rightmost; at 600 px or less each group takes the width and the closing
taps share a row. A case's Resolve is not in that row: it is in `.taps-bar`, after everything else, with `say`, the line the
taps' words go to (`caseEls`; a reply's go under its own box). A case with no Resolve has no bar and its `say` stays last,
except while a closed case's draw carries a message: a tap that closes the case (Resolve does) draws it again with no
Resolve, and the answer would drop to the case's end, out of view, so the bar stays with just the words until the next
plain draw. On an open case with Resolve the words of any tap (Look into it, Noise's Done., a fix's Started) go in the bar,
above Resolve (as built with the bar; the user's pick, 2026-11-13, "Sticky bar above Resolve", kept it); a case with no
Resolve has no bar, and its taps' words are the panel's last line. At
`max-width: 600px` the bar is `position: sticky` at the panel body's bottom edge (`bottom: -16px` and a -16px bottom
margin take back the body's padding, which a sticky bottom otherwise keeps under it; measured), full width, 69 px with
no words, so Resolve and what a tap said are on screen at every scroll position (the user's pick, 2026-11-12, after a
long case's Resolve sat 1 to 4.5 phone screens down); the content scrolls under it. The bar grows with the words, up to 4
lines (`max-height: 4lh`, 147 px with Resolve, 17% of an 844 px screen); the rest scrolls inside them. Why 4: a Resolve
check answers `<tool> on <host> still shows it: <level> <finding text>.` (`Engine.resolve_case`), and the finding texts
in one fleet's store had a 95th percentile of 192 characters (longest 201), so about 227 characters with the rest,
which is 4 lines at 390 px and at 430 px in WebKit and Chromium; the longest answer, the superseded-run wording
around the longest finding (310 characters), is 5. Uncapped, the answer of a long finding made the bar 235 px, 28% of a
390x844 screen. A check's whole words are also the case's timeline `check` line. A browser's scroll-into-view ignores a
sticky bar, so a text field that took focus partly under the bar stayed covered (round 1 measured it in both engines, the
reply box 0 to 140 px under it). Round 1's script for it scrolled the field above the bar a turn after the focus; on a real
iPhone (2026-11-12) that ran before the keyboard opened, Safari scrolled again afterwards, and the bar covered the box
again. So, the user's pick ("Hide Resolve while typing"), the bar is hidden while a text field in the panel has focus:
`.panel-body:has(textarea:focus, input:not([type="checkbox"]):focus) .taps-bar { display: none; }` in the phone block
(`:has()` is iOS 15.4+). The field and its Send get the bar's room, and it comes back when the field loses focus. No script
runs, so there is no race with the keyboard; a checkbox or a button taking focus is no keyboard and keeps the bar. A
desktop's bar is in the flow and stays.
**Nothing is drawn behind the panel on a phone.** At `max-width: 600px` `dialog.panel` is the screen (`width: 100vw`,
`height: 100dvh`, no radius or border). While it is open `html:has(dialog.panel[open]) body > :not(dialog)` is
`visibility: hidden` (the home page keeps its layout, so it is where it was when the panel closes, with no script), and
`body` and `dialog.panel::backdrop` take the panel's colour (`var(--surface)`). Why, from a real iPhone (checked
2026-11-12; its controls are iOS 26's, the compact address pill and the floating form controls, and the exact version
wasn't recorded): with the keyboard open the panel ended at the same place whether it was
`100dvh` or sized from `visualViewport` (both were tried), and below it, in the band that holds iOS's floating field
arrows, the check mark and the address pill, the home page showed, with its own Allow, Deny and reason fields; its lines
also showed behind the clock above the panel, with no keyboard. The working explanation, from the screenshots (no WebKit
documentation or web report was found that covers the keyboard's band): Safari draws the document below the visible area,
under its translucent controls; a `position: fixed` box, which
a modal dialog and its backdrop are, stops at the visible edge, so no size or place given to the panel reaches that band.
What can be changed is what the document draws there: on a phone nothing of the page is wanted behind a full-screen
panel, so nothing is drawn and the band is the panel's colour. `100dvh` equalled the visible height on that phone (the
panel's edge was the same with the keyboard up as in round 1), so the panel needs no sizing from the visual viewport and the
page has none: a panel taller than the visible part (an older iOS) is harmless once nothing else shows, and the browser
scrolls a focused field inside the panel's own scroll box. A desktop is unchanged: the page stays, dimmed, around the
panel. On a desktop the bar is in the flow: Resolve on its own row at the right, under the other taps, the words above it.
A suggestion's Accept stays with its taps under its body. The bar is part of the draw like the rest: a redraw builds it
again, and Resolve is drawn at work while `view.checking` is set, as before. The page doesn't
ask to draw under a phone's home indicator (no `viewport-fit=cover`), so the safe-area insets are 0 and the bar has no
safe-area padding. **What was checked where:** the home page's absence, the box and Send on one row with the keyboard up, and
the hidden bar were seen on a real iPhone on 2026-11-12 (a fixture page with made-up cases; the user's screenshots). Not
recorded there: the bar's return when the keyboard closes, a tap on Send with the keyboard up, and Safari's collapsed or
floating toolbar over the bar's bottom edge. The rest was measured in Playwright's Chromium and WebKit on Linux, which is
not Safari and has no keyboard or glass: a shorter window stands in for the keyboard. Taps stay 20 px apart, and so do the
groups.
Look into it and Send start Claude's work, so they wear a blue outline (`tap-go`) and the case keeps one filled main
action; Send sits under its box at the right edge on a desktop, and on a phone it stands on the box's row, 64 px
wide at the right of the box: a browser scrolls the focused box above the keyboard and takes what is on its row along,
and under the box Send was cut at the panel's edge (a real iPhone, 2026-11-12). The case's reply box and the home page's
ask box are the one `.words` box, so both do it (`.words` in the phone block of style.css; a reason's send button was
already on its field's row). A Resolve check at work stays disabled when the case is opened again. A case with no Resolve
says why in a dim line where it would be (`resolve_why`: a login case; it names Expected only when the case has
that tap, `expectable_items`). Resolve reads `Resolve: check now` when `resolve_check` names a check, says `Checking…` and `Running
<tool> on <host>…` while the request runs, then the server's `words` (amber when the check found it still there or could
not tell, kept through the redraw by `view.sayTone`; where the case closed on the person's word all the same, their
own look or a finding the check could not look at, `Closed: <how>.` follows). While a check runs `view.checking` is
set, so a redraw (a poll, coming back to the page) draws the button at work (`Checking…`, disabled) and a second tap
starts nothing; the answer redraws the case with its words. The fix button, Allow and Approve keep their amber edge:
they run something on a host.

A log line in which our own code names another case links to it, in the forms below, so a case that counts a problem leads
to each repeat, and one a daily look raised or closed to that look. In the kinds `again`, `repeats`, `withdrew` and `opened case`
that is the first number (`NAMES_CASE`); in the others (`opened: from case 12`, `opened: from the scout, case 12`,
`resolved: by the daily look, case 12`, `attention: still open as case 12`, `resolved case 12` and `not resolved: case 12`,
a tap `by Claude Code, working on case 12`, and `closed: withdrawn by Claude Code, working on case 12`) only where the line
starts with those very words (`OUR_WORDS`). A number in anyone else's words is text, and so is the one in a `closed` line
that gives a turn's reason: the turn's tap has its own line above it.

`lineEl` keeps a conversation's lines away from the data blocks: `you`, `asked` and `agent` are text, `claude` is
`{textOnly: true}`, and a `claude-tool` (and a capture's excerpt) is a fold with a `<pre>` set as text, never
`foldEl`. `liveEl` draws `live.text` text-only and `Running: <tool text> (age)`, the age moved by `updateAges`; with
neither, a turn that is running with no prompt waiting shows `agent.working` (`Claude is working…`), so a silent stretch
is more than a Stop button. A case
with no `no_verdict` from the server draws no "No verdict yet", and `claude_label` is the only source of `for Claude
Code` and `Claude looked`.

`pollCase` runs by `setTimeout` for whatever case is on the page, open or closed: every 1.5 s in `queued`, `running`,
`waiting` and `closing` and after a tapped fix until its own line is in, and every 15 s otherwise (`CASE_IDLE_MS`, the home
page's own pace), with `after` set to the highest line id seen; a detail with `after` carries no `evidence` (up to 64 KB,
read by nobody polling) and cut prompts. It appends new lines and replaces the live and prompt regions only. Each new
prompt id, cut or not, is shown from one fetch of the case without `after`, kept by id until the poll stops listing
it: a poll's own copy is never drawn as a command, and a fetch that fails is tried at the next poll with nothing drawn
till then. When the state's kind, the session, `enabled`, `limit_text` or any field of the case itself changes (`pollKey`: the
verdict, the fix, an offer, the taps, how it closed; not its lines, nor what a turn writes as it goes, `why` and `agent_*`,
nor the evidence and the review, which a poll leaves out: `hk tui`'s rule too), it draws the case once, which starts the
next poll, and a draw that fails leaves the page as it is and the poll goes on. So a verdict that comes after the push that
opened the page (306 of 586 pushed cases in one store, the median 6 minutes later), a fix's result, an auto-fix, a close
and a turn started elsewhere all land on a page that is only being read. Coming back to the
page (`visibilitychange`) draws the shown case again at once. With the
agent off in the middle of a turn the case page keeps Stop, the live text and the prompts (`stop_turn` doesn't need
the agent on) and offers no reply box or Look. A case opens at the bottom when a turn is going or a prompt waits:
`drawCase` sets the scroll after `drawLive` and `takePrompts` have filled the live line and the prompts, which on a first
open (a push's link, a tap on the list) are new then; set before them, it landed a prompt's height short of the end
(264 px for a 4-line command). Each box keeps its draft in `sessionStorage` (`hk-draft:ask`, `hk-draft:case:<id>`;
every access in a try/catch), so a
reload brings it back, and a successful send clears it. The reply box and the live and prompt regions belong to a
per-case view (`caseViews`) and stay in the panel through a draw (`syncChildren`), so the draft, focus and caret are
never touched; the scroll position and open folds (`data-fold`, by line id) are put back. New text is followed only
for a reader at the bottom of the panel (within 40 px) who had scrolled there, or while a turn runs (`following`): one
who scrolled up to read keeps the scroll, a page that fits its panel is not scrolled past its why when the verdict
lands, and a poll that brings nothing moves nothing. After a tapped fix the bar over the taps says `Started: …` until
the fix's own line is in the timeline, and then that line, a failure's too (`hearFix`: a fix line after the tap that is
none of `fix started`, `fix offered` and `fix changed`). A newer
draw, another panel or a close ends the running poll: the panel's signal aborts, or `view.run` moved on.

## hk and hwstat

`hk` (`bin/hk`, `hkcore/cli.py`) talks to the socket with root's CLI token. It opens a new connection per request.
A send cut short (a body past what the route reads) is still read for the answer, in `Client.open`, for every route;
no answer is "not answering".
Its exit codes are part of its interface: 0 ok, 1 something needs you or an error answer, 2 a wrong command line,
3 housekeepd not answering, and for `hk run` the tool's own exit. A line with no command word is the dashboard, its one
word a host (`-h` behind it is the dashboard's help). With a second word it is told `no command named X`; with only an
option behind the word that the dashboard doesn't take, `no command named X, and a host's dashboard takes no --json`,
which is true for a host and for a slip. A command typed behind an option is told that it comes first. Started as
`hwstat`, it is `hk dashboard` with that name's options. `term.py` draws the dashboard; it replaces every control character in tool
output before drawing, so planted escape sequences never reach the terminal. A table costs the cells its rows have: no
more of them are read than the terminal has columns (the last one read holds the rest of its row), and a column that
would start past the terminal's width isn't lined up, so one wide cell widens no other row. A finding's line starts
with a dot in its level's colour; without colour (a pipe, an agent's `hk`, `NO_COLOR`) the level's word follows the
dot (`● warn: ...`), in the cards, the dashboard, `hk status` and a run's output. A wrapped finding, case or fold
continues four spaces in, deeper than a button's `  → ` line, so words from outside never read as one. A chart whose
numbers can't be scaled says `(no data)`. A card that can't be drawn says so in one line (`term.section_lines`, for
the dashboard and `hk tui`), as on the page, and the others are drawn. A history chart asks for at most 8 metrics, in
the terminal as on the page, and says how many it left out: each is a request to the daemon (`term.MAX_METRICS`,
`web/chart.js`; the most a shipped chart asks for is 3).

Three verbs exist so a permission rule can let them through with no tap: two only read, and the third only answers the
agent's own note. `hk show` prints what `hk cases` and `hk case <id>` print (`cli.case_text`, which `hk tui` shows too: a
Security review's suggestion is `- <item>: <words>` with the `hk expected HOST TOOL KEY` that its Expected tap on the page
stands for), and more than one positional is exit 2: `hk case`'s two-word form changes a case, which is what made its
prefix unsafe to allow. `hk read` is `hk run`'s POST without `confirm`, with a
second bare word as the host; `run_now` refuses a `changes` or `needs_confirm` tool with a 409 whose message is
`toolspec.CONFIRM_REQUIRED`, and `hk read` rewords exactly that ("<tool> takes a confirm: use hk run"). `hk read <tool>
[host] --detail` with no parameters first asks `GET /api/detail`, and when it answers `kept` prints the stored output as a
run's is printed, its exit the stored run's; first, on stderr (a pipe or a cut result keeps it), the server's `said`,
the age from `at` (`term._age`), the server's `why` when there is one, and `hk read <tool> <host> --detail --fresh runs
it now`. With `HK_CASE` set it sends no case: there is no run to name
it, and a Claude turn's evidence is its own tool line in the case's timeline, which holds what `hk read` printed,
stderr too, kept or run. `--fresh`, any parameter, an answer that isn't
`kept` or any refusal runs it now as before, so the run says what is wrong; only "not answering" and a refused token
stop there. `hk run` always runs now, and takes `--fresh` and ignores it. `hk settle` needs
`HK_CASE`; the server decides the rest.

`hk suggest` and `hk hold` are the same kind of verb for a scout turn, but only the scout's rules allow them: in another
turn each goes to the mode (a plain prompt in `default`, the classifier in `auto`), and the server refuses what follows.
The core has no ask rule, so each is a plain allow; a site's ask rule that matched one would win over it, since Claude Code
takes a matching ask over any allow, a narrower one too (its permissions page, read 2026-11-30: "deny, then ask, then
allow"). It needs `HK_CASE` and posts
to `POST /api/suggest` `{case, key, title, body, hosts?, again?, security?}`, CLI token only (a page caller gets 403, code
`cli_only`), as `/api/settle`. The answer is 201 `{case}`, or `SuggestRefused`'s status, words and `code`. A field of the
wrong type is refused under the code of what it fills, and a `case` no row can have is `no_scout_turn`. `-` reads the body
from stdin, which is how it keeps backticks, quotes and words a deny rule would match in an argument. `hk suggest --withdraw
CASE [--json] (- | WHY...)` posts `{case, withdraw, why}` to `POST /api/suggest/withdraw`, CLI token only too, and answers 200
`{case}`; its refusals are `no_scout_turn`, `no_case` (404), `bad_case`, `bad_why` and `not_waiting` (409: the user's now, closed, or no
plain suggestion). It takes none of the filing's options (exit 2), and is under the same allow rule, `hk suggest`.

`hk hold [--json] HOST CONTAINER (- | REASON...)` needs `HK_CASE` and posts `{case, host, container, reason}` to `POST
/api/hold`, CLI token only (`cli_only` for a page caller), with a 180 s timeout (`HOLD_TIMEOUT_S`: the most one run of
update-hold takes before housekeepd answers, 149 s with the runner's allowances past the tool's 2 minutes, and 31 s for
the door, the store and the route; the scout's prompt asks for a Bash timeout above it). Options end at the reason's
first word (`--` goes before a reason that starts with a dash), and `-` after CONTAINER reads the reason from stdin, as
for `hk suggest`. The route checks the fields' types (`bad_host`, `bad_container`, `bad_reason`) and starts `Engine.hold` on a
worker (`start_worker`, so a stop finishes its run's row), which refuses, each a `HoldRefused` whose words end
` [<code>]`: a case that is no open scout case with a turn at work, running or waiting for a tap (`no_scout_turn`;
`cases.scout_turn_on`, `hk suggest`'s one test too), no `[scout] at` (`not_scheduled`: no look was due before a night's run), a reason with nothing
in it once it is one line (`bad_reason`). Otherwise it runs `update-hold` (`HOLD_TOOL`) through `run_now`, confirmed,
never by hand, as the one run that may name a case (`via_hold`), with the case on the run's row, with `container`, the reason made one line and redacted of the config's
secrets and scrub's patterns, and `weigh_start` the look's due time (`weigh_due`); the length of a hold is no argument.
The door's refusals come back as they are; the tool's `fail [hold:<code>]` line becomes a refusal with that code;
an argument `resolve_args` or the tool refused (its exit 2) is `bad_argument`; a run that did not end well, or ended with
no status line of the tool's, is `run_failed` (502): whether anything is held is then not known. Every other refusal is
a 400, and a host the tool doesn't run on a 404 (`cannot_run`; 409 `tool_off` when it is off): those two and the route's
own (`cli_only`, a field's type) carry the code only in the answer's `code`, their words ending as they are. The answer
is 201 `{held, host, words}`, the tool's `ok [hold]` words. The CLI prints the words, or the refusal's words with exit 2
(1 for a 502).

`hk scout [--json]` posts to `/api/scout` and prints the case. No rule allows it, so from a turn it goes to the mode.

`hk show --suggestions` reads `open_cases` from the status, the list the page draws: the waiting ones, then `Tasks:`.
`hk resolve <id> [reason...]` (also `resolved`, `fixed`) and `hk case <id> resolve [reason...]` post to
`/api/cases/<id>/resolve` with no timeout of their own, as `hk run` waits for its stream: the server ends a check at the
tool's timeout. Every word after the id is the reason (`take_globals` and `split_options` stop there). Exit 0 when the case
closed with no check or after a check that found it `fixed`, or had closed before; 1 when the check found it still there
or could not tell, also when the case closed on the person's word all the same (the line ends
`(closed: resolved by the user)`); 2
when the case takes no Resolve. No rule allows it, so from a turn it goes to the mode, and the classifier
is given (`STANDING_CHANGES`) that closing a case other than the turn's own is the user's.
`hk case <id> accept|task|dismiss [reason...]` post to `/api/cases/<id>/<verb>` `{reason?, case?}`, under the run code from a page;
from a turn they go to the mode. With the id first and one of these verbs second, every later word is the reason (`take_globals`
and `split_options` both stop there), so `hk case 5 dismiss not since 2025` holds no second id. Only Resolve and Dismiss keep a
reason: `hk` says so on stderr for Accept and Make it a task.
`hk dismiss --finding N [reason...]` posts to `/api/findings/<N>/dismiss` `{reason?, case?}` (Dismiss on a tool's note, above);
every word after the options is the reason (`FREE_TEXT_OPTIONS`), and a bare number is refused: a case's id and a
finding's can be the same number, so the noun is typed (`hk case <id> dismiss` for a case). From a turn it goes to the
mode.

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
case without `after`, once per prompt id (`cli.case_news`, `hk tui`'s poll too). While a command runs, one `running: <tool line>` line names it (`agent.live`,
already redacted), once per run. A turn that has shown nothing for 3 polls (`ASK_QUIET_POLLS`: Claude is thinking, before its first
text and between events) gets one `Claude is working…` line (`agent.working`, the server's words, said once per silence).
`--json` is one object per line: `{"case"}`, `{"line"}`, `{"prompt"}`, `{"running"}`, `{"working"}`, `{"done"}`.

`term.prompt_block` draws one prompt (`_head` puts them under the verdict; there, and in `hk prompts`, an indented line
names its case, `named`, and a case with a prompt is not listed again below; the dashboard puts the same words, clipped, under each
prompt line, and the why line, clipped, under that; `prompt_block` draws the server's `why` under the description in a
prompt's own block, the description as one line behind `Claude's description: `); `say`, `title`, `why` and `limit_text` are the
server's words. A prompt is never wrapped, because `wrap()` folds a run of spaces and this is what would run. No way to allow a
prompt shows unless all of it, as it would run, does: the status's `shown` is cut at 400 characters (`cut`), so that line
ends by naming `hk ask --case N`, and the dashboard does the same for one the width clips; and a prompt whose `shown`
differs from the raw command (`differs`: the door changed it, so `hk` shows `true [redacted]` where Allow would run
something else) offers only `deny [reason]`, with the server's `allow_why` under it; a typed `hk prompt <id> allow` is
refused by the server with the same words.
The reason belongs to deny, so only deny's form invites one. `hk prompt <id> answer` reads the question from the status
and refuses any other kind of prompt, because the server would drop the answers and run the command. A label goes to the
first question that offers it and can still take it, so two yes-or-no questions can be answered by label. Questions and
options are drawn in the server's `shown` words; a label is read as the server stores it (`label`) and, only when no
question can take it so, as drawn (`shown`: a bidi control, a separator or a tag character written out as an
escape, such as `\u202e`, or `\U000e0041` for a tag character, whose escape has eight hex digits), so a label
copied off the screen is taken too, and the answer is sent in the stored words.

Options end at the first word: in `hk ask`, `hk suggest`, and in the reason after `deny`, everything from the first word on is the text,
so `hk ask why does rsync -a fail` and `hk prompt 7 deny use --dry-run first` keep their dashes (`split_options`'
`words_from`); a leading unknown option is exit 2 and the message names `--`. `hk ask -`, `hk tell -`, `hk settle -` and `hk suggest -`
read stdin as bytes and replace what isn't UTF-8, as they do for an argument's bytes, so a piped log never makes a traceback.

`hk inventory` (`hk inv`) makes one read: it sends its words as `q` and leaves the host to the server's rule, or names it
with `--host`. A `--` anywhere on the line makes every word a word on every host (`literal`), which is how a word that
is also a host's name is searched fleet-wide. The server's answer says whether it was the overview, and then `hk` prints the per-host counts first
and a line saying the packages were left out and how to list them (`--json` has the same in `left_out`). `--changes` has
no such default: a package upgrade is what it's for. A capped read says so on stderr, before any row, so a pipe and a cut
tool result both keep it. A host that is not `fresh` in `reads` gets a line of its own (never read whole; last read
whole <age>, so what changed since is not known; first read whole <age>, so nothing older is known), on stderr, first,
on both views, whether or not there are rows. "Nothing changed in the last 1h (hub)" names only the hosts that were
`fresh` ("all hosts" when every one was), so a reader of stdout alone is never told it of one that wasn't; with none
`fresh` stdout says `not known what changed in the last 1h (all hosts): no host's whole reads cover it`, and is never
empty. There is no "nothing stored
yet" shortcut for `--changes`: each host's own `never` line covers an empty store. `hk` checks no number: the route's
refusal (exit 2) is the answer. Option values that are not UTF-8 are replaced as the words are.

Under `HK_AGENT`, `agent_refusal` runs once `take_globals` has taken `--socket` and `--token-file`, before any command,
and exits 2 with the reason. It refuses what is the user's (`ask`, `prompt`, `prompts`, `tui`, `tool approve`, `tool
reject`, in any case). It reads the verb from the line `main` dispatches, so an option before the verb hides nothing
(`hk --socket "$HK_SOCKET" tool approve 7` is refused), and for `hk tool` the verb as `cmd_tool` reads it
(`_tool_words`: the verb and the name in either order, an option's value no word): `hk tool 7 approve` is refused, while
`approve` as a reason (`hk tool off x approve`) or as a `--replaces` value is no verb. A line `_tool_words` refuses is
not refused here: `cmd_tool` raises the same usage error and nothing runs. It is the one place that refuses them, for
every way of writing them (a wrapper, a path, a quote, a case): the turn's deny rules name none of these words, since a
rule on words refuses a harmless search for them and passes a spelling it did not think of.
Every other spelling runs as it does without `HK_AGENT` (`hk STATUS`, `hk --socket=... status`, `hk tool <name> off`):
no ask or deny rule names an `hk` verb, and a respelled read only misses its allow rule
and goes to the mode. `env -u HK_AGENT` clears the mark this checks, and
docs/limitations.md says so (the approved "The agent runs as root" class). `hk run` and the other verbs that change
something are not refused: whether one asks is Claude Code's rule, not `hk`'s, except that `cmd_run` itself refuses
(exit 2) a run with `HK_AGENT` set and no case number in `HK_CASE`, since the server takes a run that names no case as
the user's own typed command.

**A turn's own tap is told in the turn's name.** A tap on a case or a finding (`hk case <id> <verb>`, a fold's list, `hk
resolve`, `hk dismiss --finding`, in every spelling: `cli._tap_body` writes the body of each) sends the turn's own case as
`case`, from `HK_CASE`, as a run does, and one with no case number is refused in the same words (`NO_TURN_CASE`). The
routes read it in one place (`_Handler._by`): `by` is `the user`, or `Claude Code, working on case <n>` (`cases.turn_name`),
and it goes with the tap. The timeline says it: `accepted by ...`, `dismissed by ...`, `kept as a task by ...`, `resolved: by
...`, and `a check by ...` for a Resolve's check. So does a close reason: `resolved by Claude Code, working on case 12: <reason>`,
and `dismissed: Claude Code, working on case 12: <reason>`, where a person's says `dismissed: <reason>`. A conversation is
told it as housekeepd's own message, in the turn's name ("Whose words"). `hk safe approve|resume|pause` sends the same
`case`: the entry keeps `by Claude Code, working on case 12` where a person's keeps the channel ("The safe list"), and the
safe list says so on the page and in `hk`. A tap at the page, in `hk tui` or by `hk` in a
person's terminal names no case, and its words are the user's. Noise, Should have pushed and Expected leave no name on the
case, whoever taps.

### hk tui

`hk tui` (`hkcore/tui.py`) is housekeepd in a terminal, made for zellij's web client and checked only there
(docs/limitations.md). It is a live view with keys to move and open details, and it acts: a finding's buttons after one
confirm, Resolve and Dismiss, Expected, running a tool. It does not mirror the page. The server alone decides what an
action does; the TUI computes only what it shows: the list's order, the taps' labels and the confirm's words. Its
screens are a list that follows the status, the dashboard, one item with its taps, and the tools. Python's standard
library only: keys through `termios` in cbreak mode (Ctrl-C and Ctrl-Z stay signals), on the alternate screen with the
cursor hidden and autowrap off (`cli.WATCH_ON`), and a frame is written whole (each line cleared to its end, then the
rest of the screen), only when it changed. No curses: its screen would be a second renderer of what `term.py` draws.

- **Screens are functions of what the server sent.** `rows_of(status)` is the list: what needs you (the prompts
  waiting, the warn and fail findings, then the open cases with `needs_you` and no prompt, as the page's Needs you),
  the notes, housekeepd's agent turns (`claude.agent.turns`), then the other open cases (the page's Cases), each case
  at most once among the case rows (a case shown by its prompt, its turn or its finding has no case row of its own,
  unless it needs you with no prompt waiting: then it is a Needs you row), numbered in that order. The
  dashboard view is `term.render_dashboard` whole, as `hk dashboard` prints it, in the window that scrolls; a finding's view is its line and the why of its case,
  its taps, then its card's section (`term.stream_lines`); a case's is its title and its conversation's state with the
  prompts that wait, whole (`term.prompt_block`, from the detail, never the status's cut copy), its taps, then the rest
  of `cli.case_text`, what `hk show <id>` prints (`f` unfolds its tool outputs). A case is read whole when its view opens
  and then polled for what is new (`cli.case_news`, as `hk ask` polls: 5 ms for a case whose whole takes 0.3 to 0.7 s).
  A turn writes its lines, its conversation, `why` and the row's `agent_*` as it goes, and the view takes those from the
  poll; it reads the case whole again once another field differs, since a poll leaves out the evidence and a tool's
  review, which change with the title or the case's end. A CVE group's member words can change with neither: an open view
  keeps its evidence until another field moves or it is opened again. So a view opens on what it is and what
  can be done. Every piece of text goes through `term.safe` first; a body is cut into the width at any character, so a
  command or a log keeps every space.
- **A frame is a head, one window and a keys row.** The head is a fixed row (two on the list: the verdict and the line
  that says which tools are off), clipped, never wrapped; the list's head, and a case's, a confirm's, a reason's and a
  form's title, when too long for its row, are whole at the top of the body (a finding's head, which names its host and
  tool, and a run's, whose state is kept in view, are only clipped).
  The keys row is last, clipped. Everything that grows is a row of the window between them: an item's lines and its
  taps (one a row), a confirm's words and its typed line, a form's tool description and fields, a run's output and how
  it ended. So only `fit` ever cuts, and a body cut at the bottom always ends in a "… N more lines" row, even when one
  row is all that is left. Each view names one row of its body, and the window moves the least that shows it
  (`into_view`): the list's cursor (with its group's heading, scrolling up), the marked tap, a typed line's last row,
  a form's field, a run's end. A scroll key lets go of it, and marking, typing, or scrolling back to it takes it back.
  A note (the answer to the last key, why the last read failed, or "…" while a request is on its way) takes the
  window's last rows, as many as it needs up to the whole window, cut by `fit`'s own marker, and the next key clears it.
  A run's state is in its head row ("· running", "· done", "· failed"), so it shows while the output is scrolled up.
  A pane too short for the head, one window row and the keys loses the head's second row first.
- **Only Enter sends.** A number (1 to 9 only: no `isdigit`) or Tab and Shift-Tab mark a tap, which is drawn as the
  list's marked row (only the first nine taps are numbered, since no key types a tenth: Tab reaches the rest), and Enter
  sends the marked one and lets go of it; Enter with nothing marked does nothing. Enter sends only a tap the window
  shows: `layout` takes the window's `follow` of the marked tap from the frame it draws, so while the last frame did not
  draw the tap (scrolled away, a note in the window's last rows, a window of one row, which shows only "… N more
  lines"), Enter takes the window back to it and sends nothing; a number and Enter typed together send at once. A
  confirm is a typed line under its words: `y` (or `yes`) and Enter goes ahead; Enter on anything else, or Esc, runs
  nothing and goes back. It opens at its top: long words end in "… N more lines" with the typed line below them, and
  typing takes the window to the line (opened at the line, a long command showed its end alone, with nothing saying that
  more stood above it). Everything that sends is a tap: a case's Allow and Deny of each command prompt, and Open the
  conversation. So no request that changes anything, and no `zellij action`, goes out on any key but Enter, and text
  with no line break in it can only mark, scroll, type, open a view or quit (a `q` outside a typed line quits; nothing
  is sent). That is what keeps a paste safe where the terminal sends it as keys: zellij's web client on a touch device
  (a phone, a tablet, a laptop with a touch screen) sends a paste as one character at a time, with no paste marks, and
  its input field drops line breaks (read in zellij 0.46.0's web client, not tried on a device). The list's cursor holds
  the item's identity (`tool|host|key`, a case's id, as the page keys them) and the mark the tap's (its kind, label and
  data), never a row number: a refresh that reorders the list or the taps keeps them on what they named, and one that
  changes or removes the marked tap lets go of the mark. Taps are taken from the frame drawn last, so a number read
  before a view's first frame marks nothing. A key that opens or closes a view ends the keys read with it, so keys read
  together never reach a screen that was not drawn. Keys typed ahead while a view loads act once its frame is drawn, so
  "1, Enter, y, Enter" typed fast runs a fix when the keys after its Enter come in a later read: four deliberate keys,
  as in a shell (a ruling, not a bug); read together, the keys after the Enter that opens the confirm are dropped, as
  above. A view sends one request at a time: Enter while an answer is on its way sends nothing. A confirm, a typed line
  and a run's output follow no refresh: nothing redraws them but their own keys and events.
- **A marked paste is never keys.** The terminal is asked to mark a paste (bracketed paste, `?2004`, turned off on every
  way out), and `Keys` holds a "pasting" state across reads and yields the whole paste as one `Paste`, however many
  reads it takes. A field that is typed into (the Tools form, a reason, a confirm's line) takes it as text, line breaks
  as spaces; every other view drops it with a note. So digits, Enter and "y" between a paste's marks never send.
  zellij writes a paste's start mark as its own write and holds a paste until its end (measured through zellij
  0.46.0), so a start mark is never split by more than the Esc wait and a paste always ends. An end mark inside the
  pasted text itself ends the paste there, and the rest of the text is typed keys, Enter among them: the TUI cannot
  tell a forged end mark from the real one (the protocol has no nonce), and the same text pasted at the shell's prompt
  in the same pane ends the shell's paste at the same mark and runs its tail as a command line. So no code here: a
  guard in the TUI would protect the smaller target while the shell stays open, and the fix belongs in the terminal
  that builds the paste, which should strip the end mark from the pasted text.
- **Every action is a route the page uses, with its payload.** A finding's fix button posts `/api/run` `{tool, host,
  args, confirm: true, for: {tool, host, key}}` after its one confirm in the page's words (the server's `fix_label` on
  the host and the tool's description from `/api/tools`, else the tool, host and arguments; `confirm_words`); a button
  of a tool only the page runs (`page_only`, which `cli.know_tools` reads at the start) is drawn as `hk` draws it,
  "[label] (only on the page)", and is no tap. Look into it posts `/api/ask` `{finding}` and opens the case; a note's
  Dismiss posts `/api/cases/<ids>/dismiss` `{}`, or `/api/findings/<id>/dismiss` `{}` for a note with no case (said with
  `cli.finding_dismiss_text`); a case's taps are its `taps`, in the server's order and the page's
  labels, posting `/api/cases/<id>/<verb>` `{}` (Expected after one confirm in `expected_words`, Accept after one that names
  the suggestion's title; a Dismiss of what the
  scout filed with an optional `reason`; Resolve with no timeout, as `hk resolve`), and the server's answer is said in
  `hk`'s own words (`cli.tap_text`, `resolve_text`, `dismiss_text`, `run_end`: the text `hk case`, `hk resolve` and `hk
  run` print), not a third copy of the page's. A command prompt that waits on the case has its taps, "Allow prompt N"
  and "Deny prompt N", posting `/api/prompts/<id>` `{allow: true}` (after one confirm that shows the command whole) or
  `{allow: false, message?}` (Deny takes a reason on
  a typed line). Allow and Accept ask, and no other tap of a case but Expected does: a number is typed for the screen that
  was read, and a refresh in between can put another tap under it (another prompt, or the case's Accept once a prompt is
  answered elsewhere), so "1, Enter" could let a command run that nobody had read. The confirm follows no refresh, and
  names what the yes is for. Allow is left out where the server marks the prompt `cut` or gives an `allow_why` (what
  would run differs). Allow does not wait until the whole command was shown, and that is a ruling, not a bug: the server
  alone decides whether a prompt may be allowed, the case view shows the command whole (from the detail), a window too
  short for it says so in its "… N more lines" row, and the command sits right above its taps, so marking Allow scrolls
  the window to the command's last lines, while the question opens at its first; the page's Allow does not wait for a
  scroll either. A question is not answered here: it shows its text and `hk prompt <id> answer`. The Tools list says
  which tools only the page runs ("page only") and opens no form for one; a form with no field to fill (no parameters,
  and one host) has no typed line (`q` quits there, and the arrows scroll its description); the form posts `{tool, host,
  args, detail: true, by_hand: true}`, each field as the page fills it (`initial_value`), trimmed and left out when
  empty, the host one of
  the names the server sends (a tool that runs on any host comes as the fleet's names), and `confirm: true` after its
  one confirm for a `changes` or `needs_confirm` tool. A refusal shows the server's words, a 410 on a prompt too. A
  run's output streams through `term.LiveStream` (its `render` keeps the lines, to fit them), and a run left with Esc
  goes on; how it ended ("Done." or "Failed: <why>") and its safe-list `offer`, which the CLI token gets without its
  code, are the body's last rows, the offer as the server's `words` and `button` with where to approve it. Every request
  that acts runs on a job thread, whose events reach the view that asked while it is open; the reads (the status, a
  case's detail, `/api/tools` for a confirm's words, a chart's history) and the conversation tap's `zellij action`
  (ended after `ZELLIJ_TIMEOUT_S`) run in the loop, so a housekeepd that stops answering holds the keys for up to
  `GET_TIMEOUT_S`, as `hk dashboard --watch` does (Ctrl-C leaves at once).
- **Open the conversation opens a case's conversation in a new zellij tab of the session it runs in** (`zellij action
  new-tab --name "case N" -- ...`): during a turn, or one due once a limit lifts (`agent.state` queued, running,
  waiting, closing or limited), `hk ask --case N`, which follows the turn and never writes to it; between turns the
  server's own "In a terminal:" command, `resume_cmd`, which is the conversation itself (docs/limitations.md: turns
  taken in a terminal). A case with neither has no such tap. Each is run in the user's
  own interactive shell, `$SHELL -ic '<command>'` (`/bin/sh` without `SHELL`, which reads no rc file unless `ENV` is
  set), as a tab opened by hand runs a command: a tab's command gets the zellij server's environment, not the
  caller's, and the shell's rc file (`~/.bashrc` for bash, read by `-i`) is where what `hk` and `claude` need is set
  (PATH, and the variables of the account Claude Code runs under). The command is the shell's own words, the same
  words "In a terminal:" shows outside zellij (no `ZELLIJ` in the environment), where nothing runs.
- **The terminal comes back on every way out**: q, Ctrl-C, SIGTERM, SIGQUIT (Ctrl-\) and SIGHUP put the modes taken at
  the start back (read from the `Screen` that took them) and leave the alternate screen; Ctrl-Z does the same and
  stops, and `fg` takes the view back, drawn whole; an error does it in a `finally`. A signal wakes the loop through
  `signal.set_wakeup_fd`, so a resize redraws at once. A failed read keeps the last answer on screen and says why
  until a read works, as `--watch` does (`cli.kept_frame`: the frame, and the why on its last line); a first read that fails is exit 3, before the terminal is touched. `tui` is
  in `AGENT_REFUSED`: it taps, runs and answers prompts as the user.

## The store

One SQLite file (`paths.db`), one connection behind one lock. Tables: `samples` (raw metrics, 14 days) and
`rollup` (5-minute buckets, a year), `runs`, `latest` (each card's last output, raw as every stored output is, and the
door redacts it on the way out; `detail` is 1 when it is a whole `--detail` run's, 0 when not, NULL on a row an older
housekeepd wrote; `exit` is the exit of the run that printed it, which outlives that run's row), `findings`, `events`, `pushes`,
`cases` and `timeline`, `host_notes`, `items` (baseline and Expected), `fix_codes`, `agent_prompts` (what Claude Code
waits on; an answered one is kept 30 days, an open one until it is answered), `agent_tools` (the approved digests),
`tool_states` (the tools turned off), `proposals` (every tool proposed and what became of it; the rows stay),
`inventory` and `meta`. A database from an older version gains its new columns in place when opened. Lock order is the engine, then the CaseBook, then the
store; the AgentRunner sits between the CaseBook and the store. The CaseBook never calls the engine. `Store.thin` drops what
has outlived its keep time, at the start and then once a day, as every such time is in days and a pass reads both metric
tables under the store's lock. Runs go at 7 days, events and pushes at 30, a timeline line's output (`timeline.detail`) at
30 while the line stays, a closed case at a year. For a tool's line (`cases.OUTPUT_KINDS`, which always has an output, `""`
for nothing) the case's detail then says so in the line's `gone` (`output no longer kept (30 days)`), which the page's fold,
`hk case` and `hk ask` show as sent, so a dropped output never reads as a tool that printed nothing. A closed finding goes at
30 days, unless an open case still reads it: then it goes with that case. The alert an open finding pushed stays as long as
the finding, since "Resolved" follows only one that reached the phone and asks its row.

`inventory` is its own history: one open row per (host, kind, source, name), and each gone row beside it for a year.
Only a scheduled run writes it, in one transaction per run (`Store.inventory_apply`), and a tool that printed no block
leaves it alone.

- The same version updates `last_seen`, and `flags` in place, with no history. On a run that isn't whole, a source may
  have been silent, so a row seen again, or replaced by another version, takes the union of the flags it had and the run's
  (as many as fit in a field): new exposure shows at once, nothing is dropped, and the stale words clear on the next whole
  run. A new row takes what the run gave.
- Another version closes the open row (`gone`) and opens a new one.
- A key with no open row reopens its newest gone row if that has the same version and went within the year,
  `first_seen` kept; otherwise it opens a new row. So a key's rows stay in the order they happened, and a change's `was`
  is the row before it.
- A row a run doesn't have goes only when the run was whole: the block closed, not exit 3, not cut at the output cap. A
  `binary` row waits for 7 days unseen as well, since a sample misses what wasn't running at that moment. While it
  waits, each whole run that doesn't see it takes its `running` and `exposed:*` words off (`last_seen` stays), so a
  stopped program never reads as running or open on a port; a run that sees it again gives them back.
- A key printed twice in a run keeps its highest version, digits compared as numbers and the rest as text, in any
  order, so it can't churn from run to run.

A host's first whole run takes its baseline (meta `inventory_base:<host>`). `Store.inventory_changes(host, since)` is
the one answer to "what changed": `new` when a key's first row opened after both `since` and the baseline, so nothing
from a first run or before it is new, `changed` for a row that replaced another, and `gone` when no row of the key is
left open; what is flagged `throwaway` is left out of all three, and keeps its row. `Store.inventory_rows` reads the open rows, with `counts` for every host whatever the other filters. Both take
the same `kinds`, `words` and `hosts` (the engine gives the fleet's; a host taken out keeps its rows, unread), and fold each
word once. `Store.inventory_reads` gives each host's latest whole run and its first (meta `inventory_read:<host>` and
`inventory_base:<host>`; only a whole run writes either).
`Engine.installed_rows`, `installed_changes` and `installed_reads` are what the API calls: `Engine.inventory()` is
the tool list behind `/api/tools`, an older use of the word.

## The watchdog

`watchdog/hk-watchdog` runs on another host from a one-minute timer. It reads `/etc/hk-watchdog.site.conf`, then
`/etc/hk-watchdog.conf`, with configparser; a later file wins key by key. Each run it checks `health_url`. When that
fails `fail_after` times in a row it pushes once: housekeepd can't do its work, with the `why` of its answer (made one
printable line, at most 200 characters); or, when it doesn't answer, what probing `internet` and `host` tells: the host's
network is offline, the host is down, or housekeepd is not answering. So a hub that can't push still reaches the phone,
through this host. When the watchdog's own host has no network, the check is not counted. After that push, the other of
the two (not answering after "can't do its work", or the reverse) pushes too once it holds for `fail_after` checks in a
row, so a daemon that dies while it says its pushes fail is still told, and a deploy's restart says nothing. It pushes
once more when housekeepd works again. A missing required key, or a file it cannot parse, exits 2 so the unit fails where
it can be seen; errors never quote the file, which holds the topic. Its state is one JSON file, and a run that can't save
it exits 1, for the same reason: without it no failed check is remembered, or one push goes out every minute. A redirect
is no sent push. An optional
`console_url` puts an ntfy view action, "Open console", on every push but that last one (`BACK_PRIORITY`), beside its
Click; a value an ntfy button can't carry (not http(s), whitespace or a control character in it (`_http_url`), or a `,`
`;` or quote, the simple Actions format's separators) is dropped with a log line that never quotes it, and the push goes
without the button. A push that ntfy still refuses with a 4xx while it carries the button (a value it won't take after
all) is sent again at once, once, without the button, with a log line that never quotes the value: refused every minute
with the same headers, it would never arrive, and a host that comes back meanwhile drops the pending down push.

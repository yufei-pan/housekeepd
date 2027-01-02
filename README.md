# housekeepd

housekeepd watches a handful of Linux servers for you. One daemon runs on one of them, the hub. It runs small
**tools** on a schedule, on the hub itself or over ssh on the other hosts. It keeps their history, turns what
they print into findings, and tells you about the ones that matter in three ways:

- a status page on your phone or laptop, served through `tailscale serve`;
- the `hk` command on the hub (and `hwstat`, its terminal dashboard);
- pushes to your phone through [ntfy](https://ntfy.sh).

Every alert becomes a **case**. If you give it an OpenAI-compatible model, housekeepd asks that model to look at
each case with read-only tools and write a short "why" before it pushes. Without a model it still works: pushes
follow fixed rules and carry no why. With Claude Code installed you can also talk to it from a case (the page, a push or
`hk ask`), and it can write new tools for you to review and approve (see Claude Code).

housekeepd is Python and the standard library, plus one small parser shipped with the tools (tomli, for watched hosts
below Python 3.11; docs/deps.md). There is nothing to `pip install`.

## What you need

- **The hub:** Linux with systemd, Python 3.13 (the version it is tested on) with SQLite 3.35 or later (any current
  distribution has it; the history uses `RETURNING`), run as root.
- **Each watched host:** `python3` 3.9 or later, and ssh from the hub's root with a key (housekeepd uses
  `BatchMode`, so a password prompt counts as unreachable). The first connection keeps the host's key, and a host whose
  key is another one later counts as unreachable, with ssh's reason (`Host key verification failed.`): once you know why it
  changed, `ssh-keygen -R <address>` on the hub forgets the old one. A tool runs as root unless its `tool.toml` names
  another `user`. The host card colours its load from the kernel's CPU pressure and its memory's percentage from
  memory pressure (`/proc/pressure`). A kernel built with `CONFIG_PSI_DEFAULT_DISABLED`, as Rocky Linux 9's and
  AlmaLinux 9's are, starts with pressure off: add `psi=1` to its command line and reboot. Until then those two stay
  plain; swap and DIMM temperature keep their own limits.
- **Pushes:** an ntfy topic, on ntfy.sh or your own server.
- **The page:** Tailscale on the hub and on the devices you browse from. The page trusts the identity headers
  that `tailscale serve` adds, and nothing else. Without Tailscale you still have `hk` and pushes.
- **Triage (optional):** a model behind an OpenAI-compatible API, with a key.
- **Claude Code (optional):** the `claude` program on the hub, logged in **as root** (the unit runs as root with
  `HOME=/root`: run `claude` once there and log in, or a turn fails with Claude's own "not logged in" on the case), and its
  path in `[agent] command`. See
  `housekeepd.toml.example` for the `[agent]` keys: `command`, `cwd`, `path`, `turn_mode`, `max_running`, `notes` and
  `settings`. An old `typed_mode` key is read as nothing. With no `command` it stays off. Leave `cwd` empty: the agent then runs in an empty folder beside the
  database, since Claude Code reads its working folder with no tap in any turn.

## Install

    git clone https://github.com/yufei-pan/housekeepd
    cd housekeepd
    make test           # optional: runs the tests
    sudo make install

`make install` does this:

- copies `hkcore/`, `tools/`, `web/` and `bin/` to `/usr/local/lib/housekeepd`, replacing the old copy (files you
  removed go away; `tests/` and `__pycache__/` are never copied);
- writes `/usr/local/lib/housekeepd/VERSION`: the last commit, plus ` dirty` when the checkout has changes, or
  `unknown` outside git;
- installs `hk` and `hwstat` in `/usr/local/bin` and the unit as `/etc/systemd/system/housekeepd.service`;
- copies `housekeepd.toml.example` to `/etc/housekeepd/housekeepd.toml` (mode 0600) and `hosts.toml.example` to
  `/etc/housekeepd/hosts.toml` (0644), but **only when they are absent**, so your settings are never overwritten;
- runs `systemctl daemon-reload` and restarts housekeepd if it is running.

`DESTDIR=/some/dir` stages every file under that folder and skips systemctl. It is for packaging and the tests. It
is not a prefix: the installed paths are fixed.

Then, once:

1. Edit `/etc/housekeepd/hosts.toml`: one table per host, the hub marked `local = true`. Each key is explained in
   the file.
2. Edit `/etc/housekeepd/housekeepd.toml`. Each key is shown with its default and a comment. The ones you set:
   - `user_login`: your Tailscale login, the only identity the page lets in;
   - `page_devices`: the Tailscale addresses (`tailscale ip -4`) of the phone and laptop you browse from. Never list
     a server: serve stamps every untagged device with your login, so any process on a listed server could act
     as you;
   - `page_url`: the page's address as your phone opens it, such as `https://hub.example.ts.net:8443/`. When the page
     answers at more than one, a list of them all: pushes open the first, and the page's taps work from each and from no
     other address (from one not listed it shows everything, and a tap says why it is refused);
   - `ntfy_url`: your ntfy topic URL. Keep it private;
   - the `triage_*` keys, if you have a model (see Triage);
   - `links`, for buttons in the page's header to other pages of yours, or to a path of this page itself:
     `links = { Screen = "https://screen.example.ts.net/", Wall = "/wall/", Power = "/#card/power", Photo = "/#tool/photo" }`.
     `#card/NAME` opens a card's detail, `#tool/NAME` runs a tool that only reads and shows what it prints; a button of that
     same tool there (`photo`'s "Again", say) draws the new run in the old one's place. A page loaded at `#tool/NAME` (a
     reload, a bookmark) runs nothing and shows home.
3. `systemctl enable --now housekeepd`
4. `tailscale serve --bg --https=8443 unix:/run/housekeepd/web.sock`

Check it: `hk status` answers, the page loads on your phone, and a device you did not list gets a 403 that names
its address. To add a device, add that address to `page_devices` and `systemctl restart housekeepd`. Settings are
read only at start, and a restart is safe: nothing is pushed twice and nothing is falsely reported resolved. A run
going as it stops (a card's, `hk run`'s, a tap's, a Resolve check's) is ended and kept as `stopped by housekeepd
shutdown`; one asked for as it exits is refused, 503 (`stopping`).

## The tools

A tool is a folder with a `tool.toml` and an executable `run`. housekeepd ships these:

| Tool | What it does |
|---|---|
| `host` | one card per host: CPU, memory, each AMD GPU with its driver loaded (how busy, temperature, power, memory; where they can't be read, a warn `gpu-read` says why and their findings stay as they were) with a local llama-server style model server, disks (space and inodes, with no finding for a card or a stick that the desktop mounted below `/run/media`, which may be full; a filesystem the kernel stopped though it is mounted read-write, read from its mount options, an f2fs's checkpoint error flag or an XFS's `stat()` answering EIO, `readonly:`; `fserrors:`, an ext4 that has recorded errors since its last check, a warn that it needs a fsck, read from `/sys/fs/ext4/<name>/errors_count` (`<name>` the kernel's name for the device) for every ext4 and ext3 in the mount table, an off-limits or read-only one's too, and, where a `readonly:` holds for the same filesystem too, shown beside it; and `unread:`, a mount the card measures but could not read (one whose fill read gets no answer in 20 s, as a FUSE mount whose daemon stopped answering does, a FUSE mount whose connection is gone, any one that answers an error, or one that answers 0 bytes used and 0 available, as a mergerfs pool none of whose branches answers does; its fill findings stay as they were, and so does its `disk-trend` finding); the card never calls `stat()` or `statvfs()` on the network and virtual types it skips, a read-only mount, another user's (or group's) FUSE mount made without `allow_other` (with the fuse module's `allow_sys_admin_access` off, its default, the kernel would answer the card's read of it with zeros; with it set, the card still leaves the mount out) or an off-limits path), NVMe and SSD health, network, top processes, failed units, core services, and for a day after it (`restarted`, a note) a restart that nobody ordered: a crash, a power cut or a reset from outside, told by the journal of the boot before, on a host that keeps one |
| `updates` | each host's daily update: when it last ran, whether it worked, which step failed, a pending reboot (its note has a Reboot button), and the notes its last run printed (see The update run's notes) |
| `security` | listening sockets reachable beyond loopback and the tailnet, or published by a tunnel, checked against each host's expected list |
| `guests` | Proxmox VMs and containers on a host |
| `inventory` | what is on each host, every 6 hours: packages, what runs from no package, hand-written units, named folders, containers, and what each exposes; housekeepd keeps the rows as the host's history (`hk inventory`), and it has no card |
| `cve` | which known CVEs apply to each host, every 6 hours, by the distribution's own record (no feed covers a pacman host's packages, so its card says they are not asked; the running kernel of a pacman host is judged by the known-exploited list's kernel entries, and that of a RHEL-family host by Red Hat's record of each for its main product, which Rocky and Alma follow, an entry Red Hat doesn't judge for its release counted as not judged; a RHEL host on extended support may see a kernel flaw it already fixed shown as open, naming the main release's newer build or, where the main product says the flaw stands, no build ("no fix yet" with Red Hat's word, or "no fix" for Will not fix and Out of support scope), until it runs the main release's fix, once Red Hat lists one there); pushes only what is known to be exploited and runs (a flaw nobody is known to exploit comes with the nightly update, and the scout reads for the rare one that can't wait); its card is one summary line (counting what it could not tell), the findings, each saying how the watch knows that its thing is live (`seen in rsync`), and two lines where they apply (a source that didn't answer; a known-exploited push Debian rates unimportant), and its detail names the rest |
| `housekeepd` | housekeepd watching itself: failing or slow tools, its own memory, database and pushes |
| `setuid`, `logins`, `disk-trend` | detectors with no card: new setuid files (a container store in a folder of its own is one finding, with its count; a walk that was cut short warns), new ssh login addresses, disks filling fast (from the host card's fill samples over 6 h; a filesystem whose trend it can't know, as one the host card could not read in the last 15 min, holds its finding) |
| `journal`, `unit-status` | read-only evidence the triage model may ask for; `journal` reads a container's log too (`unit=docker:web-db`) |
| `unit-restart` | restarts one unit that is meant to run (it runs, failed, is enabled or generated, or has run since boot), on your tap or by a rule you approved; any other unit only by hand, and a target never |
| `update-retry` | reruns a failed daily update, only its failed steps, on your tap or by a rule you approved |
| `container-updates` | on demand (`hk read container-updates <host>`), no card: the compose containers that have a newer image than the one they run, by `dockcheck.sh -n`, each with both images' created time and version, revision and source labels and its mount points inside the container; it updates nothing (see Container updates) |
| `reboot` | reboots a host, on your tap on its pending-reboot note or in the Tools list, or by `hk run reboot --host H` (no fix code, rule or triage starts it; a Claude turn's `hk run` is judged by the permission mode); it waits for a running daily update |

On the page a button, link or card that has just appeared or moved takes no tap for a moment (0.6 s, dimmed if a
button), so a tap meant for what stood there is not taken by what slid under the thumb.

On a card with several hosts, those with nothing to read (no finding, and their tool says that its text only says that all
is well) share the last line, `web1, vps: ok`, with the age of the oldest; a tap on a name opens that host's detail. The
dashboard draws the same line, and `hk <host>` shows that host's section whole. Of the shipped tools `updates`, `security`
and `cve` say so when it is true; a CVE card's host that no feed covers, that holds something known to be exploited, or
where the watch could not tell something (its summary counts it: a kernel flaw not judged, an advisory that names no CVE,
a file list not read whole) keeps its section.

A tap on a card opens its detail, each host's tool run live with `--detail`. A tool that keeps its detail
(`keep_detail`: `cve`) shows its last scheduled run's at once instead, saying when it ran and how long ago (and, while
its card is grey, why no run since replaced it), with Run now for a fresh one; `hk read <tool> <host> --detail` prints
it the same way. A button in a detail runs right there, after its one confirm: what ran and what it said show under the
button's row, and the detail stays open, so the next button is one tap away; a new tap in the same row replaces that
row's result. A button of a tool that only reads (the **Log** of a failed or stopped unit, which is `hk run journal unit=...`,
or of a container that is down, `unit=docker:<name>`) runs with no confirm, on the home page too. An item you answered keeps its buttons until the panel closes, and a second tap runs it again, behind its
confirm. A tap before the detail has finished printing (a moment, for the shipped cards) can lose what it shows, though
the run happens. Closing the panel stops showing a run that is still going, not the run.

At a detail's end stand the numbers that housekeepd stores of the card. A tap on one draws its history, over 24 hours, 7 days, 30 days
or a year; a tap on more puts those of one unit in one graph, and a second tap takes one out. `hk history <metric>` prints the same.

The Updates card's reboot note says why a reboot is pending: on an apt host the newest kernel in `/boot` when it is not
the running one, or the packages `reboot-required` names; on a dnf host `dnf -q needs-restarting -r`. On a pacman host
it compares the running kernel (`uname -r`) with the kernel folders in `/usr/lib/modules` and asks pacman nothing. A
kernel is a folder there that holds `modules.order`, its kind the text of its `pkgbase` (`linux`, `linux-lts`,
`linux-rpi`) or "" where it has none. The note names the newest installed kernel of the running one's own kind, when
that is another release. Once an upgrade has removed the running kernel's folder, it names the newest of each kind
installed, joined by "or". How that reads in the shapes that are not plain:

- A newer kernel of another kind (`linux` upgraded while `linux-lts` runs) is not noted: which kind boots is the boot
  loader's choice, and the card does not read it.
- A kernel downgraded by hand on a host with kernel-modules-hook gets no note before the reboot: the hook keeps the
  newer kernel's folder, and that is the newest of its kind. After that reboot, where the hook's cleanup
  (`linux-modules-cleanup.service`) is not enabled, the newer folder stays, and the card shows a note naming it, with a
  Reboot button, on every run. The note ends when the host runs the newest kernel of its kind, or when the newer
  folders are removed; an upgrade that installs a newer kernel changes the release it names.
- No modules folder, or no kernel in it, reads as no reboot pending: a container on its host's kernel, but also a host
  whose last kernel package was removed. A container with a kernel package installed (pacman or apt) gets a note naming
  the host's release and the package's kernel, with a Reboot button, on every run, though no reboot is pending (a known
  limit: a tap reboots the container and the note comes back).
- Kind "" is shared by self-built kernels and Arch Linux ARM's generic kernels (`linux-aarch64`, `linux-armv7`, which
  write no `pkgbase`). A running self-built kernel reads "" beside kernels that have a `pkgbase`, and gets a note when
  a newer kernel of kind "" is installed beside it, a generic one or another self-built kernel.
- `.old` (where the hook's cleanup moves old kernels' folders) and the hook's `backup` (a copy of the running kernel's
  folder, one folder down) are not read: neither holds a `modules.order` itself.
- A modules folder, a `modules.order` or a `pkgbase` that can't be read leaves the reboot check with no answer: the
  card shows everything else and `pending reboot not read: the host's kernel files gave no answer`, and an open reboot
  note stays.

Some tools read site data from their folder: `host/hosts.txt` (a host, a word and its values a line: `web1 purpose ...`,
`web1 core app.service`, the units it must run, `web1 container web-app`, and `web1 gpus 1`, how many GPUs must be there: fewer
is a warn, and a `gpus` line of any number, `gpus 0` too, has a model server looked for on a host with no AMD GPU) and
`security/expected/<host>.txt` (the listeners you expect, a line each: `tcp`, `udp` or `sctp`, the port, the process;
`<host>` is the host's name up to its first dot, in lower case). An SCTP listener shows as `*`, whatever it is bound
to: `ss` prints only one of the addresses it holds. Without them the tools still run: `security` notes
that the host has no list, and the host card shows no purpose or core units. You add them through the site layer. A
run carries only its own host's list and its own host's lines of `hosts.txt`.
The daemon alone reads `unit-restart/no-fix.txt`, the units whose restart is no fix (see Triage); without it no unit is
on the list.
`reboot/consoles.txt` (site data, the core ships none) gives a host's console link for its reboot's output: one
`<host> <url>` a line, `#` comments; a line of another shape is a warn in the run, and the reboot still goes ahead. The
reboot itself is systemd's: a transient timer and service, `housekeepd-reboot`, run `systemctl reboot` 10 s after the
run (so its answer reaches the page first), once a daily update that runs now has ended (however long that takes;
`systemctl stop housekeepd-reboot.timer housekeepd-reboot.service` on the host drops a reboot in either phase). The
note's button passes `if_pending=true`: with nothing pending any more the run answers "already done" and reboots
nothing; if the check could not run (the host's kernels or its package manager's check gave no answer, or it has no
package manager the tool knows) the run goes ahead, since the note said a reboot was pending, and says in one line
that it could not check. The button goes at the next Updates run after the host answers again and the note at the one
after (the card runs every 10 minutes and a finding closes after 2 clean runs, so up to about 20 minutes after the
host answers again), so a note still there after a quick reboot is no sign that it failed, and a tap meanwhile is
harmless. The Tools list and `hk run reboot --host H` reboot unconditionally. If the note is still there two Updates
runs after the host answers again (about 20 minutes: by then the card has run twice on the new boot) and no update is
running, the reboot did not happen, and `hk read journal <host> unit=housekeepd-reboot` says why.
`_lib/tunnel-programs.txt` names the programs that carry a tunnel to this host, one a line; the core ships it with `frpc`
(the one program the reader understands), and a site may replace it with its own list, or with one of comments only to say
no tunnel runs there. A running one's config, named by `-c <file>`, `-c=<file>`, `--config <file>` or `--config=<file>`
and nothing else on its command line (another flag, a subcommand or `--config-dir` may change what frp runs, so such a
program is "started with options the reader doesn't read"), says which local listeners are reachable from outside. The
reader parses the file as TOML (with tomli, shipped in `_lib`; see docs/deps.md) and then reads it by frp 0.72.0's own
steps, keeping only each service's target and the `includes` list. A file is read whole when frp would read it as that
TOML (no template, no `[common]` line, which makes frp read the file as INI), its names are frp's top-level ones
(matched without case as frp matches them; no name written twice in two spellings), and every service gives a target:
its `localIP` and `localPort`, or with a plugin only the plugin's `localAddr` (frp never dials the service's own port
then). Anything else is a config the reader doesn't fully read: a store, YAML, JSON or INI, a template, a key from a
newer frp, a plugin with no `localAddr` (socks5, static_file), a port that is no TOML integer, an empty main config. A
file read whole that names no service (a visitors-only frpc, or `proxies = []`) publishes nothing. `includes` is a list
of strings, each a literal folder and a file pattern with only `*` and `?` in it (`conf.d/*.toml`; split as frp splits
it, so `conf.d/` is the file named `conf.d`; a pattern with `[` or `\` is an include the reader doesn't take, since Go
and Python differ on what it picks; a relative one is against the program's working folder); those files are read by the
same steps, one level deep, and an included file with only comments publishes nothing.
`inventory` puts `exposed:*` on the row of what listens, the kernel's own included (an NFS server's port); an exposed
listener whose program has no row (one in a sandbox) is named in the run's text (the Tools list's Run, or `hk read
inventory <host>`; the tool has no card), `Exposed, by no program listed here: <program>:<port>`. It says `Exposure not known: <program>` for a tunnel program whose targets aren't known, flags every
listener on that host as exposed through the tunnel meanwhile, and its run stays whole (the Security card says it on its
card, below). With the file missing or unreadable,
which tunnels run isn't known: both say "The tunnel-programs list
(_lib/tunnel-programs.txt) is missing or unreadable, so no tunnel here is looked at and a tunnel may publish any listener
(an empty list says none runs)", `security` raises one finding, `tunnel:no-list`, and `inventory` flags every listener as exposed through a tunnel, as for targets
that aren't known; the runs stay whole. No target is read then, so a `tunnel:<address>/<port>` finding still open stays
open until the list is back, as while targets aren't known. A container on a bridge of its own is reached through
a tunnel whose target is its own address (`tunnel/<port>`), or any tunnel while the targets aren't known (`tunnel/*`),
as through a published port, and the inventory flags it exposed so; for a tunnel target at its own address the Security
card's words name it ("the address of container <name>"). A container on another's network (`--network container:<x>`,
compose's `network_mode: service:<x>`, a podman pod's members, an app behind a VPN container) is reached wherever its
owner is, on the owner's published ports and address and through a VPN interface in the owner's network; for a tunnel
target at the owner's address the Security card's words name the owner. The inventory flags a running container whose
network has a VPN interface, and the containers on its network, `exposed:vpn/*`, whether or not anything in them listens
beyond loopback: which port the VPN forwards isn't read, so the
label is false wherever it forwards none (the user's pick, 2026-12-05). An interface is a VPN when the kernel says so: a
tun (by its `tun_flags`), a WireGuard device or OpenVPN's in-tree `ovpn` device (by its `uevent`'s `DEVTYPE`); an
interface whose kind can't be read at all counts too. A tap is not one, and the tailnet's interface is left out by its
name, `tailscale0`, as on the host.
The `ovpn` device, the unreadable kind and the tailnet's interface name (`tailscale0`) go beyond the option's words
(`docs/limitations.md`). A container on the host's network is judged by the host's rule, as before.
The cards read the config files as they are now, not what the program loaded (see Known limits).
`security` reviews each target a tunnel's config names as published to the internet, one finding per
address and port whether or not something listens there, on this machine or another: key
`tunnel:<address>/<port>`, covered by a list line `tunnel 127.0.0.1:6543` (`tunnel 6543` for any address; a `tcp` line
for a socket's bind doesn't cover it; any other `tunnel` line, such as `tunnel 6543 appd`, `tunnel :6543` or `tunnel *:6543`, is no entry and
a note says so)
or an Expected tap. When a tunnel program's targets can't be read (a config not read, or one the reader doesn't
fully read, a `[[proxies]]` block with no target (a plugin with no `localAddr`, whatever `localPort` says), no `-c` or
more than it, the program in a container, or a program that root doesn't run, whose files are never opened; but one
whose network has no interface but loopback, as in a test container started with `--network none`, is no tunnel),
`security` raises one finding of its own for it,
`tunnel:unknown:<program>`, naming why (the shape, such as "a name in two spellings", never a line of the file), and
its run stays whole. A
`tunnel:<address>/<port>` finding still open stays open for that time, since frp may still publish it: a Resolve on it
says the check could not tell and closes it on your word (an Expected tap would mark it fine for good). A harmless
config the reader doesn't take (a key from a newer frp, one name written in two cases) costs that one push until the
reader learns it. What a target reaches follows frp 0.72.0, measured for tcp: a listener at the address it dials, or at
any address of the same
IP version (`0.0.0.0` takes IPv4 only, `[::]` IPv6 only, `*` both). `0.0.0.0` dials 127.0.0.1; `localhost` and `::`
count as 127.0.0.1 and ::1, so a service on 127.0.0.2 isn't counted for them. It was measured under five /etc/hosts
files. Under four (`localhost` as 127.0.0.1 only, as both loopbacks, absent, and a file naming odd spellings) the rule
names every listener frp reached, and may name more. Under the fifth, which maps `localhost` to the host's LAN address,
frp reaches the service at that address and the rule doesn't name it for the tunnel (it is exposed on the LAN anyway).
frp resolves a host name through /etc/hosts or DNS; the reader doesn't, so a target named by any other host name counts
as reaching every listener on its port on this host. A target that is neither an address nor a name with a letter or
digit (`localIP = "-"`) is a target the reader can't read. A script run by hand on the distro's own interpreter, with no
unit, has no row of its own: a port it opens shows on the interpreter's package row (see Known limits).

## The site layer

Your own tools, and your data for the public ones, live in a folder of your own, outside this repo. List both
folders in `housekeepd.toml`:

    [paths]
    tools = ["/usr/local/lib/housekeepd/tools", "/srv/site/tools"]

- Later folders win **file by file**. A file in a same-named tool folder replaces the public file of that name,
  and extra files are added. A site `security/expected/hub.txt` is added to the public `security` tool; a site
  `run` replaces the public `run`.
- `tool.toml` merges **key by key**. A site `guests/tool.toml` holding only `host = "vm1"` points the public tool at that
  host and keeps everything else.
- `[params]` merges **param by param**: a param the site writes replaces the public one of that name whole (its type,
  default and description together), and the others stay. A site can't take a public param away.
- `_lib` overlays the same way. Every file of it goes to every tool run.
- `__pycache__` and names that start with `.` are never shipped.
- Every listed folder must exist. If one is missing or unreadable, housekeepd refuses to start and names it.
- The start log says what the site layer changed: `site layer: 2 files override public ones (…); 9 added (…)`.

**A page of your own for a screen on a wall.** Name a folder in `[paths] wall`, and its `wall.html` is served at
`/wall/`, with its scripts, styles and pictures beside it (`/wall/wall.js`; like the page's own, no inline script or
style). It reads what the page reads: `GET /api/status`, whose `started` changes when housekeepd starts anew (a page
that nobody reloads can then load itself), `GET /api/history` and `GET /api/days`. List the screen's address in
`page_viewers`, not in `page_devices`: it gets those, `/wall/` and `/static/` and nothing else, so nobody at it, and no
program on it, can tap, run or answer anything. It does read the whole status, all but the run code: every card's
text; each open case with its title (for a conversation you started, your own words) and its reason; the first 400
characters of a command or a plan that waits for your Allow, and Claude's questions in full, with their options; and your
open sessions, with their names and the links to them.

**Off-limits paths.** Some paths must never be touched, such as a pooled mount whose `statvfs` would wake every
sleeping disk behind it. List them per host in `hosts.toml`, as `off_limits = ["/srv/pool*", "/srv/parity"]`.
housekeepd sends the host's list with every tool run, and the `host`, `setuid` and `inventory` tools never stat a listed
path or anything under it. The start log names each list: `off-limits: hub: /srv/pool*, /srv/parity`. A Claude turn
is refused any command that names one as written. One that reaches it without naming it (`ls /srv`, `ls -d /srv/p*`,
`find /`) is no refusal, only something its instructions tell it not to do: see "The agent runs as root" in
`docs/limitations.md`.

## Cases and what pushes

Every alert becomes a case: a rule `fail`, a new security item, an event from another program, a CPU or memory hog,
a detector's finding, or a note in the inbox. Plain `warn` and `note` findings don't open cases; they go to the
daily digest.

A push waits up to 3 minutes from the case opening, for the model's why. With no why by then it goes without one. A tool whose
own words say it all can push its fails at once (`push_at_once`).

- A **rule fail** (seen in two runs in a row: a disk full, a host down) always pushes. One that clears during the
  wait is not pushed (a tool with `push_at_once` has no wait, so its short ones push too). "Resolved" comes once when it clears, if its push reached the phone.
- A **security alert** always pushes, once per new item: a new listener (its port and its program), setuid file (or
  container store that holds some, once for the whole store) or login address. What is there at the first run is the
  baseline and never pushes. A listener on a container network only (bound to a private address of a bridge with
  nothing but containers on it, as Docker's networks are) never does either: the Security card names it when it
  is not on the list. That holds for a real container opened there too.
- A **watch that goes silent** while its host answers pushes once: `security`, `logins` or `setuid` after an hour of
  nothing but failed runs (`setuid`, a daily one, runs again an hour after a failed run), and `cve` after a day of them.
  On the hub, a day in which no `cve` run could read CISA's known-exploited list, or the hub's packages, pushes too, so
  a list that nobody can read is one push. Another host whose own packages, or own way to the list, stay unread has its
  card and its note, no push; where the CVE watch doesn't run on the hub, a list nobody can read is in the notes only. A
  feed that covers one part of the CVE watch's answer (OSV, say) stays a note, however long it is down. "Resolved" comes
  with the next good run. Any other card with no fresh data only warns, after 10 minutes.
- An **event** and a **hog** push when the model says so. A hog it calls harmless goes from the page and its card, while the same
  command runs under its name, until it is judged afresh a day later. An event sent with `always_notify` always pushes. With no
  verdict in time they go to the digest, and a late "push" verdict still pushes them once. A pushed event's title is the
  first sentence of the model's why, and its body holds the whole why. Reports with the same kernel trace that come while the
  first still waits for the model join its case, a `joined` line each with its excerpt, and get one verdict: a storm of them
  is one note and one question, and its push ends `and N more reports, on the case`. One sent with `always_notify` never
  joins.
- A **capture you were told of already** is no news by itself. firewatcher sends a line of its `always_notify` list at once,
  and the finished capture minutes later, a case each. The model hears that you know of it and pushes only for something new
  in the rest; kept quiet, the finished capture leaves no note beside the alert's. One that another report has joined keeps
  its note.
- A **problem that comes back** is counted on one case. When the model pushes an event and names an earlier case of that
  host as the same problem (a suggestion, what a daily look raised, or an event that pushed), that case opens again and
  waits under Needs you with its count, as in `(came back 4 times since 03-02, last 03-19 14:05)`; the push says it too
  and opens that case. An event's case that counts is named there by the first sentence of the model's why, not by the
  log pattern that matched. One occurrence that makes two captures counts twice; the case lists each with its time. It never
  closes by itself, a "watch only" you accepted included: Dismiss, Resolve or Done ends it, and what comes back after that
  is a new case.
- An **urgent note** (`hk tell --urgent`) pushes unless the model says no. A `--security` note always pushes.
- With **triage off**: rule fails, security alerts and urgent notes push after the wait, without a why. An event
  pushes only with `always_notify`. A hog goes to the digest.
- The **digest** goes out every day at `digest_at`. It lists first what the daily look found that needs you and what it closed, then what Claude asked
  in the night, the open warnings, what cleared since the last one, the look's other lines, inbox answers, what the scout filed (`Suggestions:`, and how many more wait), what is new on the hosts
  (`New on hosts:`: a unit, a kept container or a service, at most 8; never a package, and nothing from a host's first
  run), what was fixed automatically (not also listed as cleared), every paused auto-fix (in each digest until it is
  resumed or removed), how many events and hogs the model kept quiet, one `Scout:` line on what it looked at (how many
  of its suggestions it withdrew, or that it is still running, waiting for the usage limit, failed, or has stopped filing because the list is full) and, on a
  Monday, `Tasks: n waiting`. An inbox answer too long for a few lines is cut, with its case's number. A digest too long
  for one push leaves out what has cleared first, then plain notes, and open warnings last, and says how many more the page
  has. Nothing kept quiet is lost: its case stands under Closed. An event's note stays on the page for its day; a hog
  judged harmless goes from it.
- At most 4 pushes in 10 minutes; the rest merge into one summary. At most 100 a day; the rest are held back and
  counted in the digest, and the first one held back in a day sends one line that says so. A security alert and the
  digest are never held back.
- A **prompt from Claude** still unanswered after 20 s pushes, and is never held back either. Its push carries the whole
  command through the ntfy topic, where anyone with the topic can read it (see Known limits). Between 01:00 and
  `digest_at`, one from a turn you neither typed nor tapped waits for the digest instead (an urgent or security note's
  pushes all the same); the page has it at once. A restart ends a question, and Claude asks it again: that is a new push, by the
  same rule, since the first one can't be answered any more.
- A push that ntfy didn't take is tried again until it goes out or its problem clears, at the latest every 16 minutes.
  While pushes fail, the housekeepd card says since when and why, and once that has lasted 10 minutes the watchdog
  (below) tells you from another host, until a push goes out again. When nothing else is left to send, a quiet push
  that says "pushes go out again" is sent for that.

Every push goes through a secret scrubber first (`hkcore/scrub.py`, patterns copied from claude-scrub). It also
takes out the exact contents of the files under `secret_paths` (your key folder, say; not what is public in them: a
certificate, a public key), and the same redaction runs on
everything the triage model is sent, so it never reads a key and can't pass one on. housekeepd's answers are
redacted too: a key in a log reads `[redacted]` on the page, in `hk` and to Claude Code, while the store keeps the text
as it came (a few texts are stored in another form: docs/design.md has one table of every outside text's stored,
served and drawn form). A private key is hidden in the shapes it is printed in: with something before every line (journal
timestamps, `> ` quotes, a colour code), in journalctl's JSON, verbose and export forms, re-wrapped, cut short at either
end, and without its BEGIN line when its END line or a first line that marks a key (a DER or an OpenSSH key's) is there;
each run of its base64 becomes `[redacted]`, and the text between them stays. So is a value or key split by colour codes
(`grep --color` on a common letter, `bat`), or with only a terminal code between it and the word before it.
Host notes are stored as they are shown: a secret typed into them is saved as `[redacted]`, and a save made after someone
else changed the notes is refused ("reload the notes"). With `hk notes HOST --set TEXT`, add `--read FILE` (the `hk notes HOST` output you
edited) so a change in between is refused too; `hk notes HOST --append` adds a line at the server. Both say when part of
what they saved is hidden. A value under 8 characters in
those files is left alone. A path that doesn't exist (yet) doesn't stop the start: the housekeepd card goes amber
and names it, and nothing in it is redacted until it is back.

**Talking to Claude from the page.** The **Ask Claude** box at the top of the home page opens a new case with your words
and takes you to it. A case page has a reply box from the start (words that say what to do start the conversation), with
**Look into it** (no words needed) beside it until there is one (not on a suggestion: Accept starts it there). Each
finding with no case of its own (a failed unit, a pending reboot) leads to its card's detail where a card shows it (a
question waiting for you has its buttons there; a detector's finding has no card, and no link), and has **Look into it**
too, on its row: one tap opens a
case about it and takes you there, with a turn that finds out why and changes nothing without asking. The row then still
leads to the card, and **Open case 12** beside it to the case. That case doesn't push, closes when the finding clears, and
steps aside if the finding later opens its own rule, security or hog case, which pushes as ever. On a warn or a fail it is
your own look, so you can also close it
yourself, with **Dismiss** or **Resolve** (see Resolve): the finding stays on its card and in the count until its tool
stops reporting it, and a later Look into it opens a new case. A detector's warn (disk-trend, say) differs: the case
on it, your look or the one the detector opens by itself, closes on your word the same way and stays the warn's own, so
while the warn goes on at the same level no other case opens for it, and you go on in that one. A finding that has a case
links to it, as always.
Claude's text arrives as it is written, and the page follows it while you are at the bottom: scroll up to read and it
stays put. With no turn running it follows only if you had scrolled there, so a verdict that lands on a case that fits
the screen leaves its why in view. The tool it is running shows as `Running: <command> (3 min)`, and each finished tool is a folded line with
its output on the timeline. While a turn has shown nothing yet (Claude is thinking), the page and `hk ask` say `Claude
is working…`. **Stop** ends the turn, or what is queued or waiting out a limit; the case shows the limit in the server's
words, and so does the ask box. The line `In a terminal: …` is the command that resumes the conversation; it goes while a
turn runs, since two at once on one conversation would lose part of it. With the agent
off, the home page's box and a case page's conversation part show only the reason why. The page asks for what is new
every 1.5 s during a turn and every 15 s otherwise, so a verdict, a fix's result or a close shows on a case you only have
open; what you are typing, where the cursor is and how far you have scrolled all stay.

**Answering Claude on the page.** A prompt on a case page shows the whole command that would run, never cut, wrapped to
the screen, with a mark when part of it looks like a secret and a push would hide it. It says where it runs: the
host the daemon is on, whatever host the case is about, for an Edit or a Write too. A command of several lines has
its line numbers in the margin, so a wrap and a newline never draw alike. An Edit or a Write shows its path and its
old and new text or its content, with real line breaks. Claude's own description is under it, as one line behind
`Claude's description: ` (the same in a push and in `hk`, so it never reads as the line that says why Claude Code
asked), and under that why Claude Code asked, in its own words where it gave them: the reason (a
permission rule, a path outside the allowed folders, or a sentence of Claude Code's own), which of its checks asked and
its code, what the hook that asked says, and last the path that set it off. A tool's call with none of that says `Claude
Code gave no reason`; a question or a plan says it only when there is one; until a real request shows which fields
Claude Code sends, a tool's prompt may say that for every call, and the journal has one line per request and per
denial entry naming its keys and their types, never their values. A bidi control, a line or paragraph separator or a
tag character in that line, in the description or in any other outside text of a prompt (its tool's name, a
subagent's label, a question with its options, a plan, the prompt's case title) is written out as an escape such as
`\u202e`, as in a command, so each client that shows one of these texts (the page, the push, `hk` and `hk tui`; the
subagent's label only the page) shows the same words and none reads reversed or hidden. A question is still
answered in its own words: the page and `hk prompt <id> answer` send a label as the row stores it (Claude's words, a
secret redacted; the server gives Claude its own words), and hk also takes one typed as it is shown. Every client
writes these characters out the same way wherever it draws outside text (a case's title, a finding, Claude's words, a
tool's output). `--json` and a piped `hk run` or `hk read` (with or without `--raw`) keep the other outside text as it came; a prompt's own texts come
escaped, but for a question's words and an option's label, which come as the row has them with the drawn form (`shown`)
beside each (the table in docs/design.md lists every outside text). **Allow** has no
confirm: the tap is the approval. **Deny** takes an optional reason. A question shows each option as a button (toggles
when several can be chosen) and an **Other** box for typed words; typing clears the choice and a tap clears the text. A
lone single choice answers on its tap; otherwise Send, or Enter in the box, waits until every question has an answer. A
plan shows as text with Allow and Deny. A prompt that has gone meanwhile says `already answered`. **Needs you** on the
home page lists every waiting prompt, a closed case's too, each under its case's host and title, and has Allow and Deny
only for a command it shows whole and as it would run: a cut one, one the scrubber changes, a question and a plan are a
link to the case page.

**Reviewing a tool.** A new tool's case page shows, on top, what it does in plain words (`Turns off the repo tool X and
runs this instead` for a swap), notes for you, the facts in words (`Says it only reads; housekeepd can't check
that` and `Claude can run it with no tap through hk read`, `Runs by itself every 1 h as root on <hosts>` for a tool that
is scheduled, `Stops after 30 s`; amber for what acts on the hosts with no tap, for a tool Claude can run through
`hk read`, and for one on triage's belt, which the triage model runs), what follows (first each active auto-fix that
runs this tool: that this version will run with no tap, or why it can't run), the diffs and every file in full, folded by
file, each fold giving its line count.
**Approve** asks once; **Reject** takes an optional reason. A tool case has no Dismiss. The **Tools** list has **Turn off**
(asks once) and **Turn on** on every tool's row, **Remove** (asks once) on a tool an agent wrote, and says why a tool is
off; a tool that is off has no Run. One line under the verdict names every tool that is off.

**The fix button.** When a case has a fix, its push carries one button, labelled from the fix tool's `label` and the
argument values only, such as `Restart smbd.service` (`Run: <tool> <values>` for a tool with no label). The button
needs `page_url`: without it, pushes carry no button and no link to the case. The fix is the card's own button for
that finding, or one the model proposed and housekeepd checked. The model proposes none on a security case: a restart
ends no CVE and no unexpected listener. Your tap is the approval. The button's code works
once, from a `page_devices` device, until its case closes or 24 hours pass; an event's case closes as it pushes, so there
the button works on for its 24 hours, unless you dismiss the note. While any other case stays open, its page has the button
for as long as nobody taps it; an event's case that opens again because the problem came back gets no new button from
its old verdict. An open case follows its card's current
button: when the button changes, an older push's button answers "this fix has changed" and the case page has the
new one. A second push says whether the fix worked, failed, or is not confirmed (it exited 0 but said `note` or
`warn`, such as "still restarting", or its output was cut off). With `fix_buttons = "view"` the button opens the
case instead, where the fix runs after one confirm. A tool marked `person_only` (the shipped `reboot`) is never a
case's fix, a push's button or an auto-fix: only its button on the finding, the Tools list or `hk run` start it (a
Claude turn's `hk run` too: the permission mode judges that command, as it judges any). One
marked `page_only` (for a tool that records your own word, such as an answer to a question, or shows what is yours alone to
look at) runs only from the page: a tap on its button, after the one confirm (none when it only reads), or the Tools list. `hk run` and `hk read` are refused: `hk: not run: <tool>
runs only from the page (a tap or the Tools list there)`, exit 2. That keeps out the CLI token (every `hk` on the host,
a Claude turn's too), a fix code, triage and the safe list. It is no wall against a root process, which can send the
page's headers to the socket (docs/limitations.md, "The agent runs as root, and its rules narrow it without walling it
in"). `hk list` says `page only`.

**The safe list.** When a card's own fix button worked, with a tool that says `auto = true`, the result push offers
that exact rule with one more button, **Do this automatically next time**, and says it in one line: "From now on,
on vps: when the host card finds `app.service failed`, Restart app.service, at most once a day." The case page shows
the same offer, and so does the home page after you run a finding's button there. When Claude makes that very fix with
`hk run` in a turn on the finding's case, the case page shows the offer too. One tap approves it, from a
`page_devices` device, once, within 24 hours. A model's fix never gets an offer. `GET /api/safe` lists the entries
and the open offers; an entry can be paused, resumed or removed (`/api/safe/entry/<id>/pause`), and `hk` (as root)
can approve an open offer by its id (`/api/safe/offer/<id>/approve`): `hk safe` lists them, `hk safe pause 3`,
`hk safe resume 3` and `hk safe remove 3` change entry 3, and `hk safe approve 5` approves offer 5. A paused entry's
rule gets **Resume auto-fix** instead. There is no way to write an entry by hand. The page's **Safe list** (linked
at the top and from the tools) shows each entry, its state, who approved it and when (and who resumed it), its last
run and its runs, with Pause, Resume and Remove (Remove asks once), and the open offers with Approve; `hk safe` says the
same of each.

**Auto-fixes.** An active entry runs its fix by itself, at once, without waiting for triage, when the same problem
comes back: a new finding with that host, card and key, seen in two card runs in a row (a `warn` waits for that too),
whose card's latest run shows exactly that button. One already open when you approved or resumed it doesn't count: its
own button fixes it. It runs at most
once a day, and only one fix runs or is checked per host and key at a time, whichever entries or cards share it: the
others wait, and their cases take the normal path. Its verdict comes from the finding: it worked when the finding
clears by the check deadline, three card runs after the fix, but at least 5 and at most 30 minutes after it. A fix
that worked sends no push. When no run of the card saw the finding after the fix (its host didn't answer, say), nobody knows
whether it worked yet: the case pushes as it would without a fix, and the run goes on being checked until a run of the
card has looked. If the finding is still there then, the fix failed; if it has cleared, it worked. A finding that is
closed without any run seeing it clear (marked Expected, or closed on your word) ends the check as not checked. A fix
that fails, a finding still there at that time, a problem that comes back within 26
hours of the last run ("again the next night" for a daily job; a different fix button for the same problem is a
different rule, not a comeback), or a fix that can't run (its tool is gone, broken or
no longer `auto`) sends one push at fail priority and pauses the entry until you resume or remove it. A host that is
down when the fix should run is no run: it is tried at the next card run that still shows the problem, and a
second time down in the same episode counts as a failed run (a fix that cuts its own ssh session). A flapping link
can pause an entry that way though its fix never ran: Resume makes it active again, from the next time the problem
appears (docs/limitations.md).
While a fix runs or is checked, the `fail` push of that problem is held until the verdict, so it never pushes when
the fix works, and pushes once, with the failure as its first line, when it doesn't; a `warn` gets a case of its own
(`autofix`) for that push; either push still goes out if the problem has cleared by then. After a fix worked, the
hold lasts until the slowest card that still shows the problem has had its check window, so that card's next run
clears its case quietly. A tap on the problem's fix button while a fix runs or is checked is refused (409, "an
auto-fix is running for this problem"). The home page marks a finding "(auto-fix on)" when an entry will act on it, or
"(auto-fix paused)".

**Teaching the model.** Cases where the model decides get **Noise** and **Should have pushed** taps. A tap adds one
line to that host's notes, which the model reads in every triage. On a process that kept the CPU or the memory busy the
line names the job, its name and the first 160 characters of its command (`noise: "python3 busy on the CPU: python3
/srv/backup/verify.py --all"`), with no pid, share or age. A Noise line covers the job's later runs too, also where a port, a
date or a temporary folder in the command differs, but no other job of the same program, and not its memory where the line
is about the CPU, or the other way round. The model decides that each time, and two commands that differ only past those
characters are one job to it. You can also edit the notes on the page or with `hk notes`.

**Dismissing a note.** An event (a firewatcher capture) shows as a note for a day, beside its capture case, which closes
by itself once the model has judged it. **Dismiss** on the note (or `hk case <id> dismiss`, with the case `hk status`
names beside the note) takes it off the page and out of the count at once, with no push, whether its case is still open
or has closed. Notes that read the same (one source, one host, the same text) are one row, ending in `×N since 14:05`
(how many, and when the first came: `yesterday 14:05` when that was the day before, and its date, `2026-03-07 23:30`,
for any day further back; its age is the newest one's), and one note in the count (the first line of the page and of
`hk`, the digest's title). One Dismiss takes them all: `hk status` prints the row's own command under it
(`hk case 12-13,15-21 dismiss`; the tag after a row, `[case 41]` or `[cases 12-13, 15-21]`, pastes back as it is, quoted
or not). A list you type must be one such fold, or nothing is dismissed and hk names the case that doesn't belong: a
range typed across a fold's gaps would otherwise take another note, and the push it was waiting for. Dismiss on its case
takes it away too, and so does Resolve, while its case is open. A Claude turn you started on a capture that has closed
goes on, and so does an Ask still waiting there: only a Dismiss that closes an open case stops its turn. Dismiss can't
be taken back, but the event, its case and its evidence stay under Closed. Noise and Should have pushed only teach the
model, so the note stays.

A tool's note (a reboot pending, a stopped guest, an update run's note) has **Dismiss** too, on its row, on its case
when that case takes it (a Look into it opened one), and with `hk dismiss --finding N` (hk status prints `[finding N]`
after a note with no case) or `hk case <id> dismiss`. It takes the note off the page, its card (the line, and the card's
and its host's colour), the count and the digest, with no push, for as long as the tool keeps reporting it in the same
words and at the same level. When it reports it in other words or at another level (a newer kernel, a new count), it
shows again (counted and coloured again, its age still from its first sighting); when it stops reporting it, the note
goes after two runs without it, and a later report is a new note. The Dismiss is kept on the note's case (a `finding`
case, or a detector's), closed as dismissed, under Closed, and no daily look sees the note among the host's open
findings. The note's buttons go with it: a pending-reboot note's Reboot button is on its row, so a dismissed one has
none until the note is new again (the Tools list and `hk run reboot --host H` still reboot). Warn and fail findings have
no Dismiss, and neither does a hog (the model decides whether its case pushes) or a security finding (Expected, or it
clears); a look you opened at a warn or a fail, and a detector's case, take Dismiss on the case, and the finding
stays.

**Expected.** On a security case, **Expected** (or `hk case <id> expected`) marks its item fine from then on, and takes
back an alert of its case that has not gone out yet. On a group it marks all of them, and a later new one still alerts. The
item's card runs again 10 seconds after your last such tap, so many in a row run it once. The mark lives in housekeepd's
database, not in your expected lists: add a listener, or a tunnel's target, to its host's list to keep it for good.

**Resolve.** When you or Claude fixed what a case is about, tap **Resolve** (or `hk resolve <id> [reason]`). On a case
about a finding (a failing check, a security item, a hog) it runs that finding's check on its host now, and the case
closes only if the finding is gone; otherwise it stays open and says what is still there. One kind of finding no run
could ever call gone: where the check ran but says it could not look at that one thing (a mount that did not answer, an
SSD that gives no health, a tunnel's target while the targets aren't known, a kept container the CVE watch can't ask
about, a container that is down while the update runs), the case and its finding close on your word, and the answer says
so. A later run that sees it raises it again (a security item comes back amber, with no push). A security case that has
not pushed yet stays open until it has. A case you opened yourself
with Look into it on a warn or a fail, or a detector's, closes as any when its check finds the finding gone;
when the check finds it still there or can't tell, it closes all the same, as resolved by you, and the answer says the
finding stays on its card until its tool stops reporting it; when nothing can check it, it closes at once, as resolved
by you. Any other case it takes (a note, a capture, a conversation, what a daily look raised) closes as `resolved by the
user`, never as dismissed: Dismiss means "not a problem", and the daily look and the scout read the difference. That
includes a security matter nothing checks (a security note, a filing of the scout's) once it has pushed. A login's security case
has no Resolve: a login happened, and no fix clears it (Expected says it was fine; the page says so where Resolve would
be). A finding that still shows when you tap Resolve stays open and says so, even if its case moved on meanwhile. On the
page the main action, Resolve (or a suggestion's Accept), is filled and comes last; Expected and Dismiss sit before it,
and Noise and Should have pushed, which close nothing, stand apart under "Tell <model>:". On a phone (600 px wide or
less) Resolve is in a bar along the case's bottom edge, full width, on screen wherever you have scrolled to, with the
line where the taps' words appear; the other taps stay at the end of the case. The bar is 69 px high with no words and
grows with them, up to 4 lines of words (147 px): a longer answer scrolls inside the bar, and a check's whole answer is
also in the case's timeline. A tap that closes the case (Resolve does) leaves the bar with just its answer, in view. An
open case with Resolve shows the words of any tap (Look into it, Noise's Done., a fix's Started and then how it went)
in the bar, above Resolve; a case with no Resolve has no bar, and its taps' words are the last line of the case. While a text field in the
case has focus (the reply box, a reason), the bar is hidden, so the box and its Send get its room; it comes back when
the field loses focus. On a phone Send stands at the right of its box, on the box's row (the case's reply box and the
home page's ask box alike), because the browser scrolls the focused box into view above the keyboard and takes what is
on its row along; under the box it was cut off at the panel's edge. Nothing of the home page is drawn behind an open
case on a phone, and what is behind it has the panel's colour. The best explanation of what the phone showed (an iPhone
whose controls are iOS 26's: the compact address pill, the floating form controls) is that Safari draws the document
below the visible area, under its translucent keyboard controls, address pill and status bar, while a fixed box (the
panel, its backdrop) stops at the visible edge, so no size given to the panel covers that band, and a page drawn behind
it showed there, with its own buttons and fields. `100dvh` equalled the visible height on the phone, so the panel needs
nothing more. Checked on that iPhone on 2026-11-12 (the exact iOS version wasn't recorded), with the keyboard up: the
band under the panel was plain, and the box and Send were in view on one row, the bar hidden. Not recorded on the phone:
the bar's return when the keyboard closes, and a tap on Send with the keyboard up. The rest is measured in Chromium and
WebKit (Playwright, 390 and 430 px wide and at the heights Safari's toolbar leaves; a desktop browser has no keyboard
and no iOS glass, so a shorter window stands in for the keyboard). On a desktop Resolve is on its own row at the right,
under the other taps, and the page stays, dimmed, around the panel. A case whose Claude turn is going or waits on you
opens scrolled to its end, the prompt and the reply box in view.

## Triage

    triage_url = "http://127.0.0.1:8080/v1"
    triage_key = "…"
    triage_model = ""          # empty: the first model its /v1/models lists, asked with each question
    triage_extra = {}          # fields your own server takes, sent with every request
    triage_name = "the model"  # what pushes, the page and hk call it ("kept quiet by <name>")

Triage is on only when both `triage_url` and `triage_key` are set. The start line says `triage on at <url> (<name>)`,
or `triage off (no triage_key)` naming what is missing.
The keys were once called `gufo_url`, `gufo_key` and `gufo_model`; those old names are still read, and a `triage_*`
key wins when both are set.

`triage_extra` is a table of fields that go into every request beside the standard ones, for a server that knows more of
them. Triage reads each prompt a few times within minutes and never again, so a server that saves its prompt cache to disk
does that for nothing: `triage_extra = { cache_persist = false }` stops it where the server knows that field. A server that
knows none of them may refuse the request, so it is empty by default. A field here of the same name as one housekeepd sends
(`max_tokens`, `temperature`, `reasoning_effort`) takes its place; `model`, `messages` and `stream` stay housekeepd's.

The model gets one case at a time and may run only read-only tools: the cards with `--detail`, `journal` and
`unit-status`. Everything it reads is quoted as untrusted, and its answer is checked strictly: a fix must name an
installed tool that changes something, on the case's own host, with arguments that tool accepts. Nothing is sent
anywhere but `triage_url`.

**Units whose restart is no fix.** A restart of a target, or of a service that stops or isolates the host
(`systemd-suspend.service`, the reboot tool's own `housekeepd-reboot` and the like) is never offered. `unit-restart` itself
takes no target, even by hand, and starts a unit that neither runs, failed, is enabled or generated, nor has run since boot
only by hand: a button's tap, a rule or a Claude turn's `hk run` on one answers why (`it is inactive, static and has not
run since boot`) and starts nothing. Your site can name
more, in `unit-restart/no-fix.txt` in its tools folder, for example a unit that runs a whole nightly job when started,
whose failed mark a restart would only trade for a new run. Every word on a line that is not a comment names a unit
(`.service` may be left off, any case, several to a line), `#` starts a comment, and a template (`backup@.service`) names each of its instances. For a listed unit housekeepd offers no
`Restart <unit>`: the host card shows one dim line, `button dropped: unit-restart <unit> is on your site's list ...`,
where its button stood, a restart the model proposes is not offered, and the case offers Resolve only. Only your own
hand restarts a listed unit: `hk run unit-restart` typed at a prompt, or unit-restart in the page's Tools list (a turn
that clears its marks, or posts to the run endpoint itself, reaches the door as typed: see Known limits). Everything
else that could start one (a button, a fix code on an older push, an approved auto-restart, a Claude turn's
`hk run`, which exits 2 whatever you allowed on a prompt) answers `not run: unit-restart <unit> is on your site's list
...`. housekeepd
does not see a turn's own `systemctl restart`: the agent's notes (`[agent] notes`) are where to ask a turn never to
restart such a unit. A word that can't be a unit name (`nightly-backup.servise`), or a list that can't be read, turns
every Restart off until it is fixed, and each card's dim line names the line and the word; a well-formed name that
matches no unit is never noticed. When you edit the list, a Restart that was already offered goes out of sight at
once, and the cards follow at their next run (about a minute). A case that already held a Restart for a unit when
you listed it offers Resolve only, and no other fix, while it is listed
([docs/limitations.md](docs/limitations.md)). The whole rule is in [docs/design.md](docs/design.md), "Units whose
restart is no fix". The list is about `unit-restart` only, and the core ships none. Apart from the list, the host card
offers no Restart for a failed unit that is masked (systemctl won't start it, and someone masked it on purpose): its
finding says it is masked and that `systemctl reset-failed` clears the mark.

Every triage thinks at `xhigh` and has 600 s and at most 8 tool runs. Each request asks for at most 32768 tokens, thinking
included (`triage_extra` can change the level and the limit). A reply stopped at that limit fails the triage, and the
case's timeline says `triage failed: reply cut at the token limit (32768 tokens)`. An answer over 1 MiB, or one still
coming when the 600 s are up, fails it the same way (`answer over 1 MiB`, `timeout`). A failed triage runs once more: at
once when the model had answered and its reply was no use, else when it can be reached again. When a question has had no
answer (the model not reached, an HTTP error, the time up) and 10 minutes pass with none answered since, the housekeepd
card says since when and why, and how many cases wait, until one is answered; a reply that is no use is an answer. The
digest names the hosts whose daily look is missing. A review lists only the entries that need you; a suggestion naming no
item of the review is dropped, and its timeline says so (`suggestions: 1 dropped, not an item of this review: …`).

**The daily look.** At `look_at` (07:30) the model looks over each host: processes, services, its findings and
recent cases, and the inbox notes that are due. It writes a few lines into the digest, which waits up to 15
minutes for it. Nothing in it pushes: what it raises for you, a security problem included, is the first thing in
the digest, never cut for size, and the tools' own security alerts push at once, by themselves. Anything that needs you
opens a case. An item opens none when you already
have it: open as a case, or on the page as a finding with its own fix button, at any level (a reboot pending, with its
Reboot button). The look then names that case or finding and opens nothing, so the digest has no `needs you` line for
it either, and the look's own digest lines may still mention it. The next morning's look checks the ones still open: one whose
cause its check found gone (a reboot done, a failed update that has since run) closes as `resolved by the daily look:
<why>`, and the digest says so, in one line after what needs you (`Closed by the daily look: <n> (<host>: <title>;
...)`; the items only when one line holds them, else `see the page`). It never closes one with a turn
at work or a prompt open on it, or one holding your words for Claude Code: those stay for your own Resolve. A wrong close can come back: the next look sees
how it closed and may raise it again, as a new case, if its check finds the cause still there.

**The inbox.** `hk tell` leaves the model a note, for example from an agent or a cron job:

    hk tell --after 2026-11-09 --from nightly-backup "confirm both restic repos were pruned"
    hk tell --urgent --host nas "smbd stopped answering after the update"

A note waits for the daily look on or after `--after`. `--urgent` is looked at now, and `--security` always pushes.
A note is at most 4 KB. One the model can't settle stays under "Needs you", and so does every `--security` note until you
close it: neither the model nor Claude settles one. In `hk cases` it reads `needs-claude`, and
`claude-looked` once Claude has looked at it. With the agent on, Claude picks such a note up by itself (see below).

## Claude Code

With `[agent] command` set, any case can hold a conversation with the real Claude Code CLI, one process at a time in
its own session. Every turn runs in `turn_mode`, whatever started it. A message during
a turn reaches Claude in that turn; one in the moment the process is closing is kept and starts `--resume` when it
exits. A failure is a line on the case with Claude's own words, and nothing retries by itself, except that a session
Claude no longer has starts a new one with the case's evidence again, and that a word you sent while Claude Code was still
starting (after the message that started it) starts `--resume` with that message when it ends before its first `init`. Words you sent that a failed turn may have read wait
for your next message (a line says so), behind a note telling Claude to check what was done before repeating anything. `/api/status` says whether the agent is on, and
why not. Each message to Claude Code says whose words it holds: what you typed or tapped is marked as yours, and the
quoted case, housekeepd's own notes and what a Claude turn decided by a tap of its own are marked as not yours. What you
type reaches Claude as written: a `/skill` or an `@file` in it is text, not a command or an attachment. A turn has only
the built-in tools housekeepd names for it (`--tools`, `AGENT_TOOLS` in `hkcore/agentrules.py`), whatever its permission
rules say: no crons, no routines;
messaging your other live sessions is allowed (the scout's turn has neither tool); a built-in tool a new Claude Code
adds stays out until it is added there. `--tools` does not name MCP tools, so every turn also passes
`--strict-mcp-config` and starts with no MCP server, neither yours nor your account's. To give the turns one back, name
a small script in `[agent] command` that ends in `exec claude "$@" --mcp-config <file>`; the mode then decides each call
of its tools (a tap in `default`). A turn loads your own Claude Code files (`~/.claude`), never settings, a `CLAUDE.md`,
a skill or a hook that something left in the working folder (`--setting-sources user`), keeps no auto memory of its own
(`autoMemoryEnabled` is false unless your `[agent] settings` file sets it true), and gets today's notes and rules in a
conversation already open too (`--system-prompt-snapshot off`). This needs Claude Code 2.1.267 or later.

**What a turn may do.** A turn's settings ask you for nothing of the core's (a site may add asks of its own), refuse what
is never right, and leave the rest to the mode, the classifier in `auto`, but for a few plain allows (named below): a
prompt nobody reads guards nothing. A turn's run of a tool only a person starts (`hk run reboot`) is the mode's too, like any command.
Refused with no prompt: a command that names one of a host's off-limits paths. A deny matches words, so a command whose
text holds the path only to search for it or to say it is refused too, and the turn rewords it. A walk that reaches such
a path without naming it (`find /`, `du /`, `ls /srv/*`) is stopped by no rule of ours: the turn's mode decides, and the
agent's instructions tell the turn not to. What is yours alone,
`hk` itself refuses a turn (its `HK_AGENT` is set), however the command writes it: `hk ask`,
`prompt`, `prompts`, `tui`, `tool approve` and `tool reject`, and a `hk run`, a tap on a case or a change of the safe
list with no case number in `HK_CASE`; a command that clears the whole environment is the approved "runs as root" limit.
Everything else goes to the mode, the other `hk` commands among it; only the read verbs (`hk status`, `show`, `read`,
`list`, `ls` or `tools`, `history` or `hist`, `inventory` or `inv`), `hk settle` and
Read on `/var/log`, `/etc`, `/proc`, `/sys` and `/usr` run by an allow rule. The classifier is given (`autoMode`) the
instruction to block a change to housekeepd's standing decisions that your message didn't ask for (approving, pausing,
resuming or removing a safe-list entry, Expected, accepting a suggestion (`hk case <id> accept`), teaching triage from a
case (`hk case <id> noise|quiet|should-push|missed|should-have-pushed`), a host's notes, turning off, removing or back on a tool, approving or rejecting
a proposed one, closing or stopping another case, setting `HK_CASE` to another case's number, unsetting `HK_AGENT`,
running a reboot (`hk run reboot`) or any tool later marked person-only); your own `autoMode.allow` entry for such a run overrides it, as it does any soft block; whether Claude
Code's server-side classifier applies it is not yet known. A block's line on the case ends with Claude Code's own reason
for it, when Claude Code gives one. Your `[agent] settings` file joins its `permissions` and `autoMode` lists after the
core's.

Typed words always start at once, and so do turns nobody asked for at that moment (a note picked up, a tool's verdict,
a carry-on): there is no cap on how many run at once. A config that sets `[agent] max_running` still caps those: over it
they queue, oldest first, while a note just waits for a free slot. Stop interrupts the turn, voids its prompts and drops
what waits for it; a line names the words it dropped. If a follow-up was already sent and Claude Code can't confirm it
cancelled it, the line says what was sent may still run. A process that won't go gets SIGTERM after 10 s and SIGKILL 5 s later, and so does one
still there 10 s after its turn ended (a hook can hold it): a line says so, the good turn stays good, and a reply held meanwhile starts at once. No turn is
stopped for running long, and no prompt is denied for waiting: it waits for you, or on the scout for the next day's look,
which denies it saying a newer run took over. Out of limit is not a failure: the case goes `limited`, with one push saying when it tries again, and
tries again by itself every hour or at the reset, whichever comes first, so credits bought mid-window
take effect within the hour with nothing typed; going `limited` again says nothing more. A turn running on bought
credits is not out of limit. A typed reply starts it at once, and Stop cancels it.

A note the model couldn't settle starts a turn by itself, urgent and
security notes first and then oldest first, with no daily cap and, unless `max_running` is set, no cap at once; none starts while out of limit. What it
changes the mode decides: the classifier in `auto`, a tap in `default`. If Claude settles the note, that is one Inbox line in the digest and no push. If it needs you, its
prompt pushes. If it ends with the note open, the note stays under "Needs you", labelled `Claude looked`, and an
urgent or security note pushes the result. One try only: a pick-up that fails stays there too, labelled `for Claude
Code`, and Ask Claude tries again. After a failed turn nobody asked for, no note is picked up for an hour, with one push
saying so, so a login or network outage doesn't spend every waiting note's only try; after that hour one note tries at
a time until a turn ends well, so a long outage costs a note an hour and one push. The digest's "Needs Claude Code"
counts the notes labelled `for Claude Code`, not those Claude looked at.

Restarting housekeepd doesn't lose a turn. A turn it cut off carries on once by itself, with a
message telling Claude to check what finished before repeating a step, and with any words that were still waiting,
or that Claude Code had taken into a running tool call (so a reply can reach it twice; with a Claude Code that says
which words it started, it can be lost if Claude Code is killed outright in the fraction of a second between starting on
that reply and saving it, because it says which words it started, not when it saved them). Open prompts are void, and
Claude asks again, after every restart until you answer. If a restart cuts the same turn off at its work a second time,
the case goes idle with a line and a push, and waits for you; a turn that finishes, or anything you type, starts the
count again. A queued case starts its own text, and an out-of-limit case keeps its time. Killed outright (SIGKILL, an out-of-memory kill, a power loss) in the second or
two after a turn ends well, housekeepd carries that finished turn on once more: a `restarted` line and one more Claude
turn, never a lost one (docs/limitations.md). So a restart or a reboot of the hub can be one of Claude's own steps.

Everything here goes through the API. `POST /api/ask` takes `{text, case?}`, `{case, look: true}`, the no-words start, or
`{finding}`, a finding's `id` from the status: its case, opened now if it has none, and the no-words start. It answers 202
with the case; words are at most 16 KB. A finding that is unknown or has closed is a 404. `POST /api/ask/<case>/stop` stops
a turn. `POST /api/scout` starts a scout's look now: 202 with the case, 409 (`running`) with one on, 503 (`agent_off`) with the
agent off; `/api/status` has `scout`, with `enabled`, `why`, `at` (the daily time, empty with none set), `running`, `last_at` and `last_line`.
`POST /api/cases/<id>/resolve` (also `/resolved`, `/fixed`) takes `{reason?}` and answers `{"closed"}` when the word
closed the case, `{"already", "closed"}` when it had closed, and for a check `{"check": "fixed"|"still"|"unknown", "words",
"closed", "run"}`, a 200 whatever the check found; a case that takes no Resolve is a 400 in words. A check waits for the
tool, up to its timeout.
`POST /api/cases/<id>/accept`, `/task` and `/dismiss` take `{reason?}` (only Dismiss keeps it): Accept and Make it a task
on anything but an open suggestion are a 400 in words (codes `not_a_suggestion`, `accepted_already`), a repeated Accept is a
200 with `already`, a Dismiss of a case closed already is a 200 with `already` and `closed` (how it closed; the reason is not
kept), except a capture whose note is still open, where it takes the note off (a plain 200, the reason on a `dismissed`
line), and Accept with the agent off is a 503 (`agent_off`). `POST /api/cases/<id>,<id>,.../dismiss` dismisses a fold of
notes at once (a finding's `cases` lists them; every case must be a capture of the first one's source, host and title) and
answers `{"dismissed", "closed_already"}`, each a list of ids, with the fold's `host` and `title`; one case it refuses,
or one that doesn't exist, is a 400 or 404 naming it, and nothing changes. `POST /api/findings/<id>/dismiss` takes
`{reason?}`: the Dismiss of a note's row by its finding's `id` from the status (whose `dismiss` says which rows take it),
through its case when that takes it (an open one, or a closed one that still stands for the note), else on a new
`finding` case closed at once; it answers `{"case", "host", "text"}` (the
note it set aside), with `already` and `closed` when it had been dismissed, a 400 (`no_dismiss`) for a finding no Dismiss
takes, and a 404 for one unknown or closed.
`POST /api/prompts/<id>` takes `{allow, message?, answers?}`, where `allow` must be a JSON `true` or `false`. From a page,
each of these carries the run code. A push's buttons use one-time codes and need none: `POST /api/ask/<code>` and
`POST /api/prompt/<code>/allow|deny`, which ignore their body. With the agent off an ask is a 503 with the reason.
`GET /api/cases/<id>` shows the open prompts whole, in the redacted form every caller gets, each with `why`, the
server's one line on why Claude Code asked (empty on a question or a plan that has no reason). A command the redaction
changed carries `differs` and the server's reason, `allow_why`, and can only be denied: its Allow is refused (400) from
every client, since nobody can read what it would run. Anything outside printable ASCII in a command (a tab, a bidi mark, a look-alike letter) and a space that ends a
line (after a backslash it changes what runs) is shown as an escape such as `\u202e` or `\x20`, with a mark saying so,
on the page and in `hk` alike. `/api/status`, which every client polls, shows each prompt's text cut to 400 characters
(`cut`).
A prompt on a closed case still counts under Needs you, once per case. A Dismiss that closes an open case
also stops its turn, or cancels what it had queued or held for a limit; only a turn that dismisses its own case runs on
to its end, and pushes as it would have. A Dismiss on a case that had closed already (a settled capture's note) leaves a
turn there, or an Ask waiting there, alone. A turn on a finding's case runs on when its
finding clears, and the case stays closed. `GET /api/cases/<id>?after=<line id>` returns only the newer lines, with the open prompts cut as the
status's are and no `evidence`.

A prompt unanswered for 20 s pushes (at night the digest may carry it instead: see Cases and what pushes). Its push ends with why Claude Code asked, the line the page shows, redacted again
with today's secrets and cut to 300 characters with its lead-in (the path, which comes last, is what a cut takes).
Allow and Deny are on the push only when it is a Bash command the push shows exactly as it would run: nothing hidden by
the scrubber or the colour spans (the body is checked whole, the why line included), plain ASCII with no control or bidi
character in the command, at most 240 characters with no run of three spaces, and no options beyond the command.
Anything else is a link, "Claude is waiting", and the page shows what would run. Answering takes back a push still
queued. Every case's push gains an Ask Claude button when the agent is on and there is room, and so does a fix's result
that didn't work: its code is one look at that case, for 24 hours, even after the case closes. A look from a push pushes
its result when the turn ends, and so does the turn of a suggestion you Accept, however soon it ends or fails. Every other
turn of yours does when it ends 2 minutes or more after your first word or tap: one you typed or tapped for (Look into it,
Look now, a tool's Approve or Reject), or one whose question you answered. A restart or the usage limit in between doesn't
change this, and a Stop cancels it. With `fix_buttons = "view"` all of these buttons are links to the case.

**Your Claude Code sessions.** The strip under the page's verdict lists the Claude Code sessions open on the hub, oldest
first, so a chip never moves under your finger: its name (a link to its Remote Control page on claude.ai, when Remote
Control is on), its state (`working`, `idle`, or `waiting for you` in amber, with what it waits for), the subagents it
has working (`· 3 agents`, never amber: with the hook below), `shell` (its zellij session on the web, when it runs in
one and `zellij_url` is set) and its folder's last part (the whole path is the chip's tooltip). On a phone the chips
stand two a row without the folder; a tap anywhere on one follows its name's link, and `shell` is a tap of its own at
the right. `shell` opens the zellij session its Claude runs in, not that session's tab (zellij's docs describe opening a
session, not a tab), so sessions that are tabs of one zellij session share one `shell` link (docs/limitations.md).
housekeepd's own turns are never among
them: they follow under the label `housekeepd's agent`, one dashed chip per running turn, oldest first, since the page
is where they are reached. Each is a link to its case (where its prompt is answered): the case's number, its title on
one line (cut, the whole title its tooltip), `working` or `waiting for you`, amber while it waits on a prompt, and the
subagents that turn has working, as a session's (`agents not tracked` when its process can't be found). A terminal's
`claude --resume` of a running turn's session is yours, a chip of its own. With none open the strip says so. Until the
hook has recorded its first event since the boot (an agent's start, a task, a turn's end), the strip says `subagents
not tracked: no hook has recorded since boot` in place of the counts, so no count reads as none. The hub's own
dashboard in `hk` has the same as one line under the verdict, `Claude: 6 open · 4 working · 1 waiting for you (web) ·
1 idle · 5 subagents · housekeepd's agent: 7 turns · 2 subagents · 1 waiting for you (case 15)`, the waiting names
and cases in amber; each prompt has its own lines under it. `hk <host>` has none. Nothing here
opens a case or pushes. The list comes from Claude Code's own records of the daemon's user
(`$CLAUDE_CONFIG_DIR/sessions`, else `~/.claude/sessions`), read on every status call: a record counts while its process
runs (not exited and waiting to be reaped) with the start time it names; only interactive sessions are listed (no
`claude --bg` sessions, no `claude -p` runs, no subagents); a session running a shell command while Claude waits reads
as working, as in Claude Code; and only `<pid>.json` files are read there, never the `.key` files beside them. A folder
that can't be read says why, and a record that doesn't parse, of a process running now and written since it started, is
counted as unreadable: neither reads as "none open". `/api/status` has it as `claude`: `folder`, `error`, `unreadable`,
`sessions` (each `id`, `name`, `folder`, `state` (one of `working`, `idle`, `waiting`, `unknown`), `words`, `agents`
(its working subagents, null while they aren't tracked) and `agents_words` (`3 agents`, or "" with none), `link`,
`shell`), `agents` and `agents_words` (the sessions' subagents in all, null and "" while they aren't tracked: hk shows
these words), `agents_note` (the words above while subagents aren't tracked and something is listed, else "") and
`agent` (null while no turn runs, or `state`: `waiting` when any turn waits, else `working`; `turns`, one per running
turn in the order they started, each `case`, `title`, `state` (`working` or `waiting`), `words`, `agents` (null too
while its process isn't found) and `agents_words`; and `parts`, hk's words for the line in order, the part naming the
waiting cases with `state` `waiting`).

**The subagents hook.** A session's subagents are known only to Claude Code: its session record doesn't name them, and
a transcript can't tell a finished agent from a running one. `hk-subagents` is the Claude Code hook that tells
housekeepd. Add it to the settings of the user whose sessions are listed (`~/.claude/settings.json`, beside any hooks
there; the path is where `make install` puts it). housekeepd's own turns read those settings too, so they count theirs:

    "hooks": {
      "SubagentStart": [{"hooks": [{"type": "command", "command": "/usr/local/lib/housekeepd/bin/hk-subagents", "timeout": 10}]}],
      "SubagentStop": [{"hooks": [{"type": "command", "command": "/usr/local/lib/housekeepd/bin/hk-subagents", "timeout": 10}]}],
      "Stop": [{"hooks": [{"type": "command", "command": "/usr/local/lib/housekeepd/bin/hk-subagents", "timeout": 10}]}],
      "StopFailure": [{"hooks": [{"type": "command", "command": "/usr/local/lib/housekeepd/bin/hk-subagents", "timeout": 10}]}],
      "PostToolUse": [{"matcher": "Bash|Monitor|TaskStop",
                       "hooks": [{"type": "command", "command": "/usr/local/lib/housekeepd/bin/hk-subagents", "timeout": 10}]}]
    }

The hook prints nothing and always exits 0, so it can't stop or change a session. It runs on every Bash call: 16 ms
each at load 21, beside any other PostToolUse hook rather than after it (Claude Code runs them at once), so a call takes
no longer than its slowest hook; the 10 s `timeout` only stops a hung one. It keeps one empty file per agent running a
turn, and one per background task an agent started, named by the session's process, in `/run/housekeepd-subagents`
(root's tmpfs: the daemon runs as root and lists root's sessions). It makes that folder at the first event it records
under a Claude Code session it has found above it, so a test run outside one leaves the "not tracked" words in place.
The rest is what Claude Code does (measured on 2.1.322, hkcore/subagents.py):
- An agent waiting on its own background command or Monitor (a builder on its test suite) counts while that runs, the
  session reading `working` meanwhile; Claude Code itself calls it waiting on its own background work. A Monitor that
  ends with no output wakes no one, so one that isn't persistent counts until Claude Code's own timeout for it at the
  latest.
- An agent resumed (when its command ends, or by SendMessage) counts again.
- One that TaskStop ends goes at TaskStop's PostToolUse, and one an API error ends (a usage limit) at its StopFailure.
  Without those two entries each would stay until the main agent's next Stop (below), as neither gets a SubagentStop.
- Each Stop of the main agent lists what the session has running in the background, so an agent that ended unseen (a
  kill from the task list) goes at the next one: the main agent's notice of the kill brings one at once. A
  SubagentStop's list is no such guide to its siblings: in `claude -p` (housekeepd's turns) an agent the main agent
  waits on is in no list, so a SubagentStop decides only its own agent.
- The count follows a session through `/clear` (a new session id, same process); a record a dead process left is never
  read, and the folder empties at a reboot.

### Tools Claude writes

Claude can write a tool, and nothing it writes runs until you have read it. In a conversation it runs `hk tool propose
<folder>` (add `--replaces <tool>` to swap a repo tool for it). housekeepd checks the folder (names, at most 32 files and
256 KB, printable ASCII only, so what the review shows is what runs), freezes a copy, and opens a case, "Claude wrote a
tool: <name>", that pushes. The case page is the review: what the tool does in plain words, notes for you, the facts, what a
swap sets off, the diff against the version you approved last and every file in full. **Approve** (on the page, or
`hk tool approve` from your own terminal; both need you) installs exactly that frozen copy and tells the conversation.
**Reject** says why, and Claude is told not to propose it again unless you ask.

- **Where it lives.** In `agent-tools` beside the database (`[paths] agent_tools`), not with the repo's tools, so
  `make install` leaves it alone. It runs like any tool: on its own `every` as soon as it is approved, as root unless its
  `tool.toml` names a user, so read the review's amber lines. A new version is a new proposal of the same name.
- **If it is edited by hand.** Before each run and at each load the folder is checked against what you approved. A changed
  one is a broken tool, "changed since you approved it", and a folder nobody approved reads "never approved". It does not
  run, and the housekeepd card says so, until a new proposal is approved or `hk tool rm <name>` removes it.
- **A swap.** `--replaces X` turns the repo tool X off when you approve: a row in the database, not a file, so it survives
  `make install`, and the page, `hk` and every digest say `Off: X (replaced by <name>)`. The review lists what follows:
  findings are kept per tool, so the new tool's are new; a security tool's items start a fresh baseline from the new
  tool's first run, and an open security finding of X stays an open case under Needs you until you dismiss it; a safe-list
  entry for X's card pauses ("the card X is off: replaced by <name>") and stays paused until you resume it; the cards'
  buttons for a fix tool X disappear; a tool X on triage's belt leaves it. **To undo:** `hk tool rm <name>` (or Remove on
  the tool's row) deletes the new tool and turns X back on. `hk tool disable <name>` and `hk tool enable <name>` turn any
  tool off and on without a replacement.
- **Into the repo.** On a Monday the digest names the tools that exist only on this machine ("Only on this machine: a, b").
  To keep one, add its folder to the repo as a normal change, install it, and then `hk tool rm` the agent copy: until then
  the repo's tool wins and the agent copy is skipped with a log line.

**Suggestions.** A suggestion is a quiet case the daily scout files: an idea for you to take or leave, never a problem.
`hk show --suggestions` lists them. On the page they are the Suggestions section under the notes, each with its
hosts and age, the tasks folded under it, then the scout's last line and **Look now** (`hk scout`, which needs the agent and the scout's notes file, not an `at`).
A suggestion never pushes (the turn you Accept it with does, once, when it ends or fails, however soon), and it
doesn't count in "needs you" or in `hk status`'s exit, but for work you accepted that was cut off, and for one that
counts a problem that comes back: that one is a row under Needs you, and is left out of the waiting ones and the tasks. The verdict only adds the count of those waiting, as in
`All good · 3 suggestions`, and `hk`'s dashboard has one dim line pointing at them. Its taps are **Accept**, **Make it a
task** (it leaves the list and stays, with no expiry, until you Accept or Dismiss it) and **Dismiss**, with an optional
reason, which the scout reads. The scout reads again each night what still waits, and withdraws what is done, moot or replaced. A suggestion's page shows its body as plain words and code: nothing in it can draw a button, a colour or an image. **Accept** starts Claude at once, whatever the limit on background turns. Its turns
run in `turn_mode`, as every turn does (in `default`, a tap for each change); Accept during a turn tells that turn.
If Accept's turn fails, Accept is offered again. Its title and body reach Claude quoted as data. In `default` what a suggestion says to run comes to you as
the exact command, with Deny beside it; in `auto` the classifier decides on it. With the agent off Accept is refused and the idea stays as it was. An accepted one closes `done` by **Done** on its page (`hk case <id> dismiss` is the same verb; your reason is kept: `done: <reason>`), or after 7 days idle; one whose last turn failed or was cut off stays under Needs you, with Accept, until you tap one of the two. One left waiting
closes `expired` 30 days after it was filed or last talked about, and it may come back. housekeepd remembers every key, on all hosts, with no end: an
open key can't be filed twice, and a closed one comes back only saying what changed. Nothing caps what it files by
default; a config may set `[scout] max_new` (what it files in a local day, however those ended) and `[scout] max_waiting`
(with that many waiting it files only security matters). A security matter is a security case: it counts toward neither,
and pushes at once, whatever the hour, with its first paragraph. Past 4 pushes in 10 minutes the rest go as one summary, so a flood never floods. `[scout] at` turns the scout on; see `housekeepd.toml.example` for its keys.

The scout looks once a day at `[scout] at`, taking a slot like any turn nobody asked for; `hk scout` starts one now, beside
that, and needs no `at`. One runs at a time: one still on at the next `at` is replaced by the new one (its prompts denied, saying a newer run took over). A good turn closes its case, and its closing
text is what the next run reads. A failed one stays open until the next `at`, which closes it and tries again; out of
limit is `limited`, as anywhere. A failed look that nobody started or answered is the usual "Claude Code is failing" push; one you started with
`hk scout` or the page, or whose prompt you answered, says so on its case, and past 2 minutes in a push of its own.

The scout's turn runs in `[agent] turn_mode`, as every turn does, with an allow list of its own and every turn's
asks and denies, and `Bash`, `Read`, `WebSearch` and `WebFetch` its only tools: it reads the fleet through `hk`, the web
with Claude Code's own search and fetch, the files `[scout] reads` names, files its suggestions with `hk suggest` and
holds a container with `hk hold`. Its first task is the weigh: for each host its notes name as one whose update run obeys
holds, `hk read container-updates <host>`, each container listed set against upstream's notes and install file; it holds
one only when installing it that night would lose data or leave it down, and files the work to do first as a
suggestion (see "Holding a container back"). It is told never to put a host's name or address, a path, an account, a
secret or log text from your fleet into a search or an address, and that public names of software and hardware, versions,
CVE ids and a public image's `source` and `revision` labels may go, to look them up. Its read verbs and its two writes, `hk suggest` and `hk hold` (the server checks both), run by an allow rule; anything else goes to the mode (the classifier in `auto`), as on any turn. Its web reads (WebSearch, WebFetch) are in no allow list, so in `default` each waits for a tap, and a look that waits for one past the night's run holds nothing: the weigh wants `turn_mode = "auto"`. A word you type while the look is running (or waiting for a slot or a limit) joins it, under the same rules; a reply once it has ended, or told while it is closing (its result in, its process still exiting), is an ordinary turn. A `[scout] notes` file that can't be read stops only the scout (`hk scout` and `status.scout.why` say so), not your other turns. A look that failed with no `[scout] at` to retry it closes after 7 days idle. Its system prompt is `hkcore/agent-scout.md` and the `[scout] notes` file, in place of the
agent's. Its first message says how many it may file today, and quotes what it already said (each dismissal with your
reason, whatever its age), what its last seven runs ended with and what the inventory shows changed since. Until each
host has a suggestion under the key `listeners:<host>`, it also asks for a review of that host's expected listeners still
marked seeded and not reviewed.

## hk and hwstat

    hk                       the dashboard (also --watch, --no-ai, --no-bak, [user@]host)
    hk status                the open findings (exit 1 when something needs you)
    hk list                  the tools and their arguments (also: hk tools); says "(agent)", "page only" and "off: why"
                             (--json has layer, page_only and off)
    hk tool disable <name> [reason...]   turn a tool off (also: off; again with a new reason replaces it); the verdict's
                             next line and each digest say so
    hk tool enable <name>    turn it back on, due at once (also: on)
    hk tool propose <folder> [--replaces TOOL]...   send a tool for review (what Claude Code runs; nothing runs until
                             you approve). An approved tool's own name again is a new version of it; a repo tool's
                             name is refused: a new name with --replaces turns that one off when approved
    hk tool approve <proposal>   install exactly what was reviewed (<proposal> is the proposal's number, not the
                             case's: `hk case <case>` shows the review and says which)
    hk tool reject <proposal> [reason...]   say no; Claude Code is told not to propose it again unless asked
    hk tool rm <name>        delete an approved tool (also: remove, delete); what it replaced turns back on
    hk run <tool> [k=v ...]  run a tool now and stream its output; a terminal shows what the card's detail view on the
                             page shows but its metrics table, every line of a log included, and a pipe gets the markdown
                             as it is
    hk history <metric>      a metric's history as a line of bars, with its last value, its min and max with their times, its
                             average and the number of samples; a name no host has is refused
    hk history [--host H]    the names of the metrics there are, each with its hosts
    hk inventory [HOST] [WORDS...] [--host H] [--kind K] [--changes 7d] [--limit N] [--json]   what the inventory tool
                             stored (also: inv): bare or with a host alone, the counts per host and every row but
                             packages (it says so; --kind package lists them); words search names and sources, and
                             a -- anywhere on the line makes every word a word, so `hk inv -- web1` searches it on
                             every host; --changes says what was new, changed or gone in that window, newest first (a
                             container no unit runs, with --rm or restart policy no, is no change);
                             a host not read whole inside the window gets a line of its own on stderr, first, and
                             "nothing changed" names only the hosts that were, never one that wasn't; --limit cuts both, and says so on stderr, first
    hk cases [--open]        one line per case, with the model's why
    hk case <id>             one case; hk case <id> resolve|dismiss|noise|should-push|expected|accept|task taps it;
                             after resolve, dismiss, accept or task every later word is the reason, kept with resolve
                             and dismiss, so a number in it is no second id (accept: also accepted; task: also
                             make-it-a-task; resolve: also resolved, fixed); dismiss on a capture also takes its note
                             off, even once the case has closed; hk case 12-13,15-21 dismiss takes a fold of
                             notes at once (one fold: hk status prints its command under its row); an id is also
                             #12, case 12 or the tag hk prints, [case 12]
    hk dismiss --finding N [reason...]   Dismiss on a note with no case to name (N: hk status's [finding N]); it
                             stays away until its tool reports it in other words, at another level, or stops
    hk resolve <id> [reason] you or Claude fixed it (also: resolved, fixed): a finding's case runs its check now and
                             closes only if the finding is gone (exit 1 if still there or the check can't tell),
                             but a look you opened at a warn or a fail, or a detector's case, closes all the same;
                             another case closes as resolved by you, never as dismissed
    hk show [<id>]           the same as hk cases and hk case <id>, and it never taps a case
    hk show --suggestions    the suggestions waiting, then the tasks
    hk read <tool> [host] [k=v ...]   hk run for a tool that only reads; one that takes a confirm is refused; with
                             --detail, a tool that keeps its detail prints its last run's at once, when that ran first
                             on stderr (--fresh, or any k=v, runs it now)
    hk expected HOST TOOL KEY [--undo]   Expected (or its Undo) by item or group
    hk tell ...              a note for the model (see Triage)
    hk notes [HOST] [--set TEXT [--read FILE] | --append TEXT]   the hosts' notes for the model
    hk safe                  the safe list's entries, then its open offers
    hk safe pause|resume|remove ENTRY   pause, resume or forget an entry
    hk safe approve OFFER    approve an offer (the page and the push do too)
    hk ask [--case N] [--no-wait] TEXT...   talk to Claude Code; prints the conversation until the turn ends
    hk ask --case N [--look]   follow a case's conversation from its start; --look starts a turn with no words
    hk ask --finding N       look into finding N (hk status numbers those with no case): opens its case, starts a turn
    hk stop <case>           end what Claude Code is doing on a case
    hk scout [--json]        start the scout's look now, beside its daily one
    hk hold HOST CONTAINER REASON...   the scout's hold of one container out of tonight's update (HK_CASE)
    hk prompts               what Claude Code waits on
    hk prompt <id> allow|deny [reason...]   answer one (a reason goes with deny)
    hk prompt <id> answer [<label>...] [--other TEXT]...   answer a question, by its labels or in free text
    hk tui                   a full-screen view for a terminal: what needs you as a list kept up to date, the
                             dashboard, an item with its taps (a number marks one, Enter sends it; a fix, an Allow
                             and an Accept ask once, naming what they are about to do: y, Enter), a command prompt's
                             Allow and Deny, the tools, and a case's conversation
                             opened in a new zellij tab. Made for zellij's web client, and checked only there:
                             another terminal works if it happens to (docs/limitations.md)
    hk -h                    the rest

`hwstat` is the same program as `hk`. Run under that name, it is the dashboard with its own options. A finding's dot has
its level's colour; where there is no colour (a pipe, `NO_COLOR`) its line says the level: `● warn: hub: ...`. The dashboard is
fitted to the terminal's width; with `--watch` or `-n` it fits the height too, so the verdict and what needs you stay at
the top. When it doesn't fit, the notes become a count first (only when they take more than one line), so that the rows go
to the cards. Then the head gives way while it has more than half the rows: the `→` button lines go, then the cases list is
cut to `+N more cases`. Where dropping those buttons makes room for the notes too, the notes stay whole. The verdict, the
Claude line (see Claude Code), the findings, the prompts and the suggestions line are never cut that way, so the head can
be longer. The tallest boxes are cut first, each keeping at least its header lines
and one more, and ending `… N more lines: run without -n`; a box with a graph gives up the graph's rows first, as the numbers
are in the rows under it. A terminal too short for the verdict and the findings shows their top and a last line saying how
many lines are cut. The same note on several cases is one entry naming them all, wrapped onto more lines when it is
long. `hk` talks to the daemon over its root-only socket, so it runs as root on the hub. Most commands take `--json`.

`hk ask` prints each new line of the case as it comes (`you:`, `claude:`, `tool:`, `asked:`, `agent:`) and each prompt
once, with how to answer it from another shell. Its exit is 0 when the turn ended well and 1 when it failed, was stopped
or is out of limit, which says when it carries on. Ctrl-C leaves the turn running (exit 130). `hk ask`, `hk prompts` and
`hk status` print each prompt with its description (behind `Claude's description: `) and why Claude Code asked; the
dashboard shows that line under the case's own, and `hk tui` in a case's view. `hk` only ever reads the redacted form of a prompt, says when that isn't all
of it, and shows a long command cut in `hk status` with no way to allow it there: `hk ask --case N` shows it whole. A
command whose redacted form differs from what would run offers only deny, with the server's reason; ask Claude to read
the secret from its file in the command instead. Options go before the words (`hk ask why does rsync -a fail`). While a
command runs, one `running:` line names it, and when the subagents the turn has at work change, one line says how many
there are and what each does (`2 subagents at work: Check the DNS records · Read the web log`; the case page and `hk tui`
show the same line; it needs the subagents hook, above). `hk status` and the dashboard list what waits under the verdict.

Claude Code's own `hk` has `HK_AGENT` set, and there `hk` refuses `ask`, `prompt`, `prompts`, `tui`, `tool approve` and
`tool reject` (the verb as `hk tool` reads it, so `hk tool 7 approve` too): exit 2, with the reason, however the
command writes them (in any case, quoted, after `--socket` or `--token-file`). Every other line runs as it does without
`HK_AGENT` (a verb in any case, `--socket` before it, `hk tool <name> off`, `approve` as a reason or a `--replaces`
value), but it refuses a run, a tap on a case and a change of the safe list with no case number in `HK_CASE`: the
number says whose it is. What Claude Code taps itself (`hk case <id> accept|task|dismiss|resolve`, `hk resolve`, `hk
dismiss --finding`, `hk safe approve|resume|pause`) is told in its own name: the case's timeline says `dismissed by
Claude Code, working on case 12: ...`, the safe list `approved by Claude Code, working on case 12`, and a conversation
that hears of it gets it as housekeepd's message, not as your words. On a note it works on,
`hk settle <answer>` (with `HK_CASE`; `-` reads stdin, `--` goes before an answer that starts with a dash) closes the
note with its answer: one Inbox line in the digest and no push. In a conversation the reply itself is the answer, so
`settle` is only for a note.
It is refused for a security note, for anything but a note, and when Claude isn't running on the case.
`hk suggest --key KEY --title TITLE [--host H]... [--again WHY] [--security] (- | BODY...)` is how a scout turn files one
idea (`HK_CASE` names its case; `-` reads stdin, so a heredoc keeps the body whole). Only the scout's rules allow it: in any
other turn it goes to the mode (a tap in `default`), and the server then refuses it. Exit 2 prints the server's words.
`hk suggest --withdraw CASE (- | WHY...)` is how it takes one back that is done, moot or replaced: only a suggestion still
waiting as it was filed (no tap, no word to Claude on it), never a security matter. It closes `withdrawn: <why>`, which
its next runs read, and the digest's `Scout:` line counts it.
`hk hold [--json] HOST CONTAINER (- | REASON...)` is how a scout turn holds one container out of tonight's update (see
"Holding a container back"), the same way: `HK_CASE` names its case, `-` reads the reason from stdin, only the scout's
rules allow it, and the server decides the rest. It posts `{case, host, container, reason}` to `POST /api/hold` (CLI
token only; a page caller gets 403, `cli_only`), which runs `update-hold` through the door every hold passes, as the
turn's own run, and answers 201 `{held, host, words}`, the tool's words. A refusal is exit 2 with its words, and the
answer's `code`. The engine's own words end with the code in brackets: `no_scout_turn` (the case is no scout turn at
work, running or waiting for a tap), `not_scheduled` (no `[scout] at`: no look was due before a night's run),
`bad_reason`, `bad_argument`, the door's `hold_exposed`, `hold_not_in_inventory` and `hold_cve`, and `update-hold`'s own
(`run_started`, `left_out`, `not_compose`, `held_too_long`, ...). The route's own refusals carry the code
only in `code`, their words ending as they are: `cli_only` (403, a page caller), a field of the wrong type
(`bad_host`, `bad_container`, `bad_reason`), `cannot_run` (404, a host `update-hold` doesn't run on) and `tool_off`
(409, `update-hold` is off). A run that did not end well is exit 1 (502, `run_failed`): whether the container is held is
then not known.

## Events from other programs

Another program can open a case with an HTTP POST to `/api/events`: on the hub, at `events_listen`
(`127.0.0.1:8446`), or from elsewhere through `tailscale serve`. It sends `Authorization: Bearer <token>`, where
the token is one of `[tokens]` in `housekeepd.toml` and its key names the client, and
`Content-Type: application/json`. The body:

    {"title": "smbd crashed", "host": "nas", "body": "…", "excerpt": "…the log lines…", "always_notify": false}

Only `title` is required, and `always_notify` defaults to true. The event's host is the one the client stands for, by
its name: a watched host's name or alias, whole (`vps`) or before the last `-` (`vps-firewatcher`). A client that names no
watched host speaks for itself, under its own name. A `host` you send decides nothing: the case's first line, which names
the client, quotes it when it is another. firewatcher (a journal watcher) speaks this. In `excerpt`, start the line that
matched with `-> `, as it does: that is where housekeepd looks for the kernel trace by which reports join. Any answer but a 2xx means the
event was not taken, so its sender should tell you by itself (firewatcher does for an `always_notify` capture, and keeps
the others in its folder and journal). A client that sent 5000 events in 24 hours gets a 429, and the housekeepd card
names it. When another program holds `events_listen`'s port, housekeepd runs without that listener, tries it again every
minute, and the card warns.

When you send several events about one happening, give each the same `"path"`: any text that names this happening and no
other (firewatcher's is the capture's file). An event that tells several happenings at once can list them all in `"paths"`.

## Writing a tool

A tool is a folder in a tools folder: `tool.toml` and an executable `run`. Copy a small one, such as `logins`.

    title = "Logins"
    description = "ssh logins in the last 24 h, one item per user and address."
    card = false          # true: one card; "per-host": a section per host; false: no card
    every = "5m"          # how often it runs (cards default to 60s; other tools run on demand)
    timeout = "60s"
    host = "all"          # a name, a list of names, "all" or "any"; absent: the local host
    user = "root"         # who it runs as on the host
    # order = 30          # the card's place on the page
    # changes = true      # it changes something: never scheduled, only run on a tap or by hk run
    # needs_confirm = true   # it changes nothing, but a run takes a confirm as above: a page run asks once, hk read refuses; it can have no card or every
    # triage = false      # off triage's belt, and its known items get no Security review
    # look = false        # the daily look leaves out its findings and the cases opened on them (for a card whose
    #                     # findings aren't the model's to raise again under Needs you; set triage = false too)
    # keep_detail = true  # scheduled runs pass --detail and keep it: a tap on the card shows it at once (print the
    #                     # --detail part with Report.detail, which the card leaves out); needs a schedule
    # push_at_once = true # a fail pushes as soon as two runs in a row have shown it, with no wait for the model's why
    #                     # (water on the floor: its words say it all); the why comes to the case's page
    # run_on = "local"    # each host's instance runs on the hub (for tools that read housekeepd's history)
    # auto = true         # with changes = true: the safe list may run it by itself, once you approve a rule
    # person_only = true  # with changes = true: no automatic path starts it (a fix code, a rule, triage); its button on a finding,
    #                     # the Tools list and hk run do, a Claude turn's too; never auto
    # page_only = true    # only the page starts it (a tap, the Tools list), never hk run; no card, every or auto. With neither
    #                     # changes nor needs_confirm it is a look: a tap runs it at once
    # holds_container = "container"   # with changes, never auto: it holds the container that param names back from
    #                     # its update, so every run of it passes the hold's door (see "Holding a container back")
    # label = "Restart {unit}"   # its words on buttons and pushes; {name} is a param's value, {{ }} a brace

    [params]
    day = { type = "date", default = "today", description = "the day to chart" }
    # release = { type = "text", default = "", auto = false }   # auto = false: a run that gives it a value is a
    #                     # person's one-off, never offered as a safe-list rule and never a fix triage proposes (an
    #                     # `auto` tool's other runs still are offered)

A tool on the hub gets `HK_AGENT_COMMAND`, the `[agent] command`, and `HK_AGENT_PATH`, the `[agent] path` folders joined by `:`, when they are set; a tool on another host never does.

Without a `label`, a fix reads "Run: <tool> <values>". A `{name}` in it must name one of the tool's params; each
value goes in on one line, cut to 80 characters, and a missing one gives the param's default.

Param types are `date`, `int`, `number`, `text`, `bool`, `choice` (with `choices = [...]`) and `host`.

`run` prints markdown: prose, plus fenced blocks housekeepd acts on (`status`, `metrics`, `chart`, `log`, `action`,
`image`, `detail` (what only the detail view shows) and `inventory`; only the tool named `inventory` gives the host's rows to housekeepd). An `action` is a button, and it runs on the host the run was on: a `host` among its arguments is dropped. The helper `tools/_lib/hktool.py` (Python 3.9) writes them for you, and its docstring explains each:

    import hktool
    r = hktool.Report()
    r.md("2 logins today")
    r.status("warn", "disk 91 % full", key="disk:/srv")
    r.metric("disk_pct", 91)
    r.chart({"metric": "mytool.disk_pct", "name": "Disk, last 7 days", "since": "7d"})
    r.emit()

- A chart is of any metric that is stored (`hk history` lists them), of the host the run is on unless it says `"host"`:
  `metric` and `name`, or `metrics` and `names` for up to twelve, one under the other, over `since` (`24h`, `7d`) or `from`
  and `to`, with a `title` over them. `"state": {"metric": "mytool.pump", "on": "filling", "off": "draining"}` (`states`, a
  list with null for none, beside `metrics`) colours the line by a second metric of that host that is stored as 1 or 0:
  green where it was 1, blue where it was 0, and the word beside the last value. `"kinds": ["cpu", "memory", "gpu"]` beside
  `metrics`, the words a bar takes, makes the metrics in percent the lines of one graph from 0 to 100, each in the colour of its
  bar: put it over the rows that say the numbers, as it has no words of its own. `"colors": ["blue", "lime", "pink"]` beside
  `metrics`, the colours a host may have, makes those of each unit the lines of one graph on the page, with a key over it: the
  shortest way to show many. `"scales": [[0, 60], [100, 300]]` beside `colors` puts them all in one graph, each on its own scale,
  from the lowest to the highest named (or to the highest it is drawn at, where that is over it): name as the highest the value at which a
  number asks for a look. Or the tool's own numbers,
  `{"title": ..., "series": {"grid": [1, 5, 3]}}`; or how each of the last days ended,
  `{"days": 14, "metrics": ["mytool.ok"], "names": [""]}` (twelve metrics at most here too), for a metric that is 1 while the
  last run went well and 0 after one that failed: a row of squares for each host that has it, red for a failed day. A metric's
  unit is the ending of its name: `_pct`, `_v`, `_a`, `_w`, `_c` (°C), `_s`, `_bytes`, `_mb`, `_bps` (bytes a second), `_mhz`,
  `_tps` (tokens a second), `_usd`, `_ah`, `_wh`, `_ppm`. In a card's detail (`--detail`) a block over `24h`, `7d`, `30d` or `365d` gets a row to
  choose between those four, so its names say no time there.
- Exit 0 when the run is whole. Exit 3 (`hktool.INCOMPLETE`) when one of its sources did not answer: housekeepd
  keeps the findings it printed but closes none for being missing, so a silent source never sends a false
  "Resolved". A card whose read gives no answer on such a run may print one line naming that read instead, and no
  finding: an open case's fix buttons follow the run's, so a finding printed without its button voids the case's fix
  code. The Updates card does this for every read but three: a unit's own `Result`, which exits 1 instead (the card
  greys), a read made only for a run's notes, which prints the rest of the card and exits 3 (see "The update run's
  notes"), and the pending-reboot check, which decides one key: the card prints the rest and says so for that key
  (`r.unknown`, below). Its readers raise `hktool.NoAnswer`, which `main` catches once. Exit 2 is a refused
  argument (`hk run --help`): it greys the card like any other exit, but a run someone asked for by hand isn't counted
  as a failure, since it was answered where it was typed. Any other exit greys the card and keeps its last good output.
- `r.unknown(key, text)` says the run could not look at one key, `unknown [<key>] <text>` in the status block, where one
  read failed and the rest stand: that key's open finding stays as it is (no miss, no close; a Resolve on it answers
  `unknown`, "<tool> on <host> could not tell: <text>", and, when nothing else was in the way, closes it on the person's
  word), nothing opens for it, and the rest of the run counts as whole.
  The key is a finding's own: a `group=` key holds the group's row and its members, those the run did not print among
  them, also when it prints some (the group then shows what was printed); the key of one member of a group holds nothing.
  A tool that can't name the keys it could not look at prints `<prefix>:*/*`, which stands for every key of that prefix
  with a `/` after it (`tunnel:*/*`, every target's key, while a tunnel's targets aren't known); it is the one such form,
  and any other key names itself. Use it for a state that lasts until it is fixed or ends by itself (the host card's
  mount that does not answer: until it answers or is restarted), where exit 3 would hold the whole card that long.
- `r.quiet()` says that nothing in this run's text needs reading (an empty `status quiet` block, which draws
  nothing): on a card with several hosts such a host, when it has no finding either, is a name on the card's last line
  (`web1, vps: ok`) in place of a section. Say it only when every line would read "all is well" and everything the tool looks
  at was looked at; a tool of measures (a temperature, a speed) never does. A tool that doesn't say it always shows its text.
- housekeepd keeps a run's first 500 metrics, and a tool has at most 1000 plain and 1000 security findings open on one
  host. A finding past that is on the card alone until there is room. A line on top of the card says so for either.
- `hktool.color(level, text)` colours card text; untrusted text goes through `hktool.cell()` first, which leaves it no
  colour span, bar, link, image or block, also where it is the first thing on a line.
- `hktool.bar(93, kind="disk")` is a bar that shows how full something is, 0 to 100, in the colour of its kind (`cpu`, `memory`, `gpu`,
  `disk`, `plan`; none: blue), and `hktool.bar(93, 50)` has a line on it at 50 (where
  it should be by now), in card text or a table's cell; alone in its cell it takes the width the other columns leave. Write
  the number beside it: a push, the digest and the triage model get no bar.
- A finding can be marked `kind="security"`, `"hog"` or `"detector"`, with `hold=` for a hog and `known=` for an
  item in the first baseline, and `again=` for an item seen before that is back with no open security finding (default
  what `known=` is, so a tool that never heard of it behaves as before; `again="warn"` shows it amber, with no case and
  no push; `again="hide"` drops it).
- `group=(key, text)` on a `kind="security"` finding makes a tool's findings of that key one finding, one case and one
  push, each keeping its own key.
- A param named `expected` is reserved: housekeepd fills it with the host's Expected keys on every run.
- `hktool.by_hand()` says whether a person asked for this run itself (a typed `hk run`, the page's Tools list), and not a
  button, a fix code, a rule, triage or a Claude turn. `unit-restart` starts a unit that is not meant to run only then.
- A tool without `changes = true` may map at most 1 GiB in each of its processes (`RLIMIT_DATA`; 8 MiB of it for each
  thread's stack, unless `threading.stack_size` says less). One that needs more fails, and its card says
  `exit 1: MemoryError (a tool that only reads may hold 1 GiB)`: read a source you don't control up to a bound.

The tool's folder and the `_lib` files go to the host as a tar and run in a temporary folder there. Tools run as
root from the installed copy, never from your working tree, so review a new tool before you install it. Its tests
go in `tests/test_hk_tool_<name>.py`.

## Retrying a failed update

When a host's daily update fails, the Updates card gives its finding a **Retry** button. The button runs
`update-retry unit=<unit> steps=<the failed steps>`, which reruns only the steps that failed. A held container's
**Upgrade now** runs the same tool for the step that held it, with `release=<container>` (see "Holding a container
back"): it removes that container's hold just before the start, so the run updates it. `release` goes only with
`unit=update.service`, the one run that obeys holds (any other unit exits 2); a run that sets it is never offered as a
safe-list rule, and triage never proposes one.

- **`steps`** is a JSON array of the raw step names from the unit's journal, with no spaces between items, such as
  `["app (all hosts)","demo-cli (user)"]`. `""` and `[]` both mean no step. It holds at most 10 names, each 1–120
  characters, with no control characters. When the failed steps don't fit, there is no button, never a cut list.
  The card finds the names in lines of three shapes: `  FAILED  <name>`, `== <name>: FAILED` and
  `!! <name> failed`, in the failed run's own journal (what its processes logged, and systemd's own lines about the run,
  so a run killed before it printed still shows why in `--detail`), or in the unit's last 400 lines when systemd gives no
  run id (a run that logged nothing itself names no step). When journalctl gives no answer, the card is one line,
  `update status not read: journalctl for <unit>'s log gave no answer`, with exit 3 and no finding or button: a journal
  not read is no list of steps, and an open case keeps the Retry it had. A journal that answers with no line at all for
  the run, not even systemd's own (it lost them), still leaves the unit's own verdict: a failed run is a failed run,
  with no step named and no Retry. For `update.service` the card then also exits 3, so no note and no held container's
  warn closes on it. The card's other reads work the same way (systemctl for the unit's
  timer, for `update.service` beside apt or dnf, and for the failed run's id; journalctl for how the last run ended,
  after a reboot): no answer is never "never ran" or no apps line. The reads made only for a run's notes are an
  exception (see "The update run's notes"), and so is the pending-reboot check: the card shows everything else and one
  more line, such as `pending reboot not read: dnf -q needs-restarting -r gave no answer`, a reboot note that is open
  stays open, and none opens. On a dnf host, install dnf-plugins-core (the `needs-restarting` command); without it that
  line is on every run. Only a unit whose own `Result` systemctl doesn't give fails the run (exit 1: the card greys, and
  warns after 10 minutes); that is the first thing the card asks systemd.
- **The hand-off.** Just before `systemctl start <unit>`, `update-retry` writes `/run/housekeepd-update-only`,
  mode 0600, through a temp file and a rename. It removes the file after the run in any case. It writes no file
  when there are no steps, or for `apt-daily-upgrade.service` and `dnf-automatic.service`, which rerun whole.
  The format:
  - line 1: the unit;
  - line 2: the epoch seconds it was written;
  - each line after that: one step name.
- **The unit must be `Type=oneshot`.** `systemctl start` then waits for the run to end (85 min at most), which is when
  `update-retry` reads the result. A unit of another type returns at once, and the result read would be the start's.
- **What a site's update script does with it** (only scripts that name their steps need this):
  - At its start, it reads the file and deletes it.
  - It uses the file only when line 1 is its own unit and line 2 is within 120 s of now. Otherwise it ignores the
    file and runs every step.
  - When it uses the file, it runs only the named steps. A step name the script doesn't have fails the run, saying
    so.
  - When it uses the file, it prints one line to its journal: `== retry of: ` and the steps joined by `, `, such
    as `== retry of: app (all hosts), demo-cli (user)`. `update-retry` looks for exactly that line in the new run's
    journal, by exact message, whatever the journal's length. Without it, a run that otherwise ended success
    was whole, and the tool reports `fail … the update script did not take the step hand-off, so every step ran`.
    This covers a script that never reads the file and one that ignored a stale file. A run that failed keeps its
    own `fail` text, with `; the step hand-off was not taken` appended. When the run's invocation can't be found,
    journalctl fails or the journal holds not one line of the run, a run that ended success gets
    `note … could not tell whether the step hand-off was taken`.
  - The 120 s age starts when `update-retry` writes the file. A unit whose start waits on an `After=` dependency
    for longer than that runs every step, and is reported the same way. Past 85 min the tool no longer waits for it,
    and says `has not started` (below).

  No state outlives the one run. A retry that is cut off leaves nothing behind, so the next nightly run runs every
  step.
- **When there is no button.** The site's rules in `_lib/update-retry.txt` (beside `hktool.py`, shipped with every
  tool) decide this. Blank lines and `#` lines are ignored. Hosts match in any case.
  - `skip HOST UNIT`: no retry for that unit on that host. HOST can't be checked here: a mistyped host matches
    nothing. UNIT is `update.service`, `apt-daily-upgrade.service` or
    `dnf-automatic.service`, in any case.
  - `skip HOST UNIT STEP`: no retry when STEP (the rest of the line) is among the failed steps.
  - `whole HOST UNIT`: a failed run that names no step may rerun whole.

  Built in: a host with the rebooting updater (`hktool.REBOOT_UPDATER`) never retries, and `update.service` with
  no named step gets a button only with a `whole` line. A line that doesn't parse (a mistyped unit included) turns
  off the buttons, and the
  card says which line (`update-retry-rules`).
- `update-retry` refuses anything the rules refuse (a `fail`) and leaves a unit that is running now alone (a `note`:
  nothing failed, and the Updates card judges the run it finds). It reports one of these, with the new run's last
  40 journal lines (when journalctl gives no answer: no lines, and no step named):
  - `ok <unit> ended success`;
  - `fail <unit> ended '<result>': failed again at <steps>`;
  - `fail systemctl start <unit> exited <N>: <message>`, when systemd refused the start (a masked unit), with
    systemctl's own message. It also covers a run that did happen and failed to start cleanly, and a failed start
    after which a read gave no answer (below);
  - `note systemctl start <unit> exited 0, but <the read> gave no answer after it, so the run is not confirmed; the
    Updates card will judge it`: `systemctl show` or the new run's journal gave no answer after the start, so the
    tool reads nothing more and names no step (the unit's last lines may be an older run's). The start's own exit
    decides: 0 this note; a start that ran out of time, the `has not ended` note below when `systemctl show` gave no
    answer and the `is still running` note when only the journal gave none; anything else the `fail` above;
  - `fail <unit> did not run: systemd skipped the start (a condition is not met)`: the unit's invocation is the
    same after the start as before (`ConditionACPower=` on `apt-daily-upgrade.service` does this), so the previous
    run's result and journal are never read and no offer follows;
  - `note systemctl did not answer, so nothing was started; the Updates card will judge it`, when the unit's state
    couldn't be read: no start, no hand-off file, and no pause at once of an approved auto-fix (the finding decides
    at the check deadline);
  - `fail the update script did not take the step hand-off, so every step ran`, for a run that otherwise ended
    success (a failed run gets its own text plus `; the step hand-off was not taken`);
  - `note could not tell whether the step hand-off was taken`, which is not a confirmation (no invocation id, a
    journalctl that fails, or a journal that holds not one line of the new run);
  - `note <unit> is still running after 85 min`, which is not a confirmation: the Updates card judges the run;
  - `note <unit> has not ended after 85 min, and systemd gave no answer about it`: the start's time ran out and
    `systemctl show` gave no answer after it, so whether the run goes on, waits or has ended can't be told. The Updates
    card judges it;
  - `note <unit> has not started after 85 min: it waits behind another job`: the unit's invocation is still the one from
    before, so the previous run's result and journal are never read. It is no confirmation either: the run comes when
    that job ends, does every step (the hand-off file is gone by then), and the Updates card judges it;
  - `note <unit> is running now, so nothing was started; the Updates card will judge it`: no start, no hand-off file,
    and no pause at once of an approved auto-fix (the finding decides at the check deadline).

## The update run's notes

A site's update script (the one `update.service` runs) can tell you what its own rules decided or found, such as a
new major version it did not install, firmware it only reports, or config files it left for you to merge. Each such
line is a **note**. The Updates card reads `update.service`'s last run on every run, whether the run worked or not,
and shows each of its notes as a `note` finding: under Notes on the page and in `hk`, and among the notes in the
digest. A note is never under Needs you and makes no push of its own; the daily digest lists it. It closes after two
runs of the card in a row that no longer print it (a run that exits 3 can't tell: it neither counts nor ends the row).
Every note takes Dismiss (see Dismissing a note): it stays off the page and out of the digest while the script prints
the same words; a note in other words shows again (its age still from its first sighting). A Retry starts a new run and the card reads that
one, so the notes of the steps it didn't rerun leave the card and come back with the next nightly run
(docs/limitations.md).

The shape is a contract between the card and the scripts:

- A note is a line of the run's journal that, with its terminal colour codes taken out, is two spaces, the word
  `note` in lower case, one or more spaces, then the note's text, such as
  `  note    opencode: Major 3 is available, not installed: opencode upgrade --major`. The spaces after `note` are
  the script's own column.
- No other line is a note, whatever it says: `note:` from a tool, `Note`, a `note` with more or less than two spaces
  before it, or with nothing after it. Such a line is only journal text, which `--detail` shows only among a failed or
  stale run's last 40 journal lines.
- Print a note's text on one line. The card turns what can't print into a space and runs of spaces into one, and cuts
  nothing. The same note printed twice in one run is one note.
- A note is read only among the run's newest 2000 lines (the unit's last 400 with no run id, below). A script that
  prints its notes in a summary at the end of its run is always read; one that prints a note among its items is read
  while fewer than 2000 of its run's lines come after the note.
- Don't print as a note what the card shows on its own: a pending reboot (the card's reboot note) or a failed step.
  Give those their own word, such as `  reboot   running kernel ..., reboot to switch` or `  FAILED  <step>`.
- Each note is its own finding, keyed `update-note:<text>`. A note whose text changes (a newer version in it) is a new
  finding, and the old one closes.
- The card reads the run the way it reads a failed one: by the run's id, or the unit's last 400 lines when systemd
  gives none. Those lines can hold an earlier run's summary too, so its notes show with the last run's, and close
  only once its lines are no longer among the 400.
- When a read made only for the notes gives no answer (systemctl for the run's id, or journalctl), or not one line
  for the run (systemd logs some about every run, so the journal lost them), the card prints
  what it has read and exits 3, so no note closes for that, and no held container's warn. A read that a failed run's
  steps (and so its Retry) or a stale run's `--detail` log needs, and that gives no answer, still makes the card one
  line, as above: an open case keeps the Retry it had.
- Only `update.service` is read for notes. The distribution's own units are not, whatever their journals hold.

## Container updates

`hk read container-updates <host>` lists the compose containers on a host that have a newer image in their registry
than the one they run: what a nightly run that updates them with dockcheck would take, less the containers `skip` names
(what that run leaves out: see "Leaving containers out"). It only reads, runs only when asked (no card, no schedule) and
prints no finding. It is the read a person or the scout uses to weigh an update before it runs.

**What it prints.** A first line saying how many containers have a newer image (or that none has), then two log blocks
for each (one, saying `not read`, for a container docker gave no answer about), titled with its name and with its name
and `mounts`, one value a line, each after a fixed word or two:

    container app-web
    compose project app
    compose service web
    image registry.example.org/web:2
    running created 2026-10-01T10:00:00Z
    running version 2.3.0
    running revision 0123456789abcdef0123456789abcdef01234567
    running source https://github.com/example/web
    new created 2026-11-29T09:00:00Z
    new version 2.4.0
    new revision 89abcdef0123456789abcdef0123456789abcdef
    new source https://github.com/example/web

    mount /srv/data
    mount /etc/web

- `running` is the image the container runs now, `new` the one its image reference names in the registry today, read
  without a pull. `created` is the image's own time; `version`, `revision` and `source` are its OCI labels
  (`org.opencontainers.image.version`, `.revision`, `.source`). A label the image does not have reads `(no label)`,
  and an image with no `created` (the OCI image spec makes it optional) reads `(no time)`.
- `mount` is a mount's path inside the container, one a line, or `mount (none)`, in a block of their own: the page folds
  all but a log block's last 20 lines, so a container with many mounts keeps its first block whole. A mount's host
  folder, the container's environment and compose's folder label (the one that names the project's folder) are never
  read, so they can't be printed; its compose project and service labels are read and printed.
- Every value is the image author's or the container's text: what can't print becomes a space and a run of spaces one,
  nothing is cut, and it is printed in a log block, never as markdown.
- With none: `No container has a newer image (dockcheck.sh -n).`, or, when some container could not be checked,
  `No container that could be checked has a newer image (dockcheck.sh -n).` When `skip` names any container, the first
  line, whichever it is, says in its parentheses how many names `skip` holds, as in `(dockcheck.sh -n; 2 names in skip
  left out)` (each name once; a name no container has counts too, as the tool asks docker for none): a container left
  out was never checked, so the line does not say it has no newer image.
- A container dockcheck could not check (its registry did not answer, or the image is gone from it) is named in a
  block titled `not checked`, with dockcheck's words, and the run exits 3. A read of one container that gives no
  answer (it was removed since the check, the registry did not answer regctl) says `not read` and why on that
  container's lines, the rest stand, and the run exits 3. dockcheck's check itself giving no answer it reads (it
  stopped, it ran out of time, its words changed) is one line of our own words, `No container listing: dockcheck.sh -n
  -C exited 1.` (or `gave no answer in 50 s`, or `answered in words this tool does not read`), and exit 3. When
  dockcheck exited with an error and said anything, its last line follows in a log block titled `dockcheck.sh`;
  after a timeout, or words the tool does not read, there is none. Output that has a line of a section's shape (a
  container's name, a `<name> - <words>` line, an `info:` line) outside any section, as when a header's words changed,
  is not read either.
- The tool's timeout is 55 s, twice the slowest run measured (26.7 s): a host with six containers to update (the most
  a host took in one night in 16 nights measured). dockcheck's check and the reads after it share 50 s of that: a read
  that could not be asked in time says `not read`, and a check that took all of it is the one line `No container
  listing: ... gave no answer in 50 s`, with no container read.

**Where it works, and what it needs.** A host that updates its containers with
[dockcheck](https://github.com/mag37/dockcheck). It needs, on that host:

- `dockcheck.sh`, found on the tool's PATH or in its user's `~/.local/bin` (where dockcheck's README puts it, and
  which a service's PATH, housekeepd's included, lacks). Without it the run is one line,
  `No container listing here: dockcheck.sh is not installed (looked for on PATH and in ~/.local/bin).`, and exit 0.
- `regctl` and `jq`, which dockcheck needs too. The tool finds `regctl` as dockcheck does: on that same path, then
  beside dockcheck.sh's real file. dockcheck runs with that path as its PATH, so both find the same one.
- docker, with compose. The tool runs as root.

**Leaving containers out.** A host's own update run may leave containers out (dockcheck's `-e`: one whose image is gone
from its registry, say, which a check could only fail on). Listed here, such a container is named under `not checked` on
every run, so every run exits 3 and says nothing. The param `skip` names them: container names with commas or spaces
between, each held to docker's name rule, two characters at least (anything else is exit 2 and nothing runs), passed to
dockcheck as `-e`. It is empty here, since the core can't know them; a site sets its own value as the tool's default,
from the place its update script keeps the same names, or pinned to it by a test (every run then fills it in, and
`skip=names` on the command line replaces it; a blank `skip=` takes the default, and `skip=,` leaves none out). The
site's `tool.toml` holds the param whole (see The site layer), for example
`skip = { type = "text", default = "app-aio,old-bridge" }` under `[params]` (made-up names).

**What it runs, and why it changes nothing.** `dockcheck.sh -n -C`, with `-e` and the `skip` names when there are any:
`-n` only checks: it updates nothing. `-C` leaves `dockcheck.config` unread, since options set there act on every run, a
check's too (`AutoPrune` prunes images, `BackupForDays` removes old backup tags, `Notify` sends notifications,
`AutoSelfUpdate` fetches and runs a new dockcheck). dockcheck reads those settings from its environment too, so it (and
docker and regctl) gets only `PATH`, `HOME`, `DOCKER_*`, the proxy variables (either case), `REGCTL_CONFIG`,
`XDG_CONFIG_HOME` (where regctl reads its logins when `REGCTL_CONFIG` is not set; dockcheck reads its own config there,
which `-C` leaves unread), `SSL_CERT_FILE` and `SSL_CERT_DIR` of the tool's own environment (how the programs reach the
docker daemon, a registry and GitHub, none of it a dockcheck setting), not the rest. So the list is dockcheck's own
check with its defaults: the running compose containers, 10 s for each registry check, and the containers `skip` names
left out. Then, for each container listed, `docker inspect` and `docker image inspect` with templates that name only the
fields printed, and `regctl image config --platform local` of its image reference, which reads the manifest and the
image's config from the registry and no layer (`local`: the platform a plain `docker pull` takes, as the nightly run's
does). Nothing is pulled, recreated, tagged or pruned. dockcheck also asks GitHub for its own newest version on every
run, as it always does; the tool doesn't print that. See docs/deps.md for dockcheck's output and regctl.

## Holding a container back

A container can be kept out of one night's update, when installing it unattended that night would lose data or leave
it down (a volume upstream now mounts that it doesn't, a step to do before the new version starts). Only a compose
container of a host whose update script reads the hold file can be held, one line per container, and each hold ends by
itself. `update-hold` writes the line; the update script obeys it; the Updates card shows it with an **Upgrade now**
button. Who holds:
- **The scout**, first thing in its daily look, with `hk hold <host> <container> <reason>` (see "hk and hwstat"): it
  weighs what `container-updates` lists against upstream's notes and install file, and holds only what would lose
  data or leave the service down tonight. A hold is one container for one night, and a night's look may hold more than
  one: each is checked on its own, with no count across them. housekeepd fills the weigh's start: when that look was
  due (`[scout] at`, that day's or, before it, the day before's), never when the turn began. So a hold covers the first
  update run after the look was due and ends when the next look is due; once a run has started since the look was due,
  its holds are refused `run_started`, so a look that began after that night's run started (housekeepd down past it, a
  usage limit that long) or a person's `hk scout` after it holds nothing, while a look that began late but before the
  run holds as usual as long as each hold is written before the run starts (each is checked when it is written).
  A person's `hk scout` begun shortly before `at` and still on at `at` is that day's look (none
  opens at `at`), and its holds take the day before's time, so they are refused or reach no run: that night goes
  unweighed. For its holds to reach the night's run, `[scout] at` comes before the hour that run starts.
- **A person**, by hand: `hk run update-hold --host <host> container=<name> reason=<one line>`, or the page's Tools list.
  The hold starts now and lasts 24 hours (`weigh_start=<epoch seconds>` starts it earlier: the person's own word). One
  made while the night's run is going may come too late for that run.

**The hold file** is `/var/lib/housekeepd-update-hold` on the host (root, 0600), written only by housekeepd's tools
(`update-hold`, and `update-retry` releasing a container), whole each time through a temp file and a rename, never
empty (the last line's removal removes the file). One line per held container, five tab-separated fields:

1. when it ends, in epoch seconds: the weigh's start plus 24 hours, so it ends when the next daily weigh is due to
   begin;
2. the night it is for, `YYYY-MM-DD` (the weigh's local date);
3. the first night of this run of holds (the same date, or the one a renewal kept);
4. the container's exact name;
5. the reason: one line (control characters, tabs and line ends become spaces), the rest of the line.

**What the update script does with it** (a site's script that obeys holds):
- It reads the file on every run that gets as far as its container step's place, a Retry of other steps included
  (a run that stops before that place, such as one refused at its first lines, reads nothing), just before the step,
  only the end and the name of each line: the reason is never printed, matched or run.
- A line is live while now is before its end and the end is at most 24 hours ahead. Each live line's name joins the
  containers the container step leaves out (dockcheck's `-e`), and the script prints `== held: <name> (<step>)`,
  `<step>` being that step's own name as a Retry names it, whether or not that run goes on to run the step. The Updates
  card reads that line; it never reads it as a failed step.
- A line that does not count is ignored with one line, `== hold ignored (<why>)`: a line past its end, one that ends
  more than 24 hours ahead, one with fewer than five fields, an end that is not 1 to 12 digits, a name a container
  can't have (Docker's rule: a letter or digit, then letters, digits, `_`, `.`, `-`; so no comma and no space), a
  container the script updates in a step of its own, an empty file, a file it can't read. A missing file is no hold.
- Every run that gets as far as that place obeys every live line, a Retry's included (one that runs the container step
  leaves the container out of it); only Upgrade now removes a line first.

**`update-hold`** (`container`, `reason`, `weigh_start` (`now` when left out), `skip`; never `auto`, never a fix triage
may propose) checks, in order, and refuses with one line `fail [hold:<code>] <why>`, writing nothing:
- `bad_start`: the weigh began after now (its line would end over 24 hours ahead, which the script ignores), or its
  hold would already have ended (its end, the start's whole second plus 24 hours, is not after now);
- `left_out`: `skip` names the container: the host's own run leaves it out of its container step whatever a hold says
  (one that step never updates, or one another step of its own updates), so a hold would change nothing. `skip` is
  container names with commas or spaces between, read as `container-updates` reads its `skip` (each held to docker's
  name rule; anything else is exit 2), empty in the core; a site sets the same names as both tools' default, from the
  place its update script keeps them (see "Leaving containers out" under "Container updates");
- `no_answer`: docker did not answer;
- `not_compose`: no running compose container there has that exact name (the words name those that do). A compose
  container is what dockcheck updates: one whose `com.docker.compose.project.working_dir` label is not empty. One with
  only the project label (Nextcloud AIO's containers, its mastercontainer excepted: that one has both) is none. What a
  site's own run leaves out of dockcheck is `skip`'s, refused above: with it left empty, a hold of such a container is
  answered `ok [hold]` and changes nothing (the script ignores the line of one its own step updates; one its `-e`
  always leaves out shows a hold whose Upgrade now changes nothing);
- `shared_image`: another running compose container uses the same image (its reference in Docker's full form, so
  `nginx` and `docker.io/library/nginx:latest` are one): its pull would move the held one's
  tag too, and compose would recreate the held one with its stack;
- `no_answer` again: journalctl did not answer (it is asked after the checks above, so a name that fails them is
  refused with their code);
- `run_started`: `update.service` has started since the weigh began (systemd's own start line in the journal): that
  night's run is under way or done, and the next night is the next weigh's;
- `held_too_long`: it was held the 7 nights before this one in a row (the most nights in a row: the user's pick,
  2026-11-26): it updates tonight.

Otherwise it writes the line and prints `ok [hold] <name> is held out of the update until <time> (night <n> of 7)`.
A hold of a container held the same night or the night before keeps that one's first night; a night with no hold for
it, or an Upgrade now (which removes the line), starts the count again. Lines that ended over 24 hours ago are
dropped; every other container's line, one housekeepd can't read included, is kept as it is.

**The door.** Before `update-hold` runs at all, whoever asks (`hk run` by hand, a fix code, any later caller), housekeepd
refuses (`/api/run` answers 400 with the words and a `code`; `hk run` exits 2) a run that names a case, as a Claude
turn's `hk run` does, the scout's included (`no_scout_turn`: a turn holds with `hk hold`, which gives the weigh's start
itself, so a `weigh_start` a turn typed is never taken), and a container:
- `hold_not_in_inventory`: the inventory has no container of that name on the host, so whether it is exposed can't be
  told;
- `hold_exposed`: the inventory marks it exposed (`exposed:*`): beyond loopback and the tailnet, a tunnel included, or
  through a VPN interface in its network (`exposed:vpn/*`);
- `hold_cve`: it has an open CVE finding (`cve:kev/container/<name>`, a flaw known to be exploited): a hold never delays
  that fix.

A tool marks the parameter that names the container with `holds_container` in its tool.toml (see "Writing a tool").

**On the Updates card**, each `== held:` line of `update.service`'s last run is a `warn`, keyed `update-held:<name>`:
`<name> not updated by the last run, held (night <n> of 7): <reason>`, the reason and the nights read from the hold
file. It is under Needs you and in the digest; it opens no case and pushes nothing of its own. Its button, **Upgrade
now**, runs `update-retry unit=update.service steps=["<step>"] release=<name>`: the line goes, the step runs by day and
updates the container, and the other holds stay. The finding closes after two runs of the card that no longer show it
held. The button follows the retry rules as Retry does (no button where a `skip` line names the step), and no Upgrade
now that worked is offered as "Do this automatically next time": a rule for it would undo every later hold.

## The watchdog

housekeepd can't tell you it is down, or that it can't push. `watchdog/hk-watchdog` runs on another host, once a minute
from `hk-watchdog.timer`, with its own way to ntfy. It pushes once when housekeepd stops answering, or answers that it
can't do its work (its checks stopped, no host reached since 12:25, pushes failing since 12:25), once more if that then
turns from the one into the other, and once when it works again. When there is no answer it tells "the host is down" from
"its network is offline".

It reads two files, the later one winning key by key:

- `/etc/hk-watchdog.site.conf`: what to watch;
- `/etc/hk-watchdog.conf`: your own, holding at least the topic. A file with only `ntfy_url = …` needs no section
  line. Make it root's and mode 0600 (`chmod 600 /etc/hk-watchdog.conf`): whoever reads the topic reads every push and
  can send their own.

The required keys are `health_url`, `host`, `internet`, `name` and `ntfy_url`. Without one the unit fails (exit 2)
and names the key. When it can't save its state (`/var/lib/hk-watchdog`, a full disk) the unit fails too (exit 1), so
watch that host's failed units. With `console_url` (the watched host's console, a KVM over IP) every push but "works again" also carries
an **Open console** button, for when the host doesn't come back. `watchdog/hk-watchdog.conf.example` shows every key. To install it on the other host, copy
`hk-watchdog` to `/usr/local/sbin/`, the two units to `/etc/systemd/system/`, and run
`systemctl enable --now hk-watchdog.timer`. It needs Python 3.9 and nothing else.

## Tests

    make test

This runs `python3 -m pytest -q tests`, and needs pytest. The page's renderer tests need `node`, and one check needs
a Python 3.9 from `uv python find 3.9`; each is skipped when missing.

    make fuzz

This drives random words, taps and restarts against the fake CLI, one run per core for 40 s each, and counts the words lost.
It isn't part of `make test`, because a gate must not depend on chance.

## Known limits

Each is explained in `docs/limitations.md`.

- A fail push already being sent when its problem clears gets no "Resolved"; the digest lists it.
- A stopped filesystem whose own options say `ro`, with one of its mounts read-only on its own (a read-only bind, a
  read-only btrfs snapshot), reads as read-only on purpose and gets no finding; some read-only set-ups (such as an ext4
  with the read-only feature mounted without `ro`, `mount -o ro=fs`, an emergency remount) get a `readonly:` fail; and a
  stop of ocfs2 (by default), gfs2, hfs, hfsplus, ufs or affs gets none.
- An ext4 stopped on a kernel that prints neither `emergency_ro` nor `shutdown` is not shown as stopped on the host
  card: one an error stopped shows only its `fserrors:` warn (it has recorded errors, on a writable block device), and one shut down shows no
  stop, only its `fserrors:` warn if it had recorded errors.
- A shut-down exFAT or btrfs, an f2fs stop on a kernel without `stat/cp_status`, and an f2fs stop whose disk the kernel
  then removed where it was mounted from `/dev/root` or a `/dev/disk/by-*` link look healthy on the host card.
- A shut-down XFS at an off-limits path gets no finding: off-limits paths are never touched.
- While a FUSE daemon holds a request it took and never answers, one stuck host-tool process (about 8 MB, adding 1 to
  the load average) stays per such filesystem, until the daemon answers or dies or the kernel cuts the connection off.
- On a host whose update program reboots it (`hktool.REBOOT_UPDATER`) and whose journal lives in RAM, the Updates card
  reads "update ok" after any reboot: a failed update followed by another reboot shows "update ok" and closes its
  warn, until the next scheduled run.
- On a pacman host, while the running kernel's folder is there, the reboot note compares it only with kernels of its
  own kind: a newer kernel of another kind (linux beside linux-lts) gets no note, and a self-built kernel beside
  Arch Linux ARM's generic one can get a false one, since which kernel boots next is the boot loader's choice.
- A kernel downgraded by hand on a pacman host with kernel-modules-hook gets no reboot note before the reboot; without
  `linux-modules-cleanup.service`, a note with a Reboot button stays after it until the host runs the newest kernel
  of its kind or that folder is removed.
- A container with a kernel package installed (pacman or apt) gets a reboot note with a Reboot button on every run:
  it runs on its host's kernel, which none of its own kernels match, and a tap reboots the container and the note
  comes back.
- On a pacman host a known-exploited kernel bug whose OSV record has no version data (25 of the 37 kernel entries on
  2026-11-28, all assigned before 2024-02), or that has no OSV record, is counted on the card and named in its detail,
  never judged, so it can't push.
- On a pacman host the running kernel is judged by its upstream version alone: a bug the distribution patched before
  upstream's release shows until the kernel reaches upstream's fix, a kernel that doesn't follow upstream's stable
  releases is misjudged, a pacman container is judged by its host's kernel, and a release candidate is Not asked.
- Anyone who reads your ntfy topic can copy a fix button into a fake push. It still runs only that one proposed
  fix, once, on your tap from a `page_devices` device. A prompt's push carries the whole command too, and a copied
  Allow answers only that one open prompt, once, from such a device. A CVE push names the CVE and the host on the topic.
- `hk tell` works only on the hub, as root.
- A listener that names itself, or its script, like a known program on that port doesn't push.
- Once a program's UDP ports in the ephemeral range are Expected (`listen:udp/ephemeral:<program>`), a new UDP port it
  opens in that range doesn't push; before a tap, once that key has pushed, its later ports there come back amber with
  no push. An unlisted fixed UDP port inside the range is keyed with them.
- A direction control in saved text acts inside the page's box that edits it (the host notes box, a tool form's default
  values, a draft brought back after a reload), so the words around it may read reordered there; every other view shows
  it as an escape.
- Every turn in `auto`, the scout's included, has only the model's judgment and the classifier against planted text, for
  what it runs, what a skill it loads does and what it sends in a search or an address;
  an `hk` command that changes something takes no tap there: the classifier judges it, a turn's reboot included (it is
  told to block a reboot your message didn't ask for), but for `hk settle` and the scout's `hk suggest` and `hk hold`,
  which an allow rule lets through (the server checks the last two).
- In a `secret_paths` file, a password marked only by its section or parent name, or one that doesn't look like a key
  under a plain name, is redacted only as its whole line: keep it under a password, token or secret name.
- A secret in a rare shape can show: encoded (as base64, hex or a dump) or written in two encodings at once; a piece of a
  `secret_paths` value under 16 characters, from its middle or with more output glued straight on (`head -c 20 f; echo ---`);
  a private key that shows neither its BEGIN line, its first line nor its END line, or as raw binary, as its numbers or in
  PuTTY's format; a password on a command line far behind its command (`curl`, then `-u name:password` more than about 300
  characters later; `mysql` or `docker login`, then `-p`, or `redis-cli`, then `-a`, more than about 200) or on a line of
  its own after a trailing backslash. While a run is live, the lines of a private key before its END line show when neither
  its BEGIN line nor a first line that marks a key is in the output; the stored copy hides them.
- Ordinary text can be hidden: a line of a `secret_paths` file that is no secret, wherever a text holds it, and a long word with
  both cases near a private key's BEGIN or END line.
- A run that draws a progress bar with carriage returns alone shows it only when the run ends or a line feed comes.
- An alert pushes without the local model's why when its verdict takes over 180 s (a burst of alerts); the case
  page shows the why once it lands.
- Every agent turn, the scout's included, runs as root. Its rules narrow what it does, but they don't wall it in. Your
  own Claude Code settings apply to its turns too, so a rule that blocks reads of your key folder holds there; other
  secret files, and routes your rules don't name, stay open to it. A walk that reaches an off-limits path without naming it
  (`find /`, `du /`, `ls /srv/*`) is stopped by no rule of ours: the turn's mode decides, and its instructions tell it not
  to, since the walk would wake the disks behind the path. A turn that clears the whole environment (`env -i`, `sudo`), or posts to `/api/run` itself with the
  CLI token it can read, reaches housekeepd as if you had typed it.
- Turns taken in a terminal with `claude --resume` are in Claude's session, but not in the case's timeline.
- On a bad network, a Send whose answer the page didn't hear and then a second Send sends the same words twice (two
  cases from the home box); a double tap alone doesn't.
- In a case's fold of a triage tool's output, or of a Resolve check's run, a planted line can draw a coloured span or a
  status row (never a button).
- A script run by hand on the distro's own interpreter, with no unit, has no inventory row; its port shows on the
  interpreter's package row.
- A service frp skips (`enabled = false`, or left out of a `start` list) still counts as published: the card shows it, and
  the inventory flags what listens on its port as exposed.
- The cards read a tunnel's config files, not what frpc runs: a service added and not loaded yet shows as published, and one
  taken out without a restart or a reload stays published while its open `tunnel:<address>/<port>` finding closes about 10
  minutes later and the inventory's `exposed:tunnel/<port>` flag goes at its next run (every 6 hours).
- A different program taking over an approved published port doesn't push by its tunnel key (the key is the address and
  port); a socket bound beyond loopback still pushes by its own key.
- A tunnel target written as a host name is never resolved: `localhost` counts as 127.0.0.1 and ::1, and any other name
  counts every listener on its port. So another program on that port (on `[::1]` where /etc/hosts gives `localhost`
  only 127.0.0.1) is flagged as exposed through the tunnel in the inventory, and a hosts file that maps `localhost` elsewhere (127.0.1.1, a
  tailnet address) is missed.
- The tunnel match doesn't read whether a frp service is tcp or udp: a tcp service's port also counts a udp listener on
  it at the same address as exposed through the tunnel, and the reverse.
- A process in a sandbox with a root and mount namespace of its own (bwrap, Flatpak, a snap), a container of an engine
  the watch doesn't ask (LXC, nspawn), a `RootDirectory=`/`RootImage=` unit, or a kept container's own sandboxed child
  is judged by nothing for the CVE watch: a known-exploited CVE only it loads stays in the card's detail under "Known
  exploited, no service runs it", with no push (unless its package counts as live another way: a setuid or setgid file,
  scripts or architecture-independent files, or a file list not read whole). An exposed listener of one in the host's
  network namespace reads "Exposed, by no program listed here" on the inventory; one in a network namespace of its own
  (an LXC or nspawn container with its own address) is not seen at all. A chroot into a folder of the host's own tree that holds a system of its own counts as the host's, but the tree's
  own packages are never judged. A process in the host's mount namespace (a packaged browser's sandboxed children) is
  the host's whatever its root, and one that chroots itself into a folder of the host's own tree (avahi) is the host's
  in any mount namespace while that folder stands.
- A run whose output passes the 1 MiB output cap is cut off: what it printed counts, and nothing closes for being
  missing until a whole run; its card says so in its first line. A tool has at most 1000 plain and 1000 security
  findings open on one host (one past that is on the card alone, with no push, until there is room), and a run stores
  its first 500 metrics; the card's first lines say so for each of these (not in `docs/limitations.md`:
  `docs/design.md`, "Closing", explains it).
- A line of a tool's output longer than 4,096 characters is cut, and ends in `… (line cut: over 4096 characters)`. A
  chart's JSON, a button's, an image and a fence's own line pass whole (`docs/design.md`, "The markdown stream").
- A known CVE that goes and later comes back stays silent.
- A known-exploited CVE doesn't push for a program started from a terminal that listens on no TCP or UDP port (unless
  its package counts as live another way: a setuid or setgid file, scripts or architecture-independent files, or a file
  list not read whole); it stays in the card's detail under "Known exploited, no service runs it".
- A container whose interfaces' kind can't be read (no sysfs at its `/sys`, or the host's `/sys` bound over its own on a
  host that lacks one of its interface names) counts as behind a VPN: `exposed:vpn/*` with no VPN in it, and its hold
  refused.
- A kept container is one that isn't started with `--rm` and has a restart policy other than `no` (or none), or that a
  unit runs (a `PODMAN_SYSTEMD_UNIT` label); the CVE watch skips every other container as throwaway, as it does a
  stopped kept container; the card's detail counts both under Not asked, and its summary in `N more not asked`. A kept
  container that stops while the watch runs (a restart too) is not judged that time: an open finding on it stays, and the
  card counts a known-exploited CVE that only it might run as `not judged`.
- A CVE pushes only when it is known to be exploited, however exposed its program is: a new remote flaw nobody is known to
  exploit comes with the nightly update, and only the scout's nightly reading looks for one that can't wait for it.
- A known-exploited CVE pushes only for a package that a service, or a kept container's process, runs, maps, has open,
  or has a setuid or setgid file of as the tool runs (every 6 hours), or that is all scripts, jars or the like, or ships
  Python, Perl, PHP or Ruby code beside its library (those push whenever installed, unused bindings too, and say
  "scripts: their use can't be seen"); a library loaded per job or on demand stays in the card's detail under "Known
  exploited, no service runs it", and a program reading a package's files then (a backup) can make it count: the push
  names it ("seen in rsync").
- A process in a kept container still mapping a library that an upgrade inside it replaced makes every known-exploited
  CVE in that container push, marked "what runs it couldn't be read", until the container restarts.
- A known-exploited CVE pushes even when Debian rates it `unimportant`; the card says so beside the push, and one
  Expected tap ends it.
- A host's packages and a kept container's are judged by the feeds alone, so a CVE the distribution says doesn't apply to
  its release can still push; one Expected tap ends it.
- A CVE is matched by source package, so a container that runs only one part of a source (the `ssh` client) is flagged
  for a flaw in another (`sshd`); one Expected tap on the CVE ends it.
- After a crash in a turn, words Claude Code had started on go with your next message behind a note to check first, so
  they can reach Claude twice; words it never started go as you typed them (with a Claude Code that says nothing of
  what it started, every word still held goes behind the note).
- When Claude Code doesn't answer a Stop's cancel after a follow-up was sent (an older Claude Code, an answer later than
  1 s, or its input already closed), the line says it wasn't confirmed and that what was sent may still run, and names none of those words, though
  Claude Code may have cancelled them.
- The "Not asked" section of the CVE card's detail names what no feed answers for (the summary counts it: the packages
  in `Asked N of M`, the rest in `N more not asked`, but the kinds of thing never asked, a Go binary's dependencies, and
  what no package holds inside containers (an image's own programs), and language packages, which it only names; on a
  pacman host such as Arch Linux that is every package, which the summary says in words; a running kernel from a
  repository no feed covers is named, `the running kernel`); no automatic match can push for these.
- A CVE push can be off target, or stale after a vendor patch, and one CVE on three hosts, or on three things to fix on
  one host (packages, programs, containers), pushes three times; one Expected tap per thing per host ends each.
- On a host with dnf the CVE card says "no pending security update names a known-exploited CVE" and no more than that: a
  listed flaw the distribution hasn't fixed yet is not said (the running kernel of a RHEL-family host is judged by Red
  Hat's own record).
- A case about a known-exploited CVE closes once the fixed package is installed, while programs that weren't restarted run
  the old code until they are; the card's detail lists the programs on replaced files. The kernel's stays until the reboot.
- Two things of one name on a host (a Docker and a Podman container, or two copies of a program no package owns) are
  one thing to the CVE watch: one case, and the second one's copy of a CVE doesn't push.
- The CVE watch sends package names and versions to OSV, and a Go program's module path too, which can name a private code
  host.
- The scout can't watch a video: it reads a video's title and description and what people wrote about it, never
  what's said in it.
- The scout can raise a dismissed idea again under a new key and other words; dismiss it with "duplicate", and it
  reads that.
- A note's Dismiss can't be taken back: a note dismissed by mistake stays hidden until its tool reports it in other
  words or at another level, or stops reporting it for two runs and then reports it again.
- A Claude turn's restart that is no fix (a unit that stops or isolates the host, a unit on your no-restart list, any
  unit while that list can't be read) is refused with the door's words, even if a prompt of Claude Code's own comes up
  for it and you allow it (none seen: the only prompts seen for such a restart came from an ask rule the core no longer
  has), and you run it yourself (`hk run`, or the page's Tools list); written so the environment is cleared (`env -i`,
  `sudo`), or posted to `/api/run` with the CLI token a root turn can read, it reaches housekeepd as if you had typed it
  and runs.
- A session's `shell` link opens its zellij session on whatever tab zellij last showed, not the session's own tab:
  sessions that are tabs of one zellij session share one link.
- The public tests don't check a test fixture for real addresses. The maintainer's private leak gate does, before a push
  from the maintainer's machine while its hook is installed there; a checkout without that gate (another machine, an
  outside contributor) could commit a real capture with every test green.
- A Reboot tapped while a daily update runs waits for the update, with no limit unless the update's unit has a
  `TimeoutStartSec` (the distributions' own units have none): a hung update holds it (`systemctl stop
  housekeepd-reboot.timer housekeepd-reboot.service` on the host drops it).
- A package update started by hand (pacman, apt or dnf in a shell) is not waited for: a Reboot tap cuts it.
- Only the compose containers of a host whose update script reads holds are weighed before the update run and can be
  held; every other update runs unweighed, and the scout reads it after the fact.
- An exposed container (as the inventory counts it) is never held: one whose network has a VPN interface counts as
  exposed (`vpn/*`), whether or not the VPN forwards a port or anything in it listens; one with no VPN interface in its
  network that only a reverse proxy on its host reaches is not counted exposed (while the inventory knows where every
  tunnel leads), and can be.
- A held container waits for every security fix its new image carries, at most 7 nights in a row: of its CVE
  findings, only an open one (a flaw known to be exploited) refuses its hold.
- A CVE finding that opens, or an exposure that appears, after a hold is written doesn't end that night's hold (only
  Upgrade now does): the container stays on its old image that night, and while the finding or exposure stands the
  next night's hold is refused, so it updates a night late.
- A release published after the scout's look and before that night's update run is installed unweighed.
- The weigh checks only a container's mount points against upstream's install file; any other change is noticed only
  if the scout reads it. It is a model's judgment: a change neither the notes nor the install file show passes, and a
  new version the scout can't place (no labels, no notes) is not held.
- A night whose scout look could not run, or held only after the update run started, goes unweighed for the containers
  it had not held, one held the night before included (its hold ended when this look was due; a reason that lasts longer
  needs a pin in the compose file), and only the look's case shows it; a night with no look at all (the agent off, the
  scout's notes unreadable) has no case, and the page's scout line says why it isn't looking.
- Two running compose containers on one image reference can't be held (`shared_image`).

## More

- `docs/design.md`: how housekeepd works inside.
- `docs/limitations.md`: the known limits, with why and when to revisit them.

## License

GPL-3.0-or-later. See `LICENSE`.

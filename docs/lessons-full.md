# Lessons: full entries

Why this project's APIs, formats and agreed behaviours had to change. `lessons.md` has one line per
entry: read that first, and look entries up here by date and name rather than reading this whole. New
entries go last, in the same commit as the change:

```markdown
## YYYY-MM-DD <short name>
- Changed: ...
- Why we had to change: ...
- Original design was wrong because: ...
- Lesson: ...
```

## 2026-11-01 housekeepd: a tool's exit 3 means "incomplete", and nothing closes for being missing
- Changed: the tool ↔ engine contract gained an exit code. A tool exits 3 (`hktool.INCOMPLETE`) when one of its sources did not answer: a command timed out, or systemctl, docker, the backup tool's status or a SMART read was silent. housekeepd then applies the findings that run printed (new and changed ones count, metrics too, the card is not grey), but closes none for being missing and moves no miss streak. Before, exit 0 was the only "use my output" answer, and any other exit greyed the card. backups and host use it, and hk's help says what a tool's 3 means.
- Why we had to change: a source that did not answer made its findings vanish from the output. Two such runs closed them and pushed a false "Resolved" while the problem was still there: the backup tool's status slow, `systemctl show` failing, a restic unit still failed, a dying disk's SMART read timing out.
- Original design was wrong because: a finding missing from a run was taken as proof that it had cleared, though it is missing just the same when its source could not be asked. Exit 0 meant "nothing crashed", not "the answer is whole".
- Lesson: when the absence of a record closes it, give "I could not look" its own answer from the first version (an exit code or a field), apart from "I looked and it is fine". This is the backup tool's 2026-10-24 lesson again (an exit code says whether the result is complete), and close to "delete only on positive evidence". The third time, so it is now a rule in RULES.md (APIs).

## 2026-11-03 housekeepd: every page POST that changes something carries a code housekeepd issued
- Changed: `/api/run` takes a `code`. A page run of a `changes = true` tool, and a page POST to a case tap, a note write or an Expected tap, is refused with a 403 unless it carries the run code that `/api/status` hands out (one per daemon start). A fix button in a push uses `/api/fix/<code>` instead: a one-time code bound to exactly one fix housekeepd proposed (used or expired is 410, unknown is 404, and nothing runs). The route never takes the fix's parameters from the request. CLI-token callers (root) need no code and never get one, because `hk status --json` prints raw JSON into agents' transcripts.
- Why we had to change: a fake message posted to the ntfy topic could carry an HTTP button that runs, for example, `unit-restart poweroff.target` when tapped from a listed phone.
- Original design was wrong because: the POST guard trusted headers a browser sends (`Origin`, `Sec-Fetch-Site`). The ntfy app sends neither, so the guard stopped only browsers and said nothing about who made the request. The first fix covered `/api/run` only; the review found the case, note and Expected routes open in the same way.
- Lesson: a state-changing endpoint needs a secret the caller could only get by asking us, or a single-use code bound to one action. Headers that a well-behaved client happens to send are not proof of who sent the request. Guard every route that changes state, not the first one you thought of.

## 2026-11-03 housekeepd: what the model may ask for is data, and a cut read says so
- Changed: the tools the model calls take their arguments as data. `journal` and `unit-status` take `since` as a duration or word (`2h`, `today`, `-2h`, `2h ago`, `1w`) and turn it into `--since @<epoch>` themselves. They filter text (`grep`) in their own code. The only argument text that reaches a command line is a unit name checked by one shared rule (`hktool.unit_name`). Bounds are part of the API: 7 days, 400 lines, a 200-character grep; a value over the line cap is cut, not refused. A read that hit its cap says so and how far back it reached, so "0 lines" never reads as "none in that window". The model's reply must be exactly one JSON object (think blocks and fence lines removed). A fix from the model that restarts a unit which stops, reboots or isolates the host (`poweroff.target`, `reboot.target` and the like) is dropped.
- Why we had to change: review found that the first drafts let planted text steer the model. The reply parser took the first JSON object anywhere, so text in a capture could put its own object first. A fix of `unit-restart poweroff.target` could power off the host. A grep that stopped at the read cap reported a whole window as searched.
- Original design was wrong because: it treated what a model reads and says as trusted, and gave tools free-form text that they handed on to commands.
- Lesson: validate what a model may ask for at the tool, as typed data with bounds, and parse its reply whole and strictly. A bounded read that was cut says so in its own answer (see the 2026-11-01 exit-3 lesson).

## 2026-11-03 housekeepd: a finding's class and "needs you" are fields, set once at the source
- Changed: a status block's info can carry a kind (`security` or `sec`, `hog`, `detector`), `hold=<duration>` and `known=<level|hide>`, in any case. An unknown word or a bad value is ignored and listed in bad_lines; a plain `status` block reads as before. The server now decides "needs you": `/api/status` `open_cases[]` gains `needs_you`, `verdict.need_you` counts those cases, and a case ships its colour (`level`) and the taps it takes (`taps`). The terminal client's own copy of the rule (`PENDING_TRIAGE`) is gone. The server also owns one Expected rule (`CaseBook.expectable_item`), used by both the tap list and `mark_expected`.
- Why we had to change: triage has to know whether a finding is a security item, a hog or a detector finding. And the rule for which open cases wait on the user lived in the terminal client only, so the verdict could say "All good" (and `hk status` exit 0) while the dashboard listed a case that needed the user. A page would have been a third copy.
- Original design was wrong because: phase 1's status line said only how bad a finding was, so a new class would have squeezed a meaning into the level or the key. And a rule that decides what several clients show was written in one client.
- Lesson: give a record's class its own field, apart from its severity, and put attributes where an older reader ignores what it does not know. Anything that decides a count or a button shown in more than one client is computed once by the server and shipped as data; clients only display it.

## 2026-11-03 housekeepd: a push waits a bounded time for its explanation, owned by a case
- Changed: a debounced `fail` and every firewatcher event open a case instead of pushing at once. The case pushes once, when the model's verdict arrives or after `WAIT_S` = 180 s, and its deadline is stored, so a restart keeps it. A verdict whose push failed to queue is pushed at the next tick with its why. The push opens `<page_url>#case/<id>` and no longer carries a `page_url` line; "Resolved" pushes are as before. A rule fail that clears inside the wait never pushes. A security finding that clears inside the wait still pushes, with ", gone again after N min" in the title.
- Why we had to change: the push had to go out before anything could explain it, and a fail that cleared within a minute still buzzed and then sent "Resolved".
- Original design was wrong because: it pushed first and could only amend later, so a push that turned out to be noise had already buzzed.
- Lesson: when a message may gain an explanation that arrives later, give it a short, bounded wait owned by one object with stored state, rather than pushing first and amending. Decide per kind what a cause that vanishes during the wait means: for a noise alert it cancels the push, for a security alert it must not.

## 2026-11-03 housekeepd: "new" for a security alert is stored state per item, and it pushes once
- Changed: a finding printed with `status security` is judged against a baseline kept in the store for each (tool, host): items are `known`, `seen` or `expected`. The first complete run takes the baseline silently, once. A new item opens a security case and pushes once; known and seen items show at their `known=` level or not at all. An Expected tap marks the item expected; Undo forgets it, and deletes only an `expected` row, so Undo on a known item does nothing. A security case closed any way, with its finding still open, never reopens. A cleared finding that comes back is a plain amber finding. A hog is always stored as a note; the model decides if it pushes.
- Why we had to change: "new" could only mean "not on a list someone edits by hand", so a fresh listener and a years-old one looked the same (amber, no push), and saying "this is fine" needed a repo edit and an install. Also, the item was marked `seen` when its case opened, so a listener that closed inside the 3-minute wait never pushed, and never would later.
- Original design was wrong because: "seen before" was a hand-kept list and not a state of each item. And the once-only mark was set when the alert was decided, while delivery still depended on the finding being there.
- Lesson: when an alert must fire once for something new, keep "seen before" as stored state per item, take the first snapshot silently and only once, and make the operator's "this is fine" undoable by forgetting the item. If the once-only mark is set when the alert is decided, every later path must still deliver it, even when the cause has gone.

## 2026-11-03 housekeepd: a security identity names who, not only where
- Changed: a listener's key is `listen:<proto>/<port>:<program>` (before, port alone). The program is the socket unit when systemd holds the socket, otherwise the first process's command name, with characters outside `[\w.@+-]` turned into `_`. Warnings, unexpected counts and card counts are per (proto, port, program). A different program on a known port pushes once, and neither pushes again. The migration of stored keys is an explicit list in one place (`REKEYED = ("listen:",)` in the engine): an old item moves to the new key, with its open finding and cases, only when it is the same who, read from the old item's own text, and its old key is not also in this run. An Expected item with an old key is moved on the first run after the deploy; on a port with two programs the old form matches nothing (404). `/api/expected` also returns the `key`.
- Why we had to change: listeners were keyed by port alone, so a different program on a port housekeepd had seen never pushed.
- Original design was wrong because: the identity that decides "new" for a security alert named the place and not the actor. A different program on a known port went unnoticed.
- Lesson: an identity that decides "new" for a security alert must name the actor (program, unit or user) as well as the place, and for an interpreter, the script. A later fix changes stored keys, so it needs a migration. In that migration an old item carries over only to the same who. List the re-keyed prefixes explicitly in one place and never use a generic prefix rule: a generic rule lets an attacker-chosen name (a setuid path containing `:`) inherit another item's hidden state.

## 2026-11-03 housekeepd: run output carries images as typed base64 blocks, converted once on the stream
- Changed: a tool hands an image back as a fence ```` ```image <name> <alt> ```` holding base64. The core decodes it once per run, as the output streams, writes it under its own safe name and replaces the block with a markdown image. Stored text and streamed text agree, and `on_output` listeners now get this filtered text, not the raw output. Decoding is strict base64, only PNG and JPEG are kept, at most 8 images per run (`IMAGES_MAX`), and the hourly cleanup keeps the out folder under 1 GiB, oldest first, sparing any folder a card's `latest` names.
- Why we had to change: phase 1 let only tools on the hub show images, by writing files into `HK_OUT`. A tool on another host had no way to hand a file back over its one stdout stream.
- Original design was wrong because: the output channel was text only while the card the viewer sees was not.
- Lesson: when a channel is the only way back from a remote worker, give it a typed block for every kind of result the viewer shows, and convert it at one point on the stream, not in each consumer. Bound what a block may cost (count, size, disk) from the first version.

## 2026-11-03 hk: `--flag=value` reads as a boolean, and a lone `-` is a word
- Changed: for `status`, `list`, `history`, `cases`, `case`, `tell` and `notes`, `--flag=value` reads as a boolean: `--json=no` now means no `--json`, where it used to mean `--json`. `run` already read flags this way. A lone `-` is now a positional word (stdin) for those commands, where it used to be "unknown option: -". `case` and `cases` are one command. New commands: `hk cases|case`, `hk case <id> dismiss|noise|should-push|expected`, `hk tell`, `hk notes|note`, `hk expected HOST TOOL KEY [--undo]`.
- Why we had to change: `-` is the usual Unix spelling for stdin, and `--flag=no` meaning yes went against the rule that input is tolerant.
- Original design was wrong because: flag reading was decided command by command, so the commands disagreed, and nothing gave `-` a meaning until a command needed it.
- Lesson: decide from the start how a flag reads `=value`, and give stdin's `-` its meaning before the first command needs it, in one shared parser. Give the singular and plural of a command one meaning.

## 2026-11-03 housekeepd: `paths.tools` is a list of folders, and a missing one stops the start
- Changed: `paths.tools` takes one folder or a list. Later folders win file by file, and a tool's tool.toml merges key by key. Every listed folder must exist and be readable, or housekeepd refuses to start and names it; before, a missing folder loaded no tools and housekeepd started anyway. The `_lib` folders are pinned at start, and a pinned `_lib` or a tool's layer gone at run time fails that run. Inside the core, `run_tool` takes `lib_dirs` (a tuple) instead of `lib_dir`, and `runner.bundle` takes maps of {relative path: file} instead of a folder. The start log names what the site layer overrides and adds.
- Why we had to change: the core went public, and one folder could not hold a private site layer beside the public tools. Silently running without the site layer, and without the safety data it carries, is the failure the user chose to refuse ("Refuse to start").
- Original design was wrong because: it assumed one tools folder, both in the config key and in the interfaces that took "a folder", and it read a missing folder as "nothing to load".
- Lesson: when config names data that a safety rule depends on, its absence is an error, never "nothing to load". An interface that takes a folder bakes in that there is one; a map of files says what is actually shipped.

## 2026-11-03 housekeepd: the paths tools must never stat are per-host config, shipped by the core in every tool's tar
- Changed: the off-limits paths were constants in the host and setuid tools. Now each host table in hosts.toml takes `off_limits` (path globs; a list or one comma-separated string; any spelling of the key, singular too). A key above the first host table, or a value that is not text, is a start error. The core always writes the host's list, possibly empty, as off-limits.txt into every tool's tar, and an off-limits.txt from a tool or a `_lib` folder is never shipped. A tool fails when the file is missing. hktool gains `OFF_LIMITS_FILE`, `off_limits()`, `is_off_limits()` and `leads_to_off_limits()`. The start log names each host's globs.
- Why we had to change: the constants named the site's pool mounts, so they could not stay in the public core. The plan's first answer, a `_lib/off-limits.txt` overlay file, could be half-installed or swapped away mid-run, and a missing file read as "nothing is off-limits", which stats the pooled mounts and wakes every sleeping disk behind them.
- Original design was wrong because: site data that a safety rule depends on lived in code, and the first replacement put it in an optional file whose absence failed open.
- Lesson: a safety list belongs in config the core already requires, delivered by the core to every consumer, with absence an error and spelling variants read rather than dropped.

## 2026-11-03 housekeepd: the triage model's keys and answer field are named for the role, with the old names as aliases
- Changed: the old model-named `*_url`, `*_key` and `*_model` keys became `triage_url`, `triage_key` and `triage_model`, and `triage_name` (default "the model") is new. The old keys are read forever as aliases, and a non-empty `triage_*` value wins (an empty one never hides a set alias). Triage is on only when both url and key are set, and the url default is now empty. With triage off, `hk tell --json` carries `"triage": "off"` and still the old answer field; hk reads either.
- Why we had to change: the core went public, and the keys, the default URL and the answer field named one private model and its host.
- Original design was wrong because: a site's choice (which model, on which host) was baked into key names, a default and a field name, instead of being a value.
- Lesson: name config keys and fields after the role ("triage is off"), never after the thing that fills it today; put that thing's name in a value.

## 2026-11-03 housekeepd: stored text names no model, and the server builds the display text
- Changed: stored close reasons and timeline lines hold the token `{model}` where the model's name goes, and `CaseBook.detail()` puts in `triage_name`. A migration at every open rewrites the old strings, matched by where the code wrote them (field, timeline kind, decided), never by text alone; text the code did not write is left as it is. A quiet event's note finding keeps its plain title; `Engine.status()` adds " (kept quiet by <name>)" to every quiet finding, hogs included, and the page shows findings as sent. Status and case detail carry `triage_name`, and briefs carry `quiet_text`.
- Why we had to change: the name was baked into code and storage, so it could not be public or set by config. And the suffix was stored for events but built by the page for hogs, so hk and the page disagreed for hogs.
- Original design was wrong because: display text with a name in it was written into storage, so changing the name meant rewriting data, and two clients each built part of the same text.
- Lesson: store facts and tokens, and build display text once, at the source, where it is sent; clients show it as sent. A one-way migration must find its own strings by where it wrote them, since the same words also appear in text it did not write.

## 2026-11-03 hk-watchdog: its settings are config in two files, and a missing one fails the unit
- Changed: hk-watchdog reads /etc/hk-watchdog.site.conf (tracked with the site layer) and then the hand-kept /etc/hk-watchdog.conf, the later one winning key by key; a missing file is skipped, and a topic-only file needs no section header. `--config` repeats. `health_url`, `host`, `internet`, `name` and `ntfy_url` are required, and `health_url` and `ntfy_url` must be http(s) URLs with a host. A missing or empty required key, a bad URL, or a file that cannot be read or parsed exits 2, naming the key or the file and line but never quoting the file or the value. the key named after one host became `host` with no alias; `home` became `internet` and is still read. Push titles take the host's name from `name`. The log-only mode (no topic) is gone.
- Why we had to change: the core went public, and the watchdog's built-in defaults named the site's host, addresses and domain. The quiet fallbacks also meant that a missing, emptied or mistyped conf left the watchdog checking but never pushing, with the unit green.
- Original design was wrong because: site data lived as defaults in code, and every bad conf fell back to something that looked like working (the built-in values, or log-only without a topic), so nothing ever said the watchdog had gone deaf.
- Lesson: a value that names a site is config, never a default. A watcher whose only output is a push treats its push target as required. A conf that cannot be used fails the unit loudly, with errors that name the file and line but never echo content that may hold a secret.

## 2026-11-03 housekeepd: hosts.toml defaults to the config folder, not the install folder
- Changed: the `paths.hosts` default moved from /usr/local/lib/housekeepd/hosts.toml to /etc/housekeepd/hosts.toml, beside housekeepd.toml. The public `make install` copies hosts.toml.example there only when the file is absent. A site that tracks its own hosts.toml (a private manifest) installs it there on every deploy.
- Why we had to change: the old default sat inside the tree that an install replaces whole, so a stranger's hand-edited host list would live with the code and be wiped with it. And hosts.toml now holds the `off_limits` safety list.
- Original design was wrong because: it put a file the operator edits in the folder the installer owns, which only worked while one site's repo shipped both.
- Lesson: a file the operator edits belongs with the config; the install tree holds only what the installer owns.

## 2026-11-04 housekeepd: a fix tool says whether it may run unattended, and the server fills its words
- Changed: tool.toml gains `auto` and `label`. `auto = true` lets the safe list run the tool by itself once the user approves a rule; it needs `changes = true`, or the tool has a spec error. `label` is the fix's words with `{param}` placeholders, such as `Restart {unit}`. A placeholder that names no param, or carries a conversion or format spec, is a spec error at load. The server fills the label as plain text, never with `str.format`: each value is put on one line and, for pushes, offers and a case's push button, cut to 80 characters. `/api/status` finding buttons gain `fix_label`, and a case's `fix` gains `confirm_label`: the same label filled but not cut, or null for a tool without one. The page confirms "<label> on <host>?" and no longer fills a template itself. A tool without a label keeps the old "Run: <tool> <values>" words. `unit-restart`, `update-retry` and the site's `restic-retry` are `auto = true`.
- Why we had to change: the safe list must know which fixes may ever run without a tap, and must show the user a rule in plain words; "Run: unit-restart demo.service" is not something to approve. The first build also confirmed with the push's 80-character label, so a long tree was cut and the user confirmed words that hid part of what would run. And the page kept its own copy of the filling.
- Original design was wrong because: a tool said only whether it changes something, not whether that change is safe to repeat unattended. The words for a fix were built in one client from the tool name and raw values. Then one filled label served both the push button and the confirm, which need different things: short, and complete.
- Lesson: a tool that acts declares from the start whether it may act unattended, and the human words for what it does. The server fills the words as text, never as a format string, so an argument can't steer them. A confirm shows the whole action, so the field built for a confirm is never the one cut for a push.

## 2026-11-04 housekeepd: a fix code records where its fix came from, and a refusal says why
- Changed: `fix_codes` rows gain a non-secret `id`, a `kind` (`fix` or `offer`), a `source` (`card` or `model`; `''` on older rows), the finding (tool, key, text, card), the run, the entry and `void`. An open case now follows its card's current button. When that button changes, the old code is voided, and `POST /api/fix/<code>` answers 410 "this fix has changed: open the case for the current one", beside the old 410 for a used or expired code. Offer codes are approved at `POST /api/safe/<code>` (410 "this offer was already used or has expired"). An offer code is 404 on `/api/fix/`, and a fix code is 404 on `/api/safe/`.
- Why we had to change: the safe list may offer only a fix that the card's own rule proposed, never one from the model, and a code didn't say which. A case also kept the buttons it opened with, so a tap on an old push ran an outdated fix.
- Original design was wrong because: a code was only "a secret that runs this once". It had no origin, and "used or expired" was its only way to stop working.
- Lesson: a one-time code records its origin and why it stopped working, and the refusal says which, in words the caller can act on. Keep codes of different kinds apart, so one is never accepted where the other is expected.

## 2026-11-04 housekeepd: a fix's result is worked, failed or not confirmed
- Changed: the fix-result push reads "<label> worked", "<label> failed: <reason>" or "<label> not confirmed: <reason>". Worked: exit 0, not timed out, output not cut off, and every status line `ok` (no status lines also counts). Failed: a bad exit, a timeout, an unreachable host, or any `fail` line. Not confirmed: exit 0 with a `note` or `warn` line, or output cut off at the runner's cap. The reason is the first `fail` line, else the run's own reason (timed out, exit N), else the first `note` or `warn` line. Only a worked fix earns a safe-list offer. An auto-fix that is not confirmed is judged by its finding, like a worked one. Before (8737aae, the same day), a `note` line such as "still restarting" counted as worked.
- Why we had to change: "worked" covered "exited 0 but couldn't tell", so a restart cut off while still starting read as a success and would have earned an offer to run unattended. Calling it "failed" would be wrong too, since the fix may well have worked. The user chose a third answer: "Not confirmed, no offer".
- Original design was wrong because: it gave two answers to a question that has three, so "could not tell" had to be folded into one of the others.
- Lesson: when a check can't confirm success, give that its own answer; don't fold it into success or failure. This is the 2026-11-01 exit-3 lesson again, now for a result that leads to an action.

## 2026-11-04 housekeepd: `/api/run` names the finding it fixes, and `for` never means "confirm"
- Changed: `POST /api/run` takes an optional `for: {tool, host, key}`, the finding whose button this is. The server checks it against its own state, only such a run can earn an offer, and every `done` line now carries `offer` (null when there is none). A malformed `for` is ignored. A `changes` tool still needs `confirm`, with or without `for` (409 "confirm required"). New routes manage the safe list: `GET /api/safe`, `POST /api/safe/<code>`, `POST /api/safe/offer/<id>/approve` and `POST /api/safe/entry/<id>/<verb>` (pause; resume or unpause; remove, rm or delete; the id and the verb in either order). The approve and entry routes record an optional `via` (`case`, `home` or `list`) from a page caller; the CLI is always `hk`.
- Why we had to change: a fix that worked once should become a rule the user approves with one tap, and a run from the home page's finding line could not say which finding it fixed. The first build then let `for` imply `confirm`, so one field decided both "which finding" and "yes, change the host". And the entry route stored a Resume tapped on the case page as `list`.
- Original design was wrong because: `/api/run` took only what to run, not why. Nothing after the run could be tied back to a finding, and the `done` line had no place for what follows. The first fix then gave the new field a second meaning, and the entry route guessed where the tap came from by who called, instead of being told, as the code route already was.
- Lesson: when a request acts for something the server already knows, let it name that thing, check the claim against the server's own state, and give the answer a field for what follows. One field, one meaning: a field that says what a request is for never also says "yes, do it". Two routes that record the same fact take it from the caller in the same way.

## 2026-11-04 housekeepd: a problem under an auto-fix holds its push, and a second fix for it is refused
- Changed: approved fixes now run by themselves (the safe list). A `rule` case whose host and key have an auto-fix running, being checked or just worked is held: its deadline doesn't decide it, and a triage verdict is only stored. A worked fix keeps the hold until its verdict time plus the largest check window of the cards that still show the problem. A new case kind `autofix` (pushed as `fail`) carries an auto-fix failure on a finding with no fail case of its own, and cases gain a stored `autofix` text that goes first in the push body. An auto-fix failure that has not pushed yet still pushes when its finding clears. While an auto-fix runs or is being checked, `POST /api/fix/<code>` and `POST /api/run` with `for` answer 409 "an auto-fix is running for this problem", and the code stays unused. A second tapped fix while one already runs for the same problem is 409 "a fix is already running for this problem". `/api/status` findings gain `autofix` (`on`, `paused` or `""`), and their text ends in " (auto-fix on)" or " (auto-fix paused)".
- Why we had to change: a fail the auto-fix cures must not push. One it doesn't cure must push once, with the reason. A warn has no case to push from. A tap must not start a second fix for the same problem, and every client must say the same thing about which findings are covered. The first build checked "busy" only on the fix-code route, so a home-page button stayed tappable during the check window and started a second fix, and nothing refused a second tap while a tapped fix still ran.
- Original design was wrong because: a case's push was decided only by its own deadline and verdict, so nothing outside the case could make it wait. And the busy check sat on one of the two routes that start a fix.
- Lesson: when one part of the system acts on a problem, the parts that report the same problem wait for its result through state both can read (a store row with a deadline survives a restart). A verdict does not release what a slower reporter still depends on. A refusal caused by that wait keeps the user's one-time code. Put a guard where a fix starts, not on each button that leads there. A failure the user asked to hear about is not erased by the problem going away.

## 2026-11-04 housekeepd: an approval covers the whole rule, and an outcome that "doesn't count" has a limit
- Changed: the safe list counts a problem as "came back" (push and pause) only when the new run shows that entry's own fix button, or no button at all. A different button for the same host, card and key is a different rule, and takes the normal path. A `host down` result is free once in an episode. A second one for the same entry and finding counts as a failed run, "the host stopped answering during the fix, twice": it pushes and pauses the entry.
- Why we had to change: an entry approved to retry the step `apt` pushed and paused when, the next night, a different step failed (the card's Retry then named `pacman`). And a fix that cut its own ssh session, such as a network restart, reported `host down` every time and was retried at every card run, with no push.
- Original design was wrong because: it compared only the problem (host, card, key), not the whole rule with the fix's own arguments. And it treated `host down` as always free, so that outcome had no limit.
- Lesson: an approval covers the whole rule, so the check that it came back compares the whole rule, the fix's arguments included. An outcome that "doesn't count" needs its own limit, or the user's "once a day, then push and stop" has a hole.

## 2026-11-04 hk: `hk safe` shares the routes' verb list, and keeps the noun the user typed
- Changed: new command `hk safe` (also `safe-list`). `hk safe [list|ls] [--json]` shows the entries and the open offers, never an offer's code. `hk safe pause|resume|remove ENTRY` and `hk safe approve|accept OFFER` act on them. The action and the id come in either order, and `12`, `'#12'` and `entry 12` all name 12. The verbs are the routes' own list (`SAFE_VERBS` in hkcore/safelist.py, imported by web.py and cli.py), in any case. The noun is checked against the verb: an `offer` can't be paused or removed, and an `entry` can't be approved (exit 2, nothing sent).
- Why we had to change: the user asked that `hk` may approve offers and resume entries. Its first build copied the verb list from web.py and dropped `entry` and `offer` as noise, so `hk safe remove offer 7` deleted entry 7, which can't be undone: entry ids and offer ids are separate counters.
- Original design was wrong because: it treated a word the user typed as noise because the verb seemed to imply it, while two kinds of id share the same numbers.
- Lesson: a CLI verb over an existing route imports the route's own verb list, never a copy. When two kinds of id can collide, keep and check the noun the user typed; dropping it turns a wrong word into a wrong action.

## 2026-11-04 housekeepd: a retry hands the failed steps to the update script for one run, and that run proves it took them
- Changed: the site update scripts took no input; now `update-retry` writes `/run/housekeepd-update-only` (mode 0600, temp file and rename) just before `systemctl start <unit>`, and removes it afterwards in any case. Line 1 is the unit, line 2 the epoch seconds, then one step name a line. A site update script reads and deletes the file at its start, uses it only for its own unit and within 120 s, runs only the named steps, fails on a name it doesn't have, and prints `== retry of: <the steps joined by ", ">` to its journal. No file means every step. `steps` travels as a canonical JSON array (at most 10 names of 1 to 120 characters, no control characters), or the card shows no button. The tool judges only a new run. An InvocationID unchanged by the start is a `fail` (the start's error, or "systemd skipped the start"). Then it asks journalctl for the exact `== retry of:` line in that invocation: a success without it is `fail` "the update script did not take the step hand-off, so every step ran", and a run it can't check is a `note`. When nothing was started (the unit is already running, or the first `systemctl show` got no answer), the result is a `note`, not a `fail`, and the Updates card judges.
- Why we had to change: a Retry that reruns the whole update reruns steps the user never asked for (all-host upgrades, model-server restarts, backups that need an offline disk); the user chose "failed steps only". Review then found that a script that never read the file reran every step and still reported ok, which would earn an offer. The file being gone after the run could not show that a script had used it rather than ignored it as stale. A start that systemd skipped for a Condition read the previous run's success as ok. And a `fail` for a unit already running, or for a silent systemctl, paused an approved entry though nothing had failed.
- Original design was wrong because: the scripts had no input, so a retry could only be a whole rerun, and the failed steps lived only as display text, cut to 60 characters and 5 steps. The first proof that the hand-off was taken was the file's absence, which only says that someone deleted it. And the result was read from "the unit's last run" without checking that a new run had happened.
- Lesson: a one-off instruction handed to a program that also runs on a schedule expires by itself: deleted on reading, bound to its reader, stale after seconds, so a crash can never turn the next scheduled run into a partial one. Carry the exact values the rule matches on, never display text. Prove the instruction was obeyed by a record the receiver writes in that same run, and judge only a run you can show is new. "Nothing ran" is not "it failed".

## 2026-11-04 housekeepd: which failed updates get a Retry is a site rules file beside hktool
- Changed: `_lib/update-retry.txt` (site layer, shipped with every tool) holds `skip HOST UNIT [STEP]` and `whole HOST UNIT` lines. `hktool.retry_rules` and `retry_refusal` read it for both the Updates card's Retry button and `update-retry`'s refusal. Built in: a host whose update reboots it never retries; apt-daily-upgrade and dnf-automatic rerun whole; `update.service` with no failed step named needs a `whole` line. Hosts and units match in any case. A line that doesn't parse, a mistyped unit included, turns every Retry button off, and the card warns and names the line (`update-retry-rules`); `update-retry` then refuses with a `fail`. A missing file means no rules.
- Why we had to change: some steps must never be retried by housekeepd (a step that upgrades every host in lockstep, a nightly item that needs an offline disk), and those are site facts the public core can't name.
- Original design was wrong because: the Updates card was read-only, so there was nothing to withhold, and a card's code had no place for per-host site policy.
- Lesson: when a public tool needs site policy, give it one small declarative file, read through one function by every caller (button and tool alike). A line that doesn't parse turns the feature off loudly instead of being skipped, and a mistyped name is an error, never a rule that matches nothing.

## 2026-11-05 A label from outside is data, not a name
- Changed: housekeepd's `/api/events` keeps a sent `host` only when it is a plain name by our own rule (letters, digits, `.`, `_`, `-`, 1 to 64). Anything else is stored as `unknown`, with the sent text in the quoted evidence. The request still succeeds.
- Why we had to change: `host` was printed in headers (a case's, the triage model's, an agent's first message, a push title), so a planted newline became text outside every quote.
- Original design was wrong because: a field anyone can write was treated as a name, and every place that printed it trusted it as one.
- Lesson: check a label at the one place it enters, by a strict rule of ours. Store anything else under a fixed word and keep the raw text as quoted evidence. Never refuse the record for a bad label: what it reports still matters.

## 2026-11-05 A poll carries what a poll reads; the whole is fetched where it is read
- Changed: in housekeepd, `/api/status`'s `agent.prompts` carries `shown` cut to 400 characters with a `cut` flag and no `raw`. `GET /api/cases/<id>?after=N` carries prompts cut the same way and no `evidence`. The page fetches the whole case once per new prompt, and a prompt that is cut links to its case instead of offering Allow.
- Why we had to change: every poll resent each open prompt's whole input (2 MB in a probe, 960 MB an hour on the case poll) and the case's evidence (156 MB an hour), to a phone.
- Original design was wrong because: one reply served a frequent poll and a rare whole read, so each field added for the read also went out on every poll.
- Lesson: decide field by field what a poll reads. It gets a cut copy marked as cut, or nothing, and nobody acts on a cut copy. This extends the renderer's 2026-11-01 lesson on a polled view's large parts.

## 2026-11-05 A free-text argument ends option parsing at its first word
- Changed: `hk settle foo --json` printed JSON and settled `foo`; it now settles the words `foo --json`. `hk ask` and `hk prompt N deny <reason>` read the same way. Options go before the first word, `--` is the escape, and a lone `-` reads stdin. A leading `--name` that is no option is exit 2.
- Why we had to change: words were read as options (`hk ask why does rsync -a fail`), and `hk settle -` closed a note with `-` as its answer.
- Original design was wrong because: the parser took options anywhere, which suits arguments that are names and not text a person or a model writes.
- Lesson: when a command takes free text, options stop where the text starts. Keep an unknown leading option an error, so a typo (`--jsno`) never becomes the text of something that can't be undone. This goes with the 2026-11-03 lesson on one shared parser.

## 2026-11-05 A size limit belongs to the route
- Changed: housekeepd's `BODY_MAX` was one limit for every route. `_body` and its callers now take `limit`, only `/api/tools/propose` passes more (512 KiB), and the 413 names the limit it used.
- Why we had to change: a proposal needed 512 KiB, and raising the constant would have widened every route, the event token's included.
- Original design was wrong because: a fact about each route was written as a fact about the server.
- Lesson: give each route its own size limit from the start, and have the refusal state the number it applied.

## 2026-11-05 A new refusal under a shared status must not look like the old ones
- Changed: housekeepd's `POST /api/run` gained a 409 "<tool> is off: <why>" beside its `confirm required` and fix-is-running 409s. `ToolOff` is a `LookupError`, so other callers handle it unchanged, and the route maps it before its broader 404 branch.
- Why we had to change: a tool can now be turned off, and `hk read` turns a 409 of `confirm required` into "<tool> changes things: use hk run", so a client reading the status alone would have told the user that about a tool that is only off.
- Original design was wrong because: one status stood for several refusals, and only their words told them apart.
- Lesson: when one status covers several refusals, clients compare a constant shared with the server, never the status alone. Better, give each refusal a code from the first version, since words are for people. Map a narrow error before the branch that would swallow it.

## 2026-11-05 A route is matched on its parsed path
- Changed: housekeepd's log filter `QUIET` compares `urlsplit(self.path).path`, not the whole request target.
- Why we had to change: adding `?after=` to the case poll would have put every poll in the journal.
- Original design was wrong because: it matched the raw target, and a query is not part of what a route is.
- Lesson: anything keyed by route reads the parsed path from the start.

## 2026-11-05 What a person approves must be what runs
- Changed: housekeepd's server builds what a prompt shows. `shown` and `raw` draw anything outside printable ASCII, and a space at a line's end, as a visible escape with a `mark`, and `say` names the host it runs on. A prompt whose scrubbed form differs from what Allow sends names no allow form in `hk`. A push carries Allow only when its command is printable ASCII, at most 240 characters, with no run of three spaces, and the input holds only the four known keys; otherwise it links to the case. A new or moved Allow takes no tap for 600 ms.
- Why we had to change: a bidi mark, a look-alike letter or a trailing space after a backslash read differently from what ran, with Allow beside them. A collapsed notification could hide a command's tail. Allow answers with the whole input, so another key went unseen. A prompt named the case's host, not where it ran. A double tap answered the next prompt unread.
- Original design was wrong because: it showed the input as it came and let each client draw it, as if the text shown and the input sent were one thing.
- Lesson: a person approves what they can read, so one server function draws exactly what will happen, and clients show it as sent. A scrubber that hides text can't sit beside an Allow. Offer Allow in a small space only when what it shows equals all that it sends; otherwise offer a link.

## 2026-11-05 Text that will run gets one narrow allow rule, not a growing refuse list
- Changed: files proposed to housekeepd for review before they run as root are printable ASCII and newline only, with no line ending in a space, no line over 500 characters, no more than 20 blank lines in a row, and a coding cookie of utf-8 or ascii only.
- Why we had to change: three review rounds found ways to run other than what the review showed. First CR, ESC and bidi marks, which got a refuse list. Then a utf-7 cookie and invisible letters, where the list became one allow rule that still kept the tab. Then, in plain ASCII, a tab (printed as 4 spaces, read by Python to column 8) and a trailing space after a shell backslash, so the rule narrowed.
- Original design was wrong because: it listed what can hide, and that list has no end. It also took the reader and the runner to agree on any character it allowed.
- Lesson: when text runs after a person reads it, allow only what the reader and the runner read alike, and let the author write escapes for the rest. Prove the rule by drawing and running each allowed form, because plain ASCII can read two ways too.

## 2026-11-05 A review's facts say what the server knows, not what a tool says of itself
- Changed: housekeepd's tool review gained `facts_words`. `Only reads` became `Says it only reads; housekeepd can't check that`, `Runs on` follows the tool's real placement, and amber lines name what runs by itself on a schedule and who can run it with no tap.
- Why we had to change: a tool's own unchecked field read as a statement in housekeepd's voice, above the one approval there is, while the tool then ran with no tap.
- Original design was wrong because: it turned field names into sentences without asking which fields the server had checked, and which act unasked.
- Lesson: a sentence in the server's voice states only what the server checked. What a party says of itself is shown as its word. What acts unasked is marked where the person decides, and names the actor.

## 2026-11-05 A test fake must be at least as messy as the real thing
- Changed: housekeepd's fake Claude CLI now gives error results `errors[]` and no `result`, prints a `result` on a failed `--resume`, reports `auto` when no mode flag is passed, leaves `is_error` out of a `tool_result`, and refuses a command line without the required flags.
- Why we had to change: review against real logs and the binary found seven Important gaps. A parser reading `ev["result"]` passed and would have raised on the real CLI, and restart tests passed on a daemon that forgot the mode flag, because the fake answered with the strict word.
- Original design was wrong because: the fake was written from the plan's idea of the protocol, so every optional field was there and every shape was clean, which is what lets a strict parser pass.
- Lesson: build a fake from real logs: optional fields absent, unknown events, error shapes, surprising defaults, and refusal of what the real thing would refuse. A fake cleaner than the real thing tests your assumptions against themselves.

## 2026-11-05 Probe the real program before the spec settles how it behaves
- Changed: housekeepd's agent design was rewritten around two probes of the real CLI. `result` isn't "done", since a background task brings a second one: done is idle, no live task and no open prompt. Allow answers with the input it sends (`updatedInput`). Closing stdin doesn't cancel: with a prompt open the model carries on. `--permission-mode` is passed on every spawn, since a resume without it keeps plan mode or takes the settings' default.
- Why we had to change: these were guesses in the spec, and each would have become a wrong rule in code and in the fake.
- Original design was wrong because: it reasoned about a program we don't own from its docs and the event names.
- Lesson: before fixing rules around someone else's program, run it. Record each finding as fact or inference, keep the raw logs, and put what no probe reached on a live-test list. An event named like an end may not be the end.

## 2026-11-05 A spawn's trigger decides its permission mode, not a flag on the conversation
- Changed: housekeepd's draft spec had `agent_typed`, set for good by one typed word in a case, which put every later spawn in the user's own mode. Now each spawn's mode comes from what started it: words a person typed use `typed_mode`, and everything else (a look, a pick-up, a restart's continuation, a tool's verdict) is strict. A typed reply to a live strict process stays strict, across a restart too.
- Why we had to change: the spec check found that a restart's continuation could repeat a dangerous step with no tap, and that planted text could steer the model into `hk ask`, whose POST set the flag.
- Original design was wrong because: it stored authority as a lasting fact about a conversation, so anything that set it once raised every later turn.
- Lesson: derive authority per action from what caused that action, and let only a request that outside text can't make grant more. A mode per spawn needs no flag at all, and so has none to flip.
- Superseded in part 2026-12-13 by "One permission mode for every turn: the typed mark says only that a person typed":
  the mode per spawn is superseded (every turn runs in `turn_mode`; `typed_mode` is read as nothing); authority per
  action comes from the gate that reads intent, which is the classifier in `auto`.

## 2026-11-05 Turning something off isn't curing it
- Changed: a housekeepd tool turned off, swapped or removed closes its findings marked on their row (`closed_off`), and the case, the digest and the safe list read the mark. An auto-fix being checked ends `unchecked`, not `worked`. A security case stays open until a person ends it. A swap pauses the safe-list entries of the card it replaces, and the review says so.
- Why we had to change: a finding closed this way read "the finding cleared", the digest listed it under Cleared and a safe-list run read as worked. In a probe, a 3-day-old pushed security case went to "All good" across a swap. A first fix judged by whether the tool was off at digest time, so a tool turned back on read as cleared.
- Original design was wrong because: a finding leaving a run had one closing path, whatever the reason it left.
- Lesson: when a watcher stops looking, nothing has got better. Record why on the row at that moment, and have readers read the record, not today's state. What a person was told stays theirs until they end it, and anything keyed by a replaced thing's name is paused and named. This is the 2026-11-01 exit-3 lesson again, for a watcher turned off.

## 2026-11-05 A daemon's own children die with its cgroup
- Changed: housekeepd's agent runner reads the daemon's `stop` event on a child's exit. A child that died with no `result` waits briefly and re-checks `stop` before its failure path, and a stop spawns nothing for held words. The state stays as it was and the next start carries on.
- Why we had to change: `systemctl stop` signals the whole cgroup, so the child died during the daemon's shutdown, before its `close()`. The child's reader saw an ordinary death: it wrote `failed`, or lost the held words and spawned a new `claude` mid-shutdown.
- Original design was wrong because: it assumed the daemon's orderly close comes before its children die, and its only guard was set inside that close.
- Lesson: a service's stop reaches its children no later than it reaches the service. Set a stop event from the signal, and check it first on every path a child's exit can take, before any failure line or spawn.

## 2026-11-05 Never let a person's own tap queue behind background work
- Changed: in housekeepd, a person's Look or Ask Claude starts at once and takes no slot, and a Look on a queued case starts it. `max_running` now limits only spawns nobody asked for at that moment.
- Why we had to change: in a probe, three picked-up notes each sat on an open prompt and held all three slots, so a tap stayed `queued` for hours.
- Original design was wrong because: a limit meant for unattended work applied to every caller, and a slot stayed held while its process only waited for a person.
- Lesson: a limit on background work never applies to a person's own action. This goes past the renderer's 2026-10-27 gate: priority and a kept slot aren't enough when background work can hold capacity while it waits.

## 2026-11-05 A write to a pipe isn't delivery
- Changed: housekeepd keeps what it wrote to a process's stdin since its last `init` or `result`, and after a restart sends it again in the mode it started. A narrow window at a turn's edge stays, as an approved limitation.
- Why we had to change: the protocol has no ack, so words written just before a stop could be lost with nothing to show it.
- Original design was wrong because: a successful write counted as the other side having read it.
- Lesson: where a protocol has no ack, hold what you sent until an event proves it was taken, and send it again after a crash. For a person's words, a repeat beats a loss.

## 2026-11-05 A push is a place to act from
- Changed: housekeepd's fix-result push carried at most the safe list's offer. It now also carries Ask Claude when the result isn't `worked`.
- Why we had to change: a failed fix is when the user most wants to hand the case on, and that push had nothing to tap.
- Original design was wrong because: it treated a result as only news.
- Lesson: when adding a notification, ask what the reader does next and put that on it. Keep its action list open-ended, so clients assume nothing about which buttons it holds.

## 2026-11-05 A safety argument is required, not optional
- Changed: housekeepd's `first_message` takes the secrets to redact as a required keyword (`known`).
- Why we had to change: with a default of none, a caller that forgot them would send text unredacted, with nothing to show it.
- Original design was wrong because: the convenient default was the unsafe one.
- Lesson: when an argument carries a safety rule, make every caller state it, even if the answer is empty.

## 2026-11-05 Our own bookkeeping doesn't decide whether the other side gets its answer
- Changed: housekeepd writes a prompt's answer to the pipe in a `finally`, and a request it can't record is denied with that reason.
- Why we had to change: a store failure at those points left Claude waiting for an answer that could never come.
- Original design was wrong because: the record came first, and an error there skipped the reply.
- Lesson: when something waits on your answer, send one on every path, and let a failed record cost a log line, not the reply.

## 2026-11-05 Redact first, then escape
- Changed: housekeepd's tool lines drew a command's control and non-ASCII characters as visible escapes before the scrubber saw the text. Now they redact, then escape.
- Why we had to change: an escape splits what the scrubber matches on. `password:<TAB>value` became `password:\tvalue`, which no rule matched, so a secret reached the page and the database.
- Original design was wrong because: an earlier fix added the escaping as a display step and put it first, and the only tests used plain spaces.
- Lesson: anything that rewrites text for display runs after anything that recognises text. Test a scrubber with the characters the display step changes.

## 2026-11-05 Replacing a thing also replaces who owns what was keyed to its name
- Changed: when a tool is swapped for another, housekeepd pauses safe-list entries for the old card, says so in the review, and keeps its open security cases open. Removal and a plain switch keep those cases open too.
- Why we had to change: entries and cases keyed by the old name went on looking active, or closed as if something had been cured, when nothing had been checked.
- Original design was wrong because: it treated a swap as a change to one record, not a change to everything that named it.
- Lesson: before adding a replace or rename, list everything keyed by the old name and decide each one's fate. The review a person approves says what happens to them, in words the code can prove.

## 2026-11-05 A process that has finished its job still gets a deadline
- Changed: a Claude Code process that housekeepd has told to finish gets a deadline, then SIGTERM, then SIGKILL, even with no stop requested, and any words held for it then start a new process.
- Why we had to change: a CLI that sent its result and never exited held the session, and words sent to that case waited with nothing to say why.
- Original design was wrong because: only a stop had a deadline, on the reasoning that a process with nothing left to do would leave by itself.
- Lesson: anything that holds a resource after its work is done is a hang like any other. Give it a deadline from the moment it's no longer needed, and let its finished result stand.

## 2026-11-05 A tool's working folder is a permission
- Changed: housekeepd's agent runs from an empty folder. A site's config had set it to the folder holding every project.
- Why we had to change: Claude Code reads its working folder freely and can write the project memory it keys to that folder. So a turn meant to take a tap for anything but a read could read another project's `.env`, and write to notes other agents load, with no tap.
- Original design was wrong because: it picked the folder for convenience (the repos at hand, the shared notes), and treated that as a place to run rather than a grant.
- Lesson: before choosing where a tool runs, find out what that place gives it. What it needs from elsewhere is named as narrowly as the tool allows.

## 2026-11-05 A deny inside an allowed tree doesn't hold
- Changed: housekeepd's agent has no allow for `/etc`, and asks for a command that names a whole tree.
- Why we had to change: a live test ran `cat /etc/hou*/x` with no tap: the allow frees the path, and the deny needs the plain name. `grep -r word /etc` reached the same files without naming them at all. Six hundred fake-CLI tests couldn't have shown this.
- Original design was wrong because: it reasoned that a deny beats an allow, which holds only for the spelling the deny matches.
- Lesson: a text rule stops a spelling, and an allow gives a place. Keep what must stay out out of the place you allow, and test rules against the real program in the spellings people and models actually write. The rule shouldn't be what keeps a secret out: that is the redaction of tool results, which sees what was read whatever the spelling. Rules are for writes and for the disks that must not be walked.
- Later the same day: the operator ruled that tool results are redacted before the model sees them, so `/etc` is allowed again and the ask on it is gone. The asks on the root and on the parents of `off_limits` stay, since they protect the disks, not secrets.

## 2026-11-05 A reply says why it stopped, so read that first
- Changed: `LLM.chat` asks for 16384 tokens by default, not 4096, and raises `LLMError("reply cut at the token limit (N tokens)")` when `finish_reason` is `length`. `check_verdict`'s note also says how many suggestions it kept, on a timeline line of a new kind, `suggestions`, chosen by the case's kind. A `fix dropped` or `suggestions` line's stored text no longer repeats its kind, which every client adds; older lines keep theirs.
- Why we had to change: a long security review gave up twice as "bad answer". The reply wasn't bad: it stopped at the limit, in the middle of a JSON list, after about 3000 tokens of reasoning. A replay with 16384 ended by itself at about 4500. Nothing on the timeline could have told the two apart.
- Original design was wrong because: `chat` read only the content and ignored the field that says why the reply ended, so a cut read as a wrong answer. And 4096 was sized for the answer alone, when reasoning spends from the same limit.
- Lesson: a reply from a model carries the reason it ended: read it before the text, and give a cut its own failure. A token limit a model shares between reasoning and its answer is sized from measured replies, not from the answer you expect. This is the 2026-11-03 "a cut read says so" lesson again, for the reply itself.

## 2026-11-05 A tool's confirm and whether it changes things are two fields
- Changed: `tool.toml` gains `needs_confirm`, and `run_now` refuses without `confirm` on `changes` or `needs_confirm`. `hk read`'s refusal goes from "<tool> changes things: use hk run" to "<tool> takes a confirm: use hk run". `Engine.tool_changes` gives way to `Engine.tool_needs_code`, which is what its one caller was asking. `hk read`'s exit code and the 409's words stay.
- Why we had to change: a tool that sends a question out changes nothing here, yet must not run through `hk read` with no tap. Marking it `changes = true` would refresh every card on the host after each run and offer it to triage as a fix, and `hk read` would have said something false about it.
- Original design was wrong because: `changes` carried two meanings, "this alters the host" and "a run takes a yes", and the refusal's words were written from the first alone.
- Lesson: a request can need a person's yes for more than one reason, so what the refusal says names what the caller must do, not one reason for it. This is "one field, one meaning" again, for a tool's `changes`.

## 2026-11-05 Raising a limit finds the next one behind it
- Changed: a triage's model request may use all the time the triage has left, not at most 150 s. 150 s stays for the probe.
- Why we had to change: the reply limit went from 4096 to 16384 tokens, but a request isn't streamed, and at the 35 to 65 tokens a second seen in real use 150 s ends a reply near 5000 to 10000 tokens. The cut the first fix named would have come back as `timeout`, and the case would still have given up.
- Original design was wrong because: it gave each request its own time limit under the triage's 6 minutes, sized when replies were short. The whole triage's budget already bounded a hung server.
- Lesson: before raising a limit, work out what the new size costs against every other limit on the same path, at the rates seen in real use. Where a whole job has a budget, let its parts spend that budget rather than give each part a smaller one of its own.

## 2026-11-05 A malformed case id is a 400 on every route that takes one
- Changed: a negative `case` or `finding` is a 400 on every route that reads one through `_case_of` (`/api/ask`, `/api/settle`, `/api/run`), where `/api/ask` answered 404 for a negative id. An id no row can have because it is too big stays a 404, and `0` stays a 404 on `/api/ask`.
- Why we had to change: `_case_of` let a negative integer through and the route found no such case, so a malformed id read as an unknown one. A client that separates "malformed" from "no such case" was told the wrong thing.
- Original design was wrong because: the check was written for the size of an id and took the sign for granted.
- Lesson: an id that arrives from outside is checked in one function every route shares, and its two refusals, malformed and unknown, mean the same on every route.

## 2026-11-05 A program that is there but cannot start is not a program that is missing
- Changed: `run_cmd` answers 126 when a program exists but could not be started (no permission to run it, no memory for a fork, a bad format), where it had answered 127 for every `OSError`. 127 stays for a program that is not there, and for one whose interpreter is not (the kernel reports the same error). 124 stays for a timeout. Callers that tested for 127 now read 126 as a failure; the readers added with the inventory (`owners`, `containers`, the image dates) keep 126 and 124 apart from "nothing found".
- Why we had to change: a `docker` that is present but not executable read as "no docker here", which is an answer: a host with a broken engine was reported as having no containers, whole and clean.
- Original design was wrong because: one code stood for two states, "not there" and "there but unusable", and only the first one is a valid empty answer.
- Lesson: where a return code stands for "nothing to see", give "could not look" its own code from the first version. This is the 2026-11-01 exit-3 lesson again, for the code a helper returns to its callers.

## 2026-11-06 An answer names what it covered and what it left out
- Changed: `GET /api/inventory` (and `hk inventory`) answers with the `host`, `kinds` and `words` it settled on; a read that asks for nothing is the overview and says so (`overview`, `left_out`); a changes answer is newest first, cut by the same `limit` as the rows, and carries `reads` (per host asked, when it was last read and whether that is fresh, late or never); `hk` prints the cut notice on stderr before the rows; `literal` makes every word a word, and `--host` names the host. A host out of `hosts.toml` is not read.
- Why we had to change: `--changes` printed "nothing changed" for an empty store, a host nobody had read and a host last read a month ago; a cut read ended with its notice, which `| grep` and a cut tool result both lose; a bare read's default lived in the client, so `hk inv vps --json` was not the route's own answer, and `hk inv vps` could not be told from a search for the word.
- Original design was wrong because: it answered only what matched, and left the client to guess what was behind an empty answer and what a missing argument meant.
- Lesson: an answer that can be empty or cut carries what it covered and what it left out, decided where the data is. The cut notice comes before the rows, and a default for "asked for nothing" is the server's and named in its answer.

## 2026-11-06 A follow-up read names what the first read said, and the shape is closed
- Changed: `Feeds.osv_detail(query, ids)` takes the IDs the batch named for that query and is not answered unless every one comes back; a result, a batch answer and a `/v1/query` answer refuse any key beside the captured ones; `vercmp_open` returns `(hits, undecided)`; `cves_of(record)` replaces the one-CVE `cve_of`; `Feeds.osv_record(id)` reads one record, and only OSV's own not-found is `None`. Nothing in a tool had called them yet.
- Why we had to change: `/v1/query` has no canary, and its `{}` is a real "no hits", so `{}`, an error body, unknown keys or a withdrawn record all read as "nothing found" for a package the batch had just given hits. A group the tracker had not decided vanished although it named a real fix, and a USN named up to 15 CVEs that a single-CVE reader could not hold.
- Original design was wrong because: it checked the first request of a question (the canary) and trusted the second, and it read "no key I know" as "no entries" with `.get(key, [])`.
- Lesson: when an absence is checked by one request, the next request in the same question carries what the first said and requires it back; a shape is closed, so an unknown key is not answered rather than ignored. This is "an absence counts only when the source was asked and answered" again, for the second request.

## 2026-11-06 A read stamp is of the whole read, and the window is judged where the data is
- Changed: `inventory_read:<host>` is written only by a whole run (it was every run that printed a block), and `inventory_base:<host>` is read beside it (`Store.inventory_reads` gives `(read, base)`); `reads` in the `/api/inventory` answer is judged against the window by the route (`_read_state(host, at, base, now, since)`): `never`, `late` (older than a day, or than the window's start), `new` (the window starts before the first whole read) or `fresh`, and carries `base` and `base_age`; the rows answer carries `reads` too; `literal` is a boolean (`0` and `false` are off, anything that is no boolean is `bad_literal`); `hk` no longer checks `--limit` itself.
- Why we had to change: "nothing changed in the last 1h" was printed for hosts last read 5 hours before (a window shorter than the gap between runs), for a week-long window on a host first read an hour before, and for the package list when every run since had left it out. The state looked only at a day, and the read time counted a partial run.
- Original design was wrong because: it stamped the time of the last attempt and compared it with a fixed day, never with the question being asked. Freshness belongs to a window, and a partial run answered only part of it.
- Lesson: a freshness stamp is written only by a read that could answer the whole question, keep the first such read beside the last, and let the server compare both with the asker's window, so no client does. "Nothing changed" needs a source that was asked, inside the window, and answered whole. This is "an absence counts as evidence only when the source was asked and answered" again, for time.

## 2026-11-06 A claim is true on its own line, whatever the reader cuts away
- Changed: `hk inventory --changes` sends every note to stderr, first, on both views; "nothing changed in the last 1h" names the hosts that were read whole inside the window (the fleet only when all were), and with none, stdout says `not known what changed in the last 1h (all hosts): no host's whole reads cover it`. Before, it said "(all hosts)" and took it back in a note below, or on stderr.
- Why we had to change: a reader of stdout alone (`| head -1`, `| grep`, `2>/dev/null`) got "nothing changed (all hosts)" about hosts nobody had read, and got nothing at all when a filter dropped the notes. Hosts drift apart in when they were read, so a mixed fleet is the usual case, not a rare one.
- Original design was wrong because: it let a general sentence stand and relied on a second line to correct it, so the sentence was only true for a reader who kept both.
- Lesson: a sentence that claims something is true as printed, naming exactly what it holds for; a correction beside it does not count, because a pipe, a cut or a redirect removes one line and keeps the other. The caveats go first on stderr, and stdout is never empty when the answer is "not known".

## 2026-11-06 A check fails the part it guards, not the whole run
- Changed: `cvefeeds.osv_batch` answers `None` for each query of an ecosystem whose canary had no hits (it used to raise for the whole batch), and `tools/cve/run` counts a kept container's silent release on the `no feed for the OS of:` line; only the host's own ecosystem silent, or a silent release while the control is silent too, is exit 3.
- Why we had to change: one container on an Alpine release OSV answers nothing for (v3.9 to v3.14, Ubuntu 23.10 and 25.04 were measured) failed the host's own packages too, on every run, so that host never took a baseline and never pushed.
- Original design was wrong because: it put the canary's verdict on the batch it rode in, though the canary says something about one ecosystem alone. A source that can fail for one part and not the others must say which part.
- Lesson: a check that cannot vouch for one part reports that part as not answered and lets the rest stand; exit 3 for good is kept for a silence that could hide something of the host's own. The cost (a one-ecosystem outage reads as "not asked" for that container) is written in the dependency's notes.
- Second round (fix round 3): "every canary silent" was still judged per request, so a request holding only silent releases (an rpm or pacman host whose only OSV questions were containers on one, or a silent image filling the last of several requests) read as an outage and kept the host at exit 3 for good. Every request now carries a control, `Go stdlib 1.20.0`, a family with no releases; the control silent is the outage, and any release silent fails only itself. Lesson: judge "everything is down" by a probe that has no parts to fail, in every unit of work, not by "all the checks in this unit were silent", since a unit can be made of one part. Third round (fix round 4): the control alone was too much. Reasoned, not seen: if Go's data changed while OSV was up (`Go stdlib 1.20.0` measured 102 hits on 2026-11-06), the control would be silent and every host would exit 3 at once, none taking a baseline. Fourth round (fix round 5): the fix for that, "not answered only when every canary in it is silent", lost a hit. With Go and a kept container's release silent together and another canary answering, the request counted as answered, and a pushed known-exploited hole in that container closed with the line `the finding cleared` (probed through the Engine). The fix for that raised for the whole request, and threw away the host's own answers, which their own canary vouched for: on a host keeping an image on a release with no feed, a new known-exploited hole on its running package read `All good` with a note and never pushed (probed through the Engine). The rule is now: a request is no answer only when every canary in it is silent; an answer its own canary vouches for always stands; the control silent beside answering canaries sets `Feeds.control_silent`, and while it is set a silent release is not answered, a kept container's too. What each host sees when only Go's data changes: with no Go question and no silent release, exit 0 and nothing different; with an unpackaged Go binary, exit 3 (its Go question was not answered), the answers it did get kept; with a kept container on a release that has no feed, exit 3 for as long as Go stays silent, its own answers kept and pushed. Lesson: a probe with no parts to fail, silent beside a silent part, says the silence is unexplained, not that the source is down: the silent part is not answered, and every answer its own probe vouches for stands. Raising for the request loses vouched answers, and ignoring the probe loses a hit. A release silent with the control answering reads "no feed" for that container, and `again=warn` catches what that closes. Ubuntu's canary also needs 2 hits, since 24.10 holds 1 record and reads clear. Fifth round (fix round 7): "every canary in the request" was still a verdict per request, so a request holding only a silent image's questions (it happens whenever a multiple of about 997 questions falls inside the image's, so 900 host questions and a 300-question image) read as OSV down and threw away the other requests' vouched answers. Every request of a run now carries the canaries of all the run's ecosystems, so a request silent on all of them means nothing in the run answered. Lesson: a probe's verdict belongs to the run, not to the unit of work it happened to ride in; build the probe set once and send it with every unit.

## 2026-11-06 A refused argument asked for is not a failed run
- Changed: `Store.run_stats` no longer counts exit 2 of a run with `scheduled` false in `failures` (timeouts and other non-zero exits still count; a scheduled run's exit 2 still counts). The `web` tool exits 2 for a refused question, as `hk run --help` and the other tools do for a refused argument.
- Why we had to change: `web` refused ordinary topics (`llama.cpp`, `node.js`) with exit 1, and three of them in an hour put "keeps failing" on the home page, though each was a question typed wrong and answered where it was typed.
- Original design was wrong because: `failures` meant "any non-zero exit", which mixed "the tool broke" with "the caller was told no". The card's failing line is for the first.
- Lesson: a count that raises an alarm counts only what an operator can't already see. A refusal the caller read is an answer; a scheduled run's refusal has no reader, so it counts. Any tool that refuses with exit 2 now relies on this.

## 2026-11-06 A decision still in force outlives the keep time
- Changed: `Store.thin` no longer deletes a closed case whose ident starts `idea:`, however old. Its timeline still goes; the row and its `close_reason` stay.
- Why we had to change: a suggestion's key is refused while its last case says it was dismissed. Under the year's keep time, an idea dismissed 13 months ago would have had no row, so the scout could file it as new.
- Original design was wrong because: one keep time treated every closed case as history. A dismissal is not history: another rule reads it to refuse something.
- Lesson: set a keep time by what still reads the row. A row a rule reads to refuse stays as long as the rule applies, and only its detail ages out. The user's reason is part of the decision: an accepted idea dismissed with words used to close as plain `done`, so the memory (and the scout reading it) lost why; it is now `done: <reason>`, as `dismissed: <reason>`. A count on a table that grows this way reads the open rows and a window, never the whole table: the status's suggestion read is `closed IS NULL OR closed >= midnight`, which uses the `closed` index (a clause on `opened`, with no index, scanned the table).

## 2026-11-06 Status fence words are an API
- Changed: a status fence takes `again=<level|hide>` beside `known=`: what a `seen` item shows as when it is back with no open security finding. `hkcore/blocks.py` parses it, `hktool.Report.status` prints it, `Engine._baseline` applies it. The default follows `known=` (so `security`, `known=warn`, shows a returning item amber, and `logins` and `setuid`, `known=hide`, drop it); only `cve` (`known=hide`) prints `again=warn`.
- Why we had to change: a KEV finding closed after two whole runs while its container's release was silent, and when the release came back the item was `seen` with no open row, so it was dropped with no amber and no push, for good. The only trace was a count on the card.
- Original design was wrong because: `_baseline` read a seen item's level from `known`, which was written for the first baseline, so "seen before" and "known at the baseline" were one switch. Hiding a returning item is right for a login address seen once and wrong for a hole that closed because a feed went quiet.
- Lesson: a word in the fence is read by the library, the parser and every consumer, so a new one goes into all of them in one change, and its default is part of the API. A default of `hide` would have changed the `security` tool's listeners (amber on return), and the first fix made that tool print `again=warn`. Better: the default follows `known=`, so a tool that never heard of `again` behaves as it did before and prints nothing new. Only `cve` (`known=hide`, but a blind spot when it returns) prints `again=warn`.

## 2026-11-06 A rule that must hold on every path goes at the door they all pass
- Changed: every turn on a suggestion is strict, a typed reply's too. `AgentRunner._claim`, the one place a process is made, gives a case of kind `suggestion` `default`, whatever mode it was handed. The `tap` mark on `agent_held` went, with everything that passed it along: `agent_held` is `{text, typed, at}` again. Accept's words go as typed words go, with no `you` line (`ask(..., you=False)`), so a live process is told, one closing holds them, and a limited case starts now, where a tap held by the limit used to wait.
- Why we had to change: "each change takes a tap" hung on the mark, and two rounds patched it, each finding more writers that dropped it: the limit's carry-on, a failed start, a stop catching a spawn, a daemon stop's hold, a session gone at `--resume`. Each let Accept's own instruction run in `auto` with no tap, and one reply, a minute apart, ran strict or not by which writer had touched the row.
- Original design was wrong because: a rule about the case was put on the words. It then held only while every writer of a stored row carried the mark, so each writer was a way to lose it, and a new one would be another. The mark also made Accept wait behind a typed turn, and a person's tap wait for a slot, to protect a process that couldn't be told.
- Lesson: a rule that must hold on every path goes at the one door all paths pass, read from something no path can lose. When a second round finds another writer that forgot a mark, stop patching and ask where the door is. At the time, the 2026-11-05 lesson "A spawn's trigger decides its permission mode" was held to stand where the trigger is what can be trusted; on a suggestion the text itself is a model's reading of outside pages, so a person's reply was no reason to drop the taps (that half is superseded 2026-12-13: no mode per spawn is left).
- Later round (scout wrap-up): the same road again. `_scouts` read `agent_held.typed`, a mark on the words that `init` takes away, so a reply cut off after `init` by a restart or a limit came back as the look and closed it `looked` with the reply's text. The door now reads `cases.agent_reply`, written by `_claim` and never cleared.
- Superseded in part 2026-12-13 by "One permission mode for every turn: the typed mark says only that a person typed": the
  suggestion example. No turn is strict by its trigger any more, so `_claim`'s override for a suggestion is gone, and a
  typed reply on a suggestion takes no more taps than any other turn; every turn runs in `turn_mode`. The lesson itself
  (a rule that must hold on every path goes at the one door they all pass) stands.

## 2026-11-06 A turn's built-in tools are a named list, not its rules
- Changed: every spawn of the CLI passes `--tools`: `agentrules.SCOUT_TOOLS` (`Bash`, `Read`) for a scout's own turn, `agentrules.AGENT_TOOLS` for every other. This narrows turns that already shipped: any tool not on the list is gone from a strict and a typed turn alike, among them the session-messaging, cron and routine tools.
- Why we had to change: a review of the scout's rules found that `dontAsk` refuses only what would have asked. On the real CLI, `ListAgents` and `SendMessage` ran in both `dontAsk` and `default`, with no denial and no prompt, and a release added two more session-messaging tools in a day. So a turn meant to be able to do only what `allow` says could reach other sessions.
- Original design was wrong because: it took the permission rules for the whole of a turn's reach, in every mode. Rules decide what happens to a tool that asks; a tool that never asks passes under them.
- Lesson: name the built-in tools a turn has as a list of what's wanted, in one place, rather than a deny list of what isn't, which every new release outruns. Check what the program really offers (`init.tools`) and test the list against it. Second round (fix round 7): the list did not cover MCP tools, which `--tools` doesn't name: on the real CLI `--tools Bash,Read` alone left 160 of them in `init.tools`. The scout's spawn also passes `--strict-mcp-config`, and with both `init.tools` is exactly `Bash` and `Read`; every other turn keeps its MCP tools, which take a tap under its strict rules. The fake had let MCP tools through on an assumption; it now drops them only under that flag.
- Later round: `SendMessage` and `ListAgents` joined `AGENT_TOOLS` at the maintainer's explicit allow, and `SCOUT_TOOLS` stayed `Bash`, `Read`. The list is what moved, which is what a named list is for: a tool that never asks comes in by a person's choice, written down in `docs/limitations.md`, not by a new release.

## 2026-11-06 A file one part reads stops only that part
- Changed: `AgentRunner.off_reason` checks only what every Claude turn needs. The scout's own files (its prompt and `[scout] notes`) are checked by `scout_off_reason`, which `maybe_scout`, `scout_now` (a 503, as before) and `status.scout.why` use, in words naming `[scout] notes`. `status.scout.why` can now carry that reason while `status.agent` is on.
- Why we had to change: the first design had `off_reason` check both kinds' files. An unreadable `[scout] notes`, with `at` unset too, then replaced the Ask box with one dim line, refused `hk ask`, dropped the Ask Claude button from pushes, and sent every cut-off turn at a restart to `failed`, all over a file those turns never read.
- Original design was wrong because: it put a check for one part on the switch every part shares, to make the failure loud. Loud for the scout was a stop for everyone else.
- Lesson: report a missing optional file to the part that reads it. A shared switch is for what every part needs. The cost: a broken scout file shows only in `hk scout` and `status.scout.why`, not on the page's Ask box.

## 2026-11-06 A finding is what you act on, an item is what we remember
- Changed: a `security` status block may carry the bare fence word `group`, its first line the group's head. `Finding` gains `group` and `head`, `Report.status` gains `group=`, `items` gains `grp`, `hk expected` and `/api/expected` take a group key, `CaseBook.expectable_item` becomes `expectable_items`, and `cve` prints one group per program and tier.
- Why we had to change: a program newly reachable with 30 CVEs gave 30 findings, 30 cases, `30 things need you`, 30 Expected taps and, through the rate limit, 4 pushes and a summary.
- Original design was wrong because: it made finding, case and item one-to-one. What the operator acts on is a program; what we must remember is each CVE. One key can't be both.
- Lesson: keep the memory per item and fold to one row at the door, where every reader already looks, rather than teach each reader to fold. The group is a word our own tool wrote and our own rule reads. Keys stay as they were, so a fix, a baseline, a tap and a rollback lose nothing.

## 2026-11-06 A card shows what the server ruled, not the tool's raw lines
- Changed: `sections[].markdown` in `status` is no longer the tool's stored output as it came. `Engine._card_text` leaves out the security fence lines the baseline rules no finding, a `known` item of a `known=hide` tool or an expected one, through `_ruling`, the one function the findings use too. `hk read`, `hk run` and `latest.output` keep the whole.
- Why we had to change: a hidden baseline item drew an amber row in a green card, so the page and `hk` showed a problem the verdict didn't count.
- Original design was wrong because: it took a card for a window on the tool's output, while a finding's fate is decided at the server. Two readings of one line, the tool's words and the server's ruling, could disagree on screen.
- Lesson: what a client draws as a row with a level is a claim, so it comes from the same ruling as the count beside it. Raw output stays for those who read it as raw. Keep the rule narrow: a line with no ruling yet, still on its debounce, still draws.

## 2026-11-06 What a case told is a list of keys on the case
- Changed: `cases.listed` is a new stored column: the keys a group's case has told, as JSON, written only by
  `CaseBook.group_changed`, never cut, `null` until the case's first group run. A member joins an open case when it has no
  item and isn't on the list. Expected on a closed group case marks only what it listed. `group_changed` takes every
  member's key and words, the fresh keys, and whether this run told them.
- Why we had to change: a fix round judged `joined` by the case's evidence text, because a tool going off deletes the
  items. Nothing new then pushed a false `N more` on every return: a shipped fix or a new port rewords every line, the text
  is cut at 16 KB, and a run that couldn't look rewrites it. The same read took a member still on its debounce for told, so
  it never pushed.
- Original design was wrong because: it asked two records that can't answer. The item is what the off deletes, and the
  evidence is words for reading. A review's sketch kept the fact on the item as a new state, `away`. That state names no
  case: it says some case told this, so a new case after a Dismiss stayed silent on CVEs it had never listed, and an older
  build reads it as an item and never opens a case. A date has the same gap on the tap: a CVE first seen before the close
  and moved in after it looks listed.
- Lesson: when the question is what a record told someone, the answer goes on that record, by key, beside the words, on
  whatever lasts as long as the question. One list then answers the push and the tap. A column an older reader ignores makes
  a rollback that needs no code, and no row needs a migration, because no case holds a group before this build.

### 2026-11-06 A client alone is no engine
- Changed: `hkinv.containers` reads a failed `docker ps` as no engine, ok and empty, when `dockerd` isn't installed on the host.
- Why we had to change: a host with only the client failed `docker ps` on every run. `inventory` and `cve` exited 3 for good, took no baseline, and put two warns on the card.
- Original design was wrong because: it took a client for an engine. A first fix asked whether the default socket exists, but a socket can sit at another path, and a stopped engine at a custom socket then reads as none: its containers' findings close.
- Lesson: "didn't answer" needs something installed to answer. Ask for the engine's own program; a host with `dockerd` installed and silent stays not answered.

### 2026-11-06 Triage offers no fix on a security case
- Changed: a `security` case gets no fix tools in the triage prompt, and a fix in its verdict is dropped, as on a look or a review. A card's own button still shows. A note stays as it was: it is free text, and a restart can end what it's about.
- Why we had to change: a push about two CVEs carried `Restart frps`. All 8 fixes the model had proposed on security cases were restarts that ended nothing, one of them of the daemon itself and one of docker, and one named a unit that doesn't exist.
- Original design was wrong because: the field said "when one listed fix tool would fix it" and trusted the model to answer none. No listed tool ends these.
- Lesson: don't ask a model for what no listed tool can do. Leave the field out and the answer can't be wrong.

## 2026-11-06 A row says a turn is going, not whose
- Changed: `status.scout.running` and `POST /api/scout`'s 409 now mean a look, not any turn on an open scout's case. A reply, or a look a person stopped that is still exiting, reads as none: a new look starts, on `hk scout` and at `at`.
- Why we had to change: a reply on a failed look cost that day's look with no line, and `hk scout` called a stopped look busy.
- Original design was wrong because: it took "a turn is going on this case" for "the look is on". A reply is a turn, and `closing` lasts until the process has gone.
- Lesson: a state column answers "is something at work", and whether that is the thing you asked about is a second question. Answer it in one function every client shares, from the field that says so: `look_on`, read by `hk scout`, the daily look, the status and the digest.

## 2026-11-06 A failed end keeps the words
- Changed: on a failed or capped end, words written to a process and not proved taken go with whatever does start, or wait in `agent_held` for the next message. Nothing retries by itself, a closed turn still starts its leftover words, a person's Stop still drops them, and a limit still leaves them to the session its retry resumes. A word the CLI did read can now be sent again.
- Why we had to change: `_finish` dropped such a word when the process died with no result, so a word could vanish with the case ending `ok`: A is written, the CLI dies, B can't be written, and the `--resume` gets B alone.
- Original design was wrong because: `_hold_words` and `_abandon` keep these words and `_finish` kept them only after a turn it could prove closed. Three functions answered one question three ways, and the bug lived in the disagreement. "For a person's words, a repeat beats a loss" named the answer already.
- Review found: held as they were, such a word kept its typed mark, so a look tap or a `tell` that carried it ran it again in typed mode with no `change nothing without asking`, and the repeat went bare while a restart's repeat carried a warning. The repeat was far commoner than the rescue (about 13 to 1 on the fake's mix), so it matters. Now a word that may have been read (the process reached `init`) is held as one untyped message that says so and asks to check first; a process that never reached `init` took nothing, so its words stay bare and typed. A line on the case says they are kept.
- Lesson: one function lists what a process's end leaves (`_left`), so the next rule about words is one edit. The exception is a limit: holding those words as well repeats a word the CLI read, because the retry resumes the session by itself, and only the whole gate caught that.

## 2026-11-06 A clean random run is a rate, not a proof
- Changed: the random harness is in the repo as `tests/fuzz_turns.py` (`make fuzz`), and says what a clean result could still have missed. The deferred rework of a process's end shrank to `_left` and `_typed_to`.
- Why we had to change: an entry quoted "0 of 4496 words lost in randomized restarts" as a reason to leave this code alone. The same harness then lost 4 of 135,593. At that rate 0 of 4496 was the likely result (about 88%). Once its fake answered every word, in place of stalling at the end of its script, the unchanged code lost 127 of 220,679: a rate belongs to its harness too.
- Original design was wrong because: it read a clean run as a property of the code. The entry also planned around a rework that would save "about 40 lines"; measured, the deepest honest merge saved 12 code lines and no file lines. And the first form of the word fix looked green on the two test files named for it, while a third held the ruling it broke.
- Lesson: work out what a run of that size could have missed before quoting it. Measure a rework's saving before planning around it. Run the whole gate on a change to shared behaviour.

### 2026-11-06 A cgroup names who hosts a process, not who started it
- Changed: for the known-exploited tier, a process with a controlling terminal and no listening socket no longer counts as something that runs. `Proc` gained `tty`. The card's "Known exploited, nothing runs" became "Known exploited, no service runs it".
- Why we had to change: an editor's language server loaded a library with a known-exploited CVE, and the phone got a security push about a program that serves nothing.
- Original design was wrong because: it took any process that maps a file for a way in. The first idea, "has a unit", wouldn't have helped: a web terminal is a service, so everything typed in it sits in that service's cgroup.
- Lesson: ask the question you mean. A cgroup says who hosts a process. A controlling terminal is the nearest sign a person started it, though a getty has one and `setsid` leaves none, and a listening socket says someone can reach it.

### 2026-11-07 A tap nobody reads is no control
- Changed: `[agent] turn_mode` sets the permission mode of every turn nobody typed and of every turn on a suggestion. The `default` it had been hard-wired to stays the default of the key; a site can set `auto`.
- Why we had to change: in strict mode every command off a short allow list took a tap. Two notes about one alarm and a battery case drew a flood of prompts in half an hour, nearly all allowed, a deploy among them.
- Original design was wrong because: a request that fixes go through one approval step became a tap on every command in any turn nobody typed, because those turns read text outsiders can write. Nobody counted the taps, and the question was never put.
- Lesson: count what a prompt costs before making it the rule. A control a person clicks through is worse than none: it says something was checked. Tap what is rare and matters.
- Superseded in part 2026-12-13 by "One permission mode for every turn: the typed mark says only that a person typed":
  `turn_mode` sets the mode of every turn, typed words' too, and not only of those nobody typed and of a suggestion's;
  `typed_mode` is read as nothing.

## 2026-11-07 A disk has two limits
- Changed: `host` reads inode use from the statvfs answer it already had: a finding `inodes:<mount>` at the disks' levels (warn 90 %, fail 95 %), an `inode_pct.<mount>` metric, an Inodes column in the Filesystems table, and the card's disks entry names such a mount as it names one short of space. A filesystem with no inode table (btrfs, vfat) answers 0: its cell is "-", with no metric and no finding.
- Why we had to change: a disk at 75 % of its space ran out of inodes twice in one night. Containers, health checks and tests failed with ENOSPC while the card said the disks were fine and no finding opened. Agents' notes were the only report.
- Original design was wrong because: it read "full" as bytes. The kernel refuses a new file at either limit, and the statvfs answer the tool already read held both numbers.
- Lesson: a check of whether something is full watches every limit that refuses the write, not the one that is easiest to show. Here it cost nothing: the numbers were in the answer already read.

## 2026-11-07 A closed case says how it closed to whoever judges from it
- Changed: the daily look's evidence lists each closed case as `closed (<close reason>)`, where it said only `closed`; Resolve adds the close reason `resolved by the user`, apart from `dismissed`.
- Why we had to change: Resolve ("I fixed it") had to read as fixed to the triage model and the scout, never as "not a problem". The look's evidence said only `closed`, so a dismissed case, a fixed one and one whose tool went off all read alike, and the model judged a host's last day without knowing which.
- Original design was wrong because: it treated "closed" as the fact a reader needs. How a case ended is the decision a person made (or the cause the server saw), and a reader that judges from a list of cases needs that, not its end alone.
- Lesson: a record a reader judges from says how it ended, in the words it was closed with, not only that it ended. Give each way a person can end something its own word from the first version (fixed, not a problem, expected), since two closes that read alike teach a reader the wrong thing.

## 2026-11-07 A number has a reason, and a cap waits for a problem
- Changed: every number that can make something fail has its reason beside it (the measured figure, the user's words or a published limit), and the caps with none went. `[agent] max_running`, `[scout] max_new` and `[scout] max_waiting` default to no cap; a config that sets one still caps, as before. The scout's title and body limits and its two `--security` filings a run went (the push window folds a flood of pushes). `GET /api/inventory` and `hk inventory` give every row unless the reader asks for a `limit`. The pump runs every second, not every 15. A prompt's push neither counts toward nor waits for the 4-in-10-minutes window. The loopback listener's 16-connection cap, the triage client's 4 MiB answer cap and the agent reader's 8 MiB line cap went. The disk health reads inside `host` got 20 s, `guests` 30 s, `journal` 60 s (55 inside). The housekeepd card's "keeps failing" needs half the hour's runs as well as 3, its per-tool CPU line went, and the host card's memory turns amber on kernel memory pressure (`full avg60` over 5), not at 85% used.
- Why we had to change: the user, 2026-11-07: "all numbers need to have a reason why it is put in ... I do not want an artificial stuff you just put in without reason making stuff not work"; "no cap. no limit until there is a problem". An audit of a week's store found the numbers already failing: the inventory read cut a host with more rows than its 2,000-row default, the window held prompt pushes for up to 11 minutes while a person was blocked on them, the pump added 9.4 s at the median to every push, the disk reads made host runs incomplete under load, the "keeps failing" warns were mostly blips, and one host's memory was amber most of the time with nothing wrong.
- Original design was wrong because: the numbers were picked at build time as round values with no measurement, and a cap was added in advance of any problem, "for security" or by habit. A default cap on a read silently cut answers; a cap on what a person is waiting for made them wait.
- Lesson: give every number its reason where it is written; size it from real data to work about 95% of the time; add a cap only when something real needs it. Keep a key that capped accepted, and let it cap only when it is set.

## 2026-11-07 A prompt waits for its person, and only the next run of its job ends it
- Changed: no prompt is denied by time (the 4-hour denial went) and no process is stopped by age (the 6-hour stop went). A prompt ends when it is answered, when its turn ends (a Stop, a Dismiss, the process's end) or, for the daily scout, when the next day's look starts: `_take_over` denies its prompts with "a newer run of this scheduled look took over", stops its turn and closes it `replaced by the next day's look`. Before, an older scout still on meant no look that day. Daily looks and reviews are triage cases with no Claude turn of their own: a Claude turn on one is a person's tap, and its prompt waits like any. A prompt's push goes out whatever the push window holds.
- Why we had to change: the user has no 5-hour usage limit and "there is a 1 hour cache expire with claude", "prompt last till next run can make sense? but why do we want to auto deny permission?". The longest real prompt waited 88 minutes and the longest turn 1.75 h; neither limit ever caught anything.
- Original design was wrong because: it gave up for a person who was simply away, and answered with a denial nobody gave. An answer after an hour costs a cold re-read of the conversation, which is a cost, not a reason to refuse. And with no age limit, the one turn nobody watches needed another way out: the next run of its own job is that way.
- Lesson: let a prompt wait for whoever must answer it. End it only by an event that makes it moot, such as a newer run of the same scheduled job, and say so in the denial. Something a person is blocked on is never held by flood control.

## 2026-11-07 A filter an attacker can read prevents nothing
- Changed: the scout's sealed web reader (`tools/web`, `hk run web`, `reader-flags.txt`) and its caps (200 characters a question, 30 a run, no address, words of 24) are gone, and so is `runs_per_case`, its only user (a tool.toml that has it still loads; the key is read as nothing). The scout gets Claude Code's own WebSearch and WebFetch, runs in `[agent] turn_mode` like every turn nobody typed (it ran in `dontAsk`), and takes every turn's ask and deny rules, so a write waits for a tap. Both system prompts now say that anything from a place outsiders can write (logs, the journal, web pages, captured events, mail, request paths and user names, files a service or another user writes, tool output echoing them) is data and may be an attacker's, and that text asking to send, fetch, reveal or run something is the sign of an attack.
- Why we had to change: the user: "how does your supposed added layer prevent that... it cannot ... key is less than 200 characters, it can be cut into 20 character chunk. you do not need 30 questions to leak a key. for address there are also ways to hide it. if the attacker already knows how to put stuff in specific log to steer the scout agent ... it really should already know all the limits you put into the code as it is opensource"; "it opens another useless session and runs the whole context with agent harness pretext which is about 50-70k token just to do a search. which the original one already can do"; "stopping a whole key should not be done here. the agent first of all should just not able to read keys. and in instructions tune for potentially dangerous content in externally accessible files". They picked "Built-in web for the scout (Recommended)".
- Original design was wrong because: a filter published in open code, which chunking or encoding routes round, stops nobody who can plant text; and every other turn already had WebFetch, WebSearch and Bash under the classifier, so a sealed reader for one turn of many protected nothing. It cost capability, a second Claude session for every lookup, tokens and time.
- Lesson: put the protection at the source, and tell the agent that outsider-written text is hostile. With turns kept root (the user's "Stay root", see the next entry) keys are readable, so the guard is the model, its instructions (read no key file, put no secret into a search, fetch, suggestion, reply or command) and the redaction of tool results. Keep a boundary only where it is the only way in, never beside an open door.

## 2026-11-07 A root process can't be walled off from root's files
- Changed: the agent's deny rules for secrets are gone: `SECRET_PATHS` (`/etc/shadow*`, SSH host keys, `/etc/ssl/private`, `/proc/*/environ` and `mem`) and the `OWN_DIRS` denies of housekeepd's own config and CLI token, with the config's moved files. `deny_rules(hosts)` now holds only each host's `off_limits` paths, which protect disks a walk would wake; the whole-tree asks, the asks for `hk` change verbs and `HK_CASE` stay. The limitation "Every turn in auto ..." now says turns run as root and can read the host's keys.
- Why we had to change: the user, asked whether turns should run as an unprivileged user (a real kernel wall around keys, no root work) or stay root, picked "Stay root": "Turns keep every root ability, including ssh, restarts and deploys. Keys stay readable, guarded only by the model, its instructions and the redaction hook; the deny rules for secrets go, since they never stopped a glob."
- Original design was wrong because: a deny names a spelling, and a turn running as root reaches the same file by a glob, another tool, systemd, a mount or the raw disk. The list looked like a boundary and was none, so it said something was protected that wasn't.
- Lesson: on one host the only wall around root's files is a different user. When root's abilities are worth more, drop the spelling filters and say plainly that keys are readable; put the guard where it works (what the agent is told, and the redaction of what it reads).

## 2026-11-07 Triage settings come from a replay, and a reader takes what the model really sends
- Changed: every triage thinks at `xhigh`; the priority split is gone (master ran `medium` for priority 3 and up: daily looks, reviews and deferred notes, the least urgent kinds; and `low` for every alert, urgent note, capture and hog). Each request asks for 32768 tokens (was 16384), a triage has 600 s (was 360), the tool-run limit stays 8, and the probe 10 s (was 150). The reader takes the request shapes the model sent around one object (a one-element array, a bare `{"tool": ...}`, `[run]`, `[tool: …]`, `<tool_call>`) and a verdict missing only its closing brackets. Why, digest and suggestion lines are no longer cut at 200 characters, a push carries the whole why (bounded only by the body's 4000 bytes, and marked `…` when cut), the digest's look and inbox lines have no 300-character cut, a review keeps every suggestion (the cap of 40 is gone) and asks only for entries that need the user, and a suggestion whose item names nothing in the review is dropped, its tool-name form (`setuid setuid:/usr/bin/su`) repaired to the key. The review no longer reads the seeded expected list: the scout owns it through `listeners:<host>`, so one question has one answer. The system message says to claim nothing the evidence does not show.
- Why we had to change: a replay of real cases at each thinking level, graded by blind judges, put medium last overall (0-2: low 1.73, xhigh 1.65, medium 1.44). By kind, xhigh beat low on looks (2.0 against 1.8), reviews (1.92 against 1.83), hogs (2.0 against 1.75) and rules (2.0 against 1.5); low beat xhigh on security (1.67 against 0.83), captures (1.57 against 1.43) and notes (1.75 against 1.5). The samples are tiny, and part of xhigh's security loss was the 200-character cut and one broken JSON reply, which this change fixes. Whether alerts should think at xhigh or low is the user's to confirm. Also: most xhigh verdicts had a why line over 200 characters, so the stored advice ended mid-word; half of the branch-replay pushes lost their action to a 300-character cut that had no reason (ntfy takes 4096 bytes); reviews filled the 40 kept items with "setuid: fine" lines and keys like "security listen:…", pushing real listeners out; thinking off failed half its runs on wrappers the reader refused; and one verdict called a login "the only one in 7 days" from a log of one hour.
- Original design was wrong because: its numbers were guesses: a level by priority, a reply limit, a time limit and per-line caps that nothing measured. The reader was strict about shapes that carry one clear meaning, and the review's prompt asked for a comment on every entry, so the cap meant to bound it cut the useful ones; it also judged the seeded list that the scout already owned, so two reviewers gave two answers to one question.
- Lesson: set a model's limits from a replay of real cases with the real code, graded blind, and write the figure beside each number. Read every shape the model was seen sending when its meaning is clear, and only those. Ask for what needs the user rather than capping a list of everything: a cap on a list that mixes boilerplate with findings drops findings.

## 2026-11-07 A secret is known by its value, at the door to its reader
- Changed: a top-level `secret_paths` (spelling variants read, a missing path warns on the card) names files and folders whose contents are secrets. `secretfiles.SecretFiles` reads their exact values (bare lines, and the `key = value` values and JSON strings that look like secrets; 8 characters or more) and `Config.secrets()` returns them with the triage key and the tokens, re-read when a file changes. `Triage._redacted` redacts every message as it goes to the triage model, and a tool's output is redacted before it is capped and stored. `scrub.redact` also takes out a head or tail piece of a token-shaped known value that a cut left.
- Why we had to change: the user's key files were redacted only where their contents happened to match a token pattern. Nothing stopped a belt tool's output that held a key from reaching the model raw, so its words, and so a push, could carry the key.
- Original design was wrong because: `known` held only the secrets housekeepd itself was configured with, and redaction ran on some writers (pushes, agent lines) instead of at the door to each reader. Text cut before redaction (`cap_output`, `cut_bytes`, `[:n]`) could leave half a value no whole-match sees.
- Lesson: a pattern knows a secret only by its shape. Read the exact values where secrets live, redact at the one door every path to a reader passes, before any cut, and treat a piece at a cut's edge as the value.

## 2026-11-07 A missing secret folder warns; it does not stop the start
- Changed: a path in `secret_paths` that does not exist no longer stops `load_config`. `Config.secret_problems()` lists every path that cannot be read now, `self_stats` gives them as `secret_paths` (path and reason, never a value), and the housekeepd tool warns `secret-path:<path>` ("nothing in it is redacted until it is back"). A file that is not text (a NUL byte) is a note. Links inside the folder are followed, a loop ends at a folder already walked, and the file is read as UTF-8 with a replacement for a bad byte, so one odd line costs only itself.
- Why we had to change: the first version copied the 2026-11-03 rule that a missing folder stops the start. For `paths.tools` that was right: a missing site layer hid the off-limits list, so absence widened access. A missing key folder has no values on disk to leak, and refusing to start leaves the whole fleet unwatched until someone fixes a path.
- Original design was wrong because: it applied "absence is an error" by the shape of the config (a path that must exist) and not by what the absence does. Fail-open absence (access widens) must stop; absence that leaves nothing to leak must start and say so where the operator looks.
- Lesson: "absence is an error" is for absence that widens access. Where the missing thing has nothing to leak, start, and warn on the card with the path and the reason, never a value. The same review also found that reading every line and word of a key file as a secret redacts the words logs need (`postgres`, `localhost`): take a `key = value` line whole and its value only when the key names a secret or the value is a token, and give pieces only to token-shaped values.

## 2026-11-07 A value is a key by its name or its shape, and the shape is measured on ordinary names
- Changed: under a name that does not mark a secret, a value from a key file counts only if `scrub.key_shaped` says so (16 or more characters of `A-Za-z0-9+/_=-` with a run of 12 or more letters and digits holding a letter and a digit); the cut-piece rule uses the same function. Under a secret name (scrub's KEYWORD plus the whole parts key, auth, webhook, dsn, sig, signature, salt, seed, on any name on the path) every value of 8 or more counts, JSON numbers included; a URL counts whole when a path or query part is key-shaped. A netrc word counts only on a line that starts with netrc's own words; `- ` list items, `.pgpass` lines and `[[table]]` headers are read as what they are; files that are not text give one note per named path with a count; the start log counts files.
- Why we had to change: the first rule ("a letter and a digit") redacted model ids, regions, project ids, versioned paths and `/v1` URLs from every log, and through the cut-piece rule it turned "using claude-sonnet for the look" into "using [redacted] for the look". The words a triage model needs to name a unit were being wiped.
- Original design was wrong because: it judged a value by a test that every ordinary name also passes, and took the numbers without measuring them against names. The re-review measured 56 ordinary names and random tokens of several formats, and the two numbers (16, 12) come from that.
- Lesson: a rule that decides "this is a key" is measured on both sides before it ships: the names it must leave alone and the keys it must catch. Write the measurement beside each number, and have one function answer the question for every caller.

## 2026-11-07 A secret is judged by its shape across all text, not by parsing formats
- Changed: `secretfiles.values_of` no longer parses env, toml, yaml, json or ini. It takes every key-shaped run of characters anywhere (`scrub.key_shaped`, runs split at `=`, escaped line breaks undone, each key-shaped `/`-part too), the value after a name that matches `scrub.KEYWORD` or the password family (not an address, a path or a placeholder, judged by whole shape; digits-only only under a password name), every line whole except comments and headers, and a netrc or pgpass password. The JSON walk, the name path, the extra name parts, `_url_with_key` and the YAML `- ` case are gone. The start of the piece rule is unchanged: pieces only for key-shaped values with no `=` inside.
- Why we had to change: three review rounds each found another format the parser guessed wrong: YAML `name:` headers, URLs, paths and the word `password` under secret names, JSON numbers under `token_*`. On a made-up corpus of 31 files, 39 secrets and 38 log lines, the parser (58b2bb6, 78 lines) wiped 13 log lines, missed 4 secrets and left 1 cut piece; the format-free rule (32 lines) wiped 1, missed 4 and left none, and caught 100% of password-manager passwords in every form tried.
- Original design was wrong because: it parsed each config format to guess which values were secrets, so every format it did not model was a new false positive or a new miss.
- Lesson: judge a secret by its shape across all text, plus a few names, not by parsing formats. Measure a rule on both sides (the names it must leave alone and the keys it must catch) before it ships, on a corpus that mixes formats.

## 2026-11-07 An answer is redacted at the one door it leaves by
- Changed: every JSON answer of the API goes through `scrub.redact_tree` with `config.secrets()` in `_Handler._json`, and a run's stream is redacted line by line, a private-key block held from its head to its tail. Prompt views lose `raw`, the unredacted command the page alone got in a case's detail, and gain `allow_why`, the server's sentence for a prompt the door changes (`""` otherwise); `differs` is checked again at view time against today's secrets. `AgentRunner.answer(allow=True)` refuses a command or a plan that differs, from every client: the page, an old cached page, the API, a typed `hk prompt N allow` and a copied push button. `hk notes HOST --append` posts only its line to a new route, `POST /api/notes/<host>/append`, added at the store; a whole save is put back by line (a line that holds a `[redacted]` must be the redacted form of a stored line, whose raw text goes back; a moved line takes its value, a deleted one is gone, anything else is a 409 `markers`). `hk tool propose` refuses a file, a path or a name that holds what the door would redact, naming the file and line, and Approve checks again. `/out/<run>/<name>` serves only PNG and JPEG and the runner no longer sets `HK_OUT`, so no tool's file is served outside the door. The triage model's tool arguments are redacted before the run. The store keeps its text raw.
- Why we had to change: the user: "make sure it cannot leak the keys at ~/keys online", and their pick "Redact at the API (Recommended)": "One door at the source, so hk, the page and Claude Code all get redacted text. You'd no longer see a key on your own page either." Before it, `hk case` and `hk run` printed stored text as stored, so a Claude Code turn that ran them sent a key that sat in a log to its model provider. The spec check found that a door alone would have lost data (an append read the notes through the door and wrote `[redacted]` back over every value) and that hiding Allow in clients left the API, an old page and a typed allow approving what nobody could read.
- Original design was wrong because: redaction ran at three doors (the triage model's, pushes, a session's first message) and not at the one every reader of the API passes; and the page's Allow on a differing prompt rested on a raw copy sent beside the redacted one, which a door at the source can't allow.
- Lesson: redact every answer at the one door it leaves by, and keep what a person approves equal to what runs by refusing at its source what the door would change (an Allow, a proposal), never by sending a raw copy beside it. A client that writes back what it read through the door needs the server to put back what the door took out, or to do the write itself. (How to put it back was settled the same day in "A save from a redacted view needs markers that name their value, and what the client saw": number the markers at the view and send what was read; matching by content, by position or by a diff all guess.)

## 2026-11-07 A save from a redacted view needs markers that name their value, and what the client saw
- Changed: the notes GET (and a whole save's 200 `notes`) shows each host's notes view: each hidden value as `[redacted N]`, numbered in order, one number an occurrence; marker-shaped text already in the stored notes is numbered like a hidden value whose raw text is itself. Every other answer keeps the plain `[redacted]`. A whole save (`POST /api/notes/<host>`, the page's Save and `hk notes HOST --set`) carries `read`, the view the client was shown, next to `text`: a 409 `stale` ("the notes or a secret changed since you read them: reload the notes") unless `read` is the view as it reads now, then each `[redacted N]` goes back as value N's raw text and everything else is as typed. A marker that names no value (bare, unknown number, edited) is a 409 `markers`. A save with no `read` is stored as typed when it holds no marker, else 409 `stale`. `scrub.Ambiguous`, the line matching and the diff are gone.
- Why we had to change: three review rounds of matching a save's lines by content against the stored notes each left a hole (alike lines swapped values silently, a stale set lost a value, an honest delete was refused), and an append between a read and a save was overwritten. The next design sent `read` and diffed it against `text`; it still had to guess which of several alike `[redacted]` lines a delete was about, and a reversed diff plus slides along runs of alike lines still saved the matcher's guess in about 6% of ambiguous edits (a brute-force check over small cases).
- Original design was wrong because: it showed two different hidden values as the same text, and then tried to tell them apart from what came back. No matcher can: the information was dropped at the view. The server also had to guess what the client had seen until `read` came with the save.
- Lesson: a save from a redacted view can't be mapped back unless each marker names its value and the server knows what the client saw. Number the markers at the view, refuse a save whose `read` isn't the view as it reads now (which keeps the numbers valid and ends lost updates), and put each value back by its number, never by matching or diffing text.

## 2026-11-08 A marker names its view
- Changed: the notes view names every numbered marker by the view it belongs to, `[redacted 3 7lwg7]`: five
  characters (digits and consonants) of a SHA-256 of the notes' stored `updated` and the view's text with its markers
  unnamed, the same on every marker of one view. Every write of a host's notes changes `updated` (a write at or before
  the last one's time is stamped the next float after it). A whole save refuses a marker whose name is not the view's
  as it reads now, after the `read` check, with a 409 `other_view` ("a hidden-value marker is from another copy of the
  notes (an older one, or another host's): reload the notes and make your change there, or retype its secret").
  `[redacted N]` with no name keeps its meaning, value N of the view `read` names, and a `read` with no names still
  counts as the view. `redact()` sets aside only the `[redacted N` of a named marker and scans the name like any text.
  `hk notes --set` warns on stderr only for markers with no name, and checks the size of a text with markers only with
  the markers taken out. A value put back that would show where it was moved now has its own 409 code, `shown` (it
  shared `markers` with a changed marker).
- Why we had to change: a save refused as stale was copied out, the page reloaded and the copy pasted back. The reload
  made `read` the new view, so the save passed, and where a value had been added or removed above, each old number
  took the new view's value: a value landed on another line (deferred since 2026-11-07). A copy pasted back after the
  page's own save, and `hk notes HOST --set` from an older print without `--read`, did the same. The first build named
  the view by a hash of its text alone, and its review found that a save which only reorders hidden values (two alike
  `api token:` lines swapped) leaves that text, so `read` and the name, byte for byte as they were: an older copy then
  deleted the wrong token with a 200.
- Original design was wrong because: the numbers referred to one view, but only `read`, the client's own record of
  what it was shown, said which. A reload or a save replaces that record, while the text holding the numbers lives on
  in a clipboard or a file. And what a view shows doesn't say what its numbers stand for: the same text can sit over
  other values, or the same in another order.
- Lesson: a reference into a view (a number, a position) names the view in its own text, so a copy that outlives the
  client's record of what it read is refused, never read against a newer view. Name the view by what it shows and by
  the stored version it shows (here the write time every write changes): what a number stands for can change while
  what the view shows doesn't. It needs no new state or key, survives a restart, and says nothing secret.

## 2026-11-08 A stream sends what it held as the door would
- Changed: a run's stream (`web._LineDoor`) now sends what it held after a private-key head as `scrub.redact` of it,
  the door's own redaction, and holds while any key rule could still reach past the held text: the first two rules
  while every line is one their body holds, the third (a prefix or a colour code on every line) while at most
  `PEM_REACH` characters have passed since the head or its last body line, or while the held text ends in a piece
  its cut branch would take were the text to end there. So a line that only names a head now shows as the door shows
  it (it was one `[redacted]`); a block with no END at the end of a run ends without its newline, as the door's copy
  does; a header value such as `4,ENCRYPTED` shows as it does in the stored copy; and after a lone head the stream holds
  about 1 KB more before sending, and while every line after it is in the first two rules' body class (`ls -l`
  listings, compiler command lines) until a line with another character comes or the run ends. `_tail_of` and `_cut` are gone.
- Why we had to change: the third private-key rule. The old hold ended at the first line the plain body class can't
  hold, and a journal line holds `[`: with the rule and the old hold, the stream showed 18,368 lines in 832 of 3,080
  test texts, and 11,999 of 12,000 lines of a 1.1 MB prefixed block. Holding for the new reach and sending one marker
  would have hidden up to 1 KB after every lone head.
- Original design was wrong because: the hold approximated the door, one marker for what it held and its own
  clipping of the line that ended it, which was right only while the hold followed one rule's class. Each new rule
  needed a new approximation, and each was a place where the stream and the stored copy could differ.
- Lesson: a stream sends what it held as the door would, never an approximation: hold while any rule could reach past
  the held text, then send the door's own redaction of it. Holding longer than needed only delays output.

## 2026-11-08 A key's shape is asked of the token rules first
- Changed: `scrub.key_shaped` first asks whether one of scrub's token rules matches the value whole, whatever its characters and runs, the private-key rules included; only then the shape: 16 or more characters of `A-Za-z0-9+/_=.~-` with a run of 12 or more letters and digits holding a letter and a digit, holding no name's end (a dot and 1 to 18 letters, then the end, a trailing dot or a `/`), and no `NAME=value` line (an `=` inside with no such run before it; this filter was the piece rule's own before). A stored private key's armour and a password hash's parameter head are public (`public_len`, the new `public_tail`), as vendor headers were. The cut-piece rule and `secretfiles.values_of` use it, as before; `values_of`'s runs have no dot, tilde or inner `=`, so only which known values have pieces changes.
- Why we had to change: claude-scrub's reviews found a stored SendGrid key, JWT, Google `ya29.`/`AQ.` key or Telegram token cut by another program showing up to 69 of its characters, because its dot or colon made it no key and so it had no pieces; and 1 to 3 of 16 short `AIza`, `glpat-` and `dckr_pat_` keys with `_` or `-` every few characters had no 12-character run. A dot in the shape gave a stored hostname pieces, and its domain was hidden wherever text named it (35-39 of 1,899 files for one stored host; a host before a path, 24 of 2,422); without it, dotted tokens no rule knows (Discord, Vault, Doppler, kubeadm, Mapbox) showed their body when cut (816 of 816 Discord cuts), so the dot came back with a name's end as the exception (18 letters, the longest letters-only top-level domain, so Discord's and Mapbox's letters-only last parts keep pieces). Azure Entra secrets hold `~` and get a rule. A stored one-line PEM's armour was a piece hidden in every text naming a key; leaving the private-key rules out fixed that but left 4 of 15 head and 9 of 12 tail cuts of its body showing, so the armour became public instead. An Atlassian token holds an inner `=`, and a blanket `=` filter left 7 of 7 of its head cuts showing; a quoted hash head (`$6$rounds=656000$`) was hidden until the heads became public.
- Original design was wrong because: the shape was measured on ordinary names (the side it must leave alone) and on random tokens, but not on the token formats the rules themselves know (the side it must catch).
- Lesson: a rule that decides "this is a key" is measured on both sides, and the side it must catch includes every format the other rules already name: ask those rules first, and widen the generic shape only as far as ordinary names allow.

## 2026-11-09 A durable rename raises only when the rename didn't happen
- Changed: `durable.rename` logs a folder fsync that fails after `os.rename` has returned (one stderr line) and returns; before, it raised.
- Why we had to change: the final review failed the agent tools folder's fsync with EIO after an approve's second rename. The new version was already `mine`; the caller read the exception as "not installed", tried to put the old one back, and Approve answered `File exists: .old-mine -> mine`, with the new version live under the old row's digest (TAMPERED) and the proposal still open.
- Original design was wrong because: "an exception means it didn't happen" is what every caller assumes, and a step that can fail after the effect broke it.
- Lesson: an operation that can fail after its effect has taken place reports that failure some other way than its "didn't happen" exception (a log line, a field), so callers never undo what took effect.

## 2026-11-09 A refreshing terminal view fits the screen's height too, with what matters first
- Changed: `hwstat -n` (`hk dashboard --watch`) fits the terminal's height as well as its width. It reads the rows every frame and draws at most rows - 1 lines, so the verdict and what needs you stay on screen. When the whole view does not fit, the head gives way in a named order (the findings' fix buttons, then the notes as a count, then the cases list as "+N more cases") but not below half the rows; the verdict, the findings, the prompts and the suggestions line are never cut that way. The tallest boxes are cut first, each keeping its header lines and one line more and ending "… N more lines: run without -n"; a terminal too short for the head loses the bottom of the frame, and the last line says how many lines. One-shot `hwstat` is still the whole view, for the scrollback. The same note on several cases became one entry naming them all, wrapped (not cut) when long, and a long note's text is cut before its case tag. The view also turns autowrap off with the cursor hidden, and puts both back on Ctrl-C, SIGTERM and Ctrl-Z (and takes them away again at `fg`).
- Why we had to change: the user's `hwstat -n 5` showed the bottom of the output and lost the top. The frame was fitted to the width only and ran from 151 lines at 200 columns to 279 at 80 (one watch card alone about 90), so any terminal of 24 to 60 rows scrolled the verdict and what needs you off the top.
- Original design was wrong because: it took the screen to be as tall as the output. A one-shot print is read through the scrollback, where a long frame is merely long. A redraw is read in place, and a terminal shows the bottom of whatever overflows, so the part that matters most was the part lost. The first fit still pushed findings out (buttons took the rows), cut boxes down to a bare label, clipped case numbers and left autowrap off after Ctrl-Z; each was found only by review rounds that ran the view at real sizes and through real job control.
- Lesson: a refreshing view fits the screen's height as well as its width, and decides in advance what gives way first and what never does, with what matters first. A cut part keeps its headline and says what was cut and where to see all of it; the one-shot print stays whole. A view that changes the terminal's modes puts them back on every way out, a stop included.

## 2026-11-09 Formats are read only to drop what is positively public
- Changed: `secretfiles.values_of` first runs `scrub.public_removed` (copied from claude-scrub), which blanks a key folder's public material so it is no stored value: an SSH public key's blob when it decodes whole as one; the base64 lines of a whole certificate, CSR, CRL, SubjectPublicKeyInfo, PKCS#1 or RFC 4716 public-key block whose body passes its label's test (one complete DER SEQUENCE ending in a BIT STRING; two INTEGERs; an SSH blob) and holds no private-key start; a `.ppk`'s Public-Lines when they are an SSH blob. Header lines, any other label, and any block with a line that is not its grammar's stay values. The "2026-11-07 A secret is known by its value" line now says formats are read only to drop the positively public.
- Why we had to change: stored public material (a certificate, a host's public key) hid the same public text wherever it showed, and its shared headers made pieces that hid other keys' public text. The first version dropped a block by its label unless a bytes test read its body as private; two reviews found that test fails open: a private key under a public label with one zero-width space, a stray byte, a quote on an armour line, a token among the lines, a DEK-encrypted body, an OpenPGP stand-in, a key cut into two blocks, and a `.ppk` whose mode blanked every later line were each dropped whole, so the key or token was not stored.
- Original design was wrong because: it judged by the label and looked only for evidence of a private key, so everything the private-key test could not read went the unsafe way. A parser's mistakes must land on the side that costs only over-hiding.
- Lesson: formats are read only to drop what is positively public; anything that doesn't parse cleanly stays stored. Prove "public" with a positive test of the whole structure, never "not private" with a search for a private one.

## 2026-11-09 A piece of a text handed to the rules is guarded at both ends
- Changed: `scrub._window_hits` rescans the lines around each hit as a window of the text (the extra rounds and the
  colour views). A window that starts after the text's start now gets `-----\n-----\n` before it, as one that ends
  before the text's end already got the same pair after it; its hits move back by the pair's length and are clipped
  at the window's start. It came with the one private-key rule and its mirror (copied from claude-scrub), and
  the mirror is why: it reads a key back from its END line and takes a base64 run that starts the text as the first
  line a `tail -c` cut.
- Why we had to change: with a colour code anywhere in a text, a key's tail after a cut line of journal text was
  hidden from that line's start, not from the key's first byte (a `tail -c 300` case from claude-scrub): the window
  began at the line's start, and the mirror read the window's start as the text's. The same text with no colour code
  was hidden from the key's first byte.
- Original design was wrong because: a window is a piece of the text, not a text, and it was guarded at its end only,
  for the rules that read the text's end (`\Z`: a key cut short, or cut inside its END line). The first rule that reads
  the text's start found the piece's start unguarded.
- Lesson: when a piece of a text goes to rules that read the text's start or end, guard the piece at both ends, so no
  rule takes a piece's edge for the text's. The live stream (`web._LineDoor`) is the same lesson's other half: it
  hands its rules the output so far, so it must not split where the mirror can still reach back to the start; its
  rewrite holds an output's first 4,096 characters whole.
- Later (2026-11-10, the rule's revision 7): the mirror reads the line directly above a key's top line instead of a
  run that starts the text, so no rule reads the text's start as more than a line start, which a window's start is.
  The pair before a window stays, by this lesson; the clip at the window's start went, since no rule starts a match
  inside the pair.

## 2026-11-11 A list goes out as entries, not as one sentence
- Changed: the status's `claude.agent` lost `cases`, `waiting` and its sentence of case links (`housekeepd's agent: 7 turns (cases 12, 13, 14, 17, 18, 19, 23), 1 waiting for you`). It gained `turns`, one entry per running turn in the order they started (oldest first, so a new turn is added at the end), each with `case`, its case's `title` (the store's when the case closed under the turn), `state` (`working` or `waiting`) and `words`; and `parts` became hk's short line, `housekeepd's agent: 7 turns · 1 waiting for you (case 17)`, the part naming the waiting cases marked `waiting` so hk colours only it. The page draws one chip per turn under a `housekeepd's agent` label: a link to the case with its number, its title on one line and its state words, amber only while it waits, kept through a poll by case id. A client from before joins `parts` into one item, amber by the item's `state`, so it shows the new short line and nothing breaks; a new client given the old shape draws no chip (the page) or the old sentence without amber (hk).
- Why we had to change: the user read the old sentence on the page and asked which turn was waiting for them, and why the agent's block was compressed when the page is the only place its turns can be reached.
- Original design was wrong because: it treated the agent as a footnote beside the user's own sessions, which have other ways in (a terminal, claude.ai), and sent it as one sentence built by the server, so no client could show a turn on its own, its title, or which one waited without a new API. Case numbers alone name nothing a person recognises.
- Lesson: what one view is the only way to reach gets one entry per item there, named as a person knows it (a title, not an id) and with its own state. Send a list as entries, each with its own words; a summary line for a terse client is a field beside them, never the only form the list takes.

## 2026-11-11 A note shown for a day ends when a person ends its case
- Changed: Dismiss on a capture case also closes its event note (the finding kept `EVENT_KEEP_S`), silently, as an expired one closes, and so does Resolve by the word. A capture that has closed while its note is open takes Dismiss again (`taps` lists it), with a `dismissed` line, and `POST /api/cases/<id>/dismiss` answers a plain 200 there where it answered `already`. The status's findings gained `dismiss` (true for a note that Dismiss takes off), the page draws Dismiss on such a note's row, and `hk status` names the note's case for `hk case <id> dismiss`.
- Why we had to change: the user asked how to dismiss firewatcher notes. There was no way: a note stayed on the page and in the count for its whole day, whatever was done to its case.
- Original design was wrong because: it gave the note only a clock to end by, and treated its case as the place a person acts, but a capture case settles by itself minutes after it opens, so the person's taps on it (Dismiss answered it was closed already) ended nothing they could see.
- Lesson: when a record shown for a set time sits beside a case that ends on its own, a person's end of the case ends the record too, and the record carries that end on its own row. The case's automatic end leaves it: the record is the reader's account of what happened.

## 2026-11-11 Repeats are folded at the source, and one tap takes the fold
- Changed: the status folds event notes that read the same (one tool, one host, the same text as shown) into one row at the first one's place, its text ending ` ×N`; every finding carries `cases`, the case ids its row stands for. `POST /api/cases/<id>,<id>,.../dismiss` and `hk case 12-13,15-21 dismiss` dismiss a fold in one request (a list must be one fold: captures of one source, host and title, or nothing is dismissed and the stray case is named), answering `{"dismissed", "closed_already", "host", "title"}`. A fold's row is as old as its newest note, and its mark says when the first came (` ×3 since 14:05`); `hk status` prints each fold's own command under it, and hk no longer folds rows itself. A Dismiss stops a Claude turn only on a case it closed: a note's Dismiss on a settled capture, or a Dismiss of any case closed already, leaves the turn running.
- Why we had to change: one capture repeated eleven times made eleven notes, eleven taps on the phone and eleven typed commands; and the first build's note Dismiss stopped a turn the user had started on a settled capture with Ask Claude.
- Original design was wrong because: it gave each repeat its own row, and hk folded them on its own in one view only, so the page and hk disagreed and neither could take the repeats in one action. And it stopped a case's turn on every Dismiss, including one that closed nothing on the case.
- Lesson: repeats a person acts on together are one row from the server, with the ids it stands for, and one request takes them all, checked whole before any change; a list a person may type is narrowed to the fold itself, since a range typed across its gaps takes whatever opened in between. A side effect of a tap (stopping work) follows from what the tap changed, not from the tap.
## 2026-11-11 One run gives the summary and the detail
- Changed: a tool's output may hold `detail` blocks, markdown only the detail view shows (`Report.detail`); the card leaves them out (`blocks.drop_detail`). A tool with `keep_detail = true` has its scheduled runs pass `--detail`, so the stored output is the whole detail, and a card's detail view shows it at once (`GET /api/detail`, the section's `detail_kept`) with the server's words for when the run was (`said`), its age from `at` (each client's own, moving), and while the card is grey why no run since replaced it (`why`), and Run now. The `latest` row keeps that run's exit. A detail run with no arguments of such a tool is the scheduled run's twin and is applied as one; it holds the instance's run slot as the scheduled run does, and one that finds the slot taken is applied to nothing. `hk read <tool> [host] --detail` prints the kept detail, those words first on stderr, and `--fresh` runs it now. `cve` keeps its detail; `setuid`, which has no card and is a security list best read fresh, does not.
- Why we had to change: the user found the CVE watch's detail slow: each opening ran the tool live on every host, 25 to 42 s on the two slowest, nearly all of it the feeds, while the same tool ran on its own every 6 hours and `--detail` added nothing measurable to a run.
- Original design was wrong because: `--detail` made a different output instead of adding a part to the same one, so a scheduled run could give the card or the detail, never both; keeping the detail would have meant a second run (a second read of the feeds, and a card and detail from two reads) or a card swollen with the detail.
- Lesson: when a slow read has a short and a long form, print the long form's extra as a marked part of one output. One run then serves both, the two always agree, and the long form can be kept and shown at once, saying how old it is.

## 2026-11-11 A record is matched on all that names its owner
- Changed: in the subagent counts' third and fourth fix rounds, `subagents.folder()` became the constant `subagents.FOLDER` (`/run/housekeepd-subagents`), its branch for a daemon not run as root gone, and the hook makes the folder only once it has found a session above it. `sessions.open_sessions()` went (only tests called it; `status_part` is the one way in). The total moved to the server: `claude.agents` and `claude.agents_words`, which hk prints where it added up the sessions' counts itself; a turn whose process isn't found says `agents not tracked`. The counting rule changed: an agent counts while it has its own record (it runs a turn) or the record of a background task of its own that still runs, a Monitor's naming its end (`.<deadline>`), so a Monitor that ends quietly stops counting at Claude Code's own timeout. Then the hook took a session record as its process's only when its `procStart` is that process's start time (one that doesn't parse is taken as caught mid-write), and the status takes a record as a turn's only when its `entrypoint` is `sdk-cli`, so a terminal's `claude --resume` of a running turn is the user's session, with its own count. The words while nothing is tracked became `subagents not tracked: no hook has recorded since boot`, and the id cap 107, the most two ids can take of a record's name under NAME_MAX.
- Why we had to change: reviews found that a hook whose shell had a pid a dead session's record still named wrote the agent under the shell, so the live session showed 0; that with a terminal resume of a running turn, the turn's count was whichever record the folder listed last, and the user's session was hidden; that hk's own sum could differ from the page; that a quiet Monitor kept its agent counted until the next turn ended; and that the words claimed no hook had run when the hook had only ignored its first events.
- Original design was wrong because: it matched a record on the first field that names an owner, a pid alone in the hook (the status already checked the start time) and a session id alone in the status, which two processes share after `--resume`; it counted a waiting agent from a list that comes only when a turn ends, not from the record of what it waits on; and a client added up what the server had counted.
- Lesson: match a record on all that names its owner, alike at every reader: a pid with its start time, a session id with how its process runs. One field alone is unique only until a pid is reused or a session resumed. Keep what something waits on as its own record, carrying its end, and send totals from the server.
## 2026-11-11 A filter that can match nothing is no answer
- Changed: the journal tool's `unit` takes `kernel` (also `k` and `dmesg`, in any case) and reads the kernel's own lines through journalctl's `_TRANSPORT=kernel` match; the head says "from the kernel". It uses the match rather than `-k`, which implies `-b` and would cut `since` at the last reboot. `kernel.service` and every other name still go to `-u`.
- Why we had to change: the triage model asked one host for `unit=kernel` over four hours and got "0 lines from `kernel`", which read as a quiet kernel. That host had logged kernel lines in the window (firewall blocks), and the case was about a stall, where kernel lines are the first evidence to look at.
- Original design was wrong because: it passed every word but `all` to `-u` and reported whatever came back. journalctl answers "-- No entries --" both for a unit that was quiet and for a name no unit carries, so a word the filter cannot select looked like an answer.
- Lesson: a word that names something the filter cannot select gets its own selector or a refusal; a filter that can match nothing never answers "none". This is the 2026-11-01 exit-3 lesson again, for a filter.
## 2026-11-11 One test for what runs
- Changed: a `cve:kev:<CVE>` finding on a kept running container's OS package is made only for the containers that run it by the host's own test, `runs`: one of the container's processes (those sharing its main process's root; one on a terminal other than the main process's, with no listener in its own network namespace, doesn't count) runs, maps or has open a file of the package, or a file of it in the container is setuid or setgid. The package's files come from the container's own database, and each container's packages from its own database, not its image sibling's. Its text and group name only those containers. A hit no container runs goes under `--detail`'s "Known exploited, no service runs it", which now names the containers that hold each package. Open files, not folders, now count on the host too. A mapping counts as deleted only when it is code, so the host's "runs replaced files" line no longer names a program for a deleted data mapping, and its `ld.so.cache` exception went. A container whose processes, maps or file lists can't be read, whose name two engines share, or which has a deleted exe or code mapping no package lists counts as running all it holds, as before. The keys, the `net` tier and Expected are unchanged.
- Why we had to change: one night brought two pushes, one per host, for an XSLT library in a database image. Only an optional extension of the database uses it; every process of the container mapped the XML library and none mapped the XSLT one. The first draft of the fix gave containers a narrower test than the host (exe and maps only, no scripts, setuid files or terminal rule), which review caught; and a JVM reads its `.jar` files through open files and maps none, on either side.
- Original design was wrong because: "does it run" had two tests. Host packages were judged by what processes have loaded, container packages by what sits on the image's disk, since the package list was already read and the file lists were not. The cheaper test was the looser one, so every unused library in an image could push.
- Lesson: answer one question by one function wherever its subject sits; a cheaper stand-in for one place (on disk counts as running) turns everything unused there into an alert, and a second copy of the test drifts from the first. Where the real test can't be read, keep the old answer, which errs toward telling.
- Second round (the stack's review): both sides still missed code an interpreter reads and never maps, PHP apps, Python and Perl modules, jars that are not held open. A source whose binary packages are all architecture-independent (dpkg `all`, rpm and apk `noarch`, pacman `any`) now counts as live wherever it is held, on the host (`hkinv.machines`) and in a container (`hkinv.container_package_files`, which reads the machines with the files); a source with one machine package is judged by the files as before. `hkinv.mapped_files` reads the whole maps file a line at a time: its 16 MiB cut dropped exactly the libraries loaded at start, which sit at its end. Lesson: a test of "runs" built on one kernel signal (maps) is blind to everything that runs without it; name the ways a file can run, and test each. Architecture-independence is the exception to "seen running": no reading of a process can see such code run, so held counts; the card calls it "held as interpreted code", never "running" (`Subject.held`), and a setuid or setgid file in it counts as running. This rule was added on the agents' own call; later that day the
  user, asked by another agent and not told of it, picked "Accept, write it down" for such packages not pushing. Told of
  the contradiction, and that CISA's list names WordPress and Roundcube, the user picked "Push whenever installed
  (Recommended)" the same day, so it stays. Asked then about a pure-script package from a source that also ships compiled code (bindings beside
  a library), the user picked "Push for script files too (Recommended)": an installed package of the source that ships
  Python, Perl, PHP or Ruby code counts as held (`hkinv.holds_script`). A first look at the fleet showed the crash
  reporter's and the debugger's hooks (an apport hook in most Ubuntu sources, gdb helpers) would have made nearly every
  source held, so those folders are left out. Lesson: a rule added on our own call that touches a cost the user is deciding is a question for them at once,
  not a Call to confirm afterwards.

## 2026-11-11 Reachable means beyond loopback or published by a tunnel
- Changed: the Security card reviews every listener that a tunnel running on the host reaches as a path of its own,
  key `listen:tunnel/<port>:<program>` and list line `tunnel <port> <process>`, beside the bind's `listen:<proto>/...`:
  a line or tap for a LAN bind doesn't cover a publication to the internet. It reads tunnels through
  `hkinv.read_tunnels`, split out of `read_exposure` so the CVE watch and the card parse a config by one rule, and
  which alone decides that a tunnel's targets aren't known, and why. In that state the card raises one finding of its
  own per tunnel program, `tunnel:unknown:<program>`, naming the program and why, and the CVE watch counts every
  listener as exposed through it; both runs stay whole. A first build counted every loopback listener as published under the real
  `listen:tunnel/...` key: dozens of cases at once on a big host, and a tap on a stand-in would have hidden a later real
  publication. Keying the state apart keeps the user's "Treat as published" (it pushes) as one push.
- Why we had to change: a loopback service a tunnel published was never checked against the expected list, while the
  CVE watch already counted it as exposed; the triage model, reading the card, wrote that nothing listened there.
- Original design was wrong because: it took "bound beyond loopback and the tailnet" to mean "reachable from outside".
  A tunnel client makes a loopback listener public without binding anything new.
- Lesson: decide "reachable" from every path in, not from the bind address alone, key each path apart so a decision
  about one never covers another, and read each path once for every card that asks.
- Later the same day (the stack's fix rounds 1 to 3, then a design check): the state "a tunnel's targets aren't known"
  went through three designs, each giving up one of three things: nothing closes wrongly, nothing is silent, no flood.
  Exit 3 kept findings open but took no baseline on a new host, so a lasting state there pushed nothing; a stand-in
  listener set flooded; a per-listener finding repeated one fact 46 times. The engine's only "not answered" is the whole
  run, which is built for a source that fails for a run or two, not for a state that lasts until someone changes a
  config. The user's pick, "One finding, whole runs": the Security card raises one `tunnel:unknown:<program>` finding,
  naming the program and why and no listeners, and the CVE watch counts every listener as exposed; both exit 0. The cost,
  approved as a limitation, is that a `listen:tunnel/...` finding open when the state starts closes after two runs.
  Lesson: a tool's "could not look" that can last belongs in a finding of its own, not in exit 3, whose whole-run
  "not answered" holds every other answer hostage; and when three rounds trade the same three goods, check the design,
  not the patch.

## 2026-11-11 A distribution's own verdict outranks a feed's copy of it
- Changed: on an Ubuntu host the CVE watch asks Ubuntu's own record for each hit that would push. Separately, a
  known-exploited hit Debian rates `unimportant` (Debian's urgency, already in OSV's record) was first made a `--detail`
  line with no push, by the user's pick; the same day the user reversed it ("Push, with a note"): it pushes, and the
  card says Debian rates it unimportant, since Debian's word is a rating, not "not affected". It stays off `net`.
- Why we had to change: several false pushes in a week, each a CVE the distribution had already ruled on or not yet
  looked at: OSV's copy listed every release as affected until Ubuntu triaged, and lagged Ubuntu's own `not-affected`.
- Original design was wrong because: it read the distribution through an aggregator and took the aggregator's default
  (affected) for the distribution's answer.
- Lesson: when a feed copies another source's verdict, ask the source for the few items that would act, and treat its
  silence as "can't tell", never as either verdict.

## 2026-11-11 Review what a tunnel publishes, not what happens to listen
- Changed: the Security card makes one finding per target a tunnel's config names, keyed by address and port,
  `tunnel:<address>/<port>`, with list line `tunnel <address>:<port>` (`tunnel <port>` for any address), whether or not something
  listens there, here or on another machine. The finding's words may say what listens (a program's name, "nothing
  listens there now", "at another machine's address"); the key never does. The tunnel path left `classify`, `judge`,
  `Match.path` and `entry_matches`, which are sockets only again; the CVE watch and the inventory keep `hkinv.tunneled`,
  which flags programs. A target named by a host name we can't place counts as this host's on the CVE watch (`_own_names`
  went), and a config now needs a target in every `[[proxies]]` block and in its includes (one rule, one loop) to be
  whole (how the reader decides what is whole changed again the same day: "Read a config by an allow rule", below). A
  `tunnel` list line in any form but the two is an error note, not an entry, and a key holds a long name whole.
- Why we had to change: the final review found that a published service showed on the card only when something on the
  same machine was listening at that port right now. On a real host several named targets never showed (some on another
  machine on the LAN, one at the host's LAN address, one on loopback with nothing listening), and on another a few.
  Each is a standing publication: the moment that machine or service starts, it is on the internet.
- Original design was wrong because: the user's pick was "use the CVE watch's frp reading", and the CVE watch needs
  listeners, because it rates programs. The card took the same listener-shaped answer, and every target with no matching
  listener became a silent gap, then a rule to patch it, three rounds. Two questions ("which program does a tunnel
  expose" and "what does a tunnel publish") were given one answer.
- Lesson: ask what a card is for before reusing the reading built for another question. A target is a fact of the config
  and is reviewed as itself; what listens there is words. The cost, approved as a limitation: a different program on an
  approved published port doesn't push by the tunnel key.

## 2026-11-11 A silent source waits, whichever way its answer would have moved a finding
- Changed: ubuntu.com not answering (after its tries) goes on `not_answered` as OSV or KEV does: the hits it was to be
  asked about wait (`Vuln.waits`) and print nothing, `ubuntu.com did not answer (<why>)` is on the card's "Not answered"
  line, and the run is exit 3. The branch that wrote the why on each hit and let it push, its card reason and the sentence
  "it is never exit 3" are gone. An answer that doesn't settle the hit (a 404, no entry for the package or release, a
  word we don't know, dpkg that can't compare) still pushes with the reason.
- Why we had to change: a hit Ubuntu holds back (`needs-triage` lasts months) or has cleared pushed once, on the first
  run in which ubuntu.com failed, so the false pushes the check was built to stop came back, later.
- Original design was wrong because: it reasoned that Ubuntu "only ever takes findings away, so its silence can't close
  one". True for closing; it missed opening: its silence adds a finding. A second rule ("push as before and say why") for
  a state every other feed already answered with exit 3.
- Lesson: "I could not look" is exit 3 for every source, whichever way its answer would have moved a finding; the
  2026-11-01 lesson again. A rule that treats one source's silence differently is a state to remove. The cost, approved as
  a limitation: a host that never reaches the source keeps its runs incomplete.

## 2026-11-11 Read a config by an allow rule: what the reader doesn't understand is unknown, never harmless
- Changed: the tunnel config reader (`hkinv._config_targets`) no longer looks for the forms it knows and drops every other
  line. A file is read whole only when every line is blank, a comment, a plain table header (`[x]`, `[[x]]`, `[x.y]`) or
  one `key = value` whose value ends on its line, no key stands twice in one table, every top-level name is one of frp
  0.72.0's (`FRP_TOP_NAMES`: its 21 json tags but `store`, and `version` from `APIMetadata`), and the file has a line we
  read. Anything else is "targets not known": a store, YAML, JSON or INI, a template, a list wrapped over lines, a quoted
  key, a key from a newer frp, `proxies` or `visitors` as a key but `= []`, an empty main config, a plugin with no
  `localAddr` (whatever `localPort` says: frp never dials it), a key twice. The card's why is a fixed phrase for the
  shape (`TUNNEL_SHAPES`), never a word of the file. Gone: the "carries frp's own markers" rule and its `names no target
  we read` cause, the INI section and visitor rules, the TOML escape reader and `_table`, the target-word guard. Names
  compare without case, as frp's do, so `Includes` is followed. A file read whole that names no service publishes
  nothing, with no rule of its own, and an included file of comments is whole. The same rule took the command line (a
  program counts as read only when started with one config file and nothing else: `--config-dir d` makes frp ignore
  `-c`) and the include patterns (only `*` and `?`: Go's `filepath.Match` and Python's `fnmatch` pick different files for
  `[^a]`). The inventory says "Exposure not known" for every one of these causes, exit 0 (see the lesson below).
- Why we had to change: three reviews in a row each found another form frp reads and the reader dropped: a store (services
  added through frp's admin API), `includes` in YAML or JSON, names in another case, a quoted `"includes"`, an INI
  `[proxies.x]`. The same forms hid a published service beside a real one, which is the shape of every
  fleet config, so the "publishes nothing" rule was never the only hole. A design check measured it against frp's own
  `verify`: both rounds' readers stayed silent on a store, a quoted `"includes"` and a plugin-only `[[Proxies]]` beside a
  normal service.
- Original design was wrong because: it inferred "what I did not find is not there" from a list of forms to refuse, and a
  list of someone else's grammar has no end. The reader was lenient by default, which is what "parse outside text with
  our own strict rule" and "an absence counts as evidence only when the source was asked and answered" forbid.
- Lesson: read a config by an allow rule. What the reader doesn't understand is unknown, never harmless; the unknown state
  then needs no rule of its own for "nothing here", since what is read whole and holds no service publishes none. The
  cost, approved: a harmless style the reader doesn't know (a wrapped list, a newer frp's key) costs one push until the
  reader learns it. The review of its first build found inputs it had not reached (`version`, a name declared in another
  file of frp's source; a bracket in an include pattern; the command line) and forms where its own notes on TOML's
  tables were wrong (a leftover `localPort` beside a plugin, a key twice in two cases). The allow rule belongs on every
  input the reading depends on, not only on the file. The inventory's answer changed with it, for every cause, an unread
  config or include too: master said `Not answered: tunnel config` and exited 3, and it now says `Exposure not known:
  <program>` and exits 0, since a state that lasts is a finding, not exit 3 (the 2026-11-01 lesson). The same day: a
  service frp skips (`enabled = false`, `start`) stays a known limitation, and a card line for a config newer than its
  running frpc is deferred (docs/limitations.md).

## 2026-11-11 Parse, then apply the rules to the tree
- Changed: `hkinv._config_targets` takes a file's bytes and parses them with tomli 2.5.0 (the parser Python ships as
  `tomllib`), shipped in `tools/_lib/tomli` and used on every host; then frp 0.72.0's own steps are applied to the
  parsed tree: a template or, in a main config, a go-ini `[common]` section line first (frp reads such a file as INI, a
  TOML string included); names folded as Go's `bytes.EqualFold` matches them (case, the long s, the Kelvin sign), and
  two names of one table that fold to one are "targets not known"; frp's top-level names; a target read only at a
  service's own `localIP`/`localPort` or, with a plugin, the plugin's `localAddr`. Gone: the line shapes, the per-table
  notes (`block`, `plugin`, `values`, `section`, `seen`) and three whys ("a line that is no table header or key =
  value", "a value not on one line or an inline table", "a target key outside a service"); come: "not TOML we can parse"
  and "a name in two spellings" (it was "a key twice in one table"). A wrapped list, a quoted key, an inline table, a
  multi-line string and a hex port are now read as frp reads them. `proxies` that is not a list of tables is "proxies in
  a form we don't read"; `visitors` is frp's to check. The inventory flags every listener as exposed through a tunnel
  whose targets aren't known, as the CVE watch counts them (`read_exposure` adds `EVERY_LISTENER` for both), where it
  used to clear that tunnel's flags. The core takes its first code from outside Python's standard library
  (docs/deps.md).
- Why we had to change: after the allow rule, three review rounds in a row each found a form read whole and wrong: a
  key twice in two cases, one plugin table written in two cases under two headers (frp takes the lower-case one, so an
  open SOCKS5 proxy was published while the card showed an https2http target), and a target's name used as a key in a
  service's metadata map (read as the service's target). Each was a place where the reader's own notes on which table a
  key belonged to differed from TOML's tree. Design check 4 measured four readers against frp's own `verify` on 80
  hand-made forms and 200,000 random configs: the line reader missed 8 forms and 5,367 configs in silence; the readers
  built on a tree missed none.
- Original design was wrong because: it read a structured format line by line and kept a second model of its
  structure in flags. Every review looks for where the two models differ, and a grammar as rich as TOML's has more such
  places than any list of guards. "Our own small reader" looked like fewer parts, but the parts were the notes, and each
  round added one.
- Lesson: read a structured file with a real parser, then apply your rules to its tree. A line reader that keeps its own
  notes on structure keeps missing forms. The parser does not make the reader the other program's view: what that
  program does before and after parsing (frp's INI check, its template, its name folding, its plugin rule) stays a rule
  of ours on top, each checked against the program itself. Use one copy of the parser everywhere, not the standard
  library's where it exists: Python 3.13's `tomllib` refuses TOML 1.1 forms frp takes, and one host would then call a
  file unknown that another reads.

## 2026-11-11 A key is one-to-one: text as spelled, changed only where its door changes it
- Changed: the Security card's `tunnel:<address>/<port>` key is the address as `hkinv.target_address` spells it, with the one
  change the status line makes to any key, `]` written `)` (`hktool.Report.status`): `::1` is `tunnel:::1/22`, a name keeps its
  `_`, `localhost` is `tunnel:localhost/22`, and IPv4 keys are as they were. No address holds `)` or `/`, so a key has one
  address and one port, and none is `tunnel:unknown:<program>`. `localhost` is a name now, no longer 127.0.0.1: Go's
  resolver can give it `::1` as well and its dialer falls back to it; the CVE watch reaches it on loopback and on a wildcard
  only, since a listener on the host's LAN address doesn't answer it. A list line is an entry only when its address is one the
  reader takes as a target's: `tunnel :22` (a colon and no address), `tunnel *:22` and `tunnel -:22` were stored as "any
  address" or as an address no target has, and the first and last hid every target on the port; now any address is `None`, which no line
  can spell, and the rest get a note. The same round: an `includes` entry is split as Go's `filepath.Dir` and
  `filepath.Base` split it (a trailing slash), an empty `localIP` is 127.0.0.1, `tunnel_targets` keeps a file's result and
  never its bytes, a CVE ID is ASCII digits only, and the CVE card says the word for Ubuntu's `needed`, `pending`, `deferred`
  and `ignored`, and what waits when Ubuntu hasn't triaged (this host's release).
- Why we had to change: the second final review found that two targets on one port whose addresses differed only by `_`
  against `:`, `[` or `]` shared a key, and a tap on one covered the other. Round 7 had called the `::1`/`__1` case
  contrived; it was, but the rule that made it possible was not: the key replaced every character a key may not hold with
  the same `_`, the way a display name is cleaned. Round 10 answered with an escape layer (`@u`, `@l`, `@r` and `:` as `_`:
  four rules, and a part a reader must decode); its re-review showed the door already changes one character, and nothing
  else, so the one-to-one key is the address itself under that one change. The store held no tunnel key yet, so settling
  the form cost nothing; after the deploy it would have been a rekey.
- Original design was wrong because: a clean-up for display loses information on purpose, and a key is an identity, so
  the same function served two jobs. The fix then mapped characters the door never touches. Asking "what does the door
  already change?" gave the whole rule.
- Lesson: a key built from outside text keeps the text as spelled and changes only what its own door already changes (here
  `]` to `)`, which no input holds), never a display clean-up that makes two inputs one. Test it over everything the reader
  can produce, by enumerating a small alphabet: no two share a key, a key comes through the door unchanged, and it reads
  back to its one input.

## 2026-11-12 Measure another program's reach as a table
- Changed: which listeners a frp tunnel's target reaches is one rule in `hkinv`. `listening(sock)` is the one reading of a
  listener's address, which `beyond` and `tunneled` share: its address, or any address, and the IP versions it takes
  (`0.0.0.0` IPv4, `[::]` IPv6 only, `*` both, an IPv4 written in IPv6 as that IPv4, `[::ffff:0.0.0.0]` too).
  `dialled(ip)` is the addresses frp tries: an address is itself, `localhost` and `::` are 127.0.0.1 and ::1, any other
  name can't be placed and so reaches every listener on its port. `tunneled` is then one test: a listener at a tried
  address, or at any address of its version. Gone: `_on_loopback`, `placed`, both raw `WILDCARDS` tests in hkinv, the
  three-way condition, a name's "at one of this host's addresses" test, and `target_address`'s `::` as `::1` (a `::`
  target is keyed `tunnel:::/<port>`). `is_target_host` takes an address or a name with a letter or a digit, so
  `tunnel -:22` gets the list-lines note and `localIP = "-"` is a target the reader can't read. The card says "nothing
  listens there now" for a `localhost` target with nothing on loopback. The measurement is a fixture
  (tests/fixtures/tunnel-reach.json: the 1,853 pairs of a `localIP` spelling and a listener of the five hosts-file runs, each with
  frp's answer; the udp probe's pairs are not in it), and a test runs the reader
  and the match over it: no miss but the 4 open ones (words only, under a hosts file that maps `localhost` to the LAN
  address), and each over-count one of seven named kinds with its count: four that are not an issue, and three that are
  known limitations (the user's pick of 2026-11-12, "Accept (Recommended)"; docs/limitations.md).
- Why we had to change: the re-review of the eleventh fix round still found the match wrong for `localhost` (127.0.0.2
  counted; `[::1]` counted on a host whose /etc/hosts gives `localhost` 127.0.0.1 only), for `[::ffff:0.0.0.0]` and for
  `0.0.0.0` against an IPv6 target, all toward a push or in the words. Design check 5 ran frpc and frps 0.72.0 in a
  throwaway namespace, 1,853 tcp pairs under five hosts files and a udp probe (tcp and udp never cross), and found two silent misses no review had: `localIP = "::"`
  reaches a service on 127.0.0.1 (Go dials `::`, then 0.0.0.0), and a name /etc/hosts maps to 127.0.1.1 reaches a
  listener there, which "one of this host's addresses" left out. It also found `[::]` in `ss` takes no IPv4.
- Original design was wrong because: the match was reasoned from frp's and Go's source, a rule at a time, and each round
  patched the last reasoning: `localhost` had four rules in three rounds. Two readings of a listener's address (the raw
  `ss` text and the parsed one) disagreed at their edges, and a branch per kind of name carried its own guess. Nothing
  checked any of it against frp.
- Lesson: a rule about what another program reaches is measured against that program and pinned as a table: run it on
  every spelling and listener that matters, keep each pair's answer as a fixture, and test the rule over every pair,
  allowing no miss and naming each over-count, with why it stands (not an issue, or a limitation the user accepted).
  Reasoning from the other program's source is a hypothesis until then. A table also shows which parts of the rule are
  needed: here three went, and the rule became one test.

## 2026-11-12 lessons.md holds 32 KB, not 20 KB
- Changed: the cap on `docs/lessons.md` went from 20 KB to 32 KB (32,768 bytes: about 9K tokens to read in full, against 5
  to 6K). The clauses the folds had cut came back, and each of the nine lessons of the CVE stack and the one-rule build has
  its own line again, newest last, as the file's header says. Master's lines are back as master wrote them, except
  "a silent source must not open a finding either" on the exit-3 line, "a state that lasts until someone changes a config
  is a finding of its own" beside it, and "in the spellings people and models actually write" on the deny line, which
  reviews had found lost. The file's cap is its header's; other repos keep their 20 KB, and the exception is not noted in
  the shared LESSONS.md (that needs the user's OK).
- Why we had to change: master's file was already 20,465 bytes. The stack added nine lessons and had to fit them under the
  cap, so each was folded into an older line (a "So too" clause), cut to its title, or paid for by trimming other lines
  (13 in one round). In seven review rounds (the stack's fix rounds 6, 8, 10 and 11, the one-rule
  build and its two fix rounds) a review named a rule or a clause that a fold had cut, and one named a clause that
  contradicted an approved limitation: each round spent a fix and a review on bytes.
- Original design was wrong because: the cap came from the shared `LESSONS.md` ("stay under 20 KB"), sized for a repo
  with fewer lessons than this one has. Here it forced a choice between a lost rule and a lost line, and a line that has
  lost its rule is read in full and teaches nothing.
- Lesson: a size cap on a file agents read in full is a budget for the reader, not a reason to drop a rule. When a merge
  would cut a rule, the cap goes up (the user's pick, "Raise its cap to 32 KB (Recommended)", an option that said the lost
  clauses go back and folds stop losing rules); at the cap, merge only lines whose rules all stay.

## 2026-11-12 A site list's absence is not its "none"; a file's change after a start is the program's, its folder's is not
- Changed: `hkinv.tunnel_programs` gives None, not an empty set, when `_lib/tunnel-programs.txt` is absent or can't be
  read, and an empty set only for a list with no name in it; the core ships the file with `frpc`. `hkinv.read_tunnels`
  takes the programs (read once by its caller) and returns a `Tunnels` record (targets, this host's addresses, the
  programs whose targets aren't known, the programs whose config changed since they started, and `listed`) in place of a
  three-tuple, and `hkinv.read_exposure` returns (sockets, `Tunnels`) in place of a four-tuple, and counts every listener
  as exposed through a tunnel when the list is missing, as for targets that aren't known; `hkinv.containers` takes a
  `timeout`, `hkinv.container_at` takes the host's addresses, and a container with an address of its own is
  `exposed:tunnel/*` while targets aren't known; the Security card's `published` returns (`Tunnels`, silent) in place of a nested tuple, and the CVE
  watch's `Facts.tunnels_unknown` holds the pairs, its words built where the card is. `hkinv.Ctr` has `addresses` (a
  running container's own addresses on its networks), and `hkinv.container_flags` is the one rule for what reaches a
  container on a bridge of its own, the inventory's and the CVE watch's. The Security card has a new finding key,
  `tunnel:no-list`; the three cards share a line for the missing list (`hkinv.TUNNEL_NO_LIST`) and one for a tunnel whose
  config changed since it started (`hkinv.changed_line`, its words `hkinv.CHANGED_WORDS`, moved from the Security card
  with `hkinv.CMDLINE_MAX`; the CVE watch's `Facts.tunnels_changed` holds the line). `hkinv.tunnel_programs` reads
  UTF-8, with or without a byte order mark, and gives None (the no-list state) for a file that isn't valid UTF-8 (UTF-16
  or UTF-32 with a mark, Latin-1 with a byte over 127). A UTF-16 file with no mark is valid UTF-8 and reads as junk
  names: ruled not an issue, since no editor or tool on a host writes it unasked.
- Why we had to change: a host whose deploy didn't carry the list read exactly as a host with no tunnel: no target
  reviewed, no `tunnel:unknown`, no line. The card stopped showing a service taken out of a config while frpc, never
  restarted, kept publishing it. And a
  target at a container's bridge address was "at another machine's address", with the container's CVEs never counted
  as exposed.
- Original design was wrong because: "a missing file means none" turned "no one has said" into an answer, which is the
  2026-11-01 lesson's "could not look" read as "looked and it is fine", for a site file instead of a source. The
  three-tuple had already grown a nested twin in the Security card, and a fourth signal would have grown both again. A
  container's exposure was read from its published ports alone, which a tunnel on the same host passes by. And the
  first build of the change check also took in each includes folder's own time, to see an included file removed: a
  folder holds many files, of which the pattern takes a few, and its time moved with the others, so in a
  measurement most of its lines were false, beside the one file that had changed.
- Lesson: a site file that says "none" is told apart from no file from its first version, and the absence is a state of
  its own, said on every card that reads it (a finding where it hides a security review, a line elsewhere; a whole run,
  as a state that lasts), and counted toward a push wherever "none" would have hidden something (the user's pick,
  2026-11-12: the core ships the one default it can read, and a list still missing is 'targets not known'). A reading several tools share returns one record, so a new signal is a field, not a new
  shape for every caller. A change signal is read off exactly what was read (the files), never a container of them
  that other things change too; what that can't see (a file removed) is said as a limit, not guessed at.

## 2026-11-12 A restart is a fix only for a unit it resets
- Changed: a `unit-restart` that is no fix is never offered, from any source. The units are those that stop the host and
  the ones a site names in `unit-restart/no-fix.txt` in its tools folder: every word on a line that is not a comment is a
  unit (any case, `.service` may be left off, several to a line, a BOM is no part of one), `#` starts a comment. One rule,
  `triage.restart_refusal`, is asked where the model's fix is checked (`fix dropped: unit-restart <unit> is on your
  site's list of units whose restart is no fix (unit-restart/no-fix.txt)`) and where a run's text is made
  (`buttons.ButtonFilter` in `Engine._run`), which takes the card's own `unit-restart` button out and leaves one dim
  line, `button dropped: unit-restart <unit> <why>`. A word that can't be a unit name (a typo in the type, `.servise`: a
  name with a dot must end in one of systemd's eleven unit types, systemd.unit(5)) or a file that can't be read turns every
  restart off and says which word, in the case's drop line and on each card. The core ships no list. A template in the list
  (`backup@.service`) names its instances. `hk run unit-restart` by hand and the page's Tools list still restart a listed
  unit on the user's word, as they do a host-stopping one; a tap on a fix or a button does not, since it may have been
  made before the list named the unit (`not run: ...`). The 2026-11-13 entry below moved where the list is asked: the
  verdict's fix check asks only the stop-the-host part, and a refused tap or run says `not run: ...`.
- Why we had to change: a nightly backup unit failed once and kept its failed mark after the user finished the night by
  hand. Its case offered `Restart <unit>`, and for that unit a restart starts a whole night's run at once (an array's
  disks spun up, every backup job, a scrub), not a reset. The core can't know which of a site's units behave so. The
  first version checked only the model's fix, and the offer stayed: a finding case takes its fix from the host card's
  own button before the model's, so the list was never read for it. The second version took the card's button out of the
  run's text, and the offer still stayed for a case that already held a code made before the list: a stored code or a
  button on a page outlives the rule, so a tap ran it.
- Original design was wrong because: it put the rule at one reader of a thing that has several (a case, a finding row, a
  push, the safe list's offer and its auto-run, the card's detail), and the reader it picked was the one that doesn't
  decide. It also made the list fail closed on one bad line for every host without saying where an operator would see it,
  and it read a mistyped type as a name that matches nothing. Its second form had the rule only where offers are made,
  and an offer made before the rule changed kept working at the tap.
- Lesson: a rule about what may be offered goes where the offers are made (here the run's text, which every reader
  takes its buttons from), decided from the record there, never at each reader, and is asked again where a stored offer
  is used and shown, since a code or a button made before the rule changed outlives it (2026-11-13: at the one door every
  run but a card's own passes, and where a restart is drawn; nothing stored). When only the site knows which items
  the rule names, it names them in one small list, read through the same overlay as its other data files; every word is
  an item, a word that can't be one is an error that says so where the operator looks and turns the feature off, and
  a list that can't be read does the same. The person's own run still works.

## 2026-11-12 The band under iOS's glass shows the document, not fixed boxes
- Changed: on a phone nothing is drawn behind an open case panel (the page's own content is `visibility: hidden`, the body
  and the dialog's backdrop take the panel's colour), and Send stands on its box's row (the case's reply box and the home
  page's ask box, which are one `.words` box). The code that sized the panel from `window.visualViewport` is gone, and with
  it the page-guard test's allowance for a script to set custom properties. The sticky Resolve bar is hidden by CSS
  (`:has(textarea:focus, ...)`) while a text field in the panel has focus; the script that scrolled a focused field above it
  is gone.
- Why we had to change: a real iPhone (2026-11-12; its controls are iOS 26's, the compact address pill and the floating
  form controls, and the exact version wasn't recorded) showed, in two rounds, a band between the panel and the keyboard
  that held the home page, with its own Allow, Deny and reason fields. Round 1 sized the panel by `100dvh`, round 2 from
  the visual viewport, and the panel's bottom edge was at the same place both times: `100dvh` already equalled the
  visible height. A design check of the screenshots found the band is the document, which Safari draws below the visible
  area under its translucent keyboard controls and address pill (and behind the clock), where a fixed box, which a modal
  dialog and its backdrop are, does not reach: the working explanation, since no documentation was found for it.
- Original design was wrong because: it took the band for a panel that was too short, so it fixed the panel's size, twice,
  and checked in a desktop WebKit and Chromium, which have no iOS glass and no keyboard and passed both times. The panel
  was never what was drawn there; the second page, the home page, was, behind a panel that covers the whole screen on a
  phone, where nothing of it is wanted. The fix removed that state (nothing drawn behind) instead of guarding it.
- The bar, settled in the same rounds: on a phone Resolve and what a tap said stick to the panel's bottom edge (the
  user's pick, after a long case's Resolve sat 1 to 4.5 phone screens down). A browser that scrolls a focused field into
  view takes no account of a sticky bar (the reply box ended 0 to 140 px under it in both engines), and round 1's script
  moved the field above the bar a turn after the focus. On the iPhone that ran before the keyboard opened, and the bar
  covered the box again: hence the user's next pick, "Hide Resolve while typing", by CSS alone.
- Checked where: on the iPhone, with a fixture page of made-up cases, that nothing of the home page shows behind the
  panel, that the box and Send share a row with the keyboard up, and that the bar is hidden then. Not seen there: the
  bar's return when the keyboard closes, a tap on Send with the keyboard up, and Safari's collapsed or floating toolbar
  over the bar's bottom edge. The rest was measured in Playwright's Chromium and WebKit on Linux, where a shorter window
  stands in for the keyboard.
- The page under the panel is locked by CSS (`html:has(dialog.panel[open]) { overflow: hidden }`, since Safari on a
  phone had moved it, 2026-11-11). In Playwright's WebKit (an iPhone 13 profile, wheel and touch events, no real drag),
  Chromium and Firefox the page didn't move, at phone and desktop sizes. Whether iOS honours a lock on the root element
  depends on its version: of WebKit's bugs, 240859 (a `<body>` lock) is fixed in recent iOS 26, 236561 (the root
  element) and 317941 (a leak under one touch sequence) were still open when read. So on an older iOS, with the page
  scrolled down, a drag on the panel's head or on a short body may still move it.
- Lesson: the band under iOS's glass shows the document, not fixed boxes: a fixed box stops at the visible edge, so no size
  or place given to a full-screen overlay covers it. Draw nothing behind the overlay on a phone and give what is behind it
  the overlay's colour. Put a button on its field's row, so the browser's scroll to the focused field takes it along, and
  let a bar that covers a field stand aside by CSS (`:has(:focus)`), never by a script at the focus event (that runs before
  the keyboard opens and loses to the browser's later scroll). A desktop browser can't show the glass or the keyboard: when
  a phone shows a fault a desktop check passed, find the cause on the device's screenshots before sizing anything.

## 2026-11-13 The no-restart list is asked at the one door and where a restart is shown, never stored
- Changed: `Engine.run_now` takes a required keyword `by_hand` and refuses a `unit-restart` that `triage.refused_restart`
  names (a unit that stops the host, one on the site's list, any unit while that list can't be read) unless it is True:
  `ValueError("not run: unit-restart <unit> ...")`, which `/api/run` answers 400. `POST /api/run` takes an optional boolean
  `by_hand` (absent is false, read as the other flags are). `hk run` and the page's Tools form send it; a button's tap never
  does, and a run that names a case (a Claude turn's: `hk` sends the case from `HK_CASE`) is never taken as by hand,
  whatever it says (a turn that clears `HK_CASE` is not seen: the agent's notes are the control there). The rule is
  also asked where a stored restart is shown (a finding row's buttons, the case page's fix and the code a push gets, the
  safe list's offers), and nothing is written for it. `CaseBook.void_refused`, `Engine._refuse_restart`, the checks in
  `run_fix` and `run_from_finding`, and `fix_of`'s list logic are gone. The verdict's fix check asks only the
  stop-the-host part, so a model's fix for a listed unit stays in the verdict and no `fix dropped` line is written for
  it. A tap on a fix code made before the list answers 202 and then the case says `Restart <unit> failed: not run:
  ...`, where it answered 410 at once. A safe-list rule for a listed unit stays and says `can't run: ...`.
- Why we had to change: three review rounds on one list kept finding a place that did not ask it: the case page, a finding
  row, the safe list's stored offers, and a button drawn from a card's detail view, which `/api/run` without `for` ran as
  "by hand". The answer written into stored fix codes (a void) also went stale: a typo in the list voided a valid code for an
  unlisted unit for good, and fixing the typo did not bring it back.
- Original design was wrong because: it copied a rule into stored state, a void in each code, and put its check at each door
  a stored thing could use, so every reader, tap or stored thing needed a check of its own and a forgotten one ran the
  restart. It also made "by hand" whatever request lacked a `for`, so a detail view's button looked like the user's own word.
- Lesson: ask a rule at the one place an action starts and again wherever the thing it forbids is drawn, and store no answer
  to it: a stored answer outlives the rule and goes stale. "By hand" is said by the request that is the user's own word,
  never read from what a request lacks, and an argument that carries a safety rule has no default.
- Amended 2026-12-06 and 2026-12-13: a run that names a case was taken as by hand from 2026-12-06 while a command a
  person allowed ran, and is not any more ("An Allow on a command's text can't be bound to a run: one gate judges the
  command", 2026-12-13); a restart that is no fix is refused for any run that names a case.

## 2026-11-14 A record remembered per thing but shown grouped carries its group in its key
- Changed: the CVE watch's item keys gained their carrier, the thing you fix: `cve:<tier>:<ID>` became
  `cve:<tier>/<carrier>:<ID>`, the carrier a host package by its source name (a dnf host's by its source RPM's), a host
  program no package owns (a Go binary, a uv, npm or cargo tool) as `program/<name>`, or a kept container as
  `container/<name>`, cleaned to `[A-Za-z0-9._+@-]` and cut at
  103 characters (was 40). Each tier prints one group per carrier, `cve:<tier>/<carrier>`, which is the start of each of its
  members' keys; the network tier's host groups are named by source package (`cve:net/sshd` became `cve:net/openssh`). The
  `min(names)` rule that chose one of several programs as a CVE's group is gone, and `Subject.exposed` records where each
  exposure is (`(place, program)`). The engine copies an old `known` or `expected` item to each carrier's member with no
  item, in any run (`Store.copy_item`: its state, first sighting and time of change), never a `seen` one, and at the end
  of every whole run deletes every old item, in any state, its CVE printed or not: none waits.
  `hk expected HOST cve cve:<tier>:<ID>` (the old form, named in `hk expected --help`) marks that CVE on every carrier that has it now,
  and its `--undo` unmarks them all; the help now names the three forms. One CVE on N things on a host is N cases and N pushes
  (the user's pick, "Per thing to fix (Recommended)").
- Why we had to change: the group key was a function of who was present and the item a function of the CVE alone. When the
  program a CVE's group was named after stopped while another still carried it, the CVE moved to the other's group: the
  old case closed as Resolved, and the CVE stayed amber with no case and no push. And once a CVE had pushed or was in the
  baseline, a new program or container bringing it met a `seen` or `known` item and stayed silent. Neither had happened
  yet; the host's daily updates against lagging images would make both routine.
- Original design was wrong because: it remembered one thing (a CVE per host) and showed it grouped by another (one of the
  programs that carry it, picked by a rule), so the grouping was state that moved when owners came and went, and the memory
  could not tell owners apart. The engine's quiet move between groups was right as an engine rule; the tool was what let a
  member move.
- Lesson: a record remembered per X but shown grouped by Y carries Y in its key, so its group is read off the key and it
  can never move; choosing one of several owners by a rule is state that moves when owners come and go. When the key
  gains the owner, an old record that named none hands its decision (known, expected) to every owner a run shows up to the
  first whole run, then goes, shown or not: one that waited for its CVE was copied to whatever carried it next, and hid a new owner
  of an old CVE (the review found it). This goes against 2026-11-03's "re-keying carries an old item over only to the
  same who" only because the old key named no who.

## 2026-11-14 A path is removed only after checking it is the kind we made
- Changed: `paths.socket` naming an existing file that is not a socket (the store, a config file, a folder, a link, a FIFO) now stops
  the start with "paths.socket names an existing file that is not a socket: PATH (it is MODE): move it, or set paths.socket to
  another path", and the file is kept byte for byte. Before, `server_bind` unlinked a file, link or FIFO at that path once nothing
  was listening on it (a folder there failed with "Is a directory"). Only a socket is removed (a dead one of an earlier run), so the restart after a crash is unchanged. The check
  is `os.lstat` and `S_ISSOCK`, ahead of the "another housekeepd is listening" re-check, so a link at the path is judged as the
  link it is, not by what it points to. The socket's folder rule is unchanged: root's and 0700, a link followed.
- Why we had to change: the audit's item 5 asked the daemon to fix a too-open socket folder instead of refusing it (RULES 6). A
  build of that (chmod, then a relaxed rule, then a bind under a umask) went three rounds; every round's review found something
  in the new part, and the rounds also found a bug that was on master all along: a `paths.socket` pointing at a regular file
  (say the store) was deleted without a word, because `socket_in_use` answers "nothing listening" about a regular file (connect
  is refused, as for a dead socket) and the unlink for "a dead socket of an earlier run" then ran. A design check found that the
  installed service is never refused by the folder rule (systemd makes `/run/housekeepd` 0700 at each start), so the user kept
  master's refusal and only this fix.
- Original design was wrong because: the unlink's condition was "nothing is listening there", which is true of a dead socket and of
  any file at all. It tested the absence of an answer, not the kind of thing that was there, so it was never evidence that the file
  was one the daemon made.
- Lesson: remove a path only after checking it is the kind of thing we made (`lstat`, then the type), never because nothing answers
  there: "nothing answers" is how a regular file, a folder and a dead socket all look. A clear intent that is no longer safe to carry
  out stops with the path named and the file kept (RULES 6: fail working, but a file that is not ours is not ours to delete).

## 2026-11-14 A safe-list run's words are built once, at the server
- Changed: `/api/safe` and `hk safe --json` send a last run's `reason` as the words to show, built by one function in
  the safe list (`run_reason`): "not confirmed: <the tool's words>" for a run whose tool ended not confirmed, nothing for
  a plain run or one cut by a restart, a failed run's own text. A running run's reason is "" where it was null. Before,
  the server sent the stored reason as it was: the page and `hk safe` showed it raw, while the digest and the case
  timeline wrapped it or left it out.
- Why we had to change: a review found the four places disagreeing about one run. The digest said nothing of a run cut
  by a restart, while `hk safe` and the page said "(judged by the finding after a restart)"; a fix that started nothing
  read as fixed in one place and as not confirmed in another.
- Original design was wrong because: the server sent stored state and left each client to make words of it, which is
  what 2026-11-03's "a finding's class and 'needs you' are fields, set once at the source" warns against.
- Lesson: when several clients show one record, the server sends the words to show, built once beside the rule that
  decides them; a stored reason is input to that rule, never shown raw.

## 2026-11-14 One answer says whether a run can vouch for an absence
- Changed: a run cut off at the runner's output cap (`RunResult.truncated`) now closes nothing for being missing and moves
  no miss streak, at a scheduled run and at a Resolve check, as an incomplete one (exit 3). `_could_not_tell` answers
  `its output was cut off` for it, and `_apply_ok` asks that function once for the four places that act on an absence
  (the inventory's `whole`, the CVE watch's old items, a group's `whole`, the close of a missing finding), where each
  spelled out `r.incomplete`, three of them with `r.truncated`. A Resolve check that a newer scheduled run overtook reads
  the answer `_apply_ok` kept for that run (`Engine._unsure`, in memory, by tool and host), and `Store.run_exit`, which
  read the run row's exit, is gone. While housekeepd stops, a check answers `unknown` whatever it printed, where an
  incomplete one that printed the finding said `still`. A cut-off first run still takes the security baseline. A group's
  level and an open case's fix buttons are not among the four: they follow what a run printed, even a run that can't tell,
  because no shipped tool prints a fail-level member in a group (the CVE watch prints its members at `warn`), or a partial
  set of buttons on a run that can't tell (the host card prints no unit button when the source of its failed units did not
  answer, and a button for every restartable failed unit when it did); a tool that did would need that settled first (`docs/design.md`,
  "Closing").
- Why we had to change: the close of a missing finding skipped incomplete runs but not cut-off ones, so two runs cut before
  a finding's line closed it as resolved, while the group and inventory rules skipped both. The Resolve check closed a
  finding on one cut read, and its newer-run path read exit 3 alone from the run row, which keeps no word of a cut.
- Original design was wrong because: "can this run say a finding is gone?" was spelled out at each place that acted on an
  absence, as `r.incomplete` plus, where someone remembered, `r.truncated`. When the cut joined exit 3 as a reason, the
  close loop and the Resolve check missed it.
- Lesson: when a second reason joins "I could not look", it goes behind the one answer every reader of an absence asks,
  never a second flag each reader has to remember. This sharpens 2026-11-01 (exit 3) and 2026-11-03 ("a cut read says
  so").

## 2026-11-14 A second kind of block on a stream takes a hook on the first one's reader
- Changed: `inventory.InventoryFilter`, `buttons.ButtonFilter` and `images.ImageFilter` lost `feed`, their line readers
  and their fence state, and are blocks on one reader, `blocks.Walker(blocks)`, which maps a fence's first info word to
  its block. A block has `open(info, raw)`, `line(line, raw)`, `close(raw)` (the text that stands in its place) and
  `end()` (what stands for a block left open, and any last line it owes). `Engine._run` builds one walker with the three
  blocks, inventory last, in place of the chain `images.feed(buttons.feed(inv.feed(...)))` and its end sequence. The
  fence rule is two functions, `blocks._opens` and `blocks._closes`, which `segments()`, `Settler` and the walker call;
  no other module imports `_OPEN`, `_CLOSE` or `_LINES`. Two outputs change, neither reachable from a shipped tool: an
  image fence closed by a lone `\r` as the stream's last byte shows its image, where it was dropped; and when a run ends
  inside an image fence, or inside an action fence that holds a refused button, after an inventory block with bad rows,
  the bad-rows line comes last on a line of its own, where it was lost inside the image or written into the fence. For
  buttons written one JSON object a line, that put it before the refused buttons' dim lines. For a fence written as one
  JSON document (a list, or an object over several lines), the line inside it broke the document, so master's chain
  judged it line by line: a line that was a whole object was judged as one (a dim line, or a kept button), and any other
  line stayed as text and was no button (a line ending in a comma, a one-line list, a piece of an indented object), so a
  refused button there kept its JSON with no dim line and a kept one there was lost from `parse`. Now the fence is
  judged whole, and the refused button leaves with its dim line.
- Why we had to change: the copies had drifted once already: `ImageFilter.end` read its last line without the lone-`\r`
  rule the two later copies had. And the chain re-read its own rewritten text: the bad-rows line the first stage added at
  the end went through the other two, so an image left open swallowed it and an action fence left open kept it inside,
  ahead of the dim lines of its refused buttons (one object a line; a single JSON document it broke, as above), and alive
  with no button when every one was refused.
- Original design was wrong because: each new kind of block got its own copy of the stream reader, chained after the
  last, with the order between stages a rule written in three docstrings. The block's logic was never the problem; the
  reader around it was the part copied by hand, and each copy held its own line and its own fence state.
- Lesson: a second kind of block on a stream takes a hook on the first one's reader, never a copy of it: a copied reader
  drifts, and a chain of readers re-reads its own rewritten text. This sharpens 2026-11-03 "converted once on the
  stream".

## 2026-11-14 A process in the host's mount namespace is the host's
- Changed: which processes count as the host's. `hkinv.chrooted`, which the CVE watch and the inventory both ask after
  the tunnels are read, also returns a process off pid 1's root whose `/proc/<pid>/ns/mnt` link reads as pid 1's,
  whatever its root link names; the folder rule (a chroot into a folder of the host's tree, by device and inode) stays
  for the rest. What such a process runs, maps or has open makes a host package run, and its listeners flag that
  package's row and leave "Exposure not known"; no key, card line, fence word or exit code changed (the user's pick
  2026-11-14, "The small rule (Recommended)"). The deferred note "A process in a private root is judged by nothing for
  the CVE watch" became the known limitation "A sandbox, an unasked container or a chroot tree is judged by nothing for
  the CVE watch", approved the same day.
- Why we had to change: a packaged browser's sandboxed children have a root of their own (an exited helper's
  `/proc/<pid>/fdinfo`) and were judged by nothing. On one desktop 9 of them alone held files of 26 host packages, among
  them codec libraries the known-exploited list names for browsers (libvpx, libwebp), so a known-exploited CVE in one
  would have stayed on the card under "no service runs it", with no push.
- Original design was wrong because: cve-groups' `hkinv.chrooted` judged a process by its root alone, as its docstring
  said ("nothing else in a root of its own (a throwaway container, a sandbox) becomes the host's"), so a chroot whose
  root names nothing on the host (a packaged browser's sandboxed child, rooted in an empty folder of `/proc`) was judged
  by nothing, though the kernel prints its files by the host's paths; and the deferred note then named a mechanism
  (reading files through `/proc/<pid>/root`) that opens none of those files (0 of 923 mapped paths), before anyone
  counted the processes.
- Lesson: decide whose a process is by what makes the paths the kernel prints for it true, in the one function the CVE
  watch and the inventory ask: in pid 1's mount namespace a root of its own can only come from `chroot`, and its files
  print by the host's paths. Count the real processes before choosing a mechanism.

## 2026-11-14 Two config keys never name one file
- Changed: `load_config` refuses a config where two of the file keys (`paths.socket`, `paths.cli_token`, `paths.db`,
  `paths.hosts`), or one of them and the config file itself, or the token's temp file (`<paths.cli_token>.new`, which
  `config.token_temp` names for both `write_token` and this check) and any of them, resolve to one real path, with a
  message naming the keys and the path. Such a config loaded without error before this change. The folder keys (`out`,
  `web`, `tools`, `agent_tools`, `proposals`) aren't compared: housekeepd makes nothing in `out` but run folders, and
  `recover` takes from `agent_tools` and `proposals` only the leftovers of a propose or an Approve it made. `clean_out` now takes
  only folders named as run folders are (the run id, digits), and counts only those toward its cap: a final review had
  probed `paths.out` set to the state folder, and the hourly clean removed `agent-tools`, `proposals` and `agent`
  there, each older than 7 days and no card's run id.
- Why we had to change: a start writes a fresh token over `paths.cli_token` (`write_token` replaces whatever is there,
  after unlinking its temp file, `<cli_token>.new`) and unlinks what sits at `paths.socket` before it binds. A design
  check probed a config naming the store as `paths.cli_token`: the start replaced the store with a 43-byte token, and
  the next start failed loudly with "file is not a database", the store gone. A second opinion on the first fix found
  `paths.db = <dir>/h.new` beside `paths.cli_token = <dir>/h`, which the first check let through: the start unlinked
  the store as the token's temp file and the daemon started on an empty one.
- Original design was wrong because: each key was read on its own, so nothing asked whether two of them named one file,
  and a file the program writes over at every start is a delete of whatever another key keeps there. The first check
  listed the keys, not every file the start touches, so a file the start derives from a key (its temp file) was missed.
- Lesson: when config names several files and the program writes over or removes any of them, check the file keys
  against each other at load, by real path (a symlinked folder or a `..` names the same file), and refuse naming both
  keys and the path. The check covers every file the start touches, the ones it derives from a key too (a temp name),
  named by the function the writer uses. A remover takes only what the program made, by a name it gives itself and
  tests whole, never "whatever is old" (`clean_out` took any old folder); and a layout is not "the default" unless the
  defaults say so.

## 2026-11-14 A Stop's line names what it drops from where the words wait
- Changed: a Stop's timeline line, `stopped: <why>; dropped what was waiting: <words>`, now names every word the Stop
  drops on a live process too, in the order told: the words never written to it (its outbox, a first message the Stop
  beat) and the ones Claude Code's answer lists as cancelled, then the row's own held words. Before, it named only the
  row's held words, which a running row holds none of, so a Stop mid-turn said `stopped` alone, and a test pinned that
  ("the Stop's line names none"). The user picked "Name them (Recommended)". Later that day, after a probe of Claude
  Code 2.1.325, the user picked "Cancel queued words (Recommended)", which changed how housekeepd talks to the CLI:
  every user line carries a `uuid`; the Stop's interrupt says `cancel_queued: true` when the process's `init` listed
  `interrupt_cancel_queued_v1` (not in the public docs), and housekeepd reads that interrupt's `control_response`; and
  no follow-up line is written before the process's first `init`, which flushes the words told meanwhile, so until
  then Claude Code holds only the first message. A written word is named only when the answer lists it as `cancelled`,
  found by its uuid among every line the process wrote, not among those `unseen` still holds (a `result` clears
  that); a written word the answer doesn't list was taken by a turn that has ended or by the stopped one and isn't named; after an `init`,
  with no cancel asked (an older CLI) or no answer in time, and a follow-up ever written, the line names none of the words it sent and
  says `Claude Code didn't confirm the cancel: what it was already sent may still run`. The line waits up to
  `CANCEL_WAIT_S` for the answer when the process's `init` listed the capability, the interrupt went out and a
  follow-up line was ever written, and `_flush` writes nothing once a Stop has dropped the words.
- Why we had to change: a follow-up typed during a turn that Claude hadn't read yet is dropped by a Stop, which is what
  Stop means, but the case said only "stopped", while `stop_turn`'s docstring promised it said what it dropped. Then the
  probe showed the words the line called dropped still ran: after a plain interrupt the CLI ran a turn on a message
  written mid-turn about 30 ms after the stopped one, even with stdin closed at once, and of two messages written
  before `init` it aborted the first's turn and ran the second. The final review found the same for a follow-up
  written before the first `init`: nothing had said it could be cancelled, and it ran after the Stop.
- Original design was wrong because: the line read what waits from the row, through `_own_row`, a reading built for
  another question (what a process's end finds held besides its own words), which blanks a live row's copy on purpose;
  the words a Stop drops were in the process's memory, which the line never read. Its first fix then quoted more than
  the words: a Stop during a carry-on's start-up named "The usage limit that stopped your last turn may have
  lifted...", and one during a spawn carrying the caution named "Claude Code ended before it showed it had taken the
  words below...", as dropped words, because `stop_turn` read `proc.unseen` raw where `_finish` strips the carry-on
  (`_no_carry_on`); a queued carry-on's or restart's held text had the same note in it (round 1 of its review). And
  the place it missed was the other program's: a word written to the CLI waits in the CLI's own queue, which only the
  CLI can empty, so forgetting it in housekeepd dropped nothing, and a line built before the CLI had answered could not
  know what it did. The probe found the CLI had the fix (ids on messages, `cancel_queued`) all along. The first cancel
  still read the answer's list only against `unseen`, which a `result` clears, so a word the CLI cancelled after its
  turn had ended was named nowhere (the final review), and it wrote follow-ups before the first `init`, which no
  cancel covers; writing none then leaves the CLI one message, whose turn a plain interrupt aborts. The line for a
  Stop with no answer then went wrong three reviews in a row, each time the other way, because every list of "words
  that may still run" was built from state made for other questions (`unseen`, which a `result` clears; `stamps`, a
  write log never pruned): the first named a word nowhere, the next a word long done or the stopped turn's own. After a
  design check the line names none of the words it sent on that path and says what is known (decided on the user's
  behalf, 2026-11-15); a known limitation in `docs/limitations.md` is the price.
- Lesson: a line that says what an action dropped reads every place the words wait (what was never written, and what
  the other program lists), never through a reading built for another question; a copy kept for crash safety is not
  a place of its own, so the words are named once. What it quotes is the words themselves: the notes the program put
  before them (a carry-on's, a restart's, the caution of a retry) come off, with the one function that knows them
  (`agentrules.without_notes`), as `_finish` already does for the carry-on. A word written to another program waits in
  that program's queue: only that program can drop it. Give every message an id from the first version, ask it to
  cancel what waits where it says it can, have its answer list by id what it cancelled, name as dropped only what it
  lists but all of it, wherever you kept the word meanwhile, write it no follow-up before its first `init` (before it
  has said whether it can cancel), and where it gave no answer say that and name none of the words it sent, since any list is a guess;
  read what it was written and what waits in one moment, under the lock every write takes, so no word is half-way.

## 2026-11-14 What a read raised, the next read can end
- Changed: a daily look's verdict gained `resolved`, a list of `{"id", "why"}` naming open attention items on its host
  whose cause its read-only check found gone. Its evidence opens with each open attention item and its id, then the
  items the looks closed, both outside the evidence's cap, and its task and field words say to name one only after
  checking with the tools and to leave it open when unsure. `triage._resolved` keeps an id written as an integer or a string of up to 18 ASCII digits (spaces around them allowed), with a why;
  anything else is counted in an `attention` line on the look's case. `CaseBook._look_resolved` closes only an attention
  case open on the look's host, as `resolved by the daily look: <why>`, with a `resolved` line on it and a line on the
  look's case for every id, closed or not; it never closes a security item, one with a turn at work, or one holding the
  user's words for Claude Code, which close by the user's own Resolve, and for the rest it asks that Resolve's rule
  (`resolve_refused`). The closed cases a look reads reach back to the start of the host's last look that read it (one
  closed `looked`) when that is further than 24 h, so a close is read by the next look. The digest's Daily look lines
  say what the looks closed in one line, `Closed by the daily look: <n> (<host>: <title>; ...)`, after what needs you and before the
  looks' own lines. Before, only a person's Resolve or Dismiss closed an attention item.
- Why we had to change: of 41 attention items in the live store, 35 had closed, every one by hand, most after their cause
  had gone (a reboot done, a failed update that later ran, a load back to normal); a reboot-pending item stayed under
  Needs you after the reboot. Each morning's look saw these items open in its evidence and often said in its why that the
  cause was gone, but its verdict had no way to say so, so Needs you only grew.
- Original design was wrong because: a finding, a measured record, closes when its tool's next run no longer shows it;
  an attention item, a judged record raised from the same kind of read, had no such end, so the reader that raised it
  could re-read it every day and never retire it. A security item is the exception: an event that has passed is not a fix,
  and nothing raises it again once the reader sees it gone, so it stays for a person's close.
- Lesson: whatever raises a record from a recurring read gets a way to end it from the next read, from the first
  version: show the reader each open record by an id, and what the last read closed, outside any cap that could cut one,
  accept back only those ids and only where a person's own close would pass (the same rule, never a copy), never accept
  back the id of a security record, since an event that has passed is not a fix, and close with words that name who
  closed it, so a wrong close is seen in the digest and may be raised again by the next read.

## 2026-11-15 An orphan in a joined read is checked by reading again
- Changed: when `ss -Hltnup` shows a socket with no process, either protocol, `hkinv.read_sockets` runs it once more in
  the same run and takes each such socket from that read (`settled`): with its process if it names one now, left out if
  it is gone; a socket on an address and port the first read didn't hold waits for the next run. The Security card, the
  inventory and the CVE watch read through it, so all three say the same of one socket (the inventory's and the CVE
  watch's "Exposure not known: kernel:<port>" came from the same orphan). A second read that fails fails the Security
  run, and leaves the inventory's and the CVE watch's sockets unanswered, as a failing first read does. Nothing is stored
  between runs.
- Why we had to change: 38 findings `listen:udp/<port>:kernel` on four hosts and 2 `listen:tcp/<port>:kernel` on one, in
  11 days (2026-11-04 to 11-14), each on an ephemeral port, each seen by one run and gone by the next; an agent sent to
  one saw about 50 wildcard UDP sockets open and close within milliseconds in 2 minutes.
- Original design was wrong because: `ss -p` reads every process's open files first and lists the sockets after (seen
  with strace on iproute2 6.15), so a socket opened between the two has no owner in the join, and the tool read "no
  process" as "the kernel holds it", an answer the source never gave. The first fix read again for UDP only,
  on the belief that TCP never did it (the store held 2 on one host), and only in the Security tool, so the inventory
  and the CVE watch still said "kernel" for the same socket.
- Lesson: when one read joins two lists taken at two moments, whatever came or went between them can look orphaned;
  before reporting an orphan, read it once more in the same run and report it only if it is still there, as the second
  read has it, in the one function every tool that shares the read calls. The second read needs no stored state, and a
  real orphan (a listener the kernel holds) passes it.

## 2026-11-15 A model marks a problem on the item that names it
- Changed: the daily look's verdict has no `security` field any more (triage `_KIND_FIELDS["look"]`, and
  `check_verdict` keeps it only for a deferred note). A look names a security problem as an attention item with
  `"security": true`, which opens a security case titled by the item and is matched against the open ones by that
  title, as before, and items marked security now go ahead of the cap of 3. The branch in `CaseBook._after_verdict`
  that opened a security case from the verdict's own mark, titled
  `a security problem in the daily look: <the why's first line>`, is gone.
- Why we had to change: of the 7 security cases looks opened from 2026-11-05 to 11-14, 4 came from the verdict's own
  mark, each pushed, each titled by a summary that called the host healthy ("<host> is healthy: ... Nothing new", "the
  only two items are the already-open ones"); two were dismissed, two resolved by hand. The 3 real ones all came from
  attention items. A run of the look on the real local model (2026-11-15) did the same for a host whose open security
  item it only listed.
- Original design was wrong because: it asked for a problem flag twice, on each item and on the whole answer. The
  answer-level flag had no title of its own, so its case was titled by the summary, which matched an open case only
  while its first line stayed word for word the same and opened and pushed again when it changed; and the model seems
  to read "is this a security matter the user must hear about" as "does this host have one", which an item still open
  answers yes (our reading of its answers, not checked further). The window is one: 2026-11-05 to 11-14. The flag on
  the answer was also the only backstop for a security item the cap of 3 cut, so the cap now keeps those first.
- Lesson: where a model's answer names several things, ask it to flag a problem on the item it raises, never on the
  whole answer (an answer about one thing, such as a note's, may keep its flag: its title is its own). A flag on the
  answer has no title of its own (one taken from the summary matches an open record only while the summary stays word
  for word the same, so it opens and pushes again), and the model may set it for what it only mentions as still open; where items already carry the flag, the
  answer-level one only adds false alarms.


## 2026-11-16 The threads a stop waits for start at the door it waits at
- Changed: `/api/run`'s run and a Resolve's check run on an engine worker (`Engine.start_worker`, the `_start_worker`
  the fix and auto-fix threads already used, made public and returning a Future of the target's answer), so
  `Engine.close()` waits for them. `close()` marks the engine closed, under the workers' lock, in the read that finds no
  worker left; `start_worker` then raises `Stopping`, which every API route answers 503 `stopping`.
- Why we had to change: the daemon's SIGTERM test failed once under load (load average 56): the `/api/run` run's row
  had no reason, where `stopped by housekeepd shutdown` was expected. With a 1.5 s pause between the runner's return
  and `apply` it failed 3 runs of 3, and passed 3 of 3 with the change.
- Original design was wrong because: `close()` promised that no run writes to the store once it returns, but kept
  that promise only for the threads started through `_start_worker`. The API's run made a bare daemon thread of its own
  (so a slow client never holds up the tool's output), and a Resolve ran its check on the request's own thread, so the
  daemon could exit with the run's row unfinished, or write it to the closed store (two tracebacks at the stop). And a
  set re-read until it is empty can't see a thread admitted after its last read: a request taken just before the
  servers' shutdown can reach the door after `close()` has returned.
- Lesson: when a stop waits for every thread that does a kind of work, starting such a thread is the registry's job
  alone, and the registry refuses once that wait has ended, decided under its own lock. A thread a caller starts
  itself is one the stop never sees. This is the 2026-11-06 one-door lesson, for threads.
- A refusal comes before any write: the fix tap first called `run_fix` on the handler's thread, which used the code and
  wrote the case's `fix started` line, and only then reached `start_worker`; a tap on a kept connection after `close()`
  read 503, but a restart's button answered 410 and the case showed a fix that never ran. The route now starts
  `run_fix` itself through `start_worker` (as a Resolve's check is), so the refusal is the first thing that happens;
  a start inside a worker (the fix's own `_fix_work`) can't be refused, as `close()` cannot set `_closed` while the
  outer worker is in the set.
- The one exception: triage's reads (`run_now` on the triage thread) run a tool outside the pools and are no worker, by
  choice. bin/housekeepd gives that thread 2 s and, if it is still alive, exits without `store.close()`; systemd's
  default `KillMode=control-group` ends any tool it left. So `close()` promises that no run writes once it returns,
  not that nothing does (the loops, triage and handler threads may, until the store closes).


## 2026-11-16 A model that knows a record is open names it
- Changed: every open case in a daily look's evidence carries its id (only the open items a look raised did), and an
  attention item may name the open case it is about (`"case": <id>`, the number alone: the evidence prints `id 556`,
  and the field's text says to give the number with no "id", "#" or "case" before it). One that names an open case on
  the look's host opens nothing and adds `still open as case <id> (<that case's title>): <item title>` to the look; a
  security item counts only when the case it names pushes (a security case, or a note flagged security). A security
  item's title and first why line also go onto the case it names, as an `attention` line; a plain item's do not, as a
  line on an open ask or idea would reset its idle clock. Items that name no case id sort before those that name one
  (within the security class and within the rest) before the cap of 3, so the cap does not drop a new matter in favour
  of one already open. The sort reads only the shape of the id, not whether it names an open case (that is decided
  after the verdict is read): an id that names no open case still sorts as named, and with 4 or more items the cap can
  cut it though it would have opened (not seen in 27 real looks). `resolved` is told to name only the items a daily
  look raised (the evidence's first list), as `_look_resolved` already required.
- Bound found by the final review: the id is read by our own strict rule (the number alone, as an integer or a string
  of digits; an open case on the look's host, not the look itself, and for a security item one that pushes), and gives
  the model no power it lacked (leaving the item out, or not marking it security, silences it the same way). But
  nothing checks that the item is about the named case, so a wrong id silences a new security problem only the look found: no case, no push. The first build kept that
  trace on the look's own closed case under the item's title, where it read as a confirmation; so the look's line shows
  the named case's own title, and a security item's words stay on the case the user was pushed about.
- Why we had to change: on 2026-11-14 a root login opened finding security case 556, which pushed. Six minutes
  later that host's daily look (557) began with 556 in its evidence, raised the same login as a security attention item,
  and wrote "Already open as a case." in its why: it opened security case 564 and pushed a second time for one login.
- Original design was wrong because: a look's items were matched against open cases by title alone, and only against
  the cases looks raised; a finding's case is titled by its tool ("root logged in from ..."), which no item of the
  model's words matches. The prompt's "one already open as a case needs no second one" (since 2026-11-03) was the only
  guard, and the model kept the item while saying it was already open.
- Lesson: when a model must not repeat what is already open, give it the open records' ids and a field to name the
  one an item is about, and let the code drop it; a rule to leave the item out fails exactly when the model thinks the
  matter still needs saying. Cf. 2026-11-15 "A model marks a problem on the item that names it": structure the answer
  so the model's judgement lands on a field the code reads. The id is still the model's word: bound what it can do
  (our own strict rule on the id, a case the user already has), and let a wrong one leave a trace where it is seen
  (the named record's own title, and for what pushes, the item's words on the record the user was told of).


## 2026-11-16 A reader that can't answer raises, and a card prints no finding it can't back with its buttons
- Changed: `hktool.read_journal` raises `hktool.NoAnswer` when journalctl gives no answer (it failed, or run_cmd's 124
  timeout), where it returned `""`, the value of an empty journal; and a run id whose read gives no answer no longer
  falls back to the unit's last 400 lines (only an id that answered with no lines does). The Updates card catches it
  once, in `main`, and prints one line, `update status not read: <the read> gave no answer`, with exit 3 and no status
  line, finding or button. `update-retry` names no step from a journal that gave no answer.
- Why we had to change: when journalctl failed or timed out, the card printed its failed finding without a Retry and
  exited 0, and the engine took that run's buttons, none, for the open case: a case a person had opened on the finding
  lost its Retry ("this fix has changed"). A silent id read also fell back to the unit's last 400 lines, which can hold
  an older run's failed step, and the card offered a Retry for that step.
- Original design was wrong because: the reader gave silence the value of an empty answer, so every caller read "not
  asked" as "nothing there". The first fix carried a "no answer" value per read to every place that used the read (a
  state per read, a card line and a note each), and each of three reviews found another place that turned it back
  into a default: the build grew from +127 to +740 lines, with an engine change that was needed only because the card
  still printed the finding without its button on exit 3. A design check found the per-read shape was what kept
  producing findings: with a reader that raises and a card that prints one line, no "no answer" value reaches any use
  site, and the engine already leaves an open finding, its case and its fix code as they were after an exit-3 run that
  prints no finding.
- Lesson: a reader that gets no answer raises, so no caller can take the silence for an empty answer. A card that
  can't vouch for a run prints no finding it can't back with its buttons: one line naming the read, and exit 3, rather
  than as much as it can, since a finding printed without its button voids an open case's fix code. Carrying a "no
  answer" value per read to every use site is a state per read, and each use site that forgets it is the next finding.
  This sharpens 2026-11-01 (exit 3) and 2026-11-11 "A silent source waits".

## 2026-11-17 A word that stands for the fleet is resolved by the server
- Changed: `/api/tools` (and so `hk list` and `hk list --json`) gives a tool's `hosts` as a list of host names for a
  tool whose tool.toml says `host = "any"`, as it already did for `"all"` (`Engine.inventory`). Before, those tools
  carried the string `any`, and each client had to turn it into hosts. `Tool.hosts == "any"` stays inside the server,
  where the engine, the safe list, the cases and triage use it. `hk list` still prints a string if a server sends one.
- Why we had to change: the page's Run form read the letters of `any` (a pick of `a`, `n`, `y`) for journal, reboot,
  unit-restart, unit-status and update-retry. The first fix mapped the word in the page, from the last status, when the
  row was built. A review reproduced two states where that stays wrong: the page's first status read fails while the
  tools load (the row says "Runs on no host."), and a host joins the fleet while a page is open. In both the page
  kept the row, because `loadTools` keeps an element whose `/api/tools` entry is unchanged, and the status' hosts
  were not part of the entry. Only a reload cleared it. `hk list` printed the word, and the terminal view (an
  unmerged branch) had its own mapping from the status.
- Original design was wrong because: the word means "the fleet's hosts", and only the server knows the fleet, yet
  every client was left to resolve it, each from a different source at a different moment (the tools list, the status,
  a status read at Enter). A second copy of the mapping in a client can disagree with the first, and a cache keyed on
  the tool's entry cannot follow a list that is not in the entry.
- Lesson: a word that stands for a part of the server's state is resolved by the server and sent as data. The
  tool's own entry then changes when the fleet does, so a cache keyed on it follows, and no client holds a case for
  the word. This is 2026-11-03 "a finding's class and 'needs you' are fields, set once at the source", for a host
  list, and the first fix here was the second copy that lesson warns about.

## 2026-11-17 A word that is the user's comes from the page, not from by_hand
- Changed: tool.toml gained `page_only = true` (needs `changes` or `needs_confirm`, never `auto`). `Engine.run_now` and
  `run_from_finding` take a keyword `page`, False unless given, which `/api/run` sets from `who == "page"` (the
  configured login on a `page_devices` device) and from nothing in the request; a `page_only` tool refused without it
  (`ValueError`, a 400, exit 2 from `hk`) before its arguments are read, and for such a tool the door ignores
  `person_only`'s `by_hand`. `fix_tools`, `_check_fix` and `CaseBook.offered` leave it out, as for `person_only`.
  `/api/tools` and `hk list --json` give `page_only`; `hk list` says `page only`; a proposal's review says it; the
  terminal draws a button of such a tool as `(only on the page)`, as `hk run` would be refused.
- Why we had to change: a site tool records the user's own word (an answer to a question another agent session waits
  on), and that session reads the record as the user's. `person_only` could not keep an agent from writing it: its
  door asks `by_hand`, which every `hk run` sends, and an agent session's `hk run` carries the CLI token like the
  user's own terminal does. It also refused the one place the word is given, a button in a card's detail view (neither
  `by_hand` nor a finding's).
- Original design was wrong because: `person_only` told "a person" from "not a person" by a flag the caller sets
  (`by_hand`), and every `hk run` sets it. The server already knew who asked (`_user`: the page's identity or
  the CLI token) and `person_only` did not use it. The first reading of "the user's own word" (the 2026-11-13 lesson)
  stopped at the request; the request is the caller's to write, and who sent it is the server's to know.
- Lesson: a word that is only the user's is told by who asked (the channel only the user has), never by a flag the
  request carries or by what it lacks. Mark the tool that records it, check the marker at the one door every run that
  can reach it passes (a scheduled run and the Resolve check never can), and default the keyword that opens the door to
  closed, so a caller that forgets it is refused. A door this way is no wall against a process that can use that channel
  itself (a root process on the host): say so where the door is described. Sharpens 2026-11-13 "The no-restart list is
  asked at the one door..." ("By hand" is said by the request that is the user's own word).
- Superseded in part 2026-12-13: the `person_only` half. A turn's `hk run` of a `person_only` tool (the reboot) passes
  the door as any `hk run` does, and the permission mode judges the command ("An Allow on a command's text can't be bound
  to a run: one gate judges the command"); the `page_only` mark stands as written here.

## 2026-11-17 A word leaves the held list when Claude Code says it started it
- Changed: housekeepd reads one `command_lifecycle` frame, state `started`, for a uuid it gave one of its lines (probed
  on 2.1.326, 2026-11-16; undocumented as far as we found). Once a process has sent one, only the lines it started leave
  the held list (`unseen`), at the first `init` or `result` after their `started`: the `init` of the turn a line begins,
  or the `result` of the turn it was folded into at a tool result. A word queued at a `result` stays until its own turn
  starts; a background task's own `init` takes none unless one of our started lines is still waiting (no run showed
  that); at a process's end a line it started and hadn't left goes again behind the caution only when the process had an
  `init` and no good or limited `result` had closed a turn (a limit's end that closed no turn leaves it to the session
  the retry resumes; one that closed a turn sends it again bare, with what was never started: a repeat, never a loss),
  and a line it never started goes bare, with its typed mark; a limit's end sends a never-started line at once, as it
  does the outbox, where it dropped it. The limit path was not probed: no run reached a refusal. A process that never
  sends `started` keeps the old rules exactly: the oldest held word leaves at each `init`, all of them at a `result`,
  and after an `init` all that is left goes behind the caution. No capability is checked, and the `queued`, `completed`
  and `cancelled` states are not read.
- Why we had to change: the old rules were a guess at what the CLI had taken, from the edges of its turns, and the probe
  showed where the guess was wrong. A word queued 18 and 29 ms before a `result` (two probe runs) is not covered by it,
  and one written 2 s before a text-only turn's `result` was queued the same way and began its own turn after it: the
  `result` cleared it, so a crash, or a daemon killed outright, before the word's own turn began lost it (the "ends"
  half of the limitation then named "A reply can be lost if a restart lands the moment a turn starts or ends around
  it"). A background task's own turn brings an `init` with no line of ours (a real run on 2.1.326: two `init`s, one
  `started`), and the old rule would take the oldest held word at it (nothing was held in that run). And after a crash
  every word left went untyped behind a caution, though the CLI had never started some of them.
- Original design was wrong because: it was written when the lines carried no id and the CLI said nothing of each one
  (2026-11-05, "A write to a pipe isn't delivery"), so it could only guess from turn edges; when the lines gained ids
  for the Stop (2026-11-14) the CLI's per-line frames came with them and were left unread, as the design said.
- Lesson: when the other program states per message, by the id you gave it, what it took, read that statement (only the
  state you need, matched by that id) in place of the guess from its turn edges, and keep the guess for a program that
  says nothing. Let the statement's own arrival switch the rule, not a capability: `msg_lifecycle_v1` is listed only
  with the `init`, after the first `started`, and promises no frame for every line. Taken is not saved: `started` comes
  95 to 384 ms before a line that begins its own turn reaches the transcript (80 to 95 ms for one folded into a turn
  under way; a SIGTERM at the line's `started` or `init` saved it sooner, 7 to 60 ms), so a hard kill between them still
  loses it (the same 2026-11-05 limitation, narrowed to that window), and "is it on disk?" is never settled from another
  program's timing. This sharpens 2026-11-05 "A write to a pipe isn't delivery".

## 2026-11-17 Compare where both sides already use one name
- Changed: the Updates card's pending-reboot check on a pacman host (`hktool.pending_reboot`) no longer asks
  `pacman -Q` for the running kernel's package and turns that package's version into a release. It compares
  `uname -r` with the kernel folders in `/usr/lib/modules`: a folder holding `modules.order` is a kernel, its name is
  the release, its `pkgbase` text its kind. `hktool.kernel_package` and the three version and name patterns are gone,
  and the check asks no command. Two rules of the note change with it: a missing running-kernel folder now means a
  reboot is pending when another kernel is installed (the design said a missing folder never did; with none
  installed it reads "nothing pending"), and the note names a release where it named a package version (with an
  Arch Linux ARM kernel's `-rpi` tag, which the version leaves out). With the running folder gone and two kinds
  installed, the note names the newest of each, joined by "or". `hktool.version_key`, which apt's `/boot` rule shares,
  now ranks a release candidate (`-rc`) below its final release; `sort -V` ranked it above, so an apt host running the
  final release with its rc still in `/boot` got a false note naming the rc.
- Why we had to change: every review round of the pacman route found another case where one of its two guesses
  failed: which package is the running kernel's (a kernel by another name, Provides, `linux-lts` on a host with no
  `linux`), and how that package's version reads as a release (the tag a version leaves out, an x.y.0 release). What
  an operator saw: an lts-only host without kernel-modules-hook was the card's one line until its reboot; a host with
  two kinds got a note for the other kind, false if the boot loader's default entry is the kind that runs (the card
  does not read it), or named the wrong kernel; a self-built kernel beside the stock package got a note for the stock
  kernel on every run, false if the loader boots the self-built one; a container was the one line for good.
- Original design was wrong because: it asked one program for a name in its own terms (a package and its version) and
  translated it into another's (the kernel's release), which holds a rule per packager, while the place where both
  already use the same name (the modules folder, named by release, its files the package's) was read only for a hint.
- Lesson: when a check compares what runs with what is installed, find the place where both already carry one name,
  and compare there. Translating one program's name for a thing into another's holds a rule per packager, and each
  packager not yet seen is the next finding. Found by a step back after the second fix round (RULES, "Step back when
  findings repeat"), not by a third round.

## 2026-11-17 One translation where no place shares a name
- Changed: on a pacman host, between a kernel upgrade and the reboot, the CVE watch asks the tracker about the running
  kernel at its own version (`hkinv.replaced_kernel`): the folder kernel-modules-hook keeps names the kind (`pkgbase`),
  the one installed package of that kind is the package, and the version is the release less the kind's ending with a
  first release's `.0` dropped. Before, the card named "the running kernel" Not asked and asked the tracker about the
  installed kernel, which doesn't run, and the kernel's package lost its running mark.
- Why we had to change: a known-exploited kernel bug fixed by the upgrade read as fixed while the old kernel still ran
  (the tracker's `linux` groups hold one, fixed in 6.19.12-1), and hosts run weeks and several upgrades between reboots;
  the push for a known-exploited bug needs the running mark.
- Original design was wrong because: it took the package that owns the running kernel's file for the running kernel,
  which holds only until an upgrade replaces the package; pacman keeps one version installed, where dpkg and rpm keep
  each kernel's package beside the others.
- Lesson: "Compare where both sides already use one name" holds where such a place exists. Where none does (the tracker
  speaks only package versions, the host only a release), translate once: in one function, only for the packagers the
  other side covers (the tracker files groups only for the distribution's own kernels, built from one package recipe),
  naming whatever it can't place as not asked, and erring toward showing a finding rather than hiding one.

## 2026-11-22 A success can carry a decision, so the update run's notes are read on every run
- Changed: the Updates card reads `update.service`'s last run on every run, not only a failed one (by the same run id
  and `read_journal`), and shows each line of one fixed shape as a plain `note` finding keyed `update-note:<text>`: with
  the colour codes out, two spaces, `note`, one or more spaces, the text. The shape is a new contract with the site's
  update scripts (README "The update run's notes"). A script prints what the card shows on its own, a pending reboot,
  in another word (`  reboot   ...`), so the card holds no rule about a note's words. A notes read that gives no answer
  makes the card print the rest as usual and exit 3; a read that a failed run's steps or a stale run's `--detail` log
  needs still makes it one line, as before.
- Why we had to change: the scripts' own rules held things back and said so only in their journal's summary (a new
  major version of a tool not installed, firmware only reported, config files left to merge), and the card read a
  run's journal only when the run failed, so a person was never told what the rules decided not to install.
- Original design was wrong because: it took a run's journal as evidence for a failure only, as if a run that worked
  had nothing to say; a job that decides by rule not to do something ends in success and still leaves the person
  something to know. Its summary already marked such lines with a word (`note`), but nothing read the word.
- Lesson: when a job decides by rule not to do part of its work, it says so in a fixed shape that its watcher reads on
  every run, success or not, and the watcher shows it where it informs without pushing or asking. The kind of each line
  is a word of the shape, set by the writer (`note`, `reboot`, `FAILED`); the reader never tells kinds apart by matching
  the words a person reads, so what the watcher already shows by itself (a pending reboot) gets its own word at the
  writer rather than a filter at the reader. This is 2026-11-03 "fields, set once at the source", for a line a script
  prints. It narrows 2026-11-16 "A reader that can't answer raises, and a card prints no finding it can't back with its
  buttons" in one place: a read made only for the notes, which no button follows, leaves the rest of the card printed.

## 2026-11-23 A disk has a third limit, said only in its filesystem's options
- Changed: `host` keeps a mount's own options apart from its filesystem's (`Mount.opts`, `Mount.super_opts`). A
  filesystem whose own options say it is read-only or shut down, in the words the comment above `RO_ON_ERROR` counts, is
  a `fail` finding `readonly:<mount>`, one per filesystem; the card's disks entry names it first ("/data read-only",
  "/data shut down"), and a measured one stays measured, so its fill finding and samples go on. Which options count is
  the rule in the comment above `RO_ON_ERROR`, each type with its kernel source line; what the mount table can't show
  was the deferred entry in docs/limitations.md, part of which the next entry's change reads (an f2fs's flag, an XFS's
  stat(), a FUSE mount whose connection is gone). Probed on a 7.0 kernel (loop and device-mapper devices in a container,
  2026-11-23): btrfs's forced `ro`, ext4's `emergency_ro` and `shutdown`, and a shut-down XFS; the rest is read in the
  kernel sources.
- Why we had to change: a filesystem the kernel stopped under a writable mount got no word on the card. Where the stop
  showed as a plain `ro` (btrfs, vfat, ext4 before d3476f3dad4a) the tool left that mount out, and its fill finding
  resolved;
  an ext4 that showed `emergency_ro` stayed measured and silent (the deferred entry in docs/limitations.md, first
  written 2026-11-07, due at the next change to the host tool: this one).
- Original design was wrong because: `read_mounts` joined the two option sets into one field, and the tool skipped any
  mount whose joined options held `ro`. Only the filesystem's own set shows a stop; a mount's own set says how that
  mount was mounted. Joined, a stopped btrfs read like one mounted read-only on purpose. The first version of this
  change (20fcf82) then counted a plain `ro` for every type, so erofs (read-only at mount, fs/erofs/super.c) read as
  stopped; the change then counted it only for the types whose own error code sets it.
- Lesson: before a sign counts as a stop, list every path that sets it (an error, a refusal at mount, a deliberate
  remount, an emergency remount), per type, from that type's source, and say which paths count: one sign can come from
  several of them, and a rule made from the path you had in mind also counts the others. Probe the real kernel before
  settling the rule: the words differ by filesystem and by kernel release, stable updates included. Keep each source's
  answers in its own field ("one field, one meaning"): a join of two sources hides which one said a thing. A check of
  whether a disk takes writes should look at every way the kernel refuses them (space and inodes, "A disk has two
  limits", 2026-11-07, and a stopped filesystem), and say which ones it can't see yet and which it sees but doesn't
  count.

## 2026-11-23 A caught error can be the answer, and a state that breaks a key's promise gets its own key
- Changed: `host` reads two stops the mount table doesn't show, and only where `stop_of` reads none there: an f2fs whose
  checkpoint error flag is set (0x8 of `/sys/fs/f2fs/<name>/stat/cp_status`, `<name>` the kernel's name for the device:
  the one the link `/sys/dev/block/<major:minor>` names, or, where the kernel has removed the disk and the link with it,
  the last part of the mount's source, which is usually that name) is "stopped", for an off-limits mount too, and an XFS
  whose mount point answers stat() with EIO is "shut down", never asked of an off-limits path. Both raise the existing
  `readonly:<mount>`, and a measured one stays measured (an off-limits one is never measured, as before). A mount the
  card measures whose statvfs answers ENOTCONN (a FUSE mount whose connection is gone, its daemon stopped or cut off by
  the kernel; the types `SKIP_FS` lists, a mount read-only on its own and an off-limits path are never asked) is a new
  `fail` finding, `unread:<mount>` ("is not connected: what serves it has stopped or was cut off, so nothing on it can
  be read or written"; the key this day's entry "A call the kernel can hold past a kill is made by
  a child the caller can leave" gave it), named first among the red entries of the card's disks line, with the stopped
  ones; a statvfs failing with any other error left the mount out without a word, as before (that entry made it a `warn`
  under the same key). Probed on a 7.0 kernel (loop and device-mapper devices and a FUSE mount in a container,
  2026-11-23): on fresh, healthy mounts the XFS stat() left the block device's counters unchanged (the f2fs flag, a
  sysfs file, was not measured), and on a stopped one the kernel source says neither reads the disk; the f2fs read by
  the source's name is from the kernel source only (a removal needs a module load).
- Why we had to change: after a write error or a shutdown that stops it an f2fs refuses every write while its mount
  table line shows no stop (that shutdown also turns discard off, which is no sign) and its stat(), statvfs and readdir
  stay a healthy one's, so the card said "disks ok" for good; a shut-down XFS's line and statvfs stay healthy too; and a
  FUSE filesystem whose daemon died left the card without a word, its fill finding resolving (the change before wrote
  that down as deferred, as the entry "A mount the host tool can't read"; this one reads part of it, and a FUSE mount's
  fill finding still closed after it: this day's entry "A key a tool could not look at is said for that key, and holds
  only its own finding" holds it).
- Original design was wrong because: `collect_disks` caught every error from statvfs and read it as "nothing to
  measure", though ENOTCONN is the kernel's own lasting answer that the connection to the program behind the mount is
  gone (ECONNABORTED for a read in flight when it went: the daemon stopped, or the kernel cut the connection off, on a
  request timeout or an abort under `/sys/fs/fuse/connections`); the change before read a stop only from the mount
  table, where these stops leave nothing; and the f2fs flag was first found only through the link
  `/sys/dev/block/<major:minor>`, which the kernel removes with
  the disk, so it was missed in the case the stop is for (found in review: the flag file stays until the unmount, under
  the kernel's name for the disk, which the last part of the mount's source usually is).
- Lesson: before a reader drops an error it catches, ask whether that error is the lasting answer about the thing it
  read; if it is, it is a finding of its own, and only a lasting answer is a fail of this kind (in this day's later
  entries' levels: no answer, or ENOTCONN, or ECONNABORTED for a read in flight when the connection went; any other
  errno warns): a FUSE daemon passes its own errors through (probed: EIO, ENOSYS, EACCES), so an error from a live
  daemon says only what was seen. One that passes on an ENOTCONN of its own backend can't be told from a cut connection
  (not probed whether a real one does), so the finding says only that what serves the mount has stopped or was cut
  off. Where the shown state says nothing of a stop, read the flag the kernel itself tests before it refuses a write,
  after listing every path that sets it (the lesson before this one), and never infer a stop from what fails; find it by
  a name that outlives the disk, as the disk's removal comes after the stop. A state that reads like a finding's but
  breaks what that finding's readers rely on (`readonly:` promises that a measured filesystem stays measured; a mount
  whose connection is gone can't be measured, as its reads fail too) gets a key of its own (`unread:`): reusing the key
  would make it say what isn't so.

## 2026-11-23 A key a tool could not look at is said for that key, and holds only its own finding
- Changed: the tools' status block has a new line, `unknown [<key>] <why>` (`hktool`'s `Report.unknown`): "I could not
  look at this key". `blocks.parse` reads it into `Parsed.unknown` (`{key: words}`), never a finding and never a bad
  line, and `web/md.js`'s `parseStatus` reads it the same way (the parity test holds them alike) and draws nothing for
  it; the terminal draws from `parse()`, so it shows nothing either. A line with no key is a bad line, as before. The
  engine asks it at the two places that act on one finding's absence, through one function, `_could_not_tell_about`,
  beside `_could_not_tell`: `_apply_ok`'s close of a missing finding skips that one row (no miss counted, its streak not
  moved, no close), and a Resolve check on it answers `unknown`, "<tool> on <host> could not tell: <why>", and leaves
  the case open; when a scheduled run superseded the check, the line is read from the stored output that path already
  parses. A finding printed under the same key is that finding, and the line is ignored for it; a key with no open row
  opens nothing; the run-wide readers of "could not tell" (a group's members, the CVE watch's old-form items, the
  inventory's rows) stay run-wide and ask the run's own answer alone; every other finding of the run counts as on any
  whole run. The line holds a finding's own key: a group's key holds the group's row, and its members with it, when the
  run prints none of them (a run that prints one makes the group a printed finding, whose unprinted members follow the
  run-wide answer alone); the key of one member of a group holds nothing (no shipped tool prints one). The host card is
  the first to print it: a mount it could not read gets `unknown` for its `disk:` and `inodes:` keys, and, for an XFS
  that got no answer, its `readonly:` key too (the next entry).
- Why we had to change: a mount the host card could not read was left out of the run, so an open "disk at 96%" finding
  on it counted two misses and closed, with a "Resolved" where it had pushed, though nothing was read (the core's
  deferred entry "A mount the host tool can't read", 2026-11-23, built and removed by this change). The only "I could
  not look" a tool had was exit 3, for the whole run; a FUSE daemon that hangs or dies stays so until someone acts, and
  exit 3 for that long would keep every other finding of the card from closing and answer every Resolve on a finding it
  did not print "could not tell" (the 2026-11-11 lesson "Reachable means beyond loopback or published by a tunnel": a
  lasting "could not look" is no exit 3).
- Original design was wrong because: "I could not look" had one size, the run (exit 3, `_could_not_tell`), while a
  card's reads fail one at a time. A read that failed had to hold the whole card or say nothing, and to an engine that
  closes on absence, saying nothing reads as "gone".
- Lesson: where a record closes on its absence, a source that reads several things says "I could not look" for each
  thing it could not read, keyed as that thing's records are, beside the run's own answer, and every reader of one
  finding's absence (the close and the Resolve check) asks the two together through one function, while the run-wide
  readers ask the run's answer alone, refining the 2026-11-14 lesson "One answer says whether a run can vouch for an
  absence". The thing that could not be read holds its own records alone, and the rest of the run counts as whole. It is
  2026-11-06 "A check fails the part it guards" per key, and it narrows 2026-11-01's exit 3, and 2026-11-11 "A silent
  source waits, whichever way its answer would have moved a finding", for a state that lasts (as 2026-11-11 "Reachable
  means beyond loopback or published by a tunnel" did): exit 3 stays for a source that fails for a run or two. The line
  is a new word of the status block, so the tool library, the parser, the page's copy of the parser and the engine
  learned it in one change (2026-11-06 "Status fence words are an API").

## 2026-11-23 A call the kernel can hold past a kill is made by a child the caller can leave
- Changed: `host` reads each measured mount's fill through a child process of its own (`ask_fill`: the tool's own
  interpreter, `sys.executable`, `-I -S -c <ASK> <mount point> <major:minor>`, through `hktool.run_cmd` with
  `DISK_READ_S`), all mounts side by side, never in its own process. A child that gets no answer in time is left behind,
  and each run first reads the process table (`waiting_asks`): a process of the tool's uid, begun at least `DISK_READ_S`
  before the run, in the tool's mount namespace, running the tool's own interpreter file (the kernel's links `ns/mnt`
  and `exe`, read with readlink and never followed), whose arguments are exactly an ask's, is an ask still waiting on
  that path and major:minor, so that mount is not asked again and reads "no answer" at once. A mount that did not
  answer, answered ENOTCONN, or answered another error is one finding, `unread:<mount>` (a `fail`, a `fail`, a `warn`),
  and its `disk:` and `inodes:` keys (an XFS's `readonly:` too, when it got no answer: an XFS mount point is stat()ed
  only after its own read answered, an error included, as a stat of a hung mount would hang the tool; one the tool could
  not ask is not stat()ed either) are printed `unknown` (the entry before), so their open findings hold. This day's
  `disconnected:<mount>` ("A caught error can be the answer…") was renamed `unread:<mount>` before it shipped (merged,
  never pushed or deployed, so no stored state had it): under two keys, a hung daemon that is killed would go from a "no
  answer" case with a "Resolved" push to a new "not connected" fail; under one it is one case whose words change. Only a
  mount the tool could not ask at all (no child started, another exit status, or text that isn't the child's) makes the
  run exit 3. `SKIP_FS` gained `nfsd`, the NFS server's control filesystem, which answers zeros (read on a real host,
  2026-11-23: f_blocks, f_bfree, f_bavail, f_files and f_ffree all 0) and would have cost a child every run.
- Why we had to change: a FUSE daemon that stopped answering froze the whole host card, and a mount the card could not
  read closed its open fill findings as "Resolved" (the deferred entry "A mount the host tool can't read", 2026-11-23,
  built and removed by this change). Probed on a 7.0 kernel in a throwaway container (2026-11-23): a statvfs request the
  daemon has read and never answers keeps its caller in the kernel past SIGKILL (`fs/fuse/dev.c` `request_wait_answer`:
  a request already taken falls to an uninterruptible wait). In a thread of the tool, the tool's process could not exit
  (`Z[D]`, not reaped, after SIGKILL too), the runner's wrapper waited on it with no limit (`end_group`'s
  `proc.wait()`), and every minute left one more unkillable process of about 25 MB. A queued request ends at a kill, so
  there each run only timed out at 30 s, with nothing on the card updating.
- Original design was wrong because: the tool made, in its own process, a call the kernel can hold past a kill, and
  took the runner's timeout for its bound; a timeout bounds only what a kill can end. The plan first written for the
  fix (a thread per statvfs and an exit that doesn't join it) works only while the request is still queued (probed).
- Lesson: a call that can block in the kernel past a kill (a request to a FUSE daemon; any call that waits on another
  program in the kernel) is never made in a thread, whose process then can't exit: it is made by a child process the
  caller can leave. A thread may wait on the child, with a bound (`run_cmd`'s); the child that doesn't end is left
  behind, until the daemon answers or dies, or the kernel cuts the connection off (`fuse_abort_conn`: from the source),
  and a later run reads it from the process table and asks no second time (a run begun within `DISK_READ_S` of the ask
  excepted, below). The kernel keeps that state, so nothing is stored. One read of the mount stays in the tool's own
  process: an XFS mount point's stat() (the shut-down check), made only after that mount's own child answered, so a hang
  that begins between the two is not guarded (rare). Tell the child by what the kernel sets, never by its name or its
  arguments alone: its uid (the owner of `/proc/<pid>`), its binary and its mount namespace (the links `exe` and
  `ns/mnt`, read with readlink and never followed: a stat() through `exe` is the getattr of the filesystem the binary is
  on, which may be the hung one, where readlink calls no filesystem; v7.0.14 `fs/proc/base.c`), each stopping one kind
  of process: another user's has another uid; a setuid program has the uid when it is root's, and runs its own file,
  which no other user can change for a root process; a container's root has the uid and may run a file of the same path,
  but has a mount namespace of its own. None is enough alone: an ordinary user can point their own process's `exe` at
  the interpreter (kernel/sys.c `prctl_set_mm_map`, in a user namespace of their own: from the source, not probed) and
  shares the host's mount namespace, so for them it is the uid that stops it (a root program that runs our interpreter
  with a user's arguments is root-equivalent already). Add its exact arguments (they carry what names the thing it waits
  on beyond its path, the major:minor, so a new thing at the same name is asked) and an age no live ask of a run beside
  it reaches ("A record is matched on all that names its owner", 2026-11-11). The first version matched on the process's
  name and its arguments, text any user can write: a setuid program started through a symlink named like the
  interpreter, with the ask's arguments, passed both, and made any measured mount read "no answer" (found in review,
  probed). The age test is the exception to LESSONS.md's "never told apart by when it began" for a process you start:
  every run's ask of a mount has the same arguments, so nothing in them tells a run's own live child from an earlier
  run's stuck one, and a live ask lives milliseconds where a stuck one lasts as long as its daemon holds it; its cost is
  that a run begun within `DISK_READ_S` of a stuck ask asks again and leaves one more child, and that the first run
  after an upgrade of the interpreter's file (its link then reads "... (deleted)") or a restart into another mount
  namespace (housekeepd's own unit sets none) does not recognize the stuck one and leaves one more, once; a stuck ask of
  another interpreter file is not recognized either. Read the table by what can't block (the stat file, the owner, the
  two links) and a command line only of a candidate: a command line's read takes the process's memory map and can wait
  behind a process stuck in it (`get_mm_cmdline` in `fs/proc/base.c` reads through `access_remote_vm`, which takes the
  map's lock with `mmap_read_lock_killable`, `mm/memory.c`, v7.0.14: from the source, not probed; the wait is killable,
  so at worst a run times out). It is 2026-11-05 "A process that has finished its job still gets a deadline" for a call
  no deadline can end: the deadline bounds only the caller's wait, and the child is left. One key for one thing that
  could not be read, whatever the cause: a cause that changes is one case.

## 2026-11-23 A marker paired with a cut name is cut at the same place, and an unknown trend is said per key
- Changed: the host card writes a new metric, `disk_gap.<slug>` (1), each run for each mount it measures but could not
  read or could not ask (an `unread:` one at any level, or one it could not ask), and `disk-trend` reads those names
  with a sample in the last 15 min (`FRESH_S`). Such a filesystem is not judged, its history is not asked, and the run
  prints `unknown [disk-fast:<slug>]` for it (2026-11-23 "A key a tool could not look at is said for that key"); once
  its gap sample is older the spell has ended and it is judged as any other. Two cases that made `disk-trend`'s whole
  run exit 3 now print that line too, with exit 0: a filesystem at 80% or more whose samples stopped while the card
  reports (the line lasts while its last sample is in the 6 h window; after that nothing is printed and its finding
  closes), and a live one at 80% or more with under 4 h of samples. Exit 3 stays for the API not answering, the card
  not reporting, and a history that can't be read.
- Why we had to change: `disk-trend` reads the host card's `disk_pct` samples, and an unread mount writes none. For one
  last at 80% or more `disk-trend` made its own runs on the host exit 3, but only while that last sample was in its 6 h
  window; then an open "fills in about N h" closed as "Resolved" though nothing was read (the deferred entry "A
  `disk-trend` finding of a mount at 80% or more that the host card can't read closes after 6 h", built and removed by
  this change). The two exit-3 cases also held every other `disk-fast:` finding on the host for up to 6 h
  and 4 h: on 2026-11-16 one throwaway mount that went at 97% made 36 runs in a row exit 3. The name's length came
  up before the build: `Report.metric` cuts a metric's name at 64 characters, so `disk_pct.` keeps 55 characters of a
  slug, and the first sketch's `disk_unread.` would keep 52. For a longer slug (530 of one host's 1533 `disk_pct` names
  are at the cut, throwaway mounts under deep paths) the `unknown` line would name a key 3 characters shorter than the
  open finding's, and the finding would close after all; a test with short names passes either way.
- Original design was wrong because: "this filesystem's trend is unknown" was said for the whole run (exit 3) while it
  is a fact of one key that can last hours, which the 2026-11-23 lesson already says is a line per key; and the only
  sign that a mount was unread was the absence of its samples, which looks the same as a mount that went away.
- Lesson: a reader that must tell "not read" from "gone" gets a sign of its own from the writer (a marker per thing, each
  run), never infers it from a missing sample. Where a format cuts names at a length limit, a marker meant to meet a
  record on their shared part cuts that part at the same place: give the two families names of the same length (or cut
  the shared part before the family name goes on), and test with a name past the cut, through both readers. A trend
  that is not known for one key (too short, gone near full, not read) is an `unknown` line for that key, not a
  whole-run exit 3: exit 3 is for a source that failed for the run.

## 2026-11-23 A stored name keeps things apart and whole: kept where it reads back, hashed where it can't
- Changed: the host card names a mount's `disk_pct.`, `inode_pct.` and `disk_gap.` metrics by `metric_name(mount)`,
  which replaces `slug()`: `root` for `/`; the slug (each run of characters other than ASCII letters and digits one
  `_`, the ends trimmed) where it is not `root`, `/` and the slug with each `_` read as a `/` give the path back, and it
  has at most 54 characters; else the slug cut to at most 45 characters, a `-`, and 8 hex digits of the SHA-256 of the
  path. A mount whose path holds any character but ASCII letters, digits and `/`, whose slug is over 54 characters, or
  that is `/root` gets new metric names once, at the upgrade; every other keeps its own (on one fleet's read only
  mounts with an `_` in their paths changed). `disk-trend` takes a name as it is: it shows `root` as `/` and turns no
  other name back into a path.
- Why we had to change: the slug folded each run of characters other than ASCII letters and digits into one `_`, and
  `Report.metric` cut a name at 64 characters, so two mounts could write one name: `/srv/a-b` and `/srv/a/b`, `/` and
  `/root` (and `/--`: all `root`), or two long paths that agree past the cut. While both were measured the parser kept
  the last value per name, so one mount's fill never reached `disk-trend`, with no word; measured at different times,
  their samples joined one series, and a slope through points of two filesystems most likely opened a false "fills in
  about 0.1 h" once (no push of its own; a daily digest listed it once). About a third of one host's 1533 `disk_pct` names were at the cut, throwaway
  mounts under deep paths. The entry before this one matched `disk_gap`'s family length to `disk_pct`'s so the two met
  at the cut; `inode_pct.` still cut one character sooner, so a long mount's three families did not carry one name.
- Original design was wrong because: a slug is a display clean-up, and as a key it makes many inputs one, which
  2026-11-11 "A key is one-to-one" already ruled out for keys made from outside text; the format's length limit then
  folded more, and matching two families' lengths at the cut only moved the fold. Keeping the slug for every path of
  ASCII letters, digits, `/` and `_` (which would have renamed nothing on the fleet) still leaves `/a_b` and `/a/b` one
  name: a name that writes both `_` and `/` as `_` can't tell them apart, so one of the two kinds has to change. The
  `_` kind is the smaller. On the one host where it matters, renaming the paths with an `_` changes 28 of its 36 names;
  leaving the `_` as it is and writing the `/` another way changes every path with a `/` past the first, 34 of 36, the
  28 among them. A name can't hold a long path whole either, so past the limit only a hash keeps two long paths apart,
  and a hash makes a shared name unlikely, never impossible. Two names meet where a reader puts them together:
  `disk-trend`, over the names with a sample in its 6 h window (a false trend), and the store, which keeps a name's
  series for a year (`hk history` reads any span). Two of n hashed names share a hash with odds about n² / 2³³, so 8
  hex digits. For scale, that host's own `disk_pct` names in the store (the old names, so a guide, not a bound):
  about 1,090 in its busiest 6 h (nearly all throwaway mounts of tests), about 1 in 7,000 at that n; 1,533 in all,
  about 1 in 3,650.
- What was keyed by the old names, and its fate (2026-11-05 "Replacing a thing also replaces who owns what was keyed
  to its name"): the stored samples of a renamed mount stay under its old name until the store's keep times end them
  (`hk history` reads them so) and don't join its new series; one exception is below. `disk-trend` reads 6 h, so a
  renamed mount has under 4 h of history for 4 h (at 80% or more it prints `unknown [disk-fast:<new name>]`, below it
  nothing), and an open `disk-fast:<old name>` finding is held while its last sample is in the window, if that was at
  80% or more, then closes. A `disk-fast:<old name>` key held in the store (a safe-list entry, an Expected item) stops
  matching; the fleet has none. The host card's own findings (`disk:`, `inodes:`, `unread:`, `readonly:`) are keyed by
  the whole path and keep their keys. `disk-trend` is the only code that decides from these names; `hk history` and the
  raw card show them when asked, and so do `disk-trend`'s own lines and the card's metrics block in the page's kept
  output; the page charts only names a chart block lists, and no tool's chart block lists these.
  - The exception is a name that two mounts shared on master and one keeps. Its series goes on with the keeper's fill,
    so the renamed one's open `disk-fast:` finding under it is judged on the keeper's trend and closes once that makes
    none, though the renamed mount may be as full as before. And the keeper's 6 h window holds the name's samples from
    before the upgrade, each run's last value written under it (in path order, so often the other mount's: `/root`
    sorts after `/`, `/srv/a_b` after `/srv/a/b`); where those sit below the keeper's own fill, its series steps up,
    and for up to 6 h `disk-trend` can print a false "fills in about N h" for the keeper where it is at 80% or more
    (reproduced in review with the real card and `disk-trend`: a `fail`).
  - No alias: it would need each mount's old slug, the many-to-one map this change removes, written beside the new name
    for the 6 h of the one reader's window, to save 4 h of trend on the renamed mounts. So deploy the upgrade with no
    `disk-fast:` finding open and with no host measuring two mounts that share an old name, instead.
- Lesson: a name built from outside text for a format with its own alphabet and length (a metric's name: ASCII letters,
  digits and `_.-`, cut at 64) keeps its readable form only
  where that reads back to its one input and fits whole beside the longest prefix its writer puts before it (the family
  name here); every other input gets a form the readable one never takes (a mark it never holds, then a hash of the
  whole input). A hash makes a shared name unlikely, never impossible: size its digits from the most names that can meet
  in any one place (a reader's window, the store's years), and write the odds down with what was counted. Test it by
  enumerating a small alphabet's inputs, and long ones around the limit, through the format's own writer and parser. Of
  two kinds of input the old form folded together, rename the smaller kind, counted on the real inputs.

## 2026-11-23 A success that holds no measurement is "could not measure", and a refusal that answers as one is told by the kernel's own rule
- Changed: the host card's `unread:<mount>` (its definition in the README: a mount the card measures but could not read)
  gains a fourth shape: a mount whose fill read (statvfs) answers 0 bytes used and 0 available, which the card dropped
  before (`used + available > 0` was the rule that kept a fill). It is a `warn`, for every type, in words that say only
  what was read ("could not be measured: its fill (statvfs) answers 0 bytes used and 0 available, so its fill is not
  known"), with `unknown [disk:<mount>]` and `unknown [inodes:<mount>]` so the mount's open findings hold, and a
  `disk_gap` sample, so `disk-trend`'s open `disk-fast:` finding holds too. Which mounts the card measures changes in
  one place: a FUSE mount (`fuse`, `fuseblk`, `fuse.<subtype>`) made without `allow_other` whose `user_id` or
  `group_id`, in its filesystem's options (mountinfo), is not the card's own (its real and effective ids must all equal
  it; the kernel also checks the saved ids, which an exec leaves equal to the effective ones, so for the child the card
  starts the two checks agree) is not measured or asked, as `SKIP_FS`'s types are not. `SKIP_FS` gained the kernel's
  types that answer every count 0 for good (read at the v7.0.14 source: `resctrl`, `binder`, `xenfs`, `smackfs`,
  `functionfs`, `gadgetfs`, `ocfs2_dlmfs`, `apparmorfs`) and `fuse.vmware-vmblock` (open-vm-tools), a FUSE daemon with
  no statfs of its own. The
  deferred entry "A mount whose fill reads 0 used and 0 available leaves the host card without a word" and its README
  line are gone: this builds its plan, for every type.
- Why we had to change: probed on mergerfs 2.42.0 in a throwaway container (2026-11-23): a pool none of whose branches
  answers (every branch folder gone, every branch a dead FUSE mount, or a mix) answers statvfs as a success with every
  count 0, so the card gave it nothing: no fill, no `unread:`, no `unknown` line. By the code (not run on a host; the
  new engine and `disk-trend` tests fail on the old code), its open `disk:` and `inodes:` findings then closed after two
  runs (a pushed fail as "Resolved"), and `disk-trend` closed its `disk-fast:` finding 6 h after the mount's last
  sample, though nothing was read. The kernel gives the same zeros for a FUSE mount whose caller it does not let in
  (`fs/fuse/inode.c` `fuse_statfs` at v7.0.14: a success with only the type set; root is let in only with `allow_other`,
  with ids equal to the mount's, or with the fuse module's `allow_sys_admin_access`), so a desktop user's own FUSE mount
  would have been a false amber the moment every 0/0 was named.
- Original design was wrong because: a count of zero meant the filesystem was not measured: first a size check, then
  used plus available (df's way of counting), with no reason recorded for zero counts. It also kept pseudo filesystems
  with no fill off the card (`nfsd`, found later, is one), and it applied to every answer. Three things answer every
  count 0 and the counts alone cannot tell them apart: a filesystem that lost what serves it (a pool with no branch
  left), a type that has no fill and never will (a pseudo filesystem, or a FUSE daemon with no statfs of its own, for
  which libfuse answers every count 0), and a FUSE mount whose caller the kernel refuses. None of the six fields the
  probe read (`f_frsize`, `f_blocks`, `f_bfree`, `f_bavail`, `f_files`, `f_ffree`) tells a lost pool from a refused
  read, and a pseudo filesystem's `f_frsize` of 4096 is also that of a healthy pool with `statfs-ignore=nc` and every
  branch tagged NC, which answers 15360 blocks with nothing used or available, a sized 0/0, so "no size" is false for
  it; a signal that rests on how each implementation happens to fill a field is no rule to build on. Dropping the answer
  or showing it as 0 percent of 0 is a wrong result either way. It is a warn, not a fail, because two healthy things
  answer zeros for good, and a red that never clears is worse than an amber; and not silence, which is the wrong result
  this fixes.
- Lesson: a success that holds no measurement is "could not measure", never a measure of nothing and never dropped: say
  only what was read (no size or cause the card cannot know), hold the keys the measure would have moved (`unknown`
  lines) and give the trend reader its gap. The one exception is a refusal the mount table shows: where the kernel
  refuses a caller while answering as a success, by a rule whose inputs mountinfo shows (a FUSE mount's owner and
  `allow_other`), that rule decides, read as the kernel applies it (every one of the caller's ids, real, effective and
  saved), and the refused mount is left out before it is asked: the zeros decide nothing. For such a mount the one input
  mountinfo does not show, the fuse module's `allow_sys_admin_access` (off by default), is not read: with it set the
  kernel also lets in a caller with CAP_SYS_ADMIN, and the card still leaves the mount out. A refusal mountinfo does not
  show reaches the warn. Naming a state that was silent turns every type that sits in it into a lasting finding, so list
  the types known from their source to answer zeros for good in the skip list in the same change, and say that one
  missing from it shows the warn until it is listed.

## 2026-11-26 A record the model reads carries a number it can name when the page offers the user a tap on it
- Changed: a daily look's evidence prints a finding with its number (`- note updates, finding 5862: reboot pending ...`)
  exactly when the page lists it with at least one fix button, at any level (`Engine.fixable`: `status`'s own rows, less
  an expired finding and a hog still inside its hold, that have a button by `Engine._actions`); every other finding's
  line is as it was. An attention item may name the finding it is about (`"finding": <number>`, the number alone, read
  by the same rule as `case`). A plain item naming a numbered finding of the look's host opens nothing and adds `still
  shown as finding <n> (<that finding's text>): <item title>` to the look; the look's digest lines are untouched, and
  the item has no `needs you` digest line, as one naming a case has none. A finding whose own case is open is read as
  naming that case, numbered or not (our link, not the model's word), when the case the item names does not count: the
  first link that counts is taken, the case the item names, then the finding's own. A plain item counts whichever open
  case it names and reads `still open as case <id> (...)`; a security item counts only a case that pushes, so a finding
  whose security case has pushed is not pushed a second time, even beside an open plain case the item also names. A
  security item naming a numbered finding with no such case opens and pushes as before, since a finding pushes nothing
  by being listed. In the sort before the cap of 3, a plain item naming a finding counts as named, by the shape of the
  number alone, as `case` does. The look's prompt says that an open finding with a number is already on the page with
  its fix button, and that a non-security item naming an open case or finding is not shown to the user as a case of its
  own, so what the look found out about it belongs in the digest lines; it says that of a non-security item only, since
  a security matter put only in a digest line pushes nothing.
- Why we had to change: by 2026-11-26 the looks had 11 cases open about pending reboots beside 6 hosts' `reboot
  pending` findings, each finding with its Reboot button: 17 entries for 6 reboots in the list the user reads first.
  One host had two cases for the same kernel, another got a second when its target kernel moved, and one case said its
  host had no fix tool beside that host's Reboot button: a second answer to one question, which disagreed with the
  first. The scout found it, and the user accepted its suggestion.
- Original design was wrong because: the 2026-11-16 change gave the look an id for every open case, so it could say
  "already open", but a finding is not a case: a finding usually has none, so the look had nothing to name, and its only
  way to say "the user should reboot" was a new case. The title match against the looks' own open items did not hold
  either, as the model worded the same matter differently from day to day. The first build of this change then drew the
  line by level: it numbered warn and fail findings, the levels the page counts as needing the user, and missed the
  matter it was for, because `reboot pending` is a note by its tool's own design (`tools/updates/run`), with a Reboot
  button: it numbered none of the 6, and its tests passed because their reboot finding was a warn made for the test.
  Review found it; a list of levels was a second answer to what the page offers a tap on.
- Lesson: when a model must not raise again what the user already has, number every kind of record it reads that the
  page offers them a tap on, not only the kind that showed the problem first, and decide it by the page's own rule in
  one place (the rows it shows, with the buttons it draws), never by a level or any list of ours that the page does not
  use: what the user can act on from the page is not a level. Where the model's pointer is a record that has its own
  case, read our link (a finding's case), not the model's word, so the rules that already judge a case judge it. Test it
  with the real card output (a note and its button, as the tool prints them), not a stand-in at another level. The
  2026-11-16 lesson, for findings.

## 2026-11-28 Before keeping a translation, look for a source that already names the thing as it runs
- Changed: on a pacman host the CVE watch judges the running kernel by the known-exploited list's own kernel entries
  (`vendorProject` `Linux` or `Android`, `product` `Kernel` or `Android Kernel`): OSV's record of each, read by its ID,
  whose `Linux`/`Kernel` ranges (one per stable branch) are compared with the upstream version `uname -r` starts with.
  A hit is `cve:kev/linux:<CVE>`, on the constant carrier `linux` whatever package the kernel came from; a record with
  no version data is counted and named, never judged; a canary (CVE-2026-31431 open at 6.19.11) vouches for the
  list's naming and the records' shape. The tracker is asked of every installed package at its installed version,
  kernel packages included, with none marked as the running kernel, so its kernel groups count on the card and push
  nothing for being the kernel. `hkinv.replaced_kernel` (2026-11-17), the `running` argument of `tracker_subjects`, and
  pacman's use of `hkinv.kernel_package` (its `KERNEL_FILE` entry) are gone; `host_subjects`'s argument is renamed
  `kernel` and serves dpkg's kernel package only. So is the known limitation "A pacman host without
  kernel-modules-hook has its running kernel Not asked until the reboot", replaced by a smaller one (the tracker's kernel groups are matched to the installed package) and two new ones (records with no
  version data; the upstream version alone).
- Why we had to change: the tracker's kernel groups had stopped: of its 388 groups naming a `linux*` package, one came
  after early 2023 (AVG-2908, CVE-2026-31431), and none ever named `linux-rpi`, so a board's kernel was asked of
  nothing. The list meanwhile held 32 `Linux | Kernel` entries, 23 added since 2023: a host at 6.19.12 (AVG-2908's fix)
  had three known-exploited kernel bugs open that the card called "none known exploited". The user picked a second
  source for the kernel (2026-11-17, "Add a second source for the kernel (Recommended)"), then the second source as
  the only judge of the running kernel (2026-11-26, "The second source alone (Recommended)").
- Original design was wrong because: the 2026-11-17 lesson took it as given that no place shares a name for the
  running kernel, since the one source asked (the tracker) speaks only package versions, so we turned the release back
  into a package version: a folder that only kernel-modules-hook keeps, one installed package per kind, and a `.0` rule
  that a packager could break. A source that speaks the release's own name existed (the kernel's own CVE authority
  writes upstream versions, and `uname -r` starts with one, for every packager); only the tracker had been asked. With
  both sources judging one kernel, both could hit one CVE, so they would have needed one shared carrier, and the
  tracker's half would still vanish in the upgrade window without the hook.
- Lesson: before writing a translation between two names, look for another source of the same answer that already
  uses the name the thing carries as it runs; where there is one, ask it, and drop the translation and the state it
  needed. When two sources could answer one question, let one answer it, the one that names the thing as it runs, so
  its key can't move and the other's gaps don't decide it. This bounds 2026-11-17 "One translation where no place
  shares a name": "no place" includes the sources not asked yet.

## 2026-11-30 A read through another program leaves that program's config unread, and asks only for what it prints
- Changed: a new tool and its output, `container-updates` (README "Container updates"): on demand, no card, it lists
  the compose containers that have a newer image than the one they run, by `dockcheck.sh -n -C`, each with its compose
  project and service, its image reference, both images' created time and OCI version, revision and source labels
  (the new one read with `regctl image config`, no pull) and its mounts' paths inside the container. Its output is a
  new API: two log blocks per container, titled with its name and with its name and `mounts`, each line a fixed word
  or two (`container`, `compose
  project`, `compose service`, `image`, `running <field>`, `new <field>`, `mount`) and one cleaned value; `(no label)`
  for a label not set, `(no time)` for a `created` an image config has none of, `mount (none)`, `not read: <why>`,
  `running image not read: <why>` and `new image not read: <why>` for a read with no answer, and a `not checked` block
  for what dockcheck could not check. The scout of the later parts of the "smart" upgrades design reads it.
- Why we had to change: the "smart" upgrades design needs the scout to weigh tonight's container updates before the
  nightly run: which containers will move, to which upstream revision, and where each keeps its data, so it can compare
  the mounts with upstream's install file at the new revision. Nothing printed a container's mounts or an image's
  revision.
- Original design was wrong because: it said "`dockcheck.sh -n` only checks". Reading dockcheck's source (v0.8.4) showed
  that `-n` only stops the pull and the recreate: options read from `dockcheck.config` before the command line still
  act on a `-n` run (`AutoPrune` prunes images, `BackupForDays` removes old backup tags, `Notify` sends, and
  `AutoSelfUpdate` fetches and runs a newer dockcheck), and others change the output's shape. And a plain `docker
  inspect` hands the reader the container's whole environment and every mount's host folder, which the design forbids
  printing: a rule "never print them" in our code would hold only as long as every later change remembers it.
- Lesson: when a read-only tool runs another program's check, pass that program's own switch for "no config" (`-C`)
  and say what the config can no longer narrow (an exclude list, a minimum age): an option set in a config acts on every
  run, the check's too, and "this flag only checks" is a reading of the flag, not of the program. Ask another program
  for only the fields you print (a template that names them), so what must not be printed never reaches the reader at
  all, rather than reading the whole record and leaving fields out. Read its output by a strict rule with a positive
  word for "none" (`No updates available.`), so changed words read as "not read", never as "nothing to do".

## 2026-11-30 A read of "what the run would take" is told what that run leaves out, and never settles for a standing failure
- Changed: `container-updates` takes a param, `skip` (README "Container updates"): container names with commas or
  spaces between, each held to docker's name rule (anything else is exit 2 and nothing runs), passed to dockcheck as
  `-e`, empty in the core. A site sets its own value as the tool's default in its `tool.toml` (whose `[params]` replaces
  the public table whole) and pins it by a test to the place its update script keeps the same names. The output's
  head says how many names `skip` holds (`(dockcheck.sh -n; 2 names in skip left out)`; each once, a name no container
  has counts too), because "no container has a newer image" is not true of a container that was never checked; dockcheck's `Excluding container(s) completely:`
  section is read and not listed, and a line of a section's shape outside any section now makes the output "not read".
- Why we had to change: the first version listed every compose container dockcheck finds, and the host's own update
  run leaves some out (`-e`): one whose image is gone from its registry can only fail a check. dockcheck names it under
  its errors header on every run, so the tool exited 3 ("incomplete") on every run on that host, and each hand run
  counted as a failure in the card's stats (three failed runs in an hour, and at least half of that hour's runs, read
  "keeps failing"). The list was not "the check tonight's run makes" either.
- Original design was wrong because: it took "the core can't know the site's exclusions" to mean "list them anyway and
  document it". The core need not know them; it has to be told, by the site that does. And it gave exit 3 a standing
  cause on the one host it was built for, though exit 3 means a source failed for a run or two.
- Lesson: when a read stands for what a run would do, it takes that run's own exclusions as input, set by the site from
  the one place that run keeps them (or pinned to it by a test), rather than listing them and explaining why. A core tool
  that can't know a site's standing facts takes them as a param with an empty default. A read whose "incomplete" answer
  is true on every run says nothing on the run that matters. And a "none" it prints says how many names it was told to
  leave out (it does not ask which exist), since "none" is not true of what was never looked at.

## 2026-11-30 A hold is a line that ends by itself, and the run that obeys it says so with the step that did
- Changed: a container can be kept out of one night's update. `update-hold` writes one line per container to a file on
  the host (`/var/lib/housekeepd-update-hold`, five tab-separated fields: the end in epoch seconds, the night, the first
  night of the run of holds, the name, the reason); the site's update script reads only the end and the name, on every
  run that gets as far as its container step's place, just before the step, passes each live line's name to dockcheck's
  `-e`, and prints `== held: <name> (<step>)` whether or not that run goes on to run the step; the Updates card shows
  that line as a `warn` with an Upgrade now button that reruns `<step>` with the container released. All three are new
  contracts between the core and a site's scripts (README "Holding a container back").
- Why we had to change: nothing could say "not tonight" for one container; the "smart" upgrades design of 2026-11-22 and
  the user's picks of 2026-11-26 asked for exactly that, one non-exposed container for one night, at most 7 nights in a
  row.
- Original design was wrong because: the design gave the script's line as `== held: <name>`. The card's button must
  rerun the step that obeyed the hold, and the core knows no site's step names (a Retry carries the names a failed run
  printed): so the line carries its step, as a failed run's lines carry theirs. And a writer that rewrites a shared
  file must not drop the lines it can't read: the script names each in its journal (`== hold ignored (<why>)`), and an
  edit that removed them would hide what a person wrote there. The first build also let two
  rules of the writer drift from the receiver's: it took any container with the compose project label for one dockcheck
  updates, when dockcheck's own rule is a non-empty `working_dir` label (Nextcloud AIO's own containers carry the
  project label and no working_dir, and AIO updates them itself), so it answered "held" for a container nothing
  held; and it took a weigh that began up to a minute ahead, so its line could end further ahead than the receiver
  obeys and be ignored. Fixed: the writer takes dockcheck's rule, and refuses a start after now.
- Lesson: a one-off instruction to a program that also runs on a schedule carries its own end, and the receiver
  ignores one whose end is further off than any writer of ours would set (2026-11-04's hand-off again, for a decision
  that must outlive one run but not two nights); the run that obeys it says so in a fixed shape its watcher reads, and
  that record names whatever the watcher's button must act on (the step), since the watcher can't know the receiver's
  names; the receiver says so on every run that reaches the step's place, not only the run that obeys it, or a run that
  skips the step hides the record. A writer that takes a name for such an instruction applies the receiver's own rule
  for the names it can know (dockcheck's label rule), never a looser one that sounds the same, and sets an end no
  further off than the receiver obeys. What only the receiver's own script leaves out (what its own step updates, or
  what its own options always leave out) the core can't know, so the first build's `ok` for such a name was a known
  gap (closed later by the site telling the writer), and what followed depended on the receiver: a container its own
  step updates (AIO's mastercontainer carries dockcheck's label, so `update-hold` accepts it) has its line ignored, and
  the script says so; one its own `-e` already leaves out prints `== held:` and changes nothing, and the card shows a
  hold whose button does nothing (a later change then took the site's list as input and the writer refuses those names:
  the entry "A writer refuses what the receiver's own run leaves out" below). Every reader takes the same narrow rule
  for a line (here: fields, digits, Docker's own name rule), and a line that fails it is no instruction anywhere: the
  site's script says where it ignored one, and a writer keeps it as it is.

## 2026-11-30 A rule every run of a tool must pass is a mark on the tool, read at the one door
- Changed: `holds_container = "<param>"` in a tool.toml (needs `changes`, never `auto`) makes `Engine.run_now` refuse a
  run, whoever asks and by hand too, for a container the inventory has no row for, marks exposed, or that carries an
  open known-exploited or exposed CVE finding, each refusal with its code (`HoldRefused`, `/api/run`'s `code`; the words end `[<code>]`, which the 200-byte cut
  of a fix code's reason spares: the words before it give way). The same mark keeps the tool off triage's fix list.
- Why we had to change: a hold must never delay an exposed container or a known-exploited fix (the user's pick of
  2026-11-26), and a hold can reach the tool through `hk run`, a fix code and, later, the scout's own verb: a check
  inside one route would need a second mark to close the others.
- Original design was wrong because: nothing here was wrong before; the door already decided `person_only`,
  `page_only` and the no-restart list per run, from the tool and the store as they are at that moment, and storing
  nothing. A hold's rule joins it the same way rather than living in the verb that will call it.
- Lesson: where a tool's every run must meet a rule, mark the tool, read the mark at the one door every run passes,
  and decide from the records as they are at that run (the inventory's row, the open findings), never from what the
  caller says; the refusal carries a code from its first version (2026-11-05 "A new refusal ... must not look like
  the old ones"). Sharpens 2026-11-06 "A rule that must hold on every path goes at the door they all pass".

## 2026-11-30 A person's one-off override is marked on its parameter, and never becomes a rule
- Changed: a param may say `auto = false`. A run that gives it a value earns no safe-list offer and is
  dropped from triage's fixes (`toolspec.one_off`, read by both), while the tool's other runs still do. update-retry's
  new `release` (Upgrade now: remove one container's hold, then rerun its step; only with `unit=update.service`, the
  one run that obeys the hold file) is marked so.
- Why we had to change: update-retry is `auto`, and its Retry should keep earning "Do this automatically next time";
  but an approved rule for an Upgrade now would run every time the card showed that container held, and undo every
  later hold.
- Original design was wrong because: "may this run unattended" was a property of the tool (2026-11-04 "a fix tool says
  whether it may run unattended"), as if every run of an `auto` tool were alike; one argument can turn a repair into
  the overriding of a decision.
- Lesson: where one argument changes what a run means (an override of a decision, not a repair), say so on that
  argument, in the tool's own spec, and let every automatic path read it there (the safe list, and the model's proposals,
  whose button would read as a plain Retry): never by matching a button's label, its key or a tool's name, and never by
  a flag each button must carry (a stored code would lose it).

## 2026-11-30 A decision tied to a scheduled job's night takes the time the job was due, from the server
- Changed: a new verb, `hk hold HOST CONTAINER (- | REASON...)`, and its route, `POST /api/hold` `{case, host,
  container, reason}` (CLI token only), are how the scout holds a container out of tonight's update. The server checks
  that `HK_CASE` names an open scout case with a turn at work (the one test `hk suggest` takes too), and runs
  `update-hold` through `run_now`'s door as that turn's own run, with `weigh_start` its own: when the scout's daily look
  was due, the `[scout] at` at or before the case opened, the first one in an hour a clock change repeats
  (`cases.weigh_due`), never the turn's own start, and never an argument. Each refusal has a code (`no_scout_turn`,
  `not_scheduled`, `bad_reason`, `bad_argument`, `run_failed`, the door's `hold_*`, the tool's own). `hold` has no ask
  rule (`READ_VERBS`), and only the scout's allow list lets it through (`Bash(hk hold:*)`).
- Why we had to change: the "smart" upgrades design of 2026-11-22 and the user's pick of 2026-11-26
  ("Tell always, hold one a night (Recommended)") have the scout hold, and the tool was first built with `weigh_start`
  as the caller's. Its review found the way a hold outlives its night: a weigh that begins after that night's run
  started (housekeepd down at 01:00 and back at 04:00, a usage limit, a person's `hk scout` by day) finds no run started
  since its own start, so its hold is written, ends 24 hours after that start, and covers the next night's run; if the
  next 01:00 weigh says "go" it writes nothing, and the old line still holds the container.
- Original design was wrong because: it took "the weigh's start is that case's", the turn's own start. `run_started`
  asks whether the run started since the weigh began, so a start taken from when the turn happened to begin answers for
  the wrong night whenever the turn is late. Also, the design kept a verb of its own over an allow rule for `hk run
  update-hold` on a reading not yet checked; Claude Code's permissions page settles it (read 2026-11-30): "Rules are
  evaluated in order: deny, then ask, then allow", and "a matching ask rule prompts even when a more specific allow rule
  also matches the same call", so `hk run`'s ask would win over any narrower allow.
- Lesson: when a one-off instruction is tied to a scheduled job's night, stamp it with the time the scheduled decision
  was due, filled by the server from the schedule, never with the time the deciding turn happened to begin: a decision
  made late or by hand then meets the night's run already started and is refused, which is the night going undecided,
  as it would with no decision at all, and no instruction outlives the next scheduled decision. And a write an agent may
  make with no tap is a verb with no ask rule of its own, allowed by that agent's list alone, never a narrower allow
  under a verb that asks: in Claude Code an ask outranks every allow.

## 2026-11-30 A writer refuses what the receiver's own run leaves out, from the list the read takes
- Changed: `update-hold` takes a `skip` param, read as `container-updates` reads its own (`hktool.skip_names`, the one
  reader of both), empty in the core, and refuses a container it names with its own code (`left_out`: "this host's own
  update run leaves <name> out of its container step whatever a hold says, so a hold would change nothing"), before it
  asks docker anything. A site sets the same names as both tools' default, each pinned by its test to the place its
  update script keeps them.
- Why we had to change: the tool's first build answered `ok [hold]` for a container the site's own run leaves out: one
  its own step updates (Nextcloud AIO's mastercontainer carries dockcheck's compose label) had its line ignored by the
  script, and one its `-e` always leaves out showed a hold whose Upgrade now changed nothing. With the scout holding,
  that `ok` would also go into its summary as a hold that held.
- Original design was wrong because: the first build took "the core can't know a site's exclusions" to mean
  "the writer answers `ok` and the receiver sorts it out", a known gap. The core need not know them; the site can tell
  it, as it already told the read (2026-11-30 "A read of what the run would take is told what that run leaves out").
- Lesson: a writer of an instruction a receiver obeys takes the receiver's standing exclusions as input, from the same
  site list the read of that receiver's run takes, through one reader, and refuses a name in it with a code of its own,
  rather than answer `ok` for an instruction that changes nothing. This is 2026-11-30's "told what that run leaves out",
  for the writer.

## 2026-12-01 A plain-text search takes the either-or its callers type, and says when it read a pattern as text
- Changed: the `journal` tool's `grep` keeps lines that contain any of the texts between bars (`error|fail`, or grep's
  `error\|fail`), each side still plain text in any case, spaces round a side and empty sides dropped; a search of bars
  alone is matched as it is. When a side holds another of a pattern's characters (`. * + ? ( ) [ ] { } ^ $ \`), the
  answer's first line says the search was matched as plain text, not as a pattern, and that only `|` means either-or.
  The log block's title quotes each text and joins them with `or` (`containing "error" or "fail"`), so a text that
  holds "or" reads as one. The tool's listing says "plain text" and gives the bar's meaning.
- Why we had to change: the scout found that a word the journal held, joined by a bar to a made-up word, answered
  "0 lines" where the word alone found 3, and that a search for three boot messages joined by bars found nothing on a
  host that had booted that day. Six of its searches that day had used a bar and come back empty, and the answer
  ("0 lines ... containing <word>|<made-up word>") looked the same as a quiet journal. `error|fail|timeout` is the
  first search an agent types, so any agent could report a quiet journal that wasn't. The review of the first build
  found grep's `\|` read as a side ending in a backslash: `error\|fail` kept only the `fail` lines, a partial answer
  that read as either-or having worked.
- Original design was wrong because: it chose plain text so that what the triage model asks for stays data (2026-11-03
  "what the model may ask for is data"), which is right, but it took "plain text" to need no word in the answer: the
  callers are models and people who write grep's habits, and a search the tool read otherwise than meant answered with
  an absence that said nothing of how it was read (RULES, APIs: an absence counts as evidence only when the source was
  asked and answered).
- Lesson: when a search is plain text but its callers write a pattern language by habit, take that language's common
  spellings of one form whose old reading was rare and whose new reading matches every line the old one did (a bar
  between texts, `|` or `\|`: any line holding `a|b` holds `a`), keep every other character plain (`[UFW BLOCK]` is a
  real search, and a full pattern would read it as a set), and say in the answer how the search was read (each text
  quoted, and a note when one holds a pattern's character), so an empty answer to a misread search never looks like
  "nothing there". 2026-11-06 "An answer names what it covered", for how a search was read.

## 2026-12-01 A dismissal of what a source keeps reporting is the link the record already has, and ends when the words change
- Changed: an open `note` of a card or a detector takes Dismiss (`cases.note_refused`, the one rule; not a warn or a
  fail, a hog, a security item or an event's note). Its case closes `dismissed` and stays linked to the finding
  (`findings.case_id`), and that link is the whole record: `CaseBook.note_dismissed` reads it, and `Engine._shown` (so the
  status, the verdict's count, the cards' colours, `hk`, the TUI, the digest and `fixable`), the card's markdown and the
  daily look's open findings leave the note out. `Engine._observe` lets go of the case when a run reports the row in other
  words or at another level, so the note shows again, its age still from its first sighting (a detector's note opens no
  new case while it is dismissed); a closed note's row keeps its link, which nothing reads, and a later report is a new
  row with no case. A note with no case gets
  the `finding` case a Look into it would open, closed at once (`Engine.dismiss_finding`), through a new route
  `POST /api/findings/<id>/dismiss` (`{reason?}`, answering `{case, host, text}` or `{case, host, text, already,
  closed}`, a 400 `no_dismiss` for a finding no Dismiss takes), a new `hk dismiss --finding N [reason...]`, and the
  page's and the TUI's row. The status's `dismiss` is now true for such notes too, and a finding's case of a kind that
  never pushes (a tap's, a detector's) that `_dismiss_refused` refused for a note takes Dismiss; a rule case holding an
  auto-fix failure's push takes none. `drop_status_lines` asks about every status block, not only security ones, and
  `fold_notes` folds event notes only.
- Why we had to change: the user, 2026-12-01, on an Updates-card note left stale by a reboot ("yeah.. maybe notes should
  also have a dismiss button?"), then their pick "Until it goes": Dismiss hides a note from the card, the host's colour
  and the digest while the tool reports the same text, and a note that stops or changes shows again as new. A note a site
  kept on purpose (a new major version its update script leaves alone) had been on the Updates card and in every digest
  for days, which was the known limitation's own revisit trigger.
- Original design was wrong because: the limitation ("A note from the update run can't be dismissed") held that a
  Dismiss "would need state kept per note", and the README that "a dismissed one would come back at the next run". Both
  took a Dismiss to be a close of the finding row. The row stays
  open while the tool reports it, its case link already survives the case closing (a hog kept quiet keeps its link, and
  `Store.thin` already keeps a case an open finding points at), so the dismissal needed no state of its own: only the
  rule that reads the link, and the one place a row's words change to let go of it.
- Lesson: to let a person set aside what a source keeps reporting, keep the dismissal on the link the record already
  has to the person's act (its case, closed as dismissed), not in a new field or list, and end it at the one place the
  record's words or level change, so a changed report is new by construction: the record's own words and level are the
  only copy, and no second one is kept to compare against.

## 2026-12-04 A record keeps both ends of a mapping its source gives
- Changed: each entry of `hkinv.Ctr.ports` is `(proto, host address, host port, container port)`, the container port
  read by `_ports` from the binding's key (`443/tcp`), 0 where the key spells none. `hkinv.listens` returns the
  listeners it finds, `[(tcp or udp, port, bound to loopback alone)]`, where it returned a bool (its caller in
  `container_runs` takes it as true or false, as before; `container_exposure` passes the list on).
  `hkinv.container_flags` takes an optional `socks`, one process's listeners, and then gives only the words of the ways
  in that lead to one of them (`_reaches`: a published port by its container port and protocol, a tunnel target at the
  container's address by its port; a listener bound to loopback alone is reached by neither; where it can't be told,
  every one). The CVE watch's `container_exposure` counts each process of a container on any network but the host's (its
  own, or another container's it shares) through those alone; the inventory's words stay the whole container's.
- Why we had to change: on a bridge, each listening process of a container counted as exposed through every published
  port and tunnel target of the container: a false label for a program listening on a port no way in leads to, or on
  loopback alone ("lighttpd (exposed tcp/53)" where only the DNS server listens on 53), and a push when its package has
  a high-rated remote CVE: a review's finding, built on a decision made on the user's behalf (2026-12-04).
- Original design was wrong because: `_ports` kept only what its first reader needed, the host side of each binding
  (to judge a published port as a listener on the host), and dropped the container port, the other end of the same
  mapping in the same answer. The next question, which way in leads to which listener, had nothing to read, and the
  watch counted every listener through every way in.
- Lesson: when a source gives both ends of a mapping (a published port's host side and its container side), keep both
  in the record from its first version, even where the first reader needs one: the other end costs nothing to keep,
  and it is the only way to answer where the mapping leads.

## 2026-12-06 A turn's run a person allowed on its prompt is their own word
- Changed: `/api/run` takes a run that names a case (a Claude turn's `hk run`; `hk` sends `HK_CASE`) as by hand while
  a command a person allowed on its prompt in that turn runs (`AgentRunner.person_allowed`; docs/design.md, "A turn's
  run a person allowed": the runner keeps the tool_use id of each call, the main agent's or a subagent's, allowed from
  the page, a push, `hk tui` or a typed `hk prompt`, in `_settle`, before Claude Code hears the answer, until that
  call's result, its turn's end or its process's end). So `Engine.run_now`'s two doors that ask `by_hand`, a `person_only` tool (the
  reboot) and a restart the no-restart rule refuses, let it through. Before, a run that named a case was never by hand.
  A question's pick or a plan's approval is no command and counts for nothing; a command still running after its
  call's result (a background command) or its turn's result is not followed and is refused as before. The
  `person_only` refusal names the turn's way too.
- Why we had to change: a case's turn ran `hk run reboot --host <host> if_pending=true` for a security fix the user had
  agreed to; the core's ask rule gave the command a prompt, the user allowed it on the page, and the door refused it.
  The user (2026-12-06): "this is unintended. when I clicked approve for you to do that, you should be able to."
- Original design was wrong because: it judged the caller by its class (a run that names a case is a Claude turn's, so
  never a person's) and so never read the approval the daemon already held for that very run. A turn's `hk run` takes
  a prompt the daemon draws and a person answers, in every mode that asks; the rule meant to keep the automatic paths
  off the tool also kept off the one path where a person had read the command and said yes.
- Lesson: before a door refuses a whole class of caller, look for an approval some of its requests already carry, from
  a control the program drew itself, and let the door read that approval while the act it was given for runs, rather
  than the caller's class.
- Superseded 2026-12-13 by "An Allow on a command's text can't be bound to a run: one gate judges the command": the
  window is gone, and so is the door's reading of what a person allowed.

## 2026-12-06 A person's own look closes on their word
- Changed: a `finding` case that a person's Look into it opened on a warn or a fail, while it is still linked to that
  open finding (`CaseBook.own_look`, the one rule `_dismiss_refused` reads as `own`, so `taps`, `dismiss_refused` and
  `resolve_refused` agree), takes Dismiss (`dismissed`, with the reason) and Resolve's word. Resolve with no check closes
  it `resolved by the user`; Resolve with a check runs it as before, and when the case is still open after it (`still`
  or `unknown`) it closes by the word all the same (`CaseBook.resolve`, after the check's line), its turn stops, and the
  answer's words end `; the finding stays on its card until <tool> stops reporting it`. At that close the finding lets
  go of the case (`findings.case_id` to NULL), so a later Look into it opens a new case. A warn's or a fail's own row
  still takes no Dismiss: `Engine.dismiss_finding` (`POST /api/findings/<id>/dismiss`, `hk dismiss --finding N`) now
  refuses such a row first, by `note_refused`, whatever its case takes, as the status's `dismiss` already said, so its
  refusal for a fail with a rule case reads "a fail finding has no Dismiss" where the rule case's own words came back.
  A second Dismiss of a closed `finding` case answers `already`. Notes, and the rule, security, hog and detector cases,
  keep their rules, and so does a look at a detector's finding: at a detector's warn the look is kept as the detector's
  case from its next sighting, so closed before that, it would come back as a detector case with no Dismiss.
- Why we had to change: the user, 2026-12-06, on a look they had opened by tapping Look into it on a warn that stays up
  for a day after its last flag, after their Resolve ran the check and the check said the tool still showed the warn:
  "cannot resolve.."; then their pick "Ask housekeepd to fix it (Recommended)". The case could close only when the warn
  cleared, 24 h after its last flag (later if it was flagged again), and Dismiss was refused too.
- Original design was wrong because: the rule that a finding's case closes only when its finding clears exists so that
  no tap can silence a push (a rule fail, a security item, a hog the model may push). It was keyed on the case's source
  (`finding`), which a tap's own case shares with the cases that push, though a tap's case never pushes, and closing it
  hides nothing: the finding stays on its card, and a case that would push still opens (`Engine._observe` opens the rule
  case whatever case the row links, and `open_for_finding` looks only at open cases). Keeping the link after the close,
  as a dismissed note does, would have been read by the rule written for that note: a warn that later dropped to a note
  would have been hidden as dismissed, which nobody asked for.
- Lesson: key a refusal on what the refused act would hide or silence, not on a class that the harmful and the harmless
  share: a guard keyed on the class refuses the harmless member forever, here the one case a person opened themselves.
  And at a close, let go of a link that nothing needs afterwards: a link left in place is read by every rule that reads
  links, including ones written for another kind of close.

## 2026-12-12 A port the kernel picked is no part of who listens
- Changed: a UDP listener on a port in the host's ephemeral range (`/proc/sys/net/ipv4/ip_local_port_range`, read on
  every run) is keyed by its program alone, `listen:udp/ephemeral:<program>`, so all of one program's ports there are
  one finding, one push and one Expected tap; its text names the lowest port, how many more, and the range. TCP, a UDP
  port outside the range, and every port when the range can't be read keep `listen:<proto>/<port>:<program>`. Names
  that hold ports for many services keep the port in the range too, for any socket one of them holds (`SHARED`:
  `kernel`, a socket with no process, such as WireGuard's listen port; `systemd`, a socket unit's configured port;
  `docker-proxy`, a port a container published; `frps`, the public port of an frp client's proxy; rootless podman's and
  Docker's port holders). A list line still matches by port. The card
  counts listening ports, so one warn can stand for several of them. Nothing is migrated: the per-port items of such
  ports are no longer read, an Expected tap on one of them covers nothing now, and a program already seen there pushes
  once more, under its new key.
- Why we had to change: a game and its launcher opened a new set of UDP ports each time they started, each a port of the
  kernel's ephemeral range: 143 security cases in two evenings, one per port, each its own
  push until the push rate limit folded the rest into summaries. An Expected tap covered one port, which the next start
  never used again.
- Original design was wrong because: the 2026-11-03 identity put the port in "who listens" even where nobody chose it.
  A port a program asked the kernel for is a new random number on every start, so "new" counted every start of a known
  program as a new listener, and an alert that can't be settled teaches the reader to ignore security pushes.
- Lesson: an identity that decides "new" holds only what its owner chose or keeps. A value the system hands out at
  random (an ephemeral port) stands for its owner, not for a new thing; where the system says the range it draws from,
  read it there on every run. A name that stands for many owners (no process, a forwarder for others) keeps the value,
  so a decision about one never covers the next.

## 2026-12-12 A prompt keeps why it was asked, and says when there was no reason
- Changed: a prompt (`can_use_tool`) keeps one line on why Claude Code asked, made once where the request is read
  (`prompt_why`, in `_open_prompt`) from the request's own fields, in this order: `decision_reason`,
  `decision_reason_type` ("source: ..."), `decision_reason_code` ("code: ..."), `hook_asked` ("a hook asked: ...") and,
  last, `blocked_path` (written as a JSON string, so a path that holds "; source: x" can't read as a clause of ours), each
  only as a non-blank text, and nothing taken out of them (a terminal code in a reason shows
  as the text it leaves in one line: a raw ESC is a space). The line is redacted before its cut to 500 characters (the
  stored line; the shown one adds its 23-character lead-in), one line, and its bidi controls, line and paragraph separators and tag
  characters (`blocks.BIDI`) are written out as escapes (the description's too), so the page, the push and the
  terminal show the same words. The store keeps it in a new column, `agent_prompts.why` (`''` when Claude Code gave
  nothing; NULL in a row from before the column, which the start voids; the view of a NULL row shows nothing, neither
  a reason nor its absence). Every view of an open prompt (`/api/status`, `GET /api/cases/<id>`) carries `why`, the
  server's line:
  "Why Claude Code asked: ...", or "Claude Code gave no reason" for a tool's call with none, or `""` on a question or a
  plan with none. The page (the case page and Needs you), `hk prompts`, `hk ask` and `hk status` show it under the
  description, the dashboard (which has none) under the case's own line, `hk tui` in a case's view and on its
  dashboard, and a prompt's push ends with it, cut to 300 characters with its lead-in so that a fixed reason sentence
  of about 200 characters, its source and its code fit whole and a cut takes the path. `title` is not read into it: it
  is the prompt's own sentence ("Claude wants to read foo.txt"), what is asked and not why. What gets asked and how it
  is answered are unchanged, but for one case: the line is inside the body that decides a push's Allow and Deny buttons,
  so a colour span in a reason now takes them away (a link push instead; the page shows what would run either way).
  The journal gets one line for each request and each `permission_denials` entry naming its top-level keys, each with
  its JSON type, never a value (`key_names`): the request's field names are known only from Claude Code's SDK docs and
  its binary's text, and a real request settles which of them it sends and of what type (a field that arrives as a
  flag where a sentence was read, `hook_asked` for one, is skipped by the reason line, so only its key line, as
  `hook_asked:bool`, shows it).
- Why we had to change: the user, 2026-12-12, after 19 prompts from review subagents in one evening: "I cannot be
  expected to be there and keep pressing allow. ... only ask me permission for stuff the classifier finds potentially
  dangerous. all permission prompts need a reason why does the classifier think this may need my approval." Nothing
  kept said why any of the 19 had asked, so neither the person at the tap nor a later look at which prompts could go had
  anything to judge by.
- Original design was wrong because: the row kept what was asked (the command, Claude's description of it) and dropped
  the request's own reason at the door, where Claude Code sends it. A person asked to approve with no reason in front of
  them approves by habit (2026-11-07 "A tap nobody reads is no control"), and a reason not kept can't be had back to
  tune what asks.
- Lesson: when you pass a request for a person's approval on, keep the requester's own reason for asking at the door
  where the request is read, store it with the request, and show it beside what is asked wherever the request is shown,
  as one line the server builds, the parts the viewer already has last so that a cut takes those; where the requester
  gave none, say so: "no reason" is itself evidence about what asks, and an absence nobody shows reads as nothing to
  see. Escape what a viewer can't draw alike once, where the text is stored, so the clients can't disagree. Where
  the requester's field names are known only from its docs, log the key names, each with its type (never the values), of
  the real requests from the first day, so the field list is read from them and not guessed.

## 2026-12-13 A text a client draws and sends back is two fields
- Changed: every view of an open prompt (`/api/status`, `GET /api/cases/<id>`, and so `hk prompts --json` and
  `hk ask --json`) writes out the bidi controls, line and paragraph separators and tag characters (`blocks.BIDI`) of
  the rest of a prompt's outside text as escapes such as `\u202e`, as the reason line and the description already were:
  `tool` and `subagent` where the row is stored (and so `say`), a plan's and a question's `shown` and the case's
  `title` where the view is built, a question's `header` and an option's `description` in place. Each question and
  option gains `shown`, its words in that form, beside `question` and `label`, which stay as the row keeps them, as an
  answer names them. The page, `hk` and `hk tui` draw `shown`; the page and `hk prompt <id> answer` send `question`
  and `label`, and `hk prompt <id> answer` also takes a label typed as it is drawn, when no question can take the word
  as stored. A push's question or plan
  line gets the same escape after its redaction, and a plan's first line ends only at `\n`, `\r\n` or `\r`, as on the
  page. The `asked` line on a case quotes a question's words, the answers and a typed deny reason in the escaped form.
  A prompt's `description` is one line (made one line after its escapes), and the push and `hk` draw it behind
  `Claude's description: ` as the page does (`blocks.DESCRIPTION_LEAD`).
- Why we had to change: the reason line's change (2026-12-12 "A prompt keeps why it was asked") wrote its bidi
  characters out once, on the server, and left the prompt's other outside text drawn as it came: a reversing mark in a
  question, a plan, a tool's name, a subagent's label or a case's title could have the eye read words backwards on the
  page, and in a push where one carried it (a question's or a plan's first line, the tool's name); a tag character
  drew nothing, and the terminal showed U+FFFD for them. And Claude writes the description, which `hk` drew as lines of
  its own with the reason line's indent and no lead, and a push drew it behind no lead either: a description
  that read "Why Claude Code asked: ..." passed for the reason line, which is Claude Code's own words and not Claude's.
- Original design was wrong because: a question's words and an option's label were one field with two jobs: what a
  client draws, and the key it sends back, by which the server matches the answer. A display rewrite could not go into
  that field without breaking the match, so the field could only be drawn as it came. The redaction had already met
  this: the server matches an answer in raw or redacted words because clients had only the redacted ones.
- Lesson: where a client both draws a text and sends it back as a key, send the key as stored and the drawn form beside
  it from the first version, and have every client draw the one and send the other; a later display rewrite then
  changes nothing that is matched. A client that takes typed words matches the key first and the drawn form only where
  no question takes the word as a key, as a tool that edits text copied from a view does (LESSONS.md). That lesson asks
  for exactly one match, and this code does not meet it: it takes the first match (the first question that can take the
  word, its first option not taken yet), the stored form before the drawn form across every question, because two
  options drawn alike are rare and each word typed still takes one of them. Outside commentary that sits among the
  server's own lines (Claude's description, above the reason) is one line behind a lead that names who wrote it, so it
  can't pass for the server's line; what is asked (a command, a question, a plan) is drawn whole in a frame of its own,
  and the server's line comes last. This
  refines 2026-12-12's "A prompt keeps why it was asked"
  (what a viewer can't draw alike is escaped once, where it is stored): each field is escaped once, on the server,
  where it is stored or, when the stored text is also matched or compared as it is (a plan's `shown`, a question's
  and an option's words), where its view is built: the stored words stay raw there, and only the form built for the
  view is escaped. This is 2026-11-04's "one field, one meaning" for a text with two
  audiences, and LESSONS.md's "the machine's field is the default and the human's the extra": a client that forgets the
  extra draws the raw text, where people notice, and still answers right.

## 2026-12-13 A display rewrite is made where each client draws
- Changed: every client writes out `blocks.BIDI` (the bidi controls, the line and paragraph separators and the tag
  characters) as escapes such as `\u202e` wherever it draws outside text, not only in a prompt. The page does it in
  `el()`'s string children and its `title`, in a new `setText()` and `ask()`, through which app.js makes every other
  text write and every confirm, and the tab's title through `bidiEscaped` (a source test reads app.js for a write to
  `textContent`, `innerText`, `outerText` or `nodeValue` outside `setText()`, a `confirm(` outside `ask()`, a
  `document.title` write without `bidiEscaped`, and a `createTextNode`; it does not read `innerHTML`, which takes only
  the renderers' output), and in `md.js` `esc()` and `inlineText()` (a paragraph's, a cell's and a link label's text),
  by a new exported `bidiEscaped` from a class equal to `blocks.BIDI`, held to `blocks.bidi_escaped` by a test over
  every code point but the surrogates (all 142 members, the neighbours of each range, and one text of all the rest).
  `term.safe()` and `defuse()` write them out where they showed U+FFFD, then make every other control character U+FFFD
  (`defuse()` keeps `\n` and `\t`); `hk` and the TUI end a multi-line part's lines, and the server a proposed tool's
  diff's, at `\n`, `\r\n` and `\r` only (`blocks.lines`, named `term.lines` in the terminal code), so a separator, a
  vertical tab, a form feed, NEL and U+001C to U+001E no longer break a line there. Where the server or the TUI takes a
  line or a few out of a longer text (a case's title or why, a settled note's why, a run's reason, a failure's last
  line, a verdict's lines), the cut still ends at any line break `str.splitlines()` knows: only where the part ends
  moves, and its characters are written out where it is drawn. A push's title, body and button labels are written out
  after the redaction (a separator in a one-line form is a space, as before). A button's `data-action`, a chart's
  `data-spec` and a link's or an image's target get the markup escape alone, so a bidi control in a button's argument is
  sent as the tool wrote it, no longer as U+FFFD, and an edit box holds the text as stored. `bidi_escaped` moves to
  `blocks.py` beside `BIDI` (`agent.bidi_escaped` still resolves). What the API serves stays as stored, but for the
  server-side escapes the Lesson names (a prompt's own stored texts and the `asked` line on its case, its case title, a
  question's header and an option's description, and `shown`); the table of every outside text's forms is in
  docs/design.md. The line a Noise or Should have pushed tap writes into a host's notes and the case's timeline
  (`quoted_title`) gets a space for each of these characters, as it does for a control character; it is neither written
  out nor redacted there, and the door redacts the notes where they are served, as for every text. `hk`'s and the TUI's
  printed text, a push's text and a button's action change too.
- Why we had to change: outside a prompt the clients drew the same characters four ways. The page drew a bidi control
  in plain text as it came, so it could reverse the words around it, and a tag character drew nothing; `md.js` wrote
  U+FFFD for the bidi controls and passed the separators and the tag characters; a push passed them; `hk` and the TUI
  showed U+FFFD on a one-line row, and a separator broke a multi-line part's line. The operator decides Dismiss,
  Resolve, Expected and the fix buttons from these words, and anyone who can write a log line or a name on a watched
  host, or a page a model reads, can put such a character into them. None was seen in 40 days of stored text.
- Original design was wrong because: the two changes before this one wrote the characters out once, on the server,
  field by field, and planned the same for every other text. That route can't reach the markdown stream, which each
  client parses itself: written out before the page's parse, a status line whose separator stands between its level and
  its key is no longer a finding, and an action fence's JSON turns an escape back into the character after any server
  pass. So each client needed its own escape at the draw whatever the server did, and the per-field route would have
  added a second mechanism beside it: an estimated 40+ calls over about 10 routes, a second field for every text a client
  sends back or matches (a finding's key, the notes), and a list of fields that is never complete. And a rewrite made
  where text enters the store, before the redaction, lets a token show: the escape's last hex digit joins a token right
  after a separator or a tag character, and the token's pattern no longer finds it. The notes line first answered that
  with a redaction of its own inside `quoted_title`, before the escape; the problem moved to the order of that
  redaction, the strip of colour spans and the one-line pass, and each review round found a token one of them joined
  after the redaction. So the notes line stores no escape: a space for each character leaves nothing to join a token,
  and the door is its only redaction.
- Lesson: a rewrite that only changes how characters show is made by the functions each client already draws outside
  text through, one per language from one list, the page's copy held to the list by a test over every code point but the
  surrogates; the API serves text as stored, so nothing a client parses, matches or sends back carries the rewrite, and
  a text nobody listed is covered. 2026-11-03's "computed once by the server and shipped as data" holds wherever the
  server can send the result; where a client must parse the text itself, it uses one list held by a parity test, and
  plain fields use that same function rather than a second mechanism. The page's markdown (its emphasis and colour
  spans) reads a text as it came and writes the escape last: parse, then escape, since an escape ends in a hex digit, a
  word character, and moves where an emphasis opens or closes. The terminal's colour spans and code spans come out the
  same either way: their patterns have no boundary rule, and an escape holds none of their delimiters. What the page
  reads back as data (a data attribute, a link's target, an edit box) is not drawn and keeps the text. The clients' and
  the push sender's one-line forms flatten first (a control character or a separator a space) and rewrite after; a
  prompt's stored fields are the exception: they are written out before they are made one line (2026-12-13 "A text a
  client draws and sends back is two fields"), so a separator shows as its escape there. A rewrite that can join a token
  runs after the redaction, or is not stored: a text quoted into the store (a case title in the notes) gets a space for
  a character, never an escape, so nothing stored can join a token and the door's redaction is the only one. This
  narrows 2026-12-12 "A prompt keeps why it was asked" ("escaped once where it is stored") and 2026-12-13 "A text a
  client draws and sends back is two fields" ("escaped once, on the server") to the server-side escapes that stay: a
  prompt's stored texts and the `asked` line on its case, the prompt's case title and a question's header and an
  option's description in its view, and the drawn form (`shown`) its view sends beside the key an answer matches, since
  `hk prompt <id> answer` takes a label typed as it is drawn; every other text is written out where it is drawn.

## 2026-12-13 No ask rule of ours where a judge that reads intent decides
- Changed: what a turn's settings hold (`agentrules.settings_for`, passed to Claude Code as `--settings`). `ask` is the
  site's list alone: the core has no ask rule, in place of one per `hk` word that isn't a read, the `hk tool` verbs,
  three rules on the root (`Bash(* /)`, `Bash(*grep * / *)`, `Bash(*rg * / *)`), `HK_CASE` and the walks of an
  off-limits disk's parent. `deny` gains what is never right from a turn: `find /`, a star right after a slash of the
  root (`/*`, `/**`, `/*/x`), and a command that names an off-limits disk's parent folder whole, with a star glued to
  it or right after its slash (asked before). What is the user's stays with the CLI, for every way of writing it
  (`agent_refusal`: `ask`, `prompt`, `prompts`, `tui`, `tool approve|reject`), and so does a run that names no case
  (`hk run` with `HK_AGENT` set and no case number in `HK_CASE` is refused): a deny on those words refused a harmless
  search for them and passed a spelling it hadn't thought of. A turn that clears `HK_AGENT` (`env -u`, `env -i`,
  `sudo`) or posts to the server with the CLI token it can read reaches the CLI or the server as a typed command and
  can answer its own prompt: the approved root class, with no ask rule left, and the classifier is told of it
  (unsetting or changing `HK_AGENT`). A new key, `autoMode`, gives Claude Code's auto mode
  classifier its own rules (`$defaults`) and one `soft_deny` entry for housekeepd's standing changes (a safe-list
  approval, an Expected, the trusted host notes, which teaching triage from a case also writes, accepting a suggestion,
  turning a tool off, removing it or back on, approving or rejecting a proposed one, closing another case, setting
  `HK_CASE` to another case's number, unsetting or changing `HK_AGENT`, and running a reboot or any tool later marked
  person-only), unless the user's own message asked for it. A site settings file's `autoMode`
  is checked for its shape as its rule lists are (an object; each of `environment`, `allow`, `soft_deny` and
  `hard_deny` a list of strings) and joined list by list after the core's, with `$defaults` once at the front of each
  (a list without it would replace Claude Code's own): before, the key passed through as the site gave it, and
  nothing of the core's was in it. `cli.TOOL_VERBS` is a tuple: its booleans said which verbs asked, and nothing reads
  that now. A block's line on the case ends with Claude Code's own reason from its `permission_denied` event, read as a
  prompt's reason is.
- Why we had to change: the user, 2026-12-12: "I cannot be expected to be there and keep pressing allow. as
  realistically I don't have time to read 120 lines of python and approve every 5 seconds. I am just going to press
  allow. So this design must not continue. only ask me permission for stuff the classifier finds potentially
  dangerous." In the 30 days to 2026-12-13 housekeepd's turns raised 137 prompts (87 commands, 50 questions); of the 87
  command prompts 80 were allowed, and about 71 came from housekeepd's own ask rules (27 from the rules on the root,
  all from subagents: a `cd /` and " / " inside a search pattern; 44 from `hk` words, such as `hk case 12` and `hk tell
  --help`), 4 from the site's (2 `smartctl`, 2 `git push`), and 12 matched no rule of ours (their source is not known yet).
- Original design was wrong because: an ask rule matches text, not what a command does, and in auto mode it still
  prompts on every match ("An ask rule like `Bash(git clean *)` still prompts you for `cd /tmp && git clean -f` or
  `echo "$(git clean -f)"`, even in auto mode", Claude Code's permissions docs, section "Compound commands",
  read 2026-12-13). A
  rule written for a rare write fired on reads, on help and on words in a pattern, and it took each such call away
  from the classifier, which never saw it. The tap was meant as the guard, and nobody reads 87 of them (2026-11-07 "A
  tap nobody reads is no control").
- Lesson: where a judge that reads intent decides (Claude Code's auto mode classifier), put no ask rule of the core's
  beside it: it prompts on every text that matches and takes the call from the judge, and the Allow on its prompt is on
  a command's text (the next entry). Refuse with a deny what is never right whoever asks, and say what a deny's words
  also catch; refuse what is a user's own at the program that sees the command whole, not with a deny on its words (it
  refuses a harmless search and passes a spelling it did not think of); and give the judge, in its own prose, what your
  standing changes are. Where a site's settings join the core's, every list joins after the core's, the judge's too,
  and none replaces it.

## 2026-12-13 An Allow on a command's text can't be bound to a run: one gate judges the command
- Changed: the door (`Engine.run_now`) no longer tells a Claude turn's `hk run` of a `person_only` tool (the reboot) from
  a typed one. `/api/run` passes `by_hand` as sent; the door refuses a restart that is no fix (`triage.refused_restart`)
  for a run that names a case, `by_hand` or not, and a typed run (no case) as before. Gone: the core's ask rule on such
  a run, the window that took a turn's run as by hand while a command a person allowed on that prompt ran
  (`AgentRunner.person_allowed`, `_Process.allowed`, its clears), the reader of the allowed command's text
  (`agentrules.hk_run_tools` and its helpers) and the sentence a prompt on that rule carried. Kept: `hk run` refuses a
  turn's run with no case number in `HK_CASE` (`cli.NO_TURN_CASE`), and `cli.agent_refusal`. The permission mode (the
  classifier in `auto`, a prompt in `default`) judges a turn's reboot as it judges any command; a site's own allow rule
  for it in `autoMode` now takes effect for turns, where the ask had shadowed it.
- Why we had to change: the window (the 2026-12-06 entry "A turn's run a person allowed on its prompt is their own
  word") was built so that a person's Allow on a turn's `hk run reboot` prompt would let that run through. Two reviews
  of its successor found it fragile in each of its parts, and each fix added another: the window was keyed by tool
  name, so a second run beside the allowed one could pass under it; the reading of the allowed command's text (quotes, substitutions, `#`, heredocs, `bash -c`, scripts)
  missed or invented runs and took time in the length of the text; and the turn's identity was an environment text
  (`HK_CASE`) a turn could set to another case's number.
- Original design was wrong because: an Allow is a person's yes to a command's text, and the daemon can bind it to a
  later request from that command only by reading the text as the shell would, which no reading does for every
  spelling; every miss either refuses what the person allowed or lets another run ride under it. It also put a second
  gate (ours) beside the one that sees the whole command (the permission mode), so the person was asked twice for one
  act and the judge never decided it.
- Lesson: don't tie a person's approval of a command's text to a later request that command makes. Let the one gate that
  sees the command whole judge it, and keep a door of your own for what it can tell without reading the command: which
  path started the act (a button, a code, a rule, triage), not who typed the words. Before a door refuses a whole class
  of caller, look for an approval its requests already carry, as the 2026-12-06 entry "A turn's run a person allowed on
  its prompt is their own word" says (this entry supersedes it for a turn's `hk run`); where reading that approval
  needs a parse of text, the approval is the wrong thing to read.

## 2026-12-13 A door that passes a caller on one property also refuses the routes that skip the rest
- Changed: `Engine.run_now`'s hold door refuses every run of the hold tool that names a case but `Engine.hold`'s own
  (`hk run update-hold` from any turn, the scout's own included, `by_hand` or not: `no_scout_turn`, the code kept; the
  words say that a turn holds with `hk hold`, which gives the weigh's start itself). A typed run names no case and is as
  before; `Engine.hold`'s own run names the scout's case and says so with `via_hold`, a keyword only it sets, so it is
  unchanged.
- Why we had to change: the door passed any run that named the running scout turn's case, so the scout's
  `hk run update-hold ... weigh_start=<now>` wrote a hold after that night's run had begun, skipping what `Engine.hold`
  does for a turn's hold: the `[scout] at` check, the redaction of the reason, and the weigh's start, which is the
  server's and never an argument (README, "Holding a container back").
- Original design was wrong because: the door asked who the caller was (a case number any turn can send) and not which
  route the run came by; the rest of the checks lived in one route only, so every other route to the tool passed the
  door and missed them.
- Lesson: where a rule's checks sit in one route (`Engine.hold`), let the door refuse every other route to the tool for
  that kind of caller, not only the callers that fail the test it asks, and tell the route by what a request can't send,
  not by a field it sets (a `by_hand` or a case a request carries is the request's word; a keyword only the route's own
  code passes is not). A caller passed by one property still has one way in.

## 2026-12-13 A check goes with the rule it served, once what else it held is known
- Changed: under `HK_AGENT`, `hk` no longer refuses a verb not in lower case (`hk STATUS`, `hk tool Off x`), `--socket`
  or `--token-file` before the verb, any option between `tool` and its verb, or `hk tool <name> <verb>`: for any verb
  but the user's, each runs as it does without `HK_AGENT`. `agent_refusal` now runs after `take_globals` and reads the
  verb from the line `main` dispatches, so what it still refuses (`ask`, `prompt`, `prompts`, `tui`, `tool
  approve|reject`, in any case, however quoted) is refused with `--socket` or `--token-file` anywhere. The agent's
  prompt still asks for each verb in lower case straight after `hk`, now because the allow rules for the reads match
  that spelling (another may wait for a check or a tap), and no longer says that `hk` refuses other spellings. A line
  where `approve` or `reject` is only the value of `--socket` or `--token-file` (`hk tool 7 --socket approve`) is no
  longer refused by `agent_refusal`; `hk tool` refuses it as a usage error, and nothing is approved. For `hk tool` the
  refusal reads the line as `cmd_tool` does (`_tool_words`: the verb and the name in either order) and refuses when the
  verb is `approve` or `reject`, in any case: its scan of every word, and its exemption after `propose`, are gone. So
  `hk tool off x approve` (a one-word reason) and a propose whose `--replaces` value is `approve` run as they do without
  `HK_AGENT`, `hk tool --replaces propose approve 1` is refused in the refusal's own words, and a line `_tool_words`
  refuses (a usage error) is not refused here: `cmd_tool` raises the same error and nothing runs.
- Why we had to change: the checks came with the first `agent_refusal` (2026-11-05), so that the ask rules on `hk` verbs
  could not be dodged by respelling: Claude Code's rules match the words as written. The change "No ask rule of ours
  where a judge that reads intent decides" (2026-12-13) removed those rules, after the user's words of 2026-12-12 ("only
  ask me permission for stuff the classifier finds potentially dangerous"), and from then on the checks refused a turn's
  `hk STATUS` or `hk --socket=... status` (exit 2) for nothing a rule needed.
- Original design was wrong because: one check did two jobs, and only one was written down. The option-before-the-verb
  check was there for the ask rules, but it also kept the refusal of what is the user's sound: the refusal read the verb
  as the first word typed, while `main` dispatched from the line after `take_globals` had taken `--socket` and
  `--token-file`. With the three checks simply deleted, `hk --socket "$HK_SOCKET" tool approve 1` under `HK_AGENT`
  approved the proposal, and `hk --socket ... prompts` listed the prompts (a probe in the test container, against the
  suite's own servers). The gap between two readings of one line was held shut by a spelling check meant for something
  else. The tool branch had the same flaw in small: it scanned the raw words for `approve` or `reject`, with an
  exemption after `propose`, so `hk tool --replaces propose approve 1` passed the exemption and was stopped only by
  `cmd_tool`'s unrelated `--replaces` guard, and a real propose written `hk tool --replaces approve propose <folder>`
  was refused.
- Lesson: when a rule goes, the checks written for it go too, but first run every line each one refused through the code
  without it and see what runs. A refusal reads the verb from the parse the dispatcher acts on (`take_globals` for the
  line, `_tool_words` for `hk tool`, the parse `cmd_tool` reads), never from its own reading of the raw line: where the
  two readings differ, some other check ends up holding the gap, and it goes with whatever it was written for.

## 2026-12-13 One permission mode for every turn: the typed mark says only that a person typed
- Changed: `[agent] turn_mode` is the permission mode of every turn, whatever started it: typed words, a look, a `tell`,
  a pick-up, a carry-on, the scout's own turn. `typed_mode`, which set the mode of a spawn from typed words, is read as
  nothing: a config that has it still loads, whatever its value, as if it were not there. `_claim`'s rule that kept
  every turn on a suggestion strict (2026-11-06, "A rule that must hold on every path goes at the door they all pass")
  and, since 2026-11-07 ("A tap nobody reads is no control"), in `turn_mode`, goes with it, since every turn is in that
  mode now. A word's typed mark keeps its other jobs (a turn it starts begins at once and takes no slot; that turn, and
  one a typed word is written to, pushes its result past `TYPED_PUSH_S` and its failure is no note outage; a word that
  reaches the scout's look is the look's), and it is no longer stripped from a reply to a turn in `default`: such a
  reply keeps its mark across a stop or a restart. On a config with both keys `auto` nothing changes; on `default` for
  both, only that kept mark; a mixed config's typed turns, other than a suggestion's or a look's (which already did),
  now run in `turn_mode`.
- Why we had to change: one mark per word carried two jobs, "a person typed this" and "the next spawn this word starts
  may run in `typed_mode`", and to stop a reply lifting a strict turn the code stripped the whole mark wherever a word
  reached a process in `default`. Three review rounds in a row found places where one of the two jobs should have been
  kept and the other dropped: a typed reply to a strict turn lost its slot exemption and its push, and after a lost
  session the new start held the reply with its raw mark, so an early end of that start lifted the next turn into
  `typed_mode`. A step back found no words of the user's asking for the split, the core's own example saying of
  `default` that it "asks a tap for each command that isn't on the allow list, which is many" (and the scout needing
  `turn_mode = "auto"`), and the classifier in `auto` already judging each action against the user's message.
- Original design was wrong because: 2026-11-05's "A spawn's trigger decides its permission mode" chose a mode per spawn
  from the trigger, and the trigger was read off the same per-word mark that says who typed the words, so that mark
  became authority as well; beside a judge that reads intent, a mode chosen per spawn is a second gate that only
  duplicates it, which the 2026-12-13 lessons "No ask rule of ours where a judge that reads intent decides" and "An
  Allow on a command's text can't be bound to a run" already removed elsewhere.
- Lesson: where one gate judges every action against the person's own words, every turn gets the same mode, and what
  started a turn decides only whose it is (when it starts, what it pushes, what its failure counts as). A mark that says
  a person typed something never also sets the turn's permission mode: a mark with two jobs is stripped for one and
  loses the other. This supersedes in part 2026-11-05 "A spawn's trigger decides its permission mode" (its mode per
  spawn): authority per action comes from the gate that reads intent.

## 2026-12-21 A missing kind claims no kind: a refusal's label is what Claude Code says
- Changed: the one `agent` line of a call Claude Code refused (a "block") takes its label from the event's or the
  `permission_denials` entry's `decision_reason_type` when it is one we map (`classifier`, `hook`, `mode`, and `rule`
  and `subcommandResults`, both a deny rule's), else, for an entry (an event comes before its call's result, so it
  labels by its type alone), from the refused call's own result, counted only when it starts with Claude Code's own lead
  for a refusal (Claude Code's own rule for a PreToolUse hook's refusal, `^PreToolUse:\S+ hook error: `, is `stopped by
  a hook`; a `<tool_use_error>` with its permission words anywhere after that tag is `blocked by a rule`), else `refused
  by Claude Code`, which claims no kind. Before, any other type, or none, read `blocked by a rule`. A hook's refused
  result is now kept back for the entry, as a deny rule's Read already was, so the call has one line, the block's,
  ending with the hook's words as Claude Code's reason (what follows the lead; the hook's command in brackets is no part
  of the line where Claude Code strips it), read, redacted, made one line, escaped and cut as a prompt's `why` is. A
  listed call whose result was kept back is a block even after stdin has closed: it did not fail for want of a prompt. A
  kept-back result that no entry names still gets its tool line at the turn's end, and now also at the process's end
  when the daemon stops, where no result is read (before, a deny rule's kept-back Read lost its line there). Nothing
  parses the labels: they are display text on the case.
- Why we had to change: a week of the journal's key lines (December 2026, Claude Code 2.1.354) held 9
  `permission_denials` entries, each with only `tool_input`, `tool_name` and `tool_use_id`. Four were deny rules'
  refusals that an event had named first, with the type `subcommandResults`. Five were a PreToolUse hook's refusals
  of a question, which came with no event: each wrote the call's result as a tool line at once and then, from the
  entry, a second line `blocked by a rule: AskUserQuestion` with no reason, so one call had two lines and the second
  named a rule that was never involved. The user, 2026-12-12, on housekeepd's turns: "all permission prompts need a
  reason why does the classifier think this may need my approval": a block is no prompt, but the person reads its line
  to learn the same thing.
- Original design was wrong because: it filled a missing type with one kind, a rule, so the line claimed a kind nobody
  had said, and the hook's own words, which Claude Code had written into the call's result, never reached the block
  line's reason (they showed only as the tool line before it). Putting the change off until the real fields were in the
  journal was right; the default shown meanwhile was a guess shown as a fact.
- Lesson: where a source names a record's kind only sometimes, a missing kind claims none. Say who did it only from what
  the source says: its field, else its own words for the record, counted only when they start with the source's own
  lead; otherwise a neutral word. A default that names one kind is a guess shown as a fact. Where the source's words
  carry the reason, show them as its reason fields would be shown. This is 2026-11-05 "A label from outside is data, not
  a name", for a label that is missing, and RULES' "An absence counts as evidence only when the source was asked and
  answered".

## 2026-12-24 What a cut takes is the part nobody acts on
- Changed: `Report.emit` prints the `detail` blocks last, after the findings, the metrics and the buttons (they stood
  where they were added, before the findings). The card of a run whose output was cut at the cap starts with a line of
  the engine's that says so (`CUT_NOTE`), stored before the output. A cut run closes nothing, as before.
- Why we had to change: the runner keeps the first 1 MiB of a run's output. A scheduled CVE run prints its detail too,
  and the detail grows with what a host and its containers hold, so on a host with enough of it the cut fell on the
  findings and metrics after it: the run ended with exit 0, its card's first lines stood, and nothing on it said that
  the rest was missing.
- Original design was wrong because: the order of the blocks was the order in which a person reads them, and nobody asked
  which end a cut takes. The cut was known to the engine alone, where it stops a close, and was on no page.
- Lesson: where an output has a cap, print what a program acts on first and what grows with the input last, so that a cut
  takes the part nobody acts on; and a cut that a record knows of is said where a person reads the record. 2026-11-03
  "a cut read says so", for a run's own output, and 2026-11-06 "A claim is true on its own line".

## 2026-12-24 A name anyone can take opens no file
- Changed: a tunnel program that root doesn't run is "targets not known" (`not run by root`), and no file its command
  line names is opened; all the tunnel files of a run share one limit of 1 MiB. The `gpus` card opens no file that a
  model server's command line names and sends no key: a server that wants one shows as `wants an API key`, without its
  slots and speed. Its ports are digits, its replies have a size and a time, and a redirect is an answer, not followed.
  An expected list takes `sctp` lines, and an SCTP listener is a finding as any other.
- Why we had to change: both tools find a program by its name in the process table and read on from its command line. A
  name says nothing of who runs the program, and which files a tool reads is the site's to decide.
- Original design was wrong because: it took "a process called so" for "the program the site runs", though the same
  tools already treat a process's name and arguments as outside text wherever they print them.
- Lesson: a tool that finds a program by its name may show what the name and the arguments say, but opens a path from them
  only when the process runs as the tool's own user or as root; otherwise it says that it did not look, which must fail
  toward telling. 2026-11-05 "A label from outside is data, not a name", for a path.

## 2026-12-24 A tool that can't name what it could not look at says it for a whole kind
- Changed: an `unknown [<key>] <why>` line of a status block names one finding's key, and now one more form stands for
  the keys a tool can't name: `<prefix>:*/*` is every finding of that prefix with a `/` after it (the engine's
  `_could_not_tell_about`); nothing else in a key is a pattern. The Security card prints `unknown [tunnel:*/*]` while a
  tunnel program's targets aren't known or the tunnel-programs list is missing, so an open `tunnel:<address>/<port>`
  finding holds for as long as that lasts. The parsers are unchanged (`blocks.parse`, `md.js`): the key was text to them
  already. The same day two tools that can name their keys learned to print the line: the host card for an SSD it finds
  asleep (`smart:<disk>`), and the CVE watch for a kept container with no package list or no feed
  (`cve:kev/container/<name>` and `cve:net/container/<name>`).
- Why we had to change: an untapped tunnel finding closed as cleared about 10 minutes after its config stopped reading,
  while frp could still be publishing the service. The tool keeps no state, so it can't name the targets it no longer
  sees. All three were known limitations written before the `unknown` line existed (2026-11-23), and stayed for a month
  after it did.
- Original design was wrong because: the line took a key per thing on the view that a tool knows what it could not read. A
  mount that hangs has a name; the targets in a config that doesn't parse have none.
- Lesson: where a source says "I could not look" per key, let it say it for a set of keys too, since the thing it could
  not read may be the very list of names. Give that one written form, shaped so that it takes only what was not looked
  at: `tunnel:*` would also have held `tunnel:unknown:<program>` and `tunnel:no-list`, the states' own findings, which
  every run knows, so one program's lasting state would have kept another's open after it was fixed. One form is all the
  job needs, not a pattern language: every other key names itself, a mount's path with a `*` in it included, and a
  narrow form can be widened later where a wide one can't be taken back. And when a new part ends a limitation, look for
  the entries that were written before it: their revisit lines named this one.

## 2026-12-25 What a check could not look at, the person's word can end
- Changed: Resolve (the page's, `hk resolve`), on a case whose check ran whole and answered `unknown` only because the
  run has an `unknown` line for the finding's key, closes the case by word and the finding with it, with no Resolved
  push. The answer is `check: "unknown"` as before, its words now end `; closed on your word`, `closed` is set and `hk`
  exits 1, as for a person's own look. Before, the case stayed open. A Resolve whose run printed the finding, or could
  not tell at all, answers as before, and a security case that has not pushed yet stays open.
- Why we had to change: an `unknown` line holds a finding for as long as its state lasts, and some states last for good
  (a kept container moved to an image with no package list, which may be the fix; a tunnel program whose targets are
  never readable). The one way out was Expected, which approves the thing for good, so the same target published again
  would never push.
- Original design was wrong because: the hold was made for a state that passes (a mount that hangs) and left "could not
  tell" the last word.
- Lesson: every state that holds a finding open needs a way to end it that approves nothing. Where no run can ever say
  the thing is gone, the person's word does, and a later run that sees it raises it again.

## 2026-12-24 A site's `[params]` merges one param at a time
- Changed: a site's `tool.toml` merges its `[params]` over the public tool's param by param: a param it writes replaces
  the public one of that name whole, and the others stay. Before, a site that set any param replaced the whole table, so
  it had to copy every param it wanted to keep. A site can no longer take a public param away by leaving it out.
- Why we had to change: a site that wanted one other default copied the public tool's three other params to keep them.
  Each change to the public descriptions then had to be made twice (three commits in one day did only that), and a test
  held the copy equal to its source. The limitation's own "revisit when" (a site needs to change a single param) had come.
- Original design was wrong because: the merge stopped at the top-level keys, since a deeper one "would need rules for
  removing a param and for merging each param's fields". It needs neither: the thing a site changes is one param, which
  it writes whole, and no site ever wanted one gone.
- Lesson: merge a layered file at the level of the thing a layer changes, and replace that thing whole. A copy that a
  test has to hold equal to its source says the merge is one level too coarse. A rule for taking something away waits
  until someone needs it.

## 2026-12-24 A param only a program can fill has a default for the person
- Changed: `update-hold`'s `weigh_start` is `now` when it is left out or blank (its type is text for that; epoch seconds
  still work, and anything else is still exit 2, from the tool and no longer from housekeepd's check of a number). The
  scout's `hk hold` gives its own start, as before. A hold from `now` is never refused `run_started`, so one made while
  the night's run is going may come too late for that run, as one with the present time typed did.
- Why we had to change: the param was made for the scout, whose start the server fills in. A person who holds a
  container by hand had to be given a command with a ten-digit time in it, and could not write one from memory.
- Original design was wrong because: it asked every caller for a value that has a meaning only for one of them. A person
  who decides now has no weigh that began earlier.
- Lesson: when one tool serves a program and a person, each param is asked of the person as they would say it, and what
  they would not know has the default that fits them. The program passes its own value.

## 2026-12-24 A read that decides one finding holds that finding, not the card
- Changed: when the Updates card's pending-reboot check gives no answer, the card prints everything else it read, one
  line `pending reboot not read: <what> gave no answer`, and `unknown [reboot]`, with exit 0. Before, the whole card was
  the one line `update status not read: the pending-reboot check (<command>) gave no answer`, with exit 3.
- Why we had to change: on a dnf host without dnf-plugins-core the check never answers, so the card never said whether
  the daily update worked, and a failed one was not shown. It was written down as a known limitation.
- Original design was wrong because: it gave every read of the card the one answer that a failed run's journal needs
  (2026-11-16, "A reader that can't answer raises, and a card prints no finding it can't back with its buttons"). The
  reboot check backs one note and one button of its own, and nothing else on the card reads it. Exit 3 with the rest
  printed, the notes' way, was the next idea and is wrong here too: a check that never answers would keep every finding
  from closing, so an update that failed once would read as failed for good.
- Lesson: ask of each read which findings it decides. One that decides findings whose keys are known says `unknown` for
  those keys, and the rest of the run counts as whole; exit 3 is for a read that fails for a run or two, or whose keys
  neither can be named nor share a `<prefix>:*/*` (a run's notes, keyed by their own text), and one line in place of the
  card only for a read that everything on it needs.

## 2026-12-24 A count over a list counts the list's rows
- Changed: the verdict's notes (`verdict.notes` and the words of `verdict.text` in `GET /api/status`, so the page's first
  line, `hk`'s and the digest's title) are counted after the fold of event notes that read the same: a fold is one note.
  Before, each note under it counted. `hk`'s own counts of the rows it was sent (a view of one host, and `N notes: hk
  status` in a short window) changed with it. `needs you` counts as before: nothing there is folded.
- Why we had to change: a digest was titled `150 notes` when 136 of them were quiet repeats of one capture, which the page
  shows as one row.
- Original design was wrong because: when repeats were folded into one row (2026-11-11, "Repeats are folded at the source,
  and one tap takes the fold"), the count above the list was left as it was, so the first number read stood for something
  the reader could not see. The row's own `×136` already says how many there were.
- Lesson: a count shown over a list is taken from the rows the list shows, after every fold and filter, at the one place
  that builds both. How many things one row stands for is said on that row.

## 2026-12-25 A container store is known by its layers' paths, and is one finding
- Changed: the `setuid` tool prints a setuid or setgid file that sits in a container store's image layer no longer as
  a finding of its own (`setuid:<path>`) but as part of one finding for the store, `setuid-store:<folder>`, whose
  words hold the count. A layer is told by its path (`LAYER`: the overlay and vfs drivers of Podman and Docker,
  containerd's snapshots, BuildKit's own), wherever the store sits. `/var/lib/docker` and `/var/lib/containers` stay
  skipped. The count in the head line, the `files` metric and the detail table still hold every file.
- Why we had to change: a session ran Podman with a storage folder of its own (`--root`) for its tests, and the next
  daily run opened 139 security cases, one per `passwd`, `mount` or `su` in an image layer. They filled "needs you" and
  the triage model's queue, where a real alert would have waited behind them.
- Original design was wrong because: it knew a container store only by the two default paths, though the folder is an
  option of both programs, and it had no answer for a store elsewhere but one finding per file.
- Lesson: know another program's data by the shape that program gives it, not by the folder it uses by default. Where
  outsiders can imitate the shape, fold what matches into one finding that says so, never skip it: a wrong match then
  costs one alert, not a blind spot. Pin the shapes from the real program, in every layout it has and
  after each thing it does: a store that only pulled an image showed neither the names BuildKit gives its layers, nor
  the `-init` copy a container adds, nor the snapshotter that keeps its files one folder higher.

## 2026-12-24 A line of a tool's output is cut where the output is read once
- Changed: a line of a tool's output over 4,096 characters is cut by the one reader every run passes (`blocks.Walker`),
  before the store, the stream or any later reader sees it, and ends in `… (line cut: over 4096 characters)`. The lines
  of an `action`, `image` or `inventory` fence, a top-level `chart`'s JSON and a line that starts as a fence does pass
  whole. A colour span's text holds no `{{` (`hktool.color` never wrote one), a `detail` inside a `detail` is text, and
  every pattern that outside text meets reads it in one pass (`tests/test_hk_one_pass.py`). What a run does once a finding
  is asked by an index. In a terminal, a table's column that would start past the terminal's width is no longer lined up,
  a wrapped finding continues four spaces in, not two, and a history chart asks for at most 8 metrics, as the page does.
- Why we had to change: outside text is stored, sent and drawn by many readers, and what each of them costs has to follow
  from the length of the text and the number of its records.
- Original design was wrong because: one number, for a run's whole output and chosen for memory, stood for every unit a
  reader works in, while the readers work a line, a cell and a finding at a time.
- Lesson: give what comes from outside a bound in the unit its readers work in (a line, a cell, a finding), at the one
  place all of it passes, and say in the text that it was cut; put the cut where it is known what may be long on purpose,
  and outside anything a later door hides. The bound is no excuse for a reader: each reads a text in one pass, and a test
  sweeps its own marks to hold it to that. Work that every record of a run needs is done once a run, not once a record,
  and what has to be asked once a record is asked by an index.

## 2026-12-24 What one run or one answer may add is counted where it is stored, and the card says what was left out
- Changed: a scheduled run stores its first 500 metrics (`engine.METRICS_MAX`), and a tool has at most 1000 findings open
  on one host, and as many security findings (`engine.FINDINGS_MAX`). A run that brings more opens the first new ones up
  to that, counted after the security baseline and the fold of a group; the others are on the card alone until there is
  room, and the run closes what it does not print as any whole run does. The card's first line says either: `metrics:
  1200 in this run, the first 500 kept`, `findings: 400 of this run not opened: at most 1000 plain and 1000 security
  findings are open at once`. The triage model's answer got its bounds
  in the same change: 1 MiB, and the request's time for the whole of it. The ids a daily look's `resolved` names that are
  no open item of a look share one line on the look's case; before, each had its own.
- Why we had to change: a review asked, for each source, how much one run or one answer may add to the store, and for
  metrics, findings and the ids a model names the only answer was the number of bytes read. The most the real tools and the
  real model brought: 101 metrics a run, 172 findings in one run of one tool on one host (2026-12-25), and an answer of
  6,188 bytes.
- Original design was wrong because: it took a limit on the bytes read for a limit on the work and the store that follow.
  A row of its own costs far more than the few bytes that ask for it.
- Lesson: bound the count where it is stored, at one place, from the most the real thing ever brought, with room, and say
  on the same screen what was left out. Count only what would be stored, after what is dropped or folded on the way, or
  lines that are never kept take the place of new ones; and a source that was read whole is not a cut one because part of
  it was not kept. Where a cut or silent source closes nothing (2026-11-01, "a tool's exit 3 means incomplete"), a limit
  on each run alone adds up without end: count what is already open toward it. This is 2026-11-07
  "A number has a reason, and a cap waits for a problem", for a cap whose problem has come.

## 2026-12-24 A health answer speaks for the work, and says what is wrong
- Changed: `/api/health` answers 200 `{"ok": true}` only while housekeepd does its work: its scheduler ticks, a run has
  reached some host within 10 minutes, and its pushes have not been failing for 10 minutes. Otherwise it is a 503 with `{"ok": false, "why": "<words>"}`,
  the words computed at the server (`Engine.health`), and `/api/self` gives the housekeepd card the same words and the
  last error (`pushes.failing`). hk-watchdog, on another host with its own way to ntfy, pushes that `why` once, once
  more when it then turns into not answering (or not answering turns into a `why`), and the end once ("housekeepd works
  again"; it was "is back"). Its state file has two keys more, both optional on reading (`heard`, `other`). A failed push is tried again every 16 minutes until it goes out
  or is withdrawn; `failed` is left for a push ntfy itself keeps answering 4xx for. A redirect is no sent push, in the
  notifier and in the watchdog. The watchdog exits 1 when it can't save its state, and the day's first held push sends
  one line that says alerts now wait on the page.
- Why we had to change: on 2026-12-13 every push of the hub failed for three hours. The retries ended after 31 minutes,
  so the four alerts of that time were dropped, and nothing said so: `/api/health` read only the scheduler's clock, which
  ticked on, and the digest that counts failed pushes is itself a push. A probe found the same silence with every run
  ending "cannot start".
- Original design was wrong because: health was taken to mean "the process is alive", which is what is easy to read from
  inside, and the thing that watches it from outside could tell only that much. The one channel that tells the user of
  trouble was also the only one that could tell of its own failure. A retry limit was written for a short outage, with
  nothing for a long one but a count.
- Lesson: a health answer is true only while the program does what it is for, judged by its results (something was
  reached, something was delivered), never by a loop that still turns; and it names what is wrong, in words a stranger
  may read, so whoever watches it can pass them on. A channel that carries alerts needs a second one, elsewhere, that
  says when it is broken. An alert waits out an outage however long, and ends only when it is delivered or no longer true.

## 2026-12-24 A caller who isn't let in costs one answer
- Changed: a caller is judged by the head of its request; a refusal is its answer, and the connection ends within a
  second. A body is waited for only from a caller we know. A listener that holds 128 connections answers one more with a
  503, and the unit sets `LimitNOFILE`. After a chunked body the connection closes. The CLI token counts only on the
  socket itself: a request that carries `Tailscale-User-Login` or `X-Forwarded-For` is never `cli`, and the token is a
  value the redaction knows. The journal holds at most 200 characters of a refused request's line, and http.server's own
  errors answer the status's phrase only. A client's events are bounded at 5000 in 24 hours (429), and the housekeepd card
  names a client past it. When the loopback listener's port is taken, the daemon runs without it and says so.
- Why we had to change: the page, the pushes and the tool runs share one process, its threads and its files, with everyone
  who can reach its doors.
- Original design was wrong because: it was about who may act. What a caller may cost is a question of its own, answered
  from what the known callers need.
- Lesson: know who is asking before spending anything on the request, and give a refusal its answer only. Size what a door
  holds at once by what its known callers need, apart from the files and threads the main work runs on. An optional part
  that can't start is reported and tried again, never a reason for the whole not to start.

## 2026-12-24 What a host says holds for that host alone
- Changed: a button has no host of its own. The tool stream's `action` loses a `host` among its arguments, however hk
  would spell it (it named another host to run on), and a button always runs on the host whose run printed it; `blocks.Action` has no `host`, and
  each client is told the host an output came from. An event's host is the one its token's client stands for: the watched
  host the client's name in `[tokens]` names, whole or before its last `-`, else the client's own name. The payload's
  `host` is still accepted and decides nothing; the case's first line names the client and quotes a host sent that is
  another, and the host `unknown` for a name that was no name is gone. A run's tar leaves out what the site wrote down
  about other hosts: their `expected/<host>.txt` lists, and their lines of `hosts.txt`. A tool without `changes` runs
  under 1 GiB of `RLIMIT_DATA`, so what it reads from one host or service costs that run alone.
- Why we had to change: these formats let a message say more than its source knows, and nothing used it: no shipped or
  site tool ever named another host in a button, no fix in the store did, and every real event came from the host its
  client was named for. One host's events were filed under its long hostname, so its look, notes and fixes never saw them.
- Original design was wrong because: it let the message say whom it is about, though the hub knows that better from
  where the message came: which host it ran the tool on, which token the request carried.
- Lesson: take the subject of a message from the channel it came by, never from its text. A field that names it anyway is
  a second answer to a question already settled: remove it, or keep it as a quoted note that decides nothing. The same
  holds the other way: send a host only what is about that host. This is 2026-11-05 "A label from outside is data, not a
  name", for who a message is about.

## 2026-12-24 Ask the state of a thing before keeping a list of names
- Changed: `unit-restart` asks systemd what state the unit is in and restarts one that is meant to run (it runs, failed,
  is enabled or generated, or has run since boot); any other only for a person's own run, which a tool can now read
  (`hktool.by_hand()`, `HK_BY_HAND`). It takes no target, not by hand either. The core's list of units whose restart stops
  the host went from 28 names to 13: only services that can have run or failed since boot.
- Why we had to change: the list was meant to hold every unit whose restart stops or isolates the host, and it could not
  stay whole: a unit has aliases, and each systemd release can add more.
- Original design was wrong because: it answered "is a restart a fix here?" with the names of the units where it is not,
  a list with no end that somebody else extends. What makes a restart a fix is that the unit is meant to run, and systemd
  says that of any unit.
- Lesson: when a rule keeps a list of someone else's names, look for the property the names share and ask for that. A name
  list then holds only what the property gets wrong. This is 2026-11-11 "Read a config by an allow rule", for a list of
  what is refused.

## 2026-12-24 A program that reads its surroundings is told each input, and who said each message
- Changed: every spawn of the CLI passes `agentrules.DECLARED` (`--strict-mcp-config`, `--setting-sources user`,
  `--system-prompt-snapshot off`), and the settings it gets say `autoMemoryEnabled` false. A turn has no MCP server; a
  site gives one back in the script its `[agent] command` names. Claude Code 2.1.267 is the oldest that knows the flags.
  And every user line says what it is: `origin` human for what a person typed or tapped, or `isSynthetic` for
  housekeepd's own text and what it quotes; a spawn with both sends two lines. `client_composed` is on housekeepd's own,
  and on a person's only where they hold a `/name` or an `@file`, which then reach Claude as text (2026-12-25; it was on
  every line at first, and Claude Code's own description of it says content the user did not type).
- Why we had to change: a turn runs unattended and carries words that others wrote, so what it starts from, and whose
  words each message holds, are for housekeepd to say and not for the program to find. Nothing in use is lost: general
  turns had made 10 MCP calls in about 10,000, and none of the 93 messages typed so far used `/` or `@/`.
- Original design was wrong because: it named what a turn may do (its rules, its tools) and left what it starts from to
  the program's defaults, which are made for a person at a terminal in their own project.
- Lesson: list what a program reads at its start, and declare each source on every start, not only the strictest kind. In
  a message to it, say who is speaking in the fields it has for that, one speaker a message: the receiver weighs a request
  by who made it. What the flags declare here: no MCP server, the user's own settings alone, and this spawn's
  system prompt; no auto memory, by the setting.

## 2026-12-24 An offer the server words goes while it would do harm
- Changed: a case's `agent.resume_cmd` is empty while a turn's process has the session (`running`, `waiting`, `closing`),
  not only when there is no session.
- Why we had to change: the page showed the command that resumes a conversation in a terminal during a turn too, where it
  starts a second writer of one transcript, and a known limitation said so. `hk tui` had a rule of its own that offered
  another command during a turn.
- Original design was wrong because: the limitation was written about a person resuming by hand, which housekeepd can't
  stop; that the page itself offered the command at that moment was not looked at.
- Lesson: where a limitation says "don't do this now", look first at who offers it. A command the server builds is empty
  while running it would clash with what is going on, so every client is right without a rule of its own.

## 2026-12-24 A repeat is counted on the case it repeats, by an id the model was shown
- Changed: a capture's verdict may hold `repeats`, the id of an earlier case on the host that this is the same problem as.
  The model is shown those cases with their ids (`CaseBook.earlier_cases`), the code takes only an id from that same list
  (`_repeatable`), and the case named gets an `again` line, opens again if it had closed by itself, and says its count after
  its name everywhere (the brief's `title`), and in the capture's push; a capture is named by its why's first sentence. The
  brief has a new field, `yours`: only the user's word ends this case, and a suggestion that counts is no longer one of the
  waiting ones. A line of kind `again` or `repeats` is new on timelines.
- Why we had to change: one disk stalled nine times in five weeks. Every capture opened and settled a case of its own, the
  model wrote "Recurrence of case N" into seven of them from the user's host notes, and case N, a suggestion the user had
  answered "Watch only for now", closed itself as idle after three of those stalls. The user had to remember the count.
- Original design was wrong because: a case closed when its one event was dealt with, and the only link between two events of
  one problem was a sentence in the model's words, which no code read. An idle close asks "has anyone written here", which is
  not whether the problem is over.
- Lesson: when a model already writes that this is the same thing as record N, give it a field for N, show it the records it
  may name with their ids, and check the answer against the list it was shown by one rule; then count on the record named, from
  its own lines, not in a number beside them. A record that counts something still going on ends only by a person's word: no idle
  close, no later read that finds nothing at the moment. The 2026-11-16 and 2026-11-26 lessons (a model names a record by a
  number it was shown), for repeats.

## 2026-12-24 Who files a record can take it back while nobody has touched it
- Changed: `hk suggest --withdraw CASE WHY` and its route, `POST /api/suggest/withdraw` `{case, withdraw, why}` (200 `{case}`; CLI
  token only; codes `no_scout_turn`, `no_case`, `bad_case`, `bad_why`, `not_waiting`). The scout closes a suggestion of its own that is
  done, moot or replaced, `withdrawn: <why>`, only while it waits as it was filed.
- Why we had to change: `hk suggest` could only file. A suggestion that had become wrong kept its Accept button, which starts
  an agent on it, and the scout could only write "Please don't accept" into its nightly summary, whose first line alone reaches
  the digest: three nights running for one. About one filing in seven was done or moot when the user reached it.
- Original design was wrong because: filing was seen as one act, and what waits as frozen until the user came. The one who
  knows it has gone stale had no way to say so where the button is.
- Lesson: a queue that waits for a person and is filled by a program gives that program a way to take back its own entries
  from the first version, on a route of its own that can do nothing else, bounded by one test: nobody has touched it since.
  What a person has tapped, answered or talked about is theirs.

## 2026-12-24 A feed that still answers can have stopped saying anything
- Changed: the CVE watch no longer asks Arch Linux's security tracker. A pacman host's packages are not asked, and its
  card says so in words (`Asked 0 of 812; no feed covers Arch Linux, so its packages are not asked`), where it said
  `Asked 811 of 812; none known exploited`. `cvefeeds.Feeds` lost `tracker_groups` and its `tracker` argument, `hkinv`
  lost `pacman_repos` and the pacman half of `machines` and `package_files`, and the summary's `N undecided` is gone. The
  running kernel's rule and the questions about Go programs, tools and containers are unchanged.
- Why we had to change: the tracker answered every run, in the shape we knew and well over its floor of 1000 entries, and
  it had nearly stopped being filled. Of the 814 flaws CISA listed as exploited from January 2024 to 2026-12-24 it named
  9, and it had none of three that the watch did match on Debian, Ubuntu or Alpine. In seven weeks it opened no case on
  any pacman host, and nothing on the card said how little its silence meant.
- Original design was wrong because: it checked that the feed answered (its shape, its floor), never that it was still
  being filled. A floor on the total can't see that: old entries hold it up for good.
- Lesson: before a source's silence is shown as "nothing found", measure what it covers against a second list of things
  that did happen, by year, and again when it has been silent for weeks. Where it covers next to nothing, say "not
  asked": a wrong all-clear is worse than a gap that has a name. This is RULES' "An absence counts as evidence only when
  the source was asked and answered", for a source that answers and no longer knows.

## 2026-12-24 A second alarm for what the nightly update fixes anyway is noise
- Changed: the CVE watch raises findings for flaws known to be exploited alone. The exposed tier is gone: no
  `cve:net/<carrier>:<CVE>` finding, no `N exposed and rated high`, `N unrated`, tunnel or `exposure not known` words on
  its card, no `exposed` metric, and `hk hold` is refused (`hold_cve`) for an open `cve:kev/container/<name>` alone. The
  tool reads no tunnel, no container's ports and no CVSS vector any more; `hkinv.listens` answers yes or no,
  `hkinv.container_flags` lost its `socks`, and `Ctr.ports` its container port. The scout's prompt says that a new remote
  flaw in what is exposed is its to find. In a store from before, an open `cve:net` finding closes after two whole runs
  (about 12 hours) with no push and no "Resolved"; its `known` and `seen` items show nowhere, and an Expected one stays in
  the list of Expected entries until its Undo. The question to ubuntu.com about each hit that would push (2026-11-11) went
  with the tier: it had held back exposed hits, and never cleared one on the known-exploited list. So no CVE's ID leaves an
  Ubuntu host for it, `Feeds.ubuntu_record` and `hkinv.OsInfo.codename` are gone, and a run there no longer waits on a
  third feed. `hk expected HOST cve cve:kev:<CVE>` still names that CVE on everything that carries it; `cve:net:<CVE>` names
  nothing (exit 2), and an Expected entry the tier left goes by its own key as the list shows it.
- Why we had to change: in seven weeks the tier pushed eight times and none needed more than that night's update. The one
  push that led to an action was for a flaw the program could not reach. The code that told which program was exposed
  through which way in was the tool's largest part, with a third of its tests and three known limitations.
- Original design was wrong because: it took "remote, high impact, reachable" for "act now". On hosts that update every
  night the question an alarm answers is whether to act before the update, and a CVSS vector doesn't say; that someone is
  known to exploit the flaw does.
- Lesson: before adding an alarm, say what the person does on it that the routine wouldn't have done by itself, and after
  some weeks count the alarms that led to it. When the count is none, take the alarm out and let what already reads the
  same facts (here a nightly reading) carry the rare one.

## 2026-12-24 A hint that can't see its own cure teaches people to work for it
- Changed: the Security card, the inventory and the CVE watch no longer say "Tunnel config changed since the tunnel
  started, so what runs may differ (a restart clears this line, a reload doesn't)". `hkinv.Tunnels` lost `changed`, and
  the walker its `ctimes`. Three known limitations became one, "The tunnel cards follow frp's config files, not what
  frpc runs".
- Why we had to change: in six weeks the line showed once on a real host, and wrongly. The config had been edited and
  loaded with a hot reload, which the line can't see, so it stayed. A daily look read it as a security problem, it reached
  the phone, and the tunnel was restarted only to clear it. Another time an agent restarted a tunnel in place of
  reloading it so that the line would not appear.
- Original design was wrong because: it compared a file's change time with the program's start, the one sign at hand, and
  wrote down what it couldn't see (a reload, a `chmod`, a deleted file) as limits of the line. Each limit was honest; put
  together, the common way to load a change was the one that made the line false.
- Lesson: before showing a hint, ask what makes it go away. When the right action (a reload) leaves it standing and only a
  costlier one (a restart) clears it, people do the costlier one for the card's sake. "Words only, no push" is no guard:
  whatever a card says, the daily look reads. Leave such a hint out until its source can be asked.

## 2026-12-25 A shared question answers for its worst asker
- Changed: the CVE watch asks OSV about the host's own packages, programs and tools in one question, and then about each
  kept container's packages in a question of its own, with its own bytes and a share of the run's time. When a container's
  question fails, that container is "not asked about" (a row under Not asked and an `unknown` line for its key), and the
  run stays whole. `Feeds.control_silent` is gone and `Feeds.part` new; `hkinv.mapped_files` takes the paths it is asked
  about and answers `Maps(files, deleted, read)`; `hkinv.ecosystem` takes a version of up to three digits a part. An
  `unknown` line for a group's key now holds the members the run did not print also when it printed some (it held them only
  when it printed none): a container that was not asked about can still print a CVE that another question told of.
- Why we had to change: every question of a run shared the same requests, so a failure over one container's packages was a
  failure for the host's own.
- Original design was wrong because: one batch is the fewest requests, and it was judged by its cost when all goes well.
  What a container's image holds is anyone's text, and the answer for the host rested on it. The flag for "a silent release beside a silent control" existed only because the host and
  the containers shared a request.
- Lesson: where a request carries questions from parties that trust each other differently, let each party's go alone, with
  its own budget, the most trusted first, so a failure is told of whoever caused it. The extra requests are the price; a
  state that explained the shared request's failures often goes with it.

## 2026-12-25 Notes are stored as they are shown
- Changed: a host's notes are stored as the door shows them, by every writer (a save, `hk notes HOST --append`, a Noise or
  Should have pushed tap): a secret in them is stored as `[redacted]`. `GET /api/notes` gives them as every other answer is
  given, with the plain `[redacted]`: the numbered and named markers (`[redacted 3 7lwg7]`) are gone, and a save puts
  nothing back. `POST /api/notes/<host>` still takes `read` and refuses a save whose `read` is not how the notes read now (409
  `stale`); the codes `markers`, `other_view` and `shown` are gone, and a save with no `read` is taken as it is. `hk notes
  --set` says nothing about markers any more, and says when part of what it saved is hidden. A secret already in stored
  notes is hidden as before and goes at the next save.
- Why we had to change: the maintainer, 2026-11-13: "we build to prevent accidental key leak. We do not cover every possible
  way to leak it. if it is getting complicated, drop it. Only build the simple stuff.", and on 2026-12-24 their pick "Yes,
  part by part (Recommended)" of a smaller redaction, which said that a password typed into a host's note is then saved as
  `[redacted]`. In seven weeks no note had held one, while the way back had grown a tag, four refusals and their words in
  both clients.
- Original design was wrong because: it kept, in a text whose every reader sees it redacted (the page, `hk`, the local
  model, Claude), a value none of them could read. Each step after that (number the markers, name their view, refuse a
  value moved from its label) was needed to give back something no reader had.
- Lesson: before building the way back from a redacted view, ask who reads the value that is kept. When every reader is
  behind the door, store what the door shows: what is read is then what is stored, and a save needs only to know that the
  text it was edited from is still the text. Supersedes 2026-11-07 "A save from a redacted view needs markers that name
  their value, and what the client saw", all but its `read`, and 2026-11-08 "A marker names its view".

## 2026-12-25 A redaction is as large as the leaks it is for
- Changed: `scrub.redact` keeps its name, its arguments and its `[redacted]`, with a third of its code. A stored value
  is looked for in the forms one writer gives it (JSON, a URL, HTML, a shell's quotes), and a piece of one counts from 16
  characters, not 8. A private key's runs of base64 are hidden one by one, so its armour, each line's prefix and any text
  between its lines stay: a key printed over 27 lines shows 27 markers, not one. A run's live output holds nothing back: each
  line goes out as it comes, a key in it hidden from its BEGIN or its first line on. Text cut before it is stored is cut as
  the door shows it. Public material in a key folder is told by one pattern. The rules' extra
  rounds and the decoding of mixed encodings are gone; a terminal code is read out of the text, or as a space, whatever
  it colours or moves.
- Why we had to change: over 51 days and 40,000 stored texts the redaction had hidden one thing, by a plain rule. The parts for
  rare shapes had hidden nothing, and the last fixes to them were for text they hid or held back that was no secret. The maintainer, 2026-11-13: "We do not
  cover every possible way to leak it. if it is getting complicated, drop it. Only build the simple stuff."
- Original design was wrong because: each review looked for a shape that still showed, and each find became a part of its own,
  with a reach, a mirror, a hold in the stream and an entry in the limitations. Nobody set what the parts had ever hidden
  beside what they cost. And a key was one span from its first line to its last, so the text between was hidden with it and
  the stream had to wait for the end.
- Lesson: size a guard against accidents by the accidents: count what each part has caught in real data, and take out the part
  that has caught nothing before adding the next. Hide the secret itself and never what stands around it; a rule that
  walks over the pieces with one number to carry on needs no hold, no mirror and no second pass. When a part goes, run old and
  new side by side over all stored text, the made-up secrets and fresh keys, and keep the counts. Supersedes 2026-11-08 "A
  stream sends what it held as the door would", and in part 2026-11-07 "A secret is known by its value, at the door to its
  reader".

## 2026-12-25 A frame on one message reaches as far as its reader takes it
- Changed: where a person's words follow ours in one start, our message ends with a line that says so
  (`agentrules.OURS_END`), and `agent-system.md` says that the mark on our message covers our part alone and that what
  follows with no mark is the user's.
- Why we had to change: Claude Code makes our message and the person's one, and puts a line over ours saying that it is
  no user input. Nothing says where that ends, and our own prompt added that such a message is never the user asking: a
  turn asked for a yes before it did what the person had just typed. Told in a prompt how far the line over ours reaches,
  the same ask was done at once.
- Original design was wrong because: it said who speaks in each message's own fields and took the reader to keep the two
  apart as the fields do. The reader gets one message with one frame at its head.
- Lesson: a mark or a frame that another program puts on one message reaches as far as that program's reader takes it.
  Say where your part ends, in words the reader sees, and read what the program really sends before you rely on it to
  keep two speakers apart.

## 2026-12-25 Two renderers of one stream are held together over every kind of block
- Changed: what `hk` draws of a tool's output on a terminal is what the page draws of it, but for a run's `metrics` table
  (a hundred names at the end of a run push its report off the screen). A run's output has every line of a `log` block
  under its title (it had the last 20, no title and no word of the cut), a chart that names no host asks for the run's
  (`GET /api/history` takes its host as a run does: an alias, an address, `user@`), an unreadable chart shows whole, and a
  card has no buttons. Only a box of `hk dashboard` cuts a log block, and says how many lines it leaves out and which `hk
  read` prints them. Without colour a finding's line has its level's word (`● warn: ...`, where it was `● ...` for every
  level), in `hk status`, the dashboard and a run's output. `GET /api/cases/<id>` says on a tool's line that its output
  was dropped after 30 days (`gone`, the words every client shows), and `hk case` prints them, and a Security review's
  suggestions as words, not as Python dicts.
- Why we had to change: `hk read journal` asks for 400 lines, and showed a person 20 of them while an agent on a pipe got
  all. In a pipe a warn and a fail read alike. A call whose output had been dropped read as one that printed nothing.
- Original design was wrong because: each client has to draw the stream itself, and tests held only the parsing equal (the
  fences, the status lines, the colour spans). What a block shows was decided twice, and the terminal's choices were made
  for a dashboard's small box, then used for a run's whole output. The fixture of the suggestions held a shape the server
  never stores.
- Lesson: where two clients must draw one stream themselves, one test puts a sample of every kind, as messy as the real
  thing, through both renderers' own entry points, compares what a person reads, and fails for a kind with no sample. A cut
  made for a small view stays in that view, and says what it left out and how to see it. What needs no parsing (a state
  such as "dropped", its words) is sent by the server and drawn as sent.

## 2026-12-25 An alarm ends on proof, and a verdict needs a look
- Changed: `/api/health` says `pushes failing since ...` until a push goes out, once it has said it; before, the withdrawal
  of the one failing push ended it with ntfy still away (meta `pushes_failing_told`). When nothing else is left to send,
  one push of kind `back` (priority 2) is queued to end it. A "Resolved" push has the case whose alert it ends
  (`pushes.case_id`), and that, not its title, finds the newer alert that makes it untrue. An auto-fix whose finding no
  run of its card has seen since stays `checking` until one has looked, where it read "failed: ... is still there"; one
  whose finding closed with no run seeing it clear ends `unchecked`. A run that the core had to kill is no answer from its
  host. The Updates card takes a journal with not one line of a run as unread where it reads it for the run's notes alone,
  and the guests card exits 3 when `/etc/pve` is there but not served, where it said "No guests". A proposal's review
  shows no facts, and Approve answers 409, once its `tool.toml` no longer loads.
- Why we had to change: each of them told the phone or the page something nobody had looked at. The watchdog would have said
  "works again" in the middle of an outage. A "Resolved" would have followed a newer failure whose title held another number
  (six of eight real pairs had other words). A host's hard outage was put off by the very runs it hung.
- Original design was wrong because: the end of a state was read from its cause going away (the push withdrawn, the finding
  still open, a journal with nothing in it), and that also happens when nobody could look. The ladder "could not look" had
  an answer of its own in the tools' exit 3 since 2026-11-01, and these places, further in, had never been asked the same.
- Lesson: for each alarm, write down what ends it, and let that be something seen: a push that went out, a run that looked.
  For each verdict, ask what it says when nobody looked, and give that its own word. And tie two messages about one thing by
  its id from the first version: words made for people hold numbers that move.
- After its review: a failed update run whose journal held no line was read, so its warn printed and the run exited 0, and
  the notes and held containers of the run before closed. The rule belongs to the read, whatever the read was made for.

## 2026-12-25 A cap on a question whose answer is bounded only refuses
- Changed: the journal tool takes any `since` (`30d`, `60d`, a date such as `2026-11-24`); before, one over 7 days was
  exit 2. What it reads is bounded as before, by its line count and its 55 s, and a cut read says so. New: when the host's
  journal starts later than the time asked, the head line says `the journal here starts later than that`.
- Why we had to change: in a week four questions of Claude's turns were refused, each about a fault over a month, and the
  turns went on with one week of it. The longest read, 60 days of 3.9 GB, takes 0.2 s.
- Original design was wrong because: the cap was one more line of defence for the model's untrusted arguments, with no
  measurement behind it, beside two limits that already held the cost.
- Lesson: bound what a read costs, once, where the cost is, and leave the question open. And when a cap goes, ask what a long
  question can now read wrongly: "0 lines in 60 days" of a journal that holds two weeks is no quiet month.

## 2026-12-25 A key names what stays the same
- Changed: the Security card keys a socket unit's listener by the unit whoever holds the socket beside systemd (before, only
  while systemd held it alone), and another program's own socket on that port is judged apart. A listener whose process
  calls its main thread by a name of its own (Node 24 and 26) is named by its exe and script,
  `listen:tcp/8080:node+serve.mjs` (before, `listen:tcp/8080:node-MainThread`; a list line may give either name, but such a
  listener that is on no list pushes once under its new key). In the inventory a service's row has the `exposed:*` flags of
  every program in its unit, and a version only when no package owns the program that started first; a program in a unit
  that `systemd-run` made goes by its own name. `inventory_changes` leaves out what is flagged `throwaway` (the digest's
  rule, moved to where the scout and `hk inventory --changes` read too), so a container run once is listed and is no
  change. A tunnel program whose network has no interface but loopback is no tunnel.
- Why we had to change: a listener on the expected list read as not expected while its service ran. A board that a tunnel
  publishes read as not exposed, since a launcher (`uv run`) had the service's row and the board another. Half of a week's
  inventory changes were test containers with one-time names, read by the scout each night. And a test's frpc in a
  container with no network made every listener of its host read as exposed, so a container's hold was refused.
- Original design was wrong because: each name was taken from what was there at that moment (the first process `ss` prints,
  the oldest child no package owns, the name a runtime gave its thread, the name an engine made up), which is not always
  the thing the name stood for. And the rule that a throwaway container is no news sat in the one reader that had needed it
  first.
- Lesson: before a name goes into a key or a history, ask what else can be there when it is read, and take the part that
  stays the same: the unit, the program and its script. What has a new name each time it runs is no change to report, and
  that rule belongs where every reader gets it. Tell two look-alikes apart by what the kernel says of them (an exe, an
  interface list), not by a name anyone can take or a label somebody has to remember.

## 2026-12-25 A rule on words catches whoever speaks of the thing
- Changed: a turn's `deny` list (`agentrules.deny_rules`) holds each host's off-limits paths alone. The rules on a walk's
  words are gone: `find /`, a star right after a slash of the root (`/*`), and a command that names the folder an
  off-limits path sits in, whole or with a star. Naming the path itself is refused as before. Both prompts still tell a
  turn not to walk there, and now say that no rule stops it.
- Why we had to change: in eleven days the rules refused three commands, each an `echo` that only held the words. The
  walk they were for (a `du` or a `find` over the folder) was never seen, and a respelling passed them.
- Original design was wrong because: it guarded a path by the words of every command that might reach it. Those words are
  common (a C comment, a message that names the folder), the ways to reach a path without them are many, and what they
  cost was counted only after they stood.
- Lesson: a deny on words fits a name that stands for the thing and little else (the path itself). For what a command does
  on its way (a walk), tell the one who writes it and leave the judging to what reads intent; and count what a guard has
  caught after some weeks: at none but false ones, take it out. This is 2026-12-13's lesson ("No ask rule of ours where a
  judge that reads intent decides") for the denies it added.

## 2026-12-25 What only a model's reading found waits for the digest
- Changed: nothing a daily look says pushes. Its verdict's attention items have no `"security": true` any more, nor has a
  deferred note's verdict, and the model is asked for neither (`triage._FIELDS`); an answer that gives one is read
  without it. A look's item is a case of kind `look`, titled by the item alone, and leads the 08:00 digest. Gone with the
  mark: `cases.LOOK_SECURITY`, the title it gave a case, the line a security item left on the case it named, the rule that
  such an item closes by a person's Resolve alone, and two known limitations. An open `security` case that a look raised
  before stays what it is, and the look may now close it as it closes its other items.
- Why we had to change: 9 of 357 looks pushed one, none of them both new and important, at 07:35 for a digest that goes
  out at 08:00. No deferred note's verdict had ever used its mark.
- Original design was wrong because: "tell me about security" was read as "push whatever is called security", so a small
  model's label decided what buzzed, and each wrong push got a rule of its own (which open cases count, which titles match,
  what sorts first, whose words go where): six rules for one mark.
- Lesson: let a push rest on what a tool can state (a listener not on the list, a login from a new address). What a
  model's reading alone found goes to the next digest, first in it. When a flag keeps needing rules about what else must
  hold before it counts, ask whether the flag earns them.

## 2026-12-25 A silence is told by the second read that fails, not by the clock
- Changed: the warning for a card with no fresh data (`hk:grey`) is a `fail` for `security`, `logins` and `setuid` after an
  hour of failed runs on a host that answers, so it opens a rule case, pushes once and gets its "Resolved". A run of those
  three that failed is due again in an hour, in place of a day. Every other card warns as before.
- Why we had to change: the card's amber reached nobody, so a watch that could not look for days read as one that had
  found nothing.
- Original design was wrong because: a failed run was treated alike for a card that shows a temperature and for one whose
  absence is itself a sign. And the plain way to put it right, "no fresh data for an hour", would have pushed four times in
  the week before it was built, each for one daily run that a reboot had cut.
- Lesson: before a silence becomes an alert, count from the store how often it would have fired and why. Let the read that
  fails say it, not the time since the last good one, and ask a slow source again soon after a failure: the second answer
  tells a cut run from a source that is gone.
- After its review: a run that never reached its host was asked again in a minute for as long as that lasted, and never
  counted toward the push. A read that keeps missing a host which answers everything else is a failed read, not a cut one:
  after 3 minutes it waits its turn and counts. A fast retry needs its own end.

## 2026-12-25 What had no push goes where no size cut reaches
- Changed: the digest's first lines are what the daily looks raised that still needs the user and the one line for what they
  closed (`CaseBook.digest_parts`' `look_first`), and no size cut drops them. The looks' own digest lines stay in the
  `Daily look:` section, at most 8, cut as before.
- Why we had to change: with the daily look's push gone, the digest was where its finds went, and the digest cuts that
  section before any open finding. With two dozen findings open, as on four mornings in a row, not one of its lines was
  left, so an item a look raised reached the phone in no form.
- Original design was wrong because: "its items lead the digest" was true inside the look's section, and of the list the
  section is built from. No test read the body that is pushed, and the one that said it did read that list.
- Lesson: when a push is replaced by a line in a summary, follow the line into the pushed body, on a summary as full as the
  real ones, and put what had no push where nothing cuts it.

## 2026-12-25 A client for any server keeps one place for what one server knows
- Changed: housekeepd.toml takes `triage_extra`, a table whose fields go into every triage request (`llm.LLM`'s `extra`)
  and win over the client's own, all but the model, the messages and whether the reply streams. It is empty by default, and a
  value that JSON can't hold stops the start.
- Why we had to change: the model server one operator runs saves each prompt's cache to its disk, and in a week triage's came to
  591 GB of writes, of which 129,000 tokens were ever read back (88 s of reading). The server has a field for it
  (`cache_persist`), and housekeepd had no way to send one.
- Original design was wrong because: the client's body was a fixed set of fields, the ones every server of the API's kind
  takes. That kept the core free of any one server, and left its operator no door but a change of the core.
- Lesson: a client for any server of a kind takes, from its config, one table of fields passed through as they are, and the
  table wins over the client's own defaults: a field that is silently dropped is one the operator believes is set. Only what
  the client's own reading depends on (the model, the messages, whether the reply streams) stays the client's. The core then
  names no server, and what one server can do needs no release. Check at the start that the table can be sent at all, or its
  mistake shows as every request failing.

## 2026-12-25 A storm is one question, joined by what its reports can't help sharing
- Changed: an event no longer always opens a case and a note. A capture whose excerpt holds the same whole kernel trace as a
  capture still waiting for triage, on the same host and under the same pattern, becomes a `joined` line on that case. The
  line kind was a group's; on a capture its detail is the report's excerpt, which the page draws as plain text. The model
  gets the first excerpt whole and of the others what they say that is new, and gives one verdict. One sent with
  `always_notify` neither joins nor is joined. The event's answer to its sender is the same.
- Why we had to change: one evening's test run made 138 captures of the same few memory-cap kills. Each was a question of a
  minute to a model that takes one at a time, so 116 verdicts came after the push's wait and 11 after the half hour in which
  a late push still goes out. A real fault in that queue would have waited behind them.
- Original design was wrong because: it took one report for one problem. That holds for a person's report and a tool's
  finding (which has a key), and not for a watcher that reports each time a line matches.
- Measured on the 421 captures the local store held (52 days), through this code with a model that takes 60 s a
  question: 65 joined, all on that evening, whose 138 questions became 73. The median wait for a verdict fell from 1,021
  s to 148, and none passed half an hour (39 did). None of the 65 had been worth a push. No disk stall, no I/O error and
  no `always_notify` capture joined or was joined, and no verdict came later than without it. On the real model a joined
  storm of 15 was kept quiet in one question of 45 s, and one with a database's kill put among a test's 11 was pushed,
  naming it.
- Lesson: when one happening is reported over and over, let a report join the one still waiting instead of queueing behind
  it. Join only on a mark the happening itself makes, whole: here the path the kernel took, function by function. Joining by
  the pattern that caught it would have saved more questions and put a real stall inside a harmless storm. Join only while
  nothing was asked or decided about the first, so no answer is given for a report it never saw; keep every report whole;
  show the reader what differs (a disk's number is not noise); leave out what a person said always counts. Then replay every
  stored report both ways, and look for one that comes later or is lost.

## 2026-12-25 Events of one happening are known by the name their sender gives it
- Changed: `/api/events` acts on `path`, which it had stored and never read, and on `paths`, a list of the same. An event
  that does not always push, of a capture that an earlier event of the same client told the user of, is judged with that
  said, leaves no note when kept quiet, and no event of a capture counts as a repeat of another. An event with no `path` is
  as before, and each event still has its own case and its own push.
- Why we had to change: the watcher that sends the events began to post a line at once and the finished capture minutes
  later. One kill became two notes and at times two pushes, and a verdict could count the finished capture as a repeat of
  its own alert.
- Original design was wrong because: it took one event for one happening, which held only while the sender waited for the
  end. The name that ties the events together was in every one from the start, and nothing read it.
- Lesson: when the parts of one happening arrive one by one, know them by the name their sender gives the whole, within what
  that sender sent, and look it up where the parts are stored rather than keep it a second time. Use it to say what is known
  already, and do not merge the records: a first build that joined all parts into one case needed that case to open, be
  judged and push again, and so put each alert's push at the mercy of the state the others had left. Hide only what
  was judged: a part nobody judged keeps the sign that says so.
- After its review: a finished capture that another capture's report had joined (one question, one note) still counted as
  told, so a quiet verdict closed the note they shared. What is said to be known must cover all that the question holds.
  And tried on the real model, a line that named the alert's case and time alone left it to guess what the user knew: it
  pushed the same failure again. Say what was told, in the words it was told in.

## 2026-12-25 A list that parts read as "the fixes" says which of its items is none
- Changed: a button on a finding can be a look: one of a tool that changes nothing and takes no confirm
  (`toolspec.only_reads`), first the host card's Log on a failed unit (`journal`). Each button in `/api/status` says so in
  `reads`; the page and `hk tui` run such a one at one tap, with no confirm and no `for`; and it is never a case's or a
  push's fix (`CaseBook.fix_of`), nor "a different fix" to the safe list (`SafeList.consider`). In the same batch a case's
  `fix.label` became the card's own button's label where the fix is that button (`confirm_label` keeps the tool's), a
  detail view's button names its finding as the row's does, and a card has an address, `#card/<id>[/<host>]`.
- Why we had to change: a failed unit's row offered Restart and no way to see why it failed; the unit's log was a form at the
  page's end, with the host and the unit to type.
- Original design was wrong because: `action` meant "the finding's fix" everywhere it was read: the first one became the
  case's fix, any one but the approved made a comeback "another rule's" and kept it silent, and every one asked. The first
  button that fixes nothing would have been pushed as a fix for a slice, which has no Restart.
- Lesson: when a list is read by several parts as one kind of thing, give each item its kind before the first item of another
  kind goes in, computed once where the list is made, and let each reader ask for the kind it acts on. Look for the
  readers that ask "is the list empty": those change meaning without a line of theirs changing.

## 2026-12-25 What is on the screen is kept up to date, not only what is busy
- Changed: the page asks for what is new on whatever case it shows: every 1.5 s in a turn and after a tapped fix, every 15 s
  otherwise, open or closed, and draws it again when a field of it changes. The redraw 3 s after a fix and the status poll's
  own look for a turn on the shown case are gone.
- Why we had to change: the page a push opens said "No verdict yet" until the next tap: the verdict came after the push for
  306 of 586 cases, the median 6 minutes later, and nothing brought it. A tapped fix said "the result lands here", and drew
  once, 3 s later; one of the two on record took 176 s.
- Original design was wrong because: the poll was built for a conversation, so it ran while one did. Each other thing that
  can change on a case then needed its own special case, and most had none.
- Lesson: a view that a person reads and waits on polls for as long as it is shown, and asks its answer what changed;
  "is something busy" sets only how often. A list of the things that may change is always missing one.

## 2026-12-25 A load that failed answers no question with its defaults
- Changed: `/api/tools` (and `hk list --json`) give each tool `reads` (`toolspec.only_reads`: it loaded, changes nothing
  and takes no confirm), false for a tool whose tool.toml did not load. The page draws a button in a card's detail by it,
  as a finding's row does by its own `reads`, and judges nothing from `changes` and `needs_confirm` itself.
- Why we had to change: a tool whose tool.toml does not parse keeps the loader's defaults, `changes` false among them, and
  was read as a look: an auto-fix with it went dead with no push, its button asked nothing on the page, and its case's fix
  was voided. A detail's button, which the page judged by the same two fields, was drawn as a change while it asked nothing.
- Original design was wrong because: a default stood for "not read" and read as the harmless answer, and a second client
  answered the same question from the same fields by a rule of its own.
- Lesson: where a load can fail, its defaults must not read as the harmless answer to anything asked later: answer each
  question once, where the load's outcome is known, and send the answer.

## 2026-12-25 A thing has moved when a person could see that it has
- Changed: the page holds a tap that moved by 1 px or more, up or sideways, where it held one whose top differed at all. A
  case's first draw leaves Close live, a laptop's cards are packed inside the draw, and a run's offer and a redraw of a
  host's notes are under the same rule.
- Why we had to change: a panel followed to its new end put Send and Stop 0.25 to 0.75 px off at every poll of a working
  turn, so both were dead two fifths of the time (22 of 40 taps on Send went out, 40 after). A laptop held 24 taps of 117
  for one changed card, none of which had moved. A chip that slid sideways into an ended one's place stayed live.
- Original design was wrong because: it compared measured places as if they were exact, in one direction, and measured
  while the layout was still on its way (a card had no span until the observer ran).
- Lesson: compare measured places with a tolerance taken from the largest shift measured, in both directions, and measure
  once the layout the code itself owes is done. Count the held taps in a real browser while the page is at work: a stand-in
  layout puts everything on whole pixels.

## 2026-12-25 A tap says whose it is
- Changed: a tap on a case or a finding (`POST /api/cases/<id>/<verb>`, `/api/cases/<ids>/dismiss`,
  `/api/findings/<id>/dismiss`) takes `case`, the case of the Claude turn that typed it. A turn's `hk` sends it from
  `HK_CASE`, as with a run, and refuses the tap (exit 2) when that is no case number. What the tap leaves then names the
  turn: the timeline (`dismissed by Claude Code, working on case 12: <reason>`), the close reason (`resolved by Claude
  Code, working on case 12: <reason>`, `dismissed: Claude Code, working on case 12: <reason>`, `withdrawn by ...` for a
  tool), and the message another conversation gets of it, which is housekeepd's own. A person's tap, at the page or in a
  terminal, leaves the words it left before.
- Why we had to change: turns resolve and dismiss cases as part of their work, and a case's timeline did not say whether a
  person or a turn had ended it.
- Original design was wrong because: the routes were made for a person's tap, so who tapped was in their words and not in
  the request.
- Lesson: an action that more than one kind of actor can take carries who took it as a field of the request from its first
  version, and every text about it (a log line, a reason, a message to someone else) is filled from that field.

## 2026-12-25 A line a person teaches names the thing they meant, not one sighting of it
- Changed: a Noise or Should-have-pushed tap on a hog writes the job into the host's notes, `<name> busy on the CPU:
  <command>` or `<name> using much memory: <command>`, where it wrote the first 80 characters of the title: the share, the
  pid and the start of the command. The host tool's hog notes (`note [cpu:<name>] ...`, `note [mem:<name>] ...`) hold 160
  characters of the command, where they held 80.
- Why we had to change: a job the user had called noise was pushed again at its next run, in 3 of 3 replays: the line named
  the last run's pid, and the model answered that it covers another one. Of 199 stored hog commands 180 were cut at 80
  characters, one inside its program's path, so with the pid gone two jobs of one program could read alike.
- Original design was wrong because: the title was at hand, and it was written to describe one sighting. What makes two
  sightings the same thing was a part of it, and the cut fell there.
- Lesson: when a person's word on one case is kept for later ones, keep what names the thing across its sightings (a name,
  a command) and leave out what is one sighting's (a pid, a share, an age, a time). Then check that what is kept still
  tells two things apart, back to the place that first cut it.

## 2026-12-25 Every write of a text the door may change answers with what was stored
- Changed: `POST /api/notes/<host>/append` answers `{"ok": true, "notes": <the notes as stored>}`, as a whole save does (it
  was `{"ok": true}`), and `hk notes HOST --append` says when part of its line is stored as `[redacted]`.
- Why we had to change: a line whose password was hidden was "added" with no word of it, while `--set` said so.
- Original design was wrong because: the answer was made for the one writer that needed it, the page's save and its next
  `read`, and the second route kept its bare `ok`.
- Lesson: when a store may change what it was given, every route that writes there answers with what it kept, from one
  place, so no client can say "saved" of a text that was not.

## 2026-12-25 A command drawn for a person is one that can be pasted
- Changed: `hk` draws a button of a tool that has one host, the run's own, with no `--host` (`hk run backup-retry step=x`),
  in a run's output, `hk status`, the dashboard and a kept detail; and a run typed with no host draws the others with the
  host it ran on. Both come from the `hosts` of `/api/tools`, the list the page draws its forms from.
- Why we had to change: a run typed with no host drew its Retry as `hk run backup-retry --host '<host>'`, which no shell line
  runs as it stands, though the tool has one host and `hk run` needs none there.
- Original design was wrong because: the terminal knew only what was typed, and a placeholder stood in for what it did not
  know, while the server's tool list, read for another reason just before, said it.
- Lesson: a command shown to a person is one they can paste. Where a part of it is unknown, look for the answer that is
  already at hand before a placeholder goes in.

## 2026-12-26 One question about a log is one tool, wherever the log is kept
- Changed: the `journal` tool's `unit` takes `docker:<name>` (and `container:<name>`, the key of that container's finding):
  the container's log, read with `docker logs`, with the same `since`, `grep`, `lines` and words about what was cut. The
  host card's row of a watched container that is down has a Log button for it.
- Why we had to change: a failed unit's row led to its log in one tap and a container's row led nowhere. Asked by hand,
  `unit=container:web` passed for a unit's name and answered "0 lines", which reads as a quiet container.
- Original design was wrong because: the parameter was named and checked for what systemd knows, and Docker's default
  keeps a container's log in a file of its own.
- Lesson: when a reader's question is asked of a second kind of thing, that kind gets a prefix in the same parameter, with
  the same bounds and the same way out, and no tool of its own. A name of that kind is read where its log is kept or
  refused, never looked up in the wrong place and answered with "0 lines".
- The second kind also counts in its own way. `docker logs --tail` counts its entries, and a line over 16 KB is several, so
  a read cut by the cap came back short of the number asked for and passed for the whole log. Its lines keep their colour
  codes too, which journalctl takes out. What "the same bounds" means is checked against what the second program really
  writes, and the stand-in for it in the tests writes it the same way.

## 2026-12-26 "Nothing" is said only of a name that exists
- Changed: `GET /api/history` answers 404 for a metric no host has when a host is named too (it was `points: []`), and for
  a host nobody knows. `GET /api/metrics` takes no `host` and no `prefix` as well, answers who has each name in `hosts`,
  and is a 404 for a host nobody knows (it was an empty list). `hk history` with no metric lists the names there are.
- Why we had to change: `hk history <wrong name> --host <host>` said "no data", exit 0. Of the 292 reads Claude's turns
  made, 45 named a metric no host has and were told that, and nothing said where the names come from.
- Original design was wrong because: whether the name exists was asked only where the answer had to pick a host, so with a
  host named an unknown metric and a quiet one gave the same empty list.
- Lesson: an empty answer reads as "I looked, and there is nothing". A read that takes a name first checks that the name
  exists, and refuses it otherwise, naming the command that lists the names there are.

## 2026-12-26 An undo of a name nobody knows is refused, as the act it undoes is
- Changed: `POST /api/expected` with `expected: false` and `POST /api/tools/<name>/enable` answer 404 for a name that is no
  item's and no tool's (`hk expected ... --undo`, `hk tool on`: exit 2). Both said `changed: false`, exit 0. So an Undo
  sent twice is a 404 the second time, until the item is seen again: the first forgot it.
- Why we had to change: with the host, the port or the tool mistyped, `hk` said "nothing to undo" and "was not off", and
  the item stayed silent or the tool off, though both help texts promised exit 2.
- Original design was wrong because: the marking form had to find the item and so refused, while the undo only deleted
  what matched, and "nothing matched" was taken for "it was undone before".
- Lesson: an act and its undo check the name they are given by the same rule. "Nothing to do" is an answer about a thing
  that was found.

## 2026-12-26 A renamed field's old name goes with its last reader
- Changed: the answer of `POST /api/tell` with triage off says so in `triage: "off"` alone; the same word under the field's
  name of before 2026-11-03 is gone, and `hk tell` reads only the new one.
- Why we had to change: it was kept "for older clients", and there is none: `hk` is installed with the daemon, in one step.
- Original design was wrong because: the alias was kept without asking who still reads it, so nothing would ever end it.
- Lesson: an accepted form stays accepted where someone may still send or read it (a config key, a stored text). Between
  two programs that are installed as one there is no such someone: rename both ends in one change.

## 2026-12-26 A tap on the safe list says whose it is
- Changed: `POST /api/safe/offer/<id>/approve`, `/api/safe/entry/<id>/<verb>` and `/api/safe/<code>` take `case` from the
  CLI token, as the taps on a case and a finding do ("A tap says whose it is", 2026-12-25). The entry's `approved.via` and
  `resumed.via` are then `by Claude Code, working on case 12`, where they were `hk`, and its `pause_reason` says `paused
  by ...`. `hk safe approve|resume|pause|remove` typed by a turn with no case number in `HK_CASE` is refused (exit 2).
- Why we had to change: an approval a turn typed read "approved with hk", as the user's own.
- Original design was wrong because: `via` answered which client asked, and there was one kind of actor behind each.
- Lesson: when a field that says who acted gets its first new actor, look for every other route that keeps the same fact:
  the day before, only the cases' and the findings' got it.

## 2026-12-26 A yes names what it is for, where the screen can have moved
- Changed: in `hk tui` an Allow and an Accept ask once more, and the question holds the command whole, or the suggestion's
  title; they were posted at the Enter that sent the marked tap. No other tap got a question. Every question now opens
  at its top: opened at its typed line, a long command showed its end alone, with nothing saying that more stood above
  it.
- Why we had to change: a refresh every 2 s can put another tap under a number between the reading and the "1, Enter"
  (another prompt, or the case's Accept once a prompt is answered elsewhere), and the pair would then let a command run
  as root that nobody had read. Found by reading the code, not seen to happen.
- Original design was wrong because: a mark holds the tap's identity through a refresh, but a number is turned into a mark
  only when it is typed, from the frame drawn last, and that frame can be newer than the one the person read.
- Lesson: on a screen that redraws itself, a short key stands for what was read, not for what is there now. Where the act
  can't be taken back, ask on a screen that no longer moves, and put what it acts on into the question.

## 2026-12-26 Every time on the page is on the hub's clock
- Changed: `/api/status` and `GET /api/cases/<id>` carry `zone`, the name of the time zone the server's words are in, and
  the page draws the timeline's times and a chart's axis in it (`wall`, `setZone` in web/chart.js). They were in the
  phone's own zone.
- Why we had to change: beside a line that says "×3 since 14:05", written by the server, a phone in another zone showed
  the same moment as 23:05.
- Original design was wrong because: a browser's date functions give the device's zone unasked, and at home both agree.
- Lesson: where a server writes some of the times on a screen and the client draws others, the server names the zone and
  one function draws every time in it.

## 2026-12-26 A save names every text its writer has seen
- Changed: the `read` of `POST /api/notes/<host>` is one text or a list of texts, and the save is taken when the notes
  read as one of them, each compared as the door shows it. The page sends the text it read and every text it has sent
  since that may be stored: one whose save got no answer that gives the notes back. A refused text was never stored and is
  not sent. `hk notes --set` sends one. It replaces "a save whose text is what the notes read now is taken".
- Why we had to change: a save that landed with its answer lost, then more typing, was a 409 on every later save until a
  reload, which dropped the typed words.
- Original design was wrong because: `read` named the one state the client knew of, and after a lost answer it can't
  know which of two there is.
- Lesson: a client whose write got no answer doesn't know what is stored. Let its next write name every state its own
  writes could have left, and refuse only a state that is none of them.

## 2026-12-26 What a question says the user will see is a test
- Changed: a CVE watch's finding says how the watch knows that its thing is live, in brackets after the package and in
  its group's words: `openssl 3.0-1 (seen in rsync); fixed in 3.0-2`, `(setuid or setgid: <files>)`, `(scripts: their use
  can't be seen)`, `(what runs it couldn't be read)`. A program's name there is held to the tool's own characters and 20
  of them, and the watch's own processes are `the CVE watch itself`. The summary counts `N known exploited, M of them
  live` (it told three kinds apart), with `K not judged` for what only a container that stopped under the watch might
  run; `--detail` has one section of them (it had three), and the summary's `M read, N with a fix` is gone, which counted
  what the run read. What didn't answer reads `Not answered: OSV (HTTP 500)`, on the card and in the note alike (they
  were `Not answered: OSV did not answer (HTTP 500)` and `OSV did not answer (HTTP 500)`).
- Why we had to change: the user accepted that a backup reading a package's files can cause a false push, on a question that
  said "The push names the program holding the file, so it's easy to tell", and another limit whose pushes are "marked".
  Neither was ever in the finding, nor so in the push: it was the same line whether a service ran the code or nobody was
  seen to. Both approved entries of `docs/limitations.md` said otherwise for six weeks.
- Original design was wrong because: the words of the question came from what the tool knew, and nobody looked at what it
  printed. The difference was told in the summary and the detail, which a push doesn't carry, with three fields and two
  functions to keep it.
- Lesson: when a person accepts a limit because of what they will be shown, a test pins those words where they will read
  them, in the change that writes the entry.

## 2026-12-26 "Not known" is for what is not known
- Changed: the inventory puts the `exposed:*` flags of what the kernel listens on (an NFS server's port, a WireGuard
  tunnel's) on the kernel's own row, and names an exposed listener whose program has no row on a card line of its own,
  `Exposed, by no program listed here: <program>:<port>`. Both stood under `Exposure not known`, which now names only a
  tunnel program or a container whose exposure really can't be told.
- Why we had to change: whoever looked for what is exposed read the rows, as the scout is told to, and an NFS server open to
  the network was on none of them; the card's line said that nobody knew.
- Original design was wrong because: the line was made for a listener with no row to flag, and took its words from another
  line that was already there for what couldn't be read.
- Lesson: "not known" is said only of what was looked for and not found out. What is known and has no place gets a place.

## 2026-12-26 A broken file costs what it could have said
- Changed: `hkinv.lang_tools` returns a third part, the homes whose list of crates can't be read, where one broken list
  made all of cargo a source that didn't answer. The CVE watch names the home under Not asked, prints `unknown` for each
  program that serves from its `.cargo/bin`, and stays whole. A crate that cargo built from a folder has a source of its
  own there (`LOCAL_CRATE`), and is counted, not asked.
- Why we had to change: one person's broken file ended every run of a host as incomplete, for as long as it stayed broken,
  and no finding of that host could close.
- Original design was wrong because: "a source that failed" was one word for a feed that is down for an hour and for a file
  that nobody repairs.
- Lesson: that of 2026-12-24, "A read that decides one finding holds that finding, not the card", for a list with many
  owners: ask what the unread part could have said, and hold that alone.

## 2026-12-26 What another program may change is asked for each time
- Changed: with no `triage_model`, the first name the model's server lists is asked for with each chat. It was asked for
  once and kept until housekeepd was restarted.
- Why we had to change: a model served under a new name was asked for by its old one, and triage gave up on every case until
  a restart, while the check that asks whether the server is there said yes.
- Original design was wrong because: it saved a request of a few milliseconds beside one of minutes, and nothing ended what
  it kept.
- Lesson: a name another program gives is asked for each time it is used, unless something says when what was kept is over.

## 2026-12-26 Who a piece of work is for is kept with the work
- Changed: the end of a turn pushes when it comes 2 minutes or more after a person's first word or tap: typed words as
  before, and now Accept, Look into it, a look started now (one that a Claude turn starts with `hk scout` too: the route
  doesn't say who called), an Approve or a Reject, and an answer to the turn's question. That time is in a new column,
  `cases.agent_asked_at`, written where they ask and cleared at the turn's end or a Stop, so a restart, the usage limit or a
  daemon killed outright changes nothing: the end still pushes, a failure is `Claude failed: <the case's title>`, never "A
  turn nobody asked for failed", and the turn says that it waits for the limit though another case has named that reset. A
  turn that waits for an answer is carried on after every restart, where a second one gave it up; its question rings at
  night too, each time it is asked. The version before opens the store, and leaves the column as it finds it.
- Why we had to change: the user tapped Accept, put the phone away and heard nothing, though some of those turns had ended
  by leaving them a step. A question asked again after a restart at night waited for the digest, though they had started
  that turn a minute before, and one that waited for them would have been given up at the second restart.
- Original design was wrong because: whose turn it was lived in the process that ran it, as three marks (typed words, a
  tap that reached it, a start by housekeepd), and each rule read some of them. The process ends before the turn does at
  every restart and every limit, and a new one knows only the words it was handed. The first try kept one time in the
  process and wrote the row at each cut. Its review found four cuts that didn't write: a kill in the first 2 minutes, a tap
  on a turn at work, a tap on one that waited for the limit, and a verdict told to a turn that had just finished.
- Lesson: who a piece of work is for is a fact about the work, known in full at the moment they ask. Write it there and
  then, once, where the work is kept. A list of the points where the worker can end before the work does is never complete
  (2026-11-06, "never a mark each writer must carry", said so already), and a write at the asking needs no such list. Ask
  what each way of asking (a word, a tap, an answer) should get, from the start: a rule written for one of them misses the
  others in silence.

## 2026-12-26 Green says that nothing is wrong, not that there is nothing to read
- Changed: a status fence takes one more bare word, `quiet` (`hktool`'s `Report.quiet`, `blocks.Parsed.quiet`): the tool's
  word that nothing in this run's text needs reading. `/api/status` gives each card `folded`, the hosts whose tool said so
  and that show no finding and aren't grey, stale or cut off. The page and the dashboard draw those as one line, `web1,
  vps: ok`; their sections stay in the status whole. An older client draws every section, and nothing for the word.
- Why we had to change: the user picked that hosts with nothing to say share a line. With seven hosts the three cards of
  checks were a third of a phone's cards, most of it lines that say the same.
- Original design was wrong because: it took green for "nothing to say". The card of the GPUs would have become `gpu1,
  vm1: ok` and lost the temperatures it is there for, and the CVE watch would have said "ok" of hosts that no feed covers.
  A fresh reader of the design found both before anything was built.
- Lesson: before a view leaves out what is "fine", ask who knows that its text says nothing. A colour is made from the
  findings; a value people look for has none, nor has a thing nobody looked at. Let the one who wrote the text say it, per
  run, in a word whose absence shows everything, and send the whole beside the list of what may be left out, so that every
  other view (one host's own, the detail, an older client) keeps it.

## 2026-12-26 A second view of a count reads the first one's record
- Changed: a case's `agent` has a new field, `helpers`: the subagents its turn has at work and what each does, in one line
  of the server's words ("" with none), which the case page, `hk tui` and `hk ask` show (`hk ask --json`: `{"helpers":
  "..."}` when it changes). `subagents.at_work` gives the ids that `subagents.counts` counts.
- Why we had to change: the user saw nothing on a case that said its turn had subagents working, least of all after the
  main turn's words, when nothing at all showed until the last of them had ended.
- Original design was wrong because: it counted them from the turn's stream, by their start and end events. The turn's chip
  on the home page counts by the hook's records, which also know an agent that waits on its own background command; the
  stream's starts cover Bash calls as well. The two would have disagreed, and each event missed would have left one at
  work for ever. A fresh reader of the design found that before anything was built.
- Lesson: before a view counts what another view counts already, take who is counted from the source the first one reads,
  and only what is missing there (what each does) from the new one, joined by an id both hold.

## 2026-12-26 What a chart says is worked out where the numbers are
- Changed: `GET /api/history` says of a window what a chart of it shows: `from`, `to`, `unit`, `last`, `low`, `high`, `scale`,
  `first`, `avg`, `count` and `old` beside `points`, and takes `points=N` for that many slices, with a row of nulls in a
  hole. `since` counts back from `to` when both are given, and a time that is `nan` or `inf` is refused. A `chart` block
  takes `name` or `names`. `term`'s `history` callback gives back that answer, and no longer a list of averages; a chart's
  line in a terminal is `<name> <last value>  <bars>  <range>, lowest <time>`, and `hk history` prints the times, the unit
  and the count of samples, no longer of points.
- Why we had to change: a chart had no unit, no time of its extremes and nothing to read under a finger. A day of 74 to 76 %
  filled the drawing's whole height, a week's line ran straight through an hour without samples, a day that wasn't over
  ended at its last sample, and a week cost 317 KB each time a card asked.
- Original design was wrong because: the route gave rows and left the meaning to whoever drew them. So the page and the
  terminal each had a scale and a way to thin, and each guessed at holes from the spacing it saw after thinning, where a
  short one can no longer be told from a slow metric.
- Lesson: what a series of numbers says (its unit, its extremes, where it has a hole, the scale it is read on) is worked out
  once, where every sample is and where it is known how often one comes, and is sent beside a thinned copy. A client left
  with rows alone guesses, and two clients guess differently. And what the source knows is used, not worked out again from
  the data: how often a metric comes is its tool's schedule (or the median time between its samples where that is longer,
  as a tool may store a metric less often than it runs), where the time that nine of ten samples come within read a
  machine that was off often as one that is slow.

## 2026-12-26 Words written about "now" keep the time they were written
- Changed: in a case's timeline a chart that counts back from now ends when its line was written (`md.js` `at`), in Claude's
  words and in a tool's kept output.
- Why we had to change: charts came to Claude's answers, and "it went down to 31 % at 05:10" would have stood over another
  curve the next day. A tool's chart in a fold had been such a one since the folds: it drew today under a run of last week.
- Original design was wrong because: `since` was read when the chart was drawn, and a card is drawn when its tool has just
  run, so the two times were the same until a chart stood in a record.
- Lesson: a relative time in something that is kept (a window, an age, "today") is counted from when it was written. Ask of
  each relative value what "now" is for a reader who comes next week.

## 2026-12-26 A state read by the clock holds the last event until the next one
- Changed: a `chart` block has a third form, `{"days": 14, "metrics": [...], "names": [...]}`, how each of the last days ended
  for results stored as 1 or 0, on every host that has them; `GET /api/days` answers for it (`charts.days`), and `term`'s
  `history` callback with no metric (`history(None, spec)`). A tool stores such a result for today alone: 0 when a run that
  ended today failed or one is overdue, 1 when nothing of that holds and a run ended today, nothing otherwise (`updates.ok`,
  `night_result`). `hktool.bar(value, mark)` writes `{{bar:93/50}}` into card text
  and table cells: the page and the terminal draw it, plain text drops it. An older client shows either as it is written. A
  table whose head has no words draws no head.
- Why we had to change: the user picked a row of squares for the last 14 nights of each host's updates and of the backups, a
  failed night in red, and bars for the AI accounts and the fullest disks.
- Original design was wrong because: the result was stored at every run of the tool, the last run's whatever its day, and the
  days were worked out from it. Read every few minutes, a night that failed at 03:00 still reads 0 on the next day until the
  next run. A day red at its lowest value made one failure two red squares (found by a fresh reader before anything was
  built); the rule that took its place, red only where the value fell that day, made an hourly job that failed from 22:00
  to 10:00 a green second day (found in review).
- Lesson: a value that says how the last event went, read by the clock, holds that event until the next one: across midnight,
  across a weekend. Don't undo that where it is read. Store the value only for the period it is of, and nothing while that
  period has had no event and none is overdue. Test it with an event whose value outlives its day, and with a failure that
  crosses the boundary.

## 2026-12-26 A column one client moves aside, no client drops
- Changed: in the terminal a table's last column with no heading (a column of notes) is no longer wrapped down to 12
  columns and then dropped: a note that doesn't fit beside its row stands on lines of its own under it, dim, as on the page
  (`term._table`). `hk`, `hk tui` and `hwstat` draw it so; with no width to wrap to nothing changes.
- Why we had to change: a card's rows became a table with a bar, which took 25 columns or so, and at ordinary widths the
  terminal dropped the whole column: each account's cost, which one is logged in, "stale" and the age of a reading.
- Original design was wrong because: a narrow table had two rules, the page's (notes go under their row) and the terminal's
  (the last column wraps, then goes), and only the page's kept the words. Nobody saw it while the last column was a short
  one that a wider card held.
- Lesson: where one client moves a part aside for want of room, every client does, and none leaves it out without saying so.
  When a change makes a row wider, look at every width each client draws it in, at what goes first.

## 2026-12-26 A caller that may do less is held at one door, by a list of what it may
- Changed: a config key `page_viewers` (addresses, as `page_devices`): the user's login from such a device may GET
  `/wall/`, `/static/`, `/api/status`, `/api/history` and `/api/days`, and gets a 403 that says so for everything else.
  A config key `[paths] wall`: a folder of the operator's own, served at `/wall/`. `/api/status` has `started`, when the
  daemon started.
- Why we had to change: the user hung a screen on a wall to show how things are. In `page_devices` it could have answered
  prompts and run fixes, and so could every program on that machine.
- Original design was wrong because: it knew two callers, the page and the CLI, and both may do everything. The routes below
  ask only whether a caller is the `page`, to ask more of it (the run code) or to refuse it what is Claude's to say. A third
  word would have passed each of those as the CLI does: a viewer could have run a tool without the run code.
- Lesson: when a new kind of caller may do less than those there are, refuse it at the one place every request passes, by a
  short list of what it may do, before any route sees it. A check in each route ("not the page", "not a viewer") misses the
  next route, and each `who == "page"` already there takes an unknown word for the more trusted caller.

## 2026-12-27 A slice that saw both is not one nobody measured
- Changed: `GET /api/history` takes `state=<metric>`, a second metric of the host that is stored as 1 or 0: each of `points`
  then has a fifth element (1, 0 or null) and the answer a `state` for the last value. A history chart block takes `state`
  (`{"metric", "on", "off"}`; `states` beside `metrics`): the page colours the line by it and says its word, the terminal says
  the word. Neither changes a request or a block without one, an older page draws such a block as it did, and term's `history`
  callback gets the metric's own state in its `spec`.
- Why we had to change: a chart said how much there was and never what was being done with it: a line that falls because
  something draws on it and one that rises because it is filled looked the same.
- Original design was wrong because: nothing was wrong with the chart. The first form of this change gave a slice that saw both
  states no state, as it gave one that nobody measured, and the page drew both grey, "not known". At 30 days, where a slice is
  about four hours, a third of the line of a state that changes twice a day was grey though all of it was measured; the page
  named the grey only where two slices stood in a row, which two changes in neighbouring slices make too; and over a year one
  day on which the state never changed had the only colour. Now a slice says what held for most of it and null is for what
  isn't known alone. What depends on how many saw both (whether the window is too long for the state to be told at all) is
  counted at the source, from each slice's share, before it is rounded to 1 or 0.
- Lesson: null is for what isn't known. Where a summary saw more than one value, say the one that held for most of it, and
  decide what depends on how mixed it was at the source, while that is still known. Try the longest windows on real numbers
  with one odd day in them.

## 2026-12-27 What a thing is, is asked of what knows it, not read from its size
- Changed: the GPU card shows the VRAM of a card whose memory chips the driver names the maker of (`mem_info_vram_vendor`),
  and `vram_used_pct` is stored of it. With it, `hktool.bar` takes a `kind`, written `{{bar:93 cpu}}`, `hosts.toml` a host's
  `color`, and the status' `hosts` carry it; each is optional, and nothing written before reads otherwise.
- Why we had to change: a small card in a host with much memory showed how much of the host's it had mapped, and its own
  nowhere.
- Original design was wrong because: it told a chip that works out of the host's memory from a card with its own by size: what
  may be mapped is more than twice the VRAM. The kernel lets a GPU map a large part of the host's memory whatever the GPU is, so any
  small card in a host with much memory passed for such a chip.
- Lesson: before a rule tells two kinds apart by a ratio or a size, look whether the system names the kind. A ratio is only as
  good as the machines it was tried on.

## 2026-12-27 A page has as many addresses as it answers at
- Changed: `page_url` may be a list. The first address is what every push and link opens, as the one string was; a POST whose
  `Origin` is any of them is the page's own. One address in a string means what it did; a string may also
  hold several, with commas or spaces between them. With it, the config takes a table `links`
  (a label and an address each) and the status' `links` a list `more` of them: buttons in the page's header.
- Why we had to change: the page got a second address (a name of its own beside the host's name and a port). From the one that
  `page_url` didn't name everything could be read and every tap was refused, so a move to a new address broke the old one, or
  each push that still linked to it.
- Original design was wrong because: one key answered two questions, "what does a link open" (one address) and "which origins
  are ours" (as many as the page answers at).
- Lesson: which address to link to and which to accept are two questions: link to one, and take a list of what is accepted,
  compared whole (scheme, host and port). An entry that is no address is taken out first: read as nothing, it would be equal
  to an `Origin` that is nothing too (`null`).

## 2026-12-29 A part of a machine is read with the machine, and named in its metrics
- Changed: the tool `gpus` and its card are gone. The host card reads the GPUs and a local model server (`tools/host/gpus.py`):
  a row for each GPU under the memory's, the server's line last. Its metrics are the host tool's, one of each for every GPU, by
  its name: `gpus.gpu_temp_c` is `host.gpu_temp_c.rx_6600m`, `gpus.gpu_power_w` `host.gpu_power_w.<gpu>`, `gpus.vram_used_pct`
  and `gpus.gtt_used_pct` `host.gpu_mem_used_pct.<gpu>`, `gpus.gen_tps`, `prompt_tps` and `slots_busy` the same under `host.`;
  `host.gpu_busy_pct.<gpu>` is new. The findings keep their keys (`gpu-temp:<bus>`, `model-server`, `no-gpu`) under the tool
  `host`. `hosts.txt` takes a line `<host> gpus <number>`: so many must be there, and fewer is `no-gpu`; with no such line
  nothing is expected, where the old tool warned on any host it ran on. A model server is looked for only where a GPU is, or
  `hosts.txt` has a `gpus` line (`gpus 0` too). All of it is read by a child of the host tool that is ended after 15 s; with no
  answer the card warns `gpu-read`, saying why, the keys that read decides are unknown, and no child is started beside one
  that still waits. A site's own `gpus/tool.toml` names a tool with no `run` now
  ("no run program"): delete it. `--no-gpu` is taken and does nothing. The stored series keep their old names: nothing renames
  them.
- Why we had to change: the user wanted a machine's CPU, memory and GPUs at a glance, in one graph. The GPU stood on another
  card than the machine it is in, and how busy it was, the number one looks for, was drawn as a bar and never stored.
- Original design was wrong because: the card was made of what an old script printed about GPUs, for the one host that had one. So
  its metrics named no GPU, and those of a second one were dropped without a word; and "there must be a GPU here" was said by
  where the tool ran, which a tool that runs everywhere can't say.
- Lesson: a reading belongs to the thing it is of: make the card, and the tool's scope, the thing that people think in (a
  machine), not the program that reads it. A metric of something a machine can have two of ends in which one it is, from the
  first day. What must be there is said in data, not by where a check happens to run. And a read that had a time limit as a run
  of its own needs one still as a part of another's: a hung driver must cost the card its GPUs, not the machine its card,
  nor hold the card's other findings open.

## 2026-12-29 Lines of one unit share a drawing, and the words for a colour are the ones a bar has
- Changed: a history chart block takes `kinds` beside `metrics`, a list of the words a bar takes (`cpu`, `memory`, `gpu`,
  `disk`, `plan`): its metrics in percent are the lines of one drawing from 0 to 100, on the page and in the terminal, each in the
  colour of its kind's bar. A block without it is drawn as before, byte for byte; a client from before the change draws a block
  that has it as a drawing for each metric. The colours of two kinds changed: memory is lime (it was violet), a paid plan violet
  (it was lime). `GET /api/history` answers as before, in 5 ms where it took 18, and a view of `hk` that is drawn again and again
  asks for each history once a minute.
- Why we had to change: the user wanted CPU, memory and each GPU of a machine "in the same graph with different color", to "see it
  in a glance". With a drawing for each, eight machines would have been 19 of them.
- Original design was wrong because: "each series gets its own drawing" was right for volts, percent and load, which share no
  axis, and was applied to those that do. The colours of the kinds of bar were chosen to be told apart as bars, each beside its
  name; as two thin lines that cross, blue and violet are one colour to one man in twelve. And each request asked which hosts have a
  metric by reading all of that metric's rows, which nobody noticed while a page had three charts.
- Lesson: whether things share a drawing follows from their unit, so let the block say what each is and the client decide by the
  unit. Before a colour gets a second use, check the pairs that meet there, for every kind of eye, by a number a test can hold.
  Before something that asks the server goes on every card, count what one drawing of the whole view asks, and time it on the
  real store.

## 2026-12-29 Two curves that are one reading are drawn once, and what shares a unit shares a graph with a key
- Changed: a history chart block takes `colors` beside `metrics`, a list of the colours a host may have: on the page its metrics of
  each unit are the lines of one drawing, on the scale that holds them all, with a key over it that says each line's name and
  what it ranges over. A block without it is drawn as before, and a terminal draws a line for each metric either way. A block asks
  for at most twelve metrics; it was eight. A drawing of several lines is `lines0`, `lines1`, ... for `readChart`; it was `lines`.
- Why we had to change: a card's detail had seven drawings, one under the other. The first two, a battery's percentage and its
  volts, were the same curve: the board reads the percentage from the volts by a table, so they had moved together by 0.999 over
  a day. The user saw it ("they seem very much correlated ... bit waste of space"), and missed others that were stored and not
  drawn at all: how much went in and out.
- Original design was wrong because: `kinds`, made the day before for percentages over the rows that say them, took its colours
  from bars and its axis as given, so nothing else could share a drawing: three packs' volts, which only say something
  beside each other, stood in three drawings with three scales.
- Lesson: before a metric gets a line, ask where its number comes from: one worked out from another that is drawn, or the sum of
  some that are, shows nothing new. What is compared belongs in one graph. The room that saves is for what is stored and
  not shown.

## 2026-12-30 Who may start a run and whether it asks first are two marks
- Changed: `page_only = true` stands alone; it needed `changes` or `needs_confirm`. Alone it marks a look that only the page
  takes: one tap, no confirm, the run code asked for, `hk run` and `hk read` refused. With a card or `every` a tool is broken
  (it was so before, for lack of the other two marks). The page has an address for a tool, `#tool/<name>`, which opens the
  panel and runs a tool that only reads; there a button of the same tool draws its run in the old one's place. A link of the
  config to a place on the page (`/#...`) opens in the same tab. A page that loads at a tool's address runs nothing.
- Why we had to change: a tool shows a picture that is the user's alone to look at, with buttons that take the next one. With
  `needs_confirm`, the only way to have `page_only` on a tool that changes nothing, every tap asked "Run ...?" first; without
  it any session's `hk run` could look too. And each tap's run was drawn under the button, so after five the picture stood
  five screens down.
- Original design was wrong because: `page_only` was made for a tool that records a word, and its rule at load took the two marks
  that tool had for what the door needs. The door needs one thing only, that no scheduled run goes past it, and the confirm was a
  habit of the first case.
- Lesson: a mark that says who may start something says nothing else. When a rule asks for a second mark beside it, write the
  reason down as what must not happen (a run that never meets the door), and refuse that alone.

## 2026-12-30 Lines of different units may share a drawing when each scale has a meaning of its own
- Changed: a history chart block takes `scales` beside `metrics` and `colors`, a list of `[lowest, highest]` in the metrics' order: on
  the page all its metrics are the lines of one drawing, each on its own scale, whose words stand at the drawing's sides in the
  line's colour. A block without it is drawn as before, and a terminal draws a line for each metric either way.
- Why we had to change: a card with a graph each for three numbers of three units was twice as high on a phone as it had been with
  one, and the user asked "why not combine into one graph?".
- Original design was wrong because: "whether series share an axis follows from their unit" (2026-12-29) took for granted that
  lines stand together to be compared. On a card they stand there to show whether one of them needs a look, and for that a unit
  doesn't matter: each has a value at which it does.
- Lesson: ask what the reader wants of the drawing. To compare, one unit and one scale. To see whether all is well, a scale each, named by who knows the
  limits, with the limit of each at one height. A scale taken from a line's own lowest and highest draws a number that hardly
  moves as one that jumps, and the same height means something else every day.

## 2026-12-31 A wait that explains also filters, so who drops the one says what becomes of the other
- Changed: a tool.toml takes `push_at_once = true`: a `fail` of the tool that two runs in a row have shown is due when its case
  opens, without the wait of up to three minutes for the model's why, which lands on the case's page.
- Why we had to change: for an alarm that somebody must hear now and whose own words say it all, the explanation adds nothing, and
  the minutes count.
- Original design was wrong because: the wait was made for the explanation (2026-11-03) and given to every push alike. It had come to
  do a second thing that no one had asked it to: what cleared within it never rang. Nothing said so in one place, and a first
  description of the switch left it out.
- Lesson: before a delay becomes optional, list everything it does, not only what it is for, and say beside the switch what goes with
  it: here that a short alarm rings too, and that an auto-fix, the notifier's window and its daily cap still hold.

## 2026-12-31 Who asks is checked for every request, and a route bounds its own work
- Changed: a request under `/api/` or `/out/` of the page's listener that the browser marks `Sec-Fetch-Site: cross-site` or
  `same-site` is a 403, a GET as a POST. `GET /api/days` takes at most 12 metrics (`charts.MAX_METRICS`), more is a 400; the
  page and `hk` ask for a chart's first 12 and say how many more there are, as a history chart does.
- Why we had to change: where a request may come from, and how much one request reads, are the server's to decide.
- Original design was wrong because: it tied the first to the method, and the second to what the clients draw.
- Lesson: decide who may ask where a request comes in, for every method, and give a route that reads many things in one
  request a bound of its own, whatever its clients draw.

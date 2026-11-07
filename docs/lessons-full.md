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
- Lesson: a rule that must hold on every path goes at the one door all paths pass, read from something no path can lose. When a second round finds another writer that forgot a mark, stop patching and ask where the door is. The 2026-11-05 lesson "A spawn's trigger decides its permission mode" still holds where the trigger is what can be trusted; on a suggestion the text itself is a model's reading of outside pages, so a person's reply is no reason to drop the taps. The cost: a typed reply on a suggestion takes a tap per change, as `auto` does not.
- Later round (scout wrap-up): the same road again. `_scouts` read `agent_held.typed`, a mark on the words that `init` takes away, so a reply cut off after `init` by a restart or a limit came back as the look and closed it `looked` with the reply's text. The door now reads `cases.agent_reply`, written by `_claim` and never cleared.

## 2026-11-06 A turn's built-in tools are a named list, not its rules
- Changed: every spawn of the CLI passes `--tools`: `agentrules.SCOUT_TOOLS` (`Bash`, `Read`) for a scout's own turn, `agentrules.AGENT_TOOLS` for every other. This narrows turns that already shipped: any tool not on the list is gone from a strict and a typed turn alike, among them the session-messaging, cron and routine tools.
- Why we had to change: a review of the scout's rules found that `dontAsk` refuses only what would have asked. On the real CLI, `ListAgents` and `SendMessage` ran in both `dontAsk` and `default`, with no denial and no prompt, and a release added two more session-messaging tools in a day. So a turn meant to be able to do only what `allow` says could reach other sessions.
- Original design was wrong because: it took the permission rules for the whole of a turn's reach, in every mode. Rules decide what happens to a tool that asks; a tool that never asks passes under them.
- Lesson: name the built-in tools a turn has as a list of what's wanted, in one place, rather than a deny list of what isn't, which every new release outruns. Check what the program really offers (`init.tools`) and test the list against it. Second round (fix round 7): the list did not cover MCP tools, which `--tools` doesn't name: on the real CLI `--tools Bash,Read` alone left 160 of them in `init.tools`. The scout's spawn also passes `--strict-mcp-config`, and with both `init.tools` is exactly `Bash` and `Read`; every other turn keeps its MCP tools, which take a tap under its strict rules. The fake had let MCP tools through on an assumption; it now drops them only under that flag.
- Later round: `SendMessage` and `ListAgents` joined `AGENT_TOOLS` at the maintainer's explicit allow, and `SCOUT_TOOLS` stayed `Bash`, `Read`. The list is what moved, which is what a named list is for: a tool that never asks comes in by a person's choice, written down in `docs/limitations.md`, not by a new release.

## 2026-11-06 A file one part reads stops only that part
- Changed: `AgentRunner.off_reason` checks only what every Claude turn needs. The scout's own files (its prompt and `[scout] notes`) are checked by `scout_off_reason`, which `maybe_scout`, `scout_now` (a 503, as before) and `status.scout.why` use, in words naming `[scout] notes`. `status.scout.why` can now carry that reason while `status.agent` is on.
- Why we had to change: the first design (R22) had `off_reason` check both kinds' files. An unreadable `[scout] notes`, with `at` unset too, then replaced the Ask box with one dim line, refused `hk ask`, dropped the Ask Claude button from pushes, and sent every cut-off turn at a restart to `failed`, all over a file those turns never read.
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
- Why we had to change: in strict mode every command off a short allow list took a tap. Two notes about one alarm and a battery case drew 117 prompts in half an hour, 116 allowed, a deploy among them.
- Original design was wrong because: a request that fixes go through one approval step became a tap on every command in any turn nobody typed, because those turns read text outsiders can write. Nobody counted the taps, and the question was never put.
- Lesson: count what a prompt costs before making it the rule. A control a person clicks through is worse than none: it says something was checked. Tap what is rare and matters.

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

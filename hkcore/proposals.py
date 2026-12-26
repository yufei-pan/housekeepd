"""Tools Claude Code wrote: a proposal is frozen as sent, the user reviews exactly that copy, and only approving it
installs it. Approving can swap out repo tools as one step; removing the tool turns them back on. Every change holds the
engine's lock, and the parent conversation is told only after it and the CaseBook's lock are let go: a full stdin pipe or
a slow spawn must not stall the engine's tick."""
import codecs
import difflib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import unicodedata

from hkcore import agentrules, blocks, durable, scrub, toolspec, triage
from hkcore.blocks import one_line
from hkcore.cases import USER, turn_name
from hkcore.store import CASES_KEEP_S
from hkcore.toolspec import HOSTS_TOOL, PROPOSAL_BYTES_MAX

NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,40}")
REPO_NAME = "that's a repo tool: propose a new name with --replaces"
REPO_REMOVE = "that's a repo tool: hk tool disable turns it off"
PROPOSAL_GONE = "this proposal was already decided or replaced"
EDITED = "the frozen copy changed after it was proposed, so it isn't what you'd be approving: propose it again"
NO_LOAD = "It doesn't load any more: %s"    # it did when it was proposed: a host its tool.toml names has left, say
KEEP_S = CASES_KEEP_S    # a decided proposal's frozen copy stays as long as its case: the case page reads it
#   (Proposals.review), and the 2 stored proposals are 263 and 382 bytes (the user's pick, 2026-11-14)
REASON_MAX = 1000
PROPOSAL_FILES_MAX = 32
#   10 times the most files in a real tool folder (3)
LINE_MAX = 500    # a longer line can hide its tail off the edge of a phone
#   twice the longest line in any real tool (251 characters); it keeps code from hiding off a phone's edge
BLANKS_MAX = 20
#   10 times the longest run of blank lines in a real tool (2): a longer run hides what follows it
PATH_DEPTH_MAX = 16    # a deeper tree overflows the recursion of a copy or a digest, which would be a 500
#   16 times the deepest real tool folder (1)
DIFF_LINES_MAX = 1500    # more lines than this differing: not diffed (difflib is quadratic), shown whole
#   difflib is quadratic: a diff this size takes well under a second
APPROVING = ".approving-"    # in the proposals folder while an Approve is between its first write and its last
_HUNK = re.compile(r"@@ -(\d+)(,\d+)? \+(\d+)(,\d+)? @@")
_IDENT = re.compile(r"tool:(\d+)")
# Standard-library modules a 3.9 host has and this daemon's Python (3.13, whose `sys.stdlib_module_names` is the rest)
# does not: removed in 3.10 to 3.13. A tool runs on the watched hosts, so a file named like one still replaces it there.
_STDLIB_GONE = frozenset("""aifc asynchat asyncore audioop binhex cgi cgitb chunk crypt distutils formatter imghdr imp
    lib2to3 mailcap msilib nis nntplib ossaudiodev parser pipes smtpd sndhdr spwd sunau symbol telnetlib uu
    xdrlib""".split())
_CODING = re.compile(r"[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)", re.ASCII)    # PEP 263's own pattern


class ProposalRefused(RuntimeError):
    """It can't be done now, though nothing was wrong with the asking; the text says why. The web answers 409."""


def _check_path(path):
    if "\\" in path:
        raise ValueError("%r: a path can't hold a backslash" % path)
    if path.startswith("/"):
        raise ValueError("%r: a path must be relative" % path)
    parts = path.split("/")
    if len(parts) > PATH_DEPTH_MAX:
        raise ValueError("%r: a path is at most %d folders deep" % (path, PATH_DEPTH_MAX - 1))
    if "" in parts:
        raise ValueError("%r: a path can't have an empty part" % path)
    if ".." in parts:
        raise ValueError("%r: a path can't hold .." % path)
    if any(part.startswith(".") for part in parts):
        raise ValueError("%r: no dot names" % path)
    if not all("!" <= c <= "~" for c in path) or any(len(part) > 255 for part in parts):
        raise ValueError("%r: a path is printable ASCII (no space), so it reads as it is" % path)


def _check_text(path, text):
    """A proposed tool's files are printable ASCII and newline only, so what the review draws is what runs: no tab (it
    prints as four spaces and Python reads it to column 8), no carriage return, escape, bidi mark, invisible or
    look-alike letter. A tool that needs other text writes an escape (a Python `\\u00b0`, a shell `printf`). No line
    ends in a space (a shell's `\\ ` reads differently from `\\`), none is over LINE_MAX characters, and no run of
    blank lines is over BLANKS_MAX: padding that pushes code out of sight. The same goes for a coding cookie (PEP 263,
    on line one or two): only utf-8 or ascii, since `# coding: utf-7` makes a plain-ASCII comment read as code.
    Refused naming the file and line."""
    for i, ch in enumerate(text):
        if ch != "\n" and not " " <= ch <= "~":
            name = unicodedata.name(ch, "no name")
            raise ValueError("%s line %d: U+%04X (%s) isn't printable ASCII, so the review can't show it as it runs: "
                             "write it as an escape" % (path, text.count("\n", 0, i) + 1, ord(ch), name))
    blanks = 0
    lines = text.split("\n")
    if lines[-1] == "":    # the piece after the last newline is not a line
        lines.pop()
    for n, line in enumerate(lines, 1):
        if line.endswith(" "):
            raise ValueError("%s line %d: it ends in a space, which the review can't show: remove it" % (path, n))
        if len(line) > LINE_MAX:
            raise ValueError("%s line %d: it is %d characters, over %d: break it up" % (path, n, len(line), LINE_MAX))
        blanks = 0 if line else blanks + 1
        if blanks > BLANKS_MAX:
            raise ValueError("%s line %d: over %d blank lines in a row push code out of sight: remove them"
                             % (path, n, BLANKS_MAX))
    for n, line in enumerate(text.split("\n", 2)[:2], 1):
        cookie = _CODING.match(line)
        if cookie and _codec(cookie.group(1)) not in ("utf-8", "ascii"):
            raise ValueError("%s line %d: the coding cookie %s changes how Python reads the file, so the review can't "
                             "show what runs: use utf-8 or ascii, and write other text as an escape"
                             % (path, n, cookie.group(1)))


def _codec(name):
    try:
        return codecs.lookup(name).name
    except LookupError:
        return name


def _line_count(text):
    """How many lines a file has: the fold's summary says it, so padding is seen before the fold is opened."""
    return text.count("\n") + (1 if text and not text.endswith("\n") else 0)


def _secret_in(name, files, known):
    """Why a proposal can't go, or "": the tool's name, a file's path or its text holds what the door would redact (a
    key, a token, a value from secret_paths). The review shows all of it through the door, so a person approving would
    see [redacted] and install the key. A text is checked whole, so a private-key block counts. Names the file and the
    line where the first change starts, never the value."""
    if scrub.redact(name, known) != name:
        return "the name holds what reads as a secret (a key, a token or a value from secret_paths): pick another"
    for n, path in enumerate(files, 1):
        if scrub.redact(path, known) != path:
            return ("file %d's path holds what reads as a secret (a key, a token or a value from secret_paths): "
                    "name it otherwise" % n)
    for path, text in files.items():
        seen = scrub.redact(text, known)
        if seen != text:
            at = next((i for i, (a, b) in enumerate(zip(text, seen)) if a != b), min(len(text), len(seen)))
            return ("%s line %d holds what reads as a secret (a key, a token or a value from secret_paths): "
                    "have the tool read it from its file when it runs" % (path, text.count("\n", 0, at) + 1))
    return ""


def _check_files(files):
    if not isinstance(files, dict):
        raise ValueError("files: expected a map of path to text")
    if len(files) > PROPOSAL_FILES_MAX:
        raise ValueError("at most %d files (this has %d)" % (PROPOSAL_FILES_MAX, len(files)))
    total = 0
    for path, text in files.items():
        _check_path(path)
        if not isinstance(text, str):
            raise ValueError("%s: expected its text" % path)
        _check_text(path, text)    # before the encode: a lone surrogate is refused here
        total += len(text.encode())
    if total > PROPOSAL_BYTES_MAX:
        raise ValueError("at most 256 KB of files (this has %d bytes)" % total)
    for path in files:
        parts = path.split("/")
        for i in range(1, len(parts)):
            if "/".join(parts[:i]) in files:
                raise ValueError("%s is both a file and a folder" % "/".join(parts[:i]))


def _set_modes(folder):
    """`run` 0755 and the rest 0644, whatever the umask, so a frozen copy and its installed copy have one digest."""
    for base, dirs, names in os.walk(folder):
        for name in dirs:
            os.chmod(os.path.join(base, name), 0o755)
        for name in names:
            os.chmod(os.path.join(base, name), 0o644)
    run = os.path.join(folder, "run")
    if os.path.exists(run):    # with none, the load refuses it
        os.chmod(run, 0o755)


def _remove(path):
    """A folder or a file gone, and fine if it never was."""
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path)
    elif os.path.lexists(path):
        os.remove(path)


def _texts(folder):
    """{relative path: (mode, text)} of everything in the folder: what's there, dot names included. No follow."""
    out = {}
    for base, _, names in os.walk(folder):
        for name in names:
            path = os.path.join(base, name)
            rel = os.path.relpath(path, folder)
            try:
                mode = os.lstat(path).st_mode & 0o777
                text = "-> " + os.readlink(path) if os.path.islink(path) else Path(path).read_bytes().decode(errors="replace")
            except OSError as e:
                mode, text = 0, "(can't be read: %s)" % e
            out[rel] = (mode, text)
    return dict(sorted(out.items()))


def _no_hunk(path, before, after):
    """What changed in a file whose lines are the same on both sides (a unified diff has no hunk for it)."""
    if before is None:
        return "b/%s: a new empty file" % path
    if after is None:
        return "a/%s: removed (it was empty)" % path
    if before.endswith("\n") != after.endswith("\n"):
        return "b/%s: the final newline %s" % (path, "was removed" if before.endswith("\n") else "was added")
    return "b/%s: only the line endings changed" % path


def _trimmed(a, b):
    """(a, b, n): the lines of two versions with what they share at the head and the tail taken off, three lines kept
    each side as context; the hunks of a diff of them number their lines n too low."""
    head = 0
    while head < min(len(a), len(b)) and a[head] == b[head]:
        head += 1
    tail = 0
    while tail < min(len(a), len(b)) - head and a[-1 - tail] == b[-1 - tail]:
        tail += 1
    head, tail = max(head - 3, 0), max(tail - 3, 0)
    return a[head:len(a) - tail], b[head:len(b) - tail], head


def _hunk_at(line, n):
    """A hunk header with its line numbers `n` higher."""
    m = _HUNK.fullmatch(line)
    return line if m is None or not n else "@@ -%d%s +%d%s @@" % (int(m[1]) + n, m[2] or "", int(m[3]) + n, m[4] or "")


def _diff(old, new):
    """(a unified diff, file by file; the paths of `new` it was too large to diff). `old` and `new` are {path: text}.
    A file that changed always says so: a change with no hunk gets a line, and a file with more than DIFF_LINES_MAX lines
    differing (the shared head and tail don't count, so one changed line in a long file still shows) gets one that says
    it is shown whole."""
    lines, whole = [], []
    for path in sorted({*old, *new}):
        before, after = old.get(path), new.get(path)
        if before == after:
            continue
        a, b = blocks.lines(before or ""), blocks.lines(after or "")
        ta, tb, n = _trimmed(a, b)
        if max(len(ta), len(tb)) > DIFF_LINES_MAX:
            lines.append("%s: too large to diff (%d lines before, %d now)" % (path, len(a), len(b)))
            if after is not None:
                whole.append(path)
            continue
        hunks = [_hunk_at(x, n) for x in difflib.unified_diff(ta, tb, "a/" + path, "b/" + path, lineterm="")]
        lines += hunks or [_no_hunk(path, before, after)]
    return "\n".join(lines), whole


def _interpreter(text):
    """The program a `#!` line names (`env python3` is python3), or None."""
    words = text.split("\n", 1)[0][2:].split() if text.startswith("#!") else []
    if words and os.path.basename(words[0]) == "env":
        words = [w for w in words[1:] if not w.startswith("-") and "=" not in w][:1]    # env's options and NAME=value
        return words[0] if words else None
    return os.path.basename(words[0]) if words else None


def _runs_by_name(files):
    """Notes for files Python runs by name, with the work folder on its path (as `run` has it): a top-level
    `sitecustomize.py`, or a folder of that name with an `__init__.py`, runs at every start, and one named like a
    standard-library module is imported in its place."""
    out = []
    for top in sorted({path.split("/")[0] for path in files}):
        stem = top[:-3] if top.endswith(".py") else top
        if stem in ("sitecustomize", "usercustomize") and (top.endswith(".py") or top + "/__init__.py" in files):
            out.append("%s runs when any Python in this tool starts, though `run` never names it" % top)
        elif (top.endswith(".py") or any(path.startswith(top + "/") for path in files)) \
                and (stem in sys.stdlib_module_names or stem in _STDLIB_GONE):
            out.append("%s is named like the standard library's %s module: any Python in this tool that imports "
                       "%s gets this file instead" % (top, stem, stem))
    return out


def _exec_notes(files, executable):
    """What the tool's author should know before the approval: only `run` is installed executable, so a helper called
    directly fails with exit 126 once approved. A file looks executable when it was sent so or starts with `#!`. A
    file that runs by name says so too."""
    sent = set(executable)
    out = _runs_by_name(files)
    for path, text in sorted(files.items()):
        if path == "run" or not (path in sent or text.startswith("#!")):
            continue
        how = _interpreter(text)
        out.append("%s %s, but only `run` is installed executable: calling it directly from `run` exits 126 after the "
                   "approval. Call it through its interpreter%s"
                   % (path, "was sent executable" if path in sent else "starts with #!",
                      " (%s %s)" % (how, path) if how else ""))
    return out


def _where(facts):
    """Where the tool's runs happen, from what the server knows: its hosts (`any` is not a list of letters), or, for a
    `run_on = "local"` tool, this host, once for each of them."""
    hosts = facts["hosts"]
    names = "any host" if hosts == "any" else ", ".join(hosts) if hosts else "no host"
    if facts["run_on"] == "local" and hosts:
        return "%s, once for each of: %s" % (facts["here"] or "this host", names)
    return names


def fact_words(facts):
    """The review's facts as sentences, [{"text", "warn"}], built once for the page and `hk`: a bare `auto: no` or
    `timeout: 30` says nothing to a reader with no time. `warn` marks what acts on the hosts without being asked,
    and who: a tool that is scheduled runs by itself as soon as it is approved; one that says it only reads
    (`changes = false`, the tool's own word, which nothing checks) can be run by Claude through `hk read` with no tap
    in any turn, unless it has `needs_confirm`, whose runs take a confirm and which `hk read` refuses; and one
    on triage's belt is run by the triage model with no tap."""
    if not facts:
        return []
    card = {"": "Has no card", "one": "Has one card", "per-host": "Has a card for each host"}
    params = facts["params"]
    user = facts["user"] or "the daemon's user"
    where = _where(facts)
    out = [{"text": "Changes things on the hosts" if facts["changes"]
            else "Says it only reads; housekeepd can't check that", "warn": True},
           {"text": "Can run by itself as an auto-fix where the safe list allows it" if facts["auto"]
            else "Doesn't run by itself as an auto-fix", "warn": bool(facts["auto"])}]
    if facts["needs_confirm"]:
        out.append({"text": "A run takes a confirm, and `hk read` refuses it", "warn": False})
    elif not facts["changes"]:
        out.append({"text": "Claude can run it with no tap through `hk read`", "warn": True})
    if facts["page_only"]:    # page_only takes the door of person_only when a tool has both
        out.append({"text": "Only the page starts it: `hk run` and `hk read` refuse it, so a Claude turn can't start it that way",
                    "warn": False})
    elif facts["person_only"]:
        out.append({"text": "No automatic path starts it: never a case's fix, a push's button or an auto-fix; `hk run` "
                            "does, a Claude turn's too, judged by the permission mode", "warn": False})
    if facts["scheduled"]:
        out.append({"text": "Runs by itself %s as %s on %s" % (facts["schedule"], user, where), "warn": True})
    else:
        out += [{"text": "Runs on %s" % where, "warn": False},
                {"text": "Runs as %s" % user, "warn": facts["user"] == "root"},
                {"text": "Has no schedule", "warn": False}]
    if facts["belt"]:
        out.append({"text": "On triage's belt: the triage model can run it with no tap", "warn": True})
    return out + [{"text": card[facts["card"]], "warn": False},
                  {"text": "Stops after %g s" % facts["timeout"], "warn": False},
                  {"text": "Takes %s" % ", ".join(params) if params else "Takes no parameters", "warn": False}]


def _schedule(every):
    if every is None:
        return "only when run"
    for size, unit in ((86400, "d"), (3600, "h"), (60, "min")):
        if every >= size and every % size == 0:
            return "every %d %s" % (every // size, unit)
    return "every %g s" % every


class Proposals:
    def __init__(self, engine):
        self.engine = engine
        self.store, self.config = engine.store, engine.config

    def _frozen(self, proposal_id):
        return Path(self.config.proposals_dir) / str(proposal_id)

    def _load(self, name, folder):
        engine = self.engine
        return toolspec.load_folder(name, folder, [h.name for h in engine.hosts], engine.here)

    # -- proposing ---------------------------------------------------------------------------------------------

    def propose(self, name, files, replaces, parent, who, now, executable=()) -> dict:
        """Freezes the tool and opens its case: {"proposal", "case", "notes"}. `executable` is the paths that were
        executable where they were sent from. ValueError with the reason for a bad proposal, which leaves nothing behind.
        ProposalRefused when it can't be written. An open proposal of the same name is replaced."""
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise ValueError("a tool's name is lower-case letters, digits and dashes, at most 41: %r" % (name,))
        if name == HOSTS_TOOL:
            raise ValueError("%s is housekeepd's own name for what it finds about a whole host: propose another name"
                             % name)
        _check_files(files)
        why = _secret_in(name, files, self.config.secrets())
        if why:
            raise ValueError(why)
        notes = _exec_notes(files, [p for p in executable if isinstance(p, str)])
        engine = self.engine
        with engine._lock:
            live = engine.tools.get(name)
            if live is not None and live.layer == "repo":
                raise ValueError(REPO_NAME)
            replaced = self._replaced(replaces)
            if parent is not None and self.store.case(parent) is None:
                parent = None    # nobody to tell
            tmp = proposal_id = None
            try:
                root = Path(self.config.proposals_dir)
                root.mkdir(mode=0o700, parents=True, exist_ok=True)
                tmp = tempfile.mkdtemp(prefix=".new-", dir=root)    # 0700
                self._write(tmp, files)
                try:
                    tool = self._load(name, tmp)
                except RecursionError:    # a deeply nested tool.toml
                    raise ValueError("tool.toml is nested too deeply to read")
                if tool.error:
                    raise ValueError(tool.error)
                digest = toolspec.folder_digest(tmp)
                proposal_id = self.store.add_proposal(name=name, digest=digest, state="open", parent_case=parent,
                                                      replaces=json.dumps(replaced), created=now, who=who, reason="",
                                                      notes=json.dumps(notes))
                _remove(self._frozen(proposal_id))    # a restored database can reuse an id
                durable.rename(tmp, self._frozen(proposal_id))
            except OSError as e:
                if proposal_id is not None:    # its row was written before the copy: nothing can come of it
                    self.store.update_proposal(proposal_id, state="replaced", decided=now)
                raise ProposalRefused("can't freeze %s: %s" % (name, one_line(e)))
            finally:
                if tmp is not None:
                    shutil.rmtree(tmp, ignore_errors=True)
            for older in self.store.proposals(name=name, state="open"):
                if older["id"] != proposal_id:
                    self.store.update_proposal(older["id"], state="replaced", decided=now)
                    self.engine.cases.close_tool_case(older["case_id"], "replaced by a newer proposal", now)
            title = "Claude %s a tool: %s" % ("changed" if self.store.agent_tool(name) else "wrote", name)
            case_id = engine.cases.open_tool_case(title, "tool:%d" % proposal_id, now)
            self.store.update_proposal(proposal_id, case_id=case_id)
        return {"proposal": proposal_id, "case": case_id, "notes": notes}

    def _replaced(self, replaces):
        """The installed repo tools `replaces` names, each once."""
        names = []
        for raw in replaces or ():
            tool = self.engine._tool_named(raw) if isinstance(raw, str) else None
            if tool is None or tool.layer != "repo":
                raise ValueError("--replaces %s: not an installed repo tool" % one_line(str(raw))[:80])
            if tool.name not in names:
                names.append(tool.name)
        return names

    @staticmethod
    def _write(folder, files):
        for path, text in files.items():
            target = os.path.join(folder, path)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "wb") as f:
                f.write(text.encode())
        _set_modes(folder)

    # -- the review ----------------------------------------------------------------------------------------------

    def _base(self, row, current):
        """The approved proposal this one changes, or None for a name with no approved tool."""
        if current is None:
            return None
        earlier = [p for p in self.store.proposals(name=row["name"], state="approved") if p["id"] < row["id"]]
        return earlier[-1] if earlier else None

    def review(self, case) -> dict | None:
        """What the user decides on, read from the frozen copy, so what is shown is what the digest covers. None for any
        other case. Under no lock: a diff can take a moment."""
        m = _IDENT.fullmatch(case.get("ident") or "") if case.get("kind") == "tool" else None
        row = self.store.proposal(int(m.group(1))) if m else None
        if row is None:
            return None
        name, folder = row["name"], self._frozen(row["id"])
        replaces = json.loads(row["replaces"] or "[]")
        current = self.store.agent_tool(name)
        base = self._base(row, current)
        new = base is None and (current is None or current["proposal_id"] == row["id"])
        words = ["Turns off the repo tool %s and runs this instead" % x for x in replaces]
        for x in replaces:
            state = self.store.tool_state(x)
            # off already, by hand or by another tool's swap (not this tool's own): removing this tool turns it on too
            if state is not None and state["replaced_by"] != name:
                words.append("The repo tool %s is already off (%s): removing this tool later turns it on, whatever "
                             "turned it off" % (x, one_line(state["why"] or "no reason")[:200]))
        words += ["The repo tool %s stays off: this replaced it" % s["name"] for s in self.store.tool_states()
                  if s["replaced_by"] == name and s["name"] not in replaces]
        here, old = _texts(folder), {} if base is None else _texts(self._frozen(base["id"]))
        if new:
            words.append("A new tool")
        elif here and here == old:    # said: no diff and no word of why reads as a diff that was left out
            words.append("A new version of this tool, with the same files as the approved one")
        else:
            words.append("A new version of this tool")
        tool = self._load(name, folder) if here else None
        if not here:
            words.append("Its frozen copy is gone: the files can't be shown")
        elif tool.error:    # its tool.toml read when it was proposed (a host it names has left since, say)
            words.insert(0, NO_LOAD % one_line(tool.error)[:200])
        texts = {path: text for path, (_, text) in here.items()}
        diff, undiffed = ("", []) if new else _diff({path: text for path, (_, text) in old.items()}, texts)
        facts = self._facts(tool) if here and not tool.error else {}    # what is unread would stand as its default
        against = {x: self._replaced_diff(x, texts) for x in replaces}
        undiffed += [p for _, whole in against.values() for p in whole if p not in undiffed]
        return {"id": row["id"], "name": name, "state": row["state"], "new": new, "words": words,
                "notes": json.loads(row["notes"] or "[]"),
                "facts": facts, "facts_words": fact_words(facts),
                "files": [{"path": path, "mode": "%04o" % mode, "lines": _line_count(text), "text": text}
                          for path, (mode, text) in here.items()],
                "diff": diff, "undiffed": undiffed,
                "replaces": [{"name": x, "diff": d} for x, (d, _) in against.items()],
                "follows": self._follows(name, replaces, tool), "reason": row["reason"] or ""}

    def _facts(self, tool):
        return {"changes": tool.changes, "needs_confirm": tool.needs_confirm, "auto": tool.auto,
                "person_only": tool.person_only, "page_only": tool.page_only, "hosts": tool.hosts,
                "user": tool.user, "run_on": tool.run_on, "here": self.engine.here, "schedule": _schedule(tool.every),
                "scheduled": self.engine._schedulable(tool), "belt": bool(triage.belt({tool.name: tool})),
                "card": tool.card, "timeout": tool.timeout, "params": toolspec.inventory({tool.name: tool})[0]["params"]}

    def _replaced_diff(self, name, texts):
        """(the diff against an installed repo tool, the proposal's files too large to diff)."""
        tool = self.engine.tools.get(name)
        if tool is None:
            return "", []
        try:
            files = toolspec.overlay_files(tool.layers or (tool.path,))
            old = {path: Path(p).read_bytes().decode(errors="replace") for path, p in files.items()}
        except OSError as e:
            return "(%s can't be read: %s)" % (name, e), []
        return _diff(old, texts)

    def _follows(self, name, replaces, tool):
        """What an Approve sets off, as facts: each comes from how findings, baselines, buttons, the belt and the safe list
        already work. First the active safe-list entries that run this tool: an entry names a tool, not a version of it,
        so the approved version runs there with no tap, unless it can't start (`tool`, this version as the frozen copy
        loads, asked what the safe list asks before a run; with no copy left, only that the entry is active)."""
        cant = 'The safe-list entry "%s" on %s names %s: it hits "can\'t run", which pushes and pauses'
        engine = self.engine
        if tool is not None:    # as an Approve leaves it: a tool that is off stays off
            off = self.store.tool_state(name)
            tool.off = engine._off_text(off) if off else ""
        out = []
        for entry in self.store.entries():
            if entry["fix_tool"] != name or entry["state"] != "active":
                continue
            line = 'The safe-list entry "%s" on %s is active' % (entry["label"], entry["host"])
            if tool is not None:
                why = engine.safe._cant_start(entry, entry["host"], json.loads(entry["fix_args"]), engine.clock(),
                                              {**engine.tools, name: tool})
                if why:
                    line = "%s (%s)" % (cant % (entry["label"], entry["host"], name), why)
                else:
                    line += ": once approved, this version runs there by itself, with no tap"
            out.append(line)
        for x in replaces:
            old = engine.tools.get(x)
            if old is not None and old.changes:
                out.append("%s is a fix tool: it has no findings of its own, and every card button that names it "
                           "disappears (a button for a tool that is off isn't shown) until a card offers %s"
                           % (x, name))
            else:
                out.append("%s's findings close and %s's are new: findings are kept per tool" % (x, name))
            if x == "housekeepd":
                out.append("housekeepd's own card is what raises a finding and a push for a broken or tampered tool: "
                           "with it off, one stops raising either unless %s does the same (hk list still shows it)"
                           % name)
            items = sum(1 for item in self.store.items() if item["tool"] == x)
            if items:
                out.append("%s takes a fresh baseline: %s's %d stored items don't carry over, and whatever %s sees on "
                           "its first run, new or not, goes into that baseline" % (name, x, items, name))
            out += ["%s has a security finding still open on %s (%s): its case stays open under Needs you, since "
                    "nobody has reviewed it, and %s will not raise it again" % (x, row["host"], row["text"], name)
                    for row in self.store.open_findings() if row["tool"] == x and row["kind"] == "security"]
            if old is not None and triage.belt({x: old}):
                out.append("%s is on triage's belt, which it leaves; %s joins the belt only with a card and "
                           "changes = false%s" % (x, name, "" if x not in triage.BELT_EXTRA else
                                                  " (%s is on it with no card)" % x))
            for entry in self.store.entries():
                if x == entry["tool"]:
                    out.append('The safe-list entry "%s" on %s is for the card %s: it pauses at the swap ("the card '
                               '%s is off"), and stays paused until you resume it'
                               % (entry["label"], entry["host"], x, x))
                if x == entry["fix_tool"]:
                    out.append(cant % (entry["label"], entry["host"], x))
        return out

    # -- deciding ------------------------------------------------------------------------------------------------

    def _open(self, proposal_id):
        row = self.store.proposal(proposal_id)
        if row is None:
            raise LookupError("no proposal %r" % (proposal_id,))
        if row["state"] != "open":
            raise PermissionError(PROPOSAL_GONE)
        return row

    def approve(self, proposal_id, who, now) -> dict:
        """Installs exactly the frozen copy, turns off what it replaces, and reloads: {tool, loaded, note, off}.
        LookupError for no such proposal, PermissionError(PROPOSAL_GONE) for one already decided, ProposalRefused when
        its copy changed or no longer loads, a repo tool took the name or the folder can't be written; those four leave it
        open."""
        engine = self.engine
        with engine._lock:
            row = self._open(proposal_id)
            name = row["name"]
            live = engine.tools.get(name)
            if live is not None and live.layer == "repo":
                raise ProposalRefused("a repo tool has the name %s now: propose a new name with --replaces" % name)
            # a key may have joined secret_paths since the propose (or the proposal came from before this check)
            why = _secret_in(name, {p: t for p, (_, t) in _texts(self._frozen(row["id"])).items()}, self.config.secrets())
            if why:
                raise ProposalRefused(why)
            marker = Path(self.config.proposals_dir) / (APPROVING + str(row["id"]))
            try:    # what says a crash from here on was an Approve: `recover` finishes it
                marker.write_text(json.dumps({"who": who, "at": now}))
                durable.sync(marker)    # on disk before the install starts: it is what `recover` reads after a crash
                durable.sync(marker.parent, tree=False)
                self._install(row)
            except ProposalRefused:
                _remove(marker)
                raise
            except OSError as e:
                _remove(marker)
                raise ProposalRefused("can't approve %s: %s" % (name, one_line(e)))
            off = self._finish(row, who, now)
            _remove(marker)
            loaded = engine.reload_tools()
            engine.due_now(name)    # a new version doesn't wait for the old one's time
        note = loaded["note"] if loaded["ok"] else "%s; %s is live from the next start" % (loaded["note"], name)
        self._tell(row, True, "", now, tapped=True)
        return {"tool": name, "loaded": loaded["ok"], "note": note, "off": off}

    def _finish(self, row, who, now):
        """What an approval records once the folder is in place, each step safe to repeat (`recover` repeats them):
        the row, what it replaces turned off, the state and the case's close. The names turned off."""
        engine = self.engine
        self.store.set_agent_tool(row["name"], row["digest"], who, now, row["case_id"], row["id"])
        off = []
        for x in json.loads(row["replaces"] or "[]"):
            try:
                engine.set_tool_off(x, "replaced by %s" % row["name"], who, now, replaced_by=row["name"])
                off.append(x)
            except LookupError:    # it has left since: nothing to turn off
                pass
        self.store.update_proposal(row["id"], state="approved", decided=now, who=who)
        engine.cases.close_tool_case(row["case_id"], "approved", now)
        return off

    def _install(self, row):
        """Temp folder, its digest checked again, rename aside, rename in, remove the old. A crash leaves the old version
        for `recover`, and an error puts it back."""
        name = row["name"]
        root = Path(self.config.agent_tools_dir)
        fresh, old, live = root / (".new-" + name), root / (".old-" + name), root / name
        if not toolspec.digest_matches(self._frozen(row["id"]), row["digest"]):
            raise ProposalRefused(EDITED)
        error = self._load(name, self._frozen(row["id"])).error
        if error:
            raise ProposalRefused(NO_LOAD % one_line(error)[:200])
        try:
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
            _remove(fresh)
            _remove(old)
            shutil.copytree(self._frozen(row["id"]), fresh, symlinks=True)
            _set_modes(fresh)
            if not toolspec.digest_matches(fresh, row["digest"]):
                raise ProposalRefused(EDITED)
            had = os.path.lexists(live)
            if had:
                durable.rename(live, old, flush=False)    # the old version is on disk already
            try:
                durable.rename(fresh, live)
            except OSError:
                if had:
                    durable.rename(old, live, flush=False)
                raise
        except OSError as e:
            raise ProposalRefused("can't install %s: %s" % (name, one_line(e)))
        finally:
            shutil.rmtree(fresh, ignore_errors=True)
        shutil.rmtree(old, ignore_errors=True)

    def reject(self, proposal_id, reason, who, now, by=USER) -> dict:
        """Closes the case with the reason and tells the parent not to propose it again; `by` a Claude turn (cases.turn_name),
        who took it back. The errors are `approve`'s first two."""
        reason = one_line(reason or "")[:REASON_MAX]
        with self.engine._lock:
            row = self._open(proposal_id)
            self.store.update_proposal(row["id"], state="rejected", decided=now, who=who, reason=reason)
            how = "rejected" if by == USER else "withdrawn by " + by
            self.engine.cases.close_tool_case(row["case_id"], "%s: %s" % (how, reason) if reason else how, now)
        self._tell(row, False, reason, now, tapped=by == USER, by=by)
        return {"proposal": row["id"], "tool": row["name"]}

    def reject_case(self, case_id, reason, now, by=USER) -> bool:
        """Dismiss on a tool case: a Reject of its open proposal, `dismissed` where a person gives no reason. False when the
        case has none."""
        open_row = next((p for p in self.store.proposals(state="open") if p["case_id"] == case_id), None)
        if open_row is None:
            return False
        try:
            self.reject(open_row["id"], reason or ("dismissed" if by == USER else ""), "dismiss", now, by)
        except PermissionError:    # decided in between: the case is closed, and that's what was asked
            pass
        return True

    def _tell(self, row, approved, reason, now, *, tapped=False, by=USER):
        """The parent conversation hears the verdict in a turn it starts or joins (`tell`: untyped, unless a typed reply
        held for the case goes along), if its case is still open: closing a case means it is done, so none is started for one the
        user closed. Nor does a case hear what its own turn did (`by`). The decision stands whatever becomes of that."""
        parent = None if row["parent_case"] is None else self.store.case(row["parent_case"])
        if parent is None or parent["closed"] is not None or by == turn_name(parent["id"]):
            return
        text = agentrules.tool_verdict_message(row["name"], approved, reason, by)
        try:
            self.engine.agent.tell(row["parent_case"], text, now, tapped=tapped)
        except Exception as e:    # Claude Code can't be run now, say
            sys.stderr.write("housekeepd: telling case %s about tool %s: %s\n" % (row["parent_case"], row["name"], e))

    # -- removing ------------------------------------------------------------------------------------------------

    def remove(self, name, who, now) -> dict:
        """Decided by the approval's row, never by the live tool: a tool folded into the repo is still removable. Deletes
        the folder and the row and turns on what it replaced: {tool, on, loaded, note}. A folder with no row (a crash, a
        hand) goes too. ValueError for a repo tool; LookupError for no such tool; ProposalRefused when the folder can't be
        deleted."""
        name = str(name).strip().lower()
        engine = self.engine
        with engine._lock:
            folder = Path(self.config.agent_tools_dir) / name
            row = self.store.agent_tool(name)
            live = engine.tools.get(name)
            repo = live is not None and live.layer == "repo"
            if row is None and repo:
                raise ValueError(REPO_REMOVE)
            if row is None and not (NAME.fullmatch(name) and os.path.lexists(folder)):
                raise LookupError("no agent tool %s" % one_line(name)[:80])
            try:
                _remove(folder)
            except OSError as e:
                raise ProposalRefused("can't delete %s: %s" % (name, one_line(e)))
            self.store.delete_agent_tool(name)
            on = self.store.clear_replaced_by(name)
            if not repo:    # with a repo tool of this name, an off row is that tool's
                self.store.clear_tool_off(name)
            loaded = engine.reload_tools()
            if not loaded["ok"]:
                engine._apply_tool_states()    # the rows hold whatever the load did
            for x in on:
                engine.due_now(x)
            engine.due_now("housekeepd")    # its card lists broken tools: a removed one's finding goes after two runs
        return {"tool": name, "on": on, "loaded": loaded["ok"], "note": loaded["note"]}

    # -- start and thinning -----------------------------------------------------------------------------------------

    def recover(self):
        """At start, after a crash. An Approve that was past its renames (its marker is in the proposals folder and the
        installed folder is the proposal's) is finished: the rest of it is recorded. A `.old-<name>` with no `<name>` is
        a crash between the two renames, so it goes back and the proposal stays open; every other `.new-*` and `.old-*`
        goes. The tools load again if anything changed. Logged, never fatal: the tool then just shows as broken. The
        rows of the Approves it finished: `tell_approved` tells their parents once the agent runs."""
        root, frozen = Path(self.config.agent_tools_dir), Path(self.config.proposals_dir)
        finished = self._finish_crashed(frozen)
        back = bool(finished)
        try:
            names = sorted(p.name for p in root.iterdir()) if root.is_dir() else []
            for name in names:
                if name.startswith(".old-") and not os.path.lexists(root / name[len(".old-"):]):
                    durable.rename(root / name, root / name[len(".old-"):], flush=False)
                    back = True
                elif name.startswith((".old-", ".new-")):
                    _remove(root / name)
            for path in frozen.glob(".new-*") if frozen.is_dir() else ():
                _remove(path)
        except OSError as e:
            sys.stderr.write("housekeepd: recovering the agent tools: %s\n" % e)
        if back:
            self.engine.reload_tools()
        return finished

    def tell_approved(self, rows, now):
        """The parents of Approves `recover` finished hear it, as a live Approve's do. Not in `recover`: the agent isn't
        started then."""
        for row in rows:
            self._tell(row, True, "", now)

    def _finish_crashed(self, frozen):
        """Finishes each Approve a crash cut off after its folder was in place; the rows of those."""
        done = []
        for marker in sorted(frozen.glob(APPROVING + "*") if frozen.is_dir() else ()):
            try:
                said = json.loads(marker.read_text())
                row = self.store.proposal(int(marker.name[len(APPROVING):]))
                if row is not None and row["state"] in ("open", "approved") and isinstance(said, dict) and \
                        toolspec.digest_matches(Path(self.config.agent_tools_dir) / row["name"], row["digest"]):
                    self._finish(row, said.get("who") or "recovered", said.get("at") or self.engine.clock())
                    done.append(row)
            except (OSError, ValueError, TypeError) as e:    # a half-written marker: the crash came before the install
                sys.stderr.write("housekeepd: recovering an approval (%s): %s\n" % (marker.name, e))
            _remove(marker)
        return done

    def thin(self, now):
        """Removes the frozen copies of proposals decided over KEEP_S ago, except each tool's current approved one."""
        keep = {r["proposal_id"] for r in self.store.agent_tools()}
        for row in self.store.proposals():
            if row["decided"] is not None and row["decided"] < now - KEEP_S and row["id"] not in keep:
                shutil.rmtree(self._frozen(row["id"]), ignore_errors=True)

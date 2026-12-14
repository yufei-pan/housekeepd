#!/usr/bin/env python3
"""Random interleavings of words, taps and restarts against the fake CLI, with real threads and a real clock. `make fuzz`:
one run per core, 40 s each. Not collected by pytest and not shipped: a gate must not depend on chance, and the
deterministic tests are what catch a path this finds.

Each run holds these at its end: no accepted word lost, no two live processes on one session, no wedged case, no
exception in any thread, none logged.
A word counts as kept when the CLI's stdin read it, the row holds it, or a line names it as dropped. What that can and
can't show:
- "read" is the pipe, not the turn: a word the fake's reader thread logged and the process then died on counts as kept. So
  "0 lost" speaks only for words still in the pipe at a death (42 of 45,973 with the word fix reverted); the rest of the
  word fix, and what mark a held word reaches a turn with, are the deterministic tests' to show.
- A word still held at the end counts as kept. The harness never shows it reaching a turn.
- Lost means none of those, on a case with no Stop after the word. Where a Stop came after it, the word is counted apart:
  a Stop drops what waits, as asked. A Stop run has little power: only 733 of 11,202 words came after their case's last
  Stop in one trial, so at most 6.5% of such a run could ever count as lost, and "0 lost" with Stops says far less than
  without.
- Repeats are counted (a word that went to the CLI in two or more lines, anything quoted in a new session's first message
  included): they are the price of losing none, about 13 repeats for each word saved on the fake's mix (one spawn in
  eight dies, its reader reads at once). That is a ratio for this harness, not a forecast for the real CLI.
- Its restart is the daemon's order (start() returns before anything ticks), but not its cgroup: the old process's exit
  isn't modelled. Overlaps are exact (a lock per session in the fake).

  python3 tests/fuzz_turns.py [--runs N] [--seconds S] [--seed N] [--stops]

A clean result is a rate, not a proof: the totals say what a run of that size could still have missed."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import io
import json
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback

HK = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(HK), str(HK / "tests")]

from hk_testlib import HOSTS_TOML, make_fake_claude    # noqa: E402
from hkcore.agent import AgentOff, AgentRunner, PromptGone    # noqa: E402
from hkcore.cases import CaseBook    # noqa: E402
from hkcore.config import AgentConfig, Config, load_hosts    # noqa: E402
from hkcore.store import Store    # noqa: E402

WORKERS = 4
RESTARTS = 3    # a run's quarters end in one, but for the last
SETTLE_S = 40    # after the last word: every prompt answered, every process gone
SPAWNS_PER_S = 40    # a spawn past the script is a fault of the fake's, so the script stays well ahead
TOKEN = re.compile(r"\b[WT]\d+\b")
GOING = ("queued", "running", "waiting", "closing")
# A word crossing a turn's last result cancels its close, because the real CLI starts on it at once. The fake has to as well,
# or that reads as a wedge: every script ends in a step that answers further words.
ANSWERS = {"answer_words": "more"}


class Notes:
    def queue(self, *args, **kw):
        return 1

    def withdraw(self, id):
        return "cancelled"


def script(rng):
    """One spawn's steps. The odds are the harness's own: mostly good turns, about one in eight dying or failing."""
    r = rng.random()
    if r < .30:
        return [{"text": "a"}, {"result": "success", "text": "a"}, ANSWERS]
    if r < .50:
        return [{"text": "b"}, {"tool": "Bash", "input": {"command": "x"}, "seconds": 0.15, "output": "o"},
                {"result": "success", "text": "b"}, ANSWERS]
    if r < .72:
        return [{"ask": {"tool": "Bash", "input": {"command": "y", "description": "d"}}, "output": "ok"}, {"text": "c"},
                {"result": "success", "text": "c"}, ANSWERS]
    if r < .80:
        return [{"sleep": 0.4}, {"text": "s"}, {"result": "success", "text": "s"}, ANSWERS]
    if r < .88:
        return [{"exit": 1}]
    if r < .94:
        return [{"result": "error_during_execution", "text": "boom"}, ANSWERS]
    return [{"rate_limit": {"status": "rejected", "resetsAt": time.time() + 1000}},
            {"result": "error_during_execution", "text": "limit"}, ANSWERS]


class Run:
    def __init__(self, base, seed, stops, seconds):
        self.seed, self.with_stops, self.seconds = seed, stops, seconds
        rng = random.Random(seed)
        self.fake = make_fake_claude(base / "fake", [script(rng) for _ in range(max(1500, int(seconds * SPAWNS_PER_S)))])
        mode = rng.choice(("default", "auto"))    # per seed, so the runs between them cover both
        self.config = Config(db=base / "db" / "h.sqlite", socket=base / "s", cli_token=base / "t",
                             agent=AgentConfig(command=self.fake.path, turn_mode=mode, max_running=3, cwd=str(base / "cwd")))
        self.config.db.parent.mkdir(parents=True)
        self.store = Store(self.config.db)
        self.hosts = load_hosts(HOSTS_TOML)
        self.cases = CaseBook(self.store, self.config, self.hosts)
        self.gate = threading.Condition()
        self.paused, self.inflight = False, 0
        self.done = threading.Event()
        self.errors = []
        self.accepted = {}    # word -> (case, when its request began)
        self.stopped_at = {}    # case -> when its last Stop had returned
        self.stops = 0
        self.ids = []
        self.counter = iter(range(10**9))
        self.boot()

    def boot(self):
        runner = AgentRunner(self.store, self.config, self.hosts, self.cases, Notes())
        runner.CLOSE_GRACE_S, runner.STOP_TERM_S, runner.STOP_KILL_S, runner.LIMIT_RETRY_S = 0.05, 1, 1, 1
        self.cases.agent = runner
        self.stop = threading.Event()
        runner.start(self.stop)    # alone, as the daemon does: nothing ticks it before this returns
        self.runner = runner

    def word(self, r, rng, case):
        began = time.time()
        if rng.random() < .65 or case is None:
            token = "W%d" % next(self.counter)
            new = case is None or (len(self.ids) < 8 and rng.random() < .5)
            case = r.ask(None if new else case, "typed " + token, began)
            if case not in self.ids:
                self.ids.append(case)
        else:
            token = "T%d" % next(self.counter)
            r.tell(case, "told " + token, began)
        self.accepted[token] = (case, began)

    def answer_one(self, r, allow):
        for prompt in self.store.open_prompts():
            try:
                r.answer(prompt_id=prompt["id"], allow=allow, who="page", now=time.time())
            except (PromptGone, LookupError):
                pass
            break

    def op(self, rng):
        with self.gate:
            while self.paused and not self.done.is_set():
                self.gate.wait(0.1)
            self.inflight += 1
        try:
            r = self.runner
            x = rng.random()
            case = rng.choice(self.ids) if self.ids else None
            if x < .34 or case is None:
                self.word(r, rng, case)
            elif x < .46:
                r.look(case, time.time(), push_result=rng.random() < .3)
            elif x < .78:
                self.answer_one(r, rng.random() < .8)
            elif self.with_stops and x < .9:
                self.stops += 1
                r.stop_turn(case, "", time.time())
                self.stopped_at[case] = time.time()
            else:
                r.view(self.store.case(case))
                r.status_part()
        except AgentOff:
            pass
        except Exception as e:
            self.errors.append("op: %s\n%s" % (e, traceback.format_exc()))
        finally:
            with self.gate:
                self.inflight -= 1
                self.gate.notify_all()

    def worker(self, i):
        rng = random.Random(self.seed * 100 + i)
        while not self.done.is_set():
            self.op(rng)
            time.sleep(rng.random() * 0.03)

    def ticker(self):
        while not self.done.is_set():
            self.tick()
            time.sleep(0.02)

    def tick(self):
        try:
            self.runner.tick(time.time())
        except Exception as e:
            self.errors.append("tick: %s\n%s" % (e, traceback.format_exc()))

    def restart(self):
        self.stop.set()    # the signal: requests go on for a moment
        time.sleep(0.1)
        with self.gate:
            self.paused = True
            while self.inflight:
                self.gate.wait(0.2)
        self.runner.close()
        self.boot()
        with self.gate:
            self.paused = False
            self.gate.notify_all()

    def drive(self):
        threads = [threading.Thread(target=self.worker, args=(i,), daemon=True) for i in range(WORKERS)]
        threads.append(threading.Thread(target=self.ticker, daemon=True))
        for t in threads:
            t.start()
        step = self.seconds / (RESTARTS + 1)
        for _ in range(RESTARTS):
            time.sleep(step)
            self.restart()
        time.sleep(step)
        self.done.set()
        for t in threads:
            t.join(5)

    def settle(self):
        """Every prompt answered and every limit stopped, until nothing lives. The Stop here drops what a limited case held
        and names it on a line, so it counts as kept, and proves nothing about the words before it."""
        end = time.monotonic() + SETTLE_S
        while time.monotonic() < end:
            for prompt in self.store.open_prompts():
                try:
                    self.runner.answer(prompt_id=prompt["id"], allow=True, who="page", now=time.time())
                except (PromptGone, LookupError):
                    pass
            for case in self.store.agent_cases(("limited",)):
                self.runner.stop_turn(case["id"], "", time.time())
            self.tick()
            if not self.runner._procs and not self.store.agent_cases(GOING):
                return
            time.sleep(0.03)

    def overlaps(self):
        """Processes that began while another lived on their session: the fake takes a lock per session, which the kernel
        drops on any death, so a SIGKILL can't make this over-count. Any is a failure."""
        return sum("overlap" in entry for entry in self.fake._log())

    def words(self):
        said = "\n".join(str(line.get("message", {}).get("content", "")) for line in self.fake.stdin()
                         if line.get("type") == "user")
        named = "\n".join(line["text"] for c in self.ids for line in self.store.lines(c) if line["kind"] == "agent")
        held = "\n".join(self.store.case(c)["agent_held"] or "" for c in self.ids)
        sent = Counter()
        for line in self.fake.stdin():
            if line.get("type") == "user":
                sent.update(set(TOKEN.findall(str(line.get("message", {}).get("content", "")))))
        repeats = sum(1 for token, n in sent.items() if n >= 2 and token in self.accepted)
        said, named, held = (set(TOKEN.findall(text)) for text in (said, named, held))
        gone = [t for t in self.accepted if t not in said and t not in named and t not in held]
        by_stop = [t for t in gone if self.accepted[t][1] <= self.stopped_at.get(self.accepted[t][0], 0)]
        lost = [t for t in gone if t not in by_stop]
        return {"words": len(self.accepted), "read": len(self.accepted.keys() & said), "held": len(self.accepted.keys() & held),
                "named": len((self.accepted.keys() & named) - said), "repeats": repeats, "by_stop": len(by_stop), "lost": len(lost),
                "lost_words": ["%s on case %d" % (t, self.accepted[t][0]) for t in lost]}

    def wedged(self):
        out = []
        for c in self.ids:
            row = self.store.case(c)
            if row["agent_state"] in GOING:
                proc = self.runner._procs.get(c)
                out.append("case %d %s: %s" % (c, row["agent_state"], "no process" if proc is None else "unseen %d, outbox %d, "
                           "result %s, stop %s" % (len(proc.unseen), len(proc.outbox), proc.result is not None,
                                                   proc.stop_at is not None)))
        return out

    def report(self, logged):
        tracebacks = [block for block in logged.split("housekeepd: ") if "Traceback" in block]
        return {"seed": self.seed, "stops": self.stops, "cases": len(self.ids), "spawns": len(self.fake.spawns()),
                "overlaps": self.overlaps(), "wedged": self.wedged(), "errors": [e[:1500] for e in self.errors[:4]],
                "tracebacks": [t[:1500] for t in tracebacks[:4]], **self.words()}


def run_one(seed, stops, seconds):
    """One run: its report, as one line of JSON on stdout."""
    base = Path(tempfile.mkdtemp(prefix="hk-fuzz-"))
    log, sys.stderr = sys.stderr, io.StringIO()    # the daemon logs here, and a logged traceback is a failure
    try:
        run = Run(base, seed, stops, seconds)
        run.drive()
        run.settle()
        logged = sys.stderr.getvalue()
        print(json.dumps(run.report(logged)))
        run.runner.close()
        run.store.close()
    finally:
        sys.stderr = log
        shutil.rmtree(base, ignore_errors=True)


def child(seed, args):
    argv = [sys.executable, __file__, "--one", str(seed), "--seconds", str(args.seconds)] + (["--stops"] if args.stops else [])
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=args.seconds + SETTLE_S + 60)
        return json.loads(done.stdout.strip().splitlines()[-1])
    except (subprocess.TimeoutExpired, ValueError, IndexError) as e:
        said = getattr(locals().get("done"), "stderr", "") or ""
        return {"seed": seed, "broke": "%s %s" % (type(e).__name__, said[-1500:])}


def failed(run):
    return run.get("broke") or run["lost"] or run["overlaps"] or run["wedged"] or run["errors"] or run["tracebacks"]


def totals(runs, stops):
    whole = [r for r in runs if "broke" not in r]
    total = {k: sum(r[k] for r in whole) for k in ("words", "read", "held", "named", "repeats", "by_stop", "lost", "spawns", "stops", "overlaps")}
    print("%d runs, %d spawns%s. %d words: %d read, %d still held, %d named as dropped, %d after which a Stop came, %d LOST" % (
        len(runs), total["spawns"], ", %d Stops" % total["stops"] if stops else "", total["words"], total["read"], total["held"],
        total["named"], total["by_stop"], total["lost"]))
    print("wedged %d, errors %d, logged tracebacks %d, runs that broke %d, overlaps %d" % (
        sum(len(r["wedged"]) for r in whole), sum(len(r["errors"]) for r in whole), sum(len(r["tracebacks"]) for r in whole),
        len(runs) - len(whole), total["overlaps"]))
    print("%d of the %d words (%.1f%%) went to the CLI in two or more lines: the price of losing none" % (
        total["repeats"], total["words"], 100.0 * total["repeats"] / max(1, total["words"])))
    if total["lost"]:
        print("about 1 word in %d lost" % (total["words"] // total["lost"]))
    elif total["words"]:
        print("0 lost is a rate, not a proof: a loss of 1 word in %d would still show none about 5%% of the time" % (
            total["words"] // 3))


def main():
    parser = argparse.ArgumentParser(description="Random turns and restarts against the fake CLI.")
    parser.add_argument("--runs", type=int, default=os.cpu_count(), help="how many, the cores' worth at a time (default: one per core)")
    parser.add_argument("--seconds", type=float, default=40, help="how long each drives words (default: 40)")
    parser.add_argument("--seed", type=int, default=int(time.time()), help="the first run's seed (default: the time)")
    parser.add_argument("--stops", action="store_true", help="a person's Stops among the rest")
    parser.add_argument("--one", type=int, metavar="SEED", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.one is not None:
        return run_one(args.one, args.stops, args.seconds)
    print("%d runs of %g s, seeds from %d%s" % (args.runs, args.seconds, args.seed, ", with Stops" if args.stops else ""), flush=True)
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        runs = list(pool.map(lambda seed: child(seed, args), range(args.seed, args.seed + args.runs)))
    for run in filter(failed, runs):
        print("seed %d:" % run["seed"], json.dumps({k: v for k, v in run.items() if v and k in (
            "broke", "lost_words", "overlaps", "wedged", "errors", "tracebacks")}, indent=1))
    totals(runs, args.stops)
    return 1 if any(failed(r) for r in runs) else 0


if __name__ == "__main__":
    sys.exit(main())

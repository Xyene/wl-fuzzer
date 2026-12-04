#!/usr/bin/env python3
"""Seed priming: the workers that may save to the corpus split the seeds
(a seed with an `x11` op goes to an X11 worker), and priming reboots and
stops like the fuzzing loop does. No compositor runs (consider_seed and
boot are stubbed), except for one short MockBackend engine run."""
import json, os, subprocess, sys, tempfile, time, types

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, REPO)

FAIL = 0


def check(n, c, detail=""):
    global FAIL
    print(("ok   " if c else "FAIL ") + n + ("" if c else "  " + str(detail)))
    if not c:
        FAIL += 1


import fuzz  # noqa: E402
from harness.targetspec import TargetSpec  # noqa: E402

tmp = tempfile.mkdtemp(prefix="wlfz-prime-")
seeds = os.path.join(tmp, "seeds")
os.makedirs(seeds)
X11 = set()
for i in range(20):
    lines = ["# wlfz v1", "connect c0"]
    if i % 4 == 1:
        lines.append("x11 connect")
        X11.add(i)
    lines.append("roundtrip c0")
    open(os.path.join(seeds, "s%02d.wlfz" % i), "w").write("\n".join(lines) + "\n")
fuzz.set_spec(TargetSpec(target="sway", build="mock"))


class Stop:
    def __init__(self):
        self.flag = False

    def is_set(self):
        return self.flag


def worker(wid, primers, restart_n=200):
    sh = fuzz._SoloShared()
    sh.stop = Stop()
    w = fuzz.Worker(wid, "mock", os.path.join(tmp, "w%d" % wid), sh, [seeds], True,
                    restart_n, 12, True, time.time() + 60, rng_seed=1, primers=primers)
    w._seed_progs = w._load_seeds()
    w.ran, w.boots = [], 0
    w.bk = types.SimpleNamespace(needs_restart=lambda: False)

    def consider_seed(prog, i):
        w.cases_since_start += 1
        w.ran.append(i)
        if len(w.ran) == getattr(w, "stop_after", -1):
            sh.stop.flag = True

    def boot():
        w.boots += 1
        w.cases_since_start = 0
    w.consider_seed, w.boot = consider_seed, boot
    return w


check("x11_seed_detected", [fuzz.has_x11_op(worker(0, None)._seed_progs, i)
                            for i in range(20)] == [i in X11 for i in range(20)])
# no primers (tests, triage): worker 0 primes them all
check("default_worker0_all", list(worker(0, None).my_seeds()) == list(range(20)))
check("default_worker1_none", list(worker(1, None).my_seeds()) == [])

primers = [(0, True), (1, True), (2, False), (3, False), (5, False)]   # 4: NDEBUG
shares = {wid: list(worker(wid, primers).my_seeds()) for wid in range(6)}
every = sorted(i for v in shares.values() for i in v)
check("split_once_each", every == list(range(20)), shares)
check("ndebug_primes_none", shares[4] == [], shares[4])
check("x11_seeds_on_x11_workers", all(i in shares[0] + shares[1] for i in X11), shares)
check("all_primers_busy", all(shares[w] for w, _ in primers), shares)
# all X11 (or none): a plain split
allx = [(0, True), (1, True)]
check("plain_split", list(worker(1, allx).my_seeds()) == list(range(1, 20, 2)))

# priming reboots after restart_n cases and on needs_restart, and stops
w = worker(0, None, restart_n=4)
w.prime_seeds()
check("primes_all", w.ran == list(range(20)), w.ran)
check("reboots_every_restart_n", w.boots == 5, w.boots)
w = worker(0, None)
n = [0]
w.bk = types.SimpleNamespace(needs_restart=lambda: (n.__setitem__(0, n[0] + 1) or n[0] == 3))
w.prime_seeds()
check("reboots_on_needs_restart", w.boots == 1, w.boots)
w = worker(0, None)
w.stop_after = 7
w.prime_seeds()
check("stops_on_stop", w.ran == list(range(7)), w.ran)
w = worker(0, None)
w.run_until = time.time() - 1
w.prime_seeds()
check("stops_at_run_until", w.ran == [], w.ran)

# the engine: every seed ends up in the corpus, saved by several workers
out = os.path.join(tmp, "run")
r = subprocess.run([sys.executable, os.path.join(HERE, "fuzz.py"), "run", "--mock",
                    "--workers", "3", "--duration", "8", "--rng-seed", "3",
                    "--seeds", seeds, "--out", out],
                   capture_output=True, text=True, timeout=120)
names = os.listdir(os.path.join(out, "corpus")) if os.path.isdir(out) else []
seeded = {n.split("_seed")[1] for n in names if "_seed" in n}
by = {n.split("_")[1] for n in names if "_seed" in n}
check("engine_ok", r.returncode == 0, r.stderr[-800:])
check("engine_all_seeds_primed", seeded == {"%d.wlfz" % i for i in range(20)}, sorted(seeded))
check("engine_split_across_workers", by == {"w0", "w1", "w2"}, by)

# --config-variant-workers prime nothing while others can (default config)
out = os.path.join(tmp, "runv")
r = subprocess.run([sys.executable, os.path.join(HERE, "fuzz.py"), "run", "--target", "sway",
                    "--build", "mock", "--mock", "--workers", "3", "--duration", "8",
                    "--rng-seed", "3", "--config-variants", "--config-variant-workers", "1",
                    "--seeds", seeds, "--out", out], capture_output=True, text=True, timeout=120)
names = os.listdir(os.path.join(out, "corpus")) if os.path.isdir(out) else []
by = {n.split("_")[1] for n in names if "_seed" in n}
check("variant_run_ok", r.returncode == 0, r.stderr[-800:])
check("variant_workers_dont_prime", by == {"w0", "w1"}, by)

print("FAIL=%d" % FAIL)
sys.exit(1 if FAIL else 0)

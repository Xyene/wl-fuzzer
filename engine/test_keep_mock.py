#!/usr/bin/env python3
"""What a worker keeps from a case: corpus saves and retired coverage bits
(one_case, confirm_and_keep), with scripted exec_prog results (no
compositor runs)."""
import os, sys, tempfile, time, types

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
from cov import MAP_SIZE  # noqa: E402
from harness.targetspec import TargetSpec  # noqa: E402

PROG = fuzz.Program.parse("# wlfz v1\nconnect c0\nroundtrip c0\n")
tmp = tempfile.mkdtemp(prefix="wlfz-keep-")
fuzz.set_spec(TargetSpec(target="sway", build="mock"))


def bmap(*bits):
    b = bytearray(MAP_SIZE)
    for i in bits:
        b[i >> 3] |= 1 << (i & 7)
    return bytes(b)


def worker(name):
    """A worker whose exec_prog returns the scripted runs in w.runs."""
    w = fuzz.Worker(0, "mock", os.path.join(tmp, name), fuzz.Shared(1), [], True, 200, 12,
                    True, time.time() + 60, rng_seed=1)
    w.bk = types.SimpleNamespace(replay=False)
    w.runs = []
    w.exec_prog = lambda prog: w.runs.pop(0)
    return w


def ok(bits, rc=0):
    return (bmap(*bits), rc, "ok", None, [{}])


def saved(w):
    d = w.corpus_dir
    return sorted(os.listdir(d)) if os.path.isdir(d) else []


# a program the client rejects (rc 2) ran nothing: the compositor's own
# coverage in its runs is not the program's
w = worker("parse")
w.runs = [ok([100, 200], rc=2), ok([100, 200], rc=2)]
w.one_case(PROG)
check("parse_error_not_saved", saved(w) == [], saved(w))
check("parse_error_bits_not_retired", w.sh.edges_seen() == 0, w.sh.edges_seen())
check("parse_error_not_rerun", len(w.runs) == 1, len(w.runs))

# a program that reproduces new coverage is kept
w = worker("repro")
w.runs = [ok([100, 200]), ok([100, 200])]
w.one_case(PROG)
check("repro_saved", len(saved(w)) == 1, saved(w))
check("repro_retired", w.novel(bmap(100, 200)) == 0)

print("FAIL=%d" % FAIL)
sys.exit(1 if FAIL else 0)

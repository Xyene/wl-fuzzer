#!/usr/bin/env python3
"""--x11-workers: the parent process builds every Worker under the main
spec (no X server), and an X11 worker switches to its X11 build in its own
process (Worker._apply_spec). Its mutator must then draw `x11` ops: the
mutator's sources and weights come from the spec it is built under.
No compositor runs."""
import os, random, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
os.environ.pop("WLFZ_SWAY_XWAYLAND", None)
os.environ["WLFZ_X11_WEIGHT"] = "6"
os.environ["WLFZ_PROTO_WEIGHT"] = "2"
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


def x11_weight(mut):
    return sum(w for w, m in mut._weighted if m.__func__ is fuzz.Mutator.m_x11)


def x11_share(mut, n=400):
    base = fuzz.Program.parse("# wlfz v1\nconnect c0\nroundtrip c0\n")
    mut.corpus = [base]
    got = 0
    for i in range(n):
        mut.rng.seed(i)
        c = mut.mutate(base)
        got += any(l.kind == "x11" for l in c.lines)
    return got


tmp = tempfile.mkdtemp(prefix="wlfz-x11w-")
fuzz.set_spec(TargetSpec(target="sway", build="mock"))    # the parent's spec
check("parent_no_x11", not fuzz.x11_enabled())
xspec = TargetSpec(target="sway", build="mock-xwl")
w = fuzz.Worker(0, "mock", os.path.join(tmp, "w0"), fuzz._SoloShared(), [], True, 200, 12,
                True, time.time() + 60, rng_seed=5, x11_spec=xspec)
check("parent_mutator_no_x11", w.mut.x11 is None and x11_weight(w.mut) == 0,
      (w.mut.x11, x11_weight(w.mut)))

# in the worker's process
w._apply_spec()
check("spec_switched", fuzz.x11_enabled() and w.build == "mock-xwl", w.build)
check("mutator_has_x11", w.mut.x11 is not None and x11_weight(w.mut) == 6,
      (w.mut.x11, x11_weight(w.mut)))
check("proto_x11", w.mut.proto is not None and w.mut.proto.x11, w.mut.proto)
check("mutator_rng_kept", w.mut.rng is w.rng)
n = x11_share(w.mut)
check("x11_ops_drawn", n > 20, n)

# a worker without an X11 spec keeps the main spec's mutator
fuzz.set_spec(TargetSpec(target="sway", build="mock"))
w2 = fuzz.Worker(1, "mock", os.path.join(tmp, "w1"), fuzz._SoloShared(), [], True, 200, 12,
                 True, time.time() + 60, rng_seed=5)
m2 = w2.mut
w2._apply_spec()
check("plain_worker_untouched", w2.mut is m2 and x11_weight(m2) == 0 and x11_share(m2) == 0)

print("FAIL=%d" % FAIL)
sys.exit(1 if FAIL else 0)

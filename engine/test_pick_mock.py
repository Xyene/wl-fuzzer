#!/usr/bin/env python3
"""Parent picking: the corpus dir is rescanned at most every
CORPUS_SCAN_S, programs are listed oldest first, the newest are picked
more often, and a worker without an X server drops programs with `x11`
ops. No compositor runs."""
import os, sys, tempfile, time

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

tmp = tempfile.mkdtemp(prefix="wlfz-pick-")
fuzz.set_spec(TargetSpec(target="sway", build="mock"))


def worker(name):
    return fuzz.Worker(0, "mock", os.path.join(tmp, name), fuzz._SoloShared(), [], True, 200,
                       12, True, time.time() + 60, rng_seed=1)


def put(w, fn, x11=False, age=0):
    os.makedirs(w.corpus_dir, exist_ok=True)
    p = os.path.join(w.corpus_dir, fn)
    body = "# wlfz v1\nconnect c0\n" + ("x11 connect\n" if x11 else "") + "roundtrip c0\n"
    open(p, "w").write(body + "# %s\n" % fn)
    t = time.time() - 1000 + age
    os.utime(p, (t, t))
    return p


# rescans are throttled; new files come in oldest first
w = worker("scan")
for k in range(5):
    put(w, "id_w1_%08d_cov.wlfz" % k, age=10 - k)        # later names are older
c = w.load_corpus()
check("scan_all", len(c) == 5)
check("oldest_first", [os.path.basename(p) for p in c.paths] ==
      ["id_w1_%08d_cov.wlfz" % k for k in range(4, -1, -1)], c.paths)
put(w, "id_w2_00000001_cov.wlfz", age=50)
check("rescan_throttled", len(w.load_corpus()) == 5)
w._corpus_scan -= fuzz.CORPUS_SCAN_S
check("rescan_after_interval", len(w.load_corpus()) == 6)
w.save_corpus(fuzz.Program.parse("# wlfz v1\nconnect c0\n"), "cov")
check("own_save_listed_at_once", len(w.load_corpus()) == 7)

# no X server: programs with x11 ops are dropped, never picked
w = worker("nox")
check("worker_has_no_x", not w.has_x())
for k in range(10):
    put(w, "id_w0_%08d_cov.wlfz" % k, x11=k % 2 == 0, age=k)
c = w.load_corpus()
picked = [w.pick_parent(c) for _ in range(200)]
check("no_x11_parent", not any(l.kind == "x11" for p in picked for l in p.lines))
check("x11_programs_dropped", len(c) == 5, len(c))
check("x11_drops_counted", w._local.get("x11_parents_dropped") == 5, w._local)
w2 = worker("x")
w2._has_x = True                        # an X11 worker keeps them
for k in range(10):
    put(w2, "id_w0_%08d_cov.wlfz" % k, x11=k % 2 == 0, age=k)
c2 = w2.load_corpus()
picked = [w2.pick_parent(c2) for _ in range(200)]
check("x11_worker_picks_x11", any(l.kind == "x11" for p in picked for l in p.lines))
check("x11_worker_keeps_all", len(c2) == 10)

# the newest programs are picked more often than a uniform pick would
w = worker("recent")
w._has_x = True
N = 1000
c = fuzz.LazyPrograms()
c.paths = [put(w, "p%04d.wlfz" % k, age=k) for k in range(N)]
newest = set(c.paths[-N // 10:])
newest_names = {os.path.basename(x) for x in newest}
hits = sum(any(l.raw and l.raw[2:] in newest_names for l in w.pick_parent(c).lines)
           for _ in range(2000))
want = fuzz.RECENT_SHARE + (1 - fuzz.RECENT_SHARE) * 0.1
check("recent_bias", abs(hits / 2000 - want) < 0.05, (hits / 2000, want))
check("empty_none", w.pick_parent(fuzz.LazyPrograms()) is None)

print("FAIL=%d" % FAIL)
sys.exit(1 if FAIL else 0)

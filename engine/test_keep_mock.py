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

# a later run into the same directory adds to its corpus: file numbers go on,
# per worker id, instead of starting over and replacing the first run's files
first = {f: open(os.path.join(w.corpus_dir, f)).read() for f in saved(w)}
open(os.path.join(w.corpus_dir, "id_w1_00000007_cov.wlfz"), "w").close()
w = worker("repro")
w.runs = [ok([500]), ok([500])]
w.one_case(fuzz.Program.parse("# wlfz v1\nconnect c1\nroundtrip c1\n"))
check("resume_keeps_corpus_files",
      len(saved(w)) == 3 and "id_w0_00000002_cov.wlfz" in saved(w)
      and all(open(os.path.join(w.corpus_dir, f)).read() == t for f, t in first.items()),
      saved(w))

# a new edge bit (bit 0) only one run had is not retired at once: it may be
# another program's to reproduce; after FLAKY_MISSES missed re-runs it is.
# Count-bucket bits (bit >= 1, hit counts >= 2) retire on their first miss.
w = worker("flaky")
w.runs = [ok([104, 304, 305]), ok([104])]
w.one_case(PROG)
check("partial_repro_saved", len(saved(w)) == 1, saved(w))
check("partial_repro_bit_retired", w.novel(bmap(104)) == 0)
check("flaky_edge_bit_still_new", w.novel(bmap(304)) != 0)
check("flaky_count_bit_retired_after_one_miss", w.novel(bmap(305)) == 0)
w.runs = [ok([304]), ok([304])]
w.one_case(PROG)
check("flaky_bit_kept_when_reproduced", len(saved(w)) == 2 and w.novel(bmap(304)) == 0,
      saved(w))
w = worker("flaky2")
for i in range(fuzz.FLAKY_MISSES):
    check("flaky_bit_new_before_miss_%d" % (i + 1), w.novel(bmap(400)) != 0)
    w.runs = [ok([400]), ok([])]
    w.one_case(PROG)
check("flaky_bit_retired_after_misses", w.novel(bmap(400)) == 0)
check("flaky_never_saved", saved(w) == [], saved(w))
# the run-2-only side counts too
w = worker("flaky3")
for i in range(fuzz.FLAKY_MISSES):
    w.runs = [ok([700 + i]), ok([700 + i, 600])]
    w.one_case(PROG)
check("run2_only_bit_retired_after_misses", w.novel(bmap(600)) == 0)

# rc=5 on confirm re-run with a responsive compositor (state="ok", status=None)
# must NOT create a "crash on reexec" bucket; it counts as a client timeout.
w = worker("reexec_tmo")
w.boot = lambda calibrate=True: None
w.runs = [ok([800]), (bmap(), 5, "ok", None, [{}])]
w.one_case(PROG)
w.flush_counters()
crashes_dir = os.path.join(w.out, "crashes")
crashes_created = os.listdir(crashes_dir) if os.path.isdir(crashes_dir) else []
check("reexec_rc5_no_crash_bucket", crashes_created == [], crashes_created)
check("reexec_rc5_counts_client_timeout", w.sh.counters.get("client_timeouts", 0) == 1,
      dict(w.sh.counters))

# rc<0, rc=3, rc=4 are not kept for coverage
w = worker("bad_rc")
for rc in (-11, 3, 4):
    w.runs = [ok([904], rc=rc)]
    w.one_case(PROG)
check("bad_rc_not_kept", saved(w) == [] and w.sh.edges_seen() == 0, saved(w))

print("FAIL=%d" % FAIL)
sys.exit(1 if FAIL else 0)

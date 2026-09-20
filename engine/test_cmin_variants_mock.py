#!/usr/bin/env python3
"""Corpus programs name the instance variant that found them (a comment
header), and cmin replays each on that variant. MockBackend only; the
backend's spec is recorded through a wrapped make_backend."""
import os, queue, sys, tempfile, time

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

tmp = tempfile.mkdtemp(prefix="wlfz-cminv-")
fuzz.set_spec(TargetSpec(target="sway", build="mock"))
BODY = "# wlfz v1\nconnect c0\nroundtrip c0\n"

# header round trip; an inherited header is replaced, or dropped
t = fuzz.with_variant_header(BODY, "bar:1+modes:2")
check("header_second_line", t.split("\n")[1] == "# wlfz-variant: bar:1+modes:2", t)
check("header_read", fuzz.program_variant(t) == "bar:1+modes:2")
t2 = fuzz.with_variant_header(t, "seats:3")
check("header_replaced", fuzz.program_variant(t2) == "seats:3" and t2.count("wlfz-variant") == 1, t2)
check("header_dropped", fuzz.with_variant_header(t, None) == BODY)
check("no_header", fuzz.program_variant(BODY) is None)
p = fuzz.Program.parse(t)
check("parses", [l.kind for l in p.lines if l.kind] == ["connect", "roundtrip"])
check("serialize_keeps_header", fuzz.program_variant(p.serialize()) == "bar:1+modes:2")

# save_corpus writes the worker's variant, never a parent's
w = fuzz.Worker(0, "mock", os.path.join(tmp, "w"), fuzz._SoloShared(), [], True, 200, 12,
                True, time.time() + 60, rng_seed=1)
w.variant = "rules:5"
fn = w.save_corpus(p, "cov")
got = open(os.path.join(w.corpus_dir, fn)).read()
check("saved_with_own_variant", fuzz.program_variant(got) == "rules:5" and
      got.count("wlfz-variant") == 1, got)
w.variant = None
fn = w.save_corpus(fuzz.Program.parse(got), "cov")
got = open(os.path.join(w.corpus_dir, fn)).read()
check("saved_without_variant", fuzz.program_variant(got) is None, got)
# a seed is kept as it is: its header names the variant that found it
fn = w.save_corpus(fuzz.Program.parse(t), "seed0", found=False)
got = open(os.path.join(w.corpus_dir, fn)).read()
check("seed_keeps_variant", fuzz.program_variant(got) == "bar:1+modes:2", got)

# cmin shares: whole variants per worker, every input once, variant order
d = os.path.join(tmp, "in")
os.makedirs(d)
want = {}
for i in range(30):
    v = [None, "bar:1", "modes:2", "bar:1+seats:3"][i % 4] if i < 24 else None
    path = os.path.join(d, "p%02d.wlfz" % i)
    open(path, "w").write(fuzz.with_variant_header(BODY + "# %d\n" % i, v))
    want[path] = v
inputs = fuzz._cmin_inputs([d])
shares = fuzz._cmin_shares(inputs, 3)
flat = sorted(i for s in shares for i, _, _ in s)
check("shares_cover_once", flat == list(range(len(inputs))), flat)
check("shares_variant_of_file", all(want[p] == v for s in shares for _, p, v in s))
owners = {}
for k, s in enumerate(shares):
    for _, _, v in s:
        owners.setdefault(v, set()).add(k)
check("variant_on_one_worker", all(len(owners[v]) == 1 for v in owners if v), owners)
check("shares_in_variant_order",
      all([x[2] or "" for x in s] == sorted(x[2] or "" for x in s) for s in shares))

# _cmin_worker boots each variant once, on that variant
specs = []
real = fuzz.make_backend


def rec(build, wid, cov, mock=False, seed=0, ubsan_halt=True, spec=None):
    specs.append(spec.variant if spec else "<none>")
    return real(build, wid, cov, mock, seed=seed, ubsan_halt=ubsan_halt, spec=spec)


fuzz.make_backend = rec
q = queue.Queue()
items = sorted(((i, p, v) for s in shares for i, p, v in s), key=lambda t: (t[2] or "", t[0]))
fuzz._cmin_worker(0, "mock", True, False, 1000, items, q)
fuzz.make_backend = real
res = []
while True:
    m = q.get_nowait()
    if m is None:
        break
    res.append(m)
check("cmin_worker_ran_all", len(res) == len(items) and not any(r[1] for r in res),
      [r[1] for r in res if r[1]])
check("cmin_worker_boots_per_variant", specs == [None, "bar:1", "bar:1+seats:3", "modes:2"],
      specs)

print("FAIL=%d" % FAIL)
sys.exit(1 if FAIL else 0)

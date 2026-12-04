#!/usr/bin/env python3
"""--ndebug-workers against the MockBackend (the sway target's
ndebug_build finds a fake BUILD-ndebug install; no compositor runs):

- an NDEBUG worker boots that build, records it in its findings
  (repro.json build and target_spec, run.sh) and in hits_by_build;
- it runs without coverage: the shared map stays untouched, and it never
  writes to the corpus;
- the engine places it before the --config-variant-workers, never on
  worker 0, and refuses the flag when the build is not installed;
- stats.json counts execs per build.
"""
import json, os, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
tmp = tempfile.mkdtemp(prefix="wlfz-ndebug-")
BUILDS = os.path.join(tmp, "builds")
os.makedirs(os.path.join(BUILDS, "inst-mock-ndebug", "opt", "sway", "bin"))
open(os.path.join(BUILDS, "inst-mock-ndebug", "opt", "sway", "bin", "sway"), "w").close()
os.environ["WLFZ_SWAY_BUILDS"] = BUILDS      # read when targets.sway is imported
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

HDR = ["# wlfz v1", "connect c0", "bind c0 comp wl_compositor 6", "bind c0 wm xdg_wm_base 5",
       "req comp.create_surface new:surf", "req wm.get_xdg_surface new:xs o:surf",
       "req xs.get_toplevel new:tl"]
P1 = "\n".join(HDR + ['req tl.set_app_id s:"pad_%d"' % i for i in range(8)] +
               ['req tl.set_title s:"WLFZ_PLANTED_P1"', "req surf.commit"]) + "\n"
PLAIN = "\n".join(HDR + ["req surf.commit"]) + "\n"
seeds = os.path.join(tmp, "seeds")
os.makedirs(seeds)
open(os.path.join(seeds, "p1.wlfz"), "w").write(P1)
open(os.path.join(seeds, "plain.wlfz"), "w").write(PLAIN)

sway = TargetSpec(target="sway").module()
check("ndebug_build_installed", sway.ndebug_build("mock") == "mock-ndebug")
check("ndebug_build_missing", sway.ndebug_build("asan") is None)
check("ndebug_build_of_ndebug", sway.ndebug_build("mock-ndebug") is None)
from targets.sway import instance as SI  # noqa: E402
check("variants_known", "asan-input-ndebug" in SI.VARIANTS and
      "asan-input-ndebug" in SI.SANITIZED and "plain-input-ndebug" not in SI.SANITIZED)
check("ndebug_has_synth", SI.has_synth_input(build="asan-input-ndebug") and
      SI.has_synth_input(build="asan-input-ndebug-xwl") and
      not SI.has_synth_input(build="asan-ndebug"))

# ---- in process: one NDEBUG worker -------------------------------------
fuzz.set_spec(TargetSpec(target="sway", build="mock"))
out = os.path.join(tmp, "inproc")
shared = fuzz.Shared(1)
nspec = fuzz.ndebug_spec(fuzz.current_spec())
check("ndebug_spec", nspec is not None and nspec.build == "mock-ndebug", nspec)
w = fuzz.Worker(1, "mock", out, shared, [seeds], True, 50, 12, True, time.time() + 4,
                rng_seed=3, ndebug_spec=nspec)
w.run()
check("worker_build", w.build == "mock-ndebug" and not w.coverage, (w.build, w.coverage))
check("shared_map_untouched", shared.edges_seen() == 0, shared.edges_seen())
cdir = os.path.join(out, "corpus")
check("corpus_untouched", not os.path.isdir(cdir) or not os.listdir(cdir),
      os.listdir(cdir) if os.path.isdir(cdir) else None)
check("save_corpus_refused", w.save_corpus(fuzz.Program.parse(PLAIN), "cov") is None)
crashes = os.path.join(out, "crashes")
dirs = sorted(os.listdir(crashes)) if os.path.isdir(crashes) else []
check("crash_found", bool(dirs))
bh = fuzz.hits_by_build(shared)
for n in dirs[:1]:
    rj = json.load(open(os.path.join(crashes, n, "repro.json")))
    check("repro_build", rj.get("build") == "mock-ndebug", rj.get("build"))
    check("repro_target_spec", rj["target_spec"].get("build") == "mock-ndebug", rj["target_spec"])
    check("run_sh_build", "--build mock-ndebug" in open(os.path.join(crashes, n, "run.sh")).read())
    check("hits_by_build", set(bh.get(n, {})) == {"mock-ndebug"} and
          set(bh[n]["mock-ndebug"]) == {rj.get("kind")}, bh)
c = dict(shared.counters)
check("execs_counted_by_build", c.get("execs_build:mock-ndebug", 0) > 0 and
      not any(k.startswith("execs_build:") and k != "execs_build:mock-ndebug" for k in c), c)


# ---- the engine --------------------------------------------------------
def run(out, *extra, duration="10"):
    cmd = [sys.executable, "-I", os.path.join(HERE, "fuzz.py"), "run", "--target", "sway",
           "--build", "mock", "--mock", "--duration", duration, "--seeds", seeds,
           "--out", out, "--restart-n", "20", "--rng-seed", "3"] + list(extra)
    return subprocess.run(cmd, capture_output=True, text=True, env=dict(os.environ))


out = os.path.join(tmp, "out")
r = run(out, "--workers", "3", "--ndebug-workers", "1")
check("run_ok", r.returncode == 0, r.stderr[-1500:])
check("placement_logged", "workers 2..2: mock-ndebug" in r.stderr, r.stderr[-800:])
st = json.load(open(os.path.join(out, "stats.json")))
check("stats_ndebug_workers", st.get("ndebug_workers") == 1)
eb = st.get("execs_by_build") or {}
check("stats_execs_by_build", eb.get("mock", 0) > 0 and eb.get("mock-ndebug", 0) > 0, eb)
check("corpus_from_main_only", all(not f.startswith("id_w2_")
                                   for f in os.listdir(os.path.join(out, "corpus"))))
hb = json.load(open(os.path.join(out, "hits_by_build.json")))
check("hits_by_build_json", hb and all(set(v) <= {"mock", "mock-ndebug"} for v in hb.values()), hb)
for n in os.listdir(os.path.join(out, "crashes"))[:1]:
    rj = json.load(open(os.path.join(out, "crashes", n, "repro.json")))
    check("final_stamp_hits_by_build", rj.get("hits_by_build") == hb.get(n), (rj, hb))

# placement: before the config-variant workers, never worker 0
r = run(os.path.join(tmp, "o2"), "--workers", "4", "--ndebug-workers", "1", "--config-variants",
        "--config-variant-workers", "2", duration="3")
check("placed_before_variants", r.returncode == 0 and "workers 1..1: mock-ndebug" in r.stderr,
      r.stderr[-800:])
r = run(os.path.join(tmp, "e1"), "--workers", "2", "--ndebug-workers", "2", duration="2")
check("never_worker0", r.returncode == 2 and "--ndebug-workers" in r.stderr, r.stderr[-300:])
r = run(os.path.join(tmp, "e2"), "--workers", "3", "--ndebug-workers", "1", "--config-variants",
        "--config-variant-workers", "2", duration="2")
check("no_room", r.returncode == 2, r.returncode)
shutil.rmtree(os.path.join(BUILDS, "inst-mock-ndebug"))
r = run(os.path.join(tmp, "e3"), "--workers", "2", "--ndebug-workers", "1", duration="2")
check("not_installed", r.returncode == 2 and "ndebug_build" in r.stderr, r.stderr[-300:])

shutil.rmtree(tmp, ignore_errors=True)
print("\nFAILS:", FAIL)
sys.exit(1 if FAIL else 0)

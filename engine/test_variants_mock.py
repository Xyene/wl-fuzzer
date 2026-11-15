#!/usr/bin/env python3
"""Instance variants in the engine, against the MockBackend (the variant
strings come from the sway target; no compositor is started):

- a fuzzing boot draws a new variant with --config-variants; confirmation
  boots keep the variant of the instance that found the case;
- crash dirs record it (repro.json target_spec.variant and variant,
  run.sh --variant, variant.txt), and `minimize` keeps it;
- --variant fixes one variant; --config-variants with --variant, or either
  flag on a target without variants, is an error.
"""
import json, os, random, shutil, subprocess, sys, tempfile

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
import backend as backend_mod  # noqa: E402
from harness.targetspec import TargetSpec  # noqa: E402
from targets.sway import variants as V  # noqa: E402

tmp = tempfile.mkdtemp(prefix="wlfz-var-")

# ---- in process: which variant each boot gets ---------------------------
fuzz.set_spec(TargetSpec(target="sway", build="mock"))
booted = []


def fake_make_backend(build, worker_id, coverage, mock=False, seed=0, ubsan_halt=True,
                      spec=None):
    booted.append(spec.variant)
    return backend_mod.MockBackend(worker_id, build, coverage, seed=seed)


real_make_backend = fuzz.make_backend
fuzz.make_backend = fake_make_backend
w = fuzz.Worker(0, "mock", os.path.join(tmp, "inproc"), fuzz._SoloShared(), [], False, 200,
                12, True, 1e18, rng_seed=5, config_variants=True)
w.boot()
w.reproduces([fuzz.Program.parse("connect c0\n")], "")
w.hangs_alone(fuzz.Program.parse("connect c0\n"))
w.boot()
w.boot()
check("fuzz_boot_draws_variant", all(booted) and V.canonical(booted[0]) == booted[0], booted)
check("confirm_boots_keep_variant", booted[1] == booted[2] == booted[0], booted)
check("next_fuzz_boot_new_variant", booted[3] != booted[0] or booted[4] != booted[0], booted)
check("spec_carries_variant", w.spec().variant == booted[-1] and
      "--variant" in w.spec().cli_args())
first = list(booted)
w2 = fuzz.Worker(0, "mock", os.path.join(tmp, "inproc2"), fuzz._SoloShared(), [], False, 200,
                 12, True, 1e18, rng_seed=5, config_variants=True)
booted.clear()
w2.boot()
w2.boot()
w.bk.stop()
w2.bk.stop()
check("variants_follow_rng_seed", booted == [first[0], first[3]], (booted, first))
log = open(os.path.join(tmp, "inproc", "worker0", "variants.log")).read().split("\n")
check("variants_log", len([ln for ln in log if ln]) == 3, log)
fuzz.make_backend = real_make_backend

# same rng_seed -> same variant sequence (own rng, independent of the mutator)
seq = []
for _ in range(2):
    ww = fuzz.Worker(1, "mock", os.path.join(tmp, "seq"), fuzz._SoloShared(), [], False, 200,
                     12, True, 1e18, rng_seed=9, config_variants=True)
    ww.rng.random()     # mutator draws do not shift the variant stream
    seq.append([V.pick(ww.vrng, ubsan_halt=True) for _ in range(5)])
check("variant_sequence_reproducible", seq[0] == seq[1], seq)

# ---- a mock campaign ---------------------------------------------------
seeds = os.path.join(tmp, "seeds")
os.makedirs(seeds)
p1 = ["# wlfz v1", "connect c0", "bind c0 comp wl_compositor 6", "bind c0 wm xdg_wm_base 5",
      "req comp.create_surface new:surf", "req wm.get_xdg_surface new:xs o:surf",
      "req xs.get_toplevel new:tl"]
p1 += ['req tl.set_app_id s:"pad_%d"' % i for i in range(8)]
p1 += ['req tl.set_title s:"WLFZ_PLANTED_P1"', "req surf.commit"]
open(os.path.join(seeds, "p1.wlfz"), "w").write("\n".join(p1) + "\n")


def run(out, *extra, duration="12"):
    cmd = [sys.executable, "-I", os.path.join(HERE, "fuzz.py"), "run", "--target", "sway",
           "--build", "mock", "--mock", "--workers", "2", "--duration", duration,
           "--seeds", seeds, "--out", out, "--restart-n", "20", "--rng-seed", "3"] + list(extra)
    return subprocess.run(cmd, capture_output=True, text=True)


def crash_dirs(out):
    cd = os.path.join(out, "crashes")
    return [os.path.join(cd, d) for d in sorted(os.listdir(cd))] if os.path.isdir(cd) else []


out = os.path.join(tmp, "out")
r = run(out, "--config-variants")
check("run_ok", r.returncode == 0, r.stderr[-1500:])
dirs = crash_dirs(out)
check("crash_found", bool(dirs))
for d in dirs:
    rj = json.load(open(os.path.join(d, "repro.json")))
    v = rj.get("variant")
    n = os.path.basename(d)
    check("%s variant_recorded" % n, bool(v) and V.canonical(v) == v, rj)
    check("%s target_spec_variant" % n, rj["target_spec"].get("variant") == v)
    sh = open(os.path.join(d, "run.sh")).read()
    check("%s run_sh_variant" % n, ("--variant %s" % v) in sh, sh)
    vt = os.path.join(d, "variant.txt")
    check("%s variant_txt" % n, os.path.exists(vt) and open(vt).read() == V.render(v))
    logs = "".join(open(os.path.join(out, w_, "variants.log")).read()
                   for w_ in os.listdir(out) if w_.startswith("worker") and
                   os.path.exists(os.path.join(out, w_, "variants.log")))
    check("%s variant_was_booted" % n, (" %s\n" % v) in logs)
    # minimize keeps it
    m = subprocess.run([sys.executable, "-I", os.path.join(HERE, "fuzz.py"), "minimize", d,
                        "--target", "sway", "--mock"], capture_output=True, text=True)
    sh2 = open(os.path.join(d, "run.sh")).read()
    check("%s minimize_keeps_variant" % n, ("--variant %s" % v) in sh2,
          (m.stdout[-300:], m.stderr[-800:]))
    break
st = json.load(open(os.path.join(out, "stats.json")))
check("stats_config_variants", st.get("config_variants") is True)
nlog = sum(len(open(os.path.join(out, w_, "variants.log")).read().splitlines())
           for w_ in os.listdir(out) if os.path.exists(os.path.join(out, w_, "variants.log")))
check("several_variants_booted", nlog >= 3, nlog)

# fixed variant
out2 = os.path.join(tmp, "out2")
r = run(out2, "--variant", "rules:4+mouse:2", duration="8")
check("fixed_run_ok", r.returncode == 0, r.stderr[-1500:])
for d in crash_dirs(out2)[:1]:
    rj = json.load(open(os.path.join(d, "repro.json")))
    check("fixed_variant_recorded", rj.get("variant") == "rules:4+mouse:2", rj.get("variant"))
    check("fixed_run_sh", "--variant 'rules:4+mouse:2'" in open(os.path.join(d, "run.sh")).read()
          or "--variant rules:4+mouse:2" in open(os.path.join(d, "run.sh")).read())

# no variant: nothing recorded
out3 = os.path.join(tmp, "out3")
r = run(out3, duration="6")
for d in crash_dirs(out3)[:1]:
    rj = json.load(open(os.path.join(d, "repro.json")))
    check("default_no_variant", rj.get("variant") is None and
          "--variant" not in open(os.path.join(d, "run.sh")).read() and
          not os.path.exists(os.path.join(d, "variant.txt")))

# errors
r = run(os.path.join(tmp, "e1"), "--config-variants", "--variant", "mouse:1", duration="2")
check("exclusive_flags", r.returncode == 2, r.returncode)
r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "fuzz.py"), "run", "--target", "none",
                    "--build", "mock", "--mock", "--duration", "2", "--out",
                    os.path.join(tmp, "e2"), "--config-variants"], capture_output=True, text=True)
check("no_hook_is_error", r.returncode == 2 and "instance_variant" in r.stderr, r.stderr[-300:])


def spec_error(**kw):
    try:
        TargetSpec(**kw)
    except SystemExit as e:
        return str(e)
    return None


# --variant on a target without variants: rejected when the spec is built
# (command line, repro.json), not a TypeError from its Instance
for t in ("labwc", "none"):
    e = spec_error(target=t, variant="mouse:1")
    check("variant_no_hook_%s" % t, e is not None and "no instance variants" in e, e)
e = spec_error(target="sway", compositor="true", variant="mouse:1")
check("variant_with_compositor", e is not None and "--compositor" in e, e)
check("variant_sway_ok", spec_error(target="sway", variant="mouse:1") is None)
r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "fuzz.py"), "run", "--target", "labwc",
                    "--build", "mock", "--mock", "--duration", "2", "--out",
                    os.path.join(tmp, "e3"), "--variant", "mouse:1"], capture_output=True, text=True)
check("variant_no_hook_cli", r.returncode != 0 and "no instance variants" in r.stderr and
      "Traceback" not in r.stderr, (r.returncode, r.stderr[-300:]))

# sway: the spec hands the variant to its Instance
sway_mod = TargetSpec(target="sway").module()
real_inst = sway_mod.Instance
seen_kw = {}
sway_mod.Instance = lambda **kw: seen_kw.update(kw)
try:
    TargetSpec(target="sway", build="asan", variant="mouse:1").instance()
finally:
    sway_mod.Instance = real_inst
check("variant_reaches_sway_instance", seen_kw.get("variant") == "mouse:1", seen_kw)

# --nogesture-workers: the `nogestures` profile
check("without_gestures_adds", V.without_gestures(None) == "nogestures:0")
check("without_gestures_drops_gestures",
      V.without_gestures("mouse:1+gestures:7") == "nogestures:0+mouse:1",
      V.without_gestures("mouse:1+gestures:7"))
try:
    V.parse("gestures:1+nogestures:0")
    _excl = False
except ValueError:
    _excl = True
check("gestures_exclusive", _excl)
check("pick_never_nogestures", not any("nogestures" in V.pick(random.Random(i), ubsan_halt=False)
                                       for i in range(300)))
from targets.sway import instance as SI  # noqa: E402
check("render_marker", "# no gesture bindings" in V.render("nogestures:0"))
ng = fuzz.Worker(1, "mock", os.path.join(tmp, "ng"), fuzz._SoloShared(), [], False, 200,
                 12, True, 1e18, rng_seed=5, config_variants=True, nogesture=True)
check("nogesture_worker_variant", ng.variant == "nogestures:0", ng.variant)
ng.pick_variant()
check("nogesture_worker_pick", "nogestures:0" in ng.variant and "gestures:" not in
      ng.variant.replace("nogestures:", ""), ng.variant)
out4 = os.path.join(tmp, "out4")
r = run(out4, "--nogesture-workers", "1", duration="6")
check("nogesture_run_ok", r.returncode == 0, r.stderr[-800:])
check("nogesture_stats", json.load(open(os.path.join(out4, "stats.json"))).get(
    "nogesture_workers") == 1)

shutil.rmtree(tmp, ignore_errors=True)
print("\nFAILS:", FAIL)
sys.exit(1 if FAIL else 0)

#!/usr/bin/env python3
"""Config variants against a real sway build:

  test_variants_live.py (--build B | --root PREFIX) [--seeds-per-profile K]
                        [--combos N] [--json OUT]

For every profile with seeds 0..K-1, and N random combinations
(variants.pick, gestures included):
  1. `sway -C` on the instance's full config: exit 0, no error output;
  2. a real start with -d: IPC answers, sway stays alive for 1 s, and the
     log has no error, warning or overwritten-binding line that the
     same build without a variant does not have.
Exit 1 if any variant fails.
"""
import argparse
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, REPO)

from harness.instance import COV_LIB_DIR, StartError  # noqa: E402
from targets.sway import variants as V  # noqa: E402
from targets.sway.instance import SwayInstance  # noqa: E402

# sway reports config problems at SWAY_ERROR ("[ERROR]", "Error on line"),
# overwritten bindings at SWAY_INFO; -d also echoes every config line
# ("Read line N: ..."), which is skipped.
BAD = re.compile(r"\[ERROR\]|Error on line|[Oo]verwriting|swaynag|runtime error|Sanitizer")


def bad_lines(text):
    return [ln for ln in text.splitlines() if BAD.search(ln) and "] Read line " not in ln]


def norm(line):
    line = re.sub(r"^\d\d:\d\d:\d\d\.\d+ ", "", line)
    return re.sub(r"0x[0-9a-f]+|\d+", "N", line).strip()


def instance(a, variant, wid):
    kw = {"root": a.root} if a.root else {"build": a.build}
    return SwayInstance(worker_id=wid, coverage=False, ubsan_halt=False, keep_dir=True,
                        debug_log=True, variant=variant, **kw)


def check_C(a, variant):
    inst = instance(a, variant, 70)
    d = tempfile.mkdtemp(prefix="wlfz-varC-")
    try:
        inst.dir = d
        env = dict(os.environ, HOME=d, XDG_RUNTIME_DIR=d,
                   LD_LIBRARY_PATH=":".join(inst.lib_path() + [COV_LIB_DIR]),
                   ASAN_OPTIONS="detect_leaks=0:detect_odr_violation=0",
                   UBSAN_OPTIONS="halt_on_error=0")
        for k in ("WAYLAND_DISPLAY", "SWAYSOCK", "I3SOCK", "DISPLAY"):
            env.pop(k, None)
        inst.setup(env)
        r = subprocess.run([os.path.join(inst.root, "bin/sway"), "-C", "-c",
                            os.path.join(d, "config")], env=env, capture_output=True,
                           text=True, timeout=60)
        return r.returncode, bad_lines(r.stdout + r.stderr)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def start(a, variant):
    inst = instance(a, variant, 71)
    try:
        inst.start(timeout=30)
    except StartError as e:
        return False, ["start failed: " + str(e)[-2000:]], ""
    try:
        time.sleep(1.0)
        ok = inst.settle(timeout=3.0) == "ok"
        log = inst._read_log_tail(8 << 20)
        cfg = open(os.path.join(inst.dir, "config")).read()
    finally:
        inst.stop()
        shutil.rmtree(inst.dir, ignore_errors=True)
    return ok, bad_lines(log), cfg


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build", default="asan-input")
    ap.add_argument("--root", default=None)
    ap.add_argument("--seeds-per-profile", type=int, default=3)
    ap.add_argument("--combos", type=int, default=20)
    ap.add_argument("--rng-seed", type=int, default=1)
    ap.add_argument("--json", default=None)
    a = ap.parse_args()
    os.environ["WLFZ_SWAY_BINDGESTURE"] = os.environ.get("WLFZ_SWAY_BINDGESTURE", "1")

    ok0, base_bad, _ = start(a, None)
    if not ok0:
        print("baseline start failed:", base_bad)
        return 2
    base = {norm(ln) for ln in base_bad}
    print("baseline: %d error-ish log lines (ignored when also in a variant's log)"
          % len(base))

    todo = ["%s:%d" % (n, s) for n in V.PROFILES for s in range(a.seeds_per_profile)]
    r = random.Random(a.rng_seed)
    todo += [V.pick(r, ubsan_halt=False) for _ in range(a.combos)]
    results, nfail = [], 0
    for v in todo:
        rc, cbad = check_C(a, v)
        ok, sbad, cfg = start(a, v)
        new = sorted({ln for ln in sbad if norm(ln) not in base})
        good = rc == 0 and not cbad and ok and not new
        nfail += not good
        results.append({"variant": v, "sway_C_rc": rc, "sway_C_errors": cbad,
                        "started": ok, "new_log_errors": new,
                        "config_lines": sum(1 for ln in cfg.splitlines()
                                            if ln and not ln.startswith("#"))})
        print("%-4s %-50s -C rc=%d err=%d start=%s new_log_errors=%d" % (
            "ok" if good else "FAIL", v, rc, len(cbad), ok, len(new)), flush=True)
        for ln in (cbad + new)[:6]:
            print("        " + ln[:200])
    if a.json:
        with open(a.json, "w") as f:
            json.dump({"baseline_errors": sorted(base), "results": results}, f, indent=1)
    print("\n%d variants, %d failed" % (len(todo), nfail))
    return 1 if nfail else 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Per-worker transaction timeout (--txn-timeout, --fast-txn-workers,
--fast-txn-ms) and wait-budget cap (--max-wait-ms), against the MockBackend."""
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile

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


from harness.targetspec import TargetSpec  # noqa: E402
from targets.sway.instance import SwayInstance  # noqa: E402
from model import Model  # noqa: E402
from mutate import Mutator  # noqa: E402
from wlfz import Program  # noqa: E402

# 1. TargetSpec round-trip + cli_args + SwayInstance.argv()
s_def = TargetSpec(target="sway", build="asan-input")
check("spec_default_omits_txn", "txn_timeout" not in json.loads(s_def.to_json())
      and "--txn-timeout" not in s_def.cli_args(), s_def.to_json())

s_fast = s_def.with_txn_timeout(40)
j = json.loads(s_fast.to_json())
check("spec_json_roundtrip", j.get("txn_timeout") == 40
      and TargetSpec.from_json(s_fast.to_json()).txn_timeout == 40, j)
check("spec_cli_args", "--txn-timeout" in s_fast.cli_args() and "40" in s_fast.cli_args(),
      s_fast.cli_args())

inst = SwayInstance(build="asan-input", root="/tmp/fake", txn_timeout=40)
inst.dir = "/tmp/d"
argv = inst.argv()
check("sway_argv_txn_timeout", argv[-2:] == ["-D", "txn-timeout=40"], argv)

inst_def = SwayInstance(build="asan-input", root="/tmp/fake")
inst_def.dir = "/tmp/d"
check("sway_argv_default_no_txn", "-D" not in inst_def.argv(), inst_def.argv())

# invalid target rejected
bad_target = False
try:
    TargetSpec(target="none", txn_timeout=40)
except SystemExit:
    bad_target = True
check("spec_rejects_unsupported_target", bad_target)

# 2. Mutator max_wait_ms cap
model = Model.load(os.path.join(HERE, "testdata_protocols.json"))
m = Mutator(model, rng=random.Random(1), max_wait_ms=120)
p = Program.parse("# wlfz v1\nconnect c0\nwait 100\nwait 100\nwait 100\nroundtrip c0\n")
m._enforce_limits(p)
tot = sum(int(l.fields[0]) for l in p.lines if l.kind == "wait")
check("mutator_clamps_wait_budget", tot == 120, tot)

# 3. Mock campaign with --fast-txn-workers records txn_timeout in repro.json and run.sh
tmp = tempfile.mkdtemp(prefix="wlfz-txn-")
try:
    seeds = os.path.join(tmp, "seeds")
    os.makedirs(seeds)
    p1 = ["# wlfz v1", "connect c0", "bind c0 comp wl_compositor 6", "bind c0 wm xdg_wm_base 5",
          "req comp.create_surface new:surf", "req wm.get_xdg_surface new:xs o:surf",
          "req xs.get_toplevel new:tl", 'req tl.set_title s:"WLFZ_PLANTED_P1"', "req surf.commit"]
    open(os.path.join(seeds, "p1.wlfz"), "w").write("\n".join(p1) + "\n")

    out = os.path.join(tmp, "out")
    cmd = [sys.executable, "-I", os.path.join(HERE, "fuzz.py"), "run", "--target", "sway",
           "--build", "mock", "--mock", "--workers", "2", "--fast-txn-workers", "2",
           "--fast-txn-ms", "40", "--txn-weight", "1", "--duration", "8",
           "--seeds", seeds, "--out", out, "--restart-n", "20", "--rng-seed", "7"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    check("mock_fast_txn_run_ok", r.returncode == 0, r.stderr[-1000:])
    cd = os.path.join(out, "crashes")
    dirs = [os.path.join(cd, d) for d in sorted(os.listdir(cd))] if os.path.isdir(cd) else []
    check("mock_fast_txn_crash_found", bool(dirs))
    for d in dirs:
        rj = json.load(open(os.path.join(d, "repro.json")))
        sh = open(os.path.join(d, "run.sh")).read()
        check("repro_records_txn_timeout",
              rj.get("txn_timeout") == 40 and rj["target_spec"].get("txn_timeout") == 40, rj)
        check("run_sh_has_txn_timeout", "--txn-timeout 40" in sh, sh)

    # mutually exclusive --fast-txn-workers and --txn-timeout
    r_bad = subprocess.run(cmd[:-2] + ["--txn-timeout", "50", "--out", os.path.join(tmp, "out2")],
                           capture_output=True, text=True)
    check("rejects_both_fast_and_global_txn", r_bad.returncode == 2, r_bad.returncode)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\nFAILS:", FAIL)
sys.exit(1 if FAIL else 0)

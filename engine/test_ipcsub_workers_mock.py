#!/usr/bin/env python3
"""Unit and mock E2E tests for --ipcsub-workers (default ~quarter, explicit N,
env opt-out, build-mix proportional split, worker env isolation, and stats)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, REPO)

import buildmix
import fuzz
from harness.targetspec import TargetSpec
from targets.sway import instance as sway_instance

fails = 0


def check(name, cond, detail=""):
    global fails
    if cond:
        print("ok  ", name)
    else:
        print("FAIL", name, detail)
        fails += 1


# 1. Default ~quarter sizing
check("default_counts",
      [fuzz.default_ipcsub_workers(w) for w in (1, 2, 3, 4, 5, 6, 8, 12, 16)]
      == [1, 1, 1, 1, 2, 2, 2, 3, 4],
      [fuzz.default_ipcsub_workers(w) for w in (1, 2, 3, 4, 5, 6, 8, 12, 16)])

# 2. Worker selection: prefers coverage workers, spreads evenly, leaves w0 clean when n < workers
check("select_0", fuzz.select_ipcsub_wids(4, 0) == set())
check("select_1_of_4", fuzz.select_ipcsub_wids(4, 1) == {3}, fuzz.select_ipcsub_wids(4, 1))
check("select_2_of_6", fuzz.select_ipcsub_wids(6, 2) == {2, 5}, fuzz.select_ipcsub_wids(6, 2))
check("select_4_of_16", fuzz.select_ipcsub_wids(16, 4) == {3, 7, 11, 15},
      fuzz.select_ipcsub_wids(16, 4))
check("select_all_of_3", fuzz.select_ipcsub_wids(3, 3) == {0, 1, 2})
check("select_prefers_cov",
      fuzz.select_ipcsub_wids(4, 1, cov_wids=[0, 1, 2]) == {2},
      fuzz.select_ipcsub_wids(4, 1, cov_wids=[0, 1, 2]))
check("select_spills_to_noncov",
      fuzz.select_ipcsub_wids(4, 3, cov_wids=[0, 1]) == {0, 1, 3},
      fuzz.select_ipcsub_wids(4, 3, cov_wids=[0, 1]))

# 3. buildmix.plan_workers distributes --ipcsub-workers proportionally across slots
s_giga = buildmix.BuildSlot(
    "giga", "asan-input", TargetSpec(target="sway", build="asan-input"), weight=2.0)
s_master = buildmix.BuildSlot(
    "master", "asan-input", TargetSpec(target="sway", build="asan-input"), weight=1.0)
plans, _ = buildmix.plan_workers(
    [s_giga, s_master], workers=16, ipcsub_workers=4, mock=True)
g_ipc = [p["wid"] for p in plans if p["build_name"] == "giga" and p["ipcsub"]]
m_ipc = [p["wid"] for p in plans if p["build_name"] == "master" and p["ipcsub"]]
check("buildmix_ipcsub_total_4", len(g_ipc) + len(m_ipc) == 4, (g_ipc, m_ipc))
check("buildmix_ipcsub_split_3_1", len(g_ipc) == 3 and len(m_ipc) == 1, (g_ipc, m_ipc))
check("buildmix_ipcsub_not_w0", 0 not in g_ipc, g_ipc)

plans0, _ = buildmix.plan_workers([s_giga, s_master], workers=4, ipcsub_workers=0, mock=True)
check("buildmix_ipcsub_zero", all(p["ipcsub"] is False for p in plans0))

# 4. Worker._apply_spec sets WLFZ_SWAY_IPCSUB according to self.ipcsub
tmp = tempfile.mkdtemp(prefix="wlfz-ipcsub-test-")
old_env = os.environ.get("WLFZ_SWAY_IPCSUB")
old_spec = os.environ.get("WLFZ_SPEC")
try:
    fuzz.set_spec(TargetSpec(target="sway", build="mock"))
    sh = fuzz._SoloShared()
    w_off = fuzz.Worker(0, "mock", os.path.join(tmp, "off"), sh, [], True, 200, 12,
                        True, 1e18, ipcsub=False)
    w_off._apply_spec()
    check("worker_ipcsub_false_sets_env_0",
          os.environ.get("WLFZ_SWAY_IPCSUB") == "0" and not sway_instance.ipcsub_enabled())

    w_on = fuzz.Worker(1, "mock", os.path.join(tmp, "on"), sh, [], True, 200, 12,
                       True, 1e18, ipcsub=True)
    w_on._apply_spec()
    check("worker_ipcsub_true_sets_env_1",
          os.environ.get("WLFZ_SWAY_IPCSUB") == "1" and sway_instance.ipcsub_enabled())

    # 5. E2E mock runs: default ~quarter, explicit 0, explicit 2, env WLFZ_SWAY_IPCSUB=0,
    #    and rejection on target without IPCSUB_ENV (target=none)
    seeds = os.path.join(tmp, "seeds")
    os.makedirs(seeds)
    open(os.path.join(seeds, "s0.wlfz"), "w").write("# wlfz v1\nconnect c0\nroundtrip c0\n")

    def run_mock(out_name, extra_args, env_override=None, target="sway", workers=4):
        out = os.path.join(tmp, out_name)
        env = dict(os.environ)
        env.pop("WLFZ_SWAY_IPCSUB", None)
        if env_override:
            env.update(env_override)
        cmd = [sys.executable, "-I", os.path.join(HERE, "fuzz.py"), "run",
               "--target", target, "--build", "mock", "--mock",
               "--workers", str(workers), "--duration", "4",
               "--seeds", seeds, "--out", out, "--restart-n", "50",
               "--rng-seed", "11"] + extra_args
        r = subprocess.run(cmd, capture_output=True, text=True, env=env)
        st = None
        sp = os.path.join(out, "stats.json")
        if os.path.exists(sp):
            st = json.load(open(sp))
        return r, st

    r_def, st_def = run_mock("def4", [], workers=4)
    check("e2e_default_rc0", r_def.returncode == 0, r_def.stderr[-400:])
    check("e2e_default_quarter_4w",
          st_def and st_def.get("ipcsub_workers") == 1
          and "ipcsub_workers=1/4" in r_def.stderr, (st_def, r_def.stderr[-300:]))
    check("e2e_has_lane_stats",
          st_def and "ipcsub_stats" in st_def
          and "ipcsub" in st_def["ipcsub_stats"]
          and "no_ipcsub" in st_def["ipcsub_stats"], st_def)

    r_env0, st_env0 = run_mock("env0", [], env_override={"WLFZ_SWAY_IPCSUB": "0"}, workers=4)
    check("e2e_env_zero_respected",
          r_env0.returncode == 0 and st_env0 and st_env0.get("ipcsub_workers") == 0,
          (r_env0.returncode, st_env0))

    r_exp2, st_exp2 = run_mock("exp2", ["--ipcsub-workers", "2"],
                               env_override={"WLFZ_SWAY_IPCSUB": "0"}, workers=4)
    check("e2e_explicit_overrides_env",
          r_exp2.returncode == 0 and st_exp2 and st_exp2.get("ipcsub_workers") == 2,
          (r_exp2.returncode, st_exp2))

    r_bad_hi, _ = run_mock("bad_hi", ["--ipcsub-workers", "5"], workers=4)
    check("e2e_reject_too_high", r_bad_hi.returncode == 2, r_bad_hi.stderr)

    r_bad_tgt, _ = run_mock("bad_tgt", ["--ipcsub-workers", "1"], target="none", workers=2)
    check("e2e_reject_unsupported_target", r_bad_tgt.returncode == 2, r_bad_tgt.stderr)

    r_none_ok, st_none = run_mock("none_default", [], target="none", workers=2)
    check("e2e_none_default_ok",
          r_none_ok.returncode == 0 and st_none and st_none.get("ipcsub_workers") is None,
          (r_none_ok.returncode, st_none))

finally:
    if old_env is None:
        os.environ.pop("WLFZ_SWAY_IPCSUB", None)
    else:
        os.environ["WLFZ_SWAY_IPCSUB"] = old_env
    if old_spec is None:
        os.environ.pop("WLFZ_SPEC", None)
    else:
        os.environ["WLFZ_SPEC"] = old_spec
    shutil.rmtree(tmp, ignore_errors=True)

print("\nFAILS:", fails)
sys.exit(1 if fails else 0)

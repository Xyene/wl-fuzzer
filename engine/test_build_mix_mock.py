#!/usr/bin/env python3
"""Offline unit + E2E mock tests for --build-mix, --build-shares, per-build
coverage maps, finding tagging, cross-build replay, and multi-build cmin."""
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
from wlfz import Program

fails = 0


def check(name, cond, detail=""):
    global fails
    if cond:
        print("ok  ", name)
    else:
        print("FAIL", name, detail)
        fails += 1


# ---------------------------------------------------------------------------
# 1. Parsing, Hamilton allocation, and proportional worker planning
# ---------------------------------------------------------------------------

base = TargetSpec(target="none", build="mock")
slots = buildmix.parse_build_mix(["giga=mock-giga,master=mock-master"], base, mock=True)
check("parse_two_slots", [s.name for s in slots] == ["giga", "master"]
      and [s.build for s in slots] == ["mock-giga", "mock-master"], slots)
check("default_equal_weights", [s.weight for s in slots] == [1.0, 1.0])

slots_w = buildmix.parse_build_mix(
    ["giga=mock-giga@2", "master=mock-master@1"], base, mock=True)
check("inline_weights", [s.weight for s in slots_w] == [2.0, 1.0])

slots_sh = buildmix.parse_build_mix(
    ["giga=mock-giga,master=mock-master"], base, shares_spec="giga=10,master=6", mock=True)
check("named_shares_override", [s.weight for s in slots_sh] == [10.0, 6.0])

slots_pos = buildmix.parse_build_mix(
    ["giga=mock-giga,master=mock-master"], base, shares_spec="2:1", mock=True)
check("positional_shares", [s.weight for s in slots_pos] == [2.0, 1.0])

# Allocation math
check("alloc_50_50_16", buildmix.allocate_counts(16, [1, 1], min_one=True) == [8, 8])
check("alloc_2_1_16", buildmix.allocate_counts(16, [2, 1], min_one=True) == [11, 5])
check("alloc_10_6_16", buildmix.allocate_counts(16, [10, 6], min_one=True) == [10, 6])
check("alloc_2_1_4", buildmix.allocate_counts(4, [2, 1], min_one=True) == [3, 1])
check("alloc_min_one", buildmix.allocate_counts(4, [10, 1], min_one=True) == [3, 1])
check("alloc_caps", buildmix.allocate_counts(4, [3, 1], caps=[2, 2]) == [2, 2])

# Plan workers with synthetic X11 (same-install on giga, separate-binary on master),
# NDEBUG, variants, nogesture, fast-txn, state-feedback, lsan
s_giga = buildmix.BuildSlot(
    "giga", "asan-input", TargetSpec(target="none", build="asan-input"), weight=2.0,
    x11_spec=TargetSpec(target="none", build="asan-input-xwl"), x11_same_install=True,
    ndebug_spec=TargetSpec(target="none", build="asan-input-ndebug"))
s_master = buildmix.BuildSlot(
    "master", "asan-input", TargetSpec(target="none", build="asan-input"), weight=1.0,
    x11_spec=TargetSpec(target="none", build="asan-input-xwl"), x11_same_install=False,
    ndebug_spec=TargetSpec(target="none", build="asan-input-ndebug"))

plans, maps = buildmix.plan_workers(
    [s_giga, s_master], workers=16, x11_workers=4, ndebug_workers=3,
    config_variants=True, config_variant_workers=4, nogesture_workers=6,
    fast_txn_workers=8, fast_txn_ms=40, state_feedback="keep",
    state_feedback_workers=5, lsan_worker=True, mock=True,
    fingerprint_fn=lambda sp, mock=False: "fp:" + str(sp.build))

g_plans = [p for p in plans if p["build_name"] == "giga"]
m_plans = [p for p in plans if p["build_name"] == "master"]
check("plan_worker_split_2_1", len(g_plans) == 11 and len(m_plans) == 5, (len(g_plans), len(m_plans)))
check("plan_x11_split", sum(p["is_x11"] for p in g_plans) == 3 and sum(p["is_x11"] for p in m_plans) == 1)
check("plan_ndebug_split", sum(p["is_ndebug"] for p in plans) == 3
      and all(p["coverage"] and p["map_name"] == p["build_name"] + "-ndebug"
              and p["map_id"] is not None for p in plans if p["is_ndebug"]),
      [(p["wid"], p["build_name"], p["coverage"], p["map_name"], p["map_id"])
       for p in plans if p["is_ndebug"]])
check("plan_variant_split", sum(p["is_variant"] for p in g_plans) == 3
      and sum(p["is_variant"] for p in m_plans) == 1)
check("plan_first_worker_never_ndebug", not g_plans[0]["is_ndebug"] and not m_plans[0]["is_ndebug"])
check("plan_nogesture_count", sum(p["nogesture"] for p in plans) == 6
      and not g_plans[0]["nogesture"] and not m_plans[0]["nogesture"])
check("plan_fast_txn_count", sum(p["txn_timeout"] == 40 for p in plans) == 8)
check("plan_state_fb_count", sum(p["state_feedback"] for p in plans) == 5
      and all(not p["state_feedback"] for p in plans if p["is_ndebug"]))
check("plan_lsan_one", sum(p["lsan"] for p in plans) == 1)
# giga + giga-xwl share one map (same install); master-xwl, giga-ndebug, and
# master-ndebug each get their own map!
check("plan_separate_xwl_and_ndebug_maps",
      [m["name"] for m in maps] == ["giga", "giga-ndebug", "master-xwl", "master", "master-ndebug"],
      [m["name"] for m in maps])
check("plan_map_roles",
      {m["name"]: m["role"] for m in maps} == {
          "giga": "normal", "giga-ndebug": "ndebug",
          "master-xwl": "x11", "master": "normal", "master-ndebug": "ndebug",
      }, maps)
check("plan_ndebug_primers_own_map",
      all(m["primers"] == [(w, False) for w in m["wids"]] for m in maps if m["is_ndebug"]), maps)
check("plan_giga_xwl_shares_giga_map",
      all(p["map_name"] == "giga" for p in g_plans if not p["is_ndebug"]))
check("plan_master_xwl_has_own_map",
      all(p["map_name"] == "master-xwl" for p in m_plans if p["is_x11"])
      and all(p["map_name"] == "master" for p in m_plans if not p["is_x11"] and not p["is_ndebug"]))
check("plan_no_cov_disables_ndebug_cov",
      all(not p["coverage"] and p["map_id"] is None and p["map_name"] is None
          for p in buildmix.plan_workers(
              [s_giga, s_master], workers=8, ndebug_workers=2, no_cov=True, mock=True)[0]))

# expand_targets helper
exp_all = buildmix.expand_targets([s_giga, s_master], include_ndebug=True, include_x11=True,
                                  fingerprint_fn=lambda sp, mock=False: "fp:" + str(sp.build))
check("expand_targets_names",
      [t["name"] for t in exp_all] == ["giga", "giga-ndebug", "master", "master-xwl", "master-ndebug"],
      [t["name"] for t in exp_all])

# Rolling-hour corpus-addition rate cap unit tests
sh_cap = fuzz.Shared(3, n_maps=2, map_names=["giga", "giga-ndebug"],
                     n_normal_cov=2, n_ndebug_cov=1,
                     ndebug_max_rate_ratio=1.5, ndebug_cap_floor=4)
t0 = 1_700_000_000.0
# With 0 normal additions, ndebug gets its floor (4) then caps
floor_ok = [sh_cap.try_claim_ndebug_corpus_slot(now=t0) for _ in range(6)]
check("ndebug_cap_floor", floor_ok == [True, True, True, True, False, False], floor_ok)
# Adding 10 normal programs raises ndebug budget to ceil(1.5 * 10 * 1/2) = 8 -> 4 more slots
for _ in range(10):
    sh_cap.record_corpus_add(is_ndebug=False, now=t0)
more_ok = [sh_cap.try_claim_ndebug_corpus_slot(now=t0) for _ in range(6)]
check("ndebug_cap_scales_proportionally", more_ok == [True, True, True, True, False, False], more_ok)
# 61 minutes later the rolling window expires and floor resets
after_hr = [sh_cap.try_claim_ndebug_corpus_slot(now=t0 + 3660.0) for _ in range(5)]
check("ndebug_cap_window_expires", after_hr == [True, True, True, True, False], after_hr)
# ratio=0 disables the cap
sh_uncap = fuzz.Shared(3, n_maps=2, map_names=["giga", "giga-ndebug"],
                       n_normal_cov=2, n_ndebug_cov=1,
                       ndebug_max_rate_ratio=0.0, ndebug_cap_floor=4)
check("ndebug_cap_disabled_at_zero",
      all(sh_uncap.try_claim_ndebug_corpus_slot(now=t0) for _ in range(20)))

# Invalid CLI specs rejected
for bad in ("noequals", "=foo", "bad/name=mock", "a=mock,a=mock"):
    try:
        buildmix.parse_build_mix([bad], base, mock=True)
        check("reject_" + bad, False, "should have raised")
    except ValueError:
        check("reject_" + bad, True)

# ---------------------------------------------------------------------------
# 2. Direct Worker tests: separate edge maps & cross-build replay
#    (only:master, only:giga, both; crash, hang, state, ubsan)
# ---------------------------------------------------------------------------

tmp = tempfile.mkdtemp(prefix="wlfz-test-buildmix-")
try:
    out_w = os.path.join(tmp, "worker_unit")
    os.makedirs(out_w, exist_ok=True)
    sh = fuzz.Shared(2, n_maps=2, map_names=["giga", "master"])
    slot_g = buildmix.BuildSlot("giga", "mock-giga", TargetSpec(target="none", build="mock-giga"))
    slot_m = buildmix.BuildSlot("master", "mock-master", TargetSpec(target="none", build="mock-master"))
    cross = [slot_g.to_cross_dict(), slot_m.to_cross_dict()]

    # Verify separate edge maps: committing coverage on map 0 does not retire map 1
    fuzz.set_spec(slot_g.spec)
    wg = fuzz.Worker(0, "mock-giga", out_w, sh, [], True, 200, 12, True, 1e18,
                     ubsan_nonfatal=True, state_checks="default",
                     build_name="giga", worker_spec=slot_g.spec, map_id=0, cross_builds=cross)
    wg._apply_spec()
    wg.boot()
    wm = fuzz.Worker(1, "mock-master", out_w, sh, [], True, 200, 12, True, 1e18,
                     ubsan_nonfatal=True, state_checks="default",
                     build_name="master", worker_spec=slot_m.spec, map_id=1, cross_builds=cross)
    wm._apply_spec()
    wm.boot()

    p_plain = Program.parse("# wlfz v1\nconnect c0\nroundtrip c0\n")
    wg.one_case(p_plain)
    check("separate_maps_giga_grew", sh.edges_seen(0) > 0 and sh.edges_seen(1) == 0,
          (sh.edges_seen(0), sh.edges_seen(1)))
    wm.one_case(p_plain)
    check("separate_maps_master_grew_independently", sh.edges_seen(1) > 0,
          (sh.edges_seen(0), sh.edges_seen(1)))
    check("separate_maps_different_positions",
          bytes(sh.virgins[0]) != bytes(sh.virgins[1]))

    # Crash only on master -> cross_build records master=reproduced, giga=ok -> only:master
    p_master_only = Program.parse(
        "# wlfz v1\nconnect c0\n"
        "req t.set_title s:WLFZ_PLANTED_P1_WLFZ_MOCK_BUILD_mock-master\nroundtrip c0\n")
    wm.one_case(p_master_only)
    cdirs = sorted(os.listdir(os.path.join(out_w, "crashes")))
    check("master_only_crash_recorded", len(cdirs) == 1, cdirs)
    rj_m = json.load(open(os.path.join(out_w, "crashes", cdirs[0], "repro.json")))
    rep_m = open(os.path.join(out_w, "crashes", cdirs[0], "report.txt")).read()
    check("master_only_build_tag",
          rj_m.get("build_name") == "master" and rj_m.get("build_label") == "master:mock-master", rj_m)
    check("master_only_cross_status", rj_m.get("cross_build_status") == "only:master", rj_m)
    check("master_only_cross_both_entries",
          rj_m["cross_build"]["master"]["reproduced"] is True
          and rj_m["cross_build"]["giga"]["reproduced"] is False, rj_m["cross_build"])
    check("master_only_report_cross_line", "cross_build: only:master" in rep_m, rep_m[:200])

    # Crash only on giga (using P2 scale=7) -> only:giga
    p_giga_only = Program.parse(
        "# wlfz v1\nconnect c0\n"
        "req xs.get_toplevel new:t\nreq s.set_buffer_scale i:7\n"
        "req s.commit s:WLFZ_MOCK_BUILD_mock-giga\nroundtrip c0\n")
    wg.one_case(p_giga_only)
    cdirs2 = sorted(os.listdir(os.path.join(out_w, "crashes")))
    new_g = [d for d in cdirs2 if d not in cdirs]
    check("giga_only_crash_recorded", len(new_g) == 1, new_g)
    rj_g = json.load(open(os.path.join(out_w, "crashes", new_g[0], "repro.json")))
    check("giga_only_cross_status", rj_g.get("cross_build_status") == "only:giga", rj_g)
    check("giga_only_cross_entries",
          rj_g["cross_build"]["giga"]["reproduced"] is True
          and rj_g["cross_build"]["master"]["reproduced"] is False, rj_g["cross_build"])

    # Hang on both builds -> both
    p_hang_both = Program.parse("# wlfz v1\nconnect c0\nreq t.set_title s:WLFZ_MOCK_HANG1\n")
    wg.one_case(p_hang_both)
    hdirs = sorted(os.listdir(os.path.join(out_w, "hangs")))
    check("hang_both_recorded", len(hdirs) == 1, hdirs)
    rj_h = json.load(open(os.path.join(out_w, "hangs", hdirs[0], "repro.json")))
    check("hang_both_cross_status", rj_h.get("cross_build_status") == "both", rj_h)
    check("hang_both_entries",
          rj_h["cross_build"]["giga"]["reproduced"] is True
          and rj_h["cross_build"]["master"]["reproduced"] is True, rj_h["cross_build"])

    # State violation only on master -> only:master
    p_state_m = Program.parse(
        "# wlfz v1\nconnect c0\n"
        "req t.set_title s:WLFZ_MOCK_STATE7 s:WLFZ_MOCK_BUILD_mock-master\nroundtrip c0\n")
    wm.one_case(p_state_m)
    sdirs = sorted(os.listdir(os.path.join(out_w, "state")))
    check("state_master_recorded", len(sdirs) == 1, sdirs)
    rj_s = json.load(open(os.path.join(out_w, "state", sdirs[0], "repro.json")))
    check("state_master_cross_status", rj_s.get("cross_build_status") == "only:master", rj_s)

    # UBSan site only on master -> cross-replayed on giga after one_case
    p_ub_m = Program.parse(
        "# wlfz v1\n# WLFZ_MOCK_BUILD_mock-master\nconnect c0\n"
        "req t.set_title s:WLFZ_MOCK_UBSAN42\nroundtrip c0\n")
    wm.one_case(p_ub_m)
    udirs = sorted(os.listdir(os.path.join(out_w, "ubsan")))
    check("ubsan_master_recorded", len(udirs) == 1, udirs)
    sj_u = json.load(open(os.path.join(out_w, "ubsan", udirs[0], "site.json")))
    check("ubsan_master_tag_and_cross",
          sj_u.get("build_name") == "master"
          and sj_u.get("cross_build_status") == "only:master"
          and sj_u["cross_build"]["master"]["reproduced"] is True
          and sj_u["cross_build"]["giga"]["reproduced"] is False, sj_u)

    # Known crash hit on master bumps known_crash_reboots_b:master
    wm.one_case(p_master_only)
    wm.flush_counters(force_periodic=True)
    wg.flush_counters(force_periodic=True)
    check("known_crash_reboot_counted",
          sh.counters.get("known_crash_reboots_b:master", 0) >= 1, dict(sh.counters))

    # Shutdown during _flush_ubsan_cross leaves self.bk = None without crashing _loop
    p_ub_stop = Program.parse(
        "# wlfz v1\nconnect c0\nreq t.set_title s:WLFZ_MOCK_UBSAN99\nroundtrip c0\n")
    sh.stop.set()
    wm.one_case(p_ub_stop)
    check("stop_during_ubsan_cross_no_crash", wm.bk is None)
    sh.stop.clear()

    wg.bk and wg.bk.stop()
    wm.bk and wm.bk.stop()

    # -----------------------------------------------------------------------
    # 3. End-to-end CLI run + resume (persisted per-build virgin maps + legacy
    #    virgin.bin fallback) + hits_by_build.json + ubsan_hits.json
    # -----------------------------------------------------------------------
    seeds_dir = os.path.join(tmp, "seeds")
    os.makedirs(seeds_dir)
    with open(os.path.join(seeds_dir, "s0.wlfz"), "w") as f:
        f.write("# wlfz v1\nconnect c0\nroundtrip c0\n")
    with open(os.path.join(seeds_dir, "s1_master.wlfz"), "w") as f:
        f.write("# wlfz v1\n# WLFZ_MOCK_BUILD_mock-master\nconnect c0\n"
                "req t.set_title s:WLFZ_PLANTED_P1\nroundtrip c0\n")
    with open(os.path.join(seeds_dir, "s2_ub.wlfz"), "w") as f:
        f.write("# wlfz v1\n# WLFZ_MOCK_BUILD_mock-giga\nconnect c0\n"
                "req t.set_title s:WLFZ_MOCK_UBSAN9\nroundtrip c0\n")

    out_e2e = os.path.join(tmp, "e2e_out")
    r1 = subprocess.run([
        sys.executable, os.path.join(HERE, "fuzz.py"), "run",
        "--mock", "--target", "none", "--workers", "4", "--duration", "4",
        "--build-mix", "giga=mock-giga,master=mock-master",
        "--build-shares", "giga=3,master=1",
        "--seeds", seeds_dir, "--ubsan-nonfatal", "--rng-seed", "42",
        "--out", out_e2e,
    ], capture_output=True, text=True)
    check("e2e_run1_ok", r1.returncode == 0, r1.stderr[-500:])
    st1 = json.load(open(os.path.join(out_e2e, "stats.json")))
    check("e2e_workers_3_1",
          st1["by_build"]["giga"]["workers"] == 3 and st1["by_build"]["master"]["workers"] == 1,
          st1.get("by_build"))
    check("e2e_both_execs",
          st1["by_build"]["giga"]["execs"] > 0 and st1["by_build"]["master"]["execs"] > 0,
          st1.get("by_build"))
    check("e2e_separate_virgins",
          os.path.exists(os.path.join(out_e2e, "virgin-giga.bin"))
          and os.path.exists(os.path.join(out_e2e, "virgin-master.bin")))
    check("e2e_cross_replays_positive", st1.get("cross_replays", 0) >= 1, st1)
    hbb = json.load(open(os.path.join(out_e2e, "hits_by_build.json")))
    check("e2e_hits_by_build_tagged",
          any(b.startswith(("giga:", "master:")) for d in hbb.values() for b in d), hbb)
    uh = json.load(open(os.path.join(out_e2e, "ubsan_hits.json")))
    check("e2e_ubsan_hits_by_build",
          any("hits_by_build" in v and "giga:mock-giga" in v["hits_by_build"] for v in uh.values()), uh)

    # Resume run 2: both virgin maps load automatically (skip_prime=True)
    r2 = subprocess.run([
        sys.executable, os.path.join(HERE, "fuzz.py"), "run",
        "--mock", "--target", "none", "--workers", "2", "--duration", "2",
        "--build-mix", "giga=mock-giga,master=mock-master",
        "--seeds", seeds_dir, "--ubsan-nonfatal", "--rng-seed", "43",
        "--out", out_e2e,
    ], capture_output=True, text=True)
    check("e2e_run2_ok", r2.returncode == 0, r2.stderr[-500:])
    st2 = json.load(open(os.path.join(out_e2e, "stats.json")))
    check("e2e_run2_virgins_loaded",
          st2.get("virgin_loaded") is True
          and st2.get("virgin_loaded_by_build") == {"giga": True, "master": True}, st2)

    # Legacy virgin.bin fallback test
    out_leg = os.path.join(tmp, "legacy_out")
    os.makedirs(out_leg)
    shutil.copyfile(os.path.join(out_e2e, "virgin-giga.bin"), os.path.join(out_leg, "virgin.bin"))
    meta_g = json.load(open(os.path.join(out_e2e, "virgin-giga.json")))
    meta_g.pop("name", None)
    json.dump(meta_g, open(os.path.join(out_leg, "virgin.json"), "w"))
    sh_leg = fuzz.Shared(1, n_maps=1, map_names=["giga"])
    ok_leg = fuzz.load_virgin(out_leg, sh_leg, meta_g["fingerprint"], map_id=0, map_name="giga")
    check("legacy_virgin_fallback_loads", ok_leg and sh_leg.edges_seen(0) == meta_g["edges"],
          (ok_leg, sh_leg.edges_seen(0), meta_g["edges"]))

    # -----------------------------------------------------------------------
    # 4. cmin with --build-mix and --write-virgin
    # -----------------------------------------------------------------------
    cmin_in = os.path.join(tmp, "cmin_in")
    cmin_out = os.path.join(tmp, "cmin_out")
    cmin_vdir = os.path.join(tmp, "cmin_virgin")
    os.makedirs(cmin_in)
    for i in range(4):
        with open(os.path.join(cmin_in, "p%d.wlfz" % i), "w") as f:
            f.write("# wlfz v1\nconnect c0\nreq s.tok_%d\nroundtrip c0\n" % i)
    rc = subprocess.run([
        sys.executable, os.path.join(HERE, "fuzz.py"), "cmin",
        "--mock", "--target", "none", "--workers", "2",
        "--build-mix", "giga=mock-giga,master=mock-master",
        "--in", cmin_in, "--out", cmin_out, "--write-virgin", cmin_vdir,
    ], capture_output=True, text=True)
    check("cmin_buildmix_ok", rc.returncode == 0, rc.stderr[-500:])
    csum = json.loads(rc.stdout.strip().splitlines()[-1])
    check("cmin_buildmix_by_build",
          "giga" in csum.get("by_build", {}) and "master" in csum.get("by_build", {}), csum)
    check("cmin_write_virgin_files",
          os.path.exists(os.path.join(cmin_vdir, "virgin-giga.bin"))
          and os.path.exists(os.path.join(cmin_vdir, "virgin-master.bin")))
    vg_bytes = open(os.path.join(cmin_vdir, "virgin-giga.bin"), "rb").read()
    vm_bytes = open(os.path.join(cmin_vdir, "virgin-master.bin"), "rb").read()
    check("cmin_virgins_distinct", vg_bytes != vm_bytes
          and (fuzz.MAP_SIZE - vg_bytes.count(0xff)) > 0
          and (fuzz.MAP_SIZE - vm_bytes.count(0xff)) > 0)

    # -----------------------------------------------------------------------
    # 5. Coverage-guided --ndebug-workers under --build-mix:
    #    own <slot>-ndebug virgin map, corpus additions + rate cap, cross-build
    #    replay, resume, and cmin with and without --ndebug
    # -----------------------------------------------------------------------
    fake_builds = os.path.join(tmp, "fake_sway_builds")
    for bname in ("mock-giga", "mock-giga-ndebug", "mock-master", "mock-master-ndebug"):
        bdir = os.path.join(fake_builds, "inst-" + bname, "opt", "sway", "bin")
        os.makedirs(bdir, exist_ok=True)
        open(os.path.join(bdir, "sway"), "w").close()
    env_nd = dict(os.environ, WLFZ_SWAY_BUILDS=fake_builds)

    # Direct Worker test: ndebug worker grows map 1 without touching map 0,
    # saves _ndcov.wlfz until capped, and still updates virgin map when capped!
    out_ndw = os.path.join(tmp, "ndebug_worker_unit")
    os.makedirs(out_ndw, exist_ok=True)
    sh_nd = fuzz.Shared(2, n_maps=2, map_names=["giga", "giga-ndebug"],
                        n_normal_cov=1, n_ndebug_cov=1,
                        ndebug_max_rate_ratio=1.5, ndebug_cap_floor=2)
    nd_spec = TargetSpec(target="none", build="mock-giga-ndebug")
    slot_g_nd = buildmix.BuildSlot("giga", "mock-giga", TargetSpec(target="none", build="mock-giga"),
                                   ndebug_spec=nd_spec)
    slot_m_nd = buildmix.BuildSlot("master", "mock-master", TargetSpec(target="none", build="mock-master"),
                                   ndebug_spec=TargetSpec(target="none", build="mock-master-ndebug"))
    cross_nd = [slot_g_nd.to_cross_dict(), slot_m_nd.to_cross_dict()]
    fuzz.set_spec(slot_g_nd.spec)
    wnd = fuzz.Worker(1, "mock-giga-ndebug", out_ndw, sh_nd, [], True, 200, 12, True, 1e18,
                      ubsan_nonfatal=True, state_checks="default",
                      ndebug_spec=nd_spec, build_name="giga", worker_spec=nd_spec,
                      map_id=1, cross_builds=cross_nd, ndebug_cov=True)
    wnd._apply_spec()
    wnd.boot()
    check("ndebug_worker_cov_enabled", wnd.coverage is True and wnd.build == "mock-giga-ndebug")
    for k in range(5):
        wnd.one_case(Program.parse("# wlfz v1\nconnect c0\nreq s.nd_only_%d\nroundtrip c0\n" % k))
    wnd.flush_counters(force_periodic=True)
    cfiles = sorted(os.listdir(os.path.join(out_ndw, "corpus")))
    check("ndebug_worker_map_grew_only_own",
          sh_nd.edges_seen(0) == 0 and sh_nd.edges_seen(1) > 0,
          (sh_nd.edges_seen(0), sh_nd.edges_seen(1)))
    check("ndebug_worker_kept_up_to_cap_and_capped_rest",
          len(cfiles) == 2 and all(f.endswith("_ndcov.wlfz") for f in cfiles)
          and sh_nd.counters.get("ndebug_corpus_kept") == 2
          and sh_nd.counters.get("ndebug_corpus_capped") == 3,
          (cfiles, dict(sh_nd.counters)))
    # Re-running a capped program should NOT be novel anymore (edges were committed!)
    e_before = sh_nd.edges_seen(1)
    cap_before = sh_nd.counters.get("ndebug_corpus_capped", 0)
    wnd.one_case(Program.parse("# wlfz v1\nconnect c0\nreq s.nd_only_4\nroundtrip c0\n"))
    wnd.flush_counters(force_periodic=True)
    check("ndebug_capped_edges_committed",
          sh_nd.edges_seen(1) == e_before
          and sh_nd.counters.get("ndebug_corpus_capped", 0) == cap_before)
    # Crash on giga-ndebug cross-replays on master-ndebug!
    p_nd_crash = Program.parse(
        "# wlfz v1\nconnect c0\n"
        "req t.set_title s:WLFZ_PLANTED_P1_WLFZ_MOCK_BUILD_mock-giga-ndebug\nroundtrip c0\n")
    wnd.one_case(p_nd_crash)
    nd_cdirs = sorted(os.listdir(os.path.join(out_ndw, "crashes")))
    check("ndebug_cross_crash_recorded", len(nd_cdirs) == 1, nd_cdirs)
    rj_nd = json.load(open(os.path.join(out_ndw, "crashes", nd_cdirs[0], "repro.json")))
    check("ndebug_cross_replayed_on_master_ndebug",
          rj_nd.get("build_label") == "giga:mock-giga-ndebug"
          and rj_nd.get("cross_build_status") == "only:giga"
          and rj_nd["cross_build"]["master"]["build"] == "mock-master-ndebug"
          and rj_nd["cross_build"]["master"]["reproduced"] is False, rj_nd)
    wnd.bk and wnd.bk.stop()

    # E2E CLI run + resume with --build-mix and --ndebug-workers
    out_nd = os.path.join(tmp, "e2e_ndebug_out")
    rn1 = subprocess.run([
        sys.executable, os.path.join(HERE, "fuzz.py"), "run",
        "--mock", "--target", "sway", "--workers", "3", "--duration", "5",
        "--build-mix", "giga=mock-giga@2,master=mock-master@1",
        "--ndebug-workers", "1",
        "--seeds", seeds_dir, "--ubsan-nonfatal", "--rng-seed", "51",
        "--out", out_nd,
    ], capture_output=True, text=True, env=env_nd)
    check("e2e_ndebug_run1_ok", rn1.returncode == 0, rn1.stderr[-600:])
    stn1 = json.load(open(os.path.join(out_nd, "stats.json")))
    check("e2e_ndebug_three_virgin_files",
          os.path.exists(os.path.join(out_nd, "virgin-giga.bin"))
          and os.path.exists(os.path.join(out_nd, "virgin-giga-ndebug.bin"))
          and os.path.exists(os.path.join(out_nd, "virgin-master.bin")))
    v_g = open(os.path.join(out_nd, "virgin-giga.bin"), "rb").read()
    v_gnd = open(os.path.join(out_nd, "virgin-giga-ndebug.bin"), "rb").read()
    m_g = json.load(open(os.path.join(out_nd, "virgin-giga.json")))
    m_gnd = json.load(open(os.path.join(out_nd, "virgin-giga-ndebug.json")))
    check("e2e_ndebug_distinct_maps_and_fps",
          v_g != v_gnd and m_g["fingerprint"] != m_gnd["fingerprint"]
          and stn1["edges_by_build"].get("giga-ndebug", 0) > 0,
          (m_g, m_gnd, stn1.get("edges_by_build")))
    check("e2e_ndebug_stats_and_map_details",
          "giga-ndebug" in stn1.get("map_details", {})
          and stn1["map_details"]["giga-ndebug"]["role"] == "ndebug"
          and "ndebug_corpus_rate" in stn1
          and stn1.get("ndebug_corpus_kept", 0) > 0,
          (stn1.get("map_details"), stn1.get("ndebug_corpus_rate"),
           stn1.get("ndebug_corpus_kept"), stn1.get("ndebug_corpus_capped")))
    nd_corpus_files = [f for f in os.listdir(os.path.join(out_nd, "corpus")) if f.endswith("_ndcov.wlfz")]
    check("e2e_ndebug_saved_corpus_programs", len(nd_corpus_files) > 0, nd_corpus_files[:5])

    # Resume run 2: all 3 virgin maps (including giga-ndebug) load automatically!
    rn2 = subprocess.run([
        sys.executable, os.path.join(HERE, "fuzz.py"), "run",
        "--mock", "--target", "sway", "--workers", "3", "--duration", "3",
        "--build-mix", "giga=mock-giga@2,master=mock-master@1",
        "--ndebug-workers", "1",
        "--seeds", seeds_dir, "--ubsan-nonfatal", "--rng-seed", "52",
        "--out", out_nd,
    ], capture_output=True, text=True, env=env_nd)
    check("e2e_ndebug_run2_ok", rn2.returncode == 0, rn2.stderr[-600:])
    stn2 = json.load(open(os.path.join(out_nd, "stats.json")))
    check("e2e_ndebug_resume_loads_all_maps",
          stn2.get("virgin_loaded") is True
          and stn2.get("virgin_loaded_by_build") == {
              "giga": True, "giga-ndebug": True, "master": True
          }
          and stn2["edges_by_build"]["giga-ndebug"] >= stn1["edges_by_build"]["giga-ndebug"],
          (stn2.get("virgin_loaded_by_build"), stn1.get("edges_by_build"), stn2.get("edges_by_build")))

    # cmin with --build-mix --ndebug writes virgin-*-ndebug.bin + by_build entries
    cmin_nd_out = os.path.join(tmp, "cmin_nd_out")
    cmin_nd_vdir = os.path.join(tmp, "cmin_nd_vdir")
    rc_nd = subprocess.run([
        sys.executable, os.path.join(HERE, "fuzz.py"), "cmin",
        "--mock", "--target", "sway", "--workers", "2",
        "--build-mix", "giga=mock-giga,master=mock-master", "--ndebug",
        "--in", cmin_in, "--out", cmin_nd_out, "--write-virgin", cmin_nd_vdir,
    ], capture_output=True, text=True, env=env_nd)
    check("cmin_ndebug_ok", rc_nd.returncode == 0, rc_nd.stderr[-500:])
    csum_nd = json.loads(rc_nd.stdout.strip().splitlines()[-1])
    check("cmin_ndebug_by_build",
          set(csum_nd.get("by_build", {})) == {"giga", "giga-ndebug", "master", "master-ndebug"},
          csum_nd.get("by_build"))
    check("cmin_ndebug_writes_distinct_virgins",
          os.path.exists(os.path.join(cmin_nd_vdir, "virgin-giga-ndebug.bin"))
          and os.path.exists(os.path.join(cmin_nd_vdir, "virgin-master-ndebug.bin"))
          and open(os.path.join(cmin_nd_vdir, "virgin-giga.bin"), "rb").read()
          != open(os.path.join(cmin_nd_vdir, "virgin-giga-ndebug.bin"), "rb").read())

    # cmin without --ndebug runs only the builds it names, whatever maps
    # --write-virgin already has, and leaves the other maps alone
    cmin_plain_out = os.path.join(tmp, "cmin_plain_out")
    nd_map = os.path.join(cmin_nd_vdir, "virgin-giga-ndebug.bin")
    nd_before = open(nd_map, "rb").read()
    rc_plain = subprocess.run([
        sys.executable, os.path.join(HERE, "fuzz.py"), "cmin",
        "--mock", "--target", "sway", "--workers", "2",
        "--build-mix", "giga=mock-giga,master=mock-master",
        "--in", cmin_in, "--out", cmin_plain_out, "--write-virgin", cmin_nd_vdir,
    ], capture_output=True, text=True, env=env_nd)
    check("cmin_without_ndebug_ok", rc_plain.returncode == 0, rc_plain.stderr[-500:])
    csum_plain = json.loads(rc_plain.stdout.strip().splitlines()[-1])
    check("cmin_without_ndebug_runs_named_builds_only",
          set(csum_plain.get("by_build", {})) == {"giga", "master"}
          and csum_plain["ran"] == 2 * csum_plain["in"], csum_plain)
    check("cmin_without_ndebug_leaves_ndebug_map", open(nd_map, "rb").read() == nd_before)

finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\nFAILS:", fails)
sys.exit(1 if fails else 0)

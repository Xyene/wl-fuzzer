#!/usr/bin/env python3
"""Offline unit + E2E mock tests for `fuzz.py merge` and `fuzz.py report`."""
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

import fuzz
import merge
import report
from cov import MAP_SIZE

fails = 0


def check(name, cond, detail=""):
    global fails
    if cond:
        print("ok  ", name)
    else:
        print("FAIL", name, detail)
        fails += 1


def make_virgin(bits_by_idx):
    v = bytearray(b"\xff" * MAP_SIZE)
    for idx, mask in bits_by_idx.items():
        v[idx] &= ~mask
    return bytes(v)


def make_states(bit_indices):
    s = bytearray(merge.STATE_BYTES)
    for h in bit_indices:
        s[h >> 3] |= 1 << (h & 7)
    return bytes(s)


def write_bucket(parent, name, confirmed=True, minimized=True, kind="asan",
                 build="asan-input", build_name=None, cross_status=None, hits=1):
    d = os.path.join(parent, name)
    os.makedirs(os.path.join(d, "programs"), exist_ok=True)
    with open(os.path.join(d, "programs", "000.wlfz"), "w") as f:
        f.write("# wlfz v1\nconnect c0\n")
    rj = {
        "kind": kind, "build": build, "confirmed": confirmed, "minimized": minimized,
        "stack_sig": "fn_" + name, "summary": "sum_" + name, "hits": hits,
        "programs": ["programs/000.wlfz"],
    }
    if build_name:
        rj["build_name"] = build_name
        rj["build_label"] = build_name + ":" + build
    if cross_status:
        rj["cross_build_status"] = cross_status
    json.dump(rj, open(os.path.join(d, "repro.json"), "w"), indent=2)


tmp = tempfile.mkdtemp(prefix="wlfz-test-merge-")
try:
    # Build two synthetic source campaigns: camp_a (matching mock fp) and camp_b (mismatched fp)
    ca = os.path.join(tmp, "camp_a")
    cb = os.path.join(tmp, "camp_b")
    for c in (ca, cb):
        for sub in ("seeds-cmin", "corpus-hist/run1", "out/corpus",
                    "out/crashes", "out/hangs", "out/state", "out/ubsan"):
            os.makedirs(os.path.join(c, sub), exist_ok=True)

    # Corpus: shared duplicate + unique files in both
    with open(os.path.join(ca, "seeds-cmin", "shared.wlfz"), "w") as f:
        f.write("# wlfz v1\nconnect c0\nreq s.shared_tok\nroundtrip c0\n")
    with open(os.path.join(ca, "out/corpus", "a_only.wlfz"), "w") as f:
        f.write("# wlfz v1\nconnect c0\nreq s.alpha_tok\nroundtrip c0\n")
    with open(os.path.join(cb, "seeds-cmin", "dup.wlfz"), "w") as f:
        f.write("# wlfz v1\nconnect c0\nreq s.shared_tok\nroundtrip c0\n")
    with open(os.path.join(cb, "corpus-hist/run1", "b_only.wlfz"), "w") as f:
        f.write("# wlfz v1\nconnect c0\nreq s.beta_tok\nroundtrip c0\n")

    # states.bin: overlapping + disjoint state bits
    with open(os.path.join(ca, "out", "states.bin"), "wb") as f:
        f.write(make_states([1, 2, 100, 5000]))
    with open(os.path.join(cb, "out", "states.bin"), "wb") as f:
        f.write(make_states([2, 100, 9999, 123456]))

    # virgin.bin: camp_a matches mock fp; camp_b has a different binary's fp!
    mock_fp = "mock:%d" % MAP_SIZE
    with open(os.path.join(ca, "out", "virgin.bin"), "wb") as f:
        f.write(make_virgin({10: 0b00000011, 20: 0b00000001}))
    json.dump({"fingerprint": mock_fp, "map_size": MAP_SIZE, "edges": 2, "ts": 1.0},
              open(os.path.join(ca, "out", "virgin.json"), "w"))
    with open(os.path.join(cb, "out", "virgin.bin"), "wb") as f:
        f.write(make_virgin({999: 0b11111111}))
    json.dump({"fingerprint": "other_binary_fp_00000000", "map_size": MAP_SIZE, "edges": 1, "ts": 1.0},
              open(os.path.join(cb, "out", "virgin.json"), "w"))

    # Findings: colliding bucket (camp_a unconfirmed, camp_b confirmed+minimized) + disjoint
    write_bucket(os.path.join(ca, "out/crashes"), "buck_shared", confirmed=False, minimized=False, hits=2)
    write_bucket(os.path.join(ca, "out/crashes"), "buck_a", confirmed=True, minimized=True,
                 build_name="giga", cross_status="both", hits=5)
    write_bucket(os.path.join(cb, "out/crashes"), "buck_shared", confirmed=True, minimized=True,
                 build_name="master", cross_status="only:master", hits=7)
    write_bucket(os.path.join(cb, "out/hangs"), "hang_b", confirmed=True, minimized=False, kind="hang", hits=3)
    write_bucket(os.path.join(ca, "out/state"), "state_a", confirmed=True, minimized=True, kind="state", hits=4)

    # known-extra in camp_a
    os.makedirs(os.path.join(ca, "known-extra"), exist_ok=True)
    write_bucket(os.path.join(ca, "known-extra"), "kextra_1", confirmed=True, minimized=True)

    # UBSan sites
    for camp, sk, h in ((ca, "ub_shared", 3), (ca, "ub_a", 2), (cb, "ub_shared", 4)):
        sd = os.path.join(camp, "out/ubsan", sk)
        os.makedirs(sd, exist_ok=True)
        json.dump({"key": sk, "loc": "x.c:1:1", "type": "ovf", "hits": h},
                  open(os.path.join(sd, "site.json"), "w"))

    json.dump({"buck_shared": 2, "buck_a": 5, "state_a": 4}, open(os.path.join(ca, "out/hits.json"), "w"))
    json.dump({"buck_shared": 7, "hang_b": 3}, open(os.path.join(cb, "out/hits.json"), "w"))
    json.dump({"buck_shared": {"asan-input": {"asan": 2}}}, open(os.path.join(ca, "out/hits_by_build.json"), "w"))
    json.dump({"buck_shared": {"asan-input": {"asan": 7}}}, open(os.path.join(cb, "out/hits_by_build.json"), "w"))
    json.dump({"ub_shared": {"hits": 3, "status": "new"}, "ub_a": {"hits": 2, "status": "new"}},
              open(os.path.join(ca, "out/ubsan_hits.json"), "w"))
    json.dump({"ub_shared": {"hits": 4, "status": "known"}},
              open(os.path.join(cb, "out/ubsan_hits.json"), "w"))
    json.dump({"reload=1|wait=0|out=0|raw=0|rt=0": 3}, open(os.path.join(ca, "out/client_timeouts.json"), "w"))
    json.dump({"reload=1|wait=0|out=0|raw=0|rt=0": 2}, open(os.path.join(cb, "out/client_timeouts.json"), "w"))

    # 1. Pure offline merge (no replay): camp_a ported to giga, camp_b NOT ported (mismatched fp)
    dst_off = os.path.join(tmp, "merged_offline")
    r_off = subprocess.run([
        sys.executable, os.path.join(HERE, "fuzz.py"), "merge",
        "--mock", "--target", "none",
        "--src", ca, "--src", cb,
        "--build-mix", "giga=mock-giga,master=mock-master",
        "--out", dst_off,
    ], capture_output=True, text=True)
    check("merge_offline_ok", r_off.returncode == 0, r_off.stderr)
    rep_off = json.loads(r_off.stdout)

    # Corpus dedup: 4 raw -> 3 unique (1 duplicate dropped)
    check("corpus_dedup_counts",
          rep_off["after"]["corpus"]["raw_total"] == 4
          and rep_off["after"]["corpus"]["unique"] == 3
          and rep_off["after"]["corpus"]["duplicates_dropped"] == 1,
          rep_off["after"]["corpus"])
    check("corpus_files_copied",
          len([f for f in os.listdir(os.path.join(dst_off, "seeds-cmin")) if f.endswith(".wlfz")]) == 3)

    # states.bin OR: {1,2,100,5000} | {2,100,9999,123456} = 6 bits
    check("states_or_bits", rep_off["after"]["states_bits"] == 6, rep_off["after"]["states_bits"])
    s_raw = open(os.path.join(dst_off, "out", "states.bin"), "rb").read()
    check("states_bin_exact_len", len(s_raw) == merge.STATE_BYTES and merge._state_bits(s_raw) == 6)

    # Virgin matching: camp_a matched mock fp -> 2 edges, 3 bucket bits; camp_b rejected (position 999 untouched!)
    eg = rep_off["after"]["edges"]["giga"]
    check("virgin_ported_matching_only",
          eg["ported_from"] == ["camp_a"] and eg["unmatched_sources"] == ["camp_b"]
          and eg["edges"] == 2 and eg["bucket_bits"] == 3, eg)
    vg = open(os.path.join(dst_off, "out", "virgin-giga.bin"), "rb").read()
    check("virgin_never_mixed_foreign_position", vg[999] == 0xff and vg[10] == (0xff ^ 0b11))

    # Findings merge: confirmed+minimized wins for buck_shared, hits summed
    rj_sh = json.load(open(os.path.join(dst_off, "out/crashes/buck_shared/repro.json")))
    check("bucket_prefers_confirmed", rj_sh["confirmed"] is True and rj_sh["minimized"] is True, rj_sh)
    check("bucket_hits_summed", rj_sh["hits"] == 9
          and rj_sh["hits_by_build"]["asan-input"]["asan"] == 9, rj_sh)
    check("all_buckets_present",
          os.path.isdir(os.path.join(dst_off, "out/crashes/buck_a"))
          and os.path.isdir(os.path.join(dst_off, "out/hangs/hang_b"))
          and os.path.isdir(os.path.join(dst_off, "out/state/state_a"))
          and os.path.isdir(os.path.join(dst_off, "known-extra/kextra_1")))
    uh_m = json.load(open(os.path.join(dst_off, "out/ubsan_hits.json")))
    check("ubsan_hits_merged",
          uh_m["ub_shared"]["hits"] == 7 and uh_m["ub_shared"]["status"] == "known"
          and uh_m["ub_a"]["hits"] == 2, uh_m)
    ct_m = json.load(open(os.path.join(dst_off, "out/client_timeouts.json")))
    check("client_timeouts_summed", ct_m["reload=1|wait=0|out=0|raw=0|rt=0"] == 5, ct_m)

    # 2. Merge with --replay-edges: replays camp_b's unique corpus on giga, preserving camp_a's ported bits!
    dst_rep = os.path.join(tmp, "merged_replay")
    r_rep = subprocess.run([
        sys.executable, os.path.join(HERE, "fuzz.py"), "merge",
        "--mock", "--target", "none", "--workers", "2",
        "--src", ca, "--src", cb,
        "--build-mix", "giga=mock-giga,master=mock-master",
        "--replay-edges", "--out", dst_rep,
    ], capture_output=True, text=True)
    check("merge_replay_ok", r_rep.returncode == 0, r_rep.stderr)
    rep_r = json.loads(r_rep.stdout)
    eg_r = rep_r["after"]["edges"]["giga"]
    check("replay_kept_ported_and_added_new",
          eg_r["ported_edges"] == 2 and eg_r["edges"] > 2
          and eg_r["replayed_inputs"] == 1 and eg_r["replayed_sources"] == ["camp_b"], eg_r)
    vg_r = open(os.path.join(dst_rep, "out", "virgin-giga.bin"), "rb").read()
    check("replay_preserved_ported_bits", vg_r[10] == (0xff ^ 0b11) and vg_r[20] == (0xff ^ 0b1))

    # 3. Merge with --cmin
    dst_cm = os.path.join(tmp, "merged_cmin")
    r_cm = subprocess.run([
        sys.executable, os.path.join(HERE, "fuzz.py"), "merge",
        "--mock", "--target", "none", "--workers", "2",
        "--src", ca, "--src", cb,
        "--build-mix", "giga=mock-giga,master=mock-master",
        "--cmin", "--out", dst_cm,
    ], capture_output=True, text=True)
    check("merge_cmin_ok", r_cm.returncode == 0, r_cm.stderr)
    rep_cm = json.loads(r_cm.stdout)
    check("merge_cmin_kept_positive",
          rep_cm["after"]["corpus"].get("cmin_kept", 0) >= 1
          and rep_cm["after"]["edges"]["giga"]["edges"] > 2, rep_cm["after"])

    # 4. Report subcommand renders per-build summary & cross-build tags
    json.dump({
        "elapsed_s": 900, "execs": 4000, "execs_per_s": 4.44, "execs_per_s_per_worker": 1.11,
        "workers": 4, "edges": 50000, "corpus": 100, "crashes": 2, "hangs": 1, "state": 1,
        "ubsan_sites": 2, "cross_replays": 2, "cross_repro_same": 1, "cross_repro_diff": 1,
        "by_build": {
            "giga": {"build": "asan-input", "workers": 2, "execs": 2500, "execs_per_s_per_worker": 1.39,
                     "edges": 46000, "reboots": 5, "reboot_s": 10.0,
                     "known_crash_reboots": 0, "known_crash_reboot_s": 0.0, "known_crash_time_pct": 0.0},
            "master": {"build": "asan-input", "workers": 2, "execs": 1500, "execs_per_s_per_worker": 0.83,
                       "edges": 44000, "reboots": 40, "reboot_s": 80.0,
                       "known_crash_reboots": 35, "known_crash_reboot_s": 70.0, "known_crash_time_pct": 3.89},
        },
    }, open(os.path.join(dst_off, "out", "stats.json"), "w"))
    md_path = os.path.join(tmp, "REPORT.md")
    r_rep_md = subprocess.run([
        sys.executable, os.path.join(HERE, "fuzz.py"), "report",
        "--out", os.path.join(dst_off, "out"), "--md", md_path, "--title", "mixed test",
    ], capture_output=True, text=True)
    check("report_cmd_ok", r_rep_md.returncode == 0, r_rep_md.stderr)
    md = open(md_path).read()
    check("report_has_builds_table", "## Builds" in md and "`giga`" in md and "`master`" in md, md[:600])
    check("report_tags_cross_build", "`only:master`" in md and "`both`" in md and "`master:asan-input`" in md, md)

    # 5. Merge + Report with <slot>-ndebug maps (never mix across builds!)
    fake_builds = os.path.join(tmp, "fake_sway_builds")
    for bname in ("mock-giga", "mock-giga-ndebug", "mock-master", "mock-master-ndebug"):
        bdir = os.path.join(fake_builds, "inst-" + bname, "opt", "sway", "bin")
        os.makedirs(bdir, exist_ok=True)
        open(os.path.join(bdir, "sway"), "w").close()
    env_nd = dict(os.environ, WLFZ_SWAY_BUILDS=fake_builds)

    # Give camp_a a giga-ndebug virgin map (distinct fp & edge indices from giga)
    nd_fp = "mock:mock-giga-ndebug:%d" % MAP_SIZE
    with open(os.path.join(ca, "out", "virgin-giga-ndebug.bin"), "wb") as f:
        f.write(make_virgin({300: 0b00000101, 400: 0b00000001}))
    json.dump({"name": "giga-ndebug", "fingerprint": nd_fp, "map_size": MAP_SIZE,
               "edges": 2, "ts": 1.0},
              open(os.path.join(ca, "out", "virgin-giga-ndebug.json"), "w"))

    # Offline merge with --build-mix ports BOTH giga and giga-ndebug cleanly without mixing!
    dst_nd_off = os.path.join(tmp, "merged_nd_off")
    r_nd_off = subprocess.run([
        sys.executable, os.path.join(HERE, "fuzz.py"), "merge",
        "--mock", "--target", "sway",
        "--src", ca, "--src", cb,
        "--build-mix", "giga=mock-giga,master=mock-master",
        "--out", dst_nd_off,
    ], capture_output=True, text=True, env=env_nd)
    check("merge_ndebug_offline_ok", r_nd_off.returncode == 0, r_nd_off.stderr[-500:])
    rep_nd_off = json.loads(r_nd_off.stdout)
    check("merge_ndebug_ported_separately",
          "giga-ndebug" in rep_nd_off["after"]["edges"]
          and rep_nd_off["after"]["edges"]["giga-ndebug"]["ported_from"] == ["camp_a"]
          and rep_nd_off["after"]["edges"]["giga-ndebug"]["edges"] == 2
          and rep_nd_off["after"]["edges"]["giga"]["edges"] == 2,
          rep_nd_off["after"]["edges"])
    vg_m = open(os.path.join(dst_nd_off, "out", "virgin-giga.bin"), "rb").read()
    vgnd_m = open(os.path.join(dst_nd_off, "out", "virgin-giga-ndebug.bin"), "rb").read()
    check("merge_ndebug_never_mixed_maps",
          vg_m[10] == (0xff ^ 0b11) and vg_m[300] == 0xff
          and vgnd_m[300] == (0xff ^ 0b101) and vgnd_m[10] == 0xff)

    # Merge with --replay-edges auto-replays camp_b onto giga-ndebug because camp_a had it
    dst_nd_rep = os.path.join(tmp, "merged_nd_rep")
    r_nd_rep = subprocess.run([
        sys.executable, os.path.join(HERE, "fuzz.py"), "merge",
        "--mock", "--target", "sway", "--workers", "2",
        "--src", ca, "--src", cb,
        "--build-mix", "giga=mock-giga,master=mock-master",
        "--replay-edges", "--out", dst_nd_rep,
    ], capture_output=True, text=True, env=env_nd)
    check("merge_ndebug_replay_ok", r_nd_rep.returncode == 0, r_nd_rep.stderr[-500:])
    rep_nd_r = json.loads(r_nd_rep.stdout)
    eg_nd_r = rep_nd_r["after"]["edges"]["giga-ndebug"]
    check("merge_ndebug_replay_kept_ported_and_added",
          eg_nd_r["ported_edges"] == 2 and eg_nd_r["edges"] > 2
          and eg_nd_r["replayed_inputs"] == 1, eg_nd_r)

    # Report renders Coverage maps section + NDEBUG corpus rate row
    json.dump({
        "elapsed_s": 900, "execs": 4000, "execs_per_s": 4.44, "execs_per_s_per_worker": 1.11,
        "workers": 4, "ndebug_workers": 1, "edges": 91000, "corpus": 150,
        "crashes": 2, "hangs": 1, "state": 1, "ubsan_sites": 2,
        "ndebug_corpus_kept": 12, "ndebug_corpus_capped": 3,
        "ndebug_corpus_rate": {
            "ndebug_per_hr": 48.0, "ndebug_per_worker_hr": 48.0,
            "normal_per_hr": 120.0, "normal_per_worker_hr": 40.0,
            "cap_ratio": 1.5,
        },
        "edges_by_build": {"giga": 46000, "giga-ndebug": 45000},
        "map_details": {
            "giga": {"slot": "giga", "build": "asan-input", "role": "normal",
                     "workers": 3, "edges": 46000, "virgin_loaded": True, "fingerprint": "aaa111"},
            "giga-ndebug": {"slot": "giga", "build": "asan-input-ndebug", "role": "ndebug",
                            "workers": 1, "edges": 45000, "virgin_loaded": False, "fingerprint": "bbb222"},
        },
        "by_build": {
            "giga": {"build": "asan-input", "workers": 4, "execs": 4000, "execs_per_s_per_worker": 1.11,
                     "edges": 46000, "maps": {"giga": 46000, "giga-ndebug": 45000},
                     "reboots": 5, "reboot_s": 10.0,
                     "known_crash_reboots": 0, "known_crash_reboot_s": 0.0, "known_crash_time_pct": 0.0},
        },
    }, open(os.path.join(dst_nd_off, "out", "stats.json"), "w"))
    md_nd_path = os.path.join(tmp, "REPORT_ND.md")
    r_rep_nd = subprocess.run([
        sys.executable, os.path.join(HERE, "fuzz.py"), "report",
        "--out", os.path.join(dst_nd_off, "out"), "--md", md_nd_path, "--title", "ndebug test",
    ], capture_output=True, text=True)
    check("report_ndebug_ok", r_rep_nd.returncode == 0, r_rep_nd.stderr)
    md_nd = open(md_nd_path).read()
    check("report_has_coverage_maps_section",
          "## Coverage maps" in md_nd and "`giga-ndebug`" in md_nd
          and "`asan-input-ndebug`" in md_nd and "| ndebug |" in md_nd, md_nd)
    check("report_has_ndebug_corpus_rate",
          "| NDEBUG corpus |" in md_nd and "12 kept, 3 capped" in md_nd, md_nd)

finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\nFAILS:", fails)
sys.exit(1 if fails else 0)

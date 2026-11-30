#!/usr/bin/env python3
"""Mock-backend tests for the long-run features: --rng-seed, --known,
--ubsan-nonfatal (ubsan/ sites), orig/ programs, hits.json, reqstats.json,
and the cmin subcommand."""
import hashlib, json, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
FAIL = 0


def check(n, c, detail=""):
    global FAIL
    print(("ok   " if c else "FAIL ") + n + (("  " + str(detail)) if detail else ""))
    if not c:
        FAIL += 1


tmp = tempfile.mkdtemp(prefix="wlfz-longrun-")
seeds = os.path.join(tmp, "seeds")
os.makedirs(seeds)
HDR = ["# wlfz v1", "connect c0", "bind c0 comp wl_compositor 6", "bind c0 wm xdg_wm_base 5",
       "req comp.create_surface new:surf", "req wm.get_xdg_surface new:xs o:surf",
       "req xs.get_toplevel new:tl"]
open(os.path.join(seeds, "p1.wlfz"), "w").write(
    "\n".join(HDR + ['req tl.set_title s:"WLFZ_PLANTED_P1"', "req surf.commit"]) + "\n")
open(os.path.join(seeds, "p2.wlfz"), "w").write(
    "\n".join(HDR + ["req surf.set_buffer_scale i:7", "req surf.commit"]) + "\n")
open(os.path.join(seeds, "ub.wlfz"), "w").write(
    "\n".join(HDR + ['req tl.set_app_id s:"WLFZ_MOCK_UBSAN1"', "req surf.commit"]) + "\n")
open(os.path.join(seeds, "plain.wlfz"), "w").write("\n".join(HDR + ["req surf.commit"]) + "\n")

# a fake earlier run whose crashes/ holds a CONFIRMED P1 bucket
P1_SIG = "handle_set_title|title_store|memcpy"
P1_HASH = hashlib.sha1(P1_SIG.encode()).hexdigest()[:12]
known = os.path.join(tmp, "old", "crashes")
os.makedirs(os.path.join(known, P1_HASH))
json.dump({"stack_sig": P1_SIG, "summary": "x", "confirmed": True},
          open(os.path.join(known, P1_HASH, "repro.json"), "w"))
os.makedirs(os.path.join(known, "deadbeef0000"))
open(os.path.join(known, "deadbeef0000", "repro.json"), "w").write("{half-written")

out = os.path.join(tmp, "out")
cmd = [sys.executable, "-I", os.path.join(HERE, "fuzz.py"), "run", "--build", "mock", "--mock",
       "--workers", "2", "--duration", "15", "--seeds", seeds, "--out", out,
       "--restart-n", "50", "--rng-seed", "42", "--known", known, "--ubsan-nonfatal"]
r = subprocess.run(cmd, capture_output=True, text=True)
sys.stderr.write(r.stderr[-1500:])
check("run_rc0", r.returncode == 0, r.returncode)

st = json.load(open(os.path.join(out, "stats.json")))
check("stats_rng_seed", st.get("rng_seed") == 42, st.get("rng_seed"))
check("stats_known_buckets", st.get("known_crash_buckets") == 1, st.get("known_crash_buckets"))
check("stats_ubsan_fields", st.get("ubsan_nonfatal") is True and st.get("ubsan_sites", 0) >= 1,
      {k: st.get(k) for k in ("ubsan_sites", "ubsan_reports")})
check("stats_skip_ratio", "skip_ratio" in st and st.get("ops", 0) > 0)

crashes = os.listdir(os.path.join(out, "crashes"))
check("known_p1_not_rerecorded", P1_HASH not in crashes, crashes)
hits = json.load(open(os.path.join(out, "hits.json")))
check("known_p1_counted_in_hits", hits.get(P1_HASH, 0) >= 1, hits)

p2 = [c for c in crashes if os.path.exists(os.path.join(out, "crashes", c, "repro.json"))]
check("p2_recorded", len(p2) >= 1, crashes)
if p2:
    d = os.path.join(out, "crashes", p2[0])
    rj = json.load(open(os.path.join(d, "repro.json")))
    check("orig_programs_listed", bool(rj.get("orig_programs")) and
          all(os.path.exists(os.path.join(d, x)) for x in rj["orig_programs"]), rj.get("orig_programs"))
    check("programs_still_minimized", rj.get("minimized") is True and
          all(x.startswith("programs/") for x in rj["programs"]))
    check("orig_has_the_case", any("set_buffer_scale i:7" in open(os.path.join(d, x)).read()
                                   for x in rj["orig_programs"]))
    check("repro_ubsan_flag", rj.get("ubsan_nonfatal") is True)
    check("run_sh_flag", "--ubsan-nonfatal" in open(os.path.join(d, "run.sh")).read())

udir = os.path.join(out, "ubsan")
sites = [s for s in os.listdir(udir) if os.path.isdir(os.path.join(udir, s))] if os.path.isdir(udir) else []
# mutations may flip the mock's location digit -> more sites; the seed's is there
SEED_KEY = hashlib.sha1(b"mock/mock.c:1:1|mock overflow").hexdigest()[:12]
check("ubsan_site_dir", SEED_KEY in sites, sites)
sites = [SEED_KEY] if SEED_KEY in sites else sites
if sites:
    sj = json.load(open(os.path.join(udir, sites[0], "site.json")))
    check("site_json_fields", all(k in sj for k in ("loc", "summary", "stack_sig", "first_seen_ts", "hits")), sj)
    check("site_program", "WLFZ_MOCK_UBSAN" in open(os.path.join(udir, sites[0], "program.wlfz")).read())
    uh = json.load(open(os.path.join(out, "ubsan_hits.json")))
    check("site_hits_bumped", sj["hits"] >= 1 and uh[sites[0]]["hits"] == sj["hits"], (sj["hits"], uh))

rq = json.load(open(os.path.join(out, "reqstats.json")))
check("reqstats_shape", all(k in rq for k in ("requests", "binds", "skip_reasons", "skip_ratio",
                                              "never_executed")), list(rq))
check("reqstats_counts", rq["requests"].get("wl_surface.commit", {}).get("executed", 0) > 0,
      rq["requests"].get("wl_surface.commit"))
from model import Model
_m = Model.load(os.path.join(HERE, "testdata_protocols.json"))
_all = {"%s.%s" % (i, r["name"]) for i, it in _m.interfaces.items() for r in it.requests}
check("reqstats_lists_every_model_request", _all <= set(rq["requests"]),
      (len(_all), rq["requests_known"], rq["requests_never_executed"]))

# --- cmin over the produced corpus + seeds
cout = os.path.join(tmp, "cmin")
r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "fuzz.py"), "cmin", "--mock",
                    "--build", "mock", "--in", os.path.join(out, "corpus"), "--in", seeds,
                    "--in", out, "--out", cout, "--workers", "2"], capture_output=True, text=True)
sys.stderr.write(r.stderr[-800:])
try:
    summ = json.loads(r.stdout.strip().splitlines()[-1])
except Exception:
    summ = {}
print("cmin:", summ)
check("cmin_rc0", r.returncode == 0)
check("cmin_kept_le_in", 0 < summ.get("kept", 0) <= summ.get("in", 0))
check("cmin_preserves_union", summ.get("kept_features") == summ.get("features"))
check("cmin_skips_crashers", summ.get("skipped", {}).get("crash", 0) >= 2, summ.get("skipped"))
kept = [f for f in os.listdir(cout) if f.endswith(".wlfz")]
check("cmin_files_written", len(kept) == summ.get("kept"))
check("cmin_no_crash_dirs_scanned", not any("orig" in f for f in kept))

shutil.rmtree(tmp, ignore_errors=True)
print("\nFAILS:", FAIL)
sys.exit(1 if FAIL else 0)

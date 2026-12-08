#!/usr/bin/env python3
"""End-to-end engine loop against the MockBackend: P1 crash detection,
cold-boot confirmation, ddmin minimization, and stack_sig dedup; hangs
bucketed by stack_sig (two programs stuck in the same place -> one
bucket), and by program when there is no stack (client timeout)."""
import hashlib, json, os, sys, shutil, tempfile, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

FAIL = 0
def check(n, c):
    global FAIL
    print(("ok   " if c else "FAIL ")+n)
    if not c: FAIL += 1

tmp = tempfile.mkdtemp(prefix="wlfz-e2e-")
seeds = os.path.join(tmp, "seeds")
out = os.path.join(tmp, "out")
os.makedirs(seeds)

# P1 seed padded with ~30 irrelevant ops (two variants -> must dedupe to 1)
def p1_prog(tag):
    lines = ["# wlfz v1", "connect c0",
             "bind c0 comp wl_compositor 6", "bind c0 wm xdg_wm_base 5",
             "req comp.create_surface new:surf",
             "req wm.get_xdg_surface new:xs o:surf",
             "req xs.get_toplevel new:tl"]
    for i in range(30):
        lines.append('req tl.set_app_id s:"pad%s_%d"' % (tag, i))
        if i % 5 == 0:
            lines.append("req surf.commit")
    lines.append('req tl.set_title s:"WLFZ_PLANTED_P1"')
    lines.append("req surf.commit")
    return "\n".join(lines) + "\n"

open(os.path.join(seeds, "p1a.wlfz"), "w").write(p1_prog("a"))
open(os.path.join(seeds, "p1b.wlfz"), "w").write(p1_prog("b"))


# two different programs that hang the (mock) compositor in the same place,
# and one where only the client times out (no stack: bucketed by program)
def hang_prog(tag, n):
    return ("# wlfz v1\nconnect c0\nbind c0 comp wl_compositor 6\n"
            "req comp.create_surface new:surf_%s\n"
            'req surf_%s.commit\nctl "WLFZ_MOCK_HANG%d"\n' % (tag, tag, n))


open(os.path.join(seeds, "h1a.wlfz"), "w").write(hang_prog("a", 1))
open(os.path.join(seeds, "h1b.wlfz"), "w").write(hang_prog("b", 1))
open(os.path.join(seeds, "tmo.wlfz"), "w").write(
    "# wlfz v1\nconnect c0\nroundtrip c0\nwait 5000\n")

# Run a short mock campaign
cmd = [sys.executable, "-I", os.path.join(HERE, "fuzz.py"), "run",
       "--build", "mock", "--mock", "--workers", "2", "--duration", "20",
       "--seeds", seeds, "--out", out, "--restart-n", "50"]
r = subprocess.run(cmd, capture_output=True, text=True)
sys.stdout.write(r.stdout)
sys.stderr.write(r.stderr[-2000:])

cd = os.path.join(out, "crashes")
dirs = [d for d in os.listdir(cd) if os.path.isdir(os.path.join(cd, d))] if os.path.isdir(cd) else []
repros = {d: json.load(open(os.path.join(cd, d, "repro.json"))) for d in dirs}

# P1 buckets: both P1 seeds must collapse to exactly one stack_sig.
p1 = [d for d, r in repros.items() if r["stack_sig"].startswith("handle_set_title")]
p2 = [d for d, r in repros.items() if "buffer_scale" in r["stack_sig"]]
check("p1_detected", len(p1) >= 1)
check("p1_deduped_to_one_bucket", len(p1) == 1)

if p1:
    d = os.path.join(cd, p1[0])
    r = repros[p1[0]]
    check("p1_confirmed", r.get("confirmed") is True)
    nops = sum(1 for pf in os.listdir(os.path.join(d, "programs"))
               for ln in open(os.path.join(d, "programs", pf))
               if ln.strip() and not ln.strip().startswith("#"))
    print("P1 minimized op lines:", nops)
    check("p1_minimized_to_few", nops <= 6)
    check("run_sh_exists", os.path.exists(os.path.join(d, "run.sh")))
    check("report_exists", os.path.exists(os.path.join(d, "report.txt")))
    check("stack_sig", "|" in r.get("stack_sig", ""))
    # two different P1 programs (a/b) must collapse into this one bucket
    print("P1 bucket hit count:", r.get("hits"))
    check("p1_dedup_hits_ge_2", r.get("hits", 0) >= 2)
    # programs dir must not contain stale leftovers beyond the minimized set
    nfiles = len([f for f in os.listdir(os.path.join(d, "programs")) if f.endswith(".wlfz")])
    check("p1_no_stale_programs", nfiles == len(r["programs"]))

# P2 discovery (buffer_scale 7) via mutation from the P1 seeds is a bonus
# that demonstrates the discovery path works end-to-end.
print("P2 (buffer-scale-7) discovered via mutation:", bool(p2))

# hangs: h1a and h1b -> one stack-keyed bucket; tmo -> a program-keyed one
hd = os.path.join(out, "hangs")
hdirs = [d for d in os.listdir(hd) if os.path.isdir(os.path.join(hd, d))] if os.path.isdir(hd) else []
hrep = {d: json.load(open(os.path.join(hd, d, "repro.json"))) for d in hdirs}
h1 = [d for d, r in hrep.items() if r.get("stack_sig", "").startswith("mock_spin1|")]
tmo = [d for d, r in hrep.items() if r.get("bucket_key") == "program"]
print("hang buckets:", {d: (r.get("stack_sig"), r.get("hits")) for d, r in hrep.items()})
check("hang_stack_bucket_one", len(h1) == 1)
if h1:
    r = hrep[h1[0]]
    check("hang_stack_bucket_hits_ge_2", r.get("hits", 0) >= 2)
    check("hang_stack_bucket_confirmed", r.get("confirmed") is True)
    check("hang_stack_bucket_key", r.get("bucket_key") == "stack" and
          h1[0] == hashlib.sha1(("hang|" + r["stack_sig"]).encode()).hexdigest()[:12])
    check("hang_stack_bucket_type", (r.get("hang") or {}).get("type") == "loop")
    check("hang_stacks_recorded", os.path.exists(os.path.join(hd, h1[0], "hang-stacks.txt")))
    check("hang_program_sha_kept", len(r.get("program_sha", "")) == 12)
check("hang_timeout_no_program_bucket", len(tmo) == 0)

# stats.json
sp = os.path.join(out, "stats.json")
check("stats_exists", os.path.exists(sp))
if os.path.exists(sp):
    st = json.load(open(sp))
    print("stats:", json.dumps({k: st[k] for k in ("execs","execs_per_s","crashes","corpus","edges","client_timeouts")}))
    check("stats_execs", st["execs"] > 0)
    check("stats_client_timeouts", st.get("client_timeouts", 0) >= 1)
ct = os.path.join(out, "client_timeouts.json")
check("client_timeouts_json", os.path.exists(ct) and bool(json.load(open(ct))))

shutil.rmtree(tmp, ignore_errors=True)
print("\nFAILS:", FAIL)
sys.exit(1 if FAIL else 0)

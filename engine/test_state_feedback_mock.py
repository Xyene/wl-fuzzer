#!/usr/bin/env python3
"""--state-feedback against the MockBackend, without coverage (--no-cov),
so that every non-seed corpus program was kept for a new state:
  keep     keeps programs for new states, never for a flaky one;
  observe  counts states but keeps nothing;
  off      sees no states."""
import json, os, re, sys, shutil, tempfile, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
FAIL = 0


def check(n, c):
    global FAIL
    print(("ok   " if c else "FAIL ") + n)
    if not c:
        FAIL += 1


tmp = tempfile.mkdtemp(prefix="wlfz-state-")
seeds = os.path.join(tmp, "seeds")
os.makedirs(seeds)
for w in ("alpha", "beta"):
    open(os.path.join(seeds, w + ".wlfz"), "w").write(
        "# wlfz v1\nconnect c0\nbind c0 comp wl_compositor 6\n"
        "req comp.create_surface new:s\nreq s.commit\n"
        'ctl "WLFZ_MOCK_STATE_%s"\nroundtrip c0\n' % w)
open(os.path.join(seeds, "flaky.wlfz"), "w").write(
    '# wlfz v1\nconnect c0\nctl "WLFZ_MOCK_STATE_FLAKY"\nroundtrip c0\n')


def run(mode):
    out = os.path.join(tmp, mode)
    cmd = [sys.executable, "-I", os.path.join(HERE, "fuzz.py"), "run",
           "--build", "mock", "--mock", "--workers", "2", "--duration", "10",
           "--seeds", seeds, "--out", out, "--no-cov", "--rng-seed", "7",
           "--state-feedback", mode]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        sys.stderr.write(r.stderr[-2000:])
    st = json.load(open(os.path.join(out, "stats.json")))
    corpus = os.listdir(os.path.join(out, "corpus"))
    logged = []
    for w in range(2):
        p = os.path.join(out, "worker%d" % w, "states.txt")
        if os.path.exists(p):
            logged += open(p).read().split()
    print(mode, json.dumps({k: st.get(k) for k in (
        "execs", "corpus", "states", "state_sigs", "state_kept", "state_flaky",
        "state_feedback")}))
    return r.returncode, st, corpus, logged


rc, st, corpus, logged = run("keep")
check("keep_rc", rc == 0)
check("keep_states_seen", st["states"] >= 3)
check("keep_sigs_seen", st["state_sigs"] >= 3)
check("keep_kept_for_state", st["state_kept"] > 0)
check("keep_state_files", sum(f.endswith("_state.wlfz") for f in corpus) == st["state_kept"])
check("keep_flaky_counted", st["state_flaky"] > 0)
# a flaky state never reproduces, so each kept program has a real one
kept = [open(os.path.join(tmp, "keep", "corpus", f)).read()
        for f in corpus if f.endswith("_state.wlfz")]
check("keep_flaky_not_kept", all(
    any(w != "FLAKY" for w in re.findall(r"WLFZ_MOCK_STATE_(\w+)", t)) for t in kept))
check("keep_states_logged", 0 < len(logged) <= st["states"] and
      all(x.startswith("mock:") for x in logged))

rc, st, corpus, logged = run("observe")
check("observe_rc", rc == 0)
check("observe_states_seen", st["states"] >= 3)
check("observe_keeps_nothing", st["state_kept"] == 0 and
      not any(f.endswith("_state.wlfz") for f in corpus))

rc, st, corpus, logged = run("off")
check("off_rc", rc == 0)
check("off_no_states", st["states"] == 0 and st["state_feedback"] == "off")

shutil.rmtree(tmp, ignore_errors=True)
print("\nFAILS:", FAIL)
sys.exit(1 if FAIL else 0)

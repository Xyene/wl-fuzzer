#!/usr/bin/env python3
"""State checks and exit reports in the engine loop, on the MockBackend:
a lasting violation (WLFZ_MOCK_STATE) and one seen only at the checkpoint
(WLFZ_MOCK_CPSTATE) and input during another client's session lock
(WLFZ_MOCK_LOCK, the client's lock_leaks) and a data transfer fault
(WLFZ_MOCK_XFER_noeof, the client's xfer faults) become confirmed,
minimized buckets under state/; an
ASan report at exit (WLFZ_MOCK_EXIT) becomes a confirmed crash bucket of
kind exit; --state-checks none and --no-exit-reports turn them off."""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
FAIL = 0


def check(n, c, detail=""):
    global FAIL
    print(("ok   " if c else "FAIL ") + n + ("" if c else "  %s" % detail))
    if not c:
        FAIL += 1


def prog(marker, tag):
    lines = ["# wlfz v1", "connect c0", "bind c0 comp wl_compositor 6"]
    for i in range(12):
        lines.append("req comp.create_surface new:s%s_%d" % (tag, i))
    lines.append('ctl "%s"' % marker)
    lines.append("roundtrip c0")
    return "\n".join(lines) + "\n"


def campaign(extra):
    tmp = tempfile.mkdtemp(prefix="wlfz-state-")
    seeds = os.path.join(tmp, "seeds")
    os.makedirs(seeds)
    for name, marker in (("st", "WLFZ_MOCK_STATE1"), ("cp", "WLFZ_MOCK_CPSTATE2"),
                         ("ex", "WLFZ_MOCK_EXIT3"), ("lk", "WLFZ_MOCK_LOCK4"),
                         ("xf", "WLFZ_MOCK_XFER_noeof"),
                         ("en", "WLFZ_MOCK_ENUM_wp_mock__set_mode__mode")):
        with open(os.path.join(seeds, name + ".wlfz"), "w") as f:
            f.write(prog(marker, name))
    out = os.path.join(tmp, "out")
    cmd = [sys.executable, "-I", os.path.join(HERE, "fuzz.py"), "run",
           "--build", "mock", "--mock", "--workers", "1", "--duration", "15",
           "--seeds", seeds, "--out", out, "--restart-n", "20"] + extra
    r = subprocess.run(cmd, capture_output=True, text=True)
    sys.stderr.write(r.stderr[-1500:])

    def load(sub):
        d = os.path.join(out, sub)
        res = {}
        for name in os.listdir(d) if os.path.isdir(d) else []:
            rj = os.path.join(d, name, "repro.json")
            if os.path.exists(rj):
                res[name] = (os.path.join(d, name), json.load(open(rj)))
        return res
    st = json.load(open(os.path.join(out, "stats.json")))
    return tmp, load("state"), load("crashes"), st


tmp, state, crashes, stats = campaign([])
check("no_worker_died", stats.get("workers_died") == 0, stats.get("workers_died"))
sigs = {r["stack_sig"]: (d, r) for d, r in state.values()}
check("state_lasting_bucket", "state|tree:mock1(state)" in sigs, list(sigs))
check("state_checkpoint_bucket", "state|tree:mock2(cpstate)" in sigs, list(sigs))
check("state_lock_bucket", "state|lock:leak(wl_keyboard.key4)" in sigs, list(sigs))
check("state_xfer_bucket", "state|xfer:noeof" in sigs, list(sigs))
check("state_enum_bucket", "state|enum:wp_mock.set_mode.mode" in sigs, list(sigs))
for sig in ("state|tree:mock1(state)", "state|tree:mock2(cpstate)",
            "state|lock:leak(wl_keyboard.key4)", "state|xfer:noeof",
            "state|enum:wp_mock.set_mode.mode"):
    if sig not in sigs:
        continue
    d, r = sigs[sig]
    check(sig + " confirmed", r.get("confirmed") is True, r)
    check(sig + " kind", r.get("kind") == "state", r.get("kind"))
    progs = [os.path.join(d, p) for p in r["programs"]]
    nops = sum(1 for p in progs for ln in open(p)
               if ln.strip() and not ln.strip().startswith("#"))
    check(sig + " minimized", r.get("minimized") is True and nops <= 2, nops)
    run_sh = open(os.path.join(d, "run.sh")).read()
    check(sig + " run.sh checks", "--state-checks" in run_sh, run_sh)
    check(sig + " report", "state violation: " + sig[6:] in
          open(os.path.join(d, "report.txt")).read())
if "state|enum:wp_mock.set_mode.mode" in sigs:
    d, r = sigs["state|enum:wp_mock.set_mode.mode"]
    em = r.get("enum") or {}
    check("enum_repro_meta", em.get("value") == 99 and em.get("version") == 1 and
          em.get("iface") == "wp_mock" and "surfaced" in em, em)
    check("enum_report_meta", "value: 99 (bound version 1" in
          open(os.path.join(d, "report.txt")).read())
# the lasting violation stays on the instance: later cases don't re-report
# it, so its bucket isn't hit by every case of the boot
if "state|tree:mock1(state)" in sigs:
    hits = sigs["state|tree:mock1(state)"][1].get("hits", 0)
    check("state_lasting_not_per_case", 0 < hits < stats["execs"] / 2,
          (hits, stats["execs"]))
ex = [(d, r) for d, r in crashes.values() if r.get("kind") == "exit"]
check("exit_bucket", len(ex) == 1, [r.get("stack_sig") for _d, r in crashes.values()])
if ex:
    d, r = ex[0]
    check("exit_sig", r["stack_sig"] == "exit|mock_teardown3|main", r["stack_sig"])
    check("exit_confirmed", r.get("confirmed") is True, r)
    check("exit_run_sh", "--exit-report" in open(os.path.join(d, "run.sh")).read())
check("stats_state", stats.get("state", 0) >= 2 and stats.get("state_violations", 0) >= 2,
      stats)

# resuming into the same out dir (or passing --known <out>/state) does not
# re-confirm or rewrite existing confirmed state buckets
out_dir = os.path.join(tmp, "out")
mtimes = {k: os.stat(os.path.join(d, "repro.json")).st_mtime_ns
          for k, (d, _r) in state.items()}
r2 = subprocess.run([sys.executable, "-I", os.path.join(HERE, "fuzz.py"), "run",
                     "--build", "mock", "--mock", "--workers", "1", "--duration", "4",
                     "--seeds", os.path.join(tmp, "seeds"), "--out", out_dir,
                     "--restart-n", "20"], capture_output=True, text=True)
st2 = json.load(open(os.path.join(out_dir, "stats.json")))
check("resume_ok", r2.returncode == 0 and st2.get("workers_died") == 0, r2.stderr[-600:])
check("resume_no_new_state", st2.get("state") == 0, st2.get("state"))
check("resume_known_preloaded", st2.get("known_crash_buckets", 0) >= len(state),
      (st2.get("known_crash_buckets"), len(state)))
# repro.json mtime may only change at final hit-stamp, never rewritten as unconfirmed
check("resume_kept_confirmed",
      all(json.load(open(os.path.join(d, "repro.json"))).get("confirmed") is True
          for d, _r in state.values()))
# explicit --known <out>/state into a fresh out dir skips recording those state buckets
out_fresh = os.path.join(tmp, "out2")
r3 = subprocess.run([sys.executable, "-I", os.path.join(HERE, "fuzz.py"), "run",
                     "--build", "mock", "--mock", "--workers", "1", "--duration", "4",
                     "--seeds", os.path.join(tmp, "seeds"), "--out", out_fresh,
                     "--known", os.path.join(out_dir, "state"), "--restart-n", "20"],
                    capture_output=True, text=True)
st3 = json.load(open(os.path.join(out_fresh, "stats.json")))
check("known_state_ok", r3.returncode == 0 and st3.get("workers_died") == 0, r3.stderr[-600:])
check("known_state_skipped", st3.get("state") == 0 and
      not os.listdir(os.path.join(out_fresh, "state")) if os.path.isdir(os.path.join(out_fresh, "state")) else True,
      st3.get("state"))
shutil.rmtree(tmp, ignore_errors=True)

tmp, state, crashes, stats = campaign(["--state-checks", "none", "--no-exit-reports"])
check("off_no_worker_died", stats.get("workers_died") == 0, stats.get("workers_died"))
check("off_no_state", not state, list(state))
check("off_no_exit", not [r for _d, r in crashes.values() if r.get("kind") == "exit"])
shutil.rmtree(tmp, ignore_errors=True)

# checkpoint.violations skips the recheck sleep when every violation is
# already in `ignore`, and still sleeps when a new violation appears
sys.path.insert(0, os.path.dirname(HERE))
import time
from harness import checkpoint as _cp


class _StubInst:
    def __init__(self, seq):
        self.seq = list(seq)
        self.calls = 0

    def state_check(self, phase, checks=None):
        self.calls += 1
        return self.seq[min(self.calls - 1, len(self.seq) - 1)]


st_known = _StubInst([["ipc:invalid_json(percent)"]])
t0 = time.monotonic()
v_known = _cp.violations(st_known, "post", recheck=0.25, ignore={"ipc:invalid_json(percent)"})
dt_known = time.monotonic() - t0
check("violations_ignore_skips_recheck",
      v_known == ["ipc:invalid_json(percent)"] and st_known.calls == 1 and dt_known < 0.1,
      (v_known, st_known.calls, dt_known))

st_new = _StubInst([["ipc:invalid_json(percent)", "tree:empty_split"],
                    ["ipc:invalid_json(percent)", "tree:empty_split"]])
t0 = time.monotonic()
v_new = _cp.violations(st_new, "post", recheck=0.05, ignore={"ipc:invalid_json(percent)"})
dt_new = time.monotonic() - t0
check("violations_new_runs_recheck",
      v_new == ["ipc:invalid_json(percent)", "tree:empty_split"] and st_new.calls == 2 and dt_new >= 0.04,
      (v_new, st_new.calls, dt_new))

print("\nFAILS:", FAIL)
sys.exit(1 if FAIL else 0)

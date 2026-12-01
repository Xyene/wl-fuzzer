#!/usr/bin/env python3
"""Live (asan build) proof of non-fatal UBSan handling, using real repros:

  A  65f980292848 (INT_MAX*120 overflow) alone, ubsan_halt=False:
     sway stays alive, status() is None, ubsan_scan() yields exactly one site,
     and a second scan yields nothing (incremental offsets).
  B  overflow ops + db0ef0e4ee08 (fatal SIGBUS) in ONE program:
     status() kind/stack_sig come from the fatal BUS report.
  C  overflow ops + a3693e0d0fe0 (wlroots assert) in ONE program:
     status() is the assert. The same logs classified the old way
     (ubsan_fatal=True == pre-change logic) say "ubsan" with the overflow's
     stack -- the bug this fixes. Halting UBSan never even reaches the assert.

Usage: test_ubsan_live.py CRASHES_DIR   (a campaign's crashes/ with those buckets)
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "../../.."))
sys.path.insert(0, REPO)
from harness import classify as C  # noqa: E402
from targets.sway.instance import SwayInstance, RULES  # noqa: E402

CLIENT = os.path.join(REPO, "client/build/wlfz-client")
if len(sys.argv) != 2:
    sys.exit(__doc__)
CR = sys.argv[1]


def classify(*a, **kw):
    return C.classify(*a, rules=RULES, **kw)
FAIL = 0
OVF_LOC = "subprojects/wlroots/types/wlr_virtual_pointer_v1.c:186:63"
BUS_SIG = "virtual_keyboard_keymap|main"
ASSERT_SIG = "wlr_xdg_surface_schedule_configure|xdg_popup_handle_reposition|main"
OVF_SIG = "virtual_pointer_axis_discrete|virtual_pointer_axis_discrete|main"


def check(n, c, detail=""):
    global FAIL
    print(("ok   " if c else "FAIL ") + n + (("  " + str(detail)) if detail else ""))
    if not c:
        FAIL += 1


def ops(path):
    return [l.rstrip("\n") for l in open(path) if l.strip() and not l.lstrip().startswith("#")]


def run(prog_text, tmp, halt=False):
    p = os.path.join(tmp, "case.wlfz")
    open(p, "w").write("# wlfz v1\n" + prog_text)
    inst = SwayInstance(worker_id=95, build="asan", coverage=False, ubsan_halt=halt)
    inst.start()
    env = dict(os.environ)
    env.update(inst.env())
    subprocess.run([CLIENT, "--result", os.path.join(tmp, "r.jsonl"), p], env=env,
                   timeout=15, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    settle = inst.settle()
    st = inst.status()
    sites = inst.ubsan_scan() if not halt else []
    again = inst.ubsan_scan() if not halt else []
    old = None
    if st is not None:
        rc = inst.proc.returncode
        old = classify(inst._read_reports(), inst._read_log_tail(4 << 20),
                       rc if rc >= 0 else None, -rc if rc < 0 else None, ubsan_fatal=True)
    res = {"settle": settle, "alive": inst.alive(), "status": st, "sites": sites,
           "again": again, "old": old, "offs": dict(inst._ub_offs),
           "log_size": os.path.getsize(os.path.join(inst.dir, "sway.log"))}
    inst.stop()
    return res


def brief(st):
    return st and {k: st.get(k) for k in ("kind", "stack_sig", "summary")}


tmp = tempfile.mkdtemp(prefix="wlfz-ubl-")
ovf = ops(os.path.join(CR, "65f980292848/programs/000.wlfz"))
bus = ops(os.path.join(CR, "db0ef0e4ee08/programs/000.wlfz"))
asr = ops(os.path.join(CR, "a3693e0d0fe0/programs/000.wlfz"))
# overflow repro on its own client c1 (a3693 uses c0, db0e uses c3)
ovf1 = [l.replace("c0", "c1").replace(" v10", " ov_v").replace("v10.", "ov_v.")
        .replace(":o2", ":ov_p").replace("o2.", "ov_p.") for l in ovf]
print("overflow ops:", ovf1)

# A
a = run("\n".join(ovf1) + "\n", tmp)
print("A:", json.dumps({"settle": a["settle"], "alive": a["alive"], "status": brief(a["status"]),
                        "sites": [{k: s[k] for k in ("key", "loc", "type", "stack_sig")} for s in a["sites"]],
                        "offs": a["offs"], "log_size": a["log_size"]}, indent=1))
check("A: sway alive, settle ok", a["alive"] and a["settle"] == "ok")
check("A: no crash status", a["status"] is None)
check("A: one ubsan site at the overflow", len(a["sites"]) == 1 and a["sites"][0]["loc"] == OVF_LOC
      and a["sites"][0]["type"] == "signed integer overflow", a["sites"] and a["sites"][0]["loc"])
check("A: site stack_sig", a["sites"] and a["sites"][0]["stack_sig"] == OVF_SIG)
check("A: rescan is incremental (no repeat)", a["again"] == [] and a["offs"].get("sway.log") == a["log_size"])

# B
b = run("\n".join(ovf1 + bus) + "\n", tmp)
print("B:", json.dumps({"settle": b["settle"], "status": brief(b["status"]), "old": brief(b["old"]),
                        "sites": [s["loc"] for s in b["sites"]]}, indent=1))
check("B: fatal BUS wins over earlier overflow", b["status"] and b["status"]["kind"] == "asan"
      and b["status"]["stack_sig"] == BUS_SIG and "BUS" in b["status"]["summary"])
check("B: overflow still recorded as a site", [s["loc"] for s in b["sites"]] == [OVF_LOC])

# C
c = run("\n".join(ovf1 + asr) + "\n", tmp)
print("C:", json.dumps({"settle": c["settle"], "status": brief(c["status"]), "old": brief(c["old"]),
                        "sites": [s["loc"] for s in c["sites"]]}, indent=1))
check("C: fatal assert wins over earlier overflow", c["status"] and c["status"]["kind"] == "assert"
      and c["status"]["stack_sig"] == ASSERT_SIG, brief(c["status"]))
check("C: old classification was wrong (ubsan/overflow stack)", c["old"] and c["old"]["kind"] == "ubsan"
      and c["old"]["stack_sig"] == OVF_SIG, brief(c["old"]))
check("C: overflow recorded as a site", [s["loc"] for s in c["sites"]] == [OVF_LOC])
ch = run("\n".join(ovf1 + asr) + "\n", tmp, halt=True)
print("C (halting UBSan):", json.dumps(brief(ch["status"])))
check("C halting: stops at the overflow, assert never reached",
      ch["status"] and ch["status"]["kind"] == "ubsan" and ch["status"]["stack_sig"] == OVF_SIG)

# repro.py --ubsan-nonfatal on C
cp = os.path.join(tmp, "c.wlfz")
open(cp, "w").write("# wlfz v1\n" + "\n".join(ovf1 + asr) + "\n")
r = subprocess.run([sys.executable, os.path.join(REPO, "harness/repro.py"), "--target", "sway", "--build", "asan",
                    "--ubsan-nonfatal", "--json", os.path.join(tmp, "rj.json"), cp],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
rj = json.load(open(os.path.join(tmp, "rj.json")))
print("repro.py C:", json.dumps({"rc": r.returncode, "status": brief(rj["status"]),
                                 "ubsan_sites": [s["loc"] for s in rj.get("ubsan_sites", [])]}))
check("repro.py --ubsan-nonfatal: assert + site", r.returncode == 1 and rj["status"]["stack_sig"] == ASSERT_SIG
      and [s["loc"] for s in rj["ubsan_sites"]] == [OVF_LOC])

shutil.rmtree(tmp, ignore_errors=True)
print("\nFAILS:", FAIL)
sys.exit(1 if FAIL else 0)

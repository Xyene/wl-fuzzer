#!/usr/bin/env python3
"""Confirmation improvements (1.7):
  - 3rd confirmation attempt replays full orig/ history (beyond last_k)
  - later hits after 3 failed attempts keep updating the latest context
    without burning more confirmation boots
  - UBSan sites save last-K orig/ programs alongside program.wlfz"""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, REPO)

import fuzz  # noqa: E402
from harness.targetspec import TargetSpec  # noqa: E402

FAIL = 0


def check(name, cond, detail=""):
    global FAIL
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else "  %s" % (detail,)))
    if not cond:
        FAIL += 1


def mkprog(tag):
    return fuzz.Program.parse("# wlfz v1 %s\nconnect c0\nroundtrip c0\n" % tag)


tmp = tempfile.mkdtemp(prefix="wlfz-confirm-")
try:
    fuzz.set_spec(TargetSpec(target="sway", build="mock"))

    # 1) 3rd confirmation attempt replays full orig/ history (> last_k)
    out1 = os.path.join(tmp, "out1")
    sh1 = fuzz._SoloShared()
    sh1.counters = sh1._c
    w1 = fuzz.Worker(0, "mock", out1, sh1, [], False, 200, 3, True,
                     time.time() + 60, rng_seed=1)
    trials = []

    def fake_repro(progs, sig, deadline=None):
        trials.append(len(progs))
        return len(progs) == 6  # only full history reproduces

    w1.reproduces = fake_repro
    w1.minimize_programs = lambda progs, sig, deadline=None: progs
    hist = [mkprog("h%d" % i) for i in range(6)]
    st = {"kind": "asan", "stack_sig": "deep_bug|main", "summary": "SEGV",
          "report": "r1", "log_tail": ""}
    # Attempts 1 & 2 try [prog] (1) and last_k (3), not full history (6)
    w1.record_crash(hist[-1], st, history=hist, minimize=False)
    check("attempt1_no_full_history", trials == [1, 3], trials)
    w1.record_crash(hist[-1], st, history=hist, minimize=False)
    check("attempt2_no_full_history", trials == [1, 3, 1, 3], trials)
    # Attempt 3 tries 1, 3, then full history (6) -> confirms!
    w1.record_crash(hist[-1], st, history=hist, minimize=False)
    check("attempt3_replays_full_history", trials == [1, 3, 1, 3, 1, 3, 6], trials)
    key1 = hashlib.sha1(b"deep_bug|main").hexdigest()[:12]
    rj1 = json.load(open(os.path.join(out1, "crashes", key1, "repro.json")))
    check("attempt3_confirmed", rj1.get("confirmed") is True and len(rj1["programs"]) == 6, rj1)

    # 2) After 3 misses, a 4th hit refreshes latest context without calling reproduces()
    out2 = os.path.join(tmp, "out2")
    sh2 = fuzz._SoloShared()
    sh2.counters = sh2._c
    w2 = fuzz.Worker(0, "mock", out2, sh2, [], False, 200, 3, True,
                     time.time() + 60, rng_seed=2)
    calls = [0]

    def never_repro(progs, sig, deadline=None):
        calls[0] += 1
        return False

    w2.reproduces = never_repro
    st2 = {"kind": "asan", "stack_sig": "flaky_bug|main", "summary": "SEGV",
           "report": "hit1", "log_tail": ""}
    for k in range(3):
        st2["report"] = "hit%d" % (k + 1)
        w2.record_crash(mkprog("hit%d" % (k + 1)), st2, history=[mkprog("hit%d" % (k + 1))])
    calls_after_3 = calls[0]
    st2["report"] = "hit4_latest"
    w2.record_crash(mkprog("hit4_latest"), st2, history=[mkprog("prev4"), mkprog("hit4_latest")])
    key2 = hashlib.sha1(b"flaky_bug|main").hexdigest()[:12]
    rep4 = open(os.path.join(out2, "crashes", key2, "report.txt")).read()
    orig4 = sorted(os.listdir(os.path.join(out2, "crashes", key2, "orig")))
    check("hit4_no_extra_confirm_boots", calls[0] == calls_after_3, (calls[0], calls_after_3))
    check("hit4_updates_latest_report", "hit4_latest" in rep4, rep4)
    check("hit4_updates_latest_orig", len(orig4) == 2 and
          "hit4_latest" in open(os.path.join(out2, "crashes", key2, "orig", orig4[-1])).read(), orig4)

    # 3) UBSan site saves last-K orig/ programs
    out3 = os.path.join(tmp, "out3")
    sh3 = fuzz._SoloShared()
    sh3.counters = sh3._c
    w3 = fuzz.Worker(0, "mock", out3, sh3, [], False, 200, 4, True,
                     time.time() + 60, rng_seed=3, ubsan_nonfatal=True)
    w3.history = [mkprog("u%d" % i) for i in range(6)]
    trig = mkprog("u_trigger")
    w3.record_ubsan(trig, {"key": "ub1234567890", "loc": "sway/foo.c:10:5",
                           "type": "signed integer overflow", "summary": "UBSan: overflow",
                           "stack_sig": "foo|main", "report": "ubsan rep"})
    udir = os.path.join(out3, "ubsan", "ub1234567890")
    sj = json.load(open(os.path.join(udir, "site.json")))
    uorig = sorted(os.listdir(os.path.join(udir, "orig")))
    check("ubsan_saves_last_k_orig", len(uorig) == 4 and len(sj.get("orig_programs", [])) == 4, uorig)
    check("ubsan_orig_ends_with_trigger",
          "u_trigger" in open(os.path.join(udir, "orig", uorig[-1])).read())
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("FAIL=%d" % FAIL)
sys.exit(1 if FAIL else 0)

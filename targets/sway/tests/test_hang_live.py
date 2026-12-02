#!/usr/bin/env python3
"""Hang capture against real sway builds (needs gdb in the environment).

  test_hang_live.py [--build B | --root PREFIX] [--loop-root PREFIX] [--engine]

1. stopped: the client/test.sh "hung compositor -> exit 5" case. sway is
   SIGSTOPped, wlfz-client times out (exit 5), settle says "hang", and the
   probe's gdb samples give a stack_sig: the event loop, type "stopped".
2. loop (--loop-root, a build with wlroots b79e7f2, e.g. the campaign fix
   build): data/hang_popup_double_grab.wlfz makes xdg_popup_grab_end spin;
   via harness/repro.py the status must carry that stack, type "loop".
3. --engine: a short engine run whose seeds are two different programs
   with that hang must leave ONE stack-keyed hang bucket with hits >= 2.
"""

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "../../.."))
sys.path.insert(0, REPO)
from harness.targetspec import TargetSpec  # noqa: E402

CLIENT = os.path.join(REPO, "client/build/wlfz-client")
HANG_PROG = os.path.join(HERE, "data/hang_popup_double_grab.wlfz")
LOOP_SIG = "xdg_popup_send_popup_done|xdg_popup_grab_end|xdg_pointer_grab_button"
FAIL = 0


def check(name, cond, detail=""):
    global FAIL
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if detail else ""),
          flush=True)
    if not cond:
        FAIL += 1


def brief(st):
    h = dict((st or {}).get("hang") or {})
    h.pop("frames", None)
    return {"kind": (st or {}).get("kind"), "stack_sig": (st or {}).get("stack_sig"),
            "hang": h}


def t_stopped(spec):
    inst = spec.instance(worker_id=97, coverage=False)
    inst.start(timeout=20)
    try:
        os.kill(inst.pid, signal.SIGSTOP)
        env = dict(os.environ)
        env.update(inst.env())
        r = subprocess.run([CLIENT, "--result", os.path.join(inst.dir, "r.jsonl"),
                            os.path.join(REPO, "client/examples/xdg_toplevel_shm.wlfz")],
                           env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=30)
        check("stopped: client exit 5", r.returncode == 5, r.returncode)
        settle = inst.settle(timeout=1.0)
        check("stopped: settle hang", settle == "hang", settle)
        st = inst.status()
        h = st.get("hang") or {}
        check("stopped: kind hang", st["kind"] == "hang", brief(st))
        check("stopped: stack sig", st["stack_sig"] == "server_run|main", st["stack_sig"])
        check("stopped: type stopped, gdb samples",
              h.get("type") == "stopped" and h.get("source") == "gdb" and
              h.get("samples") == 3, brief(st))
        check("stopped: raw stacks kept", "wl_event_loop_dispatch" in st.get("hang_stacks", ""))
    finally:
        inst.stop()


def t_loop(root):
    d = tempfile.mkdtemp(prefix="wlfz-hangtest-")
    try:
        j = os.path.join(d, "out.json")
        t0 = time.monotonic()
        r = subprocess.run([sys.executable, os.path.join(REPO, "harness/repro.py"),
                            "--target", "sway", "--root", root, "--ubsan-nonfatal",
                            "--json", j, HANG_PROG], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=180)
        o = json.load(open(j))
        st = o["status"] or {}
        print("     repro.py %.1f s: %s" % (time.monotonic() - t0, json.dumps(brief(st))))
        check("loop: repro.py exit 1 (hang)", r.returncode == 1 and st.get("kind") == "hang",
              r.returncode)
        check("loop: stack sig", st.get("stack_sig") == LOOP_SIG, st.get("stack_sig"))
        check("loop: type loop", (st.get("hang") or {}).get("type") == "loop", brief(st))
    finally:
        shutil.rmtree(d, ignore_errors=True)


def t_engine(root):
    d = tempfile.mkdtemp(prefix="wlfz-hangtest-")
    try:
        seeds = os.path.join(d, "seeds")
        os.makedirs(seeds)
        text = open(HANG_PROG).read()
        open(os.path.join(seeds, "a.wlfz"), "w").write(text)
        open(os.path.join(seeds, "b.wlfz"), "w").write(
            text.replace('s:"wlfz w0"', 's:"another title"'))
        out = os.path.join(d, "out")
        r = subprocess.run([sys.executable, os.path.join(REPO, "engine/fuzz.py"), "run",
                            "--target", "sway", "--root", root, "--ubsan-nonfatal",
                            "--workers", "1", "--duration", "150", "--no-cov",
                            "--seeds", seeds, "--out", out],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=400)
        hd = os.path.join(out, "hangs")
        reps = {n: json.load(open(os.path.join(hd, n, "repro.json")))
                for n in (os.listdir(hd) if os.path.isdir(hd) else [])}
        print("     hang buckets:", json.dumps({n: [x.get("stack_sig"), x.get("hits"),
                                                    x.get("confirmed")]
                                                for n, x in reps.items()}))
        loop = [n for n, x in reps.items() if x.get("stack_sig") == LOOP_SIG]
        check("engine: one stack-keyed bucket", len(loop) == 1 and len(reps) == 1,
              r.stdout.decode()[-1500:] if not reps else "")
        if loop:
            x = reps[loop[0]]
            check("engine: hits >= 2, confirmed", x.get("hits", 0) >= 2 and x["confirmed"], x)
            check("engine: raw stacks in bucket",
                  os.path.getsize(os.path.join(hd, loop[0], "hang-stacks.txt")) > 0)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build", default=None)
    ap.add_argument("--root", default=None)
    ap.add_argument("--loop-root", default=None)
    ap.add_argument("--engine", action="store_true")
    a = ap.parse_args()
    if not shutil.which("gdb"):
        print("SKIP: no gdb")
        return 0
    spec = TargetSpec(target="sway", build=a.build or (None if a.root else "asan"),
                      root=a.root)
    t_stopped(spec)
    if a.loop_root:
        t_loop(a.loop_root)
        if a.engine:
            t_engine(a.loop_root)
    print("\nFAILS:", FAIL)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())

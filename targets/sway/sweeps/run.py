#!/usr/bin/env python3
"""Run sweep programs, one fresh sway per program, and bucket what breaks.

  run.py --root PREFIX --out DIR [--jobs N] [--wid0 W] [--client C] PROG|DIR...
  run.py --summarize DIR

PREFIX is an installed -input build (synth-input.patch). Each program runs
on a fresh instance with UBSan non-fatal (as the engine's --ubsan-nonfatal)
and the sweep config: the target's -input config plus the key, mouse,
switch and gesture bindings the sequences press (SWEEP_CONFIG). After the
program, with every client gone, the tree is checked over IPC
(targets/sway/statecheck.py, the checks the engine also runs): among
others, no container is left (every view was destroyed with its client),
each seat's focus is a node in the tree, at most one node says it is
focused, and no hidden, empty workspace is left behind.

Then sway is stopped normally and the instance's sanitizer logs are read
again, so reports written at exit are caught too.

DIR/results.jsonl gets one line per program (resumable: programs already
in it are skipped). Signals bucketed by --summarize into DIR/buckets.json:
fatal crash or hang (`stack_sig`), each non-fatal UBSan site, exit-time
reports, protocol errors sent to the (well-behaved) clients, and tree
anomalies. Vacuous programs (client timeout, ops not executed) are counted.
"""
import argparse
import concurrent.futures as cf
import json
import os
import re
import shutil
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, REPO)
from harness import classify  # noqa: E402
from harness.repro import run_program  # noqa: E402
from targets.sway import statecheck  # noqa: E402
from targets.sway.instance import SwayInstance  # noqa: E402

# Bindings from sway's default config (and common user configs) that the
# sequences use, on top of the -input config in instance.py. A later
# binding of the same key replaces the earlier one.
SWEEP_CONFIG = """bindsym Mod4+Shift+q kill
bindsym Mod4+1 workspace number 1
bindsym Mod4+2 workspace number 2
bindsym Mod4+Shift+2 move container to workspace number 2
bindsym Mod4+b splith
bindsym Mod4+v splitv
bindsym Mod4+s layout stacking
bindsym Mod4+w layout tabbed
bindsym Mod4+e layout toggle split
bindsym Mod4+space focus mode_toggle
bindsym Mod4+a focus parent
bindsym Mod4+Shift+minus move scratchpad
bindsym Mod4+minus scratchpad show
bindsym Mod4+Shift+Left move left
bindsym Mod4+Right focus right
bindsym Mod4+o focus output right
bindsym Mod4+Shift+o move container to output right
bindsym Mod4+Shift+f fullscreen toggle global
bindsym Mod4+Shift+s sticky toggle
bindsym --whole-window Mod4+button4 workspace prev_on_output
bindsym --whole-window Mod4+button5 workspace next_on_output
bindswitch lid:on output HEADLESS-1 disable
bindswitch lid:off output HEADLESS-1 enable
bindgesture swipe:4:down move scratchpad
bindgesture swipe:4:left move container to workspace prev_on_output
bindgesture pinch:4:inward kill
"""

class SweepInstance(SwayInstance):
    def setup(self, env):
        super().setup(env)
        with open(os.path.join(self.dir, "config"), "a") as f:
            f.write(SWEEP_CONFIG)


def tree_check(inst):
    """Anomalies after every client is gone (statecheck.py, all checks)."""
    return statecheck.check(statecheck.snapshot(inst.ipc), "post", statecheck.DEFAULT)


# --kbd: the keyboard-focus check, at the program's checkpoint (its windows
# still mapped): sway's focused view against the surface the client's
# keyboard holds. Needs programs that keep their keyboard to the end
# (gen_sweep.py --keep-devices).
KBD_CHECKS = "kbd_focus_mismatch"


def kbd_checkpoint(inst):
    def cp(_i):
        inst.state_check("checkpoint", KBD_CHECKS)
        return inst.checkpoint_cmd()
    return cp


ERR_RE = re.compile(r"\[ERROR\] \[([^\]]+)\] (.*)")
NUM_RE = re.compile(r"0x[0-9a-f]+|\d+")


def log_errors(inst):
    try:
        with open(os.path.join(inst.dir, inst.log_name), "rb") as f:
            data = f.read().decode("utf-8", "replace")
    except OSError:
        return []
    out = set()
    for m in ERR_RE.finditer(data):
        out.add(NUM_RE.sub("N", m.group(1) + ": " + m.group(2))[:160])
    return sorted(out)


def run_one(root, client, progs, wid, settle=2.0, ctimeout=10.0, kbd=False):
    res = {"programs": progs, "status": None, "ubsan": [], "exit_report": None,
           "proto": [], "tree": [], "kbd": [], "client": [], "log_errors": []}
    inst = SweepInstance(worker_id=wid, root=root, coverage=False, keep_dir=True,
                         ubsan_halt=False)
    alive = False
    try:
        inst.start(timeout=30)
    except Exception as e:  # noqa: BLE001
        res["boot_error"] = str(e)[-1500:]
        return res
    try:
        for p in progs:
            if kbd:
                inst.before_client([p])     # the program text, for the check's skips
            e = run_program(inst, client, p, ctimeout, False, False,
                            kbd_checkpoint(inst) if kbd else None)
            e["settle"] = inst.settle(timeout=settle)
            r = e.get("result")
            if isinstance(r, list):
                r = r[0] if r else None
            if kbd and isinstance(r, dict):
                res["kbd"] += inst.client_state_check([r], KBD_CHECKS)
            if isinstance(r, dict):
                for d in r.get("client_dead") or []:
                    res["proto"].append(str(d.get("error"))[:200])
                for d in r.get("protocol_errors") or []:
                    res["proto"].append("%s: %s" % (d.get("interface"), str(d.get("message"))[:200]))
                e["result"] = {k: r.get(k) for k in ("ops_executed", "ops_total", "parse_error",
                                                      "timeout", "ctl_failed", "x11") if k in r}
                sk = r.get("skipped") or []
                hist = {}
                for item in sk:
                    why = item[1] if isinstance(item, list) and len(item) > 1 else str(item)
                    hist[why] = hist.get(why, 0) + 1
                e["result"]["skipped"] = hist
            res["client"].append(e)
            for site in inst.ubsan_scan():
                site.pop("report", None)
                res["ubsan"].append(site)
            if e["settle"] != "ok":
                break
        st = inst.status()
        if st is None and inst.settle(timeout=settle) != "ok":
            st = inst.status()
        if st is None:
            res["tree"] = tree_check(inst)
        else:
            res["status"] = {k: st.get(k) for k in ("kind", "stack_sig", "summary", "signal",
                                                    "exit_code")}
            res["report"] = (st.get("report") or "")[-12000:] or (st.get("log_tail") or "")[-6000:]
        for site in inst.ubsan_scan(final=True):
            site.pop("report", None)
            res["ubsan"].append(site)
        res["log_errors"] = log_errors(inst)
        alive = st is None
    finally:
        inst.stop()
    try:
        if alive:
            # reports written while sway exits (teardown use-after-free etc.)
            reps = inst._read_reports()
            if reps and "ERROR: AddressSanitizer" in reps:
                st2 = classify.classify(reps, inst._read_log_tail(1 << 20), None, None,
                                        ubsan_fatal=False, rules=inst.rules)
                res["exit_report"] = {k: st2.get(k) for k in ("kind", "stack_sig", "summary")}
                res["report"] = reps[-12000:]
            for site in inst.ubsan_scan(final=True):
                site.pop("report", None)
                site["at_exit"] = True
                res["ubsan"].append(site)
    finally:
        shutil.rmtree(inst.dir, ignore_errors=True)
    return res


def collect(paths):
    out = []
    for p in paths:
        if os.path.isdir(p):
            for dp, _dn, fn in os.walk(p):
                out += [os.path.join(dp, f) for f in fn if f.endswith(".wlfz")]
        else:
            out.append(p)
    return sorted(os.path.abspath(p) for p in out)


def summarize(d):
    rows = [json.loads(l) for l in open(os.path.join(d, "results.jsonl")) if l.strip()]
    b = {}

    def add(kind, key, row, extra=None):
        e = b.setdefault(kind + " " + key, {"kind": kind, "key": key, "n": 0, "programs": [],
                                            "extra": extra})
        e["n"] += 1
        if len(e["programs"]) < 30:
            e["programs"].append(row["name"])

    vac = {"timeout": 0, "skips": 0, "boot": 0, "ctl_failed": 0}
    skips = {}
    for r in rows:
        if r.get("boot_error"):
            vac["boot"] += 1
            add("boot", "boot_error", r)
            continue
        st = r.get("status")
        if st:
            add("crash", "%s %s" % (st.get("kind"), st.get("stack_sig")), r, st.get("summary"))
        if r.get("exit_report"):
            er = r["exit_report"]
            add("exit", "%s %s" % (er.get("kind"), er.get("stack_sig")), r, er.get("summary"))
        for s in r.get("ubsan") or []:
            add("ubsan", "%s %s" % (s.get("loc"), s.get("stack_sig")), r, s.get("type"))
        for p in set(r.get("proto") or []):
            add("proto", NUM_RE.sub("N", p), r)
        for t in r.get("tree") or []:
            add("tree", t, r)
        for t in r.get("kbd") or []:
            add("kbd", t, r)
        for c in r.get("client") or []:
            res = c.get("result") or {}
            if res.get("timeout") or c.get("client_timeout"):
                vac["timeout"] += 1
            bad = {k: v for k, v in (res.get("skipped") or {}).items() if k != "skip:stale"}
            if bad and not st:
                vac["skips"] += 1
                for k, v in bad.items():
                    skips[k] = skips.get(k, 0) + v
            # op indices of ctl commands that failed (e.g. a synth target
            # missing in this state); counted per program
            if res.get("ctl_failed"):
                vac["ctl_failed"] += 1
    out = {"programs": len(rows), "vacuous": vac, "skips": skips, "buckets": sorted(b.values(), key=lambda e: (e["kind"], -e["n"]))}
    with open(os.path.join(d, "buckets.json"), "w") as f:
        json.dump(out, f, indent=1)
    for e in out["buckets"]:
        print("%-6s %5d  %s  [%s]" % (e["kind"], e["n"], e["key"][:150], e["programs"][0]))
    print("programs", len(rows), "vacuous", vac, "skips", skips)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root")
    ap.add_argument("--out", required=True)
    ap.add_argument("--client", default=os.path.join(REPO, "client", "build", "wlfz-client"))
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--wid0", type=int, default=700)
    ap.add_argument("--summarize", action="store_true")
    ap.add_argument("--chain", action="store_true",
                    help="run all given programs in order on one instance")
    ap.add_argument("--kbd", action="store_true",
                    help="also run the keyboard-focus check at each program's checkpoint "
                         "(programs from gen_sweep.py --keep-devices)")
    ap.add_argument("paths", nargs="*")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    if a.summarize:
        summarize(a.out)
        return 0
    progs = collect(a.paths)
    resf = os.path.join(a.out, "results.jsonl")
    done = set()
    if os.path.exists(resf):
        for l in open(resf):
            try:
                done.add(json.loads(l)["name"])
            except (ValueError, KeyError):
                pass
    units = [progs] if a.chain else [[p] for p in progs]
    units = [u for u in units if os.path.basename(u[-1]) not in done]
    lock = threading.Lock()
    wids = list(range(a.wid0, a.wid0 + a.jobs))
    free = list(wids)
    t0 = time.time()
    n = [0]

    def job(u):
        with lock:
            wid = free.pop()
        try:
            r = run_one(a.root, a.client, u, wid, kbd=a.kbd)
        finally:
            with lock:
                free.append(wid)
        r["name"] = os.path.basename(u[-1])
        with lock:
            with open(resf, "a") as f:
                f.write(json.dumps(r) + "\n")
            n[0] += 1
            bad = r.get("status") or r.get("exit_report")
            if bad or n[0] % 100 == 0:
                print("%d/%d %.0fs %s %s" % (n[0], len(units), time.time() - t0, r["name"],
                                            json.dumps(bad) if bad else ""), flush=True)

    with cf.ThreadPoolExecutor(a.jobs) as ex:
        list(ex.map(job, units))
    print("DONE %d in %.0fs" % (n[0], time.time() - t0), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

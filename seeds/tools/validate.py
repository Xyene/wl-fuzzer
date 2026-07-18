#!/usr/bin/env python3
"""Validate wlfz seeds against a compositor (no sanitizers needed).

  validate.py --target T [--build B | --root P | --compositor CMD]
              --mode fresh|batch [--out DIR] SEED.wlfz...

fresh: new compositor per seed.  batch: one compositor for all seeds
(restarted on death). Writes DIR/summary-MODE.jsonl, DIR/<seed>.trace,
DIR/<seed>.result. KEEP_LOG=FILE copies the compositor log on stop.
"""
import argparse, json, os, re, shutil, subprocess, sys, time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))
from harness.targetspec import TargetSpec  # noqa: E402

SPEC = TargetSpec()


class Compositor:
    def __init__(self, spec=None):
        self.spec = spec or SPEC
        self.inst = self.spec.instance(worker_id=80, coverage=False, ubsan_halt=False)
        self.inst.start(timeout=20)
        self.env = dict(os.environ)
        self.env.update(self.inst.env())
        time.sleep(0.1)

    def logtail(self, n=30):
        return "\n".join(self.inst._read_log_tail(1 << 20).splitlines()[-n:])

    def alive(self):
        st = self.inst.settle(timeout=3.0)
        return {"ok": "ok", "dead": "dead", "hang": "hang"}.get(st, st)

    def stop(self):
        if os.environ.get("KEEP_LOG") and self.inst.dir:
            try:
                shutil.copy(os.path.join(self.inst.dir, self.inst.log_name),
                            os.environ["KEEP_LOG"])
            except OSError:
                pass
        self.inst.stop()


def run_seed(comp, seed, outdir):
    name = os.path.relpath(seed, os.path.dirname(os.path.dirname(seed))).replace("/", "__")
    res = os.path.join(outdir, name + ".result")
    trace = os.path.join(outdir, name + ".trace")
    if os.path.exists(res):
        os.unlink(res)
    t0 = time.time()
    with open(trace, "w") as tf:
        try:
            cp = subprocess.run([comp.spec.client, "--trace", "--result", res, seed], env=comp.env,
                                stdout=tf, stderr=subprocess.STDOUT, timeout=20)
            rc = cp.returncode
        except subprocess.TimeoutExpired:
            rc = "client_timeout"
    el = time.time() - t0
    r = None
    try:
        r = json.loads(open(res).readline())
    except Exception:
        pass
    st = comp.alive()
    return name, rc, r, st, el, trace


def expect_check(seed, trace):
    exp = []
    for line in open(seed):
        if line.startswith("# expect:"):
            exp = line.split(":", 1)[1].split()
    if not exp:
        return []
    text = open(trace, errors="replace").read()
    missing = []
    for e in exp:
        iface, ev = e.split(".")
        # accept "iface.event", "iface@id.event", "iface#id.event", or "name.event" where name has iface
        if not re.search(re.escape(iface) + r"[^\s.]*\.\s*" + re.escape(ev) + r"\b", text) and \
           not re.search(r"\b" + re.escape(ev) + r"\b.*" + re.escape(iface), text) and \
           not re.search(re.escape(iface) + r".*\b" + re.escape(ev) + r"\b", text):
            missing.append(e)
    return missing


def main():
    global SPEC
    ap = argparse.ArgumentParser()
    TargetSpec.add_args(ap)
    ap.add_argument("--mode", default="fresh")
    ap.add_argument("--out", default="/tmp/wlfz-seed-val")
    ap.add_argument("seeds", nargs="+")
    a = ap.parse_args()
    SPEC = TargetSpec.from_args(a)
    os.makedirs(a.out, exist_ok=True)
    summ = open(os.path.join(a.out, f"summary-{a.mode}.jsonl"), "w")
    comp = None
    for seed in a.seeds:
        if comp is None or a.mode == "fresh":
            if comp:
                comp.stop()
            comp = Compositor()
        name, rc, r, st, el, trace = run_seed(comp, seed, a.out)
        rec = {"seed": seed, "rc": rc, "compositor": st, "elapsed": round(el, 2)}
        if r:
            rec["protocol_errors"] = [(e.get("client"), e.get("op_index"), e.get("interface"), e.get("code"),
                                       e.get("message")) for e in r.get("protocol_errors", [])]
            rec["skipped"] = r.get("skipped", [])
            rec["degraded"] = r.get("degraded", [])
            rec["ops"] = f'{r.get("ops_executed")}/{r.get("ops_total")}'
            rec["timeout"] = r.get("timeout")
        else:
            rec["no_result"] = True
        try:
            rec["missing_expect"] = expect_check(seed, trace)
        except Exception as e:
            rec["missing_expect"] = ["?" + str(e)]
        if st != "ok":
            rec["compositor_log"] = comp.logtail(60)
            comp.stop()
            comp = None
        summ.write(json.dumps(rec) + "\n")
        summ.flush()
        flag = "" if st == "ok" else "  <<<<<< COMPOSITOR " + st
        print(f"{name}: rc={rc} compositor={st} perr={len(rec.get('protocol_errors', []))} "
              f"skip={len(rec.get('skipped', []))} deg={len(rec.get('degraded', []))} "
              f"miss={rec.get('missing_expect')} {el:.1f}s{flag}", flush=True)
    if comp:
        comp.stop()


if __name__ == "__main__":
    main()

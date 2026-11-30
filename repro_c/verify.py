#!/usr/bin/env python3
"""verify.py <casedir> --target T [--build B | --root P | --compositor CMD]
          [--retries 5] [--worker-id 100]

Cold-boot a fresh compositor via the harness, run the case's compiled ./repro
with the compositor's client environment, settle, and read status(). A case
reproduces iff a freshly booted compositor shows the same crash signature
(stack_sig). The top-2 frames matching with a differing 3rd frame is
accepted with a note. Writes <casedir>/repro_c.json.
"""
import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from harness.instance import StartError  # noqa: E402
from harness.targetspec import TargetSpec  # noqa: E402


def sig_match(expected, got):
    """(matched, note). Full match, or top-2 with differing 3rd."""
    if not expected or not got:
        return False, ""
    if expected == got:
        return True, ""
    e, g = expected.split("|"), got.split("|")
    if len(e) >= 2 and len(g) >= 2 and e[:2] == g[:2]:
        return True, "top-2 frames match; 3rd differs (expected %r, got %r)" % (
            e[2] if len(e) > 2 else "", g[2] if len(g) > 2 else "")
    return False, ""


def one_run(spec, casedir, worker_id, boot_timeout, run_timeout, settle_timeout):
    inst = spec.instance(worker_id=worker_id, coverage=False)
    res = {"status": None, "repro_rc": None, "boot_error": None, "run_error": None}
    try:
        inst.start(timeout=boot_timeout)
    except StartError as e:
        res["boot_error"] = str(e)[-2000:]
        return res
    try:
        env = dict(os.environ)
        env.update(inst.env())
        try:
            p = subprocess.run([os.path.join(casedir, "repro")], cwd=casedir, env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=run_timeout)
            res["repro_rc"] = p.returncode
        except subprocess.TimeoutExpired:
            res["run_error"] = "repro timed out after %ss" % run_timeout
        st = inst.status()
        if st is None and inst.settle(timeout=settle_timeout) != "ok":
            st = inst.status()
        res["status"] = st
    finally:
        inst.stop()
    return res


def verify(casedir, spec, retries=5, worker_id=100,
           boot_timeout=15, run_timeout=60, settle_timeout=2.0):
    casedir = os.path.abspath(casedir)
    repro = json.load(open(os.path.join(casedir, "repro.json")))
    expected = repro.get("stack_sig")
    out = {"hash": os.path.basename(casedir), "target": spec.label(), "compiled": False,
           "reproduced": False, "expected_stack_sig": expected,
           "got_stack_sig": None, "got_kind": None, "notes": []}

    # (re)build
    try:
        subprocess.run(["bash", os.path.join(HERE, "build.sh"), casedir],
                       env=dict(os.environ, WLFZ_TARGET=spec.target), check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out["compiled"] = os.path.exists(os.path.join(casedir, "repro"))
    except subprocess.CalledProcessError as e:
        out["notes"].append("build failed: " + (e.output or b"").decode(errors="replace")[-1500:])
        with open(os.path.join(casedir, "repro_c.json"), "w") as f:
            json.dump(out, f, indent=1)
        return out
    if not out["compiled"]:
        out["notes"].append("build produced no ./repro binary")
        with open(os.path.join(casedir, "repro_c.json"), "w") as f:
            json.dump(out, f, indent=1)
        return out

    last = None
    for attempt in range(1, retries + 1):
        r = one_run(spec, casedir, worker_id + attempt, boot_timeout, run_timeout, settle_timeout)
        last = r
        if r["boot_error"]:
            out["notes"].append("attempt %d: boot error: %s" % (attempt, r["boot_error"][-200:]))
            continue
        st = r["status"]
        if st is None:
            out["notes"].append("attempt %d: no crash (repro rc=%s%s)"
                                % (attempt, r["repro_rc"],
                                   "; " + r["run_error"] if r["run_error"] else ""))
            continue
        got = st.get("stack_sig")
        out["got_stack_sig"] = got
        out["got_kind"] = st.get("kind")
        matched, note = sig_match(expected, got)
        if note:
            out["notes"].append(note)
        if matched:
            out["reproduced"] = True
            out["notes"].append("reproduced on attempt %d (kind=%s)" % (attempt, st.get("kind")))
            break
        out["notes"].append("attempt %d: crashed but signature differs (kind=%s, sig=%s, summary=%s)"
                            % (attempt, st.get("kind"), got, (st.get("summary") or "")[:80]))
        # keep retrying: a use-after-free can surface as hang vs crash and the
        # top frames may still line up on a later attempt.

    if last and last.get("status"):
        out["got_summary"] = (last["status"].get("summary") or "")[:200]
    with open(os.path.join(casedir, "repro_c.json"), "w") as f:
        json.dump(out, f, indent=1)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("casedir")
    TargetSpec.add_args(ap)
    ap.add_argument("--retries", type=int, default=5)
    ap.add_argument("--worker-id", type=int, default=100)
    ap.add_argument("--run-timeout", type=int, default=60)
    a = ap.parse_args()
    spec = TargetSpec.from_args(a)
    rp = os.path.join(a.casedir, "repro.json")
    if not (a.target or a.build or a.root or a.compositor) and os.path.exists(rp):
        # the compositor the case was recorded on
        t = json.load(open(rp)).get("target_spec")
        if isinstance(t, dict):
            spec = TargetSpec(**dict(t, client=a.client or t.get("client")))
    out = verify(a.casedir, spec, retries=a.retries, worker_id=a.worker_id,
                 run_timeout=a.run_timeout)
    print(json.dumps(out, indent=1))
    return 0 if out["reproduced"] else 1


if __name__ == "__main__":
    sys.exit(main())

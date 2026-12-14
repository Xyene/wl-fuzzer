#!/usr/bin/env python3
"""Repro unit: a fresh compositor + an ordered list of programs.

  harness/repro.py --target T [--build B | --root P | --compositor CMD]
                   [--ubsan-nonfatal] [--json OUT] P1.wlfz [P2.wlfz ...]

Boots a fresh compositor, runs each program with wlfz-client (one client process
per program, in order), settles after each, stops at the first crash/hang
and prints {"crashed": bool, "status": <status() dict or null>, "client": [...]}.
--ubsan-nonfatal: UBSan halt_on_error=0; recoverable UBSan reports do not end
the run, they are listed in "ubsan_sites" (one entry per source location).
--state-checks CHECKS: run the target's state checks (e.g. sway's
targets/sway/statecheck.py) at each program's checkpoint, with its windows
still mapped, and after it; violations are listed in "state". Input the
client saw while another client's session lock was in effect is listed
there too (phase "client", "lock:leak(EVENT)").
--exit-report: stop the compositor normally at the end and classify an ASan
report it writes while exiting ("exit_status").
Exit code: 0 = no crash, 1 = crash/hang (or a state violation or exit
report when asked for), 2 = usage / compositor failed to boot.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from harness import checkpoint  # noqa: E402
from harness.instance import StartError  # noqa: E402
from harness.targetspec import TargetSpec  # noqa: E402
import targets  # noqa: E402


def run_program(inst, client, prog, timeout, trace, keep_stderr, on_checkpoint=None):
    fd, res_path = tempfile.mkstemp(prefix="wlfz-res-", suffix=".jsonl", dir=inst.dir)
    os.close(fd)
    argv = [client, "--result", res_path] + (["--trace"] if trace else []) + [prog]
    env = dict(os.environ)
    env.update(inst.env())
    t0 = time.monotonic()
    entry = {"program": prog, "exit_code": None, "client_timeout": False}
    if on_checkpoint is not None:
        argv.insert(1, "--checkpoint")
        rc, stderr = checkpoint.run_client(argv, env, timeout, on_checkpoint,
                                           keep_stderr=True)
        entry["exit_code"] = rc
        entry["client_timeout"] = rc is None
    else:
        try:
            r = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                               timeout=timeout)
            entry["exit_code"] = r.returncode
            stderr = r.stderr
        except subprocess.TimeoutExpired as e:
            entry["client_timeout"] = True
            stderr = e.stderr or b""
    entry["elapsed_ms"] = int((time.monotonic() - t0) * 1000)
    if keep_stderr or trace:
        entry["stderr"] = stderr.decode("utf-8", "replace")[-16384:]
    results = []
    try:
        with open(res_path) as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        results.append(json.loads(line))
                    except ValueError:
                        results.append({"unparsed": line[:500]})
    except OSError:
        pass
    entry["result"] = results[0] if len(results) == 1 else (results or None)
    return entry


def repro(spec, programs, settle_timeout=2.0,
          client_timeout=10.0, worker_id=99, trace=False, keep_stderr=False,
          boot_timeout=15, keep_dir=False, ubsan_halt=True, state_checks=None,
          exit_report=False):
    client = spec.client
    out = {"crashed": False, "status": None, "client": [], "target": spec.label(),
           "ubsan_nonfatal": not ubsan_halt}
    if spec.renderer is not None:
        out["renderer"] = spec.renderer
    if not ubsan_halt:
        out["ubsan_sites"] = []
    if state_checks:
        out["state"] = []
    inst = spec.instance(worker_id=worker_id, coverage=False,
                         keep_dir=keep_dir, ubsan_halt=ubsan_halt)
    inst.collect_exit = exit_report
    names = getattr(targets.load(spec.target), "state_check_names", None) \
        if state_checks else None
    client_checks = (None if names is None else names(state_checks)) if state_checks else None

    def check(phase):
        v = checkpoint.violations(inst, phase, state_checks)
        if v:
            out["state"].append({"program_index": len(out["client"]), "phase": phase,
                                 "violations": v,
                                 "state": getattr(inst, "last_state", None)})
        return inst.checkpoint_cmd() if phase == "checkpoint" and hasattr(inst, "checkpoint_cmd") else ""
    try:
        inst.start(timeout=boot_timeout)
    except StartError as e:
        out["boot_error"] = str(e)[-4000:]
        return out, 2
    try:
        for prog in programs:
            # target hooks between programs, as the engine's backend runs them
            if hasattr(inst, "before_program"):
                inst.before_program()
            if hasattr(inst, "before_client"):
                inst.before_client([prog], replay=True)
            entry = run_program(inst, client, prog, client_timeout, trace, keep_stderr,
                                (lambda _i: check("checkpoint")) if state_checks else None)
            if hasattr(inst, "program_done"):
                inst.program_done([prog])
            entry["settle"] = inst.settle(timeout=settle_timeout)
            res = entry.get("result")
            leaks = checkpoint.client_violations(res, client_checks) if state_checks else []
            if state_checks and res and hasattr(inst, "client_state_check"):
                leaks = sorted(set(leaks) | set(inst.client_state_check(res, state_checks)))
            if state_checks and leaks:
                out["state"].append({"program_index": len(out["client"]), "phase": "client",
                                     "violations": leaks})
            if state_checks and entry["settle"] == "ok" and inst.status() is None:
                check("post")
            out["client"].append(entry)
            if not ubsan_halt:
                for site in inst.ubsan_scan():
                    site.pop("report", None)
                    site["program_index"] = len(out["client"]) - 1
                    out["ubsan_sites"].append(site)
            if entry["settle"] != "ok":
                break
        st = inst.status()
        if st is None and inst.settle(timeout=settle_timeout) != "ok":
            st = inst.status()
        out["status"] = st
        out["crashed"] = st is not None
        if not ubsan_halt:
            for site in inst.ubsan_scan(final=True):
                site.pop("report", None)
                site["program_index"] = len(out["client"]) - 1
                out["ubsan_sites"].append(site)
        if keep_dir:
            out["instance_dir"] = inst.dir
    finally:
        inst.stop()
    bad = out["crashed"]
    if exit_report:
        st = inst.exit_status
        out["exit_status"] = st
        bad = bad or st is not None
    if state_checks:
        bad = bad or bool(out["state"])
    return out, (1 if bad else 0)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    TargetSpec.add_args(ap)
    ap.add_argument("--json", help="also write the result object to this file")
    ap.add_argument("--settle-timeout", type=float, default=2.0)
    ap.add_argument("--client-timeout", type=float, default=10.0)
    ap.add_argument("--worker-id", type=int, default=99)
    ap.add_argument("--trace", action="store_true", help="pass --trace, keep client stderr")
    ap.add_argument("--keep-dir", action="store_true", help="keep the instance dir (logs)")
    ap.add_argument("--ubsan-nonfatal", action="store_true",
                    help="UBSan halt_on_error=0; report UBSan sites instead of crashing")
    ap.add_argument("--state-checks", metavar="CHECKS",
                    help="run the target's state checks (names, or default/all)")
    ap.add_argument("--exit-report", action="store_true",
                    help="classify an ASan report written while the compositor exits")
    ap.add_argument("programs", nargs="+")
    a = ap.parse_args()
    spec = TargetSpec.from_args(a)
    if not os.access(spec.client, os.X_OK):
        print("client not found / not executable: " + spec.client, file=sys.stderr)
        return 2
    progs = [os.path.abspath(p) for p in a.programs]
    out, rc = repro(spec, progs, settle_timeout=a.settle_timeout,
                    client_timeout=a.client_timeout, worker_id=a.worker_id,
                    trace=a.trace, keep_dir=a.keep_dir, ubsan_halt=not a.ubsan_nonfatal,
                    state_checks=a.state_checks, exit_report=a.exit_report)
    s = json.dumps(out, indent=1)
    if a.json:
        with open(a.json, "w") as f:
            f.write(s + "\n")
    print(s)
    return rc


if __name__ == "__main__":
    sys.exit(main())

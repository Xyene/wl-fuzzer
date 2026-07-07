#!/usr/bin/env python3
"""Repro unit: a fresh compositor + an ordered list of programs.

  harness/repro.py --target T [--build B | --root P | --compositor CMD]
                   [--ubsan-nonfatal] [--json OUT] P1.wlfz [P2.wlfz ...]

Boots a fresh compositor, runs each program with wlfz-client (one client process
per program, in order), settles after each, stops at the first crash/hang
and prints {"crashed": bool, "status": <status() dict or null>, "client": [...]}.
--ubsan-nonfatal: UBSan halt_on_error=0; recoverable UBSan reports do not end
the run, they are listed in "ubsan_sites" (one entry per source location).
Exit code: 0 = no crash, 1 = crash/hang, 2 = usage / compositor failed to boot.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from harness.instance import StartError  # noqa: E402
from harness.targetspec import TargetSpec  # noqa: E402


def run_program(inst, client, prog, timeout, trace, keep_stderr):
    fd, res_path = tempfile.mkstemp(prefix="wlfz-res-", suffix=".jsonl", dir=inst.dir)
    os.close(fd)
    argv = [client, "--result", res_path] + (["--trace"] if trace else []) + [prog]
    env = dict(os.environ)
    env.update(inst.env())
    t0 = time.monotonic()
    entry = {"program": prog, "exit_code": None, "client_timeout": False}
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
          boot_timeout=15, keep_dir=False, ubsan_halt=True):
    client = spec.client
    out = {"crashed": False, "status": None, "client": [], "target": spec.label(),
           "ubsan_nonfatal": not ubsan_halt}
    if not ubsan_halt:
        out["ubsan_sites"] = []
    inst = spec.instance(worker_id=worker_id, coverage=False,
                         keep_dir=keep_dir, ubsan_halt=ubsan_halt)
    try:
        inst.start(timeout=boot_timeout)
    except StartError as e:
        out["boot_error"] = str(e)[-4000:]
        return out, 2
    try:
        for prog in programs:
            entry = run_program(inst, client, prog, client_timeout, trace, keep_stderr)
            entry["settle"] = inst.settle(timeout=settle_timeout)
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
    return out, (1 if out["crashed"] else 0)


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
    ap.add_argument("programs", nargs="+")
    a = ap.parse_args()
    spec = TargetSpec.from_args(a)
    if not os.access(spec.client, os.X_OK):
        print("client not found / not executable: " + spec.client, file=sys.stderr)
        return 2
    progs = [os.path.abspath(p) for p in a.programs]
    out, rc = repro(spec, progs, settle_timeout=a.settle_timeout,
                    client_timeout=a.client_timeout, worker_id=a.worker_id,
                    trace=a.trace, keep_dir=a.keep_dir, ubsan_halt=not a.ubsan_nonfatal)
    s = json.dumps(out, indent=1)
    if a.json:
        with open(a.json, "w") as f:
            f.write(s + "\n")
    print(s)
    return rc


if __name__ == "__main__":
    sys.exit(main())

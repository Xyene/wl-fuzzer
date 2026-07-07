#!/usr/bin/env python3
"""Run a command against a private, freshly booted compositor.

  harness/launch.py --target T [--build B | --root P | --compositor CMD] \
      [--no-sanitizers-halt] -- COMMAND [ARGS...]

The compositor's client environment (WAYLAND_DISPLAY, XDG_RUNTIME_DIR and
whatever the target adds) is exported to COMMAND, together with
WLFZ_COMPOSITOR_PID. The compositor is stopped when COMMAND exits; if it
died or hung meanwhile, its classified status is printed to stderr.
Exit code: COMMAND's, or 125 if the compositor failed to boot.
"""
import argparse
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from harness.instance import StartError  # noqa: E402
from harness.targetspec import TargetSpec  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    TargetSpec.add_args(ap)
    ap.add_argument("--boot-timeout", type=float, default=20)
    ap.add_argument("--keep-dir", action="store_true", help="keep the compositor's dir (logs)")
    ap.add_argument("command", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    cmd = a.command[1:] if a.command[:1] == ["--"] else a.command
    if not cmd:
        ap.error("no command")
    spec = TargetSpec.from_args(a)
    inst = spec.instance(worker_id=50, coverage=False, ubsan_halt=False, keep_dir=a.keep_dir)
    try:
        inst.start(timeout=a.boot_timeout)
    except StartError as e:
        print("launch: %s" % e, file=sys.stderr)
        return 125
    env = dict(os.environ)
    env.update(inst.env())
    env["WLFZ_COMPOSITOR_PID"] = str(inst.pid)
    try:
        rc = subprocess.call(cmd, env=env)
    finally:
        st = inst.status()
        if st is None and inst.alive() and inst.settle(timeout=2.0) != "ok":
            st = inst.status()
        if st is not None:
            print("launch: compositor %s: %s" % (st["kind"], json.dumps(
                {k: st[k] for k in ("summary", "stack_sig")})), file=sys.stderr)
        if a.keep_dir:
            print("launch: compositor dir %s" % inst.dir, file=sys.stderr)
        inst.stop()
    return rc


if __name__ == "__main__":
    sys.exit(main())

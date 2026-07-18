#!/usr/bin/env python3
"""Remove speculative `ack_configure u:$ev:...` ops that the compositor rejects.

Seeds are generated with an ack after every step that *may* produce a
configure. Acking a serial twice is a protocol error, so this runs each seed
on a fresh compositor and deletes the offending ack (the last $ev ack on the
erroring client at/before the error op) until the run is clean of
serial errors. Edits files in place.

Usage: fixacks.py --target T [--build B | --root P | --compositor CMD] SEED.wlfz...
"""
import argparse, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import validate  # noqa: E402

STABLE = int(os.environ.get("STABLE", "3"))  # consecutive clean runs required
SERIAL_ERR = re.compile(r"serial|configure", re.I)
ACK = re.compile(r"^req (\S+)\.ack_configure u:\$ev:")


def op_lines(lines):
    return [i for i, l in enumerate(lines) if l.strip() and not l.lstrip().startswith("#")]


def client_of(lines, ops, upto):
    """map name -> client by scanning bind/new: tokens (rough)."""
    owner = {}
    for i in ops[:upto + 1]:
        t = lines[i].split()
        if t[0] in ("bind", "bind!"):
            owner[t[2]] = t[1]
        elif t[0] == "req":
            obj = t[1].split(".")[0]
            c = owner.get(obj)
            for a in t[2:]:
                if a.startswith("new:"):
                    owner[a.split(":")[1]] = c
    return owner


def fix(seed, outdir, max_iter=80):
    removed = 0
    clean = 0
    for _ in range(max_iter):
        comp = validate.Compositor()
        try:
            name, rc, r, st, el, trace = validate.run_seed(comp, seed, outdir)
        finally:
            comp.stop()
        if not r:
            return removed, f"no result rc={rc}"
        errs = [e for e in r.get("protocol_errors", []) if SERIAL_ERR.search(e.get("message") or "")
                and "already been configured" not in (e.get("message") or "")]
        # an error followed by ECONNRESET is lost client-side: treat as a candidate
        if not errs and not r.get("protocol_errors"):
            errs = [dict(e, message="lost") for e in r.get("client_dead", [])
                    if "reset" in (e.get("error") or "").lower()]
        if not errs:
            if r.get("protocol_errors"):
                return removed, "other_errors"
            clean += 1
            if clean >= STABLE:
                return removed, "ok"
            continue
        clean = 0
        e = errs[0]
        lines = open(seed).read().split("\n")
        ops = op_lines(lines)
        k = min(e["op_index"], len(ops) - 1)
        owner = client_of(lines, ops, k)
        victim = None
        for j in range(k, -1, -1):
            m = ACK.match(lines[ops[j]])
            if m and owner.get(m.group(1), e["client"]) == e["client"]:
                victim = ops[j]
                break
        if victim is None:
            return removed, f"unfixable: {e}"
        del lines[victim]
        open(seed, "w").write("\n".join(lines))
        removed += 1
    return removed, "max_iter"


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    validate.TargetSpec.add_args(ap)
    ap.add_argument("seeds", nargs="+")
    a = ap.parse_args()
    validate.SPEC = validate.TargetSpec.from_args(a)
    out = "/tmp/wlfz-fixacks"
    os.makedirs(out, exist_ok=True)
    for s in a.seeds:
        n, status = fix(s, out)
        print(f"{s}: removed={n} {status}", flush=True)

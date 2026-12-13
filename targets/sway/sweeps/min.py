#!/usr/bin/env python3
"""Minimize one sweep program by lines, keeping a signal from run.py.

  min.py --root PREFIX --out DIR --match KIND:SUBSTR [--confirm 3] PROG

KIND is crash, exit, ubsan, tree, proto or kbd (the bucket kinds of run.py
--summarize; kbd runs the candidates with run.py --kbd); a candidate is kept when one of its signals of that kind
contains SUBSTR (for crashes: "KIND STACK_SIG", for UBSan sites:
"LOC STACK_SIG"). Uses engine/ddmin.py with run.py's runner, so the
instance and bindings are the sweep's. Writes DIR/min.wlfz, DIR/min.json
(the confirming runs) and DIR/min.log.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, REPO)
sys.path.insert(0, HERE)
from engine.ddmin import ddmin  # noqa: E402
import run as R  # noqa: E402


def signals(res):
    out = []
    st = res.get("status")
    if st:
        out.append(("crash", "%s %s" % (st.get("kind"), st.get("stack_sig"))))
    er = res.get("exit_report")
    if er:
        out.append(("exit", "%s %s" % (er.get("kind"), er.get("stack_sig"))))
    for s in res.get("ubsan") or []:
        out.append(("ubsan", "%s %s" % (s.get("loc"), s.get("stack_sig"))))
    for t in res.get("tree") or []:
        out.append(("tree", t))
    for t in res.get("kbd") or []:
        out.append(("kbd", t))
    for p in res.get("proto") or []:
        out.append(("proto", p))
    return out


def matches(res, kind, sub):
    return any(k == kind and sub in v for k, v in signals(res))


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--match", required=True)
    ap.add_argument("--client", default=os.path.join(REPO, "client", "build", "wlfz-client"))
    ap.add_argument("--wid", type=int, default=790)
    ap.add_argument("--confirm", type=int, default=3)
    ap.add_argument("prog")
    a = ap.parse_args()
    kind, sub = a.match.split(":", 1)
    os.makedirs(a.out, exist_ok=True)
    log = open(os.path.join(a.out, "min.log"), "a")
    lines = [l for l in open(a.prog) if l.strip() and not l.startswith("#")]
    n = [0]

    def run(sub_lines):
        n[0] += 1
        p = os.path.join(a.out, "cand.wlfz")
        with open(p, "w") as f:
            f.write("# wlfz v1\n" + "".join(sub_lines))
        res = R.run_one(a.root, a.client, [p], a.wid, kbd=kind == "kbd")
        return res

    def pred(idx):
        res = run([lines[i] for i in idx])
        ok = matches(res, kind, sub)
        log.write("%d %s %d\n" % (n[0], ok, len(idx)))
        log.flush()
        return ok

    full = list(range(len(lines)))
    if not pred(full):
        print("no repro of %s on the full program" % a.match)
        return 1
    keep = ddmin(full, pred)
    final = [lines[i] for i in keep]
    out = os.path.join(a.out, "min.wlfz")
    with open(out, "w") as f:
        f.write("# wlfz v1\n# minimized from %s, keeps %s\n" % (os.path.basename(a.prog), a.match)
                + "".join(final))
    conf = []
    for _ in range(a.confirm):
        res = R.run_one(a.root, a.client, [out], a.wid, kbd=kind == "kbd")
        conf.append(res)
    hits = sum(matches(r, kind, sub) for r in conf)
    with open(os.path.join(a.out, "min.json"), "w") as f:
        json.dump(conf, f, indent=1)
    print("DONE lines %d -> %d, confirm %d/%d, runs %d" % (len(lines), len(final), hits,
                                                        a.confirm, n[0]))
    return 0


if __name__ == "__main__":
    sys.exit(main())

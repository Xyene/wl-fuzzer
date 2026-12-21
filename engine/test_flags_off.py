#!/usr/bin/env python3
"""Generated programs with the newer generator flags off are the programs
generated before those flags existed: hashes of protogen snippets of
every kind, ctlgen commands and whole mutation chains (x11, upload, txn
and proto mutators together), pinned when `--x11-xfer` was added. A
change here changes what a running campaign generates; if it is meant,
update the hashes and say so in the commit."""
import hashlib
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.append(REPO)

from wlfz import Program  # noqa: E402
from model import Model  # noqa: E402
from mutate import Mutator, Ctl  # noqa: E402
from protogen import ProtoGen  # noqa: E402
from x11gen import X11Gen  # noqa: E402
from txngen import TxnGen  # noqa: E402
from bufgen import UploadFailGen  # noqa: E402
import targets  # noqa: E402
from targets.sway import protocmds  # noqa: E402

PINNED = {
    "ctlgen": "71da4dd10547a109",
    "m_proto": "655add0f5675b489",
    "mut:c3": "0df11e7c1eaa52e3",
    "mut:plain": "edfd7ad6e08bf716",
    "proto:dnd": "38421cc27f08e037",
    "proto:fixes": "4692309fac5c043f",
    "proto:kinds": "7d979a85a0af2c0a",
    "proto:outmgr": "c5d795efde0600c1",
    "proto:scopy": "efdf180e74027b34",
    "proto:secctx": "d58ab729a20fef42",
    "proto:shmfd": "704e6eede3957172",
    "proto:tabcur": "8dd918f775923426",
    "proto:vkmap": "4431b1e3fe56526d",
    "proto:wlr_hotplug": "0abd8101d6a5284e",
    "proto:wlr_mgr": "52ae59e3b928037b",
    "proto:wlr_out": "b63efc07ac39b3f1",
    "proto:wlr_seat": "f70f5039564cc749",
    "proto:wlsel": "a60f9db9802be8b6",
    "proto:xdnd": "d478dac5af1340e6",
    "proto:xsel": "9aa58cb1e352e507",
}

T = targets.load("sway")
GL = {}
for ln in open(os.path.join(REPO, "targets", "sway", "globals.txt")):
    p = ln.split()
    if len(p) == 2:
        GL[p[0]] = int(p[1])
MODEL = Model.load(os.path.join(HERE, "testdata_protocols.json"))
BASE = ("# wlfz v1\nconnect c0\nbind c0 comp wl_compositor 6\n"
        "req comp.create_surface new:s\nroundtrip c0\nx11 connect x0\n")
FAIL = 0


def H(texts):
    return hashlib.sha256("\x00".join(texts).encode()).hexdigest()[:16]


def proto(gl, **kw):
    # kill only matters with xfer: off, it must change nothing
    return ProtoGen(weight=3, globals=gl, input=protocmds.cmd, x11=True, **kw)


def hashes(**kw):
    out = {}
    g = proto(GL, **kw)
    for kind, _ in g.kinds():
        texts = []
        for seed in range(200):
            lines = g.snippet(random.Random(seed), kind, "p0_", ["c1", "c2", "c3"], ["x2", "x3"])
            texts.append("\n".join(l.render() for l in lines))
        out["proto:" + kind] = H(texts)
    out["proto:kinds"] = H([k for k, _ in g.kinds()])
    out["ctlgen"] = H([T.ctl_gen(random.Random(seed)) for seed in range(400)])

    def mut(seed, x11flags):
        ctl = Ctl(allow=targets.ctl_policy_regexes(T), samples=T.ctl_samples(), gen=T.ctl_gen,
                  gen_ratio=0.85, weight=14, chain_max=getattr(T, "CTL_CHAIN_MAX", 1))
        m = Mutator(MODEL, ctl, rng=random.Random(seed), x11=X11Gen(6, **x11flags),
                    upload=UploadFailGen(weight=4, globals=MODEL.globals),
                    txn=TxnGen(weight=1, cmds=getattr(T, "txn_ctl", None),
                               wait_budget=Mutator.MAX_WAIT_MS),
                    proto=proto(MODEL.globals, **kw))
        p = Program.parse(BASE)
        for _ in range(40):
            p = m.mutate(p)
        return p.serialize()
    out["mut:plain"] = H([mut(s, {}) for s in range(120)])
    out["mut:c3"] = H([mut(s, {"input": True, "kill": True, "structure": True})
                       for s in range(120)])
    texts = []
    for seed in range(200):
        m = Mutator(MODEL, rng=random.Random(seed), proto=proto(GL, **kw))
        p = Program.parse("# wlfz v1\nconnect c0\nx11 connect x0\n")
        m.m_proto(p)
        m.m_proto(p)
        texts.append(p.serialize())
    out["m_proto"] = H(texts)
    return out


def main():
    global FAIL
    for kw in ({}, {"xfer": False, "kill": True}):
        got = hashes(**kw)
        for k in sorted(set(PINNED) | set(got)):
            ok = got.get(k) == PINNED.get(k)
            FAIL += not ok
            print("%s %s %s%s" % ("ok  " if ok else "FAIL", k, kw or "",
                                  "" if ok else "  %s != pinned %s" % (got.get(k), PINNED.get(k))))
    # and the flag does change what is generated
    on = hashes(xfer=True)
    ok = on["m_proto"] != PINNED["m_proto"] and on["proto:kinds"] != PINNED["proto:kinds"]
    FAIL += not ok
    print("%s xfer on: new kinds in the mix" % ("ok  " if ok else "FAIL"))
    print("%d failed" % FAIL)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())

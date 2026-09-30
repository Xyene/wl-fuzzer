#!/usr/bin/env python3
"""Self-fuzz wlfz-client: random + mutated programs against a compositor,
using the ASan/UBSan client build (make asan). Any client crash, sanitizer
report, exit 4 or unexpected exit code is a client bug (saved under
OUT/client_bugs). Compositor deaths and hangs are findings about the
compositor, saved under OUT/compositor_findings.

  tools/selffuzz.py --target T [--build B | --compositor CMD] --duration 600 --out DIR
"""
import argparse
import glob
import json
import os
import random
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)
from harness.targetspec import TargetSpec  # noqa: E402

PROTO = json.load(open(os.path.join(HERE, "build", "protocols.json")))
IFACES = PROTO["interfaces"]
GLOBALS = PROTO["globals"]
INTS = [0, 1, -1, 2, 3, 7, 8, 16, 64, 255, 256, 4096, 65535, 65536, 0x7fffffff, -0x80000000,
        0xffffffff, 0x80000000, 1280, 800, -100, 100000]
FDS = ["h:shm:4096", "h:shm:65536:aa", "h:shm:0", "h:shm_ro:4096", "h:keymap", "h:devnull",
       "h:pipe_r", "h:pipe_w", "h:closed", "h:listen_sock", "h:shm:16777216", "h:pipe_w_slow"]
CTL = []   # the target's ctl samples, filled in main(); plus random strings
GARBAGE_CHARS = "\"\\:#$@!. \t,;[]{}()xX0123456789abcdefghijklmnopqrstuvwxyz_-+\x01\x7f\xc3\xa9"


def rstr(r):
    k = r.random()
    if k < 0.3:
        return 's:"%s"' % r.choice(["", "a", "wlfz", "text/plain", "WLFZ_PLANTED_P0", "x" * 300])
    if k < 0.5:
        return 's:"%s"' % "".join(r.choice(["\\n", "\\x00", "\\\\", "\\\"", "\\xff", "é", "a", " "])
                                  for _ in range(r.randint(0, 20)))
    if k < 0.6:
        return "s:null"
    if k < 0.7:
        return "s:$ev:%s.%s.%d" % (r.choice(["seat", "top", "xs", "c0_registry"]),
                                   r.choice(["name", "global", "configure"]), r.randint(0, 3))
    return "s:" + "".join(r.choice("abc_xyz") for _ in range(r.randint(1, 8)))


def rnum(r, pfx):
    k = r.random()
    if k < 0.1:
        return pfx + ":$serial"
    if k < 0.15:
        return pfx + r.choice([":$ev:", ":$ev!:"]) + "%s.%s.%d" % (r.choice(["xs", "top", "c0_registry", "seat"]),
                                        r.choice(["configure", "global", "capabilities"]),
                                        r.randint(0, 3))
    if k < 0.17:
        return pfx + ":$keymap_size"
    if pfx == "f":
        return "f:%s" % r.choice(["0", "1.5", "-2.25", "1e9", "-1e9", "nan", "inf", "0.00390625",
                                  str(r.uniform(-5000, 5000))])
    v = r.choice(INTS) if r.random() < 0.7 else r.randint(-1000, 5000)
    if pfx == "u" and v < 0 and r.random() < 0.5:
        v &= 0xffffffff
    return "%s:%d" % (pfx, v)


class Gen:
    def __init__(self, r):
        self.r = r
        self.objs = []          # (name, client, iface, version)
        self.n = 0
        self.lines = ["# wlfz v1"]
        self.clients = set()

    def name(self):
        self.n += 1
        return "o%d" % self.n

    def arg(self, a, client, wrong):
        r = self.r
        t = a["type"]
        if wrong and r.random() < 0.5:
            t = r.choice(["int", "uint", "fixed", "string", "object", "new_id", "array", "fd"])
        if t in ("int", "uint"):
            return rnum(r, "i" if t == "int" else "u")
        if t == "fixed":
            return rnum(r, "f")
        if t == "string":
            return rstr(r)
        if t == "array":
            return "a:" + "".join(r.choice("0123456789abcdef") for _ in range(2 * r.randint(0, 40)))
        if t == "fd":
            return r.choice(FDS)
        if t == "object":
            k = r.random()
            if k < 0.1:
                return "o:null"
            if k < 0.15:
                return "o:#%d" % r.choice([0, 1, 2, 3, 99, 0xff000000, 0xffffffff])
            if k < 0.2:
                return "o:$new:%s:%d" % (r.choice(list(IFACES)), r.randint(0, 2))
            if k < 0.25:
                return "o:" + r.choice(["c%d_display" % client, "c%d_registry" % client,
                                        "c%d_wl_data_offer_0" % client, "wl_callback_0",
                                        "c%d_ext_foreign_toplevel_handle_v1_0" % client])
            cand = [o for o in self.objs if o[1] == client and
                    (a.get("interface") in (None, o[2]) or r.random() < 0.1)]
            if not cand:
                cand = self.objs
            return "o:" + (r.choice(cand)[0] if cand else "ghost")
        if t == "new_id":
            nm = self.name()
            if a.get("interface"):
                self.objs.append((nm, client, a["interface"], 1))
                return "new:" + nm
            ifn = r.choice(list(GLOBALS) if r.random() < 0.8 else list(IFACES))
            ver = r.randint(0, IFACES[ifn]["version"] + 1)
            self.objs.append((nm, client, ifn, ver))
            return "new:%s:%s:%d" % (nm, ifn, ver)
        return "u:0"

    def step(self):
        r = self.r
        live = sorted(self.clients)
        k = r.random()
        if not live or k < 0.03:
            c = r.randint(0, 3)
            self.lines.append("connect c%d" % c)
            self.clients.add(c)
            return
        c = r.choice(live)
        if k < 0.20:
            ifn = r.choice(list(GLOBALS))
            nm = self.name()
            ver = r.randint(0, GLOBALS[ifn] + 2) if r.random() < 0.3 else GLOBALS[ifn]
            bang = "!" if r.random() < 0.1 else ""
            at = "@%d" % r.randint(0, 2) if r.random() < 0.1 else ""
            self.lines.append("bind%s c%d %s %s%s %d" % (bang, c, nm, ifn, at, ver))
            self.objs.append((nm, c, ifn, min(ver, GLOBALS[ifn]) if not bang else ver))
            return
        if k < 0.70 and self.objs:
            o = r.choice(self.objs)
            reqs = IFACES[o[2]]["requests"]
            if not reqs:
                return
            q = r.choice(reqs)
            wrong = r.random() < 0.1
            args = [self.arg(a, o[1], wrong) for a in q["args"]]
            if wrong and r.random() < 0.3:
                if args and r.random() < 0.5:
                    args.pop(r.randrange(len(args)))
                else:
                    args.append(self.arg({"type": "uint"}, o[1], False))
            if r.random() < 0.12:
                op = r.choice([q["opcode"], r.randint(0, len(reqs) + 2)])
                self.lines.append("rawreq %s %d %s" % (o[0], op, " ".join(args)))
            else:
                self.lines.append("req %s.%s %s" % (o[0], q["name"], " ".join(args)))
            if q["type"] == "destructor" and r.random() < 0.7:
                self.objs = [x for x in self.objs if x[0] != o[0]]
            return
        if k < 0.80:
            self.lines.append("roundtrip c%d" % c)
            return
        if k < 0.85:
            self.lines.append("dispatch c%d" % c)
            return
        if k < 0.88:
            q = r.random()
            self.lines.append("drain" if q < 0.1 else "xfercheck" if q < 0.12 else
                              "wait %d" % r.choice([0, 1, 5, 20]))
            return
        if k < 0.92:
            cmd = r.choice(CTL) if CTL and r.random() < 0.8 else \
                "".join(r.choice(GARBAGE_CHARS) for _ in range(r.randint(0, 20)))
            cmd = cmd.replace("\\", "\\\\").replace('"', '\\"')
            self.lines.append('ctl "%s"' % cmd)
            return
        if k < 0.94:
            n = r.randint(0, 40)
            self.lines.append("raw c%d %s" % (c, "".join(r.choice("0123456789abcdef")
                                                        for _ in range(2 * n)) or "00"))
            return
        if k < 0.96:
            self.lines.append("disconnect c%d" % c)
            self.clients.discard(c)
            self.objs = [x for x in self.objs if x[1] != c]
            return
        self.lines.append("roundtrip c%d" % c)


def gen_program(r):
    g = Gen(r)
    g.lines.append("connect c0")
    g.clients.add(0)
    for _ in range(r.randint(5, 80)):
        g.step()
    return "\n".join(g.lines) + "\n"


def mutate(r, text):
    lines = text.split("\n")
    for _ in range(r.randint(1, 6)):
        k = r.random()
        if not lines:
            lines = ["connect c0"]
        i = r.randrange(len(lines))
        if k < 0.2:
            lines.pop(i)
        elif k < 0.35:
            lines.insert(i, lines[r.randrange(len(lines))])
        elif k < 0.5:
            j = r.randrange(len(lines))
            lines[i], lines[j] = lines[j], lines[i]
        elif k < 0.75:
            toks = lines[i].split(" ")
            t = r.randrange(len(toks))
            tok = toks[t]
            m = r.random()
            if m < 0.3 and tok:
                p = r.randrange(len(tok))
                tok = tok[:p] + r.choice(GARBAGE_CHARS) + tok[p + 1:]
            elif m < 0.5:
                tok = tok[:r.randint(0, len(tok))]
            elif m < 0.7 and ":" in tok:
                tok = r.choice("iufsaoh") + tok[tok.index(":"):]
            else:
                tok = r.choice(["i:-1", "u:4294967295", "s:null", "o:null", "o:#1", "a:",
                                "h:closed", "new:x", "new:y:wl_seat:99", "f:1e300",
                                "u:$ev:x.y.99", "o:$new:wl_data_offer:0", '"', "\\", "#",
                                "u:$ev!:xs.configure.0", "o:c1_wl_data_offer_0",
                                "o:c0_wl_registry_0", "o:c0_display", "o:c0_registry"])
            toks[t] = tok
            lines[i] = " ".join(toks)
        elif k < 0.85:
            lines.insert(i, "".join(r.choice(GARBAGE_CHARS) for _ in range(r.randint(0, 30))))
        else:
            lines.insert(i, gen_program(r).split("\n", 2)[-1].split("\n")[0])
    return "\n".join(lines)


def boot(spec):
    inst = spec.instance(worker_id=70, coverage=False, ubsan_halt=False)
    inst.start(timeout=20)
    return inst


def alive(inst):
    return inst.alive() and inst.settle(timeout=3.0) == "ok"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--duration", type=int, default=300)
    ap.add_argument("--out", default="/tmp/wlfz-selffuzz")
    ap.add_argument("--batch", type=int, default=16)
    ap.add_argument("--seed", type=int, default=int(time.time()))
    ap.add_argument("--bin", default=os.path.join(HERE, "build/wlfz-client-asan"))
    ap.add_argument("--restart-every", type=int, default=400)
    TargetSpec.add_args(ap)
    a = ap.parse_args()
    spec = TargetSpec.from_args(a)
    t = spec.module()
    CTL.extend(t.ctl_samples() if hasattr(t, "ctl_samples") else [])
    r = random.Random(a.seed)
    os.makedirs(a.out, exist_ok=True)
    work = os.path.join(a.out, "work")
    os.makedirs(work, exist_ok=True)
    corpus = [open(p).read() for p in glob.glob(os.path.join(HERE, "examples/*.wlfz"))]
    corpus += [open(p).read() for p in glob.glob(os.path.join(REPO, "seeds/**/*.wlfz"),
                                                 recursive=True)][:300]
    inst = boot(spec)
    env = dict(os.environ)
    env.update(inst.env())
    env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    stats = {"programs": 0, "batches": 0, "client_bugs": 0, "compositor_deaths": 0, "exit": {},
             "parse_errors": 0, "ops": 0, "skipped": 0, "protocol_errors": 0, "timeouts": 0}
    t_end = time.time() + a.duration
    since_restart = 0
    while time.time() < t_end:
        files = []
        for i in range(a.batch):
            k = r.random()
            if k < 0.45 or not corpus:
                text = gen_program(r)
            elif k < 0.9:
                text = mutate(r, r.choice(corpus))
            else:
                text = mutate(r, gen_program(r))
            if r.random() < 0.02:
                text = bytes(r.randrange(256) for _ in range(r.randint(0, 300))).decode("latin-1")
            p = os.path.join(work, "p%03d.wlfz" % i)
            with open(p, "w", encoding="utf-8", errors="surrogateescape") as f:
                f.write(text)
            files.append(p)
        res = os.path.join(work, "res.jsonl")
        if os.path.exists(res):
            os.unlink(res)
        try:
            pr = subprocess.run([a.bin, "--result", res] + files, env=env, capture_output=True,
                                timeout=a.batch * 8 + 10)
            rc, err = pr.returncode, pr.stderr.decode("utf-8", "replace")
        except subprocess.TimeoutExpired as e:
            rc, err = "hard-timeout", (e.stderr or b"").decode("utf-8", "replace")
        stats["batches"] += 1
        stats["exit"][str(rc)] = stats["exit"].get(str(rc), 0) + 1
        nres = 0
        sanitizer = False
        if os.path.exists(res):
            for line in open(res):
                try:
                    j = json.loads(line)
                except ValueError:
                    rc = "bad-json"
                    continue
                nres += 1
                stats["ops"] += j["ops_executed"]
                stats["skipped"] += len(j["skipped"])
                stats["protocol_errors"] += len(j["protocol_errors"])
                stats["parse_errors"] += j.get("parse_error") is not None
                stats["timeouts"] += j["timeout"]
        stats["programs"] += nres
        if rc in (0, 2) and nres != len(files):
            sanitizer = True   # result line missing: treat as client bug
            err += "\nMISSING RESULT LINES: %d/%d" % (nres, len(files))
        comp_dead = not alive(inst)
        sanitizer = sanitizer or any(s in err for s in ("AddressSanitizer", "runtime error:", "LeakSanitizer",
                                           "Aborted", "Segmentation"))
        bad_rc = rc not in (0, 2, 3, 5) or (rc == 3 and not comp_dead)
        if sanitizer or bad_rc:
            stats["client_bugs"] += 1
            d = os.path.join(a.out, "client_bugs", "%d_%d" % (a.seed, stats["batches"]))
            shutil.copytree(work, d)
            with open(os.path.join(d, "stderr.txt"), "w") as f:
                f.write("exit=%s\n%s" % (rc, err))
            print("CLIENT BUG: exit %s -> %s" % (rc, d), flush=True)
        if comp_dead or rc == 5:
            stats["compositor_deaths"] += comp_dead
            d = os.path.join(a.out, "compositor_findings", "%d_%d" % (a.seed, stats["batches"]))
            shutil.copytree(work, d)
            log = os.path.join(inst.dir, inst.log_name)
            if os.path.exists(log):
                shutil.copy(log, d)
            print("compositor %s -> %s" % ("died" if comp_dead else "hung", d), flush=True)
        since_restart += a.batch
        if comp_dead or rc == 5 or since_restart >= a.restart_every:
            inst.stop()
            inst = boot(spec)
            env.update(inst.env())
            since_restart = 0
        if stats["batches"] % 25 == 0:
            print(json.dumps(stats), flush=True)
    inst.stop()
    print("FINAL", json.dumps(stats))
    json.dump(stats, open(os.path.join(a.out, "stats.json"), "w"))
    return 1 if stats["client_bugs"] else 0


if __name__ == "__main__":
    sys.exit(main())

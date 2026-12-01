#!/usr/bin/env python3
"""Harness self-tests against sway builds. Writes JSON to --out.

  selftest.py ubsan   [--build asan]   idle + toplevel client with UBSan halt OFF;
                                       reports every 'runtime error' seen
  selftest.py classify                 planted: clean / P1 pre-map / P1 post-map / P2
  selftest.py coverage [--build asan]  bitmap idle vs client, stability across boots
  selftest.py perf    [--build asan]   start-up time, idle RSS, per-client-run cost
  selftest.py repro                    repro.py end-to-end with the test client
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "../../.."))
sys.path.insert(0, REPO)
from targets.sway.instance import SwayInstance  # noqa: E402

HARNESS = os.path.join(REPO, "harness")
TC = os.path.join(HARNESS, "testclient/wlfz-testclient")


def client(inst, *spec, timeout=10):
    env = dict(os.environ)
    env.update(inst.env())
    t0 = time.monotonic()
    try:
        r = subprocess.run([TC] + list(spec), env=env, capture_output=True, timeout=timeout)
        rc = r.returncode
    except subprocess.TimeoutExpired:
        rc = "timeout"
    return rc, time.monotonic() - t0


def edges(b):
    return sum(1 for x in b if x)


def brief(st):
    if st is None:
        return None
    return {k: st[k] for k in ("kind", "exit_code", "signal", "summary", "stack_sig")}


def t_ubsan(a):
    inst = SwayInstance(worker_id=90, build=a.build, coverage=False, ubsan_halt=False,
                        keep_dir=True)
    inst.start(timeout=20)
    res = {"build": a.build, "startup_s": inst.startup_s}
    time.sleep(2)
    res["clients"] = [client(inst, "title_pre=hello", "map=1", "title_post=world",
                             "hold_ms=300")[0] for _ in range(3)]
    res["clients"].append(client(inst, "map=0")[0])
    for cmd in ["workspace 2", "workspace 1", "split h", "layout tabbed",
                "create_output", "output HEADLESS-1 scale 2", "floating toggle"]:
        inst.ipc(0, cmd)
    res["clients"].append(client(inst, "title_pre=x", "map=1", "hold_ms=300")[0])
    res["settle"] = inst.settle()
    reports = inst._read_reports() + "\n" + inst._read_log_tail(1 << 20)
    errs = sorted(set(m.group(0).strip() for m in
                      re.finditer(r"[^\n]*runtime error:[^\n]*", reports)))
    res["ubsan_errors"] = errs
    res["asan_errors"] = re.findall(r"ERROR: AddressSanitizer[^\n]*", reports)
    res["instance_dir"] = inst.dir
    inst.keep_dir = False
    inst.stop()
    return res


def t_classify(a):
    cases = [
        ("clean", ["title_pre=hello", "map=1", "title_post=world"]),
        ("P1_pre_map", ["title_pre=WLFZ_PLANTED_P1", "map=1"]),
        ("P1_post_map", ["title_pre=ok", "map=1", "title_post=WLFZ_PLANTED_P1"]),
        ("P2_scale7", ["scale=7", "map=0"]),
        ("near_miss", ["title_pre=WLFZ_PLANTED_P", "scale=6", "map=0"]),
    ]
    out = {}
    for name, spec in cases:
        inst = SwayInstance(worker_id=91, build=a.build, coverage=True)
        inst.start(timeout=20)
        rc, dt = client(inst, *spec)
        settle = inst.settle()
        st = inst.status()
        out[name] = {"client_rc": rc, "settle": settle, "status": brief(st)}
        if st and a.verbose:
            out[name]["report_head"] = st["report"][:3000]
        inst.stop()
    return out


def t_kinds(a):
    """Non-planted classification paths, driven by signals."""
    import signal as S
    out = {}
    for build in ("asan", "plain"):
        names = ("term", "segv", "abrt", "hang") + (("rss",) if build == "asan" else ())
        for name in names:
            extra = {}
            if name == "rss":
                extra["ASAN_OPTIONS"] = ("detect_leaks=0:abort_on_error=1:halt_on_error=1:"
                                         "handle_abort=1:detect_odr_violation=0:"
                                         "hard_rss_limit_mb=40")
            inst = SwayInstance(worker_id=95, build=build, coverage=False, extra_env=extra)
            try:
                inst.start(timeout=20)
            except Exception as e:  # rss limit may already trip during boot
                out["%s_%s" % (build, name)] = {"settle": "boot_failed", "status": None,
                                                "error": str(e)[:300]}
                continue
            client(inst, "title_pre=x", "map=1")
            if name == "term":
                os.kill(inst.pid, S.SIGTERM)
            elif name == "segv":
                os.kill(inst.pid, S.SIGSEGV)
            elif name == "abrt":
                os.kill(inst.pid, S.SIGABRT)
            elif name == "rss":
                for _ in range(10):  # grow RSS past 40 MB (idle asan is ~88 MB)
                    client(inst, "title_pre=x", "map=1")
            else:
                os.kill(inst.pid, S.SIGSTOP)
            time.sleep(0.5)
            settle = inst.settle(timeout=1.0)
            if name == "hang":
                os.kill(inst.pid, S.SIGCONT)  # let the SIGABRT/gdb probe see a live loop
            st = inst.status()
            out["%s_%s" % (build, name)] = {"settle": settle, "status": brief(st)}
            inst.stop()
    return out


def t_seeds(a):
    """UBSan (halt off) over all seeds with the real wlfz-client."""
    import glob
    cl = os.path.join(REPO, "client/build/wlfz-client")
    seeds = []
    for d in (os.path.join(REPO, "seeds"), os.path.join(HERE, "../seeds")):
        seeds += sorted(glob.glob(os.path.join(d, "valid/*.wlfz"))) + \
            (sorted(glob.glob(os.path.join(d, "invalid/*.wlfz"))) if a.verbose else [])
    res = {"build": a.build, "seeds": len(seeds), "client_rc": {}, "crashes": [],
           "ubsan_errors": {}, "asan_errors": {}}
    inst = None
    def harvest(inst):
        txt = inst._read_reports() + "\n" + inst._read_log_tail(1 << 22)
        for m in re.finditer(r"[^\n]*runtime error:[^\n]*", txt):
            res["ubsan_errors"][m.group(0).strip()[-200:]] = os.path.basename(cur)
        for m in re.finditer(r"ERROR: AddressSanitizer[^\n]*", txt):
            res["asan_errors"][m.group(0)[:200]] = os.path.basename(cur)
    for cur in seeds:
        if inst is None:
            inst = SwayInstance(worker_id=89, build=a.build, coverage=False, ubsan_halt=False,
                                keep_dir=True)
            inst.start(timeout=20)
        env = dict(os.environ)
        env.update(inst.env())
        try:
            r = subprocess.run([cl, cur], env=env, capture_output=True, timeout=15)
            rc = r.returncode
        except subprocess.TimeoutExpired:
            rc = "timeout"
        res["client_rc"][str(rc)] = res["client_rc"].get(str(rc), 0) + 1
        st = inst.settle()
        if st != "ok":
            s2 = inst.status()
            res["crashes"].append({"seed": os.path.basename(cur), "settle": st,
                                   "status": brief(s2)})
            harvest(inst)
            inst.keep_dir = False
            inst.stop()
            inst = None
    if inst is not None:
        harvest(inst)
        inst.keep_dir = False
        inst.stop()
    return res


def t_coverage(a):
    res = {}
    boots = []
    for boot in range(2):
        inst = SwayInstance(worker_id=92, build=a.build, coverage=True)
        inst.start(timeout=20)
        boot_map = inst.cov_read()
        inst.settle()
        inst.cov_reset()
        time.sleep(1.0)
        inst.settle()
        idle = inst.cov_read()
        inst.cov_reset()
        rc, _ = client(inst, "title_pre=hello", "map=1", "title_post=world")
        inst.settle()
        cl = inst.cov_read()
        boots.append({"boot": boot_map, "idle": idle, "client": cl})
        inst.stop()
    b0, b1 = boots
    nz = lambda m: {i for i, x in enumerate(m) if x}
    res["boot_edges"] = edges(b0["boot"])
    res["idle_1s_edges"] = edges(b0["idle"])
    res["client_edges"] = edges(b0["client"])
    res["client_only_edges"] = len(nz(b0["client"]) - nz(b0["idle"]))
    res["idle_eq_client"] = b0["idle"] == b0["client"]
    # stability across boots (ASLR): same edge sets for the client run?
    s0, s1 = nz(b0["client"]), nz(b1["client"])
    res["client_edges_boot2"] = len(s1)
    res["client_jaccard_across_boots"] = round(len(s0 & s1) / max(1, len(s0 | s1)), 4)
    s0, s1 = nz(b0["boot"]), nz(b1["boot"])
    res["startup_jaccard_across_boots"] = round(len(s0 & s1) / max(1, len(s0 | s1)), 4)
    return res


def t_perf(a):
    res = {"build": a.build, "startup_s": [], "idle_rss_kb": [], "client_run_s": []}
    for i in range(3):
        inst = SwayInstance(worker_id=93, build=a.build, coverage=True)
        inst.start(timeout=20)
        res["startup_s"].append(round(inst.startup_s, 3))
        time.sleep(2)
        res["idle_rss_kb"].append(inst.rss_kb())
        if i == 0:
            for _ in range(20):
                inst.cov_reset()
                _, dt = client(inst, "title_pre=hello", "map=1", "title_post=w", "hold_ms=0")
                t0 = time.monotonic()
                inst.settle()
                inst.cov_read()
                res["client_run_s"].append(round(dt + time.monotonic() - t0, 4))
            res["rss_after_20_clients_kb"] = inst.rss_kb()
        inst.stop()
    c = sorted(res["client_run_s"])
    res["client_run_median_s"] = c[len(c) // 2]
    return res


def t_repro(a):
    d = tempfile.mkdtemp(prefix="wlfz-selftest-")
    progs = []
    for name, body in [("ok.spec", "title_pre=hi\nmap=1\n"),
                       ("p1.spec", "map=1\ntitle_post=WLFZ_PLANTED_P1\n"),
                       ("never.spec", "map=1\n")]:
        p = os.path.join(d, name)
        with open(p, "w") as f:
            f.write(body)
        progs.append(p)
    out = {}
    for build, ps in [("planted", progs), ("planted", progs[:1]), ("plain", progs)]:
        j = os.path.join(d, "out.json")
        r = subprocess.run([sys.executable, os.path.join(HARNESS, "repro.py"), "--target", "sway", "--build", build,
                            "--client", TC, "--json", j] + ps, capture_output=True)
        with open(j) as f:
            o = json.load(f)
        out["%s_%d" % (build, len(ps))] = {"rc": r.returncode, "crashed": o["crashed"],
                                           "status": brief(o["status"]),
                                           "client": [(os.path.basename(c["program"]),
                                                       c["exit_code"], c["settle"])
                                                      for c in o["client"]]}
    import shutil
    shutil.rmtree(d, ignore_errors=True)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("test", choices=["ubsan", "classify", "kinds", "seeds", "coverage", "perf", "repro"])
    ap.add_argument("--build", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args()
    if a.build is None:
        a.build = "planted" if a.test == "classify" else "asan"
    r = globals()["t_" + a.test](a)
    s = json.dumps(r, indent=1)
    if a.out:
        with open(a.out, "w") as f:
            f.write(s + "\n")
    print(s)


if __name__ == "__main__":
    main()

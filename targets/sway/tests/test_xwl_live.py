#!/usr/bin/env python3
"""Live checks of the Xwayland support (needs a sway build with Xwayland,
an X11-enabled wlfz-client, and /usr/bin/Xwayland):

  test_xwl_live.py seeds   [--build B | --root P] [SEED.wlfz ...]
      each seed in targets/sway/seeds-xwl on a fresh sway: the client runs
      every op, no skips or X errors except the expected ones, every
      `[criteria] mark` check matches (or fails where expected), the
      expected X events and property/geometry reads, and sway and Xwayland
      are alive afterwards
  test_xwl_live.py kill    [--build B | --root P]
      SIGSEGV to Xwayland: status kind "xwayland" (not a sway crash), and
      the next boot works
  test_xwl_live.py killops [--build B | --root P]
      the kill ops: each seed in targets/sway/seeds-xwl-kill (x11
      killserver / killwm while two X toplevels are mapped), run as a
      replay (the instance first lets Xwayland grow old enough for wlroots
      to restart it): the op runs, sway restarts Xwayland (its debug log
      says so; after killwm once the program's X clients are gone), the
      new X client connects to it and sees a WM (after killwm: none), no
      finding, and a next program gets a managed Xwayland; on a young
      Xwayland (no replay wait) the op is skipped as x11_server_young
  test_xwl_live.py input   [--build B | --root P]
      the input ops: event masks, select, focus, keyboard and pointer
      grabs (statuses in the result), warp, ungrab, and the event log of
      `x11 log` (with synth keys on -input builds: KeyPress in the log);
      the same program without `log` has no log in its result
  test_xwl_live.py planted --build planted[-input]-xwl
      the planted X1 bug (an X window titled WLFZ_PLANTED_X1): kind asan,
      stack_sig starting with wlfz_planted_x1, and the near miss is clean
  test_xwl_live.py xfer    [--build B | --root P] [--buggy] [SEED.wlfz ...]
      the data transfer checks: each seed in targets/sway/seeds-xwl-xfer
      (programs with `xfercheck`, on an -input build) on one sway: the
      client checks its transfers and reports no fault; with --buggy (a
      build without the fixes for the faults the seeds show), exactly the
      faults of each seed's `# xfer-buggy:` line. `# xfer-skipped: WHY`:
      the checks are skipped for that reason; `# xfer-pipes: N`: N
      receive pipes are followed

WLFZ_SWAY_XWAYLAND=1 turns Xwayland on for builds that are not *-xwl.
Exit 0 when every check passes.
"""
import argparse
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "../../.."))
sys.path.insert(0, REPO)

from harness.targetspec import TargetSpec  # noqa: E402

SEEDS = os.path.join(REPO, "targets", "sway", "seeds-xwl")
KILL_SEEDS = os.path.join(REPO, "targets", "sway", "seeds-xwl-kill")
XFER_SEEDS = os.path.join(REPO, "targets", "sway", "seeds-xwl-xfer")


def wm_state_normal(v):
    return v.split(",")[0] == "1"


def geom(v):
    return [int(x) for x in v.split(",")] if re.fullmatch(r"-?\d+,-?\d+,\d+,\d+", v or "") else None


# Per seed: marks whose `[criteria] mark --add M` must fail (all others must
# match), "info" marks only reported (they depend on fixes that may not be in
# the build), allowed skip reasons, X events that must arrive, x11 connections
# that must die, and checks of getprop/getgeom reads.
EXPECT = {
    "xwl_map_normal": dict(
        reads={"w0.WM_STATE": wm_state_normal,
               "w0.geometry": lambda v: geom(v) and geom(v)[2] > 640}),
    "xwl_override_redirect": dict(
        fail={"p2"},
        reads={"p0.geometry": lambda v: v == "300,200,250,100"}),
    "xwl_transient_for": dict(),
    "xwl_fullscreen_state": dict(
        reads={"w0._NET_WM_STATE": lambda v: "_NET_WM_STATE_FULLSCREEN" in v,
               "w0.geometry": lambda v: v == "0,0,1280,800",
               "w0._NET_WM_STATE.2": lambda v: "_NET_WM_STATE_FULLSCREEN" not in v,
               "w1.geometry": lambda v: v == "0,0,1280,800"},
        # sway 9bb43093 + wlroots b79e7f2 tile a window whose _NET_WM_STATE
        # says fullscreen before it is mapped (not triaged yet)
        info_reads={"w1.geometry"}),
    "xwl_urgency_hint": dict(fail={"u2"}),
    # h2: urgency dropped when WM_HINTS is deleted. sway without PR 9406
    # crashes there instead (NULL hints in handle_set_hints): reported as a
    # known crash, not a failure
    "xwl_hints_removed": dict(fail={"h2"}, known_crash="handle_set_hints|"),
    "xwl_min_size_hint": dict(
        reads={"w0.geometry": lambda v: geom(v) and geom(v)[2:] == [400, 300],
               "w0.geometry.2": lambda v: geom(v) and geom(v)[2] >= 400 and geom(v)[3] >= 300},
        # `resize set` on a floating X11 view goes below its WM_NORMAL_HINTS
        # minimum (only floating_minimum_size applies)
        info_reads={"w0.geometry.2"}),
    # `kill` sends WM_DELETE_WINDOW once. _NET_CLOSE_WINDOW sends it
    # again to the polite window and kills the other's client, so its
    # last sync is skipped: only with sway PR 9405, which sway master
    # 9bb43093 does not have (info there)
    "xwl_close_request": dict(
        skips={"skip:x11_conn_dead"},
        events={"ClientMessage:WM_PROTOCOLS:WM_DELETE_WINDOW": 1},
        info_events={"ClientMessage:WM_PROTOCOLS:WM_DELETE_WINDOW": 2},
        dead={"x1"}, info_dead=True),
    "xwl_moveresize": dict(),
    # xkill: the killed client's connection is dead, its view gone; the
    # `connect` that starts it again reaps the dead connection
    "xwl_killclient": dict(
        fail={"k2"}, dead={"x1"},
        reads={"w2.WM_STATE": wm_state_normal}),
    # the docked icon is not managed (no WM_STATE); once the tray's
    # connection closes, its save-set puts the icon on the root, mapped,
    # and it is managed
    "xwl_tray_dock": dict(
        fail={"t2"},
        reads={"i0.WM_STATE": lambda v: v == "none",
               "i0.WM_STATE.2": wm_state_normal}),
    # adopted: withdrawn; released and mapped: managed; back from the
    # embedder's save-set: managed
    "xwl_adopt_release": dict(
        fail={"a2"},
        reads={"c0.WM_STATE": lambda v: v.split(",")[0] == "0",
               "c0.WM_STATE.2": wm_state_normal,
               "c0.WM_STATE.3": wm_state_normal}),
    # override-redirect while mapped again: not managed, at its own
    # geometry; back to managed; override-redirect again
    "xwl_or_flip": dict(
        fail={"f2", "f4"},
        reads={"w0.geometry": lambda v: v == "100,100,200,150",
               "w0.WM_STATE": wm_state_normal}),
    "xwl_dnd_accept_drop": dict(
        events={"ClientMessage:XdndEnter": 5, "ClientMessage:XdndDrop": 4,
                "SelectionNotify": 4}),
    "xwl_dnd_destroy_mid_drag": dict(
        events={"ClientMessage:XdndEnter": 2, "ClientMessage:XdndDrop": 1}),
    "xwl_dnd_killclient": dict(
        dead={"x1"},
        events={"ClientMessage:XdndEnter": 1}),
    "xwl_cursor": dict(
        reads={"w0.grab_ptr": lambda v: v == "success",
               "w0.grab_ptr.2": lambda v: v == "success"}),
    "xwl_shape": dict(
        events={"ShapeNotify": 6, "EnterNotify": 3, "LeaveNotify": 3}),
    "xwl_startup_moveresize": dict(),
    "xwl_sel_takeover": dict(
        events={"SelectionClear": 2, "SelectionNotify": 2}),
}


def mark_ops(path):
    """{mark: op index} of the `ctl "[...] mark --add M"` checks."""
    out, i = {}, 0
    with open(path) as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            m = re.match(r'ctl ".*mark --add (\w+)"$', s)
            if m:
                out[m.group(1)] = i
            i += 1
    return out


def spec_of(a):
    return TargetSpec(target="sway", build=a.build, root=a.root, client=a.client)


def run_client(env, client, prog, out):
    res = os.path.join(out, os.path.basename(prog) + ".result")
    p = subprocess.run([client, "--result", res, prog], env=env, timeout=20,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    with open(res) as f:
        r = json.loads(f.readline())
    return p.returncode, r


def check_seed(spec, prog, out):
    name = os.path.basename(prog)[:-5]
    exp = EXPECT.get(name, {})
    errs, info = [], []
    inst = spec.instance(worker_id=90, coverage=False)
    inst.start(timeout=30)
    try:
        env = dict(os.environ)
        env.update(inst.env())
        rc, r = run_client(env, spec.client, prog, out)
        settle = inst.settle(timeout=3.0)
        st = inst.status()
    finally:
        inst.stop()
    if rc != 0 or r.get("parse_error"):
        errs.append("client rc %d parse_error %r" % (rc, r.get("parse_error")))
    if settle != "ok" or st:
        sig = (st or {}).get("stack_sig") or ""
        if exp.get("known_crash") and sig.startswith(exp["known_crash"]):
            info.append("known crash %s" % sig)
            return errs, info, r
        errs.append("compositor %s: %s %s %s" % (settle, (st or {}).get("kind"),
                                               (st or {}).get("summary"), sig))
    if r["ops_executed"] + len(r["skipped"]) != r["ops_total"]:
        errs.append("ops_executed %d of %d" % (r["ops_executed"], r["ops_total"]))
    bad_skips = [s for s in r["skipped"] if s[1] not in exp.get("skips", set())]
    if bad_skips:
        errs.append("skipped %s" % bad_skips)
    if r["protocol_errors"] or r["client_dead"]:
        errs.append("protocol_errors %s client_dead %s" % (r["protocol_errors"], r["client_dead"]))
    x = r.get("x11") or {}
    if x.get("errors"):
        errs.append("X errors %s" % {k: v for k, v in x.get("events", {}).items()
                                     if k.startswith("Error:")})
    if x.get("no_wm"):
        errs.append("no window manager on %s" % x["no_wm"])
    if set(x.get("dead", [])) != exp.get("dead", set()):
        (info if exp.get("info_dead") else errs).append("dead x11 connections %s"
                                                         % x.get("dead"))
    for to, evs in ((errs, exp.get("events", {})), (info, exp.get("info_events", {}))):
        for ev, n in evs.items():
            got = x.get("events", {}).get(ev, 0)
            if got < n:
                to.append("X event %s %d times, want %d" % (ev, got, n))
    failed = set(r.get("ctl_failed") or [])
    for mark, idx in mark_ops(prog).items():
        want_fail = mark in exp.get("fail", set())
        if (idx in failed) != want_fail:
            msg = "check %s %s" % (mark, "matched" if want_fail else "did not match")
            (info if mark in exp.get("info", set()) else errs).append(msg)
    reads = x.get("read", {})
    for k, pred in exp.get("reads", {}).items():
        if k not in reads or not pred(reads[k]):
            (info if k in exp.get("info_reads", ()) else errs).append(
                "read %s = %r" % (k, reads.get(k)))
    return errs, info, r


def cmd_seeds(a):
    spec = spec_of(a)
    seeds = a.seeds or sorted(os.path.join(SEEDS, f) for f in os.listdir(SEEDS)
                              if f.endswith(".wlfz"))
    out = tempfile.mkdtemp(prefix="xwl-seeds-")
    bad = 0
    for s in seeds:
        errs, info, r = check_seed(spec, s, out)
        name = os.path.basename(s)
        print("%s %s%s" % ("FAIL" if errs else "ok  ", name,
                           ("  [info: %s]" % "; ".join(info)) if info else ""))
        for e in errs:
            print("     " + e)
        if a.verbose or errs:
            print("     x11: %s" % json.dumps(r.get("x11")))
        bad += bool(errs)
    print("%d/%d seeds ok (results in %s)" % (len(seeds) - bad, len(seeds), out))
    return 1 if bad else 0


def xwayland_pid(inst):
    """The running Xwayland (the wrapper's child)."""
    with open(os.path.join(inst.dir, "xwayland.status")) as f:
        starts = [int(l.split()[1]) for l in f if l.startswith("start ")]
    wrapper = starts[-1]
    for t in os.listdir("/proc/%d/task" % wrapper):
        with open("/proc/%d/task/%s/children" % (wrapper, t)) as f:
            kids = f.read().split()
        if kids:
            return int(kids[0])
    return None


def cmd_kill(a):
    spec = spec_of(a)
    errs = []
    inst = spec.instance(worker_id=91, coverage=False)
    inst.start(timeout=30)
    try:
        pid = xwayland_pid(inst)
        with open("/proc/%d/comm" % pid) as f:
            comm = f.read().strip()
        os.kill(pid, signal.SIGSEGV)
        time.sleep(1.0)
        settle = inst.settle(timeout=3.0)
        st = inst.status() or {}
        print("Xwayland pid %d (%s) killed: settle %s, sway alive %s" % (pid, comm, settle,
                                                                       inst.alive()))
        print("status: kind %s, stack_sig %r, summary %r" % (st.get("kind"),
                                                             st.get("stack_sig"),
                                                             st.get("summary")))
        if comm != "Xwayland":
            errs.append("pid %d is %r" % (pid, comm))
        if settle != "dead" or st.get("kind") != "xwayland" or not inst.alive():
            errs.append("not classified as an Xwayland death")
        if not (st.get("stack_sig") or "").startswith("xwayland|"):
            errs.append("stack_sig %r" % st.get("stack_sig"))
    finally:
        inst.stop()
    # the next boot is clean again
    inst = spec.instance(worker_id=91, coverage=False)
    inst.start(timeout=30)
    try:
        if inst.settle(timeout=3.0) != "ok" or inst.status():
            errs.append("second boot not clean")
    finally:
        inst.stop()
    for e in errs:
        print("FAIL " + e)
    print("kill: %s" % ("ok" if not errs else "FAIL"))
    return 1 if errs else 0


def cmd_killops(a):
    from targets.sway import xwl
    spec = spec_of(a)
    out = tempfile.mkdtemp(prefix="xwl-killops-")
    errs = []
    seeds = sorted(os.path.join(KILL_SEEDS, f) for f in os.listdir(KILL_SEEDS)
                   if f.endswith(".wlfz"))
    after = os.path.join(SEEDS, "xwl_map_normal.wlfz")
    # each seed as a replay, then each on a young Xwayland (no wait)
    for prog, replay in [(p, True) for p in seeds] + [(p, False) for p in seeds]:
        name = os.path.basename(prog)[:-5]
        inst = spec.instance(worker_id=94, coverage=False, debug_log=True)
        inst.start(timeout=30)
        try:
            env = dict(os.environ)
            env.update(inst.env())
            t0 = time.monotonic()
            inst.before_client([prog], replay=replay)
            waited = time.monotonic() - t0
            rc, r = run_client(env, spec.client, prog, out)
            inst.program_done([prog])
            back = not inst.needs_restart
            settle, st = inst.settle(timeout=3.0), inst.status()
            rc2, r2 = run_client(env, spec.client, after, out)
            settle2, st2 = inst.settle(timeout=3.0), inst.status()
            with open(os.path.join(inst.dir, "sway.log"), errors="replace") as f:
                log = [l.rstrip() for l in f if re.search(
                    r"Restarting Xwayland|Xserver is ready|Starting Xwayland on", l)]
            with open(os.path.join(inst.dir, xwl.STATUS)) as f:
                status = f.read().split("\n")
        finally:
            inst.stop()
        x, x2 = r.get("x11") or {}, r2.get("x11") or {}
        print("%s%s: waited %.1fs, rc %d, %d/%d ops, skipped %s, kill %s, read %s, "
              "settle %s/%s, status %s/%s" % (
                  name, " (young)" if not replay else "", waited, rc, r["ops_executed"],
                  r["ops_total"], r["skipped"], x.get("kill"), x.get("read"), settle, settle2,
                  (st or {}).get("stack_sig"), (st2 or {}).get("stack_sig")))
        print("  xwayland.status: %s" % " | ".join(l for l in status if l))
        for l in log[-6:]:
            print("  sway.log: " + l)
        print("  next program: rc %d, %d/%d ops, skipped %s, read %s, no_wm %s" % (
            rc2, r2["ops_executed"], r2["ops_total"], r2["skipped"], x2.get("read"),
            x2.get("no_wm")))
        if st or st2 or settle != "ok" or settle2 != "ok":
            errs.append("%s: finding %s / %s" % (name, st, st2))
        if replay:
            if rc != 0 or r["skipped"] or r["ops_executed"] != r["ops_total"]:
                errs.append("%s: rc %d, skipped %s" % (name, rc, r["skipped"]))
            k = x.get("kill") or {}
            wm = "killwm" in name
            if k != {"server": int(not wm), "wm": int(wm), "young": 0, "back": int(not wm),
                     "client": 0}:
                errs.append("%s: kill %s" % (name, k))
            # after killserver, sway maps the first window on the
            # restarted Xwayland only some hundred ms later (seen with
            # wlroots 0.21-dev, not triaged): its WM_STATE is printed,
            # not checked
            w2 = x.get("read", {}).get("w2.WM_STATE", "")
            if wm and w2 != "none":
                errs.append("%s: new window's WM_STATE %r" % (name, w2))
            if x.get("no_wm") != (["x1"] if wm else []):
                errs.append("%s: no_wm %s" % (name, x.get("no_wm")))
            if not any("Restarting Xwayland" in l for l in log):
                errs.append("%s: no restart in sway's log" % name)
            if not back:
                errs.append("%s: Xwayland not managed after the program" % name)
        else:
            why = [s[1] for s in r["skipped"]]
            if why[:1] != ["skip:x11_server_young"] or \
                    set(why[1:]) - {"skip:x11_already_connected"}:
                errs.append("%s (young): skipped %s" % (name, r["skipped"]))
        if rc2 != 0 or r2["skipped"] or x2.get("no_wm") or \
                not wm_state_normal(x2.get("read", {}).get("w0.WM_STATE", "")):
            errs.append("%s: next program not managed" % name)
    for e in errs:
        print("FAIL " + e)
    print("killops: %s" % ("ok" if not errs else "FAIL"))
    return 1 if errs else 0


PLANTED = """# wlfz v1
x11 connect x0
x11 create x0 w0 root 0 0 640 480
x11 prop w0 _NET_WM_NAME UTF8_STRING 8 s:"%s"
x11 map w0
x11 sync x0
wait 50
x11 sync x0
x11 prop w0 _NET_WM_NAME UTF8_STRING 8 s:"%s"
x11 sync x0
"""


def cmd_planted(a):
    spec = spec_of(a)
    out = tempfile.mkdtemp(prefix="xwl-planted-")
    errs = []
    for name, title, want in (("near_miss", "WLFZ_PLANTED_X", None),
                              ("before_map", "WLFZ_PLANTED_X1", "asan"),
                              ("after_map", None, "asan")):
        p = os.path.join(out, name + ".wlfz")
        first = title or "wlfz-planted"
        with open(p, "w") as f:
            f.write(PLANTED % (first, "WLFZ_PLANTED_X1" if title is None else first))
        inst = spec.instance(worker_id=92, coverage=False)
        inst.start(timeout=30)
        try:
            env = dict(os.environ)
            env.update(inst.env())
            run_client(env, spec.client, p, out)
            inst.settle(timeout=3.0)
            time.sleep(0.2)
            st = inst.status() or {}
        finally:
            inst.stop()
        print("%-10s kind %s stack_sig %r summary %r" % (name, st.get("kind"),
                                                          st.get("stack_sig"),
                                                          st.get("summary")))
        if want is None and st:
            errs.append("%s: not clean" % name)
        if want and (st.get("kind") != want or
                     not (st.get("stack_sig") or "").startswith("wlfz_planted_x1|")):
            errs.append("%s: wrong classification" % name)
    for e in errs:
        print("FAIL " + e)
    print("planted: %s" % ("ok" if not errs else "FAIL"))
    return 1 if errs else 0


INPUT = """# wlfz v1
{synth_add}x11 connect x0
{log}x11 select x0 root property
x11 create x0 w0 root 0 0 640 480 ev=key,button,focus,structure,property
x11 prop w0 WM_NAME STRING 8 s:"wlfz-input"
x11 map w0
x11 sync x0
wait 50
x11 sync x0
x11 create x0 p0 root 100 100 200 150 or ev=key,button,enter,focus,structure
x11 map p0
x11 sync x0
x11 focus p0 revert=parent
x11 grab x0 p0 kbd
x11 grab x0 root ptr owner ev=button,motion
x11 warp x0 p0 10 10
x11 sync x0
{keys}x11 ungrab x0 ptr
x11 ungrab x0 kbd
x11 unmap p0
x11 sync x0
x11 grab x0 p0 kbd
x11 sync x0
"""


def cmd_input(a):
    from targets.sway.instance import has_synth_input
    spec = spec_of(a)
    synth = has_synth_input(build=a.build, root=a.root)
    out = tempfile.mkdtemp(prefix="xwl-input-")
    errs = []
    results = {}
    for name, log in (("log", "x11 log x0\n"), ("nolog", "")):
        p = os.path.join(out, name + ".wlfz")
        with open(p, "w") as f:
            f.write(INPUT.format(
                log=log, synth_add='ctl "synth add kbd"\n' if synth else "",
                keys='ctl "synth kbd tap KEY_A"\nx11 sync x0\n' if synth else ""))
        inst = spec.instance(worker_id=93, coverage=False)
        inst.start(timeout=30)
        try:
            env = dict(os.environ)
            env.update(inst.env())
            rc, r = run_client(env, spec.client, p, out)
            if inst.settle(timeout=3.0) != "ok" or inst.status():
                errs.append("%s: compositor not ok: %s" % (name, inst.status()))
        finally:
            inst.stop()
        results[name] = r
        if rc != 0 or r["skipped"] or r["ops_executed"] != r["ops_total"]:
            errs.append("%s: rc %d, %d of %d ops, skipped %s" % (
                name, rc, r["ops_executed"], r["ops_total"], r["skipped"]))
        x = r.get("x11") or {}
        reads = x.get("read", {})
        for k, v in (("p0.grab_kbd", "success"), ("root.grab_ptr", "success"),
                     ("p0.grab_kbd.2", "not_viewable")):
            if reads.get(k) != v:
                errs.append("%s: read %s = %r, want %r" % (name, k, reads.get(k), v))
        if x.get("errors"):
            errs.append("%s: X errors %s" % (name, x.get("events")))
    log = results["log"].get("x11", {}).get("log")
    print("log:\n  " + "\n  ".join(log or []))
    want = [r"^\d+ x0 MapNotify w0 or=0$", r"^\d+ x0 MapNotify p0 or=1$",
            r"^\d+ x0 ConfigureNotify w0 ", r"^\d+ x0 FocusIn p0 ",
            r"^\d+ x0 PropertyNotify root _NET_ACTIVE_WINDOW new$",
            r"^\d+ x0 UnmapNotify p0$"]
    if synth:
        want += [r"^\d+ x0 KeyPress p0 key=38 state=0$", r"^\d+ x0 KeyRelease p0 key=38 "]
    for w in want:
        if not any(re.search(w, l) for l in log or []):
            errs.append("log: no line matching %s" % w)
    total = results["log"]["ops_total"]
    if any(int(l.split()[0]) > total for l in log or []):
        errs.append("log: op index past ops_total")
    if "log" in (results["nolog"].get("x11") or {}):
        errs.append("nolog: result has a log")
    for e in errs:
        print("FAIL " + e)
    print("input%s: %s" % (" (with synth keys)" if synth else "", "ok" if not errs else "FAIL"))
    return 1 if errs else 0


def cmd_xfer(a):
    spec = spec_of(a)
    seeds = a.seeds or sorted(os.path.join(XFER_SEEDS, f) for f in os.listdir(XFER_SEEDS)
                              if f.endswith(".wlfz"))
    out = tempfile.mkdtemp(prefix="xwl-xfer-")
    bad = 0
    inst = spec.instance(worker_id=90, coverage=False)
    inst.start(timeout=30)
    try:
        env = dict(os.environ)
        env.update(inst.env())
        for s in seeds:
            want, skip, pipes = set(), None, None
            for ln in open(s):
                if ln.startswith("# xfer-buggy:") and a.buggy:
                    want = set(ln.split(":", 1)[1].split())
                elif ln.startswith("# xfer-skipped:"):
                    skip = ln.split(":", 1)[1].strip()
                elif ln.startswith("# xfer-pipes:"):
                    pipes = int(ln.split(":", 1)[1])
            rc, r = run_client(env, spec.client, s, out)
            x = r.get("xfer") or {}
            errs = []
            if rc != 0 or r.get("parse_error") or r.get("timeout"):
                errs.append("client rc %d parse_error %r timeout %r"
                            % (rc, r.get("parse_error"), r.get("timeout")))
            if not x or x.get("skipped") != skip:
                errs.append("skipped %r, want %r" % (x.get("skipped"), skip))
            if pipes is not None and x.get("pipes") != pipes:
                errs.append("%s receive pipes followed, want %d" % (x.get("pipes"), pipes))
            if set(x.get("faults", [])) != want:
                errs.append("faults %s, want %s" % (x.get("faults"), sorted(want)))
            if inst.status() is not None:
                errs.append("compositor died: %s" % inst.status().get("stack_sig"))
            print("%s %s  xfer %s" % ("FAIL" if errs else "ok  ", os.path.basename(s),
                                      json.dumps(x)))
            for e in errs:
                print("     " + e)
            bad += bool(errs)
            if inst.status() is not None:
                break
    finally:
        inst.stop()
    print("%d/%d seeds ok (results in %s)" % (len(seeds) - bad, len(seeds), out))
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", choices=("seeds", "kill", "killops", "planted", "input", "xfer"))
    ap.add_argument("--buggy", action="store_true",
                    help="xfer: expect each seed's `# xfer-buggy:` faults")
    ap.add_argument("--build", default=None)
    ap.add_argument("--root", default=None)
    ap.add_argument("--client", default=os.path.join(REPO, "client", "build", "wlfz-client"))
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("seeds", nargs="*")
    a = ap.parse_args()
    if not a.build and not a.root:
        a.build = "asan-xwl"
    sys.exit({"seeds": cmd_seeds, "kill": cmd_kill, "killops": cmd_killops,
              "planted": cmd_planted, "input": cmd_input, "xfer": cmd_xfer}[a.what](a))


if __name__ == "__main__":
    main()

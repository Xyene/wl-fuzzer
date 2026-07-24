#!/usr/bin/env python3
"""Unit tests (no compositor) for hang stack signatures with sway's rules,
on hang captures recorded from the campaign fix build (sway fixes +
wlroots b79e7f2, ASan):

  data/hang-popup-loop-10.txt   10 gdb samples of xdg_popup_grab_end
                                looping (campaign hang 1453b2850b23); one
                                sample is in the loop body, not the callee
  data/hang-stopped.txt         3 gdb samples of a SIGSTOPped sway
  data/hang-sigabrt-report.txt  the ASan report of the SIGABRT fallback
                                (no gdb) on data/hang_popup_double_grab.wlfz
"""
import itertools
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "../../..")))
from harness import classify as C  # noqa: E402
from targets.sway.instance import RULES  # noqa: E402

LOOP_SIG = "xdg_popup_send_popup_done|xdg_popup_grab_end|xdg_pointer_grab_button"
FAIL = 0


def check(name, cond, detail=""):
    global FAIL
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL += 1


def data(name):
    with open(os.path.join(HERE, "data", name)) as f:
        return f.read()


def classify_hang(samples=None, info=None, report="", log=""):
    return C.classify(report, log, None, None, hang=True, ubsan_fatal=False, rules=RULES,
                      hang_samples=samples, hang_info=info)


# ---- gdb parsing
loop_text = data("hang-popup-loop-10.txt")
th = C.parse_gdb_threads(loop_text.split(C.SAMPLE_MARK)[1])
check("gdb: three threads by LWP", sorted(th) == [991413, 991417, 991427], sorted(th))
main = th[991413]
funcs = [C._clean_func(f) for f, _l in main]
# "#5  xdg_popup_grab_end (...) at ..." has no address (inlined): kept
check("gdb: inlined frame without address parsed", "xdg_popup_grab_end" in funcs, funcs[:8])
check("gdb: main thread complete", funcs[-1] == "main" and len(funcs) > 20, len(funcs))
check("gdb: location parsed",
      main[funcs.index("xdg_popup_grab_end")][1].endswith("types/xdg_shell/wlr_xdg_popup.c:44"),
      main[funcs.index("xdg_popup_grab_end")])
samples = C.parse_hang_samples(loop_text, 991413)
check("gdb: 10 main-thread samples", len(samples) == 10 and
      all(C._clean_func(s[-1][0]) == "main" for s in samples), len(samples))
# without the pid the lowest LWP (the main thread) is used
check("gdb: main thread without pid", C.parse_hang_samples(loop_text)[0] == samples[0])

# ---- loop: per-sample crash rule vs hot path
per = {C.stack_signature(s, RULES) for s in samples}
check("loop: single samples disagree (why one sample is not enough)", len(per) == 2, per)
sigs3 = {C.hang_signature(list(c), RULES)[0] for c in itertools.combinations(samples, 3)}
check("loop: every 3-sample subset -> one sig", sigs3 == {LOOP_SIG}, sigs3)
sigs5 = {C.hang_signature(list(c), RULES)[0] for c in itertools.combinations(samples, 5)}
check("loop: every 5-sample subset -> one sig", sigs5 == {LOOP_SIG}, sigs5)
unanimous = {C.hang_signature(list(c), RULES, quorum=1.0)[0]
             for c in itertools.combinations(samples, 3)}
check("loop: unanimity would split it", len(unanimous) == 2, unanimous)
sig, info = C.hang_signature(samples[:3], RULES)
check("loop: hot path ends in the loop's callee",
      info["frames"][0].startswith(("wl_", "get_next_argument", "__sanitizer_cov")) and
      not info["shallow"], info["frames"][:3])
st = classify_hang(samples[:3], {"proc_state": "R", "cpu": 0.98})
check("loop: classify", st["kind"] == "hang" and st["stack_sig"] == LOOP_SIG and
      st["hang"]["type"] == "loop" and st["hang"]["source"] == "gdb", st["hang"].get("type"))
check("loop: hang_stack_sig", C.hang_stack_sig(st) == LOOP_SIG)
st = classify_hang(samples[:3], {"proc_state": "S", "cpu": 0.0})
check("deep stack, no CPU -> blocked", st["hang"]["type"] == "blocked" and
      st["stack_sig"] == LOOP_SIG, st["hang"]["type"])

# ---- stopped / idle / busy: only the event loop is common
stopped = C.parse_hang_samples(data("hang-stopped.txt"), 1034575)
check("stopped: 3 samples", len(stopped) == 3)
st = classify_hang(stopped, {"proc_state": "T", "cpu": 0.0})
check("stopped: sig is the event loop", st["stack_sig"] == "server_run|main", st["stack_sig"])
check("stopped: shallow, type stopped", st["hang"]["shallow"] and
      st["hang"]["type"] == "stopped", st["hang"])
check("stopped: usable sig", C.hang_stack_sig(st) == "server_run|main")
st = classify_hang(stopped, {"proc_state": "S", "cpu": 0.0})
check("idle: waiting, no CPU", st["hang"]["type"] == "idle" and
      st["stack_sig"] == "server_run|main", st["hang"]["type"])
st = classify_hang(stopped, {"proc_state": "R", "cpu": 1.0})
check("busy: CPU but only the loop in common -> no sig", st["hang"]["type"] == "busy" and
      st["stack_sig"] == "hang:no IPC reply within settle timeout" and
      C.hang_stack_sig(st) is None, (st["hang"]["type"], st["stack_sig"]))
# samples that each sit in a different request handler under wl_closure_invoke
base = list(samples[0][-6:])        # destroy_client_with_error .. main
spread = [[("handler_%d" % i, "../sway-src/sway/handler.c:%d" % i),
           ("wl_closure_invoke", "../sway-src/subprojects/wayland/src/connection.c:1243")] + base
          for i in range(3)]
sig, info = C.hang_signature(spread, RULES)
check("busy: divergent handlers are shallow", info["shallow"] and
      C.hang_type(dict(info, cpu=1.0, proc_state="R")) == "busy",
      (info["shallow"], info["frames"][:2]))

# ---- SIGABRT fallback (no gdb): one ASan stack
abrt = data("hang-sigabrt-report.txt")
st = classify_hang(None, {"proc_state": "R", "cpu": 0.96, "gdb": "missing"}, report=abrt)
check("sigabrt: sig from the ASan ABRT stack", st["stack_sig"] == LOOP_SIG and
      st["hang"]["source"] == "sigabrt" and st["hang"]["type"] == "loop",
      (st["stack_sig"], st["hang"]))

# ---- no capture: never a stack from an unrelated report in the log
UB = """../sway-src/subprojects/wlroots/types/wlr_virtual_pointer_v1.c:186:63: runtime error: signed integer overflow: 2147483647 * 120 cannot be represented in type 'int'
    #0 0x7f9f16a0a991 in virtual_pointer_axis_discrete ../sway-src/subprojects/wlroots/types/wlr_virtual_pointer_v1.c:186
    #1 0x559f4b5539a6 in main ../sway-src/sway/main.c:395

"""
st = classify_hang(None, {"gdb": "missing"}, log=UB)
check("no capture: fallback sig, not the UBSan stack",
      st["stack_sig"] == "hang:no IPC reply within settle timeout" and
      st["hang"]["source"] is None and C.hang_stack_sig(st) is None, st["stack_sig"])
check("not a hang: hang_stack_sig None",
      C.hang_stack_sig({"kind": "asan", "stack_sig": LOOP_SIG}) is None)

print("\nFAILS:", FAIL)
sys.exit(1 if FAIL else 0)

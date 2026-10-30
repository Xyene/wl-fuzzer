#!/usr/bin/env python3
"""Unit tests (no compositor) for non-fatal UBSan handling with sway's rules:
classify(ubsan_fatal=False) must take kind/summary/stack_sig from the FATAL
error, never from an earlier recoverable UBSan report; ubsan_blocks() must
hold back a report that is still being written.

ubsan_fatal=True is byte-for-byte the pre-change classify() logic, so the
"halt" column below is also the "before" behaviour on non-halting logs."""
import os
import signal
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../..")))
from harness import classify as C  # noqa: E402
from targets.sway.instance import RULES  # noqa: E402

ubsan_blocks = C.ubsan_blocks


def classify(*a, **kw):
    return C.classify(*a, rules=RULES, **kw)


def parse_ubsan_site(block, m):
    return C.parse_ubsan_site(block, m, RULES)

FAIL = 0


def check(name, cond, detail=""):
    global FAIL
    print(("ok   " if cond else "FAIL ") + name + (("  " + detail) if detail else ""))
    if not cond:
        FAIL += 1


UB = """../sway-src/subprojects/wlroots/types/wlr_virtual_pointer_v1.c:186:63: runtime error: signed integer overflow: 2147483647 * 120 cannot be represented in type 'int'
    #0 0x7f9f16a0a991 in virtual_pointer_axis_discrete ../sway-src/subprojects/wlroots/types/wlr_virtual_pointer_v1.c:186
    #1 0x7f9f16a0a991 in virtual_pointer_axis_discrete ../sway-src/subprojects/wlroots/types/wlr_virtual_pointer_v1.c:166
    #2 0x7f9f180c4e26 in wl_closure_invoke ../sway-src/subprojects/wayland/src/connection.c:1243
    #3 0x559f4b5539a6 in main ../sway-src/sway/main.c:395

"""
UB_UNREACH = """../sway-src/sway/foo.c:10:3: runtime error: execution reached an unreachable program point
    #0 0x7f9f16a0a991 in foo_unreachable ../sway-src/sway/foo.c:10
    #1 0x559f4b5539a6 in main ../sway-src/sway/main.c:395

"""
ABRT = """=================================================================
==1==ERROR: AddressSanitizer: ABRT on unknown address 0x03e80001bd6b (pc 0x7f31 bp 0x7f31 sp 0x7fff T0)
    #0 0x7f31f469669c  (/lib/x86_64-linux-gnu/libc.so.6+0x9469c)
    #1 0x7f31f4641c41 in raise (/lib/x86_64-linux-gnu/libc.so.6+0x3fc41)
    #2 0x7f31f462a4ab in abort (/lib/x86_64-linux-gnu/libc.so.6+0x284ab)
    #3 0x7f31f462a4ab in __assert_fail (/lib/x86_64-linux-gnu/libc.so.6+0x284ab)
    #4 0x7f31f600a991 in wlr_xdg_surface_schedule_configure ../sway-src/subprojects/wlroots/types/xdg_shell/wlr_xdg_surface.c:168
    #5 0x7f31f600a991 in xdg_popup_handle_reposition ../sway-src/subprojects/wlroots/types/xdg_shell/wlr_xdg_popup.c:300
    #6 0x5647ba7ea9a6 in main ../sway-src/sway/main.c:395

SUMMARY: AddressSanitizer: ABRT (/lib/x86_64-linux-gnu/libc.so.6+0x9469c)
==1==ABORTING
"""
ASSERT_LINE = ("sway: types/xdg_shell/wlr_xdg_surface.c:168: wlr_xdg_surface_schedule_configure: "
               "Assertion `surface->initialized' failed.\n")
BUS = """=================================================================
==2==ERROR: AddressSanitizer: BUS on unknown address (pc 0x7fcd bp 0x7fff sp 0x7fff T0)
    #0 0x7fcd3a0e4c51 in xkb_keymap_new_from_buffer ../sway-src/subprojects/libxkbcommon/src/keymap.c:220
    #1 0x7fcd3ac091a5 in virtual_keyboard_keymap ../sway-src/subprojects/wlroots/types/wlr_virtual_keyboard_v1.c:68
    #2 0x55f22f46e9a6 in main ../sway-src/sway/main.c:395

SUMMARY: AddressSanitizer: BUS ../sway-src/subprojects/libxkbcommon/src/keymap.c:220 in xkb_keymap_new_from_buffer
"""
UB_SIG = "virtual_pointer_axis_discrete|virtual_pointer_axis_discrete|main"
ASSERT_SIG = "wlr_xdg_surface_schedule_configure|xdg_popup_handle_reposition|main"


def both(name, report, tail, rc_exit, rc_sig):
    h = classify(report, tail, rc_exit, rc_sig, ubsan_fatal=True)
    n = classify(report, tail, rc_exit, rc_sig, ubsan_fatal=False)
    print("  %-28s before/halt: %-6s %-60s | nonfatal: %-6s %s" % (
        name, h["kind"], h["stack_sig"], n["kind"], n["stack_sig"]))
    return h, n


print("case                           (before == halt-mode classification)")
# 1) overflow, then an assert (ASan ABRT report in asan.<pid>, ubsan in stderr)
h, n = both("ubsan -> assert(ABRT)", ABRT, "log\n" + UB + "more log\n" + ASSERT_LINE, None, 6)
check("before: assert misfiled as ubsan", h["kind"] == "ubsan" and h["stack_sig"] == UB_SIG)
check("nonfatal: ubsan->assert is assert", n["kind"] == "assert" and n["stack_sig"] == ASSERT_SIG,
      n["summary"])
# 2) overflow, then killed by a signal, no sanitizer report
h, n = both("ubsan -> SIGKILL", "", "log\n" + UB + "tail\n", None, signal.SIGKILL)
check("before: SIGKILL misfiled as ubsan", h["kind"] == "ubsan")
check("nonfatal: ubsan->SIGKILL is signal, no ubsan stack",
      n["kind"] == "signal" and "virtual_pointer" not in n["stack_sig"], n["stack_sig"])
# 3) overflow, then exit(1)
h, n = both("ubsan -> exit 1", "", UB + "[sway] fatal\n", 1, None)
check("nonfatal: ubsan->exit is exit", n["kind"] == "exit" and "virtual_pointer" not in n["stack_sig"],
      n["stack_sig"])
# 4) overflow, then ASan BUS: ASan already won before the change
h, n = both("ubsan -> asan BUS", BUS, UB, None, 6)
check("nonfatal: ubsan->BUS is asan BUS",
      n["kind"] == "asan" and n["stack_sig"] == "virtual_keyboard_keymap|main" and "BUS" in n["summary"])
check("halt: ubsan->BUS unchanged", h["kind"] == "asan" and h["stack_sig"] == "virtual_keyboard_keymap|main")
# 5) halting UBSan alone (the old 65f980292848 bucket): unchanged
h, n = both("halt ubsan alone", ABRT.replace("__assert_fail", "__ubsan_handle_mul_overflow"), UB, None, 6)
check("halt: ubsan alone stays ubsan", h["kind"] == "ubsan" and h["stack_sig"] == UB_SIG)
# 6) unrecoverable UBSan check in non-halting mode is still the fatal report
h, n = both("nonfatal unreachable", "", UB + UB_UNREACH, 1, None)
check("nonfatal: unreachable is ubsan", n["kind"] == "ubsan" and n["stack_sig"].startswith("foo_unreachable"),
      n["stack_sig"])

# ubsan_blocks: incremental / partial
blocks, consumed = ubsan_blocks("x\n" + UB, final=False)
check("blocks: terminated report parsed", len(blocks) == 1 and consumed == len("x\n" + UB))
part = "x\n" + UB.split("    #2")[0]          # head + 2 frames, still being written
blocks, consumed = ubsan_blocks(part, final=False)
check("blocks: unterminated report held back", blocks == [] and consumed == 2, str(consumed))
blocks, consumed = ubsan_blocks(part, final=True)
check("blocks: final flushes it", len(blocks) == 1)
blocks, _ = ubsan_blocks(UB + "noise\n" + UB_UNREACH, final=False)
s0 = parse_ubsan_site(UB[blocks[0][0]:blocks[0][1]], blocks[0][2])
check("site: loc/type/sig", s0["loc"] == "subprojects/wlroots/types/wlr_virtual_pointer_v1.c:186:63"
      and s0["type"] == "signed integer overflow" and s0["stack_sig"] == UB_SIG, repr(s0["loc"]))
check("site: two blocks", len(blocks) == 2)

# UAF secondary key from ASan freed-by / allocated-by stacks
UAF_TEMPLATE = """=================================================================
==9==ERROR: AddressSanitizer: heap-use-after-free on address 0x606000001234 at pc 0x55 bp 0x7f sp 0x7f
READ of size 8 at 0x606000001234 thread T0
    #0 0x7f1 in wl_list_remove ../sway-src/subprojects/wayland/src/wayland-util.c:55
    #1 0x7f2 in seat_client_destroy ../sway-src/sway/input/seat.c:100

freed by thread T0 here:
    #0 0x7f3 in free (/lib/libasan.so.8+0x1)
    #1 0x7f4 in %s ../sway-src/subprojects/wlroots/types/wlr_seat.c:200

previously allocated by thread T0 here:
    #0 0x7f5 in calloc (/lib/libasan.so.8+0x2)
    #1 0x7f6 in wlr_seat_create ../sway-src/subprojects/wlroots/types/wlr_seat.c:50

SUMMARY: AddressSanitizer: heap-use-after-free ../sway-src/sway/input/seat.c:100 in seat_client_destroy
"""
uaf_a = classify(UAF_TEMPLATE % "wlr_seat_destroy", "", 1, None, ubsan_fatal=False)
uaf_b = classify(UAF_TEMPLATE % "wlr_output_destroy", "", 1, None, ubsan_fatal=False)
check("uaf_freed_sig_parsed", uaf_a.get("freed_sig") == "wlr_seat_destroy", str(uaf_a))
check("uaf_alloc_sig_parsed", uaf_a.get("alloc_sig") == "wlr_seat_create", str(uaf_a))
check("uaf_keys_differ",
      uaf_a["stack_sig"] == uaf_b["stack_sig"] and uaf_a.get("uaf_key") != uaf_b.get("uaf_key"),
      str((uaf_a.get("uaf_key"), uaf_b.get("uaf_key"))))

# LeakSanitizer classification
LSAN = """=================================================================
==42==ERROR: LeakSanitizer: detected memory leaks

Direct leak of 64 byte(s) in 1 object(s) allocated from:
    #0 0x7f1 in calloc (/lib/libasan.so.8+0x1)
    #1 0x7f2 in xdg_toplevel_create ../sway-src/subprojects/wlroots/types/xdg_shell/wlr_xdg_toplevel.c:120
    #2 0x7f3 in handle_new_xdg_toplevel ../sway-src/sway/desktop/xdg_shell.c:500

SUMMARY: AddressSanitizer: 64 byte(s) leaked in 1 allocation(s).
"""
ls = classify(LSAN, "", 1, None, ubsan_fatal=False)
check("lsan_kind_leak", ls["kind"] == "leak", str(ls))
check("lsan_stack_sig", ls["stack_sig"] == "xdg_toplevel_create|handle_new_xdg_toplevel", ls["stack_sig"])
check("lsan_summary", "64 byte(s) leaked" in ls["summary"], ls["summary"])

print("\nFAILS:", FAIL)
sys.exit(1 if FAIL else 0)

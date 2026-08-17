#!/usr/bin/env python3
"""Classification with labwc's rules on reports recorded from the labwc
target (asan builds; binary paths shortened to /opt/labwc). No compositor.

- a known wlroots bug (virtual-keyboard keymap SIGBUS) gets the same
  stack_sig as on sway: wlroots frames are ours, libxkbcommon's are not;
- a labwc assert and a labwc UBSan report key on labwc's own frames;
- source paths are the same for every build variant (../labwc-src/...),
  so UBSan site keys of asan and asan-merge builds agree."""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../..")))
from harness import classify as C  # noqa: E402
from targets.labwc.instance import RULES  # noqa: E402

FAIL = 0


def check(name, cond, detail=""):
    global FAIL
    print(("ok   " if cond else "FAIL ") + name + (("  " + detail) if detail else ""))
    if not cond:
        FAIL += 1


# wlroots virtual_keyboard_keymap mmaps the client's keymap with the
# client's size: SIGBUS past the end of the file (seen on sway as
# virtual_keyboard_keymap|main)
BUS = '=================================================================\n==29318==ERROR: AddressSanitizer: BUS on unknown address (pc 0x7f709e0e4c51 bp 0x7ffd5330d5b0 sp 0x7ffd5330d560 T0)\n==29318==The signal is caused by a READ memory access.\n==29318==Hint: this fault was caused by a dereference of a high value address (see register values below).  Disassemble the provided pc to learn which register was used.\n    #0 0x7f709e0e4c51 in xkb_keymap_new_from_buffer ../labwc-src/subprojects/libxkbcommon/src/keymap.c:220\n    #1 0x55ea49761375 in virtual_keyboard_keymap ../labwc-src/subprojects/wlroots/types/wlr_virtual_keyboard_v1.c:68\n    #2 0x7f709bffc6cd  (/lib/x86_64-linux-gnu/libffi.so.8+0x76cd)\n    #3 0x7f709bffb97d  (/lib/x86_64-linux-gnu/libffi.so.8+0x697d)\n    #4 0x7f709bffc1aa in ffi_call (/lib/x86_64-linux-gnu/libffi.so.8+0x71aa)\n    #5 0x7f709e6d2e26 in wl_closure_invoke ../labwc-src/subprojects/wayland/src/connection.c:1243\n    #6 0x7f709e6b7438 in wl_client_connection_data ../labwc-src/subprojects/wayland/src/wayland-server.c:498\n    #7 0x7f709e6c375e in wl_event_loop_dispatch ../labwc-src/subprojects/wayland/src/event-loop.c:1059\n    #8 0x7f709e6b69cb in wl_display_run ../labwc-src/subprojects/wayland/src/wayland-server.c:1741\n    #9 0x55ea493bcdda in main ../labwc-src/src/main.c:294\n    #10 0x7f709c058ca7  (/lib/x86_64-linux-gnu/libc.so.6+0x29ca7)\n    #11 0x7f709c058d64 in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29d64)\n    #12 0x55ea493c0d10 in _start (/opt/labwc/bin/labwc+0x6e3d10)\n\nAddressSanitizer can not provide additional info.\nSUMMARY: AddressSanitizer: BUS ../labwc-src/subprojects/libxkbcommon/src/keymap.c:220 in xkb_keymap_new_from_buffer\n'
BUS_LOG = "AddressSanitizer:DEADLYSIGNAL\n"

# labwc magnifier: ZoomIn before the first magnified frame
MAG = '=================================================================\n==29767==ERROR: AddressSanitizer: ABRT on unknown address 0x03e800007447 (pc 0x7fec3ee9969c bp 0x000000001000 sp 0x7ffd2d4a9870 T0)\n    #0 0x7fec3ee9969c  (/lib/x86_64-linux-gnu/libc.so.6+0x9469c)\n    #1 0x7fec3ee44c41 in raise (/lib/x86_64-linux-gnu/libc.so.6+0x3fc41)\n    #2 0x7fec3ee2d4ab in abort (/lib/x86_64-linux-gnu/libc.so.6+0x284ab)\n    #3 0x7fec3ee2d41f  (/lib/x86_64-linux-gnu/libc.so.6+0x2841f)\n    #4 0x55b1109dc3ac in magnifier_draw ../labwc-src/src/magnifier.c:72\n    #5 0x55b110aa5438 in lab_wlr_scene_output_commit ../labwc-src/src/common/scene-helpers.c:132\n    #6 0x55b110a2d314 in handle_output_frame ../labwc-src/src/output.c:277\n    #7 0x7fec4148871a in wl_signal_emit_mutable ../labwc-src/subprojects/wayland/src/wayland-server.c:2576\n    #8 0x55b110c58f68 in wlr_output_send_frame ../labwc-src/subprojects/wlroots/types/output/output.c:850\n    #9 0x55b110c58f68 in wlr_output_send_frame ../labwc-src/subprojects/wlroots/types/output/output.c:847\n    #10 0x55b110c34e02 in signal_frame ../labwc-src/subprojects/wlroots/backend/headless/output.c:115\n    #11 0x7fec41498555 in wl_timer_heap_dispatch ../labwc-src/subprojects/wayland/src/event-loop.c:529\n    #12 0x7fec41498555 in wl_event_loop_dispatch ../labwc-src/subprojects/wayland/src/event-loop.c:1052\n    #13 0x7fec4148b9cb in wl_display_run ../labwc-src/subprojects/wayland/src/wayland-server.c:1741\n    #14 0x55b1109f8dda in main ../labwc-src/src/main.c:294\n    #15 0x7fec3ee2eca7  (/lib/x86_64-linux-gnu/libc.so.6+0x29ca7)\n    #16 0x7fec3ee2ed64 in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29d64)\n    #17 0x55b1109fcd10 in _start (/opt/labwc/bin/labwc+0x6e4d10)\n\nAddressSanitizer can not provide additional info.\nSUMMARY: AddressSanitizer: ABRT (/lib/x86_64-linux-gnu/libc.so.6+0x9469c) \n==29767==ABORTING\n\n\n'
MAG_LOG = ("labwc: ../labwc-src/src/magnifier.c:72: magnifier_draw: "
           "Assertion `mag_scale >= 1.0' failed.\n")

# labwc session lock: idle focus update after the lock surface is gone
UB = "../labwc-src/src/session-lock.c:64:3: runtime error: member access within null pointer of type 'struct wlr_session_lock_surface_v1'\n    #0 0x5610a6ba421f in update_focus ../labwc-src/src/session-lock.c:64\n    #1 0x7fa0c6eb0956 in wl_event_loop_dispatch_idle ../labwc-src/subprojects/wayland/src/event-loop.c:972\n    #2 0x7fa0c6eb179a in wl_event_loop_dispatch ../labwc-src/subprojects/wayland/src/event-loop.c:1064\n    #3 0x7fa0c6ea49cb in wl_display_run ../labwc-src/subprojects/wayland/src/wayland-server.c:1741\n    #4 0x5610a6b50dda in main ../labwc-src/src/main.c:294\n    #5 0x7fa0c4846ca7  (/lib/x86_64-linux-gnu/libc.so.6+0x29ca7)\n    #6 0x7fa0c4846d64 in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29d64)\n    #7 0x5610a6b54d10 in _start (/opt/labwc/bin/labwc+0x6e4d10)\n\n"
UB_ABRT = '=================================================================\n==29777==ERROR: AddressSanitizer: ABRT on unknown address 0x03e800007451 (pc 0x7fa0c48b169c bp 0x7fa0c5023098 sp 0x7fff1f2d5370 T0)\n    #0 0x7fa0c48b169c  (/lib/x86_64-linux-gnu/libc.so.6+0x9469c)\n    #1 0x7fa0c485cc41 in raise (/lib/x86_64-linux-gnu/libc.so.6+0x3fc41)\n    #2 0x7fa0c48454ab in abort (/lib/x86_64-linux-gnu/libc.so.6+0x284ab)\n    #3 0x7fa0c4a1870e in __sanitizer::Abort() ../../../../src/libsanitizer/sanitizer_common/sanitizer_posix_libcdep.cpp:143\n    #4 0x7fa0c4a3fc8b in __sanitizer::Die() ../../../../src/libsanitizer/sanitizer_common/sanitizer_termination.cpp:58\n    #5 0x7fa0c4a19194 in __ubsan::ScopedReport::~ScopedReport() ../../../../src/libsanitizer/ubsan/ubsan_diag.cpp:402\n    #6 0x7fa0c4a1d714 in handleTypeMismatchImpl ../../../../src/libsanitizer/ubsan/ubsan_handlers.cpp:137\n    #7 0x7fa0c4a1e99e in __ubsan_handle_type_mismatch_v1 ../../../../src/libsanitizer/ubsan/ubsan_handlers.cpp:142\n    #8 0x5610a6ba421f in update_focus ../labwc-src/src/session-lock.c:64\n    #9 0x7fa0c6eb0956 in wl_event_loop_dispatch_idle ../labwc-src/subprojects/wayland/src/event-loop.c:972\n    #10 0x7fa0c6eb179a in wl_event_loop_dispatch ../labwc-src/subprojects/wayland/src/event-loop.c:1064\n    #11 0x7fa0c6ea49cb in wl_display_run ../labwc-src/subprojects/wayland/src/wayland-server.c:1741\n    #12 0x5610a6b50dda in main ../labwc-src/src/main.c:294\n    #13 0x7fa0c4846ca7  (/lib/x86_64-linux-gnu/libc.so.6+0x29ca7)\n    #14 0x7fa0c4846d64 in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29d64)\n    #15 0x5610a6b54d10 in _start (/opt/labwc/bin/labwc+0x6e4d10)\n\nAddressSanitizer can not provide additional info.\nSUMMARY: AddressSanitizer: ABRT (/lib/x86_64-linux-gnu/libc.so.6+0x9469c) \n==29777==ABORTING\n\n\n'

st = C.classify(BUS, BUS_LOG, None, 7, rules=RULES)
check("bus: kind", st["kind"] == "asan", st["kind"])
check("bus: sig", st["stack_sig"] == "virtual_keyboard_keymap|main", st["stack_sig"])

st = C.classify(MAG, MAG_LOG, None, 6, rules=RULES)
check("assert: kind", st["kind"] == "assert", st["kind"])
check("assert: sig", st["stack_sig"] ==
      "magnifier_draw|lab_wlr_scene_output_commit|handle_output_frame", st["stack_sig"])
check("assert: summary", "magnifier_draw: Assertion" in st["summary"], st["summary"])

st = C.classify(UB_ABRT, UB + "AddressSanitizer:DEADLYSIGNAL\n", None, 6, rules=RULES)
check("ubsan: kind", st["kind"] == "ubsan", st["kind"])
check("ubsan: sig", st["stack_sig"] == "update_focus|main", st["stack_sig"])

st = C.classify(UB_ABRT, UB, None, 6, rules=RULES, ubsan_fatal=False)
check("ubsan nonfatal: the abort wins", st["kind"] != "ubsan", st["kind"])

blocks, _ = C.ubsan_blocks(UB, final=True)
m = C._UB_HEAD_RE.match(UB.split("\n", 1)[0])
site = C.parse_ubsan_site(UB[blocks[0][0]:blocks[0][1]], m, RULES)
check("site: loc without the variant", site["loc"] == "src/session-lock.c:64:3", site["loc"])
check("site: sig", site["stack_sig"] == "update_focus|main", site["stack_sig"])

for loc, ours in (("../labwc-src/src/view.c:10", True),
                  ("../labwc-src/subprojects/wlroots/types/scene/wlr_scene.c:1", True),
                  ("/opt/labwc/bin/labwc+0x1234", True),
                  ("../labwc-src/subprojects/wayland/src/connection.c:1243", False),
                  ("../labwc-src/subprojects/libxkbcommon/src/keymap.c:220", False),
                  ("../labwc-src/subprojects/pixman/pixman/pixman.c:1", False),
                  ("/lib/x86_64-linux-gnu/libc.so.6+0x29ca7", False)):
    check("ours: " + loc, C._is_ours("f", loc, RULES) == ours)

print("\nFAILS: %d" % FAIL)
sys.exit(1 if FAIL else 0)

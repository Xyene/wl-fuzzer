#!/usr/bin/env python3
"""Offline tests of targets/sway/xwl.py: Xwayland death classification on
recorded Xwayland output, the wrapper, and the instance's Xwayland switch."""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "../../..")))

from targets.sway import xwl  # noqa: E402
from targets.sway import instance  # noqa: E402

PASS = FAIL = 0


def check(name, cond, info=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("ok   %s" % name)
    else:
        FAIL += 1
        print("FAIL %s %s" % (name, info))


def death(log, status):
    d = tempfile.mkdtemp(prefix="xwl-test-")
    with open(os.path.join(d, xwl.LOG), "w") as f:
        f.write(log)
    with open(os.path.join(d, xwl.STATUS), "w") as f:
        f.write(status)
    return xwl.classify_death(d)


# alive (started, no exit): nothing to report
check("alive", death("", "start 123\n") is None)

# a protocol error the compositor sent to Xwayland's Wayland connection
st = death("wl_display@1: error 1: invalid arguments for wl_surface@31.attach\n"
           "(EE) failed to dispatch Wayland events: Invalid argument\n"
           "(EE)\nFatal server error:\n(EE) failed to dispatch Wayland events\n",
           "start 123\nexit 123 134\n")
check("proto_kind", st and st["kind"] == "xwayland" and st["signal"] == 6, st)
check("proto_sig", st and st["stack_sig"] ==
      "xwayland|protocol error from compositor: wl_display@N: error N: "
      "invalid arguments for wl_surface@N.attach", st and st["stack_sig"])

# a crash with a symbolized backtrace
st = death("(EE)\n(EE) Backtrace:\n"
           "(EE) 0: /usr/bin/Xwayland (xorg_backtrace+0x4d) [0x55d1]\n"
           "(EE) 1: /usr/bin/Xwayland (OsSigHandler+0x29) [0x55d2]\n"
           "(EE) 2: /lib/x86_64-linux-gnu/libc.so.6 (__sigaction+0x50) [0x7f]\n"
           "(EE) 3: /usr/bin/Xwayland (xwl_window_post_damage+0x10) [0x55d3]\n"
           "(EE) 4: /usr/bin/Xwayland (xwl_screen_post_damage+0x20) [0x55d4]\n"
           "(EE) 5: /usr/bin/Xwayland (BlockHandler+0x30) [0x55d5]\n"
           "(EE)\n(EE) Segmentation fault at address 0x0\n(EE)\nFatal server error:\n"
           "(EE) Caught signal 11 (Segmentation fault). Server aborting\n",
           "start 9\nexit 9 134\n")
check("bt_sig", st and st["stack_sig"] ==
      "xwayland|xwl_window_post_damage|xwl_screen_post_damage|BlockHandler",
      st and st["stack_sig"])
check("bt_summary", st and "Caught signal 11" in st["summary"], st and st["summary"])

# killed without a word (SIGKILL): signal only
st = death("", "start 5\nexit 5 137\n")
check("killed", st and st["stack_sig"] == "xwayland|killed by signal N" and st["signal"] == 9,
      st and st["stack_sig"])

# deaths a program's kill ops caused are not findings; a later death is
# classified from its own Xwayland's output
SEGV = "(EE)\nFatal server error:\n(EE) Caught signal 11 (Segmentation fault). Server aborting\n"
check("kill_deliberate", death("wlfz-xwayland-start 5\n" + SEGV + "wlfz-xwayland-start 8\n",
                               "start 5\nkill 5 6\nexit 5 134\nstart 8\n") is None)
check("killwm_deliberate", death("", "start 5\nkillwm 5 6\nexit 5 0\nstart 8\n") is None)
st = death("", "start 5\nkillwm 5 6\nexit 5 134\nstart 8\n")
check("killwm_crash", st and st["signal"] == 6, st)
st = death("wlfz-xwayland-start 5\n" + SEGV + "wlfz-xwayland-start 8\n(EE) failed to "
           "dispatch Wayland events: Broken pipe\n", "start 5\nkill 5 6\nexit 5 134\n"
           "start 8\nexit 8 1\n")
check("kill_then_death", st and st["exit_code"] == 1 and "Caught signal" not in st["summary"]
      and "failed to dispatch" in st["summary"], st and st["summary"])
check("kill_other_pid", death("", "start 5\nkill 9 10\nexit 5 137\n") is not None)
d0 = tempfile.mkdtemp(prefix="xwl-kills-")
with open(os.path.join(d0, xwl.STATUS), "w") as f:
    f.write("start 5\nkill 5 6\nexit 5 137\nstart 8\nkillwm 8 9\nexit 8 0\nstart 11\n")
check("kills", xwl.kills(d0) == 2 and len(xwl.exits(d0)) == 0 and
      len(xwl.exits(d0, deliberate=True)) == 2)

# the wrapper strips the harness environment and records start and exit
d = tempfile.mkdtemp(prefix="xwl-wrap-")
w = xwl.write_wrapper(d)
fake = os.path.join(d, "fake-xwayland")
with open(fake, "w") as f:
    f.write("#!/bin/sh\necho \"args $*\"\nenv\nexit 3\n")
os.chmod(fake, 0o755)
env = {"PATH": "/usr/bin:/bin", "WLFZ_XWL_DIR": d, "WLFZ_XWAYLAND_BIN": fake,
       "LD_LIBRARY_PATH": "/x", "ASAN_OPTIONS": "a", "UBSAN_OPTIONS": "u",
       "FUZZ_COV_SHM": "/c", "LD_PRELOAD": "/p.so", "WAYLAND_SOCKET": "7"}
rc = os.spawnve(os.P_WAIT, w, [w, ":3", "-rootless"], env)
with open(os.path.join(d, xwl.LOG)) as f:
    out = f.read()
check("wrap_rc", rc == 3, rc)
check("wrap_args", "args :3 -rootless" in out, out)
check("wrap_env", "WAYLAND_SOCKET=7" in out and not any(
    k + "=" in out for k in ("LD_LIBRARY_PATH", "ASAN_OPTIONS", "UBSAN_OPTIONS",
                             "FUZZ_COV_SHM", "LD_PRELOAD", "WLFZ_XWL_DIR")), out)
check("wrap_status", len(xwl.exits(d)) == 1 and xwl.exits(d)[0][1] == 3, xwl.exits(d))
check("wrap_mark", out.startswith("%s %d\n" % (xwl.LOG_MARK, xwl.exits(d)[0][0])), out[:80])

# display lookup by lock file pid
check("display_none", xwl.display_of(2 ** 22 + 12345) is None)

# which instances run Xwayland
old = os.environ.pop("WLFZ_SWAY_XWAYLAND", None)
check("xwl_variant", instance.has_xwayland(build="asan-input-xwl"))
check("xwl_variant_off", not instance.has_xwayland(build="asan-input-nonexistent"))
check("xwl_synth", instance.has_synth_input(build="asan-input-xwl") and
      not instance.has_synth_input(build="asan-xwl"))
os.environ["WLFZ_SWAY_XWAYLAND"] = "1"
check("xwl_env_on", instance.has_xwayland(build="asan"))
os.environ["WLFZ_SWAY_XWAYLAND"] = "0"
check("xwl_env_off", not instance.has_xwayland(build="asan-xwl"))
if old is None:
    os.environ.pop("WLFZ_SWAY_XWAYLAND")
else:
    os.environ["WLFZ_SWAY_XWAYLAND"] = old
check("variants", "planted-input-xwl" in instance.VARIANTS and
      "asan-xwl" in instance.SANITIZED and "plain-xwl" not in instance.SANITIZED)

print("%d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)

#!/usr/bin/env python3
"""Unit tests for targets/sway/uinput.py, --libinput-uinput plumbing in
TargetSpec/SwayInstance, and XCURSOR_PATH fixture wiring (no /dev/uinput or
compositor required)."""
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, REPO)

from harness.targetspec import TargetSpec  # noqa: E402
from targets.sway import instance as I  # noqa: E402
from targets.sway import uinput as U  # noqa: E402

FAIL = 0


def check(name, cond, detail=""):
    global FAIL
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else "  " + str(detail)))
    if not cond:
        FAIL += 1


# ---- uinput struct layouts and device descriptors -------------------------
s = U.pack_setup("wlfz_uinput_mouse_w0", 0x046D, 0xC077)
check("setup_struct_size_92", len(s) == 92, len(s))
a = U.pack_abs_setup(U.ABS_X, 0, 3200, resolution=32)
check("abs_setup_struct_size_28", len(a) == 28, len(a))

specs = U.device_specs(worker_id=3)
names = [d["name"] for d in specs]
check("four_device_kinds", len(specs) == 4, names)
check("names_prefixed", all(n.startswith("wlfz_uinput_") and n.endswith("_w3") for n in names),
      names)
check("touchpad_buttonpad_prop", any(U.INPUT_PROP_BUTTONPAD in d["propbits"] for d in specs))
check("touch_direct_prop", any(U.INPUT_PROP_DIRECT in d["propbits"] for d in specs))

ok, why = U.available("/nonexistent/uinput-test")
check("unavailable_path", (not ok) and ("--device /dev/uinput" in why), (ok, why))

# ---- TargetSpec --libinput-uinput plumbing --------------------------------
sp0 = TargetSpec(target="sway", build="asan")
check("default_off", sp0.libinput_uinput is False)
check("default_not_in_cli", "--libinput-uinput" not in sp0.cli_args())
check("default_not_in_json", "libinput_uinput" not in json.loads(sp0.to_json()))

sp1 = TargetSpec(target="sway", build="asan", libinput_uinput=True)
check("flag_in_cli", "--libinput-uinput" in sp1.cli_args(), sp1.cli_args())
rt = TargetSpec.from_json(sp1.to_json())
check("json_roundtrip", rt.libinput_uinput is True)
check("with_variant_preserves", sp1.with_variant("bar:1").libinput_uinput is True)


def spec_err(**kw):
    try:
        TargetSpec(**kw)
    except SystemExit as e:
        return str(e)
    return None


check("reject_none_target", spec_err(target="none", libinput_uinput=True) is not None)
check("reject_labwc_target", spec_err(target="labwc", libinput_uinput=True) is not None)
check("reject_compositor", spec_err(target="sway", compositor="true",
                                    libinput_uinput=True) is not None)

# ---- SwayInstance.setup() env for libinput_uinput and XCURSOR_PATH --------
tmp = tempfile.mkdtemp(prefix="wlfz-uinput-test-")
try:
    inst0 = I.SwayInstance(worker_id=0, root="/tmp/fake-sway", coverage=False)
    inst0.dir = tmp
    env0 = {}
    inst0.setup(env0)
    check("plain_backends", env0.get("WLR_BACKENDS") == "headless", env0)
    check("plain_no_libseat", "LIBSEAT_BACKEND" not in env0, env0)
    check("xcursor_path_set", env0.get("XCURSOR_PATH") == I.XCURSOR_DIR
          and os.path.isfile(os.path.join(I.XCURSOR_DIR, "default", "index.theme")), env0)

    inst1 = I.SwayInstance(worker_id=1, root="/tmp/fake-sway", coverage=False,
                           libinput_uinput=True)
    inst1.dir = tmp
    env1 = {}
    inst1.setup(env1)
    check("libinput_backends", env1.get("WLR_BACKENDS") == "headless,libinput", env1)
    check("libinput_noop_seat", env1.get("LIBSEAT_BACKEND") == "noop", env1)

    env2 = {"SEATD_SOCK": "/run/seatd.sock"}
    inst1.setup(env2)
    check("libinput_respects_seatd_sock", "LIBSEAT_BACKEND" not in env2, env2)

    os.environ["WLFZ_SWAY_XCURSOR"] = "0"
    try:
        env3 = {}
        inst0.setup(env3)
        check("xcursor_disable_env", "XCURSOR_PATH" not in env3, env3)
    finally:
        os.environ.pop("WLFZ_SWAY_XCURSOR", None)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\nFAILS:", FAIL)
sys.exit(1 if FAIL else 0)

#!/usr/bin/env python3
"""Unit tests for targets/sway/uinput.py, --libinput-uinput plumbing in
TargetSpec/SwayInstance, private udev db helpers, forbidden key checks,
boot-time GET_INPUTS invariant, and XCURSOR_PATH fixture wiring (no
/dev/uinput or compositor required)."""
import json
import os
import shutil
import stat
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
check("ui_get_sysname_ioctl", U.UI_GET_SYSNAME == 0x8040552C, hex(U.UI_GET_SYSNAME))

specs = U.device_specs(worker_id=3)
names = [d["name"] for d in specs]
check("four_device_kinds", len(specs) == 4, names)
check("names_prefixed", all(n.startswith("wlfz_uinput_") and n.endswith("_w3") for n in names),
      names)
check("touchpad_buttonpad_prop", any(U.INPUT_PROP_BUTTONPAD in d["propbits"] for d in specs))
check("touch_direct_prop", any(U.INPUT_PROP_DIRECT in d["propbits"] for d in specs))

# ---- Keyboard key safety & no forbidden system/power/destructive keys -----
must_forbid = {
    "KEY_SYSRQ": 99,
    "KEY_DELETE": 111,
    "KEY_POWER": 116,
    "KEY_SLEEP": 142,
    "KEY_SUSPEND": 205,
    "KEY_WAKEUP": 143,
    "KEY_RESTART": 408,
}
check("forbidden_table_complete",
      all(U.FORBIDDEN_KBD_KEYS.get(k) == v for k, v in must_forbid.items()),
      U.FORBIDDEN_KBD_KEYS)
check("kbd_keys_free_of_forbidden",
      not (set(U.KBD_KEYS) & U.FORBIDDEN_KBD_KEYCODES),
      sorted(set(U.KBD_KEYS) & U.FORBIDDEN_KBD_KEYCODES))
check("all_specs_free_of_forbidden",
      all(not (set(d["keybits"]) & U.FORBIDDEN_KBD_KEYCODES) for d in specs))

bad_spec = dict(specs[3], keybits=list(U.KBD_KEYS) + [U.FORBIDDEN_KBD_KEYS["KEY_SYSRQ"]])
try:
    U.UinputDevices(specs=[bad_spec])._create_one(bad_spec, write_udev=False)
    check("create_rejects_forbidden_key", False, "did not raise ValueError")
except ValueError as e:
    check("create_rejects_forbidden_key", "forbidden" in str(e), str(e))

# ---- udev_props on all 4 device kinds -------------------------------------
by_name = {d["name"]: d for d in specs}
check("udev_props_mouse",
      by_name["wlfz_uinput_mouse_w3"]["udev_props"] == {
          "ID_INPUT": "1", "ID_INPUT_MOUSE": "1", "ID_SEAT": "seat0"})
check("udev_props_touchpad",
      by_name["wlfz_uinput_touchpad_w3"]["udev_props"] == {
          "ID_INPUT": "1", "ID_INPUT_TOUCHPAD": "1",
          "ID_INPUT_TOUCHPAD_INTEGRATION": "internal", "ID_SEAT": "seat0"})
check("udev_props_touch",
      by_name["wlfz_uinput_touch_w3"]["udev_props"] == {
          "ID_INPUT": "1", "ID_INPUT_TOUCHSCREEN": "1", "ID_SEAT": "seat0"})
check("udev_props_kbd",
      by_name["wlfz_uinput_kbd_w3"]["udev_props"] == {
          "ID_INPUT": "1", "ID_INPUT_KEY": "1", "ID_INPUT_KEYBOARD": "1",
          "ID_SEAT": "seat0"})

ok, why = U.available("/nonexistent/uinput-test")
check("unavailable_path", (not ok) and ("--device /dev/uinput" in why), (ok, why))

# ---- Private udev db helpers & sysfs event lookup -------------------------
tmp = tempfile.mkdtemp(prefix="wlfz-uinput-test-")
try:
    fake_sys = os.path.join(tmp, "sys")
    fake_dev = os.path.join(tmp, "dev")
    fake_udev = os.path.join(tmp, "udev")
    os.makedirs(os.path.join(fake_sys, "devices", "virtual", "input", "input42", "event19"))
    os.makedirs(os.path.join(fake_dev, "input"))
    os.makedirs(fake_udev)
    with open(os.path.join(fake_sys, "devices", "virtual", "input", "input42", "event19", "dev"), "w") as f:
        f.write("13:83\n")
    with open(os.path.join(fake_dev, "input", "event19"), "w") as f:
        f.write("")

    ev, maj, mn, node = U.find_event_node("input42", sys_root=fake_sys, dev_root=fake_dev, timeout_s=0.1)
    check("find_event_node_ok", (ev, maj, mn, node) == (
        "event19", 13, 83, os.path.join(fake_dev, "input", "event19")), (ev, maj, mn, node))

    try:
        U.find_event_node("input999", sys_root=fake_sys, dev_root=fake_dev, timeout_s=0.01)
        check("find_event_node_missing_raises", False)
    except OSError:
        check("find_event_node_missing_raises", True)

    check("use_private_udev_writable_empty", U.use_private_udev(fake_udev) is True)
    with open(os.path.join(fake_udev, "control"), "w") as f:
        f.write("")
    check("use_private_udev_false_with_control", U.use_private_udev(fake_udev) is False)
    os.unlink(os.path.join(fake_udev, "control"))
    check("use_private_udev_missing_dir", U.use_private_udev(os.path.join(tmp, "nope")) is False)

    p = U.write_udev_entry(13, 83, by_name["wlfz_uinput_mouse_w3"]["udev_props"],
                           udev_dir=fake_udev, init_usec=123456)
    check("udev_entry_path", p == os.path.join(fake_udev, "data", "c13:83"), p)
    with open(p, "r", encoding="ascii") as f:
        content = f.read()
    expected_db = "I:123456\nE:ID_INPUT=1\nE:ID_INPUT_MOUSE=1\nE:ID_SEAT=seat0\nV:1\n"
    check("udev_entry_content", content == expected_db, repr(content))
    check("udev_entry_mode", stat.S_IMODE(os.stat(p).st_mode) == 0o644,
          oct(stat.S_IMODE(os.stat(p).st_mode)))
    check("udev_no_leftover_tmp", os.listdir(os.path.join(fake_udev, "data")) == ["c13:83"],
          os.listdir(os.path.join(fake_udev, "data")))
    U.remove_udev_entry(p)
    check("udev_entry_removed", not os.path.exists(p))
    U.remove_udev_entry(p)  # idempotent
    check("udev_entry_remove_idempotent", True)

    # ---- Boot-time GET_INPUTS invariant -----------------------------------
    ok_inputs = [
        {"name": "wlfz_uinput_mouse_w0", "identifier": "1133:49271:wlfz_uinput_mouse_w0",
         "type": "pointer", "libinput": {"send_events": "enabled"}},
        {"name": "wlfz_uinput_kbd_w0", "identifier": "1241:361:wlfz_uinput_kbd_w0",
         "type": "keyboard", "libinput": {"send_events": "enabled"}},
        {"name": "wlfz_uinput_mouse_w1", "identifier": "1133:49271:wlfz_uinput_mouse_w1",
         "type": "pointer", "libinput": {"send_events": "enabled"}},
        {"name": "wlfz synth ptr 0", "identifier": "0:0:wlfz_synth_ptr_0", "type": "pointer"},
        {"name": "wlr_virtual_keyboard_v1", "identifier": "0:0:wlr_virtual_keyboard_v1",
         "type": "keyboard"},
    ]
    check("boot_invariant_accepts_valid",
          I.check_libinput_uinput_inputs(
              ok_inputs, expected_names=["wlfz_uinput_mouse_w0", "wlfz_uinput_kbd_w0"]) is None)
    check("boot_invariant_accepts_empty_when_no_expected",
          I.check_libinput_uinput_inputs([], expected_names=None) is None)
    check("boot_invariant_rejects_none",
          I.check_libinput_uinput_inputs(None) is not None)
    check("boot_invariant_rejects_missing_expected",
          I.check_libinput_uinput_inputs(
              ok_inputs, expected_names=["wlfz_uinput_touchpad_w0"]) is not None)

    host_leak = ok_inputs + [
        {"name": "Logitech G502 HERO SE", "identifier": "1133:49291:Logitech_G502_HERO_SE",
         "type": "pointer", "libinput": {"send_events": "enabled"}},
    ]
    err = I.check_libinput_uinput_inputs(host_leak, expected_names=["wlfz_uinput_mouse_w0"])
    check("boot_invariant_rejects_host_device",
          err is not None and "Logitech G502 HERO SE" in err, err)

    spoof_libinput = [
        {"name": "wlfz synth ptr 0", "identifier": "0:0:wlfz_synth_ptr_0",
         "type": "pointer", "libinput": {"send_events": "enabled"}},
    ]
    check("boot_invariant_rejects_libinput_synth_spoof",
          I.check_libinput_uinput_inputs(spoof_libinput) is not None)

    # ---- TargetSpec --libinput-uinput plumbing ----------------------------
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

    # ---- SwayInstance.setup() env for libinput_uinput and XCURSOR_PATH ----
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

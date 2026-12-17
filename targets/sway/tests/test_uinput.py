#!/usr/bin/env python3
"""Unit tests for targets/sway/uinput.py, --libinput-uinput plumbing in
TargetSpec/SwayInstance, private udev db helpers, forbidden key checks,
boot-time GET_INPUTS invariant, and XCURSOR_PATH fixture wiring (no
/dev/uinput or compositor required)."""
import array
import ctypes
import errno
import json
import os
import shutil
import socket
import stat
import struct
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

# ---- Seat naming & udev_props on all 4 device kinds -----------------------
sn1 = U.default_seat_name(worker_id=3, pid=1234)
sn2 = U.default_seat_name(worker_id=3, pid=1234)
check("default_seat_name_format",
      sn1.startswith("seat-w3-1234-") and len(sn1) < U.SEATD_MAX_SEAT_LEN, sn1)
check("default_seat_name_unique", sn1 != sn2, (sn1, sn2))

specs_custom = U.device_specs(worker_id=3, seat="seat-w3-custom")
check("device_specs_custom_seat",
      all(d["udev_props"]["ID_SEAT"] == "seat-w3-custom" for d in specs_custom),
      [d["udev_props"] for d in specs_custom])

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

    if os.geteuid() != 0:
        os.chmod(node, 0o000)
        try:
            try:
                U.find_event_node("input42", sys_root=fake_sys, dev_root=fake_dev, timeout_s=0.03)
                check("find_event_node_unreadable_raises", False)
            except OSError as e:
                check("find_event_node_unreadable_raises", "not readable/writable" in str(e), str(e))
            ev2, _, _, _ = U.find_event_node(
                "input42", sys_root=fake_sys, dev_root=fake_dev, timeout_s=0.03, require_rw=False)
            check("find_event_node_require_rw_false", ev2 == "event19", ev2)
        finally:
            os.chmod(node, 0o600)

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

    # ---- MiniSeatd protocol & real libseat.so.1 integration ---------------
    for bad_seat in ("", "a" * U.SEATD_MAX_SEAT_LEN, "seat-\u00e9"):
        try:
            U.MiniSeatd(os.path.join(tmp, "bad.sock"), bad_seat)
            check("miniseatd_rejects_bad_seat_%d" % len(bad_seat), False)
        except ValueError:
            check("miniseatd_rejects_bad_seat_%d" % len(bad_seat), True)

    allowed_dev = os.path.join(tmp, "allowed_ev")
    denied_dev = os.path.join(tmp, "denied_ev")
    with open(allowed_dev, "wb") as f:
        f.write(b"wlfz-ev")
    with open(denied_dev, "wb") as f:
        f.write(b"other-ev")

    seatd_sock = os.path.join(tmp, "seatd.sock")
    ms = U.MiniSeatd(seatd_sock, "seat-w3-test", allowed_paths=[allowed_dev]).start()
    try:
        # Raw wire-protocol checks
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.settimeout(2.0)
        c.connect(seatd_sock)
        try:
            c.sendall(struct.pack("=HH", U.SEATD_CLIENT_OPEN_SEAT, 0))
            hdr = c.recv(4)
            op, sz = struct.unpack("=HH", hdr)
            body = c.recv(sz)
            check("miniseatd_seat_opened", op == U.SEATD_SERVER_SEAT_OPENED, (hex(op), sz))
            (slen,) = struct.unpack_from("=H", body, 0)
            check("miniseatd_seat_name", body[2:2 + slen] == b"seat-w3-test\x00", body)
            op2, sz2 = struct.unpack("=HH", c.recv(4))
            check("miniseatd_enable_seat", (op2, sz2) == (U.SEATD_SERVER_ENABLE_SEAT, 0),
                  (hex(op2), sz2))

            # Ping
            c.sendall(struct.pack("=HH", U.SEATD_CLIENT_PING, 0))
            check("miniseatd_pong", struct.unpack("=HH", c.recv(4)) == (U.SEATD_SERVER_PONG, 0))

            # Open allowed device (returns fd over SCM_RIGHTS)
            pb = allowed_dev.encode("ascii") + b"\x00"
            c.sendall(struct.pack("=HHH", U.SEATD_CLIENT_OPEN_DEVICE, 2 + len(pb), len(pb)) + pb)
            msg, anc, _flags, _addr = c.recvmsg(64, socket.CMSG_SPACE(array.array("i", [0]).itemsize))
            op3, sz3, dev_id = struct.unpack("=HHi", msg[:8])
            fds = array.array("i")
            for lv, ty, data in anc:
                if lv == socket.SOL_SOCKET and ty == socket.SCM_RIGHTS:
                    fds.frombytes(data[:len(data) - (len(data) % fds.itemsize)])
            check("miniseatd_open_allowed", op3 == U.SEATD_SERVER_DEVICE_OPENED and len(fds) == 1,
                  (hex(op3), sz3, dev_id, list(fds)))
            if fds:
                check("miniseatd_open_allowed_fd_reads", os.read(fds[0], 16) == b"wlfz-ev")
                os.close(fds[0])

            # Close device
            c.sendall(struct.pack("=HHi", U.SEATD_CLIENT_CLOSE_DEVICE, 4, dev_id))
            check("miniseatd_close_device",
                  struct.unpack("=HH", c.recv(4)) == (U.SEATD_SERVER_DEVICE_CLOSED, 0))

            # Open denied device -> EACCES
            db = denied_dev.encode("ascii") + b"\x00"
            c.sendall(struct.pack("=HHH", U.SEATD_CLIENT_OPEN_DEVICE, 2 + len(db), len(db)) + db)
            op4, sz4, err4 = struct.unpack("=HHi", c.recv(8))
            check("miniseatd_open_denied_eacces",
                  (op4, sz4, err4) == (U.SEATD_SERVER_ERROR, 4, errno.EACCES)
                  and denied_dev in ms.denied_paths, (hex(op4), sz4, err4, ms.denied_paths))

            # Switch session -> ENOSYS
            c.sendall(struct.pack("=HHi", U.SEATD_CLIENT_SWITCH_SESSION, 4, 2))
            op5, sz5, err5 = struct.unpack("=HHi", c.recv(8))
            check("miniseatd_switch_session_enosys",
                  (op5, sz5, err5) == (U.SEATD_SERVER_ERROR, 4, errno.ENOSYS))

            # Disable seat & close seat
            c.sendall(struct.pack("=HH", U.SEATD_CLIENT_DISABLE_SEAT, 0))
            check("miniseatd_disable_seat",
                  struct.unpack("=HH", c.recv(4)) == (U.SEATD_SERVER_SEAT_DISABLED, 0))
            c.sendall(struct.pack("=HH", U.SEATD_CLIENT_CLOSE_SEAT, 0))
            check("miniseatd_close_seat",
                  struct.unpack("=HH", c.recv(4)) == (U.SEATD_SERVER_SEAT_CLOSED, 0))
        finally:
            c.close()

        # Real libseat.so.1 integration test (when libseat is installed)
        libseat = None
        for soname in ("libseat.so.1", "libseat.so"):
            try:
                libseat = ctypes.CDLL(soname, use_errno=True)
                break
            except OSError:
                continue
        if libseat is not None:
            CB = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)

            class Listener(ctypes.Structure):
                _fields_ = [("enable_seat", CB), ("disable_seat", CB)]

            enabled_flag = [False]
            cb_en = CB(lambda _s, _d: enabled_flag.__setitem__(0, True))
            cb_dis = CB(lambda _s, _d: None)
            listener = Listener(cb_en, cb_dis)

            libseat.libseat_open_seat.argtypes = [ctypes.POINTER(Listener), ctypes.c_void_p]
            libseat.libseat_open_seat.restype = ctypes.c_void_p
            libseat.libseat_seat_name.argtypes = [ctypes.c_void_p]
            libseat.libseat_seat_name.restype = ctypes.c_char_p
            libseat.libseat_dispatch.argtypes = [ctypes.c_void_p, ctypes.c_int]
            libseat.libseat_dispatch.restype = ctypes.c_int
            libseat.libseat_open_device.argtypes = [
                ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]
            libseat.libseat_open_device.restype = ctypes.c_int
            libseat.libseat_close_device.argtypes = [ctypes.c_void_p, ctypes.c_int]
            libseat.libseat_close_device.restype = ctypes.c_int
            libseat.libseat_close_seat.argtypes = [ctypes.c_void_p]
            libseat.libseat_close_seat.restype = ctypes.c_int

            old_bk = os.environ.get("LIBSEAT_BACKEND")
            old_sk = os.environ.get("SEATD_SOCK")
            os.environ["LIBSEAT_BACKEND"] = "seatd"
            os.environ["SEATD_SOCK"] = seatd_sock
            try:
                handle = libseat.libseat_open_seat(ctypes.byref(listener), None)
                check("libseat_real_open_seat", bool(handle))
                if handle:
                    got_name = libseat.libseat_seat_name(handle)
                    check("libseat_real_seat_name", got_name == b"seat-w3-test", got_name)
                    rc_d = libseat.libseat_dispatch(handle, 0)
                    check("libseat_real_enabled", rc_d >= 0 and enabled_flag[0],
                          (rc_d, enabled_flag[0]))
                    got_fd = ctypes.c_int(-1)
                    did = libseat.libseat_open_device(
                        handle, allowed_dev.encode("ascii"), ctypes.byref(got_fd))
                    check("libseat_real_open_allowed", did >= 0 and got_fd.value >= 0,
                          (did, got_fd.value))
                    if did >= 0:
                        check("libseat_real_close_device",
                              libseat.libseat_close_device(handle, did) == 0)
                        os.close(got_fd.value)
                    bad_fd = ctypes.c_int(-1)
                    ctypes.set_errno(0)
                    did2 = libseat.libseat_open_device(
                        handle, denied_dev.encode("ascii"), ctypes.byref(bad_fd))
                    check("libseat_real_open_denied",
                          did2 == -1 and bad_fd.value == -1 and denied_dev in ms.denied_paths,
                          (did2, bad_fd.value, ms.denied_paths))
                    check("libseat_real_close_seat", libseat.libseat_close_seat(handle) == 0)
            finally:
                if old_bk is None:
                    os.environ.pop("LIBSEAT_BACKEND", None)
                else:
                    os.environ["LIBSEAT_BACKEND"] = old_bk
                if old_sk is None:
                    os.environ.pop("SEATD_SOCK", None)
                else:
                    os.environ["SEATD_SOCK"] = old_sk
    finally:
        ms.stop()
    check("miniseatd_unlinks_sock", not os.path.exists(seatd_sock))

    # ---- Boot-time GET_INPUTS invariant -----------------------------------
    ok_inputs = [
        {"name": "wlfz_uinput_mouse_w0", "identifier": "1133:49271:wlfz_uinput_mouse_w0",
         "type": "pointer", "libinput": {"send_events": "enabled"}},
        {"name": "wlfz_uinput_kbd_w0", "identifier": "1241:361:wlfz_uinput_kbd_w0",
         "type": "keyboard", "libinput": {"send_events": "enabled"}},
        {"name": "wlfz synth ptr 0", "identifier": "0:0:wlfz_synth_ptr_0", "type": "pointer"},
        {"name": "wlr_virtual_keyboard_v1", "identifier": "0:0:wlr_virtual_keyboard_v1",
         "type": "keyboard"},
        {"name": "wlr_keyboard_group", "identifier": "0:0:wlr_keyboard_group",
         "type": "keyboard"},
    ]
    check("boot_invariant_accepts_valid",
          I.check_libinput_uinput_inputs(
              ok_inputs, expected_names=["wlfz_uinput_mouse_w0", "wlfz_uinput_kbd_w0"],
              worker_id=0) is None)
    check("boot_invariant_accepts_empty_when_empty_expected",
          I.check_libinput_uinput_inputs([], expected_names=[], worker_id=0) is None)
    check("boot_invariant_rejects_uinput_when_empty_expected",
          I.check_libinput_uinput_inputs(ok_inputs, expected_names=[], worker_id=0) is not None)
    check("boot_invariant_rejects_none",
          I.check_libinput_uinput_inputs(None, worker_id=0) is not None)
    check("boot_invariant_rejects_missing_expected",
          I.check_libinput_uinput_inputs(
              ok_inputs, expected_names=["wlfz_uinput_mouse_w0", "wlfz_uinput_touchpad_w0"],
              worker_id=0) is not None)

    sibling_leak = ok_inputs + [
        {"name": "wlfz_uinput_mouse_w1", "identifier": "1133:49271:wlfz_uinput_mouse_w1",
         "type": "pointer", "libinput": {"send_events": "enabled"}},
    ]
    err_sib = I.check_libinput_uinput_inputs(
        sibling_leak, expected_names=["wlfz_uinput_mouse_w0", "wlfz_uinput_kbd_w0"], worker_id=0)
    check("boot_invariant_rejects_sibling_worker_device",
          err_sib is not None and "wlfz_uinput_mouse_w1" in err_sib, err_sib)
    check("boot_invariant_rejects_sibling_by_worker_id_only",
          I.check_libinput_uinput_inputs(sibling_leak, worker_id=0) is not None)

    dup_inputs = ok_inputs + [dict(ok_inputs[0])]
    err_dup = I.check_libinput_uinput_inputs(
        dup_inputs, expected_names=["wlfz_uinput_mouse_w0", "wlfz_uinput_kbd_w0"], worker_id=0)
    check("boot_invariant_rejects_duplicate_uinput",
          err_dup is not None and "duplicate" in err_dup, err_dup)

    no_li_uinput = [
        {"name": "wlfz_uinput_mouse_w0", "identifier": "1133:49271:wlfz_uinput_mouse_w0",
         "type": "pointer"},
    ]
    check("boot_invariant_rejects_uinput_without_libinput",
          I.check_libinput_uinput_inputs(
              no_li_uinput, expected_names=["wlfz_uinput_mouse_w0"], worker_id=0) is not None)

    host_leak = ok_inputs + [
        {"name": "Logitech G502 HERO SE", "identifier": "1133:49291:Logitech_G502_HERO_SE",
         "type": "pointer", "libinput": {"send_events": "enabled"}},
    ]
    err = I.check_libinput_uinput_inputs(
        host_leak, expected_names=["wlfz_uinput_mouse_w0", "wlfz_uinput_kbd_w0"], worker_id=0)
    check("boot_invariant_rejects_host_device",
          err is not None and "Logitech G502 HERO SE" in err, err)

    spoof_libinput = [
        {"name": "wlfz synth ptr 0", "identifier": "0:0:wlfz_synth_ptr_0",
         "type": "pointer", "libinput": {"send_events": "enabled"}},
    ]
    check("boot_invariant_rejects_libinput_synth_spoof",
          I.check_libinput_uinput_inputs(spoof_libinput, worker_id=0) is not None)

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
    check("libinput_noop_seat_when_no_uinput", env1.get("LIBSEAT_BACKEND") == "noop", env1)

    # With an active _uinput manager, setup() starts MiniSeatd and sets LIBSEAT_BACKEND=seatd
    fake_uinput = U.UinputDevices(worker_id=1, seat="seat-w1-fake")
    fake_uinput.devices = [{"name": "wlfz_uinput_mouse_w1", "devnode": allowed_dev}]
    inst1._uinput = fake_uinput
    env1b = {}
    inst1.setup(env1b)
    try:
        check("libinput_seatd_backend", env1b.get("LIBSEAT_BACKEND") == "seatd", env1b)
        check("libinput_seatd_sock",
              env1b.get("SEATD_SOCK") == os.path.join(tmp, "seatd.sock")
              and os.path.exists(env1b["SEATD_SOCK"]), env1b)
        check("libinput_seatd_seat_name",
              inst1._seatd is not None and inst1._seatd.seat_name == "seat-w1-fake")
    finally:
        if inst1._seatd is not None:
            inst1._seatd.stop()
            inst1._seatd = None
        inst1._uinput = None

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

"""Simulated Linux evdev input devices via /dev/uinput for wlroots' libinput
backend (targets/sway --libinput-uinput). Stdlib only.

Creates realistic mouse, touchpad, touchscreen, and keyboard uinput devices
named `wlfz_uinput_<kind>_w<wid>` before sway boots with
`WLR_BACKENDS=headless,libinput`, so sway's libinput-only paths
(`sway/input/libinput.c` configure/reset and `describe_libinput_device` in
`sway/ipc-json.c`) execute against real libinput handles.

Inside an unprivileged container this requires:
  - `--device /dev/uinput`
  - `--device-cgroup-rule='c 13:* rwm'`
  - `-v /dev/input:/dev/input`
  - `-v /run/udev:/run/udev:ro`
  - a host udev rule granting the container uid rw access to `/dev/uinput` and
    ONLY `ATTRS{name}=="wlfz_uinput_*"` event nodes (never host hardware).
"""

import fcntl
import os
import struct
import time

UINPUT_PATH = "/dev/uinput"

# Linux uinput ioctl numbers (x86_64 / asm-generic)
UI_DEV_CREATE = 0x5501
UI_DEV_DESTROY = 0x5502
UI_DEV_SETUP = 0x405C5503
UI_ABS_SETUP = 0x401C5504
UI_SET_EVBIT = 0x40045564
UI_SET_KEYBIT = 0x40045565
UI_SET_RELBIT = 0x40045566
UI_SET_ABSBIT = 0x40045567
UI_SET_PROPBIT = 0x4004556E

BUS_USB = 0x03

# Event types
EV_KEY = 0x01
EV_REL = 0x02
EV_ABS = 0x03

# Relative axes
REL_X = 0x00
REL_Y = 0x01
REL_HWHEEL = 0x06
REL_WHEEL = 0x08

# Absolute axes
ABS_X = 0x00
ABS_Y = 0x01
ABS_MT_SLOT = 0x2F
ABS_MT_POSITION_X = 0x35
ABS_MT_POSITION_Y = 0x36
ABS_MT_TRACKING_ID = 0x39

# Input device properties
INPUT_PROP_POINTER = 0x00
INPUT_PROP_DIRECT = 0x01
INPUT_PROP_BUTTONPAD = 0x02

# Buttons and keys
BTN_LEFT = 0x110
BTN_RIGHT = 0x111
BTN_MIDDLE = 0x112
BTN_SIDE = 0x113
BTN_EXTRA = 0x114
BTN_TOOL_FINGER = 0x145
BTN_TOUCH = 0x14A
BTN_TOOL_DOUBLETAP = 0x14D
BTN_TOOL_TRIPLETAP = 0x14E
BTN_TOOL_QUADTAP = 0x14F
BTN_TOOL_QUINTTAP = 0x148

# Representative keyboard keycodes (ESC..F12 + modifiers + arrows)
KBD_KEYS = (
    list(range(1, 59))        # KEY_ESC .. KEY_CAPSLOCK
    + list(range(59, 69))     # KEY_F1 .. KEY_F10
    + [69, 70, 87, 88, 97, 100, 102, 103, 105, 106, 108, 125, 126]
)

SETUP_STRUCT = struct.Struct("<HHHH80sI")       # struct uinput_setup (92 B)
ABS_SETUP_STRUCT = struct.Struct("<H2xiiiiii")  # struct uinput_abs_setup (28 B)


def pack_setup(name, vendor, product, version=1, bustype=BUS_USB, ff_effects_max=0):
    raw = name.encode("ascii", "ignore")[:79]
    return SETUP_STRUCT.pack(bustype, vendor, product, version, raw, ff_effects_max)


def pack_abs_setup(code, minimum, maximum, resolution=0, value=0, fuzz=0, flat=0):
    return ABS_SETUP_STRUCT.pack(code, value, minimum, maximum, fuzz, flat, resolution)


def available(path=UINPUT_PATH):
    """Return (ok, reason) describing whether /dev/uinput can be opened rw."""
    if not os.path.exists(path):
        return False, "%s not present (pass --device /dev/uinput and /dev/input + /run/udev)" % path
    if not os.access(path, os.R_OK | os.W_OK):
        return False, "%s not readable/writable by uid %d (check host udev rule / permissions)" % (
            path, os.getuid())
    return True, ""


def device_specs(worker_id=0):
    """Realistic mouse, touchpad, touchscreen, and keyboard descriptors."""
    s = "w%d" % worker_id
    return [
        {
            "name": "wlfz_uinput_mouse_%s" % s,
            "vendor": 0x046D,
            "product": 0xC077,
            "evbits": [EV_KEY, EV_REL],
            "keybits": [BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, BTN_SIDE, BTN_EXTRA],
            "relbits": [REL_X, REL_Y, REL_WHEEL, REL_HWHEEL],
            "absbits": [],
            "propbits": [INPUT_PROP_POINTER],
        },
        {
            "name": "wlfz_uinput_touchpad_%s" % s,
            "vendor": 0x04F3,
            "product": 0x30A6,
            "evbits": [EV_KEY, EV_ABS],
            "keybits": [
                BTN_LEFT, BTN_TOUCH, BTN_TOOL_FINGER,
                BTN_TOOL_DOUBLETAP, BTN_TOOL_TRIPLETAP, BTN_TOOL_QUADTAP, BTN_TOOL_QUINTTAP,
            ],
            "relbits": [],
            "absbits": [
                (ABS_X, 0, 3200, 32),
                (ABS_Y, 0, 2000, 32),
                (ABS_MT_SLOT, 0, 4, 0),
                (ABS_MT_TRACKING_ID, 0, 65535, 0),
                (ABS_MT_POSITION_X, 0, 3200, 32),
                (ABS_MT_POSITION_Y, 0, 2000, 32),
            ],
            "propbits": [INPUT_PROP_POINTER, INPUT_PROP_BUTTONPAD],
        },
        {
            "name": "wlfz_uinput_touch_%s" % s,
            "vendor": 0x04F3,
            "product": 0x2A1C,
            "evbits": [EV_KEY, EV_ABS],
            "keybits": [BTN_TOUCH],
            "relbits": [],
            "absbits": [
                (ABS_X, 0, 4095, 14),
                (ABS_Y, 0, 4095, 22),
                (ABS_MT_SLOT, 0, 9, 0),
                (ABS_MT_TRACKING_ID, 0, 65535, 0),
                (ABS_MT_POSITION_X, 0, 4095, 14),
                (ABS_MT_POSITION_Y, 0, 4095, 22),
            ],
            "propbits": [INPUT_PROP_DIRECT],
        },
        {
            "name": "wlfz_uinput_kbd_%s" % s,
            "vendor": 0x04D9,
            "product": 0x0169,
            "evbits": [EV_KEY],
            "keybits": KBD_KEYS,
            "relbits": [],
            "absbits": [],
            "propbits": [],
        },
    ]


class UinputDevices:
    """Lifecycle manager for one worker's simulated uinput devices."""

    def __init__(self, worker_id=0, path=UINPUT_PATH, settle_s=0.15):
        self.worker_id = worker_id
        self.path = path
        self.settle_s = settle_s
        self.fds = []

    def _create_one(self, spec):
        fd = os.open(self.path, os.O_WRONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            for bit in spec["evbits"]:
                fcntl.ioctl(fd, UI_SET_EVBIT, bit)
            for bit in spec["keybits"]:
                fcntl.ioctl(fd, UI_SET_KEYBIT, bit)
            for bit in spec["relbits"]:
                fcntl.ioctl(fd, UI_SET_RELBIT, bit)
            for code, lo, hi, res in spec["absbits"]:
                fcntl.ioctl(fd, UI_SET_ABSBIT, code)
                fcntl.ioctl(fd, UI_ABS_SETUP, pack_abs_setup(code, lo, hi, resolution=res))
            for prop in spec["propbits"]:
                fcntl.ioctl(fd, UI_SET_PROPBIT, prop)
            fcntl.ioctl(fd, UI_DEV_SETUP, pack_setup(spec["name"], spec["vendor"], spec["product"]))
            fcntl.ioctl(fd, UI_DEV_CREATE)
        except Exception:
            os.close(fd)
            raise
        return fd

    def start(self):
        ok, why = available(self.path)
        if not ok:
            raise OSError(why)
        try:
            for spec in device_specs(self.worker_id):
                self.fds.append(self._create_one(spec))
        except Exception:
            self.stop()
            raise
        if self.settle_s > 0:
            time.sleep(self.settle_s)
        return self

    def stop(self):
        fds, self.fds = self.fds, []
        for fd in fds:
            try:
                fcntl.ioctl(fd, UI_DEV_DESTROY)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass

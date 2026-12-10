"""Simulated Linux evdev input devices via /dev/uinput for wlroots' libinput
backend (targets/sway --libinput-uinput). Stdlib only.

Creates realistic mouse, touchpad, touchscreen, and keyboard uinput devices
named `wlfz_uinput_<kind>_w<wid>` before sway boots with
`WLR_BACKENDS=headless,libinput`, so sway's libinput-only paths
(`sway/input/libinput.c` configure/reset and `describe_libinput_device` in
`sway/ipc-json.c`) execute against real libinput handles.

No input events are ever emitted to these devices (no EV_KEY/EV_REL/EV_ABS
writes); device creation and libinput configuration alone exercise the target
paths, and the keyboard keymap excludes system/destructive keys (KEY_SYSRQ,
KEY_DELETE, KEY_POWER, KEY_SLEEP, etc.).

Private udev database support:
  When `/run/udev` is writable and no live udevd control socket
  (`/run/udev/control`) is present (for example a container with a private
  tmpfs mounted at `/run/udev`), this module discovers each created device's
  `inputN`/`eventM` node in `/sys` via `UI_GET_SYSNAME` and writes only those
  devices' `/run/udev/data/c<major>:<minor>` records with `ID_INPUT_*` and
  `ID_SEAT=seat0`. Physical host devices have no records there, so libudev
  marks them uninitialized and libinput ignores them. All written records are
  unlinked on `stop()` before destroying the uinput devices.

  When `/run/udev` is read-only or managed by a host udevd (e.g. unprivileged
  uid 1000 with a host udev rule), `/run/udev` is left untouched and host udevd
  supplies the database records.
"""

import fcntl
import os
import re
import struct
import time

UINPUT_PATH = "/dev/uinput"
UDEV_DIR = "/run/udev"
SYS_ROOT = "/sys"
DEV_ROOT = "/dev"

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
UI_GET_SYSNAME_LEN = 64
UI_GET_SYSNAME = (2 << 30) | (UI_GET_SYSNAME_LEN << 16) | (ord("U") << 8) | 44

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

# System/power/destructive keys that must never appear in KBD_KEYS
FORBIDDEN_KBD_KEYS = {
    "KEY_SYSRQ": 99,
    "KEY_DELETE": 111,
    "KEY_POWER": 116,
    "KEY_PAUSE": 119,
    "KEY_STOP": 128,
    "KEY_SLEEP": 142,
    "KEY_WAKEUP": 143,
    "KEY_COFFEE": 152,
    "KEY_EJECTCD": 161,
    "KEY_EXIT": 174,
    "KEY_SUSPEND": 205,
    "KEY_CLOSE": 206,
    "KEY_RFKILL": 247,
    "KEY_POWER2": 356,
    "KEY_RESTART": 408,
    "KEY_BREAK": 411,
    "KEY_LOGOFF": 433,
}
FORBIDDEN_KBD_KEYCODES = frozenset(FORBIDDEN_KBD_KEYS.values())

# Representative keyboard keycodes (ESC..F12 + modifiers + arrows),
# explicitly excluding FORBIDDEN_KBD_KEYS.
KBD_KEYS = (
    list(range(1, 59))        # KEY_ESC .. KEY_CAPSLOCK
    + list(range(59, 69))     # KEY_F1 .. KEY_F10
    + [69, 70, 87, 88, 97, 100, 102, 103, 105, 106, 108, 125, 126]
)

SETUP_STRUCT = struct.Struct("<HHHH80sI")       # struct uinput_setup (92 B)
ABS_SETUP_STRUCT = struct.Struct("<H2xiiiiii")  # struct uinput_abs_setup (28 B)

_EVENT_RE = re.compile(r"^event(\d+)$")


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
            "udev_props": {
                "ID_INPUT": "1",
                "ID_INPUT_MOUSE": "1",
                "ID_SEAT": "seat0",
            },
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
            "udev_props": {
                "ID_INPUT": "1",
                "ID_INPUT_TOUCHPAD": "1",
                "ID_INPUT_TOUCHPAD_INTEGRATION": "internal",
                "ID_SEAT": "seat0",
            },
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
            "udev_props": {
                "ID_INPUT": "1",
                "ID_INPUT_TOUCHSCREEN": "1",
                "ID_SEAT": "seat0",
            },
        },
        {
            "name": "wlfz_uinput_kbd_%s" % s,
            "vendor": 0x04D9,
            "product": 0x0169,
            "evbits": [EV_KEY],
            "keybits": list(KBD_KEYS),
            "relbits": [],
            "absbits": [],
            "propbits": [],
            "udev_props": {
                "ID_INPUT": "1",
                "ID_INPUT_KEY": "1",
                "ID_INPUT_KEYBOARD": "1",
                "ID_SEAT": "seat0",
            },
        },
    ]


def get_sysname(fd):
    """Return the kernel sysfs input name (e.g. 'input24') for a created uinput fd."""
    buf = bytearray(UI_GET_SYSNAME_LEN)
    fcntl.ioctl(fd, UI_GET_SYSNAME, buf)
    name = buf.split(b"\x00", 1)[0].decode("ascii")
    if not name:
        raise OSError("UI_GET_SYSNAME returned an empty name")
    return name


def find_event_node(sysname, sys_root=SYS_ROOT, dev_root=DEV_ROOT, timeout_s=2.0):
    """Locate the eventN child and major:minor for `sysname` under `/sys`.

    Returns `(event_name, major, minor, devnode)`.
    """
    candidates = (
        os.path.join(sys_root, "devices", "virtual", "input", sysname),
        os.path.join(sys_root, "class", "input", sysname),
    )
    deadline = time.monotonic() + max(0.0, timeout_s)
    while True:
        for base in candidates:
            if not os.path.isdir(base):
                continue
            try:
                entries = sorted(os.listdir(base))
            except OSError:
                continue
            for ent in entries:
                if not _EVENT_RE.match(ent):
                    continue
                dev_file = os.path.join(base, ent, "dev")
                try:
                    with open(dev_file, "r", encoding="ascii") as f:
                        raw = f.read().strip()
                except OSError:
                    continue
                parts = raw.split(":")
                if len(parts) != 2:
                    continue
                try:
                    major, minor = int(parts[0]), int(parts[1])
                except ValueError:
                    continue
                devnode = os.path.join(dev_root, "input", ent) if dev_root else None
                if devnode is None or os.path.exists(devnode):
                    return ent, major, minor, devnode
        if time.monotonic() >= deadline:
            raise OSError("event node for %s did not appear under %s" % (sysname, sys_root))
        time.sleep(0.01)


def use_private_udev(udev_dir=UDEV_DIR):
    """True when `udev_dir` is a private writable udev dir (not managed by a live udevd)."""
    if os.path.exists(os.path.join(udev_dir, "control")):
        return False
    data_dir = os.path.join(udev_dir, "data")
    if os.path.isdir(data_dir):
        return os.access(data_dir, os.W_OK | os.X_OK)
    if os.path.isdir(udev_dir):
        return os.access(udev_dir, os.W_OK | os.X_OK)
    return False


def format_udev_db(props, init_usec=None):
    """Format a systemd-udevd `/run/udev/data/c<major>:<minor>` database file."""
    if init_usec is None:
        init_usec = max(1, time.monotonic_ns() // 1000)
    lines = ["I:%d" % int(init_usec)]
    for k, v in sorted(props.items()):
        lines.append("E:%s=%s" % (k, v))
    lines.append("V:1")
    return "\n".join(lines) + "\n"


def write_udev_entry(major, minor, props, udev_dir=UDEV_DIR, init_usec=None):
    """Atomically write `/run/udev/data/c<major>:<minor>` and return its path."""
    data_dir = os.path.join(udev_dir, "data")
    os.makedirs(data_dir, exist_ok=True)
    final_path = os.path.join(data_dir, "c%d:%d" % (major, minor))
    tmp_path = os.path.join(data_dir, ".wlfz-%d-%d-%d.tmp" % (os.getpid(), major, minor))
    body = format_udev_db(props, init_usec=init_usec).encode("ascii")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o644)
    try:
        os.write(fd, body)
    except Exception:
        os.close(fd)
        remove_udev_entry(tmp_path)
        raise
    os.close(fd)
    os.chmod(tmp_path, 0o644)
    os.replace(tmp_path, final_path)
    return final_path


def remove_udev_entry(path):
    """Best-effort removal of a private udev db file."""
    try:
        os.unlink(path)
    except OSError:
        pass


class UinputDevices:
    """Lifecycle manager for one worker's simulated uinput devices."""

    def __init__(self, worker_id=0, path=UINPUT_PATH, settle_s=0.15, specs=None,
                 udev_dir=UDEV_DIR, sys_root=SYS_ROOT, dev_root=DEV_ROOT,
                 private_udev=None):
        self.worker_id = worker_id
        self.path = path
        self.settle_s = settle_s
        self.specs = list(specs) if specs is not None else device_specs(worker_id)
        self.udev_dir = udev_dir
        self.sys_root = sys_root
        self.dev_root = dev_root
        self.private_udev = private_udev
        self.fds = []
        self.udev_files = []
        self.devices = []

    @property
    def names(self):
        return [d["name"] for d in self.devices]

    def _create_one(self, spec, write_udev):
        bad_keys = sorted(set(spec["keybits"]) & FORBIDDEN_KBD_KEYCODES)
        if bad_keys:
            raise ValueError("refusing to create uinput device with forbidden keycodes: %r" % bad_keys)
        fd = os.open(self.path, os.O_WRONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        created = False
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
            created = True
            self.fds.append(fd)
            sysname = get_sysname(fd)
            event_name, major, minor, devnode = find_event_node(
                sysname, sys_root=self.sys_root, dev_root=self.dev_root)
            udev_path = None
            if write_udev:
                udev_path = write_udev_entry(
                    major, minor, spec["udev_props"], udev_dir=self.udev_dir)
                self.udev_files.append(udev_path)
            self.devices.append({
                "name": spec["name"],
                "sysname": sysname,
                "event": event_name,
                "major": major,
                "minor": minor,
                "devnode": devnode,
                "udev_path": udev_path,
            })
        except Exception:
            if not created:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise
        return fd

    def start(self):
        ok, why = available(self.path)
        if not ok:
            raise OSError(why)
        write_udev = (bool(self.private_udev) if self.private_udev is not None
                      else use_private_udev(self.udev_dir))
        try:
            for spec in self.specs:
                self._create_one(spec, write_udev)
        except Exception:
            self.stop()
            raise
        if not write_udev and self.settle_s > 0:
            time.sleep(self.settle_s)
        return self

    def stop(self):
        # Remove private udev entries before UI_DEV_DESTROY while our fds still
        # pin their kernel minor numbers, avoiding any minor-reuse race.
        udev_files, self.udev_files = self.udev_files, []
        for path in udev_files:
            remove_udev_entry(path)
        fds, self.fds = self.fds, []
        self.devices = []
        for fd in fds:
            try:
                fcntl.ioctl(fd, UI_DEV_DESTROY)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass

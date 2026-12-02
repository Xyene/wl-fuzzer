"""sway under test: headless wlroots backend, pixman renderer, a minimal
config, and sway's IPC socket for readiness, liveness and ctl.

Builds come from targets/sway/build.sh, which installs each variant to
$WLFZ_SWAY_BUILDS/inst-VARIANT/opt/sway (default targets/sway/build/):
    asan     ASan + UBSan + trace-pc coverage
    planted  asan plus planted.patch (two known crashes, for self-tests)
    plain    no sanitizers or coverage, for triage
    asan-input / planted-input / plain-input
             the same plus synth-input.patch (the `synth` command: synthetic
             keyboard, pointer, touch, tablet and switch devices)
A build name may also be given as root=PATH (an installed prefix).
"""

import json
import os
import re
import socket
import struct

from harness import classify
from harness.instance import Instance
from targets.sway import variants

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD_DIR = os.environ.get("WLFZ_SWAY_BUILDS", os.path.join(HERE, "build"))
VARIANTS = ("asan", "planted", "plain", "asan-input", "planted-input", "plain-input")
SANITIZED = {"asan", "planted", "asan-input", "planted-input"}

CONFIG = """xwayland disable
swaybg_command -
output HEADLESS-1 resolution 1280x800
"""

# Added for builds with synth-input.patch: bindings and a floating modifier,
# so that synthetic keys, buttons and switches reach sway's binding code
# and mod+drag. Commands are the harmless or tree-only ones ctl may send.
INPUT_CONFIG = """floating_modifier Mod4 normal
bindsym Mod4+Return nop wlfz_return
bindsym Mod4+Shift+space floating toggle
bindsym Mod4+f fullscreen toggle
bindsym Mod4+Left focus left
bindsym Mod4+Shift+Right move right
bindsym --release Mod4+x nop wlfz_release
bindsym --whole-window Mod4+button2 nop wlfz_whole_window
bindsym --border button3 nop wlfz_border
bindsym --locked XF86AudioMute nop wlfz_locked
bindcode 133 nop wlfz_bindcode_super
bindswitch lid:on nop wlfz_lid_on
bindswitch lid:off nop wlfz_lid_off
bindswitch --locked tablet:toggle nop wlfz_tablet_mode
"""
# Gesture bindings make sway track gestures, and every tracked gesture end
# runs gesture_to_string, which shifts int 1 by 31 (UBSan: "left shift of 1
# by 31 places", common/gesture.c). With UBSan fatal (the default) each
# such gesture would end the run, so these are added only when UBSan is
# non-fatal, or when WLFZ_SWAY_BINDGESTURE=1 (=0 never adds them).
GESTURE_CONFIG = """bindgesture swipe:3:right workspace next_on_output
bindgesture swipe:3:left workspace prev_on_output
bindgesture swipe:4:up nop wlfz_swipe4
bindgesture pinch:2:inward floating toggle
bindgesture pinch:3:outward+clockwise nop wlfz_pinch3
bindgesture hold:3 nop wlfz_hold
"""

IPC_MAGIC = b"i3-ipc"
IPC_GET_VERSION = 7

RULES = classify.Rules(
    name="sway",
    ours=r"(subprojects/wlroots/|/wlroots/|libwlroots|"
         r"(^|[\s(/.])sway/|\.\./sway/|\.\./common/|/common/|bin/sway\+|sway-src/|sway-planted/)",
    strip_prefixes=("sway-src/", "sway-planted/"),
    abort_patterns=(r"^(.*\bsway_abort\b.*)$",),
    hang_summary="no IPC reply within settle timeout",
)


def build_root(build):
    return os.path.join(BUILD_DIR, "inst-" + build, "opt", "sway")


def build_info(root):
    """share/wlfz/build.json written by build.sh, or {}."""
    try:
        with open(os.path.join(root, "share", "wlfz", "build.json")) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def has_synth_input(build=None, root=None):
    """Whether the build (or installed prefix) has synth-input.patch."""
    if root is None:
        if not build:
            return False
        if build.endswith("-input"):
            return True
        root = build_root(build)
    return bool(build_info(root).get("synth_input"))


def ipc_request(sock_path, msg_type, payload=b"", timeout=2.0):
    """One i3-ipc request on a new connection -> parsed JSON reply or None."""
    if isinstance(payload, str):
        payload = payload.encode()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(sock_path)
        s.sendall(IPC_MAGIC + struct.pack("=II", len(payload), msg_type) + payload)
        hdr = b""
        while len(hdr) < 14:
            chunk = s.recv(14 - len(hdr))
            if not chunk:
                return None
            hdr += chunk
        if hdr[:6] != IPC_MAGIC:
            return None
        n, _t = struct.unpack("=II", hdr[6:])
        body = b""
        while len(body) < n:
            chunk = s.recv(n - len(body))
            if not chunk:
                return None
            body += chunk
        return json.loads(body)
    except (OSError, ValueError, struct.error):
        return None
    finally:
        s.close()


class SwayInstance(Instance):
    name = "sway"
    rules = RULES
    log_name = "sway.log"
    env_strip = ("SWAYSOCK", "I3SOCK")

    def __init__(self, worker_id=0, build="asan", root=None, coverage=True,
                 uninstrumented_pixman=False, plain_root=None, variant=None, **kw):
        if root is None:
            if build not in VARIANTS:
                raise ValueError("unknown build %r" % build)
            root = build_root(build)
        kw.setdefault("sanitized", build in SANITIZED)
        super().__init__(worker_id=worker_id, root=root, coverage=coverage, **kw)
        self.build = build
        self.synth_input = has_synth_input(root=root)
        # config profiles appended to the config (variants.py)
        self.variant = variants.canonical(variant) if variant else None
        # Use the plain build's (same version, no ASan/trace-pc) libpixman:
        # drops ~900 rendering-only edges from the map.
        self.uninstrumented_pixman = uninstrumented_pixman and self.sanitized
        self.plain_root = plain_root or build_root(
            "plain-input" if build.endswith("-input") else "plain")

    def argv(self):
        return [os.path.join(self.root, "bin/sway"), "-c", os.path.join(self.dir, "config")] + \
            (["-d"] if self.debug_log else [])

    def setup(self, env):
        with open(os.path.join(self.dir, "config"), "w") as f:
            f.write(CONFIG)
            if self.synth_input:
                f.write(INPUT_CONFIG)
                bg = os.environ.get("WLFZ_SWAY_BINDGESTURE")
                if bg == "1" or (bg != "0" and not self.ubsan_halt):
                    f.write(GESTURE_CONFIG)
            f.write(variants.render(self.variant))
        env.update({
            "WLR_BACKENDS": "headless",
            "WLR_RENDERER": "pixman",
            "WLR_LIBINPUT_NO_DEVICES": "1",
        })

    def lib_path(self):
        p = [os.path.join(self.root, "lib/x86_64-linux-gnu"), os.path.join(self.root, "lib")]
        if self.uninstrumented_pixman:
            d = os.path.join(self.dir, "pixman")
            os.mkdir(d)
            src = os.path.join(self.plain_root, "lib/x86_64-linux-gnu/libpixman-1.so.0")
            os.symlink(os.path.realpath(src), os.path.join(d, "libpixman-1.so.0"))
            p.insert(0, d)
        return p

    def ready(self, run_dir):
        wl = sock = None
        for n in os.listdir(run_dir):
            if re.fullmatch(r"wayland-\d+", n):
                wl = n
            elif n.startswith("sway-ipc.") and n.endswith(".sock"):
                sock = os.path.join(run_dir, n)
        if wl and sock and ipc_request(sock, IPC_GET_VERSION, timeout=0.5) is not None:
            return {"WAYLAND_DISPLAY": wl, "XDG_RUNTIME_DIR": run_dir, "SWAYSOCK": sock}
        return None

    def probe(self, timeout):
        return ipc_request(self._env.get("SWAYSOCK", ""), IPC_GET_VERSION,
                           timeout=timeout) is not None

    def ipc(self, msg_type, payload=b"", timeout=2.0):
        """Raw IPC request -> parsed JSON reply (or None)."""
        return ipc_request(self._env["SWAYSOCK"], msg_type, payload, timeout)

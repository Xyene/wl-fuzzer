"""sway under test: headless wlroots backend, pixman renderer (or gles2 /
vulkan on a render node, see renderer=), a minimal config, and sway's IPC
socket for readiness, liveness and ctl.

Builds come from targets/sway/build.sh, which installs each variant to
$WLFZ_SWAY_BUILDS/inst-VARIANT/opt/sway (default targets/sway/build/):
    asan     ASan + UBSan + trace-pc coverage
    planted  asan plus planted.patch (two known crashes, for self-tests)
    plain    no sanitizers or coverage, for triage
    asan-input / planted-input / plain-input
             the same plus synth-input.patch (the `synth` command: synthetic
             keyboard, pointer, touch, tablet and switch devices)
    *-ndebug any of the above built with -Db_ndebug=true, as distributions
             ship sway: no assert(), and sway_assert only logs
    *-xwl    any of the above built with Xwayland forced on; instances run
             Xwayland (see xwl.py; planted-xwl adds planted-xwl.patch)
A build name may also be given as root=PATH (an installed prefix).
"""

import json
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

from harness import classify
from harness.instance import Instance, StartError
from targets.sway import lockreset
from targets.sway import statecheck
from targets.sway import uinput
from targets.sway import variants
from targets.sway import xwl

HERE = os.path.dirname(os.path.abspath(__file__))
XCURSOR_DIR = os.path.join(HERE, "fixtures", "icons")
# wlroots renderers an instance can run (WLR_RENDERER); the GPU ones render
# on WLFZ_SWAY_RENDER_DEVICE through the system's Mesa
RENDERERS = ("pixman", "gles2", "vulkan")
DEFAULT_RENDER_DEVICE = "/dev/dri/renderD128"
DEFAULT_VK_DRIVER_FILES = "/usr/share/vulkan/icd.d/lvp_icd.json"
# Mesa is not built with ASan and keeps allocations at exit
# (LeakSanitizer, --lsan-worker): suppressed on GPU renderers
GPU_LSAN_SUPP = os.path.join(HERE, "lsan-gpu.supp")
# libdrm's per-driver libraries: built (instrumented) with the install's
# libdrm, but only Mesa's drivers load them, never sway or wlroots. GPU
# instances load the system's copies: the instrumented ones trip UBSan in
# libdrm itself and add driver edges to the coverage map.
DRM_DRIVER_LIBS = ("libdrm_amdgpu.so.1", "libdrm_radeon.so.1", "libdrm_intel.so.1",
                   "libdrm_nouveau.so.2")
SYSTEM_LIB_DIRS = ("/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu", "/usr/lib64", "/usr/lib")
BUILD_DIR = os.environ.get("WLFZ_SWAY_BUILDS", os.path.join(HERE, "build"))
_BASE_VARIANTS = ("asan", "planted", "plain", "asan-input", "planted-input", "plain-input")
_SUFFIXES = ("", "-ndebug", "-xwl", "-ndebug-xwl")
VARIANTS = tuple(v + x for x in _SUFFIXES for v in _BASE_VARIANTS)
SANITIZED = {v + x for v in ("asan", "planted", "asan-input", "planted-input")
             for x in _SUFFIXES}


def base_variant(build):
    """The build name without its -ndebug and -xwl suffixes."""
    for x in ("-xwl", "-ndebug"):
        if build.endswith(x):
            build = build[:-len(x)]
    return build

CONFIG = """xwayland {xwayland}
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
bindsym --whole-window Mod1+button4 focus prev
bindsym --whole-window --release Mod1+button5 focus next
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

# The passive IPC subscriber (ipcsub.py) runs next to every instance, as a
# status bar does, unless WLFZ_SWAY_IPCSUB=0. With WLFZ_SWAY_IPCSUB_LOG set,
# each instance appends its subscriber's counters to that file (JSON lines).
IPCSUB = os.path.join(HERE, "ipcsub.py")


def ipcsub_enabled():
    return os.environ.get("WLFZ_SWAY_IPCSUB", "1") != "0"


# Programs that use the session lock may leave it locked (an abandoned
# lock); before the next program the instance ends it (lockreset.py),
# unless WLFZ_SWAY_LOCK_RESET=0.
LOCK_IFACE = b"ext_session_lock_manager_v1"


def lock_reset_enabled():
    return os.environ.get("WLFZ_SWAY_LOCK_RESET", "1") != "0"


# Outputs outlive the program that made them (create_output), so without a
# bound an instance gathers dozens over its 200 programs. After a program
# that runs create_output, the instance unplugs the newest outputs beyond
# WLFZ_SWAY_MAX_OUTPUTS (default 4, as on a desk with a laptop and three
# monitors; 0: no limit) before the next program.
CREATE_OUTPUT = b"create_output"

# Programs whose x11 ops kill the X server or its window manager
# (`x11 killserver`, `x11 killwm`). The client kills only an Xwayland old
# enough for wlroots to restart it (else it skips the op); a replay waits
# for that age first (before_client), so that the op runs as it did when
# fuzzing. After such a program the instance waits for the restarted
# Xwayland to be managed, and asks for a restart if it is not.
XWL_KILL = (b"x11 killserver", b"x11 killwm")
XWL_BACK_S = 3.0        # restarted Xwayland managed again within this
XWL_AGE_WAIT_S = 8.0    # longest replay wait for a killable Xwayland


def max_outputs():
    try:
        return max(0, int(os.environ.get("WLFZ_SWAY_MAX_OUTPUTS", "4")))
    except ValueError:
        return 4


IPC_MAGIC = b"i3-ipc"
IPC_GET_VERSION = 7
IPC_GET_INPUTS = 100

_VIRTUAL_INPUT_NAMES = frozenset({
    "wlr_keyboard_group",
    "wlr_virtual_keyboard_v1",
    "wlr_virtual_pointer_v1",
})


def _is_allowed_synth_or_virtual_input(dev):
    """True if a GET_INPUTS entry is a non-libinput target synth/virtual device."""
    if not isinstance(dev, dict) or "libinput" in dev:
        return False
    name = dev.get("name") or ""
    return (name.startswith("wlfz synth ")
            or name.startswith("wlr_virtual_")
            or name in _VIRTUAL_INPUT_NAMES)


def check_libinput_uinput_inputs(inputs, expected_names=None, worker_id=None):
    """Validate sway's GET_INPUTS list at boot in --libinput-uinput mode.
    Every libinput device must belong exclusively to this worker (`_wN` suffix
    and exact membership in `expected_names` when given, with no duplicates),
    and every non-libinput device must be a target synth/virtual device.
    Returns None when the invariant holds, or a clear error message."""
    if not isinstance(inputs, list):
        return "GET_INPUTS failed during --libinput-uinput boot check"
    expected_set = set(expected_names) if expected_names is not None else None
    worker_suffix = ("_w%d" % worker_id) if worker_id is not None else None
    bad = []
    dups = []
    seen_libinput = set()
    for dev in inputs:
        if not isinstance(dev, dict):
            bad.append(repr(dev))
            continue
        name = dev.get("name") or ""
        is_li = "libinput" in dev
        if is_li or name.startswith("wlfz_uinput_"):
            allowed = (
                is_li
                and name.startswith("wlfz_uinput_")
                and (worker_suffix is None or name.endswith(worker_suffix))
                and (expected_set is None or name in expected_set)
            )
            if not allowed:
                bad.append("%r (id=%r, type=%r, libinput=%s)" % (
                    dev.get("name"), dev.get("identifier"), dev.get("type"), is_li))
            elif name in seen_libinput:
                dups.append(name)
            else:
                seen_libinput.add(name)
        elif not _is_allowed_synth_or_virtual_input(dev):
            bad.append("%r (id=%r, type=%r, libinput=%s)" % (
                dev.get("name"), dev.get("identifier"), dev.get("type"), is_li))
    if bad:
        scope = "this worker's *%s" % worker_suffix if worker_suffix else "wlfz_uinput_*"
        return ("unexpected input device(s) in --libinput-uinput mode "
                "(only %s uinput and target synth/virtual devices allowed): " % scope
                + ", ".join(bad))
    if dups:
        return ("duplicate uinput libinput device(s) in GET_INPUTS: "
                + ", ".join(sorted(set(dups))))
    if expected_names:
        missing = [n for n in expected_names if n not in seen_libinput]
        if missing:
            return ("expected uinput libinput device(s) missing from GET_INPUTS: "
                    + ", ".join(missing))
    return None

RULES = classify.Rules(
    name="sway",
    ours=r"(subprojects/wlroots/|/wlroots/|libwlroots|"
         r"(^|[\s(/.])sway/|\.\./sway/|\.\./common/|/common/|bin/sway\+|sway-src/|sway-planted/)",
    strip_prefixes=("sway-src/", "sway-planted/"),
    abort_patterns=(r"^(.*\bsway_abort\b.*)$",),
    hang_summary="no IPC reply within settle timeout",
)


def build_root(build, builds_dir=None):
    return os.path.join(builds_dir or BUILD_DIR, "inst-" + build, "opt", "sway")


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
        if base_variant(build).endswith("-input"):
            return True
        root = build_root(build)
    return bool(build_info(root).get("synth_input"))


def has_xwayland(build=None, root=None):
    """Whether instances run Xwayland: a *-xwl build (build.json says
    "xwayland"), or WLFZ_SWAY_XWAYLAND=1 for any build that has it
    compiled in; WLFZ_SWAY_XWAYLAND=0 turns it off."""
    v = os.environ.get("WLFZ_SWAY_XWAYLAND")
    if v in ("0", "1"):
        return v == "1"
    if root is None:
        if not build:
            return False
        if build.endswith("-xwl"):
            return True
        root = build_root(build)
    return bool(build_info(root).get("xwayland"))


def has_lcms2(root):
    """Whether the installed wlroots in `root` was built with lcms2 (for ICC
    color_profile config variants). WLFZ_SWAY_ICC=0|1 overrides."""
    v = os.environ.get("WLFZ_SWAY_ICC")
    if v in ("0", "1"):
        return v == "1"
    if not root:
        return True
    lib_dir = os.path.join(root, "lib")
    if not os.path.isdir(lib_dir):
        return True
    for d, _, files in os.walk(lib_dir):
        for fn in files:
            if fn.startswith("libwlroots") and ".so" in fn:
                p = os.path.join(d, fn)
                try:
                    with open(p, "rb") as f:
                        if b"liblcms2" in f.read():
                            return True
                except OSError:
                    continue
                return False
    return True


def ipc_request(sock_path, msg_type, payload=b"", timeout=2.0, problems=None):
    """One i3-ipc request on a new connection -> parsed JSON reply or None.
    What makes the reply invalid JSON goes into `problems` (a set; see
    statecheck.loads)."""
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
        return statecheck.loads(body, problems)
    except (OSError, ValueError, struct.error, RecursionError):
        return None
    finally:
        s.close()


class SwayInstance(Instance):
    name = "sway"
    rules = RULES
    log_name = "sway.log"
    env_strip = ("SWAYSOCK", "I3SOCK")

    def __init__(self, worker_id=0, build="asan", root=None, coverage=True,
                 uninstrumented_pixman=False, plain_root=None, variant=None,
                 libinput_uinput=False, txn_timeout=None, renderer=None, **kw):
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
        self.txn_timeout = int(txn_timeout) if txn_timeout is not None else None
        self.renderer = renderer or "pixman"
        if self.renderer not in RENDERERS:
            raise ValueError("unknown renderer %r" % self.renderer)
        self.libinput_uinput = bool(libinput_uinput or os.environ.get("WLFZ_SWAY_LIBINPUT") == "1")
        self._uinput = None
        self._seatd = None
        self.xwayland = has_xwayland(build=build if root == build_root(build) else None,
                                     root=root)
        self._xwl_status = None
        self._sub = None
        self._sub_invalid = None
        self._sub_invalid_off = 0
        self._sub_invalid_seen = set()
        self.ipcsub_stats = None
        self._maybe_locked = False
        self._lock_fails = 0
        self._lock_left = False
        self.lock_resets = {}
        self._maybe_outputs = False
        self.outputs_unplugged = 0
        self._xwl_killed = False
        self._config_text = ""
        self._cur_program_text = ""
        self._floating_limits_dirty = False
        self._cp_snap = None
        self._cp_client_cmd = ""
        self._cp_prog_text = ""
        self._cp_focus_probed = False
        self._cp_lock_left = False
        # the X server did not come back after a program killed it: the
        # engine reboots the instance (not a finding)
        self.needs_restart = False
        # Use the plain build's (same version, no ASan/trace-pc) libpixman:
        # drops ~900 rendering-only edges from the map.
        self.uninstrumented_pixman = uninstrumented_pixman and self.sanitized
        self.plain_root = plain_root or build_root(
            "plain-input" if has_synth_input(build=build) else "plain")

    def argv(self):
        cmd = [os.path.join(self.root, "bin/sway"), "-c", os.path.join(self.dir, "config")]
        if self.txn_timeout is not None:
            cmd += ["-D", "txn-timeout=%d" % self.txn_timeout]
        if self.debug_log:
            cmd.append("-d")
        return cmd

    def setup(self, env):
        cfg = [CONFIG.format(xwayland="force" if self.xwayland else "disable")]
        if self.synth_input:
            cfg.append(INPUT_CONFIG)
            bg = os.environ.get("WLFZ_SWAY_BINDGESTURE")
            if (bg == "1" or (bg != "0" and not self.ubsan_halt)) and not (
                    self.variant and variants.has_nogestures(self.variant)):
                cfg.append(GESTURE_CONFIG)
        cfg.append(variants.render(self.variant, lcms2=has_lcms2(self.root)))
        self._config_text = "".join(cfg)
        with open(os.path.join(self.dir, "config"), "w") as f:
            f.write(self._config_text)
        env.update({
            "WLR_BACKENDS": "headless,libinput" if self.libinput_uinput else "headless",
            "WLR_RENDERER": self.renderer,
            "WLR_LIBINPUT_NO_DEVICES": "1",
        })
        if self.renderer != "pixman":
            self._setup_gpu(env)
        if self.libinput_uinput and not env.get("LIBSEAT_BACKEND") and not env.get("SEATD_SOCK"):
            if self._uinput is not None:
                self._seatd = uinput.MiniSeatd(
                    os.path.join(self.dir, "seatd.sock"),
                    seat_name=self._uinput.seat,
                    allowed_paths=self._uinput.devnodes,
                ).start()
                env["LIBSEAT_BACKEND"] = "seatd"
                env["SEATD_SOCK"] = self._seatd.sock_path
            else:
                env["LIBSEAT_BACKEND"] = "noop"
        if os.environ.get("WLFZ_SWAY_XCURSOR", "1") != "0" and os.path.isdir(XCURSOR_DIR):
            env["XCURSOR_PATH"] = XCURSOR_DIR
        if self.xwayland:
            env["WLR_XWAYLAND"] = xwl.write_wrapper(self.dir)
            env["WLFZ_XWL_DIR"] = self.dir

    def _setup_gpu(self, env):
        """Configure the GPU renderer environment and a per-worker Mesa shader
        cache (each instance's HOME is fresh, so Mesa's default cache would be
        cold on every boot, and isolating by worker_id keeps concurrent GPU
        workers from racing on a shared cache).

        Vulkan runs on lavapipe (`WLR_RENDERER_FORCE_SOFTWARE=1` +
        `VK_DRIVER_FILES`, without `WLR_RENDER_DRM_DEVICE`) because RADV on
        Polaris lacks VK_EXT_image_drm_format_modifier; GLES2 runs on the DRM
        render node."""
        if self.renderer == "vulkan":
            env.pop("WLR_RENDER_DRM_DEVICE", None)
            env["WLR_RENDERER_FORCE_SOFTWARE"] = "1"
            env["VK_DRIVER_FILES"] = (os.environ.get("WLFZ_SWAY_VK_DRIVER_FILES")
                                      or DEFAULT_VK_DRIVER_FILES)
        else:
            env.pop("WLR_RENDERER_FORCE_SOFTWARE", None)
            env["WLR_RENDER_DRM_DEVICE"] = (os.environ.get("WLFZ_SWAY_RENDER_DEVICE")
                                            or DEFAULT_RENDER_DEVICE)
        base = os.environ.get("WLFZ_MESA_SHADER_CACHE_DIR") or os.path.join(
            tempfile.gettempdir(), "wlfz-mesa-shader-cache")
        cache = os.path.join(base, "w%d" % self.worker_id)
        try:
            os.makedirs(cache, exist_ok=True)
        except OSError:
            pass
        env["MESA_SHADER_CACHE_DIR"] = cache
        env.setdefault("MESA_SHADER_CACHE_MAX_SIZE", "64M")
        if self.sanitized and os.path.exists(GPU_LSAN_SUPP):
            env["LSAN_OPTIONS"] = "suppressions=" + GPU_LSAN_SUPP

    def start(self, timeout=10):
        if self.libinput_uinput:
            self._uinput = uinput.UinputDevices(worker_id=self.worker_id)
            try:
                self._uinput.start()
            except OSError as e:
                self._uinput = None
                if os.environ.get("WLFZ_SWAY_LIBINPUT_ALLOW_EMPTY") != "1":
                    raise StartError("uinput setup failed: %s" % e) from e
        try:
            super().start(timeout)
        except Exception:
            if self._seatd is not None:
                self._seatd.stop()
                self._seatd = None
            if self._uinput is not None:
                self._uinput.stop()
                self._uinput = None
            raise
        if self.libinput_uinput:
            expected = self._uinput.names if self._uinput is not None else []
            err = check_libinput_uinput_inputs(
                self.ipc(IPC_GET_INPUTS), expected_names=expected,
                worker_id=self.worker_id)
            if err:
                self.stop()
                raise StartError(err)
        self._maybe_locked = False
        self._lock_fails = 0
        self._lock_left = False
        self.lock_resets = {}
        self._maybe_outputs = False
        self.outputs_unplugged = 0
        self._xwl_killed = False
        self._cur_program_text = ""
        self._floating_limits_dirty = False
        self._cp_snap = None
        self._cp_client_cmd = ""
        self._cp_prog_text = ""
        self._cp_focus_probed = False
        self._cp_lock_left = False
        self.needs_restart = False
        if ipcsub_enabled():
            self._ipcsub_start()
        return self

    def stop(self):
        keep = self.keep_dir
        self.keep_dir = True
        try:
            super().stop()
        finally:
            self.keep_dir = keep
            self._ipcsub_stop()
            if self._seatd is not None:
                self._seatd.stop()
                self._seatd = None
            if self._uinput is not None:
                self._uinput.stop()
                self._uinput = None
            if self.dir and not keep:
                shutil.rmtree(self.dir, ignore_errors=True)

    def _ipcsub_start(self):
        """Start ipcsub.py and wait (up to 2 s) until it has subscribed, so
        the first program already runs with a listener."""
        stats = os.path.join(self.dir, "ipcsub.json")
        self._sub_invalid = os.path.join(self.dir, "ipcsub-invalid.txt")
        self._sub_invalid_off = 0
        self._sub_invalid_seen = set()
        try:
            with open(os.path.join(self.dir, "ipcsub.log"), "wb") as err:
                self._sub = subprocess.Popen(
                    [sys.executable, "-I", IPCSUB, self._env["SWAYSOCK"], stats,
                     self._sub_invalid],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=err,
                    close_fds=True)
        except OSError:
            self._sub = None
            return
        if select.select([self._sub.stdout], [], [], 2.0)[0]:
            self._sub.stdout.readline()

    def _ipcsub_stop(self):
        p, self._sub = self._sub, None
        if p is None:
            return
        try:
            p.wait(1.0)         # sway is gone: the subscriber sees EOF
        except subprocess.TimeoutExpired:
            p.terminate()
            try:
                p.wait(1.0)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        p.stdout.close()
        try:
            with open(os.path.join(self.dir, "ipcsub.json")) as f:
                self.ipcsub_stats = json.load(f)
        except (OSError, ValueError, TypeError):
            self.ipcsub_stats = None
        log = os.environ.get("WLFZ_SWAY_IPCSUB_LOG")
        if log:
            rec = {"worker": self.worker_id, "rc": p.returncode, "stats": self.ipcsub_stats,
                   "lock_resets": self.lock_resets, "outputs_unplugged": self.outputs_unplugged}
            try:
                with open(log, "a") as f:
                    f.write(json.dumps(rec, sort_keys=True) + "\n")
            except OSError:
                pass

    def program_done(self, paths):
        """After a client run: note whether its programs used the session
        lock (and so may have left it locked) or created outputs."""
        self._cur_program_text = ""
        for p in paths:
            try:
                with open(p, "rb") as f:
                    text = f.read()
            except OSError:
                continue
            if LOCK_IFACE in text and lock_reset_enabled():
                self._maybe_locked = True
            if CREATE_OUTPUT in text and max_outputs():
                self._maybe_outputs = True
            if b"floating_minimum_size" in text or b"floating_maximum_size" in text:
                self._floating_limits_dirty = True
            if self.xwayland and any(k in text for k in XWL_KILL):
                self._xwl_killed = True
        if self._xwl_killed:
            self._xwl_killed = False
            self._xwl_wait_back()

    def _xwl_wait_back(self):
        """After a program that killed Xwayland or its window manager:
        wait until the restarted one is managed (the next program's
        `x11 connect` would otherwise find no server or no WM); if it is
        not, ask the engine for a restart."""
        end = time.monotonic() + XWL_BACK_S
        while self.alive():
            d = xwl.display_of(self.proc.pid)
            if d is not None and xwl.wm_ready(d, 0.2, owner=True):
                return
            if time.monotonic() >= end:
                self.needs_restart = True
                return
            time.sleep(0.02)

    def before_client(self, paths, replay=True):
        """Right before the client runs `paths`: record the program text for
        checkpoint state checks and, in a replay (anything but the fuzzing
        loop), let an Xwayland that a program will kill grow old enough for
        wlroots to restart it, as it was when the program ran while fuzzing
        (else the client skips the op)."""
        self._cur_program_text = ""
        self._cp_focus_probed = False
        if paths:
            try:
                with open(paths[0], "r", encoding="utf-8", errors="replace") as f:
                    self._cur_program_text = f.read()
            except OSError:
                pass
        if not (replay and self.xwayland and self.alive()):
            return
        for p in paths:
            try:
                with open(p, "rb") as f:
                    text = f.read()
            except OSError:
                continue
            if any(k in text for k in XWL_KILL):
                break
        else:
            return
        end = time.monotonic() + XWL_AGE_WAIT_S
        while self.alive() and time.monotonic() < end:
            sv = xwl.server(self.dir)
            if sv is not None and sv[1] >= xwl.RESTART_AGE + 0.2:
                return
            wait = 0.1 if sv is None else xwl.RESTART_AGE + 0.25 - sv[1]
            time.sleep(max(0.01, min(wait, end - time.monotonic())))

    def before_program(self):
        """Before the next program: end a lock the previous one may have
        left (lockreset.py), so later programs don't all run locked, and
        unplug outputs beyond max_outputs."""
        if not self.alive():
            return
        if self._maybe_outputs:
            self._maybe_outputs = False
            self._unplug_extra_outputs(max_outputs())
        if self._maybe_locked:
            self._lock_reset()

    def _unplug_extra_outputs(self, keep):
        """Unplug the newest headless outputs (highest HEADLESS-N) beyond
        the oldest `keep`, enabled or not."""
        names = []
        for o in self.ipc(3) or []:
            m = re.fullmatch(r"HEADLESS-(\d+)", str(o.get("name")))
            if m:
                names.append((int(m.group(1)), m.group(0)))
        for _, name in sorted(names)[keep:]:
            r = self.ipc(0, ("output %s unplug" % name).encode())
            if r is None:
                break           # no answer: the next program finds out why
            if r and r[0].get("success"):
                self.outputs_unplugged += 1

    def _lock_reset(self):
        r = lockreset.reset_retry(os.path.join(self.run_dir, self._env["WAYLAND_DISPLAY"]))
        r = r.split(":")[0]
        self.lock_resets[r] = self.lock_resets.get(r, 0) + 1
        # the session may still be locked (kbd_focus_mismatch skips)
        self._lock_left = r not in ("unlocked", "no_manager")
        # on "busy" or an error the session may still be locked: try again
        # before the next program, up to 3 programs in a row
        self._lock_fails = 0 if r in ("unlocked", "no_manager") else self._lock_fails + 1
        self._maybe_locked = 0 < self._lock_fails < 3
        if self._lock_fails >= 3:
            self._lock_fails = 0

    def lib_path(self):
        p = [os.path.join(self.root, "lib/x86_64-linux-gnu"), os.path.join(self.root, "lib")]
        if self.uninstrumented_pixman:
            d = os.path.join(self.dir, "pixman")
            os.mkdir(d)
            src = os.path.join(self.plain_root, "lib/x86_64-linux-gnu/libpixman-1.so.0")
            os.symlink(os.path.realpath(src), os.path.join(d, "libpixman-1.so.0"))
            p.insert(0, d)
        if self.renderer != "pixman":
            d = os.path.join(self.dir, "drm-system")
            os.mkdir(d)
            for name in DRM_DRIVER_LIBS:
                src = next((os.path.join(s, name) for s in SYSTEM_LIB_DIRS
                            if os.path.exists(os.path.join(s, name))), None)
                if src:
                    os.symlink(os.path.realpath(src), os.path.join(d, name))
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
            env = {"WAYLAND_DISPLAY": wl, "XDG_RUNTIME_DIR": run_dir, "SWAYSOCK": sock}
            if self.xwayland:
                x = xwl.ready_env(self.proc.pid)
                if x is None:
                    return None
                env.update(x)
                # where the client's kill ops note what they kill (xwl.py)
                env["WLFZ_XWL_STATUS"] = os.path.join(self.dir, xwl.STATUS)
            return env
        return None

    def settle(self, timeout=2.0):
        """As the base class; with Xwayland, also "dead" when sway lives
        but its Xwayland exited (status() then says kind "xwayland")."""
        r = super().settle(timeout)
        if r == "ok" and self.xwayland and self.dir:
            if self._xwl_status is None:
                self._xwl_status = xwl.classify_death(self.dir)
            if self._xwl_status:
                return "dead"
        return r

    def status(self):
        st = super().status()
        if st is None and self._xwl_status is not None:
            return self._xwl_status
        return st

    def probe(self, timeout):
        return (ipc_request(self._env.get("SWAYSOCK", ""), IPC_GET_VERSION,
                            timeout=timeout) is not None
                and super().probe(timeout))

    def ipc(self, msg_type, payload=b"", timeout=2.0, problems=None):
        """Raw IPC request -> parsed JSON reply (or None)."""
        return ipc_request(self._env["SWAYSOCK"], msg_type, payload, timeout, problems)

    def state_check(self, phase="post", checks=None):
        """Violated state invariants (statecheck.py) as sorted strings; []
        if sway doesn't answer (a hang is the harness's to report).
        `checks`: a --state-checks value (default: statecheck.DEFAULT)."""
        snap = statecheck.snapshot(self.ipc)
        self.last_state = snap
        if snap is None:
            return []
        snap["invalid_json"] = sorted(set(snap["invalid_json"]) | self._ipcsub_invalid())
        ctx = None
        if phase == "checkpoint":
            self._cp_snap = snap
            self._cp_client_cmd = ""
            self._cp_prog_text = self._cur_program_text
            enabled = statecheck.names(checks)
            if "focus_leak" in enabled and self.synth_input and not self._cp_focus_probed and \
                    statecheck.can_focus_probe(snap, self._cur_program_text):
                self.ipc(0, b"synth kbd tap KEY_F20")
                self._cp_focus_probed = True
                self._cp_client_cmd += "p"
            elif self._cp_focus_probed:
                self._cp_client_cmd += "p"
            if "kbd_focus_mismatch" in enabled:
                self._cp_client_cmd += "k"
                self._cp_lock_left = self._lock_left
            if ("frame_stuck" in enabled or "frame_hidden_done" in enabled) and \
                    statecheck.can_frame_check(snap, self._cur_program_text):
                self._cp_client_cmd += "f"
            if self._config_text:
                ctx = statecheck.for_window_context(
                    self._config_text, self._cur_program_text,
                    limits_dirty=self._floating_limits_dirty)
        return statecheck.check(snap, phase, statecheck.names(checks), ctx=ctx)

    def checkpoint_cmd(self):
        return self._cp_client_cmd

    def client_state_check(self, results, checks=None):
        """Post-client checks combining checkpoint snapshot with client results
        (keyboard focus delivery and state, keymap delivery, frame-callback
        liveness)."""
        if not self._cp_snap or not results:
            return []
        enabled = statecheck.names(checks)
        v = list(statecheck.check_focus_delivery(
            self._cp_snap, results, self._cp_prog_text, enabled))
        v += list(statecheck.check_frame_liveness(
            self._cp_snap, results, self._cp_prog_text, enabled))
        v += list(statecheck.check_kbd_focus(
            self._cp_snap, results, self._cp_prog_text, enabled, self._cp_lock_left))
        v += list(statecheck.check_kbd_keymap(
            self._cp_snap, results, self._cp_prog_text, enabled))
        return sorted(set(v))

    def _ipcsub_invalid(self):
        """What ipcsub.py found invalid in sway's events and replies so far
        on this instance (statecheck.loads details). It stays in every
        later check, as a state left behind does: checkpoint.violations
        keeps only what a second check repeats, and the engine reports a
        violation only for the case after which it first appears."""
        path = self._sub_invalid
        if self._sub is None or not path:
            return set(self._sub_invalid_seen)
        try:
            with open(path, "rb") as f:
                f.seek(self._sub_invalid_off)
                data = f.read()
        except OSError:
            data = b""
        # whole lines only: ipcsub.py may be writing one
        data = data[:data.rfind(b"\n") + 1]
        self._sub_invalid_off += len(data)
        self._sub_invalid_seen |= {d for d in data.decode("utf-8", "replace").split("\n") if d}
        return set(self._sub_invalid_seen)

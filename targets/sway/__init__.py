"""sway target: see README.md."""
import hashlib
import json
import os
import re

from targets.sway.instance import (SwayInstance as Instance, RULES,  # noqa: F401
                                   RENDERERS, build_root, has_synth_input, has_xwayland)
from targets.sway import ctlgen
from targets.sway import ctlgen_cov
from targets.sway import protocmds
from targets.sway import txncmds
from targets.sway import variants
from targets.sway.state import state_features  # noqa: F401

HERE = os.path.dirname(os.path.abspath(__file__))
CTL_POLICY = os.path.join(HERE, "ctl_allowlist.txt")
# environment the ctl transport reads (named in C reproducers' run line)
CTL_ENV = "SWAYSOCK"
# file the client's checkpoints write GET_TREE replies to (state_features)
STATE_ENV = "WLFZ_STATE_OUT"
# env var gating the passive IPC event subscriber (targets/sway/ipcsub.py)
IPCSUB_ENV = "WLFZ_SWAY_IPCSUB"
INSTANCE_ARGS = ("build=asan|planted|plain[-input][-ndebug][-xwl] (or root=PREFIX), "
                 "variant=PROFILES, libinput_uinput=BOOL, txn_timeout=MS, "
                 "renderer=pixman|gles2|vulkan")
HAS_LIBINPUT_UINPUT = True
HAS_TXN_TIMEOUT = True
# Extra globals sway advertises on GPU renderers (absent from pixman
# globals.txt); merged into the worker's protocol model on matching renderer
# runs so pixman runs don't waste ops on skip:no_global.
# Software vulkan (lavapipe) runs with drm_fd = -1 so only wp_color_manager_v1
# is advertised; hardware gles2 advertises dmabuf and syncobj.
RENDERER_GLOBALS = {
    "gles2": {
        "zwp_linux_dmabuf_v1": 5,
        "wp_linux_drm_syncobj_manager_v1": 1,
    },
    "vulkan": {
        "wp_color_manager_v1": 2,
    },
}
# programs with `x11` ops, loaded next to the other seeds when X11 is on
X11_SEEDS = os.path.join(HERE, "seeds-xwl")

# share of generated ctl commands that are `synth` input when the build has it
SYNTH_GEN_RATIO = 0.5
# share of the other generated commands drawn from ctlgen_cov (input, bar,
# mode, bind*, more criteria, command lists); WLFZ_SWAY_CTLGEN_COV=RATIO
# overrides (0 turns it off)
COV_GEN_RATIO = float(os.environ.get("WLFZ_SWAY_CTLGEN_COV", "0.3"))
# sway command lists: up to 3 commands joined by ',' or ';' (ctl_policy.c)
CTL_CHAIN_MAX = 3
_synth_key = None
_synth = None
_policy_cache = None

# Mirrors targets/sway/ctl_policy.c deny_words and bound_cmd_denied.
CTL_DENY_WORDS = (
    "exec", "exit", "include", "swaybg", "swaybar", "status_command",
    "swaynag", "for_window", "xkb_file",
)
BOUND_CMD_DENY_PREFIXES = (
    "bind", "unbind", "reload", "create_output", "synth ", "input ", "bar ",
)
BOUND_OUTPUT_DENY_WORDS = (
    " power", " dpms", " disable", " enable", " toggle", " unplug",
)


def bound_cmd_denied(cmd):
    if any(cmd.startswith(p) for p in BOUND_CMD_DENY_PREFIXES):
        return True
    if cmd.startswith("output ") and any(w in cmd for w in BOUND_OUTPUT_DENY_WORDS):
        return True
    return False


def _load_policy():
    global _policy_cache
    if _policy_cache is None:
        plain, bind = [], []
        with open(CTL_POLICY) as f:
            for ln in f:
                s = ln.strip()
                if not s or s.startswith("#"):
                    continue
                if s.endswith(" <CMD>"):
                    bind.append(re.compile("^(%s)" % s[:-5]))
                else:
                    plain.append(re.compile("^(%s)$" % s))
        _policy_cache = (plain, bind)
    return _policy_cache


def _split_commands(cmd):
    parts, cur, quoted = [], "", False
    for ch in cmd:
        if ch == '"':
            quoted = not quoted
        if ch in ",;" and not quoted:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    return [] if quoted else parts + [cur]


def ctl_allowed(cmd, max_chain=CTL_CHAIN_MAX):
    """Python mirror of ctl_policy.c target_ctl_allowed."""
    if not cmd or len(cmd) > 1024 or any(ord(c) < 0x20 or ord(c) >= 0x7f for c in cmd):
        return False
    if any(w in cmd for w in CTL_DENY_WORDS):
        return False
    parts = _split_commands(cmd)
    if not parts or len(parts) > max_chain:
        return False
    plain, bind = _load_policy()
    for raw in parts:
        c = raw.strip(" ")
        if not c:
            return False
        if any(r.match(c) for r in plain):
            continue
        ok = False
        for br in bind:
            m = br.match(c)
            if m:
                sub = c[m.end():].lstrip(" ")
                if sub and not bound_cmd_denied(sub) and any(r.match(sub) for r in plain):
                    ok = True
                    break
        if not ok:
            return False
    return True


def synth_enabled():
    """True when the build being fuzzed has synth-input.patch (an -input
    build, or a root whose build.json says so); WLFZ_SWAY_SYNTH=0/1
    overrides. The engine passes the build to workers in WLFZ_SPEC."""
    global _synth, _synth_key
    key = (os.environ.get("WLFZ_SWAY_SYNTH"), os.environ.get("WLFZ_SPEC"))
    if _synth is None or _synth_key != key:
        v, raw = key
        if v in ("0", "1"):
            _synth = v == "1"
        else:
            try:
                spec = json.loads(raw or "{}")
            except ValueError:
                spec = {}
            _synth = has_synth_input(build=spec.get("build"), root=spec.get("root"))
        _synth_key = key
    return _synth


def x11_enabled():
    """True when instances of the build being fuzzed run Xwayland (a *-xwl
    build, or WLFZ_SWAY_XWAYLAND=1): the mutator then generates `x11` ops."""
    try:
        spec = json.loads(os.environ.get("WLFZ_SPEC") or "{}")
    except ValueError:
        spec = {}
    return has_xwayland(build=spec.get("build"), root=spec.get("root"))


def x11_build(build, builds_dir=None, require_same=True):
    """The build with Xwayland on, for the engine's --x11-workers: BUILD-xwl,
    or None unless it is installed (inst-BUILD-xwl). With require_same=True
    (one shared coverage map), its sway binary and shared libraries must
    match BUILD's."""
    if build.endswith("-xwl"):
        return None
    x = build + "-xwl"
    xr = build_root(x, builds_dir=builds_dir)
    if not os.path.exists(os.path.join(xr, "bin", "sway")):
        return None
    if not require_same:
        return x
    try:
        return x if _same_install(build_root(build, builds_dir=builds_dir), xr) else None
    except OSError:
        return None


def ndebug_build(build, builds_dir=None):
    """The build compiled with NDEBUG, for the engine's --ndebug-workers:
    BUILD-ndebug (BUILD-ndebug-xwl for an -xwl build), or None unless it
    is installed. Its coverage layout differs from BUILD's, so it runs
    without coverage in single-build mode and uses its own <slot>-ndebug
    virgin map under --build-mix."""
    if build.endswith("-ndebug") or build.endswith("-ndebug-xwl"):
        return None
    nd = build[:-4] + "-ndebug-xwl" if build.endswith("-xwl") else build + "-ndebug"
    return nd if os.path.exists(os.path.join(build_root(nd, builds_dir=builds_dir), "bin", "sway")) else None


def _same_install(a, b):
    """bin/sway and every lib/**/*.so* of prefix a are the same files (or
    contents) in prefix b."""
    rels = ["bin/sway"]
    for d, _, files in os.walk(os.path.join(a, "lib")):
        rels += sorted(os.path.relpath(os.path.join(d, f), a) for f in files if ".so" in f)
    for rel in rels:
        fa, fb = os.path.join(a, rel), os.path.join(b, rel)
        if not (os.path.samefile(fa, fb) or _digest(fa) == _digest(fb)):
            return False
    return True


def _digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.digest()


def install_fingerprint(build=None, root=None):
    """Content hash of bin/sway and its installed shared libraries (for
    keying a persisted coverage virgin map to the exact instrumented build)."""
    if root is None:
        if not build:
            return None
        root = build_root(build)
    sway = os.path.join(root, "bin", "sway")
    if not os.path.exists(sway):
        return None
    h = hashlib.sha256()
    rels = ["bin/sway"]
    lib = os.path.join(root, "lib")
    if os.path.isdir(lib):
        for d, _, files in os.walk(lib):
            rels += sorted(os.path.relpath(os.path.join(d, f), root)
                           for f in files if ".so" in f)
    for rel in rels:
        p = os.path.join(root, rel)
        try:
            h.update(rel.encode() + b"\0" + _digest(p))
        except OSError:
            continue
    return h.hexdigest()[:24]


def ctl_gen(rng):
    syn = synth_enabled()
    if syn and rng.random() < SYNTH_GEN_RATIO:
        return ctlgen.gen_synth(rng)
    if rng.random() < COV_GEN_RATIO:
        return ctlgen_cov.gen(rng, xwl=x11_enabled(), synth=syn)
    return ctlgen.gen(rng)



def txn_ctl(rng, kind):
    """Commands for engine/txngen.py (--txn-weight): see txncmds.py."""
    return txncmds.cmds(rng, kind, synth_enabled())


def proto_input(action, *args):
    """Input for engine/protogen.py (--proto-weight): a synth command, or
    None without synth input; see protocmds.py."""
    return protocmds.cmd(action, *args) if synth_enabled() else None


SYNTH_SAMPLES = [
    "synth touch tap @focused:title", "synth touch drag @focused:title by 300 120",
    "synth touch hold @tab:1", "synth touch up all", "synth touch cancel all",
    "synth touch drag @focused:border:right by 80 0",
    "synth ptr drag BTN_LEFT @focused:title @view:1:content",
    "synth ptr drag BTN_LEFT @focused:border:left by -60 0",
    "synth ptr drag BTN_LEFT @focused:corner:br by 80 80",
    "synth ptr click BTN_LEFT @tab:0", "synth ptr click BTN_RIGHT @focused:content",
    "synth ptr move @view:0:content", "synth ptr scroll v 1", "synth ptr scroll h -2 finger",
    "synth ptr swipe 3 200 0", "synth ptr pinch 2 0.5 0", "synth ptr hold 3",
    "synth kbd tap KEY_LEFTMETA KEY_ENTER", "synth kbd press KEY_LEFTMETA",
    "synth kbd release KEY_LEFTMETA", "synth kbd tap KEY_LEFTMETA KEY_LEFTSHIFT KEY_SPACE",
    "synth tablet pen tap @focused:content", "synth tablet pen drag @focused:title by 200 50",
    "synth tablet pen out", "synth tablet eraser in @view:1:content",
    "synth tablet pen button BTN_STYLUS press", "synth pad button 0 press",
    "synth pad ring 0 90", "synth lid toggle", "synth tabletmode toggle",
    "synth remove touch", "synth unplug ptr", "synth reset",
    "seat seat1 attach 0:0:wlfz_synth_tablet_0", "seat seat0 attach 0:0:wlfz_synth_tablet_0",
    "seat seat1 attach 0:0:wlfz_synth_touch_0", "seat seat1 attach 0:0:wlfz_synth_kbd_0",
    "bindsym --whole-window button4 floating toggle; synth ptr move @focused:content; synth ptr scroll v -1",
    "bindsym --whole-window --release button5 focus next; synth ptr scroll v 1",
    "bindsym --border button3 layout toggle split; synth ptr click BTN_RIGHT @focused:border:right",
    "bindsym Mod4+y floating toggle; synth kbd tap KEY_LEFTMETA KEY_Y",
]


def ctl_samples():
    base = [
        "workspace 1", "workspace 2", "workspace number 3",
        "focus left", "focus right", "focus up", "focus down",
        "layout tabbed", "layout stacking", "layout toggle split",
        "split h", "split v", "split toggle",
        "fullscreen enable", "fullscreen disable", "fullscreen toggle",
        "floating enable", "floating disable", "floating toggle",
        "border none", "border pixel 2", "border normal",
        "move left", "move right", "move up", "move down",
        "move to workspace 2", "move window to workspace 3",
        "resize set width 400 px", "resize grow width 50 px",
        "kill", "sticky enable", "sticky disable",
        "mark m1", "unmark", "focus mode_toggle",
        "create_output", "output - unplug", "scratchpad show", "move scratchpad",
        '[con_mark="wlfz_r1"] scratchpad show', '[con_mark="wlfz_r2"] scratchpad show',
        "gaps inner all set 5", "title_format %title",
        "nop test", "workspace prev", "workspace next", "reload",
    ]
    return base + (SYNTH_SAMPLES if synth_enabled() else [])


def state_check_names(spec):
    """--state-checks value -> the check names (ValueError if unknown)."""
    from targets.sway import statecheck
    return statecheck.names(spec)


def instance_variant(rng, ubsan_halt=True):
    """A random config variant for --config-variants (variants.py)."""
    return variants.pick(rng, ubsan_halt=ubsan_halt)


def no_gesture_variant(variant):
    """`variant` (or none) with no gesture bindings (--nogesture-workers)."""
    return variants.without_gestures(variant)


def variant_text(variant):
    """The config lines a variant adds (written next to crash repros)."""
    return variants.render(variant)

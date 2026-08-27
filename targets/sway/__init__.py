"""sway target: see README.md."""
import json
import os

from targets.sway.instance import (SwayInstance as Instance, RULES,  # noqa: F401
                                   has_synth_input, has_xwayland)
from targets.sway import ctlgen
from targets.sway import variants
from targets.sway.state import state_features  # noqa: F401

HERE = os.path.dirname(os.path.abspath(__file__))
CTL_POLICY = os.path.join(HERE, "ctl_allowlist.txt")
# environment the ctl transport reads (named in C reproducers' run line)
CTL_ENV = "SWAYSOCK"
# file the client's checkpoints write GET_TREE replies to (state_features)
STATE_ENV = "WLFZ_STATE_OUT"
INSTANCE_ARGS = "build=asan|planted|plain[-input][-xwl] (or root=PREFIX), variant=PROFILES"
# programs with `x11` ops, loaded next to the other seeds when X11 is on
X11_SEEDS = os.path.join(HERE, "seeds-xwl")

# share of generated ctl commands that are `synth` input when the build has it
SYNTH_GEN_RATIO = 0.5
_synth = None


def synth_enabled():
    """True when the build being fuzzed has synth-input.patch (an -input
    build, or a root whose build.json says so); WLFZ_SWAY_SYNTH=0/1
    overrides. The engine passes the build to workers in WLFZ_SPEC."""
    global _synth
    if _synth is None:
        v = os.environ.get("WLFZ_SWAY_SYNTH")
        if v in ("0", "1"):
            _synth = v == "1"
        else:
            try:
                spec = json.loads(os.environ.get("WLFZ_SPEC") or "{}")
            except ValueError:
                spec = {}
            _synth = has_synth_input(build=spec.get("build"), root=spec.get("root"))
    return _synth


def x11_enabled():
    """True when instances of the build being fuzzed run Xwayland (a *-xwl
    build, or WLFZ_SWAY_XWAYLAND=1): the mutator then generates `x11` ops."""
    try:
        spec = json.loads(os.environ.get("WLFZ_SPEC") or "{}")
    except ValueError:
        spec = {}
    return has_xwayland(build=spec.get("build"), root=spec.get("root"))


def ctl_gen(rng):
    if synth_enabled() and rng.random() < SYNTH_GEN_RATIO:
        return ctlgen.gen_synth(rng)
    return ctlgen.gen(rng)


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


def variant_text(variant):
    """The config lines a variant adds (written next to crash repros)."""
    return variants.render(variant)

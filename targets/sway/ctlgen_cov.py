"""More ctl commands for ctl_gen: the runtime forms ctlgen.gen leaves out
(input, bar, mode, bind*, output background and color settings, more
criteria tokens, IPC-visible settings) and sway command lists joined with
',' or ';'.

Picked from a source-coverage report of a long campaign: each family
reaches sway code that no ctl command or config variant ran. Values are
those of real configs: keyboard layouts that keep "us" as the first
group, repeat settings of real desktops, the synth devices' identifiers,
the outputs' real names and modes. The bar and the modes these commands
name are the ones the "bar" and "modes" config profiles (variants.py)
define; on other instances sway answers with an error, which is cheap.
"""
import random

from targets.sway import ctlgen

SYNTH = "0:0:wlfz_synth_"
OUTS = ["HEADLESS-1", "HEADLESS-2", "*"]
BARS = ["bar-0", "wlfz-top"]
MODES = ["resize", "nav", "default"]
NOPS = ["wlfz_rt0", "wlfz_rt1", "wlfz_rt2"]

# ---- criteria ---------------------------------------------------------------

WINDOW_TYPES = ["normal", "dialog", "utility", "toolbar", "splash", "menu", "dropdown_menu",
                "popup_menu", "tooltip", "notification"]


def crit(r, xwl=False):
    """Criteria with the tokens ctlgen._crit leaves out (criteria.c).
    class, instance, window_role, window_type and id exist only in sway
    builds with Xwayland, so they come only with xwl."""
    keys = [
        lambda: 'app_id="%s"' % r.choice(["__focused__", "wlfz.w0", "wlfz.w1", "^wlfz.w1$",
                                          "wlfz\\.(w0|w1)", "(org\\.)?wlfz\\.[a-z0-9]+"]),
        lambda: 'title="%s"' % r.choice(["__focused__", "wlfz w0", "^wlfz w",
                                         "(wlfz|sandboxed)+", "w[0-2]?$"]),
        lambda: 'shell="%s"' % r.choice(["xwayland", "xdg_shell", "__focused__"]),
        lambda: 'con_id=%d' % r.randint(1, 60),
        lambda: 'pid=%d' % r.randint(1, 4000),
        lambda: 'workspace="%s"' % r.choice(["__focused__", "^1$", "1", "2"]),
        lambda: 'con_mark="%s"' % r.choice(["m1", "a", "^m", "wlfz_m1", "wlfz_r1", "wlfz_r2",
                                            "wlfz_r[12]", "(m1|m2|m3)"]),
        lambda: 'tag="%s"' % r.choice(["wlfz", ".*"]),
        lambda: 'sandbox_engine="%s"' % r.choice(["flatpak", ".*"]),
        lambda: 'sandbox_app_id="%s"' % r.choice(["org.wlfz.app", ".*"]),
        lambda: 'sandbox_instance_id="%s"' % r.choice(["1", ".*"]),
        lambda: r.choice(["floating", "tiling", "all", "urgent=latest", "urgent=newest",
                          "urgent=oldest", "urgent=recent", "urgent=last"]),
    ]
    if xwl:
        keys += [
            lambda: 'class="%s"' % r.choice([".*", "__focused__", "wlfz", "^X"]),
            lambda: 'instance="%s"' % r.choice([".*", "__focused__", "wlfz"]),
            lambda: 'window_role="%s"' % r.choice([".*", "browser", "pop-up", "__focused__"]),
            lambda: 'window_type="%s"' % r.choice(WINDOW_TYPES),
            lambda: 'id=%d' % r.randint(1, 8388608),
        ]
    while True:
        c = "[" + " ".join(r.choice(keys)() for _ in range(r.randint(1, 3))) + "] "
        if len(c) <= 83:    # the allowlist's criteria prefix: 80 characters
            return c


# ---- input ------------------------------------------------------------------

KBDS = ["type:keyboard", SYNTH + "kbd_0", SYNTH + "kbd_1", "*"]
PTRS = ["type:pointer", SYNTH + "ptr_0", SYNTH + "ptr_1"]
INPUT_TYPES = ["keyboard", "pointer", "touchpad", "touch",
               "tablet_tool", "tablet_pad", "switch"]
EVENT_TOGGLE_MODES = [
    "", "", "",
    " enabled disabled",
    " disabled enabled",
    " enabled disabled_on_external_mouse",
    " enabled disabled_on_external_mouse disabled",
]
# (layout, variant) pairs of real two-language setups; "us" stays the
# first group so the instance's bindings keep their keysyms
LAYOUTS = [("us", ""), ("us,de", ",nodeadkeys"), ("us,ru", ","), ("us,fr", ",oss"),
           ("us,gb", ","), ("us", "intl"), ("us,ua", ",")]
# options that leave Mod4/Mod1 and the bound keys where they are
XKB_OPTIONS = ["grp:alt_shift_toggle", "caps:escape", "ctrl:nocaps", "compose:ralt",
               "caps:escape,compose:ralt", "grp:rctrl_toggle"]
REGIONS = ["0 0 1280 800", "640 0 640 400", "0 0 1920 1080", "1280 0 1280 800"]


def gen_input(r):
    t = r.randrange(13)
    if t < 3:
        # mostly back to group 0 ("us"), which the instance's bindings use
        return "input %s xkb_switch_layout %s" % (r.choice(KBDS), r.choice(["next", "prev", "1"] + ["0"] * 3))
    if t == 3:
        lay, var = r.choice(LAYOUTS)
        # a list value is quoted, or sway splits the command at its ','
        q = lambda v: '"%s"' % v if "," in v else v  # noqa: E731
        if var and r.random() < 0.5:
            return "input %s xkb_variant %s" % (r.choice(KBDS[:3]), q(var))
        return "input %s xkb_layout %s" % (r.choice(KBDS[:3]), q(lay))
    if t == 4:
        return "input %s %s" % (r.choice(KBDS[:3]), r.choice([
            "xkb_options " + r.choice([o if "," not in o else '"%s"' % o for o in XKB_OPTIONS]),
            "xkb_model pc105", "xkb_rules evdev"]))
    if t == 5:
        return "input %s %s %d" % (r.choice(KBDS[:3]), *r.choice([
            ("repeat_delay", r.choice([200, 250, 300, 500, 600])),
            ("repeat_rate", r.choice([0, 25, 30, 40, 50]))]))
    if t == 6:
        dev = r.choice(["type:touch", SYNTH + "touch_0", SYNTH + "touch_1", "type:tablet_tool",
                        SYNTH + "tablet_0", SYNTH + "ptr_1"])
        return "input %s %s" % (dev, r.choice([
            "map_to_output " + r.choice(["HEADLESS-1", "HEADLESS-2", "*"]),
            "map_to_region " + r.choice(REGIONS)]))
    if t == 7:
        return "input %s %s" % (r.choice(["type:tablet_tool", SYNTH + "tablet_0"]), r.choice([
            "map_from_region " + r.choice(["0.0x0.0 1.0x1.0", "0.0x0.0 0.5x0.5", "0.1x0.1 0.9x0.9"]),
            "tool_mode %s %s" % (r.choice(["pen", "eraser", "brush", "pencil", "airbrush",
                                            "mouse", "lens"]), r.choice(["absolute", "relative"]))]))
    if t == 8:
        return "input %s calibration_matrix %s" % (
            r.choice(["type:touch", SYNTH + "touch_0"]),
            r.choice(["1 0 0 0 1 0", "0 -1 1 1 0 0", "-1 0 1 0 -1 1", "0 1 0 -1 0 1"]))
    if t == 9:
        return "input %s %s" % (r.choice(PTRS + ["type:touchpad"]), r.choice([
            "scroll_factor " + r.choice(["0.5", "1", "1.5", "2", "3"]),
            "accel_profile " + r.choice(["flat", "adaptive"]),
            "pointer_accel " + r.choice(["-0.5", "0", "0.3", "1"]),
            "natural_scroll " + r.choice(["enabled", "disabled"]),
            "left_handed " + r.choice(["enabled", "disabled"]),
            "middle_emulation " + r.choice(["enabled", "disabled"]),
            "scroll_method " + r.choice(["two_finger", "edge", "on_button_down", "none"]),
            "scroll_button " + r.choice(["BTN_MIDDLE", "BTN_SIDE", "disable"]),
            "scroll_button_lock " + r.choice(["enabled", "disabled"]),
            "rotation_angle " + r.choice(["0", "90", "180", "270"])]))
    if t == 10:
        return "input type:touchpad " + r.choice([
            "tap " + r.choice(["enabled", "disabled"]), "tap_button_map " + r.choice(["lrm", "lmr"]),
            "drag " + r.choice(["enabled", "disabled"]), "drag_lock " + r.choice(["enabled", "disabled"]),
            "dwt " + r.choice(["enabled", "disabled"]), "dwtp " + r.choice(["enabled", "disabled"]),
            "click_method " + r.choice(["none", "button_areas", "clickfinger"]),
            "events " + r.choice(["enabled", "disabled", "disabled_on_external_mouse"])])
    if t == 11:
        # second devices only: the primary keyboard and pointer stay enabled
        return "input %s events %s" % (r.choice([SYNTH + "ptr_1", SYNTH + "touch_1"]),
                                       r.choice(["enabled", "disabled", "toggle"]))
    # wildcard/type toggle: send_events only acts on libinput devices, leaving
    # synth input enabled across a boot
    sel = r.choice(["*", "*"] + ["type:" + k for k in INPUT_TYPES])
    return "input %s events toggle%s" % (sel, r.choice(EVENT_TOGGLE_MODES))


# ---- bar, mode, bindings ----------------------------------------------------

def gen_bar(r):
    # `bar mode|hidden_state VALUE [ID]`: the `bar ID mode ...` form would
    # create a bar for an unknown ID at runtime and start swaybar for it
    b = r.choice(BARS + [""])
    b = " " + b if b else ""
    if r.random() < 0.6:
        return "bar mode %s%s" % (r.choice(["dock", "hide", "invisible", "overlay", "toggle"]), b)
    return "bar hidden_state %s%s" % (r.choice(["hide", "show", "toggle"]), b)


def gen_mode(r):
    m = r.choice(MODES + ["default", "default"])
    return "mode " + (('"%s"' % m) if r.random() < 0.3 else m)


# keys and codes that neither instance.py's INPUT_CONFIG nor a variant
# binds, so binding and unbinding them never changes the instance's own
KEYS = ["Mod4+Control+k", "Mod4+Shift+F2", "Mod1+F3", "Mod4+Mod1+a", "Mod4+y",
        "Mod4+Control+period"]
CODES = ["Mod4+Control+45", "Mod4+Shift+47", "Mod1+69", "118", "Mod4+29"]
BOUND = ["nop " + n for n in NOPS] + ["focus left", "focus parent", "floating toggle",
                                      "layout tabbed", "layout toggle split", "kill",
                                      "workspace back_and_forth", "mode default"]


GESTURES = [
    "swipe:3:up", "swipe:3:down", "swipe:3:left", "swipe:3:right",
    "swipe:4:up", "swipe:4:down", "pinch:2:inward", "pinch:2:outward",
    "pinch:2:clockwise", "pinch:3:counterclockwise", "hold:2", "hold:3", "hold:4",
]
GESTURE_BOUND = ["nop " + n for n in NOPS] + [
    "focus left", "focus parent", "floating toggle", "layout tabbed",
    "layout toggle split", "workspace back_and_forth",
]


def gen_bind(r):
    flags = "".join(" " + f for f in r.sample(["--release", "--locked", "--no-repeat",
                                               "--to-code", "--inhibited", "--no-warn"],
                                              r.choice([0, 0, 1, 2])))
    t = r.randrange(9)
    if t < 2:
        return "bindsym%s %s %s" % (flags, r.choice(KEYS), r.choice(BOUND))
    if t == 2:
        return "unbindsym%s %s" % (r.choice(["", " --to-code", " --release"]), r.choice(KEYS))
    if t == 3:
        return "bindcode%s %s %s" % (flags.replace(" --to-code", ""), r.choice(CODES), r.choice(BOUND))
    if t == 4:
        return "unbindcode " + r.choice(CODES)
    sw = r.choice(["lid:on", "lid:off", "lid:toggle", "tablet:on", "tablet:off"])
    if t == 5:
        sflags = "".join(" " + f for f in r.sample(["--locked", "--reload", "--no-warn"],
                                                   r.choice([0, 1, 1, 2])))
        return "bindswitch%s %s %s" % (sflags, sw, r.choice(["nop " + n for n in NOPS]))
    if t == 6:
        return "unbindswitch%s %s" % (r.choice(["", " --locked", " --reload"]), sw)
    if t == 7:
        gflags = "".join(" " + f for f in r.sample(["--exact", "--no-warn"], r.choice([0, 0, 1])))
        return "bindgesture%s %s %s" % (gflags, r.choice(GESTURES), r.choice(GESTURE_BOUND))
    return "unbindgesture%s %s" % (r.choice(["", " --exact"]), r.choice(GESTURES))


# ---- output and settings -------------------------------------------------------

COLORS = ["#285577", "#222222", "#4c7899", "#000000", "#ffffff", "#2f343a"]


def gen_output(r):
    o = "output %s " % r.choice(OUTS)
    t = r.randrange(5)
    if t == 0:
        return o + "%s %s solid_color" % (r.choice(["bg", "background"]), r.choice(COLORS))
    if t == 1:
        return o + "color_profile srgb"
    if t == 2:
        v = r.choice(["on", "off", "toggle"])
        return "output %s hdr %s" % (r.choice(OUTS[:2]) if v == "toggle" else r.choice(OUTS), v)
    if t == 3:
        return o + "subpixel " + r.choice(["vrgb", "vbgr"])
    return o + "pos %d %d" % (r.choice([0, 1280, 1920, 2560, -1280]), r.choice([0, 800, 1080, -800]))


CLIENT_COLORS = ["#4c7899 #285577 #ffffff #2e9ef4 #285577",
                 "#333333 #5f676a #ffffff #484e50 #5f676a",
                 "#333333 #222222 #888888 #292d2e #222222",
                 "#2f343a #900000 #ffffff #900000 #900000",
                 "#000000 #0c0c0c #ffffff #000000 #0c0c0c"]


def gen_setting(r):
    t = r.randrange(10)
    if t == 0:
        return "font pango:" + r.choice(["monospace 10", "DejaVu Sans Mono 8", "sans bold 12",
                                         "serif italic 9"])
    if t == 1:
        return "client.%s %s" % (r.choice(["focused", "focused_inactive", "unfocused", "urgent",
                                           "focused_tab_title", "placeholder"]),
                                 r.choice(CLIENT_COLORS))
    if t == 2:
        return "title_format " + r.choice(["%title (%class)", "%app_id %instance", "%shell %title",
                                           "%sandbox_engine %title", "(%shell) %title"])
    if t == 3:
        return "titlebar_padding %s" % r.choice(["1 1", "5 1", "6 2", "10 4"])
    if t == 4:
        return "titlebar_border_thickness %d" % r.choice([0, 1, 2])
    if t == 5:
        return "mouse_warping " + r.choice(["output", "container", "none"])
    if t == 6:
        return "focus_follows_mouse " + r.choice(["yes", "no", "always"])
    if t == 7:
        return "workspace_auto_back_and_forth " + r.choice(["yes", "no"])
    if t == 8:
        return "workspace " + r.choice(["--no-auto-back-and-forth ", ""]) + \
            r.choice(["number 1:web", "number 2", "3:mail", "number 4:chat"])
    return "seat %s %s %s" % (r.choice(["seat0", "seat1", "*"]), r.choice(["idle_inhibit", "idle_wake"]),
                              " ".join(r.sample(["keyboard", "pointer", "touch", "tablet_tool",
                                                 "tablet_pad", "switch"], r.randint(1, 3))))


# ---- command lists ---------------------------------------------------------------

# commands that restart or replug things are never chained
NO_CHAIN = ("reload", "create_output", "output - unplug")
# commands that take criteria (the allowlist's criteria-prefixed lines)
CRIT_CMDS = {"focus", "move", "layout", "split", "splith", "splitv", "splitt", "fullscreen",
             "floating", "sticky", "kill", "scratchpad", "mark", "unmark", "swap", "resize",
             "border", "inhibit_idle", "opacity", "urgent", "title_format", "max_render_time",
             "allow_tearing", "shortcuts_inhibitor", "nop"}


def _plain(r, critable=False):
    """A ctlgen.gen command without its criteria; with critable, one of
    the commands that take criteria."""
    while True:
        c = ctlgen.gen(r)
        if c.startswith("["):
            c = c[c.index("] ") + 2:]
        if c.startswith(NO_CHAIN) or c.endswith(" unplug"):
            continue
        if not critable or c.split()[0] in CRIT_CMDS:
            return c


def gen_chain(r, xwl=False):
    """2-3 commands as users chain them in bindings and swaymsg calls:
    `[crit] cmd, cmd` (the criteria's matches run every command of the
    list) and `cmd; [crit] cmd` (criteria reset after ';')."""
    n = r.choice([2, 2, 3])
    c = (crit(r, xwl) if r.random() < 0.5 else ctlgen._crit(r)) if r.random() < 0.7 else ""
    parts = [c + _plain(r, bool(c))]
    for _ in range(n - 1):
        if r.random() < 0.7:
            parts.append(r.choice([", ", ","]) + _plain(r, bool(c)))
        else:
            c2 = ctlgen._crit(r) if r.random() < 0.5 else ""
            parts.append(r.choice(["; ", ";"]) + c2 + _plain(r, bool(c2)))
    return "".join(parts)


def gen(r: random.Random, xwl=False) -> str:
    t = r.randrange(24)
    if t < 5:
        return gen_chain(r, xwl)
    if t < 9:
        return gen_input(r)
    if t < 11:
        return crit(r, xwl) + _plain(r, True)
    if t < 13:
        return gen_bar(r)
    if t == 13:
        return gen_mode(r)
    if t < 18:
        return gen_bind(r)
    if t < 21:
        return gen_output(r)
    return gen_setting(r)
